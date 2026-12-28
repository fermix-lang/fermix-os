#!/usr/bin/env python3
"""Deterministic arch-independent FMXOSIM v1 bare-metal asset container packer and verifier.

Domain-separated from managed `fermix-pkg` `.fmxlib` (`FMXPKG1\\x00`) containers:
  - Uses bare-metal magic `b"FMXOSIM\\x00"`, 32B header, fixed-stride 64B TOC, inline 48B paths.
  - Legacy `b"FMXPKG1\\x00"` payloads (32B/64B bare-metal or 40B/40B managed) fail closed.
  - Supports detached SHA-256 verification matching boot-measured kernel SHA-256 binding.

Binary Layout (Little-Endian, 8-byte aligned for zero-copy x86_64 / aarch64 / riscv64):
  Header (32 bytes, offset 0..32):
    [0..8]   magic       : b"FMXOSIM\\x00"
    [8..10]  version     : u16 = 1
    [10..12] flags       : u16 = 0
    [12..16] entry_count : u32 (0..=256)
    [16..20] toc_offset  : u32 (= 32)
    [20..24] data_offset : u32 (= 32 + entry_count * 64)
    [24..28] total_size  : u32 (8-byte aligned, >= data_offset)
    [28..32] crc32       : u32 (IEEE 802.3 CRC-32 over header[0:28] + pkg[32:total_size])

  TOC Entry (64 bytes each, strictly pre-sorted lexicographically by path):
    [0..4]   data_offset : u32 (8-byte aligned, >= header.data_offset)
    [4..8]   data_size   : u32 (unpadded byte length; payload zero-padded to 8-byte boundary)
    [8..12]  entry_crc32 : u32 (IEEE 802.3 CRC-32 over payload bytes)
    [12..14] entry_flags : u16 (= 0)
    [14..16] path_len    : u16 (1..=48)
    [16..64] path        : 48-byte zero-padded POSIX relative path
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ASSETS_DIR = ROOT / "assets"
DEFAULT_USER_DIR = ROOT / "user"
L1_HELLO_ASSET_PATH = "bin/hello_l1.elf"
ELF64_MAX_BYTES = 1024

FMXOSIM_MAGIC = b"FMXOSIM\x00"
LEGACY_FMXPKG_MAGIC = b"FMXPKG1\x00"
FMXPKG_VERSION = 1
FMXPKG_HEADER_SIZE = 32
FMXPKG_TOC_ENTRY_SIZE = 64
FMXPKG_PATH_MAX = 48
FMXPKG_MAX_ENTRIES = 256
FMXPKG_ALIGN = 8
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_HEADER_STRUCT = struct.Struct("<8sHHIIIII")
_TOC_ENTRY_STRUCT = struct.Struct("<IIIHH48s")

# Extracted portable font binary headers (little-endian, 8-byte aligned):
# - 16x16 1-bit CJK bitmap table (zh16.bin):
#     Header (16 bytes): magic=b"FMXZH16\x00" + glyph_count:u32 + glyph_stride:u32 (=36)
#     Records (36 bytes each, sorted by codepoint): codepoint:u32 + rows:16*u16
FMXFONT_ZH16_MAGIC = b"FMXZH16\x00"
# - 4-bit grayscale anti-aliased font atlas (aa_noto_cjk15.bin):
#     Header (24 bytes): magic=b"FMXAAFT\x00" + glyph_count:u32 + pixel_bytes:u32
#                        + font_size:u16 + line_height:u16 + baseline:u16 + reserved:u16
#     Records (16 bytes each, sorted by codepoint):
#       codepoint:u32 + data_off:u32 + w:u8 + h:u8 + xoff:i8 + yoff:i8 + advance:u8 + pad[3]
#     Payload: packed 4-bit alpha nibbles (pixel_bytes)
FMXFONT_AA_MAGIC = b"FMXAAFT\x00"
FMXFONT_AA_HEADER_STRUCT = struct.Struct("<8sIIHHHH")
FMXFONT_AA_GLYPH_STRUCT = struct.Struct("<IIBBbbB3x")

_ZH16_ROW_RE = re.compile(
    r"\{\s*0x([0-9A-Fa-f]+)[Uu]?\s*,\s*\{([^}]+)\}\s*\}",
)
_HEX_OR_DEC_RE = re.compile(r"0x[0-9A-Fa-f]+|\d+")
_UINT8_ARRAY_RE = re.compile(
    r"(?:static\s+)?const\s+uint8_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[[^\]]*\]\s*=\s*\{([^;]+)\}\s*;",
    re.DOTALL,
)
_AA_GLYPH_7_RE = re.compile(
    r"\{\s*0x([0-9A-Fa-f]+)[Uu]?\s*,"
    r"\s*(\d+)[Uu]?\s*,"
    r"\s*(\d+)[Uu]?\s*,\s*(\d+)[Uu]?\s*,"
    r"\s*(-?\d+)\s*,\s*(-?\d+)\s*,"
    r"\s*(\d+)[Uu]?\s*\}",
)
_AA_GLYPH_6_RE = re.compile(
    r"\{\s*0x([0-9A-Fa-f]+)[Uu]?\s*,"
    r"\s*(-?\d+)[Uu]?\s*,\s*(-?\d+)[Uu]?\s*,\s*(-?\d+)[Uu]?\s*,"
    r"\s*(-?\d+)[Uu]?\s*,\s*(-?\d+)[Uu]?\s*\}",
)


@dataclass(frozen=True)
class FmxPkgEntryInfo:
    index: int
    path: str
    data_offset: int
    data_size: int
    entry_crc32: int
    entry_flags: int


def align_up(value: int, alignment: int = FMXPKG_ALIGN) -> int:
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def ieee_crc32(data: bytes | bytearray | memoryview) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def compute_package_sha256(data: bytes | bytearray | memoryview) -> str:
    """Return the lowercase 64-hex SHA-256 digest of a packed FMXOSIM container."""
    return hashlib.sha256(data).hexdigest()


def _normalize_sha256_hex(raw_digest: str) -> str:
    cleaned = raw_digest.strip().lower()
    if not _SHA256_HEX_RE.match(cleaned):
        raise ValueError(f"Expected 64-character hex SHA-256 digest, got {raw_digest!r}")
    return cleaned


def normalize_asset_path(raw_path: str) -> bytes:
    """Validate and normalize a confined POSIX relative asset path."""
    if "\\" in raw_path:
        raise ValueError(f"Asset path must use POSIX '/' separators, got {raw_path!r}")
    if not raw_path or raw_path.startswith("/") or raw_path.endswith("/"):
        raise ValueError(
            f"Asset path must be non-empty relative path without leading/trailing '/': {raw_path!r}"
        )
    segments = raw_path.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            raise ValueError(
                f"Asset path contains forbidden traversal or empty segment: {raw_path!r}"
            )
    encoded = raw_path.encode("utf-8")
    if len(encoded) > FMXPKG_PATH_MAX:
        raise ValueError(
            f"Asset path exceeds {FMXPKG_PATH_MAX} bytes ({len(encoded)}): {raw_path!r}"
        )
    for b in encoded:
        if b < 32 or b == 0x7F:
            raise ValueError(f"Asset path contains control byte {b:#x}: {raw_path!r}")
    return encoded


def pack_aa_font_binary(
    glyphs: Iterable[tuple[int, int, int, int, int, int, int]],
    pixel_blob: bytes,
    *,
    font_size: int = 15,
    line_height: int = 18,
    baseline: int = 14,
) -> bytes:
    """Serialize 4-bit AA font descriptors + pixel atlas into 8-byte aligned FMXAAFT binary."""
    sorted_glyphs = sorted(glyphs, key=lambda item: item[0])
    seen_cps: set[int] = set()
    for cp, data_off, w, h, _xoff, _yoff, _advance in sorted_glyphs:
        if not (0 <= cp <= 0xFFFFFFFF):
            raise ValueError(f"AA font glyph codepoint out of u32 range: {cp}")
        if cp in seen_cps:
            raise ValueError(f"Duplicate AA font glyph codepoint: {cp:#x}")
        seen_cps.add(cp)
        if not (0 <= data_off <= 0xFFFFFFFF):
            raise ValueError(f"AA font glyph {cp:#x} data_off out of u32 range: {data_off}")
        if not (0 <= w <= 255) or not (0 <= h <= 255):
            raise ValueError(f"AA font glyph {cp:#x} dimensions out of u8 range: {w}x{h}")
        needed_bytes = (w * h + 1) // 2
        if data_off + needed_bytes > len(pixel_blob):
            raise ValueError(
                f"AA font glyph {cp:#x} pixel slice [{data_off}, {data_off + needed_bytes}) "
                f"exceeds pixel_blob length {len(pixel_blob)}"
            )
    out = bytearray()
    out.extend(
        FMXFONT_AA_HEADER_STRUCT.pack(
            FMXFONT_AA_MAGIC,
            len(sorted_glyphs),
            len(pixel_blob),
            font_size,
            line_height,
            baseline,
            0,
        )
    )
    for cp, data_off, w, h, xoff, yoff, advance in sorted_glyphs:
        out.extend(FMXFONT_AA_GLYPH_STRUCT.pack(cp, data_off, w, h, xoff, yoff, advance))
    out.extend(pixel_blob)
    return bytes(out)


def _extract_define_int(text: str, name: str, default: int) -> int:
    m = re.search(rf"#define\s+{re.escape(name)}\s+(\d+)[Uu]?", text)
    return int(m.group(1)) if m else default


def extract_c_font_header(header_path: Path) -> bytes:
    """Extract portable little-endian binary asset data from a C font/encoding header."""
    text = header_path.read_text(encoding="utf-8")

    # Format 1: ZhGlyph16 (codepoint + 16 x uint16_t rows)
    zh_matches = _ZH16_ROW_RE.findall(text)
    if zh_matches:
        glyphs: list[tuple[int, list[int]]] = []
        for cp_hex, rows_str in zh_matches:
            cp = int(cp_hex, 16)
            vals = [int(tok, 0) for tok in _HEX_OR_DEC_RE.findall(rows_str)]
            if len(vals) == 16 and all(0 <= v <= 0xFFFF for v in vals):
                glyphs.append((cp, vals))
        if glyphs:
            glyphs.sort(key=lambda item: item[0])
            out = bytearray()
            out.extend(struct.pack("<8sII", FMXFONT_ZH16_MAGIC, len(glyphs), 36))
            for cp, rows in glyphs:
                out.extend(struct.pack("<I16H", cp, *rows))
            return bytes(out)

    byte_arrays: list[tuple[str, bytes]] = []
    for name, body in _UINT8_ARRAY_RE.findall(text):
        clean = re.sub(r"/\*.*?\*/", " ", body, flags=re.DOTALL)
        clean = re.sub(r"//[^\n]*", " ", clean)
        raw_vals = [int(tok, 0) for tok in _HEX_OR_DEC_RE.findall(clean)]
        if raw_vals and all(0 <= v <= 0xFF for v in raw_vals):
            byte_arrays.append((name, bytes(raw_vals)))

    aa7 = _AA_GLYPH_7_RE.findall(text)
    if aa7 and byte_arrays:
        bitmap_blob = b"".join(arr for _, arr in byte_arrays)
        parsed7 = [
            (
                int(cp, 16),
                int(data_off),
                int(w),
                int(h),
                int(xoff),
                int(yoff),
                int(adv),
            )
            for cp, data_off, w, h, xoff, yoff, adv in aa7
        ]
        return pack_aa_font_binary(
            parsed7,
            bitmap_blob,
            font_size=_extract_define_int(text, "FERMIX_AA_FONT_SIZE", 15),
            line_height=_extract_define_int(text, "FERMIX_AA_FONT_HEIGHT", 18),
            baseline=_extract_define_int(text, "FERMIX_AA_FONT_BASELINE", 14),
        )

    aa6 = _AA_GLYPH_6_RE.findall(text)
    if aa6 and byte_arrays:
        descs = sorted(
            (
                (int(cp, 16), int(f1), int(f2), int(f3), int(f4), int(f5))
                for cp, f1, f2, f3, f4, f5 in aa6
            ),
            key=lambda item: item[0],
        )
        bitmap_blob = b"".join(arr for _, arr in byte_arrays)
        out = bytearray()
        out.extend(struct.pack("<8sII", FMXFONT_AA_MAGIC, len(descs), len(bitmap_blob)))
        for cp, f1, f2, f3, f4, f5 in descs:
            out.extend(struct.pack("<IhhhhI", cp, f1, f2, f3, f4, f5 & 0xFFFFFFFF))
        out.extend(bitmap_blob)
        return bytes(out)

    if byte_arrays:
        return b"".join(arr for _, arr in byte_arrays)

    raise ValueError(f"Could not extract any supported font/encoding table from {header_path}")


def pack_entries(entries: Mapping[str, bytes] | Iterable[tuple[str, bytes]]) -> bytes:
    """Pack `(rel_path, payload_bytes)` pairs into a deterministic FMXPKG v1 binary."""
    items = list(entries.items()) if isinstance(entries, Mapping) else list(entries)

    normalized: list[tuple[bytes, bytes]] = []
    seen: set[bytes] = set()
    for rel_path, payload in items:
        path_bytes = normalize_asset_path(rel_path)
        if path_bytes in seen:
            raise ValueError(f"Duplicate asset path in FMXPKG: {rel_path!r}")
        seen.add(path_bytes)
        normalized.append((path_bytes, bytes(payload)))

    if len(normalized) > FMXPKG_MAX_ENTRIES:
        raise ValueError(
            f"FMXPKG v1 supports at most {FMXPKG_MAX_ENTRIES} entries, got {len(normalized)}"
        )

    normalized.sort(key=lambda pair: pair[0])

    entry_count = len(normalized)
    toc_offset = FMXPKG_HEADER_SIZE
    data_offset = toc_offset + entry_count * FMXPKG_TOC_ENTRY_SIZE

    toc_buf = bytearray()
    payload_buf = bytearray()
    cur_offset = data_offset

    for path_bytes, payload in normalized:
        assert cur_offset % FMXPKG_ALIGN == 0
        entry_crc = ieee_crc32(payload)
        padded_path = path_bytes.ljust(FMXPKG_PATH_MAX, b"\x00")
        toc_buf.extend(
            _TOC_ENTRY_STRUCT.pack(
                cur_offset,
                len(payload),
                entry_crc,
                0,
                len(path_bytes),
                padded_path,
            )
        )
        payload_buf.extend(payload)
        padded_len = align_up(len(payload), FMXPKG_ALIGN)
        pad_bytes = padded_len - len(payload)
        if pad_bytes:
            payload_buf.extend(b"\x00" * pad_bytes)
        cur_offset += padded_len

    total_size = data_offset + len(payload_buf)
    assert total_size % FMXPKG_ALIGN == 0

    header_prefix = struct.pack(
        "<8sHHIIII",
        FMXOSIM_MAGIC,
        FMXPKG_VERSION,
        0,
        entry_count,
        toc_offset,
        data_offset,
        total_size,
    )
    assert len(header_prefix) == 28

    body = bytes(toc_buf) + bytes(payload_buf)
    pkg_crc = zlib.crc32(body, zlib.crc32(header_prefix)) & 0xFFFFFFFF

    return header_prefix + struct.pack("<I", pkg_crc) + body


def verify_package_bytes(
    data: bytes, *, expected_sha256: str | None = None
) -> list[FmxPkgEntryInfo]:
    """Validate an FMXOSIM v1 binary buffer and return verified TOC metadata."""
    if len(data) < FMXPKG_HEADER_SIZE:
        raise ValueError(f"Truncated FMXOSIM header: {len(data)} < {FMXPKG_HEADER_SIZE}")

    magic, version, flags, entry_count, toc_offset, data_offset, total_size, expected_crc = (
        _HEADER_STRUCT.unpack_from(data, 0)
    )
    if magic == LEGACY_FMXPKG_MAGIC:
        raise ValueError(
            "Invalid FMXOSIM magic: legacy FMXPKG1\\0 container rejected (domain separation)"
        )
    if magic != FMXOSIM_MAGIC:
        raise ValueError(f"Invalid FMXOSIM magic: {magic!r} != {FMXOSIM_MAGIC!r}")
    if version != FMXPKG_VERSION:
        raise ValueError(f"Unsupported FMXOSIM version: {version}")
    if flags != 0:
        raise ValueError(f"Unsupported FMXOSIM flags: {flags:#x}")
    if entry_count > FMXPKG_MAX_ENTRIES:
        raise ValueError(f"FMXOSIM entry_count {entry_count} exceeds max {FMXPKG_MAX_ENTRIES}")

    expected_data_offset = toc_offset + entry_count * FMXPKG_TOC_ENTRY_SIZE
    if toc_offset != FMXPKG_HEADER_SIZE or data_offset != expected_data_offset:
        raise ValueError(
            f"Invalid FMXOSIM layout: toc_offset={toc_offset} data_offset={data_offset} "
            f"(expected {expected_data_offset})"
        )
    if total_size % FMXPKG_ALIGN != 0:
        raise ValueError(f"FMXOSIM total_size {total_size} is not {FMXPKG_ALIGN}-byte aligned")
    if total_size < data_offset:
        raise ValueError(f"Invalid FMXOSIM total_size {total_size} < data_offset {data_offset}")
    if total_size > len(data):
        raise ValueError(f"Truncated FMXOSIM package: declared {total_size} > actual {len(data)}")
    if total_size < len(data):
        raise ValueError(
            f"Trailing unauthenticated bytes in FMXOSIM: declared {total_size} < actual {len(data)}"
        )

    if expected_sha256 is not None:
        want = _normalize_sha256_hex(expected_sha256)
        got = compute_package_sha256(data[:total_size])
        if not hmac.compare_digest(got, want):
            raise ValueError(f"FMXOSIM SHA-256 mismatch: got {got}, expected {want}")

    calc_crc = zlib.crc32(data[FMXPKG_HEADER_SIZE:total_size], zlib.crc32(data[:28])) & 0xFFFFFFFF
    if calc_crc != expected_crc:
        raise ValueError(
            f"FMXOSIM whole-package CRC-32 mismatch: got {calc_crc:#010x}, "
            f"expected {expected_crc:#010x}"
        )

    parsed_toc: list[tuple[int, str, int, int, int, int]] = []
    prev_path_bytes: bytes | None = None
    for idx in range(entry_count):
        off = toc_offset + idx * FMXPKG_TOC_ENTRY_SIZE
        e_off, e_size, e_crc, e_flags, path_len, raw_path = _TOC_ENTRY_STRUCT.unpack_from(data, off)
        if e_flags != 0:
            raise ValueError(f"TOC[{idx}] has unsupported flags {e_flags:#x}")
        if e_off % FMXPKG_ALIGN != 0:
            raise ValueError(f"TOC[{idx}] data_offset {e_off} is not {FMXPKG_ALIGN}-byte aligned")
        if path_len == 0 or path_len > FMXPKG_PATH_MAX:
            raise ValueError(f"TOC[{idx}] invalid path_len {path_len}")
        if any(b != 0 for b in raw_path[path_len:]):
            raise ValueError(f"TOC[{idx}] non-zero padding in path field")
        path_bytes = raw_path[:path_len]
        path_str = path_bytes.decode("utf-8")
        normalize_asset_path(path_str)

        if prev_path_bytes is not None and path_bytes <= prev_path_bytes:
            raise ValueError(f"TOC[{idx}] is not strictly sorted: {path_str!r}")
        prev_path_bytes = path_bytes
        parsed_toc.append((idx, path_str, e_off, e_size, e_crc, e_flags))

    entries: list[FmxPkgEntryInfo] = []
    expected_offset = data_offset
    for idx, path_str, e_off, e_size, e_crc, e_flags in parsed_toc:
        if e_off < data_offset or e_off + e_size > total_size:
            raise ValueError(
                f"TOC[{idx}] payload [{e_off}, {e_off + e_size}) out of bounds "
                f"[{data_offset}, {total_size})"
            )
        if e_off != expected_offset:
            raise ValueError(
                f"TOC[{idx}] ({path_str!r}) non-sequential or overlapping data_offset {e_off} "
                f"(expected {expected_offset})"
            )
        padded_end = expected_offset + align_up(e_size, FMXPKG_ALIGN)
        if padded_end > total_size:
            raise ValueError(
                f"TOC[{idx}] payload [{e_off}, {padded_end}) out of bounds "
                f"[{data_offset}, {total_size})"
            )
        if any(b != 0 for b in data[e_off + e_size : padded_end]):
            raise ValueError(f"TOC[{idx}] ({path_str!r}) non-zero alignment padding bytes")
        expected_offset = padded_end

        payload = data[e_off : e_off + e_size]
        actual_entry_crc = ieee_crc32(payload)
        if actual_entry_crc != e_crc:
            raise ValueError(
                f"TOC[{idx}] ({path_str!r}) CRC-32 mismatch: "
                f"got {actual_entry_crc:#010x}, expected {e_crc:#010x}"
            )

        entries.append(
            FmxPkgEntryInfo(
                index=idx,
                path=path_str,
                data_offset=e_off,
                data_size=e_size,
                entry_crc32=e_crc,
                entry_flags=e_flags,
            )
        )
    if expected_offset != total_size:
        raise ValueError(
            f"FMXPKG total_size {total_size} does not match packed payload end {expected_offset}"
        )
    return entries


def read_entry_bytes(data: bytes, path: str) -> bytes:
    """Lookup a single entry via O(log N) binary search over the verified TOC."""
    target = normalize_asset_path(path)
    entries = verify_package_bytes(data)
    lo = 0
    hi = len(entries)
    while lo < hi:
        mid = lo + ((hi - lo) >> 1)
        mid_bytes = entries[mid].path.encode("utf-8")
        if mid_bytes == target:
            e = entries[mid]
            return data[e.data_offset : e.data_offset + e.data_size]
        if mid_bytes < target:
            lo = mid + 1
        else:
            hi = mid
    raise KeyError(f"Entry not found in FMXPKG: {path!r}")


def pack_directory(input_dir: Path, output_path: Path) -> bytes:
    """Walk `input_dir` deterministically and write an FMXPKG v1 binary to `output_path`."""
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    entries: dict[str, bytes] = {}
    for file_path in sorted(p for p in input_dir.rglob("*") if p.is_file()):
        rel = file_path.relative_to(input_dir).as_posix()
        entries[rel] = file_path.read_bytes()
    blob = pack_entries(entries)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(blob)
    return blob


def validate_static_elf64_wx(data: bytes) -> dict[str, int]:
    """Validate a static x86_64 ELF64 binary against Fermix OS L1 W^X and user VA bounds."""
    if len(data) < 64 or len(data) > ELF64_MAX_BYTES:
        raise ValueError(f"ELF64 size {len(data)} outside [64, {ELF64_MAX_BYTES}]")
    if data[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF magic")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("Expected ELF64 little-endian v1")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type not in (2, 3) or e_machine != 62:
        raise ValueError(f"Expected ET_EXEC/ET_DYN x86_64, got type={e_type} machine={e_machine}")
    e_version = struct.unpack_from("<I", data, 20)[0]
    if e_version != 1:
        raise ValueError(f"Expected ELF64 e_version=1, got {e_version}")
    e_entry, e_phoff = struct.unpack_from("<QQ", data, 24)
    e_ehsize = struct.unpack_from("<H", data, 52)[0]
    if e_ehsize != 64:
        raise ValueError(f"Expected ELF64 e_ehsize=64, got {e_ehsize}")
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize != 56 or e_phnum == 0 or e_phnum > 4:
        raise ValueError(f"Invalid PHDR metadata: entsize={e_phentsize} phnum={e_phnum}")
    if e_phoff < 64 or e_phoff + e_phnum * 56 > len(data):
        raise ValueError("PHDR table out of bounds")

    load_count = 0
    entry_in_exec = False
    seen_ranges: list[tuple[int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * 56
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type != 1:  # PT_LOAD
            continue
        if (p_flags & 2) and (p_flags & 1):  # PF_W | PF_X
            raise ValueError(f"W^X violation in PT_LOAD[{i}]: p_flags={p_flags:#x}")
        if p_filesz > p_memsz or p_memsz == 0 or p_memsz > 65536:
            raise ValueError(f"Invalid PT_LOAD[{i}] sizes: filesz={p_filesz} memsz={p_memsz}")
        if p_offset + p_filesz > len(data):
            raise ValueError(f"PT_LOAD[{i}] file slice out of bounds")
        if (p_vaddr & 0xFFF) != 0 or p_vaddr < 0x1000 or p_vaddr + p_memsz > 0x00007FFFFFFFE000:
            raise ValueError(f"PT_LOAD[{i}] invalid canonical user VA {p_vaddr:#x}")
        if p_align not in (0, 1):
            if p_align <= 0 or (p_align & (p_align - 1)) != 0:
                raise ValueError(f"PT_LOAD[{i}] p_align={p_align:#x} is not a power of 2")
            if (p_vaddr % p_align) != (p_offset % p_align):
                raise ValueError(
                    f"PT_LOAD[{i}] misaligned for p_align={p_align:#x}: "
                    f"vaddr={p_vaddr:#x} offset={p_offset:#x}"
                )
        page_start = p_vaddr & ~0xFFF
        page_end = (p_vaddr + p_memsz + 0xFFF) & ~0xFFF
        for prev_start, prev_end in seen_ranges:
            if page_start < prev_end and prev_start < page_end:
                raise ValueError(
                    f"PT_LOAD[{i}] W^X overlap: page range [{page_start:#x}, {page_end:#x}) "
                    f"overlaps [{prev_start:#x}, {prev_end:#x})"
                )
        seen_ranges.append((page_start, page_end))
        if p_vaddr <= e_entry < p_vaddr + p_memsz and (p_flags & 1):
            entry_in_exec = True
        load_count += 1

    if load_count == 0 or not entry_in_exec:
        raise ValueError("ELF64 has no executable PT_LOAD segment containing e_entry")
    return {"e_type": e_type, "e_entry": e_entry, "load_count": load_count, "size": len(data)}


def build_l1_hello_elf(
    output_path: Path | None = None,
    *,
    cc: str | None = None,
    user_dir: Path = DEFAULT_USER_DIR,
) -> bytes:
    """Compile `user/hello_l1.S` into a real static W^X x86_64 ELF64 userland binary."""
    src_asm = user_dir / "hello_l1.S"
    linker_ld = user_dir / "hello_l1.ld"
    if not src_asm.is_file() or not linker_ld.is_file():
        raise FileNotFoundError(f"Missing L1 userland sources in {user_dir}")

    compiler = cc or shutil.which("gcc")
    if not compiler:
        raise RuntimeError("`gcc` is required to build static ELF64 userland binary hello_l1.elf")

    with tempfile.TemporaryDirectory(prefix="fermix-l1-elf-") as td:
        out_elf = Path(td) / "hello_l1.elf"
        cmd = [
            compiler,
            "-m64",
            "-nostdlib",
            "-static",
            "-fno-pie",
            "-no-pie",
            "-Wl,--build-id=none",
            "-Wl,-z,max-page-size=0x1000",
            "-Wl,-T",
            str(linker_ld),
            "-s",
            str(src_asm),
            "-o",
            str(out_elf),
        ]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to compile {src_asm} ({res.returncode}):\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        elf_bytes = out_elf.read_bytes()

    validate_static_elf64_wx(elf_bytes)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(elf_bytes)
    return elf_bytes


def _put_unique_entry(entries: dict[str, bytes], rel_path: str, payload: bytes) -> None:
    norm_path = normalize_asset_path(rel_path).decode("utf-8")
    if norm_path in entries:
        raise ValueError(f"Duplicate asset path in FMXPKG: {norm_path!r}")
    entries[norm_path] = payload


def build_core_fmxpkg(
    output_path: Path,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
    *,
    include_user_bins: bool = True,
    extra_entries: Mapping[str, bytes] | None = None,
    cc: str | None = None,
) -> bytes:
    """Pack canonical `assets/` (+ L1 userland ELF64) into `core.fmxpkg` and verify CRC-32."""
    if not assets_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {assets_dir}")
    entries: dict[str, bytes] = {}
    for file_path in sorted(fp for fp in assets_dir.rglob("*") if fp.is_file()):
        rel = file_path.relative_to(assets_dir).as_posix()
        _put_unique_entry(entries, rel, file_path.read_bytes())
    if include_user_bins and (DEFAULT_USER_DIR / "hello_l1.S").is_file():
        _put_unique_entry(entries, L1_HELLO_ASSET_PATH, build_l1_hello_elf(cc=cc))
    if extra_entries:
        for rel, payload in extra_entries.items():
            _put_unique_entry(entries, rel, bytes(payload))
    blob = pack_entries(entries)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(blob)
    verify_package_bytes(blob)
    return blob


def _parse_mapping_arg(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        raise ValueError(f"Expected <asset_rel_path>=<host_file_path>, got {spec!r}")
    rel, host = spec.split("=", 1)
    return rel.strip(), Path(host.strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pack or verify arch-independent FMXOSIM v1 bare-metal asset containers."
    )
    parser.add_argument("--input", type=Path, default=None, help="Input directory tree to bundle.")
    parser.add_argument(
        "--file",
        action="append",
        default=[],
        metavar="RELPATH=HOSTPATH",
        help="Add an individual file at RELPATH inside the FMXOSIM container.",
    )
    parser.add_argument(
        "--extract-c-font",
        action="append",
        default=[],
        metavar="RELPATH=HEADER.H",
        help="Extract a C font/encoding header (e.g. font_zh16.h, aa_font.h) into RELPATH.",
    )
    parser.add_argument("--output", type=Path, default=None, help="Output .fmxpkg file path.")
    parser.add_argument(
        "--write-sha256",
        type=Path,
        default=None,
        help="Write detached SHA-256 sidecar digest for the packed FMXOSIM container.",
    )
    parser.add_argument(
        "--expected-sha256",
        type=str,
        default=None,
        help="Expected 64-hex SHA-256 digest (or path to sidecar file) during --verify.",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        default=None,
        help=(
            "Verify an existing FMXOSIM file "
            "(magic, 8B alignment, sorted TOC, CRC-32, optional SHA-256)."
        ),
    )
    args = parser.parse_args(argv)

    try:
        if args.verify is not None:
            raw = args.verify.read_bytes()
            expected_digest: str | None = None
            if args.expected_sha256 is not None:
                candidate = Path(args.expected_sha256)
                if candidate.is_file():
                    parts = candidate.read_text(encoding="utf-8").split()
                    if not parts:
                        raise ValueError(f"Empty SHA-256 file: {candidate}")
                    expected_digest = parts[0]
                else:
                    expected_digest = args.expected_sha256
            entries = verify_package_bytes(raw, expected_sha256=expected_digest)
            actual_sha256 = compute_package_sha256(raw)
            print(
                f"[pack_fmxpkg] VERIFY OK: {args.verify} "
                f"({len(raw)} bytes, {len(entries)} entries, sha256={actual_sha256})"
            )
            for e in entries:
                print(
                    f"  [{e.index}] {e.path} | off={e.data_offset} (aligned) "
                    f"len={e.data_size} crc32={e.entry_crc32:#010x}"
                )
            return 0

        if args.output is None:
            parser.error("--output is required unless --verify is specified")

        collected: dict[str, bytes] = {}
        if args.input is not None:
            if not args.input.is_dir():
                raise FileNotFoundError(f"Input directory not found: {args.input}")
            for file_path in sorted(p for p in args.input.rglob("*") if p.is_file()):
                rel = file_path.relative_to(args.input).as_posix()
                _put_unique_entry(collected, rel, file_path.read_bytes())

        for spec in args.file:
            rel, host = _parse_mapping_arg(spec)
            _put_unique_entry(collected, rel, host.read_bytes())

        for spec in args.extract_c_font:
            rel, host = _parse_mapping_arg(spec)
            _put_unique_entry(collected, rel, extract_c_font_header(host))

        blob = pack_entries(collected)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(blob)
        entries = verify_package_bytes(blob)
        digest = compute_package_sha256(blob)
        if args.write_sha256 is not None:
            args.write_sha256.parent.mkdir(parents=True, exist_ok=True)
            args.write_sha256.write_text(f"{digest}  {args.output.name}\n", encoding="utf-8")
        print(
            f"[pack_fmxpkg] PACKED {args.output}: "
            f"{len(blob)} bytes, {len(entries)} entries "
            f"(FMXOSIM, 8-byte aligned, IEEE CRC-32 verified, sha256={digest})"
        )
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"[pack_fmxpkg] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
