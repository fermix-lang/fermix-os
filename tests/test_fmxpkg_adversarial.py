"""Deterministic adversarial fuzz tests for FMXOSIM v1 and font asset packers.

All corpora are generated in-memory/tempdir deterministically; no QEMU, KVM, or
external toolchain binaries are required.
"""

from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import gen_aa_font  # noqa: E402
import pack_fmxpkg as fmxpkg  # noqa: E402

HEADER_STRUCT = fmxpkg._HEADER_STRUCT
TOC_ENTRY_STRUCT = fmxpkg._TOC_ENTRY_STRUCT
TOC_BASE = fmxpkg.FMXPKG_HEADER_SIZE
TOC_STRIDE = fmxpkg.FMXPKG_TOC_ENTRY_SIZE


def _refresh_package_crc(pkg: bytearray) -> None:
    total_size = struct.unpack_from("<I", pkg, 24)[0]
    prefix_crc = zlib.crc32(bytes(pkg[:28]))
    body_crc = zlib.crc32(bytes(pkg[TOC_BASE:total_size]), prefix_crc)
    struct.pack_into("<I", pkg, 28, body_crc & 0xFFFFFFFF)


def _toc_offset(index: int) -> int:
    return TOC_BASE + index * TOC_STRIDE


def _replace_toc_path(pkg: bytearray, index: int, path_bytes: bytes) -> None:
    base = _toc_offset(index)
    padded = path_bytes.ljust(fmxpkg.FMXPKG_PATH_MAX, b"\x00")
    struct.pack_into("<H", pkg, base + 14, len(path_bytes))
    pkg[base + 16 : base + 64] = padded


class FmxPkgAdversarialTests(unittest.TestCase):
    def test_every_single_bit_flip_is_rejected(self) -> None:
        pkg = bytearray(fmxpkg.pack_entries({"a.bin": b"hello"}))
        total_bits = len(pkg) * 8
        for bit_index in range(total_bits):
            mutated = bytearray(pkg)
            byte_index = bit_index // 8
            mutated[byte_index] ^= 1 << (bit_index % 8)
            with self.assertRaises(
                ValueError,
                msg=f"bit flip at byte={byte_index} bit={bit_index % 8} was accepted",
            ):
                fmxpkg.verify_package_bytes(bytes(mutated))

    def test_header_magic_version_flags_and_layout_tampering(self) -> None:
        original = bytearray(fmxpkg.pack_entries({"a.bin": b"12345678"}))
        entries = fmxpkg.verify_package_bytes(bytes(original))
        data_offset = entries[0].data_offset
        total_size = len(original)

        for magic_index in range(8):
            mutated = bytearray(original)
            mutated[magic_index] ^= 0x01
            with self.assertRaisesRegex(ValueError, "Invalid FMXOSIM magic"):
                fmxpkg.verify_package_bytes(bytes(mutated))

        for bad_version in (0, 2, 0xFFFF):
            mutated = bytearray(original)
            struct.pack_into("<H", mutated, 8, bad_version)
            with self.assertRaisesRegex(ValueError, "Unsupported FMXOSIM version"):
                fmxpkg.verify_package_bytes(bytes(mutated))

        for bad_flags in (1, 0x8000):
            mutated = bytearray(original)
            struct.pack_into("<H", mutated, 10, bad_flags)
            with self.assertRaisesRegex(ValueError, "Unsupported FMXOSIM flags"):
                fmxpkg.verify_package_bytes(bytes(mutated))

        mutated = bytearray(original)
        struct.pack_into("<I", mutated, 12, fmxpkg.FMXPKG_MAX_ENTRIES + 1)
        with self.assertRaisesRegex(ValueError, "exceeds max"):
            fmxpkg.verify_package_bytes(bytes(mutated))

        mutated = bytearray(original)
        struct.pack_into("<I", mutated, 16, TOC_BASE + 8)
        with self.assertRaisesRegex(ValueError, "Invalid FMXOSIM layout"):
            fmxpkg.verify_package_bytes(bytes(mutated))

        mutated = bytearray(original)
        struct.pack_into("<I", mutated, 20, data_offset + 8)
        with self.assertRaisesRegex(ValueError, "Invalid FMXOSIM layout"):
            fmxpkg.verify_package_bytes(bytes(mutated))

        mutated = bytearray(original)
        struct.pack_into("<I", mutated, 24, total_size + 1)
        with self.assertRaisesRegex(ValueError, "8-byte aligned"):
            fmxpkg.verify_package_bytes(bytes(mutated))

        mutated = bytearray(original)
        struct.pack_into("<I", mutated, 24, TOC_BASE - 8)
        with self.assertRaisesRegex(ValueError, "Invalid FMXOSIM total_size"):
            fmxpkg.verify_package_bytes(bytes(mutated))

        mutated = bytearray(original)
        struct.pack_into("<I", mutated, 24, total_size + fmxpkg.FMXPKG_ALIGN)
        with self.assertRaisesRegex(ValueError, "Truncated FMXOSIM package"):
            fmxpkg.verify_package_bytes(bytes(mutated))

    def test_cross_loading_legacy_fmxpkg1_payloads_fails_closed(self) -> None:
        base = bytearray(fmxpkg.pack_entries({"a.bin": b"12345678"}))
        base[0:8] = fmxpkg.LEGACY_FMXPKG_MAGIC
        _refresh_package_crc(base)
        with self.assertRaisesRegex(ValueError, r"legacy FMXPKG1\\0 container rejected"):
            fmxpkg.verify_package_bytes(bytes(base))

        managed_hdr = bytearray(40)
        managed_hdr[0:8] = fmxpkg.LEGACY_FMXPKG_MAGIC
        struct.pack_into("<HHIIIIII", managed_hdr, 8, 1, 0, 0, 0, 40, 0, 0, 0)
        with self.assertRaisesRegex(ValueError, r"legacy FMXPKG1\\0 container rejected"):
            fmxpkg.verify_package_bytes(bytes(managed_hdr))

    def test_every_truncated_prefix_is_rejected(self) -> None:
        pkg = fmxpkg.pack_entries({"a.bin": b"hello", "b.bin": b"world!!"})
        with self.assertRaisesRegex(ValueError, "Truncated FMXOSIM header"):
            fmxpkg.verify_package_bytes(b"")
        for length in range(len(pkg)):
            with self.assertRaises(
                ValueError, msg=f"truncated prefix length {length} was accepted"
            ):
                fmxpkg.verify_package_bytes(pkg[:length])

    def test_whole_package_crc_and_per_entry_crc_defenses(self) -> None:
        pkg = bytearray(fmxpkg.pack_entries({"a.bin": b"payload-a"}))
        data_offset = fmxpkg.verify_package_bytes(bytes(pkg))[0].data_offset

        payload_flip = bytearray(pkg)
        payload_flip[data_offset] ^= 0x80
        with self.assertRaisesRegex(ValueError, "whole-package CRC-32 mismatch"):
            fmxpkg.verify_package_bytes(bytes(payload_flip))

        # Recomputing only the header CRC must not hide a corrupted entry payload.
        entry_crc_mismatch = bytearray(pkg)
        entry_crc_mismatch[data_offset] ^= 0x80
        _refresh_package_crc(entry_crc_mismatch)
        with self.assertRaisesRegex(ValueError, r"TOC\[0\].*CRC-32 mismatch"):
            fmxpkg.verify_package_bytes(bytes(entry_crc_mismatch))

        entry_crc_flip = bytearray(pkg)
        struct.pack_into("<I", entry_crc_flip, _toc_offset(0) + 8, 0xDEADBEEF)
        _refresh_package_crc(entry_crc_flip)
        with self.assertRaisesRegex(ValueError, r"TOC\[0\].*CRC-32 mismatch"):
            fmxpkg.verify_package_bytes(bytes(entry_crc_flip))

    def test_toc_unsorted_duplicate_alignment_bounds_and_flags(self) -> None:
        pkg = bytearray(
            fmxpkg.pack_entries(
                {
                    "a.bin": b"AAAA",
                    "b.bin": b"BBBBBBBB",
                    "c.bin": b"CC",
                }
            )
        )
        total_size = len(pkg)
        data_offset = fmxpkg.verify_package_bytes(bytes(pkg))[0].data_offset

        swapped = bytearray(pkg)
        entry0 = bytes(swapped[_toc_offset(0) : _toc_offset(1)])
        entry1 = bytes(swapped[_toc_offset(1) : _toc_offset(2)])
        swapped[_toc_offset(0) : _toc_offset(1)] = entry1
        swapped[_toc_offset(1) : _toc_offset(2)] = entry0
        _refresh_package_crc(swapped)
        with self.assertRaisesRegex(ValueError, "strictly sorted"):
            fmxpkg.verify_package_bytes(bytes(swapped))

        duplicated = bytearray(pkg)
        duplicated[_toc_offset(1) : _toc_offset(2)] = bytes(
            duplicated[_toc_offset(0) : _toc_offset(1)]
        )
        _refresh_package_crc(duplicated)
        with self.assertRaisesRegex(ValueError, "strictly sorted"):
            fmxpkg.verify_package_bytes(bytes(duplicated))
        with self.assertRaisesRegex(ValueError, "Duplicate asset path"):
            fmxpkg.pack_entries([("a.bin", b"1"), ("a.bin", b"2")])

        unaligned = bytearray(pkg)
        struct.pack_into("<I", unaligned, _toc_offset(0), data_offset + 1)
        _refresh_package_crc(unaligned)
        with self.assertRaisesRegex(ValueError, "8-byte aligned"):
            fmxpkg.verify_package_bytes(bytes(unaligned))

        before_data = bytearray(pkg)
        struct.pack_into("<I", before_data, _toc_offset(0), TOC_BASE)
        _refresh_package_crc(before_data)
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            fmxpkg.verify_package_bytes(bytes(before_data))

        past_end = bytearray(pkg)
        struct.pack_into("<I", past_end, _toc_offset(0) + 4, total_size)
        _refresh_package_crc(past_end)
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            fmxpkg.verify_package_bytes(bytes(past_end))

        for bad_path_len in (0, fmxpkg.FMXPKG_PATH_MAX + 1):
            mutated = bytearray(pkg)
            struct.pack_into("<H", mutated, _toc_offset(0) + 14, bad_path_len)
            _refresh_package_crc(mutated)
            with self.assertRaisesRegex(ValueError, "invalid path_len"):
                fmxpkg.verify_package_bytes(bytes(mutated))

        non_zero_pad = bytearray(pkg)
        non_zero_pad[_toc_offset(0) + 16 + len("a.bin")] = 0x41
        _refresh_package_crc(non_zero_pad)
        with self.assertRaisesRegex(ValueError, "non-zero padding"):
            fmxpkg.verify_package_bytes(bytes(non_zero_pad))

        bad_flags = bytearray(pkg)
        struct.pack_into("<H", bad_flags, _toc_offset(0) + 12, 1)
        _refresh_package_crc(bad_flags)
        with self.assertRaisesRegex(ValueError, "unsupported flags"):
            fmxpkg.verify_package_bytes(bytes(bad_flags))

    def test_path_traversal_and_injection_defenses(self) -> None:
        bad_paths = (
            "",
            "/etc/passwd",
            "fonts/",
            "../escape.bin",
            "fonts/../escape.bin",
            "fonts//zh16.bin",
            "fonts\\zh16.bin",
            "fonts/./zh16.bin",
            "a" * (fmxpkg.FMXPKG_PATH_MAX + 1),
            "fonts/bad\x00name",
            "fonts/\x01bad",
            ".",
            "..",
        )
        for bad_path in bad_paths:
            with self.assertRaises(ValueError, msg=f"accepted unsafe path {bad_path!r}"):
                fmxpkg.normalize_asset_path(bad_path)
            with self.assertRaises(ValueError, msg=f"packed unsafe path {bad_path!r}"):
                fmxpkg.pack_entries({bad_path: b"x"})

        self.assertEqual(
            fmxpkg.normalize_asset_path("a" * fmxpkg.FMXPKG_PATH_MAX),
            b"a" * fmxpkg.FMXPKG_PATH_MAX,
        )
        utf8_path = "文档/测试.bin"
        self.assertLessEqual(len(utf8_path.encode("utf-8")), fmxpkg.FMXPKG_PATH_MAX)
        self.assertEqual(
            fmxpkg.normalize_asset_path(utf8_path), utf8_path.encode("utf-8")
        )

        # Craft malicious TOC path records directly with recomputed whole CRC.
        crafted_paths = (
            b"../escape.bin",
            b"/etc/passwd",
            b"fonts/../escape.bin",
            b"fonts//zh16.bin",
            b"fonts\\zh16.bin",
            b"bad\x00name",
            b"\xff\xfe",
        )
        for crafted in crafted_paths:
            pkg = bytearray(fmxpkg.pack_entries({"a.bin": b"payload"}))
            _replace_toc_path(pkg, 0, crafted)
            _refresh_package_crc(pkg)
            with self.assertRaises(
                ValueError, msg=f"TOC accepted malicious path {crafted!r}"
            ):
                fmxpkg.verify_package_bytes(bytes(pkg))

    def test_packer_emits_non_overlapping_payload_intervals_and_tampered_overlap_fails(
        self,
    ) -> None:
        pkg = fmxpkg.pack_entries(
            {
                "a.bin": b"AAAA",
                "b.bin": b"BBBBBBBBBBBB",
                "c.bin": b"C",
            }
        )
        entries = fmxpkg.verify_package_bytes(pkg)
        data_offset = entries[0].data_offset
        cursor = data_offset
        for entry in entries:
            self.assertEqual(entry.data_offset, cursor)
            self.assertEqual(entry.data_offset % fmxpkg.FMXPKG_ALIGN, 0)
            cursor += fmxpkg.align_up(entry.data_size, fmxpkg.FMXPKG_ALIGN)
        self.assertEqual(cursor, len(pkg))

        # Redirecting entry 0 onto entry 1's payload must be detected as non-sequential/overlapping.
        tampered = bytearray(pkg)
        struct.pack_into("<I", tampered, _toc_offset(0), entries[1].data_offset)
        _refresh_package_crc(tampered)
        with self.assertRaisesRegex(ValueError, r"TOC\[0\].*non-sequential or overlapping"):
            fmxpkg.verify_package_bytes(bytes(tampered))

    def test_empty_single_byte_empty_payload_and_large_payload_boundaries(self) -> None:
        empty_pkg = fmxpkg.pack_entries([])
        self.assertEqual(len(empty_pkg), fmxpkg.FMXPKG_HEADER_SIZE)
        self.assertEqual(fmxpkg.verify_package_bytes(empty_pkg), [])
        with self.assertRaises(KeyError):
            fmxpkg.read_entry_bytes(empty_pkg, "a.bin")

        single = fmxpkg.pack_entries({"a.bin": b"\x00"})
        self.assertEqual(len(single) % fmxpkg.FMXPKG_ALIGN, 0)
        self.assertEqual(fmxpkg.read_entry_bytes(single, "a.bin"), b"\x00")

        zero_len = fmxpkg.pack_entries({"empty.bin": b""})
        zero_entries = fmxpkg.verify_package_bytes(zero_len)
        self.assertEqual(zero_entries[0].data_size, 0)
        self.assertEqual(fmxpkg.read_entry_bytes(zero_len, "empty.bin"), b"")

        boundary_sizes = (0, 1, 7, 8, 9, 15, 16, 17)
        entries = {f"f{i}.bin": bytes([i]) * size for i, size in enumerate(boundary_sizes)}
        blob = fmxpkg.pack_entries(entries)
        verified = fmxpkg.verify_package_bytes(blob)
        self.assertEqual(len(verified), len(boundary_sizes))
        for entry in verified:
            self.assertEqual(entry.data_offset % fmxpkg.FMXPKG_ALIGN, 0)
            self.assertEqual(entry.data_size, len(entries[entry.path]))
            self.assertEqual(fmxpkg.read_entry_bytes(blob, entry.path), entries[entry.path])

        max_entries = {
            f"dir/{index:03d}.bin": bytes([index & 0xFF]) for index in range(256)
        }
        max_blob = fmxpkg.pack_entries(max_entries)
        self.assertEqual(len(fmxpkg.verify_package_bytes(max_blob)), 256)
        too_many = {f"dir/{index:03d}.bin": b"" for index in range(257)}
        with self.assertRaisesRegex(ValueError, "at most"):
            fmxpkg.pack_entries(too_many)

        large_payload = bytes((i * 31) & 0xFF for i in range(65537))
        large_blob = fmxpkg.pack_entries({"large.bin": large_payload})
        self.assertEqual(fmxpkg.read_entry_bytes(large_blob, "large.bin"), large_payload)

    def test_repeated_packing_is_byte_for_byte_sha256_deterministic(self) -> None:
        entries: list[tuple[str, bytes]] = [
            ("z/last.bin", b"\xff" * 13),
            ("a/first.bin", b"1"),
            ("m/mid.bin", bytes(range(32))),
            ("empty.bin", b""),
        ]
        digests: set[str] = set()
        reference: bytes | None = None
        for iteration in range(8):
            rotated = entries[iteration % len(entries) :] + entries[: iteration % len(entries)]
            blob = fmxpkg.pack_entries(rotated)
            if reference is None:
                reference = blob
            self.assertEqual(blob, reference)
            digests.add(hashlib.sha256(blob).hexdigest())
        self.assertEqual(len(digests), 1)

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "assets"
            (src / "nested").mkdir(parents=True)
            (src / "b.txt").write_bytes(b"beta")
            (src / "a.txt").write_bytes(b"alpha")
            (src / "nested" / "c.bin").write_bytes(b"\x00\x01\x02")
            out1 = Path(td) / "one.fmxpkg"
            out2 = Path(td) / "two.fmxpkg"
            blob1 = fmxpkg.pack_directory(src, out1)
            blob2 = fmxpkg.pack_directory(src, out2)
            self.assertEqual(blob1, blob2)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(
                hashlib.sha256(blob1).hexdigest(),
                hashlib.sha256(blob2).hexdigest(),
            )
            self.assertEqual(
                [e.path for e in fmxpkg.verify_package_bytes(blob1)],
                ["a.txt", "b.txt", "nested/c.bin"],
            )

    def test_font_binary_packer_determinism_and_canonical_asset_integrity(self) -> None:
        glyphs = [
            (0x4E2D, 2, 14, 14, 1, 2, 15),
            (0x0041, 0, 8, 12, 0, 2, 9),
            (0x0020, 0, 0, 0, 0, 0, 5),
        ]
        pixel_blob = bytes(range(100))
        reference = fmxpkg.pack_aa_font_binary(glyphs, pixel_blob)
        digest = hashlib.sha256(reference).hexdigest()
        for rotation in range(1, len(glyphs)):
            rotated = glyphs[rotation:] + glyphs[:rotation]
            candidate = fmxpkg.pack_aa_font_binary(rotated, pixel_blob)
            self.assertEqual(candidate, reference)
            self.assertEqual(hashlib.sha256(candidate).hexdigest(), digest)

        _, count, px_len, fsz, flh, fbl, reserved = (
            fmxpkg.FMXFONT_AA_HEADER_STRUCT.unpack_from(reference, 0)
        )
        self.assertEqual((count, px_len, fsz, flh, fbl, reserved), (3, 100, 15, 18, 14, 0))
        codepoints = [
            fmxpkg.FMXFONT_AA_GLYPH_STRUCT.unpack_from(reference, 24 + i * 16)[0]
            for i in range(count)
        ]
        self.assertEqual(codepoints, [0x0020, 0x0041, 0x4E2D])

        empty_font = fmxpkg.pack_aa_font_binary([], b"")
        self.assertEqual(len(empty_font), 24)
        _, empty_count, empty_px = struct.unpack_from("<8sII", empty_font, 0)
        self.assertEqual((empty_count, empty_px), (0, 0))

        aa_raw = (ROOT / "assets" / "fonts" / "aa_noto_cjk15.bin").read_bytes()
        _, aa_count, aa_px, aa_sz, aa_lh, aa_bl, aa_res = (
            fmxpkg.FMXFONT_AA_HEADER_STRUCT.unpack_from(aa_raw, 0)
        )
        self.assertEqual((aa_sz, aa_lh, aa_bl, aa_res), (15, 18, 14, 0))
        self.assertEqual(len(aa_raw), 24 + aa_count * 16 + aa_px)
        aa_codepoints: list[int] = []
        max_payload_end = 0
        for index in range(aa_count):
            cp, data_off, w, h, _xoff, _yoff, _adv = (
                fmxpkg.FMXFONT_AA_GLYPH_STRUCT.unpack_from(aa_raw, 24 + index * 16)
            )
            aa_codepoints.append(cp)
            max_payload_end = max(max_payload_end, data_off + (w * h + 1) // 2)
        self.assertTrue(
            all(
                aa_codepoints[i] < aa_codepoints[i + 1]
                for i in range(len(aa_codepoints) - 1)
            )
        )
        self.assertLessEqual(max_payload_end, aa_px)

        zh_raw = (ROOT / "assets" / "fonts" / "zh16.bin").read_bytes()
        _, zh_count, zh_stride = struct.unpack_from("<8sII", zh_raw, 0)
        self.assertEqual(zh_stride, 36)
        self.assertEqual(len(zh_raw), 16 + zh_count * 36)
        zh_codepoints = [
            struct.unpack_from("<I", zh_raw, 16 + i * 36)[0] for i in range(zh_count)
        ]
        self.assertTrue(
            all(
                zh_codepoints[i] < zh_codepoints[i + 1]
                for i in range(len(zh_codepoints) - 1)
            )
        )

    def test_font_header_extraction_rejects_garbage_and_codepoint_set_is_stable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_header = Path(td) / "garbage.h"
            bad_header.write_text("/* no tables here */\nint x = 1;\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Could not extract"):
                fmxpkg.extract_c_font_header(bad_header)

            short_zh = Path(td) / "short_zh.h"
            short_zh.write_text(
                "static const ZhGlyph16 F[1] = {\n"
                "    {0x0041U, {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}},\n"
                "};\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Could not extract"):
                fmxpkg.extract_c_font_header(short_zh)

        codepoints_a = gen_aa_font.collect_codepoints(ROOT)
        codepoints_b = gen_aa_font.collect_codepoints(ROOT)
        self.assertEqual(codepoints_a, codepoints_b)
        self.assertEqual(codepoints_a, sorted(set(codepoints_a)))
        self.assertIn(ord("A"), codepoints_a)
        self.assertIn(0x4E2D, codepoints_a)

    def test_cli_pack_verify_and_error_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            payload = td_path / "payload.bin"
            payload.write_bytes(b"cli-payload")
            valid_out = td_path / "valid.fmxpkg"

            rc_pack = fmxpkg.main(
                ["--file", f"docs/a.bin={payload}", "--output", str(valid_out)]
            )
            self.assertEqual(rc_pack, 0)
            self.assertEqual(fmxpkg.main(["--verify", str(valid_out)]), 0)

            corrupt = td_path / "corrupt.fmxpkg"
            raw = bytearray(valid_out.read_bytes())
            raw[-1] ^= 0x01
            corrupt.write_bytes(bytes(raw))
            self.assertEqual(fmxpkg.main(["--verify", str(corrupt)]), 1)

            traversal_out = td_path / "traversal.fmxpkg"
            rc_traversal = fmxpkg.main(
                ["--file", f"../escape.bin={payload}", "--output", str(traversal_out)]
            )
            self.assertEqual(rc_traversal, 1)
            self.assertFalse(traversal_out.exists())

            missing_font = td_path / "missing.h"
            rc_font = fmxpkg.main(
                [
                    "--extract-c-font",
                    f"fonts/x.bin={missing_font}",
                    "--output",
                    str(td_path / "unused.fmxpkg"),
                ]
            )
            self.assertEqual(rc_font, 1)


    def test_del_control_char_rejected_in_path_and_toc(self) -> None:
        with self.assertRaisesRegex(ValueError, "control byte 0x7f"):
            fmxpkg.normalize_asset_path("fonts/a\x7fb.bin")

        pkg = bytearray(fmxpkg.pack_entries({"fonts/ok.bin": b"1234"}))
        _replace_toc_path(pkg, 0, b"fonts/a\x7fb.bin")
        _refresh_package_crc(pkg)
        with self.assertRaisesRegex(ValueError, "control byte 0x7f"):
            fmxpkg.verify_package_bytes(bytes(pkg))

    def test_trailing_bytes_nonzero_padding_and_payload_gap_rejected(self) -> None:
        pkg = fmxpkg.pack_entries({"a.bin": b"ABC"})
        # 1. Trailing unauthenticated bytes beyond header.total_size
        with self.assertRaisesRegex(ValueError, "Trailing unauthenticated bytes"):
            fmxpkg.verify_package_bytes(pkg + b"\x00" * 8)

        # 2. Non-zero alignment padding byte inside payload tail
        bad_pad = bytearray(pkg)
        bad_pad[-1] = 0xAA
        _refresh_package_crc(bad_pad)
        with self.assertRaisesRegex(ValueError, "non-zero alignment padding"):
            fmxpkg.verify_package_bytes(bytes(bad_pad))

        # 3. Trailing gap (total_size larger than last padded payload end)
        gapped = bytearray(pkg) + b"\x00" * 8
        struct.pack_into("<I", gapped, 24, len(gapped))
        _refresh_package_crc(gapped)
        with self.assertRaisesRegex(ValueError, "does not match packed payload end"):
            fmxpkg.verify_package_bytes(bytes(gapped))

    def test_aa_font_packer_rejects_invalid_ranges_duplicates_and_oob_slice(self) -> None:
        # Out-of-bounds pixel slice
        with self.assertRaisesRegex(ValueError, "exceeds pixel_blob length"):
            fmxpkg.pack_aa_font_binary([(0x0041, 0, 8, 8, 0, 0, 8)], b"\x00" * 31)
        # Duplicate codepoint
        with self.assertRaisesRegex(ValueError, "Duplicate AA font glyph codepoint"):
            fmxpkg.pack_aa_font_binary(
                [(0x0041, 0, 2, 2, 0, 0, 4), (0x0041, 0, 2, 2, 0, 0, 4)], b"\x00" * 4
            )
        # Negative / overflow fields
        with self.assertRaisesRegex(ValueError, "codepoint out of u32 range"):
            fmxpkg.pack_aa_font_binary([(-1, 0, 0, 0, 0, 0, 0)], b"")
        with self.assertRaisesRegex(ValueError, "data_off out of u32 range"):
            fmxpkg.pack_aa_font_binary([(0x0041, -1, 0, 0, 0, 0, 0)], b"")
        with self.assertRaisesRegex(ValueError, "dimensions out of u8 range"):
            fmxpkg.pack_aa_font_binary([(0x0041, 0, 256, 1, 0, 0, 0)], b"\x00" * 200)

    def test_duplicate_asset_paths_fail_closed_in_cli_and_build_core(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            f1 = td_path / "one.bin"
            f2 = td_path / "two.bin"
            f1.write_bytes(b"one")
            f2.write_bytes(b"two")
            out_pkg = td_path / "dup.fmxpkg"

            # CLI duplicate exact path
            rc_exact = fmxpkg.main(
                ["--file", f"a/b={f1}", "--file", f"a/b={f2}", "--output", str(out_pkg)]
            )
            self.assertEqual(rc_exact, 1)

            # CLI duplicate via traversal alias ./a/b
            rc_alias = fmxpkg.main(
                ["--file", f"a/b={f1}", "--file", f"./a/b={f2}", "--output", str(out_pkg)]
            )
            self.assertEqual(rc_alias, 1)

            # build_core_fmxpkg duplicate via extra_entries colliding with existing asset
            with self.assertRaisesRegex(ValueError, "Duplicate asset path"):
                fmxpkg.build_core_fmxpkg(
                    out_pkg,
                    include_user_bins=False,
                    extra_entries={"fonts/zh16.bin": b"override"},
                )

if __name__ == "__main__":
    unittest.main()
