"""Unit tests for arch-independent FMXPKG v1 asset container packer, verifier, and kernel module."""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_and_boot_qemu as qemu_build  # noqa: E402
import pack_fmxpkg as fmxpkg  # noqa: E402
import verify_governance as gov  # noqa: E402


class FmxPkgTests(unittest.TestCase):
    def test_kernel_module_registered_and_pure_fermix(self) -> None:
        self.assertIn("fmxpkg", qemu_build.KERNEL_MODULES)
        self.assertTrue((ROOT / "kernel" / "src" / "fmxpkg.fmx").is_file())
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_deterministic_pack_8byte_alignment_and_sorted_toc(self) -> None:
        # Deliberately unsorted input with odd payload lengths (1, 5, 13 bytes)
        entries_a = [
            ("fonts/zh16.bin", b"\x00\x18\x3c\x7e\xff\x7e\x3c\x18\xa5\x5a\xc3\x3c\x01"),
            ("encodings/cp936.tbl", b"\x81\x40\x4e\x00\x81"),
            ("a.bin", b"\x42"),
        ]
        entries_b = list(reversed(entries_a))

        blob_a = fmxpkg.pack_entries(entries_a)
        blob_b = fmxpkg.pack_entries(entries_b)
        self.assertEqual(blob_a, blob_b, "FMXPKG packing must be 100% deterministic")
        self.assertEqual(len(blob_a) % 8, 0)
        self.assertTrue(blob_a.startswith(b"FMXPKG1\x00"))

        verified = fmxpkg.verify_package_bytes(blob_a)
        self.assertEqual(
            [e.path for e in verified], ["a.bin", "encodings/cp936.tbl", "fonts/zh16.bin"]
        )
        for entry in verified:
            self.assertEqual(
                entry.data_offset % 8, 0, f"{entry.path} offset must be 8-byte aligned"
            )

        self.assertEqual(fmxpkg.read_entry_bytes(blob_a, "a.bin"), b"\x42")
        self.assertEqual(
            fmxpkg.read_entry_bytes(blob_a, "encodings/cp936.tbl"), b"\x81\x40\x4e\x00\x81"
        )
        self.assertEqual(
            fmxpkg.read_entry_bytes(blob_a, "fonts/zh16.bin"),
            b"\x00\x18\x3c\x7e\xff\x7e\x3c\x18\xa5\x5a\xc3\x3c\x01",
        )
        with self.assertRaises(KeyError):
            fmxpkg.read_entry_bytes(blob_a, "fonts/missing.bin")

    def test_rejects_corrupt_magic_version_truncation_crc_alignment_and_order(self) -> None:
        blob = bytearray(
            fmxpkg.pack_entries(
                {
                    "encodings/cp936.tbl": b"12345678",
                    "fonts/zh16.bin": b"ABCDEFGHIJKL",
                }
            )
        )

        # 1. Truncated header
        with self.assertRaisesRegex(ValueError, "Truncated FMXPKG header"):
            fmxpkg.verify_package_bytes(bytes(blob[:16]))

        # 2. Truncated package
        with self.assertRaisesRegex(ValueError, "Truncated FMXPKG package"):
            fmxpkg.verify_package_bytes(bytes(blob[:-1]))

        # 3. Bad magic
        bad_magic = bytearray(blob)
        bad_magic[6] = ord("2")
        with self.assertRaisesRegex(ValueError, "Invalid FMXPKG magic"):
            fmxpkg.verify_package_bytes(bytes(bad_magic))

        # 4. Unsupported version
        bad_ver = bytearray(blob)
        struct.pack_into("<H", bad_ver, 8, 2)
        with self.assertRaisesRegex(ValueError, "Unsupported FMXPKG version"):
            fmxpkg.verify_package_bytes(bytes(bad_ver))

        # 5. Payload bit-flip caught by whole-package IEEE CRC-32
        bad_crc = bytearray(blob)
        bad_crc[-5] ^= 0x01
        with self.assertRaisesRegex(ValueError, "CRC-32 mismatch"):
            fmxpkg.verify_package_bytes(bytes(bad_crc))

        # 6. Unaligned entry data_offset rejected even with recomputed package CRC-32
        bad_align = bytearray(blob)
        struct.pack_into("<I", bad_align, 32 + 64, 164)  # 164 % 8 != 0
        new_crc = zlib.crc32(bad_align[32:], zlib.crc32(bad_align[:28])) & 0xFFFFFFFF
        struct.pack_into("<I", bad_align, 28, new_crc)
        with self.assertRaisesRegex(ValueError, "8-byte aligned"):
            fmxpkg.verify_package_bytes(bytes(bad_align))

        # 7. Unsorted TOC rejected even with valid CRC-32
        unsorted = bytearray(blob)
        e0 = bytes(unsorted[32:96])
        e1 = bytes(unsorted[96:160])
        unsorted[32:96] = e1
        unsorted[96:160] = e0
        new_crc2 = zlib.crc32(unsorted[32:], zlib.crc32(unsorted[:28])) & 0xFFFFFFFF
        struct.pack_into("<I", unsorted, 28, new_crc2)
        with self.assertRaisesRegex(ValueError, "strictly sorted"):
            fmxpkg.verify_package_bytes(bytes(unsorted))

    def test_rejects_unsafe_asset_paths(self) -> None:
        for bad_path in (
            "",
            "/etc/passwd",
            "fonts/",
            "../escape.bin",
            "fonts/../escape.bin",
            "fonts//zh16.bin",
            "fonts\\zh16.bin",
            "fonts/./zh16.bin",
            "a" * 49,
            "fonts/bad\x00name",
        ):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad_path!r}"):
                fmxpkg.normalize_asset_path(bad_path)

    def test_extracts_real_font_zh16_header_and_packs_fmxpkg(self) -> None:
        zh16_hdr = ROOT / "boot" / "uefi_x86_64" / "font_zh16.h"
        self.assertTrue(zh16_hdr.is_file())

        extracted = fmxpkg.extract_c_font_header(zh16_hdr)
        self.assertTrue(extracted.startswith(fmxpkg.FMXFONT_ZH16_MAGIC))
        _, glyph_count, stride = struct.unpack_from("<8sII", extracted, 0)
        self.assertEqual(stride, 36)
        self.assertGreaterEqual(glyph_count, 250)
        self.assertEqual(len(extracted), 16 + glyph_count * 36)

        # Verify first glyph matches U+00B7 from font_zh16.h
        cp0, *rows0 = struct.unpack_from("<I16H", extracted, 16)
        self.assertEqual(cp0, 0x00B7)
        self.assertEqual(rows0[7], 0x0180)

        # Pack into FMXPKG and verify CLI --extract-c-font + --verify round-trip
        with tempfile.TemporaryDirectory() as td:
            out_pkg = Path(td) / "assets.fmxpkg"
            rc_pack = fmxpkg.main(
                [
                    "--extract-c-font",
                    f"fonts/zh16.bin={zh16_hdr}",
                    "--output",
                    str(out_pkg),
                ]
            )
            self.assertEqual(rc_pack, 0)
            rc_verify = fmxpkg.main(["--verify", str(out_pkg)])
            self.assertEqual(rc_verify, 0)
            self.assertEqual(
                fmxpkg.read_entry_bytes(out_pkg.read_bytes(), "fonts/zh16.bin"), extracted
            )

    def test_extracts_synthetic_aa_font_header_and_directory_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            aa_hdr = td_path / "aa_font.h"
            aa_hdr.write_text(
                "/* Synthetic 4-bit AA font header matching future PR #26 format */\n"
                "static const AaGlyph AA_GLYPHS[] = {\n"
                "    {0x4E2DU, 16, 16, 16, 0, 0},\n"
                "    {0x0041U, 8, 16, 8, 0, 4},\n"
                "};\n"
                "static const uint8_t AA_BITMAPS[] = { 0x0F, 0xF0, 0xAA, 0x55, 0x12, 0x34 };\n",
                encoding="utf-8",
            )
            aa_bin = fmxpkg.extract_c_font_header(aa_hdr)
            self.assertTrue(aa_bin.startswith(fmxpkg.FMXFONT_AA_MAGIC))
            _, count, blob_len = struct.unpack_from("<8sII", aa_bin, 0)
            self.assertEqual((count, blob_len), (2, 6))
            # Sorted by codepoint: 0x0041 comes before 0x4E2D
            cp_first = struct.unpack_from("<I", aa_bin, 16)[0]
            cp_second = struct.unpack_from("<I", aa_bin, 32)[0]
            self.assertEqual((cp_first, cp_second), (0x0041, 0x4E2D))

            # Directory packing test
            asset_dir = td_path / "assets"
            (asset_dir / "encodings").mkdir(parents=True)
            (asset_dir / "encodings" / "utf8.tbl").write_bytes(b"UTF8TBL")
            out_pkg = td_path / "bundle.fmxpkg"
            rc = fmxpkg.main(
                [
                    "--input",
                    str(asset_dir),
                    "--extract-c-font",
                    f"fonts/aa.bin={aa_hdr}",
                    "--output",
                    str(out_pkg),
                ]
            )
            self.assertEqual(rc, 0)
            entries = fmxpkg.verify_package_bytes(out_pkg.read_bytes())
            self.assertEqual([e.path for e in entries], ["encodings/utf8.tbl", "fonts/aa.bin"])


if __name__ == "__main__":
    unittest.main()
