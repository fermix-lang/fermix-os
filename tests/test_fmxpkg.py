"""Unit tests for FMXOSIM v1 packer, canonical assets/, unified handoff, and P3 CI governance."""

from __future__ import annotations

import contextlib
import io
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_and_boot_qemu as qemu_build  # noqa: E402
import build_uefi_iso as uefi_build  # noqa: E402
import pack_fmxpkg as fmxpkg  # noqa: E402
import verify_governance as gov  # noqa: E402


class FmxPkgTests(unittest.TestCase):
    def test_kernel_module_registered_and_pure_fermix(self) -> None:
        self.assertIn("fmxpkg", qemu_build.KERNEL_MODULES)
        self.assertIn("fmxpkg", uefi_build.UEFI_KERNEL_MODULES)
        self.assertTrue((ROOT / "kernel" / "src" / "fmxpkg.fmx").is_file())
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_boot_asset_governance(ROOT), [])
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
        self.assertEqual(blob_a, blob_b, "FMXOSIM packing must be 100% deterministic")
        self.assertEqual(len(blob_a) % 8, 0)
        self.assertTrue(blob_a.startswith(b"FMXOSIM\x00"))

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

        with self.assertRaisesRegex(ValueError, "Truncated FMXOSIM header"):
            fmxpkg.verify_package_bytes(bytes(blob[:16]))

        with self.assertRaisesRegex(ValueError, "Truncated FMXOSIM package"):
            fmxpkg.verify_package_bytes(bytes(blob[:-1]))

        bad_magic = bytearray(blob)
        bad_magic[6] = ord("N")
        with self.assertRaisesRegex(ValueError, "Invalid FMXOSIM magic"):
            fmxpkg.verify_package_bytes(bytes(bad_magic))

        bad_ver = bytearray(blob)
        struct.pack_into("<H", bad_ver, 8, 2)
        with self.assertRaisesRegex(ValueError, "Unsupported FMXOSIM version"):
            fmxpkg.verify_package_bytes(bytes(bad_ver))

        bad_crc = bytearray(blob)
        bad_crc[-5] ^= 0x01
        with self.assertRaisesRegex(ValueError, "CRC-32 mismatch"):
            fmxpkg.verify_package_bytes(bytes(bad_crc))

        bad_align = bytearray(blob)
        struct.pack_into("<I", bad_align, 32 + 64, 164)
        new_crc = zlib.crc32(bad_align[32:], zlib.crc32(bad_align[:28])) & 0xFFFFFFFF
        struct.pack_into("<I", bad_align, 28, new_crc)
        with self.assertRaisesRegex(ValueError, "8-byte aligned"):
            fmxpkg.verify_package_bytes(bytes(bad_align))

        unsorted = bytearray(blob)
        e0 = bytes(unsorted[32:96])
        e1 = bytes(unsorted[96:160])
        unsorted[32:96] = e1
        unsorted[96:160] = e0
        new_crc2 = zlib.crc32(unsorted[32:], zlib.crc32(unsorted[:28])) & 0xFFFFFFFF
        struct.pack_into("<I", unsorted, 28, new_crc2)
        with self.assertRaisesRegex(ValueError, "strictly sorted"):
            fmxpkg.verify_package_bytes(bytes(unsorted))

    def test_rejects_legacy_fmxpkg1_and_verifies_detached_sha256(self) -> None:
        blob = bytearray(fmxpkg.pack_entries({"a.bin": b"hello"}))
        # Legacy bare-metal FMXPKG1\0 (32B header / 64B TOC) with valid CRC-32 must fail closed
        legacy_bare = bytearray(blob)
        legacy_bare[0:8] = b"FMXPKG1\x00"
        leg_crc = zlib.crc32(legacy_bare[32:], zlib.crc32(legacy_bare[:28])) & 0xFFFFFFFF
        struct.pack_into("<I", legacy_bare, 28, leg_crc)
        with self.assertRaisesRegex(ValueError, r"legacy FMXPKG1\\0 container rejected"):
            fmxpkg.verify_package_bytes(bytes(legacy_bare))

        # Legacy managed fermix-pkg FMXPKG1\0 (40B header / 40B TOC) must fail closed
        legacy_managed = struct.pack("<8sHHIIIII", b"FMXPKG1\x00", 1, 0, 0, 0, 40, 0, 0)
        legacy_managed += b"\x00" * 8
        with self.assertRaisesRegex(ValueError, r"legacy FMXPKG1\\0 container rejected"):
            fmxpkg.verify_package_bytes(legacy_managed)

        # Detached SHA-256 verification succeeds on exact digest and fails on 1-bit flip
        digest = fmxpkg.compute_package_sha256(blob)
        self.assertEqual(len(fmxpkg.verify_package_bytes(bytes(blob), expected_sha256=digest)), 1)
        bad_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            fmxpkg.verify_package_bytes(bytes(blob), expected_sha256=bad_digest)
        with self.assertRaisesRegex(ValueError, "64-character hex"):
            fmxpkg.verify_package_bytes(bytes(blob), expected_sha256="not-a-sha")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "payload.bin"
            src.write_bytes(b"hello")
            out_pkg = td_path / "out.fmxpkg"
            out_sha = td_path / "out.fmxpkg.sha256"
            self.assertEqual(
                fmxpkg.main(
                    [
                        "--file",
                        f"a.bin={src}",
                        "--output",
                        str(out_pkg),
                        "--write-sha256",
                        str(out_sha),
                    ]
                ),
                0,
            )
            self.assertTrue(out_sha.is_file())
            self.assertEqual(
                fmxpkg.main(["--verify", str(out_pkg), "--expected-sha256", str(out_sha)]),
                0,
            )
            self.assertEqual(
                fmxpkg.main(["--verify", str(out_pkg), "--expected-sha256", bad_digest]),
                1,
            )

    def test_rejects_empty_expected_sha256_file_cleanly(self) -> None:
        blob = fmxpkg.pack_entries({"a.bin": b"hello"})
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            out_pkg = td_path / "out.fmxpkg"
            out_pkg.write_bytes(blob)
            for name, content in (("empty.sha256", ""), ("blank.sha256", " \t\n\n")):
                sidecar = td_path / name
                sidecar.write_text(content, encoding="utf-8")
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = fmxpkg.main(
                        ["--verify", str(out_pkg), "--expected-sha256", str(sidecar)]
                    )
                err = stderr.getvalue()
                self.assertEqual(rc, 1, msg=err)
                self.assertIn("[pack_fmxpkg] ERROR: Empty SHA-256 file:", err)
                self.assertNotIn("Traceback", err)
                self.assertNotIn("IndexError", err)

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

    def test_canonical_assets_and_core_fmxpkg_round_trip(self) -> None:
        zh16_bin = ROOT / "assets" / "fonts" / "zh16.bin"
        aa_bin = ROOT / "assets" / "fonts" / "aa_noto_cjk15.bin"
        self.assertTrue(zh16_bin.is_file())
        self.assertTrue(aa_bin.is_file())

        zh_raw = zh16_bin.read_bytes()
        self.assertTrue(zh_raw.startswith(fmxpkg.FMXFONT_ZH16_MAGIC))
        _, zh_cnt, zh_stride = struct.unpack_from("<8sII", zh_raw, 0)
        self.assertEqual(zh_stride, 36)
        self.assertGreaterEqual(zh_cnt, 250)
        self.assertEqual(len(zh_raw), 16 + zh_cnt * 36)

        aa_raw = aa_bin.read_bytes()
        self.assertTrue(aa_raw.startswith(fmxpkg.FMXFONT_AA_MAGIC))
        _, aa_cnt, aa_px, aa_sz, aa_lh, aa_bl, _ = fmxpkg.FMXFONT_AA_HEADER_STRUCT.unpack_from(
            aa_raw, 0
        )
        self.assertGreaterEqual(aa_cnt, 400)
        self.assertEqual((aa_sz, aa_lh, aa_bl), (15, 18, 14))
        self.assertEqual(len(aa_raw), 24 + aa_cnt * 16 + aa_px)

        with tempfile.TemporaryDirectory() as td:
            out_pkg = Path(td) / "core.fmxpkg"
            blob = fmxpkg.build_core_fmxpkg(out_pkg)
            entries = fmxpkg.verify_package_bytes(blob)
            self.assertEqual(
                [e.path for e in entries],
                ["bin/hello_l1.elf", "fonts/aa_noto_cjk15.bin", "fonts/zh16.bin"],
            )
            self.assertEqual(fmxpkg.read_entry_bytes(blob, "fonts/zh16.bin"), zh_raw)
            self.assertEqual(fmxpkg.read_entry_bytes(blob, "fonts/aa_noto_cjk15.bin"), aa_raw)
            self.assertEqual(fmxpkg.main(["--verify", str(out_pkg)]), 0)

    def test_extracts_synthetic_zh16_and_7field_aa_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            zh_hdr = td_path / "font_zh16.h"
            zh_hdr.write_text(
                "static const ZhGlyph16 F[1] = {\n"
                "    {0x00B7U, {0,0,0,0,0,0,0,0x0180U,0x0180U,0,0,0,0,0,0,0}},\n"
                "};\n",
                encoding="utf-8",
            )
            zh_bin = fmxpkg.extract_c_font_header(zh_hdr)
            self.assertTrue(zh_bin.startswith(fmxpkg.FMXFONT_ZH16_MAGIC))
            cp0, *rows0 = struct.unpack_from("<I16H", zh_bin, 16)
            self.assertEqual((cp0, rows0[7]), (0x00B7, 0x0180))

            aa_hdr = td_path / "aa_font.h"
            aa_hdr.write_text(
                "#define FERMIX_AA_FONT_SIZE 15\n"
                "#define FERMIX_AA_FONT_HEIGHT 18\n"
                "#define FERMIX_AA_FONT_BASELINE 14\n"
                "static const AaGlyph FERMIX_AA_GLYPHS[2] = {\n"
                "    {0x4E2DU, 2U, 2U, 2U, 1, 2, 15U},\n"
                "    {0x0041U, 0U, 2U, 2U, 0, 2, 9U},\n"
                "};\n"
                "static const uint8_t FERMIX_AA_PIXELS[6] = "
                "{ 0x0FU, 0xF0U, 0xAAU, 0x55U, 0x12U, 0x34U };\n",
                encoding="utf-8",
            )
            aa_bin = fmxpkg.extract_c_font_header(aa_hdr)
            self.assertTrue(aa_bin.startswith(fmxpkg.FMXFONT_AA_MAGIC))
            _, count, blob_len, fsz, flh, fbl, _ = fmxpkg.FMXFONT_AA_HEADER_STRUCT.unpack_from(
                aa_bin, 0
            )
            self.assertEqual((count, blob_len, fsz, flh, fbl), (2, 6, 15, 18, 14))
            cp_first = struct.unpack_from("<I", aa_bin, 24)[0]
            cp_second = struct.unpack_from("<I", aa_bin, 40)[0]
            self.assertEqual((cp_first, cp_second), (0x0041, 0x4E2D))

    def test_p3_boot_asset_governance_gate(self) -> None:
        # Real repo has no boot/ font headers and passes cleanly
        self.assertFalse((ROOT / "boot" / "uefi_x86_64" / "font_zh16.h").exists())
        self.assertFalse((ROOT / "boot" / "uefi_x86_64" / "aa_font.h").exists())
        self.assertEqual(gov.check_boot_asset_governance(ROOT), [])

        with tempfile.TemporaryDirectory() as td:
            fake = Path(td)
            boot_sub = fake / "boot" / "uefi_x86_64"
            boot_sub.mkdir(parents=True)

            # 1. Tiny emergency ASCII table (<= 2 KiB) is permitted
            (boot_sub / "ok.c").write_text(
                "static const uint8_t FERMIX_EMERGENCY_ASCII_FONT[95][8] = { "
                + ", ".join("0x00" for _ in range(760))
                + " };\n",
                encoding="utf-8",
            )
            self.assertEqual(gov.check_boot_asset_governance(fake), [])

            # 2. > 8 KiB header under boot/ is rejected
            (boot_sub / "oversized.h").write_text("/* " + ("a" * 8200) + " */\n", encoding="utf-8")
            errs_hdr = gov.check_boot_asset_governance(fake)
            self.assertTrue(any("8192-byte" in e for e in errs_hdr), errs_hdr)
            (boot_sub / "oversized.h").unlink()

            # 3. Large (> 4 KiB) static byte array embedded in boot/*.c is rejected
            (boot_sub / "sneaky.c").write_text(
                "static const uint8_t SNEAKY_TABLE[5000] = { "
                + ", ".join("0x55" for _ in range(5000))
                + " };\n",
                encoding="utf-8",
            )
            errs_arr = gov.check_boot_asset_governance(fake)
            self.assertTrue(any("SNEAKY_TABLE" in e for e in errs_arr), errs_arr)


if __name__ == "__main__":
    unittest.main()
