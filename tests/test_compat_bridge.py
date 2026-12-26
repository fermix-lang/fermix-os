"""Unit tests for Issue #23 L1 static ELF64 (elf64.fmx) and L3 Host-Bridge (host_bridge.fmx)."""

from __future__ import annotations

import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_and_boot_qemu as qemu_build  # noqa: E402
import pack_fmxpkg as fmxpkg  # noqa: E402
import verify_governance as gov  # noqa: E402


class CompatBridgeTests(unittest.TestCase):
    def test_compat_modules_registered_and_serial_markers_configured(self) -> None:
        self.assertIn("elf64", qemu_build.KERNEL_MODULES)
        self.assertIn("host_bridge", qemu_build.KERNEL_MODULES)
        self.assertTrue((ROOT / "kernel" / "src" / "elf64.fmx").is_file())
        self.assertTrue((ROOT / "kernel" / "src" / "host_bridge.fmx").is_file())

        self.assertTrue(
            any("[fermix-os] L1 ELF64 ok |" in line for line in qemu_build.EXPECTED_SERIAL_LINES)
        )
        self.assertTrue(
            any(
                "[fermix-os] L3 HOST_BRIDGE ok |" in line
                for line in qemu_build.EXPECTED_SERIAL_LINES
            )
        )

    def test_compat_modules_pass_pure_fermix_hygiene_and_doc_ssot(self) -> None:
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_elf64_fmx_contract_symbols_wx_and_bounded_loops(self) -> None:
        src = (ROOT / "kernel" / "src" / "elf64.fmx").read_text(encoding="utf-8")
        self.assertIn("module fermix_os_elf64;", src)
        self.assertIn("pub resilient struct Elf64Image", src)
        self.assertIn("pub resilient struct Elf64LoadPlan", src)
        self.assertIn("pub resilient struct Elf64MultiPlan", src)
        for symbol in (
            'export "C" fn fermix_elf64_plan_static',
            'export "C" fn fermix_elf64_parse',
            'export "C" fn fermix_elf64_self_test',
            "ET_EXEC",
            "ET_DYN",
            "ELF_ERR_WX_VIOLATION",
            "ELF_ERR_KERNEL_OVERLAP",
            "ELF_ERR_PHDR_OOB",
        ):
            self.assertIn(symbol, src, f"Missing expected symbol `{symbol}` in elf64.fmx")

        self.assertIn("@no_recursion", src)
        self.assertRegex(src, r"loop\s*\(\s*max\s*=\s*\d+\s*\)")
        self.assertIsNone(re.search(r"^\s*while\b", src, flags=re.MULTILINE))

    def test_host_bridge_fmx_contract_symbols_caps_and_bounded_loops(self) -> None:
        src = (ROOT / "kernel" / "src" / "host_bridge.fmx").read_text(encoding="utf-8")
        self.assertIn("module fermix_os_host_bridge;", src)
        self.assertIn("pub resilient struct BridgeFrame", src)
        self.assertIn("pub resilient struct HostBridgeState", src)
        for symbol in (
            'export "C" fn fermix_bridge_init',
            'export "C" fn fermix_bridge_register_guest',
            'export "C" fn fermix_bridge_open_channel',
            'export "C" fn fermix_bridge_channel_cap',
            'export "C" fn fermix_bridge_revoke_guest_caps',
            'export "C" fn fermix_bridge_frame_crc32',
            'export "C" fn fermix_bridge_tx_push',
            'export "C" fn fermix_bridge_tx_pop',
            'export "C" fn fermix_bridge_rx_push',
            'export "C" fn fermix_bridge_rx_pop',
            'export "C" fn fermix_host_bridge_self_test',
            "GUEST_KIND_LINUX_L3A",
            "GUEST_KIND_WINDOWS_L3B",
            "SCOPE_GUEST_SHARE",
            "SCOPE_CLIPBOARD",
            "SCOPE_DISPLAY",
            "BRIDGE_ERR_NO_AMBIENT_ROOT",
            "BRIDGE_ERR_BAD_CRC",
            "BRIDGE_ERR_CAP_REVOKED",
        ):
            self.assertIn(symbol, src, f"Missing expected symbol `{symbol}` in host_bridge.fmx")

        self.assertIn("@no_recursion", src)
        self.assertRegex(src, r"loop\s*\(\s*max\s*=\s*\d+\s*\)")
        self.assertIsNone(re.search(r"^\s*while\b", src, flags=re.MULTILINE))

    def test_hal_wires_l1_elf64_and_l3_host_bridge_self_tests(self) -> None:
        hal_src = (ROOT / "hal" / "x86_boot.fmx").read_text(encoding="utf-8")
        self.assertIn('extern "C" fn fermix_elf64_self_test()', hal_src)
        self.assertIn('extern "C" fn fermix_host_bridge_self_test()', hal_src)
        self.assertIn("fermix_elf64_self_test()", hal_src)
        self.assertIn("fermix_host_bridge_self_test()", hal_src)
        self.assertIn("[fermix-os] L1 ELF64 ok |", hal_src)
        self.assertIn("[fermix-os] L3 HOST_BRIDGE ok |", hal_src)
        self.assertIn("init_and_verify_l1_elf64_exec()", hal_src)
        self.assertIn("fermix_elf64_plan_static(", hal_src)
        self.assertIn("bin/hello_l1.elf", hal_src)
        self.assertIn(
            "[fermix-os] L1 EXEC ok | bin=bin/hello_l1.elf wx=1 ring3=1 exit=",
            hal_src,
        )

    def test_l1_hello_elf_built_packed_in_core_fmxpkg_and_passes_wx_validation(self) -> None:
        self.assertTrue((ROOT / "user" / "hello_l1.S").is_file())
        self.assertTrue((ROOT / "user" / "hello_l1.ld").is_file())
        self.assertIn(
            "[fermix-os] L1 EXEC ok | bin=bin/hello_l1.elf wx=1 ring3=1 exit=0 PASS",
            qemu_build.EXPECTED_SERIAL_LINES,
        )

        with tempfile.TemporaryDirectory() as td:
            out_pkg = Path(td) / "core.fmxpkg"
            pkg_blob = fmxpkg.build_core_fmxpkg(out_pkg)
            entries = fmxpkg.verify_package_bytes(pkg_blob)
            paths = [e.path for e in entries]
            self.assertIn(fmxpkg.L1_HELLO_ASSET_PATH, paths)

            elf_bytes = fmxpkg.read_entry_bytes(pkg_blob, fmxpkg.L1_HELLO_ASSET_PATH)
            meta = fmxpkg.validate_static_elf64_wx(elf_bytes)
            self.assertEqual(meta["e_type"], 2)  # ET_EXEC
            self.assertGreaterEqual(meta["load_count"], 1)
            self.assertGreaterEqual(meta["e_entry"], 0x40000000)
            self.assertLessEqual(meta["size"], fmxpkg.ELF64_MAX_BYTES)

            # Negative W^X check: mutating PT_LOAD p_flags to PF_R|PF_W|PF_X (7) MUST fail.
            mutated = bytearray(elf_bytes)
            e_phoff = struct.unpack_from("<Q", mutated, 32)[0]
            struct.pack_into("<I", mutated, e_phoff + 4, 7)
            with self.assertRaisesRegex(ValueError, r"W\^X"):
                fmxpkg.validate_static_elf64_wx(bytes(mutated))


    @staticmethod
    def _build_synthetic_elf64(
        segments: list[tuple[int, int, int, int, int, int]],
        *,
        e_version: int = 1,
        e_ehsize: int = 64,
        e_entry: int = 0x400000,
    ) -> bytes:
        """Build a minimal static x86_64 ELF64 binary for validator unit tests.

        Each segment tuple is (p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align) for PT_LOAD.
        """
        e_phoff = 64
        e_phnum = len(segments)
        min_len = e_phoff + e_phnum * 56
        for _, p_offset, _, p_filesz, _, _ in segments:
            if p_offset + p_filesz > min_len:
                min_len = p_offset + p_filesz
        buf = bytearray(min_len)
        buf[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", buf, 16, 2, 62, e_version)  # ET_EXEC, EM_X86_64, e_version
        struct.pack_into("<QQ", buf, 24, e_entry, e_phoff)
        struct.pack_into("<HHH", buf, 52, e_ehsize, 56, e_phnum)
        for i, (p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align) in enumerate(segments):
            struct.pack_into(
                "<IIQQQQQQ",
                buf,
                e_phoff + i * 56,
                1,  # PT_LOAD
                p_flags,
                p_offset,
                p_vaddr,
                p_vaddr,
                p_filesz,
                p_memsz,
                p_align,
            )
        return bytes(buf)

    def test_validate_static_elf64_wx_rejects_overlapping_pt_load_segments(self) -> None:
        elf = self._build_synthetic_elf64(
            [
                (5, 0x100, 0x400000, 0x80, 0x80, 0x100),  # PF_R | PF_X
                (6, 0x200, 0x400000, 0x80, 0x80, 0x100),  # PF_R | PF_W on same 4 KiB page
            ],
            e_entry=0x400000,
        )
        with self.assertRaisesRegex(ValueError, r"PT_LOAD.*W\^X overlap"):
            fmxpkg.validate_static_elf64_wx(elf)

    def test_validate_static_elf64_wx_rejects_invalid_e_version_and_e_ehsize(self) -> None:
        bad_version = self._build_synthetic_elf64(
            [(5, 0x100, 0x400000, 0x80, 0x80, 0x100)],
            e_version=99,
        )
        with self.assertRaisesRegex(ValueError, r"e_version"):
            fmxpkg.validate_static_elf64_wx(bad_version)

        bad_ehsize = self._build_synthetic_elf64(
            [(5, 0x100, 0x400000, 0x80, 0x80, 0x100)],
            e_ehsize=99,
        )
        with self.assertRaisesRegex(ValueError, r"e_ehsize"):
            fmxpkg.validate_static_elf64_wx(bad_ehsize)

    def test_validate_static_elf64_wx_p_align_validation(self) -> None:
        non_pow2 = self._build_synthetic_elf64(
            [(5, 0x100, 0x400000, 0x80, 0x80, 3)],
        )
        with self.assertRaisesRegex(ValueError, r"power of 2"):
            fmxpkg.validate_static_elf64_wx(non_pow2)

        misaligned = self._build_synthetic_elf64(
            [(5, 0x108, 0x400000, 0x80, 0x80, 0x1000)],
        )
        with self.assertRaisesRegex(ValueError, r"misaligned"):
            fmxpkg.validate_static_elf64_wx(misaligned)

        for valid_align in (0, 1):
            elf = self._build_synthetic_elf64(
                [(5, 0x100, 0x400000, 0x80, 0x80, valid_align)],
            )
            meta = fmxpkg.validate_static_elf64_wx(elf)
            self.assertEqual(meta["load_count"], 1)


if __name__ == "__main__":
    unittest.main()
