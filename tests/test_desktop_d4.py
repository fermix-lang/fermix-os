"""Unit tests for Mini-Xfce D4 Ring-3 CR3 isolation & FMX1 hot-upgrade (desktop_iso.fmx)."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_and_boot_qemu as qemu_build  # noqa: E402
import build_uefi_iso as uefi_build  # noqa: E402
import verify_governance as gov  # noqa: E402


class DesktopD4Tests(unittest.TestCase):
    def test_d4_desktop_iso_registered_in_multiboot_and_uefi_with_markers(self) -> None:
        self.assertIn("desktop_iso", qemu_build.KERNEL_MODULES)
        self.assertIn("desktop_iso", uefi_build.UEFI_KERNEL_MODULES)
        self.assertTrue((ROOT / "kernel" / "src" / "desktop_iso.fmx").is_file())
        self.assertTrue(
            any(
                "[fermix-os] D4 RING3_HOTUPG ok |" in line
                and "fmx1_upg=v1.0.0->v1.1.0 PASS" in line
                for line in qemu_build.EXPECTED_SERIAL_LINES
            )
        )
        self.assertTrue(
            any(
                "[fermix-uefi] D4 RING3_HOTUPG ok |" in line
                and "fmx1_upg=v1.0.0->v1.1.0 PASS" in line
                for line in uefi_build.EXPECTED_UEFI_SERIAL_MARKERS
            )
        )

    def test_d4_passes_pure_fermix_hygiene_and_doc_ssot(self) -> None:
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_toolchain_pinned_to_latest_fermix1_commit(self) -> None:
        toolchain = (ROOT / "TOOLCHAIN.toml").read_text(encoding="utf-8")
        self.assertIn("651bb1dcac8131a858561d4f7fda2213e1e64ee9", toolchain)

    def test_desktop_iso_fmx_contract_symbols_invariants_and_bounded_loops(self) -> None:
        src = (ROOT / "kernel" / "src" / "desktop_iso.fmx").read_text(encoding="utf-8")
        self.assertIn("module fermix_os_desktop_iso;", src)
        self.assertIn("pub resilient struct Fmx1BundleDesc", src)
        self.assertIn("pub resilient struct DesktopIsoState", src)
        for symbol in (
            'export "C" fn fermix_desktop_iso_crc32',
            'export "C" fn fermix_desktop_iso_init',
            'export "C" fn fermix_desktop_iso_bind_window',
            'export "C" fn fermix_desktop_iso_verify_all_cr3_distinct',
            'export "C" fn fermix_desktop_iso_contain_fault',
            'export "C" fn fermix_desktop_iso_window_cr3',
            'export "C" fn fermix_desktop_iso_window_pid',
            'export "C" fn fermix_desktop_iso_isolated_count',
            'export "C" fn fermix_desktop_iso_register_comp',
            'export "C" fn fermix_desktop_iso_parse_fmx1',
            'export "C" fn fermix_desktop_iso_hot_upgrade',
            'export "C" fn fermix_desktop_iso_comp_generation',
            'export "C" fn fermix_desktop_iso_comp_semver_packed',
            'export "C" fn fermix_desktop_iso_demo_upgrade_panel',
            'export "C" fn fermix_desktop_iso_self_test',
        ):
            self.assertIn(symbol, src, f"Missing expected symbol `{symbol}` in desktop_iso.fmx")

        for const_name in (
            "DISO_MAX_WINDOWS",
            "DISO_FMX1_MAGIC",
            "DISO_ERR_DUP_CR3",
            "DISO_ERR_CR3_VIOLATION",
            "DISO_ERR_BAD_MAGIC",
            "DISO_ERR_BAD_CRC",
            "DISO_ERR_CAP_DENIED",
            "DISO_ERR_DOWNGRADE",
            "DISO_ERR_ROLLED_BACK",
        ):
            self.assertIn(const_name, src, f"Missing expected constant `{const_name}`")

        # Pure-Fermix boundedness: @no_recursion, loop(max = N), zero while loops
        self.assertIn("@no_recursion", src)
        self.assertRegex(src, r"loop\s*\(\s*max\s*=\s*\d+\s*\)")
        self.assertIsNone(re.search(r"^\s*while\b", src, flags=re.MULTILINE))

    def test_hal_multiboot_and_uefi_wire_d4_ring3_hot_upgrade(self) -> None:
        x86_hal = (ROOT / "hal" / "x86_boot.fmx").read_text(encoding="utf-8")
        self.assertIn('extern "C" fn fermix_desktop_iso_self_test()', x86_hal)
        self.assertIn("fermix_desktop_iso_self_test()", x86_hal)
        self.assertIn("[fermix-os] D4 RING3_HOTUPG ok |", x86_hal)

        uefi_hal = (ROOT / "hal" / "uefi_boot.fmx").read_text(encoding="utf-8")
        self.assertIn("fermix_desktop_iso_init(", uefi_hal)
        self.assertIn("fermix_desktop_iso_bind_window(", uefi_hal)
        self.assertIn("fermix_desktop_iso_demo_upgrade_panel(", uefi_hal)
        self.assertIn("fermix_desktop_iso_self_test()", uefi_hal)
        self.assertIn("[fermix-uefi] D4 RING3_HOTUPG ok |", uefi_hal)


if __name__ == "__main__":
    unittest.main()
