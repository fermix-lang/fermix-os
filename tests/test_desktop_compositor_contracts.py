"""Contract tests for the pure-Fermix Mini-Xfce desktop compositor subsystems.

Consolidates the historical D2/D3/D4 milestone fragments into a single
contract-scoped suite covering `panel.fmx`, `terminal.fmx`, `filer.fmx`, and
`desktop_iso.fmx` plus their HAL wiring and pure-Fermix invariants.
"""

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


class DesktopCompositorContractsTests(unittest.TestCase):
    # --- D2: panel.fmx + terminal.fmx -------------------------------------

    def test_d2_modules_registered_and_serial_markers_configured(self) -> None:
        self.assertIn("panel", qemu_build.KERNEL_MODULES)
        self.assertIn("terminal", qemu_build.KERNEL_MODULES)
        self.assertTrue((ROOT / "kernel" / "src" / "panel.fmx").is_file())
        self.assertTrue((ROOT / "kernel" / "src" / "terminal.fmx").is_file())

        self.assertTrue(
            any("[fermix-os] D2 PANEL ok |" in line for line in qemu_build.EXPECTED_SERIAL_LINES)
        )
        self.assertTrue(
            any(
                "[fermix-os] D2 TERMINAL ok |" in line
                for line in qemu_build.EXPECTED_SERIAL_LINES
            )
        )

    def test_d2_modules_pass_pure_fermix_hygiene_and_doc_ssot(self) -> None:
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_panel_fmx_contract_symbols_and_bounded_loops(self) -> None:
        src = (ROOT / "kernel" / "src" / "panel.fmx").read_text(encoding="utf-8")
        self.assertIn("module fermix_os_panel;", src)
        self.assertIn("pub resilient struct FbPanelLayout", src)
        self.assertIn("pub resilient struct PanelState", src)
        for symbol in (
            'export "C" fn fermix_panel_init',
            'export "C" fn panel_sync_windows',
            'export "C" fn panel_update_telemetry',
            'export "C" fn panel_hit_test',
            'export "C" fn fermix_panel_tick_clock',
            'export "C" fn fermix_panel_self_test',
        ):
            self.assertIn(symbol, src, f"Missing expected symbol `{symbol}` in panel.fmx")

        # Must use bounded loops and @no_recursion
        self.assertIn("@no_recursion", src)
        self.assertRegex(src, r"loop\s*\(\s*max\s*=\s*\d+\s*\)")
        self.assertIsNone(re.search(r"^\s*while\b", src, flags=re.MULTILINE))

    def test_terminal_fmx_contract_symbols_viewports_and_no_ambient_root(self) -> None:
        src = (ROOT / "kernel" / "src" / "terminal.fmx").read_text(encoding="utf-8")
        self.assertIn("module fermix_os_terminal;", src)
        self.assertIn("pub resilient struct FbTermViewport", src)
        self.assertIn("pub resilient struct TerminalState", src)
        for symbol in (
            'export "C" fn fermix_term_viewport_maximized',
            'export "C" fn fermix_term_viewport_floating',
            'export "C" fn fermix_term_init',
            'export "C" fn fermix_term_set_viewport',
            'export "C" fn fermix_term_bind_cap',
            'export "C" fn fermix_term_push_line',
            'export "C" fn fermix_term_scroll_up',
            'export "C" fn fermix_term_scroll_down',
            'export "C" fn fermix_term_input_byte',
            'export "C" fn fermix_term_dispatch_cmd',
            'export "C" fn fermix_terminal_self_test',
        ):
            self.assertIn(symbol, src, f"Missing expected symbol `{symbol}` in terminal.fmx")

        # Verify zero-ambient-root and zero-sudo constants are enforced
        self.assertIn("TERM_ERR_NO_AMBIENT_ROOT", src)
        self.assertIn("TERM_ERR_NO_SUDO", src)
        self.assertIn("@no_recursion", src)
        self.assertRegex(src, r"loop\s*\(\s*max\s*=\s*\d+\s*\)")
        self.assertIsNone(re.search(r"^\s*while\b", src, flags=re.MULTILINE))

    def test_hal_wires_d2_panel_and_terminal_self_tests(self) -> None:
        hal_src = (ROOT / "hal" / "x86_boot.fmx").read_text(encoding="utf-8")
        self.assertIn('extern "C" fn fermix_panel_self_test()', hal_src)
        self.assertIn('extern "C" fn fermix_terminal_self_test()', hal_src)
        self.assertIn("fermix_panel_self_test()", hal_src)
        self.assertIn("fermix_terminal_self_test()", hal_src)
        self.assertIn("[fermix-os] D2 PANEL ok |", hal_src)
        self.assertIn("[fermix-os] D2 TERMINAL ok |", hal_src)

    # --- D3: filer.fmx -----------------------------------------------------

    def test_d3_filer_module_registered_and_serial_marker_configured(self) -> None:
        self.assertIn("filer", qemu_build.KERNEL_MODULES)
        self.assertTrue((ROOT / "kernel" / "src" / "filer.fmx").is_file())
        self.assertTrue(
            any(
                "[fermix-os] D3 FILER ok |" in line and "PASS" in line
                for line in qemu_build.EXPECTED_SERIAL_LINES
            )
        )

    def test_d3_filer_passes_pure_fermix_hygiene_and_doc_ssot(self) -> None:
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_filer_fmx_contract_symbols_dual_ro_and_bounded_loops(self) -> None:
        src = (ROOT / "kernel" / "src" / "filer.fmx").read_text(encoding="utf-8")
        self.assertIn("module fermix_os_filer;", src)
        self.assertIn("pub resilient struct FilerLayout", src)
        self.assertIn("pub resilient struct FilerState", src)
        for symbol in (
            'export "C" fn fermix_filer_compute_layout',
            'export "C" fn fermix_filer_init',
            'export "C" fn fermix_filer_path_is_confined',
            'export "C" fn fermix_filer_mount_cap',
            'export "C" fn fermix_filer_attenuate_cap',
            'export "C" fn fermix_filer_revoke_cap',
            'export "C" fn filer_can_write',
            'export "C" fn fermix_filer_select_cap',
            'export "C" fn fermix_filer_nav_back',
            'export "C" fn fermix_filer_select_item',
            'export "C" fn fermix_filer_list_dir',
            'export "C" fn fermix_filer_open_file',
            'export "C" fn fermix_filer_open_selected',
            'export "C" fn fermix_filer_create_file',
            'export "C" fn fermix_filer_write_file',
            'export "C" fn fermix_filer_delete_file',
            'export "C" fn fermix_filer_hit_test',
            'export "C" fn fermix_filer_self_test',
        ):
            self.assertIn(symbol, src, f"Missing expected symbol `{symbol}` in filer.fmx")

        # Dual-layer read-only & zero-ambient-root enforcement constants
        self.assertIn("FILER_ERR_NO_AMBIENT_ROOT", src)
        self.assertIn("FILER_ERR_PATH_ESCAPE", src)
        self.assertIn("FILER_ERR_READ_ONLY", src)
        self.assertIn("FILER_FLAG_IMMUTABLE_ASSETS", src)

        # Must use @no_recursion and bounded loop(max = N) with zero while loops
        self.assertIn("@no_recursion", src)
        self.assertRegex(src, r"loop\s*\(\s*max\s*=\s*\d+\s*\)")
        self.assertIsNone(re.search(r"^\s*while\b", src, flags=re.MULTILINE))

    def test_hal_wires_d3_filer_self_test(self) -> None:
        hal_src = (ROOT / "hal" / "x86_boot.fmx").read_text(encoding="utf-8")
        self.assertIn('extern "C" fn fermix_filer_self_test()', hal_src)
        self.assertIn("fermix_filer_self_test()", hal_src)
        self.assertIn("[fermix-os] D3 FILER ok |", hal_src)

    # --- D4: desktop_iso.fmx ----------------------------------------------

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
