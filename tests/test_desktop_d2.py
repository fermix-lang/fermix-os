"""Unit tests for Mini-Xfce D2 pure-Fermix panel.fmx and windowed terminal.fmx."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_and_boot_qemu as qemu_build  # noqa: E402
import verify_governance as gov  # noqa: E402


class DesktopD2Tests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
