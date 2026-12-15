"""Unit tests for Mini-Xfce D3 pure-Fermix capability file manager (filer.fmx)."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_and_boot_qemu as qemu_build  # noqa: E402
import verify_governance as gov  # noqa: E402


class DesktopD3Tests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
