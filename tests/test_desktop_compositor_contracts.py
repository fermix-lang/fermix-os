"""Contract tests for the pure-Fermix Mini-Xfce desktop compositor subsystems.

Consolidates the historical D2/D3/D4 milestone fragments into a single
contract-scoped suite covering `panel.fmx`, `terminal.fmx`, `filer.fmx`, and
`desktop_iso.fmx` plus their HAL wiring and pure-Fermix invariants.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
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

    # --- wm_comp.fmx: overflow-free signed bounds & dirty-rect clipping ----

    def test_wm_comp_signed_bounds_and_dirty_clip_contracts(self) -> None:
        wm_src_path = ROOT / "kernel" / "src" / "wm_comp.fmx"
        src = wm_src_path.read_text(encoding="utf-8")

        # Source-level contract guards
        self.assertIn(
            "if panel_h < 0 || wm.topbar_h < 0 || wm.screen_h <= wm.topbar_h "
            "|| panel_h >= wm.screen_h - wm.topbar_h",
            src,
        )
        self.assertNotIn("wm.topbar_h + panel_h >= wm.screen_h", src)
        self.assertIn("if x >= wm.screen_w || y >= wm.screen_h", src)
        self.assertIn("if w >= wm.screen_w - x", src)
        self.assertIn("if h >= wm.screen_h - y", src)

        local_fermix1 = Path.home() / "tools" / "bin" / "fermix1"
        fermix1 = (
            os.environ.get("FERMIX1")
            or shutil.which("fermix1")
            or (str(local_fermix1) if local_fermix1.is_file() else None)
        )
        local_gcc = Path.home() / "tools" / "gcc16" / "bin" / "gcc"
        cc = (
            os.environ.get("CC")
            or (str(local_gcc) if local_gcc.is_file() else None)
            or shutil.which("gcc")
            or shutil.which("cc")
        )
        if not fermix1 or not cc:
            self.skipTest("fermix1 or C compiler not available")

        # Lower legacy `wm.inout.<method>(...)` sugar only in the temp copy so
        # newer fermix1 (which enforces E1007) can emit C23 directly.
        def _lower_wm_method(m: re.Match[str]) -> str:
            name = m.group(1)
            args = m.group(2).strip()
            target = "focus_highest_visible" if name == "highest_visible" else f"fermix_wm_{name}"
            if not args:
                return f"{target}(inout wm)"
            return f"{target}(inout wm, {args})"

        lowered = re.sub(r"wm\.inout\.([a-z_]+)\(([^)]*)\)", _lower_wm_method, src)

        harness_c = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "wm_comp_check.c"

int main(void) {
    if (fermix_wm_comp_self_test() != 0) return 1;

    static WmCompositor wm;
    memset(&wm, 0, sizeof(wm));
    if (fermix_wm_init(&wm, 1280, 800, 32, 1) != 0) return 2;
    if (fermix_wm_set_bottom_panel(&wm, 40) != 0) return 3;
    if (wm.bottom_panel_h != 40) return 4;

    if (fermix_wm_set_bottom_panel(&wm, 9223372036854775797LL) != -1) return 5;
    if (wm.bottom_panel_h != 40) return 6;

    wm.topbar_h = -5;
    if (fermix_wm_set_bottom_panel(&wm, 10) != -1) return 7;
    if (wm.bottom_panel_h != 40) return 8;

    wm.topbar_h = 800;
    if (fermix_wm_set_bottom_panel(&wm, 10) != -1) return 9;
    wm.topbar_h = 900;
    if (fermix_wm_set_bottom_panel(&wm, 10) != -1) return 10;

    memset(&wm, 0, sizeof(wm));
    if (fermix_wm_init(&wm, 1280, 800, 32, 1) != 0) return 11;

    if (fermix_wm_dirty_add(&wm, 9223372036854775792LL, 0, 32, 32) != 0) return 12;
    if (fermix_wm_dirty_count(&wm) != 0) return 13;

    if (fermix_wm_dirty_add(&wm, 100, 100,
                            9223372036854775797LL, 9223372036854775797LL) != 1) {
        return 14;
    }
    if (fermix_wm_dirty_count(&wm) != 1) return 15;
    WmRect r = {0};
    if (fermix_wm_dirty_get(&wm, 0, &r) != 1) return 16;
    if (r.x0 != 100 || r.y0 != 100 || r.x1 != 1280 || r.y1 != 800) return 17;

    fermix_wm_dirty_clear(&wm);
    if (fermix_wm_dirty_add(&wm, -10, -10, 50, 50) != 1) return 18;
    if (fermix_wm_dirty_count(&wm) != 1) return 19;
    if (fermix_wm_dirty_get(&wm, 0, &r) != 1) return 20;
    if (r.x0 != 0 || r.y0 != 0 || r.x1 != 40 || r.y1 != 40) return 21;

    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fmx_tmp = td_path / "wm_comp_check.fmx"
            fmx_tmp.write_text(lowered, encoding="utf-8")
            prefix = td_path / "wm_comp_check"
            emit = subprocess.run(
                [fermix1, "emit", "--lib", str(fmx_tmp), str(prefix)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit.returncode, 0, f"emit wm_comp failed: {emit.stderr}")

            harness_path = td_path / "harness.c"
            harness_path.write_text(harness_c, encoding="utf-8")
            exe = td_path / "harness"
            comp = subprocess.run(
                [
                    cc,
                    "-pipe",
                    "-std=c2x",
                    "-O1",
                    "-Wall",
                    "-Wextra",
                    "-fsanitize=undefined",
                    "-fno-sanitize-recover=all",
                    "-I",
                    str(td_path),
                    str(harness_path),
                    "-o",
                    str(exe),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, f"compile failed: {comp.stderr}")

            run = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(
                run.returncode,
                0,
                f"runtime failed (rc={run.returncode}): {run.stderr}",
            )

    def test_terminal_bind_cap_rejects_duplicate_name(self) -> None:
        term_src_path = ROOT / "kernel" / "src" / "terminal.fmx"
        src = term_src_path.read_text(encoding="utf-8")

        # Source-level duplicate guard check
        self.assertIn("return -3;", src)

        local_fermix1 = Path.home() / "tools" / "bin" / "fermix1"
        fermix1 = (
            os.environ.get("FERMIX1")
            or shutil.which("fermix1")
            or (str(local_fermix1) if local_fermix1.is_file() else None)
        )
        local_gcc = Path.home() / "tools" / "gcc16" / "bin" / "gcc"
        cc = (
            os.environ.get("CC")
            or (str(local_gcc) if local_gcc.is_file() else None)
            or shutil.which("gcc")
            or shutil.which("cc")
        )
        if not fermix1 or not cc:
            self.skipTest("fermix1 or C compiler not available")

        method_map = {
            "grid": "recompute_grid",
            "viewport_maximized": "fermix_term_viewport_maximized",
            "viewport_floating": "fermix_term_viewport_floating",
            "ring_slot": "alloc_ring_slot",
            "input_cursor": "recompute_input_cursor",
            "push_line": "fermix_term_push_line",
            "input_token": "eq_input_token",
            "short_tag": "push_short_tag",
            "term_cap": "find_term_cap",
            "input_byte": "fermix_term_input_byte",
            "dispatch_cmd": "fermix_term_dispatch_cmd",
            "cmd_4": "feed_cmd_4",
            "init": "fermix_term_init",
            "set_viewport": "fermix_term_set_viewport",
            "bind_cap": "fermix_term_bind_cap",
            "scroll_up": "fermix_term_scroll_up",
            "scroll_down": "fermix_term_scroll_down",
        }

        def _lower_term_method(m: re.Match[str]) -> str:
            recv = m.group(1)
            name = m.group(2)
            args = m.group(3).strip()
            target = method_map[name]
            if not args:
                return f"{target}(inout {recv})"
            return f"{target}(inout {recv}, {args})"

        lowered = re.sub(
            r"\b([a-zA-Z_][a-zA-Z0-9_.]*)\.inout\.([a-z0-9_]+)\(([^)]*)\)",
            _lower_term_method,
            src,
        )

        harness_c = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "terminal_check.c"

int main(void) {
    if (fermix_terminal_self_test() != 0) return 1;

    static TerminalState t;
    memset(&t, 0, sizeof(t));
    if (fermix_term_init(&t, 1280, 800, 32, 1) != 0) return 2;

    TermTextBuf docs = {0};
    docs.bytes[0] = 'd';
    docs.bytes[1] = 'o';
    docs.bytes[2] = 'c';
    docs.bytes[3] = 's';
    docs.len = 4;
    if (fermix_term_bind_cap(&t, &docs, 1u) != 0) return 3;
    if (fermix_term_bind_cap(&t, &docs, 0u) != -3) return 4;

    TermTextBuf tmp = {0};
    tmp.bytes[0] = 't';
    tmp.bytes[1] = 'm';
    tmp.bytes[2] = 'p';
    tmp.len = 3;
    if (fermix_term_bind_cap(&t, &tmp, 3u) != 1) return 5;

    const char *cmd = "ls @docs";
    for (size_t i = 0; cmd[i] != '\0'; i++) {
        fermix_term_input_byte(&t, (uint8_t)cmd[i]);
    }
    if (fermix_term_dispatch_cmd(&t) != 3) return 6;
    if (t.last_ls_cap_idx != 0) return 7;
    if (t.cap_rights[0] != 1u) return 8;

    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fmx_tmp = td_path / "terminal_check.fmx"
            fmx_tmp.write_text(lowered, encoding="utf-8")
            prefix = td_path / "terminal_check"
            emit = subprocess.run(
                [fermix1, "emit", "--lib", str(fmx_tmp), str(prefix)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit.returncode, 0, f"emit terminal failed: {emit.stderr}")

            harness_path = td_path / "harness.c"
            harness_path.write_text(harness_c, encoding="utf-8")
            exe = td_path / "harness"
            comp = subprocess.run(
                [
                    cc,
                    "-pipe",
                    "-std=c2x",
                    "-O1",
                    "-Wall",
                    "-Wextra",
                    "-fsanitize=undefined",
                    "-fno-sanitize-recover=all",
                    "-I",
                    str(td_path),
                    str(harness_path),
                    "-o",
                    str(exe),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, f"compile failed: {comp.stderr}")

            run = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(
                run.returncode,
                0,
                f"runtime failed (rc={run.returncode}): {run.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
