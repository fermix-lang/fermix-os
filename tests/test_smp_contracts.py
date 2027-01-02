"""Contract tests for pure-Fermix SMP registration and verification (`kernel/src/smp.fmx`)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class SmpContractsTests(unittest.TestCase):
    def test_smp_lapic_and_sparse_ap_ubsan_contract(self) -> None:
        smp_src_path = ROOT / "kernel" / "src" / "smp.fmx"
        src = smp_src_path.read_text(encoding="utf-8")

        # Source-level contract checks
        self.assertIn("module fermix_os_smp;", src)
        self.assertIn("pub resilient struct SmpState", src)
        self.assertIn("s.bsp_lapic_id == lapic_id", src)
        self.assertIn("cpu_idx == 1 || s.ap_lapic_id < 0", src)
        self.assertIn("fermix_smp_total_sched_tasks(inout s)", src)
        self.assertNotIn("s.inout.", src)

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

        harness_c = r"""
#include <stdint.h>
#include <string.h>
#include "smp_check.c"

static int setup_valid_base(SmpState *s, int64_t bsp_lapic, int64_t discovered) {
    memset(s, 0, sizeof(*s));
    if (fermix_smp_init(s, bsp_lapic) != 0) return 1;
    if (fermix_smp_record_acpi(s, 1, 1, 17, 24, discovered) != 0) return 2;
    if (fermix_smp_record_cap_grant(s, 0, 1) != 0) return 3;
    if (fermix_smp_record_cap_revoke_check(s, 0, 0, -2) != 0) return 4;
    return 0;
}

int main(void) {
    // 1. Built-in self-test must pass.
    if (fermix_smp_self_test() != 0) return 1;

    // 2. Duplicate cpu_idx returns -2; duplicate lapic_id (BSP or AP) returns -3
    //    without mutating online_cpus or cpu_online[cpu_idx].
    static SmpState s;
    if (setup_valid_base(&s, 4, 4) != 0) return 2;
    if (fermix_smp_register_cpu(&s, 1, 7) != 2) return 3;
    if (fermix_smp_register_cpu(&s, 1, 9) != -2) return 4;
    if (s.online_cpus != 2 || s.cpu_lapic_id[1] != 7) return 5;

    if (fermix_smp_register_cpu(&s, 2, 4) != -3) return 6;
    if (s.online_cpus != 2 || s.cpu_online[2] != 0 || s.cpu_lapic_id[2] != -1) return 7;

    if (fermix_smp_register_cpu(&s, 2, 7) != -3) return 8;
    if (s.online_cpus != 2 || s.cpu_online[2] != 0 || s.cpu_lapic_id[2] != -1) return 9;

    // 3. Sparse AP topology: BSP slot 0 + AP slot 2 (slot 1 offline) passes verify.
    if (setup_valid_base(&s, 0, 3) != 0) return 10;
    if (fermix_smp_register_cpu(&s, 2, 12) != 2) return 11;
    if (s.ap_lapic_id != 12) return 12;
    if (fermix_smp_record_ticks(&s, 0, 5) != 0) return 13;
    if (fermix_smp_record_ticks(&s, 2, 6) != 0) return 14;
    if (fermix_smp_dispatch_task(&s, 0, 101) != 1) return 15;
    if (fermix_smp_dispatch_task(&s, 2, 102) != 2) return 16;
    if (fermix_smp_complete_task(&s, 0, 101, 0xAAAA) != 1) return 17;
    if (fermix_smp_complete_task(&s, 2, 102, 0xBBBB) != 2) return 18;
    if (fermix_smp_verify(&s, 2, 2) != 0) return 19;

    // 4. Slot >= 2 with zero ticks fails -5.
    if (fermix_smp_record_ticks(&s, 2, 0) != 0) return 20;
    if (fermix_smp_verify(&s, 2, 2) != -5) return 21;
    if (fermix_smp_record_ticks(&s, 2, 6) != 0) return 22;

    // 5. Slot >= 2 with zero tasks fails -6.
    if (setup_valid_base(&s, 0, 3) != 0) return 23;
    if (fermix_smp_register_cpu(&s, 2, 12) != 2) return 24;
    if (fermix_smp_record_ticks(&s, 0, 5) != 0) return 25;
    if (fermix_smp_record_ticks(&s, 2, 6) != 0) return 26;
    if (fermix_smp_dispatch_task(&s, 0, 201) != 1) return 27;
    if (fermix_smp_dispatch_task(&s, 0, 202) != 2) return 28;
    if (fermix_smp_complete_task(&s, 0, 201, 0x1) != 1) return 29;
    if (fermix_smp_complete_task(&s, 0, 202, 0x2) != 2) return 30;
    if (fermix_smp_verify(&s, 2, 2) != -6) return 31;

    // 6. Duplicate lapic_id injected directly into state fails verify with -4.
    if (setup_valid_base(&s, 0, 3) != 0) return 32;
    if (fermix_smp_register_cpu(&s, 1, 1) != 2) return 33;
    if (fermix_smp_register_cpu(&s, 2, 2) != 3) return 34;
    if (fermix_smp_record_ticks(&s, 0, 3) != 0) return 35;
    if (fermix_smp_record_ticks(&s, 1, 3) != 0) return 36;
    if (fermix_smp_record_ticks(&s, 2, 3) != 0) return 37;
    if (fermix_smp_dispatch_task(&s, 0, 1) != 1) return 38;
    if (fermix_smp_dispatch_task(&s, 1, 2) != 2) return 39;
    if (fermix_smp_dispatch_task(&s, 2, 3) != 3) return 40;
    if (fermix_smp_complete_task(&s, 0, 1, 0x10) != 1) return 41;
    if (fermix_smp_complete_task(&s, 1, 2, 0x20) != 2) return 42;
    if (fermix_smp_complete_task(&s, 2, 3, 0x30) != 3) return 43;
    if (fermix_smp_verify(&s, 3, 3) != 0) return 44;

    s.cpu_lapic_id[2] = 1; // collides with slot 1 AP
    if (fermix_smp_verify(&s, 3, 3) != -4) return 45;

    s.cpu_lapic_id[2] = 0; // collides with slot 0 BSP
    if (fermix_smp_verify(&s, 3, 3) != -4) return 46;

    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            prefix = td_path / "smp_check"
            emit = subprocess.run(
                [fermix1, "emit", "--lib", str(smp_src_path), str(prefix)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit.returncode, 0, f"emit smp failed: {emit.stderr}")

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
