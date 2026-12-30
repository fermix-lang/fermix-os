"""Unit tests for fermix-os toolchain contract, kernel hygiene, and governance."""

from __future__ import annotations

import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import bootstrap_compiler as bc  # noqa: E402
import build_and_boot_qemu as qemu_build  # noqa: E402
import build_uefi_iso as uefi_build  # noqa: E402
import verify_governance as gov  # noqa: E402


class FermixOsHarnessTests(unittest.TestCase):
    def test_toolchain_contract_pins_40_char_sha(self) -> None:
        contract = bc.load_toolchain_contract(ROOT / "TOOLCHAIN.toml")
        self.assertEqual(contract.repo, "fermix-lang/fermix")
        self.assertIn(len(contract.ref), (40, 64))
        self.assertEqual(contract.bootstrap, "seed")

    def test_governance_gates_pass_on_repo(self) -> None:
        self.assertEqual(gov.check_required_and_forbidden_files(ROOT), [])
        self.assertEqual(gov.check_toolchain_contract(ROOT), [])
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_hal_fmx_governance(ROOT), [])
        self.assertEqual(gov.check_actions_sha_pinning(ROOT), [])
        self.assertEqual(gov.check_test_naming_hygiene(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_kernel_modules_present_and_hygienic(self) -> None:
        self.assertIn("sched", qemu_build.KERNEL_MODULES)
        self.assertIn("spsc", qemu_build.KERNEL_MODULES)
        self.assertIn("virtio", qemu_build.KERNEL_MODULES)
        self.assertIn("proc", qemu_build.KERNEL_MODULES)
        self.assertIn("vfs", qemu_build.KERNEL_MODULES)
        self.assertIn("shell", qemu_build.KERNEL_MODULES)
        self.assertIn("smp", qemu_build.KERNEL_MODULES)
        self.assertIn("hybrid_sched", qemu_build.KERNEL_MODULES)
        self.assertIn("hid", qemu_build.KERNEL_MODULES)
        self.assertIn("fb", qemu_build.KERNEL_MODULES)
        self.assertIn("wm_comp", qemu_build.KERNEL_MODULES)
        self.assertTrue((ROOT / "boot" / "x86_64" / "ap_trampoline.S").is_file())
        self.assertFalse((ROOT / "boot" / "freestanding_shim").exists())
        self.assertFalse((ROOT / "boot" / "x86_64" / "hal.c").exists())
        self.assertFalse((ROOT / "boot" / "x86_64" / "fmx_trap.h").exists())
        self.assertIn("swapgs", (ROOT / "boot" / "x86_64" / "isr.S").read_text(encoding="utf-8"))
        for mod in qemu_build.HAL_MODULES:
            self.assertTrue((ROOT / "hal" / f"{mod}.fmx").is_file())
        for mod in qemu_build.KERNEL_MODULES:
            self.assertTrue((ROOT / "kernel" / "src" / f"{mod}.fmx").is_file())
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])

    def test_pr_metadata_accepts_plain_and_collapsed_zh_and_fast_track(self) -> None:
        legacy = (
            "## 简体中文\n\n内核改动\n\n## Summary\n\nKernel change.\n\n"
            "## Verification\n\n- [x] QEMU\n"
        )
        collapsed = (
            "<details>\n<summary>简体中文</summary>\n\n内核改动\n</details>\n\n"
            "## Summary\n\nKernel change.\n\n## Verification\n\n- [x] QEMU\n"
        )
        for body in (legacy, collapsed):
            self.assertEqual(
                gov.check_pr_metadata("feat(kernel): add frame allocator", body), []
            )

        missing = "## Summary\n\nKernel.\n\n## Verification\n\n- [x] QEMU\n"
        errors = gov.check_pr_metadata("feat(kernel): add frame allocator", missing)
        self.assertTrue(any("简体中文" in err for err in errors))

        late = "## Summary\n\nKernel.\n\n" + collapsed
        errors = gov.check_pr_metadata("feat(kernel): add frame allocator", late)
        self.assertTrue(any("before `## Summary`" in err for err in errors))

        self.assertEqual(
            gov.parse_pr_labels("agent:ready, human:fast-track ,"),
            {"agent:ready", "human:fast-track"},
        )
        self.assertEqual(
            gov.check_pr_metadata(
                "",
                "",
                pr_labels={"human:fast-track"},
            ),
            [],
        )

    def test_toolchain_contract_accepts_sha1_and_sha256_and_rejects_invalid(self) -> None:
        sha1 = "a" * 40
        sha256 = "0123456789abcdef" * 4
        self.assertIs(bc.SHA40_RE, bc.COMMIT_SHA_RE)
        with tempfile.TemporaryDirectory() as td:
            for valid_ref in (sha1, sha256):
                toml_path = Path(td) / "TOOLCHAIN.toml"
                toml_path.write_text(
                    f'[compiler]\nrepo = "fermix-lang/fermix"\nref = "{valid_ref}"\n'
                    'bootstrap = "seed"\n',
                    encoding="utf-8",
                )
                contract = bc.load_toolchain_contract(toml_path)
                self.assertEqual(contract.ref, valid_ref)

            for bad_ref in (
                "a" * 7,
                "a" * 39,
                "a" * 41,
                "a" * 63,
                "a" * 65,
                "A" * 40,
                "A" * 64,
                "g" * 40,
                "g" * 64,
                "main",
            ):
                toml_path = Path(td) / "TOOLCHAIN.toml"
                toml_path.write_text(
                    f'[compiler]\nrepo = "fermix-lang/fermix"\nref = "{bad_ref}"\n'
                    'bootstrap = "seed"\n',
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad_ref}"):
                    bc.load_toolchain_contract(toml_path)

    def test_actions_sha_pinning_accepts_sha1_and_sha256_and_rejects_invalid(self) -> None:
        sha1 = "a" * 40
        sha256 = "0123456789abcdef" * 4
        self.assertIsNotNone(gov.SHA_PIN_RE.match(f"actions/checkout@{sha1}"))
        self.assertIsNotNone(gov.SHA_PIN_RE.match(f"actions/checkout@{sha256}"))
        for bad in (
            "actions/checkout@v7",
            f"actions/checkout@{'a' * 7}",
            f"actions/checkout@{'a' * 39}",
            f"actions/checkout@{'a' * 41}",
            f"actions/checkout@{'a' * 63}",
            f"actions/checkout@{'a' * 65}",
            f"actions/checkout@{'g' * 64}",
        ):
            self.assertIsNone(gov.SHA_PIN_RE.match(bad), f"expected rejection for {bad}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  t:\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{sha1} # v7\n"
                f"      - uses: astral-sh/setup-uv@{sha256} # v10.4.2\n",
                encoding="utf-8",
            )
            self.assertEqual(gov.check_actions_sha_pinning(root), [])


    def test_test_naming_hygiene_rejects_fragmented_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tests_dir = root / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "test_contract.py").write_text("", encoding="utf-8")
            (tests_dir / "test_desktop_d2.py").write_text("", encoding="utf-8")
            (tests_dir / "test_patch_42.py").write_text("", encoding="utf-8")
            (tests_dir / "Bad-Name.py").write_text("", encoding="utf-8")
            errors = gov.check_test_naming_hygiene(root)
            self.assertFalse(any("test_contract.py" in err for err in errors), errors)
            self.assertTrue(any("test_desktop_d2.py" in err for err in errors), errors)
            self.assertTrue(any("test_patch_42.py" in err for err in errors), errors)
            self.assertTrue(any("Bad-Name.py" in err for err in errors), errors)

    def test_vmm_map_2m_wx_and_user_policy_contract(self) -> None:
        src = (ROOT / "kernel" / "src" / "vmm.fmx").read_text(encoding="utf-8")
        start = src.index('export "C" fn fermix_vmm_map_2m')
        end = src.index('export "C" fn fermix_vmm_unmap_4k')
        body = src[start:end]
        self.assertIn("perm_mode == PERM_RWX_FORBIDDEN", body)
        self.assertIn("perm_mode == PERM_USER_RWX_FORBIDDEN", body)
        self.assertIn("return -3;", body)
        self.assertIn("allow_user", body)
        self.assertIn("child_table(0, pml4_i, allow_user)", body)
        self.assertIn("child_table(pdpt_t, pdpt_i, allow_user)", body)
        self.assertIn("export \"C\" fn fermix_vmm_self_test_2m()", src)
        self.assertIn("export \"C\" fn fermix_vmm_verify_wx_2m(", src)

    def test_vmm_page_table_guard_contracts(self) -> None:
        src = (ROOT / "kernel" / "src" / "vmm.fmx").read_text(encoding="utf-8")
        ensure_start = src.index("fn ensure_child_table(")
        ensure_end = src.index('export "C" fn fermix_vmm_init')
        ensure_body = src[ensure_start:ensure_end]
        self.assertNotIn("existing | pte_user()", ensure_body)
        self.assertIn("(existing & pte_user()) == 0", ensure_body)
        self.assertIn("return -3;", ensure_body)

        map4k_start = src.index('export "C" fn fermix_vmm_map_4k')
        map4k_end = src.index('export "C" fn fermix_vmm_map_2m')
        map4k_body = src[map4k_start:map4k_end]
        self.assertIn("PHYS_ADDR_LIMIT", map4k_body)
        self.assertIn("phys >= PHYS_ADDR_LIMIT", map4k_body)

        map2m_start = src.index('export "C" fn fermix_vmm_map_2m')
        map2m_end = src.index('export "C" fn fermix_vmm_unmap_4k')
        map2m_body = src[map2m_start:map2m_end]
        self.assertIn("phys >= PHYS_ADDR_LIMIT", map2m_body)
        self.assertIn("let existing = vmm.entries[pd_pos];", map2m_body)
        self.assertIn("if (existing & pte_present()) != 0", map2m_body)
        self.assertIn("return -8;", map2m_body)

    def test_cap_dir_path_safe_confines_segments_and_controls(self) -> None:
        src = (ROOT / "kernel" / "src" / "cap.fmx").read_text(encoding="utf-8")
        start = src.index('export "C" fn fermix_cap_dir_path_safe')
        end = src.index('export "C" fn fermix_cap_ephemeral_use_and_burn')
        body = src[start:end]
        self.assertIn("p.bytes[len - 1] == 47", body)
        self.assertIn("ch < 32 || ch == 92", body)
        self.assertIn("seg_len == 1 && p.bytes[seg_start] == 46", body)
        self.assertIn("final_len == 1 && p.bytes[seg_start] == 46", body)
        self.assertIn("final_len == 2", body)
        self.assertIn("return -26;", src)
        self.assertIn("return -30;", src)

    def test_vmm_guards_regression_matrix(self) -> None:
        src = (ROOT / "kernel" / "src" / "vmm.fmx").read_text(encoding="utf-8")
        phys_limit = 1 << 52
        self.assertIn(f"const PHYS_ADDR_LIMIT: i64 = {phys_limit};", src)

        # ensure_child_table: large-page conflict -> -2, supervisor promotion -> -3.
        ensure_body = src[
            src.index("fn ensure_child_table(") : src.index('export "C" fn fermix_vmm_init')
        ]
        self.assertIn("if (existing & pte_ps_2m()) != 0", ensure_body)
        self.assertIn("return -2;", ensure_body)
        self.assertIn("if allow_user != 0 && (existing & pte_user()) == 0", ensure_body)
        self.assertIn("return -3;", ensure_body)
        self.assertNotIn("existing | pte_user()", ensure_body)

        # clone_kernel must strip pte_user() from shared kernel PDPT[0] entry.
        clone_body = src[
            src.index('export "C" fn fermix_vmm_clone_kernel') : src.index(
                'export "C" fn fermix_vmm_map_4k'
            )
        ]
        self.assertIn("if (shared_kernel_pd & pte_user()) != 0", clone_body)
        self.assertIn("shared_kernel_pd = shared_kernel_pd ^ pte_user();", clone_body)

        # Both map_4k and map_2m must reject phys >= 1<<52 with -2.
        map4k_body = src[
            src.index('export "C" fn fermix_vmm_map_4k') : src.index(
                'export "C" fn fermix_vmm_map_2m'
            )
        ]
        map2m_body = src[
            src.index('export "C" fn fermix_vmm_map_2m') : src.index(
                'export "C" fn fermix_vmm_unmap_4k'
            )
        ]
        for label, body in (("map_4k", map4k_body), ("map_2m", map2m_body)):
            guard = re.search(
                r"if\s+phys\s*>=\s*PHYS_ADDR_LIMIT\s*\{\s*return\s+-2;",
                body,
            )
            self.assertIsNotNone(guard, f"{label} missing phys >= PHYS_ADDR_LIMIT -> -2 guard")

        # map_2m must reject existing present PD entries (4K PT or 2M leaf) with -8 before writing.
        overwrite_guard = re.search(
            r"let\s+existing\s*=\s*vmm\.entries\[pd_pos\];\s*"
            r"if\s*\(existing\s*&\s*pte_present\(\)\)\s*!=\s*0\s*\{\s*return\s+-8;",
            map2m_body,
        )
        self.assertIsNotNone(
            overwrite_guard,
            "map_2m missing existing PD entry overwrite guard -> -8",
        )
        assert overwrite_guard is not None
        self.assertLess(overwrite_guard.start(), map2m_body.index("vmm.entries[pd_pos] ="))

        # Behavioral reference check mirroring the exact VMM guard decisions.
        def check_phys_limit(phys: int, align: int) -> int:
            if (phys & (align - 1)) != 0 or phys < 0:
                return -1
            if phys >= phys_limit:
                return -2
            return 0

        self.assertEqual(check_phys_limit(phys_limit, 4096), -2)
        self.assertEqual(check_phys_limit(phys_limit, 2097152), -2)
        self.assertEqual(check_phys_limit(phys_limit + 4096, 4096), -2)
        self.assertEqual(check_phys_limit(phys_limit - 4096, 4096), 0)
        self.assertEqual(check_phys_limit(phys_limit - 2097152, 2097152), 0)
        self.assertEqual(check_phys_limit(-4096, 4096), -1)

    def test_cap_dir_path_safe_regression_matrix(self) -> None:
        src = (ROOT / "kernel" / "src" / "cap.fmx").read_text(encoding="utf-8")
        body = src[
            src.index('export "C" fn fermix_cap_dir_path_safe') : src.index(
                'export "C" fn fermix_cap_ephemeral_use_and_burn'
            )
        ]
        for snippet in (
            "if len <= 0 || len > 32",
            "if p.bytes[0] == 47 || p.bytes[len - 1] == 47",
            "if ch < 32 || ch == 92",
            "if seg_len == 0",
            "if seg_len == 1 && p.bytes[seg_start] == 46",
            "if seg_len == 2 && p.bytes[seg_start] == 46 && p.bytes[seg_start + 1] == 46",
            "if final_len == 0",
            "if final_len == 1 && p.bytes[seg_start] == 46",
            "if final_len == 2 && p.bytes[seg_start] == 46 && p.bytes[seg_start + 1] == 46",
        ):
            self.assertIn(snippet, body, f"missing DirCap path guard: {snippet}")

        self_test = src[src.index('export "C" fn fermix_cap_self_test') :]
        for rc in (-19, -20, -26, -27, -28, -29, -30):
            self.assertIn(f"return {rc};", self_test)

        # Mirror fermix_cap_dir_path_safe byte-level rules against traversal/control edge cases.
        def dir_path_safe(raw: bytes) -> int:
            length = len(raw)
            if length <= 0 or length > 32:
                return -7
            if raw[0] == 47 or raw[length - 1] == 47:
                return -7
            seg_start = 0
            for i, ch in enumerate(raw):
                if ch < 32 or ch == 92:
                    return -7
                if ch == 47:
                    seg_len = i - seg_start
                    if seg_len == 0:
                        return -7
                    if seg_len == 1 and raw[seg_start] == 46:
                        return -7
                    if seg_len == 2 and raw[seg_start] == 46 and raw[seg_start + 1] == 46:
                        return -7
                    seg_start = i + 1
            final_len = length - seg_start
            if final_len == 0:
                return -7
            if final_len == 1 and raw[seg_start] == 46:
                return -7
            if final_len == 2 and raw[seg_start] == 46 and raw[seg_start + 1] == 46:
                return -7
            return 0

        for rejected in (
            b"",
            b"a" * 33,
            b"/a",
            b"a/",
            b"a//b",
            b"..",
            b"../a",
            b"a/..",
            b"a/../b",
            b".",
            b"./a",
            b"./a.",
            b"a/.",
            b"a/./b",
            b"a\\b",
            b"\\a",
            b"a\nb",
            b"a\x00b",
            b"a\x1fb",
        ):
            self.assertEqual(dir_path_safe(rejected), -7, f"should reject {rejected!r}")

        for allowed in (b"a", b"d/a", b"docs/readme.md", b"dir/.hidden", b"a..b", b"a" * 32):
            self.assertEqual(dir_path_safe(allowed), 0, f"should allow {allowed!r}")

    def test_heap_overflow_and_cap_unknown_kind_guards(self) -> None:
        import os
        import shutil
        import subprocess

        heap_src = (ROOT / "kernel" / "src" / "heap.fmx").read_text(encoding="utf-8")
        self.assertIn("const I64_MAX: i64 = 9223372036854775807;", heap_src)
        init_body = heap_src[
            heap_src.index('export "C" fn fermix_heap_init') : heap_src.index("fn alloc_slab32(")
        ]
        self.assertIn("arena_base > I64_MAX - HEAP_TOTAL_BYTES", init_body)
        alloc_blk_body = heap_src[
            heap_src.index("fn alloc_blocks(") : heap_src.index('export "C" fn fermix_heap_alloc')
        ]
        self.assertIn("if size <= 0 || size > BLOCK_COUNT * BLOCK_GRANULE {", alloc_blk_body)
        self.assertLess(
            alloc_blk_body.index("size > BLOCK_COUNT * BLOCK_GRANULE"),
            alloc_blk_body.index("let needed = (size + BLOCK_GRANULE - 1) >> 6;"),
        )
        free_body = heap_src[
            heap_src.index('export "C" fn fermix_heap_free') : heap_src.index(
                'export "C" fn fermix_heap_self_test'
            )
        ]
        self.assertIn(
            "if h.base_addr <= 0 || h.base_addr > I64_MAX - HEAP_TOTAL_BYTES {",
            free_body,
        )
        self.assertLess(
            free_body.index("h.base_addr > I64_MAX - HEAP_TOTAL_BYTES"),
            free_body.index("addr >= h.base_addr + HEAP_TOTAL_BYTES"),
        )

        cap_src = (ROOT / "kernel" / "src" / "cap.fmx").read_text(encoding="utf-8")
        mint_body = cap_src[
            cap_src.index('export "C" fn fermix_cap_mint') : cap_src.index(
                'export "C" fn fermix_cap_check'
            )
        ]
        self.assertIn("CapKind.None => true,", mint_body)
        self.assertIn("CapKind.Unknown => true,", mint_body)
        self.assertIn("return CAP_ERR_BAD_KIND;", mint_body)

        env = os.environ.copy()
        fermix1 = shutil.which("fermix1", path=env.get("PATH"))
        cc = shutil.which("gcc", path=env.get("PATH")) or shutil.which("cc", path=env.get("PATH"))
        if not fermix1 or not cc:
            self.skipTest("fermix1 or C compiler not available on PATH")

        harness_c = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "heap.h"
#include "cap.h"

int main(void) {
    /* 1. heap: self-test, overflow sizes, and near-INT64_MAX arena_base */
    static uint64_t heap_buf[8192];
    KernelHeap *h = (KernelHeap *)heap_buf;
    memset(heap_buf, 0, sizeof(heap_buf));
    if (fermix_heap_self_test(h, 0x100000) != 0) return 1;

    memset(heap_buf, 0, sizeof(heap_buf));
    if (fermix_heap_init(h, 0x100000) != 0) return 2;
    if (fermix_heap_alloc(h, 8193) != -1) return 3;
    if (fermix_heap_alloc(h, INT64_MAX - 62) != -1) return 4;
    if (fermix_heap_alloc(h, INT64_MAX) != -1) return 5;

    memset(heap_buf, 0, sizeof(heap_buf));
    if (fermix_heap_init(h, INT64_C(0x7FFFFFFFFFFFFFC0)) != -1) return 6;

    /* Corrupted base_addr (first i64 field) at entry to fermix_heap_free must return -1 */
    memset(heap_buf, 0, sizeof(heap_buf));
    int64_t bad_base = INT64_C(0x7FFFFFFFFFFFFFC0);
    memcpy(heap_buf, &bad_base, sizeof(bad_base));
    if (fermix_heap_free(h, bad_base) != -1) return 7;

    /* 2. cap: self-test, reject kind 0, 5, and 99 without incrementing active_count */
    if (fermix_cap_self_test() != 0) return 10;
    static uint64_t cap_buf[8192];
    CapTable *tbl = (CapTable *)cap_buf;
    memset(cap_buf, 0, sizeof(cap_buf));
    fermix_cap_table_init(tbl, 42, 2);
    if (fermix_cap_mint(tbl, 0, 0x100, 1) != -6) return 11;
    if (fermix_cap_mint(tbl, 5, 0x100, 1) != -6) return 12;
    if (fermix_cap_mint(tbl, 99, 0x100, 1) != -6) return 13;
    if (fermix_cap_active_count(tbl) != 0) return 14;
    if (fermix_cap_mint(tbl, 1, 0x100, 1) != 0) return 15;
    if (fermix_cap_active_count(tbl) != 1) return 16;

    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for mod in ("heap", "cap"):
                fmx = ROOT / "kernel" / "src" / f"{mod}.fmx"
                prefix = td_path / mod
                res = subprocess.run(
                    [fermix1, "emit", "--lib", str(fmx), str(prefix)],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"emit {mod} failed: {res.stderr}")
            (td_path / "harness.c").write_text(harness_c, encoding="utf-8")
            exe = td_path / "harness"
            comp = subprocess.run(
                [
                    cc,
                    "-std=c11",
                    "-O1",
                    "-I",
                    str(td_path),
                    str(td_path / "heap.c"),
                    str(td_path / "cap.c"),
                    str(td_path / "harness.c"),
                    "-o",
                    str(exe),
                ],
                cwd=td_path,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, f"cc failed: {comp.stderr}")
            run_res = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
            self.assertEqual(
                run_res.returncode, 0, f"harness failed with rc={run_res.returncode}"
            )

    def test_proc_cap_mint_unknown_kind_guard(self) -> None:
        import os
        import shutil
        import subprocess

        proc_src = (ROOT / "kernel" / "src" / "proc.fmx").read_text(encoding="utf-8")
        mint_body = proc_src[
            proc_src.index('export "C" fn fermix_proc_cap_mint') : proc_src.index(
                'export "C" fn fermix_proc_cap_attenuate'
            )
        ]
        self.assertIn("if kind == CAP_KIND_NONE || kind > CAP_KIND_IPC {", mint_body)
        self.assertIn("return PROC_ERR_BAD_KIND;", mint_body)

        env = os.environ.copy()
        fermix1 = shutil.which("fermix1", path=env.get("PATH"))
        if not fermix1 and Path("/home/spark/tools/bin/fermix1").is_file():
            fermix1 = "/home/spark/tools/bin/fermix1"
        cc = shutil.which("gcc", path=env.get("PATH")) or shutil.which("cc", path=env.get("PATH"))
        if not cc and Path("/home/spark/tools/gcc16/bin/gcc").is_file():
            cc = "/home/spark/tools/gcc16/bin/gcc"
        if not fermix1 or not cc:
            self.skipTest("fermix1 or C compiler not available")

        harness_c = r"""
#include <stdint.h>
#include <string.h>
#include "proc.h"

int main(void) {
    if (fermix_proc_self_test() != 0) return 1;

    static uint64_t proc_buf[8192];
    ProcessManager *pm = (ProcessManager *)proc_buf;
    memset(proc_buf, 0, sizeof(proc_buf));
    if (fermix_proc_init(pm, 0x100000) != 0) return 2;

    if (fermix_proc_cap_mint(pm, 0, 0, 0x100, 1) != -5) return 3;
    if (fermix_proc_cap_mint(pm, 0, 6, 0x100, 1) != -5) return 4;
    if (fermix_proc_cap_mint(pm, 0, 99, 0x100, 1) != -5) return 5;
    if (fermix_proc_cap_count(pm, 0) != 0) return 6;

    if (fermix_proc_cap_mint(pm, 0, 5, 0x100, 1) != 0) return 7;
    if (fermix_proc_cap_count(pm, 0) != 1) return 8;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fmx = ROOT / "kernel" / "src" / "proc.fmx"
            prefix = td_path / "proc"
            res = subprocess.run(
                [fermix1, "emit", "--lib", str(fmx), str(prefix)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"emit proc failed: {res.stderr}")
            (td_path / "harness.c").write_text(harness_c, encoding="utf-8")
            exe = td_path / "harness"
            comp = subprocess.run(
                [
                    cc,
                    "-pipe",
                    "-std=c11",
                    "-O1",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I",
                    str(td_path),
                    str(td_path / "proc.c"),
                    str(td_path / "harness.c"),
                    "-o",
                    str(exe),
                ],
                cwd=td_path,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, f"cc failed: {comp.stderr}")
            run_res = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
            self.assertEqual(
                run_res.returncode, 0, f"harness failed with rc={run_res.returncode}"
            )


    def test_doc_ssot_invariants_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "kernel" / "src").mkdir(parents=True)
            (root / "boot" / "freestanding_shim").mkdir(parents=True)
            (root / "kernel" / "src" / "kmain.fmx").write_text("module k;\n", encoding="utf-8")
            (root / "boot" / "freestanding_shim" / "foo.h").write_text(
                "/* undocumented shim */\n", encoding="utf-8"
            )
            (root / "TOOLCHAIN.toml").write_text(
                "# pin 40-char commit SHA\n", encoding="utf-8"
            )
            (root / "README.md").write_text(
                "## Current Milestone · M0 Bare-Metal Boot\n[broken](missing.md)\n",
                encoding="utf-8",
            )
            (root / "README.zh-CN.md").write_text(
                "## 当前里程碑 · M0 裸机引导\n",
                encoding="utf-8",
            )
            (root / "AGENTS.md").write_text("锁定 40 位 SHA\n", encoding="utf-8")

            errors = gov.check_doc_ssot_invariants(root)
            self.assertTrue(any("kernel/src/kmain.fmx" in e and "README.md" in e for e in errors))
            self.assertTrue(
                any("kernel/src/kmain.fmx" in e and "README.zh-CN.md" in e for e in errors)
            )
            self.assertTrue(any("fermix#32" in e for e in errors))
            self.assertTrue(any("TOOLCHAIN.toml" in e for e in errors))
            self.assertTrue(any("AGENTS.md" in e for e in errors))
            self.assertTrue(any("broken local markdown link" in e for e in errors))
            self.assertTrue(any("stale M0" in e for e in errors))



    def test_k11_virtio_disk_image_layout_and_persistence_verifier(self) -> None:
        img = qemu_build.build_virtio_disk_image()
        self.assertEqual(len(img), 128 * 512)
        # Sector 0 preserves K6 magic, sector 2 carries FMXFS001 superblock, sector 8 has hello.txt.
        self.assertEqual(img[2 * 512 : 2 * 512 + 8], b"FMXFS001")
        self.assertTrue(img[8 * 512 :].startswith(qemu_build.HELLO_CONTENT))
        # Unmodified image (no @tmp/out.txt yet) must fail post-QEMU persistence verification.
        with tempfile.TemporaryDirectory() as td:
            img_path = Path(td) / "virtio_blk.img"
            img_path.write_bytes(img)
            with self.assertRaises(RuntimeError):
                qemu_build.verify_persisted_disk_image(img_path)


    def test_uefi_live_iso_layout_and_ppm_png_converter(self) -> None:
        for rel in (
            "assets/fonts/aa_noto_cjk15.bin",
            "assets/fonts/zh16.bin",
            "boot/uefi_x86_64/uefi_ap_tramp.S",
            "hal/uefi_abi.fmx",
            "hal/xhci.fmx",
            "hal/uefi_boot.fmx",
            "scripts/build_uefi_iso.py",
            "scripts/gen_aa_font.py",
        ):
            self.assertTrue((ROOT / rel).is_file(), f"Missing UEFI file: {rel}")
        uefi_dir = ROOT / "boot" / "uefi_x86_64"
        self.assertEqual(sorted(p.name for p in uefi_dir.glob("*.c")), [])
        self.assertEqual(sorted(p.name for p in uefi_dir.glob("*.h")), [])
        for mod in ("uefi_abi", "xhci", "uefi_boot"):
            self.assertIn(mod, uefi_build.UEFI_HAL_MODULES)
        for mod in ("hybrid_sched", "hid", "fb", "wm_comp", "cap", "vfs", "shell"):
            self.assertIn(mod, uefi_build.UEFI_KERNEL_MODULES)
        self.assertTrue(
            any("WM_COMP ok" in m for m in uefi_build.EXPECTED_UEFI_SERIAL_MARKERS)
        )

        # Verify canonical assets/fonts/aa_noto_cjk15.bin is sorted and covers 100% of CJK UI
        aa_raw = (ROOT / "assets" / "fonts" / "aa_noto_cjk15.bin").read_bytes()
        self.assertTrue(aa_raw.startswith(b"FMXAAFT\x00"))
        aa_count = struct.unpack_from("<I", aa_raw, 8)[0]
        codepoints = [struct.unpack_from("<I", aa_raw, 24 + i * 16)[0] for i in range(aa_count)]
        self.assertGreaterEqual(len(codepoints), 200)
        self.assertEqual(codepoints, sorted(set(codepoints)))
        defined_set = set(codepoints)

        boot_text = (ROOT / "hal" / "uefi_boot.fmx").read_text(encoding="utf-8")
        used_cjk: set[int] = set()
        for match in re.finditer(r'"((?:[^"\\]|\\.)*)"', boot_text):
            lit = match.group(1)
            if "\\x" in lit:
                decoded = (
                    lit.encode("latin1").decode("unicode_escape").encode("latin1").decode("utf-8")
                )
            else:
                decoded = lit
            for ch in decoded:
                if ord(ch) > 0x7F:
                    used_cjk.add(ord(ch))
        self.assertTrue(used_cjk, "Expected UTF-8 CJK UI strings in hal/uefi_boot.fmx")
        self.assertEqual(sorted(used_cjk - defined_set), [])

        with tempfile.TemporaryDirectory() as td:
            ppm = Path(td) / "test.ppm"
            png = Path(td) / "test.png"
            # 4x2 P6 PPM with 4 distinct colors
            pixels = bytes([
                15, 23, 42, 56, 189, 248, 34, 197, 94, 245, 158, 11,
                15, 23, 42, 56, 189, 248, 34, 197, 94, 245, 158, 11,
            ])
            ppm.write_bytes(b"P6\n4 2\n255\n" + pixels)
            w, h, distinct = uefi_build.convert_ppm_to_png(ppm, png)
            self.assertEqual((w, h), (4, 2))
            self.assertEqual(distinct, 4)
            self.assertTrue(png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))


    def test_k13_virtio_net_peer_arp_and_dns_reply(self) -> None:
        self.assertIn("virtio_net", qemu_build.KERNEL_MODULES)
        self.assertIn("net_dns", qemu_build.KERNEL_MODULES)

        # 1. Craft an ARP Request from guest 10.0.2.15 asking for 10.0.2.2
        arp_req = (
            b"\xff\xff\xff\xff\xff\xff"
            + qemu_build.K13_GUEST_MAC
            + b"\x08\x06"
            + b"\x00\x01\x08\x00\x06\x04\x00\x01"
            + qemu_build.K13_GUEST_MAC
            + qemu_build.K13_GUEST_IP
            + b"\x00" * 6
            + qemu_build.K13_GW_IP
        ).ljust(60, b"\x00")
        res = qemu_build.build_k13_peer_reply(arp_req)
        self.assertIsNotNone(res)
        assert res is not None
        kind, arp_reply = res
        self.assertEqual(kind, "arp")
        self.assertEqual(len(arp_reply), 60)
        self.assertEqual(arp_reply[0:6], qemu_build.K13_GUEST_MAC)
        self.assertEqual(arp_reply[6:12], qemu_build.K13_GW_MAC)
        self.assertEqual(arp_reply[20:22], b"\x00\x02")

        # 2. Craft an IPv4 + UDP + DNS query for fermix.os and verify RFC 791/768 reply
        import struct

        dns_q = (
            struct.pack("!HHHHHH", 0x464D, 0x0100, 1, 0, 0, 0)
            + b"\x06fermix\x02os\x00"
            + struct.pack("!HH", 1, 1)
        )
        udp_len = 8 + len(dns_q)
        udp0 = struct.pack("!HHHH", 53000, 53, udp_len, 0) + dns_q
        udp_csum = qemu_build._udp_checksum(qemu_build.K13_GUEST_IP, qemu_build.K13_GW_IP, udp0)
        udp_seg = struct.pack("!HHHH", 53000, 53, udp_len, udp_csum) + dns_q
        ip0 = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp_seg),
            0x464D,
            0x4000,
            64,
            17,
            0,
            qemu_build.K13_GUEST_IP,
            qemu_build.K13_GW_IP,
        )
        ip_csum = qemu_build._ones_comp_checksum(ip0)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp_seg),
            0x464D,
            0x4000,
            64,
            17,
            ip_csum,
            qemu_build.K13_GUEST_IP,
            qemu_build.K13_GW_IP,
        )
        eth_udp = qemu_build.K13_GW_MAC + qemu_build.K13_GUEST_MAC + b"\x08\x00" + ip_hdr + udp_seg
        res2 = qemu_build.build_k13_peer_reply(eth_udp)
        self.assertIsNotNone(res2)
        assert res2 is not None
        kind2, dns_reply = res2
        self.assertEqual(kind2, "dns")
        # Verify IPv4 header checksum == 0 and A-record tail ends with 10.0.2.42
        self.assertEqual(qemu_build._ones_comp_checksum(dns_reply[14:34]), 0)
        self.assertTrue(dns_reply.endswith(qemu_build.K13_RESOLVED_IP))

    def test_governance_rejects_node20_actions(self) -> None:
        v4_sha = "ea165f8d65b6e75b540449e92b4886f43607fa02"
        v7_sha = "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                f"      - uses: actions/upload-artifact@{v4_sha} # v4\n",
                encoding="utf-8",
            )
            errs = gov.check_actions_sha_pinning(root)
            self.assertTrue(any("Node.js 20" in e for e in errs), errs)

            (wf / "ci.yml").write_text(
                "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                f"      - uses: actions/upload-artifact@{v7_sha} # v7.0.2\n",
                encoding="utf-8",
            )
            self.assertEqual(gov.check_actions_sha_pinning(root), [])

    def test_hal_fmx_governance_tier_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "hal").mkdir(parents=True)
            (root / "kernel" / "src").mkdir(parents=True)
            (root / "hal" / "xhci.fmx").write_text(
                'module xhci;\nextern "C" fn uefi_delay_us(us: u64);\n'
                'fn bar() using (Asm) { raw(Asm) { @asm("mfence"); } }\n',
                encoding="utf-8",
            )
            self.assertEqual(gov.check_hal_fmx_governance(root), [])

            # C files under hal/ must be rejected
            (root / "hal" / "bad.c").write_text("int x;\n", encoding="utf-8")
            errs = gov.check_hal_fmx_governance(root)
            self.assertTrue(any("hal/bad.c" in e for e in errs), errs)
            (root / "hal" / "bad.c").unlink()

            # C files anywhere and H files under boot/ must be rejected (0-C repo-wide TCB)
            (root / "boot" / "uefi_x86_64").mkdir(parents=True)
            (root / "boot" / "uefi_x86_64" / "uefi_ap_tramp.S").write_text(
                ".globl uefi_ap_tramp_start\n", encoding="utf-8"
            )
            self.assertEqual(gov.check_hal_fmx_governance(root), [])
            (root / "boot" / "uefi_x86_64" / "legacy.c").write_text("int y;\n", encoding="utf-8")
            (root / "boot" / "uefi_x86_64" / "legacy.h").write_text(
                "#pragma once\n", encoding="utf-8"
            )
            u_errs = gov.check_hal_fmx_governance(root)
            self.assertTrue(any("boot/uefi_x86_64/legacy.c" in e for e in u_errs), u_errs)
            self.assertTrue(any("boot/uefi_x86_64/legacy.h" in e for e in u_errs), u_errs)
            (root / "boot" / "uefi_x86_64" / "legacy.c").unlink()
            (root / "boot" / "uefi_x86_64" / "legacy.h").unlink()

            # Assembly line cap under boot/ must reject oversized .S files
            (root / "boot" / "uefi_x86_64" / "uefi_ap_tramp.S").write_text(
                "nop\n" * (gov.BOOT_ASM_MAX_LINES + 1), encoding="utf-8"
            )
            asm_errs = gov.check_hal_fmx_governance(root)
            self.assertTrue(any("TCB budget" in e for e in asm_errs), asm_errs)

            # raw(Asm) under kernel/src/ must still be rejected
            (root / "kernel" / "src" / "bad.fmx").write_text(
                'module bad;\nfn f() using (Asm) { raw(Asm) { @asm("nop"); } }\n',
                encoding="utf-8",
            )
            k_errs = gov.check_kernel_fmx_hygiene(root)
            self.assertTrue(any("raw(Asm)" in e for e in k_errs), k_errs)


class TestUefiBootHarnessTimeout(unittest.TestCase):
    """Regression tests for non-blocking UEFI serial streaming and alignment guards."""

    def test_stream_timeout_enforced_when_child_hangs_silently(self) -> None:
        import subprocess
        import time

        code = (
            "import sys, time; "
            "sys.stdout.write('[fermix-uefi] before hang\\n'); sys.stdout.flush(); "
            "sys.stderr.write('diag-stderr\\n'); sys.stderr.flush(); "
            "time.sleep(30)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        seen: list[str] = []
        t0 = time.monotonic()
        with self.assertRaises(RuntimeError) as ctx:
            uefi_build.stream_process_stdout_with_deadline(
                proc,
                timeout_s=0.4,
                on_line=seen.append,
                poll_interval_s=0.05,
                timeout_label="dummy QEMU hang",
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.0)
        self.assertIsNotNone(proc.poll())
        self.assertEqual(seen, ["[fermix-uefi] before hang"])
        msg = str(ctx.exception)
        self.assertIn("dummy QEMU hang timed out after 0.4s", msg)
        self.assertIn("[fermix-uefi] before hang", msg)
        self.assertIn("diag-stderr", msg)

    def test_stream_collects_lines_including_trailing_partial_and_stderr(self) -> None:
        import subprocess

        code = (
            "import sys; "
            "sys.stdout.write('line1\\r\\nline2\\ntrailing'); sys.stdout.flush(); "
            "sys.stderr.write('warn-msg\\n'); sys.stderr.flush()"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        seen: list[str] = []
        lines, err = uefi_build.stream_process_stdout_with_deadline(
            proc,
            timeout_s=5.0,
            on_line=seen.append,
            poll_interval_s=0.05,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(lines, ["line1", "line2", "trailing"])
        self.assertEqual(seen, ["line1", "line2", "trailing"])
        self.assertIn("warn-msg", err)

    def test_stream_waits_for_exit_after_stdio_eof(self) -> None:
        """Closing stdout/stderr before process exit must not trigger a false timeout."""
        import subprocess

        child_code = (
            "import os, sys, time; "
            "sys.stdout.write('[fermix-uefi] BOOT PASS\\n'); "
            "sys.stdout.flush(); "
            "os.close(1); os.close(2); "
            "time.sleep(0.15); "
            "sys.exit(33)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        lines, _ = uefi_build.stream_process_stdout_with_deadline(
            proc,
            timeout_s=5.0,
            poll_interval_s=0.05,
            timeout_label="dummy QEMU exit race",
        )
        self.assertEqual(proc.returncode, 33)
        self.assertIn("[fermix-uefi] BOOT PASS", lines)

    def test_uefi_unaligned_access_guards_present(self) -> None:
        uefi_abi = (ROOT / "hal" / "uefi_abi.fmx").read_text(encoding="utf-8")
        uefi_boot = (ROOT / "hal" / "uefi_boot.fmx").read_text(encoding="utf-8")
        self.assertIn("if (dst & 7) == 0 {", uefi_abi)
        self.assertIn("if (dst & 7) == 0 && (src & 7) == 0 {", uefi_abi)
        self.assertIn("fn read_le64(addr: usize) -> u64 using (FFI)", uefi_boot)
        self.assertIn("read_le64(xsdt + 36 + (i as usize) * 8)", uefi_boot)
        self.assertNotIn("uefi_mmio_r64(xsdt + 36", uefi_boot)

    def test_empty_sha_sidecar_raises_runtime_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sidecar = Path(td) / "core.fmxpkg.sha256"
            for content in ("", "   \n\t  \n"):
                sidecar.write_text(content, encoding="utf-8")
                with self.assertRaises(RuntimeError) as ctx:
                    uefi_build.verify_boot_sha_sidecar(sidecar, "sha256=deadbeef")
                self.assertIn(f"Empty SHA-256 sidecar: {sidecar}", str(ctx.exception))

            missing = Path(td) / "missing.fmxpkg.sha256"
            self.assertFalse(missing.exists())
            uefi_build.verify_boot_sha_sidecar(missing, "sha256=deadbeef")
            with self.assertRaises(RuntimeError) as ctx:
                uefi_build.verify_boot_sha_sidecar(missing, "sha256=deadbeef", required=True)
            self.assertIn(f"Missing required SHA-256 sidecar: {missing}", str(ctx.exception))


    def test_bootstrap_compiler_passes_pthread_only_on_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_root = tmp_path / "os_root"
            fake_root.mkdir(parents=True)
            (fake_root / "TOOLCHAIN.toml").write_text(
                (ROOT / "TOOLCHAIN.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            fake_fermix = tmp_path / "fermix"
            (fake_fermix / "bootstrap" / "seed").mkdir(parents=True)
            (fake_fermix / "runtime").mkdir(parents=True)
            (fake_fermix / "bootstrap" / "seed" / "fermix1.c").write_text("int main(){return 0;}\n")
            (fake_fermix / "runtime" / "fermix_std.c").write_text("/* std */\n")
            (fake_fermix / "runtime" / "fermix_std.h").write_text("/* hdr */\n")

            for os_name, expect_pthread in (("posix", True), ("nt", False)):
                captured: list[list[str]] = []

                def fake_run(
                    cmd: list[str],
                    *,
                    _out: list[list[str]] = captured,
                    **_kwargs: object,
                ) -> mock.Mock:
                    _out.append(list(cmd))
                    return mock.Mock(returncode=0, stdout="", stderr="")

                with (
                    mock.patch("bootstrap_compiler.os.name", os_name),
                    mock.patch.object(bc, "detect_cc", return_value=["cc"]),
                    mock.patch("bootstrap_compiler.subprocess.run", side_effect=fake_run),
                ):
                    bc.bootstrap_fermix1(root=fake_root, fermix_dir=fake_fermix)

                self.assertEqual(len(captured), 1)
                if expect_pthread:
                    self.assertIn("-pthread", captured[0])
                else:
                    self.assertNotIn("-pthread", captured[0])

if __name__ == "__main__":
    unittest.main()
