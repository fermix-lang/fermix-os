"""Unit tests for fermix-os toolchain contract, kernel hygiene, and governance."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import bootstrap_compiler as bc  # noqa: E402
import build_and_boot_qemu as qemu_build  # noqa: E402
import verify_governance as gov  # noqa: E402


class FermixOsHarnessTests(unittest.TestCase):
    def test_toolchain_contract_pins_40_char_sha(self) -> None:
        contract = bc.load_toolchain_contract(ROOT / "TOOLCHAIN.toml")
        self.assertEqual(contract.repo, "fermix-lang/fermix")
        self.assertEqual(len(contract.ref), 40)
        self.assertEqual(contract.bootstrap, "seed")

    def test_governance_gates_pass_on_repo(self) -> None:
        self.assertEqual(gov.check_required_and_forbidden_files(ROOT), [])
        self.assertEqual(gov.check_toolchain_contract(ROOT), [])
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])
        self.assertEqual(gov.check_actions_sha_pinning(ROOT), [])

    def test_kernel_modules_present_and_hygienic(self) -> None:
        self.assertIn("sched", qemu_build.KERNEL_MODULES)
        self.assertIn("spsc", qemu_build.KERNEL_MODULES)
        for mod in qemu_build.KERNEL_MODULES:
            self.assertTrue((ROOT / "kernel" / "src" / f"{mod}.fmx").is_file())
        self.assertEqual(gov.check_kernel_fmx_hygiene(ROOT), [])

    def test_pr_metadata_enforces_plain_zh_heading(self) -> None:
        ok = (
            "## 简体中文\n\n内核改动\n\n## Summary\n\nKernel change.\n\n"
            "## Verification\n\n- [x] QEMU\n"
        )
        self.assertEqual(gov.check_pr_metadata("feat(kernel): add frame allocator", ok), [])

        bad = (
            "<details>\n<summary>简体中文</summary>\n\n内核\n</details>\n\n"
            "## Summary\n\nKernel.\n\n## Verification\n\n- [x] QEMU\n"
        )
        errors = gov.check_pr_metadata("feat(kernel): add frame allocator", bad)
        self.assertTrue(any("<details>" in err for err in errors))


if __name__ == "__main__":
    unittest.main()
