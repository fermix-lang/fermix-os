"""Positive and negative unit tests for scripts/verify_governance.py."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import verify_governance as gov  # noqa: E402

VALID_SHA1 = "8bc327eda908e6cb8bcfceecf250a6b2d2feba5c"
VALID_SHA256 = "0123456789abcdef" * 4


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_valid_repo(tmp: Path) -> None:
    for rel in gov.REQUIRED_FILES:
        _write(tmp / rel, f"placeholder for {rel}\n")

    _write(
        tmp / "TOOLCHAIN.toml",
        "# Pin 40-char (SHA-1) or 64-char (SHA-256) commit SHA.\n"
        "[compiler]\n"
        'repo = "fermix-lang/fermix"\n'
        f'ref = "{VALID_SHA1}"\n'
        'bootstrap = "seed"\n',
    )
    _write(tmp / "boot" / "x86_64" / "multiboot.S", ".global _start\n_start:\n  hlt\n")
    _write(tmp / "boot" / "x86_64" / "isr.S", ".global isr0\nisr0:\n  iretq\n")
    _write(tmp / "hal" / "x86_core.fmx", "fn hal_nop() { }\n")
    _write(tmp / "hal" / "x86_boot.fmx", "fn hal_boot() { }\n")
    _write(
        tmp / "kernel" / "src" / "kmain.fmx",
        "// Comment mentioning raw(FFI) is allowed\nfn kmain() -> i32 { return 0; }\n",
    )
    _write(
        tmp / "README.md",
        "# fermix-os\n\n"
        "Pin 40-char (SHA-1) or 64-char (SHA-256) commit SHAs.\n"
        "- `kernel/src/kmain.fmx`\n"
        "- [AGENTS](AGENTS.md)\n"
        "- [External](https://example.com)\n"
        "```\n[ignored](missing.md)\n```\n",
    )
    _write(
        tmp / "README.zh-CN.md",
        "# fermix-os\n\n"
        "锁定 40 位（SHA-1）或 64 位（SHA-256）提交 SHA。\n"
        "- `kernel/src/kmain.fmx`\n",
    )
    _write(
        tmp / "AGENTS.md",
        "Pin 40-char (SHA-1) or 64-char (SHA-256) commit SHAs.\n"
        "See [README](README.md).\n",
    )
    wf_content = (
        "name: CI\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - uses: ./.github/actions/local\n"
        f"      - uses: actions/checkout@{VALID_SHA1} # v6\n"
        f"      - uses: astral-sh/setup-uv@{VALID_SHA256} # v8\n"
    )
    _write(tmp / ".github" / "workflows" / "ci.yml", wf_content)
    _write(tmp / ".github" / "workflows" / "pr-governance.yml", wf_content)


class TestVerifyGovernanceOs(unittest.TestCase):
    def test_required_and_forbidden_files_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_required_and_forbidden_files(tmp), [])

            (tmp / "LICENSE-MULAN").unlink()
            _write(tmp / "TODO.md", "forbidden\n")
            _write(tmp / "boot" / "freestanding_shim" / "shim.c", "// old shim\n")
            errors = gov.check_required_and_forbidden_files(tmp)
            self.assertTrue(any("LICENSE-MULAN" in e for e in errors))
            self.assertTrue(any("TODO.md" in e for e in errors))
            self.assertTrue(any("boot/freestanding_shim/" in e for e in errors))

    def test_toolchain_contract_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_toolchain_contract(tmp), [])

            _write(
                tmp / "TOOLCHAIN.toml",
                "[compiler]\n"
                'repo = "fermix-lang/fermix"\n'
                f'ref = "{VALID_SHA256}"\n'
                'bootstrap = "seed"\n',
            )
            self.assertEqual(gov.check_toolchain_contract(tmp), [])

            _write(
                tmp / "TOOLCHAIN.toml",
                '[compiler]\nrepo = "fermix-lang/fermix"\nref = "main"\nbootstrap = "seed"\n',
            )
            self.assertTrue(
                any("Invalid TOOLCHAIN.toml" in e for e in gov.check_toolchain_contract(tmp))
            )

    def test_hal_fmx_governance_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            # Ephemeral build/ .c files must be ignored
            _write(tmp / "build" / "generated.c", "int main(void) { return 0; }\n")
            self.assertEqual(gov.check_hal_fmx_governance(tmp), [])

            # Missing hal/
            no_hal = tmp / "no_hal"
            no_hal.mkdir()
            self.assertTrue(
                any("Missing hal/" in e for e in gov.check_hal_fmx_governance(no_hal))
            )

            # Empty hal/, handwritten .c, boot .h, and excessive .S lines
            for fmx in (tmp / "hal").glob("*.fmx"):
                fmx.unlink()
            _write(tmp / "kernel" / "leak.c", "int x = 0;\n")
            _write(tmp / "boot" / "x86_64" / "bad.h", "#pragma once\n")
            _write(
                tmp / "boot" / "x86_64" / "huge.S",
                "\n".join("nop" for _ in range(gov.BOOT_ASM_MAX_LINES + 5)) + "\n",
            )
            errors = gov.check_hal_fmx_governance(tmp)
            self.assertTrue(any("at least one Fermix HAL module" in e for e in errors))
            self.assertTrue(any("handwritten C source files are forbidden" in e for e in errors))
            self.assertTrue(any("C/H header files are forbidden under boot/" in e for e in errors))
            self.assertTrue(any("TCB budget" in e for e in errors))

    def test_kernel_fmx_hygiene_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_kernel_fmx_hygiene(tmp), [])

            no_kernel = tmp / "no_kernel"
            no_kernel.mkdir()
            self.assertTrue(
                any("Missing kernel/src/" in e for e in gov.check_kernel_fmx_hygiene(no_kernel))
            )

            _write(
                tmp / "kernel" / "src" / "unsafe.fmx",
                "fn a() raw(FFI) {}\n"
                "fn b() using(FFI) {}\n"
                "fn c() raw(Asm) {}\n"
                "fn d() using(Asm) {}\n"
                'extern "C" fn e();\n'
                "let p = x as *void;\n",
            )
            errors = gov.check_kernel_fmx_hygiene(tmp)
            self.assertEqual(len(errors), 6)
            for label, _ in gov.FORBIDDEN_KERNEL_PATTERNS:
                self.assertTrue(any(label in e for e in errors), f"expected error for {label}")

    def test_boot_asset_governance_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_boot_asset_governance(tmp), [])

            no_boot = tmp / "no_boot"
            no_boot.mkdir()
            self.assertTrue(
                any("Missing boot/" in e for e in gov.check_boot_asset_governance(no_boot))
            )

            # Small static array and commented-out huge array should pass
            _write(
                tmp / "boot" / "small.c",
                "/* static const uint64_t huge[2000] = { 1, 2 }; */\n"
                "static const uint8_t ok_tbl[16] = { 0, 1, 2, 3 };\n",
            )
            self.assertEqual(gov.check_boot_asset_governance(tmp), [])

            # Font header, oversized header, oversized static array, oversized emergency ASCII font
            _write(tmp / "boot" / "my_font.h", "// " + ("a" * (gov.BOOT_HEADER_MAX_BYTES + 20)))
            _write(
                tmp / "boot" / "big_arrays.c",
                "static const uint32_t big_tbl[2048] = { 1, 2, 3 };\n"
                "static const uint8_t emergency_ascii_tbl[2500] = { 0 };\n",
            )
            errors = gov.check_boot_asset_governance(tmp)
            self.assertTrue(any("font headers are forbidden" in e for e in errors))
            self.assertTrue(any("exceeds 8192-byte" in e for e in errors))
            self.assertTrue(any("big_tbl" in e for e in errors))
            self.assertTrue(any("emergency_ascii_tbl" in e for e in errors))

    def test_actions_sha_pinning_and_node24_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_actions_sha_pinning(tmp), [])

            no_wf = tmp / "no_wf"
            no_wf.mkdir()
            self.assertTrue(
                any("Missing .github/workflows/" in e for e in gov.check_actions_sha_pinning(no_wf))
            )

            deprecated_sha = next(iter(gov.FORBIDDEN_NODE20_SHAS))
            _write(
                tmp / ".github" / "workflows" / "ci.yml",
                "name: CI\n"
                "jobs:\n"
                "  j:\n"
                "    steps:\n"
                "      - uses: actions/checkout@v6\n"
                f"      - uses: actions/upload-artifact@{deprecated_sha} # v7\n"
                f"      - uses: actions/checkout@{VALID_SHA1}\n"
                f"      - uses: actions/checkout@{VALID_SHA1} # v4\n",
            )
            errors = gov.check_actions_sha_pinning(tmp)
            self.assertTrue(any("missing explicit top-level `permissions:`" in e for e in errors))
            self.assertTrue(any("must be pinned" in e for e in errors))
            self.assertTrue(any("deprecated Node.js 20" in e for e in errors))
            self.assertTrue(any("must include a `# v<major>`" in e for e in errors))
            self.assertTrue(any("require >= v6" in e for e in errors))

    def test_doc_ssot_invariants_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_doc_ssot_invariants(tmp), [])

            _write(tmp / "kernel" / "src" / "extra.fmx", "fn extra() {}\n")
            _write(tmp / "boot" / "freestanding_shim" / "shim.c", "// no issue ref\n")
            _write(
                tmp / "README.md",
                "## Current Milestone · M0\n"
                "Pin 40-char SHA only.\n"
                "[broken](docs/missing.md)\n",
            )
            _write(
                tmp / "README.zh-CN.md",
                "## 当前里程碑 · M0\n锁定 40 位 SHA。\n",
            )
            errors = gov.check_doc_ssot_invariants(tmp)
            self.assertTrue(any("README.md missing kernel module inventory" in e for e in errors))
            self.assertTrue(
                any("README.zh-CN.md missing kernel module inventory" in e for e in errors)
            )
            self.assertTrue(any("README.md has stale M0" in e for e in errors))
            self.assertTrue(any("README.zh-CN.md has stale M0" in e for e in errors))
            self.assertTrue(any("upstream `fermix#32`" in e for e in errors))
            self.assertTrue(any("stale 40-char-only SHA wording" in e for e in errors))
            self.assertTrue(any("broken local markdown link" in e for e in errors))

    def test_pr_metadata_positive_and_negative(self) -> None:
        valid_body = (
            "<details><summary>简体中文</summary>\n\n测试说明。\n\n</details>\n\n"
            "## Summary\n\nAdd governance tests.\n\n"
            "## Verification\n\n- [x] Passed unittest\n"
        )
        # Agent lane strict enforcement (via label, head ref, or bot author)
        agent_cases = (
            {"pr_labels": {"lane:agent-factory"}},
            {"pr_labels": {"agent:nightly"}},
            {"pr_head_ref": "night/2026-12-29-fix"},
            {"pr_head_ref": "agent/docs-tidy"},
            {"pr_author": "fermix-bot[bot]"},
        )
        for kwargs in agent_cases:
            self.assertEqual(
                gov.check_pr_metadata("test(governance): add unit tests", valid_body, **kwargs),
                [],
            )
            self.assertTrue(
                any(
                    "Conventional Commits" in e
                    for e in gov.check_pr_metadata("Bad title", valid_body, **kwargs)
                )
            )
            missing_errs = gov.check_pr_metadata("feat(kernel): add x", "Plain body", **kwargs)
            self.assertTrue(any("简体中文" in e for e in missing_errs))
            self.assertTrue(any("## Summary" in e for e in missing_errs))
            self.assertTrue(any("## Verification" in e for e in missing_errs))

        legacy_body = (
            "## 简体中文\n\n说明。\n\n"
            "## Summary\n\nDone.\n\n"
            "## Verification\n\n- [x] OK\n"
        )
        self.assertEqual(
            gov.check_pr_metadata("fix(kernel): boot fix", legacy_body, pr_head_ref="agent/fix"),
            [],
        )
        self.assertEqual(
            gov.check_pr_metadata("Bump foo", "No sections", pr_author="dependabot[bot]"),
            [],
        )

        wrong_order = (
            "## Summary\n\nFirst.\n\n"
            "<details><summary>简体中文</summary>\n\n中文。\n</details>\n\n"
            "## Verification\n\n- [x] OK\n"
        )
        self.assertTrue(
            any(
                "before `## Summary`" in e
                for e in gov.check_pr_metadata(
                    "docs: reorder", wrong_order, pr_labels={"agent:docs"}
                )
            )
        )

        # Human lane: passes with non-empty title/body and emits advisory hints
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(
                gov.check_pr_metadata("Quick typo fix", "Fixed README wording.", pr_author="alice"),
                [],
            )
        self.assertIn("Advisory hints (human lane, non-blocking):", out.getvalue())

    def test_pr_metadata_fails_closed_on_missing_empty_and_whitespace(self) -> None:
        valid_body = (
            "<details><summary>简体中文</summary>\n\n测试说明。\n\n</details>\n\n"
            "## Summary\n\nAdd governance tests.\n\n"
            "## Verification\n\n- [x] Passed unittest\n"
        )
        # Agent lane fails closed on empty/whitespace title or body
        for bad_title in ("", "   ", "\t\n"):
            errors = gov.check_pr_metadata(bad_title, valid_body, pr_head_ref="agent/check")
            self.assertTrue(any("Conventional Commits" in e for e in errors), bad_title)

        for bad_body in ("", "   ", "\t\n"):
            errors = gov.check_pr_metadata(
                "feat(scripts): tighten pr checks", bad_body, pr_head_ref="agent/check"
            )
            self.assertTrue(any("简体中文" in e for e in errors), bad_body)
            self.assertTrue(any("## Summary" in e for e in errors), bad_body)
            self.assertTrue(any("## Verification" in e for e in errors), bad_body)

        # Human lane fails closed on empty/whitespace title or body
        self.assertTrue(
            any(
                "title must not be empty" in e
                for e in gov.check_pr_metadata("   ", "Some body", pr_author="contributor")
            )
        )
        self.assertTrue(
            any(
                "body must not be empty" in e
                for e in gov.check_pr_metadata("Title", "\t\n", pr_author="contributor")
            )
        )

        self.assertEqual(
            gov.check_pr_metadata("", "", pr_author="dependabot[bot]"),
            [],
        )
        self.assertEqual(
            gov.check_pr_metadata("   ", "\t", pr_labels={gov.HUMAN_FAST_TRACK_LABEL}),
            [],
        )

        for flag in ("--pr-only", "--check-pr"):
            for env in (
                {},
                {"PR_TITLE": "", "PR_BODY": "", "PR_AUTHOR": "contributor"},
                {"PR_TITLE": "   ", "PR_BODY": "\t\n", "PR_AUTHOR": "contributor"},
            ):
                err_pr = io.StringIO()
                with (
                    mock.patch.object(sys, "argv", ["verify_governance.py", flag]),
                    mock.patch.dict(os.environ, env, clear=True),
                    contextlib.redirect_stderr(err_pr),
                ):
                    self.assertEqual(gov.main(), 1)
                self.assertIn("Governance check FAILED", err_pr.getvalue())

    def test_main_workspace_and_check_pr_flag(self) -> None:
        out = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py"]),
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(gov.main(), 0)
        self.assertIn("Governance check PASSED", out.getvalue())

        valid_env = {
            "PR_TITLE": "test(governance): add unit tests",
            "PR_BODY": (
                "<details><summary>简体中文</summary>\n\n测试。\n</details>\n\n"
                "## Summary\n\nTests.\n\n## Verification\n\n- [x] Pass\n"
            ),
            "PR_AUTHOR": "fermix-agent[bot]",
        }
        out_pr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--check-pr"]),
            mock.patch.dict(os.environ, valid_env, clear=False),
            contextlib.redirect_stdout(out_pr),
        ):
            self.assertEqual(gov.main(), 0)

        bad_agent_env = {
            "PR_TITLE": "bad title",
            "PR_BODY": "missing sections",
            "PR_AUTHOR": "contributor",
            "PR_HEAD_REF": "night/auto-fix",
        }
        err_pr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--check-pr"]),
            mock.patch.dict(os.environ, bad_agent_env, clear=False),
            contextlib.redirect_stderr(err_pr),
        ):
            self.assertEqual(gov.main(), 1)
        self.assertIn("Governance check FAILED", err_pr.getvalue())

        human_env = {
            "PR_TITLE": "Simple human fix",
            "PR_BODY": "Updated a comment.",
            "PR_AUTHOR": "contributor",
            "PR_HEAD_REF": "fix/comment",
        }
        out_human = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--pr-only"]),
            mock.patch.dict(os.environ, human_env, clear=True),
            contextlib.redirect_stdout(out_human),
        ):
            self.assertEqual(gov.main(), 0)
        self.assertIn("Advisory hints", out_human.getvalue())
        self.assertIn("PR governance check PASSED", out_human.getvalue())


if __name__ == "__main__":
    unittest.main()
