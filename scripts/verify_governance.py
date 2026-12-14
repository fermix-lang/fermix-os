#!/usr/bin/env python3
"""Mechanical governance gate for fermix-lang/fermix-os."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from bootstrap_compiler import ROOT, load_toolchain_contract

REQUIRED_FILES: tuple[str, ...] = (
    "LICENSE",
    "LICENSE-MULAN",
    "AGENTS.md",
    "README.md",
    "README.zh-CN.md",
    "TOOLCHAIN.toml",
    ".gitattributes",
    "boot/x86_64/linker.ld",
    "boot/x86_64/multiboot.S",
    "boot/x86_64/hal.c",
    "boot/x86_64/fmx_trap.h",
    "kernel/src/kmain.fmx",
    "scripts/bootstrap_compiler.py",
    "scripts/build_and_boot_qemu.py",
    "scripts/verify_governance.py",
    ".github/workflows/ci.yml",
    ".github/workflows/pr-governance.yml",
    ".github/dependabot.yml",
)

FORBIDDEN_KERNEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("raw(FFI)", re.compile(r"\braw\s*\(\s*FFI\s*\)")),
    ("using(FFI)", re.compile(r"\busing\s*\(\s*FFI\s*\)")),
    ('extern "C"', re.compile(r'\bextern\s+"C"')),
    ("as *void", re.compile(r"\bas\s+\*void\b")),
)

USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)(?:\s*#\s*(.*))?$")
SHA_PIN_RE = re.compile(r"^([^@]+)@([0-9a-f]{40}|[0-9a-f]{64})$")
VERSION_TAG_RE = re.compile(r"\bv(\d+)(?:\.\d+)*\b")
MIN_NODE24_ACTION_MAJOR: dict[str, int] = {
    "actions/checkout": 6,
    "actions/upload-artifact": 7,
    "actions/download-artifact": 7,
    "actions/setup-python": 6,
    "actions/setup-node": 6,
    "actions/cache": 5,
    "actions/github-script": 8,
    "astral-sh/setup-uv": 8,
}
FORBIDDEN_NODE20_SHAS: frozenset[str] = frozenset(
    {
        "ea165f8d65b6e75b540449e92b4886f43607fa02",  # actions/upload-artifact v4 (node20)
    }
)
CONVENTIONAL_TITLE_RE = re.compile(
    r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9._/-]+\))?!?: .+"
)
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
STALE_SHA40_EN_RE = re.compile(r"40-char(?![^\n]*64-char)", re.IGNORECASE)
STALE_SHA40_ZH_RE = re.compile(r"40\s*位(?![^\n]*64\s*位)")
SHIM_TRACKING_RE = re.compile(r"fermix(?:-lang/fermix)?#32")
STALE_M0_HEADER_RE = re.compile(
    r"(?m)^##\s+(?:Current Milestone\s*·\s*M0\b|当前里程碑\s*·\s*M0\b)"
)


def check_required_and_forbidden_files(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            errors.append(f"Missing required governance file: {rel}")
    if (root / "TODO.md").exists():
        errors.append("Root TODO.md is forbidden (track work in GitHub Issues/Discussions).")
    if (root / "boot" / "freestanding_shim").exists():
        errors.append(
            "boot/freestanding_shim/ is forbidden after K7 adoption of --profile=freestanding."
        )
    return errors


def check_toolchain_contract(root: Path = ROOT) -> list[str]:
    try:
        load_toolchain_contract(root / "TOOLCHAIN.toml")
    except (OSError, ValueError) as exc:
        return [f"Invalid TOOLCHAIN.toml: {exc}"]
    return []


def check_kernel_fmx_hygiene(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    kernel_src = root / "kernel" / "src"
    if not kernel_src.is_dir():
        return ["Missing kernel/src/ directory."]
    for fmx in sorted(kernel_src.rglob("*.fmx")):
        rel = fmx.relative_to(root).as_posix()
        for lineno, line in enumerate(fmx.read_text(encoding="utf-8").splitlines(), start=1):
            if line.lstrip().startswith("//"):
                continue
            for label, pattern in FORBIDDEN_KERNEL_PATTERNS:
                if pattern.search(line):
                    errors.append(f"{rel}:{lineno}: safe kernel source must not contain `{label}`")
    return errors


def check_actions_sha_pinning(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return ["Missing .github/workflows/ directory."]
    for yml in sorted(wf_dir.glob("*.yml")):
        rel = yml.relative_to(root).as_posix()
        text = yml.read_text(encoding="utf-8")
        if "permissions:" not in text:
            errors.append(f"{rel}: missing explicit top-level `permissions:` block")
        for lineno, line in enumerate(text.splitlines(), start=1):
            match = USES_RE.match(line)
            if match is None:
                continue
            target = match.group(1)
            comment = (match.group(2) or "").strip()
            if target.startswith("./"):
                continue
            pin_match = SHA_PIN_RE.match(target)
            if pin_match is None:
                errors.append(
                    f"{rel}:{lineno}: GitHub Action `{target}` must be pinned to a "
                    "40-char (SHA-1) or 64-char (SHA-256) commit SHA"
                )
                continue
            action_name, commit_sha = pin_match.group(1), pin_match.group(2)
            if commit_sha in FORBIDDEN_NODE20_SHAS:
                errors.append(
                    f"{rel}:{lineno}: GitHub Action `{target}` uses a deprecated Node.js 20 "
                    "commit SHA; upgrade to a Node.js 24+ release"
                )
            min_major = MIN_NODE24_ACTION_MAJOR.get(action_name)
            if min_major is not None:
                ver_match = VERSION_TAG_RE.search(comment)
                if ver_match is None:
                    errors.append(
                        f"{rel}:{lineno}: GitHub Action `{action_name}` must include a "
                        f"`# v<major>` version comment (>= v{min_major}, Node.js 24+)"
                    )
                elif int(ver_match.group(1)) < min_major:
                    errors.append(
                        f"{rel}:{lineno}: GitHub Action `{action_name}` is pinned to "
                        f"`v{ver_match.group(1)}` (Node.js 20 deprecated); "
                        f"require >= v{min_major} (Node.js 24+)"
                    )
    return errors



def check_doc_ssot_invariants(root: Path = ROOT) -> list[str]:
    """Verify kernel module docs, shim #32 tracking, SHA wording, and local markdown links."""
    errors: list[str] = []

    kernel_src = root / "kernel" / "src"
    readme_en = root / "README.md"
    readme_zh = root / "README.zh-CN.md"
    if kernel_src.is_dir() and readme_en.is_file() and readme_zh.is_file():
        en_text = readme_en.read_text(encoding="utf-8")
        zh_text = readme_zh.read_text(encoding="utf-8")
        for fmx in sorted(kernel_src.glob("*.fmx")):
            rel = f"kernel/src/{fmx.name}"
            if rel not in en_text:
                errors.append(f"README.md missing kernel module inventory entry: `{rel}`")
            if rel not in zh_text:
                errors.append(f"README.zh-CN.md missing kernel module inventory entry: `{rel}`")
        if STALE_M0_HEADER_RE.search(en_text):
            errors.append("README.md has stale M0 current-milestone heading")
        if STALE_M0_HEADER_RE.search(zh_text):
            errors.append("README.zh-CN.md has stale M0 current-milestone heading")

    shim_dir = root / "boot" / "freestanding_shim"
    if shim_dir.is_dir():
        for shim_file in sorted(shim_dir.iterdir()):
            if not shim_file.is_file():
                continue
            shim_text = shim_file.read_text(encoding="utf-8")
            if not SHIM_TRACKING_RE.search(shim_text):
                rel = shim_file.relative_to(root).as_posix()
                errors.append(
                    f"{rel}: temporary freestanding shim must explicitly reference "
                    "upstream `fermix#32`"
                )

    for rel in ("TOOLCHAIN.toml", "AGENTS.md", "README.md", "README.zh-CN.md"):
        doc = root / rel
        if not doc.is_file():
            continue
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), start=1):
            if STALE_SHA40_EN_RE.search(line) or STALE_SHA40_ZH_RE.search(line):
                errors.append(
                    f"{rel}:{lineno}: stale 40-char-only SHA wording "
                    "(must document both 40-char SHA-1 and 64-char SHA-256)"
                )

    for rel in ("README.md", "README.zh-CN.md", "AGENTS.md"):
        doc = root / rel
        if not doc.is_file():
            continue
        stripped = INLINE_CODE_RE.sub("", FENCED_CODE_RE.sub("", doc.read_text(encoding="utf-8")))
        for raw_target in LINK_RE.findall(stripped):
            target = raw_target.strip().strip("<>").split()[0] if raw_target.strip() else ""
            target = target.split("#", 1)[0]
            if not target or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                continue
            candidate = Path(target.lstrip("/"))
            if not (root / candidate).exists() and not (doc.parent / candidate).exists():
                errors.append(f"{rel}: broken local markdown link `{target}`")

    return errors


def check_pr_metadata(pr_title: str, pr_body: str, pr_author: str = "") -> list[str]:
    if pr_author.strip() == "dependabot[bot]":
        return []
    errors: list[str] = []
    title = pr_title.strip()
    if title and not CONVENTIONAL_TITLE_RE.match(title):
        errors.append(
            f"PR title `{title}` must follow English Conventional Commits "
            "(e.g. `feat(kernel): add paging table`)."
        )
    if pr_body:
        zh_match = re.search(r"(?m)^##\s+简体中文\s*$", pr_body)
        has_collapsed_zh = bool(
            re.search(r"(?m)^\s*<details\b[^>]*>\s*<summary>\s*简体中文\s*</summary>", pr_body)
        )
        if has_collapsed_zh:
            errors.append(
                "PR body must use a plain `## 简体中文` heading instead of "
                "`<details><summary>简体中文</summary>`."
            )
        elif zh_match is None:
            errors.append("PR body must include a top-level `## 简体中文` section.")
        if "## Summary" not in pr_body:
            errors.append("PR body must include an English `## Summary` section.")
        elif zh_match is not None and zh_match.start() > pr_body.index("## Summary"):
            errors.append("PR body must place `## 简体中文` before `## Summary`.")
        if "## Verification" not in pr_body or "- [" not in pr_body:
            errors.append("PR body must include a `## Verification` checklist with checkboxes.")
    return errors


def main() -> int:
    all_errors: list[str] = []
    all_errors.extend(check_required_and_forbidden_files())
    all_errors.extend(check_toolchain_contract())
    all_errors.extend(check_kernel_fmx_hygiene())
    all_errors.extend(check_actions_sha_pinning())
    all_errors.extend(check_doc_ssot_invariants())
    if "--check-pr" in sys.argv[1:]:
        all_errors.extend(
            check_pr_metadata(
                pr_title=os.environ.get("PR_TITLE", ""),
                pr_body=os.environ.get("PR_BODY", ""),
                pr_author=os.environ.get("PR_AUTHOR", ""),
            )
        )

    if all_errors:
        print("Governance check FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        "Governance check PASSED: dual licenses, bilingual docs, pinned TOOLCHAIN.toml, "
        "pure-Fermix kernel hygiene, and SHA-pinned Actions."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
