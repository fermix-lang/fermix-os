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
    "boot/x86_64/isr.S",
    "hal/x86_core.fmx",
    "hal/x86_boot.fmx",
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
    ("raw(Asm)", re.compile(r"\braw\s*\(\s*Asm\s*\)")),
    ("using(Asm)", re.compile(r"\busing\s*\(\s*Asm\s*\)")),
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
HUMAN_FAST_TRACK_LABEL = "human:fast-track"
TEST_FILE_NAME_RE = re.compile(r"^test_[a-z0-9]+(?:_[a-z0-9]+)*\.py$")
FRAGMENTED_TEST_NAME_RE = re.compile(
    r"(?:^|_)(?:d\d+|(?:pr|issue|adr|patch)_?\d+|\d+)$"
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

BOOT_HEADER_MAX_BYTES = 8192
BOOT_STATIC_ARRAY_MAX_BYTES = 4096
BOOT_EMERGENCY_FONT_MAX_BYTES = 2048
_C_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_C_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_BOOT_STATIC_ARRAY_DECL_RE = re.compile(
    r"\bstatic\s+(?:const\s+)?([A-Za-z_][A-Za-z0-9_\s\*]*?)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*((?:\[[^\]]*\])+)\s*=\s*\{"
)
_C_NUM_LITERAL_RE = re.compile(r"\b0[xX][0-9A-Fa-f]+[UuLl]*\b|\b\d+[UuLl]*\b")
_C_DIM_INT_RE = re.compile(r"\[\s*(\d+)[Uu]?\s*\]")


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


BOOT_ASM_MAX_LINES = 1000
EPHEMERAL_DIRS: frozenset[str] = frozenset(
    {".git", ".cache", "build", ".mypy_cache", ".ruff_cache", "__pycache__"}
)


def check_hal_fmx_governance(root: Path = ROOT) -> list[str]:
    """Verify Zero-C TCB (#37): 0 handwritten .c files repo-wide, 0 .h under boot/, .S cap."""
    errors: list[str] = []
    hal_dir = root / "hal"
    if not hal_dir.is_dir():
        return ["Missing hal/ Fermix HAL directory."]
    fmx_files = sorted(hal_dir.rglob("*.fmx"))
    if not fmx_files:
        errors.append("hal/ directory must contain at least one Fermix HAL module (*.fmx).")

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EPHEMERAL_DIRS)
        for fname in sorted(filenames):
            if fname.endswith(".c"):
                rel = (Path(dirpath) / fname).relative_to(root).as_posix()
                errors.append(
                    f"{rel}: handwritten C source files are forbidden repo-wide "
                    "(zero-C OS TCB locked in #37; use Fermix *.fmx)"
                )

    boot_dir = root / "boot"
    if boot_dir.is_dir():
        for h_file in sorted(boot_dir.rglob("*.h")):
            rel = h_file.relative_to(root).as_posix()
            errors.append(
                f"{rel}: C/H header files are forbidden under boot/ "
                "(zero-C TCB locked in #37; only pure-assembly *.S and linker scripts allowed)"
            )
        total_asm_lines = 0
        for s_file in sorted(boot_dir.rglob("*.S")):
            total_asm_lines += len(s_file.read_text(encoding="utf-8").splitlines())
        if total_asm_lines > BOOT_ASM_MAX_LINES:
            errors.append(
                f"boot/: total assembly lines ({total_asm_lines}) exceeds "
                f"{BOOT_ASM_MAX_LINES}-line TCB budget"
            )
    return errors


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


def _c_elem_size(type_str: str) -> int:
    norm = " ".join(type_str.split())
    if any(tok in norm for tok in ("uint64_t", "int64_t", "uintptr_t", "size_t")):
        return 8
    if any(tok in norm for tok in ("uint32_t", "int32_t")):
        return 4
    if any(tok in norm for tok in ("uint16_t", "int16_t", "CHAR16")):
        return 2
    if any(tok in norm for tok in ("uint8_t", "int8_t", "char")):
        return 1
    return 2


def _extract_brace_body(text: str, open_brace_idx: int) -> str:
    depth = 0
    for idx in range(open_brace_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : idx]
    return text[open_brace_idx + 1 :]


def check_boot_asset_governance(root: Path = ROOT) -> list[str]:
    """P3 CI gate: reject >8 KiB headers and embedded font/bitmap static arrays in boot/."""
    errors: list[str] = []
    boot_dir = root / "boot"
    if not boot_dir.is_dir():
        return ["Missing boot/ directory."]

    for hdr in sorted(boot_dir.rglob("*.h")):
        rel = hdr.relative_to(root).as_posix()
        size = hdr.stat().st_size
        if "font" in hdr.name.lower():
            errors.append(
                f"{rel}: font headers are forbidden under boot/ (pack into external FMXPKG assets/)"
            )
        if size > BOOT_HEADER_MAX_BYTES:
            errors.append(
                f"{rel}: header size {size} bytes exceeds {BOOT_HEADER_MAX_BYTES}-byte (8 KiB) "
                "boot/ governance limit"
            )

    for src in sorted(p for p in boot_dir.rglob("*") if p.is_file() and p.suffix in (".c", ".h")):
        rel = src.relative_to(root).as_posix()
        raw = src.read_text(encoding="utf-8")
        cleaned = _C_LINE_COMMENT_RE.sub(" ", _C_BLOCK_COMMENT_RE.sub(" ", raw))
        for match in _BOOT_STATIC_ARRAY_DECL_RE.finditer(cleaned):
            type_str = match.group(1).strip()
            name = match.group(2)
            dims_str = match.group(3)
            open_idx = match.end() - 1
            body = _extract_brace_body(cleaned, open_idx)

            elem_sz = _c_elem_size(type_str)
            num_count = len(_C_NUM_LITERAL_RE.findall(body))
            est_bytes = num_count * elem_sz

            dims = [int(d) for d in _C_DIM_INT_RE.findall(dims_str)]
            dim_bytes = 0
            if dims:
                prod = 1
                for d in dims:
                    prod *= d
                dim_bytes = prod * elem_sz

            total_bytes = max(est_bytes, dim_bytes)
            is_emergency_ascii = "emergency" in name.lower() and "ascii" in name.lower()
            limit = (
                BOOT_EMERGENCY_FONT_MAX_BYTES
                if is_emergency_ascii
                else BOOT_STATIC_ARRAY_MAX_BYTES
            )
            if total_bytes > limit:
                errors.append(
                    f"{rel}: static array `{name}` (~{total_bytes} bytes) exceeds "
                    f"{limit}-byte boot/ static-data governance limit "
                    "(move fonts/tables into assets/ and load via FMXPKG)"
                )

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


def check_test_naming_hygiene(root: Path = ROOT) -> list[str]:
    """Keep tests contract-scoped: snake_case `test_*.py`, no milestone/patch fragments."""
    errors: list[str] = []
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return []
    for path in sorted(tests_dir.glob("*.py")):
        name = path.name
        if name == "__init__.py":
            continue
        if not TEST_FILE_NAME_RE.match(name):
            errors.append(
                f"tests/{name}: test module names must be snake_case `test_<contract>.py`"
            )
            continue
        stem = name[len("test_") : -len(".py")]
        if FRAGMENTED_TEST_NAME_RE.search(stem):
            errors.append(
                f"tests/{name}: fragmented milestone/patch test file names are forbidden; "
                "merge assertions into a contract-scoped suite"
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


def parse_pr_labels(raw_labels: str) -> set[str]:
    return {label.strip() for label in raw_labels.split(",") if label.strip()}


def is_agent_pr(
    pr_author: str = "",
    pr_labels: set[str] | None = None,
    pr_head_ref: str = "",
) -> bool:
    author = pr_author.strip()
    if author.endswith("[bot]") and author != "dependabot[bot]":
        return True
    head_ref = pr_head_ref.strip()
    if head_ref.startswith(("night/", "agent/")):
        return True
    if pr_labels:
        for label in pr_labels:
            if "lane:agent-" in label or "agent:" in label:
                return True
    return False


def _collect_strict_pr_issues(title: str, pr_body: str) -> list[str]:
    errors: list[str] = []
    if not CONVENTIONAL_TITLE_RE.match(title):
        errors.append(
            f"PR title `{title}` must follow English Conventional Commits "
            "(e.g. `feat(kernel): add paging table`)."
        )
    details_zh_match = re.search(
        r"(?ms)^\s*<details\b[^>]*>\s*<summary>\s*简体中文\s*</summary>.*?</details>",
        pr_body,
    )
    legacy_zh_match = re.search(r"(?m)^##\s+简体中文\s*$", pr_body)
    zh_match = details_zh_match or legacy_zh_match
    if zh_match is None:
        errors.append(
            "PR body must include a `<details><summary>简体中文</summary>` block "
            "(or legacy `## 简体中文` heading) before `## Summary`."
        )
    if "## Summary" not in pr_body:
        errors.append("PR body must include an English `## Summary` section.")
    elif zh_match is not None and zh_match.start() > pr_body.index("## Summary"):
        errors.append(
            "PR body must place `<details><summary>简体中文</summary>` "
            "(or legacy `## 简体中文`) before `## Summary`."
        )
    if "## Verification" not in pr_body or "- [" not in pr_body:
        errors.append("PR body must include a `## Verification` checklist with checkboxes.")
    return errors


def check_pr_metadata(
    pr_title: str,
    pr_body: str,
    pr_author: str = "",
    pr_labels: set[str] | None = None,
    pr_head_ref: str = "",
) -> list[str]:
    if pr_author.strip() == "dependabot[bot]":
        return []
    if pr_labels and HUMAN_FAST_TRACK_LABEL in pr_labels:
        return []

    title = pr_title.strip()
    if not is_agent_pr(pr_author=pr_author, pr_labels=pr_labels, pr_head_ref=pr_head_ref):
        errors: list[str] = []
        if not title:
            errors.append("Human-lane PR title must not be empty.")
        if not pr_body.strip():
            errors.append("Human-lane PR body must not be empty.")
        if not errors:
            hints = _collect_strict_pr_issues(title, pr_body)
            if hints:
                print("Advisory hints (human lane, non-blocking):")
                for hint in hints:
                    print(f"  - {hint}")
        return errors

    return _collect_strict_pr_issues(title, pr_body)


def main() -> int:
    args = sys.argv[1:]
    pr_only = "--pr-only" in args
    check_pr = "--check-pr" in args or pr_only

    all_errors: list[str] = []
    if not pr_only:
        all_errors.extend(check_required_and_forbidden_files())
        all_errors.extend(check_toolchain_contract())
        all_errors.extend(check_kernel_fmx_hygiene())
        all_errors.extend(check_hal_fmx_governance())
        all_errors.extend(check_boot_asset_governance())
        all_errors.extend(check_actions_sha_pinning())
        all_errors.extend(check_test_naming_hygiene())
        all_errors.extend(check_doc_ssot_invariants())
    if check_pr:
        all_errors.extend(
            check_pr_metadata(
                pr_title=os.environ.get("PR_TITLE", ""),
                pr_body=os.environ.get("PR_BODY", ""),
                pr_author=os.environ.get("PR_AUTHOR", ""),
                pr_labels=parse_pr_labels(os.environ.get("PR_LABELS", "")),
                pr_head_ref=os.environ.get("PR_HEAD_REF", ""),
            )
        )

    if all_errors:
        print("Governance check FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if pr_only:
        print("PR governance check PASSED.")
    else:
        print(
            "Governance check PASSED: dual licenses, bilingual docs, pinned TOOLCHAIN.toml, "
            "pure-Fermix kernel hygiene, boot/ asset governance, test naming hygiene, "
            "and SHA-pinned Actions."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
