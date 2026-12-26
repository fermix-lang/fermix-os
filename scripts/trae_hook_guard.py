#!/usr/bin/env python3
"""Shared Trae Hook guard engine for fermix-lang repositories (pure Python 3 stdlib)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time as _time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BEIJING_TZ = timezone(timedelta(hours=8))

DEFAULT_POLICY_RELPATH = Path("scripts") / "trae_hook_policy.json"
POLICY_ENV_VAR = "TRAE_HOOK_POLICY"
SUPPORTED_POLICY_VERSION = 1

DEFAULT_REPO = "fermix-lang/.github"
DEFAULT_IN_PROGRESS_LABEL = "status:in-progress"

SESSION_START_CONTEXT = (
    "fermix-lang/.github control-plane redlines: "
    "(1) Never push directly to main/master, never force-push, and never run `git reset --hard`. "
    "(2) Never create root `TODO.md`; track work in GitHub Issues/Discussions. "
    "(3) Protected control-plane files (`.trae/**`, `.github/workflows/**`, "
    "`scripts/verify_governance.py`, `scripts/trae_hook_guard.py`, "
    "`scripts/trae_hook_policy.json`) require explicit maintainer authorization. "
    "(4) Org-wide Doc Tavern SSOT lives in `governance/doc-tavern/` (Dynamic Routing default; "
    "Full-House owner-triggered only). "
    "(5) Dual-layer 4-lane Trae cloud rules: Roundtable/Human decides `human:architecture`; "
    "cloud agents (2 accounts x 2 agents = `lane:agent-1`..`lane:agent-4`) claim only spec-locked "
    "`agent:ready` tasks (prefer `track:no-seed`) with `status:in-progress` / `status:blocked` "
    "claim locks. "
    "(6) CI/CD Watchman: never stop while your open PR has failing CI checks; "
    "reproduce, fix, push, and verify green checks first."
)

READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "read",
        "read_file",
        "view",
        "view_file",
        "grep",
        "glob",
        "ls",
        "list_dir",
        "search",
        "find",
    }
)

PROTECTED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "TODO.md",
        "scripts/verify_governance.py",
        "scripts/trae_hook_guard.py",
        "scripts/trae_hook_policy.json",
    }
)

PROTECTED_DIR_PREFIXES: tuple[str, ...] = (
    ".trae",
    ".github/workflows",
)

PROTECTED_BRANCHES: frozenset[str] = frozenset({"main", "master"})

UNCHECKED_BOX_RE = re.compile(r"(?m)^\s*-\s*\[\s\]\s+(.+)$")
GITHUB_REMOTE_RE = re.compile(
    r"(?:github\.com[:/])([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$"
)
HOME_OR_ROOT_TARGET_RE = re.compile(
    r"^(?:/+|/\*+|~(?:/.*)?|\$HOME(?:/.*)?|\$\{HOME\}(?:/.*)?|/home(?:/[^/\s]+)?/?|/root/?)$"
)


class PolicyValidationError(ValueError):
    """Raised when a declarative hook policy file is missing (explicit) or invalid."""


@dataclass(frozen=True)
class LocalGateCommand:
    """Single local verification command executed by the Stop hook."""

    label: str
    command: tuple[str, ...]
    timeout: int = 90


@dataclass(frozen=True)
class HookPolicy:
    """Typed, immutable repository-specific configuration for Trae hook guards."""

    repo: str = DEFAULT_REPO
    session_start_context: str = SESSION_START_CONTEXT
    protected_exact_paths: frozenset[str] = PROTECTED_EXACT_PATHS
    protected_dir_prefixes: tuple[str, ...] = PROTECTED_DIR_PREFIXES
    protected_globs: tuple[str, ...] = ()
    protected_exemptions: tuple[str, ...] = ()
    protected_branches: frozenset[str] = PROTECTED_BRANCHES
    local_gate_commands: tuple[LocalGateCommand, ...] = (
        LocalGateCommand(
            label="unit tests",
            command=("{python}", "-m", "unittest", "discover", "-s", "tests"),
            timeout=90,
        ),
        LocalGateCommand(
            label="verify_docs",
            command=("{python}", "scripts/verify_docs.py"),
            timeout=90,
        ),
    )
    in_progress_label: str = DEFAULT_IN_PROGRESS_LABEL


DEFAULT_POLICY = HookPolicy()

_ALLOWED_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "repo",
        "session_start_context",
        "protected_exact_paths",
        "protected_dir_prefixes",
        "protected_globs",
        "protected_exemptions",
        "protected_branches",
        "local_gate_commands",
        "in_progress_label",
    }
)
_ALLOWED_LOCAL_GATE_KEYS: frozenset[str] = frozenset({"label", "command", "timeout"})


def _normalize_policy_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _require_non_empty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyValidationError(f"Policy field `{field}` must be a non-empty string.")
    return value.strip()


def _require_str_list(
    value: Any,
    field: str,
    *,
    normalize_path: bool = False,
    strip_trailing_slash: bool = False,
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise PolicyValidationError(f"Policy field `{field}` must be a list of strings.")
    result: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise PolicyValidationError(
                f"Policy field `{field}[{idx}]` must be a non-empty string."
            )
        text = _normalize_policy_path(item) if normalize_path else item.strip()
        if strip_trailing_slash:
            text = text.rstrip("/")
        if not text:
            raise PolicyValidationError(
                f"Policy field `{field}[{idx}]` must not be empty after normalization."
            )
        result.append(text)
    return tuple(result)


def _parse_local_gate_commands(value: Any) -> tuple[LocalGateCommand, ...]:
    if not isinstance(value, list):
        raise PolicyValidationError("Policy field `local_gate_commands` must be a list.")
    parsed: list[LocalGateCommand] = []
    for idx, entry in enumerate(value):
        if not isinstance(entry, dict):
            raise PolicyValidationError(
                f"Policy field `local_gate_commands[{idx}]` must be an object."
            )
        unknown = sorted(set(entry.keys()) - _ALLOWED_LOCAL_GATE_KEYS)
        if unknown:
            raise PolicyValidationError(
                f"Policy field `local_gate_commands[{idx}]` has unknown key(s): "
                f"{', '.join(unknown)}."
            )
        label = _require_non_empty_str(
            entry.get("label"), f"local_gate_commands[{idx}].label"
        )
        raw_cmd = entry.get("command")
        if not isinstance(raw_cmd, list) or not raw_cmd:
            raise PolicyValidationError(
                f"Policy field `local_gate_commands[{idx}].command` must be a non-empty "
                "list of strings."
            )
        cmd_tokens = _require_str_list(raw_cmd, f"local_gate_commands[{idx}].command")
        raw_timeout = entry.get("timeout", 90)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int) or raw_timeout <= 0:
            raise PolicyValidationError(
                f"Policy field `local_gate_commands[{idx}].timeout` must be a positive integer."
            )
        parsed.append(LocalGateCommand(label=label, command=cmd_tokens, timeout=raw_timeout))
    return tuple(parsed)


def parse_policy_dict(data: Any) -> HookPolicy:
    """Validate a decoded JSON object and construct an immutable `HookPolicy`."""
    if not isinstance(data, dict):
        raise PolicyValidationError("Policy root must be a JSON object.")

    unknown_keys = sorted(set(data.keys()) - _ALLOWED_POLICY_KEYS)
    if unknown_keys:
        raise PolicyValidationError(
            f"Policy contains unknown top-level key(s): {', '.join(unknown_keys)}."
        )

    if "version" in data:
        version = data["version"]
        if isinstance(version, bool) or not isinstance(version, int):
            raise PolicyValidationError("Policy field `version` must be an integer.")
        if version != SUPPORTED_POLICY_VERSION:
            raise PolicyValidationError(
                f"Unsupported policy version {version}; expected {SUPPORTED_POLICY_VERSION}."
            )

    repo = (
        _require_non_empty_str(data["repo"], "repo")
        if "repo" in data
        else DEFAULT_POLICY.repo
    )
    session_start_context = (
        _require_non_empty_str(data["session_start_context"], "session_start_context")
        if "session_start_context" in data
        else DEFAULT_POLICY.session_start_context
    )
    protected_exact_paths = (
        frozenset(
            _require_str_list(
                data["protected_exact_paths"],
                "protected_exact_paths",
                normalize_path=True,
            )
        )
        if "protected_exact_paths" in data
        else DEFAULT_POLICY.protected_exact_paths
    )
    protected_dir_prefixes = (
        _require_str_list(
            data["protected_dir_prefixes"],
            "protected_dir_prefixes",
            normalize_path=True,
            strip_trailing_slash=True,
        )
        if "protected_dir_prefixes" in data
        else DEFAULT_POLICY.protected_dir_prefixes
    )
    protected_globs = (
        _require_str_list(
            data["protected_globs"],
            "protected_globs",
            normalize_path=True,
        )
        if "protected_globs" in data
        else DEFAULT_POLICY.protected_globs
    )
    protected_exemptions = (
        _require_str_list(
            data["protected_exemptions"],
            "protected_exemptions",
            normalize_path=True,
        )
        if "protected_exemptions" in data
        else DEFAULT_POLICY.protected_exemptions
    )
    protected_branches = (
        frozenset(_require_str_list(data["protected_branches"], "protected_branches"))
        if "protected_branches" in data
        else DEFAULT_POLICY.protected_branches
    )
    local_gate_commands = (
        _parse_local_gate_commands(data["local_gate_commands"])
        if "local_gate_commands" in data
        else DEFAULT_POLICY.local_gate_commands
    )
    in_progress_label = (
        _require_non_empty_str(data["in_progress_label"], "in_progress_label")
        if "in_progress_label" in data
        else DEFAULT_POLICY.in_progress_label
    )

    return HookPolicy(
        repo=repo,
        session_start_context=session_start_context,
        protected_exact_paths=protected_exact_paths,
        protected_dir_prefixes=protected_dir_prefixes,
        protected_globs=protected_globs,
        protected_exemptions=protected_exemptions,
        protected_branches=protected_branches,
        local_gate_commands=local_gate_commands,
        in_progress_label=in_progress_label,
    )


def _resolve_explicit_policy_path(raw_path: str | Path, repo_root: Path) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    if candidate.exists():
        return candidate
    repo_candidate = repo_root / candidate
    if repo_candidate.exists():
        return repo_candidate
    return candidate


def load_policy(
    repo_root: Path = ROOT,
    policy_path: str | Path | None = None,
) -> HookPolicy:
    """Load and validate a `HookPolicy` from JSON, or return `DEFAULT_POLICY`.

    Resolution order:
    1. Explicit `policy_path` argument (fail-closed if missing or invalid).
    2. `TRAE_HOOK_POLICY` environment variable (fail-closed if missing or invalid).
    3. `<repo_root>/scripts/trae_hook_policy.json` if present (fail-closed if invalid).
    4. Built-in `DEFAULT_POLICY` fallback when no policy file is present.
    """
    explicit_raw: str | Path | None = policy_path
    if explicit_raw is None:
        env_val = os.environ.get(POLICY_ENV_VAR, "").strip()
        if env_val:
            explicit_raw = env_val

    if explicit_raw is not None:
        target = _resolve_explicit_policy_path(explicit_raw, repo_root)
        if not target.is_file():
            raise PolicyValidationError(f"Explicit policy file not found: {explicit_raw}")
    else:
        target = repo_root / DEFAULT_POLICY_RELPATH
        if not target.exists():
            return DEFAULT_POLICY
        if not target.is_file():
            raise PolicyValidationError(f"Default policy path is not a file: {target}")

    try:
        raw_text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyValidationError(f"Unable to read policy file `{target}`: {exc}") from exc

    try:
        decoded = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PolicyValidationError(f"Invalid JSON in policy file `{target}`: {exc}") from exc

    return parse_policy_dict(decoded)


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX-style glob pattern supporting `*`, `?`, and `**` into a regex."""
    i = 0
    n = len(pattern)
    parts: list[str] = ["^"]
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_glob(rel_path: str, pattern: str) -> bool:
    return _glob_to_regex(pattern).match(rel_path) is not None


def classify_beijing_window(now: datetime | None = None) -> str:
    """Classify current UTC+8 Beijing time into 'peak', 'wrap_up', or 'off_peak'."""
    dt = datetime.now(BEIJING_TZ) if now is None else now.astimezone(BEIJING_TZ)
    if dt.weekday() >= 5:
        return "off_peak"
    t = dt.time()
    if (time(9, 0) <= t < time(12, 0)) or (time(14, 0) <= t < time(18, 0)):
        return "peak"
    if (time(8, 30) <= t < time(9, 0)) or (time(13, 30) <= t < time(14, 0)):
        return "wrap_up"
    return "off_peak"


def _split_shell_segments(command: str) -> list[list[str]]:
    """Split a shell command string into token lists separated by shell operators."""
    try:
        lexer = shlex.shlex(command, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        tokens = command.split()

    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in {"&&", "||", ";", "|"}:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _extract_git_subcommand(tokens: list[str]) -> tuple[str, list[str]] | None:
    """Return (subcommand, remaining_args) if tokens invoke git."""
    if not tokens:
        return None
    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
        idx += 1
    if idx >= len(tokens):
        return None
    exe = os.path.basename(tokens[idx])
    if exe != "git":
        return None
    idx += 1
    opts_with_value = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in opts_with_value:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok, tokens[idx + 1 :]
    return None


def _is_protected_branch_refspec(
    refspec: str,
    protected_branches: frozenset[str] = PROTECTED_BRANCHES,
) -> bool:
    clean = refspec.lstrip("+")
    target = clean.split(":", 1)[1] if ":" in clean else clean
    if target.startswith("refs/heads/"):
        target = target[len("refs/heads/") :]
    return target in protected_branches


def _is_gh_pr_merge(tokens: list[str]) -> bool:
    """Return True if a shell command segment invokes `gh pr merge`."""
    if not tokens:
        return False
    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
        idx += 1
    if idx >= len(tokens) or os.path.basename(tokens[idx]) != "gh":
        return False
    idx += 1
    positional: list[str] = []
    opts_with_value = {"-R", "--repo", "--hostname"}
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in opts_with_value:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        positional.append(tok)
        if len(positional) >= 2:
            break
        idx += 1
    return positional[:2] == ["pr", "merge"]


def check_shell_command(
    command: str,
    *,
    policy: HookPolicy | None = None,
) -> str | None:
    """Return a denial reason if a shell command violates control-plane redlines."""
    if not command.strip():
        return None

    active_policy = policy if policy is not None else DEFAULT_POLICY

    for seg in _split_shell_segments(command):
        if not seg:
            continue
        exe = os.path.basename(seg[0])

        if exe == "rm":
            has_r = False
            has_f = False
            targets: list[str] = []
            parsing_flags = True
            for tok in seg[1:]:
                if parsing_flags and tok == "--":
                    parsing_flags = False
                    continue
                if parsing_flags and tok.startswith("--"):
                    if tok == "--recursive":
                        has_r = True
                    elif tok == "--force":
                        has_f = True
                    continue
                if parsing_flags and tok.startswith("-") and len(tok) > 1:
                    flags = tok[1:]
                    if "r" in flags or "R" in flags:
                        has_r = True
                    if "f" in flags:
                        has_f = True
                    continue
                targets.append(tok)
            if has_r and has_f:
                for target in targets:
                    if HOME_OR_ROOT_TARGET_RE.match(target):
                        return f"Blocked destructive `rm -rf` targeting root/home path: `{target}`."

        if _is_gh_pr_merge(seg):
            return (
                "Blocked `gh pr merge`: unattended agents must not self-merge PRs. "
                "Push your branch and wait for review/auto-merge."
            )

        git_info = _extract_git_subcommand(seg)
        if git_info is None:
            continue
        subcmd, args = git_info

        if subcmd == "reset" and "--hard" in args:
            return "Blocked `git reset --hard` on control-plane repository."

        if subcmd == "push":
            for arg in args:
                if arg in {"-f", "--force", "--force-with-lease"} or arg.startswith(
                    "--force-with-lease="
                ):
                    return f"Blocked force push (`{arg}`) on control-plane repository."
            positional: list[str] = []
            skip_next = False
            push_value_flags = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}
            for arg in args:
                if skip_next:
                    skip_next = False
                    continue
                if arg in push_value_flags:
                    skip_next = True
                    continue
                if arg.startswith("-"):
                    continue
                positional.append(arg)
            # Check refspecs (either `git push origin main` or `git push main`)
            for ref in positional:
                if _is_protected_branch_refspec(ref, active_policy.protected_branches):
                    return (
                        f"Blocked direct push to protected branch (`{ref}`). "
                        "Use a feature branch and PR."
                    )

    return None


def _normalize_repo_relative_path(raw_path: str, repo_root: Path) -> str:
    candidate = raw_path.strip().replace("\\", "/")
    if not candidate:
        return ""
    p = Path(candidate)
    if p.is_absolute():
        try:
            rel = p.resolve().relative_to(repo_root.resolve()).as_posix()
            return rel
        except ValueError:
            return candidate
    while candidate.startswith("./"):
        candidate = candidate[2:]
    return candidate


def check_file_path(
    raw_path: str,
    repo_root: Path = ROOT,
    *,
    policy: HookPolicy | None = None,
) -> str | None:
    """Return a denial reason if a file path is protected by control-plane redlines."""
    rel = _normalize_repo_relative_path(raw_path, repo_root)
    if not rel:
        return None
    active_policy = policy if policy is not None else DEFAULT_POLICY

    for exemption in active_policy.protected_exemptions:
        if rel == exemption or _matches_glob(rel, exemption):
            return None

    if rel in active_policy.protected_exact_paths:
        return f"Blocked modification of protected control-plane file: `{rel}`."
    if rel.lower() == "todo.md" and any(
        p.lower() == "todo.md" for p in active_policy.protected_exact_paths
    ):
        return f"Blocked modification of forbidden root TODO file: `{rel}`."
    for prefix in active_policy.protected_dir_prefixes:
        if rel == prefix or rel.startswith(f"{prefix}/"):
            return f"Blocked modification under protected directory `{prefix}/`: `{rel}`."
    for pattern in active_policy.protected_globs:
        if _matches_glob(rel, pattern):
            return f"Blocked modification matching protected glob `{pattern}`: `{rel}`."
    return None


def _extract_payload_commands_and_paths(payload: dict[str, Any]) -> tuple[list[str], list[str]]:
    commands: list[str] = []
    paths: list[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                key_l = str(key).lower()
                if key_l in {"command", "cmd", "script"} and isinstance(val, str):
                    commands.append(val)
                elif key_l in {
                    "file_path",
                    "filepath",
                    "path",
                    "target_file",
                    "target_path",
                    "filename",
                } and isinstance(val, str):
                    paths.append(val)
                elif key_l in {"files", "paths", "file_paths"} and isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            paths.append(item)
                        else:
                            _walk(item)
                else:
                    _walk(val)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(payload)
    return commands, paths


def handle_session_start(*, policy: HookPolicy | None = None) -> dict[str, Any]:
    active_policy = policy if policy is not None else DEFAULT_POLICY
    return {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": active_policy.session_start_context,
        }
    }


def handle_pre_tool_use(
    payload: dict[str, Any],
    repo_root: Path = ROOT,
    *,
    policy: HookPolicy | None = None,
) -> dict[str, Any]:
    active_policy = policy if policy is not None else DEFAULT_POLICY
    tool_name = str(payload.get("tool_name") or payload.get("tool") or "").strip().lower()
    commands, paths = _extract_payload_commands_and_paths(payload)

    for cmd in commands:
        reason = check_shell_command(cmd, policy=active_policy)
        if reason is not None:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }

    if tool_name not in READ_ONLY_TOOLS:
        for path_str in paths:
            reason = check_file_path(path_str, repo_root=repo_root, policy=active_policy)
            if reason is not None:
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    }
                }

    return {}


def _run_cmd(
    cmd: list[str],
    cwd: Path,
    timeout: int = 60,
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def check_git_dirty_or_unpushed(repo_root: Path = ROOT) -> list[str]:
    """Return blockers if the git working tree is dirty or has unpushed commits."""
    issues: list[str] = []
    try:
        status = _run_cmd(["git", "status", "--porcelain"], cwd=repo_root, timeout=15)
        if status.returncode == 0 and status.stdout.strip():
            changed = len(status.stdout.strip().splitlines())
            issues.append(f"Git working tree has {changed} uncommitted change(s).")

        ahead = _run_cmd(["git", "rev-list", "--count", "@{u}..HEAD"], cwd=repo_root, timeout=15)
        if ahead.returncode == 0:
            count = int(ahead.stdout.strip() or "0")
            if count > 0:
                issues.append(f"Current branch has {count} unpushed commit(s).")
        else:
            branch = _run_cmd(["git", "branch", "--show-current"], cwd=repo_root, timeout=15)
            branch_name = branch.stdout.strip()
            if branch.returncode == 0 and branch_name:
                # Check if any local commits exist ahead of origin/main or no upstream
                origin_check = _run_cmd(
                    ["git", "rev-list", "--count", "origin/HEAD..HEAD"],
                    cwd=repo_root,
                    timeout=15,
                )
                if origin_check.returncode == 0:
                    count = int(origin_check.stdout.strip() or "0")
                    if count > 0:
                        issues.append(
                            f"Branch `{branch_name}` has {count} unpushed commit(s) "
                            "(no upstream configured)."
                        )
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return issues


def _detect_github_repo(repo_root: Path) -> str | None:
    try:
        proc = _run_cmd(["git", "remote", "get-url", "origin"], cwd=repo_root, timeout=10)
        if proc.returncode != 0:
            return None
        match = GITHUB_REMOTE_RE.search(proc.stdout.strip())
        if match:
            return f"{match.group(1)}/{match.group(2)}"
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _count_unchecked_items(text: str) -> int:
    return len(UNCHECKED_BOX_RE.findall(text or ""))


def _fetch_pending_via_gh(
    repo_root: Path,
    in_progress_label: str = DEFAULT_IN_PROGRESS_LABEL,
) -> list[str] | None:
    """Check current branch PR and in-progress issues via `gh` CLI; None if gh unavailable."""
    try:
        pr_proc = _run_cmd(
            ["gh", "pr", "view", "--json", "number,title,body,state,isDraft"],
            cwd=repo_root,
            timeout=15,
        )
    except OSError:
        return None
    except subprocess.SubprocessError:
        return None

    blockers: list[str] = []
    if pr_proc.returncode == 0 and pr_proc.stdout.strip():
        try:
            pr_data = json.loads(pr_proc.stdout)
            pr_state = str(pr_data.get("state") or "").upper()
            if pr_state not in {"MERGED", "CLOSED"}:
                unchecked = _count_unchecked_items(str(pr_data.get("body") or ""))
                if unchecked > 0:
                    blockers.append(
                        f"Open PR #{pr_data.get('number')} has {unchecked} "
                        "unchecked `- [ ]` task(s)."
                    )
        except json.JSONDecodeError:
            pass
    elif "gh: command not found" in pr_proc.stderr or "not logged" in pr_proc.stderr.lower():
        return None

    try:
        issue_proc = _run_cmd(
            [
                "gh",
                "issue",
                "list",
                "--label",
                in_progress_label,
                "--state",
                "open",
                "--json",
                "number,title,body",
            ],
            cwd=repo_root,
            timeout=15,
        )
        if issue_proc.returncode == 0 and issue_proc.stdout.strip():
            items = json.loads(issue_proc.stdout)
            if isinstance(items, list):
                for item in items:
                    unchecked = _count_unchecked_items(str(item.get("body") or ""))
                    if unchecked > 0:
                        blockers.append(
                            f"In-progress Issue #{item.get('number')} has {unchecked} "
                            "unchecked `- [ ]` task(s)."
                        )
        elif issue_proc.returncode != 0:
            return None
    except (OSError, json.JSONDecodeError, subprocess.SubprocessError):
        return None

    return blockers


def _fetch_pending_via_rest(
    repo_root: Path,
    in_progress_label: str = DEFAULT_IN_PROGRESS_LABEL,
) -> list[str]:
    """Fallback GitHub REST API check for unchecked `- [ ]` items on in-progress issues/PRs."""
    slug = _detect_github_repo(repo_root)
    if not slug:
        return []

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "fermix-trae-hook-guard/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token

    blockers: list[str] = []
    query = urllib.parse.urlencode({"state": "open", "labels": in_progress_label})
    url = f"https://api.github.com/repos/{slug}/issues?{query}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, list):
            for item in data:
                unchecked = _count_unchecked_items(str(item.get("body") or ""))
                if unchecked > 0:
                    kind = "PR" if "pull_request" in item else "Issue"
                    blockers.append(
                        f"In-progress {kind} #{item.get('number')} has {unchecked} "
                        "unchecked `- [ ]` task(s)."
                    )
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return []
    return blockers


def check_github_pending_tasks(
    repo_root: Path = ROOT,
    *,
    policy: HookPolicy | None = None,
) -> list[str]:
    """Check GitHub PR/Issue unchecked `- [ ]` items via `gh`, falling back to REST API."""
    if os.environ.get("TRAE_HOOK_SKIP_GITHUB") == "1":
        return []
    active_policy = policy if policy is not None else DEFAULT_POLICY
    gh_result = _fetch_pending_via_gh(repo_root, active_policy.in_progress_label)
    if gh_result is not None:
        return gh_result
    return _fetch_pending_via_rest(repo_root, active_policy.in_progress_label)


CI_FAILURE_CONCLUSIONS: frozenset[str] = frozenset(
    {
        "FAILURE",
        "TIMED_OUT",
        "CANCELLED",
        "ACTION_REQUIRED",
        "STARTUP_FAILURE",
        "STALE",
        "ERROR",
    }
)
CI_SUCCESS_CONCLUSIONS: frozenset[str] = frozenset(
    {
        "SUCCESS",
        "NEUTRAL",
        "SKIPPED",
    }
)
CI_PENDING_STATES: frozenset[str] = frozenset(
    {
        "QUEUED",
        "IN_PROGRESS",
        "PENDING",
        "WAITING",
        "REQUESTED",
        "EXPECTED",
    }
)
_CI_TIMESTAMP_KEYS: tuple[str, ...] = (
    "completedAt",
    "completed_at",
    "startedAt",
    "started_at",
    "updatedAt",
    "updated_at",
    "createdAt",
    "created_at",
)


def _get_local_head_sha(repo_root: Path) -> str | None:
    try:
        proc = _run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha if len(sha) >= 40 else None


def _parse_ci_timestamp(raw: Any) -> float | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    except ValueError:
        return None


def _ci_item_latest_timestamp(item: dict[str, Any]) -> float | None:
    best: float | None = None
    for key in _CI_TIMESTAMP_KEYS:
        ts = _parse_ci_timestamp(item.get(key))
        if ts is not None and (best is None or ts > best):
            best = ts
    return best


def _ci_item_numeric_id(item: dict[str, Any]) -> int | None:
    for key in ("id", "databaseId"):
        raw_id = item.get(key)
        if isinstance(raw_id, int) and not isinstance(raw_id, bool):
            return raw_id
        if isinstance(raw_id, str) and raw_id.strip().isdigit():
            return int(raw_id.strip())
    return None


def _select_latest_ci_item(entries: list[tuple[int, dict[str, Any]]]) -> dict[str, Any]:
    """Select the newest run for a check name so superseded CANCELLED/failed runs do not stick."""
    if len(entries) == 1:
        return entries[0][1]

    enriched: list[tuple[int, dict[str, Any], float | None, int | None]] = [
        (idx, item, _ci_item_latest_timestamp(item), _ci_item_numeric_id(item))
        for idx, item in entries
    ]
    if any(ts is not None for _, _, ts, _ in enriched):
        winner = max(
            enriched,
            key=lambda e: (
                1 if e[2] is not None else 0,
                e[2] if e[2] is not None else float("-inf"),
                e[3] if e[3] is not None else -1,
                e[0],
            ),
        )
        return winner[1]

    if any(num_id is not None for _, _, _, num_id in enriched):
        winner = max(
            enriched,
            key=lambda e: (
                1 if e[3] is not None else 0,
                e[3] if e[3] is not None else -1,
                e[0],
            ),
        )
        return winner[1]

    def _no_ts_rank(entry: tuple[int, dict[str, Any], float | None, int | None]) -> tuple[int, int]:
        idx, item, _, _ = entry
        conclusion = str(item.get("conclusion") or "").upper()
        state = str(item.get("state") or "").upper()
        is_cancelled = conclusion in {"CANCELLED", "STALE"} or state in {"CANCELLED", "STALE"}
        return (0 if is_cancelled else 1, idx)

    return max(enriched, key=_no_ts_rank)[1]


def _classify_ci_rollup(items: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Return deduplicated (failed_check_names, pending_check_names) from GitHub check items."""
    grouped: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("context") or "unnamed-check").strip()
        grouped.setdefault(name, []).append((idx, item))

    failed: list[str] = []
    pending: list[str] = []
    for name, entries in grouped.items():
        latest = _select_latest_ci_item(entries)
        status = str(latest.get("status") or "").upper()
        conclusion = str(latest.get("conclusion") or "").upper()
        state = str(latest.get("state") or "").upper()

        if conclusion in CI_SUCCESS_CONCLUSIONS or state in CI_SUCCESS_CONCLUSIONS:
            continue
        if conclusion in CI_FAILURE_CONCLUSIONS or state in CI_FAILURE_CONCLUSIONS:
            failed.append(name)
        elif (
            status in CI_PENDING_STATES
            or state in CI_PENDING_STATES
            or (status and status != "COMPLETED" and not conclusion)
        ):
            pending.append(name)
    return failed, pending


def _fetch_pr_ci_via_gh(repo_root: Path) -> dict[str, Any] | None:
    """Query current branch PR CI rollup via sandbox-passthrough `gh` CLI."""
    try:
        proc = _run_cmd(
            ["gh", "pr", "view", "--json", "number,state,headRefOid,statusCheckRollup"],
            cwd=repo_root,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    if proc.returncode == 0 and proc.stdout.strip():
        try:
            data = json.loads(proc.stdout)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    stderr_low = (proc.stderr or "").lower()
    if "no pull requests found" in stderr_low or "could not resolve to a pullrequest" in stderr_low:
        return {"state": "NONE"}
    return None


def _fetch_commit_ci_via_public_rest(repo_root: Path, head_sha: str) -> list[dict[str, Any]] | None:
    """Read-only public fallback for commit check-runs when `gh` is unavailable (fail-open)."""
    slug = _detect_github_repo(repo_root)
    if not slug:
        return None
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "fermix-trae-hook-guard/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    url = f"https://api.github.com/repos/{slug}/commits/{head_sha}/check-runs"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        runs = data.get("check_runs") if isinstance(data, dict) else None
        if isinstance(runs, list):
            return [r for r in runs if isinstance(r, dict)]
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return None
    return None


def check_pr_ci_status(
    repo_root: Path = ROOT,
    block_on_pending: bool = True,
    *,
    poll_budget_seconds: float | None = None,
    poll_interval_seconds: float = 10.0,
) -> list[str]:
    """Block Stop if the current branch's open PR has failing (or pending) CI checks.

    Uses the sandbox-passthrough `gh` CLI first, falling back to public read-only
    check-runs if `gh` is unavailable, and fails open on offline/rate-limit errors.
    """
    if (
        os.environ.get("TRAE_HOOK_SKIP_CI") == "1"
        or os.environ.get("TRAE_HOOK_SKIP_GITHUB") == "1"
    ):
        return []

    if poll_budget_seconds is None:
        raw_budget = os.environ.get("TRAE_HOOK_CI_POLL_SECONDS", "60")
        try:
            poll_budget_seconds = max(0.0, float(raw_budget))
        except ValueError:
            poll_budget_seconds = 60.0

    deadline = _time.monotonic() + (poll_budget_seconds if block_on_pending else 0.0)
    local_head = _get_local_head_sha(repo_root)

    while True:
        pr_data = _fetch_pr_ci_via_gh(repo_root)
        pr_label = "current commit"
        rollup: list[dict[str, Any]] | None = None

        if pr_data is not None:
            state = str(pr_data.get("state") or "").upper()
            if state != "OPEN":
                return []
            pr_num = pr_data.get("number")
            pr_label = f"Open PR #{pr_num}"
            pr_head = str(pr_data.get("headRefOid") or "").strip()
            if local_head and pr_head and local_head != pr_head:
                return [
                    f"{pr_label} head SHA ({pr_head[:12]}) does not match local HEAD "
                    f"({local_head[:12]}); push your commit and wait for CI checks."
                ]
            raw_rollup = pr_data.get("statusCheckRollup")
            if isinstance(raw_rollup, list):
                rollup = [item for item in raw_rollup if isinstance(item, dict)]
        elif local_head:
            rollup = _fetch_commit_ci_via_public_rest(repo_root, local_head)

        if rollup is None:
            return []

        failed, pending = _classify_ci_rollup(rollup)
        if failed:
            names = ", ".join(failed[:5])
            extra = f" (+{len(failed) - 5} more)" if len(failed) > 5 else ""
            return [
                f"{pr_label} has {len(failed)} failing CI check(s): {names}{extra}. "
                "Reproduce and fix locally, push, and confirm CI is green before stopping."
            ]

        if pending and block_on_pending:
            remaining = deadline - _time.monotonic()
            if remaining > 0:
                _time.sleep(min(poll_interval_seconds, remaining))
                continue
            names = ", ".join(pending[:5])
            extra = f" (+{len(pending) - 5} more)" if len(pending) > 5 else ""
            return [
                f"{pr_label} still has {len(pending)} pending/running CI check(s): "
                f"{names}{extra}. Wait for CI completion before stopping."
            ]

        return []


def run_local_gate(
    repo_root: Path = ROOT,
    *,
    policy: HookPolicy | None = None,
) -> list[str]:
    """Run configured local gate commands unless TRAE_HOOK_SKIP_LOCAL_GATE=1."""
    if os.environ.get("TRAE_HOOK_SKIP_LOCAL_GATE") == "1":
        return []

    active_policy = policy if policy is not None else DEFAULT_POLICY
    gate_env = dict(os.environ)
    gate_env["TRAE_HOOK_SKIP_LOCAL_GATE"] = "1"
    blockers: list[str] = []
    for gate in active_policy.local_gate_commands:
        cmd = [sys.executable if token == "{python}" else token for token in gate.command]
        try:
            proc = _run_cmd(cmd, cwd=repo_root, timeout=gate.timeout, env=gate_env)
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip().splitlines()
                tail = detail[-1] if detail else f"exit code {proc.returncode}"
                blockers.append(f"Local gate `{gate.label}` failed: {tail}")
        except (OSError, subprocess.SubprocessError) as exc:
            blockers.append(f"Local gate `{gate.label}` error: {exc}")
    return blockers


NIGHT_RELAY_ENV_VAR = "FERMIX_NIGHT_RELAY"
HOOK_MAX_CHAIN_ENV_VAR = "FERMIX_HOOK_MAX_CHAIN"
HOOK_WAIT_TIMEOUT_ENV_VAR = "FERMIX_HOOK_WAIT_TIMEOUT"
HOOK_POLL_INTERVAL_ENV_VAR = "FERMIX_HOOK_POLL_INTERVAL"
HOOK_STATE_FILE_ENV_VAR = "FERMIX_HOOK_STATE_FILE"
HOOK_MAX_PR_RETRIES_ENV_VAR = "FERMIX_HOOK_MAX_PR_RETRIES"
HOOK_LANE_ENV_VAR = "FERMIX_HOOK_LANE"
HOOK_MAX_INFLIGHT_PRS_ENV_VAR = "FERMIX_HOOK_MAX_INFLIGHT_PRS"
HOOK_MAX_CONSECUTIVE_FAILURES_ENV_VAR = "FERMIX_HOOK_MAX_CONSECUTIVE_FAILURES"
HOOK_WIP_WAIT_TIMEOUT_ENV_VAR = "FERMIX_HOOK_WIP_WAIT_TIMEOUT"

DEFAULT_HOOK_MAX_CHAIN = 3
DEFAULT_HOOK_WAIT_TIMEOUT = 600.0
DEFAULT_HOOK_POLL_INTERVAL = 25.0
DEFAULT_HOOK_WIP_WAIT_TIMEOUT = 15.0
DEFAULT_HOOK_WIP_POLL_INTERVAL = 5.0
DEFAULT_HOOK_MAX_RETRIES = 2
DEFAULT_HOOK_MAX_PR_RETRIES = 2
DEFAULT_HOOK_MAX_INFLIGHT_PRS = 3
DEFAULT_HOOK_MAX_CONSECUTIVE_FAILURES = 2

ADAPTIVE_CHAIN_ENV_VALUES: frozenset[str] = frozenset({"auto", "adaptive", "inf", "unlimited"})

RED_PR_SKIP_LABELS: frozenset[str] = frozenset(
    {
        "status:blocked",
        "do-not-merge",
        "needs-human",
        "human:architecture",
    }
)

TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes"})

HUMAN_REVIEW_GATE_LABELS: frozenset[str] = frozenset(
    {
        "review:deep",
        "impact:tcb",
        "human:architecture",
        "stage0-break-glass",
        "seed-break-glass",
        "needs-human",
    }
)
BLOCKING_WAIT_LABELS: frozenset[str] = frozenset(
    HUMAN_REVIEW_GATE_LABELS
    | {
        "status:blocked",
        "do-not-merge",
    }
)
CONFLICTING_MERGE_STATES: frozenset[str] = frozenset({"CONFLICTING", "DIRTY"})

SEED_REFRESH_BRANCH = "chore/seed-refresh"
SEED_REFRESH_TITLE = "chore(seed): refresh bootstrap/seed/fermix1.c"
SEED_REFRESH_FILE = "bootstrap/seed/fermix1.c"
TRUSTED_SEED_REFRESH_ACTORS: frozenset[str] = frozenset(
    {
        "github-actions[bot]",
        "app/github-actions",
    }
)

DEPENDS_OR_BLOCKED_RE = re.compile(
    r"(?i)\b(?:depends\s+on|blocked\s+by)\s*[:\-]?\s*#(\d+)"
)
PR_CLOSES_ISSUE_RE = re.compile(r"(?i)\b(?:closes|fixes|resolves)\s+#(\d+)")


def _is_night_relay_enabled() -> bool:
    return os.environ.get(NIGHT_RELAY_ENV_VAR, "").strip().lower() in TRUTHY_ENV_VALUES


def _get_env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _get_env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


def _extract_label_names(raw_labels: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(raw_labels, list):
        return names
    for item in raw_labels:
        if isinstance(item, str) and item.strip():
            names.add(item.strip())
        elif isinstance(item, dict):
            name = str(item.get("name") or "").strip()
            if name:
                names.add(name)
    return names


def _extract_dependency_refs(text: str) -> list[int]:
    refs: list[int] = []
    seen: set[int] = set()
    for match in DEPENDS_OR_BLOCKED_RE.finditer(text or ""):
        num = int(match.group(1))
        if num not in seen:
            seen.add(num)
            refs.append(num)
    return refs


def _extract_linked_issue_refs(text: str) -> set[int]:
    return {int(m.group(1)) for m in PR_CLOSES_ISSUE_RE.finditer(text or "")}


def _extract_actor_login(raw_author: Any) -> str:
    if isinstance(raw_author, str):
        return raw_author.strip()
    if isinstance(raw_author, dict):
        return str(raw_author.get("login") or "").strip()
    return ""


def _extract_changed_files(raw_files: Any) -> list[str] | None:
    if not isinstance(raw_files, list):
        return None
    paths: list[str] = []
    for item in raw_files:
        if isinstance(item, str) and item.strip():
            paths.append(item.strip())
        elif isinstance(item, dict):
            path = str(item.get("path") or "").strip()
            if path:
                paths.append(path)
    return paths


def _extract_commit_authors(raw_commits: Any) -> list[str]:
    if not isinstance(raw_commits, list):
        return []
    authors: list[str] = []
    for commit in raw_commits:
        if not isinstance(commit, dict):
            continue
        raw_authors = commit.get("authors")
        if isinstance(raw_authors, list):
            for entry in raw_authors:
                if isinstance(entry, dict):
                    login = str(entry.get("login") or entry.get("name") or "").strip()
                    if login:
                        authors.append(login)
        author_obj = commit.get("author")
        if isinstance(author_obj, dict):
            user_obj = author_obj.get("user")
            login = (
                str(user_obj.get("login") or "").strip()
                if isinstance(user_obj, dict)
                else str(author_obj.get("login") or author_obj.get("name") or "").strip()
            )
            if login:
                authors.append(login)
    return authors


def _is_trusted_seed_refresh_pr(pr_data: dict[str, Any]) -> bool:
    """Return True only when a PR satisfies the 5-condition trusted seed-refresh contract."""
    if bool(pr_data.get("isDraft")) or bool(pr_data.get("isCrossRepository")):
        return False
    if str(pr_data.get("headRefName") or "").strip() != SEED_REFRESH_BRANCH:
        return False
    if str(pr_data.get("title") or "").strip() != SEED_REFRESH_TITLE:
        return False
    author_login = _extract_actor_login(pr_data.get("author"))
    if author_login not in TRUSTED_SEED_REFRESH_ACTORS:
        return False
    commit_authors = _extract_commit_authors(pr_data.get("commits"))
    if not commit_authors or any(a not in TRUSTED_SEED_REFRESH_ACTORS for a in commit_authors):
        return False
    changed_files = _extract_changed_files(pr_data.get("files"))
    return changed_files == [SEED_REFRESH_FILE]


def _human_review_gate_labels(pr_data: dict[str, Any]) -> list[str]:
    if _is_trusted_seed_refresh_pr(pr_data):
        return []
    labels = _extract_label_names(pr_data.get("labels"))
    return sorted(labels & HUMAN_REVIEW_GATE_LABELS)


def _pr_has_failing_ci(pr_data: dict[str, Any]) -> list[str]:
    raw_rollup = pr_data.get("statusCheckRollup")
    if not isinstance(raw_rollup, list):
        return []
    items = [item for item in raw_rollup if isinstance(item, dict)]
    failed, _pending = _classify_ci_rollup(items)
    return failed


def _evaluate_slot_release(
    current_pr: dict[str, Any] | None,
    local_head: str,
) -> list[str]:
    """Return matched human-review gate labels if the current PR should release the slot."""
    if not current_pr:
        return []
    if str(current_pr.get("state") or "").upper() != "OPEN":
        return []
    if bool(current_pr.get("isDraft")):
        return []
    pr_head = str(current_pr.get("headRefOid") or "").strip()
    if local_head and pr_head and local_head != pr_head:
        return []
    if _pr_has_failing_ci(current_pr):
        return []
    return _human_review_gate_labels(current_pr)


def _resolve_relay_state_path(repo_root: Path) -> Path:
    explicit = os.environ.get(HOOK_STATE_FILE_ENV_VAR, "").strip()
    if explicit:
        return Path(explicit)
    try:
        proc = _run_cmd(["git", "rev-parse", "--git-dir"], cwd=repo_root, timeout=10)
        if proc.returncode == 0 and proc.stdout.strip():
            git_dir = Path(proc.stdout.strip())
            if not git_dir.is_absolute():
                git_dir = (repo_root / git_dir).resolve()
            return git_dir / "fermix_night_relay_state.json"
    except (OSError, subprocess.SubprocessError):
        pass
    return Path(tempfile.gettempdir()) / "fermix_night_relay_state.json"


def _default_relay_state() -> dict[str, Any]:
    return {
        "completed_count": 0,
        "completed_issues": [],
        "attempted_issues": {},
        "attempted_prs": {},
        "last_head_sha": "",
        "last_relayed_issue": None,
        "last_relayed_pr": None,
        "consecutive_no_progress": 0,
        "consecutive_red_dispatches": 0,
    }


def _load_relay_state(state_path: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return _default_relay_state()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return _default_relay_state()
        state = _default_relay_state()
        state["completed_count"] = int(data.get("completed_count") or 0)
        raw_completed = data.get("completed_issues")
        if isinstance(raw_completed, list):
            state["completed_issues"] = [int(x) for x in raw_completed if isinstance(x, int)]
        raw_attempted = data.get("attempted_issues")
        if isinstance(raw_attempted, dict):
            state["attempted_issues"] = {
                str(k): int(v) for k, v in raw_attempted.items() if isinstance(v, int)
            }
        raw_attempted_prs = data.get("attempted_prs")
        if isinstance(raw_attempted_prs, dict):
            state["attempted_prs"] = {
                str(k): int(v) for k, v in raw_attempted_prs.items() if isinstance(v, int)
            }
        state["last_head_sha"] = str(data.get("last_head_sha") or "")
        last_issue = data.get("last_relayed_issue")
        state["last_relayed_issue"] = int(last_issue) if isinstance(last_issue, int) else None
        last_pr = data.get("last_relayed_pr")
        state["last_relayed_pr"] = int(last_pr) if isinstance(last_pr, int) else None
        state["consecutive_no_progress"] = int(data.get("consecutive_no_progress") or 0)
        state["consecutive_red_dispatches"] = int(data.get("consecutive_red_dispatches") or 0)
        return state
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return _default_relay_state()


def _save_relay_state(state_path: Path, state: dict[str, Any]) -> None:
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    except OSError:
        pass


def _is_git_workspace_clean(repo_root: Path) -> bool:
    try:
        proc = _run_cmd(["git", "status", "--porcelain"], cwd=repo_root, timeout=15)
        return proc.returncode == 0 and not proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False


def _fetch_origin_and_verify_commit(repo_root: Path, merge_commit_sha: str) -> bool:
    try:
        fetch_proc = _run_cmd(["git", "fetch", "origin"], cwd=repo_root, timeout=60)
        if fetch_proc.returncode != 0:
            return False
        if not merge_commit_sha:
            return True
        anc_proc = _run_cmd(
            ["git", "merge-base", "--is-ancestor", merge_commit_sha, "origin/main"],
            cwd=repo_root,
            timeout=15,
        )
        return anc_proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _fetch_gh_json(cmd: list[str], repo_root: Path, timeout: int = 20) -> Any | None:
    try:
        proc = _run_cmd(cmd, cwd=repo_root, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


_RELAY_PR_FIELDS = (
    "number,state,isDraft,mergeStateStatus,mergeCommit,autoMergeRequest,"
    "labels,statusCheckRollup,headRefOid,headRefName,title,body,author,"
    "isCrossRepository,commits,files"
)


def _fetch_current_pr_for_relay(repo_root: Path) -> dict[str, Any] | None:
    data = _fetch_gh_json(["gh", "pr", "view", "--json", _RELAY_PR_FIELDS], repo_root)
    return data if isinstance(data, dict) else None


def _fetch_pr_by_number_for_relay(repo_root: Path, pr_number: int) -> dict[str, Any] | None:
    data = _fetch_gh_json(
        ["gh", "pr", "view", str(pr_number), "--json", _RELAY_PR_FIELDS],
        repo_root,
    )
    return data if isinstance(data, dict) else None


def _fetch_open_prs_for_relay(repo_root: Path) -> list[dict[str, Any]] | None:
    data = _fetch_gh_json(
        [
            "gh",
            "pr",
            "list",
            "--state",
            "open",
            "--limit",
            "100",
            "--json",
            "number,state,isDraft,mergeStateStatus,autoMergeRequest,labels,"
            "statusCheckRollup,headRefName,title,body,author,isCrossRepository",
        ],
        repo_root,
    )
    if not isinstance(data, list):
        return None
    return [item for item in data if isinstance(item, dict)]


def _fetch_ready_issues_for_relay(repo_root: Path) -> list[dict[str, Any]] | None:
    data = _fetch_gh_json(
        [
            "gh",
            "issue",
            "list",
            "--label",
            "agent:ready",
            "--state",
            "open",
            "--limit",
            "50",
            "--json",
            "number,title,body,labels",
        ],
        repo_root,
    )
    if not isinstance(data, list):
        return None
    return [item for item in data if isinstance(item, dict)]


def _wait_for_upstream_pr_merge(
    repo_root: Path,
    pr_number: int,
    *,
    timeout_seconds: float,
    poll_interval_seconds: float,
    pr_fetcher: Callable[[Path, int], dict[str, Any] | None],
    git_fetch_verifier: Callable[[Path, str], bool],
    sleep_fn: Callable[[float], None] = _time.sleep,
    monotonic_fn: Callable[[], float] = _time.monotonic,
) -> tuple[bool, str]:
    """Deterministically poll an eligible auto-merge upstream PR until MERGED."""
    deadline = monotonic_fn() + max(0.0, timeout_seconds)
    while True:
        pr_data = pr_fetcher(repo_root, pr_number)
        if not pr_data:
            return False, f"Upstream PR #{pr_number} metadata unavailable."

        state = str(pr_data.get("state") or "").upper()
        if state == "MERGED":
            merge_commit = pr_data.get("mergeCommit")
            merge_sha = (
                str(merge_commit.get("oid") or "").strip()
                if isinstance(merge_commit, dict)
                else ""
            )
            if git_fetch_verifier(repo_root, merge_sha):
                return True, merge_sha
            return False, (
                f"Upstream PR #{pr_number} merged, but origin/main does not contain "
                f"merge commit {merge_sha[:12] or '<unknown>'}."
            )

        if state != "OPEN":
            return False, f"Upstream PR #{pr_number} is {state or 'not OPEN'}."
        if bool(pr_data.get("isDraft")):
            return False, f"Upstream PR #{pr_number} is a draft."
        if not pr_data.get("autoMergeRequest"):
            return False, f"Upstream PR #{pr_number} does not have auto-merge enabled."
        labels = _extract_label_names(pr_data.get("labels"))
        blocking = sorted(labels & BLOCKING_WAIT_LABELS)
        if blocking and not (
            _is_trusted_seed_refresh_pr(pr_data)
            and set(blocking).issubset(HUMAN_REVIEW_GATE_LABELS)
        ):
            return False, (
                f"Upstream PR #{pr_number} carries blocking label(s): {', '.join(blocking)}."
            )
        merge_state = str(pr_data.get("mergeStateStatus") or "").upper()
        if merge_state in CONFLICTING_MERGE_STATES:
            return False, f"Upstream PR #{pr_number} mergeStateStatus is {merge_state}."
        failed = _pr_has_failing_ci(pr_data)
        if failed:
            return False, (
                f"Upstream PR #{pr_number} has failing CI check(s): {', '.join(failed[:5])}."
            )

        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            return False, f"Timed out waiting for upstream PR #{pr_number} auto-merge."
        sleep_fn(min(max(0.0, poll_interval_seconds), remaining))


def _resolve_max_chain() -> int | None:
    """Return an explicit numeric chain cap, or None for adaptive health-governed relay."""
    raw = os.environ.get(HOOK_MAX_CHAIN_ENV_VAR, "").strip().lower()
    if not raw or raw in ADAPTIVE_CHAIN_ENV_VALUES:
        return None
    try:
        return max(0, int(raw))
    except ValueError:
        return None


def _extract_lane_labels(raw_labels: Any) -> set[str]:
    return {lbl for lbl in _extract_label_names(raw_labels) if lbl.startswith("lane:")}


def _resolve_active_relay_lanes(current_pr: dict[str, Any] | None) -> set[str]:
    explicit = os.environ.get(HOOK_LANE_ENV_VAR, "").strip()
    if explicit:
        normalized = explicit if explicit.startswith("lane:") else f"lane:{explicit}"
        return {normalized}
    if current_pr is not None:
        return _extract_lane_labels(current_pr.get("labels"))
    return set()


def _find_preempting_red_pr(
    open_prs: list[dict[str, Any]],
    *,
    active_lanes: set[str],
    attempted_prs: dict[str, int],
    max_pr_retries: int,
) -> tuple[dict[str, Any], list[str]] | None:
    if max_pr_retries <= 0:
        return None
    candidates: list[tuple[int, dict[str, Any], list[str]]] = []
    for pr in open_prs:
        pr_num = pr.get("number")
        if not isinstance(pr_num, int):
            continue
        state = str(pr.get("state") or "OPEN").upper()
        if state != "OPEN":
            continue
        if bool(pr.get("isDraft")) or bool(pr.get("isCrossRepository")):
            continue
        head_ref = str(pr.get("headRefName") or "").strip()
        if not head_ref or head_ref in {"main", "master"}:
            continue
        labels = _extract_label_names(pr.get("labels"))
        if labels & RED_PR_SKIP_LABELS:
            continue
        if active_lanes:
            pr_lanes = _extract_lane_labels(pr.get("labels"))
            if pr_lanes and not (pr_lanes & active_lanes):
                continue
        if int(attempted_prs.get(str(pr_num)) or 0) >= max_pr_retries:
            continue
        failed = _pr_has_failing_ci(pr)
        if not failed:
            continue
        candidates.append((pr_num, pr, failed))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    _, chosen_pr, chosen_failed = candidates[0]
    return chosen_pr, chosen_failed


def _build_red_pr_relay_prompt(
    *,
    pr: dict[str, Any],
    failed_checks: list[str],
    attempt: int,
    max_pr_retries: int,
) -> str:
    pr_num = pr.get("number")
    head_ref = str(pr.get("headRefName") or "").strip()
    title = str(pr.get("title") or "").strip()
    names = ", ".join(failed_checks[:5])
    extra = f" (+{len(failed_checks) - 5} more)" if len(failed_checks) > 5 else ""
    return (
        f"FERMIX_NIGHT_RELAY (fix-failing-pr, attempt {attempt}/{max_pr_retries}): "
        f'Open PR #{pr_num} (`{head_ref}`, "{title}") has {len(failed_checks)} failing CI '
        f"check(s): {names}{extra}. Do NOT claim a new issue yet. Run `git fetch origin --prune`, "
        f"checkout `{head_ref}`, inspect failure logs via `gh pr checks {pr_num}` / "
        f"`gh run view --log-failed`, fix the root cause with regression tests and push "
        f"(or if it is strictly a transient GitHub/CDN 503 flake, run `gh run rerun --failed`), "
        f"then resume normal relay."
    )


def _record_red_pr_dispatch(
    state: dict[str, Any],
    *,
    local_head: str,
    pr_num: int,
    state_path: Path,
) -> int:
    state["completed_count"] = int(state.get("completed_count") or 0) + 1
    attempted_prs = state.get("attempted_prs")
    attempt_num = 1
    if isinstance(attempted_prs, dict):
        key = str(pr_num)
        attempt_num = int(attempted_prs.get(key) or 0) + 1
        attempted_prs[key] = attempt_num
    state["last_head_sha"] = local_head
    state["last_relayed_pr"] = pr_num
    state["consecutive_no_progress"] = 0
    state["consecutive_red_dispatches"] = int(state.get("consecutive_red_dispatches") or 0) + 1
    _save_relay_state(state_path, state)
    return attempt_num


def _count_exhausted_red_prs(
    open_prs: list[dict[str, Any]],
    *,
    active_lanes: set[str],
    attempted_prs: dict[str, int],
    max_pr_retries: int,
) -> int:
    if max_pr_retries <= 0:
        return 0
    exhausted = 0
    for pr in open_prs:
        pr_num = pr.get("number")
        if not isinstance(pr_num, int):
            continue
        if str(pr.get("state") or "OPEN").upper() != "OPEN":
            continue
        if bool(pr.get("isDraft")) or bool(pr.get("isCrossRepository")):
            continue
        labels = _extract_label_names(pr.get("labels"))
        if labels & RED_PR_SKIP_LABELS:
            continue
        if active_lanes:
            pr_lanes = _extract_lane_labels(pr.get("labels"))
            if pr_lanes and not (pr_lanes & active_lanes):
                continue
        if int(attempted_prs.get(str(pr_num)) or 0) >= max_pr_retries and _pr_has_failing_ci(pr):
            exhausted += 1
    return exhausted


def _get_inflight_lane_prs(
    open_prs: list[dict[str, Any]],
    *,
    active_lanes: set[str],
) -> list[dict[str, Any]]:
    """Return non-draft, non-human-gated open PRs in flight on the active lane (oldest first)."""
    inflight: list[tuple[int, dict[str, Any]]] = []
    for pr in open_prs:
        pr_num = pr.get("number")
        if not isinstance(pr_num, int):
            continue
        if str(pr.get("state") or "OPEN").upper() != "OPEN":
            continue
        if bool(pr.get("isDraft")) or bool(pr.get("isCrossRepository")):
            continue
        labels = _extract_label_names(pr.get("labels"))
        if labels & RED_PR_SKIP_LABELS:
            continue
        if _human_review_gate_labels(pr):
            continue
        merge_state = str(pr.get("mergeStateStatus") or "").upper()
        if merge_state in {"BLOCKED", "DIRTY", "CONFLICTING"}:
            continue
        if active_lanes:
            pr_lanes = _extract_lane_labels(pr.get("labels"))
            if pr_lanes and not (pr_lanes & active_lanes):
                continue
        inflight.append((pr_num, pr))
    inflight.sort(key=lambda item: item[0])
    return [pr for _, pr in inflight]


def _wait_for_inflight_pr_resolution(
    repo_root: Path,
    pr_number: int,
    *,
    timeout_seconds: float,
    poll_interval_seconds: float,
    pr_fetcher: Callable[[Path, int], dict[str, Any] | None],
    git_fetch_verifier: Callable[[Path, str], bool],
    sleep_fn: Callable[[float], None] = _time.sleep,
    monotonic_fn: Callable[[], float] = _time.monotonic,
) -> tuple[str, dict[str, Any] | None, list[str]]:
    """Zero-token local wait until an in-flight PR merges, closes, fails CI, or times out."""
    deadline = monotonic_fn() + max(0.0, timeout_seconds)
    while True:
        pr_data = pr_fetcher(repo_root, pr_number)
        if not pr_data:
            return "timeout", None, []
        state = str(pr_data.get("state") or "").upper()
        if state == "MERGED":
            merge_commit = pr_data.get("mergeCommit")
            merge_sha = (
                str(merge_commit.get("oid") or "").strip()
                if isinstance(merge_commit, dict)
                else ""
            )
            git_fetch_verifier(repo_root, merge_sha)
            return "merged", pr_data, []
        if state == "CLOSED":
            return "closed", pr_data, []
        failed = _pr_has_failing_ci(pr_data)
        if failed:
            return "failed", pr_data, failed
        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            return "timeout", pr_data, []
        sleep_fn(min(max(0.0, poll_interval_seconds), remaining))


def _build_relay_prompt(
    *,
    issue: dict[str, Any],
    slot_action: str,
    reason_detail: str,
) -> str:
    issue_num = issue.get("number")
    title = str(issue.get("title") or "").strip()
    return (
        f"FERMIX_NIGHT_RELAY ({slot_action}): {reason_detail} "
        f"Branch fresh from `origin/main` and start Issue #{issue_num}: {title}."
    )


def _record_relay_dispatch(
    state: dict[str, Any],
    *,
    local_head: str,
    issue_num: int,
    state_path: Path,
) -> None:
    state["completed_count"] = int(state.get("completed_count") or 0) + 1
    completed = state.get("completed_issues")
    if isinstance(completed, list) and issue_num not in completed:
        completed.append(issue_num)
    attempted = state.get("attempted_issues")
    if isinstance(attempted, dict):
        key = str(issue_num)
        attempted[key] = int(attempted.get(key) or 0) + 1
    state["last_head_sha"] = local_head
    state["last_relayed_issue"] = issue_num
    state["consecutive_no_progress"] = 0
    state["consecutive_red_dispatches"] = 0
    _save_relay_state(state_path, state)


def handle_night_relay(
    repo_root: Path = ROOT,
    *,
    current_pr_fetcher: Callable[[Path], dict[str, Any] | None] = _fetch_current_pr_for_relay,
    pr_by_number_fetcher: Callable[
        [Path, int], dict[str, Any] | None
    ] = _fetch_pr_by_number_for_relay,
    open_prs_fetcher: Callable[[Path], list[dict[str, Any]] | None] = _fetch_open_prs_for_relay,
    ready_issues_fetcher: Callable[
        [Path], list[dict[str, Any]] | None
    ] = _fetch_ready_issues_for_relay,
    git_clean_checker: Callable[[Path], bool] = _is_git_workspace_clean,
    git_head_getter: Callable[[Path], str | None] = _get_local_head_sha,
    git_fetch_verifier: Callable[[Path, str], bool] = _fetch_origin_and_verify_commit,
    sleep_fn: Callable[[float], None] = _time.sleep,
    monotonic_fn: Callable[[], float] = _time.monotonic,
) -> dict[str, Any]:
    """Run opt-in Stop-hook DAG relay with human-review slot decoupling and safety fuses."""
    if not _is_night_relay_enabled():
        return {}

    if not git_clean_checker(repo_root):
        return {}

    max_chain = _resolve_max_chain()
    wait_timeout = _get_env_float(
        HOOK_WAIT_TIMEOUT_ENV_VAR, DEFAULT_HOOK_WAIT_TIMEOUT, minimum=0.0
    )
    poll_interval = _get_env_float(
        HOOK_POLL_INTERVAL_ENV_VAR, DEFAULT_HOOK_POLL_INTERVAL, minimum=0.0
    )
    max_inflight_prs = _get_env_int(
        HOOK_MAX_INFLIGHT_PRS_ENV_VAR, DEFAULT_HOOK_MAX_INFLIGHT_PRS, minimum=0
    )
    max_consecutive_failures = _get_env_int(
        HOOK_MAX_CONSECUTIVE_FAILURES_ENV_VAR,
        DEFAULT_HOOK_MAX_CONSECUTIVE_FAILURES,
        minimum=0,
    )

    state_path = _resolve_relay_state_path(repo_root)
    state = _load_relay_state(state_path)
    if max_chain is not None and int(state.get("completed_count") or 0) >= max_chain:
        return {}

    local_head = git_head_getter(repo_root) or ""
    last_head = str(state.get("last_head_sha") or "")
    if last_head and local_head == last_head:
        state["consecutive_no_progress"] = int(state.get("consecutive_no_progress") or 0) + 1
        _save_relay_state(state_path, state)
        return {}

    current_pr = current_pr_fetcher(repo_root)
    open_prs = open_prs_fetcher(repo_root) or []

    # (a) Adaptive Circuit Breaker & Red-PR Priority Preemption
    max_pr_retries = _get_env_int(
        HOOK_MAX_PR_RETRIES_ENV_VAR, DEFAULT_HOOK_MAX_PR_RETRIES, minimum=0
    )
    active_lanes = _resolve_active_relay_lanes(current_pr)
    attempted_prs: dict[str, int] = dict(state.get("attempted_prs") or {})

    if max_consecutive_failures > 0:
        exhausted_red = _count_exhausted_red_prs(
            open_prs,
            active_lanes=active_lanes,
            attempted_prs=attempted_prs,
            max_pr_retries=max_pr_retries,
        )
        max_red_streak = max_consecutive_failures * max(1, max_pr_retries)
        if exhausted_red >= max_consecutive_failures or (
            int(state.get("consecutive_red_dispatches") or 0) >= max_red_streak
        ):
            return {}

    red_match = _find_preempting_red_pr(
        open_prs,
        active_lanes=active_lanes,
        attempted_prs=attempted_prs,
        max_pr_retries=max_pr_retries,
    )
    if red_match is not None:
        red_pr, failed_checks = red_match
        red_pr_num = int(red_pr["number"])
        attempt_num = _record_red_pr_dispatch(
            state,
            local_head=local_head,
            pr_num=red_pr_num,
            state_path=state_path,
        )
        prompt = _build_red_pr_relay_prompt(
            pr=red_pr,
            failed_checks=failed_checks,
            attempt=attempt_num,
            max_pr_retries=max_pr_retries,
        )
        return {
            "decision": "block",
            "reason": prompt,
            "relay": {
                "slot_action": "fix-failing-pr",
                "failing_pr": red_pr_num,
                "head_ref": str(red_pr.get("headRefName") or "").strip(),
                "failed_checks": failed_checks[:5],
                "attempt": attempt_num,
                "max_pr_retries": max_pr_retries,
            },
        }

    # (a2) In-Flight WIP Backpressure: zero-token local wait before piling up more open PRs
    if max_inflight_prs > 0:
        inflight_prs = _get_inflight_lane_prs(open_prs, active_lanes=active_lanes)
        if len(inflight_prs) >= max_inflight_prs:
            oldest_pr = inflight_prs[0]
            oldest_pr_num = int(oldest_pr["number"])
            wip_wait_timeout = _get_env_float(
                HOOK_WIP_WAIT_TIMEOUT_ENV_VAR, DEFAULT_HOOK_WIP_WAIT_TIMEOUT, minimum=0.0
            )
            wip_poll_interval = min(poll_interval, DEFAULT_HOOK_WIP_POLL_INTERVAL)
            outcome, updated_pr, failed_after_wait = _wait_for_inflight_pr_resolution(
                repo_root,
                oldest_pr_num,
                timeout_seconds=wip_wait_timeout,
                poll_interval_seconds=wip_poll_interval,
                pr_fetcher=pr_by_number_fetcher,
                git_fetch_verifier=git_fetch_verifier,
                sleep_fn=sleep_fn,
                monotonic_fn=monotonic_fn,
            )
            if outcome == "failed":
                target_pr = updated_pr if updated_pr is not None else oldest_pr
                if int(attempted_prs.get(str(oldest_pr_num)) or 0) < max_pr_retries:
                    attempt_num = _record_red_pr_dispatch(
                        state,
                        local_head=local_head,
                        pr_num=oldest_pr_num,
                        state_path=state_path,
                    )
                    prompt = _build_red_pr_relay_prompt(
                        pr=target_pr,
                        failed_checks=failed_after_wait,
                        attempt=attempt_num,
                        max_pr_retries=max_pr_retries,
                    )
                    return {
                        "decision": "block",
                        "reason": prompt,
                        "relay": {
                            "slot_action": "fix-failing-pr",
                            "failing_pr": oldest_pr_num,
                            "head_ref": str(target_pr.get("headRefName") or "").strip(),
                            "failed_checks": failed_after_wait[:5],
                            "attempt": attempt_num,
                            "max_pr_retries": max_pr_retries,
                        },
                    }
                return {}
            if outcome == "timeout":
                return {}

    ready_issues = ready_issues_fetcher(repo_root)
    if not ready_issues:
        return {}

    open_pr_numbers: set[int] = set()
    claimed_issue_numbers: set[int] = set()
    for pr in open_prs:
        pr_num = pr.get("number")
        if isinstance(pr_num, int):
            open_pr_numbers.add(pr_num)
        claimed_issue_numbers.update(_extract_linked_issue_refs(str(pr.get("body") or "")))

    completed_issues = set(state.get("completed_issues") or [])
    attempted_issues: dict[str, int] = dict(state.get("attempted_issues") or {})

    # (b) Human-Review Slot Decoupling
    gate_labels = _evaluate_slot_release(current_pr, local_head)
    if current_pr is not None and gate_labels:
        awaiting_pr_num = current_pr.get("number")
        awaiting_blockers: set[int] = set(open_pr_numbers)
        if isinstance(awaiting_pr_num, int):
            awaiting_blockers.add(awaiting_pr_num)
        awaiting_blockers.update(
            _extract_linked_issue_refs(str(current_pr.get("body") or ""))
        )

        for issue in ready_issues:
            issue_num = issue.get("number")
            if not isinstance(issue_num, int):
                continue
            if issue_num in completed_issues or issue_num in claimed_issue_numbers:
                continue
            if int(attempted_issues.get(str(issue_num)) or 0) >= DEFAULT_HOOK_MAX_RETRIES:
                continue
            deps = _extract_dependency_refs(str(issue.get("body") or ""))
            if any(dep in awaiting_blockers for dep in deps):
                continue
            _record_relay_dispatch(
                state,
                local_head=local_head,
                issue_num=issue_num,
                state_path=state_path,
            )
            prompt = _build_relay_prompt(
                issue=issue,
                slot_action="release-slot-awaiting-human",
                reason_detail=(
                    f"PR #{awaiting_pr_num} awaits human review "
                    f"({', '.join(gate_labels)}) with healthy CI; releasing slot."
                ),
            )
            return {
                "decision": "block",
                "reason": prompt,
                "relay": {
                    "slot_action": "release-slot-awaiting-human",
                    "awaiting_human_pr": awaiting_pr_num,
                    "gate_labels": gate_labels,
                    "next_issue": issue_num,
                },
            }
        return {}

    # (c) Standard DAG relay & deterministic zero-token wait-for-auto-merge
    for issue in ready_issues:
        issue_num = issue.get("number")
        if not isinstance(issue_num, int):
            continue
        if issue_num in completed_issues or issue_num in claimed_issue_numbers:
            continue
        if int(attempted_issues.get(str(issue_num)) or 0) >= DEFAULT_HOOK_MAX_RETRIES:
            continue
        deps = _extract_dependency_refs(str(issue.get("body") or ""))
        open_deps = [dep for dep in deps if dep in open_pr_numbers]
        if not open_deps:
            _record_relay_dispatch(
                state,
                local_head=local_head,
                issue_num=issue_num,
                state_path=state_path,
            )
            prompt = _build_relay_prompt(
                issue=issue,
                slot_action="next-ready",
                reason_detail="No open blockers on next agent:ready issue.",
            )
            return {
                "decision": "block",
                "reason": prompt,
                "relay": {
                    "slot_action": "next-ready",
                    "next_issue": issue_num,
                },
            }

        upstream_pr = open_deps[0]
        merged, detail = _wait_for_upstream_pr_merge(
            repo_root,
            upstream_pr,
            timeout_seconds=wait_timeout,
            poll_interval_seconds=poll_interval,
            pr_fetcher=pr_by_number_fetcher,
            git_fetch_verifier=git_fetch_verifier,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
        )
        if not merged:
            return {}
        _record_relay_dispatch(
            state,
            local_head=local_head,
            issue_num=issue_num,
            state_path=state_path,
        )
        prompt = _build_relay_prompt(
            issue=issue,
            slot_action="after-auto-merge",
            reason_detail=(
                f"Upstream PR #{upstream_pr} auto-merged "
                f"({detail[:12] if detail else 'verified'}) into origin/main."
            ),
        )
        return {
            "decision": "block",
            "reason": prompt,
            "relay": {
                "slot_action": "after-auto-merge",
                "upstream_pr": upstream_pr,
                "merge_commit": detail,
                "next_issue": issue_num,
            },
        }

    return {}


def handle_stop(
    repo_root: Path = ROOT,
    *,
    now: datetime | None = None,
    git_checker: Callable[[Path], list[str]] = check_git_dirty_or_unpushed,
    github_checker: Callable[[Path], list[str]] | None = None,
    local_gate_runner: Callable[[Path], list[str]] | None = None,
    ci_checker: Callable[[Path, bool], list[str]] = check_pr_ci_status,
    relay_handler: Callable[[Path], dict[str, Any]] | None = None,
    policy: HookPolicy | None = None,
) -> dict[str, Any]:
    active_policy = policy if policy is not None else DEFAULT_POLICY
    window = classify_beijing_window(now)
    if window == "peak":
        return {}

    if window == "wrap_up":
        blockers = []
        blockers.extend(git_checker(repo_root))
        blockers.extend(ci_checker(repo_root, False))
        if blockers:
            return {
                "decision": "block",
                "reason": (
                    "UTC+8 wrap-up window: clean up, push, and resolve failing CI before pausing. "
                    + " ".join(blockers)
                ),
            }
        return {}

    # off_peak
    blockers = []
    if github_checker is None:
        blockers.extend(check_github_pending_tasks(repo_root, policy=active_policy))
    else:
        blockers.extend(github_checker(repo_root))
    if local_gate_runner is None:
        blockers.extend(run_local_gate(repo_root, policy=active_policy))
    else:
        blockers.extend(local_gate_runner(repo_root))
    blockers.extend(git_checker(repo_root))
    blockers.extend(ci_checker(repo_root, True))
    if blockers:
        return {
            "decision": "block",
            "reason": "UTC+8 off-peak stop gate blocked: " + " ".join(blockers),
        }
    if _is_night_relay_enabled():
        if relay_handler is not None:
            return relay_handler(repo_root)
        return handle_night_relay(repo_root)
    return {}


def _read_stdin_json() -> dict[str, Any]:
    if sys.stdin is None or sys.stdin.isatty():
        return {}
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _fail_closed_policy_response(event: str, error: PolicyValidationError) -> dict[str, Any]:
    if event == "PreToolUse":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"Blocked due to invalid hook policy: {error}",
            }
        }
    if event == "Stop":
        return {
            "decision": "block",
            "reason": f"Stop gate blocked due to invalid hook policy: {error}",
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": f"WARNING: invalid hook policy ({error}).",
        }
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Shared Trae Hook guard for fermix-lang repositories"
    )
    parser.add_argument(
        "--event",
        required=True,
        choices=("SessionStart", "PreToolUse", "Stop"),
        help="Trae hook event name",
    )
    parser.add_argument(
        "--repo-root",
        default=str(ROOT),
        help="Repository root directory",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help=(
            "Path to declarative hook policy JSON file "
            f"(overrides {POLICY_ENV_VAR} and {DEFAULT_POLICY_RELPATH.as_posix()})"
        ),
    )
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    payload = _read_stdin_json()

    try:
        policy = load_policy(repo_root=repo_root, policy_path=args.policy)
    except PolicyValidationError as exc:
        print(f"trae_hook_guard policy error: {exc}", file=sys.stderr)
        print(json.dumps(_fail_closed_policy_response(args.event, exc), ensure_ascii=False))
        return 2

    if args.event == "SessionStart":
        result = handle_session_start(policy=policy)
    elif args.event == "PreToolUse":
        result = handle_pre_tool_use(payload, repo_root=repo_root, policy=policy)
    else:
        result = handle_stop(repo_root=repo_root, policy=policy)

    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
