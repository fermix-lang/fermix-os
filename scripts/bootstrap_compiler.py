#!/usr/bin/env python3
"""Zero-Rust bootstrapper for the pinned Fermix Stage-1 compiler (`fermix1`)."""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLCHAIN_TOML = ROOT / "TOOLCHAIN.toml"
COMMIT_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SHA40_RE = COMMIT_SHA_RE


@dataclass(frozen=True)
class ToolchainContract:
    repo: str
    ref: str
    bootstrap: str


@dataclass(frozen=True)
class BootstrappedToolchain:
    fermix1: Path
    runtime_dir: Path
    cc: list[str]
    source_label: str


def load_toolchain_contract(path: Path = TOOLCHAIN_TOML) -> ToolchainContract:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    compiler = data.get("compiler")
    if not isinstance(compiler, dict):
        raise ValueError(f"{path}: missing [compiler] table")
    repo = str(compiler.get("repo", "")).strip()
    ref = str(compiler.get("ref", "")).strip()
    bootstrap = str(compiler.get("bootstrap", "seed")).strip()
    if not repo or "/" not in repo:
        raise ValueError(f"{path}: compiler.repo must be '<owner>/<repo>'")
    if not COMMIT_SHA_RE.match(ref):
        raise ValueError(
            f"{path}: compiler.ref must be a 40-char (SHA-1) or 64-char (SHA-256) "
            f"commit SHA, got '{ref}'"
        )
    if bootstrap != "seed":
        raise ValueError(f"{path}: unsupported bootstrap mode '{bootstrap}' (expected 'seed')")
    return ToolchainContract(repo=repo, ref=ref, bootstrap=bootstrap)


def detect_cc(requested_cc: str | None = None) -> list[str]:
    candidates: list[list[str]] = []
    if requested_cc:
        candidates.append(shlex.split(requested_cc))
    else:
        env_cc = os.environ.get("CC", "").strip()
        if env_cc:
            candidates.append(shlex.split(env_cc))
        candidates.extend([["gcc"], ["clang"], ["zig", "cc"]])

    for cmd in candidates:
        exe = cmd[0]
        if Path(exe).is_file():
            return [str(Path(exe).resolve()), *cmd[1:]]
        resolved = shutil.which(exe)
        if resolved:
            return [resolved, *cmd[1:]]

    raise RuntimeError("No C23-capable compiler found. Set CC or install gcc, clang, or zig.")


def _download_raw(repo: str, ref: str, rel_path: str, dest: Path) -> None:
    url = f"https://raw.githubusercontent.com/{repo}/{ref}/{rel_path}"
    req = urllib.request.Request(url, headers={"User-Agent": "fermix-os-bootstrap"})
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            with urllib.request.urlopen(req, timeout=30) as resp:
                tmp_file.write(resp.read())
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _download_raw_with_fallback(
    repo: str,
    ref: str,
    rel_paths: tuple[str, ...],
    dest: Path,
) -> None:
    last_err: Exception | None = None
    for rel_path in rel_paths:
        try:
            _download_raw(repo, ref, rel_path, dest)
            return
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                last_err = exc
                continue
            raise
    if last_err is not None:
        raise last_err


def bootstrap_fermix1(
    root: Path = ROOT,
    fermix_dir: Path | None = None,
    requested_cc: str | None = None,
) -> BootstrappedToolchain:
    contract = load_toolchain_contract(root / "TOOLCHAIN.toml")
    cc = detect_cc(requested_cc)

    env_dir = os.environ.get("FERMIX_REPO_DIR", "").strip()
    local_dir = fermix_dir if fermix_dir is not None else (Path(env_dir) if env_dir else None)

    exe_suffix = ".exe" if os.name == "nt" else ""
    if local_dir is not None:
        resolved_local = local_dir.resolve()
        seed_c = resolved_local / "bootstrap" / "seed" / "fermix1.c"
        top_runtime = resolved_local / "runtime"
        runtime_dir = (
            top_runtime
            if (top_runtime / "fermix_std.c").is_file() and (top_runtime / "fermix_std.h").is_file()
            else resolved_local / "crates" / "fermix-std" / "runtime"
        )
        std_c = runtime_dir / "fermix_std.c"
        std_h = runtime_dir / "fermix_std.h"
        for required in (seed_c, std_c, std_h):
            if not required.is_file():
                raise FileNotFoundError(f"Local fermix checkout missing {required}")
        cache_dir = root / ".cache" / "fermix1" / "local"
        cache_dir.mkdir(parents=True, exist_ok=True)
        fermix1_bin = cache_dir / f"fermix1{exe_suffix}"
        source_label = f"local:{resolved_local}"
    else:
        cache_dir = root / ".cache" / "fermix1" / contract.ref
        runtime_dir = cache_dir / "runtime"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        seed_c = cache_dir / "fermix1.c"
        std_c = runtime_dir / "fermix_std.c"
        std_h = runtime_dir / "fermix_std.h"
        fermix1_bin = cache_dir / f"fermix1{exe_suffix}"
        source_label = f"{contract.repo}@{contract.ref[:12]}"

        if not seed_c.is_file():
            print(f"[bootstrap] downloading fermix1.c from {source_label}...")
            _download_raw(contract.repo, contract.ref, "bootstrap/seed/fermix1.c", seed_c)
        if not std_c.is_file():
            _download_raw_with_fallback(
                contract.repo,
                contract.ref,
                ("runtime/fermix_std.c", "crates/fermix-std/runtime/fermix_std.c"),
                std_c,
            )
        if not std_h.is_file():
            _download_raw_with_fallback(
                contract.repo,
                contract.ref,
                ("runtime/fermix_std.h", "crates/fermix-std/runtime/fermix_std.h"),
                std_h,
            )

    if local_dir is not None or not fermix1_bin.is_file():
        print(f"[bootstrap] compiling fermix1 ({source_label}) via {' '.join(cc)}...")
        cmd = [
            *cc,
            "-std=c23",
            "-O2",
            f"-I{runtime_dir}",
            str(seed_c),
            str(std_c),
            *(["-pthread"] if os.name != "nt" else []),
            "-o",
            str(fermix1_bin),
        ]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to compile fermix1:\nCMD: {' '.join(cmd)}\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )

    return BootstrappedToolchain(
        fermix1=fermix1_bin,
        runtime_dir=runtime_dir,
        cc=cc,
        source_label=source_label,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap pinned Stage-1 fermix1 compiler.")
    parser.add_argument("--fermix-dir", type=Path, default=None, help="Local fermix checkout dir.")
    parser.add_argument("--cc", type=str, default=None, help="Override C23 compiler.")
    args = parser.parse_args()
    tc = bootstrap_fermix1(fermix_dir=args.fermix_dir, requested_cc=args.cc)
    print(f"[bootstrap] ready: {tc.fermix1} ({tc.source_label})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
