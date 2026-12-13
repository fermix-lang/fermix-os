<h3>English | <a href="README.zh-CN.md">简体中文</a></h3>

# Fermix OS (`fermix-lang/fermix-os`)

[![CI](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20OR%20MulanPSL--2.0-blue.svg)](LICENSE)

A bare-metal **`x86_64` operating system kernel** built from scratch in **Fermix** — the flagship **Ultimate Dogfooding** repository of the `fermix-lang` ecosystem.

## GNU-Style Ecosystem Separation

Following the classic GNU architectural split, `fermix-lang` separates the compiler, userland software wheels, formal proofs, and the operating system kernel into clean, independently versioned repositories:

| Layer | Repository | Analogy | Role |
| --- | --- | --- | --- |
| **Compiler & Language** | [`fermix-lang/fermix`](https://github.com/fermix-lang/fermix) | GCC + Language Spec | Zero-Rust Stage-1 self-hosted compiler, `SPEC.md`, resilient `"FMX1"` ABI |
| **Userland & Libraries** | [`fermix-lang/fermix-wheels`](https://github.com/fermix-lang/fermix-wheels) | GNU Coreutils & Libraries | Real-world systems software wheels (checksums, codecs, protocols) |
| **OS Kernel (This Repo)** | **`fermix-lang/fermix-os`** | OS Kernel | Bare-metal `x86_64` kernel booted & regression-tested under QEMU |
| **Formal Proofs** | [`fermix-lang/fermix-formal`](https://github.com/fermix-lang/fermix-formal) | Metatheory | Lean 4 memory-safety & MVS soundness proofs |

## Current Milestone · M0 Bare-Metal Boot & Pure-Fermix Physical Frame Allocator

- **Zero-Rust toolchain integration**: Bootstraps the Stage-1 `fermix1` compiler directly from the auditable ISO C23 seed pinned in [`TOOLCHAIN.toml`](TOOLCHAIN.toml).
- **Real `x86_64` long-mode boot**: Minimal Multiboot1 trampoline (`boot/x86_64/multiboot.S` + `linker.ld`) sets up 2 MiB identity-mapped page tables (`PML4` → `PDPT` → `PD`), switches to 64-bit Long Mode, initializes COM1 serial output (`0x3F8`), and hands control to `fermix_kmain()`.
- **Pure-Fermix kernel logic (`kernel/src/kmain.fmx`)**: 100% safe Fermix (zero `raw(FFI)`, zero `extern "C"`, zero `libc`) implementing a bounds-checked 256-frame (1 MiB) physical frame bitmap allocator (`FrameAllocator`) with double-free detection, exhaustion handling, and deterministic `inout` state transitions.
- **Explicit Phase-2 compiler gap tracking**: Until [`fermix-lang/fermix#32`](https://github.com/fermix-lang/fermix/issues/32) (`--freestanding`, pluggable `fermix_trap`, MMIO `volatile`, bare-metal `raw(Asm)`) ships, the minimal `boot/freestanding_shim/` header bridge routes `fermix1`'s default trap declarations to bare-metal `fermix_os_panic()`. No silent workarounds — every temporary shim line tracks `#32` for deletion.
- **Automated QEMU CI**: Every push and PR builds `fermix-os.elf`, boots it headless in `qemu-system-x86_64`, verifies COM1 serial output, and checks the clean ISA debug-exit code (`33`).

## Quick Start (Linux / WSL with GCC & QEMU)

```bash
# 1. Run governance & harness unit tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. Zero-Rust bootstrap of fermix1, freestanding kernel build, and QEMU boot test
python3 scripts/build_and_boot_qemu.py

# Or test against a local compiler checkout:
python3 scripts/build_and_boot_qemu.py --fermix-dir ../fermix
```

## Contributing & Governance

- Kernel engineering rules & bare-metal boundaries: [AGENTS.md](AGENTS.md)
- Public roadmap & bare-metal compiler tracking: [Discussion #33](https://github.com/fermix-lang/fermix/discussions/33) · [Issue #32 (`--freestanding`)](https://github.com/fermix-lang/fermix/issues/32)
- Organization governance defaults: [`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE](LICENSE))
- Mulan Permissive Software License, Version 2 ([LICENSE-MULAN](LICENSE-MULAN))
