<h3>English | <a href="README.zh-CN.md">简体中文</a></h3>

# Fermix OS (`fermix-lang/fermix-os`)

> **Note / 说明** *(last synced at commit `b42c75d` / 最后同步基线：`b42c75d`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

[![CI](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml)
[![License: Apache-2.0 WITH LLVM-exception OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20WITH%20LLVM--exception%20OR%20MulanPSL--2.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25446058.svg)](https://doi.org/10.5281/zenodo.25446058)

A bare-metal **`x86_64` operating system kernel** built from scratch in **Fermix** — the flagship **Ultimate Dogfooding** repository of the `fermix-lang` ecosystem.

## GNU-Style Ecosystem Separation

Following the classic GNU architectural split, `fermix-lang` separates the compiler, userland software wheels, formal proofs, and the operating system kernel into clean, independently versioned repositories:

| Layer | Repository | Analogy | Role |
| --- | --- | --- | --- |
| **Compiler & Language** | [`fermix-lang/fermix`](https://github.com/fermix-lang/fermix) | GCC + Language Spec | Zero-Rust Stage-1 self-hosted compiler, `SPEC.md`, resilient `"FMX1"` ABI |
| **Userland & Libraries** | [`fermix-lang/fermix-wheels`](https://github.com/fermix-lang/fermix-wheels) | GNU Coreutils & Libraries | Real-world systems software wheels (checksums, codecs, protocols) |
| **OS Kernel (This Repo)** | **`fermix-lang/fermix-os`** | OS Kernel | Bare-metal `x86_64` kernel booted & regression-tested under QEMU |
| **Formal Proofs** | [`fermix-lang/fermix-formal`](https://github.com/fermix-lang/fermix-formal) | Metatheory | Lean 4 memory-safety & MVS soundness proofs |

## Current Milestone · M1–M4 (K1–K13) Complete & UEFI Live ISO

- **Zero-Rust toolchain integration**: Bootstraps the Stage-1 `fermix1` compiler directly from the auditable ISO C23 seed pinned by a 40-char (SHA-1) or 64-char (SHA-256) commit SHA in [`TOOLCHAIN.toml`](TOOLCHAIN.toml).
- **Zero-C `x86_64` long-mode boot, SMP `swapgs` & Fermix HAL (`M0` / `K1` / `#37`)**: Minimal pure-assembly trampolines (`boot/x86_64/multiboot.S`, `isr.S` with SMP-safe `swapgs` per-CPU `GS` syscall stack isolation, `ap_trampoline.S`, `boot/uefi_x86_64/uefi_ap_tramp.S`, and `linker.ld`) hand off directly to Fermix HAL modules (`hal/x86_core.fmx`, `hal/x86_boot.fmx`, `hal/uefi_abi.fmx`, `hal/xhci.fmx`, `hal/uefi_boot.fmx`) — **0 handwritten `.c` files across the entire repository** and **0 `.h` files under `boot/`**.
- **Pure-Fermix kernel subsystems (`M1` `K2–K4` & `M2` `K5–K6`)**: 100% safe Fermix (zero `raw(FFI)`, zero `extern "C"`, zero `libc`) covering physical memory management (`K2`), 4-level W^X page-table VMM (`K3`), Slab + coalescing kernel heap (`K4`), PIT timer + round-robin kernel thread scheduler (`K5`), lock-free SPSC ring buffer dogfooded from `fermix-wheels` (`K6`), and a VirtIO 1.0 modern block driver (`K6`) built on Fermix `@bitfield`, typed `@mmio`, bounded `loop(max = N)`, and `@no_recursion`.
- **Native `--profile=freestanding` + Zero-C `fermix_trap_code` (`K7` & `#37` complete)**: Every `kernel/src/*.fmx` and `hal/*.fmx` module is emitted directly with `fermix1 emit --lib --profile=freestanding` (zero `<stdio.h>`/`<stdlib.h>`/`<string.h>`, `boot/freestanding_shim/`, `boot/x86_64/hal.c`, and `boot/x86_64/fmx_trap.h` all deleted), with [`hal/x86_core.fmx`](hal/x86_core.fmx) providing `fermix_trap_code(code)` natively in Fermix.
- **Automated QEMU CI**: Every push and PR builds `fermix-os.elf`, boots it headless in `qemu-system-x86_64`, verifies COM1 serial output across M0–M4, P1, D2–D4, and L1/L3 self-tests, and checks the clean ISA debug-exit code (`33`).

### Pure-Fermix Kernel Module Inventory (`kernel/src/*.fmx`)

| Module | Milestone | Responsibility |
| --- | --- | --- |
| [`kernel/src/kmain.fmx`](kernel/src/kmain.fmx) | M0 | Bare-metal kernel entry (`fermix_kmain`) and bootstrap frame-allocator self-test |
| [`kernel/src/pmm.fmx`](kernel/src/pmm.fmx) | M1 · K2 | Multiboot1 memory-map physical page frame allocator (up to 256 MiB / 65,536 frames) |
| [`kernel/src/vmm.fmx`](kernel/src/vmm.fmx) | M1 · K3 | 4-level `x86_64` page-table manager (`PML4` → `PDPT` → `PD` → `PT`) with W^X enforcement |
| [`kernel/src/heap.fmx`](kernel/src/heap.fmx) | M1 · K4 | Zero-`libc` Slab-32 / Slab-64 + coalescing block kernel heap allocator |
| [`kernel/src/sched.fmx`](kernel/src/sched.fmx) | M2 · K5 | PIT timer tick accounting and deterministic round-robin kernel thread scheduler |
| [`kernel/src/spsc.fmx`](kernel/src/spsc.fmx) | M2 · K6 | Lock-free SPSC ring buffer (`CAP = 64`) integrated from `fermix-wheels` (`fmx_spsc`) |
| [`kernel/src/virtio.fmx`](kernel/src/virtio.fmx) | M2 · K6 | VirtIO 1.0 modern block driver (`virtio-blk-pci`, `@bitfield`, typed `@mmio`, bounded loops, SPSC DMA handoff) |
| [`kernel/src/cap.fmx`](kernel/src/cap.fmx) | M3 · #11 C1–C4 | Pure capability-based security kernel (`CapTable`, monotonic attenuation, `sink` delegation, O(1) generational revocation, `DirCap` confinement, ephemeral burn; zero `uid`/`root`) |
| [`kernel/src/elf64.fmx`](kernel/src/elf64.fmx) | M3 · K8 & Compat L1 (`#23`) | Pure-Fermix static ELF64 (`ET_EXEC`/`ET_DYN`) validator and multi-segment W^X `PT_LOAD` planner with overflow-safe bounds & canonical user-VA enforcement |
| [`kernel/src/domain_drv.fmx`](kernel/src/domain_drv.fmx) | M3 · K9 & #11 D1–D3 | Pluggable `IsolationDomain` (`BareMetal` / `Hardware` / `Language`) and `"FMX1"` resilient ABI live kernel driver hot-upgrade |
| [`kernel/src/proc.fmx`](kernel/src/proc.fmx) | M4 · K10 | Per-process independent `CR3`/PML4 multi-process lifecycle (`spawn`, `exit`, `wait`), zero-ambient-inheritance `CapTable`, attenuated parent-to-child grants, and capability-gated IPC |
| [`kernel/src/vfs.fmx`](kernel/src/vfs.fmx) | M4 · K11 | Capability-only VFS (`open_at(dir_cap, rel_path)` with zero global `/`) and persistent block filesystem (`FMXFS001`) over VirtIO-blk (`VIRTIO_BLK_T_IN`/`OUT`) enforcing `DirCap` confinement and monotonic rights |
| [`kernel/src/shell.fmx`](kernel/src/shell.fmx) | M4 · K11 | Capability-orchestrator serial Shell (named capability table, zero global `cwd`/`sudo`, `ls`/`cat`/`write`/`caps`/`upgrade`, `:ro` attenuation, and one-shot driver hot-upgrade consumption) |
| [`kernel/src/smp.fmx`](kernel/src/smp.fmx) | M4 · K12 | Pure-Fermix SMP state (`SmpState`), per-CPU LAPIC/APIC-timer accounting, cross-core scheduled task dispatch/completion, and cross-core O(1) `CapTable` generational revocation verification (`-smp 2`) |
| [`kernel/src/virtio_net.fmx`](kernel/src/virtio_net.fmx) | M4 · K13 | Pure-Fermix VirtIO 1.0 modern network driver (`virtio-net-pci`, `1af4:1041`, `@bitfield`, typed `@mmio`, bounded RX/TX virtqueues) + minimal Ethernet / ARP / IPv4 / UDP stack with RFC 791/768 checksums |
| [`kernel/src/net_dns.fmx`](kernel/src/net_dns.fmx) | M4 · K13 | Zero-alloc RFC 1035 DNS packet parser integrated from `fermix-wheels` (`fmx_dns`, `@bf_get`, `loop(max = 128)`, `@checked_add`, `@no_recursion`) resolving A-records over live VirtIO-net UDP frames |
| [`kernel/src/hybrid_sched.fmx`](kernel/src/hybrid_sched.fmx) | UEFI Live | Pure-Fermix 4P + 4LPE hybrid cluster scheduler (`CORE_TYPE_P`/`CORE_TYPE_LPE`/`CORE_TYPE_SYM`, separated P-cluster UI vs LPE-cluster background runqueues, symmetric QEMU fallback, deterministic `fermix_hybrid_sched_stress`) |
| [`kernel/src/hid.fmx`](kernel/src/hid.fmx) | UEFI Live | Pure-Fermix USB HID Boot-Protocol mouse (3/4/5-byte) & keyboard (8-byte) decoder, cursor clamping, and clickable UI button hit-testing |
| [`kernel/src/fb.fmx`](kernel/src/fb.fmx) | UEFI Live | Pure-Fermix UEFI GOP dirty-rect compositor primitives (`FbDirtyRect`, `FbSurfaceDesc` for Mini-Xfce `#20`), minimal 30px top status bar + fullscreen high-contrast UTF-8 terminal layout (paired with PAT/WC RAM backbuffer, 64-bit `rep movsq` flush, and 16x16 CJK bitmap font subset) |
| [`kernel/src/wm_comp.fmx`](kernel/src/wm_comp.fmx) | Mini-Xfce D1 | Pure-Fermix multi-surface dirty-rect window compositor (`WM_MAX_WINDOWS = 8`, Z-order focus promotion, titlebar drag/clamping, minimize/close hit-testing, rectangle clipping, and 2px-aligned dirty-rect accumulation for `rep movsq` WC VRAM flush) |
| [`kernel/src/uefi_desktop.fmx`](kernel/src/uefi_desktop.fmx) | TCB Minimization (#37) | Pure-Fermix UEFI Mint-Y-Dark desktop renderer (`<= 1,700` lines): `@copy_slice` GOP present, software arrow cursor, wallpaper/panel/start-menu UI, boot splash, hit-testing, and PS/2 scancode decoder; imports font and app modules |
| [`kernel/src/uefi_desktop_font.fmx`](kernel/src/uefi_desktop_font.fmx) | TCB Minimization (#37) | Pure-Fermix UEFI desktop shared rendering primitives (`@fill_slice`, dominated-BCE alpha blending, clipping/dirty-rect tracking) and 4-bit AA CJK/ASCII font engine (1x/2x HiDPI) imported by the desktop modules |
| [`kernel/src/uefi_desktop_apps.fmx`](kernel/src/uefi_desktop_apps.fmx) | TCB Minimization (#37) | Pure-Fermix Mint-Y-Dark window shadow/chrome and built-in desktop app client renderers (terminal, system monitor, capability file manager) imported by `uefi_desktop.fmx` |
| [`kernel/src/fmx1_vwt.fmx`](kernel/src/fmx1_vwt.fmx) | ABI SSOT (`#99`) | Shared pure-Fermix `"FMX1"` canonical magic (`0x464D5831`) and single `Fmx1Vwt` definition spliced via `import` into `domain_drv.fmx`, `desktop_iso.fmx`, `hal/uefi_boot.fmx`, and `hal/x86_boot.fmx` |
| [`kernel/src/fmx_crc32.fmx`](kernel/src/fmx_crc32.fmx) | Wheels Dedup (`#99`) | Shared pure-Fermix IEEE 802.3 CRC-32 helpers (`@no_recursion`, `@checked_add`, `loop(max = N)`) spliced via `import` into `fmxpkg.fmx`, `desktop_iso.fmx`, and `host_bridge.fmx` |
| [`kernel/src/fmxpkg.fmx`](kernel/src/fmxpkg.fmx) | Assets P1 (`#27`, `#99`) | Pure-Fermix arch-independent `FMXOSIM\0` read-only asset bundle zero-copy parser (domain-separated from `FMXPKG1\0`, 8-byte aligned payloads, pre-sorted `O(log N)` TOC binary search, IEEE CRC-32 + boot-measured SHA-256 binding, and bare-metal `fermix_fmxpkg_self_test`) |
| [`kernel/src/panel.fmx`](kernel/src/panel.fmx) | Mini-Xfce D2 (`#20`) | Pure-Fermix 30px top-bar panel service (`FbPanelLayout`, 4 app launcher slots, up to 8 synced window tabs, 4P+4LPE core/RAM & USB/HID telemetry, clock ticks, and deterministic `panel_hit_test`) |
| [`kernel/src/terminal.fmx`](kernel/src/terminal.fmx) | Mini-Xfce D2 (`#20`) | Pure-Fermix windowed UTF-8 capability terminal (`FbTermViewport` maximized & floating modes, 64-line scrollback ring, UTF-8 line editing/backspace/wrapping, and capability-scoped `help`/`caps`/`ls @docs`/`sysinfo`/`clear` with zero ambient `/`) |
| [`kernel/src/host_bridge.fmx`](kernel/src/host_bridge.fmx) | Compat L3 (`#23`) | Pure-Fermix zero-copy `fmx-bridge` Host-Bridge IPC state machine (`BridgeFrame`, `spsc.fmx`-aligned TX/RX rings, `CapTable` generational revocation, explicit per-guest scopes `@guest-share`/`@clipboard`/`@display`, IEEE CRC-32, and multi-guest Linux L3a + Windows L3b isolation) |
| [`kernel/src/filer.fmx`](kernel/src/filer.fmx) | Mini-Xfce D3 (`#20`) | Pure-Fermix Thunar-style capability graphical file manager (explicit sidebar handles `@docs`/`@docs:ro`/`@tmp`/`@assets` with zero ambient `/`, dual-layer UI + kernel read-only enforcement via `filer_can_write`, confined path checks, and `fermix_filer_self_test`) |
| [`kernel/src/desktop_iso.fmx`](kernel/src/desktop_iso.fmx) | Mini-Xfce D4 (`#20`) | Pure-Fermix Ring-3 `CR3` per-window process isolation (`DISO_MAX_WINDOWS = 8`, distinct 4K-aligned non-kernel `CR3`, capability bitmask, shared-FB handle, fault containment & restart) and `"FMX1"` live component hot-upgrade engine (IEEE CRC-32, monotonic semver anti-downgrade, atomic generation swap with rollback, zero-downtime preserving active window `CR3`s) |

## Quick Start (Linux / WSL with GCC & QEMU)

```bash
# 1. Run governance & harness unit tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. Zero-Rust bootstrap of fermix1, freestanding kernel build, and QEMU boot test
python3 scripts/build_and_boot_qemu.py

# 3. Build Ventoy-bootable UEFI x86_64 live ISO & verify in QEMU OVMF (-smp 4 + xHCI mouse/kbd)
python3 scripts/build_uefi_iso.py --boot-test

# Or test against a local compiler checkout:
python3 scripts/build_and_boot_qemu.py --fermix-dir ../fermix
```

## Releases & Versioning

- **Tag convention (CalVer + compatibility suffix)**: Release tags follow **`vYYYY.MM.DD-<compat>`** (matching `tags: ["v*.*.*"]`). The first release tag under this convention is **`v2026.12.29-abi1`**.
- **`release.yml` triggers**: Following `#157`, the release workflow runs on:
  - Daily schedule (`cron: "30 20 * * *"`, UTC)
  - Pushed version tags matching `v*.*.*`
  - Manual `workflow_dispatch`

## Documentation

- [Architecture (English)](docs/ARCHITECTURE.md) · [系统架构（简体中文）](docs/ARCHITECTURE.zh-CN.md)
- [L0–L3 Compatibility & Host-Bridge Specification](docs/COMPAT_BRIDGE_SPEC.md)
- [AGENTS.md — kernel engineering rules & bare-metal boundaries](AGENTS.md)

## Contributing & Governance

- Kernel engineering rules & bare-metal boundaries: [AGENTS.md](AGENTS.md)
- Public roadmap & bare-metal compiler tracking: [Discussion #33](https://github.com/fermix-lang/fermix/discussions/33) · [Issue #32 (`--freestanding`)](https://github.com/fermix-lang/fermix/issues/32)
- Organization governance defaults: [`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## License

Dual-licensed under either of:

- Apache License, Version 2.0 with LLVM Exceptions ([LICENSE](LICENSE))
- Mulan Permissive Software License, Version 2 ([LICENSE-MULAN](LICENSE-MULAN))

## Trademark

Use of the Fermix name and logos is governed by the [Fermix Trademark Policy](https://github.com/fermix-lang/.github/blob/main/TRADEMARK.md).
