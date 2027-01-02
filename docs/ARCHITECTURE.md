# Fermix OS Architecture

> **Note / 说明** *(last synced at commit `7d0e38f` / 最后同步基线：`7d0e38f`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

This document is the architecture reference for `fermix-lang/fermix-os`. It is
derived from the audited source tree (`boot/`, `hal/`, `kernel/src/`, `user/`).
The companion Chinese edition is [ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md);
tiered compatibility is specified in [COMPAT_BRIDGE_SPEC.md](COMPAT_BRIDGE_SPEC.md).

## 1. Design Invariants

- **Zero-Rust, Zero-C TCB**: the Stage-1 `fermix1` compiler is pinned by commit
  SHA in `TOOLCHAIN.toml`; the only handwritten non-Fermix code is minimal
  x86_64 bootstrap assembly and linker scripts under `boot/`. There are zero
  handwritten `.c` files repo-wide and zero `.h` files under `boot/`.
- **Pure-Fermix kernel and HAL**: every `kernel/src/*.fmx` module is safe
  Fermix with no `raw(FFI)`, `extern "C"`, `as *void`, or libc. Privileged
  `raw(Asm)` / `using(Asm)` / `raw(FFI)` / `using(FFI)` access is confined to
  the HAL modules listed below.
- **Capability-only security**: no `uid`/`gid`/`root`, no global `/`
  namespace, no ambient inheritance, and no `sudo`. Authority is carried by
  unforgeable handles with monotonic attenuation, explicit delegation, and
  O(1) generational revocation.
- **Bounded execution**: hot paths, MMIO polling, parsers, and interrupt-facing
  helpers use `loop(max = N)` and static stack/budget attributes such as
  `@no_recursion`, `@align`, `@packed`, `@bitfield`, `@mmio`, `@checked_add`,
  `@copy_slice`, and `@fill_slice`.

## 2. Boot Chain

### 2.1 Bare-metal Multiboot1 path (`-kernel` QEMU path)

1. `boot/x86_64/multiboot.S` places the Multiboot1 header, builds bootstrap
   2 MiB identity-mapped page tables, enables PAE + long mode + NXE, loads a
   64-bit GDT, and jumps to `kentry_x86_64(mb_magic, mb_info_addr)`.
2. `boot/x86_64/linker.ld` lays out `.multiboot`, page-aligned `.text`,
   `.rodata`, `.data`, and `.bss` at `0x00100000`.
3. `boot/x86_64/isr.S` supplies exception/IRQ stubs, the PIT/APIC handlers,
   context-switch glue, Ring-3 entry (`hal_enter_ring3`), and the
   `syscall_entry` path with per-CPU `swapgs` GS isolation (streamlined in
   `#182`).
4. `boot/x86_64/ap_trampoline.S` brings application processors out of the
   16-bit real-mode trampoline into long mode (clearing `CR0.CD`/`CR0.NW`,
   enforcing 16-byte stack alignment, and using `L=0` data descriptors per
   `#182`).
5. `hal/x86_core.fmx` owns the 64-bit GDT/TSS/IDT, exception dispatch, port
   I/O, PCI config space, CR/MSR/INVLPG, spinlocks/atomics, per-CPU GS state,
   COM1 serial, `fermix_trap_code`, 8259 PIC, and PIT.
6. `hal/x86_boot.fmx` orchestrates the bare-metal verification sequence from
   `kentry_x86_64` and composes the kernel modules into the M0–M4, P1–P2,
   D2–D4, and L1/L3 self-test chain.

### 2.2 UEFI Live ISO / OVMF path

1. `boot/uefi_x86_64/uefi_ap_tramp.S` is the minimal AP bring-up trampoline
   retained in assembly.
2. `hal/uefi_abi.fmx` provides freestanding memory/port/MMIO helpers, PAT
   write-combining helpers, CR/MSR access, UEFI MS x64 ABI indirect calls, and
   the `fermix_trap_code(code)` trap hook.
3. `hal/uefi_boot.fmx` implements `efi_main` via the MS ABI / `efiapi`
   convention, consumes BootServices/RuntimeServices, GOP, SimpleFileSystem,
   LoadedImage, ACPI RSDP/XSDT/MADT, and SMP AP bring-up, loads the FMXOSIM
   asset container (`core.fmxpkg`), hands framebuffer/RAM resources across
   `ExitBootServices`, and runs the live desktop and self-test loop.
4. `hal/xhci.fmx` drives xHCI USB 3.x controllers, hubs, and HID boot-protocol
   keyboard/mouse devices with bounded timeouts and a RAM-only DMA pool.

## 3. HAL Module Inventory (`hal/*.fmx`)

| Module | Observed responsibility |
| --- | --- |
| [`hal/x86_core.fmx`](../hal/x86_core.fmx) | x86_64 core HAL: GDT/TSS/IDT, exceptions, port I/O, PCI config, CR/MSR, spinlocks, per-CPU GS, COM1 serial, `fermix_trap_code`, PIC/PIT |
| [`hal/x86_boot.fmx`](../hal/x86_boot.fmx) | Multiboot1 kernel boot and verification orchestrator (`kentry_x86_64`) |
| [`hal/uefi_abi.fmx`](../hal/uefi_abi.fmx) | UEFI low-level ABI bridge, PAT/MMIO helpers, MS x64 ABI indirect calls, `fermix_trap_code` |
| [`hal/uefi_boot.fmx`](../hal/uefi_boot.fmx) | UEFI bootloader, GOP/FMXFS/ACPI/SMP initialization, desktop orchestrator (`efi_main`) |
| [`hal/xhci.fmx`](../hal/xhci.fmx) | Real/QEMU xHCI USB 3.x controller, hub, and HID boot-protocol driver |

## 4. Kernel Subsystems (`kernel/src/*.fmx`)

### 4.1 Core boot, memory, and scheduling

| Module | Observed responsibility |
| --- | --- |
| [`kernel/src/kmain.fmx`](../kernel/src/kmain.fmx) | Pure-Fermix entry point (`fermix_kmain`) and bootstrap frame allocator |
| [`kernel/src/pmm.fmx`](../kernel/src/pmm.fmx) | Multiboot1 memory-map physical frame allocator (up to 256 MiB / 65,536 frames) |
| [`kernel/src/vmm.fmx`](../kernel/src/vmm.fmx) | Four-level page-table manager (PML4→PDPT→PD→PT) with W^X enforcement and per-process CR3 clone |
| [`kernel/src/heap.fmx`](../kernel/src/heap.fmx) | Zero-libc Slab-32/Slab-64 and coalescing kernel heap |
| [`kernel/src/sched.fmx`](../kernel/src/sched.fmx) | PIT tick accounting and deterministic round-robin kernel/process thread scheduler |
| [`kernel/src/smp.fmx`](../kernel/src/smp.fmx) | SMP state, per-CPU LAPIC/APIC-timer accounting, cross-core task dispatch and CapTable revocation verification |
| [`kernel/src/hybrid_sched.fmx`](../kernel/src/hybrid_sched.fmx) | 4P + 4LPE hybrid cluster scheduler model with separated runqueues and symmetric fallback |

### 4.2 Capability security and isolation domains

| Module | Observed responsibility |
| --- | --- |
| [`kernel/src/cap.fmx`](../kernel/src/cap.fmx) | Capability table: mint, monotonic attenuation, sink delegation, O(1) generational revocation, `DirCap` confinement, ephemeral burn |
| [`kernel/src/domain_drv.fmx`](../kernel/src/domain_drv.fmx) | Pluggable `IsolationDomain` (`BareMetal`/`Hardware`/`Language`) and `"FMX1"` VWT live driver hot-upgrade |
| [`kernel/src/proc.fmx`](../kernel/src/proc.fmx) | Multi-process lifecycle with per-process CR3/PML4, independent CapTable, attenuated grants, IPC, exit/wait reaping |

### 4.3 Filesystems, assets, and Ring-3 execution

| Module | Observed responsibility |
| --- | --- |
| [`kernel/src/vfs.fmx`](../kernel/src/vfs.fmx) | Capability-only VFS (`open_at(dir_cap, rel_path)`) and persistent `FMXFS001` block filesystem over VirtIO-blk |
| [`kernel/src/fmx1_vwt.fmx`](../kernel/src/fmx1_vwt.fmx) | Single canonical `"FMX1"` magic (`0x464D5831`) and `Fmx1Vwt` struct SSOT imported across kernel and HAL |
| [`kernel/src/fmx_crc32.fmx`](../kernel/src/fmx_crc32.fmx) | Shared pure-Fermix bounded IEEE 802.3 CRC-32 helpers imported by `fmxpkg.fmx`, `desktop_iso.fmx`, and `host_bridge.fmx` |
| [`kernel/src/fmxpkg.fmx`](../kernel/src/fmxpkg.fmx) | Arch-independent `FMXOSIM\0` read-only container parser (domain-separated from `FMXPKG1\0`) with 8-byte alignment, sorted TOC binary search, IEEE CRC-32, and boot-measured SHA-256 |
| [`kernel/src/elf64.fmx`](../kernel/src/elf64.fmx) | Static ELF64 (`ET_EXEC`/`ET_DYN`) validator and multi-segment W^X `PT_LOAD` planner with canonical user VA bounds |
| [`kernel/src/shell.fmx`](../kernel/src/shell.fmx) | Capability-orchestrator serial shell with named capability bindings, `:ro` attenuation, and one-shot hot-upgrade consumption |
| [`kernel/src/spsc.fmx`](../kernel/src/spsc.fmx) | Lock-free SPSC ring buffer (`CAP = 64`) shared by driver and bridge data paths |

### 4.4 Networking

| Module | Observed responsibility |
| --- | --- |
| [`kernel/src/virtio.fmx`](../kernel/src/virtio.fmx) | VirtIO 1.0 modern block driver (`virtio-blk-pci`) using `@bitfield`, `@mmio`, bounded polling, and SPSC DMA handoff |
| [`kernel/src/virtio_net.fmx`](../kernel/src/virtio_net.fmx) | VirtIO 1.0 modern network driver (`virtio-net-pci`, `1af4:1041`) with minimal Ethernet/ARP/IPv4/UDP stack |
| [`kernel/src/net_dns.fmx`](../kernel/src/net_dns.fmx) | Zero-allocation RFC 1035 DNS parser over live UDP frames with bounded compression-pointer decoding |

### 4.5 Desktop, graphics, and input

| Module | Observed responsibility |
| --- | --- |
| [`kernel/src/fb.fmx`](../kernel/src/fb.fmx) | Framebuffer layout, dirty-rect primitives, color packing, HiDPI scaling, bitmap font/cursor, and console ring |
| [`kernel/src/wm_comp.fmx`](../kernel/src/wm_comp.fmx) | Multi-surface dirty-rect window compositor (up to 8 windows, Z-order, drag, minimize/maximize/close, clipping) |
| [`kernel/src/uefi_desktop.fmx`](../kernel/src/uefi_desktop.fmx) | UEFI Mint-Y-Dark desktop renderer (`<= 1,700` lines): `@copy_slice` GOP present, cursor, wallpaper/panel/start menu, boot splash, hit testing, PS/2 decode |
| [`kernel/src/uefi_desktop_font.fmx`](../kernel/src/uefi_desktop_font.fmx) | UEFI desktop shared `@fill_slice`/alpha-blend/clip/dirty-rect primitives and 4-bit AA CJK/ASCII font engine (1x/2x HiDPI) |
| [`kernel/src/uefi_desktop_apps.fmx`](../kernel/src/uefi_desktop_apps.fmx) | UEFI Mint-Y-Dark window shadow/chrome and terminal/system-monitor/capability-files app client renderers |
| [`kernel/src/panel.fmx`](../kernel/src/panel.fmx) | 30 px top panel service with launchers, window tabs, telemetry, clock, and hit testing |
| [`kernel/src/terminal.fmx`](../kernel/src/terminal.fmx) | Windowed UTF-8 capability terminal with scrollback ring, line editing, duplicate capability name rejection (`-3` in `fermix_term_bind_cap`), and capability-scoped commands |
| [`kernel/src/filer.fmx`](../kernel/src/filer.fmx) | Thunar-style graphical file manager over explicit capability handles with dual-layer read-only enforcement and path confinement |
| [`kernel/src/hid.fmx`](../kernel/src/hid.fmx) | USB HID boot-protocol mouse/keyboard decoder, cursor clamping, and UI button hit testing |
| [`kernel/src/desktop_iso.fmx`](../kernel/src/desktop_iso.fmx) | Ring-3 CR3 per-window process isolation (8 slots), fault containment/restart, and `"FMX1"` component hot-upgrade with rollback |
| [`kernel/src/host_bridge.fmx`](../kernel/src/host_bridge.fmx) | Capability-gated Host-Bridge IPC state machine (`BridgeFrame`, TX/RX rings, per-guest scopes, CRC-32, revocation) |

### 4.6 Userland artifact

`user/hello_l1.S` and `user/hello_l1.ld` build a minimal static W^X x86_64
ELF64 Ring-3 binary. The packer stores it as `bin/hello_l1.elf` inside
`core.fmxpkg`; `elf64.fmx` validates and plans it, and the Ring-3 syscall ABI
(`SYS_WRITE = 5`, `SYS_EXIT = 60`) returns `exit=0` in the verified boot log.

## 5. Core Cross-Cutting Flows

### 5.1 Capability model

`cap.fmx` manages `(slot, generation, kind, rights)` capability records.
Handles embed the generation so revocation invalidates stale handles in O(1).
`DirCap` carries directory-object identity plus read/write rights; `vfs.fmx`
requires a `DirCap` and confined relative path for every operation. `shell.fmx`
maps names such as `@docs`, `@docs:ro`, `@tmp`, and `@drv0` to capability
handles and rejects global `/`, `..`, and `sudo`.

### 5.2 Ring-3 process and ELF64 flow

`elf64.fmx` checks ELF64/LE/x86_64 headers, program-header bounds, canonical
user VA range, non-overlapping `PT_LOAD` segments, and strict W^X. `proc.fmx`
spawns processes with independent page tables cloned from the kernel tables,
zero inherited capabilities, and explicit attenuated grants. The syscall
dispatch path accepts `SYS_WRITE` and `SYS_EXIT` from Ring-3 using the per-CPU
GS stack via `swapgs`.

### 5.3 VFS and FMXFS001

`FMXFS001` places its superblock at sector 2, directory table at sector 3,
file-table halves at sectors 4 and 5, and file data from sector 8, preserving
the VirtIO-blk sector-0 K6 magic. Paths are confined relative paths; read-only
attenuated capabilities reject writes.

### 5.4 FMXOSIM assets

`FMXOSIM\0` (domain-separated from managed `fermix-pkg` `FMXPKG1\0` `.fmxlib`
containers) has a 32-byte little-endian header, a 64-byte-per-entry pre-sorted
TOC, 8-byte aligned payloads, per-entry CRC-32, a whole-package CRC-32, and
boot-measured NIST FIPS 180-4 SHA-256 digest binding. Legacy `FMXPKG1\0`
payloads fail closed. Both the Python packer (`scripts/pack_fmxpkg.py`) and the
kernel parser (`kernel/src/fmxpkg.fmx`) enforce the same format.

### 5.5 `FMX1` resilient ABI and hot-upgrade

`domain_drv.fmx` models V1→V2 live driver replacement with a Value Witness
Table preserving prefix state, while `desktop_iso.fmx` supports `"FMX1"` live
component bundles with magic/CRC validation, monotonic semver anti-downgrade,
atomic generation swap, and rollback.

### 5.6 Host Bridge (L3 prototype)

`host_bridge.fmx` defines a frame layout, bounded power-of-two TX/RX rings,
per-guest capability scopes (`@guest-share`, `@clipboard`, `@display`,
`@net-audio`), CRC-32 verification, ambient-root opcode rejection, and
multi-guest Linux L3a / Windows L3b class identifiers. See
[COMPAT_BRIDGE_SPEC.md](COMPAT_BRIDGE_SPEC.md).

## 6. Verified Boundaries vs. Roadmap

### Verified in this repository's QEMU CI

- Multiboot1 bare-metal boot path with K1–K13, M1–M4, P1–P2, D2–D4, L1/L3
  serial assertions and clean ISA debug-exit code `33`.
- UEFI Live ISO under QEMU OVMF with `-smp 4` and QEMU xHCI HID devices; serial
  markers for GOP, FMXOSIM `@assets`, ACPI MADT, SMP, xHCI, hybrid scheduler,
  HID/framebuffer, window compositor, VFS/shell, live desktop, and D4
  Ring-3/hot-upgrade pass.
- Ring-3 ELF64 execution of `user/hello_l1.S` with W^X enforcement.
- `scripts/pack_fmxpkg.py` deterministic packing and corruption rejection are
  covered by unit/adversarial tests, together with static contract audits.
- Hybrid scheduling on QEMU uses the symmetric fallback path; hardware
  P-core/LPE-core topology is modeled but not verified on physical silicon.

### Not yet verified / future roadmap

- Physical hardware boot beyond QEMU/OVMF, including real GOP firmware quirks,
  physical xHCI controllers, physical ACPI/SMP topologies, and Secure Boot/TPM.
- Ventoy USB boot on physical media (ISO image generation is scripted, but CI
  exercises QEMU OVMF only).
- Full POSIX syscall coverage (`mlibc`/`musl`), L2 Linux ABI personality, and
  L3 VMX/EPT hypervisor with real Linux/Windows guests. See
  [COMPAT_BRIDGE_SPEC.md](COMPAT_BRIDGE_SPEC.md).
- Non-x86_64 ports (aarch64/riscv64): FMXOSIM and other binary formats are
  designed little-endian/arch-independent, but only x86_64 is built and booted.

## 7. Verification Commands

```bash
uv run --with ruff==0.11.2 ruff check scripts tests
uv run --with mypy==1.15.0 mypy scripts tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v
# QEMU-dependent checks (not required for static-only work):
python3 scripts/build_and_boot_qemu.py
python3 scripts/build_uefi_iso.py --boot-test
```
