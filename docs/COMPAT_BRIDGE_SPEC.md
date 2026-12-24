# Fermix OS L0–L3 Compatibility & `fmx-bridge` Specification

> **Note / 说明** *(last synced at commit `b42c75d` / 最后同步基线：`b42c75d`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

Status: architecture contract derived from `fermix-os#23` and the audited source
tree. This document separates **implemented/prototype-verified** behavior from
**planned** layers so that no unverified capability is claimed.

## 1. Layered Compatibility Model

| Tier | Name | Status in this repository |
| --- | --- | --- |
| **L0** | Native Fermix capability mode | **Implemented**: pure-Fermix kernel modules, `CapTable`, `SpscRing`, driver domains, compositor, host-bridge state machine |
| **L1** | Source-level POSIX compatibility | **Prototype subset**: static W^X ELF64 validation/loading (`elf64.fmx`), Ring-3 entry/syscall ABI (`SYS_WRITE=5`, `SYS_EXIT=60`), and `user/hello_l1.S` packed as `bin/hello_l1.elf`; full `mlibc`/`musl` and ~35–40 POSIX syscalls are **not yet implemented** |
| **L2** | Binary Linux ABI personality | **Planned** (Starnix-style `SYSCALL` personality, TLS, `fork`/`clone`, `futex`, `epoll`, `tty`/`pty`, restricted `/proc`/`/dev`, optional `wl_shm`/SDL2 bridge) |
| **L3** | Reboot-free multi-OS microhypervisor + Host Bridge | **Protocol/state-machine prototype**: `host_bridge.fmx` capability-gated IPC, per-guest scopes, CRC-32, generational revocation, Linux L3a / Windows L3b guest class identifiers, QEMU self-test; **VMX/EPT/SVM/NPT hypervisor and real guest execution are planned** |

> **Privilege vs. Compatibility Axes**: `L0–L3` (`L3a` Linux / `L3b` Windows) classify how software runs, whereas cryptographic signing ceilings in `FMXLIB_AND_MANIFEST_RFC.md` classify hardware privilege (`Ring 0 / Bridge` for `RING0_EXEC`/`BRIDGE_CTL` vs. `Ring 3` user-space). Native `L0` components may run in Ring 0 (`Language` domain) when endorsed by core PQ/Hybrid signatures without untrusted assembly, or in CR3-isolated Ring 3 (`Hardware` domain); `L1` and `L2` run in Ring 3 under `CapTable` confinement.

### L0 — Native Fermix capability mode

- Processes and driver domains use `CapTable` handles and bounded SPSC rings
  directly with no compatibility shim.
- The desktop compositor (`wm_comp.fmx`), isolation domains
  (`domain_drv.fmx`), and host bridge (`host_bridge.fmx`) are L0 native
  components.
- Every operation carries explicit authority; there is no global `/` and no
  ambient root.

### L1 — Static ELF64 Ring-3 prototype

Implemented in-tree:

- `elf64.fmx` validates ELF64 little-endian x86_64 headers (`ET_EXEC` and
  `ET_DYN`), canonical user virtual addresses, non-overlapping `PT_LOAD`
  segments, and strict W^X (rejects `PF_W | PF_X`).
- `user/hello_l1.S` / `user/hello_l1.ld` produce a static W^X ELF64 binary
  packed into `core.fmxpkg` at `bin/hello_l1.elf`.
- The verified Ring-3 syscall ABI is:
  - `SYS_WRITE`: `rax = 5`, `rdi = fd (1 = stdout)`, `rsi = buf`, `rdx = len`
  - `SYS_EXIT`: `rax = 60`, `rdi = exit_code`
- QEMU serial verifies `L1 ELF64 ok` and
  `L1 EXEC ok | bin=bin/hello_l1.elf wx=1 ring3=1 exit=0 PASS`.

Planned for full L1: `mlibc`/`musl` syscall mapping (~35–40 calls across
process/memory, VFS, time/scheduling) confined through `DirCap` and `CapTable`,
targeting static BusyBox, Lua/QuickJS, SQLite, and self-hosted `fermix1`.

### L2 — Linux ABI personality (planned)

Planned additions to `proc.fmx` and the syscall dispatcher:

- `linux_abi` process flag and Linux `SYSCALL` personality layer.
- Dynamic linker (`ld-linux-x86-64.so.2`), TLS, `fork`/`clone`, `futex`,
  `epoll`, `tty`/`pty`, and constrained `/proc` and `/dev`.
- Optional minimal `wl_shm` Wayland / SDL2 bridge over `fb.fmx` and `hid.fmx`.

### L3 — Microhypervisor + Host Bridge

Split into two status categories:

- **Implemented prototype (host side)**: `host_bridge.fmx` protocol state
  machine, scope enforcement, frame CRC-32, ring queues, revocation, and
  multi-guest registration/classification.
- **Planned (guest virtualization)**: minimal Ring-0 / VMX-root VT-x/EPT (or
  AMD-V/NPT) mechanism layer, userspace VMM domains, virtual APIC/serial, and
  `virtio-blk`/`virtio-net`/`virtio-vsock`/`virtio-gpu`/`virtio-fs` device
  emulation for L3a Linux and L3b Windows guests.

## 2. `fmx-bridge` Host-Bridge Protocol (Implemented Prototype)

Source of truth: `kernel/src/host_bridge.fmx`.

### 2.1 Frame

`BridgeFrame` is a capability-gated IPC frame with these logical fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `guest_id` | `u32` | Registered guest slot |
| `channel_id` | `u32` | Open capability-scoped channel |
| `cap_handle` | `u64` | Packed CapTable handle: `slot \| (generation << 32)` |
| `opcode` | `u32` | Operation code (see below) |
| `payload_len` | `u32` | Payload byte count, bounded by `BRIDGE_MAX_PAYLOAD = 64` |
| `crc32` | `u32` | IEEE 802.3 CRC-32 over header fields + `payload[0..payload_len]` |
| `payload` | `[u8; 64]` | Inline payload bytes |

CRC calculation order: `guest_id`, `channel_id`, `cap_handle` (low u32 then
high u32), `opcode`, `payload_len`, then payload bytes; initial value
`0xFFFFFFFF`, final XOR `0xFFFFFFFF`, reflected polynomial `0xEDB88320`.

### 2.2 Limits and Rings

- `BRIDGE_MAX_GUESTS = 4`
- `BRIDGE_MAX_CHANNELS = 8`
- `BRIDGE_RING_CAP = 8`, power-of-two mask `BRIDGE_RING_MASK = 7`
- `BRIDGE_MAX_PAYLOAD = 64` bytes per frame
- `BRIDGE_RING_PAYLOAD_BYTES = 512` (8 × 64) per TX/RX ring
- Monotonic `u64` `head`/`tail` cursors aligned with `spsc.fmx`; full pushes
  increment `tx_dropped`/`rx_dropped` and return `BRIDGE_ERR_FULL`.

### 2.3 Guest classes and scopes

Guest classes: `NONE = 0`, `LINUX_L3A = 1`, `WINDOWS_L3B = 2`,
`GENERIC_UEFI = 3`.

Explicit per-guest scope bitmask (zero ambient authority):

| Bit | Scope | Bridge meaning |
| --- | --- | --- |
| `0x1` | `@guest-share` | Restricted directory mapping / `DirCap` / `virtio-fs` |
| `0x2` | `@clipboard` | Cross-system clipboard synchronization |
| `0x4` | `@display` | Window framebuffer / `wm_comp` surface projection |
| `0x8` | `@net-audio` | Network / audio forwarding |

Registration rejects any bit outside `SCOPE_ALL_VALID = 0xF` with
`BRIDGE_ERR_NO_AMBIENT_ROOT`. Opening a channel requires a non-zero subset of
the guest's granted scopes (monotonic attenuation), otherwise
`BRIDGE_ERR_CAP_DENIED`.

### 2.4 Opcodes and error codes

| Opcode | Value | Required scope |
| --- | --- | --- |
| `OP_HANDSHAKE` | `1` | none (must succeed before other opcodes) |
| `OP_SHARE_READ` | `10` | `@guest-share` |
| `OP_SHARE_WRITE` | `11` | `@guest-share` |
| `OP_CLIPBOARD_SYNC` | `20` | `@clipboard` |
| `OP_DISPLAY_COMMIT` | `30` | `@display` |
| `OP_NET_FORWARD` | `40` | `@net-audio` |
| `OP_AMBIENT_HOST_ROOT` | `99` | unconditionally rejected |

Error codes: `OK=0`, `INVALID=-1`, `FULL=-2`, `EMPTY=-3`, `BAD_GUEST=-4`,
`BAD_CHANNEL=-5`, `CAP_DENIED=-6`, `CAP_REVOKED=-7`, `NO_AMBIENT_ROOT=-8`,
`BAD_CRC=-9`, `BAD_LEN=-10`, `NOT_READY=-11`.

### 2.5 Validation and security boundary

`validate_frame` enforces, in order:

1. `payload_len <= 64` (`BRIDGE_ERR_BAD_LEN`).
2. `opcode == OP_AMBIENT_HOST_ROOT` is rejected and counted
   (`BRIDGE_ERR_NO_AMBIENT_ROOT`).
3. Guest and channel must exist and belong together (`BRIDGE_ERR_BAD_GUEST`,
   `BRIDGE_ERR_BAD_CHANNEL`, `BRIDGE_ERR_CAP_DENIED`).
4. Channel must be active and `cap_handle` must equal the current
   `(channel_slot, guest_generation)` packing; generation mismatch returns
   `BRIDGE_ERR_CAP_REVOKED`.
5. Frame CRC-32 must match (`BRIDGE_ERR_BAD_CRC`), and rejected frames are
   counted.
6. Non-handshake frames require a completed handshake (`BRIDGE_ERR_NOT_READY`)
   and both channel and guest scopes covering the opcode's required scope.

`fermix_bridge_revoke_guest_caps` increments the guest generation, clears its
scope mask and handshake state, and deactivates all channels in O(1) handle
invalidation plus bounded channel scan.

## 3. Planned L3 Microhypervisor Architecture

The following is the target architecture for `fermix-os#23`, not yet
implemented or verified:

- **Minimal mechanism in kernel/VMM**: only VMX/SVM entry/exit and EPT/NPT
  switching stay in the privileged mechanism layer; all device emulation
  (VirtIO, ACPI, OVMF, host-bridge logic) runs in userspace `IsolationDomain`
  tasks to preserve the minimal TCB.
- **L3a Linux guest**: minimal VT-x/EPT or AMD-V/NPT, virtual APIC/serial, and
  VirtIO devices (`virtio-blk`, `virtio-net`, `virtio-vsock`, `virtio-gpu`,
  `virtio-fs`) connected to `host_bridge.fmx`-compatible channels, projected
  into `wm_comp.fmx` windows.
- **L3b Windows guest**: OVMF UEFI boot, full ACPI tables (MADT/FADT/MCFG),
  HPET/APIC timing, Hyper-V enlightenments, emulated TPM 2.0, `virtio-win`
  drivers, and a lightweight guest agent for windows/clipboard/files.
- **Hybrid-core safety**: on P-core + LPE-core platforms (for example 4P+4LPE),
  vCPU CPUID/MSR feature sets must be intersected across cores or vCPUs pinned
  to homogeneous cores to avoid VM-entry failures during migration.
- **Generic guest boundary**: stay on standard UEFI + VirtIO interfaces; do not
  hard-code Apple SMC / OSK bypasses or OpenCore private boot flows in-tree.

## 4. Verification Coverage

- Host-bridge self-test is wired into the QEMU bare-metal boot sequence and
  asserted by the serial marker
  `[fermix-os] L3 HOST_BRIDGE ok | guests=2 cap_gate=1 no_root=1 crc32=1 revoke=1 PASS`.
- Static contracts for bounded loops, `@no_recursion`, and zero `raw(FFI)` in
  `host_bridge.fmx` and `elf64.fmx` are enforced without QEMU by
  `tests/test_kernel_static_contracts.py`.
- L1 ELF64 validation, W^X rejection, and core-fmxpkg packaging are covered by
  `tests/test_compat_bridge.py` and `tests/test_fmxpkg_adversarial.py`.
- L2, L3 VMX/EPT virtualization, and real Linux/Windows guest boots remain
  explicitly unverified roadmap items.
