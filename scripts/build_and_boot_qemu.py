#!/usr/bin/env python3
"""Build bare-metal x86_64 Fermix OS kernel and verify live boot in QEMU."""

from __future__ import annotations

import argparse
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from bootstrap_compiler import ROOT, bootstrap_fermix1

KERNEL_MODULES: tuple[str, ...] = (
    "pmm",
    "vmm",
    "heap",
    "sched",
    "spsc",
    "virtio",
    "cap",
    "elf64",
    "domain_drv",
    "proc",
    "vfs",
    "shell",
    "smp",
    "hybrid_sched",
    "hid",
    "fb",
    "kmain",
)

EXPECTED_SERIAL_LINES: tuple[str, ...] = (
    "[fermix-os] x86_64 long mode active",
    "[fermix-os] K1 GDT/TSS/IDT ok | #DE=0 #UD=6 PASS",
    "[fermix-os] K2 PMM ok | usable_frames=",
    "[fermix-os] K3 VMM ok | cr3_wx=1 #PF=14 cr2=0x402000 PASS",
    "[fermix-os] K4 HEAP ok | slab+coalesce+oob+double_free PASS",
    "[fermix-os] K5 SCHED ok | pit_hz=200 ticks=",
    "threads=3 work=4/4/4 rr_interleave=12",
    "reaped=3 PASS",
    "[fermix-os] K6 SPSC ok | cap=64 msgs=96 wrap=1 dropped=2 empty_ok=1 csum=0x9f8a7a711d2352e5",
    "reaped=2 PASS",
    "[fermix-os] K6 VIRTIO ok | pci=1af4:1042 v1=1 sectors=128 qsize=16 rd_status=0",
    "magic=0x464d585649525430 spsc_words=64 PASS",
    "[fermix-os] M1 ok | K1=IDT K2=PMM K3=VMM K4=HEAP PASS",
    "[fermix-os] K8 RING3 ok | elf64_wx=1 cpl=3 syscalls=2 cap_ping=0x54790e79 PASS",
    "[fermix-os] K9 HOT-UPGRADE ok | fmx1_vwt=1 v1->v2_pkts=16->32 domains=bare/hw/lang PASS",
    "[fermix-os] K10 PROC ok | procs=2 cr3_isolated=1 no_ambient_cap=1 cr3_switches=",
    "ipc_cap=0xcafe0001 wait_rc=41/42 reaped=2 PASS",
    "[fermix-os] K11 VFS+SHELL ok | blk_rw=1 persist=1 remount_ok=1 "
    "cap_confinement=1 ro_attenuate=1 oneshot_upgrade=1 PASS",
    "[fermix-os] K12 SMP ok | acpi_madt=1 pic_disabled=1 cpus=2 bsp_lapic=0 ap_lapic=1 apic_ticks=",
    "xcore_sched=8 xcore_cap_revoke=1 PASS",
    "[fermix-os] M2 ok | K5=SCHED K6=SPSC+VIRTIO K7=FREESTANDING PASS",
    "[fermix-os] M3 ok | K8=RING3+SYSCALL+ELF64 K9=FMX1_HOT_UPGRADE CAP=PURE_CAP+DOMAINS PASS",
    "[fermix-os] boot ok | fermix_kmain=0x464d5830 | frames=256 PASS",
)
EXPECTED_QEMU_EXIT_CODE = 33  # isa-debug-exit: ((0x10 << 1) | 1)

K6_SECTOR0_MAGIC = 0x464D585649525430
K6_SECTOR0_TAG = 0x000000004B364F4B
FMXFS_MAGIC = b"FMXFS001"
HELLO_CONTENT = b"Hello from Fermix OS persistent capability VFS!\n"
EXPECTED_PERSISTED_NAME = b"out.txt"
EXPECTED_PERSISTED_PAYLOAD = b"fermix-k11-persisted-ok"


def build_virtio_disk_image() -> bytes:
    """Construct the 128-sector (64 KiB) VirtIO-blk image with K6 sector 0 + K11 FMXFS001."""
    img = bytearray(128 * 512)

    # Sector 0: K6 VirtIO-blk magic words (must remain untouched by VFS).
    sector0_words = [K6_SECTOR0_MAGIC, K6_SECTOR0_TAG] + [
        0x464D583600000000 + idx for idx in range(2, 64)
    ]
    img[0:512] = struct.pack("<64Q", *sector0_words)

    # Sector 2: FMXFS001 superblock.
    sb = bytearray(512)
    sb[0:8] = FMXFS_MAGIC
    struct.pack_into(
        "<9I",
        sb,
        8,
        1,    # version
        512,  # sector_size
        128,  # total_sectors
        3,    # dir_table_sector
        4,    # file_table_sector
        8,    # data_start_sector
        2,    # dir_count (docs, tmp)
        1,    # file_count (hello.txt)
        9,    # next_data_sector
    )
    img[2 * 512 : 3 * 512] = sb

    # Sector 3: Directory table (8 x 64-byte entries).
    dt = bytearray(512)
    for idx, (did, dname) in enumerate(((1, b"docs"), (2, b"tmp"))):
        base = idx * 64
        struct.pack_into("<3I", dt, base, did, 1, len(dname))
        dt[base + 12 : base + 12 + len(dname)] = dname
    img[3 * 512 : 4 * 512] = dt

    # Sector 4: File table half 0 (pre-populated with docs/hello.txt at sector 8).
    ft0 = bytearray(512)
    hello_name = b"hello.txt"
    struct.pack_into("<5I", ft0, 0, 1, 1, 8, len(HELLO_CONTENT), len(hello_name))
    ft0[20 : 20 + len(hello_name)] = hello_name
    img[4 * 512 : 5 * 512] = ft0

    # Sector 8: Pre-populated data for docs/hello.txt.
    img[8 * 512 : 8 * 512 + len(HELLO_CONTENT)] = HELLO_CONTENT
    return bytes(img)


def verify_persisted_disk_image(virtio_img: Path) -> None:
    """Verify post-QEMU VirtIO-blk image preserves K6 sector 0 and persisted K11 @tmp/out.txt."""
    raw = virtio_img.read_bytes()
    if len(raw) != 128 * 512:
        raise RuntimeError(f"Unexpected virtio_blk.img size: {len(raw)} bytes")

    w0, w1 = struct.unpack_from("<2Q", raw, 0)
    if w0 != K6_SECTOR0_MAGIC or w1 != K6_SECTOR0_TAG:
        raise RuntimeError(f"K6 sector 0 magic corrupted: w0={w0:#x} w1={w1:#x}")

    sb = raw[2 * 512 : 3 * 512]
    if sb[0:8] != FMXFS_MAGIC:
        raise RuntimeError(f"K11 superblock magic mismatch: {sb[0:8]!r}")
    ver, sec_sz, total_sec, _, _, _, dir_cnt, file_cnt, next_sec = struct.unpack_from("<9I", sb, 8)
    if ver != 1 or sec_sz != 512 or total_sec != 128 or dir_cnt != 2 or file_cnt < 2:
        raise RuntimeError(
            f"K11 superblock metadata mismatch: ver={ver} dirs={dir_cnt} "
            f"files={file_cnt} next_sec={next_sec}"
        )

    ft = raw[4 * 512 : 6 * 512]
    found_sector = -1
    found_size = -1
    for slot in range(16):
        base = slot * 64
        in_use, dir_id, data_sec, fsize, nlen = struct.unpack_from("<5I", ft, base)
        if in_use == 1 and dir_id == 2:
            name = ft[base + 20 : base + 20 + nlen]
            if name == EXPECTED_PERSISTED_NAME:
                found_sector = data_sec
                found_size = fsize
                break
    if found_sector < 8 or found_sector >= 24:
        raise RuntimeError("K11 persisted @tmp/out.txt entry not found in VirtIO-blk file table")

    persisted = raw[found_sector * 512 : found_sector * 512 + found_size]
    if persisted != EXPECTED_PERSISTED_PAYLOAD:
        raise RuntimeError(
            f"K11 persisted @tmp/out.txt payload mismatch: got {persisted!r}, "
            f"expected {EXPECTED_PERSISTED_PAYLOAD!r}"
        )
    print(
        f"[fermix-os] POST-QEMU DISK PERSISTENCE VERIFIED: "
        f"@tmp/out.txt (sector={found_sector}, bytes={found_size}, "
        f"payload={persisted.decode('ascii')!r})"
    )


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, check=False, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def build_kernel(fermix_dir: Path | None, requested_cc: str | None) -> Path:
    tc = bootstrap_fermix1(root=ROOT, fermix_dir=fermix_dir, requested_cc=requested_cc)
    build_dir = ROOT / "build"
    build_dir.mkdir(parents=True, exist_ok=True)

    freestanding_cflags = [
        *tc.cc,
        "-m64",
        "-march=x86-64",
        "-std=c23",
        "-O2",
        "-fwrapv",
        "-ffreestanding",
        "-nostdlib",
        "-fno-builtin",
        "-fno-pic",
        "-fno-pie",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-mgeneral-regs-only",
        "-fcf-protection=none",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]

    trap_hdr = ROOT / "boot" / "x86_64" / "fmx_trap.h"
    kernel_objs: list[Path] = []
    for mod in KERNEL_MODULES:
        fmx_path = ROOT / "kernel" / "src" / f"{mod}.fmx"
        diag_file = build_dir / f"{mod}.diag"
        out_prefix = build_dir / mod
        out_c = build_dir / f"{mod}.c"
        out_o = build_dir / f"{mod}.o"
        rel_fmx = fmx_path.relative_to(ROOT)
        print(f"[fermix-os] checking & emitting {rel_fmx} via {tc.source_label}...")
        run([str(tc.fermix1), "check", str(fmx_path), str(diag_file)], cwd=ROOT)
        diag_text = diag_file.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Fermix diagnostics for {rel_fmx}:\n{diag_text}")
        run(
            [
                str(tc.fermix1),
                "emit",
                "--lib",
                "--profile=freestanding",
                str(fmx_path),
                str(out_prefix),
            ],
            cwd=ROOT,
        )
        run(
            [
                *freestanding_cflags,
                "-include",
                str(trap_hdr),
                f"-I{build_dir}",
                "-c",
                str(out_c),
                "-o",
                str(out_o),
            ],
            cwd=ROOT,
        )
        kernel_objs.append(out_o)

    boot_asm = ROOT / "boot" / "x86_64" / "multiboot.S"
    isr_asm = ROOT / "boot" / "x86_64" / "isr.S"
    tramp_asm = ROOT / "boot" / "x86_64" / "ap_trampoline.S"
    hal_c = ROOT / "boot" / "x86_64" / "hal.c"
    linker_ld = ROOT / "boot" / "x86_64" / "linker.ld"

    boot_o = build_dir / "multiboot.o"
    isr_o = build_dir / "isr.o"
    tramp_o = build_dir / "ap_trampoline.o"
    hal_o = build_dir / "hal.o"
    elf64 = build_dir / "fermix-os-64.elf"
    elf_mb = build_dir / "fermix-os.elf"

    print("[fermix-os] assembling x86_64 Multiboot1 trampoline & ISR stubs...")
    run([*tc.cc, "-m64", "-c", str(boot_asm), "-o", str(boot_o)], cwd=ROOT)
    run([*tc.cc, "-m64", "-c", str(isr_asm), "-o", str(isr_o)], cwd=ROOT)
    run([*tc.cc, "-m64", "-c", str(tramp_asm), "-o", str(tramp_o)], cwd=ROOT)

    print("[fermix-os] compiling minimal x86_64 HAL...")
    run([*freestanding_cflags, f"-I{build_dir}", "-c", str(hal_c), "-o", str(hal_o)], cwd=ROOT)

    ld_bin = shutil.which("ld")
    objcopy_bin = shutil.which("objcopy")
    if not ld_bin or not objcopy_bin:
        raise RuntimeError("GNU binutils (`ld` and `objcopy`) are required to link fermix-os.elf")

    print("[fermix-os] linking bare-metal ELF image...")
    run(
        [
            ld_bin,
            "-m",
            "elf_x86_64",
            "-nostdlib",
            "-z",
            "max-page-size=0x1000",
            "-T",
            str(linker_ld),
            str(boot_o),
            str(isr_o),
            str(tramp_o),
            str(hal_o),
            *(str(obj) for obj in kernel_objs),
            "-o",
            str(elf64),
        ],
        cwd=ROOT,
    )
    # Wrap ELF64 physical segments in an ELF32 Multiboot1 container so
    # `qemu-system-x86_64 -kernel` boots directly into our .code32 -> .code64 trampoline.
    run([objcopy_bin, "-O", "elf32-i386", str(elf64), str(elf_mb)], cwd=ROOT)
    print(f"[fermix-os] built {elf_mb} ({elf_mb.stat().st_size} bytes)")
    return elf_mb


def boot_in_qemu(kernel_elf: Path) -> None:
    qemu_bin = shutil.which("qemu-system-x86_64")
    if not qemu_bin:
        raise RuntimeError("`qemu-system-x86_64` not found on PATH.")

    virtio_img = kernel_elf.parent / "virtio_blk.img"
    virtio_img.write_bytes(build_virtio_disk_image())

    qemu_log = kernel_elf.parent / "qemu.log"
    cmd = [
        qemu_bin,
        "-kernel",
        str(kernel_elf),
        "-m",
        "128M",
        "-smp",
        "2",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-d",
        "int,cpu_reset",
        "-D",
        str(qemu_log),
        "-drive",
        f"file={virtio_img},format=raw,if=none,id=fmxblk0",
        "-device",
        "virtio-blk-pci,drive=fmxblk0,disable-legacy=on,disable-modern=off",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    print(f"[fermix-os] booting QEMU: {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout or ""
        raw_err = exc.stderr or ""
        out_str = (
            raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else raw_out
        )
        err_str = (
            raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else raw_err
        )
        raise RuntimeError(
            f"QEMU timed out after 15s.\nSTDOUT:\n{out_str}\nSTDERR:\n{err_str}"
        ) from exc
    output = f"{proc.stdout}\n{proc.stderr}"
    print(output.strip())

    if proc.returncode != EXPECTED_QEMU_EXIT_CODE:
        diag = ""
        if qemu_log.is_file():
            log_lines = [
                ln
                for ln in qemu_log.read_text(encoding="utf-8").splitlines()
                if any(k in ln for k in ("check_exception", "v=", "IP=", "CR2="))
            ]
            diag += "\n--- QEMU EXCEPTIONS ---\n" + "\n".join(log_lines[:40])
        raise RuntimeError(
            f"QEMU exited with {proc.returncode}, expected {EXPECTED_QEMU_EXIT_CODE}{diag}"
        )
    for expected in EXPECTED_SERIAL_LINES:
        if expected not in output:
            raise RuntimeError(f"Missing expected serial boot line: {expected!r}")
    verify_persisted_disk_image(virtio_img)
    print("[fermix-os] QEMU BARE-METAL BOOT VERIFICATION PASSED")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and boot Fermix OS in QEMU.")
    parser.add_argument("--fermix-dir", type=Path, default=None, help="Local fermix checkout dir.")
    parser.add_argument("--cc", type=str, default=None, help="Override C23 compiler.")
    parser.add_argument("--build-only", action="store_true", help="Build ELF without running QEMU.")
    args = parser.parse_args()

    try:
        kernel_elf = build_kernel(args.fermix_dir, args.cc)
        if not args.build_only:
            boot_in_qemu(kernel_elf)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"[fermix-os] FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
