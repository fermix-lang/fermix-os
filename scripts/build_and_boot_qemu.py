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
    "[fermix-os] M2 ok | K5=SCHED K6=SPSC+VIRTIO K7=FREESTANDING PASS",
    "[fermix-os] M3 ok | K8=RING3+SYSCALL+ELF64 K9=FMX1_HOT_UPGRADE CAP=PURE_CAP+DOMAINS PASS",
    "[fermix-os] boot ok | fermix_kmain=0x464d5830 | frames=256 PASS",
)
EXPECTED_QEMU_EXIT_CODE = 33  # isa-debug-exit: ((0x10 << 1) | 1)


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
    hal_c = ROOT / "boot" / "x86_64" / "hal.c"
    linker_ld = ROOT / "boot" / "x86_64" / "linker.ld"

    boot_o = build_dir / "multiboot.o"
    isr_o = build_dir / "isr.o"
    hal_o = build_dir / "hal.o"
    elf64 = build_dir / "fermix-os-64.elf"
    elf_mb = build_dir / "fermix-os.elf"

    print("[fermix-os] assembling x86_64 Multiboot1 trampoline & ISR stubs...")
    run([*tc.cc, "-m64", "-c", str(boot_asm), "-o", str(boot_o)], cwd=ROOT)
    run([*tc.cc, "-m64", "-c", str(isr_asm), "-o", str(isr_o)], cwd=ROOT)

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
    sector0_words = [0x464D585649525430, 0x000000004B364F4B] + [
        0x464D583600000000 + idx for idx in range(2, 64)
    ]
    sector0 = struct.pack("<64Q", *sector0_words)
    virtio_img.write_bytes(sector0 + bytes(127 * 512))

    qemu_log = kernel_elf.parent / "qemu.log"
    cmd = [
        qemu_bin,
        "-kernel",
        str(kernel_elf),
        "-m",
        "128M",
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
