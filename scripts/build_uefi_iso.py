#!/usr/bin/env python3
"""Build Ventoy-bootable UEFI x86_64 live ISO (`build/fermix-os.iso`) and verify in QEMU OVMF."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import os
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import time
import zlib
from collections.abc import Callable
from pathlib import Path

from bootstrap_compiler import ROOT, bootstrap_fermix1
from pack_fmxpkg import build_core_fmxpkg, compute_package_sha256, verify_package_bytes

UEFI_KERNEL_MODULES: tuple[str, ...] = (
    "hybrid_sched",
    "hid",
    "fb",
    "wm_comp",
    "uefi_desktop",
    "panel",
    "terminal",
    "filer",
    "desktop_iso",
    "elf64",
    "domain_drv",
    "cap",
    "vfs",
    "fmxpkg",
    "shell",
)

UEFI_DESKTOP_IMPORT_MODULES: tuple[str, ...] = (
    "uefi_desktop_font",
    "uefi_desktop_apps",
)

UEFI_HAL_MODULES: tuple[str, ...] = (
    "uefi_abi",
    "xhci",
    "uefi_boot",
)

EXPECTED_UEFI_SERIAL_MARKERS: tuple[str, ...] = (
    "[fermix-uefi] x86_64 UEFI live mode active",
    "[fermix-uefi] GOP ok | res=",
    "wc=PAT bb=1",
    "[fermix-uefi] FMXOSIM @assets ok |",
    "aa_glyphs=419 zh16_glyphs=257 mem=EfiLoaderData PASS",
    "[fermix-uefi] ACPI MADT ok | madt=1",
    "[fermix-uefi] SMP ok | online_cpus=4",
    "[fermix-uefi] XHCI ok | found=1 ports=2 mouse=1 kbd=1",
    "[fermix-uefi] HYBRID_SCHED ok | self_test=1",
    "[fermix-uefi] HID+FB ok | hid_st=1 fb_st=1 vclicks=4",
    "[fermix-uefi] WM_COMP ok | windows=3 z_focus=1 drag=1 dirty_rects=",
    "[fermix-uefi] VFS+SHELL ok | ram_only=1",
    "[fermix-uefi] DESKTOP LIVE ok | panel=1 terminal=1 filer=1 l1_elf=1 fmx1_hot_upgrade=1 PASS",
    "[fermix-uefi] D4 RING3_HOTUPG ok | windows=3 cr3_isolated=3 fmx1_upg=v1.0.0->v1.1.0 PASS",
    "[fermix-uefi] UI_READY",
    "[fermix-uefi] BOOT PASS",
)

EXPECTED_QEMU_EXIT_CODE = 33  # isa-debug-exit: ((0x10 << 1) | 1)


def run_cmd(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, check=False, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def find_ovmf_code() -> Path:
    candidates = (
        Path("/usr/share/OVMF/OVMF_CODE.fd"),
        Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        Path("/usr/share/ovmf/OVMF.fd"),
        Path("/usr/share/qemu/OVMF.fd"),
    )
    for path in candidates:
        if path.is_file():
            return path
    raise RuntimeError(
        "OVMF UEFI firmware not found. Install `ovmf` (expected /usr/share/OVMF/OVMF_CODE.fd)."
    )


def convert_ppm_to_png(ppm_path: Path, png_path: Path) -> tuple[int, int, int]:
    """Convert binary P6 PPM screendump to PNG (pure Python stdlib) and return (w, h, distinct)."""
    data = ppm_path.read_bytes()
    if not data.startswith(b"P6"):
        raise RuntimeError(f"Unexpected PPM header in {ppm_path}")

    idx = 2
    tokens: list[bytes] = []
    n = len(data)
    while len(tokens) < 3 and idx < n:
        while idx < n and data[idx] in b" \t\r\n":
            idx += 1
        if idx < n and data[idx] == ord("#"):
            while idx < n and data[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < n and data[idx] not in b" \t\r\n":
            idx += 1
        if idx > start:
            tokens.append(data[start:idx])
    if len(tokens) < 3:
        raise RuntimeError("Malformed PPM header")
    width = int(tokens[0])
    height = int(tokens[1])
    maxval = int(tokens[2])
    if width <= 0 or height <= 0 or maxval != 255:
        raise RuntimeError(f"Unsupported PPM dimensions/maxval: {width}x{height} max={maxval}")

    # Skip single whitespace byte after maxval
    if idx < n and data[idx] in b" \t\r\n":
        idx += 1
    rgb = data[idx : idx + width * height * 3]
    if len(rgb) != width * height * 3:
        raise RuntimeError(
            f"Truncated PPM pixel payload: got {len(rgb)}, expected {width * height * 3}"
        )

    # Sample distinct colors to verify framebuffer is non-blank
    distinct_colors: set[tuple[int, int, int]] = set()
    stride = max(1, (width * height) // 4096)
    for px in range(0, width * height, stride):
        off = px * 3
        distinct_colors.add((rgb[off], rgb[off + 1], rgb[off + 2]))

    # Encode RGB PNG using stdlib zlib
    raw_rows = bytearray()
    row_bytes = width * 3
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        raw_rows.extend(rgb[y * row_bytes : (y + 1) * row_bytes])

    def png_chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )
    png_path.write_bytes(png_bytes)
    return width, height, len(distinct_colors)


def build_uefi_iso(fermix_dir: Path | None = None, requested_cc: str | None = None) -> Path:
    """Compile pure-Fermix modules + UEFI bootloader into BOOTX64.EFI and Ventoy-bootable ISO."""
    tc = bootstrap_fermix1(root=ROOT, fermix_dir=fermix_dir, requested_cc=requested_cc)

    clang_bin = shutil.which("clang")
    lld_bin = shutil.which("lld") or shutil.which("lld-link")
    xorriso_bin = shutil.which("xorriso")
    mkfs_vfat = shutil.which("mkfs.vfat") or (
        "/usr/sbin/mkfs.vfat" if Path("/usr/sbin/mkfs.vfat").is_file() else None
    )
    mmd_bin = shutil.which("mmd")
    mcopy_bin = shutil.which("mcopy")

    for name, path in (
        ("clang", clang_bin),
        ("lld", lld_bin),
        ("xorriso", xorriso_bin),
        ("mkfs.vfat", mkfs_vfat),
        ("mmd", mmd_bin),
        ("mcopy", mcopy_bin),
    ):
        if not path:
            raise RuntimeError(f"Required tool `{name}` not found on PATH.")
    assert clang_bin is not None
    assert xorriso_bin is not None
    assert mkfs_vfat is not None
    assert mmd_bin is not None
    assert mcopy_bin is not None

    uefi_build = ROOT / "build" / "uefi"
    gen_dir = uefi_build / "gen"
    iso_root = uefi_build / "iso_root"
    efi_boot_dir = iso_root / "EFI" / "BOOT"
    for d in (uefi_build, gen_dir, efi_boot_dir):
        d.mkdir(parents=True, exist_ok=True)

    uefi_cflags = [
        clang_bin,
        "-target",
        "x86_64-unknown-windows",
        "-std=c17",
        "-O2",
        "-fwrapv",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-mno-stack-arg-probe",
        "-DFMX_EXPORT=",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]

    objs: list[Path] = []
    for mod in UEFI_KERNEL_MODULES:
        fmx_path = ROOT / "kernel" / "src" / f"{mod}.fmx"
        diag_file = gen_dir / f"{mod}.diag"
        out_prefix = gen_dir / mod
        out_c = gen_dir / f"{mod}.c"
        out_o = gen_dir / f"{mod}.o"
        print(f"[fermix-uefi] checking & emitting kernel/src/{mod}.fmx via {tc.source_label}...")
        run_cmd([str(tc.fermix1), "check", str(fmx_path), str(diag_file)], cwd=ROOT)
        diag_text = diag_file.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Fermix diagnostics for {mod}.fmx:\n{diag_text}")
        run_cmd(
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
        run_cmd(
            [
                *uefi_cflags,
                f"-I{gen_dir}",
                "-c",
                str(out_c),
                "-o",
                str(out_o),
            ],
            cwd=ROOT,
        )
        objs.append(out_o)

    for mod in UEFI_DESKTOP_IMPORT_MODULES:
        fmx_path = ROOT / "kernel" / "src" / f"{mod}.fmx"
        diag_file = gen_dir / f"{mod}.diag"
        print(f"[fermix-uefi] checking imported kernel/src/{mod}.fmx via {tc.source_label}...")
        run_cmd([str(tc.fermix1), "check", str(fmx_path), str(diag_file)], cwd=ROOT)
        diag_text = diag_file.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Fermix diagnostics for {mod}.fmx:\n{diag_text}")

    for mod in UEFI_HAL_MODULES:
        fmx_path = ROOT / "hal" / f"{mod}.fmx"
        diag_file = gen_dir / f"hal_{mod}.diag"
        out_prefix = gen_dir / f"hal_{mod}"
        out_c = gen_dir / f"hal_{mod}.c"
        out_o = gen_dir / f"hal_{mod}.o"
        print(f"[fermix-uefi] checking & emitting hal/{mod}.fmx via {tc.source_label}...")
        run_cmd([str(tc.fermix1), "check", str(fmx_path), str(diag_file)], cwd=ROOT)
        diag_text = diag_file.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Fermix diagnostics for hal/{mod}.fmx:\n{diag_text}")
        run_cmd(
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
        run_cmd(
            [
                *uefi_cflags,
                f"-I{gen_dir}",
                "-c",
                str(out_c),
                "-o",
                str(out_o),
            ],
            cwd=ROOT,
        )
        objs.append(out_o)

    boot_dir = ROOT / "boot" / "uefi_x86_64"
    tramp_o = uefi_build / "uefi_ap_tramp.o"

    print("[fermix-uefi] assembling relocatable UEFI AP trampoline...")
    run_cmd(
        [
            clang_bin,
            "-target",
            "x86_64-unknown-windows",
            "-c",
            str(boot_dir / "uefi_ap_tramp.S"),
            "-o",
            str(tramp_o),
        ],
        cwd=ROOT,
    )
    objs.append(tramp_o)

    bootx64_efi = efi_boot_dir / "BOOTX64.EFI"
    print("[fermix-uefi] linking PE32+ EFI/BOOT/BOOTX64.EFI via lld...")
    run_cmd(
        [
            clang_bin,
            "-target",
            "x86_64-unknown-windows",
            "-nostdlib",
            "-fuse-ld=lld",
            "-Wl,-subsystem:efi_application",
            "-Wl,-entry:efi_main",
            *(str(o) for o in objs),
            "-o",
            str(bootx64_efi),
        ],
        cwd=ROOT,
    )
    print(f"[fermix-uefi] built {bootx64_efi} ({bootx64_efi.stat().st_size} bytes)")

    # Build 34 MiB FAT32 EFI System Partition image (efiboot.img)
    efiboot_img = iso_root / "efiboot.img"
    if efiboot_img.exists():
        efiboot_img.unlink()
    efiboot_img.write_bytes(b"\x00" * (34 * 1024 * 1024))
    run_cmd([mkfs_vfat, "-F", "32", "-n", "FERMIX_EFI", str(efiboot_img)], cwd=ROOT)
    # Pack canonical arch-independent core.fmxpkg and place on ESP at \fermix\assets\core.fmxpkg
    iso_assets_dir = iso_root / "fermix" / "assets"
    iso_assets_dir.mkdir(parents=True, exist_ok=True)
    core_pkg = iso_assets_dir / "core.fmxpkg"
    pkg_bytes = build_core_fmxpkg(core_pkg)
    pkg_sha256 = compute_package_sha256(pkg_bytes)
    verify_package_bytes(pkg_bytes, expected_sha256=pkg_sha256)
    core_pkg_sha = iso_assets_dir / "core.fmxpkg.sha256"
    core_pkg_sha.write_text(f"{pkg_sha256}  core.fmxpkg\n", encoding="utf-8")
    print(
        f"[fermix-uefi] packed {core_pkg} ({len(pkg_bytes)} bytes, sha256={pkg_sha256}) "
        r"for ESP \fermix\assets\core.fmxpkg"
    )

    run_cmd(
        [
            mmd_bin,
            "-i",
            str(efiboot_img),
            "::/EFI",
            "::/EFI/BOOT",
            "::/fermix",
            "::/fermix/assets",
        ],
        cwd=ROOT,
    )
    run_cmd(
        [mcopy_bin, "-i", str(efiboot_img), str(bootx64_efi), "::/EFI/BOOT/BOOTX64.EFI"],
        cwd=ROOT,
    )
    run_cmd(
        [mcopy_bin, "-i", str(efiboot_img), str(core_pkg), "::/fermix/assets/core.fmxpkg"],
        cwd=ROOT,
    )
    run_cmd(
        [
            mcopy_bin,
            "-i",
            str(efiboot_img),
            str(core_pkg_sha),
            "::/fermix/assets/core.fmxpkg.sha256",
        ],
        cwd=ROOT,
    )

    # Build Ventoy-compatible El Torito UEFI ISO9660 image
    iso_path = ROOT / "build" / "fermix-os.iso"
    if iso_path.exists():
        iso_path.unlink()
    print("[fermix-uefi] building Ventoy-bootable El Torito UEFI ISO via xorriso...")
    run_cmd(
        [
            xorriso_bin,
            "-as",
            "mkisofs",
            "-R",
            "-J",
            "-V",
            "FERMIX_OS_UEFI",
            "-e",
            "efiboot.img",
            "-no-emul-boot",
            "-isohybrid-gpt-basdat",
            "-o",
            str(iso_path),
            str(iso_root),
        ],
        cwd=ROOT,
    )
    sha256 = hashlib.sha256(iso_path.read_bytes()).hexdigest()
    print(f"[fermix-uefi] built {iso_path} ({iso_path.stat().st_size} bytes, sha256={sha256})")
    return iso_path


def stream_process_stdout_with_deadline(
    proc: subprocess.Popen[bytes],
    timeout_s: float,
    on_line: Callable[[str], None] | None = None,
    *,
    poll_interval_s: float = 0.2,
    timeout_label: str = "QEMU OVMF UEFI boot test",
) -> tuple[list[str], str]:
    """Read subprocess stdout/stderr via selectors with a strict monotonic deadline."""
    assert proc.stdout is not None
    assert proc.stderr is not None

    serial_lines: list[str] = []
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    deadline = time.monotonic() + timeout_s
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()

    def _emit_line(raw_line: bytes) -> None:
        clean = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        serial_lines.append(clean)
        if on_line is not None:
            on_line(clean)

    def _flush_stdout_lines(final: bool = False) -> None:
        while True:
            nl = stdout_buf.find(b"\n")
            if nl < 0:
                break
            chunk = bytes(stdout_buf[:nl])
            del stdout_buf[: nl + 1]
            _emit_line(chunk)
        if final and stdout_buf:
            _emit_line(bytes(stdout_buf))
            stdout_buf.clear()

    sel = selectors.DefaultSelector()
    try:
        sel.register(stdout_fd, selectors.EVENT_READ, data="stdout")
        sel.register(stderr_fd, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            wait_s = min(poll_interval_s, remaining)
            events = sel.select(timeout=wait_s)
            if not events:
                if proc.poll() is not None:
                    # Process exited; do one final non-blocking drain via short select.
                    events = sel.select(timeout=0)
                    if not events:
                        break
                else:
                    continue
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if key.data == "stdout":
                    stdout_buf.extend(chunk)
                    _flush_stdout_lines(final=False)
                else:
                    stderr_buf.extend(chunk)
    finally:
        sel.close()

    # Pipes can hit EOF before the OS reaps the exiting child (e.g. QEMU
    # isa-debug-exit closing stdio ahead of exit_notify). Wait up to the
    # remaining deadline so a clean exit never triggers a false timeout.
    if proc.poll() is None:
        wait_remaining = deadline - time.monotonic()
        if wait_remaining > 0:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=wait_remaining)

    if proc.poll() is None:
        proc.kill()
        try:
            rem_out, rem_err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            rem_out, rem_err = b"", b""
        if rem_out:
            stdout_buf.extend(rem_out)
        if rem_err:
            stderr_buf.extend(rem_err)
        _flush_stdout_lines(final=True)
        tail_serial = "\n".join(serial_lines[-40:]) if serial_lines else "(none)"
        err_text = stderr_buf.decode("utf-8", errors="replace").strip() or "(none)"
        raise RuntimeError(
            f"{timeout_label} timed out after {timeout_s:g}s.\n"
            f"Captured serial output (last {min(len(serial_lines), 40)} lines):\n"
            f"{tail_serial}\n"
            f"STDERR:\n{err_text}"
        )

    try:
        rem_out, rem_err = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        rem_out, rem_err = b"", b""
    if rem_out:
        stdout_buf.extend(rem_out)
    if rem_err:
        stderr_buf.extend(rem_err)
    _flush_stdout_lines(final=True)
    return serial_lines, stderr_buf.decode("utf-8", errors="replace")


def verify_boot_sha_sidecar(
    sha_sidecar: Path, full_output: str, *, required: bool = False
) -> None:
    """Verify boot-measured FMXOSIM SHA-256 against sidecar file if present.

    When ``required`` is True, a missing sidecar file is a hard error.
    """
    if not sha_sidecar.is_file():
        if required:
            raise RuntimeError(f"Missing required SHA-256 sidecar: {sha_sidecar}")
        return
    parts = sha_sidecar.read_text(encoding="utf-8").split()
    if not parts:
        raise RuntimeError(f"Empty SHA-256 sidecar: {sha_sidecar}")
    expected_sha = parts[0]
    if f"sha256={expected_sha}" not in full_output:
        raise RuntimeError(
            f"UEFI boot-measured FMXOSIM SHA-256 mismatch or missing: sha256={expected_sha}"
        )


def boot_test_uefi_iso(iso_path: Path, screenshot_png: Path) -> None:
    """Boot fermix-os.iso in QEMU OVMF UEFI (-smp 4 + xHCI mouse/kbd) & capture screenshot."""
    qemu_bin = shutil.which("qemu-system-x86_64")
    if not qemu_bin:
        raise RuntimeError("`qemu-system-x86_64` not found on PATH.")
    ovmf_code = find_ovmf_code()

    mon_sock = iso_path.parent / "qemu_uefi_mon.sock"
    ppm_path = iso_path.parent / "fermix-os-uefi-screenshot.ppm"
    for p in (mon_sock, ppm_path, screenshot_png):
        if p.exists():
            p.unlink()

    cmd = [
        qemu_bin,
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-m",
        "256M",
        "-smp",
        "4",
        "-cdrom",
        str(iso_path),
        "-boot",
        "d",
        "-vga",
        "std",
        "-display",
        "none",
        "-device",
        "qemu-xhci,id=xhci0",
        "-device",
        "usb-mouse,bus=xhci0.0",
        "-device",
        "usb-kbd,bus=xhci0.0",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial",
        "stdio",
        "-monitor",
        f"unix:{mon_sock},server,nowait",
        "-no-reboot",
    ]
    print(f"[fermix-uefi] booting QEMU OVMF: {' '.join(cmd)}", flush=True)

    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    screenshot_captured = False

    def _handle_line(clean: str) -> None:
        nonlocal screenshot_captured
        print(clean, flush=True)
        if "[fermix-uefi] UI_READY" in clean and not screenshot_captured:
            time.sleep(0.3)
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(3.0)
                    s.connect(str(mon_sock))
                    s.sendall(f"screendump {ppm_path}\n".encode())
                    time.sleep(0.5)
            except OSError as exc:
                print(
                    f"[fermix-uefi] monitor screendump warning: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
            if ppm_path.is_file() and ppm_path.stat().st_size > 1000:
                screenshot_captured = True

    try:
        serial_lines, rem_err = stream_process_stdout_with_deadline(
            proc,
            timeout_s=60.0,
            on_line=_handle_line,
            poll_interval_s=0.2,
            timeout_label="QEMU OVMF UEFI boot test",
        )
    finally:
        if mon_sock.exists():
            mon_sock.unlink()

    if rem_err.strip():
        print(f"[fermix-uefi] QEMU stderr:\n{rem_err.strip()}", file=sys.stderr, flush=True)

    full_output = "\n".join(serial_lines)
    if proc.returncode != EXPECTED_QEMU_EXIT_CODE:
        raise RuntimeError(
            f"QEMU OVMF exited with {proc.returncode}, expected {EXPECTED_QEMU_EXIT_CODE}"
        )
    for marker in EXPECTED_UEFI_SERIAL_MARKERS:
        if marker not in full_output:
            raise RuntimeError(f"Missing expected UEFI serial marker: {marker!r}")
    if not any(
        ln.startswith("[fermix-uefi] WM_COMP ok |") and ln.endswith("PASS")
        for ln in serial_lines
    ):
        raise RuntimeError("WM_COMP serial marker did not report PASS.")
    sha_sidecar = iso_path.parent / "uefi" / "iso_root" / "fermix" / "assets" / "core.fmxpkg.sha256"
    verify_boot_sha_sidecar(sha_sidecar, full_output, required=True)

    if not ppm_path.is_file():
        raise RuntimeError("Failed to capture QEMU OVMF framebuffer screendump PPM.")
    w, h, distinct = convert_ppm_to_png(ppm_path, screenshot_png)
    if distinct < 4:
        raise RuntimeError(
            f"Captured framebuffer screenshot looks blank (distinct colors={distinct})"
        )
    print(
        f"[fermix-uefi] SCREENSHOT VERIFIED: {screenshot_png} "
        f"({w}x{h}, {distinct} distinct sampled colors, {screenshot_png.stat().st_size} bytes)"
    )
    print("[fermix-uefi] QEMU OVMF UEFI LIVE ISO BOOT VERIFICATION PASSED")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & verify Ventoy-bootable UEFI live ISO.")
    parser.add_argument("--fermix-dir", type=Path, default=None, help="Local fermix checkout dir.")
    parser.add_argument("--cc", type=str, default=None, help="Override host C23 compiler.")
    parser.add_argument(
        "--boot-test",
        action="store_true",
        help="Boot fermix-os.iso in QEMU OVMF (-smp 4 + xHCI mouse/kbd) and capture screenshot.",
    )
    parser.add_argument(
        "--screenshot-out",
        type=Path,
        default=ROOT / "build" / "fermix-os-uefi-screenshot.png",
        help="Output path for captured UEFI GOP framebuffer PNG screenshot.",
    )
    args = parser.parse_args()

    try:
        iso_path = build_uefi_iso(fermix_dir=args.fermix_dir, requested_cc=args.cc)
        if args.boot_test:
            boot_test_uefi_iso(iso_path, args.screenshot_out)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"[fermix-uefi] FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
