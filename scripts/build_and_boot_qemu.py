#!/usr/bin/env python3
"""Build bare-metal x86_64 Fermix OS kernel and verify live boot in QEMU."""

from __future__ import annotations

import argparse
import shutil
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

from bootstrap_compiler import ROOT, bootstrap_fermix1
from pack_fmxpkg import build_core_fmxpkg, compute_package_sha256, verify_package_bytes

KERNEL_IMPORT_MODULES: tuple[str, ...] = (
    "fmx1_vwt",
    "fmx_crc32",
)

DESKTOP_IMPORT_MODULES: tuple[str, ...] = (
    "uefi_desktop_font",
    "uefi_desktop_apps",
)

HAL_MODULES: tuple[str, ...] = (
    "x86_core",
    "x86_boot",
)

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
    "fmxpkg",
    "shell",
    "smp",
    "net_dns",
    "virtio_net",
    "hybrid_sched",
    "hid",
    "fb",
    "wm_comp",
    "uefi_desktop",
    "panel",
    "terminal",
    "host_bridge",
    "filer",
    "desktop_iso",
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
    "[fermix-os] K13 VIRTIO-NET ok | pci=1af4:1041 mac=52:54:00:12:34:56 "
    "arp=1 udp_csum=1 dns_a=0xa00022a tx=2 rx=2 PASS",
    "[fermix-os] M2 ok | K5=SCHED K6=SPSC+VIRTIO K7=FREESTANDING PASS",
    "[fermix-os] M3 ok | K8=RING3+SYSCALL+ELF64 K9=FMX1_HOT_UPGRADE CAP=PURE_CAP+DOMAINS PASS",
    "[fermix-os] P1 FMXOSIM ok | self_test=1 PASS",
    "[fermix-os] D2 PANEL ok | tabs=8 launchers=4 hit_test=1 telemetry=4P4LPE PASS",
    "[fermix-os] D2 TERMINAL ok | viewports=2 utf8_bs=1 scrollback=64 cap_cmds=5 no_root=1 PASS",
    "[fermix-os] L1 ELF64 ok | et_exec=1 et_dyn=1 wx_reject=1 user_va=1 phdr_oob=1 PASS",
    "[fermix-os] L3 HOST_BRIDGE ok | guests=2 cap_gate=1 no_root=1 crc32=1 revoke=1 PASS",
    "[fermix-os] D3 FILER ok | caps=4 ro_dual=1 no_root=1 traversal_deny=1 tmp_rw=1 PASS",
    "[fermix-os] D4 RING3_HOTUPG ok | windows=4 cr3_isolated=4 fmx1_upg=v1.0.0->v1.1.0 PASS",

    "[fermix-os] P2 FMXOSIM @assets ok | source=multiboot entries=3 "
    "aa_glyphs=419 zh16_glyphs=257",
    "[fermix-os] L1 EXEC ok | bin=bin/hello_l1.elf wx=1 ring3=1 exit=0 PASS",
    "[fermix-os] M4 ok | K10=PROC K11=VFS+SHELL K12=SMP K13=VIRTIO-NET+DNS PASS",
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
                f"-I{build_dir}",
                "-c",
                str(out_c),
                "-o",
                str(out_o),
            ],
            cwd=ROOT,
        )
        kernel_objs.append(out_o)

    for mod in (*KERNEL_IMPORT_MODULES, *DESKTOP_IMPORT_MODULES):
        fmx_path = ROOT / "kernel" / "src" / f"{mod}.fmx"
        diag_file = build_dir / f"{mod}.diag"
        rel_fmx = fmx_path.relative_to(ROOT)
        print(f"[fermix-os] checking imported {rel_fmx} via {tc.source_label}...")
        run([str(tc.fermix1), "check", str(fmx_path), str(diag_file)], cwd=ROOT)
        diag_text = diag_file.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Fermix diagnostics for {rel_fmx}:\n{diag_text}")

    hal_objs: list[Path] = []
    for mod in HAL_MODULES:
        fmx_path = ROOT / "hal" / f"{mod}.fmx"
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
                f"-I{build_dir}",
                "-c",
                str(out_c),
                "-o",
                str(out_o),
            ],
            cwd=ROOT,
        )
        hal_objs.append(out_o)

    boot_asm = ROOT / "boot" / "x86_64" / "multiboot.S"
    isr_asm = ROOT / "boot" / "x86_64" / "isr.S"
    tramp_asm = ROOT / "boot" / "x86_64" / "ap_trampoline.S"
    linker_ld = ROOT / "boot" / "x86_64" / "linker.ld"

    boot_o = build_dir / "multiboot.o"
    isr_o = build_dir / "isr.o"
    tramp_o = build_dir / "ap_trampoline.o"
    elf64 = build_dir / "fermix-os-64.elf"
    elf_mb = build_dir / "fermix-os.elf"

    print("[fermix-os] assembling x86_64 Multiboot1 trampoline & ISR stubs...")
    run([*tc.cc, "-m64", "-c", str(boot_asm), "-o", str(boot_o)], cwd=ROOT)
    run([*tc.cc, "-m64", "-c", str(isr_asm), "-o", str(isr_o)], cwd=ROOT)
    run([*tc.cc, "-m64", "-c", str(tramp_asm), "-o", str(tramp_o)], cwd=ROOT)

    ld_bin = shutil.which("ld")
    objcopy_bin = shutil.which("objcopy")
    if not ld_bin or not objcopy_bin:
        raise RuntimeError("GNU binutils (`ld` and `objcopy`) are required to link fermix-os.elf")

    print("[fermix-os] linking zero-C bare-metal ELF image...")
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
            *(str(obj) for obj in hal_objs),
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


K13_GUEST_MAC = bytes((0x52, 0x54, 0x00, 0x12, 0x34, 0x56))
K13_GW_MAC = bytes((0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC))
K13_GUEST_IP = bytes((10, 0, 2, 15))
K13_GW_IP = bytes((10, 0, 2, 2))
K13_RESOLVED_IP = bytes((10, 0, 2, 42))


def _ones_comp_checksum(data: bytes) -> int:
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += (data[i] << 8) | data[i + 1]
    if len(data) & 1:
        total += data[-1] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _udp_checksum(src_ip: bytes, dst_ip: bytes, udp_segment: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp_segment))
    csum = _ones_comp_checksum(pseudo + udp_segment)
    return 0xFFFF if csum == 0 else csum


def build_k13_peer_reply(frame: bytes) -> tuple[str, bytes] | None:
    """Process one raw Ethernet frame from QEMU VirtIO-net and craft an ARP or DNS reply."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    src_mac = frame[6:12]

    if ethertype == 0x0806 and len(frame) >= 42:
        htype, ptype, hlen, plen, oper = struct.unpack_from("!HHBBH", frame, 14)
        tpa = frame[38:42]
        spa = frame[28:32]
        if (
            htype == 1
            and ptype == 0x0800
            and hlen == 6
            and plen == 4
            and oper == 1
            and tpa == K13_GW_IP
        ):
            arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + K13_GW_MAC + K13_GW_IP + src_mac + spa
            reply = src_mac + K13_GW_MAC + struct.pack("!H", 0x0806) + arp
            return ("arp", reply.ljust(60, b"\x00"))
        return None

    if ethertype == 0x0800 and len(frame) >= 42:
        ver_ihl = frame[14]
        if (ver_ihl >> 4) != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(frame) < 14 + ihl + 8:
            return None
        if _ones_comp_checksum(frame[14 : 14 + ihl]) != 0:
            return None
        proto = frame[14 + 9]
        if proto != 17:
            return None
        src_ip = frame[14 + 12 : 14 + 16]
        dst_ip = frame[14 + 16 : 14 + 20]
        udp_off = 14 + ihl
        src_port, dst_port, udp_len, udp_csum = struct.unpack_from("!HHHH", frame, udp_off)
        if dst_port != 53 or udp_len < 20 or udp_off + udp_len > len(frame):
            return None
        udp_seg = frame[udp_off : udp_off + udp_len]
        if udp_csum != 0:
            pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, udp_len)
            if _ones_comp_checksum(pseudo + udp_seg) != 0:
                return None

        dns_req = udp_seg[8:]
        if len(dns_req) < 27:
            return None
        txid = struct.unpack_from("!H", dns_req, 0)[0]
        qname_expected = b"\x06fermix\x02os\x00"
        if dns_req[12 : 12 + len(qname_expected)] != qname_expected:
            return None

        # Craft RFC 1035 DNS Response with compression pointer 0xC0 0x0C -> 10.0.2.42
        dns_resp = (
            struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
            + qname_expected
            + struct.pack("!HH", 1, 1)
            + b"\xC0\x0C"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + K13_RESOLVED_IP
        )
        resp_udp_len = 8 + len(dns_resp)
        udp_hdr0 = struct.pack("!HHHH", 53, src_port, resp_udp_len, 0)
        resp_udp_csum = _udp_checksum(K13_GW_IP, src_ip, udp_hdr0 + dns_resp)
        udp_pkt = struct.pack("!HHHH", 53, src_port, resp_udp_len, resp_udp_csum) + dns_resp

        ip_total_len = 20 + len(udp_pkt)
        ip_hdr0 = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_total_len,
            txid,
            0x4000,
            64,
            17,
            0,
            K13_GW_IP,
            src_ip,
        )
        ip_csum = _ones_comp_checksum(ip_hdr0)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_total_len,
            txid,
            0x4000,
            64,
            17,
            ip_csum,
            K13_GW_IP,
            src_ip,
        )
        eth_hdr = src_mac + K13_GW_MAC + struct.pack("!H", 0x0800)
        return ("dns", eth_hdr + ip_hdr + udp_pkt)

    return None


class VirtioNetUdpPeer:
    """Deterministic zero-dep local UDP peer emulating ARP gateway + DNS responder for QEMU."""

    def __init__(self) -> None:
        self.peer_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.peer_sock.bind(("127.0.0.1", 0))
        self.peer_sock.settimeout(0.1)
        self.peer_port: int = int(self.peer_sock.getsockname()[1])

        # Reserve an unused ephemeral local port for QEMU's socket backend.
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        self.qemu_port: int = int(probe.getsockname()[1])
        probe.close()

        self.arp_replies = 0
        self.dns_replies = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.peer_sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                break
            res = build_k13_peer_reply(data)
            if res is None:
                continue
            kind, reply = res
            self.peer_sock.sendto(reply, addr)
            if kind == "arp":
                self.arp_replies += 1
            elif kind == "dns":
                self.dns_replies += 1

    def stop(self) -> None:
        self._stop.set()
        self.peer_sock.close()
        self._thread.join(timeout=2.0)


def boot_in_qemu(kernel_elf: Path) -> None:
    qemu_bin = shutil.which("qemu-system-x86_64")
    if not qemu_bin:
        raise RuntimeError("`qemu-system-x86_64` not found on PATH.")

    virtio_img = kernel_elf.parent / "virtio_blk.img"
    virtio_img.write_bytes(build_virtio_disk_image())

    core_pkg = kernel_elf.parent / "core.fmxpkg"
    pkg_bytes = build_core_fmxpkg(core_pkg)
    pkg_sha256 = compute_package_sha256(pkg_bytes)
    verify_package_bytes(pkg_bytes, expected_sha256=pkg_sha256)
    (kernel_elf.parent / "core.fmxpkg.sha256").write_text(
        f"{pkg_sha256}  core.fmxpkg\n", encoding="utf-8"
    )
    print(
        f"[fermix-os] packed {core_pkg} ({len(pkg_bytes)} bytes, sha256={pkg_sha256}) "
        "for Multiboot @assets"
    )

    net_peer = VirtioNetUdpPeer()
    net_peer.start()

    qemu_log = kernel_elf.parent / "qemu.log"
    cmd = [
        qemu_bin,
        "-kernel",
        str(kernel_elf),
        "-initrd",
        str(core_pkg),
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
        "-netdev",
        f"socket,id=fmxnet0,udp=127.0.0.1:{net_peer.peer_port},localaddr=127.0.0.1:{net_peer.qemu_port}",
        "-device",
        "virtio-net-pci,netdev=fmxnet0,disable-legacy=on,disable-modern=off,mac=52:54:00:12:34:56",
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
    finally:
        net_peer.stop()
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
    expected_sha_marker = f"sha256={pkg_sha256} ro_cap=1 PASS"
    if expected_sha_marker not in output:
        raise RuntimeError(
            f"Boot-measured FMXOSIM SHA-256 mismatch or missing marker: {expected_sha_marker!r}"
        )
    if net_peer.arp_replies < 1 or net_peer.dns_replies < 1:
        raise RuntimeError(
            f"K13 VirtIO-net peer expected real ARP+DNS traffic, got "
            f"arp_replies={net_peer.arp_replies} dns_replies={net_peer.dns_replies}"
        )
    verify_persisted_disk_image(virtio_img)
    print(
        f"[fermix-os] K13 VIRTIO-NET PEER VERIFIED: arp_replies={net_peer.arp_replies} "
        f"dns_replies={net_peer.dns_replies}"
    )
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
