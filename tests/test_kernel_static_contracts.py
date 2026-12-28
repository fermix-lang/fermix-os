"""QEMU-free static contract audit for Fermix OS kernel/HAL boundaries and docs.

These tests mechanically inspect `kernel/src/*.fmx`, `hal/*.fmx`, `boot/`, and the
bilingual architecture/README documents. They never launch QEMU/KVM and never
modify kernel, HAL, boot, or userland sources.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KERNEL_SRC = ROOT / "kernel" / "src"
HAL_DIR = ROOT / "hal"
BOOT_DIR = ROOT / "boot"
DOCS_DIR = ROOT / "docs"

BOOT_ASM_LINE_BUDGET = 1000
PRIVILEGED_RE = re.compile(r"\b(raw|using)\s*\(\s*(Asm|FFI)\s*\)")
LINE_COMMENT_RE = re.compile(r"//[^\n]*")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
EXTERN_C_RE = re.compile(r'\bextern\s+"C"')
AS_VOID_RE = re.compile(r"\bas\s+\*void\b")
LOOP_ANY_RE = re.compile(r"\bloop\s*\(")
LOOP_BOUNDED_RE = re.compile(r"\bloop\s*\(\s*max\s*=\s*\d+\s*\)")
WHILE_RE = re.compile(r"^\s*while\b", re.MULTILINE)
MODULE_REF_RE = re.compile(r"(?:kernel/src|hal)/[A-Za-z0-9_]+\.fmx")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
ATTR_RE = re.compile(r"@[A-Za-z_][A-Za-z0-9_]*")

# Exact privilege boundary allowlist derived from the audited tree.
# kernel/src must stay 100% free of raw(Asm)/using(Asm)/raw(FFI)/using(FFI).
ALLOWED_PRIVILEGED_USAGE: dict[str, frozenset[str]] = {
    "hal/uefi_abi.fmx": frozenset({"raw(Asm)", "using(Asm)"}),
    "hal/uefi_boot.fmx": frozenset({"raw(FFI)", "using(FFI)", "raw(Asm)"}),
    "hal/x86_boot.fmx": frozenset({"raw(FFI)", "using(FFI)", "raw(Asm)"}),
    "hal/x86_core.fmx": frozenset({"raw(Asm)", "using(Asm)", "raw(FFI)"}),
    "hal/xhci.fmx": frozenset(
        {"using(Asm)", "raw(Asm)", "using(FFI)", "raw(FFI)"}
    ),
}

# Modules that must stay strictly loop(max = N) only (no unbounded `while`).
STRICT_BOUNDED_MODULES: frozenset[str] = frozenset(
    {
        "cap",
        "desktop_iso",
        "elf64",
        "fb",
        "filer",
        "fmx_crc32",
        "fmxpkg",
        "heap",
        "hid",
        "host_bridge",
        "hybrid_sched",
        "net_dns",
        "panel",
        "pmm",
        "smp",
        "spsc",
        "terminal",
        "uefi_desktop",
        "uefi_desktop_font",
        "uefi_desktop_apps",
        "virtio",
        "virtio_net",
        "vmm",
        "wm_comp",
    }
)

REQUIRED_KERNEL_ATTRS: dict[str, frozenset[str]] = {
    "desktop_iso": frozenset({"@no_recursion", "@checked_add"}),
    "elf64": frozenset({"@no_recursion"}),
    "fmx_crc32": frozenset({"@no_recursion", "@checked_add"}),
    "fmxpkg": frozenset({"@no_recursion", "@checked_add"}),
    "host_bridge": frozenset({"@no_recursion"}),
    "net_dns": frozenset({"@no_recursion", "@checked_add"}),
    "uefi_desktop": frozenset({"@no_recursion", "@copy_slice"}),
    "uefi_desktop_font": frozenset({"@no_recursion", "@fill_slice"}),
    "uefi_desktop_apps": frozenset({"@no_recursion", "@copy_slice"}),
    "virtio": frozenset({"@no_recursion", "@bitfield", "@mmio"}),
    "virtio_net": frozenset({"@no_recursion", "@bitfield", "@mmio"}),
}

REQUIRED_HAL_ATTRS: dict[str, frozenset[str]] = {
    "uefi_boot": frozenset({"@align"}),
    "x86_boot": frozenset({"@align"}),
    "x86_core": frozenset({"@align", "@packed"}),
    "xhci": frozenset({"@align", "@packed"}),
}

DOC_PATHS: tuple[str, ...] = (
    "README.md",
    "README.zh-CN.md",
    "docs/ARCHITECTURE.md",
    "docs/ARCHITECTURE.zh-CN.md",
)

REQUIRED_DOC_NAV_TARGETS: tuple[str, ...] = (
    "docs/ARCHITECTURE.md",
    "docs/ARCHITECTURE.zh-CN.md",
    "docs/COMPAT_BRIDGE_SPEC.md",
)


def _strip_comments(text: str) -> str:
    no_block = BLOCK_COMMENT_RE.sub(" ", text)
    return LINE_COMMENT_RE.sub(" ", no_block)


def _strip_comments_keep_lines(text: str) -> str:
    return "\n".join(
        "" if line.lstrip().startswith("//") else line for line in text.splitlines()
    )


def _fmx_files(directory: Path) -> list[Path]:
    return sorted(directory.glob("*.fmx"))


def _privileged_usage(text: str) -> set[str]:
    usage: set[str] = set()
    for match in PRIVILEGED_RE.finditer(_strip_comments(text)):
        usage.add(f"{match.group(1)}({match.group(2)})")
    return usage


def _assert_local_links_resolve(test: unittest.TestCase, doc_path: Path) -> None:
    raw = doc_path.read_text(encoding="utf-8")
    stripped = INLINE_CODE_RE.sub("", FENCED_CODE_RE.sub("", raw))
    for raw_target in LINK_RE.findall(stripped):
        target = raw_target.strip().strip("<>").split()[0] if raw_target.strip() else ""
        target = target.split("#", 1)[0]
        if not target or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
            continue
        candidate = Path(target.lstrip("/"))
        test.assertTrue(
            (ROOT / candidate).exists() or (doc_path.parent / candidate).exists(),
            f"{doc_path.relative_to(ROOT)}: broken local markdown link `{target}`",
        )


class KernelStaticContractAudit(unittest.TestCase):
    def test_zero_c_tcb_and_boot_assembly_boundary(self) -> None:
        kernel_files = sorted(p for p in KERNEL_SRC.rglob("*") if p.is_file())
        self.assertTrue(kernel_files, "kernel/src must not be empty")
        for path in kernel_files:
            self.assertEqual(
                path.suffix,
                ".fmx",
                f"{path.relative_to(ROOT)}: kernel/src may contain only pure Fermix *.fmx",
            )

        boot_files = sorted(p for p in BOOT_DIR.rglob("*") if p.is_file())
        self.assertTrue(boot_files, "boot/ must contain assembly trampolines")
        asm_lines = 0
        for path in boot_files:
            self.assertIn(
                path.suffix,
                {".S", ".ld"},
                f"{path.relative_to(ROOT)}: boot/ allows only *.S and *.ld files",
            )
            self.assertNotIn(
                path.suffix,
                {".c", ".h"},
                f"{path.relative_to(ROOT)}: C sources/headers are forbidden under boot/",
            )
            if path.suffix == ".S":
                asm_lines += len(path.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(asm_lines, BOOT_ASM_LINE_BUDGET)
        self.assertFalse((BOOT_DIR / "freestanding_shim").exists())
        self.assertTrue((BOOT_DIR / "x86_64" / "multiboot.S").is_file())
        self.assertTrue((BOOT_DIR / "x86_64" / "isr.S").is_file())
        self.assertTrue((BOOT_DIR / "x86_64" / "ap_trampoline.S").is_file())
        self.assertTrue((BOOT_DIR / "x86_64" / "linker.ld").is_file())
        self.assertTrue((BOOT_DIR / "uefi_x86_64" / "uefi_ap_tramp.S").is_file())

        isr_text = (BOOT_DIR / "x86_64" / "isr.S").read_text(encoding="utf-8")
        self.assertIn("swapgs", isr_text)
        self.assertIn("syscall_entry", isr_text)

    def test_privileged_raw_asm_ffi_module_allowlist_is_exact(self) -> None:
        observed: dict[str, frozenset[str]] = {}
        for directory, prefix in ((KERNEL_SRC, "kernel/src"), (HAL_DIR, "hal")):
            for path in _fmx_files(directory):
                usage = _privileged_usage(path.read_text(encoding="utf-8"))
                if usage:
                    observed[f"{prefix}/{path.name}"] = frozenset(usage)

        self.assertEqual(
            observed,
            ALLOWED_PRIVILEGED_USAGE,
            "raw(Asm)/using(Asm)/raw(FFI)/using(FFI) usage drifted from the allowlist",
        )
        self.assertFalse(
            any(key.startswith("kernel/src/") for key in observed),
            "kernel/src modules must remain 100% safe Fermix",
        )

        for path in _fmx_files(KERNEL_SRC):
            cleaned = _strip_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(
                EXTERN_C_RE.search(cleaned),
                f"{path.relative_to(ROOT)}: kernel/src must not use extern \"C\"",
            )
            self.assertIsNone(
                AS_VOID_RE.search(cleaned),
                f"{path.relative_to(ROOT)}: kernel/src must not cast `as *void`",
            )

    def test_hal_fermix_trap_code_contract_exists(self) -> None:
        x86_core = (HAL_DIR / "x86_core.fmx").read_text(encoding="utf-8")
        uefi_abi = (HAL_DIR / "uefi_abi.fmx").read_text(encoding="utf-8")
        declaration = 'export "C" fn fermix_trap_code(code: u32) using (Mem, Asm) {'
        self.assertIn(declaration, x86_core)
        self.assertIn(declaration, uefi_abi)
        for path in (*_fmx_files(KERNEL_SRC), *_fmx_files(HAL_DIR)):
            text = _strip_comments(path.read_text(encoding="utf-8"))
            self.assertNotIn(
                "fermix_os_trap",
                text,
                f"{path.relative_to(ROOT)}: legacy fermix_os_trap must be removed",
            )
            self.assertNotIn(
                "fmx_trap_handler",
                text,
                f"{path.relative_to(ROOT)}: legacy fmx_trap_handler must not appear",
            )
        for path in _fmx_files(KERNEL_SRC):
            self.assertNotIn(
                "fermix_trap_code",
                path.read_text(encoding="utf-8"),
                f"{path.relative_to(ROOT)}: trap exit must stay in HAL, not kernel",
            )

    def test_fmx1_vwt_alignment_and_export_c_pointer_guards(self) -> None:
        expected_fields = (
            "magic: u32,",
            "vwt_size: u32,",
            "flags: u32,",
            "abi_minor: u16,",
            "proof_alg: u16,",
            "size: u64,",
            "align: u64,",
            "stride: u64,",
            "proof_hash: [u8; 32],",
            "init_default: usize,",
            "init_with_copy: usize,",
            "assign_with_copy: usize,",
            "destroy: usize,",
            "init_with_take: usize,",
            "assign_with_take: usize,",
            "reserved: [u64; 2],",
        )
        vwt_defs: list[str] = []
        for path in (*_fmx_files(KERNEL_SRC), *_fmx_files(HAL_DIR)):
            cleaned = _strip_comments(path.read_text(encoding="utf-8"))
            self.assertNotIn(
                "827870534",
                cleaned,
                f"{path.relative_to(ROOT)}: stale LE VWT magic",
            )
            self.assertNotIn(
                "0x31584D46",
                cleaned,
                f"{path.relative_to(ROOT)}: non-canonical LE FMX1 magic",
            )
            if re.search(r"\bstruct\s+Fmx1Vwt\s*\{", cleaned):
                vwt_defs.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(
            vwt_defs,
            ["kernel/src/fmx1_vwt.fmx"],
            "struct Fmx1Vwt must have exactly one canonical SSOT definition",
        )

        fmx1_ssot = (KERNEL_SRC / "fmx1_vwt.fmx").read_text(encoding="utf-8")
        self.assertIn("const FMX1_MAGIC: u32 = 0x464D5831;", fmx1_ssot)
        match = re.search(r"struct Fmx1Vwt \{(.*?)\}", fmx1_ssot, re.DOTALL)
        self.assertIsNotNone(match, "kernel/src/fmx1_vwt.fmx: missing struct Fmx1Vwt")
        body = match.group(1) if match else ""
        cursor = 0
        for field in expected_fields:
            pos = body.find(field, cursor)
            self.assertGreaterEqual(
                pos,
                0,
                f"kernel/src/fmx1_vwt.fmx: Fmx1Vwt missing/misordered field `{field}`",
            )
            cursor = pos + len(field)

        for rel in (
            "kernel/src/domain_drv.fmx",
            "kernel/src/desktop_iso.fmx",
            "hal/uefi_boot.fmx",
            "hal/x86_boot.fmx",
        ):
            text = _strip_comments((ROOT / rel).read_text(encoding="utf-8"))
            self.assertIn("fmx1_vwt.fmx", text, f"{rel}: must import fmx1_vwt.fmx SSOT")
            self.assertIn("FMX1_MAGIC", text, f"{rel}: must reference canonical FMX1_MAGIC")

        for rel in (
            "kernel/src/fmxpkg.fmx",
            "kernel/src/desktop_iso.fmx",
            "kernel/src/host_bridge.fmx",
        ):
            text = _strip_comments((ROOT / rel).read_text(encoding="utf-8"))
            self.assertIn("fmx_crc32.fmx", text, f"{rel}: must import fmx_crc32.fmx SSOT")
            self.assertNotIn("0xEDB88320", text, f"{rel}: duplicated CRC-32 polynomial")
            self.assertNotIn("fn crc32_update_byte", text, f"{rel}: duplicated CRC-32 helper")

        fmxpkg_src = _strip_comments((KERNEL_SRC / "fmxpkg.fmx").read_text(encoding="utf-8"))
        vfs_src = _strip_comments((KERNEL_SRC / "vfs.fmx").read_text(encoding="utf-8"))
        self.assertIn("0x4F584D46", fmxpkg_src)
        self.assertIn("0x004D4953", fmxpkg_src)
        self.assertNotIn("0x50584D46", fmxpkg_src)
        self.assertNotIn("0x0031474B", fmxpkg_src)
        self.assertIn("0x4F", vfs_src)
        self.assertIn("0x53", vfs_src)
        self.assertIn("0x49", vfs_src)
        self.assertNotIn("0x50", vfs_src)

        uefi_abi = (HAL_DIR / "uefi_abi.fmx").read_text(encoding="utf-8")
        x86_core = (HAL_DIR / "x86_core.fmx").read_text(encoding="utf-8")
        self.assertIn("if dst == 0 || n == 0 {", uefi_abi)
        self.assertIn("if dst == 0 || src == 0 || n == 0 || dst == src {", uefi_abi)
        self.assertIn("if present == 0 || addr == 0 {", uefi_abi)
        self.assertIn("if dst == 0 || n == 0 {", x86_core)
        self.assertIn("if dst == 0 || src == 0 || n == 0 || dst == src {", x86_core)
        self.assertIn("if buf == 0 || len == 0 {", x86_core)
        self.assertIn("if s_addr == 0 {", x86_core)

    def test_bounded_loops_and_safety_attributes_hold(self) -> None:
        for path in _fmx_files(KERNEL_SRC):
            cleaned = _strip_comments_keep_lines(path.read_text(encoding="utf-8"))
            all_loops = len(LOOP_ANY_RE.findall(cleaned))
            bounded = len(LOOP_BOUNDED_RE.findall(cleaned))
            self.assertEqual(
                all_loops,
                bounded,
                f"{path.name}: every kernel `loop(...)` must be `loop(max = N)`",
            )
            if path.stem in STRICT_BOUNDED_MODULES:
                self.assertIsNone(
                    WHILE_RE.search(cleaned),
                    f"{path.name}: hot-path module must use loop(max = N), not while",
                )
                self.assertGreater(
                    bounded, 0, f"{path.name}: expected bounded loop usage"
                )

            required = REQUIRED_KERNEL_ATTRS.get(path.stem, frozenset())
            attrs = set(ATTR_RE.findall(cleaned))
            missing = sorted(required - attrs)
            self.assertEqual(
                missing,
                [],
                f"{path.name}: missing required safety attributes {missing}",
            )

        for path in _fmx_files(HAL_DIR):
            required = REQUIRED_HAL_ATTRS.get(path.stem, frozenset())
            attrs = set(ATTR_RE.findall(path.read_text(encoding="utf-8")))
            missing = sorted(required - attrs)
            self.assertEqual(
                missing,
                [],
                f"{path.name}: missing required HAL attributes {missing}",
            )

        # Interrupt/MMIO drivers must keep typed @mmio access on bounded loop paths.
        for name in ("virtio.fmx", "virtio_net.fmx"):
            text = (KERNEL_SRC / name).read_text(encoding="utf-8")
            self.assertIn("@mmio_read", text)
            self.assertIn("@mmio_write", text)

    def test_docs_cover_every_kernel_and_hal_module_and_links_resolve(self) -> None:
        actual_modules = {
            f"kernel/src/{p.name}" for p in _fmx_files(KERNEL_SRC)
        } | {f"hal/{p.name}" for p in _fmx_files(HAL_DIR)}
        self.assertEqual(len(actual_modules), 36)

        for rel in DOC_PATHS:
            doc_path = ROOT / rel
            self.assertTrue(doc_path.is_file(), f"missing required document: {rel}")
            text = doc_path.read_text(encoding="utf-8")
            referenced = set(MODULE_REF_RE.findall(text))
            missing = sorted(actual_modules - referenced)
            unknown = sorted(referenced - actual_modules)
            self.assertEqual(missing, [], f"{rel}: missing module entries {missing}")
            self.assertEqual(unknown, [], f"{rel}: references nonexistent modules {unknown}")
            _assert_local_links_resolve(self, doc_path)

        for rel in ("README.md", "README.zh-CN.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            for target in REQUIRED_DOC_NAV_TARGETS:
                self.assertIn(
                    target,
                    text,
                    f"{rel}: missing docs navigation link `{target}`",
                )

        self.assertTrue((DOCS_DIR / "ARCHITECTURE.md").is_file())
        self.assertTrue((DOCS_DIR / "ARCHITECTURE.zh-CN.md").is_file())
        self.assertTrue((DOCS_DIR / "COMPAT_BRIDGE_SPEC.md").is_file())

    def test_virtio_net_tx_timeout_and_rx_desc_bounds_contracts(self) -> None:
        src = (KERNEL_SRC / "virtio_net.fmx").read_text(encoding="utf-8")
        tx_start = src.index('export "C" fn fermix_virtio_net_tx(')
        rx_start = src.index('export "C" fn fermix_virtio_net_rx_poll(')
        rx_end = src.index("// 2. Minimal Ethernet", rx_start)
        tx_body = src[tx_start:rx_start]
        rx_body = src[rx_start:rx_end]

        # TX timeout: advance local avail_idx with the published ring before
        # returning -2, and only count packets on the success path.
        self.assertRegex(
            tx_body,
            r"st\.tx_avail_idx = next_idx;\s*"
            r"if done == 0 \{(?:\s*//[^\n]*\n)*\s*return -2;\s*\}\s*"
            r"st\.tx_packets \+= 1;\s*return 0;",
        )

        # RX bounds: corrupt desc_id rejects with len=0, negative status, and
        # no rx_packets increment (no fallthrough to the success tail).
        self.assertRegex(
            rx_body,
            r"if \(desc_id as usize\) >= RX_SLOT_COUNT \{\s*"
            r"(?://[^\n]*\n\s*)*out_frame\.len = 0;\s*return -2;\s*\}",
        )
        guard_pos = rx_body.index("if (desc_id as usize) >= RX_SLOT_COUNT {")
        count_pos = rx_body.index("st.rx_packets += 1;")
        len_pos = rx_body.index("out_frame.len = eth_len as u32;")
        self.assertLess(guard_pos, count_pos)
        self.assertLess(guard_pos, len_pos)
        self.assertNotIn("if (desc_id as usize) < RX_SLOT_COUNT", rx_body)


if __name__ == "__main__":
    unittest.main()
