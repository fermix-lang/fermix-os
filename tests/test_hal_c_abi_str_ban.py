"""Contract test banning `str` parameters on C ABI boundaries in `hal/*.fmx`.

Cross-TU `export "C" fn ...(s: str)` / `extern "C" fn ...(s: str)` declarations
mismatch the Fermix fat-slice vs C pointer lowering and can fault with `#GP`
at runtime. All HAL C-ABI string functions must pass `addr: usize` (or
explicit `(ptr: usize, len: usize)`) and wrap `str` locally in each TU.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HAL_DIR = REPO_ROOT / "hal"

C_ABI_FN_RE = re.compile(
    r'^\s*(?:export|extern)\s+"C"\s+fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>[^)]*)\)',
    re.MULTILINE,
)
STR_PARAM_RE = re.compile(r":\s*str\b")


def find_hal_c_abi_str_params(hal_dir: Path) -> list[str]:
    violations: list[str] = []
    for path in sorted(hal_dir.glob("*.fmx")):
        text = path.read_text(encoding="utf-8")
        for match in C_ABI_FN_RE.finditer(text):
            params = match.group("params")
            if STR_PARAM_RE.search(params):
                line = text.count("\n", 0, match.start()) + 1
                rel = path.relative_to(REPO_ROOT)
                violations.append(
                    f"{rel}:{line}: {match.group(0).strip()}"
                )
    return violations


class HalCAbiStrBanTests(unittest.TestCase):
    def test_hal_directory_has_fmx_files(self) -> None:
        fmx_files = sorted(HAL_DIR.glob("*.fmx"))
        self.assertGreater(len(fmx_files), 0, "Expected at least one hal/*.fmx file")

    def test_no_hal_c_abi_fn_accepts_str_param(self) -> None:
        violations = find_hal_c_abi_str_params(HAL_DIR)
        self.assertEqual(
            violations,
            [],
            "Cross-TU C-ABI functions in hal/*.fmx must not take `str` parameters:\n"
            + "\n".join(violations),
        )

    def test_expected_addr_exports_present(self) -> None:
        uefi_abi = (HAL_DIR / "uefi_abi.fmx").read_text(encoding="utf-8")
        x86_core = (HAL_DIR / "x86_core.fmx").read_text(encoding="utf-8")
        uefi_boot = (HAL_DIR / "uefi_boot.fmx").read_text(encoding="utf-8")
        x86_boot = (HAL_DIR / "x86_boot.fmx").read_text(encoding="utf-8")

        self.assertIn('export "C" fn uefi_serial_puts_addr(addr: usize)', uefi_abi)
        self.assertIn('extern "C" fn uefi_serial_puts_addr(addr: usize);', uefi_boot)
        self.assertIn('export "C" fn fermix_os_serial_write(s_addr: usize)', x86_core)
        self.assertIn('export "C" fn fermix_os_panic_addr(addr: usize)', x86_core)
        self.assertIn('extern "C" fn fermix_os_serial_write(s_addr: usize);', x86_boot)
        self.assertIn('extern "C" fn fermix_os_panic_addr(addr: usize);', x86_boot)


if __name__ == "__main__":
    unittest.main()
