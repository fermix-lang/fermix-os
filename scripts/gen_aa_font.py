#!/usr/bin/env python3
"""Generate 4-bit AA Noto Sans CJK SC font binary (`assets/fonts/aa_noto_cjk15.bin`)."""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path
from typing import Any

from pack_fmxpkg import FMXFONT_ZH16_MAGIC, pack_aa_font_binary

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FONT_PATH = Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
DEFAULT_FONT_INDEX = 2  # Noto Sans CJK SC Regular
DEFAULT_OUT_PATH = ROOT / "assets" / "fonts" / "aa_noto_cjk15.bin"
FONT_SIZE_PX = 15
FONT_LINE_HEIGHT = 18
FONT_BASELINE = 14

EXTRA_UI_CHARS = (
    "·—…、。，：；！？（）【】《》“”‘’•✓×−□"
    "菜单应用程序终端文件管理器系统监视器硬件与诊断重启关机电源"
    "主目录能力视图位置收藏夹搜索名称大小类型权限内容预览只读读写"
    "核心拓扑处理器内存显存双缓冲鼠标键盘端口驱动就绪等待收包重扫"
    "常用命令查看目录读取文件活跃句柄调度压测状态清空帮助"
    "纯能力微内核运行无磁盘写入快捷栏点击直接输入"
    "拒绝禁止全局根目录请使用未知错误不存在被拒绝不足"
    "正在重新启动请稍候通过未检测到控制器后备模式"
    "性能核能效核负载占用总计可用实时拓扑帧率刷新窗口"
    "最小化最大化关闭还原桌面面板时间任务栏开始"
    "普通文件目录项只读视图句柄表隔离零根权限安全"
    "示例文档硬件信息简介欢迎使用薄荷暗色主题"
    "点击左侧菜单栏或快捷图标打开应用拖曳标题栏移动窗口"
    "无文件空目录已选中字节扇区活动在线离线上下左右角落"
)


def extract_c_string_codepoints(source_path: Path) -> set[int]:
    """Extract all non-ASCII codepoints from C string literals (raw UTF-8 or \\xNN)."""
    if not source_path.is_file():
        return set()
    text = source_path.read_text(encoding="utf-8")
    cps: set[int] = set()
    for ch in text:
        if ord(ch) > 0x7F:
            cps.add(ord(ch))
    for match in re.finditer(r'"((?:[^"\\]|\\.)*)"', text):
        lit = match.group(1)
        if "\\x" not in lit:
            continue
        try:
            decoded = (
                lit.encode("latin1")
                .decode("unicode_escape")
                .encode("latin1")
                .decode("utf-8")
            )
        except UnicodeDecodeError:
            continue
        for ch in decoded:
            if ord(ch) > 0x7F:
                cps.add(ord(ch))
    return cps


def extract_zh16_bin_codepoints(zh16_bin: Path) -> set[int]:
    """Preserve every codepoint present in canonical `assets/fonts/zh16.bin`."""
    if not zh16_bin.is_file():
        return set()
    raw = zh16_bin.read_bytes()
    if len(raw) < 16 or not raw.startswith(FMXFONT_ZH16_MAGIC):
        return set()
    _, count, stride = struct.unpack_from("<8sII", raw, 0)
    if stride != 36 or 16 + count * stride > len(raw):
        return set()
    return {
        struct.unpack_from("<I", raw, 16 + idx * stride)[0]
        for idx in range(count)
    }


def collect_codepoints(root: Path) -> list[int]:
    """Collect sorted unique codepoints: printable ASCII + UI CJK + canonical zh16.bin."""
    cps: set[int] = set(range(0x20, 0x7F))
    for ch in EXTRA_UI_CHARS:
        cps.add(ord(ch))
    cps.update(extract_zh16_bin_codepoints(root / "assets" / "fonts" / "zh16.bin"))
    cps.update(extract_c_string_codepoints(root / "boot" / "uefi_x86_64" / "efi_boot.c"))
    return sorted(cps)


def rasterize_glyph(
    font: Any, cp: int
) -> tuple[int, int, int, int, int, bytes]:
    """Rasterize one codepoint to tight 4-bit packed grayscale alpha nibbles."""
    from PIL import Image, ImageDraw  # type: ignore[import-not-found]

    ch = chr(cp)
    adv_f = float(font.getlength(ch))
    advance = max(1, int(round(adv_f)))

    if ch == " ":
        return 0, 0, 0, 0, advance, b""

    canvas_w = 32
    canvas_h = 32
    origin_x = 4
    origin_y = 4 + FONT_BASELINE
    img = Image.new("L", (canvas_w, canvas_h), 0)
    draw = ImageDraw.Draw(img)
    draw.text((origin_x, origin_y), ch, fill=255, font=font, anchor="ls")

    bbox = img.getbbox()
    if bbox is None:
        return 0, 0, 0, 0, advance, b""

    x0, y0, x1, y1 = bbox
    gw = x1 - x0
    gh = y1 - y0
    xoff = x0 - origin_x
    yoff = y0 - 4

    gw = min(gw, 31)
    gh = min(gh, 31)
    xoff = max(-16, min(16, xoff))
    yoff = max(-8, min(24, yoff))

    cropped = img.crop((x0, y0, x0 + gw, y0 + gh))
    raw = list(cropped.getdata())
    nibbles = [(v * 15 + 127) // 255 for v in raw]

    packed = bytearray()
    for i in range(0, len(nibbles), 2):
        hi = nibbles[i] & 0x0F
        lo = (nibbles[i + 1] & 0x0F) if (i + 1) < len(nibbles) else 0
        packed.append((hi << 4) | lo)

    return gw, gh, xoff, yoff, advance, bytes(packed)


def generate_binary(
    font_path: Path,
    font_index: int,
    out_path: Path,
    codepoints: list[int],
) -> tuple[int, int]:
    """Bake 4-bit anti-aliased font atlas into a portable `FMXAAFT\\0` binary asset."""
    from PIL import ImageFont

    font = ImageFont.truetype(str(font_path), FONT_SIZE_PX, index=font_index)

    entries: list[tuple[int, int, int, int, int, int, int]] = []
    pixel_blob = bytearray()

    for cp in codepoints:
        gw, gh, xoff, yoff, advance, packed = rasterize_glyph(font, cp)
        data_off = len(pixel_blob)
        pixel_blob.extend(packed)
        entries.append((cp, data_off, gw, gh, xoff, yoff, advance))

    blob = pack_aa_font_binary(
        entries,
        bytes(pixel_blob),
        font_size=FONT_SIZE_PX,
        line_height=FONT_LINE_HEIGHT,
        baseline=FONT_BASELINE,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return len(entries), len(pixel_blob)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate 4-bit anti-aliased Noto Sans CJK SC FMXAAFT binary asset."
    )
    parser.add_argument("--font", type=Path, default=DEFAULT_FONT_PATH)
    parser.add_argument("--index", type=int, default=DEFAULT_FONT_INDEX)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_PATH)
    args = parser.parse_args()

    if not args.font.is_file():
        print(f"Font file not found: {args.font}", file=sys.stderr)
        return 1

    codepoints = collect_codepoints(ROOT)
    glyph_count, pixel_bytes = generate_binary(args.font, args.index, args.out, codepoints)
    print(
        f"[gen_aa_font] wrote {args.out} "
        f"({glyph_count} glyphs, {pixel_bytes} packed 4-bit bytes, "
        f"{args.out.stat().st_size} binary bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
