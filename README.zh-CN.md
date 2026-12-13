<h3><a href="README.md">English</a> | 简体中文</h3>

# Fermix OS 操作系统内核（`fermix-lang/fermix-os`）

[![CI](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20OR%20MulanPSL--2.0-blue.svg)](LICENSE-MULAN)

使用 **Fermix** 从零手搓的裸机 **`x86_64` 操作系统内核**——`fermix-lang` 生态的标志性「**终极狗粮（Ultimate Dogfooding）**」独立仓库。

## 类 GNU 清晰分仓架构

借鉴 GNU 将编译器、用户态软件与操作系统内核严格解耦的工程哲学，`fermix-lang` 组织按职责拆分为四个独立仓库：

| 层级 | 仓库 | 类比 | 核心职责 |
| --- | --- | --- | --- |
| **编译器与语言本体** | [`fermix-lang/fermix`](https://github.com/fermix-lang/fermix) | GCC 与语言规范 | 零 Rust Stage-1 自举编译器、`SPEC.md`、`"FMX1"` 弹性 ABI |
| **用户态软件与基础库** | [`fermix-lang/fermix-wheels`](https://github.com/fermix-lang/fermix-wheels) | GNU Coreutils 与系统库 | 纯 Fermix 真实业务软件与协议/编解码轮子 |
| **操作系统内核（本仓）** | **`fermix-lang/fermix-os`** | 独立 OS 内核 | 裸机 `x86_64` 内核，由 QEMU 自动化引导与回归压测 |
| **形式化证明** | [`fermix-lang/fermix-formal`](https://github.com/fermix-lang/fermix-formal) | 形式化元理论 | Lean 4 内存安全与 MVS 健全性证明 |

## 当前里程碑 · M0 裸机引导与纯 Fermix 物理帧分配器

- **零 Rust 工具链契约**：仅通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位 Commit SHA，直接拉取纯文本 ISO C23 引导种子构建 `fermix1`。
- **真实 `x86_64` 长模式引导**：最小 Multiboot1 启动跳板（`boot/x86_64/multiboot.S` + `linker.ld`）建立 2 MiB 恒等映射页表（`PML4` → `PDPT` → `PD`）、切入 64 位长模式、初始化 COM1（`0x3F8`）串口，随后转入纯 Fermix 入口 `fermix_kmain()`。
- **纯 Fermix 内核逻辑（`kernel/src/kmain.fmx`）**：100% 安全 Fermix（零 `raw(FFI)`、零 `extern "C"`、零 `libc`），实现带默认越界守卫的 256 帧（1 MiB）物理页帧位图分配器（`FrameAllocator`），覆盖分配、释放、二次释放拦截、耗尽与回收全链路。
- **显式追踪 Phase 2 编译器缺口**：在 [`fermix-lang/fermix#32`](https://github.com/fermix-lang/fermix/issues/32)（`--freestanding`、可插拔 `fermix_trap`、MMIO `volatile`、裸机 `raw(Asm)`）落地前，仅保留最小可审计的 `boot/freestanding_shim/` 头文件桥接至裸机 `fermix_os_panic()`，待编译器特性到位后立刻删除，绝不静默绕过。
- **QEMU 自动化 CI 门禁**：每次推送与 PR 均自动构建 `fermix-os.elf` 并在 `qemu-system-x86_64` 中无头启动，断言 COM1 串口输出与 ISA debug-exit 退出码（`33`）。

## 快速开始（Linux / WSL，需 GCC 与 QEMU）

```bash
# 1. 运行治理门禁与脚手架单测
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. 零 Rust 引导 fermix1、构建裸机内核并启动 QEMU 自动化验证
python3 scripts/build_and_boot_qemu.py

# 本地联调尚未合入的编译器分支：
python3 scripts/build_and_boot_qemu.py --fermix-dir ../fermix
```

## 协作与治理

- 内核工程红线与裸机边界：[AGENTS.md](AGENTS.md)
- 公开路线图与裸机编译器追踪：[Discussion #33](https://github.com/fermix-lang/fermix/discussions/33) · [Issue #32（`--freestanding`）](https://github.com/fermix-lang/fermix/issues/32)
- 组织治理与社区默认规范：[`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## 开源协议

本项目采用双协议发布，使用者可任选其一遵守：

- Apache License, Version 2.0（[LICENSE](LICENSE)）
- 木兰宽松许可证第 2 版（[LICENSE-MULAN](LICENSE-MULAN)）
