<h3><a href="README.md">English</a> | 简体中文</h3>

# Fermix OS 操作系统内核（`fermix-lang/fermix-os`）

> **Note / 说明** *(last synced at commit `b42c75d` / 最后同步基线：`b42c75d`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

[![CI](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-os/actions/workflows/ci.yml)
[![License: Apache-2.0 WITH LLVM-exception OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20WITH%20LLVM--exception%20OR%20MulanPSL--2.0-blue.svg)](LICENSE-MULAN)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25446058.svg)](https://doi.org/10.5281/zenodo.25446058)

使用 **Fermix** 从零手搓的裸机 **`x86_64` 操作系统内核**——`fermix-lang` 生态的标志性「**终极狗粮（Ultimate Dogfooding）**」独立仓库。

## 类 GNU 清晰分仓架构

借鉴 GNU 将编译器、用户态软件与操作系统内核严格解耦的工程哲学，`fermix-lang` 组织按职责拆分为四个独立仓库：

| 层级 | 仓库 | 类比 | 核心职责 |
| --- | --- | --- | --- |
| **编译器与语言本体** | [`fermix-lang/fermix`](https://github.com/fermix-lang/fermix) | GCC 与语言规范 | 零 Rust Stage-1 自举编译器、`SPEC.md`、`"FMX1"` 弹性 ABI |
| **用户态软件与基础库** | [`fermix-lang/fermix-wheels`](https://github.com/fermix-lang/fermix-wheels) | GNU Coreutils 与系统库 | 纯 Fermix 真实业务软件与协议/编解码轮子 |
| **操作系统内核（本仓）** | **`fermix-lang/fermix-os`** | 独立 OS 内核 | 裸机 `x86_64` 内核，由 QEMU 自动化引导与回归压测 |
| **形式化证明** | [`fermix-lang/fermix-formal`](https://github.com/fermix-lang/fermix-formal) | 形式化元理论 | Lean 4 内存安全与 MVS 健全性证明 |

## 当前里程碑 · M1–M4（K1–K13）全链路闭环与 UEFI Live ISO

- **零 Rust 工具链契约**：仅通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位（SHA-1）或 64 位（SHA-256）Commit SHA，直接拉取纯文本 ISO C23 引导种子构建 `fermix1`。
- **零 C `x86_64` 长模式引导、SMP `swapgs` 与 Fermix HAL（`M0` / `K1` / `#37`）**：仅保留 4 个不可约简的纯汇编启动/上下文跳板（`boot/x86_64/multiboot.S`、支持多核 `swapgs` 每核 `GS` 系统调用栈隔离的 `isr.S`、`ap_trampoline.S`、`boot/uefi_x86_64/uefi_ap_tramp.S` 及 `linker.ld`），其余 HAL 全部迁移至 `hal/*.fmx`（`hal/x86_core.fmx`、`hal/x86_boot.fmx`、`hal/uefi_abi.fmx`、`hal/xhci.fmx`、`hal/uefi_boot.fmx`）——**全仓 0 个手写 `.c` 文件、`boot/` 下 0 个 `.h` 文件**。
- **纯 Fermix 内核子系统（`M1` `K2–K4` 与 `M2` `K5–K6`）**：100% 安全 Fermix（零 `raw(FFI)`、零 `extern "C"`、零 `libc`），已落地真实物理页帧分配器（`K2`）、4 级 W^X 页表管理器（`K3`）、Slab + 合并块内核堆（`K4`）、PIT 定时器与轮转内核线程调度器（`K5`），复用 `fermix-wheels` 的无锁 SPSC 环形缓冲（`K6`），以及基于 Fermix `@bitfield`、类型化 `@mmio`、有界循环 `loop(max = N)` 与 `@no_recursion` 实现的 VirtIO 1.0 现代块设备驱动（`K6`）。
- **原生 `--profile=freestanding` 与零 C `fermix_trap_code`（`K7` 与 `#37` 已收官）**：全部 `kernel/src/*.fmx` 与 `hal/*.fmx` 模块均通过 `fermix1 emit --lib --profile=freestanding` 零 `libc` 头文件编译（`boot/freestanding_shim/`、`boot/x86_64/hal.c` 与 `boot/x86_64/fmx_trap.h` 均已删除），由 [`hal/x86_core.fmx`](hal/x86_core.fmx) 原生提供 `fermix_trap_code(code)` 陷阱处理。
- **QEMU 自动化 CI 门禁**：每次推送与 PR 均自动构建 `fermix-os.elf` 并在 `qemu-system-x86_64` 中无头启动，断言 M0–M4、P1、D2–D4 与 L1/L3 全链路 COM1 串口输出与 ISA debug-exit 退出码（`33`）。

### 纯 Fermix 内核模块清单（`kernel/src/*.fmx`）

| 模块 | 里程碑 | 职责 |
| --- | --- | --- |
| [`kernel/src/kmain.fmx`](kernel/src/kmain.fmx) | M0 | 裸机内核入口（`fermix_kmain`）与引导期物理帧分配自检 |
| [`kernel/src/pmm.fmx`](kernel/src/pmm.fmx) | M1 · K2 | 基于 Multiboot1 内存图的物理页帧分配器（支持至 256 MiB / 65,536 帧） |
| [`kernel/src/vmm.fmx`](kernel/src/vmm.fmx) | M1 · K3 | 4 级 `x86_64` 页表管理器（`PML4` → `PDPT` → `PD` → `PT`）与 W^X 权限强制 |
| [`kernel/src/heap.fmx`](kernel/src/heap.fmx) | M1 · K4 | 零 `libc` Slab-32 / Slab-64 + 可合并块内核堆分配器 |
| [`kernel/src/sched.fmx`](kernel/src/sched.fmx) | M2 · K5 | PIT 定时滴答记账与确定性轮转内核线程调度器 |
| [`kernel/src/spsc.fmx`](kernel/src/spsc.fmx) | M2 · K6 | 集成自 `fermix-wheels`（`fmx_spsc`）的无锁 SPSC 环形缓冲（`CAP = 64`） |
| [`kernel/src/virtio.fmx`](kernel/src/virtio.fmx) | M2 · K6 | VirtIO 1.0 现代块设备驱动（`virtio-blk-pci`，`@bitfield`、类型化 `@mmio`、有界轮询与 SPSC DMA 协同） |
| [`kernel/src/cap.fmx`](kernel/src/cap.fmx) | M3 · #11 C1–C4 | 纯能力安全内核（无 `uid`/`root`、`CapTable` 单调衰减、`sink` 显式移交、O(1) 代际吊销、`DirCap` 逃逸截断、一次性提权即焚） |
| [`kernel/src/elf64.fmx`](kernel/src/elf64.fmx) | M3 · K8 & 兼容 L1（`#23`） | 纯 Fermix 静态 ELF64（`ET_EXEC`/`ET_DYN`）校验与多段 W^X `PT_LOAD` 规划器（防整数溢出边界校验与规范用户态地址空间隔离） |
| [`kernel/src/domain_drv.fmx`](kernel/src/domain_drv.fmx) | M3 · K9 & #11 D1–D3 | 可插拔 `IsolationDomain`（`BareMetal` / `Hardware` / `Language`）与 `"FMX1"` 弹性 ABI 驱动在线热升级 |
| [`kernel/src/proc.fmx`](kernel/src/proc.fmx) | M4 · K10 | 每进程独立 `CR3`/PML4 多进程生命周期（`spawn` / `exit` / `wait`）、零环境继承 `CapTable`、单调衰减显式授权与能力门控跨进程 IPC |
| [`kernel/src/vfs.fmx`](kernel/src/vfs.fmx) | M4 · K11 | 纯能力 VFS（仅 `open_at(dir_cap, rel_path)`、零全局 `/`）与基于 VirtIO-blk（`VIRTIO_BLK_T_IN`/`OUT`）的持久化块文件系统（`FMXFS001`），强制 `DirCap` 路径防逃逸与单调权限校验 |
| [`kernel/src/shell.fmx`](kernel/src/shell.fmx) | M4 · K11 | 能力编排串口 Shell（具名能力绑定表、无全局 `cwd`、无 `sudo`，支持 `ls`/`cat`/`write`/`caps`/`upgrade`、`:ro` 权限衰减与一次性驱动热升级即焚） |
| [`kernel/src/smp.fmx`](kernel/src/smp.fmx) | M4 · K12 | 纯 Fermix 多核状态（`SmpState`）、每核 LAPIC/APIC 定时器记账、跨核任务调度/完成统计与跨核 O(1) `CapTable` 代际吊销验证（QEMU `-smp 2`） |
| [`kernel/src/virtio_net.fmx`](kernel/src/virtio_net.fmx) | M4 · K13 | 纯 Fermix VirtIO 1.0 现代网卡驱动（`virtio-net-pci`，`1af4:1041`，`@bitfield`、类型化 `@mmio`、有界 RX/TX 队列）与最小 Ethernet / ARP / IPv4 / UDP 协议栈（含 RFC 791/768 校验和） |
| [`kernel/src/net_dns.fmx`](kernel/src/net_dns.fmx) | M4 · K13 | 狗粮集成自 `fermix-wheels`（`fmx_dns`）的零分配 RFC 1035 DNS 协议解析器（`@bf_get`、`loop(max = 128)`、`@checked_add`、`@no_recursion`），在真实 VirtIO-net UDP 收包链路完成 A 记录解析 |
| [`kernel/src/hybrid_sched.fmx`](kernel/src/hybrid_sched.fmx) | UEFI Live | 纯 Fermix 4P + 4LPE 大小核集群调度器（`CORE_TYPE_P`/`CORE_TYPE_LPE`/`CORE_TYPE_SYM`、P 核 UI/HID 与 LPE 核后台分队列防跨岛抖动、QEMU 对称多核平滑回退与确定性压测） |
| [`kernel/src/hid.fmx`](kernel/src/hid.fmx) | UEFI Live | 纯 Fermix USB HID Boot-Protocol 鼠标（3/4/5 字节）与键盘（8 字节）解码器、光标边界钳制与可点击 UI 按钮命中检测 |
| [`kernel/src/fb.fmx`](kernel/src/fb.fmx) | UEFI Live | 纯 Fermix UEFI GOP 脏矩形合成与 Mini-Xfce（`#20`）接口底座（`FbDirtyRect` / `FbSurfaceDesc`）、30px 极简顶部状态栏 + 全屏纯黑高对比度 UTF-8 交互终端排版（配合 PAT/WC RAM 双缓冲、`rep movsq` 局部提交与 16×16 常用汉字点阵子集） |
| [`kernel/src/wm_comp.fmx`](kernel/src/wm_comp.fmx) | Mini-Xfce D1 | 纯 Fermix 多 Surface 脏矩形窗口合成器（最多 8 个重叠窗口 `WM_MAX_WINDOWS = 8`、Z-order 点击置顶、标题栏拖拽与边界钳制、最小化/关闭热区命中测试、矩形裁剪交集与 2px 对齐脏矩形队列提交） |
| [`kernel/src/uefi_desktop.fmx`](kernel/src/uefi_desktop.fmx) | TCB 最小化 (#37) | 纯 Fermix UEFI Mint-Y-Dark 桌面渲染器（`<= 1,700` 行）：`@copy_slice` GOP 呈现、软件光标、壁纸/底部面板/开始菜单、开机进度条、热区命中测试及 PS/2 扫描码解码；通过纯 Fermix `import` 拼接字体与应用模块 |
| [`kernel/src/uefi_desktop_font.fmx`](kernel/src/uefi_desktop_font.fmx) | TCB 最小化 (#37) | 纯 Fermix UEFI 桌面共享绘制基元（`@fill_slice`、支配区间 BCE 透明混合、裁剪/脏矩形追踪）与 4-bit AA 中英文点阵字体光栅化引擎（1x/2x HiDPI），供桌面模块导入 |
| [`kernel/src/uefi_desktop_apps.fmx`](kernel/src/uefi_desktop_apps.fmx) | TCB 最小化 (#37) | 纯 Fermix Mint-Y-Dark 窗口阴影/边框与内置桌面应用客户端渲染器（终端、系统监视器、能力文件管理器），供 `uefi_desktop.fmx` 导入 |
| [`kernel/src/fmx1_vwt.fmx`](kernel/src/fmx1_vwt.fmx) | ABI SSOT（`#99`） | 纯 Fermix `"FMX1"` 规范魔数（`0x464D5831`）与单一 `Fmx1Vwt` 定义，通过 `import` 拼接至 `domain_drv.fmx`、`desktop_iso.fmx`、`hal/uefi_boot.fmx` 与 `hal/x86_boot.fmx` |
| [`kernel/src/fmx_crc32.fmx`](kernel/src/fmx_crc32.fmx) | 轮子去重（`#99`） | 纯 Fermix 共享 IEEE 802.3 CRC-32 辅助模块（`@no_recursion`、`@checked_add`、`loop(max = N)`），通过 `import` 拼接至 `fmxpkg.fmx`、`desktop_iso.fmx` 与 `host_bridge.fmx` |
| [`kernel/src/fmxpkg.fmx`](kernel/src/fmxpkg.fmx) | 资源包 P1（`#27`、`#99`） | 纯 Fermix 架构无关 `FMXOSIM\0` 只读资源包零拷贝解析器（与托管 `FMXPKG1\0` 域分离，严格 8 字节对齐、预排序 `O(log N)` 二分查找 TOC、标准 IEEE CRC-32 + 启动期 SHA-256 摘要绑定与裸机自检 `fermix_fmxpkg_self_test`） |
| [`kernel/src/panel.fmx`](kernel/src/panel.fmx) | Mini-Xfce D2（`#20`） | 纯 Fermix 30px 顶部面板服务（`FbPanelLayout`、4 个快捷启动器、最多 8 个同步窗口标签、4P+4LPE 负载/内存与 USB/HID 状态遥测、时钟滴答及确定性 `panel_hit_test`） |
| [`kernel/src/terminal.fmx`](kernel/src/terminal.fmx) | Mini-Xfce D2（`#20`） | 纯 Fermix 窗口化 UTF-8 纯能力终端引擎（`FbTermViewport` 最大化/浮动双视口、64 行滚屏环形历史、UTF-8 多字节退格与自动换行，以及零全局 `/` 的 `help`/`caps`/`ls @docs`/`sysinfo`/`clear` 能力命令分发） |
| [`kernel/src/host_bridge.fmx`](kernel/src/host_bridge.fmx) | 兼容 L3（`#23`） | 纯 Fermix 零拷贝 `fmx-bridge` 宿主桥 IPC 状态机（`BridgeFrame`、对齐 `spsc.fmx` 的有界 TX/RX 环、`CapTable` 代际吊销、显式每 Guest 能力域 `@guest-share`/`@clipboard`/`@display`、IEEE CRC-32 校验与 Linux L3a + Windows L3b 多系统并发隔离） |
| [`kernel/src/filer.fmx`](kernel/src/filer.fmx) | Mini-Xfce D3（`#20`） | 纯 Fermix Thunar 风格纯能力图形文件管理器（左侧显式能力句柄 `@docs`/`@docs:ro`/`@tmp`/`@assets`、零全局 `/` 与 `uid`/`root`、UI `filer_can_write` + 内核双层只读拦截、路径越界拒绝及裸机自检 `fermix_filer_self_test`） |
| [`kernel/src/desktop_iso.fmx`](kernel/src/desktop_iso.fmx) | Mini-Xfce D4（`#20`） | 纯 Fermix Ring-3 `CR3` 每窗口进程隔离（`DISO_MAX_WINDOWS = 8`、独立 4K 对齐非内核 `CR3`、能力掩码、共享帧缓冲句柄、故障隔离与热重启）及 `"FMX1"` 组件在线热升级引擎（IEEE CRC-32 校验、单调 Semver 防降级、原子代际切换与故障回滚、热升级期间零停机保留活跃窗口 `CR3`） |

## 快速开始（Linux / WSL，需 GCC 与 QEMU）

```bash
# 1. 运行治理门禁与脚手架单测
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. 零 Rust 引导 fermix1、构建裸机内核并启动 QEMU 自动化验证
python3 scripts/build_and_boot_qemu.py

# 3. 构建可由 Ventoy 启动的 UEFI x86_64 Live ISO 并在 QEMU OVMF（-smp 4 + xHCI 键鼠）实跑截图验证
python3 scripts/build_uefi_iso.py --boot-test

# 本地联调尚未合入的编译器分支：
python3 scripts/build_and_boot_qemu.py --fermix-dir ../fermix
```

## 发布与版本规范

- **Tag 命名规范（CalVer + 自由兼容后缀）**：发布标签统一采用 **`vYYYY.MM.DD-<compat>`**（匹配 `tags: ["v*.*.*"]`）。该规范下的首个发布标签为 **`v2026.12.29-abi1`**。
- **`release.yml` 触发条件**：自 `#157` 起，发布工作流在以下事件触发：
  - 每日定时调度（`cron: "30 20 * * *"`，UTC）
  - 推送匹配 `v*.*.*` 的版本标签
  - 手动触发（`workflow_dispatch`）

## 文档导航

- [系统架构（简体中文）](docs/ARCHITECTURE.zh-CN.md) · [Architecture (English)](docs/ARCHITECTURE.md)
- [L0–L3 兼容与 Host-Bridge 规范](docs/COMPAT_BRIDGE_SPEC.md)
- [AGENTS.md — 内核工程红线与裸机边界](AGENTS.md)

## 协作与治理

- 内核工程红线与裸机边界：[AGENTS.md](AGENTS.md)
- 公开路线图与裸机编译器追踪：[Discussion #33](https://github.com/fermix-lang/fermix/discussions/33) · [Issue #32（`--freestanding`）](https://github.com/fermix-lang/fermix/issues/32)
- 组织治理与社区默认规范：[`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## 开源协议

本项目采用双协议发布，使用者可任选其一遵守：

- Apache License, Version 2.0（含 LLVM-exception，[LICENSE](LICENSE)）
- 木兰宽松许可证第 2 版（[LICENSE-MULAN](LICENSE-MULAN)）

## 商标政策

Fermix 名称与标识的使用请遵守 [Fermix 商标政策](https://github.com/fermix-lang/.github/blob/main/TRADEMARK.md)。
