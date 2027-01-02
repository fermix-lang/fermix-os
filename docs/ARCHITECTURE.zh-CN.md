# Fermix OS 系统架构

> **Note / 说明** *(last synced at commit `7d0e38f` / 最后同步基线：`7d0e38f`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

本文档是 `fermix-lang/fermix-os` 的架构参考，内容对照真实源码树
`boot/`、`hal/`、`kernel/src/`、`user/` 核实。英文版见
[ARCHITECTURE.md](ARCHITECTURE.md)；L0–L3 兼容与宿主桥规范见
[COMPAT_BRIDGE_SPEC.md](COMPAT_BRIDGE_SPEC.md)。

## 1. 设计红线

- **零 Rust、零 C TCB**：Stage-1 `fermix1` 编译器由 `TOOLCHAIN.toml` 锁定
  Commit SHA；仓内仅保留不可约简的 x86_64 启动汇编与链接脚本，全仓 0 个手写
  `.c` 文件，`boot/` 下 0 个 `.h` 文件。
- **纯 Fermix 内核与 HAL**：全部 `kernel/src/*.fmx` 均为安全 Fermix，禁用
  `raw(FFI)`、`extern "C"`、`as *void` 与 libc。特权级 `raw(Asm)` /
  `using(Asm)` / `raw(FFI)` / `using(FFI)` 仅允许出现在下文列出的 HAL 模块。
- **纯能力安全模型**：无 `uid`/`gid`/`root`、无全局 `/` 命名空间、无环境能力
  继承、无 `sudo`。权限由不可伪造句柄承载，支持单调衰减、显式移交与 O(1) 代际
  吊销。
- **有界执行**：热路径、MMIO 轮询、解析器与中断相关辅助逻辑采用
  `loop(max = N)` 以及 `@no_recursion`、`@align`、`@packed`、`@bitfield`、
  `@mmio`、`@checked_add`、`@copy_slice`、`@fill_slice` 等静态预算/结构契约。

## 2. 启动链

### 2.1 裸机 Multiboot1 路径（QEMU `-kernel` 路径）

1. `boot/x86_64/multiboot.S` 写入 Multiboot1 头，建立初始 2 MiB 恒等映射页表，
   开启 PAE、长模式与 NXE，加载 64 位 GDT，然后跳转到
   `kentry_x86_64(mb_magic, mb_info_addr)`。
2. `boot/x86_64/linker.ld` 在 `0x00100000` 布局 `.multiboot`、页对齐 `.text`、
   `.rodata`、`.data` 与 `.bss`。
3. `boot/x86_64/isr.S` 提供异常/IRQ 桩、PIT/APIC 处理入口、上下文切换跳板、
   Ring-3 入口（`hal_enter_ring3`）以及带每核 `swapgs` GS 隔离的
   `syscall_entry`（`#182` 已精简路径）。
4. `boot/x86_64/ap_trampoline.S` 将应用处理器从 16 位实模式跳板带入长模式
   （`#182` 起清除 `CR0.CD`/`CR0.NW`、强制 16 字节栈对齐并使用 `L=0` 数据段描述符）。
5. `hal/x86_core.fmx` 负责 64 位 GDT/TSS/IDT、异常分发、端口 I/O、PCI 配置
   空间、CR/MSR/INVLPG、自旋锁与原子操作、每核 GS、COM1 串口、
   `fermix_trap_code`、8259 PIC 与 PIT。
6. `hal/x86_boot.fmx` 由 `kentry_x86_64` 编排裸机验证流程，串联 M0–M4、
   P1–P2、D2–D4 与 L1/L3 自检链路。

### 2.2 UEFI Live ISO / OVMF 路径

1. `boot/uefi_x86_64/uefi_ap_tramp.S` 是保留在汇编中的最小 AP 启动跳板。
2. `hal/uefi_abi.fmx` 提供 freestanding 内存/端口/MMIO 辅助函数、PAT 写合并
   辅助、CR/MSR 访问、UEFI MS x64 ABI 间接调用与 `fermix_trap_code(code)`
   陷阱钩子。
3. `hal/uefi_boot.fmx` 通过 MS ABI / `efiapi` 约定实现 `efi_main`，使用
   BootServices/RuntimeServices、GOP、SimpleFileSystem、LoadedImage、ACPI
   RSDP/XSDT/MADT 与 SMP AP 启动，加载 FMXOSIM 资源包（`core.fmxpkg`），在
   `ExitBootServices` 前完成帧缓冲/内存交接，并运行实时桌面与自检循环。
4. `hal/xhci.fmx` 驱动真实/QEMU xHCI USB 3.x 控制器、Hub 与 HID Boot-Protocol
   键鼠，使用有界超时与纯内存 DMA 池。

## 3. HAL 模块清单（`hal/*.fmx`）

| 模块 | 源码核实职责 |
| --- | --- |
| [`hal/x86_core.fmx`](../hal/x86_core.fmx) | x86_64 核心 HAL：GDT/TSS/IDT、异常分发、端口 I/O、PCI 配置、CR/MSR、自旋锁、每核 GS、COM1 串口、`fermix_trap_code`、PIC/PIT |
| [`hal/x86_boot.fmx`](../hal/x86_boot.fmx) | Multiboot1 内核启动与验证编排（`kentry_x86_64`） |
| [`hal/uefi_abi.fmx`](../hal/uefi_abi.fmx) | UEFI 底层 ABI 桥、PAT/MMIO 辅助、MS x64 ABI 间接调用、`fermix_trap_code` |
| [`hal/uefi_boot.fmx`](../hal/uefi_boot.fmx) | UEFI 引导、GOP/FMXFS/ACPI/SMP 初始化与桌面编排（`efi_main`） |
| [`hal/xhci.fmx`](../hal/xhci.fmx) | 真实/QEMU xHCI USB 3.x 控制器、Hub 与 HID Boot-Protocol 驱动 |

## 4. 内核子系统（`kernel/src/*.fmx`）

### 4.1 引导、内存与调度

| 模块 | 源码核实职责 |
| --- | --- |
| [`kernel/src/kmain.fmx`](../kernel/src/kmain.fmx) | 纯 Fermix 入口（`fermix_kmain`）与引导期帧分配器 |
| [`kernel/src/pmm.fmx`](../kernel/src/pmm.fmx) | 基于 Multiboot1 内存图的物理页帧分配器（最多 256 MiB / 65,536 帧） |
| [`kernel/src/vmm.fmx`](../kernel/src/vmm.fmx) | 四级页表管理器（PML4→PDPT→PD→PT）、W^X 强制与每进程 CR3 克隆 |
| [`kernel/src/heap.fmx`](../kernel/src/heap.fmx) | 零 libc 的 Slab-32/Slab-64 与可合并块内核堆 |
| [`kernel/src/sched.fmx`](../kernel/src/sched.fmx) | PIT 滴答记账与确定性轮转内核/进程线程调度器 |
| [`kernel/src/smp.fmx`](../kernel/src/smp.fmx) | SMP 状态、每核 LAPIC/APIC 定时器记账、跨核任务分发与 CapTable 吊销验证 |
| [`kernel/src/hybrid_sched.fmx`](../kernel/src/hybrid_sched.fmx) | 4P + 4LPE 大小核集群调度模型、隔离队列与对称回退 |

### 4.2 能力安全与隔离域

| 模块 | 源码核实职责 |
| --- | --- |
| [`kernel/src/cap.fmx`](../kernel/src/cap.fmx) | 能力表：铸造、单调衰减、sink 移交、O(1) 代际吊销、`DirCap` 约束、一次性提权即焚 |
| [`kernel/src/domain_drv.fmx`](../kernel/src/domain_drv.fmx) | 可插拔 `IsolationDomain`（`BareMetal`/`Hardware`/`Language`）与 `"FMX1"` VWT 驱动在线热升级 |
| [`kernel/src/proc.fmx`](../kernel/src/proc.fmx) | 多进程生命周期、每进程 CR3/PML4、独立 CapTable、单调授权、能力 IPC、退出/回收 |

### 4.3 文件系统、资源包与 Ring-3 执行

| 模块 | 源码核实职责 |
| --- | --- |
| [`kernel/src/vfs.fmx`](../kernel/src/vfs.fmx) | 纯能力 VFS（`open_at(dir_cap, rel_path)`）与基于 VirtIO-blk 的持久化 `FMXFS001` 文件系统 |
| [`kernel/src/fmx1_vwt.fmx`](../kernel/src/fmx1_vwt.fmx) | 单一规范 `"FMX1"` 魔数（`0x464D5831`）与 `Fmx1Vwt` 结构体 SSOT，供内核与 HAL 导入复用 |
| [`kernel/src/fmx_crc32.fmx`](../kernel/src/fmx_crc32.fmx) | 共享纯 Fermix 有界 IEEE 802.3 CRC-32 辅助模块，供 `fmxpkg.fmx`、`desktop_iso.fmx` 与 `host_bridge.fmx` 导入 |
| [`kernel/src/fmxpkg.fmx`](../kernel/src/fmxpkg.fmx) | 架构无关 `FMXOSIM\0` 只读容器解析器（与 `FMXPKG1\0` 域分离），含 8 字节对齐、排序 TOC 二分查找、IEEE CRC-32 与启动期 SHA-256 绑定 |
| [`kernel/src/elf64.fmx`](../kernel/src/elf64.fmx) | 静态 ELF64（`ET_EXEC`/`ET_DYN`）校验与多段 W^X `PT_LOAD` 规划、规范用户态 VA 边界 |
| [`kernel/src/shell.fmx`](../kernel/src/shell.fmx) | 能力编排串口 Shell、具名能力绑定、`:ro` 衰减与一次性热升级即焚 |
| [`kernel/src/spsc.fmx`](../kernel/src/spsc.fmx) | 无锁 SPSC 环形缓冲（`CAP = 64`），供驱动与桥接数据通路复用 |

### 4.4 网络

| 模块 | 源码核实职责 |
| --- | --- |
| [`kernel/src/virtio.fmx`](../kernel/src/virtio.fmx) | VirtIO 1.0 现代块驱动（`virtio-blk-pci`），使用 `@bitfield`、`@mmio`、有界轮询与 SPSC DMA 协同 |
| [`kernel/src/virtio_net.fmx`](../kernel/src/virtio_net.fmx) | VirtIO 1.0 现代网卡驱动（`virtio-net-pci`，`1af4:1041`）与最小 Ethernet/ARP/IPv4/UDP 协议栈 |
| [`kernel/src/net_dns.fmx`](../kernel/src/net_dns.fmx) | 零分配 RFC 1035 DNS 解析器，基于真实 UDP 帧与有界压缩指针解码 |

### 4.5 桌面、图形与输入

| 模块 | 源码核实职责 |
| --- | --- |
| [`kernel/src/fb.fmx`](../kernel/src/fb.fmx) | 帧缓冲布局、脏矩形原语、颜色打包、HiDPI 缩放、位图字体/光标与控制台环 |
| [`kernel/src/wm_comp.fmx`](../kernel/src/wm_comp.fmx) | 多 Surface 脏矩形窗口合成器（最多 8 窗口、Z-order、拖拽、最小化/最大化/关闭、裁剪） |
| [`kernel/src/uefi_desktop.fmx`](../kernel/src/uefi_desktop.fmx) | UEFI Mint-Y-Dark 桌面渲染器（`<= 1,700` 行）：`@copy_slice` GOP 呈现、光标、壁纸/面板/开始菜单、开机进度条、命中测试、PS/2 解码 |
| [`kernel/src/uefi_desktop_font.fmx`](../kernel/src/uefi_desktop_font.fmx) | UEFI 桌面共享 `@fill_slice`/透明混合/裁剪/脏矩形基元与 4-bit AA 中英文（1x/2x HiDPI）字体引擎 |
| [`kernel/src/uefi_desktop_apps.fmx`](../kernel/src/uefi_desktop_apps.fmx) | UEFI Mint-Y-Dark 窗口阴影/边框与终端、系统监视器、能力文件管理器应用客户端渲染器 |
| [`kernel/src/panel.fmx`](../kernel/src/panel.fmx) | 30px 顶部面板服务：启动器、窗口标签、遥测、时钟与命中测试 |
| [`kernel/src/terminal.fmx`](../kernel/src/terminal.fmx) | 窗口化 UTF-8 能力终端：回滚环、行编辑、重复能力名拒绝（`fermix_term_bind_cap` 返回 `-3`）与能力作用域命令 |
| [`kernel/src/filer.fmx`](../kernel/src/filer.fmx) | Thunar 风格图形文件管理器：显式能力句柄、双层只读拦截与路径约束 |
| [`kernel/src/hid.fmx`](../kernel/src/hid.fmx) | USB HID Boot-Protocol 键鼠解码、光标钳制与 UI 按钮命中测试 |
| [`kernel/src/desktop_iso.fmx`](../kernel/src/desktop_iso.fmx) | Ring-3 每窗口 CR3 进程隔离（8 槽位）、故障隔离/重启与 `"FMX1"` 组件热升级回滚 |
| [`kernel/src/host_bridge.fmx`](../kernel/src/host_bridge.fmx) | 能力门控 Host-Bridge IPC 状态机（`BridgeFrame`、TX/RX 环、每 Guest 能力域、CRC-32、吊销） |

### 4.6 用户态产物

`user/hello_l1.S` 与 `user/hello_l1.ld` 构建最小静态 W^X x86_64 ELF64 Ring-3
二进制，由打包器放入 `core.fmxpkg` 的 `bin/hello_l1.elf`；`elf64.fmx` 负责校验
与装载规划，Ring-3 系统调用 ABI（`SYS_WRITE = 5`、`SYS_EXIT = 60`）在已验证
启动日志中返回 `exit=0`。

## 5. 关键跨模块流程

### 5.1 能力模型

`cap.fmx` 管理 `(slot, generation, kind, rights)` 能力记录，句柄内嵌代际号，
吊销可在 O(1) 内失效旧句柄。`DirCap` 携带目录对象标识与读写权限；`vfs.fmx`
每次操作都必须提供 `DirCap` 与受约束相对路径。`shell.fmx` 将 `@docs`、
`@docs:ro`、`@tmp`、`@drv0` 等名称映射为能力句柄，并拒绝全局 `/`、`..` 与
`sudo`。

### 5.2 Ring-3 进程与 ELF64 流程

`elf64.fmx` 校验 ELF64/LE/x86_64 头、程序头边界、规范用户态 VA 范围、互不重叠
的 `PT_LOAD` 段与严格 W^X。`proc.fmx` 为进程克隆独立页表，初始能力为零，仅允许
显式单调衰减授权。系统调用分发通过 `swapgs` 每核 GS 栈处理 Ring-3 的
`SYS_WRITE`/`SYS_EXIT`。

### 5.3 VFS 与 FMXFS001

`FMXFS001` 在扇区 2 放置超级块、扇区 3 放置目录表、扇区 4/5 放置文件表两半、
扇区 8 起存放文件数据，同时保留 VirtIO-blk 扇区 0 的 K6 魔数。所有路径均为受
约束相对路径，只读衰减能力拒绝写入。

### 5.4 FMXOSIM 资源包

`FMXOSIM\0`（与托管 `fermix-pkg` 的 `FMXPKG1\0` `.fmxlib` 容器域分离）使用
32 字节小端头、每项 64 字节且预排序的 TOC、8 字节对齐载荷、逐项 CRC-32、
整包 CRC-32 与启动期 NIST FIPS 180-4 SHA-256 摘要绑定；旧版 `FMXPKG1\0` 载荷
一律 fail-closed 拒绝。Python 打包器（`scripts/pack_fmxpkg.py`）与内核解析器
（`kernel/src/fmxpkg.fmx`）遵循同一格式。

### 5.5 `FMX1` 弹性 ABI 与热升级

`domain_drv.fmx` 通过 Value Witness Table 演示 V1→V2 在线驱动替换并保留前缀
状态；`desktop_iso.fmx` 支持 `"FMX1"` 组件热升级包：魔数/CRC 校验、单调
Semver 防降级、原子代际切换与故障回滚。

### 5.6 Host-Bridge（L3 原型）

`host_bridge.fmx` 定义帧布局、有界 2 的幂 TX/RX 环、每 Guest 能力域
（`@guest-share`、`@clipboard`、`@display`、`@net-audio`）、CRC-32 校验、
环境 root 操作码拒绝，以及 Linux L3a / Windows L3b 多 Guest 类别标识。详见
[COMPAT_BRIDGE_SPEC.md](COMPAT_BRIDGE_SPEC.md)。

## 6. 已验证边界 vs. 路线图

### 本仓 QEMU CI 已验证

- Multiboot1 裸机启动路径：K1–K13、M1–M4、P1–P2、D2–D4、L1/L3 串口断言与
  ISA debug-exit 退出码 `33`。
- QEMU OVMF 下 UEFI Live ISO，`-smp 4` 与 QEMU xHCI HID 设备；串口覆盖 GOP、
  FMXOSIM `@assets`、ACPI MADT、SMP、xHCI、混合调度器、HID/帧缓冲、窗口合成器、
  VFS/Shell、实时桌面与 D4 Ring-3/热升级标记。
- `user/hello_l1.S` 的 Ring-3 ELF64 执行与 W^X 强制。
- `scripts/pack_fmxpkg.py` 确定性打包与损坏拒绝由单元/对抗测试覆盖，并有静态
  契约审计套件。
- 混合调度在 QEMU 上走对称回退路径；物理 P 核/LPE 核拓扑仅建模，未在真机验证。

### 尚未验证 / 未来规划

- QEMU/OVMF 之外的真机启动：真实 GOP 固件差异、物理 xHCI 控制器、物理
  ACPI/SMP 拓扑、Secure Boot/TPM。
- 物理介质上的 Ventoy USB 启动（ISO 生成已脚本化，但 CI 仅在 QEMU OVMF 验证）。
- 完整 POSIX 系统调用覆盖（`mlibc`/`musl`）、L2 Linux ABI Personality 与带真实
  Linux/Windows Guest 的 L3 VMX/EPT Hypervisor。详见
  [COMPAT_BRIDGE_SPEC.md](COMPAT_BRIDGE_SPEC.md)。
- 非 x86_64 移植（aarch64/riscv64）：FMXOSIM 等二进制格式按小端/架构无关设计，
  但当前仅构建并启动 x86_64。

## 7. 验证命令

```bash
uv run --with ruff==0.11.2 ruff check scripts tests
uv run --with mypy==1.15.0 mypy scripts tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v
# 需要 QEMU 的检查（纯静态工作不要求）：
python3 scripts/build_and_boot_qemu.py
python3 scripts/build_uefi_iso.py --boot-test
```
