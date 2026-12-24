# AGENTS.md · Fermix OS 内核仓库执行手册

> **Note / 说明** *(last synced at commit `b42c75d` / 最后同步基线：`b42c75d`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

本手册定义 `fermix-lang/fermix-os` 操作系统内核仓库的工程红线与裸机狗粮协作规范；组织治理见 [fermix-lang/.github/GOVERNANCE.md](https://github.com/fermix-lang/.github/blob/main/GOVERNANCE.md)。

## 1. 六条绝对红线

1. **编译器与内核严格解耦**：本仓只通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位（SHA-1）或 64 位（SHA-256）Commit SHA 引导零 Rust Stage-1 `fermix1`（本地联调可用 `--fermix-dir` / `FERMIX_REPO_DIR` 覆盖），严禁拷贝编译器源码或硬编码宿主机路径。
2. **零 C TCB 与最小化非 Fermix 引导层**：全仓已实现零手写 `.c`（`#37`），`boot/` 仅允许承载最小 x86_64 启动汇编（Multiboot / 长模式切换 / AP trampoline / ISR，`.S`）与链接脚本（`.ld`），禁止任何 `.h` 头文件或 C 过渡层；临时 `boot/freestanding_shim/`、`boot/x86_64/hal.c` 与 `boot/x86_64/fmx_trap.h` 均已删除，HAL 全部由 `hal/*.fmx` 纯 Fermix 模块承载（`fermix_trap_code` 原生实现）。
3. **纯 Fermix 内核业务逻辑与零静默绕过**：`kernel/src/*.fmx` 必须以安全 Fermix 编写（严禁私自夹带 `raw(FFI)` / `extern "C"` 绕过检查；跨模块共享须使用 `import` 源码拼接或既有 C-ABI 边界，不得引入 `.c`/`.h` 文件）；凡因编写内核暴露出的编译器前端、区间证明、代码生成或裸机 ABI 缺陷，必须向 `fermix-lang/fermix` 提交最小复现并跟踪修复。
4. **每次改动必须真机/QEMU 实跑验证**：内核改动必须在 QEMU 无头引导验证中通过串口断言与 ISA debug-exit 退出码校验，禁止用仅通过编译代替实际启动测试；按函数/子系统契约边界组织测试，禁止按补丁/PR/ADR 叙事追加僵尸用例。
5. **供应链与门禁底线**：GitHub Actions 第三方 Action 必须锁定 40 位（SHA-1）或 64 位（SHA-256）完整 Commit SHA 并声明最小 `permissions:`；禁止根目录 `TODO.md`；保持 `.gitattributes` 统一 `eol=lf`。
6. **分支与 PR 规范**：仅可在独立分支（`feat/*`、`fix/*`、`kernel/*`、`agent/*`）开发并提 PR，严禁直推或擅自合并 `main`；PR 标题使用英文 Conventional Commits，正文顶部（`## Summary` 之前）须包含 `<details><summary>简体中文</summary>...</details>` 折叠块（`scripts/verify_governance.py` 亦兼容旧式原生 `## 简体中文`）。

## 2. 本地验证命令

```bash
uv run --with ruff==0.11.2 ruff check scripts tests
uv run --with mypy==1.15.0 mypy scripts tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v
python3 scripts/build_and_boot_qemu.py
python3 scripts/build_uefi_iso.py --boot-test
```

## 3. 组织级圆桌治理与 4 通道 Trae 云端认领协议

- **Doc Tavern 圆桌评审**：架构演进、治理文档与跨仓契约改动遵循组织级圆桌协议 [fermix-lang/.github/governance/doc-tavern/README.md](https://github.com/fermix-lang/.github/blob/main/governance/doc-tavern/README.md)。
- **4 通道 Trae 云端认领**：无人值守 Agent 仅可认领带 `agent:ready` 标签的 Issue（严禁认领或越权改动 `human:architecture` 议题）；开工前先加贴专属通道标签 `lane:agent-1..4` 与 `status:in-progress` 防止并发冲突；若任务不依赖自举种子编译，优先使用 `track:no-seed` 通道；本地受 `.trae/hooks.json` 与 `scripts/trae_hook_guard.py` 机械守护。
