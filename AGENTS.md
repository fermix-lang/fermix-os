# AGENTS.md · Fermix OS 内核仓库执行手册

本手册定义 `fermix-lang/fermix-os` 操作系统内核仓库的工程红线与裸机狗粮协作规范；组织治理见 [fermix-lang/.github/GOVERNANCE.md](https://github.com/fermix-lang/.github/blob/main/GOVERNANCE.md)。

## 1. 六条绝对红线

1. **编译器与内核严格解耦**：本仓只通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位（SHA-1）或 64 位（SHA-256）Commit SHA 引导零 Rust Stage-1 `fermix1`（本地联调可用 `--fermix-dir` / `FERMIX_REPO_DIR` 覆盖），严禁拷贝编译器源码或硬编码宿主机路径。
2. **最小化非 Fermix 引导层**：`boot/` 仅允许承载硬件架构启动汇编（Multiboot / 长模式切换 / 链接脚本）与最小 HAL；临时 `boot/freestanding_shim/` 已随 `fermix#53`（`--profile=freestanding` 与可插拔 `FMX_TRAP`）删除，随着 [`fermix-lang/fermix#32`](https://github.com/fermix-lang/fermix/issues/32) 的 MMIO `volatile`、`@interrupt` 与裸机 `raw(Asm)` 落地，继续将剩余 C HAL 迁回纯 Fermix 并删除过渡代码。
3. **纯 Fermix 内核业务逻辑与零静默绕过**：`kernel/src/*.fmx` 必须以安全 Fermix 编写（严禁私自夹带 `raw(FFI)` / `extern "C"` 绕过检查）；凡因编写内核暴露出的编译器前端、区间证明、代码生成或裸机 ABI 缺陷，必须向 `fermix-lang/fermix` 提交最小复现并跟踪修复。
4. **每次改动必须真机/QEMU 实跑验证**：内核改动必须在 QEMU 无头引导验证中通过串口断言与 ISA debug-exit 退出码校验，禁止用仅通过编译代替实际启动测试；按函数/子系统契约边界组织测试，禁止按补丁/PR/ADR 叙事追加僵尸用例。
5. **供应链与门禁底线**：GitHub Actions 第三方 Action 必须锁定 40 位（SHA-1）或 64 位（SHA-256）完整 Commit SHA 并声明最小 `permissions:`；禁止根目录 `TODO.md`；保持 `.gitattributes` 统一 `eol=lf`。
6. **分支与 PR 规范**：仅可在独立分支（`feat/*`、`fix/*`、`kernel/*`、`agent/*`）开发并提 PR，严禁直推或擅自合并 `main`；PR 标题使用英文 Conventional Commits，正文顶部（`## Summary` 之前）使用原生 `## 简体中文` 章节（禁止套 `<details>`）。

## 2. 本地验证命令

```bash
uv run --with ruff ruff check scripts tests
uv run --with mypy mypy scripts tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v
python3 scripts/build_and_boot_qemu.py
```

## 3. 组织级圆桌治理与 4 通道 Trae 云端认领协议

- **Doc Tavern 圆桌评审**：架构演进、治理文档与跨仓契约改动遵循组织级圆桌协议 [fermix-lang/.github/governance/doc-tavern/README.md](https://github.com/fermix-lang/.github/blob/main/governance/doc-tavern/README.md)。
- **4 通道 Trae 云端认领**：无人值守 Agent 仅可认领带 `agent:ready` 标签的 Issue（严禁认领或越权改动 `human:architecture` 议题）；开工前先加贴专属通道标签 `lane:agent-1..4` 与 `status:in-progress` 防止并发冲突；若任务不依赖自举种子编译，优先使用 `track:no-seed` 通道；本地受 `.trae/hooks.json` 与 `scripts/trae_hook_guard.py` 机械守护。
