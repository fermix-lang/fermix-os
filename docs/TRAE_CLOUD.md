# Trae Cloud 云端代理执行手册（`fermix-lang/fermix-os`）

> 仅在 **Trae 云端环境**（或无人值守云端编码 Agent）开工前读取本手册；本地桌面端仍保留并使用 `scripts/trae_hook_guard.py` 与 `scripts/trae_hook_policy.json`。

## 1. 云端双层约束边界

- **规则注入层**：Trae 云端**不执行**本地桌面端 IDE 钩子配置；云端自动加载根目录 `AGENTS.md`，再按指针读取本文件与任务提示词。
- **硬拦截兜底层**：GitHub Actions CI（`verify_governance.py`、QEMU 启动验证、防篡改门禁与分支保护）负责最终机械拦截。
- **云端排队排除路径**：常规无人值守云端泳道不要修改 `.github/workflows/**`、`scripts/verify_governance.py`、`scripts/trae_hook_guard.py`、`scripts/trae_hook_policy.json`，未经任务明确授权不要改动 `TOOLCHAIN.toml`。

## 2. 4 通道认领与连续排队协议

- **可认领范围**：仅认领带 `agent:ready` 且无 `human:architecture`、`status:in-progress`、`status:blocked` 的 Issue；若任务不依赖自举种子编译，优先选择 `track:no-seed` 通道。
- **开工第 1 步原子抢锁**：建分支或改代码前，用 `gh` 一步加贴专属通道标签 `lane:agent-1` ~ `lane:agent-4` 与 `status:in-progress`：
  `gh issue edit <ISSUE_NUMBER> --remove-label agent:ready --add-label lane:agent-N --add-label status:in-progress`
- **连续多 Issue 排队**：当前独立分支 PR 通过本地 QEMU/治理校验并提 PR 后，若泳道仍有正交的 `agent:ready` 任务且文件边界不冲突，继续推进下一项，不要单 PR 空转停机。
- **阻塞交接**：遇规格歧义、上游编译器缺陷或受保护文件边界阻塞时，移除 `status:in-progress`、加挂 `status:blocked` 并写明阻塞原因。

## 3. 云端环境避坑

- 修改云端环境配置或安装命令后，必须**新建任务**生效，不要在已失败的旧会话点重试。
- 若使用组织级通用 Node 24 云端镜像安装 pnpm 12，绕开 `corepack enable`，改用 `npm install -g pnpm@<ver> --force`。
