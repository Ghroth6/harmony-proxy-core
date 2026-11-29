# 官方 Mihomo fork 的 OHOS 适配源码

本仓承担 clashoh 的 Mihomo 派生后端，工程检出目录仍为 clashbox。开始先读本仓 README，再按 docs/agents/domain.md 定位应用仓；跨仓调用从应用侧接口与核心导出核对。任务归属与代码远端不同，见下方 Agent skills。

实施、审查（含委派）、报告结果或编写维护文档时，遵循[应用仓 AGENTS.md 的工程约定](../../meta/AGENTS.md#工程约定)。独立 clone 或 worktree 按[所属工程文档](docs/agents/domain.md#所属工程文档)定位应用仓，再读同一节。

默认 Windows 本地；Python 由 uv 管理。核心导出与构建先读 mobile/README.md，应用集成环境见所属应用仓 app/ENVIRONMENT.md。旧协调仓实验工具已退出当前树，查历史时从其 docs/reference/README.md 进入。源码、构建和验证在当前指定工作副本内进行；同仓并行使用独立工作副本并保留已有未提交修改。

公共工作空间和共享设备操作遵循工作空间根规则。独立 clone 缺少该入口时，先取得对应规则再进行公共变更、手机、VPN 或主机网络操作；常规源码检查可继续。

## Agent skills

### Issue tracker

任务集中在 `Ghroth6/clashbox-meta`。读取或发布任务前，读 `docs/agents/issue-tracker.md` 并显式指定任务仓。

### Triage labels

使用默认五项分流标签；评估或变更任务状态前读 `docs/agents/triage-labels.md`。

### Domain docs

采用 single-context；探索代码或记录术语、设计决策前读 `docs/agents/domain.md`。
