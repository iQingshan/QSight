# docs/293 · 通用 Harness 落地记录

本轮按 docs/291/292 的通用方案落地，不清空任务、不改评测 token 配置、不做平台特定逻辑。
遵循：备份 → 测试 → 重启 → 验证。

## 1. 目标地址迁移（TargetEpoch）

文件：
- `qsight/core/targets.py`
- `qsight/engine/runner.py`
- `qsight/engine/manager.py`
- `qsight/bench/arena.py`

新增：
- `TargetEpoch`：每次容器换号/重绑递增 epoch，记录当前 addrs、旧 addrs、来源；
- `Manager.rebind_target`：统一更新 DB scope/goal、记录 addr_map/authority、写迁移 fact、过期旧 host 的 open/running intent；
- `TaskRunner.rebind_target`：重建 live `ScopePolicy`、更新 `ctx.policy`、重建 EgressProxy；
- `_resume_previous` / `_existing_task` / `_adopt_all_running` / `_solve` adopt 分支全部接入 rebind；
- 容器丢失分支修正：从 `st2["container_addr"]` 取新地址，优先续跑原任务而不是新建；
- planner 上下文加入“当前目标世代（权威）”，明确旧地址失效；
- 迁移时删除旧 scope、旧目标节点文本和旧地址意图。

这修复了：
- 09 旧目标 10.0.188.80 与新目标 10.0.188.82 的错位；
- runner DB 更新但内存 policy 仍旧的断点；
- adopt 旧任务不读平台当前 container_addr 的断点。

## 2. ArtifactGrant（签名 URL 合法链）

文件：
- `qsight/security/policy.py`
- `qsight/core/targets.py`
- `qsight/core/tools.py`

新增：
- `ScopePolicy.artifact_grants`：精确 host/port/path 前缀；
- `targets.add_artifact_grant` / `load_artifact_grants` / `grant_artifacts_from_text`；
- 目标响应中出现带 `authorization/signature/token` 参数的 URL 时自动登记；
- `_auto_flag_hunt` 中同步写入当前 policy，后续请求可跟随；
- 不放宽整个私网，不放开任意内网 IP；任务/过期时间结束失效。

解决 38 这类“签名桶 IP 合法链被静态 scope 拦住”。

## 3. GuardLedger / blocked 反馈

文件：
- `qsight/graphs/planner_context.py`
- `qsight/graphs/task.py`

新增：
- `blocked_ledger`：把被拦 intent 的 family/原因/最近候选变成 planner prompt 的权威状态；
- 标出已耗尽 family；明确禁止重派同族；
- task 每轮注入 blocked ledger；避免 500 次 same_family 之后 planner 仍不知道。

## 4. FlagTruth / 诱饵与非法候选

文件：
- `qsight/core/flags.py`
- `qsight/core/tools.py`
- `qsight/bench/arena.py`

新增：
- `validate_candidate`：拒绝代码/shell 片段、32 位裸哈希、decoy、无出处候选；
- `is_decoy` 增加 `d3c0y/dec0y`；
- `try_submit` 使用 validate_candidate；
- worker `submit_flag` 先校验再登记，不合格不污染候选池；
- arena watcher 提交前再过本地闸门，非法候选标记 rejected 且不提交平台；
- no_platform 时明确“已登记候选，等待 arena 统一提交”。

解决 38 哈希、17/34 placeholder/decoy、05 猜测值等问题。

## 5. 多 flag 目标真值

文件：`qsight/core/goal_engine.py`

- objective / delivery 目标只有在全部 flag 都 accepted 后才关闭；
- 有明确 `共 N 个 flag` 的 TSecBench 任务走严格全量条件；
- 通用平台未声明 flag_count 时保留原有语义；
- 单 flag/多 flag 不再提前收口。

## 6. Workflow 兜底与交付收敛

文件：
- `qsight/core/workflows.py`
- `qsight/core/goal_engine.py`
- `qsight/core/coverage.py`
- `qsight/graphs/task.py`

- 新增 `web_blackbox` workflow；
- 未命中不再回退 `last_mile`，改为 `web_blackbox`；
- `last_mile` 只用于最后交付；
- 交付模式不仅限制新意图上限，还会过期旧的 open 泛化意图；
- coverage required 增加 web_blackbox。

## 7. 评测闭卷 RAG 隔离

文件：
- `qsight/graphs/task.py`
- `qsight/graphs/worker.py`
- `qsight/core/tools.py`

- tsecbench/benchmark/eval 任务不再跨任务注入历史经验；
- worker 首次意图不召回他题经验；
- search_experience 在评测任务中返回闭卷提示。

这是对文章 2 “闭卷/规范博弈”的直接落实。

## 8. 角色分工提示

文件：`qsight/core/roles.py`

- 对有 subagent 权限的角色，从“可派”改为“复杂/隔离验证必须实际调用 subagent_run”，
  禁止同一上下文自证；收到结构化 self_eval/evidence 后写回 chain/finding/goal。

## 9. 测试

新增：`tests/test_generic_293.py`

覆盖：
- artifact grant 精确 host/prefix；
- TargetEpoch 递增与签名 artifact 识别；
- live runner policy rebind；
- flag 校验拒绝哈希/decoy/shell；
- blocked ledger 对 planner 可见；
- web_blackbox 兜底；
- 多 flag objective 必须全部接受。

结果：

- 新相关回归：73 passed；
- 全量：1228 passed，21 failed（均为已有工具快照/前端/审批/其他长尾测试；
  与本次新增逻辑无关；未改其断言）。

## 10. 仍旧存在的风险

- blocked ledger 目前是 planner 状态输入，还没有硬性“连续 N 轮 blocked 自动停”；
- `last_mile` 历史目标需要一次显式 refresh 才会切到 web_blackbox；
- ArtifactGrant 自动登记只识别带签名字段的 URL，未覆盖所有目标侧引用；
- subagent 仍是提示词约束，尚未做父级强制验收；
- 全量测试中的 21 个失败是已有欠账，需要后续单独清理。
