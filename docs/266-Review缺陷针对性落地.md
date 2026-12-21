# docs/266 · Review 缺陷的针对性落地（workflow 强制 / subagent / 身份 / 类别 verifier / A/B / 性能）

> 用户："针对通用场景这次 review 的结果和解决方案全部进行针对性落地"

本轮处理 docs/265 的 5 个优先缺口和其他验证出的缺陷；仍不修改题目/任务数据，不引入外部二进制。

## 1. Workflow / Goal 强制器

- `goal_engine.advance_after_action()`：
  - goal 意图 `finish_intent(done=true)` 且带 `state_after/oracle/evidence` → 完成当前 todo、游标前进；
  - 只有系统证据（finding impact-proven / 正确 flag / task done）才自动关闭 Goal；
  - 失败累计 attempts，连续 2 次 → `blocked`（避免无意义重试）；
  - workflow todos 初始带 expect 判据；
- `toolkit.finish_intent` 在写 `action.finished` 后自动触发推进（goal_id 从 worker context 贯穿）；
- `TaskRunner._settle` 自动 `reconcile_goals`（任务 done 关闭遗留 Goal）；
- 新增测试：步骤推进、两次失败 blocked、impact-proven 自动 done、task done 关闭。
- 事件：`goal.todo` 投影修复（之前 todo 永远未完成）；`goal.updated` 带 cursor/attempts；`goal.closed`。

## 2. 真正的独立上下文子 Agent

- 新 `graphs/subagents.py`：
  - `run_subagent(model, parent_ctx, role, objective)` 创建新 `ToolContext` + 新 worker 子图/消息序列，
    子 Agent 只见 objective，不见父 worker 消息；
  - 返回结构化 `{role, summary, self_eval, result}`；最多 depth 1，子 Agent 不挂 subagent_run；
  - `make_subagent_tool()` 注册 `subagent_run` 给 worker（worker 构建时动态追加，core 不依赖 graphs）；
  - 子 Agent 用 roles 提示/工具/profile（source_auditor/business_tester/protocol_tester/verifier 等）；
  - 发放 handoff.issued 事件。
- 测试：独立上下文调用成功、depth=1 拒绝嵌套。

## 3. 身份生命周期自动化

新工具（`core/capability_tools.py` + toolkit 注册）：
- `identity_action`：register/login/refresh/custom；
  - 自动发 JSON/form 请求；抽取 token（递归字段）与 Set-Cookie；
  - 调 `add_credential` 登记用户名/密码/token/cookie（source 含真实请求/响应字段，满足凭据防编造检查）；
  - 返回 credential_ids/token_count/cookie_count；
- `identity_matrix`：端点 × 匿名/低权/高权身份对照（支持 `credential_id` 自动取 token/cookie），
  输出 status/len/差异标记；
- 测试：注册/login 响应抽 token+Set-Cookie、凭据落库、credential_id 身份矩阵 401 vs 200。
- 未覆盖：邀请/重置等任意业务 POST 可用 `payload_json`/`custom` 执行，但没有自动发现各站点邀请/重置端点的猜测器。

## 4. 类别 verifier oracle

新 `core/verifiers.py` + 工具：
- `verify_ssrf`：OAST token 命中 → reproduced/unknown；
- `verify_http`：重复请求校验 status/contains/not_contains/json；
- `verify_business`：基于 business_flow 的业务不变量/步骤判据；
- `verify_timing`：基线 vs payload 多次时延中位数比较；
- `verify_evm`：JSON-RPC 结果断言；
- 只返回结构化 verdict/evidence，不直接改 finding（写回仍走 verify_finding/report_finding）。
- 测试：OAST、HTTP JSON、时间盲、EVM。

## 5. A/B 与指标

- `metrics.overview` 改为**按类别批量查询**（findings/flags/intents/guards/chains/events/goal events），
  去掉逐任务 N+1；构建 task 项与 summary 保持接口兼容；
- 新增 `metrics.compare_snapshots(before, after)`：
  数值差（solved/unfinished/tokens/findings/verified/impact/report/goals/events/rates...）+ 归因差；
- API `GET /api/capability/compare?before=&after=`；
- 测试：before/after 快照 diff（solved 增量）、overview 批量聚合。
- 剩余：还没有自动按固定题集重跑并等待完成的调度器；snapshot/compare 的 A/B 分析能力已自动化。

## 6. 其他 review 缺陷修复

- `agent_target.stop` 清理记录（避免无界内存）；
- `_http_one` / `_http_full` 修正请求体传递（之前 `json/content` 误传 AsyncClient 导致 POST body 实际没发）；
- `business_flow` 使用完整 body（12k）做 expect 判定；输出仍截断 300；JSON 期望不再依赖 content-type 字符串；
- event-log API 的 total 改为真实总数；
- action.started/finished 事件带 role/goal_id；`role.assigned`、`skill.loaded`、`coverage.changed` 已接入；
- 新增 `subagent_run` 到 worker tool hints/roles；`worker` 构建时挂载；
- 修复 `Goal.todo` 投影、Goal 自动收口。

## 7. 测试 / 重启

- 新测试：
  - `tests/test_generic_263.py`（14 条）、`test_generic_264.py`（5 条）、
    `test_generic_266.py`（6 条）= **25 passed**；
  - 工具面快照已更新；`test_toolkit` 工具数 **50**；
- 回归（263/264/266/262/toolkit/tool_surface/v04/architecture/structure）：
  **108 passed / 1 failed**，唯一失败为既有 `core/hints.py` 542>525 基线；
- web 构建通过（探索视图精简/筛选/轮询/滚轮修复）；
- 服务重启后最终快照：**pid 24612，health=200**；运行中任务保持 34/38/32；事件 360 条
  （action.started 187 / action.finished 156 / finding.reported 10 / goal.created 5 / finding.verified 1 / finding.impact 1）；
  `/api/workflows`、`/api/capability/metrics`、`/api/capability/snapshots`、`/api/capability/compare`、
  `/api/tasks/{id}/event-log`、`/projection` 均 200；
- 指标：tasks=32 / solved=12 / running=3 / unfinished=8 / findings=46 / verified=15 / impact=9 / report=19；
- 已保存 A/B 基线快照 `post-266`（snapshots=1）。

## 8. 仍未完全达到 DSH 完整度（如实）

- 事件日志目前仍是 **Goal/动作/证据/审计** 的权威，findings/chains/coverage 仍兼容读旧表；
  没有 fork/replay 命令；
- 子 Agent 是 depth=1 的独立上下文调用，不是任意深度的多 Agent workflow 编排；
- workflow 强制基于 Goal 步进与系统目标证据，不是任意自定义 oracle 脚本的通用执行器；
- A/B：快照/归因/对比已自动化，固定题集自动重放调度仍未做；
- Android 动态运行时/浏览器/外部二进制仍按政策等 Docker；
- 身份/邀请/重置没有自动发现端点的猜测器，需给路径/payload；
- 既有基线测试：`test_structure::test_hints_module_does_not_grow` 仍红；
  `test_graphs` 审批测试仍为旧 ctx 假设。
