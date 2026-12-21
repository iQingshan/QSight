# docs/265 · 探索图交互/密度优化 + DSH 能力落地 Review

> 用户："探索图滚轮放大，为什么页面也上下滑动！拓扑图太密集也不好看,优化一下；然后谦虚参考 deepseek harness 的能力提升都开发完了吗？review 一下是否有缺陷！"

## 1. 已修的前端缺陷

### 1.1 滚轮缩放同时滚动页面

原因：`ExplorationTopology` 使用 React `onWheel`；在浏览器中 wheel 监听可能是 passive，
`preventDefault()` 不生效，于是缩放的同时页面滚动。
修复（docs/264/265）：

- 改为 `useEffect` + `el.addEventListener("wheel", onWheel, { passive: false })`；
- handler 内 `e.preventDefault()` + `e.stopPropagation()`；
- 容器加 `touchAction: none` / `overscrollBehavior: contain`；
- 移除 React `onWheel`。

### 1.2 拓扑太密集

- 精简模式默认开启：按类型限量（goal 8 / chain 10 / hypothesis 8 / intent 24 /
  fact 14 / finding 16 / asset 8 / digest 6 / other 6），节点上限 200；
- 可切「精简 / 完整」；
- 图例可点击：隐藏/显示某类节点，计数实时显示；
- 画布加宽到 1500×640，节点改成 pill（颜色+标签）并截断；
- 悬停看完整摘要；保留拖拽平移/缩放/重置。

### 1.3 探索视图实时更新

- 拓扑节点/边仍由 TaskDetail 在 `graph_version` 变化时刷新；
- ForceGraph 新增 8s 轮询，刷新投影、事件、持久 Goal、时间线（不打断当前展开状态）。

## 2. 本轮 review 发现并修复的后端缺陷

1. **goal.todo 投影 bug（真实缺陷）**：`goal.todo` 事件只 merge 了 payload，没有更新
   `todos[].done`，导致看板/API 里待办永远显示未完成。已修 `goal_engine._fold` 与
   `event_log.project`，并新增测试。
2. **Goal 不自动收口**：任务 `done` 后 Goal 仍 open。已加 `goal_engine.reconcile_goals()`，
   并在 `TaskRunner._settle` 收尾时调用；新增测试。
3. `action.finished` 事件缺 `goal_id`：已补（worker 的 `ctx.extra["goal_id"]` 贯穿到 finish）。
4. `/api/tasks/{id}/event-log` 的 `total` 之前是本次截断后的条数；已改成真实事件总数。
5. 既有探索图 SSE `/tasks/{id}/events` 与新 JSON 日志冲突：之前已改名为 `event-log`。
6. HTML 入口缓存：已加 `no-cache, no-store, must-revalidate`。
7. 后台子进程弹 CMD 窗：补 `CREATE_NO_WINDOW`（见 docs/264）。

## 3. DSH 能力落地 Review：完成度

| 能力 | 状态 | 说明 |
|---|---|---|
| 事件日志 + 投影 | **主体完成，非完全** | 新表/API/事件写入/投影/Goal 折叠已落；但 findings/chains/coverage 仍是兼容读表，尚未做到"只由日志重建一切"，也没有 fork/replay 命令 |
| 持久 Goal / Todo / Workflow | **主体完成，非完全** | 创建/派发/todo/自动收口/注入已落；workflow 目前是步骤+脚本+提示，不是**强制执行器**；worker 仍可能不按步骤走 |
| 专业角色 | **部分完成** | 6 个 scoped role profile（提示/工具/路由）已落；**不是独立 LLM 子会话/子 Agent**，没有独立上下文与真正 handoff/agent-to-agent 编排 |
| 能力工具 | **主体完成** | 业务序列/并发、EVM RPC/keccak、WAF 变异、源码扫描、Android 静态画像、Agent fake endpoint、Goal 工具已落且测试通过；SSRF 仍依赖现有 OAST，身份/会话仍是现有工具+hints+skill，未做自动注册/邀请/重置编排 |
| 技能渐进加载 | **完成基础** | 新增 11 个 SKILL.md；但"按任务自动选 skill"仍靠模型 `load_skill`，没有 skill 选择器/采用率驱动的自动推荐 |
| 覆盖闭环 | **部分完成** | source→coverage、OpenAPI/Swagger 已落；身份矩阵仍靠 probe_matrix + 人工/角色提示；没有 endpoint×identity×dimension 的统一持久投影/结论门禁；business 维度没有独立执行器 |
| 验证/影响 | **部分完成** | 事件/报告/影响级别/独立复核已有；**按漏洞类别定制的 verifier oracle** 未完成，retester 仍是通用 LLM 复测 |
| 最后一步/flag | **部分完成** | Goal + chain_owner + workflow + findings_flow 已接通；仍需真实长跑验证；Goal 失败/阻塞的自动升级与预算止损还不完整 |
| 评估/A/B | **基础完成** | metrics/归因/快照/API/看板已落；**没有自动固定题集重放与快照对比调度**，也没有第二模型 A/B |
| Android 动态 / 浏览器 / 外部二进制 | **未做（政策原因）** | 按约定等 Docker；当前只有静态画像与纯 Python 协议/HTTP 能力 |

## 4. 仍需优先补的 5 个缺口

1. **Workflow/Goal 强制力**：把 workflow steps 变成可自动推进的执行器（每步成功/失败判据、预算、
   自动下一 todo、自动 blocked/重试），而不是仅给 worker 一段提示；
2. **真正 subagent / 独立上下文**：source auditor / business tester / verifier 等若需要独立工具/长会话，
   引入独立子会话（结构化 handoff、共享日志投影），不是简单加提示；
3. **身份生命周期自动化**：注册/登录/邀请/重置/刷新 + 多身份池 + 全端点授权矩阵；
4. **类别 verifier**：business 不变量、SSRF 回连、合约状态、盲打 oracle 的独立验证器；
5. **A/B 自动化**：固定题集重放、环境失败隔离、snapshot before/after 对比、按类解出率/影响转化率。

## 5. 其他 review 风险清单

- `metrics.overview` 是 N+1 查询（每任务多次 SQL），Dashboard 每 6s 拉一次；任务多时可能变慢，
  可加缓存/一次聚合 SQL；
- `agent_target_start` 默认只监听本机，若用户显式 `0.0.0.0` 则监听面扩大；stop 后 records 仍保留（小内存）；
- `business_flow` 的 `expect.json` 只在响应 content-type 含 json 或 body 以 `{`/`[` 开头时解析，纯文本 JSON 响应可能不触发；
- Goal 派发与 `findings_flow` 依赖去重（open/running 意图），多入口调用时仍需观察是否重复；
- 事件日志的 `coverage.changed`/`chain.*`/`skill.loaded`/`role.assigned` 类型已注册但尚未全部写入；
- 既有基线测试：`test_structure::test_hints_module_does_not_grow`（hints 542>525）、
  `test_graphs` 审批测试（ctx 未开审批的旧假设）仍红；不是本轮新增功能导致，但会影响全量绿灯。

## 6. 测试与重启

- `tests/test_generic_263.py`：14 条；`tests/test_generic_264.py`：5 条；合计 **19 passed**
  （含 goal.todo 投影、Goal 收口、wheel/密度 UI 源检查）；
- web 重新构建成功；构建产物含「精简/拓扑」；
- 服务重启（keeper 拉起）：最终快照 pid 19320，health=200；
- 运行中任务保留 34/38/17/18；事件总数 182；`/api/workflows`、`/api/capability/metrics` 正常。
