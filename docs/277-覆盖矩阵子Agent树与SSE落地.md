# docs/277 · 覆盖矩阵 / 子 Agent 树 / SSE+虚拟列表 落地

> 用户："endpoint × identity 逐端点覆盖热力矩阵 / 真正子 Agent 父子树 / SSE 替换轮询 + 完整虚拟滚动组件，这个需要完成。"

## 1. 逐端点覆盖热力矩阵

- 后端 `event_log.project` 的 `coverage` 新增：
  - `matrix`：最多 240 个已测端点 × 8 维（baseline/params/identity/method/encoding/inject/file/business）；
  - `matrix_total`；
  - 已有 `semantic / workflow / required / missing / ready / dim_coverage_core`。
- 前端 `CoveragePanel` 新增"端点 × 维度热力矩阵"：
  - 行 = 端点，列 = 维度，绿色/灰色格；
  - identity 未覆盖的端点排在最前；
  - hover 显示端点×维度覆盖状态；
  - 显示前 80 行，避免大任务 DOM 过重。
- 注意：后端矩阵维度是布尔覆盖（例如 identity 表示该端点做过匿名/认证对照），不是完整身份池明细；
  但这已让前端可以真实展示逐端点覆盖，不编造数据。

## 2. 子 Agent 父子树

- 后端 `run_subagent`：
  - 生成 `sa_*` 子 Agent ID；
  - `handoff.issued` 增加 `id / parent_subagent_id / parent_intent_id / parent_role / depth`；
  - 完成后写 `handoff.finished`（ok、summary、self_eval/error）；
  - `handoff.finished` 加入事件类型注册。
- 前端 `SubagentPanel`：
  - 事件日志合并 issued/finished；
  - handoff 行按 depth 缩进、显示父/子关系、运行状态、结果摘要/错误；
  - 仍保留角色分工统计卡。

## 3. SSE 替换主要轮询 + 虚拟滚动

- 后端新增 `GET /api/stream`：订阅 EventBus 的 `*` 活动流，输出 SSE。
- Shell：health/approvals 不再 5s 轮询，改 EventSource + 1.5s 防抖刷新。
- Dashboard：不再 6s 轮询，改 EventSource 触发刷新。
- TaskDetail：去掉 5s refresh 定时器；活动 SSE 每条事件同时派发
  `qsight:task-activity` 浏览器事件。
- TaskGoalBar / CoveragePanel / ForceGraph：改为监听该事件刷新，删除 8s/10s interval。
- 新增 `VirtualList`（固定行高虚拟列表），探索事件日志改用它（80+ 事件时只渲染视口附近）。
- 长列表保留 `content-visibility` 作为额外优化。
- 追加：新增 `useGlobalActivity`，Tasks/Approvals/BenchPanel/DataPage/SubagentPanel
  页面级 `setInterval/useInterval` 全部改为 `/api/stream` SSE 驱动；
  任务详情只保留 SSE 事件 400ms 渲染批处理，不再有网络轮询定时器。

## 验证

- 新前端 `next build` 通过；运行中静态产物已更新；
- 新后端已重启（pid 25368，health=200），`/api/stream` 返回
  `text/event-stream`；`/projection` 的 coverage.matrix 实测 64 个端点；
- keeper 在服务重启后自动恢复 arena（当前 queue 29 / 3 并发继续）；
- 未改题目/任务内容。

## 注意

- 真正"父子树"目前是 1 层深度（subagent 不嵌套）；事件已持久化 parent id，后续放开 depth 时前端可直接展开。
- 端点×identity 的"完整身份池明细"仍需要后续 coverage 扩展（当前是每个端点是否做过 identity 对照）。
