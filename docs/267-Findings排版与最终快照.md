# docs/267 · Findings 头部统计/筛选排版修正 + 最终运行快照

> 用户："候选 0 · 已确认 1 · 已丢弃 0 排版丑的很"

## 1. 问题

FindingList 把「候选 N · 已确认 N · 已丢弃 N」和 3 个筛选 `<select>` 全塞在 Card 的 `extra`
（右上角单行 span）里；在任务详情宽度下挤成一行/换行错位，既有裸文本又有下拉框，视觉很差。

## 2. 修正

- `web/components/Findings.tsx`：
  - 去掉 Card extra 里的裸文本 + 3 个 select；
  - 新增 `.fd-toolbar`：左侧是三个统计 pill，右侧是筛选工具；
  - 统计：`候选 N` / `已确认 N` / `已丢弃 N`（数字加粗、独立圆角 pill、颜色区分；
    无 pool 时从 findings 计算回退值）；
  - 显示 `显示 X/Y`；筛选：严重级 / 确认状态 / 影响级别；
  - 共享 CSS 变量，浅色/深色主题自适应。
- `web/app/globals.css`：新增 `.fd-toolbar/.fd-stats/.fd-stat/.fd-filters` 等；
- 已重新 `next build`，构建产物包含 `fd-toolbar`。

## 3. 本轮前面的 review 落地（摘要）

- Workflow/Goal 强制：goal 动作 done + 证据推进 todo；两次失败 blocked；impact-proven/正确 flag/task done 自动收口；
- 独立子 Agent：`subagent_run`（独立消息/上下文，depth 1，结构化返回）；
- 身份自动化：`identity_action`（注册/登录/刷新，抽 token/cookie 并登记凭据）+ `identity_matrix`；
- 类别 verifier：`verify_ssrf/http/business/timing/evm`；
- A/B：`metrics.compare_snapshots` + `/api/capability/compare`，指标总览改为批量查询（去 N+1）；
- 修复：goal.todo 投影、Goal 自动收口、`_http_one/_http_full` 请求体传递、business_flow 响应体判据、
  event-log 真实 total、role/skill/coverage 事件接入、agent_target 停止清理记录；
- 探索图：非被动 wheel（不再滚动页面）、精简/完整、图例过滤、8s 轮询。

## 4. 测试与运行态

- `test_generic_263.py` + `test_generic_264.py` + `test_generic_266.py`：**26 passed**；
- web 构建通过；
- 最终重启：**pid 31028，health=200**；运行中任务 35/32/29；事件 517 条；
- `/api/workflows`（11）、`/api/capability/metrics`（tasks=33）、`/api/capability/snapshots`（1）正常；
- 构建产物含 findings 新工具栏。

## 5. 仍未完成（同 docs/266）

事件日志未做完整 replay/fork 单源；子 Agent 深度 1；A/B 缺固定题集自动重放调度；
Android 动态/浏览器/外部二进制等 Docker；既有 `hints.py` 行数基线仍红。
