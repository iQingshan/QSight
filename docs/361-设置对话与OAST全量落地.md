# 361 · 设置、对话与 OAST 全量落地

本轮把此前评估的 6 项一次性落地：唯一标题、时间统一、schema 驱动设置、独立 OAST gateway、
Chat v2、Finding Sidecar（只读 + 行动 + 确认写回）。日期：2026-12-31。

## 1. P0：任务标题与时间

### 唯一标题

- 唯一化放在存储层 `TasksRepo.create_task` / `rename_task`（`qsight/db/repos/tasks.py`），
  覆盖 API、Chat、MCP、分片任务等所有建任务入口；并发检查与 INSERT 同处写锁。
- 规则：折叠空白、空标题回落到 goal 前 60 字、再空回落“未命名任务”；重名追加
  ` · 2`、` · 3` ……；最长 200 字。旧库已有重复标题不做破坏性迁移。
- 评测运行器（`bench/arena.py`）按 `[TSecBench] <code>` 精确续跑/复用，创建时显式
  `unique_title=False` 保留精确标题；其余入口默认唯一。
- 前端 `Tasks.tsx`：模板点击只生成**建议标题**（模板名 · 首个目标 host · MM-DD HH:mm）；
  用户手改标题后再切换模板不会覆盖；任务列表支持内联重命名；新建成功提示实际标题。
- `PATCH /api/tasks/{id}` 走 `Store.rename_task`，同样唯一化并返回落库后的最终标题。

### 时间统一

- 根因：SQLite `datetime('now')` 写入无时区 UTC 字符串，JS 当本地时间解析（UTC+8 下偏差 8h）；
  `llm_records.ts` 265/265 条均为旧格式，`findings.updated_at` 新旧混用。
- 前端：`web/components/ui.tsx` 新增 `parseTime` / `absTime`；无时区的
  `YYYY-MM-DD HH:MM:SS(.fff)` 与 `YYYY-MM-DDTHH:MM:SS` 一律按 UTC 解析；`relTime` 全部调用点受益。
  `Findings.tsx` 列表显示“创建 …”，详情同时显示创建/更新绝对时间；`SightOverview` 与设置审计
  使用本地绝对时间。
- 后端：`qsight` 内 50 处 SQL 写入（24 个文件）由 `datetime('now')` 改为
  `strftime('%Y-%m-%dT%H:%M:%S+00:00','now')`；`tasks_extra` 重命名不再用 naive `utcnow()`。
- 迁移：`qsight/db/time_migration.py` 在启动 `_migrate` 中执行一次（台账
  `020_utc_timestamp_normalization`），仅把时间列里严格的无时区 UTC 字符串规范成带 `+00:00`；
  幂等，不改其它文本。当前库 265 条 `llm_records.ts`、旧 findings 的 `updated_at` 已规范化。
- `planner_context.effort_roi` 兼容旧 naive 时间（否则 aware now 相减抛错，ROI 永远为空）。

## 2. 设置系统（schema 驱动）

唯一来源：`qsight/config_schema.py`（10 组 / 82 字段），`config_view.EDITABLE` 由其派生。
组：预算与硬停止、自适应成本与收敛、并发与调度、规划上下文与 Worker 行为、工具/限流/代理、
对话/RAG/Sidecar、访问边界与审批、沙箱运行时、OAST 带外回连、Checkpoint 保留。

### API

- `GET /api/settings/schema`：返回 groups/fields（type、default、min/max/step/unit、options、
  effect、effect_note、secret、confirm、advanced、当前 value/source/configured）。
- `PUT /api/settings`：body `{values?, reset?}`；全量校验后原子应用；422
  `{detail:{errors:[{key,message}]}}` 不产生部分写入；旧全量 payload 跳过未变化项；secret 留空表示
  不修改；reset 删除 `.env` 对应 `QS_*` 行并回落默认/进程环境。响应含
  `applied/hot/new_task/restart_required/persisted/changed/skipped`。审计记录 old/new（密钥脱敏）。
- `GET /api/settings` 保留旧形状，secret 返回空串 + `_secrets_configured`；
  `GET /api/settings/effective` 修正来源为 `runtime > db(只读兼容) > .env/进程环境 > default`。
- 持久化沿用 `.env` + runtime，不写 DB；`max_active_tasks` 等热更新通过 Manager hook。

### max_active_tasks

`qsight/engine/active_tasks.py` 用 `Condition` 动态限制器替换启动时缓存的 Semaphore：始终计数，
0 放行，调大立即唤醒等待者，调小不抢占已运行任务，取消/异常不漏 permit。PUT 后
`Manager.apply_runtime_settings` 更新限制器；旧测试注入 `_active_sem` 的路径保留 fallback。

### 前端

`Settings.tsx` 的 6 个 tab：模型配置 / 安全与沙箱 / 运行参数 / OAST 回连 / 系统更新 / 系统与审计。
security/runtime/oast 由 `web/components/settings/*` 按 schema 渲染，模型/更新/审计保留原组件：

- 草稿保存（只发 dirty）、放弃、按组恢复默认（确认旧→新、提交 reset）、来源/生效范围徽标；
- 数字草稿为空不会变 0；422 字段级错误保留草稿并定位；危险字段确认弹窗；
- secret 用 password，已配置时留空不修改/可逐字段 reset，服务端值永不进入前端状态；
- OAST 页“测试连接”调用 `POST /api/oast/test`，展示 preflight/auth/dependency/register 分项。

## 3. 独立 OAST Gateway

- 服务：`services/oast_gateway/`（FastAPI + SQLite WAL，独立 API Key）；
  部署：`deploy/oast-gateway/{compose.yml,Caddyfile,.env.example,README.md}`（gateway 不映射主机
  端口，Caddy 负责 80/443；HTTP/HTTPS 都接收回调，不强制跳转；管理 API 仅 HTTPS + Key）。
- 端点：`/healthz`、`/oast/preflight`、`/o/{token}`、`/oast/{token}`（7 方法，1x1 GIF，body 64KiB
  截断/存 2000 字）、`POST /api/v1/tokens`、`GET /api/v1/tokens/{token}/events`、
  `GET /api/v1/events`、`DELETE /api/v1/tokens/{token}`、`GET /api/v1/me`。Bearer 或 X-API-Key；
  无 Key fail-closed；TTL 过期回调 410，事件可读至宽限期；事件按 id 增量；重启持久化。
- QSight 侧：`qsight/core/oast_providers/*` + `oast_service.py`，provider=local/relay/interactsh；
  token 按前缀路由（`rl_`→relay、`is_`→interactsh、其余 local），旧 12-hex token 兼容。
  `oast_new/oast_check`、`verify_ssrf`、worker/task 的带外可用性提示全部走统一 service/advice。
- 管理 API：`GET /api/oast/status`、`POST /api/oast/test`（不泄露 Key；草稿只改端点不重填 Key 时
  拒绝发请求，防凭据外发）。设置页 OAST 组包含 10 个字段与测试卡片。
- local 仍为主服务内存接收（重启清空，保持原设计）；relay 事件存 gateway；主服务关闭时不会
  错误暴露 gateway 域名作为本机服务地址（relay 用 `agent_callback_host`/VPN 探测）。
- Interactsh 为**可选 provider**：依赖 `python-interactsh`（`pip install -e ".[interactsh]"`，
  上游以 GitHub 提供）；当前环境未安装，依赖缺失时明确报错，不静默降级；尚未对真实 Interactsh
  服务做端到端验证。P1 的 HTTP relay 与 local 已测试可用。

## 4. Chat v2

- 新运行器：`qsight/core/chat_runtime.py`（不再走旧 `manager.chat` / graph）；显式流式循环：
  `session → assistant.delta* → tool.start/result* → action.proposed? → citation* → done|stopped|error`。
  停止置 flag + 取消在途模型等待，部分内容落库 `status=stopped`；`regenerate_message_id` 标记旧
  assistant `superseded` 并复用前一条 user；每会话同时只跑一个 run（冲突 409）。
- 端点：`POST /api/chat/stream`（SSE，fetch POST + Bearer 兼容登录）、`POST /api/chat`（同步兼容）、
  `/api/chat/sessions*`（创建/列表/详情/消息/改名/删除/停止/状态）、`/api/chat/proposals*`
  （列表/确认/拒绝）。旧 `/api/conversations*` 与 `/api/tasks/{id}/chat/stop` 改走新运行时。
- 迁移（`013_chat_v2_sidecar`）：`chat_sessions` 增 finding_id/mode/policy/parent_session_id/metadata；
  `chat_messages` 增 run_id/status/citations/tool_events/prompt_tokens/completion_tokens/error/meta；
  新表 `chat_proposals`、`sidecar_evidence`；`findings.parent_finding_id`。旧消息按 done 兼容。
- 流式模型：`llm/records.stream_model` + SystemMergeModel/FailoverModel 显式 `astream`；
  聚合 AIMessageChunk 的 content/tool_calls/usage；工具调用逐个执行并回填 ToolMessage；
  历史重注入最近消息与工具结果摘要。普通 chat/ Sidecar 分别用 `chat_max_turns`/`sidecar_max_turns`，
  不计入主任务预算。
- 前端：`web/app/chat/page.tsx` 重写 + `web/components/chat/*`、`web/lib/chat-*.ts`：
  SSE 分块/CRLF/注释解析、零依赖安全 Markdown（代码块复制/引用块/列表/链接）、流式光标、
  工具卡片、引用 chip/证据抽屉、停止/重试/重新生成、会话改名删除、草稿保留、自动滚动、
  提案确认卡片（待确认置顶）。不新增 npm 依赖、不改 globals.css。

## 5. Finding Sidecar（旁路）

- 入口：Finding 详情抽屉 tab“证据详情 | 追问 / 后续利用”，或 Finding 行“追问”；独立会话绑定
  `finding_id`，不进入主任务 planner/worker，不消耗主任务 rounds/budget。
- 只读模式（默认）：工具仅 `get_finding/get_proof/get_exchange/search_traffic/list_facts/
  get_goal/get_scope`；task 隔离、fence/截断、不构造网络/写工具；提示词注入聚焦 finding 摘要
  与只读规则。引用统一 `finding#N` / `traffic#N` / `exchange#N` / `proof:po_x`，服务端按 task
  校验后发 `citation` 事件并持久化。
- 行动模式：需 `sidecar_action_enabled` 且用户显式确认（`PATCH mode=action confirm:true`）；
  追加 `probe_http`（默认 GET/HEAD/OPTIONS；写方法需显式 allow_mutating；经 ScopePolicy/
  task_egress/只读安全模式/safety_fence/限流；结果写 exchange/sidecar_evidence，不自动产 finding/fact）、
  `oast_new/oast_check`、`propose_hint/propose_sub_finding/propose_new_task/propose_new_evidence`。
  只读模式工具面完全没有行动/提案工具，也拒绝确认接口。
- 写回必须用户确认（模型只能创建 pending proposal）：
  - `add_hint/hint`：写 runtime_hints + activity，不自动 resume；仅 payload.resume=true 且任务
    非 running/paused 才调用 continue_task；hint 为内存队列，重启丢失。
  - `sub_finding`：新建 child（parent_finding_id、origin=sidecar、unverified/suspected、proof_level=0），
    不自动 verified，不绕过 proof 门禁；父任务/证据归属校验。
  - `new_evidence`：只追加 evidence/traffic_refs，不改 verify/impact/proof/title/severity。
  - `new_task`：走 manager.create_task（沿用唯一标题）。
  - 普通 Chat 的 create_task/control_task/add_hint 也改为待确认提案，确认后才执行。
  - 确认幂等（pending→applied；重复确认返回已应用）；reject 后不可确认；审计只记 id/kind/ids。

## 6. 验证

- `python -m pytest tests -q`：**356 passed**（69s）；其中新增设置/并发/标题时间/OAST gateway/
  OAST service/chat v2/sidecar 测试 100+ 项。
- 前端：`tsc --noEmit` 通过；`npm run build` 成功（chat 与 settings 页面 chunk 已生成）。
- 真实服务（重启后）：`/api/settings/schema` 10 组/82 字段；OAST local test 通过；无效 PUT 422
  且无部分写入；`adaptive_stagnation_rounds` 4→5 写 `.env`/source=runtime，再 reset 回落 default
  且 `.env` 行删除；真实 Chat SSE 流式返回 OK（1162 tokens）；真实 Sidecar 只读调用
  `get_finding/get_proof`、输出 citations 并删除测试会话；启动迁移把旧 llm/findings 时间规范化。
- 真实 relay 闭环：本地启动独立 gateway（18082，LAN 地址）→ `OastService(provider=relay)` 注册
  `rl_` token → 真实 GET 回调 200/GIF → `oast_check` 读到 1 条并去重 → 删除后 404；`test_connection`
  的 preflight/auth 两项均通过。
- 真实浏览器冒烟（headless Chrome，22 项）：设置运行参数/来源徽标/恢复默认确认、OAST 测试通过、
  模板建议标题与“手改后不被模板覆盖”、Chat v2 页面渲染、无 console error/异常。
- 局限/未在本地实测：真实 Docker/Caddy 部署（本机无 Docker/Caddy，模板与配置已做静态检查）；
  真实 Interactsh 服务（依赖未安装）；真实行动模式外网探测（用 mock 测试覆盖守卫）；
  多进程 Chat run 与断线事件重放（单进程 active runs；流内不逐 delta 落库，完成/停止后落库）；
  Chat 旧 RAG/技能索引未迁移注入；probe_http 未走 worker 的 oracle/tool_runs 记账。

## 7. 首轮使用反馈修复（同日）

### 设置页收敛

- 默认只显示 **23 个常用项**（运行参数 12、安全 6、OAST 5）；其余 **59 项高级配置**由顶部
  “显示全部配置（+N）”一键展开/收起，API 与校验仍支持全部 82 项。运行参数常用项：
  token/LLM 调用/硬预算/墙钟、自适应预算开关与 STOP 动作、并发任务/Worker、目标 rps/rpm、
  Sidecar 行动/写回开关。高级项包含轮次/步数、上下文预算、工具细节、检查点、Interactsh 等。
- 简洁模式字段只保留 label、单行说明（超长省略）、控件、已修改/错误；来源/生效范围徽标、key、
  默认值/范围、生效说明、分组长说明只在“显示全部配置”后出现；错误落在高级项时自动展开并定位。
- 分组“恢复默认”在简洁模式只重置当前可见的常用项；完整模式重置全组。

### Chat 外层滚动

- 根因：`.main` 原本对所有页面 `overflow-y:auto`，chat-wrap 又用 `calc(100dvh - 168px)`，
  加上 page-head/topbar 后超出视口，导致整页可滚动。
- 修复：Shell 给 `/chat` 加 `main-chat`；`main-chat` 使用 `overflow:hidden` + 纵向 flex，
  chat 页面/chat-wrap/聊天卡片逐级 `min-height:0; flex:1`，只有 `.chat-feed` 内部滚动。
  实测 1366×768 长对话：`main.scrollHeight == innerHeight`，feed 1371/485 内部滚动。
- 窄屏（≤760px）：会话列表变成顶部 128px 紧凑条并可内部滚动，聊天面板占满剩余高度；
  ≤860px 隐藏 page-head 长副标题。390×844 下 composer 和发送按钮在视口内。

### 新建任务 / Sidecar 追问按钮需要下滑

- 根因不是单纯“太高”，而是 `.main-content > *` 的入场动画保留 `transform`，使页面根节点成为
  `position:fixed` 抽屉的包含块：抽屉 top 变成 80–98px，`height:100vh` 时底部被推出屏幕。
- 修复：`qs-rise` 改为纯 opacity 动画；`.page > *` 也使用纯淡入；抽屉高度使用 `100dvh`，
  header/body/footer 分别 `flex:0/1/0` 且 body `min-height:0`。新建任务 footer“取消/创建并开始”
  固定在抽屉底部；Sidecar 的输入框/发送按钮固定在抽屉底部，只有消息区滚动。
- 实测 1920×1080 / 1440×900 / 1366×768 / 1280×720 / 1024×768 / 900×700 / 768×1024 / 430×932 /
  390×844：抽屉 top=0、bottom=innerHeight；新建任务 `footVisible=true`；Sidecar
  `sendVisible=true`。设置页在窄屏改为横向可滚动 tab，卡片宽度不再溢出（390 宽时 345px 容器）。

## 8. 复核显示修正与每主机并发默认值

### 复核显示：未复现 ≠ 已丢弃

- 原实现把 `verify_state=not_reproduced`（自动复核未通过）和 `verify_state=discarded`
  （人工/显式丢弃）都显示成“已丢弃”，并合并计数；实际数据中 3 条是自动 `not_reproduced`，
  没有一条是人工丢弃，因此复核栏看起来不准确。
- 拆分后：`verified`=已确认、`candidate/unverified/suspect`=候选、`not_reproduced`=未复现、
  `discarded`=已丢弃。发现页、总览卡片、引用卡片和筛选器统一使用
  `web/lib/findingStatus.ts` 的同一映射。
- `finding_pool` 同步返回 `not_reproduced_n` / `discarded_n` / `closed_n` / `merged_n`；
  规划器与 supervisor 的“发现池”提示也改用“未复现 / 已丢弃”拆分文案。`merged` 项只留痕，
  不计入候选/确认/否定；前端在后端提供 `merged_n` 时显示“已合并 N 仅留痕”。
- 被否定的 finding 仍可能挂着旧 Proof Object；列表和详情现在将其标为
  “历史证书 PoE N（已失效）”，详情顶部明确“仅保留审计，不能作为有效证明”，避免与
  `not_reproduced` 状态矛盾。
- 浏览器实测当前任务发现页：`1 候选 / 0 已确认 / 2 未复现 / 0 已丢弃`；详情显示“未复现”，
  `console` 无错误。合并项不进入该列表（后端返回 `merged_n` 后显示“已合并 N 仅留痕”）；
  当前任务最新为 5 条 merged。

### 每主机并发默认值

- `max_inflight_per_host` 的代码默认值原为 `0`（不限制，实际由 `worker_count` 约束）；
  当前实例 `.env` 原为 `2`。本次把代码默认值改为 `4`、`.env.example` 改为 `4`，并通过
  `/api/settings` 把当前实例从 `2` 改为 `4`（已写回 `.env`）。
- 作用域仍是 `new_task`：任务图构建时创建按 host 的信号量；当前运行中的任务（创建于
  `max_inflight_per_host=2` 时）不会热更新。为避免打断在途 worker，本次未重启服务；
  新任务立即使用 4，服务重启后代码默认值/发现池拆分/规划提示同时生效。
- 当前实例另有 `worker_count=8`（`.env`），因此单目标新任务的有效 worker 并发为
  `min(8, 4)=4`；不应仅靠继续加 `worker_count` 提速。

## 9. 任务日志驱动的收敛与调度优化（2026-12-31 深夜）

基于 `t_1a2cc6dcdaf` 的真实日志（最终 13 轮、590 次 LLM 调用、约 14.83M tokens）做的
P0/P1 修复；不改变默认预算语义，不新增数据库迁移。

### 9.1 验证与报告收敛

- **报告意图不再误判 verifier**：`roles.infer_role` 新增 `is_report_intent()`；`technique`
  为 report/conclusion/final_report，或摘要明确“形成结论/汇总结论/生成报告/最终报告”时
  返回 `worker`，不再套 verifier 的 `min_steps≈28`、37 个工具与强制 `verdict` 交接。
  真正“复核/独立验证/复验”意图仍走 verifier。
- **verify_finding 护栏**：仅 `result=verified`（含 reproduced 别名）时，对已
  `not_reproduced/discarded` finding 直接拒绝且不记 proof gap；同一
  `(task, intent, finding)` 的 verified 尝试硬上限 3 次，第 4 次起入口返回终态提示。
  `not_reproduced/suspect/refuted` 等终止写回永远放行、不占上限。计数写入
  `settings`（跨进程），长期会有少量 `verify_finding.attempts.*` 行。
- **报告意图创建条件**：至少 3 条非合并、非 `not_reproduced/discarded` 的 finding 才创建
  “形成结论”意图；旧实现把 2 条已否定 + 1 条候选也算成 3 条，直接制造了 #116 的验证循环。

### 9.2 否定状态与能力联动

- `belief_graph.invalidate_finding` 新增：关闭 `proving_ids` 引用被否定 finding 的能力节点
  （`state='closed'`、payload `status='closed'`、`verified=False`、失效元数据），并撤销对应
  `capability_transfer.patterns`（按 `source_task_id + source_node_id` 精确匹配、幂等）；
  返回新增 `capabilities_closed/capability_ids/patterns_revoked/pattern_ids`。
- `capability_ledger.unverified_proving_finding_ids()`：只对 held 能力校验，仅统计指向本任务
  finding 的 proving id；非 finding/跨任务 id 忽略。`record_fact` 在写入 held 能力前调用，
  若引用未 verified 的 finding 直接返回 ERROR（#133 类污染）。
- 活跃 finding 过滤：`world_model.is_active_finding` 排除 `merged/not_reproduced/discarded`；
  `goal_engine.finding_actionable` 同步排除，防止同模式横向/利用升级继续引用已否定结论；
  planner 的投入产出提示拆分为“已确认/候选/未复现·丢弃”；finalize 经验入库只取 verified。

### 9.3 调度小修（按只读分析建议）

- 黑板 claim 与 plan 积压排序的 priority 改为 `COALESCE(...,50)`，同时 PUCT 的 prior/reward
  缺省 50；避免无 priority 的旧意图（如 #44）被 NULL 排到最后。
- `intent_dedupe._PATH_RE` 的负向后顾从 `[\w.]` 改为 `[A-Za-z0-9_.]`，修复“对/ops/...”这类
  中文紧邻路径抽不到 endpoint、dedupe key 对齐失败的问题。

### 9.4 本轮暂不实施

- `work` 跨轮 pull-drain（解决 collect 等待整轮、报告意图期间空槽）：属中高风险核心调度改造，
  需单独反事实集成测试；本轮先通过缩短报告意图、限制验证重试降低尾延迟。
- 按角色裁剪工具 schema（当前 worker 平均 prompt 仍约 26k tokens，工具 schema 是最大可削减项）
  与端点预算的派单前预检：记录为下一阶段，需 A/B 量化与更多测试。
- 硬预算默认值未改（保持 0=不限制）；建议新任务按需显式设置 token/墙钟硬上限。

### 9.5 运行处置

- 旧任务在修复前又出现 #1 假 RCE 从 `not_reproduced` 被重新 `verified`（白名单模拟执行器被
  重新表述后通过）；为避免继续消耗，已通过 `/control` 以 `operator_stop` 停止（13 轮、
  590 次调用、14,829,414 tokens），数据保留。
- 服务已重启（PID 27132）加载新代码；`/api/settings` 确认 `max_inflight_per_host=4`、
  `worker_count=8`；`/api/settings/schema` 确认默认值 4、82 字段。
- 重启后 `/api/tasks/t_1a2cc6dcdaf/finding-pool` 返回拆分字段：
  `candidate_n=1 / verified_n=1 / not_reproduced_n=2 / discarded_n=0 / merged_n=6`。
  **旧任务最后那次 #1 verified 是旧代码行为，不作为新代码有效性依据；新任务才会使用新护栏。**
- 旧任务遗留的迁移模式 `ctp_592000e2332c91d9`（source_node_id=133）已按新逻辑撤销，避免同目标
  新任务继承假 RCE 假设；历史任务节点本身保留供审计，不做回溯改写。

## 相关文件

- 设置：`qsight/config_schema.py`、`qsight/config_view.py`、`qsight/api/routes/settings.py`、
  `qsight/engine/active_tasks.py`、`web/components/settings/*`、`web/lib/settings-api.ts`
- 标题/时间：`qsight/core/task_titles.py`、`qsight/db/time_migration.py`、`web/components/ui.tsx`、
  `tests/test_task_titles_time.py`
- OAST：`services/oast_gateway/*`、`deploy/oast-gateway/*`、`qsight/core/oast_service.py`、
  `qsight/core/oast_providers/*`、`qsight/api/routes/oast_admin.py`
- Chat/Sidecar：`qsight/core/chat_runtime.py`、`qsight/core/sidecar_tools.py`、
  `qsight/db/repos/{misc,findings}.py`、`web/app/chat/page.tsx`、`web/components/chat/*`、
  `web/components/Findings.tsx`
- 复核状态：`web/lib/findingStatus.ts`、`web/components/Findings.tsx`、
  `web/components/SightOverview.tsx`、`web/components/chat/CitationDetailCard.tsx`、
  `tests/test_finding_pool.py`
- 收敛/能力/调度：`qsight/core/roles.py`、`qsight/core/tools.py`、
  `qsight/core/belief_graph.py`、`qsight/core/capability_ledger.py`、
  `qsight/core/capability_transfer.py`、`qsight/core/world_model.py`、
  `qsight/core/goal_engine.py`、`qsight/core/blackboard.py`、`qsight/core/intent_dedupe.py`、
  `qsight/graphs/task.py`、`tests/test_role_inference.py`、`tests/test_verify_loop.py`、
  `tests/test_capability_invalidation.py`、`tests/test_capability_write_gate.py`、
  `tests/test_active_finding_filter.py`、`tests/test_finding_actionable.py`、
  `tests/test_intent_dedupe_path.py`
