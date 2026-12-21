# docs/248 · ARTEX 能力借鉴落地（P0-1/2/3/4/5 + P1；P0-6 不做）

> 依据 docs/247。用户要求：**P0-6 不做，工具链尽量精简，让 AI 发挥自己的能力**；
> 其余全部按老规矩落地（改动 → 单测 → 复盘 → 重启）。
> 未新增任何工具（沿用现有 probe_matrix / report_finding / retester / cases 等）。

## P0-1　findall 任务形态

- `engagement.goal_kind` 新增 **findall** 类型（"发现/找全/全面评估/覆盖所有入口漏洞"，
  优先级在 report 之前）；`evidence_for("findall")`：已知入口覆盖 ≥80%（已知 <3 免检）
  且**至少试过 4/6 个检查维度**（参数/身份/方法/注入/文件/业务）才算达成，不看 flag/权限；
- intake 锚定：用户目标本身是 findall 且分解里没有 findall 目标 → 把原目标补进去；
- 内置任务模板新增 **「全面漏洞评估（findall）」**（`misc.py` BUILTIN_TEMPLATES），
  目标写清"高/中/低都算，逐条 finding，低危保留"。

## P0-2　授权矩阵（全端点 × 方法 × 身份）

- `CreateTaskRequest` 新增 `credentials: list[dict]`（label/username/password/token/cookie/endpoint/protocol），
  创建任务时写入 credentials 表——这样"低权 key 对照"才有基线（之前任务接口不能带初始凭据）；
- `_dispatch_coverage` 的旧「⑤ 身份对照（仅 1 个 401 路径）」换成
  **「⑤ 授权矩阵」**：有 cookie/token 凭据时，取 coverage 台账里未做过的已知端点，
  每批 ≤6 个，每个端点出一步 `probe_matrix(url, methods=[GET,POST], identities=[0, <cred ids>])`，
  末尾一步要求把差异写成 `report_finding`：标题=「功能级授权缺失/未授权访问」，
  只读 low/medium、可写/可读管理或他人数据 high；同端点族可合并一条、不同根因分开。
  已处理的端点存 `task.authz_done.<id>` 设置，避免重复派。
- 仍保留「登录剧本」：cookie/token 凭据为 0 时先拿身份。

## P0-3　finding 后半程（自动复测 + 自动报告）

- 新增 `core/finding_pipeline.py`：`report_finding` 后台自动跑
  **独立 LLM retester**（复用现有 `graphs/retester.py`，独立 ToolContext：不共享 worker 的 intent_id）
  → verdict=reproduced 时写 `verify_state='verified'` → 自动调用 reporter；
- `reports/generator.py` 新增 `generate_finding_report(store, model, finding_id)`：
  按现有报告结构（概述/影响/复现/证据/PoC/根因/修复）写结构化 Markdown，写入 `findings.report`；
- `report_finding` 里在机械 retester 之后 `finding_pipeline.schedule(ctx, fid)`；
  只在非 mock LLM 环境启用（测试/离线不受影响）；失败只写一条 activity 不抛；
- 同根因合并：`store.report_finding` 既有「同标题/同实体/同根因」自动合并逻辑照旧生效；
  finding cases 归并 API 保留。

## P0-4　凭据利用

- `_dispatch_coverage` 新增 **「⑤b 凭据利用」**：每条新凭据（≤2 条/批）自动派意图：
  用 `credential_id` 访问需要身份的业务接口（密码型凭据要求先登录并 record_credential 成会话），
  记录请求/响应；拿到的新会话/token 立刻 `record_credential`；越权/数据泄露写 `report_finding`，
  没有新数据写否定事实；已用凭据存 `task.cred_used.<id>`。
- 这些动作全部用现有工具（http_request / probe_matrix / record_credential / report_finding），
  没有新增工具。

## P0-5　提示词与守卫（宽度纪律）

- `worker.j2`：
  * 明确"**不是只有拿到目标物才算发现**"：任何可复现缺陷都 `report_finding`（未授权/越权/
    功能级授权缺失/信息泄露/配置/注入/文件/SSRF/业务逻辑/低危项），按真实影响定级；
  * 新增 **「信号 → 动作速查」** 表（报错栈→sqlmap_scan、403/WAF→probe_variants、JWT→jwt_tool、
    JS→harvest_frontend/discover_endpoints、上传/下载→upload_file、截断→traffic_get/工作区文件）；
  * 新增 **判死门槛**：写"不存在/不可利用/已穷尽"要 **≥3 个不同维度**的原始证据，不够写 inferred。
- `planner_context` 规则 2：同族拦截按**维度**放行（从现有维度标记里算出"这条想试的新维度"，
  只要它不在已试集合里就放行；否则保持原拦截+维度菜单）。

## P1　发现页

- `web/components/Findings.tsx` 增加「全部等级/严重/高危/中危/低危/信息」与
  「全部状态/已确认/待复核/已丢弃」筛选（发现页本来已有 verify_state、报告渲染）；
  已 `next build`（web/out 更新）。

## 不做

- P0-6（browser/Playwright/MCP、自动前端探测扩展）按用户要求不做；未新增任何工具。

## 验证

- 新增 `tests/test_generic_248.py` 6 条（findall 分类/证据、授权矩阵+凭据利用、finding 流水线、
  提示词/守卫、创建任务带凭据）；通过；
- 相关旧用例（209/214/216/218/220/222/224/227/246）48+ 通过；
- 全量单测：见收尾输出；服务随后重启。
# docs/248 · ARTEX 能力借鉴落地（P0-1/2/3/4/5 + P1；P0-6 不做）

> 依据 docs/247。用户要求：**P0-6 不做，工具链尽量精简，让 AI 发挥自己的能力**；
> 其余全部按老规矩落地（改动 → 单测 → 复盘 → 重启）。
> 未新增任何工具（沿用现有 probe_matrix / report_finding / retester / cases 等）。

## P0-1　findall 任务形态

- `engagement.goal_kind` 新增 **findall** 类型（"发现/找全/全面评估/覆盖所有入口漏洞"，
  优先级在 report 之前）；`evidence_for("findall")`：已知入口覆盖 ≥80%（已知 <3 免检）
  且**至少试过 4/6 个检查维度**（参数/身份/方法/注入/文件/业务）才算达成，不看 flag/权限；
- intake 锚定：用户目标本身是 findall 且分解里没有 findall 目标 → 把原目标补进去；
- 内置任务模板新增 **「全面漏洞评估（findall）」**（`misc.py` BUILTIN_TEMPLATES），
  目标写清"高/中/低都算，逐条 finding，低危保留"。

## P0-2　授权矩阵（全端点 × 方法 × 身份）

- `CreateTaskRequest` 新增 `credentials: list[dict]`（label/username/password/token/cookie/endpoint/protocol），
  创建任务时写入 credentials 表——这样"低权 key 对照"才有基线（之前任务接口不能带初始凭据）；
- `_dispatch_coverage` 的旧「⑤ 身份对照（仅 1 个 401 路径）」换成
  **「⑤ 授权矩阵」**：有 cookie/token 凭据时，取 coverage 台账里未做过的已知端点，
  每批 ≤6 个，每个端点出一步 `probe_matrix(url, methods=[GET,POST], identities=[0, <cred ids>])`，
  末尾一步要求把差异写成 `report_finding`：标题=「功能级授权缺失/未授权访问」，
  只读 low/medium、可写/可读管理或他人数据 high；同端点族可合并一条、不同根因分开。
  已处理的端点存 `task.authz_done.<id>` 设置，避免重复派。
- 仍保留「登录剧本」：cookie/token 凭据为 0 时先拿身份。

## P0-3　finding 后半程（自动复测 + 自动报告）

- 新增 `core/finding_pipeline.py`：`report_finding` 后台自动跑
  **独立 LLM retester**（复用现有 `graphs/retester.py`，独立 ToolContext：不共享 worker 的 intent_id）
  → verdict=reproduced 时写 `verify_state='verified'` → 自动调用 reporter；
- `reports/generator.py` 新增 `generate_finding_report(store, model, finding_id)`：
  按现有报告结构（概述/影响/复现/证据/PoC/根因/修复）写结构化 Markdown，写入 `findings.report`；
- `report_finding` 里在机械 retester 之后 `finding_pipeline.schedule(ctx, fid)`；
  只在非 mock LLM 环境启用（测试/离线不受影响）；失败只写一条 activity 不抛；
- 同根因合并：`store.report_finding` 既有「同标题/同实体/同根因」自动合并逻辑照旧生效；
  finding cases 归并 API 保留。

## P0-4　凭据利用

- `_dispatch_coverage` 新增 **「⑤b 凭据利用」**：每条新凭据（≤2 条/批）自动派意图：
  用 `credential_id` 访问需要身份的业务接口（密码型凭据要求先登录并 record_credential 成会话），
  记录请求/响应；拿到的新会话/token 立刻 `record_credential`；越权/数据泄露写 `report_finding`，
  没有新数据写否定事实；已用凭据存 `task.cred_used.<id>`。
- 这些动作全部用现有工具（http_request / probe_matrix / record_credential / report_finding），
  没有新增工具。

## P0-5　提示词与守卫（宽度纪律）

- `worker.j2`：
  * 明确"**不是只有拿到目标物才算发现**"：任何可复现缺陷都 `report_finding`（未授权/越权/
    功能级授权缺失/信息泄露/配置/注入/文件/SSRF/业务逻辑/低危项），按真实影响定级；
  * 新增 **「信号 → 动作速查」** 表（报错栈→sqlmap_scan、403/WAF→probe_variants、JWT→jwt_tool、
    JS→harvest_frontend/discover_endpoints、上传/下载→upload_file、截断→traffic_get/工作区文件）；
  * 新增 **判死门槛**：写"不存在/不可利用/已穷尽"要 **≥3 个不同维度**的原始证据，不够写 inferred。
- `planner_context` 规则 2：同族拦截按**维度**放行（从现有维度标记里算出"这条想试的新维度"，
  只要它不在已试集合里就放行；否则保持原拦截+维度菜单）。

## P1　发现页

- `web/components/Findings.tsx` 增加「全部等级/严重/高危/中危/低危/信息」与
  「全部状态/已确认/待复核/已丢弃」筛选（发现页本来已有 verify_state、报告渲染）；
  已 `next build`（web/out 更新）。

## 不做

- P0-6（browser/Playwright/MCP、自动前端探测扩展）按用户要求不做；未新增任何工具。

## 验证

- 新增 `tests/test_generic_248.py` 6 条（findall 分类/证据、授权矩阵+凭据利用、finding 流水线、
  提示词/守卫、创建任务带凭据）；通过；
- 相关旧用例（209/214/216/218/220/222/224/227/246）48+ 通过；
- 全量单测：见收尾输出；服务随后重启。


## 落地时按仓库规则做的两处修正

1. **finding 流水线放在 `graphs/`，不在 `core/`**（`tests/test_structure.py::test_core_does_not_import_api_or_engine`
   禁止 core 反向依赖 graphs）。`graphs/finding_pipeline.py` 的 `schedule_pending(ctx, store)` 由
   task graph 的 `collect` / `refill` 调用：扫 `verify_state='candidate'` 的 finding（已排过的记
   `task.auto_pipeline.<id>` 设置），后台跑「独立 LLM 复测 → reproduced → 写 finding 报告」。
2. **worker 提示词的「信号→动作速查」表没有加**（`tests/test_tool_knowledge_lives_in_schema.py`
   明确禁止"某类目标→某工具"路由表；也符合用户"工具链精简、让 AI 自己发挥"）。保留的是
   通用纪律：finding-first、判死门槛 ≥3 维度；工具选择仍由工具 schema 描述给出。

（P0-6 按用户要求不做，未新增任何工具。）
