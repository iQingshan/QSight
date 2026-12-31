---
name: browser-client
description: 浏览器客户端与前端会话：用真实渲染拿 DOM/路由/脚本/接口，完成 JS 挑战或风控会话并复用 cookie/token 重放最小请求；通用方法，不绑定具体目标。
---

# 浏览器客户端与前端会话

适用：页面依赖 JS 渲染、SPA 路由、前端资源/打包 chunk、验证码/风控挑战，或只有浏览器里才能建立的会话时。

## 步骤

1. **先渲染再看**：用 `browse` 打开目标页，拿渲染后 DOM、标题、表单、链接与脚本；再用 `harvest_frontend` / `discover_endpoints` 收路由、chunk、接口与参数，别只对原始 HTML 正则。
2. **列攻击面**：把路由、表单字段、接口、鉴权头、签名参数、WebSocket/GraphQL 端点写进 `rendered_surface`；标注哪些来自渲染 DOM、哪些来自脚本或流量。
3. **建会话**：遇到登录/挑战/风控，用 `browse` 完成交互，或 `session_open` / `session_send` 建立会话；记录 cookie/token 的来源与用途，不伪造来源。
4. **复用会话**：把挑战得到的 cookie/token 带入后续请求（同一 host 自动携带）；缺 cookie 时不要反复硬打业务接口。
5. **回放对齐**：用 `traffic_search` / `traffic_get` 找真实请求，核对方法、头、请求体、Referer/Origin 等；用 `http_request` 重放最小请求。
6. **提取与鉴权**：从 JS/chunk 分析签名、加密与鉴权逻辑；需要时 `decode_blob` / `read_file` / `grep_file`；`ws_probe` / `graphql_introspect` 按信号使用。
7. **影响验证**：回放后用 `diff_responses` / `probe_matrix` 做身份或参数对照；只有数据/状态/执行/目标物证据才 `report_finding`。
8. **受阻收口**：挑战反复失败、验证码不可过或浏览器不可用时，写清 `blocked_by`（渲染失败/挑战类型/缺会话）与 `next_hint`，不无限重试。

## 验收

- [ ] `browser_session` 含 url / actions / challenge_state / session_refs
- [ ] 记录了实际渲染动作与结果，不是“应该能渲染”
- [ ] challenge_state 明确（无挑战 / 已通过 / 未通过及原因）
- [ ] session_refs 指向真实 cookie/token 或被脱敏的引用
- [ ] `rendered_surface` 含 routes / forms / api_endpoints / scripts
- [ ] 至少一个接口来自渲染 DOM 或 JS/流量，而非猜测
- [ ] `replay` 含 request / status / observation / session_used
- [ ] 回放使用同一会话，并注明会话依据
- [ ] 响应原文/证据引用可回查（evidence_refs 非空）
- [ ] 缺会话时没有反复硬打同一业务接口
- [ ] 没有把前端静态路径当作已发现漏洞
- [ ] 对需要审批/出站的请求遵守范围策略
- [ ] 挑战失败时给出替换方案（会话导入/手动步骤/降级）
- [ ] 工具映射与实际可用浏览器工具一致

## 常见错误

- 只拿初始 HTML 做正则：SPA 的表单、路由与接口都在脚本里。
- 忽略 Cookie 的 domain/path/过期与同源限制，导致重放失败。
- 每次重放都重新登录：浪费预算且可能触发风控。
- 把“浏览器能打开”当作“漏洞已确认”：仍需数据/状态影响证据。
- 浏览器不可用时不报告能力缺口，反而伪造响应。

## 工具映射

- 渲染/前端：`browse`、`harvest_frontend`、`discover_endpoints`、`read_file`、`grep_file`、`decode_blob`
- 会话：`session_open`、`session_send`、`session_list`、`identity_action`、`record_credential`
- 流量对照：`traffic_search`、`traffic_get`、`http_request`、`probe_matrix`、`probe_api`、`probe_format`、`diff_responses`
- 专项：`ws_probe`、`graphql_introspect`、`identity_matrix`
- 留证/收口：`report_finding`、`record_fact`、`finish_intent`
