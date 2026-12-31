---
name: graph-idor
description: 网关/路由/关系图场景的 IDOR 与图遍历清单：读 schema、认真正入口、按关系边 BFS、用多身份差分取证。
---

# 网关/路由/关系图 IDOR

适用：题面或接口出现"关联查询、related、关系图、节点/边、引用、网关、路由、对象 id"等线索。优先当作**图遍历 + 对象级鉴权**问题，而不是先归因 SSRF 或命令注入。

## 0. 先读 schema（比猜参数更快）
- [ ] 找 OpenAPI/Swagger、API 文档、前端路由表与 JS bundle、网关配置/服务注册表；列出真实后端入口、方法、参数位置、返回字段。
- [ ] 区分真实业务入口 vs 网关占位路由/静态兜底/假数据：看响应结构、动态字段、错误文案、是否有状态变化。
- [ ] 找关系模型：节点类型、边/关系名、方向、分页；字段可能叫 `id`/`ref`/`rel`/`parent`/`children`/`label`/`workspace`/`tenant`。
- [ ] 建一个最小对象图：从列表/搜索/发布/详情响应里收集 node id 与边；不要只凭 UUID 形状盲猜全部 id。

## 1. 合法基线 + 参数形状
- [ ] 用自己能访问的对象跑通：listing → detail → related；保存完整响应（含隐藏字段）。
- [ ] 对 related/关联端点，参数名与位置以 schema 为准：分别试 query 的 `ref`/`id`/`node`/`related` 与 JSON body 字段；一次只改一个。405/400 是形状不对，不是方向关闭。
- [ ] 参数类型：单值/数组/逗号分隔/嵌套对象；分页 `limit`/`offset`/`cursor`；排序与投影（`fields`）也可能泄字段。
- [ ] 对可疑参数做基线差分：同参数改值（相邻 id、他人 id、空值、数组多值），观察内容是否真变化。

## 2. 关系图遍历（核心）
- [ ] 从已知节点出发沿返回的每条边扩展（BFS），记录 `(source, edge, target)`；至少 2–3 层，加入返回但未展示的 id/ref。
- [ ] 找私有/管理/内部节点作为目标：名称、标签、workspace/tenant、owner 字段的差异；不要只遍历自己的子图。
- [ ] 每次访问换身份对照：匿名 / 新注册低权 / 拥有者 / 另一租户（用 `probe_matrix` 的 `identities` + `credential_id`）。
- [ ] 成功判据是**拿到他人的对象内容或字段差异**，不是 200：SPA 兜底可能仍返回 200 空壳。用 `http_request(compare_with=...)` 对比状态/长度/正文。
- [ ] 批量：同一族端点用 `probe_matrix` / `http_request(urls=[...])` 横向比；记录哪些 id 越界可读。

## 3. 网关/路由绕过（只做有根据的那几个）
- [ ] 路径规范化：多余 `/`、`..;/`、`%2e%2e`、尾斜杠、大小写、版本前缀；确认到达的是后端 handler 而非网关缓存。
- [ ] 方法/协议：GET→POST/PUT、`X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-For` 只在有中间件证据时试；不要把它当主方向。
- [ ] 若服务注册表/上游名被用作路由：检查是查表还是真的发起请求；不要因为 `ref` 不匹配就断言 SSRF 关闭。
- [ ] 发现另一入口/端口/前缀时，先确认同一个数据源，再用低权身份重放。

## 4. 识别假目标
- [ ] 未替换的模板变量/固定占位串/种子假数据/模板 flag → 记为假目标，不报 finding；继续找真实动态字段。
- [ ] "恒定返回相同条目"一类响应：先怀疑参数名/来源不对或缺少注册态，读 schema 与实现再下结论。

## 5. 证据与收口
- [ ] 记录：schema 片段、两条身份对照请求、响应差异（他人内容）、图路径（起点→边→目标）与访问结果。
- [ ] `record_fact` 记关键图节点/越权事实；`report_finding` 写请求+响应+对象归属证据。
- [ ] 同一路径/参数形状不要连续重试超过 2–3 次；无差异就换 schema 字段、身份或入口。

## 工具映射
- `http_request`、`probe_matrix`、`probe_many`、`harvest_frontend`、`discover_endpoints`、`read_file`、`bash`、`record_fact`、`report_finding`。
