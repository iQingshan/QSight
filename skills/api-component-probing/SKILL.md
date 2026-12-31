---
name: api-component-probing
description: 通用 API 组件探测：JSON/form 请求体 schema、字段级变异、权限字段与对象引用对照；验证影响而不是只收状态码差异。
---

# API / 请求体组件探测

适用：REST API、JSON 接口、表单接口、登录后的对象读写、批量/管理字段。

## 步骤

1. **识别组件**：先看响应 content-type 和请求体，确认是 JSON、form、query 还是混合。
2. **取 schema**：`probe_api(url, method, body, mode="schema")` 获取响应结构；
   请求体字段从真实调用/JS/抓包中取，不猜字段名。
3. **字段级变异**：用 `probe_api` 测缺失、null、空值、类型替换；
   敏感字段（role/admin/companyId/tenantId/userId/owner）在授权影响范围内用 `mode="mass"`。
4. **对象引用对照**：`probe_matrix` 换 identity/object id；不同身份下比较不同对象的数据。
5. **验证差异**：状态码/长度不同只是候选；必须用 `verify_http`、原文或独立身份复核。
6. **写回**：schema、字段覆盖写事实；确认影响写 `report_finding`，附带最小请求/响应与根因。

## 注意

- 反射、500、token“能解析”不等于影响；必须证明读到不该读的数据、权限/状态变化或执行。
- 只读任务必须遵守只读安全模式；POST 写操作先走审批。
- 同一字段的同一变异不要重复打；保存响应差异后再换字段/身份。
