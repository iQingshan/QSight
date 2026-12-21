# docs/297 · 三个已完成漏洞评估任务复盘与 JSON 组件补足方案

分析对象：三个已完成（status=done, terminal_reason=goals_proven）的漏洞评估任务。

## 0. 结论

### JSON 探测：当前确实缺一个“组件级”探测工具

现在的工具链只有：

- `http_request`：可手工发 JSON body，但需要模型自己拼；
- `probe_format`：只测 query/form/json 三种**形态**，JSON 只发一个 `{param: value}`；
- `probe_matrix`：主要是 query 参数/方法/身份/值对照，**不是 JSON 结构探测**；
- `probe_variants`：支持 body 编码变体，但不解析 JSON schema；
- `business_flow`：业务序列，不是 JSON 字段级变异。

缺的是：

- JSON schema/键/类型枚举；
- 缺失字段/空值/null/类型替换；
- 数组/对象边界；
- `role/admin/companyId/tenantId` 等 mass assignment；
- `__proto__` / prototype pollution 字段；
- JSON 嵌套路径与 object-id/IDOR；
- JSON 请求在不同身份下的字段级差分；
- JSON 端点级的覆盖记账和证据回写。

所以：**不是完全没有 JSON 请求，而是没有 JSON component probing。**

---

## 1. 三个已完成任务事实

| 任务 | 结果 | 轮/Token | findings | JSON 请求 | 主要问题 |
|---|---|---:|---|---:|---|
| 漏洞评估 · 颖投信息 | done | 28 / 59.17M | #149 candidate、#150 verified low、#151 candidate、#152 verified impact、#153 not_reproduced | 106/2030 | token #152 未证明更深越权；JSON API 未系统测；91 次 coverage_manager，0 handoff；#153 not_reproduced 但 report 写“可复现”；objective/delivery 仍 open |
| 漏洞评估 · 教育test | done | 8 / 10.46M | #154 low verified、#155 medium verified | 2/294 | 只到反射/异常层；#155 report 自述仅证明回显，未证明实际跳转/XSS；表单字段/业务权限/会话链不足 |
| 漏洞评估 · 教育test1 | done | 2 / 16K | #156 candidate | 0/128 | 2 轮就结束，仅 1 个 candidate、无 report；task=done 但 objective open；完成门禁明显失效 |

### 核心问题

1. **完成态与 Goal 状态不一致**：三个任务都 done，但 objective/delivery/candidate 仍有 open。
2. **完成标准过宽**：教育test1 只有 candidate、无 report 就 done。
3. **finding 状态/报告不一致**：
   - 颖投 #153 `not_reproduced`，report 却写“可复现”；
   - 教育test #155 report 自述“只证明反射，未证明跳转/XSS”，但 verified/vulnerable。
4. **发现到影响缺纵深**：
   - 颖投 #152 token 只证明读取自身数据；
   - 教育test 只到登录异常/反射参数；
   - 教育test1 只到验证码绕过 candidate。
5. **JSON component 缺失**：颖投有 106 个 JSON body 请求，但没有 schema/字段级变异；教育test 只有 2 个 JSON 请求，说明模型没有把 JSON API 组件建模；教育test1 0 个 JSON（ASP 表单题，本身不需要 JSON，但说明组件识别需按形态路由）。
6. **角色分配失衡**：颖投 coverage_manager 91 次、verifier 44 次、source_auditor 3 次；三个任务 handoff 全为 0。
7. **安全/状态修复虽然做了，但完成质量门禁还没补**。

---

## 2. JSON 组件应补的能力

### 2.1 先发现，再探测

新增通用 `ApiComponent` 模型：

```text
ApiComponent(
  task_id, host, path, method,
  content_type,         # application/json / form / xml
  schema,               # keys/types/nested/arrays
  auth,                 # anonymous / token / cookie / role
  sample_request,
  sample_response,
  discovered_from,      # response / JS / OpenAPI / HAR / form
  coverage_state
)
```

来源：

- 2xx/4xx JSON 响应；
- 前端 JS 的 fetch/axios/GraphQL；
- OpenAPI/Swagger/JSON Schema；
- 表单/接口回显；
- 既有 `app_model`、`source_map`、`exchanges`。

### 2.2 新工具：`probe_json` / `api_component_probe`

建议定义：

```text
probe_json(
  url,
  method="POST",
  template={...},          # 可选，空则从最近 JSON 响应推导 schema
  keys=None,               # 指定要测的 JSON pointer / key
  mode="schema|mutation|both",
  auth=credential_id,
  content_type="application/json",
  timeout_s=20
)
```

内部阶段：

1. **schema 抽取**
   - 递归遍历 JSON 对象/数组；
   - 记录路径、类型、样本值、数组元素类型；
   - 自动识别敏感键：`id, userId, companyId, tenantId, role, admin, isAdmin, owner, status, balance, permissions, token`。
2. **字段级变异**
   - 缺失 key；
   - null / 空字符串 / 零；
   - 类型替换：string↔number、object↔array、bool；
   - 数值边界：-1/0/巨大数/浮点；
   - 嵌套路径：`user.id`、`items[0].owner`；
   - 批量/数组注入；
   - mass assignment：`role=admin`、`isAdmin=true`、`companyId`/`tenantId` 替换；
   - prototype pollution：`__proto__`、`constructor.prototype`；
   - 重复 key / 编码变体；
   - 方法/Content-Type 对照。
3. **差分 oracle**
   - 输出：状态码、长度、JSON key 集、类型、值、错误消息、时延；
   - 自动比较基线与变异；
   - 只将**有差异**的变体升级为 candidate；
   - 没有差异写成覆盖事实，不写 finding。
4. **回写**
   - `api_components` / coverage；
   - `record_fact`、`report_finding`；
   - 绑定 `credential_id` 与 task epoch；
   - 只读安全模式：只允许 GET/HEAD；禁止 JSON 写入类变异（取决于任务 safety）。

### 2.3 改造现有工具

- `probe_matrix`：增加 `location="json"` / `json_path`；
- `probe_format`：保留“形态探测”，增加输出 schema 摘要，不再重复手工 JSON；
- `probe_variants`：支持 JSON Pointer 定位与结构化 body 变异；
- `business_flow`：从 JSON schema 生成业务序列，而不是只靠模型描述。

---

## 3. 覆盖、角色、Skill、Prompt 的配套

### 覆盖维度

当前 `DIMS` 只有：

```text
baseline, params, identity, method, encoding, inject, file, business
```

建议新增：

```text
json, schema, mass_assignment, object_ref, content_type
```

度量：

- JSON 端点被发现的比率；
- 每个 JSON 端点的 key/type 覆盖；
- 每个对象的 IDOR 对照覆盖；
- mass assignment 敏感字段覆盖；
- 认证前后/不同角色 JSON 差分覆盖。

### 角色

新增 `api_tester`（或 `json_tester`）：

- 工具：`probe_json`、`probe_matrix`、`http_request`、`diff_responses`、`identity_action`、`verify_http`；
- 触发：API/JSON/GraphQL/REST；
- 输出：schema、差分、candidate；
- 父级 / verifier 独立复现。

同时调整现有：

- `coverage_manager` 不应主导 API 探索（颖投 91 次）；
- `source_auditor` 用于源码/OpenAPI/JS 证据；
- `verifier` 独立验证，不接受“只看反射/状态码”。

### Skill

新增 `json-api-probing`：

- schema 发现；
- 字段类型/缺失/null；
- 权限字段/mass assignment；
- object id/IDOR；
- prototype pollution；
- token/header/b-token；
- 差异表与报告写法。

### Prompt

Planner 必须：

- 有 JSON 响应/API 时，先建立 API component；
- 不再用 `probe_matrix` 的 query 参数代替 JSON body；
- finding 后必须做 JSON 字段级影响验证；
- 遇到 `b-token` / 自定义 header，按 finding 证据传递；
- 不允许把“反射、500、状态码不同”直接写成“已验证影响”；
- 没有验证/没有报告不能把任务标完成。

### 完成门禁

这是三个任务暴露出的最大通用问题：

- 教育test1：2 轮、仅 candidate、无 report，任务 done；
- 颖投：task done，但 objective/delivery 仍 open；
- 教育test：task done，objective 仍 open。

建议任务完成条件改为：

1. 每个 in-scope 入口有 baseline；
2. 所有 high/medium finding 至少 verified 或明确 not_reproduced；
3. candidate 必须写清未验证原因；
4. 输出完整报告与证据索引；
5. 未解决问题/缺口列表；
6. `reconcile_goals` 与 task terminal 同步；
7. 不允许 `task=done` 而 goal=open。

---

## 4. 针对三个已完成任务的补测方向

### 颖投信息

- token #152：
  - b-token header；
  - 不同 companyId/userId/tenantId；
  - 跨用户读取；
  - 管理/写接口；
  - JSON body mass assignment。
- 其余：
  - WAF acw_sc__v2 挑战；
  - `get-company-id-by-slug` 的 JSON/参数；
  - user enumeration 只留 candidate 的边界；
  - #153 not_reproduced 与 report 状态一致化。
- 减少 coverage_manager 占比，增加 api_tester/verifier。

### 教育test

- 登录接口：
  - 表单字段类型/缺失/空值；
  - JSON/query/form 形态；
  - returnUrl 实际跳转与 XSS 执行验证；
  - 登录后权限/会话链。
- 把“反射”与“实际 XSS/开放重定向”区分：
  - 反射只算 evidence；
  - 必须证明执行/跳转才算 impact。
- 增加表单组件模型（与 JSON 并列）。

### 教育test1

- 验证码绕过：
  - 多次随机码/空码/缺失码；
  - 验证码与会话绑定；
  - 身份登录后的越权；
  - report + verify；
- 不能 2 轮结束；
- 完成前必须至少一次独立验证；
- 任务应为“评估完成”而不是“只发现一个 candidate 即完成”。

---

## 5. 实施优先级

### P0
1. 完成门禁：task done 不允许 goal open，必须有 report/验证结论；
2. JSON component 模型 + `probe_json` 工具；
3. 修复 finding/report 状态不一致，禁止 candidate-only 收尾；
4. JSON schema 覆盖进入 coverage；
5. 角色：api_tester + verifier 独立验证。

### P1
1. `probe_matrix` 支持 JSON pointer/body；
2. `probe_format` 输出 schema；
3. 表单组件（form）与 JSON 组件统一 `ApiComponent`；
4. mass assignment/IDOR/权限字段检测；
5. 强制 JSON API 的 handoff。

### P2
1. JS/OpenAPI 自动发现 JSON API；
2. JSON/GraphQL/表单/XML 组件统一；
3. 三个已完成任务的 A/B 回归；
4. 完成质量指标：candidate 收尾率、report 缺失率、goal open 完成率。
