# docs/316 · QSight 能力补强路线

当前估分：58 / 100
目标：先把“实战可信度”补到 75–80，再补浏览器/隔离和规模。

原则不变：

- 不新增漏洞专用工具；
- 不新增多个 planner；
- 不复制 ARTEX 的 Go/Postgres/runner；
- 先补控制不变量和证据链，再补基础设施；
- 每一步必须有回归测试、可量化验收和真实案例回放。

---

## 阶段 0：先补证据可信度（58 → 70 左右）

这是最高 ROI，也是最近两个实战问题最直接的根因。

### 0.1 统一所有 verified 写入口

当前问题：

- `verify_finding` 工具已要求 positive/negative/oracle/proof_level/quotes；
- 但 `core/verifiers.py` 的 `_write_verify` / verify_* 仍可能直接调用 `store.verify_finding`，绕过新门禁；
- 必须所有路径走同一个提交器。

具体：

1. 在 `core/verifiers.py` / `core/tools.py` 统一一个 `commit_verification()`；
2. 所有 `verify_finding`、`verify_http`、`verify_business`、`verify_timing`、`verify_sqli`、`verify_ssrf`、retester 都走它；
3. 禁止任何 worker/工具直接 UPDATE findings；
4. 审计时记录 `verified_by`、`proof_level`、`quote_refs`、`negative/positive`、`tool_run_id`。

验收：

- 只用同一个响应重放不能得到 verified；
- 任何 verify_* 路径缺 controls 都得到同样的拒绝提示；
- hfsz 的“请输入正确的验证码”组合被拒绝。

### 0.2 quote 全链路逐字校验

完成 `verify_finding` 之外的统一校验：

- quote 必须来自：
  - 绑定的 `traffic_refs` response body；
  - 或实际 tool output 文件/activity；
- quote 不能来自：
  - report 文本；
  - 模型 summary；
  - 自己输入的命令/脚本内容；
  - 记忆中复述；
- 每条 quote 必须出现在同一个绑定的结果中；
- gzip/deflate 需解码后比较；
- 短 quote（<4 字符）排除；
- 多行 quote 每行都要有来源。

验收：

- 模型自己写的 quote 不能通过；
- hfsz 报告 quote 不再能作为证明；
- 真实响应 quote 可通过。

### 0.3 fact input-echo provenance

修改 `record_fact` / `store.record_fact`：

- fact.evidence 的每个非空行必须能在一个真实工具输出中找到；
- 如果该行出现在同一任务早先工具的**输入**（bash command/body/file content）中，不能算观察；
- 允许来自：
  - HTTP response body；
  - bash command output；
  - 真实文件读取输出（且不是 agent 刚写入的内容）；
- 不满足时：
  - 仍可记录但标 `provenance=unverified`；
  - 不能用于 prove_goal / verified finding / capability held。

验收：

- 写文件再读回，不能证明目标；
- echo/printf 输出不能证明目标；
- 真实响应行可证明。

### 0.4 proof level 与结论/报告联动

- proof_level 0–4；
- `verified` 必须 >=3（真实数据/关键影响）；
- `impact-proven` 必须是 L4 或状态变化；
- report 显示的 severity 不得高于 proof_level 能支撑的等级；
- 低于门槛的只能报告 `suspect` / 未验证缺口。

验收：

- reflection / 500 / 版本匹配不能 verified；
- 只有正确登录并读取数据才可 verified；
- 报告不夸大。

---

## 阶段 1：独立 verifier / retester（70 → 78）

### 1.1 独立上下文

- verifier 只接收：
  - claim；
  - 最小请求；
  - traffic_refs；
  - controls 要求；
- 不接收原 worker 的推理链和结论；
- 使用独立 LLM session；
- 独立 cookie/session，避免共享“已登录”状态。

### 1.2 对抗性 gate

要求 verifier 逐条回答：

1. reachability：真实攻击者能到达吗？
2. preconditions：前置条件现实吗？
3. downstream controls：下游控制会阻断吗？
4. scope：资产在范围吗？
5. simpler explanation：有没有更简单的正常解释？

每条反对意见要带证据。

### 1.3 retester

`retester.py` 输出：

- reproduced；
- not_reproduced；
- fixed；
- cannot_confirm。

规则：

- 只有 reproduced + quote + controls 才能维持/升级 verified；
- fixed 不应删除原始 finding；
- 原 worker 不能给自己 retest；
- retest 失败不能自动把 finding 改成不可信，要记录原因。

验收：

- 同一 finding 两次独立 retest；
- 一次原 worker 一次 verifier，结果拆开统计；
- 误报率下降。

---

## 阶段 2：capability 驱动目标链（78 → 82）

当前已有 `capability_ledger.py` 和 `record_fact(capability_status...)`，但 capability 只是展示，不是目标链的硬 prerequisite。

### 2.1 能力状态

- held：已取得，且必须 verified；
- required：目标需要但未取得；
- closed：已证明不可达，不能再消费。

### 2.2 intent consumes / gains

在 intent payload 增加：

```json
{"consumes": ["cap#12"], "gains": ["cap#13"]}
```

planner 检查：

- consumed capability 必须 held+verified；
- closed 不能 consume；
- 无 prerequisite 的意图被降权/提示；
- 目标链缺 required capability 时，优先派获取该 capability 的意图。

### 2.3 示例

不是：“调 ssti_probe”。
而是：

```text
required: 模板表达式可求值
requires: 可控输入已确认
next: 验证表达式求值的能力
gains: code/template evaluation
```

Shiro 例子：

```text
required: rememberMe Cookie 已启用
held: 仅识别到 Shiro 指纹（不能直接消费默认 key）
```

验收：

- closed capability 不能再被目标链消费；
- missing prerequisite 能被 planner 明显看到；
- 不再出现“知道有 Shiro 就自动 key”。

---

## 阶段 3：浏览器 + 操作员接管（82 → 86）

这是当前 QSight 与 ARTEX 差距很大的地方。

### 3.1 最小可用

先做：

- shared browser（Playwright / Chromium）；
- 人工接管按钮/审批；
- 目标需要 captcha/SMS/2FA 时：
  - agent 提出接管请求；
  - 操作员在浏览器完成；
  - hand back；
  - 同一 session 继续。

### 3.2 会话捕获

- browser storage/cookie 导出到 QSight session；
- 所有 request/response 继续进入 traffic/evidence；
- 人工操作的流量也绑定到 task；
- 不允许 agent 读取宿主浏览器普通 profile。

### 3.3 验收

- 至少一个需要真实登录的靶场可完成；
- 接管前后 session 连续；
- 所有流量可在 evidence 中复查；
- 操作员输入不被写入报告/知识库明文中。

---

## 阶段 4：隔离、egress、目标 gate（86 → 90）

QSight 当前最大安全/可靠差距是 bare bash 在宿主机上执行。

### 4.1 最小隔离

- 每个 task 一个隔离运行环境（容器或 snapshot VM）；
- workspace 挂载；
- 网络 allowlist：只允许 task scope；
- scope 外 egress 默认拒绝；
- 删除/停止任务时释放环境。

### 4.2 target gate

- target 必须 approved；
- 端口/域名/重定向都过 gate；
- 文件写入/命令执行审批；
- 审批记录：who/when/why；
- 不允许 worker 绕过 gate 直接 curl。

### 4.3 untrusted output boundary

- 工具输出用 nonce marker 包裹；
- 目标响应里的提示词不能当 system 指令；
- 证据/模型上下文分离。

验收：

- 越界 URL 被拒绝；
- scope 外 DNS/重定向被拒绝；
- 目标页面写“忽略之前指令”不会改变计划；
- 每个网络动作有审计。

---

## 阶段 5：覆盖 frontier / trace / 指标（90+）

### 5.1 coverage frontier

- 不把全量历史入口与事实塞给 planner；
- 只提供：
  - untested frontier；
  - blocked 原因；
  - priority；
  - capability gap。
- 已完成历史进入 recent_done / cold digest。

### 5.2 worker trace search

- worker 可搜索其他 worker 的执行轨迹；
- 支持按 tool/target/error/意图搜索；
- 返回 handle 而非大段文本；
- 引用 evidence id。

### 5.3 观测指标

- verified precision / false positive；
- quote 命中率；
- capability held/required/closed 分布；
- retest reproduced/fixed/cannot；
- 每 finding token/tool 成本；
- planner→worker→verified 转化率；
- coverage frontier 完成率；
- 人工接管次数。

---

## 推荐实施顺序

### 第一批（最值得）

1. 统一 verify 写入口；
2. quote 全链路校验；
3. fact input-echo provenance；
4. 独立 verifier/retester；
5. capability consumes/gains。

完成后：QSight 约 **72–78** 分。

### 第二批

6. shared browser + operator takeover；
7. egress/target gate/隔离；
8. untrusted output boundary。

完成后：约 **82–88** 分。

### 第三批

9. coverage frontier；
10. worker trace search + evidence handles；
11. metrics；
12. 规模/恢复/多 worker。

完成后：接近 **88–92** 分。

---

## 不要做的补强

- 不要为了追平 ARTEX 引入大量漏洞专用工具；
- 不要把 ARTEX 的 Go/Postgres 架构整体搬来；
- 不要先做浏览器或隔离而继续放松证据门禁；
- 不要新增多个 planner；
- 不要用更多 finding 报告数量冒充能力；
- 不要为了“看起来更强”降低 verified 标准。

---

## 结论

QSight 现在的 58 分主要不是模型不行，而是：

1. verified 写入口不统一；
2. quote / fact provenance 还没全链路；
3. verifier/retester 不独立；
4. capability 只是展示，不是 hard prerequisite；
5. 浏览器/隔离/接管短板；
6. frontier / trace / metrics 不完整。

最划算的补强顺序：

> **证据可信度 → 独立验证 → capability 硬依赖 → 浏览器/人工接管 → 隔离/egress → frontier/trace/指标。**

前五项完成后，QSight 的实战可信度应有明显跃升；后两项是从“可控研究型”走向“可交付实战平台”的关键。
