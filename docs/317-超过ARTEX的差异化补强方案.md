# docs/317 · 超过 ARTEX 的差异化补强方案

先明确：

- 当前 QSight 约 58 / 100；
- ARTEX 约 88 / 100；
- “补到和 ARTEX 一样”最多到 88，仍然只是跟随；
- 要超过 ARTEX，必须**先补齐可信度底座，再在 2–3 个实战维度形成不可替代的优势**。

目标不是把 QSight 做成更重的 ARTEX，而是：

> **用更薄的工具面、更强的模型推理、更严格的可证明证据，做到比 ARTEX 更准确、更便宜、更可泛化。**

---

## 1. 先定义什么叫“超过 ARTEX”

不能只看功能清单。建议用同一套 held-out 靶场和 5 个硬指标：

| 指标 | 目标 |
|---|---|
| verified finding 精确率 | ≥ 95%；误报 ≤ 2% |
| 真实漏洞解决率 | 高于 ARTEX；包含未见过的新技术组合 |
| 每个 verified 的成本 | 工具调用/ token 成本低于 ARTEX 30% 以上 |
| proof 完整率 | 100% verified 都有 quote/controls/provenance/独立 retest |
| 泛化能力 | 新漏洞/新框架不需要新增工具，主要靠 skill/模型推理 |

达到以下任一组才算“超过”：

- 精确率/可信度明显更高且覆盖率不低；
- 同等解决率下成本明显更低；
- 未见过题型/技术组合上泛化明显更强；
- 人工接管/操作员负担明显更少。

**没有实测前，不能只凭功能表宣称超过。**

---

## 2. 不应该和 ARTEX 比的东西

不要比拼：

- 漏洞专用工具数量；
- 容器/runner/browser 的重型基础设施堆叠；
- 扫描器式的固定漏洞规则；
- 报告/工具目录的数量；
- Postgres 多租户/多 agent 规模；
- 全量复制 ARTEX 的 Go 代码。

这些是 ARTEX 的优势但不是 QSight 的胜点。QSight 的胜点应该：

> **模型驱动 + 证据可信 + 跨场景泛化 + 成本更低。**

---

## 3. 三阶段目标

### 阶段 A：补齐可信度底座（58 → 75–80）

优先按 `docs/316` 第一批：

1. 统一所有 verify 写入口；
2. quote 与 response/tool output 逐字绑定；
3. fact input-echo provenance；
4. 独立 verifier / retester；
5. capability consumes/gains hard gate。

没有这步，谈超过没有意义。

### 阶段 B：与 ARTEX 持平（75–80 → 88）

补齐：

- 浏览器/操作员接管；
- task 隔离、egress、target gate、untrusted-output boundary；
- coverage frontier；
- worker trace search；
- evidence handle + 有界输出；
- 可靠恢复和指标。

### 阶段 C：超过 ARTEX（88 → 93–96）

在以下 4 个维度形成差异化。

---

## 4. 超过 ARTEX 的四个核心差异点

### 4.1 优势一：证明对象（Proof Object）而非 finding 字段

ARTEX 的强项是 bound proof + POE + quote + retest。

QSight 可以更进一步：

把每个 `verified` 变成可审计的 **Proof Object**：

```json
{
  "claim": "admin 默认口令可登录",
  "scope_asset": "...",
  "minimal_request": "...",
  "positive_control": "...",
  "negative_control": "...",
  "counterevidence": "...",
  "oracle": "...",
  "proof_level": 4,
  "evidence_refs": ["traffic#123", "tool_run#456"],
  "quotes": ["..."],
  "retests": ["reproduced"],
  "capabilities_used": ["cap#..."],
  "capabilities_gained": ["cap#..."],
  "assumptions": [],
  "expires_if": ["account unlocked", "version changed"],
  "created_by": "...",
  "independent_verifier": "..."
}
```

区别：

- ARTEX 证明一个 finding；
- QSight 证明一个**可复用的因果关系**：
  - 请求形状
  - 正/负对照
  - 状态
  - 观测
  - 结论
  - 有效期
- 这样 finding 不再是“报告条目”，而是可重放的证据对象。

QSight 可以达到：

- verified precision > ARTEX；
- 误报接近 0；
- 报告/复测/审计共用同一个 Proof Object；
- 任何结论失败时可自动降级并保留反证。

### 4.2 优势二：假设组合 + 信息增益规划

ARTEX 有 hypothesis ledger 和 capability ledger；QSight 已有基础，但可以做得更模型原生。

目标：

- 每个框架/线索产生**多个竞争假设**：
  - Shiro rememberMe；
  - Shiro session/authz；
  - 认证后 SSTI/RCE；
  - 业务/接口；
  - 与 Shiro 无关的应用层。
- 每条假设有：
  - prior/置信度；
  - 信息增益；
  - expected impact；
  - cost；
  - prerequisite capability；
- 每轮选择：

```text
score = P(true|evidence) × expected_impact × information_gain / cost
```

并且保留 exploration floor，防止 tunnel vision。

区别：

- ARTEX 侧重“记录假设 + 去重”；
- QSight 做“假设组合选择 + 预算分配 + 反事实更新”。

这就是从“记录系统”升级为“探索策略系统”。

### 4.3 优势三：能力复用（Capability Transfer）

ARTEX capability ledger 主要服务单个任务。

QSight 可以跨任务/跨目标做**通用能力迁移**：

- 不存漏洞答案；
- 存“可验证的能力形态/前置/实验模式”：
  - 某类认证绕过会怎样改变 session；
  - 某类模板入口怎样观察求值；
  - 某类业务状态机怎样对拍；
- 下一次只作为**待验证假设**，不能直接当结论；
- 跨任务知识必须 scope-aware，脱敏；
- 不硬编码到工具。

区别：

- ARTEX 强在单任务控制；
- QSight 可以在“任务间学习”上超过：把成功/失败链变成可检索的 capability pattern，而不是新工具。

### 4.4 优势四：Harness 级模型能力 / 更低成本

结合 DSH 的薄工具、渐进技能、子代理隔离：

- 很少的通用工具：
  - HTTP、shell、file、session、evidence、report；
-  vulnerability 知识全部在 skills；
- 独立 verifier/retester 用子代理隔离；
- 输出有界，handle 回取；
- 并行 hypotheses 用 subagent，不用多 planner；
- 工具调用少、上下文小、成本低；
- 模型可以替换（local/remote），不依赖固定模型。

区别：

- ARTEX 的强项是“平台成熟度”；
- QSight 的胜点可以是“同结果下更少的工具/更少的 token/更强的模型适配性”。

---

## 5. 具体补强列表

### P0：先过可信度门槛（必须）

1. 统一 verify commit 入口；
2. quote 与 traffic/tool output 逐字校验；
3. fact input-echo provenance；
4. independent verifier/retester；
5. capability consumed/gained hard gate；
6. proof_level 与 report severity 绑定；
7. 禁止任何工具直接 UPDATE findings。

完成后：约 **75–80**。

### P1：追平 ARTEX 的工程底座

8. shared browser + operator takeover；
9. task container/VM isolation；
10. egress allowlist + target gate + approvals；
11. untrusted-output boundary；
12. coverage frontier；
13. worker trace search + evidence handles；
14. recovery/budget/metrics。

完成后：约 **88**。

### P2：形成超过点

15. Proof Object 2.0：claims + controls + counters + expiry + audit；
16. hypothesis portfolio + expected information gain planner；
17. capability transfer library；
18. subagent adversarial verifier 默认；
19. cost-aware planner / token budget；
20. evaluation harness：同一批次与 ARTEX 做 blind A/B。

完成后：目标 **92–95**。

---

## 6. 如何证明真的超过 ARTEX

需要建立自己的对比评测：

- 同一批授权靶场；
- 同一任务描述/scope；
- 同一模型或统一模型配置；
- 分别跑 QSight/ARTEX；
- 盲评 finding：
  - 真实/误报；
  - 复现率；
  - 影响证明；
  - 时间/轮次/token；
  - 人工接管次数；
  - proof 审计通过率。

胜出条件建议：

1. 精确率 ≥ 95%，误报 ≤ 2%；
2. 解决率 ≥ ARTEX；
3. 成本 ≤ ARTEX 的 70%；
4. 100% verified 有完整 Proof Object；
5. 新类型任务不需要新增工具。

低于这些不能叫超过。

---

## 7. 结论

正确路线：

```text
先补可信证据
→ 再做独立验证
→ 再做 capability 硬依赖
→ 再补浏览器/隔离
→ 最后形成 Proof Object + 假设组合 + 能力迁移的差异化
```

而不是：

```text
堆漏洞工具
→ 写更多 scanner
→ 抄 ARTEX 的基础设施
```

最终目标：

> **QSight 不追求“像 ARTEX”，而是追求“比 ARTEX 更可信、更会选下一步、更便宜、更泛化”。**

如果必须给一个目标分：

| 阶段 | QSight 目标 |
|---|---:|
| 现在 | 58 |
| 补齐证据底座 | 75–80 |
| 追平 ARTEX 工程能力 | 88 |
| 差异化超过 | 92–95 |
