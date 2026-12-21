# docs/315 · QSight 与 ARTEX 实战能力对比评分

评估对象：

- QSight 当前工作区代码（含最近 P0/P1：in-flight dedup、假设生命周期、能力账本、proof 字段、反事实 verify、assessment 目标隔离）
- 本地 ARTEX-main（CHANGELOG 0.7.2 + Unreleased）

说明：这是**工程能力评估分**，不是同一套靶场的正式 benchmark 分。
分数按源码/文档成熟度、最近实战日志和缺失项给；满分 100。

---

## 1. 总分

| 系统 | 实战能力估分 |
|---|---:|
| QSight | **58 / 100** |
| ARTEX | **88 / 100** |

一句话定位：

- **QSight：控制面和推理框架已经不错，但仍偏“漏洞评估原型 + 研究型 agent”。**
- **ARTEX：已经接近“可交付的离线/内网实战平台”，强在证据、隔离、恢复和操作闭环。**

---

## 2. 分项评分

| 维度 | 权重 | QSight | ARTEX | 主要差距 |
|---|---:|---:|---:|---|
| 假设/规划/意图生命周期 | 20 | 14 | 18 | QSight 已有 in-flight 去重、假设 close/reopen，但近期才补；ARTEX 有完整 hypothesis/capability/recent_done |
| 证据、验证、误报控制 | 20 | 10 | 18 | QSight 有 verify_state/impact_state/最近 proof 字段，但 quote/POE/逐字证据/独立 retest 没有全链路强制；ARTEX 有 bound proof、POE、逐字 quote、fact provenance、adversarial gate |
| 工具/执行/利用链 | 15 | 10 | 14 | QSight 有 http/bash/session/source/APK/business/WAF 等，但领域工具采用不均；ARTEX 工具生态更完整、真实执行链更成熟 |
| 资产/覆盖/脉络 | 10 | 6 | 9 | QSight 有双图/coverage，但 frontier、worker trace、跨 worker 检索不如 ARTEX |
| 身份/会话/浏览器/操作员接管 | 10 | 4 | 9 | QSight 有 session/credential；ARTEX 有 shared browser、browser extension、operator takeover、captcha/2FA handoff |
| 安全/隔离/scope/审批 | 10 | 5 | 9 | QSight 有 scope/policy/guard；ARTEX 有 runner 容器隔离、egress proxy、target gate、拦截审批、untrusted-output boundary |
| 可靠/观测/恢复/规模 | 10 | 5 | 8 | QSight Python/SQLite 单机简单，任务/轮次/恢复不如 ARTEX 的 engine/worker/runner/Postgres 成熟 |
| 扩展/知识/部署易用 | 5 | 3.5 | 3 | QSight 部署简单、中文工作流、本地 skills；ARTEX 更强但部署复杂（Docker/Postgres/runner 等） |
| **总分** | **100** | **57.5≈58** | **88** |  |

---

## 3. QSight 当前强项

1. **双图 + goal/intent/fact/finding 已有基础**
   - exploration + asset + traffic + coverage；
   - 不是聊天记录堆叠，已经有状态机雏形。

2. **最近控制面补齐明显**
   - 只去重 in-flight 意图；
   - 假设 close_reason/reopen evidence；
   - capability ledger；
   - proof_level/evidence_quotes/counterevidence；
   - verify 强制 positive/negative/oracle；
   - assessment 不生成 flag delivery。

3. **部署简单**
   - Python + SQLite + 单服务 + Next；
   - 比 ARTEX 的 Go/Postgres/Docker runner/egress proxy 简单很多。

4. **已有岗位/Skills/领域工具基础**
   - verifier、retester、source_auditor、api_tester、business_tester；
   - skills 可加载；
   - 中文工作流适配好。

5. **APK/源码/本地逆向路径有实际产出**
   - 之前 APK 解密、源码泄露、前端资源路径有过成功；
   - 比纯 HTTP 扫描器更适合通用漏洞评估。

---

## 4. QSight 当前主要短板

### 4.1 证据链仍然最弱

虽然有：

- verify_state
- impact_state
- proof_level
- evidence_quotes
- positive/negative/oracle

但还没有完全做到 ARTEX 的：

- 每个 verified 必须绑定 proof/response；
- quote 必须逐字来自绑定响应；
- fact evidence 不能是模型自己写入 input 再读回；
- retest 必须是独立上下文；
- proof level 与 report 等级强关联。

**hfyz 的 admin session 误判、hfsz 的默认口令误报，本质都还在这个薄弱点上。**

### 4.2 浏览器/操作员交接能力不足

- QSight 有 session/credential，但没有 ARTEX 的 shared browser + browser extension + operator takeover；
- captcha/2FA/短信/WAF JS challenge 的真实操作员接管链路相对弱。

### 4.3 隔离与安全控制不如 ARTEX

- QSight 主要是单机 Python + 宿主 bash；
- 没有 ARTEX 的 worker 容器/runner、egress proxy、target gate、审批规则、untrusted-output 边界；
- 真实内网/多目标场景的安全性和可审计性弱一档。

### 4.4 领域工具多，但采用率不均衡

- QSight 工具面已经有 http/bash/probe/source/APK/business/WAF/identity；
- 但历史日志显示领域工具使用低频，容易退回 http_request/bash；
- 不是工具少，是路由、prompt、skill、adoption 没完全解决。

### 4.5 恢复/规模/可观测

- SQLite 单机适合小规模；
- 多 worker、长周期任务、崩溃恢复、跨任务共享、runner 隔离比 ARTEX 弱；
- metrics/ROI/coverage frontier 还不完整。

---

## 5. ARTEX 强项

- **证据闭环**：绑定 traffic、POE、逐字 quote、fact provenance、retest。
- **对抗 gate**：reachability/preconditions/downstream/scope/simpler explanation。
- **假设/能力账本**：hypothesis open/closed/reopen，capability held/required/closed，consumes/gains。
- **真实执行隔离**：runner、worker、egress proxy、target gate、approval、sandbox。
- **浏览器**：shared browser、extension、takeover、captcha/2FA交接。
- **可靠恢复**：Postgres、engine、worker lease、budget、usage、duplicate only in-flight。
- **扩展**：MCP/自定义工具/多 provider/多个 agent 角色。

---

## 6. 评分结论

### QSight：58/100

适合：

- 本地/受控环境的通用 Web/API/源码/APK 漏洞评估；
- 快速试验、中文流程、自定义分析；
- 已经有双图和目标系统，部署轻。

不足以直接当作：

- 高置信生产级实战平台；
- 高对抗/大范围内网；
- 需要强证据审计和人工接管的环境。

### ARTEX：88/100

强在：

- 证据、对抗性复核、隔离、恢复、真实操作闭环。

不是没有代价：

- 部署复杂；
- 代码/服务重；
- 对 QSight 的模型、工具、任务语义需要适配。

---

## 7. 如果要把 QSight 提到 75–80 分

优先补的四件事：

1. **证据链硬门禁**
   - quote 全链路校验；
   - fact input-echo 禁止；
   - verified 必须 bound proof + retest；
   - proof level/report severity 绑定。

2. **独立 verifier/retester**
   - 独立上下文、独立 session；
   - 不继承原 worker 推理链。

3. **capability 驱动目标链**
   - held/required/closed；
   - intent consumes/gains hard gate；
   - 目标链先检查 prerequisite capability。

4. **浏览器/操作员接管与隔离**
   - 最小可用 shared browser / takeover；
   - 或至少把人工接管作为 approval 流程；
   - 子进程/沙箱/egress 边界。

做到这四项，QSight 的实战可信度会明显上升，但仍不必变成 ARTEX 全量移植。

---

## 8. 最终一句话

> **QSight 58：推理/控制面有基础，实战证据和隔离是短板。**
> **ARTEX 88：生产化实战闭环更成熟，但重且复杂。**
> QSight 的路线应是吸收其证据、隔离、假设/能力账本和独立复核做法，而不是复制其全部工具和基础设施。
