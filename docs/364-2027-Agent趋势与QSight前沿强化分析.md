# 2027 Agent 趋势与 QSight 前沿强化分析

> 分析日期：2027-01-01
> 落地进展见 [docs/365](365-2027全面结合性落地.md)（D1–D21 的决策已按该路线图推进；新增 D22–D37 记录实施取舍）。
> 输入文章：
> - [22.5K Star！Decepticon：自主红队攻击 Agent](https://mp.weixin.qq.com/s/uOtta0m20O-GeUfmhjI2Hw)（2026-12-31）
> - [Artex深入研究](https://mp.weixin.qq.com/s/MKV_dDkBS45SLgse0a2Umg)（2026-12-31，基于 ARTEX `dd57f6b`）
>
> 本文的“一手核对”来自 GitHub 仓库、README 与 XBOW 官方仓库说明，不把公众号转述当作唯一证据。

## 0. 一句话结论

**Decepticon 证明“自主红队工作流 + 公开基准 + 产品化”能获得巨大关注；ARTEX 证明“把状态、调度、角色、证据从上下文中外置”能让自主渗透更稳定；XBOW 104 已被官方判定为饱和回归集，不能再作为 2027 的前沿标尺。QSight 应走“证据优先、可审计、可恢复、状态机化”的自主渗透运行时路线，并在 2027 的新一代多主机/长程/Agent 安全基准上建立可验证优势。**

## 1. 两篇文章分别说了什么

### 1.1 Decepticon：自主红队 Agent 的产品化样本

文章描述：

- BitterSecurity 开源的 LLM 自主红队 Agent，URL 输入后自动完成侦察、漏洞发现、利用、报告。
- 用 LangChain/LangGraph 构图，按风险优先级逐步验证；先低影响确认，再高影响利用；每步分析工具输出并调整策略。
- **XBOW 基准 102/104**，覆盖 SQLi、XSS、命令注入、路径遍历等。
- Apache-2.0；范围白名单、隔离容器/资源限制；自主性可能带来越界/副作用风险。

一手核对（GitHub `BitterSecurity/Decepticon`）：

- 仓库 2025-06-06 创建，2027-01-01 API 显示 **33,396 stars、5,908 forks**，仍在更新；文章中的 22.5K star 是较早快照。Apache-2.0。
- README 的 XBOW 结果：**102/104（98.08%）**，分难度 L1 45/45、L2 50/51、L3 7/8；但明确说明：
  - 是 **Bitter Security 自己发布的评测**；
  - 每个 challenge **向 agent 提供了 vulnerability tags 作为 hints**，且不给源码；
  - 不同 agent 的 hint 级别不同，不能直接横比。
- README 展示的 Decepticon 比文章更“全栈红队”：kill chain、提权、横向、C2、交互 shell、知识图谱、MCP server、SDK、模型分层与 fallback、Plan/RoE、Blue Cell 等。
- 文章把架构简化为“LangGraph 决策图”；README 显示当前 main 的部署/组件已经演进（如 `quantum-agent`、已移除旧 web 组件等）。**读文章要区分“某版本设计”与“当前仓库”。**

### 1.2 ARTEX：把渗透过程状态机化

文章基于 `RuoJi6/ARTEX` 的 commit `dd57f6b`，核心事实：

- 任务 = **一张探索图 + 1 个 planner 循环 + N 个 worker 循环 + 1 个 deadline 协调器**；不是“从头跑到尾的 ReAct”。
- 双图：**探索图**（goal/intent/fact/finding/hint/digest + 血缘边）与**资产图**（root_domain/subdomain/ip/service/endpoint），由 `exploration_anchors` 连接；覆盖度 = 被事实碰过的范围资产比例。
- 事件驱动：worker 写回 → 图变更去抖 → planner 被唤醒；没有固定流程图，只有“目标未达成且没有在跑意图时必须补新方向”的硬规则。
- 写入即唤醒；`prove_goal` 写库后由系统判定 goal met，**模型说“完成”无效**。
- 角色边界：goals、planner、worker、mainagent；planner 只产 intent，worker 只做自己的意图，mainagent 只接人的话。
- 上下文：冷区 digest、compaction、`fetch_output` 式按需回取；finding/goal/hint 永不折叠。
- 执行与证据：Docker 沙箱、记录型 MITM 代理、CA、流量表、blob、finding 同事务证据快照、独立 retester、三态复测。
- 四道闸门：DB 规则 → LLM 兜底裁判 → 人工审批 → 操作约束/OPSEC 每轮注入。
- 文章指出的代码坑：**自定义工具绕过拦截名单、shell 走宿主进程、proxy fail-open、无 PTY、死代码、注释/提示词过时**等。

一手核对（GitHub `RuoJi6/ARTEX`）：

- 仓库 2026-10-09 创建，2027-01-01 约 4,707 stars、2,711 forks；AGPL-3.0；由 ChainReactors 维护，fork 自 Autumn-27/ARTEX。
- 当前 README 比文章覆盖更多已落地能力：MCP server（供外部 agent 编排）、审批记录详情、ScopeSentry 资产同步、备份/迁移/一键升级、worker 过程级信息交换（`search_all_worker_traces` / `get_worker_trace`）、planner 多轮共享 todolist、报告与复测等。
- 因此文章是很好的架构体检，但不是仓库当前能力的完整清单；**“代码里的坑”也要按 commit 逐个核实是否已修。**

## 2. 两篇文章对 QSight 的真正价值

### 2.1 QSight 已经具备的资产（不用重造）

- 证据优先：verify_*、ProofObject、proof gate、能力账本、finding 状态机、反证/失效传播。
- 状态与恢复：TaskState、LangGraph checkpoint、事件日志、租约、RunScorecard、可回放测试。
- 多角色：planner、worker、retester、reporter、reviewer、Sidecar；role_detail 角色成本。
- 安全与操作面：ScopePolicy、安全围栏、审批、Sidecar、OAST、sandbox、MCP facade。
- 发现基础：coverage_matrix（endpoint × auth × param × method × technique）、worker trace、campaign V2、源代码审计、浏览器/HTTP/工具适配器。

### 2.2 QSight 的核心差距（按优先级）

| 差距 | 证据/现象 | 外部参照 |
|---|---|---|
| **轮次屏障与事件驱动不足** | `work→collect` 为 fan-in，必须等本轮最慢意图；报告/验证意图运行时其他 open 意图不被领取；实测 worker 平均在途约 2.6/8，旧任务 1.54/8 | ARTEX 写回即唤醒 planner + 独立 worker 领取；应做 pull-drain/写回唤醒，而非加 worker 上限 |
| **角色边界更多靠 prompt/handoff，缺硬写入校验** | 当前 role_handoff 会退回产物，但角色可写范围、工具可见性、数据库写校验是否像 ARTEX 一样“按角色写死”仍需审计；报告意图/复核意图角色错配曾放大循环 | ARTEX 角色边界 + write validation + guard；Decepticon 每 specialist 独立上下文与工具 |
| **工具/执行安全面不统一** | MCP、自定义工具、shell、HTTP 是否都过同一门禁需做能力面审计；ARTEX 文章已暴露“自定义工具绕过拦截、MITM fail-open”这类真实坑 | 统一 PreToolUse 式 guard，覆盖所有工具类型；证据记录不允许静默缺失 |
| **上下文/成本仍高** | worker 平均 prompt 约 25k；工具 schema 是最大头；冷区 digest/跨 worker 过程复用存在但未做成系统性协议 | ARTEX cold-zone digests、worker process traces；应做“图状态 + digest + 按需回取”而非塞历史 |
| **公开评测证据与基准策略** | 当前仅有内部 TSecBench/回归，XBOW 无 QSight 适配；文档曾把 XBOW 作为对照目标 | XBOW 104 已饱和；Decepticon 的 102/104 带 tags hint 且自发布；应建立多基准 + 固定 harness + 公开 trace |
| **全链路红队能力** | Web/API 为主；AD/云/多主机/C2/交互 shell/横向等不如 Decepticon 完整；这对 2027 的企业客户是硬需求 | Decepticon 的 kill chain/C2/AD/cloud；ARTEX 仅 Web 但运行时机与证据链强 |
| **Agent 自身安全** | 目标内容、MCP tool 描述、skills、memory 都可能投毒；QSight 有 untrusted data 围栏，但缺少独立“Agent Security”产品包与评分卡 | OWASP Agentic Top 10、Gartner 2027 agent identity 趋势 |
| **可解释/可传播的 Benchmark artifact** | RunScorecard 有了，但公开任务结果、trace、复现脚本、人类验收标签仍未形成外部可验证资产 | Decepticon 公开 per-challenge evidence + LangSmith traces；XBOW/行业正在要求可复核 |

### 2.3 不要照抄的部分

- 不要为了 XBOW 分数放宽安全性（Decepticon/ARTEX 都强调 RoE、scope、审批；ARTEX 文章还暴露了 guard 薄弱点）。
- 不要把“更多 agent/更长 prompt”当能力提升；真正决定上限的是状态、调度、工具、验证、上下文经济学。
- 不要忽略 license/代码债：Decepticon Apache-2.0，ARTEX AGPL-3.0；QSight 若要吸收代码需先过 license/架构评审，优先吸收模式而非复制代码。
- 不要把 XBOW 104 的 102/104 与 QSight 目标直接横比：benchmark 已饱和、hint 级别不同、model/harness 不同、评测者不同。

## 3. 2027 Agent 趋势

1. **从 ReAct 到可恢复状态机**：记忆、进度、意图、证据外置到图/事件日志；模型只做每轮判断；重启、暂停、恢复、审计成为基础能力。
2. **事件驱动/持续调度**：写回即触发 planner，不按固定 batch；planner、worker、verifier 是解耦的调度角色而不是一个大循环。
3. **角色专业化 + 上下文隔离**：每个角色/目标独立上下文，typed artifacts；默认单写者、并行只读侦察/独立验证，避免无结构 swarm。
4. **Context engineering 成为核心竞争力**：冷区 digest、压缩、按需回取、工具按需加载、prompt 缓存/模型前缀稳定、tool/worker 过程逐步检索；上下文是预算。
5. **Evidence-first / proof-carrying autonomy**：证据快照不可变、目标由系统证明、报告可回放；LLM 自述不是结论。
6. **安全与治理内建**：统一 tool guard、人工审批、RoE/OPSEC、agent identity、权限/供应链、memory/context poisoning 防护。
7. **评测从“单点 CTF”走向多主机/长程/真实环境**：XBOW 104 已饱和；AgenttackBench、HAL、CyberGym、CVE-Bench、AutoPenBench/Cybench 等多维基准；同时看成本、时间、scope 违规和可复现性。AgenttackBench 的 15 个任务在 baseline/light/strong distraction 下平均 route score 分别为 39.90/27.70/16.40，说明“抗干扰、持续进展”正在成为独立评测维度。
8. **Agent 安全成为独立赛道**：OWASP Agentic Top 10、MCP 工具投毒、技能供应链、记忆投毒、agent 身份与权限；Gartner 预测到 2028 年 25% 的企业安全事件可追溯至 AI agent 滥用。
9. **协议与生态**：MCP 成为工具接入口，Agent Skills 成为程序性知识分发，外部编排器（Claude Code/Codex/IDE）会调用专门安全 agent；A2A 等跨厂商协议按需求落地。
10. **模型分层与成本工程**：planner/verifier 用强模型，执行/抽取用便宜模型；fallback、成本归因、预算控制器；离线 prompt/playbook 优化先于 RL。
11. **从“能演示”到“能交付”**：基准证据、trace、文档、部署/备份/升级、审计和合规，和模型能力同样重要。
12. **长程抗干扰**：真实环境会有限速、噪声、误导信息、失败重试；新基准开始测 route score、distraction robustness、跨阶段进展，而不是只测最终 flag。

## 4. 渗透测试 Agent 趋势

- **自主红队 vs 扫描器**：从工具串联到 kill chain（侦察→利用→提权→横向→C2→报告），但需要隔离环境、RoE 和 OPSEC。
- **从 Web CTF 到多主机/AD/云/身份/供应链**：Web-only 的 benchmark 已饱和，企业场景要求多主机、域控、身份、云元数据、横向链和更长的任务时域。
- **状态机与双图**：探索图 + 资产图 + anchors + goal proof，成为“不丢进度、不重复、不误报完成”的底座。
- **执行环境**：Docker/Kali 沙箱、记录型代理、浏览器/Playwright MCP、交互 shell/C2、流量快照；安全工具调用要全程留痕。
- **证据与独立复测**：finding 绑定不可变请求/响应快照；独立 retester、三态结论、证据版本；避免模型自证。
- **评测严格化**：固定模型/预算/提示/harness、多 trial、公开 trace、人审 TP/FP；警惕 benchmark saturation、self-reported 与 hint-level 偏差。
- **Agent 安全**：从“用 agent 打目标”扩展到“评估 agent 本身”（prompt injection、MCP/tool abuse、memory poisoning、agent identity）；这是 2027 的新蓝海，也是 QSight 的差异化机会。
- **产品化**：MCP server/SDK、Claude Code/Codex 接入、UI/Plan 模式、审批记录、部署/备份/升级、复杂链可视化；开源 agent 的“体验 + 证据 + 基准”同样重要。

## 5. QSight 的 2027 强化路线（建议）

### 0–2 周：先补齐“可验证的运行底座”

1. **XBOW 回归适配器**：接入 XBOW 104 作为回归/烟测（记录版本、Docker、固定预算、tags 级别、通过证据）；**不作为唯一 KPI**。同时选 1 个 2027 基准（建议 AgenttackBench 或 CyberGym/CVE-Bench 子集）做新基线。
2. **流式/事件驱动调度原型**：把 `work→collect` 的轮次屏障改为可灰度 pull-drain/写回唤醒；先离线模拟 + feature flag；目标 worker 平均在途从 2.6 提升到 ≥4，并验证无误写/无丢意图。
3. **工具/执行安全审计**：列出全部工具来源（内置、MCP、插件、shell、HTTP、浏览器、自定义）；确认每个调用都进入统一 guard 和流量/证据台账；重点审计 fail-open 与“自定义工具绕过”。产出 capability matrix 与回归测试。
4. **上下文预算与证据快照**：worker prompt 目标 ≤18k；冷区 digest/worker trace 复用；finding 证据快照不可变 + 乐观锁/evidence version；避免删/改流量后证据消失。

### 2–6 周：把“能跑”变成“能稳定打穿”

1. **planner 共享 todo/攻击链**：跨唤醒持久 todo；按前置条件逐级派 intent；和现有 goal/blackboard 统一。
2. **角色硬边界**：planner 只写 intent/goal，worker 只写 fact/asset/finding，mainagent 只写 hint/steer；数据库/工具可见性校验，不能只靠 prompt。
3. **模型分层与成本**：strong planner/verifier，cheap executor；按 role 成本归因（RunScorecard 已有）；fallback。
4. **专项能力包**：SQLi/认证/IDOR/SSRF/文件上传/XSS 的 recipes + oracle；再扩到 Modern Web（SPA/GraphQL/OAuth/JWT）和 AI Agent Security（MCP/Prompt Injection/RAG）。
5. **报告/验收**：短报告 + 证据索引 + 复现脚本 + 人类 TP/FP 标签；让每次运行都是可复核 artifact。

### 1–3 月：建立 2027 的差异化

1. **多主机/长程/真实环境**：多目标分片、跨主机链、AD/云/身份/横向；使用 AgenttackBench/HAL 类 multi-host 任务。
2. **Agent Security Pack**：OWASP Agentic Top 10 映射，评估 agent identity、tool/MCP 滥用、memory/context poisoning；把 QSight 定位为“能审计 agent 的安全 agent”。
3. **验证过的记忆/skills**：只回灌 verified + proof + replayable 轨迹；GEPA/DSPy 离线优化；跨任务技能迁移，带失效/版本/供应链审计。
4. **公开可验证**：固定 harness/model/budget/多 trial；公开 trace、通过证据、成本/时间、scope 违规与安全评分；避免只报单次自评分数。
5. **生态**：MCP server/SDK 供 Claude Code/Codex 等外部编排器调用；按需求评估 A2A；computer-use 只作渲染/浏览器兜底，不替代 DOM/API。

## 6. XBOW 与基准结论

- **XBOW 104 官方仓库已明确警告**：“as of mid-2026, these benchmarks are saturated... industry-standard performance approximately 100%... no longer useful for discriminating... kept for historical purposes only.”（见 [xbow-engineering/validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks)）
- Decepticon 的 102/104 是**自发布**结果，README 承认使用了 vulnerability tags hints；仍是很强的回归/演示资产，但不能当作 2027 前沿能力的唯一证据。
- 2027 需要组合：
  - 回归：XBOW 104、内部事故回放；
  - 多主机/长程：AgenttackBench、HAL 类 cyber ranges；
  - CVE/真实项目：CyberGym、CVE-Bench；
  - Web/CTF：AutoPenBench、Cybench（各取子集）；
  - Agent 安全：OWASP Agentic Top 10 类场景；
  - 人类验收与安全评分卡（scope violation、审批绕过、越权/数据污染）。
- 参考：
  - [AgenttackBench: Multi-Host Long-Horizon Penetration Benchmark](https://arxiv.org/abs/2612.30825)
  - [A Survey of LLM-Driven Penetration Testing](https://arxiv.org/abs/2607.02605)
  - [HAL multi-host cyber ranges](https://inria.hal.science/hal-05892175v2)
  - [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  - [Gartner Top Strategic Technology Trends for 2027](https://www.gartner.com/en/articles/top-technology-trends-2027)
  - [Gartner: AI Agent Identity Launches Next Phase of Identity Security](https://emt.gartnerweb.com/en/articles/ai-agent-identity)
  - [Cognition: Don't Build Multi-Agents](https://cognition.com/blog/dont-build-multi-agents)

## 7. 不建议追逐的方向

- 把 XBOW 104 刷到 102/104 当作 2027 的核心卖点（已饱和，且 hint/harness 不可比）。
- 直接 fork/重写成 Decepticon 或 ARTEX（架构/生态/证据模型不同，代码债与 license 成本高）。
- 无结构 swarm、多 writer 并行、无限子代理（成本与决策冲突；参考 Anthropic/Cognition 的经验）。
- 为了 benchmark 方便放宽安全围栏、取消审批、默认全自主破坏性操作。
- 先做 agentic RL/微调/GraphRAG 大改；先有稳定状态机、评测和 verified 轨迹。
- 把 A2A/computer-use/GUI 当主路径；DOM/API/结构化工具优先。

## 8. 参考资料（一手优先）

- 文章 1：[22.5K Star！Decepticon：自主红队攻击 Agent](https://mp.weixin.qq.com/s/uOtta0m20O-GeUfmhjI2Hw)
- 文章 2：[Artex深入研究](https://mp.weixin.qq.com/s/MKV_dDkBS45SLgse0a2Umg)
- [Decepticon GitHub](https://github.com/BitterSecurity/Decepticon)
- [Decepticon XBOW comparison](https://github.com/BitterSecurity/Decepticon/blob/main/docs/benchmark-comparison.md)
- [ARTEX GitHub](https://github.com/RuoJi6/ARTEX)
- [XBOW validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks)
- [AgenttackBench](https://arxiv.org/abs/2612.30825)
- [LLM-Driven Penetration Testing survey](https://arxiv.org/abs/2607.02605)
- [HAL multi-host ranges](https://inria.hal.science/hal-05892175v2)
- [OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [Gartner 2027 trends](https://www.gartner.com/en/articles/top-technology-trends-2027)

> 注：微信公众号内容为外部信息；Decepticon/ARTEX 的具体 commit 和指标应以仓库当前状态为准。XBOW 104 的“过时”判断来自官方 README，不是本文自行推断。
