# QSight 设计决策日志

> 目的：持续记录实现过程中**用户没有指定、但会影响架构/品味/长期演进**的决定，以及当时考虑过的其他选项。后续新增功能继续在此追加；`docs/364-...` 是 2027-01-01 的专题分析。

## 2027-01-01：前沿趋势与架构取舍

### D1. XBOW 104 只作回归，不再作为 2027 的唯一北极星

- **决定**：保留/建设 XBOW 适配器用于回归和兼容性验证，但不把 102/104 或类似总分作为 QSight 的核心 KPI；新增多主机/长程/CVE/Agent Security 维度。
- **考虑过的替代方案**：
  1. 以 XBOW 102/104 为唯一目标，追逐 Decepticon 的成绩；
  2. 完全放弃 XBOW，直接跳到新基准；
  3. 继续用内部 TSecBench 作为主基准。
- **选择理由**：XBOW 官方 README 已明确 2026 年中“饱和、行业约 100%、不再有区分度”；Decepticon 的 102/104 还带 vulnerability tags hints 且为自行发布。需要回归基线，但不能把它当未来能力。

### D2. 吸收架构模式，不复制/分叉 Decepticon 或 ARTEX 代码

- **决定**：把 Decepticon 的“产品化红队工作流/基准证据/模型分层/外部编排”与 ARTEX 的“状态机/双图/事件驱动/硬边界/证据快照”转成 QSight 自己的运行时设计；优先模式吸收，不 fork/移植代码。
- **替代方案**：直接 fork Apache-2.0 的 Decepticon；移植 AGPL-3.0 的 ARTEX Go 后端；推倒重写成 Go。
- **理由**：QSight 的核心资产是证据/Proof/能力账本/安全/可审计与 Python/LangGraph 现有生态；复制会带来 license、架构、数据模型与运维债务。模式可以借鉴，代码需要单独评审。

### D3. 以事件驱动/拉取式调度替代“轮次批量 + 等最慢”

- **决定**：后续最高优先级运行时改造是写回唤醒 planner + 固定 worker 槽 pull-drain；不再通过继续加 worker_count/agent 数量解决并发。
- **替代方案**：提高 worker_count/host 上限；增加更多并行 agent；保持 LangGraph 批量 fan-out 等 collect。
- **理由**：真实任务中 worker 平均在途仅 2.6/8（旧任务 1.54/8），超过 70% 时间只有 1–2 个意图在跑；瓶颈是轮次屏障与报告尾延迟，不是上限数字。

### D4. 默认单写者 planner + 受限专家，不做无结构 swarm

- **决定**：planner 是唯一 intent 生产者；worker 只做领取的意图；独立 verifier/retester 只读证据；并行只用于独立侦察和验证。
- **替代方案**：Decepticon 式多 specialist 自由协作；多个 agent 同时写同一 finding/资产；完全去中心化 swarm。
- **理由**：写冲突、状态污染、不可审计与 token 成本；Cognition/Anthropic 的公开经验都指向“有边界的并行”，ARTEX 也采用 planner/worker/mainagent 严格分工。

### D5. 探索图 + 资产图 + anchors 作为状态事实层；上下文只是投影

- **决定**：保持/强化图状态为权威，prompt 只放当前态势、证据句柄与压缩 digest；不把完整历史塞进上下文。
- **替代方案**：纯 ReAct 上下文记忆；向量库/RAG 作为唯一状态；尾部截断。
- **理由**：可恢复、可审计、可并发；ARTEX 和 QSight 的现有图/证据模型都证明上下文不是可靠存储。

### D6. 证据快照不可变；完成由系统证明，不由模型自称

- **决定**：finding 绑定不可变请求/响应快照（内容/哈希/长度/角色），`prove_goal`/completion gate 是权威；LLM 报告的“已完成”不产生完成状态。
- **替代方案**：只存可清理的 exchange id；实时引用可变流量；模型自评即完成。
- **理由**：证据必须能脱离流量库/上下文存活并被复现；ARTEX 用同事务快照和 `prove_goal` 写库即判定，值得直接借鉴。

### D7. 角色/工具/写入边界必须硬执行，且覆盖所有工具类型

- **决定**：任何工具（内置、MCP、插件、shell、HTTP、browser、custom）统一进入 guard/证据台账；角色写权限和工具可见性由系统校验，不靠 prompt 自律。
- **替代方案**：只靠 prompt 纪律；只保护 bash；允许 custom/MCP 工具绕过规则；完全依赖 OS 沙箱。
- **理由**：ARTEX 文章直接暴露了“自定义工具绕过拦截名单、shell 走宿主、MITM fail-open”等真实陷阱；QSight 需要先做工具能力面审计，避免同样的盲区。

### D8. Prompt 采用“可编辑角色层 + 不可删除的契约层”

- **决定**：角色正文允许按版本/数据库/配置调优；安全、工具契约、证据规范、scope/OPSEC 由代码注入并不可被角色编辑删除（A/B/C 分层）。
- **替代方案**：所有 prompt 都放在代码里；所有 prompt 都放数据库/UI 可改。
- **理由**：既需要运营调优，又不能让 prompt 改写绕过安全/证据底线；ARTEX 的 A/B/C 设计与 QSight 的“不可信内容隔离”原则一致。

### D9. 基准策略：固定 harness/model/budget + 多 trial + 人类验收

- **决定**：所有对外能力数字必须带 harness、模型、预算、trial 数、通过证据/轨迹；高/危 finding 需人工 TP/FP；XBOW 只作回归，另选 2027 基准（AgenttackBench/HAL/CyberGym/CVE-Bench/AutoPenBench/Cybench 子集）。
- **替代方案**：只报一次 XBOW 总分；使用自发布数字；忽略 hint 级别和 benchmark 饱和。
- **理由**：Decepticon 的 tags hints、XBOW 官方过时声明、行业对 benchmark validity 的质疑都说明“分数”必须可解释、可复现。

### D10. 把 AI Agent Security 作为一等能力域

- **决定**：将 Prompt Injection、RAG 泄露、MCP/tool 滥用、memory poisoning、agent identity/权限、过度代理做成独立能力包与评分卡。
- **替代方案**：只做传统 Web/API 渗透；把 agent 安全当作 Web 的一个子类；等市场明确后再做。
- **理由**：OWASP Agentic Top 10、Gartner 2027 agent identity 与 agent abuse 预测、MCP/skills 供应链风险；这也是 QSight 从“AI 渗透工具”升级为“Agent 安全评估平台”的差异化。

### D11. 安全边界不因 benchmark 让路

- **决定**：不为提升 XBOW 分数而自动放行只读 oracle、批量/写操作或降低审批；只读 oracle 的放开必须单独做威胁模型、canary、kill switch 与审计。
- **替代方案**：打开全量 oracle/grant；把破坏性操作判成只读以通过 benchmark；取消人工审批。
- **理由**：短期分数不值得长期安全债；Decepticon/ARTEX 都把 RoE、审批与隔离放在产品叙事中，QSight 的 operator-in-command 是差异化而非负担。

### D12. MCP/生态优先，A2A/computer-use 暂不抢跑

- **决定**：先把 QSight 的 MCP server/SDK 与外部编排器（Claude Code/Codex 等）打通；A2A 视真实跨产品需求，computer-use 只作渲染/浏览器兜底。
- **替代方案**：先做 A2A 联邦；把截图计算机操作作为主力执行层；自建封闭工具生态。
- **理由**：MCP 已是事实标准、Decepticon 直接用 MCP 接入外部 coding agent；A2A 当前没有强需求；DOM/API 比截图更稳定可审计。

### D13. 模型分层与角色成本：默认强规划/强验证、便宜执行

- **决定**：planner/verifier 走强模型或高 effort；worker 执行/抽取走更便宜模型；按 role_detail 归因成本，预算感知调度。
- **替代方案**：所有步骤用同一强模型；所有步骤用同一个便宜模型；不做成本记录。
- **理由**：Decepticon 已有 eco/max/test 与 per-agent tier；QSight 已落地 role_detail，下一步用成本数据驱动路由。

### D14. 本轮开始维护本决策日志，而不是只留在聊天里

- **决定**：把用户未指定但影响设计/品味的选择落到根目录 `DESIGN_DECISIONS.md`，记录“选择 + 替代方案 + 理由”，新功能继续追加。
- **替代方案**：只在对话里说；放被 `.gitignore` 忽略的 `docs/`；每个决策单独写 ADR 文件。
- **理由**：可检索、可交接、低开销；只有重大不可逆的决策才值得独立 ADR。

## 2027-01-01：已落地优化中的设计决策

### D15. RunScorecard 主指标使用 proof-backed verified，raw 只作对照

- **决定**：`tokens/verified`、`verified/1M tokens` 以 proof-backed verified 为主口径，同时保留 `*_raw`；time-to-verified 使用 activity/ProofObject 验证事件，不用 finding.created_at。
- **替代方案**：沿用 raw verify_state 作为主口径；用 created_at 近似；用 updated_at 作为默认值。
- **理由**：避免把报告时间当验证时间，也避免未 proof 的 verified 污染效率指标；旧任务 83s/1207s 的错误口径都已验证并弃用。

### D16. 验证重试采用“全局配额 + 新证据”，而不是单纯硬拦

- **决定**：同一 finding 的 verified 尝试跨 intent 最多 3 次；被否定后重开必须带否定后新产生的 exchange；所有原 proof gate 保留。
- **替代方案**：只保留 per-intent 上限；一旦否定永久禁止验证；允许模型自由重开。
- **理由**：防循环同时保留真实新证据通道；纯硬拦会误伤合法二次验证，纯放开会让假 RCE 换意图复活。

### D17. 能力账本 fail-closed：finding proof 字段优先，ProofObject 只作元数据

- **决定**：held 能力必须引用 verify_state=verified、proof_level>=3、evidence_quotes 非空的 finding；ProofObject 存在不能替代 finding 字段；写入时记录 proof_id/元数据。
- **替代方案**：只看 verify_state；只看 ProofObject 是否存在；允许 required/held 宽松通过。
- **理由**：真实事故中 #133 能力引用未 proof finding 驱动了假 RCE 链；fail-closed 比事后修复便宜。

### D18. worker 子角色写入独立 role_detail，不改原有 role 语义

- **决定**：新增 `llm_records.role_detail`（迁移 014），原 `role='worker'` 保持兼容；真实子角色写 detail。
- **替代方案**：直接把 role 改成 verifier/chain_owner 等；不改表只把角色塞进 purpose。
- **理由**：保持历史 KPI/查询兼容，又获得真实角色成本；purpose 语义会污染既有指标。

### D19. 高风险的路线图项先记录、不盲目落地

- **决定**：pull-drain、只读 oracle grant、prompt caching/tool schema 裁剪等先做适配性评估；不在同一轮中硬塞，避免把系统改坏。
- **替代方案**：全部一次性实现；先做“看起来炫”的 A2A/computer-use 功能。
- **理由**：用户明确要求先判断是否适合/是否正向；这些项要么涉及核心调度/安全，要么依赖未验证 provider 能力，需要分阶段 A/B。

### D20. 本轮只启动服务、不假装已跑 XBOW，也不仓促写一次性刷分脚本

- **决定**：把“服务可用”和“XBOW 评测已执行”严格分开；先确认仓库没有 XBOW 适配器，记录“需要适配器 + 固定 harness”的具体计划，下一步再做回归适配器。
- **替代方案**：本轮现场拼一个脚本跑一题/几题并报告“已跑 XBOW”；直接跳过 XBOW；为了追 102/104 而放宽安全围栏或改评测条件。
- **理由**：XBOW 104 官方已标记为历史回归集，且 Decepticon 成绩带 tags hints、为自发布；在缺少适配器、Docker 题集未接的情况下报分，既不可比也不诚实。先让项目可测、指标可信，再谈分数。

### D21. 分析采用证据分级：文章转述、一手仓库、官方声明、推断分开写

- **决定**：公众号只作为问题入口和观点来源；关键事实回查 Decepticon/ARTEX 仓库 README、GitHub API 与 XBOW 官方 README；无法核实的内容标记为推断或“待核实”，不写成既成事实。
- **替代方案**：完全相信文章（例如把 22.5K star 当实时值、把 102/104 直接横比）；只读一手仓库而不看文章的综合视角；只看文章截图/摘要不做核对。
- **理由**：两篇文章提供了有价值的架构视角，但存在旧快照、简化架构、未区分 benchmark 条件等问题；一手核对后结论才经得起复用和对外表达。
