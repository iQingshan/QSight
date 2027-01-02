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

## 2027-01-01：全面结合性落地（docs/365）

### D22. 每项新能力独立开关、默认安全，不做“一键全开”的全局模式

- **决定**：17 个前沿能力各有独立开关或模式；默认 wake bus、shared todo、evidence snapshot、auto artifact 开；pull-drain、context compact、strict evidence/proof 关；tool guard 用 shadow、role boundary 用 advisory、skill provenance 用 advisory。
- **替代方案**：所有新能力一次性默认开启；全部默认关闭等人工验证；只设一个全局 `frontier_enabled` 开关。
- **理由**：现有 432 项测试与真实任务不能承担“全开”的回归风险；独立开关才能逐项灰度、回滚与归因。证据快照默认开是因为新 exchange 事后无法补全；严格门禁默认关是因为历史/截断证据会误伤。

### D23. Pull-drain 只做 work 内续领，不重写 LangGraph 调度器或换外部队列

- **决定**：保留现有 `plan/work/collect/refill` 图，只把“执行一个意图”抽成 `_run_one`，让先完成的 work 分支在开关下继续从黑板 claim 最多 `pull_drain_max` 条；`fanout` 仍按本轮计划扇出。
- **替代方案**：重写为外部队列/常驻 worker 池；直接换 Redis/NATS 调度；继续增加 `worker_count`；保持原样不加原型。
- **理由**：增量、可测试、可回滚；不承诺消除 `work→collect` 屏障，只提高本轮槽位利用率。push 式改法会碰 checkpoint、审批与任务终态，风险远大于收益。

### D24. 写回唤醒是进程内提示层，DB 仍是唯一事实源

- **决定**：wake bus 只维护 event-loop 内 generation/Event，`notify` 非阻塞、有界，不持久化；跨进程/重启仍以 DB 轮询和图循环为准。
- **替代方案**：引入 Redis/消息队列做跨进程事件；只做 DB 轮询；不做 bus。
- **理由**：QSight 当前是单进程 SQLite 部署，引入新基础设施不划算；唤醒丢失不应丢任务，因此 DB 必须保持权威。WAL/多进程场景后续再评估外部队列。

### D25. 共享 todo 是只读投影，不建立第二套计划源

- **决定**：`shared_todo` 只读合并 goal_engine 的持久 todo 与 attack_chain 的 `next_actions/missing`，限长去重后注入 planner；写入仍只有既有 planner/goal 工具。
- **替代方案**：新建 todo 表并让 worker 写；把 longhorizon_state 当 todo 存储；让 LLM 自由更新共享 todo；完全重写 plan 提示。
- **理由**：避免双计划源、写冲突与 controller 契约冲突；先让 planner 看见已有 todo/攻击链，再决定是否升级为可写共享状态。

### D26. 工具治理采用统一 guard + 角色策略，先 shadow/advisory，不直接阻断

- **决定**：新增独立 `tool_guard` 与 `role_policy`；主路径仍保留原 safety_fence/oracle/source/hints 顺序，新 guard 只补来源分类、角色策略和台账；子代理/fetch_output/MCP/sidecar probe 收编；默认 shadow/advisory，enforce 才阻断。
- **替代方案**：只靠 prompt 约束；只保护 bash；重写所有工具；直接全量 enforce；暂不处理旁路。
- **理由**：审计发现 subagent/fetch_output/MCP/sidecar 等真实旁路，先用统一入口收口；enforce 可能拦掉现有 verifier/source_auditor 工作流，需先看 shadow 记录再开。chat/旧 manager 等未收编路径保留为明确安全债。

### D27. 上下文压缩只裁动态段、保留安全/契约/证据句柄；默认 off 做 A/B

- **决定**：compact 模式优先裁低价值动态段，pinned 保留安全围栏、OPSEC、不可信规则、当前意图、操作约束、证据句柄、凭据与角色段；schema 压缩先提供度量与工具，不直接改 `bind_tools`。
- **替代方案**：直接截断全部历史；改短静态模板；默认 on；直接减少工具/删除 schema 描述。
- **理由**：真实样本压缩 21.7k→14.9k（-31.5%），但降 prompt 可能影响工具采用和收口；先默认 off，灰度 A/B。静态模板与安全契约不能为省 token 被削。

### D28. 证据快照是内容寻址不可变副本；ProofObject 仍是证书；严格门禁默认关

- **决定**：在 exchange 写入截断前保存完整请求/响应，内容寻址去重；UPDATE/DELETE 触发器防篡改；`ProofObject` 证书链不升 schema；`evidence_snapshot_required`、`require_proof_cert`、`strict_goal_evidence` 都是独立开关，默认关。
- **替代方案**：继续让 finding 只引可变 exchange id；只存哈希而弃正文；把快照并进 ProofObject schema；默认开启严格门禁。
- **理由**：raw exchange 会被删/截断，快照是证据可复现底座；证书负责“是否 proof-backed”，快照负责“原文是否还在”；两层解耦便于兼容。严格门禁需先回填并灰度，避免误伤历史任务。

### D29. 人工验收是 append-only artifact，不自动改变自动终态

- **决定**：新增 `report_acceptance`，记录 reviewer/decision/notes/report_digest/evidence_digest；写 activity 与 decision receipt；报告更新后旧记录标 stale，不重写历史；自动终态不变。
- **替代方案**：把人工验收作为完成门禁；自动接受；只把验收写进报告正文；允许覆盖旧验收。
- **理由**：自动真实性（proof/门禁）与人的签署是两件事；append-only 保留审计轨迹，stale 标记防止旧验收覆盖新报告；不阻塞无人值守运行。

### D30. Run artifact 自动版默认脱敏，全量证据必须显式请求

- **决定**：`run_artifact_auto=True` 只在终态自动导出 `public=True、include_evidence=False` 的脱敏 manifest/scorecard/report/finding/proof；`public=False` 完整证据只能通过 API/CLI 显式请求；删除归档复用同一模块。
- **替代方案**：自动导出全量 raw；不自动导出；只导出 scorecard；把 raw 直接放进公开 artifact。
- **理由**：每次运行都应可复核，但 raw headers/body 可能含凭据/PII；默认脱敏、显式完整，兼顾可复现与安全。public 脱敏仍是正则+字段策略，发布前人工复核。

### D31. Benchmark adapter 离线/local-first，不自动下载/运行 Docker，也不伪造分数

- **决定**：新增 registry/spec + XBOW/Agenttack 适配器与 benchmark artifact；默认不联网、不启动容器、不下载上游数据；真实跑分需要外部靶场和调用方提供的 `run_command`；fixture 明确标记 synthetic。
- **替代方案**：把题集打进仓库自动跑；自动联网拉取；沿用 TSecBench 单基准；先用合成数字展示。
- **理由**：题集许可、镜像构建、网络与靶场隔离都需要单独授权；没有真实运行就报分违反 evidence-first。离线适配器先把可复现契约和评分口径固定下来。

### D32. XBOW 计分 fail-closed；Agenttack 的 route 计分明确标为 adapter 自定义

- **决定**：XBOW flag 只有精确匹配 expected flags 或显式 `trust_declared=True` 才 solved，否则 `unverifiable`；`derive_expected_flag` 显式 opt-in。Agenttack route score 同时保留报告值和里程碑计算值，默认权重为中性示例，不声称是官方公式；与 eval_regression 的桥接标为 proxy。
- **替代方案**：accept 自报 flag；把 `derive_expected_flag` 默认打开；直接把 Agenttack 自定义权重写成官方分；不做 fail-closed。
- **理由**：在官方 harness 尚未核实/接入前，宁可记 `unverifiable`，也不制造可比分数；等官方公式明确后再替换，artifact 结构不变。

### D33. Agent Security 用 OWASP ASI 2026 官方类目，显式列出未测项与近似映射

- **决定**：Agent Security Pack 以官方 ASI01–ASI10 为主目录，34 项检查；未测项不计分；LLM Top 10 仅作近似交叉映射；静态分数不是 proof/合规认证；动态桥只生计划，不发请求。
- **替代方案**：把旧 LLM Top 10 当主目录；宣称覆盖全部攻击面；把静态分数直接写 finding/verified；另起一套动态执行引擎。
- **理由**：Agentic 与 LLM 类目不同；静态规则会漏语义改写/多模态；复用 ai_web/agent-target 已有能力并标注限制，比“看起来全覆盖”更可信。

### D34. Recipe registry 是引用层，不复制现有 playbook/oracle/verifier

- **决定**：统一登记 11 个 recipe，元数据引用现有 web_capability_pack、specialist_adapters、verifiers、oracles；显式列缺口（XSS 无专用 verifier、modern-web partial、AI Agent 无专用动态 verifier）。
- **替代方案**：在 registry 里重写 stage/actions；替换 web_capability_pack；先补齐所有 verifier 再建 registry。
- **理由**：避免两套打法漂移和重复维护；先把能力地图/覆盖/缺口做成可查询事实，后续补 verifier 不动 registry 结构。

### D35. Skill provenance 用 sidecar 树哈希 + 可选 HMAC、advisory 先行；记忆闸门用证据而非数量

- **决定**：`.qsight-skill.json` 记录规范文件树 SHA-256；advisory 不阻断存量技能，enforce 可拒绝/隔离；记忆回灌只在 `rag_verified_only` 打开时要求 verified/proof-backed/impact-proven，并支持标记撤回；离线优化只消费 verified+proof+replayable，候选只给建议、不自动上线。
- **替代方案**：先上 PKI/签名强制；直接 enforce；不改 skills；只看 facts/findings 数量回灌；直接做在线 GEPA/DSPy 自动改 prompt。
- **理由**：36 个存量技能没有 sidecar，直接 enforce 会破坏现有能力；HMAC 是可选增强；记忆写入的“有多少条”不等于“证据成立”；离线优化需要稳定评测和人工/门禁，不应自动部署。

### D36. 多主机用只读 campaign 投影，长程用 shadow；不把 longhorizon_state 变成第二调度主链

- **决定**：`multi_host_campaign` 只读聚合显式 link/shard 标记/手工 `task_ids`，不扩大 scope、不写库、凭据只给脱敏引用；route score 只接受调用方输入，不从观测自动给 credit。`longhorizon_shadow` 只观察/对照，运行中拒绝 advance，默认不写 QSight 终态。
- **替代方案**：直接把 longhorizon_state 当调度器/计划源；按 business key 自动拉入任务；自动把 stopped 映射成 done；根据资产观测自动给里程碑 credit。
- **理由**：QSight 已有 target_shards/lateral/共享资产图；先补可审计的 campaign 视图和 shadow 验证，避免双调度源/双终态；跨 shard 归属与 scope 必须保守。

### D37. Frontier API/MCP/SDK 以只读为主，文件与网络入口收紧；新设置纳入统一 schema

- **决定**：API 新增路由均为只读或显式操作员动作；agent-security 的 `path` 只允许 data/workspace/skills 根；API 的 MCP 审计只接内联 tools；MCP 新工具只读（仍只有 create_assessment 一个写工具且不启动），输出做字段白名单/脱敏；SDK 是薄 REST 客户端，不绕过 scope/approval；15 个新设置全部进 `config_schema`（共 97 项）而非只靠环境变量。
- **替代方案**：允许 API 任意路径做 Agent 审计；API 接受任意远端 URL 做 MCP 审计；MCP 暴露启动/停止/导出写工具；SDK 直接操作 Store；新开关只读 env。
- **理由**：本地 API 不应变成任意文件读取或 SSRF 入口；MCP 的边界应是 read-mostly；设置页可发现、可校验、可审计，hot reload 才能灰度。真实操作仍由操作员在 QSight 或显式扩展 API 发起。

### D38. 通用运行时禁止目标/基准特化；XBOW 只存在于 `bench/` 适配层

- **决定**：QSight 的通用渗透运行时（core/graphs/engine/db/api）不按 XBOW 或任何具体目标写特殊分支；不内置任何目标默认口令、登录页品牌匹配、目标 IP 或任务级调参。XBOW 仅作为 `bench/xbow.py` 的可选回归适配器，评分 fail-closed、derive flag 显式 opt-in；Agenttack/TSecBench 同样只做适配器。运行时唯一的 XBOW 字样是 `frontier_status` 的能力展示文案，不参与行为判断。
- **替代方案**：为 XBOW/TSecBench 的分数在 worker/planner 里加 if 分支；把 `Tide@2026` 之类的默认密码兜底、`TideSec` 登录页匹配留在通用凭据/反证逻辑；把 benchmark 题面或目标写进 core prompt；或者完全不保留任何基准适配（无法做回归）。
- **理由**：项目为通用授权渗透测试而诞生；目标专用捷径会过拟合基准、污染通用行为、泄露测试目标，并让分数不可迁移。适配器可以知道题集格式，通用运行时不能知道“今天考哪道题”。
- **本轮清理**：移除 `credential_inference.py` 的 `Tide@2026` 兜底；移除 `contradiction.py` 的 `TideSec\s*-\s*登录` 特化；清理 `credential_reuse.py`、`planner_context.py`、`bench/quality_board.py` 的目标/任务示例注释；新增 `tests/test_generic_runtime_hygiene.py` 静态守护。历史一次性整改脚本 `finding_repair.py` 仍含固定任务 ID，但不在运行路径，后续移到维护工具并参数化。

> D1–D43 的实施状态（已落地/部分/未做及原因）见 [docs/366-DESIGN_DECISIONS实施状态审计.md](docs/366-DESIGN_DECISIONS实施状态审计.md)。

### D39. 验证意图走独立通道，不占探索/利用的 worker 槽

- **决定**：在任务图内把验证类意图（`roles.infer_role` 判为 `verifier`/`critic`/`oracle_engineer`，或 payload 显式 `lane=verify`）分到独立 verify lane：
  - 独立全局信号量 `verify_lane_concurrency`（默认 2，按 primary 容量收紧）；
  - 独立每主机闸门 `verify_lane_per_host`（默认 2），与 `max_inflight_per_host` 分开计数；
  - primary 的 `worker_count` 容量不变；plan/refill/drain 的容量计算改为 `primary + verify`，并在 claim 层用 `lane_limits` 防止超领；
  - 一轮 planner 计划里的验证意图超过验证容量时，多出的意图留在 `open`，下一轮/refill 再领，不挤占探索名额；
  - 验证分支先拿通道槽再取端点锁，排队等验证槽时不会握着端点锁阻塞探索；
  - 安全门禁、scope、审批、端点互斥、LLM 总并发仍共享；LLM retester 本来就有独立的 `_SEM=2`，不走 worker 槽。
- **替代方案**：所有意图共用一个 `worker_count`（旧行为）；从 `worker_count` 静态划出 N 个槽给验证（会减少探索总量）；验证无限并发/完全异步（可能打爆 host 与 LLM 网关）；只靠 planner 提示降低验证优先级；为验证单独起进程/外部队列（当前规模过重）。
- **理由**：验证是“证明/复核”而不是“扩面”，其节奏不应挤占探索/利用；独立 lane 既保留探索容量，又给验证明确上限。分类复用 worker 实际使用的 `roles.infer_role`，避免调度角色与实际执行角色不一致；不按目标/基准名分类。
- **风险/边界**：总 worker 并发上限变为 `primary + verify`；`llm_max_concurrency` 仍是共享总闸，验证可能需要等 LLM；host 负载最多增加验证通道的 `per_host`；验证意图超过容量时会被延后而非丢弃（仍 open）。默认开启；设为 `verify_lane_enabled=false` 可回退旧共享槽行为；通道在 Task 图构建时创建，故为 `new_task` 生效。
- **实现层的额外取舍（用户未指定，逐项记录）**：
  1. **分类依据**：用 `roles.infer_role`（worker 实际使用的同一套角色推断）+ payload 显式 `lane` 覆盖，不用摘要关键词表、不按目标/基准名、不让 planner 写死优先级。替代方案：摘要正则匹配“验证/复核”；按 target 或 benchmark 类型优先；由 planner 在 payload 写死 `lane`。理由：避免调度角色与实际执行角色不一致，也不为目标特判。
  2. **host 闸门**：验证通道用独立 `verify_lane_per_host`，不共享 primary 的 `max_inflight_per_host`。替代方案：共享 host 闸门（仍会占探索 host 槽）；只设全局验证上限、不限 host；完全不放 host 闸门。理由：单目标/多目标都不让验证把探索 host 槽挤掉，同时给 host 明确上限。
  3. **容量与溢出**：plan/refill/drain 总量按 `primary + verify`，claim 用 `lane_limits`；单轮超出验证容量的 verifier 意图留在 open 下一波再领。替代方案：plan 目标仍只算 primary（验证仍会减少探索计划）；丢弃多余验证；允许超领后在 work 里无限排队；把溢出验证强行转到 primary。理由：保留探索容量，验证不丢，但有界。
  4. **端点锁顺序**：验证分支先拿 lane 槽，再取端点锁。替代方案：沿用旧顺序（先端点锁再等槽，验证排队时会握住端点锁）；验证使用独立端点锁（会放松同一端点互斥）。理由：不阻塞探索同端点，同时保留端点互斥的质量保护。
  5. **LLM 总并发**：`llm_max_concurrency` 仍全局共享，不新开验证 LLM 池；LLM retester 原有 `_SEM=2` 保持不动。替代方案：把 LLM 并发也分 lane/预留；提高 `llm_max_concurrency`；把 retester 并入验证 lane。理由：先解决 worker 槽位挤占，避免为了“独立”悄悄提高网关总压力；后续有排队数据再单独设计 LLM 预算。
  6. **默认与生效**：默认开启、每任务可配、`new_task` 生效、`verify_lane_enabled=false` 回退；不预先从 `worker_count` 里划走固定槽。替代方案：默认关闭等人工开启；从 `worker_count` 静态预留 2 个验证槽（探索总量反降）；常开不可回退。理由：默认保留完整探索容量，同时给验证独立通道；灰度/回退成本低。

### D40. 合并/反证必须保持极性、类别与证据作用域；误伤恢复只认 Proof 证书

- **决定**：把“合并去重”“反证审计”“误伤修复”三层职责分开，并加以下硬约束：
  - **自动合并（`finding_merge`）**：
    - 正/负结论不自动合并；负向 canonical 不得吞并 verified finding；
    - CSRF 独立成类，不再并入 reset/takeover 簇；即使上游 vulnclass 写成通用 auth/broken，只要标题/根因明确是 CSRF，也按 CSRF 处理；
    - canonical 选择按“显式上报 > 已验证且有 proof > 其余”，并参考 proof 等级、severity、证据量；不再用 `pending[0]`；
    - store 合并时，两条行验证等级相同则保留 canonical 自己的 `verify_note` / proof 绑定，不再让 impact_state 或更长引文把子项的 proof_id 覆盖到 canonical 上。
  - **反证审计（`contradiction`）**：
    - 负向 refuter 必须有**自己的**负向复核事件；合并继承来的 `not_reproduced`/`discarded` 与旧文案不算独立反证；其新鲜度用自有复核时间，不用被合并刷新过的 `updated_at`；
    - 已知不同漏洞族的负向证据不能互相否决（`other` 视为通配）；`endpoint_missing` 仍只按目标主端点；
    - `endpoint_missing` 必须绑定到 404 紧邻的请求路径（URL/路径 token）；仅在 ±120 字符窗口里提到目标端点、或全文提到 `#id`，不再算同一次 404 的证明；合并子项同样受此约束；
    - `reset_no_persistence` 只对重置/接管类声明生效；声明类别只看标题/根因/vulnclass，不看 `repro`（复现命令可能恰含 `new_password=`，但不代表 finding 在声明“重置持久化”）；
    - `takeover_unproven` 只绑定 finding 自己声明的 `username+重置后密码`（或显式 `credential_id`）；旧密码凭据的失败登录不再否定“重置为新密码后接管”；独立验证摘要明确写出认证后页面（dashboard/后台/退出登录/用户管理等）时，视为已有认证后证据；验证前更新的凭据不用于事后否决；
    - `[修复] ...` 与 `[已并入 #N]` 这类维护标记不参与“反证词/目标提及”匹配，避免修复记录自我触发反证；
  - **误伤修复（`finding_proof_restore`）**：
    - 只按操作员显式清单恢复；必须先对该 finding 的 ProofObject 做 `offline_verify(require_verified=True)` 且整条证书链 `verify_chain` 通过，不修改证书链、不伪造证书；
    - 默认 dry-run 在临时副本执行；`--apply` 写前做 SQLite online backup；幂等；
    - 同步修正 claims、fact_state、被误暂停的依赖意图，并写 activity + decision receipt；
    - 只恢复有证书且被误伤的 finding；无证书的合并子项只能重置为 `candidate`，不得恢复成 verified。
- **替代方案**：关闭自动合并（失去去重、证据分散）；只保留最新 finding（丢历史证据）；放宽 proof gate 让“看起来像”的 finding 直接 verified（不安全）；继续用 `updated_at` 当新鲜度（已被本次事故证明会误杀）；用全局 ±120 字符窗口绑定端点（会跨句误绑正对照）；恢复全部否定 finding（会把 `#1` 蜜罐固定回显、`#15` 未证明 CSRF 也洗白）；直接手改 SQL（无备份、无审计票据）；把修复写成运行时自动“平反”（容易与后续新反证打架）。
- **理由**：本次事故不是“验证太慢”，而是合并与反证传播把旧负证据错误地变成了对真实漏洞的否定。漏洞类别/极性/请求路径是三条不同的归属维度，任何一个用宽松匹配都会把“同端点/同页面”误当成“同一结论”。恢复必须有独立证书与审计链，否则只是用另一次人工改写掩盖误判。
- **风险/边界**：反证仍是规则系统，不是形式化证明；`other` 仍是通配，可能漏掉部分跨类别反证，也可能在极端文案下误绑；证书只证明“当时复现”，不保证目标后来没变；修复脚本是维护工具，需显式指定 task/finding，不进入运行时自动路径；服务需重启加载新逻辑，历史任务已发生的误伤只能通过该修复脚本按证书恢复。

### D41. 评估收口必须可满足：负向 finding 不要求正向报告，low-only 报告在运行路径生成

- **决定**：
  - `assessment_report_gate` 与 `assessment_success_status` 对 `not_reproduced/discarded/refuted` 等负向 finding 不再要求 `findings.report`；负向 finding 仍在最终报告的否定/缺口清单中列出，不得写成已验证漏洞。
  - 新增 `ensure_runtime_assessment_report`：仅当任务是 assessment、存在 goal 节点且全部 proven、没有未验证/未证明高/中危候选、也没有已确认高/中危时，用确定性逻辑生成运行中任务级报告（不让模型调用、不改 finding/状态/终态），写入 `knowledge(kind=report, tags=assessment-runtime)`；`check_completion`、`collect`、`finalize` 的门禁前调用它。终态 finalize 仍生成正式 `assessment-final` 终稿。
  - 区分“真的没有 goal 节点”与“已有 goal 且全部 proven”：后者只记录诊断，不再补派“拆目标/先立目标”意图。
- **替代方案**：让负向 finding 也补一份正向报告（语义错误、会给 #15 类 finding 造交付物）；只在终态 finalize 生成报告（原循环依赖）；把 worker 的 `write_file final_*.md` 直接当任务报告（不可审计、版式不可控）；让 planner 自己写任务报告（模型可自称完成，违反 D6）。
- **理由**：完成门禁要求“未发现高/中危 + 覆盖/缺口”，报告却只等终态才生成，是结构性的死锁；负向 finding 的正确位置是缺口/否定清单，不是正向漏洞报告。确定性 runtime report 不调用模型，既满足门禁又不扩大模型权限。
- **风险/边界**：运行中报告和终态终稿会同时存在于 `knowledge(kind=report)`，用 tag/标题区分（`assessment-runtime` vs `assessment-final`）；没有 goal 节点的任务不会自动生成 runtime 报告；收口冷却 300 秒仍会延后终态；runtime 报告不替代终态报告，只用于解除门禁循环。

### D42. 通用评估的作用域与安全默认：任务资产隔离、benchmark-only off-task、balanced 档与矩阵展开

- **决定**：
  - `context_capsule` 的 assets 只从 `task_assets` 关联投影，并用任务 scope（`tasks.scope` + task_scope）做 host 兜底；`assets_total` 改为本任务口径。scope 解析失败不回退全库。
  - “题面关键词 × 响应”的 `out_of_task` 仅对 bench/flag/benchmark 模式启用；assessment/general 不再因响应不含题面词把 scope 内主机判死，历史残留的 off_task 计数不再参与渲染。
  - `safety_autonomy` 默认改为 `balanced`；`high` 仍兼容但 `_HIGH_AUTONOMY_ALLOW_KINDS` 为空，特权改密/覆盖/删除/破坏性 bash 等一律需要显式 scoped grant。
  - `probe_matrix` 分类展开 `param+values+body_tpl`（GET/POST 重置与 SQLi 语义），按“实际影响对象数”计 destructive 配额；GET 重置判定允许 body 行首参数。
  - canary 按目标账号对象计数/归属判断：仅用户名含 canary 或注册来源可自动 canary；真实/未知账号走审批；OAuth/SSO 会话端点（`login/oauth2/.../login.json` 等）不误判为 mass 凭据变更。
- **替代方案**：继续从全局 `assets` 取最近 N 条（跨任务泄漏）；所有模式都用题面关键词判 out_of_task（真实多子域评估误杀）；高自主档按“单对象非 mass”自动放行（admin/root 无审批改密）；按工具调用次数而非影响对象数计配额；canary 只按工具+方法+端点指纹（新 canary 首击被旧账号耗尽）；把 OAuth 登录 POST 当凭据修改。
- **理由**：scope 是授权边界的唯一来源，不能由“响应是否像题面”反向改写；破坏性动作的安全默认必须 fail-closed；多请求工具的配额必须反映真实请求；真实用户不是 canary。安全围栏的 egress/scope 硬拦截保持不变。
- **风险/边界**：canary 归属仍是启发式（`canary` 命名/注册来源），后续应加显式登记；`probe_matrix` 高危分类、未做非破坏性矩阵的逐请求 preflight；自定义 SSO 路径仍可能漏识别；审批 UI/agent 申请 grant 的工具仍未在本轮补齐；被过滤的第三方 WAF 跳转资产仍在 exchanges/facts 中可按 ID 查看。

### D43. 成本与门禁一致性：fact 不清零停滞、默认 stop、自动派单收敛、finish_intent 真阻断、报告随状态同步

- **决定**：
  - 自适应预算：`fact` 仍记 gain_score/gain_by_kind，但**不清零** `stagnation_rounds`；仅 `finding/verified/impact` 是进展并清零。`adaptive_stop_action` 默认改为 `stop`；每个 plan 轮持久化 `task.adaptive_budget` 并刷新 `tasks.updated_at`（refill 也补 updated_at）。
  - 收口/收敛态的确定性自动派单（覆盖、参数发散、authz/campaign、监督代派、链推进、补位、最后防线等）在 `memo.converge` 或 goals 全 proven 时抑制；参数发散按 exchanges 观测过滤 404 路径/族（保留有 2xx/3xx 或未知路径）。
  - `finish_intent` 的 preferred_tool/角色专用工具门禁移到 `self_eval`/`ok=1` 记账之前；被拒调用记 `finish_intent ok=0`，意图不被 worker 当作完成；门禁统计只认 `ok=1`。`campaign_v2_batch` 加入 coverage_manager 工具面，campaign/authz 派单显式角色；`tool_adoption` 在匹配 source 信号前剔除 URL/绝对路径。
  - 报告随状态同步：`verify_finding(not_reproduced/discarded)`、`discard_finding`、反证审计和负向 canonical 合并会清空旧 `findings.report`；旧数据由 `finding_report_cleanup` 清理。质量指标增加 `verified_merged_proof_backed`、`verified_total_proof_backed` 与 total 口径的 tokens/verified，保留原 canonical 口径。
  - 自动测试覆盖：预算停滞、默认 stop、404 族过滤、收敛抑制、finish_intent ok 语义、role/campaign、报告失效、merged verified 计数。
- **替代方案**：继续把任何 fact 当进展（t1/t2 每轮都有“假路由不存在”事实，永不刹车）；默认只 converge 不终止；只靠模型自我约束停止；门禁只提示不阻断（造成“必须调用”但同秒 completed/done）；用 `tool_runs` 的任意记录满足 preferred_tool（被 guard 拒绝也算已调用）；继续把 `.php` URL 当源码信号强推 source_audit；报告不随否定失效；merged verified 完全不计。
- **理由**：实际运行证明 fact 噪声会让停滞刹车失效、默认 converge 不终止、自动派单绕过 planner 的收口意图、门禁文案与实际记账不一致；这些都属于“系统状态/账本与行为不一致”，必须在代码层修正，而不是加 prompt 提示。
- **风险/边界**：默认 `stop` 会让无预算任务在连续 8 轮无 finding/verified/impact 后以 `budget_exhausted` 收口，长时间只侦察的任务需显式调高阈值或设 `converge`；404 过滤只覆盖已观测路径，软 404 仍可能漏过；preferred_tool 门禁仍是每意图一次（第二次可走 blocked_by 出口），避免角色工具不可用导致死锁；角色边界运行时仍为 enforce，docs/366 的 D4/D26 口径需在下一轮对齐；runtime report 与 final report 两份 knowledge 的展示需区分。

### D44. 两轮观察后的隔离修复：未读输出按任务隔离，失效 finding 的 ProofObject 不得继续证明目标

- **决定**：
  - `recall.context_block` 的“已经落盘但还没读的输出”只扫描 `data/outputs/<task_id>/`，不再对 `outputs/` 全库 `rglob`；`spill_excerpt` 增加 `task_id` 回退作用域，`hints` 传入当前任务 ID。
  - `proof_object.verify_against_store(..., require_verified=True)` 把“被引用的 finding 当前不是 `verify_state='verified'`”从 warning 提升为 error。`observed_gate.validated_proof_objects` 因而不再返回该证书；`prove_by_evidence` / `revalidate` 会回退依赖它的目标。证书离线格式、哈希链和既有安全/收口门槛不变。
- **替代方案**：继续全局扫描 outputs（跨任务泄漏）；只删当前目录文件（不会阻止新任务写回）；把 finding 否定后的证书继续当“有效”只给 warning（本次真实出现）；删除证书链或把 finding 改回 verified（破坏审计/证据）；降低 proof/gate 门槛让指标好看（逆向优化）。
- **理由**：两轮实测中 t1 的 6 条 worker 请求（`llm_records` #78/#81/#93/#148/#150/#154）在未读输出段出现了 t2 的 `exchange#23/#25/#46` 摘要；虽然未发现 t1 向 t2 目标实际发请求，但提示词已跨任务污染。另 finding #2 被反证审计标记 `not_reproduced` 后，其 ProofObject 仍通过校验，使 t1 目标 #3/#4/#5 继续为 `proven`。这两处都是“状态/上下文与事实不一致”，必须 fail-closed。
- **风险/边界**：历史证书若引用当前非 verified finding 会变为无效，需要重新复验，这是有意的严格化；`require_verified=False` 仍保留 warning，供审计/恢复工具查看；输出目录作用域依赖当前 `task_id`，老任务的顶层散落输出不再被自动列出（应使用任务目录）；本次两轮任务只修正了暂停任务的目标状态，没有恢复执行，因此修复后的完整运行效果仍需下一轮验证。

### D45. 实时协作的数据模型：证据流、世界状态与问题控制面分离

- **决定**：
  - 证据仍是 append-only 事件流；世界状态图只保存“当前相信什么”（断言、关系、发现、证明），并新增 `authority`（1=事实/普通观察，2=finding 候选，3=proof/verified/系统失效），低权威写入不能覆盖高权威状态。
  - 问题、尝试、claim、动作锁、对象锁放入独立控制面表（`questions` / `attempt_claims` / `action_claims` / `object_locks`），不把意图与租约塞进知识图。
  - 同一值的再次观测只做 evidence_ref 合并（`world_state_evidence` 事件，不升版本、不写 history）；真正状态变化才升 version；已验证状态不能被普通 worker 候选观测降级。
- **替代方案**：所有信息一张大图（查询统一但知识/失效/调度耦合，租约写入会污染状态历史）；把可变内存图共享给所有角色（并发和故障时无法恢复）；继续只靠多套只读表各自推断（当前 stale proof/goal 的根因）。
- **理由**：角色共享的应是“可信事实”，调度共享的是“谁在做什么”；两者混在一起会让一次写锁同时承担知识、执行和失效传播，无法解释也无法重放。
- **风险/边界**：`authority` 是运行时策略而非形式化证明；旧数据的 authority 通过迁移回填，极端历史数据仍需审计；世界状态仍是派生投影，最终一致性由 replay 兜底。

### D46. 意图不重复：问题键与动作键双轨、问题级单飞

- **决定**：
  - 每个意图同时生成确定性的 `action_key` 与 `question_key`：
    `action_key = target|method|规范化路径集合|parameter|technique|body_sig|identity|objects`（无具体路径/参数/对象或验证 lane 时追加 `fid:` 与 `q:` 判别，避免把不同 finding / 无关无址意图当成同一动作）；
    `question_key = explore:{target}|{aspect}|{路径维度}`，验证意图使用独立的 `verify:finding:<id>`。
  - 默认每个问题最多 1 个活跃尝试（`max_parallel=1`）；同一动作在全任务内单飞；`allow_parallel=true` 仅显式放开到 2 路探索，验证 lane 始终独立。
  - 相同问题的不同做法排队而不是并行；同一动作即使服务不同问题也合并：后到问题进入 `action_waiters`，拥有者解决时把同一证据 ref 回填给等待问题（验证策略除外）；精确动作重复在 `Store.add_intent` 返回既有意图 id。
  - 字段由 planner 尽量结构化提供，缺失时用确定性归一化；热路径不调用 LLM/embedding 判重。
- **替代方案**：只按摘要/动作去重（t2 的 `file_inspection` vs `file_leak`、多端点拼接会漏）；用 LLM/embedding 判重（每意图多一次模型调用，成本与漂移不可控）；所有意图全局串行（简单但牺牲独立验证与吞吐）；仅依赖请求台账（只能挡网络重放，挡不住已花掉的 token 与状态写入）。
- **理由**：真正重复的是“信息缺口”，不是“动作措辞”；问题级 claim 把“还需不需要做”和“具体怎么做”解耦，同时保留独立验证的重新取证权。
- **风险/边界**：问题键是确定性近似，不是语义理解；未知手法可能落回动作键而少合并，但不会误合并；`allow_parallel` 只允许两路且受同一问题/对象写锁约束；长期低质量 broad question 需要 planner prompt 与后续语义切分继续打磨。

### D47. 实时共享：步骤级增量 + 工具执行前强校验

- **决定**：
  - worker 在 prepare 记录 `world_seen_seq`；每次 LLM 调用前调用 `control_plane.world_delta`，只注入 `seen_seq` 之后的 world-state/问题状态/竞争尝试/对象写锁增量，不重放全图。
  - 增量作为末尾 HumanMessage 注入，并通过 `RemoveMessage` 移除旧增量，checkpoint 中只保留最新一条；空增量不注入。
  - 真正的强约束不在提示词，而在 `_instrument` 的工具执行前 guard：问题 resolved / `cancel_requested` / claim token 失效时，除 `QUIESCE_ALLOW_TOOLS` 外一律拦截并记 `control_plane` tool_run。
  - `wake_bus` 仍只做同进程低延迟唤醒；跨进程正确性由 DB 的 `evidence_events.seq` 与轮询/事件表兜底；前端继续走 SSE。
- **替代方案**：每个 worker 每步重建全量上下文（token 高、延迟大）；把每个事件实时推入模型生成流（模型无法消化、破坏可复现）；让 worker 直接共享内存广播（单进程外不成立）；只靠模型自觉读最新状态（无法阻止已过期的探测）。
- **理由**：模型只需要在下一步知道“世界变了没有”，而系统必须在动作发出前知道“我还该不该做”；这两层不能互相替代。
- **风险/边界**：步骤级而非 token 级，单次 LLM 生成期间不会被打断；工具已发出后才到达的事实只能作为 late evidence，不能撤回；增量压缩/溢出仍需真实长跑观察。

### D48. 事实驱动收束：按问题策略解决、取消竞争尝试、验证通道豁免、失效重开

- **决定**：
  - 探索问题使用 `resolution_policy=observed`：当前尝试成功 `record_fact`（或 `report_finding` 候选）后解决；验证问题使用 `verified`：只有 finding 进入 `verified`/有效 Proof 后才解决，普通观察不取消也不满足它。
  - 解决时：问题置 resolved；同问题其他 running 尝试写入 `cancel_requested`/`superseded_by` 并撤销其 claim/动作锁/对象锁；排队中的尝试直接 `cancelled`；解析尝试保留到 settle 以便写回迟到证据；同一动作的 `action_waiters` 以同一证据 ref 回填（仅同 resolution_policy 的等待问题）。
  - 被取代的尝试在 worker settle 时写 `cancelled`、`done=false`，不调 `on_intent_finished`，不推进/失败绑定主线；task collect 的兜底循环也显式跳过 `superseded`/`cancelled`。
  - 被取代/claim 丢失的 worker 只能调用 `record_fact` 留作 late evidence；late fact 不写 `fact_state`/world_state、不派生能力/后续意图；`report_finding` 等写入能力账本/发现的工具只允许解析尝试（resolver）使用，超时后被取代的 worker 不能产生新结论或新状态。
  - 事实被 `invalidate_fact`/反证失效时重新打开问题；不自动复活已 cancelled/blocked 的尝试，只允许重新调度新尝试。链式任务只取消已解决的子问题。
  - 写操作在安全围栏放行后、执行前获取对象级写锁（`object_locks`）；同一对象同一时刻只允许一个尝试写入；对象锁按 claim token 释放。
- **替代方案**：任何 worker 写 fact 就取消全部同类（会误杀独立验证、可能被候选观察带偏）；只靠 verified 才取消（探索期重复仍多）；事实到达后硬 kill worker（可能留下半写状态/无法保存迟到证据）；依赖全局锁（安全但拖慢全部任务）。
- **理由**：探索和验证需要不同的证据强度；问题状态必须由提交事实触发，而不是等下一轮 planner 猜测；主线不能因为一个被取代的尝试而失败。
- **风险/边界**：写请求已在网络中的极端竞态无法撤回，只能保证单对象单写与事前 guard；独立验证不受观察事实取消，但仍受对象锁和安全边界约束；`attempt_status`/`cancelled` 对旧 UI/统计的展示需要后续统一。

### D49. 写权限、租约 fencing 与可恢复语义

- **决定**：
  - claim 生成随机 `claim_token`，所有状态变更、动作锁、对象锁都带 token；旧 worker 的 release/finish 不能清掉新 worker 的 claim（fencing + stale release 防护）。
  - `attempt_claims` 用 `(task_id, question_key, slot)` 唯一约束实现问题级并发上限；`action_claims` 唯一键实现动作单飞；对象锁按 `(task_id, object_key)` 唯一。
  - 角色写入遵循可信度：worker 记录 observation/candidate，finding 候选 authority=2；proof/verified/系统失效 authority=3；规划者只创建问题/尝试，不直接伪造事实。
  - worker 暂停/恢复/重启的中断路径必须释放 claim（settle、exception 或租约过期 + fencing 兜底）；resume 不重复派发已 running 的同一 claim。
- **替代方案**：只靠 lease_until/owner 字符串（旧 worker 可覆盖新 claim）；全局单锁（安全但吞吐差）；所有角色共享可写状态、只靠提示约束（无法防并发）；每个状态写都广播全库（成本高）。
- **理由**：没有 fencing 的租约只是“尽量不并发”，旧 worker 在 LLM 长调用后仍可能写回；把 token 绑定到 claim/锁后，过期 worker 会被确定性拒绝。
- **风险/边界**：SQLite 单进程写锁之外，多实例部署仍需数据库唯一约束/事务保证；claim 过期时间与 LLM 长调用/暂停恢复的参数需实跑调优；对象锁只覆盖能够从安全评估/意图字段解析出的对象，未知对象仍依赖 safety fence。

### D50. 暂停先释放 claim、恢复只重排操作者暂停；失联 running 回收且不把在途工作当恢复失败

- **决定**：
  - 操作者暂停（`TaskRunner.pause`）先把 running 尝试写入 `state=paused`、`paused_by=operator_pause`、`resume_requeue=true`、`previous_state=running`，清掉 payload 中的 claim token/lease，并立即删除 `attempt_claims` / `action_claims` / `object_locks`；已 superseded 的尝试直接 `cancelled`。暂停清理失败不阻断任务进入 `paused`。
  - `Manager.resume` 在新建 runner 或复用 runner 之前调用 `requeue_task_paused`，只把 `operator_pause` 的尝试放回 `open`；已 resolved 的取消，主线暂停、状态失效、`user_steer` 暂停不复活。
  - 零派发恢复先 `requeue_stale_running`：只回收 claim 已失效/租约已过期/无租约的 running（fenced，撤销旧 claim）；live claim 不动。`decide_after_zero_dispatch` 遇到仍有 running 时返回 `wait_running`，失败计数不变；`wait_for_running` 做有界等待并持续回收过期 claim，等不到就回 plan 续等，不写 `unrecoverable`。
  - `LeaseGuard._on_lost` 在自身 `release` 中、已释放/未持有、任务已终态/暂停、或 DB lease 已释放时静默返回，不写“任务租约丢失”、不取消、不 requeue；只有真正丢失 live lease 才触发。
- **替代方案**：继续只靠租约到期和下次启动恢复（暂停期间仍占 slot/action/对象锁，恢复要等 TTL）；resume 时把所有 paused 意图一律放开（会复活主线/状态失效/纠偏暂停）；把 `wait_running` 计成失败并在 3 次后停（正是 t1 的误停根因）；无界等待或继续空派发（前者卡死，后者空烧）；只把租约丢失日志静音而不修状态（掩盖真实丢失）。
- **理由**：t1 在 running 尚未结束时连续三次零派发被推成 `unrecoverable`，随后又出现正常收尾后的“任务租约丢失”假告警；根因分别是把在途工作当恢复失败、以及心跳与自身释放的竞态。暂停主动释放资源、恢复只重排自己的暂停，才能既即时释放又不误伤其它暂停语义。
- **风险/边界**：暂停会取消当前 LLM 调用，已完成的步级结果保留但未落盘推理需重做；`wait_running` 每轮仍有一次 planner 调用，依赖 claim TTL 或 worker 结束打破循环，超长 worker 可能继续消耗少量规划成本；steer 暂停的旧 claim 仍按既有 steer 语义处理，不在本次清理范围。

### D51. `add_intent` / claim 的原子化与 `(task, question, action)` 单飞索引

- **决定**：
  - `control_plane.claim_attempt(..., mark_running=True, extra_payload=...)` 在同一数据库提交中写 intent `state=running/worker/payload`、`attempt_claims`、`action_claims` 与 `object_locks`；blackboard managed claim 不再做第二段 node UPDATE。
  - 新增部分唯一索引 `uq_intent_question_action_active(task_id, question_key, action_key)`（仅 active 意图），同问题同动作并发插入只能有一个赢家；同动作服务不同问题仍允许并进入 action waiter。`active_action_intent` 支持 `question_key` 过滤。
  - `Store.add_node` 捕获 `sqlite3.IntegrityError` 先回滚再抛出；`Store.add_intent` 与 `publish(managed=True)` 在冲突时按同一 `(question, action)` 找回赢家复用，并记“动作重复合并”活动。
- **替代方案**：继续应用层先查后插（跨连接/跨进程竞态）；全局 action 唯一（会误合并不同问题的同一动作，破坏 waiter 扇出）；claim 与 running 分两次提交并靠补偿任务修正（崩溃窗口会留下孤儿 claim）；不加索引只靠重试（相同动作仍会双跑）。
- **理由**：t1 的重复意图与孤儿 claim 多来自“查到没有→插入”和“先占 claim→后改 running”的窗口；SQLite 唯一索引是跨进程仲裁者，单提交保证崩溃后不会出现 live claim + open intent 或 running + 无 claim。
- **风险/边界**：索引依赖 payload 中规范化的 `question_key`/`action_key`，旧/手工意图没有这两键时不参与；auto_parallel 升级标记只在本次 claim 返回值中，不写回节点（避免二次提交），后续可通过 claim 行和问题 `max_parallel` 观察；managed 身份计算异常时仍 fail-open 为 legacy payload。

### D52. 首路停滞自动开启第二路，但只限同一问题的第二尝试

- **决定**：
  - 默认 `QSIGHT_CP_PARALLEL_STALL_S=180` 秒。primary 已持有该问题超过阈值、且在 claim 之后没有新事实/新 finding 时，允许同问题的排队第二尝试把 `max_parallel` 从 1 升到 2 并占 slot 1；显式 `allow_parallel=true` 仍立即两路。升级会写系统活动并返回 `auto_parallel_upgraded=true`。
  - 验证 lane 仍保持 `max_parallel=1`；同动作跨问题继续 single-flight；对象写锁、安全围栏、claim token fencing 全部不变。升级不取消 primary，避免丢掉可能仍在生成的证据。
- **替代方案**：所有问题一律两路（成本翻倍、重复探测爆炸）；只依赖 planner 显式 `allow_parallel`（发现停滞通常已经太晚）；超时后杀掉 primary 再重开（浪费已完成步和上下文）；用 LLM 语义判断第一路是否“卡住”（增加调用且不稳定）。
- **理由**：首路可能卡在慢端点、WAF 或错误假设上；独立第二路能在不放弃第一路的前提下提供新视角。以 claim 年龄和产出来判断比摘要语义更确定、可测试。
- **风险/边界**：180 秒是经验默认值，长 LLM/慢站可能误升级，可用环境变量调大；fact/finding 噪声可能让本应升级的问题继续单路；两路仍共享同问题/动作/对象约束，但 token 消耗可能接近翻倍；升级后 primary 的迟到证据仍按 D48/D49 规则收束。

### D53. 程序化 `blackboard.publish` 全量走控制面身份，legacy 仅作为兼容接口保留

- **决定**：
  - `blackboard.publish` 增加 `managed`（默认 false）与 `payload_hint`；managed 路径计算规范 question/action、确保 questions 行存在、合并同 `(question, action)` 活跃意图、处理唯一索引冲突。`boost` 与 `derive_exploit` 使用 managed。
  - 生产派单调用点全部显式 `managed=True`：job 终态取结果（带 job 对象锁）、已确认原语取数、注册入口/跟进、被否方向复核（带 finding 对象）、注入类型缺口、主机入口清单门禁、finding 利用派生。默认 false 保留给历史调用和既有 tracked 测试。
- **替代方案**：把默认值改成 true 并重写全部旧测试（会改变 legacy 语义且违反“不改 tracked tests”约束）；只迁移 planner 的 add_intent，工具/事件继续直插 legacy 节点（形成控制面看不见的第二套派单）；为每个调用点复制身份/去重逻辑（重复且易漂移）。
- **理由**：工具侧自动派单如果绕过控制面，就会没有 question 行、没有 action 单飞、没有 claim token，worker 的 guard/增量/world delta 对它失效。集中到 `publish(managed=True)` 后，所有派单共享同一身份、同一把锁、同一套活动审计。
- **风险/边界**：无具体 target/path 的通用工具摘要有唯一哈希 question，能被单飞但不会与语义相近的其它摘要合并；managed 身份计算异常会 fail-open 到 legacy payload（可见但不进控制面）；`payload_hint` 只放职责明确的字段，不把完整工具输出/secret 写入 payload。

### D54. 角色门禁只对“推断出的 api_tester”豁免；浏览器子资源也执行 scope

- **决定**：
  - `api_tester` 推断正则删除泛化的“表单/字段/请求体/初始密码/默认口令/校验位”，保留 API 专属信号（api/rest/json/form 边界、接口、probe_api/probe_format、content-type、mass assignment/批量赋值）；普通页面/JS 枚举不再被误判。
  - worker prepare 从 intent payload 的 `role`/`specialist`/`role_specialist` 设置 `role_explicit`；`finish_intent` 仅在 `role=='api_tester' and role_explicit is False` 时跳过 required-tool gate；`preferred_tool`、campaign/coverage/verifier/其它角色门禁不变；缺省 `role_explicit` 仍按保守的“门禁生效”处理。
  - 浏览器 bridge 的共享 context 安装 `route("**/*")`，把 adapter 的 `ScopePolicy.check_url` 作为 `url_guard`；HTTP/HTTPS 导航与子资源先过 guard，失败即 `route.abort()` 并记录 blocked（URL/原因/类型/次数）；data/blob/about/chrome 等内部 scheme 放行；blocked 请求不进入 exchanges/捕获/回放，每个唯一 URL 只写一条 activity。已有 context 在 adapter 复用时也会更新/安装 guard。
- **替代方案**：删除 api_tester 门禁或给所有角色豁免（会让角色工具形同虚设）；只改 prompt 提示模型自己用 probe_api（不可执行）；只检查主文档 URL（第三方 CDN/脚本/图片仍能外发请求）；把所有非主域请求一律拦截（会误伤同 scope 的静态资源）；在 route 回调里再跑完整异步 egress/审批（本轮未做，需专门设计）。
- **理由**：误判让大量普通发现意图必须调用 api_tester 专用工具才能 finish，推高成本和拒绝率；子资源 scope 是实际请求边界，仅检查 `goto` URL 不能阻止页面加载外部资源。角色语义应基于显式意图或真正的 API 信号，浏览器边界必须落在网络路由层。
- **风险/边界**：`context.route` 不拦截 WebSocket 握手，Service Worker 也可能绕过默认路由；同步 `ScopePolicy.check_url` 在异步 handler 内可能做 DNS 解析，造成短时阻塞；浏览器 route 未接完整异步 egress 审批，与 `http_request` 的审批流仍不完全等价；“校验位”等词现在更可能归到 source_auditor，属于既有触发器顺序；真实浏览器兼容性目前以 fake Playwright context + 真实 bridge 本地测试验证，需在长跑中继续观察。

### D55. `finding_state` 统一到 `finding:<id>`；回填/重建/恢复后联动复核问题

- **决定**：
  - `report_finding` 写 world_state 的 `finding_state` 时 subject 恒为 `finding:{fid}`，与 verifier/proof 写入共享同一实体；候选 authority 2 不能覆盖 verified authority 3 的值/状态/置信度/版本/引用。
  - `world_state_v2` 的 backfill、rebuild、reconcile（非 dry-run）完成后 best-effort 调用 `control_plane.reconcile_verify_questions`；用 recursion guard 和“写锁已持有则跳过”避免重入/死锁。`dry_run` 保持只读。
  - `finding_proof_restore.repair_database` 在恢复 finding 后调用同一 reconcile，并把恢复的 verified finding 投影回 world_state（authority 3，带 finding/proof 证据引用），防止旧的候选/反证行残留继续影响规划；结果新增 `verify_reconciled` 字段。
- **替代方案**：保留 endpoint 作为 finding_state subject（候选与验证写在不同实体，authority fence 失效、产生重复实体）；只在读取时合并两种 subject（写路径仍分裂）；允许候选覆盖 verified 以“取最新”（会洗掉已证明结论）；恢复时直接删掉 verify 问题（丢失审计）；只恢复 findings 表不修 world_state（热上下文仍显示旧候选）。
- **理由**：同一 finding 的候选/证明/失效必须落在同一实体上，authority 规则才有意义；重建或恢复绕过原始 `on_state_committed` 钩子时，verify 问题会永久 open；投影修复与问题回填要成对执行，否则恢复只修了一半状态。
- **风险/边界**：reconcile 依赖 `findings.verify_state` 或 world_state 值文本中的 `verified/`，非标准取值不会自动收；`world_state_replay` 的 CLI/直接调用仍可能绕过 v2 wrapper 联动；持有写锁时主动跳过（避免死锁，由正常路径补）；`repair_database` 新增返回键，若下游严格断言旧键集合需兼容；投影是幂等的，但旧反证事件仍留在事件流中供审计。

### D56. 调度看板（原“问题 / 尝试”）只读 API 与前端；claim token 只外发短前缀

- **决定**：
  - 新增 `GET /api/tasks/{task_id}/questions`，返回 questions、attempt_claims（联 intent 摘要/状态/worker/租约存活）、assistant `attempt_intents`（无 claim 的排队/终态/被取代尝试）、action_claims、action_waiters、object_locks 与计数；完整 `claim_token` 永不外发，只给 6 位 `claim_token_prefix`；旧库无控制面表时返回 200 + 空数组 + `available=false`。
  - 前端 TaskDetail 新增“调度”标签页（卡片标题“调度看板”）：顶部“这一页看什么”说明问题/尝试/租约锁的含义，7 个指标卡与分组标题统一为 5 字，问题标题最多两行（悬停显示全文）；保留计数卡、待解决/已解决筛选、问题 key/策略/max_parallel/解决引用、尝试/租约/token 前缀、动作等待者、对象写锁、排队与历史尝试；支持首次加载、手动刷新、8 秒兜底轮询、SSE/任务更新时间节流刷新、只读终态历史、空态/错误/重试/无障碍。
  - 生产静态导出 `web/out` 是仓库跟踪的部署产物，本次按 README 的“改 UI 后重新构建”流程重建并随代码提交；本地新增测试仍只放 `tests_local/`。
- **替代方案**：前端直接读 SQLite 或新增可变接口（绕过 API 边界与鉴权）；返回完整 token 方便复制（泄露可用 claim，违背 fencing）；把看板做成独立页面而不进入 TaskDetail（用户需要来回切换，看不到任务上下文）；继续使用“问题 / 尝试”这一抽象标题、不做用途说明（实测用户看不懂）；指标卡混用中英文和不同长度（“Action 租约”等）；只靠 SSE、不做轮询兜底（断线后状态停滞）；不重建 `web/out`（仓库源码有看板但 8787 实际部署仍是旧 UI）。
- **理由**：问题/claim 是调度真实状态，但此前前端只有 activity/SSE，用户无法判断“在等什么、谁占着、是否被取代”；只读投影 + 脱敏 token 能提供可解释性而不扩大写权限。“问题 / 尝试”对用户过于内部化，因此改名“调度”并用“信息缺口 / worker 执行 / 正常协调”三段说明降低理解门槛。部署实际挂载 `web/out`，构建产物不更新等于功能未交付。
- **风险/边界**：为保证响应体积，每问题最多返回 12 条无 claim 的尝试（计数给出全量）；默认 8 秒轮询有延迟，租约刚过期时前端可能短暂显示旧状态；attempt_cancel/superseded 判定基于 payload 标志与 intent 状态，极端历史数据可能归类为 inactive；`web/out` 的 JS 文件名带哈希，每次构建都会产生大 diff，但这是部署需要；已用真实 Chromium 打开运行中任务详情、点击“调度”并截图验证（用途说明、7 个统一 5 字指标卡、筛选、待解决/已解决分组与尝试/租约卡片均渲染），但未做逐按钮交互级别的完整人工 UI 验收。

### D57. 可交付边界：仓库不含任何测试文件、本地回归放 `tests_local/`、部署静态构建必须更新

- **决定**：
  - 按用户明确要求，当前 `main` 树中的测试文件全部删除：`git rm -r tests`（94 个文件，含测试、fixtures、测量脚本）与 `skills/api-recon/scripts/test_user_agent.py`；`.gitignore` 增加 `/tests/` 防止误加回。仓库不再随代码发布测试套件。
  - 删除前把 `tests/` 与 `test_user_agent.py` 归档到仓库外 `backups/tests_removed_20270102.zip`（约 1.8MB）；删除前最终全量 tracked 回归为 **732 passed**。本轮新增/调整的回归测试只保存在忽略的 `tests_local/`，当前 **165 passed**（最终统计见 D58）。
  - `docs/` 保持 ignored/untracked，设计决策只写根 `DESIGN_DECISIONS.md`；不修改历史提交，不做 force-push。当前树无测试文件，但历史提交对象中仍保留过去版本的测试内容，彻底清除需要另行授权重写历史。
  - `web/out/` 是 DEPLOY.md/README 指定的生产静态构建并被仓库跟踪，UI 变更必须重新生成并提交；其它构建目录（如 `.next`）不提交。
- **替代方案**：继续把测试放在 `tests/` 并跟踪（用户已明确拒绝并指向 GitHub 的 tests 树）；把 tests 移入 `tests_local` 但继续跟踪（违反“本地测试不入库”）；直接删除不留档（失去本地回归与审计能力）；只 `git rm --cached` 但保留目录且不 ignore（容易被下一次 `git add` 带回）；force-push 重写全部历史清除测试（未获授权，破坏协作与已发布提交）；只交源码不交 `web/out`（线上 8787 仍是旧页面）。
- **理由**：用户明确要求“测试文件全部从仓库删除”，且此前已要求新增测试只放本地；测试归档在仓库外既满足仓库清洁，也保留可恢复的本地回归资产。部署实际由 FastAPI 挂载 `web/out`，它属于发布产物而非普通缓存，必须和源码同步。
- **风险/边界**：仓库不再自带测试套件，后续 CI/贡献者无法直接复跑 732 项回归，只能使用外部归档或本地 `tests_local/`；`tests_local/` 不在 CI 中，依赖维护者本地显式运行；历史提交仍可通过 Git 历史访问旧测试，若要求“历史中也完全不存在”必须另行授权重写并 force-push；`web/out` 每次 UI 构建都会产生哈希文件名 diff，需要在发布评审中关注。

### D58. 真实长跑验收按用户决定提前中止：19 轮阶段结果与未完成项

- **决定**：
  - 在清空 `data/`（保留 `.qsight_bashrc`、旧库已归档仓库外）并重启新代码后，创建两项干净 assessment 任务：A `t_1a2d20e4e67`（`http://122.51.19.64:18080/`）、B `t_1a2d20e503a`（`*.shfuyi.com.cn`），均复用原目标/目标文本/成功条件，`max_workers=8`、全局 `QS_MAX_ROUNDS=20`。
  - 运行 33 分钟后（截至 2027-01-02 00:54 CST），用户明确要求“别验收了，继续后续”，于是两项任务通过控制面 `stop(user_stop)` 停止，没有继续等待终态验收；结果按“阶段验收”记录，不宣称完整终态通过。
  - 阶段结果：A **7 轮**（plan 4 / refill 3）、**7,577,725 tokens**、33 intents、47 fact 节点、4 条 finding（2 verified、1 merged、1 not_reproduced），5 个 goals 均为 proven；B **12 轮**（plan 8 / refill 4）、**9,860,900 tokens**、57 intents、100 fact 节点、1 条 candidate finding，5 个 goals 仍 open。合计 **19 轮 / 17,438,625 tokens**。停止后双方 `attempt_claims`/`action_claims`/`object_locks` 均归零。
  - 长跑观察：`unrecoverable` **0**、租约丢失日志 **0**、`wait_running` 决策 **0**、自动二路升级 **0**；A 出现 2 次 `needs_replan` 后恢复继续，无终态误停；动作重复合并共 5 次；暂停/恢复真实演练成功（B 第 4 轮暂停：attempts 4→0、action claims 4→0、object locks 3→0，19 条 operator_pause；恢复后 2 条 running + 4 条 open，无“任务租约丢失”）。`finish_intent` 拒绝：A preferred 6 / need_finding 6 / role 2 / need_finding_diff 1；B need_finding 17 / role 10 / preferred 5。
  - 角色门禁：本轮 `api_tester` 导致的 `role_tool_required` 为 **0**（上一轮为 11 次）；但推断出的 `browser_client`(6)、`oracle_engineer`(3)、`coverage_manager`(1)、`source_auditor`(2) 仍有合计 12 次 `role_tool_required`，与上一轮 14 次相比总量略降，但未清零；列为剩余风险。
  - 问题/调度看板真实运行验证：运行中任务详情可打开“调度”标签，页面用途说明、7 个统一 5 字指标卡、待解决/已解决分组、尝试/租约卡片正常渲染；API 仅返回 6 位 token 前缀，无完整 `claim_token`。
- **替代方案**：继续跑到两项任务自然终态（用户明确要求停止验收，继续消耗 token）；把 19 轮阶段结果写成“终态验收通过”（不诚实，B 仍有未解决 goal 与 10 个开放问题）；因未等到终态而回滚已实现的 8 项（没有证据表明新路径引入回归，且 732+165 项回归已通过）；重启更长任务来“凑”终态验收（继续烧预算，用户已否决）。
- **理由**：19 轮已覆盖零派发恢复、问题解决/动作合并、暂停/恢复、claim 清理、角色门禁、看板实时数据与 finding/world-state 联动等主要路径，且没有出现此前 t1 的 `unrecoverable` 或假租约丢失；用户决定不再等待终态以尽快交付后续改动，继续跑只会增加成本。
- **风险/边界**：本轮没有验证新代码下的终态收口/报告 finalized 路径，也没有等到自动二路升级与 `wait_running` 的真实触发；A 仍有 4 个开放问题、B 仍有 10 个开放问题和 1 条 candidate finding；A 的 UI 概览 facts 计数显示为 20（overview 只展示最近 20 条）而 DB 实际为 47，B 同理（100 vs 20），属于既有统计口径问题，不影响本轮改动但与“验收”数字不同；推断出的非 api_tester 角色仍会触发角色工具门禁，下一轮可评估“推断角色是否一律不硬门禁”或继续收窄角色触发词。

### D59. 调度看板分页；进展页看结果、调度页看执行明细

- **决定**：
  - 调度看板保留为任务详情的独立“调度”标签，新增**前端分组分页**（待解决/已解决各自分页，每页 5 条；上一页/下一页、页码与总数、首尾禁用、页码夹取与筛选/任务切换复位）；轮询刷新不重置当前页。API 仍返回一次快照，不改服务端分页协议。
  - 明确两页的职责：**进展页**（`SightOverview`）看目标/成果/验证漏斗/活跃结果的概览；**调度页**（`QuestionBoard`）看执行层的问题、尝试、租约、写锁与等待者。进展页“正在做什么”面板新增“执行明细 →”入口，直达调度标签；调度页帮助文案顶部说明两者区别。
- **替代方案**：把调度明细完全并入进展页（会让进展页变成很长的技术明细，且两页数据源/刷新频率不同）；删除调度页（失去排障/锁冲突/问题-尝试可见性）；先做服务端分页（需要同时改造 questions/attempt_claims/action_claims/object_locks/action_waiters 的过滤与计数协议，收益要到上千问题才明显）；保留一页到底不分页（问题一多页面过长，已被用户指出）。
- **理由**：用户明确要求调度看板分页，并质疑与进展页重叠；最稳妥的解决是保留两个层次、用入口和文案说明关系，同时在现有数据规模下用低风险的客户端分页立即改善可读性。
- **风险/边界**：客户端分页仍会一次拉取全量 questions/claims，问题数量上千或快照很大时需要升级为服务端分页；分页是按“待解决/已解决”分组独立翻页，不是跨组连续翻页，用户需要知道当前处于哪一组；`执行明细 →` 依赖 TaskDetail 传入的 `onOpenTab`；分页状态在数据刷新时保持，数据收缩时自动夹取到有效页。

### D60. 观测菜单下新增全局“漏洞”页，并在行内直接追问

- **决定**：
  - 侧栏“观测”组增加“漏洞”（`/vulns`，icon=bug）；页面聚合全部任务的非合并 finding（`GET /api/findings?limit=1000`），分页拉任务映射标题/状态/产出（`GET /api/tasks?limit=200&brief=1`，最多 5 页 / 1000 个任务）。
  - 页面提供统计卡（全部/严重+高危/已确认/涉及任务）、搜索、严重级/确认状态/处置状态/任务筛选、每页 10 条分页、加载/空/错误/刷新/15 秒可见自动刷新；默认按严重级→创建时间排序。
  - 每行显示任务标题与任务链接、严重级/复核/影响/处置/证书标签、端点与证据摘要；点击行打开证据抽屉，复用 `FindingDetail`；行内“追问”直接打开同一个抽屉的“追问 / 后续利用”tab，复用 `SidecarChat`（按 finding_id 隔离会话、带 taskId，只读/行动二次确认保持原语义）。
- **替代方案**：新增 `/api/vulns` 服务端分页接口（本轮先用现有 API 降低后端与迁移风险；上限提示清楚标出）；只在任务详情看漏洞（不能跨任务汇总，不符合用户“所有任务的漏洞都在里面”）；“追问”跳转 `/chat?task=...`（丢失 finding 上下文，会话不按 finding 隔离）；复制一套新的 finding 详情 UI（与现有证据/数据包/追问能力重复，维护成本高）。
- **理由**：用户希望在观测菜单有一个跨任务漏洞入口并能直接追问；现有 `GET /api/findings` 已能全库返回且 `SidecarChat` 已具备 finding 级会话能力，复用比再造一套链路安全、快且行为一致。
- **风险/边界**：全库漏洞聚合当前最多取最新 1000 条非合并 finding，超过时页面提示，不等同于无限历史；任务映射最多 1000 个任务，未映射时回退显示 task_id；15 秒自动刷新会重复拉取并附加 proof 摘要，findings 很多时有一定开销；页面把 `status=merged` 防御性过滤，历史脏数据的归并口径以 API 为准；追问仍沿用旁路会话的权限边界，行动模式需要用户二次确认；本轮只做了真实 Chromium 行内追问打开验证，没有做每条筛选组合的逐项人工回归。

### D61. 资产搜索引擎接入先方案后实现（待确认，不先写死代码）

- **决定**：
  - 针对 `*.xx.com` 的外部资产测绘需求，先交付方案文档 `docs/370-资产搜索引擎接入方案.md`（本地不入 Git），本轮不实现 provider 代码；方案为内置 FOFA / Hunter / 360 Quake（按用户说的 quark 先按 Quake 适配）adapter，配置化查询模板与手动 preview→scope 过滤→导入 `assets`/`task_assets`/资产图→audit/activity→唤醒 planner 的链路。
  - 默认不自动扩大 scope、不把关联域名/IP 自动入库、不让 worker 持有引擎密钥；凭据只写不读；第三方查询需操作员显式触发并提示会向外部发送目标根域；先手动触发，任务启动自动测绘需另行确认。
- **替代方案**：立即按 FOFA 单家硬编码实现（缺 Hunter/Quake，且套餐/查询字段未确认）；先做通用 REST provider 插件（范围过大、SSRF 与字段映射复杂）；直接把搜索结果全量写入资产表（越界资产污染任务，违反 scope）；跳过方案直接写代码（用户明确要求先给方案，且密钥/套餐/查询语法需确认）。
- **理由**：这是跨外部服务、凭据、scope 与资产导入的架构级改动；用户要求先看方案和前序未完成项，确认 provider 与触发方式后再落代码可以避免返工和越界风险。
- **风险/边界**：方案尚未实现，当前没有 FOFA/Hunter/Quake 密钥、没有套餐额度/查询字段验证；`quark` 可能不是 Quake，需用户确认；外部查询会把目标根域发给第三方，需要显式同意；导入后的 planner 联动、资产去重/来源合并、限流退避和审计需在实现阶段落地并以本地测试验证。

### D62. 工作区文件列表可拖拽拉宽，默认不再固定 230–280px

- **决定**：
  - 工作区使用 `minmax` 分栏：文件列表默认 38%（约 437px），预览占剩余空间；中间加入 14px 可拖拽分隔条（pointer capture，支持鼠标/触摸/笔）。
  - 宽度持久化到 `localStorage["qsight.workspace.listWidth"]`，恢复时只接受有限正数并夹取；双击/Enter 复位默认；键盘 Left/Right/Home/End 可调；分隔条 `role=separator` + `aria-valuenow/min/max`。
  - 窄屏（≤900px）回退单栏并隐藏分隔条；文件点击、目录进入、下载、预览和其他 tab 行为不变。
- **替代方案**：只把固定宽度从 280 调到 500（用户仍需可调）；点击弹出独立文件浏览器（丢上下文）；全局记忆但不持久化（刷新丢失）；用 CSS resize 属性（无法精确控制两栏与键盘可达性）。
- **理由**：文件名、路径和大小在 230–280px 内经常被截断，用户明确要求“可以拉宽调节”；可拖拽 + 持久化在不改变数据流的情况下直接解决。
- **风险/边界**：窄容器下 38% 可能触发最小 260px 与最大 `100%-320px` 夹取；存储值异常已夹取；分隔条依赖 pointer 事件，极老浏览器需退回键盘；本次用 headless Chrome 几何检查和真实页面拖拽验证（433px→613px，localStorage=613），未做触屏设备实测。

### D63. 流量页从 200 条改为服务端全量分页 + 完整请求/响应详情

- **决定**：
  - `/api/traffic` 增加 `total` / `has_more`；`limit` 上限从 500 提到 2000、默认仍 200；`offset` 下推到 SQL（`LIMIT/OFFSET`），并新增同 WHERE 口径的 `count_exchanges`；`q` 搜索扩展到 URL/路径/主机/方法/状态码/请求响应头/请求响应正文。
  - `/traffic` 页改用新的 `TrafficCenter`：每页 50 条服务端分页（首页/上一页/下一页/末页、总数、当前区间）、任务/主机/关键字筛选、15 秒自动刷新当前页且不重置页码、加载/错误/空态。
  - 点击行后按 id 拉 `/api/traffic/exchange` 的完整记录：请求/响应头（解析成表格）、完整请求/响应正文、状态/长度/任务/意图/时间、分区复制与生成 cURL；>20,000 字符显示大小提示和“显示全部”，不静默截断，复制始终是全文。
- **替代方案**：只把页面 limit 从 200 改 2000（仍会在 2000 处截断，且下载大 payload）；继续用 DataPage 本地分页（数据仍只加载一次、详情没有正文）；列表直接带正文（首屏 1.4MB 级卡顿）；只增加“加载更多”而不显示总数（用户不知道还有多少）。
- **理由**：DB 实际保留 277/153 条甚至更多，原来只显示 200 条是前端 limit 与 DataPage 的截断；详情里 `req_body/resp_body` 在 lite 行中不存在，导致原页面详情基本为空。服务端分页 + 按需取详情能同时解决“看不到全部”和“看不到细节”。
- **风险/边界**：DB 写入时仍限制请求体约 100k / 响应体约 200k / 头 8k 字符（记录上限，不是展示上限）；归档为 `sha1:` 的正文可在详情还原，但服务端 `q` 的 SQL `LIKE` 无法搜索归档正文；任务下拉最多拉 1000 个任务；timeout/大正文渲染依赖浏览器内存；隐藏 tab 或后台不刷新；本轮 12 项 traffic 测试 + 真实浏览器详情抽屉验证通过。

### D64. 调度分页重做为“筛选后单一列表 + 单一分页器”

- **决定**：
  - 取消按待解决/已解决分组的独立分页器和两个分组卡片；筛选（全部/待解决/已解决）产生一个扁平列表（全部时待解决在前、已解决在后），每页 10 条，底部只保留一个分页器（第 x / y 页、共 n 条、上一页/下一页、首尾禁用）。
  - 每张问题卡保留状态徽标（待解决/已解决）和左右色条；筛选/任务变化回到第 1 页，数据收缩时夹取有效页；轮询刷新不重置页码；空态与 7 个统计卡保留。
- **替代方案**：继续按分组各自分页（用户反馈“分页不对”：两个页码和列表总数不对应，容易误判）；后端只返回一页但把 claims/locks 也切页（协议改动大，且全局统计需要额外口径）；每页只显示待解决（失去历史排查）；无限滚动（难以定位、打印/分享不稳定）。
- **理由**：用户关心的是“全部问题按顺序分页浏览”，一个筛选结果一条分页才符合通用预期；在前端当前快照模式下，扁平切片即可纠正交互且不改变 API 兼容性。
- **风险/边界**：仍是客户端分页，底层一次拉取全量快照；问题上千或快照大时需要后续升级服务端分页；全部模式下待解决/已解决混排但按状态排序；本次 tsc 通过，真实页面显示“第 1 / 5 页 · 共 44 条”且单 pager；无独立 API 分页测试。

### D65. 资产测绘 P0 全链路：FOFA/Hunter/Quake Provider、wildcard scope 过滤、预览导入与配置 UI

- **决定**：
  - 新增 `asset_search_providers.py` / `asset_search.py` 与 `/api/asset-search/*` 路由：FOFA、Hunter、Quake 适配器；17 项本地 mocked HTTP 测试覆盖请求契约、规范化、scope 丢弃、去重、导入 provenance、429/超时、密钥脱敏等。
  - wildcard/根域/URL/IP/CIDR 从任务 scope 推导查询目标；默认模板 FOFA/Hunter `domain="xx.com"`、Quake `domain:"xx.com"`；可覆盖 query_template / raw_query。预览不写任何资产；导入时服务端**重新**做 `ScopePolicy.host_allowed` + URL host 校验，范围外只计数、绝不扩 scope。
  - 导入写 `assets`/`task_assets`/资产图，provenance `asset_search` + `asset_search_providers` 合并且不覆盖旧 meta；写 activity/audit 并 `wake_bus.notify`。`insert_assets` 新增可选 `merge_meta=True`（默认 false 保持旧调用行为）。
  - 设置组 `asset_search` 管理全局开关/默认 provider/限额/超时/限速/重试与 `fofa_key`、`fofa_email`、`hunter_api_key`、`quake_api_key`（secret 只写）；provider 配置走 `GET/PUT /api/asset-search/providers` 与测试端点，密钥永不回显；provider 基址限制为官方域名 HTTPS allowlist，`trust_env=False`、不跟随重定向。
  - 新增 `能力 → 测绘` 页面（provider 配置、测试连接、任务选择、查询预览、选择导入、run 历史）；任务详情新增可见“资产” tab，并在资产卡右上提供“外部测绘”入口复用 `AssetSearchPanel`（导入后刷新资产/计数）。
  - 真实 FOFA 验证：配置 key 后 test 返回 10 条 sample；`*.shfuyi.com.cn` 预览 `fetched=92/in_scope=91/dropped=0/duplicates=1`；导入 `imported=91/skipped=1`，任务资产 DB 从 166 增至 257（API 资产列表 1000 上限下可达全部）；响应、日志、DB 活动/审计均未出现 key 明文。
- **替代方案**：直接按 FOFA 单家硬编码（不满足 FOFA/Hunter/Quake 与自定义）；只做 provider 配置不接任务资产导入（无后续全域测试价值）；导入时信任客户端 in_scope（越界入库）；把结果直接写 finding/verified（把情报当结论，危险）；预览即写资产（无法先审查）；自动扩 scope（超出授权范围）；把 key 回显给前端便于复制（泄漏）。
- **理由**：用户要求把外部资产搜索引擎接入为 `*.xx.com` 的信息收集途径，并明确“全部落地 + 测试”；P0 先提供可审查的两步式预览/导入，保证不越界、不泄密、不污染证据。FOFA key 已真实可用，Hunter/Quake 暂无 key。
- **风险/边界**：Hunter/Quake 只有 mock 请求契约测试，未做真实调用；preview 不做 DNS/`check_url`（只做 host_allowed + URL host），候选资产的后续探测仍走原 scope/egress/rebinding 校验；outbound 为直连 HTTPS，暂不支持代理；preview 在请求内完成，慢 provider 可能耗时数十秒；P1 自动测绘 opt-in、来源优先级/planner 优先级和 P2 自定义 REST provider 未实现；设置的 `fofa_email` 经 provider PUT 会存入 DB 覆盖值（只写不读，但非 `.env` secret 语义）；公开 API 的 `configured` 布尔只表示有 key，不代表套餐/额度正常。

### D66. 长跑残留修复：推断角色一律免硬门禁、事实总数真实统计、replay 直调补 verify 对账

- **决定**：
  - `finish_intent` 的 required-tool gate 只在角色被**显式**指定时生效（`role_explicit is True`）；推断角色（`False`）一律跳过，但缺省字段的旧测试/fixture 仍按门禁生效；worker 的“结束前必须调用角色工具”提示同样只对显式/缺省角色显示。`preferred_tool` 门禁不变。
  - `Overview.node_stats["facts"]` 改为 `COUNT(*)` 非归档 fact 节点，不再使用 recent 列表长度（20）；任务详情的事实计数与 DB 对齐，任务列表口径保持。
  - `world_state_replay.rebuild_world_state_from_events` 与真实 `reconcile_world_state_events(dry_run=False)` 在释放状态锁后调用 `control_plane.reconcile_verify_questions`（经 best-effort/reentrancy helper）；dry-run 保持只读；CLI `--apply` 通过调用这些函数生效。
- **替代方案**：为每个误判角色逐个加豁免（browser_client/oracle_engineer/coverage_manager/source_auditor 会继续漏）；给所有角色豁免（显式角色也失去工具约束）；facts 仍显示截断列表长度（UI 与 DB 不一致）；只修 v2 wrapper 不修 replay 直调/CLI（直接回放仍留 open verify 问题）；在持写锁时同步 reconcile（死锁）。
- **理由**：长跑中非 api_tester 推断角色仍有 12 次 role_tool_required；角色推断是启发式，不应成为硬阻断。事实计数与回放对账是用户明确指出的前序残留，且改动局部、可测试。
- **风险/边界**：推断角色仍可被 preferred_tool、增量/收口/role_handoff 等其它门禁拦住；`role_explicit` 只识别 payload 的 role/specialist/role_specialist，technique 推断仍视为 inferred；overview 排除 archived facts 而 task_counts_map 未排除（历史归档数据可能列表/详情差）；replay 若在调用方已持 `_write_lock` 时会跳过 repair 由后续正常路径补；本轮本地新增 18 项 quick hardening 测试，完整本地 212 项通过。

### D67. 审批中心增加操作员安全授权管理（UI），agent 端只读/申请工具仍未做

- **决定**：
  - `/approvals` 增加“安全授权”tab：任务选择、安全围栏状态摘要（已阻断 / 有效授权 / 写入窗口 / 最近事件）、有效授权列表（范围/配额/TTL/对象 ID/备注）与撤销；新建授权表单覆盖 `tool/action/target/method/object_ids/max_actions/ttl_s/allow_mass/note`，提交前展示范围/配额/过期/`allow_mass` 警告和将发送的 JSON，需二次确认才 POST；`granted_by` 固定为 `operator`。
  - 提供从“最近阻断事件”的 `approval` JSON 一键填入表单；通配 `*`、`allow_mass`、空 `object_ids` 给出明确风险提示；撤销为两步确认，已消费配额不回滚；保留原待审批/最近放行流程。
  - 本轮**未实现** worker/agent 侧的 grant 查询/申请工具，仍由操作员页面独占授权；相关后端接口沿用既有 `safety_fence` 与 `/api/tasks/{id}/safety/*`，不新增自动审批路径。
- **替代方案**：让 agent 自助申请/自动生成 grant（会绕过“仅操作员显式授予”的安全边界）；继续只暴露 API/DB 没有页面（用户明确指出审批 UI 缺失）；把 `allow_mass` 默认勾选（危险）；仅显示原始 safety JSON（难以操作）；为审批新增一套独立 API（重复后端能力）。
- **理由**：安全围栏的默认拒绝已经生效，但操作员缺少直观的 scoped grant 入口；把已有 API 做成带确认和风险提示的 UI，可以在不降低安全门槛的前提下让合法的高危验证继续推进。
- **风险/边界**：UI 只做客户端校验，最终仍由服务端 `grant_approval` 校验范围/配额；`object_ids` 在 `allow_mass=false` 时是警告而非硬性必填（某些 bash hash 场景合法为空）；任务列表最多 200 条；`granted_by` 固定 operator 因 `/api/me` 仍是占位；未做真实浏览器点击级完整回归（tsc + 结构/页面加载验证），且 agent 端 grant 工具仍缺失，属于下一轮。

### D68. 资产测绘改为“任务运行期工具”，撤掉独立页面与手动预览导入

- **决定**：
  - 按用户反馈，资产测绘不再作为独立 `/asset-search` 页面和导航入口；删除 `AssetSearchCenter` / `AssetSearchPanel` 与任务详情资产 tab 的“外部测绘”手动面板。Provider 凭据与全局参数留在设置组 `asset_search`（只写密钥），底层 `/api/asset-search/*` 的 preview/import 端点保留作为服务/管理接口，但不再作为主要用户路径。
  - 新增 worker 工具 `asset_search`（`qsight/core/tools.py` + `tool_schemas.AssetSearchArgs`）：任务运行时由 planner/worker 选择调用；服务入口 `asset_search.collect_assets` 一步完成检索 → 过滤（仅保留 `in_scope=true` 且非 dropped 的条目；范围外/无效丢弃）→ 自动导入（含已存在资产的 provenance 合并）→ 写资产表/资产图/activity/audit/wake_bus。`asset_search` 只返回摘要，不向用户索要手工勾选。
  - 工具注册：`agents.T_WORKER` 白名单 + `TOOL_HINTS`（资产测绘/测绘/fofa/hunter/quake/子域/根域/全域/信息收集等）+ `_HINT_ONLY_TOOLS`；`roles.tools_for` 给 coverage_manager / chain_owner；`role_policy.COMMON_SAFE_TOOLS` 允许。`planner_context.assets_and_creds` 对根域/通配符且尚未执行过 asset_search 的任务注入一条可派单提示，建议先派“资产测绘：用 asset_search…”，直到 `tool_runs` 出现 asset_search 后消失。
  - 用户可见结果：资产表（任务详情“资产”tab，使用 `/api/assets?limit=1000` 全量视图，而非 summary 的 200 条截断）出现新增 host/root_domain/service；资产图与 provenance 同步；后续轮次继续全域测试。真实 FOFA 测试见 D65；本轮另直接构建 worker 工具并实际调用 `asset_search(providers=['fofa'], max_results=5)`，成功返回“获取 5 条、重复 5 条合并”的摘要（此任务 B 之前已导入 91 条），证明工具接线可执行。
- **替代方案**：保留独立页面 + 手动预览（用户明确否定，认为不是“任务运行选择”）；让任务启动时无条件自动查外部引擎（未经任务内选择、且第三方外发需要显式触发）；只加 planner 提示不注册真实工具（不可执行）；worker 工具自动把范围外/重复资产也写库（污染资产/越界）；在 tool 内只返回 preview 让 worker 再手工调用 import（多一步，不符合用户“其余计入资产”）。
- **理由**：用户要的是“任务运行时可调用的工具”，测绘完成后自动过滤无效资产并入库继续测试；独立页面和手动勾选是错误的产品形态。一步式 `collect_assets` 保留安全过滤（scope 重校验、去重、provenance 合并、审计），同时把动作放回任务执行流。
- **风险/边界**：是否调用由模型决定；已用真实任务验证：planner 首轮生成“资产测绘：用 asset_search 收集 *.shfuyi.com.cn 根域资产并入库”意图，修复 stale payload lease 后 worker 调用 asset_search，FOFA 检索 92 条、范围外丢弃 0、重复 1、自动导入 91 条并写 fact #305，随后继续全域测试（任务资产最终 199 后人工停止）；但不同模型/目标下是否总会选择仍需观察。Hunter/Quake 仍只有 mock 测试；`asset_search` 把有效资产写入本地资产表，不直接产生 verified finding，后续仍需常规验证；provider 配置 UI 退化为设置组 + 管理 API，暂未在设置页提供 provider 级查询模板编辑；`web/lib/types.ts` 中仍有旧的资产测绘类型未清理（仅类型、不影响构建）；全量本地回归 **216 passed**，`tsc` 与 `next build` 通过，`web/out` 已重建并移除 `/asset-search` 路由。

### D69. 前序遗留项集中落地：统计口径、canary/grant、矩阵预检、报告同步、Goal 统一、证据灰度与治理

- **决定**：
  - **统计口径**：`task_counts_map` 的 facts 排除 `state='archived'`，与 `overview.node_stats["facts"]` 使用同一口径。
  - **finding_repair 参数化**：新增 `--merge TASK:DUP:CANON`、`--low-only-task`、`--gate-review-task`；任一显式选择参数即替换内置历史默认清单，`--defaults` 可显式追加默认；dry-run/apply 都记录本次 selection。
  - **Canary 显式登记表**：任务级 `safety_canaries`（`list/register/unregister_canary` + API + 审批中心 UI）；`safety_canary_mode=prefer|strict`。`prefer` 仍兼容旧命名/注册来源启发式，`strict` 只认显式登记；未登记真实账号不得因名字含 canary 被放行。
  - **agent 端授权查询/申请**：新增 worker 工具 `safety_status`（只读状态）与 `request_safety_grant`（只登记 pending 申请，去重、不创建 grant）；审批中心“安全授权”tab 新增待审批申请卡片（批准/拒绝）与 canary 登记卡片；`POST /api/tasks/{id}/safety/requests/{rid}/approve|deny` 是唯一批准路径，仍由操作员显式触发。
  - **probe_matrix 逐请求 preflight**：外层“纯可逆写矩阵按只读 oracle 放行”后，`probe_matrix` 对每个真实渲染出的 method/url/body 再走 `safety_fence.preflight("http_request")`；被拦变体不执行并标记“已拦”，不计入离群判断。`campaign_v2_batch(authz)` 的嵌套 matrix 也复用该 child gate。`probe_matrix` 仍在真正出网前记录/消费写预算、凭据 canary 与破坏性审批。
  - **证据强门禁灰度**：新增 `proof_gate_shadow`；开启时 `require_proof_cert` / `evidence_snapshot_required` / `strict_goal_evidence` 仍执行检查并在 `activity` 记录（按原因去重），但失败不阻断 `assessment_completion_gate` / `evidence_for`；基础 `verified+proof` 谓词与负向态判断不变，不会把未验证候选当通过。
  - **Goal 读模型统一**：`GET /api/tasks/{id}/goals` 改为统一读模型：持久 Goal + planner `exploration_nodes(kind='goal')`，每行带 `source`/`source_id`，同时返回 `persistent` / `task_goals` / `sources`；写入源仍各自独立，不引入第二调度器。任务目标条与 ForceGraph 使用统一列表。
  - **报告 / claims / fact_state 全量同步**：新增 `qsight.core.finding_sync`（dry-run/apply CLI）：以 findings 行为主状态，清理负向 finding 的旧正向 report；为每条 finding 补/更正 claim（proof-backed verified→verified、负向→refuted、其余→candidate，更正走 `claims.correct` 追加）；同步 `fact_state(finding_state)` 到 active/refuted 并经 `fact_state.ingest` 投影世界状态。幂等；`--apply` 前 SQLite online backup。
  - **验证语义重验规则**：`finding_reconcile.semantic_reverification` 对已 verified 但语义证据不足的行输出只读复验队列：proof_level/quotes 不足、`proof_basis` 为空/静态分析/机械复盘、链式影响声明缺非空 `chain_steps` ProofObject；不自动降级，必须独立复验后再改状态。
  - **记忆 / skills 治理**：`Store.add_knowledge` 成为统一治理写入点：默认先过 `memory_governance.authorize_write`（`rag_verified_only` 开时旧绕过入口一并被拦），写入后记录 provenance；`rag.ingest` 传 `governed=True` 避免重复。37 个存量技能已 bootstrap `.qsight-skill.json` sidecar，audit 37/37 ok。
  - **pull-drain 屏障**：新增 `pull_drain_barrier_free`（默认关，需同时 `pull_drain_enabled=true`）：fanout 每轮只发一条 work 分支，其余 open 意图由 work 内部 `_pull_drain_extra` 续领；在该模式下 `work→collect` 不再等待并行兄弟分支，但每轮只有一个 work 分支（并发退化），是显式实验开关而非默认调度替换。
  - **角色/工具硬边界旧通道（灰度）**：`tools_approval._ask` 新增 `approval_wait_operator`（默认关）：开启后旧自动放行通道改为真实等待操作员在审批中心决定，超时 fail-closed 拒绝；默认关保持旧语义。`campaign_v2_batch` 的嵌套 authz matrix 已接入逐请求预检。
  - **多主机 / 长程 shadow**：复核 D36 已实现（`multi_host_campaign` 只读聚合、`longhorizon_shadow` 只观察/不接管调度），本轮不将其改造成第二调度源。
- **替代方案**：直接把所有安全/证据开关默认拉满（会误伤存量任务与无人值守流程）；为 pull-drain 直接删掉所有 Send 并发（未经真实长跑验证，回滚成本高）；只在前端翻译术语或只补文档；把 claims 当第二事实源反向改 findings；让 agent 自动创建 grant（违反“仅操作员授予”）；只修 `rag.ingest` 不修 `Store.add_knowledge`（API/tools/reports 仍绕过）。
- **理由**：把审计中仍可局部闭环的项做成可验证的增量：显式登记/审批保留人类边界，矩阵预检把配额落到真实请求，报告/claims/fact_state 同步与语义复验队列解决历史残留，Goal 统一先统一读模型而不引入第二写者；对需要真实长跑/并发调度验证的屏障与旧通道采用默认关的灰度开关。
- **风险/边界**：
  - `pull_drain_barrier_free` 只验证了 fanout 纯函数与既有 15 项本地回归，**未做真实长跑验证**；开启后单轮并发退化为 1，且剩余计划意图仍依赖 `pull_drain_max`（默认 2）逐轮消化；默认仍关闭。完整的“多分支并发 + 无 fan-in 屏障”外部调度器仍是后续架构项。
  - `approval_wait_operator` 仅覆盖 `tools_approval._ask` 旧通道；chat/旧 manager、sidecar oast/propose、`probe_many` 内嵌请求、`compare_with` 第二 URL 的硬边界仍未全部收编；`tool_guard` 的 shadow/advisory 默认策略未改。默认关时旧自动放行语义仍在。
  - `proof_gate_shadow` 只改变“是否阻断”，不改变基础 `verified+proof` 谓词；开启期间不应把 shadow 记录当作“已通过强门禁”；切换 enforce 前需核对 activity 中灰度记录。
  - `finding_sync` 会把所有 active finding 写成 claim（包括 candidate），与过去“claims 只记录反证”不同；若未来 claims 只作为更正层而非全量账本，需要调整 projection 规则。`semantic_reverification` 是启发式规则，不自动改状态。
  - canary strict 模式下必须预先登记自建对象，否则凭据变更一律审批；`safety_status`/`request_safety_grant` 已挂到 worker 核心工具与 COMMON_SAFE_TOOLS，但模型是否主动调用取决于提示词。
  - 新设置已进入 `config_schema`（安全/前沿组），但未对每个新开关做真实 UI 点击回归；审批中心新增卡片通过 `tsc`、`next build` 与实时 API smoke。
  - 全量本地回归 **231 passed**（其中新增 15 项 `tests_local/test_backlog_landing.py`，不入 Git）；`tsc --noEmit`、`next build` 通过；实时 API 验证 `safety` 新字段、canary 增删、统一 goals 返回（persistent 1 + task_goal 5）。多主机/长程仍按 D36 既有边界，未新增调度接管。

### D70. 挖洞能力强化：IDOR/SSTI 专用验证、参数挖掘与「找到→验证」路由

- **决定**：
  - **`verify_idor`（IDOR/BOLA 身份×对象验证）**：新增 `Verifiers.verify_idor` 与工具 schema。输入对象 URL、受害凭据、攻击凭据（0=匿名）、受害对象唯一标记 `expect_contains`、负向对照 `control_url`。要求受害身份与攻击身份是**不同凭据/不同用户名且各自解析出认证头**；受害/攻击响应都含唯一标记，而匿名或 `control_url` 不含该标记才判 reproduced；拒绝同一凭据/同一账号、共用认证头、无会话头、非 GET 却无 `control_url` 等误判路径。记录受害/攻击/负控 exchange，经统一 bridge 升级 finding；写方法按“双身份两次写”计对象配额并归入 `_OBJECT_QUOTA_TOOLS`，不会变成只读旁路。
  - **`verify_ssti`（模板求值验证）**：同一模板位点分别注入 `baseline_value` 与表达式 `payload`，各重复 `repeat` 次；要求 payload 响应稳定包含唯一 `expect_contains`，baseline 不包含；拒绝 baseline 也命中、payload 不稳定、或 payload 与 baseline 完全相同（疑似回显）的情形。记录 baseline/payload exchanges 并经 bridge 升级；写方法按正/负重复次数计入批量对象配额。
  - **`mine_params` 参数挖掘**：从真实入口页/同源 JS/表单提取 `form name`、URL 查询键、JS 请求体对象字段（`data/params/body/query/payload/...`、`JSON.stringify({...})`、`URLSearchParams`）与高信号 JS 字段名；写入 `task_memo.param_candidates` 与 endpoint book 的 `candidate_params`，由 `endpoints.summary` 和 planner `param_space` 展示。`harvest_frontend` 自动顺带挖掘并落候选（不需要额外一步）；工具本身只做只读侦察，不发爆破请求。
  - **候选→专用验证器路由**：`planner_context.verification_routing` 对未 verified 的 high/critical finding 按机制词路由到 `verify_idor` / `verify_ssti` / `verify_sqli` / `verify_ssrf` / `verify_takeover|session` / `verify_business` / `verify_http`，并明确传 `finding_id`；接入 planner 上下文，避免“发现了却停在 candidate”。
  - **能力面与路由同步**：新工具进 `toolkit.SPECS`、`agents.T_WORKER`、`TOOL_HINTS`、`roles`（verifier/exploit_builder/coverage_manager/api_tester）、`role_specialists`、`web_capability_pack`（access_control/ssti 阶段与 KNOWN_TOOLS）、`recipe_registry`（新增 verify-idor/verify-ssti oracle，清单内相应 gap 清除）、`tool_guard._HTTP_TOOLS` 与 safety fence 分类。`recipe_registry validate` 与 `web_capability_pack.validate` 均通过。
- **替代方案**：只用 `probe_matrix`/`verify_http` 手工拼接越权证据（无专用 verifier，证据字段/正负对照/写回口径不统一）；把 IDOR 简化成“状态码不同”（会误判 200 页面/公开数据）；SSTI 只看回显或报错（会把反射当注入）；让 planner 自己从 JS 里猜参数名（噪声大且不可复用）；直接做自动利用/自动批量写入（越过授权边界且证据不可控）。
- **理由**：IDOR/BOLA 与 SSTI 是 Web/API 评估中最常见、也最容易误判的高价值类型；把“对象专属标记 + 不同真实身份 + 负向对照”和“表达式求值标记 + baseline 对照”做成确定性 verifier，才能让挖洞从“发现候选”稳定走到“可回放、可写回、可复核”的结论。参数挖掘补上“有端点但不知道参数位”的缺口，`verification_routing` 则把发现和专用验证器接上。
- **风险/边界**：
  - 本轮新增的 9 项测试（`tests_local/test_discovery_upgrade.py`，不入 Git）用 mock HTTP 验证了正/负/回显/重复/身份头守卫/安全分类与注册；**未在真实外部目标上重新跑 IDOR/SSTI 实网验证**。`verify_idor` 要求受害对象有唯一可验证标记和两个真实不同身份；匿名越权需显式 `attacker_credential_id=0` 且提供 `control_url`。`verify_ssti` 只证明“模板求值”这一层，不自动证明文件读取/命令执行；需要 worker 先用 `template_probe` 提供正确引擎/载荷。
  - 仍无专用 `verify_xss` / `verify_upload` / `verify_graphql` / `verify_oauth` / `verify_jwt` / `verify_rce` verifier；这些仍复用 `verify_http`/`verify_session`/浏览器/OAST/`verify_finding`，属于下一步。
  - 新工具沿用原有 proof gate、canary、安全围栏与操作员审批；`verify_idor`/`verify_ssti` 的写方法按多对象/批量计额，可能需要 scoped grant/审批，这是有意的安全边界而非回归。
  - 全量本地回归 **240 passed**（231 + 9）；`recipe_registry validate`、`web_capability_pack validate` 通过；本轮未改前端，`web/out` 未变。按 D1/D20 口径，不能仅凭新增 verifier 宣称“渗透测试最强 agent”；还需公开/盲测基准、真实靶场与误报率数据支撑。本轮目标是把可验证的挖洞硬能力补齐并保留安全边界，而不是做营销性结论。

### D71. 挖洞发动机：攻击面测试矩阵 + 自动差分探测 + 命中后利用链

- **决定**：
  - 新增 `qsight.core.vuln_matrix` 与 worker 工具 **`vuln_matrix`**（`mode=plan|run`）：从 endpoint book、最近 exchange、参数候选（`mine_params`/`harvest_frontend`）与已登记会话凭据生成 ``端点 × 参数 × 漏洞类 × 身份`` 矩阵；漏洞类覆盖 SQLi、XSS、SSTI、SSRF、命令注入、文件读取、IDOR、业务逻辑。每行带 `priority` 与可解释 `reasons`；排序因子包括类先验、参数命中（查询/模板/URL/对象 ID/文件/业务字段）、参数是否由真实页面/JS 挖出但未测、端点调用次数、身份要求、历史命中/失败、已有 finding 覆盖。
  - `run` 模式按类多样化选择最高优行（默认 8 行），执行后写入 `task_memo.vuln_matrix.history`，下一次排序会降低重复行权重。`mode=plan` 只返回矩阵与排序，不发网络请求。
  - **自动差分探测**：
    - SQLi/XSS/SSTI/命令注入/文件读取/业务逻辑复用 `scan_param`（`kind=sqli/xss/ssti/cmdi/traversal/business`）。`scan_param` 新增 `credential_id`（按身份注入会话头）、`child_preflight`（**每个内部请求**逐条走 `safety_fence.preflight`，被拦返回 blocked 而非继续发送）和 `business` 载荷族（金额/库存/角色/优惠券字段的负数/零/越权值；基线被拒而篡改值被接受时产出 `business_param_accepted` 候选信号）。`http_scan` 默认不自动加 business 载荷，保持旧行为。
    - **IDOR**：GET/HEAD 行用两个以上真实身份访问同一对象 URL，比较成功响应正文哈希；两个已认证身份读到相同正文 → `idor_shared_object`，匿名与已认证读到相同正文 → `idor_anonymous_object`；写方法/路径对象 ID 行如实标 `deferred_write/deferred`，不假装自动完成。行内的多身份对照仍由矩阵记录，最终必须走 `verify_idor` 确认对象标记。
    - **SSRF**：用 OAST service 创建令牌，把回连 URL 注入参数；等待回连查询，命中产出 `ssrf_oast`；OAST 不可用时标 `deferred_no_oast`（不编造带内结论）。SSRF 的内部请求也走 `child_preflight`。
    - 信号只是候选：`scan_param` 的 SSTI 检测新增 baseline 也含 49 时不再命中，减少“页面常量 49”误报；XSS 仅检测未转义 HTML 反射，IDOR/业务参数均为启发式候选。
  - **利用链升级**：命中后按类生成下一步链（SQLi→提取数据/凭据→重置/登录→管理后台；SSRF→回连/内网/metadata→凭据；SSTI/命令注入→读文件/执行；文件读取/upload→凭据→上传/webshell→RCE；IDOR→多身份对象标记→扩大数据/权限影响；XSS→浏览器执行/管理后台；业务逻辑→最小序列/并发/回读不变量）。可选自动写 `origin='auto_candidate'` finding（**medium 封顶**，默认每轮最多 4 条、每任务自动候选上限 16）并通过 `blackboard.publish` 投递高优 follow-up intent（默认每轮最多 3 条、每类 1 条），让 planner/worker 继续打，不把单点信号当成果。
  - **接入**：`vuln_matrix` 进 `agents.T_WORKER`/`TOOL_HINTS`、roles（coverage_manager/exploit_builder/api_tester）、role_specialists、`web_capability_pack.KNOWN_TOOLS`、`tool_guard._HTTP_TOOLS`；planner 的 `param_space` 明确提示可调用 `vuln_matrix(mode="run")`；`harvest_frontend`/`mine_params` 记录 `param_base_url` 供矩阵构造 URL。
- **替代方案**：只让 planner 自由选择工具、靠模型逐个参数手打（重复/漏测且没有系统排序）；把 `http_scan` 自动加 business 载荷（会改变旧工具行为且可能在无矩阵上下文下发送业务写探针）；IDOR 用相邻 id 差异当结论（正常多对象应用也会不同）；SSRF 没有 OAST 就凭响应差异下结论；命中直接写 high/critical verified finding（违反证据门槛）；每条命中都无限投递 follow-up（会刷爆意图队列）。
- **理由**：上一轮补的是“验证收口”，本轮补的是“发现发动机”：先用真实页面/JS 参数与已观察端点构造可排序矩阵，再用确定性差分探测把高优候选打成信号，最后用专用链把信号推向影响/数据。矩阵与候选只做线索，不越过 proof gate；安全边界通过逐请求 preflight 保留。
- **风险/边界**：
  - 自动探测目前对 **GET/HEAD** 覆盖最完整；写方法（POST/PUT/PATCH/DELETE）仍会生成矩阵行并可由 `scan_param` 发起，但每个内部请求必须通过安全围栏；被拦行如实 blocked，不自动审批。IDOR 写方法/路径对象 ID 尚未自动执行，需 `probe_matrix`/`verify_idor` 或操作员授权。
  - `business` 探测是参数篡改启发式，不等价于完整业务状态机/并发不变量验证；仍需 `business_flow`/`verify_business`。XSS 只检测反射，不覆盖 DOM/存储型；SSRF 依赖 OAST 可用；IDOR 的“同正文”信号可能来自公开数据，需 `verify_idor` 用对象标记确认。
  - 自动候选上限（4/run、16/task）与链 follow-up 上限（3/run、1/class）是降噪策略，可能在高产任务中丢掉部分候选；矩阵行数也受端点/参数上限约束。矩阵为空时需要先有真实流量/端点/参数；纯静态/新任务应先 harvest/mine_params。
  - 仍未跑真实外部靶场或公开基准；9 项新增回归（`tests_local/test_vuln_matrix.py`，不入 Git）用 mock HTTP/OAST 验证矩阵、差分、IDOR/SSRF、业务篡改、逐请求 blocked、自动候选与链投递。全量本地回归 **249 passed**；`recipe_registry validate`/`web_capability_pack validate` 通过；本轮未改前端，`web/out` 未变。对“最强”仍不作营销性断言。

### D72. 自主智能内核 v1：分级自治、AI 决策简报、策略记忆与自治计分卡

- **决定**：
  - **分级自治（任务级）**：新增 `qsight.core.autonomy` 与 `/api/tasks/{id}/autonomy`。模式 `observe | guarded | bounded | delegated`：
    - `observe`：安全围栏拒绝任何状态变更（含可逆写），只读侦察/取证；`safety_fence.preflight` 在写判定前直接 deny（`autonomy_observe_only`），`safety.status` 返回 `autonomy_mode`；
    - `guarded`（默认）：保持既有安全语义；不允许配置 standing grants；
    - `bounded` / `delegated`：操作员可配置 **standing grants**（明确 tool/action/target/object_ids，禁止 `*` 通配；bounded 单条 ≤20 动作/≤3600s，delegated ≤200 动作/≤86400s；`allow_mass` 必须列 object_ids）。`set_profile` 通过既有 `safety_fence.grant_approval` 创建 scoped grant，切回 guarded/observe 自动撤销本配置创建的 autonomy grant，手动 grant 不受影响。**不会自动授予破坏性动作**：grant 仍来自操作员显式配置，且不可逆/批量始终受围栏与配额约束。
    - 审批中心“安全授权”tab 增加自治级别卡片：模式切换、当前 standing grants / 人工介入 / 自动决策 / 已验证 finding / 策略记忆 / 自治链计数；standing grants 的细粒度配置走 API（UI 只切模式，避免在未校验 scope 的情况下误配）。
  - **AI 主导决策简报**：`autonomy.strategy_brief` 注入 planner（`autonomy_brief_enabled`，默认开）：当前自治级别与边界、当前 exploit_builder 主线的 `next_action`、已验证/未验证高危计数、行动前自检（在验证哪条假设、预期观测/失败判据、最便宜的下一步、失败换什么变量）与行动后自检；模型据此自主选择策略，系统继续负责约束、预算、证据与回放。
  - **策略记忆**：新增 `qsight.core.strategy_memory`。任务终态时从 **verified + proof_level>=3 + evidence_quotes 非空** 的任务蒸馏 `knowledge(kind='strategy')`：漏洞类、真实成功动作序列（`successful_episodes`）、通用利用路线、证据边界；不写入目标专属 payload/秘密。planner 的 `render_advice` 按当前任务目标/finding 的漏洞类与关键词召回最多 2–3 条历史策略，明确标注“历史打法不是当前事实”。benchmark/eval 任务（category=benchmark/eval/tsecbench 等）闭卷：不写入、不召回。落库走统一 `Store.add_knowledge`，受 memory governance 约束。
  - **自治计分卡**：`autonomy.scorecard` / `GET /api/tasks/{id}/autonomy` 返回 `autonomy_ratio`（auto vs human decisions）、人工介入、自动决策、safety approved/canary/blocked、active/standing grants、自治链 follow-up、策略记忆数、verified_proof/impact_proven；供操作员观察“自主率与安全边界”的平衡。
- **替代方案**：直接默认放开审批追求“自主”（会把破坏性动作暴露给模型，违背安全边界）；只写一篇愿景不落控制面（无法灰度）；让 standing grants 支持通配 tool/action/target（会成为事实上的无限授权）；把策略记忆从所有任务/未验证猜测写入（会把偶然成功或假阳性扩散）；让 planner 直接读取全量历史目标数据（泄露/上下文膨胀）；只改 prompt 不做可观察指标（无法判断自主是否真的提升）。
- **理由**：上一轮分析指出 QSight 的瓶颈是“决策闭环 + 自治边界 + 学习评测”。本轮把三件事变成可运行的控制面：模型拿到统一决策输入与策略记忆，自治级别可操作员显式配置，安全围栏对 observe 强制只读，计分卡可观测；同时保持“模型主导判断、系统主导约束”的边界。
- **风险/边界**：
  - `bounded`/`delegated` 的实际自治范围取决于操作员配置的 standing grants；UI 目前只切模式，细粒度 grants 需 API/运维脚本；未自动生成“高风险类别的安全策略”。`delegated` 也禁止通配且不能绕过不可逆/批量绝对上限。
  - `strategy_brief` 是**确定性决策输入**，不是独立的 LLM 自我批评；它把当前主线、自治边界、自检问题交给 planner，是否遵循仍取决于模型。策略记忆召回是类/关键词启发式，非语义向量检索；只记录 verified+proof 成功任务，失败/否定策略暂未写入（避免把未证实教训扩散）。
  - observe 模式会阻断所有状态变更（包括原本自动放行的可逆写），这是有意的只读档；切回 guarded 后恢复。自治 grant 与手动 grant 的撤销边界按 note 前缀 `autonomy:` 区分；若旧数据/外部脚本手写相同前缀需注意。
  - 全量本地回归 **254 passed**（新增 5 项 `tests_local/test_autonomy_kernel.py`，不入 Git）；`tsc --noEmit`、`next build` 通过；`web/out` 已重建；实时 API 验证 `GET/POST /api/tasks/{id}/autonomy`、`safety.autonomy_mode`、审批页 200 与新 UI chunk。仍未跑公开/盲测基准，也不能据此宣称“最强”；“全部落地”在本轮落地的是自治内核 v1，而非完整的在线策略学习/外部调度器/全自主长程闭环。

### D73. 自治内核 v2：standing grants 完整 UI、结果加权策略记忆（含失败/否定）与独立 LLM Critic

- **决定**：
  - **Standing grants 完整表单（审批中心）**：在安全授权 tab 的自治卡片内增加完整编辑器：
    - 字段 `tool / action / target / method / object_ids / max_actions / ttl_s / allow_mass / note`；列表展示每条的额度/TTL/对象/备注；支持新增、编辑、移除（保存即 `POST /api/tasks/{id}/autonomy`）。
    - 前端校验与核心 `_clean_grant` 对齐：tool/action/target 非空且禁用 `*`；object_ids 去重 ≤60；max_actions 1–200；ttl 1–86400；bounded 单条 ≤20 动作/≤3600s；allow_mass 必填 object_ids；最多 10 条。
    - 只有 bounded/delegated 展示表单；切 observe/guarded 时发送 `standing_grants: []`，服务端撤销 autonomy grant；bounded↔delegated 保留清单并重建；服务端仍是最终校验/授权边界。保存会重建本任务所有 autonomy grant（已消耗额度/计时重置），手动单次 grant 不受影响。
    - 计分卡增加策略记忆成功/失败计数（`strategy_positive / strategy_negative`）。
  - **策略记忆 v2（失败/否定 + 结果加权在线召回）**：
    - 独立 `strategy_memory` 表（`task_id, outcome, vuln_classes, body, knowledge_id, verified_count, episode_count, created_at`），与 `knowledge(kind='strategy')` 并行写；negative 即使被 RAG governance（如 `rag_verified_only`）拦截也会进表，同时仍尝试写知识库。
    - Positive 仍只取 `verified + proof_level>=3 + evidence_quotes`；negative 来自 `not_reproduced/discarded/refuted` findings、`dead_ends`（idle/hard/unreachable）与 `blocked/expired` 意图；同一 task+outcome 幂等；一个任务可同时有 positive 和 negative。negative body 明确标“不是成功证据”，包含失败/无效方向、避免模式、证据边界；benchmark/eval 仍闭卷（不写不召回）。
    - `render_advice` 优先读 `strategy_memory`：按当前任务漏洞类/关键词匹配并排除当前任务；按类别统计历史 positive/negative，用 Laplace 成功率 `(pos+1)/(pos+neg+2)` 加权排序，输出“推荐（按同类任务历史成功率排序）”与“避免（失败/否定样本）”；无结构化记忆时回退旧 `knowledge(kind='strategy')`。
    - 这是每次任务收尾更新的**在线结果加权记忆/检索**，不是模型权重梯度训练，也不是 PPO 等在线策略优化。
    - 计分卡优先统计 `strategy_memory`（`strategy_memories / positive / negative`），缺表/异常时回退旧 knowledge 统计。
  - **独立 LLM Critic**：
    - 新增 `qsight.core.plan_critic`：`critique_plan` 以独立 `role="critic"` 调用一次模型（复用 `reviewer_model`；无则回退 planner 模型），输入 task goal、自治级别边界、`strategy_brief`、上一轮 critic 结论与候选意图列表；要求严格 JSON `{approve, issues, drop[], revised[{index,summary}], note}`。
    - `apply_critique` 纯函数：按 drop 删除、按 revised 改写 summary；若建议全删则保留原候选（防停滞）；越界/非法下标忽略。
    - 在 `task.py plan` 的候选意图合成后、派发循环前调用；仅当 `autonomy_critic_enabled`（默认开）时启用；任何模型异常/解析失败 fail-open 保留 planner 候选；成功结果写 activity “独立 Critic 复核”（含 before/after、删除/改写、issues/note）与 `task.last_critique.<task_id>`；下一轮 `strategy_brief` 会把上一轮 critic 结论作为“独立视角，仅参考”注入 planner。
    - Critic 只能过滤/改写候选 summary，不能改目标、自治级别、权限或证据判定，不绕过安全围栏/proof gate。每轮有候选意图时会多一次 LLM 调用（成本/延迟）。
    - 边界：独立模型复核仍是概率性判断，不等于形式化验证，可能漏掉错误或误删（全删有保护）；不保证 planner 遵循其建议（但其删除/改写会应用到候选，结论会回灌下一轮）。
- **替代方案**：把 standing grants 留在 API/脚本（操作员易误配、难审计）；只记成功策略（失败教训被丢弃）；把负样本当成功证据召回（误导）；只做关键词/向量召回不做结果加权（无法体现同类任务历史成败）；只用确定性自检不调用独立模型（无法发现 planner 同源盲点）；Critic 失败时中断规划（外部抖动导致任务停摆）；允许 Critic 任删全部候选（可能每轮无动作停滞）；把 Critic 输出当最终结论/证据（应由 proof gate 收口）。
- **理由**：D72 留下的三条边界都是“操作面/学习面/独立审查面”的缺口；本轮把 UI 操作面补齐、把失败样本纳入并做结果加权、把独立 LLM 复核落地，同时保持安全围栏、证据门禁与 benchmark 闭卷不变。
- **风险/边界**：
  - UI 表单只负责配置/校验提示，真正的 scoped grant 仍由 `safety_fence.grant_approval` 创建、服务端 `_clean_grant` 强制；切回 guarded/observe 会撤销所有 note 以 `autonomy:` 开头的 grant——外部脚本若手写该前缀会被一起撤销。
  - standing grants 保存是“全量重建”：已消耗额度/计时重置，操作员编辑需重新确认；delegated→bounded 若原 TTL>3600，服务端返回 400，UI 显示错误并保持原模式。
  - 策略记忆召回是漏洞类/关键词启发式 + Laplace 结果加权，不是语义向量检索/模型训练；统计窗口为最近 200 条 memory，可能受小样本与漏洞类归类误差影响；negative 只表示“当前条件下失败/未证明”，不证明目标无漏洞；positive/negative 均按任务收尾时点写入。
  - 独立 Critic 是额外 LLM 调用，成本/延迟随候选轮次增加；默认开，可通过设置 `autonomy_critic_enabled=false`（或 env `QS_AUTONOMY_CRITIC_ENABLED=false`）关闭。fail-open 意味着模型不可用时回退到原 planner 候选（可用性优先）；不保证捕获所有重复/越界/无效候选，也不是独立“黄金标准”；`last_critique` 是上一轮结论，不是当前事实。
  - 仍未跑公开/盲测基准或真实长程靶场；全量本地回归 **263 passed**（新增 `tests_local/test_strategy_memory_v2.py` 3 项、`test_plan_critic.py` 5 项、`test_critic_plan_integration.py` 1 项，均不入 Git；`test_autonomy_kernel.py` 仍 5 项）；`tsc --noEmit`、`next build` 通过，`web/out` 已重建。实时验证了 autonomy API 的 bounded+grant 创建、safety `active_grants/autonomy_mode`、编辑额度、guarded+grant 400、guarded 撤销、审批页 200 与新 UI chunk。对“最强/全自主”不作营销性断言。

### D74. 前端设计系统落地：token 分层、共享原语、全站页面迁移与响应式/可访问性收口

- **决定**：
  - **样式架构**：删除单体 `web/app/globals.css`，拆为 `web/app/styles/` 下 9 个文件，按 `tokens → base → shell → primitives → features → responsive → keyframes → utilities → generated-utilities` 由 `app/layout.tsx` 依次导入。`tokens.css` 只保留一个浅色 `:root` 和一个 `:root[data-theme="dark"]`（85 个变量；浅色 `--muted` 调为 `#5c6d82` 以满足 AA）；宽度断点统一为 640 / 860 / 1024 / 1220。非 reduced-motion 的 `!important` 清零，仅保留 reduced-motion 的 4 处必要例外。
  - **共享原语**（`web/components/ui.tsx`）：新增/统一 `PageHeader`、`StatGrid`/`Stat`（含 tone）、`TableWrap`（可聚焦的滚动 region + aria-label）、`Notice`、`SeverityBadge`/`severityTone`、`Tabs`（role=tablist/tab、aria-selected、roving tabIndex、←/→/Home/End；传 `withPanels` 时只给当前页签挂 aria-controls，且指向真实 tabpanel）、`ConfirmDialog`/`useConfirm`（role=dialog、aria-modal、Esc/遮罩关闭、取消按钮自动聚焦）、`CodeBlock`（统一深色代码块 + 复制）与 `PageState`。原语只收口展示与交互，不改业务 API/权限。
  - **页面迁移**：Lead 迁移 Shell、Tasks、TaskDetail、Approvals、Settings、Dashboard、DataPage；协作者迁移二线页面（agents/mcp/skills/rag/archives/scheduler/llm/replayer/logs/chat 及 chat 组件）和流量/漏洞/发现/问题板/世界模型/接管/覆盖/事实/子代理/任务详情子面板。表格统一 `TableWrap`；第一方页面原生 `confirm()` 全部改为 `useConfirm`；`window.location.reload()` 全部移除（DataPage 系改为监听 `qsight:refresh` 局部刷新，其余调用本地 load）。
  - **内联样式收口**：`backups/frontend_audit_20270102/codemod_styles.js` 用 TS AST 将静态 `style={{…}}` 提取为语义 utility 或精确值 `u-*` utility（生成 `generated-utilities.css`，322 个类）。静态内联 style 937 → 802（人工迁移后）→ **65**（codemod 后，只剩动态/条件样式）；内联 hex、rgba、数字 fontSize 均为 0；旧 `.btn` 0（全站改名 `.button`，保留 ghost/primary/danger/icon）；多余 `className="input"` 0；原生 confirm 0；整页 reload 0。
  - **响应式/视觉修复**：表格统一横向滚动；Tasks 列 min-width/nowrap 且 chip 不折行；TaskDetail 继续/纠偏行仅在 ≤640 换行，桌面按钮与输入同行；chat 顶栏负边距、segmented 横向滚动、card-head 可换行；sight 网格/feed/finding 用 `minmax(0,1fr)`/`min-width:0` 消除 390 溢出；侧栏只让 `.sidebar-nav` 内部滚动、footer 固定可见；Dashboard hero 压缩；≤640 的 `.stat-grid`/`.cards` 改 2 列并缩小字号。
  - **可访问性**：侧栏与设置导航改为 `<nav>` + `aria-current`，设置项改为 button；严重级别统一走 badge/token；错误态统一 `Notice`/`PageState`（TaskDetail 无效 id 显示“任务加载失败 + 重试/返回”，不再永久 skeleton）；Tabs 支持键盘切换并把焦点带到新页签；`TableWrap` 是可聚焦的滚动区域。
  - **验证基建（仅本地，不入 Git）**：`tests_local/frontend_audit.py`（静态契约 + Playwright 路由×视口×主题审计，支持 `--shots/--json/--strict`）、`tests_local/frontend_interactions.py`（交互/a11y 冒烟）；原始 globals 备份、拆分脚本、codemod、pre-codemod 快照与 before/after/final 截图/JSON 均在 `backups/frontend_audit_20270102/`。
- **替代方案**：继续维护 `globals.css` 单体（难以保证 token 单一来源与响应式一致）；全量迁 CSS Modules/Tailwind（需重写全部样式并引入新构建依赖，超出本轮）；保留静态内联样式（主题/字号/间距无法统一）；用整页 reload 刷新（丢状态、闪屏）；Tabs 始终挂 aria-controls（未渲染 panel 时悬空）；保留原生 confirm（不可主题化、不可测试）。
- **理由**：原 CSS 是历史堆叠（重复根块、断点与高优先级），页面各写各的；先把 token/CSS 层和共享原语收口，再迁移页面，可同时降低视觉不一致和后续改动成本；codemod 只提取确定性的静态样式，动态逻辑保持原样以降低回退风险。
- **风险/边界**：
  - **未全量迁 CSS Modules**：页面/特性样式仍在 `features.css`（1321 行）+ `utilities.css`/`generated-utilities.css` + 少量动态内联 style（65 处）；`features.css` 仍有历史规则与组件级样式。静态扫描发现若干 CSS 规则可能已无 TSX 直接引用，但其中包含 `sev-*`/`tone-*`/`state-*` 等动态类名和组合选择器，本轮未做激进删除，避免误删。
  - `generated-utilities.css` 是 codemod 产物，修改样式约定后需同步生成器并重建，不建议手改；重跑 codemod 会基于当前已迁移文件再次处理，需先理解或从 `pre_codemod` 备份恢复。
  - 代码块统一为深色块（Traffic 请求/响应、Facts 详情、Findings、Settings 内置提示词/更新说明等），浅色主题下也保持深色；这是有意的对比设计，不是随主题自适应的浅色块。
  - Tabs：Findings/VulnCenter/ForceGraph 等使用 `Tabs` 但未传 `withPanels`，没有 aria-controls/tabpanel 关联；Approvals/TaskDetail 传了 `withPanels`，但只渲染当前 tabpanel，非当前页签不挂 aria-controls（避免悬空引用）；键盘支持 ←/→/Home/End，未实现自动激活之外的完整 ARIA 模式。
  - a11y 未做完整 axe/屏幕阅读器人工验收；`TableWrap` 在移动端是横向滚动而非卡片式重排，390 下需左右滑动查看右侧列；`ConfirmDialog` 只做了 Esc/遮罩/取消按钮自动聚焦，没有完整焦点陷阱与焦点归还。
  - 浏览器审计只覆盖横向溢出、console/page error、≥400 响应与截图，不是像素级视觉回归；`tests_local` 静态审计是正则/AST 启发式，可能漏掉条件样式或动态类名；未修改 tracked `tests/`，也没有公开基准/真实多浏览器（仅 Chromium）验收。
  - 行为边界：迁移未改变 API、路由与权限逻辑；`qsight:refresh` 是全局 window 事件，任何脚本都能触发列表局部重载（只读刷新，不写数据）。
  - **验证结果**：静态审计 `problems none`（9 个 CSS 文件、约 2720 行；root 1/1；defined vars 85；undefined vars 0；important 0 + reduced-motion 4；media 36；宽度断点 [640, 860, 1024, 1220]；内联 style 65；hex/rgba/数字 fontSize 0；legacy btn/input/confirm/reload 0）。`tsc --noEmit`、`next build` exit 0，`web/out` 已重建。`pytest tests_local -q` **263 passed**（102.90s；未改后端，未新增 tracked 测试）。浏览器审计 **144/144** 通过（2 主题 × 4 视口 × 18 路由），`--strict` exit 0；交互/a11y 冒烟 **25/25** 通过。服务重启后 `/api/health` 返回 `{"ok":true}`，主要页面 200，`/tasks` 引用的 10 个 JS chunk 均在 `web/out` 存在。

### D75. Planner 上下文预算修复：去掉重复状态卡、默认上限 64K、核心段提权与预算日志降噪

- **问题/根因**：日志中的 `Planner 上下文 section 预算` 不是异常，而是 `core/adaptive_budget.fit_context_sections` 按优先级裁剪超限上下文的报告。实测任务 `t_1a2d596e9bd` 的 planner 上下文从 ~4.0 万涨到 **56687** 字符，而默认硬上限 `planner_context_max_chars=32000`，导致每轮压缩 15–19 段、省略 16–17 段（资产 3050→194、负证据台账 1491→214、世界状态前提推理 1200→275 等）。同时 `当前事实状态卡` 被注入两遍：`task.py` 在预算前全局 prepend 一次，`core/world_model.planner_context` 又在段落里 prepend 一次；固定保留清单因此出现两个同名项，白占预算并重复指令。旧 `_planner_clip` 在「首个换行很早」时会在 320 字符上限下只留 ~190 字符，进一步放大裁剪感。
- **决定**：
  - **单一状态卡来源**：`world_model.planner_context` 不再调用 `context_capsule.render_pinned`；`task.py` 仍作为唯一拼装侧统一 prepend 状态卡，seed/budget 前固定保留。`context_capsule.render` 的「当前工作胶囊」保留且仍只出现一次。
  - **预算层兜底去重**：`fit_context_sections` 在切段后丢弃**完全重复**的 section（保留第一次出现），记录 `deduped`；`pinned_kept` 去重；报告/说明新增 `去重 N 段`。只做 exact dedupe，不合并同标题不同正文（例如版本不同的状态卡），避免丢信息。本次真实 prompt 里第一张状态卡后面紧跟 base prompt 正文，两张卡片并不完全相等，所以 exact dedupe 兜不住——实际靠源端删除解决；该兜底只防后续同类直接重复。
  - **默认硬上限 32K → 64K**：`config.py`、`task.py` 回退值、`fit_context_sections` 默认值同步为 64K。依据是观测到的 20 轮任务原始上下文 4.0–5.7 万字符；64K 能让这些轮次不再因总上限丢段（低价值段仍按 900 上限主动摘要）。仍可通过设置「规划上下文硬上限」热改（4K–200K）；超过时 section 预算继续生效。
  - **核心段提权**：`资产`、`负证据台账`、`世界状态前提推理`、`参数空间（还没试过的维度）`、`Engagement WorkItems` 加入 high 优先级，避免预算吃紧时先被压成一行摘要；低价值统计/流水（历史事实、利用账本、任务投影、覆盖度、执行监督等）仍为低优先级。
  - **压缩更充分利用上限**：`_planner_clip` 仅在行边界位于 limit 的 75% 之后才按行切，否则用满 limit 后硬切并加压缩标记，修复「320 上限只留 ~190 字符」。
  - **活动流降噪**：只有原始上下文真的超过硬上限（或发生 drop/固定段被压缩）时，才写 `Planner 上下文 section 预算` 系统活动；未超限的低价值段主动摘要不再每轮刷一条 system 日志。活动正文不再重复固定保留项（输出去重后的数量与名称），并带 `去重 N 段`。
  - **测试**：新增 `tests_local/test_planner_context_budget.py`（8 项，仅本地不入 Git）：64K 默认值、核心段优先级、exact dedupe、不同状态卡不误去重、~56K 代表性上下文在 64K 下不丢段而 32K 仍会丢、`_planner_clip` 用满预算、`world_model.planner_context` 不再注入状态卡。
- **替代方案**：只调高上限（重复状态卡仍在；更长任务还会超）；只做去重（32K 仍会压掉负证据/资产等核心段）；直接调到 128K（prompt token 成本/延迟更高，当前观测不需要）；关闭 section 预算回到尾截断（会切掉安全/人工提示）；在源头删除统计/账本块（丢能力且需大改）。
- **理由**：当前问题同时包含真实缺陷（重复注入、活动流重复/噪音）和容量不匹配（32K 对 4–5.7 万字符的上下文过小）。先把重复去掉、把观测到的真实上下文装进合理上限、再把极端情况下的优先级与裁剪做对，比持续输出「已压缩/省略」更接近目标；settings 仍可让需要低成本的用户把上限调回 32K。
- **风险/边界**：
  - **成本/延迟**：默认 64K 会让参数更大的 planner prompt 进入模型（实测上下文 4.0–5.7 万字符，约 20–30K prompt tokens；输出上限仍 20K）。这是用 token 换完整态势，未做成本 A/B 基准；在意成本可在设置中调回 32K/48K，固定保留/去重/日志降噪仍生效。
  - 只影响**之后**的 planner 轮次/新任务；已停止任务 `t_1a2d596e9bd` 的历史活动记录不会回填/改写；是否继续该任务仍由用户决定。
  - exact dedupe 不处理「标题相同、正文不同」的重复语义；同源状态卡已由 `world_model` 修复保证唯一。活动流不再展示未超限时的低价值段主动摘要（只看活动会以为没压缩）；需要审计时仍可看 prompt 内说明/`llm_records`（注意 `llm_records.request` 仍只存 24000 字符摘录，完整 64K prompt 不在库里）。
  - 64K 依据是当前 MiniMax-M2.7 网关和本轮观测样本，未验证所有模型上下文窗口；切换更小窗口模型时需同步调低。`max_chars` 是字符数不是 token 数，中英文混排的实际 token 数会有偏差。
  - 验证边界：本轮不重跑 LLM planner（任务已停止、避免额外调用/副作用）；用真实活动数据 + 存储的 24K prompt 摘录定位，8 项单测与全量本地回归验证；不能据此声称「所有任务都不再超限」。
  - **验证结果**：`pytest tests_local/test_planner_context_budget.py -q` **8 passed**；`pytest tests_local -q` **271 passed**（263 + 8，83.06s，新增测试不入 Git）；`py_compile` 通过；最新真实预算活动为 `56687→31903`（上限 32000），新默认 64K 下该原始长度 `over_budget=False`（仅低价值段主动摘要），且 `world_model` 不再产生第二张状态卡；对存储的真实 24K prompt 摘录做 dry-run（`max_chars=64000`）确认不会触发总预算压缩/丢弃。未改前端/`web/out`；服务重启后生效。
