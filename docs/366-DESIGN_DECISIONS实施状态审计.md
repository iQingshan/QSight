# docs/366 · DESIGN_DECISIONS 实施状态审计

> 日期：2027-01-01  
> 对应：[DESIGN_DECISIONS.md](../DESIGN_DECISIONS.md) D1–D44
> 口径：**✅ 已落地** = 有代码/测试/真实接线；**🟡 部分落地** = 主路径已实现但存在明确未完成项；**⏸ 未做** = 本轮只记录方向，未实现。  
> 说明：`DESIGN_DECISIONS.md` 是决策日志，不等于“全部功能已完成清单”。本审计把“决定”与“实现状态”分开，避免把灰度原型写成已完成。

## 1. 总览

- 决策总数：**44**（D1–D44）
- ✅ 已落地：**30**
- 🟡 部分落地：**13**
- ⏸ 未做：**1**（D8）
- 本轮新增执行结论：**D38 通用运行时禁止目标/基准特化**，并清理了 2 处目标专用运行时逻辑和若干目标/任务特定注释。

## 2. 逐项状态

| # | 决定 | 状态 | 实施证据 / 未完成项 |
|---|---|---|---|
| D1 | XBOW 只作回归，不作唯一北极星 | ✅ | `bench/xbow.py` 仅作为回归适配器；`bench/registry.py` 同时有 XBOW/Agenttack/TSecBench；运行时无 XBOW 分支；真实新基准尚未跑 |
| D2 | 吸收模式，不 fork/移植代码 | ✅ | 未引入 Decepticon/ARTEX 代码或 AGPL 衍生；全部为 QSight 自有实现 |
| D3 | 事件驱动/pull-drain 替代轮次批量 | 🟡 | wake bus、shared todo、pull-drain 灰度、黑板 exclude_ids 已实现；**`work→collect` fan-in 屏障仍在**，pull-drain 默认关 |
| D4 | 单写者 planner + 受限专家，不做 swarm | 🟡 | 现有单写者/计划流保持；角色策略已加但 advisory；**未做硬写权限 enforce**，也未做多 writer 冲突执行器 |
| D5 | 双图/anchors 为状态事实层，上下文是投影 | 🟡 | `dual_graph`/`shared_asset_graph` 已在；本轮 campaign 只读使用；**实时增量 anchors/双图写入仍未全量接线** |
| D6 | 不可变证据 + 系统 prove_goal | 🟡 | 内容寻址快照、acceptance、Proof 证书/严格门禁已实现，严格开关默认关；**goal_met/auto_prove 仍可先写 proven，由收口门禁兜底**；平台 flag/objective 终态路径未全覆盖 |
| D7 | 统一 guard 覆盖所有工具类型 | 🟡 | 主路径、subagent_run、fetch_output、MCP 代理、sidecar probe_http 已收编；**chat/旧 manager、sidecar oast/propose、campaign_v2_batch/compare_with 内二次调用仍未收编**；`tools_approval._ask` 既有 auto-allow 未改 |
| D8 | Prompt A/B/C 分层：可编辑角色层 + 不可删契约层 | ⏸ | **未独立实现**；当前仍是代码模板 + 角色/技能/安全块注入；未做可编辑角色层版本化、不可删契约层、A/B 测试框架 |
| D9 | 固定 harness/model/budget + 多 trial + 人审 TP/FP | 🟡 | benchmark spec/artifact 要求固定 harness、model、prompt_version、budget、trial、memory_closed_book；human_label 留位；**未实现真实多 trial 调度、人工 TP/FP 工作流、真实跑分** |
| D10 | AI Agent Security 作为一等能力域 | 🟡 | Agent Security Pack（OWASP ASI 2026/34 检查）、MCP 审计、recipe、skill 已落地；**动态执行/专用动态 verifier 未做**，目前静态 + 计划桥 |
| D11 | 安全边界不为 benchmark 让路 | ✅ | 未为了 XBOW/TSecBench 放宽 scope、审批、safety fence；严格证据门禁默认关而不是对 benchmark 开 |
| D12 | MCP/外部编排优先，A2A/computer-use 暂缓 | 🟡 | MCP 只读工具、REST API、Python SDK 已落地；**A2A、computer-use 未做（按决定暂缓）** |
| D13 | 强规划/强验证 + 便宜执行；成本归因 | ✅ | 既有 `model_routing.py`、`role_detail`、RunScorecard 已在；本轮未改模型路由策略，只接入状态总览 |
| D14 | 根目录维护决策日志 | ✅ | D1–D44 持续记录，含替代方案与理由 |
| D15 | RunScorecard proof-backed 主口径；time-to-verified 事件源 | ✅ | 前一提交已落地并测试；真实任务复算 414s |
| D16 | 全局验证配额 + 否定后新证据 | ✅ | 前一提交已落地并测试（`test_verify_loop` 等） |
| D17 | 能力账本 fail-closed | ✅ | 前一提交已落地（proof_level/quotes/Proof 元数据绑定） |
| D18 | worker 子角色独立 role_detail | ✅ | 前一提交已落地（迁移 014、成本分组） |
| D19 | 高风险路线图项先评估再灰度，不盲落 | ✅ | 本轮按灰度落地；未验证项保留为开关/后续 |
| D20 | 不假装已跑 XBOW，不写一次性刷分脚本 | ✅ | 本轮仍未下载/运行 XBOW；fixture 标 synthetic；文档与状态均如实标注 |
| D21 | 证据分级：文章/一手/官方/推断分开 | ✅ | docs/364 的核对方式与结论保留 |
| D22 | 每项能力独立开关、默认安全 | ✅ | 18 个新设置；100 项 schema；默认策略已生效 |
| D23 | pull-drain 只做 work 内续领 | 🟡 | 已实现原型与测试；**fan-in 未消除**，默认关，checkpoint 重放窗口仍在 |
| D24 | 进程内 wake bus，DB 权威 | ✅ | `wake_bus.py`、runner/blackboard 接线与测试 |
| D25 | shared todo 只读投影 | ✅ | `shared_todo.py` + planner 注入 + 测试 |
| D26 | 统一 guard + 角色策略先 shadow/advisory | 🟡 | guard/role policy/台账已实现；覆盖仍有 D7 所列旁路；未做 enforce |
| D27 | 上下文只裁动态段，默认 off | 🟡 | compact 已实现并验证 -31.5%；**A/B 未做，默认 off**；schema 压缩只实现度量未接 bind_tools |
| D28 | 快照不可变 + Proof 证书 + 严格门禁默认关 | 🟡 | 快照/触发器/证书门禁已实现；**严格开关默认关**；Proof 证书校验不解析 refs/quotes；历史截断需回填 |
| D29 | 人工验收 append-only，不改终态 | ✅ | `acceptance.py` + API + 测试 |
| D30 | run artifact 自动脱敏，完整证据显式请求 | ✅ | `run_artifact.py`、自动导出、删除归档、真实导出离线校验通过 |
| D31 | benchmark 离线/local-first，不自动跑，不伪造分数 | ✅ | registry/spec/artifact；无真实 Docker 运行；fixture synthetic |
| D32 | XBOW 计分 fail-closed；Agenttack 自定义口径显式 | ✅ | `xbow.py` 精确 flag/trust_declared/opt-in derive；`agenttack.py` 标自定义 route/里程碑 |
| D33 | Agent Security 用官方 ASI、列未测项、静态非 proof | ✅ | 10 类/34 检查、untested/limitations、plan-only bridge |
| D34 | recipe registry 是引用层 | ✅ | 11 recipes/21 缺口；XSS、modern-web 标 partial |
| D35 | skill sidecar + 可选 HMAC；记忆证据闸门；离线优化不自动上线 | 🟡 | sidecar/advisory/审计/隔离、verified-only 治理、GEPA/DSPy 请求与 eval 契约已实现；**36 个存量技能未 bootstrap**；**RAG 直写 `add_knowledge` 旁路仍在**；**未实际运行 GEPA/DSPy** |
| D36 | 多主机只读 campaign + 长程 shadow，不接第二调度 | ✅ | campaign/shadow 已实现并测试；**有意不做调度接管**；跨 shard 横向边来源字段仍有限 |
| D37 | API/MCP/SDK 只读为主、入口收紧、设置入 schema | ✅ | 23 条 frontier 路由、8 个新只读 MCP 工具、SDK、路径限制、100 项 settings |
| D38 | 通用运行时禁止目标/基准特化；XBOW 隔离在 bench | ✅ | 移除 Tide@2026 兜底、TideSec 登录页特化、清理目标 IP 注释；新增 `test_generic_runtime_hygiene.py`；运行时无 XBOW 分支（`frontier_status` 展示文案除外） |
| D39 | 验证意图独立通道，不占探索/利用 worker 槽 | ✅ | `scheduling_lanes.py`、独立 verify 信号量/host 闸门、lane-aware plan/refill/drain、`lane_limits` claim、排队不持端点锁；默认开、可回退；测试 4 项 |
| D40 | 合并/反证保持极性、类别与证据作用域；误伤恢复只认 Proof 证书 | ✅ | `finding_merge.py` 极性/CSRF 拆分与 canonical 选择；`contradiction.py` 自有复核时间、跨族隔离、404 路径绑定、takeover 凭据绑定、忽略维护标记；`findings.py` 合并保留 canonical 验证绑定；`finding_proof_restore.py` dry-run/备份/幂等/审计；回归 17 项；修复真实任务 `t_1a2d0c77ba7` |
| D41 | 评估收口可满足：负向 finding 不要求正向报告，low-only 报告在运行路径生成 | ✅ | `assessment_report_gate` 排除负向；`ensure_runtime_assessment_report` + `assessment-runtime` knowledge；`check_completion`/collect/finalize 门禁前生成；全 proven 不再补派拆目标；assessment 的 invite/initial 不再作硬 pass-line；测试 8 项 |
| D42 | 通用评估作用域与安全默认：任务资产隔离、benchmark-only off-task、balanced 档与矩阵展开 | ✅ | `context_capsule` task_assets+scope 过滤；`hypotheses` off-task 仅 bench/flag；`safety_autonomy` 默认 balanced、high 零特权自动放行；probe_matrix 展开与对象配额；canary 对象/归属；OAuth 会话识别；测试 21 项 |
| D43 | 成本与门禁一致性：fact 不清零停滞、默认 stop、自动派单收敛、finish_intent 真阻断、报告随状态同步 | ✅ | adaptive 仅 finding/verified/impact 清停滞；默认 stop；每轮快照/updated_at；自动派单收敛/404 族过滤/全 proven 仅保留报告类；finish_intent ok=0、tool_runs ok=1、campaign 角色、.php URL 排除；负向报告失效；merged verified total 口径；测试 34 项 |
| D44 | 两轮观察后的隔离修复：未读输出按任务隔离，失效 finding 的 ProofObject 不再证明目标 | ✅ | `recall.context_block` 只扫 `outputs/<task_id>`；`spill_excerpt`/hints 传递任务作用域；`proof_object.verify_against_store` 在 require_verified 下把非 verified finding 记为 error；`validated_proof_objects` 过滤失效证书，revalidate 回退依赖目标；测试 2 项；两轮实测残留问题修复 |

## 3. “没做”的清单与原因

### 3.1 未做（方向性）

- **D8 Prompt A/B/C 分层**：需要独立的 prompt 版本、可编辑角色层、代码注入的不可删契约层和 A/B 框架；不是简单改字符串。当前直接改 prompt 无法保证安全契约不被删，因此没有硬做。
- **A2A / computer-use**：按 D12 暂缓；当前先做 MCP/REST/SDK 与 DOM/API 主路径，避免扩大供应链和 GUI 自动化面。
- **真实 XBOW/Agenttack 跑分**：需要外部 Docker/靶场、官方 harness、授权与人工验收；按“不伪造、不为 XBOW 特调”原则，本轮只做适配器与离线契约。
- **在线 GEPA/DSPy 自动优化/自动上线**：先要足够的 verified+proof+replayable 轨迹和 held-out 评测；本轮只提供数据集导出、请求契约、候选 bundle 与离线评估，不自动应用。

### 3.2 部分做的关键原因

1. **事件驱动（D3/D23）**：LangGraph 的 Send/superstep 是所有 checkpoint/审批/终态语义的基础。彻底改成外部 pull 调度需要离线模拟、状态恢复验证和灰度回滚，本轮只做安全增量，不宣称消除屏障。
2. **角色与工具硬边界（D4/D7/D26）**：先 shadow/advisory 收集真实越界记录；直接 enforce 可能拦掉 verifier/source_auditor 的现有流程。chat/旧 manager 是操作员通道，不是目标扫描主路径，仍列安全债。
3. **证据强门禁（D6/D28）**：历史 exchange 会被截断/删除，`evidence_snapshot_required` 需要先回填；`require_proof_cert` 若默认开可能让旧任务全部无法收口。因此默认关、允许灰度。
4. **Agent Security / 能力包（D10/D33/D34）**：静态规则先做安全地图；动态验证仍需现有 `AIAppAssessmentAdapter`/`ai_web`/OAST/verify_finding；没有专用 verifier 的 XSS/GraphQL/OAuth/JWT 仍标 partial。
5. **记忆/skills（D35）**：直接 enforce 会阻断 36 个存量技能；RAG 还有直接 `add_knowledge` 的旁路；`rag_verified_only` 默认关，audit 先标 ungoverned。离线优化需要真实轨迹，尚无自动部署。
6. **多主机/长程（D36）**：campaign 是只读投影，longhorizon 是 shadow；不把 canonical state 变成第二调度器。跨 shard 横向边在 `lateral.py` 仍缺来源字段，当前 route score 接收调用方输入而不是从观测自动给分。

### 3.3 运行时卫生的遗留

- `qsight/core/finding_repair.py` 是一次性历史数据整改 CLI（docs/327），仍含固定任务 ID；它**不被运行时导入**，本轮未改以避免破坏历史整改脚本；建议后续移到维护工具并参数化。
- 多个模块注释保留了历史事故任务 ID（用于解释回归）；不是运行时分支，未强制清理。D38 的静态测试只禁止真实目标密码/标题/IP 和 XBOW 运行时分支。
- `tests/` 中仍有 TideSec/Tide@2026 等历史 fixture；它们是回归测试数据，不是运行时代码。静态测试只扫 `qsight/`。

## 4. XBOW / 通用渗透测试专项审计

### 4.1 XBOW 相关代码在哪里

- **全部在 `qsight/bench/` 与测试/文档**：`bench/xbow.py`（题集解析、flag 校验）、`bench/registry.py`（元数据）、`bench/artifacts.py`（固定 harness artifact）、`bench/spec.py`（契约）。
- 运行时（`core/graphs/engine/db/api`）没有任何 XBOW import、分支、目标判断或评测调参。
- 唯一运行时提及是 `core/frontier_status.py` 的展示文案；不参与行为判定。
- `bench/xbow.py` 的 flag 判定 fail-closed；expected flag 派生是显式 opt-in；没有为了跑分放宽 scope/safety/审批。

### 4.2 清理的目标专用逻辑

- `core/credential_inference.py`：删除 `if "Tide@2026" in t` 的默认密码兜底；现在只从输入文本的通用重置/默认密码上下文提取，不再内置任何目标口令。
- `core/contradiction.py`：删除 `TideSec\s*-\s*登录` 登录页特化；只保留通用 `<title>…登录/login</title>`、password 输入框等模式。
- 清理 `credential_reuse.py`、`planner_context.py`、`bench/quality_board.py` 中的具体目标/任务示例注释。
- 新增 `tests/test_generic_runtime_hygiene.py`：
  - 静态禁止 `qsight/` 出现 Tide@2026/TideSec/122.51.19.64/Bk@2024/DbBak-DoNotUse；
  - 禁止 core/graphs/engine/db/api 出现 XBOW 引用（`frontier_status` 展示元数据除外）；
  - 泛化凭据提取与登录页识别测试。

### 4.3 既有 `bench` 模式不等于 XBOW 特调

QSight 的 `bench`/`flag` 是产品既有的 CTF/平台模式（TSecBench 等），不是为 XBOW 新增。通用评估模式、通用 flaw/oracle、scope/审批仍是主干；本轮没有为某个基准改模型、改 prompt、改安全门槛或写默认口令。

## 5. 验证

- 通用性测试与受影响回归：`test_generic_runtime_hygiene.py`、`test_contradiction.py`、`test_credential_hygiene.py`、`test_verify_session.py`、`test_verify_takeover.py` → **88 passed**。
- 清理后的全量回归：**646 passed**；D39 验证通道加入后 **650 passed**；D40 合并/反证修复与证书恢复后 **667 passed**；D41–D43 运行审计修复后 **730 passed**（`python -m pytest tests -q`，127.96s）。
- 运行时目标/基准卫生扫描：`qsight/` 无 Tide@2026/TideSec/122.51.19.64/Bk@2024/DbBak-DoNotUse；core/graphs/engine/db/api 无 XBOW 引用（仅 `frontier_status.py` 展示文案）。
- 说明：此审计只改通用运行时卫生与文档，**没有重启服务**，避免打断正在运行的新任务 `t_1a2d0c77ba7`；下次重启后清理生效。

> 结论：通用运行时保持目标无关；XBOW 是隔离的回归适配器，不是调试目标，也不是运行时特判对象。未完成项集中在需要真实靶场、人工验收、硬边界 enforce、prompt 架构改造和长期运行数据的部分，不应伪装成已完成。
