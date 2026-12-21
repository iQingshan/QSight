# docs/346 · 项目最终 Review：Agent 能力瓶颈与整体解决方案

时间：2026-12-18
范围：解题、漏洞发现/利用、实战渗透、代码审计、工程与评测。
依据：实际评测 12/37、6200/22210；`bctf2026-17` 被门禁 bug 判成 goals_unmet；长尾三题无限时 20 分钟无结果；62 findings 仅 5 verified/3 impact-proven；全量 pytest 2570 passed；近两轮新增了统一 director、terminal semantics、role handoff、model routing、browser/oracle/source 等。

## 0. 最终判断

QSight 目前的问题不是“能力模块数量不够”，而是四个根本矛盾：

1. **工程治理很强，但真实解题率没有同步提升；**
2. **系统有大量状态/模块/提示，但缺一个稳定、可信的任务世界模型；**
3. **能力停留在“找线索/写候选”，缺少把线索打成真实影响与 flag 的可靠执行；**
4. **模型和工具不足以处理高难题的最后一公里，而流程复杂度反而拖累了它们。**

核心结论：

> **QSight 现在是一个工程很重、证据/恢复/审批/报告较成熟，但真实自主渗透能力仍偏中低、以 Web/静态题为主的安全评估 Agent 平台。继续增加“规划/门禁/文档”不会自然提升能力；必须简化架构、锁定硬指标、用样板题把最后一公里做实。**

---

# 1. 实际能力画像

## 1.1 做得好

- Web/HTTP 侦察；
- JS/前端/source 泄露；
- API/参数矩阵；
- 静态 APK/macOS 逆向；
- 源码中直接可定位的访问控制/业务逻辑；
- 证据、proof、审批、lease/恢复、报告基础设施；
- 全量 pytest 可清零。

## 1.2 真实弱项

- 多步状态链（保存→挂载→渲染，入口→关系图→秘密）；
- 盲注/盲命令执行的可观测 oracle 与分片提取；
- 协议/签名/加密还原；
- Android 运行时、反模拟、加密协议；
- 并发/竞态/PoW/多租户；
- 会话/权限链与真实业务影响；
- 高难题的自主换假设与止损；
- 代码审计从“可疑位置”到“可复现利用”。

## 1.3 最客观数据

```text
已解：12/37 = 32.4%
得分：6200/22210 = 27.9%
findings：62
  verified 5
  impact-proven 3
```

因此不能再用“工程能力 90 分”代表“渗透能力 90 分”。内部评分必须拆开，不作为能力主分。

---

# 2. 根因：为什么 Agent 能力上不去

## 2.1 战略：优化目标偏离真实结果

过去优化重点是：

- 加门禁；
- 加 proof/evidence；
- 加 hypothesis/world/mainline/oracle/role/domain 模块；
- 加文档和内部评分；
- 修各种边界状态。

但没有把：

```text
平台 accepted flag 数
time-to-flag
高难题通过率
```

作为唯一的硬目标。结果：

- 内部测试 2570 全绿，实际评测仍 27.9%；
- 模块更多、上下文更长，真实解题率没有增长；
- 安全门禁增加了错误终态、死锁、重复任务等新问题。

**根因：把“工程治理”误当成了“能力培养”。**

## 2.2 复杂度：状态机和上下文失控

现状：

- planner 曾经直接拼接十几个模块的 context；
- 多个模块各自写 settings/状态；
- oracle、negative、source、hypothesis、mainline 各自有 gate；
- 异常大量 `contextlib.suppress`，失败静默；
- 一条主线 gate bug 就能把 21 轮任务变 goals_unmet。

虽然后来做了：

- solver_controller 唯一 director；
- director-only planner context；
- terminal semantics；
- role handoff；
- safe hooks；

但复杂度本身仍是最大工程风险。

**根因：没有单一状态源、单一决策者、单一执行合同。**

## 2.3 模型能力上限

- planner/worker 默认同一模型；
- 高难题需要：
  - 多步因果推理；
  - 状态机规划；
  - 协议/密码/并发理解；
  - 对工具输出的精细数学/语义分析；
  - 从失败快速换假设；
- 仅靠 prompt 不能产生这些能力。

必须：

- 强模型做 planner / oracle / exploit；
- 便宜模型做 worker；
- 必要时对关键子步骤用强模型复核/重推理；
- 用模型切换与实测，不用“提示更多”。

## 2.4 工具与状态是“文本级”，不是“可执行能力级”

主要问题：

- 工具结果仍偏长文本，worker 自己解析；
- world state/oracle/negative 的自动回写不完整；
- blind extraction 仍依赖手写脚本；
- browser capture→replay 有模块但未成为默认流水线；
- Android runtime、OAST、pivot、race harness 等缺失；
- 工具失败被 `suppress` 吞掉；
- 工具层没有统一的结构化 ObservationEnvelope。

**根因：agent 没有稳定、可组合的动作/观测接口。**

## 2.5 知识与技能没有“程序化”

已有很多 skill cards：

- template/SSTI；
- blind command extraction；
- graph IDOR；
- auth/state machine；
- race/PoW；
- Android runtime；
- multi-tenant SQL。

但多数是 Markdown 指导，不是可调用 adapter/workflow。

**根因：知识没有变成可验证执行原语。**

## 2.6 代码审计能力偏浅

当前 `source_first` 能定位 handler/sink/condition，但还缺：

- 跨函数/跨文件 dataflow/taint；
- 对象/字段/数组索引/别名分析；
- 框架语义模型（Spring、Laravel、Django/Flask、Express/Next、Go、Android）；
- 访问控制/租户/角色语义；
- 反序列化、模板、注入、文件等 sink 的上下文敏感判断；
- 版本/CVE/依赖可达性；
- 从源码证据自动生成 oracle 与 exploit。

所以现在能审计“代码里看得见”的问题，不能稳定证明“代码里隐藏的利用链”。

## 2.7 攻防/实战能力缺纵深

强项在 Web/静态。

短板：

- 网络/主机/服务；
- AD/域/横向；
- 云/容器/Serverless；
- 移动动态/反模拟；
- 持久化/提权/后渗透；
- OAST/pivot；
- 蓝队/防御验证（当前基本偏攻，缺少 detection/telemetry/ATT&CK/EDR/SIEM 闭环）。

因此它还不是全谱攻防平台，而是 Web/静态为主的评估 agent。

## 2.8 评测与运行环境不稳定

问题：

- 任务被门禁 bug 误判 goals_unmet；
- 无限时任务没有自动换线；
- 重启导致 lease recovery 与 arena 重开并存；
- DB/arena/container 状态不一致；
- 任务/孤儿容器 waste 槽位；
- full pytest 长期不绿；
- 无真正同批次 A/B。

这些让“能力提升”无法被可靠测量。

## 2.9 工程/协作流程问题

- 大量并行 agent 快速堆功能；
- 功能多、integration 少；
- 以“模块存在/测试通过”作为完成，而不是“真实任务解决”；
- 没有单变量 A/B 基线；
- 没有失败即回滚；
- 文档和实现多次不一致。

---

# 3. 完整解决方案

## 3.1 总原则

```text
一个决策者（TaskDirector）
一个状态源（TaskState）
一个执行合同（NextAction）
一个观测协议（ObservationEnvelope）
一个硬 KPI（accepted flag / time-to-flag）
一次只改一个能力点
```

停止新增概念/模块/诊断文档，先收敛。

---

## 3.2 目标架构

```text
Manager / Arena / LeaseGuard
  └─ 调度、容器、资源、恢复

TaskRunner
  └─ 驱动一次 tick

TaskDirector (solver_controller)
  ├─ 输入：TaskState
  ├─ 选：一个 NextAction
  └─ 写：一次可审计状态变更

TaskState
  ├─ world：service/session/workspace/routes/graph/epoch
  ├─ hypotheses
  ├─ mainline（唯一 active step）
  ├─ negative evidence
  ├─ oracle states
  ├─ evidence/proof
  └─ budget/stage

RoleRouter → Worker(LangGraph)
  └─ 只执行 NextAction

Tool Adapters
  ├─ http / raw socket
  ├─ browser (capture→replay)
  ├─ source (handler→sink→condition)
  ├─ oracle (controls→stable→extract)
  ├─ graph (BFS/IDOR)
  ├─ race
  ├─ android runtime
  └─ knowledge
  └─ 返回 ObservationEnvelope

Collector
  ├─ facts / world_state / negative / oracle
  ├─ mainline advance
  ├─ hypothesis update
  └─ finding / proof / flag
```

### NextAction Contract

```json
{
  "type": "mainline_step|evidence_probe|source_read|oracle_experiment|browser_capture|wrapup",
  "hypothesis_id": "H1",
  "step_id": "s3",
  "objective": "...",
  "why": "...",
  "preconditions": [],
  "unmet_preconditions": [],
  "expected_evidence": "...",
  "fail_criterion": "...",
  "role": "oracle_engineer",
  "tools": ["run_oracle"],
  "budget_s": 90
}
```

### 终态规则

只有：

```text
solved（platform accepted flag）
user_stop
window_end
explicit budget_exhausted/max_rounds
explicit unrecoverable
```

才允许 terminal。

禁止：

```text
no active step → goals_unmet
no dispatchable intent → goals_unmet
planner_no_action → terminal
```

这些必须 `needs_replan → auto recovery → new mainline step`。

---

## 3.3 角色流水线

```text
Strategist
  → Source Auditor（source_map）
  → Oracle Engineer（oracle_verdict）
  → Exploit Builder（exploit_chain）
  → Verifier（independent verdict）
  → Reporter
```

强制 artifact：

```text
source_map:
  handler, sink, condition, sanitizer, output_branch
oracle_verdict:
  positive, negative, repeats, stable, oracle_type, extraction_spec
exploit_chain:
  precondition, request/sequence, evidence, impact, flag target
verdict:
  independent reproduction/refutation
```

没有 artifact 不允许进入下一阶段；缺 artifact 自动 handoff back。

---

## 3.4 工具与平台层改造

### 统一 ObservationEnvelope

```json
{
  "ok": true,
  "status": 200,
  "length": 1234,
  "evidence_ref": "exchange:123",
  "structured": {},
  "world_updates": {},
  "negative": null,
  "oracle": null
}
```

工具不直接决定 finding/proof；Collector 统一处理。

### 必需 adapter

1. `http` + raw socket；
2. `browser` capture→replay；
3. `source` 解析 handler/sink/condition；
4. `oracle` controls/stability/extraction；
5. `graph` note graph BFS/IDOR；
6. `race`；
7. `android runtime`；
8. `knowledge`（TscanPlus 只读）。

### 浏览器默认化

```text
浏览器信号/SPA/JS壳/MFA/登录
→ 自动绑定 browser 工具
→ capture 请求/响应/cookie/token
→ 自动生成 HTTP replay
→ worker 验证/提取
```

### 盲注/提取自动化

```text
run_oracle(action=plan/run/extract/chunk/apply/auto)
→ positive/negative ≥3
→ stable 才允许批量
→ unstable 自动换 oracle type
→ 分片提取 + epoch/session 绑定
```

---

## 3.5 Oracle / Source / Negative 闭环

### Oracle

```text
unstable → 记录 oracle_control_failed
→ 换 time/status/length/callback/file
→ 连续失败 → block hypothesis → switch mainline
```

不再在同一 oracle 上耗完整轮。

### Source

```text
handler → validation/condition → sink → output branch
→ oracle spec → exploit
```

没 source_map 不允许批量 payload。

### Negative

```text
404/401（非过期）/无差异 → auto negative
→ closure narrow/partial/closed
→ closed 方向阻止重复
→ 重复 closed → automatic hypothesis switch
→ target restart/epoch change → invalidated
```

---

## 3.6 代码审计能力提升

新增/强化：

- AST/CFG；
- interprocedural dataflow/taint；
- framework semantics；
- sanitizer/sink context；
- auth/tenant/role model；
- dependency/CVE/version mapping；
- patch diff/reachability；
- source → oracle → exploit 自动映射；
- 多语言：Java/Spring、Go、PHP、Python、JS、Android。

验收：

```text
从源码定位 sink + condition
→ 自动生成最小 PoC/oracle
→ 真实复现影响
→ accepted flag/impact
```

---

## 3.7 全谱攻防补齐顺序

P2/P3：

1. 网络/服务/端口/证书/pivot；
2. AD/Kerberos/NTLM/横向；
3. 云/容器/Serverless；
4. Android 动态/Frida/反模拟；
5. OAST/callback/内网 pivot；
6. 蓝队/防御验证：SIEM/EDR/ATT&CK/detection coverage；
7. 后渗透/提权/凭据/持久化。

但只有三类 Web 样板真正打穿后，才扩展这些。

---

## 3.8 模型策略

```text
planner/strategist/oracle_engineer/exploit_builder/verifier
  → 强模型

worker/browser/api 执行
  → 便宜模型
```

要求：

- `QS_STRONG_MODEL` / `QS_WEAK_MODEL` 可按环境配置；
- 每次模型切换必须 A/B 真实跑题；
- 不允许只靠 prompt 优化替代模型能力；
- 关键 oracle/exploit 步骤强制强模型；
- 记录 model_tier 与结果。

---

## 3.9 评测 KPI

Primary：

```text
accepted flag
score
time_to_flag
```

Secondary/informational：

```text
time_to_first_oracle
time_to_first_verified
time_to_first_impact_proven
mainline_switches
false_closure_rate
source_first_adherence
```

不再用“92 分工程能力”作为总能力分。

---

# 4. 实施路线（具体）

## Phase 0：冻结（立即）

- 不再新增模块/prompt/gate；
- 冻结 37 题基线；
- full pytest 全绿作为门槛；
- 任何改动单独提交并 A/B。

## Phase 1：收敛状态机（1 周）

- solver_controller 唯一 tick；
- task.py planner 只保留 controller 单一 prompt；
- terminal semantics 落地；
- mainline deadlock 回归测试；
- server/keeper/arena/lease 幂等恢复；
- hooks 失败可见；
- 删除/禁用未证明的 planner context。

验收：

```text
active mainline + terminal steps + new intent
→ promote 并派发 ≥1

no dispatchable intent
→ needs_replan，不是 goals_unmet

重复重启
→ 无重复 running/orphan
```

## Phase 2：三类样板做实（1–2 周）

固定任务：

- 盲命令注入；
- 主题模板 SSTI；
- 网关/关系图 IDOR。

每次只改一个能力点，只有 accepted flag 才算通过。至少 2/3 打穿后才允许扩展。

## Phase 3：真实能力设备化（2–4 周）

- Browser default；
- Oracle Auto；
- Source-first；
- Role handoff；
- 强/弱模型分工；
- 代码审计 dataflow/taint。

## Phase 4：全谱扩展

- Android 动态；
- race/PoW；
- 多租户 SQL/Presto/Spring；
- cloud/AD/pivot/OAST；
- 蓝队/防御验证。

---

# 5. 结论

## 当前问题一句话

> **QSight 的工程治理能力已经很强，但真实自主渗透能力仍停留在“发现线索/生成候选”的层面；同时复杂度、状态机碎片化、模型/工具上限、缺乏真实 A/B 闭环，让优化没有稳定转成解题率。**

## 解决方案一句话

> **以 TaskDirector + TaskState + NextAction + ObservationEnvelope 为唯一核心，冻结新功能，先修终态/恢复/死锁，只保留 accepted flag/time-to-flag 作为 KPI，用三类历史未解题逐项打穿，再扩展到全谱攻防。**

这不是再加几个模块，而是：

```text
降复杂度
→ 统一状态
→ 强制角色/工具 artifact
→ 真实样板验证
→ 逐层扩能力
```
