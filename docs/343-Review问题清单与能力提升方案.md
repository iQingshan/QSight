# docs/343 · Review：问题清单与能力提升方案

时间：2026-12-18
依据：新一轮评测 12/37、6200/22210；最近三题无限时运行 20 分钟无结果；`bctf2026-17` 被 `goals_unmet` 停止；以及本轮 P0/P1 实现代码。

## 1. Review 结论

当前最大的问题不是“能力模块不够”，而是：

> **多个状态机并存，但没有一个真正成为唯一权威；失败时状态机会互相误判，最后把“暂时没有可派发意图”当成“任务结束”。**

最典型的 bug：

- `bctf2026-17` mainline 仍 active，但 steps 全为 done/failed/superseded；
- 新 intents 挂到 pending 后没有 promote；
- 门禁报告 bound=0 / paused=5 / allowed=0；
- collector 宣布 `goals_unmet`；
- Arena 误以为任务自然结束；
- 其实任务还有高价值假设和 work 可做。

这说明：“策略模块”已经很多，但状态机一致性与推进逻辑仍有 P0 缺陷。

---

# 2. P0 问题

## P0-1 主线门禁死锁（已修，缺专门回归）

文件：`qsight/core/exploit_builder.py`

条件：

```text
mainline status = active
active step = None
pending step = None
new intents exist
```

旧逻辑：

```text
new intents → attach as pending
→ 不 promote
→ 全部 paused
→ step_out = []
→ task 收尾 goals_unmet
```

已在该轮加入 promote 修复，但仍需要：

- 专门回归测试：active mainline + only terminal steps + new raw intents → 至少 1 个 intent 被 active/promoted 并放行；
- `goals_unmet` 不应作为唯一收口理由；
- `planner no action` 应先进入 `needs_replan/recovering`，不是 `stopped`。

## P0-2 `goals_unmet` 语义过强

文件：`qsight/graphs/task.py`, `qsight/bench/arena.py`

当前：

```text
plan 无可用 intent → finalize → task stopped goals_unmet
```

问题：

- 不等于目标失败；
- 不等于资源耗尽；
- 可能只是门禁/调度暂时 0 意图；
- Arena 后续只能 rich-retry 或让位；
- 结果把“状态机 bug”显示成“任务失败”。

修正：

```text
goals_unmet 只能由显式用户停止/预算耗尽/无法继续条件产生
planner_no_action → needs_replan
mainline blocked → auto recovery / next hypothesis
```

## P0-3 任务/arena/keeper 恢复仍存在状态不一致

已实现恢复模块并通过 18 测试，但仍出现：

- `bctf2026-31` DB `stopped/user_stop`，arena 仍显示 running；
- 重启 server 后 manager 恢复旧任务，keeper 重启 arena 又接管/重排；
- 曾出现 6 running / orphan container；
- `bctf2026-17` 在 rich retry/yield 后最终 DB stopped goals_unmet。

要求：

- `arena job`、`task`、`lease` 三者的唯一 owner 必须可审计；
- `startup_consistency` 必须由 manager 和 keeper 共用；
- 任一 `task.stopped` 时，arena item 必须立即变为 terminal；
- 禁止“arena running 但 DB task 已 terminal”的状态；
- 评测结束统一 `window_end_cleanup`；
- 修复后加真实重启 E2E。

## P0-4 统一 controller 还未证明全面生效

新增 `qsight/core/solver_controller.py` + `task.py` 接入，但：

- 只有 13 个测试 + 脚本 planner integration；
- 还没有一场真实评测从开始到结束完全跑它；
- 仍存在旧的 `planner_round` fallback 路径；
- `gate_plan_items`、`planner`、controller 三处状态推进可能重复。

要求：

- 在一个可控任务里跑完整闭环；
- 记录 controller tick 的 chosen action、actual worker action、state transition；
- 检查是否出现“controller 建议 A，但实际 worker 派 B”；
- fallback 触发必须告警，不静默使用。

## P0-5 Oracle 不稳定后缺少自动修复

`bctf2026-14` 的 `run_oracle`：

```text
mode=diff  positive 0/3 negative 3/3
mode=match positive 0/3 negative 3/3
positive and negative outputs are identical
```

说明：

- Oracle 门禁工作正常（阻止错误批量）；
- 但系统不会基于这个失败自动设计新 oracle；
- worker 只是继续试，时间浪费。

修正：

```text
unstable → 记录 failure_kind=oracle_control
→ 从 fallback oracle list 中选下一个
→ 时间/状态/长度/回连/文件
→ 连续 N 次不稳定 → block hypothesis + 自动换线
```

## P0-6 验证漏斗仍很低

评测终局：

```text
62 findings
  verified 5
  impact-proven 3
```

候选太多、证明太少。说明：

- report_finding / retest 还是候选生成器；
- 没有强制“candidate 必须绑定 oracle / 影响物”；
- `goals_proven` / `goal_achieved` 与 finding verified 不总一致；
- 评分只看 flag，但 agent 的工作大量围绕 finding 数量。

修正：

- candidate 必须携带：验证 oracle、成功判据、失败判据、impact 目标；
- 无 oracle 的 candidate 自动降级为 note；
- flag/impact 验证优先级高于生成新候选。

---

# 3. P1 架构问题

## P1-1 规划上下文过载

`task.py` planner 拼接多个模块：

```text
brief_hypotheses
world_state
source_first
domain_playbooks
exploit_builder
oracle_lab
planner recall
attack_tree
tactic_cards
pentest_domains
hypothesis_engine
world_reasoner
...
```

问题：每个模块都只给“建议文本”，模型很难判断优先级。

修正：

- 统一由 `solver_controller.render()` 输出一个 `Next Action Contract`；
- 最多 4 段：
  1. 目标/已满足状态
  2. 当前假设（Top 3 + EV）
  3. 主线 step / next action
  4. 禁区 / 已关闭方向
- 其他模块只作为 controller 的数据源，不直接拼接 prompt。

## P1-2 角色只是路由/提示，不是流水线

已实现 7 角色，但实际 worker 仍可能：

- oracle/unstable 后自己做一般探索；
- source-first 后仍自己发 payload；
- 没有强制交接：Source Auditor → Oracle Engineer → Exploit Builder → Verifier。

修正：

```text
主要角色交接必须基于 artifact：
source_map
→ oracle_verdict(trace, positive, negative, stable)
→ exploit_chain(target, proof_refs)
→ verdict
```

没有 artifact，下一角色不得接收任务。

## P1-3 浏览器 adapter 刚落地，尚未真实任务验证

已有：

- browser_adapter；
- worker `browser` 工具；
- capture → report → replay；
- session export/import。

但：

- 新代码刚加载，最近一轮没有完整真实任务使用记录；
- 还没有“浏览器 → capture → HTTP replay → 后认证接口”的真实评测任务验证；
- browser_client 角色的触发、session handoff、超时/接管仍需实测。

修正：

- 对 SPA / JS 壳 / 登录 / MFA / 防爬样本做固定 E2E；
- 浏览器抓包自动生成 HTTP replay 证据，并进入 world_state；
- 没安装浏览器/失败时明确 fallback，不静默失败。

## P1-4 领域技能仍是“提示卡”，不是可执行能力

已覆盖：

- SSTI/theme；
- blind command extraction；
- graph IDOR；
- auth/business state；
- race/PoW；
- Android runtime；
- multi-tenant SQL。

但这些主要在 skill cards/prompt；缺可复用工具：

- 模板上下文探测；
- blind 提取；
- note graph BFS；
- race harness；
- Android 动态；
- Presto/SQL 多租户测试。

修正：

```text
技能卡 → tool adapter / deterministic workflow
```

## P1-5 关键异常全部 `contextlib.suppress(Exception)` 静默

`task.py` 每个 context 块都 suppress：

- solver_controller 失败 → 静默回退；
- hypothesis/world/source/tool hook 失败 → 静默无日志；
- 只能从行为异常中发现。

修正：

- 每个 hook 失败写 activity/metric，不只 suppress；
- “silent fallback 次数”作为 KPI；
- 重试/降级明确。

## P1-6 测试基线不绿

已知：

- `test_structure.py` 3 个行数棘轮失败；
- `_auto_cand` 未 await warning；
- 部分旧测试依赖 `.env` 的 operator takeover 设置；
- full suite 没有最终全绿报告。

修正：

- 先清零已知失败；
- CI 跑分层：core / runtime / API / browser / evaluation；
- 每次改动提供 full suite 或明确未跑范围。

---

# 4. P2 能力缺口

- Android 动态/反模拟/加密协议实际 adapter；
- Presto/Spring/Java 多租户；
- OAST / callback / 内网 pivot；
- VM/网络隔离；
- 真实浏览器/多 worker 压力与恢复；
- TscanPlus 知识库真正检索接入；
- 多入口资产的真实共享（非 planner 提示）；
- protocol/signing/JS 壳自动逆向。

---

# 5. 解决方案（按顺序）

## Step 1：先把状态机统一（1 周）

做出一个唯一入口：

```text
solver_controller.tick()
  ├─ load brief/hypothesis/world/negative
  ├─ choose next action
  ├─ enforce single mainline + stage budget
  ├─ return typed NextAction
  └─ record tick result
```

`task.py` 不再自己追加十余个 context；所有模块只通过 controller 读数据。

`NextAction`：

```json
{
  "type": "run_oracle|source_audit|http_request|browser|mainline_step|wrapup",
  "why": "...",
  "preconditions": [],
  "expected_evidence": "...",
  "fail_criterion": "...",
  "deadline_s": 60,
  "owner_role": "oracle_engineer"
}
```

## Step 2：修复所有终止条件（立即）

```text
no_active_step → promote / create step
no_dispatchable_intent → replan (not goals_unmet)
mainline blocked → auto recovery from hypothesis
unstable oracle → record failure, try next oracle
repeated closed → block direction
only truly:
  solved / user_stop / explicit budget_exhausted / window_end
  → terminal
```

## Step 3：强制角色流水线

```text
Strategist
  → Source Auditor (source_map)
  → Oracle Engineer (oracle_verdict)
  → Exploit Builder (chain + flag)
  → Verifier (independent proof)
  → Reporter
```

角色之间只接受结构化 artifact；缺 artifact 直接拒绝。

## Step 4：Oracle / 提取自动化

- stable positive/negative ≥3；
- fallback modes；
- chunked extraction；
- session/epoch binding；
- unstable 自动换 oracle；
- 失败写 negative + 降 hypothesis EV。

## Step 5：Browser / JS / Protocol 默认化

- browser signals → bind `browser` 工具；
- browser capture → network replay；
- SPA/JS/MFA/JS 壳不再用 HTTP 盲猜；
- Android runtime adapter 后补。

## Step 6：Negative Evidence 和 World State 真正驱动选择

- 工具结果自动回写；
- closed 方向不再派单；
- restart/address change 自动 invalidate；
- hypothesis precondition 不满足不得执行。

## Step 7：评测与回归

每轮必须输出：

```text
time_to_first_fact
time_to_first_oracle
time_to_first_verified
time_to_first_impact_proven
time_to_flag
mainline_switches
false_closure_rate
source_first_adherence
```

并保留：

- 17 死锁回归测试；
- 重启幂等 E2E；
- 一次真实端到端 controller 评测；
- full pytest 基线。

---

# 6. 最终建议

当前不要再继续加“更多 planner 提示”。

优先顺序只有四个字：

```text
统一 → 修复 → 强制 → 验证
```

1. **统一**：solver_controller 成为唯一调度大脑；
2. **修复**：无 active step、无 intent、goals_unmet、lease/arena 一致性；
3. **强制**：角色 artifact、oracle gate、source-first、negative evidence；
4. **验证**：用真实任务从开始到 flag 跑通，再谈能力提升。

否则会出现：

```text
策略模块很多
→ planner context 很长
→ 执行仍是旧状态机
→ bug 把可解任务判成 goals_unmet
→ 评测分数不升
```

## 结论

当前最严重的问题不是模型不聪明，而是：

> **状态机、控制器、角色和工具之间的契约还没有完全统一；一个“无 active 步骤”的局部状态就能把整道题判成 goals_unmet。**

解决能力差的关键，是先把 `NextAction → role artifact → oracle → proof → flag` 这条链路变成唯一、强制、可验证的状态机；再在此基础上扩展领域能力。
