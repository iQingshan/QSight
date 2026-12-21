# docs/345 · 适配 QSight 当前架构的收敛方案

时间：2026-12-18
背景：实际评测 12/37、6200/22210；`bctf2026-17` 因 active mainline 无 active step 被误判 `goals_unmet`；三题无限时 20min 无结果；62 findings → 5 verified → 3 impact-proven。

## 0. 核心原则

**不再新增并行模块，不再靠追加 planner prompt。**

QSight 已有足够多的概念和组件；当前要做的是：

```text
保留现有执行骨架
但把所有决策收口到一个 TaskDirector
所有其他模块只成为它的状态/工具/读数
```

目标架构：

```text
Manager / Arena / Leases      → 只负责资源、容器、调度、恢复
TaskRunner                    → 只负责驱动一轮循环
TaskDirector                  → 唯一决策者：下一 action 是什么
StateStore / WorldState       → 唯一任务状态
Worker (LangGraph)            → 只执行一个 typed directive
RoleRouter                    → 只选择执行角色/工具集
Tool Adapters                 → 返回结构化 Observation
Evidence/Proof/Flag           → 只做结果验收
```

---

# 1. 当前架构的真实问题

## 1.1 现在不是“一个大脑”，而是多套局部大脑

目前同时影响下一步决策的东西：

- planner 输出；
- hypothesis_engine；
- world_state / world_reasoner；
- exploit_builder `planner_round` / `gate_plan_items`；
- solver_controller.tick；
- oracle_lab/oracle_gate；
- source_first / domain playbooks；
- negative_evidence；
- role/tool gates；
- collector 的 goal 收口；
- Arena 的 watcher/retry/yield。

同一个任务，可能有多种“下一步”：

```text
controller 说 run_mainline_step
gate_plan_items 说 paused
planner 说 5 个新 intent
collector 说 no active step → goals_unmet
Arena 说 rich retry
```

结果就是：

- 任务状态不一致；
- 正确方向可能被门禁 pause；
- 错误方向可能继续运行；
- 一次 bug 就能把可解题变成 `goals_unmet`。

## 1.2 目前大量新增能力只停留在“建议层”

- hypothesis/world/domain/source context 被直接拼进 planner prompt；
- worker 不一定按建议执行；
- oracle 发现 unstable 后没有自动切换；
- source-first 只提供 checklist；
- negative evidence 若没自动写回，planner 仍然重复；
- role prompt 只是路由，未形成 artifact 流水线。

## 1.3 状态和终态语义混乱

`bctf2026-17` 错误：

```text
mainline=active
steps 全 terminal
new intents → attach pending → 未 promote
→ 放行 0
→ goals_unmet（stopped）
```

`goals_unmet` 当前既可能表示：

- 真的无解；
- 暂时无可用 intent；
- 状态机死锁；
- 被门禁全部暂停。

这个语义必须拆开。

## 1.4 工具层还主要是“文本调用”

- 工具多返回长文本；
- worker 从中解析结果；
- negative/oracle/world state 没有统一自动回写；
- 失败被 `contextlib.suppress(Exception)` 静默吞掉；
- 很难定位是工具失败、状态过期、还是模型推理失败。

## 1.5 模型能力和任务难度不匹配

现有模型在：

- 源码/业务逻辑/静态逆向中等题：可解；
- 多步状态链、盲注提取、协议/密码、Android 运行时、race/PoW、多租户：弱。

增加提示无法补足这些能力。需要：

- 强模型做 planner/oracle/exploit；
- 便宜模型做 worker；
- 领域能力以可执行 adapter 落地。

---

# 2. 目标架构（基于现有代码，不重写平台）

```text
┌──────────────────────────────────────────┐
│  Manager / Arena / LeaseGuard            │
│  只负责：任务生命周期、容器、槽位、恢复    │
└───────────────────┬──────────────────────┘
                    │ task_id / lease / container
┌───────────────────▼──────────────────────┐
│  TaskRunner                               │
│  只负责：调用 Director、执行一次 tick      │
└───────────────────┬──────────────────────┘
                    │
┌───────────────────▼──────────────────────┐
│  TaskDirector (solver_controller)         │
│  唯一决策者                                │
│  - load task state                       │
│  - update hypothesis/world/negative      │
│  - choose one NextAction                 │
│  - stage budget / auto switch            │
└───────┬─────────────────┬────────────────┘
        │                 │
┌───────▼────────┐ ┌──────▼───────────────┐
│ State Service  │ │ RoleRouter           │
│ WorldState +   │ │ 根据 NextAction 选角色│
│ Mainline +     │ │ 并绑定最小工具集       │
│ Hypothesis +   │ └──────┬───────────────┘
│ Oracle/Negative│        │
└───────┬────────┘        │
        │        ┌────────▼────────────┐
        │        │ Worker (LangGraph)   │
        │        │ execute directive    │
        │        └────────┬────────────┘
        │                 │
        │        ┌────────▼────────────┐
        │        │ Tool Adapters        │
        │        │ http/browser/source  │
        │        │ oracle/race/graph... │
        │        └────────┬────────────┘
        │                 │
        │       ObservationEnvelope
        │                 │
        └─────► Collector / StateUpdate
                         │
                  Evidence/Proof/Flag
```

---

# 3. 唯一状态模型

建议在现有 settings/task_memo 基础上合并为单任务状态对象：

```json
{
  "task_id": "...",
  "epoch": 3,
  "stage": "recon|model|exploit|verify|impact|wrapup",
  "round": 4,
  "world": {
    "services": [],
    "routes": [],
    "sessions": [],
    "workspaces": [],
    "graph": []
  },
  "hypotheses": [],
  "mainline": {
    "id": "ml-1",
    "status": "active",
    "current_hypothesis": "H1",
    "steps": []
  },
  "negative": [],
  "oracles": [],
  "evidence": [],
  "budget": {
    "time_s": 0,
    "stage_ticks": 0,
    "mainline_switches": 0
  }
}
```

约束：

- 所有组件都只能通过 `TaskDirector.apply(result)` 修改这个状态；
- 其他模块不得各自 `set_setting` 决定 task 状态；
- `world_state`/`hypothesis_engine`/`exploit_builder` 现有 API 可以保留，但作为状态子服务，而不是独立决策者。

---

# 4. NextAction Contract

Director 每轮只返回一个 typed NextAction：

```json
{
  "type": "mainline_step|evidence_probe|source_read|oracle_experiment|browser_capture|wrapup",
  "hypothesis_id": "H1",
  "step_id": "s3",
  "objective": "验证 render sink 是否消费 pack_name",
  "why": "当前主线唯一未满足前置",
  "preconditions": ["session_valid", "workspace_mounted"],
  "unmet_preconditions": ["workspace_mounted"],
  "expected_evidence": "render 返回 49 或服务端模板求值",
  "fail_criterion": "renders literal {{7*7}}",
  "role": "exploit_builder",
  "tools": ["http_request", "browser", "run_oracle"],
  "budget_s": 90
}
```

worker 只收到这个契约 + 必要证据引用，不接收十几个互相竞争的 planner context。

---

# 5. Director 决策规则

每轮伪代码：

```python
state = load_state(task_id)
ws = world_state.sync()
hyps = hypothesis_engine.sync(state, ws)
state = ingest_worker_results()
mainline = exploit_builder.planner_round(state, hyps)

if mainline has no active/pending step:
    promote pending
    if still none:
        recover from top hypothesis
        if none: wrapup with explicit reason

if mainline blocked:
    switch to next hypothesis (auto)
    max switches per stage

if current stage budget exhausted:
    advance stage / switch goal path

next_action = choose_one(mainline.current_step, hyps, ws, negative)
record tick
return next_action
```

硬规则：

1. 一个 mainline 只有 1 个 active step；
2. 最多 1–2 个 evidence-only probes；
3. active mainline 没有 active step → **先 promote，不得派 0**；
4. 无 intent → `needs_replan`，不是 `goals_unmet`；
5. only terminal:
   - `solved` (platform accepted)
   - `user_stop`
   - `window_end`
   - `explicit_budget_exhausted`
6. 每个 step 有 `expected_evidence` 和 `fail_criterion`；
7. 连续 N tick 无新事实/verified/oracle → fail step + switch hypothesis；
8. 所有异常/降级写 activity 和 metric，不静默。

---

# 6. Worker 与 RoleRouter

Worker 输出统一：

```json
{
  "ok": true,
  "observations": [
    {
      "kind": "http|source|oracle|graph|state",
      "target": "...",
      "evidence_ref": "exchange:123",
      "summary": "...",
      "structured": {},
      "negative": false
    }
  ],
  "fact_candidates": [],
  "finding_candidates": [],
  "next_suggestion": "..."
}
```

Collector 统一：

```text
ObservationEnvelope
  → facts / world_state / negative_evidence / oracle verdict
  → mainline evidence / step advance
  → hypothesis status
  → finding/proof/flag
```

角色：

```text
director → role_router
strategist      : 选 hypothesis/mainline
source_auditor  : 产出 source_map
oracle_engineer : 产出 oracle_verdict
exploit_builder : 产出 exploit_chain
browser_client  : 产出 browser_session+captures
verifier        : 独立 verdict
critic          : counterexample/alternative
```

强制交接：

```text
source_auditor source_map
→ oracle_engineer oracle_verdict
→ exploit_builder chain
→ verifier verdict
→ done/flag
```

没有上一阶段 artifact，下一阶段不得执行。

---

# 7. 工具层改造

## 7.1 ObservationEnvelope

所有工具适配器返回统一 JSON：

```json
{
  "ok": true,
  "status": 200,
  "length": 1234,
  "headers": {},
  "body_ref": "exchange:123",
  "structured": {},
  "evidence_ref": "exchange:123",
  "world_updates": {},
  "negative": null,
  "oracle": null
}
```

工具自身不决定 final/finding，只产生观察结果。

## 7.2 必需 adapter（先做最小集）

1. `http_request/raw socket`：基础；
2. `browser_adapter`：SPA/JS壳/登录/capture/replay；
3. `source_adapter`：read_file/readzip/handler→sink→condition；
4. `oracle_adapter`：run_oracle stable/fallback/chunk extraction；
5. `graph_adapter`：related/BFS/IDOR；
6. `race_adapter`：并发/幂等/replay harness；
7. `android_adapter`：JADX+动态+deep link（后续）；
8. `knowledge_adapter`：TscanPlus 只读检索（后续）。

不要新增一堆漏洞 scanner；新增的应是“可复用的执行/观测适配器”。

---

# 8. Oracle / Negative / Source 的统一接线

## Oracle

```text
run_oracle(plan)
→ positive/negative ≥3
→ stable?
    yes → extraction chunks
    no  → record oracle_failure, try fallback mode
→ auto submit flag if target is flag
```

## Source

```text
source adapter
→ handler → sink → condition lines
→ source_map artifact
→ must write to facts/world/mainline/hyp
→ only then batch payload / oracle
```

## Negative

```text
tool result
→ 404/401(no token expiry)/no diff
→ negative record with coverage
→ if closed: planner blocked direction
→ if repeated closed: block hypothesis, switch
```

---

# 9. 评测运行器收敛

保留：

- `Manager` 管 task lifecycle；
- `Arena` 管 challenge/container/score；
- `LeaseGuard` 管租约；
- `bench/recovery.py` 作为唯一恢复器。

要求：

```text
server 重启 → 读持久化 arena job → adopt 当前 running → 不重新 run
keeper → 调 resume/adopt，不无条件 start
每个 challenge 同时只有 1 个 canonical task
每个 task 只有一个 owner
```

终态：

```text
solved → outcome
user_stop
window_end
explicit_budget_exhausted
```

禁止：

```text
plan 0 intent → goals_unmet
mainline active + 0 step → paused all
arena running + DB task stopped
```

---

# 10. 实现顺序（具体到现有文件）

## 第 1 阶段：止损（1–2 天）

1. `exploit_builder.gate_plan_items`：
   - active mainline 无 active step → promote；
   - 加专门回归测试。
2. `task.py` / `goal_engine.py`：
   - 禁止 no-action 直接 goals_unmet；
   - 改为 needs_replan。
3. `solver_controller`：
   - 成为 plan 唯一 context 生产者；
   - 删除/禁用 task.py 中所有其他 `system +=` 的决策块（只保留通用安全提示）。
4. `contextlib.suppress`：
   - 所有 hook 包装为 `safe_step`，失败必须写 activity/metric。

## 第 2 阶段：统一状态与角色（3–5 天）

5. 用 `TaskState` 统一现有 settings（world/hypothesis/mainline/negative/oracle）；
6. collector 统一 ingest，不由每个模块自己写；
7. role_router 只接受 typed NextAction；
8. 强制 source_map → oracle_verdict → exploit_chain → verdict。

## 第 3 阶段：三类样板验证（1–2 周）

9. 盲命令注入；
10. 模板/SSTI；
11. 网关关系图/IDOR。

每个：

```text
固定任务与种子
固定 baseline
只改一个能力
真实从开始跑至 accepted flag
否则回滚
```

## 第 4 阶段：扩展

- Android runtime；
- Presto/Spring/cloud；
- race/PoW；
- OAST/pivot；
- 更多角色/技能扩展。

---

# 11. 验收指标

只把这些作为主 KPI：

```text
accepted flag 数
score
time_to_first_oracle
time_to_first_verified
time_to_first_impact_proven
time_to_flag
mainline_switches
false_closure_rate
source_first_adherence
needs_replan 次数
goals_unmet 原因分布
```

硬验收：

```text
同一 baseline 37题:
- 无得分回退
- 无 goals_unmet 门禁死锁
- 无重复 running/orphan
- 至少 2/3 历史未解题真实解出
- full pytest 绿灯
- 所有异常可追溯
```

---

# 12. 一句话

> **把 QSight 从“多个模块各自出建议、planner 汇总、worker 自由执行”改为“一个 TaskDirector 决定唯一 NextAction，Worker 只执行，Collector 统一写回，其余模块都是状态/工具服务”。**

这是适配当前 LangGraph + Store + Manager + Arena + Role 体系的最小改动方案，不需要重写平台；但它要求停止继续堆模块和提示。
