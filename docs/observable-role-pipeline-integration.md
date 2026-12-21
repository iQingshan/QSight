# 可观测失败 + 角色产物交接：接入清单

> 本文件是 `observable-role-pipeline` 的交付说明。**新模块 + 测试 + 以下接入已全部落地**
> （17:39–17:42，在 director-convergence 收尾 `task.py` 之后由本 agent 按 lead 指示应用；
> 只改 `plan()` 与 solver/worker/toolkit 的接线，未碰 task.py finalize/collect）。
> 行号按 17:42 的最终文件状态；若之后有改动，按代码文本匹配即可。

## 0. 已新增文件

| 文件 | 作用 |
|---|---|
| `qsight/core/hooks.py` | `safe_hook` / `safe_text`：可选认知钩子的失败可见包装（activity + fallback 计数 + 指标；不吞取消；日志坏掉也不崩任务） |
| `qsight/core/role_handoff.py` | 角色产物交接：`source_auditor→source_map`、`oracle_engineer→oracle_verdict`、`exploit_builder→exploit_chain`、`verifier→verdict`；worker 收口门禁 + solver 下一步门禁 + 回退/上限 |
| `tests/test_observable_role_pipeline.py` | 51 条测试；当前 `python -m pytest tests/test_observable_role_pipeline.py -q` → **51 passed** |

依赖关系：`hooks.py` 只依赖标准库；`role_handoff.py` 只依赖 `hooks` 之外的
`qsight.core.role_specialists`（复用其既有验收 schema/`check_acceptance`/`normalize_role`）。
两者均无循环依赖，可在 `task.py` / `worker.py` / `solver_controller.py` / `toolkit.py`
任意位置 import。

## 1. 新 API 速查

### hooks.py

```python
from qsight.core import hooks as _hooks

# 追加提示文本（最常用；失败返回 "" 且计数+活动；成功自动加 prefix）
system += await _hooks.safe_text(
    store, task_id, "world_state.render_context",
    module="qsight.core.world_state", attr="render_context",
    args=(store, task_id), kwargs={"limit": 6, "max_chars": 1000},
    source="qsight.core.world_state", kind="planner")

# 需要拿到完整结果/自定义降级值时
res = await _hooks.safe_hook(store, task_id, "solver_controller.tick",
                             module="qsight.core.solver_controller", attr="tick",
                             args=(store, task_id), kwargs={...}, default={})
val = res.value            # 失败时是 default；res.ok / res.fallback / res.error

# 读指标/计数（metrics 看板、评测、复盘）
m = await _hooks.hook_metrics(store, task_id)
# m = {"calls", "calls_ok", "fallback_count", "failures", "hooks": {name: {...}},
#      "last": {...}, "updated_at", "setting_key"}
n = await _hooks.fallback_count(store, task_id)
```

* 失败：返回 `default`；`store.add_activity(..., title="认知钩子降级：<name>", kind=...)`；
  settings `task.hooks.fallbacks.<task_id>` 累加 `fallback_count` 与按 hook 的
  `failures/last_error/last_error_type/last_at/source`；**成功路径零 DB 写入**。
* `safe_hook` 支持 `module` + `attr` + `args` + `kwargs`：**import 失败也会被记录**，
  所以替换时不必再在 `with suppress` 里写 import。
* 只捕获 `Exception`；`asyncio.CancelledError` / `KeyboardInterrupt` 原样抛出。
* 观测存储完全坏掉时：钩子仍返回 `default`，进程内计数仍 +1（`hook_metrics` 可读）。
* 活动标题常量 `hooks.ACTIVITY_TITLE == "认知钩子降级"`，可用
  `store.has_activity(task_id, "认知钩子降级")` 查。

### role_handoff.py

```python
from qsight.core import role_handoff as rh

# worker 收口（worker.settle 调）：缺产物 → 返回的 self_eval.done=False + blocked_by/next_hint
gate = await rh.enforce_worker_handoff(store, task_id, role, se, intent_id=iid, writes=writes)
se = gate["self_eval"]               # 必须写回/落库/传给 on_intent_finished
# gate["status"] in accepted|rejected|blocked|not_required|error

# solver 下一步（solver_controller._do_tick return 前调；或 task.py tick 后调）
result = await rh.gate_solver_tick(store, tid, result)
# 缺上游产物时：result["action"]/["next_action"] 被改写为回退动作（owner_role=最早缺产物角色），
# result["gates"] 追加 {"gate":"role_handoff","allowed":False,...}，result["errors"] 记原因，
# result["role_handoff"] = 决策；已持久化 pending/handoff_backs 计数。

# 只查下一步（不改 tick）
d = await rh.gate_next_action(store, tid, action)   # owner_role 显式优先；否则通用 select_role 推断
# d = {"gated", "role", "allowed", "status": allowed|handoff_back|bypass|not_required,
#      "handoff_back_to", "required_artifact", "missing", "next_hint", "count", ...}

# 观测/提示
state = await rh.load_state(store, tid)             # artifacts/pending/rejections/handoff_backs/counters
ctx = await rh.render_context(store, tid, max_chars=800)   # 给 planner 的账本块（无记录返回 ""）
block = rh.prompt_block(role)                       # 给角色 worker 的 finish_intent.artifacts 说明
```

产物来源（二选一，均复用现有 `role_specialists` 验收定义）：

1. **最小产物**：`self_eval["artifacts"][<canonical>]`（或顶层同名键）：
   * `source_map`：`entrypoints/sinks/files/dataflow/candidates/root` 至少一项非空 + 证据
     （`evidence_refs`/`file_line`/`source_refs`/`request` 等）；
   * `oracle_verdict`：`positive` + `negative` 必填；`trace`/`stable`/`observations`/… 至少一项，
     且 `trace`/`evidence_refs`/`evidence` 等证据非空；
   * `exploit_chain`：`target` 必填；`proof_refs`/`proof`/`state_before`/`state_after` 等至少一项
     且证据非空；
   * `verdict`：`level` 必填；`disposition`/`impact_type`/`confidence`/`evidence_refs` 等至少一项
     且证据非空。
2. **完整验收产物**：`artifacts` 里给出 `role_specialists.acceptance_artifacts(role)` 全部 id
   （source_inventory+dataflow+runtime_check / oracle_design+calibration+extraction /
   exploit_plan+execution_trace+impact_proof / claim_under_test+replay+verdict），
   直接过 `role_specialists.check_acceptance(role, bundle)`（每件都要 `evidence_refs`）。

门禁语义：

* 非四角色（worker/strategist/browser_client/critic/…）→ `gated=False`，不要求产物。
* 四角色且 `done=false` → 放行（合法受阻交回），只记 `blocked` 计数，**不要求产物**。
* 四角色且 `done=true` 缺产物 → worker 侧拒绝：`done→false`、`downgraded=True`、
  `blocked_by` 写明缺哪个产物与字段、`next_hint` 给出提交格式、`failure_kind` 缺省为
  `premise`、`role_handoff` 记录 `retry_role/handoff_back`；写 activity
  `角色交接被拒：<role> 缺 <artifact>`、`pending` + `rejections` + 计数；**不写 artifacts**。
* 产物通过 → 写 `artifacts[role]`（含 `artifact_data/evidence_refs/via/intent_id/keys`）、
  清该角色 `pending`/`handoff_backs`、写 activity `角色交接通过：<role> → <artifact>`。
* solver 侧：目标角色是 `source_auditor` → 无上游，直接放行；`oracle_engineer` 需
  `source_map`；`exploit_builder` 需 `oracle_verdict`；`verifier` 需 `exploit_chain`。
  缺上游时回退给**最早缺产物**的上游角色（如缺 source_map → 回退 source_auditor，而不是
  oracle_engineer）。同一目标角色连续回退 `max_handoff_back=3` 次后放行并标 `bypass`
  （写 `角色交接回退达上限` 活动），避免黑盒任务被永久卡死。
* 角色解析：`owner_role` → `action["owner_role"]/["role"]/["specialist"]` →
  `action["intent"]["role"]` → `role_specialists.select_role(action/summary/technique 文本)`；
  显式非门禁角色（如 `"worker"`）会**压住**推断，不误拦。`infer=False` 可关闭推断。

## 2. 接入 Step A：`toolkit.py` — 让 worker 能提交 `artifacts`

`finish_intent` 目前没有产物参数；没有这一步，任何门禁角色带 `done=true` 都会因为
「没地方交产物」被拒。改两处（当前 `toolkit.py` 约 1380 / 1687 / 1773 / 1807 行）：

### A1. `FinishArgs` 增加字段

```python
class FinishArgs(BaseModel):
    ...
    oracle: str = Field(
        default="",
        description="这次判定用了什么客观信号：时延/状态/长度/回连/数据内容/状态变化/flag")
    # ↓ 新增
    artifacts: dict = Field(
        default_factory=dict,
        description="角色交接产物（角色门禁用；普通意图可留空）。按角色提交："
                    "source_auditor→{'source_map': {'entrypoints': [...], 'sinks': [...], "
                    "'evidence_refs': ['src/a.py:42']}}；"
                    "oracle_engineer→{'oracle_verdict': {'positive': '...', 'negative': '...', "
                    "'trace': [...], 'stable': true}}；"
                    "exploit_builder→{'exploit_chain': {'target': '...', 'proof_refs': [...]}}；"
                    "verifier→{'verdict': {'level': 'impact-proven', 'disposition': 'keep', "
                    "'evidence_refs': [...]}}。也可给 role_specialists 完整验收产物。")
```

### A2. `finish_intent` 签名 + `se` 落 self_eval

```python
async def finish_intent(ctx: Any, done: bool = True, evidence: str = "",
                        blocked_by: str = "", next_hint: str = "",
                        confidence: float = 0.5, refuted: str = "",
                        confirmed: str = "", failure_kind: str = "",
                        state_before: str = "", state_after: str = "",
                        oracle: str = "", artifacts: dict | None = None) -> str:
```

在 `se = {...}` 之后、`ctx.extra["self_eval"] = se`（约 1807 行）之前加：

```python
    if artifacts:
        # 角色产物交接：原样带进 self_eval，worker.settle 的 role_handoff 门禁会校验。
        se["artifacts"] = dict(artifacts)
```

（`_tool` 会按签名过滤参数；`FinishArgs` 的 `artifacts` 会作为 kwarg 传给 `finish_intent`，
无需改 `Spec`。）

## 3. 接入 Step B：`worker.py` — 告诉角色要交什么，并在 settle 强制

当前 `worker.py` 约 810–819（角色提示）与 1124–1134（self_eval 定稿后、`if iid:` 前）。

### B1. `prepare` 追加产物要求（放在角色 prompt 块之后）

```python
        _role = str((getattr(ctx, "extra", None) or {}).get("role") or "")
        if _role and _role != "worker":
            with contextlib.suppress(Exception):
                ...  # 现有 roles.render 块保持不动
                if _rp:
                    system += "\n\n" + _rp

            # ↓ 新增：角色交接产物契约（finish_intent.artifacts），失败可见。
            from qsight.core import hooks as _hooks_w
            from qsight.core import role_handoff as _rh_w

            _rhb = await _hooks_w.safe_hook(
                ctx.store, ctx.task_id, "role_handoff.prompt_block",
                module="qsight.core.role_handoff", attr="prompt_block", args=(_role,),
                default="", source="qsight.core.role_handoff", intent_id=intent.get("id") or 0)
            if isinstance(_rhb.value, str) and _rhb.value:
                system += "\n\n" + _rhb.value
```

> 说明：`iid` 在 `prepare` 已定义，也可用 `iid`；上面用 `intent.get("id")` 只是避免
> 依赖行号。非门禁角色 `prompt_block` 返回 `""`。

### B2. `settle` 收口门禁（放在 `se` 定稿之后、`if iid:` 之前）

```python
        # 角色产物交接门禁（docs/343 P1-2）：done=true 必须交付本角色最小产物；
        # 缺则 done→false + blocked_by/next_hint（退回本角色补齐），并落 activity/账本。
        _role_gate = str((getattr(ctx, "extra", None) or {}).get("role") or "")
        if _role_gate and _role_gate != "worker":
            from qsight.core import hooks as _hooks_s
            from qsight.core import role_handoff as _rh_s

            _gate_res = await _hooks_s.safe_hook(
                ctx.store, ctx.task_id, "role_handoff.enforce_worker_handoff",
                module="qsight.core.role_handoff", attr="enforce_worker_handoff",
                args=(ctx.store, ctx.task_id, _role_gate, se),
                kwargs={"intent_id": iid, "writes": writes},
                default=None, source="qsight.core.role_handoff", intent_id=iid)
            if (isinstance(_gate_res.value, dict)
                    and isinstance(_gate_res.value.get("self_eval"), dict)):
                se = _gate_res.value["self_eval"]
                if se.get("handoff_failure"):
                    # 让 _ingest_results 不把“被拒的 done=true”当 completed 证据回写
                    # （它按 done or terminal in (completed, done) 判断；不改的话证据仍会入账）。
                    reason = "handoff_back"
```

之后现有 `if iid:` 块会用新 `se` 写 `detail` / payload `self_eval`，并传给
`exploit_builder.on_intent_finished`（它读到 `blocked_by` / `failure_kind` 会把该步骤按
失败处理，不会误推进）；无需再改。`se` 里已带 `role_handoff`，collect 可见。
`reason` 是 `settle` 开头定义的局部变量（当前约 1123 行），改成 `"handoff_back"` 只会让
`detail`/`terminal` 标为交接回退；已核对 task/collect 只有 `paused_by_mainline` 等少数
terminal 特判，无副作用。

## 4. 接入 Step C：`solver_controller.py` — 下一步门禁 + 现有 suppress 可观测

### C1. `_do_tick` 返回前套角色门禁（当前约 2006–2035 行）

在 `result: dict[str, Any] = {...}` 构造完、`return result` 之前插入：

```python
    # 角色产物交接门禁（docs/343 P1-2）：缺上游产物 → 把下一步改写为回退给最早缺产物
    # 的上游角色；不改已持久化的阶段/探针计数，只改返回给 planner 的 action/gates/errors。
    _rh_gate = await _hooks.safe_hook(
        store, tid, "role_handoff.gate_solver_tick",
        module="qsight.core.role_handoff", attr="gate_solver_tick",
        args=(store, tid, result), default=result,
        source="qsight.core.role_handoff", kind="planner")
    if isinstance(_rh_gate.value, dict):
        result = _rh_gate.value
    return result
```

文件顶部加 `from qsight.core import hooks as _hooks`（在标准库 import 之后即可；hooks
只依赖标准库，不会引入环）。

### C2. 把 solver_controller 里剩下的关键 `contextlib.suppress` 换成 `_hooks.safe_hook`

当前 8 处 suppress 中，认知/状态相关的这几处建议替换（其余如 `_parse_precondition_text`
/ `_summarize_analysis` 的解析兜底属于纯容错，可后置）：

1. `_ingest_results`（约 1535–1537）：

```python
    ingested_summary: dict[str, Any] = {}
    if results:
        _ing = await _hooks.safe_hook(
            store, tid, "solver_controller.ingest_results",
            module="qsight.core.solver_controller", attr="_ingest_results",
            args=(store, tid, results, state), kwargs={"source": source},
            default={}, source="qsight.core.solver_controller", kind="planner")
        if isinstance(_ing.value, dict):
            ingested_summary = _ing.value
```

2. 刷新主线（约 1652–1654）：

```python
        elif call_round:
            _ml_ref = await _hooks.safe_hook(
                store, tid, "solver_controller.refresh_mainline",
                module="qsight.core.exploit_builder", attr="get_mainline",
                args=(store, tid), default=None,
                source="qsight.core.exploit_builder", kind="planner")
            if isinstance(_ml_ref.value, dict):
                final_ml = _ml_ref.value
```

3. blocked 后刷新假设（约 1678–1683）：

```python
    if call_round and final_status == "blocked" and not recovered:
        _he_ref = await _hooks.safe_hook(
            store, tid, "solver_controller.refresh_hypotheses",
            module="qsight.core.hypothesis_engine", attr="sync",
            args=(store, tid),
            kwargs={"brief": brief_text or None, "goal": goal or brief_text[:400],
                    "scope": scope},
            default=he_doc, source="qsight.core.hypothesis_engine", kind="planner")
        if isinstance(_he_ref.value, dict) and _he_ref.value:
            he_doc = _he_ref.value
        if isinstance(he_doc.get("next_action"), Mapping):
            he_next = dict(he_doc.get("next_action") or {})
            analysis["hypotheses"]["next"] = { ... 原样 ... }
```

4. 探针标记假设（约 1857–1860）：

```python
            if _h_status == "new":
                await _hooks.safe_hook(
                    store, tid, "solver_controller.note_probe",
                    module="qsight.core.hypothesis_engine", attr="note_probe",
                    args=(store, tid, hid),
                    kwargs={"reason": "Task Solver Controller 选择为证据探针"},
                    default=None, source="qsight.core.hypothesis_engine", kind="planner")
```

5. tick 活动日志（约 1985–1994）：原 `with contextlib.suppress` 里的
   `await store.add_activity(...)` 包成闭包：

```python
    async def _tick_activity() -> None:
        if (now_tick == 1 or stage_advanced or recovered
                or chosen_kind in (ACTION_WRAPUP, ACTION_START_MAINLINE)):
            await store.add_activity(... 原参数不变 ...)

    await _hooks.safe_hook(store, tid, "solver_controller.activity", _tick_activity,
                           default=None, source="qsight.core.solver_controller",
                           kind="planner")
```

## 5. 接入 Step D：`task.py` — 替换 `plan()` 的静默认知钩子 + 接 role handoff 上下文

> director-convergence 已把 `solver_controller.tick` 提到 `_base_system` 之后、旧上下文
> 之前（约 2022–2040），并把旧块文本设为丢弃区；下面只改**执行逻辑**为 `safe_hook`/
> `safe_text`，**不改变** director 的收敛结构。当前行号 2022–2191 / 3017–3056。

### D1. 顶部 import（现约 45 行附近）

```python
from qsight.core import hooks as _hooks
```

### D2. solver tick + render（当前 2023–2035 行整段替换）

```python
        _solver_tick: dict[str, Any] = {}
        _solver_block = ""
        _tick_res = await _hooks.safe_hook(
            store, task_id, "solver_controller.tick",
            module="qsight.core.solver_controller", attr="tick",
            args=(store, task_id),
            kwargs={"goal": goal, "scope": scope, "settings": settings, "source": "plan"},
            default={}, source="qsight.core.solver_controller", kind="planner")
        if isinstance(_tick_res.value, dict):
            _solver_tick = _tick_res.value
        if _solver_tick:
            _ren_res = await _hooks.safe_hook(
                store, task_id, "solver_controller.render",
                module="qsight.core.solver_controller", attr="render",
                args=(_solver_tick,), kwargs={"max_chars": 2200},
                default="", source="qsight.core.solver_controller", kind="planner")
            if isinstance(_ren_res.value, str):
                _solver_block = _ren_res.value
```

（`solver_controller` 的 import 可留可删；后面回退块不再需要局部 import。
`_controller_mode = bool(_solver_block)` 不变。`role_handoff.gate_solver_tick` 已在
Step C1 里让 `_solver_tick` 的 `next_action` 变成回退动作，因此 `render` 直接显示回退。）

### D3. 回退块（当前 2145–2163 行整段替换）

```python
        _loop: dict[str, Any] = {}
        if _solver_tick:
            _loop = _solver_tick.get("mainline_round") or {}
            if not _solver_block:
                system += await _hooks.safe_text(
                    store, task_id, "exploit_builder.render_context",
                    module="qsight.core.exploit_builder", attr="render_context",
                    args=(store, task_id), kwargs={"max_chars": 1200},
                    source="qsight.core.exploit_builder")
        else:
            _pr = await _hooks.safe_hook(
                store, task_id, "exploit_builder.planner_round",
                module="qsight.core.exploit_builder", attr="planner_round",
                args=(store, task_id),
                kwargs={"goal": goal, "owner": "main", "source": "plan"},
                default={}, source="qsight.core.exploit_builder", kind="planner")
            _loop = _pr.value if isinstance(_pr.value, dict) else {}
            system += await _hooks.safe_text(
                store, task_id, "exploit_builder.render_context",
                module="qsight.core.exploit_builder", attr="render_context",
                args=(store, task_id), kwargs={"max_chars": 1200},
                source="qsight.core.exploit_builder")
```

### D4. 逐个把 `with contextlib.suppress(Exception): ... system += "\n\n" + _x` 替换为 `safe_text`

1. **世界状态**（当前 2127–2132，`_ws.render_context`）：

```python
        system += await _hooks.safe_text(
            store, task_id, "world_state.render_context",
            module="qsight.core.world_state", attr="render_context",
            args=(store, task_id), kwargs={"limit": 6, "max_chars": 1000},
            source="qsight.core.world_state")
```

2. **source_first**（当前 2133–2139）：

```python
        system += await _hooks.safe_text(
            store, task_id, "source_first.planner_context",
            module="qsight.core.source_first", attr="planner_context",
            args=(store, task_id),
            kwargs={"workdir": getattr(ctx, "workdir", None),
                    "brief": f"{goal}\n{scope}", "max_chars": 1800},
            source="qsight.core.source_first")
```

3. **hypothesis_engine**（当前 2174–2180）：

```python
        system += await _hooks.safe_text(
            store, task_id, "hypothesis_engine.planner_context",
            module="qsight.core.hypothesis_engine", attr="planner_context",
            args=(store, task_id),
            kwargs={"goal": goal, "scope": scope, "max_chars": 1400, "limit": 3},
            source="qsight.core.hypothesis_engine")
```

4. **world_reasoner**（当前 2181–2187）：

```python
        system += await _hooks.safe_text(
            store, task_id, "world_reasoner.planner_context",
            module="qsight.core.world_reasoner", attr="planner_context",
            args=(store, task_id), kwargs={"brief": f"{goal}\n{scope}", "max_chars": 1200},
            source="qsight.core.world_reasoner")
```

5. **oracle_lab**（当前 2188–2191）：

```python
        system += await _hooks.safe_text(
            store, task_id, "oracle_lab.render_oracle_context",
            module="qsight.core.oracle_lab", attr="render_oracle_context",
            kwargs={"max_chars": 450}, source="qsight.core.oracle_lab")
```

6. **brief_hypotheses**（当前 2121–2126；需要先 analyze 再 render，用闭包）：

```python
        def _brief_ctx() -> str:
            from qsight.core import brief_hypotheses as _bh
            return _bh.render_context(_bh.analyze_brief(f"{goal}\n{scope}"), limit=1200)

        system += await _hooks.safe_text(
            store, task_id, "brief_hypotheses.render_context", _brief_ctx,
            source="qsight.core.brief_hypotheses")
```

7. **attack_chain**（当前 3017–3023）：

```python
        system += await _hooks.safe_text(
            store, task_id, "attack_chain.render",
            module="qsight.core.attack_chain", attr="render",
            args=(store, task_id), source="qsight.core.attack_chain")
```

> 其余块（event_log、hypotheses、RAG recall、coverage、funnel、`_pc.*` 提示、深度模式等）
> 仍可保留 `suppress` 或按同一范式后置替换；**上述 7 类 + solver tick/render + 回退块**
> 是 docs/345 点名的认知决策链。`_pc.*` 很多是同步/多变量副作用块，若也要全部可观测，
> 用 `safe_hook` 包一个闭包即可（不要把 import 放到 guard 外）。

### D5. 把角色交接账本接入 planner prompt（当前 3053–3056 `PLANNER_GATE_HINT` 之后）

```python
        # 角色产物交接账本（docs/343 P1-2）：已通过/待补齐/回退计数。controller 模式下
        # 也保留：solver 的 NextAction 已由 gate_solver_tick 改写为“先交给上游角色补齐”。
        system += await _hooks.safe_text(
            store, task_id, "role_handoff.render_context",
            module="qsight.core.role_handoff", attr="render_context",
            args=(store, task_id), kwargs={"max_chars": 800},
            source="qsight.core.role_handoff")
```

（必须放在 controller 重建 `system` **之后**；否则会被 `_base_system` 覆盖丢掉。）

### D6. 可选：collect 里的 solver ingest / exploit 闭环

`collect()` 现由 goal-terminal-semantics 在改；若也要可观测，按同法替换：

```python
        _ing = await _hooks.safe_hook(
            store, task_id, "solver_controller.ingest_results",
            module="qsight.core.solver_controller", attr="ingest_results",
            args=(store, task_id, results), kwargs={"source": "collect"},
            default={}, source="qsight.core.solver_controller", kind="planner")
```

（`exploit_builder.on_intent_finished`、`derive_next_intents` 等循环同理用 `safe_hook` 包
闭包；等 collect 稳定后再做。）

## 6. 可选：metrics / 看板暴露

不改也不影响功能；若要像 capability metrics 一样可见，可在 `core/metrics.task_metrics`
或 `/api/metrics` 聚合处加：

```python
from qsight.core import hooks as _hm
hm = await _hm.hook_metrics(store, task_id)
out["hook_fallbacks"] = {
    "count": hm["fallback_count"],
    "by_hook": {k: v["failures"] for k, v in hm["hooks"].items()},
    "last": hm["last"],
}
rh_state = await rh.load_state(store, task_id)
out["role_handoff"] = {
    "artifacts": sorted(rh_state.get("artifacts") or {}),
    "pending": rh_state.get("pending") or {},
    "counters": rh_state.get("counters") or {},
}
```

评测/复盘可直接查询：
* 活动：`title LIKE '认知钩子降级：%'`、`'角色交接被拒：%'`、`'角色交接回退：%'`；
* settings：`task.hooks.fallbacks.<task_id>`、`task.role_handoff.<task_id>`。

## 7. 验证

```powershell
python -m pytest tests/test_observable_role_pipeline.py -q          # 51 passed
python -m pytest tests/test_role_specialists.py tests/test_solver_controller.py -q  # 回归
```

接入后可加两条集成断言（可放进 `tests/test_observable_role_pipeline.py` 末尾）：
1. `read_text(qsight/graphs/task.py)` 在 `plan()` 段内不再对
   `world_state.render_context` / `hypothesis_engine.planner_context` /
   `world_reasoner.planner_context` / `solver_controller.tick` 使用 `contextlib.suppress`，
   而是出现 `safe_hook` / `safe_text`；
2. 真实 `solver_controller.tick` 返回带 `role_handoff` 闸门（可在现有 solver controller
   测试上加一条：`assert any(g["gate"] == "role_handoff" for g in tick["gates"])` 当 action
   文本命中门禁角色时）。

## 8. 已确认的行为细节（评审时可能关心）

* **不误伤普通动作**：`gate_solver_tick` 只对 `kind in {mainline_step, evidence_probe}`
  且解析出的角色属于四门禁角色生效；`wrapup/none/start_mainline` 直接跳过；文本推断为空
  （如“探测 /login 的响应差异”）→ `gated=False`。已用参数化测试钉住。
* **不永久卡死**：连续回退上限 `DEFAULT_MAX_HANDOFF_BACK = 3`；达到后 `status="bypass"`，
  写 `角色交接回退达上限` 活动并 `counters.bypass+1`，动作放行；产物补齐/通过后回退计数清零。
* **不丢已有证据**：worker 拒绝只改 `done/downgraded/blocked_by/next_hint/failure_kind/
  role_handoff/handoff_failure`，保留原 `evidence/confidence/refuted/confirmed` 等字段；
  完整验收产物与最小产物都能通过；空字段/无证据（仅 `{}` 或只给 `done=true`）被拒。
* **重复/幂等**：重复调用 `gate_solver_tick` 不会叠加 `role_handoff` 闸门；重复回退计数
  持久化在 `handoff_backs`；产物通过清 `pending`；`record_artifact` 走同一校验/落账路径。
* **store 故障**：`hooks` 日志/计数失败仍返回降级值并在进程内保留计数；`role_handoff`
  读写失败不抛错（worker 仍拒绝缺产物；solver 读不到账本时保守回退；已测）。
* **取消/中断**：`safe_hook` 不吞 `asyncio.CancelledError`；已测。
