"""零派发恢复（docs/343 P0-2 / docs/345 §5）。

planner 本轮没有可派发意图时，不把它当终态，而是按"主线 → 假设 → 恢复候选 →
重新规划"的顺序做一次通用恢复：

1. 有在途意图 → 等它们回收（needs_replan/wait_running）；
2. 主线缺失/closed → 用 hypothesis_engine 候选或目标文本起一条主线；
3. 主线 blocked → recover_stagnant_mainline（候选缺失时显式 unblock）；
4. 主线 active 但没有 active/pending 步骤（历史步骤全是 terminal）→ 用候选或目标
   新建一个步骤；
5. 再跑一次 gate（会 promote pending、恢复 paused、为 active 步骤自动建意图）；
6. gate 仍为 0 → 显式创建一条 needs_replan 意图并过同一道门禁。

只有所有恢复路径都失败（例如存储不可用）才返回 ``recovered=False``；调用方据此
进入有界重试，绝不直接写 goals_unmet。
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any

#: Default bounded wait when zero-dispatch meets still-live running intents.
WAIT_RUNNING_MAX_S = 3.0
WAIT_RUNNING_POLL_S = 0.5


def _candidate_first(cands: Any) -> dict[str, Any]:
    if isinstance(cands, list) and cands and isinstance(cands[0], dict):
        return cands[0]
    return {}


def _summary_for_replan(goal: str, cand: dict[str, Any], ml: dict[str, Any] | None) -> str:
    action = str(cand.get("action") or "").strip()
    if action:
        return action[:300]
    hyp = str(cand.get("hypothesis") or "").strip()
    if not hyp and isinstance(ml, dict):
        hyp = str(ml.get("current_hypothesis") or "").strip()
    target = (goal or str((ml or {}).get("goal") or "")).strip()[:100]
    if hyp:
        return f"重新规划：围绕假设「{hyp[:100]}」做一个可判定验证并记录证据"
    if target:
        return f"重新规划：围绕目标「{target}」换一个可判定方向并验证"
    return "重新规划：读取已有事实与响应，列出尚未验证的方向并做一次可判定验证"


def _expected_for_replan(cand: dict[str, Any], hyp: str) -> str:
    exp = str(cand.get("expected_evidence") or "").strip()
    if exp:
        return exp[:300]
    if hyp:
        return f"得到支持或反驳假设「{hyp[:100]}」的新事实/发现"
    return "得到可记录的新事实、响应差异或明确的否定结论"


def _replan_hypothesis(goal: str, cand: dict[str, Any], ml: dict[str, Any] | None) -> str:
    """换线/重规划时给新主线选一条非空假设（候选优先，其次目标文本）。"""
    hyp = str((cand or {}).get("hypothesis") or "").strip()
    if hyp:
        return hyp[:500]
    action = str((cand or {}).get("action") or "").strip()
    if action:
        return action[:500]
    target = str(goal or (ml or {}).get("goal") or "").strip()[:80]
    if target:
        return f"重新规划：围绕「{target}」换一个可判定方向并验证"
    return "重新规划：读取已有事实与响应，列出尚未验证的方向并做一次可判定验证"


async def _running_intents(store: Any, task_id: str) -> int:
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
            " AND kind='intent' AND state='running'", (task_id,))
        return int((row or {"c": 0})["c"] or 0)
    return 0


async def wait_for_running(
    store: Any,
    task_id: Any,
    *,
    max_wait_s: Any = WAIT_RUNNING_MAX_S,
    poll_s: Any = WAIT_RUNNING_POLL_S,
) -> dict[str, Any]:
    """Bounded wait for live running intents to finish or turn stale.

    A zero-dispatch round with still-running intents is in-flight work, not a
    recovery failure.  Poll for a bounded time; on each tick reclaim claims
    whose lease already expired (``requeue_stale_running``) so an orphaned
    running intent becomes ``open``/``cancelled`` instead of blocking forever.
    Returns ``{"running", "waited_s", "requeued", "cancelled"}``; ``running``
    is the count still live when the wait ended (0 means recovery may proceed).
    """
    tid = str(task_id or "")
    try:
        budget = max(0.0, float(max_wait_s))
    except (TypeError, ValueError):
        budget = float(WAIT_RUNNING_MAX_S)
    try:
        poll = max(0.01, float(poll_s))
    except (TypeError, ValueError):
        poll = float(WAIT_RUNNING_POLL_S)
    started = time.monotonic()
    requeued: list[int] = []
    cancelled: list[int] = []
    running = await _running_intents(store, tid)
    while running > 0:
        elapsed = time.monotonic() - started
        remaining = budget - elapsed
        if remaining <= 0:
            break
        await asyncio.sleep(min(poll, remaining))
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp

            rec = await _cp.requeue_stale_running(store, tid)
            if isinstance(rec, dict):
                requeued.extend(int(x) for x in (rec.get("requeued") or []))
                cancelled.extend(int(x) for x in (rec.get("cancelled") or []))
        running = await _running_intents(store, tid)
    return {
        "running": running,
        "waited_s": round(time.monotonic() - started, 3),
        "requeued": requeued,
        "cancelled": cancelled,
    }


async def recover_from_zero_dispatch(
    store: Any,
    settings: Any,
    task_id: Any,
    *,
    goal: str = "",
    reason: str = "no_dispatchable_intents",
) -> dict[str, Any]:
    """尝试把"本轮 0 条可派发意图"恢复成至少一条可派发意图/在途等待。

    返回 ``{"action", "recovered", "recovery_possible", "items", "steps", ...}``。
    ``items`` 非空时调用方应直接 fanout 派发（已完成门禁绑定）。
    """
    tid = str(task_id or "")
    out: dict[str, Any] = {
        "action": "noop",
        "recovered": False,
        "recovery_possible": False,
        "reason": str(reason or ""),
        "items": [],
        "steps": [],
        "candidate": {},
        "mainline": None,
        "mainline_status": "",
    }
    if not tid:
        return out
    try:
        from qsight.core import exploit_builder as eb
        from qsight.core import hypothesis_engine as he
    except Exception as exc:                              # pragma: no cover - import 失败极少见
        out["steps"].append({"step": "import", "ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return out

    # 0) 有在途意图：不是死锁，等回收即可（调用方进入 needs_replan/wait，不是终态）。
    running = await _running_intents(store, tid)
    if running > 0:
        out.update({"action": "wait_running", "recovered": True,
                    "recovery_possible": True, "running": running})
        out["steps"].append({"step": "wait_running", "ok": True, "running": running})
        return out

    # 1) 恢复候选（hypothesis engine）：用于换假设/新步骤/新意图文本。
    cands: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        cands = await he.recovery_candidates(
            store, tid, limit=3, goal=goal or "")
    cand = _candidate_first(cands)
    out["candidate"] = dict(cand or {})
    out["candidates_considered"] = len(cands)

    # 2) 主线：没有 / closed → 起一条新主线（closed 用 replace 归档旧线）。
    ml = None
    with contextlib.suppress(Exception):
        ml = await eb.get_mainline(store, tid)
    status = str((ml or {}).get("status") or "") if isinstance(ml, dict) else ""
    mainline_reset = False
    rolled_over = False
    exhaustion: dict[str, Any] = {}

    # 2a) 耗尽主线自动换线（必须早于 blocked/active 恢复）：
    #     active/blocked 主线无 active/pending 步骤且历史步骤全部 failed/superseded，
    #     或步骤数已达 MAX_STEPS → add_step / attach_intent 必定抛「步骤已达上限」，
    #     不换线就会 needs_replan ×N → unrecoverable。归档旧线（history 保留）后开新线。
    if isinstance(ml, dict):
        exhaustion = eb.mainline_exhaustion(ml)
        if exhaustion.get("exhausted"):
            hyp = _replan_hypothesis(goal, cand, ml)
            try:
                rolled = await eb.rollover_exhausted_mainline(
                    store, tid, goal=goal or str(ml.get("goal") or ""),
                    hypothesis=hyp,
                    reason=f"needs_replan：{reason}；mainline 已耗尽，自动换线",
                    source="zero_dispatch_recovery",
                )
                _ok = bool((rolled or {}).get("rolled_over"))
                out["steps"].append({
                    "step": "rollover_exhausted_mainline", "ok": _ok,
                    "action": str((rolled or {}).get("action") or ""),
                    "old_mainline_id": str((rolled or {}).get("old_mainline_id") or ""),
                    "mainline_id": str((rolled or {}).get("mainline_id") or ""),
                    "reason": str((rolled or {}).get("reason") or "")[:300],
                })
                mainline_reset = mainline_reset or bool((rolled or {}).get("mainline_reset"))
                rolled_over = rolled_over or _ok
            except Exception as exc:
                out["steps"].append({"step": "rollover_exhausted_mainline", "ok": False,
                                     "error": f"{type(exc).__name__}: {exc}"})
            with contextlib.suppress(Exception):
                ml = await eb.get_mainline(store, tid)
            status = str((ml or {}).get("status") or "") if isinstance(ml, dict) else ""

    if not isinstance(ml, dict) or status == eb.STATUS_CLOSED:
        hyp = _replan_hypothesis(goal, cand, ml if isinstance(ml, dict) else None)
        try:
            await eb.start_mainline(
                store, tid, goal or "", hypothesis=hyp,
                replace=isinstance(ml, dict),
            )
            out["steps"].append({"step": "start_mainline", "ok": True,
                                 "action": "new_mainline"})
            mainline_reset = True
        except Exception as exc:
            out["steps"].append({"step": "start_mainline", "ok": False,
                                 "error": f"{type(exc).__name__}: {exc}"})
        with contextlib.suppress(Exception):
            ml = await eb.get_mainline(store, tid)
        status = str((ml or {}).get("status") or "") if isinstance(ml, dict) else ""

    # 3) blocked → 先走标准恢复（换假设/加新步骤）；没有候选时显式 unblock。
    if status == eb.STATUS_BLOCKED:
        rec: dict[str, Any] | None = None
        try:
            rec = await eb.recover_stagnant_mainline(
                store, tid, candidates=cands or None, fail_current_step=False,
                source="zero_dispatch_recovery",
                reason=f"needs_replan：{reason}；重新规划替代假设",
            )
            out["steps"].append({"step": "recover_stagnant_mainline", "ok": True,
                                 "action": str((rec or {}).get("action") or ""),
                                 "recovered": bool((rec or {}).get("recovered"))})
        except Exception as exc:
            out["steps"].append({"step": "recover_stagnant_mainline", "ok": False,
                                 "error": f"{type(exc).__name__}: {exc}"})
        if not bool((rec or {}).get("recovered")):
            hyp = str(cand.get("hypothesis") or "").strip()
            if not hyp:
                hyp = str((ml or {}).get("current_hypothesis") or "").strip()
            if not hyp:
                hyp = f"重新规划：围绕「{str(goal or '当前目标')[:80]}」寻找下一个可判定方向"
            try:
                await eb.unblock_mainline(
                    store, tid, hypothesis=hyp,
                    reason=f"needs_replan recovery：{reason}"[:500])
                out["steps"].append({"step": "unblock_mainline", "ok": True,
                                     "hypothesis": hyp[:160]})
            except Exception as exc:
                out["steps"].append({"step": "unblock_mainline", "ok": False,
                                     "error": f"{type(exc).__name__}: {exc}"})
        with contextlib.suppress(Exception):
            ml = await eb.get_mainline(store, tid)
        status = str((ml or {}).get("status") or "") if isinstance(ml, dict) else ""

    # 4) active 但历史步骤全 terminal / 没有可执行步骤 → 新建一个 active 步骤。
    if status == eb.STATUS_ACTIVE and isinstance(ml, dict):
        steps = ml.get("steps") or []
        has_live = any(
            isinstance(s, dict) and str(s.get("status") or "") in
            (eb.STEP_ACTIVE, eb.STEP_PENDING)
            for s in steps)
        _still_exhausted = bool(eb.mainline_exhaustion(ml).get("exhausted"))
        if not has_live and _still_exhausted:
            # 换线没成功（例如存储异常）：不再 add_step（必抛上限），保留诊断。
            out["steps"].append({"step": "add_step", "ok": False,
                                 "reason": "mainline_exhausted_unresolved"})
        elif not has_live:
            action = _summary_for_replan(goal, cand, ml)
            expected = _expected_for_replan(cand, str(cand.get("hypothesis") or ""))
            try:
                await eb.add_step(
                    store, tid, action=action, expected_evidence=expected,
                    note="needs_replan recovery（历史步骤已全部落定）")
                out["steps"].append({"step": "add_step", "ok": True,
                                     "action": action[:120]})
            except Exception as exc:
                out["steps"].append({"step": "add_step", "ok": False,
                                     "error": f"{type(exc).__name__}: {exc}"})
            with contextlib.suppress(Exception):
                ml = await eb.get_mainline(store, tid)

    # 结构化恢复信号：主线程据此重置 needs_replan 计数（避免耗尽主线被计成
    # 「5 次恢复失败」→ unrecoverable）。
    out["mainline_reset"] = bool(mainline_reset)
    out["reset_replan"] = bool(mainline_reset)
    out["rolled_over"] = bool(rolled_over)
    out["exhaustion"] = exhaustion

    # 5) 再过一次门禁：promote pending / 恢复 paused / 为 active 步骤自动建意图。
    gate: dict[str, Any] = {}
    try:
        gate = await eb.gate_plan_items(
            store, tid, [], goal=goal or "", owner="main",
            max_step_intents=int(getattr(settings, "mainline_max_step_intents", 1) or 1),
            max_evidence_intents=int(
                getattr(settings, "mainline_max_evidence_intents", 1) or 1),
            source="zero_dispatch_recovery")
        out["gate"] = {k: gate.get(k) for k in
                       ("action", "mainline_id", "mainline_status", "bound",
                        "revived", "paused", "running", "evidence")}
        out["steps"].append({"step": "gate_recover", "ok": True,
                             "action": str(gate.get("action") or ""),
                             "items": len(gate.get("items") or [])})
    except Exception as exc:
        out["steps"].append({"step": "gate_recover", "ok": False,
                             "error": f"{type(exc).__name__}: {exc}"})
    items = [dict(i) for i in (gate.get("items") or []) if isinstance(i, dict)]
    if items:
        out.update({"action": "recovered_dispatch", "recovered": True,
                    "recovery_possible": True, "items": items})
        return out
    if gate.get("running"):
        out.update({"action": "wait_running", "recovered": True,
                    "recovery_possible": True, "items": [],
                    "running": len(gate.get("running") or [])})
        return out

    # 6) 门禁仍为 0：显式建一条 needs_replan 意图，再过同一道门禁（保持单一主线约束）。
    summary = _summary_for_replan(goal, cand, ml if isinstance(ml, dict) else None)
    expected = _expected_for_replan(cand, str(cand.get("hypothesis") or ""))
    iid = 0
    try:
        iid = int(await store.add_intent(tid, summary[:300], [], [], dedupe=False) or 0)
        if iid:
            node = await store.get_node(iid) or {}
            p = dict(node.get("payload") or {})
            p["done_when"] = expected
            p["needs_replan"] = True
            p["recovery_reason"] = str(reason or "")[:120]
            await store.update_node(iid, payload=p)
            out["steps"].append({"step": "add_replan_intent", "ok": True, "intent_id": iid})
    except Exception as exc:
        out["steps"].append({"step": "add_replan_intent", "ok": False,
                             "error": f"{type(exc).__name__}: {exc}"})
        iid = 0
    if iid:
        gate2: dict[str, Any] = {}
        try:
            gate2 = await eb.gate_plan_items(
                store, tid, [{"id": iid, "summary": summary[:300], "asset_ids": [],
                              "payload": {"done_when": expected}}],
                goal=goal or "", owner="main",
                max_step_intents=int(getattr(settings, "mainline_max_step_intents", 1) or 1),
                max_evidence_intents=int(
                    getattr(settings, "mainline_max_evidence_intents", 1) or 1),
                source="zero_dispatch_recovery")
            out["gate2"] = {k: gate2.get(k) for k in
                            ("action", "mainline_id", "mainline_status", "bound",
                             "revived", "paused", "running")}
            out["steps"].append({"step": "gate_replan_intent", "ok": True,
                                 "action": str(gate2.get("action") or ""),
                                 "items": len(gate2.get("items") or [])})
        except Exception as exc:
            out["steps"].append({"step": "gate_replan_intent", "ok": False,
                                 "error": f"{type(exc).__name__}: {exc}"})
        items = [dict(i) for i in (gate2.get("items") or []) if isinstance(i, dict)]
        if items:
            out.update({"action": "recovered_dispatch", "recovered": True,
                        "recovery_possible": True, "items": items})
            return out
        # 最后兜底：如果意图已被门禁暂停（主线状态异常），它仍是可恢复的开放工作；
        # 不把本轮写成终态，返回 needs_replan 等下一轮/调用方处理。
        with contextlib.suppress(Exception):
            node = await store.get_node(iid) or {}
            state = str(node.get("state") or "")
            out["replan_intent_state"] = state
            if state == "open":
                items = [{"id": iid, "summary": summary[:300], "asset_ids": []}]
                out.update({"action": "recovered_dispatch", "recovered": True,
                            "recovery_possible": True, "items": items})
                return out
        out.update({"action": "needs_replan", "recovered": False,
                    "recovery_possible": True, "items": []})
        return out

    out.update({"action": "needs_replan", "recovered": False,
                "recovery_possible": True, "items": []})
    return out


def decide_after_zero_dispatch(
    recovery: Any,
    *,
    replan_streak: Any = 0,
    replan_limit: Any = 3,
    recovered_items: Any = 0,
    possible: Any = True,
) -> dict[str, Any]:
    """根据恢复结果决定本轮 0 派发的去向：dispatch / wait / retry / unrecoverable。

    * 恢复出了可派发意图 → ``dispatch``，计数清零；
    * 仍有 running 意图存活 → ``wait_running``：这是有在途工作，不是恢复失败，
      失败计数保持不变（不累加、不返回 unrecoverable）；
    * 本轮做过**结构性恢复**（耗尽主线换线 / 新建主线）→ 本轮不计失败，计数清零后
      ``retry``：主线耗尽不是「恢复失败」，不能靠累加 needs_replan 把它推进
      unrecoverable；
    * 其它情况沿用有界重试：streak+1，小于上限则 ``retry``，否则 ``unrecoverable``。

    返回 ``{"action", "replan_streak", "reset", "recovered", "reason"}``。
    """
    rec = recovery if isinstance(recovery, dict) else {}
    try:
        streak = max(0, int(replan_streak or 0))
    except (TypeError, ValueError):
        streak = 0
    try:
        limit = max(1, int(replan_limit or 3))
    except (TypeError, ValueError):
        limit = 3
    try:
        n_items = max(0, int(recovered_items or 0))
    except (TypeError, ValueError):
        n_items = 0
    reset = bool(
        rec.get("reset_replan") or rec.get("mainline_reset") or rec.get("rolled_over")
        or str(rec.get("action") or "") in ("new_mainline", "recovered_dispatch")
    )
    if n_items > 0:
        return {"action": "dispatch", "replan_streak": 0, "reset": reset,
                "recovered": True, "reason": "recovered_dispatch"}
    if str(rec.get("action") or "") == "wait_running":
        return {"action": "wait_running", "replan_streak": streak, "reset": False,
                "recovered": True, "reason": "wait_running"}
    if reset:
        return {"action": "retry", "replan_streak": 0, "reset": True,
                "recovered": False, "reason": "mainline_reset"}
    new_streak = max(1, streak + 1)
    if bool(possible) and new_streak < limit:
        return {"action": "retry", "replan_streak": new_streak, "reset": False,
                "recovered": False, "reason": "bounded_retry"}
    return {"action": "unrecoverable", "replan_streak": new_streak, "reset": False,
            "recovered": False, "reason": "replan_limit_reached"}


async def recover_operator_resume(
    store: Any,
    task_id: Any,
    *,
    settings: Any = None,
    reason: str = "operator_resume",
) -> dict[str, Any]:
    """操作者显式 resume / continue 时，把被 ``unrecoverable`` 停掉的任务重新武装。

    只重置「终态 / 恢复计数 / 主线状态」，**不删、不改** report / goal / finding /
    证据：

    * 终态（stopped / failed / timed_out / interrupted ...）→ ``set_task_status(running)``
      （同时清 terminal_reason）；
    * 主线耗尽（active/blocked 且没有 active/pending 步骤、历史步骤全部 terminal）
      或 closed / 缺失 → 归档旧线（history 保留）+ 开一条新主线；
    * 健康主线只重置 adaptive 的 recoveries / stagnant_* / probes 计数，不丢 steps；
    * 重置 ``task.empty_rounds`` 与 adaptive_budget 的停滞计数（保留累计 tokens /
      rounds，不清总预算）。

    返回诊断 dict；``recovered=True`` 表示主线已恢复到可推进状态（active/blocked）。
    """
    tid = str(task_id or "")
    out: dict[str, Any] = {
        "action": "noop", "recovered": False, "task_id": tid,
        "reason": str(reason or ""), "mainline_action": "",
        "old_mainline_id": "", "mainline_id": "", "mainline_status": "",
        "task_status_reset": False, "task_status_before": "",
        "terminal_reason_before": "", "counters_reset": [], "steps": [], "errors": [],
    }
    if not tid:
        return out
    try:
        from qsight.core import exploit_builder as eb
    except Exception as exc:                                  # pragma: no cover
        out["errors"].append(f"import: {type(exc).__name__}: {exc}")
        return out

    task: dict[str, Any] = {}
    try:
        task = await store.get_task(tid) or {}
    except Exception as exc:
        out["errors"].append(f"get_task: {type(exc).__name__}: {exc}")

    # 1) 清掉终态（unrecoverable / guard_loop / budget / stopped ...）→ running。
    status = str(task.get("status") or "")
    tr = str(task.get("terminal_reason") or "")
    out["task_status_before"] = status
    out["terminal_reason_before"] = tr
    if status in {"stopped", "failed", "timed_out", "interrupted",
                  "cancelled", "canceled", "paused"}:
        try:
            await store.set_task_status(tid, "running")
            out["task_status_reset"] = True
            out["steps"].append({"step": "task_status_running", "ok": True,
                                 "from": status, "terminal_reason": tr})
            with contextlib.suppress(Exception):
                await store.add_activity(
                    tid, 0, 0, "system", "操作者恢复：重置终态与恢复计数",
                    f"status={status} terminal_reason={tr or '—'} → running；"
                    "自动重置 needs_replan/recovery 计数并按需换线"
                    "（保留 report / goal / findings / 证据）。", kind="system")
        except Exception as exc:
            out["errors"].append(f"task_status: {type(exc).__name__}: {exc}")
            out["steps"].append({"step": "task_status_running", "ok": False,
                                 "error": f"{type(exc).__name__}: {exc}"})
        status = "running"
    out["task_status"] = status

    # 2) 新主线假设：优先 hypothesis_engine 候选；否则明确的重启假设。
    goal = str(task.get("goal") or task.get("title") or "")
    cand_hyp = ""
    with contextlib.suppress(Exception):
        from qsight.core import hypothesis_engine as he

        _cands = await he.recovery_candidates(store, tid, limit=3, goal=goal or "")
        _c0 = _candidate_first(_cands)
        cand_hyp = str(_c0.get("hypothesis") or _c0.get("action") or "").strip()
    fallback_hyp = (
        f"操作者恢复：围绕「{(goal or '当前目标')[:80]}」重新评估已有证据，"
        "寻找尚未验证的可判定方向"
    )
    new_hyp = cand_hyp or fallback_hyp

    # 3) 主线复位（不动 report / goals / findings）。
    ml: dict[str, Any] | None = None
    with contextlib.suppress(Exception):
        ml = await eb.get_mainline(store, tid)
    if isinstance(ml, dict):
        out["old_mainline_id"] = str(ml.get("id") or "")
    try:
        if not isinstance(ml, dict):
            new_ml = await eb.start_mainline(store, tid, goal, hypothesis=new_hyp)
            out["mainline_action"] = "started_mainline"
        elif str(ml.get("status") or "") == eb.STATUS_CLOSED:
            new_ml = await eb.start_mainline(
                store, tid, goal or str(ml.get("goal") or ""), hypothesis=new_hyp)
            out["mainline_action"] = "new_mainline_after_closed"
        else:
            diag = eb.mainline_exhaustion(ml)
            out["exhaustion"] = diag
            steps = [s for s in (ml.get("steps") or []) if isinstance(s, dict)]
            has_live = any(
                str(s.get("status") or "") in (eb.STEP_ACTIVE, eb.STEP_PENDING)
                for s in steps)
            all_terminal = bool(steps) and not has_live
            if diag.get("exhausted") or all_terminal:
                rolled = await eb.rollover_exhausted_mainline(
                    store, tid, goal=goal or str(ml.get("goal") or ""),
                    hypothesis=new_hyp, source="operator_resume",
                    reason=f"operator_resume: {reason}",
                )
                new_ml = rolled.get("mainline")
                out["mainline_action"] = (
                    "rolled_over_exhausted" if rolled.get("rolled_over")
                    else "closed_exhausted")
                out["rolled_over"] = bool(rolled.get("rolled_over"))
                out["rollover_reason"] = str(rolled.get("reason") or "")
            else:
                res = await eb.reset_recovery_counters(
                    store, tid, reason=f"operator_resume: {reason}")
                new_ml = res.get("mainline")
                out["mainline_action"] = "reset_recovery_counters"
                out["counters_reset"].append("mainline.adaptive")
                out["recovery_before"] = res.get("before") or {}
        if isinstance(new_ml, dict):
            out["mainline"] = new_ml
            out["mainline_id"] = str(new_ml.get("id") or "")
            out["mainline_status"] = str(new_ml.get("status") or "")
        out["steps"].append({"step": "mainline", "ok": bool(new_ml),
                             "action": out["mainline_action"]})
    except Exception as exc:
        out["errors"].append(f"mainline: {type(exc).__name__}: {exc}")
        out["steps"].append({"step": "mainline", "ok": False,
                             "error": f"{type(exc).__name__}: {exc}"})

    # 4) 任务级恢复计数（只清停滞/空轮计数，保留累计预算与历史）。
    with contextlib.suppress(Exception):
        try:
            from qsight.core import state_keys as _sk

            _empty_key = _sk.task_key("empty_rounds", tid)
            _ab_key = _sk.task_key("adaptive_budget", tid)
            _memo_key = _sk.task_key("memo", tid)
        except Exception:
            _empty_key = f"task.empty_rounds.{tid}"
            _ab_key = f"task.adaptive_budget.{tid}"
            _memo_key = f"task.memo.{tid}"
        _raw_empty = await store.get_setting(_empty_key, None)
        if _raw_empty is not None:
            try:
                _was_empty = int(_raw_empty)
            except (TypeError, ValueError):
                _was_empty = 0
            if _was_empty != 0:
                await store.set_setting(_empty_key, "0")
                out["counters_reset"].append(f"empty_rounds:{_was_empty}->0")

        _now_ts = time.time()
        _raw_ab = await store.get_setting(_ab_key, None)
        if isinstance(_raw_ab, dict):
            _ab = dict(_raw_ab)
            _before_stag = int(_ab.get("stagnation_rounds") or 0)
            _ab["stagnation_rounds"] = 0
            _ab["round_has_gain"] = False
            _ab["last_gain_round"] = int(_ab.get("rounds") or 0)
            _ab["decision"] = "continue"
            _ab["reason"] = "operator_resume"
            _ab["updated_at"] = _now_ts
            await store.set_setting(_ab_key, _ab)
            if _before_stag:
                out["counters_reset"].append(
                    f"adaptive_budget.stagnation_rounds:{_before_stag}->0")
        _raw_memo = await store.get_setting(_memo_key, None)
        if isinstance(_raw_memo, dict) and isinstance(
                _raw_memo.get("adaptive_budget"), dict):
            _memo = dict(_raw_memo)
            _mab = dict(_memo["adaptive_budget"])
            _memo_stag = int(_mab.get("stagnation_rounds") or 0)
            _mab["stagnation_rounds"] = 0
            _mab["round_has_gain"] = False
            _mab["last_gain_round"] = int(_mab.get("rounds") or 0)
            _mab["decision"] = "continue"
            _mab["reason"] = "operator_resume"
            _mab["updated_at"] = _now_ts
            _memo["adaptive_budget"] = _mab
            await store.set_setting(_memo_key, _memo)
            if _memo_stag:
                out["counters_reset"].append(
                    f"memo.adaptive_budget.stagnation_rounds:{_memo_stag}->0")

    out["recovered"] = bool(
        out.get("mainline_id")
        and out.get("mainline_status") in (eb.STATUS_ACTIVE, eb.STATUS_BLOCKED)
    )
    out["action"] = "recovered" if out["recovered"] else "noop"
    return out
