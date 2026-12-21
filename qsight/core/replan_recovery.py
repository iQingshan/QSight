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

import contextlib
from typing import Any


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


async def _running_intents(store: Any, task_id: str) -> int:
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
            " AND kind='intent' AND state='running'", (task_id,))
        return int((row or {"c": 0})["c"] or 0)
    return 0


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
    if not isinstance(ml, dict) or status == eb.STATUS_CLOSED:
        hyp = str(cand.get("hypothesis") or "").strip()
        if not hyp:
            hyp = f"重新规划：围绕「{str(goal or '当前目标')[:80]}」寻找下一个可判定方向"
        try:
            await eb.start_mainline(
                store, tid, goal or "", hypothesis=hyp,
                replace=isinstance(ml, dict),
            )
            out["steps"].append({"step": "start_mainline", "ok": True,
                                 "action": "new_mainline"})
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
        if not has_live:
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
