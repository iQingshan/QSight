"""Engagement Session Log（docs/263；参考 DSH：session log 是唯一事实源）。

这里只做两件事：
1. append-only 的事件写入（任务/角色/工具/证据都落到同一条时间线）；
2. 从事件 + 既有业务表派生**投影**（planner/worker/看板只读投影）。

不替代既有 findings/exchanges/exploration_nodes；它们先作为兼容读源继续存在。
新能力（goal / workflow / coverage 变化 / handoff / action）以事件为权威。
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import json
from typing import Any

#: 注册的事件类型（DSH 式显式事件表；写错名字直接报错，避免静默丢事件）
KNOWN_KINDS: frozenset[str] = frozenset({
    "task.created", "task.finished",
    "goal.created", "goal.updated", "goal.todo", "goal.closed",
    "workflow.started", "workflow.step",
    "handoff.issued", "handoff.accepted", "handoff.finished",
    "action.started", "action.finished",
    "finding.reported", "finding.suspect", "finding.verified",
    "finding.impact", "finding.discarded",
    "coverage.changed",
    "chain.created", "chain.step", "chain.blocked", "chain.done",
    "flag.candidate", "flag.submitted", "flag.correct", "flag.rejected",
    "branch.yield", "budget.alarm", "skill.loaded", "role.assigned",
    "agent_target.start", "agent_target.stop",
})


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")


def _loads(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw or "{}"))
    except Exception:
        return {}


async def append(store: Any, task_id: str, kind: str, payload: dict[str, Any] | None = None,
                 *, actor: str = "system", ref: str = "") -> bool:
    """追加一条事件。kind 必须是已注册类型；payload 必须可 JSON 序列化。"""
    if kind not in KNOWN_KINDS:
        raise ValueError(f"未注册的事件类型：{kind}")
    tid = str(task_id or "")
    if not tid:
        raise ValueError("event_log.append 需要 task_id")
    body = json.dumps(payload or {}, ensure_ascii=False, default=str)
    await store._exec(
        "INSERT INTO engagement_events(task_id,kind,actor,payload,ref,created_at)"
        " VALUES(?,?,?,?,?,?)",
        (tid, kind, str(actor or "system"), body, str(ref or ""), _now()))
    return True


async def list_events(store: Any, task_id: str, *, kind: str = "",
                      limit: int = 2000, ascending: bool = True) -> list[dict[str, Any]]:
    sql = "SELECT * FROM engagement_events WHERE task_id=?"
    args: list[Any] = [str(task_id)]
    if kind:
        sql += " AND kind=?"
        args.append(str(kind))
    sql += " ORDER BY id " + ("ASC" if ascending else "DESC") + " LIMIT ?"
    args.append(max(1, min(5000, int(limit or 2000))))
    with contextlib.suppress(Exception):
        rows = await store._fetchall(sql, tuple(args))
        return [{**dict(r), "payload": _loads(r["payload"])} for r in rows or []]
    return []


async def count(store: Any, task_id: str, *, kind: str = "") -> int:
    sql = "SELECT COUNT(*) n FROM engagement_events WHERE task_id=?"
    args: list[Any] = [str(task_id)]
    if kind:
        sql += " AND kind=?"
        args.append(str(kind))
    with contextlib.suppress(Exception):
        row = await store._fetchone(sql, tuple(args))
        return int((row or {"n": 0})["n"] or 0)
    return 0


async def project(store: Any, task_id: str, *, event_limit: int = 2000) -> dict[str, Any]:
    """从事件 + 兼容业务表派生当前投影（planner/worker/看板只读这个）。"""
    tid = str(task_id or "")
    events = await list_events(store, tid, limit=event_limit)
    goals: dict[str, dict[str, Any]] = {}
    for e in events:
        p = e.get("payload") or {}
        if e["kind"] in ("goal.created", "goal.updated", "goal.todo", "goal.closed"):
            gid = str(p.get("id") or p.get("goal_id") or "")
            if not gid:
                continue
            if e["kind"] == "goal.created":
                goals[gid] = dict(p, id=gid)
            elif e["kind"] == "goal.todo":
                g = goals.setdefault(gid, {"id": gid})
                # docs/272：不要覆盖外层任务 tid；否则 goal.todo 之后的
                # findings/chains/coverage 查询全打到 todo id 上（投影变盲）。
                _todo_id = str(p.get("todo_id") or "")
                for t in g.get("todos") or []:
                    if isinstance(t, dict) and (not _todo_id or str(t.get("id")) == _todo_id):
                        t["done"] = bool(p.get("done"))
            else:
                goals.setdefault(gid, {"id": gid}).update(p)
                if e["kind"] == "goal.closed":
                    goals[gid]["state"] = p.get("state") or "done"
    goal_list = sorted(goals.values(), key=lambda g: (-int(g.get("priority") or 50), g.get("created_at") or ""))

    f = {"total": 0, "candidate": 0, "verified": 0, "impact": 0, "report": 0,
         "high": 0, "medium": 0}
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) total,"
            " SUM(CASE WHEN COALESCE(verify_state,'')='candidate' THEN 1 ELSE 0 END) candidate,"
            " SUM(CASE WHEN verify_state='verified' THEN 1 ELSE 0 END) verified,"
            " SUM(CASE WHEN COALESCE(impact_state,'')='impact-proven' THEN 1 ELSE 0 END) impact,"
            " SUM(CASE WHEN COALESCE(report,'')<>'' THEN 1 ELSE 0 END) report,"
            " SUM(CASE WHEN lower(severity) IN ('critical','high') THEN 1 ELSE 0 END) high,"
            " SUM(CASE WHEN lower(severity)='medium' THEN 1 ELSE 0 END) medium"
            " FROM findings WHERE task_id=? AND COALESCE(status,'') <> 'merged'", (tid,))
        if row:
            f = {k: int(row[k] or 0) for k in f}

    ch = {"done": 0, "running": 0, "blocked": 0, "open": 0}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state, COUNT(*) n FROM exploration_nodes"
            " WHERE task_id=? AND kind='chain' GROUP BY state", (tid,))
        for r in rows or []:
            if str(r["state"]) in ch:
                ch[str(r["state"])] = int(r["n"] or 0)

    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}

    cov: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import coverage as _cov

        g = await _cov.gaps(store, tid)
        cov = {"known": len(g.get("known") or []), "tested": int(g.get("n_tested") or 0),
               "coverage": round(float(g.get("coverage") or 0), 3),
               "dim_coverage": round(float(g.get("dim_coverage") or 0), 3),
               "dim_coverage_core": round(float(g.get("dim_coverage_core") or 0), 3),
               "repeat_ratio": float(g.get("repeat_ratio") or 0),
               "unique_requests": int(g.get("unique_requests") or 0),
               "dims": g.get("dims") or {},
               "semantic": g.get("semantic") or {},
               "workflow": g.get("workflow") or "",
               "required": g.get("required") or [],
               "missing": g.get("missing") or [],
               "ready": bool(g.get("ready")),
               "matrix": {
                   str(p): {d: bool((m or {}).get(d)) for d in _cov.DIMS}
                   for p, m in list((g.get("matrix") or {}).items())[:240]
               },
               "matrix_total": len(g.get("matrix") or {})}

    actions = sum(1 for e in events if e["kind"] == "action.finished")
    kinds: dict[str, int] = {}
    for e in events:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1

    return {
        "task_id": tid,
        "task": {"status": task.get("status"), "rounds": int(task.get("rounds") or 0),
                 "plan_rounds": int(task.get("plan_rounds") or 0),
                 "refill_rounds": int(task.get("refill_rounds") or 0),
                 "token_used": int(task.get("token_used") or 0)},
        "events": len(events), "event_kinds": kinds, "actions": actions,
        "goals": goal_list,
        "open_goals": [g for g in goal_list if str(g.get("state") or "open") not in ("done", "closed", "blocked")],
        "findings": f, "chains": ch, "coverage": cov,
        "recent_events": events[-20:],
    }


def render(proj: dict[str, Any], *, goal_limit: int = 6) -> str:
    """把投影压成短文本（planner/worker 注入；只陈述事实，不做策略路由）。"""
    if not proj:
        return ""
    f = proj.get("findings") or {}
    ch = proj.get("chains") or {}
    cov = proj.get("coverage") or {}
    lines = ["## 任务投影（事件日志；框架派生事实）"]
    lines.append(f"- 事件 {proj.get('events', 0)} 条；finding {f.get('total', 0)}"
                 f"（verified {f.get('verified', 0)} / impact {f.get('impact', 0)}"
                 f" / report {f.get('report', 0)}）")
    lines.append(f"- chains：done {ch.get('done', 0)} / running {ch.get('running', 0)}"
                 f" / blocked {ch.get('blocked', 0)}")
    if cov:
        lines.append(f"- 覆盖：已测 {cov.get('tested', 0)}/{cov.get('known', 0)}"
                     f"（{float(cov.get('coverage') or 0):.0%}）；8 维 {float(cov.get('dim_coverage') or 0):.0%}；"
                     f"重复率 {cov.get('repeat_ratio')}")
    gs = proj.get("open_goals") or []
    if gs:
        lines.append("- 目标（按优先级）：")
        for g in gs[:goal_limit]:
            todos = g.get("todos") or []
            done_n = sum(1 for t in todos if isinstance(t, dict) and t.get("done"))
            lines.append(f"  - {g.get('id')} [{g.get('state')}/{g.get('owner')}]"
                         f" {str(g.get('title') or '')[:80]}"
                         f"（待办 {done_n}/{len(todos)}；finding #{g.get('finding_id') or 0}）")
    return "\n".join(lines)


async def snapshot(store: Any, task_id: str) -> str:
    """直接给模型/接口用的投影文本。"""
    return render(await project(store, task_id))
