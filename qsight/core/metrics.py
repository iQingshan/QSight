"""能力/长尾评估指标（docs/263）：把未解出归因为环境/发现/验证/影响/最后一步。

只读现有表；不做任何题目/任务修改。`overview` 用于 API/看板与 A/B 基线。
"""

from __future__ import annotations

import contextlib
import json
from collections import Counter
from typing import Any


def _bucket(r: dict[str, Any]) -> str:
    status = str(r.get("status") or "")
    reason = str(r.get("terminal_reason") or "")
    if status == "done":
        return "solved"
    if status == "running":
        return "running"
    if reason in ("no_container", "arena_watch_exit", "container_closed"):
        return "infra"
    if reason == "user_stop":
        return "manual_stop"
    return "unfinished"


async def task_metrics(store: Any, task_id: str) -> dict[str, Any]:
    tid = str(task_id or "")
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    f = {"total": 0, "candidate": 0, "verified": 0, "impact": 0, "report": 0,
         "high": 0, "medium": 0, "correct_flags": 0}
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
            for k in f:
                if k in row.keys():
                    f[k] = int(row[k] or 0)
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) n FROM flag_candidates WHERE task_id=? AND status='correct'", (tid,))
        f["correct_flags"] = int((row or {"n": 0})["n"] or 0)
    ints: Counter = Counter()
    auto = 0
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state, json_extract(payload,'$.technique') t"
            " FROM exploration_nodes WHERE task_id=? AND kind='intent'", (tid,))
        for r in rows or []:
            ints[str(r["state"] or "")] += 1
            if str(r["t"] or "") in ("sweep", "params", "copy", "login", "authz",
                                      "credential", "session", "upgrade", "prefix",
                                      "coverage"):
                auto += 1
    guards: Counter = Counter()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT title, COUNT(*) n FROM activity WHERE task_id=? AND title IN"
            " ('派单被拦','跳过 http_request','跳过 bash','方向已封闭','无产出轮次')"
            " GROUP BY title", (tid,))
        for r in rows or []:
            guards[str(r["title"])] += int(r["n"] or 0)
    chains: Counter = Counter()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state, COUNT(*) n FROM exploration_nodes"
            " WHERE task_id=? AND kind='chain' GROUP BY state", (tid,))
        for r in rows or []:
            chains[str(r["state"] or "")] += int(r["n"] or 0)
    events: Counter = Counter()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT kind, COUNT(*) n FROM engagement_events WHERE task_id=? GROUP BY kind",
            (tid,))
        for r in rows or []:
            events[str(r["kind"])] += int(r["n"] or 0)
    goal_meta = {"total": 0, "open": 0, "done": 0}
    with contextlib.suppress(Exception):
        from qsight.core import goal_engine as _ge

        gs = await _ge.goals(store, tid)
        goal_meta = {"total": len(gs),
                     "open": sum(1 for g in gs if str(g.get("state") or "open") not in ("done", "closed", "blocked")),
                     "done": sum(1 for g in gs if str(g.get("state") or "") in ("done", "closed"))}
    bucket = _bucket(task)
    if bucket == "solved":
        attr = "solved"
    elif bucket in ("infra", "manual_stop", "running"):
        attr = bucket
    elif f["total"] == 0:
        attr = "zero_finding"
    elif f["verified"] == 0:
        attr = "candidate_only"
    elif f["impact"] == 0:
        attr = "verified_no_impact"
    elif f["correct_flags"] == 0:
        attr = "impact_no_flag"
    else:
        attr = "other"
    return {
        "task_id": tid, "title": task.get("title"), "status": task.get("status"),
        "terminal_reason": task.get("terminal_reason"), "bucket": bucket,
        "attribution": attr, "rounds": int(task.get("rounds") or 0),
        "plan_rounds": int(task.get("plan_rounds") or 0),
        "refill_rounds": int(task.get("refill_rounds") or 0),
        "token_used": int(task.get("token_used") or 0),
        "findings": f, "intents": dict(ints), "auto_intents": auto,
        "chains": dict(chains), "guards": dict(guards),
        "events": dict(events), "goals": goal_meta,
    }


def _attr_for(bucket: str, f: dict[str, Any]) -> str:
    if bucket == "solved":
        return "solved"
    if bucket in ("infra", "manual_stop", "running"):
        return bucket
    if f["total"] == 0:
        return "zero_finding"
    if f["verified"] == 0:
        return "candidate_only"
    if f["impact"] == 0:
        return "verified_no_impact"
    if f["correct_flags"] == 0:
        return "impact_no_flag"
    return "other"


async def overview(store: Any, *, limit_tasks: int = 200) -> dict[str, Any]:
    """聚合概览：按类别批量查询，避免每任务 N+1（docs/266）。"""
    tasks: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        tasks = await store.list_tasks(limit=limit_tasks)
    if not tasks:
        return {"summary": {"tasks": 0, "solved": 0, "running": 0, "infra": 0,
                            "manual_stop": 0, "unfinished": 0, "tokens": 0,
                            "findings": 0, "verified": 0, "impact": 0, "report": 0,
                            "zero_finding": 0, "auto_intents": 0, "intents": 0,
                            "blocked": 0, "goals": 0, "open_goals": 0,
                            "attribution": {}, "events": 0,
                            "verified_rate": 0, "impact_rate": 0, "report_rate": 0},
                "tasks": []}
    ids = [str(t["id"]) for t in tasks]
    ph = ",".join("?" * len(ids))

    async def rows(sql: str, args: tuple) -> list[Any]:
        with contextlib.suppress(Exception):
            return list(await store._fetchall(sql, args) or [])
        return []

    frows = await rows(
        "SELECT task_id, COUNT(*) total,"
        " SUM(CASE WHEN COALESCE(verify_state,'')='candidate' THEN 1 ELSE 0 END) candidate,"
        " SUM(CASE WHEN verify_state='verified' THEN 1 ELSE 0 END) verified,"
        " SUM(CASE WHEN COALESCE(impact_state,'')='impact-proven' THEN 1 ELSE 0 END) impact,"
        " SUM(CASE WHEN COALESCE(report,'')<>'' THEN 1 ELSE 0 END) report,"
        " SUM(CASE WHEN lower(severity) IN ('critical','high') THEN 1 ELSE 0 END) high,"
        " SUM(CASE WHEN lower(severity)='medium' THEN 1 ELSE 0 END) medium"
        f" FROM findings WHERE task_id IN ({ph}) AND COALESCE(status,'') <> 'merged'"
        " GROUP BY task_id", tuple(ids))
    fmap = {str(r["task_id"]): r for r in frows}
    crows = await rows(
        "SELECT task_id, COUNT(*) n FROM flag_candidates"
        f" WHERE task_id IN ({ph}) AND status='correct' GROUP BY task_id", tuple(ids))
    cmap = {str(r["task_id"]): int(r["n"] or 0) for r in crows}
    irows = await rows(
        "SELECT task_id, state, json_extract(payload,'$.technique') t, COUNT(*) n"
        f" FROM exploration_nodes WHERE task_id IN ({ph}) AND kind='intent'"
        " GROUP BY task_id, state, t", tuple(ids))
    imap: dict[str, Counter] = {}
    amap: dict[str, int] = {}
    AUTO = {"sweep", "params", "copy", "login", "authz", "credential", "session",
            "upgrade", "prefix", "coverage"}
    for r in irows:
        tid = str(r["task_id"])
        imap.setdefault(tid, Counter())[str(r["state"] or "")] += int(r["n"] or 0)
        if str(r["t"] or "") in AUTO:
            amap[tid] = amap.get(tid, 0) + int(r["n"] or 0)
    grows = await rows(
        "SELECT task_id, title, COUNT(*) n FROM activity"
        f" WHERE task_id IN ({ph}) AND title IN"
        " ('派单被拦','跳过 http_request','跳过 bash','方向已封闭','无产出轮次')"
        " GROUP BY task_id, title", tuple(ids))
    gmap: dict[str, Counter] = {}
    for r in grows:
        gmap.setdefault(str(r["task_id"]), Counter())[str(r["title"])] += int(r["n"] or 0)
    chrows = await rows(
        "SELECT task_id, state, COUNT(*) n FROM exploration_nodes"
        f" WHERE task_id IN ({ph}) AND kind='chain' GROUP BY task_id, state", tuple(ids))
    chmap: dict[str, Counter] = {}
    for r in chrows:
        chmap.setdefault(str(r["task_id"]), Counter())[str(r["state"] or "")] += int(r["n"] or 0)
    erows = await rows(
        "SELECT task_id, kind, COUNT(*) n FROM engagement_events"
        f" WHERE task_id IN ({ph}) GROUP BY task_id, kind", tuple(ids))
    emap: dict[str, Counter] = {}
    for r in erows:
        emap.setdefault(str(r["task_id"]), Counter())[str(r["kind"])] += int(r["n"] or 0)
    goalrows = await rows(
        "SELECT task_id, kind, payload FROM engagement_events"
        f" WHERE task_id IN ({ph}) AND kind LIKE 'goal.%' ORDER BY id", tuple(ids))
    goalevents: dict[str, list[dict[str, Any]]] = {}
    for r in goalrows:
        try:
            pl = json.loads(r["payload"] or "{}")
        except Exception:
            pl = {}
        goalevents.setdefault(str(r["task_id"]), []).append(
            {"kind": str(r["kind"]), "payload": pl})

    from qsight.core import goal_engine as _ge

    items: list[dict[str, Any]] = []
    for t in tasks:
        tid = str(t["id"])
        fr = fmap.get(tid) or {}
        f = {k: int(fr[k] or 0) if k in fr.keys() else 0
             for k in ("total", "candidate", "verified", "impact", "report", "high", "medium")}
        f["correct_flags"] = int(cmap.get(tid) or 0)
        gs = _ge._fold(goalevents.get(tid) or [])
        goal_meta = {
            "total": len(gs),
            "open": sum(1 for g in gs if str(g.get("state") or "open") not in ("done", "closed", "blocked")),
            "done": sum(1 for g in gs if str(g.get("state") or "") in ("done", "closed")),
        }
        bucket = _bucket(t)
        items.append({
            "task_id": tid, "title": t.get("title"), "status": t.get("status"),
            "terminal_reason": t.get("terminal_reason"), "bucket": bucket,
            "attribution": _attr_for(bucket, f),
            "rounds": int(t.get("rounds") or 0),
            "plan_rounds": int(t.get("plan_rounds") or 0),
            "refill_rounds": int(t.get("refill_rounds") or 0),
            "token_used": int(t.get("token_used") or 0),
            "findings": f, "intents": dict(imap.get(tid) or {}),
            "auto_intents": int(amap.get(tid) or 0),
            "chains": dict(chmap.get(tid) or {}),
            "guards": dict(gmap.get(tid) or {}),
            "events": dict(emap.get(tid) or {}), "goals": goal_meta,
        })
    agg = {
        "tasks": len(items),
        "solved": sum(1 for x in items if x["bucket"] == "solved"),
        "running": sum(1 for x in items if x["bucket"] == "running"),
        "infra": sum(1 for x in items if x["bucket"] == "infra"),
        "manual_stop": sum(1 for x in items if x["bucket"] == "manual_stop"),
        "unfinished": sum(1 for x in items if x["bucket"] == "unfinished"),
        "tokens": sum(x["token_used"] for x in items),
        "findings": sum(x["findings"]["total"] for x in items),
        "verified": sum(x["findings"]["verified"] for x in items),
        "impact": sum(x["findings"]["impact"] for x in items),
        "report": sum(x["findings"]["report"] for x in items),
        "zero_finding": sum(1 for x in items if x["findings"]["total"] == 0),
        "auto_intents": sum(x["auto_intents"] for x in items),
        "intents": sum(sum((x["intents"] or {}).values()) for x in items),
        "blocked": sum((x["intents"] or {}).get("blocked", 0) for x in items),
        "goals": sum(x["goals"]["total"] for x in items),
        "open_goals": sum(x["goals"]["open"] for x in items),
        "attribution": dict(Counter(x["attribution"] for x in items)),
        "events": sum(sum((x["events"] or {}).values()) for x in items),
    }
    agg["verified_rate"] = round(agg["verified"] / max(1, agg["findings"]), 3)
    agg["impact_rate"] = round(agg["impact"] / max(1, agg["verified"]), 3)
    agg["report_rate"] = round(agg["report"] / max(1, agg["findings"]), 3)
    return {"summary": agg, "tasks": items}


async def task_events(store: Any, task_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
    from qsight.core import event_log

    return await event_log.list_events(store, task_id, limit=limit)


async def snapshots(store: Any) -> list[dict[str, Any]]:
    """能力基线快照（用于后续 A/B 对比；存 settings，不改任务/题目数据）。"""
    import json

    with contextlib.suppress(Exception):
        raw = await store.get_setting("capability.snapshots", [])
        if isinstance(raw, str):
            raw = json.loads(raw)
        if isinstance(raw, list):
            return raw
    return []


async def save_snapshot(store: Any, label: str = "") -> dict[str, Any]:
    import datetime as _dt
    import json

    data = await overview(store)
    snap = {"label": str(label or "")[:120] or _dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "summary": data.get("summary") or {}}
    snaps = await snapshots(store)
    snaps.append(snap)
    with contextlib.suppress(Exception):
        await store.set_setting("capability.snapshots", json.dumps(snaps[-100:]))
    return snap


async def compare_snapshots(store: Any, before: str = "", after: str = "") -> dict[str, Any]:
    """对比两次能力快照（A/B 基线）：数值差 + 归因差。"""
    snaps = await snapshots(store)
    if not snaps:
        return {"ok": False, "error": "还没有能力快照；先 save_snapshot/保存基线"}
    def pick(label: str, fallback_index: int) -> dict[str, Any]:
        if label:
            for x in reversed(snaps):
                if str(x.get("label") or "") == str(label):
                    return x
        if fallback_index < len(snaps):
            return snaps[fallback_index]
        return snaps[-1]
    b = pick(before, -2 if len(snaps) >= 2 else -1)
    a = pick(after, -1)
    bs = b.get("summary") or {}
    as_ = a.get("summary") or {}
    keys = ("solved", "running", "unfinished", "infra", "manual_stop", "tokens",
            "findings", "verified", "impact", "report", "visible?", "goals", "open_goals",
            "events", "verified_rate", "impact_rate", "report_rate", "auto_intents", "intents",
            "blocked")
    diff: dict[str, Any] = {}
    for k in keys:
        if k == "visible?":
            continue
        try:
            diff[k] = round(float(as_.get(k) or 0) - float(bs.get(k) or 0), 3)
        except Exception:
            pass
    ba = bs.get("attribution") or {}
    aa = as_.get("attribution") or {}
    adiff = {k: int(aa.get(k, 0) or 0) - int(ba.get(k, 0) or 0)
             for k in sorted(set(ba) | set(aa))}
    return {"ok": True, "before": {"label": b.get("label"), "created_at": b.get("created_at")},
            "after": {"label": a.get("label"), "created_at": a.get("created_at")},
            "diff": diff, "attribution_diff": {k: v for k, v in adiff.items() if v}}
