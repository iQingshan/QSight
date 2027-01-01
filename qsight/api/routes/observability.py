"""可观测性端点：agent 日志、能力洞察、复盘与报告。"""

from __future__ import annotations

import contextlib
import json
import asyncio

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from qsight.api.contracts import (SessionsResponse, TimelineResponse,
                                  ToolHealthResponse, TrafficResponse)
from qsight.observability.insights import global_insights, task_insights

router = APIRouter(prefix="/api", tags=["observability"])

# 投影被前端任务页在活动事件上频繁刷新；2 秒内复用同一结果，避免并发投影把
# SQLite/事件循环打满。事件本身的更新延迟最多 2 秒，不影响探索视图。
_PROJ_CACHE: dict[str, tuple[float, dict]] = {}


@router.get("/stream")
async def global_stream(request: Request):
    """全局活动 SSE：所有任务的 activity 事件（Dashboard/Shell 不再轮询）。"""
    bus = request.app.state.bus

    async def gen():
        yield ": connected\n\n"
        async with bus.subscribe("*") as q:
            while True:
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                yield "event: activity\ndata: " + json.dumps(
                    evt, ensure_ascii=False, default=str) + "\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"})


@router.get("/tasks/{task_id}/logs")
async def task_logs(task_id: str, request: Request, after_seq: int = 0, limit: int = 500) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    activity = await store.list_activity(task_id, after_seq=after_seq, limit=limit)
    tools = await store.tool_usage(task_id)
    return {
        "task_id": task_id,
        "activity": activity,
        "tools": tools,
        "last_seq": activity[-1]["seq"] if activity else after_seq,
    }


@router.get("/tasks/{task_id}/insights")
async def task_insight(task_id: str, request: Request) -> dict:
    return await task_insights(request.app.state.store, task_id)


@router.get("/insights")
async def insights(request: Request, limit: int = 100) -> dict:
    return await global_insights(request.app.state.store, limit=limit)


@router.post("/tasks/{task_id}/reflect")
async def task_reflect(task_id: str, request: Request) -> dict:
    """用运行日志复盘一次任务，产出能力改进建议（写入知识库 kind=reflection）。"""
    from qsight.insights.reflect import reflect_task
    from qsight.llm.router import resolve_agent_model

    store = request.app.state.store
    cfg = await store.get_agent("judge") or {}
    model, _ = await resolve_agent_model(store, request.app.state.settings, cfg, role="judge")
    return await reflect_task(store, model, task_id)


@router.get("/reflections")
async def reflections(request: Request, limit: int = 20) -> dict:
    rows = await request.app.state.store._fetchall(
        "SELECT id, title, body, created_at FROM knowledge WHERE kind='reflection'"
        " ORDER BY id DESC LIMIT ?", (max(1, min(limit, 100)),))
    return {"items": [dict(r) for r in rows]}


@router.post("/tasks/{task_id}/report")
async def task_report(task_id: str, request: Request) -> dict:
    """生成面向修复的 Markdown 报告（写入 workspace/report.md 与知识库 kind=report）。"""
    from qsight.llm.router import resolve_agent_model
    from qsight.reports.generator import generate_task_report

    store = request.app.state.store
    cfg = await store.get_agent("reporter") or {}
    model, _ = await resolve_agent_model(store, request.app.state.settings, cfg, role="reporter")
    return await generate_task_report(store, model, task_id)


@router.get("/reports")
async def reports(request: Request, limit: int = 20) -> dict:
    rows = await request.app.state.store._fetchall(
        "SELECT id, title, body, created_at FROM knowledge WHERE kind='report'"
        " ORDER BY id DESC LIMIT ?", (max(1, min(limit, 100)),))
    return {"items": [dict(r) for r in rows]}


def _intent_item(node: Any, yields: dict | None = None) -> dict:
    """意图节点 → 前端可直接渲染的条目（含派生关系与自评）。

    derived_from / chain_depth 来自 payload（链式派生写的）；
    next_hint / blocked_by 从 detail 的「下一步：/卡点：」段取（settle 写的）。
    """
    node = dict(node)                      # sqlite3.Row 不支持 .get
    payload: dict = {}
    with contextlib.suppress(Exception):
        payload = json.loads(node.get("payload") or "{}") or {}
    detail = str(node.get("detail") or "")
    next_hint = blocked = ""
    for seg in detail.split("｜"):
        if seg.startswith("下一步："):
            next_hint = seg[len("下一步："):][:200]
        elif seg.startswith("卡点："):
            blocked = seg[len("卡点："):][:200]
    y = yields or {}
    return {
        "id": int(node["id"]), "state": node["state"],
        "summary": str(node["summary"])[:220],
        "facts": int(y.get("facts") or 0), "findings": int(y.get("findings") or 0),
        "parent_intent": int(payload.get("parent_intent") or 0),
        "derived_from": int(payload.get("derived_from") or 0),
        "chain_depth": int(payload.get("chain_depth") or 0),
        "goal_id": int(payload.get("goal_id") or 0),
        "next_hint": next_hint, "blocked_by": blocked,
    }


@router.get("/tasks/{task_id}/timeline", response_model=TimelineResponse)
async def task_timeline(task_id: str, request: Request):
    """按「规划轮次」聚合：每轮 planner 的判断 + 派出的意图 + 产出计数。

    这是探索视图的数据源——比节点图更能反映"任务是怎么推进的"。
    顶部还带上**任务原始目标**与**分解目标及证明状态**：
    没有这两块，视图只能看到"跑过什么"，看不到"为什么要跑"。
    """
    store = request.app.state.store
    task = await store.get_task(task_id)

    # 任务原文目标 + 范围 + 状态（用户创建任务时写的东西，必须在视图里出现）
    try:
        scope = json.loads(task.get("scope") or "[]")
    except Exception:
        scope = task.get("scope") or []

    # 分解目标：kind='goal' 的节点（goals 分解产出），带证明状态与关联意图数
    goals_rows = await store._fetchall(
        "SELECT id, summary, state, detail FROM exploration_nodes"
        " WHERE task_id=? AND kind='goal' ORDER BY id", (task_id,))
    intent_rows = await store._fetchall(
        "SELECT id, state, payload FROM exploration_nodes"
        " WHERE task_id=? AND kind='intent'", (task_id,))
    per_goal: dict[int, dict] = {}
    for r in intent_rows:
        with contextlib.suppress(Exception):
            gid = int((json.loads(r["payload"] or "{}") or {}).get("goal_id") or 0)
            if gid:
                d = per_goal.setdefault(gid, {"intents": 0, "running": 0})
                d["intents"] += 1
                if r["state"] == "running":
                    d["running"] += 1
    goals = [{"id": int(g["id"]), "text": str(g["summary"])[:400],
              "state": "proven" if g["state"] == "proven" else "open",
              "evidence": str(g["detail"] or "")[:600],
              **per_goal.get(int(g["id"]), {"intents": 0, "running": 0})}
             for g in goals_rows]
    # 目标证据里引用的 Proof Object 证书：附上摘要与 digest，供时间线/目标视图展示
    try:
        from qsight.core import proof_object as _po

        _proof_chain = await _po.get_proof_chain(store, task_id)
        _chain_ok = bool(_proof_chain) and _po.verify_chain(
            _proof_chain, require_verified=False).ok
        for g in goals:
            _refs = _po.cited_proof_refs(g.get("evidence") or "")
            _hits = [p for p in _proof_chain
                     if p.proof_id in _refs["ids"]
                     or p.certificate_digest.lower() in _refs["digests"]]
            g["proofs"] = [{**_po.proof_summary(p), "chain_ok": _chain_ok}
                           for p in _hits]
            g["proof_id"] = _hits[-1].proof_id if _hits else ""
            g["proof_digest"] = _hits[-1].certificate_digest if _hits else ""
    except Exception:  # noqa: BLE001 - timeline must stay available without proofs
        for g in goals:
            g.setdefault("proofs", [])
            g.setdefault("proof_id", "")
            g.setdefault("proof_digest", "")
    proven = sum(1 for g in goals if g["state"] == "proven")

    # 轮次边界：activity 里的「规划第 N 轮」，其 body 就是 planner 的判断
    marks = await store._fetchall(
        "SELECT created_at, title, body FROM activity WHERE task_id=?"
        " AND title LIKE '规划第 % 轮' ORDER BY id", (task_id,))
    bounds = []
    for m in marks:
        try:
            n = int(str(m["title"]).split("第")[1].split("轮")[0])
        except Exception:
            continue
        bounds.append({"round": n, "at": m["created_at"], "note": str(m["body"] or "")[:400]})

    # 意图 + 产出
    intents = await store._fetchall(
        "SELECT id, created_at, state, summary, payload, detail FROM exploration_nodes"
        " WHERE task_id=? AND kind='intent' ORDER BY id", (task_id,))
    yields = await store.intent_yields(task_id, limit=500)
    ymap = {int(y["intent_id"]): y for y in yields}

    out = []
    for i, b in enumerate(bounds):
        start = b["at"]
        end = bounds[i + 1]["at"] if i + 1 < len(bounds) else "9999"
        group = [x for x in intents if start <= str(x["created_at"]) < end]
        items = []
        for x in group:
            y = ymap.get(int(x["id"]), {})
            items.append(_intent_item(x, y))
        out.append({**b, "intents": items})

    # 还没进入任何轮次的意图（例如续跑接上的）
    covered = {it["id"] for r in out for it in r["intents"]}
    rest = [x for x in intents if int(x["id"]) not in covered]
    if rest:
        out.append({"round": 0, "at": rest[0]["created_at"], "note": "（续跑接上的意图）",
                    "intents": [_intent_item(x, ymap.get(int(x["id"]), {})) for x in rest]})
    return {"task_id": task_id, "rounds": out,
            "total_rounds": len([r for r in out if r["round"] > 0]),
            # 视图顶部要的「为什么跑」：原文目标 + 范围 + 分解目标进度
            "task": {"title": str(task.get("title") or ""),
                     "goal": str(task.get("goal") or ""),
                     "scope": scope if isinstance(scope, list) else [str(scope)],
                     "status": str(task.get("status") or ""),
                     "rounds": int(task.get("rounds") or 0),
                     "token_used": int(task.get("token_used") or 0)},
            "goals": goals,
            "progress": {"proven": proven, "total": len(goals),
                         "ratio": round(proven / len(goals), 3) if goals else 0.0}}


@router.get("/tasks/{task_id}/traces")
async def task_traces(task_id: str, request: Request) -> dict:
    """按意图聚合的 worker 轨迹（回放入口）：每条意图多少步、用了哪些工具、什么时候结束。"""
    store = request.app.state.store
    await store.get_task(task_id)
    rows = await store._fetchall(
        "SELECT intent_id, kind, COUNT(*) AS n, MIN(seq) AS first_seq, MAX(seq) AS last_seq,"
        " MIN(created_at) AS started_at, MAX(created_at) AS ended_at"
        " FROM activity WHERE task_id=? GROUP BY intent_id, kind", (task_id,))
    agg: dict[int, dict] = {}
    for r in rows:
        iid = int(r["intent_id"] or 0)
        d = agg.setdefault(iid, {"intent_id": iid, "tools": 0, "steps": 0,
                                 "first_seq": r["first_seq"], "last_seq": r["last_seq"],
                                 "started_at": r["started_at"], "ended_at": r["ended_at"]})
        if r["kind"] == "tool":
            d["tools"] += int(r["n"])
        elif r["kind"] == "intent":
            d["steps"] += int(r["n"])
        d["first_seq"] = min(d["first_seq"] or 0, r["first_seq"] or 0) or r["first_seq"]
        d["last_seq"] = max(d["last_seq"] or 0, r["last_seq"] or 0)
        d["ended_at"] = max(str(d["ended_at"] or ""), str(r["ended_at"] or ""))
    intents = {n["id"]: n for n in await store.list_nodes(task_id, kind="intent", limit=500)}
    items = []
    for iid, d in sorted(agg.items(), key=lambda kv: kv[1]["first_seq"] or 0):
        node = intents.get(iid) or {}
        items.append({**d, "summary": str(node.get("summary") or "")[:160],
                      "state": node.get("state", ""), "result": str(node.get("detail") or "")[:300]})
    return {"task_id": task_id, "items": items}


@router.get("/tasks/{task_id}/traces/{intent_id}")
async def task_trace_detail(task_id: str, intent_id: int, request: Request,
                            offset: int = 0, limit: int = 100) -> dict:
    """某条意图的分步回放：工具调用 + 响应片段（按 seq 升序，可分页）。"""
    store = request.app.state.store
    await store.get_task(task_id)
    rows = await store._fetchall(
        "SELECT seq, kind, worker, title, body, created_at FROM activity"
        " WHERE task_id=? AND intent_id=? ORDER BY seq ASC LIMIT ? OFFSET ?",
        (task_id, intent_id, max(1, min(limit, 500)), max(0, offset)))
    total = await store._fetchone(
        "SELECT COUNT(*) c FROM activity WHERE task_id=? AND intent_id=?", (task_id, intent_id))
    return {"task_id": task_id, "intent_id": intent_id,
            "items": [dict(r) for r in rows], "offset": offset,
            "total": int((total["c"] if total else 0) or 0)}


@router.get("/tasks/{task_id}/traces/{intent_id}/tools")
async def task_trace_tools(task_id: str, intent_id: int, request: Request) -> dict:
    """该意图的工具调用统计（哪些工具、成功/失败、耗时）。"""
    rows = await request.app.state.store._fetchall(
        "SELECT tool, COUNT(*) n, SUM(ok=0) bad, CAST(AVG(ms) AS INTEGER) avg_ms"
        " FROM tool_runs WHERE task_id=? AND intent_id=? GROUP BY tool ORDER BY n DESC",
        (task_id, intent_id))
    return {"task_id": task_id, "intent_id": intent_id,
            "items": [{"tool": r["tool"], "calls": int(r["n"]), "failed": int(r["bad"] or 0),
                       "avg_ms": int(r["avg_ms"] or 0)} for r in rows]}


# --------------------------------------------------------------------- #
# 请求画像（请求瀑布 + 失败聚类 + 成本）
# --------------------------------------------------------------------- #
@router.get("/tasks/{task_id}/traffic", response_model=TrafficResponse)
async def task_traffic(task_id: str, request: Request, limit: int = 400, offset: int = 0):
    """一次任务的请求画像：瀑布时间线、重复聚类、状态/主机分布、LLM 成本。

    全部是统计量，用来回答"请求花在哪、有没有白打、上下文被什么撑大"。
    """
    store = request.app.state.store
    await store.get_task(task_id)
    n = max(1, min(int(limit or 400), 2000))
    rows = await store._fetchall(
        "SELECT id, ts, method, host, path, url, status, resp_len, request_sig"
        " FROM exchanges WHERE task_id=? ORDER BY id ASC", (task_id,))
    items = [dict(r) for r in rows]
    # 瀑布：以第一条为 0 的相对时间（秒），并按 (method,url) 标出重复序号
    seen: dict[str, int] = {}
    t0 = items[0]["ts"] if items else ""
    timeline = []
    for r in items:
        key = f"{r['method']} {r['url']}"
        seen[key] = seen.get(key, 0) + 1
        timeline.append({
            "id": int(r["id"]), "ts": r["ts"], "method": r["method"],
            "path": (r["path"] or "/")[:120], "host": r["host"],
            "status": int(r["status"] or 0), "len": int(r["resp_len"] or 0),
            "dup": seen[key] - 1, "url": r["url"],
        })
    unique = len(seen)
    total = len(items)
    dup = max(0, total - unique)
    by_status: dict[str, int] = {}
    by_host: dict[str, int] = {}
    for r in timeline:
        by_status[str(r["status"])] = by_status.get(str(r["status"]), 0) + 1
        by_host[str(r["host"])] = by_host.get(str(r["host"]), 0) + 1
    # 失败聚类：4xx/5xx 按 host+状态归类（看"哪一层在挡"）
    fails: dict[str, dict] = {}
    for r in timeline:
        if r["status"] >= 400 or r["status"] == 0:
            k = f"{r['host']} · {r['status']}"
            row = fails.setdefault(k, {"key": k, "count": 0, "sample": r["path"]})
            row["count"] += 1
    # 重复聚类：同 (method,url) 出现 >1 次的
    dups = [{"url": k.split(" ", 1)[1], "method": k.split(" ", 1)[0], "times": v}
            for k, v in sorted(seen.items(), key=lambda kv: -kv[1]) if v > 1][:15]
    tools = await store.tool_usage(task_id)
    llm = [{"role": r["role"], "calls": int(r["n"]),
            "avg_prompt": int(r["p"] or 0), "avg_out": int(r["c"] or 0)}
           for r in await store._fetchall(
               "SELECT role, COUNT(*) n, AVG(prompt_tokens) p, AVG(completion_tokens) c"
               " FROM llm_records WHERE task_id=? GROUP BY role ORDER BY n DESC", (task_id,))]
    return {
        "task_id": task_id,
        "summary": {"requests": total, "unique": unique, "duplicated": dup,
                    "dup_rate": round(dup / total, 3) if total else 0.0,
                    "avg_len": int(sum(r["len"] for r in timeline) / total) if total else 0,
                    "hosts": len(by_host)},
        "timeline": timeline[-n:] if not offset else timeline[max(0, int(offset)):max(0, int(offset)) + n],
        "by_status": by_status, "by_host": by_host,
        "fail_clusters": sorted(fails.values(), key=lambda x: -x["count"])[:12],
        "dup_clusters": dups, "tools": tools,
        "llm": llm, "t0": t0,
        "total": total, "offset": max(0, int(offset)), "limit": n,
    }


@router.get("/tasks/{task_id}/sessions", response_model=SessionsResponse)
async def task_sessions(task_id: str, request: Request):
    """本任务的会话列表（会话是能力的一部分，前端/planner 都要能看到）。

    `alive` 表示进程内连接是否还在——服务重启后元数据还在但连接已断，
    这个字段就是"能不能直接拿来用"的唯一依据。
    """
    from qsight.core import sessions as _sess

    store = request.app.state.store
    await store.get_task(task_id)
    rows = await store.list_sessions(task_id, limit=100)
    items = []
    for r in rows:
        live = _sess.get(int(r["id"]))
        data = r.get("data") or {}
        items.append({
            "id": int(r["id"]), "kind": r["kind"], "label": r["label"],
            "target": r["target"], "state": r["state"],
            "last_used_at": r["last_used_at"], "created_at": r["created_at"],
            "alive": live is not None,
            "detail": {"cookies": sorted((data.get("cookies") or {}).keys()),
                       "command": str(data.get("command") or "")[:120]},
        })
    return {"task_id": task_id, "items": items,
            "open_count": sum(1 for i in items if i["state"] == "open")}


@router.get("/tool-health", response_model=ToolHealthResponse)
async def tool_health(request: Request, tasks: int = 6):
    """工具健康看板：使用面 + 从未调用的工具 + 经验采纳率。"""
    store = request.app.state.store
    tids = [r["task_id"] for r in await store._fetchall(
        "SELECT task_id, COUNT(*) c FROM tool_runs GROUP BY task_id"
        " ORDER BY MAX(id) DESC LIMIT ?", (max(1, min(int(tasks or 6), 30)),))]
    usage: list[dict] = []
    unused: list[str] = []
    if tids:
        ph = ",".join("?" for _ in tids)
        usage = [{"tool": r["tool"], "calls": int(r["n"]),
                  "ok": int(r["ok"] or 0),
                  "rate": round(int(r["ok"] or 0) / int(r["n"]), 3) if r["n"] else 0,
                  "avg_ms": int(r["avg_ms"] or 0),
                  "ledger_hits": int(r["hits"] or 0),
                  "dup_blocked": int(r["dups"] or 0)}
                 for r in await store._fetchall(
                     f"SELECT tool, COUNT(*) n, COALESCE(SUM(ok),0) ok, AVG(ms) avg_ms,"
                     f" SUM(CASE WHEN error='ledger_hit' THEN 1 ELSE 0 END) hits,"
                     f" SUM(CASE WHEN error='duplicate_request' THEN 1 ELSE 0 END) dups"
                     f" FROM tool_runs WHERE task_id IN ({ph}) GROUP BY tool ORDER BY n DESC", tids)]
        from qsight.core.agents import T_WORKER

        used = {u["tool"] for u in usage}
        unused = [t for t in T_WORKER if t not in used]
    knowledge = []
    try:
        knowledge = await store.knowledge_health(limit=20)
    except Exception:
        knowledge = []
    # 输出体量（上下文成本）：哪个工具最吃上下文，直接来自 tool_io 实测
    io_stats: dict = {"items": [], "total_chars": 0, "total_calls": 0}
    with contextlib.suppress(Exception):
        io_stats = await store.tool_io_stats(tasks=max(1, min(int(tasks or 6), 30)))
    return {"tasks": tids, "usage": usage, "unused": unused,
            "total_calls": sum(u["calls"] for u in usage), "knowledge": knowledge,
            "tool_io": io_stats}

@router.get("/capability/metrics")
async def capability_metrics(request: Request, limit_tasks: int = 200) -> dict:
    """能力/长尾指标（事件日志 + Goal + 归因）；只读。"""
    from qsight.core import metrics

    return await metrics.overview(request.app.state.store, limit_tasks=limit_tasks)


@router.get("/workflows")
async def workflow_catalogue() -> dict:
    """类别 workflow 目录（owner/步骤数）。"""
    from qsight.core import workflows

    return {"items": workflows.catalogue()}


@router.get("/tasks/{task_id}/event-log")
async def task_event_log(task_id: str, request: Request, limit: int = 200) -> dict:
    """任务事件日志（DSH session-log 投影的原始事实）。"""
    from qsight.core import event_log

    store = request.app.state.store
    items = await event_log.list_events(store, task_id, limit=limit)
    total = await event_log.count(store, task_id)
    return {"task_id": task_id, "items": items, "total": total}


@router.get("/tasks/{task_id}/projection")
async def task_projection(task_id: str, request: Request) -> dict:
    """任务投影（findings/chains/coverage/goals；planner/worker 同源）。"""
    from qsight.core import event_log
    import time

    now = time.monotonic()
    hit = _PROJ_CACHE.get(task_id)
    if hit and now - hit[0] < 2.0:
        return hit[1]
    data = await event_log.project(request.app.state.store, task_id)
    _PROJ_CACHE[task_id] = (now, data)
    if len(_PROJ_CACHE) > 80:
        for k, (ts, _) in sorted(_PROJ_CACHE.items(), key=lambda x: x[1][0])[:20]:
            _PROJ_CACHE.pop(k, None)
    return data


@router.get("/tasks/{task_id}/goals")
async def task_goals(task_id: str, request: Request) -> dict:
    """统一 Goal 读模型：持久 Goal + planner 分解目标（带 source 标记）。"""
    from qsight.core import goal_engine

    return await goal_engine.summary(request.app.state.store, task_id)


@router.get("/capability/snapshots")
async def capability_snapshots(request: Request) -> dict:
    from qsight.core import metrics

    return {"items": await metrics.snapshots(request.app.state.store)}


@router.post("/capability/snapshot")
async def capability_snapshot(request: Request, label: str = "") -> dict:
    from qsight.core import metrics

    return await metrics.save_snapshot(request.app.state.store, label)


@router.get("/capability/compare")
async def capability_compare(request: Request, before: str = "", after: str = "") -> dict:
    from qsight.core import metrics

    return await metrics.compare_snapshots(request.app.state.store, before, after)
