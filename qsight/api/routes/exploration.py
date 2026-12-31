"""探索图查询端点（对齐 ARTEX /api/exploration/*）。"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

router = APIRouter(prefix="/api/exploration", tags=["exploration"])


@router.get("/nodes")
async def nodes(request: Request, task_id: str, kind: str | None = None, limit: int = 500) -> dict:
    return {"items": await request.app.state.store.list_nodes(task_id, kind=kind, limit=limit)}


@router.get("/intents")
async def intents(request: Request, task_id: str, limit: int = 200) -> dict:
    rows = await request.app.state.store.list_nodes(task_id, kind="intent", limit=limit)
    return {"items": rows}


@router.get("/facts")
async def facts(request: Request, task_id: str, limit: int = 200,
                state: str | None = None) -> dict:
    rows = await request.app.state.store.list_nodes(task_id, kind="fact", limit=limit)
    if state:
        rows = [r for r in rows if str(r.get("state") or "") == state]
    return {"items": rows}


class FactCreate(BaseModel):
    task_id: str
    summary: str
    detail: str = ""


class FactPatch(BaseModel):
    task_id: str
    summary: str | None = None
    detail: str | None = None
    state: str | None = None


@router.post("/facts")
async def create_fact(body: FactCreate, request: Request) -> dict:
    """人工新增事实（docs/246 P1）。建完即被 planner/worker 召回（facts_by_validity）。"""
    store = request.app.state.store
    await store.get_task(body.task_id)
    summary = (body.summary or "").strip()
    if not summary:
        raise HTTPException(status_code=400, detail="summary 不能为空")
    nid = await store.add_node(
        body.task_id, "fact", summary[:500], detail=(body.detail or "")[:4000],
        state="open", payload={"manual": True, "fact_kind": "manual"})
    await store.add_activity(body.task_id, nid, 0, "human", "人工新增事实",
                             f"#{nid} {summary[:160]}", kind="system")
    with __import__("contextlib").suppress(Exception):
        await store.audit("fact.create", {"task_id": body.task_id, "id": nid})
    return {"ok": True, "id": nid, "item": await store.get_node(nid)}


@router.patch("/facts/{fact_id}")
async def update_fact(fact_id: int, body: FactPatch, request: Request) -> dict:
    """人工修改事实（summary/detail/state）。保留人工标记，写活动流与审计。"""
    store = request.app.state.store
    node = await store.get_node(int(fact_id))
    if str(node.get("kind")) != "fact" or str(node.get("task_id")) != str(body.task_id):
        raise HTTPException(status_code=404, detail="fact 不存在")
    fields: dict = {}
    if body.summary is not None:
        sm = body.summary.strip()
        if not sm:
            raise HTTPException(status_code=400, detail="summary 不能为空")
        fields["summary"] = sm[:500]
    if body.detail is not None:
        fields["detail"] = body.detail[:4000]
    if body.state is not None:
        if body.state not in ("open", "stale", "refuted"):
            raise HTTPException(status_code=400, detail="state 只能是 open/stale/refuted")
        fields["state"] = body.state
    if not fields:
        return {"ok": True, "item": node}
    payload = dict(node.get("payload") or {})
    payload["manual"] = True
    payload["human_edited"] = True
    fields["payload"] = payload
    before = {"summary": node.get("summary"), "detail": str(node.get("detail") or "")[:200],
              "state": node.get("state")}
    await store.update_node(int(fact_id), **fields)
    await store.add_activity(
        body.task_id, int(fact_id), 0, "human", "人工修改事实",
        f"#{fact_id} 前：{str(before['summary'])[:80]} → 后：{str(fields.get('summary', before['summary']))[:80]}"
        + (f"（state={fields['state']}）" if "state" in fields else ""), kind="system")
    with __import__("contextlib").suppress(Exception):
        await store.audit("fact.update", {"task_id": body.task_id, "id": int(fact_id),
                                           "keys": list(fields), "before": before})
    return {"ok": True, "item": await store.get_node(int(fact_id))}


@router.delete("/facts/{fact_id}")
async def delete_fact(fact_id: int, request: Request, task_id: str) -> dict:
    """人工删除事实（节点+边+锚点），写活动流与审计。"""
    store = request.app.state.store
    node = await store.get_node(int(fact_id))
    if str(node.get("kind")) != "fact" or str(node.get("task_id")) != str(task_id):
        raise HTTPException(status_code=404, detail="fact 不存在")
    ok = await store.delete_node(task_id, int(fact_id))
    await store.add_activity(task_id, int(fact_id), 0, "human", "人工删除事实",
                             f"#{fact_id} {str(node.get('summary'))[:160]}", kind="system")
    with __import__("contextlib").suppress(Exception):
        await store.audit("fact.delete", {"task_id": task_id, "id": int(fact_id),
                                           "summary": node.get("summary")})
    return {"ok": bool(ok), "id": int(fact_id)}


@router.get("/findings")
async def findings(request: Request, task_id: str, limit: int = 200) -> dict:
    store = request.app.state.store
    items = await store.list_findings(task_id, limit=limit)
    try:
        from qsight.core import proof_object as _po

        await _po.attach_finding_proofs(store, items, task_id=task_id)
    except Exception:  # noqa: BLE001
        pass
    return {"items": items}


@router.get("/frontier")
async def frontier(request: Request, task_id: str) -> dict:
    rows = await request.app.state.store.list_nodes(task_id, kind="intent", limit=500)
    return {"items": [r for r in rows if r["state"] == "open"]}


@router.get("/stats")
async def stats(request: Request, task_id: str) -> dict:
    ov = await request.app.state.store.overview(task_id)
    return {"node_stats": ov.node_stats, "coverage": ov.coverage}


@router.get("/activity/history")
async def activity_history(request: Request, task_id: str, after_seq: int = 0,
                           limit: int = 200) -> dict:
    items = await request.app.state.store.list_activity(task_id, after_seq=after_seq, limit=limit)
    return {"items": items, "last_seq": items[-1]["seq"] if items else after_seq}


@router.get("/graph")
async def graph_alias(request: Request, task_id: str) -> dict:
    # 兼容旧调用方：别名保持完整图；主图端点 /api/tasks/{id}/graph 默认有界。
    return await request.app.state.store.graph(task_id, full=True)


@router.get("/activity")
async def activity_alias(request: Request, task_id: str, after_seq: int = 0, limit: int = 200) -> dict:
    return {"items": await request.app.state.store.list_activity(task_id, after_seq=after_seq, limit=limit)}


@router.get("/activity/{seq}")
async def activity_one(seq: int, request: Request, task_id: str) -> dict:
    rows = await request.app.state.store.list_activity(task_id, after_seq=seq - 1, limit=1)
    return rows[0] if rows else {}
