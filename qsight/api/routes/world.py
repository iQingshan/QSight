"""Campaign world-model / capability-map API (read-only projection)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["world"])


class CampaignFocus(BaseModel):
    focus: str = Field(default="", max_length=600)
    note: str = Field(default="", max_length=1000)


class ExperimentResult(BaseModel):
    verdict: str = Field(default="inconclusive", max_length=30)
    note: str = Field(default="", max_length=1000)
    finding_id: int = 0
    evidence_ref: str = Field(default="", max_length=200)


class ReconFusionBody(BaseModel):
    text: str = Field(default="", max_length=2_000_000)
    path: str = Field(default="", max_length=500)
    base_url: str = Field(default="", max_length=500)
    source: str = Field(default="", max_length=200)


@router.get("/tasks/{task_id}/world")
async def task_world(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    task = await store.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import world_model as _wm
    return await _wm.build(store, task_id)


@router.post("/tasks/{task_id}/campaign")
async def set_campaign_focus(task_id: str, body: CampaignFocus, request: Request) -> dict:
    """Operator-defined campaign focus / ROE note; planner reads it on every tick."""
    store = request.app.state.store
    task = await store.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    doc = {"focus": body.focus.strip()[:600], "note": body.note.strip()[:1000],
           "updated_at": __import__("datetime").datetime.now(
               __import__("datetime").timezone.utc).isoformat()}
    await store.set_setting(f"task.campaign.focus.{task_id}", doc)
    await store.add_activity(
        task_id, 0, 0, "system", "操作员调整战役焦点",
        (f"焦点：{doc['focus']}" if doc["focus"] else "已清除焦点") + (f"；{doc['note']}" if doc["note"] else ""),
        kind="system")
    await store.audit("campaign.focus", {"task_id": task_id, **doc})
    return {"ok": True, "campaign": doc}


@router.get("/tasks/{task_id}/campaign/plan")
async def get_campaign_plan(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import campaign_planner as _cp
    from qsight.core import world_model as _wm
    world = await _wm.build(store, task_id)
    saved = {}
    try:
        saved = await store.get_setting(f"task.campaign.plan.{task_id}", {}) or {}
    except Exception:
        pass
    plan = saved.get("plan", saved) if isinstance(saved, dict) else {}
    if not plan or not plan.get("hypotheses"):
        plan = _cp.draft_plan(world)
    check = _cp.validate_plan(plan, world)
    return {"ok": True, "saved": bool(saved), "plan": plan, "validation": check,
            "experiment_results": await _cp.load_results(store, task_id)}


@router.post("/tasks/{task_id}/campaign/plan")
async def save_campaign_plan(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import campaign_planner as _cp
    from qsight.core import world_model as _wm
    body = await request.json()
    doc = body.get("plan", body) if isinstance(body, dict) else body
    world = await _wm.build(store, task_id)
    return await _cp.save_plan(store, task_id, doc, world)


@router.post("/tasks/{task_id}/experiments/{experiment_id}/result")
async def set_experiment_result(task_id: str, experiment_id: str,
                                body: ExperimentResult, request: Request) -> dict:
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import campaign_planner as _cp
    return await _cp.record_experiment_result(
        store, task_id, experiment_id, body.verdict, note=body.note,
        finding_id=body.finding_id, evidence_ref=body.evidence_ref)


@router.post("/tasks/{task_id}/recon/fusion")
async def recon_fusion_ingest(task_id: str, body: ReconFusionBody, request: Request) -> dict:
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import recon_fusion as _rf
    out = await _rf.ingest(store, task_id, text=body.text, path=body.path,
                           base_url=body.base_url, source=body.source)
    if not out.get("ok"):
        raise HTTPException(status_code=400, detail=out.get("error") or "ingest failed")
    return out


@router.get("/tasks/{task_id}/recon/fusion")
async def recon_fusion_get(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    doc = await store.get_setting(f"task.recon_fusion.{task_id}", {}) or {}
    return {"ok": True, "recon_fusion": doc}


@router.get("/tasks/{task_id}/ops")
async def task_ops(task_id: str, request: Request) -> dict:
    """Operator console data: what is running + what real findings were found."""
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import world_model as _wm
    world = await _wm.build(store, task_id)
    findings = []
    active = []
    recent = []
    with __import__("contextlib").suppress(Exception):
        findings = [dict(r) for r in await store._fetchall(
            "SELECT id,title,severity,verify_state,impact_state,disposition,endpoint,parameter,"
            "vulnclass,substr(evidence,1,1200) evidence,root_cause,status "
            "FROM findings WHERE task_id=? AND status!='merged' ORDER BY "
            "CASE lower(trim(severity)) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id", (task_id,)) or []]
    with __import__("contextlib").suppress(Exception):
        active = [dict(r) for r in await store._fetchall(
            "SELECT id,state,summary,substr(detail,1,260) detail FROM exploration_nodes "
            "WHERE task_id=? AND kind='intent' AND state IN ('running','open','paused') "
            "ORDER BY CASE state WHEN 'running' THEN 0 WHEN 'open' THEN 1 ELSE 2 END, id DESC LIMIT 12",
            (task_id,)) or []]
    with __import__("contextlib").suppress(Exception):
        recent = [dict(r) for r in await store._fetchall(
            "SELECT created_at,title,substr(body,1,220) body FROM activity "
            "WHERE task_id=? ORDER BY id DESC LIMIT 18", (task_id,)) or []]
    clusters = world.get("finding_clusters") or []
    hit = {int(x) for c in clusters for x in (c.get("finding_ids") or [])}
    for f in findings:
        f["in_cluster"] = int(f.get("id") or 0) in hit
    return {
        "ok": True, "task": world.get("task"), "phase": world.get("campaign", {}).get("stage"),
        "operator_focus": world.get("campaign", {}).get("operator_focus"),
        "stats": {
            "findings": len(findings),
            "verified": sum(1 for f in findings if f.get("verify_state") in ("verified", "impact-proven")),
            "impact_proven": sum(1 for f in findings if f.get("impact_state") in ("impact-proven", "proven")),
            "high_critical": sum(1 for f in findings if str(f.get("severity") or "").lower() in ("high", "critical")),
            "clusters": len(clusters),
            "active": sum(1 for i in active if i.get("state") == "running"),
        },
        "doing": {"intents": active, "recent": recent,
                  "batch": (world.get("campaign_v2") or {}).get("counts") or {},
                  "foothold": (world.get("foothold") or {}).get("stage_label") or ""},
        "found": {"findings": findings, "clusters": clusters},
    }


@router.get("/tasks/{task_id}/graphs")
async def task_graphs(task_id: str, request: Request) -> dict:
    """Three-graph workspace: exploration, asset, evidence."""
    store = request.app.state.store
    if not await store.get_task(task_id):
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core import evidence_graph as _eg
    # Exploration graph (bounded)
    raw_nodes = []
    raw_edges = []
    with __import__("contextlib").suppress(Exception):
        raw_nodes = [dict(r) for r in await store._fetchall(
            "SELECT id,kind,state,summary FROM exploration_nodes WHERE task_id=? "
            "ORDER BY id DESC LIMIT 220", (task_id,)) or []]
    with __import__("contextlib").suppress(Exception):
        raw_edges = [dict(r) for r in await store._fetchall(
            "SELECT from_id,to_id,kind FROM exploration_edges WHERE task_id=? LIMIT 500", (task_id,)) or []]
    raw_nodes = list(reversed(raw_nodes))
    ex_nodes = [{"id": f"n{n['id']}", "label": str(n.get("summary") or "")[:140],
                 "kind": str(n.get("kind") or ""), "state": str(n.get("state") or ""),
                 "raw_id": n["id"]} for n in raw_nodes]
    ex_ids = {n["id"] for n in ex_nodes}
    ex_edges = [{"source": f"n{e['from_id']}", "target": f"n{e['to_id']}", "kind": str(e.get("kind") or "")}
                for e in raw_edges if f"n{e['from_id']}" in ex_ids and f"n{e['to_id']}" in ex_ids]
    # Asset graph
    assets = []
    aedges = []
    with __import__("contextlib").suppress(Exception):
        assets = [dict(r) for r in await store._fetchall(
            "SELECT id,type,value,url FROM assets WHERE id IN (SELECT asset_id FROM task_assets WHERE task_id=?)",
            (task_id,)) or []]
    with __import__("contextlib").suppress(Exception):
        aedges = [dict(r) for r in await store._fetchall(
            "SELECT parent_id,child_id,kind FROM asset_edges WHERE task_id=?", (task_id,)) or []]
    as_nodes = [{"id": f"a{a['id']}", "label": str(a.get("value") or a.get("url") or "")[:110],
                 "kind": str(a.get("type") or ""), "raw_id": a["id"]} for a in assets]
    as_ids = {n["id"] for n in as_nodes}
    as_edges = [{"source": f"a{e['parent_id']}", "target": f"a{e['child_id']}", "kind": str(e.get("kind") or "")}
                for e in aedges if f"a{e['parent_id']}" in as_ids and f"a{e['child_id']}" in as_ids]
    ev = await _eg.build(store, task_id)
    return {"ok": True, "task_id": task_id,
            "exploration": {"nodes": ex_nodes, "edges": ex_edges, "stats": {"nodes": len(ex_nodes), "edges": len(ex_edges)}},
            "asset": {"nodes": as_nodes, "edges": as_edges, "stats": {"nodes": len(as_nodes), "edges": len(as_edges)}},
            "evidence": ev}


@router.get("/tasks/{task_id}/telemetry")
async def task_telemetry_route(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    task = await store.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    from qsight.core.telemetry import task_telemetry
    return await task_telemetry(store, task)


@router.get("/gates")
async def list_gates_route() -> dict:
    from qsight.core import gate_registry
    return {"ok": True, **gate_registry.audit_state()}


@router.get("/gate-assertions")
async def list_gate_assertions(request: Request) -> dict:
    from qsight.core import gate_assertions
    items = await gate_assertions.all_assertions(request.app.state.store)
    return {"ok": True, "items": items}


@router.post("/gate-assertions")
async def add_gate_assertion(request: Request) -> dict:
    body = await request.json()
    from qsight.core import gate_assertions
    rid = await gate_assertions.add_assertion(
        request.app.state.store, name=str(body.get("name") or ""),
        scope=str(body.get("scope") or "general"),
        verdict=str(body.get("verdict") or "reject"),
        reason=str(body.get("reason") or ""),
        created_from=str(body.get("created_from") or ""),
        approved_by=str(body.get("approved_by") or ""),
        task_id=str(body.get("task_id") or ""))
    return {"ok": True, "id": rid}


@router.patch("/gate-assertions/{aid}")
async def patch_gate_assertion(aid: int, request: Request) -> dict:
    body = await request.json()
    from qsight.core import gate_assertions
    await gate_assertions.update_assertion(request.app.state.store, aid, **body)
    return {"ok": True}


@router.delete("/gate-assertions/{aid}")
async def delete_gate_assertion(aid: int, request: Request) -> dict:
    from qsight.core import gate_assertions
    await gate_assertions.delete_assertion(request.app.state.store, aid)
    return {"ok": True}


__all__ = ["router"]
