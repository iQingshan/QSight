"""任务域补充端点（对齐 ARTEX /api/tasks/* 的剩余路由）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel

from qsight.core.terminal import NotFound

router = APIRouter(prefix="/api/tasks", tags=["tasks-extra"])


class PatchTask(BaseModel):
    title: str | None = None


class CategoryBody(BaseModel):
    category: str


class BatchBody(BaseModel):
    ids: list[str] = []
    action: str = "pause"


class AssetRef(BaseModel):
    asset_id: int


@router.delete("/{task_id}")
async def delete_task(task_id: str, request: Request) -> dict:
    await request.app.state.manager.delete(task_id)
    await request.app.state.store.audit("task.delete", {"task_id": task_id})
    return {"ok": True}


@router.patch("/{task_id}")
async def patch_task(task_id: str, body: PatchTask, request: Request) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    if body.title is not None:
        await store._exec("UPDATE tasks SET title=?, updated_at=? WHERE id=?",
                          (body.title[:200], __import__("datetime").datetime.utcnow().isoformat(), task_id))
    return await store.get_task(task_id)


@router.patch("/{task_id}/category")
async def patch_category(task_id: str, body: CategoryBody, request: Request) -> dict:
    await request.app.state.store.get_task(task_id)
    await request.app.state.store._exec(
        "UPDATE tasks SET category=?, updated_at=datetime('now') WHERE id=?", (body.category, task_id))
    return {"ok": True, "category": body.category}


@router.post("/{task_id}/resume")
async def resume(task_id: str, request: Request) -> dict:
    await request.app.state.manager.resume(task_id)
    return {"ok": True}


@router.post("/{task_id}/archive")
async def archive(task_id: str, request: Request, delete: bool = False) -> dict:
    """归档 = 快照整任务到 task_archives；delete=true 时顺手删掉原任务。"""
    store = request.app.state.store
    manager = request.app.state.manager
    res = await store.archive_task(task_id)
    if delete:
        await manager.delete(task_id)
        res["deleted"] = True
    return res


@router.post("/archive/batch")
async def archive_batch(body: BatchBody, request: Request) -> dict:
    store = request.app.state.store
    rows, ok = [], 0
    for tid in body.ids:
        try:
            rows.append(await store.archive_task(tid))
            ok += 1
        except Exception as exc:
            rows.append({"task_id": tid, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return {"ok": True, "count": ok, "items": rows}


@router.post("/category/batch")
async def category_batch(body: BatchBody, request: Request) -> dict:
    """批量改分类；body.action 复用为分类名（ARTEX 该接口也只带 category 字段）。"""
    store = request.app.state.store
    category = (body.action or "general").strip()[:60]
    done = 0
    for tid in body.ids:
        try:
            await store.get_task(tid)
            await store._exec("UPDATE tasks SET category=?, updated_at=datetime('now')"
                              " WHERE id=?", (category, tid))
            done += 1
        except Exception:
            continue
    await store.audit("task.category.batch", {"category": category, "count": done})
    return {"ok": True, "count": done, "category": category}


@router.post("/control/batch")
async def control_batch(body: BatchBody, request: Request) -> dict:
    mgr = request.app.state.manager
    done = 0
    for tid in body.ids:
        try:
            if body.action == "pause":
                await mgr.pause(tid)
            elif body.action == "resume":
                await mgr.resume(tid)
            elif body.action == "stop":
                await mgr.stop(tid)
            done += 1
        except Exception:
            continue
    return {"ok": True, "count": done}


@router.get("/{task_id}/coverage")
async def coverage(task_id: str, request: Request) -> dict:
    ov = await request.app.state.store.overview(task_id)
    return {"coverage": ov.coverage, "counts": ov.node_stats}


@router.get("/{task_id}/coverage-graph")
async def coverage_graph(task_id: str, request: Request) -> dict:
    # 兼容旧调用方：此别名仍返回完整图；主图端点 /api/tasks/{id}/graph 默认有界。
    return await request.app.state.store.graph(task_id, full=True)


@router.get("/{task_id}/intents")
async def intents(task_id: str, request: Request, limit: int = 200) -> dict:
    return {"items": await request.app.state.store.list_nodes(task_id, kind="intent", limit=limit)}


@router.get("/{task_id}/intent-assets")
async def intent_assets(task_id: str, request: Request) -> dict:
    rows = await request.app.state.store.list_nodes(task_id, kind="intent", limit=500)
    out = []
    for r in rows:
        assets = await request.app.state.store.intent_assets(r["id"])
        out.append({"intent_id": r["id"], "assets": [{k: a[k] for k in ("id", "type", "value")} for a in assets]})
    return {"items": out}


@router.post("/{task_id}/intents/{intent_id}/rerun")
async def rerun_intent(task_id: str, intent_id: int, request: Request) -> dict:
    await request.app.state.store.set_intent_state(intent_id, "open", "rerun_by_user")
    await request.app.state.store.add_activity(task_id, intent_id, 0, "human", "手动重跑意图", "", kind="intent")
    return {"ok": True}


@router.post("/{task_id}/intents/rerun-blocked")
async def rerun_blocked(task_id: str, request: Request) -> dict:
    rows = await request.app.state.store.list_nodes(task_id, kind="intent", limit=500)
    n = 0
    for r in rows:
        if r["state"] == "blocked":
            await request.app.state.store.set_intent_state(r["id"], "open", "rerun_blocked")
            n += 1
    return {"ok": True, "count": n}


@router.post("/{task_id}/intents/{intent_id}/messages")
async def intent_message(task_id: str, intent_id: int, request: Request) -> dict:
    body = await request.json()
    message = str(body.get("message") or "")
    ok = await request.app.state.manager.steer(task_id, intent_id, message)
    return {"ok": ok}


@router.get("/{task_id}/chat/status")
async def chat_status(task_id: str, request: Request) -> dict:
    rt = request.app.state.manager._runners.get(task_id)
    return {"active": bool(rt), "status": rt.status if rt else "idle"}


@router.get("/{task_id}/llm/resolution")
async def llm_resolution(task_id: str, request: Request) -> dict:
    from qsight.llm.router import resolve_model
    _, meta = await resolve_model(request.app.state.store, request.app.state.settings)
    return meta


@router.get("/{task_id}/asset-mapping/status")
async def asset_mapping_status(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    last = await store.get_setting(f"task.assetmap.{task_id}", {}) or {}
    assets = await store.list_assets(task_id, limit=1000)
    return {"task_id": task_id, "status": "done" if last else "idle",
            "assets": len(assets), "last_run": last.get("ts", ""),
            "discovered": last.get("discovered", 0), "by_type": last.get("by_type", {})}


@router.post("/{task_id}/asset-mapping")
async def asset_mapping(task_id: str, request: Request) -> dict:
    """从已抓流量里补资产：host → url → ip/端口，全部落 assets 并挂到任务上。"""
    import re
    from urllib.parse import urlparse

    store = request.app.state.store
    await store.get_task(task_id)
    exchanges = await store.list_exchanges(task_id=task_id, limit=1000)
    found: dict[tuple[str, str], dict] = {}
    for ex in exchanges:
        url = str(ex.get("url") or "")
        if not url:
            continue
        pr = urlparse(url)
        host = pr.hostname or str(ex.get("host") or "")
        if host:
            found[(("ip" if re.fullmatch(r"[\d.]+", host) else "subdomain"), host)] = {
                "type": "ip" if re.fullmatch(r"[\d.]+", host) else "subdomain", "value": host}
        if pr.port:
            val = f"{host}:{pr.port}"
            found[("service", val)] = {"type": "service", "value": val}
        path = pr.path or "/"
        if host:
            found[("endpoint", f"{pr.scheme}://{host}{path}")] = {
                "type": "endpoint", "value": f"{pr.scheme}://{host}{path}"[:512]}
    ids = await store.insert_assets(task_id, list(found.values())) if found else []
    by_type: dict[str, int] = {}
    for a in found.values():
        by_type[a["type"]] = by_type.get(a["type"], 0) + 1
    from qsight.db.store import now as _now
    await store.set_setting(f"task.assetmap.{task_id}", {
        "ts": _now(), "discovered": len(ids), "by_type": by_type,
        "exchanges": len(exchanges)})
    await store.audit("task.asset_mapping", {"task_id": task_id, "discovered": len(ids)})
    return {"ok": True, "task_id": task_id, "discovered": len(ids), "by_type": by_type,
            "exchanges": len(exchanges)}


@router.get("/{task_id}/topology-mapping/status")
async def topology_status(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    last = await store.get_setting(f"task.topology.{task_id}", {}) or {}
    return {"task_id": task_id, "status": "done" if last else "idle",
            "nodes": len(last.get("nodes") or []), "edges": len(last.get("edges") or []),
            "last_run": last.get("ts", "")}


@router.post("/{task_id}/topology-mapping")
async def topology_mapping(task_id: str, request: Request) -> dict:
    """由资产 + 漏洞 + 流量推出拓扑：主机→服务→端点→漏洞，落 settings 供前端画图。"""
    from urllib.parse import urlparse

    from qsight.db.store import now as _now

    store = request.app.state.store
    await store.get_task(task_id)
    assets = await store.list_assets(task_id, limit=1000)
    findings = await store.list_findings(task_id, limit=1000)
    exchanges = await store.list_exchanges(task_id=task_id, limit=500)

    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(nid: str, kind: str, label: str) -> None:
        nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label})

    host_of: dict[str, str] = {}
    for a in assets:
        atype, val = a["type"], a["value"]
        nid = f"{atype}:{val}"
        node(nid, atype, val)
        if atype in {"ip", "subdomain", "root_domain", "domain"}:
            host_of.setdefault(val, nid)
        if atype == "service":
            host = val.split(":")[0]
            if host in host_of:
                edges.append({"from": host_of[host], "to": nid, "kind": "exposes"})
        if atype == "endpoint":
            host = (urlparse(val).hostname or "")
            if host in host_of:
                edges.append({"from": host_of[host], "to": nid, "kind": "serves"})
    for ex in exchanges:
        host = str(ex.get("host") or "")
        path = str(ex.get("path") or "/")
        if not host:
            continue
        eid = f"endpoint:{host}{path}"
        node(eid, "endpoint", f"{ex.get('method', 'GET')} {path}")
        if host in host_of:
            edges.append({"from": host_of[host], "to": eid, "kind": "requested"})
    for f in findings:
        fid = f"finding:{f['id']}"
        node(fid, "finding", f"{f['severity']}: {f['title'][:60]}")
        touched = [e for e in edges if e["to"].startswith("endpoint:")
                   and str(f.get("evidence") or "").find(e["to"].split("endpoint:")[1]) >= 0]
        for e in touched[:3]:
            edges.append({"from": e["to"], "to": fid, "kind": "affects"})
    # 去重边
    seen = set()
    uniq = []
    for e in edges:
        k = (e["from"], e["to"], e["kind"])
        if k in seen or e["from"] == e["to"]:
            continue
        seen.add(k)
        uniq.append(e)
    payload = {"ts": _now(), "nodes": list(nodes.values()), "edges": uniq}
    await store.set_setting(f"task.topology.{task_id}", payload)
    await store.audit("task.topology_mapping", {"task_id": task_id,
                                                "nodes": len(payload["nodes"]),
                                                "edges": len(uniq)})
    return {"ok": True, "task_id": task_id, "nodes": len(payload["nodes"]),
            "edges": len(uniq), "topology": payload}


@router.post("/{task_id}/assets")
async def link_asset(task_id: str, body: AssetRef, request: Request) -> dict:
    await request.app.state.store._exec(
        "INSERT OR IGNORE INTO task_assets(task_id,asset_id) VALUES(?,?)", (task_id, body.asset_id))
    return {"ok": True}


@router.delete("/{task_id}/assets/{asset_id}")
async def unlink_asset(task_id: str, asset_id: int, request: Request) -> dict:
    await request.app.state.store._exec(
        "DELETE FROM task_assets WHERE task_id=? AND asset_id=?", (task_id, asset_id))
    return {"ok": True}
