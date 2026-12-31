"""补充分组：schedules / task-archives / visibility / update / sync / side-questions / repeater。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["misc2"])


class ScheduleIn(BaseModel):
    name: str
    cron: str = ""
    goal: str = ""
    scope: list[str] = Field(default_factory=list)
    enabled: bool = True


class BatchIds(BaseModel):
    ids: list[str] = Field(default_factory=list)


class RepeaterIn(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""


async def _list(store, key):
    return await store.get_setting(key, [])


@router.get("/schedules")
async def schedules(request: Request) -> dict:
    return {"items": await _list(request.app.state.store, "schedules")}


@router.post("/schedules")
async def add_schedule(body: ScheduleIn, request: Request) -> dict:
    store = request.app.state.store
    items = await _list(store, "schedules")
    rec = {"id": len(items) + 1, "paused": not body.enabled, **body.model_dump()}
    items.append(rec)
    await store.set_setting("schedules", items)
    return rec


@router.get("/schedules/{sid}")
async def get_schedule(sid: int, request: Request) -> dict:
    items = await _list(request.app.state.store, "schedules")
    return next((s for s in items if s.get("id") == sid), {})


@router.patch("/schedules/{sid}")
async def patch_schedule(sid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    items = await _list(store, "schedules")
    for s in items:
        if s.get("id") == sid:
            s.update(body)
    await store.set_setting("schedules", items)
    return {"ok": True}


@router.delete("/schedules/{sid}")
async def del_schedule(sid: int, request: Request) -> dict:
    store = request.app.state.store
    items = [s for s in await _list(store, "schedules") if s.get("id") != sid]
    await store.set_setting("schedules", items)
    return {"ok": True}


@router.patch("/schedules/{sid}/metadata")
async def sched_meta(sid: int, body: dict, request: Request) -> dict:
    return await patch_schedule(sid, body, request)


@router.patch("/schedules/{sid}/remark")
async def sched_remark(sid: int, body: dict, request: Request) -> dict:
    return await patch_schedule(sid, {"remark": body.get("remark", "")}, request)


@router.post("/schedules/{sid}/pause")
async def pause_sched(sid: int, request: Request) -> dict:
    return await patch_schedule(sid, {"paused": True}, request)


@router.post("/schedules/{sid}/resume")
async def resume_sched(sid: int, request: Request) -> dict:
    return await patch_schedule(sid, {"paused": False}, request)


@router.post("/schedules/{sid}/run-now")
async def run_sched(sid: int, request: Request) -> dict:
    store = request.app.state.store
    items = await _list(store, "schedules")
    rec = next((s for s in items if s.get("id") == sid), None)
    if not rec or not rec.get("goal"):
        return {"ok": False, "error": "调度项缺少目标"}
    task = await request.app.state.manager.create_task(
        title=rec.get("name") or "定时任务", goal=rec["goal"], scope=rec.get("scope") or [])
    return {"ok": True, "task_id": task["id"]}


@router.get("/task-archives")
async def archives(request: Request, task_id: str = "", limit: int = 100) -> dict:
    return {"items": await request.app.state.store.list_archives(task_id=task_id, limit=limit)}


@router.get("/task-archives/{aid}")
async def archive_one(aid: int, request: Request, full: bool = False) -> dict:
    return await request.app.state.store.get_archive(aid, with_payload=full)


@router.delete("/task-archives/{aid}")
async def archive_del(aid: int, request: Request) -> dict:
    store = request.app.state.store
    await store.delete_archive(aid)
    await store.audit("task.archive.delete", {"archive_id": aid})
    return {"ok": True, "id": aid}


@router.post("/task-archives/{aid}/restore")
async def archive_restore(aid: int, request: Request) -> dict:
    store = request.app.state.store
    try:
        res = await store.restore_archive(aid)
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return res


@router.post("/task-archives/delete/batch")
async def archive_del_batch(body: BatchIds, request: Request) -> dict:
    store = request.app.state.store
    done = 0
    for raw in body.ids:
        try:
            await store.delete_archive(int(raw))
            done += 1
        except Exception:
            continue
    await store.audit("task.archive.delete.batch", {"count": done})
    return {"ok": True, "count": done}


@router.post("/task-archives/restore/batch")
async def archive_restore_batch(body: BatchIds, request: Request) -> dict:
    store = request.app.state.store
    rows, ok = [], 0
    for raw in body.ids:
        try:
            res = await store.restore_archive(int(raw))
            rows.append(res)
            ok += 1
        except Exception as exc:
            rows.append({"ok": False, "archive_id": raw,
                         "error": f"{type(exc).__name__}: {exc}"})
    return {"ok": True, "count": ok, "items": rows}


@router.get("/visibility/skill/{name}")
async def skill_visibility(name: str, request: Request) -> dict:
    store = request.app.state.store
    table = await store.get_setting("visibility", {}) or {}
    key = f"skill:{name}"
    return {"name": name, "visible": bool(table.get(key, True)), "explicit": key in table}


@router.post("/visibility/skill/toggle")
async def skill_visibility_toggle(request: Request) -> dict:
    store = request.app.state.store
    body = await request.json()
    name = str(body.get("name") or "")
    if not name:
        return {"ok": False, "error": "缺少 name"}
    table = dict(await store.get_setting("visibility", {}) or {})
    key = f"skill:{name}"
    visible = bool(body.get("visible", not table.get(key, True)))
    table[key] = visible
    await store.set_setting("visibility", table)
    return {"ok": True, "name": name, "visible": visible}


@router.get("/visibility/{kind}/{vid}")
async def get_visibility(kind: str, vid: str, request: Request) -> dict:
    """可见性持久化在 settings.visibility；未设置时默认可见（与上游一致）。"""
    store = request.app.state.store
    table = await store.get_setting("visibility", {}) or {}
    key = f"{kind}:{vid}"
    return {"kind": kind, "id": vid, "visible": bool(table.get(key, True)),
            "explicit": key in table}


@router.post("/visibility/toggle")
async def toggle_visibility(request: Request) -> dict:
    store = request.app.state.store
    body = await request.json()
    kind = str(body.get("kind") or "node")
    vid = str(body.get("id") or body.get("vid") or "")
    if not vid:
        return {"ok": False, "error": "缺少 id"}
    table = dict(await store.get_setting("visibility", {}) or {})
    key = f"{kind}:{vid}"
    visible = bool(body.get("visible", not table.get(key, True)))
    table[key] = visible
    await store.set_setting("visibility", table)
    await store.audit("visibility.toggle", {"key": key, "visible": visible})
    return {"ok": True, "kind": kind, "id": vid, "visible": visible}


@router.get("/update/check")
async def update_check(request: Request) -> dict:
    from qsight import __version__, selfupdate
    st = await selfupdate.status()
    saved = await request.app.state.store.get_setting("update.last_commit", {})
    return {"current": __version__, "latest": __version__,
            "update_available": False, "repo": st,
            "last_applied": saved.get("commit", "")}


@router.get("/update/settings")
async def update_settings(request: Request) -> dict:
    return await request.app.state.store.get_setting(
        "update.settings", {"provider": "github", "remote": "origin", "branch": "", "proxy": ""})


@router.put("/update/settings")
async def put_update_settings(body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting("update.settings", body)
    return {"ok": True, **body}


@router.post("/update/apply")
async def update_apply(request: Request, force: bool = False) -> dict:
    """真的跑 `git fetch` + `git pull --ff-only`；要求工作区干净（除非 force=true）。"""
    from qsight import selfupdate
    store = request.app.state.store
    cfg = await store.get_setting("update.settings", {}) or {}
    res = await selfupdate.apply(store, remote=str(cfg.get("remote") or "origin"),
                                 branch=str(cfg.get("branch") or ""), force=force)
    return res


@router.post("/update/rollback")
async def update_rollback(request: Request, to: str = "") -> dict:
    from qsight import selfupdate
    return await selfupdate.rollback(request.app.state.store, to=to)


@router.get("/update/stream")
async def update_stream(request: Request) -> dict:
    from qsight import selfupdate
    st = await selfupdate.status()
    saved = await request.app.state.store.get_setting("update.last_commit", {})
    return {"status": "idle" if st.get("ok") else "error", "repo": st, "last_applied": saved}


@router.get("/sync/scopesentry/status")
async def sync_status(request: Request) -> dict:
    cfg = await request.app.state.store.get_setting("sync.scopesentry", {}) or {}
    from qsight import scopesentry
    res = await scopesentry.projects(cfg) if cfg.get("base_url") else {"ok": False,
                                                                      "error": "未配置数据源"}
    imported = await request.app.state.store.get_setting("sync.scopesentry.imported", {}) or {}
    return {"connected": bool(res.get("ok")), "base_url": cfg.get("base_url", ""),
            "error": res.get("error", ""), "projects": len(res.get("items") or []),
            "imported": len(imported)}


@router.get("/sync/scopesentry/projects")
async def sync_projects(request: Request) -> dict:
    from qsight import scopesentry
    cfg = await request.app.state.store.get_setting("sync.scopesentry", {}) or {}
    res = await scopesentry.projects(cfg)
    return {"items": res.get("items", []), "ok": res.get("ok", False),
            "error": res.get("error", ""), "url": res.get("url", "")}


@router.get("/sync/scopesentry/tasks")
async def sync_tasks(request: Request, project_id: str = "") -> dict:
    from qsight import scopesentry
    cfg = await request.app.state.store.get_setting("sync.scopesentry", {}) or {}
    res = await scopesentry.tasks(cfg, project_id=project_id)
    return {"items": res.get("items", []), "ok": res.get("ok", False),
            "error": res.get("error", ""), "url": res.get("url", "")}


@router.post("/sync/scopesentry/datasource")
async def sync_ds(body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting("sync.scopesentry", body)
    return {"ok": True, **body}


@router.post("/sync/scopesentry/sync")
async def sync_run(request: Request, project_id: str = "", limit: int = 20) -> dict:
    from qsight import scopesentry
    store = request.app.state.store
    cfg = await store.get_setting("sync.scopesentry", {}) or {}
    res = await scopesentry.sync(cfg, store, project_id=project_id, limit=limit)
    return res


@router.get("/side-questions/{request_id}/events")
async def side_events(request_id: str, request: Request) -> dict:
    items = await request.app.state.store.list_side_questions(request_id)
    return {"items": items, "request_id": request_id, "count": len(items),
            "cancelled": any(i.get("event") == "cancelled" for i in items)}


@router.post("/side-questions/{request_id}/cancel")
async def side_cancel(request_id: str, request: Request) -> dict:
    res = await request.app.state.store.cancel_side_question(request_id,
                                                            reason="user_cancel")
    await request.app.state.store.audit("side_question.cancel", {"request_id": request_id,
                                                                "ok": res.get("ok")})
    return res


@router.post("/repeater/send")
async def repeater_send(body: RepeaterIn, request: Request) -> dict:
    import httpx

    policy_task = request.app.state.settings
    async with httpx.AsyncClient(timeout=30, verify=True) as client:
        resp = await client.request(body.method.upper(), body.url, headers=body.headers,
                                    content=body.body.encode() if body.body else None)
    await request.app.state.store.add_exchange(
        task_id="repeater", method=body.method, url=body.url, status=resp.status_code,
        req_body=body.body, resp_body=resp.text[:100_000])
    return {"status": resp.status_code, "headers": dict(resp.headers), "body": resp.text[:20_000]}
