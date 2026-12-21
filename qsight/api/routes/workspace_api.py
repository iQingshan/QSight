"""工作区与资产补充路由（对齐 ARTEX /api/workspace/*、/api/assets 若干）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from qsight import workspace as ws

router = APIRouter(prefix="/api", tags=["workspace-api"])


class WriteIn(BaseModel):
    task_id: str = ""
    path: str
    content: str = ""


class MkdirIn(BaseModel):
    task_id: str = ""
    path: str


class AssetIn(BaseModel):
    task_id: str = ""
    type: str = "endpoint"
    value: str
    url: str = ""


def _root(request: Request):
    return request.app.state.settings.workspace_dir


@router.get("/workspace/list")
async def ws_list(request: Request, task_id: str, path: str = "") -> dict:
    return {"items": ws.list_files(_root(request), task_id, path)}


@router.get("/workspace/read")
async def ws_read(request: Request, task_id: str, path: str) -> dict:
    return ws.read_file(_root(request), task_id, path)


@router.get("/workspace/preview")
async def ws_preview(request: Request, task_id: str, path: str) -> dict:
    return ws.read_file(_root(request), task_id, path)


@router.get("/workspace/download")
async def ws_download(request: Request, task_id: str, path: str) -> FileResponse:
    p = ws.resolve_download(_root(request), task_id, path)
    return FileResponse(p, filename=p.name)


@router.post("/workspace/write")
async def ws_write(body: WriteIn, request: Request) -> dict:
    return ws.write_file(_root(request), body.task_id, body.path, body.content)


@router.post("/workspace/mkdir")
async def ws_mkdir(body: MkdirIn, request: Request) -> dict:
    ws.task_dir(_root(request), body.task_id).joinpath(body.path).mkdir(parents=True, exist_ok=True)
    return {"ok": True}


@router.post("/workspace/upload")
async def ws_upload() -> dict:
    return {"ok": False, "note": "multipart 上传在 v0.6 提供"}


@router.delete("/workspace/delete")
async def ws_delete(request: Request, task_id: str, path: str) -> dict:
    p = ws.task_dir(_root(request), task_id) / path
    if p.is_file():
        p.unlink()
    return {"ok": True}


@router.get("/assets/counts")
async def asset_counts(request: Request, task_id: str = "") -> dict:
    items = await request.app.state.store.list_assets(task_id or None, limit=5000)
    by: dict[str, int] = {}
    for a in items:
        by[a["type"]] = by.get(a["type"], 0) + 1
    return {"total": len(items), "by_type": by}


@router.post("/assets")
async def create_asset(body: AssetIn, request: Request) -> dict:
    ids = await request.app.state.store.insert_assets(
        body.task_id or "manual", [{"type": body.type, "value": body.value, "url": body.url}], 0)
    return {"ok": True, "ids": ids}


@router.delete("/assets")
async def delete_assets(request: Request, ids: str = "") -> dict:
    wanted = [int(x) for x in ids.split(",") if x.strip().isdigit()]
    for aid in wanted:
        await request.app.state.store._exec("DELETE FROM task_assets WHERE asset_id=?", (aid,))
        await request.app.state.store._exec("DELETE FROM assets WHERE id=?", (aid,))
    return {"ok": True, "deleted": len(wanted)}


@router.get("/system/metrics")
async def system_metrics(request: Request) -> dict:
    stats = await request.app.state.store.task_stats()
    import platform
    import sys

    return {"tasks": stats, "python": sys.version.split()[0], "platform": platform.platform(),
            "sandbox": request.app.state.settings.sandbox_backend,
            "limits": {"workers": request.app.state.settings.worker_count,
                       "max_rounds": request.app.state.settings.max_rounds}}
