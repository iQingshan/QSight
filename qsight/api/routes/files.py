"""任务工作区文件端点（路径越界一律拒绝）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from qsight import workspace as ws

router = APIRouter(prefix="/api/tasks", tags=["workspace"])


class FileWrite(BaseModel):
    path: str
    content: str


@router.get("/{task_id}/files")
async def list_files(task_id: str, request: Request, path: str = "") -> dict:
    root = request.app.state.settings.workspace_dir
    return {"items": ws.list_files(root, task_id, path), "path": path}


@router.get("/{task_id}/file")
async def read_file(task_id: str, request: Request, path: str) -> dict:
    root = request.app.state.settings.workspace_dir
    return ws.read_file(root, task_id, path)


@router.post("/{task_id}/file")
async def write_file(task_id: str, body: FileWrite, request: Request) -> dict:
    root = request.app.state.settings.workspace_dir
    rec = ws.write_file(root, task_id, body.path, body.content)
    await request.app.state.store.add_activity(task_id, 0, 0, "human", f"写文件 {body.path}",
                                               f"{rec['size']} bytes", kind="tool")
    return rec


@router.get("/{task_id}/file/download")
async def download(task_id: str, request: Request, path: str) -> FileResponse:
    root = request.app.state.settings.workspace_dir
    p = ws.resolve_download(root, task_id, path)
    return FileResponse(p, filename=p.name)
