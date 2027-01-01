"""流量查询路由（对齐 ARTEX /api/traffic/*）。"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Request

router = APIRouter(prefix="/api/traffic", tags=["traffic"])

# 列表默认保持 200 条（旧前端/脚本兼容）；上限放宽到 2000，避免一次请求拖垮页面。
# 正文仍不在列表里返回，按需走 /api/traffic/exchange?id=。
DEFAULT_LIST_LIMIT = 200
MAX_LIST_LIMIT = 2000


@router.get("")
async def list_traffic(request: Request, task_id: str = "", host: str = "", q: str = "",
                       limit: int = DEFAULT_LIST_LIMIT, offset: int = 0) -> dict:
    # 列表**不返回正文**：一次 50 条带 body 就是 1.4MB，前端打开流量页直接顿住。
    # 正文按需取：/api/traffic/exchange?id= 或 /api/traffic/blob?id=
    limit = max(1, min(MAX_LIST_LIMIT, int(limit or DEFAULT_LIST_LIMIT)))
    offset = max(0, int(offset or 0))
    store = request.app.state.store
    # total 按同一组过滤条件计数（不是当前页/已取回条数），q 命中也会反映在 total 上。
    # 分页用 SQL OFFSET 下推，避免旧实现“取 limit+offset 再切片”在深分页时多读数据。
    total = int(await store.count_exchanges(task_id=task_id, host=host, q=q))
    items = await store.list_exchanges(
        task_id=task_id, host=host, q=q, limit=limit, offset=offset)
    keep = ("id", "task_id", "ts", "method", "host", "path", "url", "status",
            "resp_len", "intent_id")
    lite = []
    for it in items:
        row = {k: it.get(k) for k in keep if k in it}
        row["has_body"] = bool(it.get("resp_body"))
        lite.append(row)
    return {"items": lite, "limit": limit, "offset": offset, "count": len(lite),
            "total": total, "has_more": offset + len(lite) < total}


@router.get("/hosts")
async def hosts(request: Request, task_id: str = "") -> dict:
    return {"items": await request.app.state.store.traffic_hosts(task_id)}


@router.get("/exchange")
async def exchange(request: Request, id: int) -> dict:
    rec = await request.app.state.store.get_exchange(id) or {}
    # 大正文可能已归档（库里是 sha1 标记），返回前还原 —— 对前端透明
    from qsight.db import archive as _ar

    root = Path(request.app.state.settings.data_dir) / "archive"
    for k in ("req_body", "resp_body"):
        if k in rec:
            rec[k] = _ar.resolve(rec.get(k), root)
    return rec


@router.get("/blob")
async def blob(request: Request, id: int) -> dict:
    from qsight.db import archive as _ar

    rec = await request.app.state.store.get_exchange(id)
    root = Path(request.app.state.settings.data_dir) / "archive"
    return {"id": id, "body": _ar.resolve((rec or {}).get("resp_body", ""), root)}


@router.delete("")
async def clear(request: Request, task_id: str = "", host: str = "") -> dict:
    n = await request.app.state.store.delete_exchanges(task_id=task_id, host=host)
    await request.app.state.store.audit("traffic.clear", {"task_id": task_id, "host": host, "count": n})
    return {"ok": True, "deleted": n}


@router.delete("/all")
async def clear_all(request: Request) -> dict:
    n = await request.app.state.store.delete_exchanges(all_=True)
    await request.app.state.store.audit("traffic.clear_all", {"count": n})
    return {"ok": True, "deleted": n}


@router.delete("/hosts")
async def clear_host(request: Request, host: str) -> dict:
    n = await request.app.state.store.delete_exchanges(host=host)
    return {"ok": True, "deleted": n}
