"""资产 / 漏洞 / 安全策略查询端点。"""

from __future__ import annotations

from fastapi import APIRouter, Request

from qsight.core.terminal import NotFound
from qsight.security.policy import ScopePolicy

router = APIRouter(prefix="/api", tags=["assets"])


@router.get("/assets")
async def list_assets(request: Request, task_id: str | None = None, limit: int = 200) -> dict:
    items = await request.app.state.store.list_assets(task_id, limit=limit)
    return {"items": items, "total": len(items)}


@router.get("/findings")
async def list_findings(request: Request, task_id: str | None = None, limit: int = 200) -> dict:
    store = request.app.state.store
    items = await store.list_findings(task_id, limit=limit)
    # Proof Object 2.0：每条 finding 附带证书摘要 / digest（无证书则 proof=None）
    from qsight.core import proof_object as _po
    try:
        await _po.attach_finding_proofs(store, items, task_id=task_id or "")
    except Exception:  # noqa: BLE001 - never break the listing on proof corruption
        pass
    return {"items": items, "total": len(items)}


@router.get("/security/policy/{task_id}")
async def policy(task_id: str, request: Request) -> dict:
    task = await request.app.state.store.get_task(task_id)
    p = ScopePolicy.parse(task["scope"], allow_private=request.app.state.settings.allow_private_targets)
    return {"task_id": task_id, "scope": task["scope"], "policy": p.describe()}


@router.get("/security/audit")
async def audit(request: Request, limit: int = 100) -> dict:
    return {"items": await request.app.state.store.list_audit(limit=limit)}


@router.get("/assets/{asset_id:int}")
async def asset_detail(asset_id: int, request: Request) -> dict:
    rows = await request.app.state.store.list_assets(None, limit=5000)
    return next((a for a in rows if a["id"] == asset_id), {})


@router.patch("/assets/{asset_id:int}")
async def asset_patch(asset_id: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    await store._exec("UPDATE assets SET last_seen=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') WHERE id=?", (asset_id,))
    await store.set_setting(f"asset.meta.{asset_id}", body)
    return {"ok": True}
