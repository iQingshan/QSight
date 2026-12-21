"""Safety fence API: task status + explicit scoped approvals.

The fence itself lives in ``qsight.core.safety_fence`` and is enforced at the tool
wrapper (``core/tools.py::_instrument``).  This module only exposes:

* ``GET  /api/tasks/{task_id}/safety``          — read-only status (counts, blocks, recent events, active grants, write budget)
* ``POST /api/tasks/{task_id}/safety/approve``  — operator grants an **explicit, scoped** approval
* ``POST /api/tasks/{task_id}/safety/revoke``   — operator revokes a grant

Destructive actions are *never* auto-approved here: only an operator call to
``.../safety/approve`` can create a grant that the fence will accept.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from qsight.core import safety_fence as _sf

router = APIRouter(prefix="/api/tasks", tags=["safety"])


class SafetyGrantRequest(BaseModel):
    """Explicit scoped approval payload (see `safety_fence.grant_approval`)."""

    tool: str = Field(default="*", description="tool name (e.g. http_request / bash) or *")
    action: str = Field(default="*", description="assessment kind (e.g. http_delete) or *")
    target: str = Field(default="*", description="METHOD URL / bash:<hash> / * ; from the block message")
    method: str = Field(default="", description="optional HTTP/action method")
    object_ids: list[str] = Field(default_factory=list, description="object ids this grant covers (canary scope)")
    max_actions: int = Field(default=1, ge=1, le=200, description="total objects/actions this grant may consume")
    ttl_s: int = Field(default=600, ge=1, le=86400, description="expiry in seconds")
    allow_mass: bool = Field(default=False, description="must be true for batch/mass actions")
    granted_by: str = Field(default="operator", description="who granted it")
    note: str = Field(default="", description="human note (e.g. which canary object)")


class SafetyRevokeRequest(BaseModel):
    grant_id: str = Field(description="grant id returned by approve / status")


async def _status(request: Request, task_id: str) -> dict:
    return await _sf.status(
        request.app.state.store,
        task_id,
        settings=getattr(request.app.state, "settings", None),
    )


@router.get("/{task_id}/safety")
async def safety_status(task_id: str, request: Request) -> dict:
    """Read-only safety fence status for a task (aggregates + active approvals)."""
    await request.app.state.store.get_task(task_id)
    return await _status(request, task_id)


@router.post("/{task_id}/safety/approve")
async def safety_approve(task_id: str, body: SafetyGrantRequest, request: Request) -> dict:
    """Grant an explicit, scoped approval (operator action; never auto-created)."""
    store = request.app.state.store
    await store.get_task(task_id)
    try:
        grant = await _sf.grant_approval(
            store, task_id,
            tool=body.tool, action=body.action, target=body.target, method=body.method,
            object_ids=body.object_ids, max_actions=body.max_actions, ttl_s=body.ttl_s,
            allow_mass=body.allow_mass, granted_by=body.granted_by, note=body.note,
            limits=_sf.SafetyLimits.from_settings(getattr(request.app.state, "settings", None)),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "grant": grant, "status": await _status(request, task_id)}


@router.post("/{task_id}/safety/revoke")
async def safety_revoke(task_id: str, body: SafetyRevokeRequest, request: Request) -> dict:
    """Revoke a previously granted approval (already-consumed quota is not rolled back)."""
    store = request.app.state.store
    await store.get_task(task_id)
    revoked = await _sf.revoke_grant(store, task_id, body.grant_id,
                                     actor=str(getattr(getattr(request, "state", None), "actor", "") or "operator"))
    if revoked is None:
        raise HTTPException(status_code=404, detail=f"授权 {body.grant_id} 不存在或已失效")
    return {"ok": True, "revoked": revoked["id"], "status": await _status(request, task_id)}
