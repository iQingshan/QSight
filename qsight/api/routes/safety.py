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


class SafetyCanaryRequest(BaseModel):
    name: str = Field(min_length=1, max_length=180, description="显式登记的自建 canary 用户名")
    credential_id: int = Field(default=0, ge=0, description="可选：对应 credentials.id")
    note: str = Field(default="", max_length=300, description="备注（为何确认是自建对象）")


class SafetyRequestDecision(BaseModel):
    ttl_s: int | None = Field(default=None, ge=1, le=86400)
    max_actions: int | None = Field(default=None, ge=1, le=200)
    allow_mass: bool | None = None
    note: str = Field(default="", max_length=300)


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


@router.get("/{task_id}/safety/canaries")
async def safety_canaries(task_id: str, request: Request) -> dict:
    """List explicitly registered canary identities (operator-managed)."""
    await request.app.state.store.get_task(task_id)
    return {"items": await _sf.list_canaries(request.app.state.store, task_id)}


@router.post("/{task_id}/safety/canaries")
async def safety_canary_register(task_id: str, body: SafetyCanaryRequest,
                                 request: Request) -> dict:
    """Explicitly register a self-created canary account for this task."""
    store = request.app.state.store
    await store.get_task(task_id)
    try:
        entry = await _sf.register_canary(
            store, task_id, body.name, credential_id=body.credential_id,
            note=body.note, added_by="operator",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "canary": entry, "status": await _status(request, task_id)}


@router.delete("/{task_id}/safety/canaries/{name}")
async def safety_canary_unregister(task_id: str, name: str, request: Request) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    removed = await _sf.unregister_canary(store, task_id, name)
    if not removed:
        raise HTTPException(status_code=404, detail=f"canary {name} 未登记")
    return {"ok": True, "removed": name, "status": await _status(request, task_id)}


@router.post("/{task_id}/safety/requests/{request_id}/approve")
async def safety_request_approve(task_id: str, request_id: str,
                                 body: SafetyRequestDecision,
                                 request: Request) -> dict:
    """Operator approves an agent-created grant request (the only granting path)."""
    store = request.app.state.store
    await store.get_task(task_id)
    rows = await _sf.list_grant_requests(store, task_id, status="pending")
    req = next((r for r in rows if str(r.get("id") or "") == request_id), None)
    if req is None:
        raise HTTPException(status_code=404, detail=f"待审批安全授权申请 {request_id} 不存在")
    try:
        grant = await _sf.grant_approval(
            store, task_id,
            tool=str(req.get("tool") or "*"), action=str(req.get("action") or "*"),
            target=str(req.get("target") or "*"), method=str(req.get("method") or ""),
            object_ids=list(req.get("object_ids") or []),
            max_actions=int(body.max_actions if body.max_actions is not None
                            else req.get("max_actions") or 1),
            ttl_s=int(body.ttl_s if body.ttl_s is not None else req.get("ttl_s") or 600),
            allow_mass=bool(body.allow_mass if body.allow_mass is not None
                            else req.get("allow_mass")),
            granted_by="operator", note=str(body.note or req.get("note") or ""),
            limits=_sf.SafetyLimits.from_settings(getattr(request.app.state, "settings", None)),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await _sf.resolve_grant_request(
        store, task_id, request_id, status="approved", grant_id=str(grant.get("id") or ""),
        resolved_by="operator", note=body.note,
    )
    return {"ok": True, "grant": grant, "status": await _status(request, task_id)}


@router.post("/{task_id}/safety/requests/{request_id}/deny")
async def safety_request_deny(task_id: str, request_id: str, body: SafetyRequestDecision,
                              request: Request) -> dict:
    """Operator denies an agent-created grant request."""
    store = request.app.state.store
    await store.get_task(task_id)
    resolved = await _sf.resolve_grant_request(
        store, task_id, request_id, status="denied", resolved_by="operator", note=body.note,
    )
    if resolved is None:
        raise HTTPException(status_code=404, detail=f"待审批安全授权申请 {request_id} 不存在")
    return {"ok": True, "request": resolved, "status": await _status(request, task_id)}
