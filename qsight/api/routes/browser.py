"""HTTP surface for the worker-facing default browser adapter.

These routes expose the same operations as the worker ``browser`` tool, so the
UI / scripts / operator workflows can inspect the shared browser state without
importing the worker graph:

``GET  /api/tasks/{task_id}/browser/status``
    Live bridge status: running / url / captures / cookie names / handoff gate
    plus a bounded list of recent captured requests.
``GET  /api/tasks/{task_id}/browser/captures``
    The captured network requests (chronological, 1-based ``index`` usable by
    the replay endpoint) -- metadata only, never cookie values or bodies.
``POST /api/tasks/{task_id}/browser/replay``
    Replay one captured request (``capture_index`` / ``exchange_id`` / ``url``)
    or an explicit request (``url`` + ``method``) with the browser's current
    cookie.  Runs through the same task scope/egress/safety gates as
    ``http_request`` and records a fresh exchange.
``POST /api/tasks/{task_id}/browser/session/export``
    Export the browser's login state to a worker session + credential (raw
    cookie values stay in the store; only names + ids are returned).
``POST /api/tasks/{task_id}/browser/session/import``
    Import a ``Cookie`` header / ``{name: value}`` map, or an existing worker
    ``session_id`` / ``credential_id`` into the browser context.
``DELETE /api/tasks/{task_id}/browser``
    Flush captures and close the task's browser context (browser stays warm).

The operator screenshot / takeover routes live in ``operator.py``; this router
owns only the worker-facing adapter surface.  Errors map to 400 (bad input),
404 (no context / unknown task), 409 (operator takeover gate), 503 (Playwright
unavailable), 502 (other bridge failure).
"""

from __future__ import annotations

import contextlib
import logging

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from qsight.core import browser_adapter as ba
from qsight.core import browser_bridge as bb

router = APIRouter(prefix="/api", tags=["browser"])
logger = logging.getLogger(__name__)


class BrowserReplayIn(BaseModel):
    """Body for ``POST /api/tasks/{task_id}/browser/replay``."""

    capture_index: int = Field(0, description="1-based capture index from GET .../captures")
    exchange_id: int = Field(0, description="or replay an existing exchange id directly")
    url: str = Field("", description="override / explicit target URL")
    method: str = Field("", description="override / explicit HTTP method")
    body: str = Field("", description="override body (defaults to the captured request body)")
    headers: dict[str, str] = Field(default_factory=dict, description="extra / override headers")
    session_id: int = Field(0, description="worker session id to attach (optional)")
    credential_id: int = Field(0, description="worker credential id to attach (optional)")
    timeout_s: int = Field(30, ge=1, le=120)
    follow_redirects: bool = Field(False)
    intent_id: int = Field(0, description="attribute the replayed exchange to this intent")


class BrowserSessionExportIn(BaseModel):
    url: str = Field("", description="cookie scope / login URL (defaults to current page)")
    label: str = Field("", description="session / credential label")
    session_id: int = Field(0, description="update an existing worker session instead of adding")


class BrowserSessionImportIn(BaseModel):
    session_id: int = Field(0)
    credential_id: int = Field(0)
    cookie: str = Field("", description="raw Cookie header value, e.g. 'sid=abc; theme=dark'")
    cookies: dict[str, str] = Field(default_factory=dict)
    url: str = Field("", description="target URL used to scope flat cookies")


def _task_key(task_id: object) -> str:
    tid = str(task_id or "").strip()
    if not tid:
        raise HTTPException(status_code=400, detail="task_id is required")
    return tid


def _http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ba.BrowserAdapterError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, bb.TakeoverActive):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, bb.PlaywrightUnavailable):
        return HTTPException(status_code=503, detail=str(exc) + " " + bb.INSTALL_HINT)
    if isinstance(exc, bb.BrowserNotFound):
        return HTTPException(status_code=404, detail=str(exc))
    return HTTPException(status_code=502, detail=f"browser adapter error: {exc}")


async def _task_ctx(request: Request, task_id: str, *, intent_id: int = 0) -> object:
    """Build the minimal worker ``ToolContext`` needed for a replay / status call."""
    from qsight.core.tools import ToolContext
    from qsight.security.policy import ScopePolicy

    store = request.app.state.store
    settings = request.app.state.settings
    task = await store.get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"task {task_id!r} not found")
    scopes = [str(x) for x in (task.get("scope") or []) if str(x).strip()]
    with contextlib.suppress(Exception):
        for row in await store.list_task_scope(task_id) or []:
            val = str((row or {}).get("value") or "").strip()
            if val:
                scopes.append(val)
    policy = ScopePolicy.parse(scopes, allow_private=bool(getattr(settings, "allow_private_targets", False)))
    workdir = getattr(settings, "workspace_dir", None)
    return ToolContext(
        store=store, task_id=task_id, intent_id=int(intent_id or 0), policy=policy,
        settings=settings, workdir=str(workdir / task_id) if workdir is not None else ".")


@router.get("/tasks/{task_id}/browser/status")
async def browser_status(task_id: str, request: Request, limit: int = Query(20, ge=1, le=200)) -> dict:
    """Live browser-adapter status + recent captures for one task."""
    tid = _task_key(task_id)
    ctx = await _task_ctx(request, tid)
    try:
        payload = await ba.BrowserAdapter(ctx).status_payload(limit=limit)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc) from exc
    return {"ok": True, **payload}


@router.get("/tasks/{task_id}/browser/captures")
async def browser_captures(task_id: str, request: Request,
                           limit: int = Query(50, ge=1, le=200)) -> dict:
    """Captured browser network requests (chronological; metadata only)."""
    tid = _task_key(task_id)
    ctx = await _task_ctx(request, tid)
    try:
        items = await ba.BrowserAdapter(ctx).capture_items(limit=limit)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc) from exc
    return {"ok": True, "task_id": tid, "count": len(items), "items": items}


@router.post("/tasks/{task_id}/browser/replay")
async def browser_replay(task_id: str, body: BrowserReplayIn, request: Request) -> dict:
    """Capture→replay: re-issue a captured request with the current browser cookie."""
    tid = _task_key(task_id)
    ctx = await _task_ctx(request, tid, intent_id=body.intent_id)
    adapter = ba.BrowserAdapter(ctx)
    try:
        rec = await adapter.replay(
            capture_index=body.capture_index, exchange_id=body.exchange_id,
            url=body.url, method=body.method, body=body.body, headers=body.headers,
            session_id=body.session_id, credential_id=body.credential_id,
            timeout_s=body.timeout_s, follow_redirects=body.follow_redirects)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc) from exc
    return {"ok": True, "task_id": tid, **rec}


@router.post("/tasks/{task_id}/browser/session/export")
async def browser_session_export(task_id: str, body: BrowserSessionExportIn,
                                 request: Request) -> dict:
    """Export browser cookies/storage state to a worker session + credential."""
    tid = _task_key(task_id)
    ctx = await _task_ctx(request, tid)
    try:
        res = await ba.BrowserAdapter(ctx).export_session(
            url=body.url, label=body.label, session_id=body.session_id)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc) from exc
    return {"ok": True, **res}


@router.post("/tasks/{task_id}/browser/session/import")
async def browser_session_import(task_id: str, body: BrowserSessionImportIn,
                                 request: Request) -> dict:
    """Import cookies or a worker session/credential into the task browser."""
    tid = _task_key(task_id)
    ctx = await _task_ctx(request, tid)
    try:
        res = await ba.BrowserAdapter(ctx).import_session(
            session_id=body.session_id, credential_id=body.credential_id,
            cookie=body.cookie, cookies=body.cookies, url=body.url)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc) from exc
    return {"ok": True, **res}


@router.delete("/tasks/{task_id}/browser")
async def browser_close(task_id: str, request: Request) -> dict:
    """Flush captures and close the task's browser context (browser stays warm)."""
    tid = _task_key(task_id)
    if await request.app.state.store.get_task(tid) is None:
        raise HTTPException(status_code=404, detail=f"task {tid!r} not found")
    try:
        closed = await bb.bridge.close_task(tid)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc) from exc
    return {"ok": True, "task_id": tid, "closed": bool(closed)}
