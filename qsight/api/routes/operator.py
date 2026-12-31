"""HTTP endpoints for operator handoffs, browser takeover view and egress preview.

Thin adapters over the existing pure control modules:

* :mod:`qsight.core.operator_handoff` -- the captcha/SMS/2FA/browser takeover
  state machine (``pending -> approved -> handed_back`` / ``pending -> denied``).
* :mod:`qsight.core.browser_bridge` -- optional Playwright shared-context bridge.
  When a browser context is live for a task, handoff creation and the
  approve/deny/handback transitions go through the bridge's takeover helpers
  so its operator gate and post-takeover storage state stay in sync.
* :mod:`qsight.core.egress_policy` -- default-deny, task-scoped target gate.

All state lives in the existing ``Store`` (the ``operator.handoffs`` setting
plus the store audit log) reached through ``request.app.state.store``.  This
module owns no state; browser work (if any) is delegated to the optional
``core.browser_bridge``, and the handoff API stays usable when Playwright or
the bridge is unavailable.

Endpoints
---------
``POST /api/tasks/{task_id}/handoffs``
    Open a pending handoff: ``{phase, intent_id?, reason?, requested_by?}``.
``GET  /api/tasks/{task_id}/handoffs``
    List one task's handoffs (``status`` / ``intent_id`` / ``limit`` filters).
``GET  /api/handoffs``
    List all handoffs (``task_id`` / ``intent_id`` / ``status`` / ``limit``).
``GET  /api/handoffs/pending``
    Pending handoffs only (``task_id`` / ``intent_id`` filters).
``GET  /api/handoffs/{handoff_id}``
    One handoff record (404 if unknown).
``POST /api/handoffs/{handoff_id}/approve``
    ``pending -> approved``; optional body ``{note?, actor?}``.
``POST /api/handoffs/{handoff_id}/deny``
    ``pending -> denied``; optional body ``{note?, actor?}``.
``POST /api/handoffs/{handoff_id}/handback``
    ``approved -> handed_back``; optional body ``{note?, actor?}``.
``GET  /api/tasks/{task_id}/takeover``
    Operator takeover snapshot: handoff + gate + live browser state.  Never
    fails just because Playwright/the bridge is unavailable (``browser: false``).
``GET  /api/tasks/{task_id}/browser/screenshot``
    Current page screenshot.  ``?format=png`` (default) returns binary
    ``image/png``; ``?format=base64`` returns a JSON envelope with ``base64``
    and ``data_url``.  ``as_operator`` is derived from the handoff state and is
    true only while the handoff is approved -- callers cannot request it.
``GET  /api/tasks/{task_id}/egress-policy?target=...``
    Preview the egress decision for one target against the task's scope.

Error mapping: unknown handoff -> 404, bad phase/filter/scope -> 400, illegal
state transition -> 409.  Screenshot errors: no browser context -> 404,
Playwright/bridge unavailable -> 503, pending handoff (agent gate) -> 409,
other capture failures -> 502.  Policy denials are *decisions*, not HTTP
errors: the egress preview returns 200 with ``allowed: false``.

Egress preview notes
--------------------
* The scope is the task's ``scope`` list (the same list the runner parses),
  plus any manual ``task_scope`` rows added via ``POST /api/tasks/{id}/scope``.
* Sensitive destinations (loopback/private/metadata) still need an explicit
  opt-in flag even when listed in scope.  By default ``allow_private`` and
  ``allow_loopback`` follow ``settings.allow_private_targets`` (the same
  switch the existing runner policy uses) while ``allow_metadata`` stays off;
  the query parameters override those defaults for a one-off preview.
* The preview is hostname-only (no DNS resolver, matching the core module's
  pure default).  It does not enforce anything -- transport layers still have
  to consult the policy themselves.
"""

from __future__ import annotations

import base64
import contextlib
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from qsight.core import browser_bridge as bb
from qsight.core import operator_handoff as oh
from qsight.core.egress_policy import EgressPolicy, target_gate

router = APIRouter(prefix="/api", tags=["operator"])
logger = logging.getLogger(__name__)


class HandoffRequestIn(BaseModel):
    """Body for ``POST /api/tasks/{task_id}/handoffs``."""

    phase: str = Field(..., description="captcha | sms | 2fa | browser | egress (aliases accepted)")
    intent_id: int | str | None = Field(
        None, description="optional intent to bind the handoff to (numeric strings become ints)")
    reason: str = Field("", description="short status text only; never codes, cookies or passwords")
    requested_by: str = Field("agent", description="who opened the request (default: agent)")
    target: dict[str, Any] | None = Field(
        None, description="optional resource for phase=egress: {host, port, scheme}")


class HandoffActionIn(BaseModel):
    """Optional body for approve / deny / handback."""

    note: str = Field("", description="short operator status note; never codes, cookies or passwords")
    actor: str | None = Field(None, description="operator identity (default: operator)")


def _store(request: Request) -> Any:
    return request.app.state.store


def _task_key(task_id: Any) -> str:
    return str(task_id or "").strip()


def _takeover_allowed(request: Request) -> bool:
    s = getattr(request.app.state, "settings", None)
    return bool(getattr(s, "operator_takeover_enabled", True))


# --------------------------------------------------------------------------- #
# Handoffs
# --------------------------------------------------------------------------- #
@router.post("/tasks/{task_id}/handoffs")
async def request_handoff(task_id: str, body: HandoffRequestIn, request: Request) -> dict:
    """Open a pending operator handoff for a task.

    The core module normalizes phase aliases (e.g. ``browser_takeover`` ->
    ``browser``) and truncates over-long free text; invalid input is a 400.
    When the task has a live browser context, the bridge opens (or reuses) the
    handoff and immediately gates the agent's page access.
    """
    store = _store(request)
    requested_by = body.requested_by or "agent"
    bridge = getattr(bb, "bridge", None)
    bridge_fn = getattr(bridge, "request_takeover", None)
    try:
        phase = oh.normalize_phase(body.phase)
        if phase != "egress" and not _takeover_allowed(request):
            raise HTTPException(status_code=403, detail="operator takeover is disabled")
        # Egress approvals are not browser takeovers: keep them out of the
        # bridge's page gate/storage-state bookkeeping entirely.
        if phase != "egress" and callable(bridge_fn) and _browser_context_exists(task_id):
            try:
                return await bridge_fn(
                    store, task_id, phase=body.phase, intent_id=body.intent_id,
                    reason=body.reason, requested_by=requested_by)
            except oh.HandoffError:
                raise
            except Exception as exc:  # noqa: BLE001 - bridge sync must not break handoffs
                logger.warning(
                    "operator: browser bridge request sync failed for %s: %s", task_id, exc)
                # The request may have been persisted before the sync-side failed;
                # return that active record rather than creating a duplicate.
                with contextlib.suppress(Exception):
                    recs = await oh.list_handoffs(store, task_id=task_id, limit=20)
                    active = next(
                        (r for r in recs
                         if r.get("phase") != "egress"
                         and r.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED)), None)
                    if active is not None:
                        return active
        return await oh.request_handoff(
            store, task_id, body.phase, intent_id=body.intent_id,
            reason=body.reason, requested_by=requested_by, target=body.target,
        )
    except oh.HandoffError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/handoffs")
async def list_handoffs(request: Request, task_id: str | None = None,
                        intent_id: str | None = None, status: str | None = None,
                        limit: int | None = None) -> dict:
    """List handoff records (newest first), optionally filtered."""
    try:
        items = await oh.list_handoffs(
            _store(request), task_id=task_id, intent_id=intent_id, status=status, limit=limit)
    except oh.HandoffError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"items": items, "total": len(items)}


# NOTE: ``/handoffs/pending`` must be declared before ``/handoffs/{handoff_id}``
# so the literal path wins route matching.
@router.get("/handoffs/pending")
async def pending_handoffs(request: Request, task_id: str | None = None,
                           intent_id: str | None = None) -> dict:
    """List pending handoffs only (what an operator UI has to answer)."""
    items = await oh.pending_handoffs(_store(request), task_id=task_id, intent_id=intent_id)
    return {"items": items, "total": len(items)}


@router.get("/handoffs/{handoff_id}")
async def get_handoff(handoff_id: str, request: Request) -> dict:
    """Return one handoff record, or 404 when the id is unknown."""
    rec = await oh.get_handoff(_store(request), handoff_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"handoff not found: {handoff_id}")
    return rec


@router.get("/tasks/{task_id}/handoffs")
async def list_task_handoffs(task_id: str, request: Request, status: str | None = None,
                             intent_id: str | None = None, limit: int | None = None) -> dict:
    """List one task's handoffs (``status=pending`` etc. via the core filter)."""
    try:
        items = await oh.list_handoffs(
            _store(request), task_id=task_id, intent_id=intent_id, status=status, limit=limit)
    except oh.HandoffError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"items": items, "total": len(items)}


async def _transition(request: Request, handoff_id: str, action: str,
                      body: HandoffActionIn | None) -> dict:
    """Apply one state-machine transition and map core errors to HTTP errors.

    ``HandoffError`` covers both "unknown handoff" and "illegal transition";
    the stored record tells them apart: absent -> 404, present -> 409.
    With a live browser context the bridge's takeover hook performs the
    transition so the page gate / post-takeover state stay in sync.
    """
    store = _store(request)
    payload = body or HandoffActionIn()
    try:
        return await _apply_transition(
            store, handoff_id, action,
            actor=payload.actor or "operator", note=payload.note)
    except oh.HandoffError as exc:
        if await oh.get_handoff(store, handoff_id) is None:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/handoffs/{handoff_id}/approve")
async def approve_handoff(handoff_id: str, request: Request,
                          body: HandoffActionIn | None = None) -> dict:
    """Approve a pending handoff so the operator may take over."""
    return await _transition(request, handoff_id, "approve", body)


@router.post("/handoffs/{handoff_id}/deny")
async def deny_handoff(handoff_id: str, request: Request,
                       body: HandoffActionIn | None = None) -> dict:
    """Deny a pending handoff (the agent must not proceed with the takeover)."""
    return await _transition(request, handoff_id, "deny", body)


@router.post("/handoffs/{handoff_id}/handback")
async def handback_handoff(handoff_id: str, request: Request,
                           body: HandoffActionIn | None = None) -> dict:
    """Mark an approved takeover as finished so the task can resume."""
    return await _transition(request, handoff_id, "handback", body)


# --------------------------------------------------------------------------- #
# Browser takeover status / screenshot (operator view)
# --------------------------------------------------------------------------- #
_BRIDGE_ACTIONS = {
    "approve": "approve_takeover",
    "deny": "deny_takeover",
    "handback": "handback_takeover",
}
_CORE_ACTIONS = {
    "approve": oh.approve_handoff,
    "deny": oh.deny_handoff,
    "handback": oh.handback_handoff,
}
_TARGET_STATUS = {
    "approve": oh.STATUS_APPROVED,
    "deny": oh.STATUS_DENIED,
    "handback": oh.STATUS_HANDED_BACK,
}


def _browser_context_exists(task_id: Any) -> bool:
    """True when the process browser bridge holds a live context for the task."""
    try:
        bridge = getattr(bb, "bridge", None)
        tid = _task_key(task_id)
        if bridge is None or not tid:
            return False
        return bridge.get(tid) is not None
    except Exception:  # noqa: BLE001 - optional bridge must not break handoffs
        logger.debug("operator: browser bridge lookup failed for %r", task_id, exc_info=True)
        return False


async def _apply_transition(store: Any, handoff_id: str, action: str, *,
                            actor: str, note: str) -> dict:
    """Run one transition, keeping a live task browser in sync when present.

    A browser context holds the in-memory operator gate (which handoff owns the
    page, which intent its traffic belongs to) and, on handback, refreshes the
    post-takeover storage state.  The bridge's ``*_takeover`` helpers wrap the
    same ``operator_handoff`` transitions, so using them is equivalent to the
    pure path plus that sync.  Without a live context (e.g. Playwright is not
    installed) the core transition runs directly.
    """
    core = _CORE_ACTIONS[action]
    rec = await oh.get_handoff(store, handoff_id)
    bridge = getattr(bb, "bridge", None)
    bridge_fn = getattr(bridge, _BRIDGE_ACTIONS[action], None)
    # Egress approvals change only the outbound-request gate; they must never
    # mark the task's browser as operator-controlled or export its state.
    is_egress = rec is not None and str(rec.get("phase") or "") == "egress"
    if (rec is not None and not is_egress and callable(bridge_fn)
            and _browser_context_exists(rec.get("task_id"))):
        try:
            return await bridge_fn(store, handoff_id, actor=actor, note=note)
        except oh.HandoffError:
            raise
        except Exception as exc:  # noqa: BLE001 - handoff must not fail on bridge state
            logger.warning(
                "operator: browser bridge %s sync failed for %s: %s", action, handoff_id, exc)
            # If the core transition landed before the sync failed, return the
            # stored record instead of applying the transition a second time.
            current = await oh.get_handoff(store, handoff_id)
            if current is not None and current.get("status") == _TARGET_STATUS[action]:
                return current
    return await core(store, handoff_id, actor=actor, note=note)


async def _takeover_snapshot(store: Any, task_id: str) -> dict[str, Any]:
    """Operator snapshot: handoff/gate state plus live browser details.

    Uses ``browser_bridge.takeover_state`` when the optional bridge works and
    falls back to the handoff store alone (``browser: false``) otherwise, so
    the status endpoint keeps answering when Playwright is missing/broken.
    """
    tid = _task_key(task_id)
    bridge = getattr(bb, "bridge", None)
    state: dict[str, Any] | None = None
    bridge_error = ""
    if bridge is None:
        bridge_error = "browser bridge is not available"
    else:
        try:
            state = await bridge.takeover_state(store, tid)
        except Exception as exc:  # noqa: BLE001 - optional dependency must degrade
            bridge_error = f"{type(exc).__name__}: {exc}"
            logger.warning("operator: browser bridge status failed for %s: %s", tid, exc)
    if not isinstance(state, dict):
        rec = None
        with contextlib.suppress(Exception):
            recs = [r for r in await oh.list_handoffs(store, task_id=tid, limit=50)
                    if str(r.get("phase") or "") != "egress"]
            rec = next(
                (r for r in recs
                 if r.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED)),
                recs[0] if recs else None)
        status = str((rec or {}).get("status") or "")
        state = {
            "task_id": tid,
            "browser": False,
            "url": "",
            "handoff": rec,
            "handoff_id": (rec or {}).get("id", ""),
            "handoff_status": status,
            "operator_active": status == oh.STATUS_APPROVED,
            "agent_blocked": status in (oh.STATUS_PENDING, oh.STATUS_APPROVED),
            "captures": 0,
        }
    else:
        handoff = state.get("handoff") if isinstance(state.get("handoff"), dict) else None
        if handoff is not None and str(handoff.get("phase") or "") == "egress":
            # An egress approval is an outbound-request exception, never a
            # browser takeover: ignore it here and re-pick a real takeover.
            rec = None
            with contextlib.suppress(Exception):
                recs = [r for r in await oh.list_handoffs(store, task_id=tid, limit=50)
                        if str(r.get("phase") or "") != "egress"]
                rec = next(
                    (r for r in recs
                     if r.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED)),
                    recs[0] if recs else None)
            status = str((rec or {}).get("status") or "")
            state.update({
                "handoff": rec,
                "handoff_id": (rec or {}).get("id", ""),
                "handoff_status": status,
                "operator_active": status == oh.STATUS_APPROVED,
                "agent_blocked": status in (oh.STATUS_PENDING, oh.STATUS_APPROVED),
            })
    try:
        playwright = bool(bridge is not None and bridge.playwright_available())
    except Exception:  # noqa: BLE001 - import-safety / fake bridges
        playwright = False
    browser = bool(state.get("browser"))
    operator_active = bool(state.get("operator_active"))
    agent_blocked = bool(state.get("agent_blocked"))
    state.update({
        "task_id": tid,
        "browser": browser,
        "operator_active": operator_active,
        "agent_blocked": agent_blocked,
        "playwright": playwright,
        # A pending handoff blocks agent-side capture; approved means the
        # operator may view, and no active handoff means the agent view is safe.
        "screenshot_available": browser and (operator_active or not agent_blocked),
        # The mode a successful capture would use: operator identity only while
        # approved AND a browser context exists.
        "screenshot_as_operator": browser and operator_active,
    })
    if bridge_error:
        state["bridge_error"] = bridge_error
    return state


def _browser_http_error(exc: Exception) -> HTTPException:
    """Map browser-bridge exceptions to operator API HTTP errors."""
    if isinstance(exc, bb.TakeoverActive):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, bb.PlaywrightUnavailable):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, bb.BrowserNotFound):
        return HTTPException(status_code=404, detail=str(exc))
    return HTTPException(status_code=502, detail=f"browser bridge error: {exc}")


@router.get("/tasks/{task_id}/takeover")
async def takeover_status(task_id: str, request: Request) -> dict:
    """Return the live operator-takeover snapshot for one task.

    Combines the handoff record and gate (``operator_active`` = approved,
    ``agent_blocked`` = pending/approved) with live browser state (``browser``,
    ``url``, ``captures``).  ``screenshot_available`` says whether the
    screenshot endpoint can currently serve this task, and
    ``screenshot_as_operator`` says whether that capture would use operator
    privileges (true only while approved with a live browser).
    """
    tid = _task_key(task_id)
    if not _takeover_allowed(request):
        raise HTTPException(status_code=403, detail="operator takeover is disabled")
    if not tid:
        raise HTTPException(status_code=400, detail="task_id is required")
    return await _takeover_snapshot(_store(request), tid)


@router.get("/tasks/{task_id}/browser/screenshot")
async def browser_screenshot(
    task_id: str,
    request: Request,
    format: str = Query("png", description="png (binary image/png) or base64 (JSON envelope)"),
    full_page: bool = Query(False, description="capture the full scrollable page"),
) -> Any:
    """Capture the task's current browser page for the operator UI.

    ``as_operator`` is never accepted from the caller: it is derived from the
    handoff state and is true only while the handoff is approved.  A pending
    handoff leaves the agent gate closed, so capture is rejected with 409.
    """
    tid = _task_key(task_id)
    if not _takeover_allowed(request):
        raise HTTPException(status_code=403, detail="operator takeover is disabled")
    if not tid:
        raise HTTPException(status_code=400, detail="task_id is required")
    fmt = str(format or "png").strip().lower()
    if fmt == "json":
        fmt = "base64"
    if fmt not in ("png", "base64"):
        raise HTTPException(status_code=400, detail="format must be 'png' or 'base64'")

    store = _store(request)
    state = await _takeover_snapshot(store, tid)
    as_operator = bool(state.get("operator_active"))
    if not state.get("browser"):
        if state.get("bridge_error"):
            raise HTTPException(
                status_code=503,
                detail=f"browser bridge unavailable: {state['bridge_error']}")
        if not state.get("playwright"):
            raise HTTPException(
                status_code=503,
                detail="Playwright is not installed, so no browser screenshot is available. "
                + bb.INSTALL_HINT)
        raise HTTPException(
            status_code=404,
            detail=f"no browser context for task {tid!r}; the task browser has not been started")

    try:
        png = await bb.bridge.screenshot(tid, full_page=bool(full_page), as_operator=as_operator)
        png = bytes(png or b"")
    except Exception as exc:  # noqa: BLE001 - map optional-browser failures to HTTP errors
        raise _browser_http_error(exc) from exc
    if not png:
        raise HTTPException(status_code=502, detail="browser returned an empty screenshot")

    status = str(state.get("handoff_status") or "")
    handoff_id = str(state.get("handoff_id") or "")
    if fmt == "png":
        return Response(
            content=png,
            media_type="image/png",
            headers={
                "Cache-Control": "no-store, max-age=0",
                "Pragma": "no-cache",
                "X-QSight-As-Operator": "true" if as_operator else "false",
                "X-QSight-Handoff-Status": status or "none",
            },
        )
    encoded = base64.b64encode(png).decode("ascii")
    return {
        "ok": True,
        "task_id": tid,
        "mime": "image/png",
        "format": "base64",
        "base64": encoded,
        "data_url": f"data:image/png;base64,{encoded}",
        "bytes": len(png),
        "as_operator": as_operator,
        "operator_active": as_operator,
        "handoff_id": handoff_id,
        "handoff_status": status,
        "url": str(state.get("url") or ""),
        "full_page": bool(full_page),
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
    }


# --------------------------------------------------------------------------- #
# Egress policy preview
# --------------------------------------------------------------------------- #
def _merged_scope(task: dict, extra_rows: list[Any]) -> list[str]:
    """Task scope plus manual task_scope rows, de-duplicated in order."""
    scope: list[str] = []
    for raw in list(task.get("scope") or []) + list(extra_rows or []):
        value = raw.get("value") if isinstance(raw, dict) else raw
        text = str(value or "").strip()
        if text and text not in scope:
            scope.append(text)
    return scope


@router.get("/tasks/{task_id}/egress-policy")
async def egress_policy(
    task_id: str,
    request: Request,
    target: str = Query(..., description="URL, host, host:port or [v6]:port to evaluate"),
    port: int | None = Query(None, description="port for bare-host targets (ignored for URLs)"),
    scheme: str | None = Query(None, description="scheme for bare-host targets (ignored for URLs)"),
    allow_private: bool | None = Query(
        None, description="override: allow in-scope private addresses for this preview"),
    allow_loopback: bool | None = Query(
        None, description="override: allow in-scope loopback addresses for this preview"),
    allow_metadata: bool | None = Query(
        None, description="override: allow in-scope cloud metadata endpoints for this preview"),
) -> dict:
    """Preview the egress decision for ``target`` against the task's scope.

    Returns the ``EgressDecision`` fields at the top level (``allowed``,
    ``outcome``, ``code``, ``approval_required``, ...), the same dict under
    ``decision``, and the resolved ``scope`` + ``policy`` used for the check.
    Unknown task -> 404; malformed scope -> 400; policy denials are 200.
    """
    store = _store(request)
    task = await store.get_task(task_id)      # NotFound -> 404 via QSightError handler

    extra_rows: list[Any] = []
    lister = getattr(store, "list_task_scope", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            extra_rows = list(await lister(task_id) or [])
    scope = _merged_scope(task, extra_rows)

    settings = getattr(request.app.state, "settings", None)
    sensitive_default = bool(getattr(settings, "allow_private_targets", False))
    flags = {
        "allow_private": sensitive_default if allow_private is None else bool(allow_private),
        "allow_loopback": sensitive_default if allow_loopback is None else bool(allow_loopback),
        "allow_metadata": False if allow_metadata is None else bool(allow_metadata),
    }
    try:
        policy = EgressPolicy.from_scope(scope, **flags)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"task scope cannot be evaluated as an egress policy: {exc}") from exc

    decision = target_gate(policy, target, port=port, scheme=scheme)
    payload = decision.as_dict()
    return {
        "task_id": task_id,
        "target": decision.target,
        **payload,
        "scope": scope,
        "policy": policy.as_dict(),
        "decision": payload,
    }
