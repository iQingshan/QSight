"""Operator/browser takeover handoffs (pure control plane).

When a task hits a step only a human can finish (captcha, SMS code, 2FA or a
short browser takeover), the agent asks an operator for help and waits for the
result.  This module records that agreement:

    pending --approve--> approved --handback--> handed_back
       \\--deny--> denied

It never launches or drives a browser, never touches the network, and never
stores what the operator typed into one.  ``note``/``reason`` fields are short
status text only -- never put codes, cookies, passwords or other secrets in
them.

Records live in the existing settings store (JSON under ``operator.handoffs``)
so they survive restarts.  Pass ``store=None`` to use the process-local
in-memory fallback (tests, offline UI).  Every transition is appended to the
record's own ``audit`` list and mirrored (best effort) to ``store.audit`` as
``operator.handoff.<action>``.

Public API (async)::

    request_handoff(store, task_id, phase, *, intent_id=None, reason="",
                    requested_by="agent", target=None) -> record
    # ``target`` is an optional structured resource for ``phase='egress'``
    # ({host, port, scheme}); other phases leave it ``None``.
    approve_handoff(store, handoff_id, *, actor="operator", note="") -> record
    deny_handoff(store, handoff_id, *, actor="operator", note="") -> record
    handback_handoff(store, handoff_id, *, actor="operator", note="") -> record
    get_handoff(store, handoff_id) -> record | None
    list_handoffs(store, *, task_id=None, intent_id=None, status=None,
                  limit=None) -> list[record]
    pending_handoffs(store, *, task_id=None, intent_id=None) -> list[record]
    reset_memory() -> None

Invalid input or an illegal transition raises :class:`HandoffError` (a
``ValueError``) so an API layer can map it to a 4xx response.
"""

from __future__ import annotations

import copy
import uuid
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "AUDIT_PREFIX",
    "PHASES",
    "SETTING_KEY",
    "STATUSES",
    "STATUS_PENDING",
    "STATUS_APPROVED",
    "STATUS_DENIED",
    "STATUS_HANDED_BACK",
    "HandoffError",
    "approve_handoff",
    "deny_handoff",
    "get_handoff",
    "handback_handoff",
    "list_handoffs",
    "normalize_phase",
    "pending_handoffs",
    "request_handoff",
    "reset_memory",
]

SETTING_KEY = "operator.handoffs"
AUDIT_PREFIX = "operator.handoff."

#: canonical phases; "browser" means a short operator browser takeover,
#: "egress" an approval to reach one out-of-scope http target
PHASES = ("captcha", "sms", "2fa", "browser", "egress")
PHASE_ALIASES: dict[str, str] = {
    "captcha": "captcha",
    "image_captcha": "captcha",
    "recaptcha": "captcha",
    "sms": "sms",
    "sms_code": "sms",
    "sms_otp": "sms",
    "2fa": "2fa",
    "twofa": "2fa",
    "two_factor": "2fa",
    "mfa": "2fa",
    "totp": "2fa",
    "otp": "2fa",
    "browser": "browser",
    "browser_takeover": "browser",
    "takeover": "browser",
    "egress": "egress",
    "egress_approval": "egress",
    "network_egress": "egress",
}

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_DENIED = "denied"
STATUS_HANDED_BACK = "handed_back"
STATUSES = (STATUS_PENDING, STATUS_APPROVED, STATUS_DENIED, STATUS_HANDED_BACK)

_MAX_TEXT = 1000
_MEMORY: dict[str, dict[str, dict]] = {"records": {}}


class HandoffError(ValueError):
    """Unknown handoff, bad phase, or an illegal state transition."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _short(value: Any, limit: int = _MAX_TEXT) -> str:
    return str(value or "").strip()[:limit]


def _actor(value: Any, default: str) -> str:
    return _short(value, 80) or default


def _intent(value: Any) -> Any:
    """Keep intent ids comparable: numeric strings become ints, '' becomes None."""
    if value is None:
        return None
    if isinstance(value, str):
        v = value.strip()
        if not v:
            return None
        if v.lstrip("-").isdigit():
            return int(v)
        return v
    return value


def normalize_phase(phase: Any) -> str:
    """Return the canonical phase, accepting a few common aliases."""
    key = str(phase or "").strip().lower().replace("-", "_").replace(" ", "_")
    canonical = PHASE_ALIASES.get(key)
    if canonical is None:
        raise HandoffError(
            f"unsupported handoff phase {phase!r}; expected one of {', '.join(PHASES)}"
        )
    return canonical


def _new_id() -> str:
    return "ho_" + uuid.uuid4().hex[:16]


def _target(value: Any) -> dict[str, Any] | None:
    """Sanitize an optional structured resource (never a full URL / query)."""
    if not isinstance(value, dict):
        return None
    host = _short(value.get("host"), 253).strip().lower()
    if not host:
        return None
    port = value.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        port = None
    return {
        "host": host,
        "port": port,
        "scheme": _short(value.get("scheme"), 16).strip().lower(),
    }


async def _load(store: Any) -> dict:
    if store is None:
        return _MEMORY
    raw = await store.get_setting(SETTING_KEY, {})
    if not isinstance(raw, dict) or not isinstance(raw.get("records"), dict):
        raw = {"records": {}}
    return raw


async def _save(store: Any, data: dict) -> None:
    if store is None:
        return  # _MEMORY is already the live object
    await store.set_setting(SETTING_KEY, data)


def _find(data: dict, handoff_id: Any) -> dict | None:
    rec = data.get("records", {}).get(str(handoff_id or "").strip())
    if isinstance(rec, dict) and isinstance(rec.get("audit"), list):
        return rec
    return None


async def _mutable(store: Any, handoff_id: Any) -> tuple[dict, dict]:
    data = await _load(store)
    rec = _find(data, handoff_id)
    if rec is None:
        raise HandoffError(f"handoff not found: {handoff_id!r}")
    return data, rec


def _event(rec: dict, action: str, actor: str, **detail: Any) -> None:
    at = _now()
    rec.setdefault("audit", []).append(
        {"at": at, "action": action, "actor": actor, "detail": detail}
    )
    rec["updated_at"] = at


async def _mirror(store: Any, action: str, rec: dict, actor: str, **detail: Any) -> None:
    """Mirror a transition to the store-wide audit log; never block the handoff."""
    audit = getattr(store, "audit", None)
    if audit is None:
        return
    try:
        await audit(
            AUDIT_PREFIX + action,
            {
                "handoff_id": rec["id"],
                "task_id": rec["task_id"],
                "intent_id": rec.get("intent_id"),
                "phase": rec.get("phase"),
                "status": rec.get("status"),
                "actor": actor,
                **detail,
            },
            actor,
        )
    except Exception:
        pass


async def _finish(store: Any, data: dict, rec: dict, action: str, actor: str,
                  **detail: Any) -> dict:
    _event(rec, action, actor, **detail)
    await _save(store, data)
    await _mirror(store, action, rec, actor, **detail)
    return copy.deepcopy(rec)


def _require(rec: dict, expected: str, action: str, handoff_id: Any) -> None:
    if rec.get("status") != expected:
        raise HandoffError(
            f"handoff {handoff_id!r} is {rec.get('status')!r}; "
            f"{action} requires {expected!r}"
        )


async def request_handoff(store: Any, task_id: str, phase: str, *, intent_id: Any = None,
                          reason: str = "", requested_by: str = "agent",
                          target: dict[str, Any] | None = None) -> dict:
    """Open a pending takeover request for ``task_id`` (+ optional intent).

    ``target`` records an optional structured resource (host/port/scheme) so a
    caller can later find the approval that covers one specific egress target.
    """
    tid = _short(task_id, 160)
    if not tid:
        raise HandoffError("task_id is required")
    canonical = normalize_phase(phase)
    actor = _actor(requested_by, "agent")
    now = _now()
    rec: dict[str, Any] = {
        "id": _new_id(),
        "task_id": tid,
        "intent_id": _intent(intent_id),
        "phase": canonical,
        "status": STATUS_PENDING,
        "reason": _short(reason),
        "requested_by": actor,
        "target": _target(target),
        "created_at": now,
        "updated_at": now,
        "approved_by": None,
        "approved_at": None,
        "denied_by": None,
        "denied_at": None,
        "handed_back_by": None,
        "handed_back_at": None,
        "approval_note": "",
        "denial_note": "",
        "handback_note": "",
        "audit": [],
    }
    data = await _load(store)
    records = data.setdefault("records", {})
    if not isinstance(records, dict):
        records = data["records"] = {}
    records[rec["id"]] = rec
    detail: dict[str, Any] = {"phase": canonical, "reason": rec["reason"]}
    if rec["target"] is not None:
        detail["target"] = rec["target"]
    _event(rec, "request", actor, **detail)
    await _save(store, data)
    await _mirror(store, "request", rec, actor, **detail)
    return copy.deepcopy(rec)


async def approve_handoff(store: Any, handoff_id: str, *, actor: str = "operator",
                          note: str = "") -> dict:
    """Approve a pending request so the operator may take over."""
    data, rec = await _mutable(store, handoff_id)
    _require(rec, STATUS_PENDING, "approve", handoff_id)
    who = _actor(actor, "operator")
    rec["status"] = STATUS_APPROVED
    rec["approved_by"] = who
    rec["approved_at"] = _now()
    rec["approval_note"] = _short(note)
    return await _finish(store, data, rec, "approve", who, note=rec["approval_note"])


async def deny_handoff(store: Any, handoff_id: str, *, actor: str = "operator",
                       note: str = "") -> dict:
    """Deny a pending request (the agent must not proceed with the takeover)."""
    data, rec = await _mutable(store, handoff_id)
    _require(rec, STATUS_PENDING, "deny", handoff_id)
    who = _actor(actor, "operator")
    rec["status"] = STATUS_DENIED
    rec["denied_by"] = who
    rec["denied_at"] = _now()
    rec["denial_note"] = _short(note)
    return await _finish(store, data, rec, "deny", who, note=rec["denial_note"])


async def handback_handoff(store: Any, handoff_id: str, *, actor: str = "operator",
                           note: str = "") -> dict:
    """Mark an approved takeover as finished so the task can resume."""
    data, rec = await _mutable(store, handoff_id)
    _require(rec, STATUS_APPROVED, "handback", handoff_id)
    who = _actor(actor, "operator")
    rec["status"] = STATUS_HANDED_BACK
    rec["handed_back_by"] = who
    rec["handed_back_at"] = _now()
    rec["handback_note"] = _short(note)
    return await _finish(store, data, rec, "handback", who, note=rec["handback_note"])


async def get_handoff(store: Any, handoff_id: Any) -> dict | None:
    """Return a copy of one handoff record, or ``None`` if it does not exist."""
    data = await _load(store)
    rec = _find(data, handoff_id)
    return copy.deepcopy(rec) if rec is not None else None


async def list_handoffs(store: Any, *, task_id: Any = None, intent_id: Any = None,
                        status: str | None = None, limit: int | None = None) -> list[dict]:
    """List handoff records (newest first), optionally filtered."""
    if status is not None and status not in STATUSES:
        raise HandoffError(f"unknown handoff status {status!r}")
    want_task = str(task_id) if task_id is not None else None
    want_intent = _intent(intent_id) if intent_id is not None else None
    data = await _load(store)
    picked: list[tuple[int, dict]] = []
    for idx, rec in enumerate(data.get("records", {}).values()):
        if not isinstance(rec, dict):
            continue
        if want_task is not None and str(rec.get("task_id")) != want_task:
            continue
        if want_intent is not None and rec.get("intent_id") != want_intent:
            continue
        if status is not None and rec.get("status") != status:
            continue
        picked.append((idx, rec))
    # newest first; insertion order breaks same-millisecond ties deterministically
    picked.sort(key=lambda pair: (str(pair[1].get("created_at") or ""), pair[0]), reverse=True)
    out = [copy.deepcopy(rec) for _, rec in picked]
    if limit is not None:
        out = out[: max(0, int(limit))]
    return out


async def pending_handoffs(store: Any, *, task_id: Any = None,
                           intent_id: Any = None) -> list[dict]:
    """Shortcut for ``list_handoffs(status='pending')`` (what the UI must answer)."""
    return await list_handoffs(store, task_id=task_id, intent_id=intent_id,
                               status=STATUS_PENDING)


def reset_memory() -> None:
    """Clear the process-local fallback only; store-backed records are untouched."""
    _MEMORY["records"].clear()
