"""Credential lifecycle: candidate -> verified -> expired."""

from __future__ import annotations
import contextlib
import json
from typing import Any
from urllib.parse import urlsplit

VALID = ("candidate", "verified", "expired", "stale")


async def set_status(store: Any, task_id: str, credential_id: int, status: str,
                     reason: str = "") -> bool:
    if status not in VALID:
        return False
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT meta FROM credentials WHERE task_id=? AND id=?", (task_id, int(credential_id)))
        if not row:
            return False
        meta = json.loads(row["meta"] or "{}")
        meta.update({"session_status": status,
                     "session_valid": status == "verified",
                     "status_reason": reason[:200]})
        meta["status_at"] = __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat()
        await store._exec("UPDATE credentials SET meta=? WHERE task_id=? AND id=?",
                          (json.dumps(meta, ensure_ascii=False), task_id, int(credential_id)))
        with contextlib.suppress(Exception):
            from qsight.core import world_state_v2 as _ws2
            await _ws2.record_state(
                store, task_id, subject=f"credential:{credential_id}",
                predicate="credential_state",
                value={"username": str(meta.get("username") or ""), "session_status": status},
                status=("refuted" if status in ("expired", "stale") else "active"),
                evidence_refs=[f"credential:{credential_id}"],
                source=f"credential_state:{status}", entity_kind="credential")
        await store.add_activity(task_id, 0, 0, "system", "credential 状态",
                                 f"#{credential_id} → {status}: {reason[:120]}", kind="system")
        return True
    return False


def _url_path(url: Any) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        return (urlsplit(raw).path or "").rstrip("/").lower() or "/"
    except Exception:                                          # noqa: BLE001
        return ""


def _credential_login_path(meta: dict[str, Any]) -> str:
    return _url_path(meta.get("login_url") or meta.get("endpoint") or "")


async def set_status_for_username(store: Any, task_id: str, username: str,
                                   status: str, reason: str = "", *,
                                   url_path: str = "") -> int:
    """Update credentials of one username, scoped to a login endpoint.

    Real task t_1a2cb2a88f1: a phpMyAdmin (MySQL auth) failure with
    admin/123123 downgraded the already-verified main-app /login credential #4
    because credentials were keyed by username only.  When ``url_path`` is
    given, update only rows whose login_url/endpoint has that path.  Without a
    path, refuse to touch multiple same-username credentials (ambiguous).
    """
    n = 0
    if not username:
        return 0
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, meta FROM credentials WHERE task_id=? AND username=?",
            (task_id, username))
        rows = [dict(r) for r in (rows or [])]
        target = _url_path(url_path)
        if target:
            kept = []
            for r in rows:
                try:
                    meta = json.loads(r.get("meta") or "{}")
                except Exception:                                  # noqa: BLE001
                    meta = {}
                if _credential_login_path(meta if isinstance(meta, dict) else {}) == target:
                    kept.append(r)
            rows = kept
        elif len(rows) > 1:
            # Ambiguous generic fact: do not broadcast a policy change to every
            # same-name credential across unrelated endpoints.
            return 0
        for r in rows:
            if await set_status(store, task_id, int(r["id"]), status, reason):
                n += 1
    return n


async def reap_expired(store: Any, task_id: str) -> int:
    from qsight.core.credential_lifecycle import token_expired
    n = 0
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,token,meta FROM credentials WHERE task_id=?", (task_id,))
        for r in rows or []:
            if token_expired(dict(r)):
                if await set_status(store, task_id, int(r["id"]), "expired", "token expired"):
                    n += 1
    return n


__all__ = ["VALID", "set_status", "set_status_for_username", "reap_expired"]
