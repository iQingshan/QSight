"""Content-addressed, immutable evidence snapshots for HTTP exchanges.

Why
---
``exchanges`` rows are live SQLite rows: they can be deleted, edited or
truncated, while ``findings.traffic_refs`` / ``ProofObject.evidence_refs`` only
store numeric ids.  This module freezes the *full* request/response of an
exchange before it can be changed:

* ``evidence_snapshot_blobs`` is content-addressed by the SHA-256 of the
  canonical payload (method / url / status / request headers / response headers /
  request body / response body).  Identical content is stored once.
* ``evidence_snapshots`` maps ``(task_id, exchange_id) -> digest``.  A mapping
  is never rewritten; the same exchange can only ever point at one digest.
* SQLite triggers reject UPDATE/DELETE on both tables, so a snapshot cannot be
  silently edited or removed through normal store methods.

The snapshot is audit data and may contain credentials.  It is stored locally
as-is; public export (``qsight.core.run_artifact --public``) strips raw bodies
and headers instead of publishing this table.

Fail-closed behaviour
---------------------
``verify_snapshot`` recomputes the digest from the stored fields; missing or
mismatched content is an error.  ``verify_refs`` additionally checks the
mapping, the ``complete`` flag and (optionally) that finding quotes appear
verbatim in the frozen request/response.  A ``complete=0`` snapshot is never
accepted as proof.  Backfill refuses to create a snapshot from an exchange row
that is already truncated (``resp_len > len(resp_body)``) rather than freezing
partial evidence.

The module is deliberately standalone (stdlib only) and never mutates or
deletes ``exchanges``.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

SCHEMA = "qsight.evidence_snapshot/1.0"
SCHEMA_VERSION = 1
BLOBS_TABLE = "evidence_snapshot_blobs"
MAP_TABLE = "evidence_snapshots"

#: The digest covers exactly these keys (order is canonicalised by ``sort_keys``).
_DIGEST_FIELDS = (
    "method", "url", "status", "req_headers", "resp_headers", "req_body", "resp_body",
)

_DDL: tuple[str, ...] = (
    f"CREATE TABLE IF NOT EXISTS {BLOBS_TABLE} ("
    " digest TEXT PRIMARY KEY,"
    " schema TEXT NOT NULL DEFAULT '',"
    " method TEXT NOT NULL DEFAULT '',"
    " url TEXT NOT NULL DEFAULT '',"
    " status INTEGER NOT NULL DEFAULT 0,"
    " req_headers TEXT NOT NULL DEFAULT '',"
    " resp_headers TEXT NOT NULL DEFAULT '',"
    " req_body TEXT NOT NULL DEFAULT '',"
    " resp_body TEXT NOT NULL DEFAULT '',"
    " req_len INTEGER NOT NULL DEFAULT 0,"
    " resp_len INTEGER NOT NULL DEFAULT 0,"
    " complete INTEGER NOT NULL DEFAULT 1,"
    " truncation_reason TEXT NOT NULL DEFAULT '',"
    " created_at TEXT NOT NULL DEFAULT '')",
    f"CREATE TABLE IF NOT EXISTS {MAP_TABLE} ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " task_id TEXT NOT NULL,"
    " exchange_id INTEGER NOT NULL,"
    " digest TEXT NOT NULL,"
    " intent_id INTEGER NOT NULL DEFAULT 0,"
    " created_at TEXT NOT NULL DEFAULT '',"
    " UNIQUE(task_id, exchange_id))",
    f"CREATE INDEX IF NOT EXISTS idx_evidence_snapshots_task ON {MAP_TABLE}(task_id, id)",
    f"CREATE INDEX IF NOT EXISTS idx_evidence_snapshots_digest ON {MAP_TABLE}(digest)",
    # Immutability: neither blobs nor mappings can be updated/deleted through SQL.
    f"CREATE TRIGGER IF NOT EXISTS trg_{BLOBS_TABLE}_no_update"
    f" BEFORE UPDATE ON {BLOBS_TABLE}"
    " BEGIN SELECT RAISE(ABORT, 'evidence snapshot blobs are immutable'); END",
    f"CREATE TRIGGER IF NOT EXISTS trg_{BLOBS_TABLE}_no_delete"
    f" BEFORE DELETE ON {BLOBS_TABLE}"
    " BEGIN SELECT RAISE(ABORT, 'evidence snapshot blobs are immutable'); END",
    f"CREATE TRIGGER IF NOT EXISTS trg_{MAP_TABLE}_no_update"
    f" BEFORE UPDATE ON {MAP_TABLE}"
    " BEGIN SELECT RAISE(ABORT, 'evidence snapshot mappings are immutable'); END",
    f"CREATE TRIGGER IF NOT EXISTS trg_{MAP_TABLE}_no_delete"
    f" BEFORE DELETE ON {MAP_TABLE}"
    " BEGIN SELECT RAISE(ABORT, 'evidence snapshot mappings are immutable'); END",
)

__all__ = [
    "SCHEMA", "SCHEMA_VERSION", "BLOBS_TABLE", "MAP_TABLE",
    "setting_enabled", "ensure_tables", "canonical_payload", "payload_digest",
    "capture_exchange", "capture_from_row", "snapshot_exchange",
    "get_snapshot", "list_snapshots", "snapshot_digests",
    "verify_snapshot", "verify_refs", "stats", "backfill",
    "integrity_report", "is_truncated_row", "coerce_exchange_ids", "quote_lines",
]


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return int(default)


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y"):
        return True
    if text in ("0", "false", "no", "off", "n"):
        return False
    return default


def setting_enabled(store: Any, name: str, default: bool = False, *,
                    settings: Any = None) -> bool:
    """Resolve a boolean setting with a graceful fallback chain.

    Priority: explicit ``settings`` -> ``store.settings`` -> ``QS_<NAME>`` env
    -> cached ``qsight.config.get_settings()`` -> ``default``.  The fallback is
    intentionally tolerant so this module can be used with minimal fake stores
    in tests as well as in the API process (where ``Store`` has no settings
    attribute and the runtime Settings object lives elsewhere).
    """
    for holder in (settings, getattr(store, "settings", None)):
        if holder is None:
            continue
        if isinstance(holder, Mapping):
            if name in holder and holder.get(name) is not None:
                return _parse_bool(holder.get(name), default)
        elif hasattr(holder, name):
            value = getattr(holder, name)
            if value is not None:
                return _parse_bool(value, default)
    env_name = "QS_" + str(name).upper()
    if env_name in os.environ:
        return _parse_bool(os.environ.get(env_name), default)
    try:
        from qsight.config import get_settings

        resolved = get_settings()
        if hasattr(resolved, name):
            value = getattr(resolved, name)
            if value is not None:
                return _parse_bool(value, default)
    except Exception:                                            # noqa: BLE001
        pass
    return bool(default)


async def _exec(store: Any, sql: str, args: Sequence[Any] = ()) -> None:
    lock = getattr(store, "_write_lock", None)
    if lock is not None and getattr(lock, "inside", False):
        await store.db.execute(sql, tuple(args))
        await store.db.commit()
    else:
        await store._exec(sql, tuple(args))


async def ensure_tables(store: Any) -> bool:
    """Idempotently create snapshots tables + immutability triggers."""
    if store is None or not hasattr(store, "_exec"):
        return False
    try:
        for sql in _DDL:
            await _exec(store, sql)
        return True
    except Exception:                                            # noqa: BLE001
        return False


# --------------------------------------------------------------------------- #
# Canonical payload / digest
# --------------------------------------------------------------------------- #
def canonical_payload(*, method: Any = "", url: Any = "", status: Any = 0,
                      req_headers: Any = "", resp_headers: Any = "",
                      req_body: Any = "", resp_body: Any = "") -> dict[str, Any]:
    """Return the exact payload that the snapshot digest commits to."""
    return {
        "method": _as_text(method).upper(),
        "url": _as_text(url),
        "status": _as_int(status),
        "req_headers": _as_text(req_headers),
        "resp_headers": _as_text(resp_headers),
        "req_body": _as_text(req_body),
        "resp_body": _as_text(resp_body),
    }


def payload_digest(payload: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical JSON of a snapshot payload (64 hex chars)."""
    body = {key: payload.get(key) for key in _DIGEST_FIELDS}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def is_truncated_row(row: Any) -> bool:
    """True when an ``exchanges`` row is already truncated by the write path."""
    def _get(key: str, default: Any = "") -> Any:
        try:
            value = row[key]
        except (KeyError, IndexError, TypeError):
            getter = getattr(row, "get", None)
            value = getter(key, default) if callable(getter) else default
        return default if value is None else value

    resp_body = _as_text(_get("resp_body"))
    resp_len = _as_int(_get("resp_len"), 0)
    return resp_len > len(resp_body)


# --------------------------------------------------------------------------- #
# Capture
# --------------------------------------------------------------------------- #
async def capture_exchange(store: Any, task_id: str, exchange_id: int, *,
                           method: Any = "", url: Any = "", status: Any = 0,
                           req_headers: Any = "", resp_headers: Any = "",
                           req_body: Any = "", resp_body: Any = "",
                           intent_id: Any = 0, ts: str = "",
                           allow_incomplete: bool = False,
                           truncation_reason: str = "",
                           source_resp_len: int | None = None) -> dict[str, Any]:
    """Freeze one exchange's full payload into the content-addressed store.

    Returns ``{"ok", "digest", "created", "snapshot_id", "error"}``.  Never
    overwrites an existing mapping; a different digest for the same
    ``(task, exchange)`` is a hard error (fail-closed).
    """
    tid = str(task_id or "").strip()
    eid = _as_int(exchange_id)
    if not tid or eid <= 0:
        return {"ok": False, "error": "task_id and positive exchange_id are required"}
    payload = canonical_payload(
        method=method, url=url, status=status, req_headers=req_headers,
        resp_headers=resp_headers, req_body=req_body, resp_body=resp_body)
    digest = payload_digest(payload)
    try:
        _src_len = int(source_resp_len) if source_resp_len is not None else 0
    except (TypeError, ValueError):
        _src_len = 0
    truncated = bool(_src_len and _src_len > len(payload["resp_body"]))
    # A caller that only has an already-truncated exchange row must opt in
    # explicitly; otherwise we refuse to freeze partial evidence as complete.
    if truncated and not allow_incomplete:
        return {"ok": False, "digest": digest, "created": False, "snapshot_id": 0,
                "error": (f"source exchange row is truncated (resp_len={_src_len} > "
                          f"body={len(payload['resp_body'])}); refusing to capture incomplete evidence")}
    if allow_incomplete:
        complete = 0 if (truncation_reason or truncated) else 1
        reason = truncation_reason or (
            f"source row truncated: resp_len={_src_len} > body={len(payload['resp_body'])}"
            if truncated else "")
    else:
        complete = 1
        reason = ""
    if not await ensure_tables(store):
        return {"ok": False, "error": "evidence snapshot tables unavailable"}
    now = ts or _now()
    try:
        existing = await store._fetchone(
            f"SELECT id, digest FROM {MAP_TABLE} WHERE task_id=? AND exchange_id=?",
            (tid, eid))
        if existing is not None:
            old = str(existing["digest"] or "")
            if old == digest:
                return {"ok": True, "digest": old, "created": False,
                        "snapshot_id": int(existing["id"] or 0), "error": "",
                        "complete": bool(complete)}
            return {"ok": False, "digest": old, "created": False, "snapshot_id": 0,
                    "error": "exchange already has a snapshot with a different digest",
                    "existing_digest": old, "computed_digest": digest}
        await _exec(
            store,
            f"INSERT OR IGNORE INTO {BLOBS_TABLE}(digest,schema,method,url,status,"
            "req_headers,resp_headers,req_body,resp_body,req_len,resp_len,complete,"
            "truncation_reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (digest, SCHEMA, payload["method"], payload["url"], payload["status"],
             payload["req_headers"], payload["resp_headers"], payload["req_body"],
             payload["resp_body"], len(payload["req_body"]), len(payload["resp_body"]),
             complete, reason[:200], now))
        await _exec(
            store,
            f"INSERT INTO {MAP_TABLE}(task_id,exchange_id,digest,intent_id,created_at)"
            " VALUES(?,?,?,?,?)",
            (tid, eid, digest, _as_int(intent_id), now))
        row = await store._fetchone(
            f"SELECT id FROM {MAP_TABLE} WHERE task_id=? AND exchange_id=?", (tid, eid))
        return {"ok": True, "digest": digest, "created": True,
                "snapshot_id": int((row or {"id": 0})["id"] or 0), "error": "",
                "complete": bool(complete)}
    except Exception as exc:                                     # noqa: BLE001
        return {"ok": False, "digest": digest, "created": False, "snapshot_id": 0,
                "error": f"{type(exc).__name__}: {exc}"[:300]}


async def capture_from_row(store: Any, task_id: str, row: Any, *,
                           allow_incomplete: bool = False) -> dict[str, Any]:
    """Capture an ``exchanges`` row (dict/sqlite Row) through ``capture_exchange``."""
    def _get(key: str, default: Any = "") -> Any:
        try:
            value = row[key]
        except (KeyError, IndexError, TypeError):
            getter = getattr(row, "get", None)
            value = getter(key, default) if callable(getter) else default
        return default if value is None else value

    eid = _as_int(_get("id"))
    reason = ""
    if is_truncated_row(row):
        reason = "exchange row truncated: resp_len > len(resp_body)"
    return await capture_exchange(
        store, task_id, eid,
        method=_get("method"), url=_get("url"), status=_get("status"),
        req_headers=_get("req_headers"), resp_headers=_get("resp_headers"),
        req_body=_get("req_body"), resp_body=_get("resp_body"),
        intent_id=_get("intent_id"), ts=_as_text(_get("ts")) or _now(),
        allow_incomplete=bool(allow_incomplete), truncation_reason=reason,
        source_resp_len=_as_int(_get("resp_len"), 0))


async def snapshot_exchange(store: Any, task_id: str, exchange_id: int, *,
                            capture_if_missing: bool = True) -> dict[str, Any]:
    """Return the snapshot for an exchange, optionally capturing it on first use."""
    tid = str(task_id or "").strip()
    eid = _as_int(exchange_id)
    if not tid or eid <= 0:
        return {"ok": False, "error": "task_id and positive exchange_id are required"}
    await ensure_tables(store)
    row = None
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            f"SELECT id,task_id,ts,method,url,status,req_headers,resp_headers,"
            "req_body,resp_body,resp_len FROM exchanges WHERE id=? AND task_id=?",
            (eid, tid))
    existing = await get_snapshot(store, exchange_id=eid, task_id=tid, include_bodies=True)
    if existing is not None:
        return {"ok": True, "digest": existing["digest"], "created": False,
                "snapshot_id": existing.get("snapshot_id", 0), "error": "",
                "complete": bool(existing.get("complete", 1)), "snapshot": existing}
    if not capture_if_missing:
        return {"ok": False, "error": "no snapshot for exchange", "digest": ""}
    if row is None:
        return {"ok": False, "error": "exchange not found"}
    res = await capture_from_row(store, tid, row, allow_incomplete=False)
    if res.get("ok"):
        res["snapshot"] = await get_snapshot(
            store, exchange_id=eid, task_id=tid, include_bodies=True)
    return res


# --------------------------------------------------------------------------- #
# Reads
# --------------------------------------------------------------------------- #
async def get_snapshot(store: Any, *, exchange_id: int = 0, digest: str = "",
                       task_id: str = "", include_bodies: bool = False) -> dict[str, Any] | None:
    """Fetch a snapshot (and its mapping) by exchange id or digest."""
    if not await ensure_tables(store):
        return None
    tid = str(task_id or "").strip()
    dg = str(digest or "").strip()
    try:
        if exchange_id:
            where = "s.exchange_id=?"
            args: tuple[Any, ...] = (int(exchange_id),)
            if tid:
                where += " AND s.task_id=?"
                args = (int(exchange_id), tid)
            row = await store._fetchone(
                f"SELECT s.id snapshot_id, s.task_id, s.exchange_id, s.digest,"
                " s.intent_id, s.created_at mapped_at, b.*"
                f" FROM {MAP_TABLE} s JOIN {BLOBS_TABLE} b ON b.digest=s.digest"
                f" WHERE {where} ORDER BY s.id DESC LIMIT 1", args)
        elif dg:
            row = await store._fetchone(
                f"SELECT s.id snapshot_id, s.task_id, s.exchange_id, s.digest,"
                " s.intent_id, s.created_at mapped_at, b.*"
                f" FROM {BLOBS_TABLE} b LEFT JOIN {MAP_TABLE} s ON s.digest=b.digest AND s.id="
                f"(SELECT MIN(id) FROM {MAP_TABLE} WHERE digest=b.digest)"
                " WHERE b.digest=? LIMIT 1", (dg,))
        else:
            return None
    except Exception:                                            # noqa: BLE001
        return None
    if row is None:
        return None
    out = dict(row)
    out["complete"] = bool(out.get("complete", 1))
    if not include_bodies:
        for key in ("req_body", "resp_body", "req_headers", "resp_headers"):
            out.pop(key, None)
    return out


async def list_snapshots(store: Any, task_id: str = "", *, limit: int = 1000,
                         include_bodies: bool = False) -> list[dict[str, Any]]:
    """List snapshot metadata (or full content with ``include_bodies``)."""
    if not await ensure_tables(store):
        return []
    tid = str(task_id or "").strip()
    cols = (
        "s.id snapshot_id, s.task_id, s.exchange_id, s.digest, s.intent_id,"
        " s.created_at mapped_at, b.method, b.url, b.status, b.req_len, b.resp_len,"
        " b.complete, b.truncation_reason, b.created_at"
    )
    if include_bodies:
        cols += ", b.req_headers, b.resp_headers, b.req_body, b.resp_body"
    sql = (f"SELECT {cols} FROM {MAP_TABLE} s JOIN {BLOBS_TABLE} b ON b.digest=s.digest")
    args: list[Any] = []
    if tid:
        sql += " WHERE s.task_id=?"
        args.append(tid)
    sql += " ORDER BY s.id"
    if limit and int(limit) > 0:
        sql += " LIMIT ?"
        args.append(int(limit))
    try:
        rows = await store._fetchall(sql, tuple(args))
    except Exception:                                            # noqa: BLE001
        return []
    out = []
    for row in rows or []:
        item = dict(row)
        item["complete"] = bool(item.get("complete", 1))
        out.append(item)
    return out


async def snapshot_digests(store: Any, task_id: str = "") -> list[str]:
    """Sorted distinct snapshot digests (mapping-level) for a task/all."""
    if not await ensure_tables(store):
        return []
    tid = str(task_id or "").strip()
    sql = f"SELECT DISTINCT digest FROM {MAP_TABLE}"
    args: tuple[Any, ...] = ()
    if tid:
        sql += " WHERE task_id=?"
        args = (tid,)
    try:
        rows = await store._fetchall(sql + " ORDER BY digest", args)
    except Exception:                                            # noqa: BLE001
        return []
    return [str(r["digest"] or "") for r in rows or [] if str(r["digest"] or "")]


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #
async def verify_snapshot(store: Any, *, digest: str = "", exchange_id: int = 0,
                          task_id: str = "") -> dict[str, Any]:
    """Recompute a snapshot digest from stored fields.  Fail-closed."""
    snap = await get_snapshot(store, exchange_id=exchange_id, digest=digest,
                              task_id=task_id, include_bodies=True)
    if snap is None:
        return {"ok": False, "errors": ["snapshot not found"], "digest": str(digest or ""),
                "computed_digest": "", "complete": False}
    errors: list[str] = []
    computed = payload_digest(canonical_payload(
        method=snap.get("method"), url=snap.get("url"), status=snap.get("status"),
        req_headers=snap.get("req_headers"), resp_headers=snap.get("resp_headers"),
        req_body=snap.get("req_body"), resp_body=snap.get("resp_body")))
    stored = str(snap.get("digest") or "")
    if computed != stored:
        errors.append("snapshot digest mismatch: stored content was changed")
    if not bool(snap.get("complete", 1)):
        errors.append("snapshot is marked incomplete/truncated")
    if int(snap.get("req_len") or 0) != len(_as_text(snap.get("req_body"))):
        errors.append("request body length does not match snapshot metadata")
    if int(snap.get("resp_len") or 0) != len(_as_text(snap.get("resp_body"))):
        errors.append("response body length does not match snapshot metadata")
    return {"ok": not errors, "errors": errors, "digest": stored,
            "computed_digest": computed, "complete": bool(snap.get("complete", 1)),
            "exchange_id": int(snap.get("exchange_id") or 0),
            "task_id": str(snap.get("task_id") or ""),
            "bytes": len(_as_text(snap.get("req_body"))) + len(_as_text(snap.get("resp_body")))}


def _coerce_refs(exchange_ids: Any) -> list[int]:
    out: list[int] = []
    if exchange_ids is None:
        return out
    if isinstance(exchange_ids, (str, bytes)):
        raw = exchange_ids.decode("utf-8", "replace") if isinstance(exchange_ids, bytes) \
            else exchange_ids
        import re
        tokens = re.findall(r"\d+", raw)
    elif isinstance(exchange_ids, Mapping):
        tokens = _coerce_refs(exchange_ids.get("traffic_refs") or exchange_ids.get("exchange_ids"))
        return tokens
    elif isinstance(exchange_ids, Iterable):
        tokens = list(exchange_ids)
    else:
        tokens = [exchange_ids]
    for token in tokens:
        try:
            num = int(token)
        except (TypeError, ValueError):
            import re
            m = re.search(r"\d+", str(token))
            num = int(m.group(0)) if m else 0
        if num > 0 and num not in out:
            out.append(num)
    return out


def _quote_lines(quotes: Any) -> list[str]:
    if quotes is None:
        return []
    if isinstance(quotes, str):
        raw = quotes.replace("\r\n", "\n").splitlines()
    elif isinstance(quotes, Iterable):
        raw = [str(q) for q in quotes]
    else:
        raw = [str(quotes)]
    out: list[str] = []
    for line in raw:
        text = str(line).strip()
        if len(text) >= 4 and text not in out:
            out.append(text)
    return out


#: Public aliases for callers that build gate helpers on top of snapshots.
coerce_exchange_ids = _coerce_refs
quote_lines = _quote_lines


async def verify_refs(store: Any, task_id: str, exchange_ids: Any, *,
                      require_snapshot: bool = True, require_complete: bool = True,
                      quotes: Any = None, require_quotes: bool = False) -> dict[str, Any]:
    """Verify that finding/proof exchange refs have intact, complete snapshots.

    When ``require_snapshot`` is false a live ``exchanges`` row is accepted as a
    fallback (legacy behaviour).  When true (the strict gate) a missing or
    mismatched snapshot, an incomplete snapshot, or a shifted mapping is an error.
    Quotes, if ``require_quotes`` is set, must appear verbatim in at least one
    frozen request/response body.
    """
    tid = str(task_id or "").strip()
    ids = _coerce_refs(exchange_ids)
    errors: list[str] = []
    missing: list[int] = []
    digests: list[str] = []
    if not ids:
        if require_snapshot:
            errors.append("no exchange refs to verify")
        return {"ok": not errors, "task_id": tid, "refs": [], "digests": [],
                "missing": [], "errors": errors, "quotes_checked": 0,
                "quotes_missing": [], "checked": 0}
    corpus_parts: list[str] = []
    await ensure_tables(store)
    for eid in ids:
        snap = await get_snapshot(store, exchange_id=eid, task_id=tid, include_bodies=True)
        if snap is None:
            if require_snapshot:
                missing.append(eid)
                errors.append(f"exchange:{eid}: snapshot missing")
                continue
            # Legacy fallback: live row.
            try:
                row = await store._fetchone(
                    "SELECT id,task_id,method,url,status,req_body,resp_body,"
                    "req_headers,resp_headers FROM exchanges"
                    " WHERE id=? AND task_id=?", (eid, tid))
            except Exception:                                    # noqa: BLE001
                row = None
            if row is None:
                missing.append(eid)
                errors.append(f"exchange:{eid}: live exchange missing")
                continue
            corpus_parts.extend([_as_text(row["req_body"]), _as_text(row["resp_body"]),
                                 _as_text(row["req_headers"]), _as_text(row["resp_headers"])])
            continue
        dg = str(snap.get("digest") or "")
        computed = payload_digest(canonical_payload(
            method=snap.get("method"), url=snap.get("url"), status=snap.get("status"),
            req_headers=snap.get("req_headers"), resp_headers=snap.get("resp_headers"),
            req_body=snap.get("req_body"), resp_body=snap.get("resp_body")))
        if computed != dg:
            errors.append(f"exchange:{eid}: snapshot digest mismatch")
            continue
        if int(snap.get("req_len") or 0) != len(_as_text(snap.get("req_body"))) \
                or int(snap.get("resp_len") or 0) != len(_as_text(snap.get("resp_body"))):
            errors.append(f"exchange:{eid}: snapshot length mismatch")
            continue
        if require_complete and not bool(snap.get("complete", 1)):
            errors.append(f"exchange:{eid}: snapshot is incomplete/truncated")
            continue
        digests.append(dg)
        corpus_parts.extend([_as_text(snap.get("req_body")), _as_text(snap.get("resp_body")),
                             _as_text(snap.get("req_headers")),
                             _as_text(snap.get("resp_headers"))])
    quotes_missing: list[str] = []
    quote_list = _quote_lines(quotes)
    if require_quotes:
        corpus = "\n".join(p for p in corpus_parts if p)
        quotes_missing = [q for q in quote_list if q not in corpus]
        for q in quotes_missing[:8]:
            errors.append(f"quote not found in frozen snapshot: {q[:80]!r}")
    return {"ok": not errors, "task_id": tid, "refs": ids, "digests": digests,
            "missing": missing, "errors": errors[:20],
            "quotes_checked": len(quote_list) if require_quotes else 0,
            "quotes_missing": quotes_missing[:20], "checked": len(ids)}


# --------------------------------------------------------------------------- #
# Stats / backfill
# --------------------------------------------------------------------------- #
async def stats(store: Any, task_id: str = "") -> dict[str, Any]:
    """Read-only snapshot statistics for a task (or whole DB)."""
    out: dict[str, Any] = {
        "schema": SCHEMA, "available": False, "blobs": 0, "mappings": 0,
        "complete": 0, "incomplete": 0, "digests": 0,
        "req_bytes": 0, "resp_bytes": 0, "total_bytes": 0,
        "missing_blobs": 0, "exchanges": None,
    }
    if not await ensure_tables(store):
        return out
    tid = str(task_id or "").strip()
    try:
        out["available"] = True
        if tid:
            r = await store._fetchone(
                f"SELECT COUNT(*) n, SUM(CASE WHEN b.complete=1 THEN 1 ELSE 0 END) ok,"
                f" SUM(CASE WHEN b.complete=0 THEN 1 ELSE 0 END) bad,"
                f" COALESCE(SUM(b.req_len),0) rq, COALESCE(SUM(b.resp_len),0) rs,"
                f" COUNT(DISTINCT s.digest) dg,"
                f" SUM(CASE WHEN b.digest IS NULL THEN 1 ELSE 0 END) miss"
                f" FROM {MAP_TABLE} s LEFT JOIN {BLOBS_TABLE} b ON b.digest=s.digest"
                " WHERE s.task_id=?", (tid,))
            row = dict(r or {})
            out["mappings"] = int(row.get("n") or 0)
            out["complete"] = int(row.get("ok") or 0)
            out["incomplete"] = int(row.get("bad") or 0)
            out["digests"] = int(row.get("dg") or 0)
            out["req_bytes"] = int(row.get("rq") or 0)
            out["resp_bytes"] = int(row.get("rs") or 0)
            out["missing_blobs"] = int(row.get("miss") or 0)
            try:
                ex = await store._fetchone("SELECT COUNT(*) n FROM exchanges WHERE task_id=?", (tid,))
                out["exchanges"] = int((ex or {"n": 0})["n"] or 0)
            except Exception:                                    # noqa: BLE001
                pass
        else:
            b = await store._fetchone(
                f"SELECT COUNT(*) n, SUM(CASE WHEN complete=1 THEN 1 ELSE 0 END) ok,"
                f" SUM(CASE WHEN complete=0 THEN 1 ELSE 0 END) bad,"
                f" COALESCE(SUM(req_len),0) rq, COALESCE(SUM(resp_len),0) rs"
                f" FROM {BLOBS_TABLE}")
            row = dict(b or {})
            out["blobs"] = int(row.get("n") or 0)
            out["complete"] = int(row.get("ok") or 0)
            out["incomplete"] = int(row.get("bad") or 0)
            out["req_bytes"] = int(row.get("rq") or 0)
            out["resp_bytes"] = int(row.get("rs") or 0)
            m = await store._fetchone(f"SELECT COUNT(*) n FROM {MAP_TABLE}")
            out["mappings"] = int((m or {"n": 0})["n"] or 0)
            out["digests"] = out["blobs"]
        out["total_bytes"] = out["req_bytes"] + out["resp_bytes"]
    except Exception as exc:                                     # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"[:200]
    return out


async def integrity_report(store: Any, task_id: str = "") -> dict[str, Any]:
    """Alias for :func:`stats` (audit-friendly name)."""
    return await stats(store, task_id)


async def backfill(store: Any, task_id: str = "", *, limit: int = 2000,
                   dry_run: bool = False) -> dict[str, Any]:
    """Create snapshots for existing exchanges that have none yet.

    Truncated source rows are skipped (fail-closed) and reported, never frozen
    as if they were complete.  Idempotent: existing mappings are left untouched.
    """
    await ensure_tables(store)
    tid = str(task_id or "").strip()
    sql = (
        "SELECT e.* FROM exchanges e LEFT JOIN evidence_snapshots s"
        " ON s.exchange_id=e.id AND s.task_id=e.task_id WHERE s.id IS NULL"
    )
    args: list[Any] = []
    if tid:
        sql += " AND e.task_id=?"
        args.append(tid)
    sql += " ORDER BY e.id LIMIT ?"
    args.append(max(1, int(limit or 2000)))
    try:
        rows = await store._fetchall(sql, tuple(args))
    except Exception as exc:                                     # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:200],
                "captured": 0, "skipped_truncated": [], "failed": [], "dry_run": bool(dry_run)}
    out: dict[str, Any] = {"ok": True, "captured": 0, "skipped_truncated": [],
                           "skipped_missing": [], "failed": [], "dry_run": bool(dry_run),
                           "candidates": len(rows or [])}
    for row in rows or []:
        d = dict(row)
        eid = _as_int(d.get("id"))
        row_tid = str(d.get("task_id") or tid or "")
        if is_truncated_row(d):
            out["skipped_truncated"].append(eid)
            continue
        if dry_run:
            out["captured"] += 1
            continue
        res = await capture_from_row(store, row_tid, d, allow_incomplete=False)
        if res.get("ok"):
            if res.get("created"):
                out["captured"] += 1
        else:
            out["failed"].append({"exchange_id": eid, "error": res.get("error", "")})
    if out["skipped_truncated"]:
        out["ok"] = False
    return out
