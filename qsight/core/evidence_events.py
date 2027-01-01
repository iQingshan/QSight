"""Append-only evidence/claim events with planner/audit projections (docs/357 P2).

The article behind ``docs/357`` suggests event sourcing + CQRS as a direction,
while explicitly warning that a full rewrite is not worth it.  This module is
the minimal, incremental version: a small append-only event stream stored in
the existing ``settings`` table, plus two **derived** read models:

``planner_view``
    Compact current state for planning: active/running intents, recently
    completed intents, active/invalidated evidence, claim support/contradiction
    state (conflicts and claims that need re-checking because their supporting
    evidence was invalidated), and the current oracle status.

``audit_view``
    Ordered, read-only history with per-kind counts, sequence gaps and a
    SHA-256 hash chain (so silent edits/truncations are detectable).

Event kinds (strict; an unknown kind raises ``ValueError`` rather than being
dropped silently)::

    intent_created / intent_claimed / intent_completed
    evidence_added / evidence_invalidated
    claim_supported / claim_contradicted
    oracle_changed

Storage (docs/359 storage fix)
------------------------------
The authoritative stream, projections and head now live in dedicated SQLite
tables (``evidence_events`` / ``evidence_event_archive`` /
``evidence_event_heads`` / ``evidence_event_projections`` /
``evidence_event_planner_buffers``, see
``qsight.core.evidence_event_store``).  The historical settings keys are kept
as **lightweight metadata only** (head / projection summaries); they never
carry the event list or the full audit history again::

    task.evidence_events.<task_id>                 # lightweight stream head
    task.evidence_events.<task_id>.planner_view    # planner projection metadata
    task.evidence_events.<task_id>.audit_view      # audit projection metadata

Legacy databases whose settings still contain the old large JSON payload are
migrated lazily (and eagerly at ``Store.init`` via
``migrate_from_settings``): the stream events are imported with their original
hash chain, old projections are rebuilt from the imported events, and the old
settings values are replaced with the lightweight metadata.  All public
functions remain compatible; on a non-SQL fake store they transparently fall
back to the old settings-JSON behaviour.

Retention is bounded: appends auto-rotate old rows into
``evidence_event_archive`` (audit history is kept, never deleted), and the
planner snapshot ring buffer is pruned.  ``rotate()`` / ``compact()`` and the
CLI ``python -m qsight.core.evidence_events`` expose these controls.

The stream is never rewritten in place: appends only add a new event carrying
the previous event's hash, and each event keeps its original payload.  The
views are pure projections of the stream; they are refreshed on append and
rebuilt automatically when their ``source_seq`` is stale.  Views are bounded
(planner view: a handful of items; audit view: last ``MAX_AUDIT_EVENTS``
events with the chain verified over the *whole* stream).

Public API
----------
``append_event(store, task_id, kind, payload, *, actor, ref, dedupe_key)``
    Append one validated event (also aliased as ``append`` / ``record``).
``intent_created`` / ``intent_claimed`` / ``intent_completed``
``evidence_added`` / ``evidence_invalidated``
``claim_supported`` / ``claim_contradicted`` / ``oracle_changed``
    Typed convenience wrappers around ``append_event``.
``list_events(store, task_id, *, kind="", limit=None, ascending=True)``
``get_stream(store, task_id)`` / ``is_empty(store, task_id)``
``fold_planner_view(events)`` / ``fold_audit_view(events)``
    Pure projections over an event list (no store, no I/O).
``planner_view(store, task_id)`` / ``audit_view(store, task_id)``
    Cached-or-rebuilt projections from the store.
``project(store, task_id)`` / ``projections(store, task_id)``
    Force-rebuild and persist both views.
``verify_chain(events)``
    Verify sequence order, ``prev_hash`` links and event hashes.
``render_planner_view(view, max_chars=...)`` / ``render_planner_hint(store, task_id, ...)``
    Bounded planner text block (empty when nothing has been recorded yet).
``sync_from_store(store, task_id)``
    Idempotent backfill: mirror current intents / facts / hypotheses / oracle
    failure state into the stream (dedupe-keyed, so repeated calls are no-ops).
``migrate_from_settings(store, task_id=None)``
    One-shot / idempotent migration of legacy settings JSON into the tables.
``rotate(store, task_id=None, keep_hot=...)`` / ``compact(...)``
    Archive old hot events (keeping audit complete) and prune old planner buffers.
``storage_stats(store, task_id=None)``
    Read-only storage diagnostics (counts, bytes, legacy detection).

Every read/projection helper is failure-tolerant: a missing/odd setting or a
broken stream degrades to an empty projection rather than raising.  Writes are
serialised per ``(store, task_id)`` with an ``asyncio.Lock``.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as _dt
import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from qsight.core import state_keys as _sk
from qsight.core import evidence_event_store as _evs

__all__ = [
    "SCHEMA_VERSION",
    "GENESIS_HASH",
    "EVENT_KINDS",
    "KNOWN_KINDS",
    "INTENT_EVENTS",
    "EVIDENCE_EVENTS",
    "CLAIM_EVENTS",
    "ORACLE_EVENTS",
    "MAX_AUDIT_EVENTS",
    "stream_key",
    "planner_view_key",
    "audit_view_key",
    "append_event",
    "append",
    "record",
    "append_many",
    "list_events",
    "get_stream",
    "is_empty",
    "intent_created",
    "intent_claimed",
    "intent_completed",
    "evidence_added",
    "evidence_invalidated",
    "claim_supported",
    "claim_contradicted",
    "oracle_changed",
    "fold_planner_view",
    "fold_audit_view",
    "verify_chain",
    "planner_view",
    "audit_view",
    "ensure_stream",
    "project",
    "projections",
    "render_planner_view",
    "render_planner_hint",
    "sync_from_store",
    "migrate_from_settings",
    "migrate_legacy_settings",
    "migrate_settings",
    "rotate",
    "rotate_events",
    "archive_old_events",
    "compact",
    "compact_events",
    "compact_and_rotate",
    "rotate_stream",
    "storage_stats",
    "planner_view_meta",
    "audit_view_meta",
    "stream_head_meta",
    "DEFAULT_HOT_LIMIT",
    "DEFAULT_KEEP_HOT",
    "DEFAULT_PLANNER_BUFFERS",
]

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64

EVENT_KINDS: tuple[str, ...] = (
    "intent_created", "intent_claimed", "intent_completed",
    "evidence_added", "evidence_invalidated",
    "claim_supported", "claim_contradicted",
    "oracle_changed",
    "world_state_set", "world_state_invalidated",
    "world_state_evidence",
    "question_resolved", "question_reopened",
)
KNOWN_KINDS: frozenset[str] = frozenset(EVENT_KINDS)
INTENT_EVENTS: frozenset[str] = frozenset({"intent_created", "intent_claimed", "intent_completed"})
EVIDENCE_EVENTS: frozenset[str] = frozenset({"evidence_added", "evidence_invalidated"})
CLAIM_EVENTS: frozenset[str] = frozenset({"claim_supported", "claim_contradicted"})
ORACLE_EVENTS: frozenset[str] = frozenset({"oracle_changed"})

#: Bounds for the derived views (the stream itself is never truncated).
MAX_AUDIT_EVENTS = 500
MAX_PLANNER_INTENTS = 20
MAX_PLANNER_EVIDENCE = 20
MAX_PLANNER_CLAIMS = 30
MAX_PLANNER_RECENT = 8

#: docs/359 storage retention defaults (overridable via ``Settings``).
DEFAULT_HOT_LIMIT = _evs.DEFAULT_HOT_LIMIT
DEFAULT_KEEP_HOT = _evs.DEFAULT_KEEP_HOT
DEFAULT_PLANNER_BUFFERS = _evs.DEFAULT_PLANNER_BUFFERS

_ACTIVE_INTENT_STATES = frozenset({"open", "running", "claimed", "pending", "new", ""})
_TERMINAL_INTENT_STATES = frozenset({
    "done", "completed", "complete", "success", "succeeded", "finished",
    "failed", "failure", "error", "timeout", "expired", "cancelled", "canceled",
})


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------- #
# settings keys + per-task lock
# --------------------------------------------------------------------------- #
def stream_key(task_id: Any) -> str:
    return _sk.task_key("evidence_events", str(task_id or "").strip())


def planner_view_key(task_id: Any) -> str:
    return _sk.task_key("evidence_events_planner_view", str(task_id or "").strip())


def audit_view_key(task_id: Any) -> str:
    return _sk.task_key("evidence_events_audit_view", str(task_id or "").strip())


def planner_view_alias_key(task_id: Any) -> str:
    """docs/359 top-level alias key (same lightweight metadata as ``.planner_view``)."""
    return _sk.task_key("evidence_events_planner_view_alias", str(task_id or "").strip())


def _retention(store: Any) -> tuple[int, int, int]:
    """Return ``(hot_limit, keep_hot, planner_buffers)`` from Settings or defaults."""
    st = getattr(store, "settings", None)

    def _get(name: str, default: int) -> int:
        raw = getattr(st, name, None) if st is not None else None
        try:
            return max(0, int(raw)) if raw is not None else max(0, int(default))
        except Exception:                                        # noqa: BLE001
            return max(0, int(default))

    return (
        _get("evidence_events_hot_limit", DEFAULT_HOT_LIMIT),
        _get("evidence_events_keep_hot", DEFAULT_KEEP_HOT),
        _get("evidence_events_planner_buffers", DEFAULT_PLANNER_BUFFERS),
    )


_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}


def _lock_for(store: Any, task_id: str) -> asyncio.Lock:
    key = (id(store), str(task_id or ""))
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


# --------------------------------------------------------------------------- #
# tolerant helpers
# --------------------------------------------------------------------------- #
def _loads(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        with contextlib.suppress(Exception):
            raw = raw.decode("utf-8", "ignore")
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            return json.loads(raw)
    return default


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return {str(k): v for k, v in value.items()}
    loaded = _loads(value, None)
    return dict(loaded) if isinstance(loaded, Mapping) else {}


def _seq(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, Mapping)):
        return [value]
    if isinstance(value, Iterable):
        with contextlib.suppress(Exception):
            return list(value)
    return []


def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        out = float(value)
    except Exception:                                            # noqa: BLE001
        return None
    return out if out == out and abs(out) != float("inf") else None


def _int(value: Any, default: int = 0) -> int:
    got = _num(value)
    return int(got) if got is not None else default


def _id_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _clip(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _clean_payload(payload: Any) -> dict[str, Any]:
    """JSON-safe payload copy; empty strings / ``None`` are dropped."""
    raw: dict[str, Any] = {}
    if isinstance(payload, Mapping):
        raw = {str(k): v for k, v in payload.items()}
    elif payload not in (None, ""):
        raw = {"text": str(payload)}
    try:
        clean = json.loads(json.dumps(raw, ensure_ascii=False, default=str))
    except Exception:                                            # noqa: BLE001
        clean = {"text": str(raw)}
    return {k: v for k, v in clean.items() if v is not None and v != "" and v != [] and v != ()}


# --------------------------------------------------------------------------- #
# stream persistence + hash chain
# --------------------------------------------------------------------------- #
def _empty_stream(task_id: str = "") -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "seq": 0,
        "event_count": 0,
        "updated_at": "",
        "events": [],
    }


def _coerce_event(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    ev = dict(raw)
    ev["seq"] = _int(ev.get("seq"))
    ev["id"] = str(ev.get("id") or "")
    ev["kind"] = str(ev.get("kind") or "")
    ev["ts"] = str(ev.get("ts") or "")
    ev["actor"] = str(ev.get("actor") or "system")
    ev["ref"] = str(ev.get("ref") or "")
    ev["payload"] = _clean_payload(ev.get("payload"))
    ev["dedupe_key"] = str(ev.get("dedupe_key") or "")
    ev["prev_hash"] = str(ev.get("prev_hash") or "")
    ev["hash"] = str(ev.get("hash") or "")
    return ev


def _coerce_stream(raw: Any, task_id: str = "") -> dict[str, Any]:
    data: Any = raw
    if isinstance(data, str):
        data = _loads(data, None)
    events: list[dict[str, Any]] = []
    seq = 0
    updated_at = ""
    if isinstance(data, Mapping):
        for item in _seq(data.get("events")):
            ev = _coerce_event(item)
            if ev is not None:
                events.append(ev)
        seq = _int(data.get("seq"))
        updated_at = str(data.get("updated_at") or "")
    elif isinstance(data, list):
        for item in data:
            ev = _coerce_event(item)
            if ev is not None:
                events.append(ev)
    events.sort(key=lambda e: e.get("seq") or 0)
    seq = max([seq, len(events), *(e.get("seq") or 0 for e in events)])
    if not updated_at and events:
        updated_at = events[-1].get("ts") or ""
    return {
        "schema": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "seq": seq,
        "event_count": len(events),
        "updated_at": updated_at,
        "events": events,
    }


async def _load_stream_legacy(store: Any, task_id: str) -> dict[str, Any]:
    """Old settings-JSON reader (kept for non-SQL/fake stores and migration)."""
    raw: Any = None
    try:
        raw = await store.get_setting(stream_key(task_id), None)
    except Exception:                                            # noqa: BLE001
        raw = None
    return _coerce_stream(raw, task_id)


def _event_from_row(row: Any) -> dict[str, Any] | None:
    """Rebuild a full event dict from a storage row (``body`` is authoritative)."""
    d = dict(row) if isinstance(row, Mapping) else {}
    raw = _loads(d.get("body"), None)
    if not isinstance(raw, Mapping):
        raw = {k: d.get(k) for k in (
            "seq", "id", "kind", "ts", "actor", "ref", "payload", "dedupe_key",
            "prev_hash", "hash") if k in d}
        if isinstance(raw.get("payload"), str):
            raw["payload"] = _loads(raw.get("payload"), {})
    if isinstance(raw.get("payload"), str):
        raw["payload"] = _loads(raw.get("payload"), {})
    return _coerce_event(raw)


def _stream_from_head(head: Mapping[str, Any] | None, events: list[dict[str, Any]],
                      task_id: str) -> dict[str, Any]:
    h = head if isinstance(head, Mapping) else {}
    evs = sorted((dict(e) for e in events), key=lambda e: _int(e.get("seq")))
    seq = max([_int(h.get("seq")), len(evs), *(e.get("seq") or 0 for e in evs)])
    last = evs[-1] if evs else {}
    first = evs[0] if evs else {}
    return {
        "schema": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "seq": seq,
        "event_count": len(evs),
        "updated_at": str(h.get("updated_at") or last.get("ts") or ""),
        "events": evs,
        "storage": "sqlite",
        "head_hash": str(h.get("head_hash") or last.get("hash") or GENESIS_HASH),
        "first_seq": _int(h.get("first_seq")) or _int(first.get("seq")),
        "last_seq": _int(h.get("last_seq")) or _int(last.get("seq")),
        "archived_count": _int(h.get("archived_count")),
        "archived_through_seq": _int(h.get("archived_through_seq")),
        "migrated_from_settings": bool(h.get("migrated_from_settings")),
        "migrated_at": str(h.get("migrated_at") or ""),
        "compacted_at": str(h.get("compacted_at") or ""),
    }


def _is_head_meta_doc(doc: Any) -> bool:
    """True for the new lightweight settings document (never contains ``events``)."""
    return (
        isinstance(doc, Mapping)
        and "events" not in doc
        and str(doc.get("storage") or "").startswith("sqlite")
    )


async def _load_stream_sql(store: Any, task_id: str) -> dict[str, Any]:
    head = await _evs.head(store, task_id)
    rows = await _evs.event_rows(store, task_id)
    events: list[dict[str, Any]] = []
    for row in rows:
        ev = _event_from_row(row)
        if ev is not None:
            events.append(ev)
    return _stream_from_head(head, events, task_id)


_MIGRATING: set[tuple[int, str]] = set()


async def _ensure_task_migrated(store: Any, task_id: str) -> None:
    """Lazily import a task's legacy settings JSON when the tables are empty."""
    if not _evs.sql_available(store):
        return
    key = (id(store), str(task_id or ""))
    if key in _MIGRATING:
        return
    head = await _evs.head(store, task_id)
    raw: Any = None
    with contextlib.suppress(Exception):
        raw = await store.get_setting(stream_key(task_id), None)
    if raw is None:
        # A head row exists only after a write/migration; nothing to import.
        return
    if _is_head_meta_doc(raw) and head is not None:
        return
    if head is not None and _int(head.get("seq")) > 0 and _is_head_meta_doc(raw):
        return
    if head is not None and _int(head.get("seq")) > 0:
        # Events already exist in SQL but settings are still old: only rewrite
        # the metadata (migration is idempotent and keeps existing rows).
        pass
    _MIGRATING.add(key)
    try:
        await migrate_from_settings(store, task_id)
    finally:
        _MIGRATING.discard(key)


async def _load_stream(store: Any, task_id: str) -> dict[str, Any]:
    """Load the full logical stream (hot + archive) for a task."""
    if _evs.sql_available(store):
        await _ensure_task_migrated(store, task_id)
        return await _load_stream_sql(store, task_id)
    return await _load_stream_legacy(store, task_id)


def _canonical_event(event: Mapping[str, Any]) -> str:
    body = {k: v for k, v in event.items() if k != "hash"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _hash_event(event: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_event(event).encode("utf-8")).hexdigest()


def verify_chain(events: Iterable[Mapping[str, Any]] | None) -> dict[str, Any]:
    """Verify sequence order, ``prev_hash`` links and per-event hashes."""
    evs = [e for e in _seq(events) if isinstance(e, Mapping)]
    errors: list[str] = []
    prev = GENESIS_HASH
    last_seq = 0
    for idx, ev in enumerate(evs):
        seq = _int(ev.get("seq"))
        if seq <= last_seq:
            errors.append(f"index {idx}: seq {seq} 未严格递增")
        if str(ev.get("prev_hash") or "") != prev:
            errors.append(f"seq {seq}: prev_hash 不匹配（前序事件被改写或缺失）")
        if not str(ev.get("hash") or ""):
            errors.append(f"seq {seq}: 缺少 hash")
        elif str(ev.get("hash")) != _hash_event(ev):
            errors.append(f"seq {seq}: hash 不匹配（事件内容被改写）")
        prev = str(ev.get("hash") or "")
        last_seq = max(last_seq, seq)
    return {
        "ok": not errors,
        "checked": len(evs),
        "errors": errors[:20],
        "head": prev if evs else GENESIS_HASH,
        "first_seq": _int(evs[0].get("seq")) if evs else 0,
        "last_seq": last_seq,
    }


def _append_locked(stream: dict[str, Any], task_id: str, kind: str, payload: Any, *,
                   actor: str = "system", ref: str = "", dedupe_key: str = "",
                   ts: str | None = None) -> dict[str, Any] | None:
    """Append to an in-memory stream (caller holds the lock); ``None`` if deduped."""
    events: list[dict[str, Any]] = stream["events"]
    dkey = str(dedupe_key or "").strip()
    if dkey:
        for ev in events:
            if str(ev.get("dedupe_key") or "") == dkey:
                return None
    seq = max(_int(stream.get("seq")), len(events), *(e.get("seq") or 0 for e in events)) + 1
    prev = str(events[-1].get("hash") or "") if events else GENESIS_HASH
    event: dict[str, Any] = {
        "seq": seq,
        "id": f"{task_id}:{seq:06d}",
        "kind": kind,
        "ts": str(ts or _now_iso()),
        "actor": str(actor or "system"),
        "ref": str(ref or ""),
        "payload": _clean_payload(payload),
        "dedupe_key": dkey,
        "prev_hash": prev,
    }
    event["hash"] = _hash_event(event)
    events.append(event)
    stream["seq"] = seq
    stream["event_count"] = len(events)
    stream["updated_at"] = event["ts"]
    return event


def stream_head_meta(stream: Mapping[str, Any] | None, task_id: Any = "") -> dict[str, Any]:
    """Build the lightweight stream head mirrored into the old settings key.

    Contains counters / chain head / archive watermarks only -- never the
    ``events`` list (docs/359: settings must stay lightweight).
    """
    s = stream if isinstance(stream, Mapping) else {}
    events = s.get("events") if isinstance(s.get("events"), list) else []
    seq = _int(s.get("seq"))
    count = _int(s.get("event_count"))
    if not count:
        count = len(events)
    first_seq = _int(s.get("first_seq"))
    last_seq = _int(s.get("last_seq"))
    if not first_seq and events:
        first_seq = min(_int(e.get("seq")) for e in events)
    if not last_seq:
        last_seq = seq or max((_int(e.get("seq")) for e in events), default=0)
    head_hash = str(s.get("head_hash") or "")
    if not head_hash:
        head_hash = str(events[-1].get("hash") or "") if events else GENESIS_HASH
    meta: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "task_id": str(task_id or s.get("task_id") or ""),
        "seq": seq,
        "event_count": count,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "updated_at": str(s.get("updated_at") or ""),
        "head_hash": head_hash or GENESIS_HASH,
        "archived_count": _int(s.get("archived_count")),
        "archived_through_seq": _int(s.get("archived_through_seq")),
        "storage": "sqlite:evidence_events",
    }
    if s.get("migrated_from_settings"):
        meta["migrated_from_settings"] = True
        meta["migrated_at"] = str(s.get("migrated_at") or "")
    return meta


def planner_view_meta(view: Mapping[str, Any] | None) -> dict[str, Any]:
    """Compact planner projection metadata for the settings mirror.

    Keeps counters, headline, oracle state and bounded conflict/needs-recheck
    id lists so existing diagnostic readers work; drops the item arrays and the
    "recent" buffer (the full view lives in ``evidence_event_projections``).
    """
    v = view if isinstance(view, Mapping) else {}
    ints = v.get("intents") if isinstance(v.get("intents"), Mapping) else {}
    evs = v.get("evidence") if isinstance(v.get("evidence"), Mapping) else {}
    claims = v.get("claims") if isinstance(v.get("claims"), Mapping) else {}
    oracle = v.get("oracle") if isinstance(v.get("oracle"), Mapping) else {}
    counts = v.get("counts") if isinstance(v.get("counts"), Mapping) else {}
    oracle_meta = {k: oracle.get(k) for k in
                   ("state", "stable", "kind", "reason", "seq", "changes")
                   if oracle.get(k) not in (None, "")}
    return {
        "schema": _int(v.get("schema")) or SCHEMA_VERSION,
        "view": "planner_view",
        "task_id": str(v.get("task_id") or ""),
        "source_seq": _int(v.get("source_seq")),
        "generated_at": str(v.get("generated_at") or ""),
        "event_count": _int(v.get("event_count")),
        "headline": str(v.get("headline") or ""),
        "intents": {
            "counts": dict(ints.get("counts") or {}),
            "active_count": len(_seq(ints.get("active"))),
            "recent_completed_count": len(_seq(ints.get("recent_completed"))),
        },
        "evidence": {
            "counts": dict(evs.get("counts") or {}),
            "active_count": len(_seq(evs.get("active"))),
            "invalidated_count": len(_seq(evs.get("invalidated"))),
        },
        "claims": {
            "counts": dict(claims.get("counts") or {}),
            "conflicts": [str(x) for x in _seq(claims.get("conflicts"))][:10],
            "needs_recheck": [str(x) for x in _seq(claims.get("needs_recheck"))][:10],
        },
        "oracle": oracle_meta,
        "counts": {"by_kind": dict(counts.get("by_kind") or {}),
                   "event_count": _int(counts.get("event_count"))},
        "storage": "sqlite:evidence_event_projections",
    }


def audit_view_meta(view: Mapping[str, Any] | None) -> dict[str, Any]:
    """Compact audit projection metadata for the settings mirror."""
    v = view if isinstance(view, Mapping) else {}
    events = v.get("events") if isinstance(v.get("events"), list) else []
    chain = v.get("chain") if isinstance(v.get("chain"), Mapping) else {}
    gaps = [x for x in _seq(v.get("gaps"))][:50]
    return {
        "schema": _int(v.get("schema")) or SCHEMA_VERSION,
        "view": "audit_view",
        "task_id": str(v.get("task_id") or ""),
        "source_seq": _int(v.get("source_seq")),
        "generated_at": str(v.get("generated_at") or ""),
        "append_only": True,
        "total": _int(v.get("total")) or len(events),
        "events_count": len(events),
        "by_kind": dict(v.get("by_kind") or {}),
        "by_actor": dict(v.get("by_actor") or {}),
        "first_seq": _int(v.get("first_seq")),
        "last_seq": _int(v.get("last_seq")),
        "first_ts": str(v.get("first_ts") or ""),
        "last_ts": str(v.get("last_ts") or ""),
        "gaps": gaps,
        "gaps_count": len(_seq(v.get("gaps"))),
        "chain": dict(chain),
        "truncated": bool(v.get("truncated")),
        "storage": "sqlite:evidence_event_projections",
    }


async def _mirror_settings_meta(store: Any, task_id: str, stream: Mapping[str, Any], *,
                                planner: Mapping[str, Any] | None = None,
                                audit: Mapping[str, Any] | None = None) -> None:
    """Write the four lightweight evidence settings documents (best-effort)."""
    tid = str(task_id)
    with contextlib.suppress(Exception):
        await store.set_setting(stream_key(tid), stream_head_meta(stream, tid))
    if planner is not None:
        meta = planner_view_meta(planner)
        with contextlib.suppress(Exception):
            await store.set_setting(planner_view_key(tid), dict(meta))
            await store.set_setting(planner_view_alias_key(tid), dict(meta))
    if audit is not None:
        with contextlib.suppress(Exception):
            await store.set_setting(audit_view_key(tid), audit_view_meta(audit))


async def _persist_stream(store: Any, task_id: str, stream: dict[str, Any],
                          new_events: Iterable[Mapping[str, Any]] | None = None) -> dict[str, Any] | None:
    """Persist the stream: SQL tables when available, else legacy settings JSON.

    ``new_events`` is the list appended in this pass; when omitted the rows
    whose seq is not in the tables yet are derived from ``stream["events"]``.
    Returns the refreshed SQL head (or ``None`` for the legacy fallback).
    """
    tid = str(task_id)
    if not _evs.sql_available(store):
        await store.set_setting(stream_key(tid), dict(stream))
        return None
    evs: list[Mapping[str, Any]] | None = None
    if new_events is None:
        existing = {_int(r.get("seq")) for r in await _evs.event_rows(store, tid)}
        evs = [e for e in stream.get("events") or []
               if _int(e.get("seq")) not in existing]
    else:
        evs = list(new_events)
    hot_limit, keep_hot, _buffers = _retention(store)
    result = await _evs.append_events(
        store, tid, evs, hot_limit=hot_limit, keep_hot=keep_hot,
        updated_at=str(stream.get("updated_at") or ""))
    head = result.get("head") or {}
    if head:
        stream["seq"] = _int(head.get("seq"))
        stream["event_count"] = len(stream.get("events") or [])
        stream["updated_at"] = str(head.get("updated_at") or stream.get("updated_at") or "")
        stream["head_hash"] = str(head.get("head_hash") or "")
        stream["first_seq"] = _int(head.get("first_seq"))
        stream["last_seq"] = _int(head.get("last_seq"))
        stream["archived_count"] = _int(head.get("archived_count"))
        stream["archived_through_seq"] = _int(head.get("archived_through_seq"))
        stream["migrated_from_settings"] = bool(head.get("migrated_from_settings"))
        stream["migrated_at"] = str(head.get("migrated_at") or "")
        stream["compacted_at"] = str(head.get("compacted_at") or "")
    return head


async def append_event(store: Any, task_id: Any, kind: str, payload: Any = None, *,
                       actor: str = "system", ref: str = "",
                       dedupe_key: str = "", ts: str | None = None,
                       project: bool = True) -> dict[str, Any]:
    """Append one validated event to the task's append-only stream.

    ``dedupe_key`` makes retries idempotent (the existing event is returned and
    nothing is written).  ``project=False`` skips refreshing the derived views
    for callers that append many events in a burst.
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("evidence_events.append_event 需要 task_id")
    k = str(kind or "").strip()
    if k not in KNOWN_KINDS:
        raise ValueError(f"未注册的事件类型：{k}（可选：{', '.join(EVENT_KINDS)}）")
    dkey = str(dedupe_key or "").strip()
    async with _lock_for(store, tid):
        stream = await _load_stream(store, tid)
        if dkey:
            for ev in stream["events"]:
                if str(ev.get("dedupe_key") or "") == dkey:
                    return dict(ev)
        event = _append_locked(stream, tid, k, payload, actor=actor, ref=ref,
                               dedupe_key=dkey, ts=ts)
        assert event is not None
        await _persist_stream(store, tid, stream, new_events=[event])
        if project:
            with contextlib.suppress(Exception):
                await _write_views(store, tid, stream)
        else:
            with contextlib.suppress(Exception):
                await store.set_setting(stream_key(tid), stream_head_meta(stream, tid))
        return dict(event)


#: Short aliases.
append = append_event
record = append_event


async def append_many(store: Any, task_id: Any, records: Iterable[Mapping[str, Any]], *,
                      project: bool = True) -> list[dict[str, Any]]:
    """Append several ``{"kind", "payload", ...}`` records in one serialised pass."""
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("evidence_events.append_many 需要 task_id")
    items = [dict(r) for r in _seq(records) if isinstance(r, Mapping)]
    for item in items:
        if str(item.get("kind") or "").strip() not in KNOWN_KINDS:
            raise ValueError(f"未注册的事件类型：{item.get('kind')}（可选：{', '.join(EVENT_KINDS)}）")
    out: list[dict[str, Any]] = []
    async with _lock_for(store, tid):
        stream = await _load_stream(store, tid)
        for item in items:
            event = _append_locked(
                stream, tid, str(item.get("kind") or "").strip(), item.get("payload"),
                actor=str(item.get("actor") or "system"), ref=str(item.get("ref") or ""),
                dedupe_key=str(item.get("dedupe_key") or ""), ts=item.get("ts"))
            if event is not None:
                out.append(dict(event))
        await _persist_stream(store, tid, stream, new_events=out)
        if project:
            with contextlib.suppress(Exception):
                await _write_views(store, tid, stream)
        else:
            with contextlib.suppress(Exception):
                await store.set_setting(stream_key(tid), stream_head_meta(stream, tid))
    return out


async def list_events(store: Any, task_id: Any, *, kind: str = "",
                      limit: int | None = None, ascending: bool = True) -> list[dict[str, Any]]:
    """Read events from the append-only stream (newest bounded by ``limit``)."""
    tid = str(task_id or "").strip()
    if not tid:
        return []
    if _evs.sql_available(store):
        await _ensure_task_migrated(store, tid)
        rows = await _evs.event_rows(store, tid, kind=kind, limit=limit,
                                     ascending=ascending)
        out: list[dict[str, Any]] = []
        for row in rows:
            ev = _event_from_row(row)
            if ev is not None:
                out.append(ev)
        return out
    stream = await _load_stream(store, tid)
    evs = [dict(e) for e in stream["events"]]
    if kind:
        evs = [e for e in evs if e.get("kind") == kind]
    if limit is not None:
        try:
            cap = max(0, int(limit))
        except Exception:                                        # noqa: BLE001
            cap = 0
        if cap:
            evs = evs[-cap:] if ascending else evs[-cap:][::-1]
        else:
            evs = []
    elif not ascending:
        evs = evs[::-1]
    return evs


async def get_stream(store: Any, task_id: Any) -> dict[str, Any]:
    """Return a copy of the stream document (events + seq + metadata)."""
    tid = str(task_id or "").strip()
    if not tid:
        return _empty_stream("")
    stream = await _load_stream(store, tid)
    return {**stream, "events": [dict(e) for e in stream["events"]]}


async def is_empty(store: Any, task_id: Any) -> bool:
    tid = str(task_id or "").strip()
    if not tid:
        return True
    if _evs.sql_available(store):
        await _ensure_task_migrated(store, tid)
        head = await _evs.head(store, tid)
        if head is not None:
            return _int(head.get("event_count")) == 0
        rows = await _evs.event_rows(store, tid, limit=1)
        return not rows
    stream = await _load_stream(store, tid)
    return not stream["events"]


# --------------------------------------------------------------------------- #
# projection folds (pure)
# --------------------------------------------------------------------------- #
def _claim_rec(claims: dict[str, dict[str, Any]], order: list[str], cid: str) -> dict[str, Any]:
    rec = claims.get(cid)
    if rec is None:
        rec = {
            "claim_id": cid,
            "text": "",
            "support": 0,
            "contradict": 0,
            "state": "unknown",
            "confidence": None,
            "support_evidence": [],
            "contradict_evidence": [],
            "last_seq": 0,
            "last_ts": "",
            "needs_recheck": False,
            "invalidated_support": [],
        }
        claims[cid] = rec
        order.append(cid)
    return rec


def _refresh_claim(rec: dict[str, Any]) -> None:
    support, contradict = rec["support"], rec["contradict"]
    if support and contradict:
        rec["state"] = "conflicted"
    elif contradict:
        rec["state"] = "contradicted"
    elif support:
        rec["state"] = "supported"
    else:
        rec["state"] = "unknown"


def _event_brief(ev: Mapping[str, Any], summary_limit: int = 120) -> dict[str, Any]:
    kind = str(ev.get("kind") or "")
    payload = _mapping(ev.get("payload"))
    detail = ""
    if kind in INTENT_EVENTS:
        iid = _id_str(payload.get("intent_id") or payload.get("id"))
        text = payload.get("summary") or payload.get("text") or payload.get("action") or f"intent {iid}"
        detail = payload.get("result") or payload.get("worker") or ""
    elif kind in EVIDENCE_EVENTS:
        eid = _id_str(payload.get("evidence_id") or payload.get("fact_id") or payload.get("node_id"))
        text = payload.get("summary") or payload.get("text") or f"evidence {eid}"
        detail = payload.get("reason") or payload.get("state") or ""
    elif kind in CLAIM_EVENTS:
        cid = _id_str(payload.get("claim_id") or payload.get("hypothesis_id") or payload.get("id"))
        text = payload.get("claim") or payload.get("text") or payload.get("summary") or f"claim {cid}"
        detail = payload.get("reason") or ""
    else:
        old = payload.get("old") or payload.get("from") or "?"
        new = payload.get("new") or payload.get("to") or payload.get("state") or payload.get("status") or "?"
        text = f"oracle {old} → {new}"
        detail = payload.get("reason") or ""
    return {
        "seq": _int(ev.get("seq")),
        "kind": kind,
        "ts": str(ev.get("ts") or ""),
        "actor": str(ev.get("actor") or "system"),
        "summary": _clip(text, summary_limit),
        "detail": _clip(detail, 80),
        "ref": str(ev.get("ref") or ""),
    }


def fold_planner_view(events: Iterable[Mapping[str, Any]] | None, *, task_id: str = "",
                      source_seq: int | None = None, generated_at: str = "",
                      recent: int = MAX_PLANNER_RECENT) -> dict[str, Any]:
    """Fold the append-only event list into the compact planner read model."""
    evs = [e for e in _seq(events) if isinstance(e, Mapping)]
    evs.sort(key=lambda e: _int(e.get("seq")))

    intents: dict[str, dict[str, Any]] = {}
    intent_order: list[str] = []
    evidence: dict[str, dict[str, Any]] = {}
    evidence_order: list[str] = []
    invalidated_ids: set[str] = set()
    claims: dict[str, dict[str, Any]] = {}
    claim_order: list[str] = []
    oracle: dict[str, Any] = {"state": "", "stable": None, "kind": "", "reason": "",
                              "seq": 0, "at": "", "changes": 0, "history": []}
    by_kind: Counter[str] = Counter()
    recent_items: list[dict[str, Any]] = []

    for ev in evs:
        kind = str(ev.get("kind") or "")
        payload = _mapping(ev.get("payload"))
        seq = _int(ev.get("seq"))
        ts = str(ev.get("ts") or "")
        actor = str(ev.get("actor") or "system")
        by_kind[kind] += 1
        recent_items.append(_event_brief(ev))

        if kind in INTENT_EVENTS:
            iid = _id_str(payload.get("intent_id") or payload.get("id"))
            if not iid:
                continue
            rec = intents.get(iid)
            if rec is None:
                rec = {
                    "intent_id": iid, "summary": "", "state": "open", "worker": "",
                    "result": "", "technique": "", "goal_id": "", "hypothesis_id": "",
                    "created_seq": 0, "claimed_seq": 0, "completed_seq": 0,
                    "updated_seq": 0, "created_at": "", "updated_at": "",
                }
                intents[iid] = rec
                intent_order.append(iid)
            for src, dst in (("summary", "summary"), ("text", "summary"), ("action", "summary"),
                             ("technique", "technique"), ("goal_id", "goal_id"),
                             ("hypothesis_id", "hypothesis_id"), ("worker", "worker")):
                val = payload.get(src)
                if val not in (None, "") and (not rec.get(dst) or src in ("summary", "text", "action")):
                    rec[dst] = str(val)
            if kind == "intent_created":
                rec["state"] = str(payload.get("state") or "open").strip().lower() or "open"
                rec["created_seq"] = rec["created_seq"] or seq
                rec["created_at"] = rec["created_at"] or ts
                if payload.get("technique"):
                    rec["technique"] = str(payload.get("technique"))
            elif kind == "intent_claimed":
                rec["state"] = "running"
                rec["claimed_seq"] = seq
                if payload.get("worker"):
                    rec["worker"] = str(payload.get("worker"))
                elif actor:
                    rec["worker"] = rec["worker"] or actor
            elif kind == "intent_completed":
                raw_state = str(payload.get("state") or payload.get("outcome")
                                or payload.get("result_state") or "completed").strip().lower()
                if raw_state in ("done", "complete", "completed", "success", "succeeded",
                                 "finished", "ok"):
                    rec["state"] = "completed"
                elif raw_state in ("failed", "failure", "error", "timeout"):
                    rec["state"] = "failed"
                elif raw_state in ("cancelled", "canceled", "aborted", "stopped"):
                    rec["state"] = "cancelled"
                elif raw_state == "expired":
                    rec["state"] = "expired"
                elif raw_state == "blocked":
                    rec["state"] = "blocked"
                elif raw_state:
                    rec["state"] = raw_state
                rec["completed_seq"] = seq
                result = payload.get("result") or payload.get("detail") or payload.get("outcome") or ""
                rec["result"] = _clip(result, 300)
            rec["updated_seq"] = max(_int(rec.get("updated_seq")), seq)
            rec["updated_at"] = ts

        elif kind == "evidence_added":
            eid = _id_str(payload.get("evidence_id") or payload.get("fact_id")
                          or payload.get("node_id") or payload.get("id"))
            if not eid:
                eid = f"seq:{seq}"
            rec = evidence.get(eid)
            if rec is None:
                rec = {
                    "evidence_id": eid, "summary": "", "state": "active", "ref": "",
                    "source": "", "added_seq": seq, "ts": ts, "intent_id": "",
                    "supports": [], "contradicts": [],
                }
                evidence[eid] = rec
                evidence_order.append(eid)
            rec["state"] = "active"
            rec["added_seq"] = rec["added_seq"] or seq
            rec["ts"] = rec["ts"] or ts
            for src, dst in (("summary", "summary"), ("text", "summary"), ("title", "summary")):
                val = payload.get(src)
                if val not in (None, ""):
                    rec["summary"] = _clip(val, 300)
                    break
            rec["ref"] = str(payload.get("ref") or payload.get("source") or rec.get("ref") or "")
            rec["source"] = str(payload.get("source") or rec.get("source") or "")
            rec["intent_id"] = _id_str(payload.get("intent_id") or rec.get("intent_id") or "")
            supports = [_id_str(x) for x in _seq(payload.get("supports")) if _id_str(x)]
            contradicts = [_id_str(x) for x in _seq(payload.get("contradicts")) if _id_str(x)]
            for cid in supports:
                crec = _claim_rec(claims, claim_order, cid)
                crec["support"] += 1
                if eid not in crec["support_evidence"]:
                    crec["support_evidence"].append(eid)
                if eid in invalidated_ids and not crec["needs_recheck"]:
                    crec["needs_recheck"] = True
                    crec["invalidated_support"].append(eid)
                crec["last_seq"] = seq
                crec["last_ts"] = ts
                _refresh_claim(crec)
            for cid in contradicts:
                crec = _claim_rec(claims, claim_order, cid)
                crec["contradict"] += 1
                if eid not in crec["contradict_evidence"]:
                    crec["contradict_evidence"].append(eid)
                crec["last_seq"] = seq
                crec["last_ts"] = ts
                _refresh_claim(crec)
            for cid in supports:
                if cid not in rec["supports"]:
                    rec["supports"].append(cid)
            for cid in contradicts:
                if cid not in rec["contradicts"]:
                    rec["contradicts"].append(cid)

        elif kind == "evidence_invalidated":
            eid = _id_str(payload.get("evidence_id") or payload.get("fact_id")
                          or payload.get("node_id") or payload.get("id"))
            if not eid:
                eid = f"seq:{seq}"
            invalidated_ids.add(eid)
            rec = evidence.get(eid)
            if rec is None:
                rec = {
                    "evidence_id": eid, "summary": "", "state": "invalidated", "ref": "",
                    "source": "", "added_seq": 0, "ts": ts, "intent_id": "",
                    "supports": [], "contradicts": [],
                }
                evidence[eid] = rec
                evidence_order.append(eid)
            rec["summary"] = rec.get("summary") or _clip(
                payload.get("summary") or payload.get("text") or "", 300)
            rec["state"] = str(payload.get("state") or "invalidated").strip().lower() or "invalidated"
            rec["invalidated_seq"] = seq
            rec["invalidated_at"] = ts
            rec["invalidate_reason"] = _clip(
                payload.get("reason") or payload.get("note") or payload.get("invalid_reason") or "", 200)
            for crec in claims.values():
                if eid in crec["support_evidence"] and eid not in crec["invalidated_support"]:
                    crec["invalidated_support"].append(eid)
                    crec["needs_recheck"] = True

        elif kind in CLAIM_EVENTS:
            cid = _id_str(payload.get("claim_id") or payload.get("hypothesis_id") or payload.get("id"))
            if not cid:
                continue
            crec = _claim_rec(claims, claim_order, cid)
            text = payload.get("claim") or payload.get("text") or payload.get("summary")
            if text and not crec["text"]:
                crec["text"] = _clip(text, 300)
            conf = _num(payload.get("confidence"))
            if conf is not None:
                crec["confidence"] = round(max(0.0, min(1.0, conf)), 4)
            eid = _id_str(payload.get("evidence_id") or payload.get("fact_id")
                          or payload.get("node_id") or "")
            if kind == "claim_supported":
                crec["support"] += 1
                if eid:
                    if eid not in crec["support_evidence"]:
                        crec["support_evidence"].append(eid)
                    if eid in invalidated_ids and not crec["needs_recheck"]:
                        crec["needs_recheck"] = True
                        if eid not in crec["invalidated_support"]:
                            crec["invalidated_support"].append(eid)
            else:
                crec["contradict"] += 1
                if eid and eid not in crec["contradict_evidence"]:
                    crec["contradict_evidence"].append(eid)
            crec["last_seq"] = seq
            crec["last_ts"] = ts
            _refresh_claim(crec)

        elif kind == "oracle_changed":
            prev_state = str(oracle.get("state") or "")
            new_state = str(payload.get("new") or payload.get("to") or payload.get("state")
                            or payload.get("status") or "").strip()
            stable = payload.get("stable") if isinstance(payload.get("stable"), bool) else None
            if stable is None:
                low = new_state.lower()
                if low in ("stable", "ok", "ready", "open", "passed", "pass", "verified"):
                    stable = True
                elif low in ("unstable", "exhausted", "failed", "blocked", "fail", "closed"):
                    stable = False
            oracle["state"] = new_state or oracle.get("state") or "changed"
            if stable is not None:
                oracle["stable"] = stable
            oracle["kind"] = str(payload.get("kind") or oracle.get("kind") or "")
            oracle["reason"] = _clip(payload.get("reason") or payload.get("note") or "", 200)
            oracle["seq"] = seq
            oracle["at"] = ts
            oracle["changes"] = _int(oracle.get("changes")) + 1
            hist = list(oracle.get("history") or [])
            hist.append({"seq": seq, "ts": ts, "from": prev_state, "to": new_state,
                         "stable": stable, "kind": str(payload.get("kind") or ""),
                         "reason": _clip(payload.get("reason") or payload.get("note") or "", 120)})
            oracle["history"] = hist[-8:]

    # ---- intents summary ----
    active_states = _ACTIVE_INTENT_STATES
    active_intents = sorted(
        [r for r in intents.values() if r["state"] in active_states],
        key=lambda r: (-_int(r.get("updated_seq")), r["intent_id"]))
    completed = sorted(
        [r for r in intents.values() if r.get("completed_seq")],
        key=lambda r: (-_int(r.get("completed_seq")), r["intent_id"]))
    intent_counts = {"open": 0, "running": 0, "completed": 0, "failed": 0, "blocked": 0,
                     "cancelled": 0, "expired": 0, "other": 0}
    for rec in intents.values():
        key = rec["state"] if rec["state"] in intent_counts else "other"
        intent_counts[key] += 1
    intent_counts["total"] = len(intents)

    # ---- evidence summary ----
    active_evidence = sorted(
        [r for r in evidence.values() if r["state"] == "active"],
        key=lambda r: (-_int(r.get("added_seq")), r["evidence_id"]))
    inactive_evidence = sorted(
        [r for r in evidence.values() if r["state"] != "active"],
        key=lambda r: (-_int(r.get("invalidated_seq")), r["evidence_id"]))
    evidence_counts = {"active": len(active_evidence), "invalidated": len(inactive_evidence),
                       "total": len(evidence)}

    # ---- claim summary ----
    claim_items = sorted(claims.values(), key=lambda r: (-_int(r.get("last_seq")), r["claim_id"]))
    conflicts = [r["claim_id"] for r in claim_items if r["support"] and r["contradict"]]
    needs_recheck = [r["claim_id"] for r in claim_items if r.get("needs_recheck")]
    claim_counts = {"total": len(claims),
                    "supported": sum(1 for r in claims.values() if r["state"] == "supported"),
                    "contradicted": sum(1 for r in claims.values() if r["state"] == "contradicted"),
                    "conflicted": len(conflicts),
                    "unknown": sum(1 for r in claims.values() if r["state"] == "unknown"),
                    "needs_recheck": len(needs_recheck)}

    def _intent_public(r: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "intent_id": r["intent_id"], "summary": r["summary"], "state": r["state"],
            "worker": r.get("worker") or "", "technique": r.get("technique") or "",
            "goal_id": r.get("goal_id") or "", "hypothesis_id": r.get("hypothesis_id") or "",
            "created_seq": r.get("created_seq") or 0,
            "claimed_seq": r.get("claimed_seq") or 0,
            "completed_seq": r.get("completed_seq") or 0,
            "updated_seq": r.get("updated_seq") or 0,
            "updated_at": r.get("updated_at") or "",
            "result": r.get("result") or "",
        }

    def _evidence_public(r: Mapping[str, Any]) -> dict[str, Any]:
        keys = ("evidence_id", "summary", "state", "ref", "source", "intent_id",
                "added_seq", "invalidated_seq", "ts", "invalidated_at", "invalidate_reason",
                "supports", "contradicts")
        return {k: r.get(k) for k in keys if r.get(k) not in (None, "", [])}

    def _claim_public(r: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "claim_id": r["claim_id"], "text": r["text"], "state": r["state"],
            "support": r["support"], "contradict": r["contradict"],
            "confidence": r["confidence"], "needs_recheck": bool(r.get("needs_recheck")),
            "support_evidence": list(r.get("support_evidence") or []),
            "contradict_evidence": list(r.get("contradict_evidence") or []),
            "invalidated_support": list(r.get("invalidated_support") or []),
            "last_seq": r.get("last_seq") or 0, "last_ts": r.get("last_ts") or "",
        }

    headline = (
        f"意图 open {intent_counts['open']} / running {intent_counts['running']}"
        f" / completed {intent_counts['completed']} / failed {intent_counts['failed']}"
        f" ｜ 证据 active {evidence_counts['active']} / invalidated {evidence_counts['invalidated']}"
        f" ｜ claim 冲突 {claim_counts['conflicted']} / 待重核 {claim_counts['needs_recheck']}"
        f" ｜ oracle {oracle['state'] or 'unknown'}"
    )
    seq_last = _int(source_seq) if source_seq is not None else (
        _int(evs[-1].get("seq")) if evs else 0)
    return {
        "schema": SCHEMA_VERSION,
        "view": "planner_view",
        "task_id": str(task_id or ""),
        "source_seq": seq_last,
        "generated_at": str(generated_at or ""),
        "event_count": len(evs),
        "headline": headline,
        "intents": {
            "active": [_intent_public(r) for r in active_intents[:MAX_PLANNER_INTENTS]],
            "recent_completed": [_intent_public(r) for r in completed[:MAX_PLANNER_INTENTS]],
            "counts": intent_counts,
        },
        "evidence": {
            "active": [_evidence_public(r) for r in active_evidence[:MAX_PLANNER_EVIDENCE]],
            "invalidated": [_evidence_public(r) for r in inactive_evidence[:MAX_PLANNER_EVIDENCE]],
            "counts": evidence_counts,
        },
        "claims": {
            "items": [_claim_public(r) for r in claim_items[:MAX_PLANNER_CLAIMS]],
            "conflicts": conflicts[:MAX_PLANNER_CLAIMS],
            "needs_recheck": needs_recheck[:MAX_PLANNER_CLAIMS],
            "counts": claim_counts,
        },
        "oracle": oracle,
        "recent": recent_items[-max(0, int(recent)):][::-1] if recent else [],
        "counts": {"by_kind": dict(by_kind), "event_count": len(evs)},
    }


def fold_audit_view(events: Iterable[Mapping[str, Any]] | None, *, task_id: str = "",
                    source_seq: int | None = None, generated_at: str = "",
                    limit: int = MAX_AUDIT_EVENTS) -> dict[str, Any]:
    """Fold the event list into the ordered audit read model (full chain check)."""
    evs = [dict(e) for e in _seq(events) if isinstance(e, Mapping)]
    evs.sort(key=lambda e: _int(e.get("seq")))
    chain = verify_chain(evs)
    by_kind: Counter[str] = Counter(str(e.get("kind") or "") for e in evs)
    by_actor: Counter[str] = Counter(str(e.get("actor") or "system") for e in evs)
    seq_set = {_int(e.get("seq")) for e in evs}
    max_seq = max(seq_set) if seq_set else 0
    min_seq = min(seq_set) if seq_set else 0
    gaps = [i for i in range(max(1, min_seq), max_seq + 1) if i not in seq_set]
    try:
        cap = max(1, int(limit or MAX_AUDIT_EVENTS))
    except Exception:                                            # noqa: BLE001
        cap = MAX_AUDIT_EVENTS
    ordered = evs[-cap:]
    seq_last = _int(source_seq) if source_seq is not None else max_seq
    return {
        "schema": SCHEMA_VERSION,
        "view": "audit_view",
        "task_id": str(task_id or ""),
        "source_seq": seq_last,
        "generated_at": str(generated_at or ""),
        "append_only": True,
        "total": len(evs),
        "by_kind": dict(sorted(by_kind.items())),
        "by_actor": dict(sorted(by_actor.items())),
        "first_seq": evs[0].get("seq") if evs else 0,
        "last_seq": evs[-1].get("seq") if evs else 0,
        "first_ts": evs[0].get("ts") if evs else "",
        "last_ts": evs[-1].get("ts") if evs else "",
        "gaps": gaps[:50],
        "chain": chain,
        "truncated": len(evs) > len(ordered),
        "events": ordered,
    }


# --------------------------------------------------------------------------- #
# derived views: read-through cache over the append-only stream
# --------------------------------------------------------------------------- #
def _view_is_fresh(cached: Any, stream: Mapping[str, Any]) -> bool:
    if not isinstance(cached, Mapping):
        return False
    if str(cached.get("schema") or "") != str(SCHEMA_VERSION):
        return False
    return _int(cached.get("source_seq")) == _int(stream.get("seq"))


async def _write_views(store: Any, task_id: str, stream: Mapping[str, Any]) -> dict[str, Any]:
    now = _now_iso()
    events = list(stream.get("events") or [])
    seq = _int(stream.get("seq"))
    planner = fold_planner_view(events, task_id=task_id, source_seq=seq,
                                generated_at=now)
    audit = fold_audit_view(events, task_id=task_id, source_seq=seq,
                            generated_at=now)
    if _evs.sql_available(store):
        _hot, _keep, buffers = _retention(store)
        await _evs.save_projection(
            store, task_id, "planner_view", source_seq=seq, generated_at=now,
            payload=planner, planner_buffer=True, keep_buffers=buffers)
        await _evs.save_projection(
            store, task_id, "audit_view", source_seq=seq, generated_at=now,
            payload=audit)
        await _mirror_settings_meta(store, task_id, stream, planner=planner, audit=audit)
    else:
        # Legacy non-SQL fallback (fake stores in tests): full documents in settings.
        await store.set_setting(planner_view_key(task_id), planner)
        await store.set_setting(audit_view_key(task_id), audit)
    return {"planner_view": planner, "audit_view": audit}


async def project(store: Any, task_id: Any) -> dict[str, Any]:
    """Rebuild both views from the append-only stream and persist them."""
    tid = str(task_id or "").strip()
    if not tid:
        return {"task_id": "", "seq": 0, "event_count": 0,
                "planner_view": fold_planner_view([]), "audit_view": fold_audit_view([])}
    stream = await _load_stream(store, tid)
    views = await _write_views(store, tid, stream)
    return {"task_id": tid, "seq": _int(stream.get("seq")),
            "event_count": len(stream.get("events") or []), **views}


#: Alias: a projection is exactly what ``project`` returns.
projections = project


async def ensure_stream(store: Any, task_id: Any) -> dict[str, Any]:
    """Persist an (possibly empty) stream document if the key does not exist yet.

    ``project`` always writes the derived views, but with zero events the stream
    key itself used to stay absent.  The task tick calls this so
    ``task.evidence_events.<tid>`` is observable even before the first event.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {"task_id": "", "seq": 0, "event_count": 0, "created": False}
    if _evs.sql_available(store):
        async with _lock_for(store, tid):
            await _ensure_task_migrated(store, tid)
            head = await _evs.head(store, tid)
            created = False
            if head is None:
                head = await _evs.refresh_head(store, tid)
                created = True
            raw: Any = None
            with contextlib.suppress(Exception):
                raw = await store.get_setting(stream_key(tid), None)
            if created or not _is_head_meta_doc(raw):
                with contextlib.suppress(Exception):
                    await store.set_setting(
                        stream_key(tid),
                        stream_head_meta({**head, "events": []}, tid))
            return {"task_id": tid, "seq": _int(head.get("seq")),
                    "event_count": _int(head.get("event_count")), "created": created}
    async with _lock_for(store, tid):
        raw: Any = None
        with contextlib.suppress(Exception):
            raw = await store.get_setting(stream_key(tid), None)
        stream = await _load_stream(store, tid)
        created = False
        if raw is None:
            await _persist_stream(store, tid, stream)
            created = True
        return {"task_id": tid, "seq": _int(stream.get("seq")),
                "event_count": len(stream.get("events") or []), "created": created}


async def planner_view(store: Any, task_id: Any, *, refresh: bool = False) -> dict[str, Any]:
    """Return the planner read model (cached if fresh, otherwise rebuilt)."""
    tid = str(task_id or "").strip()
    if not tid:
        return fold_planner_view([])
    if _evs.sql_available(store):
        await _ensure_task_migrated(store, tid)
        head = await _evs.head(store, tid)
        head_seq = _int(head.get("seq")) if head is not None else 0
        if not refresh:
            cached = await _evs.get_projection(store, tid, "planner_view")
            if cached is not None and _view_is_fresh(
                    cached.get("payload"), {"seq": head_seq}):
                return dict(cached.get("payload") or {})
        stream = await _load_stream(store, tid)
        if not stream["events"]:
            return fold_planner_view([], task_id=tid, source_seq=head_seq,
                                     generated_at=_now_iso())
        views = await _write_views(store, tid, stream)
        return views["planner_view"]
    stream = await _load_stream(store, tid)
    if not refresh:
        cached: Any = None
        with contextlib.suppress(Exception):
            cached = await store.get_setting(planner_view_key(tid), None)
        if _view_is_fresh(cached, stream):
            return dict(cached)
    if not stream["events"]:
        return fold_planner_view([], task_id=tid, source_seq=0, generated_at=_now_iso())
    views = await _write_views(store, tid, stream)
    return views["planner_view"]


async def audit_view(store: Any, task_id: Any, *, refresh: bool = False,
                     limit: int | None = None) -> dict[str, Any]:
    """Return the audit read model (full ordered history + chain verification)."""
    tid = str(task_id or "").strip()
    if not tid:
        return fold_audit_view([], limit=limit or MAX_AUDIT_EVENTS)
    if _evs.sql_available(store):
        await _ensure_task_migrated(store, tid)
        head = await _evs.head(store, tid)
        head_seq = _int(head.get("seq")) if head is not None else 0
        if limit is not None:
            stream = await _load_stream(store, tid)
            return fold_audit_view(stream["events"], task_id=tid, source_seq=head_seq,
                                   generated_at=_now_iso(), limit=limit)
        if not refresh:
            cached = await _evs.get_projection(store, tid, "audit_view")
            if cached is not None and _view_is_fresh(
                    cached.get("payload"), {"seq": head_seq}):
                return dict(cached.get("payload") or {})
        stream = await _load_stream(store, tid)
        if not stream["events"]:
            return fold_audit_view([], task_id=tid, source_seq=head_seq,
                                   generated_at=_now_iso())
        views = await _write_views(store, tid, stream)
        return views["audit_view"]
    stream = await _load_stream(store, tid)
    if limit is not None:
        return fold_audit_view(stream["events"], task_id=tid, source_seq=_int(stream["seq"]),
                               generated_at=_now_iso(), limit=limit)
    if not refresh:
        cached: Any = None
        with contextlib.suppress(Exception):
            cached = await store.get_setting(audit_view_key(tid), None)
        if _view_is_fresh(cached, stream):
            return dict(cached)
    if not stream["events"]:
        return fold_audit_view([], task_id=tid, source_seq=0, generated_at=_now_iso())
    views = await _write_views(store, tid, stream)
    return views["audit_view"]


# --------------------------------------------------------------------------- #
# typed convenience wrappers
# --------------------------------------------------------------------------- #
async def intent_created(store: Any, task_id: Any, intent_id: Any, *,
                         summary: str = "", state: str = "open", technique: str = "",
                         goal_id: Any = "", hypothesis_id: Any = "", worker: str = "",
                         actor: str = "system", ref: str = "", dedupe_key: str = "",
                         payload: Mapping[str, Any] | None = None,
                         ts: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"intent_id": intent_id, "summary": summary, "state": state,
                            "technique": technique, "goal_id": goal_id,
                            "hypothesis_id": hypothesis_id, "worker": worker}
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return await append_event(store, task_id, "intent_created", _clean_payload(body),
                              actor=actor, ref=ref, dedupe_key=dedupe_key, ts=ts)


async def intent_claimed(store: Any, task_id: Any, intent_id: Any, *,
                         summary: str = "", worker: str = "", actor: str = "worker",
                         ref: str = "", dedupe_key: str = "", ts: str | None = None,
                         payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"intent_id": intent_id, "summary": summary, "worker": worker}
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return await append_event(store, task_id, "intent_claimed", _clean_payload(body),
                              actor=actor, ref=ref, dedupe_key=dedupe_key, ts=ts)


async def intent_completed(store: Any, task_id: Any, intent_id: Any, *,
                           summary: str = "", state: str = "completed", result: str = "",
                           worker: str = "", actor: str = "worker", ref: str = "",
                           dedupe_key: str = "", ts: str | None = None,
                           payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"intent_id": intent_id, "summary": summary, "state": state,
                            "result": result, "worker": worker}
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return await append_event(store, task_id, "intent_completed", _clean_payload(body),
                              actor=actor, ref=ref, dedupe_key=dedupe_key, ts=ts)


async def evidence_added(store: Any, task_id: Any, evidence_id: Any = 0, *,
                         summary: str = "", source: str = "", ref: str = "",
                         supports: Iterable[Any] = (), contradicts: Iterable[Any] = (),
                         intent_id: Any = "", actor: str = "system", dedupe_key: str = "",
                         ts: str | None = None,
                         payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "evidence_id": evidence_id, "summary": summary, "source": source,
        "ref": ref or (f"evidence:{evidence_id}" if evidence_id not in (None, "", 0) else ""),
        "supports": [_id_str(x) for x in _seq(supports) if _id_str(x)],
        "contradicts": [_id_str(x) for x in _seq(contradicts) if _id_str(x)],
        "intent_id": intent_id, "state": "active",
    }
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return await append_event(store, task_id, "evidence_added", _clean_payload(body),
                              actor=actor, ref=ref, dedupe_key=dedupe_key, ts=ts)


async def evidence_invalidated(store: Any, task_id: Any, evidence_id: Any = 0, *,
                               reason: str = "", state: str = "stale", summary: str = "",
                               actor: str = "system", ref: str = "", dedupe_key: str = "",
                               ts: str | None = None,
                               payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"evidence_id": evidence_id, "reason": reason,
                            "state": state, "summary": summary}
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return await append_event(store, task_id, "evidence_invalidated", _clean_payload(body),
                              actor=actor, ref=ref, dedupe_key=dedupe_key, ts=ts)


def _claim_body(claim_id: Any, hypothesis_id: Any, claim: str, summary: str,
                evidence_id: Any, confidence: Any, reason: str,
                payload: Mapping[str, Any] | None) -> dict[str, Any]:
    cid = _id_str(claim_id) or _id_str(hypothesis_id)
    body: dict[str, Any] = {
        "claim_id": cid, "hypothesis_id": _id_str(hypothesis_id) or cid,
        "claim": claim or summary, "summary": summary or claim,
        "evidence_id": evidence_id, "reason": reason,
    }
    if confidence is not None:
        body["confidence"] = confidence
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return _clean_payload(body)


async def claim_supported(store: Any, task_id: Any, claim_id: Any = "", *,
                          hypothesis_id: Any = "", claim: str = "", summary: str = "",
                          evidence_id: Any = 0, confidence: Any = None, reason: str = "",
                          actor: str = "system", ref: str = "", dedupe_key: str = "",
                          ts: str | None = None,
                          payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body = _claim_body(claim_id, hypothesis_id, claim, summary, evidence_id,
                       confidence, reason, payload)
    return await append_event(store, task_id, "claim_supported", body, actor=actor,
                              ref=ref, dedupe_key=dedupe_key, ts=ts)


async def claim_contradicted(store: Any, task_id: Any, claim_id: Any = "", *,
                             hypothesis_id: Any = "", claim: str = "", summary: str = "",
                             evidence_id: Any = 0, confidence: Any = None, reason: str = "",
                             actor: str = "system", ref: str = "", dedupe_key: str = "",
                             ts: str | None = None,
                             payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body = _claim_body(claim_id, hypothesis_id, claim, summary, evidence_id,
                       confidence, reason, payload)
    return await append_event(store, task_id, "claim_contradicted", body, actor=actor,
                              ref=ref, dedupe_key=dedupe_key, ts=ts)


async def oracle_changed(store: Any, task_id: Any, *, old: Any = "", new: Any = "",
                         state: str = "", stable: bool | None = None, kind: str = "",
                         reason: str = "", actor: str = "system", ref: str = "",
                         dedupe_key: str = "", ts: str | None = None,
                         payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    new_state = new or state
    body: dict[str, Any] = {"old": old, "new": new_state, "to": new_state,
                            "kind": kind, "reason": reason}
    if stable is not None:
        body["stable"] = bool(stable)
    if isinstance(payload, Mapping):
        body.update(dict(payload))
    return await append_event(store, task_id, "oracle_changed", _clean_payload(body),
                              actor=actor, ref=ref, dedupe_key=dedupe_key, ts=ts)


# --------------------------------------------------------------------------- #
# bounded rendering
# --------------------------------------------------------------------------- #
def render_planner_view(view: Any, *, max_chars: int = 420) -> str:
    """Render a planner view as a compact, strictly bounded text block."""
    cap = int(max_chars or 0)
    if cap <= 0 or not isinstance(view, Mapping):
        return ""
    if not _int(view.get("event_count")):
        return ""
    ints = view.get("intents") if isinstance(view.get("intents"), Mapping) else {}
    evs = view.get("evidence") if isinstance(view.get("evidence"), Mapping) else {}
    claims = view.get("claims") if isinstance(view.get("claims"), Mapping) else {}
    oracle = view.get("oracle") if isinstance(view.get("oracle"), Mapping) else {}
    lines: list[str] = [
        "## 证据事件投影（append-only → planner_view）",
        f"- 概览：{view.get('headline') or ''} ｜ seq {view.get('source_seq', '?')}",
    ]
    active = [x for x in _seq(ints.get("active")) if isinstance(x, Mapping)][:2]
    if active:
        bits = [f"{x.get('intent_id')} {_clip(x.get('summary'), 36)}[{x.get('state')}]"
                for x in active]
        lines.append("- 活跃意图：" + "；".join(bits))
    done = [x for x in _seq(ints.get("recent_completed")) if isinstance(x, Mapping)][:1]
    if done:
        x = done[0]
        lines.append(f"- 最近完成：{x.get('intent_id')} {_clip(x.get('summary'), 36)}"
                     f"[{x.get('state')}]" + (f" → {_clip(x.get('result'), 42)}" if x.get("result") else ""))
    ev_active = [x for x in _seq(evs.get("active")) if isinstance(x, Mapping)][:2]
    if ev_active:
        bits = [f"{x.get('evidence_id')}:{_clip(x.get('summary'), 36)}" for x in ev_active]
        lines.append("- 有效证据：" + "；".join(bits))
    conflicts = [str(x) for x in _seq(claims.get("conflicts"))][:3]
    if conflicts:
        lines.append("- 冲突 claim（支持+反驳并存）：" + "、".join(conflicts))
    needs = [str(x) for x in _seq(claims.get("needs_recheck"))][:3]
    if needs:
        lines.append("- 待重核 claim（支撑证据已失效）：" + "、".join(needs))
    if oracle.get("state") or oracle.get("stable") is not None:
        extra = f" ｜ {_clip(oracle.get('reason'), 60)}" if oracle.get("reason") else ""
        lines.append(f"- oracle：{oracle.get('state') or '?'}（stable={oracle.get('stable')}）{extra}")
    text = "\n".join(lines)
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def render_planner_hint(store: Any, task_id: Any, *, max_chars: int = 420,
                              sync_if_empty: bool = True) -> str:
    """Async planner helper: return the rendered planner view (empty if none).

    When the stream is empty and ``sync_if_empty`` is true, current store facts /
    intents / hypotheses / oracle failures are mirrored into the stream first so
    the planner sees a useful projection even before explicit emitters run.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return ""
    try:
        if sync_if_empty and await is_empty(store, tid):
            with contextlib.suppress(Exception):
                await sync_from_store(store, tid)
        view = await planner_view(store, tid)
    except Exception:                                            # noqa: BLE001
        return ""
    return render_planner_view(view, max_chars=max_chars)


# --------------------------------------------------------------------------- #
# idempotent backfill from current store state
# --------------------------------------------------------------------------- #
def _find_event(events: Iterable[Mapping[str, Any]], kind: str, *,
                payload_match: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
    for ev in events:
        if ev.get("kind") != kind:
            continue
        if payload_match:
            payload = _mapping(ev.get("payload"))
            if any(str(payload.get(k)) != str(v) for k, v in payload_match.items()):
                continue
        return dict(ev)
    return None


def _has_claim_event(events: Iterable[Mapping[str, Any]], kind: str, cid: str) -> bool:
    for ev in events:
        if ev.get("kind") != kind:
            continue
        payload = _mapping(ev.get("payload"))
        got = _id_str(payload.get("claim_id") or payload.get("hypothesis_id") or payload.get("id"))
        if got == cid:
            return True
    return False


def _has_oracle_event(events: Iterable[Mapping[str, Any]], state: str, kind: str) -> bool:
    for ev in events:
        if ev.get("kind") != "oracle_changed":
            continue
        payload = _mapping(ev.get("payload"))
        got = str(payload.get("new") or payload.get("to") or payload.get("state")
                  or payload.get("status") or "")
        if got == state and str(payload.get("kind") or "") == kind:
            return True
    return False


async def sync_from_store(store: Any, task_id: Any, *, max_intents: int = 200,
                          max_facts: int = 200, max_hypotheses: int = 80) -> dict[str, Any]:
    """Mirror current durable state into the event stream (idempotent backfill).

    Intents → ``intent_created`` (+ ``claimed`` for running, ``completed`` for
    terminal states); facts → ``evidence_added`` (active) or
    ``evidence_invalidated`` (stale/refuted); confirmed/falsified hypotheses →
    ``claim_supported`` / ``claim_contradicted``; oracle-failure ledger →
    ``oracle_changed``.  Every mirrored event carries a ``store:...`` dedupe key
    and existing equivalent events are left untouched.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {"task_id": "", "appended": 0, "skipped": 0, "seq": 0, "event_count": 0}
    stats = {"task_id": tid, "appended": 0, "skipped": 0}
    async with _lock_for(store, tid):
        stream = await _load_stream(store, tid)
        events: list[dict[str, Any]] = stream["events"]
        appended: list[dict[str, Any]] = []

        def _add(kind: str, payload: dict[str, Any], *, dedupe: str, actor: str = "system",
                 ref: str = "", ts: str | None = None) -> None:
            if any(str(e.get("dedupe_key") or "") == dedupe for e in events):
                stats["skipped"] += 1
                return
            ev = _append_locked(stream, tid, kind, payload, actor=actor, ref=ref,
                                dedupe_key=dedupe, ts=ts)
            if ev is None:
                stats["skipped"] += 1
            else:
                stats["appended"] += 1
                appended.append(dict(ev))

        # ---- intents ----
        try:
            rows = await store._fetchall(
                "SELECT id, state, summary, detail, payload, worker, created_at, updated_at"
                " FROM exploration_nodes WHERE task_id=? AND kind='intent' ORDER BY id ASC LIMIT ?",
                (tid, int(max_intents))) or []
        except Exception:                                        # noqa: BLE001
            rows = []
        for row in rows:
            d = dict(row)
            iid = d.get("id")
            state = str(d.get("state") or "open").strip().lower() or "open"
            payload = _mapping(d.get("payload"))
            summary = str(d.get("summary") or "")
            base = {
                "intent_id": iid, "summary": summary, "technique": str(payload.get("technique") or ""),
                "goal_id": payload.get("goal_id") or "", "hypothesis_id": payload.get("hypothesis_id") or "",
                "source": "store_sync",
            }
            created_at = str(d.get("created_at") or "") or None
            updated_at = str(d.get("updated_at") or "") or created_at
            if not _find_event(events, "intent_created", payload_match={"intent_id": iid}):
                _add("intent_created", {**base, "state": state, "worker": str(d.get("worker") or "")},
                     dedupe=f"store:intent:{iid}:created", actor="store_sync",
                     ref=f"intent:{iid}", ts=created_at)
            if state in ("running", "claimed", "in_progress"):
                if not _find_event(events, "intent_claimed", payload_match={"intent_id": iid}):
                    _add("intent_claimed", {**base, "worker": str(d.get("worker") or "")},
                         dedupe=f"store:intent:{iid}:claimed", actor="store_sync",
                         ref=f"intent:{iid}", ts=updated_at)
            elif state in _TERMINAL_INTENT_STATES:
                if not _find_event(events, "intent_completed", payload_match={"intent_id": iid}):
                    _add("intent_completed", {**base, "state": state,
                                              "result": _clip(d.get("detail") or "", 300)},
                         dedupe=f"store:intent:{iid}:completed", actor="store_sync",
                         ref=f"intent:{iid}", ts=updated_at)

        # ---- facts ----
        try:
            rows = await store._fetchall(
                "SELECT id, state, summary, detail, payload, created_at, updated_at"
                " FROM exploration_nodes WHERE task_id=? AND kind='fact' ORDER BY id ASC LIMIT ?",
                (tid, int(max_facts))) or []
        except Exception:                                        # noqa: BLE001
            rows = []
        for row in rows:
            d = dict(row)
            fid = d.get("id")
            state = str(d.get("state") or "open").strip().lower() or "open"
            payload = _mapping(d.get("payload"))
            summary = str(d.get("summary") or "")
            ref = f"fact:{fid}"
            ts = str(d.get("created_at") or "") or None
            if state in ("", "open", "active"):
                if _find_event(events, "evidence_added", payload_match={"evidence_id": fid}):
                    stats["skipped"] += 1
                    continue
                _add("evidence_added", {
                    "evidence_id": fid, "summary": summary, "source": "fact",
                    "ref": ref, "state": "active", "intent_id": payload.get("intent_id") or "",
                    "source_detail": "store_sync",
                }, dedupe=f"store:fact:{fid}:added", actor="store_sync", ref=ref, ts=ts)
            else:
                if _find_event(events, "evidence_invalidated", payload_match={"evidence_id": fid}):
                    stats["skipped"] += 1
                    continue
                _add("evidence_invalidated", {
                    "evidence_id": fid, "summary": summary, "state": state,
                    "reason": str(payload.get("invalid_reason") or payload.get("reason") or ""),
                    "ref": ref,
                }, dedupe=f"store:fact:{fid}:invalidated", actor="store_sync", ref=ref,
                     ts=str(d.get("updated_at") or d.get("created_at") or "") or None)

        # ---- hypotheses (confirmed / falsified only) ----
        try:
            raw = await store.get_setting(_sk.task_key("hypothesis_engine", tid), None)
            doc = _mapping(raw)
            hlist = _seq(doc.get("hypotheses") if "hypotheses" in doc else doc.get("items"))
        except Exception:                                        # noqa: BLE001
            hlist = []
        for h in hlist[: int(max_hypotheses)]:
            if not isinstance(h, Mapping):
                continue
            hid = _id_str(h.get("id") or h.get("hypothesis_id"))
            status = str(h.get("status") or "").strip().lower()
            if not hid or status not in ("confirmed", "falsified"):
                continue
            kind = "claim_supported" if status == "confirmed" else "claim_contradicted"
            if _has_claim_event(events, kind, hid):
                stats["skipped"] += 1
                continue
            text = str(h.get("hypothesis") or h.get("claim") or h.get("text") or "")
            body: dict[str, Any] = {
                "claim_id": hid, "hypothesis_id": hid, "claim": text,
                "reason": str(h.get("status_reason") or "")[:200],
                "source": "store_sync",
            }
            conf = _num(h.get("confidence"))
            if conf is not None:
                body["confidence"] = conf
            _add(kind, body, dedupe=f"store:hypothesis:{hid}:{status}", actor="store_sync",
                 ref=f"hypothesis:{hid}", ts=str(h.get("status_changed_at") or "") or None)

        # ---- oracle failure ledger ----
        try:
            raw = await store.get_setting(_sk.task_key("oracle_failures", tid), None)
            odoc = _mapping(raw)
            oevents = [e for e in _seq(odoc.get("events")) if isinstance(e, Mapping)]
            last = oevents[-1] if oevents else None
        except Exception:                                        # noqa: BLE001
            last = None
        if last:
            status = "exhausted" if last.get("exhausted") else "unstable"
            okind = str(last.get("kind") or "")
            if not _has_oracle_event(events, status, okind):
                payload = {
                    "old": "", "new": status, "to": status, "stable": False,
                    "kind": okind, "reason": str(last.get("reason") or "")[:200],
                    "source": "store_sync",
                }
                if last.get("hypothesis_id"):
                    payload["hypothesis_id"] = last.get("hypothesis_id")
                _add("oracle_changed", payload,
                     dedupe=f"store:oracle:{len(oevents)}:{okind}:{status}", actor="store_sync",
                     ref="oracle_failures", ts=str(odoc.get("updated_at") or "") or None)

        if stats["appended"]:
            stream["updated_at"] = _now_iso()
            await _persist_stream(store, tid, stream, new_events=appended)
            with contextlib.suppress(Exception):
                await _write_views(store, tid, stream)
        stats["seq"] = _int(stream.get("seq"))
        stats["event_count"] = len(events)
    return stats


# --------------------------------------------------------------------------- #
# docs/359 storage fix: legacy settings migration + bounded retention
# --------------------------------------------------------------------------- #
async def _legacy_settings_docs(store: Any, task_id: str = "") -> dict[str, dict[str, Any]]:
    """Group legacy evidence settings rows by task: ``{tid: {kind: raw_value}}``."""
    try:
        rows = await store._fetchall(
            "SELECT key, value FROM settings"
            " WHERE key LIKE 'task.evidence_events.%'"
            " OR key LIKE 'task.evidence_events_planner_view.%'")
    except Exception:                                            # noqa: BLE001
        return {}
    grouped: dict[str, dict[str, Any]] = {}
    for row in rows or []:
        try:
            d = dict(row)
        except Exception:                                        # noqa: BLE001
            d = {}
        key = str(d.get("key") or "")
        parts = _evs.legacy_key_parts(key)
        if parts is None:
            continue
        tid, kind = parts
        if task_id and tid != task_id:
            continue
        grouped.setdefault(tid, {})[kind] = d.get("value")
    return grouped


def _docs_already_migrated(docs: Mapping[str, Any]) -> bool:
    """True when every evidence settings document for a task is already new meta.

    Startup calls ``migrate_from_settings`` on every init; without this check a
    task already on SQLite would be re-imported (and its ``migrated`` flag /
    planner buffer churn reset) on every restart.
    """
    if not docs:
        return False
    if "stream" in docs:
        stream_doc = _loads(docs.get("stream"), None)
        if not _is_head_meta_doc(stream_doc):
            return False
    for kind in ("planner_view", "audit_view", "planner_view_alias"):
        if kind not in docs:
            continue
        doc = _loads(docs.get(kind), None)
        if not (isinstance(doc, Mapping)
                and str(doc.get("storage") or "").startswith("sqlite")):
            return False
    return True


async def migrate_from_settings(store: Any, task_id: Any = None, *,
                                include_empty: bool = True) -> dict[str, Any]:
    """Import legacy ``settings`` JSON evidence streams into the SQLite tables.

    Idempotent: rows already present are left untouched, missing rows are
    inserted with their original hash chain, projections are rebuilt from the
    imported events, and the old large settings values are rewritten to the
    lightweight head/projection metadata (so they can never grow large again).
    Pass ``task_id`` to migrate a single task (lazily used on first read/write).
    """
    report: dict[str, Any] = {
        "ok": True, "migrated_tasks": 0, "imported_events": 0, "skipped_events": 0,
        "rewritten_settings": 0, "settings_rewritten": 0, "tasks": [], "errors": [],
    }
    if not _evs.sql_available(store):
        report["ok"] = False
        report["reason"] = "sql store unavailable (legacy fallback)"
        return report
    await _evs.ensure_schema(store)
    tid_filter = str(task_id or "").strip()
    grouped = await _legacy_settings_docs(store, tid_filter)
    if tid_filter and not grouped:
        # Nothing legacy for this task: if a head exists just ensure metadata is
        # lightweight; never create phantom heads for unknown tasks.
        head = await _evs.head(store, tid_filter)
        if head is not None:
            raw: Any = None
            with contextlib.suppress(Exception):
                raw = await store.get_setting(stream_key(tid_filter), None)
            if raw is not None and not _is_head_meta_doc(raw):
                with contextlib.suppress(Exception):
                    await store.set_setting(
                        stream_key(tid_filter),
                        stream_head_meta({**head, "events": []}, tid_filter))
                report["rewritten_settings"] += 1
                report["settings_rewritten"] += 1
        report["ok"] = not report["errors"]
        return report

    for tid, docs in sorted(grouped.items()):
        if _docs_already_migrated(docs):
            # Settings are already the lightweight SQLite head/projection meta.
            continue
        try:
            item = await _migrate_one_task(store, tid, docs, include_empty=include_empty)
            report["migrated_tasks"] += 1
            report["imported_events"] += int(item.get("imported_events") or 0)
            report["skipped_events"] += int(item.get("skipped_events") or 0)
            report["rewritten_settings"] += int(item.get("rewritten_settings") or 0)
            report["settings_rewritten"] = report["rewritten_settings"]
            report["tasks"].append(item)
        except Exception as exc:                                 # noqa: BLE001
            report["errors"].append({
                "task_id": tid, "error": f"{type(exc).__name__}:{exc}"})
    report["ok"] = not report["errors"]
    return report


async def _migrate_one_task(store: Any, tid: str, docs: Mapping[str, Any], *,
                            include_empty: bool = True) -> dict[str, Any]:
    """Migrate one task's legacy stream/views. Caller must not hold the task lock."""
    raw_stream = docs.get("stream")
    legacy = _coerce_stream(raw_stream, tid) if raw_stream is not None else None
    legacy_events = list(legacy["events"]) if legacy else []
    existing_rows = await _evs.event_rows(store, tid)
    existing_seqs = {_int(r.get("seq")) for r in existing_rows}
    new_events: list[dict[str, Any]] = []
    skipped = 0
    for ev in legacy_events:
        seq = _int(ev.get("seq"))
        if seq <= 0 or seq in existing_seqs:
            if seq <= 0:
                skipped += 1
            continue
        new_events.append(ev)
        existing_seqs.add(seq)

    inserted = 0
    if new_events:
        res = await _evs.append_events(store, tid, new_events, hot_limit=0)
        inserted = int(res.get("inserted") or 0)

    head_existed = (await _evs.head(store, tid)) is not None
    if legacy is not None or head_existed or include_empty:
        head = await _evs.refresh_head(
            store, tid, updated_at=(legacy.get("updated_at") if legacy else ""),
            migrated=True)
    else:
        head = await _evs.head(store, tid) or {}

    # Bounded retention also applies to imported history: rotate the oldest
    # rows to the archive (kept for audit) when the legacy stream is huge.
    hot_limit, keep_hot, _buffers = _retention(store)
    rotated = 0
    if hot_limit and _int(head.get("event_count")) > hot_limit:
        rot = await _evs.rotate_events(store, tid, keep_hot=keep_hot,
                                       reason="migration")
        rotated = int(rot.get("archived") or 0)
        head = await _evs.head(store, tid) or head

    # Rebuild projections from the authoritative table stream; this also
    # rewrites all four settings keys to lightweight metadata.
    stream = await _load_stream_sql(store, tid)
    await _write_views(store, tid, stream)
    rewritten = 0
    for kind, key in (
            ("stream", stream_key(tid)),
            ("planner_view", planner_view_key(tid)),
            ("audit_view", audit_view_key(tid)),
            ("planner_view_alias", planner_view_alias_key(tid))):
        if kind in docs or kind == "planner_view_alias":
            rewritten += 1
    return {
        "task_id": tid,
        "imported_events": inserted,
        "skipped_events": skipped,
        "legacy_events": len(legacy_events),
        "rewritten_settings": rewritten,
        "rotated_events": rotated,
        "seq": _int(head.get("seq")),
        "event_count": _int(head.get("event_count")),
        "archived_count": _int(head.get("archived_count")),
        "verified_chain": verify_chain(stream["events"]).get("ok"),
    }


#: Explicit aliases (discoverable names for callers/CLI).
migrate_legacy_settings = migrate_from_settings
migrate_settings = migrate_from_settings


async def _refresh_task_meta(store: Any, tid: str) -> bool:
    """Refresh the lightweight settings mirrors from head + stored projections."""
    if not _evs.sql_available(store):
        return False
    head = await _evs.head(store, tid)
    if head is None:
        return False
    pseudo = {**head, "events": []}
    planner = await _evs.get_projection(store, tid, "planner_view")
    audit = await _evs.get_projection(store, tid, "audit_view")
    await _mirror_settings_meta(
        store, tid, pseudo,
        planner=(planner.get("payload") if planner else None),
        audit=(audit.get("payload") if audit else None))
    return True


async def rotate(store: Any, task_id: Any = None, *,
                 keep_hot: int = DEFAULT_KEEP_HOT) -> dict[str, Any]:
    """Archive old hot events (keeping the full audit chain) and refresh metadata.

    Old rows are *moved* to ``evidence_event_archive``; nothing is deleted, so
    ``get_stream`` / ``audit_view`` / ``verify_chain`` still see every event.
    """
    if not _evs.sql_available(store):
        return {"ok": False, "reason": "sql store unavailable"}
    tid = str(task_id or "").strip() or None
    if tid:
        await _ensure_task_migrated(store, tid)
    else:
        await migrate_from_settings(store)
    result = await _evs.rotate_events(store, tid, keep_hot=int(keep_hot),
                                      reason="rotate")
    for item in result.get("tasks") or []:
        with contextlib.suppress(Exception):
            await _refresh_task_meta(store, str(item.get("task_id") or ""))
    return result


rotate_events = rotate
archive_old_events = rotate


async def compact(store: Any, task_id: Any = None, *,
                  keep_hot: int = DEFAULT_KEEP_HOT,
                  keep_planner: int = DEFAULT_PLANNER_BUFFERS,
                  vacuum: bool = False, migrate: bool = True) -> dict[str, Any]:
    """One-shot maintenance: migrate + rotate hot events + prune planner buffers.

    * legacy settings JSON is imported first (``migrate=True``);
    * events beyond ``keep_hot`` are moved to the archive (audit kept);
    * planner snapshot ring buffers are trimmed to ``keep_planner`` per task;
    * projections/settings metadata are refreshed and optionally VACUUMed.
    """
    if not _evs.sql_available(store):
        return {"ok": False, "reason": "sql store unavailable"}
    tid = str(task_id or "").strip() or None
    migration: dict[str, Any] = {"ok": True, "migrated_tasks": 0, "imported_events": 0}
    if migrate:
        migration = await migrate_from_settings(store, tid)
    rotation = await rotate(store, tid, keep_hot=int(keep_hot))
    tids = [str(x.get("task_id") or "") for x in rotation.get("tasks") or [] if x.get("task_id")]
    for one in tids:
        head = await _evs.head(store, one)
        if head is None:
            continue
        planner = await _evs.get_projection(store, one, "planner_view")
        audit = await _evs.get_projection(store, one, "audit_view")
        seq = _int(head.get("seq"))
        stale = (
            planner is None or audit is None
            or _int(planner.get("source_seq")) != seq
            or _int(audit.get("source_seq")) != seq
        )
        if stale:
            with contextlib.suppress(Exception):
                await project(store, one)
        else:
            with contextlib.suppress(Exception):
                await _refresh_task_meta(store, one)
    # Prune after any projection rebuild above (project() appends one buffer).
    pruning = await _evs.prune_planner_buffers(store, tid, keep=int(keep_planner))
    if rotation.get("archived"):
        for item in rotation.get("tasks") or []:
            one = str(item.get("task_id") or "")
            if one:
                with contextlib.suppress(Exception):
                    await _evs.refresh_head(store, one, compacted=True)
    opt = await _evs.optimize(store, vacuum=bool(vacuum))
    stats = await _evs.storage_stats(store, tid)
    return {
        "ok": True,
        "keep_hot": int(keep_hot),
        "keep_planner": int(keep_planner),
        "migration": migration,
        "rotation": rotation,
        "archived": int(rotation.get("archived") or 0),
        "rotated": int(rotation.get("archived") or 0),
        "planner_buffers": pruning,
        "planner_buffers_removed": int(pruning.get("removed") or 0),
        "optimize": opt,
        "vacuumed": bool(opt.get("vacuumed")),
        "stats": stats,
    }


compact_events = compact
compact_and_rotate = compact
rotate_stream = rotate


async def storage_stats(store: Any, task_id: Any = None) -> dict[str, Any]:
    """Read-only storage diagnostics (counts/bytes/legacy-detection)."""
    return await _evs.storage_stats(store, str(task_id or "").strip() or None)


if __name__ == "__main__":                                # pragma: no cover - CLI
    from qsight.core.evidence_events_cli import main as _cli_main

    raise SystemExit(_cli_main())
