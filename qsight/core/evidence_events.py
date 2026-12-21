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

Storage keys (see ``qsight.core.state_keys``)::

    task.evidence_events.<task_id>                 # append-only stream (source of truth)
    task.evidence_events.<task_id>.planner_view    # derived, cached read model
    task.evidence_events.<task_id>.audit_view      # derived, cached read model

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
]

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64

EVENT_KINDS: tuple[str, ...] = (
    "intent_created", "intent_claimed", "intent_completed",
    "evidence_added", "evidence_invalidated",
    "claim_supported", "claim_contradicted",
    "oracle_changed",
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


async def _load_stream(store: Any, task_id: str) -> dict[str, Any]:
    raw: Any = None
    try:
        raw = await store.get_setting(stream_key(task_id), None)
    except Exception:                                            # noqa: BLE001
        raw = None
    return _coerce_stream(raw, task_id)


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


async def _persist_stream(store: Any, task_id: str, stream: Mapping[str, Any]) -> None:
    await store.set_setting(stream_key(task_id), dict(stream))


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
        await _persist_stream(store, tid, stream)
        if project:
            with contextlib.suppress(Exception):
                await _write_views(store, tid, stream)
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
        await _persist_stream(store, tid, stream)
        if project:
            with contextlib.suppress(Exception):
                await _write_views(store, tid, stream)
    return out


async def list_events(store: Any, task_id: Any, *, kind: str = "",
                      limit: int | None = None, ascending: bool = True) -> list[dict[str, Any]]:
    """Read events from the append-only stream (newest bounded by ``limit``)."""
    tid = str(task_id or "").strip()
    if not tid:
        return []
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
    planner = fold_planner_view(events, task_id=task_id, source_seq=_int(stream.get("seq")),
                                generated_at=now)
    audit = fold_audit_view(events, task_id=task_id, source_seq=_int(stream.get("seq")),
                            generated_at=now)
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
            await _persist_stream(store, tid, stream)
            with contextlib.suppress(Exception):
                await _write_views(store, tid, stream)
        stats["seq"] = _int(stream.get("seq"))
        stats["event_count"] = len(events)
    return stats
