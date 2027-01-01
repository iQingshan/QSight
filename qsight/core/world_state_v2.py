"""Canonical world-state kernel: entities + world_state + state_history +
hot_working_set, backed by the existing evidence_events append-only stream.

Event-sourcing contract (see also ``qsight.core.world_state_replay``)
----------------------------------------------------------------------
* ``world_state_set`` / ``world_state_invalidated`` are the **initial state**
  and **transition** events of this kernel.  Every payload carries the full
  target state: entity_id / subject / attribute / value / status /
  evidence_refs / source, plus confidence / entity_kind / version.  ``value_json``
  may be carried verbatim for rows imported from legacy projections.  A replay
  therefore never needs the fact_state / claims / findings / credentials /
  sessions tables.
* ``world_state_evidence`` is the **evidence-only** event: a re-observation of
  the *same* value + status merges evidence_refs / confidence / authority
  without bumping the version or writing state_history.  Its payload carries
  the full merged state (same version) so replay restores the merged refs.
* ``state_history`` is derived from the event chain: old value/status is the
  previous event for the same (entity_id, attribute).
* The event dedupe key includes the **target projection version**.  A
  transition A -> B -> A therefore emits a new event for the second A instead
  of being swallowed by the earlier A event.  The old key was value+status
  only, which made the stream lossy (replay ended on B while the projection
  held A).
* Authority (``world_state.authority``, 1=observation/fact, 2=finding
  candidate, 3=proof/verified/system invalidation) fences attribution: a
  lower-authority write can never change the value/status/confidence of a
  higher-authority row, while a higher/equal authority may transition.  Only
  identical value+status re-observations (any authority) may add evidence refs.
* fact_state / claims / findings / credentials / sessions remain typed
  compatibility + audit read models.  The planner reads this kernel
  (``get_hot``), not the legacy tables.  Legacy writes that predate event
  emission are seeded into the stream by
  ``backfill_from_fact_state`` / ``reconcile_world_state_events``.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import json
import logging
from collections.abc import Mapping
from typing import Any

logger = logging.getLogger(__name__)

HOT_PREDICATES = frozenset({
    "registration_state", "credential_state", "session_state",
    "login_outcome", "blocker_state", "finding_state",
})
WS_TRANSITION_KINDS = frozenset({"world_state_set", "world_state_invalidated"})
WS_EVIDENCE_KIND = "world_state_evidence"
WS_EVENT_KINDS = WS_TRANSITION_KINDS | {WS_EVIDENCE_KIND}

#: Authority levels.  1 = observation / fact, 2 = finding candidate,
#: 3 = proof / verified / system invalidation.  A lower-authority write may
#: not change value/status/confidence of a higher-authority row.
AUTHORITY_OBSERVATION = 1
AUTHORITY_FINDING = 2
AUTHORITY_PROOF = 3
AUTHORITY_MAX = 3
#: Source kinds used by ``fact_state.ingest`` -> authority.
_SOURCE_AUTHORITY: dict[str, int] = {
    "fact": AUTHORITY_OBSERVATION,
    "observation": AUTHORITY_OBSERVATION,
    "session": AUTHORITY_OBSERVATION,
    "credential": AUTHORITY_OBSERVATION,
    "finding": AUTHORITY_FINDING,
    "candidate": AUTHORITY_FINDING,
    "report": AUTHORITY_FINDING,
    "proof": AUTHORITY_PROOF,
    "proof_object": AUTHORITY_PROOF,
    "verified": AUTHORITY_PROOF,
    "verification": AUTHORITY_PROOF,
    "invalidation": AUTHORITY_PROOF,
    "system": AUTHORITY_PROOF,
}
#: Marker stored in ``world_state_migrations`` once the authority backfill ran.
_AUTHORITY_MIGRATION = "world_state.authority_v1"
#: Session states considered "live/open"; everything else is projected as
#: refuted so it stays visible in world_state but leaves the hot working set.
_SESSION_ACTIVE_STATES = frozenset({
    "open", "active", "connected", "established", "running", "ready", "valid",
})

#: Serialise append + projection + history per (store, task) so event order and
#: world_state.version order cannot diverge under concurrent writers.
_STATE_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}
#: (id(store), task_id) whose legacy drift has already been reconciled once in
#: this process (the first canonical read after a restart repairs it).
_AUTO_RECONCILED: set[tuple[int, str]] = set()


def _state_lock(store: Any, task_id: str) -> asyncio.Lock:
    key = (id(store), str(task_id or ""))
    lock = _STATE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _STATE_LOCKS[key] = lock
    return lock


def _value_json(value: Any) -> str:
    """Canonical value_json encoding shared with the replay fold."""
    if isinstance(value, str):
        return json.dumps({"text": value}, ensure_ascii=False)
    return json.dumps(value, ensure_ascii=False)


def _decode_stored_value(raw: Any) -> Any:
    """world_state.value_json -> the logical value (mirrors replay decoding)."""
    text = str(raw if raw is not None else "{}")
    try:
        val = json.loads(text or "{}")
    except Exception:                                              # noqa: BLE001
        return {"text": text}
    if isinstance(val, Mapping) and set(val.keys()) == {"text"} and isinstance(val["text"], str):
        return val["text"]
    return val


def _norm_authority(value: Any, default: int = AUTHORITY_OBSERVATION) -> int:
    try:
        auth = int(value)
    except (TypeError, ValueError):
        auth = int(default)
    return max(AUTHORITY_OBSERVATION, min(AUTHORITY_MAX, auth))


def authority_for_source_kind(source_kind: Any) -> int:
    """Map a ``fact_state`` source kind to world-state authority.

    fact/observation -> 1, finding candidate -> 2, proof/verified -> 3.
    Unknown kinds stay observations (1) so an unrecognised origin can never
    overwrite verified state.
    """
    key = str(source_kind or "").strip().lower()
    return _SOURCE_AUTHORITY.get(key, AUTHORITY_OBSERVATION)


def _infer_legacy_authority(predicate: Any, value: Any = None, status: Any = "",
                            value_json: Any = None) -> int:
    """Authority for rows/events that predate the authority field.

    * verified / impact-proven / ``verified/`` finding_state -> 3
    * refuted finding_state (legacy system invalidation) -> 3
    * any other finding_state assertion -> 2
    * everything else -> 1

    Used by the ``ensure()`` migration and by replay of legacy events so the
    migrated projection and the folded stream stay identical.
    """
    if str(predicate or "") != "finding_state":
        return AUTHORITY_OBSERVATION
    decoded = _decode_stored_value(value_json) if value_json not in (None, "") else value
    verify = ""
    text = ""
    if isinstance(decoded, Mapping):
        verify = str(decoded.get("verify") or decoded.get("verify_state") or "")
        text = str(decoded.get("text") or "")
    elif decoded is not None:
        text = str(decoded)
    if verify in ("verified", "impact-proven", "proven"):
        return AUTHORITY_PROOF
    if text.startswith("verified/") or "verified/" in text:
        return AUTHORITY_PROOF
    if str(status or "") == "refuted":
        return AUTHORITY_PROOF
    return AUTHORITY_FINDING


def _refs_list(raw: Any) -> list[Any]:
    """Parse evidence_refs from a JSON string / list without raising."""
    if isinstance(raw, (list, tuple)):
        return list(raw)
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            got = json.loads(raw)
            if isinstance(got, list):
                return got
    return []


def _merge_refs(first: Any, second: Any) -> list[Any]:
    """Order-stable union of evidence refs: first-seen order, deduplicated."""
    out: list[Any] = []
    seen: set[str] = set()
    for ref in list(first or []) + list(second or []):
        if isinstance(ref, str):
            key = ref
        else:
            try:
                key = json.dumps(ref, ensure_ascii=False, sort_keys=True, default=str)
            except Exception:                                      # noqa: BLE001
                key = repr(ref)
        if key in seen:
            continue
        seen.add(key)
        out.append(ref)
    return out


def _confidence(value: Any, default: float = 0.6) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _same_state(old: Mapping[str, Any], val_json: str, value: Any, status: str) -> bool:
    """True when the incoming write re-observes the stored value + status."""
    if str(old.get("status") or "") != str(status or ""):
        return False
    old_raw = str(old.get("value_json") or "")
    if old_raw == str(val_json or ""):
        return True
    try:
        old_val = _decode_stored_value(old_raw)
        return (json.dumps(old_val, ensure_ascii=False, sort_keys=True, default=str)
                == json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))
    except Exception:                                              # noqa: BLE001
        return False


def _event_dedupe_key(eid: str, predicate: str, version: int, value: Any,
                      status: str) -> str:
    """Dedupe key that is unique per *transition* (target version).

    Retries/concurrent writers that target the same version+value+status
    collapse; a later transition back to a previous value gets a new version
    and therefore a new event.
    """
    try:
        canon = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:                                              # noqa: BLE001
        canon = repr(value)
    digest = hashlib.sha1(canon.encode("utf-8", "ignore")).hexdigest()[:16]
    return f"ws:v{int(version)}:{eid}:{predicate}:{digest}:{status}"


def _evidence_dedupe_key(eid: str, predicate: str, version: int, value_json: str,
                         status: str, refs: list[Any], confidence: float,
                         authority: int) -> str:
    """Dedupe key for an evidence-merge event (same version, new evidence)."""
    canon = json.dumps(
        [eid, predicate, int(version), str(value_json), str(status), list(refs),
         round(float(confidence), 6), int(authority)],
        ensure_ascii=False, sort_keys=True, default=str)
    digest = hashlib.sha1(canon.encode("utf-8", "ignore")).hexdigest()[:16]
    return f"ws:evidence:v{int(version)}:{eid}:{predicate}:{digest}"


async def ensure(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS entities(entity_id TEXT PRIMARY KEY, task_id TEXT,"
            " kind TEXT, canonical_key TEXT, attrs_json TEXT DEFAULT '{}',"
            " first_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')), last_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        await store._exec(
            "CREATE TABLE IF NOT EXISTS world_state(task_id TEXT, entity_id TEXT,"
            " attribute TEXT, value_json TEXT DEFAULT '{}', status TEXT DEFAULT 'active',"
            " confidence REAL DEFAULT 0.5, version INTEGER DEFAULT 1,"
            " evidence_refs TEXT DEFAULT '[]', source_event_seq INTEGER DEFAULT 0,"
            " hot INTEGER DEFAULT 0, authority INTEGER DEFAULT 1,"
            " updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')),"
            " PRIMARY KEY(task_id,entity_id,attribute))")
        await store._exec(
            "CREATE TABLE IF NOT EXISTS state_history(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " task_id TEXT, entity_id TEXT, attribute TEXT, old_value_json TEXT,"
            " new_value_json TEXT, old_status TEXT, new_status TEXT, reason TEXT DEFAULT '',"
            " evidence_refs TEXT DEFAULT '[]', event_seq INTEGER DEFAULT 0,"
            " created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        await store._exec(
            "CREATE TABLE IF NOT EXISTS hot_working_set(task_id TEXT PRIMARY KEY,"
            " snapshot_id TEXT, prefix_version INTEGER DEFAULT 1, tail_seq INTEGER DEFAULT 0,"
            " state_keys TEXT DEFAULT '[]', finding_ids TEXT DEFAULT '[]',"
            " evidence_refs TEXT DEFAULT '[]', payload TEXT DEFAULT '{}',"
            " built_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
    await _ensure_authority(store)


async def _ensure_authority(store: Any) -> None:
    """Add + backfill ``world_state.authority`` once (idempotent migration).

    Migration rules (legacy rows without authority):
    * verified / impact-proven / ``verified/`` finding_state -> 3;
    * refuted finding_state (legacy system invalidation) -> 3;
    * other finding_state assertions -> 2 (finding candidate);
    * everything else -> 1.

    The same inference is applied by the replay fold to events that predate
    the authority field, so a migrated projection and its event stream agree.
    """
    if getattr(store, "_ws_authority_ready", False):
        return
    try:
        await store._exec(
            "CREATE TABLE IF NOT EXISTS world_state_migrations(name TEXT PRIMARY KEY,"
            " applied_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        cols = await store._fetchall("PRAGMA table_info(world_state)") or []
        names = {str(dict(c).get("name") or "") for c in cols}
        if "authority" not in names:
            with contextlib.suppress(Exception):
                await store._exec(
                    "ALTER TABLE world_state ADD COLUMN authority INTEGER DEFAULT 1")
        done = await store._fetchone(
            "SELECT name FROM world_state_migrations WHERE name=?", (_AUTHORITY_MIGRATION,))
        if done is None:
            rows = await store._fetchall(
                "SELECT task_id,entity_id,attribute,value_json,status,authority FROM world_state"
            ) or []
            for r in rows:
                d = dict(r)
                wanted = _infer_legacy_authority(
                    d.get("attribute"), status=d.get("status"), value_json=d.get("value_json"))
                if _norm_authority(d.get("authority")) != wanted:
                    await store._exec(
                        "UPDATE world_state SET authority=? WHERE task_id=? AND entity_id=?"
                        " AND attribute=?",
                        (wanted, d.get("task_id"), d.get("entity_id"), d.get("attribute")))
            await store._exec(
                "INSERT OR IGNORE INTO world_state_migrations(name) VALUES(?)",
                (_AUTHORITY_MIGRATION,))
        with contextlib.suppress(Exception):
            setattr(store, "_ws_authority_ready", True)
    except Exception:                                              # noqa: BLE001
        # Never break state writes because the best-effort migration failed;
        # record_state still writes the authority column if it exists.
        logger.warning("world_state authority migration failed", exc_info=True)


def _entity_id(kind: str, key: str) -> str:
    return f"{kind}:{str(key or 'global').strip()[:160]}"


async def _upsert_entity(store: Any, task_id: str, kind: str, key: str,
                         attrs: dict | None = None) -> str:
    eid = _entity_id(kind, key)
    with contextlib.suppress(Exception):
        await store._exec(
            "INSERT INTO entities(entity_id,task_id,kind,canonical_key,attrs_json) "
            "VALUES(?,?,?,?,?) ON CONFLICT(entity_id) DO UPDATE SET "
            "task_id=excluded.task_id, kind=excluded.kind, canonical_key=excluded.canonical_key,"
            " last_seen=strftime('%Y-%m-%dT%H:%M:%S+00:00','now'), attrs_json=excluded.attrs_json",
            (eid, task_id, kind, str(key)[:180], json.dumps(attrs or {}, ensure_ascii=False)))
    return eid


async def record_state(store: Any, task_id: str, *, subject: str,
                       predicate: str, value: Any, status: str = "active",
                       evidence_refs: Any = (), source: str = "",
                       entity_kind: str = "state", confidence: float = 0.6,
                       authority: int = AUTHORITY_OBSERVATION,
                       emit_event: bool = True, refresh_hot: bool = True) -> dict[str, Any]:
    """Write one state observation: transition, evidence merge, or fenced no-op.

    The event is appended before the projection so a crash between the two can
    be repaired by replaying the stream.  The whole sequence is serialised per
    (store, task).

    Semantics by authority (1=observation/fact, 2=finding candidate,
    3=proof/verified/system invalidation):

    * **same value + status** -> evidence merge (any authority): union
      ``evidence_refs`` order-stably, ``confidence=max``,
      ``authority=max``; version is unchanged, no ``state_history`` row is
      written, and a ``world_state_evidence`` event (full merged state, same
      version) is appended when something changed.  The control-plane hook is
      not called.
    * **different value/status, lower authority than the stored row** ->
      suppressed: value/status/confidence/version are untouched and nothing is
      emitted.
    * **different value/status, higher/equal authority** -> normal transition:
      new version, one event (``world_state_set``/``world_state_invalidated``),
      one history row, and (after the state lock is released) the lazy
      control-plane hook ``on_state_committed``.

    Returns the projected row metadata plus ``event_seq`` and ``authority``.
    Evidence merges set ``evidence_merged=True``; fenced writes set
    ``blocked=True``.
    """
    await ensure(store)
    tid = str(task_id or "")
    auth = _norm_authority(authority)
    incoming_refs = list(evidence_refs or [])
    committed: dict[str, Any] | None = None
    result: dict[str, Any]
    async with _state_lock(store, tid):
        eid = await _upsert_entity(store, tid, entity_kind, subject)
        val_json = _value_json(value)
        refs_json = json.dumps(incoming_refs, ensure_ascii=False)
        old_row = await store._fetchone(
            "SELECT value_json,status,confidence,version,evidence_refs,source_event_seq,"
            "authority FROM world_state "
            "WHERE task_id=? AND entity_id=? AND attribute=?", (tid, eid, predicate))
        # sqlite3.Row has no .get(); materialise it (the old ``(old or {}).get``
        # raised on every second write to the same key, silently dropping
        # state_history rows because callers suppress exceptions).
        old = dict(old_row) if old_row is not None else {}
        old_auth = _norm_authority(old.get("authority")) if old else 0
        if old and _same_state(old, val_json, value, status):
            # Re-observation: merge evidence only (no version bump / history).
            result = await _merge_evidence_locked(
                store, tid, eid=eid, subject=subject, predicate=predicate, old=old,
                status=status, incoming_refs=incoming_refs, source=source,
                entity_kind=entity_kind, confidence=confidence, authority=auth,
                emit_event=emit_event, refresh_hot=refresh_hot)
        elif old and auth < old_auth:
            # Lower authority may not change value/status/confidence.
            result = {
                "entity_id": eid, "attribute": predicate,
                "status": str(old.get("status") or ""),
                "version": int(old.get("version") or 0),
                "event_seq": int(old.get("source_event_seq") or 0),
                "authority": old_auth,
                "evidence_refs": _refs_list(old.get("evidence_refs")),
                "blocked": True, "reason": "lower_authority",
                "requested_authority": auth,
            }
        else:
            version = int(old.get("version") or 0) + 1
            event_seq = 0
            if emit_event:
                with contextlib.suppress(Exception):
                    from qsight.core import evidence_events as _ev
                    payload = {
                        "entity_id": eid, "subject": subject, "attribute": predicate,
                        "value": value, "status": status,
                        "evidence_refs": incoming_refs, "source": source,
                        "confidence": float(confidence), "entity_kind": entity_kind,
                        "version": int(version), "authority": auth,
                    }
                    ev = await _ev.append_event(
                        store, tid,
                        "world_state_set" if status != "refuted" else "world_state_invalidated",
                        payload, actor="world_state", ref=source,
                        dedupe_key=_event_dedupe_key(eid, predicate, version, value, status))
                    event_seq = int(ev.get("seq") or 0)
                # Exact retry of a transition already applied by another writer:
                # do not duplicate world_state/state_history writes (or re-fire
                # the control-plane hook).
                if (event_seq and old
                        and int(old.get("source_event_seq") or 0) == event_seq
                        and int(old.get("version") or 0) == version
                        and str(old.get("value_json") or "") == val_json
                        and str(old.get("status") or "") == status):
                    if refresh_hot:
                        await rebuild_hot(store, tid)
                    result = {"entity_id": eid, "attribute": predicate, "status": status,
                              "version": version, "event_seq": event_seq,
                              "authority": auth, "deduped": True}
                else:
                    result, committed = await _apply_transition_locked(
                        store, tid, eid=eid, subject=subject, predicate=predicate,
                        value=value, val_json=val_json, status=status,
                        refs_json=refs_json, source=source, confidence=confidence,
                        authority=auth,
                        old=old, version=version, event_seq=event_seq,
                        refresh_hot=refresh_hot)
            else:
                result, committed = await _apply_transition_locked(
                    store, tid, eid=eid, subject=subject, predicate=predicate,
                    value=value, val_json=val_json, status=status,
                    refs_json=refs_json, source=source, confidence=confidence,
                    authority=auth,
                    old=old, version=version, event_seq=0,
                    refresh_hot=refresh_hot)
    # Control-plane reaction runs OUTSIDE the state lock and only for a real
    # committed transition (never for evidence merges / fenced writes).
    if committed is not None:
        await _notify_state_committed(store, tid, **committed)
    return result


async def _apply_transition_locked(store: Any, tid: str, *, eid: str, subject: str,
                                   predicate: str, value: Any, val_json: str, status: str,
                                   refs_json: str, source: str,
                                   confidence: float, authority: int,
                                   old: Mapping[str, Any], version: int, event_seq: int,
                                   refresh_hot: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    """Project a real transition + history row.  Caller holds the state lock."""
    await store._exec(
        "INSERT INTO world_state(task_id,entity_id,attribute,value_json,status,confidence,"
        "version,evidence_refs,source_event_seq,authority,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now')) "
        "ON CONFLICT(task_id,entity_id,attribute) DO UPDATE SET value_json=excluded.value_json,"
        " status=excluded.status, confidence=excluded.confidence, version=excluded.version,"
        " evidence_refs=excluded.evidence_refs, source_event_seq=excluded.source_event_seq,"
        " authority=excluded.authority, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
        (tid, eid, predicate, val_json, status, float(confidence), version,
         refs_json, event_seq, int(authority)))
    await store._exec(
        "INSERT INTO state_history(task_id,entity_id,attribute,old_value_json,new_value_json,"
        "old_status,new_status,reason,evidence_refs,event_seq) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (tid, eid, predicate, str(old.get("value_json") or ""), val_json,
         str(old.get("status") or ""), status, str(source or "")[:300], refs_json,
         event_seq))
    if refresh_hot:
        await rebuild_hot(store, tid)
    result = {"entity_id": eid, "attribute": predicate, "status": status,
              "version": version, "event_seq": event_seq, "authority": int(authority)}
    committed = {"subject": subject, "predicate": predicate, "value": value,
                 "status": status, "version": version}
    return result, committed


async def _merge_evidence_locked(store: Any, tid: str, *, eid: str, subject: str,
                                 predicate: str, old: Mapping[str, Any],
                                 status: str, incoming_refs: list[Any], source: str,
                                 entity_kind: str, confidence: float, authority: int,
                                 emit_event: bool, refresh_hot: bool) -> dict[str, Any]:
    """Merge evidence for a same-value + same-status re-observation.

    Caller holds the state lock.  Version is unchanged and no state_history row
    is written.  When refs/confidence/authority actually change, a
    ``world_state_evidence`` event carrying the full merged state (same
    version) is appended so replay restores the merged refs.
    """
    version = int(old.get("version") or 1)
    old_raw = str(old.get("value_json") or "{}")
    old_refs = _refs_list(old.get("evidence_refs"))
    merged_refs = _merge_refs(old_refs, incoming_refs)
    old_conf = _confidence(old.get("confidence"), 0.6)
    new_conf = max(old_conf, _confidence(confidence, old_conf))
    old_auth = _norm_authority(old.get("authority"))
    new_auth = max(old_auth, int(authority))
    old_seq = int(old.get("source_event_seq") or 0)
    if merged_refs == old_refs and new_conf == old_conf and new_auth == old_auth:
        return {"entity_id": eid, "attribute": predicate, "status": status,
                "version": version, "event_seq": old_seq, "authority": new_auth,
                "evidence_refs": merged_refs, "evidence_merged": True,
                "deduped": True}
    event_seq = old_seq
    if emit_event:
        with contextlib.suppress(Exception):
            from qsight.core import evidence_events as _ev
            payload = {
                "entity_id": eid, "subject": subject, "attribute": predicate,
                "value": _decode_stored_value(old_raw), "value_json": old_raw,
                "status": status, "evidence_refs": merged_refs, "source": source,
                "confidence": new_conf, "entity_kind": entity_kind,
                "version": int(version), "authority": new_auth,
                "evidence_merge": True,
                "added_refs": [r for r in merged_refs if r not in old_refs],
            }
            ev = await _ev.append_event(
                store, tid, WS_EVIDENCE_KIND, payload, actor="world_state",
                ref=source,
                dedupe_key=_evidence_dedupe_key(
                    eid, predicate, version, old_raw, status, merged_refs,
                    new_conf, new_auth))
            seq = int(ev.get("seq") or 0)
            if seq:
                event_seq = seq
    await store._exec(
        "UPDATE world_state SET evidence_refs=?, confidence=?, authority=?,"
        " source_event_seq=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
        " WHERE task_id=? AND entity_id=? AND attribute=?",
        (json.dumps(merged_refs, ensure_ascii=False), new_conf, new_auth,
         event_seq, tid, eid, predicate))
    if refresh_hot:
        await rebuild_hot(store, tid)
    return {"entity_id": eid, "attribute": predicate, "status": status,
            "version": version, "event_seq": event_seq, "authority": new_auth,
            "evidence_refs": merged_refs, "evidence_merged": True}


async def _notify_state_committed(store: Any, task_id: str, *, subject: str,
                                  predicate: str, value: Any, status: str,
                                  version: int) -> None:
    """Lazily inform the control plane after a committed transition.

    Called without holding the state lock.  Control-plane failures are logged
    and swallowed so they can never break a state write.
    """
    if not str(task_id or ""):
        return
    try:
        from qsight.core import control_plane as _cp
        await _cp.on_state_committed(
            store, task_id, subject=subject, predicate=predicate, value=value,
            status=status, version=int(version))
    except Exception:                                              # noqa: BLE001
        logger.debug(
            "world_state: on_state_committed hook failed for %s/%s",
            subject, predicate, exc_info=True)


# --------------------------------------------------------------------------- #
# Sessions: open / update / close / direct SQL reconciliation
# --------------------------------------------------------------------------- #
def session_state_value(row: Any) -> dict[str, Any]:
    """Safe summary of a sessions row for world_state/hot/events.

    Never includes cookie values, tokens, Authorization headers or
    storage_state secrets -- only counts/keys/booleans.  ``session_id`` is part
    of the value so it stays visible in world_state and the hot snapshot.
    """
    d = dict(row) if isinstance(row, Mapping) else {}
    try:
        sid = int(d.get("id") or d.get("session_id") or 0)
    except Exception:                                              # noqa: BLE001
        sid = 0
    data = d.get("data")
    if isinstance(data, str):
        try:
            data = json.loads(data or "{}")
        except Exception:                                          # noqa: BLE001
            data = {}
    if not isinstance(data, Mapping):
        data = {}
    cookies = data.get("cookies")
    headers = data.get("headers")
    return {
        "session_id": sid,
        "kind": str(d.get("kind") or "http")[:20],
        "target": str(d.get("target") or "")[:300],
        "label": str(d.get("label") or "")[:120],
        "state": str(d.get("state") or "open")[:30],
        "data_keys": sorted(str(k) for k in data.keys())[:20],
        "cookie_count": len(cookies) if isinstance(cookies, Mapping) else 0,
        "header_names": sorted(str(k) for k in headers.keys())[:20]
        if isinstance(headers, Mapping) else [],
        "has_storage_state": bool(data.get("storage_state")),
        "has_url": bool(data.get("url")),
    }


def _session_status(value: Mapping[str, Any]) -> str:
    state = str(value.get("state") or "").strip().lower()
    return "active" if state in _SESSION_ACTIVE_STATES else "refuted"


async def project_session(store: Any, task_id: str, row: Any, *,
                          emit_event: bool = True, refresh_hot: bool = True,
                          force: bool = False) -> dict[str, Any]:
    """Project one sessions-table row into world_state (+ event) idempotently.

    ``update_session`` / ``add_session`` call this after their SQL write, so
    every write path (including browser_bridge / toolkit / sessions.flush and
    sessions.close, which all funnel through update_session) reaches the
    kernel.  When the projected summary/status is already current AND backed by
    an event, no new event is emitted (cookie-value-only churn must not flood
    the stream or bump the version).
    """
    await ensure(store)
    d = dict(row) if isinstance(row, Mapping) else {}
    sid = int(d.get("id") or 0)
    if not sid:
        return {}
    tid = str(task_id or d.get("task_id") or "")
    desired = session_state_value(d)
    status = _session_status(desired)
    entity_id = _entity_id("session", f"session:{sid}")
    cur = await store._fetchone(
        "SELECT value_json,status,source_event_seq,version FROM world_state "
        "WHERE task_id=? AND entity_id=? AND attribute='session_state'",
        (tid, entity_id))
    if cur is not None and not force:
        try:
            cur_val = json.loads(cur["value_json"] or "{}")
        except Exception:                                          # noqa: BLE001
            cur_val = None
        if (cur_val == desired and str(cur["status"]) == status
                and int(cur["source_event_seq"] or 0) > 0):
            return {"entity_id": entity_id, "attribute": "session_state",
                    "status": status, "version": int(cur["version"] or 0),
                    "skipped": True}
    res = await record_state(
        store, tid, subject=f"session:{sid}", predicate="session_state",
        value=desired, status=status, evidence_refs=[f"session:{sid}"],
        source=f"session:{sid}", entity_kind="session",
        emit_event=emit_event, refresh_hot=refresh_hot)
    res = dict(res)
    res["skipped"] = False
    return res


async def reconcile_sessions(store: Any, task_id: str, *,
                             refresh_hot: bool = True) -> int:
    """Close the gap left by any *direct SQL* write to ``sessions``.

    Scans the sessions table and re-projects every row whose world_state
    summary/status is missing, stale or not backed by an event.  Also marks
    world_state session rows whose sessions row vanished as refuted/missing.
    Returns the number of rows written (0 = already consistent).
    """
    await ensure(store)
    tid = str(task_id or "")
    rows = await store._fetchall("SELECT * FROM sessions WHERE task_id=?", (tid,)) or []
    seen: set[str] = set()
    n = 0
    for row in rows:
        d = dict(row)
        seen.add(_entity_id("session", f"session:{int(d.get('id') or 0)}"))
        res = await project_session(store, tid, d, refresh_hot=False)
        if res and not res.get("skipped"):
            n += 1
    # Orphan world_state rows (session deleted with direct SQL).
    ws_rows = await store._fetchall(
        "SELECT entity_id,status FROM world_state WHERE task_id=? AND attribute='session_state'",
        (tid,)) or []
    for r in ws_rows:
        eid = str(r["entity_id"] or "")
        if eid in seen or str(r["status"]) != "active":
            continue
        try:
            sid = int(eid.rsplit(":", 1)[-1])
        except Exception:                                          # noqa: BLE001
            sid = 0
        with contextlib.suppress(Exception):
            await record_state(
                store, tid, subject=f"session:{sid}", predicate="session_state",
                value={"session_id": sid, "state": "missing", "kind": "", "target": "",
                       "label": "", "data_keys": [], "cookie_count": 0,
                       "header_names": [], "has_storage_state": False, "has_url": False},
                status="refuted", evidence_refs=[f"session:{sid}"],
                source="session:reconcile_missing", entity_kind="session",
                refresh_hot=False)
            n += 1
    if n and refresh_hot:
        await rebuild_hot(store, tid)
    return n


async def rebuild_hot(store: Any, task_id: str, *, max_states: int = 12) -> dict[str, Any]:
    await ensure(store)
    rows = await store._fetchall(
        "SELECT entity_id,attribute,value_json,status,confidence,version,evidence_refs,"
        "source_event_seq,updated_at FROM world_state WHERE task_id=? AND status='active' "
        "ORDER BY updated_at DESC", (task_id,)) or []
    _prio = {"registration_state": 0, "blocker_state": 1, "login_outcome": 2,
             "session_state": 3, "finding_state": 4, "credential_state": 5}
    _cand = []
    for r in rows:
        if r["attribute"] not in HOT_PREDICATES:
            continue
        _e = str(r["entity_id"] or "")
        # A page path like /account or /signalr is not an authenticated
        # identity/session state; keep those in warm/cold only.
        if r["attribute"] in ("login_outcome", "session_state") and "/" in _e:
            continue
        if r["attribute"] in ("login_outcome", "session_state") and not _e.startswith(
                ("credential:", "proof:")):
            _v = str(r["value_json"] or "").lower()
            # Typed session-lifecycle rows (session:<id> / session:session:<id>)
            # keep their open/closed state in ``value.state``; do not substring-
            # filter them (a target URL containing "success" is still a session).
            if (r["status"] == "active" and not _e.startswith("session:")
                    and ("success" in _v or "established" in _v)):
                # A success/established claim is only hot when it is backed by a
                # typed credential/proof projection, not a page/fact text.
                continue
        _cand.append(dict(r))
    _cand.sort(key=lambda x: (_prio.get(x["attribute"], 9),
                              -int(x.get("version") or 0), str(x.get("updated_at") or "")))
    hot: list[dict[str, Any]] = []
    _counts: dict[str, int] = {}
    for _c in _cand:
        _a = _c["attribute"]
        _cap = 3 if _a in ("credential_state", "session_state", "finding_state") else 2
        if _counts.get(_a, 0) >= _cap:
            continue
        _counts[_a] = _counts.get(_a, 0) + 1
        hot.append(_c)
        if len(hot) >= max_states:
            break
    # Typed finding/credential projections are read models, never full free text.
    findings = await store._fetchall(
        "SELECT id,title,severity,verify_state,impact_state FROM findings WHERE task_id=? "
        "AND COALESCE(status,'')<>'merged' AND (verify_state IN ('verified','impact-proven') "
        "OR impact_state IN ('impact-proven','proven') OR severity IN ('critical','high')) "
        "ORDER BY id DESC LIMIT 6", (task_id,)) or []
    creds = await store._fetchall(
        "SELECT id,username,label,meta FROM credentials WHERE task_id=? ORDER BY id DESC LIMIT 8",
        (task_id,)) or []
    payload = {"states": [{"entity": h["entity_id"], "attribute": h["attribute"],
                           "value": json.loads(h["value_json"] or "{}"),
                           "status": h["status"], "version": h["version"],
                           "evidence_refs": json.loads(h["evidence_refs"] or "[]")}
                          for h in hot],
               "findings": [dict(f) for f in findings],
               "credentials": [{"id": c["id"], "username": c["username"], "label": c["label"]}
                               for c in creds]}
    refs = sorted({r for h in hot for r in json.loads(h.get("evidence_refs") or "[]")})
    import hashlib
    snap = hashlib.sha1(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:16]
    payload["snapshot_id"] = snap
    await store._exec(
        "INSERT INTO hot_working_set(task_id,snapshot_id,state_keys,finding_ids,evidence_refs,payload,built_at) "
        "VALUES(?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now')) ON CONFLICT(task_id) DO UPDATE SET snapshot_id=excluded.snapshot_id,"
        " state_keys=excluded.state_keys, finding_ids=excluded.finding_ids, evidence_refs=excluded.evidence_refs,"
        " payload=excluded.payload, built_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
        (task_id, snap,
         json.dumps([{"entity": h["entity_id"], "attribute": h["attribute"],
                      "value": json.loads(h["value_json"]), "status": h["status"],
                      "version": h["version"]} for h in hot], ensure_ascii=False),
         json.dumps([f["id"] for f in findings]),
         json.dumps(refs), json.dumps(payload, ensure_ascii=False)))
    return {"snapshot_id": snap, "states": hot, "findings": [dict(f) for f in findings]}


async def get_hot(store: Any, task_id: str) -> dict[str, Any]:
    inside = bool(getattr(getattr(store, "_write_lock", None), "inside", False))
    # Never take the write lock here: get_hot is called from inside
    # store._write_lock (blackboard.claim → auth_gate.analyze).  Creating
    # tables / rebuilding the snapshot are writes and must wait until the
    # caller is outside the lock; a missing row inside the lock is treated
    # as "no hot state" instead of deadlocking.
    if not inside:
        await ensure(store)
    row = await store._fetchone("SELECT payload,snapshot_id,built_at FROM hot_working_set WHERE task_id=?",
                                (task_id,))
    if not row and not inside:
        await rebuild_hot(store, task_id)
        row = await store._fetchone("SELECT payload,snapshot_id,built_at FROM hot_working_set WHERE task_id=?",
                                    (task_id,))
    try:
        out = json.loads((row or {"payload": "{}"})["payload"] or "{}")
        with contextlib.suppress(Exception):
            out.setdefault("snapshot_id", (row or {})["snapshot_id"])
        return out
    except Exception:
        return {}


#: (id(store), task_id) currently inside a verify-question reconciliation, per
#: context.  Guards against re-entrant/recursive reconciliation if a future
#: caller wires this helper into a path that itself triggers a rebuild.
_RECONCILING_VERIFY: contextvars.ContextVar[frozenset[tuple[int, str]]] = (
    contextvars.ContextVar("qsight_ws_reconciling_verify", default=frozenset()))


async def _reconcile_verify_questions_best_effort(store: Any,
                                                 task_id: str) -> dict[str, Any]:
    """Resolve still-open verify questions after a backfill/rebuild/reconcile.

    ``control_plane.reconcile_verify_questions`` is the repair path for open
    ``verify:finding:N`` questions whose verified finding state exists in
    ``findings``/``world_state`` but never fired ``on_state_committed`` (a
    replay/backfill, a proof restore, or a process that crashed between the
    state write and the hook).  It writes questions + exploration nodes +
    evidence events, so it must run **outside** ``store._write_lock``: that
    lock is not re-entrant and a nested acquisition would deadlock.  The state
    lock is already released by the replay helpers before this is called.

    Reconciliation is best effort: failures are logged and swallowed so the
    triggering state operation can never fail because the control plane is
    unavailable.  Re-entrant calls are skipped (see ``_RECONCILING_VERIFY``).
    """
    tid = str(task_id or "")
    if not tid:
        return {"resolved": []}
    lock = getattr(store, "_write_lock", None)
    if lock is not None and getattr(lock, "inside", False):
        # Caller still holds the write lock; resolving would deadlock.  The
        # normal on_state_committed hook or the next repair pass resolves it.
        logger.debug(
            "world_state: skipping verify reconcile for %s (write lock held)", tid)
        return {"resolved": [], "skipped": "write_lock_held"}
    key = (id(store), tid)
    active = _RECONCILING_VERIFY.get()
    if key in active:
        return {"resolved": [], "skipped": "reentrant"}
    token = _RECONCILING_VERIFY.set(active | {key})
    try:
        from qsight.core import control_plane as _cp
        out = await _cp.reconcile_verify_questions(store, tid)
        return out if isinstance(out, dict) else {"resolved": []}
    except Exception:                                              # noqa: BLE001
        logger.debug(
            "world_state: reconcile_verify_questions failed for %s", tid, exc_info=True)
        return {"resolved": [], "error": True}
    finally:
        _RECONCILING_VERIFY.reset(token)


async def backfill_from_fact_state(store: Any, task_id: str) -> int:
    """Project legacy tables into world_state **once**, emitting events.

    Compatibility layer rules:
    * If world-state events already exist, the event stream is authoritative:
      a missing projection is rebuilt from events (never re-projected from the
      stale legacy tables).
    * If a projection exists without events (written by the old
      ``emit_event=False`` backfill), the stream is seeded from the current
      projection via ``reconcile_world_state_events``.
    * Only when neither events nor projection exist are fact_state / findings /
      credentials / sessions / claims projected; every projected row now emits
      a ``world_state_set``/``world_state_invalidated`` event, so the result is
      replayable exactly like normal writes.
    """
    await ensure(store)
    tid = str(task_id or "")
    with contextlib.suppress(Exception):
        from qsight.core import fact_state as _fs
        await _fs.ensure_tables(store)
    with contextlib.suppress(Exception):
        from qsight.core import claims as _claims
        await _claims.ensure(store)
    try:
        from qsight.core import evidence_events as _ev
        all_events = await _ev.list_events(store, tid)
    except Exception:                                              # noqa: BLE001
        all_events = []
    ws_events = [e for e in all_events if e.get("kind") in WS_EVENT_KINDS]
    row = await store._fetchone("SELECT COUNT(*) n FROM world_state WHERE task_id=?", (tid,))
    existing = int((row or {"n": 0})["n"] or 0)
    if ws_events:
        auto_key = (id(store), tid)
        if existing == 0:
            from qsight.core import world_state_replay as _rp
            res = await _rp.rebuild_world_state_from_events(store, tid, clear=True, verify=False)
            # Direct-SQL / legacy session rows are re-projected after the
            # event rebuild (no-op when the sessions table is consistent).
            with contextlib.suppress(Exception):
                await reconcile_sessions(store, tid, refresh_hot=True)
            _AUTO_RECONCILED.add(auto_key)
            # The event replay bypasses on_state_committed; repair any open
            # verify questions whose verified finding state is now projected.
            await _reconcile_verify_questions_best_effort(store, tid)
            return int(res.get("world_state") or 0)
        # First canonical read after a process restart: repair legacy drift
        # (rows written by the old value-only dedupe / emit_event=False) once.
        # record_state now emits every transition, so later reads are no-ops.
        if auto_key not in _AUTO_RECONCILED:
            from qsight.core import world_state_replay as _rp
            with contextlib.suppress(Exception):
                await _rp.reconcile_world_state_events(store, tid)
                # reconcile() fixes world_state drift + provenance; the merge
                # rebuild then restores state_history rows the old kernel lost
                # (it never deletes projection rows).
                await _rp.rebuild_world_state_from_events(
                    store, tid, clear=False, verify=False)
                _AUTO_RECONCILED.add(auto_key)
        # Direct SQL ``UPDATE/DELETE sessions`` bypasses update_session; the
        # first canonical read (and every later one) re-projects any drift.
        with contextlib.suppress(Exception):
            await reconcile_sessions(store, tid, refresh_hot=True)
        await _reconcile_verify_questions_best_effort(store, tid)
        return 0
    if existing > 0:
        from qsight.core import world_state_replay as _rp
        with contextlib.suppress(Exception):
            await _rp.reconcile_world_state_events(store, tid)
        with contextlib.suppress(Exception):
            await reconcile_sessions(store, tid, refresh_hot=True)
        await _reconcile_verify_questions_best_effort(store, tid)
        return 0
    n = 0
    rows = await store._fetchall("SELECT * FROM fact_state WHERE task_id=?", (tid,)) or []
    for r in rows:
        try:
            val = json.loads(r["value"] or "")
        except Exception:                                          # noqa: BLE001
            val = {"text": r["value"]}
        # Legacy audit rows are projected at the authority implied by their
        # source kind, upgraded for verified/refuted finding states.
        _src_kind = str(r["source_kind"] or "") if "source_kind" in r.keys() else ""
        _auth = max(authority_for_source_kind(_src_kind),
                    _infer_legacy_authority(r["predicate"], val, r["status"]))
        await record_state(
            store, tid, subject=r["subject"], predicate=r["predicate"], value=val,
            status=r["status"], evidence_refs=json.loads(r["evidence_refs"] or "[]"),
            source=f"fact_state:{r['state_key']}", confidence=float(r["confidence"] or 0.5),
            authority=_auth,
            entity_kind=("finding" if r["predicate"] == "finding_state" else
                         "credential" if r["predicate"] == "credential_state" else "state"),
            emit_event=True, refresh_hot=False)
        n += 1
    # Typed read-model projections (not new truth): findings / credentials /
    # sessions / claims become entities + world_state rows + events.
    with contextlib.suppress(Exception):
        for f in await store._fetchall(
                "SELECT id,title,severity,verify_state,impact_state,status FROM findings WHERE task_id=?",
                (tid,)) or []:
            _fval = {"severity": f["severity"], "verify": f["verify_state"],
                     "impact": f["impact_state"], "status": f["status"]}
            _fstatus = "refuted" if str(f["verify_state"]) == "not_reproduced" else "active"
            await record_state(
                store, tid, subject=f"finding:{f['id']}", predicate="finding_state",
                value=_fval, status=_fstatus,
                evidence_refs=[f"finding:{f['id']}"], source=f"finding:{f['id']}",
                authority=_infer_legacy_authority("finding_state", _fval, _fstatus),
                entity_kind="finding", emit_event=True, refresh_hot=False)
            n += 1
        for c in await store._fetchall(
                "SELECT id,username,label,meta FROM credentials WHERE task_id=?", (tid,)) or []:
            m = json.loads(c["meta"] or "{}")
            if not str(c["username"] or "").strip() and not m.get("session_status") == "verified":
                continue
            await record_state(
                store, tid, subject=f"credential:{c['id']}", predicate="credential_state",
                value={"username": c["username"], "label": c["label"],
                       "session_status": m.get("session_status") or (
                           "candidate" if m.get("candidate") else "unknown")},
                status="active", evidence_refs=[f"credential:{c['id']}"],
                source=f"credential:{c['id']}", entity_kind="credential",
                emit_event=True, refresh_hot=False)
            n += 1
        for s in await store._fetchall(
                "SELECT * FROM sessions WHERE task_id=?", (tid,)) or []:
            res = await project_session(store, tid, dict(s), emit_event=True,
                                        refresh_hot=False)
            if res and not res.get("skipped"):
                n += 1
        for cl in await store._fetchall(
                "SELECT id,text,status,evidence_refs FROM claims WHERE task_id=?", (tid,)) or []:
            await record_state(
                store, tid, subject=f"claim:{cl['id']}", predicate="claim_state",
                value={"text": cl["text"], "status": cl["status"]},
                status="active", evidence_refs=json.loads(cl["evidence_refs"] or "[]"),
                source=f"claim:{cl['id']}", entity_kind="claim",
                emit_event=True, refresh_hot=False)
            n += 1
    await rebuild_hot(store, tid)
    await _reconcile_verify_questions_best_effort(store, tid)
    return n


# --------------------------------------------------------------------------- #
# Lazy wrappers around the replay module (avoids an import cycle)
# --------------------------------------------------------------------------- #
async def rebuild_world_state_from_events(store: Any, task_id: str, *, clear: bool = True,
                                          verify: bool = True, expected: Any = None,
                                          history_mode: str = "recovery") -> dict[str, Any]:
    """Rebuild entities/world_state/state_history/hot_working_set from events.

    ``clear=True`` deletes only this task's projections first; the event stream
    is never modified.  With ``verify=True`` the rebuilt state is diffed
    against ``expected`` (a snapshot from ``snapshot_world_state``) or, when
    omitted, against the projection as it was before the rebuild.  If there was
    no projection baseline, the result records ``diff.comparable = False``.
    """
    from qsight.core import world_state_replay as _replay
    result = await _replay.rebuild_world_state_from_events(
        store, task_id, clear=clear, verify=verify, expected=expected,
        history_mode=history_mode)
    # Replay bypasses on_state_committed (it writes projections directly), so
    # resolve any open verify questions that the restored state now proves.
    await _reconcile_verify_questions_best_effort(store, task_id)
    return result


#: Short alias used by callers/tests.
rebuild_from_events = rebuild_world_state_from_events


async def reconcile_world_state_events(store: Any, task_id: str, *,
                                       dry_run: bool = False) -> dict[str, Any]:
    """Append corrective events so replay reproduces the current projection.

    Only needed for legacy drift (events lost to the old value-only dedupe, or
    rows written while event emission was disabled).  Safe to run repeatedly.
    """
    from qsight.core import world_state_replay as _replay
    result = await _replay.reconcile_world_state_events(store, task_id, dry_run=dry_run)
    if not dry_run:
        # A dry run is read-only and must stay side-effect free; a real
        # reconciliation may have repaired verified state the hook missed.
        await _reconcile_verify_questions_best_effort(store, task_id)
    return result


async def snapshot_world_state(store: Any, task_id: str) -> dict[str, Any]:
    from qsight.core import world_state_replay as _replay
    return await _replay.snapshot_world_state(store, task_id)


def diff_world_state(expected: Any, actual: Any, *,
                     history_mode: str = "recovery") -> dict[str, Any]:
    from qsight.core import world_state_replay as _replay
    return _replay.diff_world_state(expected, actual, history_mode=history_mode)


async def verify_world_state_against_events(store: Any, task_id: str, *,
                                            history_mode: str = "recovery") -> dict[str, Any]:
    from qsight.core import world_state_replay as _replay
    return await _replay.verify_world_state_against_events(
        store, task_id, history_mode=history_mode)


__all__ = ["HOT_PREDICATES", "WS_EVENT_KINDS", "WS_TRANSITION_KINDS", "WS_EVIDENCE_KIND",
           "AUTHORITY_OBSERVATION", "AUTHORITY_FINDING", "AUTHORITY_PROOF", "AUTHORITY_MAX",
           "authority_for_source_kind", "ensure", "record_state", "rebuild_hot",
           "get_hot", "backfill_from_fact_state", "session_state_value",
           "project_session", "reconcile_sessions", "rebuild_world_state_from_events",
           "rebuild_from_events", "reconcile_world_state_events", "snapshot_world_state",
           "diff_world_state", "verify_world_state_against_events"]
