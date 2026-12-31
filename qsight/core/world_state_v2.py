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
* ``state_history`` is derived from the event chain: old value/status is the
  previous event for the same (entity_id, attribute).
* The event dedupe key includes the **target projection version**.  A
  transition A -> B -> A therefore emits a new event for the second A instead
  of being swallowed by the earlier A event.  The old key was value+status
  only, which made the stream lossy (replay ended on B while the projection
  held A).
* fact_state / claims / findings / credentials / sessions remain typed
  compatibility + audit read models.  The planner reads this kernel
  (``get_hot``), not the legacy tables.  Legacy writes that predate event
  emission are seeded into the stream by
  ``backfill_from_fact_state`` / ``reconcile_world_state_events``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
from collections.abc import Mapping
from typing import Any

HOT_PREDICATES = frozenset({
    "registration_state", "credential_state", "session_state",
    "login_outcome", "blocker_state", "finding_state",
})
WS_EVENT_KINDS = frozenset({"world_state_set", "world_state_invalidated"})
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
            " hot INTEGER DEFAULT 0, updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')),"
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
                       emit_event: bool = True, refresh_hot: bool = True) -> dict[str, Any]:
    """Write one state transition: append event, project row, append history.

    The event is appended before the projection so a crash between the two can
    be repaired by replaying the stream.  The whole sequence is serialised per
    (store, task).  Returns the projected row metadata plus ``event_seq``.
    """
    await ensure(store)
    tid = str(task_id or "")
    async with _state_lock(store, tid):
        eid = await _upsert_entity(store, tid, entity_kind, subject)
        val_json = _value_json(value)
        refs_list = list(evidence_refs or [])
        refs_json = json.dumps(refs_list, ensure_ascii=False)
        old_row = await store._fetchone(
            "SELECT value_json,status,version,source_event_seq FROM world_state "
            "WHERE task_id=? AND entity_id=? AND attribute=?", (tid, eid, predicate))
        # sqlite3.Row has no .get(); materialise it (the old ``(old or {}).get``
        # raised on every second write to the same key, silently dropping
        # state_history rows because callers suppress exceptions).
        old = dict(old_row) if old_row is not None else {}
        version = int(old.get("version") or 0) + 1
        event_seq = 0
        if emit_event:
            with contextlib.suppress(Exception):
                from qsight.core import evidence_events as _ev
                payload = {
                    "entity_id": eid, "subject": subject, "attribute": predicate,
                    "value": value, "status": status,
                    "evidence_refs": refs_list, "source": source,
                    "confidence": float(confidence), "entity_kind": entity_kind,
                    "version": int(version),
                }
                ev = await _ev.append_event(
                    store, tid,
                    "world_state_set" if status != "refuted" else "world_state_invalidated",
                    payload, actor="world_state", ref=source,
                    dedupe_key=_event_dedupe_key(eid, predicate, version, value, status))
                event_seq = int(ev.get("seq") or 0)
            # Exact retry of a transition already applied by another writer:
            # do not duplicate world_state/state_history writes.
            if (event_seq and old
                    and int(old.get("source_event_seq") or 0) == event_seq
                    and int(old.get("version") or 0) == version
                    and str(old.get("value_json") or "") == val_json
                    and str(old.get("status") or "") == status):
                if refresh_hot:
                    await rebuild_hot(store, tid)
                return {"entity_id": eid, "attribute": predicate, "status": status,
                        "version": version, "event_seq": event_seq, "deduped": True}
        await store._exec(
            "INSERT INTO world_state(task_id,entity_id,attribute,value_json,status,confidence,"
            "version,evidence_refs,source_event_seq,updated_at) VALUES(?,?,?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now')) "
            "ON CONFLICT(task_id,entity_id,attribute) DO UPDATE SET value_json=excluded.value_json,"
            " status=excluded.status, confidence=excluded.confidence, version=excluded.version,"
            " evidence_refs=excluded.evidence_refs, source_event_seq=excluded.source_event_seq,"
            " updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
            (tid, eid, predicate, val_json, status, float(confidence), version,
             refs_json, event_seq))
        await store._exec(
            "INSERT INTO state_history(task_id,entity_id,attribute,old_value_json,new_value_json,"
            "old_status,new_status,reason,evidence_refs,event_seq) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (tid, eid, predicate, str(old.get("value_json") or ""), val_json,
             str(old.get("status") or ""), status, str(source or "")[:300], refs_json,
             event_seq))
        if refresh_hot:
            await rebuild_hot(store, tid)
        return {"entity_id": eid, "attribute": predicate, "status": status,
                "version": version, "event_seq": event_seq}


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
        return 0
    if existing > 0:
        from qsight.core import world_state_replay as _rp
        with contextlib.suppress(Exception):
            await _rp.reconcile_world_state_events(store, tid)
        with contextlib.suppress(Exception):
            await reconcile_sessions(store, tid, refresh_hot=True)
        return 0
    n = 0
    rows = await store._fetchall("SELECT * FROM fact_state WHERE task_id=?", (tid,)) or []
    for r in rows:
        try:
            val = json.loads(r["value"] or "")
        except Exception:                                          # noqa: BLE001
            val = {"text": r["value"]}
        await record_state(
            store, tid, subject=r["subject"], predicate=r["predicate"], value=val,
            status=r["status"], evidence_refs=json.loads(r["evidence_refs"] or "[]"),
            source=f"fact_state:{r['state_key']}", confidence=float(r["confidence"] or 0.5),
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
            await record_state(
                store, tid, subject=f"finding:{f['id']}", predicate="finding_state",
                value={"severity": f["severity"], "verify": f["verify_state"],
                       "impact": f["impact_state"], "status": f["status"]},
                status=("refuted" if str(f["verify_state"]) == "not_reproduced" else "active"),
                evidence_refs=[f"finding:{f['id']}"], source=f"finding:{f['id']}",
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
    return await _replay.rebuild_world_state_from_events(
        store, task_id, clear=clear, verify=verify, expected=expected,
        history_mode=history_mode)


#: Short alias used by callers/tests.
rebuild_from_events = rebuild_world_state_from_events


async def reconcile_world_state_events(store: Any, task_id: str, *,
                                       dry_run: bool = False) -> dict[str, Any]:
    """Append corrective events so replay reproduces the current projection.

    Only needed for legacy drift (events lost to the old value-only dedupe, or
    rows written while event emission was disabled).  Safe to run repeatedly.
    """
    from qsight.core import world_state_replay as _replay
    return await _replay.reconcile_world_state_events(store, task_id, dry_run=dry_run)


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


__all__ = ["HOT_PREDICATES", "WS_EVENT_KINDS", "ensure", "record_state", "rebuild_hot",
           "get_hot", "backfill_from_fact_state", "session_state_value",
           "project_session", "reconcile_sessions", "rebuild_world_state_from_events",
           "rebuild_from_events", "reconcile_world_state_events", "snapshot_world_state",
           "diff_world_state", "verify_world_state_against_events"]
