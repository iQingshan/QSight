"""Event-sourced replay, reconciliation and diffing for the world-state kernel.

The authoritative stream is ``evidence_events``.  ``world_state_set`` and
``world_state_invalidated`` events carry the whole target state, so the four
projections (``entities`` / ``world_state`` / ``state_history`` /
``hot_working_set``) can be rebuilt without reading fact_state, claims,
findings, credentials or sessions.

``world_state_evidence`` events are evidence-only re-observations of the same
value+status.  The fold merges their evidence_refs / confidence / authority
into the current row without bumping the version or emitting a state_history
row; every payload still carries the full merged state (same version), so a
rebuild restores merged evidence refs exactly.  Authority (1=observation,
2=finding candidate, 3=proof/verified/system invalidation) is persisted in
``world_state.authority``, carried in every world-state event payload and
compared by snapshot/diff; legacy rows and events without it fall back to
``world_state_v2._infer_legacy_authority``.

Public API
----------
``fold_world_state_events(events)``
    Pure fold: events (ascending seq) -> entities/world_state/state_history.
``snapshot_world_state(store, task_id)``
    JSON-serialisable snapshot of the four projections (no volatile ids/times).
``diff_world_state(expected, actual, history_mode=...)``
    Structured diff; ``history_mode="recovery"`` treats extra rebuilt history
    rows as recovered data (the legacy kernel lost history rows on multi-write
    keys) while still requiring every baseline row to be reproduced.
``rebuild_world_state_from_events(store, task_id, *, clear=True, verify=True,
expected=None)``
    Rebuild from events; with ``verify`` compares against ``expected`` or the
    pre-rebuild projection and returns the diff.
``reconcile_world_state_events(store, task_id, *, dry_run=False)``
    Legacy drift repair: append corrective events (and fix provenance pointers)
    so the current projection becomes exactly replayable.  Idempotent.
``verify_world_state_against_events(store, task_id)``
    Read-only drift check of the current projection against the stream.

The module is imported lazily by ``world_state_v2`` wrappers; it imports
``world_state_v2`` at module level (no import cycle).
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from qsight.core import world_state_v2 as _ws

WS_TRANSITION_KINDS = frozenset({"world_state_set", "world_state_invalidated"})
WS_EVIDENCE_KIND = "world_state_evidence"
WS_EVENT_KINDS = WS_TRANSITION_KINDS | {WS_EVIDENCE_KIND}

_WS_STATE_FIELDS = ("value_json", "status", "confidence", "version",
                    "evidence_refs", "source_event_seq", "authority")
_WS_COMPARE_FIELDS = ("value_json", "status", "confidence", "version",
                      "evidence_refs", "source_event_seq", "authority")


# --------------------------------------------------------------------------- #
# tolerant helpers
# --------------------------------------------------------------------------- #
def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return {str(k): v for k, v in value.items()}
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            got = json.loads(value)
            if isinstance(got, Mapping):
                return {str(k): v for k, v in got.items()}
    return {}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, str):
        raw = value.strip()
        if raw[:1] in "[{":
            with contextlib.suppress(Exception):
                got = json.loads(raw)
                if isinstance(got, list):
                    return got
                if isinstance(got, Mapping):
                    return [got]
        return [value] if raw else []
    return [value]


def _float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def _sqlite_ts(value: Any) -> str:
    """ISO event timestamp -> the ``YYYY-MM-DD HH:MM:SS`` format sqlite stores."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    with contextlib.suppress(Exception):
        dt = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(_dt.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    return raw[:19].replace("T", " ")


def _decode_value_json(raw: Any) -> Any:
    """world_state.value_json -> an event ``value`` payload (best effort)."""
    text = str(raw if raw is not None else "{}")
    try:
        val = json.loads(text or "{}")
    except Exception:                                              # noqa: BLE001
        return {"text": text}
    if isinstance(val, Mapping) and set(val.keys()) == {"text"} and isinstance(val["text"], str):
        return val["text"]
    return val


def _row_refs(row: Mapping[str, Any]) -> list[Any]:
    return _as_list(row.get("evidence_refs"))


# --------------------------------------------------------------------------- #
# pure fold
# --------------------------------------------------------------------------- #
def fold_world_state_events(events: Iterable[Mapping[str, Any]] | None, *,
                            task_id: str = "") -> dict[str, Any]:
    """Fold world-state events into entities / world_state / state_history.

    ``events`` must be the full task stream (ascending seq); non-world-state
    kinds are ignored.  Each event yields exactly one state_history row; the
    old value/status is the previous event for the same entity+attribute.
    Payloads without ``confidence`` / ``entity_kind`` / ``version`` (events
    written before those fields existed) fall back to 0.6 / the entity_id
    prefix / a per-key counter.

    ``world_state_evidence`` events are special: they only merge evidence refs
    (order-stable), ``confidence=max`` and ``authority=max`` into the current
    state, keep the same version and never append a state_history row.  Their
    payload carries the full merged state so replay restores merged refs.
    Authority is read from the payload, or inferred from the predicate/value/
    status for legacy events that predate it.
    """
    evs = sorted((dict(e) for e in (events or []) if isinstance(e, Mapping)),
                 key=lambda e: _int(e.get("seq")))
    entities: dict[str, dict[str, Any]] = {}
    state: dict[tuple[str, str], dict[str, Any]] = {}
    history: list[dict[str, Any]] = []
    applied = 0
    transitions = 0
    evidence_events = 0
    skipped = 0
    last_seq = 0
    for ev in evs:
        event_kind = str(ev.get("kind") or "")
        if event_kind not in WS_EVENT_KINDS:
            continue
        p = _mapping(ev.get("payload"))
        seq = _int(ev.get("seq"))
        last_seq = max(last_seq, seq)
        eid = str(p.get("entity_id") or "")
        attr = str(p.get("attribute") or "")
        subject = str(p.get("subject") or "")
        kind = str(p.get("entity_kind") or "")
        if not eid and subject and attr:
            eid = _ws._entity_id(kind or "state", subject)
        if not eid or not attr:
            skipped += 1
            continue
        if not kind:
            kind = eid.split(":", 1)[0] if ":" in eid else "state"
        if not subject:
            subject = eid.split(":", 1)[1] if ":" in eid else eid
        entities[eid] = {
            "entity_id": eid, "task_id": str(task_id or ""), "kind": kind,
            "canonical_key": subject[:180], "attrs_json": "{}",
        }
        key = (eid, attr)
        old = state.get(key) or {}
        ts = _sqlite_ts(ev.get("ts"))
        raw_vj = p.get("value_json")
        has_value_json = isinstance(raw_vj, str) and bool(raw_vj.strip())

        if event_kind == WS_EVIDENCE_KIND:
            # Evidence-only re-observation: merge refs/confidence/authority,
            # keep version, no history row.
            if has_value_json:
                val_json = raw_vj
            elif old.get("value_json"):
                val_json = str(old["value_json"])
            else:
                val_json = _ws._value_json(p.get("value"))
            status = str(p.get("status") or old.get("status") or "active")
            refs = _ws._merge_refs(
                _ws._refs_list(old.get("evidence_refs")),
                _as_list(p.get("evidence_refs")))
            refs_json = json.dumps(refs, ensure_ascii=False)
            old_conf = _float(old.get("confidence"), 0.6) if old else 0.6
            confidence = max(old_conf, _float(p.get("confidence"), old_conf))
            old_auth = _int(old.get("authority"), 0) if old else 0
            ev_auth = _int(p.get("authority"), 0)
            if ev_auth > 0:
                authority = max(old_auth or 1, ev_auth)
            elif old_auth > 0:
                authority = old_auth
            else:
                authority = _ws._infer_legacy_authority(
                    attr, status=status, value_json=val_json)
            raw_version = p.get("version")
            version = _int(raw_version, 0) if raw_version is not None else 0
            if version <= 0:
                version = _int(old.get("version"), 0) or 1
            state[key] = {
                "entity_id": eid, "attribute": attr, "value_json": val_json,
                "status": status, "confidence": confidence, "version": version,
                "evidence_refs": refs_json, "source_event_seq": seq,
                "updated_at": ts, "authority": authority,
            }
            applied += 1
            evidence_events += 1
            continue

        # Initial state / transition event.
        if has_value_json:
            val_json = raw_vj
        else:
            val_json = _ws._value_json(p.get("value"))
        status = str(p.get("status") or (
            "refuted" if event_kind == "world_state_invalidated" else "active"))
        refs = _as_list(p.get("evidence_refs"))
        refs_json = json.dumps(refs, ensure_ascii=False)
        confidence = _float(p.get("confidence"), 0.6)
        raw_version = p.get("version")
        version = _int(raw_version, 0) if raw_version is not None else 0
        if version <= 0:
            version = _int(old.get("version"), 0) + 1
        if p.get("authority") is not None:
            authority = _ws._norm_authority(p.get("authority"))
        else:
            authority = _ws._infer_legacy_authority(
                attr, p.get("value"), status,
                value_json=val_json if has_value_json else None)
        state[key] = {
            "entity_id": eid, "attribute": attr, "value_json": val_json,
            "status": status, "confidence": confidence, "version": version,
            "evidence_refs": refs_json, "source_event_seq": seq,
            "updated_at": ts, "authority": authority,
        }
        history.append({
            "entity_id": eid, "attribute": attr,
            "old_value_json": str(old.get("value_json") or ""),
            "new_value_json": val_json,
            "old_status": str(old.get("status") or ""),
            "new_status": status,
            "reason": str(p.get("source") or "")[:300],
            "evidence_refs": refs_json, "event_seq": seq, "created_at": ts,
        })
        applied += 1
        transitions += 1
    ws_rows = sorted(state.values(), key=lambda r: (r["entity_id"], r["attribute"]))
    ent_rows = sorted(entities.values(), key=lambda r: r["entity_id"])
    return {
        "task_id": str(task_id or ""), "events": applied, "skipped": skipped,
        "transitions": transitions, "evidence_events": evidence_events,
        "last_seq": last_seq, "world_state": ws_rows, "entities": ent_rows,
        "state_history": history,
    }


# --------------------------------------------------------------------------- #
# snapshots + diff
# --------------------------------------------------------------------------- #
async def snapshot_world_state(store: Any, task_id: str) -> dict[str, Any]:
    """Read the four projections into a comparable, JSON-friendly snapshot.

    Volatile columns (row ids, updated_at/created_at/built_at) are excluded so
    two snapshots of the same logical state compare equal.
    """
    await _ws.ensure(store)
    tid = str(task_id or "")
    ws_rows = await store._fetchall(
        "SELECT entity_id,attribute,value_json,status,confidence,version,evidence_refs,"
        "source_event_seq,authority FROM world_state WHERE task_id=? ORDER BY entity_id,attribute",
        (tid,)) or []
    ent_rows = await store._fetchall(
        "SELECT entity_id,kind,canonical_key,attrs_json FROM entities WHERE task_id=? "
        "ORDER BY entity_id", (tid,)) or []
    hist_rows = await store._fetchall(
        "SELECT entity_id,attribute,old_value_json,new_value_json,old_status,new_status,"
        "reason,evidence_refs,event_seq FROM state_history WHERE task_id=? "
        "ORDER BY event_seq,id", (tid,)) or []
    world_state = [{
        "entity_id": str(r["entity_id"] or ""), "attribute": str(r["attribute"] or ""),
        "value_json": str(r["value_json"] if r["value_json"] is not None else ""),
        "status": str(r["status"] or ""), "confidence": _float(r["confidence"], 0.0),
        "version": _int(r["version"]), "evidence_refs": str(r["evidence_refs"] or "[]"),
        "source_event_seq": _int(r["source_event_seq"]),
        "authority": _int(r["authority"], 1) or 1,
    } for r in ws_rows]
    entities = [{
        "entity_id": str(r["entity_id"] or ""), "kind": str(r["kind"] or ""),
        "canonical_key": str(r["canonical_key"] or ""),
        "attrs_json": str(r["attrs_json"] or "{}"),
    } for r in ent_rows]
    state_history = [{
        "entity_id": str(r["entity_id"] or ""), "attribute": str(r["attribute"] or ""),
        "old_value_json": str(r["old_value_json"] if r["old_value_json"] is not None else ""),
        "new_value_json": str(r["new_value_json"] if r["new_value_json"] is not None else ""),
        "old_status": str(r["old_status"] or ""), "new_status": str(r["new_status"] or ""),
        "reason": str(r["reason"] or ""), "evidence_refs": str(r["evidence_refs"] or "[]"),
        "event_seq": _int(r["event_seq"]),
    } for r in hist_rows]
    hot: dict[str, Any] | None = None
    with contextlib.suppress(Exception):
        hrow = await store._fetchone(
            "SELECT snapshot_id,state_keys,finding_ids,evidence_refs,payload FROM hot_working_set "
            "WHERE task_id=?", (tid,))
        if hrow is not None:
            payload = _mapping(hrow["payload"])
            hot = {
                "snapshot_id": str(hrow["snapshot_id"] or payload.get("snapshot_id") or ""),
                "state_keys": _as_list(hrow["state_keys"]),
                "finding_ids": _as_list(hrow["finding_ids"]),
                "evidence_refs": _as_list(hrow["evidence_refs"]),
            }
    return {
        "task_id": tid, "world_state": world_state, "entities": entities,
        "state_history": state_history, "hot": hot,
        "counts": {"world_state": len(world_state), "entities": len(entities),
                   "state_history": len(state_history),
                   "hot": 0 if hot is None else 1},
    }


def _state_map(snapshot: Mapping[str, Any] | None) -> dict[tuple[str, str], Mapping[str, Any]]:
    snap = snapshot if isinstance(snapshot, Mapping) else {}
    out: dict[tuple[str, str], Mapping[str, Any]] = {}
    for row in snap.get("world_state") or []:
        if isinstance(row, Mapping):
            out[(str(row.get("entity_id") or ""), str(row.get("attribute") or ""))] = row
    return out


def _entity_map(snapshot: Mapping[str, Any] | None) -> dict[str, Mapping[str, Any]]:
    snap = snapshot if isinstance(snapshot, Mapping) else {}
    return {str(r.get("entity_id") or ""): r for r in (snap.get("entities") or [])
            if isinstance(r, Mapping)}


def _history_key(row: Mapping[str, Any]) -> tuple[Any, ...]:
    return (str(row.get("entity_id") or ""), str(row.get("attribute") or ""),
            str(row.get("old_value_json") if row.get("old_value_json") is not None else ""),
            str(row.get("new_value_json") if row.get("new_value_json") is not None else ""),
            str(row.get("old_status") or ""), str(row.get("new_status") or ""),
            str(row.get("reason") or ""), str(row.get("evidence_refs") or "[]"),
            _int(row.get("event_seq")))


def _history_dict(key: tuple[Any, ...]) -> dict[str, Any]:
    return {"entity_id": key[0], "attribute": key[1], "old_value_json": key[2],
            "new_value_json": key[3], "old_status": key[4], "new_status": key[5],
            "reason": key[6], "evidence_refs": key[7], "event_seq": key[8]}


def _canon_attrs(raw: Any) -> Any:
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            return json.loads(raw or "{}")
    return raw


def _compare_state_field(field: str, a: Any, b: Any) -> tuple[Any, Any]:
    if field == "confidence":
        return _float(a, 0.0), _float(b, 0.0)
    if field in ("version", "source_event_seq", "authority"):
        return _int(a), _int(b)
    if field == "evidence_refs":
        return _row_refs({"evidence_refs": a}), _row_refs({"evidence_refs": b})
    return str(a if a is not None else ""), str(b if b is not None else "")


def _diff_world_state_rows(expected: Mapping[str, Any],
                           actual: Mapping[str, Any]) -> dict[str, Any]:
    exp, act = _state_map(expected), _state_map(actual)
    missing: list[dict[str, Any]] = []
    unexpected: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    for key in sorted(set(exp) - set(act)):
        missing.append({"entity_id": key[0], "attribute": key[1]})
    for key in sorted(set(act) - set(exp)):
        unexpected.append({"entity_id": key[0], "attribute": key[1]})
    for key in sorted(set(exp) & set(act)):
        fields: dict[str, list[Any]] = {}
        for field in _WS_COMPARE_FIELDS:
            a, b = _compare_state_field(field, exp[key].get(field), act[key].get(field))
            if a != b:
                fields[field] = [a, b]
        if fields:
            changed.append({"entity_id": key[0], "attribute": key[1], "fields": fields})
    return {
        "ok": not missing and not unexpected and not changed,
        "counts": {"expected": len(exp), "actual": len(act), "missing": len(missing),
                   "unexpected": len(unexpected), "changed": len(changed)},
        "missing": missing[:50], "unexpected": unexpected[:50], "changed": changed[:50],
    }


def _diff_entities(expected: Mapping[str, Any],
                   actual: Mapping[str, Any]) -> dict[str, Any]:
    exp, act = _entity_map(expected), _entity_map(actual)
    missing = [{"entity_id": k} for k in sorted(set(exp) - set(act))]
    unexpected = [{"entity_id": k} for k in sorted(set(act) - set(exp))]
    changed: list[dict[str, Any]] = []
    for eid in sorted(set(exp) & set(act)):
        fields: dict[str, list[Any]] = {}
        for field in ("kind", "canonical_key"):
            a, b = str(exp[eid].get(field) or ""), str(act[eid].get(field) or "")
            if a != b:
                fields[field] = [a, b]
        a_attrs, b_attrs = _canon_attrs(exp[eid].get("attrs_json")), _canon_attrs(act[eid].get("attrs_json"))
        if a_attrs != b_attrs:
            fields["attrs_json"] = [a_attrs, b_attrs]
        if fields:
            changed.append({"entity_id": eid, "fields": fields})
    return {
        "ok": not missing and not unexpected and not changed,
        "counts": {"expected": len(exp), "actual": len(act), "missing": len(missing),
                   "unexpected": len(unexpected), "changed": len(changed)},
        "missing": missing[:50], "unexpected": unexpected[:50], "changed": changed[:50],
    }


def _diff_history(expected: Mapping[str, Any], actual: Mapping[str, Any], *,
                  history_mode: str = "recovery") -> dict[str, Any]:
    exp = [_history_key(r) for r in (expected.get("state_history") or [])
           if isinstance(r, Mapping)]
    act = [_history_key(r) for r in (actual.get("state_history") or [])
           if isinstance(r, Mapping)]
    ec, ac = Counter(exp), Counter(act)
    missing_c = ec - ac
    extra_c = ac - ec
    strict = str(history_mode or "recovery") == "strict"
    ok = not missing_c and (not extra_c if strict else True)
    return {
        "ok": ok, "mode": "strict" if strict else "recovery",
        "counts": {"expected": len(exp), "actual": len(act),
                   "missing": sum(missing_c.values()), "extra": sum(extra_c.values())},
        "missing": [_history_dict(k) for k in list(missing_c)[:50]],
        "extra": [_history_dict(k) for k in list(extra_c)[:50]],
        "extra_ignored": not strict and bool(extra_c),
    }


def _diff_hot(expected: Mapping[str, Any], actual: Mapping[str, Any]) -> dict[str, Any]:
    if "hot" not in expected:
        return {"ok": True, "checked": False, "note": "expected snapshot has no hot section"}
    eh, ah = expected.get("hot"), actual.get("hot")
    if eh is None and ah is None:
        return {"ok": True, "checked": True, "changed_fields": []}
    if eh is None or ah is None:
        return {"ok": False, "checked": True,
                "changed_fields": ["hot"],
                "expected_snapshot": (eh or {}).get("snapshot_id") if isinstance(eh, Mapping) else None,
                "actual_snapshot": (ah or {}).get("snapshot_id") if isinstance(ah, Mapping) else None}
    changed: list[str] = []
    for field in ("snapshot_id", "state_keys", "finding_ids", "evidence_refs"):
        a, b = eh.get(field), ah.get(field)
        if field in ("state_keys", "finding_ids", "evidence_refs"):
            a = _as_list(a)
            b = _as_list(b)
        if a != b:
            changed.append(field)
    return {
        "ok": not changed, "checked": True, "changed_fields": changed,
        "expected_snapshot": eh.get("snapshot_id"), "actual_snapshot": ah.get("snapshot_id"),
    }


def diff_world_state(expected: Mapping[str, Any] | None,
                     actual: Mapping[str, Any] | None, *,
                     history_mode: str = "recovery") -> dict[str, Any]:
    """Diff two snapshots produced by ``snapshot_world_state`` (or a fold)."""
    exp = expected if isinstance(expected, Mapping) else {}
    act = actual if isinstance(actual, Mapping) else {}
    ws_diff = _diff_world_state_rows(exp, act)
    ent_diff = _diff_entities(exp, act)
    hist_diff = _diff_history(exp, act, history_mode=history_mode)
    hot_diff = _diff_hot(exp, act)
    return {
        "ok": bool(ws_diff["ok"] and ent_diff["ok"] and hist_diff["ok"] and hot_diff["ok"]),
        "comparable": True, "history_mode": hist_diff["mode"], "baseline": "snapshot",
        "world_state": ws_diff, "entities": ent_diff, "state_history": hist_diff,
        "hot": hot_diff,
        "counts": {
            "expected": {"world_state": ws_diff["counts"]["expected"],
                         "entities": ent_diff["counts"]["expected"],
                         "state_history": hist_diff["counts"]["expected"]},
            "actual": {"world_state": ws_diff["counts"]["actual"],
                       "entities": ent_diff["counts"]["actual"],
                       "state_history": hist_diff["counts"]["actual"]},
        },
    }


def _uncomparable_diff(actual: Mapping[str, Any], *, history_mode: str) -> dict[str, Any]:
    snap = actual if isinstance(actual, Mapping) else {}
    counts = snap.get("counts") or {}
    empty_hist = {"ok": True, "mode": "recovery", "counts": {"expected": 0, "actual": 0,
                                                              "missing": 0, "extra": 0},
                  "missing": [], "extra": [], "extra_ignored": False}
    return {
        "ok": True, "comparable": False, "baseline": "none",
        "history_mode": "strict" if str(history_mode) == "strict" else "recovery",
        "note": "no projection baseline; projection was rebuilt from events only",
        "world_state": {"ok": True, "counts": {"expected": 0,
                                               "actual": int(counts.get("world_state") or 0),
                                               "missing": 0, "unexpected": 0, "changed": 0},
                        "missing": [], "unexpected": [], "changed": []},
        "entities": {"ok": True, "counts": {"expected": 0,
                                            "actual": int(counts.get("entities") or 0),
                                            "missing": 0, "unexpected": 0, "changed": 0},
                     "missing": [], "unexpected": [], "changed": []},
        "state_history": empty_hist,
        "hot": {"ok": True, "checked": False},
        "counts": {"expected": {}, "actual": dict(counts)},
    }


# --------------------------------------------------------------------------- #
# rebuild
# --------------------------------------------------------------------------- #
async def _reconcile_verify_questions_best_effort(store: Any,
                                                 task_id: str) -> dict[str, Any]:
    """Resolve open verify questions after a real replay write (best effort).

    ``world_state_v2`` owns the write-lock / re-entrancy guards around
    ``control_plane.reconcile_verify_questions``; delegating keeps direct callers
    of this module (ops CLI, repair scripts, tests) at parity with the lazy
    wrappers there.  Failures never propagate: a replay result must stay valid
    even when the control plane is unavailable or its write lock is held.
    """
    tid = str(task_id or "")
    helper = getattr(_ws, "_reconcile_verify_questions_best_effort", None)
    if callable(helper):
        try:
            out = await helper(store, tid)
        except Exception:                                          # noqa: BLE001
            return {"resolved": []}
        return out if isinstance(out, dict) else {"resolved": []}
    # Compatibility fallback for an older world_state_v2 without the helper.
    lock = getattr(store, "_write_lock", None)
    if lock is not None and getattr(lock, "inside", False):
        return {"resolved": []}
    try:
        from qsight.core import control_plane as _cp
        out = await _cp.reconcile_verify_questions(store, tid)
    except Exception:                                              # noqa: BLE001
        return {"resolved": []}
    return out if isinstance(out, dict) else {"resolved": []}


async def rebuild_world_state_from_events(store: Any, task_id: str, *, clear: bool = True,
                                          verify: bool = True, expected: Any = None,
                                          history_mode: str = "recovery") -> dict[str, Any]:
    """Rebuild the projections from events under the per-task state lock.

    Holding ``world_state_v2``'s state lock keeps the event read + projection
    rewrite atomic with respect to ``record_state`` in this process, so a
    concurrent status write cannot slip between the replay and the clear.
    """
    await _ws.ensure(store)
    tid = str(task_id or "")
    async with _ws._state_lock(store, tid):
        result = await _rebuild_world_state_locked(
            store, tid, clear=clear, verify=verify, expected=expected,
            history_mode=history_mode)
    # Replay bypasses control_plane.on_state_committed (it writes projections
    # directly), so an open verify:finding:N question can outlive the restored
    # verified state.  Repair outside the state lock after the real write; the
    # shared best-effort helper also checks the store write lock and guards
    # re-entrancy, and swallows failures so the rebuild result stays intact.
    await _reconcile_verify_questions_best_effort(store, tid)
    return result


async def _rebuild_world_state_locked(store: Any, tid: str, *, clear: bool = True,
                                      verify: bool = True, expected: Any = None,
                                      history_mode: str = "recovery") -> dict[str, Any]:
    """Rebuild the four projections for ``task_id`` from ``evidence_events``.

    Args:
        clear: delete this task's entities/world_state/state_history/hot rows
            first (the event stream is append-only and never touched).  With
            ``clear=False`` rows are upserted and only missing history rows are
            inserted (idempotent repair).
        verify: compare the rebuilt projection with ``expected`` or (when not
            supplied) the projection as it was before the rebuild.
        expected: snapshot from ``snapshot_world_state``; use this for the
            delete-then-replay flow (capture before deleting).
        history_mode: ``"recovery"`` ignores extra rebuilt history rows;
            ``"strict"`` requires exact history equality.

    Returns a dict with counts, hot snapshot id, the diff and `verified`.
    """
    before: dict[str, Any] | None = None
    if verify and expected is None:
        before = await snapshot_world_state(store, tid)
    if expected is not None:
        baseline: dict[str, Any] | None = expected
    else:
        baseline = before
        if baseline is not None:
            c = baseline.get("counts") or {}
            if not (int(c.get("world_state") or 0) or int(c.get("entities") or 0)
                    or int(c.get("state_history") or 0)):
                baseline = None

    from qsight.core import evidence_events as _ev
    all_events = await _ev.list_events(store, tid)
    chain = _ev.verify_chain(all_events) if verify else None
    folded = fold_world_state_events(all_events, task_id=tid)
    if clear:
        for table in ("world_state", "state_history", "hot_working_set", "entities"):
            await store._exec(f"DELETE FROM {table} WHERE task_id=?", (tid,))

    for ent in folded["entities"]:
        await store._exec(
            "INSERT INTO entities(entity_id,task_id,kind,canonical_key,attrs_json) "
            "VALUES(?,?,?,?,?) ON CONFLICT(entity_id) DO UPDATE SET task_id=excluded.task_id,"
            " kind=excluded.kind, canonical_key=excluded.canonical_key,"
            " attrs_json=excluded.attrs_json, last_seen=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
            (ent["entity_id"], tid, ent["kind"], ent["canonical_key"], ent["attrs_json"]))
    for row in folded["world_state"]:
        await store._exec(
            "INSERT INTO world_state(task_id,entity_id,attribute,value_json,status,confidence,"
            "version,evidence_refs,source_event_seq,authority,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(task_id,entity_id,attribute) DO UPDATE SET value_json=excluded.value_json,"
            " status=excluded.status, confidence=excluded.confidence, version=excluded.version,"
            " evidence_refs=excluded.evidence_refs, source_event_seq=excluded.source_event_seq,"
            " authority=excluded.authority, updated_at=excluded.updated_at",
            (tid, row["entity_id"], row["attribute"], row["value_json"], row["status"],
             float(row["confidence"]), int(row["version"]), row["evidence_refs"],
             int(row["source_event_seq"]), int(row.get("authority") or 1),
             row["updated_at"] or None))

    existing: set[tuple[Any, ...]] = set()
    if not clear:
        cur_hist = await store._fetchall(
            "SELECT entity_id,attribute,old_value_json,new_value_json,old_status,new_status,"
            "reason,evidence_refs,event_seq FROM state_history WHERE task_id=?", (tid,)) or []
        existing = {_history_key(dict(r)) for r in cur_hist}
    inserted = 0
    for h in folded["state_history"]:
        key = _history_key(h)
        if key in existing:
            continue
        await store._exec(
            "INSERT INTO state_history(task_id,entity_id,attribute,old_value_json,new_value_json,"
            "old_status,new_status,reason,evidence_refs,event_seq,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (tid, h["entity_id"], h["attribute"], h["old_value_json"], h["new_value_json"],
             h["old_status"], h["new_status"], h["reason"], h["evidence_refs"],
             int(h["event_seq"]), h["created_at"] or None))
        existing.add(key)
        inserted += 1

    hot = await _ws.rebuild_hot(store, tid)
    result: dict[str, Any] = {
        "task_id": tid, "clear": bool(clear),
        "events": folded["events"], "skipped_events": folded["skipped"],
        "transitions": folded.get("transitions", folded["events"]),
        "evidence_events": folded.get("evidence_events", 0),
        "total_events": len(all_events),
        "world_state": len(folded["world_state"]),
        "entities": len(folded["entities"]),
        "state_history": len(folded["state_history"]),
        "history_inserted": inserted,
        "hot_snapshot": hot.get("snapshot_id"),
        "chain": chain,
    }
    if verify:
        rebuilt = await snapshot_world_state(store, tid)
        if baseline is None:
            diff = _uncomparable_diff(rebuilt, history_mode=history_mode)
        else:
            diff = diff_world_state(baseline, rebuilt, history_mode=history_mode)
        result["diff"] = diff
        result["verified"] = bool(diff.get("ok")) and bool((chain or {}).get("ok", True))
    else:
        result["diff"] = None
        result["verified"] = None
    return result


rebuild_from_events = rebuild_world_state_from_events


# --------------------------------------------------------------------------- #
# legacy drift reconciliation
# --------------------------------------------------------------------------- #
def _state_differs(cur: Mapping[str, Any], exp: Mapping[str, Any]) -> bool:
    for field in ("value_json", "status", "confidence", "version", "evidence_refs",
                  "authority"):
        a, b = _compare_state_field(field, cur.get(field), exp.get(field))
        if a != b:
            return True
    return False


def _same_transition(cur: Mapping[str, Any], exp: Mapping[str, Any]) -> bool:
    """value/status/version match: only evidence fields (refs/conf/auth) differ."""
    a_vj = str(cur.get("value_json") if cur.get("value_json") is not None else "")
    b_vj = str(exp.get("value_json") if exp.get("value_json") is not None else "")
    return (a_vj == b_vj
            and str(cur.get("status") or "") == str(exp.get("status") or "")
            and _int(cur.get("version")) == _int(exp.get("version")))


def _evidence_follows(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """True when an evidence event carrying ``a`` turns fold state ``b`` into ``a``.

    Evidence events only union refs and take max(confidence)/max(authority), so
    ``a`` is reachable from ``b`` iff its refs equal merge(b.refs, a.refs) in
    order and its confidence/authority are at least b's.
    """
    a_refs, b_refs = _row_refs(a), _row_refs(b)
    if a_refs != _ws._merge_refs(b_refs, a_refs):
        return False
    if _float(a.get("confidence"), 0.0) + 1e-9 < _float(b.get("confidence"), 0.0):
        return False
    if _int(a.get("authority"), 1) < _int(b.get("authority"), 1):
        return False
    return True


async def reconcile_world_state_events(store: Any, task_id: str, *,
                                       dry_run: bool = False) -> dict[str, Any]:
    """Make the current projection replayable by appending corrective events.

    For every world_state row that the event stream cannot reproduce (legacy
    value-only dedupe loss, rows written with event emission disabled, or
    manual drift) one corrective ``world_state_set`` / ``world_state_invalidated``
    event is appended carrying the row's current full state (including exact
    ``value_json``, confidence and version), and the row's ``source_event_seq``
    is pointed at it.  Rows present in events but missing from the projection
    are re-inserted (no event needed).  Missing entity rows are restored and
    the hot snapshot is rebuilt.  Idempotent; no rows are deleted.

    Evidence-only drift (same value/status/version, only refs/confidence/authority
    differ) never emits a transition correction or a history row: a projection
    that lags the folded evidence is refreshed from the stream, while a
    projection that is ahead gets a ``world_state_evidence`` correction (same
    version) so replay can fold the merged evidence.
    """
    await _ws.ensure(store)
    tid = str(task_id or "")
    async with _ws._state_lock(store, tid):
        result = await _reconcile_world_state_locked(store, tid, dry_run=dry_run)
    if not dry_run:
        # A dry run is read-only and must stay side-effect free; a real
        # reconciliation can have repaired verified state whose verify question
        # was never resolved by the normal on_state_committed hook.
        await _reconcile_verify_questions_best_effort(store, tid)
    return result


async def _reconcile_world_state_locked(store: Any, tid: str, *,
                                        dry_run: bool = False) -> dict[str, Any]:
    """Body of ``reconcile_world_state_events`` (caller holds the state lock)."""
    from qsight.core import evidence_events as _ev
    events = await _ev.list_events(store, tid)
    folded = fold_world_state_events(events, task_id=tid)
    current = await snapshot_world_state(store, tid)
    replay_map = {(r["entity_id"], r["attribute"]): r for r in folded["world_state"]}
    cur_map = {(r["entity_id"], r["attribute"]): r for r in current["world_state"]}
    corrections: list[tuple[tuple[str, str], Mapping[str, Any]]] = []
    evidence_corrections: list[tuple[tuple[str, str], Mapping[str, Any]]] = []
    refresh_rows: list[tuple[tuple[str, str], Mapping[str, Any]]] = []
    missing_rows: list[Mapping[str, Any]] = []
    pointer_updates: list[tuple[int, tuple[str, str]]] = []
    for key, cur in cur_map.items():
        exp = replay_map.get(key)
        if exp is not None and not _state_differs(cur, exp):
            if _int(cur.get("source_event_seq")) != _int(exp.get("source_event_seq")):
                pointer_updates.append((_int(exp.get("source_event_seq")), key))
            continue
        if exp is not None and _same_transition(cur, exp):
            # Same transition, only evidence fields differ: never emit a
            # transition correction (that would create phantom history).
            if _evidence_follows(cur, exp):
                # Projection carries evidence the stream has not folded yet
                # (e.g. an emit_event=False merge): append an evidence event.
                evidence_corrections.append((key, cur))
            elif _evidence_follows(exp, cur):
                # Stream already folded an evidence merge the projection
                # missed (crash between event append and row update): refresh
                # the projection from the fold, no event needed.
                refresh_rows.append((key, exp))
            else:
                corrections.append((key, cur))
        else:
            corrections.append((key, cur))
    for key, exp in replay_map.items():
        if key not in cur_map:
            missing_rows.append(exp)
    cur_entities = {e["entity_id"]: e for e in current["entities"]}
    folded_entities = {e["entity_id"]: e for e in folded["entities"]}
    missing_entities = [e for e in folded["entities"] if e["entity_id"] not in cur_entities]
    orphan_entities = [e for e in current["entities"] if e["entity_id"] not in folded_entities]
    # History rows written by the old emit_event=False backfill carry
    # event_seq=0.  When seeding their first event, reuse their reason and
    # re-point the row at the new event so replay reproduces it verbatim.
    legacy_hist: dict[tuple[str, str], dict[str, Any]] = {}
    with contextlib.suppress(Exception):
        for r in await store._fetchall(
                "SELECT id,entity_id,attribute,reason FROM state_history "
                "WHERE task_id=? AND event_seq=0 ORDER BY id", (tid,)) or []:
            d = dict(r)
            legacy_hist[(str(d.get("entity_id") or ""), str(d.get("attribute") or ""))] = d

    summary = {
        "task_id": tid, "dry_run": bool(dry_run),
        "events_before": len(events), "world_state_events": folded["events"],
        "corrections": [{"entity_id": k[0], "attribute": k[1]} for k, _c in corrections],
        "evidence_corrections": [{"entity_id": k[0], "attribute": k[1]}
                                 for k, _c in evidence_corrections],
        "refreshed_rows": [{"entity_id": k[0], "attribute": k[1]}
                           for k, _r in refresh_rows],
        "missing_rows": [{"entity_id": r["entity_id"], "attribute": r["attribute"]}
                         for r in missing_rows],
        "pointer_updates": [{"entity_id": k[0], "attribute": k[1], "to_seq": s}
                            for s, k in pointer_updates],
        "missing_entities": [e["entity_id"] for e in missing_entities],
        "orphan_entities": [e["entity_id"] for e in orphan_entities],
        "events_appended": 0, "rows_inserted": 0, "entities_inserted": 0,
        "evidence_events_appended": 0, "rows_refreshed": 0,
        "pointers_updated": 0, "hot_rebuilt": False,
    }
    if dry_run:
        return summary

    for ent in missing_entities:
        await store._exec(
            "INSERT INTO entities(entity_id,task_id,kind,canonical_key,attrs_json) "
            "VALUES(?,?,?,?,?) ON CONFLICT(entity_id) DO UPDATE SET task_id=excluded.task_id,"
            " kind=excluded.kind, canonical_key=excluded.canonical_key,"
            " attrs_json=excluded.attrs_json, last_seen=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
            (ent["entity_id"], tid, ent["kind"], ent["canonical_key"], ent["attrs_json"]))
        summary["entities_inserted"] += 1
    for row in missing_rows:
        await store._exec(
            "INSERT INTO world_state(task_id,entity_id,attribute,value_json,status,confidence,"
            "version,evidence_refs,source_event_seq,authority,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(task_id,entity_id,attribute) DO UPDATE SET value_json=excluded.value_json,"
            " status=excluded.status, confidence=excluded.confidence, version=excluded.version,"
            " evidence_refs=excluded.evidence_refs, source_event_seq=excluded.source_event_seq,"
            " authority=excluded.authority",
            (tid, row["entity_id"], row["attribute"], row["value_json"], row["status"],
             float(row.get("confidence") or 0.6), int(row.get("version") or 1),
             row["evidence_refs"], int(row["source_event_seq"]),
             int(row.get("authority") or 1),
             row.get("updated_at") or None))
        summary["rows_inserted"] += 1

    for key, exp in refresh_rows:
        eid, attr = key
        await store._exec(
            "UPDATE world_state SET evidence_refs=?, confidence=?, authority=?,"
            " source_event_seq=? WHERE task_id=? AND entity_id=? AND attribute=?",
            (json.dumps(_row_refs(exp), ensure_ascii=False),
             _float(exp.get("confidence"), 0.6),
             _int(exp.get("authority"), 1) or 1,
             _int(exp.get("source_event_seq")), tid, eid, attr))
        summary["rows_refreshed"] += 1

    for key, cur in evidence_corrections:
        eid, attr = key
        ent = cur_entities.get(eid) or folded_entities.get(eid) or {}
        subject = str(ent.get("canonical_key") or (eid.split(":", 1)[-1] if ":" in eid else eid))
        entity_kind = str(ent.get("kind") or (eid.split(":", 1)[0] if ":" in eid else "state"))
        raw_val = str(cur.get("value_json") if cur.get("value_json") is not None else "{}")
        refs = _row_refs(cur)
        status = str(cur.get("status") or "active")
        version = _int(cur.get("version"), 1) or 1
        confidence = _float(cur.get("confidence"), 0.6)
        authority = _ws._norm_authority(cur.get("authority"))
        payload = {
            "entity_id": eid, "subject": subject, "attribute": attr,
            "value": _decode_value_json(raw_val), "value_json": raw_val,
            "status": status, "evidence_refs": refs, "source": "reconcile",
            "confidence": confidence, "entity_kind": entity_kind,
            "version": version, "authority": authority,
            "evidence_merge": True, "reconcile": True,
        }
        digest = hashlib.sha1(
            (raw_val + "|" + status + "|" + json.dumps(refs, ensure_ascii=False, sort_keys=True)
             + "|" + repr(confidence) + "|" + repr(version) + "|" + repr(authority)
             ).encode("utf-8", "ignore")
        ).hexdigest()[:16]
        dedupe_key = f"ws:reconcile-evidence:{eid}:{attr}:v{version}:{digest}"
        ev = await _ev.append_event(
            store, tid, WS_EVIDENCE_KIND, payload, actor="world_state",
            ref="reconcile", dedupe_key=dedupe_key)
        new_seq = _int(ev.get("seq"))
        if new_seq:
            await store._exec(
                "UPDATE world_state SET source_event_seq=? WHERE task_id=? AND entity_id=? "
                "AND attribute=?", (new_seq, tid, eid, attr))
            summary["pointers_updated"] += 1
        summary["events_appended"] += 1
        summary["evidence_events_appended"] += 1

    for key, cur in corrections:
        eid, attr = key
        ent = cur_entities.get(eid) or folded_entities.get(eid) or {}
        subject = str(ent.get("canonical_key") or (eid.split(":", 1)[-1] if ":" in eid else eid))
        entity_kind = str(ent.get("kind") or (eid.split(":", 1)[0] if ":" in eid else "state"))
        raw_val = str(cur.get("value_json") if cur.get("value_json") is not None else "{}")
        refs = _row_refs(cur)
        status = str(cur.get("status") or "active")
        version = _int(cur.get("version"), 1) or 1
        confidence = _float(cur.get("confidence"), 0.6)
        authority = _ws._norm_authority(cur.get("authority"))
        prev_seq = _int(cur.get("source_event_seq"))
        legacy_row = legacy_hist.get((eid, attr)) if prev_seq == 0 else None
        source = str((legacy_row or {}).get("reason") or "reconcile")[:300]
        payload = {
            "entity_id": eid, "subject": subject, "attribute": attr,
            "value": _decode_value_json(raw_val), "value_json": raw_val,
            "status": status, "evidence_refs": refs, "source": source,
            "confidence": confidence, "entity_kind": entity_kind,
            "version": version, "authority": authority, "reconcile": True,
            "previous_source_event_seq": prev_seq,
        }
        digest = hashlib.sha1(
            (raw_val + "|" + status + "|" + json.dumps(refs, ensure_ascii=False, sort_keys=True)
             + "|" + repr(confidence) + "|" + repr(version) + "|" + repr(authority)
             ).encode("utf-8", "ignore")
        ).hexdigest()[:16]
        dedupe_key = f"ws:reconcile:{eid}:{attr}:v{version}:{digest}"
        ev = await _ev.append_event(
            store, tid,
            "world_state_invalidated" if status == "refuted" else "world_state_set",
            payload, actor="world_state", ref="reconcile", dedupe_key=dedupe_key)
        new_seq = _int(ev.get("seq"))
        if new_seq:
            await store._exec(
                "UPDATE world_state SET source_event_seq=? WHERE task_id=? AND entity_id=? "
                "AND attribute=?", (new_seq, tid, eid, attr))
            summary["pointers_updated"] += 1
            if legacy_row is not None:
                await store._exec(
                    "UPDATE state_history SET event_seq=? WHERE task_id=? AND entity_id=? "
                    "AND attribute=? AND event_seq=0", (new_seq, tid, eid, attr))
        summary["events_appended"] += 1
    for seq, (eid, attr) in pointer_updates:
        if not seq:
            continue
        await store._exec(
            "UPDATE world_state SET source_event_seq=? WHERE task_id=? AND entity_id=? "
            "AND attribute=?", (seq, tid, eid, attr))
        summary["pointers_updated"] += 1
    if (summary["events_appended"] or summary["rows_inserted"]
            or summary["pointers_updated"] or summary["rows_refreshed"]):
        await _ws.rebuild_hot(store, tid)
        summary["hot_rebuilt"] = True
    return summary


# --------------------------------------------------------------------------- #
# read-only verification
# --------------------------------------------------------------------------- #
async def verify_world_state_against_events(store: Any, task_id: str, *,
                                            history_mode: str = "recovery") -> dict[str, Any]:
    """Compare the current projection with a fold of the event stream.

    Read-only: the hot working set is not recomputed here (it is excluded from
    the comparison with ``hot.checked = False``); use a rebuild's verify step
    to validate the rebuilt hot snapshot.
    """
    await _ws.ensure(store)
    tid = str(task_id or "")
    from qsight.core import evidence_events as _ev
    events = await _ev.list_events(store, tid)
    chain = _ev.verify_chain(events)
    folded = fold_world_state_events(events, task_id=tid)
    current = await snapshot_world_state(store, tid)
    expected = {
        "world_state": folded["world_state"], "entities": folded["entities"],
        "state_history": folded["state_history"], "hot": current.get("hot"),
    }
    diff = diff_world_state(expected, current, history_mode=history_mode)
    diff["hot"] = {"ok": True, "checked": False, "note": "hot is not recomputed by read-only verify"}
    return {
        "ok": bool(diff.get("ok")) and bool(chain.get("ok")),
        "diff": diff, "chain": chain, "event_count": len(events),
        "world_state_events": folded["events"], "counts": current.get("counts"),
    }


__all__ = ["WS_EVENT_KINDS", "WS_TRANSITION_KINDS", "WS_EVIDENCE_KIND",
           "fold_world_state_events", "snapshot_world_state",
           "diff_world_state", "rebuild_world_state_from_events", "rebuild_from_events",
           "reconcile_world_state_events", "verify_world_state_against_events"]


# --------------------------------------------------------------------------- #
# ops CLI (dry-run by default; ``--apply`` repairs legacy drift)
# --------------------------------------------------------------------------- #
async def _cli_main(argv: list[str] | None = None) -> int:
    import argparse
    from pathlib import Path

    ap = argparse.ArgumentParser(
        prog="python -m qsight.core.world_state_replay",
        description="Verify/repair world-state projections from evidence_events.")
    ap.add_argument("--task-id", required=True, help="task id to inspect")
    ap.add_argument("--db", default="", help="SQLite path (default: settings data_dir/qsight.db)")
    ap.add_argument("--apply", action="store_true",
                    help="append corrective events + merge-rebuild missing history; "
                         "without it this is a read-only verification")
    args = ap.parse_args(argv)
    if args.db:
        db_path = Path(args.db)
    else:
        db_path = Path("data") / "qsight.db"
        with contextlib.suppress(Exception):
            from qsight.config import get_settings
            db_path = Path(get_settings().data_dir) / "qsight.db"
    from qsight.db.store import Store
    store = Store(db_path)
    await store.init()
    try:
        if args.apply:
            rec = await reconcile_world_state_events(store, args.task_id)
            merged = await rebuild_world_state_from_events(
                store, args.task_id, clear=False, verify=True)
            out = {
                "task_id": args.task_id, "applied": True,
                "reconcile": {k: rec.get(k) for k in (
                    "events_appended", "rows_inserted", "entities_inserted",
                    "pointers_updated", "corrections", "missing_rows",
                    "missing_entities", "hot_rebuilt")},
                "rebuild": {k: merged.get(k) for k in (
                    "events", "world_state", "entities", "state_history",
                    "history_inserted", "verified", "diff")},
                "verify": await verify_world_state_against_events(store, args.task_id),
            }
        else:
            out = {"task_id": args.task_id, "applied": False,
                   "verify": await verify_world_state_against_events(store, args.task_id)}
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
        return 0 if (out.get("verify") or {}).get("ok") else 2
    finally:
        await store.close()


if __name__ == "__main__":
    import asyncio as _asyncio
    import sys as _sys

    _sys.exit(_asyncio.run(_cli_main()))
