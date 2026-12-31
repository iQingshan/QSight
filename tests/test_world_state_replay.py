"""World-state event replay / sessions / legacy backfill tests.

All tests build a throw-away SQLite store under ``tmp_path``; they never touch
``data/qsight.db``.  Run with::

    python -m pytest tests/test_world_state_replay.py -q
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from qsight.core import claims as claims_mod
from qsight.core import evidence_events as ev
from qsight.core import fact_state as fs
from qsight.core import sessions
from qsight.core import world_state_replay as rp
from qsight.core import world_state_v2 as ws
from qsight.db.store import Store

TID = "t_ws_test"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "world_state.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _rows(store, sql, args=()):
    return [dict(r) for r in await store._fetchall(sql, args) or []]


async def _ws_row(store, entity_id=None, attribute=None, task_id=TID):
    rows = await _rows(
        store,
        "SELECT * FROM world_state WHERE task_id=?"
        + (" AND entity_id=?" if entity_id else "")
        + (" AND attribute=?" if attribute else "")
        + " ORDER BY entity_id,attribute",
        tuple(a for a in (task_id, entity_id, attribute) if a is not None))
    return rows


async def _delete_projections(store, task_id=TID):
    for table in ("world_state", "state_history", "hot_working_set", "entities"):
        await store._exec(f"DELETE FROM {table} WHERE task_id=?", (task_id,))


async def _ws_event_count(store, task_id=TID):
    evs = await ev.list_events(store, task_id)
    return sum(1 for e in evs if e["kind"] in ws.WS_EVENT_KINDS)


# --------------------------------------------------------------------------- #
# record_state / replay round trip
# --------------------------------------------------------------------------- #
async def test_multi_transition_history_is_complete_and_versioned(store):
    """A -> B -> A -> B must emit four events and four history rows.

    Regression for the old bug where ``(old or {}).get(...)`` raised on every
    second write to the same key (dropping state_history) and where the
    value-only dedupe swallowed the second A/B transitions.
    """
    versions = []
    for val in ("v1", "v2", "v1", "v2"):
        res = await ws.record_state(
            store, TID, subject="sess-demo", predicate="session_state",
            value=val, evidence_refs=["e:1"], source="unit")
        versions.append(res["version"])
    assert versions == [1, 2, 3, 4]

    events = await ev.list_events(store, TID)
    ws_events = [e for e in events if e["kind"] in ws.WS_EVENT_KINDS]
    assert [e["seq"] for e in ws_events] == [1, 2, 3, 4]
    assert all(e["payload"]["attribute"] == "session_state" for e in ws_events)
    # event payload is a complete initial/transition state
    assert ws_events[0]["payload"]["version"] == 1
    assert ws_events[0]["payload"]["confidence"] == 0.6
    assert "value" in ws_events[0]["payload"]

    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=? ORDER BY id", (TID,))
    assert [r["event_seq"] for r in hist] == [1, 2, 3, 4]
    assert [json.loads(r["new_value_json"]) for r in hist] == [
        {"text": "v1"}, {"text": "v2"}, {"text": "v1"}, {"text": "v2"}]
    assert hist[0]["old_value_json"] == ""
    assert json.loads(hist[1]["old_value_json"]) == {"text": "v1"}

    row = (await _ws_row(store, "state:sess-demo", "session_state"))[0]
    assert json.loads(row["value_json"]) == {"text": "v2"}
    assert row["version"] == 4
    assert row["source_event_seq"] == 4


async def test_replay_restores_deleted_projections(store):
    await ws.record_state(store, TID, subject="sess-demo", predicate="session_state",
                          value={"state": "open"}, evidence_refs=["session:9"], source="u1")
    await ws.record_state(store, TID, subject="sess-demo", predicate="session_state",
                          value={"state": "closed"}, evidence_refs=["session:9"], source="u2")
    await ws.record_state(store, TID, subject="finding:7", predicate="finding_state",
                          value={"severity": "high", "verify": "verified"},
                          evidence_refs=["finding:7"], source="proof:7", entity_kind="finding",
                          confidence=0.9)
    await ws.record_state(store, TID, subject="cred:3", predicate="credential_state",
                          value={"username": "admin", "session_status": "verified"},
                          evidence_refs=["credential:3"], source="credential_state:verified",
                          entity_kind="credential")
    await ws.record_state(store, TID, subject="bad", predicate="login_outcome",
                          value="failed", status="refuted", source="f1")

    before = await rp.snapshot_world_state(store, TID)
    events_before = await ev.list_events(store, TID)
    assert before["counts"] == {"world_state": 4, "entities": 4,
                                "state_history": 5, "hot": 1}
    assert before["hot"] and before["hot"]["snapshot_id"]

    await _delete_projections(store)
    assert (await rp.snapshot_world_state(store, TID))["counts"] == {
        "world_state": 0, "entities": 0, "state_history": 0, "hot": 0}

    res = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert res["verified"] is True
    assert res["diff"]["ok"] is True
    assert res["diff"]["comparable"] is True
    assert res["events"] == 5
    assert res["world_state"] == 4 and res["entities"] == 4 and res["state_history"] == 5
    assert res["chain"]["ok"] is True
    # fresh writes have lossless history, so strict mode must also pass
    strict = rp.diff_world_state(before, await rp.snapshot_world_state(store, TID),
                                 history_mode="strict")
    assert strict["ok"] is True
    assert strict["state_history"]["mode"] == "strict"

    # the event stream was not modified by the replay
    after_events = await ev.list_events(store, TID)
    assert [(e["seq"], e["hash"]) for e in after_events] == \
           [(e["seq"], e["hash"]) for e in events_before]

    # value/status/hot restore
    row = (await _ws_row(store, "state:sess-demo", "session_state"))[0]
    assert json.loads(row["value_json"]) == {"state": "closed"}
    bad = (await _ws_row(store, "state:bad", "login_outcome"))[0]
    assert bad["status"] == "refuted"
    hot = await ws.get_hot(store, TID)
    assert hot["snapshot_id"] == before["hot"]["snapshot_id"]


async def test_replay_after_delete_without_expected_is_uncomparable_then_stable(store):
    await ws.record_state(store, TID, subject="a", predicate="registration_state",
                          value="registered", source="u1")
    await ws.record_state(store, TID, subject="a", predicate="registration_state",
                          value="registered-2", source="u2")
    await _delete_projections(store)
    first = await ws.rebuild_from_events(store, TID, clear=True, verify=True)
    assert first["verified"] is True
    assert first["diff"]["comparable"] is False
    assert first["diff"]["ok"] is True
    second = await ws.rebuild_from_events(store, TID, clear=True, verify=True)
    assert second["verified"] is True
    assert second["diff"]["comparable"] is True
    assert second["diff"]["ok"] is True
    assert second["diff"]["world_state"]["counts"]["changed"] == 0


async def test_rebuild_verify_reports_drift_and_repairs_from_events(store):
    await ws.record_state(store, TID, subject="d", predicate="blocker_state",
                          value="first", source="u1")
    await ws.record_state(store, TID, subject="d", predicate="blocker_state",
                          value="second", source="u2")
    # manual/corrupt projection write without an event
    await store._exec(
        "UPDATE world_state SET value_json=?, version=99, confidence=0.1 "
        "WHERE task_id=? AND entity_id='state:d' AND attribute='blocker_state'",
        (json.dumps({"text": "DRIFT"}, ensure_ascii=False), TID))

    res = await ws.rebuild_world_state_from_events(store, TID, clear=True, verify=True)
    assert res["diff"]["ok"] is False
    assert res["verified"] is False
    changed = res["diff"]["world_state"]["changed"]
    assert any(c["entity_id"] == "state:d" and "value_json" in c["fields"] for c in changed)
    # the rebuild itself restored the event-derived state
    row = (await _ws_row(store, "state:d", "blocker_state"))[0]
    assert json.loads(row["value_json"]) == {"text": "second"}
    assert row["version"] == 2
    # a second rebuild now matches the (repaired) projection
    again = await ws.rebuild_world_state_from_events(store, TID, clear=True, verify=True)
    assert again["diff"]["ok"] is True and again["verified"] is True


# --------------------------------------------------------------------------- #
# sessions: open / update / close / direct SQL
# --------------------------------------------------------------------------- #
async def test_session_open_update_close_emit_events_and_replay(store):
    ctx = SimpleNamespace(store=store, task_id=TID, extra={})
    sid, msg = await sessions.open_http(ctx, target="http://example.test/login")
    assert sid > 0
    entity = f"session:session:{sid}"
    rows = await _ws_row(store, entity, "session_state")
    assert len(rows) == 1
    val = json.loads(rows[0]["value_json"])
    assert val["session_id"] == sid and val["state"] == "open"
    assert rows[0]["status"] == "active"
    # add_session emitted its event
    evs = await ev.list_events(store, TID)
    sess_evs = [e for e in evs if e["payload"].get("attribute") == "session_state"]
    assert len(sess_evs) == 1
    assert sess_evs[0]["payload"]["entity_id"] == entity
    hot_open = await ws.get_hot(store, TID)
    assert any(s.get("entity") == entity for s in hot_open.get("states", []))

    live = sessions.get(sid)
    await sessions.flush(ctx, live, {"sid": "SECRET-COOKIE"}, sid)
    rows = await _ws_row(store, entity, "session_state")
    val = json.loads(rows[0]["value_json"])
    assert val["cookie_count"] == 1 and val["state"] == "open"
    assert rows[0]["version"] == 2
    assert "SECRET-COOKIE" not in rows[0]["value_json"]
    evs = await ev.list_events(store, TID)
    assert "SECRET-COOKIE" not in json.dumps([e["payload"] for e in evs], ensure_ascii=False)

    await sessions.close(ctx, sid)
    rows = await _ws_row(store, entity, "session_state")
    val = json.loads(rows[0]["value_json"])
    assert val["state"] == "closed"
    assert rows[0]["status"] == "refuted"
    assert rows[0]["version"] == 3
    await sessions.close(ctx, sid)
    # closing an already closed session is a no-op for the projection/event stream
    rows = await _ws_row(store, entity, "session_state")
    assert rows[0]["version"] == 3
    assert await _ws_event_count(store, TID) == 3
    assert all((s.get("entity") != entity) for s in (await ws.get_hot(store, TID)).get("states", []))

    before = await rp.snapshot_world_state(store, TID)
    await _delete_projections(store)
    res = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert res["diff"]["ok"] is True and res["verified"] is True
    strict = rp.diff_world_state(before, await rp.snapshot_world_state(store, TID),
                                 history_mode="strict")
    assert strict["ok"] is True
    row = (await _ws_row(store, entity, "session_state"))[0]
    assert json.loads(row["value_json"])["state"] == "closed"
    assert row["status"] == "refuted"


async def test_direct_sql_session_writes_are_reconciled(store):
    # open session with a stale/direct SQL update, bypassing update_session
    sid = await store.add_session(task_id=TID, kind="http", target="http://a.test",
                                  label="a", data={"cookies": {"x": "1"}})
    entity = f"session:session:{sid}"
    assert (await _ws_row(store, entity, "session_state"))[0]["status"] == "active"
    await store._exec("UPDATE sessions SET state='closed' WHERE id=?", (sid,))
    # world_state is still stale before reconciliation
    row = (await _ws_row(store, entity, "session_state"))[0]
    assert json.loads(row["value_json"])["state"] == "open"
    changed = await sessions.sync_world_state(store, TID)
    assert changed == 1
    row = (await _ws_row(store, entity, "session_state"))[0]
    assert json.loads(row["value_json"])["state"] == "closed"
    assert row["status"] == "refuted"
    assert (await sessions.sync_world_state(store, TID)) == 0

    # direct DELETE leaves an orphan world_state row -> reconciler marks it missing
    sid2 = await store.add_session(task_id=TID, kind="http", target="http://b.test",
                                   label="b", data={})
    entity2 = f"session:session:{sid2}"
    await store._exec("DELETE FROM sessions WHERE id=?", (sid2,))
    changed2 = await sessions.sync_world_state(store, TID)
    assert changed2 == 1
    row2 = (await _ws_row(store, entity2, "session_state"))[0]
    assert row2["status"] == "refuted"
    assert json.loads(row2["value_json"])["state"] == "missing"

    before = await rp.snapshot_world_state(store, TID)
    await _delete_projections(store)
    res = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert res["diff"]["ok"] is True and res["verified"] is True
    assert res["diff"]["state_history"]["mode"] == "recovery"


async def test_backfill_reconciles_direct_sql_session_drift(store):
    """Canonical reads also close direct SQL session drift (no manual call)."""
    sid = await store.add_session(task_id=TID, kind="http", target="http://direct.test",
                                  label="direct", data={})
    entity = f"session:session:{sid}"
    await store._exec("UPDATE sessions SET state='closed' WHERE id=?", (sid,))
    row = (await _ws_row(store, entity, "session_state"))[0]
    assert json.loads(row["value_json"])["state"] == "open"  # stale before reconcile
    await ws.backfill_from_fact_state(store, TID)
    row = (await _ws_row(store, entity, "session_state"))[0]
    assert json.loads(row["value_json"])["state"] == "closed"
    assert row["status"] == "refuted" and row["version"] == 2
    assert await _ws_event_count(store, TID) == 2
    # repeated canonical reads are no-ops
    assert await ws.backfill_from_fact_state(store, TID) == 0
    row = (await _ws_row(store, entity, "session_state"))[0]
    assert row["version"] == 2
    assert await _ws_event_count(store, TID) == 2


# --------------------------------------------------------------------------- #
# fact_state: ingest + invalidation emit events
# --------------------------------------------------------------------------- #
async def test_fact_state_ingest_and_invalidation_are_replayable(store):
    r = await fs.ingest(store, TID, "", subject="admin", predicate="login_outcome",
                        value="success", status="active", source_kind="fact",
                        source_id=101, evidence_refs=["fact:101"], confidence=0.7)
    assert r["predicate"] == "login_outcome"
    # login_outcome also projects session_state (active) and queries credentials
    rows = await _ws_row(store)
    attrs = {(row["entity_id"], row["attribute"]): row for row in rows}
    assert ("state:admin", "login_outcome") in attrs
    assert ("state:admin", "session_state") in attrs
    assert attrs[("state:admin", "login_outcome")]["status"] == "active"

    n = await fs.invalidate_subject(store, TID, subject="admin", reason="unit invalidated")
    assert n == 2
    rows = await _ws_row(store)
    assert all(row["status"] == "refuted" for row in rows)
    events = await ev.list_events(store, TID)
    assert any(e["kind"] == "world_state_invalidated" for e in events)
    assert sum(1 for e in events if e["kind"] in ws.WS_EVENT_KINDS) == 4
    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=? ORDER BY id", (TID,))
    assert len(hist) == 4
    assert [h["event_seq"] for h in hist] == [1, 2, 3, 4]

    before = await rp.snapshot_world_state(store, TID)
    await _delete_projections(store)
    res = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert res["diff"]["ok"] is True and res["verified"] is True
    strict = rp.diff_world_state(before, await rp.snapshot_world_state(store, TID),
                                 history_mode="strict")
    assert strict["ok"] is True
    rows = await _ws_row(store, "state:admin", "login_outcome")
    assert rows[0]["status"] == "refuted"
    assert json.loads(rows[0]["value_json"]) == {"text": "unit invalidated"}


# --------------------------------------------------------------------------- #
# legacy backfill: emits events, replay does not need legacy tables
# --------------------------------------------------------------------------- #
async def _seed_legacy(store, tid: str) -> None:
    now = "2026-12-31T00:00:00+00:00"
    await fs.ensure_tables(store)
    await claims_mod.ensure(store)
    await store._exec(
        "INSERT INTO fact_state(task_id,state_key,subject,predicate,value,status,source_kind,"
        "source_id,fact_id,evidence_refs,confidence,version,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, "legacykey1", "legacy-user", "login_outcome", "success", "active", "fact", 7, 7,
         '["fact:7"]', 0.7, 1, now))
    await store._exec(
        "INSERT INTO findings(task_id,title,severity,status,verify_state,impact_state,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
        (tid, "legacy finding", "high", "open", "verified", "vulnerable", now, now))
    await store._exec(
        "INSERT INTO credentials(task_id,label,username,created_at,meta) VALUES(?,?,?,?,?)",
        (tid, "legacy cred", "admin", now, '{"session_status":"verified"}'))
    await store._exec(
        "INSERT INTO sessions(task_id,label,kind,target,state,data,created_at,last_used_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (tid, "legacy session", "http", "http://legacy.test", "open",
         '{"cookies":{"a":"b"}}', now, now))
    await store._exec(
        "INSERT INTO claims(task_id,text,status,evidence_refs,source) VALUES(?,?,?,?,?)",
        (tid, "legacy claim", "supported", '["fact:7"]', "legacy"))


async def test_backfill_emits_events_and_replay_ignores_legacy_tables(store):
    legacy_tid = "t_legacy"
    await _seed_legacy(store, legacy_tid)
    n = await ws.backfill_from_fact_state(store, legacy_tid)
    assert n == 5
    events = await ev.list_events(store, legacy_tid)
    ws_events = [e for e in events if e["kind"] in ws.WS_EVENT_KINDS]
    assert len(ws_events) == 5
    entities = {e["payload"]["entity_id"] for e in ws_events}
    assert entities == {"state:legacy-user", "finding:finding:1",
                        "credential:credential:1", "session:session:1", "claim:claim:1"}
    rows = await _ws_row(store, task_id=legacy_tid)
    assert len(rows) == 5
    assert all(r["source_event_seq"] > 0 for r in rows)
    # backfill is a one-shot: a second call emits nothing
    assert await ws.backfill_from_fact_state(store, legacy_tid) == 0
    assert await _ws_event_count(store, legacy_tid) == 5

    # Drop the legacy fact_state/claims rows entirely: replay must not need them.
    await store._exec("DELETE FROM fact_state WHERE task_id=?", (legacy_tid,))
    await store._exec("DELETE FROM claims WHERE task_id=?", (legacy_tid,))
    before = await rp.snapshot_world_state(store, legacy_tid)
    await _delete_projections(store, legacy_tid)
    res = await ws.rebuild_world_state_from_events(
        store, legacy_tid, clear=True, verify=True, expected=before)
    assert res["diff"]["ok"] is True and res["verified"] is True
    strict = rp.diff_world_state(before, await rp.snapshot_world_state(store, legacy_tid),
                                 history_mode="strict")
    assert strict["ok"] is True
    assert res["world_state"] == 5 and res["state_history"] == 5


async def test_backfill_self_heals_projection_from_events_when_deleted(store):
    tid = "t_heal"
    await ws.record_state(store, tid, subject="a", predicate="finding_state",
                          value="x", source="u1", entity_kind="finding")
    await ws.record_state(store, tid, subject="a", predicate="finding_state",
                          value="y", source="u2", entity_kind="finding")
    before = await rp.snapshot_world_state(store, tid)
    await _delete_projections(store, tid)
    # context_capsule calls this on every round: with events present it must
    # rebuild from events, never re-project legacy tables.
    rebuilt = await ws.backfill_from_fact_state(store, tid)
    assert rebuilt == 1
    after = await rp.snapshot_world_state(store, tid)
    diff = rp.diff_world_state(before, after, history_mode="strict")
    assert diff["ok"] is True
    assert after["counts"]["world_state"] == 1
    assert after["counts"]["state_history"] == 2


async def test_legacy_projection_without_events_is_seeded_by_backfill(store):
    """Old emit_event=False backfill: projection exists, stream is empty."""
    tid = "t_old_backfill"
    await ws.ensure(store)
    await store._exec(
        "INSERT INTO entities(entity_id,task_id,kind,canonical_key,attrs_json) "
        "VALUES('state:legacy',?,'state','legacy','{}')", (tid,))
    await store._exec(
        "INSERT INTO world_state(task_id,entity_id,attribute,value_json,status,confidence,"
        "version,evidence_refs,source_event_seq) VALUES(?,?,?,?,?,?,?,?,0)",
        (tid, "state:legacy", "login_outcome", '{"text": "success"}', "active", 0.7, 3,
         '["fact:1"]'))
    await store._exec(
        "INSERT INTO state_history(task_id,entity_id,attribute,old_value_json,new_value_json,"
        "old_status,new_status,reason,evidence_refs,event_seq) VALUES(?,?,?,?,?,?,?,?,?,0)",
        (tid, "state:legacy", "login_outcome", "", '{"text": "success"}', "", "active",
         "legacy-reason", '["fact:1"]'))
    # No world-state events yet: backfill must seed the stream from the projection.
    assert await _ws_event_count(store, tid) == 0
    assert await ws.backfill_from_fact_state(store, tid) == 0
    events = await ev.list_events(store, tid)
    ws_events = [e for e in events if e["kind"] in ws.WS_EVENT_KINDS]
    assert len(ws_events) == 1
    payload = ws_events[0]["payload"]
    assert payload["value_json"] == '{"text": "success"}'
    assert payload["confidence"] == 0.7 and payload["version"] == 3
    assert payload["source"] == "legacy-reason"
    row = (await _ws_row(store, "state:legacy", "login_outcome", task_id=tid))[0]
    assert row["source_event_seq"] == ws_events[0]["seq"]
    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (tid,))
    assert len(hist) == 1 and hist[0]["event_seq"] == ws_events[0]["seq"]
    v = await rp.verify_world_state_against_events(store, tid)
    assert v["ok"] is True
    before = await rp.snapshot_world_state(store, tid)
    res = await ws.rebuild_world_state_from_events(
        store, tid, clear=True, verify=True, expected=before)
    assert res["diff"]["ok"] is True and res["verified"] is True
    assert res["state_history"] == 1


# --------------------------------------------------------------------------- #
# legacy drift reconciliation
# --------------------------------------------------------------------------- #
async def test_reconcile_repairs_lossy_dedupe_drift_then_rebuild(store):
    for val in ("A", "B", "A"):
        await ws.record_state(store, TID, subject="drift", predicate="finding_state",
                              value=val, source=f"u-{val}", entity_kind="finding")
    # Simulate the old value-only dedupe: the projection holds a value the
    # stream cannot reproduce (MANUAL-DRIFT), with a stale provenance pointer,
    # and one history row is missing.
    await store._exec(
        "UPDATE world_state SET value_json=?, status='active', confidence=0.9, version=7, "
        "evidence_refs=?, source_event_seq=1 WHERE task_id=? AND attribute='finding_state'",
        (json.dumps({"text": "MANUAL-DRIFT"}, ensure_ascii=False), '["manual:1"]', TID))
    await store._exec("DELETE FROM state_history WHERE task_id=? AND event_seq=3", (TID,))

    n_events = await _ws_event_count(store, TID)
    dry = await ws.reconcile_world_state_events(store, TID, dry_run=True)
    assert dry["events_appended"] == 0 and dry["dry_run"] is True
    assert len(dry["corrections"]) == 1
    assert await _ws_event_count(store, TID) == n_events

    rec = await ws.reconcile_world_state_events(store, TID)
    assert rec["events_appended"] == 1
    assert rec["pointers_updated"] == 1
    assert await _ws_event_count(store, TID) == n_events + 1
    row = (await _ws_row(store, "finding:drift", "finding_state"))[0]
    assert json.loads(row["value_json"]) == {"text": "MANUAL-DRIFT"}
    assert row["version"] == 7 and row["confidence"] == 0.9
    assert row["source_event_seq"] == n_events + 1
    # the correction preserved the projection: no value/status change
    snap_after = await rp.snapshot_world_state(store, TID)
    assert json.loads((await _ws_row(store, "finding:drift", "finding_state"))[0]["value_json"]) \
        == {"text": "MANUAL-DRIFT"}

    # idempotent
    rec2 = await ws.reconcile_world_state_events(store, TID)
    assert rec2["events_appended"] == 0 and rec2["pointers_updated"] == 0
    assert rec2["rows_inserted"] == 0

    # merge-rebuild restores the missing history rows without deleting anything
    merged = await ws.rebuild_world_state_from_events(
        store, TID, clear=False, verify=True, expected=snap_after)
    assert merged["verified"] is True and merged["diff"]["ok"] is True
    assert merged["diff"]["state_history"]["ok"] is True
    assert merged["diff"]["state_history"]["extra_ignored"] is True
    assert merged["history_inserted"] >= 1
    v = await rp.verify_world_state_against_events(store, TID)
    assert v["ok"] is True and v["diff"]["world_state"]["ok"] is True
    assert v["chain"]["ok"] is True
    # and a destructive replay now matches exactly
    final = await rp.snapshot_world_state(store, TID)
    full = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=final)
    assert full["diff"]["ok"] is True and full["verified"] is True
    strict = rp.diff_world_state(final, await rp.snapshot_world_state(store, TID),
                                 history_mode="strict")
    assert strict["ok"] is True
