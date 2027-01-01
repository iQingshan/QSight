"""World-state authority / evidence-merge / replay-hook semantics.

Covered here:

* authority fencing: a lower-authority write (observation=1, candidate=2)
  cannot change the value/status/confidence of a higher-authority row
  (verified proof=3), while a higher/equal authority may transition;
* same value+status re-observation merges evidence_refs (order-stable union),
  confidence=max and authority=max without bumping version or writing
  state_history, and emits a replayable ``world_state_evidence`` event;
* replay preserves merged evidence refs and does not invent history rows;
* normal transitions still bump version + history;
* the lazy ``control_plane.on_state_committed`` hook resolves ``verify:finding:N``
  on a verified/ proof state and reopens it on a refuted state, runs outside
  the state lock, never runs for evidence merges/fenced writes, and hook
  failures never break state writes;
* legacy migration/backfill assigns authority (verified finding_state -> 3) and
  fact_state invalidation refutations win authority 3 with invalidated refs.

All tests use a throw-away SQLite store under ``tmp_path``.  Run with::

    python -m pytest tests/test_world_state_semantics.py -q
"""

from __future__ import annotations

import json

import pytest

from qsight.core import control_plane as cp
from qsight.core import evidence_events as ev
from qsight.core import fact_state as fs
from qsight.core import world_state_replay as rp
from qsight.core import world_state_v2 as ws
from qsight.db.store import Store

TID = "t_ws_semantics"
FINDING_KEY = {"subject": "finding:7", "predicate": "finding_state", "entity_kind": "finding"}


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "ws_semantics.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _rows(store, sql, args=()):
    return [dict(r) for r in await store._fetchall(sql, args) or []]


async def _row(store, entity_id, attribute, task_id=TID):
    rows = await _rows(
        store,
        "SELECT * FROM world_state WHERE task_id=? AND entity_id=? AND attribute=?",
        (task_id, entity_id, attribute))
    return rows[0] if rows else None


async def _ws_events(store, task_id=TID):
    evs = await ev.list_events(store, task_id)
    return [e for e in evs if e["kind"] in ws.WS_EVENT_KINDS]


async def _delete_projections(store, task_id=TID):
    for table in ("world_state", "state_history", "hot_working_set", "entities"):
        await store._exec(f"DELETE FROM {table} WHERE task_id=?", (task_id,))


# --------------------------------------------------------------------------- #
# authority fencing
# --------------------------------------------------------------------------- #
async def test_lower_authority_candidate_cannot_overwrite_verified_state(store):
    first = await ws.record_state(
        store, TID, value="verified/proof_77", status="active",
        evidence_refs=["proof:77"], source="proof:77", confidence=0.9,
        authority=3, **FINDING_KEY)
    assert first["version"] == 1 and first["authority"] == 3
    before_row = await _row(store, "finding:finding:7", "finding_state")
    assert json.loads(before_row["value_json"]) == {"text": "verified/proof_77"}
    before_hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))
    before_events = await _ws_events(store)

    # Candidate (authority 2) with a different value is fenced.
    blocked = await ws.record_state(
        store, TID, value="high/rce", status="active",
        evidence_refs=["finding:9"], source="finding:9", confidence=0.95,
        authority=2, **FINDING_KEY)
    assert blocked["blocked"] is True and blocked["reason"] == "lower_authority"
    assert blocked["version"] == 1 and blocked["authority"] == 3
    assert blocked["requested_authority"] == 2
    row = await _row(store, "finding:finding:7", "finding_state")
    assert row["value_json"] == before_row["value_json"]
    assert row["status"] == "active"
    assert row["confidence"] == 0.9
    assert row["version"] == 1 and row["authority"] == 3
    # Different value/status: the lower-authority refs are NOT appended.
    assert json.loads(row["evidence_refs"]) == ["proof:77"]
    assert len(await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))) \
        == len(before_hist)
    assert [e["seq"] for e in await _ws_events(store)] == [e["seq"] for e in before_events]

    # Same through fact_state.ingest(source_kind="finding") -> authority 2.
    await fs.ingest(
        store, TID, "", subject="finding:7", predicate="finding_state",
        value="high/rce", status="active", source_kind="finding", source_id=9,
        evidence_refs=["finding:9"], confidence=0.95)
    row = await _row(store, "finding:finding:7", "finding_state")
    assert json.loads(row["value_json"]) == {"text": "verified/proof_77"}
    assert row["status"] == "active" and row["version"] == 1 and row["authority"] == 3
    assert json.loads(row["evidence_refs"]) == ["proof:77"]
    assert len(await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))) \
        == len(before_hist)
    assert [e["seq"] for e in await _ws_events(store)] == [e["seq"] for e in before_events]

    # Equal/higher authority (proof-level refutation, authority 3) may transition.
    refuted = await ws.record_state(
        store, TID, value="refuted", status="refuted", evidence_refs=["proof:78"],
        source="contradiction", confidence=0.95, authority=3, **FINDING_KEY)
    assert refuted["version"] == 2 and refuted["authority"] == 3
    row = await _row(store, "finding:finding:7", "finding_state")
    assert row["status"] == "refuted"
    assert json.loads(row["value_json"]) == {"text": "refuted"}
    assert row["authority"] == 3

    # A lower-authority re-observation cannot resurrect the refuted state.
    resurrect = await ws.record_state(
        store, TID, value="verified/proof_77", status="active",
        evidence_refs=["fact:1"], source="fact:1", confidence=0.99,
        authority=1, **FINDING_KEY)
    assert resurrect["blocked"] is True and resurrect["reason"] == "lower_authority"
    row = await _row(store, "finding:finding:7", "finding_state")
    assert row["status"] == "refuted" and row["version"] == 2 and row["authority"] == 3
    assert json.loads(row["value_json"]) == {"text": "refuted"}

    # Equal authority may restore (system/proof transition).
    restored = await ws.record_state(
        store, TID, value="verified/proof_77", status="active",
        evidence_refs=["proof:79"], source="proof:79", confidence=0.9,
        authority=3, **FINDING_KEY)
    assert restored["version"] == 3 and restored["authority"] == 3
    row = await _row(store, "finding:finding:7", "finding_state")
    assert row["status"] == "active"
    assert json.loads(row["value_json"]) == {"text": "verified/proof_77"}


# --------------------------------------------------------------------------- #
# evidence merge (same value + status)
# --------------------------------------------------------------------------- #
async def test_same_value_reobservation_merges_refs_without_version_bump(store):
    key = {"subject": "admin", "predicate": "login_outcome", "entity_kind": "state"}
    first = await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:1"],
        source="fact:1", confidence=0.6, authority=1, **key)
    assert first["version"] == 1

    second = await ws.record_state(
        store, TID, value="success", status="active",
        evidence_refs=["fact:2", "fact:1", "fact:2"], source="fact:2",
        confidence=0.85, authority=1, **key)
    assert second["evidence_merged"] is True
    assert "blocked" not in second
    assert second["version"] == 1
    # Order-stable union: existing refs first, then newly seen refs.
    assert second["evidence_refs"] == ["fact:1", "fact:2"]

    row = await _row(store, "state:admin", "login_outcome")
    assert row["version"] == 1
    assert json.loads(row["evidence_refs"]) == ["fact:1", "fact:2"]
    assert row["confidence"] == 0.85
    assert row["authority"] == 1
    assert row["source_event_seq"] == second["event_seq"] > first["event_seq"]

    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=? ORDER BY id", (TID,))
    assert len(hist) == 1 and hist[0]["event_seq"] == first["event_seq"]

    ws_events = await _ws_events(store)
    assert [e["kind"] for e in ws_events] == ["world_state_set", "world_state_evidence"]
    p = ws_events[1]["payload"]
    assert p["version"] == 1 and p["authority"] == 1 and p["confidence"] == 0.85
    assert p["evidence_refs"] == ["fact:1", "fact:2"]
    assert json.loads(p["value_json"]) == {"text": "success"}
    assert p["status"] == "active"
    assert p["value"] == "success"

    # Repeating the observation with nothing new is a no-op (no event spam).
    n_events = len(await ev.list_events(store, TID))
    third = await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:1"],
        source="fact:1", confidence=0.5, authority=1, **key)
    assert third.get("evidence_merged") is True and third.get("deduped") is True
    assert third["version"] == 1 and third["event_seq"] == second["event_seq"]
    assert len(await ev.list_events(store, TID)) == n_events
    assert len(await _ws_events(store)) == 2


async def test_lower_authority_same_value_can_only_append_evidence_refs(store):
    await ws.record_state(
        store, TID, value="verified/proof_77", status="active",
        evidence_refs=["proof:77"], source="proof:77", confidence=0.9,
        authority=3, **FINDING_KEY)

    # Same value+status from authority 1: refs merge, but confidence/authority
    # are not lowered and the version is not bumped.
    res = await ws.record_state(
        store, TID, value="verified/proof_77", status="active",
        evidence_refs=["fact:42", "proof:77"], source="fact:42",
        confidence=0.1, authority=1, **FINDING_KEY)
    assert res["evidence_merged"] is True and "blocked" not in res
    assert res["version"] == 1 and res["authority"] == 3
    row = await _row(store, "finding:finding:7", "finding_state")
    assert json.loads(row["evidence_refs"]) == ["proof:77", "fact:42"]
    assert row["confidence"] == 0.9 and row["authority"] == 3 and row["version"] == 1
    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))
    assert len(hist) == 1

    # Same lower authority with a DIFFERENT value is fenced (refs not appended).
    blocked = await ws.record_state(
        store, TID, value="high/rce", status="active", evidence_refs=["fact:43"],
        source="fact:43", confidence=0.99, authority=1, **FINDING_KEY)
    assert blocked["blocked"] is True
    row = await _row(store, "finding:finding:7", "finding_state")
    assert json.loads(row["value_json"]) == {"text": "verified/proof_77"}
    assert json.loads(row["evidence_refs"]) == ["proof:77", "fact:42"]
    assert row["confidence"] == 0.9 and row["version"] == 1 and row["authority"] == 3


# --------------------------------------------------------------------------- #
# replay / normal transitions
# --------------------------------------------------------------------------- #
async def test_replay_preserves_merged_evidence_refs(store):
    key = {"subject": "admin", "predicate": "login_outcome", "entity_kind": "state"}
    await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:1"],
        source="fact:1", confidence=0.6, authority=1, **key)
    await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:2"],
        source="fact:2", confidence=0.8, authority=1, **key)
    third = await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["proof:3"],
        source="proof:3", confidence=0.9, authority=3, **key)
    # Still an evidence merge: same value+status, version unchanged, authority
    # upgraded to the highest writer.
    assert third["evidence_merged"] is True
    assert third["version"] == 1 and third["authority"] == 3

    before = await rp.snapshot_world_state(store, TID)
    assert before["counts"]["world_state"] == 1
    assert before["counts"]["state_history"] == 1
    snap_row = before["world_state"][0]
    assert snap_row["authority"] == 3 and snap_row["version"] == 1
    assert snap_row["confidence"] == 0.9
    assert json.loads(snap_row["evidence_refs"]) == ["fact:1", "fact:2", "proof:3"]
    events_before = await ev.list_events(store, TID)

    await _delete_projections(store)
    rebuilt = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert rebuilt["verified"] is True and rebuilt["diff"]["ok"] is True
    assert rebuilt["world_state"] == 1 and rebuilt["state_history"] == 1
    assert rebuilt["transitions"] == 1 and rebuilt["evidence_events"] == 2
    assert rebuilt["events"] == 3

    row = await _row(store, "state:admin", "login_outcome")
    assert json.loads(row["evidence_refs"]) == ["fact:1", "fact:2", "proof:3"]
    assert row["version"] == 1 and row["authority"] == 3 and row["confidence"] == 0.9
    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))
    assert len(hist) == 1
    # The transition history row keeps the refs of the transition event.
    assert json.loads(hist[0]["evidence_refs"]) == ["fact:1"]
    assert hist[0]["event_seq"] == 1

    strict = rp.diff_world_state(
        before, await rp.snapshot_world_state(store, TID), history_mode="strict")
    assert strict["ok"] is True
    v = await rp.verify_world_state_against_events(store, TID)
    assert v["ok"] is True
    assert v["diff"]["world_state"]["ok"] is True and v["chain"]["ok"] is True

    # Replay never modifies the append-only stream.
    after_events = await ev.list_events(store, TID)
    assert [(e["seq"], e["hash"]) for e in after_events] == \
        [(e["seq"], e["hash"]) for e in events_before]


async def test_normal_transition_still_bumps_version_and_history(store):
    r1 = await ws.record_state(
        store, TID, value="high/rce", status="active", evidence_refs=["finding:1"],
        source="finding:1", confidence=0.6, authority=2, **FINDING_KEY)
    r2 = await ws.record_state(
        store, TID, value="verified/proof_1", status="active",
        evidence_refs=["proof:1"], source="proof:1", confidence=0.9,
        authority=3, **FINDING_KEY)
    r3 = await ws.record_state(
        store, TID, value="refuted", status="refuted", evidence_refs=["proof:2"],
        source="contradiction", confidence=0.95, authority=3, **FINDING_KEY)
    assert [r["version"] for r in (r1, r2, r3)] == [1, 2, 3]
    assert [r["authority"] for r in (r1, r2, r3)] == [2, 3, 3]

    row = await _row(store, "finding:finding:7", "finding_state")
    assert row["version"] == 3 and row["status"] == "refuted" and row["authority"] == 3
    assert json.loads(row["value_json"]) == {"text": "refuted"}

    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=? ORDER BY id", (TID,))
    assert len(hist) == 3
    assert [h["event_seq"] for h in hist] == [1, 2, 3]
    assert [(h["old_status"], h["new_status"]) for h in hist] == [
        ("", "active"), ("active", "active"), ("active", "refuted")]
    assert [json.loads(h["new_value_json"]) for h in hist] == [
        {"text": "high/rce"}, {"text": "verified/proof_1"}, {"text": "refuted"}]
    assert json.loads(hist[1]["old_value_json"]) == {"text": "high/rce"}

    ws_events = await _ws_events(store)
    assert [e["kind"] for e in ws_events] == [
        "world_state_set", "world_state_set", "world_state_invalidated"]
    assert [e["payload"]["version"] for e in ws_events] == [1, 2, 3]
    assert [e["payload"]["authority"] for e in ws_events] == [2, 3, 3]

    v = await rp.verify_world_state_against_events(store, TID)
    assert v["ok"] is True


async def test_reconcile_repairs_evidence_drift_without_phantom_history(store):
    key = {"subject": "admin", "predicate": "login_outcome", "entity_kind": "state"}
    first = await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:1"],
        source="fact:1", confidence=0.6, authority=1, **key)
    merged = await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:2"],
        source="fact:2", confidence=0.8, authority=1, **key)
    assert merged["evidence_merged"] is True and merged["version"] == 1
    evidence_seq = merged["event_seq"]
    assert evidence_seq > first["event_seq"]

    # (A) Stream ahead: an evidence event was appended but the projection update
    # was lost.  Reconcile must refresh the row from the fold, not append a
    # transition (which would add a phantom history row).
    await store._exec(
        "UPDATE world_state SET evidence_refs=?, confidence=?, authority=?,"
        " source_event_seq=? WHERE task_id=? AND entity_id='state:admin'"
        " AND attribute='login_outcome'",
        ('["fact:1"]', 0.6, 1, first["event_seq"], TID))
    dry = await ws.reconcile_world_state_events(store, TID, dry_run=True)
    assert dry["refreshed_rows"] == [{"entity_id": "state:admin",
                                      "attribute": "login_outcome"}]
    assert dry["events_appended"] == 0 and dry["rows_refreshed"] == 0
    rec = await ws.reconcile_world_state_events(store, TID)
    assert rec["rows_refreshed"] == 1
    assert rec["events_appended"] == 0 and rec["evidence_events_appended"] == 0
    row = await _row(store, "state:admin", "login_outcome")
    assert json.loads(row["evidence_refs"]) == ["fact:1", "fact:2"]
    assert row["confidence"] == 0.8 and row["authority"] == 1
    assert row["version"] == 1 and row["source_event_seq"] == evidence_seq
    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))
    assert len(hist) == 1
    assert len(await _ws_events(store)) == 2
    v = await rp.verify_world_state_against_events(store, TID)
    assert v["ok"] is True
    again = await ws.reconcile_world_state_events(store, TID)
    assert again["events_appended"] == 0
    assert again["rows_refreshed"] == 0 and again["rows_inserted"] == 0
    assert again["evidence_corrections"] == []

    # (B) Projection ahead: an evidence merge was projected without emitting
    # its event (emit_event=False).  Reconcile appends a world_state_evidence
    # correction with the same version; no history row and no version bump.
    silent = await ws.record_state(
        store, TID, value="success", status="active", evidence_refs=["fact:3"],
        source="fact:3", confidence=0.9, authority=3, emit_event=False, **key)
    assert silent["evidence_merged"] is True and silent["version"] == 1
    row = await _row(store, "state:admin", "login_outcome")
    assert json.loads(row["evidence_refs"]) == ["fact:1", "fact:2", "fact:3"]
    assert row["authority"] == 3 and row["confidence"] == 0.9
    drift = await rp.verify_world_state_against_events(store, TID)
    assert drift["ok"] is False

    dry2 = await ws.reconcile_world_state_events(store, TID, dry_run=True)
    assert dry2["evidence_corrections"] == [{"entity_id": "state:admin",
                                            "attribute": "login_outcome"}]
    assert dry2["events_appended"] == 0
    rec2 = await ws.reconcile_world_state_events(store, TID)
    assert rec2["evidence_events_appended"] == 1
    assert rec2["rows_refreshed"] == 0
    ws_events = await _ws_events(store)
    assert [e["kind"] for e in ws_events] == [
        "world_state_set", "world_state_evidence", "world_state_evidence"]
    p = ws_events[-1]["payload"]
    assert p["version"] == 1 and p["authority"] == 3 and p["confidence"] == 0.9
    assert p["evidence_refs"] == ["fact:1", "fact:2", "fact:3"]
    assert p["status"] == "active" and p["reconcile"] is True
    row = await _row(store, "state:admin", "login_outcome")
    assert row["version"] == 1 and row["authority"] == 3 and row["confidence"] == 0.9
    assert json.loads(row["evidence_refs"]) == ["fact:1", "fact:2", "fact:3"]
    assert row["source_event_seq"] == ws_events[-1]["seq"]
    hist = await _rows(store, "SELECT * FROM state_history WHERE task_id=?", (TID,))
    assert len(hist) == 1
    v = await rp.verify_world_state_against_events(store, TID)
    assert v["ok"] is True and v["chain"]["ok"] is True
    folded = rp.fold_world_state_events(await ev.list_events(store, TID), task_id=TID)
    assert folded["transitions"] == 1 and folded["evidence_events"] == 2
    assert len(folded["state_history"]) == 1
    before = await rp.snapshot_world_state(store, TID)
    await _delete_projections(store)
    rebuilt = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert rebuilt["verified"] is True and rebuilt["diff"]["ok"] is True
    assert rebuilt["state_history"] == 1


# --------------------------------------------------------------------------- #
# control-plane hook
# --------------------------------------------------------------------------- #
async def test_control_plane_hook_resolves_and_reopens_verify_question(store, monkeypatch):
    task = await store.create_task(title="ws-sem-hook", goal="semantics",
                                   scope=["http://example.test"])
    tid = str(task["id"])
    qkey = "verify:finding:7"
    await cp.prepare_intent(
        store, tid, "验证 finding #7 账号接管",
        {"question_key": qkey, "resolution_policy": "verified",
         "finding_id": 7, "scheduling_lane": "verify"})

    async def _q():
        rows = await _rows(
            store, "SELECT * FROM questions WHERE task_id=? AND question_key=?", (tid, qkey))
        return rows[0] if rows else None

    q0 = await _q()
    assert q0 is not None and q0["status"] == "open"
    assert q0["resolution_policy"] == "verified"

    calls: list[dict] = []
    orig = cp.on_state_committed

    async def spy(store_, task_id, **kwargs):
        calls.append({"task_id": task_id,
                      "lock_held": ws._state_lock(store_, task_id).locked(), **kwargs})
        return await orig(store_, task_id, **kwargs)

    monkeypatch.setattr(cp, "on_state_committed", spy)
    base = {"subject": "finding:7", "predicate": "finding_state", "entity_kind": "finding"}

    # 1) Candidate finding (authority 2, non-verified value): hook fires for the
    #    real transition but does not resolve the verification question.
    cand = await ws.record_state(
        store, tid, value="high/rce", status="active", evidence_refs=["finding:7"],
        source="finding:7", confidence=0.6, authority=2, **base)
    assert cand["version"] == 1
    assert len(calls) == 1
    assert calls[0]["task_id"] == tid and calls[0]["status"] == "active"
    assert calls[0]["predicate"] == "finding_state" and calls[0]["version"] == 1
    assert calls[0]["lock_held"] is False
    assert (await _q())["status"] == "open"

    # 2) Proof-verified finding_state (verified/...) commits -> question resolves.
    ver = await ws.record_state(
        store, tid, value="verified/proof_7", status="active",
        evidence_refs=["proof:7"], source="proof:7", confidence=0.9,
        authority=3, **base)
    assert ver["version"] == 2
    assert len(calls) == 2
    assert calls[1]["lock_held"] is False
    assert calls[1]["value"] == "verified/proof_7" and calls[1]["status"] == "active"
    assert calls[1]["version"] == 2
    q = await _q()
    assert q["status"] == "resolved"
    assert q["resolved_by_ref"] == "state:finding:7:finding_state"

    # 3) Same-value evidence merge: no version bump, and the hook is NOT called.
    merged = await ws.record_state(
        store, tid, value="verified/proof_7", status="active",
        evidence_refs=["exchange:1"], source="proof:7", confidence=0.95,
        authority=3, **base)
    assert merged["evidence_merged"] is True and merged["version"] == 2
    assert len(calls) == 2
    assert (await _q())["status"] == "resolved"

    # 4) Authority-3 refutation is a real transition -> the hook reopens it.
    ref = await ws.record_state(
        store, tid, value="refuted", status="refuted", evidence_refs=["proof:8"],
        source="contradiction", confidence=0.95, authority=3, **base)
    assert ref["version"] == 3
    assert len(calls) == 3 and calls[2]["lock_held"] is False
    assert calls[2]["status"] == "refuted" and calls[2]["version"] == 3
    q = await _q()
    assert q["status"] == "open" and q["resolved_by_ref"] == ""

    # 5) A fenced lower-authority write never reaches the hook.
    blocked = await ws.record_state(
        store, tid, value="verified/proof_7", status="active",
        evidence_refs=["fact:1"], source="fact:1", confidence=0.99,
        authority=1, **base)
    assert blocked["blocked"] is True
    assert len(calls) == 3
    assert (await _q())["status"] == "open"

    # 6) End-to-end: fact_state proof ingest (authority 3) resolves again.
    await fs.ingest(
        store, tid, "", subject="finding:7", predicate="finding_state",
        value="verified/proof_7b", status="active", source_kind="proof",
        source_id=7, evidence_refs=["proof:7b"], confidence=0.92)
    assert len(calls) == 4 and calls[3]["lock_held"] is False
    assert (await _q())["status"] == "resolved"
    row = await _row(store, "finding:finding:7", "finding_state", task_id=tid)
    assert row["version"] == 4 and row["authority"] == 3


async def test_control_plane_hook_failure_never_breaks_state_write(store, monkeypatch):
    async def boom(*args, **kwargs):
        raise RuntimeError("control plane unavailable")

    monkeypatch.setattr(cp, "on_state_committed", boom)
    res = await ws.record_state(
        store, TID, subject="blocker", predicate="blocker_state", value="captcha",
        status="active", evidence_refs=["fact:1"], source="unit")
    row = await _row(store, "state:blocker", "blocker_state")
    assert row is not None
    assert res["version"] == 1 and res["authority"] == 1
    assert json.loads(row["value_json"]) == {"text": "captcha"}
    assert row["version"] == 1 and row["status"] == "active"
    ws_events = await _ws_events(store)
    assert [e["kind"] for e in ws_events] == ["world_state_set"]


# --------------------------------------------------------------------------- #
# legacy migration / backfill
# --------------------------------------------------------------------------- #
async def test_authority_migration_adds_column_and_backfills_legacy_rows(store):
    # Old-schema projection table: no authority column.
    await store._exec(
        "CREATE TABLE world_state(task_id TEXT, entity_id TEXT, attribute TEXT,"
        " value_json TEXT DEFAULT '{}', status TEXT DEFAULT 'active',"
        " confidence REAL DEFAULT 0.5, version INTEGER DEFAULT 1,"
        " evidence_refs TEXT DEFAULT '[]', source_event_seq INTEGER DEFAULT 0,"
        " hot INTEGER DEFAULT 0, updated_at TEXT DEFAULT '',"
        " PRIMARY KEY(task_id,entity_id,attribute))")
    legacy = [
        ("finding:finding:1", "finding_state", '{"text": "verified/proof_1"}', "active", 0.9,
         2, '["proof:1"]', 2),
        ("finding:finding:2", "finding_state", '{"text": "high/rce"}', "active", 0.6,
         1, '["finding:2"]', 1),
        ("finding:finding:3", "finding_state", '{"text": "refuted"}', "refuted", 0.9,
         3, '["proof:3"]', 3),
        ("state:admin", "login_outcome", '{"text": "success"}', "active", 0.7,
         1, '["fact:1"]', 1),
    ]
    for eid, attr, vj, status, conf, ver, refs, seq in legacy:
        await store._exec(
            "INSERT INTO world_state(task_id,entity_id,attribute,value_json,status,"
            "confidence,version,evidence_refs,source_event_seq) VALUES(?,?,?,?,?,?,?,?,?)",
            (TID, eid, attr, vj, status, conf, ver, refs, seq))
    cols_before = {r["name"] for r in await _rows(store, "PRAGMA table_info(world_state)")}
    assert "authority" not in cols_before

    await ws.ensure(store)
    cols_after = {r["name"] for r in await _rows(store, "PRAGMA table_info(world_state)")}
    assert "authority" in cols_after
    got = {r["entity_id"]: r["authority"] for r in await _rows(
        store, "SELECT entity_id,authority FROM world_state WHERE task_id=?", (TID,))}
    assert got == {
        "finding:finding:1": 3,   # verified finding_state
        "finding:finding:2": 2,   # finding candidate
        "finding:finding:3": 3,   # legacy finding refutation
        "state:admin": 1,         # plain observation
    }
    markers = await _rows(store, "SELECT name FROM world_state_migrations")
    assert [m["name"] for m in markers] == ["world_state.authority_v1"]

    # The migrated verified row now fences lower-authority candidates.
    blocked = await ws.record_state(
        store, TID, value="high/rce", status="active", evidence_refs=["finding:9"],
        source="finding:9", confidence=0.95, authority=2,
        subject="finding:1", predicate="finding_state", entity_kind="finding")
    assert blocked["blocked"] is True
    row = await _row(store, "finding:finding:1", "finding_state")
    assert json.loads(row["value_json"]) == {"text": "verified/proof_1"}
    assert row["version"] == 2 and row["authority"] == 3

    # Backfill is a one-shot migration: a later row at authority 1 is not
    # re-elevated by a subsequent ensure() (simulated process restart).
    await store._exec(
        "UPDATE world_state SET authority=1 WHERE task_id=? AND entity_id='state:admin'", (TID,))
    store._ws_authority_ready = False
    await ws.ensure(store)
    row = await _row(store, "state:admin", "login_outcome")
    assert row["authority"] == 1


def test_legacy_events_without_authority_infer_from_state_semantics():
    def ev_(seq, entity_id, attr, value, status="active"):
        return {
            "seq": seq,
            "kind": ("world_state_invalidated" if status == "refuted"
                     else "world_state_set"),
            "ts": "2027-01-01T00:00:00+00:00",
            "payload": {
                "entity_id": entity_id, "subject": entity_id.split(":", 1)[-1],
                "attribute": attr, "value": value, "status": status,
                "confidence": 0.6, "version": seq, "evidence_refs": [],
            },
        }

    events = [
        ev_(1, "finding:finding:1", "finding_state", "verified/proof_1"),
        ev_(2, "finding:finding:2", "finding_state", "high/rce"),
        ev_(3, "finding:finding:3", "finding_state", "not reproduced", status="refuted"),
        ev_(4, "state:admin", "login_outcome", "success"),
        ev_(5, "finding:finding:4", "finding_state",
            {"severity": "high", "verify": "verified"}),
    ]
    folded = rp.fold_world_state_events(events, task_id="t_legacy_fold")
    assert folded["events"] == 5 and folded["transitions"] == 5
    assert folded["evidence_events"] == 0
    auth = {r["entity_id"]: r["authority"] for r in folded["world_state"]}
    assert auth == {
        "finding:finding:1": 3, "finding:finding:2": 2, "finding:finding:3": 3,
        "state:admin": 1, "finding:finding:4": 3,
    }
    assert len(folded["state_history"]) == 5


async def test_backfill_assigns_authority_by_source_and_verified_finding(store):
    now = "2026-12-31T00:00:00+00:00"
    await fs.ensure_tables(store)
    await store._exec(
        "INSERT INTO fact_state(task_id,state_key,subject,predicate,value,status,"
        "source_kind,source_id,fact_id,evidence_refs,confidence,version,updated_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (TID, "k_proof", "finding:5", "finding_state", "verified/proof_5", "active",
         "proof", 5, 5, '["proof:5"]', 0.9, 1, now))
    await store._exec(
        "INSERT INTO fact_state(task_id,state_key,subject,predicate,value,status,"
        "source_kind,source_id,fact_id,evidence_refs,confidence,version,updated_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (TID, "k_fact", "legacy-user", "login_outcome", "success", "active",
         "fact", 3, 3, '["fact:3"]', 0.7, 1, now))
    await store._exec(
        "INSERT INTO findings(id,task_id,title,severity,status,verify_state,impact_state,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (8, TID, "verified legacy finding", "high", "open", "verified",
         "vulnerable", now, now))

    n = await ws.backfill_from_fact_state(store, TID)
    assert n == 3
    rows = {r["entity_id"]: r for r in await _rows(
        store, "SELECT * FROM world_state WHERE task_id=?", (TID,))}
    assert set(rows) == {"finding:finding:5", "state:legacy-user", "finding:finding:8"}
    assert rows["finding:finding:5"]["authority"] == 3    # proof-sourced verified
    assert rows["finding:finding:8"]["authority"] == 3    # verified findings row
    assert rows["state:legacy-user"]["authority"] == 1    # fact observation

    ws_events = await _ws_events(store)
    assert len(ws_events) == 3
    auth_by_entity = {e["payload"]["entity_id"]: e["payload"]["authority"]
                      for e in ws_events}
    assert auth_by_entity == {
        "finding:finding:5": 3, "state:legacy-user": 1, "finding:finding:8": 3,
    }

    before = await rp.snapshot_world_state(store, TID)
    await _delete_projections(store)
    res = await ws.rebuild_world_state_from_events(
        store, TID, clear=True, verify=True, expected=before)
    assert res["verified"] is True and res["diff"]["ok"] is True
    assert res["world_state"] == 3 and res["state_history"] == 3


# --------------------------------------------------------------------------- #
# fact_state authority mapping + invalidation
# --------------------------------------------------------------------------- #
async def test_fact_state_invalidation_wins_authority_and_keeps_refs(store):
    # source_kind -> authority: fact=1, finding=2, proof=3.
    await fs.ingest(
        store, TID, "", subject="obs", predicate="blocker_state", value="captcha",
        status="active", source_kind="fact", source_id=1, evidence_refs=["fact:1"],
        confidence=0.6)
    assert (await _row(store, "state:obs", "blocker_state"))["authority"] == 1

    await fs.ingest(
        store, TID, "", subject="finding:11", predicate="finding_state",
        value="high/rce", status="active", source_kind="finding", source_id=11,
        evidence_refs=["finding:11"], confidence=0.6)
    row = await _row(store, "finding:finding:11", "finding_state")
    assert row["authority"] == 2 and row["version"] == 1

    await fs.ingest(
        store, TID, "", subject="finding:9", predicate="finding_state",
        value="verified/proof_9", status="active", source_kind="proof", source_id=9,
        evidence_refs=["proof:9", "exchange:9"], confidence=0.9)
    row = await _row(store, "finding:finding:9", "finding_state")
    assert row["authority"] == 3 and row["version"] == 1
    assert json.loads(row["evidence_refs"]) == ["proof:9", "exchange:9"]

    # A candidate cannot overwrite the verified state.
    blocked = await ws.record_state(
        store, TID, subject="finding:9", predicate="finding_state", value="high/rce",
        status="active", evidence_refs=["finding:11"], source="finding:11",
        confidence=0.95, authority=2, entity_kind="finding")
    assert blocked["blocked"] is True
    row = await _row(store, "finding:finding:9", "finding_state")
    assert json.loads(row["value_json"]) == {"text": "verified/proof_9"}
    assert row["status"] == "active" and row["version"] == 1 and row["authority"] == 3

    # Real invalidation (system refutation, authority 3) wins over the verified
    # state and carries the invalidated evidence refs.
    n = await fs.invalidate_subject(store, TID, subject="finding:9",
                                    reason="proof 反证：不成立")
    assert n == 1
    row = await _row(store, "finding:finding:9", "finding_state")
    assert row["status"] == "refuted" and row["authority"] == 3 and row["version"] == 2
    assert json.loads(row["value_json"]) == {"text": "proof 反证：不成立"}
    assert json.loads(row["evidence_refs"]) == ["proof:9", "exchange:9"]

    # A lower-authority re-observation cannot resurrect the refuted state.
    res = await ws.record_state(
        store, TID, subject="finding:9", predicate="finding_state",
        value="verified/proof_9", status="active", evidence_refs=["fact:9"],
        source="fact:9", confidence=0.99, authority=1, entity_kind="finding")
    assert res["blocked"] is True
    row = await _row(store, "finding:finding:9", "finding_state")
    assert row["status"] == "refuted" and row["authority"] == 3 and row["version"] == 2

    # invalidate_source: the invalidating source ref is added to the refutation.
    await fs.ingest(
        store, TID, "", subject="finding:10", predicate="finding_state",
        value="verified/proof_10", status="active", source_kind="proof", source_id=10,
        evidence_refs=["exchange:10"], confidence=0.9)
    n2 = await fs.invalidate_source(store, TID, "proof", 10, reason="proof 反证")
    assert n2 == 1
    row = await _row(store, "finding:finding:10", "finding_state")
    assert row["status"] == "refuted" and row["authority"] == 3
    assert json.loads(row["evidence_refs"]) == ["exchange:10", "proof:10"]
    inv = [e for e in await ev.list_events(store, TID)
           if e["kind"] == "world_state_invalidated"]
    assert inv[-1]["payload"]["authority"] == 3
    assert inv[-1]["payload"]["evidence_refs"] == ["exchange:10", "proof:10"]
