"""Capability ledger / transfer invalidation when a finding is refuted.

All tests use a throw-away SQLite store under ``tmp_path``; they never touch
``data/qsight.db``.  Run with::

    python -m pytest tests/test_capability_invalidation.py -q
"""

from __future__ import annotations

import json

import pytest

from qsight.core import belief_graph, capability_ledger, capability_transfer
from qsight.db.rows import ensure_finding_origin_column
from qsight.db.store import Store

T0 = "2026-12-30T10:00:00+00:00"
REASON = "反证审计：oracle/对照证据否定 RCE"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "capability_invalidation.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _new_task(store, title="capability invalidation", scope=None):
    task = await store.create_task(
        title=title, goal="verify capability invalidation",
        scope=list(scope or ["http://example.test"]))
    return task["id"]


async def _add_finding(store, tid, title, *, verify_state="verified", **kw):
    await ensure_finding_origin_column(store)
    # A ``verified`` finding that is meant to be a valid proof must carry both
    # proof_level>=3 and non-empty evidence_quotes (capability proof binding).
    default_quotes = "HTTP/1.1 200 OK uid=33(www-data)" if verify_state == "verified" else ""
    data = {
        "task_id": tid, "intent_id": 0, "title": title, "severity": "high",
        "status": "open", "evidence": "", "impact_state": "impact-proven",
        "created_at": T0, "updated_at": T0, "verify_state": verify_state,
        "proof_level": 3 if verify_state == "verified" else 0, "proof_basis": "",
        "evidence_quotes": default_quotes, "verify_note": "", "endpoint": "", "vulnclass": "",
        "root_cause": "", "parameter": "", "origin": "", "affected_endpoints": "[]",
        "counterevidence": "", "disposition": "open", "dedupe_key": "",
        "root_cause_key": "", "target": "", "repro": "", "traffic_refs": "[]",
    }
    data.update(kw)
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _add_capability(store, tid, *, verb, obj="RCE", proving_ids,
                          status="held", verified=True, extra=None):
    """Insert a capability fact exactly like record_fact persists it."""
    payload = {
        "subtype": "capability", "status": status, "holder": "agent",
        "verb": verb, "object": obj, "precondition": "",
        "evidence": f"observed {verb} {obj}", "confidence": "observed",
        "proving_ids": list(proving_ids), "verified": bool(verified),
        "observed": True,
    }
    payload.update(extra or {})
    return await store.add_node(
        tid, "fact", f"capability {verb} {obj}", detail=f"observed {verb} {obj}",
        state="confirmed", payload=payload)


async def _add_pattern(store, tid, node_id, *, verb, obj="RCE", scope=None):
    payload = {
        "subtype": "capability", "status": "held", "holder": "agent",
        "verb": verb, "object": obj, "evidence": f"observed {verb} {obj}",
        "verified": True, "observed": True, "confidence": "observed",
    }
    return await capability_transfer.register_pattern(
        store, payload, source_task_id=tid, source_node_id=int(node_id),
        scope=list(scope) if scope else None)


async def _node(store, node_id):
    row = await store._fetchone(
        "SELECT id, state, payload, updated_at FROM exploration_nodes WHERE id=?",
        (int(node_id),))
    assert row is not None, f"node {node_id} missing"
    return {
        "id": int(row["id"]), "state": str(row["state"]),
        "updated_at": str(row["updated_at"]),
        "payload": json.loads(row["payload"] or "{}"),
    }


async def _findings_state(store, finding_id):
    row = await store._fetchone(
        "SELECT verify_state FROM findings WHERE id=?", (int(finding_id),))
    assert row is not None, f"finding {finding_id} missing"
    return str(row["verify_state"])


async def _patterns(store):
    return {str(p["id"]): p for p in await capability_transfer._load_patterns(store)}


# --------------------------------------------------------------------------- #
# 1) capability ledger invalidation
# --------------------------------------------------------------------------- #
async def test_invalidate_finding_closes_only_capabilities_citing_it(store):
    tid = await _new_task(store)
    f_ref = await _add_finding(store, tid, "fake RCE")
    f_keep = await _add_finding(store, tid, "real SQLi")
    cap_ref = await _add_capability(store, tid, verb="execute", proving_ids=[f_ref])
    cap_other = await _add_capability(store, tid, verb="read", proving_ids=[f_keep])
    cap_nonfinding = await _add_capability(store, tid, verb="upload", proving_ids=[99999])
    plain_fact = await store.add_node(
        tid, "fact", "plain note with proving ids", state="confirmed",
        payload={"proving_ids": [f_ref]})
    intent = await store.add_node(
        tid, "intent", f"follow-up on finding #{f_ref}", state="open",
        payload={"depends_on_findings": [f_ref]})

    out = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)

    # Existing JTMS intent propagation still works alongside the new hook.
    assert out["finding_id"] == f_ref
    assert out["intents_paused"] == 1
    intent_row = await _node(store, intent)
    assert intent_row["state"] == "paused"
    assert await _findings_state(store, f_ref) == "not_reproduced"

    # Only the capability citing f_ref is closed + invalidated metadata written.
    assert out["capabilities_closed"] == 1
    assert out["capability_ids"] == [cap_ref]
    cap = await _node(store, cap_ref)
    payload = cap["payload"]
    assert cap["state"] == "closed"
    assert payload["status"] == "closed"
    assert payload["verified"] is False
    assert payload["invalidated_by_finding"] == f_ref
    assert REASON in payload["invalidated_reason"]
    assert payload["updated_at"]
    assert payload["invalidated_at"]
    assert cap["updated_at"] == payload["updated_at"]
    # Original proof fields are kept for audit; only the verdict changes.
    assert payload["proving_ids"] == [f_ref]
    assert payload["verb"] == "execute"

    # Unrelated capabilities are untouched.
    other = await _node(store, cap_other)
    assert other["state"] == "confirmed"
    assert other["payload"]["status"] == "held"
    assert other["payload"]["verified"] is True
    assert "invalidated_by_finding" not in other["payload"]
    nonfinding = await _node(store, cap_nonfinding)
    assert nonfinding["payload"]["status"] == "held"
    assert nonfinding["payload"]["verified"] is True
    # A non-capability fact that happens to mention the finding id is untouched.
    plain = await _node(store, plain_fact)
    assert plain["state"] == "confirmed"
    assert "status" not in plain["payload"]
    assert "invalidated_by_finding" not in plain["payload"]

    # Ledger read paths now see the closed capability as unconsumeable.
    states = await capability_ledger.states(store, tid)
    assert states[cap_ref] == "closed"
    assert states[cap_other] == "held"

    # Repeating the same invalidation does not rewrite metadata or double count.
    out2 = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)
    assert out2["capabilities_closed"] == 0
    assert out2["capability_ids"] == []
    again = await _node(store, cap_ref)
    assert again["payload"]["invalidated_at"] == payload["invalidated_at"]
    assert again["payload"]["updated_at"] == payload["updated_at"]


# --------------------------------------------------------------------------- #
# 2) transfer pattern revocation via invalidate_finding
# --------------------------------------------------------------------------- #
async def test_invalidate_finding_revokes_only_matching_transfer_patterns(store):
    tid = await _new_task(store, title="task A")
    other_tid = await _new_task(store, title="task B")
    f_ref = await _add_finding(store, tid, "fake RCE to refute")
    f_keep = await _add_finding(store, tid, "real finding")
    cap_a = await _add_capability(store, tid, verb="execute", obj="RCE", proving_ids=[f_ref])
    cap_b = await _add_capability(store, tid, verb="read", obj="/etc/passwd", proving_ids=[f_keep])
    p_a = await _add_pattern(store, tid, cap_a, verb="execute", obj="RCE")
    p_a_bound = await _add_pattern(store, tid, cap_a, verb="execute", obj="RCE",
                                   scope=["example.test"])
    p_b = await _add_pattern(store, tid, cap_b, verb="read", obj="/etc/passwd")
    p_other_task = await _add_pattern(store, other_tid, cap_a, verb="execute", obj="RCE")

    before = await _patterns(store)
    assert len({p_a["id"], p_a_bound["id"], p_b["id"], p_other_task["id"]}) == 4
    assert all(p["status"] == "active" for p in before.values())

    out = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)

    assert out["capabilities_closed"] == 1
    assert out["capability_ids"] == [cap_a]
    assert out["patterns_revoked"] == 2
    assert set(out["pattern_ids"]) == {p_a["id"], p_a_bound["id"]}

    rows = await _patterns(store)
    for pid in (p_a["id"], p_a_bound["id"]):
        pattern = rows[pid]
        assert pattern["status"] == "revoked"
        assert pattern["revoked_at"]
        assert pattern["updated_at"]
        assert f"finding #{f_ref}" in str(pattern["revoke_reason"])
        assert REASON in str(pattern["revoke_reason"])
    # Same task / different capability node stays active.
    assert rows[p_b["id"]]["status"] == "active"
    assert "revoked_at" not in rows[p_b["id"]]
    # Other task / same numeric node id stays active.
    assert rows[p_other_task["id"]]["status"] == "active"
    assert "revoked_at" not in rows[p_other_task["id"]]
    # The non-cited capability itself also stays held/verified.
    cap_b_node = await _node(store, cap_b)
    assert cap_b_node["payload"]["status"] == "held"
    assert cap_b_node["payload"]["verified"] is True

    # Second invalidation: already closed + already revoked, nothing duplicated.
    first_revoked_at = rows[p_a["id"]]["revoked_at"]
    first_reason = rows[p_a["id"]]["revoke_reason"]
    out2 = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)
    assert out2["capabilities_closed"] == 0
    assert out2["patterns_revoked"] == 0
    assert out2["pattern_ids"] == []
    rows2 = await _patterns(store)
    assert rows2[p_a["id"]]["revoked_at"] == first_revoked_at
    assert rows2[p_a["id"]]["revoke_reason"] == first_reason
    # ... and the unrelated patterns are still active.
    assert rows2[p_b["id"]]["status"] == "active"
    assert rows2[p_other_task["id"]]["status"] == "active"


# --------------------------------------------------------------------------- #
# 3) unrelated finding changes nothing
# --------------------------------------------------------------------------- #
async def test_unrelated_finding_leaves_capabilities_and_patterns_active(store):
    tid = await _new_task(store)
    f_keep = await _add_finding(store, tid, "real finding")
    f_unrelated = await _add_finding(store, tid, "unrelated finding")
    cap = await _add_capability(store, tid, verb="execute", proving_ids=[f_keep])
    pattern = await _add_pattern(store, tid, cap, verb="execute")

    out = await belief_graph.invalidate_finding(store, tid, f_unrelated, REASON)

    assert out["capabilities_closed"] == 0
    assert out["capability_ids"] == []
    assert out["patterns_revoked"] == 0
    assert out["pattern_ids"] == []
    node = await _node(store, cap)
    assert node["state"] == "confirmed"
    assert node["payload"]["status"] == "held"
    assert node["payload"]["verified"] is True
    assert "invalidated_by_finding" not in node["payload"]
    rows = await _patterns(store)
    assert rows[pattern["id"]]["status"] == "active"
    assert "revoked_at" not in rows[pattern["id"]]
    # The unrelated finding itself is still refuted at the finding layer.
    assert await _findings_state(store, f_unrelated) == "not_reproduced"
    assert await _findings_state(store, f_keep) == "verified"


# --------------------------------------------------------------------------- #
# 4) public revoke helper: exact matching + idempotency
# --------------------------------------------------------------------------- #
async def test_revoke_patterns_by_source_node_matches_both_task_and_node(store):
    tid = await _new_task(store)
    other_tid = await _new_task(store, title="other task")
    p_match1 = await _add_pattern(store, tid, 101, verb="execute", obj="RCE")
    p_match2 = await _add_pattern(store, tid, 101, verb="read", obj="/etc/hosts")
    p_same_task_other_node = await _add_pattern(store, tid, 102, verb="upload", obj="webshell")
    p_other_task_same_node = await _add_pattern(store, other_tid, 101, verb="execute", obj="RCE")

    revoked = await capability_transfer.revoke_patterns_by_source_node(
        store, source_task_id=tid, source_node_id=101, reason="unit test",
        now="2026-12-30T12:00:00+00:00")
    assert {p["id"] for p in revoked} == {p_match1["id"], p_match2["id"]}
    assert all(p["status"] == "revoked" for p in revoked)
    assert all(p["revoke_reason"] == "unit test" for p in revoked)
    assert all(p["revoked_at"] for p in revoked)
    first_revoked_at = {p["id"]: p["revoked_at"] for p in revoked}

    rows = await _patterns(store)
    assert rows[p_match1["id"]]["status"] == "revoked"
    assert rows[p_match2["id"]]["status"] == "revoked"
    assert rows[p_same_task_other_node["id"]]["status"] == "active"
    assert rows[p_other_task_same_node["id"]]["status"] == "active"

    # Idempotent: no second revocation, no rewrite of timestamp or original reason.
    again = await capability_transfer.revoke_patterns_by_source_node(
        store, source_task_id=tid, source_node_id=101, reason="other reason",
        now="2026-12-30T13:00:00+00:00")
    assert again == []
    rows2 = await _patterns(store)
    assert rows2[p_match1["id"]]["revoked_at"] == first_revoked_at[p_match1["id"]]
    assert rows2[p_match1["id"]]["revoke_reason"] == "unit test"
    # Alias shares the same behaviour.
    assert await capability_transfer.revoke_by_source_node(
        store, source_task_id=tid, source_node_id=101, reason="x") == []
    # Invalid identifiers fail closed: nothing is revoked.
    assert await capability_transfer.revoke_patterns_by_source_node(
        store, source_task_id="", source_node_id=101) == []
    assert await capability_transfer.revoke_patterns_by_source_node(
        store, source_task_id=tid, source_node_id=0) == []
    rows3 = await _patterns(store)
    assert rows3[p_same_task_other_node["id"]]["status"] == "active"
    assert rows3[p_other_task_same_node["id"]]["status"] == "active"


# --------------------------------------------------------------------------- #
# 4b) end-to-end: auto-registered pattern is revoked, not resurrected
# --------------------------------------------------------------------------- #
async def test_auto_registered_pattern_is_revoked_with_its_source_capability(store):
    from qsight.graphs.task import auto_register_capability_patterns

    tid = await _new_task(store)
    f_ref = await _add_finding(store, tid, "fake RCE")
    cap = await _add_capability(store, tid, verb="execute", obj="RCE", proving_ids=[f_ref])
    registered = await auto_register_capability_patterns(store, tid)
    assert len(registered) == 1
    pattern = registered[0]
    assert pattern["id"].startswith("ctp_")
    assert pattern["status"] == "active"
    assert pattern["source_task_id"] == tid
    assert int(pattern["source_node_id"]) == cap

    out = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)
    assert out["capabilities_closed"] == 1
    assert out["capability_ids"] == [cap]
    assert out["patterns_revoked"] == 1
    assert out["pattern_ids"] == [pattern["id"]]
    rows = await _patterns(store)
    assert rows[pattern["id"]]["status"] == "revoked"
    assert f"finding #{f_ref}" in rows[pattern["id"]]["revoke_reason"]

    # The closed capability is no longer transferable; a collect/finalize pass
    # cannot re-register (and silently reactivate) the revoked pattern.
    again = await auto_register_capability_patterns(store, tid)
    assert again == []
    rows2 = await _patterns(store)
    assert rows2[pattern["id"]]["status"] == "revoked"


# --------------------------------------------------------------------------- #
# 5) record_fact validation helper
# --------------------------------------------------------------------------- #
async def test_unverified_proving_finding_ids_helper(store):
    tid = await _new_task(store)
    other_tid = await _new_task(store, title="other task")
    verified = await _add_finding(store, tid, "verified evidence")
    unverified = await _add_finding(store, tid, "candidate evidence", verify_state="unverified")
    refuted = await _add_finding(store, tid, "refuted evidence", verify_state="not_reproduced")
    foreign = await _add_finding(store, other_tid, "foreign finding",
                                 verify_state="not_reproduced")
    # Keep the non-finding node id distinct from every finding id so the
    # "non-finding ids are ignored" assertion is not satisfied by a collision.
    for _ in range(6):
        await store.add_node(tid, "fact", "padding node", state="confirmed", payload={})
    fact_node = await store.add_node(tid, "fact", "not a finding", state="confirmed", payload={})
    assert fact_node not in {verified, unverified, refuted, foreign}

    # Non-finding node ids and another task's finding id must not be misreported;
    # order follows the citations and duplicates collapse.
    payload = {"status": "held", "proving_ids": [
        verified, fact_node, unverified, verified, foreign, refuted]}
    assert await capability_ledger.unverified_proving_finding_ids(store, tid, payload) == [
        unverified, refuted]

    # Explicit keyword form (tool-argument spelling) gives the same answer.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, capability_status="held", proving_ids=[refuted, verified]) == [refuted]
    # Payload spelling capability_status is accepted too.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"capability_status": "held", "proving_ids": [unverified]}) == [unverified]
    # Comma / hash separated string is tolerated.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, "held", f"#{verified}, #{unverified}") == [unverified]
    # Bare proving-id list (no payload/status) is fail-closed treated as held.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, [verified, fact_node, unverified]) == [unverified]
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, None, [unverified, foreign]) == [unverified]
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, f"#{verified},{unverified}") == [unverified]
    # Alias is available for callers that prefer the shorter name.
    assert await capability_ledger.unverified_proving_findings(
        store, tid, payload) == [unverified, refuted]

    # Only held capabilities are subject to the gate.
    for status in ("required", "closed", ""):
        assert await capability_ledger.unverified_proving_finding_ids(
            store, tid, {"status": status, "proving_ids": [unverified]}) == []
    # Nothing cited / only non-finding ids / only foreign finding ids.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": []}) == []
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [fact_node, 987654]}) == []
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [foreign]}) == []
    # All citations verified -> nothing to reject.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [verified]}) == []

    # End-to-end: after invalidation the capability helper reports the refuted id.
    cap = await _add_capability(store, tid, verb="execute", proving_ids=[verified, refuted])
    bad_before = await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [verified, refuted]})
    assert bad_before == [refuted]
    await belief_graph.invalidate_finding(store, tid, refuted, REASON)
    cap_node = await _node(store, cap)
    assert cap_node["payload"]["status"] == "closed"
