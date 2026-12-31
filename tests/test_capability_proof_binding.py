"""Capability ledger proof binding.

A ``held`` capability may only cite findings that are both
``verify_state='verified'`` *and* actually proof-backed
(``proof_level>=3`` + non-empty ``evidence_quotes``).  These tests use a
throw-away SQLite store under ``tmp_path`` and never touch ``data/qsight.db``.

Run with::

    python -m pytest tests/test_capability_proof_binding.py -q
"""

from __future__ import annotations

import json

import pytest

from qsight.core import belief_graph, capability_ledger, capability_transfer, proof_object
from qsight.db.rows import ensure_finding_origin_column
from qsight.db.store import Store

T0 = "2026-12-30T10:00:00+00:00"
T1 = "2026-12-30T11:00:00+00:00"
QUOTE = "HTTP/1.1 200 OK uid=33(www-data)"
REASON = "反证审计：对照证据否定该 finding"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "capability_proof_binding.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _new_task(store, title="capability proof binding", scope=None):
    task = await store.create_task(
        title=title, goal="verify capability proof binding",
        scope=list(scope or ["http://example.test"]))
    return task["id"]


async def _add_finding(store, tid, title, *, verify_state="verified",
                       proof_level=None, evidence_quotes=None,
                       verify_note="", updated_at=T0, **kw):
    await ensure_finding_origin_column(store)
    if proof_level is None:
        proof_level = 3 if verify_state == "verified" else 0
    if evidence_quotes is None:
        evidence_quotes = QUOTE if verify_state == "verified" else ""
    data = {
        "task_id": tid, "intent_id": 0, "title": title, "severity": "high",
        "status": "open", "evidence": "", "impact_state": "impact-proven",
        "created_at": T0, "updated_at": updated_at, "verify_state": verify_state,
        "proof_level": proof_level,
        "proof_basis": "executed-live" if int(proof_level or 0) >= 3 else "",
        "evidence_quotes": evidence_quotes, "verify_note": verify_note,
        "endpoint": "", "vulnclass": "", "root_cause": "", "parameter": "",
        "origin": "", "affected_endpoints": "[]", "counterevidence": "",
        "disposition": "open", "dedupe_key": "", "root_cause_key": "",
        "target": "", "repro": "", "traffic_refs": "[]",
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


async def _store_proof(store, tid, fid, *, created_at=T1, proof_level=3,
                       quotes=(QUOTE,), claim="command execution on /dev/diag.php"):
    proof = proof_object.build_proof_object(
        claim=claim,
        scope_asset="http://example.test/dev/diag.php",
        minimal_request="POST /dev/diag.php cmd=id",
        positive_control="cmd=id -> uid=33(www-data)",
        negative_control="cmd=echo -> no uid output",
        oracle="response body contains uid=",
        proof_level=proof_level,
        proof_basis="executed-live",
        evidence_refs=[f"finding:{fid}"],
        quotes=list(quotes),
        verifier="independent-verifier",
        created_at=created_at,
        task_id=tid,
        finding_id=fid,
    )
    return await proof_object.store_proof(store, tid, proof, require_verified=True)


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


async def _patterns(store):
    return {str(p["id"]): p for p in await capability_transfer._load_patterns(store)}


class _BrokenStore:
    async def _fetchall(self, sql, args=None):
        raise RuntimeError("database unavailable")


class _RowStore:
    """Minimal fake store returning fixed dict rows regardless of the SQL."""

    def __init__(self, rows):
        self.rows = list(rows)

    async def _fetchall(self, sql, args=None):
        return list(self.rows)


# --------------------------------------------------------------------------- #
# 1) gate: verified + proof_level>=3 + non-empty evidence_quotes
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_gate_requires_verified_and_sufficient_proof_fields(store):
    tid = await _new_task(store)
    other_tid = await _new_task(store, title="other task")
    f_ok = await _add_finding(store, tid, "proof-backed RCE")
    f_level4 = await _add_finding(store, tid, "level4 RCE", proof_level=4)
    f_low = await _add_finding(store, tid, "verified but proof_level=2", proof_level=2)
    f_no_quotes = await _add_finding(
        store, tid, "verified but blank quotes", proof_level=3, evidence_quotes="  \n\t ")
    f_unverified = await _add_finding(
        store, tid, "unverified with proof fields",
        verify_state="unverified", proof_level=3, evidence_quotes=QUOTE)
    f_suspect = await _add_finding(
        store, tid, "suspect with proof fields",
        verify_state="suspect", proof_level=3, evidence_quotes=QUOTE)
    f_refuted = await _add_finding(
        store, tid, "refuted with old proof",
        verify_state="not_reproduced", proof_level=0, evidence_quotes=QUOTE)
    foreign = await _add_finding(store, other_tid, "foreign proof-backed finding")
    # exploration_nodes ids are independent of findings ids: advance the node
    # sequence so the non-finding fact id cannot collide with a finding id.
    for _ in range(10):
        await store.add_node(tid, "fact", "padding node", state="confirmed", payload={})
    fact_node = await store.add_node(
        tid, "fact", "not a finding", state="confirmed", payload={})
    assert fact_node not in {f_ok, f_level4, f_low, f_no_quotes,
                             f_unverified, f_suspect, f_refuted}
    assert foreign not in {f_ok, f_level4, f_low, f_no_quotes,
                           f_unverified, f_suspect, f_refuted}

    payload = {"status": "held", "proving_ids": [
        f_ok, fact_node, f_low, f_level4, f_ok, foreign, f_no_quotes,
        f_unverified, f_suspect, f_refuted, 987654]}
    expected = [f_low, f_no_quotes, f_unverified, f_suspect, f_refuted]
    assert await capability_ledger.unverified_proving_finding_ids(store, tid, payload) == expected
    # Alias shares the same tightened behaviour.
    assert await capability_ledger.unverified_proving_findings(store, tid, payload) == expected

    # Proof-backed verified findings pass (level 3 and level 4).
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [f_ok, f_level4]}) == []
    # A mix reports only the unusable citation, in citation order.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [f_low, f_ok, f_no_quotes]}) == [
        f_low, f_no_quotes]

    # Explicit keyword form (tool-argument spelling) gives the same answer.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, capability_status="held",
        proving_ids=[f_ok, f_no_quotes, foreign]) == [f_no_quotes]
    # Payload spelling capability_status is accepted too.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"capability_status": "held", "proving_ids": [f_low]}) == [f_low]
    # Legacy ``holding`` status is still validated.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "holding", "proving_ids": [f_low]}) == [f_low]
    # Comma / hash separated string is tolerated.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, "held", f"#{f_ok}, #{f_low}") == [f_low]
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, None, [f_low, foreign]) == [f_low]
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, f"#{f_ok},{f_no_quotes}") == [f_no_quotes]
    # Bare proving-id list (no payload/status) is fail-closed treated as held.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, [f_ok, fact_node, f_low]) == [f_low]
    # The same fail-closed default applies when a capability payload omits the
    # status key entirely (states() also defaults a missing status to held).
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"proving_ids": [f_ok, f_low]}) == [f_low]

    # Only held capabilities are subject to the gate.
    for status in ("required", "closed", ""):
        assert await capability_ledger.unverified_proving_finding_ids(
            store, tid, {"status": status, "proving_ids": [f_low, f_no_quotes]}) == []
    # Nothing cited / only non-finding ids / only foreign or missing ids.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": []}) == []
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [fact_node, 987654]}) == []
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [foreign]}) == []
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [f_ok]}) == []
    # Empty task id can never be validated -> best-effort [].
    assert await capability_ledger.unverified_proving_finding_ids(
        store, "", {"status": "held", "proving_ids": [f_low]}) == []


@pytest.mark.asyncio
async def test_gate_is_best_effort_and_legacy_row_shape_fails_closed():
    payload = {"status": "held", "proving_ids": [5]}
    # Store cannot be queried / has no query helper: never break record_fact.
    assert await capability_ledger.unverified_proving_finding_ids(
        _BrokenStore(), "t", payload) == []
    assert await capability_ledger.unverified_proving_finding_ids(object(), "t", payload) == []
    assert await capability_ledger.unverified_proving_finding_ids(None, "t", payload) == []

    # A row shape without proof_level/evidence_quotes must not pass as proof.
    legacy = _RowStore([{"id": 5, "verify_state": "verified"}])
    assert await capability_ledger.unverified_proving_finding_ids(
        legacy, "t", payload) == [5]
    # A full proof-backed row passes even when returned as a plain dict.
    backed = _RowStore([{
        "id": 5, "verify_state": "verified",
        "proof_level": "3", "evidence_quotes": QUOTE}])
    assert await capability_ledger.unverified_proving_finding_ids(
        backed, "t", payload) == []


# --------------------------------------------------------------------------- #
# 2) meta helper: real proof_id / proof_level / time source
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_proving_proof_meta_links_real_proof_object(store):
    tid = await _new_task(store)
    other_tid = await _new_task(store, title="other task")
    f_ok = await _add_finding(store, tid, "proof-backed RCE", updated_at=T0)
    f_low = await _add_finding(store, tid, "verified low proof", proof_level=2, updated_at=T0)
    f_no_quotes = await _add_finding(
        store, tid, "verified no quotes", proof_level=3, evidence_quotes="", updated_at=T0)
    f_note = await _add_finding(
        store, tid, "proof id only in verify note", proof_level=3,
        verify_note="independent retest passed\nproof_id=po_noteonly proof_digest=deadbeef",
        updated_at="2026-12-30T09:30:00+00:00")
    foreign = await _add_finding(store, other_tid, "foreign proof-backed finding")
    for _ in range(6):
        await store.add_node(tid, "fact", "padding node", state="confirmed", payload={})
    fact_node = await store.add_node(
        tid, "fact", "not a finding", state="confirmed", payload={})
    assert fact_node not in {f_ok, f_low, f_no_quotes, f_note}
    assert foreign not in {f_ok, f_low, f_no_quotes, f_note, fact_node}
    stored = await _store_proof(store, tid, f_ok)

    meta = await capability_ledger.proving_proof_meta(
        store, tid, [f_ok, fact_node, f_low, foreign, f_no_quotes, f_note, 987654])
    # Only real findings of this task, in citation order.
    assert list(meta) == [f_ok, f_low, f_no_quotes, f_note]

    ok = meta[f_ok]
    assert ok["finding_id"] == f_ok
    assert ok["verify_state"] == "verified"
    assert ok["proof_level"] == 3
    assert ok["proof_basis"] == "executed-live"
    assert ok["has_evidence_quotes"] is True
    assert ok["proof_sufficient"] is True
    assert ok["proof_backed"] is True
    assert ok["proof_id"] == stored.proof_id
    assert ok["proof_id_source"] == "proof_object"
    assert ok["proof_object_linked"] is True
    assert ok["proof_object_level"] == 3
    assert ok["proof_created_at"] == T1
    assert ok["verified_at"] == T1
    assert ok["time_source"] == "proof.created_at"
    assert ok["finding_updated_at"] == T0

    low = meta[f_low]
    assert low["verify_state"] == "verified"
    assert low["proof_level"] == 2
    assert low["has_evidence_quotes"] is True
    assert low["proof_sufficient"] is False
    assert low["proof_backed"] is False
    assert low["proof_id"] == ""
    assert low["proof_id_source"] == ""
    assert low["proof_object_linked"] is False
    assert low["proof_created_at"] == ""
    assert low["verified_at"] == ""
    # No stored ProofObject: do not invent verified_at, expose a real fallback time.
    assert low["time_source"] == "finding.updated_at"
    assert low["finding_updated_at"] == T0

    noq = meta[f_no_quotes]
    assert noq["proof_level"] == 3
    assert noq["has_evidence_quotes"] is False
    assert noq["proof_sufficient"] is False
    assert noq["proof_backed"] is False

    note = meta[f_note]
    assert note["proof_id"] == "po_noteonly"
    assert note["proof_id_source"] == "verify_note"
    assert note["proof_object_linked"] is False
    assert note["verified_at"] == ""
    assert note["time_source"] == "finding.updated_at"
    assert note["finding_updated_at"] == "2026-12-30T09:30:00+00:00"
    # Finding fields are sufficient even without a stored certificate.
    assert note["proof_backed"] is True

    # Accepted input shapes: payload mapping, list, hash/comma string, kwarg.
    assert list(await capability_ledger.proving_proof_meta(
        store, tid, {"status": "required", "proving_ids": [f_ok, f_low]})) == [f_ok, f_low]
    assert list(await capability_ledger.proving_proof_meta(
        store, tid, f"#{f_ok}, {f_low}")) == [f_ok, f_low]
    assert list(await capability_ledger.proving_proof_meta(
        store, tid, capability={"proving_ids": [f_low]})) == [f_low]
    # Nothing resolvable / wrong task -> empty, never fabricated entries.
    assert await capability_ledger.proving_proof_meta(store, tid, []) == {}
    assert await capability_ledger.proving_proof_meta(store, tid, [fact_node, foreign, 987654]) == {}
    assert await capability_ledger.proving_proof_meta(store, other_tid, [f_ok]) == {}
    # Best-effort on unqueryable stores.
    assert await capability_ledger.proving_proof_meta(_BrokenStore(), "t", [f_ok]) == {}
    assert await capability_ledger.proving_proof_meta(object(), "t", [f_ok]) == {}
    assert await capability_ledger.proving_proof_meta(None, "t", [f_ok]) == {}


@pytest.mark.asyncio
async def test_proof_object_does_not_substitute_for_missing_finding_proof(store):
    tid = await _new_task(store)
    f_weak = await _add_finding(
        store, tid, "verified claim without proof fields",
        proof_level=0, evidence_quotes="")
    stored = await _store_proof(store, tid, f_weak, proof_level=3, quotes=(QUOTE,))

    # Fail-closed: the certificate exists, but the finding row lacks proof fields.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [f_weak]}) == [f_weak]
    meta = await capability_ledger.proving_proof_meta(store, tid, [f_weak])
    row = meta[f_weak]
    assert row["proof_object_linked"] is True
    assert row["proof_id"] == stored.proof_id
    assert row["proof_id_source"] == "proof_object"
    assert row["verified_at"] == T1
    assert row["proof_backed"] is False
    assert row["proof_level"] == 0
    assert row["has_evidence_quotes"] is False
    assert row["proof_sufficient"] is False


# --------------------------------------------------------------------------- #
# 3) invalidation keeps proof-backed capabilities until their own proof fails
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_proof_backed_capability_stays_held_until_its_proof_is_invalidated(store):
    tid = await _new_task(store)
    f_keep = await _add_finding(store, tid, "real SQLi proof")
    f_ref = await _add_finding(store, tid, "fake RCE proof")
    f_unrelated = await _add_finding(store, tid, "unrelated finding")

    keep_meta = [{"finding_id": f_keep, "proof_level": 3, "proof_id": "po_keep"}]
    cap_keep = await _add_capability(
        store, tid, verb="execute", obj="RCE", proving_ids=[f_keep],
        extra={"proof_ids": ["po_keep"], "proving_proofs": keep_meta})
    cap_ref = await _add_capability(
        store, tid, verb="read", obj="/etc/passwd", proving_ids=[f_ref],
        extra={"proof_ids": ["po_ref"],
               "proving_proofs": [{"finding_id": f_ref, "proof_level": 3}]})
    pattern_keep = await _add_pattern(
        store, tid, cap_keep, verb="execute", obj="RCE", scope=["example.test"])

    # Baseline: both held capabilities cite proof-backed findings.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [f_keep]}) == []
    before = await _node(store, cap_keep)

    # Invalidating an unrelated finding changes nothing for proof-backed capabilities.
    out = await belief_graph.invalidate_finding(store, tid, f_unrelated, REASON)
    assert out["capabilities_closed"] == 0
    assert out["capability_ids"] == []
    assert out["patterns_revoked"] == 0
    after = await _node(store, cap_keep)
    assert after["state"] == "confirmed"
    assert after["payload"]["status"] == "held"
    assert after["payload"]["verified"] is True
    assert "invalidated_by_finding" not in after["payload"]
    assert after["payload"]["proving_ids"] == [f_keep]
    assert after["payload"]["proving_proofs"] == keep_meta
    assert after["payload"]["proof_ids"] == ["po_keep"]
    assert after["updated_at"] == before["updated_at"]
    assert (await capability_ledger.states(store, tid))[cap_keep] == "held"
    assert (await _patterns(store))[pattern_keep["id"]]["status"] == "active"
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, after["payload"]) == []

    # Invalidating the finding that proves a capability closes that capability.
    out2 = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)
    assert out2["capabilities_closed"] == 1
    assert out2["capability_ids"] == [cap_ref]
    closed = await _node(store, cap_ref)
    assert closed["state"] == "closed"
    assert closed["payload"]["status"] == "closed"
    assert closed["payload"]["verified"] is False
    assert closed["payload"]["invalidated_by_finding"] == f_ref
    assert REASON in closed["payload"]["invalidated_reason"]
    # Proof metadata is retained for audit; only the verdict changed.
    assert closed["payload"]["proving_ids"] == [f_ref]
    assert closed["payload"]["proving_proofs"] == [
        {"finding_id": f_ref, "proof_level": 3}]
    assert closed["payload"]["proof_ids"] == ["po_ref"]
    # Ledger states() no longer reports the closed capability as held.
    states = await capability_ledger.states(store, tid)
    assert states[cap_ref] == "closed"
    assert (await capability_ledger.states(store, tid))[cap_keep] == "held"

    # The unrelated proof-backed capability + pattern are still intact.
    still = await _node(store, cap_keep)
    assert still["state"] == "confirmed"
    assert still["payload"]["status"] == "held"
    assert still["payload"]["verified"] is True
    assert still["updated_at"] == before["updated_at"]
    assert (await _patterns(store))[pattern_keep["id"]]["status"] == "active"

    # A fresh held capability citing the now-refuted finding is rejected.
    assert await capability_ledger.unverified_proving_finding_ids(
        store, tid, {"status": "held", "proving_ids": [f_ref]}) == [f_ref]
    # Proof metadata also reflects the refutation honestly.
    meta_after = await capability_ledger.proving_proof_meta(store, tid, [f_ref, f_keep])
    assert meta_after[f_ref]["verify_state"] == "not_reproduced"
    assert meta_after[f_ref]["proof_backed"] is False
    assert meta_after[f_keep]["verify_state"] == "verified"
    assert meta_after[f_keep]["proof_backed"] is True

    # Repeating the same invalidation is idempotent.
    out3 = await belief_graph.invalidate_finding(store, tid, f_ref, REASON)
    assert out3["capabilities_closed"] == 0
    assert out3["capability_ids"] == []
