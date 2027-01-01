"""Post-observation regressions: per-task outputs and live proof state.

Two real-run findings:
* worker prompts listed files from ``outputs/`` globally, so t1 saw t2's
  unread tool outputs;
* a ProofObject citing finding #2 stayed "valid" after #2 was refuted and
  kept marking t1 goals proven.
"""

from __future__ import annotations

import pytest

from qsight.core import observed_gate, proof_object as po, recall
from qsight.db.rows import ensure_finding_origin_column
from qsight.db.store import Store

T0 = "2027-01-01T10:00:00+00:00"
T1 = "2027-01-01T11:00:00+00:00"
QUOTE = "UPDATE users SET password='REDACTED' WHERE username='canary_verify_2026' 未命中账号"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "state.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _new_task(store, title: str) -> str:
    t = await store.create_task(title=title, goal="isolation regression",
                                scope=["http://example.test"])
    return t["id"]


async def test_unread_outputs_are_task_scoped(store, tmp_path):
    a = await _new_task(store, "task A")
    b = await _new_task(store, "task B")
    out = tmp_path / "outputs"
    (out / a).mkdir(parents=True)
    (out / b).mkdir(parents=True)
    (out / a / "aaaa1111.txt").write_text("only-task-a-output", encoding="utf-8")
    (out / b / "bbbb2222.txt").write_text("only-task-b-output", encoding="utf-8")

    block = await recall.context_block(store, a)
    assert "only-task-a-output" in block
    assert "only-task-b-output" not in block
    assert "bbbb2222" not in block


async def _add_finding(store, tid: str) -> int:
    await ensure_finding_origin_column(store)
    data = {
        "task_id": tid, "intent_id": 0, "title": "reset finding",
        "severity": "high", "status": "open", "evidence": QUOTE,
        "impact_state": "impact-proven", "created_at": T0, "updated_at": T1,
        "verify_state": "verified", "proof_level": 3,
        "proof_basis": "executed-live", "evidence_quotes": QUOTE,
        "verify_note": "", "endpoint": "/password_reset", "vulnclass": "",
        "root_cause": "", "parameter": "", "origin": "explicit",
        "affected_endpoints": "[]", "counterevidence": "", "disposition": "open",
        "dedupe_key": "", "root_cause_key": "", "target": "", "repro": "",
        "traffic_refs": "[]",
    }
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _store_proof(store, tid: str, fid: int):
    proof = po.build_proof_object(
        claim="password reset for arbitrary users",
        scope_asset="http://example.test/password_reset",
        minimal_request="POST /password_reset username=canary_verify_2026",
        positive_control="response echoes UPDATE users SET password",
        negative_control="GET /password_reset has no UPDATE echo",
        oracle="response contains UPDATE users SET password",
        proof_level=3, proof_basis="executed-live",
        evidence_refs=[f"finding:{fid}"], quotes=[QUOTE],
        verifier="retester:independent", created_at=T1,
        task_id=tid, finding_id=fid,
    )
    return await po.store_proof(store, tid, proof, require_verified=True)


async def test_refuted_finding_invalidates_proof_object(store):
    tid = await _new_task(store, "task proof")
    fid = await _add_finding(store, tid)
    stored = await _store_proof(store, tid, fid)
    assert [p["proof_id"] for p in await observed_gate.validated_proof_objects(store, tid)] == [
        stored.proof_id]

    await store.db.execute(
        "UPDATE findings SET verify_state='not_reproduced', proof_level=0,"
        " impact_state='suspected', proof_basis='' WHERE id=?", (fid,))
    await store.db.commit()

    assert await observed_gate.validated_proof_objects(store, tid) == []
    v = await po.verify_against_store(store, tid, stored, require_verified=True)
    assert v.ok is False
    assert any("not independently verified" in e for e in v.errors)
