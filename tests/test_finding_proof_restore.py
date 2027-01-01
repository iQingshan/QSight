"""Tests for proof-backed repair of falsely refuted findings."""

from __future__ import annotations

import pytest

from qsight.core import claims, proof_object as po
from qsight.core.contradiction import audit_contradictions
from qsight.core.finding_proof_restore import (
    RestoreError,
    repair_database,
    reset_candidate,
)
from qsight.db.rows import ensure_finding_origin_column
from qsight.db.store import Store

T0 = "2027-01-01T10:00:00+00:00"
T1 = "2027-01-01T11:00:00+00:00"
T2 = "2027-01-01T12:00:00+00:00"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "restore.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
async def task(store):
    t = await store.create_task(title="restore", goal="restore proof-backed finding",
                                scope=["http://example.test"])
    return t["id"]


async def _add(store, tid: str, **kw) -> int:
    await ensure_finding_origin_column(store)
    data = {
        "task_id": tid, "intent_id": 0, "title": "SQL注入：/forgot username 参数 extractvalue 报错",
        "severity": "high", "status": "open", "evidence": "GET /forgot?username=... -> XPATH error",
        "impact_state": "suspected", "created_at": T0, "updated_at": T1,
        "verify_state": "discarded", "proof_level": 0, "proof_basis": "",
        "evidence_quotes": "old quote", "verify_note": "original verify note\n[反证审计:endpoint_missing] false",
        "endpoint": "/forgot", "vulnclass": "sql_injection",
        "root_cause": "username 未过滤 SQL 注入", "parameter": "username",
        "origin": "explicit", "affected_endpoints": "[]", "counterevidence": "",
        "disposition": "open", "dedupe_key": "", "root_cause_key": "", "target": "",
        "repro": "", "traffic_refs": "[]",
    }
    data.update(kw)
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _store_proof(store, tid: str, fid: int):
    proof = po.build_proof_object(
        claim="SQL injection on /forgot username",
        scope_asset="http://example.test/forgot",
        minimal_request="GET /forgot?username=1' AND extractvalue(1,concat(0x7e,version()))-- -",
        positive_control="extractvalue payload -> XPATH syntax error '~10.5.29-MariaDB~'",
        negative_control="username=1 -> no XPATH error",
        oracle="XPATH error only with extractvalue payload",
        proof_level=3, proof_basis="executed-live",
        evidence_refs=[f"finding:{fid}"], quotes=["XPATH syntax error: '~10.5.29-MariaDB~'"],
        verifier="retester:independent", created_at=T2,
        task_id=tid, finding_id=fid,
    )
    return await po.store_proof(store, tid, proof, require_verified=True)


async def test_restore_from_valid_proof_and_repair_audit_layers(store, task):
    fid = await _add(store, task)
    proof = await _store_proof(store, task, fid)
    cid = await claims.add(store, task, f"finding #{fid} 的验证结论为 verified",
                           "verified", [f"finding:{fid}"], source=f"finding:{fid}")
    await claims.correct(store, task, cid, new_status="refuted",
                         reason="false endpoint_missing", evidence_refs=[f"finding:{fid}"])
    nid = await store.add_node(
        task, "intent", f"利用 #{fid} 的 SQLi 提取数据", state="paused",
        payload={"paused_by": "state_invalidated",
                 "invalidated_reason": f"反证传播：canonical #{fid} 已被反证"})

    res = await repair_database(
        store.path, task_id=task, restore=[fid], restore_merged=[], reset_candidates=[])
    row = dict(await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,)))
    assert row["verify_state"] == "verified"
    assert row["status"] == "open" and int(row["proof_level"]) == 3
    assert row["proof_basis"] == "executed-live"
    assert "XPATH syntax error" in row["evidence_quotes"]
    assert proof.proof_id in row["verify_note"]
    assert "[修复]" in row["verify_note"]
    assert "[反证审计" not in row["verify_note"]
    assert "positive_control" not in row["verify_note"]  # proof summary, not raw JSON
    assert res["restored"][0]["changed"] is True

    # claims projection, paused dependent intent and proof chain are consistent.
    rows = await claims.listing(store, task)
    assert [c["status"] for c in rows if c["source"] == f"finding:{fid}"] == ["verified"]
    node = await store._fetchone("SELECT state,payload FROM exploration_nodes WHERE id=?", (nid,))
    assert node["state"] == "open"
    chain = await po.get_proof_chain(store, task)
    assert po.verify_chain(chain, require_verified=False).ok

    # No automatic re-downgrade after the repair.
    audit = await audit_contradictions(store, task, apply=False)
    assert audit["downgraded"] == []

    # Second run is a no-op.
    res2 = await repair_database(
        store.path, task_id=task, restore=[fid], restore_merged=[], reset_candidates=[])
    assert res2["restored"][0]["changed"] is False
    assert res2["reopened_intents"] == []


async def test_restore_refuses_without_proof(store, task):
    fid = await _add(store, task, verify_state="not_reproduced")
    with pytest.raises(RestoreError):
        await repair_database(
            store.path, task_id=task, restore=[fid], restore_merged=[], reset_candidates=[])
    row = dict(await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,)))
    assert row["verify_state"] == "not_reproduced"


async def test_inherited_negative_child_resets_only_to_candidate(store, task):
    fid = await _add(
        store, task, status="merged", verify_state="not_reproduced",
        title="/password_reset CSRF", vulnclass="csrf", root_cause="GET 改密无 CSRF Token",
        verify_note=("独立复核 finding #3「可接管任意用户」影响：响应变更 0 行。\n"
                     "[合并保护] canonical 已被否定（not_reproduced）\n[已并入 #19]"),
        proof_level=0)
    res = await reset_candidate(store, task, fid)
    row = dict(await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,)))
    assert res["changed"] is True and row["status"] == "merged"
    assert row["verify_state"] == "candidate"
    assert int(row["proof_level"]) == 0 and row["proof_basis"] == ""
    assert row["evidence_quotes"] == ""
    assert "[已并入 #19]" in row["verify_note"]
    assert "撤销为 candidate" in row["verify_note"]
    # Idempotent.
    res2 = await reset_candidate(store, task, fid)
    assert res2["changed"] is False
