"""Reports must not outlive a negative verification verdict."""

from __future__ import annotations

import pytest

from qsight.db.rows import ensure_finding_origin_column
from qsight.db.store import Store

T0 = "2027-01-01T10:00:00+00:00"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "report_state.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
async def task(store):
    t = await store.create_task(title="report state", goal="report state",
                                scope=["http://example.test"])
    return t["id"]


async def _add(store, tid: str, **kw) -> int:
    await ensure_finding_origin_column(store)
    data = {
        "task_id": tid, "intent_id": 0, "title": "SQL注入：/x", "severity": "high",
        "status": "open", "evidence": "GET /x -> error", "impact_state": "vulnerable",
        "created_at": T0, "updated_at": T0, "verify_state": "verified",
        "proof_level": 3, "proof_basis": "executed-live",
        "evidence_quotes": "quote", "verify_note": "verified",
        "report": "OLD POSITIVE REPORT", "endpoint": "/x", "vulnclass": "sql_injection",
        "root_cause": "x", "parameter": "id", "origin": "explicit",
        "affected_endpoints": "[]", "counterevidence": "", "disposition": "open",
        "dedupe_key": "", "root_cause_key": "", "target": "", "repro": "",
        "traffic_refs": "[]",
    }
    data.update(kw)
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _row(store, fid: int) -> dict:
    return dict(await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,)))


async def test_verify_negative_clears_stale_report(store, task):
    fid = await _add(store, task)
    await store.verify_finding(task, fid, intent_id=99, result="not_reproduced",
                               note="independent replay refuted")
    row = await _row(store, fid)
    assert row["verify_state"] == "not_reproduced"
    assert row["report"] == ""


async def test_discard_clears_stale_report(store, task):
    fid = await _add(store, task)
    await store.discard_finding(task, fid, intent_id=99, reason="not provable")
    row = await _row(store, fid)
    assert row["verify_state"] == "discarded"
    assert row["report"] == ""


async def test_merge_into_negative_canonical_clears_reports(store, task):
    negative = await _add(
        store, task, verify_state="not_reproduced", impact_state="suspected",
        proof_level=0, proof_basis="", evidence_quotes="", report="OLD POSITIVE",
        title="未授权重置：/password_reset", endpoint="/password_reset",
        vulnclass="broken_authentication", root_cause="reset")
    child = await _add(
        store, task, verify_state="verified", report="CHILD POSITIVE",
        title="未授权重置：/password_reset", endpoint="/password_reset",
        vulnclass="broken_authentication", root_cause="reset")
    await store.merge_findings(task, negative, [child], note="同根因合并")
    nrow = await _row(store, negative)
    crow = await _row(store, child)
    assert nrow["verify_state"] == "not_reproduced" and nrow["report"] == ""
    assert crow["status"] == "merged" and crow["report"] == ""
