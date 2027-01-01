"""Report-level human acceptance: append-only records, audit, summary, staleness."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.core import acceptance as acc
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "acc.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store):
    store.settings = SimpleNamespace(evidence_snapshot_enabled=True)
    t = await store.create_task(title="acceptance test", goal="test goal",
                                scope=["http://target.test"], mode="assessment")
    return t["id"]


async def test_record_list_summary_and_audit(store):
    tid = await _task(store)
    report_body = "# Report v1\n\nconfirmed finding"
    await store.add_knowledge(title="final report", body=report_body, kind="report",
                              task_id=tid)
    res = await acc.record_acceptance(
        store, tid, reviewer="alice", decision="accept", notes="looks good",
        evidence_digest="e" * 64)
    assert res["ok"] is True
    rec = res["record"]
    assert rec["reviewer"] == "alice" and rec["decision"] == "accepted"
    assert rec["report_digest"] == acc._sha256(report_body)
    assert rec["evidence_digest"] == "e" * 64
    assert res["activity_seq"] > 0

    # Activity + decision receipt are written for audit.
    act = await store._fetchone(
        "SELECT * FROM activity WHERE task_id=? AND title LIKE '人工验收：%' ORDER BY id DESC",
        (tid,))
    assert act is not None and "alice" in str(act["body"]) and "accepted" in str(act["title"])
    rc = await store._fetchone(
        "SELECT * FROM decision_receipts WHERE task_id=? AND rule='report_acceptance'", (tid,))
    assert rc is not None and "acceptance:accepted" == str(rc["decision"])

    rows = await acc.list_acceptances(store, tid)
    assert len(rows) == 1 and rows[0]["notes"] == "looks good"
    summary = await acc.acceptance_summary(store, tid)
    assert summary["accepted"] is True and summary["state"] == "accepted"
    assert summary["reviewer"] == "alice" and summary["total"] == 1
    assert summary["report_digest"] == rec["report_digest"]
    # Acceptance never changes the automatic task terminal state.
    task = await store.get_task(tid)
    assert task["status"] not in ("done",)


async def test_latest_decision_wins_and_stale_report_detected(store):
    tid = await _task(store)
    await store.add_knowledge(title="r1", body="report one", kind="report", task_id=tid)
    first = await acc.record_acceptance(store, tid, reviewer="a", decision="uncertain")
    assert first["record"]["decision"] == "uncertain"
    await store.add_knowledge(title="r2", body="report two", kind="report", task_id=tid)
    second = await acc.record_acceptance(store, tid, reviewer="b", decision="rejected",
                                         notes="missing evidence")
    assert second["report_digest"] == acc._sha256("report two")
    summary = await acc.acceptance_summary(store, tid)
    assert summary["state"] == "rejected" and summary["accepted"] is False
    assert summary["total"] == 2 and summary["counts"] == {
        "accepted": 0, "rejected": 1, "uncertain": 1}
    # A later report makes the latest acceptance stale, without deleting history.
    await store.add_knowledge(title="r3", body="report three", kind="report", task_id=tid)
    summary2 = await acc.acceptance_summary(store, tid)
    assert summary2["stale"] is True and summary2["state"] == "rejected"
    assert summary2["total"] == 2


async def test_default_evidence_digest_and_invalid_inputs(store):
    tid = await _task(store)
    await store.add_knowledge(title="r", body="report", kind="report", task_id=tid)
    res = await acc.record_acceptance(store, tid, reviewer="", decision="approve")
    assert res["record"]["reviewer"] == "operator"
    assert res["record"]["evidence_digest"]  # defaults to the evidence digest (hash of empty)
    with pytest.raises(ValueError):
        await acc.record_acceptance(store, tid, reviewer="x", decision="maybe")
    with pytest.raises(ValueError):
        await acc.record_acceptance(store, "", reviewer="x", decision="accepted")
    assert acc.normalize_decision("accept") == "accepted"
    assert acc.normalize_decision("deny") == "rejected"
    assert acc.normalize_decision("needs_review") == "uncertain"


async def test_records_are_append_only(store):
    tid = await _task(store)
    await store.add_knowledge(title="r", body="report", kind="report", task_id=tid)
    await acc.record_acceptance(store, tid, reviewer="a", decision="accepted")
    with pytest.raises(Exception):
        await store._exec("UPDATE report_acceptance SET decision='rejected' WHERE task_id=?", (tid,))
    with pytest.raises(Exception):
        await store._exec("DELETE FROM report_acceptance WHERE task_id=?", (tid,))
