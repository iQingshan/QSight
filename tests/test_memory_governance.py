"""Memory governance: verified-only write gate, provenance audit, withdrawal.

Uses throw-away SQLite stores under ``tmp_path``; never touches ``data/qsight.db``.

Run with::

    python -m pytest tests/test_memory_governance.py -q
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from qsight import rag
from qsight.core import memory_governance as mg
from qsight.db.store import Store
from qsight.rag import playbook

T0 = "2026-12-30T10:00:00+00:00"
QUOTE = "HTTP/1.1 200 OK uid=33(www-data)"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "QS_RAG_VERIFIED_ONLY",
        "ARTEX_RAG_VERIFIED_ONLY",
        "QS_SKILLS_DIR",
        "QS_SKILL_PROVENANCE_MODE",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "memory_governance.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def _gate(store: Store, enabled: bool) -> None:
    store.settings = SimpleNamespace(rag_verified_only=enabled)


async def _new_task(store: Store, title: str = "governance task",
                    goal: str = "verify governance") -> str:
    task = await store.create_task(title=title, goal=goal, scope=["http://example.test"])
    return task["id"]


async def _add_finding(store: Store, tid: str, title: str, *, verify_state: str = "verified",
                       proof_level: int = 3, evidence_quotes: str = QUOTE,
                       impact_state: str = "suspected") -> int:
    data = {
        "task_id": tid, "intent_id": 0, "title": title, "severity": "high",
        "status": "open", "evidence": "observed", "impact_state": impact_state,
        "created_at": T0, "updated_at": T0, "verify_state": verify_state,
        "proof_level": proof_level,
        "proof_basis": "executed-live" if proof_level >= 3 else "",
        "evidence_quotes": evidence_quotes, "traffic_refs": "[]",
        "disposition": "open",
    }
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _gov(store: Store, kid: int) -> dict:
    row = await store._fetchone(
        "SELECT * FROM knowledge_governance WHERE knowledge_id=?", (int(kid),))
    assert row is not None, f"no governance row for knowledge #{kid}"
    return dict(row)


async def _events(store: Store) -> dict[str, int]:
    rows = await store._fetchall(
        "SELECT action, COUNT(*) n FROM knowledge_governance_events GROUP BY action")
    return {str(r["action"]): int(r["n"] or 0) for r in (rows or [])}


# --------------------------------------------------------------------------- #
# 1) default: gate off keeps legacy behaviour and still records provenance
# --------------------------------------------------------------------------- #
async def test_default_gate_off_keeps_legacy_writes_and_records_provenance(store):
    _gate(store, False)
    ta = await _new_task(store, "legacy task", "SQL injection on example.test")
    kid = await rag.ingest(store, title="SQLi note", body="alpha-unique", task_id=ta)
    assert kid > 0
    count = await store._fetchone("SELECT COUNT(*) c FROM knowledge")
    assert int(count["c"]) == 1

    gov = await _gov(store, kid)
    assert gov["source_task_id"] == ta
    assert gov["evidence_state"] == "unverified"
    assert gov["gated"] == 0
    assert gov["status"] == "active"
    assert gov["source"] == "rag.ingest"
    assert gov["evidence_refs"] == "[]"
    assert await _events(store) == {}  # ungated writes are not blocked/allowed events

    audit = await mg.audit_knowledge(store)
    assert audit["ok"] is True
    assert audit["verified_only"] is False
    assert audit["summary"]["total"] == 1
    assert audit["summary"]["unverified"] == 1
    assert audit["summary"]["verified"] == 0
    assert audit["summary"]["governed"] == 1
    assert audit["needs_withdrawal"] == []
    item = audit["items"][0]
    assert item["id"] == kid and item["governed"] is True and item["gated"] is False
    assert item["evidence_valid"] is False
    assert item["evidence_invalidated"] is False
    assert item["needs_withdrawal"] is False

    stats = await mg.provenance_stats(store)
    assert stats["verified_only"] is False
    assert stats["by_evidence_state"] == {"unverified": 1}
    assert stats["by_status"] == {"active": 1, "withdrawn": 0}

    allowed, evidence = await mg.may_write_experience(store, ta)
    assert allowed is True and evidence["qualified"] is False

    rows = await rag.search(store, "alpha-unique", k=5)
    assert [r["id"] for r in rows] == [kid]
    # Legacy read path also works through the store shim.
    from qsight.rag import store as rag_store

    assert rag_store.search is rag.search
    assert rag_store.ingest is rag.ingest


# --------------------------------------------------------------------------- #
# 2) verified-only write gate
# --------------------------------------------------------------------------- #
async def test_verified_only_blocks_unverified_and_admits_proof_backed(store, monkeypatch):
    _gate(store, True)
    ta = await _new_task(store, "task A", "SSTI on example.test")
    tb = await _new_task(store, "task B", "XSS on example.test")
    tc = await _new_task(store, "task C", "no findings task")
    fa = await _add_finding(store, ta, "SSTI proven", impact_state="suspected")
    await _add_finding(store, tb, "XSS guess", verify_state="unverified", proof_level=0,
                       evidence_quotes="", impact_state="suspected")

    evidence = await mg.evaluate_task_evidence(store, ta)
    assert evidence["qualified"] is True
    assert evidence["state"] == "proof-backed"
    assert evidence["proof_backed"] == 1 and evidence["verified"] == 1
    assert evidence["evidence_refs"] == [fa] and evidence["task_found"] is True
    bad = await mg.evaluate_task_evidence(store, tb)
    assert bad["qualified"] is False and bad["state"] == "unverified"
    assert bad["task_found"] is True and bad["proof_backed"] == 0

    ka = await rag.ingest(store, title="SSTI play", body="alpha-unique", task_id=ta)
    kb = await rag.ingest(store, title="XSS guess", body="beta-unique", task_id=tb)
    kc = await rag.ingest(store, title="no task note", body="gamma-unique", task_id=tc)
    assert ka > 0 and kb == 0 and kc == 0
    count = await store._fetchone("SELECT COUNT(*) c FROM knowledge")
    assert int(count["c"]) == 1

    gov = await _gov(store, ka)
    assert gov["evidence_state"] == "proof-backed"
    assert gov["gated"] == 1
    assert gov["evidence_refs"] == json.dumps([fa])
    assert gov["status"] == "active"
    assert await _events(store) == {"write_allowed": 1, "write_blocked": 2}

    # Blocked writes leave an activity breadcrumb (runner keeps saying "入库"
    # because it cannot see the return value; this is the audit trail).
    activity = await store._fetchall(
        "SELECT title, body FROM activity WHERE task_id=? AND title LIKE '%经验未入库%'", (tb,))
    assert len(activity) == 1 and "verified-only" in str(activity[0]["body"])

    audit = await mg.audit_knowledge(store)
    item = {i["id"]: i for i in audit["items"]}[ka]
    assert item["evidence_state"] == "proof-backed"
    assert item["evidence_valid"] is True
    assert item["evidence_invalidated"] is False
    assert item["gated"] is True and item["governed"] is True
    assert item["evidence_refs"] == [fa]
    assert audit["summary"]["verified"] == 1 and audit["needs_withdrawal"] == []

    # Automatic task summaries go through the same gate.
    blocked_summary = await rag.ingest_task_summary(
        store, tb, status="done", facts=2, findings=1, tools=["http_request"],
        suggestions=["retry"])
    assert blocked_summary == 0
    ok_summary = await rag.ingest_task_summary(
        store, ta, status="done", facts=2, findings=1, tools=["http_request"],
        suggestions=["retry"])
    assert ok_summary > 0
    assert (await _gov(store, ok_summary))["gated"] == 1

    # Explicit verified_only=False bypasses the gate (manual/legacy path).
    kb2 = await rag.ingest(store, title="manual override", body="beta-unique",
                           task_id=tb, verified_only=False)
    assert kb2 > 0
    gov_b = await _gov(store, kb2)
    assert gov_b["evidence_state"] == "unverified" and gov_b["gated"] == 0
    # unverified memory is not recalled under the gate (other verified rows may match)
    assert kb2 not in [r["id"] for r in await rag.search(store, "beta-unique", k=10)]

    # Environment override: "0" wins over store.settings=True ...
    monkeypatch.setenv("QS_RAG_VERIFIED_ONLY", "0")
    kc2 = await rag.ingest(store, title="env off", body="gamma-unique", task_id=tc)
    assert kc2 > 0
    monkeypatch.delenv("QS_RAG_VERIFIED_ONLY", raising=False)

    # ... and "1" wins over store.settings=False.
    _gate(store, False)
    monkeypatch.setenv("QS_RAG_VERIFIED_ONLY", "1")
    assert await rag.ingest(store, title="blocked by env", body="delta-unique",
                            task_id=tc) == 0
    monkeypatch.delenv("QS_RAG_VERIFIED_ONLY", raising=False)


async def test_evidence_state_labels_verified_proof_and_impact(store):
    _gate(store, True)
    t_proof = await _new_task(store, "proof", "proof task")
    await _add_finding(store, t_proof, "proof-backed", verify_state="verified",
                       proof_level=3, evidence_quotes=QUOTE, impact_state="suspected")
    t_verified = await _new_task(store, "verified", "verified task")
    await _add_finding(store, t_verified, "verified without proof fields",
                       verify_state="verified", proof_level=0, evidence_quotes="",
                       impact_state="suspected")
    t_impact = await _new_task(store, "impact", "impact task")
    await _add_finding(store, t_impact, "impact proven", verify_state="unverified",
                       proof_level=0, evidence_quotes="", impact_state="impact-proven")
    t_proven = await _new_task(store, "proven", "proven task")
    await _add_finding(store, t_proven, "legacy proven", verify_state="unverified",
                       proof_level=0, evidence_quotes="", impact_state="proven")
    t_none = await _new_task(store, "none", "unverified task")

    expected = {
        t_proof: ("proof-backed", True),
        t_verified: ("verified", True),
        t_impact: ("impact-proven", True),
        t_proven: ("impact-proven", True),
        t_none: ("unverified", False),
    }
    for tid, (state, qualified) in expected.items():
        evidence = await mg.evaluate_task_evidence(store, tid)
        assert evidence["state"] == state, (tid, evidence)
        assert evidence["qualified"] is qualified

    # Every qualified state passes the write gate; unverified does not.
    for tid, (_state, qualified) in expected.items():
        kid = await rag.ingest(store, title=f"note {tid}", body=f"body {tid}",
                               task_id=tid)
        assert (kid > 0) is qualified, tid
    assert (await _gov(store, 1))["evidence_state"] in mg.VERIFIED_EVIDENCE_STATES
    unverified_rows = await store._fetchall(
        "SELECT COUNT(*) c FROM knowledge_governance WHERE evidence_state='unverified'")
    assert int(unverified_rows[0]["c"]) == 0


# --------------------------------------------------------------------------- #
# 3) playbook distill gate + recall read path
# --------------------------------------------------------------------------- #
async def test_playbook_distill_gated_and_recall_respects_evidence_and_withdrawal(store):
    _gate(store, True)
    ta = await _new_task(store, "SQLi task", "SQL injection on example.test")
    tb = await _new_task(store, "XSS task", "XSS on example.test")
    await _add_finding(store, ta, "SQLi verified", impact_state="suspected")
    await _add_finding(store, tb, "XSS guess", verify_state="unverified", proof_level=0,
                       evidence_quotes="", impact_state="suspected")

    card = await playbook.distill(store, ta)
    assert card and card.get("id") and not card.get("blocked")
    assert (await _gov(store, card["id"]))["evidence_state"] == "proof-backed"
    row = await store._fetchone(
        "SELECT COUNT(*) c FROM knowledge WHERE kind='playbook' AND task_id=?", (ta,))
    assert int(row["c"]) == 1

    blocked = await playbook.distill(store, tb)
    assert blocked["blocked"] is True and blocked["verified_only"] is True
    assert "verified" in blocked["reason"] or "proof" in blocked["reason"]
    row_b = await store._fetchone(
        "SELECT COUNT(*) c FROM knowledge WHERE kind='playbook' AND task_id=?", (tb,))
    assert int(row_b["c"]) == 0

    # A direct/legacy playbook card from the unverified task (bypassing ingest).
    legacy_id = await store.add_knowledge(
        title="legacy XSS card", body="sqli-style card body", kind="playbook",
        tags=["sqli"], task_id=tb,
        embedding=rag.embed("legacy XSS card\nsqli-style card body"))

    recalled = await playbook.playbook_for(store, goal="sql injection", k=10)
    ids = [c["id"] for c in recalled]
    assert card["id"] in ids
    assert legacy_id not in ids  # unverified source is filtered on read

    ungated = await playbook.playbook_for(store, goal="sql injection", k=10,
                                          verified_only=False)
    assert {card["id"], legacy_id} <= {c["id"] for c in ungated}

    # Withdrawing the source task hides the card from recall and default listing.
    result = await mg.withdraw_task_knowledge(store, task_id=ta, reason="operator review")
    assert card["id"] in result["withdrawn_ids"]
    after = [c["id"] for c in await playbook.playbook_for(
        store, goal="sql injection", k=10, verified_only=False)]
    assert card["id"] not in after and legacy_id in after
    listed = await playbook.list_playbooks(store)
    assert card["id"] not in [p["id"] for p in listed]
    everything = await playbook.list_playbooks(store, include_inactive=True)
    found = [p for p in everything if p["id"] == card["id"]]
    assert found and found[0]["status"] == "deprecated"
    assert found[0]["retract_reason"] == "operator review"
    # The legacy ungoverned card was not auto-withdrawn by task withdrawal.
    assert legacy_id in [p["id"] for p in listed]


# --------------------------------------------------------------------------- #
# 4) withdrawal: mark, never delete; idempotent; by task or knowledge id
# --------------------------------------------------------------------------- #
async def test_withdraw_task_knowledge_marks_without_deleting_and_is_idempotent(store):
    _gate(store, True)
    ta = await _new_task(store, "withdraw task", "SQL injection on example.test")
    await _add_finding(store, ta, "SQLi verified", impact_state="suspected")
    k1 = await rag.ingest(store, title="e1", body="body one unique", task_id=ta)
    k2 = await rag.ingest(store, title="e2", body="body two unique", task_id=ta)
    assert k1 > 0 and k2 > 0

    result = await mg.withdraw_task_knowledge(
        store, source_task_id=ta, reason="manual-review")
    assert result["ok"] is True and result["mode"] == "mark"
    assert result["deleted"] is False and result["count"] == 2
    assert set(result["withdrawn_ids"]) == {k1, k2}
    assert result["task_id"] == ta

    first_gov = {}
    for kid in (k1, k2):
        row = dict(await store._fetchone(
            "SELECT id, status, retract_reason FROM knowledge WHERE id=?", (kid,)))
        assert row["status"] == "deprecated" and row["retract_reason"] == "manual-review"
        gov = await _gov(store, kid)
        assert gov["status"] == "withdrawn"
        assert gov["withdrawn_at"] and gov["withdraw_reason"] == "manual-review"
        first_gov[kid] = gov
    assert await _events(store) == {"write_allowed": 2, "withdraw": 2}

    # Idempotent: no second withdraw, no rewritten timestamps/reasons.
    again = await mg.withdraw_task_knowledge(store, task_id=ta, reason="other reason")
    assert again["ok"] is True and again["count"] == 0
    assert set(again["already_withdrawn_ids"]) == {k1, k2}
    row = dict(await store._fetchone(
        "SELECT status, retract_reason FROM knowledge WHERE id=?", (k1,)))
    assert row["retract_reason"] == "manual-review"
    gov = await _gov(store, k1)
    assert gov["withdrawn_at"] == first_gov[k1]["withdrawn_at"]
    assert gov["withdraw_reason"] == "manual-review"
    assert await _events(store) == {"write_allowed": 2, "withdraw": 2}

    # Single-row withdrawal by knowledge id (task resolved from the row).
    k3 = await rag.ingest(store, title="e3", body="body three unique", task_id=ta)
    assert k3 > 0
    single = await mg.withdraw_task_knowledge(store, knowledge_id=k3, reason="single")
    assert single["ok"] is True and single["count"] == 1
    assert single["withdrawn_ids"] == [k3] and single["task_id"] == ta
    assert dict(await store._fetchone(
        "SELECT status FROM knowledge WHERE id=?", (k3,)))["status"] == "deprecated"

    # Invalid identifiers fail closed; unknown row is reported, nothing deleted.
    assert (await mg.withdraw_task_knowledge(store, reason="x"))["ok"] is False
    missing = await mg.withdraw_task_knowledge(store, knowledge_id=999999)
    assert missing["ok"] is False and missing["error"] == "knowledge_not_found"
    count = await store._fetchone("SELECT COUNT(*) c FROM knowledge")
    assert int(count["c"]) == 3


async def test_evidence_invalidation_withdraws_only_previously_verified(store):
    _gate(store, True)
    ta = await _new_task(store, "verified task", "SQL injection on example.test")
    tb = await _new_task(store, "legacy task", "legacy guesses")
    fa = await _add_finding(store, ta, "SQLi verified", impact_state="suspected")
    kb = await rag.ingest(store, title="legacy guess", body="legacy body unique",
                          task_id=tb, verified_only=False)
    ka = await rag.ingest(store, title="verified note", body="verified body unique",
                          task_id=ta)
    assert kb > 0 and ka > 0

    # Evidence behind A is refuted; B never had verified evidence.
    await store._exec(
        "UPDATE findings SET verify_state='not_reproduced', proof_level=0,"
        " evidence_quotes='', impact_state='suspected' WHERE id=?", (fa,))
    audit = await mg.audit_knowledge(store)
    by_id = {item["id"]: item for item in audit["items"]}
    assert by_id[ka]["evidence_state"] == "proof-backed"
    assert by_id[ka]["evidence_valid"] is False
    assert by_id[ka]["evidence_invalidated"] is True
    assert by_id[ka]["needs_withdrawal"] is True
    assert by_id[kb]["evidence_invalidated"] is False
    assert by_id[kb]["needs_withdrawal"] is False
    assert audit["needs_withdrawal"] == [ka]

    result = await mg.withdraw_invalid_knowledge(store)
    assert result["ok"] is True and result["mode"] == "mark"
    assert result["deleted"] is False and result["count"] == 1
    assert result["withdrawn_ids"] == [ka]
    assert dict(await store._fetchone(
        "SELECT status FROM knowledge WHERE id=?", (kb,)))["status"] == "active"
    assert (await _gov(store, ka))["status"] == "withdrawn"
    assert (await _gov(store, kb))["status"] == "active"

    # Idempotent; B remains active and is never auto-withdrawn for lacking evidence.
    assert (await mg.withdraw_invalid_knowledge(store))["count"] == 0
    audit2 = await mg.audit_knowledge(store)
    assert audit2["needs_withdrawal"] == []
    assert {i["id"]: i["status"] for i in audit2["items"]}[kb] == "active"
    assert {i["id"]: i["status"] for i in audit2["items"]}[ka] == "deprecated"

    # A verified row whose task/evidence vanished is reported; default cleanup
    # skips missing tasks unless explicitly requested.
    tc = await _new_task(store, "deleted task", "temporary")
    await _add_finding(store, tc, "Temporary verified", impact_state="suspected")
    kc = await rag.ingest(store, title="temp note", body="temp body unique", task_id=tc)
    assert kc > 0
    await store._exec("DELETE FROM findings WHERE task_id=?", (tc,))
    await store._exec("DELETE FROM tasks WHERE id=?", (tc,))
    audit3 = await mg.audit_knowledge(store)
    item_c = {i["id"]: i for i in audit3["items"]}[kc]
    assert item_c["task_found"] is False and item_c["evidence_invalidated"] is True
    assert kc in audit3["needs_withdrawal"]
    skipped = await mg.withdraw_invalid_knowledge(store)
    assert skipped["count"] == 0 and kc in skipped["skipped_missing_tasks"]
    forced = await mg.withdraw_invalid_knowledge(store, include_missing_tasks=True)
    assert forced["count"] == 1 and forced["withdrawn_ids"] == [kc]


# --------------------------------------------------------------------------- #
# 5) read paths + schema idempotency
# --------------------------------------------------------------------------- #
async def test_search_respects_verified_only_and_withdrawal(store):
    _gate(store, True)
    ta = await _new_task(store, "verified search", "SQL injection on example.test")
    tb = await _new_task(store, "guess search", "XSS on example.test")
    await _add_finding(store, ta, "SQLi verified", impact_state="suspected")
    await _add_finding(store, tb, "XSS guess", verify_state="unverified", proof_level=0,
                       evidence_quotes="", impact_state="suspected")
    ka = await rag.ingest(store, title="SQLi note", body="alpha-unique", task_id=ta)
    kb = await rag.ingest(store, title="XSS note", body="beta-unique", task_id=tb,
                          verified_only=False)
    assert ka > 0 and kb > 0

    gated_b = await rag.search(store, "beta-unique", k=10)
    assert kb not in [r["id"] for r in gated_b]  # unverified memory hidden by default gate
    ungated_b = await rag.search(store, "beta-unique", k=10, verified_only=False)
    assert kb in [r["id"] for r in ungated_b]
    gated_a = await rag.search(store, "alpha-unique", k=10)
    assert [r["id"] for r in gated_a] == [ka]

    # Withdrawal hides the row from recall even with the gate disabled.
    await mg.withdraw_task_knowledge(store, task_id=ta, reason="cleanup")
    assert ka not in [r["id"] for r in await rag.search(
        store, "alpha-unique", k=10, verified_only=False)]


async def test_schema_is_idempotent_and_empty_audit_is_safe(store):
    _gate(store, True)
    assert await mg.ensure_schema(store) is True
    assert await mg.ensure_schema(store) is True
    audit = await mg.audit_knowledge(store)
    assert audit["ok"] is True and audit["total"] == 0
    assert audit["needs_withdrawal"] == []
    stats = await mg.provenance_stats(store)
    assert stats["total"] == 0 and stats["by_evidence_state"] == {}
    allowed, evidence = await mg.may_write_experience(store, "no-such-task")
    assert allowed is False and evidence["qualified"] is False
    assert evidence["task_found"] is False


# --------------------------------------------------------------------------- #
# 6) CLI
# --------------------------------------------------------------------------- #
def test_cli_audit_stats_and_withdraw(tmp_path, capsys):
    db_path = tmp_path / "cli_governance.db"

    async def _seed() -> tuple[str, int]:
        st = Store(db_path)
        await st.init()
        try:
            st.settings = SimpleNamespace(rag_verified_only=True)
            task = await st.create_task(
                title="cli task", goal="SQL injection on example.test",
                scope=["http://example.test"])
            tid = task["id"]
            await _add_finding(st, tid, "SQLi verified", impact_state="suspected")
            kid = await rag.ingest(st, title="cli note", body="cli unique body", task_id=tid)
            return tid, kid
        finally:
            await st.close()

    tid, kid = asyncio.run(_seed())

    rc = mg.main(["stats", "--db", str(db_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["total"] == 1
    assert out["by_evidence_state"] == {"proof-backed": 1}

    rc = mg.main(["audit", "--db", str(db_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    assert out["items"][0]["id"] == kid
    assert out["items"][0]["evidence_state"] == "proof-backed"

    rc = mg.main(["withdraw", "--db", str(db_path), "--task-id", tid,
                  "--reason", "cli withdrawal"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["count"] == 1 and out["withdrawn_ids"] == [kid]
    assert out["deleted"] is False and out["mode"] == "mark"

    rc = mg.main(["audit", "--db", str(db_path), "--active-only"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["total"] == 0

    rc = mg.main(["withdraw", "--db", str(db_path), "--knowledge-id", "999999"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["error"] == "knowledge_not_found"
