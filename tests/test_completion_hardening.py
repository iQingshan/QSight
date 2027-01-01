"""Completion-gate hardening: require_proof_cert / evidence_snapshot_required /
strict_goal_evidence.  All flags default OFF; these tests pin both behaviors."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from qsight.core import engagement
from qsight.core import proof_gate as pg
from qsight.core import proof_object as po
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "gate.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def _settings(**kw):
    base = {
        "evidence_snapshot_enabled": True, "evidence_snapshot_required": False,
        "require_proof_cert": False, "strict_goal_evidence": False,
    }
    base.update(kw)
    return SimpleNamespace(**base)


async def _assessment_task(store):
    t = await store.create_task(title="漏洞评估任务", goal="全面漏洞评估",
                                scope=["http://target.test"], mode="assessment")
    return t["id"]


async def _finding(store, tid, fid=1, *, reply=""):
    await store._exec(
        "INSERT INTO findings(task_id,id,title,severity,status,evidence,impact_state,"
        "created_at,updated_at,verify_state,proof_level,evidence_quotes,traffic_refs,report)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, int(fid), "high finding", "high", "open", "evidence text",
         "impact-proven", "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00",
         "verified", 3, reply or "uid=0(root)", "[]", "finding report"))


async def _goal(store, tid, summary, detail):
    nid = await store.add_node(tid, "goal", summary, state="proven", detail=detail)
    return nid


async def _cert(store, tid, fid=1):
    proof = po.build_proof_object(
        claim="high finding", scope_asset="http://target.test", minimal_request="GET /x",
        positive_control="with creds -> 200 uid=0(root)", negative_control="without -> 401",
        oracle="uid=0(root) only with creds", proof_level=3, proof_basis="executed-live",
        evidence_refs=["finding:1", "exchange:1"], quotes=["uid=0(root)"],
        verifier="test:independent", task_id=tid, finding_id=int(fid),
        created_at="2026-01-01T00:02:00+00:00")
    await po.store_proof(store, tid, proof, require_verified=True, record_activity=False)


async def test_require_proof_cert_blocks_then_allows_with_valid_certificate(store):
    tid = await _assessment_task(store)
    await _finding(store, tid)
    # Default OFF: legacy verified+proof (fields only) still closes the gate.
    store.settings = _settings()
    ok, _why = await engagement.assessment_completion_gate(store, tid)
    assert ok is True
    # ON: no ProofObject -> blocked.
    store.settings = _settings(require_proof_cert=True)
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "certificate" in why
    # A stored, offline-valid certificate bound to the finding -> allowed.
    await _cert(store, tid, 1)
    ok2, why2 = await engagement.assessment_completion_gate(store, tid)
    assert ok2 is True, why2
    gate = await pg.proof_cert_gate(store, tid)
    assert gate.active is True and gate.require_cert is True
    assert await gate.ok({"id": 1, "verify_state": "verified", "proof_level": 3,
                          "evidence_quotes": "uid=0(root)"}) is True
    # A raw verified row without proof fields never passes, flags or not.
    assert (await gate.check({"id": 1, "verify_state": "verified", "proof_level": 0,
                              "evidence_quotes": ""}))[0] is False
    # A finding not covered by the chain fails.
    assert (await gate.check({"id": 99, "verify_state": "verified", "proof_level": 3,
                              "evidence_quotes": "q"}))[0] is False


async def test_require_proof_cert_in_evidence_for(store):
    tid = await store.create_task(title="general task", goal="confirm vuln",
                                  scope=["http://target.test"])
    tid = tid["id"]
    await _finding(store, tid)
    await store._exec("UPDATE findings SET traffic_refs=? WHERE task_id=? AND id=1",
                      (json.dumps([1]), tid))
    store.settings = _settings(require_proof_cert=False)
    ok, _ = await engagement.evidence_for(store, tid, "vuln_chain")
    assert ok is True
    store.settings = _settings(require_proof_cert=True)
    ok, why = await engagement.evidence_for(store, tid, "vuln_chain")
    assert ok is False and "finding 0" in why
    await _cert(store, tid, 1)
    ok2, why2 = await engagement.evidence_for(store, tid, "vuln_chain")
    assert ok2 is True, why2


async def test_evidence_snapshot_required_checks_refs_quotes_and_complete(store):
    tid = await _assessment_task(store)
    store.settings = _settings(evidence_snapshot_required=True)
    eid = await store.add_exchange(task_id=tid, method="GET", url="http://target.test/x",
                                   status=200, resp_body="uid=0(root) ok",
                                   resp_headers="Set-Cookie: sid=abc")
    await _finding(store, tid)
    await store._exec("UPDATE findings SET traffic_refs=? WHERE task_id=? AND id=1",
                      (json.dumps([eid]), tid))
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is True, why
    # Wrong quote in the finding fails the snapshot gate (fail-closed).
    await store._exec("UPDATE findings SET evidence_quotes=? WHERE task_id=? AND id=1",
                      ("not-in-snapshot", tid))
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "quote not found" in why
    # No bound snapshot at all (finding has no traffic_refs) also fails.
    await store._exec("UPDATE findings SET evidence_quotes=?, traffic_refs='[]' "
                      "WHERE task_id=? AND id=1", ("uid=0(root)", tid))
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "snapshot" in why


async def test_strict_goal_evidence_checks_relevance(store):
    tid = await _assessment_task(store)
    await _finding(store, tid)
    gid = await _goal(store, tid, "取得管理员密码", "exchange:12")
    # Default OFF: irrelevant goal text is ignored (legacy semantics).
    store.settings = _settings(strict_goal_evidence=False)
    ok, _ = await engagement.assessment_completion_gate(store, tid)
    assert ok is True
    # ON: unrelated generic reference fails.
    store.settings = _settings(strict_goal_evidence=True)
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "严格目标证据门禁" in why and f"#{gid}" in why
    okg, whyg = await pg.strict_goal_evidence_gate(store, tid)
    assert okg is False and "严格目标证据门禁" in whyg
    # Target-relevant evidence passes the relevance helper and the gate.
    await store._exec("UPDATE exploration_nodes SET detail=? WHERE id=?",
                      ("取得管理员账号密码 admin 登录成功", gid))
    okg2, whyg2 = await pg.strict_goal_evidence_gate(store, tid)
    assert okg2 is True, whyg2
    ok2, why2 = await engagement.assessment_completion_gate(store, tid)
    assert ok2 is True, why2
    # Empty evidence is always rejected when the flag is on.
    await store._exec("UPDATE exploration_nodes SET detail='' WHERE id=?", (gid,))
    assert (await pg.strict_goal_evidence_gate(store, tid))[0] is False


async def test_non_assessment_completion_gate_hardening(store):
    """The same flags gate general tasks at task.collect/finalize via this gate."""
    tid = (await store.create_task(
        title="general engagement", goal="confirm vuln in target",
        scope=["http://target.test"]))["id"]
    await _finding(store, tid)
    await store._exec("UPDATE findings SET traffic_refs=? WHERE task_id=? AND id=1",
                      (json.dumps([1]), tid))
    # Flag off: legacy general-task behaviour (no certificate/snapshot required).
    store.settings = _settings()
    ok, _ = await engagement.assessment_completion_gate(store, tid)
    assert ok is True
    # require_proof_cert ON blocks general tasks too, allows after valid cert.
    store.settings = _settings(require_proof_cert=True)
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "完成门禁加固" in why and "certificate" in why
    await _cert(store, tid, 1)
    ok2, why2 = await engagement.assessment_completion_gate(store, tid)
    assert ok2 is True, why2
    # strict_goal_evidence ON gates proven goals on general tasks too.
    await _goal(store, tid, "取得管理员密码", "exchange:12")
    store.settings = _settings(strict_goal_evidence=True)
    ok3, why3 = await engagement.assessment_completion_gate(store, tid)
    assert ok3 is False and "严格目标证据门禁" in why3
    gid = int((await store._fetchone(
        "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='goal'", (tid,)))["id"])
    await store._exec("UPDATE exploration_nodes SET detail=? WHERE id=?",
                      ("取得管理员密码 admin 登录成功", gid))
    ok4, why4 = await engagement.assessment_completion_gate(store, tid)
    assert ok4 is True, why4


def test_goal_evidence_relevance_pure():
    assert pg.goal_evidence_relevant("取得管理员密码", "admin 登录成功，取得管理员密码") is True
    assert pg.goal_evidence_relevant("取得管理员密码", "exchange:12") is False
    assert pg.goal_evidence_relevant("验证 /api/users 越权", "GET /api/users/123 返回他人数据") is True
    assert pg.goal_evidence_relevant("验证 /api/users 越权", "扫描端口 80 开放") is False
    assert pg.goal_evidence_relevant("取得管理员密码", "") is False
