"""Core question/attempt control-plane regressions (D45-D49)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.core import control_plane as cp
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "control.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store) -> str:
    t = await store.create_task(title="control-plane", goal="dedupe",
                                scope=["http://www.shfuyi.com.cn"])
    return t["id"]


async def _intent(store, tid, summary, payload):
    ident = cp.compute_identity(summary, payload)
    p = dict(payload)
    p.update({k: ident[k] for k in (
        "question_key", "action_key", "resolution_policy", "expected_assertions",
        "lane", "max_parallel", "side_effect", "object_ids")})
    node_id = await store.add_node(tid, "intent", summary, state="open", payload=p)
    await cp.ensure_question(store, tid, ident, summary)
    return node_id


async def test_pdf_same_question_and_single_flight(store):
    tid = await _task(store)
    a = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 file/5.pdf，检查PDF元数据",
                      {"technique": "file_inspection", "endpoint": "/file/1.pdf"})
    b = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 /file/5.pdf，检查PDF元数据",
                      {"technique": "file_leak", "endpoint": "/file/1.pdf,/file/5.pdf"})
    ra = await cp.claim_attempt(store, tid, a, worker="w1")
    rb = await cp.claim_attempt(store, tid, b, worker="w2")
    assert ra["ok"] is True and rb["ok"] is False and rb["reason"] == "question_busy"
    snap = await cp.question_snapshot(store, tid)
    assert len(snap["questions"]) == 1
    assert len(snap["attempt_claims"]) == 1


async def test_action_single_flight_across_questions(store):
    tid = await _task(store)
    summary = "GET http://www.shfuyi.com.cn/a"
    a = await _intent(store, tid, summary, {"technique": "baseline",
                                            "endpoint": "/a", "question_key": "explore:q-a"})
    b = await _intent(store, tid, summary, {"technique": "baseline",
                                            "endpoint": "/a", "question_key": "explore:q-b"})
    assert (await cp.claim_attempt(store, tid, a, worker="w1"))["ok"] is True
    rb = await cp.claim_attempt(store, tid, b, worker="w2")
    assert rb["ok"] is False and rb["reason"] == "action_busy"
    # The failed action claim must not leave a dangling question claim.
    snap = await cp.question_snapshot(store, tid)
    assert [c["intent_id"] for c in snap["attempt_claims"]] == [a]


async def test_shared_action_result_fans_back_to_waiting_question(store):
    tid = await _task(store)
    summary = "GET http://www.shfuyi.com.cn/a"
    a = await _intent(store, tid, summary, {"technique": "baseline",
                                            "endpoint": "/a", "question_key": "explore:q-a"})
    b = await _intent(store, tid, summary, {"technique": "baseline",
                                            "endpoint": "/a", "question_key": "explore:q-b"})
    assert (await cp.claim_attempt(store, tid, a, worker="w1"))["ok"] is True
    rb = await cp.claim_attempt(store, tid, b, worker="w2")
    assert rb["ok"] is False and rb["reason"] == "action_busy"
    snap = await cp.question_snapshot(store, tid)
    assert [x["question_key"] for x in snap["action_waiters"]] == ["explore:q-b"]
    fid = await store.record_fact(tid, a, "GET /a observed", "detail")
    out = await cp.on_fact_recorded(store, tid, a, fid, "GET /a observed", "detail")
    assert out["resolved"] is True
    assert "explore:q-b" in out["fanned_out"]
    qs = {q["question_key"]: q["status"] for q in await cp.list_questions(store, tid)}
    assert qs["explore:q-a"] == "resolved" and qs["explore:q-b"] == "resolved"
    assert str((await store.get_node(b))["state"]) == "cancelled"


async def test_parallel_attempts_fact_resolves_and_cancels_peer(store):
    tid = await _task(store)
    a = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 /file/5.pdf，检查PDF元数据",
                      {"technique": "file_inspection", "endpoint": "/file/1.pdf",
                       "allow_parallel": True})
    b = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 /file/5.pdf，检查PDF元数据",
                      {"technique": "file_leak", "endpoint": "/file/1.pdf,/file/5.pdf",
                       "allow_parallel": True})
    assert (await cp.claim_attempt(store, tid, a, worker="w1"))["ok"] is True
    assert (await cp.claim_attempt(store, tid, b, worker="w2"))["ok"] is True
    await store.update_node(a, state="running")
    await store.update_node(b, state="running")
    fid = await store.record_fact(tid, a, "PDF contains author metadata", "evidence")
    out = await cp.on_fact_recorded(store, tid, a, fid, "PDF contains author metadata", "evidence")
    assert out["resolved"] is True
    assert out["superseded_running"] == [b]
    pb = (await store.get_node(b))["payload"]
    assert pb.get("cancel_requested") is True
    # Peer lost its claim, but finish remains callable; probes are blocked.
    ctx_b = SimpleNamespace(intent_id=b, store=store, task_id=tid)
    assert "信息问题已解决" in (await cp.assert_tool_allowed(ctx_b, "http_request") or "")
    assert await cp.assert_tool_allowed(ctx_b, "finish_intent") is None
    assert await cp.assert_tool_allowed(ctx_b, "record_fact") is None
    assert await cp.assert_tool_allowed(ctx_b, "report_finding") is not None
    fin_b = await cp.finish_attempt(store, tid, b, self_eval={"done": True})
    assert fin_b["cancelled"] is True
    assert fin_b["self_eval"]["blocked_by"] == "superseded_by_fact"
    fin_a = await cp.finish_attempt(store, tid, a, self_eval={"done": True})
    assert fin_a["cancelled"] is False
    # Invalidating the resolving fact reopens the question for a fresh attempt.
    re = await cp.on_fact_invalidated(store, tid, fid, reason="retest")
    assert re["reopened"]
    assert (await cp.list_questions(store, tid))[0]["status"] == "open"


async def test_verification_question_not_cancelled_by_observation(store):
    tid = await _task(store)
    a = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 /file/5.pdf，检查PDF元数据",
                      {"technique": "file_inspection", "endpoint": "/file/1.pdf"})
    v = await _intent(store, tid, "验证 finding #2 账号接管",
                      {"technique": "verify_finding", "finding_id": 2,
                       "scheduling_lane": "verify"})
    assert (await cp.claim_attempt(store, tid, a, worker="w1"))["ok"] is True
    assert (await cp.claim_attempt(store, tid, v, worker="v1"))["ok"] is True
    await store.update_node(v, state="running")
    fid = await store.record_fact(tid, a, "observed something", "detail")
    await cp.on_fact_recorded(store, tid, a, fid, "observed something", "detail")
    vq = [q for q in await cp.list_questions(store, tid) if q["question_key"].startswith("verify:")]
    assert len(vq) == 1 and vq[0]["status"] == "open"
    out = await cp.on_state_committed(
        store, tid, subject="finding:2", predicate="finding_state",
        value="verified/po_x", status="active")
    assert "verify:finding:2" in out["resolved"]
    fin = await cp.finish_attempt(store, tid, v, self_eval={"done": True})
    assert fin["cancelled"] is False and fin["self_eval"]["done"] is True
    reopened = await cp.on_state_committed(
        store, tid, subject="finding:2", predicate="finding_state",
        value="refuted", status="refuted")
    assert "verify:finding:2" in reopened["reopened"]


async def test_pathless_verification_questions_do_not_collide_on_action(store):
    tid = await _task(store)
    v1 = await _intent(store, tid, "对 finding #1 做独立复核，写 verified+proof",
                       {"technique": "verification", "finding_id": 1,
                        "scheduling_lane": "verify"})
    v2 = await _intent(store, tid, "对 finding #2 做独立复核，写 verified+proof",
                       {"technique": "verification", "finding_id": 2,
                        "scheduling_lane": "verify"})
    i1 = cp.compute_identity("对 finding #1 做独立复核，写 verified+proof",
                             {"technique": "verification", "finding_id": 1,
                              "scheduling_lane": "verify"})
    i2 = cp.compute_identity("对 finding #2 做独立复核，写 verified+proof",
                             {"technique": "verification", "finding_id": 2,
                              "scheduling_lane": "verify"})
    assert i1["action_key"] != i2["action_key"]
    assert (await cp.claim_attempt(store, tid, v1, worker="v1"))["ok"] is True
    r2 = await cp.claim_attempt(store, tid, v2, worker="v2")
    assert r2["ok"] is True, r2


async def test_login_actions_with_different_identity_do_not_merge(store):
    i1 = cp.compute_identity(
        "POST http://target.test/login 登录后台确认默认口令",
        {"technique": "login", "endpoint": "/login", "username": "alice"})
    i2 = cp.compute_identity(
        "POST http://target.test/login 登录后台确认默认口令",
        {"technique": "login", "endpoint": "/login", "username": "bob"})
    assert i1["question_key"] == i2["question_key"]
    assert i1["action_key"] != i2["action_key"]


async def test_write_object_lock_blocks_concurrent_owner(store):
    tid = await _task(store)
    a = await _intent(store, tid, "POST http://www.shfuyi.com.cn/password_reset 重置 admin",
                      {"technique": "reset_password", "side_effect": "write",
                       "object_ids": ["admin"], "question_key": "explore:reset-a",
                       "endpoint": "/password_reset"})
    b = await _intent(store, tid, "PUT http://www.shfuyi.com.cn/password_reset 重置 admin 另一种方式",
                      {"technique": "reset_password_alt", "method": "PUT", "side_effect": "write",
                       "object_ids": ["admin"], "question_key": "explore:reset-b",
                       "endpoint": "/password_reset"})
    assert (await cp.claim_attempt(store, tid, a, worker="w1"))["ok"] is True
    rb = await cp.claim_attempt(store, tid, b, worker="w2")
    assert rb["ok"] is False and rb["reason"] == "object_busy"
    snap = await cp.question_snapshot(store, tid)
    assert [x["intent_id"] for x in snap["attempt_claims"]] == [a]


async def test_stale_worker_cannot_release_new_claim(store):
    tid = await _task(store)
    a = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 /file/5.pdf，检查PDF元数据",
                      {"technique": "file_inspection", "endpoint": "/file/1.pdf"})
    b = await _intent(store, tid, "GET http://www.shfuyi.com.cn/file/1.pdf 与 /file/5.pdf，检查PDF元数据",
                      {"technique": "file_leak", "endpoint": "/file/1.pdf,/file/5.pdf"})
    r1 = await cp.claim_attempt(store, tid, a, worker="w1")
    await cp.release_attempt(store, tid, a, reason="done")
    r2 = await cp.claim_attempt(store, tid, b, worker="w2")
    assert r2["ok"] is True
    # Old worker's stale token cannot free the new claim.
    old = await cp.release_attempt(store, tid, a, reason="late")
    assert old["released"] == 0
    snap = await cp.question_snapshot(store, tid)
    assert [x["intent_id"] for x in snap["attempt_claims"]] == [b]
    assert snap["attempt_claims"][0]["claim_token"] == r2["claim_token"]


async def test_world_delta_reports_state_and_resolution(store):
    tid = await _task(store)
    a = await _intent(store, tid, "检查 /file/1.pdf 是否泄露元数据",
                      {"technique": "file_inspection", "endpoint": "/file/1.pdf"})
    r = await cp.claim_attempt(store, tid, a, worker="w1")
    assert r["ok"] is True
    await store.update_node(a, state="running")
    # A real state transition by another role.
    from qsight.core import world_state_v2 as ws
    await ws.record_state(store, tid, subject="www.shfuyi.com.cn", predicate="authz_state",
                          value="observed-x", status="active", source="test")
    fid = await store.record_fact(tid, a, "PDF metadata found", "detail")
    await cp.on_fact_recorded(store, tid, a, fid, "PDF metadata found", "detail")
    text, seen = await cp.world_delta(store, tid, seen_seq=0, intent_id=a)
    assert "world_state" not in text  # plain state lines, no full graph
    assert "PDF metadata found" not in text  # no raw fact body
    assert "你的问题已解决" in text
    assert seen >= 0
    # No new state / no cancel => no repeated delta.
    text2, _ = await cp.world_delta(store, tid, seen_seq=seen, intent_id=a)
    assert "你的问题已解决" not in text2


async def test_finish_normal_keeps_question_open_for_next_attempt(store):
    tid = await _task(store)
    summary = "对 mail.shfuyi.com.cn 做小预算目录扫描（profile=admin）"
    a = await _intent(store, tid, summary, {"technique": "recon"})
    b = await _intent(store, tid, summary, {"technique": "recon"})
    assert (await cp.claim_attempt(store, tid, a, worker="w1"))["ok"] is True
    assert (await cp.claim_attempt(store, tid, b, worker="w2"))["reason"] == "question_busy"
    fin = await cp.finish_attempt(store, tid, a, self_eval={"done": False})
    assert fin["cancelled"] is False
    assert (await cp.claim_attempt(store, tid, b, worker="w2"))["ok"] is True
