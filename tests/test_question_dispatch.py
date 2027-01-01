"""Question/attempt dispatch: Store.add_intent identity + blackboard claim gates.

Covers the control-plane integration (task-39) without any LLM/network access:

* add_intent attaches canonical question_key/action_key and ensures the
  question row; a planner ``payload_hint`` drives the identity;
* one question has at most ``max_parallel`` active attempts (default 1);
* the exact same action is single-flight across different questions;
* ``allow_parallel`` in the payload opens two slots;
* release is fenced by ``claim_token``: stale/no-token releases cannot clear a
  newer worker's lease or control-plane claim;
* an active exact-action duplicate at add_intent time is merged into the
  existing intent id instead of creating a second node.
"""

from __future__ import annotations

import time

import pytest

from qsight.core import blackboard, control_plane, wake_bus
from qsight.db.store import Store


@pytest.fixture(autouse=True)
def _clean_bus():
    wake_bus.clear_all()
    yield
    wake_bus.clear_all()


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "question_dispatch.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store, title: str = "dispatch") -> str:
    task = await store.create_task(title=title, goal="test", scope=["http://target.test"])
    return task["id"]


async def _intents(store, task_id: str) -> list[dict]:
    return await store.list_nodes(task_id, kind="intent", limit=50)


async def _question(store, task_id: str, question_key: str) -> dict:
    row = await store._fetchone(
        "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, question_key))
    return dict(row) if row is not None else {}


async def test_add_intent_attaches_identity_and_ensures_question(store):
    tid = await _task(store)
    summary = "GET /api/items 页面基线"
    iid = await store.add_intent(tid, summary, [], technique="baseline")

    p = (await store.get_node(iid))["payload"]
    ident = control_plane.compute_identity(summary, {}, technique="baseline")
    assert p["question_key"] == ident["question_key"]
    assert p["action_key"] == ident["action_key"]
    assert p["resolution_policy"] == "observed"
    assert p["expected_assertions"] == []
    assert p["lane"] == "primary"
    assert p["max_parallel"] == 1
    assert p["side_effect"] == "read"
    assert p["object_ids"] == []

    q = await _question(store, tid, p["question_key"])
    assert q.get("status") == "open"
    assert int(q.get("max_parallel") or 0) == 1


async def test_add_intent_payload_hint_drives_identity_and_payload(store):
    tid = await _task(store)
    summary = "探测该入口"
    hint = {
        "target": "target.test",
        "endpoint": "/api/items",
        "method": "POST",
        "parameter": "id",
        "question": "explore:custom|login|/api/items",
        "resolution_policy": "observed",
        "expected_assertions": ["state|login|authenticated"],
        "allow_parallel": True,
        "side_effect": "write",
        "object_ids": ["user:1"],
        "custom_marker": "kept",
    }
    iid = await store.add_intent(
        tid, summary, [], technique="custom_probe", payload_hint=hint)

    p = (await store.get_node(iid))["payload"]
    ident = control_plane.compute_identity(summary, hint, technique="custom_probe")
    # Explicit planner question wins; action comes from target/method/path/
    # parameter/technique instead of the generic "global GET -" action.
    assert p["question_key"] == "explore:custom|login|/api/items"
    assert p["action_key"] == ident["action_key"]
    assert p["action_key"] == "act|target.test|POST|/api/items|id|custom_probe|-|-|obj:user:1"
    assert p["max_parallel"] == 2
    assert p["lane"] == "primary"
    assert p["side_effect"] == "write"
    assert p["object_ids"] == ["user:1"]
    assert p["resolution_policy"] == "observed"
    assert p["expected_assertions"] == ["state|login|authenticated"]
    # Hint fields are copied onto the node payload as-is.
    assert p["target"] == "target.test"
    assert p["endpoint"] == "/api/items"
    assert p["method"] == "POST"
    assert p["parameter"] == "id"
    assert p["custom_marker"] == "kept"

    q = await _question(store, tid, "explore:custom|login|/api/items")
    assert q.get("status") == "open"
    assert int(q.get("max_parallel") or 0) == 2


async def test_same_question_different_techniques_only_one_runs(store):
    tid = await _task(store)
    summary = "GET /api/items 页面基线"
    a = await store.add_intent(tid, summary, [], technique="baseline")
    b = await store.add_intent(tid, summary, [], technique="fingerprint")
    assert a != b

    pa = (await store.get_node(a))["payload"]
    pb = (await store.get_node(b))["payload"]
    assert pa["question_key"] == pb["question_key"]
    assert pa["action_key"] != pb["action_key"]

    # Same question + different techniques: only the first candidate gets the
    # single question slot; the sibling is skipped and stays queued (open).
    got = await blackboard.claim(store, tid, "w1", limit=10)
    assert len(got) == 1
    first_id = got[0]["id"]
    second_id = b if first_id == a else a
    token = got[0]["payload"]["claim_token"]
    assert token
    assert got[0]["payload"]["question_key"] == pa["question_key"]

    first_node = await store.get_node(first_id)
    second_node = await store.get_node(second_id)
    assert first_node["state"] == "running"
    assert second_node["state"] == "open"
    assert "claim_token" not in second_node["payload"]
    rows = await store._fetchall("SELECT intent_id FROM attempt_claims WHERE task_id=?", (tid,))
    assert [int(r["intent_id"]) for r in rows] == [first_id]

    # While the winner holds the only slot, the queued sibling stays skipped.
    assert await blackboard.claim(store, tid, "w2", limit=10) == []

    # Finishing the winner frees the slot; the queued sibling then runs.
    await blackboard.release(store, first_id, state="done", claim_token=token)
    assert (await store.get_node(second_id))["state"] == "open"
    got2 = await blackboard.claim(store, tid, "w2", limit=10)
    assert [x["id"] for x in got2] == [second_id]
    assert (await store.get_node(second_id))["state"] == "running"


async def test_same_exact_action_across_questions_is_single_flight(store):
    tid = await _task(store)
    a = await store.add_intent(tid, "GET /api/items 页面基线", [], technique="baseline")
    pa = (await store.get_node(a))["payload"]
    question_a = pa["question_key"]
    action_key = pa["action_key"]

    # A second intent for a *different* question (verify lane) that resolves to
    # the exact same action, inserted below add_intent so the add-time action
    # merge does not already collapse it.  Lower priority so A is tried first.
    other_question = "verify:global|verification|/api/items"
    assert other_question != question_a
    b = await store.add_node(
        tid, "intent", "对 /api/items 做独立复核", state="open",
        payload={
            "question_key": other_question,
            "action_key": action_key,
            "resolution_policy": "verified",
            "expected_assertions": [],
            "lane": "verify",
            "max_parallel": 1,
            "side_effect": "read",
            "object_ids": [],
            "technique": "baseline",
            "priority": 10,
        })

    got = await blackboard.claim(store, tid, "w1", limit=10)
    assert [x["id"] for x in got] == [a]
    token_a = got[0]["payload"]["claim_token"]
    b_node = await store.get_node(b)
    assert b_node["state"] == "open"
    assert "claim_token" not in b_node["payload"]
    b_claims = await store._fetchall(
        "SELECT * FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, b))
    assert b_claims == []
    # The action claim is held by A; B's own question row exists but is open.
    arow = await store._fetchone(
        "SELECT intent_id FROM action_claims WHERE task_id=? AND action_key=?",
        (tid, action_key))
    assert arow is not None and int(arow["intent_id"]) == a

    # Still blocked while A runs, even though B's question has a free slot.
    assert await blackboard.claim(store, tid, "w2", limit=10) == []

    # Once A releases the action, B can run.
    await blackboard.release(store, a, state="done", claim_token=token_a)
    got2 = await blackboard.claim(store, tid, "w2", limit=10)
    assert [x["id"] for x in got2] == [b]
    assert (await store.get_node(b))["state"] == "running"


async def test_control_plane_skip_releases_acquired_endpoint_lock(store):
    """A candidate that took its endpoint lock but lost the CP slot must not
    leak that endpoint lock (otherwise it can never be claimed later)."""
    tid = await _task(store)
    url = "http://target.test/api/items"
    summary = f"GET {url} 页面基线"
    a = await store.add_intent(tid, summary, [], technique="baseline")
    b = await store.add_intent(
        tid, summary, [], technique="fingerprint", payload_hint={"identity": "alt"})
    pa = (await store.get_node(a))["payload"]
    pb = (await store.get_node(b))["payload"]
    assert pa["question_key"] == pb["question_key"]
    assert pa["action_key"] != pb["action_key"]

    # Different endpoint-lock identities let both candidates acquire their own
    # endpoint lock; the question's single CP slot then rejects the second.
    got = await blackboard.claim(store, tid, "w1", limit=10)
    assert len(got) == 1
    winner = got[0]["id"]
    loser = b if winner == a else a
    token = got[0]["payload"]["claim_token"]
    assert (await store.get_node(loser))["state"] == "open"
    lock_rows = await store._fetchall(
        "SELECT intent_id FROM endpoint_locks WHERE task_id=?", (tid,))
    assert [int(r["intent_id"]) for r in lock_rows] == [winner]
    assert await store._fetchone(
        "SELECT 1 FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, loser)) is None
    assert await store._fetchone(
        "SELECT 1 FROM action_claims WHERE task_id=? AND intent_id=?", (tid, loser)) is None

    # Finishing the winner frees the question slot; the loser can claim again
    # because its endpoint lock was released on the skipped attempt.
    await blackboard.release(store, winner, state="done", claim_token=token)
    got2 = await blackboard.claim(store, tid, "w2", limit=10)
    assert [x["id"] for x in got2] == [loser]


async def test_allow_parallel_payload_gives_two_slots(store):
    tid = await _task(store)
    summary = "GET /api/items 页面基线"
    a = await store.add_intent(
        tid, summary, [], technique="baseline", payload_hint={"allow_parallel": True})
    b = await store.add_intent(
        tid, summary, [], technique="fingerprint", payload_hint={"allow_parallel": True})
    c = await store.add_intent(
        tid, summary, [], technique="http_observation",
        payload_hint={"allow_parallel": True})
    assert len({a, b, c}) == 3
    payloads = {iid: (await store.get_node(iid))["payload"] for iid in (a, b, c)}
    assert len({p["question_key"] for p in payloads.values()}) == 1
    assert all(int(p["max_parallel"]) == 2 for p in payloads.values())
    assert len({p["action_key"] for p in payloads.values()}) == 3
    q = await _question(store, tid, payloads[a]["question_key"])
    assert int(q.get("max_parallel") or 0) == 2

    # Two of the three actions take the two question slots; the third stays
    # queued because the question has no third slot.
    got = await blackboard.claim(store, tid, "w1", limit=10)
    assert len(got) == 2
    claimed_ids = {x["id"] for x in got}
    assert claimed_ids <= {a, b, c}
    assert len({x["payload"]["claim_token"] for x in got}) == 2
    rows = await store._fetchall(
        "SELECT intent_id,slot,claim_token FROM attempt_claims WHERE task_id=?"
        " ORDER BY slot", (tid,))
    assert {int(r["slot"]) for r in rows} == {0, 1}
    assert len(rows) == 2
    remaining = ({a, b, c} - claimed_ids).pop()
    assert (await store.get_node(remaining))["state"] == "open"

    # Both slots are occupied: no more claims, remaining intent still queued.
    assert await blackboard.claim(store, tid, "w2", limit=10) == []
    assert (await store.get_node(remaining))["state"] == "open"


async def test_stale_claim_token_cannot_release_new_claim(store):
    tid = await _task(store)
    a = await store.add_intent(tid, "GET /api/items 页面基线", [], technique="baseline")
    got = await blackboard.claim(store, tid, "w1", limit=1)
    assert [x["id"] for x in got] == [a]
    token1 = got[0]["payload"]["claim_token"]
    assert token1

    # A managed (token-bearing) intent cannot be released without the token:
    # this is what a legacy/stale caller does and it must be a no-op.
    await blackboard.release(store, a, state="open", reason="no-token legacy call")
    node = await store.get_node(a)
    assert node["state"] == "running"
    assert node["payload"]["claim_token"] == token1
    assert node["payload"]["lease_owner"] == "w1"
    assert float(node["payload"]["lease_until"]) > time.time()
    row = await store._fetchone(
        "SELECT claim_token FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, a))
    assert row is not None and row["claim_token"] == token1

    # A proper token-fenced release returns the intent to the queue and clears
    # both payload lease fields and the control-plane claims.
    await blackboard.release(store, a, state="open", reason="w1 done", claim_token=token1)
    node = await store.get_node(a)
    assert node["state"] == "open"
    assert "lease_owner" not in node["payload"]
    assert "lease_until" not in node["payload"]
    assert await store._fetchone(
        "SELECT 1 FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, a)) is None
    assert await store._fetchone(
        "SELECT 1 FROM action_claims WHERE task_id=? AND intent_id=?", (tid, a)) is None

    # w2 takes the freed slot and gets a fresh fencing token.
    got2 = await blackboard.claim(store, tid, "w2", limit=1)
    assert [x["id"] for x in got2] == [a]
    token2 = got2[0]["payload"]["claim_token"]
    assert token2 and token2 != token1
    assert got2[0]["payload"]["lease_owner"] == "w2"

    # w1's stale token must not clear w2's newer lease/claim.
    await blackboard.release(store, a, state="open", reason="stale w1", claim_token=token1)
    node = await store.get_node(a)
    assert node["state"] == "running"
    assert node["payload"]["claim_token"] == token2
    assert node["payload"]["lease_owner"] == "w2"
    assert float(node["payload"]["lease_until"]) > time.time()
    row = await store._fetchone(
        "SELECT claim_token FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, a))
    assert row is not None and row["claim_token"] == token2
    arow = await store._fetchone(
        "SELECT claim_token FROM action_claims WHERE task_id=? AND intent_id=?", (tid, a))
    assert arow is not None and arow["claim_token"] == token2
    # The still-running intent cannot be re-claimed by a third worker.
    assert await blackboard.claim(store, tid, "w3", limit=1) == []

    # The current owner can still release with its matching token.
    await blackboard.release(store, a, state="open", reason="w2 done", claim_token=token2)
    assert (await store.get_node(a))["state"] == "open"
    got3 = await blackboard.claim(store, tid, "w3", limit=1)
    assert [x["id"] for x in got3] == [a]
    assert got3[0]["payload"]["claim_token"] not in (None, "", token2)


async def test_touch_extends_payload_and_control_plane_leases(store):
    tid = await _task(store)
    a = await store.add_intent(tid, "GET /api/items 页面基线", [], technique="baseline")
    got = await blackboard.claim(store, tid, "w1", limit=1, lease_s=900)
    assert [x["id"] for x in got] == [a]
    before_payload = float((await store.get_node(a))["payload"]["lease_until"])
    before_attempt = float((await store._fetchone(
        "SELECT lease_until FROM attempt_claims WHERE task_id=? AND intent_id=?",
        (tid, a)))["lease_until"])
    before_action = float((await store._fetchone(
        "SELECT lease_until FROM action_claims WHERE task_id=? AND intent_id=?",
        (tid, a)))["lease_until"])

    await blackboard.touch(store, tid, a, worker="w1", lease_s=1800)
    node = await store.get_node(a)
    assert node["state"] == "running"
    assert node["payload"]["lease_owner"] == "w1"
    assert float(node["payload"]["lease_until"]) > before_payload + 300
    after_attempt = float((await store._fetchone(
        "SELECT lease_until FROM attempt_claims WHERE task_id=? AND intent_id=?",
        (tid, a)))["lease_until"])
    after_action = float((await store._fetchone(
        "SELECT lease_until FROM action_claims WHERE task_id=? AND intent_id=?",
        (tid, a)))["lease_until"])
    assert after_attempt > before_attempt + 300
    assert after_action > before_action + 300


async def test_add_intent_merges_exact_active_action_duplicate(store):
    tid = await _task(store)
    hint = {"target": "target.test", "endpoint": "/api/items", "method": "GET",
            "parameter": "id"}
    # Different evidence gaps keep the churn precheck from merging these; the
    # canonical action identity is identical, so add_intent merges instead of
    # creating a second active node.
    a = await store.add_intent(
        tid, "探测入口 证据缺口: 登录态", [], technique="custom_probe",
        payload_hint=dict(hint))
    b = await store.add_intent(
        tid, "探测入口 证据缺口: 上传能力", [], technique="custom_probe",
        payload_hint=dict(hint))
    assert b == a

    nodes = await _intents(store, tid)
    assert [n["id"] for n in nodes] == [a]
    p = (await store.get_node(a))["payload"]
    expected_action = control_plane.compute_identity(
        "探测入口 证据缺口: 登录态", hint, technique="custom_probe")["action_key"]
    assert p["action_key"] == expected_action
    acts = await store.list_activity(tid, limit=50)
    assert any(str(x.get("title") or "") == "动作重复合并" for x in acts)


async def test_payload_hint_participates_in_churn_dedupe(store):
    tid = await _task(store)
    summary = "GET /api/items 探测"
    base = {"target": "target.test", "endpoint": "/api/items", "method": "GET"}
    a = await store.add_intent(
        tid, summary, [], technique="custom_probe",
        payload_hint={**base, "parameter": "id"})
    b = await store.add_intent(
        tid, summary, [], technique="custom_probe",
        payload_hint={**base, "parameter": "user"})
    # Same summary/technique, but the planner hint says the parameter differs:
    # the churn direction key must see the hint instead of merging B into A.
    assert a != b
    pa = (await store.get_node(a))["payload"]
    pb = (await store.get_node(b))["payload"]
    assert pa["question_key"] == pb["question_key"]
    assert pa["action_key"] != pb["action_key"]
    assert "|id|" in pa["action_key"]
    assert "|user|" in pb["action_key"]


async def test_question_resolved_attempt_is_cancelled_not_queued(store):
    tid = await _task(store)
    summary = "GET /api/items 页面基线"
    a = await store.add_intent(tid, summary, [], technique="baseline")
    b = await store.add_intent(tid, summary, [], technique="fingerprint")
    got = await blackboard.claim(store, tid, "w1", limit=10)
    assert len(got) == 1
    winner = got[0]["id"]
    loser = b if winner == a else a
    qkey = got[0]["payload"]["question_key"]

    # Resolve the question (as a fact/verification would): the queued sibling
    # is cancelled by the control plane, and the running resolver is notified.
    res = await control_plane.resolve_question(
        store, tid, qkey, resolved_by="fact", resolved_by_ref="fact:1",
        resolver_intent_id=winner, reason="fact #1 recorded")
    assert res.get("resolved") is True

    # A new attempt for the already-resolved question is refused by
    # claim_attempt(question_resolved) and marked cancelled by blackboard.claim.
    c = await store.add_intent(tid, summary, [], technique="http_observation")
    assert c not in (a, b)
    pc = (await store.get_node(c))["payload"]
    assert pc["question_key"] == qkey
    got2 = await blackboard.claim(store, tid, "w2", limit=10)
    assert got2 == []
    c_node = await store.get_node(c)
    assert c_node["state"] == "cancelled"
    assert c_node["payload"].get("cancel_reason") == "question_resolved"
    assert c_node["payload"].get("cancel_requested") is True
    assert await store._fetchone(
        "SELECT 1 FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, c)) is None
    assert await store._fetchone(
        "SELECT 1 FROM action_claims WHERE task_id=? AND intent_id=?", (tid, c)) is None
    # The queued sibling was cancelled by resolution, not claimed.
    assert (await store.get_node(loser))["state"] == "cancelled"
