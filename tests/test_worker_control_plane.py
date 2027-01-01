"""Worker control-plane integration (task-37).

Covers the small helpers extracted from ``qsight/graphs/worker.py`` plus real
Store / control-plane / mainline integration:

* prepare watermark (``current_seq`` → ``ctx.extra['world_seen_seq']``);
* step-level world delta: marker, prior-delta cleanup (no accumulation), empty
  delta not injected, tool-call/result pairing preserved, seen seq advanced;
* settle: ``finish_attempt`` cancelled/claim-lost → state ``cancelled`` +
  superseded self_eval + mainline untouched; normal → state ``done``, claim
  released and mainline advanced; finish_attempt failure still releases claims;
* real worker subgraph runs: latest-delta-only across steps, superseded settle,
  and claim release on the agent's budget early-return path.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from qsight.core import control_plane, exploit_builder
from qsight.core.messaging import assert_tool_pairs
from qsight.core.tools import ToolContext
from qsight.db.store import Store
from qsight.graphs import worker as worker_mod
from qsight.graphs.worker import (
    WORLD_DELTA_MARKER,
    _compute_world_delta,
    _finalize_intent_settle,
    _init_world_seen_seq,
    _inject_world_delta,
    _resolve_settle_outcome,
    _strip_world_delta_messages,
)

QKEY = "explore:target.test|surface_baseline|/probe"
ACTION_KEY = "act:target.test|GET|/probe|-|surface_baseline|-"
DELTA_KW = "control_plane_delta"


# --------------------------------------------------------------------------- #
# fixtures / helpers
# --------------------------------------------------------------------------- #
@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "worker_control_plane.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store: Store, title: str = "worker-cp") -> str:
    task = await store.create_task(
        title=title, goal="test goal", scope=["http://target.test"])
    return str(task["id"])


async def _prepare_attempt(store: Store, tid: str, *,
                           qkey: str = QKEY, action_key: str = ACTION_KEY) -> int:
    """Create an intent, claim it via control plane, and bind it to a mainline step."""
    iid = await store.add_node(
        tid, "intent", "GET http://target.test/probe",
        payload={"question_key": qkey, "action_key": action_key})
    await store.set_intent_state(iid, "running")
    claim = await control_plane.claim_attempt(store, tid, iid, worker="test-worker")
    assert claim.get("ok"), claim
    ml = await exploit_builder.start_mainline(
        store, tid, "prove probe", current_hypothesis="probe")
    assert ml
    attached = await exploit_builder.attach_intent(
        store, tid, iid, summary="probe", done_when="evidence")
    assert attached.get("step_id")
    return int(iid)


def _ctx(store: Store, tid: str) -> SimpleNamespace:
    return SimpleNamespace(store=store, task_id=tid, extra={})


async def _insert_event(store: Store, tid: str, seq: int, kind: str,
                        payload: dict[str, Any]) -> None:
    """Insert an evidence event row directly (world_delta reads the table only)."""
    await store.db.execute(
        "INSERT INTO evidence_events(task_id, seq, kind, payload) VALUES(?,?,?,?)",
        (tid, int(seq), kind, json.dumps(payload, ensure_ascii=False)))
    await store.db.commit()


async def _claim_count(store: Store, tid: str) -> int:
    total = 0
    for table in ("attempt_claims", "action_claims", "object_locks"):
        row = await store._fetchone(
            f"SELECT COUNT(*) c FROM {table} WHERE task_id=?", (tid,))
        total += int((row["c"] if row else 0) or 0)
    return total


def _tool_pair() -> tuple[AIMessage, ToolMessage]:
    ai = AIMessage(
        content="",
        tool_calls=[{
            "name": "http_request",
            "args": {"url": "http://target.test/"},
            "id": "call-1",
        }],
    )
    tool = ToolMessage(content='{"status": 200}', tool_call_id="call-1",
                       name="http_request")
    return ai, tool


def _delta_messages(messages: list[Any]) -> list[Any]:
    return [m for m in messages if worker_mod._is_world_delta_message(m)]


# --------------------------------------------------------------------------- #
# prepare: seen-seq watermark
# --------------------------------------------------------------------------- #
async def test_init_world_seen_seq_reads_current_watermark(store):
    tid = await _task(store)
    await _insert_event(store, tid, 3, "world_state_set",
                        {"subject": "host:target.test", "attribute": "title",
                         "value": "Home", "status": "active"})
    ctx = _ctx(store, tid)
    ctx.extra["world_seen_seq"] = 99                  # stale value must be replaced
    seq = await _init_world_seen_seq(ctx)
    assert seq == 3
    assert ctx.extra["world_seen_seq"] == 3


async def test_init_world_seen_seq_falls_back_to_zero_on_failure():
    class _BrokenStore:
        """No async write lock: control_plane.ensure raises, helper must swallow."""

    ctx = SimpleNamespace(store=_BrokenStore(), task_id="t_broken",
                          extra={"world_seen_seq": 42})
    seq = await _init_world_seen_seq(ctx)
    assert seq == 0
    assert ctx.extra["world_seen_seq"] == 0


# --------------------------------------------------------------------------- #
# agent: world delta injection
# --------------------------------------------------------------------------- #
def test_inject_world_delta_appends_marked_human_message_and_keeps_pairs():
    ai, tool = _tool_pair()
    base = [HumanMessage("开始执行。"), ai, tool]
    text = (f"{WORLD_DELTA_MARKER}（自上次看到之后；只给增量）\n"
            "- seq#2 更新 host:target.test · title = Home")
    new, msg = _inject_world_delta(base, text)
    assert msg is not None and new[-1] is msg
    assert isinstance(msg, HumanMessage)
    assert str(msg.content).startswith(WORLD_DELTA_MARKER)
    assert (msg.additional_kwargs or {}).get(DELTA_KW) is True
    assert len(new) == len(base) + 1
    assert new[0] is base[0] and new[1] is base[1] and new[2] is base[2]
    assert_tool_pairs(new)

    # bare text without the marker still gets the stable marker prefix
    new2, msg2 = _inject_world_delta(base, "bare delta line")
    assert msg2 is not None
    assert str(msg2.content).startswith(WORLD_DELTA_MARKER)
    assert "bare delta line" in str(msg2.content)
    assert_tool_pairs(new2)


def test_prior_delta_removed_on_each_step_no_accumulation():
    ai, tool = _tool_pair()
    old = HumanMessage(
        content=f"{WORLD_DELTA_MARKER}\n- seq#1 old",
        additional_kwargs={DELTA_KW: True}, id="delta-1")
    base = [HumanMessage("开始执行。"), old, ai, tool]

    step2, msg2 = _inject_world_delta(base, f"{WORLD_DELTA_MARKER}\n- seq#2 new")
    deltas = _delta_messages(step2)
    assert len(deltas) == 1 and deltas[0] is msg2
    assert "seq#1 old" not in str(msg2.content)
    assert all(getattr(m, "id", "") != "delta-1" for m in step2)
    assert_tool_pairs(step2)

    # third step: still only one delta in context, none of the previous text kept
    step3, msg3 = _inject_world_delta(step2, f"{WORLD_DELTA_MARKER}\n- seq#3 newer")
    deltas3 = _delta_messages(step3)
    assert len(deltas3) == 1 and deltas3[0] is msg3
    assert all("seq#2 new" not in str(getattr(m, "content", "")) for m in step3)
    assert_tool_pairs(step3)

    # marker-only content (no additional_kwargs) is recognised and removed too
    prefix_only = HumanMessage(content=f"{WORLD_DELTA_MARKER}\n- legacy")
    step4, msg4 = _inject_world_delta(
        [base[0], old, prefix_only, ai, tool], f"{WORLD_DELTA_MARKER}\n- seq#4")
    assert len(_delta_messages(step4)) == 1
    assert str(msg4.content) == f"{WORLD_DELTA_MARKER}\n- seq#4"
    assert_tool_pairs(step4)


def test_empty_delta_injects_nothing_and_removes_prior():
    ai, tool = _tool_pair()
    old = HumanMessage(content=f"{WORLD_DELTA_MARKER}\n- old",
                       additional_kwargs={DELTA_KW: True})
    base = [HumanMessage("start"), old, ai, tool]
    kept, msg = _inject_world_delta(base, "")
    assert msg is None
    assert _delta_messages(kept) == []
    assert len(kept) == 3
    assert kept[0] is base[0] and kept[1] is ai and kept[2] is tool
    assert_tool_pairs(kept)

    # whitespace-only delta is also "empty"
    kept2, msg2 = _inject_world_delta(base, "   \n\t ")
    assert msg2 is None
    assert _delta_messages(kept2) == []


def test_strip_world_delta_returns_removed_ids_for_state_cleanup():
    d1 = HumanMessage(content=f"{WORLD_DELTA_MARKER}\nold", id="delta-1")
    d2 = HumanMessage(content="payload with kw marker",
                      additional_kwargs={DELTA_KW: True}, id="delta-2")
    keep = HumanMessage("keep me", id="h-1")
    kept, removed_ids = _strip_world_delta_messages([keep, d1, d2])
    assert len(kept) == 1 and kept[0] is keep
    assert removed_ids == ["delta-1", "delta-2"]


async def test_compute_world_delta_renders_events_and_advances_seen_seq(store):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)
    await _insert_event(store, tid, 2, "world_state_set",
                        {"subject": "host:target.test", "attribute": "title",
                         "value": "Home", "status": "active"})
    await _insert_event(store, tid, 5, "world_state_invalidated",
                        {"subject": "host:target.test", "attribute": "login",
                         "value": "admin", "status": "refuted"})
    ctx = _ctx(store, tid)
    ctx.extra["world_seen_seq"] = 1

    text = await _compute_world_delta(ctx, iid)
    assert text.startswith(WORLD_DELTA_MARKER)
    assert "seq#2" in text and "seq#5" in text
    assert "host:target.test" in text
    assert "title = Home" in text
    assert "失效" in text
    assert ctx.extra["world_seen_seq"] == 5

    # no new events and question still open -> empty delta, watermark unchanged
    ctx.extra["world_seen_seq"] = 99
    text2 = await _compute_world_delta(ctx, iid)
    assert text2 == ""
    assert ctx.extra["world_seen_seq"] == 99


async def test_compute_world_delta_empty_then_inject_no_message(store):
    """End-to-end helper flow: non-empty delta injects, empty delta does not."""
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)
    await _insert_event(store, tid, 1, "world_state_set",
                        {"subject": "host:target.test", "attribute": "title",
                         "value": "Home", "status": "active"})
    ctx = _ctx(store, tid)
    seed = [HumanMessage("开始执行。")]
    base = [*seed]
    messages, msg = _inject_world_delta(base, await _compute_world_delta(ctx, iid))
    assert msg is not None and messages[-1] is msg
    assert ctx.extra["world_seen_seq"] == 1

    # next step: no new events -> no new injection, previous delta replaced
    messages2, msg2 = _inject_world_delta(
        messages, await _compute_world_delta(ctx, iid))
    assert msg2 is None
    assert _delta_messages(messages2) == []
    assert messages2 == seed
    assert ctx.extra["world_seen_seq"] == 1


async def test_compute_world_delta_suppresses_errors(store):
    class _BrokenStore:
        async def _fetchone(self, *a, **k):
            raise RuntimeError("db down")

    ctx = SimpleNamespace(store=_BrokenStore(), task_id="t_broken",
                          extra={"world_seen_seq": 7})
    text = await _compute_world_delta(ctx, 1)
    assert text == ""
    assert ctx.extra["world_seen_seq"] == 7     # unchanged on failure


# --------------------------------------------------------------------------- #
# settle: outcome selection
# --------------------------------------------------------------------------- #
def test_resolve_settle_outcome_normal_and_superseded():
    reason, se, superseded = _resolve_settle_outcome(
        "completed", {"done": True, "blocked_by": ""},
        {"cancelled": False, "claim_lost": False,
         "self_eval": {"done": True, "blocked_by": ""}})
    assert (reason, se["done"], superseded) == ("completed", True, False)

    reason2, se2, superseded2 = _resolve_settle_outcome(
        "completed",
        {"done": True, "blocked_by": "", "next_hint": "keep probing",
         "confidence": 0.8},
        {"cancelled": True, "claim_lost": True,
         "self_eval": {"done": False, "blocked_by": "superseded_by_fact",
                       "next_hint": "stop probing"}})
    assert reason2 == "superseded" and superseded2 is True
    assert se2["done"] is False
    assert se2["blocked_by"] == "superseded_by_fact"
    assert se2["next_hint"] == "stop probing"
    assert se2["confidence"] == 0.8

    # claim lost with a bare self_eval still gets the superseded markers
    reason3, se3, superseded3 = _resolve_settle_outcome(
        "completed", {"done": True},
        {"cancelled": False, "claim_lost": True, "self_eval": {}})
    assert reason3 == "superseded" and superseded3 is True
    assert se3["done"] is False
    assert se3["blocked_by"] == "superseded_by_fact"
    assert se3["next_hint"]


# --------------------------------------------------------------------------- #
# settle: real Store + control plane + mainline
# --------------------------------------------------------------------------- #
async def test_superseded_settle_cancels_intent_and_leaves_mainline_untouched(
        store, monkeypatch):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)

    calls: list[dict[str, Any]] = []

    async def _fake_on_finished(*args, **kwargs):
        calls.append({"args": args, "kwargs": kwargs})
        return {"action": "advanced"}

    monkeypatch.setattr(exploit_builder, "on_intent_finished", _fake_on_finished)

    resolved = await control_plane.resolve_question(
        store, tid, QKEY, resolved_by="fact", resolved_by_ref="fact:7",
        resolver_intent_id=999999, reason="test supersede")
    assert resolved["resolved"] is True
    assert iid in resolved["superseded_running"]

    writes = {"facts": 2, "assets": 1, "findings": 1}
    se = {"done": True, "blocked_by": "", "next_hint": "keep probing",
          "confidence": 0.9, "self_reported": True}
    out = await _finalize_intent_settle(
        _ctx(store, tid), iid, "completed", se, writes,
        why="HTTP 200×2", steps=7)

    assert out["superseded"] is True
    assert out["terminal_reason"] == "superseded"
    assert out["intent_state"] == "cancelled"
    final_se = out["self_eval"]
    assert final_se["done"] is False
    assert final_se["blocked_by"] == "superseded_by_fact"
    assert final_se["next_hint"] and final_se["next_hint"] != "keep probing"
    assert final_se["confidence"] == 0.9

    # mainline hook must NOT run for a superseded attempt
    assert calls == []

    node = await store.get_node(iid)
    assert node["state"] == "cancelled"                 # not "done"
    assert str(node["detail"]).startswith("superseded")
    assert "HTTP 200×2" in str(node["detail"])         # stats preserved
    payload = node["payload"]
    assert payload["attempt_status"] == "superseded"
    assert payload["claim_released"] is True
    assert payload["self_eval"]["done"] is False
    assert payload["self_eval"]["blocked_by"] == "superseded_by_fact"

    # writes/stats preserved in the worker-end activity
    acts = await store.list_activity(tid)
    ended = [a for a in acts if a["title"] == "意图结束"]
    assert len(ended) == 1
    assert ended[0]["body"].startswith("superseded：事实 2 资产 1 漏洞 1，步数 7")

    # mainline step untouched: still active, no intent_result evidence
    ml = await exploit_builder.get_mainline(store, tid)
    assert ml["status"] == "active"
    assert [s["status"] for s in ml["steps"]] == ["active"]
    assert not any(str(e.get("source") or "") == f"intent:{iid}:finish"
                   for e in (ml.get("evidence") or []))
    assert await _claim_count(store, tid) == 0


async def test_normal_settle_marks_done_advances_mainline_and_releases_claims(store):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)
    writes = {"facts": 1, "assets": 2, "findings": 1}
    se = {"done": True, "blocked_by": "", "next_hint": "", "confidence": 0.85,
          "self_reported": True}

    out = await _finalize_intent_settle(
        _ctx(store, tid), iid, "completed", se, writes,
        why="HTTP 200×1", steps=5)

    assert out["superseded"] is False
    assert out["terminal_reason"] == "completed"
    assert out["intent_state"] == "done"
    assert out["self_eval"]["done"] is True

    node = await store.get_node(iid)
    assert node["state"] == "done"
    assert str(node["detail"]).startswith("completed")
    assert node["payload"]["self_eval"]["done"] is True
    assert node["payload"]["claim_released"] is True
    assert await _claim_count(store, tid) == 0

    # normal behavior preserved: bound mainline step advanced + evidence recorded
    ml = await exploit_builder.get_mainline(store, tid)
    assert ml["status"] == "active"
    step = ml["steps"][0]
    assert step["status"] == "done"
    assert step["result"]
    assert any(str(e.get("source") or "") == f"intent:{iid}:finish"
               and e.get("supports") is True
               for e in (ml.get("evidence") or []))

    acts = await store.list_activity(tid)
    ended = [a for a in acts if a["title"] == "意图结束"]
    assert len(ended) == 1
    assert ended[0]["body"].startswith("completed：事实 1 资产 2 漏洞 1，步数 5")


async def test_claim_lost_settle_is_superseded_and_mainline_untouched(
        store, monkeypatch):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)

    calls: list[int] = []

    async def _fake_on_finished(*args, **kwargs):
        calls.append(1)
        return {"action": "advanced"}

    monkeypatch.setattr(exploit_builder, "on_intent_finished", _fake_on_finished)

    # Simulate another worker/lease cleanup removing the claim row.  The intent
    # payload still carries the old claim_token, so finish_attempt sees claim_lost.
    await store.db.execute(
        "DELETE FROM attempt_claims WHERE task_id=? AND intent_id=?", (tid, iid))
    await store.db.commit()

    out = await _finalize_intent_settle(
        _ctx(store, tid), iid, "completed", {"done": True, "blocked_by": ""},
        {"facts": 1, "assets": 0, "findings": 0}, why="HTTP 200", steps=3)

    assert out["superseded"] is True
    assert out["terminal_reason"] == "superseded"
    assert out["intent_state"] == "cancelled"
    assert out["self_eval"]["done"] is False
    assert out["self_eval"]["blocked_by"] == "superseded_by_fact"
    assert out["self_eval"]["next_hint"]
    node = await store.get_node(iid)
    assert node["state"] == "cancelled"
    assert calls == []
    ml = await exploit_builder.get_mainline(store, tid)
    assert ml["status"] == "active"
    assert [s["status"] for s in ml["steps"]] == ["active"]
    assert await _claim_count(store, tid) == 0


async def test_finish_attempt_failure_still_releases_claims_and_finalizes(
        store, monkeypatch):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)

    async def _boom(*args, **kwargs):
        raise RuntimeError("control plane down")

    monkeypatch.setattr(control_plane, "finish_attempt", _boom)

    out = await _finalize_intent_settle(
        _ctx(store, tid), iid, "no_result",
        {"done": False, "blocked_by": "", "next_hint": ""},
        {"facts": 0, "assets": 0, "findings": 0}, why="", steps=2)

    assert out["superseded"] is False
    assert out["terminal_reason"] == "no_result"
    node = await store.get_node(iid)
    assert node["state"] == "done"
    # release_attempt fallback ran even though finish_attempt raised
    assert await _claim_count(store, tid) == 0
    acts = await store.list_activity(tid)
    assert any("finish_attempt" in str(a["title"]) for a in acts)


# --------------------------------------------------------------------------- #
# full worker subgraph wiring (prepare -> agent -> tools -> agent -> settle)
# --------------------------------------------------------------------------- #
class _FakeModel:
    """Only needs bind_tools; call_model itself is monkeypatched."""

    def bind_tools(self, tools):  # noqa: ANN001
        return self


class _FakeToolNode:
    """Deterministic ToolNode stub: answers each tool_call with an ok ToolMessage."""

    def __init__(self, tools, handle_tool_errors=True):  # noqa: ANN001
        self.tools = tools

    async def ainvoke(self, state):
        calls = []
        for msg in state.get("messages") or []:
            if getattr(msg, "tool_calls", None):
                calls = list(msg.tool_calls)
        return {"messages": [
            ToolMessage(content='{"ok": true}', tool_call_id=str(c.get("id") or ""),
                        name=str(c.get("name") or "tool"))
            for c in calls
        ]}


def _patch_worker_runtime(monkeypatch, fake_call_model):
    """Stub heavy prepare/env/model pieces so the real worker graph runs offline."""
    monkeypatch.setattr(worker_mod, "build_worker_tools", lambda ctx: [])
    monkeypatch.setattr(worker_mod, "_env_block", lambda ctx, mem_block="": "")
    monkeypatch.setattr(worker_mod, "call_model", fake_call_model)
    monkeypatch.setattr(worker_mod, "ToolNode", _FakeToolNode)


def _delta_in(messages: list[Any]) -> list[Any]:
    return [m for m in messages
            if WORLD_DELTA_MARKER in str(getattr(m, "content", "") or "")]


async def test_worker_graph_injects_latest_delta_only(store, monkeypatch):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)
    await _insert_event(store, tid, 1, "world_state_set",
                        {"subject": "host:target.test", "attribute": "title",
                         "value": "Home", "status": "active"})

    calls: list[list[Any]] = []

    async def _fake_call_model(bound, messages, store_, **kwargs):
        calls.append(list(messages))
        if len(calls) == 1:
            # Simulate a fact/state update landing while the worker's tool runs.
            await _insert_event(store, tid, 2, "world_state_set",
                                {"subject": "host:target.test",
                                 "attribute": "server", "value": "nginx",
                                 "status": "active"})
            return AIMessage(
                content="",
                tool_calls=[{"name": "fetch_output", "args": {"id": "nope"},
                             "id": "call-1"}])
        if len(calls) == 2:
            await _insert_event(store, tid, 3, "world_state_set",
                                {"subject": "host:target.test",
                                 "attribute": "framework", "value": "django",
                                 "status": "active"})
            return AIMessage(
                content="",
                tool_calls=[{"name": "fetch_output", "args": {"id": "nope2"},
                             "id": "call-2"}])
        return AIMessage(content="done")

    _patch_worker_runtime(monkeypatch, _fake_call_model)
    ctx = ToolContext(store=store, task_id=tid, settings=None, policy=None)
    ctx.extra["allow_subagent"] = False
    graph = worker_mod.build_worker_subgraph(
        model=_FakeModel(), ctx=ctx, max_steps=4, allowed_tools=set())
    out = await graph.ainvoke({
        "intent": {"id": iid, "summary": "GET http://target.test/probe"},
        "intent_id": iid, "messages": [], "steps": 0, "writes": {},
    })

    assert len(calls) == 3
    # prepare seeded the watermark from evidence seq 1, so the pre-existing event
    # is not replayed as a delta on the first model call (empty delta → no message).
    assert _delta_in(calls[0]) == []
    # step 2 carries exactly the new increment seq#2
    deltas2 = _delta_in(calls[1])
    assert len(deltas2) == 1
    second = str(deltas2[0].content)
    assert "seq#2" in second and "server = nginx" in second
    assert "seq#1" not in second and "title = Home" not in second
    # step 3 only carries seq#3: the seq#2 delta was removed, not accumulated
    deltas3 = _delta_in(calls[2])
    assert len(deltas3) == 1
    third = str(deltas3[0].content)
    assert "seq#3" in third and "framework = django" in third
    assert "seq#2" not in third and "server = nginx" not in third
    # tool-call/result pairing stays valid with the injected message at the end
    assert_tool_pairs(calls[1])
    assert_tool_pairs(calls[2])
    assert isinstance(calls[2][-1], HumanMessage)
    assert ctx.extra["world_seen_seq"] == 3

    assert out["results"][0]["superseded"] is False
    assert out["results"][0]["terminal"] in {"completed", "no_result"}
    node = await store.get_node(iid)
    assert node["state"] == "done"
    assert await _claim_count(store, tid) == 0


async def test_worker_graph_superseded_attempt_settles_cancelled(
        store, monkeypatch):
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)

    mainline_calls: list[int] = []

    async def _fake_on_finished(*args, **kwargs):
        mainline_calls.append(1)
        return {"action": "advanced"}

    monkeypatch.setattr(exploit_builder, "on_intent_finished", _fake_on_finished)

    calls: list[list[Any]] = []

    async def _fake_call_model(bound, messages, store_, **kwargs):
        calls.append(list(messages))
        return AIMessage(content="done")

    _patch_worker_runtime(monkeypatch, _fake_call_model)
    # Question resolved by another attempt/fact before this worker settles.
    resolved = await control_plane.resolve_question(
        store, tid, QKEY, resolved_by="fact", resolved_by_ref="fact:9",
        resolver_intent_id=999999, reason="superseded during run")
    assert iid in resolved["superseded_running"]

    ctx = ToolContext(store=store, task_id=tid, settings=None, policy=None)
    ctx.extra["allow_subagent"] = False
    graph = worker_mod.build_worker_subgraph(
        model=_FakeModel(), ctx=ctx, max_steps=4, allowed_tools=set())
    out = await graph.ainvoke({
        "intent": {"id": iid, "summary": "GET http://target.test/probe"},
        "intent_id": iid, "messages": [], "steps": 0, "writes": {},
    })

    assert len(calls) == 1
    # the worker sees the superseded warning as a step-level world delta
    deltas = _delta_in(calls[0])
    assert len(deltas) == 1
    assert "本尝试已被取代" in str(deltas[0].content)

    result = out["results"][0]
    assert result["terminal"] == "superseded"
    assert result["superseded"] is True
    assert result["self_eval"]["done"] is False
    assert result["self_eval"]["blocked_by"] == "superseded_by_fact"
    assert result["self_eval"]["next_hint"]

    node = await store.get_node(iid)
    assert node["state"] == "cancelled"
    assert mainline_calls == []
    ml = await exploit_builder.get_mainline(store, tid)
    assert ml["status"] == "active"
    assert [s["status"] for s in ml["steps"]] == ["active"]
    assert await _claim_count(store, tid) == 0


async def test_worker_graph_budget_early_return_still_releases_claims(
        store, monkeypatch):
    """Agent early-returns on task LLM budget; settle must still release the claim."""
    tid = await _task(store)
    iid = await _prepare_attempt(store, tid)

    async def _must_not_call(*args, **kwargs):
        raise AssertionError("call_model must not run when task budget is exhausted")

    _patch_worker_runtime(monkeypatch, _must_not_call)
    ctx = ToolContext(
        store=store, task_id=tid,
        settings=SimpleNamespace(task_max_llm_calls=1), policy=None)
    ctx.extra["allow_subagent"] = False
    ctx.extra["llm_calls"] = 1                      # budget=1, used>=budget
    graph = worker_mod.build_worker_subgraph(
        model=_FakeModel(), ctx=ctx, max_steps=4, allowed_tools=set())
    out = await graph.ainvoke({
        "intent": {"id": iid, "summary": "GET http://target.test/probe"},
        "intent_id": iid, "messages": [], "steps": 0, "writes": {},
    })

    assert out["results"][0]["superseded"] is False
    node = await store.get_node(iid)
    assert node["state"] == "done"
    assert await _claim_count(store, tid) == 0
