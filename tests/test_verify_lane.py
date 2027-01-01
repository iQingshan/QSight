"""Verification lane: classification, capacity, claim caps and slot isolation."""

from __future__ import annotations

import asyncio

import pytest

from qsight.config import Settings
from qsight.core import blackboard, scheduling_lanes as lanes
from qsight.core.tools import ToolContext
from qsight.db.store import Store
from qsight.graphs.task import build_task_graph


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "verify_lane.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def test_classification_uses_worker_role_and_explicit_lane():
    assert lanes.classify_lane("GET /login 页面基线", {}) == lanes.LANE_PRIMARY
    assert lanes.classify_lane("枚举 /ops/ 目录", {}) == lanes.LANE_PRIMARY
    assert lanes.classify_lane("对 finding #1 做独立复核，写 verified+proof", {}) == lanes.LANE_VERIFY
    assert lanes.classify_lane("验证 admin 登录会话是否有效", {}) == lanes.LANE_VERIFY
    # Explicit metadata wins; role_policy/role inference is not consulted.
    assert lanes.classify_lane("任意文本", {"work_lane": "verify"}) == lanes.LANE_VERIFY
    assert lanes.classify_lane("验证 finding #9", {"lane": "primary"}) == lanes.LANE_PRIMARY
    assert lanes.is_verification_intent("对 finding #1 做独立复核") is True


def test_verify_lane_capacity_is_independent_and_clamped():
    s = Settings(_env_file=None, worker_count=8, verify_lane_enabled=True,
                 verify_lane_concurrency=2, verify_lane_per_host=2)
    assert lanes.verify_lane_capacity(8, s) == 2
    assert lanes.total_capacity(8, s) == 10
    assert lanes.lane_limits(8, s) == {"primary": 8, "verify": 2}
    assert lanes.verify_lane_per_host(s) == 2

    s.verify_lane_concurrency = 8
    assert lanes.verify_lane_capacity(8, s) == 8
    assert lanes.verify_lane_capacity(3, s) == 3       # never exceeds primary cap
    s.verify_lane_enabled = False
    assert lanes.verify_lane_capacity(8, s) == 0
    assert lanes.total_capacity(8, s) == 8
    assert lanes.lane_limits(8, s) is None


async def _task(store, *, workers=4):
    t = await store.create_task(title="verify lane", goal="test", scope=["http://target.test"])
    tid = t["id"]
    await store._exec("UPDATE tasks SET max_workers=? WHERE id=?", (int(workers), tid))
    return tid


@pytest.mark.asyncio
async def test_blackboard_claim_respects_lane_limits(store):
    tid = await _task(store)
    for i in range(3):
        await blackboard.publish(store, tid, f"GET /login 页面基线 {i}", priority=100 - i)
    for i in range(3):
        await blackboard.publish(
            store, tid, f"对 finding #{20 + i} 做独立复核，写 verified+proof",
            priority=99 - i)
    got = await blackboard.claim(
        store, tid, "lane-test", limit=6,
        lane_limits={"primary": 1, "verify": 1})
    assert len(got) == 2
    by_lane = {}
    for item in got:
        lane = lanes.classify_lane(item["summary"], item["payload"])
        by_lane[lane] = by_lane.get(lane, 0) + 1
    assert by_lane == {"primary": 1, "verify": 1}

    # Once both lanes are at capacity, another claim should not over-fill either.
    got2 = await blackboard.claim(
        store, tid, "lane-test-2", limit=6,
        lane_limits={"primary": 1, "verify": 1})
    assert got2 == []


@pytest.mark.asyncio
async def test_verification_intent_runs_while_primary_slot_is_full(store, monkeypatch):
    monkeypatch.setenv("QS_SINGLE_CAMPAIGN_LOOP", "1")
    tid = await _task(store, workers=1)
    p1 = await blackboard.publish(store, tid, "GET /login 页面基线 A", priority=100)
    p2 = await blackboard.publish(store, tid, "GET /signup 页面基线 B", priority=90)
    v1 = await blackboard.publish(
        store, tid, "对 finding #1 做独立复核，写 verified+proof", priority=95)

    entered: dict[int, asyncio.Event] = {
        p1: asyncio.Event(), p2: asyncio.Event(), v1: asyncio.Event()}
    release: dict[int, asyncio.Event] = {
        p1: asyncio.Event(), p2: asyncio.Event(), v1: asyncio.Event()}

    class BlockingSub:
        def __init__(self, iid: int) -> None:
            self.iid = iid
            entered.setdefault(iid, asyncio.Event())
            release.setdefault(iid, asyncio.Event())

        async def ainvoke(self, payload):
            entered[self.iid].set()
            await release[self.iid].wait()
            return {"results": [{
                "intent_id": self.iid, "terminal": "done", "steps": 1,
                "facts": 1, "assets": 0, "findings": 0, "self_eval": {},
            }]}

    settings = Settings(_env_file=None)
    settings.worker_count = 1
    settings.max_inflight_per_host = 0
    settings.verify_lane_enabled = True
    settings.verify_lane_concurrency = 1
    settings.verify_lane_per_host = 0
    settings.pull_drain_enabled = False
    settings.wake_bus_enabled = False
    settings.wake_debounce_ms = 0
    ctx = ToolContext(store=store, task_id=tid, settings=settings)
    graph = build_task_graph(
        store=store, settings=settings, model=None, ctx=ctx,
        worker_factory=lambda iid: BlockingSub(iid), task_id=tid,
        goal="test", scope="http://target.test")
    work = graph.nodes["work"].bound.afunc

    def call(iid: int, summary: str):
        return work({
            "intent": {"id": iid, "summary": summary, "payload": {}},
            "payload": {}, "plan_ids": [p1, p2, v1],
        })

    t1 = asyncio.create_task(call(p1, "GET /login 页面基线 A"))
    await asyncio.wait_for(entered[p1].wait(), timeout=2)
    t2 = asyncio.create_task(call(p2, "GET /signup 页面基线 B"))
    await asyncio.sleep(0.08)
    assert not entered[p2].is_set(), "primary worker_count=1 must serialize primary intents"
    tv = asyncio.create_task(call(v1, "对 finding #1 做独立复核，写 verified+proof"))
    try:
        # The key assertion: verifier starts although the primary slot is still occupied.
        await asyncio.wait_for(entered[v1].wait(), timeout=2)
        release[p1].set()
        await asyncio.wait_for(entered[p2].wait(), timeout=2)
    finally:
        for ev in release.values():
            ev.set()
        await asyncio.gather(t1, t2, tv, return_exceptions=True)
    assert entered[p2].is_set()  # p2 entered after p1 released its primary slot
