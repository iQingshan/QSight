"""黑板 claim/touch/release 与 pull-drain 依赖的 exclude_ids/唤醒信号。"""

from __future__ import annotations

import pytest

from qsight.core import blackboard, wake_bus
from qsight.core import wave_scheduler
from qsight.db.store import Store


@pytest.fixture(autouse=True)
def _clean_bus():
    wake_bus.clear_all()
    yield
    wake_bus.clear_all()


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "blackboard_sched.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store, title="sched"):
    task = await store.create_task(title=title, goal="test", scope=["http://target.test"])
    return task["id"]


async def test_claim_priority_and_exclude_ids(store):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "优先动作 A", priority=90)
    b = await blackboard.publish(store, tid, "低优动作 B", priority=20)
    c = await blackboard.publish(store, tid, "最高优动作 C", priority=95)

    # exclude_ids 只影响本次选择，不改变其它可领项/优先级。
    got = await blackboard.claim(store, tid, "w1", limit=1, exclude_ids=[a, c])
    assert [x["id"] for x in got] == [b]
    got = await blackboard.claim(store, tid, "w2", limit=1)
    assert [x["id"] for x in got] == [c]
    got = await blackboard.claim(store, tid, "w3", limit=1)
    assert [x["id"] for x in got] == [a]


async def test_requires_gate_then_fact_satisfies(store):
    tid = await _task(store)
    iid = await blackboard.publish(
        store, tid, "需要登录会话才能继续", priority=99, requires=["登录会话"])
    assert await blackboard.claim(store, tid, "w1", limit=1) == []
    await store.record_fact(tid, 0, "已拿到登录会话", "")
    got = await blackboard.claim(store, tid, "w2", limit=1)
    assert [x["id"] for x in got] == [iid]


async def test_touch_release_and_depth(store):
    tid = await _task(store)
    iid = await blackboard.publish(store, tid, "可领动作 D", priority=60)
    assert await blackboard.depth(store, tid) == 1

    got = await blackboard.claim(store, tid, "w1", limit=1)
    assert [x["id"] for x in got] == [iid]
    await blackboard.touch(store, tid, iid, worker="w9")
    node = await store.get_node(iid)
    assert node["state"] == "running"
    assert (node.get("payload") or {}).get("lease_owner") == "w9"
    assert await blackboard.depth(store, tid) == 0

    await blackboard.release(store, iid, state="open", reason="retry")
    node = await store.get_node(iid)
    assert node["state"] == "open"
    assert "lease_owner" not in (node.get("payload") or {})
    assert await blackboard.depth(store, tid) == 1
    got = await blackboard.claim(store, tid, "w2", limit=1)
    assert [x["id"] for x in got] == [iid]


async def test_publish_notifies_wake_bus(store):
    tid = await _task(store)
    wake_bus.clear(tid)
    assert wake_bus.generation(tid) == 0
    await blackboard.publish(store, tid, "新意图触发写回唤醒", priority=80)
    assert wake_bus.generation(tid) >= 1
    snap = wake_bus.snapshot(tid)
    assert snap["reason"] == "intent_published"
    assert snap["source"] == "blackboard"


async def test_endpoint_lock_blocks_same_target_and_release_unblocks(store):
    tid = await _task(store, title="endpoint")
    url = "http://target.test/api/item?id=1"
    a = await blackboard.publish(store, tid, f"GET {url}", priority=90)
    b = await blackboard.publish(store, tid, f"GET {url} 另一个意图", priority=80)

    got = await blackboard.claim(store, tid, "w1", limit=1)
    assert [x["id"] for x in got] == [a]
    assert (got[0]["payload"] or {}).get("_endpoint_lock")

    # 同一端点正被 a 占用 → 另一个 open 意图不能被 claim。
    assert await blackboard.claim(store, tid, "w2", limit=1) == []
    await wave_scheduler.release_all_for_intent(store, tid, a)
    got = await blackboard.claim(store, tid, "w3", limit=1)
    assert [x["id"] for x in got] == [b]
