"""pull-drain 原型：黑板续领、排除 plan、上限/停机/异常退出 + wake 路径 + work 接线。"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.config import Settings
from qsight.core import blackboard, wake_bus
from qsight.core.tools import ToolContext
from qsight.db.store import Store
from qsight.graphs.task import (
    _fanout_sends,
    _pull_drain_extra,
    build_task_graph,
)


@pytest.fixture(autouse=True)
def _clean_bus():
    wake_bus.clear_all()
    yield
    wake_bus.clear_all()


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "pull_drain.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store, title="drain"):
    task = await store.create_task(title=title, goal="test", scope=["http://target.test"])
    return task["id"]


def _settings(**over):
    base = {
        "pull_drain_max": 2, "wake_bus_enabled": False, "wake_debounce_ms": 0,
        "worker_count": 4,
    }
    base.update(over)
    return SimpleNamespace(**base)


def _result(iid):
    return {
        "terminal_reason": "done",
        "results": [{
            "intent_id": int(iid), "terminal": "done", "steps": 1,
            "facts": 1, "assets": 0, "findings": 0, "self_eval": {},
        }],
    }


def _rule(store, calls, *, fail_id=0):
    async def run_one(payload):
        iid = int((payload.get("intent") or {}).get("id") or 0)
        calls.append(iid)
        if fail_id and iid == fail_id:
            raise RuntimeError("boom")
        await store.set_intent_state(iid, "done", "fake")
        return _result(iid)

    return run_one


async def test_drain_claims_extra_and_excludes_plan(store):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "动作 A", priority=100)
    b = await blackboard.publish(store, tid, "动作 B", priority=90)
    c = await blackboard.publish(store, tid, "动作 C", priority=80)
    d = await blackboard.publish(store, tid, "动作 D", priority=70)
    calls = []
    out = await _pull_drain_extra(
        store, tid, _settings(),
        payload={"intent": {"id": a}, "payload": {}, "plan_ids": [a]},
        first_result=_result(a), run_one=_rule(store, calls))
    assert calls == [b, c]
    assert [r["intent_id"] for r in out["results"]] == [a, b, c]
    # plan 中尚未 start 的 A 不被 drain 重复领取；上限之外 D 留给后续。
    assert (await store.get_node(a))["state"] == "open"
    assert (await store.get_node(d))["state"] == "open"


async def test_drain_max_zero_disables_extra(store):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "动作 A", priority=100)
    b = await blackboard.publish(store, tid, "动作 B", priority=90)
    calls = []
    out = await _pull_drain_extra(
        store, tid, _settings(pull_drain_max=0),
        payload={"intent": {"id": a}, "payload": {}, "plan_ids": [a]},
        first_result=_result(a), run_one=_rule(store, calls))
    assert calls == []
    assert [r["intent_id"] for r in out["results"]] == [a]
    assert (await store.get_node(b))["state"] == "open"


async def test_drain_stops_when_task_inactive(store):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "动作 A", priority=100)
    b = await blackboard.publish(store, tid, "动作 B", priority=90)
    await store._exec("UPDATE tasks SET status='stopped' WHERE id=?", (tid,))
    calls = []
    out = await _pull_drain_extra(
        store, tid, _settings(),
        payload={"intent": {"id": a}, "payload": {}, "plan_ids": [a]},
        first_result=_result(a), run_one=_rule(store, calls))
    assert calls == []
    assert [r["intent_id"] for r in out["results"]] == [a]


async def test_drain_no_work(store):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "动作 A", priority=100)
    calls = []
    out = await _pull_drain_extra(
        store, tid, _settings(),
        payload={"intent": {"id": a}, "payload": {}, "plan_ids": [a]},
        first_result=_result(a), run_one=_rule(store, calls))
    assert calls == []
    assert [r["intent_id"] for r in out["results"]] == [a]


async def test_drain_exception_releases_claim_and_keeps_first(store):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "动作 A", priority=100)
    b = await blackboard.publish(store, tid, "动作 B", priority=90)
    calls = []
    out = await _pull_drain_extra(
        store, tid, _settings(),
        payload={"intent": {"id": a}, "payload": {}, "plan_ids": [a]},
        first_result=_result(a), run_one=_rule(store, calls, fail_id=b))
    assert calls == [b]
    assert [r["intent_id"] for r in out["results"]] == [a]
    assert (await store.get_node(b))["state"] == "open"


async def test_drain_waits_for_wake_and_claims_new_work(store, monkeypatch):
    tid = await _task(store)
    a = await blackboard.publish(store, tid, "动作 A", priority=100)
    b = await blackboard.publish(store, tid, "运行中的兄弟 B", priority=90)
    await store.set_intent_state(b, "running")
    calls = []
    waits = []

    async def fake_wait(task_id, *, timeout=None, since=None):
        waits.append((task_id, timeout))
        await blackboard.publish(store, tid, "唤醒后新意图 C", priority=75)
        return wake_bus.generation(tid) or 1

    monkeypatch.setattr(wake_bus, "wait", fake_wait)
    out = await _pull_drain_extra(
        store, tid, _settings(wake_bus_enabled=True, wake_debounce_ms=50),
        payload={"intent": {"id": a}, "payload": {}, "plan_ids": [a]},
        first_result=_result(a), run_one=_rule(store, calls))
    assert waits and waits[0][0] == tid and waits[0][1] <= 0.25
    # 无实时无活 → 短等；被写回唤醒后领到新意图 C。
    assert calls == [int(out["results"][1]["intent_id"])]
    assert len(out["results"]) == 2


def test_fanout_sends_include_plan_ids_and_payload():
    sends = _fanout_sends([
        {"id": 1, "summary": "a", "payload": {"x": 1}},
        {"id": 2, "summary": "b", "payload": {}},
    ])
    assert len(sends) == 2
    for send in sends:
        assert send.node == "work"
        assert send.arg["plan_ids"] == [1, 2]
    assert sends[0].arg["payload"] == {"x": 1}
    assert sends[0].arg["intent"]["summary"] == "a"


async def test_work_node_drains_and_aggregates(store, monkeypatch):
    monkeypatch.setenv("QS_SINGLE_CAMPAIGN_LOOP", "1")
    tid = await _task(store, title="work-node")
    a = await blackboard.publish(store, tid, "节点 A", priority=100)
    b = await blackboard.publish(store, tid, "节点 B", priority=90)
    c = await blackboard.publish(store, tid, "节点 C", priority=80)

    settings = Settings(_env_file=None)
    settings.pull_drain_enabled = True
    settings.pull_drain_max = 2
    settings.worker_count = 4
    settings.max_inflight_per_host = 0
    settings.wake_bus_enabled = False
    settings.wake_debounce_ms = 0
    ctx = ToolContext(store=store, task_id=tid, settings=settings)

    calls = []

    class FakeSub:
        async def ainvoke(self, payload):
            iid = int((payload.get("intent") or {}).get("id") or 0)
            calls.append(iid)
            await store.set_intent_state(iid, "done", "fake")
            return _result(iid)

    def factory(iid):
        return FakeSub()

    graph = build_task_graph(
        store=store, settings=settings, model=None, ctx=ctx,
        worker_factory=factory, task_id=tid, goal="test", scope="http://target.test")
    work = graph.nodes["work"].bound.afunc
    out = await work({
        "intent": {"id": a, "summary": "节点 A", "payload": {}},
        "payload": {}, "plan_ids": [a],
    })
    assert calls == [a, b, c]
    assert [r["intent_id"] for r in out["results"]] == [a, b, c]


async def test_work_node_flag_off_keeps_old_single_intent(store, monkeypatch):
    monkeypatch.setenv("QS_SINGLE_CAMPAIGN_LOOP", "1")
    tid = await _task(store, title="work-node-off")
    a = await blackboard.publish(store, tid, "关闭 A", priority=100)
    b = await blackboard.publish(store, tid, "关闭 B", priority=90)

    settings = Settings(_env_file=None)
    settings.pull_drain_enabled = False
    settings.pull_drain_max = 2
    settings.worker_count = 4
    settings.max_inflight_per_host = 0
    settings.wake_bus_enabled = False
    settings.wake_debounce_ms = 0
    ctx = ToolContext(store=store, task_id=tid, settings=settings)
    calls = []

    class FakeSub:
        async def ainvoke(self, payload):
            iid = int((payload.get("intent") or {}).get("id") or 0)
            calls.append(iid)
            await store.set_intent_state(iid, "done", "fake")
            return _result(iid)

    graph = build_task_graph(
        store=store, settings=settings, model=None, ctx=ctx,
        worker_factory=lambda iid: FakeSub(), task_id=tid, goal="test",
        scope="http://target.test")
    work = graph.nodes["work"].bound.afunc
    out = await work({
        "intent": {"id": a, "summary": "关闭 A", "payload": {}},
        "payload": {}, "plan_ids": [a],
    })
    assert calls == [a]
    assert [r["intent_id"] for r in out["results"]] == [a]
    assert (await store.get_node(b))["state"] == "open"
