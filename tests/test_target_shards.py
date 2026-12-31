"""多目标 target shard 规划与进程级活跃任务闸门测试。"""

from __future__ import annotations

import asyncio
import json

from qsight.core import target_shards as shards
from qsight.engine.manager import Manager


def test_plan_groups_urls_by_host_and_keeps_special_targets():
    scope = [
        "http://a.test:8080/x",
        "https://A.TEST/y",
        "http://b.test/",
        "10.0.0.0/24",
        "*.c.test",
        "10.0.0.5",
    ]
    plan = shards.plan_target_shards(scope)
    assert [p["key"] for p in plan] == [
        "a.test", "b.test", "10.0.0.0/24", "*.c.test", "10.0.0.5"]
    assert plan[0]["index"] == 1 and plan[0]["scope"] == [
        "http://a.test:8080/x", "https://A.TEST/y"]


def test_create_shard_tasks_one_task_per_host(monkeypatch):
    calls: list[tuple[str, str]] = []

    async def fake_link(store, a, b, note=""):
        calls.append((a, b))
        return {"ok": True}

    monkeypatch.setattr("qsight.core.task_relations.link_task_relation", fake_link)

    class _Mgr:
        def __init__(self):
            self.store = object()
            self.created = []

        async def create_task(self, **kw):
            tid = f"t{len(self.created) + 1}"
            self.created.append((tid, kw))
            return {"id": tid, "title": kw["title"], "scope": kw["scope"]}

    mgr = _Mgr()
    res = asyncio.run(shards.create_shard_tasks(
        mgr, title="多目标评估", goal="逐目标评估",
        scope=["http://a.test/", "http://b.test/"]))
    assert res["ok"] and res["sharded"] and res["count"] == 2
    assert len(mgr.created) == 2
    assert calls == [("t1", "t2")]
    for tid, kw in mgr.created:
        assert len(kw["scope"]) == 1
        assert "[目标分片" in kw["goal"]
        assert "shard" in kw["title"]
    # Each shard scope is disjoint and only contains its own host.
    assert [kw["scope"][0] for _, kw in mgr.created] == [
        "http://a.test/", "http://b.test/"]


def test_create_shard_tasks_single_target_stays_single(monkeypatch):
    async def fake_link(*a, **kw):  # pragma: no cover
        raise AssertionError("single shard must not link")

    monkeypatch.setattr("qsight.core.task_relations.link_task_relation", fake_link)

    class _Mgr:
        store = object()

        async def create_task(self, **kw):
            return {"id": "t1", "title": kw["title"], "scope": kw["scope"]}

    res = asyncio.run(shards.create_shard_tasks(
        _Mgr(), title="t", goal="g", scope=["http://only.test/"]))
    assert res["ok"] and not res["sharded"] and res["count"] == 1


def test_manager_guarded_enforces_active_task_limit():
    async def run():
        mgr = object.__new__(Manager)
        mgr._active_sem = asyncio.Semaphore(2)
        active = 0
        peak = 0

        async def job():
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.05)
            active -= 1

        await asyncio.gather(*(mgr._guarded(job()) for _ in range(6)))
        return peak

    assert asyncio.run(run()) <= 2


def test_target_concurrency_gate_caps_each_host_independently():
    async def run():
        gate = shards.TargetConcurrencyGate(2)
        assert gate.semaphore_for("") is gate.semaphore_for("__unknown__")
        active = {"a.test": 0, "b.test": 0}
        peak = {"a.test": 0, "b.test": 0}

        async def job(host):
            sem = gate.semaphore_for(host)
            async with sem:
                active[host] += 1
                peak[host] = max(peak[host], active[host])
                await asyncio.sleep(0.04)
                active[host] -= 1

        await asyncio.gather(*(job("a.test") for _ in range(6)),
                             *(job("b.test") for _ in range(3)))
        return peak

    peak = asyncio.run(run())
    assert peak["a.test"] <= 2 and peak["b.test"] <= 2
    assert shards.TargetConcurrencyGate(0).semaphore_for("a.test") is None


def test_intent_host_from_asset_url_text_and_single_scope():
    class _Store:
        def __init__(self, scope):
            self.scope = json.dumps(scope)

        async def _fetchall(self, sql, params=()):
            return [{"url": "http://a.test/login", "value": "http://a.test/login"}]

        async def _fetchone(self, sql, params=()):
            return {"scope": self.scope}

    async def run():
        store = _Store(["http://only.test/"])
        # Asset id resolves to the asset URL host.
        h1 = await shards.intent_host(store, "t", {"summary": "GET /login",
                                                   "asset_ids": [1]}, {})
        # Explicit URL in the intent text wins.
        h2 = await shards.intent_host(store, "t", {"summary": "GET http://b.test/x"}, {})
        # No URL/assets -> single-host task scope fallback.
        h3 = await shards.intent_host(store, "t", {"summary": "relative path"}, {})
        # Multi-host task scope without other evidence -> unknown.
        multi = _Store(["http://a.test/", "http://b.test/"])
        h4 = await shards.intent_host(multi, "t", {"summary": "relative path"}, {})
        return h1, h2, h3, h4

    assert asyncio.run(run()) == ("a.test", "b.test", "only.test", "")


def test_intent_endpoint_extracts_target_method_and_identity():
    assert shards.intent_endpoint(
        {"summary": "GET /login 登录页，记录表单"}, {}) == ("/login", "GET", "anon")
    assert shards.intent_endpoint(
        {"summary": "POST http://a.test/x?y=1 提交"}, {"credential_id": 7}) == (
        "http://a.test/x?y=1", "POST", "7")
    assert shards.intent_endpoint(
        {"summary": "看看响应", "payload": {"url": "/api/users"}},
        {"method": "post"}) == ("/api/users", "POST", "anon")
    assert shards.intent_endpoint({"summary": "没有任何目标"}, {}) == ("", "", "")
