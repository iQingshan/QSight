"""多目标调度基础：每主机限流 acquire 与 task.max_workers 生效。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from qsight.core.limiter import ProcessLimiter
from qsight.db.repos.tasks import TasksRepo
from qsight.graphs.task import effective_worker_count


def test_process_limiter_routes_url_and_host_to_same_window():
    lim = ProcessLimiter()
    lim.configure(per_sec=100, per_min=1000)
    assert lim._host_of("http://Example.COM:8080/a?b=1") == "example.com"
    assert lim._host_of("example.com:8080") == "example.com"
    assert lim._host_of("bash") == "bash"
    # Registry keys by host; URL and bare host resolve to the same limiter.
    assert lim.for_host("example.com") is lim.for_host(lim._host_of("http://example.com/x"))


def test_process_limiter_acquire_enforces_per_host_window(monkeypatch):
    lim = ProcessLimiter()
    lim.configure(per_sec=1, per_min=100)
    host = lim.for_host("rate.test")

    async def run():
        await lim.acquire("http://rate.test/one")
        await lim.acquire("http://rate.test/two")

    asyncio.run(run())
    assert host.waited >= 1
    # Different host has an independent window and does not wait.
    other = lim.for_host("other.test")
    asyncio.run(lim.acquire("http://other.test/one"))
    assert other.waited == 0


def test_effective_worker_count_uses_task_max_workers_then_fallback():
    class _Store:
        def __init__(self, row):
            self.row = row

        async def _fetchone(self, sql, params=()):
            return self.row

    async def run():
        settings = SimpleNamespace(worker_count=6)
        assert await effective_worker_count(_Store({"max_workers": 2}), "t", settings) == 2
        assert await effective_worker_count(_Store({"max_workers": 0}), "t", settings) == 6
        assert await effective_worker_count(_Store({"max_workers": 99}), "t", settings) == 16
        assert await effective_worker_count(_Store(None), "t", settings) == 6

    asyncio.run(run())


def test_refresh_task_tokens_uses_llm_records_total():
    class _Fake(TasksRepo):
        def __init__(self):
            self.updated = None

        async def _fetchone(self, sql, params=()):
            assert "llm_records" in sql
            return {"t": 1_136_791}

        async def _exec(self, sql, args=()):
            self.updated = (sql, args)

    fake = _Fake()
    total = asyncio.run(fake.refresh_task_tokens("t_demo"))
    assert total == 1_136_791
    assert "token_used=?" in fake.updated[0]
    assert fake.updated[1][0] == 1_136_791
