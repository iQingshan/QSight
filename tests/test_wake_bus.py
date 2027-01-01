"""进程内唤醒总线（core/wake_bus.py）与 runner 回调接线。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from qsight.core import wake_bus


@pytest.fixture(autouse=True)
def _clean_bus():
    wake_bus.clear_all()
    yield
    wake_bus.clear_all()


async def test_notify_wait_generation_and_since():
    assert await wake_bus.wait("t_wait", timeout=0.01, since=0) == 0
    assert wake_bus.generation("t_wait") == 0
    gen = wake_bus.notify("t_wait", "intent_published", source="blackboard")
    assert gen == 1
    assert wake_bus.generation("t_wait") == 1
    # since=0 看到已有唤醒立即返回，不消费 generation。
    assert await wake_bus.wait("t_wait", timeout=0.1, since=0) == 1
    assert await wake_bus.wait("t_wait", timeout=0.01, since=gen) == 0

    waiter = asyncio.create_task(wake_bus.wait("t_wait", timeout=1.0, since=gen))
    await asyncio.sleep(0)
    assert wake_bus.notify("t_wait", "worker_write", source="worker") == 2
    assert await waiter == 2


async def test_wait_times_out_without_notify():
    assert await wake_bus.wait("t_timeout", timeout=0.02, since=0) == 0


async def test_snapshot_and_clear():
    wake_bus.notify("t_snap", "fact_added", source="worker")
    snap = wake_bus.snapshot("t_snap")
    assert snap["generation"] == 1
    assert snap["reason"] == "fact_added"
    assert snap["source"] == "worker"
    assert snap["history"][-1][1] == "fact_added"
    wake_bus.clear("t_snap")
    assert wake_bus.generation("t_snap") == 0
    assert wake_bus.tracked_tasks() == []


async def test_bounded_tasks_evicts_oldest(monkeypatch):
    monkeypatch.setattr(wake_bus, "MAX_TASKS", 3)
    for i in range(5):
        wake_bus.notify(f"t_{i}", "x")
    tracked = wake_bus.tracked_tasks()
    assert len(tracked) <= 3
    # 最近的（最后 notify 的）必须保留；最老的被淘汰。
    assert "t_4" in tracked
    assert "t_0" not in tracked


def test_notify_outside_loop_is_noop():
    assert wake_bus.notify("t_no_loop", "x") == 0
    assert wake_bus.generation("t_no_loop") == 0


async def test_enabled_flag():
    assert wake_bus.enabled(SimpleNamespace(wake_bus_enabled=True)) is True
    assert wake_bus.enabled(SimpleNamespace(wake_bus_enabled=False)) is False
    assert wake_bus.enabled(SimpleNamespace()) is True


def test_runner_wake_callback_gates_and_notifies(monkeypatch):
    from qsight.engine import runner as runner_mod

    calls = []
    monkeypatch.setattr(
        runner_mod.wake_bus, "notify",
        lambda task_id, reason="", source="": calls.append((task_id, reason, source)) or 1)
    assert runner_mod._task_wake(SimpleNamespace(wake_bus_enabled=False), "t_r") is None
    cb = runner_mod._task_wake(SimpleNamespace(wake_bus_enabled=True), "t_r")
    assert callable(cb)
    cb("fact_added")
    assert calls == [("t_r", "fact_added", "worker")]
