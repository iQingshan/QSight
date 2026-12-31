"""可热更新并发闸门与 Manager._guarded 集成测试。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from qsight.engine.active_tasks import ActiveTaskLimiter
from qsight.engine.manager import Manager


async def _until(predicate, *, timeout: float = 1.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise AssertionError("condition not reached before timeout")
        await asyncio.sleep(0.001)


async def test_limit_two_never_exceeds_and_counts_release():
    limiter = ActiveTaskLimiter(2)
    active = 0
    peak = 0

    async def job():
        nonlocal active, peak
        await limiter.acquire()
        try:
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
        finally:
            await limiter.release()

    await asyncio.gather(*(job() for _ in range(6)))
    assert peak == 2
    assert limiter.snapshot() == {"limit": 2, "active": 0, "waiting": 0}


async def test_zero_is_unlimited_but_still_tracks_active():
    limiter = ActiveTaskLimiter(0)
    started = 0
    gate = asyncio.Event()
    peak = 0

    async def job():
        nonlocal started, peak
        await limiter.acquire()
        try:
            started += 1
            peak = max(peak, limiter.active)
            if started == 4:
                gate.set()
            await gate.wait()
        finally:
            await limiter.release()

    tasks = [asyncio.create_task(job()) for _ in range(4)]
    await asyncio.wait_for(gate.wait(), 1)
    # 4 个任务都曾在跑（peak=4）；gate 打开后它们可能已开始释放，不能断言此刻仍全在跑。
    assert peak == 4 and 0 < limiter.active <= 4
    await asyncio.gather(*tasks)
    assert limiter.active == 0


async def test_increase_wakes_waiters_and_admits_up_to_new_limit():
    limiter = ActiveTaskLimiter(2)
    await limiter.acquire()
    await limiter.acquire()
    third = asyncio.create_task(limiter.acquire())
    await _until(lambda: limiter.waiting == 1)
    assert not third.done()

    await limiter.set_limit(4)
    await asyncio.wait_for(third, 1)
    assert limiter.active == 3 and limiter.waiting == 0
    await limiter.acquire()
    assert limiter.active == 4
    for _ in range(4):
        await limiter.release()
    assert limiter.active == 0


async def test_decrease_does_not_preempt_and_only_admits_below_limit():
    limiter = ActiveTaskLimiter(2)
    await limiter.acquire()
    await limiter.acquire()
    await limiter.set_limit(1)
    waiter = asyncio.create_task(limiter.acquire())
    await _until(lambda: limiter.waiting == 1)

    # 仍有两个活跃任务 → active(2)>=1，等待者不能进入；第一个释放后 active=1 仍满。
    await limiter.release()
    await asyncio.sleep(0.01)
    assert not waiter.done() and limiter.active == 1
    # 第二个也释放，active=0 < 1，才放行一个。
    await limiter.release()
    await asyncio.wait_for(waiter, 1)
    assert limiter.active == 1
    await limiter.release()
    assert limiter.active == 0


async def test_zero_to_positive_stops_admissions_until_below_new_limit():
    limiter = ActiveTaskLimiter(0)
    for _ in range(3):
        await limiter.acquire()
    await limiter.set_limit(2)
    waiter = asyncio.create_task(limiter.acquire())
    await _until(lambda: limiter.waiting == 1)

    # 3 个在跑，上限 2：必须等 active 降到 <2 才放行。
    await limiter.release()          # active 2
    await asyncio.sleep(0.01)
    assert not waiter.done()
    await limiter.release()          # active 1 < 2 → 放行 waiter, active 2
    await asyncio.wait_for(waiter, 1)
    assert limiter.active == 2
    await limiter.release()
    await limiter.release()
    assert limiter.active == 0


async def test_positive_to_zero_releases_all_waiters():
    limiter = ActiveTaskLimiter(1)
    await limiter.acquire()
    waiters = [asyncio.create_task(limiter.acquire()) for _ in range(3)]
    await _until(lambda: limiter.waiting == 3)
    await limiter.set_limit(0)
    await asyncio.wait_for(asyncio.gather(*waiters), 1)
    assert limiter.active == 4
    for _ in range(4):
        await limiter.release()
    assert limiter.active == 0


async def test_cancelled_waiter_does_not_consume_slot():
    limiter = ActiveTaskLimiter(1)
    await limiter.acquire()
    waiter = asyncio.create_task(limiter.acquire())
    await _until(lambda: limiter.waiting == 1)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    assert limiter.active == 1 and limiter.waiting == 0
    await limiter.release()
    # 取消后仍可正常获取/释放，没有幽灵名额。
    await limiter.acquire()
    assert limiter.active == 1
    await limiter.release()
    assert limiter.active == 0


async def test_manager_guarded_releases_on_exception():
    settings = SimpleNamespace(max_active_tasks=1)
    mgr = Manager(store=SimpleNamespace(), settings=settings, bus=SimpleNamespace())
    assert mgr._active_limit == 1
    assert mgr._active_limiter.limit == 1

    async def boom():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        await mgr._guarded(boom())
    assert mgr._active_limiter.active == 0
    # 名额已释放，下一个任务可进入。
    ran = asyncio.Event()

    async def ok():
        ran.set()

    await mgr._guarded(ok())
    assert ran.is_set() and mgr._active_limiter.active == 0


async def test_manager_apply_runtime_settings_wakes_queued_task():
    settings = SimpleNamespace(max_active_tasks=2)
    mgr = Manager(store=SimpleNamespace(), settings=settings, bus=SimpleNamespace())
    started = 0
    gate = asyncio.Event()

    async def job():
        nonlocal started
        started += 1
        await gate.wait()

    first = [asyncio.create_task(mgr._guarded(job())) for _ in range(3)]
    await _until(lambda: started == 2)
    assert started == 2

    # 直接调用钩子时，applied 中的新值也应驱动闸门并同步 settings（PUT 路由同样会先 setattr）。
    await mgr.apply_runtime_settings({"max_active_tasks": 4})
    await _until(lambda: started == 3)
    assert mgr._active_limiter.limit == 4
    assert mgr._active_limit == 4
    assert settings.max_active_tasks == 4
    gate.set()
    await asyncio.gather(*first)
    assert mgr._active_limiter.active == 0


async def test_manager_set_limit_normalizes_and_syncs_settings():
    settings = SimpleNamespace(max_active_tasks=5)
    mgr = Manager(store=SimpleNamespace(), settings=settings, bus=SimpleNamespace())
    assert await mgr.set_max_active_tasks(3) == 3
    assert settings.max_active_tasks == 3
    assert mgr._active_limiter.limit == 3
    assert await mgr.set_max_active_tasks(-9) == 0
    assert settings.max_active_tasks == 0
    assert mgr._active_limiter.limit == 0


def test_legacy_active_sem_fallback_still_works():
    """旧测试通过 object.__new__ 注入 _active_sem；新 Manager 仍保留该 fallback。"""

    async def run():
        mgr = object.__new__(Manager)
        mgr._active_sem = asyncio.Semaphore(2)
        state = {"active": 0, "peak": 0}

        async def job():
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
            await asyncio.sleep(0.01)
            state["active"] -= 1

        await asyncio.gather(*(mgr._guarded(job()) for _ in range(6)))
        return state["peak"]

    assert asyncio.run(run()) == 2
