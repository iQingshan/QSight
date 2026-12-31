"""进程级任务并发闸门（可热更新上限）。

旧实现把 ``max_active_tasks`` 在 ``Manager.__init__`` 里固化成一个
``asyncio.Semaphore``，之后通过设置页热改不会生效。Semaphore 不能安全缩容：
换新对象会让正在运行的任务不计入新配额，直接 ``setattr`` 旧对象又无法突破
创建时的上限。

这里用 ``Condition`` + 显式 active 计数：

* **无论上限是否为 0 都计数**，所以 0→N 时能立即知道当前有多少在跑；
* 上限为 0 表示不限制，acquire 直接放行；
* 调大/调小/从 0 恢复都只需改 ``limit`` 并唤醒等待者；
* 调小不抢占运行中的任务，只停止新准入，直到 ``active < limit``；
* 等待中被取消不会占用名额，协程异常由调用方在 finally 释放。

不保证严格 FIFO（等待者被唤醒后重新竞争），但不会超发、不会泄漏名额。
"""

from __future__ import annotations

import asyncio


class ActiveTaskLimiter:
    """可动态改上限的异步闩；``0`` 表示不限制。"""

    def __init__(self, limit: int = 0) -> None:
        self._limit = self._normalize(limit)
        self._active = 0
        self._waiting = 0
        self._cond = asyncio.Condition()

    @staticmethod
    def _normalize(limit: int) -> int:
        try:
            return max(0, int(limit or 0))
        except (TypeError, ValueError):
            return 0

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def active(self) -> int:
        return self._active

    @property
    def waiting(self) -> int:
        return self._waiting

    def snapshot(self) -> dict[str, int]:
        """给观测/调试用的同步快照（不保证跨 await 原子，但单 loop 下足够）。"""
        return {"limit": self._limit, "active": self._active, "waiting": self._waiting}

    async def acquire(self) -> None:
        async with self._cond:
            self._waiting += 1
            try:
                while self._limit > 0 and self._active >= self._limit:
                    await self._cond.wait()
                self._active += 1
            finally:
                self._waiting -= 1

    async def release(self) -> None:
        async with self._cond:
            if self._active <= 0:
                raise RuntimeError("ActiveTaskLimiter.release() without matching acquire()")
            self._active -= 1
            self._cond.notify_all()

    async def set_limit(self, limit: int) -> None:
        async with self._cond:
            self._limit = self._normalize(limit)
            # 调大 / 0 会放行等待者；调小后等待者重新检查也会正确继续等待。
            self._cond.notify_all()


__all__ = ["ActiveTaskLimiter"]
