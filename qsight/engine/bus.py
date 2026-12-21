"""进程内事件总线：activity 写入 -> 所有订阅的 SSE 连接。

单进程足够；多进程部署时改为 PG LISTEN/NOTIFY 扇出（docs/10 §4），接口不变。
"""

from __future__ import annotations

import asyncio
import contextlib
from collections import defaultdict
from typing import AsyncIterator


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, set[asyncio.Queue]] = defaultdict(set)

    async def publish(self, event: dict) -> None:
        task_id = str(event.get("task_id", ""))
        for q in list(self._subs.get(task_id, ())):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(event)
        for q in list(self._subs.get("*", ())):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(event)

    @contextlib.asynccontextmanager
    async def subscribe(self, task_id: str, *, maxsize: int = 256) -> AsyncIterator[asyncio.Queue]:
        q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self._subs[task_id].add(q)
        try:
            yield q
        finally:
            self._subs[task_id].discard(q)
            if not self._subs[task_id]:
                self._subs.pop(task_id, None)

    def subscriber_count(self, task_id: str = "*") -> int:
        return len(self._subs.get(task_id, ()))
