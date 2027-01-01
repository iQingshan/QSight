"""进程内写回唤醒总线（docs/365 事件驱动最小层）。

设计边界
--------
* **只是提示，不是事实源**：任务/意图状态仍以 DB 为准；总线丢了事件不会丢工作。
* **按 event loop 隔离**：每个 ``task_id`` 在每个运行中的 loop 里有一份
  generation + ``asyncio.Event``；测试/多 loop 互不污染。
* ``notify`` 同步、非阻塞、不 await；可在 ``blackboard.publish`` 等热路径调用。
* 有界：每 loop 最多跟踪 ``MAX_TASKS`` 个任务，超限按最久未更新淘汰；
  任务结束由 runner/finalize 调 ``clear``。
* 跨进程/重启不持久化：DB 轮询/现有图循环仍是兜底；本总线只让**同进程**
  的 worker 能在当前意图完成后立刻看到“又有活/又有写回”。
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import weakref
from dataclasses import dataclass, field
from typing import Any

#: 每 event loop 最多跟踪多少任务（防止长进程里任务不断创建造成泄漏）。
MAX_TASKS = 512
#: 每任务保留最近多少条唤醒原因（只用于观测/诊断）。
MAX_HISTORY = 8

#: loop -> {task_id: _Entry}。WeakKeyDictionary 让测试里 asyncio.run 产生的
#: 临时 loop 被回收时自动释放条目。
_BUS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, _Entry]]" = (
    weakref.WeakKeyDictionary()
)


@dataclass
class _Entry:
    task_id: str
    generation: int = 0
    event: asyncio.Event = field(default_factory=asyncio.Event)
    reason: str = ""
    source: str = ""
    updated_at: float = 0.0
    history: list[tuple[float, str, str]] = field(default_factory=list)


def enabled(settings: Any) -> bool:
    """是否启用唤醒总线；缺省视为启用（与 config 默认值一致）。"""
    return bool(getattr(settings, "wake_bus_enabled", True))


def _loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def _entries(loop: asyncio.AbstractEventLoop) -> dict[str, _Entry]:
    entries = _BUS.get(loop)
    if entries is None:
        entries = {}
        _BUS[loop] = entries
    return entries


def _prune(entries: dict[str, _Entry]) -> None:
    while len(entries) > max(1, int(MAX_TASKS)):
        # dict 保持插入顺序；notify 更新已有任务时会移到末尾，因此队首即最久未更新。
        entries.pop(next(iter(entries)), None)


def _entry(task_id: str, *, create: bool = True) -> _Entry | None:
    loop = _loop()
    if loop is None:
        return None
    entries = _entries(loop)
    tid = str(task_id or "").strip()
    if not tid:
        return None
    entry = entries.get(tid)
    if entry is None and create:
        entry = _Entry(task_id=tid)
        entries[tid] = entry
    return entry


def notify(task_id: Any, reason: str = "", *, source: str = "") -> int:
    """产生一次唤醒；返回新的 generation（无运行中 loop 时返回 0）。

    同步且不做 IO/不 await：允许从任意写回点调用。重复 notify 会递增
    generation 并 set event，正在 ``wait`` 的调用者会被唤醒。
    """
    tid = str(task_id or "").strip()
    if not tid:
        return 0
    loop = _loop()
    if loop is None:
        return 0
    entries = _entries(loop)
    entry = entries.pop(tid, None)
    if entry is None:
        entry = _Entry(task_id=tid)
    entry.generation += 1
    entry.reason = str(reason or "")[:160]
    entry.source = str(source or "")[:80]
    entry.updated_at = time.time()
    entry.history.append((entry.updated_at, entry.reason, entry.source))
    if len(entry.history) > max(1, int(MAX_HISTORY)):
        del entry.history[: -max(1, int(MAX_HISTORY))]
    entry.event.set()
    entries[tid] = entry  # 重新插入到队尾，表示最近更新
    _prune(entries)
    return entry.generation


def generation(task_id: Any) -> int:
    """当前 generation；没有记录时为 0。"""
    entry = _entry(task_id, create=False)
    return int(entry.generation) if entry is not None else 0


def snapshot(task_id: Any) -> dict[str, Any]:
    """只读观测快照（诊断/测试用）。"""
    entry = _entry(task_id, create=False)
    if entry is None:
        return {"task_id": str(task_id or ""), "generation": 0, "reason": "",
                "source": "", "updated_at": 0.0, "history": []}
    return {
        "task_id": entry.task_id,
        "generation": entry.generation,
        "reason": entry.reason,
        "source": entry.source,
        "updated_at": entry.updated_at,
        "history": list(entry.history),
    }


async def wait(task_id: Any, *, timeout: float | None = None,
               since: int | None = None) -> int:
    """等待一次**新于** ``since`` 的唤醒。

    * ``since=None``：以当前 generation 为基准，等下一次 notify；
    * ``since=0``：若已有任意唤醒则立即返回；
    * 超时返回 0；被唤醒返回新的 generation（> since）。

    不消费 generation（多个等待者都能看到同一次唤醒）；需要“从此刻开始”
    的调用者用 ``since=generation(task_id)`` 取基准。
    """
    entry = _entry(task_id, create=True)
    if entry is None:
        return 0
    start = int(entry.generation if since is None else since)
    if entry.generation > start:
        return entry.generation
    # 在检查与 clear 之间可能刚好有 notify；clear 后再检查一次避免丢唤醒。
    entry.event.clear()
    if entry.generation > start:
        return entry.generation
    try:
        if timeout is None:
            await entry.event.wait()
        else:
            await asyncio.wait_for(entry.event.wait(), timeout=max(0.0, float(timeout)))
    except (asyncio.TimeoutError, TimeoutError):
        return 0
    return entry.generation if entry.generation > start else 0


def clear(task_id: Any) -> None:
    """任务结束/暂停时清理该任务在当前 loop 的总线条目（幂等）。"""
    tid = str(task_id or "").strip()
    loop = _loop()
    if not tid or loop is None:
        return
    entries = _BUS.get(loop)
    if entries is not None:
        entries.pop(tid, None)


def clear_all() -> None:
    """清理所有 loop 的条目（测试/进程关闭用）。"""
    for loop in list(_BUS.keys()):
        with contextlib.suppress(Exception):
            entries = _BUS.get(loop)
            if entries is not None:
                entries.clear()


def tracked_tasks() -> list[str]:
    """当前 loop 正在跟踪的 task_id（测试/观测用）。"""
    loop = _loop()
    if loop is None:
        return []
    entries = _BUS.get(loop)
    return list(entries) if entries else []


__all__ = [
    "MAX_TASKS",
    "MAX_HISTORY",
    "enabled",
    "notify",
    "generation",
    "snapshot",
    "wait",
    "clear",
    "clear_all",
    "tracked_tasks",
]
