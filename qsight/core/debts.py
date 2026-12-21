"""库内欠账的**同步视图**（docs/168 两段式闸门的第二段）。

问题：闸门（`guards.pre_gate`）是同步函数，不能 `await`，所以它只能看 `task_memo`；
而"库里还有 200 条已发现但没测过的资产、5 条没用上的凭据"这些事实全在 SQLite 里，
闸门一无所知 —— 于是模型在 404 墙前面反复撞，而真正该打的入口它根本没看见。

这里用一个「异步刷新 → 同步缓存」的桥接把这件事补上：
* `untested_tips(ctx)` 同步返回上一次刷新的结果（可能滞后一个 TTL）；
* 缓存过期时排一个后台任务刷新，同一任务 20 秒内不重复排。

为什么单独成模块：`core/hints.py` 的自我约束是「纯函数、零 IO，容易测」，
加上行数护栏（见 `tests/test_structure.py`）。IO 放这里，hints 只留一行接线。
"""

from __future__ import annotations

import contextlib
import time
from typing import Any

#: 缓存有效期（秒）：资产清单变化不快，120 秒够用
UNTESTED_TTL = 120.0
#: 同一任务两次刷新的最小间隔（秒）：防止每个工具调用都排一次库查询
UNTESTED_RETRY = 20.0

_CACHE: dict[str, tuple[float, list[str]]] = {}
_TRIED: dict[str, float] = {}


async def _refresh(store: Any, task_id: str, limit: int = 3) -> None:
    rows = await store.untested_assets(task_id, limit=limit) or []
    tips = [str((r or {}).get("value") or "")[:70] for r in rows]
    _CACHE[task_id] = (time.time(), [t for t in tips if t][:limit])


def untested_tips(ctx: Any, limit: int = 3) -> list[str]:
    """当前任务**库里**还没被任何意图锚定的可打资产（同步读缓存）。"""
    tid = str(getattr(ctx, "task_id", "") or "")
    if not tid:
        return []
    now = time.time()
    hit = _CACHE.get(tid)
    fresh = bool(hit) and (now - hit[0]) < UNTESTED_TTL
    store = getattr(ctx, "store", None)
    if not fresh and store is not None and (now - _TRIED.get(tid, 0.0)) > UNTESTED_RETRY:
        _TRIED[tid] = now
        with contextlib.suppress(Exception):
            from qsight.core.perception import _spawn

            _spawn(_refresh(store, tid, limit))
    return list(hit[1]) if hit else []
