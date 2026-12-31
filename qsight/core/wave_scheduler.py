"""Wave + endpoint lock + PUCT-lite scheduling helpers."""

from __future__ import annotations

import contextlib
import math
import time
from typing import Any


async def _exec(store: Any, sql: str, args: tuple = ()) -> None:
    """Use the already-held write connection when called inside claim lock;
    otherwise acquire the normal store write lock."""
    if getattr(store._write_lock, "inside", False):
        await store.db.execute(sql, args)
        await store.db.commit()
    else:
        await store._exec(sql, args)


def endpoint_lock_key(target: str, method: str = "", identity: str = "",
                      obj: str = "") -> str:
    return "|".join([str(target or "")[:180].lower(), str(method or "GET").upper(),
                     str(identity or "anon")[:60], str(obj or "")[:60]])


def puct_score(prior: float, parent_visits: int, visits: int,
               reward: float = 0.0, cost: float = 1.0, c: float = 1.4) -> float:
    """PUCT-lite: exploit evidence reward + explore uncertain branches."""
    n = max(0, int(visits)); p = max(0, int(parent_visits))
    explore = c * float(prior) * math.sqrt(max(1, p) / (1 + n))
    return (float(reward) + explore) / max(1.0, float(cost or 1.0))


async def ensure_table(store: Any) -> None:
    with contextlib.suppress(Exception):
        await _exec(store,
            "CREATE TABLE IF NOT EXISTS endpoint_locks("
            "lock_key TEXT PRIMARY KEY, task_id TEXT, intent_id INTEGER,"
            " owner TEXT, acquired_at REAL, expires_at REAL)")


async def try_acquire(store: Any, task_id: str, intent_id: int, key: str,
                      ttl_s: float = 120.0) -> bool:
    await ensure_table(store)
    now = time.time()
    try:
        await _exec(store, "DELETE FROM endpoint_locks WHERE lock_key=? AND expires_at<?",
                    (key, now))
        await _exec(store,
            "INSERT OR IGNORE INTO endpoint_locks(lock_key,task_id,intent_id,owner,"
            "acquired_at,expires_at) VALUES(?,?,?,?,?,?)",
            (key, task_id, int(intent_id or 0), f"intent:{intent_id}", now, now + max(5.0, ttl_s)))
        r = await store._fetchone("SELECT intent_id FROM endpoint_locks WHERE lock_key=?", (key,))
        return bool(r and int(r["intent_id"] or 0) == int(intent_id or 0))
    except Exception:
        return False


async def release(store: Any, task_id: str, intent_id: int, key: str) -> None:
    with contextlib.suppress(Exception):
        await _exec(store,
            "DELETE FROM endpoint_locks WHERE lock_key=? AND task_id=? AND intent_id=?",
            (key, task_id, int(intent_id or 0)))


async def release_all_for_intent(store: Any, task_id: str, intent_id: int) -> None:
    with contextlib.suppress(Exception):
        await _exec(store, "DELETE FROM endpoint_locks WHERE task_id=? AND intent_id=?",
                    (task_id, int(intent_id or 0)))


__all__ = ["endpoint_lock_key", "puct_score", "ensure_table", "try_acquire",
           "release", "release_all_for_intent"]
