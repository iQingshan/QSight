"""意图终态清理。"""

from __future__ import annotations

from typing import Any


async def expire_terminal_intents(store: Any, task_id: str, reason: str = "task terminal") -> int:
    """任务进入终态后，把未执行的 open/running 意图标 expired，避免看板/统计/恢复时误以为还在跑。"""
    from qsight.db.store import now as _now

    tid = str(task_id or "")
    if not tid:
        return 0
    note = str(reason or "task terminal")[:200]
    row = await store._fetchone(
        "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
        " AND state IN ('open','running')", (tid,))
    n = int((row or {"c": 0})["c"] or 0)
    if not n:
        return 0
    await store._exec(
        "UPDATE exploration_nodes SET state='expired',"
        " detail=CASE WHEN detail IS NULL OR detail='' THEN ? ELSE detail || '｜' || ? END,"
        " updated_at=? WHERE task_id=? AND kind='intent' AND state IN ('open','running')",
        (f"终态清理：{note}", f"终态清理：{note}", _now(), tid))
    return n
