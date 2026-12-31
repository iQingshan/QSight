"""checkpoint 保留策略（docs/81 A2）。

**问题**：LangGraph 每个超步都写一条 checkpoint，而 `TaskState` 里带着累积的
intents/results，于是单题能写 2,400 条 / 100 MB，库到 1.9 GB（9 道题）。
`/api/gc` 过去是个 `return {"ok": True}` 的假接口。

**策略**（保守、可配置，默认不影响续跑）：

* 每个 thread 只保留最近 `keep` 条 checkpoint（默认 40）——足够续跑最近的一步，
  也能回看最近的轨迹；
* 任务已结束（status in done/failed/stopped）且保留数超过 `keep_done`（默认 5）时，
  只留最后 `keep_done` 条；
* 删除时先删 `writes` 再删 `checkpoints`（外键式顺序），并在事务里完成；
* `vacuum=True` 时顺带回收空间（只在显式调用时做，VACUUM 需要独占锁）。

直接在 checkpoint 库上操作（不经 AsyncSqliteSaver），因为 saver 不提供删除 API。
用独立连接 + `busy_timeout`，避免和正在跑的任务抢锁太久。
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from typing import Any

log = logging.getLogger("qsight.retention")


def _conn(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=10.0)
    con.execute("PRAGMA busy_timeout=8000")
    return con


def stats(path: Path) -> dict[str, Any]:
    """库现状：大小、thread 数、checkpoint/writes 条数。"""
    p = Path(path)
    if not p.exists():
        return {"exists": False, "size_mb": 0, "threads": 0, "checkpoints": 0, "writes": 0}
    con = _conn(p)
    try:
        c = con.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0]
        w = con.execute("SELECT COUNT(*) FROM writes").fetchone()[0]
        t = con.execute("SELECT COUNT(DISTINCT thread_id) FROM checkpoints").fetchone()[0]
    finally:
        con.close()
    return {"exists": True, "size_mb": round(p.stat().st_size / 1024 ** 2, 1),
            "threads": int(t), "checkpoints": int(c), "writes": int(w)}


def prune(path: Path, *, keep: int = 40, keep_done: int = 5,
          finished_threads: set[str] | None = None,
          vacuum: bool = False) -> dict[str, Any]:
    """按 thread 保留最近 N 条 checkpoint。返回删了多少。"""
    p = Path(path)
    if not p.exists():
        return {"ok": False, "reason": "checkpoint 库不存在"}
    keep = max(1, int(keep))
    keep_done = max(1, int(keep_done))
    done = {str(x) for x in (finished_threads or set())}
    con = _conn(p)
    removed_cp = removed_w = 0
    try:
        threads = [r[0] for r in con.execute(
            "SELECT thread_id, COUNT(*) c FROM checkpoints GROUP BY thread_id").fetchall()]
        for tid in threads:
            limit = keep_done if str(tid).replace("task:", "") in done else keep
            rows = con.execute(
                "SELECT checkpoint_id FROM checkpoints WHERE thread_id=?"
                " ORDER BY checkpoint_id DESC LIMIT ?", (tid, limit)).fetchall()
            keep_ids = [r[0] for r in rows]
            if not keep_ids:
                continue
            marks = ",".join("?" for _ in keep_ids)
            with con:                                   # 单 thread 一个事务
                cur = con.execute(
                    f"DELETE FROM writes WHERE thread_id=? AND checkpoint_id NOT IN ({marks})",
                    (tid, *keep_ids))
                removed_w += cur.rowcount or 0
                cur = con.execute(
                    f"DELETE FROM checkpoints WHERE thread_id=? AND checkpoint_id NOT IN ({marks})",
                    (tid, *keep_ids))
                removed_cp += cur.rowcount or 0
        free = con.execute("PRAGMA freelist_count").fetchone()[0]
        if vacuum and free > 200:
            con.isolation_level = None
            con.execute("VACUUM")
    finally:
        con.close()
    out = {"ok": True, "removed_checkpoints": removed_cp, "removed_writes": removed_w}
    out.update(stats(p))
    return out


async def prune_for(store: Any, path: Path, *, settings: Any = None,
                    vacuum: bool = False) -> dict[str, Any]:
    """带"任务已结束"判定的薄封装：把 finished thread 用更激进的保留数。"""
    import asyncio

    keep = int(getattr(settings, "checkpoint_keep_per_thread", 40) or 40)
    keep_done = int(getattr(settings, "checkpoint_keep_done", 5) or 5)
    finished: set[str] = set()
    try:
        rows = await store._fetchall(
            "SELECT id FROM tasks WHERE status IN ('done','failed','stopped')")
        finished = {str(r["id"]) for r in rows}
    except Exception:
        finished = set()
    return await asyncio.to_thread(
        prune, Path(path), keep=keep, keep_done=keep_done,
        finished_threads=finished, vacuum=vacuum)
