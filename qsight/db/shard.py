"""按任务分库（shard）：一个任务一个 SQLite 文件。

为什么不是直接换 Postgres
------------------------
数据量本来就不大（6h 评测 7 万行 / 72MB），真正的问题是"单库无限增长"：
删一个任务要按十张表逐条 DELETE，删完还得 VACUUM 才能把空间还给文件系统，
而 SQLite 的删除成本是 O(行数)。

按任务分库把这件事变成：**一个任务 = 一个文件**。
* 归档/删除一个任务 = 移动/删除一个文件（O(1)）；
* 任务之间物理隔离，一个任务写崩不会影响别的；
* 主库只留"任务清单 + 共享资产"，长期保持小体积。

实现上不重建全库：导出时把该任务在各表里的行 `CREATE TABLE AS SELECT` 出来，
再在主库里按同样的依赖顺序删掉。表结构随主库走（`CREATE TABLE ... AS SELECT`
保留列名与类型），所以 shard 文件可以直接用 sqlite3 打开排查。

**边界**：`assets` 是跨任务共享的（同一 host 在多个任务里复用），不搬；
`knowledge` / `settings` / `agents` 是全局的，不搬。
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: 按 task_id 归属的数据表（顺序 = 删除顺序，先子后父）
TASK_TABLES: tuple[str, ...] = (
    "evidence_event_planner_buffers", "evidence_event_projections",
    "evidence_event_heads", "evidence_events", "evidence_event_archive",
    "exploration_edges", "exploration_anchors", "exploration_nodes",
    "task_assets", "findings", "flag_candidates", "retests", "credentials",
    "intelligence", "knowledge_exposure", "activity", "tool_runs", "tool_io",
    "exchanges", "llm_records", "sessions", "side_questions", "task_scope",
    "task_constraints", "task_archives", "approvals", "chat_messages",
)


def _conn(path: Path, *, ro: bool = False) -> sqlite3.Connection:
    if ro:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=15.0)
    else:
        con = sqlite3.connect(str(path), timeout=15.0)
    con.execute("PRAGMA busy_timeout=8000")
    return con


def _cols(con: sqlite3.Connection, table: str) -> list[str]:
    with contextlib.suppress(Exception):
        return [r[1] for r in con.execute(f"PRAGMA table_info({table})")]
    return []


def export_task(db_path: Path, task_id: str, out_path: Path) -> dict[str, Any]:
    """把一个任务的全部行导到独立 shard 文件（不清主库）。"""
    src = _conn(Path(db_path), ro=True)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    dst = _conn(out)
    counts: dict[str, int] = {}
    try:
        row = src.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if not row:
            return {"ok": False, "reason": f"任务 {task_id} 不存在"}
        cols = _cols(src, "tasks")
        dst.execute(f"CREATE TABLE IF NOT EXISTS tasks ({', '.join(cols)})")
        dst.execute(f"INSERT OR REPLACE INTO tasks VALUES ({','.join('?' * len(cols))})",
                    tuple(row))
        for table in TASK_TABLES:
            cs = _cols(src, table)
            if not cs or "task_id" not in cs:
                continue
            rows = src.execute(f"SELECT * FROM {table} WHERE task_id=?", (task_id,)).fetchall()
            if not rows:
                continue
            dst.execute(f"CREATE TABLE IF NOT EXISTS {table} ({', '.join(cs)})")
            dst.executemany(
                f"INSERT INTO {table} VALUES ({','.join('?' * len(cs))})",
                [tuple(r) for r in rows])
            counts[table] = len(rows)
        dst.commit()
        meta = {"task_id": task_id, "exported_at": datetime.now(timezone.utc).isoformat(),
                "source": str(db_path), "counts": counts}
        (out.with_suffix(".json")).write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                              encoding="utf-8")
        return {"ok": True, "shard": str(out), "rows": sum(counts.values()), "counts": counts}
    finally:
        dst.close()
        src.close()


def delete_task_rows(db_path: Path, task_id: str) -> dict[str, Any]:
    """从主库删掉一个任务的全部行（按依赖顺序）。不 VACUUM。"""
    con = _conn(Path(db_path))
    removed: dict[str, int] = {}
    try:
        for table in TASK_TABLES:
            if not _cols(con, table):
                continue
            with contextlib.suppress(Exception):
                cur = con.execute(f"DELETE FROM {table} WHERE task_id=?", (task_id,))
                if cur.rowcount:
                    removed[table] = int(cur.rowcount)
        with contextlib.suppress(Exception):
            cur = con.execute("DELETE FROM tasks WHERE id=?", (task_id,))
            if cur.rowcount:
                removed["tasks"] = int(cur.rowcount)
        con.commit()
        return {"ok": True, "removed": removed, "total": sum(removed.values())}
    finally:
        con.close()


def list_shards(shard_dir: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in sorted(Path(shard_dir).glob("*.db")):
        meta = p.with_suffix(".json")
        info: dict[str, Any] = {"shard": str(p), "size_mb": round(p.stat().st_size / 1048576, 2)}
        if meta.exists():
            with contextlib.suppress(Exception):
                info.update(json.loads(meta.read_text(encoding="utf-8")))
        out.append(info)
    return out
