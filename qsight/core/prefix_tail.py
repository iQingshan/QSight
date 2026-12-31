"""Frozen validated prefix + append-only tail for planner/worker context."""

from __future__ import annotations

import contextlib
import hashlib
import json
from typing import Any


def _key(task_id: str) -> str:
    return f"task.prefix.{task_id}"


async def ensure_table(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS task_tail("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, kind TEXT,"
            " payload TEXT, created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")


async def snapshot(store: Any, task_id: str) -> dict[str, Any]:
    """Create/fetch the frozen prefix (scope/goal + verified findings/proofs)."""
    cur = None
    with contextlib.suppress(Exception):
        cur = await store.get_setting(_key(task_id), None)
    if isinstance(cur, dict) and cur.get("version"):
        return cur
    out: dict[str, Any] = {"version": 1, "seq": 0, "scope": [], "goal": "",
                           "verified": [], "hash": ""}
    with contextlib.suppress(Exception):
        t = await store._fetchone("SELECT goal,scope FROM tasks WHERE id=?", (task_id,))
        if t:
            out["goal"] = str(t["goal"] or "")[:600]
            out["scope"] = json.loads(t["scope"] or "[]")
        rows = await store._fetchall(
            "SELECT id,title,severity,verify_state,impact_state FROM findings "
            "WHERE task_id=? AND COALESCE(status,'')<>'merged' AND "
            "(verify_state IN ('verified','impact-proven') OR impact_state IN ('impact-proven','proven'))",
            (task_id,))
        out["verified"] = [dict(r) for r in rows or []]
        r = await store._fetchone("SELECT COALESCE(MAX(id),0) m FROM activity WHERE task_id=?", (task_id,))
        out["seq"] = int((r or {"m": 0})["m"] or 0)
        out["hash"] = hashlib.sha1(json.dumps(
            [out["scope"], out["verified"]], ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:16]
        await store.set_setting(_key(task_id), out)
    return out


async def append(store: Any, task_id: str, kind: str, payload: Any) -> None:
    await ensure_table(store)
    with contextlib.suppress(Exception):
        await store._exec(
            "INSERT INTO task_tail(task_id,kind,payload) VALUES(?,?,?)",
            (task_id, str(kind)[:60], json.dumps(payload, ensure_ascii=False)[:8000]))


async def tail(store: Any, task_id: str, *, since_seq: int = 0,
               limit: int = 12) -> list[dict[str, Any]]:
    await ensure_table(store)
    out: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT seq,kind,payload,created_at FROM task_tail WHERE task_id=? "
            "AND seq>? ORDER BY seq LIMIT ?", (task_id, int(since_seq or 0), int(limit)))
        for r in rows or []:
            out.append({"seq": r["seq"], "kind": r["kind"],
                        "payload": json.loads(r["payload"] or "null"),
                        "created_at": r["created_at"]})
    return out


async def refresh_prefix(store: Any, task_id: str, *, reason: str = "") -> dict[str, Any]:
    """Invalidate prefix: bump version and reopen computation; callers may replan."""
    cur = await snapshot(store, task_id)
    cur["version"] = int(cur.get("version") or 1) + 1
    cur["invalidated_reason"] = reason[:300]
    with contextlib.suppress(Exception):
        await store.set_setting(_key(task_id), cur)
        await append(store, task_id, "prefix_invalidated",
                     {"version": cur["version"], "reason": reason[:300]})
    with contextlib.suppress(Exception):
        from qsight.core import world_state_v2 as _ws2
        await _ws2.rebuild_hot(store, task_id)
    return cur


__all__ = ["snapshot", "append", "tail", "refresh_prefix"]
