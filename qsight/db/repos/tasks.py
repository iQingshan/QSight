"""Store 的 tasks 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from qsight.core.contracts import Fact, Finding, Goal, Intent, Overview, Trace
from qsight.core.flags import FLAG_RE
from qsight.core.terminal import NotFound
from qsight.db.rows import _task_row
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


class TasksRepo(StoreBase):
    """tasks 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def create_task(self, *, title: str, goal: str, scope: list[str], category: str = "general",
                          max_workers: int = 3, coverage_enabled: bool = True,
                          mode: str = "general", success_criteria: str = "",
                          unique_title: bool = True) -> dict:
        ts = now()
        # 任务 id 精确到毫秒；同一毫秒内连续建多个任务（测试/并发 API 很常见）会撞主键。
        # 在写锁内探测已占用 id 并顺延毫秒，既保持 `t_<hex>` 形态又保证唯一。
        base_ms = int(time.time() * 1000)
        async with self._write_lock:
            tid = f"t_{base_ms:x}"
            for _ in range(1000):
                cur = await self.db.execute("SELECT 1 AS x FROM tasks WHERE id=?", (tid,))
                row = await cur.fetchone()
                await cur.close()
                if row is None:
                    break
                base_ms += 1
                tid = f"t_{base_ms:x}"
            else:                                              # pragma: no cover - 几乎不可能
                raise RuntimeError("无法分配唯一 task id")
            from qsight.core.task_titles import unique_title as _unique_title

            cur = await self.db.execute("SELECT title FROM tasks")
            used_titles = [str(r["title"] or "") for r in await cur.fetchall()]
            await cur.close()
            if unique_title:
                title = _unique_title(title, used_titles, goal=goal)
            else:
                from qsight.core.task_titles import normalize_title

                # 评测运行器按 "[TSecBench] <code>" 精确找任务续跑/复用；
                # 这些内部任务保留精确标题，避免追加后缀后找不到旧任务。
                title = normalize_title(title, goal=goal)
            await self.db.execute(
                "INSERT INTO tasks(id,title,goal,scope,status,category,coverage_enabled,max_workers,"
                "mode,success_criteria,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (tid, title, goal, _dumps(scope), "queued", category, int(coverage_enabled),
                 max_workers, str(mode or "general"), str(success_criteria or "")[:4000], ts, ts),
            )
            await self.db.commit()
        # 跨任务继承（P1-4）：同 scope 的历史资产挂过来，开局就有拓扑
        with contextlib.suppress(Exception):
            from qsight.db import asset_graph as _ag
            await _ag.import_prior(self, tid, scope)
        return await self.get_task(tid)

    async def rename_task(self, task_id: str, title: str) -> dict:
        """Rename a task, keeping titles unique across the database.

        Empty input falls back to the goal (same rule as creation).  The
        optional suffix is applied inside the write lock, so concurrent
        renames cannot collide.  Returns the persisted task row.
        """
        from qsight.core.task_titles import unique_title

        async with self._write_lock:
            cur = await self.db.execute("SELECT id, goal FROM tasks WHERE id=?", (task_id,))
            row = await cur.fetchone()
            await cur.close()
            if row is None:
                raise NotFound(f"任务 {task_id} 不存在")
            cur = await self.db.execute("SELECT title FROM tasks WHERE id<>?", (task_id,))
            used_titles = [str(r["title"] or "") for r in await cur.fetchall()]
            await cur.close()
            new_title = unique_title(title, used_titles, goal=str(row["goal"] or ""))
            await self.db.execute(
                "UPDATE tasks SET title=?, updated_at=? WHERE id=?",
                (new_title, now(), task_id),
            )
            await self.db.commit()
        return await self.get_task(task_id)
    async def update_task_target(self, task_id: str, *, scope: list[str] | None = None,
                                 old_addrs: list[str] | None = None,
                                 new_addrs: list[str] | None = None) -> None:
        """容器换了地址时更新任务的 scope 与 goal 文本。

        续跑必须做这一步：goal 里写着旧地址，scope 也只授权旧地址，
        不更新就会"恢复了却被自己的范围策略拦住"。
        """
        row = await self._fetchone("SELECT goal FROM tasks WHERE id=?", (task_id,))
        goal = str((row or {})["goal"] or "")
        if old_addrs and new_addrs:
            for old in old_addrs:
                if old and old in goal:
                    goal = goal.replace(old, new_addrs[0])
        await self._exec("UPDATE tasks SET scope=?, goal=?, updated_at=? WHERE id=?",
                         (_dumps(scope or []), goal, now(), task_id))
        # 目标节点里的地址也要跟着换：否则前端/planner 看到的目标还是旧 IP
        # （实测 a-05：任务 scope 已是 10.0.181.138，但分解出的目标写着 .137）。
        if old_addrs and new_addrs:
            rows = await self._fetchall(
                "SELECT id, summary, detail FROM exploration_nodes"
                " WHERE task_id=? AND kind='goal'", (task_id,))
            for r in rows:
                s = str(r["summary"] or "")
                d = str(r["detail"] or "")
                s2, d2 = s, d
                for old in old_addrs:
                    if old:
                        s2 = s2.replace(old, new_addrs[0])
                        d2 = d2.replace(old, new_addrs[0])
                if s2 != s or d2 != d:
                    await self._exec(
                        "UPDATE exploration_nodes SET summary=?, detail=?, updated_at=? WHERE id=?",
                        (s2, d2, now(), r["id"]))
    async def get_task(self, task_id: str) -> dict:
        row = await self._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
        if not row:
            raise NotFound(f"任务 {task_id} 不存在")
        return _task_row(row)
    async def list_tasks(self, limit: int = 50, status: str | None = None,
                         offset: int = 0) -> list[dict]:
        """任务列表（分页）。

        列表页每 4 秒轮询一次，任务多起来之后"一次拉全部"会变成常态压力：
        payload 大、序列化慢、前端还要重渲染整表。分页 + `offset` 让前端按页取。
        """
        off = max(0, int(offset or 0))
        lim = max(1, min(500, int(limit or 50)))
        if status:
            rows = await self._fetchall(
                "SELECT * FROM tasks WHERE status=? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (status, lim, off))
        else:
            rows = await self._fetchall(
                "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ? OFFSET ?", (lim, off))
        return [_task_row(r) for r in rows]
    async def set_task_status(self, task_id: str, status: str, *, reason: str | None = None) -> None:
        ts = now()
        extra, args = "", []
        if status == "running":
            # 恢复运行时必须清掉上一次的终止原因，否则出现
            # "status=running + terminal_reason=stopped_by_user" 的自相矛盾状态
            extra = ", started_at=COALESCE(started_at, ?), terminal_reason=NULL, finished_at=NULL"
            args.append(ts)
        if status in {"done", "failed", "stopped", "timed_out", "interrupted",
                      "cancelled", "canceled"}:
            extra += ", finished_at=?"
            args.append(ts)
        if reason is not None:
            extra += ", terminal_reason=?"
            args.append(reason)
        await self._exec(
            f"UPDATE tasks SET status=?, updated_at=?{extra} WHERE id=?", [status, ts, *args, task_id]
        )
    async def bump_task_round(self, task_id: str, rounds: int, token_used: int = 0) -> None:
        await self._exec(
            "UPDATE tasks SET rounds=?, token_used=token_used+?, updated_at=? WHERE id=?",
            (rounds, token_used, now(), task_id),
        )

    async def refresh_task_tokens(self, task_id: str) -> int:
        """Recompute ``tasks.token_used`` from the authoritative llm_records.

        The column was only updated at planning boundaries, so a task stopped
        mid-round (or a final worker round) showed a stale/under-counted cost.
        Callers invoke this at stop/settle without changing task state.
        """
        total = 0
        with contextlib.suppress(Exception):
            row = await self._fetchone(
                "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)"
                "+COALESCE(completion_tokens,0)),0) t FROM llm_records WHERE task_id=?",
                (task_id,))
            total = int((row["t"] if row is not None else 0) or 0)
            await self._exec(
                "UPDATE tasks SET token_used=?, updated_at=? WHERE id=?",
                (total, now(), task_id))
        return total
    async def throughput(self, days: int = 7) -> dict:
        """近 N 天真实吞吐：每天「新建」与「完成」的任务数（缺失的日期补 0）。"""
        from datetime import date, timedelta

        days = max(2, min(int(days or 7), 30))
        today = date.today()
        start = today - timedelta(days=days - 1)
        created_rows = await self._fetchall(
            "SELECT substr(created_at,1,10) d, COUNT(*) n FROM tasks"
            " WHERE substr(created_at,1,10) >= ? GROUP BY d", (start.isoformat(),))
        done_rows = await self._fetchall(
            "SELECT substr(finished_at,1,10) d, COUNT(*) n FROM tasks"
            " WHERE status='done' AND finished_at IS NOT NULL AND substr(finished_at,1,10) >= ?"
            " GROUP BY d", (start.isoformat(),))
        created = {r["d"]: int(r["n"]) for r in created_rows}
        done = {r["d"]: int(r["n"]) for r in done_rows}
        labels, series_created, series_done = [], [], []
        for i in range(days):
            d = (start + timedelta(days=i)).isoformat()
            labels.append(d[5:])                    # MM-DD
            series_created.append(created.get(d, 0))
            series_done.append(done.get(d, 0))
        return {"days": days, "labels": labels,
                "created": series_created, "done": series_done,
                "total_created": sum(series_created), "total_done": sum(series_done)}
    async def token_usage(self) -> dict:
        """从 llm_records 聚合真实 token（tasks.token_used 从没被累加过，一直是 0）。"""
        row = await self._fetchone(
            "SELECT COALESCE(SUM(prompt_tokens),0) p, COALESCE(SUM(completion_tokens),0) r,"
            " COUNT(*) calls, COUNT(DISTINCT task_id) tasks FROM llm_records")
        p, r = int(row["p"] or 0), int(row["r"] or 0)
        return {"tokens": p + r, "prompt_tokens": p, "reply_tokens": r,
                "llm_calls": int(row["calls"] or 0), "tasks": int(row["tasks"] or 0)}
    async def task_stats(self) -> dict:
        row = await self._fetchone(
            "SELECT COUNT(*) c, SUM(status='running') running, SUM(status='done') done,"
            " SUM(token_used) tokens FROM tasks"
        )
        f = await self._fetchone(
            "SELECT COUNT(*) c FROM findings WHERE COALESCE(status,'') <> 'merged'")
        a = await self._fetchone("SELECT COUNT(*) c FROM assets")
        return {
            "tasks": row["c"] or 0,
            "running": row["running"] or 0,
            "done": row["done"] or 0,
            "tokens": row["tokens"] or 0,
            "findings": f["c"] or 0,
            "assets": a["c"] or 0,
        }
    async def task_counts_map(self, task_ids: list[str]) -> dict[str, dict[str, int]]:
        """批量统计每个任务的事实/资产/漏洞数（列表页"产出一眼看完"）。

        一次聚合查询搞定，避免列表页 N+1（50 条任务 = 50 次往返）。
        """
        if not task_ids:
            return {}
        marks = ",".join("?" for _ in task_ids)
        out: dict[str, dict[str, int]] = {t: {"facts": 0, "assets": 0, "findings": 0}
                                          for t in task_ids}
        rows = await self._fetchall(
            f"SELECT task_id, kind, COUNT(*) AS n FROM exploration_nodes"
            f" WHERE task_id IN ({marks}) AND kind IN ('fact','finding')"
            f" AND NOT (kind='fact' AND state='archived')"
            f" GROUP BY task_id, kind", tuple(task_ids))
        for r in rows:
            key = "facts" if r["kind"] == "fact" else "findings"
            out[str(r["task_id"])][key] = int(r["n"])
        rows = await self._fetchall(
            f"SELECT task_id, COUNT(DISTINCT asset_id) AS n FROM task_assets"
            f" WHERE task_id IN ({marks}) GROUP BY task_id", tuple(task_ids))
        for r in rows:
            out[str(r["task_id"])]["assets"] = int(r["n"])
        # findings 以 findings 表为准（node 可能还没同步）
        rows = await self._fetchall(
            f"SELECT task_id, COUNT(*) AS n FROM findings WHERE task_id IN ({marks})"
            f" AND COALESCE(status,'') <> 'merged'"
            f" GROUP BY task_id", tuple(task_ids))
        for r in rows:
            out[str(r["task_id"])]["findings"] = int(r["n"])
        return out
    async def set_task_budget(self, task_id: str, *, deadline_at: str | None,
                              token_budget: int, workspace: str = "") -> None:
        await self._exec(
            "UPDATE tasks SET deadline_at=?, token_budget=?, workspace=?, updated_at=? WHERE id=?",
            (deadline_at, token_budget, workspace, now(), task_id),
        )
