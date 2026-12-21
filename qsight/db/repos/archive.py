"""Store 的 archive 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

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
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


class ArchiveRepo(StoreBase):
    """archive 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    _ARCHIVE_TABLES = ("exploration_nodes", "exploration_edges", "exploration_anchors",
                       "findings", "activity", "task_scope", "task_constraints",
                       "intelligence", "tool_runs")

    async def archive_task(self, task_id: str, *, title: str = "") -> dict:
        """把整个任务快照成一条 `task_archives`（纯 JSON，与原任务解耦）。"""
        task = await self.get_task(task_id)
        payload: dict[str, Any] = {"task": task, "tables": {}}
        for table in self._ARCHIVE_TABLES:
            rows = await self._fetchall(f"SELECT * FROM {table} WHERE task_id=?", (task_id,))
            payload["tables"][table] = [dict(r) for r in rows]
        payload["tables"]["assets"] = [dict(r) for r in await self._fetchall(
            "SELECT a.* FROM assets a JOIN exploration_anchors an ON an.asset_id=a.id"
            " WHERE an.task_id=? GROUP BY a.id", (task_id,))]
        items = sum(len(v) for v in payload["tables"].values())
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO task_archives(task_id,title,items,payload,created_at)"
                " VALUES(?,?,?,?,?)",
                (task_id, (title or task.get("title") or task.get("goal") or "")[:200],
                 items, _dumps(payload), now()))
            await self.db.commit()
            aid = int(cur.lastrowid or 0)
        await self.audit("task.archive.create", {"task_id": task_id, "archive_id": aid,
                                                 "items": items})
        return {"id": aid, "task_id": task_id, "items": items,
                "title": (title or task.get("title") or "")[:200]}
    async def list_archives(self, *, task_id: str = "", limit: int = 100) -> list[dict]:
        sql = "SELECT id, task_id, title, items, created_at FROM task_archives"
        args: list[Any] = []
        if task_id:
            sql += " WHERE task_id=?"
            args.append(task_id)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(limit, 500)))
        return [dict(r) for r in await self._fetchall(sql, args)]
    async def get_archive(self, aid: int, *, with_payload: bool = True) -> dict:
        row = await self._fetchone("SELECT * FROM task_archives WHERE id=?", (aid,))
        if not row:
            raise NotFound(f"归档 {aid} 不存在")
        d = dict(row)
        if with_payload:
            d["payload"] = _loads(d.get("payload"), {})
        else:
            d.pop("payload", None)
        return d
    async def delete_archive(self, aid: int) -> None:
        await self._exec("DELETE FROM task_archives WHERE id=?", (aid,))
    async def restore_archive(self, aid: int, *, title_suffix: str = " · 恢复") -> dict:
        """把归档还原成一个**新任务**（保留原任务不动），id 全部重映射。"""
        arc = await self.get_archive(aid)
        payload = arc.get("payload") or {}
        src = payload.get("task") or {}
        tables = payload.get("tables") or {}
        new_task = await self.create_task(
            title=((src.get("title") or src.get("goal") or "归档任务") + title_suffix)[:200],
            goal=src.get("goal") or "", scope=list(src.get("scope") or []),
            category=src.get("category") or "general")
        nid = new_task["id"]

        node_map: dict[int, int] = {}
        for r in tables.get("exploration_nodes", []):
            cur = await self.db.execute(
                "INSERT INTO exploration_nodes(task_id,kind,state,summary,detail,payload,worker,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (nid, r.get("kind") or "fact", r.get("state") or "open", r.get("summary") or "",
                 r.get("detail") or "", r.get("payload") or "{}", r.get("worker") or "",
                 r.get("created_at") or now(), r.get("updated_at") or now()))
            node_map[int(r["id"])] = int(cur.lastrowid or 0)

        asset_map: dict[int, int] = {}
        for r in tables.get("assets", []):
            await self.db.execute(
                "INSERT INTO assets(type,value,url,ip,port,meta,first_seen,last_seen)"
                " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET"
                " last_seen=excluded.last_seen",
                (r.get("type") or "ip", r.get("value") or "", r.get("url"), r.get("ip"),
                 r.get("port"), r.get("meta") or "{}", r.get("first_seen") or now(),
                 r.get("last_seen") or now()))
            got = await self._fetchone("SELECT id FROM assets WHERE type=? AND value=?",
                                       (r.get("type") or "ip", r.get("value") or ""))
            if got:
                asset_map[int(r["id"])] = int(got["id"])

        for r in tables.get("exploration_edges", []):
            f, t = node_map.get(int(r["from_id"] or 0)), node_map.get(int(r["to_id"] or 0))
            if f and t:
                await self.db.execute(
                    "INSERT INTO exploration_edges(task_id,from_id,to_id,kind) VALUES(?,?,?,?)",
                    (nid, f, t, r.get("kind") or "lead"))
        for r in tables.get("exploration_anchors", []):
            node, asset = node_map.get(int(r["node_id"] or 0)), asset_map.get(int(r["asset_id"] or 0))
            if node and asset:
                await self.db.execute(
                    "INSERT OR IGNORE INTO exploration_anchors(task_id,node_id,asset_id)"
                    " VALUES(?,?,?)", (nid, node, asset))
        for r in tables.get("findings", []):
            await self.db.execute(
                "INSERT INTO findings(task_id,intent_id,title,severity,status,evidence,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (nid, node_map.get(int(r.get("intent_id") or 0), 0), r.get("title") or "",
                 r.get("severity") or "medium", r.get("status") or "open",
                 r.get("evidence") or "", r.get("created_at") or now(),
                 r.get("updated_at") or now()))
        for r in tables.get("intelligence", []):
            await self.db.execute(
                "INSERT INTO intelligence(task_id,intent_id,kind,title,body,status,created_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (nid, node_map.get(int(r.get("intent_id") or 0), 0), r.get("kind") or "lead",
                 r.get("title") or "", r.get("body") or "", r.get("status") or "open",
                 r.get("created_at") or now()))
        for r in tables.get("task_scope", []):
            await self.db.execute(
                "INSERT OR IGNORE INTO task_scope(task_id,value,kind) VALUES(?,?,?)",
                (nid, r.get("value") or "", r.get("kind") or "domain"))
        for r in tables.get("task_constraints", []):
            await self.db.execute(
                "INSERT INTO task_constraints(task_id,kind,pattern,note) VALUES(?,?,?,?)",
                (nid, r.get("kind") or "deny", r.get("pattern") or "", r.get("note") or ""))
        await self.db.commit()
        await self.set_task_status(nid, "paused", reason="restored_from_archive")
        await self.audit("task.archive.restore", {"archive_id": aid, "src_task": arc["task_id"],
                                                 "new_task": nid,
                                                 "nodes": len(node_map),
                                                 "assets": len(asset_map)})
        return {"ok": True, "archive_id": aid, "task_id": nid,
                "nodes": len(node_map), "assets": len(asset_map),
                "findings": len(tables.get("findings", []))}
