"""Store 的 traffic 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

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


class TrafficRepo(StoreBase):
    """traffic 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def add_exchange(self, *, task_id: str, method: str, url: str, status: int = 0,
                           req_body: str = "", resp_body: str = "",
                           request_sig: str = "", intent_id: int = 0,
                           req_headers: str = "", resp_headers: str = "") -> int:
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        ts = now()
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO exchanges(task_id,ts,method,host,path,url,status,req_body,resp_body,"
                "resp_len,request_sig,intent_id,req_headers,resp_headers)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, ts, method.upper(), parts.hostname or "", parts.path or "/",
                 url, status, req_body[:100_000], resp_body[:200_000], len(resp_body),
                 (request_sig or "")[:64], int(intent_id or 0),
                 str(req_headers or "")[:8_000], str(resp_headers or "")[:8_000]))
            await self.db.commit()
            eid = int(cur.lastrowid or 0)
            # Immutable evidence snapshot (content-addressed) is captured from the
            # *full* pre-truncation payload, so later edits/deletes of the live
            # exchange row cannot change what was proven.  Best-effort at write
            # time: a capture failure is audited and later fails closed in
            # ``verify_refs(require_snapshot=True)``; it never blocks the exchange.
            with contextlib.suppress(Exception):
                from qsight.core import evidence_snapshot as _es_tr

                if _es_tr.setting_enabled(self, "evidence_snapshot_enabled", True):
                    _snap_res = await _es_tr.capture_exchange(
                        self, task_id, eid, method=method.upper(), url=url, status=status,
                        req_headers=req_headers, resp_headers=resp_headers,
                        req_body=req_body, resp_body=resp_body,
                        intent_id=int(intent_id or 0), ts=ts)
                    if eid and not _snap_res.get("ok"):
                        await self.audit("evidence.snapshot.failed", {
                            "task_id": task_id, "exchange_id": eid,
                            "error": str(_snap_res.get("error") or "")[:300]})
            with contextlib.suppress(Exception):
                from qsight.core import evidence_integrity as _ei_tr
                _cid = _ei_tr.current_call_id()
                if _cid and eid:
                    await _ei_tr.link_exchange(self, task_id, _cid, eid,
                                               intent_id=int(intent_id or 0))
            return eid
    @staticmethod
    def _exchange_where(task_id: str = "", host: str = "", q: str = "") -> tuple[str, list[Any]]:
        """exchanges 列表/计数共用的过滤条件（保证 total 与 items 口径一致）。"""
        where = "1=1"
        args: list[Any] = []
        if task_id:
            where += " AND task_id=?"
            args.append(task_id)
        if host:
            where += " AND host=?"
            args.append(host)
        if q:
            # q 覆盖 URL/路径/主机/方法/状态码 + 请求/响应头与正文；原先只查 url/resp_body。
            # 状态码也参与匹配：旧前端是本地搜 method/url/status，改成服务端搜索后别丢这项能力。
            cols = ("url", "path", "host", "method", "req_headers", "resp_headers",
                    "req_body", "resp_body")
            clauses = [f"{c} LIKE ?" for c in cols] + ["CAST(status AS TEXT) LIKE ?"]
            where += " AND (" + " OR ".join(clauses) + ")"
            like = f"%{q}%"
            args += [like] * len(clauses)
        return where, args
    async def list_exchanges(self, *, task_id: str = "", host: str = "", q: str = "",
                             limit: int = 200, offset: int = 0) -> list[dict]:
        where, args = self._exchange_where(task_id=task_id, host=host, q=q)
        try:
            lim = max(1, int(limit))
        except (TypeError, ValueError):
            lim = 200
        try:
            off = max(0, int(offset or 0))
        except (TypeError, ValueError):
            off = 0
        sql = f"SELECT * FROM exchanges WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?"
        rows = await self._fetchall(sql, [*args, lim, off])
        return [dict(r) for r in rows]
    async def count_exchanges(self, *, task_id: str = "", host: str = "", q: str = "") -> int:
        """与 list_exchanges 同过滤条件下的总条数（分页 total / has_more 用）。"""
        where, args = self._exchange_where(task_id=task_id, host=host, q=q)
        row = await self._fetchone(f"SELECT COUNT(*) AS n FROM exchanges WHERE {where}", args)
        return int(row["n"]) if row is not None else 0
    async def get_exchange(self, eid: int) -> dict | None:
        row = await self._fetchone("SELECT * FROM exchanges WHERE id=?", (eid,))
        return dict(row) if row else None
    async def traffic_hosts(self, task_id: str = "") -> list[dict]:
        if task_id:
            rows = await self._fetchall(
                "SELECT host, COUNT(*) n FROM exchanges WHERE task_id=? GROUP BY host ORDER BY n DESC",
                (task_id,))
        else:
            rows = await self._fetchall(
                "SELECT host, COUNT(*) n FROM exchanges GROUP BY host ORDER BY n DESC")
        return [dict(r) for r in rows]
    async def delete_exchanges(self, *, task_id: str = "", host: str = "", all_: bool = False) -> int:
        if all_:
            cur = await self.db.execute("DELETE FROM exchanges")
        elif task_id:
            cur = await self.db.execute("DELETE FROM exchanges WHERE task_id=?", (task_id,))
        elif host:
            cur = await self.db.execute("DELETE FROM exchanges WHERE host=?", (host,))
        else:
            return 0
        await self.db.commit()
        return cur.rowcount or 0
    async def list_intercept_rules(self, *, enabled_only: bool = False) -> list[dict]:
        sql = "SELECT * FROM intercept_rules"
        if enabled_only:
            sql += " WHERE enabled=1"
        rows = await self._fetchall(sql + " ORDER BY id DESC")
        return [{**dict(r), "enabled": bool(r["enabled"])} for r in rows]
    async def add_intercept_rule(self, pattern: str, action: str = "deny", scope: str = "global",
                                 note: str = "") -> dict:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO intercept_rules(pattern,action,scope,enabled,note,created_at)"
                " VALUES(?,?,?,1,?,?)", (pattern, action, scope, note, now()))
            await self.db.commit()
            rid = int(cur.lastrowid or 0)
        await self.audit("intercept.rule.add", {"id": rid, "pattern": pattern, "action": action})
        return {"id": rid, "pattern": pattern, "action": action, "scope": scope,
                "enabled": True, "note": note}
    async def update_intercept_rule(self, rid: int, **fields) -> None:
        allowed = {"pattern", "action", "scope", "enabled", "note"}
        sets, args = [], []
        for k, v in fields.items():
            if k in allowed:
                sets.append(f"{k}=?")
                args.append(int(v) if k == "enabled" else v)
        if sets:
            args.append(rid)
            await self._exec(f"UPDATE intercept_rules SET {', '.join(sets)} WHERE id=?", args)
    async def delete_intercept_rule(self, rid: int) -> None:
        await self._exec("DELETE FROM intercept_rules WHERE id=?", (rid,))
    async def search_traces(self, task_id: str, query: str, *, exclude_intent: int = 0,
                            limit: int = 10) -> list[Trace]:
        like = f"%{query}%"
        rows = await self._fetchall(
            "SELECT * FROM activity WHERE task_id=? AND intent_id<>? AND (title LIKE ? OR body LIKE ?)"
            " ORDER BY id DESC LIMIT ?",
            (task_id, exclude_intent, like, like, limit),
        )
        return [
            Trace(id=r["id"], intent_id=r["intent_id"], step=r["seq"], worker=r["worker"],
                  title=r["title"], body=r["body"][:4000])
            for r in rows
        ]
