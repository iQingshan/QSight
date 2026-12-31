"""Store 的 tools 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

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


class ToolsRepo(StoreBase):
    """tools 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def record_tool_run(self, task_id: str, intent_id: int, tool: str, ok: bool, ms: int,
                              decision: str = "allow", error: str = "", target: str = "") -> None:
        await self._exec(
            "INSERT INTO tool_runs(task_id,intent_id,tool,ok,ms,decision,error,target,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (task_id, intent_id, tool, int(ok), ms, decision, error[:1000], target[:120], now()),
        )
    async def record_tool_io(self, *, task_id: str, tool: str, out_chars: int,
                             intent_id: int = 0, role: str = "worker", ms: int = 0,
                             out_lines: int = 0, spill: int = 0) -> None:
        """记一次工具输出体量：模型看到的字符数就是上下文成本。"""
        await self._exec(
            "INSERT INTO tool_io(task_id,intent_id,role,tool,out_chars,out_lines,ms,spill,ts)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (task_id, int(intent_id or 0), role, tool, int(out_chars), int(out_lines),
             int(ms), int(spill), now()),
        )
    async def tool_io_stats(self, *, tasks: int = 6, task_id: str = "") -> dict:
        """按工具聚合输出体量：平均/中位/总量/占比，以及"每次调用平均多少行"。

        `token_est` 是粗估（字符 / 3，中英混排的经验值），只用于横向比较，
        不当成计费口径。
        """
        if task_id:
            tids = [task_id]
        else:
            tids = [r["task_id"] for r in await self._fetchall(
                "SELECT task_id, COUNT(*) c FROM tool_io GROUP BY task_id"
                " ORDER BY MAX(id) DESC LIMIT ?", (max(1, int(tasks or 6)),))]
        if not tids:
            return {"tasks": [], "items": [], "total_chars": 0, "total_calls": 0}
        ph = ",".join("?" for _ in tids)
        rows = await self._fetchall(
            f"SELECT tool, COUNT(*) calls, SUM(out_chars) chars, AVG(out_chars) avg_chars,"
            f" MAX(out_chars) max_chars, AVG(out_lines) avg_lines, AVG(ms) avg_ms,"
            f" SUM(spill) spills"
            f" FROM tool_io WHERE task_id IN ({ph}) GROUP BY tool ORDER BY chars DESC", tids)
        total = sum(int(r["chars"] or 0) for r in rows) or 1
        items = []
        for r in rows:
            chars = int(r["chars"] or 0)
            items.append({
                "tool": r["tool"], "calls": int(r["calls"]),
                "chars": chars, "avg_chars": int(r["avg_chars"] or 0),
                "max_chars": int(r["max_chars"] or 0),
                "avg_lines": int(r["avg_lines"] or 0),
                "avg_ms": int(r["avg_ms"] or 0),
                "spills": int(r["spills"] or 0),
                "share": round(chars / total, 3),
                "token_est": chars // 3,
                "avg_token_est": int(r["avg_chars"] or 0) // 3,
            })
        # 中位数另算（平均会被个别超大输出带偏）
        for it in items:
            med = await self._fetchone(
                f"SELECT out_chars FROM tool_io WHERE tool=? AND task_id IN ({ph})"
                f" ORDER BY out_chars LIMIT 1 OFFSET ("
                f" SELECT COUNT(*)/2 FROM tool_io WHERE tool=? AND task_id IN ({ph}))",
                (it["tool"], *tids, it["tool"], *tids))
            it["median_chars"] = int(med["out_chars"] or 0) if med else 0
        return {"tasks": tids, "items": items,
                "total_chars": int(sum(i["chars"] for i in items)),
                "total_calls": int(sum(i["calls"] for i in items))}
    async def tool_usage(self, task_id: str) -> list[dict]:
        rows = await self._fetchall(
            "SELECT tool, COUNT(*) n, SUM(ok) ok, AVG(ms) avg_ms FROM tool_runs WHERE task_id=?"
            " GROUP BY tool ORDER BY n DESC", (task_id,)
        )
        return [dict(r) for r in rows]
    async def host_health(self, task_id: str, *, min_fails: int = 3,
                          limit: int = 6) -> list[dict]:
        """主机可达性：真·传输层失败（decision=allow 且 ok=0）次数 + 最后成功时间。

        只统计 `target` 已记录的行；一次成功就说明可达，所以“不可达”= 失败≥N 且
        最近一次成功早于最近一次失败（或从未成功）。
        """
        rows = await self._fetchall(
            "SELECT target, SUM(ok=1) ok, SUM(ok=0) fail,"
            " MAX(CASE WHEN ok=1 THEN created_at END) last_ok,"
            " MAX(CASE WHEN ok=0 THEN created_at END) last_fail"
            " FROM tool_runs WHERE task_id=? AND target!='' AND decision='allow'"
            " GROUP BY target HAVING fail>=? ORDER BY fail DESC LIMIT ?",
            (task_id, max(1, min_fails), limit))
        out: list[dict] = []
        for r in rows:
            last_ok = r["last_ok"] or ""
            last_fail = r["last_fail"] or ""
            out.append({
                "target": r["target"], "ok": int(r["ok"] or 0), "fail": int(r["fail"] or 0),
                "last_ok": last_ok, "last_fail": last_fail,
                "unreachable": not last_ok or last_fail > last_ok,
            })
        return out
    async def tool_ratio(self, task_id: str) -> dict:
        """工具配比：总调用 / 单一工具占比 / 确定性工具次数（流程是否单一化）。"""
        rows = await self._fetchall(
            "SELECT tool, COUNT(*) n FROM tool_runs WHERE task_id=? GROUP BY tool", (task_id,))
        total = sum(int(r["n"]) for r in rows) or 0
        http = sum(int(r["n"]) for r in rows if r["tool"] == "http_request")
        det = sum(int(r["n"]) for r in rows
                  if r["tool"] in {"http_scan", "sqlmap_scan", "probe_format"})
        return {"total": total, "http_request": http, "deterministic": det,
                "http_share": round(http / total, 2) if total else 0.0}
    async def host_intent_stats(self, task_id: str, *, limit: int = 5) -> list[dict]:
        """按主机统计"派了多少意图 / 其中多少零产出"，供 planner 权衡预算分配。

        实测单个任务会把 56 条意图里 42 条砸在同一台机器上且零产出。
        这里不给硬配额（会把"还没挖穿"误判成"没戏"），只把账摊开给模型看。
        """
        intents = await self.list_nodes(task_id, kind="intent", limit=500)
        yields = await self.intent_yields(task_id, limit=500)
        produced = {int(y["intent_id"]) for y in yields if (y["facts"] or y["findings"])}
        real = await self._fetchall(
            "SELECT DISTINCT e.from_id AS iid FROM exploration_edges e"
            " JOIN exploration_nodes n ON n.id = e.to_id"
            " WHERE e.task_id=? AND e.kind IN ('yields','proves')"
            " AND (n.kind='finding' OR COALESCE(n.payload,'') NOT LIKE '%\"synthetic\":true%')",
            (task_id,))
        produced |= {int(r["iid"]) for r in real}
        agg: dict[str, list[int]] = {}
        for i in intents:
            for h in _hosts_in(str(i["summary"])):
                d = agg.setdefault(h, [0, 0])
                d[0] += 1
                if int(i["id"]) not in produced:
                    d[1] += 1
        out = [{"host": h, "intents": v[0], "idle": v[1],
                "idle_share": round(v[1] / max(1, v[0]), 2)} for h, v in agg.items()]
        out.sort(key=lambda x: (-x["intents"], -x["idle_share"]))
        return out[:limit]
    async def record_skill_usage(self, *, name: str, task_id: str = "", session_id: str = "",
                                 actor: str = "") -> None:
        await self._exec(
            "INSERT INTO skill_usage(name,task_id,session_id,actor,ts) VALUES(?,?,?,?,?)",
            (name[:120], task_id, session_id, actor[:64], now()))
    async def skill_usage(self, name: str, limit: int = 20) -> dict:
        row = await self._fetchone(
            "SELECT COUNT(*) AS used, MAX(ts) AS last_ts FROM skill_usage WHERE name=?", (name,))
        recent = await self._fetchall(
            "SELECT task_id, session_id, actor, ts FROM skill_usage WHERE name=?"
            " ORDER BY id DESC LIMIT ?", (name, max(1, limit)))
        d = dict(row) if row else {}
        return {"name": name, "used": int(d.get("used") or 0),
                "last_ts": d.get("last_ts") or "", "recent": [dict(r) for r in recent]}
    async def skill_usage_all(self) -> list[dict]:
        rows = await self._fetchall(
            "SELECT name, COUNT(*) AS used, MAX(ts) AS last_ts FROM skill_usage"
            " GROUP BY name ORDER BY used DESC")
        return [dict(r) for r in rows]
