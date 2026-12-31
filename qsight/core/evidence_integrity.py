"""Dual-source evidence correlation (tool call ↔ journal ↔ tool_run ↔ exchange)."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import time
import uuid
from typing import Any

_CURRENT_CALL: contextvars.ContextVar[str] = contextvars.ContextVar(
    "qsight_tool_call_id", default="")


def set_current_call(call_id: str) -> contextvars.Token:
    return _CURRENT_CALL.set(str(call_id or ""))


def reset_current_call(token: contextvars.Token) -> None:
    with contextlib.suppress(Exception):
        _CURRENT_CALL.reset(token)


def current_call_id() -> str:
    return str(_CURRENT_CALL.get() or "")


async def _exec(store: Any, sql: str, args: tuple = ()) -> None:
    if getattr(store._write_lock, "inside", False):
        await store.db.execute(sql, args)
        await store.db.commit()
    else:
        await store._exec(sql, args)


def new_call_id() -> str:
    return "tc_" + uuid.uuid4().hex[:16]


async def ensure_tables(store: Any) -> None:
    with contextlib.suppress(Exception):
        await _exec(store,
            "CREATE TABLE IF NOT EXISTS evidence_calls("
            "call_id TEXT PRIMARY KEY, task_id TEXT, intent_id INTEGER,"
            " tool TEXT, journal_id INTEGER DEFAULT 0, created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        await _exec(store,
            "CREATE TABLE IF NOT EXISTS evidence_links("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, call_id TEXT, task_id TEXT,"
            " intent_id INTEGER, exchange_id INTEGER DEFAULT 0,"
            " finding_id INTEGER DEFAULT 0, relation TEXT DEFAULT 'observed',"
            " created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")


async def register_call(store: Any, task_id: str, intent_id: int, tool: str,
                        call_id: str, journal_id: int = 0) -> None:
    await ensure_tables(store)
    with contextlib.suppress(Exception):
        await _exec(store,
            "INSERT OR REPLACE INTO evidence_calls(call_id,task_id,intent_id,tool,journal_id)"
            " VALUES(?,?,?,?,?)", (call_id, task_id, int(intent_id or 0), tool[:80],
                                  int(journal_id or 0)))


async def link_exchange(store: Any, task_id: str, call_id: str,
                        exchange_id: int, *, intent_id: int = 0,
                        finding_id: int = 0) -> None:
    if not call_id or not exchange_id:
        return
    await ensure_tables(store)
    with contextlib.suppress(Exception):
        await _exec(store,
            "INSERT INTO evidence_links(call_id,task_id,intent_id,exchange_id,finding_id)"
            " VALUES(?,?,?,?,?)", (call_id, task_id, int(intent_id or 0),
                                  int(exchange_id), int(finding_id or 0)))


async def integrity_report(store: Any, task_id: str) -> dict[str, Any]:
    """How many proof-critical exchanges are linked to a real tool call/journal."""
    await ensure_tables(store)
    out = {"calls": 0, "exchanges": 0, "linked_exchanges": 0,
           "unlinked_exchanges": 0, "linked_ratio": 0.0}
    with contextlib.suppress(Exception):
        r = await store._fetchone("SELECT COUNT(*) n FROM evidence_calls WHERE task_id=?", (task_id,))
        out["calls"] = int((r or {"n": 0})["n"] or 0)
        r = await store._fetchone("SELECT COUNT(*) n FROM exchanges WHERE task_id=?", (task_id,))
        out["exchanges"] = int((r or {"n": 0})["n"] or 0)
        r = await store._fetchone(
            "SELECT COUNT(DISTINCT exchange_id) n FROM evidence_links WHERE task_id=? "
            "AND exchange_id IN (SELECT id FROM exchanges WHERE task_id=?)", (task_id, task_id))
        out["linked_exchanges"] = int((r or {"n": 0})["n"] or 0)
    out["unlinked_exchanges"] = max(0, out["exchanges"] - out["linked_exchanges"])
    out["linked_ratio"] = round(out["linked_exchanges"] / max(1, out["exchanges"]), 4)
    return out


async def attach_finding(store: Any, task_id: str, finding_id: int,
                         exchange_refs: Any = ()) -> None:
    if not finding_id:
        return
    await ensure_tables(store)
    with contextlib.suppress(Exception):
        ids = []
        for r in exchange_refs or []:
            if isinstance(r, int):
                ids.append(r)
            elif isinstance(r, str):
                nums = [x for x in r.replace("#", " ").replace(":", " ").split() if x.isdigit()]
                if nums:
                    ids.append(int(nums[-1]))
        if ids:
            await _exec(store,
                "UPDATE evidence_links SET finding_id=? WHERE task_id=? AND exchange_id IN (%s)"
                % ",".join("?" * len(ids)), (int(finding_id), task_id, *ids))


__all__ = ["new_call_id", "ensure_tables", "register_call", "link_exchange",
           "integrity_report", "attach_finding", "set_current_call",
           "reset_current_call", "current_call_id"]
