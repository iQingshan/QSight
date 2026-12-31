"""Decision receipts (article: '交票据'): what rule changed which decision."""

from __future__ import annotations
import contextlib
import json
from typing import Any


async def record(store: Any, task_id: str, *, decision: str, rule: str,
                 evidence_refs: Any = (), affected: str = "",
                 changed: str = "") -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS decision_receipts(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " task_id TEXT, decision TEXT, rule TEXT, evidence_refs TEXT DEFAULT '[]',"
            " affected TEXT DEFAULT '', changed TEXT DEFAULT '',"
            " created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        await store._exec(
            "INSERT INTO decision_receipts(task_id,decision,rule,evidence_refs,affected,changed)"
            " VALUES(?,?,?,?,?,?)",
            (task_id, decision[:80], rule[:300],
             json.dumps(list(evidence_refs or []), ensure_ascii=False),
             affected[:300], changed[:300]))


__all__ = ["record"]
