"""Compiled gate assertions: experience's strongest form is a veto.

Rows are created from real failures, versioned, scoped and approved; they are
evaluated before a verification result can become verified.  Built-in
assertions are read-only defaults; custom rows live in gate_assertions.
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any

from qsight.core import oracle_quality as _oq


def _defaults() -> list[dict[str, Any]]:
    return [
        {"name": "echo_only_fixed_command", "scope": "rce", "verdict": "reject",
         "reason": "响应只有命令回显 + uid/gid，没有独立输出",
         "builtin": True, "version": 1},
        {"name": "nonexistent_command_returns_uid", "scope": "rce", "verdict": "reject",
         "reason": "不存在的命令仍返回 uid=33；固定命令映射不是 RCE",
         "builtin": True, "version": 1},
        {"name": "login_gate_is_not_authz", "scope": "authz", "verdict": "reject",
         "reason": "响应是登录门禁页，不是越权/信息泄露",
         "builtin": True, "version": 1},
        {"name": "random_token_diff", "scope": "general", "verdict": "reject",
         "reason": "差异只来自 __hash__/csrf/nonce/timestamp",
         "builtin": True, "version": 1},
    ]


async def ensure_table(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS gate_assertions("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT DEFAULT '',"
            "name TEXT, scope TEXT DEFAULT 'general', verdict TEXT DEFAULT 'reject',"
            "reason TEXT, version INTEGER DEFAULT 1, builtin INTEGER DEFAULT 0,"
            "created_from TEXT DEFAULT '', approved_by TEXT DEFAULT '',"
            "enabled INTEGER DEFAULT 1, created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")


async def all_assertions(store: Any, task_id: str = "") -> list[dict[str, Any]]:
    await ensure_table(store)
    out = _defaults()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT * FROM gate_assertions WHERE enabled=1 AND "
            "(task_id='' OR task_id=?) AND COALESCE(approved_by,'')<>'' ORDER BY id", (task_id,))
        out.extend(dict(r) for r in rows or [])
    return out


async def add_assertion(store: Any, *, name: str, scope: str = "general",
                        verdict: str = "reject", reason: str = "",
                        created_from: str = "", approved_by: str = "",
                        task_id: str = "") -> int:
    await ensure_table(store)
    await store._exec(
        "INSERT INTO gate_assertions(task_id,name,scope,verdict,reason,"
        "created_from,approved_by,enabled) VALUES(?,?,?,?,?,?,?,1)",
        (task_id, name[:120], scope[:60], verdict[:30], reason[:500],
         created_from[:240], approved_by[:120]))
    row = await store._fetchone("SELECT last_insert_rowid() id")
    return int((row or {"id": 0})["id"] or 0)


async def update_assertion(store: Any, aid: int, **fields: Any) -> None:
    await ensure_table(store)
    allowed = {"enabled", "approved_by", "reason", "verdict", "scope"}
    sets = [f"{k}=?" for k in fields if k in allowed]
    args = [fields[k] for k in fields if k in allowed]
    if sets:
        await store._exec(f"UPDATE gate_assertions SET {','.join(sets)} WHERE id=?",
                          (*args, int(aid)))


async def delete_assertion(store: Any, aid: int) -> None:
    await ensure_table(store)
    await store._exec("DELETE FROM gate_assertions WHERE id=?", (int(aid),))


def evaluate_text(text: str, *, scope: str = "general") -> dict[str, Any]:
    """Sentence-level assertion evaluation; returns first rejecting hit."""
    t = str(text or "")
    cmd = _oq.assess_command_evidence(t)
    if cmd.get("noise") and scope in ("rce", "general"):
        return {"reject": True, "name": str(cmd.get("verdict")),
                "scope": scope, "reason": cmd.get("reason", "")}
    if scope in ("authz", "general"):
        login = _oq.classify_diff("", t)
        if login.get("verdict") == "login_gate_noise":
            return {"reject": True, "name": "login_gate_is_not_authz",
                    "scope": scope, "reason": login.get("reason", "")}
    if scope in ("general",):
        diff = _oq.classify_diff("", t)
        if diff.get("verdict") == "random_token_noise":
            return {"reject": True, "name": "random_token_diff",
                    "scope": scope, "reason": diff.get("reason", "")}
    return {"reject": False, "name": "", "scope": scope, "reason": ""}


async def evaluate(store: Any, task_id: str, text: str, *,
                   scope: str = "general") -> dict[str, Any]:
    """Evaluate builtins + enabled custom assertions (custom names are logged)."""
    res = evaluate_text(text, scope=scope)
    if res.get("reject"):
        with contextlib.suppress(Exception):
            await store.add_activity(task_id, 0, 0, "system", "gate assertion 命中",
                                     f"{res['name']}: {res.get('reason')}", kind="system")
        with contextlib.suppress(Exception):
            from qsight.core import decision_receipts as _dr
            await _dr.record(store, task_id, decision="reject",
                             rule=f"gate_assertion:{res['name']}",
                             changed="claim not allowed to become verified",
                             affected=res.get("reason", "")[:200])
        return res
    with contextlib.suppress(Exception):
        rows = await all_assertions(store, task_id)
        for a in rows:
            if a.get("builtin") or not a.get("name"):
                continue
            # custom assertions are simple literal/regex clauses stored in reason
            pat = str(a.get("reason") or "")
            with contextlib.suppress(re.error):
                if pat and re.search(pat, str(text or ""), re.I):
                    return {"reject": True, "name": a["name"], "scope": a.get("scope"),
                            "reason": a.get("reason", "")}
    return res


__all__ = ["ensure_table", "all_assertions", "add_assertion", "update_assertion",
           "delete_assertion", "evaluate_text", "evaluate"]
