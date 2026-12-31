"""Tool-side-effect journal and replay policy (borrowed from Pi durable harness).

Before a tool runs we persist an intent/tool/args checkpoint.  Read/idempotent
tools are safe to replay; mutating tools (POST, bash, SSH, upload, write) are
marked unsafe so a restart can never blindly re-issue a side effect.
Only redacted args are stored; secret-looking keys are removed.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import time
from typing import Any

_READ_ONLY = frozenset({
    "read_file", "list_findings", "list_assets", "list_facts", "traffic_get",
    "traffic_search", "node_detail", "get_worker_trace", "skill", "search_experience",
    "graph_overview", "recon_fusion", "source_audit", "ad_enum", "verify_finding",
    "report_finding", "record_fact", "record_credential", "insert_assets",
    "finish_intent", "record_hypothesis", "list_goals", "goal_list", "goal_update",
    "goal_todo", "list_proofs", "get_trace_handle", "read_evidence", "list_credentials",
})
_MUTATING = frozenset({
    "bash", "ssh_exec", "winrm_exec", "upload_file", "write_file", "business_flow",
    "identity_action", "session_open", "session_send", "run_oracle", "run_authz_experiment",
    "agent_target_start", "agent_target_respond", "agent_target_stop",
    "sqlmap_scan", "ffuf_scan", "dalfox_scan",
})
_SECRET_KEYS = ("password", "passwd", "token", "secret", "cookie", "authorization",
                "api_key", "apikey", "key", "session")


def policy_for(tool: str, args: dict[str, Any] | None = None) -> str:
    t = str(tool or "")
    a = args or {}
    if t in ("http_request", "probe_many", "probe_matrix", "probe_variants", "http_scan",
             "http_request_batch"):
        m = str(a.get("method") or "GET").upper()
        return "safe" if m in ("GET", "HEAD", "OPTIONS") else "unsafe"
    if t in _MUTATING:
        return "unsafe"
    if t in _READ_ONLY:
        return "safe"
    return "unsafe"


def _redact(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in list(args.items())[:40]:
        kl = str(k).lower()
        if any(s in kl for s in _SECRET_KEYS):
            out[str(k)] = "[REDACTED]"
        elif isinstance(v, (str, int, float, bool)) or v is None:
            out[str(k)] = v if not isinstance(v, str) else v[:500]
        else:
            out[str(k)] = str(v)[:300]
    return out


async def before(ctx: Any, tool: str, args: dict[str, Any]) -> int:
    with contextlib.suppress(Exception):
        pol = policy_for(tool, args)
        red = json.dumps(_redact(args), ensure_ascii=False, sort_keys=True)
        h = hashlib.sha1(red.encode("utf-8", "ignore")).hexdigest()[:16]
        tgt = str((args or {}).get("url") or (args or {}).get("target")
                  or (args or {}).get("host") or (args or {}).get("command")
                  or (args or {}).get("path") or "")[:240]
        # Use the write connection for lastrowid: _fetchone() may hit a read
        # connection (separate sqlite handle) where last_insert_rowid() is 0;
        # that made every journal row stay "started" forever.
        async with ctx.store._write_lock:
            await ctx.store.db.execute(
                "CREATE TABLE IF NOT EXISTS tool_journal("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, intent_id INTEGER,"
                " tool TEXT, policy TEXT, target TEXT, args_hash TEXT, args_json TEXT,"
                " status TEXT DEFAULT 'started', created_at TEXT, finished_at TEXT,"
                " result_len INTEGER DEFAULT 0)")
            cur = await ctx.store.db.execute(
                "INSERT INTO tool_journal(task_id,intent_id,tool,policy,target,args_hash,args_json,"
                "status,created_at) VALUES(?,?,?,?,?,?,?,'started',strftime('%Y-%m-%dT%H:%M:%S+00:00','now'))",
                (ctx.task_id, int(ctx.intent_id or 0), str(tool)[:80], pol, tgt, h, red[:2000]))
            jid = int(cur.lastrowid or 0)
            await cur.close()
            await ctx.store.db.commit()
            return jid
    return 0


async def after(ctx: Any, journal_id: int, result: Any) -> None:
    if not journal_id:
        return
    with contextlib.suppress(Exception):
        text = result if isinstance(result, str) else str(result)
        ok = 0 if text.startswith("ERROR") else 1
        await ctx.store._exec(
            "UPDATE tool_journal SET status=?, finished_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now'), result_len=? "
            "WHERE id=?", ("done" if ok else "error", len(text), int(journal_id)))


async def uncertain(store: Any, task_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
    """Tools whose checkpoint exists but no completion was recorded (crash /
    restart window).  Planner must treat unsafe ones as possibly-side-effected."""
    rows = []
    with contextlib.suppress(Exception):
        rows = [dict(r) for r in await store._fetchall(
            "SELECT id,tool,policy,target,args_hash,created_at FROM tool_journal "
            "WHERE task_id=? AND status='started' ORDER BY id DESC LIMIT ?",
            (task_id, int(limit))) or []]
    return rows


__all__ = ["policy_for", "before", "after", "uncertain"]
