"""QSight MCP stdio facade (JSON-RPC 2.0, newline-delimited).

This is a deliberately small Model Context Protocol server that lets an outer
operator harness (DSH) inspect QSight without giving a generic agent the keys to
the security runtime.  It exposes five tools over stdio:

``qsight_get_task``
    Read one task (state, scope, budget, counts) or list recent tasks.
``list_findings``
    Metadata + bounded/redacted evidence excerpts; never raw HTTP captures,
    repro payloads or reports.
``get_world_state``
    Rebuild the secret-free QSight world-state snapshot for one task.
``create_assessment``
    Validate an explicit scope and create a *queued* ``mode=assessment`` task.
    It never starts the task, never starts benchmark containers and never sends
    a request to a target.
``get_capabilities``
    Manifest of the facade, its safety boundary and QSight runtime facts.

Safety / transport contract
---------------------------
* stdout is reserved for JSON-RPC; every diagnostic goes to stderr.
* Read tools use a read-only SQLite connection (``mode=ro`` + ``query_only=1``)
  and never run schema/migration/FTS-repair writes.  Only ``create_assessment``
  opens the normal writable :class:`qsight.db.store.Store`.
* No tool accepts or executes a shell command, HTTP request, exploit payload,
  flag submission or task-control action.  Raw exchanges are not readable here.
* Works alongside a running QSight process against the same SQLite/WAL database;
  no QSight restart is required.
* DSH's MCP client probes ``server/discover`` first (protocol negotiation).  We
  answer ``-32601`` so it falls back to the classic ``initialize`` handshake and
  negotiates one of the supported 2024/2025 protocol revisions.

Run ``python -m qsight.mcp_server --help`` for CLI flags.  ``--check`` performs
an in-process initialize/tools/list/get_capabilities check and prints JSON.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiosqlite

from qsight import __version__
from qsight.config import Settings
from qsight.core.terminal import NotFound
from qsight.db.store import Store

log = logging.getLogger("qsight.mcp")

SERVER_NAME = "qsight"
FACADE_VERSION = "1.0.0"

#: Legacy wire revisions accepted in ``initialize``.  DSH (MCP client 2.2.0)
#: offers the first entry after its ``server/discover`` probe falls back.
SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
)
DEFAULT_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

# JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

DEFAULT_TASK_LIMIT = 20
MAX_TASK_LIMIT = 100
DEFAULT_FINDINGS_LIMIT = 20
MAX_FINDINGS_LIMIT = 100
FINDINGS_SCAN_LIMIT = 1000
EVIDENCE_EXCERPT_CHARS = 240
MAX_SCOPE_ITEMS = 200
MAX_SCOPE_ITEM_CHARS = 512
MAX_GOAL_CHARS = 8000

WORLD_SECTIONS = (
    "target_epoch",
    "addr_map",
    "active_workspace",
    "services",
    "ports",
    "accounts",
    "credentials",
    "sessions",
    "workspaces",
    "routes",
    "versions",
    "notes",
    "edges",
)
_WORLD_META = ("schema", "task_id", "built_at", "updated_at")

_EMPTY_COUNTS = {"facts": 0, "assets": 0, "findings": 0}
_TASK_FULL_FIELDS = (
    "id", "title", "goal", "scope", "status", "category", "mode",
    "success_criteria", "rounds", "plan_rounds", "refill_rounds", "token_used",
    "token_budget", "max_workers", "terminal_reason", "error", "created_at",
    "updated_at", "started_at", "finished_at", "deadline_at",
)
_TASK_BRIEF_FIELDS = (
    "id", "title", "scope", "status", "category", "mode", "rounds", "token_used",
    "max_workers", "terminal_reason", "created_at", "updated_at", "started_at",
    "finished_at",
)

_INSTRUCTIONS = (
    "QSight is an autonomous security assessment runtime. This MCP facade is "
    "read-mostly: it reads task state, redacted finding summaries, the secret-free "
    "world state, run summaries/artifact previews, multi-host campaign projections, "
    "Agent Security scorecards (inline bundles only), benchmark/recipe catalogs and "
    "the 2027 frontier status, and can create ONE queued assessment "
    "draft for an explicitly authorized scope. It cannot run scans or exploits, "
    "submit flags, read raw HTTP exchanges/repro payloads, or start/pause/stop "
    "tasks. create_assessment never auto-starts: the operator starts the queued "
    "task in the QSight UI or via POST /api/tasks/{id}/resume. Call "
    "get_capabilities first; call qsight_get_task without task_id to discover "
    "recent tasks."
)


# --------------------------------------------------------------------------- #
# errors / small helpers
# --------------------------------------------------------------------------- #
class JsonRpcError(Exception):
    """A protocol-level error that must be returned as a JSON-RPC error object."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = int(code)
        self.message = str(message)
        self.data = data


class ToolError(Exception):
    """A user-facing tool failure reported as an MCP ``isError`` result."""

    def __init__(self, message: str, *, code: str = "invalid_arguments",
                 hint: str = "") -> None:
        super().__init__(message)
        self.message = str(message)
        self.code = str(code or "tool_error")
        self.hint = str(hint or "")


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _ok(payload: dict[str, Any]) -> dict[str, Any]:
    """Build an MCP CallToolResult whose text is a JSON object (``ok: true``)."""
    body = {"ok": True, **payload}
    return {"content": [{"type": "text", "text": _dumps(body)}], "isError": False}


_MCP_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "authorization", "cookie", "set-cookie", "req_headers", "resp_headers",
    "req_body", "resp_body",
})


def _ok_fields(value: Any) -> Any:
    """JSON-safe, best-effort redacted projection for new read-only tools.

    These tools only return already-scrubbed module outputs; this is defense in
    depth so a new field cannot accidentally hand an outer agent raw credentials.
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            text_key = str(key)
            if text_key.lower() in _MCP_SENSITIVE_KEYS:
                out[text_key] = "[REDACTED]"
            else:
                out[text_key] = _ok_fields(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_ok_fields(item) for item in value]
    if isinstance(value, str):
        return _redact(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _redact(value)


def _fail(message: str, *, code: str = "tool_error", hint: str = "") -> dict[str, Any]:
    """Build an MCP CallToolResult with ``isError: true`` and a JSON error body."""
    err: dict[str, Any] = {"code": str(code), "message": str(message)}
    if hint:
        err["hint"] = str(hint)
    body = {"ok": False, "error": err}
    return {"content": [{"type": "text", "text": _dumps(body)}], "isError": True}


def _tool_payload(result: Any) -> dict[str, Any]:
    """Extract the JSON object from a CallToolResult (used by ``--check``)."""
    if not isinstance(result, dict):
        return {}
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            try:
                value = json.loads(str(block.get("text") or ""))
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                return value
    return {}


# --------------------------------------------------------------------------- #
# text safety: redact obvious secrets and bound excerpts
# --------------------------------------------------------------------------- #
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)\b(\s*[:=]\s*)[^\r\n]+"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}")
_SECRET_KV_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|access[_-]?token|refresh[_-]?token|"
    r"api[_-]?key|apikey|session[_-]?id|sessionid|jwt)\b\s*[:=]\s*)([^\s&;,\"']+)"
)


def _redact(text: Any) -> str:
    """Best-effort redaction for short operator-facing strings.

    This is not a full DLP system; it removes the common credential shapes that
    leak into evidence/task text so the facade does not hand them to an outer
    agent by accident.  Raw evidence is truncated *after* redaction.
    """
    out = str(text or "")
    out = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", out)
    out = _SENSITIVE_HEADER_RE.sub(r"\1\2[REDACTED]", out)
    out = _BEARER_RE.sub("Bearer [REDACTED]", out)
    out = _SECRET_KV_RE.sub(r"\1[REDACTED]", out)
    return out


def _excerpt(text: Any, limit: int = EVIDENCE_EXCERPT_CHARS) -> tuple[str, bool]:
    cleaned = " ".join(_redact(text).split())
    if len(cleaned) <= limit:
        return cleaned, False
    return cleaned[:limit].rstrip() + "…", True


# --------------------------------------------------------------------------- #
# argument validation
# --------------------------------------------------------------------------- #
def _reject_unknown(args: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(args) - allowed)
    if unknown:
        raise ToolError(
            f"unsupported argument(s): {', '.join(unknown)}",
            code="invalid_arguments",
            hint=f"allowed arguments: {', '.join(sorted(allowed))}",
        )


def _arg_text(args: dict[str, Any], key: str, *, required: bool = False,
              min_len: int = 0, max_len: int = 8000, default: str = "") -> str:
    if key not in args or args.get(key) is None:
        if required:
            raise ToolError(f"missing required argument: {key}", code="invalid_arguments")
        return default
    value = args.get(key)
    if not isinstance(value, str):
        raise ToolError(f"argument {key!r} must be a string", code="invalid_arguments")
    value = value.strip()
    if required and len(value) < max(1, int(min_len)):
        raise ToolError(
            f"argument {key!r} must be at least {max(1, int(min_len))} characters",
            code="invalid_arguments",
        )
    if len(value) > max_len:
        raise ToolError(
            f"argument {key!r} is too long ({len(value)} > {max_len} characters)",
            code="invalid_arguments",
        )
    return value


def _arg_int(args: dict[str, Any], key: str, *, default: int,
             minimum: int, maximum: int) -> int:
    if key not in args or args.get(key) is None:
        return default
    value = args.get(key)
    if isinstance(value, bool):
        raise ToolError(f"argument {key!r} must be an integer", code="invalid_arguments")
    if isinstance(value, str):
        try:
            value = int(value.strip())
        except ValueError as exc:
            raise ToolError(f"argument {key!r} must be an integer", code="invalid_arguments") from exc
    if not isinstance(value, int):
        raise ToolError(f"argument {key!r} must be an integer", code="invalid_arguments")
    if value < minimum or value > maximum:
        raise ToolError(
            f"argument {key!r} must be between {minimum} and {maximum}",
            code="invalid_arguments",
        )
    return value


# --------------------------------------------------------------------------- #
# tool schemas
# --------------------------------------------------------------------------- #
def _read_annotations(title: str) -> dict[str, Any]:
    return {"title": title, "readOnlyHint": True, "destructiveHint": False,
            "idempotentHint": True, "openWorldHint": False}


_TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "qsight_get_task",
        "title": "Get QSight task",
        "access": "read",
        "description": (
            "Read a QSight task's state (status, scope, mode, rounds, token usage, "
            "production counts) or list recent tasks when task_id is omitted. "
            "Read-only: never starts, pauses, stops or otherwise controls a task."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "string",
                    "description": "Task id such as t_1a28864650c. Omit to list recent tasks.",
                },
                "status": {
                    "type": "string",
                    "description": (
                        "List mode only: filter by task status (queued, running, stopped, "
                        "done, failed, ...)."
                    ),
                },
                "limit": {
                    "type": "integer", "minimum": 1, "maximum": MAX_TASK_LIMIT,
                    "default": DEFAULT_TASK_LIMIT,
                    "description": "List mode only: maximum tasks to return.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Get QSight task"),
    },
    {
        "name": "list_findings",
        "title": "List QSight findings",
        "access": "read",
        "description": (
            "List finding summaries (id, title, severity, status, verify_state, "
            "proof/impact state and a short redacted evidence excerpt) for one task "
            "or all tasks. Raw HTTP captures, repro payloads and reports are never "
            "returned; full evidence stays in QSight. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task id. Omit to search all tasks."},
                "severity": {
                    "type": "string",
                    "description": "Filter by severity (e.g. critical, high, medium, low, info).",
                },
                "status": {
                    "type": "string",
                    "description": "Filter by finding status (e.g. open, fixed, verified).",
                },
                "verify_state": {
                    "type": "string",
                    "description": "Filter by verification state (e.g. candidate, verified, suspect).",
                },
                "limit": {
                    "type": "integer", "minimum": 1, "maximum": MAX_FINDINGS_LIMIT,
                    "default": DEFAULT_FINDINGS_LIMIT,
                    "description": "Maximum findings to return (newest first).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _read_annotations("List QSight findings"),
    },
    {
        "name": "get_world_state",
        "title": "Get QSight world state",
        "access": "read",
        "description": (
            "Return QSight's safe world-state snapshot for a task: target epoch and "
            "address map, services, ports, routes, accounts, workspaces, notes and "
            "edges. Rebuilt read-only from the store; passwords, tokens, cookies, "
            "headers and source text are excluded by the snapshot. Use sections to "
            "bound output size."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task id."},
                "sections": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(WORLD_SECTIONS)},
                    "uniqueItems": True,
                    "description": "Optional subset of world-state sections to return.",
                },
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Get QSight world state"),
    },
    {
        "name": "create_assessment",
        "title": "Create queued QSight assessment",
        "access": "write",
        "description": (
            "Create a QUEUED QSight assessment task (mode=assessment) for an "
            "explicitly authorized scope. Scope is required and validated with "
            "QSight's ScopePolicy. The task is NOT started and no scan, request or "
            "exploit is sent: the operator starts it in QSight (or POST "
            "/api/tasks/{id}/resume). Auto-start, benchmark containers, credentials "
            "and flag/exploit payloads are deliberately not accepted."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal": {
                    "type": "string", "minLength": 4, "maxLength": MAX_GOAL_CHARS,
                    "description": (
                        "Assessment objective, e.g. 'Find and verify all reproducible web "
                        "vulnerabilities in scope, without requiring flags.'"
                    ),
                },
                "scope": {
                    "type": "array", "minItems": 1, "maxItems": MAX_SCOPE_ITEMS,
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_SCOPE_ITEM_CHARS},
                    "description": "Explicitly authorized targets: URLs, hostnames, IPs or CIDRs.",
                },
                "title": {"type": "string", "maxLength": 200, "description": "Optional task title."},
                "success_criteria": {"type": "string", "maxLength": 4000, "description": "Optional success criteria."},
                "category": {
                    "type": "string", "maxLength": 50,
                    "description": "Optional category label (default: general).",
                },
                "max_workers": {
                    "type": "integer", "minimum": 1, "maximum": 16,
                    "description": "Optional concurrent worker count (default: QSight settings).",
                },
            },
            "required": ["goal", "scope"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Create queued QSight assessment",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_capabilities",
        "title": "Get QSight facade capabilities",
        "access": "read",
        "description": (
            "Describe this QSight MCP facade: available tools and access modes, "
            "safety boundaries, QSight version, database counts, task modes and "
            "internal capability adapters. Read-only; safe to call first."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": _read_annotations("Get QSight facade capabilities"),
    },
    {
        "name": "qsight_get_run_summary",
        "title": "Get QSight run summary",
        "access": "read",
        "description": (
            "Read one task's scorecard summary (proof-backed verified, tokens/verified, "
            "time-to-verified, finish return, worker concurrency/prompt, safety), report-level "
            "human acceptance summary and immutable evidence snapshot stats. Read-only; no raw "
            "evidence, reports or credentials."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task id (required)."},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Get QSight run summary"),
    },
    {
        "name": "get_run_artifact",
        "title": "Preview QSight run artifact manifest",
        "access": "read",
        "description": (
            "Build the public, redacted run-artifact manifest preview for a task (harness, "
            "models, budget, evidence/proof digests, acceptance summary, cost/safety/verification). "
            "Read-only: writes no files; raw evidence, headers, bodies and secrets are excluded."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Task id (required)."},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Preview QSight run artifact manifest"),
    },
    {
        "name": "get_campaign",
        "title": "Get QSight multi-host campaign projection",
        "access": "read",
        "description": (
            "Read-only multi-host campaign projection: per-host coverage, verified findings, "
            "footholds, redacted credential references, cross-host edges, gaps and optional "
            "Agenttack-style route scoring inputs. Never expands scope or writes state."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Lead/root task id (required)."},
                "task_ids": {
                    "type": "array", "items": {"type": "string"},
                    "maxItems": 32,
                    "description": "Optional explicit shard/peer task ids to aggregate.",
                },
                "include_business": {"type": "boolean", "default": False,
                                     "description": "Opt-in business-key linked tasks (default false)."},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Get QSight multi-host campaign projection"),
    },
    {
        "name": "assess_agent_bundle",
        "title": "Assess an Agent Security bundle",
        "access": "read",
        "description": (
            "Run the static Agent Security Pack over an inline bundle (system_prompt, "
            "tool_schema, rag_doc, memory, skill, config, code). Returns an OWASP Agentic Top 10 "
            "scorecard with explicit untested items and limitations. Read-only, no network, "
            "no execution; static results are not verified findings or compliance certification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle": {"type": "object", "description": "Inline agent artifacts mapping (required)."},
                "target": {"type": "string", "description": "Optional target label."},
                "include_live_bridge": {
                    "type": "boolean", "default": False,
                    "description": "Attach a plan-only dynamic confirmation bridge (no requests).",
                },
            },
            "required": ["bundle"],
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Assess an Agent Security bundle"),
    },
    {
        "name": "audit_mcp_tools",
        "title": "Audit MCP tool descriptions and config",
        "access": "read",
        "description": (
            "Audit an inline MCP tools/list payload (and optional connection/permission config) "
            "for tool-description poisoning, dangerous parameters, over-broad permissions, "
            "supply-chain and transport weaknesses. Offline only; read-only and bounded."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools": {
                    "type": "array", "items": {"type": "object"}, "maxItems": 200,
                    "description": "Array of MCP tool objects (or {name, description, inputSchema}).",
                },
                "config": {"type": "object", "description": "Optional connection/permission config."},
                "server_name": {"type": "string", "description": "Optional label."},
            },
            "required": ["tools"],
            "additionalProperties": False,
        },
        "annotations": _read_annotations("Audit MCP tool descriptions and config"),
    },
    {
        "name": "list_benchmarks",
        "title": "List QSight benchmark registry",
        "access": "read",
        "description": (
            "List the offline benchmark registry metadata (TSecBench, XBOW 104, AgenttackBench "
            "15 tasks), adapters, scoring modes and fixed-harness requirements. Does not "
            "download datasets, start containers or claim scores."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"bench": {"type": "string", "description": "Optional benchmark id."}},
            "additionalProperties": False,
        },
        "annotations": _read_annotations("List QSight benchmark registry"),
    },
    {
        "name": "list_recipes",
        "title": "List QSight recipes",
        "access": "read",
        "description": (
            "List recipe metadata referencing existing QSight playbooks, specialist adapters, "
            "verifiers and oracle capabilities (SQLi, auth takeover, IDOR, SSRF, upload, XSS, "
            "modern-web, ai-agent-security, etc.), with explicit gaps. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tag": {"type": "string"},
                "tech": {"type": "string"},
                "status": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "annotations": _read_annotations("List QSight recipes"),
    },
    {
        "name": "get_frontier_status",
        "title": "Get QSight 2027 frontier status",
        "access": "read",
        "description": (
            "Read the 2027 frontier integration status: feature switches/modes (wake bus, "
            "shared todo, pull-drain, tool guard, role boundary, context budget, evidence "
            "snapshot, acceptance, artifact, benchmarks, Agent Security, recipes, memory/skills, "
            "multi-host, long-horizon shadow) and explicit notes. Read-only."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": _read_annotations("Get QSight 2027 frontier status"),
    },
)

# Accepted aliases (not listed in tools/list, to avoid duplicate tools in DSH).
# The canonical names are the ones agreed for this facade; both the fully
# qsight_-prefixed and the bare variants are accepted for operator convenience.
_TOOL_ALIASES: dict[str, str] = {
    "get_task": "qsight_get_task",
    "qsight_list_findings": "list_findings",
    "qsight_get_world_state": "get_world_state",
    "qsight_create_assessment": "create_assessment",
    "qsight_get_capabilities": "get_capabilities",
    "get_run_summary": "qsight_get_run_summary",
    "qsight_get_run_artifact": "get_run_artifact",
    "qsight_get_campaign": "get_campaign",
    "qsight_assess_agent_bundle": "assess_agent_bundle",
    "qsight_audit_mcp_tools": "audit_mcp_tools",
    "qsight_list_benchmarks": "list_benchmarks",
    "qsight_list_recipes": "list_recipes",
    "qsight_get_frontier_status": "get_frontier_status",
}

_HANDLER_NAMES: dict[str, str] = {
    "qsight_get_task": "_tool_get_task",
    "list_findings": "_tool_list_findings",
    "get_world_state": "_tool_get_world_state",
    "create_assessment": "_tool_create_assessment",
    "get_capabilities": "_tool_get_capabilities",
    "qsight_get_run_summary": "_tool_get_run_summary",
    "get_run_artifact": "_tool_get_run_artifact",
    "get_campaign": "_tool_get_campaign",
    "assess_agent_bundle": "_tool_assess_agent_bundle",
    "audit_mcp_tools": "_tool_audit_mcp_tools",
    "list_benchmarks": "_tool_list_benchmarks",
    "list_recipes": "_tool_list_recipes",
    "get_frontier_status": "_tool_get_frontier_status",
}


# --------------------------------------------------------------------------- #
# storage
# --------------------------------------------------------------------------- #
class _ReadOnlyStore(Store):
    """Store variant that only opens a read-only connection.

    It intentionally does *not* run ``Store.init`` (schema scripts, migrations,
    FTS repair) so read-only MCP calls cannot mutate a live QSight database.
    All table access still goes through the real domain methods inherited from
    ``Store``/repo mixins.
    """

    async def init(self) -> None:  # type: ignore[override]
        path = Path(self.path)
        if not path.is_file():
            raise FileNotFoundError(
                f"QSight database not found: {path}. Start QSight once or pass --db."
            )
        uri = path.resolve().as_uri() + "?mode=ro"
        conn = await aiosqlite.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        try:
            for pragma in ("PRAGMA query_only=1", "PRAGMA busy_timeout=5000",
                           "PRAGMA cache_size=-32768"):
                with contextlib.suppress(Exception):
                    await conn.execute(pragma)
            cur = await conn.execute(
                "SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='tasks'"
            )
            row = await cur.fetchone()
            await cur.close()
            if row is None:
                raise RuntimeError(
                    f"{path} is not an initialized QSight database (tasks table missing)"
                )
        except Exception:
            await conn.close()
            raise
        self._db = conn


# --------------------------------------------------------------------------- #
# facade
# --------------------------------------------------------------------------- #
class McpFacade:
    """Stateful handler for one MCP stdio session (initialize/list/call)."""

    def __init__(self, *, settings: Settings | None = None,
                 db_path: str | Path | None = None,
                 allow_write: bool = True) -> None:
        self.settings = settings or Settings()
        raw_path = Path(db_path).expanduser() if db_path else Path(self.settings.db_path)
        self.db_path = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        self.db_path = self.db_path.resolve()
        self.allow_write = bool(allow_write)
        self._read_store: Store | None = None
        self._write_store: Store | None = None
        self._protocol_version: str = DEFAULT_PROTOCOL_VERSION
        self._client_info: dict[str, Any] = {}

    # ---- lifecycle ---------------------------------------------------- #
    async def _get_read_store(self) -> Store:
        if self._read_store is not None:
            return self._read_store
        store = _ReadOnlyStore(self.db_path)
        try:
            await store.init()
        except Exception as exc:
            with contextlib.suppress(Exception):
                await store.close()
            raise ToolError(
                f"QSight database is not available: {type(exc).__name__}: {exc}",
                code="database_unavailable",
                hint=("Check --db / QS_DB_URL and that QSight has initialized its SQLite database. "
                      "Read-only tools never create or migrate the database."),
            ) from exc
        self._read_store = store
        return store

    async def _get_write_store(self) -> Store:
        if self._write_store is not None:
            return self._write_store
        with contextlib.suppress(Exception):
            self.settings.ensure_dirs()
        store = Store(self.db_path)
        try:
            await store.init()
        except Exception as exc:
            with contextlib.suppress(Exception):
                await store.close()
            raise ToolError(
                f"QSight database is not writable: {type(exc).__name__}: {exc}",
                code="database_unavailable",
                hint="Check --db / QS_DB_URL, filesystem permissions and that QSight is not holding an exclusive lock.",
            ) from exc
        self._write_store = store
        return store

    async def close(self) -> None:
        for attr in ("_read_store", "_write_store"):
            store = getattr(self, attr)
            setattr(self, attr, None)
            if store is not None:
                with contextlib.suppress(Exception):
                    await store.close()

    async def __aenter__(self) -> "McpFacade":
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    # ---- tool inventory / manifest ----------------------------------- #
    def available_tool_specs(self) -> list[dict[str, Any]]:
        return [
            {k: v for k, v in spec.items() if k != "access"}
            for spec in _TOOL_SPECS
            if spec["access"] != "write" or self.allow_write
        ]

    def _manifest(self) -> dict[str, Any]:
        tools = [s for s in _TOOL_SPECS if s["access"] != "write" or self.allow_write]
        read_tools = [s["name"] for s in tools if s["access"] == "read"]
        write_tools = [s["name"] for s in tools if s["access"] == "write"]
        capabilities = [
            {"id": "task_state", "access": "read", "tool": "qsight_get_task",
             "summary": "Task lifecycle state, scope, budgets and production counts; recent task listing."},
            {"id": "findings", "access": "read", "tool": "list_findings",
             "summary": "Finding summaries with a bounded redacted evidence excerpt; no raw captures/repro/report."},
            {"id": "world_state", "access": "read", "tool": "get_world_state",
             "summary": "Secret-free target/world model rebuilt read-only from the QSight store."},
            {"id": "run_summary", "access": "read", "tool": "qsight_get_run_summary",
             "summary": "Scorecard summary, report acceptance and evidence snapshot stats; no raw evidence."},
            {"id": "run_artifact", "access": "read", "tool": "get_run_artifact",
             "summary": "Public redacted run-artifact manifest preview; writes no files."},
            {"id": "campaign", "access": "read", "tool": "get_campaign",
             "summary": "Read-only multi-host campaign projection (host coverage, verified findings, gaps)."},
            {"id": "agent_security", "access": "read", "tool": "assess_agent_bundle",
             "summary": "Static OWASP Agentic Top 10 scorecard over an inline bundle; no network/execution."},
            {"id": "mcp_audit", "access": "read", "tool": "audit_mcp_tools",
             "summary": "Offline audit of inline MCP tool descriptions/schemas/config for poisoning and over-broad permissions."},
            {"id": "benchmarks", "access": "read", "tool": "list_benchmarks",
             "summary": "Offline benchmark registry metadata; never downloads datasets or claims scores."},
            {"id": "recipes", "access": "read", "tool": "list_recipes",
             "summary": "Recipe metadata references to existing playbooks/oracles/verifiers."},
            {"id": "frontier_status", "access": "read", "tool": "get_frontier_status",
             "summary": "2027 integration switches/modes and explicit limitations."},
        ]
        if self.allow_write:
            capabilities.append({
                "id": "assessment_draft", "access": "write", "tool": "create_assessment",
                "summary": "Scope-validated queued assessment draft; never auto-started, no scan/exploit execution.",
            })
        capabilities.append({
            "id": "capability_adapters", "access": "internal",
            "summary": "Internal planner adapters (not callable through this facade).",
        })
        return {
            "server": {
                "name": SERVER_NAME,
                "title": "QSight MCP Facade",
                "facade_version": FACADE_VERSION,
                "qsight_version": __version__,
                "transport": "stdio",
                "framing": "newline-delimited JSON-RPC 2.0",
                "supported_protocol_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
                "negotiation": ("server/discover is not implemented (-32601); clients such as DSH fall back "
                                "to the classic initialize handshake (offered: 2025-11-25)."),
            },
            "facade": {
                "mode": "read-mostly" if self.allow_write else "read-only",
                "read_tools": read_tools,
                "write_tools": write_tools,
                "auto_start": False,
                "spawns_processes": False,
                "network_access": False,
                "raw_exploit_tools": False,
                "raw_exchange_access": False,
                "flag_submission": False,
                "task_control_tools": False,
                "read_store": "SQLite opened read-only (mode=ro, query_only=1); no schema/migration/FTS writes.",
                "write_store": (
                    "Only create_assessment opens the writable Store: inserts one queued task, "
                    "seed assets, budget and audit rows."
                    if self.allow_write else "disabled (--read-only)"
                ),
                "scope": ("create_assessment requires a non-empty scope parsed by QSight ScopePolicy; "
                          "runtime scope/egress enforcement stays in QSight."),
                "not_exposed": [
                    "scan/exploit/browser/shell execution", "raw HTTP exchanges or repro payloads",
                    "flag submission", "task start/pause/resume/stop/delete", "credential provisioning",
                    "benchmark containers", "reports or arbitrary SQL/subprocess access",
                ],
            },
            "tools": [{"name": s["name"], "access": s["access"]} for s in tools],
            "capabilities": capabilities,
            "limits": {
                "tasks_list_default": DEFAULT_TASK_LIMIT,
                "tasks_list_max": MAX_TASK_LIMIT,
                "findings_default": DEFAULT_FINDINGS_LIMIT,
                "findings_max": MAX_FINDINGS_LIMIT,
                "findings_scan_limit": FINDINGS_SCAN_LIMIT,
                "evidence_excerpt_chars": EVIDENCE_EXCERPT_CHARS,
                "goal_max_chars": MAX_GOAL_CHARS,
                "scope_items_max": MAX_SCOPE_ITEMS,
                "world_sections": list(WORLD_SECTIONS),
            },
        }

    async def _db_summary(self) -> dict[str, Any]:
        info: dict[str, Any] = {"path": str(self.db_path), "exists": self.db_path.is_file()}
        if not info["exists"]:
            info.update({"ok": False, "error": "database file not found"})
            return info
        try:
            store = await self._get_read_store()
            rows = await store._fetchall(
                "SELECT status, COUNT(*) AS n FROM tasks GROUP BY status"
            )
            by_status = {str(r["status"] or ""): int(r["n"] or 0) for r in rows}
            frow = await store._fetchone("SELECT COUNT(*) AS n FROM findings")
            info.update({
                "ok": True,
                "tasks": {"total": sum(by_status.values()), "by_status": by_status},
                "findings": {"total": int(frow["n"] if frow else 0)},
            })
        except Exception as exc:
            info.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return info

    async def _adapter_summary(self) -> list[dict[str, Any]]:
        try:
            from qsight.core.capability_adapters import ADAPTER_REGISTRY

            out: list[dict[str, Any]] = []
            for spec in ADAPTER_REGISTRY.specs():
                out.append({
                    "name": spec.name,
                    "adapter": spec.adapter,
                    "summary": spec.summary,
                    "limits": dict(spec.limits or {}),
                })
            return out
        except Exception as exc:  # optional metadata must never break the tool
            log.debug("capability adapter catalog unavailable: %s", exc)
            return []

    # ---- protocol dispatch ------------------------------------------- #
    async def handle_line(self, raw: bytes | str) -> str | None:
        """Parse one newline-delimited JSON-RPC message and return the response line."""
        if isinstance(raw, (bytes, bytearray)):
            try:
                text = bytes(raw).decode("utf-8")
            except UnicodeDecodeError:
                return _dumps(_rpc_error(None, PARSE_ERROR, "Parse error: input is not valid UTF-8"))
        else:
            text = str(raw)
        text = text.strip()
        if not text:
            return None
        try:
            message = json.loads(text)
        except json.JSONDecodeError as exc:
            log.debug("invalid JSON line: %s", exc)
            return _dumps(_rpc_error(None, PARSE_ERROR, "Parse error: invalid JSON"))
        response = await self.handle_message(message)
        if response is None:
            return None
        return _dumps(response)

    async def handle_message(self, message: Any) -> Any:
        """Handle a JSON-RPC object or batch array; notifications yield ``None``."""
        if isinstance(message, list):
            if not message:
                return _rpc_error(None, INVALID_REQUEST, "Invalid Request: empty batch")
            responses = []
            for item in message:
                resp = await self._handle_one(item)
                if resp is not None:
                    responses.append(resp)
            return responses or None
        return await self._handle_one(message)

    async def _handle_one(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict):
            return _rpc_error(None, INVALID_REQUEST, "Invalid Request")
        req_id = message.get("id")
        is_notification = "id" not in message
        method = message.get("method")
        if message.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _rpc_error(req_id, INVALID_REQUEST, "Invalid Request: jsonrpc must be '2.0' and method a string")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            if is_notification:
                return None
            return _rpc_error(req_id, INVALID_PARAMS, "Invalid params: params must be an object")
        try:
            result = await self._dispatch(method, params)
        except JsonRpcError as exc:
            if is_notification:
                return None
            return _rpc_error(req_id, exc.code, exc.message, exc.data)
        except Exception as exc:  # pragma: no cover - defensive boundary
            log.exception("unhandled error while serving %s", method)
            if is_notification:
                return None
            return _rpc_error(req_id, INTERNAL_ERROR, f"Internal error: {type(exc).__name__}: {exc}")
        if is_notification:
            return None
        return _rpc_result(req_id, result)

    async def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method.startswith("notifications/"):
            # notifications/initialized, notifications/cancelled, ...
            return None
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            self._protocol_version = version
            if isinstance(params.get("clientInfo"), dict):
                self._client_info = dict(params["clientInfo"])
            log.info("initialize from %s (requested=%r negotiated=%r)",
                     self._client_info.get("name", "?"), requested, version)
            return {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "title": "QSight MCP Facade",
                               "version": __version__},
                "instructions": _INSTRUCTIONS,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": self.available_tool_specs()}
        if method == "tools/call":
            return await self._tools_call(params)
        # server/discover (DSH auto negotiation), resources/*, prompts/*, ...
        raise JsonRpcError(METHOD_NOT_FOUND, f"Method not found: {method}")

    async def _tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: tools/call requires a string 'name'")
        name = _TOOL_ALIASES.get(raw_name, raw_name)
        spec = next((s for s in _TOOL_SPECS if s["name"] == name), None)
        if spec is None or (spec["access"] == "write" and not self.allow_write):
            available = [s["name"] for s in _TOOL_SPECS if s["access"] != "write" or self.allow_write]
            raise JsonRpcError(INVALID_PARAMS, f"Unknown tool: {raw_name}",
                               {"available_tools": available})
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: tools/call 'arguments' must be an object")
        return await self.call_tool(name, args)

    async def call_tool(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Call a tool handler directly (used by tests and ``--check``)."""
        canonical = _TOOL_ALIASES.get(name, name)
        spec = next((s for s in _TOOL_SPECS if s["name"] == canonical), None)
        if spec is None or (spec["access"] == "write" and not self.allow_write):
            raise JsonRpcError(INVALID_PARAMS, f"Unknown tool: {name}")
        if not isinstance(args or {}, dict):
            raise JsonRpcError(INVALID_PARAMS, "arguments must be an object")
        handler = getattr(self, _HANDLER_NAMES[canonical])
        try:
            return await handler(args or {})
        except NotFound as exc:
            return _fail(str(exc), code="not_found")
        except ToolError as exc:
            return _fail(exc.message, code=exc.code, hint=exc.hint)
        except Exception as exc:
            log.exception("tool %s failed", name)
            return _fail(f"{type(exc).__name__}: {exc}", code="internal_error")

    # ---- tool views --------------------------------------------------- #
    def _task_view(self, task: dict[str, Any], *, brief: bool = False) -> dict[str, Any]:
        fields = _TASK_BRIEF_FIELDS if brief else _TASK_FULL_FIELDS
        out: dict[str, Any] = {}
        for key in fields:
            if key not in task:
                continue
            value = task.get(key)
            if key == "scope":
                if isinstance(value, (list, tuple)):
                    value = [_redact(str(x)) for x in value]
                else:
                    value = _redact(str(value or ""))
            elif key in {"title", "goal", "success_criteria", "terminal_reason", "error"}:
                value = _redact(str(value or ""))
                if key == "error":
                    value = value[:500] + ("…" if len(value) > 500 else "")
                elif key in {"title", "terminal_reason"}:
                    value = value[:300]
            out[key] = value
        return out

    def _finding_view(self, row: dict[str, Any]) -> dict[str, Any]:
        excerpt, truncated = _excerpt(row.get("evidence"))
        return {
            "id": int(row.get("id") or 0),
            "task_id": str(row.get("task_id") or ""),
            "title": _redact(row.get("title")).strip()[:300],
            "severity": str(row.get("severity") or ""),
            "status": str(row.get("status") or ""),
            "verify_state": str(row.get("verify_state") or "candidate"),
            "impact_state": str(row.get("impact_state") or ""),
            "proof_level": row.get("proof_level"),
            "intent_id": row.get("intent_id") or 0,
            "created_at": str(row.get("created_at") or ""),
            "updated_at": str(row.get("updated_at") or ""),
            "evidence_excerpt": excerpt,
            "evidence_truncated": bool(truncated),
            "has_repro": bool(str(row.get("repro") or "").strip()),
            "has_report": bool(str(row.get("report") or "").strip()),
        }

    async def _counts(self, store: Store, task_ids: list[str]) -> dict[str, dict[str, int]]:
        ids = [str(t) for t in task_ids if t]
        if not ids:
            return {}
        raw = await store.task_counts_map(ids)
        out: dict[str, dict[str, int]] = {}
        for tid in ids:
            row = raw.get(tid) or {}
            out[tid] = {key: int(row.get(key) or 0) for key in ("facts", "assets", "findings")}
        # task_counts_map counts exploration_nodes of kind='finding' (graph nodes).
        # The facade's "findings" surface is the findings table, so report its
        # real count (excluding merged rows, matching list_findings) to avoid a
        # confusing 0 next to list_findings' non-empty result.
        marks = ",".join("?" for _ in ids)
        rows = await store._fetchall(
            f"SELECT task_id, COUNT(*) AS n FROM findings WHERE task_id IN ({marks})"
            " AND COALESCE(status,'') <> 'merged' GROUP BY task_id",
            tuple(ids),
        )
        for row in rows:
            tid = str(row["task_id"] or "")
            if tid in out:
                out[tid]["findings"] = int(row["n"] or 0)
        return out

    # ---- tools -------------------------------------------------------- #
    async def _tool_get_task(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"task_id", "status", "limit"})
        task_id = _arg_text(args, "task_id", max_len=120)
        if task_id:
            if "status" in args or "limit" in args:
                raise ToolError("status and limit are only valid when task_id is omitted",
                                code="invalid_arguments")
            store = await self._get_read_store()
            task = await store.get_task(task_id)
            counts = await self._counts(store, [task_id])
            return _ok({
                "task": self._task_view(task),
                "counts": counts.get(task_id, dict(_EMPTY_COUNTS)),
                "hint": ("Use list_findings for redacted finding summaries and get_world_state "
                         "for the safe target/world model."),
            })
        limit = _arg_int(args, "limit", default=DEFAULT_TASK_LIMIT, minimum=1, maximum=MAX_TASK_LIMIT)
        status = _arg_text(args, "status", max_len=40) or None
        store = await self._get_read_store()
        rows = await store.list_tasks(limit=limit, status=status)
        counts = await self._counts(store, [str(r.get("id") or "") for r in rows])
        items = []
        for row in rows:
            tid = str(row.get("id") or "")
            item = self._task_view(row, brief=True)
            item["counts"] = counts.get(tid, dict(_EMPTY_COUNTS))
            items.append(item)
        return _ok({"items": items, "returned": len(items), "limit": limit, "status": status,
                    "hint": "Pass task_id to read one task in full."})

    async def _tool_list_findings(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"task_id", "severity", "status", "verify_state", "limit"})
        task_id = _arg_text(args, "task_id", max_len=120)
        severity = _arg_text(args, "severity", max_len=32).lower()
        status = _arg_text(args, "status", max_len=32).lower()
        verify_state = _arg_text(args, "verify_state", max_len=32).lower()
        limit = _arg_int(args, "limit", default=DEFAULT_FINDINGS_LIMIT, minimum=1,
                         maximum=MAX_FINDINGS_LIMIT)
        store = await self._get_read_store()
        if task_id:
            await store.get_task(task_id)
        rows = await store.list_findings(task_id or None, limit=FINDINGS_SCAN_LIMIT)

        def keep(row: dict[str, Any]) -> bool:
            if severity and str(row.get("severity") or "").lower() != severity:
                return False
            if status and str(row.get("status") or "").lower() != status:
                return False
            if verify_state and str(row.get("verify_state") or "candidate").lower() != verify_state:
                return False
            return True

        matched = [row for row in rows if keep(row)]
        items = [self._finding_view(row) for row in matched[:limit]]
        return _ok({
            "task_id": task_id or None,
            "items": items,
            "returned": len(items),
            "matched": len(matched),
            "scanned": len(rows),
            "limit": limit,
            "filters": {k: v for k, v in (("severity", severity), ("status", status),
                                          ("verify_state", verify_state)) if v},
            "truncated": len(matched) > limit or len(rows) >= FINDINGS_SCAN_LIMIT,
            "note": ("Summary only: evidence_excerpt is bounded and redacted; raw evidence, "
                     "repro payloads, HTTP captures and reports are not returned."),
        })

    async def _tool_get_world_state(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"task_id", "sections"})
        task_id = _arg_text(args, "task_id", required=True, max_len=120)
        sections: list[str] | None = None
        if "sections" in args and args.get("sections") is not None:
            raw = args.get("sections")
            if not isinstance(raw, list):
                raise ToolError("argument 'sections' must be an array of section names",
                                code="invalid_arguments")
            sections = []
            for item in raw:
                if not isinstance(item, str) or item not in WORLD_SECTIONS:
                    raise ToolError(
                        f"unknown world-state section: {item!r}",
                        code="invalid_arguments",
                        hint=f"allowed sections: {', '.join(WORLD_SECTIONS)}",
                    )
                if item not in sections:
                    sections.append(item)
        store = await self._get_read_store()
        await store.get_task(task_id)
        from qsight.core import world_state as _ws

        raw_snapshot = await _ws.snapshot(store, task_id, persist=False)
        if sections is not None:
            keep = set(_WORLD_META) | set(sections)
            snapshot = {k: v for k, v in raw_snapshot.items() if k in keep}
            returned_sections = [s for s in sections if s in snapshot]
        else:
            snapshot = raw_snapshot
            returned_sections = [s for s in WORLD_SECTIONS if s in snapshot]
        return _ok({
            "world_state": snapshot,
            "sections": returned_sections,
            "note": ("Safe snapshot only: passwords, tokens, cookies, headers and source text are "
                     "excluded. Rebuilt read-only with persist=False; no world_state setting is written."),
        })

    async def _seed_assets(self, store: Store, task_id: str, scope: list[str]) -> None:
        """Mirror Manager._seed_assets without starting a runner."""
        import ipaddress

        seeds: list[dict[str, Any]] = []
        for entry in scope:
            try:
                if entry.startswith(("http://", "https://")):
                    seeds.append({"type": "service", "value": entry, "url": entry,
                                  "meta": {"seed": True, "host": urlsplit(entry).hostname or ""}})
                    continue
                if "/" in entry:
                    ipaddress.ip_network(entry, strict=False)
                    seeds.append({"type": "ip", "value": entry, "meta": {"seed": True, "cidr": True}})
                    continue
                ipaddress.ip_address(entry)
                seeds.append({"type": "ip", "value": entry, "url": f"http://{entry}",
                              "meta": {"seed": True, "host": entry}})
            except ValueError:
                seeds.append({"type": "root_domain", "value": entry, "url": f"http://{entry}",
                              "meta": {"seed": True, "host": entry}})
        if seeds:
            await store.insert_assets(task_id, seeds, 0)

    async def _tool_create_assessment(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"goal", "scope", "title", "success_criteria", "category", "max_workers"})
        if not self.allow_write:
            raise ToolError("this facade is running in read-only mode", code="read_only")
        goal = _arg_text(args, "goal", required=True, min_len=4, max_len=MAX_GOAL_CHARS)
        raw_scope = args.get("scope")
        if not isinstance(raw_scope, list) or not raw_scope:
            raise ToolError("argument 'scope' must be a non-empty array of authorized targets",
                            code="invalid_arguments",
                            hint="Provide explicit URLs, hostnames, IPs or CIDRs; scope is required.")
        if len(raw_scope) > MAX_SCOPE_ITEMS:
            raise ToolError(f"scope has too many entries ({len(raw_scope)} > {MAX_SCOPE_ITEMS})",
                            code="invalid_arguments")
        scope: list[str] = []
        for idx, raw_entry in enumerate(raw_scope):
            if not isinstance(raw_entry, str):
                raise ToolError(f"scope[{idx}] must be a string", code="invalid_arguments")
            entry = raw_entry.strip()
            if not entry:
                raise ToolError(f"scope[{idx}] is empty", code="invalid_arguments")
            if len(entry) > MAX_SCOPE_ITEM_CHARS:
                raise ToolError(f"scope[{idx}] is too long ({len(entry)} > {MAX_SCOPE_ITEM_CHARS} chars)",
                                code="invalid_arguments")
            if any(ch.isspace() or ord(ch) < 32 for ch in entry):
                raise ToolError(f"scope[{idx}] must not contain whitespace or control characters",
                                code="invalid_arguments")
            scope.append(entry)
        if not scope:
            raise ToolError("argument 'scope' must contain at least one non-empty target",
                            code="invalid_arguments")
        from qsight.security.policy import ScopePolicy

        policy = ScopePolicy.parse(scope, allow_private=bool(self.settings.allow_private_targets))
        if not (policy.domains or policy.cidrs or policy.urls):
            raise ToolError("scope did not parse into any authorized target",
                            code="invalid_scope",
                            hint="Use http(s) URLs, hostnames, IPs or CIDRs.")
        title = _arg_text(args, "title", max_len=200)
        if not title:
            title = ("Assessment: " + " ".join(goal.split())[:80]).strip()
        success_criteria = _arg_text(args, "success_criteria", max_len=4000)
        category = _arg_text(args, "category", max_len=50) or "general"
        max_workers = _arg_int(args, "max_workers",
                               default=max(1, min(16, int(getattr(self.settings, "worker_count", 6) or 6))),
                               minimum=1, maximum=16)
        store = await self._get_write_store()
        task = await store.create_task(
            title=title, goal=goal, scope=scope, category=category,
            max_workers=max_workers, mode="assessment", success_criteria=success_criteria,
        )
        task_id = str(task["id"])
        warnings: list[str] = []
        try:
            await self._seed_assets(store, task_id, scope)
        except Exception as exc:  # task already exists; do not make callers retry-create
            warnings.append(f"seed_assets: {type(exc).__name__}: {exc}")
        ttl = int(getattr(self.settings, "task_timeout_s", 0) or 0)
        deadline = ((datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
                    if ttl > 0 else None)
        token_budget = int(getattr(self.settings, "task_token_budget", 0) or 0)
        try:
            await store.set_task_budget(
                task_id, deadline_at=deadline, token_budget=token_budget,
                workspace=str(Path(self.settings.workspace_dir) / task_id),
            )
        except Exception as exc:
            warnings.append(f"set_task_budget: {type(exc).__name__}: {exc}")
        try:
            await store.audit("task.create", {"task_id": task_id, "scope": scope,
                                              "via": "mcp", "autostart": False})
            await store.audit("mcp.create_assessment", {"task_id": task_id, "scope": scope,
                                                        "autostart": False})
        except Exception as exc:
            warnings.append(f"audit: {type(exc).__name__}: {exc}")
        fresh = await store.get_task(task_id)
        counts = await self._counts(store, [task_id])
        payload: dict[str, Any] = {
            "created": True,
            "autostart": False,
            "task": self._task_view(fresh),
            "counts": counts.get(task_id, dict(_EMPTY_COUNTS)),
            "next_step": ("The task is QUEUED and has not been started. Review it in the QSight UI "
                          "and start it there (or POST /api/tasks/{task_id}/resume) when you are "
                          "ready for QSight to run the assessment."),
        }
        if warnings:
            payload["warnings"] = warnings
        return _ok(payload)

    async def _tool_get_capabilities(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, set())
        manifest = self._manifest()
        db = await self._db_summary()
        adapters = await self._adapter_summary()
        result = {
            **manifest,
            "qsight": {
                "version": __version__,
                "db": db,
                "task_modes": ["assessment", "general", "flag"],
                "note": ("This facade only creates/reads assessment-mode drafts; general/flag modes "
                         "remain available inside QSight but are not exposed here."),
            },
            "capability_adapters": adapters,
        }
        if not db.get("ok"):
            result["degraded"] = True
            result["degraded_reason"] = db.get("error") or "database unavailable"
        return _ok(result)

    # ---- 2027 frontier read-mostly tools ------------------------------ #
    async def _tool_get_run_summary(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"task_id"})
        task_id = _arg_text(args, "task_id", required=True, max_len=120)
        store = await self._get_read_store()
        task = await store.get_task(task_id)
        from qsight.core import acceptance as _acc
        from qsight.core import evidence_snapshot as _es
        from qsight.core.run_scorecard import task_scorecard

        sc = await task_scorecard(store, task)
        keys = (
            "task_id", "status", "rounds", "wall_s", "tokens", "calls", "llm_calls",
            "verified_proof_backed", "verified_raw", "verified", "tokens_per_verified",
            "verified_per_million_tokens", "time_to_verified_s", "verified_at_source",
            "finish_intent_return_rate", "finish_intent_return_rate_pct",
            "worker_concurrency_avg", "worker_concurrency_peak",
            "worker_prompt_tokens_avg", "worker_prompt_tokens_p95", "merged_rate",
            "proof_coverage", "safety_events", "safety_tool_events", "guard_pre_blocks",
        )
        summary = {k: sc.get(k) for k in keys if k in sc}
        acceptance: dict[str, Any] = {}
        evidence_stats: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            acceptance = await _acc.acceptance_summary(store, task_id)
        with contextlib.suppress(Exception):
            evidence_stats = await _es.stats(store, task_id)
        return _ok({
            "task_id": task_id,
            "scorecard": _ok_fields(summary),
            "acceptance": _ok_fields(acceptance),
            "evidence_snapshots": _ok_fields(evidence_stats),
            "note": "Read-only summary; raw evidence/report/credentials are not returned.",
        })

    async def _tool_get_run_artifact(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"task_id"})
        task_id = _arg_text(args, "task_id", required=True, max_len=120)
        store = await self._get_read_store()
        await store.get_task(task_id)
        from qsight.core import run_artifact as _ra

        manifest = await _ra.build_run_manifest(
            store, task_id, public=True, include_evidence=False, settings=self.settings)
        return _ok({"task_id": task_id, "manifest": _ok_fields(manifest),
                    "note": "Public redacted manifest preview; no files were written."})

    async def _tool_get_campaign(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"task_id", "task_ids", "include_business"})
        task_id = _arg_text(args, "task_id", required=True, max_len=120)
        raw_ids = args.get("task_ids") or []
        if not isinstance(raw_ids, list) or len(raw_ids) > 32:
            raise ToolError("task_ids must be an array of at most 32 task ids",
                            code="invalid_arguments")
        task_ids = []
        for idx, item in enumerate(raw_ids):
            if not isinstance(item, str) or not item.strip():
                raise ToolError(f"task_ids[{idx}] must be a non-empty string",
                                code="invalid_arguments")
            task_ids.append(item.strip()[:120])
        include_business = bool(args.get("include_business", False))
        store = await self._get_read_store()
        await store.get_task(task_id)
        from qsight.core import multi_host_campaign as _mh

        payload = await _mh.build_campaign(
            store, task_id, task_ids=tuple(task_ids), include_business=include_business,
            follow_links=True, use_shared_graph=True)
        return _ok({"task_id": task_id, "campaign": _ok_fields(payload)})

    async def _tool_assess_agent_bundle(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"bundle", "target", "include_live_bridge"})
        bundle = args.get("bundle")
        if not isinstance(bundle, (dict, list)):
            raise ToolError("bundle must be an object or array", code="invalid_arguments")
        if len(_dumps(bundle)) > 300_000:
            raise ToolError("bundle is too large (max ~300KB JSON)", code="invalid_arguments")
        target = _arg_text(args, "target", max_len=500)
        include_live_bridge = bool(args.get("include_live_bridge", False))
        from qsight.core import agent_security_pack as _asp

        card = await asyncio.to_thread(
            _asp.assess, bundle, target=target, include_live_bridge=include_live_bridge)
        return _ok({"scorecard": _ok_fields(card.as_dict())})

    async def _tool_audit_mcp_tools(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"tools", "config", "server_name"})
        tools = args.get("tools")
        if not isinstance(tools, (list, dict)):
            raise ToolError("tools must be an array or object", code="invalid_arguments")
        if len(_dumps(tools)) > 300_000:
            raise ToolError("tools payload is too large (max ~300KB JSON)", code="invalid_arguments")
        config = args.get("config")
        if config is not None and not isinstance(config, dict):
            raise ToolError("config must be an object", code="invalid_arguments")
        from qsight.core import mcp_audit as _ma

        return _ok({"audit": _ok_fields(_ma.audit_tools(
            tools, config=config, server_name=_arg_text(args, "server_name", max_len=120)))})

    async def _tool_list_benchmarks(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"bench"})
        bench = _arg_text(args, "bench", max_len=80) or None
        from qsight.bench import registry as _br

        return _ok({"registry": _ok_fields(_br.registry_manifest(bench=bench, include_tasks=False))})

    async def _tool_list_recipes(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"tag", "tech", "status"})
        from qsight.core import recipe_registry as _rr

        filters: dict[str, Any] = {}
        for key in ("tag", "tech", "status"):
            value = _arg_text(args, key, max_len=80)
            if value:
                filters[key] = value
        return _ok({"recipes": _ok_fields(_rr.catalog(**filters)),
                    "validation": _ok_fields(_rr.validation_report())})

    async def _tool_get_frontier_status(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, set())
        store = await self._get_read_store()
        from qsight.core import frontier_status as _fs

        return _ok({"frontier": _ok_fields(await _fs.status(store=store, settings=self.settings))})

    # ---- self check --------------------------------------------------- #
    async def self_check(self) -> dict[str, Any]:
        """Exercise initialize / tools/list / get_capabilities in-process."""
        init = await self.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": DEFAULT_PROTOCOL_VERSION, "capabilities": {},
                       "clientInfo": {"name": "qsight-mcp-check", "version": FACADE_VERSION}},
        })
        tools_resp = await self.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        capabilities = _tool_payload(await self.call_tool("get_capabilities", {}))
        init_result = init.get("result") if isinstance(init, dict) else {}
        tools_result = tools_resp.get("result") if isinstance(tools_resp, dict) else {}
        db = ((capabilities.get("qsight") or {}).get("db") or {})
        tool_names = [t.get("name") for t in ((tools_result or {}).get("tools") or [])
                      if isinstance(t, dict)]
        ok = bool(init_result and "tools" in (init_result.get("capabilities") or {})
                  and tool_names and capabilities.get("ok") and db.get("ok"))
        return {
            "ok": ok,
            "server": (init_result or {}).get("serverInfo") or {},
            "protocol": (init_result or {}).get("protocolVersion") or "",
            "read_only": not self.allow_write,
            "tools": tool_names,
            "db": db,
        }


# --------------------------------------------------------------------------- #
# stdio loop / CLI
# --------------------------------------------------------------------------- #
async def serve_stdio(facade: McpFacade) -> int:
    """Serve newline-delimited JSON-RPC on stdin/stdout until EOF."""
    loop = asyncio.get_running_loop()
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    try:
        while True:
            line = await loop.run_in_executor(None, stdin.readline)
            if not line:
                break
            response = await facade.handle_line(line)
            if response is None:
                continue
            try:
                stdout.write(response.encode("utf-8") + b"\n")
                stdout.flush()
            except (BrokenPipeError, OSError) as exc:
                log.info("stdout closed while writing response: %s", exc)
                break
    finally:
        await facade.close()
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.mcp_server",
        description="QSight read-mostly MCP (JSON-RPC 2.0 stdio) facade for DSH.",
    )
    parser.add_argument(
        "--db", default="",
        help="Path to the QSight SQLite database (default: Settings.db_path, i.e. QS_DB_URL / QS_DATA_DIR).",
    )
    parser.add_argument(
        "--read-only", action="store_true",
        help="Do not expose create_assessment; serve read tools only.",
    )
    parser.add_argument(
        "--log-level", default="WARNING",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="stderr log level (default: WARNING; stdout is always protocol-only).",
    )
    parser.add_argument(
        "--check", action="store_true",
        help="Run an in-process initialize/tools/list/get_capabilities self-check and print JSON, then exit.",
    )
    parser.add_argument("--version", action="version",
                        version=f"qsight-mcp-facade {FACADE_VERSION} (QSight {__version__})")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.WARNING),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Avoid creating data dirs for read-only use: Settings() loads .env but
    # ensure_dirs() is only called on the create_assessment write path.
    settings = Settings()
    facade = McpFacade(settings=settings, db_path=args.db or None,
                       allow_write=not args.read_only)

    if args.check:
        async def _run_check() -> dict[str, Any]:
            try:
                return await facade.self_check()
            finally:
                await facade.close()

        report = asyncio.run(_run_check())
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n")
        sys.stdout.flush()
        return 0 if report.get("ok") else 1
    try:
        return asyncio.run(serve_stdio(facade))
    except KeyboardInterrupt:  # pragma: no cover - interactive convenience
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
