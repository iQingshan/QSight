"""Unified tool guard / ledger (task-25).

QSight historically wrapped worker/planner tools with
``core.tools._instrument`` but several execution paths were added afterwards
(``subagent_run`` / ``fetch_output`` / MCP proxies / sidecar ``probe_http``).
This module provides a small, explicit pre-call guard + ledger layer that all
of those paths can share:

* **source classification** - builtin / mcp / plugin / shell / http / browser /
  custom (used for policy, records and diagnostics);
* **pre-call admission** - consults :mod:`qsight.core.role_policy` and, for
  bypass paths, the existing :mod:`qsight.core.safety_fence` (fail-closed);
* **ledger** - shadows would-block decisions as ``tool_runs`` rows and records
  normal MCP/custom/HTTP-bypass calls (which previously left no ``tool_runs``).

Three-state switch ``settings.tool_guard_mode``:

* ``off``      - disables guard source/ledger checks (an explicit
  ``role_boundary_mode`` still applies independently);
* ``shadow``   - record decisions only (default);
* ``enforce``  - block role-policy violations (in addition to the separate
  ``role_boundary_mode=enforce`` switch).

Existing safety fences are never downgraded: when a caller passes
``apply_existing=True`` the real ``safety_fence.preflight`` still runs and can
block regardless of guard mode.  The main ``_instrument`` path keeps its own
existing gate chain and only uses this module for role policy + ledger.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from qsight.core import role_policy as _rp

__all__ = [
    "DEFAULT_MODE",
    "MODES",
    "SOURCES",
    "GuardDecision",
    "admit",
    "actual_role",
    "classify_source",
    "classify_tool",
    "classify_tool_source",
    "get_source",
    "guard_call",
    "guard_mode",
    "guard_status",
    "guard_tool",
    "guarded_tool",
    "note_result",
    "pre_call",
    "record_guard",
    "record_result",
    "risk_for_tool",
    "source_for_tool",
    "tool_guard_mode",
    "tool_source",
]

SOURCES: tuple[str, ...] = (
    "builtin", "mcp", "plugin", "shell", "http", "browser", "custom",
)
MODES: tuple[str, ...] = ("off", "shadow", "enforce")
DEFAULT_MODE = "shadow"

_BROWSER_TOOLS = frozenset({"browse", "browser"})
_SHELL_TOOLS = frozenset({"bash", "service", "ssh_exec", "winrm_exec"})
_PLUGIN_TOOLS = frozenset({
    # build_capability_tools (tools_adapters)
    "graph_walk", "template_probe", "race_experiment", "blind_extract",
    # optional weapon layer (tools_arsenal)
    "ffuf_scan", "dalfox_scan", "httpx_probe", "subfinder_enum", "nuclei_scan",
})
_CUSTOM_TOOLS = frozenset({"subagent_run", "fetch_output"})
_HTTP_TOOLS = frozenset({
    "http_request", "web_fetch", "web_search", "probe_http",
    "probe_many", "probe_matrix", "probe_variants", "probe_format",
    "probe_api", "http_scan", "sqlmap_scan", "upload_file", "run_oracle",
    "run_authz_experiment", "session_open", "session_send", "session_list",
    "tcp_probe", "telnet_probe", "ws_probe", "graphql_introspect",
    "dns_recon", "port_scan", "smb_enum", "ldap_search", "tls_inspect",
    "html_extract", "diff_responses", "business_flow", "business_race",
    "identity_action", "identity_matrix", "verify_http", "verify_ssrf",
    "verify_session", "verify_takeover", "verify_business", "verify_timing",
    "verify_evm", "verify_sqli", "verify_idor", "verify_ssti", "oast_new", "oast_check",
    "mine_params", "vuln_matrix",
})


def tool_guard_mode(settings: Any = None) -> str:
    raw = str(getattr(settings, "tool_guard_mode", DEFAULT_MODE) or DEFAULT_MODE).strip().lower()
    return raw if raw in MODES else DEFAULT_MODE


def guard_mode(settings: Any = None) -> str:
    """Alias of :func:`tool_guard_mode`."""
    return tool_guard_mode(settings)


def mode(settings: Any = None) -> str:
    """Alias of :func:`tool_guard_mode`."""
    return tool_guard_mode(settings)


def actual_role(ctx: Any, default: str = "") -> str:
    """Resolve the real executing role (``ctx.extra['role']`` first)."""
    return _rp.actual_role(ctx, default=default)


def source_for_tool(name: Any, *, tool: Any = None,
                    metadata: Mapping[str, Any] | None = None) -> str:
    """Classify where a tool comes from.

    ``builtin`` is the default for QSight's own tool registry; ``mcp_*`` names
    and ``metadata.source`` overrides are honoured first.
    """
    tname = str(name or "").strip()
    meta: Mapping[str, Any] = metadata or {}
    if not meta and tool is not None:
        got = getattr(tool, "metadata", None)
        meta = got if isinstance(got, Mapping) else {}
    explicit = str(meta.get("source") or "").strip().lower()
    if explicit in SOURCES:
        return explicit
    if tname.startswith("mcp_") or bool(meta.get("mcp")):
        return "mcp"
    if tname in _BROWSER_TOOLS:
        return "browser"
    if tname in _SHELL_TOOLS:
        return "shell"
    if tname in _PLUGIN_TOOLS:
        return "plugin"
    if tname in _CUSTOM_TOOLS or tname.startswith("custom_"):
        return "custom"
    if tname in _HTTP_TOOLS:
        return "http"
    return "builtin"


def classify_source(name: Any, *, tool: Any = None,
                    metadata: Mapping[str, Any] | None = None) -> str:
    return source_for_tool(name, tool=tool, metadata=metadata)


def get_source(name: Any, *, tool: Any = None,
               metadata: Mapping[str, Any] | None = None) -> str:
    return source_for_tool(name, tool=tool, metadata=metadata)


def tool_source(name: Any, *, tool: Any = None,
                metadata: Mapping[str, Any] | None = None) -> str:
    return source_for_tool(name, tool=tool, metadata=metadata)


def risk_for_tool(tool: str, args: Mapping[str, Any] | None = None, *,
                  source: str = "", policy_tool: str = "") -> dict[str, Any]:
    """Classify a call's risk with the existing safety-fence classifier.

    The classifier is pure (no state), so calling it here does not consume
    quotas or create grants.  MCP calls are marked ``opaque_remote`` because the
    local classifier can only see their arguments, not what the remote server
    actually does.
    """
    name = str(policy_tool or tool or "")
    try:
        from qsight.core import safety_fence as _sf

        a = _sf.classify(name, dict(args or {}))
        return {
            "impact": str(getattr(a.impact, "value", a.impact) or ""),
            "kind": str(a.kind or ""),
            "state_changing": bool(getattr(a, "state_changing", False)),
            "mass": bool(getattr(a, "mass", False)),
            "target": str(getattr(a, "target", "") or "")[:120],
            "opaque_remote": str(source or "") == "mcp",
        }
    except Exception as exc:  # noqa: BLE001 - diagnostics must never break tool calls
        return {
            "impact": "unknown", "kind": "classify_error", "state_changing": False,
            "mass": False, "target": "", "opaque_remote": str(source or "") == "mcp",
            "error": f"{type(exc).__name__}",
        }


@dataclass(slots=True)
class GuardDecision:
    """Result of pre-call admission; also carried to :func:`note_result`."""

    allowed: bool = True
    tool: str = ""
    source: str = "builtin"
    role: str = ""
    mode: str = "off"
    role_mode: str = "off"
    would_block: bool = False
    blocked_by: str = ""
    reasons: list[str] = field(default_factory=list)
    risk: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    record_normal: bool = False
    recorded: bool = False


def _state(ctx: Any) -> dict[str, Any]:
    extra = getattr(ctx, "extra", None)
    if not isinstance(extra, dict):
        return {}
    state = extra.get("_tool_guard")
    if not isinstance(state, dict):
        state = {
            "calls": 0, "would_block": 0, "blocked": 0,
            "by_source": {}, "by_role": {}, "last": {},
        }
        extra["_tool_guard"] = state
    return state


async def _record_run(ctx: Any, *, tool: str, ok: bool, decision: str,
                      error: str = "", target: str = "", ms: int = 0) -> bool:
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    if store is None or not task_id:
        return False
    fn = getattr(store, "record_tool_run", None)
    if fn is None:
        return False
    try:
        await fn(
            task_id, int(getattr(ctx, "intent_id", 0) or 0), str(tool or ""),
            bool(ok), int(ms or 0), str(decision or "allow"),
            str(error or "")[:1000], str(target or "")[:120],
        )
        return True
    except Exception:  # noqa: BLE001 - ledger failure must not block tools
        return False


async def _record_anomaly(ctx: Any, d: GuardDecision) -> None:
    state = _state(ctx)
    if state:
        state["calls"] = int(state.get("calls") or 0) + 1
        state["would_block"] = int(state.get("would_block") or 0) + (1 if d.would_block else 0)
        state["blocked"] = int(state.get("blocked") or 0) + (0 if d.allowed else 1)
        by_source = state.setdefault("by_source", {})
        by_source[d.source] = int(by_source.get(d.source) or 0) + 1
        by_role = state.setdefault("by_role", {})
        by_role[d.role or "worker"] = int(by_role.get(d.role or "worker") or 0) + 1
        state["last"] = {
            "tool": d.tool, "source": d.source, "role": d.role,
            "mode": d.mode, "role_mode": d.role_mode,
            "allowed": bool(d.allowed), "would_block": bool(d.would_block),
            "blocked_by": d.blocked_by, "reasons": list(d.reasons)[:4],
        }
    reason = ";".join(d.reasons)[:800] or d.blocked_by or "role_policy"
    d.recorded = await _record_run(
        ctx, tool=d.tool, ok=False,
        decision="guard_shadow" if d.allowed else "guard_block",
        error=f"{d.blocked_by or 'guard'}:{reason}", target=d.source,
    )


async def _run_safety(ctx: Any, tool: str, args: Mapping[str, Any],
                      *, role: str) -> Any:
    from qsight.core import safety_fence as _sf

    try:
        return await _sf.preflight(ctx, tool, dict(args or {}), role=role or "worker")
    except Exception as exc:  # noqa: BLE001 - mirror _instrument fail-closed handling
        return _sf.fail_closed(ctx, tool, dict(args or {}), exc)


def _role_denied_message(d: GuardDecision, why: str) -> str:
    artifact = ""
    try:
        arts = _rp.required_artifacts(d.role)
        artifact = "；必需产物：" + "、".join(arts) if arts else ""
    except Exception:  # pragma: no cover
        pass
    return (
        f"[角色边界] 角色 `{d.role}` 不允许调用工具 `{d.tool}`（{why}）{artifact}。\n"
        "这是运行时硬边界，不是提示词约定。请改用本角色允许的工具；"
        "确实受阻时用 finish_intent(done=false, blocked_by=..., next_hint=...) 如实交回，"
        "不要用其它工具绕过。"
    )


async def admit(ctx: Any, tool: str, args: Mapping[str, Any] | None = None, *,
                role: str = "", tool_obj: Any = None, apply_existing: bool = False,
                policy_tool: str = "") -> GuardDecision:
    """Pre-call admission with role boundary + optional existing safety fence.

    ``apply_existing=True`` is for bypass paths (e.g. sidecar ``probe_http``):
    it runs the real ``safety_fence.preflight`` and can always block, even in
    ``shadow`` mode.  The main ``_instrument`` path passes ``False`` because it
    already runs the full existing gate chain itself.
    """
    settings = getattr(ctx, "settings", None)
    gmode = tool_guard_mode(settings)
    rmode = _rp.mode(settings)
    role_name = _rp.actual_role(ctx, default=role or "worker")
    src = source_for_tool(tool, tool=tool_obj)
    d = GuardDecision(tool=str(tool or ""), source=src, role=role_name,
                      mode=gmode, role_mode=rmode)
    if gmode == "off" and rmode == "off":
        return d

    role_denied = False
    role_why = ""
    if rmode != "off" and role_name:
        ok, why = _rp.check_tool_allowed(role_name, policy_tool or tool)
        if not ok:
            role_denied = True
            role_why = why
            d.reasons.append(why)
            d.would_block = True

    needs_risk = bool(
        apply_existing or role_denied or src in ("mcp", "custom")
        or str(tool) in {"fetch_output", "subagent_run", "probe_http"}
    )
    if needs_risk:
        d.risk = risk_for_tool(tool, args or {}, source=src, policy_tool=policy_tool)

    # Blocking decision: either switch being in enforce is enough (role policy
    # itself is disabled by role_boundary_mode=off).  Advisory + shadow records
    # only; existing safety fence is independent and still enforced below.
    if role_denied and (rmode == "enforce" or gmode == "enforce"):
        d.allowed = False
        d.blocked_by = "role_policy"
        d.message = _role_denied_message(d, role_why)

    if apply_existing and d.allowed:
        sf = await _run_safety(ctx, policy_tool or tool, args or {}, role=role_name)
        if not sf.allowed:
            d.allowed = False
            d.blocked_by = "safety_fence"
            d.reasons.append(f"safety:{getattr(sf, 'effect', '')}:{getattr(sf, 'reason', '')}")
            d.message = str(getattr(sf, "message", "") or "[已拦·安全围栏] 该动作被安全围栏拦截。")
        else:
            d.reasons.append(f"safety:{getattr(sf, 'effect', 'allow')}")

    d.record_normal = bool(
        gmode != "off" and d.allowed
        and (src in ("mcp", "custom")
             or str(tool) in {"fetch_output", "subagent_run", "probe_http"})
    )
    should_record = (not d.allowed) or (
        d.would_block and (gmode != "off" or rmode == "advisory")
    )
    if should_record:
        await _record_anomaly(ctx, d)
    return d


async def note_result(ctx: Any, decision: GuardDecision | None, *,
                      ms: int = 0, ok: bool = True, error: str = "") -> None:
    """Post-call ledger for tools that previously left no ``tool_runs`` row."""
    if decision is None or not isinstance(decision, GuardDecision):
        return
    if decision.mode == "off" or not decision.allowed or not decision.record_normal:
        return
    risk = decision.risk or {}
    meta = (
        f"guard:source={decision.source};role={decision.role};"
        f"risk={risk.get('impact') or '?'}/{risk.get('kind') or '?'}"
        + (";opaque_remote=true" if risk.get("opaque_remote") else "")
    )
    if error:
        meta += f";err={str(error)[:160]}"
    decision.recorded = await _record_run(
        ctx, tool=decision.tool, ok=ok, decision="allow", error=meta,
        target="", ms=ms,
    )


async def guard_call(ctx: Any, tool: str, args: Mapping[str, Any] | None,
                     fn: Callable[[], Awaitable[Any]], *, role: str = "",
                     tool_obj: Any = None, apply_existing: bool = False,
                     policy_tool: str = "") -> Any:
    """Unified pre/post wrapper for an arbitrary tool callable."""
    d = await admit(ctx, tool, args, role=role, tool_obj=tool_obj,
                    apply_existing=apply_existing, policy_tool=policy_tool)
    if not d.allowed:
        return d.message or (
            f"[角色边界] 角色 `{d.role}` 不允许调用工具 `{d.tool}`。"
        )
    started = time.monotonic()
    try:
        result = await fn()
    except BaseException as exc:
        await note_result(ctx, d, ms=int((time.monotonic() - started) * 1000),
                          ok=False, error=f"{type(exc).__name__}: {exc}")
        raise
    ok = not (isinstance(result, str) and result.lstrip().startswith("ERROR"))
    await note_result(ctx, d, ms=int((time.monotonic() - started) * 1000), ok=ok)
    return result


def guard_status(ctx: Any) -> dict[str, Any]:
    """Read-only diagnostic view of in-memory guard counters for ``ctx``."""
    extra = getattr(ctx, "extra", None)
    state = extra.get("_tool_guard") if isinstance(extra, dict) else None
    if not isinstance(state, dict):
        return {"calls": 0, "would_block": 0, "blocked": 0,
                "by_source": {}, "by_role": {}, "last": {}}
    return {
        "calls": int(state.get("calls") or 0),
        "would_block": int(state.get("would_block") or 0),
        "blocked": int(state.get("blocked") or 0),
        "by_source": dict(state.get("by_source") or {}),
        "by_role": dict(state.get("by_role") or {}),
        "last": dict(state.get("last") or {}),
    }


# Convenience aliases used by callers/tests.
pre_call = admit
record_result = note_result
record_guard = note_result
guarded_tool = guard_call
guard_tool = guard_call
classify_tool = source_for_tool
classify_tool_source = source_for_tool
