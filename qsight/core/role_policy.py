"""Runtime role policy for QSight workers (task-25).

The prompt/role layer in :mod:`qsight.core.roles` is intentionally additive: a
specialist gets extra prompt text and extra tools, but the worker core tools
(``http_request`` / ``bash`` / ``write_file`` ...) remain visible.  This module
adds a small, explicit **runtime** policy that can be consulted by the tool
guard before a tool actually runs:

* which tools a role may call (allow-list + explicit deny-list);
* whether the role is read-only / its write scope;
* which child roles it may spawn via ``subagent_run``;
* which handoff artifact it must produce (data source: ``role_handoff``).

Mode is controlled by ``settings.role_boundary_mode``:

* ``off``       - no policy checks at all;
* ``advisory``  - record would-block decisions, never block (default);
* ``enforce``   - deny tools / child roles outside the policy.

The module only uses pure data + lazy imports so it is safe to import from
``core.tool_guard`` / ``core.tools`` without creating import cycles.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Mapping

__all__ = [
    "COMMON_SAFE_TOOLS",
    "ROLE_POLICY_VERSION",
    "RolePolicy",
    "actual_role",
    "allowed_tools_for",
    "check_child_role",
    "check_tool_allowed",
    "child_roles_for",
    "get_policy",
    "is_tool_allowed",
    "mode",
    "normalize_role",
    "policy_for",
    "required_artifacts",
    "required_tools",
    "role_policy",
    "write_scope_for",
]

ROLE_POLICY_VERSION = 1

#: Tools every worker-facing role may use.  Deliberately limited to context /
#: evidence / write-back helpers: no shell, no arbitrary write, no upload.  The
#: role's explicit tool list from ``roles.tools_for`` adds its action surface.
COMMON_SAFE_TOOLS: tuple[str, ...] = (
    "finish_intent", "record_fact", "report_finding", "insert_assets",
    "record_hypothesis", "record_experience", "record_credential",
    "record_intelligence", "request_tool_approval", "load_skill", "list_skills",
    "safety_status", "request_safety_grant",
    "progress_check", "list_findings", "list_assets", "list_credentials",
    "list_proofs", "get_trace_handle", "get_worker_trace", "traffic_search",
    "traffic_get", "node_detail", "evidence_search", "search_experience",
    "search_all_worker_traces", "goal_list", "goal_update", "goal_todo",
    "read_file", "grep_file", "web_search", "web_fetch", "fetch_output",
    "invalidate_fact", "discard_finding", "verify_finding", "run_oracle", "asset_search",
)

#: Core worker tools that contain the "do the thing" surface.  Only roles that
#: are explicitly allowed to mutate local state / target state get these.
_ACTION_CORE: tuple[str, ...] = (
    "http_request", "bash", "read_file", "write_file", "record_fact",
    "report_finding", "finish_intent", "probe_matrix", "traffic_get",
    "load_skill", "web_search", "web_fetch",
)

#: Explicitly read-only roles.  Their allow-list is built from the role's own
#: tools + COMMON_SAFE_TOOLS; they never get shell / local-write / upload.
_READ_ONLY_ROLES = frozenset({"verifier", "critic"})

#: Role-specific extra tools that are required by the documented workflow but
#: are not listed in the additive ``roles.py`` tool tuple.
_ROLE_EXTRAS: dict[str, tuple[str, ...]] = {
    # Source auditors may need to unzip/download source archives locally.
    "source_auditor": ("bash",),
    # Protocol testers routinely need one normal HTTP probe alongside raw
    # sockets; this was previously only reachable through the worker core.
    "protocol_tester": ("http_request",),
    # Chain owners keep the legacy exploitation core (including shell/upload).
    "chain_owner": (*_ACTION_CORE, "upload_file", "probe_many", "probe_format"),
}

#: Parent role -> allowed subagent child roles.  Empty tuple means "all valid
#: specialist roles except worker" (only worker/unknown parents use that).
_CHILD_ALLOW: dict[str, tuple[str, ...]] = {
    "verifier": ("source_auditor", "oracle_engineer", "critic"),
    "critic": ("source_auditor", "verifier"),
    "source_auditor": ("critic",),
    "oracle_engineer": ("source_auditor", "critic"),
    "browser_client": ("source_auditor", "critic"),
    "exploit_builder": (
        "source_auditor", "oracle_engineer", "verifier", "browser_client",
        "critic", "chain_owner",
    ),
    "chain_owner": (
        "source_auditor", "oracle_engineer", "exploit_builder", "verifier",
        "browser_client", "critic",
    ),
}


@dataclass(frozen=True, slots=True)
class RolePolicy:
    """Immutable description of one role's runtime boundary."""

    role: str
    description: str
    #: ``None`` means "all tools" (worker / unknown roles); otherwise an
    #: explicit allow-list.  ``denied_tools`` always wins over the allow-list.
    allowed_tools: frozenset[str] | None
    denied_tools: frozenset[str]
    read_only: bool
    #: ``none`` / ``local_workspace`` / ``target`` / ``all``.
    write_scope: str
    child_roles: tuple[str, ...]
    required_artifacts: tuple[str, ...]
    required_tools: tuple[str, ...]

    def allows(self, tool: str) -> tuple[bool, str]:
        name = str(tool or "").strip()
        if not name:
            return True, ""
        if name in self.denied_tools:
            return False, f"role_denied:{self.role}:{name}"
        if self.allowed_tools is not None and name not in self.allowed_tools:
            return False, f"role_not_allowed:{self.role}:{name}"
        return True, ""


def _norm(role: Any) -> str:
    raw = str(role or "").strip()
    if not raw:
        return ""
    try:
        from qsight.core import roles as _roles

        out = _roles.normalize_role(raw)
        return str(out or raw).strip().lower()
    except Exception:  # pragma: no cover - defensive
        return raw.lower()


def normalize_role(role: Any) -> str:
    """Normalize aliases (``oracle`` -> ``oracle_engineer`` ...)."""
    return _norm(role)


def _valid_roles() -> tuple[str, ...]:
    try:
        from qsight.core import roles as _roles

        return tuple(str(r) for r in _roles.role_names())
    except Exception:  # pragma: no cover - defensive
        return ()


def _all_child_roles() -> tuple[str, ...]:
    return tuple(r for r in _valid_roles() if r not in {"worker", "planner"})


def _role_tools(role: str) -> tuple[str, ...]:
    try:
        from qsight.core import roles as _roles

        return tuple(str(t) for t in _roles.tools_for(role))
    except Exception:  # pragma: no cover - defensive
        return ()


def _role_required_tools(role: str) -> tuple[str, ...]:
    try:
        from qsight.core import roles as _roles

        return tuple(str(t) for t in _roles.required_tools(role))
    except Exception:  # pragma: no cover - defensive
        return ()


def _role_required_artifact(role: str) -> tuple[str, ...]:
    try:
        from qsight.core import role_handoff as _rh

        aid = str(_rh.canonical_artifact(role) or "")
        return (aid,) if aid else ()
    except Exception:  # pragma: no cover - defensive
        return ()


def _planner_tools() -> frozenset[str]:
    """Planner tool allow-list (mirrors agents.T_PLANNER + planner builder)."""
    names = {
        "graph_overview", "list_facts", "list_assets", "add_intent",
        "prove_goal", "search_experience", "list_findings", "list_goals",
        "node_detail", "get_worker_trace", "get_trace_handle",
        "list_worker_traces", "list_companies", "add_company_scope",
        "add_task_scope", "list_untested_assets", "goal_met", "list_proofs",
        "expand_digest", "goal_list", "goal_update", "goal_todo",
        # Extra planner tools present in build_planner_tools().
        "capability_probe", "get_worker_output", "kill_work", "steer_work",
        "set_goals", "set_constraints",
    }
    try:
        from qsight.core import agents as _agents

        names |= set(_agents.T_PLANNER)
    except Exception:  # pragma: no cover - defensive
        pass
    return frozenset(names)


@lru_cache(maxsize=64)
def _build_policy(role: str) -> RolePolicy:
    all_children = _all_child_roles()
    if role == "planner":
        return RolePolicy(
            role="planner", description="规划者：只读态势并派单/判目标",
            allowed_tools=_planner_tools(), denied_tools=frozenset(),
            read_only=False, write_scope="graph",
            child_roles=all_children, required_artifacts=(), required_tools=(),
        )
    if not role or role == "worker":
        return RolePolicy(
            role="worker", description="通用执行者：完整 worker 工具面",
            allowed_tools=None, denied_tools=frozenset(),
            read_only=False, write_scope="all",
            child_roles=all_children, required_artifacts=(), required_tools=(),
        )
    if role not in _valid_roles():
        return RolePolicy(
            role=role or "worker", description="未知角色：保守回退为全工具",
            allowed_tools=None, denied_tools=frozenset(),
            read_only=False, write_scope="all",
            child_roles=all_children, required_artifacts=(), required_tools=(),
        )
    tools = set(_role_tools(role)) | set(COMMON_SAFE_TOOLS) | set(_ROLE_EXTRAS.get(role, ()))
    read_only = role in _READ_ONLY_ROLES
    write_scope = "none" if read_only else (
        "local_workspace" if role in {"source_auditor", "strategist"} else "target"
    )
    children = _CHILD_ALLOW.get(role, all_children)
    # Never advertise an invalid/worker child role.
    children = tuple(r for r in children if r in all_children)
    return RolePolicy(
        role=role,
        description=f"{role} 运行时角色边界",
        allowed_tools=frozenset(tools),
        denied_tools=frozenset({"bash", "write_file", "upload_file", "service"} if read_only else ()),
        read_only=read_only,
        write_scope=write_scope,
        child_roles=children,
        required_artifacts=_role_required_artifact(role),
        required_tools=_role_required_tools(role),
    )


def policy_for(role: Any) -> RolePolicy:
    """Return the (cached) policy for ``role``; unknown roles get a safe default."""
    return _build_policy(_norm(role) or "worker")


def get_policy(role: Any) -> RolePolicy:
    """Alias of :func:`policy_for` (readability for callers)."""
    return policy_for(role)


def role_policy(role: Any) -> RolePolicy:
    """Alias of :func:`policy_for`."""
    return policy_for(role)


def check_tool_allowed(role: Any, tool: Any) -> tuple[bool, str]:
    """Return ``(allowed, reason)`` for ``role`` calling ``tool``."""
    return policy_for(role).allows(str(tool or ""))


def is_tool_allowed(role: Any, tool: Any) -> bool:
    return check_tool_allowed(role, tool)[0]


def allowed_tools_for(role: Any) -> frozenset[str] | None:
    """Explicit allow-list, or ``None`` when the role may use all tools."""
    return policy_for(role).allowed_tools


def child_roles_for(role: Any) -> tuple[str, ...]:
    return policy_for(role).child_roles


def check_child_role(parent_role: Any, child_role: Any) -> tuple[bool, str]:
    """Return ``(allowed, reason)`` for a subagent child role."""
    parent = policy_for(parent_role).role
    child = _norm(child_role)
    valid = _valid_roles()
    if not child or child == "worker" or (valid and child not in valid):
        return False, f"invalid_child_role:{child or '?'}"
    allowed = policy_for(parent).child_roles
    if allowed and child not in allowed:
        return False, f"child_role_not_allowed:{parent}->{child}"
    return True, ""


def required_artifacts(role: Any) -> tuple[str, ...]:
    return policy_for(role).required_artifacts


def required_tools(role: Any) -> tuple[str, ...]:
    return policy_for(role).required_tools


def write_scope_for(role: Any) -> str:
    return policy_for(role).write_scope


def mode(settings: Any = None) -> str:
    """Return ``off`` / ``advisory`` / ``enforce`` for role boundaries."""
    raw = str(getattr(settings, "role_boundary_mode", "advisory") or "advisory").strip().lower()
    return raw if raw in {"off", "advisory", "enforce"} else "advisory"


def actual_role(ctx: Any, default: str = "") -> str:
    """Resolve the real executing role for ``ctx``.

    Priority: explicit ``ctx.extra["role"]`` (runner/subagent sets this) >
    passed default (``_instrument``'s role argument) > ``worker``.
    """
    extra = getattr(ctx, "extra", None)
    raw = ""
    if isinstance(extra, Mapping):
        for key in ("role", "subagent_role", "specialist", "role_specialist"):
            val = extra.get(key)
            if val:
                raw = str(val)
                break
    if not raw:
        raw = str(default or "").strip()
    if not raw:
        raw = "worker"
    norm = _norm(raw)
    valid = _valid_roles()
    if valid and norm not in valid and norm not in {"planner", "worker"}:
        return str(default or "worker")
    return norm or "worker"
