"""Business-logic state machines and bounded race/concurrency probes (P0).

This module is deliberately **pure and passive**:

* it extracts a small, reviewable workflow model from facts/findings
  (structured JSON or simple ``from -> to`` prose);
* it validates a proposed transition (legality, actor/guard authz, IDOR and
  state-skipping attempts) and audits the model for risky transitions;
* it builds a *specification only* for bounded concurrent race probes.  It
  never sends HTTP requests.  ``ProbeBudget`` is the reusable admission
  helper that a tool/worker can call before dispatching a generated probe.

Design goals:

* No dependency on task.py / LangGraph, no DB access in the core path.
* Conservative defaults: no scope means no probe is ready to execute.
* Hard upper bounds on concurrency, request count and rate are enforced even
  if a caller asks for absurd values.

The prose extractor is intentionally heuristic.  Structured facts (JSON in
``payload.detail``/``evidence``) are preferred; prose-derived transitions are
marked with a lower ``confidence`` and guards the extractor cannot verify are
kept as opaque ``unverified`` guards instead of being silently dropped.
"""

from __future__ import annotations

import json
import posixpath
import re
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "Actor",
    "Resource",
    "Transition",
    "BusinessWorkflow",
    "BusinessLogicModel",
    "TransitionRequest",
    "ValidationResult",
    "ModelRisk",
    "RaceProbePolicy",
    "ProbeRateLimit",
    "RaceProbe",
    "RaceProbePlan",
    "GateDecision",
    "ProbeBudget",
    "ProbeGate",
    "extract_business_model",
    "extract_model",
    "extract_logic_model",
    "validate_transition",
    "audit_model",
    "audit_workflow",
    "find_bypass_candidates",
    "find_idor_candidates",
    "plan_race_probes",
    "generate_race_probes",
    "race_probe_plan",
    "in_scope",
    "check_scope",
    "scope_allows",
    "load_business_model",
    "render_model_brief",
    "render_race_plan",
    "MAX_RACE_CONCURRENCY",
    "MAX_RACE_REQUESTS_PER_PROBE",
    "MAX_RACE_TOTAL_REQUESTS",
    "MAX_RACE_RPS",
    "MAX_RACE_TIMEOUT_S",
]


# ---------------------------------------------------------------------------
# Hard limits (never configurable beyond these)
# ---------------------------------------------------------------------------

MAX_RACE_CONCURRENCY = 8
MAX_RACE_REQUESTS_PER_PROBE = 16
MAX_RACE_TOTAL_REQUESTS = 32
MAX_RACE_RPS = 10.0
MAX_RACE_TIMEOUT_S = 30.0
MAX_RACE_PROBES = 24

_STATE_HTTP_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_ALL_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

_ARROW_RE = re.compile(r"\s*(?:-->|->|→|=>|⟶|➜|➔|—>)\s*")
_ARROW_DETECT_RE = re.compile(r"(?:-->|->|→|=>|⟶|➜|➔|—>)")

_ANON_ACTORS = {"anonymous", "anon", "guest", "unauthenticated", "none", "public", "匿名", "游客"}
_PRIVILEGED_ROLES = {"admin", "superadmin", "super_admin", "root", "operator", "staff", "administrator"}
_WILDCARD_ACTORS = {"*", "any", "anyone", "all"}

_HIGH_IMPACT_RE = re.compile(
    r"(pay|payment|purchase|buy|checkout|order|refund|withdraw|transfer|payout|redeem|"
    r"consume|coupon|voucher|delete|remove|destroy|drop|deactivate|close|approve|grant|"
    r"cancel|revoke|ship|publish|issue|activate|upgrade|renew|"
    r"支付|付款|下单|购买|退款|提现|转账|充值|核销|领取|删除|关闭|取消|审批|发货|激活|续费|发布)",
    re.I,
)

_READONLY_ACTION_RE = re.compile(
    r"^(get|list|view|read|fetch|query|search|status|health|preview|check|inspect|count|"
    r"lookup|download|export|render|show|see|detail|describe|poll|watch)(?:_|\b)",
    re.I,
)


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _norm_state(value: Any) -> str:
    if isinstance(value, Mapping):
        for key in ("id", "name", "state", "status", "value", "label", "key"):
            if key in value and value[key] not in (None, ""):
                return _norm_state(value[key])
        return ""
    text = str(value if value is not None else "").strip().strip("`'\"")
    text = re.sub(r"\s+", "_", text).replace("-", "_")
    text = re.sub(r"_+", "_", text).strip("_")
    return text.lower()


def _norm_action(value: Any) -> str:
    text = str(value if value is not None else "").strip().strip("`'\"")
    text = re.sub(r"\s+", "_", text).replace("-", "_").lower()
    text = re.sub(r"_+", "_", text).strip("_")
    return text


def _norm_token(value: Any) -> str:
    text = str(value if value is not None else "").strip().strip("`'\"")
    text = re.sub(r"[\s\-]+", "_", text).lower()
    text = re.sub(r"_+", "_", text).strip("_")
    return text


def _clean_token(value: Any) -> str:
    """Lower-case identifier kept mostly intact (colons etc. preserved)."""
    return str(value if value is not None else "").strip().strip("`'\"").strip().lower()


def _slug_id(value: Any, fallback: str = "workflow") -> str:
    text = str(value if value is not None else "").strip().lower()
    text = re.sub(r"[^0-9a-z_\u4e00-\u9fff.-]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_.-")
    return (text or fallback)[:80]


def _dedupe(items: Iterable[Any]) -> list[Any]:
    out: list[Any] = []
    seen: set[Any] = set()
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def _first_value(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value is None or value == "" or value == [] or value == {} or value is False:
                continue
            return value
    return None


def _split_top_level(text: str, delimiters: str = ",，、;；|") -> list[str]:
    """Split on delimiters outside (), [], {} and quotes."""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    for ch in str(text):
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if depth == 0 and ch in delimiters:
            part = "".join(buf).strip()
            if part:
                out.append(part)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return out


def _split_simple_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        out: list[str] = []
        for item in value:
            out.extend(_split_simple_list(item))
        return out
    return [p.strip() for p in _split_top_level(str(value)) if p.strip()]


# ---------------------------------------------------------------------------
# Model dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Actor:
    """An identity observed in (or relevant to) a business workflow."""

    id: str
    roles: tuple[str, ...] = ()
    authenticated: bool = True
    permissions: tuple[str, ...] = ()
    tenant: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", str(self.id or "anonymous").strip() or "anonymous")
        if isinstance(self.roles, str):
            object.__setattr__(self, "roles", tuple(_norm_token(x) for x in _split_simple_list(self.roles)))
        else:
            object.__setattr__(self, "roles", tuple(_norm_token(x) for x in (self.roles or ()) if str(x).strip()))
        if isinstance(self.permissions, str):
            object.__setattr__(self, "permissions", tuple(_clean_token(x) for x in _split_simple_list(self.permissions)))
        else:
            object.__setattr__(self, "permissions", tuple(
                _clean_token(x) for x in (self.permissions or ()) if str(x).strip()))
        object.__setattr__(self, "tenant", str(self.tenant or "").strip())
        if not self.roles:
            object.__setattr__(self, "roles", (_norm_token(self.id),))

    @property
    def role(self) -> str:
        return self.roles[0] if self.roles else ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Resource:
    """A business object; owner/tenant are optional evidence, not assumptions."""

    id: str
    type: str = ""
    owner: str = ""
    tenant: str = ""
    state: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", str(self.id or "").strip())
        object.__setattr__(self, "type", _norm_state(self.type))
        object.__setattr__(self, "owner", str(self.owner or "").strip())
        object.__setattr__(self, "tenant", str(self.tenant or "").strip())
        object.__setattr__(self, "state", _norm_state(self.state))
        if self.attributes is None:
            object.__setattr__(self, "attributes", {})

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


@dataclass(frozen=True)
class Transition:
    """A state transition (action + source states -> target state)."""

    id: str
    action: str
    from_states: tuple[str, ...]
    to_state: str
    actors: tuple[str, ...] = ()
    guards: tuple[str, ...] = ()
    resource_type: str = ""
    method: str = "POST"
    endpoint: str = ""
    fields: tuple[str, ...] = ()
    source: str = ""
    confidence: float = 0.0

    def __post_init__(self) -> None:
        from_raw = self.from_states
        if isinstance(from_raw, str):
            from_states = tuple(
                _norm_state(x) for x in _split_top_level(from_raw, ",，、|;；") if _norm_state(x))
        else:
            from_states = tuple(_norm_state(x) for x in (from_raw or ()) if _norm_state(x))
        action = _norm_action(self.action)
        to_state = _norm_state(self.to_state)
        object.__setattr__(self, "action", action)
        object.__setattr__(self, "from_states", tuple(_dedupe(from_states)))
        object.__setattr__(self, "to_state", to_state)
        object.__setattr__(self, "actors", tuple(_dedupe(_norm_token(a) for a in _as_str_tuple(self.actors) if str(a).strip())))
        object.__setattr__(self, "guards", tuple(_dedupe(normalize_guard(g) for g in _as_str_tuple(self.guards) if str(g).strip())))
        object.__setattr__(self, "resource_type", _norm_state(self.resource_type))
        method = str(self.method or "POST").strip().upper()
        object.__setattr__(self, "method", method if method in _ALL_HTTP_METHODS else "POST")
        object.__setattr__(self, "endpoint", str(self.endpoint or "").strip())
        object.__setattr__(self, "fields", tuple(str(f).strip() for f in _as_str_tuple(self.fields) if str(f).strip()))
        object.__setattr__(self, "source", str(self.source or ""))
        try:
            conf = max(0.0, min(1.0, float(self.confidence or 0.0)))
        except (TypeError, ValueError):
            conf = 0.0
        object.__setattr__(self, "confidence", conf)
        ident = str(self.id or "").strip()
        if not ident:
            ident = f"{action or 'transition'}_to_{to_state or 'unknown'}"
        object.__setattr__(self, "id", ident)

    @property
    def from_state(self) -> str:
        return self.from_states[0] if self.from_states else ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BusinessWorkflow:
    """A business workflow model: states, transitions, actors and resources."""

    id: str
    name: str = ""
    states: tuple[str, ...] = ()
    initial: tuple[str, ...] = ()
    terminal: tuple[str, ...] = ()
    transitions: tuple[Transition, ...] = ()
    actors: tuple[Actor, ...] = ()
    resources: tuple[Resource, ...] = ()
    evidence: tuple[str, ...] = ()
    confidence: float = 0.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _slug_id(self.id, "workflow"))
        object.__setattr__(self, "name", str(self.name or self.id))
        for attr in ("states", "initial", "terminal"):
            raw = getattr(self, attr)
            if isinstance(raw, str):
                vals = _split_simple_list(raw)
            else:
                vals = list(raw or ())
            object.__setattr__(self, attr, tuple(_dedupe(_norm_state(v) for v in vals if _norm_state(v))))
        object.__setattr__(self, "transitions", tuple(self.transitions or ()))
        object.__setattr__(self, "actors", tuple(self.actors or ()))
        object.__setattr__(self, "resources", tuple(self.resources or ()))
        object.__setattr__(self, "evidence", tuple(str(e) for e in (self.evidence or ()) if str(e).strip()))
        try:
            object.__setattr__(self, "confidence", max(0.0, min(1.0, float(self.confidence or 0.0))))
        except (TypeError, ValueError):
            object.__setattr__(self, "confidence", 0.0)

    @property
    def state_set(self) -> set[str]:
        return set(self.states)

    def all_states(self) -> tuple[str, ...]:
        vals = list(self.states)
        for t in self.transitions:
            vals.extend(t.from_states)
            vals.append(t.to_state)
        return tuple(_dedupe(v for v in vals if v))

    def transitions_for(self, action: str) -> tuple[Transition, ...]:
        want = _norm_action(action)
        return tuple(t for t in self.transitions if t.action == want)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BusinessLogicModel:
    workflows: tuple[BusinessWorkflow, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "workflows", tuple(self.workflows or ()))

    def __bool__(self) -> bool:
        return bool(self.workflows)

    def __len__(self) -> int:
        return len(self.workflows)

    def get(self, workflow: str) -> BusinessWorkflow | None:
        want = str(workflow or "").strip().lower()
        if not want:
            return None
        for wf in self.workflows:
            if wf.id == want or wf.name.strip().lower() == want or _slug_id(wf.name) == _slug_id(want):
                return wf
        return None

    def all_transitions(self) -> list[Transition]:
        return [t for wf in self.workflows for t in wf.transitions]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TransitionRequest:
    action: str = ""
    from_state: str = ""
    to_state: str = ""
    actor: Any = None
    resource: Any = None
    transition_id: str = ""
    workflow: str = ""
    satisfied: tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationResult:
    allowed: bool
    legal: bool
    workflow: str = ""
    transition_id: str = ""
    action: str = ""
    from_state: str = ""
    to_state: str = ""
    violation: str = ""
    reasons: tuple[str, ...] = ()
    codes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    bypass: bool = False
    idor: bool = False
    unverified_guards: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.allowed

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ModelRisk:
    kind: str
    workflow: str
    transition_id: str
    action: str
    severity: str
    detail: str
    codes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Generic normalisers for actors / guards
# ---------------------------------------------------------------------------

_OWNER_ALIASES = {
    "owner", "owner_only", "owneronly", "must_own", "must_own_resource", "resource_owner",
    "record_owner", "object_owner", "self", "self_only", "own", "owns", "mine", "本人",
    "仅所有者", "仅本人", "所有者", "资源所有者",
}
_TENANT_ALIASES = {
    "tenant", "tenant_only", "tenant_scoped", "same_tenant", "same_tenant_only", "same_org",
    "same_organization", "org_scoped", "tenant_guard", "同租户", "同一租户", "仅同租户",
}
_AUTH_ALIASES = {
    "authenticated", "auth", "auth_required", "require_auth", "requires_auth", "login",
    "login_required", "logged_in", "loggedin", "require_login", "requires_login", "需要登录",
    "已登录",
}
_ACTOR_TOKEN_ALIASES = {
    "any": "*", "anyone": "*", "all": "*", "everyone": "*", "public": "*", "任意": "*",
    "any_authenticated": "authenticated", "logged_in": "authenticated", "loggedin": "authenticated",
    "login": "authenticated", "auth": "authenticated", "requires_auth": "authenticated",
    "require_auth": "authenticated", "authenticated": "authenticated", "已登录": "authenticated",
    "self": "owner", "resource_owner": "owner", "record_owner": "owner", "object_owner": "owner",
    "owns": "owner", "own": "owner", "本人": "owner", "所有者": "owner", "仅所有者": "owner",
    "owner_only": "owner", "owneronly": "owner", "anonymous": "anonymous", "anon": "anonymous",
    "guest": "anonymous", "unauthenticated": "anonymous", "匿名": "anonymous", "游客": "anonymous",
}


def normalize_actor_token(raw: Any) -> str:
    token = _norm_token(raw)
    if token in _ACTOR_TOKEN_ALIASES:
        return _ACTOR_TOKEN_ALIASES[token]
    if token.startswith("role:"):
        return "role:" + _norm_token(token[5:])
    return token


def normalize_guard(raw: Any) -> str:
    """Map guard spellings to a small canonical language.

    Canonical guards: ``owner``, ``tenant``, ``authenticated``,
    ``permission:<name>``, ``role:<name>``.  Anything else is opaque and must
    be explicitly satisfied by a caller (``satisfied=(...)``) to pass.
    """
    if isinstance(raw, Mapping):
        for key in ("permission", "perm", "required_permission"):
            if raw.get(key):
                return "permission:" + _clean_token(raw[key])
        if raw.get("role"):
            return "role:" + _norm_token(raw["role"])
        typ = raw.get("type") or raw.get("kind") or raw.get("name")
        value = raw.get("value") or raw.get("field") or raw.get("name") or ""
        if typ:
            if str(typ).lower() in {"permission", "perm"}:
                return "permission:" + _clean_token(value)
            if str(typ).lower() == "role":
                return "role:" + _norm_token(value)
            return normalize_guard(typ)
        raw = value
    text = str(raw if raw is not None else "").strip().strip("`'\"")
    if not text:
        return ""
    low = text.lower()
    token = _norm_token(text)
    if low in {"requires auth", "requires authentication", "authentication required", "auth required",
               "login required", "requires login", "需要登录"} or token in _AUTH_ALIASES:
        return "authenticated"
    if low in {"same tenant", "same-tenant", "tenant only", "tenant-only", "same org", "same organization",
               "same tenant only"} or token in _TENANT_ALIASES:
        return "tenant"
    if low in {"owner only", "owner-only", "must own", "must be owner", "resource owner", "only owner",
               "must own the resource", "仅所有者"} or token in _OWNER_ALIASES:
        return "owner"
    if token.startswith(("permission:", "perm:", "permissions:")):
        return "permission:" + _clean_token(text.split(":", 1)[1])
    if token.startswith("role:"):
        return "role:" + _norm_token(text.split(":", 1)[1])
    m = re.match(r"^(?:requires?\s+)?permissions?\s*[=:]\s*(.+)$", text, re.I)
    if m:
        return "permission:" + _clean_token(m.group(1))
    m = re.match(r"^(?:requires?\s+)?role\s*[=:]\s*(.+)$", text, re.I)
    if m:
        return "role:" + _norm_token(m.group(1))
    if re.search(r"\b(owner only|must own|only the owner|owner check|resource owner)\b", low):
        return "owner"
    if re.search(r"\b(same tenant|tenant only|same org|same organization|tenant check)\b", low):
        return "tenant"
    if re.search(r"\b(auth|authentication|authenticated|logged.?in|login)\b", low) and "role" not in token:
        return "authenticated"
    token = re.sub(r"_(<=|>=|==|!=|<|>|=)_", r"\1", token)
    return token


def _split_actor_tokens(value: Any) -> list[str]:
    out: list[str] = []
    for item in _simple_list(value):
        tok = normalize_actor_token(item)
        if tok:
            out.append(tok)
    return _dedupe(out)


def _simple_list(value: Any) -> list[str]:
    """List splitter used for tokens where slash/pipe can be delimiters too."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        out: list[str] = []
        for item in value:
            out.extend(_simple_list(item))
        return out
    return [p.strip() for p in _split_top_level(str(value), ",，、;；|/") if p.strip()]


def _actor_from_value(value: Any) -> Actor:
    if isinstance(value, Actor):
        return value
    if value is None:
        return Actor(id="anonymous", roles=("anonymous",), authenticated=False)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return Actor(id="anonymous", roles=("anonymous",), authenticated=False)
        tokens = _simple_list(text) or [text]
        primary = tokens[0]
        roles = tuple(normalize_actor_token(t) for t in tokens)
        auth = not any(r in _ANON_ACTORS or r == "anonymous" for r in roles)
        return Actor(id=primary, roles=roles, authenticated=auth)
    if isinstance(value, Mapping):
        roles_raw = value.get("roles", value.get("role"))
        roles = tuple(_actor_tokens(roles_raw))
        raw_id = _first_value(value, "id", "actor", "actor_id", "user", "username", "name",
                              "subject", "principal", "user_id", "who")
        if not raw_id and roles:
            raw_id = roles[0]
        raw_id = str(raw_id if raw_id is not None else "anonymous").strip() or "anonymous"
        if not roles:
            roles = (normalize_actor_token(raw_id),)
        auth = value.get("authenticated")
        if auth is None:
            auth = value.get("is_authenticated")
        if auth is None:
            auth = not any(r in _ANON_ACTORS or r == "anonymous" for r in roles) and raw_id.lower() not in _ANON_ACTORS
        perms_raw = value.get("permissions", value.get("perms", value.get("permission")))
        if isinstance(perms_raw, str):
            perms = tuple(_clean_token(x) for x in _split_top_level(perms_raw) if x.strip())
        else:
            perms = tuple(_clean_token(x) for x in _as_list(perms_raw) if str(x).strip())
        tenant = _first_value(value, "tenant", "tenant_id", "org", "org_id", "organization", "account")
        return Actor(id=raw_id, roles=roles, authenticated=bool(auth), permissions=perms,
                     tenant=str(tenant or ""))
    return _actor_from_value(str(value))


def _actor_tokens(value: Any) -> list[str]:
    out: list[str] = []
    for item in _as_list(value):
        if isinstance(item, Mapping):
            role = _first_value(item, "role", "name", "id")
            if role:
                out.append(normalize_actor_token(role))
        else:
            out.extend(_split_actor_tokens(item))
    return _dedupe(x for x in out if x)


def _parse_actors(value: Any) -> list[Actor]:
    if value is None:
        return []
    out: list[Actor] = []
    if isinstance(value, Mapping):
        # {"user": {...}} or a single actor descriptor.
        if any(k in value for k in ("id", "role", "roles", "actor", "name", "permissions", "authenticated")):
            out.append(_actor_from_value(value))
        else:
            for name, attrs in value.items():
                if isinstance(attrs, Mapping):
                    merged = dict(attrs)
                    merged.setdefault("id", name)
                    merged.setdefault("role", name)
                    out.append(_actor_from_value(merged))
                elif attrs:
                    out.append(_actor_from_value(name))
        return out
    if isinstance(value, str):
        items = _split_top_level(value)
    else:
        items = list(_as_list(value))
    for item in items:
        out.append(_actor_from_value(item))
    return out


def _parse_resources(value: Any) -> list[Resource]:
    if value is None:
        return []
    out: list[Resource] = []
    if isinstance(value, Mapping):
        if any(k in value for k in ("id", "name", "type", "resource", "resource_type", "owner", "tenant", "attributes")):
            out.append(_resource_from_mapping(value))
        else:
            for name, attrs in value.items():
                if isinstance(attrs, Mapping):
                    merged = dict(attrs)
                    merged.setdefault("id", name)
                    merged.setdefault("type", attrs.get("type") or attrs.get("resource") or name)
                    out.append(_resource_from_mapping(merged))
                elif attrs:
                    out.append(_resource_from_mapping({"id": name, "type": attrs}))
        return out
    if isinstance(value, str):
        items = _split_top_level(value)
    else:
        items = list(_as_list(value))
    for item in items:
        if isinstance(item, Mapping):
            out.append(_resource_from_mapping(item))
        elif isinstance(item, str):
            res = _resource_from_descriptor(item)
            if res:
                out.append(res)
    return out


def _resource_from_mapping(item: Mapping[str, Any]) -> Resource:
    res_type = _first_value(item, "type", "resource", "resource_type", "kind", "entity")
    if isinstance(res_type, Mapping):
        res_type = _first_value(res_type, "type", "name", "id")
    ident = _first_value(item, "id", "name", "resource_id", "key") or res_type or "resource"
    # A resource descriptor without an explicit id is really describing its type.
    if not _first_value(item, "id", "name", "resource_id", "key"):
        ident = str(ident)
    owner = _first_value(item, "owner", "owner_id", "owner_role", "user", "user_id", "belongs_to")
    if isinstance(owner, Mapping):
        owner = _first_value(owner, "id", "name", "role")
    tenant = _first_value(item, "tenant", "tenant_id", "org", "org_id", "organization", "account")
    state = _first_value(item, "state", "status", "current_state") or ""
    attrs = item.get("attributes") if isinstance(item.get("attributes"), Mapping) else None
    known = {"id", "name", "resource_id", "key", "type", "resource", "resource_type", "kind", "entity",
             "owner", "owner_id", "owner_role", "user", "user_id", "belongs_to", "tenant", "tenant_id",
             "org", "org_id", "organization", "account", "state", "status", "current_state", "attributes"}
    extra = dict(attrs or {})
    for key, val in item.items():
        if key not in known:
            extra[key] = val
    return Resource(id=str(ident), type=str(res_type or ""), owner=str(owner or ""),
                    tenant=str(tenant or ""), state=str(state or ""), attributes=extra)


def _resource_from_descriptor(text: str) -> Resource | None:
    text = text.strip().strip("`'\"")
    if not text:
        return None
    m = re.match(r"^(?P<name>[^(:：]+?)\s*(?:[（(](?P<attrs>.*)[）)])?$", text)
    if not m:
        return None
    name = m.group("name").strip()
    attrs_raw = m.group("attrs") or ""
    attrs: dict[str, Any] = {}
    for part in _split_top_level(attrs_raw):
        mm = re.match(r"^([^=:：]+?)\s*[=:：]\s*(.+)$", part)
        if mm:
            attrs[_norm_token(mm.group(1))] = mm.group(2).strip().strip("`'\"")
        elif part.strip():
            attrs.setdefault("notes", part.strip())
    owner = attrs.get("owner") or attrs.get("owner_id") or attrs.get("user") or attrs.get("user_id") or ""
    tenant = attrs.get("tenant") or attrs.get("tenant_id") or attrs.get("org") or ""
    res_type = attrs.get("type") or attrs.get("resource_type") or name
    return Resource(id=name, type=res_type, owner=owner, tenant=tenant,
                    state=attrs.get("state") or attrs.get("status") or "", attributes=attrs)


# ---------------------------------------------------------------------------
# Extraction: mutable builders -> immutable model
# ---------------------------------------------------------------------------

@dataclass
class _WFBuilder:
    id: str
    name: str = ""
    states: list[str] = field(default_factory=list)
    initial: list[str] = field(default_factory=list)
    terminal: list[str] = field(default_factory=list)
    transitions: list[Transition] = field(default_factory=list)
    actors: list[Actor] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confidence: float = 0.0


def _ensure_builder(registry: dict[str, _WFBuilder], name: Any, *, default_id: str = "",
                    source: str = "", confidence: float = 0.0) -> _WFBuilder:
    display = str(name if name is not None else "").strip() or default_id.strip() or "business_flow"
    wid = _slug_id(default_id or display, "business_flow")
    builder = registry.get(wid)
    if builder is None:
        builder = _WFBuilder(id=wid, name=display, confidence=confidence)
        registry[wid] = builder
    elif builder.name in ("", "business_flow") or (not builder.name and display):
        builder.name = display
    builder.confidence = max(builder.confidence, confidence)
    _add_evidence(builder, source)
    return builder


def _add_evidence(builder: _WFBuilder, source: str) -> None:
    if source and source not in builder.evidence:
        builder.evidence.append(source)


def _add_state(builder: _WFBuilder, state: Any) -> str:
    name = _norm_state(state)
    if name and name not in builder.states:
        builder.states.append(name)
    return name


def _add_actor(builder: _WFBuilder, actor: Actor) -> None:
    for idx, existing in enumerate(builder.actors):
        if existing.id.casefold() == actor.id.casefold():
            roles = tuple(_dedupe((*existing.roles, *actor.roles)))
            perms = tuple(_dedupe((*existing.permissions, *actor.permissions)))
            builder.actors[idx] = Actor(
                id=existing.id, roles=roles,
                authenticated=existing.authenticated or actor.authenticated,
                permissions=perms, tenant=existing.tenant or actor.tenant,
            )
            return
    builder.actors.append(actor)


def _add_resource(builder: _WFBuilder, resource: Resource) -> None:
    key = (resource.id, resource.type, resource.owner.casefold(), resource.tenant.casefold())
    for idx, existing in enumerate(builder.resources):
        ex_key = (existing.id, existing.type, existing.owner.casefold(), existing.tenant.casefold())
        if ex_key == key:
            if resource.attributes and not existing.attributes:
                builder.resources[idx] = replace(existing, attributes=dict(resource.attributes))
            return
    builder.resources.append(resource)


def _add_transition(builder: _WFBuilder, transition: Transition) -> None:
    for state in transition.from_states:
        _add_state(builder, state)
    _add_state(builder, transition.to_state)
    key = (transition.action, transition.from_states, transition.to_state)
    for idx, existing in enumerate(builder.transitions):
        ex_key = (existing.action, existing.from_states, existing.to_state)
        if ex_key != key:
            continue
        guards = tuple(_dedupe((*existing.guards, *transition.guards)))
        actors = existing.actors or transition.actors
        endpoint = existing.endpoint or transition.endpoint
        method = existing.method if existing.endpoint else transition.method
        if not existing.endpoint and transition.endpoint:
            method = transition.method
        fields = tuple(_dedupe((*existing.fields, *transition.fields)))
        source = existing.source
        if transition.source and transition.source not in source:
            source = f"{source}; {transition.source}".strip("; ")
        builder.transitions[idx] = replace(
            existing, guards=guards, actors=actors, endpoint=endpoint, method=method,
            fields=fields, resource_type=existing.resource_type or transition.resource_type,
            source=source, confidence=max(existing.confidence, transition.confidence),
        )
        return
    used = {t.id for t in builder.transitions}
    tid = transition.id
    if tid in used:
        base = tid
        n = 2
        while f"{base}_{n}" in used:
            n += 1
        tid = f"{base}_{n}"
    if tid != transition.id:
        transition = replace(transition, id=tid)
    builder.transitions.append(transition)


def _finalize_model(registry: dict[str, _WFBuilder]) -> BusinessLogicModel:
    workflows: list[BusinessWorkflow] = []
    for builder in registry.values():
        states = list(builder.states)
        transitions = list(builder.transitions)
        for t in transitions:
            for state in (*t.from_states, t.to_state):
                if state and state not in states:
                    states.append(state)
        if not states and not transitions:
            continue
        targets = {t.to_state for t in transitions}
        sources = {s for t in transitions for s in t.from_states}
        initial = list(builder.initial)
        if not initial:
            starts = [s for s in states if s not in targets]
            initial = starts[:1] if starts else (states[:1] if states else [])
        terminal = list(builder.terminal)
        if not terminal:
            terminal = [s for s in states if s not in sources]
        workflows.append(BusinessWorkflow(
            id=builder.id,
            name=builder.name or builder.id,
            states=tuple(states),
            initial=tuple(initial),
            terminal=tuple(terminal),
            transitions=tuple(transitions),
            actors=tuple(builder.actors),
            resources=tuple(builder.resources),
            evidence=tuple(builder.evidence),
            confidence=builder.confidence,
        ))
    return BusinessLogicModel(workflows=tuple(workflows))


# ---------------------------------------------------------------------------
# Prose annotation / arrow parsing
# ---------------------------------------------------------------------------

@dataclass
class _Annotations:
    actors: list[str] = field(default_factory=list)
    guards: list[str] = field(default_factory=list)
    method: str = ""
    endpoint: str = ""
    fields: list[str] = field(default_factory=list)


def _split_annotations(text: str) -> tuple[str, list[str]]:
    annotations: list[str] = []

    def repl(match: re.Match[str]) -> str:
        inner = match.group(1) if match.group(1) is not None else (match.group(2) or "")
        annotations.append(inner.strip())
        return " "

    core = re.sub(r"\[([^\[\]]*)\]|\(([^()]*)\)", repl, str(text or ""))
    core = re.sub(r"\s+", " ", core).strip()
    return core, annotations


_ANNOTATION_KEYS = {
    "actor": "actors", "actors": "actors", "role": "actors", "roles": "actors",
    "allowed_actors": "actors", "allowed_roles": "actors", "by": "actors",
    "guard": "guards", "guards": "guards", "requires": "guards", "require": "guards",
    "requirements": "guards", "requirement": "guards", "precondition": "guards",
    "preconditions": "guards", "policy": "guards", "policies": "guards",
    "permission": "permission", "permissions": "permission", "perm": "permission",
    "method": "method", "http_method": "method", "verb": "method",
    "endpoint": "endpoint", "route": "endpoint", "path": "endpoint", "url": "endpoint",
    "field": "fields", "fields": "fields", "params": "fields", "parameters": "fields",
    "body": "fields", "body_fields": "fields",
}


def _parse_annotations(chunks: Iterable[str]) -> _Annotations:
    ann = _Annotations()
    for chunk in chunks:
        for part in re.split(r"[;；\n]", str(chunk or "")):
            part = part.strip()
            if not part:
                continue
            m = re.match(r"^([A-Za-z_][A-Za-z_ ]*?)\s*[=:：]\s*(.+)$", part)
            if m:
                key = _ANNOTATION_KEYS.get(_norm_token(m.group(1)))
                value = m.group(2).strip()
                if key == "actors":
                    ann.actors.extend(_split_actor_tokens(value))
                elif key == "guards":
                    for item in _simple_list(value):
                        guard = normalize_guard(item)
                        if guard:
                            ann.guards.append(guard)
                elif key == "permission":
                    for item in _simple_list(value):
                        if item.lower().startswith(("permission:", "perm:")):
                            item = item.split(":", 1)[1]
                        ann.guards.append("permission:" + _clean_token(item))
                elif key == "method":
                    method = value.strip().upper()
                    if method in _ALL_HTTP_METHODS:
                        ann.method = method
                elif key == "endpoint":
                    method, endpoint = _unpack_method_endpoint(value, default="")
                    ann.endpoint = endpoint
                    if method:
                        ann.method = method
                elif key == "fields":
                    ann.fields.extend(p.strip() for p in _split_top_level(value) if p.strip())
                # Unknown key=value annotations are metadata, never treated as guards.
                continue
            for flag in _split_top_level(part):
                _apply_flag_annotation(flag, ann)
    ann.actors = _dedupe(ann.actors)
    ann.guards = _dedupe(ann.guards)
    ann.fields = _dedupe(ann.fields)
    return ann


def _apply_flag_annotation(flag: str, ann: _Annotations) -> None:
    flag = flag.strip().strip(".。")
    if not flag:
        return
    m = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s,;]+)", flag, re.I)
    if m:
        ann.method = m.group(1).upper()
        ann.endpoint = m.group(2).strip()
        flag = (flag[:m.start()] + " " + flag[m.end():]).strip(" ,;")
    if not flag:
        return
    if re.match(r"^/[^\s]+$", flag):
        ann.endpoint = ann.endpoint or flag
        return
    m = re.match(r"^(?:actor|actors|role|roles|by)\s+(.+)$", flag, re.I)
    if m:
        ann.actors.extend(_split_actor_tokens(m.group(1)))
        return
    m = re.match(r"^(?:requires?\s+)?(?:permission|perm)\s*(?:=|:|：)?\s*(.+)$", flag, re.I)
    if m:
        ann.guards.append("permission:" + _clean_token(m.group(1)))
        return
    m = re.match(r"^(?:requires?|must)\s+(.+)$", flag, re.I)
    if m:
        guard = normalize_guard(m.group(1))
        if guard and guard in {"owner", "tenant", "authenticated"}:
            ann.guards.append(guard)
            return
        if guard.startswith(("permission:", "role:")):
            ann.guards.append(guard)
            return
    m = re.match(r"^(.+?)\s+only$", flag, re.I)
    if m:
        who = normalize_actor_token(m.group(1))
        if who == "owner":
            ann.actors.append("owner")
            ann.guards.append("owner")
        elif who == "authenticated":
            ann.guards.append("authenticated")
        elif who == "tenant":
            ann.guards.append("tenant")
        elif who and who != "*":
            ann.actors.append(who)
        return
    guard = normalize_guard(flag)
    if guard in {"owner", "tenant", "authenticated"} or guard.startswith(("permission:", "role:")):
        ann.guards.append(guard)


def _unpack_method_endpoint(value: Any, *, default: str = "POST") -> tuple[str, str]:
    text = str(value or "").strip()
    if not text:
        return default, ""
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+)$", text, re.I)
    if m:
        return m.group(1).upper(), m.group(2).strip()
    return default, text


def _endpoint_info(endpoint: str) -> tuple[str, str]:
    """Return (resource/workflow hint, action hint) from a route, never a guessed route."""
    text = str(endpoint or "").strip()
    if not text:
        return "", ""
    if "://" in text:
        path = urlsplit(text).path
    else:
        path = text.split("?", 1)[0].split("#", 1)[0]
    raw_segments = [s for s in path.split("/") if s]
    if not raw_segments:
        return "", ""
    placeholder = re.compile(r"^(\{.*\}|<.*>|:.*|\[.*\]|\d+)$")
    concrete = [s for s in raw_segments if not placeholder.match(s)]
    generic = {"api", "rest", "v1", "v2", "v3", "v4", "public", "internal", "private", "graphql"}
    last_is_param = bool(placeholder.match(raw_segments[-1]))
    if last_is_param:
        action = ""
        parents = concrete
    else:
        action = _norm_state(concrete[-1]) if concrete else ""
        parents = concrete[:-1]
    non_generic = [s for s in parents if s.lower() not in generic]
    wf_hint = _norm_state(non_generic[-1]) if non_generic else (action or "")
    return wf_hint, action


def _split_colon_prefix(left: str) -> tuple[str, str]:
    for idx, ch in enumerate(left):
        if ch not in ":：":
            continue
        if left[idx:idx + 3] == "://":
            continue
        before = left[:idx].strip()
        if not before:
            continue
        if before.lower() in {"http", "https", "ws", "wss"}:
            continue
        if any(c in before for c in "/{}?=&"):
            continue
        return before, left[idx + 1:].strip()
    return "", left.strip()


def _clean_state_segment(segment: str) -> str:
    text = str(segment or "").strip()
    text = text.strip("*_` ")
    text = re.sub(r"^(?:[-*+•]|\d+[.)、])\s*", "", text)
    text = text.strip().strip("*_` ")
    text = text.strip("。.;；,，")
    # A trailing parenthetical description is not part of the state identifier.
    text = re.sub(r"\s*\([^()]*\)\s*$", "", text)
    return _norm_state(text)


def _parse_arrow_core(core: str) -> dict[str, Any] | None:
    text = re.sub(r"\s+", " ", str(core or "")).strip()
    if not _ARROW_DETECT_RE.search(text):
        return None
    method = ""
    endpoint = ""
    chain = text
    m = re.match(
        r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+?)\s*(?::\s+|：\s*|:(?!//))\s*(.+)$",
        text, re.I,
    )
    if m and _ARROW_DETECT_RE.search(m.group(3)):
        method = m.group(1).upper()
        endpoint = m.group(2).strip()
        chain = m.group(3).strip()
    prefix = ""
    first_arrow = _ARROW_DETECT_RE.search(chain)
    if first_arrow:
        left = chain[:first_arrow.start()].strip()
        right = chain[first_arrow.start():].strip()
        prefix, first = _split_colon_prefix(left)
        if prefix:
            chain = f"{first} {right}".strip()
    states = [_clean_state_segment(s) for s in _ARROW_RE.split(chain)]
    states = [s for s in states if s]
    if len(states) < 2:
        return None
    return {"prefix": prefix, "states": states, "method": method, "endpoint": endpoint}


def _workflow_name_from_prefix(prefix: str) -> str:
    text = re.sub(r"\s+", " ", str(prefix or "").strip())
    if not text:
        return ""
    m = re.match(
        r"^(?:(?:the|a|an)\s+)?(.+?)\s*(?:workflow|flow|process|lifecycle|state\s+machine|"
        r"工作流|流程|状态机)$",
        text, re.I,
    )
    if m:
        inner = m.group(1).strip(" :-_")
        if inner:
            return inner
    return ""


def _display_workflow_name(raw: Any) -> str:
    text = str(raw or "").strip().strip("#").strip()
    text = re.sub(r"^(?:workflow|flow|business\s+workflow|process|工作流|流程|业务)\s*[:：\-]\s*", "", text, flags=re.I)
    stripped = _workflow_name_from_prefix(text)
    text = stripped or text
    text = re.sub(r"\s+", " ", text).strip(" :-_")
    return text


_DIRECTIVE_ARROW = _ARROW_DETECT_RE


# ---------------------------------------------------------------------------
# Structured JSON extraction
# ---------------------------------------------------------------------------

_WORKFLOW_CONTAINER_KEYS = (
    "workflows", "business_workflows", "business_logic", "business_logic_model", "business_model",
)


def _looks_like_workflow(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    if "transitions" in value or "edges" in value:
        return True
    if "states" in value and any(k in value for k in ("initial", "initial_state", "initial_states", "start",
                                                      "terminal", "final", "actors", "resources")):
        return True
    return False


def _looks_like_container(value: Any) -> bool:
    if isinstance(value, (list, tuple)):
        return any(isinstance(x, Mapping) and (_looks_like_workflow(x) or _looks_like_container(x)) for x in value)
    if not isinstance(value, Mapping):
        return False
    if any(k in value for k in _WORKFLOW_CONTAINER_KEYS):
        return True
    if "workflow" in value and isinstance(value["workflow"], Mapping):
        return True
    if "model" in value and isinstance(value["model"], (Mapping, list)) and _looks_like_container(value["model"]):
        return True
    return False


def _transition_from_mapping(item: Mapping[str, Any], *, builder: _WFBuilder, source: str,
                             default_resource: str = "") -> Transition | None:
    from_raw = _first_value(item, "from", "from_states", "from_state", "states_from", "source", "src",
                            "current_state", "from_status", "from_statuses")
    to_raw = _first_value(item, "to", "to_state", "target", "target_state", "destination", "dst",
                          "next", "to_status")
    if from_raw is None or to_raw is None:
        return None
    from_items = _as_list(from_raw)
    from_states = tuple(_norm_state(x) for x in from_items if _norm_state(x))
    if not from_states:
        return None
    if isinstance(to_raw, (list, tuple)):
        to_raw = to_raw[0] if to_raw else ""
    to_state = _norm_state(to_raw)
    if not to_state:
        return None
    raw_action = _first_value(item, "action", "name", "transition", "operation", "event", "label", "id")
    action = _norm_action(raw_action) if raw_action is not None else ""
    if not action:
        action = f"to_{to_state}"

    actors: list[str] = []
    for key in ("actors", "allowed_actors", "roles", "allowed_roles", "actor", "by", "performed_by",
                "required_role", "requires_role"):
        if key in item and item[key] not in (None, "", [], {}):
            actors.extend(_split_actor_tokens(item[key]))

    guards: list[str] = []
    for key in ("guards", "requirements", "requires", "preconditions", "precondition", "policies",
                "conditions", "checks", "policy"):
        raw = item.get(key)
        if raw is None or raw is False or raw is True:
            continue
        if isinstance(raw, str):
            # "owner only; permission=order:pay" can itself be a mini annotation.
            ann = _parse_annotations([raw])
            guards.extend(ann.guards)
            if not ann.guards:
                guards.append(normalize_guard(raw))
            actors.extend(ann.actors)
        else:
            for entry in _as_list(raw):
                guard = normalize_guard(entry)
                if guard:
                    guards.append(guard)
    for perm_key in ("permission", "required_permission", "permissions"):
        raw = item.get(perm_key)
        for entry in _as_list(raw):
            if entry in (None, "", False):
                continue
            text = str(entry).split(":", 1)[1] if str(entry).lower().startswith(("permission:", "perm:")) else str(entry)
            guards.append("permission:" + _clean_token(text))
    if item.get("owner_only") is True or item.get("must_own") is True or item.get("owner_guard") is True:
        guards.append("owner")
    if item.get("tenant_only") is True or item.get("same_tenant") is True or item.get("tenant_guard") is True:
        guards.append("tenant")
    if (item.get("requires_auth") is True or item.get("auth_required") is True
            or item.get("require_auth") is True or item.get("authenticated") is True
            or item.get("login_required") is True):
        guards.append("authenticated")
    # `actor=owner` is an ownership constraint expressed as an actor token.
    guards = [g for g in guards if g]

    endpoint = ""
    method = ""
    for key in ("endpoint", "route", "path", "url", "uri"):
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            method, endpoint = _unpack_method_endpoint(val, default="")
            break
    for key in ("method", "http_method", "verb"):
        val = item.get(key)
        if isinstance(val, str) and val.strip().upper() in _ALL_HTTP_METHODS:
            method = val.strip().upper()
            break
    if not method:
        method = "POST"

    fields: list[str] = []
    raw_fields = _first_value(item, "fields", "params", "parameters", "body_fields")
    if isinstance(raw_fields, Mapping):
        fields.extend(str(k) for k in raw_fields)
    elif raw_fields is not None:
        fields.extend(str(x) for x in _as_list(raw_fields) if str(x).strip())

    res_raw = _first_value(item, "resource_type", "resource", "object", "object_type", "entity")
    if isinstance(res_raw, Mapping):
        res_raw = _first_value(res_raw, "type", "name", "id")
    resource_type = _norm_state(res_raw) if res_raw else default_resource
    raw_id = _first_value(item, "id", "transition_id", "key")
    tid = str(raw_id).strip() if raw_id else f"{action}_to_{to_state}"
    return Transition(
        id=tid, action=action, from_states=from_states, to_state=to_state,
        actors=tuple(actors), guards=tuple(guards), resource_type=resource_type,
        method=method, endpoint=endpoint, fields=tuple(fields), source=source, confidence=0.92,
    )


def _workflow_from_mapping(mapping: Mapping[str, Any], registry: dict[str, _WFBuilder], *,
                           source: str, default_id: str = "", shared: Mapping[str, Any] | None = None) -> _WFBuilder | None:
    shared = shared if shared is not None else mapping
    raw_name = _first_value(mapping, "name", "title") or mapping.get("workflow") or mapping.get("id") or default_id
    if isinstance(raw_name, Mapping):
        raw_name = _first_value(raw_name, "name", "id") or default_id
    name = str(raw_name or default_id or "business_flow").strip()
    wid = _first_value(mapping, "id", "workflow_id", "key")
    builder = _ensure_builder(registry, name, default_id=str(wid) if wid else _slug_id(name, "business_flow"),
                              source=source, confidence=0.92)
    if mapping.get("name") and builder.name == builder.id:
        builder.name = str(mapping["name"])

    states_raw = _first_value(mapping, "states", "statuses", "state_set")
    if isinstance(states_raw, str):
        state_values = _split_simple_list(states_raw)
        if _ARROW_DETECT_RE.search(states_raw):
            state_values = [_clean_state_segment(s) for s in _ARROW_RE.split(states_raw)]
    elif isinstance(states_raw, Mapping):
        state_values = list(states_raw.keys())
    else:
        state_values = list(_as_list(states_raw))
    for item in state_values:
        _add_state(builder, item)

    initial_raw = _first_value(mapping, "initial", "initial_state", "initial_states", "start", "start_state", "entry")
    for item in _split_simple_list(initial_raw) if isinstance(initial_raw, str) else _as_list(initial_raw):
        state = _add_state(builder, item)
        if state and state not in builder.initial:
            builder.initial.append(state)
    terminal_raw = _first_value(mapping, "terminal", "terminal_states", "final", "final_states", "end", "end_states")
    for item in _split_simple_list(terminal_raw) if isinstance(terminal_raw, str) else _as_list(terminal_raw):
        state = _add_state(builder, item)
        if state and state not in builder.terminal:
            builder.terminal.append(state)

    resources = _parse_resources(mapping.get("resources")) + _parse_resources(mapping.get("resource"))
    if mapping is not shared:
        resources += _parse_resources(shared.get("resources")) + _parse_resources(shared.get("resource"))
    for resource in resources:
        _add_resource(builder, resource)
    default_resource = ""
    if len({r.type for r in resources if r.type}) == 1:
        default_resource = next(r.type for r in resources if r.type)

    actors = _parse_actors(mapping.get("actors")) + _parse_actors(mapping.get("roles"))
    if mapping is not shared:
        actors += _parse_actors(shared.get("actors")) + _parse_actors(shared.get("roles"))
    for actor in actors:
        _add_actor(builder, actor)

    raw_transitions = _first_value(mapping, "transitions", "edges")
    for raw in _as_list(raw_transitions):
        transition: Transition | None = None
        if isinstance(raw, Mapping):
            transition = _transition_from_mapping(
                raw, builder=builder, source=source, default_resource=default_resource)
        elif isinstance(raw, str):
            parsed_strings = _parse_transition_string(raw, source=source)
            for transition in parsed_strings:
                _add_transition(builder, transition)
            continue
        if transition is not None:
            _add_transition(builder, transition)
    return builder


def _parse_transition_string(text: str, *, source: str = "") -> list[Transition]:
    core, chunks = _split_annotations(text)
    ann = _parse_annotations(chunks)
    parsed = _parse_arrow_core(core)
    if not parsed:
        return []
    states: list[str] = parsed["states"]
    prefix = _norm_action(parsed["prefix"]) if parsed["prefix"] else ""
    endpoint = parsed.get("endpoint") or ann.endpoint
    method = parsed.get("method") or ann.method or "POST"
    out: list[Transition] = []
    for idx in range(len(states) - 1):
        src, dst = states[idx], states[idx + 1]
        action = prefix if idx == 0 and prefix else f"to_{dst}"
        out.append(Transition(
            id=f"{action}_to_{dst}", action=action, from_states=(src,), to_state=dst,
            actors=tuple(ann.actors), guards=tuple(ann.guards), method=method, endpoint=endpoint,
            fields=tuple(ann.fields), source=source, confidence=0.88,
        ))
    return out


def _ingest_structured(value: Any, registry: dict[str, _WFBuilder], *, source: str = "",
                       default_id: str = "business_flow", shared: Mapping[str, Any] | None = None) -> None:
    if isinstance(value, str):
        if not value.strip() or value.strip()[0] not in "[{":
            return
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return
    if isinstance(value, (list, tuple)):
        for item in value:
            _ingest_structured(item, registry, source=source, default_id=default_id, shared=shared)
        return
    if not isinstance(value, Mapping):
        return
    # Containers: {"business_logic": {...}}, {"workflows": [...]}, {"model": {...}} ...
    for key in _WORKFLOW_CONTAINER_KEYS:
        inner = value.get(key)
        if isinstance(inner, Mapping) and inner is not value:
            if "workflows" in inner or "business_workflows" in inner:
                _ingest_structured(inner, registry, source=source, default_id=default_id)
            elif _looks_like_workflow(inner):
                _workflow_from_mapping(inner, registry, source=source, default_id=default_id, shared=inner)
            else:
                _ingest_structured(inner, registry, source=source, default_id=default_id, shared=value)
        elif isinstance(inner, (list, tuple)):
            for item in inner:
                if isinstance(item, Mapping):
                    if _looks_like_workflow(item):
                        _workflow_from_mapping(item, registry, source=source, default_id=default_id,
                                               shared=value if shared is None else shared)
                    elif _looks_like_container(item):
                        _ingest_structured(item, registry, source=source, default_id=default_id)
    model = value.get("model")
    if isinstance(model, (Mapping, list)) and _looks_like_container(model):
        _ingest_structured(model, registry, source=source, default_id=default_id)
    for key in ("workflows", "business_workflows"):
        wfs = value.get(key)
        if isinstance(wfs, Mapping):
            for name, item in wfs.items():
                if isinstance(item, Mapping):
                    _workflow_from_mapping(item, registry, source=source, default_id=_slug_id(name, "workflow"),
                                           shared=value)
                elif _looks_like_workflow(item):
                    _ingest_structured(item, registry, source=source, default_id=_slug_id(name, "workflow"))
        elif isinstance(wfs, (list, tuple)):
            for item in wfs:
                if isinstance(item, Mapping):
                    _workflow_from_mapping(item, registry, source=source, default_id=default_id, shared=value)
    if _looks_like_workflow(value):
        _workflow_from_mapping(value, registry, source=source, default_id=default_id,
                               shared=value if shared is None else shared)
    elif isinstance(value.get("workflow"), Mapping) and _looks_like_workflow(value["workflow"]):
        _workflow_from_mapping(value["workflow"], registry, source=source, default_id=default_id, shared=value)


def _iter_embedded_json(text: str) -> Iterable[Any]:
    """Yield plausible structured-model JSON values mentioned in prose."""
    if not text or not any(token in text for token in ('"transitions"', '"workflows"', '"states"')):
        return
    try:
        decoder = json.JSONDecoder()
    except Exception:  # pragma: no cover - json is always available
        return
    starts = 0
    for idx, ch in enumerate(text):
        if ch not in "{[":
            continue
        starts += 1
        if starts > 80:
            break
        try:
            obj, _end = decoder.raw_decode(text[idx:])
        except (ValueError, TypeError):
            continue
        if isinstance(obj, Mapping):
            if _looks_like_workflow(obj) or _looks_like_container(obj):
                yield obj
        elif isinstance(obj, list):
            if any(isinstance(x, Mapping) and _looks_like_workflow(x) for x in obj):
                yield obj


# ---------------------------------------------------------------------------
# Prose extraction
# ---------------------------------------------------------------------------

def _parse_prose_text(text: str, registry: dict[str, _WFBuilder], *, source: str = "",
                      confidence: float = 0.6) -> None:
    current: str | None = None
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("```"):
            continue
        heading = re.match(r"^#{1,6}\s+(.+?)\s*#*$", line)
        if heading:
            name = _display_workflow_name(heading.group(1))
            if name:
                current = _ensure_builder(registry, name, source=source, confidence=confidence).id
            continue
        line = re.sub(r"^\s*(?:[-*+•]|\d+[.)、])\s+", "", line).strip()
        line = line.replace("**", "").strip()
        if not line or line.startswith("```"):
            continue

        if _DIRECTIVE_ARROW.search(line):
            # Endpoint prefix such as "POST /api/orders/{id}/pay: pending -> paid".
            core, chunks = _split_annotations(line)
            ann = _parse_annotations(chunks)
            parsed = _parse_arrow_core(core)
            if not parsed:
                continue
            states: list[str] = parsed["states"]
            prefix = str(parsed.get("prefix") or "").strip()
            endpoint = parsed.get("endpoint") or ann.endpoint
            method = parsed.get("method") or ann.method or "POST"
            ep_wf, ep_action = _endpoint_info(endpoint) if endpoint else ("", "")
            wf_like = _workflow_name_from_prefix(prefix) if prefix else ""
            action_for_first = ""
            if current is None:
                if wf_like:
                    wf_name, first_action = wf_like, ""
                elif endpoint and ep_wf:
                    wf_name, first_action = ep_wf, ep_action
                elif prefix:
                    wf_name = prefix
                    first_action = _norm_action(prefix) if len(states) == 2 else ""
                else:
                    wf_name, first_action = "business_flow", ""
                builder = _ensure_builder(registry, wf_name, source=source, confidence=confidence)
                current = builder.id
                action_for_first = first_action
            else:
                builder = registry[current]
                if prefix:
                    action_for_first = _norm_action(prefix)
                elif endpoint and ep_action:
                    action_for_first = ep_action
            for idx in range(len(states) - 1):
                src_state, dst_state = states[idx], states[idx + 1]
                action = action_for_first if idx == 0 and action_for_first else f"to_{dst_state}"
                transition = Transition(
                    id=f"{action}_to_{dst_state}", action=action, from_states=(src_state,),
                    to_state=dst_state, actors=tuple(ann.actors), guards=tuple(ann.guards),
                    method=method, endpoint=endpoint, fields=tuple(ann.fields), source=source,
                    confidence=confidence,
                )
                _add_transition(builder, transition)
            continue

        m = re.match(r"^(?:workflow|flow|business[_ ]workflow|process|工作流|业务流程|流程|状态机)\s*[:：]\s*(.+)$",
                     line, re.I)
        if m and not re.match(r"^(?:states?|actors?|roles?|resources?)\b", m.group(1), re.I):
            name = _display_workflow_name(m.group(1))
            if name:
                current = _ensure_builder(registry, name, source=source, confidence=confidence).id
            continue

        m = re.match(r"^(?:(?P<wf>.+?)\s+)?(?:states?|status(?:es)?|状态列表|状态)\s*[:：]\s*(?P<vals>.+)$", line, re.I)
        if m and not re.match(r"^(?:initial|terminal|final|start|end)\b", line, re.I):
            vals = _split_simple_list(m.group("vals"))
            if m.group("wf"):
                builder = _ensure_builder(registry, _display_workflow_name(m.group("wf")), source=source,
                                          confidence=confidence)
                current = builder.id
            else:
                builder = registry[current] if current in registry else _ensure_builder(
                    registry, "business_flow", source=source, confidence=confidence)
                current = builder.id
            for val in vals:
                _add_state(builder, val)
            continue

        m = re.match(r"^(?:(?P<wf>.+?)\s+)?(?:actors?|roles?|participants?|角色|参与方)\s*[:：]\s*(?P<vals>.+)$", line, re.I)
        if m:
            if m.group("wf"):
                builder = _ensure_builder(registry, _display_workflow_name(m.group("wf")), source=source,
                                          confidence=confidence)
                current = builder.id
            else:
                builder = registry[current] if current in registry else _ensure_builder(
                    registry, "business_flow", source=source, confidence=confidence)
                current = builder.id
            for actor in _parse_actors(_simple_list(m.group("vals"))):
                _add_actor(builder, actor)
            continue

        m = re.match(r"^(?:(?P<wf>.+?)\s+)?(?:resources?|entities?|objects?|资源|对象)\s*[:：]\s*(?P<vals>.+)$", line, re.I)
        if m:
            if m.group("wf"):
                builder = _ensure_builder(registry, _display_workflow_name(m.group("wf")), source=source,
                                          confidence=confidence)
                current = builder.id
            else:
                builder = registry[current] if current in registry else _ensure_builder(
                    registry, "business_flow", source=source, confidence=confidence)
                current = builder.id
            for resource in _parse_resources(m.group("vals")):
                _add_resource(builder, resource)
            continue

        m = re.match(r"^(?:initial|start|entry|起始|初始)(?:\s+states?)?\s*[:：]\s*(.+)$", line, re.I)
        if m:
            if current in registry:
                for val in _split_simple_list(m.group(1)):
                    state = _add_state(registry[current], val)
                    if state and state not in registry[current].initial:
                        registry[current].initial.append(state)
            continue
        m = re.match(r"^(?:terminal|final|end|结束|终态)(?:\s+states?)?\s*[:：]\s*(.+)$", line, re.I)
        if m:
            if current in registry:
                for val in _split_simple_list(m.group(1)):
                    state = _add_state(registry[current], val)
                    if state and state not in registry[current].terminal:
                        registry[current].terminal.append(state)
            continue


def _doc_text(item: Any) -> str:
    if isinstance(item, str):
        return item
    if not isinstance(item, Mapping):
        return str(item or "")
    parts: list[str] = []
    for key in ("summary", "title", "detail", "description", "body", "evidence", "impact", "content",
                "text", "message", "notes", "note", "result", "conclusion", "claim"):
        val = item.get(key)
        if isinstance(val, str) and val.strip() and val not in parts:
            parts.append(val)
    payload = item.get("payload")
    if isinstance(payload, Mapping):
        for key in ("summary", "detail", "notes", "note", "description", "evidence", "fact"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip() and val not in parts:
                parts.append(val)
    return "\n".join(parts)


def _doc_source(kind: str, item: Any, index: int) -> str:
    if isinstance(item, Mapping):
        ident = item.get("id") or item.get("node_id") or item.get("finding_id")
        if ident is not None:
            return f"{kind}#{ident}"
        payload = item.get("payload")
        if isinstance(payload, Mapping) and payload.get("id") is not None:
            return f"{kind}#{payload['id']}"
    return f"{kind}[{index}]"


def _extract_doc(item: Any, kind: str, index: int, registry: dict[str, _WFBuilder]) -> None:
    source = _doc_source(kind, item, index)
    embedded: list[Any] = []
    if isinstance(item, Mapping):
        if _looks_like_workflow(item) or _looks_like_container(item):
            embedded.append(item)
        payload = item.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (TypeError, ValueError):
                payload = None
        if isinstance(payload, Mapping):
            if _looks_like_workflow(payload) or _looks_like_container(payload):
                embedded.append(payload)
            for key in ("business_logic", "workflow", "model", "business_logic_model"):
                val = payload.get(key)
                if isinstance(val, (Mapping, list)):
                    embedded.append(val)
        for key in ("business_logic", "business_logic_model", "business_model"):
            val = item.get(key)
            if isinstance(val, (Mapping, list)):
                embedded.append(val)
    text = _doc_text(item)
    for obj in embedded:
        _ingest_structured(obj, registry, source=source)
    for obj in _iter_embedded_json(text):
        _ingest_structured(obj, registry, source=source)
    _parse_prose_text(text, registry, source=source)


def extract_business_model(facts: Any = None, findings: Any = None, *, texts: Any = None) -> BusinessLogicModel:
    """Extract a :class:`BusinessLogicModel` from facts/findings (best effort).

    ``facts``/``findings`` accept a single item or an iterable.  Items may be
    strings or mappings (summary/detail/evidence/payload...).  Structured
    JSON-like payloads are parsed first, then lightweight prose patterns
    such as ``pay: pending -> paid [owner only; permission=order:pay]``.
    """
    registry: dict[str, _WFBuilder] = {}
    for kind, items in (("fact", facts), ("finding", findings), ("text", texts)):
        if items is None:
            continue
        if isinstance(items, (str, Mapping)):
            items = [items]
        for idx, item in enumerate(items):
            _extract_doc(item, kind, idx, registry)
    return _finalize_model(registry)


extract_model = extract_business_model
extract_logic_model = extract_business_model


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

_VIOLATION_PRIORITY = (
    "idor", "bypass_attempt", "unauthenticated", "unauthorized_actor", "missing_permission", "missing_role",
    "owner_required", "tenant_required", "unverified_guard",
    "unknown_transition", "unknown_action", "unknown_state", "illegal_state",
    "illegal_transition", "unknown_workflow",
)


def _primary_code(codes: Iterable[str]) -> str:
    vals = set(codes)
    for code in _VIOLATION_PRIORITY:
        if code in vals:
            return code
    return next(iter(vals), "")


def _is_privileged(actor: Actor) -> bool:
    if any(role in _PRIVILEGED_ROLES for role in actor.roles):
        return True
    return any(p in {"*", "admin", "superadmin", "all"} for p in actor.permissions)


def _actor_has_permission(actor: Actor, need: str) -> bool:
    need = _clean_token(need)
    for perm in actor.permissions:
        p = _clean_token(perm)
        if p in {"*", need}:
            return True
        if p.endswith("*") and need.startswith(p[:-1]):
            return True
    return False


def _actor_matches_token(actor: Actor, token: str, resource: Resource | None) -> bool:
    t = normalize_actor_token(token)
    if t in _WILDCARD_ACTORS:
        return True
    if t == "authenticated":
        return actor.authenticated
    if t == "anonymous":
        return not actor.authenticated
    if t == "owner":
        return bool(resource and resource.owner) and actor.id.casefold() == resource.owner.casefold()
    if t.startswith("role:"):
        t = t[5:]
    return t == actor.id.casefold() or t in {r.casefold() for r in actor.roles}


def _resource_from_value(value: Any) -> Resource | None:
    if value is None:
        return None
    if isinstance(value, Resource):
        return value
    if isinstance(value, Mapping):
        return _resource_from_mapping(value)
    text = str(value).strip()
    return Resource(id=text) if text else None


def _satisfied_set(req: TransitionRequest) -> set[str]:
    raw = _as_list(req.satisfied)
    out: set[str] = set()
    for item in raw:
        for part in _simple_list(item):
            if not part:
                continue
            out.add(part.strip().lower())
            guard = normalize_guard(part)
            if guard:
                out.add(guard)
    return out


def _request_from_inputs(request: Any, kwargs: dict[str, Any]) -> TransitionRequest:
    data: dict[str, Any] = {}
    if isinstance(request, TransitionRequest):
        data = {
            "action": request.action, "from_state": request.from_state, "to_state": request.to_state,
            "actor": request.actor, "resource": request.resource, "transition_id": request.transition_id,
            "workflow": request.workflow, "satisfied": request.satisfied,
        }
    elif isinstance(request, Mapping):
        aliases = {
            "action": ("action", "transition", "event", "operation", "name"),
            "from_state": ("from_state", "from", "current_state", "source_state", "src"),
            "to_state": ("to_state", "to", "target_state", "target", "dst"),
            "actor": ("actor", "actor_id", "as_actor", "principal", "user"),
            "resource": ("resource", "resource_obj", "target_resource"),
            "transition_id": ("transition_id", "id"),
            "workflow": ("workflow", "workflow_id"),
            "satisfied": ("satisfied", "satisfied_guards", "verified_guards"),
        }
        for field_name, keys in aliases.items():
            for key in keys:
                if key in request:
                    data[field_name] = request[key]
                    break
    elif request is not None:
        raise TypeError("request must be a TransitionRequest, mapping, or None")
    aliases = {
        "action": ("action", "transition", "event"),
        "from_state": ("from_state", "from"),
        "to_state": ("to_state", "to"),
        "actor": ("actor", "actor_id"),
        "resource": ("resource", "resource_obj"),
        "transition_id": ("transition_id",),
        "workflow": ("workflow", "workflow_id"),
        "satisfied": ("satisfied", "satisfied_guards"),
    }
    for key, value in kwargs.items():
        if value is None:
            continue
        matched = False
        for field_name, names in aliases.items():
            if key in names:
                data[field_name] = value
                matched = True
                break
        if not matched:
            raise TypeError(f"validate_transition() got an unexpected keyword argument {key!r}")
    satisfied = data.get("satisfied") or ()
    if isinstance(satisfied, str):
        satisfied = tuple(_split_simple_list(satisfied))
    else:
        satisfied = tuple(_as_list(satisfied))
    return TransitionRequest(
        action=_norm_action(data.get("action") or ""),
        from_state=_norm_state(data.get("from_state") or ""),
        to_state=_norm_state(data.get("to_state") or ""),
        actor=data.get("actor"),
        resource=data.get("resource"),
        transition_id=str(data.get("transition_id") or "").strip(),
        workflow=str(data.get("workflow") or "").strip(),
        satisfied=tuple(str(s) for s in satisfied if str(s).strip()),
    )


def _match_transitions(wf: BusinessWorkflow, req: TransitionRequest) -> list[Transition]:
    out = list(wf.transitions)
    if req.transition_id:
        want = req.transition_id.casefold()
        out = [t for t in out if t.id.casefold() == want]
    if req.action:
        out = [t for t in out if t.action == req.action]
    if req.from_state:
        out = [t for t in out if req.from_state in t.from_states]
    if req.to_state:
        out = [t for t in out if t.to_state == req.to_state]
    return out


def _select_workflow(model: BusinessLogicModel | BusinessWorkflow, req: TransitionRequest) -> BusinessWorkflow | None:
    if isinstance(model, BusinessWorkflow):
        if req.workflow:
            want = req.workflow.strip().lower()
            if want not in {model.id.lower(), model.name.strip().lower(), _slug_id(model.name, "")}:
                return None
        return model
    if not isinstance(model, BusinessLogicModel):
        raise TypeError("model must be a BusinessLogicModel or BusinessWorkflow")
    if req.workflow:
        direct = model.get(req.workflow)
        if direct is not None:
            return direct
        want = _slug_id(req.workflow, "")
        for wf in model.workflows:
            if _slug_id(wf.id, "") == want or _slug_id(wf.name, "") == want:
                return wf
        return None
    if len(model.workflows) == 1:
        return model.workflows[0]
    for wf in model.workflows:
        if _match_transitions(wf, req):
            return wf
    if req.action:
        for wf in model.workflows:
            if wf.transitions_for(req.action):
                return wf
    return None


def _find_path(wf: BusinessWorkflow, start: str, target: str, *, min_edges: int = 1,
               exclude_ids: frozenset[str] = frozenset(), max_edges: int | None = None) -> tuple[str, ...] | None:
    """DFS for a path start -> target with at least ``min_edges`` edges (simple path)."""
    if not start or not target or start not in set(wf.all_states()):
        return None
    if target not in set(wf.all_states()):
        return None
    adjacency: dict[str, list[str]] = {}
    for t in wf.transitions:
        if t.id in exclude_ids:
            continue
        for src in t.from_states:
            adjacency.setdefault(src, []).append(t.to_state)
    if max_edges is None:
        max_edges = max(min_edges, len(wf.all_states()) + 1)

    def dfs(node: str, path: list[str], seen: set[str]) -> tuple[str, ...] | None:
        if node == target and len(path) - 1 >= min_edges:
            return tuple(path)
        if len(path) - 1 >= max_edges:
            return None
        for nxt in adjacency.get(node, ()):
            if nxt in seen:
                continue
            found = dfs(nxt, path + [nxt], seen | {nxt})
            if found is not None:
                return found
        return None

    return dfs(start, [start], {start})


def _eval_transition(wf: BusinessWorkflow, t: Transition, req: TransitionRequest, actor: Actor,
                     resource: Resource | None, satisfied: set[str]) -> ValidationResult:
    fail_codes: list[str] = []
    warnings: list[str] = []
    reasons: list[str] = []
    unverified: list[str] = []

    owner_mismatch = bool(resource and resource.owner and actor.authenticated
                          and actor.id.casefold() != resource.owner.casefold())
    tenant_mismatch = bool(resource and resource.tenant and actor.tenant
                           and actor.tenant.casefold() != resource.tenant.casefold())
    privileged = _is_privileged(actor)
    explicit_owner = ("owner" in t.guards) or ("owner" in t.actors)
    explicit_tenant = ("tenant" in t.guards) or ("tenant" in t.actors)

    # --- actor allow-list ---------------------------------------------------
    if t.actors:
        matched = any(_actor_matches_token(actor, tok, resource) for tok in t.actors)
        if not matched:
            if "owner" in t.actors and not (resource and resource.owner):
                unverified.append("actor:owner")
                fail_codes.append("unverified_guard")
                reasons.append("ownership is required by the actor allow-list but no resource owner evidence was supplied")
            elif "owner" in t.actors and owner_mismatch and not privileged:
                fail_codes.append("idor")
                reasons.append(
                    f"actor '{actor.id}' is not the owner of resource '{resource.id if resource else ''}'")
            else:
                fail_codes.append("unauthorized_actor")
                reasons.append(
                    f"actor '{actor.id}' (roles: {', '.join(actor.roles) or 'none'}) is not allowed; "
                    f"allowed actors: {', '.join(t.actors)}")

    # --- guards -------------------------------------------------------------
    for guard in t.guards:
        if guard in satisfied:
            continue
        if guard.startswith("permission:") and guard.split(":", 1)[1] in satisfied:
            continue
        if guard.startswith("role:") and guard.split(":", 1)[1] in satisfied:
            continue
        if guard == "authenticated":
            if not actor.authenticated:
                fail_codes.append("unauthenticated")
                reasons.append("transition requires an authenticated actor")
        elif guard == "owner":
            if not resource or not resource.owner:
                unverified.append("owner")
                fail_codes.append("unverified_guard")
                reasons.append("owner guard could not be checked: no resource owner evidence was supplied")
            elif actor.id.casefold() != resource.owner.casefold():
                if not actor.authenticated:
                    fail_codes.append("unauthenticated")
                elif privileged:
                    fail_codes.append("owner_required")
                else:
                    fail_codes.append("idor")
                reasons.append(
                    f"owner guard failed: resource '{resource.id}' is owned by '{resource.owner}', not '{actor.id}'")
        elif guard == "tenant":
            if not resource or not resource.tenant or not actor.tenant:
                unverified.append("tenant")
                fail_codes.append("unverified_guard")
                reasons.append("tenant guard could not be checked: resource tenant or actor tenant is missing")
            elif resource.tenant.casefold() != actor.tenant.casefold():
                if privileged:
                    fail_codes.append("tenant_required")
                else:
                    fail_codes.append("idor")
                reasons.append(
                    f"tenant guard failed: resource tenant '{resource.tenant}' != actor tenant '{actor.tenant}'")
        elif guard.startswith("permission:"):
            need = guard.split(":", 1)[1]
            if not _actor_has_permission(actor, need):
                fail_codes.append("missing_permission")
                reasons.append(f"actor '{actor.id}' lacks permission '{need}'")
        elif guard.startswith("role:"):
            need_role = guard.split(":", 1)[1]
            if need_role not in {r.casefold() for r in actor.roles} and need_role not in actor.permissions:
                fail_codes.append("missing_role")
                reasons.append(f"actor '{actor.id}' lacks role '{need_role}'")
        else:
            unverified.append(guard)
            fail_codes.append("unverified_guard")
            reasons.append(f"guard '{guard}' is opaque; pass satisfied=('{guard}',) with evidence to verify it")

    # --- IDOR / ownership analysis -----------------------------------------
    idor = False
    if owner_mismatch:
        if explicit_owner:
            if not privileged:
                idor = True
        elif not privileged:
            idor = True
            warnings.append("cross_owner_without_owner_guard")
            reasons.append(
                f"actor '{actor.id}' differs from resource owner '{resource.owner if resource else ''}' "
                "and the transition has no owner guard")
    if tenant_mismatch:
        if explicit_tenant:
            if not privileged:
                idor = True
        elif not privileged:
            idor = True
            warnings.append("cross_tenant_without_tenant_guard")
            reasons.append(
                f"actor tenant '{actor.tenant}' differs from resource tenant '{resource.tenant if resource else ''}' "
                "and the transition has no tenant guard")

    fail_codes = list(_dedupe(fail_codes))
    warnings = list(_dedupe(warnings))
    reasons = list(_dedupe(reasons))
    unverified = list(_dedupe(unverified))
    allowed = not fail_codes
    codes = tuple(_dedupe([*fail_codes, *warnings]))
    return ValidationResult(
        allowed=allowed, legal=True, workflow=wf.id, transition_id=t.id, action=t.action,
        from_state=req.from_state or t.from_state, to_state=req.to_state or t.to_state,
        violation="" if allowed else _primary_code(fail_codes),
        reasons=tuple(reasons), codes=codes, warnings=tuple(warnings), bypass=False, idor=idor,
        unverified_guards=tuple(unverified),
    )


def _diagnose_no_match(wf: BusinessWorkflow, req: TransitionRequest) -> ValidationResult:
    known = set(wf.all_states())
    from_state = req.from_state
    to_state = req.to_state

    def fail(violation: str, *, legal: bool = False, reasons: Iterable[str] = (),
             codes: Iterable[str] = (), to: str | None = None) -> ValidationResult:
        code_vals = tuple(_dedupe([violation, *codes]))
        return ValidationResult(
            allowed=False, legal=legal, workflow=wf.id, action=req.action, from_state=from_state,
            to_state=to if to is not None else to_state, violation=violation,
            reasons=tuple(reasons), codes=code_vals, bypass=(violation == "bypass_attempt"),
        )

    def bypass(path: tuple[str, ...], final: str = "") -> ValidationResult:
        display = list(path)
        if final and (not display or display[-1] != final):
            display.append(final)
        target = to_state or (display[-1] if display else "")
        return ValidationResult(
            allowed=False, legal=False, workflow=wf.id, action=req.action, from_state=from_state,
            to_state=target, violation="bypass_attempt",
            reasons=(f"proposed transition skips required intermediate states: {' -> '.join(display)}",),
            codes=("bypass_attempt",), bypass=True,
        )

    if req.transition_id:
        return fail("unknown_transition", reasons=[f"transition '{req.transition_id}' does not exist in workflow '{wf.id}'"])

    if req.action:
        action_transitions = [t for t in wf.transitions if t.action == req.action]
        if not action_transitions:
            if from_state and to_state and from_state in known and to_state in known:
                path = _find_path(wf, from_state, to_state, min_edges=2)
                if path:
                    return bypass(path)
            return fail("unknown_action", reasons=[
                f"action '{req.action}' is not defined in workflow '{wf.id}'"])
        from_matches = [t for t in action_transitions if from_state in t.from_states]
        if from_matches:
            return fail("illegal_transition", reasons=[
                f"action '{req.action}' is legal from '{from_state}' but not to '{to_state}'"])
        if not from_state:
            return fail("illegal_state", reasons=[
                f"action '{req.action}' exists in workflow '{wf.id}' but the current state is missing"])
        if from_state not in known:
            return fail("unknown_state", reasons=[f"state '{from_state}' is not part of workflow '{wf.id}'"])
        for t in action_transitions:
            if not to_state or to_state == t.to_state:
                for src in t.from_states:
                    if src == from_state:
                        continue
                    path = _find_path(wf, from_state, src, min_edges=1)
                    if path:
                        return bypass(path, final=t.to_state)
        if to_state and to_state in known:
            path = _find_path(wf, from_state, to_state, min_edges=2)
            if path:
                return bypass(path)
        return fail("illegal_state", reasons=[
            f"action '{req.action}' is not legal from state '{from_state}'"])

    if from_state and to_state:
        if from_state not in known:
            return fail("unknown_state", reasons=[f"state '{from_state}' is not part of workflow '{wf.id}'"])
        if to_state not in known:
            return fail("unknown_state", reasons=[f"state '{to_state}' is not part of workflow '{wf.id}'"])
        path = _find_path(wf, from_state, to_state, min_edges=2)
        if path:
            return bypass(path)
        return fail("illegal_transition", reasons=[
            f"no transition from '{from_state}' to '{to_state}' exists in workflow '{wf.id}'"])
    if from_state:
        if from_state not in known:
            return fail("unknown_state", reasons=[f"state '{from_state}' is not part of workflow '{wf.id}'"])
        return fail("illegal_transition", reasons=[
            f"no transition from '{from_state}' matches the request in workflow '{wf.id}'"])
    if to_state:
        if to_state not in known:
            return fail("unknown_state", reasons=[f"state '{to_state}' is not part of workflow '{wf.id}'"])
        return fail("illegal_transition", reasons=[
            f"no transition to '{to_state}' matches the request in workflow '{wf.id}'"])
    return fail("illegal_transition", reasons=[
        "no transition could be matched; supply transition_id or action/from_state/to_state"])


def validate_transition(model: BusinessLogicModel | BusinessWorkflow, request: Any = None,
                        **kwargs: Any) -> ValidationResult:
    """Validate a proposed transition against the extracted policy.

    ``request`` may be a :class:`TransitionRequest`, a mapping, or ``None`` with
    keyword arguments (``action=``, ``from_state=``, ``to_state=``, ``actor=``,
    ``resource=``, ``workflow=``, ``transition_id=``, ``satisfied=``).

    Result semantics:

    * ``legal`` - a transition with that action/source/target exists in the
      model.  An illegal state skip keeps ``legal=False`` and sets ``bypass``.
    * ``allowed`` - the transition is legal and the actor/guards pass.
    * ``idor`` - ownership/tenant evidence contradicts the transition's
      authorization.  It can be true together with ``allowed=True`` when the
      extracted policy is broad but the resource belongs to someone else
      (``warnings`` then contains ``cross_owner_without_owner_guard``).
    * Opaque guards are conservative: they block ``allowed`` and appear in
      ``unverified_guards`` until the caller supplies them via ``satisfied``.
    """
    req = _request_from_inputs(request, kwargs)
    wf = _select_workflow(model, req)
    if wf is None:
        return ValidationResult(
            allowed=False, legal=False, workflow=req.workflow, violation="unknown_workflow",
            reasons=(f"workflow '{req.workflow}' is not present in the model",),
            codes=("unknown_workflow",), action=req.action, from_state=req.from_state,
            to_state=req.to_state,
        )
    actor = _actor_from_value(req.actor)
    resource = _resource_from_value(req.resource)
    matched = _match_transitions(wf, req)
    if not matched:
        return _diagnose_no_match(wf, req)
    satisfied = _satisfied_set(req)
    results = [_eval_transition(wf, t, req, actor, resource, satisfied) for t in matched]
    for result in results:
        if result.allowed:
            return result
    results.sort(key=lambda r: (r.violation == "unverified_guard", len(r.codes)))
    return results[0]


# ---------------------------------------------------------------------------
# Static audit: bypass and IDOR candidates
# ---------------------------------------------------------------------------

def _transition_is_privileged_only(t: Transition) -> bool:
    if not t.actors:
        return False
    tokens: list[str] = []
    for token in t.actors:
        tok = normalize_actor_token(token)
        if tok in _WILDCARD_ACTORS or tok in {"authenticated", "anonymous", "owner"}:
            return False
        if tok.startswith("role:"):
            tok = tok[5:]
        tokens.append(tok)
    return bool(tokens) and all(tok in _PRIVILEGED_ROLES for tok in tokens)


def audit_workflow(workflow: BusinessWorkflow) -> list[ModelRisk]:
    """List static bypass/IDOR review candidates for one workflow."""
    risks: list[ModelRisk] = []
    for t in workflow.transitions:
        # --- IDOR candidate: a state change reachable without object ownership --
        owner_guarded = "owner" in t.guards or "owner" in t.actors
        if not owner_guarded and not _transition_is_privileged_only(t):
            has_tenant_guard = "tenant" in t.guards or "tenant" in t.actors
            actors = ", ".join(t.actors) if t.actors else "unspecified/any actor"
            if not t.actors:
                severity = "high"
            elif has_tenant_guard:
                severity = "medium"
            else:
                severity = "medium"
            detail = (
                f"'{t.action}' ({t.from_state} -> {t.to_state}) has no ownership guard; "
                f"allowed actors: {actors}. Confirm whether an object id owned by another "
                "user/tenant can be supplied (IDOR) and that ownership is checked server-side."
            )
            if has_tenant_guard:
                detail += " A tenant guard exists, but same-tenant cross-user access is still unchecked."
            risks.append(ModelRisk(
                kind="idor", workflow=workflow.id, transition_id=t.id, action=t.action,
                severity=severity, detail=detail,
                codes=("missing_owner_guard",) + (() if not has_tenant_guard else ("tenant_scoped_only",)),
            ))
        # --- Bypass candidate: direct shortcut over a multi-step path ----------
        for src in t.from_states:
            path = _find_path(workflow, src, t.to_state, min_edges=2,
                              exclude_ids=frozenset({t.id}))
            if path:
                guarded = bool(t.guards or t.actors)
                risks.append(ModelRisk(
                    kind="bypass", workflow=workflow.id, transition_id=t.id, action=t.action,
                    severity="medium" if guarded else "high",
                    detail=(
                        f"'{t.action}' goes directly {src} -> {t.to_state} while a longer path "
                        f"exists: {' -> '.join(path)}. Verify this shortcut is intentional and "
                        "guarded (for example cancel/refund paths); otherwise it may skip required steps."
                    ),
                    codes=("shortcut_skips_intermediate_states",),
                ))
                break
    return risks


def audit_model(model: BusinessLogicModel | BusinessWorkflow) -> list[ModelRisk]:
    """List bypass/IDOR review candidates across a model (candidates, not verdicts)."""
    workloads = (model,) if isinstance(model, BusinessWorkflow) else tuple(model.workflows)
    out: list[ModelRisk] = []
    for wf in workloads:
        out.extend(audit_workflow(wf))
    return out


def find_bypass_candidates(model: BusinessLogicModel | BusinessWorkflow) -> list[ModelRisk]:
    return [r for r in audit_model(model) if r.kind == "bypass"]


def find_idor_candidates(model: BusinessLogicModel | BusinessWorkflow) -> list[ModelRisk]:
    return [r for r in audit_model(model) if r.kind == "idor"]


# ---------------------------------------------------------------------------
# Scope matching
# ---------------------------------------------------------------------------

def _scope_entries(scope: Any) -> list[str]:
    if scope is None:
        return []
    if isinstance(scope, str):
        return [line.strip() for line in scope.replace("\r", "\n").split("\n") if line.strip()]
    return [str(item).strip() for item in scope if str(item).strip()]


def _norm_scope_path(path: str) -> str:
    from urllib.parse import unquote

    text = unquote(str(path or "/")).replace("\\", "/")
    text = re.sub(r"/+", "/", text)
    if not text.startswith("/"):
        text = "/" + text
    text = posixpath.normpath(text)
    if not text.startswith("/"):
        text = "/" + text
    if text != "/":
        text = text.rstrip("/")
    return text


def _path_prefix_match(path: str, prefix: str) -> bool:
    if not prefix:
        return True
    if prefix.endswith("*"):
        return path.startswith(prefix[:-1])
    if prefix == "/":
        return path.startswith("/")
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")


def in_scope(url: str, scope: Any) -> bool:
    """Return True only if ``url`` is explicitly covered by ``scope``.

    Scope entries are allow-list prefixes:

    * full URL prefix: ``http://127.0.0.1:8080/api/`` (scheme/host/port must
      match exactly and the path must be at or below the prefix);
    * host prefix: ``127.0.0.1:8080`` or ``127.0.0.1:8080/api/``;
    * path prefix for relative endpoints: ``/api/orders``;
    * ``*`` explicitly allows everything (callers should avoid it).

    Prefix boundaries are enforced (``/api/orders`` does not cover
    ``/api/orders-admin``).  Backslashes, percent-encoded dot segments and
    other normalisation tricks are canonicalised before comparison.  An
    empty/missing scope never matches.
    """
    entries = _scope_entries(scope)
    if not entries:
        return False
    raw = str(url or "").strip()
    if not raw or any(ord(ch) < 32 for ch in raw):
        return False
    raw = raw.replace("\\", "/")
    try:
        rp = urlsplit(raw)
    except ValueError:
        return False
    req_scheme = rp.scheme.lower()
    req_netloc = rp.netloc.lower()
    req_path = _norm_scope_path(rp.path or "/")
    for entry in entries:
        text = entry.strip()
        if not text:
            continue
        if text == "*":
            return True
        if text.startswith(("http://", "https://", "ws://", "wss://")):
            try:
                ep = urlsplit(text.replace("\\", "/"))
            except ValueError:
                continue
            if ep.scheme.lower() != req_scheme or ep.netloc.lower() != req_netloc:
                continue
            epath_raw = ep.path or "/"
            epath = _norm_scope_path(epath_raw)
            # Preserve the trailing slash semantics for a directory prefix.
            if epath_raw.endswith("/") and epath != "/":
                epath = epath + "/"
            if _path_prefix_match(req_path, epath) or (not ep.netloc):
                return True
        elif text.startswith("/"):
            epath_raw = text.split("?", 1)[0].split("#", 1)[0]
            epath = _norm_scope_path(epath_raw)
            if epath_raw.endswith("/") and epath != "/":
                epath = epath + "/"
            if _path_prefix_match(req_path, epath):
                # Path-only scope can only be checked for relative URLs; a
                # full URL additionally needs host agreement, which path-only
                # scope intentionally does not constrain (the caller chose it).
                return True
        else:
            try:
                ep = urlsplit("//" + text.replace("\\", "/"))
            except ValueError:
                continue
            if not req_netloc or ep.netloc.lower() != req_netloc:
                continue
            epath_raw = ep.path or "/"
            epath = _norm_scope_path(epath_raw)
            if epath_raw.endswith("/") and epath != "/":
                epath = epath + "/"
            if _path_prefix_match(req_path, epath):
                return True
    return False


check_scope = in_scope
scope_allows = in_scope


# ---------------------------------------------------------------------------
# Race probe specifications (data only; nothing here sends requests)
# ---------------------------------------------------------------------------

def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        val = int(value)
    except (TypeError, ValueError):
        val = default
    return max(low, min(high, val))


def _clamp_float(value: Any, low: float, high: float, default: float) -> float:
    try:
        val = float(value)
    except (TypeError, ValueError):
        val = default
    if val != val:  # NaN
        val = default
    return max(low, min(high, val))


@dataclass(frozen=True)
class ProbeRateLimit:
    """Rate/concurrency limits attached to every generated probe."""

    max_concurrency: int = 3
    requests: int = 2
    burst: int = 4
    requests_per_second: float = 2.0
    timeout_s: float = 10.0
    stop_on_status: tuple[int, ...] = (401, 403, 429)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RaceProbePolicy:
    """Upper bounds for race probe planning.  Values are clamped on creation."""

    max_concurrency: int = 3
    max_requests: int = 6
    max_total_requests: int = 12
    rate_per_second: float = 2.0
    burst: int = 4
    timeout_s: float = 10.0
    allow_methods: tuple[str, ...] = _STATE_HTTP_METHODS
    include_cross_actor: bool = True
    max_probes: int = 8

    def __post_init__(self) -> None:
        object.__setattr__(self, "max_concurrency", _clamp_int(self.max_concurrency, 2, MAX_RACE_CONCURRENCY, 3))
        object.__setattr__(self, "max_requests", _clamp_int(self.max_requests, 2, MAX_RACE_REQUESTS_PER_PROBE, 6))
        object.__setattr__(self, "max_total_requests", _clamp_int(
            self.max_total_requests, 2, MAX_RACE_TOTAL_REQUESTS, 12))
        object.__setattr__(self, "rate_per_second", _clamp_float(self.rate_per_second, 0.1, MAX_RACE_RPS, 2.0))
        object.__setattr__(self, "burst", _clamp_int(self.burst, 1, MAX_RACE_REQUESTS_PER_PROBE, 4))
        object.__setattr__(self, "timeout_s", _clamp_float(self.timeout_s, 1.0, MAX_RACE_TIMEOUT_S, 10.0))
        object.__setattr__(self, "max_probes", _clamp_int(self.max_probes, 1, MAX_RACE_PROBES, 8))
        raw_methods = self.allow_methods
        if isinstance(raw_methods, str):
            raw_iter: Iterable[Any] = re.split(r"[,/|\s]+", raw_methods)
        else:
            raw_iter = raw_methods or ()
        methods = tuple(_dedupe(
            str(m).strip().upper() for m in raw_iter
            if str(m).strip().upper() in _STATE_HTTP_METHODS
        ))
        object.__setattr__(self, "allow_methods", methods)
        object.__setattr__(self, "include_cross_actor", bool(self.include_cross_actor))

    def bounded(self) -> "RaceProbePolicy":
        return self

    @property
    def effective_concurrency(self) -> int:
        return min(self.max_concurrency, self.burst, self.max_requests)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


_STOP_CONDITIONS = (
    "stop after requests_total responses or timeout_s, whichever comes first",
    "stop on any 401/403/429 response; honour Retry-After and do not retry around a 429",
    "stop on redirect or any response that would move outside the declared scope",
    "stop on the first confirmed duplicate effect / invariant violation and preserve request-response evidence",
    "if the target route, credential or baseline body is uncertain, do not dispatch",
)


@dataclass(frozen=True)
class RaceProbe:
    """An inert, bounded race-probe specification.

    All requests inside one probe share the values listed in ``shared_fields``
    (notably the same idempotency key for ``idempotent_replay``).  Only
    ``varying_fields`` may differ between concurrent requests.  ``{{...}}``
    placeholders must be filled from a verified single-request baseline.
    """

    id: str
    workflow: str
    transition_id: str
    action: str
    kind: str
    method: str
    endpoint: str
    concurrency: int
    requests_total: int
    request_template: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False)
    shared_fields: tuple[str, ...] = ()
    varying_fields: tuple[str, ...] = ()
    idempotency_key: str = ""
    actor_tokens: tuple[str, ...] = ()
    rate_limit: ProbeRateLimit | None = None
    scope: tuple[str, ...] = ()
    scope_ok: bool = False
    ready_to_execute: bool = False
    blocked_reasons: tuple[str, ...] = ()
    requires_confirmation: bool = False
    high_impact: bool = False
    invariant: str = ""
    oracle: str = ""
    success_criteria: tuple[str, ...] = ()
    stop_conditions: tuple[str, ...] = _STOP_CONDITIONS
    baseline_note: str = ""

    @property
    def path(self) -> str:
        return self.endpoint

    @property
    def url(self) -> str:
        return self.endpoint

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RaceProbePlan:
    probes: tuple[RaceProbe, ...] = ()
    policy: RaceProbePolicy | None = None
    scope: tuple[str, ...] = ()
    total_requests: int = 0
    max_concurrency: int = 0
    skipped: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def ready_probes(self) -> tuple[RaceProbe, ...]:
        return tuple(p for p in self.probes if p.ready_to_execute)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_read_only_action(action: str) -> bool:
    return bool(_READONLY_ACTION_RE.match(str(action or "")))


def _high_impact_transition(t: Transition) -> bool:
    return bool(_HIGH_IMPACT_RE.search(t.action))


def _actor_allowed_for_probe(actor: Actor, t: Transition) -> bool:
    if not t.actors:
        return True
    for token in t.actors:
        tok = normalize_actor_token(token)
        if tok in _WILDCARD_ACTORS:
            return True
        if tok == "authenticated":
            if actor.authenticated:
                return True
            continue
        if tok == "owner":
            # Cross-identity racing with a single owner is not meaningful.
            continue
        if tok.startswith("role:"):
            tok = tok[5:]
        if tok == actor.id.casefold() or tok in {r.casefold() for r in actor.roles}:
            return True
    return False


def _peer_actor_tokens(wf: BusinessWorkflow, t: Transition) -> list[str]:
    """Distinct non-admin, non-anonymous actors that are permitted on ``t``."""
    if "owner" in t.guards or "owner" in t.actors:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for actor in wf.actors:
        if not actor.authenticated or _is_privileged(actor):
            continue
        key = actor.id.casefold()
        if key in seen:
            continue
        if not _actor_allowed_for_probe(actor, t):
            continue
        out.append(actor.id)
        seen.add(key)
        if len(out) >= 2:
            break
    return out


def _probe_id(index: int, wf: BusinessWorkflow, t: Transition, kind: str) -> str:
    tail = f"{wf.id}-{t.action}-{kind}"
    tail = re.sub(r"[^0-9A-Za-z_.\-\u4e00-\u9fff]+", "_", tail).strip("_")
    return f"race-{index:02d}-{tail}"[:140]


def _build_probe(*, pid: str, wf: BusinessWorkflow, t: Transition, kind: str, method: str,
                 endpoint: str, concurrency: int, policy: RaceProbePolicy, scope: tuple[str, ...],
                 high_impact: bool, actor_tokens: tuple[str, ...]) -> RaceProbe:
    src = t.from_states[0] if t.from_states else "?"
    src_all = "|".join(t.from_states) if t.from_states else "?"
    dst = t.to_state
    idem = ""
    if kind == "idempotent_replay":
        idem = "{{idempotency_key:" + pid + "}}"
        headers = {"Idempotency-Key": idem, "Content-Type": "application/json"}
        shared = ("method", "url", "header:Idempotency-Key", "body", "credential", "resource_id")
        varying: tuple[str, ...] = ()
        template = {
            "method": method, "url": endpoint or "{{verified_route}}", "headers": headers,
            "body": "{{verified_baseline_body}}",
            "credentials": ["{{credential:authorized_actor}}"] * concurrency,
        }
        invariant = (
            f"Idempotent replay: the same idempotency key submitted {concurrency} times for "
            f"'{t.action}' ({src_all} -> {dst}) must produce at most one state transition/side effect.")
        oracle = (
            "All requests carry the identical Idempotency-Key, credential, method, URL and body. "
            "Only one effective state transition/side effect may be persisted; successful retries "
            "must reference the same result/resource id.")
        criteria = (
            "more than one effective transition or side effect is persisted for the shared idempotency key",
            "duplicate requests create multiple distinct resource ids, order numbers or charge ids",
            "counter, balance, stock, quota or coupon usage changes more than once",
            "retry responses report incompatible outcomes or the final resource state implies multiple executions",
        )
        baseline_note = (
            "Capture URL, headers and body from one legal single authorized request. "
            "Map {{idempotency_key:...}} to the target's idempotency header/field; keep it identical "
            "for every request in this probe, including retries.")
    elif kind == "concurrent_submit":
        headers = {"Content-Type": "application/json"}
        shared = ("method", "url", "body", "credential", "resource_id")
        varying = ()
        template = {
            "method": method, "url": endpoint or "{{verified_route}}", "headers": headers,
            "body": "{{verified_baseline_body}}",
            "credentials": ["{{credential:authorized_actor}}"] * concurrency,
            "idempotency_header": "omitted for this variant",
        }
        invariant = (
            f"Single-use guard: '{t.action}' moving one resource from {src_all} to {dst} may take "
            f"effect at most once, even when {concurrency} identical requests arrive concurrently.")
        oracle = (
            "Fire all requests at the same instant against the same resource. Exactly one should "
            "win; losers must fail cleanly (for example 409/400/422) with no partial effect. "
            "Re-read resource state, balance, stock/quota and audit records afterwards.")
        criteria = (
            "two or more concurrent requests are both accepted as successful transitions",
            "the resource advances more than once or ends in a state unreachable by serial execution",
            "balance, stock, quota or coupon usage is consumed/credited more than once",
            "lost update: the final value contradicts serial execution of the accepted requests",
        )
        baseline_note = (
            "Use the verified route/body from a legal single request. Deliberately omit the "
            "idempotency header for this variant to test the server-side single-use/TOCTOU guard directly.")
    else:  # cross_actor
        headers = {"Content-Type": "application/json"}
        shared = ("method", "url", "body", "resource_id")
        varying = ("credential",)
        template = {
            "method": method, "url": endpoint or "{{verified_route}}", "headers": headers,
            "body": "{{verified_baseline_body}}",
            "credentials": {tok: "{{credential:" + tok + "}}" for tok in actor_tokens},
            "idempotency_header": "omitted for this variant",
        }
        invariant = (
            f"Cross-actor isolation: distinct actors racing '{t.action}' on the same resource must "
            f"not break authorization, ownership or single-use invariants ({src_all} -> {dst}).")
        oracle = (
            "Send one request per actor with each actor's own credential, the same resource id and "
            "equivalent bodies. At most one single-use state change may persist; a denied actor must "
            "never cause a state change or receive another actor's resource data.")
        criteria = (
            "both actors succeed on a transition that should be single-use or owner-scoped",
            "an actor whose request is denied still causes or observes a state change",
            "one actor's response leaks another actor's resource data",
            "state, counter or quota changes more than once under the two identities",
        )
        baseline_note = (
            "Capture one legal request per actor from authorized baselines. Keep resource id and body "
            "semantically identical; vary only the credential. Do not substitute admin credentials.")

    concurrency = int(concurrency)
    requests_total = concurrency
    rate_limit = ProbeRateLimit(
        max_concurrency=policy.max_concurrency, requests=requests_total, burst=policy.burst,
        requests_per_second=policy.rate_per_second, timeout_s=policy.timeout_s,
    )
    blockers: list[str] = []
    scope_ok = False
    if not endpoint:
        blockers.append("route_required")
    elif not scope:
        blockers.append("scope_required")
    else:
        scope_ok = in_scope(endpoint, scope)
        if not scope_ok:
            blockers.append("out_of_scope")
    return RaceProbe(
        id=pid, workflow=wf.id, transition_id=t.id, action=t.action, kind=kind, method=method,
        endpoint=endpoint, concurrency=concurrency, requests_total=requests_total,
        request_template=template, shared_fields=shared, varying_fields=varying,
        idempotency_key=idem, actor_tokens=tuple(actor_tokens), rate_limit=rate_limit,
        scope=scope, scope_ok=scope_ok, ready_to_execute=not blockers,
        blocked_reasons=tuple(blockers), requires_confirmation=high_impact, high_impact=high_impact,
        invariant=invariant, oracle=oracle, success_criteria=criteria,
        stop_conditions=_STOP_CONDITIONS, baseline_note=baseline_note,
    )


def _resolve_endpoint(endpoint: str, base_url: str) -> str:
    text = str(endpoint or "").strip()
    base = str(base_url or "").strip()
    if not text or not base:
        return text
    if text.startswith(("http://", "https://", "//")):
        return text
    if text.startswith("/"):
        return base.rstrip("/") + text
    return base.rstrip("/") + "/" + text


def plan_race_probes(model: BusinessLogicModel | BusinessWorkflow | None, *, policy: RaceProbePolicy | None = None,
                     scope: Any = (), base_url: str = "", workflow: str = "") -> RaceProbePlan:
    """Generate inert, bounded concurrent race probe specifications.

    The planner never dispatches a request.  A probe is ``ready_to_execute``
    only when a route is evidenced and the declared scope covers it; a
    high-impact probe also needs explicit confirmation from the caller (see
    :class:`ProbeBudget`).
    """
    pol = policy if isinstance(policy, RaceProbePolicy) else RaceProbePolicy()
    scope_tuple = tuple(_scope_entries(scope))
    if model is None:
        return RaceProbePlan(policy=pol, scope=scope_tuple, notes=("no workflow model was supplied",))
    if isinstance(model, BusinessWorkflow):
        workflows: tuple[BusinessWorkflow, ...] = (model,)
    else:
        if workflow:
            selected = model.get(workflow)
            workflows = (selected,) if selected is not None else ()
        else:
            workflows = tuple(model.workflows)
    notes: list[str] = [
        "Specifications only: the planner never sends requests.",
        "Fill {{...}} placeholders from a verified single-request baseline; never guess routes, ids or bodies.",
    ]
    skipped: list[str] = []
    if workflow and not workflows:
        skipped.append(f"workflow_not_found:{workflow}")
    if not scope_tuple:
        notes.append("No scope declared: probes are not ready_to_execute until an explicit scope is supplied.")
    eff_concurrency = pol.effective_concurrency
    if eff_concurrency < 2:
        notes.append("Rate policy burst below 2: bounded concurrency cannot be formed, so no probes were generated.")
        return RaceProbePlan(policy=pol, scope=scope_tuple, skipped=tuple(skipped), notes=tuple(notes))

    probes: list[RaceProbe] = []
    remaining_total = pol.max_total_requests
    used_total = 0
    seen_ids: set[str] = set()
    for wf in workflows:
        if len(probes) >= pol.max_probes:
            break
        for t in wf.transitions:
            if len(probes) >= pol.max_probes or remaining_total < 2:
                break
            if _is_read_only_action(t.action):
                skipped.append(f"{wf.id}/{t.id}: read-only action is not a race target")
                continue
            method = str(t.method or "POST").upper()
            if method not in _STATE_HTTP_METHODS:
                skipped.append(f"{wf.id}/{t.id}: method {method} is not state-changing")
                continue
            if method not in pol.allow_methods:
                skipped.append(f"{wf.id}/{t.id}: method {method} not in policy allow_methods")
                continue
            endpoint = _resolve_endpoint(t.endpoint, base_url)
            high_impact = _high_impact_transition(t)
            peers = _peer_actor_tokens(wf, t) if pol.include_cross_actor else []
            candidates: list[tuple[str, int, tuple[str, ...]]] = [
                ("idempotent_replay", 2, ("{{authorized_actor}}",)),
                ("concurrent_submit", eff_concurrency, ("{{authorized_actor}}",)),
            ]
            if len(peers) >= 2:
                candidates.append(("cross_actor", 2, tuple(peers[:2])))

            for kind, desired, actor_tokens in candidates:
                if len(probes) >= pol.max_probes or remaining_total < 2:
                    break
                concurrency = min(desired, eff_concurrency, remaining_total, pol.max_requests)
                if kind != "concurrent_submit":
                    concurrency = 2 if remaining_total >= 2 and eff_concurrency >= 2 else 0
                if concurrency < 2:
                    continue
                index = len(probes) + 1
                pid = _probe_id(index, wf, t, kind)
                suffix = 2
                while pid in seen_ids:
                    pid = _probe_id(index, wf, t, f"{kind}-{suffix}")
                    suffix += 1
                seen_ids.add(pid)
                if kind == "cross_actor":
                    actor_tokens = actor_tokens[:concurrency]
                elif kind == "idempotent_replay":
                    actor_tokens = actor_tokens[:1]
                else:
                    actor_tokens = actor_tokens[:1]
                probes.append(_build_probe(
                    pid=pid, wf=wf, t=t, kind=kind, method=method, endpoint=endpoint,
                    concurrency=concurrency, policy=pol, scope=scope_tuple, high_impact=high_impact,
                    actor_tokens=tuple(actor_tokens),
                ))
                used_total += concurrency
                remaining_total -= concurrency
    if used_total >= pol.max_total_requests:
        notes.append(f"Total request budget reached ({pol.max_total_requests}); remaining transitions were not planned.")
    return RaceProbePlan(
        probes=tuple(probes), policy=pol, scope=scope_tuple, total_requests=used_total,
        max_concurrency=max((p.concurrency for p in probes), default=0),
        skipped=tuple(skipped), notes=tuple(notes),
    )


generate_race_probes = plan_race_probes
race_probe_plan = plan_race_probes


# ---------------------------------------------------------------------------
# Execution-time admission helper (scope + confirmation + budget + rate)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str = ""
    wait_ms: int = 0

    def __bool__(self) -> bool:
        return self.allowed

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProbeBudget:
    """Thread-safe token-bucket admission helper for *dispatching* probes.

    The budget does not send requests; a worker/tool must call :meth:`reserve`
    (or :meth:`evaluate` for a dry check) before dispatching a generated
    :class:`RaceProbe`.  It enforces:

    * explicit scope (no scope means deny) and state-changing allow-methods;
    * high-impact confirmation (``confirm_high_impact=True``);
    * per-probe policy bounds and a total request budget across the run;
    * token-bucket rate limits (``requests_per_second`` / ``burst``);
    * each probe id can be reserved only once.

    The caller must still dispatch at most ``probe.concurrency`` requests at
    once and stop at ``probe.requests_total``.
    """

    def __init__(self, policy: RaceProbePolicy | None = None, scope: Any = (), *,
                 confirm_high_impact: bool = False, clock: Any = None) -> None:
        self.policy = policy if isinstance(policy, RaceProbePolicy) else RaceProbePolicy()
        self.scope = tuple(_scope_entries(scope))
        self.confirm_high_impact = bool(confirm_high_impact)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._tokens = float(self.policy.burst)
        self._last = float(self._clock())
        self._reserved = 0
        self._executed: set[str] = set()

    # -- public read-only properties ---------------------------------------
    @property
    def reserved_requests(self) -> int:
        with self._lock:
            return self._reserved

    @property
    def remaining_requests(self) -> int:
        with self._lock:
            return max(0, self.policy.max_total_requests - self._reserved)

    @property
    def available_tokens(self) -> float:
        with self._lock:
            return self._tokens

    # -- internals ----------------------------------------------------------
    def _refill_locked(self, now: float) -> None:
        if now > self._last:
            self._tokens = min(
                float(self.policy.burst),
                self._tokens + (now - self._last) * self.policy.rate_per_second,
            )
            self._last = now

    def _evaluate_locked(self, probe: Any, now: float) -> GateDecision:
        self._refill_locked(now)
        endpoint = str(getattr(probe, "endpoint", "") or "")
        method = str(getattr(probe, "method", "") or "").upper()
        pid = str(getattr(probe, "id", "") or "")
        try:
            concurrency = int(getattr(probe, "concurrency", 0) or 0)
            requests_total = int(getattr(probe, "requests_total", 0) or 0)
        except (TypeError, ValueError):
            return GateDecision(False, "invalid_probe")
        if not self.scope:
            return GateDecision(False, "scope_required")
        if not endpoint or not in_scope(endpoint, self.scope):
            return GateDecision(False, "out_of_scope")
        if method not in _STATE_HTTP_METHODS or method not in self.policy.allow_methods:
            return GateDecision(False, "method_not_allowed")
        if bool(getattr(probe, "requires_confirmation", False)) and not self.confirm_high_impact:
            return GateDecision(False, "confirmation_required")
        if concurrency < 2 or requests_total < 2 or concurrency > requests_total:
            return GateDecision(False, "probe_not_concurrent")
        if (concurrency > self.policy.max_concurrency or requests_total > self.policy.max_requests
                or requests_total > self.policy.burst):
            return GateDecision(False, "probe_exceeds_policy")
        if pid and pid in self._executed:
            return GateDecision(False, "probe_already_reserved")
        if self._reserved + requests_total > self.policy.max_total_requests:
            return GateDecision(False, "total_budget_exhausted")
        if self._tokens + 1e-9 < requests_total:
            needed = requests_total - self._tokens
            wait_ms = int((needed / self.policy.rate_per_second) * 1000) + 1
            return GateDecision(False, "rate_limited", wait_ms)
        return GateDecision(True, "", 0)

    # -- public API ---------------------------------------------------------
    def evaluate(self, probe: Any, *, now: float | None = None) -> GateDecision:
        """Check whether ``probe`` could be reserved now (does not consume budget)."""
        with self._lock:
            stamp = float(self._clock() if now is None else now)
            return self._evaluate_locked(probe, stamp)

    def reserve(self, probe: Any, *, now: float | None = None) -> GateDecision:
        """Reserve ``probe.requests_total`` tokens/requests if allowed."""
        with self._lock:
            stamp = float(self._clock() if now is None else now)
            decision = self._evaluate_locked(probe, stamp)
            if not decision.allowed:
                return decision
            total = int(getattr(probe, "requests_total"))
            self._tokens = max(0.0, self._tokens - total)
            self._reserved += total
            pid = str(getattr(probe, "id", "") or "")
            if pid:
                self._executed.add(pid)
            return decision

    check = evaluate


ProbeGate = ProbeBudget


# ---------------------------------------------------------------------------
# Store adapter (optional, reusable by tools/routes) and text renderers
# ---------------------------------------------------------------------------

async def load_business_model(store: Any, task_id: str, *, fact_limit: int = 200,
                              finding_limit: int = 100) -> BusinessLogicModel:
    """Load facts/findings for a task through an existing Store-like object."""
    if store is None or not str(task_id or "").strip():
        return BusinessLogicModel()
    facts: list[Any] = []
    findings: list[Any] = []
    list_nodes = getattr(store, "list_nodes", None)
    if callable(list_nodes):
        try:
            facts = list(await list_nodes(str(task_id), kind="fact", limit=int(fact_limit)) or [])
        except Exception:  # noqa: BLE001 - adapter must never break the caller
            facts = []
    list_findings = getattr(store, "list_findings", None)
    if callable(list_findings):
        try:
            findings = list(await list_findings(str(task_id), limit=int(finding_limit)) or [])
        except Exception:  # noqa: BLE001
            findings = []
    return extract_business_model(facts=facts, findings=findings)


def _actor_permission_str(actor: Actor) -> str:
    return ", ".join(actor.permissions) if actor.permissions else ""


def render_model_brief(model: BusinessLogicModel | BusinessWorkflow, *, max_workflows: int = 4,
                       max_chars: int = 2600, include_audit: bool = True) -> str:
    """Compact, prompt-friendly text summary (reusable helper for tool output)."""
    workflows = (model,) if isinstance(model, BusinessWorkflow) else tuple(model.workflows)
    if not workflows:
        return "Business logic model: no workflows extracted yet. Record structured facts with state transitions."
    lines: list[str] = ["Business logic model (extracted; verify against real traffic before relying on it):"]
    for wf in workflows[:max(1, int(max_workflows))]:
        lines.append(
            f"- workflow `{wf.id}`: states={', '.join(wf.states) or '?'} "
            f"initial={','.join(wf.initial) or '?'} terminal={','.join(wf.terminal) or '?'}")
        if wf.actors:
            actor_bits = []
            for actor in wf.actors[:10]:
                detail = actor.id
                if actor.roles and actor.roles != (actor.id.casefold(),):
                    detail += f"({','.join(actor.roles)})"
                perms = _actor_permission_str(actor)
                if perms:
                    detail += f" perms={perms}"
                actor_bits.append(detail)
            lines.append("  actors: " + "; ".join(actor_bits))
        if wf.resources:
            res_bits = []
            for res in wf.resources[:10]:
                detail = f"{res.type or 'resource'}:{res.id}"
                if res.owner:
                    detail += f" owner={res.owner}"
                if res.tenant:
                    detail += f" tenant={res.tenant}"
                res_bits.append(detail)
            lines.append("  resources: " + "; ".join(res_bits))
        for t in wf.transitions[:24]:
            bits: list[str] = []
            if t.actors:
                bits.append("actors=" + ",".join(t.actors))
            if t.guards:
                bits.append("guards=" + ",".join(t.guards))
            if t.endpoint:
                bits.append(f"{t.method} {t.endpoint}")
            if t.fields:
                bits.append("fields=" + ",".join(t.fields[:8]))
            suffix = (" [" + "; ".join(bits) + "]") if bits else ""
            lines.append(f"  - {t.action}: {'|'.join(t.from_states)} -> {t.to_state}{suffix}")
        if len(wf.transitions) > 24:
            lines.append(f"  ... {len(wf.transitions) - 24} more transitions")
    if len(workflows) > max_workflows:
        lines.append(f"... {len(workflows) - max_workflows} more workflows")
    if include_audit:
        risks = audit_model(model)
        if risks:
            lines.append("Audit candidates (review before using as proof):")
            for risk in risks[:5]:
                lines.append(f"  - [{risk.kind}/{risk.severity}] {risk.workflow}::{risk.transition_id}: {risk.detail}")
            if len(risks) > 5:
                lines.append(f"  ... {len(risks) - 5} more audit candidates")
    text = "\n".join(lines)
    limit = max(200, int(max_chars))
    if len(text) > limit:
        text = text[:limit - 20].rstrip() + "\n... (truncated)"
    return text


def render_race_plan(plan: RaceProbePlan, *, max_probes: int = 8) -> str:
    """Compact text summary of a probe plan (specifications only)."""
    lines = [
        f"Race probe plan (spec only; no requests sent): probes={len(plan.probes)} "
        f"total_requests={plan.total_requests} max_concurrency={plan.max_concurrency}",
    ]
    for probe in plan.probes[:max(1, int(max_probes))]:
        endpoint = probe.endpoint or "<verified route required>"
        state = "ready" if probe.ready_to_execute else ("blocked:" + ",".join(probe.blocked_reasons))
        bits = [
            f"- `{probe.id}` [{probe.kind}] {probe.action} {probe.method} {endpoint}",
            f"concurrency={probe.concurrency} requests={probe.requests_total}",
            f"status={state}",
        ]
        if probe.idempotency_key:
            bits.append(f"idempotency_key={probe.idempotency_key}")
        if probe.requires_confirmation:
            bits.append("confirmation=required")
        if probe.rate_limit is not None:
            bits.append(
                f"rate={probe.rate_limit.requests_per_second}/s burst={probe.rate_limit.burst} "
                f"timeout={probe.rate_limit.timeout_s}s")
        lines.append(" | ".join(bits))
        lines.append(f"  shared: {', '.join(probe.shared_fields) or '-'}; varying: {', '.join(probe.varying_fields) or '-'}")
        lines.append(f"  invariant: {probe.invariant}")
        lines.append(f"  oracle: {probe.oracle}")
    if len(plan.probes) > max_probes:
        lines.append(f"... {len(plan.probes) - max_probes} more probes")
    for note in plan.notes:
        lines.append(f"note: {note}")
    for item in plan.skipped[:8]:
        lines.append(f"skipped: {item}")
    return "\n".join(lines)
