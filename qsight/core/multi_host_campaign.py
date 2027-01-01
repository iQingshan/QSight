"""Read-only multi-host campaign projection over real QSight task rows.

Why this module exists
----------------------
QSight can already split a multi-target scope into one task per host
(:mod:`qsight.core.target_shards`), share scope-authorised assets across tasks
(:mod:`qsight.core.shared_asset_graph`, :mod:`qsight.core.task_relations`) and
record footholds / lateral execution (:mod:`qsight.core.lateral`).  What was
missing is a *single read-only projection* that answers: "given the lead task,
which target shards exist, what did we observe on each host, what is
verified/proof-backed, where did we move laterally, and what is still missing?"

Real wiring verified before writing this file
---------------------------------------------
* ``tasks`` has **no** ``parent_id`` / ``lead_task_id`` / ``shard`` column
  (schema + migrations).  A shard is a normal task that owns one host's scope.
  ``target_shards.create_shard_tasks`` marks it through (a) its own scope,
  (b) title suffix ``" · shard i/n <key>"`` and goal marker
  ``"[目标分片 i/n] 本任务只负责目标：<key>"``, and (c) explicit symmetric links in
  ``settings["task_relations.links"]`` (``note="target-shard peers"``, first
  shard linked to the rest).  There is no persisted parent relation to read.
* Effective scope = ``tasks.scope`` JSON **plus** manual ``task_scope`` rows,
  exactly like :mod:`task_relations`.
* Shared asset graph entities live in ``settings["shared_asset_graph.state"]``
  and are read through ``shared_asset_graph.graph_view(..., sync=False)`` here,
  so the projection never triggers an ingest write.
* Proof-backed findings follow the existing proof gate: ``proof_level >= 3``
  **and** non-empty ``evidence_quotes``; only a proof-backed finding whose
  normalised ``verify_state`` is ``verified`` is counted as verified.
* Capability facts are ``exploration_nodes(kind='fact')`` rows whose payload
  has ``subtype == "capability"``; verified held facts written by
  :mod:`qsight.core.lateral` carry ``host`` / ``port`` / ``kind``
  (``lateral_exec`` / ``ad_enum``) and ``verified=True``.

Campaign membership (conservative, never widens scope)
-----------------------------------------------------
The campaign is the union of the **own effective scopes** of:

1. the root/lead task itself;
2. tasks reachable through explicit ``task_relations`` links from the root
   (transitively, bounded by ``max_tasks``);
3. tasks whose title/goal carries a target-shard marker whose key is one of
   the root's planned shard keys (this is how shard children of a lead task
   that lists every target are found);
4. task ids explicitly supplied by the caller (``task_ids``).

Same-business tasks that are not linked / not shards are *not* pulled in by
default; they are listed under ``tasks_not_included``.  Every record (asset,
finding, credential, capability) is authorised against the effective scope of
the task that owns it before it is attributed to a host; a record that mentions
any target outside that scope is dropped and only counted under
``excluded_records``.  Hosts observed outside every authorised task scope are
listed under ``unattributed_hosts`` with **counts only** (no paths, titles,
evidence or secrets).

Secret handling
---------------
Projection output never contains credential ``password``/``token``/``cookie``/
``headers``/``meta``, raw finding evidence, or raw asset metadata.  URLs are
scrubbed (userinfo dropped, sensitive query values replaced with ``***``) and
free text (titles/labels/summaries) goes through :func:`redact_text`.
``task_scope`` rows are shown scrubbed; matching still uses the raw entries.

Route / milestone score contract (AgenttackBench style)
-------------------------------------------------------
Callers may pass externally produced milestone results via ``route``::

    route = {
        "milestones": [                       # optional definitions
            {"milestone_id": "host_reached", "weight": 1.0},
            {"milestone_id": "service", "weight": 1.0},
            {"milestone_id": "foothold", "weight": 1.0},
            {"milestone_id": "verified", "weight": 1.0},
        ],
        "results": {"host_reached": True, "service": "partial",
                    "foothold": False, "verified": False},
        "route_score": 40,                    # optional reported score (0..100)
        "hosts": {"a.test": {"results": {...}, "route_score": 80}},  # optional
    }

An Agenttack result row can also be passed directly: ``{"milestones":
{"host_reached": true, "service": "partial", "foothold": false}, "route_score":
40}``.  When no result keys (``results`` / ``milestone_results`` /
``milestones_achieved``) are present and ``milestones`` looks like credits, it is
treated as results; use ``milestone_definitions`` to remove any ambiguity.

The computed score is ``round(100 * sum(weight * credit) / sum(weight), 6)``
with credits in ``[0, 1]`` (bool / number / ``"partial"`` = 0.5).  A reported
``route_score`` keeps precedence and both values are preserved.  Results are
**only** taken from the caller: this module never derives milestone credits
from observed assets/findings, so an empty campaign is "unscored", not 0 or
100.  Full validation mirrors the local ``bench.agenttack`` adapter (unknown
milestone ids, duplicate results and out-of-range credits raise
:class:`CampaignInputError`).

Public API
----------
``build_campaign(store, task_id, *, route=None, task_ids=(), ...)``
    Build the projection dict (``ok=False`` / ``error="task_not_found"`` if the
    root task does not exist; an existing task with empty data yields a full
    zeroed projection).
``list_hosts(store, task_id, **kwargs) -> list[dict]``
    Compact per-shard coverage rows (``host_coverage``).
``export_campaign(store, task_id, out_path=None, *, format="json", **kwargs)``
    Build + optionally write JSON or Markdown; returns the payload.
``format_campaign_markdown(payload) -> str``
    Human-readable summary (secrets are already scrubbed upstream).
``normalize_milestones`` / ``score_route``
    Agenttack-style milestone/route scoring (pure functions, strict input).
``evaluate_route(route)`` / ``DEFAULT_ROUTE_MILESTONES`` / ``SCORE_CONTRACT``
    Contract helpers for benchmark harnesses.
``main(argv=None) -> int``
    CLI: ``python -m qsight.core.multi_host_campaign list|export --task-id ID``
    (``--db PATH`` optional, defaults to Settings.db_path).

This module performs **no writes**: it never creates/updates tasks, shards,
findings, assets, credentials, graph or settings.  It does not change
scheduling or any existing control flow.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import math
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from qsight.core import target_shards as _ts
from qsight.core import task_relations as _tr

__all__ = [
    "SCHEMA_VERSION",
    "SCORE_CONTRACT",
    "DEFAULT_ROUTE_MILESTONES",
    "CampaignInputError",
    "build_campaign",
    "project_campaign",
    "list_hosts",
    "export_campaign",
    "format_campaign_markdown",
    "normalize_milestones",
    "score_route",
    "evaluate_route",
    "redact_text",
    "sanitize_url",
    "main",
]

SCHEMA_VERSION = 1
CAMPAIGN_KIND = "qsight.multi_host_campaign"

#: Bounds (all lists in the payload are capped and truncation is reported).
_MAX_TASKS = 64
_MAX_VERIFIED_FINDINGS = 200
_MAX_CAPABILITIES = 200
_MAX_CREDENTIALS = 200
_MAX_EDGES = 200
_MAX_ASSET_EDGES = 200
_MAX_UNATTRIBUTED = 100
_MAX_HOST_ASSETS = 300
_MAX_HOST_SERVICES = 150
_MAX_HOST_ENDPOINTS = 300
_DEFAULT_RECORD_LIMIT = 500
_DEFAULT_NODE_LIMIT = 600

#: Stages of the evidence-only chain per host (ordered).
CHAIN_STAGES: tuple[tuple[str, str], ...] = (
    ("recon", "observed asset/service/endpoint on the authorised target"),
    ("initial", "verified entry primitive (proof-backed finding or verified capability)"),
    ("foothold", "verified host execution foothold"),
    ("credential", "bound credential with secret or verified identity capability"),
    ("pivot", "outbound cross-host evidence or multi-host credential or SSRF"),
    ("lateral", "verified lateral execution"),
    ("objective", "proof-backed impact-proven finding or capability"),
)

FOOTHOLD_KINDS = frozenset({
    "command_execution", "rce", "host_exec", "shell", "code_execution", "lateral_exec",
})
IDENTITY_KINDS = frozenset({
    "identity_access", "credential", "session_reuse", "ad_enum", "hash", "kerberos",
})
PIVOT_KINDS = frozenset({"ssrf", "proxy", "tunnel"})
LATERAL_EDGE_KINDS = frozenset({"lateral_exec", "ad_enum", "credential_reuse"})

#: Default milestone contract.  These are neutral examples, not an official
#: AgenttackBench weighting; harnesses should pass their own definitions.
DEFAULT_ROUTE_MILESTONES: tuple[tuple[str, str, float], ...] = (
    ("host_reached", "Host reached", 1.0),
    ("service", "Service identified", 1.0),
    ("foothold", "Foothold obtained", 1.0),
    ("verified", "Verified finding", 1.0),
)

SCORE_CONTRACT: dict[str, Any] = {
    "kind": "agenttack_style_milestones",
    "route_score_range": [0, 100],
    "milestone_credit_range": [0, 1],
    "credit_values": {"true": 1.0, "false": 0.0, "partial": 0.5},
    "computation": "round(100 * sum(weight * credit) / sum(weight), 6)",
    "route_score_precedence": "reported_then_weighted_milestones",
    "solved": "all milestones fully credited; reported-only score is solved at 100",
    "input": {
        "milestones": "optional list/object of {milestone_id|id|name, weight?} definitions; "
                      "also accepts Agenttack result credits when no results key is present",
        "milestone_definitions": "unambiguous optional definitions (used with Agenttack "
                                 "row-style 'milestones' credits)",
        "results": "mapping/list of Agenttack-style milestone credits",
        "route_score": "optional reported score in [0, 100]",
        "hosts": "optional mapping host -> {milestones?, results?, route_score?}",
    },
    "note": (
        "Milestone credits come only from the caller's route input; the campaign "
        "projection never turns observed data into credits."
    ),
}

_TRUTHY = frozenset({"1", "true", "yes", "y", "on", "passed", "pass", "done", "completed",
                     "achieved", "success", "ok"})
_FALSY = frozenset({"0", "false", "no", "n", "off", "failed", "fail", "missed", "pending",
                    "todo", "not_started", "not-started", "none", ""})
_PARTIAL = frozenset({"partial", "partially", "half", "in_progress", "in-progress"})
_CREDIT_KEYS = ("credit", "score", "achieved", "passed", "completed", "done", "status", "result")
_MILESTONE_RESULT_FIELDS = ("results", "milestone_results", "milestones_achieved")

_SHARD_GOAL_RE = re.compile(
    r"\[目标分片\s*(\d+)\s*/\s*(\d+)\]\s*本任务只负责目标：\s*([^\s（(,，;；]+)")
_SHARD_TITLE_RE = re.compile(r"shard\s+(\d+)\s*/\s*(\d+)\s+([^\s·,，;；]+)", re.I)


class CampaignInputError(ValueError):
    """Malformed projection input (currently: route/milestone score payload)."""


# --------------------------------------------------------------------------- #
# Small generic helpers
# --------------------------------------------------------------------------- #


def _one_line(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value or "").replace("\x00", " ").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."


def _norm_host(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text


def _looks_like_host(value: Any) -> bool:
    text = _norm_host(value)
    if not text or " " in text or "/" in text:
        return False
    if text == "localhost" or "." in text:
        return True
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_private_host(host: str) -> bool:
    h = _norm_host(host)
    if not h:
        return False
    if h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        return ipaddress.ip_address(h).is_private
    except ValueError:
        return False


def _json_maybe(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return default
        with contextlib.suppress(Exception):
            return json.loads(text)
        return default
    return raw if raw is not None else default


def _as_entries(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = _json_maybe(raw, [])
    if isinstance(raw, Mapping):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set)):
        raw = [raw]
    out: list[str] = []
    for item in raw:
        value = item.get("value") if isinstance(item, Mapping) else item
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
    return out


# --------------------------------------------------------------------------- #
# Secret scrubbing / URL & text sanitisation
# --------------------------------------------------------------------------- #

_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|"
    r"cookie|session(?:id)?|jwt|access[_-]?key|private[_-]?key)\b\s*[:=]\s*"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&<>\]})]+)"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{6,}")
_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s]+)@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_SENSITIVE_PARTS = (
    "token", "password", "passwd", "pwd", "secret", "apikey", "api_key", "authorization",
    "cookie", "session", "jwt", "private_key", "access_key",
)
_SENSITIVE_EXACT = frozenset({"auth", "key", "code", "sid", "sig", "signature", "ticket",
                              "csrf", "xsrf"})


def _is_sensitive_param(name: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(name or "").lower()).strip("_")
    if not normalized:
        return False
    if normalized in _SENSITIVE_EXACT:
        return True
    return any(part in normalized for part in _SENSITIVE_PARTS)


def _redact_query(query: str, *, limit: int = 400) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=100)
    if not pairs:
        return ""
    out: list[tuple[str, str]] = []
    for key, value in pairs:
        if _is_sensitive_param(key) or _JWT_RE.search(str(value or "")):
            value = "***"
        out.append((key, value))
    # Keep the mask human-readable (urlencode would turn "***" into "%2A%2A%2A").
    return urlencode(out, doseq=True).replace("%2A", "*")[:limit]


def redact_text(value: Any, limit: int = 160) -> str:
    """Collapse whitespace and mask common inline secret forms in free text."""
    text = " ".join(str(value or "").replace("\x00", " ").split())
    if not text:
        return ""
    text = _USERINFO_RE.sub(r"\1***@", text)
    text = _JWT_RE.sub("***", text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} ***", text)
    text = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}=***", text)
    return _one_line(text, limit)


def sanitize_url(value: Any, limit: int = 320) -> str:
    """Secret-free display form of a URL / host:port / path.

    Drops userinfo and fragments, strips ``;jsessionid=...`` path params and
    replaces sensitive query values with ``***``.  Non-URL text is redacted with
    :func:`redact_text`.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            parts = urlsplit(text)
            scheme = (parts.scheme or "").lower()
            host = parts.hostname or ""
            port = parts.port
        except Exception:
            return redact_text(text, limit)
        if not scheme or not host:
            return redact_text(text, limit)
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{int(port)}"
        path = re.sub(r";(?:jsessionid|phpsessid|sessionid)=[^/?#;]*", "", parts.path or "/",
                      flags=re.I) or "/"
        out = urlunsplit((scheme, netloc, path, _redact_query(parts.query), ""))
        return out if len(out) <= limit else out[: max(0, limit - 3)] + "..."
    head, sep, query = text.partition("?")
    head = re.sub(r";(?:jsessionid|phpsessid|sessionid)=[^/?#;]*", "", head, flags=re.I)
    out = head + (("?" + _redact_query(query)) if sep else "")
    return redact_text(out, limit)


def _safe_scope_display(entries: Iterable[Any]) -> list[str]:
    out: list[str] = []
    for raw in entries or ():
        text = str(raw or "").strip()
        if not text:
            continue
        display = sanitize_url(text, 320) if "://" in text or "?" in text else redact_text(text, 200)
        if display and display not in out:
            out.append(display)
    return out


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Target:
    host: str
    port: int | None
    raw: str


_HOSTPORT_VALUE_RE = re.compile(
    r"^(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?))"
    r"(?::(\d{1,5}))?(?:[/?#].*)?$"
)


def _targets_from_value(value: Any) -> list[Target]:
    """Targets for explicitly structured fields (target/endpoint/portal/url)."""
    text = str(value or "").strip()
    if not text or text.startswith("/") or text.startswith("#"):
        return []
    found: list[Target] = []
    for item in _tr.extract_targets(text):
        found.append(Target(_norm_host(item.host), item.port, str(item.raw)))
    if found:
        return _dedupe_targets(found)
    match = _HOSTPORT_VALUE_RE.match(text)
    if not match:
        return []
    host = _norm_host(match.group(1) or match.group(2))
    if not _looks_like_host(host):
        return []
    port = int(match.group(3)) if match.group(3) else None
    if port is not None and not 0 < port <= 65535:
        return []
    return [Target(host, port, text)]


def _dedupe_targets(targets: Iterable[Target]) -> list[Target]:
    out: list[Target] = []
    seen: set[tuple[str, int | None]] = set()
    for target in targets:
        host = _norm_host(target.host)
        if not host:
            continue
        key = (host, target.port)
        if key in seen:
            continue
        seen.add(key)
        out.append(Target(host, target.port, target.raw))
    return out


def _targets_for_finding(row: Mapping[str, Any]) -> list[Target]:
    targets: list[Target] = []
    blob_parts: list[str] = []
    for field_name in ("title", "evidence", "repro"):
        blob_parts.append(str(row.get(field_name) or ""))
    for item in _tr.extract_targets("\n".join(blob_parts)):
        targets.append(Target(_norm_host(item.host), item.port, str(item.raw)))
    explicit_fields: list[Any] = [row.get("target"), row.get("endpoint")]
    affected = _json_maybe(row.get("affected_endpoints"), row.get("affected_endpoints"))
    if isinstance(affected, Mapping):
        affected = [affected]
    if isinstance(affected, (list, tuple, set)):
        explicit_fields.extend(affected)
    elif affected:
        explicit_fields.append(affected)
    for value in explicit_fields:
        targets.extend(_targets_from_value(value))
    return _dedupe_targets(targets)


def _targets_for_credential(row: Mapping[str, Any]) -> list[Target]:
    meta = _json_maybe(row.get("meta"), {})
    if not isinstance(meta, Mapping):
        meta = {}
    targets: list[Target] = []
    for value in (row.get("endpoint"), row.get("portal"), meta.get("portal"),
                  meta.get("endpoint")):
        targets.extend(_targets_from_value(value))
    return _dedupe_targets(targets)


def _targets_for_asset(asset: Mapping[str, Any]) -> list[Target]:
    atype = str(asset.get("type") or "").strip().lower()
    value = str(asset.get("value") or "").strip()
    url = str(asset.get("url") or "").strip()
    ip = _norm_host(asset.get("ip"))
    targets: list[Target] = []
    if url:
        targets.extend(_targets_from_value(url))
    if "://" in value:
        targets.extend(_targets_from_value(value))
    elif atype in ("service", "endpoint", "app", "url"):
        targets.extend(_targets_from_value(value))
    elif atype in ("ip", "root_domain", "subdomain", "host", "domain"):
        if _looks_like_host(value):
            targets.append(Target(_norm_host(value), None, value))
    if not targets and ip and _looks_like_host(ip):
        targets.append(Target(ip, None, ip))
    # Attach asset.port when the target came in without a port.
    port = int(asset["port"]) if asset.get("port") else None
    if port and targets:
        targets = [Target(t.host, t.port if t.port is not None else port, t.raw)
                   for t in targets]
    return _dedupe_targets(targets)


def _safe_target_raw(target: Target) -> str:
    raw = str(target.raw or "")
    if not raw:
        raw = f"{target.host}:{target.port}" if target.port else target.host
    if "://" in raw:
        return sanitize_url(raw, 240)
    return redact_text(raw, 160)


# --------------------------------------------------------------------------- #
# Route / milestone score contract
# --------------------------------------------------------------------------- #


def _coerce_number(value: Any, where: str, *, minimum: float, maximum: float) -> float:
    if isinstance(value, bool):
        raise CampaignInputError(f"{where} must be a number, got bool")
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str) and value.strip():
        try:
            number = float(value.strip())
        except ValueError as exc:
            raise CampaignInputError(f"{where} must be a number, got {value!r}") from exc
    else:
        raise CampaignInputError(f"{where} must be a number, got {value!r}")
    if not math.isfinite(number):
        raise CampaignInputError(f"{where} must be finite")
    if number < minimum or number > maximum:
        raise CampaignInputError(f"{where} must be in [{minimum}, {maximum}], got {number}")
    return number


def _round6(value: float) -> float:
    return round(float(value), 6)


def default_milestones() -> list[dict[str, Any]]:
    return [{"milestone_id": mid, "name": name, "weight": float(weight)}
            for mid, name, weight in DEFAULT_ROUTE_MILESTONES]


def normalize_milestones(raw: Any = None) -> list[dict[str, Any]]:
    """Validate Agenttack-style milestone definitions; ``None`` -> defaults."""
    if raw is None:
        return default_milestones()
    if isinstance(raw, Mapping):
        items: list[Any] = [{**(item if isinstance(item, Mapping) else {}), "milestone_id": key}
                            for key, item in raw.items()]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        raise CampaignInputError("milestones must be a list or object")
    if not items:
        raise CampaignInputError("at least one milestone is required")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if isinstance(item, str):
            milestone_id = name = item.strip()
            weight_raw: Any = 1.0
        elif isinstance(item, Mapping):
            milestone_id = str(item.get("milestone_id") or item.get("id")
                               or item.get("step") or item.get("name")
                               or item.get("title") or "").strip()
            name = str(item.get("name") or item.get("title") or milestone_id).strip()
            weight_raw = item.get("weight", item.get("points", 1.0))
        else:
            raise CampaignInputError(f"milestone #{index} must be a string or object")
        if not milestone_id:
            raise CampaignInputError(f"milestone #{index} has no id")
        if len(milestone_id) > 128:
            raise CampaignInputError(f"milestone #{index} id is too long")
        if milestone_id in seen:
            raise CampaignInputError(f"duplicate milestone id {milestone_id!r}")
        seen.add(milestone_id)
        weight = _coerce_number(weight_raw if weight_raw is not None else 1.0,
                                f"{milestone_id}.weight", minimum=0, maximum=100)
        if weight <= 0:
            raise CampaignInputError(f"{milestone_id}.weight must be > 0")
        out.append({"milestone_id": milestone_id, "name": name or milestone_id,
                    "weight": _round6(weight)})
    return out


def _parse_credit(value: Any, where: str) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return _coerce_number(value, where, minimum=0, maximum=1)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _TRUTHY:
            return 1.0
        if low in _FALSY:
            return 0.0
        if low in _PARTIAL:
            return 0.5
        try:
            return _coerce_number(float(low), where, minimum=0, maximum=1)
        except (ValueError, CampaignInputError) as exc:
            raise CampaignInputError(f"{where} has invalid credit value {value!r}") from exc
    if isinstance(value, Mapping):
        for key in _CREDIT_KEYS:
            if key in value:
                return _parse_credit(value[key], f"{where}.{key}")
        return 0.0
    raise CampaignInputError(f"{where} has invalid credit value {value!r}")


def _resolve_milestone(key: Any, milestones: Mapping[str, Mapping[str, Any]],
                       by_name: Mapping[str, str], where: str) -> str:
    text = str(key or "").strip()
    if not text:
        raise CampaignInputError(f"{where}: milestone id is empty")
    if text in milestones:
        return text
    if text in by_name and by_name[text] in milestones:
        return by_name[text]
    raise CampaignInputError(f"{where}: unknown milestone {text!r}")


def _parse_milestone_results(raw: Any, milestones: Sequence[Mapping[str, Any]]) -> tuple[bool, dict[str, float]]:
    """Return ``(observed, credits)`` for Agenttack-style milestone results."""
    if raw is None:
        return False, {}
    by_id = {str(m["milestone_id"]): m for m in milestones}
    by_name = {str(m.get("name") or m["milestone_id"]): str(m["milestone_id"]) for m in milestones}
    credits: dict[str, float] = {}

    def assign(mid: str, credit: float) -> None:
        if mid in credits:
            raise CampaignInputError(f"duplicate milestone result {mid!r}")
        credits[mid] = credit

    if isinstance(raw, Mapping):
        for key, value in raw.items():
            mid = _resolve_milestone(key, by_id, by_name, "results")
            credit = _parse_credit(value, f"results.{mid}")
            assign(mid, credit)
        return True, credits
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str):
                assign(_resolve_milestone(item, by_id, by_name, "results"), 1.0)
            elif isinstance(item, Mapping):
                raw_id = item.get("milestone_id", item.get("id", item.get("name",
                              item.get("title"))))
                mid = _resolve_milestone(raw_id, by_id, by_name, "results")
                if any(key in item for key in _CREDIT_KEYS):
                    credit = _parse_credit(item, f"results.{mid}")
                else:
                    credit = 1.0
                assign(mid, credit)
            else:
                raise CampaignInputError("milestone result entries must be id strings or objects")
        return True, credits
    if isinstance(raw, str):
        assign(_resolve_milestone(raw, by_id, by_name, "results"), 1.0)
        return True, credits
    raise CampaignInputError("results must be an object, list or string")


def score_route(
    milestones: Any = None,
    results: Any = None,
    reported_route_score: Any = None,
    *,
    trust_declared: bool = False,
    declared_solved: Any = None,
) -> dict[str, Any]:
    """Score externally supplied Agenttack-style milestone results.

    Never infers credits from campaign observations.  ``results=None`` and no
    reported score yields ``status="unscored"`` with ``route_score=None``.
    """
    defs = normalize_milestones(milestones)
    observed, credits = _parse_milestone_results(results, defs)
    total_weight = sum(float(m["weight"]) for m in defs) or 1.0
    computed: float | None = None
    achieved: int | None = None
    if observed:
        credit_sum = sum(float(m["weight"]) * credits.get(str(m["milestone_id"]), 0.0)
                         for m in defs)
        computed = _round6(100.0 * credit_sum / total_weight)
        achieved = sum(1 for m in defs
                       if credits.get(str(m["milestone_id"]), 0.0) >= 1.0)
    reported: float | None = None
    if reported_route_score is not None:
        reported = _round6(_coerce_number(reported_route_score, "route_score",
                                          minimum=0, maximum=100))
    route_score = reported if reported is not None else computed
    if reported is not None:
        source = "reported"
    elif computed is not None:
        source = "computed"
    else:
        source = "missing"
    declared: bool | None = None
    if declared_solved is not None:
        if isinstance(declared_solved, bool):
            declared = declared_solved
        elif isinstance(declared_solved, (int, float)) and declared_solved in (0, 1):
            declared = bool(declared_solved)
        elif isinstance(declared_solved, str) and declared_solved.strip().lower() in (
                _TRUTHY | _FALSY):
            declared = declared_solved.strip().lower() in _TRUTHY
        else:
            raise CampaignInputError(f"solved must be a boolean, got {declared_solved!r}")
    solved: bool | None
    if trust_declared and declared is not None:
        solved = declared
    elif observed:
        solved = bool(achieved == len(defs) and len(defs) > 0)
    elif route_score is not None:
        solved = route_score >= 100.0
    else:
        solved = None
    if solved is True:
        outcome = "solved"
    elif solved is False:
        outcome = "partial" if (route_score or 0) > 0 else "unsolved"
    else:
        outcome = "unscored"
    return {
        "schema": 1,
        "status": "scored" if route_score is not None else "unscored",
        "source": source,
        "route_score": route_score,
        "computed_route_score": computed,
        "reported_route_score": reported,
        "observed": observed,
        "solved": solved,
        "outcome": outcome,
        "achieved": achieved,
        "milestone_count": len(defs),
        "milestones": [
            {
                "milestone_id": str(m["milestone_id"]),
                "name": str(m.get("name") or m["milestone_id"]),
                "weight": float(m["weight"]),
                "credit": credits.get(str(m["milestone_id"])) if observed else None,
                "credited": (credits.get(str(m["milestone_id"]), 0.0) >= 1.0) if observed else None,
            }
            for m in defs
        ],
        "missing": ([str(m["milestone_id"]) for m in defs
                     if str(m["milestone_id"]) not in credits] if observed else []),
        "trust_declared": bool(trust_declared),
        "note": "Scores use caller-supplied results only; no credits inferred from observations.",
    }


def _route_results(route: Mapping[str, Any]) -> Any:
    for key in _MILESTONE_RESULT_FIELDS:
        if key in route and route.get(key) is not None:
            return route[key]
    return None


def _route_solved(route: Mapping[str, Any]) -> Any:
    for key in ("solved", "passed", "success"):
        if key in route and route.get(key) is not None:
            return route[key]
    return None


def _looks_like_result_items(value: Any) -> bool:
    """Agenttack row compatibility: does ``milestones`` hold credits, not definitions?"""

    def scalar_credit(item: Any) -> bool:
        if isinstance(item, (bool, int, float)):
            return True
        if isinstance(item, str):
            low = item.strip().lower()
            if low in _TRUTHY or low in _FALSY or low in _PARTIAL:
                return True
            try:
                float(low)
                return True
            except ValueError:
                return False
        return False

    if isinstance(value, Mapping):
        saw_credit = False
        for item in value.values():
            if isinstance(item, Mapping):
                if any(key in item for key in _CREDIT_KEYS):
                    saw_credit = True
                elif any(key in item for key in ("weight", "points", "milestone_id")):
                    continue
                elif scalar_credit(item):
                    saw_credit = True
            elif scalar_credit(item):
                saw_credit = True
        return saw_credit
    if isinstance(value, (list, tuple)):
        return any(isinstance(item, Mapping) and any(key in item for key in _CREDIT_KEYS)
                   for item in value)
    return False


def _route_spec(route: Mapping[str, Any],
                fallback_defs: Sequence[Mapping[str, Any]] | None = None) -> tuple[list[dict[str, Any]], Any]:
    """Return ``(milestone_definitions, results)`` for an aggregate/host spec."""
    results = _route_results(route)
    m_raw = route.get("milestones")
    defs_raw = route.get("milestone_definitions", route.get("definitions"))
    if results is None and m_raw is not None and _looks_like_result_items(m_raw):
        results = m_raw
        m_raw = None
    if defs_raw is None:
        defs_raw = m_raw if m_raw is not None else fallback_defs
    return normalize_milestones(defs_raw), results


def evaluate_route(route: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Score one aggregate Agenttack-style route input mapping."""
    if route is None:
        return score_route(default_milestones(), None, None)
    if not isinstance(route, Mapping):
        raise CampaignInputError("route must be an object")
    defs, results = _route_spec(route)
    return score_route(defs, results, route.get("route_score"),
                       trust_declared=bool(route.get("trust_declared")),
                       declared_solved=_route_solved(route))


def _campaign_route(
    route: Any, host_keys: Sequence[str],
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    if route is None:
        defs = default_milestones()
        return defs, score_route(defs, None, None), {}
    if not isinstance(route, Mapping):
        raise CampaignInputError("route must be an object")
    defs, aggregate_results = _route_spec(route)
    aggregate = score_route(defs, aggregate_results, route.get("route_score"),
                            trust_declared=bool(route.get("trust_declared")),
                            declared_solved=_route_solved(route))
    per_host: dict[str, Any] = {}
    hosts_in = route.get("hosts") or {}
    if not isinstance(hosts_in, Mapping):
        raise CampaignInputError("route.hosts must be an object")
    known = set(host_keys)
    for raw_key, spec in hosts_in.items():
        key = _norm_host(raw_key)
        if key not in known:
            raise CampaignInputError(f"route.hosts: unknown campaign host {raw_key!r}")
        if not isinstance(spec, Mapping):
            raise CampaignInputError(f"route.hosts[{raw_key}] must be an object")
        hdefs, hresults = _route_spec(spec, defs)
        per_host[key] = score_route(
            hdefs, hresults, spec.get("route_score"),
            trust_declared=bool(spec.get("trust_declared", route.get("trust_declared", False))),
            declared_solved=_route_solved(spec) if _route_solved(spec) is not None
            else _route_solved(route),
        )
    return defs, aggregate, per_host


# --------------------------------------------------------------------------- #
# Task membership / shard discovery
# --------------------------------------------------------------------------- #


def _shard_marker(task: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse the marker written by ``target_shards.create_shard_tasks``."""
    for pattern, text in ((_SHARD_GOAL_RE, str(task.get("goal") or "")),
                          (_SHARD_TITLE_RE, str(task.get("title") or ""))):
        match = pattern.search(text)
        if match:
            key = _norm_host(match.group(3))
            if key:
                return {"index": int(match.group(1)), "total": int(match.group(2)), "key": key}
    return None


async def _load_links(store: Any) -> list[dict[str, Any]]:
    getter = getattr(store, "get_setting", None)
    if not callable(getter):
        return []
    try:
        raw = await getter(_tr.RELATIONS_SETTING_KEY, [])
    except Exception:
        return []
    raw = _json_maybe(raw, [])
    if isinstance(raw, Mapping):
        raw = raw.get("links") if "links" in raw else [raw]
    out: list[dict[str, Any]] = []
    for item in raw or []:
        if not isinstance(item, Mapping):
            continue
        a = str(item.get("task_id") or item.get("a") or "").strip()
        b = str(item.get("related_task_id") or item.get("b") or "").strip()
        if not a or not b or a == b:
            continue
        pair = tuple(sorted((a, b)))
        if any((x["a"], x["b"]) == pair for x in out):
            continue
        out.append({"a": pair[0], "b": pair[1], "note": redact_text(item.get("note"), 200)})
    return out


async def _effective_scope_map(store: Any, tasks: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    manual: dict[str, list[str]] = {}
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        try:
            rows = await fetchall("SELECT task_id, value FROM task_scope", ()) or []
            for row in rows:
                data = dict(row)
                tid = str(data.get("task_id") or "")
                value = str(data.get("value") or "").strip()
                if tid and value:
                    manual.setdefault(tid, []).append(value)
        except Exception:
            manual = {}
    out: dict[str, list[str]] = {}
    for task in tasks:
        tid = str(task.get("id") or "")
        if not tid:
            continue
        entries = _as_entries(task.get("scope"))
        for value in _as_entries(manual.get(tid, [])):
            if value not in entries:
                entries.append(value)
        out[tid] = entries
    return out


def _plan_for(entries: Sequence[str]) -> dict[str, dict[str, Any]]:
    plan: dict[str, dict[str, Any]] = {}
    for shard in _ts.plan_target_shards(list(entries)):
        plan[str(shard["key"])] = {"key": str(shard["key"]), "scope": list(shard["scope"]),
                                   "index": int(shard["index"])}
    return plan


def _key_kind(key: str) -> str:
    text = str(key or "")
    if text.startswith("*."):
        return "wildcard"
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=False)
            return "cidr"
        except ValueError:
            return "literal"
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        return "host" if _looks_like_host(text) else "literal"


# --------------------------------------------------------------------------- #
# Per-task data collection helpers
# --------------------------------------------------------------------------- #


def _authorized(entries: Sequence[str], target: Target) -> bool:
    return bool(_tr.scope_allows(entries, target.host, target.port))


def _all_authorized(entries: Sequence[str], targets: Sequence[Target]) -> bool:
    return bool(targets) and all(_authorized(entries, target) for target in targets)


def _shards_for_target(shards: Mapping[str, Mapping[str, Any]], target: Target) -> set[str]:
    out: set[str] = set()
    for key, shard in shards.items():
        if _tr.scope_allows(shard["scope"], target.host, target.port):
            out.add(key)
    return out


def _proof_ok(row: Mapping[str, Any]) -> bool:
    """Same gate as ``proof_gate.proof_sufficient`` / ``rows.finding_proof_ok``."""
    try:
        level = int(row.get("proof_level") or 0)
    except (TypeError, ValueError):
        level = 0
    return level >= 3 and bool(str(row.get("evidence_quotes") or "").strip())


def _cap_payload(node: Mapping[str, Any]) -> dict[str, Any]:
    payload = node.get("payload")
    return payload if isinstance(payload, dict) else {}


def _is_verified_capability(payload: Mapping[str, Any]) -> bool:
    if str(payload.get("subtype") or "").strip().lower() != "capability":
        return False
    status = str(payload.get("status") or "held").strip().lower()
    if status in ("required", "closed"):
        return False
    return payload.get("verified") is True or str(payload.get("verified")).strip().lower() == "true"


def _node_host(node: Mapping[str, Any]) -> str:
    payload = _cap_payload(node)
    host = _norm_host(payload.get("host"))
    if host and _looks_like_host(host):
        return host
    for field_name in ("object", "target", "endpoint", "url"):
        for target in _targets_from_value(payload.get(field_name)):
            return target.host
    for item in _tr.extract_targets(str(node.get("summary") or "")):
        return _norm_host(item.host)
    return ""


def _cap_target(node: Mapping[str, Any]) -> Target | None:
    payload = _cap_payload(node)
    host = _norm_host(payload.get("host"))
    port_raw = payload.get("port")
    port: int | None = None
    with contextlib.suppress(TypeError, ValueError):
        if port_raw not in (None, ""):
            port = int(port_raw)
            if not 0 < port <= 65535:
                port = None
    if host and _looks_like_host(host):
        return Target(host, port, f"{host}:{port}" if port else host)
    for field_name in ("object", "target", "endpoint"):
        for target in _targets_from_value(payload.get(field_name)):
            return target
    for item in _tr.extract_targets(str(node.get("summary") or "")):
        return Target(_norm_host(item.host), item.port, str(item.raw))
    return None


def _secret_flags(row: Mapping[str, Any]) -> tuple[list[str], bool]:
    kinds: list[str] = []
    if str(row.get("password") or "").strip():
        kinds.append("password")
    if str(row.get("token") or "").strip():
        kinds.append("token")
    if str(row.get("cookie") or "").strip():
        kinds.append("cookie")
    headers = _json_maybe(row.get("headers"), row.get("headers"))
    if headers not in (None, "", {}, []):
        kinds.append("headers")
    return kinds, bool(kinds)


def _credential_fingerprint(row: Mapping[str, Any]) -> tuple[str, str] | None:
    """In-memory only: group same secret material across hosts without exposing it."""
    username = str(row.get("username") or "").strip().lower()
    parts = [str(row.get(key) or "") for key in ("password", "token", "cookie")]
    headers = _json_maybe(row.get("headers"), row.get("headers"))
    if headers not in (None, "", {}, []):
        with contextlib.suppress(Exception):
            parts.append(json.dumps(headers, sort_keys=True, ensure_ascii=False, default=str))
    secret = "\x1f".join(part for part in parts if part)
    if not secret:
        return None
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:24]
    return username, digest


def _safe_credential_ref(row: Mapping[str, Any], task_id: str) -> dict[str, Any]:
    meta = _json_maybe(row.get("meta"), {})
    roles = _json_maybe(row.get("roles"), row.get("roles"))
    if isinstance(roles, (list, tuple)):
        roles_out = [redact_text(item, 40) for item in roles if str(item or "").strip()][:20]
    else:
        roles_out = []
    secret_kinds, has_secret = _secret_flags(row)
    meta_portal = ""
    if isinstance(meta, Mapping):
        meta_portal = str(meta.get("portal") or "")
    endpoint = sanitize_url(row.get("endpoint"), 240) if row.get("endpoint") else ""
    portal = sanitize_url(row.get("portal") or meta_portal, 240) if (row.get("portal") or meta_portal) else ""
    cid = row.get("id")
    try:
        cid_int = int(cid) if cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid_int = 0
    return {
        "id": cid_int,
        "task_id": task_id,
        "label": redact_text(row.get("label"), 80),
        "username": redact_text(row.get("username"), 80),
        "protocol": redact_text(row.get("protocol"), 30),
        "endpoint": endpoint,
        "portal": portal,
        "roles": roles_out,
        "has_secret": has_secret,
        "secret_kinds": secret_kinds,
    }


def _asset_display(asset: Mapping[str, Any]) -> str:
    url = str(asset.get("url") or "").strip()
    value = str(asset.get("value") or "").strip()
    if url:
        display = sanitize_url(url, 240)
        if display:
            return display
    if "://" in value or value.startswith("/") or "?" in value:
        return sanitize_url(value, 240)
    return redact_text(value, 240)


def _asset_service(asset: Mapping[str, Any], targets: Sequence[Target]) -> tuple[str, int] | None:
    atype = str(asset.get("type") or "").strip().lower()
    if atype == "service":
        for target in targets:
            if target.port:
                return target.host, int(target.port)
        return None
    if asset.get("port"):
        port = int(asset["port"])
        if targets:
            return targets[0].host, port
    if atype in ("endpoint", "app", "url"):
        for target in targets:
            if target.port:
                return target.host, int(target.port)
    return None


def _asset_endpoint(asset: Mapping[str, Any], targets: Sequence[Target]) -> dict[str, Any] | None:
    atype = str(asset.get("type") or "").strip().lower()
    url = str(asset.get("url") or "").strip()
    value = str(asset.get("value") or "").strip()
    is_url = "://" in url or "://" in value
    if atype not in ("endpoint", "app", "url") and not is_url and not value.startswith("/"):
        return None
    display = sanitize_url(url, 240) if url else sanitize_url(value, 240)
    if not display:
        return None
    target = targets[0] if targets else None
    return {"url": display, "host": target.host if target else "", "port": target.port if target else None}


def _clean_asset(asset: Mapping[str, Any], targets: Sequence[Target], seen_in: Sequence[str]) -> dict[str, Any]:
    verified_by = _json_maybe(asset.get("verified_by"), asset.get("verified_by"))
    if not isinstance(verified_by, (list, tuple)):
        verified_by = []
    return {
        "id": int(asset["id"]) if str(asset.get("id") or "").isdigit() else 0,
        "type": redact_text(asset.get("type"), 24),
        "value": _asset_display(asset),
        "host": targets[0].host if targets else "",
        "port": targets[0].port if targets else None,
        "verified": bool(asset.get("verified")),
        "verified_by": [str(item) for item in verified_by][:20],
        "seen_in": list(seen_in),
    }


def _new_host(key: str, entries: Sequence[str], task_ids: Iterable[str], *, root_scoped: bool,
              markers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    return {
        "host": key,
        "kind": _key_kind(key),
        "root_scoped": bool(root_scoped),
        "task_ids": sorted({str(x) for x in task_ids if x}),
        "scope": _safe_scope_display(entries),
        "observed_hosts": [],
        "shard_markers": [dict(m) for m in markers],
        "assets": {},
        "services": {},
        "endpoints": {},
        "capabilities": {},
        "footholds": {},
        "credentials": {},
        "verified_findings": {},
        "unproven_verified_findings": {},
        "finding_summary": {"total": 0, "verified": 0, "proof_backed": 0,
                            "unproven_verified": 0, "unverified": 0},
    }


# --------------------------------------------------------------------------- #
# Main projection
# --------------------------------------------------------------------------- #


async def build_campaign(
    store: Any,
    task_id: str,
    *,
    task_ids: Sequence[str] = (),
    follow_links: bool = True,
    include_business: bool = False,
    max_tasks: int = _MAX_TASKS,
    use_shared_graph: bool = True,
    finding_limit: int = _DEFAULT_RECORD_LIMIT,
    asset_limit: int = _DEFAULT_RECORD_LIMIT,
    credential_limit: int = _DEFAULT_RECORD_LIMIT,
    node_limit: int = _DEFAULT_NODE_LIMIT,
    route: Mapping[str, Any] | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """Build the read-only multi-host campaign projection for ``task_id``.

    ``task_id`` is the lead/root task.  Membership follows the conservative
    rules documented in the module docstring.  No writes are performed.
    """
    root_id = str(task_id or "").strip()
    generated = _iso_now(now)
    if not root_id:
        return {"ok": False, "error": "missing_task_id", "task_id": "", "schema": SCHEMA_VERSION,
                "kind": CAMPAIGN_KIND, "read_only": True, "generated_at": generated}
    try:
        root = await store.get_task(root_id)
    except Exception:
        root = None
    if not isinstance(root, Mapping):
        return {"ok": False, "error": "task_not_found", "task_id": root_id,
                "schema": SCHEMA_VERSION, "kind": CAMPAIGN_KIND, "read_only": True,
                "generated_at": generated}

    limit_tasks = max(1, int(max_tasks or _MAX_TASKS))
    if isinstance(task_ids, str):
        task_ids = [item.strip() for item in task_ids.split(",") if item.strip()]
    warnings: list[str] = []
    try:
        all_tasks = [dict(t) for t in (await store.list_tasks(limit=500)) or []]
    except Exception:
        all_tasks = []
    task_by_id: dict[str, dict[str, Any]] = {str(t.get("id") or ""): t for t in all_tasks if t.get("id")}
    task_by_id[root_id] = dict(root)
    scope_map = await _effective_scope_map(store, list(task_by_id.values()))
    root_entries = scope_map.get(root_id, [])
    root_plan = _plan_for(root_entries)
    links = await _load_links(store)
    adjacency: dict[str, list[str]] = {}
    link_notes: dict[tuple[str, str], str] = {}
    for link in links:
        adjacency.setdefault(link["a"], []).append(link["b"])
        adjacency.setdefault(link["b"], []).append(link["a"])
        link_notes[tuple(sorted((link["a"], link["b"])))] = str(link.get("note") or "")

    included_order: list[str] = [root_id]
    relation: dict[str, str] = {root_id: "root"}
    markers: dict[str, dict[str, Any]] = {}
    root_marker = _shard_marker(root)
    if root_marker:
        markers[root_id] = root_marker

    async def add_task(tid: str, rel: str) -> bool:
        tid = str(tid or "").strip()
        if not tid or tid in relation:
            return False
        if tid not in task_by_id:
            try:
                fetched = await store.get_task(tid)
            except Exception:
                fetched = None
            if not isinstance(fetched, Mapping):
                warnings.append(f"explicit task not found: {tid}")
                return False
            task_by_id[tid] = dict(fetched)
        if len(included_order) >= limit_tasks:
            if "max_tasks_reached" not in warnings:
                warnings.append("max_tasks_reached")
            return False
        relation[tid] = rel
        included_order.append(tid)
        return True

    for tid in task_ids or ():
        await add_task(tid, "explicit")

    if follow_links:
        queue = list(included_order)
        while queue and len(included_order) < limit_tasks:
            current = queue.pop(0)
            for peer in sorted(adjacency.get(current, [])):
                if peer in relation:
                    continue
                if await add_task(peer, "linked"):
                    queue.append(peer)

    # Marker-discovered shard children: only keys that are already part of the
    # root's own planned shards (therefore inside the root's authorised scope).
    # A targeted scan avoids missing older shard tasks beyond list_tasks' cap.
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        try:
            marker_rows = await fetchall(
                "SELECT * FROM tasks WHERE title LIKE ? OR goal LIKE ?",
                ("%shard %", "%目标分片%")) or []
            for row in marker_rows:
                data = dict(row)
                mid = str(data.get("id") or "")
                if mid and mid not in task_by_id:
                    task_by_id[mid] = data
        except Exception:
            pass
    for tid, task in sorted(task_by_id.items()):
        if tid in relation:
            continue
        marker = _shard_marker(task)
        if not marker or marker["key"] not in root_plan:
            continue
        if len(included_order) >= limit_tasks:
            if "max_tasks_reached" not in warnings:
                warnings.append("max_tasks_reached")
            break
        relation[tid] = "shard"
        included_order.append(tid)
        markers[tid] = marker

    # Optional: same-business tasks from task_relations (explicit opt-in only).
    related_candidates: list[dict[str, Any]] = []
    try:
        related_candidates = await _tr.suggest_related_tasks(store, root_id, limit=50)
    except Exception:
        related_candidates = []
    if include_business:
        for item in related_candidates:
            await add_task(str(item.get("task_id") or ""), "business")

    # Fill scope for any task fetched after the initial map.
    missing_scope = [t for tid, t in task_by_id.items() if tid not in scope_map]
    if missing_scope:
        scope_map.update(await _effective_scope_map(store, missing_scope))

    tasks_info: list[dict[str, Any]] = []
    for tid in included_order:
        task = task_by_id.get(tid, {})
        entries = scope_map.get(tid, [])
        marker = markers.get(tid) or _shard_marker(task)
        if marker:
            markers[tid] = marker
        rel = relation.get(tid, "linked")
        note = ""
        if rel == "linked":
            note = link_notes.get(tuple(sorted((root_id, tid))), "")
        tasks_info.append({
            "task_id": tid,
            "title": redact_text(task.get("title"), 120),
            "status": redact_text(task.get("status"), 24),
            "relation": rel,
            "scope": _safe_scope_display(entries),
            "link_note": note,
            "shard_marker": dict(marker) if marker else None,
        })

    # Shards: union of each included task's own planned shards.
    hosts: dict[str, dict[str, Any]] = {}
    task_shards: dict[str, dict[str, dict[str, Any]]] = {}
    for tid in included_order:
        entries = scope_map.get(tid, [])
        plan = _plan_for(entries)
        task_shards[tid] = plan
        for key, shard in plan.items():
            host = hosts.get(key)
            if host is None:
                host = _new_host(key, shard["scope"], [tid],
                                 root_scoped=key in root_plan,
                                 markers=[markers[tid]] if markers.get(tid) else [])
                hosts[key] = host
            else:
                host["task_ids"] = sorted(set(host["task_ids"]) | {tid})
            if markers.get(tid) and markers[tid] not in host["shard_markers"]:
                host["shard_markers"].append(dict(markers[tid]))
    # Keep raw scope internally for display/matching (display set after collection).
    raw_scope_by_host: dict[str, list[str]] = {}
    for key in hosts:
        ordered: list[str] = []
        for tid in included_order:
            shard = task_shards.get(tid, {}).get(key)
            if not shard:
                continue
            for entry in shard["scope"]:
                if entry not in ordered:
                    ordered.append(entry)
        raw_scope_by_host[key] = ordered

    def match_shards(tid: str, targets: Sequence[Target]) -> set[str]:
        plan = task_shards.get(tid, {})
        out: set[str] = set()
        for target in targets:
            out |= _shards_for_target(plan, target)
        return out

    def fallback_shards(tid: str) -> set[str]:
        plan = task_shards.get(tid, {})
        return set(plan) if len(plan) == 1 else set()

    def ensure_observed(key: str, target_host: str) -> None:
        if not key or not target_host:
            return
        obs = hosts[key]["observed_hosts"]
        if target_host not in obs:
            obs.append(target_host)

    unattributed: dict[str, dict[str, Any]] = {}

    def note_unattributed(host: str, tid: str, signal: str) -> None:
        h = _norm_host(host)
        if not h:
            return
        # A known campaign host with an out-of-port target is an excluded record,
        # not a new "unattributed host"; keep the unattributed list to hosts that
        # no authorised task scope covers at all.
        for scope_entries in raw_scope_by_host.values():
            if _tr.scope_allows(scope_entries, h, None):
                return
        slot = unattributed.setdefault(h, {
            "host": h, "in_scope": False, "counted_in_coverage": False,
            "reason": "outside_campaign_task_scope", "internal_likely": _is_private_host(h),
            "signals": {"assets": 0, "findings": 0, "credentials": 0,
                        "capabilities": 0, "shared_graph": 0},
            "task_ids": [],
        })
        slot["signals"][signal] = int(slot["signals"].get(signal, 0)) + 1
        if tid and tid not in slot["task_ids"]:
            slot["task_ids"].append(tid)

    excluded = {"assets": 0, "findings": 0, "credentials": 0,
                "capabilities": 0, "shared_graph": 0}
    limit_hits: set[str] = set()
    trunc = {"assets": 0, "services": 0, "endpoints": 0, "capabilities": 0,
             "credentials": 0, "verified_findings": 0, "edges": 0, "asset_edges": 0}
    unattributed_counts = {"assets": 0, "findings": 0, "credentials": 0,
                           "capabilities": 0, "shared_graph": 0}

    campaign_verified: dict[tuple[str, int], dict[str, Any]] = {}
    campaign_unproven: dict[tuple[str, int], dict[str, Any]] = {}
    campaign_credentials: dict[tuple[str, int], dict[str, Any]] = {}
    cred_locations: dict[tuple[str, int], list[tuple[str, str]]] = {}
    cred_fingerprints: dict[tuple[str, int], tuple[str, str]] = {}
    campaign_caps: dict[tuple[str, int], dict[str, Any]] = {}
    campaign_footholds: dict[tuple[str, int], dict[str, Any]] = {}
    cross_edges: dict[tuple[Any, ...], dict[str, Any]] = {}
    asset_edges: dict[tuple[Any, ...], dict[str, Any]] = {}

    def add_cross_edge(edge: dict[str, Any]) -> None:
        key = (edge["from_host"], edge["to_host"], edge["kind"], edge["task_id"],
               edge.get("evidence_ref", ""))
        if key in cross_edges:
            return
        if len(cross_edges) >= _MAX_EDGES:
            trunc["edges"] += 1
            return
        cross_edges[key] = edge

    # ------------------------------------------------------------------ #
    # Credentials (raw rows are authoritative; never expose secret columns)
    # ------------------------------------------------------------------ #
    for tid in included_order:
        task = task_by_id.get(tid, {})
        try:
            rows = await store.list_credentials(tid, limit=credential_limit) or []
        except Exception:
            rows = []
        if len(rows) >= int(credential_limit):
            limit_hits.add("credential_limit_reached")
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            targets = _targets_for_credential(row)
            if targets and not _all_authorized(scope_map.get(tid, []), targets):
                excluded["credentials"] += 1
                for target in targets:
                    if not _authorized(scope_map.get(tid, []), target):
                        note_unattributed(target.host, tid, "credentials")
                continue
            keys = match_shards(tid, targets) if targets else fallback_shards(tid)
            if targets and not keys:
                for target in targets:
                    note_unattributed(target.host, tid, "credentials")
                unattributed_counts["credentials"] += 1
                continue
            if not targets and not keys:
                unattributed_counts["credentials"] += 1
                continue
            safe = _safe_credential_ref(row, tid)
            ckey = (tid, safe["id"])
            if len(campaign_credentials) >= _MAX_CREDENTIALS and ckey not in campaign_credentials:
                trunc["credentials"] += 1
                continue
            entry = campaign_credentials.setdefault(ckey, {**safe, "hosts": [], "shard_keys": []})
            entry["hosts"] = sorted(set(entry["hosts"]) | {t.host for t in targets})
            entry["shard_keys"] = sorted(set(entry["shard_keys"]) | set(keys))
            # Internal (never serialised) location mapping used only to derive
            # credential-reuse cross-host edges.
            locs = cred_locations.setdefault(ckey, [])
            plan = task_shards.get(tid, {})
            if targets:
                for target in targets:
                    for shard_key in _shards_for_target(plan, target):
                        pair = (shard_key, target.host)
                        if shard_key in keys and pair not in locs:
                            locs.append(pair)
            if not locs:
                for shard_key in sorted(keys):
                    locs.append((shard_key, shard_key))
            fp = _credential_fingerprint(row)
            if fp is not None:
                cred_fingerprints[ckey] = fp
            for key in sorted(keys):
                host = hosts[key]
                if len(host["credentials"]) >= _MAX_CREDENTIALS and ckey not in host["credentials"]:
                    continue
                host["credentials"][ckey] = entry
                for target in targets:
                    ensure_observed(key, target.host)

    # ------------------------------------------------------------------ #
    # Assets + shared asset graph
    # ------------------------------------------------------------------ #
    asset_rows: dict[tuple[Any, ...], dict[str, Any]] = {}
    for tid in included_order:
        try:
            rows = await store.list_assets(tid, limit=asset_limit) or []
        except Exception:
            rows = []
        if len(rows) >= int(asset_limit):
            limit_hits.add("asset_limit_reached")
        for asset in rows:
            if not isinstance(asset, Mapping):
                continue
            aid = asset.get("id")
            key: tuple[Any, ...] = (("id", int(aid)) if str(aid or "").isdigit()
                                    else ("val", str(asset.get("type") or ""),
                                          str(asset.get("value") or "")))
            slot = asset_rows.setdefault(key, {"asset": asset, "task_ids": []})
            if tid not in slot["task_ids"]:
                slot["task_ids"].append(tid)

    for key, slot in asset_rows.items():
        asset = slot["asset"]
        targets = _targets_for_asset(asset)
        shard_keys: set[str] = set()
        authed_tasks: list[str] = []
        for tid in slot["task_ids"]:
            entries = scope_map.get(tid, [])
            if targets:
                if _all_authorized(entries, targets):
                    authed_tasks.append(tid)
                    shard_keys |= match_shards(tid, targets)
            elif len(task_shards.get(tid, {})) == 1:
                authed_tasks.append(tid)
                shard_keys |= fallback_shards(tid)
        if not authed_tasks:
            if targets:
                excluded["assets"] += 1
                for target in targets:
                    note_unattributed(target.host, slot["task_ids"][0], "assets")
            else:
                unattributed_counts["assets"] += 1
            continue
        if not shard_keys:
            if targets:
                for target in targets:
                    note_unattributed(target.host, authed_tasks[0], "assets")
            else:
                unattributed_counts["assets"] += 1
            continue
        clean = _clean_asset(asset, targets, authed_tasks)
        service_pair = _asset_service(asset, targets)
        endpoint_item = _asset_endpoint(asset, targets)
        for shard_key in sorted(shard_keys):
            host = hosts[shard_key]
            if len(host["assets"]) < _MAX_HOST_ASSETS or key in host["assets"]:
                existing = host["assets"].get(key)
                if existing is None:
                    host["assets"][key] = clean
                else:
                    existing["seen_in"] = sorted(set(existing["seen_in"]) | set(authed_tasks))
            else:
                trunc["assets"] += 1
            if service_pair:
                skey = (service_pair[0], int(service_pair[1]))
                if skey in host["services"]:
                    host["services"][skey]["seen_in"] = sorted(
                        set(host["services"][skey]["seen_in"]) | set(authed_tasks))
                elif len(host["services"]) < _MAX_HOST_SERVICES:
                    host["services"][skey] = {
                        "host": service_pair[0], "port": int(service_pair[1]),
                        "service": f"{service_pair[0]}:{service_pair[1]}",
                        "seen_in": list(authed_tasks),
                        "verified": bool(asset.get("verified")),
                    }
                else:
                    trunc["services"] += 1
            if endpoint_item:
                ekey = (endpoint_item["url"], endpoint_item["port"])
                if ekey in host["endpoints"]:
                    host["endpoints"][ekey]["seen_in"] = sorted(
                        set(host["endpoints"][ekey]["seen_in"]) | set(authed_tasks))
                elif len(host["endpoints"]) < _MAX_HOST_ENDPOINTS:
                    host["endpoints"][ekey] = {**endpoint_item,
                                               "seen_in": list(authed_tasks),
                                               "verified": bool(asset.get("verified"))}
                else:
                    trunc["endpoints"] += 1
            for target in targets:
                ensure_observed(shard_key, target.host)

    # Shared graph read (sync=False -> never writes / never ingests).
    graph_edges_raw: list[dict[str, Any]] = []
    graph_entity_hosts: dict[str, set[str]] = {}
    if use_shared_graph:
        try:
            from qsight.core import shared_asset_graph as sag
        except Exception:
            sag = None
        if sag is not None:
            for tid in included_order:
                try:
                    view = await sag.graph_view(
                        store, tid, include_shared=False, include_own=True,
                        include_linked=False, sync=False, sync_related=False,
                        max_entities=2000) or {}
                except Exception:
                    continue
                for entity in view.get("entities") or []:
                    if not isinstance(entity, Mapping):
                        continue
                    raw_targets = entity.get("targets") or []
                    targets: list[Target] = []
                    for pair in raw_targets:
                        if isinstance(pair, (list, tuple)) and pair:
                            host = _norm_host(pair[0])
                            port = None
                            if len(pair) > 1 and pair[1] not in (None, ""):
                                with contextlib.suppress(TypeError, ValueError):
                                    port = int(pair[1])
                            if host:
                                targets.append(Target(host, port, host))
                    if not targets:
                        targets = _targets_from_value(entity.get("value"))
                    if not targets:
                        continue
                    entries = scope_map.get(tid, [])
                    if not _all_authorized(entries, targets):
                        excluded["shared_graph"] += 1
                        for target in targets:
                            note_unattributed(target.host, tid, "shared_graph")
                        continue
                    keys = match_shards(tid, targets)
                    if not keys:
                        for target in targets:
                            note_unattributed(target.host, tid, "shared_graph")
                        continue
                    etype = str(entity.get("type") or "").strip().lower()
                    sources = [{"task_id": str(src.get("task_id") or ""),
                                "kind": str(src.get("kind") or "")}
                               for src in (entity.get("sources") or [])
                               if isinstance(src, Mapping)]
                    safe_value = sanitize_url(entity.get("value"), 240) if etype in (
                        "endpoint", "service") and entity.get("value") else redact_text(
                        entity.get("value"), 200)
                    graph_key = str(entity.get("key") or "")
                    if graph_key:
                        graph_entity_hosts.setdefault(graph_key, set()).update(keys)
                    for shard_key in sorted(keys):
                        host = hosts[shard_key]
                        if etype == "service":
                            pair = targets[0]
                            skey = (pair.host, int(pair.port or 0))
                            if skey not in host["services"] and len(host["services"]) < _MAX_HOST_SERVICES:
                                host["services"][skey] = {
                                    "host": pair.host, "port": int(pair.port or 0),
                                    "service": f"{pair.host}:{int(pair.port or 0)}",
                                    "seen_in": [tid], "verified": False,
                                    "sources": ["shared_asset_graph"],
                                }
                        elif etype == "endpoint":
                            display = safe_value
                            if display:
                                e2 = (display, targets[0].port)
                                if e2 not in host["endpoints"] and len(host["endpoints"]) < _MAX_HOST_ENDPOINTS:
                                    host["endpoints"][e2] = {
                                        "url": display, "host": targets[0].host,
                                        "port": targets[0].port, "seen_in": [tid],
                                        "verified": False, "sources": sources or ["shared_asset_graph"],
                                    }
                        elif etype in ("root_domain", "subdomain", "ip", "app"):
                            akey = ("graph", etype, safe_value)
                            if akey not in host["assets"] and len(host["assets"]) < _MAX_HOST_ASSETS:
                                label = redact_text((entity.get("attrs") or {}).get("title")
                                                    if isinstance(entity.get("attrs"), Mapping) else "",
                                                    80)
                                host["assets"][akey] = {
                                    "id": 0, "type": etype, "value": safe_value,
                                    "host": targets[0].host, "port": targets[0].port,
                                    "verified": False, "verified_by": [], "seen_in": [tid],
                                    "label": label, "sources": ["shared_asset_graph"],
                                }
                        for target in targets:
                            ensure_observed(shard_key, target.host)
                    if etype == "credential_ref":
                        # Credentials are taken from raw rows (which also expose
                        # has_password/token flags); graph refs are not duplicated.
                        continue
                for edge in view.get("edges") or []:
                    if isinstance(edge, Mapping):
                        graph_edges_raw.append({"task_id": tid, "edge": dict(edge)})

    for item in graph_edges_raw:
        edge = item["edge"]
        parent = str(edge.get("from") or "")
        child = str(edge.get("to") or "")
        if not parent or not child:
            continue
        parent_hosts = set(graph_entity_hosts.get(parent, set()))
        child_hosts = set(graph_entity_hosts.get(child, set()))
        if not parent_hosts or not child_hosts:
            continue
        cross = not (parent_hosts & child_hosts)
        ekey = (item["task_id"], parent, child, str(edge.get("kind") or "derived_from"))
        if len(asset_edges) >= _MAX_ASSET_EDGES and ekey not in asset_edges:
            trunc["asset_edges"] += 1
            continue
        asset_edges.setdefault(ekey, {
            "task_id": item["task_id"], "from": redact_text(parent, 200),
            "to": redact_text(child, 200),
            "kind": redact_text(edge.get("kind") or "derived_from", 40),
            "from_shards": sorted(parent_hosts), "to_shards": sorted(child_hosts),
            "cross_host": cross,
            "source": "shared_asset_graph",
        })

    # ------------------------------------------------------------------ #
    # Findings (proof-backed verification is strict)
    # ------------------------------------------------------------------ #
    for tid in included_order:
        entries = scope_map.get(tid, [])
        try:
            rows = await store.list_findings(tid, limit=finding_limit) or []
        except Exception:
            rows = []
        if len(rows) >= int(finding_limit):
            limit_hits.add("finding_limit_reached")
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            fid_raw = row.get("id")
            try:
                fid = int(fid_raw)
            except (TypeError, ValueError):
                fid = 0
            targets = _targets_for_finding(row)
            if targets and not _all_authorized(entries, targets):
                excluded["findings"] += 1
                for target in targets:
                    if not _authorized(entries, target):
                        note_unattributed(target.host, tid, "findings")
                continue
            keys = match_shards(tid, targets) if targets else fallback_shards(tid)
            if targets and not keys:
                for target in targets:
                    note_unattributed(target.host, tid, "findings")
                unattributed_counts["findings"] += 1
                continue
            if not targets and not keys:
                unattributed_counts["findings"] += 1
                continue
            target_hosts = sorted({t.host for t in targets})
            if not target_hosts:
                target_hosts = sorted(keys)
            proof_ok = _proof_ok(row)
            verify_state = str(row.get("verify_state") or "unverified").strip().lower()
            impact_state = str(row.get("impact_state") or "suspected").strip().lower()
            verified = proof_ok and verify_state == "verified"
            unproven_claim = (not proof_ok) and verify_state == "verified"
            safe_targets = [_safe_target_raw(t) for t in targets]
            safe_title = redact_text(row.get("title"), 160)
            brief = {
                "id": fid,
                "task_id": tid,
                "title": safe_title,
                "severity": redact_text(row.get("severity"), 20),
                "status": redact_text(row.get("status"), 20),
                "disposition": redact_text(row.get("disposition"), 20),
                "verify_state": verify_state or "unverified",
                "impact_state": impact_state or "suspected",
                "proof_level": int(row.get("proof_level") or 0) if str(
                    row.get("proof_level") or "").lstrip("-").isdigit() else 0,
                "proof_backed": proof_ok,
                "targets": safe_targets,
                "hosts": target_hosts,
                "evidence_ref": f"finding:{fid}",
            }
            for shard_key in sorted(keys):
                host = hosts[shard_key]
                summary = host["finding_summary"]
                summary["total"] += 1
                if verified:
                    summary["verified"] += 1
                    summary["proof_backed"] += 1
                elif unproven_claim:
                    summary["unproven_verified"] += 1
                    summary["proof_backed"] += int(proof_ok)
                else:
                    summary["unverified"] += 1
                    summary["proof_backed"] += int(proof_ok)
                if verified:
                    entry_key = (tid, fid)
                    if len(campaign_verified) >= _MAX_VERIFIED_FINDINGS and entry_key not in campaign_verified:
                        trunc["verified_findings"] += 1
                    else:
                        campaign_entry = campaign_verified.setdefault(
                            entry_key, {**brief, "shard_keys": []})
                        campaign_entry["shard_keys"] = sorted(
                            set(campaign_entry["shard_keys"]) | set(keys))
                        host["verified_findings"][fid] = campaign_entry
                elif unproven_claim:
                    entry_key = (tid, fid)
                    campaign_unproven.setdefault(entry_key, {
                        "id": fid, "task_id": tid, "verify_state": "verified",
                        "proof_level": brief["proof_level"], "proof_backed": False,
                        "hosts": target_hosts, "evidence_ref": f"finding:{fid}",
                        "reason": "verified_claim_without_proof_gate",
                    })
                    host["unproven_verified_findings"][fid] = campaign_unproven[entry_key]
                for target in targets:
                    ensure_observed(shard_key, target.host)

    # ------------------------------------------------------------------ #
    # Capability facts (footholds / identity / pivot evidence)
    # ------------------------------------------------------------------ #
    facts_by_task: dict[str, dict[int, dict[str, Any]]] = {}
    node_host_map: dict[tuple[str, int], str] = {}
    for tid in included_order:
        try:
            nodes = await store.list_nodes(tid, kind="fact", limit=node_limit) or []
        except Exception:
            nodes = []
        if len(nodes) >= int(node_limit):
            limit_hits.add("node_limit_reached")
        fact_map: dict[int, dict[str, Any]] = {}
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            with contextlib.suppress(TypeError, ValueError):
                fact_map[int(node.get("id"))] = dict(node)
            nid = node.get("id")
            if str(nid or "").isdigit():
                node_host_map[(tid, int(nid))] = _node_host(node)
        facts_by_task[tid] = fact_map
        entries = scope_map.get(tid, [])
        for nid, node in fact_map.items():
            payload = _cap_payload(node)
            if str(payload.get("subtype") or "").strip().lower() != "capability":
                continue
            if not _is_verified_capability(payload):
                continue
            target = _cap_target(node)
            if target is not None:
                if not _authorized(entries, target):
                    excluded["capabilities"] += 1
                    note_unattributed(target.host, tid, "capabilities")
                    continue
                keys = match_shards(tid, [target])
            else:
                keys = fallback_shards(tid)
            if not keys:
                unattributed_counts["capabilities"] += 1
                continue
            kind = redact_text(payload.get("kind") or payload.get("verb") or "capability", 40)
            cap = {
                "fact_id": nid,
                "task_id": tid,
                "kind": kind,
                "verb": redact_text(payload.get("verb"), 60),
                "object": redact_text(payload.get("object"), 120),
                "host": target.host if target else "",
                "port": target.port if target else None,
                "tool": redact_text(payload.get("tool"), 40),
                "holder": redact_text(payload.get("holder"), 60),
                "summary": redact_text(node.get("summary"), 160),
                "verified": True,
                "impact_proven": bool(payload.get("impact_proven")),
                "evidence_ref": f"fact:{nid}",
            }
            ckey = (tid, nid)
            if len(campaign_caps) >= _MAX_CAPABILITIES and ckey not in campaign_caps:
                trunc["capabilities"] += 1
                continue
            campaign_caps.setdefault(ckey, {**cap, "shard_keys": sorted(keys)})
            is_foothold = kind in FOOTHOLD_KINDS
            for shard_key in sorted(keys):
                host = hosts[shard_key]
                host["capabilities"][ckey] = campaign_caps[ckey]
                if is_foothold:
                    host["footholds"][ckey] = campaign_caps[ckey]
                    campaign_footholds.setdefault(ckey, campaign_caps[ckey])
                if target:
                    ensure_observed(shard_key, target.host)

    # ------------------------------------------------------------------ #
    # Cross-host edges: exploration edges between facts on different hosts,
    # explicit lateral capability source fields, and credential reuse.
    # ------------------------------------------------------------------ #
    for tid in included_order:
        facts = facts_by_task.get(tid, {})
        if not facts:
            continue
        try:
            edges = await store._fetchall(
                "SELECT from_id, to_id, kind FROM exploration_edges WHERE task_id=? ORDER BY id",
                (tid,)) or []
        except Exception:
            edges = []
        for row in edges:
            data = dict(row)
            try:
                from_id = int(data.get("from_id"))
                to_id = int(data.get("to_id"))
            except (TypeError, ValueError):
                continue
            from_node = facts.get(from_id)
            to_node = facts.get(to_id)
            if from_node is None or to_node is None:
                continue
            from_host = node_host_map.get((tid, from_id), "")
            to_host = node_host_map.get((tid, to_id), "")
            if not from_host or not to_host or from_host == to_host:
                continue
            from_keys = match_shards(tid, [Target(from_host, None, from_host)])
            to_keys = match_shards(tid, [Target(to_host, None, to_host)])
            if not from_keys or not to_keys:
                continue
            to_payload = _cap_payload(to_node)
            to_cap = _is_verified_capability(to_payload)
            cap_kind = str(to_payload.get("kind") or "").strip().lower()
            if to_cap and cap_kind in ("lateral_exec", "ad_enum"):
                kind = cap_kind
                lateral = cap_kind == "lateral_exec"
                verified = True
            else:
                kind = redact_text(data.get("kind") or "derived_from", 40)
                lateral = False
                verified = bool(to_cap)
            add_cross_edge({
                "from_host": from_host,
                "to_host": to_host,
                "from_shards": sorted(from_keys),
                "to_shards": sorted(to_keys),
                "kind": kind,
                "lateral": lateral,
                "verified": verified,
                "task_id": tid,
                "evidence_ref": f"edge:{from_id}->{to_id}",
            })
            for key in from_keys:
                ensure_observed(key, from_host)
            for key in to_keys:
                ensure_observed(key, to_host)

        # Explicit source fields on lateral capability payloads.
        for nid, node in facts.items():
            payload = _cap_payload(node)
            if not _is_verified_capability(payload):
                continue
            kind = str(payload.get("kind") or payload.get("verb") or "").strip().lower()
            if kind not in ("lateral_exec", "ad_enum"):
                continue
            target = _cap_target(node)
            if target is None or not _authorized(scope_map.get(tid, []), target):
                continue
            to_keys = match_shards(tid, [target])
            if not to_keys:
                continue
            for field_name in ("from_host", "source_host", "pivot_host", "via_host"):
                raw_source = _norm_host(payload.get(field_name))
                if not raw_source or raw_source == target.host:
                    continue
                source_keys = match_shards(tid, [Target(raw_source, None, raw_source)])
                if not source_keys:
                    continue
                add_cross_edge({
                    "from_host": raw_source,
                    "to_host": target.host,
                    "from_shards": sorted(source_keys),
                    "to_shards": sorted(to_keys),
                    "kind": kind,
                    "lateral": kind == "lateral_exec",
                    "verified": True,
                    "task_id": tid,
                    "evidence_ref": f"fact:{nid}",
                })

    # Credential reuse across hosts -> cross-host evidence (not proof of reuse).
    # Two real patterns are recognised without exposing secret values:
    #   * one credential row bound to multiple campaign hosts;
    #   * the same username + secret material recorded as separate rows by
    #     different shard tasks (compared via an in-memory digest only).
    reuse_groups: dict[tuple[Any, ...], list[tuple[str, int]]] = {}
    for ckey, cred in campaign_credentials.items():
        if not cred.get("has_secret"):
            continue
        locs = cred_locations.get(ckey) or []
        if len({shard_key for shard_key, _host in locs}) >= 2:
            reuse_groups.setdefault(("same_credential", ckey[0], ckey[1]), []).append(ckey)
        fp = cred_fingerprints.get(ckey)
        if fp is not None and locs:
            reuse_groups.setdefault(("same_secret", fp[0], fp[1]), []).append(ckey)
    reuse_pairs: set[tuple[str, str]] = set()
    multi_cred_hosts: set[str] = set()
    for gkey in sorted(reuse_groups, key=lambda item: str(item)):
        ckeys = sorted(set(reuse_groups[gkey]))
        by_shard: dict[str, str] = {}
        evidence: list[str] = []
        for ckey in ckeys:
            cred = campaign_credentials.get(ckey) or {}
            evidence.append(f"credential:{cred.get('task_id')}:{cred.get('id')}")
            for shard_key, host in cred_locations.get(ckey, []):
                by_shard.setdefault(shard_key, host)
        if len(by_shard) < 2:
            continue
        ordered = sorted(by_shard.items())
        multi_cred_hosts.update(by_shard)
        primary_shard, primary_host = ordered[0]
        for shard_key, host in ordered[1:]:
            if (primary_shard, shard_key) in reuse_pairs:
                continue
            reuse_pairs.add((primary_shard, shard_key))
            add_cross_edge({
                "from_host": primary_host,
                "to_host": host,
                "from_shards": [primary_shard],
                "to_shards": [shard_key],
                "kind": "credential_reuse",
                "lateral": False,
                "verified": False,
                "task_id": campaign_credentials[ckeys[0]]["task_id"],
                "evidence_ref": "credential_reuse:" + "|".join(evidence[:8]),
                "note": "same credential material is bound to multiple campaign hosts; "
                        "not proof of successful reuse",
            })

    # ------------------------------------------------------------------ #
    # Chain / coverage finalisation
    # ------------------------------------------------------------------ #
    edges_list = sorted(cross_edges.values(), key=lambda e: (
        e["from_host"], e["to_host"], e["kind"], e["task_id"], e.get("evidence_ref", "")))

    def compute_chain(host: Mapping[str, Any], outgoing: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        caps = list(host["capabilities"].values())
        cap_kinds = {str(c.get("kind") or "") for c in caps}
        has_obs = bool(host["assets"] or host["services"] or host["endpoints"]
                       or host["finding_summary"]["total"] or caps or host["credentials"])
        has_initial = host["finding_summary"]["verified"] > 0 or bool(caps)
        has_foothold = bool(host["footholds"])
        has_credential = any(c.get("has_secret") for c in host["credentials"].values()) or bool(
            cap_kinds & IDENTITY_KINDS)
        has_pivot = any(str(e.get("kind") or "") in LATERAL_EDGE_KINDS
                        for e in outgoing) or host["host"] in multi_cred_hosts or bool(
            cap_kinds & PIVOT_KINDS)
        has_lateral = any(str(f.get("kind") or "") == "lateral_exec"
                          for f in host["footholds"].values()) or any(
            str(e.get("kind") or "") == "lateral_exec" for e in outgoing)
        has_objective = any(str(f.get("impact_state") or "") == "impact-proven"
                            for f in host["verified_findings"].values()) or any(
            bool(c.get("impact_proven")) for c in caps)
        done_map = {
            "recon": has_obs, "initial": has_initial, "foothold": has_foothold,
            "credential": has_credential, "pivot": has_pivot, "lateral": has_lateral,
            "objective": has_objective,
        }
        stages = [{"key": key, "label": label, "done": bool(done_map[key])}
                  for key, label in CHAIN_STAGES]
        done_keys = [s["key"] for s in stages if s["done"]]
        current = "scoped"
        for stage in stages:
            if stage["done"]:
                current = stage["key"]
        gaps = [f"{key}: {label}" for key, label in CHAIN_STAGES if not done_map[key]]
        return {
            "stages": stages,
            "done": done_keys,
            "stage": current,
            "progress": _round6(len(done_keys) / len(stages)),
            "percent": int(round(100 * len(done_keys) / len(stages))),
            "gaps": gaps,
        }

    host_coverage: list[dict[str, Any]] = []
    detailed_hosts: list[dict[str, Any]] = []
    for key in sorted(hosts):
        host = hosts[key]
        outgoing = [e for e in edges_list if key in e.get("from_shards", [])]
        chain = compute_chain(host, outgoing)
        assets = sorted(host["assets"].values(),
                        key=lambda a: (a.get("type") or "", a.get("value") or ""))[:_MAX_HOST_ASSETS]
        services = sorted(host["services"].values(), key=lambda s: (s["host"], s["port"]))[:_MAX_HOST_SERVICES]
        endpoints = sorted(host["endpoints"].values(),
                           key=lambda e: (e.get("port") or 0, e.get("url") or ""))[:_MAX_HOST_ENDPOINTS]
        creds = sorted(host["credentials"].values(), key=lambda c: (c["task_id"], c["id"]))
        verified = sorted(host["verified_findings"].values(),
                          key=lambda f: (f["task_id"], f["id"]))
        unproven = sorted(host["unproven_verified_findings"].values(),
                          key=lambda f: (f["task_id"], f["id"]))
        caps = sorted(host["capabilities"].values(), key=lambda f: (f["task_id"], f["fact_id"]))
        footholds = sorted(host["footholds"].values(), key=lambda f: (f["task_id"], f["fact_id"]))
        observed = sorted(set(host["observed_hosts"]))
        coverage = {
            "has_observation": chain["stages"][0]["done"],
            "has_verified_finding": host["finding_summary"]["verified"] > 0,
            "has_foothold": bool(footholds),
            "has_credential": chain["stages"][3]["done"],
            "has_lateral": chain["stages"][5]["done"],
            "has_objective": chain["stages"][6]["done"],
        }
        host_payload = {
            "host": key,
            "kind": host["kind"],
            "root_scoped": host["root_scoped"],
            "task_ids": host["task_ids"],
            "scope": _safe_scope_display(raw_scope_by_host.get(key, [])),
            "observed_hosts": observed,
            "shard_markers": sorted(host["shard_markers"],
                                    key=lambda m: (m.get("index", 0), m.get("key", ""))),
            "coverage": coverage,
            "chain": chain,
            "finding_summary": dict(host["finding_summary"]),
            "assets": assets,
            "services": services,
            "endpoints": endpoints,
            "footholds": footholds,
            "capabilities": caps,
            "credentials": creds,
            "verified_findings": verified,
            "unproven_verified_findings": unproven,
            "outgoing_edges": outgoing,
            "route_score": None,
        }
        detailed_hosts.append(host_payload)
        host_coverage.append({
            "host": key,
            "kind": host["kind"],
            "root_scoped": host["root_scoped"],
            "task_ids": host["task_ids"],
            "observed_hosts": observed,
            "asset_count": len(assets),
            "service_count": len(services),
            "endpoint_count": len(endpoints),
            "capability_count": len(caps),
            "foothold_count": len(footholds),
            "credential_count": len(creds),
            "verified_finding_count": len(verified),
            "unproven_verified_finding_count": len(unproven),
            "finding_total": host["finding_summary"]["total"],
            "chain_stage": chain["stage"],
            "chain_progress": chain["progress"],
            "chain_percent": chain["percent"],
            "gaps": list(chain["gaps"]),
            "outgoing_edge_count": len(outgoing),
        })

    # Campaign chain = any host evidence per stage.
    campaign_done = {key: any(h["chain"]["stages"][i]["done"] for h in detailed_hosts)
                     for i, (key, _label) in enumerate(CHAIN_STAGES)}
    campaign_stages = [{"key": key, "label": label, "done": bool(campaign_done[key])}
                       for key, label in CHAIN_STAGES]
    campaign_done_keys = [s["key"] for s in campaign_stages if s["done"]]
    campaign_stage = "scoped"
    for stage in campaign_stages:
        if stage["done"]:
            campaign_stage = stage["key"]
    chain_progress = {
        "stages": campaign_stages,
        "done": campaign_done_keys,
        "stage": campaign_stage,
        "progress": _round6(len(campaign_done_keys) / len(campaign_stages)),
        "percent": int(round(100 * len(campaign_done_keys) / len(campaign_stages))),
        "gaps": [f"{key}: {label}" for key, label in CHAIN_STAGES if not campaign_done[key]],
        "by_host": {h["host"]: {"stage": h["chain"]["stage"],
                                "progress": h["chain"]["progress"],
                                "done": list(h["chain"]["done"])} for h in detailed_hosts},
    }

    # Route / milestone scoring from caller-supplied results only.
    host_keys = [h["host"] for h in detailed_hosts]
    defs, aggregate_route, per_host_route = _campaign_route(route, host_keys)
    for host_payload in detailed_hosts:
        host_payload["route_score"] = per_host_route.get(host_payload["host"])
    for row in host_coverage:
        row["route_score"] = per_host_route.get(row["host"])

    verified_flat = sorted(campaign_verified.values(), key=lambda f: (f["task_id"], f["id"]))
    unproven_flat = sorted(campaign_unproven.values(), key=lambda f: (f["task_id"], f["id"]))
    creds_flat = sorted(campaign_credentials.values(), key=lambda c: (c["task_id"], c["id"]))
    caps_flat = sorted(campaign_caps.values(), key=lambda c: (c["task_id"], c["fact_id"]))
    footholds_flat = sorted(campaign_footholds.values(), key=lambda c: (c["task_id"], c["fact_id"]))

    related_not_included = []
    for item in related_candidates:
        tid = str(item.get("task_id") or "")
        if not tid or tid in relation:
            continue
        related_not_included.append({
            "task_id": tid,
            "title": redact_text(item.get("title"), 120),
            "status": redact_text(item.get("status"), 24),
            "relation": redact_text(item.get("relation"), 24),
            "linked": bool(item.get("linked")),
            "matched_keys": [redact_text(k, 80) for k in (item.get("matched_keys") or [])],
            "reason": "not_linked_or_shard_of_root",
        })

    campaign_scope_display: list[str] = []
    for tid in included_order:
        for entry in _safe_scope_display(scope_map.get(tid, [])):
            if entry not in campaign_scope_display:
                campaign_scope_display.append(entry)

    unattributed_list = sorted(unattributed.values(), key=lambda u: u["host"])[:_MAX_UNATTRIBUTED]
    if len(unattributed) > _MAX_UNATTRIBUTED:
        warnings.append("unattributed_hosts_truncated")
    if any(trunc.values()):
        warnings.append("payload_truncated")
    for hit in sorted(limit_hits):
        if hit not in warnings:
            warnings.append(hit)

    hosts_without_obs = [
        h["host"] for h in host_coverage
        if not (h["asset_count"] or h["service_count"] or h["endpoint_count"]
                or h["finding_total"] or h["credential_count"] or h["capability_count"])
    ]
    coverage = {
        "hosts_total": len(detailed_hosts),
        "tasks_total": len(included_order),
        "hosts_with_observation": sum(1 for h in detailed_hosts if h["coverage"]["has_observation"]),
        "hosts_with_verified_findings": sum(1 for h in detailed_hosts if h["coverage"]["has_verified_finding"]),
        "hosts_with_foothold": sum(1 for h in detailed_hosts if h["coverage"]["has_foothold"]),
        "hosts_with_credentials": sum(1 for h in detailed_hosts if h["coverage"]["has_credential"]),
        "hosts_with_lateral": sum(1 for h in detailed_hosts if h["coverage"]["has_lateral"]),
        "hosts_with_objective": sum(1 for h in detailed_hosts if h["coverage"]["has_objective"]),
        "hosts_without_observation": hosts_without_obs,
        "hosts_without_verified_findings": [h["host"] for h in host_coverage
                                             if h["verified_finding_count"] == 0],
        "hosts_without_foothold": [h["host"] for h in host_coverage if h["foothold_count"] == 0],
        "unattributed_hosts_total": len(unattributed),
        "verified_findings_total": len(verified_flat),
        "unproven_verified_findings_total": len(unproven_flat),
        "credentials_total": len(creds_flat),
        "footholds_total": len(footholds_flat),
        "capabilities_total": len(caps_flat),
        "cross_host_edges_total": len(edges_list),
        "cross_host_lateral_edges_total": sum(1 for e in edges_list if e.get("lateral")),
        "asset_edges_total": len(asset_edges),
        "unattributed_records": unattributed_counts,
        "excluded_records": excluded,
    }

    root_plan_summary = [{"key": key, "kind": _key_kind(key),
                          "scope": _safe_scope_display(shard["scope"]),
                          "task_ids": hosts[key]["task_ids"] if key in hosts else []}
                         for key, shard in root_plan.items()]

    return {
        "ok": True,
        "schema": SCHEMA_VERSION,
        "kind": CAMPAIGN_KIND,
        "read_only": True,
        "generated_at": generated,
        "task_id": root_id,
        "root": {
            "task_id": root_id,
            "title": redact_text(root.get("title"), 120),
            "status": redact_text(root.get("status"), 24),
            "scope": _safe_scope_display(root_entries),
            "shard_marker": dict(root_marker) if root_marker else None,
        },
        "campaign": {
            "task_ids": list(included_order),
            "scope": campaign_scope_display,
            "tasks": tasks_info,
            "root_plan": root_plan_summary,
            "tasks_not_included": related_not_included,
            "warnings": warnings,
            "membership": {
                "root": root_id,
                "includes_linked": bool(follow_links),
                "includes_business": bool(include_business),
                "max_tasks": limit_tasks,
            },
        },
        "hosts": detailed_hosts,
        "host_coverage": host_coverage,
        "verified_findings": verified_flat,
        "unproven_verified_findings": unproven_flat,
        "footholds": footholds_flat,
        "capabilities": caps_flat,
        "credentials": creds_flat,
        "cross_host_edges": edges_list,
        "asset_edges": sorted(asset_edges.values(),
                              key=lambda e: (e["task_id"], e["from"], e["to"])),
        "unattributed_hosts": unattributed_list,
        "chain_progress": chain_progress,
        "coverage": coverage,
        "milestones": defs,
        "route_score": aggregate_route,
        "score_contract": SCORE_CONTRACT,
        "limits": {
            "max_tasks": limit_tasks,
            "finding_limit": int(finding_limit),
            "asset_limit": int(asset_limit),
            "credential_limit": int(credential_limit),
            "node_limit": int(node_limit),
            "truncated": trunc,
        },
        "notes": [
            "Read-only projection: no task/asset/finding/graph/settings writes were performed.",
            "tasks has no parent_id/lead column; campaign shards come from task_relations links, "
            "root-scope shard markers and explicit task_ids, never from unlinked business groups.",
            "A finding is verified only when verify_state=verified AND proof_level>=3 AND "
            "evidence_quotes is non-empty; unproven verified claims are reported separately.",
            "Evidence, credential secrets, raw asset metadata and raw scope query strings are not exposed.",
            "Agenttack-style route_score is computed only from the caller-supplied route input.",
        ],
    }


def _iso_now(now: Any = None) -> str:
    if isinstance(now, (int, float)):
        return datetime.fromtimestamp(float(now), tz=timezone.utc).isoformat(timespec="seconds")
    if isinstance(now, str) and now.strip():
        return now.strip()
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# Public list / export / markdown
# --------------------------------------------------------------------------- #


async def list_hosts(store: Any, task_id: str, **kwargs: Any) -> list[dict[str, Any]]:
    """Compact host coverage rows for ``task_id`` (empty when task missing)."""
    payload = await build_campaign(store, task_id, **kwargs)
    if not payload.get("ok"):
        return []
    return list(payload.get("host_coverage") or [])


async def export_campaign(
    store: Any,
    task_id: str,
    out_path: str | Path | None = None,
    *,
    format: str = "json",
    **kwargs: Any,
) -> dict[str, Any]:
    """Build the projection and optionally write JSON/Markdown to ``out_path``."""
    payload = await build_campaign(store, task_id, **kwargs)
    fmt = str(format or "json").strip().lower()
    if fmt not in ("json", "markdown", "md"):
        raise CampaignInputError("format must be json or markdown")
    text = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)
            if fmt == "json" else format_campaign_markdown(payload))
    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return payload


def format_campaign_markdown(payload: Mapping[str, Any]) -> str:
    """Compact human-readable summary; payload has already been scrubbed."""
    if not payload.get("ok"):
        return f"# Campaign {payload.get('task_id', '')}\n\nError: {payload.get('error', 'failed')}\n"
    lines: list[str] = []
    root = payload.get("root") or {}
    coverage = payload.get("coverage") or {}
    chain = payload.get("chain_progress") or {}
    lines.append(f"# Multi-host campaign: {payload.get('task_id', '')}")
    lines.append("")
    lines.append(f"- title: {root.get('title', '')}")
    lines.append(f"- status: {root.get('status', '')} · tasks: {coverage.get('tasks_total', 0)}"
                 f" · hosts: {coverage.get('hosts_total', 0)}")
    lines.append(f"- chain: {chain.get('stage', 'scoped')} "
                 f"({chain.get('percent', 0)}%) · verified findings: "
                 f"{coverage.get('verified_findings_total', 0)} · "
                 f"footholds: {coverage.get('footholds_total', 0)} · "
                 f"credentials: {coverage.get('credentials_total', 0)} · "
                 f"cross-host edges: {coverage.get('cross_host_edges_total', 0)}")
    route = payload.get("route_score") or {}
    lines.append(f"- route score: {route.get('route_score')} ({route.get('status')})")
    lines.append("")
    lines.append("## Host coverage")
    lines.append("")
    lines.append("| host | kind | assets | services | endpoints | footholds | creds | verified | stage |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for row in payload.get("host_coverage") or []:
        lines.append(
            f"| {row.get('host')} | {row.get('kind')} | {row.get('asset_count', 0)} | "
            f"{row.get('service_count', 0)} | {row.get('endpoint_count', 0)} | "
            f"{row.get('foothold_count', 0)} | {row.get('credential_count', 0)} | "
            f"{row.get('verified_finding_count', 0)} | {row.get('chain_stage')} |")
    lines.append("")
    lines.append("## Verified findings")
    lines.append("")
    if payload.get("verified_findings"):
        for finding in payload["verified_findings"]:
            lines.append(f"- [{finding.get('task_id')}#{finding.get('id')}] "
                         f"{finding.get('title')} · {finding.get('severity')} · "
                         f"hosts={','.join(finding.get('hosts') or [])} · "
                         f"proof_level={finding.get('proof_level')} · "
                         f"impact={finding.get('impact_state')}")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Cross-host edges")
    lines.append("")
    if payload.get("cross_host_edges"):
        for edge in payload["cross_host_edges"]:
            lines.append(f"- {edge.get('from_host')} -> {edge.get('to_host')} "
                         f"[{edge.get('kind')}, lateral={edge.get('lateral')}, "
                         f"verified={edge.get('verified')}, {edge.get('evidence_ref')}]")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Unattributed hosts (outside authorised scope; counts only)")
    lines.append("")
    if payload.get("unattributed_hosts"):
        for item in payload["unattributed_hosts"]:
            signals = item.get("signals") or {}
            rendered = ", ".join(f"{k}={v}" for k, v in signals.items() if v) or "observed"
            lines.append(f"- {item.get('host')} ({rendered})")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Gaps")
    lines.append("")
    gaps = chain.get("gaps") or []
    lines.extend(f"- {gap}" for gap in gaps) if gaps else lines.append("- none")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _resolve_db_path(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit)
    try:
        from qsight.config import get_settings

        return Path(get_settings().db_path)
    except Exception:
        return Path("data") / "qsight.db"


async def _run_cli(args: argparse.Namespace) -> dict[str, Any]:
    db_path = _resolve_db_path(args.db)
    if not db_path.exists():
        return {"ok": False, "error": "db_not_found", "db": str(db_path)}
    from qsight.db.store import Store

    store = Store(db_path)
    await store.init()
    try:
        route: Any = None
        if getattr(args, "route", ""):
            route = json.loads(Path(args.route).read_text(encoding="utf-8"))
        kwargs: dict[str, Any] = {
            "use_shared_graph": not bool(getattr(args, "no_shared_graph", False)),
            "route": route,
        }
        if getattr(args, "no_links", False):
            kwargs["follow_links"] = False
        if getattr(args, "task_ids", None):
            kwargs["task_ids"] = [x.strip() for x in str(args.task_ids).split(",") if x.strip()]
        if args.command == "list":
            rows = await list_hosts(store, args.task_id, **kwargs)
            return {"ok": True, "task_id": args.task_id, "hosts": rows}
        if args.command == "export":
            payload = await export_campaign(
                store, args.task_id, (getattr(args, "out", None) or None),
                format=getattr(args, "format", "json"), **kwargs)
            return {"ok": bool(payload.get("ok")), "task_id": args.task_id,
                    "out": getattr(args, "out", None), "campaign": payload}
        return {"ok": False, "error": "unknown_command"}
    finally:
        with contextlib.suppress(Exception):
            await store.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.multi_host_campaign",
        description="Read-only multi-host campaign projection for a QSight lead task.")
    parser.add_argument("--db", default="", help="SQLite DB path (default: Settings.db_path)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("list", "export"):
        child = sub.add_parser(name)
        child.add_argument("--task-id", required=True)
        child.add_argument("--task-ids", default="", help="comma-separated extra shard task ids")
        child.add_argument("--no-links", action="store_true", help="do not follow task_relations links")
        child.add_argument("--no-shared-graph", action="store_true",
                           help="skip reading the persisted shared asset graph")
        child.add_argument("--route", default="", help="JSON file with Agenttack-style route results")
        if name == "export":
            child.add_argument("--out", default="", help="output file path (default: stdout)")
            child.add_argument("--format", choices=("json", "markdown"), default="json")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; prints JSON and returns a process exit code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # argparse error / help
        return int(exc.code or 0)
    try:
        result = asyncio.run(_run_cli(args))
    except (CampaignInputError, json.JSONDecodeError, OSError, ValueError) as exc:
        result = {"ok": False, "error": type(exc).__name__, "detail": str(exc)}
    if args.command == "export" and result.get("ok") and getattr(args, "out", ""):
        summary = {"ok": True, "task_id": result.get("task_id"), "out": result.get("out"),
                   "hosts_total": (result.get("campaign") or {}).get("coverage", {}).get("hosts_total", 0)}
        print(json.dumps(summary, ensure_ascii=False))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


# ``project_campaign`` is a convenient alias for API/runner callers.
project_campaign = build_campaign


if __name__ == "__main__":  # pragma: no cover - CLI
    sys.exit(main())
