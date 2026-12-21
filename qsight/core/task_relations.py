"""Same-business / multi-entry task relations (read-only cross-task sharing).

Tasks whose scopes point at different entries of the same business (for example
``tocc.jt-its.com:8999`` and ``tocc.jt-its.com:9166``) currently cannot see each
other's findings / credentials / approvals.  This module provides a generic,
*strictly scope-authorised* view across such tasks:

* :func:`business_key` -- registrable-domain / IP grouping key of a scope entry;
* :func:`suggest_related_tasks` -- other tasks of the same business or linked via
  :func:`link_task_relation`;
* :func:`shared_findings` / :func:`shared_credentials` / :func:`shared_approvals`
  -- items from *related* tasks whose target lies inside the *current* task's
  effective scope (``tasks.scope`` + ``task_scope`` rows);
* :func:`link_task_relation` -- persist an explicit relation through ``settings``;
* :func:`render_planner_note` -- compact Markdown block for the planner prompt.

Security invariant: no record targeting something outside the current task's
authorised scope is ever returned.  A record is shared only when *every* target
found in the part that would be returned is allowed by the current task's
scope.  Records whose target cannot be determined are only shared when the
source task's whole effective scope is covered by the current task's scope.
``extra_targets`` (for example an IP that belongs to the same business) only
broadens *grouping* -- it never widens authorisation.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import re
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

#: Settings key holding explicit task links (a JSON list persisted via
#: ``Store.get_setting`` / ``Store.set_setting``).
RELATIONS_SETTING_KEY = "task_relations.links"

_MAX_NOTE = 500
_MAX_EVIDENCE = 1200
_DEFAULT_PER_TASK = 60

# Common two-label public suffixes.  Not a full PSL (offline, dependency-free),
# good enough for the registrable-domain grouping this module needs.
_SECOND_LEVEL_SUFFIXES = frozenset({
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "com.hk", "edu.hk", "gov.hk", "org.hk", "net.hk",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ac.kr", "go.kr",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.sg", "com.my", "com.ph", "com.vn", "co.id", "co.th", "co.in", "net.in",
    "com.br", "com.mx", "com.ar", "com.tr", "com.ru", "com.ua", "com.pl",
    "co.za", "com.pk", "com.eg", "com.sa", "com.ng", "co.nz", "co.ke",
})

_URL_SCHEMES = ("http", "https", "ws", "wss")
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443}

_URL_START_RE = re.compile(r"(?i)(?:https?|wss?)://")
_URL_STOP_RE = re.compile(r"[\s<>\"'`\\，。；、）】]+")
_HOSTPORT_RE = re.compile(
    r"(?i)(?<![a-z0-9_.@-])"
    r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
    r"|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)"
)


# --------------------------------------------------------------------------- #
# Scope entries -> rules
# --------------------------------------------------------------------------- #


def _normalise_host(host: Any) -> str:
    h = str(host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _ip_address(value: Any) -> Any:
    try:
        return ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return None


@dataclass(frozen=True)
class _Rule:
    kind: str                    # "host" | "wildcard" | "cidr"
    host: str = ""               # lower-case host; wildcard suffix without "*."
    port: int | None = None      # None = any port
    network: Any = None          # ip_network for CIDR rules


def _host_rule(host: str, port: int | None) -> _Rule:
    host = _normalise_host(host)
    ip = _ip_address(host)
    if ip is not None:
        return _Rule(kind="host", host=str(ip), port=port)
    if host.startswith("*."):
        return _Rule(kind="wildcard", host=host[2:], port=port)
    return _Rule(kind="host", host=host, port=port)


def _parse_scope_entry(raw: Any) -> _Rule | None:
    """Parse one task-scope entry the same way the egress policy does.

    Accepts ``scheme://host[:port][/path]``, ``host[:port]``, CIDRs and
    ``*.example.com`` wildcards.  Malformed entries are ignored (fail closed
    for that entry; they never authorise anything).
    """
    text = str(raw or "").strip()
    if not text or text.startswith("#"):
        return None
    if "://" in text:
        try:
            parts = urlsplit(text)
            host = _normalise_host(parts.hostname)
            port = parts.port
        except ValueError:
            return None
        scheme = (parts.scheme or "").lower()
        if not host or scheme not in _URL_SCHEMES:
            return None
        if port is None:
            port = _DEFAULT_PORT[scheme]
        return _host_rule(host, port)
    # Bare CIDR (IPv4 / IPv6); a bare address without "/" is an exact host rule.
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None
        return _Rule(kind="cidr", network=network, port=None)
    # host[:port] without a scheme.
    hostport = text.strip()
    if not hostport:
        return None
    ip = _ip_address(hostport)
    if ip is not None:
        return _host_rule(str(ip), None)
    try:
        parts = urlsplit("//" + hostport)
        host = _normalise_host(parts.hostname)
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    return _host_rule(host, port)


class _Scope:
    """Fail-closed matcher over effective scope entries."""

    def __init__(self, entries: Iterable[Any] = ()) -> None:
        self.rules: list[_Rule] = []
        for raw in entries or ():
            try:
                rule = _parse_scope_entry(raw)
            except Exception:
                rule = None
            if rule is not None:
                self.rules.append(rule)

    def allows(self, host: str, port: int | None = None) -> bool:
        host = _normalise_host(host)
        if not host:
            return False
        ip = _ip_address(host)
        for rule in self.rules:
            if rule.port is not None and port is not None and rule.port != port:
                continue
            if rule.kind == "cidr":
                if ip is not None and ip.version == rule.network.version and ip in rule.network:
                    return True
            elif rule.kind == "wildcard":
                if ip is None and host != rule.host and host.endswith("." + rule.host):
                    return True
            elif rule.kind == "host":
                if rule.host == host:
                    return True
                if ip is not None:
                    rule_ip = _ip_address(rule.host)
                    if rule_ip is not None and rule_ip == ip:
                        return True
        return False

    def allows_url(self, url: Any) -> bool:
        try:
            parts = urlsplit(str(url or "").strip())
            host = _normalise_host(parts.hostname)
            scheme = (parts.scheme or "").lower()
            port = parts.port
        except ValueError:
            return False
        if not host or scheme not in _URL_SCHEMES:
            return False
        if port is None:
            port = _DEFAULT_PORT[scheme]
        return self.allows(host, port)


def _rule_allows_any_port(rule: _Rule, host: str, ip: Any) -> bool:
    if rule.port is not None:
        return False
    if rule.kind == "cidr":
        return ip is not None and ip.version == rule.network.version and ip in rule.network
    if rule.kind == "wildcard":
        return ip is None and host != rule.host and host.endswith("." + rule.host)
    if rule.host == host:
        return True
    if ip is not None:
        rule_ip = _ip_address(rule.host)
        if rule_ip is not None and rule_ip == ip:
            return True
    return False


def _scope_covers(receiver: _Scope, source: _Scope) -> bool:
    """True only when every target allowed by ``source`` is allowed by ``receiver``."""
    if not source.rules:
        return False
    for rule in source.rules:
        if rule.kind == "cidr":
            ok = any(
                r.kind == "cidr" and r.port is None
                and r.network.version == rule.network.version
                and rule.network.subnet_of(r.network)
                for r in receiver.rules
            )
            if not ok:
                return False
        elif rule.kind == "wildcard":
            ok = False
            for r in receiver.rules:
                if r.kind != "wildcard":
                    continue
                if rule.port is None and r.port is not None:
                    continue
                if rule.port is not None and r.port is not None and r.port != rule.port:
                    continue
                if rule.host == r.host or rule.host.endswith("." + r.host):
                    ok = True
                    break
            if not ok:
                return False
        else:  # exact host rule
            if rule.port is None:
                ok = any(_rule_allows_any_port(r, rule.host, _ip_address(rule.host))
                         for r in receiver.rules)
            else:
                ok = receiver.allows(rule.host, rule.port)
            if not ok:
                return False
    return True


def scope_allows(scope: Iterable[Any], target: Any, port: int | None = None) -> bool:
    """Public helper: does ``scope`` authorise ``target`` (URL or host)?

    When ``target`` is a bare host and ``port`` is omitted the host part is
    checked without restricting the port; pass ``port`` to enforce it.
    """
    matcher = _Scope(scope)
    text = str(target or "").strip()
    if "://" in text:
        return matcher.allows_url(text)
    if port is not None:
        return matcher.allows(text, int(port))
    rule = _parse_scope_entry(text)
    if rule is not None and rule.kind != "cidr":
        return matcher.allows(rule.host, rule.port)
    return matcher.allows(text)


# --------------------------------------------------------------------------- #
# Business grouping
# --------------------------------------------------------------------------- #


def business_key(entry: Any) -> str:
    """Registrable-domain / IP grouping key for one scope entry.

    ``https://tocc.jt-its.com:8999/`` and ``tocc.jt-its.com:9166`` both yield
    ``jt-its.com``; ``http://36.154.189.9:8765/`` yields ``36.154.189.9``.
    CIDRs do not map to a single business and yield ``""``.
    """
    rule = _parse_scope_entry(entry)
    if rule is None or rule.kind == "cidr":
        return ""
    host = rule.host
    ip = _ip_address(host)
    if ip is not None:
        return str(ip)
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _SECOND_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _as_entries(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        with contextlib.suppress(Exception):
            raw = json.loads(text)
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


def _effective_entries(task: Mapping[str, Any] | None, extra_rows: Any = ()) -> list[str]:
    entries = _as_entries((task or {}).get("scope"))
    for value in _as_entries(extra_rows):
        if value not in entries:
            entries.append(value)
    return entries


def base_keys(entries: Iterable[Any]) -> list[str]:
    """Grouping keys for a list of scope entries (order preserved, unique)."""
    out: list[str] = []
    for raw in _as_entries(list(entries or ())):
        key = business_key(raw)
        if key and key not in out:
            out.append(key)
    return out


def task_business_keys(task: Any, extra_entries: Iterable[Any] = ()) -> list[str]:
    """Grouping keys of a task dict (or raw scope list) plus optional extra rows."""
    if isinstance(task, Mapping):
        entries = _effective_entries(task, list(extra_entries or ()))
    else:
        entries = _as_entries(task) + _as_entries(list(extra_entries or ()))
    return base_keys(entries)


# --------------------------------------------------------------------------- #
# Target extraction
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _Target:
    host: str
    port: int | None
    raw: str


def _clean_url_token(token: str) -> str:
    return token.rstrip(".,;:!?)]}>\"'")


def extract_targets(text: Any) -> list[_Target]:
    """Extract URL / ``host:port`` targets mentioned in a text blob."""
    blob = str(text or "")
    out: list[_Target] = []
    seen: set[tuple[str, int | None]] = set()

    def add(host: str, port: int | None, raw: str) -> None:
        host = _normalise_host(host)
        if not host:
            return
        if re.fullmatch(r"[\d.]+", host) and _ip_address(host) is None:
            return
        key = (host, port)
        if key in seen:
            return
        seen.add(key)
        out.append(_Target(host=host, port=port, raw=raw))

    # Every scheme occurrence (including URLs nested inside a query string).
    for match in _URL_START_RE.finditer(blob):
        tail = _URL_STOP_RE.split(_clean_url_token(blob[match.start():]), 1)[0]
        raw = _clean_url_token(tail)
        try:
            parts = urlsplit(raw)
            host = _normalise_host(parts.hostname)
            scheme = (parts.scheme or "").lower()
            port = parts.port
        except ValueError:
            continue
        if not host or scheme not in _URL_SCHEMES:
            continue
        if port is None:
            port = _DEFAULT_PORT[scheme]
        add(host, port, raw)

    for match in _HOSTPORT_RE.finditer(blob):
        host = _normalise_host(match.group(1))
        try:
            port = int(match.group(2))
        except (TypeError, ValueError):
            continue
        if not 0 < port <= 65535:
            continue
        add(host, port, match.group(0))
    return out


def _endpoint_targets(value: Any) -> list[_Target]:
    """Targets for a credential ``endpoint``/``portal`` value (URL or bare host)."""
    text = str(value or "").strip()
    if not text or text.startswith("/"):
        return []
    if "://" in text:
        return extract_targets(text)
    rule = _parse_scope_entry(text.split("/", 1)[0] if "/" in text else text)
    if rule is None or rule.kind == "cidr":
        return []
    if rule.kind == "wildcard":
        return []
    return [_Target(host=rule.host, port=rule.port, raw=text)]


def _authorised(receiver: _Scope, source: _Scope, targets: Sequence[_Target]) -> bool:
    """All targets must be inside the receiver's scope; otherwise fall back to coverage."""
    if targets:
        return all(receiver.allows(target.host, target.port) for target in targets)
    return _scope_covers(receiver, source)


# --------------------------------------------------------------------------- #
# Settings-backed links
# --------------------------------------------------------------------------- #

_LOCKS: "weakref.WeakKeyDictionary[Any, asyncio.Lock]" = weakref.WeakKeyDictionary()


def _lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[loop] = lock
    return lock


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm_link(item: Any) -> dict[str, str] | None:
    if not isinstance(item, Mapping):
        return None
    a = str(item.get("task_id") or item.get("a") or "").strip()
    b = str(item.get("related_task_id") or item.get("b") or "").strip()
    if not a or not b or a == b:
        return None
    if a > b:
        a, b = b, a
    created = str(item.get("created_at") or "")
    return {
        "task_id": a,
        "related_task_id": b,
        "note": str(item.get("note") or "")[:500],
        "created_at": created,
        "updated_at": str(item.get("updated_at") or created),
    }


async def _load_links(store: Any) -> list[dict[str, str]]:
    getter = getattr(store, "get_setting", None)
    if not callable(getter):
        return []
    try:
        raw = await getter(RELATIONS_SETTING_KEY, [])
    except Exception:
        return []
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        try:
            raw = json.loads(text)
        except Exception:
            return []
    if isinstance(raw, Mapping):
        raw = raw.get("links") if "links" in raw else [raw]
    out: list[dict[str, str]] = []
    for item in raw or []:
        link = _norm_link(item)
        if link is not None and link not in out:
            out.append(link)
    return out


async def _save_links(store: Any, links: list[dict[str, str]]) -> None:
    setter = getattr(store, "set_setting", None)
    if not callable(setter):
        raise RuntimeError("store has no settings persistence")
    await setter(RELATIONS_SETTING_KEY, links)


async def link_task_relation(store: Any, task_id: str, related_task_id: str, *,
                             note: str = "") -> dict[str, Any]:
    """Persist an explicit (symmetric) link between two existing tasks.

    Returns ``{"ok": True, "created": bool, "link": {...}}`` or
    ``{"ok": False, "error": "missing_task_id" | "self_link" | "task_not_found"}``.
    A link only affects *grouping*; sharing is still scope-authorised per record.
    """
    a = str(task_id or "").strip()
    b = str(related_task_id or "").strip()
    if not a or not b:
        return {"ok": False, "error": "missing_task_id"}
    if a == b:
        return {"ok": False, "error": "self_link"}
    for tid in (a, b):
        if await _get_task(store, tid) is None:
            return {"ok": False, "error": "task_not_found", "task_id": tid}
    clean_note = str(note or "").strip()[:_MAX_NOTE]
    async with _lock():
        links = await _load_links(store)
        stamp = _now()
        record = _norm_link({"task_id": a, "related_task_id": b, "note": clean_note,
                             "created_at": stamp, "updated_at": stamp})
        assert record is not None
        for index, old in enumerate(links):
            if old["task_id"] == record["task_id"] and old["related_task_id"] == record["related_task_id"]:
                if clean_note:
                    record["created_at"] = old.get("created_at") or stamp
                    links[index] = record
                    await _save_links(store, links)
                    return {"ok": True, "created": False, "link": record}
                return {"ok": True, "created": False, "link": old}
        links.append(record)
        await _save_links(store, links)
        return {"ok": True, "created": True, "link": record}


async def unlink_task_relation(store: Any, task_id: str, related_task_id: str) -> dict[str, Any]:
    """Remove one explicit link (symmetric pair).  Safe when it does not exist."""
    a = str(task_id or "").strip()
    b = str(related_task_id or "").strip()
    if not a or not b or a == b:
        return {"ok": False, "error": "invalid_pair", "removed": 0}
    async with _lock():
        links = await _load_links(store)
        kept = [link for link in links
                if {link["task_id"], link["related_task_id"]} != {a, b}]
        removed = len(links) - len(kept)
        if removed:
            await _save_links(store, kept)
        return {"ok": True, "removed": removed}


async def list_task_relations(store: Any, task_id: str) -> list[dict[str, str]]:
    """Explicit links involving ``task_id`` (normalised records)."""
    tid = str(task_id or "").strip()
    if not tid:
        return []
    return [link for link in await _load_links(store)
            if tid in (link["task_id"], link["related_task_id"])]


# --------------------------------------------------------------------------- #
# Task loading / relation view
# --------------------------------------------------------------------------- #


async def _get_task(store: Any, task_id: str) -> dict[str, Any] | None:
    if not task_id:
        return None
    getter = getattr(store, "get_task", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            task = await getter(task_id)
            if isinstance(task, Mapping):
                return dict(task)
    fetchone = getattr(store, "_fetchone", None)
    if callable(fetchone):
        with contextlib.suppress(Exception):
            row = await fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
            if row is not None:
                return dict(row)
    return None


async def _all_tasks(store: Any) -> list[dict[str, Any]]:
    lister = getattr(store, "list_tasks", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(limit=500)
            if rows is not None:
                return [dict(row) for row in rows]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall("SELECT * FROM tasks ORDER BY created_at DESC LIMIT 500", ())
            return [dict(row) for row in rows or []]
    return []


async def _task_scope_map(store: Any, tasks: Sequence[Mapping[str, Any]]) -> dict[str, list[Any]]:
    """Manual ``task_scope`` rows for all tasks (one query when possible)."""
    out: dict[str, list[Any]] = {}
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        try:
            rows = await fetchall("SELECT task_id,value FROM task_scope", ())
        except Exception:
            rows = None
        if rows is not None:
            for row in rows:
                data = dict(row)
                out.setdefault(str(data.get("task_id") or ""), []).append(data.get("value"))
            return out
    lister = getattr(store, "list_task_scope", None)
    if callable(lister):
        for task in tasks:
            tid = str(task.get("id") or "")
            if not tid:
                continue
            with contextlib.suppress(Exception):
                rows = await lister(tid)
                if rows:
                    out[tid] = [dict(row).get("value") if isinstance(row, Mapping) else row
                                for row in rows]
    return out


async def _relation_view(store: Any, task_id: str, *, extra_targets: Sequence[Any] = (),
                         include_linked: bool = True) -> tuple[list[str], list[dict[str, Any]]] | None:
    """Return ``(my_effective_entries, related_task_descriptors)`` or ``None``."""
    tid = str(task_id or "").strip()
    if not tid:
        return None
    task = await _get_task(store, tid)
    if task is None:
        return None
    tasks = await _all_tasks(store)
    if not any(str(item.get("id") or "") == tid for item in tasks):
        tasks.append(task)
    scope_map = await _task_scope_map(store, tasks)
    my_entries = _effective_entries(task, scope_map.get(tid, ()))
    my_keys = set(base_keys(my_entries))
    if isinstance(extra_targets, str):
        extra_targets = [extra_targets]
    for raw in extra_targets or ():
        key = business_key(raw)
        if key:
            my_keys.add(key)
    links = await _load_links(store) if include_linked else []
    linked_notes: dict[str, str] = {}
    for link in links:
        if link["task_id"] == tid:
            linked_notes[link["related_task_id"]] = link.get("note") or ""
        elif link["related_task_id"] == tid:
            linked_notes[link["task_id"]] = link.get("note") or ""
    related: list[dict[str, Any]] = []
    for other in tasks:
        oid = str(other.get("id") or "")
        if not oid or oid == tid:
            continue
        entries = _effective_entries(other, scope_map.get(oid, ()))
        other_keys = set(base_keys(entries))
        matched = sorted(my_keys & other_keys)
        is_linked = oid in linked_notes
        if not matched and not is_linked:
            continue
        related.append({
            "id": oid,
            "task": other,
            "entries": entries,
            "matched_keys": matched,
            "linked": is_linked,
            "link_note": linked_notes.get(oid, ""),
        })
    related.sort(key=lambda item: (-len(item["matched_keys"]), not item["linked"], item["id"]))
    return my_entries, related


async def suggest_related_tasks(store: Any, task_id: str, *, limit: int = 10,
                                extra_targets: Sequence[Any] = (),
                                include_linked: bool = True) -> list[dict[str, Any]]:
    """Other tasks of the same business (or explicitly linked to this task).

    Each suggestion::

        {"task_id", "title", "status", "matched_keys": [...],
         "linked": bool, "link_note": str, "relation": "business" | "linked" | "business+linked"}

    ``extra_targets`` accepts host / ``host:port`` / URL / IP hints that belong
    to the same business (e.g. an IP that was supplied for a domain task).  It
    only affects grouping, never what :func:`shared_*` may return.
    """
    view = await _relation_view(store, task_id, extra_targets=extra_targets,
                                include_linked=include_linked)
    if view is None:
        return []
    _my_entries, related = view
    out: list[dict[str, Any]] = []
    for item in related:
        other = item["task"]
        if item["linked"] and item["matched_keys"]:
            relation = "business+linked"
        elif item["linked"]:
            relation = "linked"
        else:
            relation = "business"
        out.append({
            "task_id": item["id"],
            "title": str(other.get("title") or "")[:120],
            "status": str(other.get("status") or ""),
            "matched_keys": list(item["matched_keys"]),
            "linked": bool(item["linked"]),
            "link_note": str(item.get("link_note") or "")[:200],
            "relation": relation,
        })
    return out[:max(1, int(limit))]


# --------------------------------------------------------------------------- #
# Shared records (scope-authorised)
# --------------------------------------------------------------------------- #


def _excerpt(text: Any, limit: int = _MAX_EVIDENCE) -> str:
    value = str(text or "").strip()
    if len(value) <= limit:
        return value
    return value[:limit].rstrip() + "…"


def _jsonish(value: Any) -> Any:
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            return json.loads(value)
    return value


def _text_of(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return str(value)


async def _findings_for_task(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    lister = getattr(store, "list_findings", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(task_id, limit=limit)
            if rows is not None:
                return [dict(row) for row in rows
                        if str(row.get("task_id") or task_id) == task_id]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall(
                "SELECT * FROM findings WHERE task_id=? AND COALESCE(status,'') <> 'merged'"
                " ORDER BY id DESC LIMIT ?", (task_id, limit))
            return [dict(row) for row in rows or []]
    return []


async def _credentials_for_task(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    lister = getattr(store, "list_credentials", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(task_id, limit=limit)
            if rows is not None:
                return [dict(row) for row in rows]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall(
                "SELECT id,label,username,password,token,cookie,endpoint,headers,protocol,"
                "created_at,token_expires_at,token_issued_at,portal,user_id,roles,meta"
                " FROM credentials WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit))
            return [dict(row) for row in rows or []]
    return []


async def _approvals_for_task(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    lister = getattr(store, "list_approvals", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(task_id=task_id, limit=limit)
            if rows is not None:
                return [dict(row) for row in rows
                        if str(row.get("task_id") or task_id) == task_id]
            rows = await lister(task_id=task_id, status="allow", limit=limit)
            if rows is not None:
                return [dict(row) for row in rows
                        if str(row.get("task_id") or task_id) == task_id]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall(
                "SELECT * FROM approvals WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit))
            return [dict(row) for row in rows or []]
    return []


def _approval_text(row: Mapping[str, Any]) -> str:
    parts = []
    for key in ("tool", "command", "reason", "payload", "decision"):
        if key in row:
            parts.append(_text_of(row.get(key)))
    return "\n".join(parts)


async def shared_findings(store: Any, task_id: str, *, limit: int = 20,
                          extra_targets: Sequence[Any] = (), include_linked: bool = True,
                          evidence_chars: int = _MAX_EVIDENCE) -> list[dict[str, Any]]:
    """Findings from related tasks that lie inside this task's authorised scope."""
    cap = max(1, int(limit))
    view = await _relation_view(store, task_id, extra_targets=extra_targets,
                                include_linked=include_linked)
    if view is None:
        return []
    my_entries, related = view
    if not related:
        return []
    receiver = _Scope(my_entries)
    out: list[dict[str, Any]] = []
    for item in related:
        source = _Scope(item["entries"])
        rows = await _findings_for_task(store, item["id"], max(_DEFAULT_PER_TASK, cap))
        for row in rows:
            title = str(row.get("title") or "")
            evidence = str(row.get("evidence") or "")
            repro = str(row.get("repro") or "")
            blob = "\n".join((title, evidence, repro))
            targets = extract_targets(blob)
            if not _authorised(receiver, source, targets):
                continue
            out.append({
                "id": int(row.get("id") or 0),
                "task_id": item["id"],
                "source_task_id": item["id"],
                "title": title,
                "severity": str(row.get("severity") or ""),
                "status": str(row.get("status") or ""),
                "verify_state": str(row.get("verify_state") or ""),
                "impact_state": str(row.get("impact_state") or ""),
                "proof_level": int(row.get("proof_level") or 0),
                "created_at": str(row.get("created_at") or ""),
                "targets": [target.raw for target in targets],
                "evidence": _excerpt(evidence, max(80, int(evidence_chars))),
                "repro": _excerpt(repro, max(80, int(evidence_chars))),
                "_sort": (str(row.get("created_at") or ""), int(row.get("id") or 0)),
            })
    out.sort(key=lambda entry: entry["_sort"], reverse=True)
    for entry in out:
        entry.pop("_sort", None)
    return out[:cap]


async def shared_credentials(store: Any, task_id: str, *, limit: int = 20,
                             extra_targets: Sequence[Any] = (),
                             include_linked: bool = True) -> list[dict[str, Any]]:
    """Credentials from related tasks bound to targets this task is authorised for."""
    cap = max(1, int(limit))
    view = await _relation_view(store, task_id, extra_targets=extra_targets,
                                include_linked=include_linked)
    if view is None:
        return []
    my_entries, related = view
    if not related:
        return []
    receiver = _Scope(my_entries)
    out: list[dict[str, Any]] = []
    for item in related:
        source = _Scope(item["entries"])
        rows = await _credentials_for_task(store, item["id"], max(_DEFAULT_PER_TASK, cap))
        for row in rows:
            blob = _text_of({key: value for key, value in row.items() if key != "task_id"})
            targets = extract_targets(blob)
            for key in ("endpoint", "portal"):
                targets.extend(_endpoint_targets(row.get(key)))
            meta = _jsonish(row.get("meta"))
            if isinstance(meta, Mapping):
                targets.extend(_endpoint_targets(meta.get("portal")))
            # Deduplicate by (host, port).
            unique: list[_Target] = []
            seen: set[tuple[str, int | None]] = set()
            for target in targets:
                if (target.host, target.port) not in seen:
                    seen.add((target.host, target.port))
                    unique.append(target)
            if not _authorised(receiver, source, unique):
                continue
            record = dict(row)
            record["task_id"] = item["id"]
            record["source_task_id"] = item["id"]
            out.append(record)
    return out[:cap]


async def shared_approvals(store: Any, task_id: str, *, limit: int = 20,
                           extra_targets: Sequence[Any] = (), include_linked: bool = True,
                           statuses: Sequence[str] | str = ("allow",)) -> list[dict[str, Any]]:
    """Human/auto-approved approvals from related tasks whose target is in scope.

    Only ``allow``-ed approvals are shared by default; they are informational and
    never widen the current task's scope.  Pending / denied rows are not shared.
    """
    cap = max(1, int(limit))
    wanted = {statuses} if isinstance(statuses, str) else {str(item) for item in statuses}
    view = await _relation_view(store, task_id, extra_targets=extra_targets,
                                include_linked=include_linked)
    if view is None:
        return []
    my_entries, related = view
    if not related:
        return []
    receiver = _Scope(my_entries)
    out: list[dict[str, Any]] = []
    for item in related:
        source = _Scope(item["entries"])
        rows = await _approvals_for_task(store, item["id"], max(_DEFAULT_PER_TASK, cap))
        for row in rows:
            if str(row.get("status") or "") not in wanted:
                continue
            targets = extract_targets(_approval_text(row))
            if not _authorised(receiver, source, targets):
                continue
            record = dict(row)
            record["payload"] = _jsonish(record.get("payload"))
            record["decision"] = _jsonish(record.get("decision"))
            record["task_id"] = item["id"]
            record["source_task_id"] = item["id"]
            out.append(record)
    out.sort(key=lambda entry: int(entry.get("id") or 0), reverse=True)
    return out[:cap]


# --------------------------------------------------------------------------- #
# Planner note
# --------------------------------------------------------------------------- #


def _one_line(value: Any, limit: int = 80) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _safe_text(scope: _Scope, value: Any, limit: int = 80) -> str:
    """Shorten text; drop it if it mentions a target outside the task's scope."""
    text = _one_line(value, limit)
    if not text:
        return ""
    if any(not scope.allows(target.host, target.port) for target in extract_targets(text)):
        return ""
    return text


async def render_planner_note(store: Any, task_id: str, *, limit: int = 5,
                              extra_targets: Sequence[Any] = (),
                              include_linked: bool = True) -> str:
    """Render a compact Markdown block of authorised cross-task leads for the planner."""
    view = await _relation_view(store, task_id, extra_targets=extra_targets,
                                include_linked=include_linked)
    if view is None:
        return ""
    my_entries, related = view
    if not related:
        return ""
    receiver = _Scope(my_entries)
    findings = await shared_findings(store, task_id, limit=limit, extra_targets=extra_targets,
                                     include_linked=include_linked)
    credentials = await shared_credentials(store, task_id, limit=limit,
                                           extra_targets=extra_targets, include_linked=include_linked)
    approvals = await shared_approvals(store, task_id, limit=limit, extra_targets=extra_targets,
                                       include_linked=include_linked)
    lines: list[str] = ["## 同业务多入口协同（只读线索，仍需按本任务 scope 校验）"]
    for item in related[:limit]:
        keys = "、".join(item["matched_keys"]) or "已链接"
        flags = []
        if item["matched_keys"]:
            flags.append(f"同业务 {keys}")
        if item["linked"]:
            flags.append("已关联")
        lines.append(f"- 关联任务 `{item['id']}`（{_one_line(item['task'].get('status') or '未知', 20)}；"
                     + "；".join(flags) + "）")
    if not (findings or credentials or approvals):
        lines.append("- 暂无落在本任务授权范围内的可复用条目；其它入口可能未授权，需单独申请 scope/审批。")
    if findings:
        lines.append(f"- 可复用发现 {len(findings)} 条（均落在本任务授权 scope 内）：")
        for finding in findings[:limit]:
            title = _safe_text(receiver, finding.get("title"), 70) or "（标题含范围外目标，已省略）"
            lines.append(f"  - `#{finding['id']}` [{_one_line(finding.get('severity') or '?', 12)}] "
                         f"{title}（来自 `{finding['source_task_id']}`）")
    if credentials:
        lines.append(f"- 可复用凭据 {len(credentials)} 条（只对 scope 内目标有效，禁止发往范围外）：")
        for credential in credentials[:limit]:
            label = _safe_text(receiver, credential.get("label"), 40)
            endpoint = _safe_text(receiver, credential.get("endpoint"), 70)
            username = _one_line(credential.get("username"), 30)
            lines.append(f"  - `#{credential.get('id')}` {label} user={username} "
                         f"endpoint={endpoint or '（未登记）'}（来自 `{credential['source_task_id']}`；"
                         "调用时用本任务的工具读取凭据，不要在正文里回显口令/Token）")
    if approvals:
        lines.append(f"- 已批准审批 {len(approvals)} 条（仅说明该目标曾在关联任务获批，不扩大本任务 scope）：")
        for approval in approvals[:limit]:
            tool = _one_line(approval.get("tool"), 24)
            command = _safe_text(receiver, approval.get("command") or approval.get("reason"), 80)
            lines.append(f"  - `#{approval.get('id')}` `{tool}` {command}（来自 `{approval['source_task_id']}`）")
    lines.append("- 使用规则：只复用目标已在本任务 scope 内的线索；范围外入口需单独授权/审批，"
                 "不得越界访问或把凭据发往范围外。")
    return "\n\n" + "\n".join(lines)


# Convenience aliases (planner context / note naming in callers).
render_planner_context = render_planner_note


__all__ = [
    "RELATIONS_SETTING_KEY",
    "business_key",
    "base_keys",
    "task_business_keys",
    "scope_allows",
    "extract_targets",
    "link_task_relation",
    "unlink_task_relation",
    "list_task_relations",
    "suggest_related_tasks",
    "shared_findings",
    "shared_credentials",
    "shared_approvals",
    "render_planner_note",
    "render_planner_context",
]
