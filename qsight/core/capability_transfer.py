"""Cross-task capability transfer pattern library.

This module deliberately stores *patterns*, not answers.  A pattern is a
sanitized, target-independent description of a capability that was actually
observed in a previous task::

    holder --verb--> object, given preconditions
    applicability signals, confidence, expiry, allowed scope

Only capabilities from the capability ledger that are ``held`` + ``verified``
and carry observed evidence can be registered.  A registered pattern is never
proof that the same capability exists in another task: instantiating it always
produces an ``unverified``/``open`` hypothesis.

Storage
-------
Patterns live in the global ``settings`` key ``capability_transfer.patterns``
(a JSON-serialisable list).  Search is pure; expiry is checked on read and
``expire_patterns`` persists the status transition.

Scope
-----
An empty pattern scope means "generic pattern", reusable inside any authorised
current task scope.  A non-empty pattern scope is a list of target bindings
(hosts, wildcard domains, IPs or CIDRs) and only matches when it intersects the
current task's scope.  Scope matching never grants authorisation: callers must
still enforce the current task's scope for any action.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from typing import Any
from urllib.parse import urlsplit

#: One global list in the ``settings`` table.  The value is stored as a list so
#: simple settings stores (and fake stores in tests) round-trip it unchanged.
SETTING_KEY = "capability_transfer.patterns"
SCHEMA_VERSION = 1
DEFAULT_TTL_S = 7 * 24 * 3600
MAX_PATTERNS = 200
MAX_PRECONDITIONS = 12
MAX_SIGNALS = 12

_REDACTED = "[redacted]"
_FLAG_KINDS = (
    "flag", "ctf", "htb", "thm", "picoctf", "nssctf", "dasctf", "bugku",
    "actf", "suctf", "nctf", "iscc", "hgame", "moectf", "qsnctf",
)
_FLAG_BRACED_KNOWN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(?:" + "|".join(_FLAG_KINDS) + r")[A-Za-z0-9_-]{0,24}"
    r"[{｛][^{}｛｝\r\n]{1,240}[}｝]"
)
_FLAG_BRACED_UPPER_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]{1,20}[{｛][^{}｛｝\r\n]{3,240}[}｝]"
)
_FLAG_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:flag|answer)(?![A-Za-z0-9_])\s*[:=]\s*[^\s,;\"']+"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.S,
)
_URL_CREDS_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^@\s/]+)@"
)
_SECRET_KEY = (
    r"(?:x[-_]api[-_]key|x[-_]auth[-_]token|"
    r"proxy[-_]?authorization|authorization|"
    r"set[-_]?cookie|cookie|"
    r"client[-_]?secret|app[-_]?secret|secret[-_]?key|private[-_]?key|"
    r"api[-_]?key|apikey|access[-_]?key|"
    r"refresh[-_]?token|access[-_]?token|auth[-_]?token|id[-_]?token|"
    r"csrf[-_]?token|xsrf[-_]?token|security[-_]?token|"
    r"phpsessid|jsessionid|asp\.net[-_]?sessionid|connect\.sid|"
    r"session[-_]?(?:id|token|key)?|sess(?:ion)?[-_]?id|"
    r"password|passwd|pwd|passcode|passphrase|"
    r"credentials?|secret|token|flag|signature|sig|auth)"
)
_KV_SECRET_RE = re.compile(
    rf"""(?ix)
    (?P<keyquote>["']?)
    (?P<key>(?<![A-Za-z0-9_]){_SECRET_KEY})
    (?P<endquote>["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<value>
        "(?:[^"\\\r\n]|\\.)*"
      | '(?:[^'\\\r\n]|\\.)*'
      | (?:bearer|basic|digest|token)\s+[^\s,;&"']+
      | [^\s,;&'"\}}\]]+
    )
    """
)
_BEARER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]{6,}){1,4}"
)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:live-|test-|proj-)?[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r")"
)
_SENSITIVE_RESIDUE_RES = (
    _FLAG_BRACED_KNOWN_RE, _FLAG_BRACED_UPPER_RE, _FLAG_ASSIGN_RE,
    _PRIVATE_KEY_RE, _JWT_RE, _KNOWN_TOKEN_RE, _BEARER_RE,
)
_STOPWORDS = {
    "the", "and", "or", "of", "to", "in", "on", "for", "with", "via", "using",
    "is", "are", "be", "as", "by", "from", "an", "a", "at", "into", "that",
}


# --------------------------------------------------------------------------- #
# Time / scalar helpers
# --------------------------------------------------------------------------- #
def _utc(value: Any = None) -> datetime:
    """Coerce a datetime / epoch / ISO string to an aware UTC datetime."""
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    else:
        raw = str(value).strip()
        if not raw:
            raise ValueError("invalid timestamp")
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_ts(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    with contextlib.suppress(Exception):
        return _utc(value)
    return None


def _truthy(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        return value == 1
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def _is_expired(pattern: Mapping[str, Any], now: datetime) -> bool:
    """Fail closed: a pattern with a missing or unparseable expiry is expired."""
    exp = _parse_ts(pattern.get("expires_at"))
    return exp is None or exp <= now


def _is_revoked(pattern: Mapping[str, Any]) -> bool:
    return str(pattern.get("status") or "").strip().lower() == "revoked"


def _status(pattern: Mapping[str, Any]) -> str:
    return str(pattern.get("status") or "active").strip().lower()


# --------------------------------------------------------------------------- #
# Sanitisation: remove flags and credentials before anything is persisted
# --------------------------------------------------------------------------- #
def _replace_count(pattern: re.Pattern[str], text: str, repl: Any, stats: dict[str, int],
                   kind: str) -> str:
    new, count = pattern.subn(repl, text)
    # ``subn`` also counts matches whose replacement is textually identical
    # (e.g. an existing [redacted] placeholder); those are not new redactions.
    if count and new != text:
        stats[kind] = int(stats.get(kind, 0)) + int(count)
    return new


def _kv_repl(match: re.Match[str]) -> str:
    value = match.group("value") or ""
    stripped = value.strip()
    if stripped.lower().startswith("[redacted"):
        replacement = value
    elif len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
        quote = stripped[0]
        replacement = f"{quote}{_REDACTED}{quote}"
    else:
        scheme = re.match(r"(?i)^(bearer|basic|digest|token)\s+", stripped)
        replacement = f"{scheme.group(1)} {_REDACTED}" if scheme else _REDACTED
    return (f"{match.group('keyquote') or ''}{match.group('key') or ''}"
            f"{match.group('endquote') or ''}{match.group('sep') or ''}{replacement}")


def _sanitize_text(text: Any, stats: dict[str, int] | None = None) -> str:
    """Remove flag-shaped values and credentials from free text.

    The function is intentionally conservative: over-redacting a capability
    description is preferable to carrying a real credential to another task.
    """
    stats = stats if stats is not None else {"flag": 0, "secret": 0}
    out = str(text if text is not None else "")
    if not out:
        return ""
    # Run a second pass when the first replacement changes the text, so a
    # replacement boundary cannot leave a new match behind.
    for _ in range(3):
        before = out
        out = _replace_count(_PRIVATE_KEY_RE, out, _REDACTED, stats, "secret")
        for flag_re in (_FLAG_BRACED_KNOWN_RE, _FLAG_BRACED_UPPER_RE, _FLAG_ASSIGN_RE):
            out = _replace_count(flag_re, out, _REDACTED, stats, "flag")
        out = _replace_count(_URL_CREDS_RE, out, r"\1[redacted]@", stats, "secret")
        out = _replace_count(_KV_SECRET_RE, out, _kv_repl, stats, "secret")
        out = _replace_count(_BEARER_RE, out, r"\1 [redacted]", stats, "secret")
        out = _replace_count(_JWT_RE, out, _REDACTED, stats, "secret")
        out = _replace_count(_KNOWN_TOKEN_RE, out, _REDACTED, stats, "secret")
        if out == before:
            break
    return out


def _contains_sensitive(text: str) -> bool:
    return any(rx.search(str(text or "")) for rx in _SENSITIVE_RESIDUE_RES)


def _clean(value: Any, field: str, sanitizer: dict[str, Any], *, limit: int = 240,
           required: bool = False) -> str:
    stats = sanitizer["stats"]
    before_total = int(stats.get("flag", 0)) + int(stats.get("secret", 0))
    out = _sanitize_text(value, stats)
    after_total = int(stats.get("flag", 0)) + int(stats.get("secret", 0))
    if after_total > before_total:
        sanitizer["fields"].add(field)
    out = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", out)
    out = re.sub(r"\s+", " ", out).strip()[:limit]
    if required and not out:
        raise ValueError(f"capability pattern field {field!r} is empty after sanitization")
    return out


def _new_sanitizer() -> dict[str, Any]:
    return {"stats": {"flag": 0, "secret": 0}, "fields": set()}


def _finish_sanitization(sanitizer: dict[str, Any]) -> dict[str, Any]:
    stats = sanitizer["stats"]
    return {
        "version": 1,
        "redactions": int(stats.get("flag", 0) + stats.get("secret", 0)),
        "redacted_flags": int(stats.get("flag", 0)),
        "redacted_secrets": int(stats.get("secret", 0)),
        "redacted_fields": sorted(sanitizer["fields"]),
        "raw_evidence_stored": False,
        "raw_quote_stored": False,
    }


def _str_list(value: Any, sanitizer: dict[str, Any], field: str, *, max_items: int,
              limit: int) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw[:1] in {"[", "{"}:
            with contextlib.suppress(Exception):
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    value = parsed
                else:
                    value = [value]
        if isinstance(value, str):
            parts = re.split(r"[\r\n;；|]+", raw)
            value = [p.strip() for p in parts if p.strip()]
    elif isinstance(value, Mapping):
        value = list(value.values())
    elif not isinstance(value, (list, tuple, set)):
        value = [value]
    out: list[str] = []
    seen: set[str] = set()
    for item in value or []:
        if isinstance(item, Mapping):
            item = item.get("signal") or item.get("name") or item.get("value") or ""
        clean = _clean(item, field, sanitizer, limit=limit)
        key = clean.casefold()
        if clean and key not in seen:
            seen.add(key)
            out.append(clean)
        if len(out) >= max_items:
            break
    return out


def _evidence_text(value: Any) -> str:
    """Extract human-readable evidence text without exposing it in outputs."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        parts: list[str] = []
        for key in ("summary", "evidence", "detail", "observed_quote", "quote",
                    "excerpt", "observation", "message", "text"):
            v = value.get(key)
            if isinstance(v, str) and v.strip():
                parts.append(v)
        if parts:
            return "\n".join(parts)
        with contextlib.suppress(Exception):
            return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        return str(value)
    if isinstance(value, (list, tuple)):
        return "\n".join(_evidence_text(x) for x in value if x is not None)
    return str(value)


def _confidence(value: Any) -> float:
    """Normalise a confidence value to a [0, 1] prior."""
    if value is None:
        return 0.5
    if isinstance(value, bool):
        raise ValueError("confidence must be a number in [0, 1]")
    if isinstance(value, (int, float)):
        num = float(value)
        if not math.isfinite(num) or num < 0.0 or num > 1.0:
            raise ValueError("confidence must be within [0, 1]")
        return round(num, 6)
    token = str(value).strip().lower()
    table = {
        "observed": 0.85, "verified": 0.9, "confirmed": 0.9, "high": 0.85,
        "medium": 0.6, "moderate": 0.6, "low": 0.3, "certain": 1.0,
    }
    if token in table:
        return table[token]
    try:
        num = float(token)
    except (TypeError, ValueError) as exc:
        raise ValueError("confidence must be a number in [0, 1]") from exc
    if not math.isfinite(num) or num < 0.0 or num > 1.0:
        raise ValueError("confidence must be within [0, 1]")
    return round(num, 6)


# --------------------------------------------------------------------------- #
# Scope: normalise and match target bindings (intersection, fail-closed)
# --------------------------------------------------------------------------- #
def _normalise_scope_entry(raw: Any) -> str:
    text = _sanitize_text(raw).strip()
    if not text or len(text) > 500 or any(c.isspace() for c in text):
        return ""
    if "://" in text:
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            return ""
        text = host.strip().lower().rstrip(".")
    if not text:
        return ""
    # CIDR / plain IP.
    with contextlib.suppress(ValueError):
        if "/" in text:
            return str(ip_network(text, strict=False))
        return str(ip_address(text))
    if text.startswith("*."):
        root = text[2:].lower().rstrip(".")
        return f"*.{root}" if root else ""
    # ``host:port`` (not IPv6; bare IPv6 was handled above).
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    text = text.strip().lower().rstrip(".")
    if not text or any(c in text for c in "/\\@?#'\""):
        return ""
    return text


def _normalise_scope(scope: Any) -> list[str]:
    """Return canonical target bindings from list / policy dict / JSON string."""
    if scope is None:
        return []
    if isinstance(scope, str):
        raw = scope.strip()
        if not raw:
            return []
        parsed: Any = None
        if raw[:1] in {"[", "{"}:
            with contextlib.suppress(Exception):
                parsed = json.loads(raw)
        if parsed is not None:
            return _normalise_scope(parsed)
        raw_items: Any = [raw]
    elif isinstance(scope, Mapping):
        if "scope" in scope and isinstance(scope.get("scope"), (list, tuple, str)):
            return _normalise_scope(scope.get("scope"))
        raw_items = []
        for key in ("domains", "urls", "cidrs", "targets", "hosts", "origins", "entries"):
            val = scope.get(key)
            if isinstance(val, str):
                raw_items.append(val)
            elif isinstance(val, (list, tuple, set)):
                raw_items.extend(val)
        if not raw_items and "host" in scope:
            raw_items = [scope.get("host")]
    elif hasattr(scope, "describe") and callable(getattr(scope, "describe")):
        return _normalise_scope(scope.describe())
    elif isinstance(scope, (list, tuple, set)):
        raw_items = list(scope)
    else:
        try:
            raw_items = list(scope)
        except TypeError:
            raw_items = [scope]
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items or []:
        if isinstance(item, Mapping):
            item = item.get("target") or item.get("host") or item.get("value") or ""
        norm = _normalise_scope_entry(item)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _scope_entry_matches(pattern_entry: str, current_entry: str) -> bool:
    """Whether two authorised-target bindings have any overlap."""
    def ip_kind(value: str) -> tuple[str, Any]:
        try:
            if "/" in value:
                return "network", ip_network(value, strict=False)
            return "address", ip_address(value)
        except ValueError:
            return "", None

    p_kind, p_val = ip_kind(pattern_entry)
    c_kind, c_val = ip_kind(current_entry)
    if p_kind and c_kind:
        if p_kind == "network" and c_kind == "network":
            return bool(p_val.overlaps(c_val))
        if p_kind == "network":
            return bool(c_val in p_val)
        if c_kind == "network":
            return bool(p_val in c_val)
        return bool(p_val == c_val)
    if p_kind or c_kind:
        return False
    p, c = pattern_entry, current_entry
    ph = p[2:] if p.startswith("*.") else p
    ch = c[2:] if c.startswith("*.") else c
    return bool(ph and ch and (ph == ch or ph.endswith("." + ch) or ch.endswith("." + ph)))


def _scope_allows(pattern_scope: Sequence[str], current_scope: Sequence[str], *,
                  scope_active: bool) -> bool:
    """Generic patterns need an authorised current scope; bound patterns intersect."""
    if not pattern_scope:
        return (not scope_active) or bool(current_scope)
    if not scope_active or not current_scope:
        return False
    return any(_scope_entry_matches(p, c) for p in pattern_scope for c in current_scope)


def _raw_task_scope(task: Mapping[str, Any]) -> Any:
    raw = task.get("scope")
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            return json.loads(raw)
    return raw


async def _load_task_scope(store: Any, task_id: str) -> tuple[bool, Any]:
    """Return (task_found, raw_scope).  Never raises on fake/minimal stores."""
    if not store or not str(task_id or "").strip():
        return False, None
    task: Any = None
    getter = getattr(store, "get_task", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            task = await getter(task_id)
    if task is None and callable(getattr(store, "_fetchone", None)):
        with contextlib.suppress(Exception):
            row = await store._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
            task = dict(row) if row is not None else None
    if isinstance(task, Mapping) and "scope" in task:
        return True, _raw_task_scope(task)
    return False, None


async def _current_scope(store: Any, scope: Any, task_id: str) -> tuple[list[str], bool]:
    """(normalised current scope, whether scope filtering is active).

    Explicit ``scope=[]`` is an active, empty authorisation (deny).  A missing
    task record on a minimal/fake store is not treated as an active filter for
    generic patterns, but target-bound patterns still require a real match.
    """
    if scope is not None:
        return _normalise_scope(scope), True
    if task_id:
        found, raw = await _load_task_scope(store, task_id)
        if found:
            return _normalise_scope(raw), True
    return [], False


# --------------------------------------------------------------------------- #
# Pattern loading / saving
# --------------------------------------------------------------------------- #
def _coerce_patterns(raw: Any) -> list[dict[str, Any]]:
    for _ in range(3):
        if isinstance(raw, str):
            if not raw.strip():
                return []
            with contextlib.suppress(Exception):
                raw = json.loads(raw)
                continue
            return []
        if isinstance(raw, Mapping):
            raw = raw.get("patterns")
            continue
        break
    if not isinstance(raw, list):
        return []
    return [dict(x) for x in raw if isinstance(x, Mapping) and x.get("id")]


async def _load_patterns(store: Any) -> list[dict[str, Any]]:
    if store is None:
        return []
    getter = getattr(store, "get_setting", None)
    if not callable(getter):
        return []
    try:
        raw = await getter(SETTING_KEY, [])
    except TypeError:
        raw = await getter(SETTING_KEY)
    return _coerce_patterns(raw)


async def _save_patterns(store: Any, patterns: list[dict[str, Any]]) -> None:
    setter = getattr(store, "set_setting", None)
    if not callable(setter):
        raise TypeError("store must provide async get_setting/set_setting")
    await setter(SETTING_KEY, patterns)


def _copy_pattern(pattern: Mapping[str, Any]) -> dict[str, Any]:
    """Return a detached copy (callers may mutate without touching the store)."""
    with contextlib.suppress(Exception):
        return json.loads(json.dumps(pattern, ensure_ascii=False, default=str))
    return dict(pattern)


def _evict(before_add: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """Make room under MAX_PATTERNS: dead entries first, then least recently updated."""
    def dead(p: Mapping[str, Any]) -> bool:
        return _is_revoked(p) or _status(p) == "expired" or _is_expired(p, now)

    def updated(p: Mapping[str, Any]) -> datetime:
        return _parse_ts(p.get("updated_at") or p.get("created_at")) or datetime.min.replace(
            tzinfo=timezone.utc)

    if len(before_add) < MAX_PATTERNS:
        return before_add
    ordered = sorted(before_add, key=lambda p: (0 if dead(p) else 1, updated(p)))
    return ordered[len(before_add) - MAX_PATTERNS + 1:]


# --------------------------------------------------------------------------- #
# Register
# --------------------------------------------------------------------------- #
async def _load_capability_node(store: Any, capability_id: int,
                                task_id: str = "") -> dict[str, Any]:
    if store is None or not callable(getattr(store, "_fetchone", None)):
        raise ValueError("capability_id requires a store with exploration_nodes")
    sql = ("SELECT id, task_id, kind, state, summary, detail, payload FROM exploration_nodes"
           " WHERE id=?")
    args: tuple[Any, ...] = (int(capability_id),)
    if task_id:
        sql += " AND task_id=?"
        args = (int(capability_id), str(task_id))
    row = await store._fetchone(sql, args)
    if not row:
        raise ValueError(f"capability node {capability_id} not found")
    node = dict(row)
    payload = node.get("payload") or {}
    if isinstance(payload, str):
        with contextlib.suppress(Exception):
            payload = json.loads(payload)
    if not isinstance(payload, dict):
        payload = {}
    node["payload"] = payload
    return node


async def _register_payload(store: Any, cap: dict[str, Any], *, source_task_id: str,
                            source_node_id: int, sanitizer: dict[str, Any],
                            now: datetime, kwargs: dict[str, Any]) -> dict[str, Any]:
    # ---- evidence gate: held + verified + observed, with non-empty evidence ----
    raw_status = kwargs.get("status") if kwargs.get("status") is not None else cap.get("status", "held")
    source_status = str(raw_status or "").strip().lower()
    if source_status not in {"held", "holding"}:
        raise ValueError("only held (verified) capabilities can become transfer patterns")
    verified = (kwargs.get("verified") if kwargs.get("verified") is not None
                else cap.get("verified"))
    if not _truthy(verified):
        raise ValueError("capability must be verified before it can become a pattern")
    observed = (kwargs.get("observed") if kwargs.get("observed") is not None
                else cap.get("observed"))
    evidence_arg = kwargs.get("evidence")
    if observed is None and isinstance(evidence_arg, Mapping):
        observed = evidence_arg.get("observed")
    if not _truthy(observed):
        raise ValueError("capability must carry observed evidence before it can become a pattern")
    subtype = str(cap.get("subtype") or "").strip().lower()
    if subtype and subtype != "capability":
        raise ValueError("only capability ledger entries can become transfer patterns")
    raw_evidence = (_evidence_text(evidence_arg) if evidence_arg is not None else "")
    if not raw_evidence.strip():
        for key in ("evidence", "detail", "summary", "observed_quote", "quote"):
            raw_evidence = _evidence_text(cap.get(key))
            if raw_evidence.strip():
                break
    provenance_ref = _sanitize_text(cap.get("provenance_ref") or "", sanitizer["stats"]).strip()
    if not raw_evidence.strip() and not provenance_ref:
        raise ValueError("observed evidence is required to register a capability pattern")

    # ---- generic fields ----------------------------------------------------
    holder_raw = kwargs.get("holder") if kwargs.get("holder") is not None else cap.get("holder")
    holder_raw = holder_raw if holder_raw not in (None, "") else "agent"
    verb_raw = kwargs.get("verb") if kwargs.get("verb") is not None else cap.get("verb")
    object_raw = kwargs.get("object") if kwargs.get("object") is not None else cap.get("object")
    if str(verb_raw or "").strip() == "" or str(object_raw or "").strip() == "":
        raise ValueError("capability pattern requires non-empty verb and object")
    holder = _clean(holder_raw, "holder", sanitizer, limit=120, required=True)
    verb = _clean(verb_raw, "verb", sanitizer, limit=120, required=True)
    obj = _clean(object_raw, "object", sanitizer, limit=300, required=True)

    pre_raw = kwargs.get("preconditions")
    if pre_raw is None:
        pre_raw = cap.get("preconditions")
    if pre_raw is None:
        pre_raw = cap.get("precondition")
    preconditions = _str_list(pre_raw, sanitizer, "preconditions",
                              max_items=MAX_PRECONDITIONS, limit=240)

    sig_raw = kwargs.get("applicability_signals")
    if sig_raw is None:
        sig_raw = cap.get("applicability_signals")
    if sig_raw is None:
        sig_raw = cap.get("signals")
    applicability_signals = _str_list(sig_raw, sanitizer, "applicability_signals",
                                      max_items=MAX_SIGNALS, limit=160)

    confidence = _confidence(kwargs.get("confidence") if kwargs.get("confidence") is not None
                             else cap.get("confidence"))

    # ---- scope -------------------------------------------------------------
    raw_scope = kwargs.get("scope")
    if raw_scope is None:
        raw_scope = cap.get("scope")
    if raw_scope is None and kwargs.get("inherit_scope") and source_task_id:
        found, loaded_scope = await _load_task_scope(store, source_task_id)
        raw_scope = loaded_scope if found else None
    scope = _normalise_scope(raw_scope)

    # ---- expiry ------------------------------------------------------------
    expiry_raw = kwargs.get("expires_at")
    if expiry_raw is None:
        expiry_raw = cap.get("expires_at")
    if expiry_raw is None:
        expiry_raw = cap.get("expiry")
    ttl_raw = kwargs.get("ttl_s")
    if ttl_raw is None:
        ttl_raw = cap.get("ttl_s")
    if expiry_raw is not None and str(expiry_raw).strip() != "":
        expires = now + expiry_raw if isinstance(expiry_raw, timedelta) else _utc(expiry_raw)
        if expires <= now:
            raise ValueError("cannot register an already-expired pattern")
    else:
        try:
            ttl = float(DEFAULT_TTL_S if ttl_raw is None else ttl_raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("ttl_s must be a positive number of seconds") from exc
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl_s must be a positive number of seconds")
        expires = now + timedelta(seconds=ttl)

    # ---- sanitised evidence metadata (never store raw evidence / quotes) ----
    # Redact the source evidence so its sensitive values are counted, but do not
    # persist free-form observations: those can contain task answers even when
    # they are not shaped like a flag.  Only a digest and safe reference remain.
    before_redactions = sum(int(v) for v in sanitizer["stats"].values())
    cleaned_evidence = _sanitize_text(raw_evidence, sanitizer["stats"])
    if sum(int(v) for v in sanitizer["stats"].values()) > before_redactions:
        sanitizer["fields"].add("evidence")
    raw_for_digest = cleaned_evidence
    if provenance_ref:
        raw_for_digest = f"{raw_for_digest}\n{provenance_ref}"
    evidence_digest = hashlib.sha256(raw_for_digest.encode("utf-8", "replace")).hexdigest()
    evidence_summary = "Observed source capability; raw response/quote withheld."
    safe_ref = provenance_ref if re.fullmatch(r"(?:exchange|activity):\d+", provenance_ref) else ""
    source_task = _clean(source_task_id, "source_task", sanitizer, limit=160, required=True)

    # ---- stable identity / dedupe ------------------------------------------
    identity = {
        "source_task": source_task, "holder": holder.casefold(), "verb": verb.casefold(),
        "object": obj.casefold(), "preconditions": [p.casefold() for p in preconditions],
        "applicability_signals": [s.casefold() for s in applicability_signals],
        "scope": scope,
    }
    fingerprint = hashlib.sha256(
        json.dumps(identity, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    pid = f"ctp_{fingerprint[:16]}"
    source_node = int(source_node_id or cap.get("id") or 0)
    existing_rows = await _load_patterns(store)
    existing = next((p for p in existing_rows if p.get("id") == pid), None)
    if existing is not None and _is_revoked(existing):
        raise ValueError("pattern was revoked; revoked patterns are not silently reactivated")
    created_at = (existing or {}).get("created_at") or _iso(now)
    revision = int((existing or {}).get("revision") or 0) + 1

    pattern: dict[str, Any] = {
        "id": pid,
        "schema": SCHEMA_VERSION,
        "kind": "capability_pattern",
        "status": "active",
        "holder": holder,
        "verb": verb,
        "object": obj,
        "preconditions": preconditions,
        "applicability_signals": applicability_signals,
        "confidence": confidence,
        "expires_at": _iso(expires),
        "expiry": _iso(expires),
        "ttl_s": round(max(0.0, (expires - now).total_seconds()), 6),
        "source_task": source_task,
        "source_task_id": source_task,
        "source_node_id": source_node,
        "scope": scope,
        "scope_mode": "target_bound" if scope else "generic",
        "observed": True,
        "source_verified": True,
        "derivation": {
            "capability_status": "held", "verified": True, "observed": True,
            "source_node_id": source_node,
        },
        "evidence_digest": evidence_digest,
        "evidence_summary": evidence_summary,
        "evidence_ref": safe_ref,
        "sanitized": True,
        "sanitization": _finish_sanitization(sanitizer),
        "revision": revision,
        "created_at": created_at,
        "updated_at": _iso(now),
    }

    # Never hand back a pattern with a flag/credential residue.
    serialized = json.dumps(pattern, ensure_ascii=False)
    if _contains_sensitive(serialized):
        raise ValueError("pattern failed secret/flag sanitization")

    rows = [p for p in existing_rows if p.get("id") != pid]
    rows = _evict(rows, now)
    rows.append(pattern)
    await _save_patterns(store, rows)
    return _copy_pattern(pattern)


async def register_pattern(
    store: Any,
    capability: Any = None,
    *args: Any,
    source_task_id: str = "",
    task_id: str = "",
    source_task: str = "",
    capability_id: int | None = None,
    holder: str | None = None,
    verb: str | None = None,
    object: str | None = None,
    preconditions: Any = None,
    precondition: Any = None,
    applicability_signals: Any = None,
    signals: Any = None,
    confidence: Any = None,
    ttl_s: float | None = None,
    ttl: float | None = None,
    expires_at: Any = None,
    expiry: Any = None,
    scope: Any = None,
    evidence: Any = None,
    observed: Any = None,
    verified: Any = None,
    status: str | None = None,
    source_node_id: int | None = None,
    inherit_scope: bool = False,
    now: Any = None,
) -> dict[str, Any]:
    """Derive and persist a sanitised capability pattern.

    Call forms::

        await register_pattern(store, capability_payload, source_task_id="t1",
                               applicability_signals=[...], scope=["lab.example"])
        await register_pattern(store, "t1", capability_payload, ...)
        await register_pattern(store, capability_id=17, task_id="t1", ...)
        await register_pattern(store, holder="agent", verb="read", object="...",
                               source_task_id="t1", verified=True, observed=True,
                               evidence={"observed": True, "summary": "..."} )

    The gate is fail-closed: only ``status=held``, ``verified=True`` and
    ``observed=True`` with non-empty evidence are accepted.  When
    ``capability_id`` is used, the capability node is loaded from the ledger
    and re-checked with ``observed_gate.observed_fact_ok`` (provenance refs and
    quotes must still resolve to real traffic/activity).
    """
    # ---- flexible positional compatibility --------------------------------
    extra = list(args)
    if isinstance(capability, int) and not isinstance(capability, bool):
        capability_id = capability_id if capability_id is not None else capability
        capability = None
    elif isinstance(capability, str):
        if extra and isinstance(extra[0], Mapping):
            source_task_id = source_task_id or capability
            capability = extra.pop(0)
        elif extra and isinstance(extra[0], int):
            source_task_id = source_task_id or capability
            capability_id = capability_id if capability_id is not None else extra.pop(0)
            capability = None
        elif not extra and capability_id is not None:
            source_task_id = source_task_id or capability
            capability = None
    if extra and capability is None and isinstance(extra[0], Mapping):
        capability = extra.pop(0)
    if extra and not (source_task_id or task_id or source_task) and isinstance(extra[0], str):
        source_task_id = extra.pop(0)
    if extra and scope is None and isinstance(extra[0], (list, tuple, dict)):
        scope = extra.pop(0)
    if extra:
        raise TypeError("register_pattern received unexpected positional arguments")

    source_task_value = str(source_task_id or task_id or source_task or "").strip()
    cap = dict(capability) if isinstance(capability, Mapping) else {}
    loaded_node: dict[str, Any] | None = None
    if capability is not None and not isinstance(capability, Mapping):
        if isinstance(capability, int) and not isinstance(capability, bool):
            capability_id = int(capability)
        elif isinstance(capability, str) and capability.strip().isdigit():
            capability_id = int(capability.strip())
        else:
            raise ValueError("capability must be a mapping or a capability node id")
    if capability_id is not None:
        loaded_node = await _load_capability_node(store, int(capability_id), source_task_value)
        payload = dict(loaded_node.get("payload") or {})
        if str(payload.get("subtype") or "").strip().lower() != "capability":
            raise ValueError("node is not a capability ledger entry")
        if str(loaded_node.get("kind") or "") != "fact":
            raise ValueError("capability node is not a fact")
        # Provenance/quote verification against the source task's real evidence.
        try:
            from qsight.core.observed_gate import observed_fact_ok

            observed_ok = await observed_fact_ok(store, str(loaded_node.get("task_id") or ""),
                                                 loaded_node)
        except Exception:
            observed_ok = False
        if not observed_ok:
            raise ValueError("capability node does not carry valid observed evidence")
        if not payload.get("evidence"):
            payload["evidence"] = loaded_node.get("detail") or loaded_node.get("summary") or ""
        cap = payload
        source_task_value = (str(loaded_node.get("task_id") or "") or source_task_value).strip()
    if not source_task_value:
        for key in ("source_task", "source_task_id", "task_id"):
            if str(cap.get(key) or "").strip():
                source_task_value = str(cap.get(key)).strip()
                break
    if not source_task_value:
        raise ValueError("source_task_id is required for a capability pattern")

    if preconditions is None:
        preconditions = precondition
    if applicability_signals is None:
        applicability_signals = signals
    if expires_at is None:
        expires_at = expiry
    if ttl_s is None:
        ttl_s = ttl

    # If the caller supplies an evidence mapping with verification markers,
    # allow it to complete a direct (non-ledger) registration.
    if isinstance(evidence, Mapping):
        if verified is None and "verified" in evidence:
            verified = evidence.get("verified")
        if observed is None and "observed" in evidence:
            observed = evidence.get("observed")
        if status is None and "status" in evidence:
            status = evidence.get("status")
        if capability is None:
            for key in ("holder", "verb", "object", "preconditions", "precondition",
                        "applicability_signals", "signals", "confidence", "scope", "subtype"):
                if cap.get(key) in (None, "") and key in evidence:
                    cap[key] = evidence.get(key)
    if loaded_node is not None:
        # A ledger node's own payload is the source of truth; caller kwargs
        # must not promote a required/unverified/unobserved entry.
        verified = None
        observed = None
        status = None
        evidence = None
    now_dt = _utc(now)
    sanitizer = _new_sanitizer()
    kwargs = {
        "holder": holder, "verb": verb, "object": object, "preconditions": preconditions,
        "applicability_signals": applicability_signals, "confidence": confidence,
        "expires_at": expires_at, "ttl_s": ttl_s, "scope": scope,
        "evidence": evidence, "observed": observed, "verified": verified,
        "status": status, "inherit_scope": inherit_scope,
    }
    return await _register_payload(
        store, cap, source_task_id=source_task_value,
        source_node_id=int(source_node_id or (loaded_node or {}).get("id") or 0),
        sanitizer=sanitizer, now=now_dt, kwargs=kwargs,
    )


# --------------------------------------------------------------------------- #
# Search
# --------------------------------------------------------------------------- #
def _terms(text: Any) -> list[str]:
    low = str(text or "").casefold()
    out: list[str] = []
    for token in re.findall(r"[a-z0-9_]{2,}|[\u4e00-\u9fff]{2,}", low):
        if token in _STOPWORDS:
            continue
        out.append(token)
        if re.search(r"[\u4e00-\u9fff]", token) and len(token) > 2:
            out.extend(token[i:i + 2] for i in range(len(token) - 1))
    return out


def _pattern_haystack(pattern: Mapping[str, Any]) -> tuple[str, set[str]]:
    parts: list[str] = []
    for key in ("holder", "verb", "object", "source_task"):
        parts.append(str(pattern.get(key) or ""))
    for key in ("preconditions", "applicability_signals", "scope"):
        value = pattern.get(key) or []
        if isinstance(value, (list, tuple, set)):
            parts.extend(str(x) for x in value)
        else:
            parts.append(str(value))
    hay = " ".join(parts).casefold()
    return hay, set(_terms(hay))


def _score_pattern(pattern: Mapping[str, Any], query_text: str,
                   signals: list[str]) -> tuple[float, list[str]] | None:
    has_query = bool(query_text.strip())
    if not has_query and not signals:
        return 0.0, []
    hay, hay_terms = _pattern_haystack(pattern)
    score = 0.0
    matched_query = False
    matched_signals: list[str] = []
    if has_query:
        q_terms = set(_terms(query_text))
        overlap = q_terms & hay_terms
        phrase_hit = query_text.strip().casefold() in hay
        matched_query = bool(overlap) or phrase_hit
        score += float(len(overlap))
        if phrase_hit:
            score += 2.0
    signal_overlap: set[str] = set()
    for signal in signals:
        s_terms = set(_terms(signal))
        overlap = s_terms & hay_terms
        phrase_hit = signal.casefold() in hay or hay in signal.casefold() and len(hay) > 8
        if overlap or phrase_hit:
            matched_signals.append(signal)
            score += 2.0 * float(len(overlap)) + (2.0 if phrase_hit else 0.0)
            signal_overlap |= overlap
        else:
            # Accept a pattern's own signal phrase appearing inside the query
            # signal, e.g. pattern signal "session cookie" vs "admin session cookie".
            for own in pattern.get("applicability_signals") or []:
                own_s = str(own).casefold().strip()
                if own_s and (own_s in signal.casefold() or signal.casefold() in own_s):
                    matched_signals.append(signal)
                    score += 1.5
                    break
    if not matched_query and not matched_signals and not signal_overlap:
        return None
    return score, matched_signals


async def search_patterns(
    store: Any,
    query: str | Sequence[str] | None = None,
    *,
    signals: Sequence[str] | str | None = None,
    scope: Any = None,
    current_scope: Any = None,
    task_scope: Any = None,
    task_id: str = "",
    now: Any = None,
    limit: int = 10,
    min_confidence: float = 0.0,
    include_expired: bool = False,
    include_revoked: bool = False,
    exclude_source_task: str = "",
) -> list[dict[str, Any]]:
    """Search active, in-scope patterns; returns detached dicts with scores.

    * ``query`` matches holder/verb/object/preconditions/signals/scope text.
    * ``signals`` are the current task's observed applicability signals.
    * If ``scope`` is omitted but ``task_id`` is given, that task's persisted
      scope is used.  Explicit ``scope=[]`` denies everything.
    * Expired patterns are excluded on read even before ``expire_patterns``
      persists the status; revoked patterns require ``include_revoked=True``.
    """
    if query is not None and not isinstance(query, str):
        if signals is None:
            signals = list(query) if isinstance(query, Sequence) else query
        query_text = ""
    else:
        query_text = str(query or "")
    if isinstance(signals, str):
        signals_list = _str_list(signals, _new_sanitizer(), "signals",
                                 max_items=MAX_SIGNALS, limit=160)
    elif signals is None:
        signals_list = []
    else:
        signals_list = [str(s).strip() for s in signals if str(s).strip()][:MAX_SIGNALS]

    if current_scope is not None:
        scope = current_scope
    elif scope is None and task_scope is not None:
        scope = task_scope
    current, scope_active = await _current_scope(store, scope, task_id)
    now_dt = _utc(now)
    try:
        minimum = float(min_confidence or 0.0)
    except (TypeError, ValueError):
        minimum = 0.0
    try:
        cap_limit = max(0, min(int(limit), 100))
    except (TypeError, ValueError):
        cap_limit = 10
    if cap_limit == 0:
        return []

    ranked: list[tuple[float, float, datetime, dict[str, Any]]] = []
    for pattern in await _load_patterns(store):
        status = _status(pattern)
        revoked = status == "revoked" or _is_revoked(pattern)
        expired = status == "expired" or _is_expired(pattern, now_dt)
        if revoked and not include_revoked:
            continue
        if expired and not include_expired:
            continue
        if exclude_source_task and str(pattern.get("source_task") or "") == str(exclude_source_task):
            continue
        try:
            confidence = float(pattern.get("confidence") or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence < minimum:
            continue
        pattern_scope = pattern.get("scope") or []
        if not isinstance(pattern_scope, (list, tuple)):
            pattern_scope = _normalise_scope(pattern_scope)
        if not _scope_allows([str(x) for x in pattern_scope], current, scope_active=scope_active):
            continue
        scored = _score_pattern(pattern, query_text, signals_list)
        if scored is None:
            continue
        score, matched = scored
        result = _copy_pattern(pattern)
        result["score"] = round(score, 4)
        result["matched_signals"] = matched
        updated = _parse_ts(pattern.get("updated_at") or pattern.get("created_at")) or datetime.min.replace(
            tzinfo=timezone.utc)
        ranked.append((score, confidence, updated, result))
    ranked.sort(key=lambda item: (-item[0], -item[1], -item[2].timestamp(), str(item[3].get("id"))))
    return [item[3] for item in ranked[:cap_limit]]


# --------------------------------------------------------------------------- #
# Instantiate a hypothesis (always unverified)
# --------------------------------------------------------------------------- #
async def instantiate_as_hypothesis(
    store: Any = None,
    pattern: Any = None,
    *args: Any,
    pattern_id: str = "",
    task_id: str = "",
    scope: Any = None,
    current_scope: Any = None,
    task_scope: Any = None,
    now: Any = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Turn a stored pattern into a fresh, unverified hypothesis.

    The returned hypothesis always has ``verified=False``, ``status="unverified"``
    and ``state="open"``.  Source-task verification is provenance only and is
    never copied into the new task.  If ``store``/``task_id`` are supplied (and
    the store supports ``add_node``), an ``hypothesis`` node in ``open`` state
    is persisted; its payload is explicitly unverified.  Passing ``persist=False``
    only builds the hypothesis dict.
    """
    # Tolerate ``instantiate_as_hypothesis(pattern_dict_or_id, task_id=...)``.
    if store is not None and not callable(getattr(store, "get_setting", None)):
        if isinstance(store, Mapping):
            if pattern is None:
                pattern = store
            store = None
        elif isinstance(store, str) and pattern is None:
            pattern_id = pattern_id or store
            store = None
    rest = list(args)
    if rest and pattern is None:
        pattern = rest.pop(0)
    if rest and task_id == "" and isinstance(rest[0], str):
        task_id = rest.pop(0)
    if rest and scope is None and isinstance(rest[0], (list, tuple, dict)):
        scope = rest.pop(0)
    if rest:
        raise TypeError("instantiate_as_hypothesis received unexpected positional arguments")
    if isinstance(pattern, str) and not pattern_id:
        pattern_id = pattern
        pattern = None

    pid = str(pattern_id or (pattern.get("id") if isinstance(pattern, Mapping) else "") or "").strip()
    source: dict[str, Any] | None = None
    if isinstance(pattern, Mapping):
        source = dict(pattern)
    elif pattern is None:
        if not pid:
            raise ValueError("pattern or pattern_id is required")
        rows = await _load_patterns(store)
        found = next((p for p in rows if str(p.get("id")) == pid), None)
        if found is None:
            raise ValueError(f"capability pattern {pid!r} not found")
        source = dict(found)
    else:
        raise ValueError("pattern must be a mapping or a pattern id")
    if not pid:
        pid = str(source.get("id") or "").strip()
    if not pid:
        raise ValueError("pattern has no id")

    now_dt = _utc(now)
    revoked = _is_revoked(source)
    expired = _status(source) == "expired" or _is_expired(source, now_dt)
    if revoked:
        raise ValueError("revoked capability patterns cannot be instantiated")
    if expired:
        raise ValueError("expired capability patterns cannot be instantiated")

    if current_scope is not None:
        scope = current_scope
    elif scope is None and task_scope is not None:
        scope = task_scope
    current, scope_active = await _current_scope(store, scope, task_id)
    pattern_scope = _normalise_scope(source.get("scope") or [])
    # When a current/authorised scope is known (explicit, or loaded from the
    # target task), enforce intersection/deny.  A bare direct-pattern call with
    # no scope context only builds an unverified hypothesis and grants nothing.
    if scope_active and not _scope_allows(pattern_scope, current, scope_active=True):
        raise ValueError("capability pattern is not in the current authorised scope")

    # Re-sanitise the fields that enter the hypothesis; a hand-built pattern
    # dict must not bypass the library's no-secret/no-flag guarantee.
    san = _new_sanitizer()
    holder = _clean(source.get("holder") or "agent", "holder", san, limit=120, required=True)
    verb = _clean(source.get("verb") or "", "verb", san, limit=120, required=True)
    obj = _clean(source.get("object") or "", "object", san, limit=300, required=True)
    preconditions = _str_list(source.get("preconditions"), san, "preconditions",
                              max_items=MAX_PRECONDITIONS, limit=240)
    signals = _str_list(source.get("applicability_signals"), san, "applicability_signals",
                        max_items=MAX_SIGNALS, limit=160)
    source_task = _clean(source.get("source_task") or source.get("source_task_id") or "unknown",
                         "source_task", san, limit=160)
    try:
        prior = _confidence(source.get("confidence"))
    except ValueError:
        prior = 0.5

    claim = f"[unverified hypothesis] {holder} may {verb} {obj}"
    if preconditions:
        claim += " when " + "; ".join(preconditions[:4])
    hypothesis: dict[str, Any] = {
        "pattern_id": pid,
        "source_pattern_id": pid,
        "task_id": str(task_id or ""),
        "kind": "hypothesis",
        "hypothesis": claim,
        "claim": claim,
        "holder": holder,
        "verb": verb,
        "object": obj,
        "preconditions": preconditions,
        "applicability_signals": signals,
        "confidence": prior,
        "prior": prior,
        "scope": pattern_scope,
        "source_task": source_task,
        "source_task_id": source_task,
        "status": "unverified",
        "verify_state": "unverified",
        "verified": False,
        "state": "open",
        "requires_validation": True,
        "requires_current_scope_authorization": True,
        "sanitized": True,
        "sanitization": _finish_sanitization(san),
        "created_at": _iso(now_dt),
        "node_id": 0,
    }
    if _contains_sensitive(json.dumps(hypothesis, ensure_ascii=False)):
        raise ValueError("hypothesis failed secret/flag sanitization")

    add_node = getattr(store, "add_node", None) if store is not None else None
    if persist and task_id and callable(add_node):
        payload = {
            "source": "capability_transfer", "pattern_id": pid,
            "source_pattern": pid, "source_task": source_task,
            "status": "unverified", "verify_state": "unverified", "verified": False,
            "state": "open", "prior": prior, "confidence": prior,
            "holder": holder, "verb": verb, "object": obj,
            "preconditions": preconditions, "applicability_signals": signals,
            "scope": pattern_scope, "requires_validation": True,
            "requires_current_scope_authorization": True,
        }
        node_id = await add_node(str(task_id), "hypothesis", claim[:400], detail=claim[:2000],
                                 state="open", payload=payload)
        hypothesis["node_id"] = int(node_id or 0)
    return hypothesis


# --------------------------------------------------------------------------- #
# Revoke / expire
# --------------------------------------------------------------------------- #
async def revoke_pattern(
    store: Any,
    pattern_id: str,
    *,
    reason: str = "",
    now: Any = None,
) -> dict[str, Any] | None:
    """Revoke a pattern permanently (it can never be re-activated by re-registering)."""
    rows = await _load_patterns(store)
    now_dt = _utc(now)
    sanitizer = _new_sanitizer()
    clean_reason = _clean(reason, "revocation_reason", sanitizer, limit=240)
    hit: dict[str, Any] | None = None
    changed = False
    for pattern in rows:
        if str(pattern.get("id") or "") != str(pattern_id):
            continue
        hit = pattern
        if _status(pattern) != "revoked":
            pattern["status"] = "revoked"
            pattern["revoked_at"] = _iso(now_dt)
            pattern["revoke_reason"] = clean_reason
            pattern["updated_at"] = _iso(now_dt)
            changed = True
        elif clean_reason and pattern.get("revoke_reason") != clean_reason:
            pattern["revoke_reason"] = clean_reason
            pattern["updated_at"] = _iso(now_dt)
            changed = True
        break
    if hit is None:
        return None
    if changed:
        await _save_patterns(store, rows)
    return _copy_pattern(hit)


async def revoke(store: Any, pattern_id: str, *, reason: str = "", now: Any = None
                 ) -> dict[str, Any] | None:
    """Alias for :func:`revoke_pattern`."""
    return await revoke_pattern(store, pattern_id, reason=reason, now=now)


async def revoke_patterns_by_source_node(
    store: Any,
    *,
    source_task_id: str,
    source_node_id: int,
    reason: str = "",
    now: Any = None,
) -> list[dict[str, Any]]:
    """Revoke every active pattern derived from one exact capability source.

    A pattern is matched only when **both** its ``source_task_id`` (falling
    back to the legacy ``source_task`` field) and its integer
    ``source_node_id`` equal the given task/node.  Patterns from another task
    or from another capability node are never touched.

    Only ``status=active`` patterns are transitioned.  Already revoked or
    expired patterns are left exactly as they are, so repeated calls are
    idempotent and never overwrite the original ``revoked_at`` /
    ``revoke_reason``.  Returns detached copies of the patterns revoked by
    *this* call (an empty list when nothing changed).
    """
    task_key = str(source_task_id or "").strip()
    try:
        node_key = int(source_node_id or 0)
    except (TypeError, ValueError):
        node_key = 0
    if not task_key or node_key <= 0:
        return []
    rows = await _load_patterns(store)
    now_dt = _utc(now)
    sanitizer = _new_sanitizer()
    clean_reason = _clean(reason, "revocation_reason", sanitizer, limit=240)
    changed: list[dict[str, Any]] = []
    for pattern in rows:
        if _status(pattern) != "active":
            continue
        pattern_task = str(pattern.get("source_task_id") or pattern.get("source_task") or "").strip()
        if pattern_task != task_key:
            continue
        try:
            pattern_node = int(pattern.get("source_node_id") or 0)
        except (TypeError, ValueError):
            pattern_node = 0
        if pattern_node != node_key:
            continue
        pattern["status"] = "revoked"
        pattern["revoked_at"] = _iso(now_dt)
        pattern["revoke_reason"] = clean_reason
        pattern["updated_at"] = _iso(now_dt)
        changed.append(pattern)
    if changed:
        await _save_patterns(store, rows)
    return [_copy_pattern(pattern) for pattern in changed]


async def revoke_by_source_node(
    store: Any,
    *,
    source_task_id: str,
    source_node_id: int,
    reason: str = "",
    now: Any = None,
) -> list[dict[str, Any]]:
    """Alias for :func:`revoke_patterns_by_source_node`."""
    return await revoke_patterns_by_source_node(
        store, source_task_id=source_task_id, source_node_id=source_node_id,
        reason=reason, now=now)


async def expire_patterns(store: Any, *, now: Any = None) -> int:
    """Persistently mark every due pattern as expired; returns the number changed."""
    rows = await _load_patterns(store)
    now_dt = _utc(now)
    changed = 0
    for pattern in rows:
        if _status(pattern) in {"revoked", "expired"}:
            continue
        if _is_expired(pattern, now_dt):
            pattern["status"] = "expired"
            pattern["expired_at"] = _iso(now_dt)
            pattern["updated_at"] = _iso(now_dt)
            changed += 1
    if changed:
        await _save_patterns(store, rows)
    return changed


async def expire(store: Any, pattern_id: str | None = None, *, now: Any = None
                 ) -> int | dict[str, Any] | None:
    """Expire one pattern if ``pattern_id`` is given, else all due patterns."""
    if pattern_id is None:
        return await expire_patterns(store, now=now)
    return await expire_pattern(store, pattern_id, now=now)


async def expire_pattern(store: Any, pattern_id: str, *, now: Any = None
                         ) -> dict[str, Any] | None:
    """Expire one pattern if it is due; returns its updated record or ``None``."""
    rows = await _load_patterns(store)
    now_dt = _utc(now)
    hit: dict[str, Any] | None = None
    changed = False
    for pattern in rows:
        if str(pattern.get("id") or "") != str(pattern_id):
            continue
        hit = pattern
        if _status(pattern) not in {"revoked", "expired"} and _is_expired(pattern, now_dt):
            pattern["status"] = "expired"
            pattern["expired_at"] = _iso(now_dt)
            pattern["updated_at"] = _iso(now_dt)
            changed = True
        break
    if hit is None:
        return None
    if changed:
        await _save_patterns(store, rows)
    return _copy_pattern(hit)
