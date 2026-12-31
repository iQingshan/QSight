"""Intent direction dedupe + cancellation-reason statistics (docs/359 P1-2).

The observed task produced far more cancelled/blocked intents than finished ones.
The root cause was twofold:

* planner / programmatic callers only compared free text (or tactic+path), so
  the same direction came back with slightly different wording;
* blocked / closed directions were allowed to be re-queued because the dedupe
  set only contained *active* (open/running) intents.

This module adds one canonical, explainable key::

    target | endpoint | parameter | method | technique | evidence_gap

Fields are taken from explicit planner fields when present and otherwise
inferred from the summary text.  The separator ``|`` is stripped from field
values so the key is always six fields wide.  A key is only emitted when the
direction carries at least one of endpoint / parameter / evidence_gap;
otherwise generic "look at the target" text is left to the existing gates.

Public API
----------
``dedupe_key(summary="", *, target="", endpoint="", parameter="", method="",
technique="", evidence_gap="")``
    Pure key builder.
``dedupe_fields(summary="", item=None, **overrides)``
    The six normalised components (plus ``key``).
``key_from_item(item, summary="")``
    Planner-item convenience: reads aliases (``url``/``path``/``param``/
    ``http_method``/``gap``/``hypothesis_id`` ...) then falls back to text.
``load_ledger(store, task_id, *, nodes=None)``
    Snapshot current intents into active / blocked / closed key maps.
``duplicate_of(ledger, key)``
    Return ``{kind,id,state,title,detail}`` when a direction is already
    active or was blocked/closed; otherwise ``None``.
``remember_intent(store, intent_id, key, ...)`` / ``note_created(ledger, ...)``
    Persist ``payload.dedupe_key`` and keep the in-round ledger current.
``cancellation_stats(store, task_id)`` / ``render_cancellation_report(stats)``
    Group cancelled / blocked / gate-cancelled intents by reason and by
    category (duplicate / budget / mainline / error / user / expiry / gate).

Everything is failure-tolerant: reading odd store rows degrades to empty stats
rather than raising.
"""

from __future__ import annotations

import contextlib
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from qsight.core import state_keys as _sk

__all__ = [
    "SCHEMA_VERSION",
    "DEDUPE_FIELDS",
    "ACTIVE_STATES",
    "BLOCKED_STATES",
    "CLOSED_STATES",
    "CANCEL_CATEGORIES",
    "dedupe_key",
    "intent_dedupe_key",
    "dedupe_fields",
    "key_from_item",
    "dedupe_key_for_item",
    "load_ledger",
    "duplicate_of",
    "remember_intent",
    "note_created",
    "classify_cancellation",
    "cancellation_stats",
    "render_cancellation_report",
]

SCHEMA_VERSION = 1
DEDUPE_FIELDS: tuple[str, ...] = (
    "target", "endpoint", "parameter", "method", "technique", "evidence_gap",
)

#: open/running/paused means "this direction is already in flight".
ACTIVE_STATES = frozenset({"open", "running", "paused", "claimed", "pending", "new", "queued"})
#: blocked = a gate explicitly killed the direction; never auto-requeue the same key.
BLOCKED_STATES = frozenset({"blocked"})
#: closed/cancelled directions are also not auto-requeued.  ``done`` and
#: ``expired`` are deliberately excluded: a completed direction may be followed
#: up with new evidence and a TTL-expired intent was never judged dead.
CLOSED_STATES = frozenset({
    "cancelled", "canceled", "closed", "rejected", "discarded", "dismissed",
})

CANCEL_CATEGORIES: tuple[str, ...] = (
    "duplicate", "budget", "mainline", "error", "user", "expiry", "gate", "other",
)

_CATEGORY_LABELS = {
    "duplicate": "重复",
    "budget": "预算/上限",
    "mainline": "主线/阶段",
    "error": "错误/失败",
    "user": "人工/停止",
    "expiry": "过期",
    "gate": "规则/门禁",
    "other": "其它",
}

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?\b")
_PATH_RE = re.compile(
    # 允许中文紧邻斜杠（如“对/ops/events.php”）：\w 在 Python 里包含中文，
    # 旧写法会把这类路径整个漏掉，导致同端点意图的 dedupe key 无法对齐。
    r"(?<![A-Za-z0-9_.])/(?:[A-Za-z0-9_.$~%-]+/)*[A-Za-z0-9_.$~%-]+")
_METHOD_RE = re.compile(
    r"(?<![A-Za-z])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?![A-Za-z])", re.I)
_QS_PARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,40})=")
_ASSIGN_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.-]{1,40})\s*=")
_PARAM_WORD_RE = re.compile(
    r"(?:参数|param(?:eter)?s?|字段|键|field|key)\s*[:：=]?\s*[`'\"]?"
    r"([A-Za-z_][A-Za-z0-9_.\[\]-]{0,40})", re.I)
_PARAM_BEFORE_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_.\-]{1,40})\s*(?:参数|字段|param(?:eter)?s?)", re.I)
_GAP_RE = re.compile(
    r"(?:证据缺口|evidence[\s_-]?gap|evidence_gap|缺口|gap)\s*[:：=]\s*"
    r"([^；;。\n|]{2,120})", re.I)

#: Longest-first alias table for technique normalisation.
_TECH_ALIASES: tuple[tuple[str, str], ...] = tuple(sorted({
    "sql injection": "sqli", "sql_injection": "sqli", "sql-injection": "sqli",
    "sql注入": "sqli", "sql 注入": "sqli", "sqli": "sqli", "sql_injection_error": "sqli",
    "command execution": "rce", "command_execution": "rce", "os_command": "rce",
    "命令执行": "rce", "代码执行": "rce", "rce": "rce",
    "任意文件读取": "traversal", "任意文件读": "traversal", "文件读取": "traversal",
    "路径穿越": "traversal", "目录穿越": "traversal", "path traversal": "traversal",
    "traversal": "traversal", "lfi": "traversal",
    "敏感信息泄露": "exposure", "敏感信息暴露": "exposure", "敏感信息": "exposure",
    "信息泄露": "exposure", "信息暴露": "exposure", "info leak": "exposure",
    "info_leak": "exposure", "exposure": "exposure",
    "未授权": "authz", "越权": "authz", "权限": "authz", "authorization": "authz",
    "unauthorized": "authz", "authz": "authz", "idor": "authz",
    "弱口令": "creds", "默认口令": "creds", "口令": "creds", "爆破": "creds",
    "brute force": "creds", "brute_force": "creds", "brute": "creds", "creds": "creds",
    "文件上传": "upload", "upload": "upload", "ssrf": "ssrf", "csrf": "csrf",
    "反序列化": "deserialize", "deserialization": "deserialize",
    "覆盖未测资产": "recon", "入口侦察": "recon", "侦察": "recon", "扫描": "recon",
    "recon": "recon", "scan": "recon", "baseline": "recon",
    "证明影响": "impact", "影响证明": "impact", "impact": "impact",
    "横向检查": "copy", "横向": "copy", "copy": "copy",
    "监督": "supervise", "supervise": "supervise",
    "verify": "verify", "复现": "verify", "验证": "verify",
}.items(), key=lambda kv: -len(kv[0])))

#: Tokens that are technique/protocol words, never a parameter name.
_PARAM_STOPWORDS = frozenset({
    "sql", "sqli", "xss", "json", "body", "get", "post", "put", "patch", "delete",
    "head", "options", "http", "https", "url", "method", "param", "parameter",
    "params", "parameters", "header", "headers", "cookie", "session", "token",
    "rce", "ssrf", "csrf", "upload", "traversal", "authz", "impact", "verify",
})


# --------------------------------------------------------------------------- #
# normalisation helpers
# --------------------------------------------------------------------------- #
def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set, frozenset)):
        return ",".join(_text(x) for x in value if _text(x))
    if isinstance(value, Mapping):
        return ",".join(f"{k}={v}" for k, v in sorted(value.items(), key=lambda kv: str(kv[0])))
    return str(value).strip()


def _clean(value: Any, limit: int = 80) -> str:
    """Collapse whitespace, remove the field separator, lowercase, clip."""
    out = " ".join(_text(value).replace("|", "/").split()).lower()
    if limit <= 0:
        return ""
    return out if len(out) <= limit else out[: max(0, limit - 1)].rstrip() + "…"


def _split_tokens(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set, frozenset)):
        raw = [_text(x) for x in value]
    else:
        raw = re.split(r"[,，;；\s]+", _text(value))
    return [x.strip() for x in raw if x and x.strip()]


def _technique(value: Any, summary: str = "") -> str:
    raw = _text(value).strip()
    if raw:
        low = raw.lower()
        for alias, canon in _TECH_ALIASES:
            if alias in low:
                return canon
        return _clean(raw, 28)
    low = str(summary or "").lower()
    for alias, canon in _TECH_ALIASES:
        if alias in low:
            return canon
    return ""


def _method(value: Any, summary: str = "") -> str:
    explicit = [m.upper() for m in _METHOD_RE.findall(_text(value))]
    if explicit:
        return ",".join(sorted(dict.fromkeys(explicit))[:2])
    found = [m.upper() for m in _METHOD_RE.findall(str(summary or ""))]
    # "GET /path" is a method; a bare English verb "post" in prose is too, but
    # dedupe only uses it together with an endpoint/parameter/gap.
    return ",".join(sorted(dict.fromkeys(found))[:2])


def _target(value: Any, summary: str = "") -> str:
    raw = _text(value).strip()
    if raw:
        m = _URL_RE.search(raw)
        if m:
            with contextlib.suppress(Exception):
                return urlsplit(m.group(0)).netloc.lower()
        if raw.startswith("//"):
            return raw[2:].split("/", 1)[0].lower()
        return _clean(raw, 72)
    text = str(summary or "")
    m = _URL_RE.search(text)
    if m:
        with contextlib.suppress(Exception):
            return urlsplit(m.group(0)).netloc.lower()
    m2 = _IP_RE.search(text)
    if m2:
        return m2.group(0).lower()
    return ""


def _endpoint(value: Any, summary: str = "") -> str:
    if isinstance(value, (list, tuple, set, frozenset)):
        found: list[str] = []
        for item in value:
            part = _endpoint(item, "")
            if part:
                found.extend(x for x in part.split(",") if x and x not in found)
        return ",".join(sorted(found)[:3])
    raw = _text(value).strip()
    candidates: list[str] = []
    source = raw or str(summary or "")
    if raw:
        m = _URL_RE.search(raw)
        if m:
            with contextlib.suppress(Exception):
                p = urlsplit(m.group(0)).path
                if p:
                    candidates.append(p)
            raw = raw.replace(m.group(0), " ")
        # Query-string values are *parameter values*, not separate endpoints.
        raw = re.sub(r"\?[^\s]*", " ", raw)
        if raw.startswith("/"):
            candidates.append(raw)
        candidates.extend(_PATH_RE.findall(raw))
    else:
        for m in _URL_RE.finditer(source):
            with contextlib.suppress(Exception):
                p = urlsplit(m.group(0)).path
                if p:
                    candidates.append(p)
        source = _URL_RE.sub(" ", source)
        source = re.sub(r"\?[^\s]*", " ", source)
        candidates.extend(_PATH_RE.findall(source))
    norm: list[str] = []
    for cand in candidates:
        try:
            from qsight.core import normalize as _nz

            p = _nz.path_skeleton(cand)
        except Exception:                                        # noqa: BLE001
            p = cand.split("?", 1)[0].strip().lower().rstrip(".")
        if p and p != "/" and len(p) <= 100 and p not in norm:
            norm.append(p)
    return ",".join(sorted(norm)[:3])


def _parameter(value: Any, summary: str = "") -> str:
    raw = _text(value).strip()
    if raw:
        toks = [t.strip().lower() for t in _split_tokens(raw) if t.strip()]
        toks = [re.sub(r"[^a-z0-9_.\[\]-]", "", t) for t in toks]
        toks = [t for t in sorted(dict.fromkeys(toks)) if t]
        return ",".join(toks[:4])
    text = str(summary or "")
    found: list[str] = []
    # 1) explicit query params (`?name=` / `&name=`), then `参数: name`, then
    #    `name 参数`, then `name=value`; stop at the first strategy that hits.
    #    `参数 name` must win over `name 参数`: in "GET /api/users 参数 uid" the
    #    token before 参数 is the path segment `users`, not the parameter `uid`
    #    (docs/359 regression: wrong param collapsed distinct directions).
    for rx in (_QS_PARAM_RE, _PARAM_WORD_RE, _PARAM_BEFORE_RE, _ASSIGN_RE):
        for m in rx.finditer(text):
            tok = str(m.group(1) or "").strip().lower().strip("`'\"")
            tok = tok.strip(".,;:，。；：")
            if not tok or tok in _PARAM_STOPWORDS:
                continue
            if tok not in found:
                found.append(tok)
        if found:
            break
    return ",".join(sorted(found)[:4])


def _evidence_gap(value: Any, summary: str = "", item: Mapping[str, Any] | None = None) -> str:
    raw = _text(value).strip()
    if raw:
        return _clean(raw, 80)
    it = item if isinstance(item, Mapping) else {}
    for key in ("evidence_gap", "evidence_gap_id", "gap", "gap_id", "gap_type"):
        val = _text(it.get(key)).strip()
        if val:
            return _clean(val, 80)
    for key in ("hypothesis_id", "hypothesis"):
        val = _text(it.get(key)).strip()
        if val:
            return _clean(f"hyp:{val}", 80)
    m = _GAP_RE.search(str(summary or ""))
    if m:
        return _clean(m.group(1), 80)
    return ""


_ITEM_TARGET_KEYS = ("target", "targets", "host", "hostport", "netloc", "domain")
_ITEM_ENDPOINT_KEYS = ("endpoint", "endpoints", "url", "path", "route", "route_path",
                       "endpoint_path")
_ITEM_PARAM_KEYS = ("parameter", "param", "parameters", "params", "parameter_name",
                    "param_name", "field")
_ITEM_METHOD_KEYS = ("method", "http_method", "verb")
_ITEM_TECH_KEYS = ("technique", "tactic", "vulnclass", "vuln_class", "vulnerability_class")
_ITEM_GAP_KEYS = ("evidence_gap", "evidence_gap_id", "gap", "gap_id", "gap_type")


def _first(item: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for k in keys:
        if k in item and item.get(k) not in (None, "", [], ()):
            return item.get(k)
    return ""


def dedupe_fields(summary: str = "", item: Mapping[str, Any] | None = None, **overrides: Any) -> dict[str, str]:
    """Return the six normalised components + derived ``key`` (pure)."""
    it = dict(item) if isinstance(item, Mapping) else {}
    text = str(summary or "")
    target = overrides.get("target") or _first(it, _ITEM_TARGET_KEYS)
    endpoint = overrides.get("endpoint") or _first(it, _ITEM_ENDPOINT_KEYS)
    parameter = overrides.get("parameter") or _first(it, _ITEM_PARAM_KEYS)
    method = overrides.get("method") or _first(it, _ITEM_METHOD_KEYS)
    technique = overrides.get("technique") or _first(it, _ITEM_TECH_KEYS)
    gap = overrides.get("evidence_gap") or _first(it, _ITEM_GAP_KEYS) or it.get("hypothesis_id") or ""
    fields = {
        "target": _target(target, text),
        "endpoint": _endpoint(endpoint, text),
        "parameter": _parameter(parameter, text),
        "method": _method(method, text),
        "technique": _technique(technique, text),
        "evidence_gap": _evidence_gap(gap, text, it),
    }
    fields["key"] = _make_key(fields)
    return fields


def _make_key(fields: Mapping[str, Any]) -> str:
    # Require a direction-specific component: generic "target + technique" alone
    # must not collapse unrelated probing.
    if not (fields.get("endpoint") or fields.get("parameter") or fields.get("evidence_gap")):
        return ""
    return "|".join(str(fields.get(f) or "") for f in DEDUPE_FIELDS)


def dedupe_key(summary: str = "", *, target: Any = "", endpoint: Any = "", parameter: Any = "",
               method: Any = "", technique: Any = "", evidence_gap: Any = "",
               item: Mapping[str, Any] | None = None) -> str:
    """Build the canonical six-field key (``""`` when too generic)."""
    fields = dedupe_fields(summary, item, target=target, endpoint=endpoint, parameter=parameter,
                           method=method, technique=technique, evidence_gap=evidence_gap)
    return str(fields["key"] or "")


def key_from_item(item: Any, summary: str = "") -> str:
    """Planner-item convenience (never raises)."""
    try:
        fields = dedupe_fields(summary, item if isinstance(item, Mapping) else None)
        return str(fields.get("key") or "")
    except Exception:                                            # noqa: BLE001
        return ""


intent_dedupe_key = dedupe_key
dedupe_key_for_item = key_from_item


# --------------------------------------------------------------------------- #
# ledger
# --------------------------------------------------------------------------- #
def _payload_of(row: Any) -> dict[str, Any]:
    raw = row.get("payload") if isinstance(row, Mapping) else None
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            import json

            got = json.loads(raw)
            if isinstance(got, Mapping):
                return dict(got)
    return {}


def _clip(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


async def _intent_rows(store: Any, task_id: str, *, limit: int = 2000) -> list[dict[str, Any]]:
    tid = str(task_id or "").strip()
    if not tid or store is None:
        return []
    try:
        rows = await store._fetchall(
            "SELECT id, state, summary, detail, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent' ORDER BY id DESC LIMIT ?", (tid, int(limit)))
        return [dict(r) for r in rows or []]
    except Exception:                                            # noqa: BLE001
        pass
    try:
        nodes = await store.list_nodes(tid, kind="intent", limit=int(limit))
        return [dict(n) for n in (nodes or []) if isinstance(n, Mapping)]
    except Exception:                                            # noqa: BLE001
        return []


def _node_key(row: Mapping[str, Any]) -> str:
    payload = _payload_of(row)
    stored = str(payload.get("dedupe_key") or "").strip()
    if stored:
        return stored
    return key_from_item(payload, str(row.get("summary") or ""))


async def load_ledger(store: Any, task_id: str, *, nodes: Iterable[Any] | None = None,
                      max_nodes: int = 2000) -> dict[str, Any]:
    """Snapshot intents into key maps used by the planner dispatch gate."""
    tid = str(task_id or "").strip()
    if nodes is None:
        rows = await _intent_rows(store, tid, limit=max_nodes)
    else:
        rows = [dict(n) if isinstance(n, Mapping) else n for n in nodes]
    active: dict[str, dict[str, Any]] = {}
    blocked: dict[str, dict[str, Any]] = {}
    closed: dict[str, dict[str, Any]] = {}
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        iid = int(raw.get("id") or 0)
        if iid <= 0:
            continue
        state = str(raw.get("state") or "").strip().lower()
        payload = _payload_of(raw)
        key = _node_key(raw)
        if not key:
            continue
        entry = {
            "id": iid,
            "state": state or "open",
            "summary": _clip(raw.get("summary"), 140),
            "dedupe_key": key,
            "reason": str(payload.get("gate_cancelled") or payload.get("blocked_kind")
                          or payload.get("paused_by") or "")[:80],
        }
        if state in ACTIVE_STATES:
            active.setdefault(key, entry)
        elif state in BLOCKED_STATES:
            blocked.setdefault(key, entry)
        elif state in CLOSED_STATES:
            closed.setdefault(key, entry)
        elif payload.get("gate_cancelled"):
            # unknown state but a gate explicitly cancelled it → treat as closed.
            closed.setdefault(key, entry)
    return {
        "task_id": tid,
        "active": active,
        "blocked": blocked,
        "closed": closed,
        "counts": {"active": len(active), "blocked": len(blocked), "closed": len(closed)},
    }


def duplicate_of(ledger: Mapping[str, Any] | None, key: Any) -> dict[str, Any] | None:
    """Return the occupying intent when ``key`` is active / blocked / closed."""
    k = str(key or "").strip()
    if not k or not isinstance(ledger, Mapping):
        return None
    for bucket, kind, title, hint in (
        ("active", "active", "跳过重复意图（同目标/端点/参数/方法/技术/证据缺口）",
         "已在途"),
        ("blocked", "blocked", "已 blocked 方向不再重派",
         "与 blocked 意图同键；请换手段/换目标或补新证据缺口"),
        ("closed", "closed", "已关闭方向不再重派",
         "与已关闭/取消意图同键；请换手段/换目标或补新证据缺口"),
    ):
        hit = (ledger.get(bucket) or {}).get(k)
        if isinstance(hit, Mapping):
            return {
                "kind": kind,
                "id": int(hit.get("id") or 0),
                "state": str(hit.get("state") or ""),
                "title": title,
                "detail": f"{hint} #{hit.get('id')} [{hit.get('state')}]：{_clip(hit.get('summary'), 80)}",
                "dedupe_key": k,
            }
    return None


def note_created(ledger: dict[str, Any] | None, intent_id: Any, key: Any, *,
                 state: str = "open", summary: str = "") -> dict[str, Any]:
    """Keep the in-round ledger current after a new intent is written (mutates + returns)."""
    out = ledger if isinstance(ledger, dict) else {"active": {}, "blocked": {}, "closed": {}, "counts": {}}
    k = str(key or "").strip()
    iid = int(intent_id or 0)
    if k and iid > 0:
        active = out.setdefault("active", {})
        active[k] = {"id": iid, "state": state or "open", "summary": _clip(summary, 140),
                     "dedupe_key": k, "reason": ""}
        counts = out.setdefault("counts", {})
        counts["active"] = len(active)
    return out


async def remember_intent(store: Any, intent_id: Any, key: Any, *,
                          item: Mapping[str, Any] | None = None,
                          summary: str = "",
                          fields: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Persist ``payload.dedupe_key`` (+ components) on an existing intent node."""
    iid = int(intent_id or 0)
    k = str(key or "").strip()
    if iid <= 0 or not k:
        return {"intent_id": iid, "dedupe_key": ""}
    try:
        node = await store.get_node(iid) or {}
    except Exception:                                            # noqa: BLE001
        node = {}
    payload = _payload_of(node)
    payload["dedupe_key"] = k
    flds = dict(fields) if isinstance(fields, Mapping) else {
        x: y for x, y in dedupe_fields(summary, item).items() if x != "key"
    }
    payload["dedupe_fields"] = {x: str(flds.get(x) or "") for x in DEDUPE_FIELDS}
    with contextlib.suppress(Exception):
        await store.update_node(iid, payload=payload)
    return {"intent_id": iid, "dedupe_key": k, "dedupe_fields": payload["dedupe_fields"]}


# --------------------------------------------------------------------------- #
# cancellation reason statistics
# --------------------------------------------------------------------------- #
def classify_cancellation(reason: Any, *, payload: Mapping[str, Any] | None = None,
                          state: str = "") -> str:
    """Bucket one free-text reason into duplicate/budget/mainline/error/... ."""
    p = payload if isinstance(payload, Mapping) else {}
    parts = [str(reason or ""), str(p.get("gate_cancelled") or ""),
             str(p.get("blocked_kind") or ""), str(p.get("paused_by") or ""),
             str(p.get("workflow_block") or "")[:80]]
    txt = " ".join(x for x in parts if x).lower()
    if not txt and state:
        txt = str(state).lower()
    if any(k in txt for k in ("duplicate", "merged", "repeat", "same_dir", "重复", "同义", "合并")):
        return "duplicate"
    if any(k in txt for k in ("budget", "quota", "cap_", "cap ", "low_value", "limit",
                              "预算", "配额", "上限", "低价值")):
        return "budget"
    if any(k in txt for k in ("mainline", "sequence", "phase", "stage", "主线", "阶段")):
        return "mainline"
    if any(k in txt for k in ("error", "fail", "exception", "timeout", "crash", "错误", "失败",
                              "超时", "异常")):
        return "error"
    if any(k in txt for k in ("user", "manual", "operator", "killed", "stopped", "用户", "人工",
                              "停止")):
        return "user"
    if any(k in txt for k in ("expired", "ttl", "过期")):
        return "expiry"
    if any(k in txt for k in ("rule", "gate", "scope", "closed", "判死", "封闭", "越界", "门禁",
                              "规则", "workflow")):
        return "gate"
    return "other"


def _reason_of(row: Mapping[str, Any], payload: Mapping[str, Any], *, state: str) -> str:
    for key in ("gate_cancelled", "blocked_kind", "paused_by"):
        val = str(payload.get(key) or "").strip()
        if val:
            return val[:80]
    detail = " ".join(str(row.get("detail") or "").split())
    if detail:
        # keep only a short machine-ish prefix / first sentence
        return _clip(detail.split("\n", 1)[0], 80)
    return state or "unspecified"


def _bucket(rows: list[dict[str, Any]], *, state: str) -> dict[str, Any]:
    by_reason: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    for row in rows:
        payload = _payload_of(row)
        reason = _reason_of(row, payload, state=str(row.get("state") or state))
        cat = classify_cancellation(reason, payload=payload, state=str(row.get("state") or ""))
        by_reason[reason] += 1
        by_category[cat] += 1
    return {
        "total": len(rows),
        "by_reason": dict(by_reason.most_common()),
        "by_category": {k: int(v) for k, v in sorted(by_category.items())},
    }


async def cancellation_stats(store: Any, task_id: str, *,
                             nodes: Iterable[Any] | None = None) -> dict[str, Any]:
    """Group intents by state and by cancellation/block reason + category."""
    tid = str(task_id or "").strip()
    rows = [dict(n) if isinstance(n, Mapping) else n for n in nodes] if nodes is not None \
        else await _intent_rows(store, tid, limit=2000)
    rows = [r for r in rows if isinstance(r, dict)]
    by_state = Counter(str(r.get("state") or "unknown") for r in rows)
    cancelled = [r for r in rows if str(r.get("state") or "") in ("cancelled", "canceled")]
    blocked = [r for r in rows if str(r.get("state") or "") == "blocked"]
    paused = [r for r in rows if str(r.get("state") or "") == "paused"]
    gate_cancelled = [r for r in rows if str(_payload_of(r).get("gate_cancelled") or "").strip()]
    return {
        "total_intents": len(rows),
        "by_state": dict(by_state.most_common()),
        "cancelled": _bucket(cancelled, state="cancelled"),
        "blocked": _bucket(blocked, state="blocked"),
        "paused": _bucket(paused, state="paused"),
        "gate_cancelled": _bucket(gate_cancelled, state="cancelled"),
    }


def render_cancellation_report(stats: Mapping[str, Any] | None) -> str:
    """Compact human/CLI report for cancellation statistics."""
    s = stats if isinstance(stats, Mapping) else {}
    if not s:
        return ""
    lines = ["## 意图取消/阻塞原因（docs/359 P1-2）"]
    by_state = s.get("by_state") if isinstance(s.get("by_state"), Mapping) else {}
    if by_state:
        lines.append("- 状态分布：" + " ｜ ".join(f"{k} {v}" for k, v in by_state.items()))

    def _fmt(label: str, sec: Any) -> None:
        b = sec if isinstance(sec, Mapping) else {}
        total = int(b.get("total") or 0)
        cats = b.get("by_category") if isinstance(b.get("by_category"), Mapping) else {}
        reasons = b.get("by_reason") if isinstance(b.get("by_reason"), Mapping) else {}
        cat_txt = "、".join(f"{_CATEGORY_LABELS.get(k, k)} {v}" for k, v in cats.items()) or "无"
        lines.append(f"- {label} **{total}** 条：{cat_txt}")
        if reasons:
            top = list(reasons.items())[:6]
            lines.append("  - 原因：" + "；".join(f"`{k}` ×{v}" for k, v in top))

    _fmt("已取消(cancelled)", s.get("cancelled"))
    _fmt("已阻塞(blocked)", s.get("blocked"))
    _fmt("被门禁取消（含 blocked 上的 gate_cancelled）", s.get("gate_cancelled"))
    _fmt("已暂停(paused)", s.get("paused"))
    return "\n".join(lines)
