"""Oracle Lab hard gate: blind-oracle controls before batch extraction.

This is the runtime side of ``core/oracle_lab.py``.  It is deliberately
generic (no challenge names, flags, endpoints or file names baked in):

* detect blind-oracle / per-character extraction patterns in ``bash`` and
  ``http_request`` arguments;
* require a *recent, stable* positive/negative repeated control recorded by the
  ``run_oracle`` tool for the same target (task_memo, so it survives intents);
* block missing / unstable controls and hand back auto-generated
  fixed-prefix / base64 / hex extraction specs;
* never make scope or egress decisions itself.  ``run_oracle`` probes go
  through the ordinary ``http_request`` / ``bash`` closures, and the gate
  steps aside when the normal scope/egress path would deny or ask for approval.

State lives in ``ctx.task_memo["oracle_lab"]`` (in-memory, per task).  A task
restart / resume therefore requires fresh controls: fail-closed.
"""
from __future__ import annotations

import json
import hashlib
import re
import time
from typing import Any, Awaitable, Callable

from qsight.core import oracle_auto as _oa
from qsight.core import oracle_lab as _ol

ORACLE_MEMO_KEY = "oracle_lab"
ORACLE_CACHE_KEY = "oracle_cache"
ORACLE_TTL_S = 3600
#: A cached result is only replayed while its stable gate record would still be
#: valid.  After that the same plan is allowed to control-probe again.
ORACLE_CACHE_TTL_S = ORACLE_TTL_S
ORACLE_CACHE_MAX = 64
_CACHE_OUTPUT_LIMIT = 4000
MIN_REPEATS = 3
MAX_REPEATS = 5
DEFAULT_TARGET = "/flag"

#: Transaction routes that can carry a blind oracle payload.
GATED_TOOLS = ("bash", "http_request")

#: Actions handled by the oracle_auto runtime bridge (``run_oracle(action=...)``).
_AUTO_ACTIONS = ("auto", "plan", "run", "validate", "extract", "chunk", "apply",
                 "status", "reset")

#: Primitives that compare / slice / time-probe a hidden value.  Everything
#: here is an *extraction oracle* primitive, not a vulnerability signature.
_BLIND_EXTRACT_RE = re.compile(
    r"\bsubstr(?:ing)?\s*\("
    r"|\bascii\s*\("
    r"|\bord\s*\("
    r"|\bchar\s*\("
    r"|\b(?:sleep|pg_sleep|benchmark)\s*\("
    r"|\bcase\s+when\b"
    r"|\bgrep\s+-(?:[A-Za-z]*q[A-Za-z]*|[A-Za-z]*F[A-Za-z]*)\b"
    r"|\bcmp\s+-s\b"
    r"|\bcut\s+-[A-Za-z]*c\b"
    r"|\bhead\s+-c\b"
    r"|\btail\s+-c\b"
    r"|\bdd\b[^\n]*\bskip="
    r"|\bawk\b[^\n]*\bsubstr\b"
    r"|\b(?:xxd|base64|od)\b[^\n|]*\|\s*(?:grep|cmp|cut|head|tail|awk|sed)\b"
    r"|\bif\s+\["
    r"|\[\[\s[^\]]*(?:==|!=|=)"
    r"|(?:^|[;&\s])test\s+(?:[\"'$(-])[^\n]*(?:=|-eq|-ne)\b"
    r"|\bif\s+[^\n]*(?:==|!=|<=|>=)"
    r"|\bassert\s+"
    r"|\bin\s+[A-Za-z_][\w.]*\.(?:text|content|body|output)\b"
    r"|&&\s*echo\b|\|\|\s*echo\b",
    re.IGNORECASE,
)

#: HTTP bodies/URLs can legitimately contain source code or prose.  Require a
#: concrete blind predicate (SQL function / shell comparison / time primitive)
#: there; generic ``if x == y`` / ``assert`` / ``in r.text`` patterns only
#: count inside bash scripts (where a loop makes them an extraction batch).
_HTTP_ORACLE_RE = re.compile(
    r"\bsubstr(?:ing)?\s*\("
    r"|\bascii\s*\("
    r"|\bord\s*\("
    r"|\bchar\s*\("
    r"|\b(?:sleep|pg_sleep|benchmark)\s*\("
    r"|\bcase\s+when\b"
    r"|\bgrep\s+-(?:[A-Za-z]*q[A-Za-z]*|[A-Za-z]*F[A-Za-z]*)\b"
    r"|\bcmp\s+-s\b"
    r"|\bcut\s+-[A-Za-z]*c\b"
    r"|\bhead\s+-c\b"
    r"|\btail\s+-c\b"
    r"|\bdd\b[^\n]*\bskip="
    r"|\bawk\b[^\n]*\bsubstr\b"
    r"|\b(?:xxd|base64|od)\b[^\n|]*\|\s*(?:grep|cmp|cut|head|tail|awk|sed)\b"
    r"|\bif\s+\["
    r"|\[\[\s[^\]]*(?:==|!=|=)"
    r"|(?:^|[;&\s])test\s+(?:[\"'$(-])[^\n]*(?:=|-eq|-ne)\b"
    r"|&&\s*echo\b|\|\|\s*echo\b",
    re.IGNORECASE,
)

#: Strong blind predicates: enough to gate a *single* network probe.
_STRONG_PRED_RE = re.compile(
    r"\bsubstr(?:ing)?\s*\(|\bascii\s*\(|\bord\s*\(|\bchar\s*\("
    r"|\b(?:sleep|pg_sleep|benchmark)\s*\(|\bsleep\s+\d+(?:\.\d+)?\b"
    r"|\bwaitfor\s+delay\b|\bcase\s+when\b",
    re.IGNORECASE,
)

#: Loop / batch structure (shell or inline Python scripts).
_LOOP_RE = re.compile(
    r"\bfor\s+\w+\s+in\b|\bwhile\s+|\buntil\s+|\bxargs\b|\bparallel\b"
    r"|\bseq\s+(?:-[\w-]+\s+)*\d"
    r"|\{\s*[A-Za-z0-9_]+\s*\.\.\s*[A-Za-z0-9_]+\s*\}"
    r"|\bfor\s+\w+\s+in\s+range\s*\(",
    re.IGNORECASE,
)

#: Network / remote-probe primitives (used to separate batch extraction from a
#: local text-processing loop).
_NET_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|socat|telnet|openssl\s+s_client)\b"
    r"|https?://"
    r"|\brequests\s*\.\s*(?:get|post|put|patch|delete|request|Session)\b"
    r"|\burllib\.request\b|\burlopen\b|\bhttpx\s*\.|\bhttp\.client\b|\bsocket\b",
    re.IGNORECASE,
)
#: Actual network *calls* (URL literals don't count toward the batch probe count).
_NET_CALL_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|socat|telnet|openssl\s+s_client)\b"
    r"|\brequests\s*\.\s*(?:get|post|put|patch|delete|request|Session)\b"
    r"|\burllib\.request\b|\burlopen\b|\bhttpx\s*\.|\bhttp\.client\b|\bsocket\b",
    re.IGNORECASE,
)

_URL_HOST_RE = re.compile(r"https?://([^/\s'\"<>]+)", re.IGNORECASE)
_BARE_HOSTPORT_RE = re.compile(
    r"(?<![\w.-])((?:localhost|(?:[a-z0-9-]+\.)+[a-z0-9-]+|(?:\d{1,3}\.){3}\d{1,3}):\d{2,5})(?![\w.-])",
    re.IGNORECASE,
)
_NORM_MS_RE = re.compile(r"\b\d+\s*ms\b")
_NORM_ID_RE = re.compile(r"\bexchange#\d+\b|@(?:x|t|a):\d+\b")
_DENY_PREFIXES = (
    "[拒绝]", "[只读安全模式]", "[审批未通过]", "[越界", "[目标已达成]",
    "ERROR: 需要", "ERROR: 参数", "ERROR: 缺少", "ERROR: 缺参数",
    "ERROR: missing", "ERROR: invalid", "ERROR: url",
)


# --------------------------------------------------------------------------- #
# argument / detection helpers
# --------------------------------------------------------------------------- #
def _text_of(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except Exception:                                            # noqa: BLE001
        return str(value)


def _http_targets(args: dict) -> list[str]:
    """URL literals present in an http_request call (url + urls list)."""
    out: list[str] = []
    url = str(args.get("url") or "").strip()
    if url:
        out.append(url)
    urls = args.get("urls") or []
    if isinstance(urls, str):
        urls = [urls]
    if isinstance(urls, (list, tuple)):
        out += [str(u or "").strip() for u in urls if str(u or "").strip()]
    return out


def _http_scope_text(args: dict) -> str:
    parts = list(_http_targets(args))
    for key in ("body", "json", "compare_with", "headers"):
        if args.get(key) not in (None, "", {}, []):
            parts.append(_text_of(args.get(key)))
    return "\n".join(parts)


def _detect_bash(command: str) -> dict | None:
    cmd = str(command or "")
    if not cmd.strip():
        return None
    m = _BLIND_EXTRACT_RE.search(cmd)
    if not m:
        return None
    loop = bool(_LOOP_RE.search(cmd))
    net = bool(_NET_RE.search(cmd))
    probes = len(_NET_CALL_RE.findall(cmd))
    strong = bool(_STRONG_PRED_RE.search(cmd))
    batch = loop or probes >= 2
    # A local loop of comparison/extraction commands is a batch oracle.  A
    # single network probe is gated only when it carries a strong blind
    # predicate (substr/ascii/sleep/...), so a plain `curl | grep -qF ok`
    # health check is not misclassified.
    if not (batch or (net and strong)):
        return None
    return {
        "tool": "bash", "code": "blind_oracle_bash", "match": m.group(0)[:70],
        "loop": loop, "net": net, "probes": probes, "strong": strong,
        "batch": batch,
    }


def _detect_http(blob: str) -> dict | None:
    text = str(blob or "")
    if not text.strip():
        return None
    m = _HTTP_ORACLE_RE.search(text)
    if not m:
        return None
    return {
        "tool": "http_request", "code": "blind_oracle_http", "match": m.group(0)[:70],
        "loop": bool(_LOOP_RE.search(text)), "net": True,
        "probes": len(_NET_CALL_RE.findall(text)), "strong": bool(_STRONG_PRED_RE.search(text)),
        "batch": bool(_LOOP_RE.search(text)),
    }


def detect(tool: str, args: dict) -> dict | None:
    """Return detection details when ``args`` looks like a blind oracle batch."""
    args = args if isinstance(args, dict) else {}
    if tool == "bash":
        return _detect_bash(str(args.get("command") or ""))
    if tool == "http_request":
        return _detect_http(_http_scope_text(args))
    return None


def _hosts_from_text(text: str) -> set[str]:
    hosts: set[str] = set()
    for m in _URL_HOST_RE.finditer(str(text or "")):
        host = m.group(1).split("@")[-1].strip().rstrip(".,;)]}").lower()
        if host:
            hosts.add(host)
    for m in _BARE_HOSTPORT_RE.finditer(str(text or "")):
        hosts.add(m.group(1).lower())
    return hosts


def _gate_scopes(tool: str, args: dict) -> set[str]:
    if tool == "http_request":
        text = "\n".join(_http_targets(args))
    else:
        text = str(args.get("command") or "")
    return _hosts_from_text(text) or {"local"}


# --------------------------------------------------------------------------- #
# task_memo state
# --------------------------------------------------------------------------- #
def _task_memo(ctx: Any) -> dict | None:
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        tm = extra.get("task_memo")
        if isinstance(tm, dict):
            return tm
    return None


def _ctx_session(ctx: Any) -> str:
    """Stable session identity used by both the gate and oracle_auto runtime."""
    sid = str(getattr(ctx, "session_id", "") or getattr(ctx, "task_id", "") or "").strip()
    if not sid:
        extra = getattr(ctx, "extra", None)
        if isinstance(extra, dict):
            sid = str(extra.get("task_id") or extra.get("session_id") or "").strip()
    return sid or "local"


def _current_auto_plan(ctx: Any) -> dict | None:
    """The task's current, intact oracle_auto plan (or ``None``)."""
    memo = _task_memo(ctx)
    st = memo.get("oracle_auto") if isinstance(memo, dict) else None
    if not isinstance(st, dict):
        return None
    plan = st.get("plan")
    if not isinstance(plan, dict):
        return None
    if str(plan.get("session_id") or "") != _ctx_session(ctx):
        return None
    if not _oa.verify_epoch(plan.get("epoch"), plan.get("session_id", ""),
                            plan.get("target", ""), plan.get("target_epoch", "")):
        return None
    return plan


def plan_hash(plan: Any) -> str:
    """Content hash of an oracle_auto plan (target+predicate+controls)."""
    return _oa.plan_hash(plan if isinstance(plan, dict) else {})


def oracle_fingerprint(*, session_id: Any, epoch: Any, target: Any,
                       predicate: Any, plan_hash: Any) -> str:
    return _oa.oracle_fingerprint(session_id=session_id, epoch=epoch, target=target,
                                  predicate=predicate, plan_hash=plan_hash)


def _binding_target(kind: str, *, url: Any = "", template: Any = "",
                    positive: Any = "", negative: Any = "", target: Any = "") -> str:
    """Host (http) or target path (bash) used for epoch/fingerprint binding."""
    if kind == "http":
        hosts = _hosts_from_text("\n".join([
            str(url or ""), str(template or ""), str(positive or ""),
            str(negative or ""),
        ]))
        hosts.discard("local")
        if hosts:
            return sorted(hosts)[0]
        return str(url or target or "http")
    return str(target or "/flag")


def control_plan_hash(
    *,
    session_id: Any,
    oracle_type: Any,
    predicate: Any,
    positive: Any,
    negative: Any,
    match: Any = "",
    template: Any = "",
    url: Any = "",
    method: Any = "GET",
    headers: Any = None,
    body: Any = "",
    credential_id: Any = 0,
    timeout_s: Any = 30,
    repeats: Any = 3,
    prefix: Any = "",
    target: Any = "",
    characters: Any = "",
    target_epoch: Any = "",
) -> str:
    """Stable hash of a single-run (action=control) oracle request.

    Cache key and gate fingerprint must change whenever the controls/payloads
    change; only timestamps and transport-observable results are excluded.
    """
    payload = {
        "kind": "oracle.control",
        "v": 1,
        "session_id": str(session_id or ""),
        "oracle_type": str(oracle_type or "http"),
        "predicate": str(predicate or ""),
        "positive": str(positive or ""),
        "negative": str(negative or ""),
        "match": str(match or ""),
        "template": str(template or ""),
        "url": str(url or ""),
        "method": str(method or "GET").upper(),
        "headers": dict(headers or {}) if isinstance(headers, dict) else {},
        "body": str(body or ""),
        "credential_id": int(credential_id or 0),
        "timeout_s": int(timeout_s or 30),
        "repeats": int(repeats or 0),
        "prefix": str(prefix or ""),
        "target": str(target or ""),
        "characters": str(characters or ""),
        "target_epoch": str(target_epoch or ""),
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)
    return "och_" + hashlib.sha256(blob.encode("utf-8", "ignore")).hexdigest()[:24]


def plan_binding(plan: Any, transport: Any = None) -> dict[str, str]:
    """Fingerprint/epoch/session binding for an oracle_auto plan."""
    plan = plan if isinstance(plan, dict) else {}
    sid = str(plan.get("session_id") or "")
    target = str(plan.get("target") or "")
    predicate = str(plan.get("predicate") or "")
    epoch = str(plan.get("epoch") or "")
    p_hash = _oa.plan_hash(plan)
    return {
        "session_id": sid,
        "target": target,
        "target_epoch": str(plan.get("target_epoch") or ""),
        "predicate": predicate,
        "epoch": epoch,
        "plan_hash": p_hash,
        "fingerprint": _oa.oracle_fingerprint(
            session_id=sid, epoch=epoch, target=target, predicate=predicate,
            plan_hash=p_hash),
    }


def _fill_legacy_binding(ctx: Any, record: dict) -> dict:
    """Bind a legacy/hand-built record before it enters the gate ledger.

    Records created by the runtime already carry all binding fields.  Older
    callers/tests may append a plain dict through :func:`record_oracle`; we
    derive the same session/epoch/fingerprint here so the gate can still
    enforce binding fail-closed for anything written directly to the memo.
    Partially bound records are left untouched (and will be rejected by the
    gate) so a forged/stale fingerprint cannot be repaired silently.
    """
    if record.get("fingerprint") or record.get("plan_hash"):
        return record
    sid = str(record.get("session_id") or "") or _ctx_session(ctx)
    scopes = [str(x) for x in (record.get("scopes") or []) if str(x)]
    target = str(record.get("target") or "")
    target_epoch = str(record.get("target_epoch") or "")
    auto_plan = _current_auto_plan(ctx)
    if auto_plan is not None and not target:
        state = _task_memo(ctx).get("oracle_auto") or {}
        state_scopes = {str(x) for x in (state.get("scopes") or []) if str(x)}
        if not scopes or not state_scopes or (set(scopes) & state_scopes):
            target = str(auto_plan.get("target") or "")
            target_epoch = str(auto_plan.get("target_epoch") or "")
    if not target:
        hosts = [x for x in scopes if x != "local"]
        target = hosts[0] if hosts else "local"
    epoch = str(record.get("epoch") or "")
    if not epoch:
        try:
            epoch = _oa.make_epoch(sid, target, target_epoch)
        except ValueError:
            epoch = ""
    p_hash = control_plan_hash(
        session_id=sid,
        oracle_type=record.get("oracle_type") or "",
        predicate=record.get("predicate") or "",
        positive="", negative="",
        match=record.get("match") or "",
        template=record.get("template") or "",
        repeats=record.get("repeats") or 0,
        target=target, target_epoch=target_epoch,
    )
    record.update({
        "session_id": sid,
        "target": target,
        "target_epoch": target_epoch,
        "epoch": epoch,
        "plan_hash": p_hash,
        "fingerprint": _oa.oracle_fingerprint(
            session_id=sid, epoch=epoch, target=target,
            predicate=record.get("predicate") or "", plan_hash=p_hash),
    })
    return record


def _record_binding_ok(record: dict, current_session: str) -> tuple[bool, str]:
    """Verify a record's session/epoch/fingerprint binding (fail closed)."""
    sid = str(record.get("session_id") or "")
    if not sid:
        return False, "缺少 session_id"
    if sid != current_session:
        return False, "session 不匹配"
    target = str(record.get("target") or "")
    if not target:
        return False, "缺少 target"
    p_hash = str(record.get("plan_hash") or "")
    fingerprint = str(record.get("fingerprint") or "")
    if not p_hash or not fingerprint:
        return False, "缺少 plan_hash/fingerprint"
    epoch = str(record.get("epoch") or "")
    if not epoch or not _oa.verify_epoch(epoch, sid, target,
                                         record.get("target_epoch", "")):
        return False, "epoch 不匹配"
    expected = _oa.oracle_fingerprint(
        session_id=sid, epoch=epoch, target=target,
        predicate=record.get("predicate") or "", plan_hash=p_hash)
    if fingerprint != expected:
        return False, "fingerprint 不匹配"
    return True, ""


def _oracle_state(ctx: Any, *, create: bool = False) -> dict:
    tm = _task_memo(ctx)
    if tm is None:
        return {}
    state = tm.get(ORACLE_MEMO_KEY)
    if not isinstance(state, dict):
        if not create:
            return {}
        state = {}
        tm[ORACLE_MEMO_KEY] = state
    if create and not isinstance(state.get("records"), list):
        state["records"] = []
    return state


def record_oracle(ctx: Any, record: dict) -> dict | None:
    """Append a control result to task_memo (bounded) and mark it last."""
    if not isinstance(record, dict):
        return None
    _fill_legacy_binding(ctx, record)
    if not record.get("stable") and record.get("fingerprint"):
        # Fail-safe: even a direct unstable append downgrades an older stable
        # record of the same plan identity (runtime/control paths call
        # ``invalidate_stable`` explicitly as well; this is idempotent).
        invalidate_stable(
            ctx, fingerprint=record.get("fingerprint"),
            plan_hash=record.get("plan_hash") or "",
            session_id=record.get("session_id") or "",
            target=record.get("target") or "",
            predicate=record.get("predicate") or "",
            reason="later same-plan unstable record appended",
            now=record.get("at"))
    state = _oracle_state(ctx, create=True)
    if not state:
        return None
    recs = state.setdefault("records", [])
    recs.append(record)
    del recs[:-30]
    state["last"] = record
    return record


def oracle_records(ctx: Any) -> list[dict]:
    state = _oracle_state(ctx)
    recs = state.get("records") if isinstance(state, dict) else None
    return [r for r in recs if isinstance(r, dict)] if isinstance(recs, list) else []


def invalidate_stable(
    ctx: Any,
    *,
    fingerprint: Any = "",
    plan_hash: Any = "",
    session_id: Any = "",
    target: Any = "",
    predicate: Any = "",
    reason: str = "",
    now: float | None = None,
) -> list[dict]:
    """Revoke/downgrade old stable records for the same plan identity.

    Called when a later run of the same plan produces an unstable result (and
    by the auto runtime before a downgrade record is appended).  Matching
    stable records get ``stable=False`` + ``classification='invalidated'`` so
    they can never open the gate again.  Legacy records that predate binding
    are matched by target/predicate when they carry no fingerprint/plan_hash.
    """
    state = _oracle_state(ctx)
    recs = state.get("records") if isinstance(state, dict) else None
    if not isinstance(recs, list):
        return []
    fp = str(fingerprint or "")
    ph = str(plan_hash or "")
    sid = str(session_id or "")
    tgt = str(target or "")
    pred = str(predicate or "")
    ts = float(time.time() if now is None else now)
    invalidated: list[dict] = []
    for record in recs:
        if not isinstance(record, dict) or not record.get("stable"):
            continue
        if record.get("invalidated") or record.get("revoked"):
            continue
        rec_session = str(record.get("session_id") or "")
        if sid and rec_session and rec_session != sid:
            continue
        matched = False
        if fp and str(record.get("fingerprint") or "") == fp:
            matched = True
        elif ph and str(record.get("plan_hash") or "") == ph:
            matched = True
        elif not record.get("fingerprint") and not record.get("plan_hash"):
            # Legacy record: only target/predicate can identify the plan.
            rec_target = str(record.get("target") or "")
            if pred and str(record.get("predicate") or "") != pred:
                continue
            if tgt and rec_target and rec_target != tgt:
                continue
            if pred or (tgt and rec_target == tgt) or (not tgt and not pred and sid
                                                       and rec_session == sid):
                matched = True
        if not matched:
            continue
        record["stable"] = False
        record["classification"] = "invalidated"
        record["invalidated"] = True
        record["revoked"] = True
        record["downgraded"] = True
        record["invalidated_at"] = ts
        record["invalidated_reason"] = str(reason or "later same-plan result was unstable")[:300]
        record["invalidated_by"] = "oracle_gate"
        invalidated.append(record)
    if invalidated and isinstance(state, dict):
        state["last"] = recs[-1] if recs else state.get("last")
        state["invalidated_count"] = int(state.get("invalidated_count") or 0) + len(invalidated)
        state["invalidated_at"] = ts
    return invalidated


def _cache_state(ctx: Any, *, create: bool = False) -> dict:
    memo = _task_memo(ctx)
    if not isinstance(memo, dict):
        return {}
    state = memo.get(ORACLE_CACHE_KEY)
    if not isinstance(state, dict):
        if not create:
            return {}
        state = {"version": 1, "entries": {}, "hits": 0, "misses": 0, "writes": 0}
        memo[ORACLE_CACHE_KEY] = state
    if create and not isinstance(state.get("entries"), dict):
        state["entries"] = {}
    return state


def cache_key(*, target: Any, predicate: Any, plan_hash: Any) -> str:
    """Dedupe key: target + predicate + plan hash (session is inside plan hash)."""
    raw = json.dumps([str(target or ""), str(predicate or ""), str(plan_hash or "")],
                     ensure_ascii=False, separators=(",", ":"))
    return "ock_" + hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:24]


def get_cached_result(
    ctx: Any, *, target: Any, predicate: Any, plan_hash: Any,
    now: float | None = None,
) -> dict | None:
    """Return a non-expired cached result for target+predicate+plan hash."""
    state = _cache_state(ctx)
    entries = state.get("entries") if isinstance(state, dict) else None
    if not isinstance(entries, dict):
        return None
    key = cache_key(target=target, predicate=predicate, plan_hash=plan_hash)
    entry = entries.get(key)
    ts = float(time.time() if now is None else now)
    if not isinstance(entry, dict):
        state["misses"] = int(state.get("misses") or 0) + 1
        return None
    try:
        age = ts - float(entry.get("at") or 0)
    except Exception:                                            # noqa: BLE001
        age = ORACLE_CACHE_TTL_S + 1
    if age > ORACLE_CACHE_TTL_S:
        entries.pop(key, None)
        state["misses"] = int(state.get("misses") or 0) + 1
        return None
    state["hits"] = int(state.get("hits") or 0) + 1
    state["last_hit_at"] = ts
    return dict(entry)


def put_cached_result(ctx: Any, entry: dict, *, now: float | None = None) -> dict | None:
    """Store one bounded result entry (keyed by target+predicate+plan hash)."""
    if not isinstance(entry, dict) or not entry.get("key"):
        return None
    state = _cache_state(ctx, create=True)
    entries = state.get("entries") if isinstance(state, dict) else None
    if not isinstance(entries, dict):
        return None
    stored = dict(entry)
    stored["at"] = float(time.time() if now is None else now)
    stored["output"] = str(stored.get("output") or "")[:_CACHE_OUTPUT_LIMIT]
    entries[str(stored["key"])] = stored
    while len(entries) > ORACLE_CACHE_MAX:
        entries.pop(next(iter(entries)), None)
    state["writes"] = int(state.get("writes") or 0) + 1
    state["last_write_at"] = stored["at"]
    return stored


def mark_cached_retry(ctx: Any, key: Any) -> bool:
    """Consume the one explicit retry allowance of a cached plan."""
    state = _cache_state(ctx)
    entries = state.get("entries") if isinstance(state, dict) else None
    if not isinstance(entries, dict):
        return False
    entry = entries.get(str(key or ""))
    if not isinstance(entry, dict) or entry.get("retry_used"):
        return False
    entry["retry_used"] = True
    entry["retry_used_at"] = time.time()
    return True


def _expired(rec: dict, *, now: float | None = None) -> bool:
    try:
        at = float(rec.get("at") or 0)
    except Exception:                                            # noqa: BLE001
        return False
    if at <= 0:                       # hand-built/legacy record without a clock
        return False
    return ((time.time() if now is None else now) - at) > ORACLE_TTL_S


def _scope_match(rec: dict, gate_scopes: set[str]) -> bool:
    if not gate_scopes:
        return True
    # A local shell command may reference the target through an env var / a
    # previous step, so any prior stable control counts.  Host-scoped requests
    # need a control recorded for the same host.
    if gate_scopes == {"local"}:
        return True
    rec_scopes = rec.get("scopes") or []
    return bool(set(str(x) for x in rec_scopes) & gate_scopes)


def _stable_enough(rec: dict) -> bool:
    return bool(rec.get("stable")
                and int(rec.get("positive_total") or 0) >= MIN_REPEATS
                and int(rec.get("negative_total") or 0) >= MIN_REPEATS)


# --------------------------------------------------------------------------- #
# block message / specs
# --------------------------------------------------------------------------- #
def _detail(det: dict) -> str:
    bits = [det.get("match") or det.get("code") or "pattern"]
    if det.get("loop"):
        bits.append("loop")
    if det.get("net"):
        bits.append("network")
    if det.get("strong"):
        bits.append("strong-predicate")
    if det.get("batch"):
        bits.append("batch")
    return " / ".join(str(x) for x in bits if x)


def _block_message(det: dict, scopes: set[str], reason: str, last: dict | None) -> str:
    spec = _ol.render_extraction_specs("PREFIX", target=DEFAULT_TARGET)
    lines = [
        f"[Oracle Lab] 已拦截：检测到盲 oracle 批量提取（{_detail(det)}），但{reason}。",
        "先做正/负重复对照，再进入批量提取（通用规则，不绑定具体题目）：",
        "  run_oracle(predicate=\"一句话判据\", oracle_type=\"http|bash\", positive=\"正对照\", negative=\"负对照\", "
        "match=\"正对照响应/输出必含、负对照必不含的固定串\", template=\"含 {payload} 的 URL/请求体/命令\", repeats=3)",
        "  · positive 每次命中、negative 每次不命中，各 ≥3 次且重复一致才算 stable；不稳定继续拦截。",
        "  · http 探针走 http_request（范围/egress 原样生效）；bash 探针走 bash（命令守卫/沙箱/审批原样生效）。",
        f"  · 仅同一目标放行（当前范围：{','.join(sorted(scopes))[:90]}；有效期 {ORACLE_TTL_S}s）。",
        "  · 自动流程：run_oracle(action=\"auto\", predicate=..., oracle_type=..., template=..., "
        "positive=..., negative=..., match=..., prefix=...) 一次完成计划+对照+记录；"
        "run_oracle(action=\"extract\", max_chunks=1) 按 chunk 自动提取并返回进度 state；"
        "action=\"status\" 查看 extraction 状态。",
        "已自动生成提取 spec（把 PREFIX 换成已知前缀、/flag 换成实际目标；run_oracle(prefix=...) 返回逐候选 match 表）：",
        spec,
    ]
    if last is not None and not _stable_enough(last):
        lines.insert(1,
                     f"  最近一次对照：positive {int(last.get('positive_ok') or 0)}/"
                     f"{int(last.get('positive_total') or 0)}，negative "
                     f"{int(last.get('negative_ok') or 0)}/{int(last.get('negative_total') or 0)}"
                     f"（{last.get('classification') or 'unknown'}）。")
    return "\n".join(lines)[:1900]


def _gate_verdict(ctx: Any, scopes: set[str]) -> tuple[bool, str, dict | None]:
    """Return (open, reason, last_record) for a set of gate scopes.

    Only a stable record whose session/epoch/fingerprint binding matches the
    current context (and, when a current oracle_auto plan exists, that plan's
    epoch) may open the gate.  Later unstable results revoke the old record
    explicitly via :func:`invalidate_stable`; legacy unbound records fail
    closed.
    """
    recs = [r for r in oracle_records(ctx) if _scope_match(r, scopes)]
    last = recs[-1] if recs else None
    if last is None:
        return False, "本目标还没有 run_oracle 正/负对照记录", None
    if _expired(last):
        return False, f"最近一次 run_oracle 对照已过期（>{ORACLE_TTL_S}s）", last
    binding_ok, binding_why = _record_binding_ok(last, _ctx_session(ctx))
    if not binding_ok:
        return (False,
                "最近一次 run_oracle 对照未绑定当前 fingerprint/epoch/session"
                f"（{binding_why}）；旧 stable 不可混用，请重新 run_oracle 对照",
                last)
    auto_plan = _current_auto_plan(ctx)
    if auto_plan is not None \
            and str(last.get("target") or "") == str(auto_plan.get("target") or ""):
        memo = _task_memo(ctx) or {}
        auto_st = memo.get("oracle_auto") if isinstance(memo, dict) else {}
        plan_scopes = {str(x) for x in ((auto_st or {}).get("scopes") or []) if str(x)}
        # Only compare epochs when the gate scope belongs to the current auto
        # plan; an unrelated target's stable control record must keep working.
        if not plan_scopes or bool(plan_scopes & set(scopes)):
            if str(last.get("epoch") or "") != str(auto_plan.get("epoch") or ""):
                return (False,
                        "最近一次对照属于旧 epoch/plan（当前 oracle_auto 计划 epoch 不同）；"
                        "旧 stable 已失效，请按当前计划重新对照",
                        last)
            if str(last.get("source") or "") == "oracle_auto" \
                    and str(last.get("fingerprint") or "") \
                    != plan_binding(auto_plan)["fingerprint"]:
                return (False,
                        "最近一次对照绑定的是旧 oracle_auto 计划 fingerprint（与当前计划不一致）；"
                        "旧 stable 不可混用，请按当前计划重新对照",
                        last)
    if not _stable_enough(last):
        if last.get("invalidated") or last.get("revoked") \
                or str(last.get("classification") or "") == "invalidated":
            return False, "最近一次对照的 stable 已被后续不稳定结果撤销/降级", last
        return False, "最近一次 run_oracle 对照不稳定", last
    return True, "", last


def gate_is_open(ctx: Any, scopes: set[str] | list[str] | tuple[str, ...] | None = None) -> bool:
    """Public read-only check whether the gate currently releases ``scopes``."""
    scope_set = {str(x) for x in (scopes or []) if str(x)} or {"local"}
    ok, _, _ = _gate_verdict(ctx, scope_set)
    return ok


def _gate_from(ctx: Any, det: dict, tool: str, args: dict) -> str | None:
    scopes = _gate_scopes(tool, args)
    ok, reason, last = _gate_verdict(ctx, scopes)
    if ok:
        return None
    return _block_message(det, scopes, reason, last)


def gate(ctx: Any, tool: str, args: dict) -> str | None:
    """Synchronous state gate (no scope/egress checks)."""
    det = detect(tool, args)
    if det is None:
        return None
    return _gate_from(ctx, det, tool, args)


async def _http_scope_allows(ctx: Any, args: dict) -> bool:
    """True only when the ordinary scope/egress path would allow every URL.

    Returning False makes the oracle gate step aside so existing scope,
    egress-approval, and denial flows keep their messages and side effects.
    """
    urls = _http_targets(args)
    if not urls:
        return True
    policy = getattr(ctx, "policy", None)
    if policy is not None:
        for u in urls:
            try:
                policy.check_url(u)
            except Exception:                                    # noqa: BLE001
                return False
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    if store is None or not task_id:
        return True
    try:
        from qsight.core.egress_policy import task_egress_decision

        for u in urls:
            decision = await task_egress_decision(
                store, task_id, u, settings=getattr(ctx, "settings", None))
            if getattr(decision, "allowed", False):
                continue
            if getattr(decision, "approval_required", False):
                from qsight.core.egress_approval import approved_override

                if await approved_override(store, task_id, decision):
                    continue
            return False
    except Exception:                                            # noqa: BLE001
        # The egress machinery is unavailable (e.g. a minimal unit-test store):
        # keep the gate closed rather than silently opening it.  Real stores
        # return a concrete decision above, so scope/approval precedence holds.
        return True
    return True


async def gate_async(ctx: Any, tool: str, args: dict) -> str | None:
    """Async entry used by the tool wrapper (scope/egress precedence aware)."""
    det = detect(tool, args)
    if det is None:
        return None
    if tool == "http_request" and not await _http_scope_allows(ctx, args):
        return None
    return _gate_from(ctx, det, tool, args)


# --------------------------------------------------------------------------- #
# run_oracle tool implementation
# --------------------------------------------------------------------------- #
def _is_denied(text: Any) -> bool:
    t = str(text or "").lstrip()
    return t.startswith(_DENY_PREFIXES) or t.startswith("ERROR: ")


def _norm_output(text: Any) -> str:
    return _NORM_ID_RE.sub("", _NORM_MS_RE.sub("", str(text or ""))).strip()


def _render_http_probe(payload: str, *, template: str, url: str, body: str,
                       method: str) -> tuple[str, str, str] | None:
    """Return (url, method, body) for one payload; None if not renderable."""
    pl = str(payload)
    tpl = str(template or "")
    u = str(url or "").strip()
    b = str(body or "")
    verb = str(method or "GET").strip().upper() or "GET"
    if tpl:
        if "{payload}" not in tpl:
            return None
        rendered = tpl.replace("{payload}", pl)
        if rendered.startswith(("http://", "https://")):
            return rendered, verb, (b.replace("{payload}", pl) if b else "")
        if not u:
            return None
        return u, ("POST" if verb == "GET" else verb), rendered
    if u and "{payload}" in u:
        return u.replace("{payload}", pl), verb, (b.replace("{payload}", pl) if b else "")
    if u and b and "{payload}" in b:
        return u, ("POST" if verb == "GET" else verb), b.replace("{payload}", pl)
    if pl.startswith(("http://", "https://")):
        return pl, verb, ""
    if u:
        return u, ("POST" if verb == "GET" else verb), pl
    return None


def _render_bash_probe(payload: str, *, template: str) -> str | None:
    tpl = str(template or "")
    pl = str(payload)
    if tpl:
        if "{payload}" not in tpl:
            return None
        return tpl.replace("{payload}", pl)
    return pl


def _oracle_kind(value: Any) -> str | None:
    v = str(value or "http").strip().lower()
    if v in {"http", "https"}:
        return "http"
    if v in {"bash", "shell", "sh", "cmd", "command"}:
        return "bash"
    return None


def _record_from_outcomes(*, predicate: str, kind: str, match: str, template: str,
                          repeats: int, res: dict, pos_texts: list[str],
                          neg_texts: list[str], scopes: list[str], mode: str) -> dict:
    return {
        "predicate": str(predicate or "")[:300],
        "oracle_type": kind,
        "mode": mode,
        "match": str(match or "")[:200],
        "template": str(template or "")[:400],
        "repeats": int(repeats),
        "stable": bool(res.get("stable")),
        "classification": str(res.get("classification") or
                              ("stable" if res.get("stable") else "unstable")),
        "positive_ok": int(res.get("positive_ok") or 0),
        "positive_total": int(res.get("positive_total") or 0),
        "negative_ok": int(res.get("negative_ok") or 0),
        "negative_total": int(res.get("negative_total") or 0),
        "reason": str(res.get("reason") or "")[:300],
        "scopes": sorted(scopes),
        "at": time.time(),
        "positives": [str(t)[:300] for t in pos_texts],
        "negatives": [str(t)[:300] for t in neg_texts],
    }


def _control_preflight_error(args: dict) -> str | None:
    """Validate required control arguments BEFORE any state/probe side effect.

    Returns an actionable ``ERROR: 参数 ...`` string (or ``None`` when valid).
    Callers run this before cache lookup, ``record_oracle`` and any probe, so a
    missing positive/negative can neither create a plan nor pollute task_memo.
    """
    predicate = str(args.get("predicate") or "").strip()
    if not predicate:
        return ("ERROR: 参数 predicate 必填：用一句话写清这个 oracle 的判据；"
                "缺参不会创建计划、不会登记对照，也不会发探测请求。"
                " 先构造正/负对照：run_oracle(action=\"plan\", predicate=..., positive=..., negative=..., ...)")
    positive = args.get("positive")
    negative = args.get("negative")
    if positive is None or negative is None \
            or not str(positive).strip() or not str(negative).strip():
        return ("ERROR: 参数 positive/negative 必填：必须同时给出正/负对照 payload 或完整请求/命令"
                "（可先用同一模板/两个不同条件构造，不允许空对照）。"
                " 缺参不会创建计划、不会登记对照，也不会发探测请求；"
                " 请先 run_oracle(action=\"plan\", predicate=..., positive=..., negative=..., template=..., match=..., repeats=3)。")
    kind = _oracle_kind(args.get("oracle_type") or "http")
    if kind is None:
        return ("ERROR: 参数 oracle_type 只能是 http 或 bash；"
                "未创建计划、未登记对照、未发探测请求。")
    tpl = str(args.get("template") or "")
    if tpl and "{payload}" not in tpl:
        return ("ERROR: 参数 template 必须包含 {payload} 占位符（或留空，用 positive/negative 作为完整请求/命令）；"
                "未创建计划、未登记对照、未发探测请求。")
    if kind == "http":
        pos_render = _render_http_probe(
            str(positive), template=tpl, url=str(args.get("url") or ""),
            body=str(args.get("body") or ""), method=str(args.get("method") or "GET"))
        neg_render = _render_http_probe(
            str(negative), template=tpl, url=str(args.get("url") or ""),
            body=str(args.get("body") or ""), method=str(args.get("method") or "GET"))
        if pos_render is None or neg_render is None:
            return ("ERROR: 参数 url/template 无法构造 HTTP 探针：请给含 {payload} 的 template（URL 或请求体）"
                    " + url，或把 positive/negative 写成完整 URL；"
                    "未创建计划、未登记对照、未发探测请求。")
    else:
        if _render_bash_probe(str(positive), template=tpl) is None \
                or _render_bash_probe(str(negative), template=tpl) is None:
            return ("ERROR: 参数 template 必须包含 {payload} 占位符；"
                    "未创建计划、未登记对照、未发探测请求。")
    return None


def preflight_oracle_call(ctx: Any, action: str = "control",
                          args: dict | None = None) -> str | None:
    """Tool-boundary preflight: validate before entering run_oracle / runtime.

    Pure read (no plan/state/cache writes, no probes).  ``tools.py`` invokes
    this before calling :func:`run_oracle_tool`, and the runtime repeats the
    same validation inside :func:`run_action` for direct callers.
    """
    kw = dict(args or {})
    act = str(action or kw.get("action") or "control").strip().lower() or "control"
    if act == "validate":
        act = "run"
    if act == "control":
        return _control_preflight_error(kw)
    if act in _AUTO_ACTIONS:
        import importlib

        runtime = importlib.import_module("qsight.core.oracle_auto_runtime")
        return runtime.preflight_action(ctx, act, **kw)
    return None


def _duplicate_control_text(ctx: Any, entry: dict) -> str:
    scopes = [str(x) for x in (entry.get("scopes") or []) if str(x)] or ["local"]
    is_open = gate_is_open(ctx, set(scopes))
    stable = bool(entry.get("stable"))
    lines = [
        "[Oracle Lab] duplicate_result：相同 target+predicate+plan_hash 的对照已执行过，未重新探测（未发新请求/命令）。",
        f"cache_key={entry.get('key')} fingerprint={entry.get('fingerprint')} "
        f"plan_hash={entry.get('plan_hash')} epoch={entry.get('epoch')}",
        f"classification={entry.get('classification')} stable={stable} "
        f"oracle_gate_open={is_open} retry_used={bool(entry.get('retry_used'))}",
        "要改变结果请换 positive/negative/template/match/oracle_type/target_epoch 后重新调用；"
        "同一计划最多显式 retry=True 一次（唯一 fallback/复验）；用尽后必须换 hypothesis 或换 oracle 类型。",
    ]
    if stable and not is_open:
        lines.insert(3, "注意：缓存结果当时为 stable，但当前 oracle_gate 未放行"
                        "（已被后续不稳定撤销/降级、过期或 epoch/plan 变更）；请重新对照。")
    lines.append("--- cached result ---")
    lines.append(str(entry.get("output") or "")[:2500])
    return "\n".join(lines)[:6000]


async def run_oracle_tool(
    ctx: Any,
    *,
    http_probe: Callable[..., Awaitable[Any]] | None = None,
    bash_probe: Callable[..., Awaitable[Any]] | None = None,
    predicate: str = "",
    positive: str = "",
    negative: str = "",
    oracle_type: str = "http",
    match: str = "",
    template: str = "",
    url: str = "",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    credential_id: int = 0,
    timeout_s: int = 30,
    repeats: int = MIN_REPEATS,
    prefix: str = "",
    target: str = DEFAULT_TARGET,
    characters: str = "",
    action: str = "control",
    modes: Any = "",
    mode_params: Any = None,
    condition_pair: Any = None,
    max_repeats: int = 5,
    extraction_strategy: str = "",
    charset: str = "",
    target_file: str = "",
    probe_template: str = "",
    max_length: int = 0,
    expected_length: int = 0,
    stop_suffix: str = "",
    chunk_size: int = 0,
    max_total_candidates: int = 0,
    max_chunks: int = 0,
    hits: Any = None,
    chunk_index: int = 0,
    target_epoch: str = "",
    record: bool = True,
    hypothesis_id: str = "",
    fallback_type: str = "",
    retry: bool = False,
) -> str:
    """Execute repeated positive/negative controls and record the verdict.

    ``http_probe`` / ``bash_probe`` are the *ordinary* worker tool closures, so
    controls inherit scope checks, egress approval, command guard, sandbox and
    tool approval.  The only internal permission is a transient
    ``ctx.extra["_oracle_probe"]`` flag that lets ``http_request`` skip its
    duplicate/force cap while the controls run (each repeat must really hit
    the target, otherwise stability is meaningless).
    """
    act = str(action or "control").strip().lower() or "control"
    if act != "control":
        if act not in _AUTO_ACTIONS:
            return ("ERROR: 参数 action 只能是 control（默认，兼容旧用法）或 "
                    + "/".join(_AUTO_ACTIONS))
        # Import lazily (inside the call) so the static module graph stays
        # acyclic: oracle_auto_runtime imports oracle_auto + oracle_gate at
        # module level, while oracle_gate never imports it at module level.
        import importlib

        runtime = importlib.import_module("qsight.core.oracle_auto_runtime")
        return await runtime.run_action(
            ctx, act, http_probe=http_probe, bash_probe=bash_probe,
            predicate=predicate, positive=positive, negative=negative,
            oracle_type=oracle_type, match=match, template=template, url=url,
            method=method, headers=headers, body=body, credential_id=credential_id,
            timeout_s=timeout_s, repeats=repeats, prefix=prefix, target=target,
            characters=characters, modes=modes, mode_params=mode_params,
            condition_pair=condition_pair, max_repeats=max_repeats,
            extraction_strategy=extraction_strategy, charset=charset,
            target_file=target_file, probe_template=probe_template,
            max_length=max_length, expected_length=expected_length,
            stop_suffix=stop_suffix, chunk_size=chunk_size,
            max_total_candidates=max_total_candidates, max_chunks=max_chunks,
            hits=hits, chunk_index=chunk_index, target_epoch=target_epoch,
            record=record, hypothesis_id=hypothesis_id, fallback_type=fallback_type,
            retry=retry,
        )
    pre_err = _control_preflight_error({
        "predicate": predicate, "positive": positive, "negative": negative,
        "oracle_type": oracle_type, "template": template, "url": url,
        "body": body, "method": method,
    })
    if pre_err:
        return pre_err
    kind = _oracle_kind(oracle_type)
    assert kind is not None
    tpl = str(template or "")
    if kind == "http" and http_probe is None:
        return "ERROR: 参数 http 探针不可用"
    if kind == "bash" and bash_probe is None:
        return "ERROR: 参数 bash 探针不可用"

    try:
        n = int(repeats or MIN_REPEATS)
    except Exception:                                            # noqa: BLE001
        n = MIN_REPEATS
    n = max(1, min(MAX_REPEATS, n))
    hdrs = dict(headers or {}) if isinstance(headers, dict) else {}
    try:
        cid = int(credential_id or 0)
        ts = int(timeout_s or 30)
    except Exception:                                            # noqa: BLE001
        cid, ts = 0, 30

    # Binding for the gate (current auto plan epoch when the control belongs to
    # that target, otherwise a control-local epoch) + cache/dedupe identity.
    derived_target = _binding_target(
        kind, url=url, template=tpl, positive=positive, negative=negative,
        target=target)
    sid = _ctx_session(ctx)
    target_epoch_eff = str(target_epoch or "").strip()
    epoch = ""
    auto_plan = _current_auto_plan(ctx)
    if auto_plan is not None and str(auto_plan.get("target") or "") == derived_target \
            and (not target_epoch_eff
                 or target_epoch_eff == str(auto_plan.get("target_epoch") or "")):
        target_epoch_eff = str(auto_plan.get("target_epoch") or "")
        epoch = str(auto_plan.get("epoch") or "")
    if not epoch:
        epoch = _oa.make_epoch(sid, derived_target, target_epoch_eff)
    p_hash = control_plan_hash(
        session_id=sid, oracle_type=kind, predicate=predicate,
        positive=positive, negative=negative, match=match, template=tpl,
        url=url, method=method, headers=hdrs, body=body,
        credential_id=cid, timeout_s=ts, repeats=n, prefix=prefix,
        target=derived_target, characters=characters,
        target_epoch=target_epoch_eff)
    fingerprint = oracle_fingerprint(
        session_id=sid, epoch=epoch, target=derived_target,
        predicate=predicate, plan_hash=p_hash)
    cache_target = derived_target
    cache_pred = str(predicate or "")
    cache_ph = p_hash
    cached = get_cached_result(ctx, target=cache_target, predicate=cache_pred,
                               plan_hash=cache_ph)
    retry_used = False
    if cached is not None:
        if bool(retry) and not cached.get("retry_used") \
                and mark_cached_retry(ctx, cached.get("key")):
            retry_used = True
        else:
            return _duplicate_control_text(ctx, cached)

    async def _one(payload: str) -> tuple[str, str]:
        if kind == "http":
            rendered = _render_http_probe(payload, template=tpl, url=url, body=body, method=method)
            assert rendered is not None
            u, m, b = rendered
            try:
                out = await http_probe(url=u, method=m, body=b, headers=hdrs,
                                       credential_id=cid, timeout_s=ts,
                                       force=True, follow_redirects=True)
            except Exception as exc:                             # noqa: BLE001
                out = f"ERROR: {type(exc).__name__}: {str(exc)[:160]}"
            return str(out), u
        cmd = _render_bash_probe(payload, template=tpl) or str(payload)
        try:
            out = await bash_probe(command=cmd, timeout_s=ts, reason="Oracle Lab positive/negative control")
        except Exception as exc:                                 # noqa: BLE001
            out = f"ERROR: {type(exc).__name__}: {str(exc)[:160]}"
        return str(out), cmd

    pos_texts: list[str] = []
    neg_texts: list[str] = []
    probed: list[str] = []
    extra = getattr(ctx, "extra", None)
    prev_flag = extra.get("_oracle_probe") if isinstance(extra, dict) else None
    if isinstance(extra, dict):
        extra["_oracle_probe"] = True
    try:
        for _ in range(n):
            p_out, p_target = await _one(positive)
            probed.append(p_target)
            pos_texts.append(p_out)
            n_out, n_target = await _one(negative)
            probed.append(n_target)
            neg_texts.append(n_out)
    finally:
        if isinstance(extra, dict):
            if prev_flag is None:
                extra.pop("_oracle_probe", None)
            else:
                extra["_oracle_probe"] = prev_flag

    if match:
        mode = "match"
        pos_hits = [(not _is_denied(t)) and (str(match) in str(t)) for t in pos_texts]
        neg_hits = [(not _is_denied(t)) and (str(match) in str(t)) for t in neg_texts]
        res = _ol.evaluate_outcomes(pos_hits, neg_hits, repeats=n)
    else:
        mode = "diff"
        pnorm = [_norm_output(t) for t in pos_texts]
        nnorm = [_norm_output(t) for t in neg_texts]
        neg_base = nnorm[0] if nnorm else ""
        pos_hits = [p != neg_base for p in pnorm]
        neg_hits = [x != neg_base for x in nnorm]
        res = _ol.evaluate_outcomes(pos_hits, neg_hits, repeats=n)
        consistent = len(set(pnorm)) == 1 and len(set(nnorm)) == 1
        distinct = bool(pnorm and nnorm and pnorm[0] != nnorm[0])
        if not consistent:
            res["stable"] = False
            res["classification"] = "unstable"
            res["reason"] = "positive/negative outputs changed between repeats"
        elif not distinct:
            res["stable"] = False
            res["classification"] = "unstable"
            res["reason"] = "positive and negative outputs are identical"

    if any(_is_denied(t) for t in pos_texts + neg_texts):
        res["stable"] = False
        res["classification"] = "unstable"
        res["reason"] = "a control probe was denied or errored (scope/egress/approval/guard)"
    if n < MIN_REPEATS:
        res["stable"] = False
        res["classification"] = "unstable"
        res["reason"] = f"need positive/negative repeats >= {MIN_REPEATS} (got {n})"
    res["repeats"] = n

    scope_text = "\n".join([tpl, str(url or ""), str(body or ""),
                            str(positive or ""), str(negative or ""), *probed])
    hosts = _hosts_from_text(scope_text)
    scopes = sorted(hosts) if hosts else ["local"]
    record = _record_from_outcomes(
        predicate=predicate, kind=kind, match=match, template=tpl, repeats=n,
        res=res, pos_texts=pos_texts, neg_texts=neg_texts, scopes=scopes, mode=mode)
    record.update({
        "session_id": sid,
        "target": derived_target,
        "target_epoch": target_epoch_eff,
        "epoch": epoch,
        "plan_hash": p_hash,
        "fingerprint": fingerprint,
        "plan_fingerprint": fingerprint,
        "source": "run_oracle",
        "invalidated": False,
    })
    stable = bool(res.get("stable"))
    revoked: list[dict] = []
    if not stable:
        # A later unstable run of the same plan must revoke/downgrade old stable
        # records; the new unstable record below then keeps the gate closed.
        revoked = invalidate_stable(
            ctx, fingerprint=fingerprint, plan_hash=p_hash,
            session_id=sid, target=derived_target, predicate=predicate,
            reason="later same-plan control was unstable: "
                   + str(record.get("reason") or record.get("classification") or "")[:180],
            now=record.get("at"))
    saved = record_oracle(ctx, record)

    head = (f"[Oracle Lab] {'stable' if stable else 'unstable'}："
            f"positive {record['positive_ok']}/{record['positive_total']} 命中，"
            f"negative {record['negative_ok']}/{record['negative_total']} 未命中；"
            f"repeats={n} mode={mode} scope={','.join(scopes)} fingerprint={fingerprint}")
    if stable:
        head += f"\n已放行同目标后续盲 oracle 批量提取（有效期 {ORACLE_TTL_S}s）；不稳定或过期后会再次拦截。"
    else:
        head += (f"\n仍禁止批量提取。原因：{record['reason']}。"
                 "请检查 match/template/目标健康/范围后重跑 run_oracle。")
        if revoked:
            head += f"\n已撤销/降级旧 stable 对照 {len(revoked)} 条（同一 plan fingerprint）。"
    if saved is None:
        head += "\n（注意：当前上下文没有 task_memo，对照结果无法登记；批量提取仍会被拦截。）"

    spec_lines = _ol.render_extraction_specs(prefix or "", target=target or DEFAULT_TARGET,
                                             chars=characters or None,
                                             example=("a" if (not characters or "a" in characters) else characters[0]))
    tail = "\n已自动生成提取 spec（prefix=" + (prefix or "''") + "，target=" + str(target or DEFAULT_TARGET) + "）：\n" + spec_lines
    if prefix:
        specs = _ol.extraction_specs(prefix, characters or None, target=target or DEFAULT_TARGET)
        table_lines: list[str] = []
        for s in specs:
            pairs = " ".join(f"{c}={s['candidate_matches'][c]}" for c in s["characters"])
            table_lines.append(f"- {s['strategy']}: {pairs}")
        tail += "\n逐候选 match 表：\n" + "\n".join(table_lines)[:2600]
    if not stable:
        tail += ("\n样例输出（前 200 字）：positive=" + str(pos_texts[0] if pos_texts else "")[:200].replace("\n", " ")
                 + " | negative=" + str(neg_texts[0] if neg_texts else "")[:200].replace("\n", " "))
    out_text = (head + tail)[:6000]
    put_cached_result(ctx, {
        "key": cache_key(target=cache_target, predicate=cache_pred, plan_hash=cache_ph),
        "target": cache_target,
        "predicate": cache_pred,
        "plan_hash": cache_ph,
        "session_id": sid,
        "fingerprint": fingerprint,
        "epoch": epoch,
        "kind": "control",
        "stable": stable,
        "classification": str(record.get("classification") or ""),
        "mode": mode,
        "scopes": scopes,
        "output": out_text,
        "retry_used": bool(retry_used),
        "gate_recorded": bool(stable and saved is not None),
    })
    return out_text
