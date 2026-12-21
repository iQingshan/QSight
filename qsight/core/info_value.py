"""Generic information-value priority for candidate actions (docs/357 P1).

``docs/357`` proposes a best-first ranking for candidate intents instead of
immediately introducing A*/MCTS::

    priority = evidence_gain + goal_contribution - cost - risk

This module implements exactly that additive formula.  Each of the four
components is normalised to ``[0, 1]`` (so the final priority lives in
``[-2, 2]``) and stays explainable: the result carries the four components,
the weighted contributions, and a short list of reasons.  Nothing here calls a
model; it only reads durable state already written by the rest of the system.

Store signals used (all optional, every source is failure-tolerant):

* **facts** — active / stale / refuted ``exploration_nodes(kind='fact')``:
  a candidate touching terms not yet covered by active facts has higher
  ``evidence_gain``; stale/refuted facts mark a *gap* worth re-checking.
* **findings** — open vs resolved ``findings``: a candidate related to an
  unresolved finding (especially high/critical) has higher
  ``goal_contribution``.
* **hypotheses** — ``task.hypothesis_engine.<task_id>``: an open hypothesis
  with low confidence creates an information gap; a candidate matching it (or
  being it) gets an evidence-gain / goal-contribution boost.  A hypothesis
  already confirmed/falsified is worth much less new evidence.
* **oracle** — the durable ``task.oracle_failures.<task_id>`` ledger and the
  optional ``task.memo.<task_id>`` oracle-lab / oracle-auto state: an
  exhausted/unstable oracle lowers ``evidence_gain`` and raises ``risk`` for
  the hypotheses it blocked or for oracle-related actions.
* **actions** — historical intents, ``tool_runs`` latency and linked
  findings/facts: repeated attempts raise ``cost``/``risk`` and lower
  ``evidence_gain``; a technique with historically high yield gets a small
  calibrated ``goal_contribution`` bonus.  ``tool_runs`` average latency
  calibrates the default cost.

Candidates are plain mappings.  Recognised (optional) fields include:

``id`` / ``intent_id`` / ``hypothesis_id`` / ``claim_id``, ``kind`` (or
``type``: ``intent``, ``hypothesis``, ``action``, ``probe`` ...), ``state``
(or ``status``), ``summary`` / ``action`` / ``title`` / ``text`` / ``detail``,
``technique``, ``goal_id``, ``finding_id``, ``hypothesis_id``, ``tool`` /
``preferred_tool``, ``attempts``, ``est_ms``; and explicit component
overrides ``evidence_gain``, ``goal_contribution``, ``cost``, ``risk``.
Explicit components win over derived ones (still clamped to ``[0, 1]``);
``cost=0`` / ``risk=0`` are honoured.

Public API
----------
``collect_signals(store, task_id)``
    Read the five signal groups from the store (never raises).
``collect_candidates(store, task_id, signals=None)``
    Turn open/running intents and open hypotheses into candidate mappings.
``score_candidate(candidate, signals=None, *, weights=None)``
    Return one explainable score dict.
``priority(candidate, signals=None, *, weights=None)``
    The numeric priority only (same formula).
``rank_candidates(candidates, signals=None, *, limit=None, include_ineligible=False)``
    Pure ranking of mappings (best first, deterministic tie-breaks).
``rank(store, task_id, candidates=None, *, limit=10)``
    Async convenience: gather signals/candidates from the store, rank them.
``rank_intents`` / ``rank_from_store``
    Aliases for the common intent-only / explicit-from-store call.
``snapshot(store, task_id, *, limit=10)``
    Rank and persist the bounded result to ``task.info_value.<task_id>``.
``render_hint(scored, *, limit=3, max_chars=420)`` / ``render_planner_hint``
    Compact, bounded planner text block; empty when there is nothing to rank.

The module never mutates its inputs and never raises for missing/odd store
state; callers can safely call ``render_planner_hint`` from planner context.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from qsight.core import state_keys as _sk

__all__ = [
    "SCHEMA_VERSION",
    "WEIGHTS",
    "DEFAULT_COST",
    "DEFAULT_RISK",
    "CLOSED_STATES",
    "OPEN_HYPOTHESIS_STATES",
    "collect_signals",
    "collect_candidates",
    "summarize_signals",
    "score_candidate",
    "priority",
    "rank_candidates",
    "rank",
    "rank_intents",
    "rank_from_store",
    "snapshot",
    "render_hint",
    "render_planner_hint",
    "explain",
]

SCHEMA_VERSION = 1

#: Default additive weights (all 1.0: priority is literally the documented sum).
WEIGHTS: dict[str, float] = {
    "evidence_gain": 1.0,
    "goal_contribution": 1.0,
    "cost": 1.0,
    "risk": 1.0,
}

#: Neutral-ish defaults when no signal can calibrate the values.
DEFAULT_COST = 0.35
DEFAULT_RISK = 0.15

#: Candidate states that mean "do not propose this again".
CLOSED_STATES: frozenset[str] = frozenset({
    "blocked", "done", "completed", "complete", "success", "succeeded",
    "failed", "failure", "error", "expired", "cancelled", "canceled",
    "refuted", "falsified", "superseded", "archived", "closed", "rejected",
    "discarded", "skipped", "invalid", "stale",
})

#: Hypothesis statuses that still represent an unresolved gap.
OPEN_HYPOTHESIS_STATES: frozenset[str] = frozenset({
    "new", "probing", "active", "open", "testing", "candidate", "uncertain",
    "pending",
})

#: Intent / hypothesis states counted as a failed attempt (raise risk, lower gain).
FAILED_STATES: frozenset[str] = frozenset({
    "failed", "failure", "error", "expired", "blocked", "cancelled", "canceled",
    "refuted", "falsified", "timeout",
})
COMPLETED_STATES: frozenset[str] = frozenset({
    "done", "completed", "complete", "success", "succeeded", "finished",
})

#: Bounds for how much history is read (keeps planner latency bounded).
MAX_FACTS = 300
MAX_FINDINGS = 200
MAX_HYPOTHESES = 80
MAX_INTENTS = 200
MAX_TOOL_RUNS = 200
MAX_GOALS = 30

#: Tokenisation.
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.:/-]*", re.I)
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")
_STOP_WORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "into", "then", "than",
    "are", "was", "were", "will", "would", "should", "could", "have", "has",
    "had", "not", "but", "you", "your", "our", "its", "their", "they", "them",
    "can", "may", "use", "using", "used", "get", "set", "via", "per", "all",
    "any", "one", "two", "out", "about", "after", "before", "when", "where",
    "which", "what", "who", "how", "why", "http", "https", "www", "com", "html",
    "php", "true", "false", "none", "null", "and/or",
})
#: Very common Chinese function words; used only to avoid noisy CJK bigrams.
_CJK_STOP_CHARS: frozenset[str] = frozenset("的了和是在对与或及一个这那有就都而被把为以于中上下将已可要会能也还又很")


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------- #
# small tolerant coercions
# --------------------------------------------------------------------------- #
def _loads(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        with contextlib.suppress(Exception):
            raw = raw.decode("utf-8", "ignore")
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            return json.loads(raw)
    return default


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return {str(k): v for k, v in value.items()}
    loaded = _loads(value, None)
    return dict(loaded) if isinstance(loaded, Mapping) else {}


def _seq(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, Mapping)):
        return [value]
    if isinstance(value, Iterable):
        with contextlib.suppress(Exception):
            return list(value)
    return []


def _num(value: Any) -> float | None:
    """Finite float or ``None`` (bools are not treated as numbers)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        out = float(value)
    elif isinstance(value, str) and value.strip():
        try:
            out = float(value.strip())
        except Exception:                                        # noqa: BLE001
            return None
    else:
        return None
    return out if math.isfinite(out) else None


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, float(value)))


def _unit_opt(cand: Mapping[str, Any], names: Sequence[str]) -> float | None:
    """First explicit component override present on a candidate, in ``[0, 1]``."""
    for name in names:
        if name in cand and cand[name] is not None:
            got = _num(cand[name])
            if got is not None:
                return _clamp(got)
    return None


def _first_str(mapping: Mapping[str, Any], names: Sequence[str]) -> str:
    for name in names:
        value = mapping.get(name)
        if value not in (None, ""):
            return str(value).strip()
    return ""


def _first_num(mapping: Mapping[str, Any], names: Sequence[str]) -> float | None:
    for name in names:
        if name in mapping:
            got = _num(mapping[name])
            if got is not None:
                return got
    return None


# --------------------------------------------------------------------------- #
# text relevance
# --------------------------------------------------------------------------- #
def _tokens(text: Any) -> set[str]:
    """Normalised keywords (ASCII words/URL parts + CJK bigrams)."""
    low = str(text or "").lower()
    out: set[str] = set()
    for match in _WORD_RE.findall(low):
        word = match.strip("._-/:")
        if len(word) >= 2 and word not in _STOP_WORDS:
            out.add(word)
        for part in re.split(r"[._/:]+", word):
            if len(part) >= 2 and part not in _STOP_WORDS:
                out.add(part)
    for run in _CJK_RE.findall(low):
        if len(run) <= 8 and run not in _CJK_STOP_CHARS:
            out.add(run)
        for i in range(len(run) - 1):
            pair = run[i:i + 2]
            if pair[0] in _CJK_STOP_CHARS and pair[1] in _CJK_STOP_CHARS:
                continue
            out.add(pair)
    return out


def _relevance(a: set[str], b: set[str]) -> float:
    """Symmetric-ish overlap: 0..1, 1 when the smaller side is fully covered."""
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if not inter:
        return 0.0
    denom = max(1.0, min(len(a), len(b)) * 0.75)
    return _clamp(inter / denom)


def _norm_key(text: Any) -> str:
    low = re.sub(r"[\s\"'`]+", " ", str(text or "").lower()).strip()
    return low[:200]


def _ms_unit(ms: float) -> float:
    """Map latency (ms) to 0..1 on a log scale; 60s saturates."""
    try:
        return _clamp(math.log1p(max(0.0, ms)) / math.log1p(60_000.0))
    except Exception:                                            # noqa: BLE001
        return 0.5


# Candidate text fields, in priority order of "what the action is".
_TEXT_FIELDS = (
    "summary", "action", "title", "text", "description", "detail", "hypothesis",
    "claim", "name", "objective", "goal", "minimal_test", "technique", "target",
    "url", "path", "endpoint", "command",
)
_PAYLOAD_TEXT_FIELDS = ("summary", "action", "title", "text", "description", "detail",
                        "hypothesis", "technique", "target", "url", "path")


def _candidate_text(cand: Mapping[str, Any]) -> str:
    parts: list[str] = []
    seen: set[str] = set()
    for name in _TEXT_FIELDS:
        value = cand.get(name)
        if isinstance(value, str) and value.strip():
            text = " ".join(value.split())
            if text not in seen:
                seen.add(text)
                parts.append(text)
    if not parts:
        payload = _mapping(cand.get("payload"))
        for name in _PAYLOAD_TEXT_FIELDS:
            value = payload.get(name)
            if isinstance(value, str) and value.strip():
                text = " ".join(value.split())
                if text not in seen:
                    seen.add(text)
                    parts.append(text)
    if not parts and isinstance(cand.get("id"), (str, int)):
        parts.append(str(cand.get("id")))
    return " ".join(parts)[:4000]


def _candidate_id(cand: Mapping[str, Any], text: str) -> str:
    raw = _first_str(cand, ("id", "intent_id", "hypothesis_id", "claim_id", "key"))
    if raw:
        return raw
    return "cand-" + hashlib.sha1((_norm_key(text) or "empty").encode("utf-8")).hexdigest()[:8]


def _candidate_state(cand: Mapping[str, Any]) -> str:
    raw = cand.get("state")
    if raw in (None, ""):
        raw = cand.get("status")
    return str(raw or "").strip().lower()


def _eligible(cand: Mapping[str, Any], state: str) -> tuple[bool, str]:
    if cand.get("eligible") is False:
        return False, str(cand.get("ineligible_reason") or "marked ineligible")
    if cand.get("blocked") is True:
        return False, "blocked"
    if state in CLOSED_STATES:
        return False, f"state={state}"
    return True, ""


# --------------------------------------------------------------------------- #
# signal preparation (raw store-shaped mappings -> tokenised context)
# --------------------------------------------------------------------------- #
@dataclass
class _FactDoc:
    id: Any
    text: str
    tokens: set[str]
    intent_id: Any = 0


@dataclass
class _FindingDoc:
    id: Any
    text: str
    tokens: set[str]
    weight: float
    intent_id: Any = 0


@dataclass
class _GoalDoc:
    id: str
    text: str
    tokens: set[str]


@dataclass
class _HypDoc:
    id: str
    text: str
    tokens: set[str]
    state: str
    priority: float
    confidence: float
    technique: str

    @property
    def open(self) -> bool:
        return self.state in OPEN_HYPOTHESIS_STATES


@dataclass
class _Ctx:
    active_fact_tokens: set[str] = field(default_factory=set)
    stale_fact_tokens: set[str] = field(default_factory=set)
    facts: list[_FactDoc] = field(default_factory=list)
    open_findings: list[_FindingDoc] = field(default_factory=list)
    goals: list[_GoalDoc] = field(default_factory=list)
    hypotheses: list[_HypDoc] = field(default_factory=list)
    hyps_by_id: dict[str, _HypDoc] = field(default_factory=dict)
    oracle: dict[str, Any] = field(default_factory=dict)
    actions: dict[str, Any] = field(default_factory=dict)
    technique_yield: dict[str, dict[str, Any]] = field(default_factory=dict)
    calibration_prior: float = 0.25


_SEVERITY_WEIGHT = {
    "critical": 1.0, "high": 0.85, "medium": 0.55, "low": 0.3, "info": 0.15, "informational": 0.15,
}


def _prepare(signals: Mapping[str, Any] | None) -> _Ctx:
    sig = signals if isinstance(signals, Mapping) else {}
    ctx = _Ctx()

    # ---- facts ----
    facts = sig.get("facts") if isinstance(sig.get("facts"), Mapping) else {}
    if isinstance(sig.get("facts"), list):          # accept a bare list as "active facts"
        facts = {"active": sig.get("facts")}
    for bucket, target in (("active", "active"), ("stale", "stale"), ("refuted", "stale")):
        for raw in _seq(facts.get(bucket)):
            item = _mapping(raw)
            text = " ".join(str(item.get(k) or "") for k in ("summary", "detail", "text")).strip()
            toks = _tokens(text)
            intent_id = item.get("intent_id") or 0
            if not intent_id:
                intent_id = _mapping(item.get("payload")).get("intent_id") or 0
            ctx.facts.append(_FactDoc(id=item.get("id"), text=text, tokens=toks, intent_id=intent_id))
            if target == "active":
                ctx.active_fact_tokens |= toks
            else:
                ctx.stale_fact_tokens |= toks

    # ---- findings ----
    fsec = sig.get("findings") if isinstance(sig.get("findings"), Mapping) else {}
    if isinstance(sig.get("findings"), list):
        fsec = {"open": sig.get("findings")}
    for raw in _seq(fsec.get("open")):
        item = _mapping(raw)
        status = str(item.get("status") or "").lower()
        impact = str(item.get("impact_state") or "").lower()
        if status in ("closed", "discarded", "false_positive", "false-positive", "duplicate",
                      "fixed", "resolved") or impact == "impact-proven":
            continue
        text = " ".join(str(item.get(k) or "") for k in ("title", "evidence", "summary")).strip()
        sev = str(item.get("severity") or "medium").lower()
        ctx.open_findings.append(_FindingDoc(
            id=item.get("id"), text=text, tokens=_tokens(text),
            weight=_SEVERITY_WEIGHT.get(sev, 0.5), intent_id=item.get("intent_id") or 0))

    # ---- goals ----
    gsec = sig.get("goals") if isinstance(sig.get("goals"), Mapping) else {}
    if isinstance(sig.get("goals"), list):
        gsec = {"open": sig.get("goals")}
    for raw in _seq(gsec.get("open")):
        item = _mapping(raw)
        text = " ".join(str(item.get(k) or "") for k in ("title", "objective", "goal", "text")).strip()
        ctx.goals.append(_GoalDoc(id=str(item.get("id") or item.get("goal_id") or ""),
                                  text=text, tokens=_tokens(text)))

    # ---- hypotheses ----
    hsec = sig.get("hypotheses")
    if isinstance(hsec, Mapping):
        hlist = _seq(hsec.get("items") if "items" in hsec else hsec.get("open"))
    else:
        hlist = _seq(hsec)
    for raw in hlist:
        item = _mapping(raw)
        text = " ".join(str(item.get(k) or "") for k in
                        ("hypothesis", "claim", "text", "summary", "minimal_test")).strip()
        hid = str(item.get("id") or item.get("hypothesis_id") or "").strip()
        state = str(item.get("status") or item.get("state") or "new").strip().lower()
        prio = _num(item.get("priority"))
        prio_u = _clamp((prio if prio is not None else 50.0) / 100.0)
        conf = _num(item.get("confidence"))
        if conf is None:
            conf = _num(item.get("posterior"))
        if conf is None:
            conf = _num(item.get("prior"))
        doc = _HypDoc(
            id=hid, text=text, tokens=_tokens(text), state=state, priority=prio_u,
            confidence=_clamp(conf if conf is not None else 0.5),
            technique=str(item.get("class") or item.get("technique") or item.get("family") or "").strip())
        ctx.hypotheses.append(doc)
        if hid:
            ctx.hyps_by_id[hid] = doc

    # ---- oracle ----
    osec = sig.get("oracle") if isinstance(sig.get("oracle"), Mapping) else {}
    ctx.oracle = {
        "status": str(osec.get("status") or "unknown"),
        "stable": osec.get("stable") if isinstance(osec.get("stable"), bool) else None,
        "blocked_hypotheses": [str(x) for x in _seq(osec.get("blocked_hypotheses")) if str(x)],
        "failures": int(_num(osec.get("failures")) or 0),
        "last": osec.get("last") if isinstance(osec.get("last"), Mapping) else {},
    }

    # ---- actions / calibration ----
    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    ctx.actions = {
        "attempts_by_key": _int_map(actions.get("attempts_by_key")),
        "attempts_by_technique": _int_map(actions.get("attempts_by_technique")),
        "failures_by_key": _int_map(actions.get("failures_by_key")),
        "failures_by_technique": _int_map(actions.get("failures_by_technique")),
        "completed_keys": {str(x) for x in _seq(actions.get("completed_keys"))},
        "blocked_keys": {str(x) for x in _seq(actions.get("blocked_keys"))},
        "tool_stats": {},
    }
    for tool, stat in (actions.get("tool_stats") or {}).items() if isinstance(actions.get("tool_stats"), Mapping) else []:
        st = _mapping(stat)
        ctx.actions["tool_stats"][str(tool).lower()] = {
            "n": int(_num(st.get("n")) or 0),
            "avg_ms": float(_num(st.get("avg_ms")) or 0.0),
            "fail_rate": float(_num(st.get("fail_rate")) or 0.0),
        }
    cal = sig.get("calibration") if isinstance(sig.get("calibration"), Mapping) else {}
    prior = _num(cal.get("prior"))
    ctx.calibration_prior = prior if prior is not None else 0.25
    for tech, stat in (cal.get("technique_yield") or {}).items() if isinstance(cal.get("technique_yield"), Mapping) else []:
        st = _mapping(stat)
        ctx.technique_yield[str(tech)] = {
            "attempts": int(_num(st.get("attempts")) or 0),
            "yields": int(_num(st.get("yields")) or 0),
            "rate": float(_num(st.get("rate")) if _num(st.get("rate")) is not None else ctx.calibration_prior),
        }
    return ctx


def _int_map(value: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    if isinstance(value, Mapping):
        for k, v in value.items():
            n = _num(v)
            if n:
                out[str(k)] = int(n)
    return out


# --------------------------------------------------------------------------- #
# score
# --------------------------------------------------------------------------- #
_HIGH_RISK_RE = re.compile(
    r"rm\s+-[a-z]*r[a-z]*f|drop\s+table|truncate\s+table|shutdown|reboot|poweroff|"
    r"format\s+[a-z]:|dd\s+if=|mkfs|mass\s+delete|brute[-\s]?force|password\s+spray|"
    r"ddos|denial[-\s]?of[-\s]?service|删库|批量删除|格式化|关机|重启|暴力破解|爆破|洪水",
    re.I,
)
_RISK_RE = re.compile(
    r"\b(delete|remove|drop|truncate|reset|overwrite|upload|write|modify|update|create|"
    r"post|put|patch|execute|exec|command|shell|sudo|chmod|chown|kill|fuzz|scan)\b|"
    r"删除|清空|覆盖|上传|写入|修改|重置|批量|模糊测试|扫描",
    re.I,
)
_SAFE_RE = re.compile(
    r"\b(get|head|read|view|list|check|probe|inspect|fetch|download|status|health)\b|"
    r"查看|读取|检查|探测|查询|获取|列出|确认",
    re.I,
)


def _hypothesis_for(ctx: _Ctx, cand: Mapping[str, Any], hid: str, kind: str, cid: str) -> _HypDoc | None:
    if hid and hid in ctx.hyps_by_id:
        return ctx.hyps_by_id[hid]
    if kind in ("hypothesis", "claim") and cid in ctx.hyps_by_id:
        return ctx.hyps_by_id[cid]
    return None


def _best_hyp_match(ctx: _Ctx, toks: set[str], own: _HypDoc | None) -> tuple[float, _HypDoc | None]:
    best_rel, best = 0.0, None
    for hyp in ctx.hypotheses:
        if own is not None and hyp is own:
            continue
        rel = _relevance(toks, hyp.tokens)
        if rel > best_rel:
            best_rel, best = rel, hyp
    return best_rel, best


def _oracle_relevant(ctx: _Ctx, hid: str, text: str, cand: Mapping[str, Any]) -> bool:
    if hid and hid in ctx.oracle.get("blocked_hypotheses", []):
        return True
    if _first_str(cand, ("oracle", "oracle_kind", "oracle_type")):
        return True
    low = text.lower()
    return "oracle" in low or "正负对照" in low or "稳定对照" in low


def _score(cand: Mapping[str, Any], ctx: _Ctx, weights: Mapping[str, float]) -> dict[str, Any]:
    text = _candidate_text(cand)
    toks = _tokens(text)
    state = _candidate_state(cand)
    kind = _first_str(cand, ("kind", "type")) or "candidate"
    kind_l = kind.lower()
    cid = _candidate_id(cand, text)
    hid = _first_str(cand, ("hypothesis_id", "claim_id"))
    if not hid and kind_l in ("hypothesis", "claim"):
        hid = cid
    tech = _first_str(cand, ("technique", "tech", "class", "family"))
    own = _hypothesis_for(ctx, cand, hid, kind_l, cid)
    key = _norm_key(_first_str(cand, ("action", "summary", "text", "title")) or text)
    eligible, ineligible_reason = _eligible(cand, state)
    reasons: list[str] = []

    explicit_ev = _unit_opt(cand, ("evidence_gain", "information_gain", "info_gain"))
    explicit_gc = _unit_opt(cand, ("goal_contribution", "goal_value", "goal_gain"))
    explicit_cost = _unit_opt(cand, ("cost", "estimated_cost", "expected_cost"))
    explicit_risk = _unit_opt(cand, ("risk", "risk_score", "risk_hint", "exposure"))

    # ------------------------------------------------------------------ #
    # evidence_gain
    # ------------------------------------------------------------------ #
    if explicit_ev is not None:
        eg = explicit_ev
        reasons.append(f"evidence_gain 显式给定 {eg:.2f}")
    else:
        if toks and ctx.active_fact_tokens:
            covered = min(1.0, len(toks & ctx.active_fact_tokens) / max(1, len(toks)))
            fresh = 1.0 - covered
        elif toks:
            fresh = 1.0
        else:
            fresh = 0.0
        stale_gap = (min(1.0, len(toks & ctx.stale_fact_tokens) / max(1, len(toks)))
                     if toks and ctx.stale_fact_tokens else 0.0)
        eg = 0.20 + 0.30 * fresh + 0.15 * stale_gap
        reasons.append(f"证据缺口：新词 {fresh:.2f}（事实覆盖 {1 - fresh:.2f}）+陈旧缺口 {stale_gap:.2f}")
        hrel, hbest = _best_hyp_match(ctx, toks, own)
        if hrel >= 0.15 and hbest is not None:
            if hbest.open:
                eg += 0.20 * hrel
                reasons.append(f"命中未决假设 {hbest.id or '?'}（相关 {hrel:.2f}）")
            elif hbest.state in ("confirmed", "falsified", "blocked", "superseded"):
                eg *= 0.75
                reasons.append(f"相关假设 {hbest.id or '?'} 已 {hbest.state}，新证据价值下降")
        if own is not None:
            if own.open:
                uncertainty = 1.0 - own.confidence
                eg = max(eg, 0.30 + 0.35 * uncertainty + 0.10 * own.priority)
                reasons.append(
                    f"自身假设 {own.id or '?'}：置信 {own.confidence:.2f} / 优先级 {own.priority:.2f}")
            elif own.state in ("confirmed", "falsified", "blocked", "superseded"):
                eg *= 0.35
                reasons.append(f"自身假设 {own.id or '?'} 已 {own.state}，不再作为新证据来源")
        n_key = ctx.actions["attempts_by_key"].get(key, 0)
        if n_key:
            eg -= min(0.30, 0.08 * n_key)
            reasons.append(f"同动作已尝试 {n_key} 次，新颖度 -{min(0.30, 0.08 * n_key):.2f}")
        n_tech = ctx.actions["attempts_by_technique"].get(tech, 0) if tech else 0
        if n_tech:
            eg -= min(0.15, 0.03 * n_tech)
            reasons.append(f"同手法已尝试 {n_tech} 次，新颖度 -{min(0.15, 0.03 * n_tech):.2f}")
        if key and key in ctx.actions["completed_keys"]:
            eg *= 0.55
            reasons.append("同动作已执行完成，重复收益 ×0.55")
        oracle_bad = ctx.oracle.get("stable") is False
        if oracle_bad and _oracle_relevant(ctx, hid, text, cand):
            if hid and hid in ctx.oracle.get("blocked_hypotheses", []):
                eg *= 0.30
                reasons.append("oracle 已判定不稳定/耗尽并 block 该假设，证据增益 ×0.30")
            else:
                eg *= 0.45
                reasons.append("oracle 当前不稳定/耗尽，证据增益 ×0.45")
        eg = _clamp(eg)

    # ------------------------------------------------------------------ #
    # goal_contribution
    # ------------------------------------------------------------------ #
    if explicit_gc is not None:
        gc = explicit_gc
        reasons.append(f"goal_contribution 显式给定 {gc:.2f}")
    else:
        gc = 0.20
        best_finding = None
        best_frel = 0.0
        cand_fid = _first_str(cand, ("finding_id",))
        for fdoc in ctx.open_findings:
            rel = _relevance(toks, fdoc.tokens)
            if cand_fid and fdoc.id is not None and str(fdoc.id) == cand_fid:
                rel = max(rel, 0.9)
            if rel >= 0.15 and rel * fdoc.weight > best_frel:
                best_frel, best_finding = rel * fdoc.weight, fdoc
        if best_finding is not None:
            gc = max(gc, 0.25 + 0.55 * best_frel)
            reasons.append(f"关联未决 finding #{best_finding.id}（相关×严重度 {best_frel:.2f}）")
        # goals
        gbest = 0.0
        cgid = _first_str(cand, ("goal_id",))
        for gdoc in ctx.goals:
            if cgid and gdoc.id and gdoc.id == cgid:
                gbest = max(gbest, 0.9)
                break
            gbest = max(gbest, _relevance(toks, gdoc.tokens))
        if gbest >= 0.15:
            gc += 0.25 * gbest
            reasons.append(f"关联开放目标（相关 {gbest:.2f}）")
        # hypotheses: own priority / related open hypothesis
        if own is not None:
            gc = max(gc, 0.25 + 0.45 * own.priority)
            if own.open:
                gc += 0.05
            elif own.state == "confirmed":
                gc += 0.10
            reasons.append(f"假设 {own.id or '?'} 优先级 {own.priority:.2f} → 目标贡献 {gc:.2f}")
        else:
            hrel, hbest = _best_hyp_match(ctx, toks, None)
            if hrel >= 0.20 and hbest is not None and hbest.open:
                gc += 0.15 * (0.5 + 0.5 * hbest.priority) * hrel
                reasons.append(f"服务未决假设 {hbest.id or '?'}（相关 {hrel:.2f}）")
        # calibration from real historical yield
        cal = ctx.technique_yield.get(tech) if tech else None
        if cal and cal["attempts"] >= 2:
            delta = _clamp(cal["rate"] - ctx.calibration_prior, -0.4, 0.6)
            bonus = max(-0.10, min(0.15, 0.25 * delta))
            if abs(bonus) >= 0.005:
                gc += bonus
                reasons.append(
                    f"手法 {tech} 历史产出 {cal['yields']}/{cal['attempts']}（率 {cal['rate']:.2f}），"
                    f"校准 {bonus:+.2f}")
        gc = _clamp(gc)

    # ------------------------------------------------------------------ #
    # cost
    # ------------------------------------------------------------------ #
    if explicit_cost is not None:
        cost = explicit_cost
        reasons.append(f"cost 显式给定 {cost:.2f}")
    else:
        cost = DEFAULT_COST
        est_ms = _first_num(cand, ("est_ms", "eta_ms", "estimated_ms", "expected_ms", "latency_ms"))
        if est_ms is not None:
            cost = 0.10 + 0.55 * _ms_unit(est_ms)
            reasons.append(f"预估耗时 {est_ms:.0f}ms → cost {cost:.2f}")
        else:
            tool = _first_str(cand, ("tool", "preferred_tool", "tool_hint")).lower()
            stat = ctx.actions["tool_stats"].get(tool) if tool else None
            if stat and stat["n"]:
                cost = 0.15 + 0.45 * _ms_unit(stat["avg_ms"])
                reasons.append(f"工具 {tool} 历史均耗时 {stat['avg_ms']:.0f}ms → cost {cost:.2f}")
        n_key = ctx.actions["attempts_by_key"].get(key, 0)
        if n_key:
            cost += min(0.25, 0.06 * n_key)
        n_tech = ctx.actions["attempts_by_technique"].get(tech, 0) if tech else 0
        if n_tech:
            cost += min(0.10, 0.02 * n_tech)
        attempts = _first_num(cand, ("attempts", "tries"))
        if attempts:
            cost += min(0.20, 0.05 * attempts)
        if n_key or n_tech or attempts:
            reasons.append(f"重试/预算压力：cost {_clamp(cost):.2f}")
        cost = _clamp(cost)

    # ------------------------------------------------------------------ #
    # risk
    # ------------------------------------------------------------------ #
    if explicit_risk is not None:
        risk = explicit_risk
        reasons.append(f"risk 显式给定 {risk:.2f}")
    else:
        risk = DEFAULT_RISK
        if _HIGH_RISK_RE.search(text):
            risk += 0.40
            reasons.append("含高风险破坏性动作词")
        elif _RISK_RE.search(text):
            risk += 0.20
            reasons.append("含写/变更/扫描类动作词")
        elif _SAFE_RE.search(text):
            risk = max(0.05, risk - 0.05)
        fails = ctx.actions["failures_by_key"].get(key, 0)
        if fails:
            risk += min(0.25, 0.10 * fails)
            reasons.append(f"同动作失败 {fails} 次 → risk +{min(0.25, 0.10 * fails):.2f}")
        ftech = ctx.actions["failures_by_technique"].get(tech, 0) if tech else 0
        if ftech:
            risk += min(0.15, 0.03 * ftech)
            reasons.append(f"同手法失败 {ftech} 次 → risk +{min(0.15, 0.03 * ftech):.2f}")
        if key and key in ctx.actions["blocked_keys"]:
            risk += 0.20
            reasons.append("同动作曾被 blocked → risk +0.20")
        if cand.get("requires_approval") or cand.get("needs_approval") or cand.get("risky") is True:
            risk += 0.15
            reasons.append("需审批/显式标险 → risk +0.15")
        if ctx.oracle.get("stable") is False and _oracle_relevant(ctx, hid, text, cand):
            risk += 0.15
            reasons.append("oracle 不稳定 → risk +0.15")
        risk = _clamp(risk)

    contributions = {
        "evidence_gain": round(weights["evidence_gain"] * eg, 4),
        "goal_contribution": round(weights["goal_contribution"] * gc, 4),
        "cost": round(weights["cost"] * cost, 4),
        "risk": round(weights["risk"] * risk, 4),
    }
    prio = round(contributions["evidence_gain"] + contributions["goal_contribution"]
                 - contributions["cost"] - contributions["risk"], 4)

    return {
        "id": cid,
        "kind": kind_l,
        "text": text[:600],
        "state": state,
        "eligible": eligible,
        "ineligible_reason": ineligible_reason,
        "priority": prio,
        "evidence_gain": round(eg, 4),
        "goal_contribution": round(gc, 4),
        "cost": round(cost, 4),
        "risk": round(risk, 4),
        "weights": dict(weights),
        "contributions": contributions,
        "formula": "evidence_gain + goal_contribution - cost - risk",
        "reasons": reasons,
        "source": {
            "id": cid,
            "kind": kind_l,
            "state": state,
            "intent_id": cand.get("intent_id") or "",
            "hypothesis_id": hid or "",
            "technique": tech or "",
            "goal_id": cand.get("goal_id") or "",
        },
    }


def _weights(overrides: Mapping[str, Any] | None) -> dict[str, float]:
    out = dict(WEIGHTS)
    if isinstance(overrides, Mapping):
        for name in out:
            got = _num(overrides.get(name))
            if got is not None and got >= 0:
                out[name] = got
    return out


def score_candidate(candidate: Mapping[str, Any], signals: Mapping[str, Any] | None = None, *,
                    weights: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Score one candidate; returns components, priority, reasons, eligibility."""
    cand = candidate if isinstance(candidate, Mapping) else {}
    return _score(cand, _prepare(signals), _weights(weights))


def priority(candidate: Mapping[str, Any], signals: Mapping[str, Any] | None = None, *,
             weights: Mapping[str, Any] | None = None) -> float:
    """Numeric priority only: ``evidence_gain + goal_contribution - cost - risk``."""
    return float(score_candidate(candidate, signals, weights=weights)["priority"])


def _sort_key(item: Mapping[str, Any]) -> tuple:
    return (
        0 if item.get("eligible", True) else 1,
        -float(item.get("priority") or 0.0),
        -float(item.get("goal_contribution") or 0.0),
        -float(item.get("evidence_gain") or 0.0),
        float(item.get("cost") or 0.0),
        float(item.get("risk") or 0.0),
        str(item.get("id") or ""),
    )


def rank_candidates(candidates: Iterable[Mapping[str, Any]] | None, *,
                    signals: Mapping[str, Any] | None = None,
                    weights: Mapping[str, Any] | None = None,
                    limit: int | None = None,
                    include_ineligible: bool = False) -> list[dict[str, Any]]:
    """Rank candidate mappings best-first (pure; never mutates inputs)."""
    ctx = _prepare(signals)
    w = _weights(weights)
    scored = [_score(c, ctx, w) for c in _seq(candidates) if isinstance(c, Mapping)]
    if not include_ineligible:
        scored = [s for s in scored if s["eligible"]]
    scored.sort(key=_sort_key)
    if limit is not None:
        with contextlib.suppress(Exception):
            scored = scored[: max(0, int(limit))]
    for pos, item in enumerate(scored, 1):
        item["rank"] = pos
    return scored


# --------------------------------------------------------------------------- #
# store collection
# --------------------------------------------------------------------------- #
def _empty_signals(tid: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "facts": {"active": [], "stale": [], "refuted": [],
                  "counts": {"active": 0, "stale": 0, "refuted": 0, "total": 0}},
        "findings": {"open": [], "resolved": [],
                     "counts": {"open": 0, "resolved": 0, "total": 0}},
        "hypotheses": {"items": [], "counts": {}},
        "oracle": {"status": "unknown", "stable": None, "blocked_hypotheses": [],
                   "failures": 0, "last": {}},
        "actions": {"intents": [], "intent_counts": {}, "attempts_by_key": {},
                    "attempts_by_technique": {}, "failures_by_key": {},
                    "failures_by_technique": {}, "completed_keys": [], "blocked_keys": [],
                    "tool_stats": {}, "recent_tool_runs": []},
        "goals": {"open": []},
        "calibration": {"technique_yield": {}, "prior": 0.25},
        "errors": [],
    }


async def _scan_facts(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    try:
        rows = await store._fetchall(
            "SELECT id, state, summary, detail, payload, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT ?", (tid, MAX_FACTS)) or []
        out: dict[str, list[dict[str, Any]]] = {"active": [], "stale": [], "refuted": []}
        for row in rows:
            d = dict(row)
            payload = _mapping(d.get("payload"))
            state = str(d.get("state") or "open").strip().lower()
            item = {
                "id": d.get("id"),
                "state": state,
                "summary": str(d.get("summary") or ""),
                "detail": str(d.get("detail") or "")[:1200],
                "intent_id": payload.get("intent_id") or 0,
                "created_at": str(d.get("created_at") or ""),
            }
            if state in ("", "open", "active"):
                out["active"].append(item)
            elif state == "refuted":
                out["refuted"].append(item)
            else:
                out["stale"].append(item)
        signals["facts"] = {
            **out,
            "counts": {"active": len(out["active"]), "stale": len(out["stale"]),
                       "refuted": len(out["refuted"]), "total": len(rows)},
        }
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"facts:{type(exc).__name__}")


async def _scan_findings(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    try:
        rows = await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? ORDER BY id DESC LIMIT ?",
            (tid, MAX_FINDINGS)) or []
        open_items: list[dict[str, Any]] = []
        resolved: list[dict[str, Any]] = []
        for row in rows:
            f = dict(row)
            status = str(f.get("status") or "").strip().lower()
            impact = str(f.get("impact_state") or "").strip().lower()
            closed = (status in ("closed", "discarded", "false_positive", "false-positive",
                                 "duplicate", "fixed", "resolved")
                      or impact == "impact-proven")
            item = {
                "id": f.get("id"),
                "intent_id": f.get("intent_id") or 0,
                "title": str(f.get("title") or ""),
                "severity": str(f.get("severity") or "medium").strip().lower(),
                "status": status,
                "impact_state": impact,
                "verify_state": str(f.get("verify_state") or "").strip().lower(),
                "evidence": str(f.get("evidence") or "")[:800],
            }
            (resolved if closed else open_items).append(item)
        signals["findings"] = {
            "open": open_items, "resolved": resolved,
            "counts": {"open": len(open_items), "resolved": len(resolved), "total": len(rows)},
        }
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"findings:{type(exc).__name__}")


async def _scan_hypotheses(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    try:
        raw = await store.get_setting(_sk.task_key("hypothesis_engine", tid), None)
        doc = _mapping(raw)
        raw_items = doc.get("hypotheses") if "hypotheses" in doc else doc.get("items")
        items: list[dict[str, Any]] = []
        counts: Counter[str] = Counter()
        for h in _seq(raw_items)[:MAX_HYPOTHESES]:
            if not isinstance(h, Mapping):
                continue
            text = " ".join(str(h.get(k) or "") for k in
                            ("hypothesis", "claim", "text", "summary")).strip()
            status = str(h.get("status") or "new").strip().lower()
            prio = _num(h.get("priority"))
            conf = _num(h.get("confidence"))
            if conf is None:
                conf = _num(h.get("posterior"))
            if conf is None:
                conf = _num(h.get("prior"))
            items.append({
                "id": str(h.get("id") or ""),
                "hypothesis": text[:600],
                "status": status,
                "class": str(h.get("class") or h.get("technique") or h.get("family") or ""),
                "priority": prio if prio is not None else 50.0,
                "confidence": _clamp(conf if conf is not None else 0.5),
                "minimal_test": str(h.get("minimal_test") or "")[:400],
            })
            counts[status] += 1
        signals["hypotheses"] = {"items": items, "counts": dict(counts)}
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"hypotheses:{type(exc).__name__}")


async def _scan_oracle(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    oracle: dict[str, Any] = {"status": "unknown", "stable": None,
                              "blocked_hypotheses": [], "failures": 0, "last": {}}
    # 1) durable oracle-failure ledger (conservative signal: this oracle is not trustworthy)
    try:
        raw = await store.get_setting(_sk.task_key("oracle_failures", tid), None)
        doc = _mapping(raw)
        events = [e for e in _seq(doc.get("events")) if isinstance(e, Mapping)]
        if events:
            last = events[-1]
            blocked: list[str] = []
            for event in events:
                hid = str(event.get("hypothesis_id") or "").strip()
                if hid and event.get("blocked") and hid not in blocked:
                    blocked.append(hid)
            oracle.update({
                "status": "exhausted" if last.get("exhausted") else "unstable",
                "stable": False,
                "blocked_hypotheses": blocked,
                "failures": len(events),
                "last": {k: last.get(k) for k in
                         ("kind", "reason", "hypothesis_id", "blocked", "exhausted",
                          "tried_modes", "failure_codes") if last.get(k) is not None},
                "source": "oracle_failures",
            })
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"oracle_failures:{type(exc).__name__}")
    # 2) optional oracle-lab / oracle-auto state mirrored into task.memo
    if oracle["status"] == "unknown":
        try:
            memo = _mapping(await store.get_setting(_sk.task_key("memo", tid), None))
            lab = _mapping(memo.get("oracle_lab"))
            records = [r for r in _seq(lab.get("records")) if isinstance(r, Mapping)]
            if records:
                last = dict(records[-1])
                pos = _num(last.get("positive_total")) or 0.0
                neg = _num(last.get("negative_total")) or 0.0
                stable = bool(last.get("stable")) and (pos == 0 or pos >= 3) and (neg == 0 or neg >= 3)
                oracle.update({
                    "status": "stable" if stable else "unstable",
                    "stable": stable,
                    "last": {k: last.get(k) for k in
                             ("mode", "stable", "positive_total", "negative_total", "at")
                             if last.get(k) is not None},
                    "source": "oracle_lab",
                })
            auto = _mapping(memo.get("oracle_auto"))
            if oracle["status"] == "unknown" and auto:
                status = str(auto.get("status") or "").strip().lower()
                stable = auto.get("stable") if isinstance(auto.get("stable"), bool) else None
                if stable is not None or status:
                    oracle.update({
                        "status": ("stable" if stable is True else
                                   "unstable" if stable is False else (status or "unknown")),
                        "stable": stable,
                        "source": "oracle_auto",
                    })
        except Exception as exc:                                 # noqa: BLE001
            errors.append(f"oracle_memo:{type(exc).__name__}")
    signals["oracle"] = oracle


async def _scan_actions(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    actions = signals["actions"]
    try:
        rows = await store._fetchall(
            "SELECT id, state, summary, detail, payload, worker, created_at, updated_at"
            " FROM exploration_nodes WHERE task_id=? AND kind='intent' ORDER BY id DESC LIMIT ?",
            (tid, MAX_INTENTS)) or []
        intents: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            payload = _mapping(d.get("payload"))
            intents.append({
                "id": d.get("id"),
                "state": str(d.get("state") or "").strip().lower(),
                "summary": str(d.get("summary") or ""),
                "detail": str(d.get("detail") or "")[:600],
                "technique": str(payload.get("technique") or "").strip(),
                "goal_id": payload.get("goal_id") or 0,
                "hypothesis_id": str(payload.get("hypothesis_id") or "").strip(),
                "worker": str(d.get("worker") or ""),
                "created_at": str(d.get("created_at") or ""),
                "updated_at": str(d.get("updated_at") or ""),
            })
        actions["intents"] = intents
        actions["intent_counts"] = dict(Counter(i["state"] or "unknown" for i in intents))
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"intents:{type(exc).__name__}")
    try:
        rows = await store._fetchall(
            "SELECT tool, ok, ms, error, intent_id, created_at FROM tool_runs"
            " WHERE task_id=? ORDER BY id DESC LIMIT ?", (tid, MAX_TOOL_RUNS)) or []
        buckets: dict[str, dict[str, float]] = {}
        recent: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            tool = str(d.get("tool") or "unknown").strip().lower()
            ok = bool(d.get("ok"))
            ms = _num(d.get("ms")) or 0.0
            b = buckets.setdefault(tool, {"n": 0.0, "ms": 0.0, "fail": 0.0})
            b["n"] += 1.0
            b["ms"] += ms
            b["fail"] += 0.0 if ok else 1.0
            if len(recent) < 12:
                recent.append({"tool": tool, "ok": ok, "ms": round(ms, 1),
                               "intent_id": d.get("intent_id") or 0})
        actions["tool_stats"] = {
            tool: {"n": int(b["n"]), "avg_ms": round(b["ms"] / max(1.0, b["n"]), 2),
                   "fail_rate": round(b["fail"] / max(1.0, b["n"]), 3)}
            for tool, b in buckets.items()
        }
        actions["recent_tool_runs"] = recent
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"tool_runs:{type(exc).__name__}")


def _derive_action_stats(signals: dict[str, Any]) -> None:
    actions = signals["actions"]
    intents = actions.get("intents") or []
    findings = signals.get("findings") or {}
    all_findings = list(_seq(findings.get("open"))) + list(_seq(findings.get("resolved")))
    active_facts = list(_seq((signals.get("facts") or {}).get("active")))

    yielded_ids: set[str] = set()
    for f in all_findings:
        if isinstance(f, Mapping) and f.get("intent_id"):
            yielded_ids.add(str(f.get("intent_id")))
    for f in active_facts:
        if isinstance(f, Mapping) and f.get("intent_id"):
            yielded_ids.add(str(f.get("intent_id")))

    attempts_by_key: Counter[str] = Counter()
    failures_by_key: Counter[str] = Counter()
    attempts_by_tech: Counter[str] = Counter()
    failures_by_tech: Counter[str] = Counter()
    completed: list[str] = []
    blocked: list[str] = []
    tech_by_intent: dict[str, str] = {}
    for it in intents:
        if not isinstance(it, Mapping):
            continue
        key = _norm_key(it.get("summary"))
        state = str(it.get("state") or "").lower()
        tech = str(it.get("technique") or "").strip()
        if it.get("id") is not None:
            tech_by_intent[str(it.get("id"))] = tech
        if key:
            attempts_by_key[key] += 1
            if state in FAILED_STATES:
                failures_by_key[key] += 1
            if state == "blocked":
                blocked.append(key)
            if state in COMPLETED_STATES:
                completed.append(key)
        if tech:
            attempts_by_tech[tech] += 1
            if state in FAILED_STATES:
                failures_by_tech[tech] += 1
    actions["attempts_by_key"] = dict(attempts_by_key)
    actions["attempts_by_technique"] = dict(attempts_by_tech)
    actions["failures_by_key"] = dict(failures_by_key)
    actions["failures_by_technique"] = dict(failures_by_tech)
    actions["completed_keys"] = sorted(set(completed))
    actions["blocked_keys"] = sorted(set(blocked))

    yields_by_tech: Counter[str] = Counter()
    for iid in yielded_ids:
        tech = tech_by_intent.get(iid, "")
        if tech:
            yields_by_tech[tech] += 1
    calibration: dict[str, dict[str, Any]] = {}
    for tech, n in attempts_by_tech.items():
        y = yields_by_tech.get(tech, 0)
        calibration[tech] = {"attempts": n, "yields": y,
                             "rate": round((y + 1.0) / (n + 4.0), 4)}
    signals["calibration"] = {"technique_yield": calibration, "prior": 0.25}


async def _scan_goals(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    try:
        from qsight.core import goal_engine as _ge
        goals = await _ge.open_goals(store, tid) or []
        out: list[dict[str, Any]] = []
        for g in _seq(goals)[:MAX_GOALS]:
            if not isinstance(g, Mapping):
                continue
            out.append({
                "id": str(g.get("id") or g.get("goal_id") or ""),
                "title": str(g.get("title") or g.get("goal") or ""),
                "objective": str(g.get("objective") or "")[:500],
                "priority": _num(g.get("priority")),
                "goal_kind": str(g.get("goal_kind") or ""),
            })
        signals["goals"] = {"open": out}
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"goals:{type(exc).__name__}")


def summarize_signals(signals: Mapping[str, Any] | None) -> dict[str, Any]:
    """Small JSON-safe digest of collected signals (for snapshots / logs)."""
    sig = signals if isinstance(signals, Mapping) else {}
    facts = sig.get("facts") if isinstance(sig.get("facts"), Mapping) else {}
    findings = sig.get("findings") if isinstance(sig.get("findings"), Mapping) else {}
    hyps = sig.get("hypotheses") if isinstance(sig.get("hypotheses"), Mapping) else {}
    oracle = sig.get("oracle") if isinstance(sig.get("oracle"), Mapping) else {}
    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    goals = sig.get("goals") if isinstance(sig.get("goals"), Mapping) else {}
    return {
        "facts": dict(facts.get("counts") or {}),
        "findings": dict(findings.get("counts") or {}),
        "hypotheses": dict(hyps.get("counts") or {}),
        "oracle": {"status": oracle.get("status") or "unknown",
                   "stable": oracle.get("stable"),
                   "blocked": len(_seq(oracle.get("blocked_hypotheses"))),
                   "failures": oracle.get("failures") or 0},
        "intents": dict(actions.get("intent_counts") or {}),
        "tools": sorted((actions.get("tool_stats") or {}).keys())[:12]
        if isinstance(actions.get("tool_stats"), Mapping) else [],
        "goals_open": len(_seq(goals.get("open"))),
        "errors": list(sig.get("errors") or []),
    }


async def collect_signals(store: Any, task_id: Any) -> dict[str, Any]:
    """Collect facts / findings / hypotheses / oracle / action signals from ``store``.

    Every source is isolated: a missing table or odd value only adds an entry to
    ``signals['errors']``; it never raises or prevents the other sources from
    loading.
    """
    tid = str(task_id or "").strip()
    signals = _empty_signals(tid)
    errors: list[str] = signals["errors"]
    if not tid or store is None:
        return signals
    await _scan_facts(store, tid, signals, errors)
    await _scan_findings(store, tid, signals, errors)
    await _scan_hypotheses(store, tid, signals, errors)
    await _scan_oracle(store, tid, signals, errors)
    await _scan_actions(store, tid, signals, errors)
    _derive_action_stats(signals)
    await _scan_goals(store, tid, signals, errors)
    signals["summary"] = summarize_signals(signals)
    return signals


def _intent_candidate(it: Mapping[str, Any]) -> dict[str, Any]:
    iid = it.get("id")
    out: dict[str, Any] = {
        "id": f"intent:{iid}",
        "kind": "intent",
        "intent_id": iid,
        "state": it.get("state") or "open",
        "summary": str(it.get("summary") or ""),
        "technique": str(it.get("technique") or ""),
        "goal_id": it.get("goal_id") or "",
        "hypothesis_id": str(it.get("hypothesis_id") or ""),
    }
    for key in ("detail", "worker", "created_at", "updated_at"):
        if it.get(key):
            out[key] = it.get(key)
    return out


def _hypothesis_candidate(h: Mapping[str, Any]) -> dict[str, Any]:
    hid = str(h.get("id") or "")
    text = str(h.get("hypothesis") or h.get("claim") or h.get("text") or "").strip()
    out: dict[str, Any] = {
        "id": f"hypothesis:{hid}" if hid else "hypothesis:",
        "kind": "hypothesis",
        "hypothesis_id": hid,
        "state": str(h.get("status") or h.get("state") or "new").lower(),
        "summary": text,
        "hypothesis": text,
        "technique": str(h.get("class") or h.get("technique") or ""),
    }
    if h.get("minimal_test"):
        out["minimal_test"] = str(h.get("minimal_test"))
    return out


async def collect_candidates(store: Any, task_id: Any, signals: Mapping[str, Any] | None = None, *,
                             include_hypotheses: bool = True,
                             include_blocked: bool = False) -> list[dict[str, Any]]:
    """Build candidate mappings from open/running intents (+ open hypotheses)."""
    tid = str(task_id or "").strip()
    if not tid:
        return []
    sig = signals if isinstance(signals, Mapping) else await collect_signals(store, tid)
    out: list[dict[str, Any]] = []
    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    allowed_intent_states = {"open", "running", "claimed", "pending", "new", ""}
    if include_blocked:
        allowed_intent_states.add("blocked")
    for it in _seq(actions.get("intents")):
        if not isinstance(it, Mapping):
            continue
        state = str(it.get("state") or "").strip().lower()
        if state not in allowed_intent_states:
            continue
        out.append(_intent_candidate(it))
    if include_hypotheses:
        hsec = sig.get("hypotheses") if isinstance(sig.get("hypotheses"), Mapping) else {}
        for h in _seq(hsec.get("items")):
            if not isinstance(h, Mapping):
                continue
            state = str(h.get("status") or "").strip().lower()
            if state not in OPEN_HYPOTHESIS_STATES:
                continue
            out.append(_hypothesis_candidate(h))
    return out


async def rank(store: Any, task_id: Any, candidates: Iterable[Mapping[str, Any]] | None = None, *,
               limit: int | None = 10,
               weights: Mapping[str, Any] | None = None,
               include_ineligible: bool = False,
               include_hypotheses: bool = True,
               include_blocked: bool = False,
               signals: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Rank candidates from the store (or explicit ``candidates``) best-first."""
    tid = str(task_id or "").strip()
    if not tid and candidates is None:
        return []
    sig = signals if isinstance(signals, Mapping) else await collect_signals(store, tid)
    if candidates is None:
        candidates = await collect_candidates(store, tid, sig,
                                              include_hypotheses=include_hypotheses,
                                              include_blocked=include_blocked)
    return rank_candidates(candidates, signals=sig, weights=weights, limit=limit,
                           include_ineligible=include_ineligible)


async def rank_intents(store: Any, task_id: Any, candidates: Iterable[Mapping[str, Any]] | None = None, *,
                       limit: int | None = 10, **kwargs: Any) -> list[dict[str, Any]]:
    """Rank intent candidates only (hypotheses are not mixed in)."""
    kwargs.pop("include_hypotheses", None)
    return await rank(store, task_id, candidates, limit=limit, include_hypotheses=False, **kwargs)


async def rank_from_store(store: Any, task_id: Any, *, limit: int | None = 10,
                          include_hypotheses: bool = True,
                          weights: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Gather signals + candidates from the store and rank them."""
    return await rank(store, task_id, None, limit=limit,
                      include_hypotheses=include_hypotheses, weights=weights)


async def snapshot(store: Any, task_id: Any, *, limit: int = 10,
                   weights: Mapping[str, Any] | None = None,
                   include_hypotheses: bool = True) -> dict[str, Any]:
    """Rank current candidates and persist a bounded snapshot to ``task.info_value.<tid>``."""
    tid = str(task_id or "").strip()
    signals = await collect_signals(store, tid)
    scored = await rank(store, tid, None, limit=limit, weights=weights,
                        include_hypotheses=include_hypotheses, signals=signals)
    doc = {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "generated_at": _now_iso(),
        "formula": "evidence_gain + goal_contribution - cost - risk",
        "weights": _weights(weights),
        "candidates": scored,
        "signals": summarize_signals(signals),
    }
    with contextlib.suppress(Exception):
        await store.set_setting(_sk.task_key("info_value", tid), doc)
    return doc


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def explain(scored: Mapping[str, Any]) -> str:
    """One-line arithmetic explanation for a scored candidate."""
    if not isinstance(scored, Mapping):
        return ""
    return (
        f"{scored.get('priority', 0):+.3f} = EG {float(scored.get('evidence_gain') or 0):.2f}"
        f" + GC {float(scored.get('goal_contribution') or 0):.2f}"
        f" - cost {float(scored.get('cost') or 0):.2f}"
        f" - risk {float(scored.get('risk') or 0):.2f}"
    )


def render_hint(scored: Any, *, limit: int = 3, max_chars: int = 420) -> str:
    """Render ranked candidates as a compact, bounded planner block."""
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    items: list[Any]
    if isinstance(scored, Mapping):
        items = list(_seq(scored.get("candidates")))
    else:
        items = list(_seq(scored))
    rows = [dict(x) for x in items if isinstance(x, Mapping) and x.get("eligible", True)]
    if not rows:
        return ""
    try:
        n = max(1, int(limit or 3))
    except Exception:                                            # noqa: BLE001
        n = 3
    lines = ["## 信息价值排序（priority = evidence_gain + goal_contribution - cost - risk）"]
    for pos, row in enumerate(rows[:n], 1):
        text = _clip(row.get("text") or row.get("summary") or row.get("id"), 84)
        lines.append(
            f"- {pos}. {text} ｜ {explain(row)}")
    text = "\n".join(lines)
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def render_planner_hint(store: Any, task_id: Any, *, limit: int = 3,
                              max_chars: int = 420,
                              include_hypotheses: bool = True,
                              weights: Mapping[str, Any] | None = None) -> str:
    """Async helper for planner context: rank current candidates and render a block."""
    try:
        scored = await rank(store, task_id, None, limit=max(1, int(limit or 3)),
                            include_hypotheses=include_hypotheses, weights=weights)
    except Exception:                                            # noqa: BLE001
        return ""
    return render_hint(scored, limit=limit, max_chars=max_chars)
