"""Generic information-value priority for candidate actions (docs/357 P1 / docs/359).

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

docs/359 P1-1 gap candidates
----------------------------
The original implementation only turned open/running intents and open
hypotheses into candidates.  The observed task had 87 cancelled + 19 blocked
intents and 8 unresolved findings, so ``collect_candidates`` returned **0**
even though there were obvious next steps.  ``collect_gap_candidates`` fills
that hole generically: when an intent queue is empty, gap candidates are
derived from durable evidence instead:

* ``candidate_finding`` – candidate / suspect / unverified findings and
  ``status=fixed`` findings whose verification is still open;
* ``verified_impact`` – verified findings whose impact is still ``suspected``;
* ``incomplete_chain`` – open/running chains with remaining steps (or blocked
  chains, reported as an alternative);
* ``negative_alternative`` – uncovered hypotheses of a negative-evidence
  direction, invalidated negative evidence, and blocked intents that must not
  be redispatched as-is;
* ``matrix_outlier`` – coverage-matrix outliers (request concentration on one
  endpoint, abnormal 5xx rate, hot endpoint missing most dimensions);
* ``report_gap`` – verified findings with an empty ``report`` and final-report
  pending / error / not-generated gaps.

Each gap candidate carries ``gap_kind``, ``gap_reason``, ``reason_codes`` and
``action_hint``; ``_score`` adds a calibrated floor per gap kind and puts the
reason first in ``reasons`` so the ranking stays explainable.  Gap candidates
are included by default (``include_gaps=True``) and never suppress open
intents/hypotheses; active work (an open intent for the same finding/chain or
a report intent) suppresses the duplicate gap.

Public API
----------
``collect_signals(store, task_id)``
    Read the five signal groups from the store (never raises).
``collect_candidates(store, task_id, signals=None)``
    Turn open/running intents, open hypotheses and (by default) gap candidates
    derived from unresolved findings / chains / negative evidence / matrix /
    report state into candidate mappings.
``collect_gap_candidates(store, task_id, signals=None)``
    Gap candidates only (unresolved findings, impact follow-ups, chains,
    negative/blocked alternatives, matrix outliers, report gaps).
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
``render_report(source)`` / CLI ``python -m qsight.core.info_value --task ...``
    Human-readable ranked report with gap kinds, reasons and next actions.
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
import argparse
import asyncio
import os
import re
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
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
    "collect_gap_candidates",
    "gap_candidates_from_signals",
    "gap_summary",
    "GAP_KINDS",
    "GAP_KIND_LABELS",
    "MAX_GAP_CANDIDATES",
    "summarize_signals",
    "score_candidate",
    "priority",
    "rank_candidates",
    "rank",
    "rank_intents",
    "rank_from_store",
    "snapshot",
    "rank_document",
    "render_report",
    "render_hint",
    "render_planner_hint",
    "explain",
    "main",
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

#: docs/359 P1-1 gap-candidate kinds (source of unresolved work when the
#: intent queue is empty).  ``candidate_finding`` covers candidate / suspect /
#: unverified findings (including ``status=fixed`` without verification).
GAP_KINDS: tuple[str, ...] = (
    "candidate_finding",
    "verified_impact",
    "incomplete_chain",
    "negative_alternative",
    "matrix_outlier",
    "report_gap",
)

GAP_KIND_LABELS: dict[str, str] = {
    "candidate_finding": "候选/疑似 finding 验证缺口",
    "verified_impact": "verified finding 影响证明跟进",
    "incomplete_chain": "未完成链条",
    "negative_alternative": "负证据/blocked 替代方向",
    "matrix_outlier": "覆盖矩阵离群点",
    "report_gap": "报告缺口",
}

#: Per-kind floors applied on top of the derived score components (so a gap
#: candidate cannot fall below the value of closing a known evidence gap, even
#: when its words are already covered by active facts).  ``cost_cap`` only
#: limits the derived default cost; explicit component overrides still win.
_GAP_FLOORS: dict[str, dict[str, float]] = {
    "candidate_finding": {"evidence_gain": 0.36, "goal_contribution": 0.42, "cost_cap": 0.30},
    "verified_impact": {"evidence_gain": 0.38, "goal_contribution": 0.50, "cost_cap": 0.30},
    "incomplete_chain": {"evidence_gain": 0.34, "goal_contribution": 0.44, "cost_cap": 0.30},
    "negative_alternative": {"evidence_gain": 0.28, "goal_contribution": 0.30, "cost_cap": 0.30},
    "matrix_outlier": {"evidence_gain": 0.30, "goal_contribution": 0.25, "cost_cap": 0.24},
    "report_gap": {"evidence_gain": 0.18, "goal_contribution": 0.34, "cost_cap": 0.22},
}

#: Per-kind / total candidate caps (keeps the snapshot bounded on 100+ findings).
_GAP_KIND_CAPS: dict[str, int] = {
    "candidate_finding": 8,
    "verified_impact": 5,
    "incomplete_chain": 4,
    "negative_alternative": 9,
    "matrix_outlier": 4,
    "report_gap": 4,
}
MAX_GAP_CANDIDATES = 33

_ACTIVE_INTENT_STATES: frozenset[str] = frozenset({
    "open", "running", "claimed", "pending", "new",
})
_IMPACT_PROVEN: frozenset[str] = frozenset({
    "impact-proven", "impact_proven", "impactproven", "proven",
})
_FINDING_SKIP_STATUS: frozenset[str] = frozenset({
    "closed", "resolved", "discarded", "false_positive", "false-positive", "duplicate",
    "merged",
})
_FINDING_SKIP_VERIFY: frozenset[str] = frozenset({
    "not_reproduced", "not-reproduced", "false_positive", "false-positive",
    "discarded", "duplicate",
})
#: Gate blocks that are NOT an alternative direction: out-of-scope targets and
#: dead/closed paths should not be resurfaced as "try another dimension".
_BLOCKED_ALTERNATIVE_SKIP_KINDS: frozenset[str] = frozenset({"rule6_scope", "rule4_closed"})
_BLOCKED_ALTERNATIVE_SKIP_RE = re.compile(
    r"(不在授权范围|越界|已判死|已封闭|已关闭|不在 scope|out of scope)", re.I)
_REPORT_INTENT_RE = re.compile(
    r"(最终报告|结论报告|汇总.{0,8}报告|生成.{0,6}报告|写.{0,6}报告|"
    r"报告.{0,6}(生成|收口|汇总)|final[\s_-]*report)", re.I)
_FINDING_SEV_ORDER: dict[str, int] = {
    "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4,
}
_MATRIX_CORE_DIMS: tuple[str, ...] = ("params", "identity", "method", "inject", "file",
                                      "business")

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
    # scenario-aware layer (intent_priority): decision + adapted context
    scenario: dict[str, Any] = field(default_factory=dict)
    ip_context: dict[str, Any] = field(default_factory=dict)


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
                      "fixed", "resolved", "merged") or impact == "impact-proven":
            continue
        text = " ".join(str(item.get(k) or "") for k in ("title", "evidence", "summary")).strip()
        sev = str(item.get("severity") or "medium").lower()
        ctx.open_findings.append(_FindingDoc(
            id=item.get("id"), text=text, tokens=_tokens(text),
            weight=_SEVERITY_WEIGHT.get(sev, 0.5), intent_id=item.get("intent_id") or 0))
    # docs/359 P1-3: ``status=fixed`` with an unverified finding is a disposition
    # conflict, not a resolved finding — keep it visible for gap candidates.
    _seen_fids = {str(f.id) for f in ctx.open_findings if f.id is not None}
    for raw in _seq(fsec.get("items")):
        item = _mapping(raw)
        fid = item.get("id")
        if fid is None or str(fid) in _seen_fids:
            continue
        status = str(item.get("status") or "").lower()
        impact = str(item.get("impact_state") or "").lower()
        verify = str(item.get("verify_state") or "").lower()
        if status != "fixed" or verify == "verified" or impact == "impact-proven":
            continue
        text = " ".join(str(item.get(k) or "") for k in ("title", "evidence", "summary")).strip()
        sev = str(item.get("severity") or "medium").lower()
        ctx.open_findings.append(_FindingDoc(
            id=fid, text=text, tokens=_tokens(text),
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
    # ---- scenario-aware layer (additive; legacy scoring ignores this) ----
    dec = sig.get("scenario")
    if isinstance(dec, Mapping) and dec.get("primary"):
        ctx.scenario = dict(dec)
    with contextlib.suppress(Exception):
        from qsight.core import intent_priority as _ip

        ctx.ip_context = _ip.context_from_signals(
            sig, goal=str(sig.get("goal") or ""), stage=str(sig.get("stage") or ""))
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


def _scenario_extras(cand: Mapping[str, Any], text: str, ctx: _Ctx, *,
                     eg: float, gc: float, cost: float, risk: float) -> dict[str, Any]:
    """Scenario-aware score for one already-scored candidate (additive only).

    The legacy four components are passed in as explicit values so the
    scenario layer re-weights exactly the same evidence/cost/risk estimates.
    ``score_candidate``'s documented ``priority`` / ``formula`` stay unchanged;
    scenario results live in separate fields.
    """
    out: dict[str, Any] = {
        "scenario": "",
        "scenario_label": "",
        "scenario_confidence": 0.0,
        "scenario_priority": None,
        "scenario_components": {},
        "scenario_weights": {},
        "scenario_contributions": {},
        "scenario_reasons": [],
        "scenario_formula": "",
        "scenario_dispatch_priority": 0,
        "is_enumeration": False,
        "repetition": 0.0,
    }
    try:
        from qsight.core import intent_priority as _ip
    except Exception:                                            # noqa: BLE001
        return out
    merged = dict(cand)
    merged["evidence_gain"] = eg
    merged["goal_contribution"] = gc
    merged["cost"] = cost
    merged["risk"] = risk
    try:
        scored = _ip.score_intent(
            merged, context=(ctx.ip_context or None),
            scenario=(ctx.scenario or None))
    except Exception:                                            # noqa: BLE001
        return out
    comps = scored.get("components") if isinstance(scored.get("components"), Mapping) else {}
    out.update({
        "scenario": str(scored.get("scenario") or ""),
        "scenario_label": str(scored.get("scenario_label") or ""),
        "scenario_confidence": float(_num(scored.get("confidence")) or 0.0),
        "scenario_priority": round(float(_num(scored.get("score")) or 0.0), 4),
        "scenario_components": dict(comps),
        "scenario_weights": dict(scored.get("weights") or {}),
        "scenario_contributions": dict(scored.get("contributions") or {}),
        "scenario_reasons": [str(x) for x in _seq(scored.get("reasons"))[:7]],
        "scenario_formula": str(scored.get("formula") or ""),
        "scenario_dispatch_priority": int(_num(scored.get("dispatch_priority")) or 0),
        "is_enumeration": bool(scored.get("is_enumeration")),
        "repetition": float(_num(comps.get("repetition")) or 0.0),
    })
    return out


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
    gap_kind = _first_str(cand, ("gap_kind", "gap_type")).strip().lower()
    if gap_kind not in GAP_KIND_LABELS:
        gap_kind = ""
    gap_reason = " ".join(str(cand.get("gap_reason") or "").split())[:420]
    gap_codes = [str(x) for x in _seq(cand.get("reason_codes")) if str(x).strip()][:8]
    sev = str(cand.get("severity") or "").strip().lower()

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

    # ------------------------------------------------------------------ #
    # docs/359 P1-1: gap-candidate floors + explanation
    # ------------------------------------------------------------------ #
    if gap_kind:
        floor = _GAP_FLOORS.get(gap_kind) or {}
        sev_w = _SEVERITY_WEIGHT.get(sev, 0.65) if sev else 0.65
        scale = 0.80 + 0.20 * sev_w          # critical 1.00 … medium 0.91
        if explicit_ev is None:
            eg = max(eg, float(floor.get("evidence_gain") or 0.0) * scale)
        if explicit_gc is None:
            gc = max(gc, float(floor.get("goal_contribution") or 0.0) * scale)
        if explicit_cost is None:
            cost = min(cost, float(floor.get("cost_cap") or 0.35))
        eg, gc, cost = _clamp(eg), _clamp(gc), _clamp(cost)
        if gap_reason:
            reasons.insert(0, f"{GAP_KIND_LABELS.get(gap_kind, '缺口')}：{gap_reason}")
        for code in gap_codes[:4]:
            reasons.append(f"reason_code={code}")

    contributions = {
        "evidence_gain": round(weights["evidence_gain"] * eg, 4),
        "goal_contribution": round(weights["goal_contribution"] * gc, 4),
        "cost": round(weights["cost"] * cost, 4),
        "risk": round(weights["risk"] * risk, 4),
    }
    prio = round(contributions["evidence_gain"] + contributions["goal_contribution"]
                 - contributions["cost"] - contributions["risk"], 4)

    out = {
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
        "gap_kind": gap_kind,
        "gap_reason": gap_reason,
        "reason_codes": gap_codes,
        "action_hint": str(cand.get("action_hint") or "")[:420],
        "finding_id": cand.get("finding_id") or "",
        "chain_id": cand.get("chain_id") or "",
        "severity": sev,
        "endpoint": str(cand.get("endpoint") or "")[:160],
        "source": {
            "id": cid,
            "kind": kind_l,
            "state": state,
            "intent_id": cand.get("intent_id") or "",
            "hypothesis_id": hid or "",
            "technique": tech or "",
            "goal_id": cand.get("goal_id") or "",
            "gap_kind": gap_kind,
            "finding_id": cand.get("finding_id") or "",
            "chain_id": cand.get("chain_id") or "",
        },
    }
    # Scenario-aware layer (additive): legacy priority/formula above stay
    # byte-for-byte compatible; scenario fields are separate and only become
    # the primary ``priority`` when a caller asks for scenario-aware ranking.
    out.update(_scenario_extras(cand, text, ctx, eg=eg, gc=gc, cost=cost, risk=risk))
    return out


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
                    include_ineligible: bool = False,
                    scenario_aware: bool = False) -> list[dict[str, Any]]:
    """Rank candidate mappings best-first (pure; never mutates inputs).

    ``scenario_aware=False`` (default) keeps the documented legacy ordering and
    ``priority`` values.  With ``scenario_aware=True`` the whole set gets one
    shared scenario decision, candidates are re-weighted with that scenario's
    weights (see ``intent_priority``), and ``priority`` becomes the scenario
    score while the old value is preserved as ``legacy_priority``.
    """
    ctx = _prepare(signals)
    w = _weights(weights)
    cand_list = [c for c in _seq(candidates) if isinstance(c, Mapping)]
    if cand_list and not (isinstance(ctx.scenario, Mapping) and ctx.scenario.get("primary")):
        # One shared decision for the whole candidate set (not per-candidate) so
        # ordering is consistent and scenario detection sees all evidence.
        with contextlib.suppress(Exception):
            from qsight.core import intent_priority as _ip

            ctx.scenario = _ip.detect_scenario(ctx.ip_context or {}, candidates=cand_list)
    scored = [_score(c, ctx, w) for c in cand_list]
    if scenario_aware:
        for item in scored:
            scenario_priority = item.get("scenario_priority")
            if scenario_priority is None:
                continue
            item["legacy_priority"] = item["priority"]
            item["legacy_formula"] = item["formula"]
            item["priority"] = round(float(scenario_priority), 4)
            item["formula"] = item.get("scenario_formula") or "scenario_aware"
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
        "chains": {"items": [], "counts": {"open": 0, "running": 0, "blocked": 0,
                                           "done": 0, "total": 0}},
        "negative": {"groups": [], "active": 0, "invalidated": 0, "current_version": ""},
        "matrix": {"paths": [], "total_requests": 0, "path_count": 0, "dim_coverage": {}},
        "report": {"present": False, "pending": False, "ready": False, "report_id": 0,
                   "generated_at": "", "last_error": "", "fallback": False},
        "calibration": {"technique_yield": {}, "prior": 0.25},
        # scenario-aware layer (intent_priority.detect_for_task); additive only
        "scenario": {},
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
            "SELECT * FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged' ORDER BY id DESC LIMIT ?",
            (tid, MAX_FINDINGS)) or []
        open_items: list[dict[str, Any]] = []
        resolved: list[dict[str, Any]] = []
        all_items: list[dict[str, Any]] = []
        for row in rows:
            f = dict(row)
            status = str(f.get("status") or "").strip().lower()
            impact = str(f.get("impact_state") or "").strip().lower()
            closed = (status in ("closed", "discarded", "false_positive", "false-positive",
                                 "duplicate", "fixed", "resolved", "merged")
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
                "report": str(f.get("report") or "")[:600],
                "has_report": bool(str(f.get("report") or "").strip()),
                "proof_level": int(_num(f.get("proof_level")) or 0),
                "endpoint": str(f.get("endpoint") or "").strip()[:200],
                "parameter": str(f.get("parameter") or "").strip()[:120],
                "vulnclass": str(f.get("vulnclass") or "").strip()[:80],
                "disposition": str(f.get("disposition") or "").strip().lower(),
                "root_cause": str(f.get("root_cause") or "").strip()[:200],
            }
            all_items.append(item)
            (resolved if closed else open_items).append(item)
        signals["findings"] = {
            "open": open_items, "resolved": resolved, "items": all_items,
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
                "finding_id": int(_num(payload.get("finding_id")) or 0),
                "chain_id": int(_num(payload.get("chain_id")) or 0),
                "chain_step": int(_num(payload.get("chain_step")) or 0),
                "dedupe_key": str(payload.get("dedupe_key") or ""),
                "evidence_gap": str(payload.get("evidence_gap") or ""),
                "blocked_kind": str(payload.get("blocked_kind") or ""),
                "blocked_reason": str(payload.get("blocked_reason") or ""),
                "gate_cancelled": str(payload.get("gate_cancelled") or ""),
                "paused_by": str(payload.get("paused_by") or ""),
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


async def _scan_chains(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    """Chains (exploration_nodes kind='chain') with cursor/next-step progress."""
    try:
        rows = await store._fetchall(
            "SELECT id, state, summary, payload, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='chain' ORDER BY id DESC LIMIT ?", (tid, 60)) or []
        items: list[dict[str, Any]] = []
        counts: Counter[str] = Counter()
        for row in rows:
            d = dict(row)
            payload = _mapping(d.get("payload"))
            steps = [s for s in _seq(payload.get("steps")) if isinstance(s, Mapping)]
            cur = int(_num(payload.get("cursor")) or 0)
            state = str(d.get("state") or "open").strip().lower()
            nxt: dict[str, Any] = {}
            if 0 <= cur < len(steps):
                step = steps[cur]
                nxt = {"do": str(step.get("do") or step.get("action") or "")[:300],
                       "kind": str(step.get("kind") or "")}
            items.append({
                "id": d.get("id"),
                "state": state,
                "summary": str(d.get("summary") or ""),
                "finding_id": int(_num(payload.get("finding_id")) or 0),
                "goal_id": int(_num(payload.get("goal_id")) or 0),
                "cursor": cur,
                "steps_total": len(steps),
                "remaining": max(0, len(steps) - cur),
                "next_step": nxt,
                "blocked_on": str(payload.get("blocked_on") or "")[:300],
                "priority": float(_num(payload.get("priority")) or 0.0),
                "premises": len(_seq(payload.get("premises"))),
                "constraints": len(_seq(payload.get("constraints"))),
                "rewinds": sum(int(_num(s.get("rewinds")) or 0) for s in steps),
                "created_at": str(d.get("created_at") or ""),
            })
            counts[state] += 1
        signals["chains"] = {"items": items, "counts": {**dict(counts), "total": len(items)}}
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"chains:{type(exc).__name__}")


async def _scan_negative(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    """Negative-evidence directions: closure level + uncovered hypotheses."""
    try:
        from qsight.core import negative_evidence as _ne

        doc = await _ne.summary(store, tid) or {}
        groups: list[dict[str, Any]] = []
        for g in _seq(doc.get("groups"))[:30]:
            if not isinstance(g, Mapping):
                continue
            try:
                unc = [str(x) for x in _ne.uncovered_hypotheses(g)][:8]
            except Exception:                                    # noqa: BLE001
                unc = []
            cov = g.get("coverage") if isinstance(g.get("coverage"), Mapping) else {}
            groups.append({
                "direction": str(g.get("direction") or "")[:200],
                "direction_key": str(g.get("direction_key") or "")[:200],
                "closure": str(g.get("closure") or "narrow").strip().lower(),
                "endpoints": [str(x) for x in _seq(g.get("endpoints"))][:6],
                "dimensions": [str(x) for x in _seq(g.get("dimensions"))][:10],
                "attempts": int(_num(g.get("attempts")) or 0),
                "repetitions": int(_num(g.get("repetitions")) or 0),
                "confidence": float(_num(g.get("confidence")) or 0.0),
                "count": int(_num(g.get("count")) or 0),
                "conclusion": str(g.get("conclusion") or "")[:200],
                "hypotheses": [str(x) for x in _seq(g.get("hypotheses"))][:6],
                "uncovered": unc,
                "coverage_ratio": float(_num(cov.get("ratio")) or 0.0),
            })
        signals["negative"] = {
            "groups": groups,
            "active": int(_num(doc.get("active")) or 0),
            "invalidated": int(_num(doc.get("invalidated")) or 0),
            "current_version": str(doc.get("current_version") or ""),
        }
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"negative:{type(exc).__name__}")


async def _scan_matrix(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    """Coverage-matrix outliers: request concentration, 5xx rate, hot-but-untested."""
    try:
        rows = await store._fetchall(
            "SELECT path, COUNT(*) n,"
            " SUM(CASE WHEN status BETWEEN 200 AND 399 THEN 1 ELSE 0 END) ok,"
            " SUM(CASE WHEN status >= 500 THEN 1 ELSE 0 END) err5,"
            " SUM(CASE WHEN status IN (401,403) THEN 1 ELSE 0 END) denied,"
            " COUNT(DISTINCT method) methods"
            " FROM exchanges WHERE task_id=? AND COALESCE(path,'')!=''"
            " GROUP BY path ORDER BY n DESC LIMIT 60", (tid,)) or []
        mat: dict[str, Any] = {}
        # Only pay for the dimension matrix when there are enough requests for an
        # outlier to be meaningful (snapshot runs on every tick / record_evidence).
        if sum(int(_num(dict(r).get("n")) or 0) for r in rows) >= 8:
            with contextlib.suppress(Exception):
                from qsight.core import coverage as _cov

                mat = await _cov.matrix(store, tid) or {}
        total = 0
        paths: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            n = int(_num(d.get("n")) or 0)
            total += n
            p = str(d.get("path") or "")
            dims = mat.get(p) if isinstance(mat.get(p), Mapping) else {}
            covered = [dm for dm in _MATRIX_CORE_DIMS if dims.get(dm)]
            paths.append({
                "path": p,
                "n": n,
                "ok": int(_num(d.get("ok")) or 0),
                "err5": int(_num(d.get("err5")) or 0),
                "denied": int(_num(d.get("denied")) or 0),
                "methods": int(_num(d.get("methods")) or 0),
                "dims": covered,
                "missing_dims": [dm for dm in _MATRIX_CORE_DIMS if dm not in covered],
            })
        for p in paths:
            p["share"] = round(p["n"] / max(1, total), 3)
            p["err_rate"] = round(p["err5"] / max(1, p["n"]), 3)
        signals["matrix"] = {
            "paths": paths,
            "total_requests": total,
            "path_count": len(paths),
            "dim_coverage": {dm: sum(1 for x in paths if dm in x["dims"])
                             for dm in _MATRIX_CORE_DIMS},
        }
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"matrix:{type(exc).__name__}")


async def _scan_report(store: Any, tid: str, signals: dict[str, Any], errors: list[str]) -> None:
    """Final-report setting (``task.report.<tid>``) → gap readiness."""
    try:
        raw = await store.get_setting(f"task.report.{tid}", None)
        doc = _mapping(raw)
        rep = {
            "present": bool(doc.get("report_id") or doc.get("generated_at")
                            or doc.get("report_link") or doc.get("report_path")
                            or doc.get("updated_at")),
            "pending": bool(doc.get("report_pending")),
            "report_id": int(_num(doc.get("report_id")) or 0),
            "generated_at": str(doc.get("generated_at") or ""),
            "last_error": str(doc.get("last_error") or "")[:300],
            "fallback": bool(doc.get("fallback")),
        }
        rep["ready"] = bool(rep["present"] and not rep["pending"]
                            and (rep["report_id"] or rep["generated_at"]))
        signals["report"] = rep
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"report:{type(exc).__name__}")


def summarize_signals(signals: Mapping[str, Any] | None) -> dict[str, Any]:
    """Small JSON-safe digest of collected signals (for snapshots / logs)."""
    sig = signals if isinstance(signals, Mapping) else {}
    facts = sig.get("facts") if isinstance(sig.get("facts"), Mapping) else {}
    findings = sig.get("findings") if isinstance(sig.get("findings"), Mapping) else {}
    hyps = sig.get("hypotheses") if isinstance(sig.get("hypotheses"), Mapping) else {}
    oracle = sig.get("oracle") if isinstance(sig.get("oracle"), Mapping) else {}
    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    goals = sig.get("goals") if isinstance(sig.get("goals"), Mapping) else {}
    chains = sig.get("chains") if isinstance(sig.get("chains"), Mapping) else {}
    negative = sig.get("negative") if isinstance(sig.get("negative"), Mapping) else {}
    matrix = sig.get("matrix") if isinstance(sig.get("matrix"), Mapping) else {}
    report = sig.get("report") if isinstance(sig.get("report"), Mapping) else {}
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
        "chains": dict(chains.get("counts") or {}),
        "negative": {"active": negative.get("active") or 0,
                     "invalidated": negative.get("invalidated") or 0,
                     "groups": len(_seq(negative.get("groups")))},
        "matrix": {"paths": matrix.get("path_count") or 0,
                   "requests": matrix.get("total_requests") or 0,
                   "dim_coverage": dict(matrix.get("dim_coverage") or {})},
        "report": {"present": bool(report.get("present")),
                   "pending": bool(report.get("pending")),
                   "ready": bool(report.get("ready"))},
        "scenario": {
            "primary": str(_mapping(sig.get("scenario")).get("primary") or ""),
            "label": str(_mapping(sig.get("scenario")).get("label") or ""),
            "confidence": float(_num(_mapping(sig.get("scenario")).get("confidence")) or 0.0),
            "secondary": list(_seq(_mapping(sig.get("scenario")).get("secondary")))[:3],
        },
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
    await _scan_chains(store, tid, signals, errors)
    await _scan_negative(store, tid, signals, errors)
    await _scan_matrix(store, tid, signals, errors)
    await _scan_report(store, tid, signals, errors)
    # Scenario-aware priority layer: detect the current stage/scenario once and
    # attach the decision to the signals document.  This is additive (legacy
    # four-component scores stay untouched); ``rank(..., scenario_aware=True)``
    # and the planner/solver consumers use it to re-weight candidates.
    try:
        from qsight.core import intent_priority as _ip

        signals["scenario"] = await _ip.detect_for_task(store, tid, signals=signals)
    except Exception:                                            # noqa: BLE001
        signals["scenario"] = {}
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


def _mentions_finding(text: Any, fid: int) -> bool:
    if not fid:
        return False
    t = str(text or "")
    return bool(re.search(rf"(?:#\s*{fid}\b|finding\s*#?\s*{fid}\b)", t, re.I))


def _active_intents(sig: Mapping[str, Any]) -> list[dict[str, Any]]:
    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    return [dict(it) for it in _seq(actions.get("intents"))
            if isinstance(it, Mapping)
            and str(it.get("state") or "").strip().lower() in _ACTIVE_INTENT_STATES]


def _mk_gap(gid: str, gap_kind: str, *, summary: str, gap_reason: str,
            reason_codes: Sequence[Any], action_hint: str = "", evidence_gap: str = "",
            finding_id: int = 0, chain_id: int = 0, severity: str = "",
            technique: str = "", endpoint: str = "", **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": gid,
        "kind": "gap",
        "gap_kind": gap_kind,
        "state": "open",
        "summary": str(summary)[:400],
        "gap_reason": str(gap_reason)[:420],
        "reason_codes": [str(x) for x in _seq(reason_codes) if str(x).strip()][:8],
        "action_hint": str(action_hint)[:320],
        "evidence_gap": str(evidence_gap)[:140],
        "severity": str(severity or "").strip().lower(),
        "technique": str(technique or ""),
        "endpoint": str(endpoint or ""),
        "source_id": gid,
    }
    if finding_id:
        out["finding_id"] = int(finding_id)
    if chain_id:
        out["chain_id"] = int(chain_id)
    out.update(extra)
    return out


def _finding_items(sig: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = sig.get("findings")
    if isinstance(raw, list):
        return [dict(x) for x in raw if isinstance(x, Mapping)]
    fsec = raw if isinstance(raw, Mapping) else {}
    items = [dict(x) for x in _seq(fsec.get("items")) if isinstance(x, Mapping)]
    if not items:
        items = ([dict(x) for x in _seq(fsec.get("open")) if isinstance(x, Mapping)]
                 + [dict(x) for x in _seq(fsec.get("resolved")) if isinstance(x, Mapping)])
    return items


def closed_hash(value: Any) -> str:
    """Stable short hash used to keep negative-evidence gap ids bounded."""
    return hashlib.sha1(str(value or "").encode("utf-8", "ignore")).hexdigest()[:8]


def gap_candidates_from_signals(signals: Mapping[str, Any] | None, *,
                                max_candidates: int = MAX_GAP_CANDIDATES) -> list[dict[str, Any]]:
    """Derive gap candidates from durable signals (pure; never mutates inputs).

    Sources: candidate/suspect findings, verified-impact follow-ups, incomplete
    chains, negative/blocked alternatives, matrix outliers and report gaps.
    Active work (open intent for the same finding/chain/report) suppresses the
    corresponding gap so the ranking does not duplicate in-flight work.
    """
    sig = signals if isinstance(signals, Mapping) else {}
    out: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    def _add(cand: dict[str, Any]) -> bool:
        gk = str(cand.get("gap_kind") or "")
        if len(out) >= max(1, int(max_candidates)):
            return False
        if counts[gk] >= _GAP_KIND_CAPS.get(gk, 4):
            return False
        counts[gk] += 1
        out.append(cand)
        return True

    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    intents = [dict(it) for it in _seq(actions.get("intents")) if isinstance(it, Mapping)]
    active = _active_intents(sig)
    active_finding_ids = {int(_num(it.get("finding_id")) or 0) for it in active
                          if int(_num(it.get("finding_id")) or 0)}
    active_chain_ids = {int(_num(it.get("chain_id")) or 0) for it in active
                        if int(_num(it.get("chain_id")) or 0)}
    active_report = any(_REPORT_INTENT_RE.search(str(it.get("summary") or ""))
                        for it in active)

    chains = sig.get("chains") if isinstance(sig.get("chains"), Mapping) else {}
    chain_items = [dict(x) for x in _seq(chains.get("items")) if isinstance(x, Mapping)]
    findings = _finding_items(sig)
    findings_by_id: dict[int, dict[str, Any]] = {}
    for f in findings:
        fid = int(_num(f.get("id")) or 0)
        if fid:
            findings_by_id[fid] = f
    incomplete_chain_fids: set[int] = set()
    neg_blocked_chains = 0
    for ch in chain_items:
        state = str(ch.get("state") or "").strip().lower()
        cid = int(_num(ch.get("id")) or 0)
        if state in ("open", "running") and int(_num(ch.get("remaining")) or 0) > 0:
            if cid and cid not in active_chain_ids:
                fid = int(_num(ch.get("finding_id")) or 0)
                if fid:
                    incomplete_chain_fids.add(fid)

    def _working_finding(fid: int) -> bool:
        if fid in active_finding_ids:
            return True
        return any(_mentions_finding(it.get("summary"), fid) for it in active)

    # ---- 1) candidate / suspect / unverified findings -------------------- #
    ordered = sorted(findings, key=lambda f: (
        _FINDING_SEV_ORDER.get(str(f.get("severity") or "medium").lower(), 5),
        int(_num(f.get("id")) or 0)))
    for f in ordered:
        fid = int(_num(f.get("id")) or 0)
        if not fid:
            continue
        status = str(f.get("status") or "open").strip().lower() or "open"
        verify = str(f.get("verify_state") or "candidate").strip().lower() or "candidate"
        impact = str(f.get("impact_state") or "suspected").strip().lower() or "suspected"
        sev = str(f.get("severity") or "medium").strip().lower() or "medium"
        if status in _FINDING_SKIP_STATUS or verify in _FINDING_SKIP_VERIFY:
            continue
        title = str(f.get("title") or f"finding #{fid}")[:80]
        endpoint = str(f.get("endpoint") or "")[:160]
        technique = str(f.get("vulnclass") or "")[:60]
        if verify != "verified":
            # A chain only covers *impact* once the finding is verified; it does
            # NOT replace independent verification of a candidate/suspect finding.
            if _working_finding(fid):
                continue
            codes = ["unresolved_finding", f"verify_{verify}", f"severity_{sev}"]
            reason = (f"finding #{fid} verify_state={verify}, impact_state={impact}, "
                      f"status={status}；验证结论/证据未闭环")
            if status == "fixed" or str(f.get("disposition") or "").lower() == "fixed":
                codes.insert(0, "disposition_fixed_but_unverified")
                reason += "（status=fixed 不能代替验证，需独立复测）"
            _add(_mk_gap(
                f"gap:candidate_finding:{fid}", "candidate_finding",
                summary=(f"验证 finding #{fid}（{sev}/{verify}）：{title} — 独立复核后升级 "
                         "verified 或写回 not_reproduced（证据不足写 gap）"),
                gap_reason=reason, reason_codes=codes,
                action_hint="verify_finding / verify_sqli / verify_http … 独立复核并写回结论",
                evidence_gap=f"verify:finding:{fid}", finding_id=fid, severity=sev,
                technique=technique, endpoint=endpoint))
            continue
        # verified: impact follow-up
        if impact not in _IMPACT_PROVEN:
            if fid not in incomplete_chain_fids and not _working_finding(fid):
                _add(_mk_gap(
                    f"gap:verified_impact:{fid}", "verified_impact",
                    summary=(f"推进 verified finding #{fid} 影响证明（{sev}）：{title} — "
                             "把影响做成可复现证据/取到目标物"),
                    gap_reason=(f"finding #{fid} verify_state=verified 但 "
                                f"impact_state={impact}；漏洞已验证，影响/后果链尚未证明"),
                    reason_codes=["verified_without_impact", f"severity_{sev}"],
                    action_hint="run_oracle / 利用链下一步 / report_finding(impact_state=impact-proven)",
                    evidence_gap=f"impact:finding:{fid}", finding_id=fid, severity=sev,
                    technique=technique, endpoint=endpoint))
        # verified: report gap
        if not f.get("has_report"):
            if not (active_report and any(_mentions_finding(it.get("summary"), fid)
                                          for it in active)):
                codes = ["verified_finding_missing_report", "report_missing",
                         f"severity_{sev}"]
                if f.get("proof_level") and int(_num(f.get("proof_level")) or 0) < 3:
                    codes.append("verified_low_proof_level")
                _add(_mk_gap(
                    f"gap:report_gap:{fid}", "report_gap",
                    summary=(f"补报告：verified finding #{fid}（{sev}）report 为空 — "
                             "把请求/响应/复现步骤写入 report_finding"),
                    gap_reason=(f"finding #{fid} verify_state=verified 但 report 为空；"
                                "verified 结论尚未进入最终报告"),
                    reason_codes=codes,
                    action_hint="report_finding / report_append：写清请求+响应+复现+影响",
                    evidence_gap=f"report:finding:{fid}", finding_id=fid, severity=sev,
                    technique=technique, endpoint=endpoint))

    # ---- 2) incomplete chains ------------------------------------------- #
    for ch in chain_items:
        cid = int(_num(ch.get("id")) or 0)
        if not cid:
            continue
        state = str(ch.get("state") or "").strip().lower()
        cursor = int(_num(ch.get("cursor")) or 0)
        total_steps = int(_num(ch.get("steps_total")) or 0)
        remaining = int(_num(ch.get("remaining")) or 0)
        next_step = ch.get("next_step") if isinstance(ch.get("next_step"), Mapping) else {}
        next_do = str(next_step.get("do") or "").strip()
        fid = int(_num(ch.get("finding_id")) or 0)
        link = findings_by_id.get(fid) or {}
        sev = str(link.get("severity") or "medium").strip().lower()
        endpoint = str(link.get("endpoint") or "")[:160]
        if state in ("open", "running") and remaining > 0:
            if cid in active_chain_ids:
                continue
            _add(_mk_gap(
                f"gap:incomplete_chain:{cid}:{cursor}", "incomplete_chain",
                summary=(f"推进未完成链 chain#{cid}（{cursor}/{total_steps} 步）："
                         f"{next_do[:70] or str(ch.get('summary') or '')[:70]}"),
                gap_reason=(f"chain #{cid} state={state}, cursor={cursor}/{total_steps}；"
                            f"下一步「{next_do[:70] or '未定义'}」尚未完成"),
                reason_codes=["incomplete_chain", f"chain_{state}"],
                action_hint=f"调度/继续 chain#{cid} 下一步：{next_do[:80] or '按链步骤推进'}",
                evidence_gap=f"chain:{cid}:{cursor}", finding_id=fid, chain_id=cid,
                severity=sev, technique="chain", endpoint=endpoint))
        elif state == "blocked" and neg_blocked_chains < 2:
            blocked_on = str(ch.get("blocked_on") or "blocked").strip()
            if _add(_mk_gap(
                f"gap:blocked_chain:{cid}", "negative_alternative",
                summary=(f"blocked 链替代：chain#{cid} 卡在「{blocked_on[:60]}」— "
                         "解除卡点或换链；不要原样重派"),
                gap_reason=(f"chain #{cid} state=blocked, blocked_on={blocked_on[:120]}；"
                            f"未完成链 {cursor}/{total_steps}，同键不得原样重派"),
                reason_codes=["blocked_chain", "negative_alternative"],
                action_hint="解除 blocked_on 的卡点（补前提/换参数/换身份）或换一条链",
                evidence_gap=f"chain:{cid}:blocked", finding_id=fid, chain_id=cid,
                severity=sev, technique="chain", endpoint=endpoint)):
                neg_blocked_chains += 1

    # ---- 3) negative evidence alternatives ------------------------------ #
    neg = sig.get("negative") if isinstance(sig.get("negative"), Mapping) else {}
    groups = [dict(g) for g in _seq(neg.get("groups")) if isinstance(g, Mapping)]
    groups.sort(key=lambda g: (-len(_seq(g.get("uncovered"))),
                               -int(_num(g.get("count")) or 0),
                               str(g.get("direction_key") or "")))
    neg_groups_added = 0
    for g in groups:
        if neg_groups_added >= 3:
            break
        uncovered = [str(x) for x in _seq(g.get("uncovered")) if str(x).strip()]
        if not uncovered:
            continue
        closure = str(g.get("closure") or "narrow").strip().lower()
        label = (str(g.get("direction") or "").strip()
                 or str(g.get("direction_key") or "").strip()
                 or (str((_seq(g.get("endpoints")) or [""])[0])))
        eps = [str(x) for x in _seq(g.get("endpoints")) if str(x).strip()]
        dims = [str(x) for x in _seq(g.get("dimensions")) if str(x).strip()]
        dkey = str(g.get("direction_key") or label or "direction")
        if _add(_mk_gap(
            f"gap:negative:{dkey[:80]}:{closed_hash(uncovered[0])}", "negative_alternative",
            summary=(f"补测负证据方向「{label[:50]}」未覆盖假设（{closure}）："
                     f"{uncovered[0][:60]}"),
            gap_reason=(f"负证据方向「{label[:70]}」closure={closure}，已测维度 "
                        f"{','.join(dims) or '—'}；未覆盖：{'; '.join(uncovered[:3])}"
                        "（同方向换未覆盖维度不算重复）"),
            reason_codes=["negative_uncovered", f"closure_{closure}"],
            action_hint=f"同方向换未覆盖维度/假设继续验证：{uncovered[0][:80]}",
            evidence_gap=f"negative:{dkey}:{uncovered[0][:40]}",
            severity="medium", endpoint=eps[0] if eps else "")):
            neg_groups_added += 1
    invalidated = int(_num(neg.get("invalidated")) or 0)
    if invalidated > 0:
        cur = str(neg.get("current_version") or "")
        _add(_mk_gap(
            "gap:negative:invalidated", "negative_alternative",
            summary=(f"重测已失效负证据（{invalidated} 条）：目标版本变更后旧 closed "
                     "不再有效"),
            gap_reason=(f"negative_evidence 有 {invalidated} 条 invalidated"
                        + (f"（当前版本 {cur}）" if cur else "")
                        + "；旧结论不得再当 closed，需在新版本重测"),
            reason_codes=["negative_invalidated"],
            action_hint="按当前目标版本重测旧方向；旧 closed 不得阻止候选",
            evidence_gap="negative:invalidated", severity="medium"))
    blocked_intents = [it for it in intents
                       if str(it.get("state") or "").strip().lower() == "blocked"]
    blocked_intents.sort(key=lambda it: -int(_num(it.get("id")) or 0))
    neg_blocked_added = 0
    for it in blocked_intents:
        if neg_blocked_added >= 3:
            break
        iid = int(_num(it.get("id")) or 0)
        if not iid:
            continue
        bsum = str(it.get("summary") or "").strip()
        if not bsum:
            continue
        why = (str(it.get("blocked_reason") or "").strip()
               or str(it.get("blocked_kind") or "").strip()
               or str(it.get("gate_cancelled") or "").strip()
               or str(it.get("paused_by") or "").strip() or "blocked")
        kind = str(it.get("blocked_kind") or "blocked").strip()
        if kind in _BLOCKED_ALTERNATIVE_SKIP_KINDS or _BLOCKED_ALTERNATIVE_SKIP_RE.search(why):
            continue
        if _add(_mk_gap(
            f"gap:blocked_intent:{iid}", "negative_alternative",
            summary=(f"blocked 方向替代（#{iid}，换族/换维度）：{bsum[:60]} — "
                     f"原因为 {why[:40]}；不得重派同键"),
            gap_reason=(f"intent #{iid} blocked（{kind}）：{why[:110]}；同键不得重派，"
                        "只换族/换维度/换端点"),
            reason_codes=["blocked_alternative", f"blocked_{kind}"],
            action_hint="换一个未试端点/参数/方法/技术，或把结论写成 fact 收口",
            evidence_gap=f"alt:intent:{iid}", severity="low",
            endpoint=str(it.get("endpoint") or "")[:160])):
            neg_blocked_added += 1

    # ---- 4) matrix outliers --------------------------------------------- #
    mx = sig.get("matrix") if isinstance(sig.get("matrix"), Mapping) else {}
    paths = [dict(p) for p in _seq(mx.get("paths")) if isinstance(p, Mapping)]
    total_req = int(_num(mx.get("total_requests")) or 0)
    if paths and total_req >= 8:
        top = paths[0]
        top_path = str(top.get("path") or "")
        top_n = int(_num(top.get("n")) or 0)
        top_share = float(_num(top.get("share")) or (top_n / max(1, total_req)))
        if top_share >= 0.4 and top_n >= 5 and (len(paths) >= 2 or total_req >= 20):
            _add(_mk_gap(
                f"gap:matrix:focus:{top_path}", "matrix_outlier",
                summary=(f"覆盖矩阵离群：`{top_path}` 占请求 {top_share:.0%}"
                         f"（{top_n}/{total_req}）— 注意力过度集中，转向未测入口/未试维度"),
                gap_reason=(f"矩阵离群(请求集中)：{top_path} 占 {top_share:.0%}"
                            f"（{top_n}/{total_req}）；已测入口 {len(paths)} 个，"
                            "同端点重复不增加覆盖"),
                reason_codes=["matrix_outlier", "request_concentration"],
                action_hint="换一个未测/低测入口，或对热门入口补未试维度（identity/params/inject…）",
                evidence_gap=f"matrix:focus:{top_path}", severity="medium",
                endpoint=top_path, outlier_type="request_concentration",
                outlier_value=top_share))
        errs = [p for p in paths if int(_num(p.get("n")) or 0) >= 2
                and int(_num(p.get("err5")) or 0) >= 1
                and (float(_num(p.get("err_rate")) or 0.0) >= 0.5
                     or (int(_num(p.get("err5")) or 0) >= 2
                         and float(_num(p.get("err_rate")) or 0.0) >= 0.2))]
        errs.sort(key=lambda p: (-int(_num(p.get("err5")) or 0),
                                 -float(_num(p.get("err_rate")) or 0.0)))
        for p in errs[:2]:
            pp = str(p.get("path") or "")
            n = int(_num(p.get("n")) or 0)
            err5 = int(_num(p.get("err5")) or 0)
            rate = float(_num(p.get("err_rate")) or (err5 / max(1, n)))
            _add(_mk_gap(
                f"gap:matrix:error:{pp}", "matrix_outlier",
                summary=(f"覆盖矩阵离群：`{pp}` 5xx 占 {err5}/{n}（{rate:.0%}）— "
                         "复核异常响应是否泄露错误/可注入信号"),
                gap_reason=(f"矩阵离群(5xx异常)：{pp} 5xx {err5}/{n}，与其它入口基线不同；"
                            "异常响应可能含错误回显/崩溃面"),
                reason_codes=["matrix_outlier", "error_rate"],
                action_hint="复核该入口的 5xx 响应原文/参数/方法差异（基线对照）",
                evidence_gap=f"matrix:err:{pp}", severity="medium",
                endpoint=pp, outlier_type="error_rate", outlier_value=err5))
        hot = [p for p in paths if int(_num(p.get("n")) or 0) >= 6
               and len(_seq(p.get("missing_dims"))) >= 4
               and str(p.get("path") or "") != top_path]
        hot.sort(key=lambda p: (-int(_num(p.get("n")) or 0), str(p.get("path") or "")))
        for p in hot[:2]:
            pp = str(p.get("path") or "")
            n = int(_num(p.get("n")) or 0)
            missing = [str(x) for x in _seq(p.get("missing_dims"))]
            dims = [str(x) for x in _seq(p.get("dims"))]
            _add(_mk_gap(
                f"gap:matrix:untested:{pp}", "matrix_outlier",
                summary=(f"覆盖矩阵离群：热点入口 `{pp}` 请求 {n} 次但缺 "
                         f"{'/'.join(missing)} 维度 — 补维度对照而不是重复基线"),
                gap_reason=(f"矩阵离群(热点欠测维度)：{pp} 请求 {n} 次，已覆盖 "
                            f"{','.join(dims) or 'baseline'}，缺 {','.join(missing)}"),
                reason_codes=["matrix_outlier", "hot_endpoint_under_tested"],
                action_hint=f"对 `{pp}` 补 {'/'.join(missing[:4])} 维度对照，每条带判据",
                evidence_gap=f"matrix:missing:{pp}", severity="medium",
                endpoint=pp, outlier_type="hot_endpoint_under_tested"))

    # ---- 5) final report gaps ------------------------------------------- #
    rep = sig.get("report") if isinstance(sig.get("report"), Mapping) else {}
    verified_findings = [f for f in findings
                         if str(f.get("verify_state") or "").lower() == "verified"]
    has_report_gap = any(c.get("gap_kind") == "report_gap" for c in out)
    if not rep.get("ready") and (verified_findings or rep.get("pending") or rep.get("last_error")):
        if not active_report:
            if rep.get("pending"):
                summary = "完成最终报告：report_pending（已有 verified finding，报告生成未完成）"
                reason = "task.report 处于 report_pending；verified 结论尚未落成最终报告"
                codes = ["report_pending", "report_not_ready"]
            elif rep.get("last_error"):
                summary = f"修复最终报告生成错误：{str(rep.get('last_error'))[:80]}"
                reason = f"task.report.last_error={str(rep.get('last_error'))[:160]}"
                codes = ["report_error", "report_not_ready"]
            else:
                summary = (f"生成最终报告：已有 {len(verified_findings)} 条 verified finding，"
                           "task.report 尚未生成")
                reason = ("task.report 未生成/未就绪"
                          + ("；已有逐 finding report 缺口" if has_report_gap else ""))
                codes = ["report_not_generated", "report_not_ready"]
            _add(_mk_gap(
                "gap:report_gap:final", "report_gap", summary=summary,
                gap_reason=reason, reason_codes=codes,
                action_hint="生成/刷新最终报告（含 verified finding 的请求+响应+影响+修复）",
                evidence_gap="report:final", severity="high"))

    out.sort(key=lambda c: (
        _FINDING_SEV_ORDER.get(str(c.get("severity") or "").lower(), 6),
        GAP_KINDS.index(c["gap_kind"]) if c.get("gap_kind") in GAP_KINDS else 99,
        str(c.get("id") or "")))
    return out


def gap_summary(signals: Mapping[str, Any] | None) -> dict[str, Any]:
    """Small JSON-safe digest of the gap sources backing the candidates."""
    sig = signals if isinstance(signals, Mapping) else {}
    findings = _finding_items(sig)
    unresolved = verified_impact = verified_no_report = 0
    for f in findings:
        status = str(f.get("status") or "open").lower()
        verify = str(f.get("verify_state") or "candidate").lower() or "candidate"
        impact = str(f.get("impact_state") or "suspected").lower() or "suspected"
        if status in _FINDING_SKIP_STATUS or verify in _FINDING_SKIP_VERIFY:
            continue
        if verify != "verified":
            unresolved += 1
        else:
            if impact not in _IMPACT_PROVEN:
                verified_impact += 1
            if not f.get("has_report"):
                verified_no_report += 1
    chains = sig.get("chains") if isinstance(sig.get("chains"), Mapping) else {}
    chain_items = [c for c in _seq(chains.get("items")) if isinstance(c, Mapping)]
    negative = sig.get("negative") if isinstance(sig.get("negative"), Mapping) else {}
    groups = [g for g in _seq(negative.get("groups")) if isinstance(g, Mapping)]
    mx = sig.get("matrix") if isinstance(sig.get("matrix"), Mapping) else {}
    paths = [p for p in _seq(mx.get("paths")) if isinstance(p, Mapping)]
    report = sig.get("report") if isinstance(sig.get("report"), Mapping) else {}
    intents = _seq((sig.get("actions") or {}).get("intents"))
    return {
        "unresolved_findings": unresolved,
        "verified_without_impact": verified_impact,
        "verified_without_report": verified_no_report,
        "incomplete_chains": sum(1 for c in chain_items
                                 if str(c.get("state") or "").lower() in ("open", "running")
                                 and int(_num(c.get("remaining")) or 0) > 0),
        "blocked_chains": sum(1 for c in chain_items
                              if str(c.get("state") or "").lower() == "blocked"),
        "negative_groups_with_uncovered": sum(1 for g in groups if _seq(g.get("uncovered"))),
        "negative_invalidated": int(_num(negative.get("invalidated")) or 0),
        "blocked_intents": sum(1 for it in intents
                               if isinstance(it, Mapping)
                               and str(it.get("state") or "").lower() == "blocked"),
        "matrix_paths": len(paths),
        "matrix_requests": int(_num(mx.get("total_requests")) or 0),
        "report_ready": bool(report.get("ready")),
        "report_pending": bool(report.get("pending")),
    }


async def collect_gap_candidates(store: Any, task_id: Any,
                                 signals: Mapping[str, Any] | None = None, *,
                                 max_candidates: int = MAX_GAP_CANDIDATES) -> list[dict[str, Any]]:
    """Gap candidates only (see :func:`gap_candidates_from_signals`)."""
    tid = str(task_id or "").strip()
    if not tid:
        return []
    sig = signals if isinstance(signals, Mapping) else await collect_signals(store, tid)
    return gap_candidates_from_signals(sig, max_candidates=max_candidates)


async def collect_candidates(store: Any, task_id: Any, signals: Mapping[str, Any] | None = None, *,
                             include_hypotheses: bool = True,
                             include_blocked: bool = False,
                             include_gaps: bool = True) -> list[dict[str, Any]]:
    """Build candidates from open/running intents, open hypotheses and gap sources.

    ``include_gaps=True`` (default) appends :func:`gap_candidates_from_signals`
    so an all-cancelled/all-blocked intent queue no longer yields 0 candidates
    while unresolved findings/chains/report gaps exist (docs/359 P1-1).
    """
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
    if include_gaps:
        out.extend(gap_candidates_from_signals(sig))
    return out


async def rank(store: Any, task_id: Any, candidates: Iterable[Mapping[str, Any]] | None = None, *,
               limit: int | None = 10,
               weights: Mapping[str, Any] | None = None,
               include_ineligible: bool = False,
               include_hypotheses: bool = True,
               include_blocked: bool = False,
               include_gaps: bool = True,
               signals: Mapping[str, Any] | None = None,
               scenario_aware: bool = False) -> list[dict[str, Any]]:
    """Rank candidates from the store (or explicit ``candidates``) best-first.

    ``scenario_aware=True`` re-weights candidates with ``intent_priority`` using
    the scenario detected for this task (``priority`` becomes the scenario
    score; the legacy value is kept as ``legacy_priority``).
    """
    tid = str(task_id or "").strip()
    if not tid and candidates is None:
        return []
    sig = signals if isinstance(signals, Mapping) else await collect_signals(store, tid)
    if candidates is None:
        candidates = await collect_candidates(store, tid, sig,
                                              include_hypotheses=include_hypotheses,
                                              include_blocked=include_blocked,
                                              include_gaps=include_gaps)
    return rank_candidates(candidates, signals=sig, weights=weights, limit=limit,
                           include_ineligible=include_ineligible,
                           scenario_aware=scenario_aware)


async def rank_intents(store: Any, task_id: Any, candidates: Iterable[Mapping[str, Any]] | None = None, *,
                       limit: int | None = 10, **kwargs: Any) -> list[dict[str, Any]]:
    """Rank intent candidates only (hypotheses are not mixed in)."""
    kwargs.pop("include_hypotheses", None)
    kwargs.pop("include_gaps", None)
    return await rank(store, task_id, candidates, limit=limit, include_hypotheses=False,
                      include_gaps=False, **kwargs)


async def rank_from_store(store: Any, task_id: Any, *, limit: int | None = 10,
                          include_hypotheses: bool = True,
                          include_gaps: bool = True,
                          weights: Mapping[str, Any] | None = None,
                          scenario_aware: bool = False) -> list[dict[str, Any]]:
    """Gather signals + candidates from the store and rank them."""
    return await rank(store, task_id, None, limit=limit,
                      include_hypotheses=include_hypotheses, include_gaps=include_gaps,
                      weights=weights, scenario_aware=scenario_aware)


async def rank_document(store: Any, task_id: Any, *, limit: int = 10,
                        weights: Mapping[str, Any] | None = None,
                        include_hypotheses: bool = True,
                        include_gaps: bool = True,
                        signals: Mapping[str, Any] | None = None,
                        scenario_aware: bool = False) -> dict[str, Any]:
    """Build the explainable ranking document (used by snapshot / CLI)."""
    tid = str(task_id or "").strip()
    sig = signals if isinstance(signals, Mapping) else await collect_signals(store, tid)
    # Rank the full candidate set so gap_counts/summary describe every generated
    # gap, then apply the caller's limit to the stored/displayed candidates.
    all_scored = await rank(store, tid, None, limit=None, weights=weights,
                            include_hypotheses=include_hypotheses,
                            include_gaps=include_gaps, signals=sig,
                            scenario_aware=scenario_aware)
    gap_counts = Counter(str(c.get("gap_kind") or "intent_or_hypothesis")
                         for c in all_scored)
    scored = all_scored
    if limit is not None:
        with contextlib.suppress(Exception):
            scored = all_scored[: max(0, int(limit))]
    scenario_doc = sig.get("scenario") if isinstance(sig.get("scenario"), Mapping) else {}
    if not scenario_doc.get("primary") and scored:
        first = scored[0]
        scenario_doc = {
            "primary": str(first.get("scenario") or ""),
            "label": str(first.get("scenario_label") or ""),
            "confidence": float(_num(first.get("scenario_confidence")) or 0.0),
            "secondary": [], "evidence": [],
        }
    scenario_weights = {}
    if scored:
        scenario_weights = dict(scored[0].get("scenario_weights") or {})
    return {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "generated_at": _now_iso(),
        "formula": "evidence_gain + goal_contribution - cost - risk",
        "weights": _weights(weights),
        "scenario": dict(scenario_doc),
        "scenario_weights": scenario_weights,
        "scenario_aware": bool(scenario_aware),
        "scenario_formula": ("w_info*information_gain + w_impact*impact + w_chain*chain_unlock"
                             " + w_gap*evidence_gap - w_cost*cost - w_risk*risk - w_repeat*repetition"),
        "candidates": scored,
        "gap_counts": dict(gap_counts.most_common()),
        "gap_summary": gap_summary(sig),
        "signals": summarize_signals(sig),
    }


async def snapshot(store: Any, task_id: Any, *, limit: int = 10,
                   weights: Mapping[str, Any] | None = None,
                   include_hypotheses: bool = True,
                   include_gaps: bool = True,
                   scenario_aware: bool = False,
                   signals: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Rank current candidates and persist a bounded snapshot to ``task.info_value.<tid>``."""
    tid = str(task_id or "").strip()
    doc = await rank_document(store, tid, limit=limit, weights=weights,
                              include_hypotheses=include_hypotheses,
                              include_gaps=include_gaps,
                              signals=signals, scenario_aware=scenario_aware)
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
    # Scenario-aware ranking replaces ``priority`` with the scenario score and
    # keeps the legacy value in ``legacy_priority``.  Explain that arithmetic
    # instead of the legacy four terms.
    if ("legacy_priority" in scored
            and scored.get("scenario_priority") is not None):
        comps = scored.get("scenario_components") if isinstance(
            scored.get("scenario_components"), Mapping) else {}
        return (
            f"{float(scored.get('priority') or 0):+.2f} = 场景分"
            f"[{scored.get('scenario') or '?'}] "
            f"IG{float(comps.get('information_gain') or 0):.2f} "
            f"IMP{float(comps.get('impact') or 0):.2f} "
            f"CH{float(comps.get('chain_unlock') or 0):.2f} "
            f"GAP{float(comps.get('evidence_gap') or 0):.2f} "
            f"-c{float(comps.get('cost') or 0):.2f} "
            f"-r{float(comps.get('risk') or 0):.2f} "
            f"-rep{float(comps.get('repetition') or 0):.2f}"
        )
    return (
        f"{scored.get('priority', 0):+.3f} = EG {float(scored.get('evidence_gain') or 0):.2f}"
        f" + GC {float(scored.get('goal_contribution') or 0):.2f}"
        f" - cost {float(scored.get('cost') or 0):.2f}"
        f" - risk {float(scored.get('risk') or 0):.2f}"
    )


def render_hint(scored: Any, *, limit: int = 3, max_chars: int = 420,
                show_reasons: bool = True) -> str:
    """Render ranked candidates as a compact, bounded planner block.

    Gap candidates get their gap kind + one-line reason inline (docs/359: the
    ranking must be explainable, not just numeric).
    """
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
    decision = scored.get("scenario") if isinstance(scored, Mapping) else {}
    decision = decision if isinstance(decision, Mapping) else {}
    has_scenario = bool(decision.get("primary")) or any(
        row.get("scenario_priority") is not None for row in rows)
    lines = ["## 信息价值排序（priority = evidence_gain + goal_contribution - cost - risk）"]
    if has_scenario:
        primary = str(decision.get("primary") or rows[0].get("scenario") or "")
        label = str(decision.get("label") or rows[0].get("scenario_label") or primary)
        conf = float(_num(decision.get("confidence")) or _num(
            rows[0].get("scenario_confidence")) or 0.0)
        w = (decision.get("weights") if isinstance(decision.get("weights"), Mapping) else {})
        if not w:
            w = rows[0].get("scenario_weights") if isinstance(
                rows[0].get("scenario_weights"), Mapping) else {}
        sline = f"- 场景 {primary}（{label}，置信 {conf:.2f}）"
        if w:
            sline += (
                f"｜权重 IG×{float(w.get('information_gain') or 0):.2f}"
                f" IMP×{float(w.get('impact') or 0):.2f}"
                f" CH×{float(w.get('chain_unlock') or 0):.2f}"
                f" GAP×{float(w.get('evidence_gap') or 0):.2f}"
                f" cost×{float(w.get('cost') or 0):.2f}"
                f" risk×{float(w.get('risk') or 0):.2f}"
                f" rep×{float(w.get('repetition') or 0):.2f}"
            )
        lines.append(sline)
    for pos, row in enumerate(rows[:n], 1):
        gk = str(row.get("gap_kind") or "")
        label = GAP_KIND_LABELS.get(gk, "")
        prefix = f"[{label}] " if label else ""
        text = _clip(row.get("text") or row.get("summary") or row.get("id"),
                     58 if label else (50 if row.get("scenario_priority") is not None else 84))
        line = f"- {pos}. {prefix}{text} ｜ {explain(row)}"
        if row.get("scenario_priority") is not None and "legacy_priority" not in row:
            line += (f" ｜ 场景分{float(row.get('scenario_priority') or 0):+.2f}"
                     + ("(低价值枚举降权)" if row.get("is_enumeration") else ""))
        reason = _clip(row.get("gap_reason") or "", 46) if (show_reasons and label) else ""
        if reason:
            line += f" ｜ 原因:{reason}"
        lines.append(line)
    text = "\n".join(lines)
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def render_planner_hint(store: Any, task_id: Any, *, limit: int = 3,
                              max_chars: int = 420,
                              include_hypotheses: bool = True,
                              include_gaps: bool = True,
                              show_reasons: bool = True,
                              weights: Mapping[str, Any] | None = None,
                              scenario_aware: bool = False) -> str:
    """Async helper for planner context: rank current candidates and render a block."""
    try:
        scored = await rank(store, task_id, None, limit=max(1, int(limit or 3)),
                            include_hypotheses=include_hypotheses,
                            include_gaps=include_gaps, weights=weights,
                            scenario_aware=scenario_aware)
    except Exception:                                            # noqa: BLE001
        return ""
    return render_hint(scored, limit=limit, max_chars=max_chars, show_reasons=show_reasons)


def render_report(source: Any, *, task_id: str = "", limit: int = 10,
                  max_chars: int = 12000) -> str:
    """Human/CLI report: gap-source summary + ranked candidates with reasons."""
    if not source:
        return ""
    items: list[Any]
    gs: Mapping[str, Any] = {}
    tid = str(task_id or "")
    if isinstance(source, Mapping):
        items = list(_seq(source.get("candidates")))
        tid = str(source.get("task_id") or tid or "?")
        if isinstance(source.get("gap_summary"), Mapping):
            gs = source["gap_summary"]
    else:
        items = list(_seq(source))
        tid = tid or "?"
    rows = [dict(x) for x in items if isinstance(x, Mapping)]
    lines = [f"# 信息价值排序 · {tid}"]
    gap_rows = [r for r in rows if str(r.get("gap_kind") or "")]
    lines.append(f"- 候选 {len(rows)}（其中缺口候选 {len(gap_rows)}）；"
                 "priority = evidence_gain + goal_contribution - cost - risk")
    scen = source.get("scenario") if isinstance(source, Mapping) else {}
    if isinstance(scen, Mapping) and scen.get("primary"):
        sline = (f"- 场景：{scen.get('primary')}"
                 f"（{scen.get('label') or scen.get('primary')}）"
                 f" 置信 {float(_num(scen.get('confidence')) or 0.0):.2f}"
                 f"｜{str(scen.get('evidence') or '')[:160]}")
        if source.get("scenario_aware"):
            sline += "｜本次排序为场景加权（legacy_priority 保留旧分）"
        lines.append(sline)
    if gs:
        lines.append(
            "- 缺口来源：unresolved_finding "
            f"{gs.get('unresolved_findings', 0)} ｜ verified 缺影响 "
            f"{gs.get('verified_without_impact', 0)} ｜ verified 缺报告 "
            f"{gs.get('verified_without_report', 0)} ｜ 未完成链 "
            f"{gs.get('incomplete_chains', 0)}（blocked {gs.get('blocked_chains', 0)}）"
            f" ｜ 负证据未覆盖组 {gs.get('negative_groups_with_uncovered', 0)}"
            f"（失效 {gs.get('negative_invalidated', 0)}）｜ blocked intent "
            f"{gs.get('blocked_intents', 0)} ｜ 矩阵路径 {gs.get('matrix_paths', 0)}"
            f"/请求 {gs.get('matrix_requests', 0)} ｜ report_ready="
            f"{bool(gs.get('report_ready'))}")
    lines.append("")
    lines.append("## 排序候选（含原因）")
    if not rows:
        lines.append("- （无候选）")
    for pos, row in enumerate(rows[: max(1, int(limit or 10))], 1):
        gk = str(row.get("gap_kind") or "")
        label = GAP_KIND_LABELS.get(gk, "")
        prefix = f"[{label}] " if label else ""
        lines.append(f"{pos}. {prefix}{_clip(row.get('text') or row.get('summary') or row.get('id'), 140)}")
        lines.append(f"   {explain(row)}")
        reason = str(row.get("gap_reason") or "").strip()
        if not reason:
            for r in _seq(row.get("reasons"))[:2]:
                if str(r).strip():
                    reason = str(r).strip()
                    break
        if reason:
            lines.append(f"   原因：{_clip(reason, 240)}")
        hint = str(row.get("action_hint") or "").strip()
        if hint:
            lines.append(f"   下一步：{_clip(hint, 200)}")
    text = "\n".join(lines) + "\n"
    cap = int(max_chars or 0)
    if cap and len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


# --------------------------------------------------------------------------- #
# read-only CLI
# --------------------------------------------------------------------------- #
class _ReadOnlyStore:
    """Tiny async store facade over a read-only SQLite connection."""

    def __init__(self, path: "Path") -> None:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        self.path = Path(path)
        self.con = sqlite3.connect(uri, uri=True, timeout=10.0, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA query_only=ON")

    async def _fetchall(self, sql: str, args: Sequence[Any] = ()) -> list[dict[str, Any]]:
        cur = self.con.execute(sql, tuple(args))
        try:
            return [dict(r) for r in cur.fetchall()]
        finally:
            cur.close()

    async def _fetchone(self, sql: str, args: Sequence[Any] = ()) -> dict[str, Any] | None:
        cur = self.con.execute(sql, tuple(args))
        try:
            row = cur.fetchone()
            return dict(row) if row is not None else None
        finally:
            cur.close()

    async def get_setting(self, key: str, default: Any = None) -> Any:
        row = await self._fetchone("SELECT value FROM settings WHERE key=?", (key,))
        if row is None:
            return default
        raw = row.get("value")
        try:
            got = json.loads(raw) if isinstance(raw, str) and raw.strip() else raw
        except Exception:                                        # noqa: BLE001
            got = raw
        return got if got is not None else (raw if raw is not None else default)

    async def get_task(self, task_id: str) -> dict[str, Any]:
        return await self._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,)) or {}

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.con.close()


def _default_db() -> "Path":
    env = os.environ.get("QSIGHT_DB") or os.environ.get("QS_INFO_VALUE_DB")
    if env:
        return Path(env)
    p = Path("data/qsight.db")
    if p.exists():
        return p
    with contextlib.suppress(Exception):
        from qsight.config import get_settings

        base = getattr(get_settings(), "data_dir", None)
        if base:
            return Path(base) / "qsight.db"
    return p


def _run_sync(factory: Any) -> Any:
    """Run an async CLI job; safe both inside and outside a running event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(factory())
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(factory())).result()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.info_value",
        description="docs/359 info-value report: gap candidates (findings/chains/negative/"
                    "matrix/report) ranked with reasons")
    parser.add_argument("--db", default=None, help="qsight.db path (default: QSIGHT_DB or data/qsight.db)")
    parser.add_argument("--task", "--task-id", dest="task_id", required=True, help="task id")
    parser.add_argument("--json", action="store_true", help="print the full JSON ranking document")
    parser.add_argument("--out", default="", help="write output to a file (UTF-8)")
    parser.add_argument("--limit", type=int, default=10, help="number of ranked candidates")
    parser.add_argument("--max-chars", type=int, default=12000, help="text output cap")
    parser.add_argument("--no-gaps", action="store_true",
                        help="exclude gap candidates (legacy open-intent/hypothesis only)")
    args = parser.parse_args(argv)
    db_path = Path(args.db).expanduser() if args.db else _default_db()
    if not db_path.is_file():
        msg = f"DB 不存在：{db_path}"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
              file=sys.stderr)
        return 2
    store = _ReadOnlyStore(db_path)
    try:
        async def _run() -> tuple[dict[str, Any], bool]:
            task = await store.get_task(args.task_id)
            sig = await collect_signals(store, args.task_id)
            doc = await rank_document(store, args.task_id, limit=max(1, args.limit),
                                      include_gaps=not args.no_gaps, signals=sig)
            return doc, bool(task)

        try:
            doc, exists = _run_sync(_run)
        except Exception as exc:                             # noqa: BLE001
            msg = f"信息价值报告失败：{type(exc).__name__}: {exc}"
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
                  file=sys.stderr)
            return 1
        if not exists:
            msg = f"任务不存在：{args.task_id}（db={db_path}）"
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
                  file=sys.stderr)
            return 2
        text = (json.dumps(doc, ensure_ascii=False, indent=2) if args.json
                else render_report(doc, limit=args.limit, max_chars=args.max_chars))
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        print(text)
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
