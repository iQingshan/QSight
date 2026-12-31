"""Evidence applicability and conflict ledger (docs/357 P0, generic).

The rest of QSight writes facts / findings / observations / credentials with
plenty of *content*, but only a thin layer of *applicability* metadata.  This
module keeps that missing layer small and read-only:

* an :class:`EvidenceRecord` carries where it came from, when it was observed,
  until when it is valid, which target / version / session it applies to, what
  it supports or contradicts, and its evidence grade;
* ``observed`` / ``inferred`` / ``verified`` are three distinct strengths -- a
  direct observation is not an inference, and an inference is not a verified
  result.  ``candidate`` / ``verified`` / ``impact-proven`` are likewise three
  distinct claim states: a candidate (or a verified vulnerability) is not an
  impact proof;
* stale or expired evidence is invalidated for the *current* target / version
  / session and is never returned as applicable; conflicting evidence is kept
  (both sides) and surfaced instead of silently overwriting one side;
* builders adapt existing facts, findings, exchanges and credentials without
  changing their tables (no schema change, no task / arena / tool edits);
* :func:`render_planner_context` produces a compact prompt block (bounded by
  ``max_chars``) and :func:`planner_context` loads + renders it for a task.

The functions are pure except for the explicit ``*_task`` / helper loaders.
Record secrets (credential password / token / cookie) are never copied into
summaries, details, metadata or rendered context.
"""

from __future__ import annotations

import contextlib
import json
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- #
# Public vocabulary
# --------------------------------------------------------------------------- #
GRADE_OBSERVED = "observed"
GRADE_INFERRED = "inferred"
GRADE_VERIFIED = "verified"
GRADES: tuple[str, ...] = (GRADE_OBSERVED, GRADE_INFERRED, GRADE_VERIFIED)
GRADE_RANK: dict[str, int] = {
    GRADE_OBSERVED: 1, GRADE_INFERRED: 2, GRADE_VERIFIED: 3,
}
GRADE_LABELS: dict[str, str] = {
    GRADE_OBSERVED: "observed（直接观察）",
    GRADE_INFERRED: "inferred（推断/候选）",
    GRADE_VERIFIED: "verified（独立复现）",
}

CLAIM_CANDIDATE = "candidate"
CLAIM_VERIFIED = "verified"
CLAIM_IMPACT = "impact-proven"
CLAIM_STATES: tuple[str, ...] = (CLAIM_CANDIDATE, CLAIM_VERIFIED, CLAIM_IMPACT)

DEFAULT_CONFIDENCE: dict[str, float] = {
    GRADE_OBSERVED: 0.7, GRADE_INFERRED: 0.5, GRADE_VERIFIED: 0.9,
}

_GRADE_ALIASES: dict[str, str] = {
    "observed": GRADE_OBSERVED, "observation": GRADE_OBSERVED,
    "observe": GRADE_OBSERVED, "seen": GRADE_OBSERVED, "raw": GRADE_OBSERVED,
    "direct": GRADE_OBSERVED,
    "inferred": GRADE_INFERRED, "inference": GRADE_INFERRED,
    "infer": GRADE_INFERRED, "hypothesis": GRADE_INFERRED,
    "hypothesized": GRADE_INFERRED, "candidate": GRADE_INFERRED,
    "suspected": GRADE_INFERRED, "suspect": GRADE_INFERRED,
    "unverified": GRADE_INFERRED,
    "verified": GRADE_VERIFIED, "verification": GRADE_VERIFIED,
    "verify": GRADE_VERIFIED, "confirmed": GRADE_VERIFIED,
    "reproduced": GRADE_VERIFIED, "impact-proven": GRADE_VERIFIED,
    "impact_proven": GRADE_VERIFIED,
}

_NEGATIVE_VERIFY_STATES = {
    "not_reproduced", "not-reproduced", "notreproduced", "discarded",
    "false_positive", "false-positive", "invalid", "refuted", "rejected",
}
_INVALID_ROW_STATES = {"stale", "refuted", "expired", "invalid", "invalidated", "archived"}
_STATE_REASONS = {
    "stale": "stale", "refuted": "refuted", "expired": "expired",
    "invalid": "invalidated", "invalidated": "invalidated", "archived": "archived",
}

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
_HOSTPORT_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{2,5}))?", re.I)

__all__ = [
    "GRADE_OBSERVED", "GRADE_INFERRED", "GRADE_VERIFIED", "GRADES",
    "GRADE_RANK", "GRADE_LABELS", "CLAIM_CANDIDATE", "CLAIM_VERIFIED",
    "CLAIM_IMPACT", "CLAIM_STATES",
    "EvidenceRecord", "EvidenceConflict", "ApplicabilityResult",
    "normalize_grade", "grade_rank", "claim_state", "normalize_target",
    "target_matches", "evaluate", "invalidate_stale", "filter_applicable",
    "detect_conflicts", "build_from_facts", "build_from_findings",
    "build_from_exchanges", "build_from_credentials", "current_context",
    "build_records", "collect_records", "evaluate_task", "evaluate_store",
    "render_planner_context", "render", "planner_context", "applicability_context",
]


# --------------------------------------------------------------------------- #
# Small parsing helpers
# --------------------------------------------------------------------------- #
def _mapping(row: Any) -> dict[str, Any]:
    if isinstance(row, Mapping):
        return dict(row)
    try:
        return dict(row)
    except Exception:                                           # noqa: BLE001
        return {}


def _json_obj(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (str, bytes)):
        try:
            got = json.loads(value)
            return dict(got) if isinstance(got, Mapping) else {}
        except Exception:                                       # noqa: BLE001
            return {}
    return {}


def _first_text(*values: Any) -> str:
    for value in values:
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, (list, tuple, set)):
            for item in value:
                text = str(item or "").strip()
                if text:
                    return text
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def _as_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    items: list[Any]
    if isinstance(value, (list, tuple, set)):
        items = list(value)
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return []
        try:
            got = json.loads(s)
            items = got if isinstance(got, list) else [got]
        except Exception:                                       # noqa: BLE001
            items = re.split(r"[,，;；\n]+", s)
    else:
        items = [value]
    out: list[str] = []
    for item in items:
        if isinstance(item, Mapping):
            item = item.get("id") or item.get("claim_id") or item.get("value") or ""
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _clamp(value: Any, default: float) -> float:
    x = _as_float(value)
    if x is None:
        return float(default)
    # Accept 0..100 percentage values (e.g. 85), but treat small out-of-range
    # floats like 1.7 as saturated confidence rather than 1.7%.
    if 5.0 <= x <= 100.0:
        x = x / 100.0
    return max(0.0, min(1.0, x))


def _parse_dt(value: Any, *, end_of_day: bool = False) -> datetime | None:
    """Parse ISO / numeric epoch seconds (or ms) to an aware UTC datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        dt = value
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        x = float(value)
        if x <= 0:
            return None
        if x > 1e12:
            x /= 1000.0
        try:
            return datetime.fromtimestamp(x, timezone.utc)
        except Exception:                                       # noqa: BLE001
            return None
    s = str(value).strip()
    if not s:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", s):
        return _parse_dt(float(s), end_of_day=end_of_day)
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
            dt = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end_of_day:
                dt = dt + timedelta(days=1) - timedelta(microseconds=1)
            return dt
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:                                           # noqa: BLE001
        return None


def _now_dt(value: Any = None) -> datetime:
    return _parse_dt(value) or datetime.now(timezone.utc)


def _iso_time(value: Any) -> str:
    """Best-effort ISO-8601 string; numeric epochs are converted, strings kept."""
    if value is None or value == "" or isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        dt = _parse_dt(value)
        return dt.isoformat() if dt else ""
    s = str(value).strip()
    if re.fullmatch(r"\d+(?:\.\d+)?", s):
        dt = _parse_dt(float(s))
        return dt.isoformat() if dt else ""
    return s


def _clip(text: Any, limit: int) -> str:
    s = " ".join(str(text or "").split())
    if limit <= 0:
        return ""
    return s if len(s) <= limit else s[: max(0, limit - 1)].rstrip() + "…"


def _infer_version(observed_at: Any, current_version: str, version_since: Any) -> str:
    """Version inference for unversioned rows: only when observed after boundary."""
    if not current_version or not version_since:
        return ""
    obs = _parse_dt(observed_at)
    since = _parse_dt(version_since)
    # SQLite rows store timestamps at second precision while the epoch boundary
    # carries microseconds; floor the boundary so rows written in the same
    # second as the bump are not falsely treated as pre-version.
    if obs is not None and since is not None and obs >= since.replace(microsecond=0):
        return str(current_version)
    return ""


# --------------------------------------------------------------------------- #
# Vocabulary normalization / matching
# --------------------------------------------------------------------------- #
def normalize_grade(value: Any, default: str = GRADE_OBSERVED) -> str:
    """Map a synonym to one of observed / inferred / verified.

    Unknown values fall back to ``default`` and never silently upgrade: an
    ``observed`` label can never become ``verified`` without an explicit
    verified value.
    """
    s = str(value or "").strip().lower()
    if s in _GRADE_ALIASES:
        return _GRADE_ALIASES[s]
    return default


def grade_rank(value: Any) -> int:
    """Ordinal rank: observed < inferred < verified (unknown = -1)."""
    g = normalize_grade(value, default="")
    return GRADE_RANK.get(g, -1)


def claim_state(grade: Any, impact_proven: bool = False) -> str:
    """Candidate / verified / impact-proven -- never collapses candidate to impact."""
    g = normalize_grade(grade, default=GRADE_OBSERVED)
    if bool(impact_proven) and g == GRADE_VERIFIED:
        return CLAIM_IMPACT
    if g == GRADE_VERIFIED:
        return CLAIM_VERIFIED
    return CLAIM_CANDIDATE


def normalize_target(value: Any) -> str:
    """Normalize an origin / host[:port] / scope entry to ``host[:port]`` lowercase."""
    if value is None or value == "" or isinstance(value, bool):
        return ""
    if isinstance(value, (list, tuple, set)):
        for item in value:
            got = normalize_target(item)
            if got:
                return got
        return ""
    s = str(value).strip().lower()
    if not s or s == "*":
        return ""
    if "://" not in s and s.startswith("//"):
        s = "http:" + s
    try:
        if "://" in s:
            parts = urlsplit(s)
            host = (parts.hostname or "").lower()
            port = parts.port
        else:
            head = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if head.startswith("["):
                # Generic IPv6 / bracketed host: keep as-is except lowercasing.
                return head
            if ":" in head:
                host, maybe_port = head.rsplit(":", 1)
                port = int(maybe_port) if maybe_port.isdigit() else None
                if port is None:
                    host = head
            else:
                host, port = head, None
    except Exception:                                           # noqa: BLE001
        return s.split("/", 1)[0]
    host = host.strip("[]")
    if not host:
        return ""
    return f"{host}:{port}" if port else host


def _targets_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, (str, bytes)):
        items: list[Any] = [value.decode("utf-8", "replace") if isinstance(value, bytes) else value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [value]
    out: list[str] = []
    for item in items:
        norm = normalize_target(item)
        if norm and norm not in out:
            out.append(norm)
    return out


def _hostport(norm: str) -> tuple[str, str]:
    if norm.startswith("["):
        return norm, ""
    if ":" in norm:
        host, port = norm.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return norm, ""


def target_matches(record_target: Any, current_target: Any) -> bool:
    """Does a record's target apply to the current target(s)?

    An unspecified record target is a wildcard.  ``host`` matches ``host:port``
    but two explicit different ports do not match.  ``current_target`` may be a
    single string or a sequence (task scope / target epoch addresses).
    """
    rt = normalize_target(record_target)
    if not rt:
        return True
    currents = _targets_list(current_target)
    if not currents:
        return True
    rh, rp = _hostport(rt)
    for ct in currents:
        if rt == ct:
            return True
        ch, cp = _hostport(ct)
        if rh == ch and (not rp or not cp):
            return True
    return False


def _version_matches(record_version: str, current_version: str,
                     observed_at: Any, version_since: Any) -> bool:
    if not current_version:
        return True
    rv = str(record_version or "").strip().casefold()
    if rv:
        return rv == str(current_version).strip().casefold()
    # No recorded version: if we know when the current version started, an
    # observation from before that boundary cannot be assumed current.
    obs = _parse_dt(observed_at)
    since = _parse_dt(version_since)
    if obs is not None and since is not None:
        return obs >= since.replace(microsecond=0)
    return True


def _session_matches(record_session: str, current_session: str) -> bool:
    rs = str(record_session or "").strip()
    if not rs or not current_session:
        return True
    return rs == str(current_session).strip()


# --------------------------------------------------------------------------- #
# Record / conflict / result types
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class EvidenceRecord:
    """One evidence item with explicit applicability metadata.

    Grades: ``observed`` (raw observation, not proof), ``inferred``
    (interpretation / candidate), ``verified`` (independently reproduced).
    Claim state is separate: ``impact_proven`` is only honoured for a verified
    record, so ``candidate != impact`` is an enforced invariant.
    """

    id: str = ""
    kind: str = "fact"                 # fact / finding / exchange / credential
    summary: str = ""
    detail: str = ""
    source: str = ""                   # tool / agent / inference / ...
    grade: str = ""                    # observed / inferred / verified
    observed_at: str = ""
    valid_until: str = ""              # ISO or epoch seconds
    target: str = ""
    scope_ref: str = ""
    version: str = ""
    session_id: str = ""
    confidence: float | str | None = None
    supports: list[str] = field(default_factory=list)
    contradicts: list[str] = field(default_factory=list)
    context: str = ""
    claim_id: str = ""                 # defaults to the record id (implicit claim)
    impact_proven: bool = False
    impact_state: str = "suspected"
    state: str = "active"
    invalidated: bool = False
    invalid_reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.id = str(self.id or "")
        self.kind = str(self.kind or "fact").strip().lower()
        self.summary = " ".join(str(self.summary or "").split())
        self.detail = str(self.detail or "")
        self.source = str(self.source or "").strip()
        raw_conf = self.confidence
        conf_label = normalize_grade(raw_conf, default="") if isinstance(raw_conf, str) else ""
        g = normalize_grade(self.grade, default="")
        if not g:
            g = conf_label or GRADE_OBSERVED
        self.grade = g
        if isinstance(raw_conf, str):
            self.confidence = DEFAULT_CONFIDENCE.get(g, 0.5)
        else:
            self.confidence = _clamp(raw_conf, DEFAULT_CONFIDENCE.get(g, 0.5))
        self.observed_at = _iso_time(self.observed_at)
        self.valid_until = _iso_time(self.valid_until)
        self.target = _first_text(self.target)
        self.scope_ref = str(self.scope_ref or "").strip()
        self.version = str(self.version or "").strip()
        self.session_id = str(self.session_id or "").strip()
        self.supports = _as_list(self.supports)
        self.contradicts = _as_list(self.contradicts)
        self.context = str(self.context or "").strip()
        self.claim_id = str(self.claim_id or "").strip()
        # Enforce: only verified evidence can be impact-proven.
        imp = str(self.impact_state or "").strip().lower()
        if imp == "impact_proven":
            imp = "impact-proven"
        self.impact_state = imp or "suspected"
        wants_impact = bool(self.impact_proven or self.impact_state == "impact-proven")
        self.impact_proven = bool(wants_impact and self.grade == GRADE_VERIFIED)
        if self.impact_proven:
            self.impact_state = "impact-proven"
        elif self.impact_state == "impact-proven":
            self.impact_state = "vulnerable" if self.grade == GRADE_VERIFIED else "suspected"
        self.state = str(self.state or "active").strip().lower()
        self.invalidated = bool(self.invalidated)
        self.invalid_reason = str(self.invalid_reason or "").strip()
        self.metadata = dict(self.metadata or {})

    # -- derived properties -------------------------------------------------
    @property
    def effective_claim(self) -> str:
        return self.claim_id or self.id

    @property
    def claim_state(self) -> str:
        return claim_state(self.grade, self.impact_proven)

    @property
    def is_candidate(self) -> bool:
        return self.claim_state == CLAIM_CANDIDATE

    @property
    def is_impact(self) -> bool:
        return self.claim_state == CLAIM_IMPACT

    # -- validity ------------------------------------------------------------
    def is_expired(self, now: Any = None) -> bool:
        if not self.valid_until:
            return False
        until = _parse_dt(self.valid_until, end_of_day=True)
        if until is None:
            # An unparseable expiry cannot establish validity -> fail closed.
            return True
        return until <= _now_dt(now)

    def is_stale(self, *, target: Any = None, version: str = "", session_id: str = "",
                 version_since: Any = None, now: Any = None) -> bool:
        """True when this record cannot support a judgement in the current context."""
        return bool(self.inapplicability_reason(
            target=target, version=version, session_id=session_id,
            version_since=version_since, now=now))

    def inapplicability_reason(self, *, target: Any = None, version: str = "",
                               session_id: str = "", version_since: Any = None,
                               now: Any = None) -> str:
        """Empty string means applicable; otherwise a stable reason code."""
        if self.invalidated:
            return self.invalid_reason or "invalidated"
        if self.state in _INVALID_ROW_STATES:
            return _STATE_REASONS.get(self.state, "invalidated")
        if self.is_expired(now):
            return "expired"
        if not target_matches(self.target, target):
            return "target_mismatch"
        if not _version_matches(self.version, version, self.observed_at, version_since):
            return "version_mismatch"
        if not _session_matches(self.session_id, session_id):
            return "session_mismatch"
        return ""

    def applies(self, **kwargs: Any) -> bool:
        return not self.inapplicability_reason(**kwargs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind, "summary": self.summary,
            "source": self.source, "grade": self.grade,
            "claim_state": self.claim_state, "confidence": self.confidence,
            "observed_at": self.observed_at, "valid_until": self.valid_until,
            "target": self.target, "scope_ref": self.scope_ref,
            "version": self.version, "session_id": self.session_id,
            "supports": list(self.supports), "contradicts": list(self.contradicts),
            "claim_id": self.claim_id, "impact_proven": self.impact_proven,
            "impact_state": self.impact_state, "context": self.context,
            "state": self.state, "invalidated": self.invalidated,
            "invalid_reason": self.invalid_reason,
        }


@dataclass(slots=True)
class EvidenceConflict:
    """A preserved contradiction: who supports a claim and who contradicts it."""

    claim: str
    support_ids: list[str] = field(default_factory=list)
    contradict_ids: list[str] = field(default_factory=list)
    kind: str = "claim"               # claim / textual / numeric
    target: str = ""

    @property
    def supports(self) -> list[str]:
        return list(self.support_ids)

    @property
    def contradicts(self) -> list[str]:
        return list(self.contradict_ids)

    @property
    def supporting_ids(self) -> list[str]:
        return list(self.support_ids)

    @property
    def contradicting_ids(self) -> list[str]:
        return list(self.contradict_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim": self.claim, "supports": list(self.support_ids),
            "contradicts": list(self.contradict_ids), "support_ids": list(self.support_ids),
            "contradict_ids": list(self.contradict_ids), "kind": self.kind,
            "target": self.target,
        }


@dataclass(slots=True)
class ApplicabilityResult:
    """Result of applying target / version / session / time validity."""

    records: list[EvidenceRecord] = field(default_factory=list)
    applicable: list[EvidenceRecord] = field(default_factory=list)
    invalidated: list[EvidenceRecord] = field(default_factory=list)
    expired: list[EvidenceRecord] = field(default_factory=list)
    stale: list[EvidenceRecord] = field(default_factory=list)
    conflicts: list[EvidenceConflict] = field(default_factory=list)
    counts: dict[str, Any] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)

    @property
    def active(self) -> list[EvidenceRecord]:
        return list(self.applicable)

    @property
    def stale_records(self) -> list[EvidenceRecord]:
        return list(self.stale)

    def __len__(self) -> int:
        return len(self.applicable)

    def __iter__(self):
        return iter(self.applicable)

    def summary(self) -> dict[str, Any]:
        counts = dict(self.counts or {})
        counts["by_grade"] = dict(counts.get("by_grade") or {})
        counts["by_claim_state"] = dict(counts.get("by_claim_state") or {})
        counts["conflict_claims"] = [c.claim for c in self.conflicts[:6]]
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "counts": self.summary(),
            "applicable": [r.to_dict() for r in self.applicable],
            "invalidated": [r.to_dict() for r in self.invalidated],
            "conflicts": [c.to_dict() for c in self.conflicts],
            "context": dict(self.context),
        }


def _coerce_record(item: Any) -> EvidenceRecord | None:
    if isinstance(item, EvidenceRecord):
        return item
    if isinstance(item, Mapping):
        allowed = {f for f in EvidenceRecord.__dataclass_fields__}  # type: ignore[attr-defined]
        return EvidenceRecord(**{k: v for k, v in item.items() if k in allowed})
    return None


# --------------------------------------------------------------------------- #
# Conflict detection (keep both sides; never overwrite)
# --------------------------------------------------------------------------- #
def _text_conflict(record: EvidenceRecord, previous: list[EvidenceRecord]) -> tuple[str, str] | None:
    """Optional textual/numeric opposition check reusing core.conflict."""
    if not (record.summary or record.detail):
        return None
    blob = f"{record.summary}\n{record.detail}".strip()
    prev = [{"id": p.id, "summary": p.summary, "detail": p.detail} for p in previous]
    if not prev:
        return None
    try:
        from qsight.core import conflict as _cf

        hit = _cf.find_conflict(blob, prev)
        if hit:
            entity, old = hit
            return str(entity or "textual"), "textual"
        num = _cf.find_numeric_conflict(blob, prev)
        if num:
            field, value, old = num
            return f"{field}={value}", "numeric"
    except Exception:                                           # noqa: BLE001
        return None
    return None


def detect_conflicts(records: Iterable[EvidenceRecord]) -> list[EvidenceConflict]:
    """Find explicit and textual contradictions among (already applicable) records.

    Both supporting and contradicting records are returned; nothing is dropped.
    Explicit metadata is authoritative: a record implicitly supports its own
    claim id, and may list claim ids in ``supports`` / ``contradicts``.
    """
    recs = [r for r in records if isinstance(r, EvidenceRecord)]
    if len(recs) < 2:
        return []

    sup_by: dict[str, list[EvidenceRecord]] = {}
    con_by: dict[str, list[EvidenceRecord]] = {}
    for rec in recs:
        own = rec.effective_claim
        if own:
            sup_by.setdefault(own, []).append(rec)
        for claim in rec.supports:
            sup_by.setdefault(claim, []).append(rec)
        for claim in rec.contradicts:
            con_by.setdefault(claim, []).append(rec)

    conflicts: list[EvidenceConflict] = []
    seen_groups: set[frozenset[str]] = set()
    pair_keys: set[frozenset[str]] = set()

    def add(claim: str, sup: list[EvidenceRecord], con: list[EvidenceRecord],
            kind: str, target: str = "") -> None:
        con_ids_set = {r.id for r in con}
        sup_ids: list[str] = []
        for rec in sup:
            if rec.id not in con_ids_set and rec.id not in sup_ids:
                sup_ids.append(rec.id)
        con_ids: list[str] = []
        for rec in con:
            if rec.id not in sup_ids and rec.id not in con_ids:
                con_ids.append(rec.id)
        if not sup_ids or not con_ids:
            return
        group = frozenset(sup_ids) | frozenset(con_ids)
        if group in seen_groups:
            return
        seen_groups.add(group)
        for a in sup_ids:
            for b in con_ids:
                pair_keys.add(frozenset((a, b)))
        conflicts.append(EvidenceConflict(
            claim=claim, support_ids=sup_ids, contradict_ids=con_ids,
            kind=kind, target=target))

    for claim in sorted(set(sup_by) | set(con_by)):
        sup, con = sup_by.get(claim, []), con_by.get(claim, [])
        if not sup or not con:
            continue
        target = _first_text(*[r.target for r in (sup + con) if r.target])
        add(claim, sup, con, "claim", target)

    # Best-effort textual/numeric opposition (same idea as docs/183 conflict).
    ordered = sorted(
        recs,
        key=lambda r: (_parse_dt(r.observed_at) or datetime.min.replace(tzinfo=timezone.utc), r.id),
    )
    max_text = 48
    for i, rec in enumerate(ordered[:max_text]):
        previous = ordered[:i]
        if not previous:
            continue
        # Ignore records explicitly tied to a different target.
        prev = [p for p in previous if target_matches(p.target, rec.target or None)]
        if not prev:
            continue
        # If every pair was already reported explicitly, skip the expensive text pass.
        if all(frozenset((rec.id, p.id)) in pair_keys for p in prev):
            continue
        hit = _text_conflict(rec, prev)
        if not hit:
            continue
        claim, kind = hit
        # Determine which older record actually conflicted, so we don't pair
        # with all earlier records.  Re-run per pair only when needed.
        for p in reversed(prev):
            if frozenset((rec.id, p.id)) in pair_keys:
                continue
            pair_hit = _text_conflict(rec, [p])
            if not pair_hit:
                continue
            p_claim, p_kind = pair_hit
            add(p_claim, [rec], [p], p_kind, target=_first_text(rec.target, p.target))
            break

    conflicts.sort(key=lambda c: (0 if c.kind == "claim" else 1, c.claim, c.support_ids, c.contradict_ids))
    return conflicts


# --------------------------------------------------------------------------- #
# Evaluation / invalidation / filtering
# --------------------------------------------------------------------------- #
def _counts(records: list[EvidenceRecord], applicable: list[EvidenceRecord],
            invalidated: list[EvidenceRecord], expired: list[EvidenceRecord],
            stale: list[EvidenceRecord], conflicts: list[EvidenceConflict]) -> dict[str, Any]:
    by_grade = {g: 0 for g in GRADES}
    by_claim = {c: 0 for c in CLAIM_STATES}
    for rec in applicable:
        by_grade[rec.grade] = by_grade.get(rec.grade, 0) + 1
        by_claim[rec.claim_state] = by_claim.get(rec.claim_state, 0) + 1
    return {
        "total": len(records),
        "applicable": len(applicable),
        "invalidated": len(invalidated),
        "expired": len(expired),
        "stale": len(stale),
        "conflicts": len(conflicts),
        "by_grade": by_grade,
        "by_claim_state": by_claim,
    }


def evaluate(records: Iterable[Any], *, target: Any = None, version: str = "",
             session_id: str = "", version_since: Any = None, now: Any = None,
             context: Mapping[str, Any] | None = None) -> ApplicabilityResult:
    """Split records into applicable vs stale/expired/invalidated, keeping conflicts.

    ``target`` may be a target or a sequence of targets (task scope / epoch).
    Unspecified target/version/session fields are wildcards; a record with an
    explicit value that does not match the current context is invalidated.
    """
    recs = [r for r in (_coerce_record(x) for x in (records or [])) if r is not None]
    applicable: list[EvidenceRecord] = []
    invalidated: list[EvidenceRecord] = []
    expired: list[EvidenceRecord] = []
    stale: list[EvidenceRecord] = []
    for rec in recs:
        reason = rec.inapplicability_reason(
            target=target, version=str(version or ""), session_id=str(session_id or ""),
            version_since=version_since, now=now)
        if not reason:
            applicable.append(rec)
            continue
        bad = replace(rec, invalidated=True, invalid_reason=reason)
        invalidated.append(bad)
        if reason == "expired" or reason.startswith("expired"):
            expired.append(bad)
        else:
            stale.append(bad)
    conflicts = detect_conflicts(applicable)
    counts = _counts(recs, applicable, invalidated, expired, stale, conflicts)
    return ApplicabilityResult(
        records=recs, applicable=applicable, invalidated=invalidated,
        expired=expired, stale=stale, conflicts=conflicts, counts=counts,
        context=dict(context or {}),
    )


def invalidate_stale(records: Iterable[Any], *, target: Any = None, version: str = "",
                     session_id: str = "", version_since: Any = None, now: Any = None,
                     context: Mapping[str, Any] | None = None) -> ApplicabilityResult:
    """Invalidate stale / expired records and return the full applicability result.

    Invalidated copies carry ``invalidated=True`` and ``invalid_reason``; the
    input records are not mutated.  Conflicts among the remaining applicable
    records are preserved.
    """
    return evaluate(records, target=target, version=version, session_id=session_id,
                    version_since=version_since, now=now, context=context)


def filter_applicable(records: Iterable[Any], *, target: Any = None, version: str = "",
                      session_id: str = "", version_since: Any = None, now: Any = None,
                      keep_conflicts: bool = True) -> list[EvidenceRecord]:
    """Return records applicable to the current context (conflicts kept by default)."""
    report = evaluate(records, target=target, version=version, session_id=session_id,
                      version_since=version_since, now=now)
    if keep_conflicts or not report.conflicts:
        return list(report.applicable)
    conflicted = {cid for c in report.conflicts for cid in (c.support_ids + c.contradict_ids)}
    return [r for r in report.applicable if r.id not in conflicted]


# --------------------------------------------------------------------------- #
# Builders from existing tables / rows (read-only adapters)
# --------------------------------------------------------------------------- #
def _safe_common_metadata(payload: Mapping[str, Any]) -> dict[str, Any]:
    # Only small, non-secret audit fields; never copy tokens/cookies/passwords.
    out: dict[str, Any] = {}
    for key in ("intent_id", "provenance_ref", "credential_id", "session_id",
                "claim_id", "entity", "subject", "deployment"):
        val = payload.get(key)
        if val not in (None, "", [], {}):
            out[key] = val
    return out


def _supports_contradicts(payload: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    return _as_list(payload.get("supports")), _as_list(payload.get("contradicts"))


def build_from_facts(facts: Iterable[Any], *, default_target: str = "", version: str = "",
                     version_since: Any = None, default_session_id: str = "") -> list[EvidenceRecord]:
    """Adapt ``exploration_nodes`` fact rows (or dicts) to records.

    Metadata is read from ``payload`` when present: ``grade`` / ``confidence``,
    ``observed_at``, ``valid_until``, ``target`` / ``host`` / ``scope_ref``,
    ``version`` / ``deployment``, ``session_id``, ``supports``, ``contradicts``,
    ``context``, ``claim_id``, ``impact_state`` / ``impact_proven``.
    """
    out: list[EvidenceRecord] = []
    for row in facts or []:
        d = _mapping(row)
        if not d:
            continue
        payload = _json_obj(d.get("payload"))
        fid = int(d.get("id") or 0) if str(d.get("id") or "").isdigit() else d.get("id") or 0
        state = str(d.get("state") or "open").strip().lower()
        observed_at = _iso_time(_first_text(
            payload.get("observed_at"), payload.get("timestamp"),
            payload.get("created_at"), d.get("created_at"), d.get("updated_at")))
        observed_flag = bool(payload.get("observed") or payload.get("provenance_ref")
                             or payload.get("provenance"))
        synthetic = bool(payload.get("synthetic"))
        raw_source = str(payload.get("source") or "").strip().lower()
        raw_grade = _first_text(payload.get("grade"), payload.get("confidence")
                                if isinstance(payload.get("confidence"), str) else "")
        if raw_grade:
            grade = normalize_grade(raw_grade, default=GRADE_OBSERVED)
        elif synthetic or raw_source in ("inference", "inferred", "model", "deduced"):
            grade = GRADE_INFERRED
        elif payload.get("verified") is True and synthetic is False and payload.get("verified_by"):
            # Explicit proof metadata only; an ordinary fact is never upgraded.
            grade = GRADE_VERIFIED
        else:
            grade = GRADE_OBSERVED
        source = _first_text(payload.get("source"),
                             "tool" if observed_flag else ("inference" if synthetic else "agent"))
        rec_target = _first_text(payload.get("target"), payload.get("host"),
                                 payload.get("origin"), payload.get("scope_ref"),
                                 payload.get("url"), default_target)
        if not rec_target:
            ents = payload.get("entities")
            if isinstance(ents, list):
                hosts: list[str] = []
                for ent in ents:
                    text = str(ent or "")
                    for prefix in ("hostport:", "host:", "ip:"):
                        if text.startswith(prefix):
                            val = text[len(prefix):].strip()
                            if val and val not in hosts:
                                hosts.append(val)
                            break
                if len(hosts) == 1:
                    rec_target = hosts[0]
        rec_version = _first_text(payload.get("version"), payload.get("deployment"),
                                  payload.get("target_version"))
        if not rec_version:
            rec_version = _infer_version(observed_at, version, version_since)
        rec_session = _first_text(payload.get("session_id"), payload.get("session"),
                                  default_session_id)
        supports, contradicts = _supports_contradicts(payload)
        valid_until = _iso_time(_first_text(payload.get("valid_until"), payload.get("expires_at"),
                                              payload.get("expiry")))
        if not valid_until:
            exp_in = _as_float(payload.get("expires_in"))
            obs_dt = _parse_dt(observed_at)
            if exp_in is not None and obs_dt is not None and exp_in > 0:
                valid_until = (obs_dt + timedelta(seconds=exp_in)).isoformat()
        impact_proven = bool(payload.get("impact_proven"))
        rec = EvidenceRecord(
            id=f"fact:{fid}", kind="fact",
            summary=str(d.get("summary") or ""), detail=str(d.get("detail") or ""),
            source=source, grade=grade,
            confidence=payload.get("confidence") if not isinstance(payload.get("confidence"), str)
            else None,
            observed_at=observed_at, valid_until=valid_until, target=rec_target,
            scope_ref=_first_text(payload.get("scope_ref")),
            version=rec_version, session_id=rec_session,
            supports=supports, contradicts=contradicts,
            context=_first_text(payload.get("context"), payload.get("scope_ref")),
            claim_id=_first_text(payload.get("claim_id"), payload.get("claim")),
            impact_proven=impact_proven,
            impact_state=_first_text(payload.get("impact_state"),
                                     "impact-proven" if impact_proven else "suspected"),
            state=state,
            invalidated=state in _INVALID_ROW_STATES,
            invalid_reason=_STATE_REASONS.get(state, ""),
            metadata=_safe_common_metadata(payload),
        )
        out.append(rec)
    return out


def _traffic_ref_ids(value: Any) -> list[int]:
    ids: list[int] = []
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:                                       # noqa: BLE001
            raw = _as_list(raw)
    if not isinstance(raw, (list, tuple, set)):
        raw = [raw]
    for item in raw:
        if isinstance(item, Mapping):
            item = item.get("id") or item.get("exchange_id") or ""
        text = str(item or "").strip()
        if text.startswith("exchange:"):
            text = text.split(":", 1)[1]
        if text.isdigit():
            n = int(text)
            if n and n not in ids:
                ids.append(n)
    return ids


def _target_from_text(text: str) -> str:
    blob = str(text or "")
    m = _URL_RE.search(blob)
    if m:
        norm = normalize_target(m.group(0).rstrip(".,;:)]}"))
        if norm:
            return norm
    m = _HOSTPORT_RE.search(blob)
    if m:
        return normalize_target(m.group(0))
    return ""


def build_from_findings(findings: Iterable[Any], *, default_target: str = "",
                        version: str = "", version_since: Any = None,
                        default_session_id: str = "",
                        exchange_targets: Mapping[Any, str] | None = None) -> list[EvidenceRecord]:
    """Adapt ``findings`` rows (or dicts) to records.

    ``verify_state`` maps to grade: verified -> verified, negative/rejected ->
    invalidated inferred, candidate/suspect/other -> inferred.  ``impact_state``
    stays independent: only a verified finding with ``impact_state ==
    'impact-proven'`` yields ``impact_proven=True``; a verified vulnerability
    (``vulnerable``) is still not an impact proof.
    """
    out: list[EvidenceRecord] = []
    ref_targets = {str(k): str(v) for k, v in (exchange_targets or {}).items()}
    for row in findings or []:
        d = _mapping(row)
        if not d:
            continue
        fid_raw = d.get("id") or 0
        fid = int(fid_raw) if str(fid_raw).isdigit() else fid_raw
        title = str(d.get("title") or d.get("summary") or "")
        evidence = str(d.get("evidence") or d.get("report") or d.get("detail") or "")
        verify = str(d.get("verify_state") or "").strip().lower()
        impact_state = str(d.get("impact_state") or "suspected").strip().lower()
        if verify == "verified":
            grade = GRADE_VERIFIED
        else:
            grade = GRADE_INFERRED
        negative = verify in _NEGATIVE_VERIFY_STATES
        observed_at = _iso_time(_first_text(
            d.get("observed_at"), d.get("updated_at"), d.get("created_at")))
        rec_target = _first_text(d.get("target"), default_target)
        if not rec_target:
            for eid in _traffic_ref_ids(d.get("traffic_refs")):
                got = ref_targets.get(str(eid)) or ref_targets.get(str(f"exchange:{eid}"))
                if got:
                    rec_target = got
                    break
        if not rec_target:
            rec_target = _target_from_text(f"{title}\n{evidence}")
        rec_version = _first_text(d.get("version"), d.get("deployment"))
        if not rec_version:
            rec_version = _infer_version(observed_at, version, version_since)
        supports, contradicts = _supports_contradicts(d)
        impact_proven = bool(verify == "verified" and impact_state == "impact-proven")
        source = _first_text(d.get("source"),
                             "tool" if (d.get("traffic_refs") or d.get("evidence_quotes")) else "agent")
        rec = EvidenceRecord(
            id=f"finding:{fid}", kind="finding", summary=title,
            detail=evidence[:1200], source=source, grade=grade,
            confidence=d.get("confidence"), observed_at=observed_at,
            valid_until=_first_text(d.get("valid_until"), d.get("expires_at")),
            target=rec_target, scope_ref=_first_text(d.get("scope_ref")),
            version=rec_version,
            session_id=_first_text(d.get("session_id"), default_session_id),
            supports=supports, contradicts=contradicts,
            context=_first_text(d.get("context"),
                                f"verify={verify or 'candidate'} impact={impact_state or 'suspected'}"),
            claim_id=_first_text(d.get("claim_id")),
            impact_proven=impact_proven, impact_state=impact_state or "suspected",
            state="refuted" if negative else "active",
            invalidated=negative,
            invalid_reason=f"verify_state:{verify}" if negative else "",
            metadata={"finding_id": int(fid) if str(fid).isdigit() else fid,
                      "verify_state": verify, "impact_state": impact_state,
                      "proof_level": d.get("proof_level")},
        )
        out.append(rec)
    return out


def build_from_exchanges(exchanges: Iterable[Any], *, default_target: str = "",
                         version: str = "", version_since: Any = None,
                         default_session_id: str = "") -> list[EvidenceRecord]:
    """Adapt ``exchanges`` rows to observed records; response bodies stay detail."""
    out: list[EvidenceRecord] = []
    for row in exchanges or []:
        d = _mapping(row)
        if not d:
            continue
        eid_raw = d.get("id") or 0
        eid = int(eid_raw) if str(eid_raw).isdigit() else eid_raw
        method = str(d.get("method") or "").strip().upper()
        url = str(d.get("url") or "").strip()
        status = d.get("status", 0)
        host = _first_text(d.get("host"), default_target)
        target = _first_text(d.get("target"), host or _target_from_text(url))
        ts = _iso_time(_first_text(d.get("ts"), d.get("observed_at"), d.get("created_at")))
        rec_version = _first_text(d.get("version"), d.get("deployment"))
        if not rec_version:
            rec_version = _infer_version(ts, version, version_since)
        body = str(d.get("resp_body") or d.get("req_body") or "")
        summary = f"{method or 'HTTP'} {url or host or '/'} -> {status or '?'}"
        rec = EvidenceRecord(
            id=f"exchange:{eid}", kind="exchange", summary=summary,
            detail=body[:600], source="tool", grade=GRADE_OBSERVED,
            observed_at=ts, target=target,
            scope_ref=_first_text(d.get("scope_ref")), version=rec_version,
            session_id=_first_text(d.get("session_id"), default_session_id),
            supports=_as_list(d.get("supports")), contradicts=_as_list(d.get("contradicts")),
            context=_first_text(d.get("context"),
                                f"HTTP {status or '?'} {method} {d.get('path') or ''}"),
            metadata={"exchange_id": int(eid) if str(eid).isdigit() else eid,
                      "status": status, "host": host},
        )
        out.append(rec)
    return out


def _credential_target(d: Mapping[str, Any], meta: Mapping[str, Any]) -> str:
    endpoint = _first_text(d.get("endpoint"), meta.get("endpoint"), meta.get("url"))
    if endpoint:
        return normalize_target(endpoint) or endpoint
    return _first_text(meta.get("target"), meta.get("host"))


def build_from_credentials(credentials: Iterable[Any], *, default_target: str = "",
                           version: str = "", version_since: Any = None,
                           default_session_id: str = "") -> list[EvidenceRecord]:
    """Adapt ``credentials`` rows to observed records WITHOUT secret material.

    Password / token / cookie values never enter summary, detail, context or
    metadata.  Session expiry (``token_expires_at`` / ``valid_until``) drives
    expiration; ``session_id`` comes from explicit metadata when available.
    """
    out: list[EvidenceRecord] = []
    for row in credentials or []:
        d = _mapping(row)
        if not d:
            continue
        cid_raw = d.get("id") or 0
        cid = int(cid_raw) if str(cid_raw).isdigit() else cid_raw
        meta = _json_obj(d.get("meta"))
        cid_text = str(cid)
        label = _first_text(d.get("label"), meta.get("label"))
        username = _first_text(d.get("username"), meta.get("username"), meta.get("user_id"))
        portal = _first_text(d.get("portal"), meta.get("portal"))
        user_id = _first_text(d.get("user_id"), meta.get("user_id"))
        who = _first_text(label, username, portal, user_id, f"#{cid_text}")
        kinds: list[str] = []
        if _first_text(d.get("token")) or _first_text(meta.get("token")):
            kinds.append("token")
        if _first_text(d.get("cookie")) or _first_text(meta.get("cookie")):
            kinds.append("cookie")
        if _first_text(d.get("password")):
            kinds.append("password")
        if _first_text(d.get("username")):
            kinds.append("username")
        kind_text = "+".join(kinds) or "artifact"
        summary = f"凭据 #{cid_text}「{who}」({kind_text})"
        issued = _first_text(d.get("token_issued_at"), meta.get("token_issued_at"),
                             d.get("updated_at"), d.get("created_at"))
        observed_at = _iso_time(issued)
        expires_raw = _first_text(d.get("token_expires_at"), meta.get("token_expires_at"),
                                  d.get("valid_until"), meta.get("valid_until"))
        valid_until = _iso_time(expires_raw)
        if valid_until in ("0", "0.0"):
            valid_until = ""
        roles = _as_list(d.get("roles")) or _as_list(meta.get("roles"))
        sid = _first_text(d.get("session_id"), meta.get("session_id"), default_session_id)
        target = _credential_target(d, meta) or _first_text(default_target)
        if not target:
            target = _target_from_text(str(d.get("endpoint") or ""))
        detail_bits = []
        if d.get("endpoint"):
            detail_bits.append(f"endpoint={_clip(d.get('endpoint'), 120)}")
        if portal:
            detail_bits.append(f"portal={_clip(portal, 40)}")
        if user_id or username:
            detail_bits.append(f"user={_clip(user_id or username, 40)}")
        if roles:
            detail_bits.append("roles=" + ",".join(roles[:5]))
        if valid_until:
            detail_bits.append(f"valid_until={valid_until}")
        rec_version = _first_text(d.get("version"), meta.get("version"))
        if not rec_version:
            rec_version = _infer_version(observed_at, version, version_since)
        rec = EvidenceRecord(
            id=f"credential:{cid_text}", kind="credential", summary=summary,
            detail="; ".join(detail_bits), source=_first_text(d.get("source"), "tool"),
            grade=GRADE_OBSERVED, observed_at=observed_at, valid_until=valid_until,
            target=target, scope_ref=_first_text(d.get("scope_ref")),
            version=rec_version, session_id=sid,
            context=_first_text(meta.get("context"), meta.get("portal")),
            metadata={"credential_id": int(cid) if str(cid).isdigit() else cid,
                      "portal": portal, "roles": roles[:8]},
        )
        out.append(rec)
    return out


# --------------------------------------------------------------------------- #
# Task-level loading (read-only) and async helper
# --------------------------------------------------------------------------- #
async def current_context(store: Any, task_id: str, *, target: Any = None,
                          version: str | None = None, session_id: str = "") -> dict[str, Any]:
    """Load current target(s) / version / version boundary for a task.

    Target priority: explicit caller target -> target epoch addresses -> task
    scope.  Version priority: explicit caller version -> target epoch version
    (or ``epoch:N``).  ``version_since`` is the epoch update timestamp, used
    only to judge rows that carry no version of their own.
    """
    tid = str(task_id or "").strip()
    epoch: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import targets as _tg

        epoch = await _tg.current_target_epoch(store, tid) or {}
    scope_targets: list[str] = []
    scope_raw: Any = []
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
        scope_raw = task.get("scope") or []
        if isinstance(scope_raw, str):
            with contextlib.suppress(Exception):
                scope_raw = json.loads(scope_raw)
        if isinstance(scope_raw, str):
            scope_raw = [scope_raw]
        if isinstance(scope_raw, (list, tuple)):
            scope_targets = [normalize_target(x) for x in scope_raw if normalize_target(x)]
    e_addrs = [normalize_target(x) for x in (epoch.get("addrs") or []) if normalize_target(x)]
    if target not in (None, "", [], ()):
        current_targets = _targets_list(target)
    elif e_addrs:
        current_targets = e_addrs
    else:
        current_targets = scope_targets

    cur_version = str(version or "").strip()
    if not cur_version:
        cur_version = _first_text(epoch.get("version"), epoch.get("fingerprint"))
        if not cur_version and epoch:
            with contextlib.suppress(Exception):
                e = int(epoch.get("epoch") or 0)
                if e > 0:
                    cur_version = f"epoch:{e}"
    since = _first_text(epoch.get("updated_at"), epoch.get("created_at"))
    return {
        "task_id": tid,
        "targets": current_targets,
        "target": current_targets[0] if current_targets else "",
        "scope": scope_targets,
        "version": cur_version,
        "version_since": since,
        "session_id": str(session_id or "").strip(),
        "epoch": epoch.get("epoch"),
    }


async def _fetch_rows(store: Any, sql: str, args: tuple[Any, ...]) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(sql, args)
        return [_mapping(r) for r in (rows or [])]
    except Exception:                                           # noqa: BLE001
        return []


async def _collect_task_records(store: Any, task_id: str, *,
                                version: str = "", version_since: Any = None,
                                session_id: str = "", limits: Mapping[str, int] | None = None
                                ) -> list[EvidenceRecord]:
    lim = {"facts": 120, "findings": 60, "exchanges": 80, "credentials": 30}
    lim.update({k: max(0, int(v)) for k, v in dict(limits or {}).items()})
    tid = str(task_id or "").strip()
    facts = await _fetch_rows(
        store,
        "SELECT id, kind, state, summary, detail, payload, worker, created_at, updated_at"
        " FROM exploration_nodes WHERE task_id=? AND kind='fact'"
        " AND COALESCE(state,'') <> 'archived' ORDER BY id DESC LIMIT ?",
        (tid, lim["facts"]))
    findings = await _fetch_rows(
        store,
        "SELECT * FROM findings WHERE task_id=? AND COALESCE(status,'') <> 'merged'"
        " ORDER BY id DESC LIMIT ?", (tid, lim["findings"]))
    exchanges = await _fetch_rows(
        store, "SELECT * FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT ?",
        (tid, lim["exchanges"]))
    credentials = await _fetch_rows(
        store, "SELECT * FROM credentials WHERE task_id=? ORDER BY id DESC LIMIT ?",
        (tid, lim["credentials"]))
    exchange_targets: dict[str, str] = {}
    for row in exchanges:
        eid = str(row.get("id") or "")
        tgt = _first_text(row.get("target"), row.get("host")) or _target_from_text(str(row.get("url") or ""))
        if eid and tgt:
            exchange_targets[eid] = tgt
            exchange_targets[f"exchange:{eid}"] = tgt
    records: list[EvidenceRecord] = []
    records.extend(build_from_facts(facts, version=version, version_since=version_since))
    records.extend(build_from_findings(findings, version=version, version_since=version_since,
                                       exchange_targets=exchange_targets))
    records.extend(build_from_exchanges(exchanges, version=version, version_since=version_since))
    records.extend(build_from_credentials(credentials, version=version,
                                          version_since=version_since))
    return records


async def build_records(store: Any, task_id: str, *, target: Any = None,
                        version: str | None = None, session_id: str = "",
                        limits: Mapping[str, int] | None = None) -> list[EvidenceRecord]:
    """Load facts/findings/exchanges/credentials and adapt them to records (no writes)."""
    ctx = await current_context(store, task_id, target=target, version=version,
                                session_id=session_id)
    return await _collect_task_records(
        store, task_id, version=str(ctx.get("version") or ""),
        version_since=ctx.get("version_since"), session_id=str(ctx.get("session_id") or ""),
        limits=limits)


# Friendly aliases for callers that prefer "collect" wording.
collect_records = build_records


async def evaluate_task(store: Any, task_id: str, *, target: Any = None,
                        version: str | None = None, session_id: str = "",
                        now: Any = None, limits: Mapping[str, int] | None = None
                        ) -> ApplicabilityResult:
    """Load a task's evidence and evaluate it against the current target/version/session."""
    ctx = await current_context(store, task_id, target=target, version=version,
                                session_id=session_id)
    records = await _collect_task_records(
        store, task_id, version=str(ctx.get("version") or ""),
        version_since=ctx.get("version_since"), session_id=str(ctx.get("session_id") or ""),
        limits=limits)
    return evaluate(records, target=ctx.get("targets") or None,
                    version=str(ctx.get("version") or ""),
                    session_id=str(ctx.get("session_id") or ""),
                    version_since=ctx.get("version_since"), now=now, context=ctx)


evaluate_store = evaluate_task


# --------------------------------------------------------------------------- #
# Compact planner rendering
# --------------------------------------------------------------------------- #
def _is_result(value: Any) -> bool:
    return isinstance(value, ApplicabilityResult)


def _display_grade(rec: EvidenceRecord) -> str:
    state = rec.claim_state
    if state == CLAIM_IMPACT:
        return "impact-proven"
    if rec.grade == GRADE_VERIFIED:
        return "verified｜非impact"
    if rec.kind == "finding" or state == CLAIM_CANDIDATE and rec.grade == GRADE_INFERRED:
        return f"{rec.grade}｜候选（非impact）"
    return rec.grade


def _short_id(value: str, limit: int = 34) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _invalidated_line(rep: ApplicabilityResult) -> str:
    if not rep.invalidated:
        return ""
    cats = {"expired": 0, "target": 0, "version": 0, "session": 0, "other": 0}
    for rec in rep.invalidated:
        reason = str(rec.invalid_reason or "")
        if reason == "expired":
            cats["expired"] += 1
        elif reason == "target_mismatch":
            cats["target"] += 1
        elif reason == "version_mismatch":
            cats["version"] += 1
        elif reason == "session_mismatch":
            cats["session"] += 1
        else:
            cats["other"] += 1
    bits = []
    labels = (("expired", "过期"), ("target", "旧目标"), ("version", "旧版本"),
              ("session", "旧会话"), ("other", "显式失效"))
    for key, label in labels:
        if cats[key]:
            bits.append(f"{label} {cats[key]}")
    return (f"- 已失效 {len(rep.invalidated)} 条（" + "｜".join(bits)
            + "）：**不得再支撑当前判断**；需在当前目标/版本/会话重测后再用。")


def _conflict_lines(rep: ApplicabilityResult, limit: int = 2) -> list[str]:
    lines: list[str] = []
    for conflict in rep.conflicts[: max(0, limit)]:
        sup = "、".join(_short_id(x, 26) for x in conflict.support_ids[:3])
        con = "、".join(_short_id(x, 26) for x in conflict.contradict_ids[:3])
        if len(conflict.support_ids) > 3:
            sup += f" 等{len(conflict.support_ids)}条"
        if len(conflict.contradict_ids) > 3:
            con += f" 等{len(conflict.contradict_ids)}条"
        claim = _clip(conflict.claim, 42)
        lines.append(
            f"- ⚠ 冲突（**保留双方，禁止静默覆盖**）`{claim}`：支持[{sup}] vs 反对[{con}]"
            " → 先做最小对照/复核，再采信。")
    rest = len(rep.conflicts) - min(len(rep.conflicts), max(0, limit))
    if rest > 0 and lines:
        lines[-1] += f"（另 {rest} 组冲突）"
    return lines


def _record_order(rep: ApplicabilityResult):
    conflicted = {cid for c in rep.conflicts for cid in (c.support_ids + c.contradict_ids)}
    def key(rec: EvidenceRecord):
        return (
            1 if rec.id in conflicted else 0,
            1 if rec.impact_proven else 0,
            grade_rank(rec.grade),
            1 if rec.claim_state == CLAIM_VERIFIED else 0,
            _parse_dt(rec.observed_at) or datetime.min.replace(tzinfo=timezone.utc),
            rec.id,
        )
    return sorted(rep.applicable, key=key, reverse=True)


def render_planner_context(result_or_records: Any, *, limit: int = 5,
                           max_chars: int = 760, now: Any = None) -> str:
    """Render a compact, bounded applicability/conflict block for the planner.

    Accepts an :class:`ApplicabilityResult` from :func:`evaluate` or a list of
    records (which is evaluated without a target filter).  Returns ``""`` when
    there is no evidence at all so callers can append unconditionally.
    """
    if _is_result(result_or_records):
        rep = result_or_records
    else:
        rep = evaluate(result_or_records, now=now)
    if not rep.records:
        return ""
    try:
        cap = int(max_chars or 0)
        lim = max(0, int(limit if limit is not None else 5))
    except (TypeError, ValueError):
        cap, lim = 760, 5
    if cap <= 0:
        return ""
    counts = rep.counts or {}
    bg = counts.get("by_grade") or {}
    bc = counts.get("by_claim_state") or {}
    lines = [
        "## 证据适用性（docs/357 P0：适用性 + 冲突；候选≠影响）",
        (f"- 适用 {counts.get('applicable', len(rep.applicable))} 条："
         f"observed {bg.get('observed', 0)}｜inferred {bg.get('inferred', 0)}｜"
         f"verified {bg.get('verified', 0)}；"
         f"候选/未验证 {bc.get('candidate', 0)}｜"
         f"已验证(非impact) {bc.get('verified', 0)}｜"
         f"impact-proven {bc.get('impact-proven', 0)}"),
        "- 边界：observed=仅直接观察到，inferred=推断/候选（≠verified），"
        "verified=已独立复现（≠impact-proven）；候选不等于影响。",
    ]
    bad = _invalidated_line(rep)
    if bad:
        lines.append(bad)
    lines.extend(_conflict_lines(rep, limit=2))
    shown = _record_order(rep)[:lim]
    if shown:
        lines.append("- 要点（适用当前上下文；按冲突/证据强度排序）：")
        for rec in shown:
            summary = _clip(rec.summary or rec.detail or "", 96)
            context = ""
            if rec.target:
                context = f" @{_clip(normalize_target(rec.target) or rec.target, 28)}"
            if rec.valid_until:
                context += f" until {_clip(rec.valid_until, 22)}"
            lines.append(
                f"  - [{_display_grade(rec)}] `{_short_id(rec.id, 28)}`"
                f"{context}：{summary or '（无摘要）'}")
    text = "\n".join(lines)
    if len(text) > cap:
        marker = "\n…（证据适用性已截断）"
        if cap <= len(marker) + 1:
            return text[:max(0, cap - 1)].rstrip() + "…" if cap > 1 else "…"
        text = text[: cap - len(marker)].rstrip() + marker
    return text


# Common aliases (other modules export render / render_planner_context similarly).
render = render_planner_context


async def planner_context(store: Any, task_id: str, *, target: Any = None,
                          version: str | None = None, session_id: str = "",
                          now: Any = None, limit: int = 5, max_chars: int = 760,
                          limits: Mapping[str, int] | None = None) -> str:
    """Load + evaluate + render the compact evidence applicability block for a task."""
    rep = await evaluate_task(store, task_id, target=target, version=version,
                              session_id=session_id, now=now, limits=limits)
    return render_planner_context(rep, limit=limit, max_chars=max_chars)


applicability_context = planner_context
