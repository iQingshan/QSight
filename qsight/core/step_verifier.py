"""Independent step verifier and retry-feedback loop helpers (docs/358 P1, generic).

The worker is never allowed to certify its own step.  This module is the small,
dependency-free evaluator between a finished attempt and the task state machine:

* four verdicts -- ``pass`` / ``retry`` / ``replan`` / ``failed`` -- each with
  ``reason``, ``progress`` (0..1 plan progress after the verdict), ``feedback``
  and the matched evidence kind;
* deterministic evidence is checked in a fixed priority order::

      accepted flag  >  oracle stable  >  proof object  >  evidence refs  >  exit/file

  The first decisive signal wins.  Explicit negative evidence at a higher
  priority (e.g. the platform rejected the flag) is never overridden by weaker
  positive evidence; a bare worker claim such as ``done=True`` or
  ``proof_verified=True`` is *not* evidence;
* the LLM verifier is advisory only.  It is consulted only when deterministic
  evidence is undecided, it can never upgrade a candidate to ``pass``, and it
  cannot unilaterally terminate a task (``allow_llm_terminal`` is opt-in);
* ``replan`` marks the current step complete (as docs/358 specifies) and must
  append at least one new step.  ``append_replan_steps`` is append-only: passed
  steps are never rewritten and existing ids are never reused;
* a verification *anomaly* (verifier crashed / planner output was malformed)
  is not a step failure: ``record_anomaly`` only bumps
  ``consecutive_anomalies`` and ``last_feedback`` -- never attempts, step
  status or failure counters;
* retries carry ``last_feedback`` both in the returned verdict and in the
  worker context package built by :func:`build_worker_retry_context`;
* :func:`apply_verdict` is a pure state-transition helper (plain dict in /
  same plain dict out, optionally a TaskState-like object via ``to_dict``).

The evidence extractor accepts either a worker result mapping, a list of typed
evidence records (``{"kind": "...", ...}``) or explicit keyword evidence.  A
sealed proof object is validated with :mod:`qsight.core.proof_object` (offline
digest + verified-proof policy); a caller that already ran the store-bound
proof gate can pass ``proof_ok=True``.  Local file paths are checked with
``os.path.exists``.

Nothing here writes to the database and nothing here imports solver / arena /
tool code.
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass, field, fields, is_dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

# --------------------------------------------------------------------------- #
# Public vocabulary
# --------------------------------------------------------------------------- #
VERDICT_PASS = "pass"
VERDICT_RETRY = "retry"
VERDICT_REPLAN = "replan"
VERDICT_FAILED = "failed"

# short aliases
PASS = VERDICT_PASS
RETRY = VERDICT_RETRY
REPLAN = VERDICT_REPLAN
FAILED = VERDICT_FAILED

VERDICTS: tuple[str, ...] = (VERDICT_PASS, VERDICT_RETRY, VERDICT_REPLAN, VERDICT_FAILED)

EVIDENCE_ACCEPTED_FLAG = "accepted_flag"
EVIDENCE_ORACLE_STABLE = "oracle_stable"
EVIDENCE_PROOF_OBJECT = "proof_object"
EVIDENCE_REFS = "evidence_refs"
EVIDENCE_EXIT_FILE = "exit_file"
EVIDENCE_ADVISORY = "llm_advisory"
EVIDENCE_NONE = "none"

#: Deterministic evidence priority (highest first).  Do not reorder casually.
EVIDENCE_PRIORITY: tuple[str, ...] = (
    EVIDENCE_ACCEPTED_FLAG,
    EVIDENCE_ORACLE_STABLE,
    EVIDENCE_PROOF_OBJECT,
    EVIDENCE_REFS,
    EVIDENCE_EXIT_FILE,
)
DETERMINISTIC_EVIDENCE_PRIORITY = EVIDENCE_PRIORITY
ALL_EVIDENCE: tuple[str, ...] = EVIDENCE_PRIORITY + (EVIDENCE_ADVISORY,)

#: Verdict -> loop action (docs/358 3.3).
VERDICT_ACTIONS: dict[str, str] = {
    VERDICT_PASS: "advance",
    VERDICT_RETRY: "retry",
    VERDICT_REPLAN: "replan",
    VERDICT_FAILED: "terminate",
}

# Step statuses (TaskState vocabulary; legacy/exploit-builder aliases accepted).
STEP_PENDING = "pending"
STEP_RUNNING = "running"
STEP_SUCCESS = "success"
STEP_FAILED = "failed"
STEP_SKIPPED = "skipped"

STEP_SUCCESS_STATUSES = frozenset(
    {"success", "succeeded", "done", "passed", "pass", "completed", "complete", "ok", "accepted"}
)
STEP_FAILED_STATUSES = frozenset({"failed", "fail", "error", "blocked"})
STEP_SKIPPED_STATUSES = frozenset({"skipped", "superseded", "cancelled", "canceled"})

DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_MAX_REPLANS = 2
MAX_FEEDBACK_CHARS = 1200
MAX_REASON_CHARS = 600
MAX_REPLAN_STEPS = 32

ACCEPTED_STATUSES = frozenset(
    {"accepted", "correct", "synced", "already_correct", "ok", "solved", "submitted",
     "valid", "success", "succeeded", "passed", "pass", "true"}
)
REJECTED_STATUSES = frozenset(
    {"rejected", "wrong", "incorrect", "invalid", "not_accepted", "unaccepted",
     "unsynced", "failed", "fail", "error", "pending", "unknown", "false", "no"}
)

_VERDICT_ALIASES: dict[str, str] = {
    "pass": VERDICT_PASS, "passed": VERDICT_PASS, "ok": VERDICT_PASS,
    "success": VERDICT_PASS, "succeeded": VERDICT_PASS, "accept": VERDICT_PASS,
    "accepted": VERDICT_PASS, "advance": VERDICT_PASS,
    "retry": VERDICT_RETRY, "again": VERDICT_RETRY, "repeat": VERDICT_RETRY,
    "redo": VERDICT_RETRY,
    "replan": VERDICT_REPLAN, "re-plan": VERDICT_REPLAN,
    "replan_step": VERDICT_REPLAN, "append": VERDICT_REPLAN,
    "failed": VERDICT_FAILED, "fail": VERDICT_FAILED, "terminal": VERDICT_FAILED,
    "abort": VERDICT_FAILED, "stop": VERDICT_FAILED, "terminate": VERDICT_FAILED,
}


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #
def _now_iso(now: Any = None) -> str:
    if isinstance(now, datetime):
        dt = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    if isinstance(now, str) and now.strip():
        return now.strip()
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _clip(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    text = text.strip()
    if limit > 0 and len(text) > limit:
        return text[: max(0, limit - 1)].rstrip() + "…"
    return text


def _jsonable(value: Any, *, depth: int = 0) -> Any:
    """Small bounded JSON-friendly projection (never raises, never huge)."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _clip(value, 400)
    if depth >= 3:
        return _clip(str(value), 200)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= 12:
                break
            out[str(k)] = _jsonable(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, depth=depth + 1) for v in list(value)[:12]]
    return _clip(str(value), 200)


def _as_int(value: Any, default: int | None = None) -> int | None:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value == value and int(value) == value else default
    if isinstance(value, str):
        text = value.strip()
        if text and (text.isdigit() or (text.startswith("-") and text[1:].isdigit())):
            try:
                return int(text)
            except ValueError:
                return default
    return default


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"true", "1", "yes", "y", "accepted", "ok", "pass", "passed", "success",
                    "succeeded", "valid", "correct", "stable", "positive"}:
            return True
        if text in {"false", "0", "no", "n", "rejected", "fail", "failed", "invalid",
                    "incorrect", "wrong", "unstable", "negative"}:
            return False
    return None


def _mapping(value: Any) -> dict[str, Any]:
    """Best-effort mapping view (never raises)."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (str, bytes, bytearray)):
        try:
            data = json.loads(value)
        except Exception:  # noqa: BLE001
            return {}
        return dict(data) if isinstance(data, Mapping) else {}
    try:
        return _obj_to_mapping(value)
    except Exception:  # noqa: BLE001
        return {}


def _obj_to_mapping(value: Any, *, text_key: str = "summary") -> dict[str, Any]:
    """Convert Mapping / dataclass / plain object / JSON string to a dict."""
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (str, bytes, bytearray)):
        text = value.decode("utf-8", "ignore") if isinstance(value, (bytes, bytearray)) else value
        try:
            data = json.loads(text)
        except Exception:  # noqa: BLE001
            return {text_key: text} if text.strip() else {}
        if isinstance(data, Mapping):
            return dict(data)
        if isinstance(data, str):
            return {text_key: data}
        return {"result": data}
    for attr in ("to_dict", "state_dict", "as_dict"):
        fn = getattr(value, attr, None)
        if callable(fn):
            try:
                data = fn()
            except Exception:  # noqa: BLE001
                data = None
            if isinstance(data, Mapping):
                return dict(data)
    if is_dataclass(value):
        try:
            return {f.name: getattr(value, f.name) for f in fields(value)}
        except Exception:  # noqa: BLE001
            pass
    if hasattr(value, "__dict__"):
        try:
            return dict(vars(value))
        except Exception:  # noqa: BLE001
            pass
    return {"result": value}


def normalize_result(result: Any) -> dict[str, Any]:
    """Normalize a worker result (mapping / JSON string / dataclass) to a dict."""
    if result is None:
        return {}
    if isinstance(result, Mapping):
        return dict(result)
    return _obj_to_mapping(result, text_key="summary")


def normalize_verdict(value: Any) -> str:
    """Return a canonical verdict string or ``""`` when unknown."""
    if isinstance(value, StepVerdict):
        return value.verdict
    if isinstance(value, Mapping):
        for key in ("verdict", "suggestion", "suggested_verdict", "decision"):
            if key in value:
                got = normalize_verdict(value[key])
                if got:
                    return got
        return ""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[text]
    return ""


def verdict_action(verdict: Any) -> str:
    """Map a verdict to its loop action: advance / retry / replan / terminate."""
    v = normalize_verdict(verdict)
    return VERDICT_ACTIONS.get(v, "")


def _limit(value: Any) -> int | None:
    """Normalize a budget limit: None/negative/unlimited -> None (explicit unlimited)."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"", "unlimited", "infinite", "inf", "none", "off"}:
            return None
    number = _as_int(value)
    if number is None or number < 0:
        return None
    return number


def _first_text(mapping: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if value is not None and not isinstance(value, (Mapping, list, tuple, set)):
            text = str(value).strip()
            if text and text.lower() not in {"none", "null"}:
                return text
    return ""


def _text_list(value: Any, *, limit: int = 24, clip: int = 400) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [_clip(text, clip)] if text else []
    if isinstance(value, Mapping):
        out: list[str] = []
        for item in value.values():
            out.extend(_text_list(item, limit=limit, clip=clip))
            if len(out) >= limit:
                break
        return out[:limit]
    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray)):
        out = []
        for item in value:
            if isinstance(item, str) and item.strip():
                out.append(_clip(item.strip(), clip))
            elif isinstance(item, Mapping):
                for key in ("text", "title", "summary", "value", "criterion", "item", "description"):
                    val = item.get(key)
                    if isinstance(val, str) and val.strip():
                        out.append(_clip(val.strip(), clip))
                        break
            elif item is not None:
                text = _clip(str(item), clip)
                if text:
                    out.append(text)
            if len(out) >= limit:
                break
        return out
    text = _clip(str(value), clip)
    return [text] if text else []


# --------------------------------------------------------------------------- #
# Evidence descriptors
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class EvidenceDecision:
    """Outcome of deterministic evidence evaluation.

    ``outcome`` is ``"pass"`` (decisive positive evidence), ``"negative"``
    (decisive negative evidence) or ``""`` (undecided -- no deterministic
    evidence).  LLM advisory is deliberately not part of this object.
    """

    outcome: str = ""
    kind: str = EVIDENCE_NONE
    reason: str = ""
    feedback: str = ""
    deterministic: bool = False
    matched: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def decided(self) -> bool:
        return self.outcome in {"pass", "negative"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "kind": self.kind,
            "reason": self.reason,
            "feedback": self.feedback,
            "deterministic": self.deterministic,
            "matched": copy.deepcopy(self.matched),
            "notes": list(self.notes),
        }


def _new_signal_buckets() -> dict[str, dict[str, list[Any]]]:
    return {kind: {"pos": [], "neg": [], "notes": []} for kind in EVIDENCE_PRIORITY}


def _apply_signal(signals: dict[str, dict[str, list[Any]]], kind: str,
                  state: str | None, payload: Mapping[str, Any] | None) -> None:
    bucket = signals.get(kind)
    if bucket is None:
        return
    payload = payload or {}
    if state == "positive":
        bucket["pos"].append(dict(payload.get("detail") or {}))
    elif state == "negative":
        bucket["neg"].append(dict(payload.get("detail") or {}))
    for note in payload.get("notes") or []:
        text = _clip(note, 240)
        if text and text not in bucket["notes"]:
            bucket["notes"].append(text)


# --- accepted flag --------------------------------------------------------- #
_ACCEPTED_BOOL_KEYS = (
    "accepted", "accepted_flag", "flag_accepted", "platform_accepted",
    "is_accepted", "answer_accepted", "flag_ok", "flag_valid",
)
_ACCEPTED_STATUS_KEYS = (
    "flag_status", "accepted_status", "acceptance_status", "submit_status",
    "platform_status", "flag_state", "acceptance",
)
_ACCEPTED_SUB_KEYS = ("platform", "flag", "flag_result", "submission", "platform_result")


def _accepted_from(m: Mapping[str, Any]) -> tuple[str | None, dict[str, Any]]:
    for key in _ACCEPTED_BOOL_KEYS:
        if key in m and m[key] is not None:
            raw = m[key]
            state = _as_bool(raw)
            if state is not None:
                return ("positive" if state else "negative"), {
                    "detail": {"key": key, "value": _jsonable(raw), "source": "accepted_flag"},
                }
    for key in _ACCEPTED_STATUS_KEYS:
        raw = m.get(key)
        if isinstance(raw, str) and raw.strip():
            low = raw.strip().lower()
            if low in ACCEPTED_STATUSES:
                return "positive", {"detail": {"key": key, "value": raw.strip(),
                                               "source": "accepted_flag"}}
            if low in REJECTED_STATUSES:
                return "negative", {"detail": {"key": key, "value": raw.strip(),
                                               "source": "accepted_flag"}}
    for key in _ACCEPTED_SUB_KEYS:
        sub = m.get(key)
        if isinstance(sub, Mapping):
            normalized = dict(sub)
            # nested platform/flag results commonly use bare status/state keys
            if "flag_status" not in normalized and isinstance(normalized.get("status"), str):
                normalized["flag_status"] = normalized["status"]
            if "accepted" not in normalized and isinstance(normalized.get("state"), str):
                normalized["accepted"] = normalized["state"]
            state, payload = _accepted_from(normalized)
            if state is not None:
                detail = dict(payload.get("detail") or {})
                detail["key"] = f"{key}.{detail.get('key', '')}"
                detail["source"] = "accepted_flag"
                return state, {"detail": detail}
    return None, {}


# --- oracle stable --------------------------------------------------------- #
_ORACLE_NESTED_KEYS = ("oracle", "oracle_result", "oracle_check", "oracle_record", "oracle_lab")
_ORACLE_POS_WORDS = {
    "positive", "pass", "passed", "true", "yes", "confirmed", "found", "hit",
    "success", "ok", "supported", "verified",
}
_ORACLE_NEG_WORDS = {
    "negative", "fail", "failed", "false", "no", "refuted", "not_found",
    "not-found", "miss", "rejected", "unsupported", "exhausted", "error",
}
_ORACLE_UNSETTLED_WORDS = {"pending", "unknown", "running", "inconclusive", "unsettled"}


def _oracle_from(m: Mapping[str, Any], *, bare: bool = False) -> tuple[str | None, dict[str, Any]]:
    om: dict[str, Any] = {}
    if bare:
        om = dict(m)
        for key, value in list(om.items()):
            if isinstance(key, str) and key.startswith("oracle_"):
                om.setdefault(key[7:], value)
    else:
        for key in _ORACLE_NESTED_KEYS:
            value = m.get(key)
            if isinstance(value, Mapping):
                om = dict(value)
                break
            if isinstance(value, bool):
                om.setdefault("stable", value)
            elif isinstance(value, str) and value.strip():
                om.setdefault("classification", value.strip())
        top: dict[str, Any] = {}
        for key, value in m.items():
            if isinstance(key, str) and key.startswith("oracle_"):
                top[key[7:]] = value
        if top:
            merged = dict(top)
            merged.update(om)
            om = merged
    if not om:
        return None, {}

    notes: list[str] = []
    stable = _as_bool(om.get("stable")) if "stable" in om else None

    # Inconsistent positive/negative control counts mean the oracle is not stable.
    pos_ok = _as_int(om.get("positive_ok"))
    pos_total = _as_int(om.get("positive_total"))
    neg_ok = _as_int(om.get("negative_ok"))
    neg_total = _as_int(om.get("negative_total"))
    if pos_total is not None and pos_ok is not None and pos_total > 0 and pos_ok < pos_total:
        stable = False
    if neg_total is not None and neg_ok is not None and neg_total > 0 and neg_ok < neg_total:
        stable = False

    direction: str | None = None
    # Direction booleans: only use "positive"/"negative" as a direction when they
    # disagree (both true usually means both *controls* succeeded, not a direction).
    pos_flag = _as_bool(om.get("positive")) if "positive" in om else None
    neg_flag = _as_bool(om.get("negative")) if "negative" in om else None
    if pos_flag is True and neg_flag is not True:
        direction = "positive"
    elif neg_flag is True and pos_flag is not True:
        direction = "negative"
    elif pos_flag is False and neg_flag is not True:
        direction = "negative"

    for key in ("oracle_positive", "oracle_ok", "oracle_valid", "valid"):
        if key in om and _as_bool(om.get(key)) is True and direction is None:
            direction = "positive"
            break
    for key in ("oracle_negative",):
        if key in om and _as_bool(om.get(key)) is True:
            direction = "negative"
            break

    for key in ("verdict", "result", "state", "classification", "outcome", "status", "direction"):
        raw = om.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        low = raw.strip().lower().replace(" ", "_")
        if low in {"stable", "stable_ok", "stable-ok", "stable_pass", "stable-pass"}:
            if stable is None:
                stable = True
            continue
        if "stable" in low and ("positive" in low or "negative" in low):
            if stable is None:
                stable = True
            direction = "negative" if "negative" in low else "positive"
            continue
        if low.startswith("unstable"):
            stable = False
            continue
        if low in _ORACLE_UNSETTLED_WORDS:
            notes.append(f"oracle not settled ({raw.strip()})")
            continue
        if low in _ORACLE_POS_WORDS:
            direction = direction or "positive"
            continue
        if low in _ORACLE_NEG_WORDS:
            direction = "negative"
            continue

    if stable is None:
        return None, {"notes": notes + ["oracle stability not stated; not decisive"]}
    if stable is False:
        return None, {"notes": notes + ["oracle unstable; not decisive"]}
    if direction is None:
        # A stable oracle record without an explicit direction is the classic
        # run_oracle record: both controls held and the predicate matched.
        direction = "positive"
        notes.append("oracle stable without explicit direction; treated as positive")

    detail = {
        "stable": True,
        "direction": direction,
        "classification": _clip(om.get("classification") or om.get("verdict")
                                or om.get("state") or "", 80),
        "positive_ok": pos_ok,
        "positive_total": pos_total,
        "negative_ok": neg_ok,
        "negative_total": neg_total,
        "reason": _clip(om.get("reason") or "", 300),
    }
    detail = {k: v for k, v in detail.items() if v is not None}
    return direction, {"detail": detail, "notes": notes}


# --- proof object ---------------------------------------------------------- #
_PROOF_KEYS = ("proof", "proof_object", "proof_certificate", "certificate", "proof_data")
_BARE_PROOF_SKIP_KEYS = frozenset({"kind", "type", "evidence_kind", "source_kind"})


def _proof_refs(value: Any) -> list[str]:
    refs: Any = None
    if isinstance(value, Mapping):
        refs = value.get("evidence_refs")
    else:
        to_dict = getattr(value, "to_dict", None)
        if callable(to_dict):
            try:
                data = to_dict()
                if isinstance(data, Mapping):
                    refs = data.get("evidence_refs")
            except Exception:  # noqa: BLE001
                refs = None
    return [str(ref).strip() for ref in (refs or []) if isinstance(ref, str) and ref.strip()][:12]


def _verify_proof_value(value: Any) -> tuple[str | None, dict[str, Any]]:
    if value is None:
        return None, {}
    if isinstance(value, Mapping) and not value:
        return None, {}
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None, {}
        if not text.startswith("{"):
            return None, {"notes": ["proof reference is not a sealed proof object; "
                                    "run the proof gate and pass proof_ok=True"]}
    try:
        from qsight.core.proof_object import offline_verify
    except Exception as exc:  # noqa: BLE001 - proof_object is optional at import time
        return None, {"notes": [f"proof_object unavailable: {type(exc).__name__}: {exc}"]}
    try:
        result = offline_verify(value)  # require_verified=True, digest checked
    except Exception as exc:  # noqa: BLE001
        return "negative", {
            "detail": {"proof_id": "", "verified": False,
                       "errors": [f"{type(exc).__name__}: {_clip(exc, 200)}"]},
        }
    if result.ok:
        return "positive", {
            "detail": {
                "proof_id": result.proof_id,
                "verified": bool(result.verified),
                "proof_level": result.proof_level,
                "proof_basis": _first_text(_mapping(value), "proof_basis"),
                "evidence_refs": _proof_refs(value),
            },
        }
    errors = [str(err) for err in (result.errors or [])[:4]]
    return "negative", {
        "detail": {
            "proof_id": result.proof_id,
            "verified": False,
            "errors": errors,
            "digest_ok": bool(result.digest_ok),
            "policy_ok": bool(result.policy_ok),
        },
    }


def _proof_from(m: Mapping[str, Any], *, bare: bool = False) -> tuple[str | None, dict[str, Any]]:
    value: Any = None
    for key in _PROOF_KEYS:
        if key in m and m[key] not in (None, "", {}, []):
            value = m[key]
            break
    if value is None and bare and "certificate_digest" in m and "claim" in m:
        value = {k: v for k, v in m.items() if k not in _BARE_PROOF_SKIP_KEYS}
    if value is None:
        # A bare worker claim is NOT a proof.  Tell the caller why it was ignored.
        for key in ("proof_verified", "proof_valid", "proof_ok"):
            if key in m and m[key] is not None:
                return None, {"notes": [f"self-reported {key}={m[key]!r} ignored; "
                                        "a sealed proof object is required"]}
        return None, {}
    return _verify_proof_value(value)


# --- evidence refs --------------------------------------------------------- #
_REF_KEYS = ("evidence_refs", "evidence_ref", "evidence_ids", "refs", "citations", "evidence_links")
_REF_ITEM_KEYS = ("ref", "evidence_ref", "id", "uri", "url", "href")
_PLACEHOLDER_REFS = frozenset(
    {"none", "null", "n/a", "na", "-", "--", "todo", "tbd", "...", "unknown",
     "false", "no", "pending", "0", "[]", "{}", "()"}
)


def _usable_ref(raw: Any) -> str:
    if isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return f"#{raw}" if raw > 0 else ""
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if len(text) < 2 or text.lower() in _PLACEHOLDER_REFS:
        return ""
    return text


def _refs_from(m: Mapping[str, Any], *, bare: bool = False) -> tuple[str | None, dict[str, Any]]:
    raw: Any = None
    key_found = ""
    for key in _REF_KEYS:
        if key in m and m[key] is not None:
            raw = m[key]
            key_found = key
            break
    if raw is None and "evidence" in m:
        evidence = m.get("evidence")
        if isinstance(evidence, str) or (
            isinstance(evidence, (list, tuple)) and evidence
            and all(isinstance(item, str) for item in evidence)
        ):
            raw = evidence
            key_found = "evidence"
    if raw is None and bare:
        for key in _REF_ITEM_KEYS:
            if m.get(key) not in (None, ""):
                raw = m[key]
                key_found = key
                break
    if raw is None:
        return None, {}

    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None, {}
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except Exception:  # noqa: BLE001
                parsed = None
            if isinstance(parsed, list):
                raw = parsed
            else:
                raw = [text]
        elif "," in text and "://" not in text:
            raw = [part.strip() for part in text.split(",")]
        else:
            raw = [text]
    elif isinstance(raw, Mapping):
        raw = [raw]
    elif isinstance(raw, (list, tuple, set)):
        raw = list(raw)
    else:
        raw = [raw]

    usable: list[str] = []
    for item in raw:
        candidate = ""
        if isinstance(item, Mapping):
            for key in _REF_ITEM_KEYS:
                if item.get(key) not in (None, ""):
                    candidate = _usable_ref(item.get(key))
                    if candidate:
                        break
        else:
            candidate = _usable_ref(item)
        if candidate and candidate not in usable:
            usable.append(candidate)

    if usable:
        return "positive", {"detail": {"evidence_refs": usable[:12], "count": len(usable),
                                       "source": key_found}}
    if raw in (None, "", [], (), {}):
        return None, {}
    return "negative", {
        "detail": {"evidence_refs": [], "source": key_found,
                   "raw": _jsonable(raw)},
        "notes": [f"{key_found or 'evidence'} present but contains no usable reference"],
    }


# --- exit code / file existence ------------------------------------------- #
_EXIT_KEYS = ("exit_code", "exitcode", "returncode", "return_code", "shell_exit_code",
              "process_exit_code", "rc")
_EXIT_SUB_KEYS = ("exec", "execution", "command_result", "tool_result", "shell", "run", "command")
_FILE_EXISTS_KEYS = ("file_exists", "artifact_exists", "output_exists", "file_ok")
_FILE_PATH_KEYS = ("file", "file_path", "artifact_path", "output_file", "output_path", "artifact")


def _exit_file_from(m: Mapping[str, Any], *, bare: bool = False,
                    expected_file: Any = None) -> tuple[str | None, dict[str, Any]]:
    pos: list[dict[str, Any]] = []
    neg: list[dict[str, Any]] = []
    files: dict[str, bool] = {}
    notes: list[str] = []

    exit_info: dict[str, Any] | None = None
    for key in _EXIT_KEYS:
        if key in m and m[key] is not None:
            code = _as_int(m[key])
            if code is not None:
                exit_info = {"key": key, "value": code}
                break
    if exit_info is None:
        for subkey in _EXIT_SUB_KEYS:
            sub = m.get(subkey)
            if isinstance(sub, Mapping):
                for key in _EXIT_KEYS:
                    if key in sub and sub[key] is not None:
                        code = _as_int(sub[key])
                        if code is not None:
                            exit_info = {"key": f"{subkey}.{key}", "value": code}
                            break
                if exit_info:
                    break
    if exit_info is not None:
        if exit_info["value"] == 0:
            pos.append({"kind": "exit_code", **exit_info})
        else:
            neg.append({"kind": "exit_code", **exit_info})

    file_flag: tuple[str, bool] | None = None
    flag_keys = _FILE_EXISTS_KEYS + (("exists",) if bare else ())
    for key in flag_keys:
        if key in m and m[key] is not None:
            state = _as_bool(m[key])
            if state is not None:
                file_flag = (key, state)
                break
    if file_flag is not None:
        key, state = file_flag
        (pos if state else neg).append({"kind": "file_exists", "key": key, "value": state})

    raw_paths: list[tuple[str, Any]] = []
    for key in _FILE_PATH_KEYS:
        if m.get(key) not in (None, ""):
            raw_paths.append((key, m.get(key)))
    files_value = m.get("files") if m.get("files") is not None else m.get("artifacts")
    if isinstance(files_value, Mapping):
        for key, value in files_value.items():
            raw_paths.append((f"files.{key}", value))
    elif isinstance(files_value, (list, tuple)):
        for index, value in enumerate(files_value):
            raw_paths.append((f"files[{index}]", value))

    for key, value in raw_paths:
        path = ""
        exists: bool | None = None
        if isinstance(value, Mapping):
            path = str(value.get("path") or value.get("file") or value.get("file_path")
                       or value.get("name") or "").strip()
            if value.get("exists") is not None:
                exists = _as_bool(value.get("exists"))
            elif value.get("file_exists") is not None:
                exists = _as_bool(value.get("file_exists"))
        elif isinstance(value, str):
            path = value.strip()
        else:
            continue
        if not path:
            continue
        if path.startswith(("http://", "https://")):
            notes.append(f"ignored remote URL in file check ({key})")
            continue
        if exists is None:
            exists = os.path.exists(path)
        files[path] = bool(exists)
        entry = {"kind": "file", "path": _clip(path, 200), "exists": bool(exists), "key": key}
        (pos if exists else neg).append(entry)

    if expected_file:
        candidates = [expected_file] if isinstance(expected_file, str) else list(expected_file)
        for item in candidates:
            if isinstance(item, Mapping):
                path = str(item.get("path") or item.get("file") or "").strip()
            else:
                path = str(item or "").strip()
            if not path:
                continue
            exists = os.path.exists(path)
            files[path] = exists
            entry = {"kind": "expected_file", "path": _clip(path, 200), "exists": exists}
            (pos if exists else neg).append(entry)

    if not pos and not neg:
        return None, {"notes": notes}
    detail = {
        "exit_code": exit_info["value"] if exit_info else None,
        "files": files,
        "positive": pos,
        "negative": neg,
    }
    if neg:
        return "negative", {"detail": detail, "notes": notes}
    return "positive", {"detail": detail, "notes": notes}


# --- record kind dispatch -------------------------------------------------- #
_KIND_ALIASES: dict[str, str] = {
    "accepted": EVIDENCE_ACCEPTED_FLAG, "accepted_flag": EVIDENCE_ACCEPTED_FLAG,
    "flag": EVIDENCE_ACCEPTED_FLAG, "flag_accepted": EVIDENCE_ACCEPTED_FLAG,
    "platform_accepted": EVIDENCE_ACCEPTED_FLAG,
    "oracle": EVIDENCE_ORACLE_STABLE, "oracle_stable": EVIDENCE_ORACLE_STABLE,
    "oracle_lab": EVIDENCE_ORACLE_STABLE,
    "proof": EVIDENCE_PROOF_OBJECT, "proof_object": EVIDENCE_PROOF_OBJECT,
    "proof_gate": EVIDENCE_PROOF_OBJECT, "certificate": EVIDENCE_PROOF_OBJECT,
    "evidence_refs": EVIDENCE_REFS, "evidence_ref": EVIDENCE_REFS,
    "refs": EVIDENCE_REFS, "citation": EVIDENCE_REFS, "evidence": EVIDENCE_REFS,
    "exit_file": EVIDENCE_EXIT_FILE, "exit": EVIDENCE_EXIT_FILE,
    "file": EVIDENCE_EXIT_FILE, "file_exists": EVIDENCE_EXIT_FILE,
    "exit_code": EVIDENCE_EXIT_FILE, "artifact": EVIDENCE_EXIT_FILE,
    "llm": EVIDENCE_ADVISORY, "llm_advisory": EVIDENCE_ADVISORY,
    "advisory": EVIDENCE_ADVISORY, "critic": EVIDENCE_ADVISORY,
    "llm_verifier": EVIDENCE_ADVISORY,
}


def _record_kind(m: Mapping[str, Any]) -> str:
    for key in ("kind", "type", "evidence_kind", "source_kind"):
        value = m.get(key)
        if isinstance(value, str):
            kind = _KIND_ALIASES.get(value.strip().lower())
            if kind:
                return kind
    return ""


def _extract_record(signals: dict[str, dict[str, list[Any]]], record: Mapping[str, Any], *,
                    kind: str = "", bare: bool = False, expected_file: Any = None) -> None:
    """Run the extractors for one evidence record (or a whole result mapping)."""
    if kind == EVIDENCE_ACCEPTED_FLAG:
        state, payload = _accepted_from(record)
        _apply_signal(signals, EVIDENCE_ACCEPTED_FLAG, state, payload)
        return
    if kind == EVIDENCE_ORACLE_STABLE:
        state, payload = _oracle_from(record, bare=True)
        _apply_signal(signals, EVIDENCE_ORACLE_STABLE, state, payload)
        return
    if kind == EVIDENCE_PROOF_OBJECT:
        state, payload = _proof_from(record, bare=True)
        _apply_signal(signals, EVIDENCE_PROOF_OBJECT, state, payload)
        return
    if kind == EVIDENCE_REFS:
        state, payload = _refs_from(record, bare=True)
        _apply_signal(signals, EVIDENCE_REFS, state, payload)
        return
    if kind == EVIDENCE_EXIT_FILE:
        state, payload = _exit_file_from(record, bare=True, expected_file=expected_file)
        _apply_signal(signals, EVIDENCE_EXIT_FILE, state, payload)
        return
    if kind == EVIDENCE_ADVISORY:
        return

    # Generic mapping: run every deterministic extractor.
    state, payload = _accepted_from(record)
    _apply_signal(signals, EVIDENCE_ACCEPTED_FLAG, state, payload)

    state, payload = _oracle_from(record, bare=False)
    _apply_signal(signals, EVIDENCE_ORACLE_STABLE, state, payload)

    state, payload = _proof_from(record, bare=False)
    _apply_signal(signals, EVIDENCE_PROOF_OBJECT, state, payload)

    state, payload = _refs_from(record, bare=False)
    _apply_signal(signals, EVIDENCE_REFS, state, payload)

    state, payload = _exit_file_from(record, bare=False, expected_file=expected_file)
    _apply_signal(signals, EVIDENCE_EXIT_FILE, state, payload)


def _collect_signals(
    result: Any = None,
    *,
    accepted: Any = None,
    oracle: Any = None,
    proof: Any = None,
    proof_ok: bool | None = None,
    evidence_refs: Any = None,
    exit_code: Any = None,
    file_exists: bool | None = None,
    file: Any = None,
    evidence: Any = None,
    oracle_stable: bool | None = None,
    expected_file: Any = None,
) -> dict[str, dict[str, list[Any]]]:
    signals = _new_signal_buckets()
    result_map = normalize_result(result)

    # 1) the worker result mapping itself (top-level fields)
    _extract_record(signals, result_map, kind="", bare=False)

    # 2) typed evidence records embedded in the result
    records: list[Any] = []
    for key in ("evidence_records", "evidence_items"):
        value = result_map.get(key)
        if isinstance(value, (list, tuple)):
            records.extend(value)
    embedded = result_map.get("evidence")
    if isinstance(embedded, (list, tuple)) and any(isinstance(x, Mapping) for x in embedded):
        if any(_record_kind(x) for x in embedded if isinstance(x, Mapping)):
            records.extend(embedded)
    for raw in records:
        record = _obj_to_mapping(raw)
        if not record:
            continue
        kind = _record_kind(record)
        if kind == EVIDENCE_ADVISORY:
            continue
        _extract_record(signals, record, kind=kind, bare=True)

    # 3) explicit `evidence=` records
    if evidence is not None:
        if isinstance(evidence, Mapping):
            record = dict(evidence)
            _extract_record(signals, record, kind=_record_kind(record), bare=True)
        elif isinstance(evidence, (list, tuple)):
            for raw in evidence:
                record = _obj_to_mapping(raw)
                if not record:
                    continue
                kind = _record_kind(record)
                if kind == EVIDENCE_ADVISORY:
                    continue
                _extract_record(signals, record, kind=kind, bare=True)

    # 4) explicit keyword evidence overrides the same kind inside the result
    if accepted is not None:
        signals[EVIDENCE_ACCEPTED_FLAG] = {"pos": [], "neg": [], "notes": []}
        if isinstance(accepted, Mapping):
            state, payload = _accepted_from(accepted)
        else:
            bool_state = _as_bool(accepted)
            state = None if bool_state is None else ("positive" if bool_state else "negative")
            payload = {"detail": {"key": "accepted", "value": _jsonable(accepted),
                                  "source": "caller"}}
        _apply_signal(signals, EVIDENCE_ACCEPTED_FLAG, state, payload)

    if oracle is not None or oracle_stable is not None:
        signals[EVIDENCE_ORACLE_STABLE] = {"pos": [], "neg": [], "notes": []}
        rec: dict[str, Any] = {}
        if oracle is not None:
            if isinstance(oracle, str):
                rec["oracle"] = {"classification": oracle}
            elif isinstance(oracle, bool):
                rec["oracle"] = {"stable": oracle}
            else:
                rec["oracle"] = oracle
        if oracle_stable is not None:
            rec["oracle_stable"] = oracle_stable
        state, payload = _oracle_from(rec, bare=False)
        _apply_signal(signals, EVIDENCE_ORACLE_STABLE, state, payload)

    if proof is not None or proof_ok is not None:
        signals[EVIDENCE_PROOF_OBJECT] = {"pos": [], "neg": [], "notes": []}
        if proof is not None:
            state, payload = _verify_proof_value(proof)
            _apply_signal(signals, EVIDENCE_PROOF_OBJECT, state, payload)
        if proof_ok is not None:
            bool_state = _as_bool(proof_ok)
            if bool_state is not None:
                payload = {"detail": {"source": "proof_gate_caller", "verified": bool_state}}
                _apply_signal(signals, EVIDENCE_PROOF_OBJECT,
                              "positive" if bool_state else "negative", payload)

    if evidence_refs is not None:
        signals[EVIDENCE_REFS] = {"pos": [], "neg": [], "notes": []}
        state, payload = _refs_from({"evidence_refs": evidence_refs}, bare=False)
        _apply_signal(signals, EVIDENCE_REFS, state, payload)

    if exit_code is not None or file_exists is not None or file is not None:
        signals[EVIDENCE_EXIT_FILE] = {"pos": [], "neg": [], "notes": []}
        rec = {"exit_code": exit_code, "file_exists": file_exists, "file": file}
        state, payload = _exit_file_from(rec, bare=False, expected_file=expected_file)
        _apply_signal(signals, EVIDENCE_EXIT_FILE, state, payload)
    elif expected_file is not None:
        state, payload = _exit_file_from({}, bare=False, expected_file=expected_file)
        _apply_signal(signals, EVIDENCE_EXIT_FILE, state, payload)

    return signals


# --------------------------------------------------------------------------- #
# Deterministic evidence evaluation
# --------------------------------------------------------------------------- #
def _fmt_value(value: Any) -> str:
    return _clip(json.dumps(value, ensure_ascii=False, default=str)
                 if isinstance(value, (Mapping, list, tuple)) else value, 120)


def _describe_evidence(kind: str, positive: bool, detail: Mapping[str, Any],
                       notes: Sequence[str]) -> tuple[str, str]:
    """Return (reason, feedback) for a decisive deterministic evidence match."""
    if kind == EVIDENCE_ACCEPTED_FLAG:
        key = str(detail.get("key") or "accepted")
        value = _fmt_value(detail.get("value"))
        if positive:
            return f"accepted flag: platform accepted ({key}={value})", ""
        feedback = (f"平台未接受当前答案/flag（{key}={value}）。请核对提交内容、格式与目标 flag 后重试，"
                    "不要重复原样提交；如已确认无解，请请求规划者重规划。")
        return f"accepted flag: platform did not accept ({key}={value})", feedback

    if kind == EVIDENCE_ORACLE_STABLE:
        direction = str(detail.get("direction") or ("positive" if positive else "negative"))
        if positive:
            reason = f"oracle stable {direction}: repeated controls held"
            return reason, ""
        feedback = ("oracle 稳定对照表明当前判据不成立。请调整载荷/路径或请求规划者重规划；"
                    "不要继续同一假设，也不要手工改写 oracle 结论。")
        return "oracle stable negative: predicate refuted by stable controls", feedback

    if kind == EVIDENCE_PROOF_OBJECT:
        proof_id = str(detail.get("proof_id") or "?")
        if positive:
            level = detail.get("proof_level")
            return (f"proof object verified offline (proof_id={proof_id}, proof_level={level})", "")
        errors = detail.get("errors") or []
        first = "; ".join(str(err) for err in errors[:2]) or "unknown validation error"
        feedback = (f"proof object 未通过离线校验（proof_id={proof_id}）：{_clip(first, 300)}。"
                    "请重新生成并密封证明对象（proof_level、executed basis、正负对照、oracle、"
                    "evidence_refs、逐字引用齐全），不要只手工声明 proof 通过。")
        return f"proof object invalid: {_clip(first, 200)}", feedback

    if kind == EVIDENCE_REFS:
        refs = detail.get("evidence_refs") or []
        if positive:
            preview = ", ".join(str(ref) for ref in refs[:4])
            return f"evidence refs available ({detail.get('count', len(refs))}): {preview}", ""
        feedback = ("evidence_refs 为空或不可用。请给出真实可复查的证据引用"
                    "（如 activity:12 / finding:4 / exchange:12 / http(s) URL），不要写占位符。")
        return "evidence_refs present but unusable", feedback

    if kind == EVIDENCE_EXIT_FILE:
        positive_items = list(detail.get("positive") or [])
        negative_items = list(detail.get("negative") or [])
        if positive:
            parts: list[str] = []
            for item in positive_items[:4]:
                if item.get("kind") == "exit_code":
                    parts.append(f"exit_code={item.get('value')} (key={item.get('key')})")
                else:
                    parts.append(f"file exists: {item.get('path')}")
            return "exit/file evidence: " + ("; ".join(parts) or "ok"), ""
        parts = []
        for item in negative_items[:4]:
            if item.get("kind") == "exit_code":
                parts.append(f"exit_code={item.get('value')} (key={item.get('key')})")
            else:
                parts.append(f"missing file: {item.get('path')}")
        summary = "; ".join(parts) or "unknown exit/file failure"
        feedback = (f"命令/文件判据未满足：{_clip(summary, 300)}。请修正命令或产物后重试，"
                    "并给出真实存在的文件路径；退出码非 0 不能当作通过。")
        return f"exit/file evidence failed: {_clip(summary, 200)}", feedback

    return f"deterministic evidence ({kind})", ""


def evaluate_evidence(
    result: Any = None,
    *,
    accepted: Any = None,
    oracle: Any = None,
    proof: Any = None,
    proof_ok: bool | None = None,
    evidence_refs: Any = None,
    exit_code: Any = None,
    file_exists: bool | None = None,
    file: Any = None,
    evidence: Any = None,
    oracle_stable: bool | None = None,
    expected_file: Any = None,
) -> EvidenceDecision:
    """Evaluate deterministic evidence in strict priority order.

    Returns a decisive ``pass``/``negative`` decision from the highest-priority
    evidence kind that has a signal, or an undecided decision (``outcome=""``).
    LLM advisory is *not* accepted here at all.
    """
    signals = _collect_signals(
        result, accepted=accepted, oracle=oracle, proof=proof, proof_ok=proof_ok,
        evidence_refs=evidence_refs, exit_code=exit_code, file_exists=file_exists,
        file=file, evidence=evidence, oracle_stable=oracle_stable,
        expected_file=expected_file,
    )
    notes: list[str] = []
    for kind in EVIDENCE_PRIORITY:
        bucket = signals[kind]
        notes.extend(note for note in bucket["notes"] if note not in notes)
        if bucket["neg"]:
            detail = bucket["neg"][0]
            reason, feedback = _describe_evidence(kind, False, detail, notes)
            return EvidenceDecision(
                outcome="negative", kind=kind, reason=reason, feedback=feedback,
                deterministic=True, matched=detail, notes=notes,
            )
        if bucket["pos"]:
            detail = bucket["pos"][0]
            reason, feedback = _describe_evidence(kind, True, detail, notes)
            return EvidenceDecision(
                outcome="pass", kind=kind, reason=reason, feedback=feedback,
                deterministic=True, matched=detail, notes=notes,
            )
    reason = ("no decisive deterministic evidence: accepted flag / oracle stable / "
              "proof object / evidence refs / exit-file all absent or non-decisive")
    feedback = ("未找到确定性验收证据（accepted flag / oracle stable / proof object / "
                "evidence refs / exit_code / file 均缺失或不成立）。请补充可独立复核的产物；"
                "仅声明“完成”不算通过。")
    return EvidenceDecision(
        outcome="", kind=EVIDENCE_NONE, reason=reason, feedback=feedback,
        deterministic=False, matched={}, notes=notes,
    )


# --------------------------------------------------------------------------- #
# Plan / progress helpers
# --------------------------------------------------------------------------- #
class StepPlanError(ValueError):
    """Invalid plan/replan input (bad step, duplicate id, overwrite attempt...)."""


def _plan_item(item: Any) -> dict[str, Any]:
    if isinstance(item, Mapping):
        return dict(item)
    if isinstance(item, str):
        return {"title": item}
    return _obj_to_mapping(item, text_key="title")


def _normalize_plan(plan: Any) -> list[dict[str, Any]]:
    if plan is None:
        return []
    if isinstance(plan, Mapping):
        plan = plan.get("plan") or plan.get("steps") or []
    if isinstance(plan, (str, bytes)) or not isinstance(plan, Sequence):
        raise StepPlanError("plan must be a list of step objects")
    return [_plan_item(item) for item in plan]


def _step_id_of(step: Mapping[str, Any]) -> str:
    return str(step.get("id") or step.get("step_id") or "").strip()


def _step_title(step: Mapping[str, Any]) -> str:
    return _first_text(step, "title", "action", "summary", "name", "description", "goal")


def _step_status(step: Mapping[str, Any]) -> str:
    return str(step.get("status") or "").strip().lower()


def _is_success(step: Mapping[str, Any]) -> bool:
    return _step_status(step) in STEP_SUCCESS_STATUSES


def _is_failed(step: Mapping[str, Any]) -> bool:
    return _step_status(step) in STEP_FAILED_STATUSES


def _is_skipped(step: Mapping[str, Any]) -> bool:
    return _step_status(step) in STEP_SKIPPED_STATUSES


def current_step_index(plan: Any) -> int | None:
    """Index of the first step that is not success/skipped (docs/358 derivation)."""
    items = _normalize_plan(plan)
    for index, step in enumerate(items):
        if not _is_success(step) and not _is_skipped(step):
            return index
    return None


def current_step(plan: Any) -> dict[str, Any] | None:
    """The derived current step (first non-success step), or ``None``."""
    items = _normalize_plan(plan)
    index = current_step_index(items)
    return items[index] if index is not None else None


def derive_progress(plan: Any) -> float:
    """Plan progress = successful steps / total steps (0.0 for an empty plan)."""
    items = _normalize_plan(plan)
    if not items:
        return 0.0
    done = sum(1 for step in items if _is_success(step))
    return round(done / len(items), 4)


def progress_after_verdict(plan: Any, verdict: Any, *, step_id: Any = "",
                           new_steps: Any = None) -> float:
    """Plan progress if ``verdict`` were applied to ``plan``.

    ``pass``/``replan`` count the current step as successful; ``replan`` also
    counts the appended steps in the denominator.  ``retry``/``failed`` leave
    the current step unsuccessful.
    """
    items = _normalize_plan(plan) if plan else []
    appended = _normalize_plan(new_steps) if new_steps else []
    v = normalize_verdict(verdict) or str(verdict or "")
    if not items:
        if v in (VERDICT_PASS,):
            return 1.0
        if v == VERDICT_REPLAN:
            return round(1.0 / (1 + len(appended)), 4) if appended else 1.0
        return 0.0

    sid = str(step_id or "").strip()
    index: int | None = None
    if sid:
        for i, step in enumerate(items):
            if _step_id_of(step) == sid:
                index = i
                break
    if index is None:
        index = current_step_index(items)

    success = sum(1 for step in items if _is_success(step))
    total = len(items)
    if index is not None and v in (VERDICT_PASS, VERDICT_REPLAN) and not _is_success(items[index]):
        success += 1
    if v == VERDICT_REPLAN:
        total += len(appended)
    if total <= 0:
        return 0.0
    return round(min(1.0, max(0.0, success / total)), 4)


def _next_step_id(used: set[str]) -> str:
    index = 1
    while f"s{index}" in used:
        index += 1
    return f"s{index}"


def append_replan_steps(
    plan: Any,
    new_steps: Any,
    *,
    current_id: Any = None,
    mark_current_success: bool = False,
    reason: str = "",
    now: Any = None,
    max_steps: int | None = None,
    preserve_status: bool = False,
) -> list[dict[str, Any]]:
    """Append new steps to a plan without rewriting existing steps (append-only).

    * existing steps (including passed ones) are kept, in order, with their
      fields untouched except the optional ``mark_current_success`` flag on
      ``current_id``;
    * existing ids are never reused: a new step colliding with an existing id
      (or with another new step) raises :class:`StepPlanError`;
    * steps without an id get the next free ``sN`` id;
    * new steps default to ``pending`` and start with clean verdict/feedback
      fields unless ``preserve_status=True``;
    * empty titles, non-list input and ``max_steps`` overflow raise
      :class:`StepPlanError`.

    The input plan and new_steps are never mutated; a new list is returned.
    """
    base = _normalize_plan(plan)
    if new_steps is None:
        raw_steps: list[Any] = []
    elif isinstance(new_steps, Mapping):
        raw_steps = [new_steps]
    elif isinstance(new_steps, (str, bytes)):
        raise StepPlanError("new_steps must be a list of step objects (or a single object)")
    elif isinstance(new_steps, Sequence):
        raw_steps = list(new_steps)
    else:
        raise StepPlanError("new_steps must be a list of step objects")
    if len(raw_steps) > MAX_REPLAN_STEPS:
        raise StepPlanError(f"too many replan steps ({len(raw_steps)} > {MAX_REPLAN_STEPS})")

    stamp = _now_iso(now)
    existing_ids = {sid for step in base if (sid := _step_id_of(step))}

    if mark_current_success:
        current = str(current_id or "").strip()
        if not current:
            raise StepPlanError("mark_current_success requires current_id")
        found = False
        for step in base:
            if _step_id_of(step) == current:
                step["status"] = STEP_SUCCESS
                step["verdict"] = VERDICT_REPLAN
                step["finished_at"] = stamp
                if reason:
                    step["feedback"] = _clip(reason, MAX_FEEDBACK_CHARS)
                found = True
                break
        if not found:
            raise StepPlanError(f"current step not found in plan: {current}")

    used = set(existing_ids)
    appended: list[dict[str, Any]] = []
    limit = _limit(max_steps)
    for index, raw in enumerate(raw_steps):
        if isinstance(raw, str):
            item: dict[str, Any] = {"title": raw.strip()}
        elif isinstance(raw, Mapping):
            item = copy.deepcopy(dict(raw))
        else:
            raise StepPlanError(f"new step #{index} must be an object or a title string")
        title = _step_title(item)
        if not title:
            raise StepPlanError(f"new step #{index} has an empty title/action")
        sid = _step_id_of(item)
        if sid:
            if sid in used:
                raise StepPlanError(
                    f"duplicate step id in append-only replan: {sid!r} "
                    "(existing/passed steps must not be overwritten)"
                )
        else:
            sid = _next_step_id(used)
        used.add(sid)
        item["id"] = sid
        if not str(item.get("title") or "").strip():
            item["title"] = _clip(title, 400)
        item.setdefault("attempts", 0)
        item.setdefault("feedback", "")
        item.setdefault("evidence", [])
        if not preserve_status:
            item["status"] = STEP_PENDING
            for key in ("verdict", "started_at", "finished_at", "last_feedback", "failure_reason"):
                item.pop(key, None)
        else:
            item.setdefault("status", STEP_PENDING)
        if reason:
            item["replan_reason"] = _clip(reason, 400)
        item.setdefault("created_at", stamp)
        appended.append(item)
        if limit is not None and len(base) + len(appended) > limit:
            raise StepPlanError(
                f"replan would exceed max_steps ({len(base) + len(appended)} > {limit})"
            )
    return base + appended


# --------------------------------------------------------------------------- #
# StepVerdict
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class StepVerdict:
    """The independent verifier's decision for one step attempt.

    ``progress`` is plan progress (0..1) *after* the verdict would be applied.
    ``replans`` is the cumulative replan count after this verdict (so it is
    ``replans_used + 1`` for ``replan``).  ``feedback`` is empty only for
    ``pass``; retry/replan/failed always carry actionable text, and retry
    feedback also carries the previous ``last_feedback`` when one was supplied.
    """

    verdict: str = VERDICT_RETRY
    reason: str = ""
    progress: float = 0.0
    feedback: str = ""
    evidence_kind: str = EVIDENCE_NONE
    deterministic: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)
    advisory: dict[str, Any] = field(default_factory=dict)
    source: str = "none"
    step_id: str = ""
    attempt: int = 0
    replans: int = 0
    new_steps: list[dict[str, Any]] = field(default_factory=list)
    anomaly: bool = False

    def __post_init__(self) -> None:
        canonical = normalize_verdict(self.verdict)
        if canonical not in VERDICTS:
            raise ValueError(f"invalid step verdict: {self.verdict!r}")
        self.verdict = canonical
        try:
            value = float(self.progress or 0.0)
        except (TypeError, ValueError):
            value = 0.0
        self.progress = round(min(1.0, max(0.0, value)), 4)
        self.reason = _clip(self.reason, MAX_REASON_CHARS)
        self.feedback = _clip(self.feedback, MAX_FEEDBACK_CHARS)
        self.evidence = (dict(self.evidence) if isinstance(self.evidence, Mapping)
                         else _mapping(self.evidence))
        self.advisory = (dict(self.advisory) if isinstance(self.advisory, Mapping)
                         else _mapping(self.advisory))
        self.new_steps = [dict(step) for step in (self.new_steps or []) if isinstance(step, Mapping)]
        self.step_id = str(self.step_id or "")
        self.attempt = max(0, _as_int(self.attempt, 0) or 0)
        self.replans = max(0, _as_int(self.replans, 0) or 0)
        self.source = str(self.source or "none")
        self.anomaly = bool(self.anomaly)
        self.evidence_kind = str(self.evidence_kind or EVIDENCE_NONE)

    @property
    def ok(self) -> bool:
        return self.verdict == VERDICT_PASS

    @property
    def is_terminal(self) -> bool:
        return self.verdict == VERDICT_FAILED

    @property
    def action(self) -> str:
        return VERDICT_ACTIONS.get(self.verdict, "")

    @property
    def evidence_refs(self) -> list[str]:
        evidence = self.evidence or {}
        refs = evidence.get("evidence_refs") or evidence.get("refs") or []
        if isinstance(refs, str):
            refs = [refs]
        out: list[str] = []
        for ref in refs:
            text = _usable_ref(ref)
            if text and text not in out:
                out.append(text)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "progress": self.progress,
            "feedback": self.feedback,
            "evidence_kind": self.evidence_kind,
            "deterministic": self.deterministic,
            "evidence": copy.deepcopy(self.evidence),
            "advisory": copy.deepcopy(self.advisory),
            "source": self.source,
            "step_id": self.step_id,
            "attempt": self.attempt,
            "replans": self.replans,
            "new_steps": copy.deepcopy(self.new_steps),
            "anomaly": self.anomaly,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "StepVerdict":
        if not isinstance(data, Mapping):
            raise TypeError("StepVerdict.from_dict expects a mapping")
        known = {
            "verdict", "reason", "progress", "feedback", "evidence_kind",
            "deterministic", "evidence", "advisory", "source", "step_id",
            "attempt", "replans", "new_steps", "anomaly",
        }
        payload = {key: value for key, value in dict(data).items() if key in known}
        if "verdict" not in payload:
            raise ValueError("StepVerdict mapping is missing 'verdict'")
        payload["verdict"] = normalize_verdict(payload.get("verdict"))
        if not payload["verdict"]:
            raise ValueError(f"invalid step verdict: {data.get('verdict')!r}")
        return cls(**payload)


# --------------------------------------------------------------------------- #
# Advisory (LLM critic) extraction
# --------------------------------------------------------------------------- #
_ADVISORY_RESULT_KEYS = (
    "llm_advisory", "llm_verdict", "llm_verifier", "verifier_advisory",
    "critic_advisory", "critic", "llm_suggestion",
)


def _extract_advisory(value: Any) -> dict[str, Any]:
    """Normalize an LLM verifier suggestion (never trusted for a pass)."""
    if value is None:
        return {}
    if isinstance(value, StepVerdict):
        value = value.to_dict()
    if isinstance(value, str):
        verdict = normalize_verdict(value)
        if verdict:
            return {"verdict": verdict, "reason": "", "confidence": None}
        text = value.strip()
        if text.startswith("{"):
            try:
                value = json.loads(text)
            except Exception:  # noqa: BLE001
                return {"verdict": "", "reason": _clip(text, 300)}
        else:
            return {"verdict": "", "reason": _clip(text, 300)}
    if not isinstance(value, Mapping):
        return {}
    verdict = ""
    for key in ("verdict", "suggested_verdict", "suggestion", "decision",
                "recommendation", "action", "result"):
        if key in value:
            verdict = normalize_verdict(value[key]) or verdict
    if not verdict:
        for key in ("pass", "ok", "success", "accepted"):
            if _as_bool(value.get(key)) is True:
                verdict = VERDICT_PASS
                break
    reason = _first_text(value, "reason", "feedback", "rationale", "detail", "explanation")
    return {
        "verdict": verdict,
        "reason": _clip(reason, 400),
        "confidence": value.get("confidence"),
        "raw": _jsonable(value),
    }


def _advisory_from_result(result_map: Mapping[str, Any]) -> Any:
    for key in _ADVISORY_RESULT_KEYS:
        value = result_map.get(key)
        if value not in (None, "", {}, []):
            return value
    return None


# --------------------------------------------------------------------------- #
# Feedback helpers
# --------------------------------------------------------------------------- #
def _carry_feedback(current: str, last_feedback: str = "",
                    limit: int = MAX_FEEDBACK_CHARS) -> str:
    """Join current feedback with the previous feedback without duplication."""
    cur = _clip(current, limit)
    prev = _clip(last_feedback, limit)
    if not prev:
        return cur
    if not cur:
        return prev
    if prev in cur:
        return cur
    if cur in prev:
        return prev
    prefix = "上次反馈（仍需处理）："
    combined = f"{cur}\n{prefix}{prev}"
    if len(combined) <= limit:
        return combined
    room = limit - len(cur) - len(prefix) - 2
    if room >= 24:
        return f"{cur}\n{prefix}{prev[:room]}…"
    return combined[:limit]


def _budget_note(attempt: int, max_attempts: int | None) -> str:
    if max_attempts is None:
        return f"本次为第 {attempt} 次尝试（未设置尝试上限）。"
    remaining = max(0, max_attempts - attempt)
    return f"本次为第 {attempt}/{max_attempts} 次尝试，剩余 {remaining} 次重试机会。"


def _exhausted_note(feedback: str, attempt: int, max_attempts: int | None) -> str:
    if max_attempts is None:
        return feedback
    return f"{feedback}\n已用尽步骤尝试次数（{attempt}/{max_attempts}），当前步骤判定 failed，任务终止。"


# --------------------------------------------------------------------------- #
# Independent step / intent verification
# --------------------------------------------------------------------------- #
def _step_view(step: Any) -> dict[str, Any]:
    if step is None:
        return {}
    if isinstance(step, str):
        return {"title": step}
    return _obj_to_mapping(step, text_key="title")


def _intent_view(intent: Any) -> dict[str, Any]:
    m = _obj_to_mapping(intent, text_key="summary")
    summary = _first_text(m, "title", "summary", "action", "detail", "description")
    expected = _first_text(m, "done_when", "acceptance", "expected_evidence",
                           "success_criteria", "done_criteria", "completion_criteria")
    out: dict[str, Any] = {
        "id": str(m.get("id") or m.get("intent_id") or m.get("step_id") or ""),
        "title": _clip(summary, 300),
        "action": _clip(_first_text(m, "action", "summary", "title", "detail", "description"), 600),
        "precondition": _clip(_first_text(m, "precondition", "preconditions"), 300),
        "expected_evidence": _clip(expected, 400),
    }
    return {key: value for key, value in out.items() if value not in ("", None)}


_RESULTISH_KEYS = frozenset({
    "accepted", "accepted_flag", "flag_status", "accepted_status", "acceptance_status",
    "oracle", "oracle_stable", "oracle_verdict", "oracle_result", "proof", "proof_object",
    "proof_ok", "proof_verified", "evidence_refs", "evidence_records", "evidence_items",
    "evidence", "exit_code", "returncode", "file_exists", "file", "files",
    "llm_advisory", "llm_verdict", "done", "success", "summary", "result", "output",
    "payload",
})
_STEPISH_KEYS = frozenset({
    "id", "step_id", "intent_id", "title", "action", "precondition",
    "expected_evidence", "done_when", "acceptance", "success_criteria", "owner",
    "status", "intent_ids",
})


def _looks_like_result(value: Any) -> bool:
    """True for a result/evidence mapping that is clearly not a step record."""
    if not isinstance(value, Mapping):
        return False
    if any(key in value for key in _STEPISH_KEYS):
        return False
    return any(key in value for key in _RESULTISH_KEYS)


def verify_step(
    step: Any = None,
    result: Any = None,
    *,
    intent: Any = None,
    plan: Any = None,
    step_id: Any = None,
    attempt: Any = 1,
    max_attempts: Any = DEFAULT_MAX_ATTEMPTS,
    replans: Any = 0,
    max_replans: Any = DEFAULT_MAX_REPLANS,
    replan_steps: Any = None,
    last_feedback: str = "",
    accepted: Any = None,
    oracle: Any = None,
    proof: Any = None,
    proof_ok: bool | None = None,
    evidence_refs: Any = None,
    exit_code: Any = None,
    file_exists: bool | None = None,
    file: Any = None,
    evidence: Any = None,
    oracle_stable: bool | None = None,
    expected_file: Any = None,
    llm_advisory: Any = None,
    replan_requested: bool = False,
    replan_reason: str = "",
    negative_verdict: str | None = None,
    undecided_verdict: str = "retry",
    allow_llm_terminal: bool = False,
    max_feedback_chars: int = MAX_FEEDBACK_CHARS,
) -> StepVerdict:
    """Independently verify one step attempt and return a four-branch verdict.

    Deterministic evidence wins; LLM advisory is only consulted when the
    evidence is undecided and can never produce ``pass`` on its own.

    Budgets: ``attempt`` is the 1-based attempt being verified and
    ``max_attempts`` the total allowed attempts (``None`` = explicit unlimited).
    ``replans`` is the cumulative replan count already used and ``max_replans``
    the cap (``None`` = unlimited).  When a retry/replan budget is exhausted the
    verdict becomes ``failed``.  ``replan`` requires at least one new step in
    ``replan_steps`` (append-only); without new steps the current step cannot
    be marked passed and the verifier falls back to retry/failed.

    Convenience forms: ``verify_step(result_mapping)`` (a mapping with only
    result/evidence keys and no step keys) is treated as the result; and
    ``verify_step(step_mapping)`` with no explicit ``result`` reads the step's
    ``result`` / ``output`` / ``payload`` mapping when present.  A malformed
    ``replan_steps`` list raises :class:`StepPlanError` (the caller should count
    it as a verification anomaly via :func:`record_anomaly`, not as a step
    failure).
    """
    if result is None and isinstance(step, Mapping) and _looks_like_result(step):
        result = step
        step = None
    step_map = _step_view(step)
    if result is None and step_map:
        for key in ("result", "output", "payload", "worker_result"):
            candidate = step_map.get(key)
            if isinstance(candidate, Mapping) or (
                isinstance(candidate, str) and candidate.strip().startswith(("{", "["))
            ):
                result = candidate
                break
    if intent is not None:
        derived = _intent_view(intent)
        step_map = {**derived, **{k: v for k, v in step_map.items() if v not in (None, "")}}
        if result is None:
            im = _obj_to_mapping(intent, text_key="summary")
            for key in ("result", "output", "payload", "node_payload"):
                if im.get(key) not in (None, "", {}, []):
                    result = im[key]
                    break
            if result is None:
                result = {}

    sid = str(step_id or step_map.get("id") or step_map.get("step_id") or "").strip()
    if not sid and plan:
        try:
            derived_step = current_step(plan)
        except StepPlanError:
            derived_step = None
        if derived_step is not None:
            sid = _step_id_of(derived_step)
    result_map = normalize_result(result)
    attempt_n = max(1, _as_int(attempt, 1) or 1)
    replans_n = max(0, _as_int(replans, 0) or 0)
    max_attempts_n = _limit(max_attempts)
    max_replans_n = _limit(max_replans)

    neg_mode = normalize_verdict(negative_verdict) if negative_verdict is not None else VERDICT_RETRY
    if neg_mode not in (VERDICT_RETRY, VERDICT_REPLAN, VERDICT_FAILED):
        raise ValueError(f"negative_verdict must be retry/replan/failed, got {negative_verdict!r}")
    und_mode = normalize_verdict(undecided_verdict) if undecided_verdict is not None else VERDICT_RETRY
    if und_mode not in (VERDICT_RETRY, VERDICT_FAILED):
        raise ValueError(f"undecided_verdict must be retry/failed, got {undecided_verdict!r}")

    decision = evaluate_evidence(
        result_map, accepted=accepted, oracle=oracle, proof=proof, proof_ok=proof_ok,
        evidence_refs=evidence_refs, exit_code=exit_code, file_exists=file_exists,
        file=file, evidence=evidence, oracle_stable=oracle_stable,
        expected_file=expected_file,
    )

    if llm_advisory is None:
        llm_advisory = _advisory_from_result(result_map)
    advisory = _extract_advisory(llm_advisory)
    adv_verdict = str(advisory.get("verdict") or "")
    adv_reason = str(advisory.get("reason") or "")

    raw_new = list(replan_steps) if isinstance(replan_steps, (list, tuple)) else (
        [replan_steps] if isinstance(replan_steps, Mapping) else []
    )
    expected_text = _first_text(
        step_map, "expected_evidence", "done_when", "acceptance", "success_criteria",
        "completion_criteria",
    )

    def attempts_left() -> bool:
        return max_attempts_n is None or attempt_n < max_attempts_n

    def can_replan() -> bool:
        return max_replans_n is None or replans_n < max_replans_n

    def replan_budget_note() -> str:
        if max_replans_n is None:
            return ""
        return f"（已用重规划 {replans_n}/{max_replans_n} 次）"

    def fallback_no_replan(why: str, fb: str, *, extra: str = "") -> tuple[str, str, str]:
        if not can_replan() and max_replans_n is not None:
            extra = extra or f"重规划预算已用尽{replan_budget_note()}，无法追加新步骤。"
        if attempts_left():
            return (VERDICT_RETRY, why,
                    _carry_feedback(fb + ("\n" + extra if extra else "") + "\n"
                                    + _budget_note(attempt_n, max_attempts_n),
                                    last_feedback, max_feedback_chars))
        return (VERDICT_FAILED, why,
                _carry_feedback(_exhausted_note(fb + ("\n" + extra if extra else ""),
                                                attempt_n, max_attempts_n),
                                last_feedback, max_feedback_chars))

    def try_replan(why: str, fb: str) -> tuple[str, str, str, list[dict[str, Any]]]:
        """Return (verdict, reason, feedback, new_steps) for a requested replan."""
        if not can_replan():
            v, r, f = fallback_no_replan(why, fb)
            return v, r, f, []
        if not raw_new:
            v, r, f = fallback_no_replan(
                why, fb,
                extra="replan 需要至少一条 append-only 新步骤；未提供新步骤时当前步骤不能标记通过。",
            )
            return v, r, f, []
        existing = _normalize_plan(plan) if plan else []
        merged = append_replan_steps(
            existing, raw_new, current_id=sid or None, mark_current_success=False,
            reason=replan_reason or why,
        )
        appended = merged[len(existing):]
        preview = "；".join(
            f"[{_step_id_of(step)}] {_clip(_step_title(step), 80)}" for step in appended[:4]
        )
        suffix = ""
        if preview:
            suffix = (f"\n已追加 {len(appended)} 条新步骤（append-only，现有/已通过步骤保持不变）："
                      f"{preview}" + (" …" if len(appended) > 4 else ""))
        return (VERDICT_REPLAN, why,
                _carry_feedback(fb + suffix, last_feedback, max_feedback_chars), appended)

    verdict = ""
    reason = ""
    feedback = ""
    new_steps: list[dict[str, Any]] = []
    evidence_kind = decision.kind
    deterministic = bool(decision.deterministic)
    source = "deterministic" if decision.decided else "none"
    advisory_used = False

    if decision.outcome == "pass":
        verdict = VERDICT_PASS
        reason = decision.reason
        feedback = ""
    elif decision.outcome == "negative":
        if neg_mode == VERDICT_FAILED:
            verdict = VERDICT_FAILED
            reason = decision.reason
            feedback = _carry_feedback(
                decision.feedback + "\n确定性验收判据失败，当前步骤判定 failed，任务终止。",
                last_feedback, max_feedback_chars,
            )
        elif neg_mode == VERDICT_REPLAN or replan_requested:
            why = f"replan after negative deterministic evidence: {decision.reason}"
            fb = decision.feedback
            if replan_requested and replan_reason:
                fb += f"\n规划者要求重规划：{replan_reason}。"
            verdict, reason, feedback, new_steps = try_replan(why, fb)
            if verdict == VERDICT_REPLAN and replan_requested and neg_mode != VERDICT_REPLAN:
                source = "planner"
                deterministic = True
        elif attempts_left():
            verdict = VERDICT_RETRY
            reason = decision.reason
            feedback = _carry_feedback(
                decision.feedback + "\n" + _budget_note(attempt_n, max_attempts_n),
                last_feedback, max_feedback_chars,
            )
        else:
            verdict = VERDICT_FAILED
            reason = decision.reason
            feedback = _carry_feedback(
                _exhausted_note(decision.feedback, attempt_n, max_attempts_n),
                last_feedback, max_feedback_chars,
            )
    elif replan_requested:
        why = f"planner requested replan: {replan_reason or 'current approach concluded'}"
        fb = (f"规划者要求重规划：{replan_reason or '当前路线已结束'}。"
              "当前步骤按重规划记为完成（不等同于证据通过），并追加新步骤。")
        verdict, reason, feedback, new_steps = try_replan(why, fb)
        if verdict == VERDICT_REPLAN:
            source = "planner"
            deterministic = False
    else:
        if adv_verdict == VERDICT_REPLAN:
            advisory_used = True
            why = f"LLM advisory recommends replan: {adv_reason or 'no reason given'}"
            fb = (f"LLM 验收建议重规划：{adv_reason or '未给出原因'}（仅为建议，不代替确定性证据）。"
                  "当前步骤按重规划记为完成，并追加新步骤。")
            verdict, reason, feedback, new_steps = try_replan(why, fb)
            source = "llm_advisory"
            deterministic = False
        elif adv_verdict == VERDICT_FAILED and allow_llm_terminal:
            advisory_used = True
            verdict = VERDICT_FAILED
            reason = f"LLM advisory recommends failed: {adv_reason or 'no reason given'}"
            feedback = _carry_feedback(
                f"LLM 验收建议终止任务：{adv_reason or '未给出原因'}（已启用 allow_llm_terminal）。",
                last_feedback, max_feedback_chars,
            )
            source = "llm_advisory"
            deterministic = False
        elif und_mode == VERDICT_FAILED:
            verdict = VERDICT_FAILED
            reason = "no decisive deterministic evidence (undecided_verdict=failed)"
            fb = decision.feedback
            if expected_text:
                fb += f"\n当前步骤成功判据：{_clip(expected_text, 300)}"
            if adv_reason:
                fb += f"\nLLM 验收建议（仅建议，不能替代确定性证据）：{adv_reason}"
            feedback = _carry_feedback(fb, last_feedback, max_feedback_chars)
        else:
            fb = decision.feedback
            if expected_text:
                fb += f"\n当前步骤成功判据：{_clip(expected_text, 300)}"
            if adv_reason:
                fb += (f"\nLLM 验收建议（仅建议，不能替代确定性证据）："
                       f"{adv_verdict or 'unknown'} — {adv_reason}")
            if adv_verdict:
                advisory_used = True
            if attempts_left():
                verdict = VERDICT_RETRY
                reason = "no decisive deterministic evidence" + (
                    f"; llm advisory={adv_verdict}" if adv_verdict else ""
                )
                feedback = _carry_feedback(
                    fb + "\n" + _budget_note(attempt_n, max_attempts_n),
                    last_feedback, max_feedback_chars,
                )
            else:
                verdict = VERDICT_FAILED
                reason = "no decisive deterministic evidence; attempts exhausted"
                feedback = _carry_feedback(
                    _exhausted_note(fb, attempt_n, max_attempts_n),
                    last_feedback, max_feedback_chars,
                )
            if advisory_used:
                source = "llm_advisory"
                deterministic = False

    if verdict != VERDICT_REPLAN:
        new_steps = []
    progress = progress_after_verdict(plan, verdict, step_id=sid, new_steps=new_steps)
    replans_after = replans_n + (1 if verdict == VERDICT_REPLAN else 0)
    final_feedback = "" if verdict == VERDICT_PASS else _clip(feedback, max_feedback_chars)
    if verdict != VERDICT_PASS and not final_feedback:
        final_feedback = _clip(reason or f"step verdict: {verdict}", max_feedback_chars)

    return StepVerdict(
        verdict=verdict,
        reason=reason,
        progress=progress,
        feedback=final_feedback,
        evidence_kind=evidence_kind,
        deterministic=deterministic,
        evidence=dict(decision.matched or {}),
        advisory=advisory if advisory_used else {},
        source=source,
        step_id=sid,
        attempt=attempt_n,
        replans=replans_after,
        new_steps=new_steps,
    )


def verify_step_result(step: Any, result: Any = None, **kwargs: Any) -> StepVerdict:
    """Verify a step's own result payload (``step["result"/"output"/"payload"]`` fallback)."""
    if result is None:
        step_map = _step_view(step)
        for key in ("result", "output", "payload", "worker_result"):
            if step_map.get(key) not in (None, "", {}, []):
                result = step_map[key]
                break
        if result is None:
            result = {}
    return verify_step(step=step, result=result, **kwargs)


def verify_intent_result(intent: Any, result: Any = None, **kwargs: Any) -> StepVerdict:
    """Verify a worker result against an intent row/node (summary + done_when).

    ``intent`` may be a mapping, a dataclass/object (e.g. ``contracts.Intent``)
    or a node row with ``summary``/``detail``/``payload``.  When ``result`` is
    omitted the intent's ``result``/``output``/``payload`` field is used.
    """
    if result is None:
        intent_map = _obj_to_mapping(intent, text_key="summary")
        for key in ("result", "output", "payload", "node_payload"):
            if intent_map.get(key) not in (None, "", {}, []):
                result = intent_map[key]
                break
        if result is None:
            result = {}
    return verify_step(step=_intent_view(intent), result=result, **kwargs)


# --------------------------------------------------------------------------- #
# State transitions (pure helpers over plain dict state)
# --------------------------------------------------------------------------- #
def _state_dict(state: Any) -> dict[str, Any]:
    """Return a mutable state dict: plain dicts are used in place."""
    if isinstance(state, dict):
        return state
    if isinstance(state, Mapping):
        return dict(state)
    for attr in ("to_dict", "state_dict", "as_dict"):
        fn = getattr(state, attr, None)
        if callable(fn):
            data = fn()
            if isinstance(data, Mapping):
                return dict(data)
    if is_dataclass(state):
        return {f.name: getattr(state, f.name) for f in fields(state)}
    if hasattr(state, "__dict__"):
        return dict(vars(state))
    raise TypeError("state must be a dict or expose to_dict()")


def _coerce_verdict(verdict: Any, *, feedback: str | None = None) -> StepVerdict:
    if isinstance(verdict, StepVerdict):
        if feedback is not None and feedback != verdict.feedback:
            return replace(verdict, feedback=str(feedback))
        return verdict
    if isinstance(verdict, Mapping):
        data = dict(verdict)
        if feedback is not None:
            data["feedback"] = str(feedback)
        return StepVerdict.from_dict(data)
    canonical = normalize_verdict(verdict)
    if not canonical:
        raise ValueError(f"unknown step verdict: {verdict!r}")
    return StepVerdict(verdict=canonical, reason="", feedback=str(feedback or ""))


def _state_limit(out: Mapping[str, Any], budget: Mapping[str, Any], override: Any,
                 *budget_keys: str, state_keys: tuple[str, ...] = ()) -> int | None:
    if override is not None:
        return _limit(override)
    for key in budget_keys:
        if key in budget and budget.get(key) is not None:
            return _limit(budget.get(key))
    for key in state_keys:
        if key in out and out.get(key) is not None:
            return _limit(out.get(key))
    return None


def _merge_refs(existing: Any, new_refs: Sequence[str]) -> list[str]:
    out: list[str] = []
    for ref in _text_list(existing, limit=40, clip=240):
        if ref and ref not in out:
            out.append(ref)
    for ref in new_refs or []:
        text = _usable_ref(ref)
        if text and text not in out:
            out.append(text)
    return out


def _verification_record(verdict: StepVerdict, result_verdict: str, reason: str,
                         feedback: str) -> dict[str, Any]:
    record = verdict.to_dict()
    record["verdict"] = result_verdict
    record["reason"] = _clip(reason, MAX_REASON_CHARS)
    record["feedback"] = _clip(feedback, MAX_FEEDBACK_CHARS)
    return record


def apply_verdict(
    state: Any,
    verdict: Any,
    *,
    step_id: Any = None,
    feedback: str | None = None,
    new_steps: Any = None,
    now: Any = None,
    max_attempts: Any = None,
    max_replans: Any = None,
) -> dict[str, Any]:
    """Apply a verdict to the externalized task state.

    The plain-dict state is mutated in place and returned (a TaskState-like
    object is converted via ``to_dict`` and a new dict is returned).

    Semantics (docs/358 3.3/3.4):

    * ``pass``    -- step success; ``consecutive_failures=0``,
      ``consecutive_anomalies=0``, ``consecutive_replans=0``; ``last_feedback=""``;
    * ``retry``   -- step back to pending, ``last_feedback`` carried into the new
      feedback, ``consecutive_failures += 1``, attempt counted; if the attempt
      budget is reached it is escalated to ``failed``;
    * ``replan``  -- current step success (not an evidence pass), new steps
      appended (append-only; at least one required), ``replans`` /
      ``total_replans`` / ``consecutive_replans += 1``; exceeding the
      consecutive-replan budget escalates to ``failed``;
    * ``failed``  -- current step failed, state ``status="failed"`` and
      ``terminal_reason`` set.

    Every clean verdict counts one attempt and resets ``consecutive_anomalies``.
    Verification anomalies must go through :func:`record_anomaly` instead.
    Budget caps are read from ``max_attempts``/``max_replans`` arguments or the
    state ``budget.max_step_attempts`` / ``budget.max_consecutive_replans``.
    """
    out = _state_dict(state)
    v = _coerce_verdict(verdict, feedback=feedback)
    stamp = _now_iso(now)

    plan = out.get("plan")
    if not isinstance(plan, list):
        plan = []
        out["plan"] = plan
    for index, item in enumerate(plan):
        if not isinstance(item, dict):
            plan[index] = _plan_item(item)

    budget = out.get("budget") if isinstance(out.get("budget"), Mapping) else {}
    cap_attempts = _state_limit(
        out, budget, max_attempts, "max_step_attempts", "max_attempts",
        state_keys=("max_step_attempts", "max_attempts"),
    )
    cap_replans = _state_limit(
        out, budget, max_replans, "max_consecutive_replans", "max_replans",
        state_keys=("max_consecutive_replans", "max_replans"),
    )
    max_steps = _state_limit(out, budget, None, "max_steps", state_keys=("max_steps",))

    for key in ("replans", "total_replans", "consecutive_replans", "consecutive_failures",
                "consecutive_anomalies", "total_attempts"):
        out[key] = _as_int(out.get(key), 0) or 0
    attempts_map = out.get("attempts")
    if not isinstance(attempts_map, dict):
        attempts_map = {}
        out["attempts"] = attempts_map
    history = out.get("history")
    if not isinstance(history, list):
        history = []
        out["history"] = history

    # ---- resolve step -----------------------------------------------------
    sid = str(step_id or v.step_id or "").strip()
    index: int | None = None
    if sid:
        for i, step in enumerate(plan):
            if _step_id_of(step) == sid:
                index = i
                break
        if index is None and plan:
            raise StepPlanError(f"step_id not found in plan: {sid}")
    else:
        index = current_step_index(plan)
        if index is not None:
            sid = _step_id_of(plan[index])

    step = plan[index] if index is not None else None
    prev_attempts = max(
        _as_int(step.get("attempts"), 0) or 0 if step is not None else 0,
        _as_int(attempts_map.get(sid), 0) or 0 if sid else 0,
    )
    new_attempts = prev_attempts + 1

    result_verdict = v.verdict
    eff_reason = v.reason
    eff_feedback = v.feedback or str(feedback or "")
    configured_new = list(new_steps) if new_steps is not None else list(v.new_steps)
    prev_last = str(out.get("last_feedback") or "")
    replan_merged: list[dict[str, Any]] | None = None

    # ---- budget normalization (before any mutation) ------------------------
    if result_verdict == VERDICT_REPLAN:
        if not configured_new:
            raise StepPlanError(
                "replan requires at least one new step (append-only); "
                "refusing to mark the current step successful without a next step"
            )
        prospective_replans = out["consecutive_replans"] + 1
        if cap_replans is not None and prospective_replans > cap_replans:
            result_verdict = VERDICT_FAILED
            eff_reason = f"replan limit exceeded ({prospective_replans}/{cap_replans})"
            eff_feedback = _carry_feedback(
                (eff_feedback or eff_reason)
                + f"\n连续重规划次数超过上限（{prospective_replans}/{cap_replans}），"
                  "当前步骤判定 failed，任务终止。",
                prev_last, MAX_FEEDBACK_CHARS,
            )
            configured_new = []
        else:
            base_for_append = [dict(item) for item in plan]
            if index is not None:
                base_for_append[index] = {
                    **base_for_append[index],
                    "status": STEP_SUCCESS,
                    "verdict": VERDICT_REPLAN,
                    "feedback": _clip(eff_feedback or eff_reason, MAX_FEEDBACK_CHARS),
                    "finished_at": stamp,
                }
            replan_merged = append_replan_steps(
                base_for_append, configured_new, current_id=None,
                mark_current_success=False, reason=eff_reason or eff_feedback,
                now=stamp, max_steps=max_steps,
            )

    if result_verdict == VERDICT_RETRY:
        if cap_attempts is not None and new_attempts >= cap_attempts:
            result_verdict = VERDICT_FAILED
            eff_reason = (eff_reason + "; attempts exhausted") if eff_reason else "attempts exhausted"
            eff_feedback = _carry_feedback(
                _exhausted_note(eff_feedback or "重试次数已用尽。", new_attempts, cap_attempts),
                prev_last, MAX_FEEDBACK_CHARS,
            )

    # ---- attempt accounting (clean verdict only) --------------------------
    if sid:
        attempts_map[sid] = new_attempts
        if step is not None:
            step["attempts"] = new_attempts
    out["total_attempts"] += 1
    out["consecutive_anomalies"] = 0
    record = _verification_record(v, result_verdict, eff_reason, eff_feedback)
    refs = v.evidence_refs

    if result_verdict == VERDICT_PASS:
        fb = ""
        if step is not None:
            step["status"] = STEP_SUCCESS
            step["verdict"] = VERDICT_PASS
            step["feedback"] = ""
            step["failure_reason"] = ""
            step["finished_at"] = stamp
            step["evidence"] = _merge_refs(step.get("evidence"), refs)
            step["verification"] = record
        out["consecutive_failures"] = 0
        out["consecutive_replans"] = 0
        out["last_feedback"] = ""

    elif result_verdict == VERDICT_RETRY:
        fb = eff_feedback or eff_reason or "步骤未通过独立验收，请根据反馈重试。"
        fb = _carry_feedback(fb, prev_last, MAX_FEEDBACK_CHARS)
        if step is not None:
            step["status"] = STEP_PENDING
            step["verdict"] = VERDICT_RETRY
            step["feedback"] = fb
            step["last_feedback"] = fb
            step["failure_reason"] = fb
            step["finished_at"] = ""
            step["evidence"] = _merge_refs(step.get("evidence"), refs)
            step["verification"] = record
        out["consecutive_failures"] += 1
        out["last_feedback"] = fb

    elif result_verdict == VERDICT_REPLAN:
        fb = eff_feedback or eff_reason or "重规划：当前步骤记为完成，追加新步骤继续。"
        fb = _carry_feedback(fb, prev_last, MAX_FEEDBACK_CHARS)
        merged = replan_merged if replan_merged is not None else list(plan)
        plan[:] = merged
        if index is not None and index < len(plan):
            new_current = plan[index]
            new_current["status"] = STEP_SUCCESS
            new_current["verdict"] = VERDICT_REPLAN
            new_current["feedback"] = fb
            new_current["finished_at"] = stamp
            new_current["evidence"] = _merge_refs(new_current.get("evidence"), refs)
            new_current["verification"] = record
        out["replans"] += 1
        out["total_replans"] += 1
        out["consecutive_replans"] += 1
        out["consecutive_failures"] = 0
        out["last_feedback"] = fb

    else:  # VERDICT_FAILED
        fb = eff_feedback or eff_reason or "步骤独立验收失败，任务终止。"
        fb = _carry_feedback(fb, prev_last, MAX_FEEDBACK_CHARS)
        if step is not None:
            step["status"] = STEP_FAILED
            step["verdict"] = VERDICT_FAILED
            step["feedback"] = fb
            step["failure_reason"] = fb
            step["finished_at"] = stamp
            step["evidence"] = _merge_refs(step.get("evidence"), refs)
            step["verification"] = record
        out["consecutive_failures"] += 1
        out["last_feedback"] = fb
        out["status"] = "failed"
        out["terminal_reason"] = eff_reason or fb
        out["failed_step_id"] = sid

    out["progress"] = derive_progress(plan)
    history.append({
        "at": stamp,
        "step_id": sid,
        "verdict": result_verdict,
        "reason": _clip(eff_reason, 400),
        "feedback": _clip(eff_feedback, 600),
        "attempts": new_attempts if sid else 0,
        "replans": out["replans"],
        "evidence_kind": v.evidence_kind,
        "source": v.source,
    })
    if len(history) > 200:
        del history[:-200]
    if "updated_at" in out:
        out["updated_at"] = stamp
    return out


def record_anomaly(
    state: Any,
    error: Any = None,
    *,
    feedback: str | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """Record a verification *anomaly* without failing or consuming the step.

    Only ``consecutive_anomalies`` (incremented) and ``last_feedback`` are
    changed.  Step status, ``attempts``, ``total_attempts``,
    ``consecutive_failures`` and replan counters are left untouched, so a
    verifier exception / malformed plan never burns an attempt or marks the
    step failed.  A later clean verdict resets ``consecutive_anomalies``.
    """
    out = _state_dict(state)
    stamp = _now_iso(now)
    if feedback is not None:
        message = str(feedback)
    elif error is not None:
        message = f"验收异常（未消耗步骤尝试次数）: {error}"
    else:
        message = "验收异常（未消耗步骤尝试次数）"
    message = _clip(message or "验收异常（未消耗步骤尝试次数）", MAX_FEEDBACK_CHARS)
    out["consecutive_anomalies"] = (_as_int(out.get("consecutive_anomalies"), 0) or 0) + 1
    out["last_feedback"] = message
    if "updated_at" in out:
        out["updated_at"] = stamp
    return out


def anomaly_budget_exceeded(state: Any) -> bool:
    """True when ``consecutive_anomalies`` reached the configured anomaly cap."""
    out = _state_dict(state)
    budget = out.get("budget") if isinstance(out.get("budget"), Mapping) else {}
    cap: Any = (budget.get("max_consecutive_anomalies")
                if "max_consecutive_anomalies" in budget
                else out.get("max_consecutive_anomalies"))
    limit = _limit(cap)
    if limit is None:
        return False
    return (_as_int(out.get("consecutive_anomalies"), 0) or 0) >= limit


# --------------------------------------------------------------------------- #
# Worker retry context package (docs/358 3.7)
# --------------------------------------------------------------------------- #
_DEFAULT_PERMISSIONS = (
    "仅在当前任务授权范围与已配置的 scope / egress / 审批边界内行动；越界先停下并说明。",
    "只执行当前步骤；不得修改已完成步骤的结论，也不得伪造证据引用、proof、accepted flag 或 oracle 对照。",
    "worker 自报完成不算验收通过：必须给出可独立复核的确定性证据"
    "（accepted flag / oracle stable / proof object / evidence refs / exit_code / file）。",
)

_DEFAULT_REPORT_FORMAT: dict[str, Any] = {
    "summary": "本轮做了什么、结果如何（简洁，≤200 字）",
    "evidence_refs": ["activity:<id> / finding:<id> / exchange:<id> / http(s) URL"],
    "deterministic_evidence": {
        "accepted": None,
        "oracle_stable": None,
        "proof": None,
        "exit_code": None,
        "files": [],
    },
    "unmet": ["未满足的验收判据与原因"],
    "next_suggestion": "可选：下一步建议",
}


def _budget_value(state_map: Mapping[str, Any], budget: Mapping[str, Any], key: str) -> Any:
    if key in budget and budget.get(key) is not None:
        return budget.get(key)
    return state_map.get(key)


def _context_limit(state_map: Mapping[str, Any], budget: Mapping[str, Any], explicit: Any,
                   budget_key: str, default: int | None) -> int | None:
    if explicit is not None:
        return _limit(explicit)
    raw = _budget_value(state_map, budget, budget_key)
    mode = budget.get("mode") if isinstance(budget.get("mode"), str) else state_map.get("mode")
    if isinstance(mode, str) and mode.strip().lower() in {"unlimited", "infinite", "off"}:
        return None
    if raw is not None:
        return _limit(raw)
    return default


def _step_conclusion(step: Mapping[str, Any]) -> str:
    for key in ("conclusion", "result_summary", "summary", "result", "note", "outcome"):
        value = step.get(key)
        if value is None or value == "" or value == [] or value == {}:
            continue
        if isinstance(value, (Mapping, list, tuple)):
            text = json.dumps(_jsonable(value), ensure_ascii=False)
        else:
            text = str(value)
        text = _clip(text, 240)
        if text:
            return text
    return ""


def _step_refs(step: Mapping[str, Any]) -> list[str]:
    out: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str):
            ref = _usable_ref(value)
            if ref and ref not in out:
                out.append(_clip(ref, 200))
        elif isinstance(value, Mapping):
            for key in _REF_ITEM_KEYS:
                if value.get(key) not in (None, ""):
                    add(value.get(key))
                    break
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                add(item)

    for key in ("evidence_refs", "refs", "citations"):
        add(step.get(key))
    add(step.get("evidence"))
    verification = step.get("verification")
    if isinstance(verification, Mapping):
        add(verification.get("evidence_refs"))
        evidence = verification.get("evidence")
        if isinstance(evidence, Mapping):
            add(evidence.get("evidence_refs") or evidence.get("refs"))
    return out[:8]


def _verdict_view(verdict: Any) -> dict[str, Any]:
    if verdict is None:
        return {}
    if isinstance(verdict, StepVerdict):
        return verdict.to_dict()
    if isinstance(verdict, str):
        canonical = normalize_verdict(verdict)
        return {"verdict": canonical} if canonical else {}
    if isinstance(verdict, Mapping):
        return dict(verdict)
    return {}


_CTX_TRUNCATED = "\n…（上下文已按 max_chars 截断）"


def _fit_context_text(text: str, max_chars: int) -> str:
    """Truncate a rendered context while keeping the ``上次反馈`` section visible."""
    if not max_chars or len(text) <= max_chars:
        return text
    marker = "## 上次反馈（本次必须处理）"
    start = text.find(marker)
    if start < 0:
        return text[: max(0, max_chars - len(_CTX_TRUNCATED))].rstrip() + _CTX_TRUNCATED
    next_section = text.find("\n## ", start + len(marker))
    feedback_section = text[start:next_section] if next_section >= 0 else text[start:]
    head = text[:start].rstrip()
    tail = text[next_section:].lstrip("\n") if next_section >= 0 else ""
    feedback_cap = min(len(feedback_section), max(120, max_chars // 2))
    if len(feedback_section) > feedback_cap:
        feedback_section = feedback_section[:feedback_cap].rstrip() + "…"
    # reserve: two "\n\n" separators + up to two truncation ellipses
    remaining = max_chars - len(feedback_section) - len(_CTX_TRUNCATED) - 6
    if remaining <= 0:
        return (feedback_section + _CTX_TRUNCATED)[:max_chars]
    head_cap = max(40, int(remaining * 0.6))
    tail_cap = max(0, remaining - head_cap)
    head_part = head if len(head) <= head_cap else head[:head_cap].rstrip() + "…"
    tail_part = tail if len(tail) <= tail_cap else tail[:tail_cap].rstrip() + "…"
    parts = [part for part in (head_part, feedback_section, tail_part) if part]
    out = "\n\n".join(parts) + _CTX_TRUNCATED
    return out if len(out) <= max_chars else out[:max_chars]


def _render_worker_context(
    *,
    goal: str,
    acceptance: Sequence[str],
    current: Mapping[str, Any],
    last_feedback: str,
    completed: Sequence[Mapping[str, Any]],
    permissions: Sequence[str],
    report_format: Any,
    attempt: int,
    max_attempts: int | None,
    is_retry: bool,
    max_chars: int,
) -> str:
    lines: list[str] = []
    lines.append("## 总体目标")
    lines.append(goal or "（未提供目标）")
    lines.append("")
    lines.append("## 验收标准")
    if acceptance:
        lines.extend(f"- {item}" for item in acceptance)
    else:
        lines.append("- （未提供显式验收标准；以当前步骤的成功判据与确定性证据为准）")
    lines.append("")
    lines.append("## 当前步骤")
    if current and (current.get("id") or current.get("title") or current.get("action")):
        lines.append(f"- step_id: {current.get('id') or '?'}")
        if current.get("title"):
            lines.append(f"- 标题: {current['title']}")
        if current.get("precondition"):
            lines.append(f"- 前置条件: {current['precondition']}")
        lines.append(f"- 动作: {current.get('action') or current.get('title') or '?'}")
        lines.append(
            f"- 成功判据: {current.get('expected_evidence') or '（未提供；需要可独立复核的确定性证据）'}"
        )
        attempt_text = f"{attempt}" + (f" / {max_attempts}" if max_attempts is not None else "")
        lines.append(f"- 尝试: {attempt_text}")
        if current.get("attempts_exhausted"):
            lines.append("- 注意: 尝试预算已用尽，若仍无确定性证据应如实说明未完成。")
    else:
        lines.append("- （没有待执行的当前步骤）")
    lines.append("")
    lines.append("## 上次反馈（本次必须处理）")
    if last_feedback:
        lines.append(last_feedback)
    elif is_retry:
        lines.append("（上一轮未记录反馈；先核对上次产物与成功判据的差距）")
    else:
        lines.append("（首轮执行，无上次反馈）")
    lines.append("")
    lines.append("## 已完成步骤（仅结论与证据引用，不重复原文）")
    if completed:
        for item in completed:
            refs = ", ".join(item.get("evidence_refs") or []) or "无"
            lines.append(
                f"- [{item.get('id') or '?'}] {item.get('title') or '（未命名）'} — "
                f"结论: {item.get('conclusion') or '（无结论文本）'} ｜ refs: {refs}"
            )
    else:
        lines.append("- （暂无已完成步骤）")
    lines.append("")
    lines.append("## 权限边界")
    if permissions:
        lines.extend(f"- {item}" for item in permissions)
    else:
        lines.append("- 遵守任务授权范围与审批边界")
    lines.append("")
    lines.append("## 汇报格式")
    if isinstance(report_format, str):
        lines.append(report_format)
    else:
        lines.append(json.dumps(report_format, ensure_ascii=False, indent=2))
    return _fit_context_text("\n".join(lines).strip(), max_chars)


def build_worker_retry_context(
    state: Any = None,
    *,
    goal: Any = None,
    acceptance: Any = None,
    plan: Any = None,
    step: Any = None,
    step_id: Any = None,
    last_feedback: Any = None,
    verdict: Any = None,
    permissions: Any = None,
    report_format: Any = None,
    attempt: Any = None,
    max_attempts: Any = None,
    replans: Any = None,
    max_replans: Any = None,
    max_chars: int = 2400,
    completed_limit: int | None = 8,
) -> dict[str, Any]:
    """Build the bounded worker context package for the next (re)dispatch.

    Carries: overall goal, acceptance criteria, current step (id/action/success
    criteria), the previous ``last_feedback`` (always present on retries),
    completed-step conclusions + evidence refs only (no raw text), permission
    boundary and required report format (docs/358 3.7).

    ``state`` may be a TaskState-like mapping/object; explicit keyword arguments
    override it.  The returned dict contains both structured fields and the
    rendered ``text`` / ``prompt`` string bounded by ``max_chars``.
    """
    state_map = _state_dict(state) if state is not None else {}
    vmap = _verdict_view(verdict)
    budget = state_map.get("budget") if isinstance(state_map.get("budget"), Mapping) else {}

    goal_text = _clip(goal if goal is not None else (state_map.get("goal") or ""), 600)
    acceptance_list = _text_list(
        acceptance if acceptance is not None
        else (state_map.get("acceptance") if state_map.get("acceptance") is not None
              else state_map.get("acceptance_criteria")),
        limit=12, clip=300,
    )

    raw_plan = plan if plan is not None else state_map.get("plan")
    try:
        plan_items = _normalize_plan(raw_plan)
    except StepPlanError:
        plan_items = []

    explicit_step = _step_view(step) if step is not None else {}
    resolved_id = str(step_id or vmap.get("step_id") or "").strip()
    step_map: dict[str, Any] = {}
    if explicit_step:
        step_map = explicit_step
        if not resolved_id:
            resolved_id = _step_id_of(step_map) or str(state_map.get("current_step_id") or "").strip()
    elif resolved_id:
        for item in plan_items:
            if _step_id_of(item) == resolved_id:
                step_map = item
                break
    if not explicit_step and not resolved_id:
        resolved_id = str(state_map.get("current_step_id") or "").strip()
        if resolved_id:
            for item in plan_items:
                if _step_id_of(item) == resolved_id:
                    step_map = item
                    break
    if not step_map:
        derived = current_step(plan_items)
        if derived is not None:
            step_map = derived
            if not resolved_id:
                resolved_id = _step_id_of(step_map)

    attempts_map = state_map.get("attempts") if isinstance(state_map.get("attempts"), Mapping) else {}
    prev_attempts = max(
        _as_int(attempts_map.get(resolved_id), 0) or 0 if resolved_id else 0,
        _as_int(step_map.get("attempts"), 0) or 0,
    )
    attempt_n = max(1, _as_int(attempt, prev_attempts + 1) or 1)
    max_attempts_n = _context_limit(
        state_map, budget, max_attempts, "max_step_attempts", DEFAULT_MAX_ATTEMPTS
    )
    replans_n = max(
        0,
        _as_int(replans if replans is not None
                else (state_map.get("total_replans") if state_map.get("total_replans") is not None
                      else state_map.get("replans")), 0) or 0,
    )
    max_replans_n = _context_limit(
        state_map, budget, max_replans, "max_consecutive_replans", DEFAULT_MAX_REPLANS
    )

    raw_last = last_feedback
    if raw_last is None:
        raw_last = state_map.get("last_feedback")
    if not raw_last:
        raw_last = vmap.get("feedback")
    if not raw_last:
        raw_last = _first_text(step_map, "last_feedback", "feedback")
    raw_last_text = _clip(raw_last or "", 1000)
    is_retry = bool(attempt_n > 1 or raw_last_text
                    or normalize_verdict(vmap.get("verdict")) == VERDICT_RETRY)
    last_text = raw_last_text
    if not last_text and is_retry:
        last_text = "上一轮没有可用的反馈；请先复核上次产物与当前步骤成功判据的差距，再继续。"

    completed_views: list[dict[str, Any]] = []
    for item in plan_items:
        if not _is_success(item):
            continue
        completed_views.append({
            "id": _step_id_of(item),
            "title": _clip(_step_title(item), 160),
            "conclusion": _step_conclusion(item),
            "evidence_refs": _step_refs(item)[:6],
        })
    omitted = 0
    if completed_limit is not None and completed_limit >= 0 and len(completed_views) > completed_limit:
        omitted = len(completed_views) - completed_limit
        completed_views = completed_views[:completed_limit]

    attempts_exhausted = bool(
        max_attempts_n is not None and attempt_n > max_attempts_n
    )
    current_view: dict[str, Any] = {
        "id": resolved_id,
        "title": _clip(_step_title(step_map), 200),
        "action": _clip(_first_text(step_map, "action", "title", "summary", "description"), 500),
        "precondition": _clip(_first_text(step_map, "precondition", "preconditions"), 300),
        "expected_evidence": _clip(
            _first_text(step_map, "expected_evidence", "done_when", "acceptance",
                        "success_criteria", "completion_criteria"), 400,
        ),
        "status": str(step_map.get("status") or (STEP_PENDING if step_map else "")),
        "attempts": prev_attempts,
        "attempt": attempt_n,
        "max_attempts": max_attempts_n,
        "attempts_exhausted": attempts_exhausted,
    }

    permissions_list = _text_list(
        permissions if permissions is not None
        else (state_map.get("permissions") if state_map.get("permissions") is not None
              else state_map.get("permission_boundary")),
        limit=10, clip=300,
    ) or list(_DEFAULT_PERMISSIONS)
    report = report_format if report_format is not None else (
        state_map.get("report_format") if state_map.get("report_format") is not None
        else copy.deepcopy(_DEFAULT_REPORT_FORMAT)
    )

    text = _render_worker_context(
        goal=goal_text,
        acceptance=acceptance_list,
        current=current_view,
        last_feedback=last_text,
        completed=completed_views,
        permissions=permissions_list,
        report_format=report,
        attempt=attempt_n,
        max_attempts=max_attempts_n,
        is_retry=is_retry,
        max_chars=max_chars,
    )

    return {
        "goal": goal_text,
        "acceptance": acceptance_list,
        "current_step": current_view,
        "step_id": resolved_id,
        "last_feedback": last_text,
        "has_last_feedback": bool(raw_last_text),
        "completed_steps": completed_views,
        "completed_omitted": omitted,
        "permissions": permissions_list,
        "report_format": report,
        "attempt": attempt_n,
        "max_attempts": max_attempts_n,
        "attempts_exhausted": attempts_exhausted,
        "replans": replans_n,
        "max_replans": max_replans_n,
        "is_retry": is_retry,
        "verdict": normalize_verdict(vmap.get("verdict")),
        "text": text,
        "prompt": text,
    }


def render_worker_retry_context(package: Any) -> str:
    """Return the rendered prompt text from a context package."""
    if isinstance(package, str):
        return package
    if isinstance(package, Mapping):
        text = package.get("text") or package.get("prompt")
        if isinstance(text, str):
            return text
    return ""


# aliases kept deliberately small and obvious
build_retry_context = build_worker_retry_context
build_worker_context = build_worker_retry_context
worker_retry_context = build_worker_retry_context
render_retry_context = render_worker_retry_context
replan_steps = append_replan_steps
verify = verify_step
verify_evidence = evaluate_evidence
retry_context = build_worker_retry_context

__all__ = [
    # verdicts / vocabulary
    "VERDICT_PASS", "VERDICT_RETRY", "VERDICT_REPLAN", "VERDICT_FAILED",
    "PASS", "RETRY", "REPLAN", "FAILED", "VERDICTS", "VERDICT_ACTIONS",
    "EVIDENCE_ACCEPTED_FLAG", "EVIDENCE_ORACLE_STABLE", "EVIDENCE_PROOF_OBJECT",
    "EVIDENCE_REFS", "EVIDENCE_EXIT_FILE", "EVIDENCE_ADVISORY", "EVIDENCE_NONE",
    "EVIDENCE_PRIORITY", "DETERMINISTIC_EVIDENCE_PRIORITY", "ALL_EVIDENCE",
    "STEP_PENDING", "STEP_RUNNING", "STEP_SUCCESS", "STEP_FAILED", "STEP_SKIPPED",
    "STEP_SUCCESS_STATUSES", "STEP_FAILED_STATUSES", "STEP_SKIPPED_STATUSES",
    "DEFAULT_MAX_ATTEMPTS", "DEFAULT_MAX_REPLANS", "MAX_FEEDBACK_CHARS",
    # types
    "EvidenceDecision", "StepVerdict", "StepPlanError",
    # evidence / verification
    "evaluate_evidence", "verify_evidence", "verify_step", "verify_step_result",
    "verify_intent_result", "verify", "normalize_result", "normalize_verdict",
    "verdict_action",
    # progress / replan
    "derive_progress", "progress_after_verdict", "current_step", "current_step_index",
    "append_replan_steps", "replan_steps",
    # state transitions
    "apply_verdict", "record_anomaly", "anomaly_budget_exceeded",
    # worker context
    "build_worker_retry_context", "build_retry_context", "build_worker_context",
    "worker_retry_context", "retry_context", "render_worker_retry_context",
    "render_retry_context",
]
