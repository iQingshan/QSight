"""Canonical long-horizon task state + single-flight ``inspect_task`` (docs/358 P0).

The article behind docs/358 says the root fix for long-running tasks is not a
stronger model but **one externalised task state + one advancer**:

```
TaskState (plan / attempts / counters / budget / deadline / feedback)
    -> inspect_task(task_id, now)
         single-flight lease -> derive current step -> ONE transition
```

This module is that P0 core.  It is intentionally self-contained: it touches
only the existing ``settings`` table (one JSON blob per task), imports nothing
from arena / task / tools, and never runs a worker itself.

Storage
-------
``task.longhorizon_state.<task_id>`` (registered in ``state_keys.TASK_KEYS``)
holds the whole canonical state.  There is no second place where "which step
are we on", "how many retries", or "what is the deadline" is stored.  Every
reader derives those from this blob:

* ``current_step`` = first *actionable* non-success step
  (``pending`` / ``running`` / ``failed``).  ``skipped`` is terminal-neutral:
  it stays in the plan and in the denominator of ``progress`` but does not
  block the next step -- otherwise skipping a step would deadlock inspection.
  ``first_non_success_step`` is available for the literal reading.
* ``progress`` = ``success_count / len(plan)`` (``0.0`` for an empty plan).

Plan statuses are strict: ``pending | running | success | failed | skipped``.
New plans are validated before entering the state: non-empty, unique ids,
unique non-empty titles, no step claiming a non-pending status, and bounded by
``max_steps``.  ``max_steps`` overflow is a hard budget failure; malformed
plans are anomalies and never enter execution.

Transitions
-----------
``inspect_task`` / ``TaskStateStore.inspect`` performs at most **one** logical
transition per call and appends one ``history`` entry (``revision`` + 1):

* manual stop (always available) -> ``stopped``
* deadline reached (limited mode only) -> ``timeout``
* static budget already exceeded -> ``failed`` / budget reason
* no plan -> call optional ``planner(state_dict)`` -> validate -> plan, or an
  anomaly; without a planner return ``needs_plan`` without writing
* all steps success/skipped -> ``completed`` (terminal is written first and
  ``report.status`` becomes ``pending`` before any report work)
* current step pending -> dispatch (``attempts`` + 1, deterministic
  idempotency key); or, if attempts are already exhausted, fail the step
* current step running -> optional ``verifier(state_dict, step_dict)``:
  ``None`` means "not ready" (no transition), a verdict is applied as this
  call's single transition, an exception / invalid verdict is an anomaly;
  without a verifier return ``awaiting_verification``.  With
  ``redispatch_after_s`` a stale running dispatch is re-sent at-least-once
  with the *same* attempt and the *same* key.

Direct verdict API (no inspect): ``apply_verdict`` / ``replan`` /
``record_anomaly`` / ``skip_step`` / ``request_stop`` / ``set_plan``.
Verdict objects from ``qsight.core.step_verifier`` are duck-typed: any object
or mapping exposing ``verdict`` (and optionally ``feedback`` / ``reason`` /
``evidence`` / ``new_steps``) works without importing that module.

Four-branch verdict semantics
-----------------------------
``pass``    step -> success; consecutive_failures / consecutive_replans /
            consecutive_anomalies reset to 0; all done -> completed.
``retry``   step -> pending (unless attempts are exhausted -> failed);
            consecutive_failures + 1; consecutive_anomalies = 0; feedback is
            preserved (an empty retry feedback keeps ``last_feedback``).
``replan``  current step -> success; replan counters + 1 and append-only new
            steps are appended (existing steps are never rewritten; echoed
            ids/titles are backfilled and not re-run); a replan-pass does NOT
            reset consecutive_replans (only a normal pass does), so replan
            loops cannot bypass the budget.  Over the replan / max_steps
            budget -> terminal failed.
``failed``  step -> failed; task terminal failed (``step_failed``).

Anomalies (planner/verifier errors, malformed verdicts) never consume step
attempts and never mark a step failed: only ``consecutive_anomalies`` /
``total_anomalies`` (plus ``last_feedback`` / ``last_anomaly``) change.  A
clean verdict resets ``consecutive_anomalies``.

Counters
--------
Consecutive: ``consecutive_failures``, ``consecutive_replans``,
``consecutive_anomalies``.  Cumulative: ``total_attempts``, ``replans`` /
``total_replans``, ``total_anomalies``, ``total_steps``.  ``attempts`` is the
per-step map; attempts increment on dispatch, never on verification.

Budgets / unlimited
-------------------
``budget`` is explicit and persisted: ``mode`` (``limited`` | ``unlimited``),
``max_steps``, ``max_step_attempts``, ``max_consecutive_replans``,
``max_consecutive_anomalies``, ``max_consecutive_failures`` (optional),
``task_timeout_s``.  ``deadline_at`` is computed at creation for limited mode.
``unlimited=True`` stores every numeric limit and ``deadline_at`` as ``None``
(even if defaults/a timeout were supplied) -- no hidden hard timeout.  Manual
``request_stop`` remains available in every mode and is honoured before any
other check in ``inspect``.  A failed verdict can still terminate the task in
unlimited mode; "unlimited" only means "no time/count budget".

Dispatch idempotency
--------------------
``dispatch_key(task_id, step_id, attempt, intent_hash)`` is deterministic:
``task:<tid>:step:<sid>:attempt:<n>:intent:<hash>``.  Every dispatch writes
``step.dispatch`` + ``state.active_dispatch`` with that key, the attempt and
the intent hash.  Re-dispatching a stale running step keeps the same attempt
and key (at-least-once delivery; the dispatcher should dedupe on the key).

Single-flight
-------------
``inspect`` takes an in-process per-task ``asyncio.Lock``, then claims a
persisted ``in_flight`` lease ``{token, owner, acquired_at, expires_at}``;
an active foreign lease makes the call return ``action="in_flight"`` without
any state change.  After claiming it yields briefly and re-reads the state to
confirm its token won (best-effort cross-process fencing); a dead process's
lease expires and is taken over.  Lease writes never bump ``revision`` or add
history entries.  The lease is released in ``finally``; a terminal transition
clears it as part of the transition.

Public API (module level unless noted)
--------------------------------------
``TaskStateStore(store)``: ``create_task``, ``get``, ``put``, ``inspect``,
``apply_verdict``, ``replan``, ``record_anomaly``, ``set_plan``, ``skip_step``,
``request_stop``, ``record_report`` / ``mark_report_*``, ``delete``, ``snapshot``.
``inspect_task(store, task_id, now=None, *, planner=None, verifier=None, ...)``
``create_task_state`` / ``load_task_state`` / ``apply_verdict`` / ``replan_task``
``record_task_anomaly`` / ``request_task_stop`` / ``record_task_report``
``derive_state`` / ``build_dispatch_context`` / ``append_only_replan``
``normalize_plan`` / ``normalize_budget`` / ``dispatch_key`` / ``intent_hash``
``state_key(task_id)`` / ``TaskState`` / ``TaskBudget`` / ``InspectResult``

Integration with QA/arena/runner lives outside this module (see the separate
integration helper module / report snippets); callers only trigger
``inspect_task`` and apply the returned ``dispatch_key`` / verdicts.

All writes take a per-task lock, so mixing ``inspect`` with direct
``apply_verdict`` / ``request_stop`` calls in one process is safe.  Reads of a
missing state return ``None``; a structurally corrupt blob raises
``TaskStateError`` (``inspect`` reports ``action="error"``) instead of being
silently overwritten.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import inspect as _inspect
import json
import math
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from qsight.core import state_keys as _sk

__all__ = [
    "SCHEMA_VERSION",
    "STEP_STATUSES",
    "ACTIONABLE_STEP_STATUSES",
    "TERMINAL_STATUSES",
    "VERDICTS",
    "MODE_LIMITED",
    "MODE_UNLIMITED",
    "BUDGET_FIELDS",
    "DEFAULT_LIMITED_BUDGET",
    "MAX_FEEDBACK_CHARS",
    "REPORT_STATUSES",
    "TASK_TERMINAL_REASONS",
    "TaskStateError",
    "PlanValidationError",
    "StepStateError",
    "TaskBudget",
    "TaskState",
    "InspectResult",
    "append_only_replan",
    "append_replan_steps",
    "build_dispatch_context",
    "compute_deadline",
    "default_step_intent_hash",
    "derive_state",
    "dispatch_key",
    "intent_hash",
    "normalize_budget",
    "normalize_acceptance",
    "normalize_plan",
    "state_key",
    "TaskStateStore",
    "inspect_task",
    "create_task_state",
    "load_task_state",
    "apply_verdict",
    "replan_task",
    "record_task_anomaly",
    "request_task_stop",
    "record_task_report",
]

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
SCHEMA_VERSION = 1

#: Strict plan step statuses (docs/358 3.2).
STEP_STATUSES = ("pending", "running", "success", "failed", "skipped")
#: ``skipped`` is terminal-neutral, so it is deliberately NOT actionable.
ACTIONABLE_STEP_STATUSES = ("pending", "running", "failed")

#: Lifecycle statuses of the task itself.
TASK_STATUSES = ("running", "completed", "failed", "stopped", "timeout")
TERMINAL_STATUSES = ("completed", "failed", "stopped", "timeout")
TERMINAL_STATUS_ALIASES = {
    "done": "completed",
    "success": "completed",
    "active": "running",
    "in_progress": "running",
    "queued": "running",
    "pending": "running",
    "timed_out": "timeout",
}

#: Independent-verifier four branches.
VERDICTS = ("pass", "retry", "replan", "failed")
REPORT_STATUSES = ("pending", "ready", "failed")

#: Terminal reasons written by this module.  ``timeout`` / ``manual_stop`` /
#: ``all_steps_success`` are the only non-failure endings.
TASK_TERMINAL_REASONS = (
    "all_steps_success",
    "manual_stop",
    "task_timeout",
    "step_failed",
    "step_attempts_exhausted",
    "consecutive_failures_exhausted",
    "consecutive_replans_exhausted",
    "consecutive_anomalies_exhausted",
    "max_steps_exceeded",
)

MODE_LIMITED = "limited"
MODE_UNLIMITED = "unlimited"

BUDGET_FIELDS = (
    "max_steps",
    "max_step_attempts",
    "max_consecutive_replans",
    "max_consecutive_anomalies",
    "max_consecutive_failures",
    "task_timeout_s",
)

#: Defaults for limited mode.  They are never implicit: the effective values
#: are stored in ``state.budget`` and the timeout also as ``state.deadline_at``.
#: Callers should pass an explicit ``budget=`` (e.g. from Settings) or
#: ``unlimited=True``.  ``max_consecutive_failures`` is optional and defaults
#: to off; per-step retries are bounded by ``max_step_attempts``.
DEFAULT_LIMITED_BUDGET: dict[str, Any] = {
    "max_steps": 20,
    "max_step_attempts": 3,
    "max_consecutive_replans": 5,
    "max_consecutive_anomalies": 5,
    "max_consecutive_failures": None,
    "task_timeout_s": 1800.0,
}

MAX_FEEDBACK_CHARS = 8000
_HISTORY_FEEDBACK_CHARS = 800
_REASON_CHARS = 500

_ACTION_IN_FLIGHT = "in_flight"
_ACTION_MISSING = "missing"
_ACTION_ERROR = "error"
_ACTION_TERMINAL = "terminal"
_ACTION_AWAITING = "awaiting_verification"
_ACTION_NEEDS_PLAN = "needs_plan"

_UNSET = object()
_STATE_FIELDS = frozenset(
    {
        "schema_version",
        "task_id",
        "goal",
        "acceptance",
        "plan",
        "attempts",
        "replans",
        "total_replans",
        "consecutive_replans",
        "consecutive_failures",
        "consecutive_anomalies",
        "total_anomalies",
        "total_attempts",
        "total_steps",
        "last_feedback",
        "last_anomaly",
        "last_anomaly_at",
        "budget",
        "budgets",
        "deadline_at",
        "deadline",
        "mode",
        "unlimited",
        "status",
        "terminal_reason",
        "stop_requested",
        "stop_reason",
        "plan_version",
        "revision",
        "created_at",
        "started_at",
        "updated_at",
        "finished_at",
        "in_flight",
        "active_dispatch",
        "report",
        "history",
        "meta",
        "metadata",
    }
)
_STEP_FIELDS = frozenset(
    {
        "id",
        "title",
        "status",
        "attempts",
        "dispatch",
        "verdict",
        "feedback",
        "evidence",
        "started_at",
        "finished_at",
        "idempotency_key",
        "created_at",
        "intent_hash",
    }
)

#: In-process single-flight locks, keyed by (event loop, store, task).
_LOCKS: dict[tuple[int, int, str], asyncio.Lock] = {}


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class TaskStateError(ValueError):
    """Invalid long-horizon task state / input."""


class PlanValidationError(TaskStateError):
    """A plan / replan payload did not pass strict validation."""


class StepStateError(TaskStateError):
    """A verdict or operation is not valid for the step's current status."""


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def state_key(task_id: str) -> str:
    """Settings key holding the canonical state: ``task.longhorizon_state.<id>``."""
    return _sk.task_key("longhorizon_state", task_id)


def _require_task_id(task_id: Any) -> str:
    tid = str(task_id or "").strip()
    if not tid:
        raise TaskStateError("task_id is required")
    return tid


def _timestamp(value: Any = None, *, name: str = "now") -> float:
    if value is None:
        value = time.time()
    if isinstance(value, bool):
        raise TaskStateError(f"{name} must be a number")
    try:
        out = float(value)
    except (TypeError, ValueError) as exc:
        raise TaskStateError(f"{name} must be a number, got {value!r}") from exc
    if not math.isfinite(out):
        raise TaskStateError(f"{name} must be finite")
    return out


def _opt_float(value: Any, default: float | None = None) -> float | None:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise TaskStateError(f"expected a number, got {value!r}")
    try:
        out = float(value)
    except (TypeError, ValueError) as exc:
        raise TaskStateError(f"expected a number, got {value!r}") from exc
    if not math.isfinite(out):
        raise TaskStateError(f"expected a finite number, got {value!r}")
    return out


def _int_field(value: Any, *, name: str, default: int = 0, minimum: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise TaskStateError(f"{name} must be an integer")
    try:
        out = int(value)
    except (TypeError, ValueError) as exc:
        raise TaskStateError(f"{name} must be an integer, got {value!r}") from exc
    if out != value and not (isinstance(value, str) and value.strip() == str(out)):
        raise TaskStateError(f"{name} must be an integer, got {value!r}")
    if out < minimum:
        raise TaskStateError(f"{name} must be >= {minimum}, got {out}")
    return out


def _jsonable(value: Any) -> Any:
    """Deep-copy through JSON so evidence/meta can always be persisted."""
    if value is None:
        return None
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001 - last-resort string fallback
        return str(value)


def _clean_feedback(value: Any, *, limit: int = MAX_FEEDBACK_CHARS) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (Mapping, list, tuple)):
        try:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        except Exception:  # noqa: BLE001
            text = str(value)
    else:
        text = str(value)
    text = text.strip()
    if len(text) > limit:
        text = text[: max(0, limit - 20)] + "…[truncated]"
    return text


def _short(value: Any, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _title_key(title: str) -> str:
    return " ".join(str(title or "").split()).casefold()


def _extract_title(raw: Mapping[str, Any]) -> str:
    for key in ("title", "name", "summary"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    raise PlanValidationError("step title must be a non-empty string")


def _next_step_number(used: Iterable[str]) -> int:
    ids = {str(x) for x in used}
    n = 1
    while f"s{n}" in ids:
        n += 1
    return n


def intent_hash(value: Any) -> str:
    """Stable short hash of an intent/step payload (used in dispatch keys)."""
    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def default_step_intent_hash(step_id: str, title: str) -> str:
    return intent_hash(f"{step_id}|{title}")


def dispatch_key(task_id: str, step_id: str, attempt: int, intent_hash_value: str = "") -> str:
    """Deterministic at-least-once dispatch key: task + step + attempt + intent.

    ``intent_hash_value`` should be the step's ``intent_hash`` (a short stable
    hash of the delegated intent).  Same arguments always yield the same key;
    a different attempt yields a different key.
    """
    tid = _require_task_id(task_id)
    sid = str(step_id or "").strip()
    if not sid:
        raise TaskStateError("step_id is required for dispatch_key")
    try:
        att = int(attempt)
    except (TypeError, ValueError) as exc:
        raise TaskStateError(f"attempt must be an integer, got {attempt!r}") from exc
    if att < 1:
        raise TaskStateError("attempt must be >= 1")
    ih = str(intent_hash_value or "").strip()
    return f"task:{tid}:step:{sid}:attempt:{att}:intent:{ih}"


def _coerce_intent_hash(raw: Any, step_id: str, title: str) -> str:
    if raw is not None and not isinstance(raw, str):
        return intent_hash(raw)
    text = str(raw or "").strip()
    if text:
        return text[:128]
    return default_step_intent_hash(step_id, title)


def _task_lock(store: Any, task_id: str) -> asyncio.Lock:
    try:
        loop_id = id(asyncio.get_running_loop())
    except RuntimeError:
        loop_id = 0
    key = (loop_id, id(store), str(task_id))
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


# --------------------------------------------------------------------------- #
# Budget
# --------------------------------------------------------------------------- #
def _coerce_budget_value(name: str, value: Any) -> Any:
    if value is None:
        return None
    if name == "task_timeout_s":
        out = _opt_float(value)
        if out is None:
            return None
        if out < 0:
            raise TaskStateError("task_timeout_s must be >= 0")
        return out
    out = _int_field(value, name=name, default=0)
    return out


@dataclass
class TaskBudget:
    """Typed view of the persisted budget (docs/358 3.4)."""

    mode: str = MODE_LIMITED
    max_steps: int | None = DEFAULT_LIMITED_BUDGET["max_steps"]
    max_step_attempts: int | None = DEFAULT_LIMITED_BUDGET["max_step_attempts"]
    max_consecutive_replans: int | None = DEFAULT_LIMITED_BUDGET["max_consecutive_replans"]
    max_consecutive_anomalies: int | None = DEFAULT_LIMITED_BUDGET["max_consecutive_anomalies"]
    max_consecutive_failures: int | None = DEFAULT_LIMITED_BUDGET["max_consecutive_failures"]
    task_timeout_s: float | None = DEFAULT_LIMITED_BUDGET["task_timeout_s"]

    @classmethod
    def unlimited(cls) -> "TaskBudget":
        """Explicit unlimited mode: every numeric limit and the deadline are None."""
        return cls(**{**{name: None for name in BUDGET_FIELDS}, "mode": MODE_UNLIMITED})

    @classmethod
    def limited(cls, **overrides: Any) -> "TaskBudget":
        data = {**DEFAULT_LIMITED_BUDGET, **overrides, "mode": MODE_LIMITED}
        return cls(**{name: data.get(name) for name in BUDGET_FIELDS} | {"mode": MODE_LIMITED})

    def to_dict(self) -> dict[str, Any]:
        data = {"mode": self.mode, **{name: getattr(self, name) for name in BUDGET_FIELDS}}
        return _load_budget(data, unlimited=self.mode == MODE_UNLIMITED)

    @classmethod
    def from_dict(cls, raw: Any) -> "TaskBudget":
        return cls(**normalize_budget(raw))


def _load_budget(raw: Any, *, unlimited: bool = False) -> dict[str, Any]:
    if isinstance(raw, TaskBudget):
        raw = raw.to_dict()
    if not isinstance(raw, Mapping):
        raw = {}
    is_unlimited = unlimited or str(raw.get("mode") or "").lower() == MODE_UNLIMITED
    mode = MODE_UNLIMITED if is_unlimited else MODE_LIMITED
    if mode == MODE_UNLIMITED:
        return {"mode": MODE_UNLIMITED, **{name: None for name in BUDGET_FIELDS}}
    out: dict[str, Any] = {"mode": MODE_LIMITED}
    for name in BUDGET_FIELDS:
        out[name] = _coerce_budget_value(name, raw.get(name))
    return out


def normalize_budget(
    budget: Any = None,
    *,
    unlimited: bool = False,
    task_timeout_s: Any = _UNSET,
) -> dict[str, Any]:
    """Merge explicit overrides onto the limited preset, or build unlimited.

    ``unlimited=True`` (or ``budget={"mode": "unlimited"}``) wins over every
    numeric value: all limits and the deadline become ``None``.
    """
    raw: dict[str, Any] = {}
    if isinstance(budget, TaskBudget):
        raw = budget.to_dict()
    elif isinstance(budget, Mapping):
        raw = dict(budget)
    elif budget is not None:
        raise TaskStateError("budget must be a mapping or TaskBudget")
    if unlimited or raw.get("unlimited") is True or str(raw.get("mode") or "").lower() == MODE_UNLIMITED:
        return _load_budget({}, unlimited=True)
    merged = dict(DEFAULT_LIMITED_BUDGET)
    for name in BUDGET_FIELDS:
        if name in raw:
            merged[name] = raw[name]
    if task_timeout_s is not _UNSET:
        merged["task_timeout_s"] = task_timeout_s
    loaded = _load_budget(merged)
    loaded["mode"] = MODE_LIMITED
    return loaded


def compute_deadline(budget: Mapping[str, Any], started_at: float) -> float | None:
    """Epoch deadline for limited mode; always ``None`` for unlimited / no timeout."""
    if not isinstance(budget, Mapping):
        return None
    if str(budget.get("mode") or "").lower() == MODE_UNLIMITED:
        return None
    timeout = budget.get("task_timeout_s")
    if timeout is None:
        return None
    timeout_f = float(timeout)
    if not math.isfinite(timeout_f) or timeout_f < 0:
        raise TaskStateError("task_timeout_s must be a finite number >= 0")
    return float(started_at) + timeout_f


# --------------------------------------------------------------------------- #
# Plan / step normalisation
# --------------------------------------------------------------------------- #
def _new_step(
    step_id: str,
    title: str,
    ts: float,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    extra_dict = dict(extra or {})
    raw_intent_hash = extra_dict.pop("intent_hash", None)
    step: dict[str, Any] = {
        "id": step_id,
        "title": title,
        "status": "pending",
        "attempts": 0,
        "dispatch": None,
        "verdict": "",
        "feedback": "",
        "evidence": None,
        "started_at": None,
        "finished_at": None,
        "idempotency_key": "",
        "created_at": ts,
        "intent_hash": _coerce_intent_hash(raw_intent_hash, step_id, title),
    }
    for key, value in extra_dict.items():
        if key in _STEP_FIELDS:
            continue
        step[key] = _jsonable(value)
    return step


def _load_step(raw: Any, index: int, *, now: float | None = None) -> dict[str, Any]:
    if isinstance(raw, str):
        raw = {"title": raw}
    if not isinstance(raw, Mapping):
        raise TaskStateError(f"plan[{index}] must be an object")
    step = copy.deepcopy(dict(raw))
    sid = str(step.get("id")).strip() if step.get("id") is not None else ""
    if not sid:
        sid = f"s{index + 1}"
    step["id"] = sid
    try:
        title = _extract_title(step)
    except PlanValidationError as exc:
        raise TaskStateError(f"plan[{index}]: {exc}") from exc
    step["title"] = title
    status = str(step.get("status") or "pending").strip().lower()
    if status not in STEP_STATUSES:
        allowed = ", ".join(STEP_STATUSES)
        raise TaskStateError(f"plan[{index}].status invalid: {status!r} (allowed: {allowed})")
    step["status"] = status
    step["attempts"] = _int_field(step.get("attempts", 0), name=f"plan[{index}].attempts", default=0)
    step.setdefault("dispatch", None)
    step.setdefault("verdict", "")
    step.setdefault("feedback", "")
    step.setdefault("evidence", None)
    step.setdefault("started_at", None)
    step.setdefault("finished_at", None)
    step.setdefault("idempotency_key", "")
    if step.get("created_at") is None:
        step["created_at"] = now if now is not None else 0.0
    step["intent_hash"] = _coerce_intent_hash(step.get("intent_hash"), sid, title)
    return step


def _coerce_plan_payload(raw: Any) -> list[Any]:
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise PlanValidationError("plan payload is empty")
        try:
            raw = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            raise PlanValidationError(f"plan is not valid JSON: {exc}") from exc
    if isinstance(raw, Mapping):
        if "steps" in raw:
            return _coerce_plan_payload(raw["steps"])
        elif "plan" in raw:
            return _coerce_plan_payload(raw["plan"])
        else:
            raise PlanValidationError("plan object must contain 'steps' (or be a list)")
    if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, (list, tuple)):
        raise PlanValidationError("plan must be a JSON list of step objects")
    return list(raw)


def normalize_plan(raw: Any, *, now: Any = None, existing_ids: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Strictly validate a fresh plan and return canonical pending steps.

    Rejects non-JSON, empty plans, non-object / empty-title steps, unknown or
    non-pending statuses, duplicate explicit ids, ids colliding with
    ``existing_ids`` and duplicate titles.  Malformed plans never enter state.
    """
    ts = _timestamp(now)
    items = _coerce_plan_payload(raw)
    if not items:
        raise PlanValidationError("plan must contain at least one step")
    existing = {str(x) for x in existing_ids}
    reserved: set[str] = set(existing)
    seen_explicit: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            continue
        rid_raw = item.get("id")
        rid = str(rid_raw).strip() if rid_raw is not None else ""
        if not rid:
            continue
        if rid in existing:
            raise PlanValidationError(f"plan[{index}] reuses existing step id {rid!r} (append-only replan)")
        if rid in seen_explicit:
            raise PlanValidationError(f"duplicate step id in plan: {rid!r}")
        seen_explicit.add(rid)
        reserved.add(rid)
    next_n = _next_step_number(reserved)
    out: list[dict[str, Any]] = []
    titles: set[str] = set()
    for index, item in enumerate(items):
        if isinstance(item, str):
            payload: dict[str, Any] = {"title": item}
        elif isinstance(item, Mapping):
            payload = copy.deepcopy(dict(item))
        else:
            raise PlanValidationError(f"plan[{index}] must be an object or string")
        title = _extract_title(payload)
        raw_status = payload.get("status")
        if raw_status is not None and str(raw_status).strip().lower() not in ("", "pending"):
            raise PlanValidationError(f"plan[{index}] new step must be pending, got {raw_status!r}")
        tkey = _title_key(title)
        if tkey in titles:
            raise PlanValidationError(f"duplicate step title in plan: {title!r}")
        titles.add(tkey)
        sid_raw = payload.pop("id", None)
        sid = str(sid_raw).strip() if sid_raw is not None else ""
        if not sid:
            while f"s{next_n}" in reserved:
                next_n += 1
            sid = f"s{next_n}"
            reserved.add(sid)
            next_n += 1
        out.append(_new_step(sid, title, ts, payload))
    return out


def append_only_replan(
    plan: Sequence[Mapping[str, Any]],
    new_steps: Any,
    *,
    now: Any = None,
    existing_ids: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Return ``plan + genuinely new pending steps`` (existing steps untouched).

    * Existing steps are copied verbatim (canonicalised but never rewritten).
    * A new item whose id or normalised title matches an existing step is a
      backfill/echo: it is skipped, never re-run.  ``s1`` passed stays passed.
    * An explicit id that collides with an existing step of a *different*
      title raises ``PlanValidationError`` (append-only, no overwrite).
    * Duplicate id/title among genuinely new steps raises.
    * Ids never collide: auto ids are allocated avoiding existing and explicit
      new ids (``existing_ids`` reserves extra ids from outside ``plan``).
    """
    ts = _timestamp(now)
    if plan is None:
        plan = []
    if not isinstance(plan, (list, tuple)):
        raise PlanValidationError("plan must be a list")
    existing = [_load_step(item, index, now=ts) for index, item in enumerate(plan)]
    by_id: dict[str, dict[str, Any]] = {}
    existing_titles: set[str] = set()
    for step in existing:
        if step["id"] in by_id:
            raise PlanValidationError(f"duplicate step id in existing plan: {step['id']!r}")
        by_id[step["id"]] = step
        existing_titles.add(_title_key(step["title"]))
    items = _coerce_plan_payload(new_steps)
    if not items:
        raise PlanValidationError("replan requires at least one new step")
    reserved: set[str] = set(by_id) | {str(x) for x in existing_ids}
    explicit_new_ids: set[str] = set()
    for index, item in enumerate(items):
        if isinstance(item, Mapping):
            rid_raw = item.get("id")
            rid = str(rid_raw).strip() if rid_raw is not None else ""
            if rid:
                if rid in explicit_new_ids:
                    raise PlanValidationError(f"duplicate step id in replan: {rid!r}")
                explicit_new_ids.add(rid)
                reserved.add(rid)
    next_n = _next_step_number(reserved)
    out = copy.deepcopy(existing)
    new_titles: set[str] = set()
    seen_new_ids: set[str] = set()
    for index, item in enumerate(items):
        if isinstance(item, str):
            payload: dict[str, Any] = {"title": item}
        elif isinstance(item, Mapping):
            payload = copy.deepcopy(dict(item))
        else:
            raise PlanValidationError(f"replan[{index}] must be an object or string")
        title = _extract_title(payload)
        raw_status = payload.get("status")
        if raw_status is not None and str(raw_status).strip().lower() not in ("", "pending"):
            raise PlanValidationError(f"replan[{index}] new step must be pending, got {raw_status!r}")
        tkey = _title_key(title)
        sid_raw = payload.pop("id", None)
        sid = str(sid_raw).strip() if sid_raw is not None else ""
        if sid and sid in by_id:
            if _title_key(by_id[sid]["title"]) == tkey:
                # Echo of an existing step (passed or still planned): backfill, skip.
                continue
            raise PlanValidationError(f"cannot overwrite existing step id {sid!r} (append-only replan)")
        if tkey in existing_titles:
            # Same title already in the plan/passed: progress is backfilled, not redone.
            continue
        if tkey in new_titles:
            raise PlanValidationError(f"duplicate step title in replan: {title!r}")
        if not sid:
            while f"s{next_n}" in reserved:
                next_n += 1
            sid = f"s{next_n}"
            reserved.add(sid)
            next_n += 1
        else:
            if sid in seen_new_ids:
                raise PlanValidationError(f"duplicate step id in replan: {sid!r}")
            seen_new_ids.add(sid)
        step = _new_step(sid, title, ts, payload)
        out.append(step)
        by_id[step["id"]] = step
        new_titles.add(tkey)
    return out


# Backwards/forwards friendly alias (step_verifier uses append_replan_steps).
append_replan_steps = append_only_replan


# --------------------------------------------------------------------------- #
# State dataclass
# --------------------------------------------------------------------------- #
def _normalize_acceptance(value: Any, *, strict: bool = True) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if not isinstance(value, (list, tuple)):
        if strict:
            raise TaskStateError("acceptance must be a list of non-empty strings")
        return []
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            if strict:
                raise TaskStateError("acceptance entries must be non-empty strings")
            continue
        out.append(item.strip())
    return out


def normalize_acceptance(value: Any, *, strict: bool = True) -> list[str]:
    """Normalise acceptance criteria to a list of non-empty strings."""
    return _normalize_acceptance(value, strict=strict)


def _normalize_loaded_status(raw: Any) -> str:
    status = str(raw or "running").strip().lower()
    status = TERMINAL_STATUS_ALIASES.get(status, status)
    if status not in TASK_STATUSES:
        raise TaskStateError(f"status invalid: {status!r} (allowed: {', '.join(TASK_STATUSES)})")
    return status


def _infer_terminal_reason(status: str) -> str:
    return {
        "completed": "all_steps_success",
        "failed": "step_failed",
        "stopped": "manual_stop",
        "timeout": "task_timeout",
    }.get(status, "")


@dataclass
class TaskState:
    """Canonical externalised task state (persisted as one settings JSON blob)."""

    task_id: str
    goal: str = ""
    acceptance: list[str] = field(default_factory=list)
    plan: list[dict[str, Any]] = field(default_factory=list)
    attempts: dict[str, int] = field(default_factory=dict)
    replans: int = 0
    total_replans: int = 0
    consecutive_replans: int = 0
    consecutive_failures: int = 0
    consecutive_anomalies: int = 0
    total_anomalies: int = 0
    total_attempts: int = 0
    last_feedback: str = ""
    last_anomaly: str = ""
    last_anomaly_at: float | None = None
    budget: dict[str, Any] = field(default_factory=lambda: _load_budget({}))
    deadline_at: float | None = None
    status: str = "running"
    terminal_reason: str = ""
    stop_requested: bool = False
    stop_reason: str = ""
    plan_version: int = 0
    revision: int = 0
    created_at: float = 0.0
    started_at: float = 0.0
    updated_at: float = 0.0
    finished_at: float | None = None
    in_flight: dict[str, Any] | None = None
    active_dispatch: dict[str, Any] | None = None
    report: dict[str, Any] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    # -- derived views ----------------------------------------------------- #
    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @property
    def unlimited(self) -> bool:
        return str((self.budget or {}).get("mode") or "").lower() == MODE_UNLIMITED

    @property
    def first_non_success_step(self) -> dict[str, Any] | None:
        """Literal ``first(plan where status != success)`` (may be skipped)."""
        for step in self.plan:
            if step.get("status") != "success":
                return step
        return None

    @property
    def current_step(self) -> dict[str, Any] | None:
        """First actionable non-success step; ``skipped`` is terminal-neutral."""
        for step in self.plan:
            if step.get("status") not in ("success", "skipped"):
                return step
        return None

    @property
    def current_step_id(self) -> str:
        step = self.current_step
        return str(step.get("id") or "") if step is not None else ""

    @property
    def success_count(self) -> int:
        return sum(1 for step in self.plan if step.get("status") == "success")

    @property
    def progress(self) -> float:
        total = len(self.plan)
        return (self.success_count / total) if total else 0.0

    @property
    def report_pending(self) -> bool:
        return str((self.report or {}).get("status") or "") in ("pending", "failed")

    def copy(self) -> "TaskState":
        return copy.deepcopy(self)

    def derived(self) -> dict[str, Any]:
        """Read-only snapshot of everything callers should not recompute."""
        cur = self.current_step
        first = self.first_non_success_step
        return {
            "task_id": self.task_id,
            "status": self.status,
            "terminal": self.is_terminal,
            "terminal_reason": self.terminal_reason,
            "current_step": copy.deepcopy(cur) if cur is not None else None,
            "current_step_id": str(cur.get("id") or "") if cur is not None else "",
            "first_non_success_id": str(first.get("id") or "") if first is not None else "",
            "progress": self.progress,
            "success_count": self.success_count,
            "total_steps": len(self.plan),
            "skipped_count": sum(1 for s in self.plan if s.get("status") == "skipped"),
            "pending_steps": sum(1 for s in self.plan if s.get("status") == "pending"),
            "attempts": dict(self.attempts),
            "total_attempts": self.total_attempts,
            "replans": self.replans,
            "total_replans": self.total_replans,
            "consecutive_replans": self.consecutive_replans,
            "consecutive_failures": self.consecutive_failures,
            "consecutive_anomalies": self.consecutive_anomalies,
            "total_anomalies": self.total_anomalies,
            "last_feedback": self.last_feedback,
            "last_anomaly": self.last_anomaly,
            "budget": copy.deepcopy(self.budget),
            "deadline_at": self.deadline_at,
            "unlimited": self.unlimited,
            "stop_requested": self.stop_requested,
            "stop_reason": self.stop_reason,
            "report": copy.deepcopy(self.report),
            "report_pending": self.report_pending,
            "plan_version": self.plan_version,
            "revision": self.revision,
            "active_dispatch": copy.deepcopy(self.active_dispatch),
            "in_flight": copy.deepcopy(self.in_flight),
        }

    # -- serialisation ------------------------------------------------------ #
    def to_dict(self) -> dict[str, Any]:
        out = copy.deepcopy(self.extra)
        out.update(
            {
                "schema_version": self.schema_version,
                "task_id": self.task_id,
                "goal": self.goal,
                "acceptance": copy.deepcopy(self.acceptance),
                "plan": copy.deepcopy(self.plan),
                "attempts": dict(self.attempts),
                "replans": int(self.replans),
                "total_replans": int(self.total_replans),
                "consecutive_replans": int(self.consecutive_replans),
                "consecutive_failures": int(self.consecutive_failures),
                "consecutive_anomalies": int(self.consecutive_anomalies),
                "total_anomalies": int(self.total_anomalies),
                "total_attempts": int(self.total_attempts),
                "total_steps": len(self.plan),
                "last_feedback": self.last_feedback,
                "last_anomaly": self.last_anomaly,
                "last_anomaly_at": self.last_anomaly_at,
                "budget": copy.deepcopy(self.budget),
                "deadline_at": self.deadline_at,
                "unlimited": self.unlimited,
                "status": self.status,
                "terminal_reason": self.terminal_reason,
                "stop_requested": bool(self.stop_requested),
                "stop_reason": self.stop_reason,
                "plan_version": int(self.plan_version),
                "revision": int(self.revision),
                "created_at": self.created_at,
                "started_at": self.started_at,
                "updated_at": self.updated_at,
                "finished_at": self.finished_at,
                "in_flight": copy.deepcopy(self.in_flight),
                "active_dispatch": copy.deepcopy(self.active_dispatch),
                "report": copy.deepcopy(self.report),
                "history": copy.deepcopy(self.history),
                "meta": copy.deepcopy(self.meta),
            }
        )
        return out

    @classmethod
    def from_dict(cls, data: Any) -> "TaskState":
        """Tolerant loader: fills missing fields, rejects structurally bad ones."""
        if isinstance(data, TaskState):
            return copy.deepcopy(data)
        if not isinstance(data, Mapping):
            raise TaskStateError("task state must be a mapping")
        raw = dict(data)
        task_id = _require_task_id(raw.get("task_id"))
        created_at = _opt_float(raw.get("created_at"), 0.0) or 0.0
        started_at = _opt_float(raw.get("started_at"), created_at)
        if started_at is None:
            started_at = created_at
        updated_at = _opt_float(raw.get("updated_at"), created_at)
        if updated_at is None:
            updated_at = created_at
        finished_at = _opt_float(raw.get("finished_at"), None)
        goal = str(raw.get("goal") or "")
        acceptance = _normalize_acceptance(raw.get("acceptance"), strict=False)
        raw_plan = raw.get("plan")
        if raw_plan is None:
            raw_plan = []
        if not isinstance(raw_plan, (list, tuple)):
            raise TaskStateError("plan must be a list")
        plan = [_load_step(item, index, now=created_at) for index, item in enumerate(raw_plan)]
        seen_ids: set[str] = set()
        for step in plan:
            if step["id"] in seen_ids:
                raise TaskStateError(f"duplicate step id in plan: {step['id']!r}")
            seen_ids.add(step["id"])
        raw_attempts = raw.get("attempts")
        attempts_in: dict[str, int] = {}
        if raw_attempts is not None:
            if not isinstance(raw_attempts, Mapping):
                raise TaskStateError("attempts must be a mapping")
            for key, value in raw_attempts.items():
                attempts_in[str(key)] = _int_field(value, name=f"attempts[{key}]", default=0)
        attempts: dict[str, int] = {}
        for step in plan:
            sid = step["id"]
            if sid in attempts_in:
                step["attempts"] = attempts_in[sid]
            if int(step["attempts"]) > 0:
                # The per-step map only carries steps that were actually dispatched.
                attempts[sid] = int(step["attempts"])
        replans = max(
            _int_field(raw.get("replans"), name="replans", default=0),
            _int_field(raw.get("total_replans"), name="total_replans", default=0),
        )
        unlimited_flag = bool(raw.get("unlimited")) or str(raw.get("mode") or "").lower() == MODE_UNLIMITED
        raw_budget = raw.get("budget")
        if raw_budget is None:
            raw_budget = raw.get("budgets")
        budget = _load_budget(raw_budget or {}, unlimited=unlimited_flag)
        if unlimited_flag:
            budget = _load_budget({}, unlimited=True)
        if "deadline_at" in raw or "deadline" in raw:
            deadline_at = _opt_float(raw.get("deadline_at", raw.get("deadline")), None)
        else:
            deadline_at = compute_deadline(budget, started_at) if started_at > 0 else None
        if budget["mode"] == MODE_UNLIMITED:
            deadline_at = None
        status = _normalize_loaded_status(raw.get("status"))
        terminal_reason = str(raw.get("terminal_reason") or "")
        if status in TERMINAL_STATUSES and not terminal_reason:
            terminal_reason = _infer_terminal_reason(status)
        if status not in TERMINAL_STATUSES:
            terminal_reason = ""
        if status in TERMINAL_STATUSES and finished_at is None:
            finished_at = updated_at or started_at or created_at or None
        report_raw = raw.get("report")
        report: dict[str, Any] = _jsonable(report_raw) if isinstance(report_raw, Mapping) else {}
        if report:
            report_status = str(report.get("status") or "")
            if report_status and report_status not in REPORT_STATUSES:
                raise TaskStateError(f"report.status invalid: {report_status!r}")
            report.setdefault("status", "")
            report.setdefault("report_id", "")
            report.setdefault("last_error", "")
            report.setdefault("link", "")
            report["attempts"] = _int_field(report.get("attempts", 0), name="report.attempts", default=0)
        in_flight_raw = raw.get("in_flight")
        in_flight = copy.deepcopy(dict(in_flight_raw)) if isinstance(in_flight_raw, Mapping) else None
        active_raw = raw.get("active_dispatch")
        active_dispatch = copy.deepcopy(dict(active_raw)) if isinstance(active_raw, Mapping) else None
        history_raw = raw.get("history")
        if history_raw is None:
            history_raw = []
        if not isinstance(history_raw, (list, tuple)):
            raise TaskStateError("history must be a list")
        history = [
            copy.deepcopy(dict(item)) if isinstance(item, Mapping) else {"value": item}
            for item in history_raw
        ]
        meta_raw = raw.get("meta", raw.get("metadata"))
        meta = _jsonable(meta_raw) if isinstance(meta_raw, Mapping) else {}
        extra = {key: _jsonable(value) for key, value in raw.items() if key not in _STATE_FIELDS}
        state = cls(
            task_id=task_id,
            goal=goal,
            acceptance=acceptance,
            plan=plan,
            attempts=attempts,
            replans=replans,
            total_replans=replans,
            consecutive_replans=_int_field(
                raw.get("consecutive_replans"), name="consecutive_replans", default=0
            ),
            consecutive_failures=_int_field(
                raw.get("consecutive_failures"), name="consecutive_failures", default=0
            ),
            consecutive_anomalies=_int_field(
                raw.get("consecutive_anomalies"), name="consecutive_anomalies", default=0
            ),
            total_anomalies=_int_field(raw.get("total_anomalies"), name="total_anomalies", default=0),
            total_attempts=_int_field(
                raw.get("total_attempts"), name="total_attempts", default=sum(attempts.values())
            ),
            last_feedback=_clean_feedback(raw.get("last_feedback")),
            last_anomaly=_clean_feedback(raw.get("last_anomaly")),
            last_anomaly_at=_opt_float(raw.get("last_anomaly_at"), None),
            budget=budget,
            deadline_at=deadline_at,
            status=status,
            terminal_reason=terminal_reason,
            stop_requested=bool(raw.get("stop_requested", False)),
            stop_reason=str(raw.get("stop_reason") or ""),
            plan_version=_int_field(raw.get("plan_version"), name="plan_version", default=0),
            revision=_int_field(raw.get("revision"), name="revision", default=0),
            created_at=created_at,
            started_at=started_at,
            updated_at=updated_at,
            finished_at=finished_at,
            in_flight=in_flight,
            active_dispatch=active_dispatch,
            report=report,
            history=history,
            meta=meta,
            extra=extra,
            schema_version=_int_field(
                raw.get("schema_version"), name="schema_version", default=SCHEMA_VERSION
            ),
        )
        return state


# --------------------------------------------------------------------------- #
# InspectResult
# --------------------------------------------------------------------------- #
@dataclass
class InspectResult:
    """Outcome of exactly one ``inspect_task`` call (at most one transition)."""

    task_id: str
    action: str
    changed: bool = False
    reason: str = ""
    step_id: str = ""
    dispatch_key: str = ""
    attempt: int = 0
    verdict: str = ""
    lease_owner: str = ""
    state: TaskState | None = None
    previous_status: str = ""
    revision: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.action not in (_ACTION_MISSING, _ACTION_ERROR, _ACTION_IN_FLIGHT)

    @property
    def terminal(self) -> bool:
        return bool(self.state is not None and self.state.is_terminal)

    @property
    def skipped(self) -> bool:
        """True when the call performed no transition."""
        return not self.changed

    @property
    def report_pending(self) -> bool:
        return bool(self.state is not None and self.state.report_pending)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "action": self.action,
            "changed": self.changed,
            "reason": self.reason,
            "step_id": self.step_id,
            "dispatch_key": self.dispatch_key,
            "attempt": self.attempt,
            "verdict": self.verdict,
            "lease_owner": self.lease_owner,
            "previous_status": self.previous_status,
            "revision": self.revision,
            "terminal": self.terminal,
            "report_pending": self.report_pending,
            "extra": copy.deepcopy(self.extra),
            "state": self.state.to_dict() if self.state is not None else None,
        }


# --------------------------------------------------------------------------- #
# Pure transition helpers (mutate the given state; callers may pass a copy)
# --------------------------------------------------------------------------- #
def _find_step(state: TaskState, step_id: str | None) -> dict[str, Any] | None:
    if step_id is None or str(step_id).strip() == "":
        return state.current_step
    sid = str(step_id).strip()
    for step in state.plan:
        if str(step.get("id") or "") == sid:
            return step
    return None


def _all_done(state: TaskState) -> bool:
    if not state.plan:
        return False
    return all(step.get("status") in ("success", "skipped") for step in state.plan)


def _record(
    state: TaskState,
    ts: float,
    action: str,
    *,
    step_id: str = "",
    attempt: int | None = None,
    verdict: str = "",
    reason: str = "",
    feedback: str = "",
    dispatch_key_value: str = "",
) -> None:
    """Append one history entry and bump ``revision`` (a logical transition)."""
    state.revision += 1
    state.updated_at = ts
    entry: dict[str, Any] = {
        "seq": state.revision,
        "at": ts,
        "action": str(action),
        "status": state.status,
    }
    if step_id:
        entry["step_id"] = step_id
    if attempt is not None:
        entry["attempt"] = int(attempt)
    if verdict:
        entry["verdict"] = verdict
    if dispatch_key_value:
        entry["dispatch_key"] = dispatch_key_value
    if reason:
        entry["reason"] = _short(reason, _REASON_CHARS)
    if feedback:
        entry["feedback"] = _short(feedback, _HISTORY_FEEDBACK_CHARS)
    if state.terminal_reason and state.is_terminal:
        entry["terminal_reason"] = state.terminal_reason
    state.history.append(entry)


def _clear_active_dispatch(state: TaskState, step_id: str) -> None:
    dispatch = state.active_dispatch
    if isinstance(dispatch, Mapping) and str(dispatch.get("step_id") or "") == str(step_id):
        state.active_dispatch = None


def _ensure_report_pending(state: TaskState, ts: float) -> None:
    report = state.report if isinstance(state.report, dict) else {}
    if str(report.get("status") or "") == "ready":
        return
    report["status"] = "pending"
    report.setdefault("report_id", "")
    report.setdefault("last_error", "")
    report.setdefault("link", "")
    report["attempts"] = _int_field(report.get("attempts", 0), name="report.attempts", default=0)
    report["updated_at"] = ts
    state.report = report


def _terminate(state: TaskState, status: str, reason: str, ts: float) -> None:
    """Write the terminal lifecycle fields (terminal first, report pending)."""
    if status not in TERMINAL_STATUSES:
        raise TaskStateError(f"not a terminal status: {status!r}")
    state.status = status
    state.terminal_reason = str(reason or _infer_terminal_reason(status))
    state.finished_at = ts
    state.active_dispatch = None
    state.in_flight = None
    _ensure_report_pending(state, ts)


def _complete_state(state: TaskState, ts: float) -> None:
    _terminate(state, "completed", "all_steps_success", ts)


def _static_budget_violation(state: TaskState) -> str:
    budget = state.budget or {}
    max_steps = budget.get("max_steps")
    if max_steps is not None and len(state.plan) > int(max_steps):
        return "max_steps_exceeded"
    max_replans = budget.get("max_consecutive_replans")
    if max_replans is not None and state.consecutive_replans > int(max_replans):
        return "consecutive_replans_exhausted"
    max_anomalies = budget.get("max_consecutive_anomalies")
    if max_anomalies is not None and state.consecutive_anomalies > int(max_anomalies):
        return "consecutive_anomalies_exhausted"
    max_failures = budget.get("max_consecutive_failures")
    if max_failures is not None and state.consecutive_failures > int(max_failures):
        return "consecutive_failures_exhausted"
    return ""


def _anomaly_state(
    state: TaskState,
    feedback: Any,
    ts: float,
    *,
    step_id: str = "",
    kind: str = "verification",
    action: str = "anomaly",
    reason: str = "",
) -> dict[str, Any]:
    """Record an acceptance/planning anomaly: never attempts, never step failure."""
    cleaned = _clean_feedback(feedback) or "anomaly"
    state.consecutive_anomalies += 1
    state.total_anomalies += 1
    state.last_anomaly = cleaned
    state.last_anomaly_at = ts
    state.last_feedback = cleaned
    max_anomalies = (state.budget or {}).get("max_consecutive_anomalies")
    if max_anomalies is not None and state.consecutive_anomalies > int(max_anomalies):
        _terminate(state, "failed", "consecutive_anomalies_exhausted", ts)
        _record(
            state,
            ts,
            "budget_exhausted",
            step_id=step_id,
            reason="consecutive_anomalies_exhausted",
            feedback=cleaned,
        )
        return {
            "action": "budget_exhausted",
            "reason": "consecutive_anomalies_exhausted",
            "feedback": cleaned,
            "step_id": step_id,
            "changed": True,
        }
    _record(state, ts, action, step_id=step_id, reason=reason or kind, feedback=cleaned)
    return {
        "action": action,
        "reason": reason or kind,
        "feedback": cleaned,
        "step_id": step_id,
        "changed": True,
    }


def _set_plan_state(state: TaskState, raw_plan: Any, ts: float) -> dict[str, Any]:
    """Install a planner-produced plan as this call's single transition."""
    if state.plan:
        raise TaskStateError("plan already exists; use replan() to append")
    try:
        plan = normalize_plan(raw_plan, now=ts)
    except PlanValidationError as exc:
        return _anomaly_state(
            state,
            f"invalid plan: {exc}",
            ts,
            kind="planning",
            action="plan_invalid",
            reason=f"invalid plan: {exc}",
        )
    max_steps = (state.budget or {}).get("max_steps")
    if max_steps is not None and len(plan) > int(max_steps):
        _terminate(state, "failed", "max_steps_exceeded", ts)
        _record(state, ts, "budget_exhausted", reason="max_steps_exceeded")
        return {"action": "budget_exhausted", "reason": "max_steps_exceeded", "changed": True}
    state.plan = plan
    state.plan_version += 1
    state.consecutive_anomalies = 0
    state.last_anomaly = ""
    state.last_feedback = ""
    _record(state, ts, "planned", reason=f"{len(plan)} step(s)")
    return {"action": "planned", "reason": "", "changed": True}


def _dispatch_state(
    state: TaskState,
    step: dict[str, Any],
    ts: float,
    *,
    intent_hash_override: str = "",
    owner: str = "inspect",
    redispatch: bool = False,
) -> tuple[str, str, int]:
    """Move a step to ``running`` and persist its deterministic dispatch key."""
    sid = str(step["id"])
    if redispatch:
        attempt = int(step.get("attempts") or state.attempts.get(sid, 0) or 1)
        previous = step.get("dispatch") if isinstance(step.get("dispatch"), Mapping) else {}
        redispatch_count = int(previous.get("redispatch_count") or 0) + 1
    else:
        attempt = int(state.attempts.get(sid, 0) or 0) + 1
        state.attempts[sid] = attempt
        state.total_attempts += 1
        step["attempts"] = attempt
        step["started_at"] = ts
        step["finished_at"] = None
        step["verdict"] = ""
        redispatch_count = 0
    step["status"] = "running"
    ih = str(intent_hash_override or step.get("intent_hash") or "").strip()
    if not ih:
        ih = default_step_intent_hash(sid, str(step.get("title") or ""))
    step["intent_hash"] = ih
    key = dispatch_key(state.task_id, sid, attempt, ih)
    step["idempotency_key"] = key
    dispatch = {
        "key": key,
        "task_id": state.task_id,
        "step_id": sid,
        "attempt": attempt,
        "intent_hash": ih,
        "dispatched_at": ts,
        "owner": str(owner or "inspect"),
        "redispatch_count": redispatch_count,
    }
    step["dispatch"] = dispatch
    state.active_dispatch = copy.deepcopy(dispatch)
    action = "redispatched" if redispatch else "dispatched"
    _record(
        state,
        ts,
        action,
        step_id=sid,
        attempt=attempt,
        dispatch_key_value=key,
        reason=f"redispatch #{redispatch_count}" if redispatch else "",
    )
    return action, key, attempt


def _with_evidence_refs(
    detail: Any,
    refs: Any,
    *,
    kind: str = "",
    deterministic: bool = False,
) -> Any:
    """Attach deterministic evidence refs without discarding matched detail.

    ``step_verifier.StepVerdict.evidence`` is the matched evidence detail (e.g.
    ``{"key": "accepted", "value": true}``) while ``evidence_refs`` are the
    reusable references.  When both exist they are stored as
    ``{"refs": [...], "detail": {...}, "kind": ..., "deterministic": ...}``;
    when only refs exist ``{"refs": [...]}`` is stored.  Caller-provided
    ``evidence=`` is never rewritten.
    """
    if isinstance(refs, str):
        refs = [refs]
    clean_refs = [str(ref) for ref in (refs or []) if str(ref).strip()]
    if not clean_refs:
        return detail
    if detail is None:
        return {"refs": clean_refs}
    if isinstance(detail, Mapping) and (detail.get("refs") or detail.get("evidence_refs")):
        return detail
    out: dict[str, Any] = {"refs": clean_refs, "detail": _jsonable(detail)}
    if kind:
        out["kind"] = kind
    if deterministic:
        out["deterministic"] = True
    return out


def _coerce_verdict(
    verdict: Any,
    *,
    feedback: Any = None,
    evidence: Any = None,
    new_steps: Any = None,
) -> tuple[str, str, Any, Any]:
    """Accept ``str`` | mapping | StepVerdict-like object (duck-typed)."""
    fb = feedback
    ev = evidence
    ev_explicit = evidence is not None
    refs: Any = None
    evidence_kind = ""
    deterministic = False
    steps = new_steps
    if isinstance(verdict, str):
        raw_verdict = verdict
    elif isinstance(verdict, Mapping):
        raw_verdict = str(verdict.get("verdict") or verdict.get("decision") or "")
        if fb is None:
            fb = verdict.get("feedback")
        if fb is None:
            fb = verdict.get("reason")
        if ev is None:
            ev = verdict.get("evidence")
        refs = verdict.get("evidence_refs")
        if steps is None:
            steps = verdict.get("new_steps", verdict.get("steps", verdict.get("plan")))
    elif verdict is not None:
        raw_verdict = str(getattr(verdict, "verdict", "") or "")
        if fb is None:
            fb = getattr(verdict, "feedback", None)
        if fb is None:
            fb = getattr(verdict, "reason", None)
        if ev is None:
            ev = getattr(verdict, "evidence", None)
        refs = getattr(verdict, "evidence_refs", None)
        evidence_kind = str(getattr(verdict, "evidence_kind", "") or "")
        deterministic = bool(getattr(verdict, "deterministic", False))
        if steps is None:
            steps = getattr(verdict, "new_steps", None)
            if steps is None:
                steps = getattr(verdict, "steps", None)
    else:
        raw_verdict = ""
    value = str(raw_verdict or "").strip().lower()
    if value not in VERDICTS:
        raise TaskStateError(f"verdict must be one of {', '.join(VERDICTS)}, got {raw_verdict!r}")
    if not ev_explicit and refs:
        ev = _with_evidence_refs(ev, refs, kind=evidence_kind, deterministic=deterministic)
    return value, _clean_feedback(fb), ev, steps


def _mark_step(
    step: dict[str, Any],
    status: str,
    verdict: str,
    ts: float,
    feedback: str,
    evidence: Any,
) -> None:
    step["status"] = status
    step["verdict"] = verdict
    step["feedback"] = feedback
    if evidence is not None:
        step["evidence"] = _jsonable(evidence)
    if status in ("success", "failed"):
        step["finished_at"] = ts
    elif status == "pending":
        step["finished_at"] = None


def _apply_verdict_state(
    state: TaskState,
    step_id: str | None,
    verdict: Any,
    ts: float,
    *,
    feedback: Any = None,
    evidence: Any = None,
    new_steps: Any = None,
) -> dict[str, Any]:
    """Apply one of the four verdict branches to ``state`` in place.

    Raises ``TaskStateError`` / ``PlanValidationError`` / ``StepStateError``
    without guaranteeing rollback: callers that may fail must operate on a
    ``deepcopy`` (``inspect`` and the public store methods do).
    """
    if state.is_terminal:
        raise StepStateError(f"task is already terminal (status={state.status!r})")
    value, fb, ev, steps_payload = _coerce_verdict(
        verdict, feedback=feedback, evidence=evidence, new_steps=new_steps
    )
    step = _find_step(state, step_id)
    if step is None:
        if step_id:
            raise TaskStateError(f"unknown step id: {step_id!r}")
        raise StepStateError("no current step to apply a verdict to")
    sid = str(step["id"])
    if step.get("status") in ("success", "skipped"):
        raise StepStateError(f"step {sid!r} is already terminal (status={step.get('status')!r})")
    if step.get("status") == "failed":
        raise StepStateError(f"step {sid!r} is already failed")
    if step.get("status") not in ("pending", "running"):
        raise StepStateError(f"step {sid!r} has invalid status {step.get('status')!r}")

    if value == "pass":
        _mark_step(step, "success", "pass", ts, fb, ev)
        _clear_active_dispatch(state, sid)
        state.consecutive_failures = 0
        state.consecutive_replans = 0
        state.consecutive_anomalies = 0
        state.last_feedback = fb
        if _all_done(state):
            _complete_state(state, ts)
            _record(state, ts, "completed", step_id=sid, verdict="pass", reason="all_steps_success")
            return {
                "action": "completed",
                "reason": "all_steps_success",
                "step_id": sid,
                "verdict": "pass",
                "feedback": fb,
                "changed": True,
            }
        _record(state, ts, "passed", step_id=sid, verdict="pass", feedback=fb)
        return {
            "action": "passed",
            "reason": "",
            "step_id": sid,
            "verdict": "pass",
            "feedback": fb,
            "changed": True,
        }

    if value == "retry":
        fb = fb or state.last_feedback or str(step.get("feedback") or "")
        _mark_step(step, "pending", "retry", ts, fb, ev)
        _clear_active_dispatch(state, sid)
        state.consecutive_failures += 1
        state.consecutive_anomalies = 0
        state.last_feedback = fb
        attempts = int(state.attempts.get(sid, 0) or 0)
        max_attempts = (state.budget or {}).get("max_step_attempts")
        if max_attempts is not None and attempts >= int(max_attempts):
            step["status"] = "failed"
            step["finished_at"] = ts
            _terminate(state, "failed", "step_attempts_exhausted", ts)
            _record(
                state,
                ts,
                "budget_exhausted",
                step_id=sid,
                verdict="retry",
                reason="step_attempts_exhausted",
                feedback=fb,
            )
            return {
                "action": "budget_exhausted",
                "reason": "step_attempts_exhausted",
                "step_id": sid,
                "verdict": "retry",
                "feedback": fb,
                "changed": True,
            }
        max_failures = (state.budget or {}).get("max_consecutive_failures")
        if max_failures is not None and state.consecutive_failures > int(max_failures):
            step["status"] = "failed"
            step["finished_at"] = ts
            _terminate(state, "failed", "consecutive_failures_exhausted", ts)
            _record(
                state,
                ts,
                "budget_exhausted",
                step_id=sid,
                verdict="retry",
                reason="consecutive_failures_exhausted",
                feedback=fb,
            )
            return {
                "action": "budget_exhausted",
                "reason": "consecutive_failures_exhausted",
                "step_id": sid,
                "verdict": "retry",
                "feedback": fb,
                "changed": True,
            }
        _record(state, ts, "retried", step_id=sid, verdict="retry", feedback=fb)
        return {
            "action": "retried",
            "reason": "",
            "step_id": sid,
            "verdict": "retry",
            "feedback": fb,
            "changed": True,
        }

    if value == "replan":
        fb = fb or state.last_feedback
        if steps_payload is None:
            raise PlanValidationError("replan verdict requires non-empty new_steps")
        if not isinstance(steps_payload, (list, tuple, str, Mapping)):
            raise PlanValidationError("replan new_steps must be a plan list")
        # Mark the current step passed first so the append helper sees it as a
        # passed step and backfills its echoed id/title instead of re-running it.
        _mark_step(step, "success", "replan", ts, fb, ev)
        _clear_active_dispatch(state, sid)
        state.consecutive_failures = 0
        state.consecutive_anomalies = 0
        state.last_feedback = fb
        state.replans += 1
        state.total_replans = state.replans
        state.consecutive_replans += 1
        new_plan = append_only_replan(state.plan, steps_payload, now=ts)
        appended = len(new_plan) - len(state.plan)
        max_replans = (state.budget or {}).get("max_consecutive_replans")
        if max_replans is not None and state.consecutive_replans > int(max_replans):
            _terminate(state, "failed", "consecutive_replans_exhausted", ts)
            _record(
                state,
                ts,
                "budget_exhausted",
                step_id=sid,
                verdict="replan",
                reason="consecutive_replans_exhausted",
                feedback=fb,
            )
            return {
                "action": "budget_exhausted",
                "reason": "consecutive_replans_exhausted",
                "step_id": sid,
                "verdict": "replan",
                "feedback": fb,
                "changed": True,
                "replans": state.replans,
            }
        max_steps = (state.budget or {}).get("max_steps")
        if max_steps is not None and len(new_plan) > int(max_steps):
            _terminate(state, "failed", "max_steps_exceeded", ts)
            _record(
                state,
                ts,
                "budget_exhausted",
                step_id=sid,
                verdict="replan",
                reason="max_steps_exceeded",
                feedback=fb,
            )
            return {
                "action": "budget_exhausted",
                "reason": "max_steps_exceeded",
                "step_id": sid,
                "verdict": "replan",
                "feedback": fb,
                "changed": True,
                "replans": state.replans,
            }
        if appended:
            state.plan = new_plan
            state.plan_version += 1
        if _all_done(state):
            _complete_state(state, ts)
            _record(
                state,
                ts,
                "completed",
                step_id=sid,
                verdict="replan",
                reason="all_steps_success",
                feedback=fb,
            )
            return {
                "action": "completed",
                "reason": "all_steps_success",
                "step_id": sid,
                "verdict": "replan",
                "feedback": fb,
                "changed": True,
                "appended": appended,
                "replans": state.replans,
            }
        _record(
            state,
            ts,
            "replanned",
            step_id=sid,
            verdict="replan",
            feedback=fb,
            reason=f"+{appended} step(s); total={len(state.plan)}",
        )
        return {
            "action": "replanned",
            "reason": "",
            "step_id": sid,
            "verdict": "replan",
            "feedback": fb,
            "changed": True,
            "appended": appended,
            "replans": state.replans,
        }

    # value == "failed"
    fb = fb or state.last_feedback
    _mark_step(step, "failed", "failed", ts, fb, ev)
    _clear_active_dispatch(state, sid)
    state.consecutive_failures += 1
    state.consecutive_anomalies = 0
    state.last_feedback = fb
    _terminate(state, "failed", "step_failed", ts)
    _record(state, ts, "step_failed", step_id=sid, verdict="failed", reason="step_failed", feedback=fb)
    return {
        "action": "step_failed",
        "reason": "step_failed",
        "step_id": sid,
        "verdict": "failed",
        "feedback": fb,
        "changed": True,
    }


def _lease_active(lease: Any, ts: float) -> bool:
    if not isinstance(lease, Mapping):
        return False
    try:
        expires = float(lease.get("expires_at"))
    except (TypeError, ValueError):
        return False
    return math.isfinite(expires) and expires > ts


# --------------------------------------------------------------------------- #
# Store API
# --------------------------------------------------------------------------- #
class TaskStateStore:
    """Settings-backed canonical ``TaskState`` store and single-flight inspector."""

    def __init__(
        self,
        store: Any,
        *,
        owner: str = "inspect",
        lease_ttl_s: float = 30.0,
        claim_settle_s: float = 0.01,
    ) -> None:
        self.store = store
        self.owner = str(owner or "inspect")
        self.lease_ttl_s = float(lease_ttl_s)
        self.claim_settle_s = max(0.0, float(claim_settle_s))

    # -- raw persistence --------------------------------------------------- #
    async def _save(self, state: TaskState) -> None:
        state.schema_version = SCHEMA_VERSION
        await self.store.set_setting(state_key(state.task_id), state.to_dict())

    async def _load(self, task_id: str) -> TaskState | None:
        raw = await self.store.get_setting(state_key(_require_task_id(task_id)), None)
        if raw is None:
            return None
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception as exc:  # noqa: BLE001
                raise TaskStateError(f"corrupt task state for {task_id!r}: {exc}") from exc
        if isinstance(raw, TaskState):
            return copy.deepcopy(raw)
        if not isinstance(raw, Mapping):
            raise TaskStateError(f"corrupt task state for {task_id!r}: expected an object")
        state = TaskState.from_dict(raw)
        if state.task_id != _require_task_id(task_id):
            raise TaskStateError(
                f"corrupt task state: key {task_id!r} holds state for {state.task_id!r}"
            )
        return state

    async def get(self, task_id: str) -> TaskState | None:
        """Load the canonical state (``None`` when absent; raises on corruption)."""
        return await self._load(task_id)

    # Alias names used across modules.
    load = get
    get_state = get

    async def delete(self, task_id: str) -> None:
        async with _task_lock(self.store, _require_task_id(task_id)):
            await self.store.set_setting(state_key(task_id), None)

    async def put(self, state: TaskState | Mapping[str, Any], *, now: Any = None) -> TaskState:
        """Low-level seed / recovery write (validates, no transition, no lease)."""
        ts = _timestamp(now)
        data = state.to_dict() if isinstance(state, TaskState) else dict(state)
        loaded = TaskState.from_dict(data)
        if "updated_at" not in data:
            loaded.updated_at = ts
        async with _task_lock(self.store, loaded.task_id):
            await self._save(loaded)
        return loaded

    # -- creation ----------------------------------------------------------- #
    async def create_task(
        self,
        task_id: str,
        *,
        goal: str,
        acceptance: Any = None,
        plan: Any = None,
        budget: Any = None,
        unlimited: bool = False,
        task_timeout_s: Any = _UNSET,
        deadline_at: Any = None,
        metadata: Mapping[str, Any] | None = None,
        now: Any = None,
        replace: bool = False,
    ) -> TaskState:
        """Create (or idempotently return) the canonical state for a task.

        Existing state is returned unchanged unless ``replace=True``.  A fresh
        plan must be valid; steps always enter as ``pending``.  ``unlimited``
        forces every numeric budget and ``deadline_at`` to ``None``.
        """
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        goal_text = str(goal or "").strip()
        if not goal_text:
            raise TaskStateError("goal is required")
        acceptance_list = _normalize_acceptance(acceptance, strict=True)
        norm_budget = normalize_budget(budget, unlimited=unlimited, task_timeout_s=task_timeout_s)
        if norm_budget.get("mode") == MODE_UNLIMITED:
            deadline: float | None = None
        elif deadline_at is not None:
            deadline = _timestamp(deadline_at, name="deadline_at")
        else:
            deadline = compute_deadline(norm_budget, ts)
        plan_steps: list[dict[str, Any]] = []
        if plan is not None and plan != [] and plan != ():
            plan_steps = normalize_plan(plan, now=ts)
            max_steps = norm_budget.get("max_steps")
            if max_steps is not None and len(plan_steps) > int(max_steps):
                raise PlanValidationError(
                    f"plan has {len(plan_steps)} steps, exceeding max_steps={max_steps}"
                )
        async with _task_lock(self.store, tid):
            existing = await self._load(tid)
            if existing is not None and not replace:
                return existing
            state = TaskState(
                task_id=tid,
                goal=goal_text,
                acceptance=acceptance_list,
                plan=plan_steps,
                budget=norm_budget,
                deadline_at=deadline,
                status="running",
                created_at=ts,
                started_at=ts,
                updated_at=ts,
                plan_version=1 if plan_steps else 0,
                meta=_jsonable(dict(metadata or {})) if metadata else {},
                schema_version=SCHEMA_VERSION,
            )
            _record(state, ts, "created", reason=f"steps={len(plan_steps)}; mode={norm_budget['mode']}")
            await self._save(state)
            return state

    # -- plan installation / replan ---------------------------------------- #
    async def set_plan(self, task_id: str, steps: Any, *, now: Any = None) -> TaskState:
        """Install the initial plan (no-op if a plan already exists? -> raises)."""
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        async with _task_lock(self.store, tid):
            state = await self._load(tid)
            if state is None:
                raise TaskStateError(f"task state not found: {tid!r}")
            if state.is_terminal:
                raise StepStateError(f"task is already terminal (status={state.status!r})")
            if state.plan:
                raise TaskStateError("plan already exists; use replan() to append")
            plan = normalize_plan(steps, now=ts)
            max_steps = (state.budget or {}).get("max_steps")
            if max_steps is not None and len(plan) > int(max_steps):
                raise PlanValidationError(f"plan has {len(plan)} steps, exceeding max_steps={max_steps}")
            trial = state.copy()
            _set_plan_state(trial, plan, ts)
            await self._save(trial)
            return trial

    async def replan(
        self,
        task_id: str,
        new_steps: Any,
        *,
        step_id: str | None = None,
        reason: str = "",
        feedback: Any = None,
        now: Any = None,
    ) -> TaskState:
        """Replan verdict for the current step: pass it, then append new steps."""
        return await self.apply_verdict(
            task_id,
            "replan",
            step_id=step_id,
            feedback=feedback if feedback is not None else reason,
            new_steps=new_steps,
            now=now,
        )

    # -- verdicts / counters ------------------------------------------------ #
    async def apply_verdict(
        self,
        task_id: str,
        verdict: Any,
        *,
        step_id: str | None = None,
        feedback: Any = None,
        evidence: Any = None,
        new_steps: Any = None,
        now: Any = None,
    ) -> TaskState:
        """Apply one verifier verdict (``pass|retry|replan|failed``) atomically.

        Accepts a str or a duck-typed verdict object (``qsight.core.step_verifier
        .StepVerdict`` works as-is).  Invalid input raises and leaves the
        persisted state untouched.
        """
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        async with _task_lock(self.store, tid):
            state = await self._load(tid)
            if state is None:
                raise TaskStateError(f"task state not found: {tid!r}")
            trial = state.copy()
            _apply_verdict_state(
                trial,
                step_id,
                verdict,
                ts,
                feedback=feedback,
                evidence=evidence,
                new_steps=new_steps,
            )
            await self._save(trial)
            return trial

    async def record_anomaly(
        self,
        task_id: str,
        feedback: Any = "",
        *,
        step_id: str | None = None,
        kind: str = "verification",
        now: Any = None,
    ) -> TaskState:
        """Record a verifier/acceptance anomaly (never consumes attempts)."""
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        async with _task_lock(self.store, tid):
            state = await self._load(tid)
            if state is None:
                raise TaskStateError(f"task state not found: {tid!r}")
            if state.is_terminal:
                return state
            trial = state.copy()
            target = step_id
            if target is None:
                target = trial.current_step_id
            _anomaly_state(
                trial,
                feedback,
                ts,
                step_id=str(target or ""),
                kind=kind,
                action="anomaly",
                reason=kind,
            )
            await self._save(trial)
            return trial

    async def skip_step(
        self,
        task_id: str,
        step_id: str | None = None,
        *,
        reason: str = "",
        now: Any = None,
    ) -> TaskState:
        """Mark a pending/running step ``skipped`` (terminal-neutral, no counter)."""
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        async with _task_lock(self.store, tid):
            state = await self._load(tid)
            if state is None:
                raise TaskStateError(f"task state not found: {tid!r}")
            if state.is_terminal:
                raise StepStateError(f"task is already terminal (status={state.status!r})")
            step = _find_step(state, step_id)
            if step is None:
                if step_id:
                    raise TaskStateError(f"unknown step id: {step_id!r}")
                raise StepStateError("no current step to skip")
            sid = str(step["id"])
            if step.get("status") == "success":
                raise StepStateError(f"step {sid!r} already succeeded; cannot skip")
            if step.get("status") == "skipped":
                return state
            if step.get("status") not in ("pending", "running"):
                raise StepStateError(f"step {sid!r} cannot be skipped from status {step.get('status')!r}")
            trial = state.copy()
            tstep = _find_step(trial, sid)
            assert tstep is not None
            tstep["status"] = "skipped"
            tstep["finished_at"] = ts
            tstep["verdict"] = "skipped"
            tstep["feedback"] = _clean_feedback(reason)
            _clear_active_dispatch(trial, sid)
            if _all_done(trial):
                _complete_state(trial, ts)
                _record(trial, ts, "completed", step_id=sid, reason="all_steps_success")
            else:
                _record(trial, ts, "skipped", step_id=sid, reason=reason)
            await self._save(trial)
            return trial

    # -- manual stop -------------------------------------------------------- #
    async def request_stop(
        self,
        task_id: str,
        reason: str = "manual_stop",
        *,
        now: Any = None,
        immediate: bool = True,
    ) -> TaskState:
        """Manual kill switch, available in every mode (including unlimited).

        ``immediate=True`` writes the ``stopped`` terminal state right away;
        ``immediate=False`` only raises ``stop_requested`` and the next
        ``inspect`` writes ``stopped`` before doing anything else.
        """
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        stop_reason = str(reason or "manual_stop").strip() or "manual_stop"
        async with _task_lock(self.store, tid):
            state = await self._load(tid)
            if state is None:
                raise TaskStateError(f"task state not found: {tid!r}")
            if state.is_terminal:
                return state
            trial = state.copy()
            trial.stop_requested = True
            trial.stop_reason = stop_reason
            if immediate:
                _terminate(trial, "stopped", "manual_stop", ts)
                _record(trial, ts, "stopped", reason=stop_reason)
            else:
                _record(trial, ts, "stop_requested", reason=stop_reason)
            await self._save(trial)
            return trial

    # -- report bookkeeping (docs/358 P2 integration) ---------------------- #
    async def record_report(
        self,
        task_id: str,
        *,
        status: str,
        report_id: str = "",
        last_error: str = "",
        link: str = "",
        now: Any = None,
    ) -> TaskState:
        """Persist report state after the terminal state has been written.

        Allowed from terminal states (and from running states if a report is
        started early).  ``status`` is ``pending|ready|failed`` and is stored
        under ``state.report``; lifecycle status is never changed here.
        """
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        value = str(status or "").strip().lower()
        if value not in REPORT_STATUSES:
            raise TaskStateError(f"report status must be one of {', '.join(REPORT_STATUSES)}, got {status!r}")
        async with _task_lock(self.store, tid):
            state = await self._load(tid)
            if state is None:
                raise TaskStateError(f"task state not found: {tid!r}")
            trial = state.copy()
            prev = dict(trial.report or {})
            attempts = _int_field(prev.get("attempts", 0), name="report.attempts", default=0)
            if value in ("pending", "failed"):
                attempts += 1
            elif attempts < 1:
                attempts = 1
            report = {
                **prev,
                "status": value,
                "report_id": str(report_id or prev.get("report_id") or ""),
                "last_error": _clean_feedback(last_error, limit=2000),
                "link": str(link or prev.get("link") or ""),
                "attempts": attempts,
                "updated_at": ts,
            }
            if value == "ready":
                report["last_error"] = ""
                report["ready_at"] = ts
            elif value == "failed":
                report["failed_at"] = ts
            trial.report = report
            _record(trial, ts, f"report_{value}", reason=last_error or report_id or "")
            await self._save(trial)
            return trial

    async def mark_report_pending(self, task_id: str, *, now: Any = None) -> TaskState:
        return await self.record_report(task_id, status="pending", now=now)

    async def mark_report_ready(
        self,
        task_id: str,
        report_id: str = "",
        *,
        link: str = "",
        now: Any = None,
    ) -> TaskState:
        return await self.record_report(task_id, status="ready", report_id=report_id, link=link, now=now)

    async def mark_report_failed(self, task_id: str, last_error: str = "", *, now: Any = None) -> TaskState:
        return await self.record_report(task_id, status="failed", last_error=last_error, now=now)

    # -- derived read ------------------------------------------------------- #
    async def snapshot(self, task_id: str) -> dict[str, Any] | None:
        state = await self._load(task_id)
        return state.derived() if state is not None else None

    # -- single-flight inspect --------------------------------------------- #
    async def inspect(
        self,
        task_id: str,
        now: Any = None,
        *,
        owner: str | None = None,
        lease_ttl_s: float | None = None,
        claim_settle_s: float | None = None,
        planner: Any = None,
        verifier: Any = None,
        redispatch_after_s: float | None = None,
        intent_hash_override: str = "",
    ) -> InspectResult:
        """Advance the task by at most ONE transition under a single-flight lease.

        ``planner(state_dict)`` and ``verifier(state_dict, step_dict)`` may be
        sync or async; ``None`` return means "not ready" and produces no
        transition.  An active foreign ``in_flight`` lease yields
        ``action="in_flight"`` and never touches the state.  The lease is
        always released, including on error.
        """
        tid = _require_task_id(task_id)
        ts = _timestamp(now)
        ttl = self.lease_ttl_s if lease_ttl_s is None else _timestamp(lease_ttl_s, name="lease_ttl_s")
        if ttl <= 0:
            raise TaskStateError("lease_ttl_s must be > 0")
        settle = self.claim_settle_s if claim_settle_s is None else max(0.0, float(claim_settle_s))
        settle = min(settle, ttl * 0.25)
        who = str(owner or self.owner or "inspect")
        async with _task_lock(self.store, tid):
            try:
                state = await self._load(tid)
            except TaskStateError as exc:
                return InspectResult(task_id=tid, action=_ACTION_ERROR, reason=str(exc))
            if state is None:
                return InspectResult(task_id=tid, action=_ACTION_MISSING, reason="task state not found")
            prev_status = state.status
            existing = state.in_flight
            if _lease_active(existing, ts) and str((existing or {}).get("token") or "") != "":
                return InspectResult(
                    task_id=tid,
                    action=_ACTION_IN_FLIGHT,
                    changed=False,
                    reason=f"in_flight lease held by {existing.get('owner')!r}",
                    lease_owner=str(existing.get("owner") or ""),
                    state=state,
                    previous_status=prev_status,
                    revision=state.revision,
                )
            token = uuid.uuid4().hex
            claim = {
                "token": token,
                "owner": who,
                "acquired_at": ts,
                "expires_at": ts + ttl,
            }
            claimed = state.copy()
            claimed.in_flight = claim
            await self._save(claimed)
            if settle > 0:
                await asyncio.sleep(settle)
            verify = await self._load(tid)
            if verify is None:
                return InspectResult(task_id=tid, action=_ACTION_MISSING, reason="task state vanished")
            current_lease = verify.in_flight if isinstance(verify.in_flight, Mapping) else {}
            if str(current_lease.get("token") or "") != token:
                # Another process wrote its lease between our claim and re-read.
                return InspectResult(
                    task_id=tid,
                    action=_ACTION_IN_FLIGHT,
                    changed=False,
                    reason="lost single-flight lease claim",
                    lease_owner=str(current_lease.get("owner") or ""),
                    state=verify,
                    previous_status=verify.status,
                    revision=verify.revision,
                )
            try:
                result = await self._advance_locked(
                    verify,
                    ts,
                    planner=planner,
                    verifier=verifier,
                    redispatch_after_s=redispatch_after_s,
                    intent_hash_override=intent_hash_override,
                    owner=who,
                )
            finally:
                released = await self._release_lease(tid, token)
            if released is not None:
                result.state = released
                result.revision = released.revision
            result.previous_status = prev_status
            return result

    async def _release_lease(self, task_id: str, token: str) -> TaskState | None:
        state = await self._load(task_id)
        if state is None:
            return None
        lease = state.in_flight if isinstance(state.in_flight, Mapping) else None
        if lease is not None and str(lease.get("token") or "") == token:
            state.in_flight = None
            await self._save(state)
        return state

    async def _advance_locked(
        self,
        state: TaskState,
        ts: float,
        *,
        planner: Any = None,
        verifier: Any = None,
        redispatch_after_s: float | None = None,
        intent_hash_override: str = "",
        owner: str = "inspect",
    ) -> InspectResult:
        tid = state.task_id

        def _result(
            action: str,
            *,
            changed: bool = False,
            reason: str = "",
            step_id: str = "",
            key: str = "",
            attempt: int = 0,
            verdict: str = "",
            extra: dict[str, Any] | None = None,
        ) -> InspectResult:
            return InspectResult(
                task_id=tid,
                action=action,
                changed=changed,
                reason=reason,
                step_id=step_id,
                dispatch_key=key,
                attempt=attempt,
                verdict=verdict,
                state=state,
                revision=state.revision,
                extra=extra or {},
            )

        # 0. Already terminal: nothing to do (no transition).
        if state.is_terminal:
            return _result(_ACTION_TERMINAL, reason=state.terminal_reason)

        # 1. Manual stop flag: always wins, before timeout and budgets.
        if state.stop_requested:
            stop_reason = state.stop_reason or "manual_stop"
            _terminate(state, "stopped", "manual_stop", ts)
            _record(state, ts, "stopped", reason=stop_reason)
            await self._save(state)
            return _result("stopped", changed=True, reason=stop_reason)

        # 2. Deadline (limited mode only; unlimited always has deadline_at=None).
        if state.deadline_at is not None and ts >= float(state.deadline_at):
            deadline = state.deadline_at
            _terminate(state, "timeout", "task_timeout", ts)
            _record(state, ts, "timeout", reason=f"deadline_at={deadline}")
            await self._save(state)
            return _result("timeout", changed=True, reason="task_timeout", extra={"deadline_at": deadline})

        # 3. Static budget guards (loaded/seeded state may already exceed a cap).
        budget_reason = _static_budget_violation(state)
        if budget_reason:
            _terminate(state, "failed", budget_reason, ts)
            _record(state, ts, "budget_exhausted", reason=budget_reason)
            await self._save(state)
            return _result("budget_exhausted", changed=True, reason=budget_reason)

        # 4. No plan yet -> plan (one transition) or report needs_plan.
        if not state.plan:
            if planner is None:
                return _result(_ACTION_NEEDS_PLAN, reason="no plan and no planner callback")
            try:
                raw_plan = planner(state.to_dict())
                if _inspect.isawaitable(raw_plan):
                    raw_plan = await raw_plan
            except Exception as exc:  # noqa: BLE001 - planner errors are anomalies
                trial = state.copy()
                outcome = _anomaly_state(
                    trial,
                    f"planner error: {type(exc).__name__}: {exc}",
                    ts,
                    kind="planning",
                    action="plan_invalid",
                    reason="planner_error",
                )
                await self._save(trial)
                return InspectResult(
                    task_id=tid,
                    action=str(outcome["action"]),
                    changed=True,
                    reason=str(outcome.get("reason") or ""),
                    state=trial,
                    revision=trial.revision,
                )
            if raw_plan is None:
                return _result(_ACTION_NEEDS_PLAN, reason="planner returned no plan yet")
            trial = state.copy()
            outcome = _set_plan_state(trial, raw_plan, ts)
            await self._save(trial)
            return InspectResult(
                task_id=tid,
                action=str(outcome["action"]),
                changed=True,
                reason=str(outcome.get("reason") or ""),
                state=trial,
                revision=trial.revision,
            )

        # 5. All steps success/skipped -> terminal completed first (report pending).
        if _all_done(state):
            _complete_state(state, ts)
            _record(state, ts, "completed", reason="all_steps_success")
            await self._save(state)
            return _result("completed", changed=True, reason="all_steps_success")

        current = state.current_step
        if current is None:
            return _result(_ACTION_AWAITING, reason="no actionable step")

        sid = str(current["id"])

        # 6. Running step: verify if a verifier is supplied, else await / redispatch.
        if current.get("status") == "running":
            if verifier is not None:
                return await self._verify_locked(state, current, ts, verifier)
            if redispatch_after_s is not None:
                active = state.active_dispatch
                if not isinstance(active, Mapping):
                    active = current.get("dispatch")
                dispatched_at = 0.0
                if isinstance(active, Mapping):
                    try:
                        dispatched_at = float(active.get("dispatched_at") or 0.0)
                    except (TypeError, ValueError):
                        dispatched_at = 0.0
                threshold = float(redispatch_after_s)
                if dispatched_at > 0 and ts - dispatched_at >= threshold:
                    trial = state.copy()
                    tstep = _find_step(trial, sid)
                    assert tstep is not None
                    action, key, attempt = _dispatch_state(
                        trial,
                        tstep,
                        ts,
                        intent_hash_override=intent_hash_override,
                        owner=owner,
                        redispatch=True,
                    )
                    await self._save(trial)
                    return InspectResult(
                        task_id=tid,
                        action=action,
                        changed=True,
                        step_id=sid,
                        dispatch_key=key,
                        attempt=attempt,
                        state=trial,
                        revision=trial.revision,
                    )
            return _result(_ACTION_AWAITING, step_id=sid, reason="worker in progress")

        # 7. Pending step: attempts exhausted -> fail; else dispatch (one transition).
        if current.get("status") == "pending":
            attempts = int(state.attempts.get(sid, 0) or 0)
            max_attempts = (state.budget or {}).get("max_step_attempts")
            if max_attempts is not None and attempts >= int(max_attempts):
                trial = state.copy()
                tstep = _find_step(trial, sid)
                assert tstep is not None
                tstep["status"] = "failed"
                tstep["finished_at"] = ts
                tstep["feedback"] = trial.last_feedback
                _terminate(trial, "failed", "step_attempts_exhausted", ts)
                _record(
                    trial,
                    ts,
                    "budget_exhausted",
                    step_id=sid,
                    reason="step_attempts_exhausted",
                    feedback=trial.last_feedback,
                )
                await self._save(trial)
                return InspectResult(
                    task_id=tid,
                    action="budget_exhausted",
                    changed=True,
                    reason="step_attempts_exhausted",
                    step_id=sid,
                    state=trial,
                    revision=trial.revision,
                )
            trial = state.copy()
            tstep = _find_step(trial, sid)
            assert tstep is not None
            action, key, attempt = _dispatch_state(
                trial,
                tstep,
                ts,
                intent_hash_override=intent_hash_override,
                owner=owner,
            )
            await self._save(trial)
            return InspectResult(
                task_id=tid,
                action=action,
                changed=True,
                step_id=sid,
                dispatch_key=key,
                attempt=attempt,
                state=trial,
                revision=trial.revision,
            )

        # 8. Failed step (should have terminated already): fail the task.
        if current.get("status") == "failed":
            _terminate(state, "failed", "step_failed", ts)
            _record(state, ts, "step_failed", step_id=sid, reason="step_failed")
            await self._save(state)
            return _result("step_failed", changed=True, reason="step_failed", step_id=sid)

        return _result(
            _ACTION_AWAITING,
            step_id=sid,
            reason=f"unhandled step status {current.get('status')!r}",
        )

    async def _verify_locked(
        self,
        state: TaskState,
        current: dict[str, Any],
        ts: float,
        verifier: Any,
    ) -> InspectResult:
        tid = state.task_id
        sid = str(current["id"])
        try:
            raw = verifier(state.to_dict(), copy.deepcopy(current))
            if _inspect.isawaitable(raw):
                raw = await raw
        except Exception as exc:  # noqa: BLE001 - verifier errors are anomalies, not failures
            trial = state.copy()
            outcome = _anomaly_state(
                trial,
                f"verifier error: {type(exc).__name__}: {exc}",
                ts,
                step_id=sid,
                kind="verification",
                action="anomaly",
                reason="verifier_error",
            )
            await self._save(trial)
            return InspectResult(
                task_id=tid,
                action=str(outcome["action"]),
                changed=True,
                reason=str(outcome.get("reason") or ""),
                step_id=sid,
                state=trial,
                revision=trial.revision,
            )
        if raw is None:
            return InspectResult(
                task_id=tid,
                action=_ACTION_AWAITING,
                step_id=sid,
                state=state,
                revision=state.revision,
                reason="verifier returned no verdict yet",
            )
        trial = state.copy()
        try:
            outcome = _apply_verdict_state(trial, sid, raw, ts)
        except TaskStateError as exc:
            trial = state.copy()
            outcome = _anomaly_state(
                trial,
                f"invalid verifier verdict: {type(exc).__name__}: {exc}",
                ts,
                step_id=sid,
                kind="verification",
                action="anomaly",
                reason="verifier_invalid",
            )
            await self._save(trial)
            return InspectResult(
                task_id=tid,
                action=str(outcome["action"]),
                changed=True,
                reason=str(outcome.get("reason") or "verifier_invalid"),
                step_id=sid,
                state=trial,
                revision=trial.revision,
            )
        await self._save(trial)
        extra = {
            key: value
            for key, value in outcome.items()
            if key not in ("action", "reason", "step_id", "verdict", "changed", "feedback")
        }
        return InspectResult(
            task_id=tid,
            action=str(outcome["action"]),
            changed=True,
            reason=str(outcome.get("reason") or ""),
            step_id=str(outcome.get("step_id") or sid),
            verdict=str(outcome.get("verdict") or ""),
            state=trial,
            revision=trial.revision,
            extra=extra,
        )


# --------------------------------------------------------------------------- #
# Module-level conveniences
# --------------------------------------------------------------------------- #
async def inspect_task(store: Any, task_id: str, now: Any = None, **kwargs: Any) -> InspectResult:
    """Single-flight inspect (module-level; see ``TaskStateStore.inspect``)."""
    return await TaskStateStore(store).inspect(task_id, now, **kwargs)


async def create_task_state(store: Any, task_id: str, **kwargs: Any) -> TaskState:
    return await TaskStateStore(store).create_task(task_id, **kwargs)


async def load_task_state(store: Any, task_id: str) -> TaskState | None:
    return await TaskStateStore(store).get(task_id)


async def apply_verdict(store: Any, task_id: str, verdict: Any, **kwargs: Any) -> TaskState:
    return await TaskStateStore(store).apply_verdict(task_id, verdict, **kwargs)


async def replan_task(store: Any, task_id: str, new_steps: Any, **kwargs: Any) -> TaskState:
    return await TaskStateStore(store).replan(task_id, new_steps, **kwargs)


async def record_task_anomaly(store: Any, task_id: str, feedback: Any = "", **kwargs: Any) -> TaskState:
    return await TaskStateStore(store).record_anomaly(task_id, feedback, **kwargs)


async def request_task_stop(
    store: Any, task_id: str, reason: str = "manual_stop", **kwargs: Any
) -> TaskState:
    return await TaskStateStore(store).request_stop(task_id, reason, **kwargs)


async def record_task_report(store: Any, task_id: str, **kwargs: Any) -> TaskState:
    return await TaskStateStore(store).record_report(task_id, **kwargs)


def derive_state(state: TaskState | Mapping[str, Any]) -> dict[str, Any]:
    """Derived read model (current step, progress, counters, report state)."""
    if isinstance(state, InspectResult):
        if state.state is None:
            raise TaskStateError("inspect result has no state")
        return state.state.derived()
    st = state if isinstance(state, TaskState) else TaskState.from_dict(state)
    return st.derived()


def build_dispatch_context(
    state: TaskState | Mapping[str, Any] | InspectResult,
    *,
    step_id: str | None = None,
    max_feedback_chars: int = 2000,
) -> dict[str, Any]:
    """Context package for a worker delegation (docs/358 3.7).

    Contains the goal, acceptance, the current/selected step, its attempt and
    deterministic dispatch key, the retry feedback, and completed steps as
    conclusions/evidence refs only.  Integration helpers pass this to the
    worker instead of stitching free text.
    """
    if isinstance(state, InspectResult):
        if state.state is None:
            raise TaskStateError("inspect result has no state")
        st = state.state
    else:
        st = state if isinstance(state, TaskState) else TaskState.from_dict(state)
    step = _find_step(st, step_id)
    if step is None:
        raise TaskStateError("no step to build a dispatch context for")
    sid = str(step["id"])
    dispatch = step.get("dispatch") if isinstance(step.get("dispatch"), Mapping) else {}
    key = str(dispatch.get("key") or step.get("idempotency_key") or "")
    if str(dispatch.get("step_id") or sid) != sid:
        key = ""
    completed = [
        {
            "id": s["id"],
            "title": s["title"],
            "verdict": s.get("verdict") or "",
            "feedback": _short(s.get("feedback") or "", 300),
            "evidence": copy.deepcopy(s.get("evidence")),
        }
        for s in st.plan
        if s.get("status") == "success"
    ]
    upcoming = [
        {"id": s["id"], "title": s["title"], "status": s.get("status")}
        for s in st.plan
        if s["id"] != sid and s.get("status") in ("pending", "skipped")
    ]
    attempt = int(st.attempts.get(sid, step.get("attempts", 0)) or 0)
    return {
        "task_id": st.task_id,
        "goal": st.goal,
        "acceptance": list(st.acceptance),
        "step": {
            "id": sid,
            "title": step["title"],
            "status": step.get("status"),
            "attempt": attempt,
            "feedback": _short(step.get("feedback") or "", max_feedback_chars),
        },
        "attempt": attempt,
        "dispatch_key": key,
        "idempotency_key": key,
        "last_feedback": _short(st.last_feedback, max_feedback_chars),
        "completed_steps": completed,
        "upcoming_steps": upcoming,
        "progress": st.progress,
        "budget": copy.deepcopy(st.budget),
        "deadline_at": st.deadline_at,
        "permissions": {
            "scope": "follow the task's existing scope/egress/sandbox policy",
            "note": "do not self-certify success; return evidence for independent verification",
        },
        "report_format": {
            "verdict": "pass | retry | replan | failed",
            "feedback": "what was verified or what is still missing",
            "evidence": "deterministic evidence refs (accepted flag / oracle / proof / exit code / file)",
        },
    }
