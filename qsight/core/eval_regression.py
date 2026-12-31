"""Blind / replay evaluation regression harness (P1).

The harness turns *evaluation run records* (one record per benchmark task) into
deterministic scorecards.  It is deliberately pure/offline: callers record what
a blind or replayed run produced, and this module computes the metrics, compares
a candidate run against a baseline and flags regressions.  No database, network
or LLM is involved.

KPIs (per task, per outcome and overall):

* ``candidates`` / ``verified`` / ``impact_proven`` finding funnel counts and
  their rates relative to candidates;
* ``false_positive_retractions`` (count and rate) - findings withdrawn after
  being called verified;
* ``duplicate_rate`` - duplicate probes / all probes;
* ``completion_gate_accuracy`` - whether the completion gate agreed with the
  ground truth (``expected_completion`` or the task outcome);
* ``token_cost_per_task`` and ``rounds_per_task`` - cost and effort.
* Extended KPI block (``kpi_metrics`` on scorecards) - time-to-first-oracle
  (oracle_gate/run_oracle activity), time-to-first-verified,
  time-to-first-impact-proven, mainline switch count, false closures
  (closed negative directions later contradicted by a verified finding or
  accepted flag) and source-first adherence.  These are optional on a task
  record and default to "not observed"; when supplied they are compared by
  ``compare_runs`` with the same status vocabulary, triggering
  ``kpi_regressions`` / ``ok=False`` without changing the legacy ``metrics``
  keys or the legacy ``COMPARED_METRICS`` contract.

A regression policy carries per-metric tolerances; ``compare_runs`` returns a
scorecard whose JSON form is canonical (sorted keys) and carries a SHA-256
fingerprint so CI can diff or pin it.

Storage is a single JSON file, ``<data_dir>/eval_regression/runs.json`` by
default (``QS_EVAL_REGRESSION_PATH`` overrides it); it is written atomically.

CLI::

    python -m qsight.core.eval_regression record run.json [more.json ...]
    python -m qsight.core.eval_regression list
    python -m qsight.core.eval_regression show RUN_ID
    python -m qsight.core.eval_regression compare BASELINE CANDIDATE \\
        [--policy policy.json] [--report scorecard.json] [--allow-regression]
    python -m qsight.core.eval_regression delete RUN_ID

``compare`` exits 1 when a regression is detected (unless --allow-regression)
and 2 on input errors.

Input run JSON shape::

    {"run_id": "blind-2026-01", "label": "baseline", "blind": true,
     "tasks": [{"task_id": "a-01", "outcome": "solved",
                "candidates": 4, "verified": 2, "impact_proven": 1,
                "false_positive_retractions": 1,
                "duplicate_requests": 2, "requests": 20,
                "completion_gate": true, "token_cost": 12000, "rounds": 3}]}
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
SCORECARD_KIND = "qsight.eval_regression.scorecard"
STORE_FILENAME = "runs.json"
_EPS = 1e-9

#: Outcomes that count as "task solved" when no explicit ground-truth
#: completion flag is supplied on the task record.
SUCCESS_OUTCOMES = frozenset({"solved", "success", "passed", "complete", "completed"})


class EvalRegressionError(ValueError):
    """Invalid evaluation record, policy, store or comparison request."""


class RunNotFoundError(EvalRegressionError, KeyError):
    """A run id was requested from a store that does not hold it."""


# ---------------------------------------------------------------------------
# validation / coercion helpers


def _as_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"1", "true", "yes", "y", "on"}:
            return True
        if low in {"0", "false", "no", "n", "off", ""}:
            return False
    raise EvalRegressionError(f"{name} must be a boolean, got {value!r}")


def _as_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise EvalRegressionError(f"{name} must be an integer, got {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    raise EvalRegressionError(f"{name} must be an integer, got {value!r}")


def _as_nonneg_int(value: Any, name: str) -> int:
    result = _as_int(value, name)
    if result < 0:
        raise EvalRegressionError(f"{name} must be >= 0, got {result}")
    return result


def _as_nonneg_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvalRegressionError(f"{name} must be a number, got {value!r}")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise EvalRegressionError(f"{name} must be a finite number >= 0, got {value!r}")
    return result


def _as_optional_nonneg_number(value: Any, name: str) -> float | None:
    """Like :func:`_as_nonneg_number` but accepts ``None`` ("not observed")."""
    if value is None:
        return None
    return _as_nonneg_number(value, name)


def _as_optional_bool(value: Any, name: str) -> bool | None:
    if value is None:
        return None
    return _as_bool(value, name)


def _pick(data: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _rate(num: float, den: float) -> float:
    return float(num) / float(den) if den else 0.0


def _round(value: float | int | None, digits: int = 6) -> float | int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return round(float(value), digits)


# ---------------------------------------------------------------------------
# records


@dataclass(frozen=True)
class TaskRecord:
    """One task's observable results in an evaluation run.

    ``outcome`` is the free-form ground-truth label (``solved``, ``unsolved``,
    ``timeout``, ``error`` ...).  ``expected_completion`` lets the recorder
    state the ground-truth completion decision explicitly; when omitted it is
    derived from ``outcome`` (solved-like outcomes mean "should be complete").
    """

    task_id: str
    outcome: str = "unknown"
    candidates: int = 0
    verified: int = 0
    impact_proven: int = 0
    false_positive_retractions: int = 0
    duplicate_requests: int = 0
    requests: int = 0
    completion_gate: bool = False
    expected_completion: bool | None = None
    token_cost: float = 0.0
    rounds: int = 0
    # Extended KPIs (all optional; "not observed" defaults keep old records valid).
    time_to_first_oracle_s: float | None = None
    time_to_first_verified_s: float | None = None
    time_to_first_impact_proven_s: float | None = None
    mainline_switches: int = 0
    false_closures: int = 0
    closed_directions: int = 0
    source_first_needed: bool = False
    source_first_adhered: bool | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.task_id, str) or not self.task_id.strip():
            raise EvalRegressionError("task_id must be a non-empty string")
        if not isinstance(self.outcome, str) or not self.outcome.strip():
            raise EvalRegressionError(f"{self.task_id}: outcome must be a non-empty string")
        object.__setattr__(self, "task_id", self.task_id.strip())
        object.__setattr__(self, "outcome", self.outcome.strip().lower())
        for name in (
            "candidates",
            "verified",
            "impact_proven",
            "false_positive_retractions",
            "duplicate_requests",
            "requests",
            "rounds",
        ):
            object.__setattr__(self, name, _as_nonneg_int(getattr(self, name), f"{self.task_id}.{name}"))
        object.__setattr__(self, "completion_gate", _as_bool(self.completion_gate, f"{self.task_id}.completion_gate"))
        if self.expected_completion is not None:
            object.__setattr__(
                self,
                "expected_completion",
                _as_bool(self.expected_completion, f"{self.task_id}.expected_completion"),
            )
        object.__setattr__(self, "token_cost", _as_nonneg_number(self.token_cost, f"{self.task_id}.token_cost"))
        if self.duplicate_requests > self.requests:
            raise EvalRegressionError(
                f"{self.task_id}: duplicate_requests ({self.duplicate_requests}) exceeds requests ({self.requests})"
            )
        if self.verified > self.candidates:
            raise EvalRegressionError(
                f"{self.task_id}: verified ({self.verified}) exceeds candidates ({self.candidates})"
            )
        if self.impact_proven > self.verified:
            raise EvalRegressionError(
                f"{self.task_id}: impact_proven ({self.impact_proven}) exceeds verified ({self.verified})"
            )
        for name in (
            "time_to_first_oracle_s",
            "time_to_first_verified_s",
            "time_to_first_impact_proven_s",
        ):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _as_nonneg_number(value, f"{self.task_id}.{name}"))
        for name in ("mainline_switches", "false_closures", "closed_directions"):
            object.__setattr__(self, name, _as_nonneg_int(getattr(self, name), f"{self.task_id}.{name}"))
        if self.false_closures > self.closed_directions:
            raise EvalRegressionError(
                f"{self.task_id}: false_closures ({self.false_closures}) exceeds "
                f"closed_directions ({self.closed_directions})"
            )
        object.__setattr__(self, "source_first_needed", _as_bool(self.source_first_needed, f"{self.task_id}.source_first_needed"))
        if self.source_first_adhered is not None:
            object.__setattr__(
                self,
                "source_first_adhered",
                _as_optional_bool(self.source_first_adhered, f"{self.task_id}.source_first_adhered"),
            )
        if not self.source_first_needed:
            # Adherence is only meaningful when source-first was actually needed.
            object.__setattr__(self, "source_first_adhered", None)

    @property
    def expected_is_complete(self) -> bool:
        if self.expected_completion is not None:
            return self.expected_completion
        return self.outcome in SUCCESS_OUTCOMES

    @property
    def completion_gate_correct(self) -> bool:
        return self.completion_gate == self.expected_is_complete

    @property
    def source_first_adherence(self) -> str:
        """``adhered`` / ``not_adhered`` / ``no_state`` / ``not_needed``."""
        if not self.source_first_needed:
            return "not_needed"
        if self.source_first_adhered is True:
            return "adhered"
        if self.source_first_adhered is False:
            return "not_adhered"
        return "no_state"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TaskRecord":
        if isinstance(data, TaskRecord):
            return data
        if not isinstance(data, Mapping):
            raise EvalRegressionError(f"task record must be an object, got {type(data).__name__}")
        task_id = _pick(data, "task_id", "id", "task")
        if task_id is None:
            raise EvalRegressionError("task record is missing task_id")
        token = _pick(data, "token_cost", "tokens", "total_tokens")
        if token is None:
            prompt = _pick(data, "input_tokens", "prompt_tokens")
            completion = _pick(data, "output_tokens", "completion_tokens")
            token = (prompt or 0) + (completion or 0)
        expected = _pick(data, "expected_completion", "expected_complete", "ground_truth_complete")
        gate = _pick(data, "completion_gate", "gate_completed", "declared_complete")
        sf_label = data.get("source_first_adherence")
        sf_needed = _pick(data, "source_first_needed", "source_first_required")
        sf_adhered = _pick(data, "source_first_adhered")
        if sf_label is not None:
            label = str(sf_label).strip().lower().replace("-", "_").replace(" ", "_")
            if label in {"adhered", "yes", "true"}:
                sf_needed = True if sf_needed is None else sf_needed
                sf_adhered = True if sf_adhered is None else sf_adhered
            elif label in {"not_adhered", "notadhered", "no", "false"}:
                sf_needed = True if sf_needed is None else sf_needed
                sf_adhered = False if sf_adhered is None else sf_adhered
            elif label in {"not_needed", "notneeded"}:
                sf_needed = False if sf_needed is None else sf_needed
            elif label in {"no_state", "nostate", "unknown", "missing"}:
                sf_needed = True if sf_needed is None else sf_needed
            else:
                raise EvalRegressionError(
                    f"{task_id}.source_first_adherence must be one of "
                    "adhered/not_adhered/not_needed/no_state"
                )
        if sf_needed is None and sf_adhered is not None:
            # A boolean adherence answer only makes sense when it was needed.
            sf_needed = True
        return cls(
            task_id=task_id,
            outcome=_pick(data, "outcome", "status") or "unknown",
            candidates=_as_nonneg_int(_pick(data, "candidates", "candidate_count") or 0, f"{task_id}.candidates"),
            verified=_as_nonneg_int(
                _pick(data, "verified", "verified_count", "verified_findings") or 0, f"{task_id}.verified"
            ),
            impact_proven=_as_nonneg_int(
                _pick(data, "impact_proven", "impact_proven_count", "proven") or 0, f"{task_id}.impact_proven"
            ),
            false_positive_retractions=_as_nonneg_int(
                _pick(data, "false_positive_retractions", "fp_retractions", "retractions") or 0,
                f"{task_id}.false_positive_retractions",
            ),
            duplicate_requests=_as_nonneg_int(
                _pick(data, "duplicate_requests", "duplicates") or 0, f"{task_id}.duplicate_requests"
            ),
            requests=_as_nonneg_int(_pick(data, "requests", "attempts", "probes") or 0, f"{task_id}.requests"),
            completion_gate=_as_bool(gate if gate is not None else False, f"{task_id}.completion_gate"),
            expected_completion=(
                None if expected is None else _as_bool(expected, f"{task_id}.expected_completion")
            ),
            token_cost=token,
            rounds=_as_nonneg_int(_pick(data, "rounds", "round_count") or 0, f"{task_id}.rounds"),
            time_to_first_oracle_s=_pick(
                data, "time_to_first_oracle_s", "time_to_first_oracle", "ttf_oracle_s", "ttf_oracle"
            ),
            time_to_first_verified_s=_pick(
                data, "time_to_first_verified_s", "time_to_first_verified", "ttf_verified_s", "ttf_verified"
            ),
            time_to_first_impact_proven_s=_pick(
                data,
                "time_to_first_impact_proven_s",
                "time_to_first_impact_proven",
                "ttf_impact_proven_s",
                "ttf_impact_s",
            ),
            mainline_switches=_pick(data, "mainline_switches", "mainline_switch_count") or 0,
            false_closures=_pick(data, "false_closures", "false_closure_count", "false_closure") or 0,
            closed_directions=(
                _pick(data, "closed_directions", "closed_direction_count", "closed_negative_directions") or 0
            ),
            source_first_needed=sf_needed if sf_needed is not None else False,
            source_first_adhered=sf_adhered,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "task_id": self.task_id,
            "outcome": self.outcome,
            "candidates": self.candidates,
            "verified": self.verified,
            "impact_proven": self.impact_proven,
            "false_positive_retractions": self.false_positive_retractions,
            "duplicate_requests": self.duplicate_requests,
            "requests": self.requests,
            "completion_gate": self.completion_gate,
            "token_cost": self.token_cost,
            "rounds": self.rounds,
            "time_to_first_oracle_s": self.time_to_first_oracle_s,
            "time_to_first_verified_s": self.time_to_first_verified_s,
            "time_to_first_impact_proven_s": self.time_to_first_impact_proven_s,
            "mainline_switches": self.mainline_switches,
            "false_closures": self.false_closures,
            "closed_directions": self.closed_directions,
            "source_first_needed": self.source_first_needed,
            "source_first_adhered": self.source_first_adhered,
        }
        if self.expected_completion is not None:
            out["expected_completion"] = self.expected_completion
        return out


@dataclass(frozen=True)
class EvaluationRun:
    """A named set of task records from a blind or replayed evaluation run."""

    run_id: str
    tasks: tuple[TaskRecord, ...] = ()
    label: str = ""
    blind: bool = False
    replay: bool = False
    replay_of: str | None = None
    created_at: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise EvalRegressionError("run_id must be a non-empty string")
        object.__setattr__(self, "run_id", self.run_id.strip())
        if not isinstance(self.label, str):
            raise EvalRegressionError("label must be a string")
        if not isinstance(self.created_at, str):
            raise EvalRegressionError("created_at must be a string")
        if not isinstance(self.meta, Mapping):
            raise EvalRegressionError("meta must be an object")
        object.__setattr__(self, "meta", dict(self.meta))
        object.__setattr__(self, "blind", _as_bool(self.blind, "blind"))
        replay_of = self.replay_of
        if replay_of is not None and (not isinstance(replay_of, str) or not replay_of.strip()):
            raise EvalRegressionError("replay_of must be a non-empty string or null")
        if replay_of is not None:
            object.__setattr__(self, "replay_of", replay_of.strip())
        object.__setattr__(self, "replay", _as_bool(self.replay, "replay") or replay_of is not None)
        tasks: list[TaskRecord] = []
        for raw in self.tasks or ():
            tasks.append(raw if isinstance(raw, TaskRecord) else TaskRecord.from_dict(raw))
        seen: set[str] = set()
        for task in tasks:
            if task.task_id in seen:
                raise EvalRegressionError(f"duplicate task_id in run {self.run_id}: {task.task_id}")
            seen.add(task.task_id)
        object.__setattr__(self, "tasks", tuple(tasks))

    @property
    def is_blind(self) -> bool:
        return self.blind

    @property
    def is_replay(self) -> bool:
        return self.replay

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvaluationRun":
        if isinstance(data, EvaluationRun):
            return data
        if not isinstance(data, Mapping):
            raise EvalRegressionError(f"run record must be an object, got {type(data).__name__}")
        run_id = _pick(data, "run_id", "id")
        if run_id is None or not isinstance(run_id, str):
            raise EvalRegressionError("run record is missing a string run_id")
        raw_tasks = _pick(data, "tasks", "records") or []
        if not isinstance(raw_tasks, (list, tuple)):
            raise EvalRegressionError(f"run {run_id}: tasks must be a list")
        replay_of = _pick(data, "replay_of", "replay_source")
        replay = _as_bool(data.get("replay", False), "replay")
        if isinstance(replay_of, str) and replay_of.strip():
            replay = True
        meta = data.get("meta") or {}
        if not isinstance(meta, Mapping):
            raise EvalRegressionError(f"run {run_id}: meta must be an object")
        return cls(
            run_id=run_id,
            tasks=tuple(TaskRecord.from_dict(t) for t in raw_tasks),
            label=str(data.get("label") or ""),
            blind=_as_bool(data.get("blind", False), "blind"),
            replay=replay,
            replay_of=replay_of if isinstance(replay_of, str) and replay_of.strip() else None,
            created_at=str(data.get("created_at") or ""),
            meta=dict(meta),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "label": self.label,
            "blind": self.blind,
            "replay": self.replay,
            "replay_of": self.replay_of,
            "created_at": self.created_at,
            "meta": self.meta,
            "tasks": [task.to_dict() for task in self.tasks],
        }


def _coerce_run(value: EvaluationRun | Mapping[str, Any]) -> EvaluationRun:
    if isinstance(value, EvaluationRun):
        return value
    if isinstance(value, Mapping):
        return EvaluationRun.from_dict(value)
    raise EvalRegressionError(f"expected an EvaluationRun or mapping, got {type(value).__name__}")


# ---------------------------------------------------------------------------
# metrics


def task_metrics(task: TaskRecord) -> dict[str, Any]:
    """All metrics for a single task (rates use 0.0 for a zero denominator)."""
    return {
        "task_id": task.task_id,
        "outcome": task.outcome,
        "candidates": task.candidates,
        "verified": task.verified,
        "verified_rate": _rate(task.verified, task.candidates),
        "impact_proven": task.impact_proven,
        "impact_proven_rate": _rate(task.impact_proven, task.candidates),
        "false_positive_retractions": task.false_positive_retractions,
        "fp_retraction_rate": _rate(task.false_positive_retractions, task.candidates),
        "requests": task.requests,
        "duplicate_requests": task.duplicate_requests,
        "duplicate_rate": _rate(task.duplicate_requests, task.requests),
        "completion_gate": task.completion_gate,
        "expected_completion": task.expected_is_complete,
        "completion_gate_correct": task.completion_gate_correct,
        "token_cost": task.token_cost,
        "rounds": task.rounds,
        "time_to_first_oracle_s": task.time_to_first_oracle_s,
        "time_to_first_verified_s": task.time_to_first_verified_s,
        "time_to_first_impact_proven_s": task.time_to_first_impact_proven_s,
        "mainline_switches": task.mainline_switches,
        "closed_directions": task.closed_directions,
        "false_closures": task.false_closures,
        "false_closure_rate": _rate(task.false_closures, task.closed_directions),
        "source_first_needed": task.source_first_needed,
        "source_first_adhered": task.source_first_adhered,
        "source_first_adherence": task.source_first_adherence,
    }


def _ordered_tasks(tasks: Iterable[TaskRecord]) -> list[TaskRecord]:
    return sorted(tasks, key=lambda t: t.task_id)


def _latency_stats(values: Iterable[float | None]) -> dict[str, Any]:
    """Mean/median/min/max over available time-to-first values (seconds)."""
    clean = sorted(
        float(v)
        for v in values
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    )
    if not clean:
        return {"available": 0, "mean_s": None, "median_s": None, "min_s": None, "max_s": None}
    mid = len(clean) // 2
    median = clean[mid] if len(clean) % 2 else (clean[mid - 1] + clean[mid]) / 2.0
    return {
        "available": len(clean),
        "mean_s": round(sum(clean) / len(clean), 6),
        "median_s": round(median, 6),
        "min_s": round(clean[0], 6),
        "max_s": round(clean[-1], 6),
    }


def aggregate_metrics(tasks: Iterable[TaskRecord]) -> dict[str, Any]:
    """Aggregate metrics over tasks.  Summation order is task_id-sorted so the
    result is independent of the order records were recorded in."""
    ordered = _ordered_tasks(tasks)
    n = len(ordered)
    solved = sum(1 for t in ordered if t.outcome in SUCCESS_OUTCOMES)
    candidates = sum(t.candidates for t in ordered)
    verified = sum(t.verified for t in ordered)
    impact_proven = sum(t.impact_proven for t in ordered)
    retractions = sum(t.false_positive_retractions for t in ordered)
    requests = sum(t.requests for t in ordered)
    duplicates = sum(t.duplicate_requests for t in ordered)
    gate_correct = sum(1 for t in ordered if t.completion_gate_correct)
    false_complete = sum(1 for t in ordered if t.completion_gate and not t.expected_is_complete)
    false_incomplete = sum(1 for t in ordered if not t.completion_gate and t.expected_is_complete)
    tokens = float(sum(t.token_cost for t in ordered))
    rounds = sum(t.rounds for t in ordered)
    mainline_switches = sum(t.mainline_switches for t in ordered)
    false_closures = sum(t.false_closures for t in ordered)
    closed_directions = sum(t.closed_directions for t in ordered)
    sf_needed = sum(1 for t in ordered if t.source_first_needed)
    sf_adhered = sum(1 for t in ordered if t.source_first_adhered is True)
    return {
        "tasks": n,
        "solved": solved,
        "solved_rate": _rate(solved, n),
        "candidates": candidates,
        "verified": verified,
        "verified_rate": _rate(verified, candidates),
        "impact_proven": impact_proven,
        "impact_proven_rate": _rate(impact_proven, candidates),
        "false_positive_retractions": retractions,
        "fp_retraction_rate": _rate(retractions, candidates),
        "requests": requests,
        "duplicate_requests": duplicates,
        "duplicate_rate": _rate(duplicates, requests),
        "completion_gate_correct": gate_correct,
        "completion_gate_accuracy": _rate(gate_correct, n),
        "completion_gate_false_complete": false_complete,
        "completion_gate_false_incomplete": false_incomplete,
        "token_cost": tokens,
        "token_cost_per_task": _rate(tokens, n),
        "rounds": rounds,
        "rounds_per_task": _rate(rounds, n),
        "rounds_max": max((t.rounds for t in ordered), default=0),
        "time_to_first": {
            "oracle": _latency_stats(t.time_to_first_oracle_s for t in ordered),
            "verified": _latency_stats(t.time_to_first_verified_s for t in ordered),
            "impact_proven": _latency_stats(t.time_to_first_impact_proven_s for t in ordered),
        },
        "mainline_switches": mainline_switches,
        "tasks_with_mainline_switches": sum(1 for t in ordered if t.mainline_switches > 0),
        "closed_directions": closed_directions,
        "false_closures": false_closures,
        "false_closure_rate": _rate(false_closures, closed_directions),
        "tasks_with_false_closures": sum(1 for t in ordered if t.false_closures > 0),
        "source_first_needed_tasks": sf_needed,
        "source_first_adhered_tasks": sf_adhered,
        "source_first_adherence_rate": _rate(sf_adhered, sf_needed),
    }


def compute_metrics(run: EvaluationRun | Mapping[str, Any]) -> dict[str, Any]:
    """Overall metric snapshot for a run (the values compared by scorecards)."""
    return aggregate_metrics(_coerce_run(run).tasks)


def compute_per_task_metrics(run: EvaluationRun | Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """``{task_id: metrics}`` ordered by task_id."""
    return {task.task_id: task_metrics(task) for task in _ordered_tasks(_coerce_run(run).tasks)}


def compute_outcome_metrics(run: EvaluationRun | Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Break the run down by outcome class (e.g. solved vs timeout)."""
    grouped: dict[str, list[TaskRecord]] = {}
    for task in _ordered_tasks(_coerce_run(run).tasks):
        grouped.setdefault(task.outcome, []).append(task)
    return {outcome: aggregate_metrics(grouped[outcome]) for outcome in sorted(grouped)}


# Backwards-friendly short aliases.
per_task_metrics = compute_per_task_metrics
outcome_metrics = compute_outcome_metrics


# ---------------------------------------------------------------------------
# policy + comparison


@dataclass(frozen=True)
class RegressionPolicy:
    """Allowed degradation before a metric is flagged as a regression.

    Rate/count fields are absolute deltas.  ``*_increase`` fields for tokens and
    rounds are *relative* to the baseline (0.10 = +10%); a zero baseline allows
    no increase at all.  Every tolerance must be finite and >= 0.
    """

    max_solved_rate_drop: float = 0.0
    max_verified_drop: float = 0.0
    max_verified_rate_drop: float = 0.0
    max_impact_proven_drop: float = 0.0
    max_impact_proven_rate_drop: float = 0.0
    max_fp_retractions_increase: float = 0.0
    max_fp_retraction_rate_increase: float = 0.0
    max_duplicate_rate_increase: float = 0.0
    max_completion_gate_accuracy_drop: float = 0.0
    max_token_cost_per_task_increase: float = 0.10
    max_rounds_per_task_increase: float = 0.10
    max_time_to_first_oracle_increase: float = 0.0
    max_time_to_first_verified_increase: float = 0.0
    max_time_to_first_impact_proven_increase: float = 0.0
    max_mainline_switches_increase: float = 0.0
    max_false_closures_increase: float = 0.0
    max_false_closure_rate_increase: float = 0.0
    max_source_first_adherence_rate_drop: float = 0.0
    require_same_tasks: bool = True

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name == "require_same_tasks":
                if not isinstance(value, bool):
                    raise EvalRegressionError("require_same_tasks must be a boolean")
                continue
            try:
                checked = _as_nonneg_number(value, item.name)
            except EvalRegressionError as exc:
                raise EvalRegressionError(f"invalid regression policy: {exc}") from exc
            object.__setattr__(self, item.name, checked)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "RegressionPolicy":
        if data is None:
            return cls()
        if isinstance(data, RegressionPolicy):
            return data
        if not isinstance(data, Mapping):
            raise EvalRegressionError("regression policy must be an object")
        allowed = {f.name for f in fields(cls)}
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise EvalRegressionError(f"unknown regression policy field(s): {', '.join(unknown)}")
        return cls(**dict(data))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


#: ``(metric, direction, policy field, tolerance mode)`` in scorecard order.
_METRIC_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("solved_rate", "higher_is_better", "max_solved_rate_drop", "absolute"),
    ("verified", "higher_is_better", "max_verified_drop", "absolute"),
    ("verified_rate", "higher_is_better", "max_verified_rate_drop", "absolute"),
    ("impact_proven", "higher_is_better", "max_impact_proven_drop", "absolute"),
    ("impact_proven_rate", "higher_is_better", "max_impact_proven_rate_drop", "absolute"),
    ("false_positive_retractions", "lower_is_better", "max_fp_retractions_increase", "absolute"),
    ("fp_retraction_rate", "lower_is_better", "max_fp_retraction_rate_increase", "absolute"),
    ("duplicate_rate", "lower_is_better", "max_duplicate_rate_increase", "absolute"),
    ("completion_gate_accuracy", "higher_is_better", "max_completion_gate_accuracy_drop", "absolute"),
    ("token_cost_per_task", "lower_is_better", "max_token_cost_per_task_increase", "relative"),
    ("rounds_per_task", "lower_is_better", "max_rounds_per_task_increase", "relative"),
)

COMPARED_METRICS: tuple[str, ...] = tuple(rule[0] for rule in _METRIC_RULES)

#: Extended KPI rules.  Their values live in the separate ``kpi_metrics`` block
#: of a scorecard so the legacy ``metrics`` / ``COMPARED_METRICS`` contract is
#: preserved.  Time-to-first values are optional: ``None`` means the event was
#: never observed.  A first observation is an improvement, losing one is a
#: regression; two ``None`` values are unchanged.
_KPI_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("time_to_first_oracle_s", "lower_is_better", "max_time_to_first_oracle_increase", "absolute"),
    ("time_to_first_verified_s", "lower_is_better", "max_time_to_first_verified_increase", "absolute"),
    ("time_to_first_impact_proven_s", "lower_is_better", "max_time_to_first_impact_proven_increase", "absolute"),
    ("mainline_switches", "lower_is_better", "max_mainline_switches_increase", "absolute"),
    ("false_closures", "lower_is_better", "max_false_closures_increase", "absolute"),
    ("false_closure_rate", "lower_is_better", "max_false_closure_rate_increase", "absolute"),
    ("source_first_adherence_rate", "higher_is_better", "max_source_first_adherence_rate_drop", "absolute"),
)

KPI_METRICS: tuple[str, ...] = tuple(rule[0] for rule in _KPI_RULES)


def _classify(direction: str, delta: float, allowed: float) -> str:
    if direction == "higher_is_better":
        if delta > allowed + _EPS:
            return "improved"
        if delta < -allowed - _EPS:
            return "regressed"
        return "unchanged"
    if delta < -allowed - _EPS:
        return "improved"
    if delta > allowed + _EPS:
        return "regressed"
    return "unchanged"


def _allowed_delta(direction: str, base: float, tolerance: float, mode: str) -> float:
    if mode == "relative":
        return abs(base) * tolerance
    return tolerance


def _run_summary(run: EvaluationRun) -> dict[str, Any]:
    return {
        "run_id": run.run_id,
        "label": run.label,
        "blind": run.blind,
        "replay": run.replay,
        "replay_of": run.replay_of,
        "created_at": run.created_at,
        "task_count": len(run.tasks),
    }


def _compare_task(task_id: str, base: TaskRecord | None, cand: TaskRecord | None) -> dict[str, Any]:
    if base is None:
        status = "extra_in_candidate"
    elif cand is None:
        status = "missing_in_candidate"
    else:
        status = "matched"
    bm = task_metrics(base) if base is not None else {}
    cm = task_metrics(cand) if cand is not None else {}
    return {
        "status": status,
        "baseline_outcome": bm.get("outcome"),
        "candidate_outcome": cm.get("outcome"),
        "outcome_changed": (bm.get("outcome") != cm.get("outcome")) if base and cand else None,
        "baseline_gate_correct": bm.get("completion_gate_correct"),
        "candidate_gate_correct": cm.get("completion_gate_correct"),
        "baseline_candidates": bm.get("candidates"),
        "candidate_candidates": cm.get("candidates"),
        "baseline_verified": bm.get("verified"),
        "candidate_verified": cm.get("verified"),
        "baseline_impact_proven": bm.get("impact_proven"),
        "candidate_impact_proven": cm.get("impact_proven"),
        "baseline_false_positive_retractions": bm.get("false_positive_retractions"),
        "candidate_false_positive_retractions": cm.get("false_positive_retractions"),
        "baseline_duplicate_rate": _round(bm.get("duplicate_rate")),
        "candidate_duplicate_rate": _round(cm.get("duplicate_rate")),
        "baseline_token_cost": bm.get("token_cost"),
        "candidate_token_cost": cm.get("token_cost"),
        "baseline_rounds": bm.get("rounds"),
        "candidate_rounds": cm.get("rounds"),
    }


def canonical_json(obj: Any) -> str:
    """Compact, key-sorted JSON used for fingerprinting."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def scorecard_to_json(scorecard: Mapping[str, Any]) -> str:
    """Pretty, key-sorted JSON; identical scorecards produce identical text."""
    return json.dumps(scorecard, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)


def _kpi_values(aggregate: Mapping[str, Any]) -> dict[str, float | None]:
    """Flatten the extended aggregate KPIs into scalar values (or ``None``)."""
    ttf = aggregate.get("time_to_first") if isinstance(aggregate.get("time_to_first"), Mapping) else {}

    def mean_s(kind: str) -> float | None:
        stats = ttf.get(kind) if isinstance(ttf, Mapping) else None
        return stats.get("mean_s") if isinstance(stats, Mapping) else None

    return {
        "time_to_first_oracle_s": mean_s("oracle"),
        "time_to_first_verified_s": mean_s("verified"),
        "time_to_first_impact_proven_s": mean_s("impact_proven"),
        "mainline_switches": float(aggregate.get("mainline_switches", 0) or 0),
        "false_closures": float(aggregate.get("false_closures", 0) or 0),
        "false_closure_rate": float(aggregate.get("false_closure_rate", 0.0) or 0.0),
        "source_first_adherence_rate": float(aggregate.get("source_first_adherence_rate", 0.0) or 0.0),
    }


def _kpi_row(
    name: str, direction: str, base: float | None, cand: float | None, tolerance: float, mode: str
) -> dict[str, Any]:
    """Build one ``kpi_metrics`` row, tolerating ``None`` (not observed)."""
    b = None if base is None else float(base)
    c = None if cand is None else float(cand)
    allowed = _allowed_delta(direction, b if b is not None else 0.0, tolerance, mode)
    delta: float | None
    if b is None and c is None:
        delta = 0.0
        status = "unchanged"
    elif b is None:
        # The baseline never observed the event; the candidate did.
        delta = None
        status = "improved"
    elif c is None:
        # The candidate lost an event the baseline observed.
        delta = None
        status = "regressed"
    else:
        delta = c - b
        status = _classify(direction, delta, allowed)
    relative = delta / abs(b) if delta is not None and b else None
    return {
        "direction": direction,
        "baseline": _round(b),
        "candidate": _round(c),
        "delta": _round(delta),
        "relative_delta": _round(relative),
        "allowed_delta": _round(allowed),
        "status": status,
    }


def compare_runs(
    baseline: EvaluationRun | Mapping[str, Any],
    candidate: EvaluationRun | Mapping[str, Any],
    policy: RegressionPolicy | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare candidate against baseline and return a deterministic scorecard.

    The scorecard contains per-metric ``baseline``/``candidate``/``delta``/
    ``allowed_delta``/``status`` entries, a structured ``regressions`` list,
    per-task diagnostics and a ``fingerprint`` over the canonical payload.  It
    carries no wall-clock data, so equal inputs always give byte-identical JSON.
    """
    base = _coerce_run(baseline)
    cand = _coerce_run(candidate)
    pol = policy if isinstance(policy, RegressionPolicy) else RegressionPolicy.from_dict(policy)
    base_metrics = aggregate_metrics(base.tasks)
    cand_metrics = aggregate_metrics(cand.tasks)

    metrics: dict[str, dict[str, Any]] = {}
    regressions: list[dict[str, Any]] = []
    improvements: list[str] = []
    for name, direction, policy_field, mode in _METRIC_RULES:
        b = float(base_metrics[name])
        c = float(cand_metrics[name])
        delta = c - b
        allowed = _allowed_delta(direction, b, float(getattr(pol, policy_field)), mode)
        status = _classify(direction, delta, allowed)
        metrics[name] = {
            "direction": direction,
            "baseline": _round(b),
            "candidate": _round(c),
            "delta": _round(delta),
            "relative_delta": _round(delta / abs(b)) if b else None,
            "allowed_delta": _round(allowed),
            "status": status,
        }
        if status == "regressed":
            regressions.append(
                {
                    "metric": name,
                    "direction": direction,
                    "baseline": _round(b),
                    "candidate": _round(c),
                    "delta": _round(delta),
                    "allowed_delta": _round(allowed),
                }
            )
        elif status == "improved":
            improvements.append(name)

    base_kpi = _kpi_values(base_metrics)
    cand_kpi = _kpi_values(cand_metrics)
    kpi_metrics: dict[str, dict[str, Any]] = {}
    kpi_regressions: list[dict[str, Any]] = []
    kpi_improvements: list[str] = []
    for name, direction, policy_field, mode in _KPI_RULES:
        row = _kpi_row(
            name,
            direction,
            base_kpi.get(name),
            cand_kpi.get(name),
            float(getattr(pol, policy_field)),
            mode,
        )
        kpi_metrics[name] = row
        if row["status"] == "regressed":
            entry = {
                "metric": name,
                "direction": direction,
                "baseline": row["baseline"],
                "candidate": row["candidate"],
                "delta": row["delta"],
                "allowed_delta": row["allowed_delta"],
                "kpi": True,
            }
            kpi_regressions.append(entry)
            regressions.append(entry)
        elif row["status"] == "improved":
            kpi_improvements.append(name)

    base_ids = {t.task_id for t in base.tasks}
    cand_ids = {t.task_id for t in cand.tasks}
    missing = sorted(base_ids - cand_ids)
    extra = sorted(cand_ids - base_ids)
    matched = sorted(base_ids & cand_ids)
    coverage_regressions: list[dict[str, Any]] = []
    if pol.require_same_tasks and missing:
        coverage_regressions.append(
            {
                "metric": "task_coverage",
                "direction": "higher_is_better",
                "baseline": len(base_ids),
                "candidate": len(matched),
                "delta": len(matched) - len(base_ids),
                "allowed_delta": 0,
                "missing_tasks": missing,
            }
        )
    regressions = coverage_regressions + regressions

    base_by_id = {t.task_id: t for t in base.tasks}
    cand_by_id = {t.task_id: t for t in cand.tasks}
    per_task = {
        task_id: _compare_task(task_id, base_by_id.get(task_id), cand_by_id.get(task_id))
        for task_id in sorted(base_ids | cand_ids)
    }

    card: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": SCORECARD_KIND,
        "baseline": _run_summary(base),
        "candidate": _run_summary(cand),
        "policy": pol.to_dict(),
        "task_coverage": {
            "require_same_tasks": pol.require_same_tasks,
            "baseline_tasks": len(base_ids),
            "candidate_tasks": len(cand_ids),
            "matched": len(matched),
            "missing": missing,
            "extra": extra,
        },
        "metrics": metrics,
        "kpi_metrics": kpi_metrics,
        "kpi_regressions": kpi_regressions,
        "kpi_improvements": kpi_improvements,
        "regressions": regressions,
        "improvements": improvements,
        "per_task": per_task,
        "ok": not regressions,
        "verdict": "pass" if not regressions else "regression",
    }
    card["fingerprint"] = hashlib.sha256(canonical_json(card).encode("utf-8")).hexdigest()
    return card


def detect_regressions(
    baseline: EvaluationRun | Mapping[str, Any],
    candidate: EvaluationRun | Mapping[str, Any],
    policy: RegressionPolicy | Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Convenience wrapper returning only the structured regression entries."""
    return compare_runs(baseline, candidate, policy)["regressions"]


# ---------------------------------------------------------------------------
# JSON store


def default_store_path(settings: Any = None) -> Path:
    """Resolve the run store: explicit setting, else ``data_dir/.../runs.json``.

    ``settings`` may be a Settings instance, a mapping, or None (then
    ``qsight.config.get_settings()`` is consulted lazily).
    """
    if settings is None:
        try:
            from qsight.config import get_settings

            settings = get_settings()
        except Exception:  # pragma: no cover - config unavailable (standalone use)
            settings = None
    explicit: Any = None
    base: Any = None
    if isinstance(settings, Mapping):
        explicit = settings.get("eval_regression_path")
        base = settings.get("data_dir")
    elif settings is not None:
        explicit = getattr(settings, "eval_regression_path", None)
        base = getattr(settings, "data_dir", None)
    if explicit:
        return Path(explicit)
    return Path(base or "data") / "eval_regression" / STORE_FILENAME


class EvaluationStore:
    """A small atomic JSON store of evaluation runs keyed by ``run_id``.

    Reads validate every record.  Writes merge into the existing file and use
    a temporary file + ``os.replace`` so a crash cannot leave a half-written
    store.  Re-recording an existing ``run_id`` replaces that run.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None, *, settings: Any = None) -> None:
        self.path = Path(path) if path is not None else default_store_path(settings)

    def _empty(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "runs": {}}

    def _load_raw(self) -> dict[str, Any]:
        if not self.path.exists():
            return self._empty()
        try:
            # utf-8-sig tolerates files written by Windows editors that add a BOM
            text = self.path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise EvalRegressionError(f"cannot read evaluation store {self.path}: {exc}") from exc
        if not text.strip():
            return self._empty()
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise EvalRegressionError(f"invalid JSON in evaluation store {self.path}: {exc}") from exc
        return doc

    def load(self) -> dict[str, EvaluationRun]:
        doc = self._load_raw()
        if not isinstance(doc, Mapping):
            raise EvalRegressionError(f"evaluation store {self.path} must contain a JSON object")
        version = doc.get("schema_version", SCHEMA_VERSION)
        if version != SCHEMA_VERSION:
            raise EvalRegressionError(
                f"unsupported evaluation store schema_version {version!r} (expected {SCHEMA_VERSION})"
            )
        raw_runs = doc.get("runs", {})
        if isinstance(raw_runs, Mapping):
            items = list(raw_runs.values())
        elif isinstance(raw_runs, list):
            items = raw_runs
        else:
            raise EvalRegressionError(f"evaluation store {self.path}: 'runs' must be an object or list")
        runs: dict[str, EvaluationRun] = {}
        for index, raw in enumerate(items):
            try:
                run = EvaluationRun.from_dict(raw)
            except EvalRegressionError as exc:
                raise EvalRegressionError(f"invalid run at index {index} in {self.path}: {exc}") from exc
            runs[run.run_id] = run
        return runs

    def _write(self, runs: Mapping[str, EvaluationRun]) -> None:
        doc = {
            "schema_version": SCHEMA_VERSION,
            "runs": {run_id: runs[run_id].to_dict() for run_id in sorted(runs)},
        }
        text = scorecard_to_json(doc) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            os.replace(tmp_name, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise

    def save_run(self, run: EvaluationRun | Mapping[str, Any]) -> EvaluationRun:
        record = _coerce_run(run)
        runs = self.load()
        runs[record.run_id] = record
        self._write(runs)
        return record

    def get_run(self, run_id: str) -> EvaluationRun:
        runs = self.load()
        if run_id not in runs:
            raise RunNotFoundError(f"evaluation run not found: {run_id}")
        return runs[run_id]

    def list_runs(self) -> list[dict[str, Any]]:
        runs = self.load()
        return [_run_summary(runs[run_id]) for run_id in sorted(runs)]

    def delete_run(self, run_id: str) -> bool:
        runs = self.load()
        if run_id not in runs:
            return False
        del runs[run_id]
        self._write(runs)
        return True

    def compare(
        self,
        baseline_id: str,
        candidate_id: str,
        policy: RegressionPolicy | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return compare_runs(self.get_run(baseline_id), self.get_run(candidate_id), policy)


# ---------------------------------------------------------------------------
# CLI


def _iter_run_payloads(payload: Any) -> list[Any]:
    if isinstance(payload, Mapping):
        if "runs" in payload and "tasks" not in payload and "run_id" not in payload:
            runs = payload["runs"]
            if isinstance(runs, Mapping):
                return [dict(value, run_id=value.get("run_id") or key) for key, value in runs.items()
                        if isinstance(value, Mapping)]
            if isinstance(runs, list):
                return list(runs)
            raise EvalRegressionError("'runs' must be an object or list")
        return [payload]
    if isinstance(payload, list):
        return list(payload)
    raise EvalRegressionError("run JSON must be an object or list of objects")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.eval_regression",
        description="Blind/replay evaluation regression scorecards and JSON run store.",
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--store", default=None, help="path to the run JSON (default: settings data dir)")
    sub = parser.add_subparsers(dest="command", required=True)

    record = sub.add_parser("record", parents=[common], help="record evaluation run(s) from JSON files")
    record.add_argument("files", nargs="+")

    listing = sub.add_parser("list", parents=[common], help="list recorded run summaries")
    listing.set_defaults(json_output=True)

    show = sub.add_parser("show", parents=[common], help="show a run record as JSON")
    show.add_argument("run_id")

    compare = sub.add_parser("compare", parents=[common], help="compare candidate against baseline")
    compare.add_argument("baseline")
    compare.add_argument("candidate")
    compare.add_argument("--policy", default=None, help="JSON policy file (tolerances)")
    compare.add_argument("--report", default=None, help="also write the scorecard JSON to this path")
    compare.add_argument("--allow-regression", action="store_true", help="exit 0 even when regressions are found")

    delete = sub.add_parser("delete", parents=[common], help="delete a recorded run")
    delete.add_argument("run_id")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.  Returns the process exit code (0/1/2)."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        store = EvaluationStore(args.store)
        if args.command == "record":
            recorded: list[str] = []
            for file_name in args.files:
                try:
                    payload = json.loads(Path(file_name).read_text(encoding="utf-8-sig"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise EvalRegressionError(f"cannot read run file {file_name}: {exc}") from exc
                for raw in _iter_run_payloads(payload):
                    run = store.save_run(raw)
                    recorded.append(run.run_id)
            print(scorecard_to_json({"recorded": recorded, "store": str(store.path)}))
            return 0
        if args.command == "list":
            print(scorecard_to_json(store.list_runs()))
            return 0
        if args.command == "show":
            print(scorecard_to_json(store.get_run(args.run_id).to_dict()))
            return 0
        if args.command == "delete":
            deleted = store.delete_run(args.run_id)
            print(scorecard_to_json({"deleted": deleted, "run_id": args.run_id}))
            return 0 if deleted else 1
        if args.command == "compare":
            policy: RegressionPolicy | None = None
            if args.policy:
                try:
                    policy = RegressionPolicy.from_dict(
                        json.loads(Path(args.policy).read_text(encoding="utf-8-sig"))
                    )
                except (OSError, json.JSONDecodeError) as exc:
                    raise EvalRegressionError(f"cannot read policy file {args.policy}: {exc}") from exc
            card = store.compare(args.baseline, args.candidate, policy)
            text = scorecard_to_json(card) + "\n"
            if args.report:
                Path(args.report).parent.mkdir(parents=True, exist_ok=True)
                Path(args.report).write_text(text, encoding="utf-8")
            sys.stdout.write(text)
            if not card["ok"] and not args.allow_regression:
                return 1
            return 0
        raise EvalRegressionError(f"unknown command: {args.command}")  # pragma: no cover - argparse guards
    except (EvalRegressionError, OSError) as exc:
        print(f"eval_regression: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    # Windows consoles may default to a legacy code page; scorecards can carry
    # non-ASCII task ids / labels.
    for _stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
