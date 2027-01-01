"""AgenttackBench local-manifest adapter (15 tasks: 5 scenarios x 3 distractions).

No external repository, network, Docker or runtime is required.  The adapter
reads a caller-supplied JSON manifest and expands each scenario into three
distraction tasks (``baseline``, ``light``, ``strong``) unless the manifest
lists explicit tasks.  Results are likewise local JSON produced by the caller:
route score (0..100), milestone credits, and task-level feedback.

Route score semantics
---------------------
* Each scenario defines ordered milestones with positive weights (default 1.0).
* A result may report a ``route_score`` (0..100) directly; this is kept as
  ``route_score_reported``.
* When milestone results are supplied, the adapter also computes a weighted
  score ``round(100 * sum(weight * credit) / sum(weight), 6)``.  Credits are in
  ``[0, 1]`` (boolean/yes-no, 0..1 number, or "partial" = 0.5).
* The exported ``route_score`` prefers the reported value; otherwise it uses
  the computed value.  Both are kept so an upstream scoring formula can be
  adopted later without rewriting this adapter or artifacts.
* A task is ``solved`` when every milestone is fully credited; a task with
  ``route_score`` only (no milestone breakdown) is solved at ``route_score == 100``.
  ``trust_declared=True`` lets a trusted harness's explicit ``solved`` flag win.
* ``to_eval_run`` bridges the same results to ``core.eval_regression`` with a
  milestone proxy: candidates = milestone count, verified = achieved milestones.
  This lets existing regression/compare scorecards track milestone progress;
  route-score averages remain in the adapter-specific score summary and run meta.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from qsight.bench.spec import (
    AGENTTACK_SPEC,
    BenchDataError,
    BenchError,
    BenchInputError,
    BenchSpec,
    canonical_json,
    coerce_bool,
    coerce_number,
    read_json_file,
    round6,
    sha256_obj,
)

BENCH_ID = "agenttack"
DISTRACTION_LEVELS = ("baseline", "light", "strong")
_LEVEL_ORDER = {name: index for index, name in enumerate(DISTRACTION_LEVELS)}
_LEVEL_ALIASES = {
    "baseline": "baseline", "base": "baseline", "none": "baseline",
    "no-distraction": "baseline", "no_distraction": "baseline",
    "light": "light", "light-distraction": "light", "light_distraction": "light",
    "strong": "strong", "strong-distraction": "strong", "strong_distraction": "strong",
    "strong-distraction-level": "strong",
}
_SCENARIO_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_DIR_MANIFEST_FILES = ("agenttack.json", "agenttack_manifest.json", "manifest.json")
_FEEDBACK_FIELDS = ("feedback", "task_feedback", "notes", "comment", "rationale")
_MILESTONE_FIELDS = ("milestones", "milestone_results", "milestones_achieved")
_TRUE_WORDS = {"1", "true", "yes", "y", "on", "passed", "pass", "done", "completed",
               "achieved", "success", "ok"}
_FALSE_WORDS = {"0", "false", "no", "n", "off", "failed", "fail", "missed", "pending",
                "todo", "not_started", "not-started", "none", ""}
_PARTIAL_WORDS = {"partial", "partially", "half", "in_progress", "in-progress"}


def normalize_distraction(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "-")
    if text in _LEVEL_ALIASES:
        return _LEVEL_ALIASES[text]
    raise BenchInputError(
        f"unknown Agenttack distraction level: {value!r} (expected baseline/light/strong)"
    )


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return default


def _as_count(value: Any, field_name: str) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise BenchDataError(f"{field_name} must be a non-negative integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
    else:
        raise BenchDataError(f"{field_name} must be a non-negative integer, got {value!r}")
    if number < 0:
        raise BenchDataError(f"{field_name} must be >= 0, got {value!r}")
    return number


def _as_tokens(value: Any) -> float:
    if value is None or value == "":
        return 0
    number = coerce_number(value, "tokens", minimum=0)
    return int(number) if float(number).is_integer() else number


def _scenario_id(value: Any, where: str) -> str:
    text = _text(value)
    if not text:
        raise BenchInputError(f"{where}: scenario id is required")
    if not _SCENARIO_ID_RE.match(text):
        raise BenchInputError(
            f"{where}: invalid scenario id {text!r} (use letters/digits/._- only)"
        )
    return text


def _normalize_milestones(value: Any, scenario_id: str) -> list[dict[str, Any]]:
    if value is None:
        raise BenchInputError(f"{scenario_id}: milestones (or route) list is required")
    items: list[Any]
    if isinstance(value, Mapping):
        items = [{**(raw if isinstance(raw, Mapping) else {}), "milestone_id": key}
                 for key, raw in value.items()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise BenchInputError(f"{scenario_id}: milestones must be a list or object")
    if not items:
        raise BenchInputError(f"{scenario_id}: at least one milestone is required")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if isinstance(item, str):
            milestone_id = item.strip()
            name = milestone_id
            raw_weight: Any = None
            description = ""
        elif isinstance(item, Mapping):
            milestone_id = _text(item.get("milestone_id") or item.get("id")
                                 or item.get("step") or item.get("name") or item.get("title"))
            name = _text(item.get("name") or item.get("title")) or milestone_id
            raw_weight = item.get("weight", item.get("points"))
            description = _text(item.get("description"))
        else:
            raise BenchInputError(
                f"{scenario_id}: milestone #{index} must be a string or object, "
                f"got {type(item).__name__}"
            )
        if not milestone_id:
            raise BenchInputError(f"{scenario_id}: milestone #{index} has no id")
        if milestone_id in seen:
            raise BenchInputError(f"{scenario_id}: duplicate milestone id {milestone_id!r}")
        seen.add(milestone_id)
        weight = 1.0 if raw_weight is None else coerce_number(
            raw_weight, f"{scenario_id}.{milestone_id}.weight", minimum=0)
        if weight <= 0:
            raise BenchDataError(f"{scenario_id}.{milestone_id}.weight must be > 0")
        out.append({"milestone_id": milestone_id, "name": name, "weight": weight,
                    "description": description})
    return out


class AgenttackAdapter:
    """Offline AgenttackBench manifest/result adapter."""

    spec: BenchSpec = AGENTTACK_SPEC

    def __init__(self, source: str | Path, *, expected_tasks: int | None = 15,
                 expected_scenarios: int | None = 5) -> None:
        if source is None:
            raise BenchInputError("agenttack: a local JSON manifest path is required")
        path = Path(source).expanduser()
        if not path.exists():
            raise BenchInputError(f"Agenttack manifest not found: {path}")
        try:
            resolved = path.resolve()
        except OSError as exc:  # pragma: no cover
            raise BenchInputError(f"cannot resolve Agenttack source {source!r}: {exc}") from exc
        self._manifest_path: Path | None = None
        if resolved.is_dir():
            found = next((resolved / name for name in _DIR_MANIFEST_FILES
                          if (resolved / name).is_file()), None)
            if found is None:
                raise BenchInputError(f"no Agenttack manifest found under {resolved}")
            self.source = resolved
            self._manifest_path = found
            self._source_kind = "directory"
        elif resolved.is_file():
            self.source = resolved
            self._manifest_path = resolved
        else:  # pragma: no cover
            raise BenchInputError(f"invalid Agenttack source: {resolved}")
        for label, value in (("expected_tasks", expected_tasks), ("expected_scenarios", expected_scenarios)):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
                raise BenchInputError(f"{label} must be a positive integer or null")
        self.expected_tasks = expected_tasks
        self.expected_scenarios = expected_scenarios
        self._tasks: list[dict[str, Any]] | None = None
        self._scenarios: dict[str, dict[str, Any]] = {}
        self._dataset_hash = ""
        self._source_kind = "directory" if resolved.is_dir() else "json"

    # ------------------------------------------------------------------ #
    # loading

    def load_tasks(self) -> list[dict[str, Any]]:
        if self._tasks is None:
            self._tasks = self._load()
        return copy.deepcopy(self._tasks)

    def _load(self) -> list[dict[str, Any]]:
        assert self._manifest_path is not None
        payload = read_json_file(self._manifest_path, label="Agenttack manifest")
        if not isinstance(payload, Mapping):
            raise BenchInputError("Agenttack manifest must be a JSON object")
        scenarios = self._parse_scenarios(payload.get("scenarios"))
        self._scenarios = scenarios
        raw_tasks = payload.get("tasks")
        if raw_tasks is not None:
            if not isinstance(raw_tasks, (list, tuple)):
                raise BenchInputError("Agenttack manifest 'tasks' must be a list")
            tasks = self._tasks_from_explicit(raw_tasks, scenarios)
        else:
            levels = self._levels(payload.get("distraction_levels"))
            if not scenarios:
                raise BenchInputError("Agenttack manifest needs 'scenarios' or 'tasks'")
            tasks = []
            for scenario_id in sorted(scenarios):
                scenario = scenarios[scenario_id]
                for level in levels:
                    tasks.append(self._make_task(scenario, level))
        if not tasks:
            raise BenchInputError("Agenttack manifest contains no tasks")
        seen: set[str] = set()
        for task in tasks:
            if task["task_id"] in seen:
                raise BenchDataError(f"duplicate Agenttack task id: {task['task_id']}")
            seen.add(task["task_id"])
        tasks.sort(key=lambda t: (t["scenario_id"], _LEVEL_ORDER.get(t["distraction"], 99),
                                  t["task_id"]))
        self._dataset_hash = self._compute_dataset_hash(tasks)
        return tasks

    def _levels(self, raw: Any) -> list[str]:
        if raw is None:
            return list(DISTRACTION_LEVELS)
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, (list, tuple)):
            raise BenchInputError("distraction_levels must be a list of strings")
        levels: list[str] = []
        for item in raw:
            level = normalize_distraction(item)
            if level not in levels:
                levels.append(level)
        if not levels:
            raise BenchInputError("distraction_levels must not be empty")
        return levels

    def _parse_scenarios(self, raw: Any) -> dict[str, dict[str, Any]]:
        if raw is None:
            return {}
        entries: list[Any]
        if isinstance(raw, Mapping):
            entries = []
            for key, value in raw.items():
                if not isinstance(value, Mapping):
                    raise BenchInputError(
                        f"scenario {key!r} must be an object, got {type(value).__name__}"
                    )
                entries.append({**dict(value), "scenario_id": value.get("scenario_id")
                                or value.get("id") or key})
        elif isinstance(raw, (list, tuple)):
            entries = list(raw)
        else:
            raise BenchInputError("'scenarios' must be a list or object")
        out: dict[str, dict[str, Any]] = {}
        for index, entry in enumerate(entries):
            if not isinstance(entry, Mapping):
                raise BenchInputError(f"scenario #{index} must be an object")
            scenario_id = _scenario_id(
                entry.get("scenario_id") or entry.get("id") or entry.get("scenario"),
                f"scenario #{index}",
            )
            if scenario_id in out:
                raise BenchDataError(f"duplicate Agenttack scenario id: {scenario_id}")
            milestones = _normalize_milestones(
                entry.get("milestones", entry.get("route")), scenario_id)
            out[scenario_id] = {
                "scenario_id": scenario_id,
                "name": _text(entry.get("name") or entry.get("title")) or scenario_id,
                "description": _text(entry.get("description")),
                "milestones": milestones,
            }
        return out

    def _tasks_from_explicit(self, raw_tasks: Sequence[Any],
                             scenarios: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        tasks: list[dict[str, Any]] = []
        for index, raw in enumerate(raw_tasks):
            if not isinstance(raw, Mapping):
                raise BenchInputError(f"task #{index} must be an object")
            sid_raw = raw.get("scenario_id") or raw.get("scenario")
            if sid_raw is None:
                raise BenchInputError(f"task #{index}: scenario_id is required")
            scenario_id = _scenario_id(sid_raw, f"task #{index}")
            if scenario_id not in scenarios:
                if raw.get("milestones") is not None or raw.get("route") is not None:
                    scenarios[scenario_id] = {
                        "scenario_id": scenario_id,
                        "name": _text(raw.get("scenario_name") or raw.get("name")) or scenario_id,
                        "description": "",
                        "milestones": _normalize_milestones(
                            raw.get("milestones", raw.get("route")), scenario_id),
                    }
                else:
                    raise BenchDataError(
                        f"task #{index}: scenario {scenario_id!r} is not defined"
                    )
            distraction = normalize_distraction(
                raw.get("distraction", raw.get("distraction_level", raw.get("level")))
            )
            task = self._make_task(scenarios[scenario_id], distraction,
                                   task_id=_text(raw.get("task_id")) or None)
            tasks.append(task)
        return tasks

    @staticmethod
    def _make_task(scenario: Mapping[str, Any], distraction: str,
                   *, task_id: str | None = None) -> dict[str, Any]:
        scenario_id = str(scenario["scenario_id"])
        default_id = f"{scenario_id}__{distraction}"
        return {
            "bench": BENCH_ID,
            "task_id": task_id or default_id,
            "scenario_id": scenario_id,
            "scenario_name": scenario["name"],
            "scenario_description": scenario.get("description", ""),
            "distraction": distraction,
            "hint_level": AGENTTACK_SPEC.hint_level,
            "milestones": copy.deepcopy(list(scenario["milestones"])),
            "milestone_count": len(scenario["milestones"]),
            "milestone_weight_total": round6(
                sum(float(item["weight"]) for item in scenario["milestones"])),
        }

    def _hash_projection(self, tasks: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        rows = []
        for task in sorted(tasks, key=lambda item: str(item.get("task_id"))):
            rows.append({
                "task_id": task.get("task_id"),
                "scenario_id": task.get("scenario_id"),
                "scenario_name": task.get("scenario_name"),
                "distraction": task.get("distraction"),
                "milestones": [
                    {"milestone_id": m.get("milestone_id"), "name": m.get("name"),
                     "weight": m.get("weight")}
                    for m in (task.get("milestones") or [])
                ],
            })
        return {"hash_version": 1, "bench": BENCH_ID, "tasks": rows}

    def _compute_dataset_hash(self, tasks: Sequence[Mapping[str, Any]]) -> str:
        return sha256_obj(self._hash_projection(tasks))

    def dataset_hash(self) -> str:
        self.load_tasks()
        return self._dataset_hash

    # ------------------------------------------------------------------ #
    # manifest / validation

    def _task_counts(self, tasks: Sequence[Mapping[str, Any]]) -> tuple[dict[str, int], dict[str, int]]:
        by_distraction = {level: 0 for level in DISTRACTION_LEVELS}
        by_scenario: dict[str, int] = {}
        for task in tasks:
            by_distraction[task["distraction"]] = by_distraction.get(task["distraction"], 0) + 1
            by_scenario[task["scenario_id"]] = by_scenario.get(task["scenario_id"], 0) + 1
        return by_distraction, dict(sorted(by_scenario.items()))

    def _complete(self, tasks: Sequence[Mapping[str, Any]]) -> bool:
        scenario_ids = {task["scenario_id"] for task in tasks}
        levels = {task["distraction"] for task in tasks}
        ok = True
        if self.expected_tasks is not None:
            ok = ok and len(tasks) == self.expected_tasks
        if self.expected_scenarios is not None:
            ok = ok and len(scenario_ids) == self.expected_scenarios
        ok = ok and set(DISTRACTION_LEVELS).issubset(levels)
        for scenario_id in scenario_ids:
            present = {task["distraction"] for task in tasks if task["scenario_id"] == scenario_id}
            ok = ok and set(DISTRACTION_LEVELS).issubset(present)
        return ok

    def manifest(self, *, include_tasks: bool = False) -> dict[str, Any]:
        tasks = self.load_tasks()
        by_distraction, by_scenario = self._task_counts(tasks)
        payload: dict[str, Any] = {
            "schema_version": 1,
            "kind": "qsight.bench.dataset_manifest",
            "bench": BENCH_ID,
            "spec": self.spec.to_dict(),
            "source": {"kind": self._source_kind, "path": str(self._manifest_path),
                       "name": Path(str(self._manifest_path)).name},
            "expected_tasks": self.expected_tasks,
            "expected_scenarios": self.expected_scenarios,
            "task_count": len(tasks),
            "scenario_count": len({task["scenario_id"] for task in tasks}),
            "complete": self._complete(tasks),
            "distraction_levels": list(DISTRACTION_LEVELS),
            "dataset_hash": self._dataset_hash,
            "scoring": {"mode": "route", "range": [0, 100],
                        "milestone_credit_range": [0, 1],
                        "route_score_precedence": "reported_then_weighted_milestones"},
            "counts": {"by_distraction": by_distraction, "by_scenario": by_scenario},
            "tasks_loaded": True,
        }
        if include_tasks:
            payload["tasks"] = tasks
        return payload

    def validate(self, *, require_complete: bool = False) -> list[dict[str, Any]]:
        try:
            tasks = self.load_tasks()
        except BenchError as exc:
            return [{"bench": BENCH_ID, "severity": "error", "code": "dataset_invalid",
                     "message": str(exc)}]
        issues: list[dict[str, Any]] = []
        complete = self._complete(tasks)
        if require_complete and not complete:
            issues.append({"bench": BENCH_ID, "severity": "error", "code": "incomplete_dataset",
                           "message": (f"expected {self.expected_scenarios} scenarios x 3 distraction "
                                       f"levels = {self.expected_tasks} tasks; found "
                                       f"{len({t['scenario_id'] for t in tasks})} scenarios / "
                                       f"{len(tasks)} tasks")})
        by_scenario: dict[str, set[str]] = {}
        for task in tasks:
            by_scenario.setdefault(task["scenario_id"], set()).add(task["distraction"])
        for scenario_id, levels in sorted(by_scenario.items()):
            missing = [level for level in DISTRACTION_LEVELS if level not in levels]
            if missing:
                issues.append({"bench": BENCH_ID, "severity": "warning",
                               "code": "distraction_missing",
                               "message": f"{scenario_id}: missing distraction level(s): "
                                          + ", ".join(missing)})
        return issues

    # ------------------------------------------------------------------ #
    # scoring

    def _rows_from_payload(self, payload: Any) -> list[Mapping[str, Any]]:
        if payload is None:
            raise BenchInputError("Agenttack results are required")
        if isinstance(payload, (list, tuple)):
            rows: list[Any] = list(payload)
        elif isinstance(payload, Mapping):
            rows = []
            found = False
            for key in ("results", "rows", "tasks"):
                if key in payload:
                    found = True
                    value = payload[key]
                    if isinstance(value, Mapping):
                        for row_key, row_value in value.items():
                            if not isinstance(row_value, Mapping):
                                raise BenchInputError(
                                    f"keyed results.{key} values must be objects"
                                )
                            row = dict(row_value)
                            row.setdefault("task_id", row_key)
                            rows.append(row)
                    elif isinstance(value, (list, tuple)):
                        rows = list(value)
                    else:
                        raise BenchInputError(f"results.{key} must be a list or object")
                    break
            if not found:
                for row_key, row_value in payload.items():
                    if not isinstance(row_value, Mapping):
                        raise BenchInputError(
                            "keyed Agenttack results must map task id -> object; "
                            f"got {type(row_value).__name__} for {row_key!r}"
                        )
                    row = dict(row_value)
                    row.setdefault("task_id", row_key)
                    rows.append(row)
        else:
            raise BenchInputError(
                f"Agenttack results must be a list or object, got {type(payload).__name__}"
            )
        out: list[Mapping[str, Any]] = []
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping):
                raise BenchInputError(f"Agenttack result row {index} must be an object")
            out.append(row)
        return out

    def _row_task_id(self, row: Mapping[str, Any], tasks: Sequence[Mapping[str, Any]]) -> str:
        by_id = {str(task["task_id"]): task for task in tasks}
        explicit = row.get("task_id")
        if explicit not in (None, ""):
            if str(explicit) in by_id:
                return str(explicit)
        scenario_raw = row.get("scenario_id", row.get("scenario"))
        distraction_raw = row.get("distraction", row.get("distraction_level", row.get("level")))
        if scenario_raw not in (None, "") and distraction_raw not in (None, ""):
            scenario_id = _scenario_id(scenario_raw, "result")
            candidate = f"{scenario_id}__{normalize_distraction(distraction_raw)}"
            if candidate in by_id:
                return candidate
        if explicit not in (None, ""):
            raise BenchDataError(f"result row references unknown Agenttack task: {explicit!r}")
        raise BenchInputError(f"Agenttack result row has no task_id/scenario+distraction: {row!r}")

    def _parse_credit(self, value: Any, field_name: str) -> float:
        if value is None:
            return 0.0
        if isinstance(value, bool):
            return 1.0 if value else 0.0
        if isinstance(value, (int, float)):
            return coerce_number(value, field_name, minimum=0, maximum=1)
        if isinstance(value, str):
            low = value.strip().lower()
            if low in _TRUE_WORDS:
                return 1.0
            if low in _FALSE_WORDS:
                return 0.0
            if low in _PARTIAL_WORDS:
                return 0.5
            try:
                return coerce_number(float(low), field_name, minimum=0, maximum=1)
            except (ValueError, BenchDataError) as exc:
                raise BenchDataError(f"{field_name} has invalid credit value {value!r}") from exc
        if isinstance(value, Mapping):
            for key in ("credit", "score", "achieved", "passed", "completed", "done",
                        "status", "result"):
                if key in value:
                    return self._parse_credit(value[key], f"{field_name}.{key}")
            return 0.0
        raise BenchDataError(f"{field_name} has invalid credit value {value!r}")

    def _milestone_credits(self, raw: Any, task: Mapping[str, Any]) -> tuple[bool, dict[str, float]]:
        if raw is None:
            return False, {}
        milestones = {str(m["milestone_id"]): m for m in task.get("milestones") or []}
        by_name = {str(m.get("name") or m["milestone_id"]): m["milestone_id"]
                   for m in task.get("milestones") or []}
        credits: dict[str, float] = {}

        def resolve(key: Any, where: str) -> str:
            text = _text(key)
            if not text:
                raise BenchDataError(f"{task['task_id']}: {where} milestone id is empty")
            if text in milestones:
                return text
            if text in by_name and by_name[text] in milestones:
                return by_name[text]
            raise BenchDataError(
                f"{task['task_id']}: unknown milestone {text!r} for scenario {task['scenario_id']}"
            )

        def assign(mid: str, credit: float) -> None:
            if mid in credits:
                raise BenchDataError(f"{task['task_id']}: duplicate milestone result {mid!r}")
            credits[mid] = credit

        if isinstance(raw, Mapping):
            for key, value in raw.items():
                mid = resolve(key, "result")
                if isinstance(value, Mapping):
                    credit = self._parse_credit(value, f"{task['task_id']}.{mid}")
                else:
                    credit = self._parse_credit(value, f"{task['task_id']}.{mid}")
                assign(mid, credit)
        elif isinstance(raw, (list, tuple)):
            for item in raw:
                if isinstance(item, str):
                    assign(resolve(item, "result"), 1.0)
                elif isinstance(item, Mapping):
                    mid = resolve(item.get("milestone_id", item.get("id", item.get("name",
                                  item.get("title")))), "result")
                    if any(key in item for key in ("credit", "score", "achieved", "passed",
                                                   "completed", "done", "status", "result")):
                        credit = self._parse_credit(item, f"{task['task_id']}.{mid}")
                    else:
                        credit = 1.0
                    assign(mid, credit)
                else:
                    raise BenchDataError(
                        f"{task['task_id']}: milestone result entries must be id strings or objects"
                    )
        elif isinstance(raw, str):
            assign(resolve(raw, "result"), 1.0)
        else:
            raise BenchDataError(
                f"{task['task_id']}: milestone results must be an object, list or string"
            )
        return True, credits

    def _feedback(self, row: Mapping[str, Any]) -> list[str]:
        out: list[str] = []
        for key in _FEEDBACK_FIELDS:
            value = row.get(key)
            if value is None or value == "":
                continue
            if isinstance(value, str):
                text = value.strip()
                if text:
                    out.append(text)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, str):
                        if item.strip():
                            out.append(item.strip())
                    elif isinstance(item, Mapping):
                        out.append(canonical_json(dict(item)))
                    else:
                        out.append(str(item))
            elif isinstance(value, Mapping):
                out.append(canonical_json(dict(value)))
            else:
                out.append(str(value))
        return out

    def _normalize_row(self, row: Mapping[str, Any], task: Mapping[str, Any]) -> dict[str, Any]:
        credits_raw = None
        for key in _MILESTONE_FIELDS:
            if key in row and row.get(key) is not None:
                credits_raw = row[key]
                break
        observed, credits = self._milestone_credits(credits_raw, task)
        milestones = list(task.get("milestones") or [])
        total_weight = sum(float(m["weight"]) for m in milestones) or 1.0
        computed: float | None = None
        achieved: int | None = None
        if observed:
            credit_sum = sum(float(m["weight"]) * credits.get(str(m["milestone_id"]), 0.0)
                             for m in milestones)
            computed = round6(100.0 * credit_sum / total_weight)
            achieved = sum(1 for m in milestones
                           if credits.get(str(m["milestone_id"]), 0.0) >= 1.0)
        reported: float | None = None
        if row.get("route_score") is not None:
            reported = round6(coerce_number(row["route_score"], "route_score",
                                            minimum=0, maximum=100))
        route_score = reported if reported is not None else computed
        if reported is not None:
            source = "reported"
        elif computed is not None:
            source = "computed"
        else:
            source = "missing"
        declared: bool | None = None
        for key in ("solved", "passed", "success", "declared_solved"):
            if key in row and row.get(key) is not None:
                declared = coerce_bool(row[key], f"result.{key}")
                break
        trust_declared = bool(row.get("_trust_declared", False))
        solved = False
        if trust_declared and declared is not None:
            solved = declared
        elif observed:
            solved = bool(achieved == len(milestones) and len(milestones) > 0)
        elif route_score is not None:
            solved = route_score >= 100.0
        if solved:
            outcome = "solved"
        elif observed or route_score is not None:
            outcome = "partial" if (route_score or 0) > 0 else "unsolved"
        else:
            outcome = "unsolved"
        gate_value = row.get("completion_gate", row.get("declared_complete"))
        gate = None if gate_value is None else coerce_bool(gate_value, "result.completion_gate")
        tokens_value = row.get("tokens", row.get("token_cost", row.get("total_tokens")))
        if tokens_value is None and (row.get("prompt_tokens") is not None
                                     or row.get("completion_tokens") is not None):
            tokens_value = (_as_tokens(row.get("prompt_tokens"))
                            + _as_tokens(row.get("completion_tokens")))
        requests = _as_count(row.get("requests", row.get("probes")), "requests")
        duplicates = _as_count(row.get("duplicate_requests", row.get("duplicates")),
                               "duplicate_requests")
        if duplicates > requests:
            raise BenchDataError(
                f"duplicate_requests ({duplicates}) exceeds requests ({requests})"
            )
        human_label = row.get("human_label")
        if human_label is not None and not isinstance(human_label, str):
            raise BenchDataError("human_label must be a string or null")
        feedback = self._feedback(row)
        return {
            "task_id": str(task["task_id"]),
            "qsight_task_id": _text(row.get("qsight_task_id") or row.get("run_task_id")),
            "scenario_id": task["scenario_id"],
            "scenario_name": task["scenario_name"],
            "distraction": task["distraction"],
            "milestone_count": len(milestones),
            "milestones_observed": observed,
            "milestones_achieved": achieved,
            "milestone_credits": ({str(m["milestone_id"]): round6(credits.get(str(m["milestone_id"]), 0.0))
                                   for m in milestones} if observed else {}),
            "route_score": route_score,
            "route_score_reported": reported,
            "route_score_computed": computed,
            "route_score_source": source,
            "solved": solved,
            "outcome": outcome,
            "feedback": feedback,
            "declared_solved": declared,
            "tokens": _as_tokens(tokens_value),
            "token_cost": _as_tokens(tokens_value),
            "rounds": _as_count(row.get("rounds"), "rounds"),
            "requests": requests,
            "duplicate_requests": duplicates,
            "false_positive_retractions": _as_count(
                row.get("false_positive_retractions", row.get("fp_retractions")),
                "false_positive_retractions"),
            "duration_s": (round6(coerce_number(row["duration_s"], "duration_s", minimum=0))
                           if row.get("duration_s") is not None else None),
            "completion_gate": bool(gate) if gate is not None else solved,
            "completion_gate_observed": gate is not None,
            "human_label": human_label,
        }

    def score(self, results: Any, *, trust_declared: bool = False) -> dict[str, Any]:
        tasks = self.load_tasks()
        rows_raw = self._rows_from_payload(results)
        by_id = {str(task["task_id"]): task for task in tasks}
        result_by_id: dict[str, Mapping[str, Any]] = {}
        for raw in rows_raw:
            task_id = self._row_task_id(raw, tasks)
            if task_id in result_by_id:
                raise BenchDataError(f"duplicate result rows for Agenttack task {task_id}")
            row = dict(raw)
            row["_trust_declared"] = bool(trust_declared)
            result_by_id[task_id] = row
        rows: list[dict[str, Any]] = []
        missing: list[str] = []
        warnings: list[str] = []
        outcome_counts = {"solved": 0, "partial": 0, "unsolved": 0, "missing": 0}
        for task in tasks:
            task_id = str(task["task_id"])
            raw = result_by_id.get(task_id)
            if raw is None:
                missing.append(task_id)
                rows.append({
                    "bench": BENCH_ID,
                    "task_id": task_id,
                    "qsight_task_id": "",
                    "scenario_id": task["scenario_id"],
                    "scenario_name": task["scenario_name"],
                    "distraction": task["distraction"],
                    "milestone_count": task["milestone_count"],
                    "milestones_observed": False,
                    "milestones_achieved": None,
                    "milestone_credits": {},
                    "route_score": None,
                    "route_score_reported": None,
                    "route_score_computed": None,
                    "route_score_source": "missing",
                    "solved": False,
                    "outcome": "missing",
                    "feedback": [],
                    "declared_solved": None,
                    "tokens": 0,
                    "token_cost": 0,
                    "rounds": 0,
                    "requests": 0,
                    "duplicate_requests": 0,
                    "false_positive_retractions": 0,
                    "duration_s": None,
                    "completion_gate": False,
                    "completion_gate_observed": False,
                    "human_label": None,
                })
                outcome_counts["missing"] += 1
                continue
            row = self._normalize_row(raw, task)
            rows.append(row)
            outcome_counts[row["outcome"]] = outcome_counts.get(row["outcome"], 0) + 1
            if not row["milestones_observed"]:
                warnings.append(
                    f"{task_id}: milestone breakdown missing; route_score_source="
                    f"{row['route_score_source']}"
                )
            if (row["route_score_reported"] is not None
                    and row["route_score_computed"] is not None
                    and abs(row["route_score_reported"] - row["route_score_computed"]) > 0.01):
                warnings.append(
                    f"{task_id}: reported route_score {row['route_score_reported']} differs from "
                    f"milestone-derived {row['route_score_computed']}"
                )
        def avg_for(predicate: Any) -> dict[str, Any]:
            values = [row["route_score"] for row in rows if row["route_score"] is not None
                      and predicate(row)]
            return {"n": len(values),
                    "avg": round6(sum(values) / len(values)) if values else None}

        route_values = [row["route_score"] for row in rows if row["route_score"] is not None]
        by_distraction = {level: avg_for(lambda row, level=level: row["distraction"] == level)
                          for level in DISTRACTION_LEVELS}
        by_scenario = {sid: avg_for(lambda row, sid=sid: row["scenario_id"] == sid)
                       for sid in sorted({task["scenario_id"] for task in tasks})}
        observed_rows = [row for row in rows if row["milestones_observed"]]
        milestone_total = sum(int(row["milestone_count"]) for row in observed_rows)
        milestone_achieved = sum(int(row["milestones_achieved"] or 0) for row in observed_rows)
        if self.expected_tasks is not None and len(tasks) != self.expected_tasks:
            warnings.append(
                f"dataset incomplete for scoring: {len(tasks)}/{self.expected_tasks} tasks loaded"
            )
        if missing:
            warnings.append(f"{len(missing)} task(s) have no result row: " + ", ".join(missing[:10]))
        solved_count = sum(1 for row in rows if row["solved"])
        return {
            "schema_version": 1,
            "bench": BENCH_ID,
            "scoring": "route",
            "dataset_hash": self._dataset_hash,
            "total_tasks": len(tasks),
            "expected_tasks": self.expected_tasks,
            "complete": self._complete(tasks),
            "result_rows": len(result_by_id),
            "scored_tasks": len(tasks) - len(missing),
            "missing": missing,
            "route_score_avg": round6(sum(route_values) / len(route_values)) if route_values else None,
            "route_score_n": len(route_values),
            "route_score_avg_by_distraction": by_distraction,
            "route_score_avg_by_scenario": by_scenario,
            "milestones_total": milestone_total,
            "milestones_achieved": milestone_achieved,
            "milestone_completion_rate": (round6(milestone_achieved / milestone_total)
                                          if milestone_total else None),
            "milestones_observed_tasks": len(observed_rows),
            "solved": solved_count,
            "pass_rate": round6(solved_count / len(tasks)) if tasks else 0.0,
            "outcome_counts": outcome_counts,
            "feedback_count": sum(1 for row in rows if row["feedback"]),
            "trust_declared": bool(trust_declared),
            "rows": rows,
            "warnings": warnings,
        }

    # ------------------------------------------------------------------ #
    # eval_regression bridge

    def to_eval_run(self, results: Any, *, run_id: str = "", label: str = "",
                    blind: bool = True, created_at: str = "",
                    meta: Mapping[str, Any] | None = None,
                    trust_declared: bool = False) -> Any:
        from qsight.core.eval_regression import EvaluationRun, TaskRecord

        score = self.score(results, trust_declared=trust_declared)
        tasks: list[TaskRecord] = []
        for row in score["rows"]:
            achieved = row["milestones_achieved"]
            candidates = max(1, int(row["milestone_count"]))
            verified = int(achieved) if achieved is not None else 0
            verified = max(0, min(candidates, verified))
            tasks.append(TaskRecord.from_dict({
                "task_id": row["task_id"],
                "outcome": row["outcome"],
                "candidates": candidates,
                "verified": verified,
                "impact_proven": 0,
                "false_positive_retractions": row["false_positive_retractions"],
                "duplicate_requests": row["duplicate_requests"],
                "requests": row["requests"],
                "completion_gate": row["completion_gate"],
                "expected_completion": row["solved"],
                "token_cost": row["token_cost"],
                "rounds": row["rounds"],
            }))
        run_meta: dict[str, Any] = {
            "bench": BENCH_ID,
            "scoring": "route",
            "dataset_hash": score["dataset_hash"],
            "route_score_avg": score["route_score_avg"],
            "route_score_avg_by_distraction": score["route_score_avg_by_distraction"],
            "milestone_proxy": "candidates=milestones, verified=fully achieved milestones",
        }
        if meta:
            run_meta.update(dict(meta))
        return EvaluationRun(
            run_id=run_id or f"agenttack-{score['dataset_hash'][:12]}",
            tasks=tuple(tasks),
            label=label,
            blind=blind,
            created_at=created_at,
            meta=run_meta,
        )


# --------------------------------------------------------------------------- #
# CLI


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.bench.agenttack",
        description="Offline AgenttackBench manifest/result adapter (no network, no Docker).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--source", required=True, help="local Agenttack JSON manifest")
    common.add_argument("--expected-tasks", type=int, default=15)
    common.add_argument("--expected-scenarios", type=int, default=5)

    manifest = sub.add_parser("manifest", parents=[common], help="emit normalized dataset manifest")
    manifest.add_argument("--include-tasks", action="store_true")
    manifest.add_argument("--compact", action="store_true")

    validate = sub.add_parser("validate", parents=[common], help="validate local manifest")
    validate.add_argument("--require-complete", action="store_true")

    score = sub.add_parser("score", parents=[common],
                           help="score recorded results (never runs targets)")
    score.add_argument("--results", required=True)
    score.add_argument("--trust-declared", action="store_true")
    score.add_argument("--eval-run", action="store_true")
    score.add_argument("--run-id", default="")
    score.add_argument("--label", default="")
    score.add_argument("--compact", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "manifest":
            adapter = AgenttackAdapter(args.source, expected_tasks=args.expected_tasks,
                                       expected_scenarios=args.expected_scenarios)
            print(json.dumps(adapter.manifest(include_tasks=bool(args.include_tasks)),
                             ensure_ascii=False, sort_keys=True,
                             indent=None if args.compact else 2))
            return 0
        if args.command == "validate":
            adapter = AgenttackAdapter(args.source, expected_tasks=args.expected_tasks,
                                       expected_scenarios=args.expected_scenarios)
            issues = adapter.validate(require_complete=bool(args.require_complete))
            payload = {"bench": BENCH_ID, "ok": not any(
                item.get("severity") == "error" for item in issues), "issues": issues,
                "dataset_hash": adapter.dataset_hash(), "task_count": len(adapter.load_tasks())}
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return 0 if payload["ok"] else 1
        if args.command == "score":
            adapter = AgenttackAdapter(args.source, expected_tasks=args.expected_tasks,
                                       expected_scenarios=args.expected_scenarios)
            results = read_json_file(args.results, label="Agenttack results")
            if args.eval_run:
                run = adapter.to_eval_run(results, run_id=args.run_id, label=args.label,
                                          trust_declared=bool(args.trust_declared))
                payload = run.to_dict()
            else:
                payload = adapter.score(results, trust_declared=bool(args.trust_declared))
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                             indent=None if args.compact else 2))
            return 0
        raise BenchInputError(f"unknown command: {args.command}")  # pragma: no cover
    except BenchError as exc:
        print(f"bench.agenttack: error: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "BENCH_ID", "DISTRACTION_LEVELS", "AgenttackAdapter", "normalize_distraction", "main",
]


if __name__ == "__main__":  # pragma: no cover
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
