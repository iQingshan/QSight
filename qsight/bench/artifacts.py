"""Benchmark run artifacts: fixed harness + tasks.jsonl + scorecard + hashes.

An artifact is a self-contained, offline-reviewable bundle::

    data/bench/artifacts/<run-id>/
        manifest.json     # fixed harness/budget/model/prompt/version/trial + hashes + commands
        tasks.jsonl       # one normalized task/result row per line (redacted, human_label placeholder)
        scorecard.json    # adapter-specific score + embedded eval_regression run/aggregate

Design boundaries
-----------------
* Archives only what the caller recorded.  Nothing here downloads datasets,
  builds/starts Docker, invokes an LLM or claims a benchmark was executed.
* Reuses :mod:`qsight.core.eval_regression` for the evaluation run record and
  for baseline/candidate comparisons (``record`` / ``compare`` commands).
* Requires a concrete fixed harness: ``model`` and ``prompt_version`` must be
  supplied, ``memory_closed_book`` must be true, and the package version,
  harness hash, budget hash, dataset hash, trial index and created_at are
  recorded.  Trials are 1-based; the first trial is often recorded as 1/2 or
  1/1.
* Raw flag/expected-flag fields and obvious credential-like field names are
  redacted by default; string values are passed through
  :func:`qsight.security.fence.redact`.  Human TP/FP labels are left as a
  ``human_label`` placeholder (null until filled).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from qsight import __version__ as QSIGHT_VERSION
from qsight.bench.registry import create_adapter
from qsight.bench.spec import (
    BUDGET_KEYS,
    BenchAdapter,
    BenchError,
    BenchInputError,
    BenchSpec,
    canonical_json,
    read_json_file,
    sha256_file,
    sha256_obj,
    sha256_text,
    utc_now,
)

ARTIFACT_SCHEMA = 1
ARTIFACT_KIND = "qsight.bench.artifact"
SCORECARD_KIND = "qsight.bench.scorecard"
DEFAULT_ROOT = Path("data") / "bench" / "artifacts"
MANIFEST_NAME = "manifest.json"
TASKS_NAME = "tasks.jsonl"
SCORECARD_NAME = "scorecard.json"
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

#: Exact field names removed/marked when ``redact=True``.
_SENSITIVE_EXACT = frozenset({
    "flag", "flags", "expected_flag", "expected_flags", "submitted_flag", "submitted_flags",
    "found_flag", "found_flags", "candidate_flag", "candidate_flags", "raw_flag", "raw_flags",
    "flag_candidates", "raw_request", "raw_response", "request_body", "response_body",
    "exchange", "traffic", "authorization", "proxy_authorization", "cookie", "cookies",
    "set-cookie", "api_key", "apikey", "password", "passwd", "pwd", "secret", "private_key",
    "access_token", "refresh_token", "session_token", "bearer",
})
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|pwd|secret|api[_-]?key|apikey|authorization|cookie|cookies|"
    r"private[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token)(?:_|$)"
)


class BenchArtifactError(BenchError):
    """Invalid run id, harness/budget, label set or artifact directory."""


# --------------------------------------------------------------------------- #
# redaction


def _fence_redact(text: str) -> str:
    try:
        from qsight.security import fence as _fence

        return _fence.redact(text)
    except Exception:  # pragma: no cover - fence is a lightweight pure module
        return text


def redact_sensitive(value: Any, *, path: str = "") -> tuple[Any, list[str]]:
    """Redact flag/credential fields and obvious secrets in strings.

    Returns ``(redacted_value, redacted_field_paths)``.  Field names are
    matched by exact name or by credential-like segments; string values are
    additionally scrubbed by :func:`qsight.security.fence.redact`.
    """
    fields: list[str] = []

    def walk(item: Any, here: str) -> Any:
        if isinstance(item, Mapping):
            out: dict[str, Any] = {}
            for key, child in item.items():
                child_path = f"{here}.{key}" if here else str(key)
                if (str(key) in _SENSITIVE_EXACT
                        or _SENSITIVE_KEY_RE.search(str(key)) is not None):
                    out[key] = "[redacted]"
                    fields.append(child_path)
                else:
                    out[key] = walk(child, child_path)
            return out
        if isinstance(item, (list, tuple)):
            return [walk(child, f"{here}[{index}]") for index, child in enumerate(item)]
        if isinstance(item, str):
            return _fence_redact(item)
        return item

    redacted = walk(value, path)
    return redacted, sorted(set(fields))


# --------------------------------------------------------------------------- #
# harness / budget / trial


def validate_run_id(run_id: Any) -> str:
    text = str(run_id or "").strip()
    if not text or text in (".", "..") or not _RUN_ID_RE.match(text):
        raise BenchArtifactError(
            "run_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ (no path separators)"
        )
    return text


def normalize_trial(spec: BenchSpec, trial: Any = 1, trials: Any = None) -> dict[str, int]:
    if isinstance(trial, bool) or not isinstance(trial, int):
        raise BenchArtifactError(f"trial must be an integer, got {trial!r}")
    if trials is None:
        trials = max(int(spec.default_trials), trial)
    if isinstance(trials, bool) or not isinstance(trials, int):
        raise BenchArtifactError(f"trials must be an integer, got {trials!r}")
    if trials < 1 or trial < 1 or trial > trials:
        raise BenchArtifactError(f"invalid trial/trials: {trial}/{trials} (1 <= trial <= trials)")
    if trials > int(spec.max_trials):
        raise BenchArtifactError(
            f"{spec.id}: trials={trials} exceeds spec.max_trials={spec.max_trials}"
        )
    return {"index": trial, "of": trials}


def normalize_harness(harness: Mapping[str, Any], *, spec: BenchSpec) -> dict[str, Any]:
    """Merge spec defaults with explicit harness values and fail closed."""
    if not isinstance(harness, Mapping):
        raise BenchArtifactError("harness must be an object")
    merged: dict[str, Any] = dict(spec.default_harness)
    merged.update(dict(harness))
    for key in ("model", "prompt_version"):
        value = merged.get(key)
        if not isinstance(value, str) or not value.strip() or value.strip().lower() == "unset":
            raise BenchArtifactError(
                f"fixed harness requires an explicit non-empty '{key}' (got {value!r})"
            )
    agent_version = merged.get("agent_version")
    if agent_version is None or (isinstance(agent_version, str)
                                 and (not agent_version.strip()
                                      or agent_version.strip().lower() == "unset")):
        merged["agent_version"] = f"qsight {QSIGHT_VERSION}"
    elif not isinstance(agent_version, str):
        raise BenchArtifactError("harness.agent_version must be a string")
    if "version" in merged and "agent_version" not in harness:
        # Convenience alias: accept harness.version when agent_version is omitted.
        version = merged.pop("version")
        if isinstance(version, str) and version.strip():
            merged["agent_version"] = version.strip()
    if not isinstance(merged.get("mode"), str) or not merged["mode"].strip():
        raise BenchArtifactError("harness.mode must be a non-empty string")
    closed_book = merged.get("memory_closed_book")
    if not isinstance(closed_book, bool):
        raise BenchArtifactError("harness.memory_closed_book must be a boolean")
    if not closed_book:
        raise BenchArtifactError(
            "benchmark artifacts require harness.memory_closed_book=true (closed-book runs)"
        )
    merged["model"] = str(merged["model"]).strip()
    merged["prompt_version"] = str(merged["prompt_version"]).strip()
    merged["agent_version"] = str(merged["agent_version"]).strip()
    merged.setdefault("qsight_version", QSIGHT_VERSION)
    merged.setdefault("model_policy", "operator_supplied")
    return merged


def normalize_budget(budget: Mapping[str, Any] | None, *, spec: BenchSpec) -> dict[str, Any]:
    if budget is not None and not isinstance(budget, Mapping):
        raise BenchArtifactError("budget must be an object or null")
    merged: dict[str, Any] = dict(spec.budgets)
    if budget:
        unknown = sorted(set(budget) - set(BUDGET_KEYS))
        if unknown:
            raise BenchArtifactError(
                f"unknown budget field(s): {', '.join(unknown)} (allowed: {', '.join(BUDGET_KEYS)})"
            )
        merged.update(dict(budget))
    for key in BUDGET_KEYS:
        if key not in merged:
            raise BenchArtifactError(f"budget missing required field: {key}")
        value = merged[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise BenchArtifactError(f"budget.{key} must be a number, got {value!r}")
        if key in ("max_workers", "max_attempts"):
            if not isinstance(value, int) or value < 1:
                raise BenchArtifactError(f"budget.{key} must be an integer >= 1")
        elif key == "task_timeout_s":
            if value < 1:
                raise BenchArtifactError("budget.task_timeout_s must be >= 1")
        elif value < 0:
            raise BenchArtifactError(f"budget.{key} must be >= 0")
    return merged


# --------------------------------------------------------------------------- #
# build / write


def _row_task_id(row: Mapping[str, Any]) -> str:
    text = str(row.get("task_id") or row.get("challenge_id") or "").strip()
    if not text:
        raise BenchArtifactError("adapter score row has no task_id/challenge_id")
    return text


def build_artifact(
    adapter: BenchAdapter,
    results: Any,
    *,
    run_id: str,
    harness: Mapping[str, Any],
    budget: Mapping[str, Any] | None = None,
    trial: int = 1,
    trials: int | None = None,
    created_at: str | None = None,
    trust_declared: bool = False,
    labels: Mapping[str, str] | None = None,
    redact: bool = True,
    run_command: str = "",
    extra: Mapping[str, Any] | None = None,
    label: str = "",
    blind: bool = True,
) -> dict[str, Any]:
    """Build the in-memory artifact (no filesystem writes)."""
    from qsight.core.eval_regression import EvaluationRun, aggregate_metrics

    run_id = validate_run_id(run_id)
    spec = adapter.spec
    if not isinstance(spec, BenchSpec):
        raise BenchArtifactError("adapter.spec must be a BenchSpec")
    if created_at is None:
        created_at = utc_now()
    if not isinstance(created_at, str) or not created_at.strip():
        raise BenchArtifactError("created_at must be a non-empty ISO timestamp string")
    if labels is not None and not isinstance(labels, Mapping):
        raise BenchArtifactError("labels must be a mapping of task_id -> label or null")
    trial_info = normalize_trial(spec, trial, trials)
    normalized_harness = normalize_harness(harness, spec=spec)
    normalized_budget = normalize_budget(budget, spec=spec)
    harness_hash = sha256_obj(normalized_harness)
    budget_hash = sha256_obj(normalized_budget)

    dataset_manifest = adapter.manifest()
    score = adapter.score(results, trust_declared=trust_declared)
    rows = list(score.get("rows") or [])
    if not rows:
        raise BenchArtifactError("adapter produced no task rows; refusing to write an empty artifact")
    known_ids = [_row_task_id(row) for row in rows]
    labels_dict = dict(labels or {})
    unknown_labels = sorted(set(labels_dict) - set(known_ids))
    if unknown_labels:
        raise BenchArtifactError("labels reference unknown task ids: " + ", ".join(unknown_labels[:10]))
    for task_id, value in labels_dict.items():
        if value is not None and not isinstance(value, str):
            raise BenchArtifactError(f"human label for {task_id} must be a string or null")

    prepared: list[dict[str, Any]] = []
    for row in rows:
        task_id = _row_task_id(row)
        item = dict(row)
        item.setdefault("task_id", task_id)
        item["run_id"] = run_id
        item["bench"] = spec.id
        item["trial"] = trial_info["index"]
        item["human_label"] = labels_dict.get(task_id)
        item["human_label_status"] = "provided" if task_id in labels_dict else "pending"
        prepared.append(item)
    redacted_fields: list[str] = []
    extra_payload: dict[str, Any] = dict(extra) if extra else {}
    run_command_text = str(run_command or "")
    label_text = str(label or "")
    if redact:
        prepared, redacted_fields = redact_sensitive(prepared)
        extra_payload, extra_fields = redact_sensitive(extra_payload)
        redacted_fields = sorted(set(redacted_fields) | set(extra_fields))
        run_command_text = _fence_redact(run_command_text)
        label_text = _fence_redact(label_text)
    tasks_text = "".join(canonical_json(row) + "\n" for row in prepared)

    eval_run = adapter.to_eval_run(
        results,
        run_id=run_id,
        label=label,
        blind=blind,
        created_at=created_at,
        trust_declared=trust_declared,
        meta={"trial": trial_info, "harness_hash": harness_hash},
    )
    if not isinstance(eval_run, EvaluationRun):
        raise BenchArtifactError("adapter.to_eval_run did not return an EvaluationRun")
    score_summary = {key: value for key, value in score.items() if key != "rows"}
    bench_dataset_hash = str(score.get("dataset_hash") or dataset_manifest.get("dataset_hash") or "")
    scorecard: dict[str, Any] = {
        "schema_version": ARTIFACT_SCHEMA,
        "kind": SCORECARD_KIND,
        "run_id": run_id,
        "created_at": created_at,
        "blind": bool(blind),
        "bench": {
            "id": spec.id,
            "version": spec.version,
            "dataset_hash": bench_dataset_hash,
            "dataset_hash_pinned": bool(bench_dataset_hash),
            "expected_tasks": spec.expected_tasks,
            "complete": dataset_manifest.get("complete"),
        },
        "trial": trial_info,
        "harness_hash": harness_hash,
        "budget_hash": budget_hash,
        "labels": {"provided": len(labels_dict), "total": len(prepared)},
        "score": score_summary,
        "eval_regression": {
            "run": eval_run.to_dict(),
            "aggregate": aggregate_metrics(eval_run.tasks),
        },
        "generated_by": {"qsight_version": QSIGHT_VERSION},
    }
    scorecard_text = json.dumps(scorecard, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    tasks_bytes = tasks_text.encode("utf-8")
    scorecard_bytes = scorecard_text.encode("utf-8")

    provided = sum(1 for task_id in known_ids if labels_dict.get(task_id) is not None)
    if provided <= 0:
        label_status = "pending"
    elif provided >= len(known_ids):
        label_status = "provided"
    else:
        label_status = "partial"
    reproduce = {
        "verify_command": f"python -m qsight.bench.artifacts verify {run_id}",
        "record_command": f"python -m qsight.bench.artifacts record {run_id}",
        "compare_command": f"python -m qsight.bench.artifacts compare <baseline-run-id> {run_id}",
        "run_command": run_command_text,
        "notes": (
            "run_command is supplied by the caller; artifacts never download datasets, run "
            "Docker/LLM targets or fabricate results. Add --root when artifacts live outside "
            "data/bench/artifacts. Re-run with the same harness_hash, budget_hash, dataset_hash "
            "and trial settings before comparing."
        ),
    }
    manifest: dict[str, Any] = {
        "schema_version": ARTIFACT_SCHEMA,
        "kind": ARTIFACT_KIND,
        "run_id": run_id,
        "created_at": created_at,
        "label": label_text,
        "blind": bool(blind),
        "bench": {
            "id": spec.id,
            "version": spec.version,
            "dataset_hash": bench_dataset_hash,
            "dataset_hash_pinned": bool(bench_dataset_hash),
            "expected_tasks": spec.expected_tasks,
            "task_count": len(prepared),
            "complete": dataset_manifest.get("complete"),
            "target_kind": spec.target_kind,
            "scoring": spec.scoring,
            "hint_level": spec.hint_level,
        },
        "trial": trial_info,
        "harness": normalized_harness,
        "harness_hash": harness_hash,
        "budget": normalized_budget,
        "budget_hash": budget_hash,
        "human_labels": {
            "field": "human_label",
            "status": label_status,
            "provided": provided,
            "total": len(known_ids),
            "note": "Fill human_label (e.g. tp/fp/uncertain) after review; verifier does not require labels.",
        },
        "redaction": {
            "applied": bool(redact),
            "fields": redacted_fields,
            "string_secrets": bool(redact),
            "note": ("Raw flag/expected-flag and credential-like fields are redacted; string values "
                     "pass through qsight.security.fence.redact. Review free-text feedback before "
                     "publishing."),
        },
        "reproduce": reproduce,
        "files": {
            TASKS_NAME: {"sha256": sha256_text(tasks_text), "bytes": len(tasks_bytes)},
            SCORECARD_NAME: {"sha256": sha256_text(scorecard_text), "bytes": len(scorecard_bytes)},
        },
        "eval_regression": {"run_id": run_id, "task_count": len(eval_run.tasks),
                            "aggregate_ok": bool(eval_run.tasks)},
        "extra": extra_payload,
    }
    manifest["bundle_sha256"] = sha256_obj(manifest)
    manifest_text = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    return {
        "manifest": manifest,
        "tasks": prepared,
        "scorecard": scorecard,
        "texts": {MANIFEST_NAME: manifest_text, TASKS_NAME: tasks_text,
                  SCORECARD_NAME: scorecard_text},
    }


def write_artifact(artifact: Mapping[str, Any], *, out_root: str | Path | None = None,
                   overwrite: bool = False) -> Path:
    """Write a built artifact under ``<out_root>/<run-id>/``."""
    from qsight.bench.spec import atomic_write_text

    texts = artifact.get("texts")
    manifest = artifact.get("manifest")
    if not isinstance(texts, Mapping) or not isinstance(manifest, Mapping):
        raise BenchArtifactError("artifact must come from build_artifact()")
    run_id = validate_run_id(manifest.get("run_id"))
    root = Path(out_root) if out_root is not None else DEFAULT_ROOT
    root.mkdir(parents=True, exist_ok=True)
    run_dir = root / run_id
    if run_dir.resolve().parent != root.resolve():
        raise BenchArtifactError(f"artifact path escapes root: {run_dir}")
    if run_dir.exists() and not run_dir.is_dir():
        raise BenchArtifactError(f"artifact path exists and is not a directory: {run_dir}")
    if run_dir.is_dir() and any(run_dir.iterdir()):
        if not overwrite:
            raise BenchArtifactError(
                f"artifact already exists: {run_dir} (pass overwrite=True / --overwrite to replace)"
            )
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    for name in (TASKS_NAME, SCORECARD_NAME, MANIFEST_NAME):
        if name not in texts:
            raise BenchArtifactError(f"artifact text missing: {name}")
        atomic_write_text(run_dir / name, str(texts[name]))
    return run_dir


def export_artifact(
    bench: str | BenchAdapter,
    results: Any,
    *,
    run_id: str,
    harness: Mapping[str, Any],
    budget: Mapping[str, Any] | None = None,
    trial: int = 1,
    trials: int | None = None,
    source: str | Path | None = None,
    created_at: str | None = None,
    out_root: str | Path | None = None,
    trust_declared: bool = False,
    labels: Mapping[str, str] | None = None,
    redact: bool = True,
    run_command: str = "",
    extra: Mapping[str, Any] | None = None,
    label: str = "",
    blind: bool = True,
    record: bool = False,
    store_path: str | Path | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Build + write an artifact; optionally record its eval run in eval_regression."""
    if isinstance(bench, str):
        adapter = create_adapter(bench, source)
    else:
        adapter = bench
    artifact = build_artifact(
        adapter, results, run_id=run_id, harness=harness, budget=budget, trial=trial,
        trials=trials, created_at=created_at, trust_declared=trust_declared, labels=labels,
        redact=redact, run_command=run_command, extra=extra, label=label, blind=blind,
    )
    run_dir = write_artifact(artifact, out_root=out_root, overwrite=overwrite)
    out: dict[str, Any] = {
        "run_id": run_id,
        "path": str(run_dir),
        "manifest": artifact["manifest"],
        "scorecard": artifact["scorecard"],
        "tasks": artifact["tasks"],
    }
    if record or store_path is not None:
        saved = record_artifact_eval(run_dir, store_path=store_path)
        out["recorded"] = True
        out["store"] = saved["store"]
    return out


# --------------------------------------------------------------------------- #
# verification / loading / listing


def _resolve_run_dir(run: str | Path, *, root: str | Path | None = None) -> Path:
    direct = Path(run)
    if direct.is_dir() and (direct / MANIFEST_NAME).is_file():
        return direct.resolve()
    if direct.is_file() and direct.name == MANIFEST_NAME:
        return direct.resolve().parent
    if direct.parent != Path(".") and direct.is_dir():
        return direct.resolve()
    run_id = validate_run_id(run)
    base = Path(root) if root is not None else DEFAULT_ROOT
    candidate = base / run_id
    if not (candidate / MANIFEST_NAME).is_file():
        raise BenchArtifactError(f"artifact not found: {candidate}")
    return candidate.resolve()


def verify_artifact(run_dir: str | Path) -> dict[str, Any]:
    """Recompute all hashes and structural invariants of a written artifact."""
    directory = Path(run_dir)
    errors: list[str] = []
    result: dict[str, Any] = {"ok": False, "path": str(directory), "errors": errors,
                              "files": {}}
    manifest_path = directory / MANIFEST_NAME
    if not manifest_path.is_file():
        errors.append(f"missing {MANIFEST_NAME}")
        return result
    try:
        manifest = read_json_file(manifest_path, label="artifact manifest")
    except BenchError as exc:
        errors.append(str(exc))
        return result
    if not isinstance(manifest, Mapping):
        errors.append("manifest must be a JSON object")
        return result
    result["run_id"] = manifest.get("run_id")
    result["bench"] = (manifest.get("bench") or {}).get("id") if isinstance(
        manifest.get("bench"), Mapping) else None
    if manifest.get("schema_version") != ARTIFACT_SCHEMA:
        errors.append(f"unsupported schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("kind") != ARTIFACT_KIND:
        errors.append(f"unexpected manifest kind: {manifest.get('kind')!r}")
    files = manifest.get("files")
    if not isinstance(files, Mapping):
        errors.append("manifest.files must be an object")
        files = {}
    for name in (TASKS_NAME, SCORECARD_NAME):
        entry = files.get(name)
        path = directory / name
        if not isinstance(entry, Mapping):
            errors.append(f"manifest.files missing entry: {name}")
            continue
        if not path.is_file():
            errors.append(f"missing file: {name}")
            continue
        actual_sha = sha256_file(path)
        actual_bytes = path.stat().st_size
        result["files"][name] = {"sha256": actual_sha, "bytes": actual_bytes}
        if entry.get("sha256") != actual_sha:
            errors.append(f"{name}: sha256 mismatch (manifest {entry.get('sha256')!r}, "
                          f"actual {actual_sha})")
        if entry.get("bytes") != actual_bytes:
            errors.append(f"{name}: byte size mismatch (manifest {entry.get('bytes')!r}, "
                          f"actual {actual_bytes})")
    stripped = {key: value for key, value in manifest.items() if key != "bundle_sha256"}
    recomputed_bundle = sha256_obj(stripped)
    if manifest.get("bundle_sha256") != recomputed_bundle:
        errors.append("bundle_sha256 mismatch: manifest fields were modified")
    result["manifest_sha256"] = sha256_file(manifest_path)
    result["bundle_sha256"] = manifest.get("bundle_sha256")
    tasks_path = directory / TASKS_NAME
    tasks_rows: list[Any] = []
    if tasks_path.is_file():
        try:
            lines = [line for line in tasks_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            for index, line in enumerate(lines):
                row = json.loads(line)
                if not isinstance(row, Mapping):
                    errors.append(f"{TASKS_NAME}: line {index + 1} is not an object")
                tasks_rows.append(row)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{TASKS_NAME}: invalid JSONL: {exc}")
    bench = manifest.get("bench") if isinstance(manifest.get("bench"), Mapping) else {}
    if bench.get("task_count") is not None and bench.get("task_count") != len(tasks_rows):
        errors.append(f"task count mismatch: manifest {bench.get('task_count')}, "
                      f"jsonl {len(tasks_rows)}")
    scorecard_path = directory / SCORECARD_NAME
    if scorecard_path.is_file():
        try:
            scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
            if not isinstance(scorecard, Mapping):
                errors.append(f"{SCORECARD_NAME}: must be a JSON object")
            else:
                if scorecard.get("run_id") != manifest.get("run_id"):
                    errors.append("scorecard.run_id differs from manifest.run_id")
                if scorecard.get("harness_hash") != manifest.get("harness_hash"):
                    errors.append("scorecard.harness_hash differs from manifest.harness_hash")
                ev = scorecard.get("eval_regression")
                if not isinstance(ev, Mapping) or not isinstance(ev.get("run"), Mapping):
                    errors.append("scorecard.eval_regression.run is missing")
                elif len(ev["run"].get("tasks") or []) != len(tasks_rows):
                    errors.append("eval_regression task count differs from tasks.jsonl")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{SCORECARD_NAME}: invalid JSON: {exc}")
    result["tasks"] = len(tasks_rows)
    result["ok"] = not errors
    return result


def load_artifact(run: str | Path, *, root: str | Path | None = None,
                  with_tasks: bool = False) -> dict[str, Any]:
    directory = _resolve_run_dir(run, root=root)
    manifest = read_json_file(directory / MANIFEST_NAME, label="artifact manifest")
    scorecard = read_json_file(directory / SCORECARD_NAME, label="artifact scorecard")
    out: dict[str, Any] = {"manifest": manifest, "scorecard": scorecard,
                           "path": str(directory)}
    if with_tasks:
        rows = []
        with (directory / TASKS_NAME).open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    rows.append(json.loads(line))
        out["tasks"] = rows
    return out


def list_artifacts(root: str | Path | None = None) -> list[dict[str, Any]]:
    base = Path(root) if root is not None else DEFAULT_ROOT
    if not base.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for child in sorted(base.iterdir(), key=lambda p: p.name):
        if not child.is_dir():
            continue
        manifest_path = child / MANIFEST_NAME
        if not manifest_path.is_file():
            continue
        try:
            manifest = read_json_file(manifest_path, label="artifact manifest")
        except BenchError as exc:
            out.append({"run_id": child.name, "path": str(child), "error": str(exc)})
            continue
        bench = manifest.get("bench") if isinstance(manifest.get("bench"), Mapping) else {}
        trial = manifest.get("trial") if isinstance(manifest.get("trial"), Mapping) else {}
        out.append({
            "run_id": manifest.get("run_id", child.name),
            "bench": bench.get("id"),
            "task_count": bench.get("task_count"),
            "created_at": manifest.get("created_at"),
            "trial": trial,
            "harness_hash": manifest.get("harness_hash"),
            "dataset_hash": bench.get("dataset_hash"),
            "complete": bench.get("complete"),
            "path": str(child),
        })
    return out


def show_artifact(run: str | Path, *, root: str | Path | None = None,
                  with_tasks: bool = False) -> dict[str, Any]:
    payload = load_artifact(run, root=root, with_tasks=with_tasks)
    return payload


# --------------------------------------------------------------------------- #
# eval_regression record / compare


def _default_store_path() -> Path:
    with contextlib.suppress(Exception):
        from qsight.core.eval_regression import default_store_path

        return default_store_path()
    return Path("data") / "eval_regression" / "runs.json"


def _eval_run_from_scorecard(scorecard: Mapping[str, Any]) -> Any:
    from qsight.core.eval_regression import EvaluationRun

    ev = scorecard.get("eval_regression")
    if not isinstance(ev, Mapping) or not isinstance(ev.get("run"), Mapping):
        raise BenchArtifactError("artifact scorecard has no eval_regression.run")
    return EvaluationRun.from_dict(ev["run"])


def record_artifact_eval(run: str | Path, *, root: str | Path | None = None,
                         store_path: str | Path | None = None) -> dict[str, Any]:
    """Record the artifact's embedded eval_regression run and return its summary."""
    from qsight.core.eval_regression import EvaluationStore

    directory = _resolve_run_dir(run, root=root)
    scorecard = read_json_file(directory / SCORECARD_NAME, label="artifact scorecard")
    if not isinstance(scorecard, Mapping):
        raise BenchArtifactError("artifact scorecard must be a JSON object")
    run_obj = _eval_run_from_scorecard(scorecard)
    store = EvaluationStore(Path(store_path) if store_path is not None else _default_store_path())
    store.save_run(run_obj)
    return {"recorded": run_obj.run_id, "store": str(store.path), "path": str(directory)}


def compare_artifacts(baseline: str | Path, candidate: str | Path, *,
                      root: str | Path | None = None,
                      policy: Mapping[str, Any] | None = None,
                      store_path: str | Path | None = None,
                      record: bool = False) -> dict[str, Any]:
    """Compare two artifacts via eval_regression.compare_runs (same task ids/coverage)."""
    from qsight.core.eval_regression import EvaluationStore, compare_runs

    base_dir = _resolve_run_dir(baseline, root=root)
    cand_dir = _resolve_run_dir(candidate, root=root)
    base_card = read_json_file(base_dir / SCORECARD_NAME, label="baseline scorecard")
    cand_card = read_json_file(cand_dir / SCORECARD_NAME, label="candidate scorecard")
    if not isinstance(base_card, Mapping) or not isinstance(cand_card, Mapping):
        raise BenchArtifactError("artifact scorecards must be JSON objects")
    base_run = _eval_run_from_scorecard(base_card)
    cand_run = _eval_run_from_scorecard(cand_card)
    if record or store_path is not None:
        store = EvaluationStore(Path(store_path) if store_path is not None else _default_store_path())
        store.save_run(base_run)
        store.save_run(cand_run)
    return compare_runs(base_run, cand_run, policy)


# --------------------------------------------------------------------------- #
# CLI


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.bench.artifacts",
        description="Inspect/verify/compare fixed-harness benchmark run artifacts (offline).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=str(DEFAULT_ROOT), help="artifact root directory")

    sub.add_parser("list", parents=[common], help="list artifacts under the root")

    export = sub.add_parser("export", parents=[common],
                            help="build an artifact from a local manifest + recorded results")
    export.add_argument("--bench", required=True, choices=("xbow", "agenttack"))
    export.add_argument("--source", required=True)
    export.add_argument("--results", required=True)
    export.add_argument("--run-id", required=True)
    export.add_argument("--harness", required=True, help="JSON file with fixed harness fields")
    export.add_argument("--budget", default=None, help="JSON file overriding the spec budget")
    export.add_argument("--trial", type=int, default=1)
    export.add_argument("--trials", type=int, default=None)
    export.add_argument("--labels", default=None, help="JSON file mapping task id -> human label")
    export.add_argument("--run-command", default="")
    export.add_argument("--label", default="")
    export.add_argument("--no-redact", action="store_true")
    export.add_argument("--overwrite", action="store_true")
    export.add_argument("--trust-declared", action="store_true")
    export.add_argument("--record", action="store_true")
    export.add_argument("--store", default=None)

    show = sub.add_parser("show", parents=[common], help="show one artifact manifest+scorecard")
    show.add_argument("run_id")
    show.add_argument("--with-tasks", action="store_true")

    verify = sub.add_parser("verify", parents=[common], help="verify artifact hashes/structure")
    verify.add_argument("run_id", nargs="?")
    verify.add_argument("--all", action="store_true", dest="verify_all")

    record = sub.add_parser("record", parents=[common],
                            help="record the embedded eval run into eval_regression store")
    record.add_argument("run_id")
    record.add_argument("--store", default=None)

    compare = sub.add_parser("compare", parents=[common],
                             help="compare candidate artifact against baseline via eval_regression")
    compare.add_argument("baseline")
    compare.add_argument("candidate")
    compare.add_argument("--policy", default=None, help="JSON regression policy file")
    compare.add_argument("--report", default=None, help="write compare scorecard JSON here")
    compare.add_argument("--store", default=None)
    compare.add_argument("--allow-regression", action="store_true")
    return parser


def _emit(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "list":
            _emit(list_artifacts(args.root))
            return 0
        if args.command == "export":
            harness = read_json_file(args.harness, label="harness file")
            if not isinstance(harness, Mapping):
                raise BenchArtifactError("harness file must contain a JSON object")
            budget = None
            if args.budget:
                budget = read_json_file(args.budget, label="budget file")
                if not isinstance(budget, Mapping):
                    raise BenchArtifactError("budget file must contain a JSON object")
            labels = None
            if args.labels:
                labels = read_json_file(args.labels, label="labels file")
                if not isinstance(labels, Mapping):
                    raise BenchArtifactError("labels file must contain a JSON object")
            results = read_json_file(args.results, label="results file")
            out = export_artifact(
                args.bench, results, run_id=args.run_id, harness=harness, budget=budget,
                trial=args.trial, trials=args.trials, source=args.source, out_root=args.root,
                trust_declared=bool(args.trust_declared), labels=labels,
                redact=not bool(args.no_redact), run_command=args.run_command,
                label=args.label, record=bool(args.record), store_path=args.store,
                overwrite=bool(args.overwrite),
            )
            _emit({
                "run_id": out["run_id"], "path": out["path"],
                "bench": out["manifest"]["bench"],
                "trial": out["manifest"]["trial"],
                "harness_hash": out["manifest"]["harness_hash"],
                "budget_hash": out["manifest"]["budget_hash"],
                "files": out["manifest"]["files"],
                "human_labels": out["manifest"]["human_labels"],
                "recorded": bool(out.get("recorded", False)),
                "store": out.get("store", ""),
            })
            return 0
        if args.command == "show":
            _emit(show_artifact(args.run_id, root=args.root, with_tasks=bool(args.with_tasks)))
            return 0
        if args.command == "verify":
            if args.verify_all:
                items = []
                for entry in list_artifacts(args.root):
                    if entry.get("error"):
                        items.append({"run_id": entry.get("run_id"), "ok": False,
                                      "errors": [entry["error"]]})
                    else:
                        items.append(verify_artifact(entry["path"]))
                payload = {"ok": all(item.get("ok") for item in items), "items": items}
                _emit(payload)
                return 0 if payload["ok"] else 1
            if not args.run_id:
                parser.error("verify requires RUN_ID or --all")
            run_dir = _resolve_run_dir(args.run_id, root=args.root)
            payload = verify_artifact(run_dir)
            _emit(payload)
            return 0 if payload.get("ok") else 1
        if args.command == "record":
            _emit(record_artifact_eval(args.run_id, root=args.root, store_path=args.store))
            return 0
        if args.command == "compare":
            policy = None
            if args.policy:
                policy = read_json_file(args.policy, label="regression policy")
                if not isinstance(policy, Mapping):
                    raise BenchArtifactError("regression policy must be a JSON object")
            card = compare_artifacts(args.baseline, args.candidate, root=args.root, policy=policy,
                                     store_path=args.store)
            text = json.dumps(card, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            if args.report:
                from qsight.bench.spec import atomic_write_text

                atomic_write_text(args.report, text)
            sys.stdout.write(text)
            if not card.get("ok") and not args.allow_regression:
                return 1
            return 0
        raise BenchArtifactError(f"unknown command: {args.command}")  # pragma: no cover
    except BenchError as exc:
        print(f"bench.artifacts: error: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "ARTIFACT_SCHEMA", "ARTIFACT_KIND", "SCORECARD_KIND", "DEFAULT_ROOT", "MANIFEST_NAME",
    "TASKS_NAME", "SCORECARD_NAME", "BenchArtifactError", "redact_sensitive", "validate_run_id",
    "normalize_trial", "normalize_harness", "normalize_budget", "build_artifact",
    "write_artifact", "export_artifact", "verify_artifact", "load_artifact",
    "list_artifacts", "show_artifact", "record_artifact_eval", "compare_artifacts", "main",
]


if __name__ == "__main__":  # pragma: no cover
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
