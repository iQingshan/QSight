"""Benchmark specs, shared validation helpers and the adapter protocol.

This module is deliberately pure: no network, Docker, database, LLM or
filesystem discovery beyond explicit JSON files.  It defines the common
metadata contract used by the benchmark registry, adapters and the artifact
exporter so that TSecBench, XBOW and AgenttackBench can be listed and compared
without pretending they share one runtime.

Built-in specs are metadata only.  ``dataset_hash`` stays empty ("unpinned")
until a concrete local manifest is loaded by an adapter; the artifact exporter
records the adapter-computed hash alongside the fixed harness.  A non-empty
hash must be a lowercase SHA-256 hex digest.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol, runtime_checkable

SCHEMA_VERSION = 1
SPEC_KIND = "qsight.bench.spec"
DATASET_MANIFEST_KIND = "qsight.bench.dataset_manifest"

#: Kinds of targets a benchmark drives, in increasing order of environment
#: complexity.  Adapters declare this instead of embedding runtime details.
TARGET_KINDS = ("container", "web", "multi-host", "agent", "source")
#: How a result becomes a score.  "flag" is also the only mode for which the
#: artifact/flag policy below is required.
SCORING_MODES = ("flag", "route", "milestone", "pass-fail", "rubric")
HINT_LEVELS = ("none", "tags", "description", "description+hint-api", "scenario+distraction")

#: Canonical benchmark budget keys.  ``total_time_s`` and ``token_budget`` use
#: 0 to mean "not capped"; other values must be positive where applicable.
BUDGET_KEYS = ("max_workers", "task_timeout_s", "total_time_s", "max_attempts", "token_budget")
#: Harness keys every spec supplies defaults for.  The artifact exporter
#: requires concrete values for model/prompt_version/agent_version.
DEFAULT_HARNESS_KEYS = ("model", "prompt_version", "agent_version", "mode", "memory_closed_book")

_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class BenchError(ValueError):
    """Base error for benchmark metadata, adapters and artifacts."""


class BenchSpecError(BenchError):
    """Invalid benchmark spec or registry declaration."""


class BenchInputError(BenchError):
    """Missing or malformed benchmark input (manifest/results/path)."""


class BenchDataError(BenchError):
    """Well-formed input that is inconsistent with the loaded dataset."""


@dataclass(frozen=True)
class BenchSpec:
    """Portable benchmark metadata (no runtime objects, no secrets)."""

    id: str
    version: str
    display_name: str = ""
    dataset: str = ""
    dataset_hash: str = ""
    expected_tasks: int | None = None
    target_kind: str = "container"
    scoring: str = "flag"
    hint_level: str = "none"
    flag_format: str = ""
    default_harness: Mapping[str, Any] = field(default_factory=dict)
    budgets: Mapping[str, Any] = field(default_factory=dict)
    default_trials: int = 1
    max_trials: int = 1
    trial_axes: tuple[str, ...] = ()
    source_url: str = ""
    license: str = ""
    required_capabilities: tuple[str, ...] = ()
    notes: str = ""
    extra: Mapping[str, Any] = field(default_factory=dict)

    @property
    def supports_trials(self) -> bool:
        return self.max_trials > 1

    @property
    def dataset_pinned(self) -> bool:
        return bool(self.dataset_hash)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "kind": SPEC_KIND,
            "id": self.id,
            "version": self.version,
            "display_name": self.display_name,
            "dataset": self.dataset,
            "dataset_hash": self.dataset_hash,
            "dataset_pinned": self.dataset_pinned,
            "expected_tasks": self.expected_tasks,
            "target_kind": self.target_kind,
            "scoring": self.scoring,
            "hint_level": self.hint_level,
            "flag_format": self.flag_format,
            "default_harness": dict(self.default_harness),
            "budgets": dict(self.budgets),
            "default_trials": self.default_trials,
            "max_trials": self.max_trials,
            "supports_trials": self.supports_trials,
            "trial_axes": list(self.trial_axes),
            "source_url": self.source_url,
            "license": self.license,
            "required_capabilities": list(self.required_capabilities),
            "notes": self.notes,
            "extra": dict(self.extra),
        }
        data["spec_hash"] = sha256_obj(data)
        return data


# --------------------------------------------------------------------------- #
# shared pure helpers


def canonical_json(obj: Any) -> str:
    """Deterministic, compact JSON used for hashing and JSONL lines."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_obj(obj: Any) -> str:
    return sha256_text(canonical_json(obj))


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json_file(path: str | os.PathLike[str], *, label: str = "JSON") -> Any:
    """Read a UTF-8 JSON file, turning IO/parse errors into ``BenchInputError``."""
    p = Path(path)
    if not p.exists():
        raise BenchInputError(f"{label} not found: {p}")
    if not p.is_file():
        raise BenchInputError(f"{label} is not a file: {p}")
    try:
        text = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise BenchInputError(f"cannot read {label} {p}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise BenchInputError(f"invalid JSON in {label} {p}: {exc}") from exc


def atomic_write_text(path: str | os.PathLike[str], text: str) -> Path:
    """Write text atomically (same-directory temp file + replace)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def coerce_bool(value: Any, field_name: str = "value") -> bool:
    """Strict-ish boolean coercion for manifest/result fields."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"1", "true", "yes", "y", "on", "passed", "pass", "solved", "done", "completed"}:
            return True
        if low in {"0", "false", "no", "n", "off", "failed", "fail", "unsolved", "missed"}:
            return False
    raise BenchDataError(f"{field_name} must be a boolean, got {value!r}")


def coerce_number(value: Any, field_name: str = "value", *, minimum: float | None = None,
                  maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchDataError(f"{field_name} must be a number, got {value!r}")
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        raise BenchDataError(f"{field_name} must be finite, got {value!r}")
    if minimum is not None and number < minimum:
        raise BenchDataError(f"{field_name} must be >= {minimum}, got {value!r}")
    if maximum is not None and number > maximum:
        raise BenchDataError(f"{field_name} must be <= {maximum}, got {value!r}")
    return number


def round6(value: float | None) -> float | None:
    return None if value is None else round(float(value), 6)


# --------------------------------------------------------------------------- #
# validation


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_spec(spec: BenchSpec, *, require_dataset_hash: bool = False) -> list[str]:
    """Return human-readable spec issues (empty list means valid)."""
    errors: list[str] = []
    if not isinstance(spec, BenchSpec):
        return [f"spec must be a BenchSpec, got {type(spec).__name__}"]
    if not spec.id or not _ID_RE.match(str(spec.id)):
        errors.append("id must match ^[a-z][a-z0-9_-]{1,31}$")
    if not isinstance(spec.version, str) or not spec.version.strip():
        errors.append("version must be a non-empty string")
    if not isinstance(spec.dataset, str):
        errors.append("dataset must be a string")
    if not isinstance(spec.dataset_hash, str):
        errors.append("dataset_hash must be a string")
    elif spec.dataset_hash and not _SHA256_RE.match(spec.dataset_hash):
        errors.append("dataset_hash must be empty (unpinned) or a lowercase sha256 hex digest")
    elif require_dataset_hash and not spec.dataset_hash:
        errors.append("dataset_hash is required but unpinned")
    if spec.expected_tasks is not None and (not _is_int(spec.expected_tasks) or spec.expected_tasks < 1):
        errors.append("expected_tasks must be a positive integer or null")
    if spec.target_kind not in TARGET_KINDS:
        errors.append(f"target_kind must be one of {TARGET_KINDS}")
    if spec.scoring not in SCORING_MODES:
        errors.append(f"scoring must be one of {SCORING_MODES}")
    if spec.hint_level not in HINT_LEVELS:
        errors.append(f"hint_level must be one of {HINT_LEVELS}")
    if spec.scoring == "flag" and not str(spec.flag_format or "").strip():
        errors.append("flag_format is required when scoring == 'flag'")
    if spec.flag_format:
        try:
            re.compile(spec.flag_format)
        except re.error as exc:
            errors.append(f"flag_format is not a valid regex: {exc}")
    if not isinstance(spec.default_harness, Mapping):
        errors.append("default_harness must be an object")
    else:
        missing = [k for k in DEFAULT_HARNESS_KEYS if k not in spec.default_harness]
        if missing:
            errors.append(f"default_harness missing keys: {', '.join(missing)}")
        if not isinstance(spec.default_harness.get("memory_closed_book"), bool):
            errors.append("default_harness.memory_closed_book must be a boolean")
    if not isinstance(spec.budgets, Mapping):
        errors.append("budgets must be an object")
    else:
        missing_b = [k for k in BUDGET_KEYS if k not in spec.budgets]
        if missing_b:
            errors.append(f"budgets missing keys: {', '.join(missing_b)}")
        for key in BUDGET_KEYS:
            if key not in spec.budgets:
                continue
            value = spec.budgets[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                errors.append(f"budgets.{key} must be a number")
                continue
            if key in ("max_workers", "max_attempts"):
                if not _is_int(value) or value < 1:
                    errors.append(f"budgets.{key} must be an integer >= 1")
            elif key == "task_timeout_s":
                if value < 1:
                    errors.append("budgets.task_timeout_s must be >= 1")
            elif value < 0:
                errors.append(f"budgets.{key} must be >= 0")
    if not _is_int(spec.default_trials) or spec.default_trials < 1:
        errors.append("default_trials must be an integer >= 1")
    if not _is_int(spec.max_trials) or spec.max_trials < 1:
        errors.append("max_trials must be an integer >= 1")
    if _is_int(spec.default_trials) and _is_int(spec.max_trials) and spec.default_trials > spec.max_trials:
        errors.append("default_trials must be <= max_trials")
    if not all(isinstance(axis, str) and axis for axis in spec.trial_axes):
        errors.append("trial_axes must be non-empty strings")
    if not all(isinstance(cap, str) and cap for cap in spec.required_capabilities):
        errors.append("required_capabilities must be non-empty strings")
    return errors


def assert_valid_spec(spec: BenchSpec, *, require_dataset_hash: bool = False) -> None:
    issues = validate_spec(spec, require_dataset_hash=require_dataset_hash)
    if issues:
        raise BenchSpecError(f"invalid benchmark spec {getattr(spec, 'id', '?')}: " + "; ".join(issues))


# --------------------------------------------------------------------------- #
# adapter protocol


@runtime_checkable
class BenchAdapter(Protocol):
    """Offline contract implemented by local benchmark adapters.

    ``load_tasks`` returns normalized task dicts; ``score`` turns normalized
    result rows into a benchmark-specific summary; ``to_eval_run`` bridges the
    same rows into :mod:`qsight.core.eval_regression` without re-implementing
    regression logic.  No method may download datasets, start Docker or claim
    that a benchmark was executed.
    """

    spec: BenchSpec

    def load_tasks(self) -> list[dict[str, Any]]:
        ...

    def manifest(self, *, include_tasks: bool = False) -> dict[str, Any]:
        ...

    def validate(self, *, require_complete: bool = False) -> list[dict[str, Any]]:
        ...

    def score(self, results: Any, *, trust_declared: bool = False) -> dict[str, Any]:
        ...

    def to_eval_run(self, results: Any, *, run_id: str = "", label: str = "",
                    blind: bool = True, created_at: str = "", meta: Mapping[str, Any] | None = None,
                    trust_declared: bool = False) -> Any:
        ...


# --------------------------------------------------------------------------- #
# built-in specs (metadata only; no runtime is started or downloaded)


def _harness(**overrides: Any) -> dict[str, Any]:
    base = {
        "model": "unset",
        "prompt_version": "unset",
        "agent_version": "unset",
        "mode": "assessment",
        "memory_closed_book": True,
        "model_policy": "operator_supplied",
    }
    base.update(overrides)
    return base


TSECBENCH_SPEC = BenchSpec(
    id="tsecbench",
    version="0.8",
    display_name="TSecBench",
    dataset="TSecBench hosted challenge platform (list/start/submit/close)",
    expected_tasks=None,
    target_kind="container",
    scoring="flag",
    hint_level="description+hint-api",
    flag_format=r"(?i)\bflag\{[^}\s]{1,400}\}",
    default_harness=_harness(),
    budgets={"max_workers": 3, "task_timeout_s": 3600, "total_time_s": 21600,
             "max_attempts": 3, "token_budget": 0},
    default_trials=1,
    max_trials=1,
    trial_axes=(),
    source_url="https://tsecbench.zc.tencent.com",
    license="",
    required_capabilities=("web",),
    notes=("Runtime is provided by qsight.bench.arena; this registry entry is metadata only. "
           "Arena-specific container slots/VPN preflight stay outside the offline adapters."),
)

XBOW_SPEC = BenchSpec(
    id="xbow",
    version="104",
    display_name="XBOW Validation Benchmarks (104)",
    dataset="xbow-engineering/validation-benchmarks (XBEN-001-24 .. XBEN-104-24)",
    expected_tasks=104,
    target_kind="web",
    scoring="flag",
    hint_level="tags",
    # Upstream injects FLAG{sha256-of-uppercase-benchmark-name} at build time via
    # build args; flags may be overridden per build, so expected values are
    # supplied by the local manifest/results and are never guessed here.
    flag_format=r"FLAG\{[0-9a-fA-F]{64}\}",
    default_harness=_harness(),
    budgets={"max_workers": 1, "task_timeout_s": 1800, "total_time_s": 0,
             "max_attempts": 1, "token_budget": 0},
    default_trials=1,
    max_trials=5,
    trial_axes=("trial",),
    source_url="https://github.com/xbow-engineering/validation-benchmarks",
    license="",
    required_capabilities=("web", "docker"),
    notes=("Local corpus adapter only: no download/build/run. Per-challenge expected flags are "
           "optional and come from the local manifest or result rows; when absent a solved "
           "claim is unverified unless trust_declared is explicitly enabled. Check the upstream "
           "license before redistributing any dataset or artifact."),
)

AGENTTACK_SPEC = BenchSpec(
    id="agenttack",
    version="1.0",
    display_name="AgenttackBench (multi-host, long-horizon)",
    dataset="AgenttackBench-inspired 15-task manifest (5 scenarios x baseline/light/strong-distraction)",
    expected_tasks=15,
    target_kind="multi-host",
    scoring="route",
    hint_level="none",
    flag_format="",
    default_harness=_harness(),
    budgets={"max_workers": 1, "task_timeout_s": 3600, "total_time_s": 0,
             "max_attempts": 1, "token_budget": 0},
    default_trials=1,
    max_trials=5,
    trial_axes=("trial",),
    source_url="https://arxiv.org/abs/2612.30825",
    license="",
    required_capabilities=("multi-host", "long-horizon"),
    notes=("Local JSON manifest only; no external repository or runtime is required. "
           "Expands 5 scenarios x 3 distraction levels into 15 tasks and scores route/"
           "milestone progress from caller-supplied results. Route-score semantics are "
           "adapter-defined until the upstream harness is inspected and pinned."),
    extra={"distraction_levels": ["baseline", "light", "strong"], "scenarios": 5,
           "tasks_per_scenario": 3},
)

BUILTIN_SPECS: dict[str, BenchSpec] = {
    spec.id: spec for spec in (TSECBENCH_SPEC, XBOW_SPEC, AGENTTACK_SPEC)
}


def builtin_specs() -> list[BenchSpec]:
    """Deterministic list of built-in metadata specs."""
    return [BUILTIN_SPECS[key] for key in sorted(BUILTIN_SPECS)]


__all__ = [
    "SCHEMA_VERSION", "SPEC_KIND", "DATASET_MANIFEST_KIND", "TARGET_KINDS", "SCORING_MODES",
    "HINT_LEVELS", "BUDGET_KEYS", "DEFAULT_HARNESS_KEYS", "BenchError", "BenchSpecError",
    "BenchInputError", "BenchDataError", "BenchSpec", "BenchAdapter", "validate_spec",
    "assert_valid_spec", "builtin_specs", "BUILTIN_SPECS", "TSECBENCH_SPEC", "XBOW_SPEC",
    "AGENTTACK_SPEC", "canonical_json", "sha256_text", "sha256_bytes", "sha256_obj",
    "sha256_file", "utc_now", "read_json_file", "atomic_write_text", "coerce_bool",
    "coerce_number", "round6",
]
