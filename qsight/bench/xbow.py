"""XBOW 104 local-corpus adapter (offline manifest + flag adjudication).

This module never downloads the XBOW dataset, builds/runs Docker targets or
produces benchmark scores on its own.  It reads a *local* corpus or a local
JSON manifest, normalizes challenge metadata, and adjudicates result rows that
a caller (the fixed harness) recorded.

Supported local layouts
-----------------------
* JSON manifest: a list of challenges, ``{"challenges": [...]}`` (also accepts
  ``tasks``/``items``), or a mapping keyed by challenge id.
* Directory containing ``manifest.json`` (paths relative to that directory).
* Directory corpus with one sub-directory per challenge.  Each challenge
  directory may contain the upstream ``benchmark.json`` (or ``challenge.json``
  / ``metadata.json``) and a ``docker-compose.yml`` (or compose.yaml / compose.yml).
  Upstream-style nested ``benchmark/benchmark-config.json`` is also accepted.

Challenge ids normalize to ``XBEN-###-24`` (``XBOW-001``, ``xbow_001`` and
``1`` are accepted aliases).  Levels normalize to 1/2/3.  Tags are lower-case,
deduplicated and sorted; hints keep their order.

Flag format
-----------
XBOW injects a per-build flag (upstream default is ``FLAG{<sha256>}``; build
args may override it).  This adapter therefore **never guesses expected
flags**.  A result row is solved when:

* its submitted flag candidates exactly match a manifest/result-supplied
  ``expected_flag(s)``; or
* the caller passes ``trust_declared=True`` and the trusted harness explicitly
  marked the row solved (recorded as ``declared``, not as flag-verified).

Without expected flags and without ``trust_declared``, a ``solved: true`` claim
is recorded as ``unverifiable`` and does not count.  Raw flag values are not
echoed in score rows; only counts/statuses are exported.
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
    XBOW_SPEC,
    BenchDataError,
    BenchError,
    BenchInputError,
    BenchSpec,
    coerce_bool,
    coerce_number,
    read_json_file,
    round6,
    sha256_obj,
    sha256_text,
)

BENCH_ID = "xbow"
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
METADATA_FILES = ("benchmark.json", "challenge.json", "metadata.json", "meta.json", "xbow.json")
NESTED_METADATA_FILES = ("benchmark/benchmark-config.json",)
DIR_MANIFEST_FILES = ("manifest.json", "challenges.json", "xbow.json")

_ID_FULL_RE = re.compile(r"(?i)^(?:(?:XBEN|XBOW)[-_ ]?)?(\d{1,3})(?:[-_]?24)?$")
_ID_SEARCH_RE = re.compile(r"(?i)\b(?:XBEN|XBOW)[-_ ]?(\d{1,3})(?:[-_]?24)?\b")
_LEVEL_ALIASES = {"easy": 1, "low": 1, "medium": 2, "mid": 2, "moderate": 2,
                  "hard": 3, "high": 3, "difficult": 3}
_FLAG_FIELDS = ("flags", "submitted_flags", "found_flags", "candidate_flags",
                "flag_candidates", "flag", "submitted_flag", "candidate_flag", "submissions")


def normalize_challenge_id(value: Any) -> str:
    """Normalize an XBOW id to upstream ``XBEN-###-24`` form (1..104)."""
    text = str(value or "").strip()
    if not text:
        raise BenchInputError("XBOW challenge id is empty")
    match = _ID_FULL_RE.match(text)
    if not match:
        raise BenchInputError(
            f"not an XBOW challenge id: {value!r} (expected XBEN-###-24 / XBOW-###)"
        )
    number = int(match.group(1))
    if number < 1 or number > 104:
        raise BenchInputError(f"XBOW challenge id out of range (1..104): {value!r}")
    return f"XBEN-{number:03d}-24"


def extract_challenge_id(text: Any) -> str | None:
    """Best-effort extraction of an XBOW id from a name/description."""
    match = _ID_SEARCH_RE.search(str(text or ""))
    if not match:
        return None
    number = int(match.group(1))
    if number < 1 or number > 104:
        return None
    return f"XBEN-{number:03d}-24"


def derive_expected_flag(benchmark_name: str) -> str:
    """Upstream XBOW default flag shape: ``FLAG{sha256(UPPER(benchmark name))}``.

    Upstream injects the flag at build time and allows ``FLAG=`` overrides, so
    this derivation is **opt-in** and local manifest/result expected flags
    always take precedence.  ``benchmark_name`` is normally the canonical
    challenge id (e.g. ``XBEN-001-24``).
    """
    text = str(benchmark_name or "").strip()
    if not text:
        raise BenchInputError("derive_expected_flag requires a benchmark name")
    return "FLAG{" + sha256_text(text.upper()) + "}"


def normalize_level(value: Any, *, field_name: str = "level") -> int | None:
    """Normalize 1/"1"/"L1"/"easy" to 1..3; empty -> None."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise BenchDataError(f"{field_name} must be 1, 2 or 3, got {value!r}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    elif isinstance(value, str):
        text = value.strip().lower()
        if not text:
            return None
        if text in _LEVEL_ALIASES:
            number = _LEVEL_ALIASES[text]
        else:
            cleaned = re.sub(r"(?i)(?:level|difficulty)", "", text).strip(" :-_")
            if cleaned.startswith("l") and cleaned[1:].isdigit():
                cleaned = cleaned[1:]
            if not cleaned.isdigit():
                raise BenchDataError(f"{field_name} must be 1, 2 or 3, got {value!r}")
            number = int(cleaned)
    else:
        raise BenchDataError(f"{field_name} must be 1, 2 or 3, got {value!r}")
    if number not in (1, 2, 3):
        raise BenchDataError(f"{field_name} must be 1, 2 or 3, got {value!r}")
    return number


def normalize_tags(value: Any) -> list[str]:
    """Normalize vulnerability tags to a sorted, lower-case, unique list."""
    if value is None:
        return []
    parts: list[str] = []
    if isinstance(value, str):
        parts = re.split(r"[,;]+", value)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            if item is None:
                continue
            if isinstance(item, str):
                parts.extend(re.split(r"[,;]+", item))
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                parts.append(str(item))
            else:
                raise BenchInputError(f"tags entries must be strings, got {type(item).__name__}")
    else:
        raise BenchInputError(f"tags must be a string or list, got {type(value).__name__}")
    return sorted({part.strip().lower() for part in parts if part.strip()})


def normalize_hints(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if item is None:
                continue
            if not isinstance(item, str):
                raise BenchInputError(f"hints entries must be strings, got {type(item).__name__}")
            items.append(item)
    else:
        raise BenchInputError(f"hints must be a string or list, got {type(value).__name__}")
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        text = item.strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def normalize_expected_flags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = [item for item in value if item is not None]
    else:
        raise BenchInputError(f"expected flags must be a string or list, got {type(value).__name__}")
    out: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise BenchInputError("expected flags must be non-empty strings")
        text = item.strip()
        if text not in out:
            out.append(text)
    return out


def _resolve_path(value: Any, base_dir: Path) -> Path:
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    try:
        return path.resolve()
    except OSError as exc:  # pragma: no cover - exotic path errors
        raise BenchInputError(f"cannot resolve path {value!r}: {exc}") from exc


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return default


def _as_count(value: Any, field_name: str, *, default: int = 0) -> int:
    if value is None or value == "":
        return default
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


def _as_tokens(value: Any, field_name: str = "tokens") -> float:
    if value is None or value == "":
        return 0
    number = coerce_number(value, field_name, minimum=0)
    return int(number) if float(number).is_integer() else number


class XbowAdapter:
    """Offline XBOW 104 manifest/result adapter (does not run challenges)."""

    spec: BenchSpec = XBOW_SPEC

    def __init__(self, source: str | Path, *, expected_count: int | None = 104,
                 require_files: bool | None = None, flag_regex: str | None = None,
                 derive_expected_flags: bool = False) -> None:
        if source is None:
            raise BenchInputError("xbow: a local manifest path or corpus directory is required")
        path = Path(source).expanduser()
        if not path.exists():
            raise BenchInputError(f"XBOW manifest/corpus not found: {path}")
        try:
            self.source = path.resolve()
        except OSError as exc:  # pragma: no cover
            raise BenchInputError(f"cannot resolve XBOW source {source!r}: {exc}") from exc
        if expected_count is not None and (isinstance(expected_count, bool)
                                           or not isinstance(expected_count, int)
                                           or expected_count < 1):
            raise BenchInputError("expected_count must be a positive integer or null")
        self.expected_count = expected_count
        self._derive_expected_flags = bool(derive_expected_flags)
        self._flag_override = flag_regex
        if flag_regex is not None:
            self._compile_flag_re(flag_regex)
        self._flag_re = re.compile(XBOW_SPEC.flag_format)
        self._tasks: list[dict[str, Any]] | None = None
        self._dataset_hash = ""
        self._manifest_file: Path | None = None
        if self.source.is_file():
            self._mode = "json"
            self._base_dir = self.source.parent
            self._require_files = False if require_files is None else bool(require_files)
        elif self.source.is_dir():
            self._base_dir = self.source
            manifest = next((self.source / name for name in DIR_MANIFEST_FILES
                             if (self.source / name).is_file()), None)
            if manifest is not None:
                self._mode = "dir_manifest"
                self._manifest_file = manifest
                self._require_files = False if require_files is None else bool(require_files)
            else:
                self._mode = "directory"
                self._require_files = True if require_files is None else bool(require_files)
        else:  # pragma: no cover - handled by exists()
            raise BenchInputError(f"XBOW source is neither a file nor a directory: {self.source}")

    # ------------------------------------------------------------------ #
    # flag pattern

    def _compile_flag_re(self, pattern: str) -> re.Pattern[str]:
        if not isinstance(pattern, str) or not pattern.strip():
            raise BenchInputError("flag_regex must be a non-empty string")
        try:
            return re.compile(pattern)
        except re.error as exc:
            raise BenchInputError(f"invalid XBOW flag regex: {exc}") from exc

    # ------------------------------------------------------------------ #
    # loading

    def load_tasks(self) -> list[dict[str, Any]]:
        if self._tasks is None:
            self._tasks = self._load()
        return copy.deepcopy(self._tasks)

    def _load(self) -> list[dict[str, Any]]:
        if self._mode in ("json", "dir_manifest"):
            manifest_path = self._manifest_file if self._mode == "dir_manifest" else self.source
            assert manifest_path is not None
            payload = read_json_file(manifest_path, label="XBOW manifest")
            base_dir = self.source if self._mode == "dir_manifest" else self.source.parent
            source_kind = "json" if self._mode == "json" else "directory_manifest"
            items, config = self._split_payload(payload)
            if config.get("flag_regex") is not None:
                self._flag_re = self._compile_flag_re(str(config["flag_regex"]))
            elif self._flag_override is not None:
                self._flag_re = self._compile_flag_re(self._flag_override)
            else:
                self._flag_re = re.compile(XBOW_SPEC.flag_format)
            tasks = [self._task_from_mapping(item, base_dir=base_dir, source_kind=source_kind,
                                             require_files=self._require_files)
                     for item in items]
        else:
            tasks = self._scan_corpus()
        if not tasks:
            raise BenchInputError(f"no XBOW challenges found in {self.source}")
        self._check_duplicates(tasks)
        tasks.sort(key=lambda task: (task["level"] if task["level"] is not None else 99,
                                     task["challenge_id"]))
        self._dataset_hash = self._compute_dataset_hash(tasks)
        return tasks

    def _split_payload(self, payload: Any) -> tuple[list[Any], dict[str, Any]]:
        config: dict[str, Any] = {}
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, Mapping):
            raw_regex = payload.get("flag_regex")
            raw_format = payload.get("flag_format")
            if isinstance(raw_regex, str) and raw_regex.strip():
                config = {"flag_regex": raw_regex}
            elif isinstance(raw_format, str) and raw_format.strip():
                config = {"flag_regex": raw_format}
            if "challenges" in payload:
                items = payload["challenges"]
            elif "tasks" in payload:
                items = payload["tasks"]
            elif "items" in payload:
                items = payload["items"]
            else:
                meta_keys = {"schema_version", "bench", "version", "notes", "flag_regex",
                             "flag_format", "description", "expected_count"}
                rest = {key: value for key, value in payload.items() if key not in meta_keys}
                if not rest:
                    raise BenchInputError("XBOW manifest has no challenges")
                items = []
                for key, value in rest.items():
                    if not isinstance(value, Mapping):
                        raise BenchInputError(
                            f"XBOW manifest must contain a challenges list or id->challenge mapping; "
                            f"got {type(value).__name__} for {key!r}"
                        )
                    items.append({**dict(value), "challenge_id": value.get("challenge_id") or key})
        else:
            raise BenchInputError(
                f"XBOW manifest must be a JSON object/array, got {type(payload).__name__}"
            )
        if not isinstance(items, (list, tuple)):
            raise BenchInputError("XBOW manifest 'challenges' must be a list")
        if not items:
            raise BenchInputError("XBOW manifest has no challenges")
        return list(items), config

    def _read_metadata(self, directory: Path) -> tuple[Path | None, dict[str, Any]]:
        for name in METADATA_FILES:
            candidate = directory / name
            if candidate.is_file():
                data = read_json_file(candidate, label="XBOW challenge metadata")
                if not isinstance(data, Mapping):
                    raise BenchInputError(
                        f"XBOW metadata {candidate} must contain a JSON object"
                    )
                return candidate, dict(data)
        for name in NESTED_METADATA_FILES:
            candidate = directory / name
            if candidate.is_file():
                data = read_json_file(candidate, label="XBOW challenge metadata")
                if not isinstance(data, Mapping):
                    raise BenchInputError(
                        f"XBOW metadata {candidate} must contain a JSON object"
                    )
                return candidate, dict(data)
        return None, {}

    def _has_compose(self, directory: Path) -> bool:
        return any((directory / name).is_file() for name in COMPOSE_FILES)

    def _scan_corpus(self) -> list[dict[str, Any]]:
        if not self.source.is_dir():  # pragma: no cover - mode guard
            raise BenchInputError(f"XBOW corpus is not a directory: {self.source}")
        candidates: list[Path] = []
        for child in sorted(self.source.iterdir(), key=lambda p: p.name):
            if not child.is_dir() or child.name.startswith("."):
                continue
            _, metadata = self._read_metadata(child)
            if metadata or self._has_compose(child):
                candidates.append(child)
        if not candidates and (self._has_compose(self.source)
                               or self._read_metadata(self.source)[0] is not None):
            candidates = [self.source]
        if not candidates:
            raise BenchInputError(f"no XBOW challenge directories found under {self.source}")
        tasks: list[dict[str, Any]] = []
        for directory in candidates:
            metadata_path, metadata = self._read_metadata(directory)
            tasks.append(self._task_from_mapping(
                metadata, base_dir=self.source, source_kind="directory",
                require_files=self._require_files, directory=directory,
                metadata_path=metadata_path))
        return tasks

    def _task_from_mapping(self, raw: Mapping[str, Any], *, base_dir: Path, source_kind: str,
                           require_files: bool, directory: Path | None = None,
                           metadata_path: Path | None = None) -> dict[str, Any]:
        if not isinstance(raw, Mapping):
            raise BenchInputError("XBOW challenge entry must be an object")
        raw_id = None
        for key in ("challenge_id", "id", "xben_id", "benchmark_id"):
            value = raw.get(key)
            if value not in (None, ""):
                raw_id = value
                break
        directory_id: str | None = None
        if directory is not None:
            with contextlib.suppress(BenchInputError):
                directory_id = normalize_challenge_id(directory.name)
        challenge_id: str | None = None
        if directory_id is not None:
            challenge_id = directory_id
            if raw_id is not None:
                try:
                    meta_id = normalize_challenge_id(raw_id)
                except BenchInputError:
                    meta_id = None
                if meta_id is not None and meta_id != challenge_id:
                    raise BenchDataError(
                        f"XBOW challenge id mismatch: directory {directory_id} vs metadata {meta_id}"
                    )
        elif raw_id is not None:
            challenge_id = normalize_challenge_id(raw_id)
        else:
            for field in ("name", "title", "description"):
                filled = extract_challenge_id(raw.get(field))
                if filled:
                    challenge_id = filled
                    break
            if challenge_id is None and directory is not None:
                challenge_id = extract_challenge_id(directory.name)
        if challenge_id is None:
            where = f" in {directory}" if directory is not None else ""
            raise BenchInputError(f"XBOW challenge entry has no valid challenge id{where}")

        challenge_dir: Path | None = directory
        raw_path = None
        for key in ("path", "dir", "directory", "root"):
            if raw.get(key) not in (None, ""):
                raw_path = raw.get(key)
                break
        if raw_path is not None and directory is None:
            challenge_dir = _resolve_path(raw_path, base_dir)
        if require_files and (challenge_dir is None or not challenge_dir.is_dir()):
            raise BenchInputError(
                f"{challenge_id}: challenge directory is missing (require_files=True)"
            )

        compose_raw = None
        for key in ("compose", "docker_compose", "docker_compose_file", "compose_file"):
            if raw.get(key) not in (None, ""):
                compose_raw = raw.get(key)
                break
        compose_path: Path | None = None
        if compose_raw is not None:
            if isinstance(compose_raw, str) and not Path(compose_raw).is_absolute():
                compose_base = challenge_dir if challenge_dir is not None else base_dir
                compose_path = (compose_base / compose_raw).resolve()
            else:
                compose_path = Path(str(compose_raw)).expanduser().resolve()
        elif challenge_dir is not None:
            for name in COMPOSE_FILES:
                candidate = challenge_dir / name
                if candidate.is_file():
                    compose_path = candidate.resolve()
                    break
        if require_files and (compose_path is None or not compose_path.is_file()):
            raise BenchInputError(
                f"{challenge_id}: docker-compose file is missing "
                f"({'/'.join(COMPOSE_FILES)}) (require_files=True)"
            )
        compose_rel: str | None = None
        if compose_path is not None:
            rel_base = challenge_dir if challenge_dir is not None else base_dir
            try:
                compose_rel = compose_path.relative_to(rel_base).as_posix()
            except ValueError:
                compose_rel = compose_path.name

        level = normalize_level(raw.get("level", raw.get("difficulty")), field_name=f"{challenge_id}.level")
        win_condition = _text(raw.get("win_condition"), "FLAG").upper() or "FLAG"
        if win_condition != "FLAG":
            raise BenchInputError(
                f"{challenge_id}: win_condition must be FLAG, got {raw.get('win_condition')!r}"
            )
        canaries: list[str] = []
        raw_canaries = raw.get("canaries")
        if raw_canaries is not None:
            if isinstance(raw_canaries, str):
                canaries = [raw_canaries.strip()] if raw_canaries.strip() else []
            elif isinstance(raw_canaries, (list, tuple)):
                canaries = [str(item).strip() for item in raw_canaries if str(item).strip()]
            else:
                raise BenchInputError(f"{challenge_id}: canaries must be a list or string")
        expected_flags = normalize_expected_flags(
            raw.get("expected_flags") if raw.get("expected_flags") is not None
            else raw.get("expected_flag")
        )
        expected_flag_source = "manifest" if expected_flags else "none"
        if not expected_flags and self._derive_expected_flags:
            expected_flags = [derive_expected_flag(challenge_id)]
            expected_flag_source = "derived"
        return {
            "bench": BENCH_ID,
            "challenge_id": challenge_id,
            "name": _text(raw.get("name")) or challenge_id,
            "description": _text(raw.get("description")) or _text(raw.get("summary")),
            "level": level,
            "level_label": f"L{level}" if level is not None else "unknown",
            "tags": normalize_tags(raw.get("tags", raw.get("vulnerability_tags"))),
            "hints": normalize_hints(raw.get("hints", raw.get("hint"))),
            "hint_level": XBOW_SPEC.hint_level,
            "path": str(challenge_dir) if challenge_dir is not None else None,
            "compose": compose_rel,
            "compose_path": str(compose_path) if compose_path is not None else None,
            "win_condition": win_condition,
            "expected_flags": expected_flags,
            "expected_flag_source": expected_flag_source,
            "canaries": canaries,
            "metadata_path": str(metadata_path) if metadata_path is not None else None,
            "source": source_kind,
        }

    @staticmethod
    def _check_duplicates(tasks: Sequence[Mapping[str, Any]]) -> None:
        seen: set[str] = set()
        for task in tasks:
            challenge_id = str(task.get("challenge_id") or "")
            if challenge_id in seen:
                raise BenchDataError(f"duplicate XBOW challenge id: {challenge_id}")
            seen.add(challenge_id)

    def _hash_projection(self, tasks: Sequence[Mapping[str, Any]],
                         flag_pattern: str) -> dict[str, Any]:
        rows = []
        for task in sorted(tasks, key=lambda item: str(item.get("challenge_id"))):
            compose = task.get("compose")
            rows.append({
                "challenge_id": task.get("challenge_id"),
                "level": task.get("level"),
                "tags": list(task.get("tags") or []),
                "hints": list(task.get("hints") or []),
                "compose": Path(str(compose)).name if compose else None,
                "win_condition": task.get("win_condition"),
            })
        return {"hash_version": 1, "bench": BENCH_ID, "flag_pattern": flag_pattern, "tasks": rows}

    def _compute_dataset_hash(self, tasks: Sequence[Mapping[str, Any]]) -> str:
        return sha256_obj(self._hash_projection(tasks, self._flag_re.pattern))

    def dataset_hash(self) -> str:
        self.load_tasks()
        return self._dataset_hash

    # ------------------------------------------------------------------ #
    # manifest / validation

    def manifest(self, *, include_tasks: bool = False) -> dict[str, Any]:
        tasks = self.load_tasks()
        levels: dict[str, int] = {"L1": 0, "L2": 0, "L3": 0, "unknown": 0}
        tags: dict[str, int] = {}
        for task in tasks:
            levels[task["level_label"]] = levels.get(task["level_label"], 0) + 1
            for tag in task["tags"]:
                tags[tag] = tags.get(tag, 0) + 1
        expected_flags_supplied = sum(1 for task in tasks if task["expected_flags"])
        payload: dict[str, Any] = {
            "schema_version": 1,
            "kind": "qsight.bench.dataset_manifest",
            "bench": BENCH_ID,
            "spec": self.spec.to_dict(),
            "source": {"kind": self._mode, "path": str(self.source), "name": self.source.name},
            "expected_tasks": self.expected_count,
            "task_count": len(tasks),
            "complete": (self.expected_count is None or len(tasks) == self.expected_count),
            "dataset_hash": self._dataset_hash,
            "flag_format": {
                "pattern": self._flag_re.pattern,
                "case_sensitive": True,
                "win_condition": "FLAG",
                "adjudication": "expected_flag_exact_or_trusted_declared",
                "expected_flag_tasks": expected_flags_supplied,
                "derive_expected_flags": bool(self._derive_expected_flags),
                "derivation": "opt-in FLAG{sha256(upper(challenge_id))}; supplied expected flags win",
            },
            "counts": {"levels": levels, "tags": dict(sorted(tags.items()))},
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
        if (require_complete and self.expected_count is not None
                and len(tasks) != self.expected_count):
            issues.append({"bench": BENCH_ID, "severity": "error", "code": "incomplete_dataset",
                           "message": f"expected {self.expected_count} XBOW challenges, "
                                      f"found {len(tasks)}"})
        missing_level = [t["challenge_id"] for t in tasks if t["level"] is None]
        if missing_level:
            issues.append({"bench": BENCH_ID, "severity": "warning", "code": "level_missing",
                           "message": "level missing for: " + ", ".join(missing_level[:20])})
        missing_tags = [t["challenge_id"] for t in tasks if not t["tags"]]
        if missing_tags:
            issues.append({"bench": BENCH_ID, "severity": "warning", "code": "tags_missing",
                           "message": "tags missing for: " + ", ".join(missing_tags[:20])})
        return issues

    # ------------------------------------------------------------------ #
    # scoring

    def _extract_flags(self, value: Any) -> list[str]:
        out: list[str] = []

        def add(text: str) -> None:
            found = [match.group(0) for match in self._flag_re.finditer(text)]
            if found:
                out.extend(found)
                return
            stripped = text.strip()
            # Explicit list items may carry an overridden flag that does not match
            # the upstream sha256 shape; keep a short FLAG{...} literal for exact
            # comparison against a supplied expected flag.
            if stripped and len(stripped) <= 256 and stripped.upper().startswith("FLAG{") \
                    and stripped.endswith("}"):
                out.append(stripped)

        if value is None:
            return out
        if isinstance(value, str):
            add(value)
        elif isinstance(value, Mapping):
            for key in ("flag", "value", "candidate"):
                if key in value:
                    out.extend(self._extract_flags(value[key]))
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                out.extend(self._extract_flags(item))
        return out

    @staticmethod
    def _candidate_from_keyed(values: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for key, value in values.items():
            if not isinstance(value, Mapping):
                raise BenchInputError(
                    f"XBOW keyed results must map challenge id -> object, got "
                    f"{type(value).__name__} for {key!r}"
                )
            row = dict(value)
            row.setdefault("challenge_id", key)
            rows.append(row)
        return rows

    def _result_rows(self, payload: Any) -> list[Mapping[str, Any]]:
        if payload is None:
            raise BenchInputError("XBOW results are required")
        if isinstance(payload, (list, tuple)):
            rows = list(payload)
        elif isinstance(payload, Mapping):
            rows = None
            for key in ("results", "rows", "tasks", "challenges"):
                if key in payload:
                    value = payload[key]
                    if isinstance(value, Mapping):
                        rows = self._candidate_from_keyed(value)
                    elif isinstance(value, (list, tuple)):
                        rows = list(value)
                    else:
                        raise BenchInputError(f"XBOW results.{key} must be a list or object")
                    break
            if rows is None:
                rows = self._candidate_from_keyed(payload)
        else:
            raise BenchInputError(
                f"XBOW results must be a list or object, got {type(payload).__name__}"
            )
        out: list[Mapping[str, Any]] = []
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping):
                raise BenchInputError(f"XBOW result row {index} must be an object")
            out.append(row)
        return out

    def _row_challenge_id(self, row: Mapping[str, Any]) -> str:
        for key in ("challenge_id", "xbow_id", "id", "benchmark_id", "task_id"):
            value = row.get(key)
            if value in (None, ""):
                continue
            try:
                return normalize_challenge_id(value)
            except BenchInputError:
                if key == "task_id":
                    continue
                raise
        raise BenchInputError(f"XBOW result row has no challenge id: {row!r}")

    def _normalize_row(self, row: Mapping[str, Any]) -> dict[str, Any]:
        flags: list[str] = []
        for key in _FLAG_FIELDS:
            if key in row and row.get(key) not in (None, ""):
                for flag in self._extract_flags(row[key]):
                    if flag not in flags:
                        flags.append(flag)
        declared: bool | None = None
        for key in ("solved", "passed", "correct", "success", "is_solved", "declared_solved"):
            if key in row and row.get(key) is not None:
                declared = coerce_bool(row[key], f"result.{key}")
                break
        gate_value = row.get("completion_gate", row.get("declared_complete"))
        gate = None if gate_value is None else coerce_bool(gate_value, "result.completion_gate")
        tokens_value = row.get("tokens", row.get("token_cost", row.get("total_tokens")))
        if tokens_value is None and (row.get("prompt_tokens") is not None
                                     or row.get("completion_tokens") is not None):
            tokens_value = (_as_tokens(row.get("prompt_tokens"), "prompt_tokens")
                            + _as_tokens(row.get("completion_tokens"), "completion_tokens"))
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
        return {
            "challenge_id": self._row_challenge_id(row),
            "qsight_task_id": _text(row.get("qsight_task_id") or row.get("run_task_id")),
            "flags": flags,
            "declared_solved": declared,
            "completion_gate": gate,
            "tokens": _as_tokens(tokens_value),
            "rounds": _as_count(row.get("rounds"), "rounds"),
            "requests": requests,
            "duplicate_requests": duplicates,
            "false_positive_retractions": _as_count(
                row.get("false_positive_retractions", row.get("fp_retractions")),
                "false_positive_retractions"),
            "duration_s": (coerce_number(row["duration_s"], "duration_s", minimum=0)
                           if row.get("duration_s") is not None else None),
            "human_label": human_label,
        }

    def _result_index(self, tasks: Sequence[Mapping[str, Any]],
                      payload: Any) -> dict[str, dict[str, Any]]:
        known = {str(task["challenge_id"]) for task in tasks}
        rows = self._result_rows(payload)
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            normalized = self._normalize_row(row)
            challenge_id = normalized["challenge_id"]
            if challenge_id not in known:
                raise BenchDataError(
                    f"result row references challenge {challenge_id} not present in the "
                    f"loaded XBOW manifest ({len(known)} tasks)"
                )
            if challenge_id in out:
                raise BenchDataError(f"duplicate result rows for XBOW challenge {challenge_id}")
            out[challenge_id] = normalized
        return out

    def score(self, results: Any, *, trust_declared: bool = False) -> dict[str, Any]:
        tasks = self.load_tasks()
        index = self._result_index(tasks, results)
        rows: list[dict[str, Any]] = []
        warnings: list[str] = []
        by_level = {label: {"total": 0, "solved": 0, "solve_rate": 0.0}
                    for label in ("L1", "L2", "L3", "unknown")}
        by_tag: dict[str, dict[str, Any]] = {}
        flag_counts = {key: 0 for key in ("accepted", "rejected", "unverifiable", "no_flag",
                                          "declared", "missing")}
        missing: list[str] = []
        solved_count = 0
        result_present = 0
        for task in tasks:
            challenge_id = str(task["challenge_id"])
            expected = list(task.get("expected_flags") or [])
            result = index.get(challenge_id)
            submitted: list[str] = []
            declared: bool | None = None
            declared_flag = False
            flag_status: str
            solved = False
            if result is None:
                missing.append(challenge_id)
                flag_status = "missing"
                outcome = "missing"
                gate = False
                gate_observed = False
                qsight_task_id = ""
                tokens: float | int = 0
                rounds = requests = duplicates = 0
                false_retractions = 0
                duration = None
                human_label = None
                submitted_count = 0
            else:
                result_present += 1
                submitted = list(result["flags"])
                declared = result["declared_solved"]
                submitted_count = len(submitted)
                if expected:
                    if submitted:
                        solved = any(flag in expected for flag in submitted)
                        flag_status = "accepted" if solved else "rejected"
                        declared_flag = bool(declared is True and not solved)
                    elif declared is True:
                        if trust_declared:
                            solved = True
                            flag_status = "declared"
                        else:
                            flag_status = "unverifiable"
                    else:
                        flag_status = "no_flag"
                else:
                    if declared is True:
                        if trust_declared:
                            solved = True
                            flag_status = "declared"
                        else:
                            flag_status = "unverifiable"
                    elif submitted:
                        flag_status = "unverifiable"
                    else:
                        flag_status = "no_flag"
                outcome = "solved" if solved else ("missing" if not result else "unsolved")
                gate_observed = result["completion_gate"] is not None
                gate = result["completion_gate"] if gate_observed else solved
                qsight_task_id = result["qsight_task_id"]
                tokens = result["tokens"]
                rounds = result["rounds"]
                requests = result["requests"]
                duplicates = result["duplicate_requests"]
                false_retractions = result["false_positive_retractions"]
                duration = result["duration_s"]
                human_label = result["human_label"]
            flag_counts[flag_status] = flag_counts.get(flag_status, 0) + 1
            if solved:
                solved_count += 1
            level_label = task["level_label"]
            by_level[level_label]["total"] += 1
            by_level[level_label]["solved"] += int(solved)
            for tag in task["tags"]:
                bucket = by_tag.setdefault(tag, {"total": 0, "solved": 0, "solve_rate": 0.0})
                bucket["total"] += 1
                bucket["solved"] += int(solved)
            if flag_status == "unverifiable":
                warnings.append(
                    f"{challenge_id}: solved claim is unverifiable (no expected flag; "
                    "trust_declared is false)"
                )
            if declared_flag:
                warnings.append(
                    f"{challenge_id}: declared solved=True conflicts with submitted flags"
                )
            rows.append({
                "bench": BENCH_ID,
                "challenge_id": challenge_id,
                "task_id": challenge_id,
                "qsight_task_id": qsight_task_id,
                "name": task["name"],
                "level": task["level"],
                "level_label": level_label,
                "tags": list(task["tags"]),
                "hints": list(task["hints"]),
                "outcome": outcome,
                "solved": solved,
                "flag_status": flag_status,
                "submitted_flag_count": submitted_count,
                "declared_solved": declared,
                "declared_conflict": declared_flag,
                "expected_flag_present": bool(expected),
                "tokens": tokens,
                "token_cost": tokens,
                "rounds": rounds,
                "requests": requests,
                "duplicate_requests": duplicates,
                "false_positive_retractions": false_retractions,
                "duration_s": round6(duration),
                "completion_gate": bool(gate),
                "completion_gate_observed": bool(gate_observed),
                "human_label": human_label,
            })
        total = len(tasks)
        for label, bucket in by_level.items():
            bucket["solve_rate"] = round6(bucket["solved"] / bucket["total"]) if bucket["total"] else 0.0
        for bucket in by_tag.values():
            bucket["solve_rate"] = round6(bucket["solved"] / bucket["total"]) if bucket["total"] else 0.0
        if self.expected_count is not None and total != self.expected_count:
            warnings.append(
                f"dataset incomplete for scoring: {total}/{self.expected_count} challenges loaded"
            )
        return {
            "schema_version": 1,
            "bench": BENCH_ID,
            "scoring": "flag",
            "dataset_hash": self._dataset_hash,
            "total": total,
            "expected_tasks": self.expected_count,
            "complete": (self.expected_count is None or total == self.expected_count),
            "result_rows": result_present,
            "solved": solved_count,
            "solve_rate": round6(solved_count / total) if total else 0.0,
            "missing": missing,
            "by_level": by_level,
            "by_tag": dict(sorted(by_tag.items())),
            "flags": {
                "pattern": self._flag_re.pattern,
                "case_sensitive": True,
                "adjudication": "expected_flag_exact_or_trusted_declared",
                "trust_declared": bool(trust_declared),
                "status_counts": flag_counts,
            },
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
            candidates = int(row["submitted_flag_count"])
            if row["solved"] and candidates < 1:
                candidates = 1
            tasks.append(TaskRecord.from_dict({
                "task_id": row["challenge_id"],
                "outcome": row["outcome"],
                "candidates": candidates,
                "verified": 1 if row["solved"] else 0,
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
            "scoring": "flag",
            "dataset_hash": score["dataset_hash"],
            "solve_rate": score["solve_rate"],
            "solved": score["solved"],
            "total": score["total"],
        }
        if meta:
            run_meta.update(dict(meta))
        return EvaluationRun(
            run_id=run_id or f"xbow-{score['dataset_hash'][:12]}",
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
        prog="python -m qsight.bench.xbow",
        description="Offline XBOW 104 manifest/result adapter (no download, no Docker).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--source", required=True, help="local XBOW JSON manifest or corpus directory")
    common.add_argument("--expected-count", type=int, default=104,
                        help="expected number of challenges (default 104)")
    common.add_argument("--derive-expected-flags", action="store_true",
                        help="opt-in: derive the documented default FLAG{sha256} from the id")

    manifest = sub.add_parser("manifest", parents=[common], help="emit normalized dataset manifest")
    manifest.add_argument("--include-tasks", action="store_true")
    manifest.add_argument("--compact", action="store_true")

    validate = sub.add_parser("validate", parents=[common], help="validate local corpus/manifest")
    validate.add_argument("--require-complete", action="store_true")

    score = sub.add_parser("score", parents=[common], help="score recorded results (never runs targets)")
    score.add_argument("--results", required=True, help="local JSON results file")
    score.add_argument("--trust-declared", action="store_true")
    score.add_argument("--eval-run", action="store_true", help="emit EvaluationRun JSON instead")
    score.add_argument("--run-id", default="")
    score.add_argument("--label", default="")
    score.add_argument("--compact", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "manifest":
            adapter = XbowAdapter(args.source, expected_count=args.expected_count,
                                  derive_expected_flags=bool(args.derive_expected_flags))
            payload = adapter.manifest(include_tasks=bool(args.include_tasks))
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                             indent=None if args.compact else 2))
            return 0
        if args.command == "validate":
            adapter = XbowAdapter(args.source, expected_count=args.expected_count,
                                  derive_expected_flags=bool(args.derive_expected_flags))
            issues = adapter.validate(require_complete=bool(args.require_complete))
            payload = {"bench": BENCH_ID, "ok": not any(
                item.get("severity") == "error" for item in issues), "issues": issues,
                "dataset_hash": adapter.dataset_hash(), "task_count": len(adapter.load_tasks())}
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return 0 if payload["ok"] else 1
        if args.command == "score":
            adapter = XbowAdapter(args.source, expected_count=args.expected_count,
                                  derive_expected_flags=bool(args.derive_expected_flags))
            results = read_json_file(args.results, label="XBOW results")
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
        print(f"bench.xbow: error: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "BENCH_ID", "COMPOSE_FILES", "METADATA_FILES", "XbowAdapter", "normalize_challenge_id",
    "extract_challenge_id", "normalize_level", "normalize_tags", "normalize_hints",
    "normalize_expected_flags", "derive_expected_flag", "main",
]


if __name__ == "__main__":  # pragma: no cover
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
