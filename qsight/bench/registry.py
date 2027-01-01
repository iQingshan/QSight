"""Offline benchmark registry: metadata, adapter factories and validation.

Usage::

    python -m qsight.bench.registry list
    python -m qsight.bench.registry manifest [--bench xbow --source PATH]
    python -m qsight.bench.registry validate [--bench xbow --source PATH] [--require-complete]

Built-in entries cover TSecBench, XBOW 104 and AgenttackBench metadata.  TSecBench's
runtime stays in :mod:`qsight.bench.arena` (the registry only exposes metadata);
XBOW and AgenttackBench have offline local-manifest adapters.  No command here
downloads datasets, talks to a network or starts Docker.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections.abc import Callable, Mapping
from typing import Any

from qsight.bench.spec import (
    DATASET_MANIFEST_KIND,
    SCHEMA_VERSION,
    BenchAdapter,
    BenchError,
    BenchInputError,
    BenchSpec,
    BenchSpecError,
    builtin_specs,
    validate_spec,
)

REGISTRY_VERSION = 1
MANIFEST_KIND = "qsight.bench.registry_manifest"

#: Bench ids that have an offline local-manifest loader in this package.
OFFLINE_ADAPTERS = ("xbow", "agenttack")
#: Built-in benchmark aliases (case-insensitive).
ALIASES: dict[str, str] = {
    "tsecbench": "tsecbench",
    "tsec": "tsecbench",
    "xbow": "xbow",
    "xbow104": "xbow",
    "xbow-104": "xbow",
    "agenttack": "agenttack",
    "agenttackbench": "agenttack",
    "agenttack-bench": "agenttack",
}
#: Runtime location for benchmark ids that are not implemented by offline adapters.
EXTERNAL_RUNTIMES: dict[str, str] = {"tsecbench": "qsight.bench.arena"}


class ExternalRuntimeAdapter:
    """Metadata-only adapter for a benchmark whose runtime lives elsewhere.

    It satisfies :class:`BenchAdapter` for listing/manifest purposes, but every
    task/result operation fails closed with a clear pointer instead of
    pretending an offline dataset was loaded.
    """

    def __init__(self, spec: BenchSpec, *, runtime: str) -> None:
        if not runtime:
            raise BenchSpecError(f"{spec.id}: external runtime must be declared")
        self.spec = spec
        self.runtime = runtime

    def _unavailable(self, operation: str) -> BenchInputError:
        return BenchInputError(
            f"{self.spec.id}: {operation} is not available in the offline registry; "
            f"runtime is {self.runtime} (metadata-only adapter)"
        )

    def load_tasks(self) -> list[dict[str, Any]]:
        raise self._unavailable("load_tasks")

    def manifest(self, *, include_tasks: bool = False) -> dict[str, Any]:
        if include_tasks:
            raise self._unavailable("include_tasks")
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": DATASET_MANIFEST_KIND,
            "bench": self.spec.id,
            "spec": self.spec.to_dict(),
            "source": {"kind": "external_runtime", "runtime": self.runtime},
            "expected_tasks": self.spec.expected_tasks,
            "task_count": None,
            "complete": None,
            "dataset_hash": self.spec.dataset_hash,
            "tasks_loaded": False,
            "note": self.spec.notes,
        }

    def validate(self, *, require_complete: bool = False) -> list[dict[str, Any]]:
        return []

    def score(self, results: Any, *, trust_declared: bool = False) -> dict[str, Any]:
        raise self._unavailable("score")

    def to_eval_run(self, results: Any, *, run_id: str = "", label: str = "",
                    blind: bool = True, created_at: str = "",
                    meta: Mapping[str, Any] | None = None,
                    trust_declared: bool = False) -> Any:
        raise self._unavailable("to_eval_run")


def _lazy_adapter(module: str, attr: str) -> Callable[..., BenchAdapter]:
    def _factory(*args: Any, **kwargs: Any) -> BenchAdapter:
        imported = __import__(module, fromlist=[attr])
        target = getattr(imported, attr)
        return target(*args, **kwargs)

    _factory.__name__ = f"create_{attr}"
    return _factory


class AdapterRegistry:
    """Registry of benchmark specs and local adapter factories."""

    def __init__(self, *, builtins: bool = True) -> None:
        self._specs: dict[str, BenchSpec] = {}
        self._aliases: dict[str, str] = {}
        self._factories: dict[str, Callable[..., BenchAdapter]] = {}
        self._kinds: dict[str, str] = {}
        self._runtimes: dict[str, str] = {}
        if builtins:
            self._install_builtins()

    # ------------------------------------------------------------------ #
    # setup

    def _install_builtins(self) -> None:
        for spec in builtin_specs():
            self.register_spec(spec)
        self._aliases.update(ALIASES)
        for bench_id, runtime in EXTERNAL_RUNTIMES.items():
            spec = self._specs[bench_id]
            self.register_adapter(
                bench_id,
                lambda _spec=spec, _runtime=runtime, **_kw: ExternalRuntimeAdapter(
                    _spec, runtime=_runtime),
                kind="external",
                runtime=runtime,
            )
        self.register_adapter(
            "xbow", _lazy_adapter("qsight.bench.xbow", "XbowAdapter"), kind="offline",
            runtime="qsight.bench.xbow.XbowAdapter",
        )
        self.register_adapter(
            "agenttack", _lazy_adapter("qsight.bench.agenttack", "AgenttackAdapter"),
            kind="offline", runtime="qsight.bench.agenttack.AgenttackAdapter",
        )

    def register_spec(self, spec: BenchSpec, *, aliases: tuple[str, ...] = (),
                      replace: bool = False) -> BenchSpec:
        issues = validate_spec(spec)
        if issues:
            raise BenchSpecError(f"invalid benchmark spec {getattr(spec, 'id', '?')}: " + "; ".join(issues))
        existing = self._specs.get(spec.id)
        if existing is not None and existing.to_dict() != spec.to_dict():
            if not replace:
                raise BenchSpecError(f"benchmark spec already registered: {spec.id}")
        self._specs[spec.id] = spec
        for alias in aliases:
            self._register_alias(alias, spec.id)
        return spec

    def _register_alias(self, alias: str, bench_id: str) -> None:
        key = str(alias or "").strip().lower()
        if not key:
            return
        target = self._aliases.get(key, bench_id)
        if target != bench_id:
            raise BenchSpecError(f"alias {alias!r} already points to {target}")
        if key in self._specs and key != bench_id:
            raise BenchSpecError(f"alias {alias!r} shadows benchmark id {key}")
        self._aliases[key] = bench_id

    def register_adapter(self, bench_id: str, factory: Callable[..., BenchAdapter], *,
                         kind: str = "offline", runtime: str = "") -> None:
        resolved = self.resolve(bench_id)
        if kind not in ("offline", "external"):
            raise BenchSpecError(f"adapter kind must be 'offline' or 'external', got {kind!r}")
        if resolved not in self._specs:
            raise BenchSpecError(f"register spec before adapter: {resolved}")
        self._factories[resolved] = factory
        self._kinds[resolved] = kind
        self._runtimes[resolved] = runtime

    # ------------------------------------------------------------------ #
    # lookup

    def resolve(self, bench_id: str) -> str:
        key = str(bench_id or "").strip().lower()
        if not key:
            raise BenchInputError("benchmark id is required")
        if key in self._specs:
            return key
        target = self._aliases.get(key)
        if target and target in self._specs:
            return target
        raise BenchInputError(f"unknown benchmark: {bench_id}")

    def get_spec(self, bench_id: str) -> BenchSpec:
        return self._specs[self.resolve(bench_id)]

    def create(self, bench_id: str, source: str | None = None, **kwargs: Any) -> BenchAdapter:
        """Create an adapter for ``bench_id``.

        Offline adapters (xbow/agenttack) require a local manifest path.  TSecBench
        returns a metadata-only adapter because its runtime is Arena.
        """
        resolved = self.resolve(bench_id)
        factory = self._factories.get(resolved)
        if factory is None:
            raise BenchInputError(f"no adapter registered for benchmark: {bench_id}")
        if self._kinds.get(resolved) == "external":
            return factory()
        if not source:
            raise BenchInputError(f"{resolved}: a local manifest source is required")
        return factory(source=source, **kwargs)

    def list_specs(self) -> list[dict[str, Any]]:
        return [self._specs[key].to_dict() for key in sorted(self._specs)]

    def list_adapters(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for key in sorted(self._specs):
            kind = self._kinds.get(key, "unregistered")
            entries.append({
                "id": key,
                "kind": kind,
                "offline": kind == "offline",
                "runtime": self._runtimes.get(key, ""),
                "available": key in self._factories,
            })
        return entries

    def aliases(self) -> dict[str, str]:
        return dict(sorted(self._aliases.items()))

    # ------------------------------------------------------------------ #
    # manifest / validate

    def manifest(self, *, bench: str | None = None, source: str | None = None,
                 include_tasks: bool = False) -> dict[str, Any]:
        if bench:
            resolved = self.resolve(bench)
            specs = [self._specs[resolved]]
        else:
            resolved = ""
            specs = [self._specs[key] for key in sorted(self._specs)]
        if source and not bench:
            raise BenchInputError("--source requires --bench")
        out: dict[str, Any] = {
            "schema_version": REGISTRY_VERSION,
            "kind": MANIFEST_KIND,
            "registry_version": REGISTRY_VERSION,
            "benchmarks": [spec.to_dict() for spec in specs],
            "adapters": [entry for entry in self.list_adapters()
                         if not bench or entry["id"] == resolved],
            "aliases": self.aliases(),
        }
        if bench and source:
            if self._kinds.get(resolved) == "external":
                raise BenchInputError(
                    f"{resolved}: no offline dataset loader; --source is not supported "
                    f"(runtime {self._runtimes.get(resolved, 'external')})"
                )
            adapter = self.create(bench, source)
            out["dataset_manifest"] = adapter.manifest(include_tasks=include_tasks)
        return out

    def validate(self, *, bench: str | None = None, source: str | None = None,
                 require_complete: bool = False) -> dict[str, Any]:
        issues: list[dict[str, Any]] = []
        if bench:
            resolved = self.resolve(bench)
            checked = [resolved]
        else:
            resolved = ""
            checked = sorted(self._specs)
            if source:
                raise BenchInputError("--source requires --bench")
        for key in checked:
            for message in validate_spec(self._specs[key], require_dataset_hash=False):
                issues.append({"bench": key, "severity": "error", "code": "invalid_spec",
                               "message": message})
            if key not in self._factories:
                issues.append({"bench": key, "severity": "error", "code": "adapter_missing",
                               "message": "no adapter registered"})
        dataset_summary: dict[str, Any] | None = None
        if bench and source:
            adapter = None
            try:
                if self._kinds.get(resolved) == "external":
                    raise BenchInputError(
                        f"{resolved}: no offline dataset loader; --source is not supported "
                        f"(runtime {self._runtimes.get(resolved, 'external')})"
                    )
                adapter = self.create(bench, source)
            except BenchError as exc:
                issues.append({"bench": resolved, "severity": "error",
                               "code": "dataset_invalid", "message": str(exc)})
            if adapter is not None:
                try:
                    adapter_issues = adapter.validate(require_complete=require_complete)
                    for item in adapter_issues:
                        issue = dict(item)
                        issue.setdefault("bench", resolved)
                        issue.setdefault("severity", "error")
                        issue.setdefault("code", "dataset_issue")
                        issue.setdefault("message", "")
                        issues.append(issue)
                    dm = adapter.manifest()
                    dataset_summary = {
                        "bench": resolved,
                        "task_count": dm.get("task_count"),
                        "expected_tasks": dm.get("expected_tasks"),
                        "complete": dm.get("complete"),
                        "dataset_hash": dm.get("dataset_hash"),
                    }
                    if not dm.get("dataset_hash"):
                        issues.append({"bench": resolved, "severity": "warning",
                                       "code": "dataset_unpinned",
                                       "message": "dataset manifest produced no dataset_hash"})
                except BenchError as exc:
                    issues.append({"bench": resolved, "severity": "error",
                                   "code": "dataset_invalid", "message": str(exc)})
        ok = not any(issue.get("severity") == "error" for issue in issues)
        out: dict[str, Any] = {"ok": ok, "checked": checked, "issues": issues,
                               "adapters": [entry for entry in self.list_adapters()
                                            if not bench or entry["id"] == resolved]}
        if dataset_summary is not None:
            out["dataset"] = dataset_summary
        return out


DEFAULT_REGISTRY = AdapterRegistry()


def get_registry() -> AdapterRegistry:
    return DEFAULT_REGISTRY


def get_spec(bench_id: str) -> BenchSpec:
    return DEFAULT_REGISTRY.get_spec(bench_id)


def list_specs() -> list[dict[str, Any]]:
    return DEFAULT_REGISTRY.list_specs()


def list_adapters() -> list[dict[str, Any]]:
    return DEFAULT_REGISTRY.list_adapters()


def create_adapter(bench_id: str, source: str | None = None, **kwargs: Any) -> BenchAdapter:
    return DEFAULT_REGISTRY.create(bench_id, source, **kwargs)


def registry_manifest(*, bench: str | None = None, source: str | None = None,
                      include_tasks: bool = False) -> dict[str, Any]:
    return DEFAULT_REGISTRY.manifest(bench=bench, source=source, include_tasks=include_tasks)


def validate_registry(*, bench: str | None = None, source: str | None = None,
                      require_complete: bool = False) -> dict[str, Any]:
    return DEFAULT_REGISTRY.validate(bench=bench, source=source, require_complete=require_complete)


# --------------------------------------------------------------------------- #
# CLI


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.bench.registry",
        description="List/validate/export offline benchmark metadata (no network, no Docker).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    listing = sub.add_parser("list", help="list built-in benchmark specs")
    listing.add_argument("--json", action="store_true", dest="json_output")
    listing.add_argument("--bench", default=None)

    manifest = sub.add_parser("manifest", help="emit the registry manifest as JSON")
    manifest.add_argument("--bench", default=None)
    manifest.add_argument("--source", default=None)
    manifest.add_argument("--include-tasks", action="store_true")
    manifest.add_argument("--compact", action="store_true")

    validate = sub.add_parser("validate", help="validate specs and, optionally, a local dataset")
    validate.add_argument("--bench", default=None)
    validate.add_argument("--source", default=None)
    validate.add_argument("--require-complete", action="store_true")
    return parser


def _print_specs_table(specs: list[dict[str, Any]]) -> None:
    rows = ["id", "version", "target_kind", "scoring", "hint_level", "expected", "trials", "dataset"]
    for spec in specs:
        rows += [
            str(spec.get("id", "")),
            str(spec.get("version", "")),
            str(spec.get("target_kind", "")),
            str(spec.get("scoring", "")),
            str(spec.get("hint_level", "")),
            str(spec.get("expected_tasks") if spec.get("expected_tasks") is not None else "-"),
            f"{spec.get('default_trials')}/{spec.get('max_trials')}",
            "pinned" if spec.get("dataset_pinned") else "unpinned",
        ]
    width = max((len(r) for r in rows), default=1)
    # Keep the table readable but do not truncate ids/dataset names.
    for index, value in enumerate(rows):
        if index % 8 == 0 and index:
            print("")
        print(value)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "list":
            if args.bench:
                specs = [DEFAULT_REGISTRY.get_spec(args.bench).to_dict()]
            else:
                specs = list_specs()
            if args.json_output:
                print(json.dumps(specs, ensure_ascii=False, indent=2, sort_keys=True))
            else:
                _print_specs_table(specs)
            return 0
        if args.command == "manifest":
            payload = registry_manifest(bench=args.bench, source=args.source,
                                        include_tasks=bool(args.include_tasks))
            text = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                              indent=None if args.compact else 2)
            print(text)
            return 0
        if args.command == "validate":
            result = validate_registry(bench=args.bench, source=args.source,
                                       require_complete=bool(args.require_complete))
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
            return 0 if result.get("ok") else 1
        raise BenchInputError(f"unknown command: {args.command}")  # pragma: no cover
    except BenchError as exc:
        print(f"bench.registry: error: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "AdapterRegistry", "ExternalRuntimeAdapter", "DEFAULT_REGISTRY", "ALIASES",
    "OFFLINE_ADAPTERS", "EXTERNAL_RUNTIMES", "get_registry", "get_spec", "list_specs",
    "list_adapters", "create_adapter", "registry_manifest", "validate_registry", "main",
]


if __name__ == "__main__":  # pragma: no cover
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
