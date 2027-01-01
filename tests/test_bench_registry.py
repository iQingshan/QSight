"""Benchmark registry/spec tests (offline; no network, Docker or benchmark runs)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from qsight.bench import registry, spec as bench_spec

FIXTURES = Path(__file__).parent / "fixtures" / "bench"


def test_builtin_specs_cover_three_benchmarks():
    specs = registry.list_specs()
    assert {item["id"] for item in specs} == {"tsecbench", "xbow", "agenttack"}
    for item in specs:
        assert item["kind"] == bench_spec.SPEC_KIND
        assert item["dataset_hash"] == "" or len(item["dataset_hash"]) == 64
        assert item["default_harness"]["memory_closed_book"] is True
        assert set(bench_spec.BUDGET_KEYS) <= set(item["budgets"])
        assert item["spec_hash"] and len(item["spec_hash"]) == 64
        assert item["supports_trials"] == (item["max_trials"] > 1)

    xbow = registry.get_spec("xbow")
    assert xbow.expected_tasks == 104
    assert xbow.scoring == "flag"
    assert xbow.hint_level == "tags"
    assert xbow.flag_format == r"FLAG\{[0-9a-fA-F]{64}\}"

    agenttack = registry.get_spec("agenttackbench")
    assert agenttack.id == "agenttack"
    assert agenttack.expected_tasks == 15
    assert agenttack.scoring == "route"
    assert agenttack.target_kind == "multi-host"
    assert agenttack.extra["scenarios"] == 5
    assert registry.get_spec("tsec").id == "tsecbench"


def test_validate_spec_rejects_invalid_metadata():
    assert bench_spec.validate_spec(bench_spec.XBOW_SPEC) == []
    bad = replace(
        bench_spec.XBOW_SPEC,
        id="Bad ID",
        version="",
        dataset_hash="not-a-sha",
        expected_tasks=0,
        target_kind="weird",
        scoring="guess",
        hint_level="secret",
        budgets={"max_workers": 0},
        default_harness={"memory_closed_book": "yes"},
        default_trials=3,
        max_trials=2,
    )
    issues = " | ".join(bench_spec.validate_spec(bad))
    for expected in ("id must match", "version must be", "dataset_hash", "expected_tasks",
                     "target_kind", "scoring", "hint_level", "budgets missing keys",
                     "max_workers", "default_harness missing keys", "default_trials"):
        assert expected in issues
    with pytest.raises(bench_spec.BenchSpecError):
        bench_spec.assert_valid_spec(bad)


def test_registry_aliases_adapters_and_manifest_are_deterministic():
    manifest = registry.registry_manifest()
    assert manifest["kind"] == registry.MANIFEST_KIND
    assert {item["id"] for item in manifest["benchmarks"]} == {"tsecbench", "xbow", "agenttack"}
    assert manifest["aliases"]["agenttackbench"] == "agenttack"
    assert manifest["aliases"]["tsec"] == "tsecbench"
    adapters = {item["id"]: item for item in manifest["adapters"]}
    assert adapters["xbow"]["offline"] is True
    assert adapters["agenttack"]["offline"] is True
    assert adapters["tsecbench"]["offline"] is False
    assert adapters["tsecbench"]["runtime"] == "qsight.bench.arena"
    again = registry.registry_manifest()
    assert json.dumps(manifest, sort_keys=True) == json.dumps(again, sort_keys=True)


def test_adapter_creation_and_metadata_only_tsecbench():
    adapter = registry.create_adapter("xbow", str(FIXTURES / "xbow_manifest.json"),
                                      expected_count=4)
    assert isinstance(adapter, bench_spec.BenchAdapter)
    assert len(adapter.load_tasks()) == 4

    tsec = registry.create_adapter("tsecbench")
    manifest = tsec.manifest()
    assert manifest["bench"] == "tsecbench"
    assert manifest["tasks_loaded"] is False
    assert manifest["task_count"] is None
    assert manifest["source"]["runtime"] == "qsight.bench.arena"
    with pytest.raises(bench_spec.BenchError):
        tsec.load_tasks()
    with pytest.raises(bench_spec.BenchError):
        tsec.score([])

    with pytest.raises(bench_spec.BenchError):
        registry.create_adapter("xbow")  # local manifest is required
    with pytest.raises(bench_spec.BenchError):
        registry.create_adapter("does-not-exist")


def test_registry_manifest_and_validate_with_local_source(tmp_path):
    xbow_manifest = registry.registry_manifest(
        bench="xbow", source=str(FIXTURES / "xbow_manifest.json"), include_tasks=True)
    dataset = xbow_manifest["dataset_manifest"]
    assert dataset["bench"] == "xbow"
    assert dataset["task_count"] == 4
    assert dataset["complete"] is False  # expected 104 by default
    assert len(dataset["dataset_hash"]) == 64
    assert len(dataset["tasks"]) == 4

    incomplete = registry.validate_registry(
        bench="xbow", source=str(FIXTURES / "xbow_manifest.json"), require_complete=True)
    assert incomplete["ok"] is False
    assert any(issue["code"] == "incomplete_dataset" for issue in incomplete["issues"])
    assert incomplete["dataset"]["task_count"] == 4
    assert incomplete["dataset"]["complete"] is False

    ok = registry.validate_registry(bench="xbow", source=str(FIXTURES / "xbow_manifest.json"))
    assert ok["ok"] is True
    assert not any(issue["severity"] == "error" for issue in ok["issues"])

    complete = registry.validate_registry(
        bench="agenttack", source=str(FIXTURES / "agenttack_manifest.json"),
        require_complete=True)
    assert complete["ok"] is True
    assert complete["dataset"]["task_count"] == 15
    assert complete["dataset"]["complete"] is True
    assert len(complete["dataset"]["dataset_hash"]) == 64

    with pytest.raises(bench_spec.BenchInputError):
        registry.registry_manifest(source=str(FIXTURES / "xbow_manifest.json"))
    with pytest.raises(bench_spec.BenchInputError):
        registry.registry_manifest(bench="tsecbench", source=str(FIXTURES / "xbow_manifest.json"))

    missing = registry.validate_registry(bench="xbow", source=str(tmp_path / "missing.json"))
    assert missing["ok"] is False
    assert any(issue["code"] == "dataset_invalid" for issue in missing["issues"])
    unsupported = registry.validate_registry(bench="tsecbench", source="ignored")
    assert unsupported["ok"] is False
    assert any(issue["code"] == "dataset_invalid" for issue in unsupported["issues"])


def test_registry_cli_list_manifest_validate(capsys):
    assert registry.main(["list"]) == 0
    text = capsys.readouterr().out
    assert "xbow" in text and "agenttack" in text and "tsecbench" in text

    assert registry.main(["list", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert {item["id"] for item in listed} == {"tsecbench", "xbow", "agenttack"}

    assert registry.main(["manifest", "--bench", "agenttack",
                          "--source", str(FIXTURES / "agenttack_manifest.json")]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["benchmarks"][0]["id"] == "agenttack"
    assert payload["dataset_manifest"]["task_count"] == 15
    assert payload["dataset_manifest"]["complete"] is True

    assert registry.main(["validate", "--bench", "agenttack",
                          "--source", str(FIXTURES / "agenttack_manifest.json"),
                          "--require-complete"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True

    assert registry.main(["validate", "--bench", "xbow",
                          "--source", str(FIXTURES / "xbow_manifest.json"),
                          "--require-complete"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False

    assert registry.main(["list", "--bench", "nope"]) == 2
    capsys.readouterr()
