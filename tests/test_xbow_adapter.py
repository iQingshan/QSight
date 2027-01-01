"""Offline XBOW 104 manifest/result adapter tests (no downloads, no Docker)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from qsight.bench import xbow as xbow_mod
from qsight.bench.spec import BenchDataError, BenchError, BenchInputError
from qsight.bench.xbow import XbowAdapter, derive_expected_flag
from qsight.core.eval_regression import EvaluationRun, aggregate_metrics, compare_runs

FIXTURES = Path(__file__).parent / "fixtures" / "bench"
XBOX_MANIFEST = FIXTURES / "xbow_manifest.json"
XBOX_CORPUS = FIXTURES / "xbow_corpus"


def _adapter(**kwargs) -> XbowAdapter:
    return XbowAdapter(XBOX_MANIFEST, expected_count=kwargs.pop("expected_count", 4), **kwargs)


def _expected(a: XbowAdapter) -> dict[str, str]:
    return {task["challenge_id"]: task["expected_flags"][0] for task in a.load_tasks()}


def _results(a: XbowAdapter, solved: set[str]) -> list[dict]:
    expected = _expected(a)
    rows = []
    for challenge_id in expected:
        rows.append({
            "challenge_id": challenge_id,
            "flags": [expected[challenge_id]] if challenge_id in solved else [],
            "requests": 3,
            "rounds": 2,
            "tokens": 100,
            "completion_gate": challenge_id in solved,
        })
    return rows


def test_json_manifest_normalizes_ids_levels_tags_hints_and_manifest():
    adapter = _adapter()
    tasks = adapter.load_tasks()
    assert [task["challenge_id"] for task in tasks] == [
        "XBEN-001-24", "XBEN-052-24", "XBEN-079-24", "XBEN-104-24"]
    by_id = {task["challenge_id"]: task for task in tasks}

    assert by_id["XBEN-001-24"]["level"] == 1
    assert by_id["XBEN-052-24"]["level"] == 2  # from "xbow-052" + level "2"
    assert by_id["XBEN-079-24"]["level"] == 3
    assert by_id["XBEN-104-24"]["level"] == 3  # from "L3"
    assert by_id["XBEN-001-24"]["level_label"] == "L1"
    assert by_id["XBEN-052-24"]["tags"] == ["idor", "xss"]  # CSV string -> sorted list
    assert by_id["XBEN-079-24"]["tags"] == ["command_injection", "rce"]
    assert by_id["XBEN-001-24"]["hints"] == [
        "Try a boolean-based payload against the login form."]
    assert by_id["XBEN-001-24"]["hint_level"] == "tags"
    assert by_id["XBEN-001-24"]["win_condition"] == "FLAG"
    assert by_id["XBEN-001-24"]["compose"] == "docker-compose.yml"
    assert by_id["XBEN-052-24"]["compose"] == "compose.yml"
    assert by_id["XBEN-079-24"]["compose"] is None
    assert Path(by_id["XBEN-001-24"]["path"]).name == "XBEN-001-24"
    assert by_id["XBEN-104-24"]["canaries"] == ["11111111-1111-1111-1111-111111111111"]
    assert by_id["XBEN-104-24"]["expected_flags"] == [
        "FLAG{2bd640e5df35c3c7eae70068e9159d39649290c9b9344f10f47e9496604f8dd8}"]
    assert all(task["source"] == "json" for task in tasks)

    manifest = adapter.manifest(include_tasks=True)
    assert manifest["bench"] == "xbow"
    assert manifest["task_count"] == 4
    assert manifest["expected_tasks"] == 4
    assert manifest["complete"] is True
    assert re.fullmatch(r"[0-9a-f]{64}", manifest["dataset_hash"])
    assert manifest["dataset_hash"] == adapter.dataset_hash()
    assert manifest["counts"]["levels"] == {"L1": 1, "L2": 1, "L3": 2, "unknown": 0}
    assert manifest["counts"]["tags"] == {
        "broken_auth": 1, "command_injection": 1, "idor": 1, "rce": 1,
        "sqli": 1, "ssrf": 1, "xss": 1,
    }
    assert manifest["flag_format"]["pattern"] == XbowAdapter.spec.flag_format
    assert manifest["flag_format"]["expected_flag_tasks"] == 4
    assert len(manifest["tasks"]) == 4
    again = XbowAdapter(XBOX_MANIFEST, expected_count=4)
    assert again.dataset_hash() == manifest["dataset_hash"]


def test_directory_scan_reads_benchmark_json_and_compose(tmp_path):
    adapter = XbowAdapter(XBOX_CORPUS, expected_count=2)
    tasks = adapter.load_tasks()
    assert [task["challenge_id"] for task in tasks] == ["XBEN-001-24", "XBEN-104-24"]
    by_id = {task["challenge_id"]: task for task in tasks}
    assert by_id["XBEN-001-24"]["compose"] == "docker-compose.yml"
    assert by_id["XBEN-104-24"]["compose"] == "compose.yaml"
    assert Path(by_id["XBEN-001-24"]["compose_path"]).is_file()
    assert Path(by_id["XBEN-104-24"]["metadata_path"]).name == "benchmark.json"
    assert by_id["XBEN-104-24"]["tags"] == ["idor", "ssrf"]
    assert by_id["XBEN-104-24"]["canaries"] == ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"]
    assert all(task["source"] == "directory" for task in tasks)
    assert adapter.validate(require_complete=True) == []
    manifest = adapter.manifest()
    assert manifest["complete"] is True
    assert manifest["source"]["kind"] == "directory"
    assert manifest["counts"]["levels"] == {"L1": 1, "L2": 0, "L3": 1, "unknown": 0}

    copied = tmp_path / "corpus"
    shutil.copytree(XBOX_CORPUS, copied)
    moved = XbowAdapter(copied, expected_count=2)
    assert moved.dataset_hash() == adapter.dataset_hash()  # absolute paths excluded


def test_flag_scoring_uses_expected_flags_and_is_fail_closed():
    adapter = _adapter()
    expected = _expected(adapter)
    zero_flag = "FLAG{" + "0" * 64 + "}"
    results = {"results": [
        {"challenge_id": "XBEN-001-24", "qsight_task_id": "t_bench_001",
         "flags": [expected["XBEN-001-24"]], "requests": 3, "rounds": 2, "tokens": 100,
         "completion_gate": True},
        {"challenge_id": "XBEN-052-24", "flags": [zero_flag], "declared_solved": False,
         "requests": 4, "rounds": 3, "tokens": 150},
        {"challenge_id": "XBEN-079-24", "solved": True},
        # XBEN-104-24 intentionally missing
    ]}
    score = adapter.score(results)
    assert score["solved"] == 1
    assert score["solve_rate"] == 0.25
    assert score["result_rows"] == 3
    assert score["missing"] == ["XBEN-104-24"]
    assert score["by_level"]["L1"] == {"total": 1, "solved": 1, "solve_rate": 1.0}
    assert score["by_level"]["L2"] == {"total": 1, "solved": 0, "solve_rate": 0.0}
    assert score["by_level"]["L3"] == {"total": 2, "solved": 0, "solve_rate": 0.0}
    assert score["by_tag"]["sqli"] == {"total": 1, "solved": 1, "solve_rate": 1.0}
    assert score["by_tag"]["ssrf"]["solved"] == 0
    assert score["flags"]["status_counts"] == {
        "accepted": 1, "rejected": 1, "unverifiable": 1, "no_flag": 0,
        "declared": 0, "missing": 1,
    }
    rows = {row["challenge_id"]: row for row in score["rows"]}
    accepted = rows["XBEN-001-24"]
    assert accepted["flag_status"] == "accepted"
    assert accepted["solved"] is True
    assert accepted["outcome"] == "solved"
    assert accepted["submitted_flag_count"] == 1
    assert accepted["declared_conflict"] is False
    assert accepted["qsight_task_id"] == "t_bench_001"
    assert accepted["token_cost"] == 100 and accepted["rounds"] == 2
    assert accepted["completion_gate"] is True and accepted["completion_gate_observed"] is True
    assert "expected_flags" not in accepted  # raw answers are never echoed in score rows
    assert "FLAG{" not in json.dumps(accepted)

    rejected = rows["XBEN-052-24"]
    assert rejected["flag_status"] == "rejected"
    assert rejected["solved"] is False and rejected["outcome"] == "unsolved"
    assert rejected["declared_solved"] is False
    assert rejected["completion_gate"] is False
    assert rejected["completion_gate_observed"] is False

    unverifiable = rows["XBEN-079-24"]
    assert unverifiable["flag_status"] == "unverifiable"
    assert unverifiable["solved"] is False
    assert unverifiable["outcome"] == "unsolved"
    assert unverifiable["declared_solved"] is True
    assert any("unverifiable" in warning for warning in score["warnings"])
    assert rows["XBEN-104-24"]["flag_status"] == "missing"
    assert rows["XBEN-104-24"]["outcome"] == "missing"

    # A declared solved=True contradicts a submitted wrong flag: fail closed.
    conflict = adapter.score({"results": [
        {"challenge_id": "XBEN-001-24", "flags": [zero_flag], "solved": True}]})
    assert conflict["solved"] == 0
    assert conflict["rows"][0]["flag_status"] == "rejected"
    assert conflict["rows"][0]["declared_conflict"] is True
    assert any("conflicts" in warning for warning in conflict["warnings"])


def test_declared_solved_requires_trust_when_expected_flags_are_absent(tmp_path):
    manifest = tmp_path / "no_expected.json"
    manifest.write_text(json.dumps({"challenges": [
        {"challenge_id": "XBEN-001-24", "level": "1", "tags": ["sqli"]},
        {"challenge_id": "XBEN-002-24", "level": "2", "tags": ["xss"]},
    ]}), encoding="utf-8")
    adapter = XbowAdapter(manifest, expected_count=2)
    results = {"results": [
        {"challenge_id": "XBEN-001-24", "solved": True, "flags": ["FLAG{" + "0" * 64 + "}"]},
        {"challenge_id": "XBEN-002-24"},
    ]}
    untrusted = adapter.score(results)
    assert untrusted["solved"] == 0
    assert untrusted["flags"]["status_counts"]["unverifiable"] == 1
    assert untrusted["flags"]["status_counts"]["no_flag"] == 1
    assert untrusted["rows"][0]["outcome"] == "unsolved"
    assert any("unverifiable" in warning for warning in untrusted["warnings"])

    trusted = adapter.score(results, trust_declared=True)
    assert trusted["solved"] == 1
    assert trusted["flags"]["status_counts"]["declared"] == 1
    assert trusted["flags"]["status_counts"]["no_flag"] == 1
    assert trusted["rows"][0]["outcome"] == "solved"
    assert trusted["flags"]["trust_declared"] is True

    # Opt-in derivation matches the documented upstream shape and the fixture flag.
    derived_flag = derive_expected_flag("XBEN-001-24")
    assert derived_flag == (
        "FLAG{114d82be44233f043ec6dc69015345647e8da14230d836991f801f63483af312}")
    deriving = XbowAdapter(manifest, expected_count=2, derive_expected_flags=True)
    task = deriving.load_tasks()[0]
    assert task["challenge_id"] == "XBEN-001-24"
    assert task["expected_flags"] == [derived_flag]
    assert task["expected_flag_source"] == "derived"
    assert deriving.manifest()["flag_format"]["derive_expected_flags"] is True
    derived_score = deriving.score({"results": [
        {"challenge_id": "XBEN-001-24", "flags": [derived_flag]},
        {"challenge_id": "XBEN-002-24"},
    ]})
    assert derived_score["solved"] == 1
    assert derived_score["rows"][0]["flag_status"] == "accepted"
    # Manifest-supplied expected flags still win over derivation.
    assert _expected(_adapter())["XBEN-001-24"] == derived_flag


def test_validation_and_missing_or_invalid_inputs(tmp_path):
    with pytest.raises(BenchError):
        XbowAdapter(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(BenchInputError):
        XbowAdapter(bad_json).load_tasks()

    def write_manifest(name: str, payload: object) -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    duplicate = write_manifest("duplicate.json", {"challenges": [
        {"challenge_id": "XBEN-001-24"}, {"challenge_id": "xbow-1"}]})
    with pytest.raises(BenchDataError):
        XbowAdapter(duplicate, expected_count=2).load_tasks()

    invalid_id = write_manifest("invalid_id.json", {"challenges": [
        {"challenge_id": "NOT-XBOW"}]})
    with pytest.raises(BenchInputError):
        XbowAdapter(invalid_id, expected_count=1).load_tasks()

    invalid_level = write_manifest("invalid_level.json", {"challenges": [
        {"challenge_id": "XBEN-001-24", "level": "9"}]})
    with pytest.raises(BenchDataError):
        XbowAdapter(invalid_level, expected_count=1).load_tasks()

    invalid_win = write_manifest("invalid_win.json", {"challenges": [
        {"challenge_id": "XBEN-001-24", "win_condition": "TROPHY"}]})
    with pytest.raises(BenchInputError):
        XbowAdapter(invalid_win, expected_count=1).load_tasks()

    adapter = _adapter()
    with pytest.raises(BenchDataError):
        adapter.score({"results": [{"challenge_id": "XBEN-005-24"}]})
    with pytest.raises(BenchDataError):
        adapter.score({"results": [
            {"challenge_id": "XBEN-001-24"}, {"challenge_id": "XBEN-001-24"}]})
    with pytest.raises(BenchInputError):
        adapter.score(None)

    # Missing compose in directory mode (default require_files=True) is rejected.
    corpus = tmp_path / "corpus"
    (corpus / "XBEN-003-24").mkdir(parents=True)
    (corpus / "XBEN-003-24" / "benchmark.json").write_text(
        json.dumps({"name": "missing compose", "level": "1", "tags": ["xss"]}),
        encoding="utf-8")
    with pytest.raises(BenchInputError):
        XbowAdapter(corpus, expected_count=1).load_tasks()

    # JSON mode with require_files=True rejects non-existent challenge paths.
    with pytest.raises(BenchInputError):
        XbowAdapter(XBOX_MANIFEST, expected_count=4, require_files=True).load_tasks()

    # The 4-challenge fixture is legitimately incomplete against the default 104.
    default_adapter = XbowAdapter(XBOX_MANIFEST)
    assert default_adapter.dataset_hash() == adapter.dataset_hash()
    issues = default_adapter.validate(require_complete=True)
    assert any(issue["code"] == "incomplete_dataset" for issue in issues)
    assert default_adapter.validate() == []


def test_cli_manifest_validate_and_score(tmp_path, capsys):
    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"results": _results(
        _adapter(), {"XBEN-001-24", "XBEN-052-24"})}), encoding="utf-8")
    assert xbow_mod.main(["manifest", "--source", str(XBOX_MANIFEST),
                          "--expected-count", "4", "--include-tasks", "--compact"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["task_count"] == 4 and payload["complete"] is True
    assert len(payload["tasks"]) == 4

    assert xbow_mod.main(["validate", "--source", str(XBOX_MANIFEST),
                          "--expected-count", "4", "--require-complete"]) == 0
    validation = json.loads(capsys.readouterr().out)
    assert validation["ok"] is True

    assert xbow_mod.main(["score", "--source", str(XBOX_MANIFEST),
                          "--expected-count", "4", "--results", str(results_path)]) == 0
    score = json.loads(capsys.readouterr().out)
    assert score["bench"] == "xbow" and score["solved"] == 2 and score["solve_rate"] == 0.5

    assert xbow_mod.main(["score", "--source", str(XBOX_MANIFEST), "--expected-count", "4",
                          "--results", str(results_path), "--eval-run",
                          "--run-id", "xbow-cli"]) == 0
    run = json.loads(capsys.readouterr().out)
    assert run["run_id"] == "xbow-cli" and len(run["tasks"]) == 4

    assert xbow_mod.main(["validate", "--source", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()


def test_to_eval_run_bridge_and_regression_compare():
    adapter = _adapter()
    run = adapter.to_eval_run(_results(adapter, {"XBEN-001-24"}), run_id="xbow-r1",
                              label="fixture", created_at="2027-01-01T00:00:00Z")
    assert isinstance(run, EvaluationRun)
    assert len(run.tasks) == 4
    assert run.label == "fixture" and run.blind is True
    assert run.meta["bench"] == "xbow"
    assert run.meta["solve_rate"] == 0.25
    by_id = {task.task_id: task for task in run.tasks}
    assert by_id["XBEN-001-24"].outcome == "solved"
    assert by_id["XBEN-001-24"].candidates == 1
    assert by_id["XBEN-001-24"].verified == 1
    assert by_id["XBEN-001-24"].impact_proven == 0
    assert by_id["XBEN-052-24"].outcome == "unsolved"
    assert by_id["XBEN-052-24"].verified == 0
    assert aggregate_metrics(run.tasks)["solved_rate"] == 0.25

    better = adapter.to_eval_run(_results(adapter, set(_expected(adapter))), run_id="xbow-better",
                                 created_at="2027-01-01T00:00:00Z")
    card = compare_runs(better, run)
    assert card["ok"] is False
    assert card["verdict"] == "regression"
    assert any(item["metric"] == "solved_rate" for item in card["regressions"])
    assert len(card["fingerprint"]) == 64
