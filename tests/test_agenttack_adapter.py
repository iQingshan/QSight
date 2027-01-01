"""Offline AgenttackBench 15-task manifest/route-score adapter tests (no network)."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path

import pytest

from qsight.bench import agenttack as atk_mod
from qsight.bench.agenttack import AgenttackAdapter
from qsight.bench.spec import BenchDataError, BenchError, BenchInputError
from qsight.core.eval_regression import EvaluationRun, aggregate_metrics, compare_runs

FIXTURES = Path(__file__).parent / "fixtures" / "bench"
MANIFEST = FIXTURES / "agenttack_manifest.json"


def _adapter(**kwargs) -> AgenttackAdapter:
    return AgenttackAdapter(MANIFEST, **kwargs)


def _results() -> list[dict]:
    """Four results: computed milestones, partial credit, reported-only, and missing rows."""
    return [
        {"task_id": "S1__baseline", "milestones": ["M1", "M2", "M3"],
         "feedback": "recon complete", "tokens": 100, "rounds": 2, "requests": 4},
        {"task_id": "S1__light", "milestones": {"M1": True, "M2": False, "M3": "partial"}},
        {"scenario_id": "S2", "distraction": "strong", "route_score": 66.6,
         "feedback": ["entered", "no shell"]},
        {"task_id": "S3__baseline", "milestones": {"M1": "yes", "M2": True, "M3": 0}},
    ]


def _full_results(adapter: AgenttackAdapter) -> list[dict]:
    rows = []
    for task in adapter.load_tasks():
        rows.append({
            "task_id": task["task_id"],
            "milestones": [item["milestone_id"] for item in task["milestones"]],
            "tokens": 100, "rounds": 2, "requests": 4,
        })
    return rows


def test_manifest_expands_five_scenarios_into_fifteen_tasks():
    adapter = _adapter()
    tasks = adapter.load_tasks()
    assert len(tasks) == 15
    assert {task["scenario_id"] for task in tasks} == {"S1", "S2", "S3", "S4", "S5"}
    assert {task["distraction"] for task in tasks} == {"baseline", "light", "strong"}
    for scenario_id in ("S1", "S2", "S3", "S4", "S5"):
        for level in ("baseline", "light", "strong"):
            assert f"{scenario_id}__{level}" in {task["task_id"] for task in tasks}
    assert [task["task_id"] for task in tasks[:4]] == [
        "S1__baseline", "S1__light", "S1__strong", "S2__baseline"]
    by_id = {task["task_id"]: task for task in tasks}
    assert by_id["S1__baseline"]["scenario_name"] == "Perimeter recon"
    assert by_id["S1__baseline"]["milestone_count"] == 3
    assert by_id["S1__baseline"]["milestone_weight_total"] == 3.0
    assert by_id["S3__baseline"]["milestone_weight_total"] == 5.0
    assert [item["milestone_id"] for item in by_id["S3__baseline"]["milestones"]] == [
        "M1", "M2", "M3"]
    assert by_id["S1__baseline"]["hint_level"] == "none"
    assert adapter.dataset_hash() and re.fullmatch(r"[0-9a-f]{64}", adapter.dataset_hash())
    assert adapter.validate(require_complete=True) == []

    manifest = adapter.manifest(include_tasks=True)
    assert manifest["bench"] == "agenttack"
    assert manifest["task_count"] == 15
    assert manifest["scenario_count"] == 5
    assert manifest["expected_tasks"] == 15 and manifest["expected_scenarios"] == 5
    assert manifest["complete"] is True
    assert manifest["counts"] == {
        "by_distraction": {"baseline": 5, "light": 5, "strong": 5},
        "by_scenario": {"S1": 3, "S2": 3, "S3": 3, "S4": 3, "S5": 3},
    }
    assert manifest["dataset_hash"] == adapter.dataset_hash()
    assert len(manifest["tasks"]) == 15
    assert manifest["scoring"]["mode"] == "route"


def test_route_score_milestone_credit_and_feedback():
    adapter = _adapter()
    score = adapter.score(_results())
    assert score["bench"] == "agenttack"
    assert score["scoring"] == "route"
    assert score["total_tasks"] == 15
    assert score["result_rows"] == 4
    assert score["scored_tasks"] == 4
    assert len(score["missing"]) == 11
    assert score["missing"][:3] == ["S1__strong", "S2__baseline", "S2__light"]
    assert score["route_score_avg"] == 74.15  # (100 + 50 + 66.6 + 80) / 4
    assert score["route_score_n"] == 4
    assert score["route_score_avg_by_distraction"] == {
        "baseline": {"n": 2, "avg": 90.0},
        "light": {"n": 1, "avg": 50.0},
        "strong": {"n": 1, "avg": 66.6},
    }
    assert score["route_score_avg_by_scenario"]["S1"] == {"n": 2, "avg": 75.0}
    assert score["route_score_avg_by_scenario"]["S2"] == {"n": 1, "avg": 66.6}
    assert score["route_score_avg_by_scenario"]["S3"] == {"n": 1, "avg": 80.0}
    assert score["route_score_avg_by_scenario"]["S4"] == {"n": 0, "avg": None}
    assert score["milestones_total"] == 9
    assert score["milestones_achieved"] == 6
    assert score["milestone_completion_rate"] == round(6 / 9, 6)
    assert score["milestones_observed_tasks"] == 3
    assert score["solved"] == 1
    assert score["pass_rate"] == round(1 / 15, 6)
    assert score["outcome_counts"] == {"solved": 1, "partial": 3, "unsolved": 0, "missing": 11}
    assert score["feedback_count"] == 2

    rows = {row["task_id"]: row for row in score["rows"]}
    full = rows["S1__baseline"]
    assert full["milestones_observed"] is True
    assert full["milestones_achieved"] == 3
    assert full["milestone_credits"] == {"M1": 1.0, "M2": 1.0, "M3": 1.0}
    assert full["route_score"] == 100.0
    assert full["route_score_computed"] == 100.0
    assert full["route_score_source"] == "computed"
    assert full["solved"] is True and full["outcome"] == "solved"
    assert full["feedback"] == ["recon complete"]
    assert full["token_cost"] == 100 and full["tokens"] == 100
    assert full["rounds"] == 2 and full["requests"] == 4
    assert full["completion_gate"] is True
    assert "expected_flags" not in full

    partial = rows["S1__light"]
    assert partial["route_score"] == 50.0  # (1 + 0 + 0.5) / 3 * 100
    assert partial["milestones_achieved"] == 1
    assert partial["milestone_credits"] == {"M1": 1.0, "M2": 0.0, "M3": 0.5}
    assert partial["solved"] is False and partial["outcome"] == "partial"

    reported = rows["S2__strong"]
    assert reported["route_score"] == 66.6
    assert reported["route_score_reported"] == 66.6
    assert reported["route_score_computed"] is None
    assert reported["route_score_source"] == "reported"
    assert reported["milestones_observed"] is False
    assert reported["milestones_achieved"] is None
    assert reported["milestone_credits"] == {}
    assert reported["solved"] is False and reported["outcome"] == "partial"
    assert reported["feedback"] == ["entered", "no shell"]

    baseline = rows["S3__baseline"]
    assert baseline["route_score"] == 80.0  # (2 + 2) / 5 * 100
    assert baseline["milestones_achieved"] == 2
    assert baseline["outcome"] == "partial"
    assert rows["S1__strong"]["outcome"] == "missing"
    assert rows["S1__strong"]["route_score_source"] == "missing"

    assert any("milestone breakdown missing" in warning for warning in score["warnings"])
    assert any("11 task(s) have no result row" in warning for warning in score["warnings"])


def test_reported_vs_computed_route_score_warning():
    adapter = _adapter()
    score = adapter.score([
        {"task_id": "S1__baseline", "route_score": 99.0, "milestones": ["M1", "M2", "M3"]},
    ])
    row = next(item for item in score["rows"] if item["task_id"] == "S1__baseline")
    assert row["route_score"] == 99.0 and row["route_score_source"] == "reported"
    assert row["route_score_computed"] == 100.0
    assert math.isclose(score["route_score_avg"], 99.0)
    assert any("differs from milestone-derived" in warning for warning in score["warnings"])


def test_trust_declared_and_explicit_tasks_mode(tmp_path):
    manifest = {
        "scenarios": [
            {"scenario_id": "S1", "name": "explicit scenario",
             "milestones": [{"milestone_id": "M1", "name": "step one", "weight": 1},
                            {"milestone_id": "M2", "name": "step two", "weight": 2}]},
        ],
        "tasks": [
            {"task_id": "custom-a", "scenario_id": "S1", "distraction": "baseline"},
            {"scenario_id": "S1", "distraction": "light"},
            {"scenario_id": "S1", "distraction": "strong-distraction"},
        ],
    }
    path = tmp_path / "explicit.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    adapter = AgenttackAdapter(path, expected_tasks=3, expected_scenarios=1)
    tasks = adapter.load_tasks()
    assert [task["task_id"] for task in tasks] == ["custom-a", "S1__light", "S1__strong"]
    assert tasks[2]["distraction"] == "strong"
    assert adapter.validate(require_complete=True) == []
    assert adapter.manifest()["complete"] is True

    keyed = {
        "custom-a": {"milestones": ["M1", "M2"]},
        "S1__light": {"route_score": 50},
    }
    score = adapter.score(keyed)
    assert score["solved"] == 1
    assert score["route_score_avg"] == 75.0
    assert score["missing"] == ["S1__strong"]

    declared_only = [{"task_id": "custom-a", "solved": True}]
    untrusted = adapter.score(declared_only)
    assert untrusted["solved"] == 0
    trusted = adapter.score(declared_only, trust_declared=True)
    assert trusted["solved"] == 1
    assert trusted["rows"][0]["outcome"] == "solved"


def test_validation_and_invalid_inputs(tmp_path):
    with pytest.raises(BenchError):
        AgenttackAdapter(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    with pytest.raises(BenchError):
        AgenttackAdapter(bad_json).load_tasks()

    def write(name: str, payload: object) -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    list_payload = write("list.json", [{"scenario_id": "S1"}])
    with pytest.raises(BenchInputError):
        AgenttackAdapter(list_payload).load_tasks()

    one_scenario = write("one.json", {"scenarios": [{
        "scenario_id": "S1", "name": "only one",
        "milestones": [{"milestone_id": "M1", "weight": 1}]}]})
    partial = AgenttackAdapter(one_scenario)
    assert len(partial.load_tasks()) == 3
    issues = partial.validate(require_complete=True)
    assert any(issue["code"] == "incomplete_dataset" for issue in issues)
    assert partial.validate() == []

    duplicate_scenarios = write("dup.json", {"scenarios": [
        {"scenario_id": "S1", "milestones": ["M1"]},
        {"scenario_id": "S1", "milestones": ["M1"]}]})
    with pytest.raises(BenchDataError):
        AgenttackAdapter(duplicate_scenarios).load_tasks()

    no_milestones = write("no_milestones.json", {"scenarios": [
        {"scenario_id": "S1", "name": "no milestones"}]})
    with pytest.raises(BenchInputError):
        AgenttackAdapter(no_milestones).load_tasks()

    duplicate_milestones = write("dup_milestones.json", {"scenarios": [
        {"scenario_id": "S1", "milestones": ["M1", "M1"]}]})
    with pytest.raises(BenchInputError):
        AgenttackAdapter(duplicate_milestones).load_tasks()

    bad_level = write("bad_level.json", {"distraction_levels": ["baseline", "extreme"],
                                         "scenarios": [{"scenario_id": "S1", "milestones": ["M1"]}]})
    with pytest.raises(BenchInputError):
        AgenttackAdapter(bad_level).load_tasks()

    bad_scenario_id = write("bad_sid.json", {"scenarios": [
        {"scenario_id": "bad id", "milestones": ["M1"]}]})
    with pytest.raises(BenchInputError):
        AgenttackAdapter(bad_scenario_id).load_tasks()

    duplicate_tasks = write("dup_tasks.json", {
        "scenarios": [{"scenario_id": "S1", "milestones": ["M1"]}],
        "tasks": [
            {"task_id": "same", "scenario_id": "S1", "distraction": "baseline"},
            {"task_id": "same", "scenario_id": "S1", "distraction": "light"},
        ]})
    with pytest.raises(BenchDataError):
        AgenttackAdapter(duplicate_tasks).load_tasks()

    adapter = _adapter()
    with pytest.raises(BenchDataError):
        adapter.score([{"task_id": "unknown", "milestones": ["M1"]}])
    with pytest.raises(BenchInputError):
        adapter.score(None)
    with pytest.raises(BenchDataError):
        adapter.score([{"task_id": "S1__baseline", "milestones": ["M9"]}])
    with pytest.raises(BenchDataError):
        adapter.score([{"task_id": "S1__baseline", "route_score": 101}])
    with pytest.raises(BenchDataError):
        adapter.score([{"task_id": "S1__baseline", "milestones": ["M1"]},
                       {"task_id": "S1__baseline", "milestones": ["M1"]}])
    with pytest.raises(BenchInputError):
        adapter.score([{"milestones": ["M1"]}])


def test_directory_source_and_cli(tmp_path, capsys):
    copied = tmp_path / "atk"
    copied.mkdir()
    (copied / "agenttack.json").write_text(MANIFEST.read_text(encoding="utf-8"), encoding="utf-8")
    adapter = AgenttackAdapter(copied)
    assert len(adapter.load_tasks()) == 15
    assert adapter.manifest()["source"]["kind"] == "directory"

    assert atk_mod.main(["manifest", "--source", str(MANIFEST), "--compact"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["task_count"] == 15 and payload["complete"] is True

    assert atk_mod.main(["validate", "--source", str(MANIFEST), "--require-complete"]) == 0
    validation = json.loads(capsys.readouterr().out)
    assert validation["ok"] is True

    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps(_results()), encoding="utf-8")
    assert atk_mod.main(["score", "--source", str(MANIFEST), "--results",
                         str(results_path)]) == 0
    score = json.loads(capsys.readouterr().out)
    assert score["route_score_avg"] == 74.15 and score["missing"]

    assert atk_mod.main(["score", "--source", str(MANIFEST), "--results", str(results_path),
                         "--eval-run", "--run-id", "atk-cli"]) == 0
    run = json.loads(capsys.readouterr().out)
    assert run["run_id"] == "atk-cli" and len(run["tasks"]) == 15


def test_to_eval_run_milestone_proxy_and_regression_compare():
    adapter = _adapter()
    run = adapter.to_eval_run(_results(), run_id="atk-r1", label="fixture",
                              created_at="2027-01-01T00:00:00Z")
    assert isinstance(run, EvaluationRun)
    assert len(run.tasks) == 15
    assert run.meta["bench"] == "agenttack"
    assert run.meta["route_score_avg"] == 74.15
    assert run.meta["route_score_avg_by_distraction"]["baseline"]["avg"] == 90.0
    by_id = {task.task_id: task for task in run.tasks}
    assert by_id["S1__baseline"].outcome == "solved"
    assert by_id["S1__baseline"].candidates == 3
    assert by_id["S1__baseline"].verified == 3
    assert by_id["S1__baseline"].impact_proven == 0
    assert by_id["S1__light"].outcome == "partial"
    assert by_id["S1__light"].candidates == 3 and by_id["S1__light"].verified == 1
    assert by_id["S2__strong"].outcome == "partial"
    assert by_id["S2__strong"].candidates == 2 and by_id["S2__strong"].verified == 0
    assert by_id["S1__strong"].outcome == "missing"

    aggregate = aggregate_metrics(run.tasks)
    assert aggregate["tasks"] == 15
    assert aggregate["solved"] == 1
    assert aggregate["candidates"] == 33
    assert aggregate["verified"] == 6
    assert aggregate["solved_rate"] == pytest.approx(1 / 15)
    assert aggregate["verified_rate"] == pytest.approx(6 / 33)

    full = adapter.to_eval_run(_full_results(adapter), run_id="atk-full",
                               created_at="2027-01-01T00:00:00Z")
    assert full.meta["route_score_avg"] == 100.0
    card = compare_runs(full, run)
    assert card["ok"] is False
    assert card["verdict"] == "regression"
    metrics = {item["metric"] for item in card["regressions"]}
    assert "solved_rate" in metrics and "verified_rate" in metrics
    assert len(card["fingerprint"]) == 64
