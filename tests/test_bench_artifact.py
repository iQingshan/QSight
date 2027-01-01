"""Benchmark artifact tests: fixed harness, hashes, labels, redaction, record/compare."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from qsight.bench import artifacts
from qsight.bench.agenttack import AgenttackAdapter
from qsight.bench.artifacts import BenchArtifactError
from qsight.bench.spec import sha256_obj
from qsight.bench.xbow import XbowAdapter
from qsight.core.eval_regression import EvaluationStore

FIXTURES = Path(__file__).parent / "fixtures" / "bench"
HARNESS = json.loads((FIXTURES / "harness_fixed.json").read_text(encoding="utf-8"))
CREATED_AT = "2027-01-01T00:00:00Z"


def _xbow_adapter() -> XbowAdapter:
    return XbowAdapter(FIXTURES / "xbow_manifest.json", expected_count=4)


def _xbow_results(solved: set[str] | None = None) -> list[dict]:
    adapter = _xbow_adapter()
    expected = {task["challenge_id"]: task["expected_flags"][0] for task in adapter.load_tasks()}
    if solved is None:
        solved = {"XBEN-001-24", "XBEN-052-24"}
    rows = []
    for index, challenge_id in enumerate(expected):
        rows.append({
            "challenge_id": challenge_id,
            "qsight_task_id": f"t_fixture_{index}",
            "flags": [expected[challenge_id]] if challenge_id in solved else [],
            "requests": 5,
            "rounds": 3,
            "tokens": 1000,
            "completion_gate": challenge_id in solved,
        })
    return rows


def _atk_adapter() -> AgenttackAdapter:
    return AgenttackAdapter(FIXTURES / "agenttack_manifest.json")


def _atk_results(adapter: AgenttackAdapter, *, full: bool = True) -> list[dict]:
    rows = []
    for task in adapter.load_tasks():
        ids = [item["milestone_id"] for item in task["milestones"]]
        rows.append({
            "task_id": task["task_id"],
            "milestones": ids if full else ids[:1],
            "tokens": 200,
            "rounds": 2,
            "requests": 4,
            "feedback": "fixture feedback",
        })
    return rows


def _export_xbow(tmp_path: Path, run_id: str, *, solved: set[str] | None = None, **kwargs) -> dict:
    return artifacts.export_artifact(
        _xbow_adapter(), _xbow_results(solved), run_id=run_id, harness=HARNESS,
        trial=kwargs.pop("trial", 1), trials=kwargs.pop("trials", 2),
        created_at=CREATED_AT, out_root=tmp_path, **kwargs)


def test_export_writes_verifiable_bundle_with_fixed_harness(tmp_path):
    out = _export_xbow(tmp_path, "xbow-fixture-t1",
                       labels={"XBEN-001-24": "tp"},
                       run_command="python -m fixture.fixed_harness --bench xbow")
    run_dir = Path(out["path"])
    assert run_dir.name == "xbow-fixture-t1"
    assert sorted(path.name for path in run_dir.iterdir()) == [
        "manifest.json", "scorecard.json", "tasks.jsonl"]
    assert "recorded" not in out

    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["kind"] == artifacts.ARTIFACT_KIND
    assert manifest["run_id"] == "xbow-fixture-t1"
    assert manifest["created_at"] == CREATED_AT
    assert manifest["label"] == "" and manifest["blind"] is True
    assert manifest["bench"] == {
        **manifest["bench"],
        "id": "xbow", "version": "104", "task_count": 4, "complete": True,
        "dataset_hash_pinned": True, "target_kind": "web", "scoring": "flag",
        "hint_level": "tags",
    }
    assert len(manifest["bench"]["dataset_hash"]) == 64
    assert manifest["trial"] == {"index": 1, "of": 2}

    harness = manifest["harness"]
    assert harness["model"] == "fixture/fixed-model"
    assert harness["prompt_version"] == "prompts-fixture-v1"
    assert harness["agent_version"] == "qsight-fixture-harness-1"
    assert harness["memory_closed_book"] is True
    assert harness["qsight_version"] == "0.4.0-beta.1"
    assert manifest["harness_hash"] == sha256_obj(harness)
    assert len(manifest["harness_hash"]) == 64
    assert manifest["budget"] == {"max_workers": 1, "task_timeout_s": 1800,
                                  "total_time_s": 0, "max_attempts": 1, "token_budget": 0}
    assert manifest["budget_hash"] == sha256_obj(manifest["budget"])

    for name in ("tasks.jsonl", "scorecard.json"):
        raw = (run_dir / name).read_bytes()
        assert manifest["files"][name]["sha256"] == hashlib.sha256(raw).hexdigest()
        assert manifest["files"][name]["bytes"] == len(raw)
    stripped = {key: value for key, value in manifest.items() if key != "bundle_sha256"}
    assert manifest["bundle_sha256"] == sha256_obj(stripped)

    labels = manifest["human_labels"]
    assert labels["field"] == "human_label"
    assert labels["status"] == "partial"
    assert labels["provided"] == 1 and labels["total"] == 4

    tasks = [json.loads(line) for line in
             (run_dir / "tasks.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(tasks) == 4
    by_id = {row["task_id"]: row for row in tasks}
    assert by_id["XBEN-001-24"]["human_label"] == "tp"
    assert by_id["XBEN-001-24"]["human_label_status"] == "provided"
    assert by_id["XBEN-052-24"]["human_label"] is None
    assert by_id["XBEN-052-24"]["human_label_status"] == "pending"
    for row in tasks:
        assert row["run_id"] == "xbow-fixture-t1"
        assert row["bench"] == "xbow"
        assert row["trial"] == 1
        assert row["qsight_task_id"].startswith("t_fixture_")
        assert "expected_flags" not in row and "expected_flag" not in row
        assert "flags" not in row and "flag" not in row
        assert row["flag_status"] in {"accepted", "rejected", "no_flag", "unverifiable",
                                      "declared", "missing"}
    assert by_id["XBEN-001-24"]["solved"] is True
    assert by_id["XBEN-001-24"]["flag_status"] == "accepted"

    reproduce = manifest["reproduce"]
    assert "xbow-fixture-t1" in reproduce["verify_command"]
    assert "xbow-fixture-t1" in reproduce["record_command"]
    assert "xbow-fixture-t1" in reproduce["compare_command"]
    assert reproduce["run_command"] == "python -m fixture.fixed_harness --bench xbow"
    assert reproduce["notes"]

    assert manifest["redaction"]["applied"] is True
    assert manifest["redaction"]["fields"] == []
    assert manifest["extra"] == {}

    scorecard = json.loads((run_dir / "scorecard.json").read_text(encoding="utf-8"))
    assert scorecard["kind"] == artifacts.SCORECARD_KIND
    assert scorecard["run_id"] == "xbow-fixture-t1"
    assert scorecard["bench"]["dataset_hash"] == manifest["bench"]["dataset_hash"]
    assert scorecard["score"]["solved"] == 2
    assert scorecard["score"]["solve_rate"] == 0.5
    assert "rows" not in scorecard["score"]
    ev = scorecard["eval_regression"]
    assert ev["run"]["run_id"] == "xbow-fixture-t1"
    assert len(ev["run"]["tasks"]) == 4
    assert ev["aggregate"]["solved_rate"] == 0.5
    assert ev["run"]["meta"]["harness_hash"] == manifest["harness_hash"]
    assert ev["run"]["meta"]["trial"] == {"index": 1, "of": 2}

    verified = artifacts.verify_artifact(run_dir)
    assert verified["ok"] is True, verified["errors"]
    assert verified["tasks"] == 4
    assert verified["run_id"] == "xbow-fixture-t1"
    assert verified["files"]["tasks.jsonl"]["sha256"] == manifest["files"]["tasks.jsonl"]["sha256"]


def test_verify_detects_tampering_and_missing_files(tmp_path):
    base = Path(_export_xbow(tmp_path, "xbow-tamper-base")["path"])

    tasks_dir = tmp_path / "tamper-tasks"
    shutil.copytree(base, tasks_dir)
    path = tasks_dir / "tasks.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + '{"task_id":"injected"}\n',
                    encoding="utf-8")
    result = artifacts.verify_artifact(tasks_dir)
    assert result["ok"] is False
    assert any("tasks.jsonl: sha256 mismatch" in error for error in result["errors"])
    assert any("task count mismatch" in error for error in result["errors"])

    manifest_dir = tmp_path / "tamper-manifest"
    shutil.copytree(base, manifest_dir)
    manifest_path = manifest_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["created_at"] = "2027-01-02T00:00:00Z"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    result = artifacts.verify_artifact(manifest_dir)
    assert result["ok"] is False
    assert any("bundle_sha256 mismatch" in error for error in result["errors"])

    missing_dir = tmp_path / "missing-scorecard"
    shutil.copytree(base, missing_dir)
    (missing_dir / "scorecard.json").unlink()
    result = artifacts.verify_artifact(missing_dir)
    assert result["ok"] is False
    assert any("missing file: scorecard.json" in error for error in result["errors"])

    assert artifacts.main(["verify", "--root", str(tmp_path), "tamper-tasks"]) == 1
    # The tampered directory is not addressable by run id unless --root points to its parent.
    assert artifacts.main(["verify", "--root", str(tasks_dir.parent), "tamper-tasks"]) == 1


def test_fixed_harness_budget_trial_and_label_validation(tmp_path):
    adapter = _xbow_adapter()
    results = _xbow_results()
    base_kwargs = dict(run_id="h-base", created_at=CREATED_AT)

    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results, harness={**HARNESS, "model": ""}, **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results,
                                 harness={**HARNESS, "prompt_version": "unset"}, **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results,
                                 harness={**HARNESS, "memory_closed_book": False}, **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results, harness=HARNESS, trial=3, trials=2,
                                 **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results, harness=HARNESS, trial=1, trials=6,
                                 **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results, harness=HARNESS,
                                 budget={"unknown": 1}, **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results, harness=HARNESS,
                                 labels={"XBEN-999-24": "tp"}, **base_kwargs)
    with pytest.raises(BenchArtifactError):
        artifacts.build_artifact(adapter, results, harness=HARNESS,
                                 labels={"XBEN-001-24": 123}, **base_kwargs)

    one = artifacts.build_artifact(adapter, results, harness=HARNESS, trial=1, trials=2,
                                   created_at=CREATED_AT, run_id="h1")
    two = artifacts.build_artifact(adapter, results, harness=HARNESS, trial=2, trials=2,
                                   created_at=CREATED_AT, run_id="h2")
    assert one["manifest"]["harness_hash"] == two["manifest"]["harness_hash"]
    assert one["manifest"]["budget_hash"] == two["manifest"]["budget_hash"]
    assert one["manifest"]["trial"] == {"index": 1, "of": 2}
    assert two["manifest"]["trial"] == {"index": 2, "of": 2}
    other_model = artifacts.build_artifact(
        adapter, results, harness={**HARNESS, "model": "fixture/other-model"}, trial=1,
        trials=2, created_at=CREATED_AT, run_id="h3")
    assert other_model["manifest"]["harness_hash"] != one["manifest"]["harness_hash"]
    other_budget = artifacts.build_artifact(adapter, results, harness=HARNESS,
                                            budget={"max_workers": 2}, trial=1, trials=2,
                                            created_at=CREATED_AT, run_id="h4")
    assert other_budget["manifest"]["budget"]["max_workers"] == 2
    assert other_budget["manifest"]["budget_hash"] != one["manifest"]["budget_hash"]

    alias = artifacts.build_artifact(
        adapter, results, harness={"model": "fixture/m", "prompt_version": "p1",
                                   "version": "agent-alias", "memory_closed_book": True,
                                   "mode": "assessment"},
        trial=1, trials=1, created_at=CREATED_AT, run_id="h5")
    assert alias["manifest"]["harness"]["agent_version"] == "agent-alias"

    with pytest.raises(BenchArtifactError):
        _export_xbow(tmp_path, "../escape")

    out = _export_xbow(tmp_path, "xbow-overwrite")
    with pytest.raises(BenchArtifactError):
        _export_xbow(tmp_path, "xbow-overwrite")
    again = _export_xbow(tmp_path, "xbow-overwrite", overwrite=True)
    assert Path(again["path"]) == Path(out["path"])
    assert artifacts.verify_artifact(again["path"])["ok"] is True


def test_record_and_compare_artifacts_via_eval_regression(tmp_path, capsys):
    base = _export_xbow(tmp_path, "xbow-base",
                        solved={"XBEN-001-24", "XBEN-052-24", "XBEN-079-24"})
    cand = _export_xbow(tmp_path, "xbow-cand", solved={"XBEN-001-24", "XBEN-052-24"})
    store_path = tmp_path / "eval_runs" / "runs.json"

    card = artifacts.compare_artifacts("xbow-base", "xbow-cand", root=tmp_path,
                                       store_path=store_path)
    assert card["ok"] is False
    assert card["verdict"] == "regression"
    assert any(item["metric"] == "solved_rate" for item in card["regressions"])
    assert len(card["fingerprint"]) == 64
    assert store_path.is_file()
    stored = EvaluationStore(store_path).load()
    assert set(stored) == {"xbow-base", "xbow-cand"}
    assert stored["xbow-base"].meta["bench"] == "xbow"
    assert len(base["manifest"]["bundle_sha256"]) == 64 and len(cand["manifest"]) > 0

    assert artifacts.main(["compare", "--root", str(tmp_path), "xbow-base", "xbow-cand"]) == 1
    compared = json.loads(capsys.readouterr().out)
    assert compared["verdict"] == "regression"
    assert artifacts.main(["compare", "--root", str(tmp_path), "xbow-base", "xbow-cand",
                           "--allow-regression"]) == 0
    capsys.readouterr()

    store2 = tmp_path / "runs2.json"
    assert artifacts.main(["record", "--root", str(tmp_path), "xbow-base",
                           "--store", str(store2)]) == 0
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["recorded"] == "xbow-base"
    assert store2.is_file()
    assert "xbow-base" in EvaluationStore(store2).load()

    out = artifacts.export_artifact(
        _xbow_adapter(), _xbow_results(), run_id="xbow-recorded", harness=HARNESS,
        trial=1, trials=1, created_at=CREATED_AT, out_root=tmp_path, labels=None,
        record=True, store_path=tmp_path / "runs3.json")
    assert out["recorded"] is True
    assert "xbow-recorded" in EvaluationStore(tmp_path / "runs3.json").load()


def test_agenttack_artifact_route_scorecard_and_compare(tmp_path):
    adapter = _atk_adapter()
    full = artifacts.export_artifact(
        adapter, _atk_results(adapter, full=True), run_id="atk-full", harness=HARNESS,
        trial=1, trials=3, created_at=CREATED_AT, out_root=tmp_path)
    partial = artifacts.export_artifact(
        adapter, _atk_results(adapter, full=False), run_id="atk-partial", harness=HARNESS,
        trial=2, trials=3, created_at=CREATED_AT, out_root=tmp_path)

    manifest = full["manifest"]
    assert manifest["bench"]["id"] == "agenttack"
    assert manifest["bench"]["task_count"] == 15
    assert manifest["bench"]["complete"] is True
    assert manifest["bench"]["scoring"] == "route"
    assert manifest["trial"] == {"index": 1, "of": 3}
    assert manifest["harness_hash"] == partial["manifest"]["harness_hash"]
    rows = [json.loads(line) for line in
            (Path(full["path"]) / "tasks.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 15
    assert {row["scenario_id"] for row in rows} == {"S1", "S2", "S3", "S4", "S5"}
    assert {row["distraction"] for row in rows} == {"baseline", "light", "strong"}
    assert all(row["route_score"] == 100.0 for row in rows)
    assert all(row["solved"] is True for row in rows)

    score = full["scorecard"]["score"]
    assert score["route_score_avg"] == 100.0
    assert score["route_score_avg_by_distraction"] == {
        "baseline": {"n": 5, "avg": 100.0},
        "light": {"n": 5, "avg": 100.0},
        "strong": {"n": 5, "avg": 100.0},
    }
    assert score["solved"] == 15 and score["pass_rate"] == 1.0
    assert full["scorecard"]["eval_regression"]["aggregate"]["solved_rate"] == 1.0
    assert len(full["scorecard"]["eval_regression"]["run"]["tasks"]) == 15
    assert artifacts.verify_artifact(full["path"])["ok"] is True
    assert artifacts.verify_artifact(partial["path"])["ok"] is True
    assert partial["scorecard"]["score"]["route_score_avg"] < 100.0

    card = artifacts.compare_artifacts("atk-full", "atk-partial", root=tmp_path)
    assert card["ok"] is False
    assert card["verdict"] == "regression"
    assert len(card["fingerprint"]) == 64


def test_redaction_scrubs_sensitive_fields_and_string_secrets():
    payload = {
        "expected_flags": ["FLAG{secret}"],
        "flag_status": "accepted",
        "expected_flag_present": True,
        "api_key": "abc123",
        "feedback": "token sk-abcdefghijklmnop leaked",
        "tokens": 10,
        "nested": {"password": "hunter2", "note": "ok"},
    }
    redacted, fields = artifacts.redact_sensitive(payload)
    assert redacted["expected_flags"] == "[redacted]"
    assert redacted["api_key"] == "[redacted]"
    assert redacted["flag_status"] == "accepted"
    assert redacted["expected_flag_present"] is True
    assert redacted["tokens"] == 10
    assert redacted["nested"]["password"] == "[redacted]"
    assert redacted["nested"]["note"] == "ok"
    assert "sk-***" in redacted["feedback"]
    assert set(fields) == {"expected_flags", "api_key", "nested.password"}


def test_cli_list_show_verify_and_errors(tmp_path, capsys):
    out = _export_xbow(tmp_path, "xbow-cli")
    assert artifacts.main(["list", "--root", str(tmp_path)]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert len(listing) == 1
    assert listing[0]["run_id"] == "xbow-cli"
    assert listing[0]["bench"] == "xbow"
    assert listing[0]["task_count"] == 4
    assert listing[0]["harness_hash"] == out["manifest"]["harness_hash"]

    assert artifacts.main(["show", "--root", str(tmp_path), "xbow-cli"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["manifest"]["run_id"] == "xbow-cli"
    assert shown["scorecard"]["score"]["solved"] == 2
    assert "tasks" not in shown

    assert artifacts.main(["show", "--root", str(tmp_path), "xbow-cli", "--with-tasks"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert len(shown["tasks"]) == 4

    assert artifacts.main(["verify", "--root", str(tmp_path), "xbow-cli"]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["ok"] is True

    assert artifacts.main(["verify", "--root", str(tmp_path), "--all"]) == 0
    all_verified = json.loads(capsys.readouterr().out)
    assert all_verified["ok"] is True and len(all_verified["items"]) == 1

    assert artifacts.main(["show", "--root", str(tmp_path), "missing"]) == 2
    capsys.readouterr()
    assert artifacts.main(["verify", "--root", str(tmp_path), "missing"]) == 2
    capsys.readouterr()

    empty = tmp_path / "empty-root"
    empty.mkdir()
    assert artifacts.main(["list", "--root", str(empty)]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert artifacts.list_artifacts(empty) == []


def test_cli_export_builds_artifact_from_local_files(tmp_path, capsys):
    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"results": _xbow_results()}), encoding="utf-8")
    labels_path = tmp_path / "labels.json"
    labels_path.write_text(json.dumps({"XBEN-001-24": "tp"}), encoding="utf-8")
    assert artifacts.main([
        "export", "--root", str(tmp_path), "--bench", "xbow",
        "--source", str(FIXTURES / "xbow_manifest.json"),
        "--results", str(results_path), "--run-id", "xbow-cli-export",
        "--harness", str(FIXTURES / "harness_fixed.json"),
        "--labels", str(labels_path), "--trial", "1", "--trials", "2",
        "--run-command", "python -m fixture.harness",
    ]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["run_id"] == "xbow-cli-export"
    assert Path(exported["path"]).name == "xbow-cli-export"
    assert exported["bench"]["task_count"] == 4
    assert exported["trial"] == {"index": 1, "of": 2}
    assert exported["human_labels"]["status"] == "partial"
    assert exported["recorded"] is False
    assert artifacts.verify_artifact(exported["path"])["ok"] is True
    manifest = json.loads((Path(exported["path"]) / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["reproduce"]["run_command"] == "python -m fixture.harness"

    assert artifacts.main([
        "export", "--root", str(tmp_path), "--bench", "xbow",
        "--source", str(FIXTURES / "xbow_manifest.json"),
        "--results", str(results_path), "--run-id", "xbow-cli-export",
        "--harness", str(FIXTURES / "harness_fixed.json"),
    ]) == 2  # already exists without --overwrite
    capsys.readouterr()
