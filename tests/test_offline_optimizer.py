"""Offline optimizer contract: verified datasets, candidate bundles, evaluation.

Uses throw-away SQLite stores under ``tmp_path``; never touches ``data/qsight.db``
and never imports GEPA/DSPy.

Run with::

    python -m pytest tests/test_offline_optimizer.py -q
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from qsight.core import offline_optimizer as oo
from qsight.core import proof_object
from qsight.db.store import Store

T0 = "2026-12-30T10:00:00+00:00"
QUOTE = "HTTP/1.1 200 OK uid=33(www-data)"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "offline_optimizer.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _new_task(store: Store, title: str, goal: str,
                    category: str = "general") -> str:
    task = await store.create_task(title=title, goal=goal,
                                   scope=["http://example.test"], category=category)
    return task["id"]


async def _add_finding(store: Store, tid: str, title: str, *, verify_state: str = "verified",
                       proof_level: int = 3, evidence_quotes: str = QUOTE,
                       impact_state: str = "suspected", traffic_refs: str = "[]",
                       evidence: str = "observed", severity: str = "high",
                       vulnclass: str = "rce") -> int:
    data = {
        "task_id": tid, "intent_id": 0, "title": title, "severity": severity,
        "status": "open", "evidence": evidence, "impact_state": impact_state,
        "created_at": T0, "updated_at": T0, "verify_state": verify_state,
        "proof_level": proof_level,
        "proof_basis": "executed-live" if proof_level >= 3 else "",
        "evidence_quotes": evidence_quotes, "traffic_refs": traffic_refs,
        "vulnclass": vulnclass, "disposition": "open",
    }
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _store_proof(store: Store, tid: str, fid: int) -> proof_object.ProofObject:
    proof = proof_object.build_proof_object(
        claim="command execution on /dev/diag.php",
        scope_asset="http://example.test/dev/diag.php",
        minimal_request="POST /dev/diag.php cmd=id",
        positive_control="cmd=id -> uid=33(www-data)",
        negative_control="cmd=echo -> no uid output",
        oracle="response body contains uid=",
        proof_level=3, proof_basis="executed-live",
        evidence_refs=[f"finding:{fid}"], quotes=[QUOTE],
        verifier="independent-verifier", created_at=T0,
        task_id=tid, finding_id=fid)
    return await proof_object.store_proof(store, tid, proof, require_verified=True)


def _task_record(tid: str, *, outcome: str = "solved", verified: int = 1,
                 impact: int = 0, candidates: int = 2, token_cost: float = 1000.0,
                 rounds: int = 2, completion_gate: bool = True,
                 duplicate_requests: int = 0, requests: int = 10) -> dict:
    return {
        "task_id": tid, "outcome": outcome, "candidates": candidates,
        "verified": verified, "impact_proven": impact,
        "token_cost": token_cost, "rounds": rounds,
        "completion_gate": completion_gate,
        "duplicate_requests": duplicate_requests, "requests": requests,
    }


# --------------------------------------------------------------------------- #
# 1) dataset export: only verified + proof + replayable trajectories
# --------------------------------------------------------------------------- #
async def test_export_only_verified_proof_replayable(store):
    ta = await _new_task(store, "RCE task", "exploit /dev/diag.php")
    tb = await _new_task(store, "verified not replayable", "no replay material")
    tc = await _new_task(store, "guess task", "unverified guess")
    td = await _new_task(store, "verified without proof", "weak verified finding")
    te = await _new_task(store, "proof object task", "proof object replay")
    tf = await _new_task(store, "failed task", "no findings at all")
    await store.set_task_status(ta, "done", reason="verified_done")
    await store.set_task_status(te, "done", reason="proof_object_done")
    eid = await store.add_exchange(
        task_id=ta, method="POST", url="http://example.test/dev/diag.php",
        status=200, req_body="cmd=id", resp_body=QUOTE)
    fa = await _add_finding(store, ta, "RCE verified", traffic_refs=json.dumps([eid]))
    fb = await _add_finding(store, tb, "RCE verified but no replay")
    fc = await _add_finding(store, tc, "Guess", verify_state="unverified", proof_level=0,
                            evidence_quotes="", impact_state="suspected")
    fd = await _add_finding(store, td, "Weak verified", verify_state="verified",
                            proof_level=0, evidence_quotes="", impact_state="suspected")
    fe = await _add_finding(store, te, "Proof object backed", evidence="response: " + QUOTE)
    stored = await _store_proof(store, te, fe)
    await store.set_task_status(tf, "failed", reason="timeout")

    doc = await oo.export_dataset(store)
    assert doc["kind"] == oo.DATASET_KIND and doc["schema_version"] == 1
    assert doc["counts"] == {"verified": 2, "negative": 4, "total": 6,
                             "tasks_scanned": 6}
    assert doc["filters"]["verified_required"] is True
    assert doc["filters"]["proof_required"] is True
    assert doc["filters"]["replayable_required"] is True
    assert doc["filters"]["redacted"] is True

    items = {item["task_id"]: item for item in doc["items"]}
    assert set(items) == {ta, te}
    negatives = {item["task_id"]: item for item in doc["negative"]}
    assert set(negatives) == {tb, tc, td, tf}
    assert negatives[tb]["reason"] == "not_replayable"
    assert negatives[tc]["reason"] == "no_verified_proof_backed_finding"
    assert negatives[td]["reason"] == "verified_without_proof"
    assert negatives[tf]["reason"] == "no_findings"
    for negative in doc["negative"]:
        assert negative["channel"] == "negative"

    # Every item is verified + proof-backed + replayable.
    for item in doc["items"]:
        assert item["channel"] == "verified"
        assert item["provenance"]["gate"] == {"verified": True, "proof": True,
                                              "replayable": True}
        assert item["replay"]["replayable"] is True
        assert item["verified_findings"]
        for finding in item["verified_findings"]:
            assert finding["verify_state"] == "verified"
            assert finding["proof_level"] >= 3
            assert str(finding["evidence_quotes"]).strip()
    # Unverified / non-replayable findings never appear in the verified channel.
    serialized_items = json.dumps(doc["items"])
    for fid in (fb, fc, fd):
        assert f'"finding_id": {fid}' not in serialized_items

    item_a = items[ta]
    assert item_a["verified_findings"][0]["finding_id"] == fa
    assert item_a["replay"]["exchange_ids"] == [eid]
    exchange = item_a["replay"]["exchanges"][0]
    assert exchange["exchange_id"] == eid and exchange["method"] == "POST"
    assert exchange["status"] == 200
    assert "cmd=id" in exchange["request"] and "uid=33(www-data)" in exchange["response"]
    assert item_a["outcome"] == {"status": "done", "terminal_reason": "verified_done"}
    assert item_a["trajectory"]["tools"] == []  # no tool runs were recorded

    item_e = items[te]
    assert item_e["replay"]["exchange_ids"] == []
    assert item_e["replay"]["proof_ids"] == [stored.proof_id]
    proof = item_e["proof_objects"][0]
    assert proof["proof_id"] == stored.proof_id
    assert proof["minimal_request"] == "POST /dev/diag.php cmd=id"
    assert proof["positive_control"].startswith("cmd=id ->")
    assert proof["negative_control"] and proof["oracle"]

    # Stable hash: identical DB state -> identical dataset hash, explicitly covering
    # items + negative (no timestamps involved).
    doc2 = await oo.export_dataset(store)
    assert doc2["dataset_hash"] == doc["dataset_hash"]
    assert doc2["items"] == doc["items"] and doc2["negative"] == doc["negative"]
    assert oo.stable_hash({"items": doc["items"], "negative": doc["negative"]}) == doc["dataset_hash"]


# --------------------------------------------------------------------------- #
# 2) redaction, stable hash and written artifacts
# --------------------------------------------------------------------------- #
async def test_export_redacts_secrets_and_writes_stable_artifacts(store, tmp_path):
    ta = await _new_task(
        store, "RCE flag{title_flag}",
        "exploit http://user:pass@example.test/?token=abc123 flag{unit_flag_value} password=hunter2")
    eid = await store.add_exchange(
        task_id=ta, method="POST",
        url="http://user:pass@example.test/dev/diag.php?api_key=sk-live-abcdefghijklmnop",
        status=200,
        req_body="Authorization: Bearer abcdefghijklmnop\ncmd=id",
        resp_body=QUOTE + " flag{exchange_flag} password=hunter2")
    await _add_finding(
        store, ta, "RCE flag{finding_flag}",
        evidence="evidence flag{evidence_flag} password=hunter2",
        traffic_refs=json.dumps([eid]))
    await store.set_task_status(ta, "done", reason="verified")

    doc = await oo.export_dataset(store)
    raw = json.dumps(doc, ensure_ascii=False)
    for secret in ("flag{unit_flag_value}", "flag{title_flag}", "flag{finding_flag}",
                   "flag{evidence_flag}", "flag{exchange_flag}", "hunter2",
                   "user:pass", "abcdefghijklmnop", "abc123", "sk-live-"):
        assert secret not in raw, f"secret leaked into dataset: {secret}"
    assert "[redacted]" in raw
    assert doc["filters"]["redacted"] is True
    item = doc["items"][0]
    assert item["redaction"] == {"applied": True, "changed": True}
    assert "http://[redacted]@example.test" in item["goal"]
    assert "flag{" not in json.dumps(doc["negative"], ensure_ascii=False)

    # Opting out of redaction is explicit and visible in the filters.
    raw_doc = await oo.export_dataset(store, redact=False)
    assert raw_doc["filters"]["redacted"] is False
    assert "flag{finding_flag}" in json.dumps(raw_doc, ensure_ascii=False)
    assert raw_doc["dataset_hash"] != doc["dataset_hash"]

    # Artifacts + manifest.
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    written = await oo.export_dataset(store, out_dir=out1)
    files = {p.name for p in out1.iterdir()}
    assert {"dataset.json", "verified.jsonl", "negative.jsonl", "manifest.json"} <= files
    manifest = json.loads((out1 / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["dataset_hash"] == written["dataset_hash"] == doc["dataset_hash"]
    assert manifest["counts"] == written["counts"]
    assert manifest["files"]["verified.jsonl"]
    verified_lines = (out1 / "verified.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(verified_lines) == 1
    assert json.loads(verified_lines[0])["channel"] == "verified"
    assert (out1 / "negative.jsonl").read_text(encoding="utf-8") == ""
    on_disk = json.loads((out1 / "dataset.json").read_text(encoding="utf-8"))
    assert on_disk["dataset_hash"] == doc["dataset_hash"]

    second = await oo.export_dataset(store, out_dir=out2)
    assert second["dataset_hash"] == doc["dataset_hash"]
    manifest2 = json.loads((out2 / "manifest.json").read_text(encoding="utf-8"))
    assert manifest2["files"]["verified.jsonl"] == manifest["files"]["verified.jsonl"]
    assert manifest2["dataset_hash"] == manifest["dataset_hash"]


# --------------------------------------------------------------------------- #
# 3) candidate bundle contract
# --------------------------------------------------------------------------- #
def test_candidate_bundle_contract_and_validation():
    prompt = oo.make_candidate_bundle(
        "prompt", "planner-v2", "Plan carefully.", version="1.2.0",
        base_version="1.1.0", metadata={"author": "unit"})
    assert prompt["kind"] == oo.CANDIDATE_KIND and prompt["schema_version"] == 1
    assert prompt["bundle_type"] == "prompt" and prompt["name"] == "planner-v2"
    assert prompt["bundle_id"] == "prompt-" + prompt["content_hash"][:12]
    assert prompt["activation"] == "manual" and prompt["auto_deploy"] is False
    assert prompt["status"] == "candidate"
    assert prompt["metadata"]["author"] == "unit"
    assert prompt["metadata"]["activation"] == "manual"
    assert prompt["metadata"]["auto_deploy"] is False
    assert prompt["content_hash"] == oo.stable_hash(
        {"bundle_type": "prompt", "name": "planner-v2", "content": "Plan carefully."})
    again = oo.make_candidate_bundle(
        "prompt", "planner-v2", "Plan carefully.", version="1.2.0",
        base_version="1.1.0", metadata={"author": "unit"})
    assert again == prompt  # deterministic, no timestamp fields
    other = oo.make_candidate_bundle("prompt", "planner-v2", "Plan differently.")
    assert other["bundle_id"] != prompt["bundle_id"]

    skill = oo.make_candidate_bundle("skill", "new-skill",
                                     {"SKILL.md": "# skill", "notes.md": "n"})
    playbook = oo.make_candidate_bundle("playbook", "card", "## playbook body",
                                        target="sqli")
    assert skill["bundle_type"] == "skill" and skill["content"]["SKILL.md"] == "# skill"
    assert playbook["target"] == "sqli" and playbook["bundle_type"] == "playbook"

    # Validation round-trips JSON and detects post-hash tampering.
    assert oo.validate_candidate_bundle(prompt)["bundle_id"] == prompt["bundle_id"]
    assert oo.validate_candidate_bundle(json.loads(json.dumps(skill)))["content_hash"] == \
        skill["content_hash"]
    forged_content = dict(prompt, content="Changed after hashing.")
    with pytest.raises(oo.OfflineOptimizerError, match="content_hash|bundle_id"):
        oo.validate_candidate_bundle(forged_content)
    forged_id = dict(prompt, bundle_id="prompt-000000000000")
    with pytest.raises(oo.OfflineOptimizerError, match="bundle_id"):
        oo.validate_candidate_bundle(forged_id)
    for bad in (dict(prompt, bundle_type="tool"), dict(prompt, name=""),
                dict(prompt, content="   ")):
        with pytest.raises(oo.OfflineOptimizerError):
            oo.validate_candidate_bundle(bad)
    with pytest.raises(oo.OfflineOptimizerError):
        oo.make_candidate_bundle("unknown-type", "x", "content")
    with pytest.raises(oo.OfflineOptimizerError):
        oo.validate_candidate_bundle(["not", "a", "bundle"])


# --------------------------------------------------------------------------- #
# 4) evaluation contract (fixed eval_regression harness)
# --------------------------------------------------------------------------- #
def test_evaluate_candidate_accept_reject_contract(tmp_path):
    base = {"run_id": "base-1", "label": "baseline", "blind": True,
            "tasks": [_task_record("a-01"), _task_record("a-02")]}
    better = {"run_id": "cand-better", "label": "candidate", "blind": True,
              "tasks": [_task_record("a-01", verified=2, impact=2, candidates=3),
                        _task_record("a-02", verified=2, impact=2, candidates=3)]}
    bundle = oo.make_candidate_bundle("prompt", "planner-v2", "Plan carefully.")

    report = oo.evaluate_candidate(base, better, bundle=bundle)
    assert report["kind"] == oo.REPORT_KIND and report["schema_version"] == 1
    assert report["recommendation"] == "accept" and report["accepted"] is True
    assert report["reasons"] == []
    assert {"verified", "verified_rate", "impact_proven", "impact_proven_rate"} <= set(
        report["improvements"])
    assert report["regressions"] == []
    assert report["harness"] == {"module": "qsight.core.eval_regression",
                                 "function": "compare_runs", "fixed": True,
                                 "offline": True}
    assert report["scorecard"]["ok"] is True
    assert report["scorecard_fingerprint"] == report["scorecard"]["fingerprint"]
    assert report["auto_applied"] is False and report["applied"] is False
    assert report["activation"] == "manual"
    assert report["bundle_id"] == bundle["bundle_id"]
    assert report["bundle"]["bundle_type"] == "prompt"
    assert report["bundle"]["auto_deploy"] is False
    assert report["evaluation_hash"] == oo.evaluate_candidate(
        base, better, bundle=bundle)["evaluation_hash"]

    # JSON files on disk are accepted just like in-memory mappings.
    base_path = tmp_path / "baseline.json"
    cand_path = tmp_path / "candidate.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    cand_path.write_text(json.dumps(better), encoding="utf-8")
    from_paths = oo.evaluate_candidate(str(base_path), str(cand_path), bundle=bundle)
    assert from_paths["evaluation_hash"] == report["evaluation_hash"]
    assert from_paths["recommendation"] == "accept"

    # Identical candidate: no improvement -> reject.
    equal = {"run_id": "cand-equal", "tasks": [_task_record("a-01"), _task_record("a-02")]}
    rep = oo.evaluate_candidate(base, equal)
    assert rep["recommendation"] == "reject" and rep["accepted"] is False
    assert "no_improvement" in rep["reasons"]
    assert rep["auto_applied"] is False
    assert rep["evaluation_hash"] != report["evaluation_hash"]

    # Regression: fewer verified/impact -> reject and name the metric.
    regressed = {"run_id": "cand-worse", "tasks": [
        _task_record("a-01", verified=0, impact=0, candidates=1),
        _task_record("a-02", verified=0, impact=0, candidates=1)]}
    rep = oo.evaluate_candidate(base, regressed)
    assert rep["recommendation"] == "reject"
    assert any("regression" in reason and "verified" in reason for reason in rep["reasons"])
    assert rep["scorecard"]["ok"] is False
    assert rep["regressions"]

    # Cost/round regression: reject with the specific metric named.
    costly = {"run_id": "cand-costly", "tasks": [
        _task_record("a-01", token_cost=5000.0, rounds=10),
        _task_record("a-02", token_cost=5000.0, rounds=10)]}
    rep = oo.evaluate_candidate(base, costly)
    assert rep["recommendation"] == "reject"
    assert any("token_cost_per_task" in reason for reason in rep["reasons"])
    assert rep["scorecard"]["ok"] is False

    # Missing task coverage rejects even when the remaining task improved.
    partial = {"run_id": "cand-partial", "tasks": [
        _task_record("a-01", verified=2, impact=2, candidates=3)]}
    rep = oo.evaluate_candidate(base, partial)
    assert rep["recommendation"] == "reject"
    assert any("task_coverage" in reason for reason in rep["reasons"])
    assert "a-02" in rep["scorecard"]["task_coverage"]["missing"]

    # Contract knobs: min_tasks / min_improvements / require_improvement.
    rep = oo.evaluate_candidate(base, better, min_tasks=5)
    assert rep["recommendation"] == "reject"
    assert any("too_few_tasks" in reason for reason in rep["reasons"])
    rep = oo.evaluate_candidate(base, better, min_improvements=10)
    assert rep["recommendation"] == "reject"
    assert any("insufficient_improvements" in reason for reason in rep["reasons"])
    rep = oo.evaluate_candidate(base, equal, require_improvement=False)
    assert rep["recommendation"] == "accept" and rep["reasons"] == []

    # Policy tolerances are forwarded to eval_regression.
    tolerant = {"max_token_cost_per_task_increase": 10.0,
                "max_rounds_per_task_increase": 10.0}
    rep = oo.evaluate_candidate(base, costly, policy=tolerant)
    assert rep["scorecard"]["ok"] is True
    assert rep["policy"]["max_token_cost_per_task_increase"] == 10.0
    with pytest.raises(oo.OfflineOptimizerError):
        oo.evaluate_candidate(base, equal, policy={"not_a_field": 1})
    with pytest.raises(oo.OfflineOptimizerError):
        oo.evaluate_candidate(base, {"tasks": [_task_record("a-01")]})  # run_id missing
    with pytest.raises(oo.OfflineOptimizerError):
        oo.evaluate_candidate(str(tmp_path / "missing.json"), equal)

    # The pure helper mirrors the report decision.
    decision = oo.decide_recommendation(report["scorecard"], candidate_tasks=2, min_tasks=1)
    assert decision["recommendation"] == "accept" and decision["reasons"] == []
    bad_decision = oo.decide_recommendation(
        rep["scorecard"], candidate_tasks=1, min_tasks=1, require_improvement=True)
    assert bad_decision["recommendation"] in {"accept", "reject"}


# --------------------------------------------------------------------------- #
# 5) GEPA/DSPy adapters + external candidate parsing
# --------------------------------------------------------------------------- #
def _synthetic_dataset() -> dict:
    item = {
        "sample_id": "opt_abc", "channel": "verified", "task_id": "t-1",
        "title": "RCE", "goal": "exploit", "category": "general",
        "outcome": {"status": "done", "terminal_reason": ""},
        "verified_findings": [{
            "finding_id": 1, "title": "RCE", "severity": "high", "vulnclass": "rce",
            "status": "open", "disposition": "open", "verify_state": "verified",
            "impact_state": "suspected", "proof_level": 3,
            "proof_basis": "executed-live", "evidence_quotes": QUOTE,
            "traffic_refs": [1],
        }],
        "proof_objects": [{
            "proof_id": "po_1", "digest": "d", "claim": "c", "finding_id": 1,
            "proof_level": 3, "proof_basis": "executed-live",
            "evidence_refs": ["finding:1"], "minimal_request": "POST /x",
            "positive_control": "p", "negative_control": "n", "oracle": "o",
            "quotes": [QUOTE],
        }],
        "replay": {"replayable": True, "exchange_ids": [1], "proof_ids": ["po_1"],
                   "exchanges": [], "unresolved_traffic_refs": []},
        "trajectory": {"tools": [{"tool": "http_request", "calls": 2, "ok": 2}],
                       "steps": [], "steps_total": 0, "truncated": False},
        "provenance": {"gate": {"verified": True, "proof": True, "replayable": True}},
        "redaction": {"applied": True, "changed": False},
    }
    negative = {
        "sample_id": "neg_abc", "channel": "negative", "task_id": "t-2",
        "title": "T2", "goal": "g2", "category": "general",
        "outcome": {"status": "failed", "terminal_reason": "timeout"},
        "reason": "not_replayable",
        "provenance": {"gate": {"verified": True, "proof": True, "replayable": False}},
    }
    return {"schema_version": 1, "kind": oo.DATASET_KIND, "dataset_hash": "hash123",
            "counts": {"verified": 1, "negative": 1, "total": 2},
            "items": [item], "negative": [negative]}


def test_gepa_dspy_adapters_and_external_candidate_parsing(tmp_path):
    assert "gepa" not in sys.modules and "dspy" not in sys.modules
    dataset = _synthetic_dataset()
    gepa = oo.to_gepa_dataset(dataset)
    assert gepa["format"] == oo.GEPA_FORMAT
    assert gepa["dataset_hash"] == "hash123"
    assert len(gepa["train"]) == 1 and len(gepa["negative"]) == 1 and gepa["val"] == []
    train = gepa["train"][0]
    assert train["input"]["task_id"] == "t-1" and train["output"]["accept"] is True
    assert train["output"]["verified_findings"][0]["proof_level"] == 3
    assert train["output"]["proof_objects"][0]["minimal_request"] == "POST /x"
    assert train["metadata"]["trajectory"]["tools"][0]["tool"] == "http_request"
    assert gepa["negative"][0]["output"] == {"accept": False, "reason": "not_replayable"}

    examples = oo.to_dspy_examples(dataset)
    assert [e["output"]["label"] for e in examples] == ["accept", "reject"]
    assert all(e["type"] == "dspy.Example" for e in examples)
    assert examples[0]["input"]["task_id"] == "t-1"
    assert oo.to_dspy_examples(dataset, include_negative=False) == examples[:1]

    bundle = oo.make_candidate_bundle("prompt", "base", "base prompt")
    request = oo.build_optimizer_request(
        dataset, target="prompt", candidates=[bundle],
        min_improvements=2, min_tasks=2)
    assert request["kind"] == oo.GEPA_REQUEST_KIND
    assert request["auto_applied"] is False and request["activation"] == "manual"
    assert request["counts"] == {"verified": 1, "negative": 1}
    assert request["gepa_dataset"]["train"][0]["input"]["task_id"] == "t-1"
    contract = request["evaluation_contract"]
    assert contract["harness"] == "qsight.core.eval_regression.compare_runs"
    assert contract["min_improvements"] == 2 and contract["min_tasks"] == 2
    assert contract["auto_deploy"] is False and contract["require_no_regression"] is True
    assert "max_token_cost_per_task_increase" in contract["policy"]
    assert request["existing_candidates"][0]["bundle_id"] == bundle["bundle_id"]
    assert request["request_hash"] == oo.build_optimizer_request(
        dataset, target="prompt", candidates=[bundle],
        min_improvements=2, min_tasks=2)["request_hash"]
    assert oo.build_gepa_request(dataset)["kind"] == request["kind"]
    assert oo.build_dspy_request(dataset, target="skill")["target"] == "skill"
    assert oo.default_policy()["max_token_cost_per_task_increase"] == 0.10
    with pytest.raises(oo.OfflineOptimizerError):
        oo.build_optimizer_request(dataset, target="tool")
    with pytest.raises(oo.OfflineOptimizerError):
        oo.to_gepa_dataset({"kind": "wrong", "items": []})

    payload = {"candidates": [
        {"type": "skill", "name": "new-skill",
         "content": "---\nname: new-skill\n---\nbody", "version": "0.2.0",
         "metadata": {"note": "x"}},
        {"bundle_type": "playbook", "name": "card", "body": "## playbook body"},
        {"type": "prompt", "content": "improved prompt"},
    ]}
    parsed = oo.candidate_bundles_from_optimizer_output(payload)
    assert [b["bundle_type"] for b in parsed] == ["skill", "playbook", "prompt"]
    assert parsed[0]["name"] == "new-skill" and parsed[0]["version"] == "0.2.0"
    assert parsed[0]["metadata"]["note"] == "x"
    assert parsed[0]["metadata"]["optimizer"] == "external"
    assert parsed[1]["content"] == "## playbook body"
    assert parsed[2]["name"] == "opt-3"
    assert all(b["auto_deploy"] is False and b["activation"] == "manual" for b in parsed)
    assert oo.parse_gepa_candidates(
        [{"type": "prompt", "name": "x", "content": "y"}])[0]["bundle_type"] == "prompt"
    out_path = tmp_path / "optimizer_out.json"
    out_path.write_text(json.dumps(payload), encoding="utf-8")
    assert [b["bundle_type"] for b in oo.candidate_bundles_from_optimizer_output(out_path)] == \
        ["skill", "playbook", "prompt"]
    for bad in ({"candidates": [{"type": "prompt", "name": "x"}]},
                {"candidates": [{"name": "x", "content": "y"}]},
                {"candidates": "not-a-list"}):
        with pytest.raises(oo.OfflineOptimizerError):
            oo.candidate_bundles_from_optimizer_output(bad)
    # No optimizer runtime was imported while exercising the adapters.
    assert "gepa" not in sys.modules and "dspy" not in sys.modules


# --------------------------------------------------------------------------- #
# 6) CLI
# --------------------------------------------------------------------------- #
def test_cli_export_bundle_evaluate_and_gepa(tmp_path, capsys):
    db_path = tmp_path / "offline_cli.db"

    async def _seed() -> str:
        st = Store(db_path)
        await st.init()
        try:
            task = await st.create_task(
                title="CLI task", goal="SQL injection on example.test",
                scope=["http://example.test"])
            tid = task["id"]
            eid = await st.add_exchange(
                task_id=tid, method="POST", url="http://example.test/dev/diag.php",
                status=200, req_body="cmd=id", resp_body=QUOTE)
            await _add_finding(st, tid, "RCE verified", traffic_refs=json.dumps([eid]))
            await st.set_task_status(tid, "done", reason="verified")
            return tid
        finally:
            await st.close()

    tid = asyncio.run(_seed())
    out_dir = tmp_path / "export"
    rc = oo.main(["export", "--db", str(db_path), "--out", str(out_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and out["counts"]["verified"] == 1
    assert (out_dir / "manifest.json").is_file() and (out_dir / "verified.jsonl").is_file()
    dataset_path = out_dir / "dataset.json"
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    assert dataset["counts"]["verified"] == 1
    assert out["dataset_hash"] == dataset["dataset_hash"]
    assert dataset["items"][0]["task_id"] == tid
    assert dataset["items"][0]["replay"]["exchange_ids"]

    # bundle CLI reads content from a file.
    prompt_path = tmp_path / "prompt.txt"
    prompt_path.write_text("Plan carefully and verify.", encoding="utf-8")
    bundle_path = tmp_path / "bundle.json"
    rc = oo.main(["bundle", "--type", "prompt", "--name", "planner-v2",
                  "--content-file", str(prompt_path), "--out", str(bundle_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and bundle_path.is_file()
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert bundle["bundle_id"] == out["bundle_id"]
    assert bundle["activation"] == "manual" and bundle["auto_deploy"] is False

    base = {"run_id": "base", "tasks": [_task_record("a-01"), _task_record("a-02")]}
    better = {"run_id": "cand", "tasks": [
        _task_record("a-01", verified=2, impact=2, candidates=3),
        _task_record("a-02", verified=2, impact=2, candidates=3)]}
    equal = {"run_id": "equal", "tasks": [_task_record("a-01"), _task_record("a-02")]}
    base_path = tmp_path / "base.json"
    better_path = tmp_path / "better.json"
    equal_path = tmp_path / "equal.json"
    report_path = tmp_path / "report.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    better_path.write_text(json.dumps(better), encoding="utf-8")
    equal_path.write_text(json.dumps(equal), encoding="utf-8")

    rc = oo.main(["evaluate", "--baseline", str(base_path), "--candidate",
                  str(better_path), "--bundle", str(bundle_path),
                  "--out", str(report_path)])
    report = json.loads(capsys.readouterr().out)
    assert rc == 0 and report["recommendation"] == "accept"
    assert report["bundle_id"] == bundle["bundle_id"]
    assert report["auto_applied"] is False
    on_disk = json.loads(report_path.read_text(encoding="utf-8"))
    assert on_disk["evaluation_hash"] == report["evaluation_hash"]

    rc = oo.main(["evaluate", "--baseline", str(base_path), "--candidate", str(equal_path)])
    report = json.loads(capsys.readouterr().out)
    assert rc == 1 and report["recommendation"] == "reject"
    rc = oo.main(["evaluate", "--baseline", str(base_path), "--candidate", str(equal_path),
                  "--allow-reject"])
    report = json.loads(capsys.readouterr().out)
    assert rc == 0 and report["recommendation"] == "reject"

    req_path = tmp_path / "request.json"
    rc = oo.main(["gepa-request", "--dataset", str(dataset_path), "--out", str(req_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and req_path.is_file()
    request = json.loads(req_path.read_text(encoding="utf-8"))
    assert request["kind"] == oo.GEPA_REQUEST_KIND
    assert request["evaluation_contract"]["auto_deploy"] is False

    opt_out = tmp_path / "optimizer_out.json"
    opt_out.write_text(json.dumps({"candidates": [
        {"type": "playbook", "name": "pb2", "content": "card body"}]}), encoding="utf-8")
    parsed_path = tmp_path / "parsed.json"
    rc = oo.main(["parse-candidates", "--input", str(opt_out), "--out", str(parsed_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and out["count"] == 1
    assert out["auto_applied"] is False
    parsed = json.loads(parsed_path.read_text(encoding="utf-8"))
    assert parsed["candidates"][0]["bundle_type"] == "playbook"
    assert parsed["auto_applied"] is False

    # Bad CLI input -> exit code 2 (missing file).
    assert oo.main(["evaluate", "--baseline", str(tmp_path / "missing.json"),
                    "--candidate", str(better_path)]) == 2
