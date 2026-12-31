"""RunScorecard, time-to-verified fix and delete-time snapshot tests.

All tests use throw-away SQLite stores under ``tmp_path``; they never touch
``data/qsight.db`` or any running data.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from qsight.bench.quality_board import main as quality_board_main
from qsight.core import proof_object as po
from qsight.core.quality_metrics import summarize_quality
from qsight.core.run_scorecard import (
    archive_task_snapshot,
    build_scorecard,
    main as scorecard_main,
    scorecard_from_snapshot,
    task_scorecard,
)
from qsight.core.telemetry import task_telemetry
from qsight.db.store import Store
from qsight.engine.manager import Manager


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "scorecard.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _t(seconds: int) -> str:
    """ISO timestamp at 2026-01-01T00:00:00+00:00 + seconds."""
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return (base + timedelta(seconds=seconds)).isoformat()


async def _new_task(store: Store, *, created: str = "", started: str = "",
                    finished: str = "", rounds: int = 0, title: str = "scorecard test",
                    status: str = "stopped", token_used: int = 0) -> str:
    t = await store.create_task(title=title, goal="scorecard test goal",
                                scope=["http://target.test"])
    tid = t["id"]
    await store._exec(
        "UPDATE tasks SET created_at=?, started_at=?, finished_at=?, rounds=?,"
        " status=?, token_used=? WHERE id=?",
        (created or _t(0), started or created or _t(0), finished or None, int(rounds),
         status, int(token_used), tid))
    return tid


async def _insert_finding(store: Store, tid: str, fid: int, *,
                          title: str = "finding", verify_state: str = "verified",
                          impact_state: str = "suspected", proof_level: int = 3,
                          quotes: str = "q", status: str = "open",
                          severity: str = "high", created_at: str = "",
                          updated_at: str = "", root_cause: str = "",
                          evidence: str = "") -> None:
    await store._exec(
        "INSERT INTO findings(task_id,id,title,severity,status,evidence,impact_state,"
        "created_at,updated_at,verify_state,proof_level,evidence_quotes,root_cause,"
        "root_cause_key,traffic_refs) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, int(fid), title, severity, status, evidence, impact_state,
         created_at or _t(5), updated_at or created_at or _t(5), verify_state,
         int(proof_level), quotes, root_cause, "", "[]"))


async def _add_activity(store: Store, tid: str, title: str, created_at: str, *,
                        kind: str = "system", worker: str = "system",
                        body: str = "") -> None:
    row = await store._fetchone(
        "SELECT COALESCE(MAX(seq),0)+1 AS s FROM activity WHERE task_id=?", (tid,))
    seq = int((row or {"s": 1})["s"] or 1)
    await store._exec(
        "INSERT INTO activity(task_id,seq,intent_id,worker,kind,title,body,created_at)"
        " VALUES(?,?,?,?,?,?,?,?)",
        (tid, seq, 0, worker, kind, title, body, created_at))


async def _insert_llm(store: Store, tid: str, *, ts: str, role: str = "worker",
                      purpose: str = "intent#1", prompt: int = 0, completion: int = 0,
                      latency_ms: int = 0, ok: int = 1) -> None:
    await store._exec(
        "INSERT INTO llm_records(ts,task_id,role,purpose,provider,model,prompt_tokens,"
        "completion_tokens,latency_ms,ok) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (ts, tid, role, purpose, "test", "test-model", int(prompt), int(completion),
         int(latency_ms), int(ok)))


async def _insert_tool(store: Store, tid: str, *, tool: str, ok: int = 1, ms: int = 10,
                       decision: str = "allow", error: str = "",
                       created_at: str = "") -> None:
    await store._exec(
        "INSERT INTO tool_runs(task_id,intent_id,tool,ok,ms,decision,error,created_at)"
        " VALUES(?,?,?,?,?,?,?,?)",
        (tid, 0, tool, int(ok), int(ms), decision, error, created_at or _t(5)))


async def _insert_exchange(store: Store, tid: str, *, ts: str = "") -> None:
    await store._exec(
        "INSERT INTO exchanges(task_id,ts,method,host,path,url,status)"
        " VALUES(?,?,?,?,?,?,?)",
        (tid, ts or _t(20), "GET", "target.test", "/", "http://target.test/", 200))


async def _store_proof(store: Store, tid: str, fid: int, created_at: str, *,
                       claim: str = "proof claim") -> None:
    proof = po.build_proof_object(
        claim=claim, proof_level=3, proof_basis="executed-live",
        quotes=["proof quote"], finding_id=int(fid), task_id=tid,
        created_at=created_at, verifier="test:independent")
    await po.store_proof(store, tid, proof, validate=False, record_activity=False)


async def _seed_full_run(store: Store, *, base: datetime | None = None) -> str:
    """60s synthetic run: 4 LLM calls, 6 tool runs, 2 exchanges, #1 proof verified."""
    b = base or datetime(2026, 1, 1, tzinfo=timezone.utc)

    def ts(sec: int) -> str:
        return (b + timedelta(seconds=sec)).isoformat()

    tid = await _new_task(store, created=ts(-1), started=ts(0), finished=ts(60),
                          rounds=2, title="full scorecard run")
    await _insert_finding(store, tid, 1, title="proof verified RCE", created_at=ts(5),
                          updated_at=ts(50), impact_state="impact-proven",
                          proof_level=3, quotes="uid=33")
    await _insert_finding(store, tid, 2, title="retracted RCE", verify_state="not_reproduced",
                          impact_state="suspected", proof_level=0, quotes="",
                          severity="info", created_at=ts(3), updated_at=ts(46))
    await _insert_finding(store, tid, 4, title="raw verified without proof",
                          verify_state="verified", impact_state="vulnerable",
                          proof_level=0, quotes="", severity="critical",
                          created_at=ts(2), updated_at=ts(48))
    await _insert_finding(store, tid, 3, title="merged duplicate", verify_state="verified",
                          impact_state="suspected", proof_level=3, quotes="q",
                          status="merged", created_at=ts(4), updated_at=ts(10))
    await _add_activity(store, tid, "复核发现 #1：verified", ts(40))
    await _add_activity(store, tid, "复核发现 #4：verified", ts(15))
    await _add_activity(store, tid, "复核发现 #2：verified", ts(20))
    await _add_activity(store, tid, "复核发现 #2：not_reproduced", ts(45))
    await _add_activity(store, tid, "角色交接被拒：verifier 缺 verdict", ts(35))
    await _add_activity(store, tid, "[安全围栏] 重复破坏性动作已阻断", ts(38),
                        kind="safety", worker="safety_fence")
    await _add_activity(store, tid, "同根因自动合并", ts(30), body="#1 ← #2")
    await _add_activity(store, tid, "跳过重复侦察", ts(31))
    await _store_proof(store, tid, 1, ts(40))
    await _insert_llm(store, tid, ts=ts(20), role="worker", purpose="intent#1",
                      prompt=100, completion=10, latency_ms=20000)
    await _insert_llm(store, tid, ts=ts(30), role="worker", purpose="intent#1",
                      prompt=200, completion=20, latency_ms=20000)
    await _insert_llm(store, tid, ts=ts(40), role="worker", purpose="intent#2",
                      prompt=300, completion=30, latency_ms=10000)
    await _insert_llm(store, tid, ts=ts(10), role="planner", purpose="plan#1",
                      prompt=60, completion=10, latency_ms=10000)
    await _insert_tool(store, tid, tool="finish_intent", ok=1, created_at=ts(20))
    await _insert_tool(store, tid, tool="finish_intent", ok=1, created_at=ts(30))
    await _insert_tool(store, tid, tool="finish_intent", ok=0, error="need_finding",
                       created_at=ts(32))
    await _insert_tool(store, tid, tool="http_request", ok=1, created_at=ts(10))
    await _insert_tool(store, tid, tool="http_request", ok=0,
                       decision="safety:repeat_blocked", error="blocked",
                       created_at=ts(38))
    await _insert_tool(store, tid, tool="record_fact", ok=1,
                       decision="pre_block:步数预算", created_at=ts(39))
    await _insert_exchange(store, tid, ts=ts(12))
    await _insert_exchange(store, tid, ts=ts(13))
    await store.audit("safety.repeat_blocked", {"task_id": tid})
    await store.audit("safety.approval_required", {"task_id": tid})
    await store.audit("task.stop", {"task_id": tid})
    return tid


# --------------------------------------------------------------------------- #
# 1) time-to-verified uses the review event, not created_at / updated_at
# --------------------------------------------------------------------------- #
async def test_time_to_verified_prefers_review_event_not_created_or_updated(store):
    """Real task-shaped fixture (t_1a2ccbba458): #13 retracted, #14/#18 verified."""
    tid = await _new_task(
        store, created="2026-12-31T15:32:59+00:00",
        started="2026-12-31T15:33:02+00:00",
        finished="2026-12-31T15:57:41+00:00", rounds=5, title="real-shaped run")
    await _insert_finding(
        store, tid, 13, title="RCE then retracted", verify_state="not_reproduced",
        impact_state="suspected", proof_level=0, quotes="", severity="critical",
        created_at="2026-12-31T15:34:13+00:00",
        updated_at="2026-12-31T15:55:51+00:00")
    await _insert_finding(
        store, tid, 14, title="anon password reset", verify_state="verified",
        impact_state="vulnerable", proof_level=3, quotes="closing sql",
        severity="critical", created_at="2026-12-31T15:34:25+00:00",
        updated_at="2026-12-31T15:53:09+00:00")
    await _insert_finding(
        store, tid, 18, title="SQL injection", verify_state="verified",
        impact_state="vulnerable", proof_level=3, quotes="MariaDB error",
        severity="critical", created_at="2026-12-31T15:47:45+00:00",
        updated_at="2026-12-31T15:57:19+00:00")
    await _add_activity(store, tid, "复核发现 #13：verified", "2026-12-31T15:37:59+00:00")
    await _add_activity(store, tid, "复核发现 #14：verified", "2026-12-31T15:39:56+00:00")
    await _add_activity(store, tid, "复核发现 #13：not_reproduced", "2026-12-31T15:43:46+00:00")
    await _add_activity(store, tid, "复核发现 #18：verified", "2026-12-31T15:54:47+00:00")
    await _store_proof(store, tid, 13, "2026-12-31T15:37:59+00:00")
    await _store_proof(store, tid, 14, "2026-12-31T15:39:56+00:00")
    await _store_proof(store, tid, 18, "2026-12-31T15:54:47+00:00")

    task = await store.get_task(tid)
    tel = await task_telemetry(store, task)
    # Buggy legacy values: created_at -> 83s; updated_at -> 1207s; event -> 414s.
    assert tel["first_verified_s"] == 414.0
    assert tel["time_to_verified_s"] == 414.0
    assert tel["verified_at_source"] == "activity"
    assert tel["verified_at_confidence"] == "high"
    assert tel["verified_at_finding_id"] == 14
    assert tel["first_verified_raw_s"] == 414.0
    assert tel["verified_raw"] == 2 and tel["verified_proof"] == 2
    assert [e["finding_id"] for e in tel["verification_events"]] == [14, 18]
    # #13 was verified then retracted -> current state not_reproduced, excluded.
    assert all(e["finding_id"] != 13 for e in tel["verification_events"])

    sc = await task_scorecard(store, task)
    assert sc["time_to_verified_s"] == 414.0
    assert sc["time_to_verified_from_created_s"] == 417.0
    assert sc["verified_at"] == "2026-12-31T15:39:56+00:00"
    assert sc["verified_at_source"] == "activity"
    assert sc["verified_at_confidence"] == "high"
    assert sc["verified_at_finding_id"] == 14
    assert sc["verified_at_basis"] == "proof_backed"
    assert sc["first_verified_raw_s"] == 414.0
    assert sc["time_to_verified_s"] not in (83.0, 1207.0)
    assert sc["verified"] == 2 and sc["verified_raw"] == 2
    assert sc["tokens_per_verified"] == sc["tokens_per_verified_raw"]
    ev = {e["finding_id"]: e for e in sc["verification_events"]}
    assert set(ev) == {14, 18}
    assert ev[14]["verified_at"] == "2026-12-31T15:39:56+00:00"
    assert ev[18]["verified_at"] == "2026-12-31T15:54:47+00:00"
    assert ev[14]["source"] == "activity" and ev[14]["confidence"] == "high"
    assert ev[14]["proof_consistent"] is True and ev[14]["proof_backed"] is True
    assert sc["first_finding_s"] == 71.0  # #13 created 15:34:13 vs start 15:33:02


# --------------------------------------------------------------------------- #
# 2) tokens / calls / cost / concurrency / prompt / finish / merged / safety
# --------------------------------------------------------------------------- #
async def test_scorecard_metrics_tokens_cost_concurrency_finish_merged_safety(store):
    tid = await _seed_full_run(store)

    sc = await task_scorecard(store, tid)
    # ---- tokens / calls -------------------------------------------------
    assert sc["tokens"] == 730 and sc["tokens_source"] == "llm_records"
    assert sc["prompt_tokens"] == 660 and sc["completion_tokens"] == 70
    assert sc["calls"] == sc["llm_calls"] == 4
    assert sc["tool_calls"] == 6 and sc["tool_failed"] == 2 and sc["tool_ok"] == 4
    assert sc["rounds"] == 2 and sc["wall_s"] == 60.0
    assert sc["tokens_per_round"] == 365
    assert sc["tokens_per_call"] == 182.5
    assert sc["tokens_per_wall_second"] == 12.2
    # ---- verified / impact / ratios -------------------------------------
    assert sc["verified"] == sc["verified_proof_backed"] == 1
    assert sc["verified_raw"] == 2
    assert sc["impact_proven"] == 1 and sc["impact_proven_with_proof"] == 1
    assert sc["tokens_per_verified"] == 730
    assert sc["tokens_per_verified_raw"] == 365
    assert sc["tokens_per_impact"] == 730
    assert sc["tokens_per_impact_raw"] == 730
    assert sc["verified_per_million_tokens"] == round(1_000_000 / 730, 2)
    assert sc["verified_per_million_tokens_raw"] == round(2_000_000 / 730, 2)
    # ---- time-to-verified: proof-backed primary, raw comparison ---------
    assert sc["time_to_verified_s"] == 40.0
    assert sc["verified_at"] == _t(40)
    assert sc["verified_at_source"] == "activity"
    assert sc["verified_at_confidence"] == "high"
    assert sc["verified_at_finding_id"] == 1
    assert sc["first_verified_raw_s"] == 15.0  # #4 raw-only verified at 15s
    assert sc["first_finding_s"] == 2.0  # #4 reported at 2s
    assert sc["first_impact_s"] == 40.0
    assert sc["first_impact_source"] == "proof_object"
    assert [e["finding_id"] for e in sc["verification_events"]] == [4, 1]
    assert {e["finding_id"] for e in sc["verification_events"]} == {1, 4}
    assert sc["verification_events"][0]["proof_backed"] is False
    assert sc["verification_events"][1]["proof_backed"] is True
    # ---- finish_intent return rate --------------------------------------
    assert sc["finish_intent_attempts"] == 3
    assert sc["finish_intent_ok"] == 2
    assert sc["finish_intent_tool_rejected"] == 1
    assert sc["finish_intent_role_handoff_rejected"] == 1
    assert sc["finish_intent_returned"] == 2
    assert sc["finish_intent_return_rate"] == round(2 / 3, 4)
    assert sc["finish_intent_tool_error_breakdown"] == {"need_finding": 1}
    # ---- worker concurrency (ts - latency_ms) ---------------------------
    assert sc["worker_llm_calls"] == 3
    assert sc["worker_busy_s"] == 50.0
    assert sc["worker_concurrency_avg"] == round(50 / 60, 3)
    assert sc["worker_concurrency_peak"] == 2
    assert sc["worker_concurrency_window_s"] == 60.0
    assert sc["worker_concurrency_window_source"] == "task_wall"
    assert sc["worker_zero_latency_calls"] == 0
    # all roles: planner [0,10] + worker busy 50s -> 60s / peak 2
    assert sc["llm_busy_s"] == 60.0
    assert sc["llm_concurrency_avg"] == 1.0
    assert sc["llm_concurrency_peak"] == 2
    # ---- worker prompt tokens: avg / median / P95 -----------------------
    assert sc["worker_prompt_tokens_total"] == 600
    assert sc["worker_prompt_tokens_avg"] == 200.0
    assert sc["worker_prompt_tokens_median"] == 200.0
    assert sc["worker_prompt_tokens_p95"] == 300
    assert sc["worker_prompt_tokens_max"] == 300
    assert sc["worker_completion_tokens_avg"] == 20.0
    # ---- role / purpose cost (token basis) ------------------------------
    roles = {g["role"]: g for g in sc["by_role"]}
    assert list(roles) == ["worker", "planner"]  # sorted by tokens desc
    assert roles["worker"]["calls"] == 3 and roles["worker"]["tokens"] == 660
    assert roles["worker"]["token_share"] == round(660 / 730, 4)
    assert roles["worker"]["avg_prompt_tokens"] == 200.0
    assert roles["worker"]["avg_latency_ms"] == round(50000 / 3, 1)
    assert roles["planner"]["calls"] == 1 and roles["planner"]["tokens"] == 70
    assert roles["planner"]["token_share"] == round(70 / 730, 4)
    purposes = {g["purpose"]: g for g in sc["by_purpose"]}
    assert purposes["intent#1"]["calls"] == 2 and purposes["intent#1"]["tokens"] == 330
    assert purposes["intent#2"]["calls"] == 1 and purposes["intent#2"]["tokens"] == 330
    assert purposes["plan#1"]["tokens"] == 70
    assert sc["cost_basis"].startswith("tokens")
    # ---- merged / duplicate ---------------------------------------------
    assert sc["merged_findings"] == 1
    assert sc["findings_total_including_merged"] == 4
    assert sc["findings_canonical"] == 3
    assert sc["merged_rate"] == 0.25
    assert sc["duplicate_merge_events"] == 1
    assert sc["duplicate_skip_events"] == 1
    # ---- safety / guard --------------------------------------------------
    assert sc["safety_events"] == 2
    assert sc["safety_tool_events"] == 1
    assert sc["guard_pre_blocks"] == 1
    assert sc["safety_activity_events"] == 1
    assert sc["safety_audit_events"] == 2
    assert sc["safety_by_decision"] == {
        "safety:repeat_blocked": 1, "pre_block:步数预算": 1}
    assert sc["exchanges_count"] == 2
    assert sc["audit_rows_count"] == 3
    assert sc["warnings"] == []

    # Telemetry uses the same corrected primary/raw convention.
    tel = await task_telemetry(store, (await store.get_task(tid)))
    assert tel["tokens"] == 730 and tel["tokens_source"] == "llm_records"
    assert tel["time_to_verified_s"] == 40.0
    assert tel["first_verified_s"] == 40.0
    assert tel["first_verified_raw_s"] == 15.0
    assert tel["verified_raw"] == 2 and tel["verified_proof"] == 1
    assert tel["tokens_per_verified"] == 730
    assert tel["tokens_per_verified_raw"] == 365
    assert tel["tokens_per_impact"] == 730
    assert tel["safety_events"] == 2
    assert tel["safety_tool_events"] == 1 and tel["guard_pre_blocks"] == 1
    assert tel["wall_s"] == 60.0
    assert tel["prompt_tokens_avg"] == 165  # all roles: (660+60)/4
    assert tel["prompt_tokens_p95"] == 300


# --------------------------------------------------------------------------- #
# 3) fallback rules: never fabricate time from findings.created_at
# --------------------------------------------------------------------------- #
def _fb_task() -> dict:
    return {
        "id": "t_fb", "title": "fallback", "status": "stopped", "rounds": 0,
        "created_at": _t(0), "started_at": _t(0), "finished_at": _t(60),
        "updated_at": _t(60),
    }


def _fb_finding(**over) -> dict:
    base = {
        "id": 1, "title": "f", "verify_state": "verified", "impact_state": "suspected",
        "proof_level": 3, "evidence_quotes": "q", "status": "open",
        "severity": "high", "created_at": _t(5), "updated_at": _t(50),
        "evidence": "", "root_cause": "", "root_cause_key": "",
    }
    base.update(over)
    return base


def test_time_to_verified_fallback_chain_and_confidence_labels():
    # (a) no review event -> bound ProofObject.created_at (medium)
    sc = build_scorecard(
        task=_fb_task(), findings=[_fb_finding()], activity=[],
        llm_records=[], tool_runs=[],
        proofs=[{"finding_id": 1, "created_at": _t(25), "proof_id": "p1",
                 "proof_level": 3}])
    assert sc["time_to_verified_s"] == 25.0
    assert sc["verified_at"] == _t(25)
    assert sc["verified_at_source"] == "proof_object"
    assert sc["verified_at_confidence"] == "medium"
    assert sc["verified_at_basis"] == "proof_backed"
    ev = sc["verification_events"][0]
    assert ev["source"] == "proof_object" and ev["fallback"] is False

    # (b) no event + no proof -> findings.updated_at (low, may overestimate)
    sc = build_scorecard(
        task=_fb_task(), findings=[_fb_finding()], activity=[],
        llm_records=[], tool_runs=[], proofs=[])
    assert sc["time_to_verified_s"] == 50.0  # legacy created_at would be 5s
    assert sc["verified_at_source"] == "finding.updated_at"
    assert sc["verified_at_confidence"] == "low"
    assert sc["verification_events"][0]["fallback"] is True
    assert any("updated_at" in w and "低置信" in w for w in sc["warnings"])

    # (c) no event, no proof, no updated_at -> None (never created_at)
    sc = build_scorecard(
        task=_fb_task(),
        findings=[_fb_finding(created_at=_t(3), updated_at="")], activity=[],
        llm_records=[], tool_runs=[], proofs=[])
    assert sc["time_to_verified_s"] is None
    assert sc["verified_at_source"] == "none"
    assert sc["verified_at_confidence"] == "none"
    assert sc["verified_at_basis"] == "none"
    assert sc["verified_at"] == ""
    assert sc["verified_without_timestamp"] == 1
    assert any("created_at" in w for w in sc["warnings"])

    # (d) stale verified event (later not_reproduced) while finding is verified:
    #     do not use the stale event; fall back to updated_at.
    sc = build_scorecard(
        task=_fb_task(),
        findings=[_fb_finding(proof_level=0, evidence_quotes="", updated_at=_t(20))],
        activity=[
            {"id": 1, "title": "复核发现 #1：verified", "created_at": _t(6)},
            {"id": 2, "title": "复核发现 #1：not_reproduced", "created_at": _t(8)},
        ],
        llm_records=[], tool_runs=[], proofs=[])
    assert sc["time_to_verified_s"] == 20.0
    assert sc["verified_at_source"] == "finding.updated_at"
    assert sc["verified_at_confidence"] == "low"
    assert sc["verified_at_basis"] == "raw_verified_only"  # no proof-backed verified
    assert sc["verified"] == 0 and sc["verified_raw"] == 1
    assert sc["tokens_per_verified"] == 0 and sc["tokens_per_verified_raw"] == 0
    assert any("无 proof-backed" in w for w in sc["warnings"])

    # (e) event and ProofObject disagree (>5s): event wins, confidence downgraded
    sc = build_scorecard(
        task=_fb_task(), findings=[_fb_finding()],
        activity=[{"id": 1, "title": "复核发现 #1：verified", "created_at": _t(40)}],
        llm_records=[], tool_runs=[],
        proofs=[{"finding_id": 1, "created_at": _t(30), "proof_id": "p1",
                 "proof_level": 3}])
    assert sc["time_to_verified_s"] == 40.0
    assert sc["verified_at_source"] == "activity"
    assert sc["verified_at_confidence"] == "medium"
    assert sc["verification_events"][0]["proof_consistent"] is False
    assert any("相差" in w for w in sc["warnings"]) is False  # mismatch lives in event note
    assert "相差" in sc["verification_events"][0]["note"]


# --------------------------------------------------------------------------- #
# 4) quality_metrics primary/raw ratio consistency
# --------------------------------------------------------------------------- #
def test_quality_metrics_prefers_proof_backed_and_keeps_raw_comparison():
    rows = [
        {"id": 1, "title": "proof one", "verify_state": "verified",
         "impact_state": "impact-proven", "severity": "high", "proof_level": 3,
         "evidence_quotes": "q", "status": "open"},
        {"id": 2, "title": "raw only", "verify_state": "verified",
         "impact_state": "impact-proven", "severity": "high", "proof_level": 0,
         "evidence_quotes": "", "status": "open"},
    ]
    res = summarize_quality(findings=rows, credentials=[], corrections=[],
                            proofs=[], tokens=1000, llm_calls=4)
    assert res["verified"] == 2
    assert res["verified_raw"] == 2
    assert res["verified_proof_backed"] == 1
    assert res["proof_verified"] == 1
    assert res["tokens_per_verified"] == 1000
    assert res["tokens_per_verified_raw"] == 500
    assert res["tokens_per_proof_verified"] == 1000
    assert res["tokens_per_verified_basis"] == "proof_backed"
    assert res["impact_proven"] == 2 and res["impact_proven_with_proof"] == 1
    assert res["tokens_per_impact"] == 1000
    assert res["tokens_per_impact_raw"] == 500
    assert res["verified_per_million_tokens"] == 1000.0
    assert res["verified_per_million_tokens_raw"] == 2000.0


# --------------------------------------------------------------------------- #
# 5) Manager.delete archives a self-contained snapshot before deleting
# --------------------------------------------------------------------------- #
async def test_delete_archives_snapshot_and_kpis_recompute_after_delete(tmp_path, store):
    tid = await _seed_full_run(store)
    settings = SimpleNamespace(data_dir=tmp_path / "data",
                               workspace_dir=tmp_path / "workspace")
    manager = Manager(store=store, settings=settings, bus=SimpleNamespace())

    await manager.delete(tid)

    # Task rows are gone (existing delete scope), llm/tool rows remain orphans.
    assert (await store._fetchone(
        "SELECT COUNT(*) n FROM tasks WHERE id=?", (tid,)))["n"] == 0
    assert (await store._fetchone(
        "SELECT COUNT(*) n FROM findings WHERE task_id=?", (tid,)))["n"] == 0
    assert (await store._fetchone(
        "SELECT COUNT(*) n FROM activity WHERE task_id=?", (tid,)))["n"] == 0
    assert (await store._fetchone(
        "SELECT COUNT(*) n FROM llm_records WHERE task_id=?", (tid,)))["n"] == 4

    path = tmp_path / "data" / "bench" / "runs" / f"{tid}.json"
    assert path.exists() and path.stat().st_size > 1000
    snap = json.loads(path.read_text(encoding="utf-8"))
    assert snap["schema"] == "qsight.run_snapshot/1.0"
    assert snap["kind"] == "qsight.bench.run_snapshot"
    assert snap["task_id"] == tid and snap["reason"] == "delete"
    assert snap["task"]["id"] == tid
    assert len(snap["findings"]) == 4
    assert len(snap["activity"]) >= 8
    assert len(snap["llm_records"]["rows"]) == 4
    assert snap["llm_records"]["count"] == 4
    assert len(snap["tool_runs"]["rows"]) == 6
    assert snap["tool_runs"]["count"] == 6
    assert snap["exchanges"]["count"] == 2
    assert len(snap["proofs"]) == 1
    # quality_metrics keeps raw verified=2 (#1 proof-backed + #4 raw-only).
    assert snap["quality"]["verified"] == 2
    assert snap["quality"]["proof_verified"] == 1
    assert snap["telemetry"]["time_to_verified_s"] == 40.0
    assert snap["counts"]["findings"] == 4
    assert snap["counts"]["llm_records"] == 4
    assert snap["counts"]["tool_runs"] == 6
    assert snap["counts"]["exchanges"] == 2
    assert snap["counts"]["activity"] == len(snap["activity"])
    assert snap["scorecard"]["tokens"] == 730
    assert snap["scorecard"]["time_to_verified_s"] == 40.0
    assert snap["scorecard"]["verified_at_source"] == "activity"
    assert snap["scorecard"]["finish_intent_return_rate"] == round(2 / 3, 4)
    assert "definitions" in snap["scorecard"]

    # Offline recompute from the snapshot alone matches the archived scorecard.
    sc2 = scorecard_from_snapshot(snap)
    assert sc2["recomputed_from_snapshot"] is True
    assert sc2["snapshot_archived_at"] == snap["archived_at"]
    for key in (
        "tokens", "calls", "llm_calls", "tool_calls", "wall_s", "rounds",
        "verified", "verified_raw", "impact_proven", "impact_proven_with_proof",
        "tokens_per_verified", "tokens_per_verified_raw",
        "verified_per_million_tokens", "verified_per_million_tokens_raw",
        "time_to_verified_s", "verified_at", "verified_at_source",
        "verified_at_confidence", "verified_at_finding_id", "first_verified_raw_s",
        "finish_intent_attempts", "finish_intent_returned",
        "finish_intent_return_rate", "finish_intent_role_handoff_rejected",
        "worker_llm_calls", "worker_concurrency_avg", "worker_concurrency_peak",
        "worker_prompt_tokens_avg", "worker_prompt_tokens_median",
        "worker_prompt_tokens_p95", "merged_rate", "merged_findings",
        "safety_events", "safety_tool_events", "guard_pre_blocks",
        "safety_activity_events", "safety_audit_events", "exchanges_count",
        "by_role", "by_purpose", "verification_events",
    ):
        assert sc2[key] == snap["scorecard"][key], f"recompute mismatch: {key}"
    assert [e["finding_id"] for e in sc2["verification_events"]] == [4, 1]

    # Delete-time archive audit was recorded (and survives the task deletion).
    row = await store._fetchone(
        "SELECT COUNT(*) n, MAX(detail) d FROM audit WHERE action='task.delete.archive'"
        " AND detail LIKE ?", (f"%{tid}%",))
    assert row["n"] == 1
    assert str(path) in str(row["d"] or "").replace("\\\\", "\\")


async def test_delete_archive_failure_does_not_block_delete(tmp_path, caplog):
    st = Store(tmp_path / "fail.db")
    await st.init()
    try:
        tid = await _new_task(st, created=_t(0), started=_t(0), finished=_t(60),
                              title="archive failure run")
        await _insert_finding(st, tid, 1, title="f", created_at=_t(5), updated_at=_t(50))
        blocker = tmp_path / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        runs_dir = blocker / "runs"
        settings = SimpleNamespace(data_dir=tmp_path / "data",
                                   workspace_dir=tmp_path / "workspace")
        manager = Manager(store=st, settings=settings, bus=SimpleNamespace())
        with caplog.at_level(logging.WARNING, logger="qsight.manager"):
            await manager.delete(tid, runs_dir=runs_dir)
        assert not runs_dir.exists()
        assert "归档失败" in caplog.text
        assert (await st._fetchone(
            "SELECT COUNT(*) n FROM tasks WHERE id=?", (tid,)))["n"] == 0
        row = await st._fetchone(
            "SELECT COUNT(*) n FROM audit WHERE action='task.delete.archive_failed'"
            " AND detail LIKE ?", (f"%{tid}%",))
        assert row["n"] == 1
    finally:
        await st.close()


# --------------------------------------------------------------------------- #
# 6) CLI: DB read-only mode, snapshot mode, quality_board --scorecard
# --------------------------------------------------------------------------- #
async def test_cli_and_quality_board_readonly(tmp_path, capsys):
    db = tmp_path / "cli.db"
    st = Store(db)
    await st.init()
    try:
        tid = await _seed_full_run(st)
    finally:
        await st.close()

    rc = scorecard_main(["--db", str(db), "--task", tid, "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "qsight.run_scorecard.report/1.0"
    run = payload["runs"][0]
    assert run["task_id"] == tid
    assert run["tokens"] == 730
    assert run["time_to_verified_s"] == 40.0
    assert run["verified_at_source"] == "activity"
    assert run["worker_concurrency_peak"] == 2
    assert run["finish_intent_return_rate"] == round(2 / 3, 4)

    rc_md = scorecard_main(["--db", str(db), "--task", tid, "--format", "md"])
    assert rc_md == 0
    md = capsys.readouterr().out
    assert "QSight Run Scorecard" in md
    assert "time-to-verified" in md and "414" not in md
    assert "worker 并发" in md

    rc_b = quality_board_main(["--db", str(db), "--task", tid, "--scorecard"])
    assert rc_b == 0
    board = capsys.readouterr().out
    assert "QSight Quality Board" in board
    assert "Time-to-verified" in board
    assert "Worker conc avg/peak" in board
    assert "QSight Run Scorecard" in board
    assert "| 40.0s (activity/high) |" in board

    # missing task: clean non-zero exit
    assert scorecard_main(["--db", str(db), "--task", "t_missing"]) == 1
    capsys.readouterr()


async def test_cli_snapshot_mode_after_delete(tmp_path, capsys):
    st = Store(tmp_path / "snap.db")
    await st.init()
    try:
        tid = await _seed_full_run(st)
        runs_dir = tmp_path / "data" / "bench" / "runs"
        res = await archive_task_snapshot(st, tid, runs_dir=runs_dir, reason="delete")
        assert res["ok"] is True and res["bytes"] > 0
        # archive must not delete anything by itself
        assert (await st._fetchone(
            "SELECT COUNT(*) n FROM tasks WHERE id=?", (tid,)))["n"] == 1
    finally:
        await st.close()
    assert scorecard_main(["--snapshot", res["path"], "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    run = payload["runs"][0]
    assert run["recomputed_from_snapshot"] is True
    assert run["time_to_verified_s"] == 40.0
    assert run["tokens"] == 730
    assert run["finish_intent_attempts"] == 3
    assert run["worker_concurrency_peak"] == 2
