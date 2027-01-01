"""Long-horizon shadow mode: idempotent sync, observe-only while running, explicit projection."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from qsight.core import longhorizon_shadow as shh
from qsight.core import longhorizon_state as lh
from qsight.db.store import Store

NOW = 1_800_000_000.0  # 2027-01-15T08:00:00Z


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "shadow.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store, *, title="long-horizon task", goal="complete the long campaign",
                scope=("a.test",), success_criteria="", status=None):
    task = await store.create_task(title=title, goal=goal, scope=list(scope),
                                   success_criteria=success_criteria)
    if status:
        await store.set_task_status(task["id"], status)
    return task["id"]


@pytest.mark.asyncio
async def test_sync_state_is_idempotent_single_flight_and_reads_budget_and_acceptance(store):
    tid = await _task(store, goal="validate both hosts end to end",
                      success_criteria="验收：两个主机均有 proof-backed 结论")
    settings = SimpleNamespace(max_steps=5, task_timeout_s=60.0)

    # Concurrent syncs -> exactly one canonical state (revision 1, one history entry).
    states = await asyncio.gather(*(
        shh.sync_state(store, task_id=tid, settings=settings, now=NOW) for _ in range(5)))
    assert {s.task_id for s in states} == {tid}
    assert {s.revision for s in states} == {1}
    state = states[0]
    assert state.status == "running" and state.goal == "validate both hosts end to end"
    assert state.acceptance == ["验收：两个主机均有 proof-backed 结论"]
    assert state.plan == []
    assert state.budget["mode"] == "limited"
    assert state.budget["max_steps"] == 5
    assert state.budget["task_timeout_s"] == 60.0
    assert state.deadline_at == NOW + 60.0
    assert state.created_at == NOW
    assert state.meta["shadow"] is True and state.meta["shadow_kind"] == shh.SHADOW_KIND
    assert state.meta["synced_from_status"] == "queued"
    assert len(state.history) == 1
    assert state.history[0].get("action") == "created"

    stored = await lh.TaskStateStore(store).get(tid)
    assert stored is not None and stored.revision == 1
    assert await store.get_setting(lh.state_key(tid), None) is not None

    # A later sync with a plan returns the existing state unchanged (never overwrites).
    again = await shh.sync_state(store, task_id=tid, settings=settings, now=NOW + 5,
                                 plan=[{"id": "s1", "title": "must not be installed"}])
    assert again.revision == 1 and again.plan == [] and again.created_at == NOW
    assert await store.get_task(tid) and (await store.get_task(tid))["status"] == "queued"
    assert (await store.get_task(tid))["goal"] == "validate both hosts end to end"

    # Explicit plan + acceptance are used only on creation.
    tid_plan = await _task(store, title="planned task", goal="plan goal", status="running")
    planned = await shh.sync_state(
        store, task_id=tid_plan, now=NOW,
        acceptance=["manual acceptance"],
        plan=[{"id": "s1", "title": "Recon the target"},
              {"id": "s2", "title": "Verify the finding"}])
    assert [s["id"] for s in planned.plan] == ["s1", "s2"]
    assert all(s["status"] == "pending" for s in planned.plan)
    assert planned.acceptance == ["manual acceptance"]
    assert planned.meta["synced_from_status"] == "running"

    # explicit unlimited mode: every numeric limit and the deadline are None.
    tid_unlimited = await _task(store, title="unlimited task", goal="run until done")
    unlimited = await shh.sync_state(store, task_id=tid_unlimited, unlimited=True, now=NOW)
    assert unlimited.budget["mode"] == "unlimited"
    assert unlimited.deadline_at is None
    assert all(unlimited.budget[name] is None for name in lh.BUDGET_FIELDS)

    # sync accepts a full task mapping too.
    row = await store.get_task(tid_unlimited)
    same = await shh.sync_state(store, row, now=NOW + 10)
    assert same.revision == 1 and same.task_id == tid_unlimited

    # missing task -> explicit error, nothing created.
    with pytest.raises(shh.ShadowTaskNotFound):
        await shh.sync_state(store, task_id="does_not_exist", now=NOW)
    assert await store.get_setting(lh.state_key("does_not_exist"), None) is None


@pytest.mark.asyncio
async def test_shadow_report_never_drives_or_projects_a_live_task(store):
    tid = await _task(store, goal="live long task")
    await store.set_task_status(tid, "running")
    canonical = lh.TaskStateStore(store)

    # sync=False is a pure read: no canonical state is created, task untouched.
    read_only = await shh.shadow_report(store, tid, now=NOW, sync=False)
    assert read_only["ok"] is True and read_only["canonical"] is None
    assert read_only["mode"] == "read_only"
    assert "canonical_state_missing" in read_only["divergences"]
    assert read_only["drive"]["action"] == "not_requested"
    assert read_only["writes"] == {
        "canonical_state_created": False, "canonical_state_advanced": False,
        "qsight_task_terminal_written": False, "canonical_state_written_at_all": False}
    assert await canonical.get(tid) is None
    assert (await store.get_task(tid))["status"] == "running"

    called = {"planner": 0, "verifier": 0}

    def planner(_state):
        called["planner"] += 1
        raise AssertionError("planner must not be called for a running task")

    def verifier(_state, _step):
        called["verifier"] += 1
        raise AssertionError("verifier must not be called for a running task")

    # sync=True creates canonical state, but advance=True is ignored while running.
    report = await shh.shadow_report(store, tid, now=NOW, advance=True,
                                     planner=planner, verifier=verifier)
    assert report["ok"] is True and report["shadow_only"] is True
    assert report["mode"] == "observe_only"
    assert report["drive"]["requested"] is True
    assert report["drive"]["performed"] is False
    assert report["drive"]["action"] == "observe_only"
    assert report["drive"]["reason"] == "task_active_observe_only"
    assert report["writes"]["canonical_state_created"] is True
    assert report["writes"]["canonical_state_advanced"] is False
    assert report["writes"]["qsight_task_terminal_written"] is False
    assert report["writes_to_qsight_task"] is False
    assert report["projection"]["requested"] is False
    assert report["projection"]["applied"] is False
    assert called == {"planner": 0, "verifier": 0}
    got = await canonical.get(tid)
    assert got is not None and got.revision == 1 and got.plan == []
    assert got.active_dispatch is None
    task_row = await store.get_task(tid)
    assert task_row["status"] == "running"
    assert task_row["terminal_reason"] is None
    assert task_row["finished_at"] is None

    # paused counts as not finished -> observe only.
    await store.set_task_status(tid, "paused")
    paused = await shh.shadow_report(store, tid, now=NOW + 1, sync=False, advance=True,
                                     planner=planner, verifier=verifier)
    assert paused["drive"]["action"] == "observe_only"
    assert paused["writes"]["canonical_state_advanced"] is False
    assert "canonical_active_but_qsight_paused" in paused["divergences"]
    assert "terminal_class_mismatch: canonical=active qsight=paused" in paused["divergences"]
    assert called == {"planner": 0, "verifier": 0}
    assert (await canonical.get(tid)).revision == 1
    assert (await store.get_task(tid))["status"] == "paused"

    # Even a terminal shadow state cannot be projected onto a live task.
    await canonical.request_stop(tid, "manual_stop", now=NOW + 2)
    stopped_shadow = await canonical.get(tid)
    assert stopped_shadow is not None and stopped_shadow.is_terminal
    blocked = await shh.shadow_report(store, tid, now=NOW + 3, sync=False,
                                      advance=True, project_terminal=True)
    assert blocked["drive"]["action"] == "observe_only"
    assert blocked["projection"]["requested"] is True
    assert blocked["projection"]["applied"] is False
    assert blocked["projection"]["skipped_reason"] == "task_not_finished_observe_only"
    assert blocked["writes_to_qsight_task"] is False
    assert "canonical_terminal_but_qsight_not_finished" in blocked["divergences"]
    assert (await store.get_task(tid))["status"] == "paused"
    assert (await canonical.get(tid)).status == "stopped"


@pytest.mark.asyncio
async def test_finished_task_advances_in_shadow_and_projects_only_when_explicit(store):
    tid = await _task(store, title="finished task", goal="post-mortem shadow")
    await store.set_task_status(tid, "stopped")
    plan = [{"id": "s1", "title": "Recon the target"},
            {"id": "s2", "title": "Verify the finding"}]
    budget = {"max_steps": 2, "max_step_attempts": 2, "max_consecutive_replans": 2,
              "max_consecutive_anomalies": 2, "task_timeout_s": 3600.0}
    state = await shh.sync_state(store, task_id=tid, plan=plan, budget=budget, now=NOW)
    assert len(state.plan) == 2 and state.budget["max_steps"] == 2

    # Canonical is running while QSight is stopped -> mismatch is reported, not fixed.
    before = await shh.shadow_report(store, tid, now=NOW + 1, sync=False)
    assert before["canonical"]["status"] == "running"
    assert before["comparison"]["terminal"]["agree"] is False
    assert before["comparison"]["terminal"]["canonical"]["class"] == "active"
    assert before["comparison"]["terminal"]["qsight"]["class"] == "stopped"
    assert "terminal_class_mismatch: canonical=active qsight=stopped" in before["divergences"]
    assert before["projection"]["requested"] is False
    assert before["writes_to_qsight_task"] is False
    assert (await store.get_task(tid))["status"] == "stopped"

    # Explicit projection is still refused while canonical is not terminal.
    early = await shh.shadow_report(store, tid, now=NOW + 2, sync=False,
                                    project_terminal=True)
    assert early["projection"]["requested"] is True
    assert early["projection"]["applied"] is False
    assert early["projection"]["skipped_reason"] == "canonical_not_terminal"
    assert (await store.get_task(tid))["status"] == "stopped"

    verifier = lambda _state, _step: {"verdict": "pass", "feedback": "reproduced read-only"}
    actions: list[str] = []
    for index in range(4):
        report = await shh.shadow_report(
            store, tid, now=NOW + 3 + index, sync=False, advance=True, verifier=verifier)
        assert report["ok"] is True and report["mode"] == "driven"
        assert report["drive"]["performed"] is True
        actions.append(report["drive"]["action"])
        # Advancing the shadow must never touch the QSight task.
        assert report["writes_to_qsight_task"] is False
        assert (await store.get_task(tid))["status"] == "stopped"
    assert actions == ["dispatched", "passed", "dispatched", "completed"]
    completed = await shh.shadow_report(store, tid, now=NOW + 10, sync=False)
    assert completed["canonical"]["status"] == "completed"
    assert completed["canonical"]["terminal"] is True
    assert completed["canonical"]["terminal_reason"] == "all_steps_success"
    assert completed["canonical"]["progress"] == 1.0
    assert completed["canonical"]["report_pending"] is True
    assert completed["comparison"]["terminal"]["agree"] is False  # QSight still stopped
    assert completed["comparison"]["terminal"]["mapped_terminal_update"]["status"] == "done"
    assert completed["comparison"]["terminal"]["mapped_terminal_update"]["reason"] == "completed"

    # No implicit write happened up to here.
    assert (await store.get_task(tid))["status"] == "stopped"
    assert (await store.get_task(tid))["terminal_reason"] is None

    # Explicit, separate parameter -> project canonical terminal state.
    projected = await shh.shadow_report(store, tid, now=NOW + 11, sync=False,
                                        project_terminal=True)
    assert projected["projection"]["requested"] is True
    assert projected["projection"]["applied"] is True
    update = projected["projection"]["update"]
    assert update["status"] == "done" and update["reason"] == "completed"
    assert update["detail"] == "all_steps_success" and update["report_pending"] is True
    assert projected["qsight_after"] == {"status": "done", "terminal_reason": "completed"}
    assert projected["writes_to_qsight_task"] is True
    assert projected["writes"]["qsight_task_terminal_written"] is True
    row = await store.get_task(tid)
    assert row["status"] == "done" and row["terminal_reason"] == "completed"
    assert row["finished_at"]

    # After the explicit projection the comparison agrees.
    after = await shh.shadow_report(store, tid, now=NOW + 12, sync=False)
    assert after["comparison"]["terminal"]["agree"] is True
    assert after["divergences"] == []
    assert after["projection"]["requested"] is False
    assert after["writes_to_qsight_task"] is False
    # idempotent: projecting again is a no-op status-wise.
    again = await shh.shadow_report(store, tid, now=NOW + 13, sync=False,
                                    project_terminal=True)
    assert again["projection"]["applied"] is True
    assert (await store.get_task(tid))["status"] == "done"


@pytest.mark.asyncio
async def test_budget_proxy_corrupt_state_missing_task_and_snapshot(store):
    missing = await shh.shadow_report(store, "no_such_task", now=NOW)
    assert missing["ok"] is False and missing["error"] == "task_not_found"
    assert missing["canonical"] is None
    assert await shh.shadow_snapshot(store, "no_such_task", now=NOW) is None

    tid = await _task(store, title="budget task", goal="budget compare")
    await store.set_task_status(tid, "running")
    await store._exec(
        "UPDATE tasks SET deadline_at=?, token_budget=?, token_used=?, rounds=? WHERE id=?",
        ("2027-01-15T00:00:00+00:00", 1000, 400, 2, tid))
    # QSight intents are the proxy shown next to canonical plan steps.
    await store.add_node(tid, "intent", "intent one", state="open")
    await store.add_node(tid, "intent", "intent two", state="running")

    state = await shh.sync_state(
        store, task_id=tid, now=NOW,
        plan=[{"id": "s1", "title": "step one"}, {"id": "s2", "title": "step two"}],
        budget={"max_steps": 2, "max_step_attempts": 1, "task_timeout_s": 30.0})
    assert state.deadline_at == NOW + 30.0

    report = await shh.shadow_report(store, tid, now=NOW + 60, sync=False)
    assert report["ok"] is True
    assert report["canonical"]["status"] == "running"
    comparison = report["comparison"]
    assert comparison["plan"]["canonical"]["total_steps"] == 2
    assert comparison["plan"]["canonical"]["progress"] == 0.0
    assert comparison["plan"]["qsight"]["intents_total"] == 2
    assert comparison["plan"]["qsight"]["intents_by_state"] == {"open": 1, "running": 1}
    assert comparison["plan"]["qsight"]["rounds"] == 2
    assert comparison["plan"]["comparable"] is False
    assert comparison["steps"]["canonical"]["total"] == 2
    assert comparison["steps"]["canonical"]["pending"] == 2
    assert comparison["steps"]["qsight"]["intents_by_state"] == {"open": 1, "running": 1}
    assert comparison["steps"]["comparable"] is False
    budget_cmp = comparison["budget"]
    assert budget_cmp["canonical"]["mode"] == "limited"
    assert budget_cmp["canonical"]["budget"]["max_steps"] == 2
    assert budget_cmp["canonical"]["budget"]["max_step_attempts"] == 1
    assert budget_cmp["canonical"]["deadline_at"] == NOW + 30.0
    assert budget_cmp["canonical"]["deadline_remaining_s"] == -30.0
    assert budget_cmp["qsight"]["token_budget"] == 1000
    assert budget_cmp["qsight"]["token_used"] == 400
    assert budget_cmp["qsight"]["deadline_at"] == "2027-01-15T00:00:00+00:00"
    assert budget_cmp["deadline_present_match"] is True
    assert budget_cmp["budget_divergences"] == ["canonical_deadline_passed_but_task_active"]
    assert "canonical_deadline_passed_but_task_active" in report["divergences"]
    assert comparison["terminal"]["divergences"] == []
    assert report["task"]["token_budget"] == 1000 and report["task"]["token_used"] == 400
    assert report["task"]["deadline_at"] == "2027-01-15T00:00:00+00:00"

    snapshot = await shh.shadow_snapshot(store, tid, sync=False, now=NOW + 61)
    assert snapshot is not None
    assert snapshot["mode"] == "shadow"
    assert snapshot["canonical_status"] == "running"
    assert snapshot["qsight_status"] == "running"
    assert snapshot["plan_version"] == 1
    assert snapshot["revision"] == 1
    assert "canonical_deadline_passed_but_task_active" in snapshot["divergences"]

    # Corrupt canonical state is reported, never overwritten.
    tid_bad = await _task(store, title="corrupt task", goal="corrupt canonical")
    await store.set_setting(lh.state_key(tid_bad), {"task_id": "another_task", "status": "running"})
    broken = await shh.shadow_report(store, tid_bad, now=NOW, sync=True, advance=True)
    assert broken["ok"] is False and broken["error"] == "canonical_state_corrupt"
    assert broken["canonical"] is None
    assert broken["errors"] and "corrupt" in broken["errors"][0]
    assert broken["drive"]["action"] == "canonical_state_corrupt"
    assert broken["projection"]["requested"] is False
    raw = await store.get_setting(lh.state_key(tid_bad), None)
    assert raw == {"task_id": "another_task", "status": "running"}
    with pytest.raises(lh.TaskStateError):
        await shh.sync_state(store, task_id=tid_bad, now=NOW)
    raw = await store.get_setting(lh.state_key(tid_bad), None)
    assert raw == {"task_id": "another_task", "status": "running"}
    assert await shh.shadow_snapshot(store, tid_bad, now=NOW) is None

    # Invalid plan on first sync -> explicit sync failure, no state created.
    tid_bad_plan = await _task(store, title="bad plan task", goal="invalid plan")
    bad_plan = await shh.shadow_report(
        store, tid_bad_plan, now=NOW, sync=True,
        plan=[{"id": "s1", "title": "duplicate title"},
              {"id": "s2", "title": "duplicate title"}])
    assert bad_plan["ok"] is False and bad_plan["error"] == "canonical_sync_failed"
    assert bad_plan["canonical"] is None
    assert "canonical_sync_failed" in bad_plan["divergences"]
    assert await store.get_setting(lh.state_key(tid_bad_plan), None) is None
    assert (await store.get_task(tid_bad_plan))["status"] == "queued"


def test_cli_sync_report_and_missing_db(tmp_path, capsys):
    db_path = tmp_path / "shadow-cli.db"

    async def seed():
        st = Store(db_path)
        await st.init()
        try:
            task = await st.create_task(title="CLI shadow task", goal="cli shadow goal",
                                        scope=["cli.test"])
            return task["id"]
        finally:
            await st.close()

    tid = asyncio.run(seed())

    rc = shh.main(["--db", str(db_path), "sync", "--task-id", tid])
    synced = json.loads(capsys.readouterr().out)
    assert rc == 0 and synced["ok"] is True
    assert synced["state"]["status"] == "running"
    assert synced["state"]["budget"]["mode"] == "limited"

    rc = shh.main(["--db", str(db_path), "report", "--task-id", tid, "--no-sync"])
    report = json.loads(capsys.readouterr().out)
    assert rc == 0 and report["ok"] is True
    assert report["mode"] == "read_only"
    assert report["canonical"]["status"] == "running"
    assert report["comparison"]["terminal"]["agree"] is True  # canonical active vs queued

    # --advance on a queued task is observe-only; the task stays queued.
    rc = shh.main(["--db", str(db_path), "report", "--task-id", tid, "--no-sync", "--advance"])
    observed = json.loads(capsys.readouterr().out)
    assert rc == 0 and observed["drive"]["action"] == "observe_only"
    assert observed["writes"]["canonical_state_advanced"] is False
    rc = shh.main(["--db", str(db_path), "report", "--task-id", tid, "--no-sync"])
    after = json.loads(capsys.readouterr().out)
    assert rc == 0 and after["task"]["status"] == "queued"
    assert after["canonical"]["status"] == "running"

    rc = shh.main(["--db", str(tmp_path / "absent.db"), "report", "--task-id", tid])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_not_found"

    rc = shh.main(["--db", str(db_path), "report", "--task-id", "missing_task"])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["error"] == "task_not_found"
