"""P0 收口/报告门禁回归（t1 #15 / t2 low-only / goals 全 proven 不补派拆目标）。

覆盖：
1. 负向 finding（not_reproduced 等）不要求正向报告，不永久阻塞 assessment 报告门禁；
   正向高/中危 finding 缺报告仍然阻塞（不放松原门禁）。
2. low-only assessment：在 goals_done 判定前由系统确定性登记任务级 knowledge report
   （显式“未发现高/中危” + 覆盖/缺口），过完成门禁，不写任务终态、不改 finding。
3. 存在 blocked 高/中危 candidate 时，运行中报告 helper 拒绝生成，不能提前收口。
4. 目标全 proven 时 plan 不再补派“本任务缺少可判定的目标/拆目标”；真正缺 goal
   节点时仍保留补派。
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.core import engagement
from qsight.db.store import Store
from qsight.reports.final_report import (
    RUNTIME_REPORT_TAG,
    ensure_runtime_assessment_report,
)


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "closure.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def _settings(**kw):
    base = {
        "evidence_snapshot_enabled": True,
        "evidence_snapshot_required": False,
        "require_proof_cert": False,
        "strict_goal_evidence": False,
    }
    base.update(kw)
    return SimpleNamespace(**base)


async def _assessment_task(store, *, title="漏洞评估任务", goal="全面漏洞评估"):
    t = await store.create_task(title=title, goal=goal,
                                scope=["http://target.test"], mode="assessment")
    return t["id"]


async def _finding(store, tid, fid, *, severity="high", verify_state="candidate",
                   status="open", proof_level=0, quotes="", report="",
                   impact_state="suspected", title="finding"):
    await store._exec(
        "INSERT INTO findings(task_id,id,title,severity,status,evidence,impact_state,"
        "created_at,updated_at,verify_state,proof_level,evidence_quotes,traffic_refs,report)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, int(fid), title, severity, status, "evidence text", impact_state,
         "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00",
         verify_state, int(proof_level), quotes, "[]", report),
    )


async def _proven_goal(store, tid, summary="交付完整评估报告"):
    return await store.add_node(tid, "goal", summary, state="proven", detail="report")


async def _intent_summaries(store, tid):
    rows = await store._fetchall(
        "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'", (tid,))
    return [str(r["summary"] or "") for r in rows or []]


@pytest.mark.asyncio
async def test_report_gate_ignores_negative_findings_but_keeps_positive_requirement(store):
    tid = await _assessment_task(store)
    store.settings = _settings()
    # 负向 medium 无报告：不再阻塞（t1 #15 同型）。
    await _finding(store, tid, 15, severity="medium", verify_state="not_reproduced",
                   proof_level=1, title="CSRF not reproduced")
    ok, why = await engagement.assessment_report_gate(store, tid)
    assert ok is True, why
    status = await engagement.assessment_success_status(store, tid)
    assert status["missing_report_ids"] == []
    assert 15 in status["negative_ids"]
    # 正向 high 缺报告：仍然阻塞（不放松原门禁）。
    await _finding(store, tid, 16, severity="high", verify_state="verified",
                   proof_level=3, quotes="uid=0(root)", title="real high")
    ok2, why2 = await engagement.assessment_report_gate(store, tid)
    assert ok2 is False and "#16" in why2
    # 补上正向报告后放行；负向 #15 仍不需要报告。
    await store._exec("UPDATE findings SET report=? WHERE task_id=? AND id=16",
                      ("report body", tid))
    ok3, why3 = await engagement.assessment_report_gate(store, tid)
    assert ok3 is True, why3


@pytest.mark.asyncio
async def test_low_only_runtime_report_breaks_completion_cycle(store):
    tid = await _assessment_task(store)
    store.settings = _settings()
    await _proven_goal(store, tid)
    # low-only：没有高/中危（只有 low/info）；低危未验证也只是缺口，不影响 low-only 判定。
    await _finding(store, tid, 22, severity="low", verify_state="not_reproduced",
                   proof_level=2, title="low not reproduced")
    await _finding(store, tid, 25, severity="info", verify_state="verified",
                   proof_level=3, quotes="info quote", impact_state="impact-proven",
                   report="info report", title="info confirmed")
    # 循环依赖原状：任务级报告还没生成 → 完成门禁不通过。
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "任务级报告" in why
    # goals_done 之前由运行路径确定性登记：不写终态、不改 finding。
    res = await ensure_runtime_assessment_report(store, tid)
    assert res.get("generated") is True, res
    assert res.get("runtime") is True
    kid = int(res.get("knowledge_id") or 0)
    assert kid > 0
    # 报告带 low-only 声明 + 覆盖/缺口，且带独立 runtime tag（不会冒充终稿）。
    body = await engagement.task_report_text(store, tid)
    assert engagement.has_no_high_statement(body)
    assert engagement.has_coverage_gap_statement(body)
    assert "未发现高/中危" in body
    row = await store._fetchone(
        "SELECT tags FROM knowledge WHERE task_id=? AND id=?", (tid, kid))
    assert RUNTIME_REPORT_TAG in str(row["tags"] or "")
    # 门禁现在通过；任务终态未被 helper 写入；finding 状态未改。
    ok2, why2 = await engagement.assessment_completion_gate(store, tid)
    assert ok2 is True, why2
    task = await store.get_task(tid)
    assert str(task.get("status") or "") not in ("done", "stopped", "failed")
    f25 = await store._fetchone(
        "SELECT verify_state, proof_level, impact_state FROM findings WHERE task_id=? AND id=25",
        (tid,))
    assert str(f25["verify_state"]) == "verified"
    assert int(f25["proof_level"] or 0) == 3
    # 幂等：不会每轮重复写 knowledge。
    res2 = await ensure_runtime_assessment_report(store, tid)
    assert res2.get("generated") is False
    assert res2.get("reason") == "already_generated"
    n = await store._fetchone(
        "SELECT COUNT(*) c FROM knowledge WHERE task_id=? AND kind='report'", (tid,))
    assert int(n["c"] or 0) == 1


@pytest.mark.asyncio
async def test_runtime_report_does_not_close_when_hot_candidate_is_blocked(store):
    tid = await _assessment_task(store)
    store.settings = _settings()
    await _proven_goal(store, tid, "交付完整评估报告")
    # blocked 高/中危 candidate：无 verified+proof、无报告；不能被 low-only helper 提前收口。
    await _finding(store, tid, 30, severity="high", verify_state="candidate",
                   proof_level=0, title="blocked high candidate")
    res = await ensure_runtime_assessment_report(store, tid)
    assert res.get("generated") is False
    assert res.get("reason") == "hot_candidates_pending"
    assert 30 in (res.get("hot_candidate_ids") or [])
    n = await store._fetchone(
        "SELECT COUNT(*) c FROM knowledge WHERE task_id=? AND kind='report'", (tid,))
    assert int(n["c"] or 0) == 0
    ok, why = await engagement.assessment_completion_gate(store, tid)
    assert ok is False and "#30" in why


@pytest.mark.asyncio
async def test_check_completion_generates_low_only_report_before_goals_done(store, monkeypatch):
    """check_completion 是 plan 的预收口路径：必须在 completion gate 前登记报告。"""
    from qsight.core.tools import ToolContext

    tid = await _assessment_task(store)
    store.settings = _settings()
    await _proven_goal(store, tid, "交付完整评估报告")
    await _finding(store, tid, 41, severity="low", verify_state="candidate",
                   proof_level=0, title="low candidate")
    ctx = ToolContext(store=store, task_id=tid, settings=store.settings)

    async def _noop_prove(*_a, **_kw):
        return []

    async def _depth_ok(*_a, **_kw):
        return True, "test"

    monkeypatch.setattr(engagement, "prove_by_evidence", _noop_prove)
    monkeypatch.setattr(engagement, "depth_ok", _depth_ok)
    # 门禁前无任务级报告；check_completion 应先登记 runtime report，再通过 assessment gate。
    ok = await engagement.check_completion(ctx, allow_stop=False)
    assert ok is True
    n = await store._fetchone(
        "SELECT COUNT(*) c FROM knowledge WHERE task_id=? AND kind='report'", (tid,))
    assert int(n["c"] or 0) == 1
    body = await engagement.task_report_text(store, tid)
    assert engagement.has_no_high_statement(body)


# --------------------------------------------------------------------------- #
# goals 全 proven vs 真缺目标：plan 不再补派“拆目标”
# --------------------------------------------------------------------------- #
async def _plan_node(store, tid, *, goal="对授权范围做完整漏洞评估"):
    from qsight.config import Settings
    from qsight.core.tools import ToolContext
    from qsight.graphs.task import build_task_graph
    import qsight.graphs.task as task_mod

    class _Resp:
        content = '{"done": false, "note": "no new direction", "intents": []}'
        usage_metadata = None
        response_metadata = {}

    async def _fake_call_model(*_a, **_kw):
        return _Resp()

    class _SettingsProxy:
        """真实 Settings + 测试覆盖（部分测试字段不在 pydantic schema 中）。"""

        def __init__(self, base):
            self._base = base
            self.supervise_every_rounds = 0
            self.reviewer_interval_s = 0
            self.max_rounds = 0
            self.todo_max = 0
            self.coverage_autopilot = False

        def __getattr__(self, name):
            return getattr(self._base, name)

    settings = _SettingsProxy(Settings(_env_file=None))
    ctx = ToolContext(store=store, task_id=tid, settings=settings)
    graph = build_task_graph(
        store=store, settings=settings, model=None, ctx=ctx,
        worker_subgraph=None, task_id=tid, goal=goal, scope="http://target.test/")
    return graph.nodes["plan"].bound.afunc, task_mod, _fake_call_model


@pytest.mark.asyncio
async def test_plan_all_goals_proven_does_not_dispatch_missing_goal_intent(store, monkeypatch):
    tid = await _assessment_task(store, goal="对授权范围做完整漏洞评估")
    store.settings = _settings()
    await _proven_goal(store, tid, "确认目标可达性")
    await _proven_goal(store, tid, "交付完整评估报告")
    plan_node, task_mod, fake_call = await _plan_node(store, tid)
    monkeypatch.setattr(task_mod, "call_model", fake_call)
    # 让 plan 不因证据收口提前返回，专门验证 4026-4044 的补派分支。
    async def _not_done(*_a, **_kw):
        return False

    monkeypatch.setattr(engagement, "check_completion", _not_done)
    out = await plan_node({
        "round": 2, "goals_done": False, "done": False,
        "task_id": tid, "goal": "对授权范围做完整漏洞评估",
    })
    summaries = await _intent_summaries(store, tid)
    assert not any("本任务缺少可判定的目标" in s or "拆目标" in s for s in summaries), summaries
    acts = await store._fetchall(
        "SELECT title FROM activity WHERE task_id=? AND title=?",
        (tid, "目标已全部证明，不补派拆目标"))
    assert acts, "应记录一次“目标已全部证明，不补派拆目标”诊断"
    # 其他确定性派单块不在本任务范围（由调度修复另行处理）；这里只验证
    # 不再补派“缺目标/拆目标”意图，且调用能正常返回。
    assert out is not None


@pytest.mark.asyncio
async def test_plan_with_no_goal_nodes_still_dispatches_goal_decomposition(store, monkeypatch):
    tid = await _assessment_task(store, goal="对授权范围做完整漏洞评估")
    store.settings = _settings()
    plan_node, task_mod, fake_call = await _plan_node(store, tid)
    monkeypatch.setattr(task_mod, "call_model", fake_call)
    async def _not_done(*_a, **_kw):
        return False

    monkeypatch.setattr(engagement, "check_completion", _not_done)
    await plan_node({
        "round": 2, "goals_done": False, "done": False,
        "task_id": tid, "goal": "对授权范围做完整漏洞评估",
    })
    summaries = await _intent_summaries(store, tid)
    assert any("本任务缺少可判定的目标" in s for s in summaries), summaries
    acts = await store._fetchall(
        "SELECT title FROM activity WHERE task_id=? AND title=?",
        (tid, "补派：先立目标"))
    assert acts
