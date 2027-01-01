"""P1 预算停滞/快照/默认收口回归（task-35）。

覆盖：
* fact 只计 gain_score，不清零 stagnation_rounds；finding/verified/impact 才清零；
* 连续 8 轮只有 fact 时 evaluate 能给出 stop（reason=stagnation）；
* adaptive_stop_action 默认 stop，可把停滞变成 budget_exhausted 终态；
* runner 每个 plan 轮持久化 adaptive 快照，并刷新 tasks.updated_at。
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.config import Settings
from qsight.core.adaptive_budget import (
    CONTINUE,
    STOP,
    AdaptiveBudget,
    adaptive_terminal_stop,
)
from qsight.engine.runner import TaskRunner


def _new_budget() -> AdaptiveBudget:
    return AdaptiveBudget(
        task_id="t_budget", token_budget=0, time_budget_s=0, enabled=True,
        now=lambda: 1_000.0)


def test_fact_counts_score_but_does_not_reset_stagnation() -> None:
    ab = _new_budget()
    for i in (1, 2, 3):
        ab.record_round(i)
        ab.record_gain("fact", count=1, dedupe_key=f"fact:{i}")
    assert ab.stagnation_rounds == 3
    assert ab.gain_score == 3.0
    assert ab.state["gain_by_kind"]["fact"] == 3
    assert ab.state["round_has_gain"] is False
    assert ab.state["last_progress_round"] == 0


def test_finding_verified_impact_reset_stagnation() -> None:
    for kind in ("finding", "verified", "impact"):
        ab = _new_budget()
        for i in (1, 2, 3):
            ab.record_round(i)
            ab.record_gain("fact", count=1, dedupe_key=f"fact:{i}")
        assert ab.stagnation_rounds == 3
        ab.record_gain(kind, count=1, dedupe_key=f"progress:{kind}")
        assert ab.stagnation_rounds == 0
        assert ab.state["round_has_gain"] is True
        assert ab.state["last_progress_round"] == 3
        # 同一轮再来 fact，不应清掉“本轮有进展”的结算资格。
        ab.record_gain("fact", count=1, dedupe_key=f"after:{kind}")
        assert ab.state["round_has_gain"] is True
        ab.record_round(4)
        assert ab.stagnation_rounds == 0      # 有进展的轮次免计停滞
        assert ab.state["round_has_gain"] is False


def test_stagnation_stop_triggers_even_when_every_round_has_facts() -> None:
    ab = _new_budget()
    for i in range(1, 9):
        ab.record_round(i)
        ab.record_gain("fact", count=1, dedupe_key=f"fact:{i}")
        assert ab.stagnation_rounds == i
    assert ab.evaluate() == STOP
    assert ab.state["reason"] == "stagnation"
    assert ab.state["decision"] == STOP


def test_finding_before_threshold_keeps_task_running() -> None:
    ab = _new_budget()
    for i in range(1, 8):
        ab.record_round(i)
        ab.record_gain("fact", count=1, dedupe_key=f"fact:{i}")
    assert ab.stagnation_rounds == 7
    ab.record_gain("finding", count=1, dedupe_key="finding:1")
    ab.record_round(8)
    assert ab.stagnation_rounds == 0
    assert ab.evaluate() == CONTINUE


def test_adaptive_stop_action_defaults_to_stop_and_terminal_stop_works() -> None:
    assert Settings.model_fields["adaptive_stop_action"].default == "stop"
    ab = _new_budget()
    for i in range(1, 9):
        ab.record_round(i)
        ab.record_gain("fact", count=1, dedupe_key=f"fact:{i}")
    ab.evaluate()
    memo = {"adaptive_budget": ab.state}
    # 配置默认值可直接把“停滞 stop”落成 budget_exhausted 终态（由 plan 边界负责）。
    assert adaptive_terminal_stop(
        memo, action=Settings.model_fields["adaptive_stop_action"].default
    ) == (True, "stagnation")
    # 显式 converge 仍保持旧行为：只收口不硬停。
    assert adaptive_terminal_stop(memo, action="converge") == (False, "")


class _FakeRunnerStore:
    """只实现 _observe_adaptive 所需的 store 面。"""

    def __init__(self) -> None:
        self.settings: dict[str, object] = {}
        self.execs: list[tuple[str, tuple[object, ...]]] = []
        self.activities: list[tuple[object, ...]] = []
        self.tokens = 1234

    async def _fetchone(self, sql: str, params: tuple[object, ...]):
        return {"t": self.tokens}

    async def _exec(self, sql: str, params: tuple[object, ...]):
        self.execs.append((sql, params))
        return 0

    async def set_setting(self, key: str, value: object) -> None:
        self.settings[key] = value

    async def add_activity(self, *args, **kwargs) -> None:
        self.activities.append(args)


def _make_runner():
    runner = object.__new__(TaskRunner)
    runner.task_id = "t_budget"
    runner.store = _FakeRunnerStore()
    runner.ctx = SimpleNamespace(extra={"task_memo": {}})
    runner._adaptive = AdaptiveBudget(
        task_id="t_budget", token_budget=0, time_budget_s=0, enabled=True,
        now=lambda: 1_000.0)
    return runner


@pytest.mark.asyncio
async def test_runner_persists_snapshot_every_plan_round_and_touches_updated_at() -> None:
    runner = _make_runner()
    for r in (1, 2, 3):
        await runner._observe_adaptive("plan", {"round": r})
        await runner._observe_adaptive(
            "work", {"results": [{"intent_id": r, "facts": 1, "findings": 0}]})
    key = "task.adaptive_budget.t_budget"
    snap = runner.store.settings[key]
    assert snap["rounds"] == 3
    assert snap["stagnation_rounds"] == 3
    assert snap["decision"] == CONTINUE
    # 每个 plan 轮都写了一次 tasks.updated_at
    touch = [(sql, params) for sql, params in runner.store.execs
             if "UPDATE tasks SET updated_at" in sql]
    assert len(touch) == 3
    assert all(params and params[0] for _sql, params in touch)
    assert all(params[-1] == "t_budget" for _sql, params in touch)


@pytest.mark.asyncio
async def test_runner_reaches_stop_on_eight_fact_only_rounds_and_persists_stop() -> None:
    runner = _make_runner()
    for r in range(1, 9):
        await runner._observe_adaptive("plan", {"round": r})
        await runner._observe_adaptive(
            "work", {"results": [{"intent_id": r, "facts": 1, "findings": 0}]})
    memo = runner.ctx.extra["task_memo"]
    assert memo["adaptive_budget"]["decision"] == STOP
    assert memo["adaptive_budget"]["stagnation_rounds"] == 8
    assert memo.get("converge") is True
    snap = runner.store.settings["task.adaptive_budget.t_budget"]
    assert snap["rounds"] == 8
    assert snap["stagnation_rounds"] == 8
    assert snap["decision"] == STOP
    # 决策变化时写出可审计的“自适应预算”活动。
    assert any("自适应预算" in str(a) for a in runner.store.activities)
