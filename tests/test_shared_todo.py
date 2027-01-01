"""只读共享 todo / 攻击链合并视图（core/shared_todo.py）与 planner 注入 helper。"""

from __future__ import annotations

from types import SimpleNamespace

from qsight.core import shared_todo
from qsight.core import attack_chain, goal_engine


def _plan(*, achieved=False, next_actions=(), missing=()):
    return SimpleNamespace(achieved=achieved, next_actions=tuple(next_actions),
                           missing=tuple(missing))


async def test_combines_goal_todo_and_attack_chain(monkeypatch):
    goals = [{
        "id": "g1",
        "todos": [
            {"id": "t0", "text": "登录并取得会话", "done": False},
            {"id": "t1", "text": "验证越权", "done": True},
        ],
    }]

    async def fake_goals(store, task_id):
        return goals

    async def fake_state(store, task_id):
        return {"network"}

    monkeypatch.setattr(goal_engine, "open_goals", fake_goals)
    monkeypatch.setattr(attack_chain, "state_from_store", fake_state)
    monkeypatch.setattr(attack_chain, "plan_chain", lambda goal, state: _plan(
        achieved=True,
        next_actions=("用已取得会话重放鉴权接口", "不存在动作"),
        missing=("credential",)))

    out = await shared_todo.render_shared_todo(object(), "t_demo")
    assert "共享 todo" in out
    assert "登录并取得会话" in out
    assert "用已取得会话重放鉴权接口" in out
    assert "缺根前置" in out and "credential" in out
    assert "验证越权" not in out       # 已完成 todo 不再作为下一步
    assert len(out) <= 800


async def test_dedupe_between_goal_todo_and_chain(monkeypatch):
    async def fake_goals(store, task_id):
        return [{"id": "g1", "todos": [{"text": "验证越权", "done": False}]}]

    async def fake_state(store, task_id):
        return set()

    monkeypatch.setattr(goal_engine, "open_goals", fake_goals)
    monkeypatch.setattr(attack_chain, "state_from_store", fake_state)
    monkeypatch.setattr(attack_chain, "plan_chain", lambda goal, state: _plan(
        achieved=True,
        next_actions=("验证越权", "验证越权（换身份）"),
        missing=("auth",)))

    out = await shared_todo.render_shared_todo(object(), "t_dedupe")
    # 同一文本只出现一次；措辞不同的保留。
    assert out.count("验证越权\n") == 1
    assert "验证越权（换身份）" in out


async def test_empty_when_no_goal_and_no_plan(monkeypatch):
    async def fake_goals(store, task_id):
        return []

    async def fake_state(store, task_id):
        return set()

    monkeypatch.setattr(goal_engine, "open_goals", fake_goals)
    monkeypatch.setattr(attack_chain, "state_from_store", fake_state)
    monkeypatch.setattr(attack_chain, "plan_chain", lambda goal, state: _plan(achieved=True))
    assert await shared_todo.render_shared_todo(object(), "t_empty") == ""


async def test_errors_are_contained_and_length_is_capped(monkeypatch):
    async def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(goal_engine, "open_goals", boom)
    monkeypatch.setattr(attack_chain, "state_from_store", boom)
    assert await shared_todo.render_shared_todo(object(), "t_err") == ""

    async def fake_goals(store, task_id):
        return [{"id": "g1", "todos": [{"text": "x" * 500, "done": False}]}]

    async def fake_state(store, task_id):
        return set()

    monkeypatch.setattr(goal_engine, "open_goals", fake_goals)
    monkeypatch.setattr(attack_chain, "state_from_store", fake_state)
    monkeypatch.setattr(attack_chain, "plan_chain", lambda goal, state: _plan(
        achieved=True, next_actions=("y" * 500,)))
    out = await shared_todo.render_shared_todo(object(), "t_cap", max_chars=80)
    assert len(out) <= 80


async def test_task_shared_todo_context_respects_flag(monkeypatch):
    from qsight.graphs import task as task_mod

    calls = []

    async def fake_safe_text(store, task_id, name, **kwargs):
        calls.append(name)
        return "\n\n## block"

    monkeypatch.setattr(task_mod._hooks, "safe_text", fake_safe_text)
    assert await task_mod._shared_todo_context(
        object(), "t", SimpleNamespace(shared_todo_enabled=False)) == ""
    assert calls == []
    out = await task_mod._shared_todo_context(
        object(), "t", SimpleNamespace(shared_todo_enabled=True))
    assert out.endswith("## block")
    assert calls == ["shared_todo.render_shared_todo"]
