"""共享 todo / 攻击链下一步（只读合并视图，docs/365）。

现有状态来源
------------
* 持久 Goal 的 workflow todo：``goal_engine.open_goals``（events 为事实源）；
* 通用能力链：``attack_chain.plan_chain`` 的下一步能力与缺失根前置。

本模块**只读**，不新建表、不写事件、不改变任何 goal/intent 状态；输出只是给
planner 的一段短上下文（默认 ≤800 字符），用于跨唤醒共享“现在最该推进什么”。
所有条目都带派生性质说明，不能当作已验证事实，也不替代 goal/blackboard 门禁。
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

_HEADER = "## 共享 todo / 攻击链下一步（只读；派生自目标与黑板，非事实）"
_MAX_GOALS = 4
_MAX_ACTIONS = 2
_MAX_MISSING = 4


def _clean(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value or "").split())
    if limit > 0 and len(text) > limit:
        text = text[: max(1, limit - 1)].rstrip() + "…"
    return text


def _key(text: Any) -> str:
    """去重键：忽略空白/标点/大小写，避免同一句话在 goal 与攻击链重复出现。"""
    return re.sub(r"[^\w\u4e00-\u9fff]+", "", str(text or "").lower())


def _goal_next(goal: dict[str, Any]) -> tuple[str, str]:
    """返回 ``(label, text)``：优先未完成 todo，其次 Goal 标题兜底。"""
    gid = str(goal.get("id") or goal.get("goal_id") or "?")
    todos = [t for t in (goal.get("todos") or []) if isinstance(t, dict)]
    pending = [t for t in todos if not bool(t.get("done"))]
    if pending:
        text = pending[0].get("text") or pending[0].get("expect") or ""
        return f"- [goal {gid}] 下一步：", _clean(text, 180)
    title = goal.get("title") or goal.get("objective") or ""
    return f"- [goal {gid}] 目标：", _clean(title, 180)


async def render_shared_todo(
    store: Any,
    task_id: str,
    *,
    goal: Any = "impact",
    max_chars: int = 800,
    max_goals: int = _MAX_GOALS,
    max_actions: int = _MAX_ACTIONS,
    max_missing: int = _MAX_MISSING,
) -> str:
    """合并持久 Goal todo 与攻击链 next_actions/missing，返回短文本块。

    任何一侧读取失败都降级为空/仅另一侧；无内容返回空串。总长度硬限制在
    ``max_chars`` 内（默认 800）。调用者负责把返回块拼进 planner prompt。
    """
    tid = str(task_id or "").strip()
    if not tid:
        return ""
    goals: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        from qsight.core import goal_engine as _ge

        raw = await _ge.open_goals(store, tid)
        goals = [g for g in (raw or []) if isinstance(g, dict)]
    plan = None
    with contextlib.suppress(Exception):
        from qsight.core import attack_chain as _ac

        state = await _ac.state_from_store(store, tid)
        plan = _ac.plan_chain(goal or "impact", state)

    lines = [_HEADER]
    seen: set[str] = set()

    def add(prefix: str, text: Any) -> bool:
        cleaned = _clean(text, 200)
        key = _key(cleaned)
        if not cleaned or not key or key in seen:
            return False
        seen.add(key)
        lines.append(prefix + cleaned)
        return True

    for item in goals[: max(0, int(max_goals))]:
        label, text = _goal_next(item)
        add(label, text)

    # ``ChainPlan.achieved=True`` 表示“从当前状态能找到路径”（steps 非空），
    # 不是“目标已达成”；已满足时 steps/next_actions 为空。因此这里不按
    # achieved 过滤，只看 next_actions/missing 是否有内容。
    if plan is not None:
        actions = tuple(getattr(plan, "next_actions", ()) or ())
        for action in actions[: max(0, int(max_actions))]:
            add("- 能力链下一步：", action)
        missing = tuple(getattr(plan, "missing", ()) or ())
        if missing:
            add("- 缺根前置：", "、".join(str(x) for x in missing[: max(0, int(max_missing))]))

    if len(lines) <= 1:
        return ""
    block = "\n".join(lines)
    limit = max(0, int(max_chars))
    if limit and len(block) > limit:
        block = block[: max(1, limit - 1)].rstrip() + "…"
    if len(block) > limit and limit:
        block = block[:limit]
    return block


__all__ = ["render_shared_todo"]
