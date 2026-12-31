"""worker 上下文/早停的纯函数辅助（不依赖图、不读库，便于单测）。

两件事：

1. **终态工具早停**：``finish_intent`` / ``kill_work`` 被系统接受后，
   ``ctx.extra["self_eval"]`` 会被写入。旧流程还会再跑一轮 LLM（模型常常
   又调一次 ``finish_intent`` —— 实测同一任务 238 次 accepted / 130 条 done 意图），
   纯浪费。这里识别"最后一步工具执行里有终态工具且 self_eval 已落"。
2. **空转早停**：连续多个工具步的**全部**结果都是拦截/重复/暂不记为完成，
   没有任何有效产出时，继续原样重试只会烧调用。这里只做"计数"，是否收尾
   由 worker 图决定（进入只写不探的 wrapup，不直接丢弃上下文）。

判定都只看消息结构，不解析模型自由文本以外的状态，避免误杀有效多步链。
"""

from __future__ import annotations

from typing import Any

#: 工具结果里出现这些标记，说明这一步是"被拦/重复/空手收口"，没有带来新信息。
BLOCK_MARKERS: tuple[str, ...] = (
    "[已拦·安全围栏]",
    "[Oracle Lab] 已拦截",
    "[同一形状 ×",
    "pre_block",
    "repeat_blocked",
    "[暂不派单]",
    "暂不记为完成",
    "重复破坏性动作",
    "已拦截：检测到盲 oracle",
    "同一形状 ×",
)

#: 表示"意图已交回"的终态工具（被接受后 worker 应立刻结算）。
TERMINAL_TOOLS: frozenset[str] = frozenset({"finish_intent", "kill_work"})


def _kind(msg: Any) -> str:
    """消息类型：优先 LangChain 的 ``type``，退回类名（兼容测试里的简单对象）。"""
    t = str(getattr(msg, "type", "") or "").lower()
    if t:
        return t
    name = msg.__class__.__name__.lower()
    if name == "aimessage":
        return "ai"
    if name == "toolmessage":
        return "tool"
    if name == "humanmessage":
        return "human"
    if name == "systemmessage":
        return "system"
    return name


def _content_text(msg: Any) -> str:
    c = getattr(msg, "content", "")
    if isinstance(c, str):
        return c
    try:
        return str(c)
    except Exception:  # pragma: no cover - 极端对象
        return ""


def _has_tool_calls(msg: Any) -> bool:
    return bool(getattr(msg, "tool_calls", None))


def tool_steps(messages: Any, *, limit: int = 8) -> list[list[tuple[str, str]]]:
    """把消息历史里**已完成**的工具步分组，最新的一步在前。

    一个"工具步" = 一条带 tool_calls 的 AI 消息 + 其后紧跟的 ToolMessage。
    当前刚返回、还没执行工具的 AI 消息（没有 ToolMessage）不算完成步。
    返回 ``[[(tool_name, tool_content), ...], ...]``。
    """
    msgs = list(messages or [])
    limit = max(1, int(limit or 1))
    steps: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    for m in reversed(msgs):
        k = _kind(m)
        if k == "tool":
            cur.append((str(getattr(m, "name", "") or ""), _content_text(m)))
            continue
        if k == "ai":
            if _has_tool_calls(m):
                if cur:
                    steps.append(cur)
                    cur = []
                if len(steps) >= limit:
                    break
            continue
        if k in ("human", "system"):
            # 工具步只会在一条 AI(tool_calls) 后连续出现；遇到非工具消息即断开。
            if cur:
                cur = []
            continue
    if cur and len(steps) < limit:
        steps.append(cur)
    return steps[:limit]


def is_blocked_output(text: Any) -> bool:
    """工具结果是否属于"被拦/重复/空手收口"这一类无新信息输出。"""
    s = str(text or "")
    return any(mark in s for mark in BLOCK_MARKERS)


def step_is_blocked(step: list[tuple[str, str]]) -> bool:
    """一个工具步是否**所有**结果都是拦截/重复（任意一个成功结果就不算）。"""
    if not step:
        return False
    return all(is_blocked_output(content) for _name, content in step)


def consecutive_blocked_steps(messages: Any, *, limit: int = 8) -> int:
    """最近连续多少个已完成工具步全是拦截/重复（遇到有效结果即清零）。"""
    n = 0
    for step in tool_steps(messages, limit=limit):
        if step_is_blocked(step):
            n += 1
        else:
            break
    return n


def terminal_tool_accepted(messages: Any, self_eval: Any) -> str:
    """最后一个已完成工具步里是否有**已被接受**的终态工具；返回工具名或空串。

    ``self_eval`` 由 finish_intent / kill_work 在通过门禁后写入
    （被门禁拒绝时不会写）。被降级（``downgraded=True``）的 finish_intent
    不提前停：留给模型一次补证/改写的机会（实测仅少量）。
    """
    if not isinstance(self_eval, dict) or not self_eval:
        return ""
    if self_eval.get("downgraded"):
        return ""
    steps = tool_steps(messages, limit=1)
    if not steps:
        return ""
    for name, _content in steps[0]:
        if name in TERMINAL_TOOLS:
            return name
    return ""


__all__ = [
    "BLOCK_MARKERS", "TERMINAL_TOOLS", "tool_steps", "is_blocked_output",
    "step_is_blocked", "consecutive_blocked_steps", "terminal_tool_accepted",
]
