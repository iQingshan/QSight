"""LangGraph 状态定义（v0.2：任务级单图）。

三条硬约束：

1. **任务 = 一张图**：`TaskState` 承载目标、意图、结果、审批与预算；不再有图外调度器；
2. **并发写列表必须可合并**：`Send` 扇出的多个 worker 会同时写 `results`，用按 id 合并的 reducer；
3. **messages 用 `add_messages`**：压缩/裁剪通过 `RemoveMessage`，不要手动拼 list。
"""

from __future__ import annotations

from operator import add
from typing import Annotated, Any, Literal, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

TerminalReason = Literal[
    "completed",
    "no_result",
    "blocked",
    "model_error",
    "cancelled",
    "timeout",
    "killed_by_planner",
    "awaiting_approval",
]


def merge_by_id(left: list[dict[str, Any]] | None,
                right: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """按 `id` 合并（右侧覆盖左侧，其余追加）。right == [] 表示清空（同 merge_results）。"""
    if right is None:
        return list(left or [])
    if right == []:
        return []
    out: dict[Any, dict[str, Any]] = {}
    for item in left or []:
        out[item.get("id")] = item
    for item in right or []:
        out[item.get("id")] = item
    return list(out.values())


def merge_results(left: list[dict[str, Any]] | None,
                  right: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """按 `intent_id` 合并 worker 结果（Send 并发写同一通道）。

    **显式清空约定**：right is None → 不变；right == [] → 清空。
    回收完一轮就把 results 清掉，否则每个 checkpoint 都要序列化全部历史结果，
    checkpoint 大小随步数线性膨胀（实测单题 200MB / 2400 条，见 docs/81 A2）。
    """
    if right is None:
        return list(left or [])
    if right == []:
        return []
    out: dict[Any, dict[str, Any]] = {r.get("intent_id"): r for r in left or []}
    for r in right:
        out[r.get("intent_id")] = r
    return list(out.values())


def max_int(left: int | None, right: int | None) -> int:
    return max(left or 0, right or 0)


def replace(old: Any, new: Any) -> Any:
    """覆盖语义：用于“本轮计划”，避免历史意图被重复派单。"""
    return new


class TaskState(TypedDict, total=False):
    """任务级图状态（thread_id = `task:{task_id}`）。"""

    task_id: str
    goal: str
    scope: str
    round: Annotated[int, max_int]
    goals: Annotated[list[dict[str, Any]], merge_by_id]
    plan: Annotated[list[dict[str, Any]], replace]          # 本轮派出的意图
    intents: Annotated[list[dict[str, Any]], merge_by_id]   # 历史（可选，供观测）
    results: Annotated[list[dict[str, Any]], merge_results]  # worker 回传
    done: bool
    goals_done: bool                                        # 所有目标已证 → 立即收尾
    terminal: str
    needs_replan: bool                                      # docs/345：零派发→恢复/重规划（非终态）
    replan_streak: int                                      # 连续 needs_replan 重试计数（有界）
    recovery_action: str                                    # 最近一次恢复动作（观测用）
    plan_note: str
    pending_approval: dict[str, Any] | None
    blackboard_depth: int          # 黑板可领条数（docs/128 pull 补位用）
    refill_streak: int             # docs/262：连续 refill 次数（深度模式强制回 planner 用）


class WorkerOutput(TypedDict, total=False):
    """worker 子图对外只暴露 results（父图据此回收）。"""

    results: Annotated[list[dict[str, Any]], add]


class WorkerState(TypedDict, total=False):
    """worker 子图状态（Send 的 payload 作为输入；无独立 thread）。"""

    task_id: str
    intent_id: int
    intent: dict[str, Any]
    assets: list[dict[str, Any]]
    messages: Annotated[list[AnyMessage], add_messages]
    steps: Annotated[int, max_int]
    writes: Annotated[dict[str, Any], lambda l, r: {**(l or {}), **(r or {})}]
    steer: Annotated[list[str], add]
    wrapup: bool
    wrap_steps: Annotated[int, max_int]
    terminal_reason: str
    results: Annotated[list[dict[str, Any]], add]


class PlanItem(TypedDict, total=False):
    summary: str
    asset_ids: list[int]
    parents: list[int]
