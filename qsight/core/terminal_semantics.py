"""任务终态语义（docs/343 P0-2 / docs/345 §5）。

这个模块是终态判定的唯一口径：

* ``solved``     —— 目标被证明 / 目标物已交付（goals_proven / objective_satisfied / ...）；
* ``user_stop``  —— 显式用户/操作者停止；
* ``window_end`` —— 评测窗口结束 / 平台预算结束；
* ``budget``     —— 显式预算耗尽（task_budget_hard / max_rounds / no_progress 配置）；
* ``unrecoverable`` —— 已确认无法继续（guard 熔断 / 显式 unrecoverable）；
* ``recoverable`` —— **不是终态**：needs_replan / recovery / planner_no_action / zero_dispatch。

规则：**planner 没有可派发意图不是任务终态**。只要主线、假设、恢复候选、在途意图
或未证明目标还存在，就必须进入 ``needs_replan`` / 恢复 / 重试规划，而不是把它写成
``goals_unmet`` 或让 arena 按自然结束收口。
"""

from __future__ import annotations

from typing import Any

#: 真正把目标做出来的终态（runner 应写 done）。
SOLVED_REASONS = frozenset({
    "goals_proven",
    "goals_met",
    "goal_achieved",
    "goal_complete",
    "evidence_satisfied",
    "objective_satisfied",
    "flag_all",
    "completed",
})

USER_STOP_REASONS = frozenset({
    "user_stop",
    "user_stopped",
    "manual_stop",
    "operator_stop",
    "stopped_by_user",
    "stop_requested",
})

WINDOW_END_REASONS = frozenset({
    "window_end",
    "window_ended",
    "eval_window_end",
    "platform_window_expired",
    "total_budget_exhausted",
})

BUDGET_REASONS = frozenset({
    "budget_exhausted",
    "explicit_budget_exhausted",
    "task_budget_exhausted",
    "token_budget_exhausted",
    "no_progress_rounds_to_stop",
    "max_rounds",
})

#: 只有在没有别的恢复路径时才允许的终态：停滞刹车 / guard 熔断 / 显式放弃。
UNRECOVERABLE_REASONS = frozenset({
    "unrecoverable",
    "guard_loop",
    "flag_pending_submit",
})

#: 这些不是终态。看到它们（哪怕 DB 里遗留成了 stopped）必须走重规划/恢复。
RECOVERABLE_REASONS = frozenset({
    "needs_replan",
    "replan",
    "replanning",
    "recovery",
    "recovering",
    "planner_no_action",
    "no_dispatchable_intents",
    "zero_dispatch",
    "no_new_direction",
})

#: 历史/兼容终态：这轮未证明目标。它只能在显式预算/门禁耗尽时由 finalize 产生，
#: 绝不能因为"本轮 0 条可派发意图"而产生（由 task.py 的 finalize 守卫保证）。
UNMET_REASON = "goals_unmet"

#: 所有允许 task 落终态的原因（不含 recoverable）。
ALLOWED_TERMINAL_REASONS = (
    SOLVED_REASONS
    | USER_STOP_REASONS
    | WINDOW_END_REASONS
    | BUDGET_REASONS
    | UNRECOVERABLE_REASONS
    | {UNMET_REASON}
)

#: 视为任务已结束的 DB 状态。
TERMINAL_TASK_STATUSES = frozenset({"done", "failed", "stopped", "timed_out", "interrupted"})

_RECOVERABLE_PREFIXES = (
    "needs_replan",
    "replan",
    "recover",
    "planner_no_action",
    "zero_dispatch",
    "upstream_error",     # 基础设施错误：回队续跑，不是本题终态
)


def _norm_reason(reason: Any) -> str:
    return str(reason or "").strip().lower()


def is_recoverable_reason(reason: Any) -> bool:
    """该原因是否表示"任务还没结束、应进入 needs_replan/恢复/续跑"。"""
    r = _norm_reason(reason)
    if not r:
        return False
    return r in RECOVERABLE_REASONS or r.startswith(_RECOVERABLE_PREFIXES)


def is_allowed_terminal_reason(reason: Any) -> bool:
    """该原因是否允许作为任务终态（solved / user_stop / window_end / budget /
    unrecoverable / 兼容的 goals_unmet 结果）。"""
    r = _norm_reason(reason)
    if not r:
        return False
    if is_recoverable_reason(r):
        return False
    return r in ALLOWED_TERMINAL_REASONS


def classify_terminal_reason(reason: Any) -> str:
    """把 terminal reason 归入：solved / user_stop / window_end / budget /
    unrecoverable / unmet / recoverable / unknown。"""
    r = _norm_reason(reason)
    if not r:
        return "unknown"
    if is_recoverable_reason(r):
        return "recoverable"
    if r in SOLVED_REASONS:
        return "solved"
    if r in USER_STOP_REASONS:
        return "user_stop"
    if r in WINDOW_END_REASONS:
        return "window_end"
    if r in BUDGET_REASONS:
        return "budget"
    if r in UNRECOVERABLE_REASONS:
        return "unrecoverable"
    if r == UNMET_REASON:
        return "unmet"
    return "unknown"


def terminal_status(reason: Any) -> str:
    """runner 把图终态写回 tasks.status 时使用的状态。

    未知原因仍按 failed 处理（保留"异常必须可见"的旧约定）；但 recoverable 原因绝不
    会走到这里——调用方应先检查 ``is_recoverable_reason``。
    """
    r = _norm_reason(reason)
    if not r:
        return "failed"
    if is_recoverable_reason(r):
        return "running"
    kind = classify_terminal_reason(r)
    if kind == "solved":
        return "done"
    if r == "max_rounds":
        # 兼容历史：旧 runner 把 max_rounds 记为 done（新 finalize 走 goals_unmet + 预算原因）。
        return "done"
    if kind in ("user_stop", "window_end", "budget", "unrecoverable", "unmet"):
        return "stopped"
    return "failed"


def task_is_terminal(task: Any, *, status: Any = None, reason: Any = None) -> bool:
    """任务 DB 行是否真的终态。

    ``status`` 为 stopped/failed 但 ``terminal_reason`` 是 needs_replan/recovery/
    upstream_error 时**不算终态**：这些是"还没结束、等恢复/回队"的中间态。
    """
    t = task if isinstance(task, dict) else {}
    st = str(status if status is not None else (t.get("status") or "")).strip().lower()
    rs = str(reason if reason is not None else (t.get("terminal_reason") or "")).strip()
    if st not in TERMINAL_TASK_STATUSES:
        return False
    if st == "done":
        return True
    return not is_recoverable_reason(rs)


def terminal_cause(state: Any, *, max_rounds: int = 0) -> str:
    """从图状态推断本次 finalize 的终态原因（供 finalize 守卫与观测使用）。

    返回空串表示"没有任何允许的终态原因"——此时 finalize 必须拒绝收尾，
    返回 needs_replan/recovery 而不是 goals_unmet。
    """
    s = state if isinstance(state, dict) else {}
    term = _norm_reason(s.get("terminal"))
    # ``goals_unmet`` 是 finalize 的**结果**，不是一个可以自己声明的原因；
    # 否则任何残留/误写 state.terminal="goals_unmet" 都能绕过守卫。
    if term and term != UNMET_REASON and is_allowed_terminal_reason(term):
        return term
    if max_rounds > 0 and int(s.get("round") or 0) >= max_rounds:
        return "max_rounds"
    if s.get("budget_exhausted") is True or s.get("explicit_budget_exhausted") is True:
        return "budget_exhausted"
    return ""
