"""阶段产出 / 让位（stage / yield）语义（docs/354 §2/§7.2）。

背景
----
调度器在数据库里只能写低层执行状态：``tasks.status=stopped`` +
``terminal_reason=yield_time`` / ``triage_no_signal`` / ``target_unhealthy``，
或者 ``interrupted`` / ``stopped``。这些字符串把四件完全不同的事混在一起：

* **yield（让位）**：阶段时间片/预算到点，回队列续跑或等二遍，不是失败；
* **no-signal（无信号）**：triage 覆盖完成但没有信号，归档待二遍，不是终态；
* **infra（基础设施）**：目标不健康/容器丢失，不计入 Agent 能力失败；
* **capability gap（能力缺口）**：已尝试但没有形成 verified/impact 结果。

``docs/354`` 要求报表把低层执行状态翻译成 WorkItem 阶段产出：

    triage_yielded / deep_yielded / triage_no_signal / second_pass_pending /
    infra_failed / gap / verified / impact

这个模块是这套翻译的**唯一口径**（纯函数，不读写数据库、不改调度状态）：

* :func:`resolve_stage_outcome`：给定低层原因 + 阶段提示 + 结果证据，返回阶段产出；
* :func:`stage_outcome_for_task`：从任务/WorkItem 映射中读取提示并调用 resolver；
* :func:`stage_outcome_bucket` / :func:`stage_failure_class`：把阶段产出归入
  resolved / infra / yield / no_signal / capability_gap / in_progress；
* :func:`summarize_stage_outcomes`：计数与 yield/no-signal/infra/能力缺口比率；
* :func:`describe_stage_outcome`：报告用中文标签。

优先级（从高到低）：**明确结果证据 > 显式阶段产出 > infra > no-signal >
interrupted > yield/预算/窗口 > stopped/gap > solved**。已验证/已证明影响永远
优先于低层停止原因；``candidate`` 等未验证结果不覆盖低层原因。
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #
#: WorkItem 阶段产出（docs/354 §7.2）。``""`` 表示任务尚未终态或暂无阶段结论。
STAGE_OUTCOMES: tuple[str, ...] = (
    "triage_yielded",
    "deep_yielded",
    "triage_no_signal",
    "second_pass_pending",
    "infra_failed",
    "gap",
    "verified",
    "impact",
)

#: 报表分账桶：能力缺口 / 基础设施 / 让位 / 无信号 必须分开统计。
STAGE_BUCKETS: tuple[str, ...] = (
    "resolved",
    "infra",
    "yield",
    "no_signal",
    "capability_gap",
    "in_progress",
)

#: 阶段产出 → 分账桶。
STAGE_OUTCOME_BUCKETS: dict[str, str] = {
    "verified": "resolved",
    "impact": "resolved",
    "infra_failed": "infra",
    "triage_yielded": "yield",
    "deep_yielded": "yield",
    "triage_no_signal": "no_signal",
    "second_pass_pending": "no_signal",
    "gap": "capability_gap",
    "": "in_progress",
}

#: 阶段产出 → 中文标签（报告用）。
STAGE_OUTCOME_LABELS: dict[str, str] = {
    "triage_yielded": "triage 让位（时间片/轮次到点，等待续跑，不是失败）",
    "deep_yielded": "deep 让位（阶段预算/信号收敛，等待二遍，不是失败）",
    "triage_no_signal": "triage 无信号（归档待二遍，不是终态）",
    "second_pass_pending": "二遍待执行/被中断（可恢复，不是终态）",
    "infra_failed": "基础设施/目标不健康（不计能力失败）",
    "gap": "能力/覆盖缺口（已尝试但未形成 verified/impact）",
    "verified": "已验证（verified）",
    "impact": "影响已证明（impact）",
    "": "进行中/未终态",
}

#: 分账桶 → 中文标签。
STAGE_BUCKET_LABELS: dict[str, str] = {
    "resolved": "已确认（verified/impact）",
    "infra": "基础设施（不计能力失败）",
    "yield": "让位（预算/时间片到点，待续跑）",
    "no_signal": "无信号/二遍待执行（不是能力失败终态）",
    "capability_gap": "能力缺口（未形成 verified/impact）",
    "in_progress": "进行中/未终态",
}

#: 已解决 / 已确认的阶段产出。
RESOLVED_STAGE_OUTCOMES: frozenset[str] = frozenset({"verified", "impact"})
#: 让位类阶段产出（不是失败）。
YIELD_STAGE_OUTCOMES: frozenset[str] = frozenset({"triage_yielded", "deep_yielded"})
#: 无信号 / 待二遍类阶段产出（不是能力失败终态）。
NO_SIGNAL_STAGE_OUTCOMES: frozenset[str] = frozenset({
    "triage_no_signal", "second_pass_pending",
})
INFRA_STAGE_OUTCOMES: frozenset[str] = frozenset({"infra_failed"})
GAP_STAGE_OUTCOMES: frozenset[str] = frozenset({"gap"})

#: 阶段进度名（合法阶段名，非产出）。
STAGE_NAMES: tuple[str, ...] = ("triage", "deep", "second_pass")

#: 低层原因 → 阶段产出别名（规范化用；也用于只给原因、没有阶段提示时的默认映射）。
_STAGE_OUTCOME_ALIASES: dict[str, str] = {
    # 让位
    "yield": "triage_yielded",
    "yielded": "triage_yielded",
    "triage_yield": "triage_yielded",
    "triage_yielded": "triage_yielded",
    "stage1_yielded": "triage_yielded",
    "triage_yield_time": "triage_yielded",
    "deep_yield": "deep_yielded",
    "deep_yielded": "deep_yielded",
    "stage2_yielded": "deep_yielded",
    "deep_yield_time": "deep_yielded",
    # 无信号 / 二遍
    "no_signal": "triage_no_signal",
    "triage_no_signal": "triage_no_signal",
    "triaged_no_signal": "triage_no_signal",
    "parked_no_signal": "triage_no_signal",
    "second_pass": "second_pass_pending",
    "second_pass_pending": "second_pass_pending",
    "pending_second_pass": "second_pass_pending",
    "second_pass_queued": "second_pass_pending",
    # 基础设施
    "infra": "infra_failed",
    "infra_failed": "infra_failed",
    "infra_unhealthy": "infra_failed",
    "target_unhealthy": "infra_failed",
    "container_lost": "infra_failed",
    "unhealthy": "infra_failed",
    # 能力缺口
    "gap": "gap",
    "capability_gap": "gap",
    "capability_failed": "gap",
    "capability_failure": "gap",
    "failed": "gap",
    # 已确认
    "verified": "verified",
    "solved": "verified",
    "accepted": "verified",
    "done": "verified",
    "impact": "impact",
    "impact_proven": "impact",
    "impact-proven": "impact",
}

#: 基础设施类低层原因（目标不健康 / 容器丢失等）→ ``infra_failed``。
INFRA_REASONS: frozenset[str] = frozenset({
    "target_unhealthy", "container_lost", "target_down", "environment_unhealthy",
    "infra_failure", "infra_failed", "host_unreachable", "unreachable",
    "target_lost", "target_unhealthy_preflight", "unhealthy",
})

#: triage 无信号类低层原因 → ``triage_no_signal``（已选二遍时 → ``second_pass_pending``）。
NO_SIGNAL_REASONS: frozenset[str] = frozenset({
    "triage_no_signal", "no_signal", "triaged_no_signal", "parked_no_signal",
    "second_pass_pending",
})

#: 被中断 / 可恢复的低层原因 → ``second_pass_pending``（不是终态）。
INTERRUPTED_REASONS: frozenset[str] = frozenset({
    "interrupted", "interrupt", "preempted", "lease_lost", "lease_expired",
    "duplicate_running_task", "stale_resume", "worker_lost", "resume_interrupted",
    "infra_retry",
})

#: 让位 / 时间到点 / 阶段预算收敛类低层原因：按阶段映射为 yield；不是失败。
YIELD_REASONS: frozenset[str] = frozenset({
    "yield_time", "yield_no_gain", "yield_exit", "cold_exit",
    "triage_signal_deferred", "timeout", "timed_out", "wrapup",
    "triage_yielded", "deep_yielded",
    "budget_exhausted", "task_budget_exhausted", "token_budget_exhausted",
    "max_rounds", "hard_stop", "task_hard_stop", "no_progress_rounds_to_stop",
    "budget_limit", "stage_budget_exhausted", "triage_budget_exhausted",
    "deep_budget_exhausted", "second_pass_budget_exhausted",
    "triage_rounds_exhausted", "deep_rounds_exhausted",
    "second_pass_rounds_exhausted",
})

#: 平台/评测窗口结束类低层原因：与让位同属非能力失败，按阶段映射为 yield。
WINDOW_REASONS: frozenset[str] = frozenset({
    "window_end", "window_ended", "eval_window_end", "window_expired",
    "platform_window_end", "platform_window_expired", "total_budget_exhausted",
})

#: 显式正常收尾类低层原因 → ``verified``（没有 impact 证据时）。
SOLVED_REASONS: frozenset[str] = frozenset({
    "goals_proven", "goals_met", "goal_achieved", "goal_complete",
    "evidence_satisfied", "objective_satisfied", "flag_all", "solved",
    "done", "completed", "success", "all_flags_submitted",
})

#: 停止 / 放弃 / 未完成类低层原因 → ``gap``（非 infra / 非让位 / 非无信号）。
STOP_OR_GAP_REASONS: frozenset[str] = frozenset({
    "stopped", "stop", "user_stop", "user_stopped", "manual_stop",
    "operator_stop", "stopped_by_user", "stop_requested", "canceled",
    "cancelled", "failed", "failure", "error", "goals_unmet", "gap",
    "capability_gap", "exhausted", "unrecoverable", "needs_review",
    "flag_pending_submit", "guard_loop", "second_pass_exhausted",
    "second_pass_gap", "gap_reason",
})

#: 尚无终态结论的任务状态（不产生阶段产出）。
NON_TERMINAL_STATUSES: frozenset[str] = frozenset({
    "new", "queued", "pending", "starting", "running", "paused", "waiting_slot",
})

#: 只给低层原因、没有阶段提示时的默认阶段产出（docs/354 §7.2 的最低要求）。
TERMINAL_REASON_TO_STAGE: dict[str, str] = {
    "yield_time": "triage_yielded",
    "yield_no_gain": "triage_yielded",
    "yield_exit": "triage_yielded",
    "cold_exit": "triage_yielded",
    "triage_signal_deferred": "triage_yielded",
    "budget_exhausted": "triage_yielded",
    "wrapup": "triage_yielded",
    "timeout": "triage_yielded",
    "timed_out": "triage_yielded",
    "window_end": "triage_yielded",
    "triage_no_signal": "triage_no_signal",
    "target_unhealthy": "infra_failed",
    "container_lost": "infra_failed",
    "interrupted": "second_pass_pending",
    "stopped": "gap",
    "user_stop": "gap",
    "goals_unmet": "gap",
    "failed": "gap",
    "goals_proven": "verified",
    "solved": "verified",
    "done": "verified",
}

#: 兼容别名：报表/测试可直接查表得到低层原因默认阶段产出。
REASON_TO_STAGE_OUTCOME = TERMINAL_REASON_TO_STAGE


# --------------------------------------------------------------------------- #
# 规范化
# --------------------------------------------------------------------------- #
def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def normalize_stage(value: Any) -> str:
    """把阶段名归一为 ``triage`` / ``deep`` / ``second_pass``；未知返回空串。"""
    text = _norm(value)
    if not text:
        return ""
    if text in ("triage", "triaged", "stage1", "stage_1", "coverage", "cover",
                "triage_yielded", "triage_no_signal", "triage_signal_deferred"):
        return "triage"
    if text in ("deep", "deepened", "stage2", "stage_2", "exploit",
                "deep_yielded"):
        return "deep"
    if text in ("second_pass", "secondpass", "second_pass_pending", "stage3",
                "stage_3", "retry", "revisit"):
        return "second_pass"
    return ""


def normalize_stage_outcome(value: Any) -> str:
    """把阶段产出/别名归一为 ``STAGE_OUTCOMES`` 之一；未知返回空串。"""
    text = _norm(value)
    if not text:
        return ""
    if text in STAGE_OUTCOMES:
        return text
    return _STAGE_OUTCOME_ALIASES.get(text, "")


def describe_stage_outcome(value: Any) -> str:
    """阶段产出的报告可读标签；未知返回原值或“未知阶段产出”。"""
    outcome = normalize_stage_outcome(value)
    if not outcome:
        if not _norm(value):
            return STAGE_OUTCOME_LABELS[""]
        return f"未识别阶段产出（{str(value)[:40]}）"
    return STAGE_OUTCOME_LABELS.get(outcome, outcome)


def stage_outcome_bucket(value: Any) -> str:
    """阶段产出 → 报表分账桶（resolved/infra/yield/no_signal/capability_gap/in_progress）。"""
    outcome = normalize_stage_outcome(value)
    if not outcome:
        return "in_progress"
    return STAGE_OUTCOME_BUCKETS.get(outcome, "in_progress")


def stage_failure_class(value: Any) -> str:
    """阶段产出 → 账本 ``FAILURE_CLASSES`` 兼容分类。

    ``capability_gap`` 才计为 ``capability``；``infra`` / ``yield`` / ``no_signal``
    各自独立，绝不混入能力失败。进行中/未终态视为 ``not_attempted``。
    """
    bucket = stage_outcome_bucket(value)
    return {
        "resolved": "resolved",
        "infra": "infra",
        "yield": "yield",
        "no_signal": "no_signal",
        "capability_gap": "capability",
        "in_progress": "not_attempted",
    }.get(bucket, "not_attempted")


def is_resolved_outcome(value: Any) -> bool:
    return normalize_stage_outcome(value) in RESOLVED_STAGE_OUTCOMES


def is_yield_outcome(value: Any) -> bool:
    return normalize_stage_outcome(value) in YIELD_STAGE_OUTCOMES


def is_no_signal_outcome(value: Any) -> bool:
    return normalize_stage_outcome(value) in NO_SIGNAL_STAGE_OUTCOMES


def is_infra_outcome(value: Any) -> bool:
    return normalize_stage_outcome(value) in INFRA_STAGE_OUTCOMES


def is_gap_outcome(value: Any) -> bool:
    return normalize_stage_outcome(value) in GAP_STAGE_OUTCOMES


def is_capability_failure(value: Any) -> bool:
    """只有 ``gap`` 才是能力失败；yield / no-signal / infra / resolved 都不是。"""
    return normalize_stage_outcome(value) == "gap"


# --------------------------------------------------------------------------- #
# 证据 / 上下文提取
# --------------------------------------------------------------------------- #
def _evidence_verdict(outcomes: Any, outcome_status: Any = "") -> str:
    """从结果状态集合中取最高证据：impact > verified > ""（candidate 不算）。"""
    values: list[Any] = []

    def _collect(raw: Any) -> None:
        if raw is None:
            return
        if isinstance(raw, (str, bytes)):
            values.append(raw)
        elif isinstance(raw, Mapping):
            values.append(raw.get("status") or raw.get("state") or "")
            for key in ("outcomes", "outcome_statuses", "results"):
                _collect(raw.get(key))
        elif isinstance(raw, Iterable):
            for item in raw:
                _collect(item)
        else:
            values.append(raw)

    _collect(outcomes)
    if _norm(outcome_status):
        values.append(outcome_status)

    verdict = ""
    for raw in values:
        if isinstance(raw, Mapping):
            text = raw.get("status") or raw.get("state") or raw.get("outcome") or ""
        else:
            text = getattr(raw, "status", raw)
        state = _norm(text)
        if state in ("impact", "impact_proven", "impactproven"):
            return "impact"
        if state in ("verified", "accepted", "solved", "done", "confirmed"):
            verdict = "verified"
    return verdict


def _first_text(mapping: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = mapping.get(key)
        if value is not None and str(value).strip():
            return str(value) if not isinstance(value, (list, tuple, set)) else ""
    return ""


def infer_stage(task: Mapping[str, Any] | None, *, stage: Any = "") -> str:
    """从任务/WorkItem 映射或显式参数推断阶段名（triage/deep/second_pass）。"""
    t = task if isinstance(task, Mapping) else {}
    candidates: list[Any] = [stage]
    work_item = t.get("work_item")
    if isinstance(work_item, Mapping):
        candidates += [
            work_item.get("stage"), work_item.get("current_stage"),
            work_item.get("work_item_stage"), work_item.get("state"),
        ]
    for key in ("stage", "current_stage", "work_item_stage", "phase", "stage_name"):
        candidates.append(t.get(key))
    item_state = t.get("work_item_state")
    if isinstance(item_state, str):
        candidates.append(item_state)
    elif isinstance(item_state, Mapping):
        candidates += [item_state.get("stage"), item_state.get("state")]
    candidates.append(t.get("state"))
    for value in candidates:
        got = normalize_stage(value)
        if got:
            return got
    # 没有显式阶段时，用尝试次数推断（深挖/二遍尝试过就不是 triage）。
    for key, name in (
        ("second_pass_attempts", "second_pass"),
        ("deep_attempts", "deep"),
        ("triage_attempts", "triage"),
    ):
        try:
            if int(t.get(key) or 0) > 0:
                return name
        except (TypeError, ValueError):
            continue
    exit_reason = _norm(t.get("watch_exit") or t.get("watch_reason") or "")
    if exit_reason in ("triage_signal_deferred", "triage_no_signal"):
        return "triage"
    if exit_reason in ("deep_yielded", "deep_yield_time"):
        return "deep"
    if exit_reason in ("second_pass_pending", "second_pass_queued"):
        return "second_pass"
    return ""


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = _norm(value)
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off", ""):
        return False
    return None


def _signal_present(task: Mapping[str, Any]) -> bool:
    for key in ("has_signal", "signal_present"):
        val = _as_bool(task.get(key))
        if val is not None:
            return val
    for key in ("signal", "signal_level", "signals", "signal_reason"):
        value = task.get(key)
        if isinstance(value, (list, tuple, set, frozenset)):
            if any(str(v).strip() for v in value):
                return True
        elif value is not None and _norm(value) not in ("", "none", "0", "no", "false"):
            return True
    return False


# --------------------------------------------------------------------------- #
# 核心映射
# --------------------------------------------------------------------------- #
def resolve_stage_outcome(
    terminal_reason: Any = "",
    *,
    stage: Any = "",
    status: Any = "",
    outcome_status: Any = "",
    evidence_outcomes: Any = (),
    stage_outcome: Any = "",
    has_signal: bool | None = None,
    signal: Any = "",
    watch_exit: Any = "",
    attempts: int = 0,
    second_pass_queued: bool = False,
    second_pass_exhausted: bool = False,
    hard_stop: bool = False,
) -> str:
    """把低层任务终止原因映射为 WorkItem 阶段产出。

    参数
    ----
    terminal_reason: 任务 ``terminal_reason``（如 ``yield_time`` / ``triage_no_signal`` /
        ``target_unhealthy`` / ``interrupted`` / ``stopped``）。
    stage: 阶段提示（``triage`` / ``deep`` / ``second_pass`` 或别名）；缺省从
        ``watch_exit`` 推断；仍未知时 ``yield_time`` 默认 ``triage_yielded``。
    status: 任务 DB 状态（``stopped`` / ``interrupted`` / ``timed_out`` / ``done`` ...）；
        ``terminal_reason`` 为空时用状态兜底。
    outcome_status / evidence_outcomes: 结果证据（``verified`` / ``accepted`` /
        ``impact_proven`` ...）；**最高证据优先于低层原因**，candidate/not_reproduced
        不覆盖低层原因。
    stage_outcome: 调度器/WorkItem 已显式给出的阶段产出；证据未给出时优先使用。
    second_pass_queued: ``triage_no_signal`` 已选中二遍（→ ``second_pass_pending``）。
    second_pass_exhausted: 二遍已耗尽（→ ``gap``）。
    hard_stop: 达到任务级 hard stop（按阶段记为 yield，不冒充能力失败）。

    返回 ``STAGE_OUTCOMES`` 之一；任务尚未终态且无阶段产出时返回 ``""``。
    """
    # 1) 明确结果证据优先：verified/impact 永远高于低层停止原因。
    verdict = _evidence_verdict(evidence_outcomes, outcome_status)
    if verdict == "impact":
        return "impact"
    if verdict == "verified":
        return "verified"

    # 2) 显式阶段产出（调度器已给出）；若证据未给出则采信。
    explicit = normalize_stage_outcome(stage_outcome)
    if explicit:
        if explicit in NO_SIGNAL_STAGE_OUTCOMES and second_pass_exhausted:
            return "gap"
        if explicit == "triage_no_signal" and second_pass_queued:
            return "second_pass_pending"
        return explicit

    stage_norm = normalize_stage(stage)
    watch_norm = _norm(watch_exit)

    # 3a) watch_exit 若本身就是阶段产出别名（second_pass_pending / triage_no_signal /
    # target_unhealthy ...），它比 DB 的停止状态更精确，直接采信。
    watch_outcome = normalize_stage_outcome(watch_norm)
    if watch_outcome:
        if watch_outcome in ("second_pass_pending", "triage_no_signal") and second_pass_exhausted:
            return "gap"
        return watch_outcome

    # 3) 低层原因 / 状态归一。
    reason = _norm(terminal_reason)
    if not reason:
        reason = watch_norm
    status_norm = _norm(status)
    if not reason and status_norm:
        if status_norm in ("interrupted", "interrupt"):
            reason = "interrupted"
        elif status_norm in ("stopped", "stop", "paused"):
            reason = "stopped"
        elif status_norm in ("target_unhealthy", "infra_failed", "infra_unhealthy",
                             "container_lost", "unhealthy"):
            reason = "target_unhealthy"
        elif status_norm in ("gap", "capability_gap"):
            reason = "gap"
        elif status_norm in ("done", "solved", "completed"):
            reason = "solved"
        elif status_norm in ("failed", "error"):
            reason = "failed"
        elif status_norm in ("timed_out", "timeout"):
            reason = "timeout"
        elif status_norm in ("second_pass_pending", "second_pass_queued"):
            reason = "interrupted"
        elif status_norm in NON_TERMINAL_STATUSES or not status_norm:
            return ""
    if not reason:
        # 没有终态原因但调度器已明确把 WorkItem 放进二遍队列。
        if stage_norm == "second_pass":
            if second_pass_exhausted:
                return "gap"
            if second_pass_queued:
                return "second_pass_pending"
        return ""

    # 3b) 原因本身就是阶段产出名（调度器 YieldReason / WorkState，如
    # "triage_yielded" / "deep_yielded" / "second_pass_pending" / "infra_failed"）。
    # triage_no_signal 留给下面的无信号分支以保留二遍/耗尽语义。
    reason_outcome = normalize_stage_outcome(reason)
    if reason_outcome and reason_outcome != "triage_no_signal":
        if reason_outcome in ("triage_yielded", "deep_yielded"):
            if second_pass_exhausted:
                return "gap"
            if stage_norm == "second_pass":
                return "second_pass_pending"
            if reason_outcome == "deep_yielded" or stage_norm == "deep":
                return "deep_yielded"
            return "triage_yielded"
        if reason_outcome in ("second_pass_pending",) and second_pass_exhausted:
            return "gap"
        return reason_outcome

    # 4) 基础设施：目标不健康 / 容器丢失 → infra_failed（不计能力失败）。
    if reason in INFRA_REASONS:
        return "infra_failed"

    # 5) triage 无信号 / 二遍：triage_no_signal 不是终态。
    if reason in NO_SIGNAL_REASONS:
        if second_pass_exhausted:
            return "gap"
        if second_pass_queued or stage_norm == "second_pass":
            return "second_pass_pending"
        return "triage_no_signal"

    # 6) 被中断 / 可恢复：不是能力失败终态，待二遍/续跑。
    if reason in INTERRUPTED_REASONS:
        if second_pass_exhausted:
            return "gap"
        return "second_pass_pending"

    # 7) 让位 / 时间到点 / 阶段预算 / 窗口结束 / hard stop：按阶段映射为 yield。
    if reason in YIELD_REASONS or reason in WINDOW_REASONS or hard_stop:
        if second_pass_exhausted:
            return "gap"
        if stage_norm == "second_pass":
            return "second_pass_pending"
        if stage_norm == "deep":
            return "deep_yielded"
        if stage_norm == "triage":
            return "triage_yielded"
        # 没有阶段提示：yield_time 默认按 triage 让位（最低要求是“不是失败”）。
        try:
            deep_attempts = int(attempts or 0)
        except (TypeError, ValueError):
            deep_attempts = 0
        return "deep_yielded" if deep_attempts > 0 else "triage_yielded"

    # 8) 停止 / 未完成 / 失败 → 能力/覆盖缺口；二遍前若仍显式 pending 则保留待执行。
    if reason in STOP_OR_GAP_REASONS:
        if stage_norm == "second_pass" and second_pass_queued and not second_pass_exhausted:
            return "second_pass_pending"
        return "gap"

    # 9) 显式正常收尾（没有 impact 证据时记为 verified）。
    if reason in SOLVED_REASONS:
        return "verified"

    # 10) 未知非空原因：保守记为 gap，不让它冒充 verified/impact，也不冒充 yield。
    return "gap"


def stage_outcome_for_task(
    task: Mapping[str, Any] | None,
    *,
    outcomes: Any = (),
    stage_hints: Mapping[str, Any] | None = None,
    stage: Any = "",
    default: str = "",
) -> str:
    """从任务 / WorkItem 映射（含可选 stage_hints）解析阶段产出。

    读取的字段（均可选）：``stage`` / ``current_stage`` / ``work_item_stage`` /
    ``work_item_state`` / ``watch_exit`` / ``signal`` / ``has_signal`` /
    ``triage_attempts`` / ``deep_attempts`` / ``second_pass_attempts`` /
    ``second_pass_queued`` / ``second_pass_exhausted`` / ``terminal_reason`` /
    ``status``，以及嵌套的 ``work_item``。
    """
    base: dict[str, Any] = dict(task) if isinstance(task, Mapping) else {}
    if stage_hints:
        for key, value in stage_hints.items():
            if value is None:
                continue
            if key == "work_item" and isinstance(value, Mapping):
                merged = dict(base.get("work_item") or {}) if isinstance(
                    base.get("work_item"), Mapping) else {}
                merged.update(value)
                base["work_item"] = merged
            elif key not in base or base.get(key) in (None, "", [], {}):
                base[key] = value
            elif key in (
                "stage", "current_stage", "work_item_stage", "watch_exit",
                "signal", "has_signal", "second_pass_queued",
                "second_pass_exhausted", "terminal_reason",
            ):
                # 显式 hints 在这些调度字段上覆盖库内低层字段。
                base[key] = value

    work_item = base.get("work_item")
    wi = work_item if isinstance(work_item, Mapping) else {}
    item_state = base.get("work_item_state")
    state_map = item_state if isinstance(item_state, Mapping) else {}

    explicit = _first_text(base, "stage_outcome", "work_item_outcome", "stage_result")
    if not explicit:
        explicit = _first_text(wi, "stage_outcome", "outcome", "stage_result")
    if not explicit:
        explicit = _first_text(state_map, "stage_outcome", "outcome", "stage_result")
    # ``outcome`` 若是结果证据（verified/impact）或阶段产出别名也可直接识别。
    if not explicit:
        raw_outcome = base.get("outcome") or wi.get("outcome") or state_map.get("outcome")
        if isinstance(raw_outcome, str) and normalize_stage_outcome(raw_outcome):
            explicit = raw_outcome
    # 调度器 WorkItem 的阶段/状态字段本身可能就是阶段产出（如 stage="gap"、
    # watch_exit="second_pass_pending"、stage="triaged" 不是产出则忽略）。
    if not explicit:
        for source in (base, wi, state_map):
            for key in ("stage", "current_stage", "work_item_stage",
                        "work_item_state", "state", "watch_exit"):
                value = source.get(key)
                if not isinstance(value, str):
                    continue
                # 纯阶段名（triage / deep / second_pass）不是阶段产出，交给原因映射。
                if normalize_stage(value) == _norm(value):
                    continue
                if normalize_stage_outcome(value):
                    explicit = value
                    break
            if explicit:
                break

    inferred_stage = infer_stage(base, stage=stage)
    if not inferred_stage:
        inferred_stage = infer_stage(wi, stage=stage)

    reason = ""
    for source in (base, wi, state_map):
        reason = _first_text(
            source, "terminal_reason", "reason", "yield_reason", "gap_reason")
        if reason:
            break
    watch_exit = ""
    for source in (base, wi, state_map):
        watch_exit = _first_text(source, "watch_exit", "watch_reason")
        if watch_exit:
            break
    status = _first_text(base, "status") or _first_text(wi, "status")

    queued = _as_bool(base.get("second_pass_queued"))
    if queued is None:
        queued = _as_bool(base.get("second_pass_pending"))
    if queued is None:
        queued = _as_bool(wi.get("second_pass_queued"))
    exhausted = _as_bool(base.get("second_pass_exhausted"))
    if exhausted is None:
        exhausted = _as_bool(wi.get("second_pass_exhausted"))
    if exhausted is None:
        state_text = _norm(state_map.get("state") or base.get("work_item_state"))
        exhausted = state_text in ("second_pass_exhausted", "exhausted")
    if exhausted is not True:
        attempts_raw = base.get("second_pass_attempts") or wi.get("second_pass_attempts")
        max_raw = base.get("second_pass_max_attempts") or wi.get("second_pass_max_attempts")
        try:
            exhausted = bool(attempts_raw and max_raw
                             and int(attempts_raw) >= int(max_raw))
        except (TypeError, ValueError):
            exhausted = False
    if exhausted is None:
        exhausted = False

    hard_stop = bool(
        _as_bool(base.get("hard_stop")) or _as_bool(base.get("hard_stop_reached"))
        or _as_bool(wi.get("hard_stop"))
    )
    if not reason and not watch_exit:
        budget_flag = _as_bool(base.get("budget_exhausted"))
        if budget_flag is None:
            budget_flag = _as_bool(wi.get("budget_exhausted"))
        if budget_flag:
            reason = "budget_exhausted"
        infra_flag = _as_bool(base.get("infra_failed"))
        if infra_flag is None:
            infra_flag = _as_bool(wi.get("infra_failed"))
        if infra_flag:
            reason = "target_unhealthy"

    evidence: list[Any] = []
    if outcomes:
        if isinstance(outcomes, (str, bytes, Mapping)):
            evidence.append(outcomes)
        elif isinstance(outcomes, Iterable):
            evidence.extend(outcomes)
        else:
            evidence.append(outcomes)
    if base.get("evidence_outcomes"):
        evidence.append(base.get("evidence_outcomes"))
    for key in ("outcome_status", "outcome_statuses", "outcomes"):
        if base.get(key):
            evidence.append(base.get(key))
    if wi.get("outcome_status"):
        evidence.append(wi.get("outcome_status"))

    out = resolve_stage_outcome(
        reason,
        stage=inferred_stage,
        status=status,
        evidence_outcomes=evidence,
        stage_outcome=explicit,
        has_signal=_signal_present(base) if ("signal" in base or "has_signal" in base) else None,
        watch_exit=watch_exit,
        attempts=int(base.get("deep_attempts") or wi.get("deep_attempts") or 0)
        if str(base.get("deep_attempts") or wi.get("deep_attempts") or "").isdigit() else 0,
        second_pass_queued=bool(queued),
        second_pass_exhausted=bool(exhausted),
        hard_stop=hard_stop,
    )
    if not out and default:
        return normalize_stage_outcome(default) or default
    return out


#: 兼容别名。
stage_outcome_from_task = stage_outcome_for_task
stage_outcome_for_work_item = stage_outcome_for_task
resolve_task_stage_outcome = resolve_stage_outcome
stage_outcome_from_reason = resolve_stage_outcome
terminal_reason_to_stage_outcome = resolve_stage_outcome
stage_bucket = stage_outcome_bucket


# --------------------------------------------------------------------------- #
# 汇总 / 指标
# --------------------------------------------------------------------------- #
def _row_outcome(row: Any) -> str:
    if isinstance(row, str):
        normalized = normalize_stage_outcome(row)
        if normalized:
            return normalized
        # 允许直接传低层原因字符串（yield_time / triage_no_signal / target_unhealthy）。
        return resolve_stage_outcome(row)
    if isinstance(row, Mapping):
        raw = row.get("stage_outcome", row.get("outcome", ""))
        if ((not raw) and ("stage" in row or "watch_exit" in row)) or (
                "terminal_reason" in row or "status" in row):
            return stage_outcome_for_task(row)
        return normalize_stage_outcome(raw)
    raw = getattr(row, "stage_outcome", "")
    if raw:
        return normalize_stage_outcome(raw)
    return ""


def summarize_stage_outcomes(rows: Iterable[Any] | Mapping[str, Any] | None) -> dict[str, Any]:
    """汇总阶段产出：计数、分账桶、比率。

    ``rows`` 可为阶段产出字符串、任务/记录映射、或 ``{task_id: outcome}`` 映射。
    返回的 ``counts`` 覆盖全部 ``STAGE_OUTCOMES``（缺失为 0），``buckets`` 覆盖全部
    ``STAGE_BUCKETS``。比率按 total 计算（total=0 时为 0.0）。
    """
    items: list[Any]
    if rows is None:
        items = []
    elif isinstance(rows, Mapping):
        items = list(rows.values())
    elif isinstance(rows, (str, bytes)):
        items = [rows]
    else:
        items = list(rows)

    counts: dict[str, int] = {name: 0 for name in STAGE_OUTCOMES}
    buckets: dict[str, int] = {name: 0 for name in STAGE_BUCKETS}
    for row in items:
        outcome = _row_outcome(row)
        if outcome in counts:
            counts[outcome] += 1
        buckets[stage_outcome_bucket(outcome)] = buckets.get(
            stage_outcome_bucket(outcome), 0) + 1
    total = len(items)

    def rate(n: int) -> float:
        return round(n / total, 4) if total else 0.0

    def count_bucket(name: str) -> int:
        return int(buckets.get(name, 0))

    return {
        "total": total,
        "counts": counts,
        "buckets": buckets,
        "yield_count": count_bucket("yield"),
        "no_signal_count": count_bucket("no_signal"),
        "infra_count": count_bucket("infra"),
        "capability_gap_count": count_bucket("capability_gap"),
        "resolved_count": count_bucket("resolved"),
        "in_progress_count": count_bucket("in_progress"),
        "yield_rate": rate(count_bucket("yield")),
        "no_signal_rate": rate(count_bucket("no_signal")),
        "infra_failure_rate": rate(count_bucket("infra")),
        "capability_gap_rate": rate(count_bucket("capability_gap")),
        "resolved_rate": rate(count_bucket("resolved")),
    }


__all__ = [
    "STAGE_OUTCOMES",
    "STAGE_BUCKETS",
    "STAGE_OUTCOME_BUCKETS",
    "STAGE_OUTCOME_LABELS",
    "STAGE_BUCKET_LABELS",
    "RESOLVED_STAGE_OUTCOMES",
    "YIELD_STAGE_OUTCOMES",
    "NO_SIGNAL_STAGE_OUTCOMES",
    "INFRA_STAGE_OUTCOMES",
    "GAP_STAGE_OUTCOMES",
    "STAGE_NAMES",
    "INFRA_REASONS",
    "NO_SIGNAL_REASONS",
    "INTERRUPTED_REASONS",
    "YIELD_REASONS",
    "WINDOW_REASONS",
    "SOLVED_REASONS",
    "STOP_OR_GAP_REASONS",
    "NON_TERMINAL_STATUSES",
    "TERMINAL_REASON_TO_STAGE",
    "REASON_TO_STAGE_OUTCOME",
    "normalize_stage",
    "normalize_stage_outcome",
    "describe_stage_outcome",
    "stage_outcome_bucket",
    "stage_failure_class",
    "is_resolved_outcome",
    "is_yield_outcome",
    "is_no_signal_outcome",
    "is_infra_outcome",
    "is_gap_outcome",
    "is_capability_failure",
    "infer_stage",
    "resolve_stage_outcome",
    "stage_outcome_for_task",
    "stage_outcome_from_task",
    "stage_outcome_for_work_item",
    "resolve_task_stage_outcome",
    "stage_outcome_from_reason",
    "terminal_reason_to_stage_outcome",
    "stage_bucket",
    "summarize_stage_outcomes",
]
