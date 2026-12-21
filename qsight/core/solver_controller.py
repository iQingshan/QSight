"""统一 Task Solver Controller（docs/342）。

旧的 planner 上下文是**拼盘**：题面假设、世界状态、世界推理、单一主线、假设引擎、
负证据/源码清单各自往 prompt 里贴一块，彼此不共享"这一轮到底该做哪一步"。
本模块把同一任务每轮 planner tick 编排成**一条决策流水线**，产出**一个带类型的下一步**：

    分析题面/假设  →  构建世界状态 + 前提推理  →  唯一主线 / 自动换假设（硬闸门）
        →  选定 next action（主线步骤或证据探针）  →  前置条件 + oracle 预期
        →  通过既有 API 回写 negative / source / evidence  →  逐任务持久化

设计约束（与全仓一致）：

* **只编排既有模块，不复制它们**：``brief_hypotheses`` / ``hypothesis_engine`` /
  ``world_state`` / ``world_reasoner`` / ``exploit_builder`` / ``negative_evidence`` /
  ``source_first`` 仍是唯一事实来源；任何一步失败都降级，不阻塞 planner。
* **单一主线**：永远只走 ``exploit_builder.planner_round`` 那一条主线；自动换假设
  由控制器在**硬闸门允许**时切换 ``auto_recover`` 开关后交由它完成，保证 mainline
  仍然唯一。
* **硬闸门**：阶段预算（recon → exploit → verify → wrapup）与自动换线预算（次数 /
  冷却）是硬上限 —— 预算耗尽后控制器**不会**再给出阶段外动作，也不会再自动换线，
  并会在 ``gates`` 里明确写出「被哪条闸门拦下、当前用量/上限」。
* **通用**：不包含任何题号、域名、路径或题型特判；所有判断来自题面分析、世界状态、
  主线/假设账本和负证据。
* **可持久化**：状态存 ``settings`` 表 ``task.solver_controller.<task_id>``，
  只保存计数器与最近动作（有界），重启/续跑后继续同一任务的状态机。

对外入口：

* :func:`tick` —— 跑一次控制器 tick，返回 :class:`SolverTick`（含 ``action``）。
* :func:`render` / :func:`render_context` —— 把 tick / 持久化状态渲染成 planner 提示块。
* :func:`record_negative` / :func:`record_source` / :func:`record_evidence` /
  :func:`ingest_results` —— 通过既有 API 回写负证据、源码观察与主线证据。
* :class:`SolverController` —— 绑定 store/task_id 的薄门面。
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import hashlib
import json
import os
import re
from typing import Any, Iterable, Literal, Mapping, Sequence, TypedDict

from qsight.core import hooks as _hooks

SCHEMA_VERSION = 1
SETTING_KEY = "task.solver_controller.{task_id}"
ACTIVITY_TITLE = "Task Solver Controller"
SOURCE_TAG = "solver_controller"

# --------------------------------------------------------------------------- #
# 阶段与动作类型（typed）
# --------------------------------------------------------------------------- #
STAGE_RECON = "recon"
STAGE_EXPLOIT = "exploit"
STAGE_VERIFY = "verify"
STAGE_WRAPUP = "wrapup"
STAGE_ORDER: tuple[str, ...] = (STAGE_RECON, STAGE_EXPLOIT, STAGE_VERIFY, STAGE_WRAPUP)
STAGES = STAGE_ORDER

ACTION_MAINLINE_STEP = "mainline_step"
ACTION_EVIDENCE_PROBE = "evidence_probe"
ACTION_START_MAINLINE = "start_mainline"
ACTION_WRAPUP = "wrapup"
ACTION_NONE = "none"
ACTION_KINDS: tuple[str, ...] = (
    ACTION_MAINLINE_STEP, ACTION_EVIDENCE_PROBE, ACTION_START_MAINLINE,
    ACTION_WRAPUP, ACTION_NONE,
)

GATE_STAGE_BUDGET = "stage_budget"
GATE_PROBE_BUDGET = "probe_budget"
GATE_AUTO_SWITCH = "auto_switch"
GATE_TOTAL_TICKS = "total_ticks"

#: 每阶段允许的 tick 数（硬上限）。默认给足正常任务空间；可用 config/env/settings 覆盖。
DEFAULT_STAGE_BUDGET: dict[str, int] = {
    STAGE_RECON: 4,
    STAGE_EXPLOIT: 40,
    STAGE_VERIFY: 12,
    STAGE_WRAPUP: 1,
}
#: 每阶段允许的 evidence_probe 数（硬上限）；0 表示该阶段不允许取证探针。
DEFAULT_PROBE_BUDGET: dict[str, int] = {
    STAGE_RECON: 0,
    STAGE_EXPLOIT: 2,
    STAGE_VERIFY: 4,
    STAGE_WRAPUP: 0,
}
DEFAULT_MAX_TICKS = 60
DEFAULT_MAX_AUTO_SWITCHES = 4
DEFAULT_MIN_TICKS_BETWEEN_SWITCHES = 2

MAX_HISTORY = 24
MAX_TRIED_PROBES = 80
MAX_INGESTED = 120
MAX_TEXT = 400
_WRAPUP_STAGE_REASONS = {"stage_budget_exhausted", "max_ticks", "probe_budget_exhausted",
                         "mainline_closed", "no_probe_candidates", "negative_evidence",
                         "convergence_ready"}

ActionKind = Literal["mainline_step", "evidence_probe", "start_mainline", "wrapup", "none"]
StageName = Literal["recon", "exploit", "verify", "wrapup"]


class Precondition(TypedDict, total=False):
    """动作前置条件：``satisfied=None`` 表示未声明/未知（不阻断，只提示执行前确认）。"""

    id: str
    kind: str
    label: str
    detail: str
    satisfied: bool | None
    remedy: str
    source: str


class OracleExpectation(TypedDict, total=False):
    """oracle 预期：不仅写"预期什么"，也写"什么算否证"与判据来源。"""

    kind: str
    expectation: str
    positive: str
    negative: str
    criterion: str
    fail_criterion: str
    expected_evidence: str
    hypothesis_id: str
    source: str
    requires_observation: bool


class NextAction(TypedDict, total=False):
    """控制器的**类型化下一步**。``kind``（别名 ``type``）是判别字段。

    * ``mainline_step``：执行/新建单一主线的当前步骤（``step_id``/``needs_step``）。
    * ``evidence_probe``：主线无可用步骤/阶段只允许取证时，做一次最小证据探针。
    * ``start_mainline``：主线不存在（planner_round 未能建线时的兜底）。
    * ``wrapup``：阶段预算耗尽/主线关闭/探针候选耗尽 → 收口写证据与结论。
    * ``none``：无动作（不应在正常 tick 出现）。
    """

    type: str
    kind: str
    source: str
    reason: str
    action: str
    summary: str
    goal: str
    hypothesis: str
    hypothesis_id: str
    mainline_id: str
    step_id: str
    needs_step: bool
    technique: str
    priority: int
    preconditions: list[Precondition]
    unmet_preconditions: list[Precondition]
    oracle: OracleExpectation
    intent: dict[str, Any]
    probe: dict[str, Any]
    suggested_step: dict[str, Any]
    # docs/350 §6.2：通用信号 → 首选/回退能力工具（纯建议；worker 端按实际绑定过滤）。
    preferred_tool: str
    fallback_tool: str
    tool_signal: str
    tool_reason: str


class GateResult(TypedDict, total=False):
    gate: str
    allowed: bool
    reason: str
    used: int
    max: int
    remaining: int


class SolverTick(TypedDict, total=False):
    version: int
    task_id: str
    tick: int
    at: str
    stage: str
    previous_stage: str
    stage_advanced: bool
    stage_reason: str
    stage_ticks: dict[str, int]
    stage_budget: dict[str, int]
    probe_budget: dict[str, int]
    action: NextAction
    next_action: NextAction
    mainline: dict[str, Any]
    mainline_round: dict[str, Any] | None
    auto_switch: dict[str, Any]
    gates: list[GateResult]
    analysis: dict[str, Any]
    records: dict[str, int]
    persisted: bool
    errors: list[str]


class ControllerState(TypedDict, total=False):
    version: int
    task_id: str
    ticks: int
    stage: str
    stage_ticks: dict[str, int]
    stage_probes: dict[str, int]
    total_probes: int
    auto_switches: int
    last_auto_switch_tick: int
    auto_recover_managed: bool
    auto_recover_policy_captured: bool
    user_auto_recover: bool
    last_auto_recover_set: bool
    tried_probes: list[str]
    last_action: dict[str, Any] | None
    last_gates: list[dict[str, Any]]
    last_tick: dict[str, Any] | None
    history: list[dict[str, Any]]
    records: dict[str, int]
    ingested: list[str]
    gates_denied: dict[str, int]
    created_at: str
    updated_at: str


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def _now_iso() -> str:
    try:
        from qsight.db.base import now as _db_now

        return str(_db_now())
    except Exception:                                          # noqa: BLE001
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clip_text(value: Any, limit: int = MAX_TEXT) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text[:limit] if len(text) > limit else text


def _fingerprint(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip().lower())[:200]


def _lock_for(store: Any, tid: str) -> asyncio.Lock:
    key = (id(store) if store is not None else 0, tid)
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}


def state_key(task_id: Any) -> str:
    return SETTING_KEY.format(task_id=str(task_id or "").strip())


# --------------------------------------------------------------------------- #
# 配置
# --------------------------------------------------------------------------- #
def _merge_budget(base: Mapping[str, Any], extra: Any) -> dict[str, int]:
    out = {str(k): max(0, _as_int(v, 0)) for k, v in base.items()}
    if isinstance(extra, Mapping):
        for k, v in extra.items():
            if str(k) in out:
                out[str(k)] = max(0, _as_int(v, 0))
    return out


def _env_json(name: str) -> Any:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:                                          # noqa: BLE001
        return None


def _env_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def resolve_config(settings: Any = None, overrides: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """合并默认值 → env → settings → overrides，返回有界的控制器配置。

    可覆盖键：``stage_budget`` / ``probe_budget``（dict）、``max_ticks``、
    ``max_auto_switches``、``min_ticks_between_switches``。
    env：``QS_SOLVER_STAGE_BUDGET``（JSON）、``QS_SOLVER_PROBE_BUDGET``（JSON）、
    ``QS_SOLVER_MAX_TICKS``、``QS_SOLVER_MAX_AUTO_SWITCHES``、
    ``QS_SOLVER_MIN_TICKS_BETWEEN_SWITCHES``。
    settings 同名属性（``solver_stage_budget`` 等）若存在也生效。
    """
    cfg: dict[str, Any] = {
        "stage_budget": dict(DEFAULT_STAGE_BUDGET),
        "probe_budget": dict(DEFAULT_PROBE_BUDGET),
        "max_ticks": DEFAULT_MAX_TICKS,
        "max_auto_switches": DEFAULT_MAX_AUTO_SWITCHES,
        "min_ticks_between_switches": DEFAULT_MIN_TICKS_BETWEEN_SWITCHES,
    }
    # env
    env_stage = _env_json("QS_SOLVER_STAGE_BUDGET")
    if isinstance(env_stage, Mapping):
        cfg["stage_budget"] = _merge_budget(cfg["stage_budget"], env_stage)
    env_probe = _env_json("QS_SOLVER_PROBE_BUDGET")
    if isinstance(env_probe, Mapping):
        cfg["probe_budget"] = _merge_budget(cfg["probe_budget"], env_probe)
    for key, env_name in (
        ("max_ticks", "QS_SOLVER_MAX_TICKS"),
        ("max_auto_switches", "QS_SOLVER_MAX_AUTO_SWITCHES"),
        ("min_ticks_between_switches", "QS_SOLVER_MIN_TICKS_BETWEEN_SWITCHES"),
    ):
        val = _env_int(env_name)
        if val is not None:
            cfg[key] = max(0, val)
    # settings
    if settings is not None:
        st_stage = getattr(settings, "solver_stage_budget", None)
        if isinstance(st_stage, Mapping):
            cfg["stage_budget"] = _merge_budget(cfg["stage_budget"], st_stage)
        st_probe = getattr(settings, "solver_probe_budget", None)
        if isinstance(st_probe, Mapping):
            cfg["probe_budget"] = _merge_budget(cfg["probe_budget"], st_probe)
        for key in ("max_ticks", "max_auto_switches", "min_ticks_between_switches"):
            val = getattr(settings, f"solver_{key}", None)
            if val is not None:
                cfg[key] = max(0, _as_int(val, cfg[key]))
    # explicit overrides
    if isinstance(overrides, Mapping):
        if isinstance(overrides.get("stage_budget"), Mapping):
            cfg["stage_budget"] = _merge_budget(cfg["stage_budget"], overrides["stage_budget"])
        if isinstance(overrides.get("probe_budget"), Mapping):
            cfg["probe_budget"] = _merge_budget(cfg["probe_budget"], overrides["probe_budget"])
        for key in ("max_ticks", "max_auto_switches", "min_ticks_between_switches"):
            if overrides.get(key) is not None:
                cfg[key] = max(0, _as_int(overrides[key], cfg[key]))
    return cfg


# --------------------------------------------------------------------------- #
# 持久化状态
# --------------------------------------------------------------------------- #
def _empty_state(task_id: str = "") -> dict[str, Any]:
    ts = _now_iso()
    return {
        "version": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "ticks": 0,
        "stage": "",
        "stage_ticks": {s: 0 for s in STAGE_ORDER},
        "stage_probes": {s: 0 for s in STAGE_ORDER},
        "total_probes": 0,
        "auto_switches": 0,
        "last_auto_switch_tick": 0,
        "auto_recover_managed": True,
        "auto_recover_policy_captured": False,
        "user_auto_recover": True,
        "last_auto_recover_set": False,
        "tried_probes": [],
        "last_action": None,
        "last_gates": [],
        "last_tick": None,
        "history": [],
        "records": {"negative": 0, "source": 0, "evidence": 0},
        "ingested": [],
        "gates_denied": {"stage_budget": 0, "probe_budget": 0, "auto_switch": 0},
        "created_at": ts,
        "updated_at": ts,
    }


def _coerce_state(raw: Any, task_id: str = "") -> dict[str, Any]:
    base = _empty_state(task_id)
    if not isinstance(raw, Mapping):
        return base
    for key, val in raw.items():
        if key not in base:
            continue
        if key in ("stage_ticks", "stage_probes", "records", "gates_denied") and isinstance(val, Mapping):
            for k, v in val.items():
                if k in base[key]:
                    base[key][k] = max(0, _as_int(v, 0)) if key != "records" else max(0, _as_int(v, 0))
        elif key in ("tried_probes", "ingested", "history"):
            if isinstance(val, list):
                base[key] = list(val)
        elif key in ("last_action", "last_tick"):
            base[key] = copy.deepcopy(val) if isinstance(val, Mapping) else None
        elif key == "last_gates":
            base[key] = [dict(g) for g in val if isinstance(g, Mapping)] if isinstance(val, list) else []
        elif isinstance(val, bool):
            base[key] = val
        elif isinstance(val, int):
            base[key] = max(0, val) if key in ("ticks", "auto_switches", "last_auto_switch_tick",
                                               "total_probes") else val
        elif isinstance(val, str):
            base[key] = val
    # 有界化
    base["tried_probes"] = [str(x) for x in base["tried_probes"]][-MAX_TRIED_PROBES:]
    base["ingested"] = [str(x) for x in base["ingested"]][-MAX_INGESTED:]
    base["history"] = [dict(x) for x in base["history"] if isinstance(x, Mapping)][-MAX_HISTORY:]
    if base["stage"] not in STAGE_ORDER:
        base["stage"] = ""
    return base


async def load_state(store: Any, task_id: Any) -> dict[str, Any]:
    """读取本任务的控制器状态（缺失字段补齐；不写库）。"""
    tid = str(task_id or "").strip()
    raw = None
    with contextlib.suppress(Exception):
        raw = await store.get_setting(state_key(tid), {})
    return _coerce_state(raw, tid)


async def save_state(store: Any, task_id: Any, state: Mapping[str, Any]) -> dict[str, Any]:
    """持久化控制器状态（有界、JSON 安全）。"""
    tid = str(task_id or "").strip()
    doc = _coerce_state(state, tid)
    doc["updated_at"] = _now_iso()
    await store.set_setting(state_key(tid), doc)
    return doc


async def reset_state(store: Any, task_id: Any) -> dict[str, Any]:
    """重置本任务的控制器状态（测试/运维用）。"""
    tid = str(task_id or "").strip()
    fresh = _empty_state(tid)
    await store.set_setting(state_key(tid), fresh)
    return fresh


# --------------------------------------------------------------------------- #
# 文本/前置条件/oracle 组装
# --------------------------------------------------------------------------- #
def _parse_precondition_text(text: Any) -> list[Precondition]:
    """把 exploit_builder 的 ``✔网络可达｜✘已识别服务`` 文本拆成结构化前置条件。"""
    raw = str(text or "").strip()
    if not raw:
        return []
    parts = [p.strip() for p in re.split(r"[｜|]", raw) if p.strip()]
    out: list[Precondition] = []
    for i, part in enumerate(parts[:8]):
        satisfied: bool | None = None
        detail = part
        if part[:1] in ("✔", "✓"):
            satisfied = True
            detail = part[1:].strip()
        elif part[:1] in ("✘", "✗"):
            satisfied = False
            detail = part[1:].strip()
        out.append({
            "id": f"pre-{i + 1}", "kind": "precondition",
            "detail": _clip_text(detail, 240), "satisfied": satisfied,
            "source": "exploit_builder",
        })
    return out


def _preconditions_from_engine(hyp: Mapping[str, Any]) -> list[Precondition]:
    out: list[Precondition] = []
    for i, p in enumerate(hyp.get("preconditions") or []):
        if not isinstance(p, Mapping):
            continue
        token = str(p.get("token") or f"pre-{i + 1}")
        out.append({
            "id": token, "kind": token,
            "label": _clip_text(p.get("text") or "", 160),
            "detail": _clip_text(p.get("text") or token, 240),
            "satisfied": bool(p.get("met")),
            "source": str(p.get("evidence") or "hypothesis_engine") or "hypothesis_engine",
        })
    return out


def _preconditions_from_world(action: Mapping[str, Any]) -> list[Precondition]:
    out: list[Precondition] = []
    for p in action.get("preconditions") or []:
        if not isinstance(p, Mapping):
            continue
        out.append({
            "id": str(p.get("kind") or "precondition"),
            "kind": str(p.get("kind") or "precondition"),
            "label": _clip_text(p.get("label") or "", 160),
            "detail": _clip_text(p.get("detail") or p.get("label") or "", 240),
            "satisfied": bool(p.get("satisfied")),
            "remedy": _clip_text(p.get("remedy") or "", 200),
            "source": "world_reasoner",
        })
    return out


def _precondition_line(preconditions: Sequence[Mapping[str, Any]]) -> str:
    bits: list[str] = []
    for p in preconditions or []:
        mark = "✔" if p.get("satisfied") is True else ("✘" if p.get("satisfied") is False else "?")
        detail = str(p.get("detail") or p.get("label") or p.get("kind") or "").strip()
        if detail:
            bits.append(f"{mark}{detail}")
    return "｜".join(bits)[:600]


def _oracle(
    kind: str,
    *,
    expectation: Any = "",
    positive: Any = "",
    negative: Any = "",
    criterion: Any = "",
    fail_criterion: Any = "",
    expected_evidence: Any = "",
    hypothesis_id: Any = "",
    source: Any = "",
) -> OracleExpectation:
    exp = _clip_text(expectation or expected_evidence or criterion or "本轮动作必须产出可复现的观测证据", 420)
    pos = _clip_text(positive or exp, 420)
    neg = _clip_text(
        negative or fail_criterion
        or "未观察到预期信号（状态/长度/字段无差异、明确被拒绝或结果不可复现）→ 该方向/假设不成立",
        320,
    )
    return {
        "kind": kind,
        "expectation": exp,
        "positive": pos,
        "negative": neg,
        "criterion": _clip_text(criterion or exp, 420),
        "fail_criterion": _clip_text(fail_criterion or neg, 320),
        "expected_evidence": _clip_text(expected_evidence or exp, 420),
        "hypothesis_id": str(hypothesis_id or ""),
        "source": str(source or SOURCE_TAG),
        "requires_observation": True,
    }


def _intent_hint(action_text: Any, oracle: Mapping[str, Any], technique: Any = "") -> dict[str, Any]:
    return {
        "summary": _clip_text(action_text, 200),
        "done_when": _clip_text(oracle.get("expectation") or oracle.get("criterion") or "", 200),
        "technique": _clip_text(technique, 60),
    }


# --------------------------------------------------------------------------- #
# 候选（证据探针 / 主线第一步）选择
# --------------------------------------------------------------------------- #
def _collect_probe_candidates(
    *,
    bh_doc: Mapping[str, Any],
    he_doc: Mapping[str, Any],
    he_next: Mapping[str, Any],
    wr_plan: Mapping[str, Any],
    goal: str = "",
    gap_candidates: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """按优先级汇总未验证候选：he_next → brief 动作 → 世界可行动作 → HE 活跃假设。

    每个候选都带：``action`` / ``hypothesis`` / ``expected`` / ``negative`` /
    ``preconditions`` / ``source`` / ``technique`` / ``priority``（以及可选 host/port/endpoint）。
    """
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(
        text: Any,
        *,
        hypothesis: Any = "",
        hypothesis_id: Any = "",
        expected: Any = "",
        negative: Any = "",
        preconditions: Any = None,
        source: str = "",
        kind: str = "",
        technique: Any = "",
        priority: int = 0,
        host: Any = "",
        port: Any = 0,
        endpoint: Any = "",
        fail_criterion: Any = "",
        gap_intent: Mapping[str, Any] | None = None,
    ) -> None:
        action_text = _clip_text(text, 300)
        if not action_text:
            return
        fp = _fingerprint(action_text)
        if fp in seen:
            return
        seen.add(fp)
        candidates.append({
            "action": action_text,
            "hypothesis": _clip_text(hypothesis, 260),
            "hypothesis_id": str(hypothesis_id or ""),
            "expected": _clip_text(expected, 420),
            "negative": _clip_text(negative, 320),
            "fail_criterion": _clip_text(fail_criterion, 320),
            "preconditions": list(preconditions or []),
            "source": source or SOURCE_TAG,
            "kind": kind or "candidate",
            "technique": _clip_text(technique, 60),
            "priority": int(priority or 0),
            "host": str(host or ""),
            "port": _as_int(port, 0),
            "endpoint": str(endpoint or ""),
            "gap_intent": dict(gap_intent) if isinstance(gap_intent, Mapping) else {},
        })

    he_hyps = [h for h in (he_doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    he_by_id = {str(h.get("id") or ""): h for h in he_hyps}
    bh_hyps = [h for h in (bh_doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    bh_by_id = {str(h.get("id") or ""): h for h in bh_hyps}

    # 1) 假设引擎的显式下一步（最贴近当前主线；unblock/precondition 时用其完整动作文本）
    if isinstance(he_next, Mapping) and str(he_next.get("kind") or "") not in ("followup", ""):
        hid = str(he_next.get("hypothesis_id") or "")
        h = he_by_id.get(hid, {})
        minimal = str(he_next.get("minimal_test") or h.get("minimal_test") or "").strip()
        text = (str(he_next.get("action") or "").strip()
                if str(he_next.get("kind") or "") in ("precondition", "unblock") else minimal)
        text = text or minimal or str(he_next.get("action") or "")
        expected = str(h.get("success_criterion") or "").strip() or (
            f"观察到与假设一致的可复现证据：{_clip_text(h.get('hypothesis') or text, 120)}"
        )
        add(
            text,
            hypothesis=h.get("hypothesis") or "",
            hypothesis_id=hid,
            expected=expected,
            negative=str(he_next.get("fail_criterion") or h.get("fail_criterion") or ""),
            fail_criterion=str(he_next.get("fail_criterion") or h.get("fail_criterion") or ""),
            preconditions=_preconditions_from_engine(h) if h else [],
            source="hypothesis_engine.next_action",
            kind=f"he_{str(he_next.get('kind') or 'next')}",
            technique=h.get("class") or he_next.get("class") or "",
            priority=1000,
        )

    # 2) 题面假设动作（brief_hypotheses）：最具体、离题面线索最近，优先于自动路由。
    for h in bh_hyps:
        if str(h.get("role") or "attack") == "guard":
            continue
        for a in h.get("actions") or []:
            if not isinstance(a, Mapping):
                continue
            add(
                a.get("action") or a.get("summary") or a.get("short") or "",
                hypothesis=h.get("summary") or h.get("hypothesis") or "",
                hypothesis_id=str(h.get("id") or ""),
                expected=a.get("criterion") or h.get("criterion") or "",
                negative="未观察到题面假设要求的判据证据（结果与假设不一致）→ 该方向暂不成立",
                source="brief_hypotheses",
                kind=str(a.get("key") or "brief_action"),
                technique=a.get("tactic") or h.get("tactic") or "",
                priority=900 + int(h.get("priority") or 0),
            )

    # 3) 世界前提推理：已满足前提（available）的动作优先；未被负证据拦截的 unmet 也可作为预备探针。
    actions = [a for a in (wr_plan.get("actions") or []) if isinstance(a, Mapping)]
    ordered = ([a for a in actions if a.get("available") and not a.get("blocked")]
               + [a for a in actions if not a.get("available") and not a.get("blocked")])
    for a in ordered:
        text = a.get("action") or a.get("detail") or ""
        hid = str(a.get("hypothesis") or "")
        bh = bh_by_id.get(hid)
        crit = ""
        if bh:
            for act in bh.get("actions") or []:
                if isinstance(act, Mapping) and str(act.get("id") or "") == str(a.get("id") or ""):
                    crit = str(act.get("criterion") or "")
                    break
            crit = crit or str(bh.get("criterion") or "")
        if not crit:
            if str(a.get("kind") or "") == "route":
                crit = ("请求返回可判定的状态码/长度/字段（与已知基线可区分）；"
                        "或明确 401/403/404 并记下所需身份")
            else:
                crit = f"动作产生可判定差异/新增事实：{_clip_text(text, 140)}"
        hyp_text = (bh.get("summary") or bh.get("hypothesis") or "") if bh else hid
        add(
            text,
            hypothesis=hyp_text,
            hypothesis_id=hid if bh else "",
            expected=crit,
            negative=("未观察到可判定差异/新增事实（状态/长度/字段与基线无差异、"
                      "明确被拒绝且无所需身份信息）"),
            preconditions=_preconditions_from_world(a),
            source="world_reasoner",
            kind=str(a.get("kind") or "world_action"),
            technique=(bh.get("tactic") if bh else "") or "",
            priority=850 if a.get("available") else 450,
            host=a.get("host") or "",
            port=a.get("port") or 0,
            endpoint=a.get("path") or a.get("url") or "",
        )

    # 4) 假设引擎的活跃假设（new/probing，按 priority/rank 顺序），作为取证/补前置的后备。
    for h in he_hyps:
        if str(h.get("role") or "attack") == "guard":
            continue
        if str(h.get("status") or "new") not in ("new", "probing"):
            continue
        hyp_text = str(h.get("hypothesis") or "")
        add(
            h.get("minimal_test") or "",
            hypothesis=hyp_text,
            hypothesis_id=h.get("id") or "",
            expected=str(h.get("success_criterion") or "").strip() or (
                f"观察到与假设一致的可复现证据：{_clip_text(hyp_text, 120)}"
            ),
            negative=str(h.get("fail_criterion") or ""),
            fail_criterion=str(h.get("fail_criterion") or ""),
            preconditions=_preconditions_from_engine(h),
            source="hypothesis_engine",
            kind="hypothesis",
            technique=h.get("class") or "",
            priority=300 + int(h.get("priority") or 0),
        )

    # 5) 兜底：假设引擎候选（priority 排序，含 precondition/expected_evidence 文本）。
    for c in (he_doc.get("recovery_candidates") or []):
        if not isinstance(c, Mapping):
            continue
        if not c.get("expected_evidence") and not c.get("action"):
            continue
        add(
            c.get("action") or "",
            hypothesis=c.get("hypothesis") or "",
            hypothesis_id=c.get("id") or "",
            expected=c.get("expected_evidence") or "",
            negative="未观察到预期证据 → 该候选不成立",
            preconditions=_parse_precondition_text(c.get("precondition") or ""),
            source="hypothesis_engine.recovery",
            kind="recovery_candidate",
            technique=c.get("class") or "",
            priority=int(c.get("priority") or 0),
        )

    # 6) docs/357 P1：缺口驱动 Intent 候选（低优先级后备带 120..290，排在既有来源之后）。
    for gc in gap_candidates or ():
        if not isinstance(gc, Mapping):
            continue
        add(
            gc.get("action") or "",
            hypothesis=gc.get("hypothesis") or "",
            hypothesis_id=gc.get("hypothesis_id") or "",
            expected=gc.get("expected") or gc.get("expected_evidence") or "",
            negative=gc.get("negative") or gc.get("failure_closure") or "",
            fail_criterion=gc.get("fail_criterion") or gc.get("failure_closure") or "",
            preconditions=gc.get("preconditions") or [],
            source=gc.get("source") or "gap_intent",
            kind=gc.get("kind") or "gap_intent",
            technique=gc.get("technique") or "",
            priority=int(gc.get("priority") or 0),
            gap_intent=gc.get("gap_intent") if isinstance(gc.get("gap_intent"), Mapping) else None,
        )

    candidates.sort(key=lambda c: -int(c.get("priority") or 0))
    return candidates


async def _negative_gate(store: Any, tid: str, cand: Mapping[str, Any]) -> dict[str, Any]:
    """用负证据台账评估候选（既有 API）：只有 closed 方向且覆盖完整才拦。"""
    from qsight.core import negative_evidence as _ne

    payload: dict[str, Any] = {
        "direction": cand.get("action") or "",
        "hypothesis": cand.get("hypothesis") or "",
    }
    if cand.get("hypothesis_id"):
        # 负证据可按 candidate_id（= 假设引擎 id）精准拦截某条假设方向。
        payload["candidate_id"] = str(cand.get("hypothesis_id") or "")
    host = str(cand.get("host") or "").strip()
    if host:
        payload["host"] = host
        payload["port"] = _as_int(cand.get("port"), 0) or None
        endpoint = str(cand.get("endpoint") or "").strip()
        if endpoint:
            payload["endpoints"] = [endpoint]
    try:
        res = await _ne.evaluate_candidate(store, tid, payload)
        return dict(res) if isinstance(res, Mapping) else {}
    except Exception:                                          # noqa: BLE001
        return {}


async def _pick_probe(
    store: Any,
    tid: str,
    *,
    bh_doc: Mapping[str, Any],
    he_doc: Mapping[str, Any],
    he_next: Mapping[str, Any],
    wr_plan: Mapping[str, Any],
    state: Mapping[str, Any],
    current_step_action: str = "",
    goal: str = "",
    gap_candidates: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], str]:
    """从候选里选第一条：未尝试过、未被 closed 负证据拦截的探针。"""
    candidates = _collect_probe_candidates(
        bh_doc=bh_doc, he_doc=he_doc, he_next=he_next, wr_plan=wr_plan, goal=goal,
        gap_candidates=gap_candidates)
    tried = {str(x) for x in (state.get("tried_probes") or [])}
    untried = [c for c in candidates if _fingerprint(c["action"]) not in tried]
    if not untried:
        return None, [], ("probes_exhausted" if candidates else "no_probe_candidates")
    step_fp = _fingerprint(current_step_action) if current_step_action else ""
    preferred = [c for c in untried if not step_fp or _fingerprint(c["action"]) != step_fp]
    ordered = preferred + [c for c in untried if c not in preferred]
    blocked: list[dict[str, Any]] = []
    for cand in ordered:
        neg = await _negative_gate(store, tid, cand)
        if neg.get("blocked"):
            blocked.append({
                "action": _clip_text(cand["action"], 140),
                "reason": _clip_text(neg.get("reason") or "negative_evidence", 160),
                "by": [str(x) for x in (neg.get("by") or [])][:5],
                "uncovered_hypotheses": [str(x) for x in (neg.get("uncovered_hypotheses") or [])][:3],
            })
            continue
        return cand, blocked, "ok"
    if blocked:
        return None, blocked, "negative_evidence"
    return None, [], "no_probe_candidates"


def _candidate_action(
    cand: Mapping[str, Any],
    *,
    kind: str,
    mainline_id: str = "",
    hypothesis: str = "",
    reason: str = "",
) -> dict[str, Any]:
    """把候选包装成 typed ``NextAction``。"""
    preconds = [dict(p) for p in (cand.get("preconditions") or []) if isinstance(p, Mapping)]
    unmet = [p for p in preconds if p.get("satisfied") is False]
    exp = cand.get("expected") or cand.get("negative") or "可判定差异/新增事实"
    oracle = _oracle(
        kind,
        expectation=exp,
        positive=cand.get("expected") or "",
        negative=cand.get("negative") or "",
        fail_criterion=cand.get("fail_criterion") or cand.get("negative") or "",
        hypothesis_id=cand.get("hypothesis_id") or "",
        source=cand.get("source") or SOURCE_TAG,
    )
    action = {
        "type": kind,
        "kind": kind,
        "source": cand.get("source") or SOURCE_TAG,
        "reason": _clip_text(reason or cand.get("kind") or "", 300),
        "action": cand["action"],
        "summary": _clip_text(cand["action"], 200),
        "hypothesis": cand.get("hypothesis") or hypothesis or "",
        "hypothesis_id": cand.get("hypothesis_id") or "",
        "mainline_id": mainline_id,
        "step_id": "",
        "technique": cand.get("technique") or "",
        "priority": int(cand.get("priority") or 0),
        "preconditions": preconds,
        "unmet_preconditions": unmet,
        "oracle": oracle,
        "intent": _intent_hint(cand["action"], oracle, cand.get("technique") or ""),
    }
    gap_meta = cand.get("gap_intent")
    if isinstance(gap_meta, Mapping) and gap_meta:
        action["gap_intent"] = dict(gap_meta)
        action["gap_type"] = str(gap_meta.get("gap_type") or "")
    return action


def _oracle_fallback_action(
    event: Mapping[str, Any],
    *,
    mainline: Mapping[str, Any],
    stage: str = "",
) -> dict[str, Any]:
    """Turn an oracle_fallback event into a typed evidence-probe NextAction.

    Used by the solver when Oracle Auto exhausted every configured mode without
    separation: the next step is to switch oracle type (or, after the bounded
    budget, to move to the next hypothesis after a block), never to repeat the
    same payload or bypass ``oracle_gate``.
    """
    na = event.get("next_action") if isinstance(event.get("next_action"), Mapping) else {}
    kind = str(na.get("kind") or "")
    action_text = str(na.get("action") or "").strip() or (
        "换 oracle 类型/假设后重新做正/负对照；oracle_gate 未放行前不得批量提取")
    ml_hyp = str(mainline.get("current_hypothesis") or "")
    hid = str(na.get("hypothesis_id") or event.get("hypothesis_id") or "")
    hyp = str(na.get("hypothesis") or event.get("hypothesis") or "") or ml_hyp
    expected = ("换用新 oracle 类型或新假设后重新建立正/负重复对照：正对照命中、负对照不命中且重复一致，"
                "才允许 oracle_gate 放行；或该假设被否证/切换。")
    negative = "新 oracle 仍不稳定或无法区分 → 立即停止重复并记录；不得绕过 oracle_gate 批量提取。"
    cand = {
        "action": action_text,
        "hypothesis": hyp,
        "hypothesis_id": hid,
        "expected": expected,
        "negative": negative,
        "fail_criterion": "正/负对照仍无法稳定分离，或新 oracle 不可用 → 停止该 oracle/判据并换假设。",
        "preconditions": [],
        "source": "oracle_fallback",
        "kind": f"oracle_{kind or 'fallback'}",
        "technique": "oracle",
        "priority": 2000,
    }
    action = _candidate_action(
        cand, kind=ACTION_EVIDENCE_PROBE,
        mainline_id=str(mainline.get("id") or ""),
        hypothesis=hyp,
        reason=f"Oracle Auto 不稳定（{kind or 'fallback'}）→ 自动换 oracle 类型/阻塞假设后的下一步")
    action["source"] = "oracle_fallback"
    action["oracle"] = _oracle(
        "oracle_fallback", expectation=expected, positive=expected,
        negative=negative, fail_criterion=cand["fail_criterion"],
        hypothesis_id=hid, source="oracle_fallback")
    try:
        action["oracle_fallback"] = {
            "event_id": event.get("id"),
            "kind": kind,
            "next_action": {k: v for k, v in na.items() if k not in ("suggestions",)},
            "fallback_type": str(na.get("fallback_type") or ""),
            "hypothesis_id": hid,
            "blocked": bool(na.get("blocked")),
            "fingerprint": str(event.get("fingerprint") or ""),
            "stage": str(stage or ""),
            "gate_bypassed": False,
            "oracle_gate_open": False,
        }
    except Exception:                                            # noqa: BLE001
        pass
    return action


# --------------------------------------------------------------------------- #
# 动作组装
# --------------------------------------------------------------------------- #
def _mainline_step_action(
    na: Mapping[str, Any],
    ml: Mapping[str, Any],
    *,
    he_doc: Mapping[str, Any] | None = None,
    needs_step: bool = False,
) -> dict[str, Any]:
    step = na.get("step") if isinstance(na.get("step"), Mapping) else {}
    step_id = str(na.get("step_id") or step.get("id") or "")
    text = str(na.get("action") or step.get("action") or "").strip()
    expected = str(na.get("expected_evidence") or step.get("expected_evidence") or "").strip()
    precondition_text = str(na.get("precondition") or step.get("precondition") or "").strip()
    hyp = str(ml.get("current_hypothesis") or "")
    preconds = _parse_precondition_text(precondition_text)
    if not preconds:
        if needs_step:
            preconds = [{
                "id": "mainline_step_missing", "kind": "mainline_step",
                "detail": "主线尚无步骤：先用 add_step 写入 precondition/action/expected_evidence",
                "satisfied": False, "source": "exploit_builder",
            }]
        else:
            preconds = [{
                "id": "mainline_step_ready", "kind": "mainline_step",
                "detail": f"主线步骤 {step_id or '?'} 可执行；执行前确认身份/会话/入口前提仍成立",
                "satisfied": None, "source": "exploit_builder",
            }]
    unmet = [p for p in preconds if p.get("satisfied") is False]
    if not expected:
        expected = "得到可复现的观测证据（请求+响应/状态变化/数据），或明确否证当前假设"
    oracle = _oracle(
        "mainline_step", expectation=expected, positive=expected,
        negative="未观察到该步骤的预期证据，或出现相反结果 → 该步骤失败/当前假设需修正",
        hypothesis_id="", source="exploit_builder.next_action",
    )
    action = {
        "type": ACTION_MAINLINE_STEP,
        "kind": ACTION_MAINLINE_STEP,
        "source": "exploit_builder.next_action",
        "reason": ("当前主线无步骤 → 用最高价值假设生成第一步并 add_step"
                   if needs_step else str(na.get("reason") or "current_step")),
        "action": _clip_text(text or "执行当前主线步骤", 300),
        "summary": _clip_text(text or "执行当前主线步骤", 200),
        "hypothesis": hyp,
        "hypothesis_id": "",
        "mainline_id": str(ml.get("id") or na.get("mainline_id") or ""),
        "step_id": "" if needs_step else step_id,
        "needs_step": bool(needs_step),
        "technique": "",
        "priority": 100,
        "preconditions": preconds,
        "unmet_preconditions": unmet,
        "oracle": oracle,
        "intent": _intent_hint(text or "执行当前主线步骤", oracle),
    }
    return action


def _wrapup_action(
    ml: Mapping[str, Any] | None,
    *,
    reason: str,
    goal: str = "",
    hypothesis: str = "",
) -> dict[str, Any]:
    hyp = str((ml or {}).get("current_hypothesis") or hypothesis or "")
    text = ("收口：汇总已确认证据与未决卡点，写结论/报告并引用 finding id 与请求+响应证据；"
            "不再开新的主线步骤或证据探针")
    oracle = _oracle(
        "wrapup",
        expectation=("已证明目标/已交付证据齐备；结论报告覆盖已确认发现与未决卡点，"
                     "无可证新结果时显式写明卡点"),
        positive="结论/报告落盘且引用真实证据；未决项写明卡点与所需前置",
        negative="无证据仍宣称完成，或继续重复已封闭方向",
        source=SOURCE_TAG,
    )
    preconds: list[Precondition] = [{
        "id": "wrapup_gate", "kind": "wrapup",
        "detail": f"阶段/预算硬闸门已收束（{reason or 'wrapup'}）：只允许收口与记录证据",
        "satisfied": True, "source": SOURCE_TAG,
    }]
    return {
        "type": ACTION_WRAPUP,
        "kind": ACTION_WRAPUP,
        "source": SOURCE_TAG,
        "reason": _clip_text(reason or "wrapup", 160),
        "action": text,
        "summary": "收口：写结论/报告与未决卡点",
        "hypothesis": hyp,
        "hypothesis_id": "",
        "mainline_id": str((ml or {}).get("id") or ""),
        "step_id": "",
        "technique": "",
        "priority": 200,
        "preconditions": preconds,
        "unmet_preconditions": [],
        "oracle": oracle,
        "intent": _intent_hint(text, oracle),
    }


def _start_mainline_action(goal: str, hypothesis: str = "") -> dict[str, Any]:
    oracle = _oracle(
        "start_mainline",
        expectation="建立唯一主线（goal + current_hypothesis）并写入可执行步骤",
        positive="exploit_builder 主线存在且唯一，当前步骤明确",
        negative="仍无主线（无法受控推进）",
        source=SOURCE_TAG,
    )
    text = "start_mainline(goal=当前目标, current_hypothesis=最高优先假设)，随后 add_step 写下最小可判定步骤"
    return {
        "type": ACTION_START_MAINLINE,
        "kind": ACTION_START_MAINLINE,
        "source": SOURCE_TAG,
        "reason": "no_mainline",
        "action": text,
        "summary": "建立唯一主线与第一步",
        "hypothesis": hypothesis or "",
        "hypothesis_id": "",
        "mainline_id": "",
        "step_id": "",
        "technique": "",
        "priority": 150,
        "preconditions": [{
            "id": "goal_known", "kind": "goal", "detail": "本任务目标/范围已知",
            "satisfied": bool(goal), "source": SOURCE_TAG,
        }],
        "unmet_preconditions": [],
        "oracle": oracle,
        "intent": _intent_hint(text, oracle),
    }


def _same_action(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    return _fingerprint(a.get("action")) == _fingerprint(b.get("action"))


# --------------------------------------------------------------------------- #
# 自动换线策略（硬闸门）
# --------------------------------------------------------------------------- #
def _capture_auto_policy(state: dict[str, Any], ad: Mapping[str, Any], mainline: Any) -> None:
    """首次观察/检测外部改动，决定 auto_recover 是控制器托管还是用户显式配置。"""
    if not mainline:
        return
    configured = bool(ad.get("configured"))
    cur = bool(ad.get("auto_recover", False))
    if not state.get("auto_recover_policy_captured"):
        if configured:
            state["auto_recover_managed"] = False
            state["user_auto_recover"] = cur
        else:
            state["auto_recover_managed"] = True
            state["user_auto_recover"] = True
        state["last_auto_recover_set"] = cur
        state["auto_recover_policy_captured"] = True
        return
    # 已托管期间用户改了 auto_recover → 之后尊重用户显式选择
    if state.get("auto_recover_managed") and configured and cur != bool(state.get("last_auto_recover_set")):
        state["auto_recover_managed"] = False
        state["user_auto_recover"] = cur


def _auto_switch_gate(
    state: Mapping[str, Any],
    cfg: Mapping[str, Any],
    *,
    tick: int,
    stage: str,
    mainline: Any,
) -> dict[str, Any]:
    """自动换假设的硬闸门：次数上限 + 冷却 + 阶段限制 + 用户显式禁用。

    ``allowed`` 只表示"本轮允许 planner_round 在停滞/阻塞时自动换假设"；
    实际是否换线由 ``exploit_builder.planner_round`` 在 tick 后决定。
    """
    used = _as_int(state.get("auto_switches"), 0)
    max_sw = _as_int(cfg.get("max_auto_switches"), DEFAULT_MAX_AUTO_SWITCHES)
    last = _as_int(state.get("last_auto_switch_tick"), 0)
    cooldown = _as_int(cfg.get("min_ticks_between_switches"), DEFAULT_MIN_TICKS_BETWEEN_SWITCHES)
    managed = bool(state.get("auto_recover_managed", True))
    user_auto = bool(state.get("user_auto_recover", True))
    status = str((mainline or {}).get("status") or "") if isinstance(mainline, Mapping) else ""
    if not managed and not user_auto:
        allowed, reason = False, "disabled_by_config"
    elif not isinstance(mainline, Mapping):
        allowed, reason = False, "no_mainline"
    elif status == "closed":
        allowed, reason = False, "mainline_closed"
    elif stage != STAGE_EXPLOIT:
        allowed, reason = False, "stage_gate"
    elif used >= max_sw:
        allowed, reason = False, "budget_exhausted"
    elif last and tick - last < cooldown:
        allowed, reason = False, "cooldown"
    else:
        allowed, reason = True, "allowed"
    return {
        "gate": GATE_AUTO_SWITCH,
        "allowed": bool(allowed),
        "reason": reason,
        "used": used,
        "max": max_sw,
        "remaining": max(0, max_sw - used),
        "cooldown": cooldown,
        "last_tick": last,
        "stage": stage,
    }


def _advanced_stage_once(
    stage: str,
    state: Mapping[str, Any],
    cfg: Mapping[str, Any],
    *,
    mainline: Any,
    next_action: Mapping[str, Any],
) -> tuple[str, str] | None:
    """阶段预算驱动的确定性推进（只前进，不回退）。"""
    status = str((mainline or {}).get("status") or "") if isinstance(mainline, Mapping) else ""
    stage_ticks = state.get("stage_ticks") or {}
    stage_probes = state.get("stage_probes") or {}
    if stage == STAGE_RECON:
        budget = _as_int((cfg.get("stage_budget") or {}).get(STAGE_RECON), 0)
        if status == "active" and str((next_action or {}).get("kind") or "") == "step":
            return STAGE_EXPLOIT, "mainline_step_ready"
        if _as_int(stage_ticks.get(STAGE_RECON), 0) >= budget:
            return STAGE_EXPLOIT, "stage_budget_exhausted"
    elif stage == STAGE_EXPLOIT:
        budget = _as_int((cfg.get("stage_budget") or {}).get(STAGE_EXPLOIT), 0)
        if status == "closed":
            return STAGE_WRAPUP, "mainline_closed"
        if _as_int(stage_ticks.get(STAGE_EXPLOIT), 0) >= budget:
            return STAGE_VERIFY, "stage_budget_exhausted"
    elif stage == STAGE_VERIFY:
        budget = _as_int((cfg.get("stage_budget") or {}).get(STAGE_VERIFY), 0)
        probe_budget = _as_int((cfg.get("probe_budget") or {}).get(STAGE_VERIFY), 0)
        if status == "closed":
            return STAGE_WRAPUP, "mainline_closed"
        if _as_int(stage_ticks.get(STAGE_VERIFY), 0) >= budget:
            return STAGE_WRAPUP, "stage_budget_exhausted"
        if _as_int(stage_probes.get(STAGE_VERIFY), 0) >= probe_budget:
            return STAGE_WRAPUP, "probe_budget_exhausted"
    return None


# --------------------------------------------------------------------------- #
# 回写：negative / source / evidence（全部走既有 API）
# --------------------------------------------------------------------------- #
async def _bump_record(store: Any, tid: str, kind: str, delta: int = 1) -> None:
    with contextlib.suppress(Exception):
        async with _lock_for(store, tid):
            st = await load_state(store, tid)
            rec = dict(st.get("records") or {})
            rec[kind] = _as_int(rec.get(kind), 0) + int(delta)
            st["records"] = rec
            await save_state(store, tid, st)


async def _emit_evidence_event(
    store: Any,
    tid: str,
    rec: Mapping[str, Any],
    evidence: Any,
    *,
    step_id: Any = None,
    kind: str = "",
    source: str = SOURCE_TAG,
    supports: bool = True,
    note: Any = "",
) -> bool:
    """Mirror one recorded mainline evidence into the append-only event stream.

    Failure is swallowed: the event stream is an observability layer and must
    never break evidence writeback (docs/357 P2 / docs/359 P1-1).
    """
    with contextlib.suppress(Exception):
        from qsight.core import evidence_events as _eev

        entries = rec.get("evidence") if isinstance(rec.get("evidence"), list) else []
        last = entries[-1] if entries and isinstance(entries[-1], Mapping) else {}
        ev_text = str(last.get("text") or "").strip()
        if not ev_text and isinstance(evidence, str):
            ev_text = evidence.strip()
        if not ev_text:
            return False
        await _eev.evidence_added(
            store, tid, last.get("id") or 0, summary=ev_text[:600],
            source=str(source or SOURCE_TAG),
            ref=(f"step:{step_id}" if step_id else ""),
            actor="solver_controller",
            payload={"kind": str(kind or "solver_evidence"),
                     "step_id": str(step_id or ""),
                     "polarity": "support" if supports else "contradict",
                     "note": str(note or "")[:300]})
        return True
    return False


async def _refresh_runtime_views(
    store: Any,
    tid: str,
    *,
    tick: int = 0,
    evidence_summary: Mapping[str, Any] | None = None,
    evidence_context: str = "",
    reason: str = "tick",
    stage: str = "",
) -> dict[str, Any]:
    """docs/359 P1-1: make the cognition hooks durable on the real task path.

    Runs on every solver tick and after ``record_evidence``.  Each block is
    independent: one failing hook never prevents the others or the tick itself.
    """
    out: dict[str, Any] = {"reason": str(reason or "tick"), "task_id": tid}
    from qsight.core import state_keys as _sk

    # Shared signals (one collection for info_value + scenario-aware priority).
    iv_signals: dict[str, Any] | None = None
    try:
        from qsight.core import info_value as _iv_collect

        iv_signals = await _iv_collect.collect_signals(store, tid)
    except Exception:                                            # noqa: BLE001
        iv_signals = None

    # 1) information-value snapshot -> task.info_value.<tid>
    try:
        from qsight.core import info_value as _iv

        if isinstance(iv_signals, dict) and stage:
            # The tick may have just advanced the stage; make info_value use the
            # same stage as the solver's current tick instead of the persisted
            # (previous-tick) solver state.
            with contextlib.suppress(Exception):
                from qsight.core import intent_priority as _ip_pre

                iv_signals["scenario"] = await _ip_pre.detect_for_task(
                    store, tid, signals=iv_signals, stage=stage)
        doc = await _iv.snapshot(store, tid, limit=10, scenario_aware=True,
                                 signals=iv_signals) or {}
        stored = None
        with contextlib.suppress(Exception):
            stored = await store.get_setting(_sk.task_key("info_value", tid), None)
        _scen = doc.get("scenario") if isinstance(doc.get("scenario"), Mapping) else {}
        out["info_value"] = {
            "ok": bool(stored is not None or doc),
            "persisted": bool(stored is not None),
            "candidates": len(doc.get("candidates") or []),
            "gap_candidates": sum(1 for c in (doc.get("candidates") or [])
                                  if isinstance(c, Mapping) and c.get("gap_kind")),
            "gap_counts": dict(doc.get("gap_counts") or {}),
            "gap_summary": dict(doc.get("gap_summary") or {}),
            "scenario_aware": True,
            "scenario": {
                "primary": str(_scen.get("primary") or ""),
                "label": str(_scen.get("label") or ""),
                "confidence": float(_scen.get("confidence") or 0.0),
                "secondary": list(_scen.get("secondary") or [])[:3],
            },
            "top": [{
                "id": str(c.get("id") or ""),
                "text": str(c.get("text") or "")[:90],
                "priority": float(c.get("priority") or 0.0),
                "legacy_priority": (float(c.get("legacy_priority"))
                                    if c.get("legacy_priority") is not None else None),
                "scenario": str(c.get("scenario") or ""),
                "is_enumeration": bool(c.get("is_enumeration")),
            } for c in (doc.get("candidates") or [])[:3] if isinstance(c, Mapping)],
            "generated_at": str(doc.get("generated_at") or ""),
        }
    except Exception as exc:                                  # noqa: BLE001
        out["info_value"] = {"ok": False, "persisted": False,
                             "error": f"{type(exc).__name__}:{exc}"}

    # 1b) scenario-aware intent priority snapshot -> task.intent_priority.<tid>
    #     + additive write-back to open intent payload.priority (backlog pull /
    #     blackboard claim order).  Failure never blocks info_value or tick.
    try:
        from qsight.core import intent_priority as _ip

        ip_doc = await _ip.snapshot(
            store, tid, limit=8, stage=stage, signals=iv_signals,
            persist=True, apply_to_open=True) or {}
        _ip_diag = _ip.summarize_diagnostics(ip_doc)
        out["intent_priority"] = {
            "ok": not bool(ip_doc.get("error")),
            "persisted": True,
            "generated_at": str(ip_doc.get("generated_at") or ""),
            "scenario": str(_ip_diag.get("scenario") or ""),
            "scenario_label": str(_ip_diag.get("scenario_label") or ""),
            "confidence": float(_ip_diag.get("confidence") or 0.0),
            "secondary": list(_ip_diag.get("secondary") or []),
            "evidence": list(_ip_diag.get("evidence") or []),
            "counts": dict(_ip_diag.get("counts") or {}),
            "enumeration": dict(_ip_diag.get("enumeration") or {}),
            "applied": dict(_ip_diag.get("applied") or {}),
            "top": list(_ip_diag.get("top") or []),
            "error": str(ip_doc.get("error") or ""),
        }
    except Exception as exc:                                  # noqa: BLE001
        out["intent_priority"] = {"ok": False, "persisted": False,
                                  "error": f"{type(exc).__name__}:{exc}"}

    # 2) append-only evidence events + projections -> task.evidence_events.*
    try:
        from qsight.core import evidence_events as _eev

        ensured = await _eev.ensure_stream(store, tid) or {}
        sync = await _eev.sync_from_store(store, tid) or {}
        proj = await _eev.project(store, tid) or {}
        # docs/359 的排查口径把 planner 投影写成 task.evidence_events_planner_view.*；
        # 这里额外落一份顶层别名；docs/359 storage fix 后 settings 只放轻量投影
        # 元数据（完整 planner_view 在 evidence_event_projections 表里）。
        if isinstance(proj.get("planner_view"), Mapping):
            with contextlib.suppress(Exception):
                await store.set_setting(
                    _sk.task_key("evidence_events_planner_view_alias", tid),
                    _eev.planner_view_meta(proj["planner_view"]))
        out["evidence_events"] = {
            "ok": True,
            "created_stream": bool(ensured.get("created")),
            "appended": int(sync.get("appended") or 0),
            "event_count": int(proj.get("event_count") or 0),
            "seq": int(proj.get("seq") or 0),
        }
    except Exception as exc:                                  # noqa: BLE001
        out["evidence_events"] = {"ok": False, "error": f"{type(exc).__name__}:{exc}"}

    # 3) evidence applicability snapshot -> task.evidence_applicability.<tid>
    try:
        from qsight.core import evidence_applicability as _ea

        summary = dict(evidence_summary) if isinstance(evidence_summary, Mapping) else None
        context_text = str(evidence_context or "")
        if summary is None:
            ev = await _ea.evaluate_task(store, tid)
            summary = ev.summary()
            context_text = (_ea.render_planner_context(ev, limit=3, max_chars=480)
                            if summary.get("total") else "")
        doc = {
            "schema": 1,
            "task_id": tid,
            "generated_at": _now_iso(),
            "tick": int(tick or 0),
            "reason": str(reason or "tick"),
            "summary": summary,
            "context": context_text[:1200],
        }
        await store.set_setting(_sk.task_key("evidence_applicability", tid), doc)
        out["evidence_applicability"] = {
            "ok": True,
            "total": int(summary.get("total") or 0),
            "applicable": int(summary.get("applicable") or 0),
            "invalidated": int(summary.get("invalidated") or 0),
            "tick": int(tick or 0),
        }
    except Exception as exc:                                  # noqa: BLE001
        out["evidence_applicability"] = {
            "ok": False, "error": f"{type(exc).__name__}:{exc}"}

    # 4) docs/359 P1-2 intent churn snapshot -> task.intent_churn.<tid>
    try:
        from qsight.core import intent_churn as _ich

        churn = await _ich.snapshot(store, tid, persist=True) or {}
        out["intent_churn"] = {
            "ok": True,
            "persisted": True,
            "total_intents": int(churn.get("total_intents") or 0),
            "cancelled": int(churn.get("cancelled") or 0),
            "blocked": int(churn.get("blocked") or 0),
            "done": int(churn.get("done") or 0),
            "churn_rate": float(churn.get("churn_rate") or 0),
            "families_over_cap": len(churn.get("families_over_cap") or []),
            "retry_over_cap": len(churn.get("retry_over_cap") or []),
            "generated_at": str(churn.get("generated_at") or ""),
        }
    except Exception as exc:                                  # noqa: BLE001
        out["intent_churn"] = {"ok": False,
                               "error": f"{type(exc).__name__}:{exc}"}
    return out


async def record_negative(store: Any, task_id: Any, **kwargs: Any) -> dict[str, Any]:
    """记录一条负证据（委托 ``negative_evidence.record_negative``），并计入控制器账本。"""
    from qsight.core import negative_evidence as _ne

    tid = str(task_id or "").strip()
    kwargs.setdefault("source", SOURCE_TAG)
    rec = await _ne.record_negative(store, tid, **kwargs)
    await _bump_record(store, tid, "negative")
    return rec if isinstance(rec, dict) else {"record": rec}


async def record_source(
    store: Any,
    task_id: Any,
    *,
    ref: Any = "",
    note: Any = "",
    kind: str = "observation",
    item_id: Any = "",
    file: Any = "",
    line: Any = 0,
    end_line: Any = 0,
    evidence: Any = "",
    intent_id: Any = 0,
    as_fact: bool = False,
    writeback: bool = True,
    source: str = SOURCE_TAG,
) -> dict[str, Any]:
    """记录源码观察 / proof ref（委托 ``source_first.record_*``），并计入控制器账本。"""
    from qsight.core import source_first as _sf

    tid = str(task_id or "").strip()
    if str(kind or "").lower() in ("proof", "proof_ref", "proof-ref"):
        rec = await _sf.record_proof_ref(
            store, tid, ref=ref, note=note, file=file, line=line, end_line=end_line,
            item_id=item_id, evidence=evidence, source=source, intent_id=intent_id,
            writeback=writeback)
    else:
        rec = await _sf.record_observation(
            store, tid, ref=ref, note=note, item_id=item_id, file=file, line=line,
            end_line=end_line, kind=kind or "observation", source=source, as_fact=as_fact,
            intent_id=intent_id, writeback=writeback)
    await _bump_record(store, tid, "source")
    return rec if isinstance(rec, dict) else {"record": rec}


async def record_evidence(
    store: Any,
    task_id: Any,
    evidence: Any = "",
    step_id: Any = None,
    *,
    kind: str = "",
    source: str = SOURCE_TAG,
    supports: bool = True,
    note: Any = "",
    data: Any = None,
) -> dict[str, Any]:
    """记录主线证据（委托 ``exploit_builder.record_evidence``），并计入控制器账本。"""
    from qsight.core import exploit_builder as _eb

    tid = str(task_id or "").strip()
    pub = await _eb.record_evidence(
        store, tid, evidence, step_id, kind=kind or "", source=source or SOURCE_TAG,
        supports=bool(supports), note=note or "", data=data)
    await _bump_record(store, tid, "evidence")
    rec = pub if isinstance(pub, dict) else {"mainline": pub}
    # docs/357 P2：控制器记录的证据同步写入 append-only 事件流（失败不影响返回值）。
    await _emit_evidence_event(store, tid, rec, evidence, step_id=step_id, kind=kind,
                               source=source, supports=bool(supports), note=note)
    # docs/359 P1-1：记录证据后立即刷新 info_value / 事件投影 / 适用性快照。
    with contextlib.suppress(Exception):
        _st = await load_state(store, tid)
        await _refresh_runtime_views(
            store, tid, reason="record_evidence",
            stage=str((_st or {}).get("stage") or ""))
    return rec


def _scope_fields_from(result: Mapping[str, Any], se: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("target", "host", "port", "endpoints", "params", "methods", "identities",
                "dimensions", "required_dimensions", "required_endpoints", "required_params",
                "required_methods", "required_identities"):
        val = se.get(key) if se.get(key) not in (None, "") else result.get(key)
        if val not in (None, "", [], ()):
            out[key] = val
    return out


def _iter_items(value: Any) -> list[Any]:
    if value is None or value == "":
        return []
    if isinstance(value, (str, Mapping)):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [x for x in value if x is not None]
    return []


async def _ingest_results(
    store: Any,
    tid: str,
    results: Any,
    state: dict[str, Any],
    *,
    source: str = "collect",
) -> dict[str, Any]:
    """把 worker 结果经既有 API 回写 negative/source/evidence（幂等；不抛异常）。

    识别字段（全部可选，保持与 worker ``results`` 兼容）：

    * ``self_eval.refuted`` / ``self_eval.negative_evidence`` / ``negative_evidence``
      → ``negative_evidence.record_negative``；
    * ``source_refs`` / ``source_observations`` / ``observations`` / ``source_proof_refs``
      → ``source_first.record_observation`` / ``record_proof_ref``；
    * ``self_eval.evidence``（完成时）或顶层 ``evidence`` → ``exploit_builder.record_evidence``。
    """
    from qsight.core import exploit_builder as _eb
    from qsight.core import negative_evidence as _ne
    from qsight.core import source_first as _sf

    out: dict[str, Any] = {"processed": 0, "skipped": 0, "negative": [], "source": [],
                           "evidence": [], "errors": []}
    items = _iter_items(results)
    ingested = [str(x) for x in (state.get("ingested") or [])]
    records = dict(state.get("records") or {"negative": 0, "source": 0, "evidence": 0})

    def _bump(kind: str) -> None:
        records[kind] = _as_int(records.get(kind), 0) + 1

    for raw in items:
        if not isinstance(raw, Mapping):
            continue
        result = dict(raw)
        se = result.get("self_eval") if isinstance(result.get("self_eval"), Mapping) else {}
        ev_text = str(result.get("evidence") or se.get("evidence") or "").strip()
        refuted = str(se.get("refuted") or result.get("refuted") or "").strip()
        key_src = "|".join([
            str(result.get("intent_id") or ""), str(result.get("terminal") or ""),
            ev_text, refuted,
            json.dumps(_iter_items(result.get("source_refs")), ensure_ascii=False, sort_keys=True,
                       default=str),
        ])
        key = hashlib.sha1(key_src.encode("utf-8")).hexdigest()[:16]
        if key in ingested:
            out["skipped"] += 1
            continue
        had_error = False
        attempted = False
        scope = _scope_fields_from(result, se)

        # ---- negative ----
        neg_items: list[Any] = []
        if refuted:
            neg_items.append({"conclusion": refuted, "direction": refuted,
                              "candidate_id": se.get("candidate_id") or result.get("candidate_id") or "",
                              "confidence": se.get("confidence", 0.5)})
        neg_items.extend(_iter_items(result.get("negative_evidence")))
        neg_items.extend(_iter_items(se.get("negative_evidence")))
        for neg in neg_items:
            payload: dict[str, Any] = dict(scope)
            if isinstance(neg, Mapping):
                for k in ("direction", "conclusion", "candidate_id", "attempts", "repetitions",
                          "confidence", "dimensions", "hypotheses", "uncovered", "endpoints",
                          "params", "methods", "identities", "host", "port", "target"):
                    if neg.get(k) not in (None, "", [], ()):
                        payload[k] = neg[k]
            else:
                payload.setdefault("conclusion", str(neg))
            if not payload.get("conclusion") and not payload.get("direction"):
                continue
            attempted = True
            try:
                rec = await _ne.record_negative(
                    store, tid, source=source, metadata={"intent_id": result.get("intent_id"),
                                                         "terminal": result.get("terminal")},
                    **payload)
                _bump("negative")
                out["negative"].append({
                    "id": (rec or {}).get("id") if isinstance(rec, Mapping) else "",
                    "direction": _clip_text(payload.get("direction") or payload.get("conclusion"), 120),
                })
            except Exception as exc:                           # noqa: BLE001
                had_error = True
                out["errors"].append(f"negative:{type(exc).__name__}:{exc}")

        # ---- evidence ----
        terminal = str(result.get("terminal") or "").strip().lower()
        done = bool(se.get("done", terminal == "completed"))
        if ev_text and (done or terminal in ("completed", "done")):
            attempted = True
            try:
                step_id = result.get("step_id") if "step_id" in result else None
                pub = await _eb.record_evidence(
                    store, tid, ev_text[:1200], step_id=step_id, kind="worker_evidence",
                    source=source, supports=not bool(refuted),
                    note=_clip_text(se.get("oracle") or "", 300),
                    data={"intent_id": result.get("intent_id"),
                          "terminal": result.get("terminal")})
                await _emit_evidence_event(
                    store, tid, pub if isinstance(pub, Mapping) else {}, ev_text[:1200],
                    step_id=step_id, kind="worker_evidence", source=source,
                    supports=not bool(refuted), note=_clip_text(se.get("oracle") or "", 300))
                _bump("evidence")
                out["evidence"].append({
                    "intent_id": result.get("intent_id"),
                    "text": _clip_text(ev_text, 120),
                })
            except Exception as exc:                           # noqa: BLE001
                had_error = True
                out["errors"].append(f"evidence:{type(exc).__name__}:{exc}")

        # ---- source ----
        source_items: list[Any] = []
        for field in ("source_refs", "source_observations", "observations"):
            source_items.extend(_iter_items(result.get(field)))
            source_items.extend(_iter_items(se.get(field)))
        for item in source_items:
            ref = ""
            note = ev_text
            kind = "observation"
            item_id = ""
            if isinstance(item, Mapping):
                ref = str(item.get("ref") or item.get("file") or item.get("path") or "").strip()
                note = str(item.get("note") or item.get("evidence") or ev_text or "").strip()
                kind = str(item.get("kind") or "observation")
                item_id = str(item.get("item_id") or "")
            else:
                ref = str(item or "").strip()
            if not ref:
                continue
            attempted = True
            try:
                if kind.lower() in ("proof", "proof_ref", "proof-ref"):
                    await _sf.record_proof_ref(
                        store, tid, ref=ref, note=note[:800], item_id=item_id,
                        intent_id=_as_int(result.get("intent_id"), 0), writeback=True,
                        source=source)
                else:
                    await _sf.record_observation(
                        store, tid, ref=ref, note=note[:800], kind=kind or "observation",
                        item_id=item_id, intent_id=_as_int(result.get("intent_id"), 0),
                        writeback=True, source=source)
                _bump("source")
                out["source"].append({"ref": _clip_text(ref, 120), "kind": kind})
            except Exception as exc:                           # noqa: BLE001
                had_error = True
                out["errors"].append(f"source:{type(exc).__name__}:{exc}")
        for item in _iter_items(result.get("source_proof_refs")):
            ref = ""
            note = ev_text
            item_id = ""
            if isinstance(item, Mapping):
                ref = str(item.get("ref") or item.get("file") or "").strip()
                note = str(item.get("note") or item.get("evidence") or ev_text or "").strip()
                item_id = str(item.get("item_id") or "")
            else:
                ref = str(item or "").strip()
            if not ref:
                continue
            attempted = True
            try:
                await _sf.record_proof_ref(
                    store, tid, ref=ref, note=note[:800], item_id=item_id,
                    intent_id=_as_int(result.get("intent_id"), 0), writeback=True,
                    source=source)
                _bump("source")
                out["source"].append({"ref": _clip_text(ref, 120), "kind": "proof_ref"})
            except Exception as exc:                           # noqa: BLE001
                had_error = True
                out["errors"].append(f"source:{type(exc).__name__}:{exc}")

        if attempted and not had_error:
            ingested.append(key)
        if attempted:
            out["processed"] += 1

    state["ingested"] = ingested[-MAX_INGESTED:]
    state["records"] = records
    return out


async def ingest_results(
    store: Any,
    task_id: Any,
    results: Any,
    *,
    source: str = "collect",
) -> dict[str, Any]:
    """批量回写 worker 结果（幂等）。任何异常都不抛，返回处理摘要。"""
    tid = str(task_id or "").strip()
    if not tid:
        return {"processed": 0, "skipped": 0, "negative": [], "source": [],
                "evidence": [], "errors": ["empty_task_id"]}
    try:
        async with _lock_for(store, tid):
            state = await load_state(store, tid)
            out = await _ingest_results(store, tid, results, state, source=source)
            await save_state(store, tid, state)
            return out
    except Exception as exc:                                  # noqa: BLE001
        return {"processed": 0, "skipped": 0, "negative": [], "source": [],
                "evidence": [], "errors": [f"{type(exc).__name__}:{exc}"]}


#: 单条结果的别名。
ingest_result = ingest_results


# --------------------------------------------------------------------------- #
# tick
# --------------------------------------------------------------------------- #
async def _brief_text(store: Any, tid: str, goal: str, scope: str, brief: Any) -> str:
    if brief:
        return _clip_text(brief, 4000)
    parts = [str(goal or "").strip(), str(scope or "").strip()]
    if not any(parts):
        with contextlib.suppress(Exception):
            row = await store.get_task(tid) or {}
            for k in ("title", "goal", "success_criteria", "scope"):
                val = row.get(k)
                if isinstance(val, (list, tuple)):
                    val = " ".join(str(x) for x in val)
                if str(val or "").strip():
                    parts.append(str(val).strip())
    return _clip_text("\n".join(p for p in parts if p), 4000)


def _empty_analysis() -> dict[str, Any]:
    return {
        "brief": {"families": [], "keys": [], "hypotheses": 0, "guards": 0, "actions": 0},
        "hypotheses": {"count": 0, "active": 0, "top": [], "next": {}, "status_counts": {}},
        "world": {"routes": 0, "services": 0, "credentials": 0, "sessions": 0, "notes": 0,
                  "available": 0, "unmet": 0, "blocked": 0, "stale_facts": 0},
        "negative": {"active": 0, "closed": 0, "invalidated": 0, "blocked_candidates": []},
        "evidence": {"total": 0, "applicable": 0, "invalidated": 0,
                     "expired": 0, "stale": 0, "conflicts": 0,
                     "by_grade": {}, "by_claim_state": {}},
        "probe_choice": {},
    }


def _summarize_analysis(
    *,
    bh_doc: Mapping[str, Any],
    he_doc: Mapping[str, Any],
    he_next: Mapping[str, Any],
    ws_snap: Mapping[str, Any],
    wr_plan: Mapping[str, Any],
    neg_summary: Mapping[str, Any],
) -> dict[str, Any]:
    out = _empty_analysis()
    out["brief"] = {
        "families": [str(x) for x in (bh_doc.get("families") or [])][:12],
        "keys": [str(x) for x in (bh_doc.get("keys") or [])][:12],
        "hypotheses": len(bh_doc.get("hypotheses") or []),
        "guards": len(bh_doc.get("guards") or []),
        "actions": len(bh_doc.get("actions") or []),
    }
    he_hyps = [h for h in (he_doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    active = [h for h in he_hyps if str(h.get("status") or "") in ("new", "probing")]
    out["hypotheses"] = {
        "count": len(he_hyps),
        "active": len(active),
        "top": [{
            "id": str(h.get("id") or ""), "class": str(h.get("class") or ""),
            "status": str(h.get("status") or ""), "priority": _as_int(h.get("priority"), 0),
            "hypothesis": _clip_text(h.get("hypothesis") or "", 120),
        } for h in he_hyps[:3]],
        "next": {
            "kind": str(he_next.get("kind") or ""),
            "hypothesis_id": str(he_next.get("hypothesis_id") or ""),
            "action": _clip_text(he_next.get("action") or "", 160),
        },
        "status_counts": dict(he_doc.get("status_counts") or {}),
    }
    out["world"] = {
        "routes": len(ws_snap.get("routes") or {}),
        "services": len(ws_snap.get("services") or {}),
        "credentials": len(ws_snap.get("credentials") or []),
        "sessions": len(ws_snap.get("sessions") or []),
        "notes": len(ws_snap.get("notes") or []),
        "available": len(wr_plan.get("available") or []),
        "unmet": len(wr_plan.get("unmet") or []),
        "blocked": len(wr_plan.get("blocked") or []),
        "stale_facts": len(wr_plan.get("stale_facts") or []),
    }
    out["negative"] = {
        "active": _as_int(neg_summary.get("active"), 0),
        "closed": len(neg_summary.get("closed") or []),
        "invalidated": _as_int(neg_summary.get("invalidated"), 0),
        "blocked_candidates": [],
    }
    return out


async def _do_tick(
    store: Any,
    tid: str,
    *,
    goal: str = "",
    scope: str = "",
    brief: Any = None,
    settings: Any = None,
    results: Any = None,
    stage: str | None = None,
    config: Mapping[str, Any] | None = None,
    source: str = "plan",
) -> dict[str, Any]:
    from qsight.core import brief_hypotheses as _bh
    from qsight.core import exploit_builder as _eb
    from qsight.core import hypothesis_engine as _he
    from qsight.core import negative_evidence as _ne
    from qsight.core import oracle_fallback as _ofb
    from qsight.core import world_reasoner as _wr
    from qsight.core import world_state as _ws

    cfg = resolve_config(settings, config)
    state = await load_state(store, tid)
    now_tick = _as_int(state.get("ticks"), 0) + 1
    at = _now_iso()
    errors: list[str] = []
    source = str(source or "plan")

    # 0) 可选：把随 tick 传入的 worker 结果先回写（幂等，collect 已回写则跳过）
    ingested_summary: dict[str, Any] = {}
    if results:
        _ing = await _hooks.safe_hook(
            store, tid, "solver_controller.ingest_results",
            module="qsight.core.solver_controller", attr="_ingest_results",
            args=(store, tid, results, state), kwargs={"source": source},
            default={}, source="qsight.core.solver_controller", kind="planner")
        if isinstance(_ing.value, dict):
            ingested_summary = _ing.value

    # 1) 题面分析 + 假设账本
    brief_text = await _brief_text(store, tid, goal, scope, brief)
    bh_doc: dict[str, Any] = {}
    try:
        bh_doc = _bh.analyze_brief(brief_text) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"brief:{type(exc).__name__}:{exc}")
    he_doc: dict[str, Any] = {}
    try:
        he_doc = await _he.sync(
            store, tid, brief=brief_text or None, goal=goal or brief_text[:400],
            scope=scope) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"hypotheses:{type(exc).__name__}:{exc}")
    he_next: dict[str, Any] = {}
    if isinstance(he_doc.get("next_action"), Mapping):
        he_next = dict(he_doc.get("next_action") or {})

    # 2) 世界状态 + 前提推理 + 负证据
    ws_snap: dict[str, Any] = {}
    try:
        ws_snap = await _ws.snapshot(store, tid) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"world_state:{type(exc).__name__}:{exc}")
    wr_plan: dict[str, Any] = {}
    try:
        wr_plan = await _wr.analyze_store(
            store, tid, brief=brief_text or None,
            hypotheses=bh_doc.get("hypotheses") or None, limit=16) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"world_reasoner:{type(exc).__name__}:{exc}")
    neg_summary: dict[str, Any] = {}
    try:
        neg_summary = await _ne.summary(store, tid) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"negative_evidence:{type(exc).__name__}:{exc}")
    # docs/357 P0：证据适用性 + 冲突（旧目标/版本/会话/过期证据失效；冲突保留双方）。
    # 只给控制器的下一步块补充一个紧凑段落，不把全量台账塞进 prompt。
    evidence_summary: dict[str, Any] = {}
    evidence_context = ""
    try:
        from qsight.core import evidence_applicability as _ea

        _ev = await _ea.evaluate_task(store, tid)
        evidence_summary = _ev.summary()
        if evidence_summary.get("total"):
            evidence_context = _ea.render_planner_context(_ev, limit=3, max_chars=480)
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"evidence_applicability:{type(exc).__name__}:{exc}")
    oracle_doc: dict[str, Any] = {}
    try:
        oracle_doc = await _ofb.load_document(store, tid) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"oracle_fallback:{type(exc).__name__}:{exc}")

    analysis = _summarize_analysis(
        bh_doc=bh_doc, he_doc=he_doc, he_next=he_next, ws_snap=ws_snap,
        wr_plan=wr_plan, neg_summary=neg_summary)
    analysis["evidence"] = evidence_summary
    # docs/359 P1-4：覆盖/验证/报告就绪信号（只读评估；只有显式配置 auto_cutoff 才允许收口）。
    convergence: dict[str, Any] = {}
    try:
        from qsight.core import task_convergence as _tconv

        convergence = await _tconv.assess_readiness(
            store, tid, settings=settings, config=config)
        with contextlib.suppress(Exception):
            await store.set_setting(_tconv.readiness_key(tid), convergence)
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"task_convergence:{type(exc).__name__}:{exc}")
    analysis["convergence"] = convergence
    _conv_goal = convergence.get("goal") if isinstance(convergence.get("goal"), Mapping) else {}
    _conv_cov = convergence.get("coverage") if isinstance(convergence.get("coverage"), Mapping) else {}
    _conv_ver = convergence.get("verified") if isinstance(convergence.get("verified"), Mapping) else {}
    _conv_rep = convergence.get("report") if isinstance(convergence.get("report"), Mapping) else {}
    convergence_brief = {
        "ready": bool(convergence.get("ready")),
        "cutoff_ready": bool(convergence.get("cutoff_ready")),
        "should_stop": bool(convergence.get("should_stop")),
        "reason": str(convergence.get("reason") or ""),
        "open_ended": bool(_conv_goal.get("open_ended")),
        "coverage": float(_conv_cov.get("coverage") or 0),
        "verified": int(_conv_ver.get("verified") or 0),
        "high_medium_verified": int(_conv_ver.get("high_medium_verified") or 0),
        "report_ready": bool(_conv_rep.get("ready")),
    }

    # 3) 主线现状（读既有 API）
    ml: dict[str, Any] | None = None
    ad: dict[str, Any] = {}
    na: dict[str, Any] = {}
    try:
        ml = await _eb.get_mainline(store, tid)
        ad = await _eb.get_adaptive(store, tid) or {}
        na = await _eb.next_action(store, tid) or {}
    except Exception as exc:                                  # noqa: BLE001
        errors.append(f"mainline_read:{type(exc).__name__}:{exc}")
        na = {}

    _capture_auto_policy(state, ad, ml)

    # 4) 阶段预解析（显式 stage → 硬上限 → 预算推进）
    prev_stage = str(state.get("stage") or (STAGE_EXPLOIT if ml else STAGE_RECON))
    if prev_stage not in STAGE_ORDER:
        prev_stage = STAGE_RECON
    stage_ = prev_stage
    stage_reason = ""
    stage_advanced = False
    if stage in STAGE_ORDER and str(stage) != stage_:
        stage_ = str(stage)
        stage_reason = "explicit"
        stage_advanced = True
    if now_tick > _as_int(cfg.get("max_ticks"), DEFAULT_MAX_TICKS) and stage_ != STAGE_WRAPUP:
        stage_ = STAGE_WRAPUP
        stage_reason = "max_ticks"
        stage_advanced = True
    for _ in range(len(STAGE_ORDER)):
        nxt = _advanced_stage_once(stage_, state, cfg, mainline=ml, next_action=na)
        if not nxt:
            break
        stage_, _why = nxt
        stage_reason = _why
        stage_advanced = True
    # 就绪且被显式允许自动收口 → 强制收口阶段；开放式目标默认 should_stop=False。
    if convergence.get("should_stop") and stage_ != STAGE_WRAPUP:
        stage_ = STAGE_WRAPUP
        stage_reason = "convergence_ready"
        stage_advanced = True

    # 5) 自动换线硬闸门 + 配置 auto_recover（只在允许时交给 planner_round）
    gate = _auto_switch_gate(state, cfg, tick=now_tick, stage=stage_, mainline=ml)
    ml_status = str((ml or {}).get("status") or "") if isinstance(ml, Mapping) else ""
    call_round = stage_ != STAGE_WRAPUP and not (isinstance(ml, Mapping) and ml_status == "closed")
    if call_round and isinstance(ml, Mapping):
        want_auto = bool(gate["allowed"]) and bool(
            state.get("auto_recover_managed", True) or state.get("user_auto_recover", True))
        cur_auto = bool(ad.get("auto_recover", False))
        try:
            if not ad.get("configured"):
                await _eb.configure_adaptive(
                    store, tid, auto_block=True, auto_recover=want_auto, role="main")
                state["auto_recover_managed"] = True
                state["auto_recover_policy_captured"] = True
                state["last_auto_recover_set"] = want_auto
            elif cur_auto != want_auto:
                await _eb.configure_adaptive(store, tid, auto_recover=want_auto, role="main")
                state["last_auto_recover_set"] = want_auto
        except Exception as exc:                              # noqa: BLE001
            errors.append(f"configure_adaptive:{type(exc).__name__}:{exc}")

    # 6) planner_round：建线 / 轮 tick / 停滞自动 block / 允许时自动 recover
    loop: dict[str, Any] | None = None
    prev_hyp = str((ml or {}).get("current_hypothesis") or "")
    if call_round:
        try:
            loop = await _eb.planner_round(
                store, tid, goal=goal or brief_text[:400], owner="main", source=source)
        except Exception as exc:                              # noqa: BLE001
            errors.append(f"planner_round:{type(exc).__name__}:{exc}")
            loop = None
    final_ml: dict[str, Any] | None = ml
    if isinstance(loop, dict):
        if isinstance(loop.get("mainline"), Mapping):
            final_ml = loop["mainline"]
        elif call_round:
            _ml_ref = await _hooks.safe_hook(
                store, tid, "solver_controller.refresh_mainline",
                module="qsight.core.exploit_builder", attr="get_mainline",
                args=(store, tid), default=None,
                source="qsight.core.exploit_builder", kind="planner")
            if isinstance(_ml_ref.value, dict):
                final_ml = _ml_ref.value
    recovered = bool(isinstance(loop, dict) and loop.get("recovered"))
    if recovered:
        state["auto_switches"] = _as_int(state.get("auto_switches"), 0) + 1
        state["last_auto_switch_tick"] = now_tick
        state["last_auto_switch"] = {
            "tick": now_tick,
            "from": _clip_text(prev_hyp, 160),
            "to": _clip_text(str((final_ml or {}).get("current_hypothesis") or ""), 160),
            "candidate_id": str(((loop or {}).get("recovery") or {}).get("candidate", {}).get("id") or ""),
            "source": str(((loop or {}).get("recovery") or {}).get("candidate", {}).get("source") or ""),
        }
    if not state.get("auto_recover_policy_captured") and isinstance(final_ml, Mapping):
        # 首次 tick 由 planner_round 新建主线并写入默认配置 → 之后归控制器托管
        state["auto_recover_managed"] = True
        state["user_auto_recover"] = True
        state["last_auto_recover_set"] = bool((loop or {}).get("auto_recover", True)) \
            if isinstance(loop, dict) else bool(ad.get("auto_recover", False))
        state["auto_recover_policy_captured"] = True

    # 刷新动作/状态（recover 后当前步骤已变化）
    final_status = str((final_ml or {}).get("status") or "") if isinstance(final_ml, Mapping) else ""
    if call_round and final_status == "blocked" and not recovered:
        # 主线刚被停滞/失败阻塞：刷新假设账本，下一步才能拿到 unblock / 最小验证候选。
        _he_ref = await _hooks.safe_hook(
            store, tid, "solver_controller.refresh_hypotheses",
            module="qsight.core.hypothesis_engine", attr="sync",
            args=(store, tid),
            kwargs={"brief": brief_text or None, "goal": goal or brief_text[:400],
                    "scope": scope},
            default=he_doc, source="qsight.core.hypothesis_engine", kind="planner")
        if isinstance(_he_ref.value, dict) and _he_ref.value:
            he_doc = _he_ref.value
        if isinstance(he_doc.get("next_action"), Mapping):
            he_next = dict(he_doc.get("next_action") or {})
            analysis["hypotheses"]["next"] = {
                "kind": str(he_next.get("kind") or ""),
                "hypothesis_id": str(he_next.get("hypothesis_id") or ""),
                "action": _clip_text(he_next.get("action") or "", 160),
            }
    if call_round:
        try:
            na = await _eb.next_action(store, tid) or {}
        except Exception:                                     # noqa: BLE001
            pass
    else:
        na = {}

    # 7) 结果阶段推进（blocked + 自动换线被硬闸门拦下 / 探针额度）
    if final_status == "closed":
        stage_ = STAGE_WRAPUP
        stage_reason = "mainline_closed"
        stage_advanced = stage_ != prev_stage
    elif stage_ == STAGE_EXPLOIT and final_status == "blocked":
        probe_used_exploit = _as_int((state.get("stage_probes") or {}).get(STAGE_EXPLOIT), 0)
        probe_cap_exploit = _as_int((cfg.get("probe_budget") or {}).get(STAGE_EXPLOIT), 0)
        if not gate["allowed"] and gate["reason"] in ("budget_exhausted", "disabled_by_config"):
            stage_ = STAGE_VERIFY
            stage_reason = f"auto_switch_{gate['reason']}"
            stage_advanced = True
        elif not gate["allowed"] and gate["reason"] == "cooldown" and probe_used_exploit >= probe_cap_exploit:
            # 换线冷却中且本轮阶段探针额度也耗尽 → 转证据阶段（更宽的 verify 探针预算）
            stage_ = STAGE_VERIFY
            stage_reason = "probe_budget_exhausted"
            stage_advanced = True
        elif gate["allowed"] and not recovered and probe_used_exploit >= probe_cap_exploit:
            stage_ = STAGE_VERIFY
            stage_reason = "auto_switch_no_candidate"
            stage_advanced = True
    elif stage_ == STAGE_EXPLOIT and not isinstance(final_ml, Mapping):
        stage_ = STAGE_RECON
        stage_reason = "no_mainline"
        stage_advanced = True
    # 进入 verify 后若探针预算为 0 / 阶段预算已满 → 直接收口
    for _ in range(len(STAGE_ORDER)):
        nxt = _advanced_stage_once(stage_, state, cfg, mainline=final_ml, next_action=na)
        if not nxt:
            break
        stage_, _why = nxt
        stage_reason = _why
        stage_advanced = True

    # 7.5) Oracle Auto 不稳定自动响应：换 oracle 类型 / 阻塞当前假设（有界 claim，避免每轮重复）
    oracle_pending: dict[str, Any] | None = None
    try:
        raw_pending = _ofb.pending_event(
            oracle_doc,
            mainline=final_ml if isinstance(final_ml, Mapping) else None,
            hypotheses=[h for h in (he_doc.get("hypotheses") or []) if isinstance(h, Mapping)])
    except Exception as exc:                                  # noqa: BLE001
        raw_pending = None
        errors.append(f"oracle_fallback_pending:{type(exc).__name__}:{exc}")
    if raw_pending is not None:
        try:
            oracle_pending = await _ofb.claim_action(
                store=store, task_id=tid, event_id=raw_pending.get("id"))
        except Exception:                                     # noqa: BLE001
            oracle_pending = None
        if oracle_pending is None:
            # Minimal stores / already-claimed events still get the read-only hint.
            oracle_pending = raw_pending
        else:
            try:
                oracle_doc = await _ofb.load_document(store, tid) or oracle_doc
            except Exception:                                 # noqa: BLE001
                pass

    # 7.7) docs/357 P1：Goal - State 缺口 → Intent（只读；低优先级后备候选 + 元数据）
    gap_plan: dict[str, Any] = {}
    gap_candidates: list[dict[str, Any]] = []
    _gap_mod: Any = None
    try:
        from qsight.core import gap_intent as _gap_mod

        gap_plan = await _gap_mod.build_plan(
            store, tid, objective=goal or brief_text[:1200],
            preloaded={
                "mainline": final_ml,
                "hypotheses": [h for h in (he_doc.get("hypotheses") or []) if isinstance(h, Mapping)],
                "world": ws_snap,
                "negatives": (neg_summary.get("groups")
                              if isinstance(neg_summary, Mapping) else []) or [],
            },
            tried=list(state.get("tried_probes") or []),
        )
        gap_candidates = _gap_mod.as_probe_candidates(gap_plan)
        analysis["gap_intent"] = _gap_mod.summarize_plan(gap_plan)
    except Exception as exc:                                  # noqa: BLE001
        gap_plan = {}
        gap_candidates = []
        analysis["gap_intent"] = {"error": f"{type(exc).__name__}: {exc}"}

    # 8) 选择下一步
    probe_meta: dict[str, Any] = {"blocked": []}
    chosen_kind = ""
    action: dict[str, Any]
    if stage_ == STAGE_WRAPUP:
        action = _wrapup_action(
            final_ml, reason=stage_reason or "wrapup",
            goal=goal, hypothesis=str(he_next.get("action") or ""))
        chosen_kind = ACTION_WRAPUP
    elif not isinstance(final_ml, Mapping):
        action = _start_mainline_action(goal or brief_text[:200], str(he_next.get("action") or ""))
        chosen_kind = ACTION_START_MAINLINE
        stage_ = STAGE_RECON
    elif final_status == "closed":
        action = _wrapup_action(final_ml, reason="mainline_closed", goal=goal)
        chosen_kind = ACTION_WRAPUP
        stage_ = STAGE_WRAPUP
    else:
        step = na.get("step") if isinstance(na.get("step"), Mapping) else {}
        current_step_action = str(step.get("action") or "")
        need_probe = (stage_ == STAGE_VERIFY) or (final_status == "blocked")
        if not need_probe:
            na_kind = str(na.get("kind") or "")
            if na_kind == "step":
                action = _mainline_step_action(na, final_ml)
                chosen_kind = ACTION_MAINLINE_STEP
            elif na_kind == "add_step":
                cand, blocked, why = await _pick_probe(
                    store, tid, bh_doc=bh_doc, he_doc=he_doc, he_next=he_next,
                    wr_plan=wr_plan, state=state, current_step_action="", goal=goal,
                    gap_candidates=gap_candidates)
                probe_meta = {"reason": why, "candidate": bool(cand), "blocked": blocked}
                if cand:
                    action = _candidate_action(
                        cand, kind=ACTION_MAINLINE_STEP,
                        mainline_id=str(final_ml.get("id") or ""),
                        hypothesis=str(final_ml.get("current_hypothesis") or ""),
                        reason=("主线还没有步骤 → 用当前最高价值方向生成第一步"
                                "（add_step）"))
                    action["needs_step"] = True
                    action["source"] = cand.get("source") or SOURCE_TAG
                    action["suggested_step"] = {
                        "action": cand["action"],
                        "precondition": _precondition_line(cand.get("preconditions") or []),
                        "expected_evidence": str(action["oracle"].get("expectation") or ""),
                    }
                    chosen_kind = ACTION_MAINLINE_STEP
                else:
                    hyp = str(final_ml.get("current_hypothesis") or "")
                    action = _mainline_step_action(
                        {"kind": "add_step", "reason": "no_step_proposal",
                         "action": f"对当前假设做最小验证：{_clip_text(hyp or goal, 140)}",
                         "expected_evidence": "得到可复现的观测证据，或明确否证当前假设"},
                        final_ml, needs_step=True)
                    action["reason"] = f"主线没有步骤，且无可用候选（{why}）"
                    chosen_kind = ACTION_MAINLINE_STEP
            elif na_kind == "blocked":
                need_probe = True
            else:
                need_probe = True
        if need_probe or not chosen_kind:
            # 本阶段证据探针额度是硬上限：exploit 额度用完 → 转 verify；verify 也满 → 收口。
            sp = state.get("stage_probes") or {}
            pb = cfg.get("probe_budget") or {}
            if stage_ == STAGE_EXPLOIT and _as_int(sp.get(STAGE_EXPLOIT), 0) >= _as_int(
                    pb.get(STAGE_EXPLOIT), 0):
                stage_ = STAGE_VERIFY
                stage_reason = "probe_budget_exhausted"
                stage_advanced = True
                sp = state.get("stage_probes") or {}
            if _as_int(sp.get(stage_), 0) >= _as_int(pb.get(stage_), 0):
                stage_ = STAGE_WRAPUP
                stage_reason = "probe_budget_exhausted"
                stage_advanced = True
                action = _wrapup_action(
                    final_ml, reason=stage_reason, goal=goal,
                    hypothesis=str(final_ml.get("current_hypothesis") or ""))
                chosen_kind = ACTION_WRAPUP
            else:
                cand, blocked, why = await _pick_probe(
                    store, tid, bh_doc=bh_doc, he_doc=he_doc, he_next=he_next,
                    wr_plan=wr_plan, state=state, current_step_action=current_step_action,
                    goal=goal, gap_candidates=gap_candidates)
                probe_meta = {"reason": why, "candidate": bool(cand), "blocked": blocked}
                if cand:
                    action = _candidate_action(
                        cand, kind=ACTION_EVIDENCE_PROBE,
                        mainline_id=str(final_ml.get("id") or ""),
                        hypothesis=str(final_ml.get("current_hypothesis") or ""),
                        reason=(
                            f"主线{'被阻塞' if final_status == 'blocked' else '当前阶段只允许取证'}"
                            f" → 选未尝试证据探针（{cand.get('source') or '?'}）"))
                    chosen_kind = ACTION_EVIDENCE_PROBE
                else:
                    if stage_ != STAGE_WRAPUP:
                        stage_ = STAGE_WRAPUP
                        stage_reason = (why if why in ("negative_evidence", "no_probe_candidates")
                                        else "probes_exhausted")
                        stage_advanced = True
                    action = _wrapup_action(
                        final_ml, reason=stage_reason, goal=goal,
                        hypothesis=str(final_ml.get("current_hypothesis") or ""))
                    chosen_kind = ACTION_WRAPUP

    # 7.8) 若本轮动作命中某条缺口 Intent（同 hypothesis_id 或动作指纹），回连 gap_intent 元数据
    if _gap_mod is not None and gap_plan and not action.get("gap_intent"):
        try:
            _match = _gap_mod.match_intent(
                gap_plan, action.get("action") or "",
                hypothesis_id=str(action.get("hypothesis_id") or ""))
            if _match:
                action["gap_intent"] = _match
        except Exception:                                      # noqa: BLE001
            pass

    # 8.5) Oracle Auto 耗尽模式仍不稳定：当前主线仍可取证时，用换 oracle 类型/换假设的
    # 下一步替换本轮动作（仍走证据探针额度；被硬闸门拦下时只附提示、不越过 wrapup）。
    oracle_override_used = False
    if (oracle_pending is not None
            and isinstance(final_ml, Mapping)
            and final_status != "closed"
            and chosen_kind != ACTION_WRAPUP):
        sp_ = state.get("stage_probes") or {}
        pb_ = cfg.get("probe_budget") or {}
        if (stage_ == STAGE_EXPLOIT
                and _as_int(sp_.get(STAGE_EXPLOIT), 0) >= _as_int(pb_.get(STAGE_EXPLOIT), 0)
                and _as_int(sp_.get(STAGE_VERIFY), 0) < _as_int(pb_.get(STAGE_VERIFY), 0)):
            stage_ = STAGE_VERIFY
            stage_reason = "oracle_fallback_probe"
            stage_advanced = True
        if (stage_ in (STAGE_EXPLOIT, STAGE_VERIFY)
                and _as_int(sp_.get(stage_), 0) < _as_int(pb_.get(stage_), 0)):
            action = _oracle_fallback_action(oracle_pending, mainline=final_ml, stage=stage_)
            chosen_kind = ACTION_EVIDENCE_PROBE
            probe_meta = {"reason": "oracle_fallback", "candidate": True, "blocked": []}
            oracle_override_used = True
    if oracle_pending is not None and not oracle_override_used:
        action = dict(action)
        action.setdefault("oracle_fallback", {
            "event_id": oracle_pending.get("id"),
            "kind": str((oracle_pending.get("next_action") or {}).get("kind") or ""),
            "next_action": dict(oracle_pending.get("next_action") or {}),
            "fallback_type": str((oracle_pending.get("next_action") or {}).get("fallback_type") or ""),
            "hypothesis_id": str(oracle_pending.get("hypothesis_id") or ""),
            "blocked": bool(oracle_pending.get("blocked")),
            "fingerprint": str(oracle_pending.get("fingerprint") or ""),
            "stage": stage_,
            "surfaced": False,
            "gate_bypassed": False,
            "oracle_gate_open": False,
        })

    analysis["probe_choice"] = probe_meta
    analysis["negative"]["blocked_candidates"] = list(probe_meta.get("blocked") or [])[:12]
    try:
        analysis["oracle_fallback"] = _ofb.summarize_document(oracle_doc)
        analysis["oracle_fallback"]["surfaced"] = {
            "event_id": (oracle_pending or {}).get("id"),
            "kind": str(((oracle_pending or {}).get("next_action") or {}).get("kind") or ""),
            "override": bool(oracle_override_used),
        }
    except Exception:                                            # noqa: BLE001
        pass

    # 8.7) 通用信号 → preferred_tool / fallback_tool（docs/350 §6.2）。
    # 只写建议，不改变动作本身；工具是否真的绑定由 worker/agents 按可用工具过滤，
    # 避免在工具缺失时强行推荐一个调不到的名字。Oracle 不稳定时强制回退 run_oracle。
    tool_rec: dict[str, Any] = {}
    try:
        from qsight.core import tool_adoption as _ta

        _unstable = bool(oracle_pending is not None) or (
            str(action.get("source") or "") == "oracle_fallback")
        if not _unstable:
            try:
                _ofb_sum = _ofb.summarize_document(oracle_doc)
                _unstable = bool(_ofb_sum.get("pending") or _ofb_sum.get("unresolved"))
            except Exception:                                      # noqa: BLE001
                _unstable = False
        _brief_signals = " ".join([
            goal or "", brief_text or "",
            str((final_ml or {}).get("goal") or ""),
            str((final_ml or {}).get("current_hypothesis") or ""),
        ])
        tool_rec = _ta.resolve_controller_recommendation(
            action, fallback_signals=_brief_signals, oracle_unstable=_unstable)
        action["preferred_tool"] = str(tool_rec.get("preferred_tool") or "")
        action["fallback_tool"] = str(tool_rec.get("fallback_tool") or "")
        if action["preferred_tool"] or action["fallback_tool"]:
            action["tool_signal"] = str(tool_rec.get("signal") or "")
            action["tool_reason"] = str(tool_rec.get("reason") or "")
        analysis["tool_adoption"] = dict(tool_rec)
    except Exception as exc:                                       # noqa: BLE001
        errors.append(f"tool_adoption:{type(exc).__name__}:{exc}")
        action.setdefault("preferred_tool", "")
        action.setdefault("fallback_tool", "")

    # docs/357 P1：无其它工具信号时，采用缺口 Intent spec 的首选工具（worker 端仍按实际绑定过滤）
    _gap_meta = action.get("gap_intent") if isinstance(action.get("gap_intent"), Mapping) else {}
    if _gap_meta and not action.get("preferred_tool") and not action.get("fallback_tool"):
        action["preferred_tool"] = str(_gap_meta.get("preferred_tool") or "")
        action["fallback_tool"] = str(_gap_meta.get("fallback_tool") or "")
        if action["preferred_tool"] or action["fallback_tool"]:
            action["tool_signal"] = "gap_intent"
            action["tool_reason"] = (
                f"缺口 `{_gap_meta.get('gap_type') or '?'}` 的 intent spec 首选工具"
                "（worker 端按实际绑定过滤，缺失回退 fallback_tool）")

    # 9) 计数器 + 账本（硬闸门后的真实用量）
    state["ticks"] = now_tick
    state["stage"] = stage_
    stage_ticks = dict(state.get("stage_ticks") or {s: 0 for s in STAGE_ORDER})
    stage_probes = dict(state.get("stage_probes") or {s: 0 for s in STAGE_ORDER})
    stage_ticks[stage_] = _as_int(stage_ticks.get(stage_), 0) + 1
    tried = [str(x) for x in (state.get("tried_probes") or [])]
    if chosen_kind == ACTION_EVIDENCE_PROBE:
        stage_probes[stage_] = _as_int(stage_probes.get(stage_), 0) + 1
        state["total_probes"] = _as_int(state.get("total_probes"), 0) + 1
        fp = _fingerprint(action.get("action"))
        if fp and fp not in tried:
            tried.append(fp)
        # 既有 API：把对应假设标成 probing（开始最小验证）。
        # 只推进 new → probing；blocked 的主线绑定假设保持 blocked（否则会丢掉"主线卡点"语义）。
        hid = str(action.get("hypothesis_id") or "")
        if hid:
            _h_status = next((
                str(h.get("status") or "") for h in (he_doc.get("hypotheses") or [])
                if isinstance(h, Mapping) and str(h.get("id") or "") == hid), "")
            if _h_status == "new":
                await _hooks.safe_hook(
                    store, tid, "solver_controller.note_probe",
                    module="qsight.core.hypothesis_engine", attr="note_probe",
                    args=(store, tid, hid),
                    kwargs={"reason": "Task Solver Controller 选择为证据探针"},
                    default=None, source="qsight.core.hypothesis_engine", kind="planner")
    state["stage_ticks"] = stage_ticks
    state["stage_probes"] = stage_probes
    state["tried_probes"] = tried[-MAX_TRIED_PROBES:]
    state["last_action"] = copy.deepcopy(action)

    # 10) 硬闸门结果（对外可见、可审计）
    stage_budget = _as_int((cfg.get("stage_budget") or {}).get(stage_), 0)
    probe_budget = _as_int((cfg.get("probe_budget") or {}).get(stage_), 0)
    used_stage = _as_int(stage_ticks.get(stage_), 0)
    used_probe = _as_int(stage_probes.get(stage_), 0)
    max_ticks = _as_int(cfg.get("max_ticks"), DEFAULT_MAX_TICKS)
    auto_switch = dict(gate)
    if auto_switch.get("reason") == "no_mainline" and isinstance(final_ml, Mapping):
        # 本轮 planner_round 刚建好主线：换线闸门按"非 exploit 阶段不允许"记录，避免误报 no_mainline。
        auto_switch["allowed"] = False
        auto_switch["reason"] = "stage_gate" if stage_ != STAGE_EXPLOIT else "allowed"
    auto_switch.update({
        "recovered": bool(recovered),
        "used": _as_int(gate.get("used"), 0) + (1 if recovered else 0),
        "used_after": _as_int(state.get("auto_switches"), 0),
        "recovered_hypothesis": _clip_text(
            str((final_ml or {}).get("current_hypothesis") or ""), 160) if recovered else "",
    })
    gates: list[dict[str, Any]] = [
        {
            # allowed = 本轮结束后该阶段是否还有下一个动作额度（False = 下一 tick 必须推进/收口）
            "gate": GATE_STAGE_BUDGET,
            "allowed": stage_ != STAGE_WRAPUP and used_stage < stage_budget,
            "reason": (_wrapup_reason(stage_reason) if stage_ == STAGE_WRAPUP
                       else ("stage_budget_exhausted" if used_stage >= stage_budget
                             else "within_budget")),
            "stage": stage_,
            "used": used_stage,
            "max": stage_budget,
            "remaining": max(0, stage_budget - used_stage),
        },
        {
            "gate": GATE_PROBE_BUDGET,
            "allowed": stage_ != STAGE_WRAPUP and used_probe < probe_budget,
            "reason": ("wrapup" if stage_ == STAGE_WRAPUP
                       else ("probe_budget_exhausted" if used_probe >= probe_budget
                             else "within_budget")),
            "stage": stage_,
            "used": used_probe,
            "max": probe_budget,
            "remaining": max(0, probe_budget - used_probe),
        },
        auto_switch,
        {
            "gate": GATE_TOTAL_TICKS,
            "allowed": now_tick < max_ticks,
            "reason": "within_budget" if now_tick < max_ticks else "max_ticks",
            "used": now_tick,
            "max": max_ticks,
            "remaining": max(0, max_ticks - now_tick),
        },
        {
            "gate": "chosen_action",
            "allowed": chosen_kind != ACTION_NONE,
            "reason": chosen_kind,
            "kind": chosen_kind,
            "stage": stage_,
        },
    ]
    state["last_gates"] = copy.deepcopy(gates)
    denied = dict(state.get("gates_denied") or {"stage_budget": 0, "probe_budget": 0, "auto_switch": 0})
    if stage_ == STAGE_WRAPUP or stage_reason in _WRAPUP_STAGE_REASONS:
        denied["stage_budget"] = _as_int(denied.get("stage_budget"), 0) + (
            1 if stage_reason in ("stage_budget_exhausted", "max_ticks") else 0)
    if chosen_kind != ACTION_EVIDENCE_PROBE and str(probe_meta.get("reason") or "") == "probes_exhausted":
        denied["probe_budget"] = _as_int(denied.get("probe_budget"), 0) + 1
    if not gate["allowed"]:
        denied["auto_switch"] = _as_int(denied.get("auto_switch"), 0) + 1
    state["gates_denied"] = denied

    # 11) 历史 + last_tick（有界；供 render_context / 续跑）
    compact_action = {
        "kind": action.get("kind"),
        "source": action.get("source"),
        "action": _clip_text(action.get("action"), 300),
        "hypothesis_id": action.get("hypothesis_id") or "",
        "step_id": action.get("step_id") or "",
        "needs_step": bool(action.get("needs_step")),
        "oracle": _clip_text((action.get("oracle") or {}).get("expectation"), 300),
        "preferred_tool": str(action.get("preferred_tool") or ""),
        "fallback_tool": str(action.get("fallback_tool") or ""),
        "tool_signal": str(action.get("tool_signal") or ""),
        "preconditions": [{
            "detail": _clip_text(p.get("detail"), 160),
            "satisfied": p.get("satisfied"),
        } for p in (action.get("preconditions") or [])[:6]],
    }
    record = {
        "tick": now_tick, "at": at, "stage": stage_, "previous_stage": prev_stage,
        "stage_advanced": bool(stage_advanced), "stage_reason": stage_reason,
        "action_kind": chosen_kind, "action_text": compact_action["action"],
        "oracle": compact_action["oracle"],
        "preferred_tool": compact_action["preferred_tool"],
        "fallback_tool": compact_action["fallback_tool"],
        "tool_signal": compact_action["tool_signal"],
        "mainline_id": str((final_ml or {}).get("id") or ""),
        "mainline_status": final_status,
        "hypothesis_id": compact_action["hypothesis_id"],
        "step_id": compact_action["step_id"],
        "recovered": bool(recovered),
        "auto_switches": _as_int(state.get("auto_switches"), 0),
        "gates": [{"gate": g.get("gate"), "allowed": g.get("allowed"),
                   "reason": g.get("reason")} for g in gates],
    }
    hist = [dict(x) for x in (state.get("history") or []) if isinstance(x, Mapping)]
    hist.append(record)
    state["history"] = hist[-MAX_HISTORY:]
    state["last_tick"] = {
        **record,
        "action": compact_action,
        "auto_switch": auto_switch,
        "preferred_tool": compact_action["preferred_tool"],
        "fallback_tool": compact_action["fallback_tool"],
        "tool_signal": compact_action["tool_signal"],
        "stage_ticks": stage_ticks,
        "stage_probes": stage_probes,
        "stage_budget": dict(cfg.get("stage_budget") or {}),
        "probe_budget": dict(cfg.get("probe_budget") or {}),
        "tried_probes": len(tried),
        "evidence": evidence_summary,
        "evidence_context": evidence_context,
        "convergence": convergence_brief,
    }
    # docs/359 P1-1：把 info_value / evidence_events / evidence_applicability
    # 真正落到 settings（每轮 tick 都刷新；单块失败不影响其它块）。
    runtime_views: dict[str, Any] = {}
    try:
        runtime_views = await _refresh_runtime_views(
            store, tid, tick=now_tick, evidence_summary=evidence_summary,
            evidence_context=evidence_context, reason="tick", stage=stage_)
    except Exception as exc:                                  # noqa: BLE001
        runtime_views = {"error": f"{type(exc).__name__}:{exc}"}
        errors.append(f"runtime_views:{type(exc).__name__}:{exc}")
    state["runtime_views"] = runtime_views
    with contextlib.suppress(Exception):
        _ip_rv = runtime_views.get("intent_priority") if isinstance(
            runtime_views.get("intent_priority"), Mapping) else {}
        state["last_tick"]["intent_priority"] = {
            "scenario": str(_ip_rv.get("scenario") or ""),
            "scenario_label": str(_ip_rv.get("scenario_label") or ""),
            "confidence": float(_ip_rv.get("confidence") or 0.0),
            "counts": dict(_ip_rv.get("counts") or {}),
            "enumeration": dict(_ip_rv.get("enumeration") or {}),
            "applied": dict(_ip_rv.get("applied") or {}),
        }
        state["scenario"] = str(_ip_rv.get("scenario") or "")
        state["last_tick"]["scenario"] = state["scenario"]
    errors = errors[-8:]
    state["errors"] = errors

    # 12) 持久化
    saved = await save_state(store, tid, state)
    persisted = True

    # 13) 关键事件写活动日志（不每轮刷屏：首轮 / 阶段推进 / 自动换线 / 收口）
    async def _tick_activity() -> None:
        if (now_tick == 1 or stage_advanced or recovered
                or chosen_kind in (ACTION_WRAPUP, ACTION_START_MAINLINE)):
            await store.add_activity(
                tid, 0, 0, "solver", ACTIVITY_TITLE,
                f"tick #{now_tick}｜阶段 {prev_stage}→{stage_}（{stage_reason or 'stay'}）｜"
                f"下一步={chosen_kind}｜{compact_action['action'][:140]}"
                + (f"｜自动换线 #{state.get('auto_switches')}" if recovered else "")
                + (f"｜闸门自动换线={gate.get('reason')}" if not gate.get("allowed") else ""),
                kind="planner")

    await _hooks.safe_hook(
        store, tid, "solver_controller.activity", _tick_activity,
        default=None, source="qsight.core.solver_controller", kind="planner")

    mainline_summary = {
        "present": isinstance(final_ml, Mapping),
        "id": str((final_ml or {}).get("id") or ""),
        "status": final_status,
        "goal": _clip_text((final_ml or {}).get("goal") or "", 160),
        "hypothesis": _clip_text((final_ml or {}).get("current_hypothesis") or "", 200),
        "step_id": str((na or {}).get("step_id") or ""),
        "recovered": bool(recovered),
        "auto_switches": _as_int(state.get("auto_switches"), 0),
    }
    result: dict[str, Any] = {
        "version": SCHEMA_VERSION,
        "task_id": tid,
        "tick": now_tick,
        "at": at,
        "stage": stage_,
        "previous_stage": prev_stage,
        "stage_advanced": bool(stage_advanced),
        "stage_reason": stage_reason,
        "stage_ticks": dict(stage_ticks),
        "stage_probes": dict(stage_probes),
        "total_probes": _as_int(state.get("total_probes"), 0),
        "auto_switches": _as_int(state.get("auto_switches"), 0),
        "stage_budget": dict(cfg.get("stage_budget") or {}),
        "probe_budget": dict(cfg.get("probe_budget") or {}),
        "max_ticks": max_ticks,
        "action": action,
        "next_action": copy.deepcopy(action),
        "mainline": mainline_summary,
        "mainline_round": loop,
        "auto_switch": auto_switch,
        "preferred_tool": str(action.get("preferred_tool") or ""),
        "fallback_tool": str(action.get("fallback_tool") or ""),
        "tool_signal": str(action.get("tool_signal") or ""),
        "gates": gates,
        "analysis": analysis,
        "evidence": evidence_summary,
        "evidence_context": evidence_context,
        "convergence": convergence,
        "runtime_views": runtime_views,
        "intent_priority": (runtime_views.get("intent_priority")
                            if isinstance(runtime_views.get("intent_priority"), Mapping) else {}),
        "scenario": str((runtime_views.get("intent_priority") or {}).get("scenario")
                        if isinstance(runtime_views.get("intent_priority"), Mapping) else ""),
        "oracle_fallback": dict(analysis.get("oracle_fallback") or {}),
        "records": dict(saved.get("records") or {}),
        "ingested": ingested_summary,
        "persisted": bool(persisted),
        "state_key": state_key(tid),
        "errors": errors,
    }
    # 角色产物交接门禁（docs/343 P1-2）：缺上游产物 → 把下一步改写为回退给最早缺产物
    # 的上游角色；不改已持久化的阶段/探针计数，只改返回给 planner 的 action/gates/errors。
    _rh_gate = await _hooks.safe_hook(
        store, tid, "role_handoff.gate_solver_tick",
        module="qsight.core.role_handoff", attr="gate_solver_tick",
        args=(store, tid, result), default=result,
        source="qsight.core.role_handoff", kind="planner")
    if isinstance(_rh_gate.value, dict):
        result = _rh_gate.value
    return result


def _wrapup_reason(stage_reason: str) -> str:
    return stage_reason if stage_reason in _WRAPUP_STAGE_REASONS else (stage_reason or "wrapup")


async def tick(
    store: Any,
    task_id: Any,
    *,
    goal: str = "",
    scope: str = "",
    brief: Any = None,
    settings: Any = None,
    results: Any = None,
    stage: str | None = None,
    config: Mapping[str, Any] | None = None,
    source: str = "plan",
) -> dict[str, Any]:
    """跑一次统一 Task Solver Controller tick，返回 typed ``SolverTick``。

    顺序：题面/假设分析 → 世界状态/前提推理 → 单一主线 + 自动换假设（硬闸门）→
    选下一步（主线步骤 / 证据探针）→ 写计数器与历史 → 持久化。任何可选模块异常
    都只记进 ``errors``，不向外抛（``task_id`` 为空除外）。
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")
    async with _lock_for(store, tid):
        return await _do_tick(
            store, tid, goal=goal, scope=scope, brief=brief, settings=settings,
            results=results, stage=stage, config=config, source=source)


# --------------------------------------------------------------------------- #
# 渲染
# --------------------------------------------------------------------------- #
def _gate_line(gates: Sequence[Mapping[str, Any]]) -> str:
    bits: list[str] = []
    for g in gates or []:
        name = str(g.get("gate") or "")
        if name == "chosen_action":
            continue
        ok = bool(g.get("allowed"))
        mark = "✔" if ok else "✖"
        used = g.get("used", g.get("tick", ""))
        mx = g.get("max", "")
        reason = str(g.get("reason") or "")
        detail = f"{name}={mark}"
        if used != "" and mx != "":
            detail += f"({used}/{mx})"
        if reason and not ok:
            detail += f"[{reason}]"
        bits.append(detail)
    return " ｜ ".join(bits)


def render(tick_or_state: Mapping[str, Any] | None, *, max_chars: int = 1800) -> str:
    """把 tick 结果或持久化状态渲染成 planner 可读的**统一下一步**提示块。

    有界：``len(render(...)) <= max(0, max_chars)``；无动作时返回 ``""``。
    """
    if not isinstance(tick_or_state, Mapping):
        return ""
    data: Mapping[str, Any] = tick_or_state
    action: Mapping[str, Any] = {}
    if isinstance(data.get("action"), Mapping):
        action = data["action"]
    elif isinstance(data.get("last_action"), Mapping):
        action = data["last_action"]
    if not action or str(action.get("kind") or "") in ("", ACTION_NONE):
        return ""
    stage = str(data.get("stage") or "")
    lt = data.get("last_tick") if isinstance(data.get("last_tick"), Mapping) else {}
    stage_ticks = data.get("stage_ticks") if isinstance(data.get("stage_ticks"), Mapping) else (
        lt.get("stage_ticks") if isinstance(lt.get("stage_ticks"), Mapping) else {})
    stage_budget = data.get("stage_budget") if isinstance(data.get("stage_budget"), Mapping) else (
        lt.get("stage_budget") if isinstance(lt.get("stage_budget"), Mapping) else {})
    gates = data.get("gates") if isinstance(data.get("gates"), list) else (
        data.get("last_gates") if isinstance(data.get("last_gates"), list) else [])
    auto = data.get("auto_switch") if isinstance(data.get("auto_switch"), Mapping) else {}
    if not auto:
        auto = lt.get("auto_switch") if isinstance(lt.get("auto_switch"), Mapping) else {}
    mainline = data.get("mainline") if isinstance(data.get("mainline"), Mapping) else {}
    if not mainline and lt:
        mainline = {"id": str(lt.get("mainline_id") or ""),
                    "status": str(lt.get("mainline_status") or "")}
    evidence_context = str(data.get("evidence_context") or "")
    if not evidence_context:
        evidence_context = str(lt.get("evidence_context") or "")
    tick_no = data.get("tick") if data.get("tick") is not None else data.get("ticks", "?")
    oracle = action.get("oracle") if isinstance(action.get("oracle"), Mapping) else {}
    preconds = [p for p in (action.get("preconditions") or []) if isinstance(p, Mapping)]
    kinds = {
        ACTION_MAINLINE_STEP: "主线步骤",
        ACTION_EVIDENCE_PROBE: "证据探针",
        ACTION_START_MAINLINE: "建立主线",
        ACTION_WRAPUP: "收口",
    }
    kind = str(action.get("kind") or "")
    lines: list[str] = [
        "## Task Solver Controller（统一求解控制器：本轮唯一下一步）",
    ]
    head = f"- tick #{tick_no} ｜ 阶段 `{stage or '?'}`"
    if stage_ticks and stage_budget:
        head += f"（{stage_ticks.get(stage, 0)}/{stage_budget.get(stage, '?')}）"
    if mainline:
        head += (f" ｜ 主线 {mainline.get('id') or '?'} "
                 f"[{mainline.get('status') or '?'}]")
    if action.get("source"):
        head += f" ｜ 来源 {action.get('source')}"
    lines.append(head)
    lines.append(
        f"- **下一步类型：`{kind}`（{kinds.get(kind, kind)}）** ｜ 优先级 {action.get('priority', 0)}")
    lines.append(f"- 动作：{_clip_text(action.get('action'), 300)}")
    if action.get("hypothesis"):
        lines.append(f"- 对应假设：{_clip_text(action.get('hypothesis'), 180)}"
                     + (f"（{action.get('hypothesis_id')}）" if action.get("hypothesis_id") else ""))
    if action.get("step_id"):
        lines.append(f"- 主线步骤：{action.get('step_id')}"
                     + ("（尚未写入主线，先 add_step）" if action.get("needs_step") else ""))
    elif action.get("needs_step"):
        lines.append("- 主线步骤：尚未写入 → 先 add_step（precondition/action/expected_evidence）")
    if preconds:
        bits: list[str] = []
        for p in preconds[:5]:
            mark = "✔" if p.get("satisfied") is True else ("✘" if p.get("satisfied") is False else "?")
            bits.append(f"{mark}{_clip_text(p.get('detail') or p.get('label') or p.get('kind'), 90)}")
        lines.append("- 前置条件：" + " ｜ ".join(bits))
    if oracle:
        lines.append(f"- Oracle 预期：{_clip_text(oracle.get('expectation'), 260)}")
        if oracle.get("negative"):
            lines.append(f"- 否证信号：{_clip_text(oracle.get('negative'), 180)}")
    gi_meta = action.get("gap_intent") if isinstance(action.get("gap_intent"), Mapping) else {}
    if gi_meta:
        lines.append(f"- 缺口驱动：`{gi_meta.get('gap_type') or '?'}` ← "
                     f"{_clip_text(gi_meta.get('gap') or gi_meta.get('missing'), 120)}")
        if gi_meta.get("expected_evidence"):
            lines.append(f"  预期证据：{_clip_text(gi_meta.get('expected_evidence'), 170)}")
        if gi_meta.get("failure_closure"):
            lines.append(f"  失败关闭：{_clip_text(gi_meta.get('failure_closure'), 150)}")
    fb = action.get("oracle_fallback") if isinstance(action.get("oracle_fallback"), Mapping) else {}
    if not fb and isinstance(data.get("oracle_fallback"), Mapping):
        fb = data["oracle_fallback"]
    fna = fb.get("next_action") if isinstance(fb.get("next_action"), Mapping) else {}
    fkind = str(fna.get("kind") or fb.get("kind") or fb.get("last_kind") or "")
    ftext = str(fna.get("action") or "")
    if fkind or ftext:
        lines.append(f"- Oracle 不稳定自动响应：`{fkind or 'fallback'}` ｜ {_clip_text(ftext, 340)}")
        lines.append("- Oracle gate：仍未放行（gate_bypassed=False）；新 oracle 必须先完成 stable 正/负对照，"
                     "不得沿用旧 oracle 批量提取。")
    # docs/350 §6.2：把首选/回退工具写进 planner 唯一契约；worker 端只按实际绑定采用。
    with contextlib.suppress(Exception):
        from qsight.core import tool_adoption as _ta_render

        _tool_line = _ta_render.render_controller_hint({
            "preferred_tool": action.get("preferred_tool") or data.get("preferred_tool") or "",
            "fallback_tool": action.get("fallback_tool") or data.get("fallback_tool") or "",
            "signal": action.get("tool_signal") or data.get("tool_signal") or "",
            "reason": action.get("tool_reason") or "",
        }, max_chars=420)
        if _tool_line:
            lines.append(_tool_line)
    gl = _gate_line(gates)
    if gl:
        lines.append(f"- 硬闸门：{gl}")
    # docs/359 P1-4：覆盖/验证/报告就绪信号（只提示，不替代上面的唯一 NextAction；
    # 开放式目标默认不自动收口，只有显式配置 auto_cutoff 才会 should_stop=True）。
    _conv = data.get("convergence") if isinstance(data.get("convergence"), Mapping) else {}
    if not _conv and lt:
        _conv = lt.get("convergence") if isinstance(lt.get("convergence"), Mapping) else {}
    if _conv:
        _c_cov = _conv.get("coverage")
        if isinstance(_c_cov, Mapping):
            _c_cov = _c_cov.get("coverage")
        _c_ver = _conv.get("verified")
        if isinstance(_c_ver, Mapping):
            _c_ver = _c_ver.get("verified")
        _c_rep = _conv.get("report")
        if isinstance(_c_rep, Mapping):
            _c_rep = _c_rep.get("ready")
        _c_goal = _conv.get("goal")
        if isinstance(_c_goal, Mapping):
            _c_goal = _c_goal.get("open_ended")
        try:
            _c_cov_pct = f"{float(_c_cov or 0) * 100:.0f}%"
        except Exception:                                      # noqa: BLE001
            _c_cov_pct = "?"
        lines.append(
            f"- 收敛/就绪：覆盖 {_c_cov_pct} ｜ verified {_c_ver or 0} ｜ 报告 "
            f"{'ready' if _c_rep else '未就绪'} ｜ 开放式目标={'是' if _c_goal else '否'}"
            f" ｜ cutoff_ready={'是' if _conv.get('cutoff_ready') else '否'}"
            f" ｜ should_stop={'是' if _conv.get('should_stop') else '否'}"
            f"（{_conv.get('reason') or '?'}）")
    if auto:
        if auto.get("recovered"):
            lines.append(
                f"- 自动换假设：已恢复（{auto.get('used')}/{auto.get('max')}）→ "
                f"{_clip_text(auto.get('recovered_hypothesis'), 140)}")
        elif not auto.get("allowed") and str(auto.get("reason") or "") in (
                "budget_exhausted", "disabled_by_config", "cooldown"):
            lines.append(
                f"- 自动换假设：✖ 被硬闸门拦下（{auto.get('reason')}，已用 "
                f"{auto.get('used')}/{auto.get('max')}，冷却 {auto.get('cooldown')}）；"
                "本轮不得再自行换线，按上面的下一步执行。")
    if kind in (ACTION_MAINLINE_STEP, ACTION_EVIDENCE_PROBE):
        lines.append(
            "- 纪律：本轮只围绕上面这一个下一步派单（主线步骤或证据探针二选一）；"
            "不要重开被负证据 closed 的方向，也不要越过阶段预算。")
    elif kind == ACTION_WRAPUP:
        lines.append("- 纪律：阶段/预算已收束，只允许收口写证据与结论，不再开新主线步骤或探针。")
    text = "\n".join(lines)
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    # docs/357 P0：证据适用性/冲突块（有记录时才存在）。在不丢失唯一 NextAction
    # 契约的前提下预留余量；无该块时行为与旧版逐字符一致。
    ev_block = ""
    full_ev = evidence_context.strip()
    if full_ev:
        ev_cap = min(len(full_ev), 480, max(0, cap - 200))
        if ev_cap >= 80:
            ev_block = full_ev[:ev_cap].rstrip()
            if len(ev_block) < len(full_ev):
                ev_block = ev_block[:-1].rstrip() + "…"
    base_cap = cap - (len(ev_block) + 2 if ev_block else 0)
    if ev_block and base_cap < 120:
        ev_block, base_cap = "", cap
    if len(text) > base_cap:
        text = text[: max(0, base_cap - 1)].rstrip() + "…"
    if ev_block and len(text) + 2 + len(ev_block) <= cap:
        text = text + "\n\n" + ev_block
    # docs/356：若本轮动作带通用 Web 能力特征，在**还有余量**时补一段紧凑打法
    # （能力域 + 首步 + oracle/证据/工具路线）。只在不会截断既有 NextAction/纪律
    # 文本时追加，因此不改变任何既有渲染语义与长度上界；非 Web 动作为空串。
    with contextlib.suppress(Exception):
        from qsight.core import web_capability_pack as _wcp

        _web_text = " ".join(str(x or "") for x in (
            action.get("action"), action.get("hypothesis"), action.get("tool_reason"),
            action.get("tool_signal"), action.get("done_when"),
            oracle.get("expectation") if isinstance(oracle, Mapping) else "",
        ))
        _web_block = _wcp.render(_web_text, limit=1, max_chars=520)
        if _web_block and len(text) + 2 + len(_web_block) <= cap:
            text = text + "\n\n" + _web_block
    return text


async def _append_planner_blocks(store: Any, task_id: Any, text: str, *,
                                 max_chars: int = 1800) -> str:
    """docs/357 P1/P2：在还有余量时追加场景化意图优先级 + 信息价值 + 证据事件投影。

    只在**不会截断**既有 NextAction/纪律文本时追加；各块有界，最终仍严格
    ``<= max_chars``。空任务/无事件/无候选时不追加任何内容（零行为变化）。
    信息价值块以 ``scenario_aware=True`` 渲染（场景权重），随后追加独立的
    ``intent_priority`` 场景块（检测依据/权重/降权说明）、凭据复用/利用链块
    （credential_reuse，存在才追加），最后是证据事件投影。
    """
    if not text or not str(task_id or "").strip():
        return text
    try:
        cap = int(max_chars or 0)
    except Exception:                                          # noqa: BLE001
        cap = 0
    if cap <= 0:
        return text
    blocks: list[str] = []
    used = len(text)
    specs = (
        ("info_value", {"limit": 2, "scenario_aware": True}),
        ("intent_priority", {"limit": 2}),
        ("credential_reuse", {}),
        ("evidence_events", {}),
    )
    for idx, (module_name, kwargs) in enumerate(specs):
        room = cap - used - 2
        # 首块仍要求至少 100 字符余量（保持旧行为：余量太小时完全不追加）；
        # 一旦开始追加，后续块共享剩余空间，允许缩小到 60 以保证两个投影都出现。
        if room < (100 if idx == 0 else 60):
            break
        # docs/359 P1-1：两个投影块都要有机会进入实际 planner prompt。
        # 之前 info_value 先吃掉全部余量后 events 因 room<100 被跳过；改为在剩余
        # 块之间公平分配（单块时仍可用完全部余量），最终仍严格 <= max_chars。
        left = len(specs) - idx
        share = room if left <= 1 else max(60, room // left)
        with contextlib.suppress(Exception):
            if module_name == "credential_reuse":
                # Chain/credential-reuse block is owned by credential_reuse.py;
                # go through the guarded planner_context wrapper so a missing /
                # failing module never breaks planner rendering.
                from qsight.graphs import planner_context as _pc_chain

                block = await _pc_chain.credential_chain_context(
                    store, task_id, max_chars=min(360, share))
            else:
                module = __import__(f"qsight.core.{module_name}",
                                    fromlist=["render_planner_hint"])
                block = await module.render_planner_hint(
                    store, task_id, max_chars=min(360, share), **kwargs)
            block = str(block or "").strip()
            if not block:
                continue
            room_now = cap - used - 2
            if room_now <= 0:
                break
            if len(block) > room_now:
                block = block[: max(0, room_now - 1)].rstrip() + "…"
            blocks.append(block)
            used += 2 + len(block)
    if not blocks:
        return text
    out = text + "\n\n" + "\n\n".join(blocks)
    if len(out) > cap:
        out = out[: max(0, cap - 1)].rstrip() + "…"
    return out


async def render_context(
    store: Any,
    task_id: Any,
    *,
    max_chars: int = 1800,
    tick: Mapping[str, Any] | None = None,
    include_planner_blocks: bool = True,
) -> str:
    """读取最近一次持久化 tick 并渲染（无记录时返回 ``""``）。

    ``include_planner_blocks=True`` 时在余量内追加 docs/357 P1/P2 的
    ``info_value`` 排序块与 ``evidence_events`` planner 投影块；显式传 False 可
    回到纯 NextAction 渲染（便于回归对照）。
    """
    if isinstance(tick, Mapping):
        text = render(tick, max_chars=max_chars)
    else:
        try:
            state = await load_state(store, task_id)
        except Exception:                                      # noqa: BLE001
            return ""
        text = render(state, max_chars=max_chars)
    if not include_planner_blocks:
        return text
    return await _append_planner_blocks(store, task_id, text, max_chars=max_chars)


#: 与其它模块同名的别名。
render_planner_context = render_context


# --------------------------------------------------------------------------- #
# 薄门面
# --------------------------------------------------------------------------- #
class SolverController:
    """绑定 store/task_id 的统一求解控制器门面（模块级函数是同一实现）。"""

    def __init__(
        self,
        store: Any,
        task_id: Any,
        *,
        goal: str = "",
        scope: str = "",
        brief: Any = None,
        settings: Any = None,
        config: Mapping[str, Any] | None = None,
    ) -> None:
        self.store = store
        self.task_id = str(task_id or "").strip()
        self.goal = goal
        self.scope = scope
        self.brief = brief
        self.settings = settings
        self.config = dict(config or {})

    async def tick(
        self,
        *,
        goal: str | None = None,
        scope: str | None = None,
        brief: Any = None,
        results: Any = None,
        stage: str | None = None,
        config: Mapping[str, Any] | None = None,
        source: str = "plan",
    ) -> dict[str, Any]:
        merged = dict(self.config)
        if config:
            merged.update(dict(config))
        return await tick(
            self.store, self.task_id,
            goal=self.goal if goal is None else goal,
            scope=self.scope if scope is None else scope,
            brief=self.brief if brief is None else brief,
            settings=self.settings, results=results, stage=stage,
            config=merged or None, source=source)

    async def load_state(self) -> dict[str, Any]:
        return await load_state(self.store, self.task_id)

    async def render(self, *, max_chars: int = 1800) -> str:
        return await render_context(self.store, self.task_id, max_chars=max_chars)

    async def ingest_results(self, results: Any, *, source: str = "collect") -> dict[str, Any]:
        return await ingest_results(self.store, self.task_id, results, source=source)

    async def record_negative(self, **kwargs: Any) -> dict[str, Any]:
        return await record_negative(self.store, self.task_id, **kwargs)

    async def record_source(self, **kwargs: Any) -> dict[str, Any]:
        return await record_source(self.store, self.task_id, **kwargs)

    async def record_evidence(self, evidence: Any = "", step_id: Any = None, **kwargs: Any) -> dict[str, Any]:
        return await record_evidence(self.store, self.task_id, evidence, step_id, **kwargs)


__all__ = [
    "SCHEMA_VERSION", "SETTING_KEY", "STAGE_RECON", "STAGE_EXPLOIT", "STAGE_VERIFY",
    "STAGE_WRAPUP", "STAGE_ORDER", "ACTION_MAINLINE_STEP", "ACTION_EVIDENCE_PROBE",
    "ACTION_START_MAINLINE", "ACTION_WRAPUP", "ACTION_NONE", "GATE_STAGE_BUDGET",
    "GATE_PROBE_BUDGET", "GATE_AUTO_SWITCH", "GATE_TOTAL_TICKS",
    "DEFAULT_STAGE_BUDGET", "DEFAULT_PROBE_BUDGET", "DEFAULT_MAX_TICKS",
    "DEFAULT_MAX_AUTO_SWITCHES", "DEFAULT_MIN_TICKS_BETWEEN_SWITCHES",
    "Precondition", "OracleExpectation", "NextAction", "GateResult", "SolverTick",
    "ControllerState", "resolve_config", "state_key", "load_state", "save_state",
    "reset_state", "tick", "render", "render_context", "render_planner_context",
    "record_negative", "record_source", "record_evidence", "ingest_results",
    "ingest_result", "SolverController",
]
