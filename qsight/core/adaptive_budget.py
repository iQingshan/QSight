"""P1 自适应成本/收益预算（docs/332 §3.4 / P1-8）。

把「花了多少（tokens / 轮次 / 墙钟）」和「换来什么（新事实/新发现/验证/影响）」
放在同一个任务级账本里，由它给出三档决策：

* ``continue``：预算与收益都健康，继续探索；
* ``wrapup``：预算接近上限或连续多轮没有收益，优先收敛（停止开新面、
  把已有证据变成结论）；调用方通常把它映射成 ``task_memo["converge"] = True``；
* ``stop``：预算触顶或长期停滞，停止继续投入。

设计要点
--------
* **零外部依赖**：纯标准库，可在 worker / planner / API / 测试里同步使用。
* **默认值来自 Settings**：``adaptive_*`` 字段；``adaptive_token_budget=0``
  时回落到 ``task_token_budget``，``adaptive_time_budget_s=0`` 时回落到
  ``task_timeout_s``。不传 settings 时使用与 config.py 一致的模块默认值。
* **按任务记账**：状态挂在 ``task_memo["adaptive_budget"]``，runner 的
  ``_MEMO_PERSIST`` 白名单含该键；同时提供 ``persist()`` / ``load()`` 把
  快照写进 settings 表 ``task.adaptive_budget.<task_id>``，崩溃/暂停后可按
  更完整的一份恢复。
* **成本**：token（累计，和 llm_records 对账用 ``sync_tokens``）、轮次、
  墙钟（同一 ``task_id`` 的 ``started_at`` 跨续跑保留）。
* **收益**：只认四类正向事件 —— ``fact``（新事实）、``finding``（新发现）、
  ``verified``（独立验证通过）、``impact``（证明影响/拿到目标物）。
  权重递进：事实 < 发现 < 验证 < 影响；同 key 的重复事件用 ``dedupe_key`` 去重。
* **停滞**：连续没有**高价值进展**的完整轮次数 ``stagnation_rounds``；
  ``finding`` / ``verified`` / ``impact`` 立刻清零；普通 ``fact`` 只计入
  ``gain_score`` / ``gain_by_kind`` 供统计，不再清零停滞，否则每轮“事实 +1”
  会让长任务永远不会触发停滞刹车（2027-01-01 实测 12 轮 0 新 finding 仍
  ``stagnation_rounds=0``）。
* **优先级缩放**：预算吃紧时压低泛化意图（事实/未知类型），相对保留
  高收益意图（finding/verified/impact）的优先级。
"""

from __future__ import annotations

import copy
import re
import time
from typing import Any, Callable, Iterable, Mapping

# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #
CONTINUE = "continue"
WRAPUP = "wrapup"
STOP = "stop"
DECISIONS = (CONTINUE, WRAPUP, STOP)

#: 收益事件类型 → 默认权重。权重只用于内部排序/统计，可被 record_gain(weight=...) 覆盖。
GAIN_WEIGHTS: dict[str, float] = {
    "fact": 1.0,
    "finding": 4.0,
    "verified": 8.0,
    "impact": 15.0,
}
GAIN_KINDS = tuple(GAIN_WEIGHTS)

#: 真正代表任务取得进展的收益类型；普通 fact 只记分、不清零停滞。
PROGRESS_GAIN_KINDS: frozenset[str] = frozenset({"finding", "verified", "impact"})

#: 常见别名（模型/调用方可能用别的词），统一归一到四类。
GAIN_ALIASES: dict[str, str] = {
    "new_fact": "fact",
    "fact_added": "fact",
    "new_finding": "finding",
    "finding_added": "finding",
    "finding_verified": "verified",
    "verified_finding": "verified",
    "verification": "verified",
    "verify": "verified",
    "impact_verified": "impact",
    "impact_confirmed": "impact",
}

#: 高收益事件在优先级缩放里的相对倍率（未列出的类型 = 1.0）。
PRIORITY_BENEFIT: dict[str, float] = {
    "fact": 0.9,
    "finding": 1.15,
    "verified": 1.3,
    "impact": 1.5,
}

#: 决策对应的基础缩放因子。
PRIORITY_DECISION_FACTOR: dict[str, float] = {
    CONTINUE: 1.0,
    WRAPUP: 0.6,
    STOP: 0.0,
}

MEMO_KEY = "adaptive_budget"
STATE_VERSION = 1
#: gain_events / seen_keys 在 memo 里的上限，避免长任务把 32KB 的 memo 撑爆。
GAIN_EVENT_LIMIT = 300
SEEN_KEY_LIMIT = 300

#: 与 config.Settings 的字段默认值保持一致（settings=None 时的兜底）。
_DEFAULTS: dict[str, Any] = {
    "adaptive_budget_enabled": True,
    "adaptive_token_budget": 0,
    "adaptive_time_budget_s": 0,
    "adaptive_wrapup_ratio": 0.8,
    "adaptive_stop_ratio": 1.0,
    "adaptive_stagnation_rounds": 4,
    "adaptive_stagnation_stop_rounds": 8,
    "task_token_budget": 0,
    "task_timeout_s": 0,
}


# --------------------------------------------------------------------------- #
# 配置解析
# --------------------------------------------------------------------------- #
def _number(value: Any, default: float) -> float:
    try:
        if value is None:
            return float(default)
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def budget_from_settings(settings: Any = None) -> dict[str, Any]:
    """从 Settings（或任意同名属性对象）解析一份任务预算。

    返回的 dict 会原样写进任务状态，因此持久化后不依赖 settings 还在不在。
    """
    def g(name: str) -> Any:
        if settings is None:
            return _DEFAULTS.get(name)
        return getattr(settings, name, _DEFAULTS.get(name))

    enabled = bool(g("adaptive_budget_enabled"))
    token = int(_number(g("adaptive_token_budget"), 0) or 0)
    if token <= 0:
        token = int(_number(g("task_token_budget"), 0) or 0)
    time_s = _number(g("adaptive_time_budget_s"), 0)
    if time_s <= 0:
        time_s = _number(g("task_timeout_s"), 0)
    return {
        "enabled": enabled,
        "token_budget": max(0, token),
        "time_budget_s": max(0.0, time_s),
        "wrapup_ratio": max(0.0, _number(g("adaptive_wrapup_ratio"), 0.8)),
        "stop_ratio": max(0.0, _number(g("adaptive_stop_ratio"), 1.0)),
        "stagnation_rounds": max(0, int(_number(g("adaptive_stagnation_rounds"), 4))),
        "stagnation_stop_rounds": max(
            0, int(_number(g("adaptive_stagnation_stop_rounds"), 8))),
    }


def _new_state(task_id: str, cfg: dict[str, Any], now: float) -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "task_id": str(task_id or ""),
        "started_at": float(now),
        "updated_at": float(now),
        "enabled": bool(cfg["enabled"]),
        "token_budget": int(cfg["token_budget"]),
        "time_budget_s": float(cfg["time_budget_s"]),
        "wrapup_ratio": float(cfg["wrapup_ratio"]),
        "stop_ratio": float(cfg["stop_ratio"]),
        "stagnation_rounds_threshold": int(cfg["stagnation_rounds"]),
        "stagnation_stop_threshold": int(cfg["stagnation_stop_rounds"]),
        "tokens_used": 0,
        "rounds": 0,
        "stagnation_rounds": 0,
        "round_has_gain": False,
        "last_gain_round": 0,
        "last_gain_at": 0.0,
        "last_progress_round": 0,
        "last_progress_at": 0.0,
        "gain_score": 0.0,
        "gain_count": 0,
        "gain_by_kind": {},
        "gain_events": [],
        "seen_keys": [],
        "decision": CONTINUE,
        "reason": "within_budget",
        "pressure": 0.0,
        "token_ratio": 0.0,
        "time_ratio": 0.0,
        "evaluated_at": float(now),
    }


def _coerce_state(raw: Any, task_id: str, cfg: dict[str, Any], now: float) -> dict[str, Any]:
    """把持久化读回的状态规整成完整结构（坏字段退回默认值，不抛异常）。"""
    state = _new_state(task_id, cfg, now)
    if not isinstance(raw, dict):
        return state
    state.update(raw)
    # 数值字段容错
    for key in ("tokens_used", "rounds", "stagnation_rounds", "last_gain_round",
                "last_progress_round",
                "gain_count"):
        try:
            state[key] = max(0, int(state.get(key) or 0))
        except (TypeError, ValueError):
            state[key] = 0
    for key in ("gain_score", "pressure", "token_ratio", "time_ratio"):
        state[key] = max(0.0, _number(state.get(key), 0.0))
    for key in ("started_at", "updated_at", "evaluated_at", "last_gain_at",
                "last_progress_at"):
        state[key] = _number(state.get(key), now)
    for key in ("token_budget",):
        try:
            state[key] = max(0, int(state.get(key) or 0))
        except (TypeError, ValueError):
            state[key] = int(cfg["token_budget"])
    state["time_budget_s"] = max(0.0, _number(state.get("time_budget_s"), cfg["time_budget_s"]))
    state["enabled"] = bool(state.get("enabled", cfg["enabled"]))
    state["round_has_gain"] = bool(state.get("round_has_gain", False))
    if state.get("decision") not in DECISIONS:
        state["decision"] = CONTINUE
    if not isinstance(state.get("gain_by_kind"), dict):
        state["gain_by_kind"] = {}
    if not isinstance(state.get("gain_events"), list):
        state["gain_events"] = []
    if not isinstance(state.get("seen_keys"), list):
        state["seen_keys"] = []
    # memo 里的阈值优先（同一任务续跑时配置不漂移）；缺失才用 settings
    for state_key, cfg_key in (("wrapup_ratio", "wrapup_ratio"), ("stop_ratio", "stop_ratio"),
                               ("stagnation_rounds_threshold", "stagnation_rounds"),
                               ("stagnation_stop_threshold", "stagnation_stop_rounds")):
        state[state_key] = _number(state.get(state_key), cfg[cfg_key])
    state["task_id"] = str(state.get("task_id") or task_id or "")
    return state


def normalize_gain_kind(kind: Any) -> str:
    """归一收益事件类型；未知类型抛 ValueError（调用方不该悄悄记假账）。"""
    k = str(kind or "").strip().lower().replace("-", "_").replace(" ", "_")
    k = GAIN_ALIASES.get(k, k)
    if k not in GAIN_WEIGHTS:
        raise ValueError(f"unknown gain kind {kind!r}; expected one of {', '.join(GAIN_KINDS)}")
    return k


# --------------------------------------------------------------------------- #
# 任务账本
# --------------------------------------------------------------------------- #
class AdaptiveBudget:
    """单个任务的自适应成本/收益账本。

    典型用法::

        budget = AdaptiveBudget.from_settings(settings, task_id=task_id, memo=memo)
        budget.record_round(round_no=1)
        budget.record_tokens(prompt_tokens=1200, completion_tokens=300)
        budget.record_gain("fact")
        if budget.decide() == WRAPUP:
            memo["converge"] = True
    """

    def __init__(self, *, settings: Any = None, task_id: str = "",
                 state: Mapping[str, Any] | None = None, now: Callable[[], float] | None = None,
                 token_budget: int | None = None, time_budget_s: float | None = None,
                 enabled: bool | None = None) -> None:
        self._now: Callable[[], float] = now or time.time
        self.task_id = str(task_id or (state or {}).get("task_id") or "")
        cfg = budget_from_settings(settings)
        if token_budget is not None:
            cfg["token_budget"] = max(0, int(token_budget))
        if time_budget_s is not None:
            cfg["time_budget_s"] = max(0.0, float(time_budget_s))
        if enabled is not None:
            cfg["enabled"] = bool(enabled)
        t = float(self._now())
        self.state: dict[str, Any] = _coerce_state(state, self.task_id, cfg, t)
        if not self.state.get("started_at"):
            self.state["started_at"] = t
        self.state["updated_at"] = t
        if not self.task_id:
            self.task_id = str(self.state.get("task_id") or "")

    # ------------------------------ 构造 / 挂载 ----------------------------- #
    @classmethod
    def from_settings(cls, settings: Any = None, *, task_id: str = "",
                      memo: dict[str, Any] | None = None,
                      state: Mapping[str, Any] | None = None,
                      now: Callable[[], float] | None = None) -> "AdaptiveBudget":
        """用 settings 默认值新建（或从 ``memo[MEMO_KEY]`` 恢复）账本并挂到 memo 上。"""
        if state is None and isinstance(memo, dict):
            state = memo.get(MEMO_KEY)
        obj = cls(settings=settings, task_id=task_id, state=state, now=now)
        if isinstance(memo, dict):
            memo[MEMO_KEY] = obj.state
        return obj

    @classmethod
    def from_memo(cls, memo: dict[str, Any], *, settings: Any = None, task_id: str = "",
                  now: Callable[[], float] | None = None) -> "AdaptiveBudget":
        return cls.from_settings(settings, task_id=task_id, memo=memo, now=now)

    def attach(self, memo: dict[str, Any]) -> "AdaptiveBudget":
        """把状态对象挂到共享 memo 上（同一个 dict 引用，后续更新自动可见）。"""
        if isinstance(memo, dict):
            memo[MEMO_KEY] = self.state
        return self

    def sync_config(self, settings: Any = None, *, token_budget: int | None = None,
                    time_budget_s: float | None = None, enabled: bool | None = None) -> None:
        """更新预算阈值（保留已记录的成本/收益）。"""
        cfg = budget_from_settings(settings)
        if token_budget is not None:
            cfg["token_budget"] = max(0, int(token_budget))
        if time_budget_s is not None:
            cfg["time_budget_s"] = max(0.0, float(time_budget_s))
        if enabled is not None:
            cfg["enabled"] = bool(enabled)
        mapping = {
            "enabled": bool(cfg["enabled"]),
            "token_budget": int(cfg["token_budget"]),
            "time_budget_s": float(cfg["time_budget_s"]),
            "wrapup_ratio": float(cfg["wrapup_ratio"]),
            "stop_ratio": float(cfg["stop_ratio"]),
            "stagnation_rounds_threshold": int(cfg["stagnation_rounds"]),
            "stagnation_stop_threshold": int(cfg["stagnation_stop_rounds"]),
        }
        self.state.update(mapping)

    # ------------------------------- 配置别名 ------------------------------ #
    @property
    def enabled(self) -> bool:
        return bool(self.state.get("enabled"))

    @property
    def token_budget(self) -> int:
        return int(self.state.get("token_budget") or 0)

    @property
    def time_budget_s(self) -> float:
        return float(self.state.get("time_budget_s") or 0.0)

    # -------------------------------- 成本 --------------------------------- #
    def record_tokens(self, tokens: Any = None, *, prompt_tokens: Any = None,
                      completion_tokens: Any = None) -> int:
        """累计 token 成本。可传总 ``tokens`` 或分开的 prompt/completion。"""
        if tokens is None:
            n = int(_number(prompt_tokens, 0) or 0) + int(_number(completion_tokens, 0) or 0)
        else:
            n = int(_number(tokens, 0) or 0)
        n = max(0, n)
        self.state["tokens_used"] = int(self.state.get("tokens_used") or 0) + n
        self.state["updated_at"] = self._now()
        return n

    # 常用别名
    add_tokens = record_tokens

    def sync_tokens(self, total_tokens: Any) -> int:
        """与外部累计值（如 llm_records 汇总）对账：只增不减，返回当前已用。"""
        total = max(0, int(_number(total_tokens, 0) or 0))
        cur = int(self.state.get("tokens_used") or 0)
        if total > cur:
            self.state["tokens_used"] = total
        self.state["updated_at"] = self._now()
        return int(self.state.get("tokens_used") or 0)

    def record_round(self, round_no: int | None = None) -> int:
        """记录轮次推进（一次计划/回收算一轮）。

        ``round_no`` 给定时按绝对轮次同步（幂等；小于等于当前轮次不重复计）。
        每完成一个没有收益事件的轮次，``stagnation_rounds`` 加一；
        本轮的收益事件（``round_has_gain``）会让本轮免计停滞。
        """
        cur = int(self.state.get("rounds") or 0)
        try:
            target = cur + 1 if round_no is None else int(round_no)
        except (TypeError, ValueError):
            target = cur + 1
        delta = target - cur
        if delta <= 0:
            self.state["updated_at"] = self._now()
            return cur
        had_gain = bool(self.state.get("round_has_gain"))
        if had_gain:
            self.state["stagnation_rounds"] = max(0, delta - 1)
        else:
            self.state["stagnation_rounds"] = int(self.state.get("stagnation_rounds") or 0) + delta
        self.state["round_has_gain"] = False
        self.state["rounds"] = target
        self.state["updated_at"] = self._now()
        return target

    # -------------------------------- 收益 --------------------------------- #
    def record_gain(self, kind: str, *, count: int = 1, weight: float | None = None,
                    round_no: int | None = None, dedupe_key: str | None = None) -> float:
        """记一次收益事件，返回计入的收益权重（被去重/无效时返回 0）。

        * ``kind``：fact / finding / verified / impact（支持常见别名）；
        * ``count``：同一类事件的本批条数（一次工具回传可新增多条事实）；
        * ``dedupe_key``：幂等键；重复上报不会二次记账（如重放/重试）；
        * ``round_no``：归属轮次；大于当前轮次时先把轮次推进到该值。

        注意：``fact`` 仍累计 ``gain_score`` / ``gain_by_kind``，但**不**设置
        ``round_has_gain``、也不清零 ``stagnation_rounds``；只有
        ``finding`` / ``verified`` / ``impact`` 才是推进停滞刹车的“进展”。
        """
        k = normalize_gain_kind(kind)
        try:
            n = int(count)
        except (TypeError, ValueError):
            n = 0
        if n <= 0:
            return 0.0
        if dedupe_key:
            key = str(dedupe_key)
            seen = self.state.setdefault("seen_keys", [])
            if key in seen:
                return 0.0
            seen.append(key)
            if len(seen) > SEEN_KEY_LIMIT:
                del seen[:len(seen) - SEEN_KEY_LIMIT]
        if round_no is not None:
            try:
                if int(round_no) > int(self.state.get("rounds") or 0):
                    self.record_round(int(round_no))
            except (TypeError, ValueError):
                pass
        base = _number(GAIN_WEIGHTS[k], 0.0) if weight is None else max(0.0, _number(weight, 0.0))
        gained = float(base) * n
        t = float(self._now())
        round_now = int(self.state.get("rounds") or 0)
        self.state["gain_score"] = float(self.state.get("gain_score") or 0.0) + gained
        self.state["gain_count"] = int(self.state.get("gain_count") or 0) + n
        by_kind = self.state.setdefault("gain_by_kind", {})
        by_kind[k] = int(by_kind.get(k) or 0) + n
        self.state["last_gain_round"] = round_now
        self.state["last_gain_at"] = t
        if k in PROGRESS_GAIN_KINDS:
            # 只有真正进展才清零停滞；否则 fact 会每轮把 stagnation 归零（实测长任务永不刹车）。
            self.state["round_has_gain"] = True
            self.state["stagnation_rounds"] = 0
            self.state["last_progress_round"] = round_now
            self.state["last_progress_at"] = t
        events = self.state.setdefault("gain_events", [])
        events.append({"kind": k, "count": n, "weight": gained, "round": round_now, "at": t})
        if len(events) > GAIN_EVENT_LIMIT:
            del events[:len(events) - GAIN_EVENT_LIMIT]
        self.state["updated_at"] = t
        return gained

    def record_gains(self, gains: Mapping[str, int] | Iterable[str]) -> float:
        """批量记收益：``{"fact": 2, "finding": 1}`` 或 ``["fact", "verified"]``。"""
        total = 0.0
        if isinstance(gains, Mapping):
            for kind, n in gains.items():
                try:
                    total += self.record_gain(kind, count=int(n))
                except (TypeError, ValueError):
                    continue
        else:
            for kind in gains or []:
                try:
                    total += self.record_gain(kind)
                except (TypeError, ValueError):
                    continue
        return total

    # -------------------------------- 读数 --------------------------------- #
    @property
    def rounds(self) -> int:
        return int(self.state.get("rounds") or 0)

    @property
    def tokens_used(self) -> int:
        return int(self.state.get("tokens_used") or 0)

    @property
    def stagnation_rounds(self) -> int:
        return int(self.state.get("stagnation_rounds") or 0)

    @property
    def gain_score(self) -> float:
        return float(self.state.get("gain_score") or 0.0)

    @property
    def decision(self) -> str:
        return str(self.state.get("decision") or CONTINUE)

    def elapsed_s(self, now: float | None = None) -> float:
        """墙钟成本（秒）；以任务首次记账的 ``started_at`` 为起点，跨续跑保留。"""
        t = float(self._now() if now is None else now)
        return max(0.0, t - float(self.state.get("started_at") or t))

    def token_ratio(self) -> float:
        return (self.tokens_used / self.token_budget) if self.token_budget > 0 else 0.0

    def time_ratio(self, now: float | None = None) -> float:
        return (self.elapsed_s(now) / self.time_budget_s) if self.time_budget_s > 0 else 0.0

    def remaining_tokens(self) -> int | None:
        if self.token_budget <= 0:
            return None
        return max(0, self.token_budget - self.tokens_used)

    def remaining_time_s(self, now: float | None = None) -> float | None:
        if self.time_budget_s <= 0:
            return None
        return max(0.0, self.time_budget_s - self.elapsed_s(now))

    def recent_gain_score(self, window_rounds: int = 3) -> float:
        """最近 N 轮（含当前轮）的收益权重，用来观察边际收益是否在下降。"""
        if window_rounds <= 0:
            return 0.0
        cur = self.rounds
        lo = cur - int(window_rounds) + 1
        total = 0.0
        for ev in self.state.get("gain_events") or []:
            try:
                if int(ev.get("round") or 0) >= lo:
                    total += _number(ev.get("weight"), 0.0)
            except (AttributeError, TypeError, ValueError):
                continue
        return total

    # -------------------------------- 决策 --------------------------------- #
    def pressure(self, now: float | None = None) -> float:
        """预算压力（0..1+）：token 与墙钟用量占比的较大者。"""
        return max(self.token_ratio(), self.time_ratio(now))

    def evaluate(self, now: float | None = None) -> str:
        """评估当前状态并写入 ``state["decision"]``，返回 continue/wrapup/stop。"""
        t = float(self._now() if now is None else now)
        tr = self.token_ratio()
        wr = self.time_ratio(t)
        ratio = max(tr, wr)
        stag = self.stagnation_rounds
        self.state["token_ratio"] = tr
        self.state["time_ratio"] = wr
        self.state["pressure"] = ratio
        self.state["evaluated_at"] = t
        stop_ratio = _number(self.state.get("stop_ratio"), 1.0)
        wrap_ratio = _number(self.state.get("wrapup_ratio"), 0.8)
        wrap_stag = int(_number(self.state.get("stagnation_rounds_threshold"), 4))
        stop_stag = int(_number(self.state.get("stagnation_stop_threshold"), 8))

        if not self.enabled:
            decision, reason = CONTINUE, "disabled"
        elif stop_ratio > 0 and ratio >= stop_ratio:
            decision, reason = STOP, "time_budget" if wr >= tr and wr > 0 else "token_budget"
        elif stop_stag > 0 and stag >= stop_stag:
            decision, reason = STOP, "stagnation"
        elif wrap_ratio > 0 and ratio >= wrap_ratio:
            decision, reason = WRAPUP, "time_budget" if wr >= tr and wr > 0 else "token_budget"
        elif wrap_stag > 0 and stag >= wrap_stag:
            decision, reason = WRAPUP, "stagnation"
        else:
            decision, reason = CONTINUE, "within_budget"
        self.state["decision"] = decision
        self.state["reason"] = reason
        self.state["updated_at"] = t
        return decision

    # 语义化别名
    decide = evaluate

    def should_wrapup(self, now: float | None = None) -> bool:
        return self.evaluate(now) in (WRAPUP, STOP)

    def should_stop(self, now: float | None = None) -> bool:
        return self.evaluate(now) == STOP

    # ------------------------------ 优先级缩放 ----------------------------- #
    def priority_scale(self, *, kind: Any = None, decision: str | None = None,
                       now: float | None = None) -> float:
        """返回优先级倍率（0..1.5）。

        * ``continue``：基础 1.0，按收益类型微调（影响/验证 > 发现 > 事实）；
        * ``wrapup``：基础 0.6 —— 泛化意图被压低，高收益类型靠相对倍率保留；
        * ``stop``：0.0。
        ``decision`` 不传时先 ``evaluate(now)`` 取最新决策。
        """
        d = decision if decision in DECISIONS else self.evaluate(now)
        base = PRIORITY_DECISION_FACTOR.get(d, 1.0)
        if base <= 0:
            return 0.0
        k: str | None = None
        if kind is not None:
            try:
                k = normalize_gain_kind(kind)
            except ValueError:
                k = None
        return round(base * PRIORITY_BENEFIT.get(k or "", 1.0), 4)

    def scale_priority(self, priority: Any, *, kind: Any = None,
                       decision: str | None = None, now: float | None = None) -> int:
        """按当前成本/收益决策缩放一个意图优先级（0..100 的整数，便于写回 payload）。"""
        try:
            p = float(priority)
        except (TypeError, ValueError):
            return 0
        if p <= 0:
            return 0
        scale = self.priority_scale(kind=kind, decision=decision, now=now)
        if scale <= 0:
            return 0
        return max(1, min(100, int(round(p * scale))))

    # 别名：adjust_priority(priority, kind=...)
    adjust_priority = scale_priority

    # ------------------------------ 快照 / 持久化 --------------------------- #
    def snapshot(self, now: float | None = None) -> dict[str, Any]:
        """深拷贝当前状态（可 JSON 序列化）；不改变账本。"""
        return copy.deepcopy(self.state)

    def to_dict(self, now: float | None = None) -> dict[str, Any]:
        return self.snapshot(now)

    def save_to_memo(self, memo: dict[str, Any]) -> "AdaptiveBudget":
        return self.attach(memo)

    async def persist(self, store: Any, memo: dict[str, Any] | None = None) -> dict[str, Any]:
        """落盘：挂回 memo，并写 settings 表 ``task.adaptive_budget.<task_id>``。"""
        if isinstance(memo, dict):
            memo[MEMO_KEY] = self.state
        snap = self.snapshot()
        if store is None or not self.task_id:
            return snap
        from qsight.core import state_keys as _sk

        await store.set_setting(_sk.task_key("adaptive_budget", self.task_id), snap)
        return snap

    @classmethod
    async def load(cls, store: Any, task_id: str, *, settings: Any = None,
                   memo: dict[str, Any] | None = None,
                   now: Callable[[], float] | None = None) -> "AdaptiveBudget":
        """读取任务账本：memo 与 settings 表里取进度更完整的一份，并挂回 memo。"""
        from qsight.core import state_keys as _sk

        tid = str(task_id or "")
        stored: Any = None
        if store is not None and tid:
            try:
                stored = await store.get_setting(_sk.task_key("adaptive_budget", tid), None)
            except Exception:
                stored = None
        in_memo = memo.get(MEMO_KEY) if isinstance(memo, dict) else None
        chosen = _pick_more_advanced(in_memo, stored)
        obj = cls(settings=settings, task_id=tid, state=chosen, now=now)
        if isinstance(memo, dict):
            memo[MEMO_KEY] = obj.state
        return obj


def _progress_score(state: Any) -> tuple[int, int, int, float]:
    if not isinstance(state, dict):
        return (-1, -1, -1, -1.0)
    try:
        events = state.get("gain_events") if isinstance(state.get("gain_events"), list) else []
        return (int(state.get("rounds") or 0), int(state.get("tokens_used") or 0),
                len(events), _number(state.get("updated_at"), 0.0))
    except (TypeError, ValueError):
        return (-1, -1, -1, -1.0)


def _pick_more_advanced(a: Any, b: Any) -> Any:
    if not isinstance(a, dict):
        return b if isinstance(b, dict) else None
    if not isinstance(b, dict):
        return a
    return b if _progress_score(b) > _progress_score(a) else a


def state_from_memo(memo: Any) -> dict[str, Any]:
    """同步取任务 memo 里的账本状态（没有则返回空 dict）。"""
    if isinstance(memo, dict):
        st = memo.get(MEMO_KEY)
        if isinstance(st, dict):
            return st
    return {}


def adaptive_terminal_stop(memo: Any, *, action: Any = "converge") -> tuple[bool, str]:
    """adaptive STOP 是否应落成任务终态（``action="stop"``）。

    ``action="converge"``（默认）保持旧行为：只由调用方置 ``memo["converge"]`` 限流收口，
    不结束任务；``action="stop"`` 时返回 ``(True, reason)``，供 planner 在下一次规划边界
    以 ``budget_exhausted`` 终态收尾（不打断在途 worker）。
    """
    if str(action or "converge").strip().lower() != "stop":
        return False, ""
    st = state_from_memo(memo)
    if not st:
        return False, ""
    if str(st.get("decision") or "").strip().lower() != STOP:
        return False, ""
    return True, str(st.get("reason") or "adaptive_stop")


async def hard_token_budget_stop(
    store: Any, task_id: str, settings: Any, *, goals_done: bool = False,
) -> tuple[bool, int, int]:
    """Token counterpart of the max-LLM-calls hard gate at a plan boundary.

    ``task_budget_hard`` enables the gate. Tokens are read from the
    authoritative ``llm_records`` table, so the check does not depend on the
    adaptive ledger having been synced by an earlier round. In-flight workers
    are never interrupted; the task ends with ``budget_exhausted`` at the next
    planning boundary. Returns ``(should_stop, tokens_used, token_budget)``.
    """
    budget = int(getattr(settings, "task_token_budget", 0) or 0)
    if budget <= 0 or goals_done or not bool(getattr(settings, "task_budget_hard", False)):
        return False, 0, max(0, budget)
    row = await store._fetchone(
        "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)+COALESCE(completion_tokens,0)),0) AS t "
        "FROM llm_records WHERE task_id=?", (task_id,))
    used = 0
    if row is not None:
        try:
            used = int(row["t"] or 0)
        except (KeyError, IndexError, TypeError, ValueError):
            used = 0
    return used >= budget, used, budget


# --------------------------------------------------------------------------- #
# planner 上下文：section-level 预算（不再尾部硬截断）
# --------------------------------------------------------------------------- #
#: 固定保留（永不压缩/丢弃）的段落标题前缀：完成门禁、凭据状态、状态卡、
#: 只读安全模式、人工提示、交付优先、操作/授权约束。
PLANNER_PINNED_PREFIXES: tuple[str, ...] = (
    "完成门禁", "凭据状态提醒", "当前事实状态卡", "当前工作胶囊",
    "只读安全模式", "人工新增提示", "交付优先", "用户纠偏", "操作约束", "授权边界",
    "安全约束", "安全提示", "已批准的出网例外",
)
#: 高价值段落（尽量完整保留）：目标/范围/态势/模式/完成标准/派单规则/输出契约、
#: 待领取意图、近期事实/漏洞、世界模型、阻塞/排除/未闭环/未复核等。
PLANNER_HIGH_PREFIXES: tuple[str, ...] = (
    "目标", "授权范围", "当前态势", "任务模式", "完成标准", "派单规则", "输出（",
    "待领取意图", "近期漏洞", "近期事实", "当前目标世代", "战役 / 目标世界模型",
    "能力/效果图", "身份/越权/业务逻辑模型", "结构化战役计划", "当前结构化战役计划",
    "本轮新增优先级",
    "被拦/已耗尽 ledger", "关键阻塞", "收口优先",
    # D75：目标清单、负证据与前提判断是「下一步做什么」的直接依据，
    # 预算吃紧时不应和统计/流水段一起被压成一行摘要。
    "资产", "负证据台账", "世界状态前提推理", "参数空间（还没试过的维度）",
    "Engagement WorkItems",
)
PLANNER_HIGH_CONTAINS: tuple[str, ...] = (
    "阻塞", "卡点", "被拦", "已封闭", "排除", "未闭环", "未复核", "交付优先",
    "只读安全", "人工提示", "门禁", "凭据状态",
)
#: 低价值长段（先压成必要摘要）：历史事实/利用账本/历史经验/手法卡/统计类。
PLANNER_LOW_CONTAINS: tuple[str, ...] = (
    "历史事实", "历史经验", "利用账本", "利用经验", "产出效率", "边际产出",
    "工具使用统计", "手法矩阵", "产出结构", "逐主机", "请求产出画像", "意图去向",
    "节奏参考", "黑板", "任务投影", "事件日志", "预算用量", "相关手法卡",
    "通用经验", "知识卡", "专用工具", "计数节点", "覆盖度", "旧否证",
    "执行监督", "全局审查", "发现池",
)

_PLANNER_SECTION_RE = re.compile(r"(?m)^## ")
_PLANNER_NOTE_RESERVE = 200


def _planner_priority(heading: str) -> int:
    """0=pinned, 1=high, 2=medium, 3=low。未知标题按中价值处理（预算充足时完整保留）。"""
    h = str(heading or "").strip()
    if not h:
        return 0
    if any(h.startswith(p) for p in PLANNER_PINNED_PREFIXES):
        return 0
    if any(h.startswith(p) for p in PLANNER_HIGH_PREFIXES):
        return 1
    if any(k in h for k in PLANNER_HIGH_CONTAINS):
        return 1
    if any(k in h for k in PLANNER_LOW_CONTAINS):
        return 3
    return 2


def _planner_split(text: str) -> list[dict[str, Any]]:
    """按行首 ``## `` 切段；前导（无标题）部分视为 pinned 保留。"""
    raw = str(text or "")
    matches = list(_PLANNER_SECTION_RE.finditer(raw))
    parts: list[dict[str, Any]] = []
    start = 0
    if not matches:
        return [{"heading": "", "full": raw.strip(), "text": raw.strip(), "priority": 0,
                 "index": -1, "orig_len": len(raw.strip()), "compressed": False,
                 "dropped": False}]
    pre = raw[:matches[0].start()].rstrip()
    if pre.strip():
        parts.append({"heading": "", "full": pre, "text": pre, "priority": 0, "index": -1,
                      "orig_len": len(pre), "compressed": False, "dropped": False})
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(raw)
        block = raw[m.start():end].rstrip()
        heading = block.split("\n", 1)[0][3:].strip()
        parts.append({"heading": heading, "full": block, "text": block,
                      "priority": _planner_priority(heading), "index": i,
                      "orig_len": len(block), "compressed": False, "dropped": False})
    return parts


def _planner_clip(block: str, cap: int) -> str:
    """把一段压到 cap 字符以内：保留标题与前半摘要，附压缩说明。

    只有在行边界接近 cap 时才按行切；否则用满 limit 后硬切。旧实现会在
    「第一个换行很早」时留下大量空闲预算（例如 320 上限只留 190 字符），
    让中价值段被不必要地压成一行。
    """
    block = str(block or "")
    cap = max(80, int(cap or 80))
    if len(block) <= cap:
        return block
    reserve = 64
    limit = max(24, cap - reserve)
    head = block[:limit]
    cut = head.rfind("\n")
    if cut >= max(24, int(limit * 0.75)):
        head = head[:cut]
    head = head.rstrip()
    marker = f"\n…[已压缩：原 {len(block)} 字符，保留摘要 {len(head)} 字符]"
    out = head + marker
    if len(out) > cap:
        over = len(out) - cap
        head = head[:max(16, len(head) - over)].rstrip()
        out = head + marker
    return out[:cap]


def fit_context_sections(text: str, *, max_chars: int = 64_000,
                         low_cap_chars: int = 900,
                         medium_cap_chars: int = 2_000,
                         high_cap_chars: int = 4_000,
                         proactive_low_cap: bool = True) -> tuple[str, dict[str, Any]]:
    """按段落预算裁剪 planner 上下文（替代"尾部硬截断"）。

    * **固定保留**：完成门禁 / 凭据状态 / 当前事实状态卡 / 只读安全 / 人工提示 /
      交付优先 / 操作与授权约束（pinned，永不压缩或丢弃）。
    * **低价值长段**（历史事实、利用账本、历史经验、手法卡、各类统计）始终压到
      ``low_cap_chars`` 以内（保留标题 + 必要摘要 + 压缩标记）。
    * 若仍超 ``max_chars``：中价值段压到 ``medium_cap_chars``、高价值段压到
      ``high_cap_chars``；还超则从最低价值/最长的段开始继续压缩，压缩到下限
      （low=160 / medium=320 / high=600 字符）后再丢弃该段；pinned 最后才按需收缩。
    * 完全相同的段落只保留第一次出现（`report["deduped"]`）；`report["over_budget"]`
      表示原始上下文是否真的超过硬上限，供调用方决定是否写预算活动。
    * 输出保持原始段落顺序；只有真正发生压缩/丢弃/去重时才追加一行预算说明。

    返回 ``(fitted_text, report)``；``report`` 可直接写进 activity 日志（不含正文）。
    """
    raw = str(text or "")
    max_chars = max(600, int(max_chars or 64_000))
    low_cap = max(160, int(low_cap_chars or 900))
    medium_cap = max(320, int(medium_cap_chars or 2_000))
    high_cap = max(600, int(high_cap_chars or 4_000))
    report: dict[str, Any] = {
        "changed": False, "original_chars": len(raw), "fitted_chars": len(raw),
        "max_chars": max_chars, "sections_total": 0, "sections_kept": 0,
        "compressed": [], "dropped": [], "pinned_kept": [], "truncated_tail": False,
        "deduped": [], "over_budget": len(raw) > max_chars,
    }
    if not raw:
        return raw, report

    parts = _planner_split(raw)
    report["sections_total"] = len([p for p in parts if p["index"] >= 0])
    report["pinned_kept"] = list(dict.fromkeys(
        p["heading"] or "(preamble)" for p in parts if p["priority"] == 0))

    # 完全相同的段落只保留第一次出现（例如状态卡被两个入口重复注入）。
    # 这是对调用方的兜底；正常应由拼装侧保证只注入一次。
    seen_blocks: set[str] = set()
    deduped: list[str] = []
    unique_parts: list[dict[str, Any]] = []
    for _p in parts:
        _key = _p["full"].strip()
        if _key and _key in seen_blocks:
            deduped.append(_p["heading"] or "(preamble)")
            continue
        if _key:
            seen_blocks.add(_key)
        unique_parts.append(_p)
    parts = unique_parts
    report["deduped"] = deduped

    def rebuild(caps: dict[int, int | None]) -> None:
        for p in parts:
            cap = caps.get(p["priority"])
            if cap is not None and p["orig_len"] > cap:
                p["text"] = _planner_clip(p["full"], cap)
                p["compressed"] = True
            else:
                p["text"] = p["full"]
                p["compressed"] = False
            p["dropped"] = False

    def total() -> int:
        active = [p for p in parts if not p["dropped"] and p["text"].strip()]
        return sum(len(p["text"]) for p in active) + 2 * max(0, len(active) - 1)

    caps: dict[int, int | None] = {
        0: None, 1: None, 2: None,
        3: low_cap if proactive_low_cap else None,
    }
    rebuild(caps)
    changed = any(p["compressed"] for p in parts) or bool(deduped)
    limit = max_chars - (_PLANNER_NOTE_RESERVE if changed else 0)

    if total() > limit:
        # 预算吃紧：中/高价值段也设上限。
        caps = {0: None, 1: high_cap, 2: medium_cap, 3: low_cap}
        rebuild(caps)
        changed = True
        limit = max_chars - _PLANNER_NOTE_RESERVE

    if total() > limit:
        # 仍然超限：从最低价值、最长的段落开始继续压缩；到下限后丢弃该段。
        floors = {1: 600, 2: 320, 3: 160}
        guard = 0
        while total() > limit and guard < 2_000:
            guard += 1
            candidates = [p for p in parts if p["priority"] != 0 and not p["dropped"]
                          and p["text"].strip()]
            if not candidates:
                break
            victim = max(candidates, key=lambda q: (q["priority"], len(q["text"])))
            floor = floors.get(victim["priority"], 320)
            excess = total() - limit
            if len(victim["text"]) > floor:
                new_cap = max(floor, len(victim["text"]) - excess)
                if new_cap >= len(victim["text"]):
                    new_cap = floor
                victim["text"] = _planner_clip(victim["full"], new_cap)
                victim["compressed"] = True
            else:
                victim["dropped"] = True
                victim["text"] = ""

        # pinned 是最后防线：只有 pinned 自身超过 max_chars 才收缩（正常远小于 64K）。
    if total() > max_chars:
        pinned = [p for p in parts if p["priority"] == 0 and p["text"].strip()]
        while total() > max_chars and pinned:
            victim = max(pinned, key=lambda q: len(q["text"]))
            excess = total() - max_chars
            if len(victim["text"]) <= 200:
                break
            new_cap = max(200, len(victim["text"]) - excess)
            if new_cap >= len(victim["text"]):
                new_cap = 200
            victim["text"] = _planner_clip(victim["full"], new_cap)
            victim["compressed"] = True

    kept = [p for p in parts if not p["dropped"] and p["text"].strip()]
    out = "\n\n".join(p["text"] for p in kept)
    compressed = [p for p in parts if p["compressed"] and not p["dropped"]]
    dropped = [p for p in parts if p["dropped"]]
    changed = bool(compressed or dropped or deduped)
    if not changed:
        if len(raw) <= max_chars:
            report["fitted_chars"] = len(raw)
            return raw, report
        # 极端情况：仅尾随空白/多余分隔导致 raw 略超上限；返回规范化文本仍保证 <= max_chars。
        out = "\n\n".join(p["text"] for p in parts if p["text"].strip())
        if len(out) > max_chars:
            out = out[:max_chars]
            report["truncated_tail"] = True
        report["fitted_chars"] = len(out)
        return out, report

    _dedup_txt = f"、去重 {len(deduped)} 段" if deduped else ""
    note = (f"\n\n…[planner 上下文 section 预算：原 {len(raw)} → {len(out)} 字符；"
            f"压缩 {len(compressed)} 段、省略 {len(dropped)} 段{_dedup_txt}；"
            "完成门禁/凭据状态/状态卡/安全与人工提示固定保留]")
    if len(out) + len(note) <= max_chars:
        out += note
    else:
        room = max_chars - len(out)
        if room > 24:
            out += note[:room]
    if len(out) > max_chars:      # 极端兜底：pinned 自身超限时只切尾部
        out = out[:max_chars]
        report["truncated_tail"] = True

    report.update({
        "changed": True,
        "fitted_chars": len(out),
        "sections_kept": len(kept),
        "compressed": [{"heading": p["heading"], "before": p["orig_len"],
                        "after": len(p["text"])} for p in compressed],
        "dropped": [p["heading"] for p in dropped],
        "deduped": deduped,
        "pinned_kept": list(dict.fromkeys(
            p["heading"] or "(preamble)" for p in kept if p["priority"] == 0)),
        "over_budget": len(raw) > max_chars,
    })
    return out, report


__all__ = [
    "AdaptiveBudget", "budget_from_settings", "normalize_gain_kind", "state_from_memo",
    "adaptive_terminal_stop", "hard_token_budget_stop",
    "fit_context_sections", "PLANNER_PINNED_PREFIXES", "PLANNER_HIGH_PREFIXES",
    "PLANNER_HIGH_CONTAINS", "PLANNER_LOW_CONTAINS",
    "CONTINUE", "WRAPUP", "STOP", "DECISIONS", "GAIN_KINDS", "GAIN_WEIGHTS",
    "GAIN_ALIASES", "PRIORITY_BENEFIT", "MEMO_KEY",
]
