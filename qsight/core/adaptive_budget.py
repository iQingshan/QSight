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
* **停滞**：连续没有收益事件的**完整轮次**数 ``stagnation_rounds``；
  任一次收益立刻清零。
* **优先级缩放**：预算吃紧时压低泛化意图（事实/未知类型），相对保留
  高收益意图（finding/verified/impact）的优先级。
"""

from __future__ import annotations

import copy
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
                "gain_count"):
        try:
            state[key] = max(0, int(state.get(key) or 0))
        except (TypeError, ValueError):
            state[key] = 0
    for key in ("gain_score", "pressure", "token_ratio", "time_ratio"):
        state[key] = max(0.0, _number(state.get(key), 0.0))
    for key in ("started_at", "updated_at", "evaluated_at", "last_gain_at"):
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
        self.state["round_has_gain"] = True
        self.state["stagnation_rounds"] = 0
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


__all__ = [
    "AdaptiveBudget", "budget_from_settings", "normalize_gain_kind", "state_from_memo",
    "CONTINUE", "WRAPUP", "STOP", "DECISIONS", "GAIN_KINDS", "GAIN_WEIGHTS",
    "GAIN_ALIASES", "PRIORITY_BENEFIT", "MEMO_KEY",
]
