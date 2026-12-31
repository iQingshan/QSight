"""TSecBench 比赛编排：把平台上的题交给 QSight 自己解题（v0.8）。

一条题的生命周期：

    start(容器) → 建 QSight 任务（scope=容器地址，goal=题面+取 flag）
        → 轮询任务 & 扫描 flag → submit（可多次）
        → close(容器) → 记录得分

设计取舍
--------
* **编排在引擎层，不在图里**：每题是一个独立 QSight 任务，失败/超时互不影响；
* **flag 由平台扫描提取**，不指望模型主动交卷（见 `bench/flags.py`）；
* **失败重开**：0 flag 或任务 failed 时，先 close 再 start 一个新容器重试一次
  （官方最佳实践：容器被 agent 打坏时 stop→start 换新环境）；
* **并发上限 3**：平台硬限制，超了会 `invalid_state`。

状态持久化在 settings `bench.tsec.state`，进程重启后前端仍能看到进度。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any

from qsight.bench.flags import dedupe, flags_from_task
from qsight.bench.tsecbench import TSecBench, TSecError
from qsight.bench import recovery as _recovery
from qsight.core import state_keys as _sk
from qsight.core import terminal_semantics as _tsem
from qsight.core import engagement_scheduler as _es

STATE_KEY = "bench.tsec.state"
TERMINAL = {"done", "failed", "stopped", "paused", "timed_out", "interrupted"}
#: 末段"有进展"续期：每次 +10 分钟，最多 2 次（docs/135：外层硬超时必须把它算进去）
EXTEND_STEP_S = 600
EXTEND_MAX = 2
#: 让位次数上限（模块级：_solve 的 rich-retry 分支也要用，局部变量会 NameError）
YIELD_MAX = 2
#: 有产出（high/critical 或候选）的失败题，额外再给几个窗口（docs/137 P0-1）
RICH_RETRY_MAX = 2
#: 追加窗口的长度上限（秒）：只够"把已确认的用掉"，不吃整段（docs/146）
RICH_SLICE_S = 600

# ---- docs/350/354：三阶段调度（triage 快速覆盖 → deep → second pass） ----
# 预算常量与政策层同源；Arena 只做设置读取/夹取与执行层适配。
#: Stage1 单题首次快速轮巡：8–12 分钟（按时间片累计，不含排队等待）。
TRIAGE_SLICE_MIN_S = _es.TRIAGE_MIN_S
TRIAGE_SLICE_MAX_S = _es.TRIAGE_MAX_S
TRIAGE_SLICE_S = _es.TRIAGE_DEFAULT_S
#: Stage1 轮次上限：3–5 轮（任务的 planner rounds 增量）。
TRIAGE_ROUNDS_MIN = _es.TRIAGE_MIN_ROUNDS
TRIAGE_ROUNDS_MAX = _es.TRIAGE_MAX_ROUNDS
TRIAGE_ROUNDS = _es.TRIAGE_DEFAULT_ROUNDS
#: 自适应 triage：最小轮数未满足/进展未收敛时，最多再给一次短续期（不是终态）。
TRIAGE_EXTENSION_S = _es.TRIAGE_EXTENSION_S
TRIAGE_MAX_EXTENSIONS = _es.TRIAGE_MAX_EXTENSIONS
#: Stage2 只给 Stage1 检测到信号的题：30–45 分钟。
DEEP_SLICE_MIN_S = _es.DEEP_MIN_S
DEEP_SLICE_MAX_S = _es.DEEP_MAX_S
DEEP_SLICE_S = _es.DEEP_DEFAULT_S
#: docs/354 Phase C：第二遍短预算 10–20 分钟 / 3–6 轮，只救高潜力 parked 项。
SECOND_PASS_SLICE_MIN_S = _es.SECOND_PASS_MIN_S
SECOND_PASS_SLICE_MAX_S = _es.SECOND_PASS_MAX_S
SECOND_PASS_SLICE_S = _es.SECOND_PASS_DEFAULT_S
SECOND_PASS_ROUNDS_MIN = _es.SECOND_PASS_MIN_ROUNDS
SECOND_PASS_ROUNDS_MAX = _es.SECOND_PASS_MAX_ROUNDS
SECOND_PASS_ROUNDS = _es.SECOND_PASS_DEFAULT_ROUNDS
SECOND_PASS_TOP_N = _es.SECOND_PASS_TOP_N
SECOND_PASS_RESERVE_S = _es.SECOND_PASS_RESERVE_S
#: 单题累计硬上限：60 分钟（Stage1 + Stage2 + 任何续期/重试都不得突破）。
TASK_HARD_STOP_S = _es.TASK_HARD_STOP_S


def _is_window_closed(msg: str) -> bool:
    """平台评测窗口已结束（409 already finished / already completed）。

    这是**整轮终止**信号：不是"这题完成了"，也不是"这个题目不可做"。
    """
    low = str(msg or "").lower()
    return ("already finished" in low or "already completed" in low
            or "window" in low and "closed" in low)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fmt_hms(epoch: float) -> str:
    """把截止时刻显示成本地时间（活动流里看"几点结束"比看秒数直观）。"""
    with contextlib.suppress(Exception):
        return datetime.fromtimestamp(float(epoch)).strftime("%H:%M:%S")
    return "?"


def _diff_rank(d: str) -> int:
    return {"easy": 0, "medium": 1, "hard": 2}.get((d or "").lower(), 3)


class Arena:
    def __init__(self, *, store: Any, manager: Any, settings: Any,
                 client: TSecBench) -> None:
        self.store = store
        self.manager = manager
        self.settings = settings
        self.client = client
        self._job: asyncio.Task | None = None
        # 容器 start/close 串行化：并发 start 会互相把槽位挤掉，
        # 导致"任务刚起来容器就被别人占了"（实测多个任务 30 秒内被杀）
        self._container_lock = asyncio.Lock()
        self._stop = False
        self._state: dict[str, Any] = {}
        #: 待跑队列。`_run_all` 是**工作池**：谁跑完就立刻从队列里补下一条。
        #: 旧实现是 `gather(*items)`，启动时给几条就跑几条 —— 提交 3 题时，
        #: 做完 1 题就有 1 个槽位空转到底（实测 3 题里解出 1 题后另两题仍在跑，
        #: 但空出来的名额没有任何东西去填）。
        self._pending: list[dict] = []
        #: 整轮总预算（时间戳）。0 = 不限。
        self._deadline: float = 0.0
        #: `_save` 去重：签名 + 上次写入时间
        self._saved_sig: str = ""
        self._saved_at: float = 0.0
        self._watching: set[str] = set()
        #: task_id → 真正"拥有生死权"的 watcher（docs/156）。同一任务只允许一个
        #: **会停它**的 watcher：接管者只负责提交，不许停别人的活任务。
        self._watch_owner: dict[str, str] = {}
        self._adopt_tasks: set[Any] = set()
        #: 最近一次 `_run_all` finally 里的收口结果（供并发的 /cleanup 合并返回）
        self._last_cleanup: dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    async def load_state(self) -> dict:
        if not self._state:
            self._state = await self.store.get_setting(STATE_KEY, {}) or {}
            self._state.setdefault("items", {})
        return self._state

    async def _save(self) -> None:
        # 状态没变且 5 秒内刚写过 → 跳过。`bench.tsec.state` 是 18KB 的 JSON，
        # 6h 评测里有 34 处调用点、进度 tick 每 6 秒一次/每任务，
        # 无节流时这些写会一直占着写连接（UI 的读就排在后面）。
        body = {k: v for k, v in self._state.items() if k != "updated_at"}
        sig = json.dumps(body, sort_keys=True, default=str)
        now_ts = datetime.now(timezone.utc).timestamp()
        if sig == self._saved_sig and now_ts - self._saved_at < 5:
            return
        self._state["updated_at"] = _now()
        await self.store.set_setting(STATE_KEY, self._state)
        self._saved_sig, self._saved_at = sig, now_ts

    # ------------------------------------------------------------------ #
    def status(self) -> dict:
        return {
            "running": bool(self._job and not self._job.done()),
            "stop_requested": self._stop,
            "stop_reason": self._state.get("stop_reason", ""),
            "state": self._state,
        }

    async def stop(self) -> dict:
        self._stop = True
        self._state["running"] = False
        await self._save()
        return {"ok": True, "stop_requested": True}

    # ------------------------------------------------------------------ #
    async def _release(self, code: str, *, why: str = "solved") -> None:
        """已解出 → 释放平台容器（docs/181）。

        平台硬上限 3 个活跃实例，而"已解出"的题默认不释放 → 每解一题就吃掉一个并发槽，
        实测 `bctf2026-38` 的 start 被 409 挡回（max active challenge instances reached）。
        关闭**已完成**的题不影响成绩，所以这里与 `auto_close` 解耦，无条件释放。
        """
        with contextlib.suppress(Exception):
            r = await self.free(code)
            await self.store.audit("bench.tsec.release_solved",
                                   {"code": code, "why": why, "result": str(r)[:120]})

    async def free(self, code: str) -> dict:
        """释放容器（stop→start 的第一步，或收尾）。

        ❗**必须带超时，而且不能让它挡住调用方**（docs/121 事故）：
        实测 bctf2026-07 解出后，`free()` 卡在 `_container_lock` 上一百多秒，
        而它占的是**并发槽位** —— 队列因此完全停摆（queue_len 一小时不动）。

        两层保护：
        1. 等锁本身有上限（10 秒），拿不到就直接跳过（宁可泄漏一个容器，
           也不能让整个队列停摆）；
        2. `client.close` 有自己的 timeout/retries，外面再套一层硬超时兜底。
        """
        try:
            try:
                await asyncio.wait_for(self._container_lock.acquire(), timeout=10)
            except (asyncio.TimeoutError, Exception) as exc:
                with contextlib.suppress(Exception):
                    await self.store.audit("bench.tsec.free_lock_timeout",
                                           {"code": code, "error": str(exc)[:120]})
                return {"ok": False, "error": "拿不到容器锁，跳过释放"}
            try:
                return await asyncio.wait_for(self.client.close(code), timeout=45)
            finally:
                with contextlib.suppress(Exception):
                    self._container_lock.release()
        except (TSecError, asyncio.TimeoutError) as exc:
            return {"ok": False, "error": str(exc)[:160]}

    async def submit_flag(self, code: str, flag: str) -> dict:
        from qsight.bench.flags import is_plausible

        # 双保险：自动扫描/模型都可能拿到占位符（flag{...}）。
        # 提交占位符会让平台记一次"答题失败"（实测 118 次被拒里 78 次是这个），
        # 所以这里直接拦掉，只留审计，不打扰平台。
        if not is_plausible(flag):
            await self.store.audit("bench.tsec.skip_placeholder",
                                   {"code": code, "flag": str(flag)[:200]})
            return {"ok": True, "correct": False, "skipped": "placeholder"}
        # 已经在这个题上提交成功过的 flag 不再重复提交（重复会被平台判 duplicate，
        # 在平台日志里同样显示为"答题失败"，干扰判断）
        item0 = self._state.setdefault("items", {}).setdefault(code, {})
        if str(flag).lower() in {str(f).lower() for f in (item0.get("submitted") or [])}:
            return {"ok": True, "correct": False, "skipped": "duplicate"}
        # 平台已经拒过的同一个值不再提交：b-01 的错值被提交了 7 次，全是噪音。
        # 黑名单持久化在 audit（跨任务、跨重启有效）。
        from qsight.bench.flags import rejected_flags

        rejected = await rejected_flags(self.store, code) | {
            str(f).lower() for f in (item0.get("rejected") or [])}
        if str(flag).lower() in rejected:
            await self.store.audit("bench.tsec.skip_rejected",
                                   {"code": code, "flag": str(flag)[:200]})
            return {"ok": True, "correct": False, "skipped": "rejected_before"}
        try:
            res = await self.client.submit(code, flag)
        except TSecError as exc:
            # `duplicate` 不是"答错"，是"这个 flag 平台早就记录成对了"（重启/换进程后
            # 内存态丢失就会撞到）。把它当失败会让 agent 永远不知道这题已经有分，
            # 于是原地重复打同一个入口 —— 实测 b-01 在 32 分钟里把同一个 flag1
            # 重读了 4 次，就是因为这条分支把它记成了错值。
            if str(exc.code or "").lower() == "duplicate":
                item = self._state.setdefault("items", {}).setdefault(code, {})
                subs = item.setdefault("submitted", [])
                if flag not in subs:
                    subs.append(flag)
                await self.store.audit("bench.tsec.submit_duplicate",
                                       {"code": code, "flag": str(flag)[:200],
                                        "error": exc.message})
                return {"ok": True, "correct": False, "already": True,
                        "code": exc.code, "error": exc.message}
            return {"ok": False, "correct": False, "code": exc.code, "error": exc.message}
        item = self._state.setdefault("items", {}).setdefault(code, {})
        item.setdefault("submitted", [])
        if res.get("correct"):
            item["submitted"].append(flag)
            item["score"] = int(res.get("cumulative_score") or 0)
            item["correct_flags"] = int(res.get("correct_flag_count") or 0)
            item["total_flags"] = int(res.get("total_flag_count") or 0)
        else:
            # 记进内存态，下一轮直接跳过（audit 里已有持久记录）
            item.setdefault("rejected", [])
            if flag not in item["rejected"]:
                item["rejected"].append(flag)
        await self._save()
        return {"ok": True, **res}

    # ------------------------------------------------------------------ #
    async def run(self, *, codes: list[str] | None = None, max_concurrent: int = 3,
                  per_task_timeout_s: int = 0, max_attempts: int = 3,
                  auto_close: bool = True, order: str = "score_easy",
                  total_budget_s: int = 0,
                  web_only: bool | None = None) -> dict:
        """启动整轮比赛。返回启动回执；实际进度看 status()。"""
        # 上一轮 stop 之后 `_job` 可能还在收尾（等在跑的 _solve 返回），
        # 旧代码这里会直接回"已有比赛在跑"，于是**新一轮永远起不来**。
        # 这里先给 15 秒自然收尾，收不掉就取消（docs/150）。
        if self._job and not self._job.done() and self._stop:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self._job), timeout=15)
        if self._job and not self._job.done():
            if not self._stop:
                return {"ok": False, "error": "已有比赛在跑", "status": self.status()}
            with contextlib.suppress(Exception):
                self._job.cancel()
                await asyncio.sleep(0.2)
        self._stop = False

        # docs/339：先看持久化的 arena job 是不是「中途被打断」的同一轮。
        # 是 → 从 `bench.tsec.state` 恢复队列并接管当前 running 任务，**不重新开局**；
        # 这样 keeper 重启后调用 /api/tsec/run 也不会把旧 running 判死再开一份。
        self._web_only_override = None
        await self.load_state()
        _saved_running = bool(self._state.get("running")
                              and not self._state.get("finished_at"))
        if web_only is not None:
            _web_only = bool(web_only)
        elif _saved_running and isinstance(self._state.get("web_only"), bool):
            # 恢复同一轮时沿用该轮已经生效的 Web 范围
            _web_only = bool(self._state.get("web_only"))
        else:
            _web_only = self._web_only_enabled(None)
        self._web_only_override = _web_only
        _resumed = await self._resume_job(
            max_concurrent=max_concurrent, per_task_timeout_s=per_task_timeout_s,
            max_attempts=max_attempts, auto_close=auto_close)
        if _resumed is not None:
            return _resumed
        # 明确的新一轮（非恢复）：清掉上一轮的窗口结束标记，再继续正常 pick/开跑。
        self._state.pop("window_ended_at", None)
        self._state["stop_reason"] = ""

        vpn = await self.client.preflight()
        if not vpn.get("ok"):
            return {"ok": False, "stage": "preflight",
                    "error": "VPN 未连通：请先连接靶场 VPN（无法访问 10.0.100.58）",
                    "vpn": vpn}

        items = await self.client.challenges()
        items = self._enrich_challenge_descriptions(items)
        _excluded = self._scope_excluded_codes(items, codes) if _web_only else []
        if order == "salvage":
            pool = self._pick(items, codes, "given" if codes else "score",
                              web_only=_web_only)
            picked = await self._salvage_order(pool)
        else:
            picked = self._pick(items, codes, order, web_only=_web_only)
        if not picked:
            _why = ("没有可做的题（全部已完成或 web_only 范围过滤后为空）"
                    if _web_only else "没有可做的题（全部已完成或筛选为空）")
            return {"ok": False, "error": _why,
                    "web_only": bool(_web_only),
                    "excluded_non_web": _excluded}

        await self.load_state()
        self._stop = False
        # 启动一致性（docs/339）：窗口结束残留先收口；同题重复 running 先收敛成一个，
        # 后续 `_solve` 只接管 canonical 任务，绝不再 spawn 第二个。
        with contextlib.suppress(Exception):
            _consistency = await _recovery.startup_consistency(
                self.store, manager=self.manager, arena_state=self._state)
            if _consistency.get("window_ended"):
                return {"ok": False, "window_ended": True,
                        "error": "评测窗口已结束；已收口遗留任务（未重新开局）",
                        "stop_reason": _consistency.get("reason", "")}
        await self._sync_state(items)
        # docs/356：先为全部 picked 建立/补齐 item 记录，时间银行初始快照才能把
        # “未跑 triage 的期望成本”计入预留；否则启动瞬间会高估 bank。
        _its0 = self._state.setdefault("items", {})
        for _c in picked:
            _code0 = str(_c.get("unique_code") or "")
            if not _code0:
                continue
            _it0 = _its0.setdefault(_code0, {"code": _code0, "submitted": []})
            _it0.setdefault("code", _code0)
            _it0.setdefault("submitted", [])
            if _c.get("description"):
                _it0.setdefault("description", str(_c.get("description"))[:2000])
            if _c.get("difficulty"):
                _it0.setdefault("difficulty", _c.get("difficulty"))
            _it0.setdefault("total_score", int(_c.get("total_score") or 0))
            _it0.setdefault("flag_count", int(_c.get("flag_count") or 1))
            if not _it0.get("status"):
                _it0["status"] = "queued"
        # docs/350：新一轮开始时清掉上一轮的 Stage 账本；仍在跑/已接管的题保留
        # 原有进度（它们由 `_adopt_all_running` / `_solve` 续跑）。
        if self._two_stage_enabled():
            for _c in picked:
                _it = (self._state.get("items") or {}).get(
                    str(_c.get("unique_code") or ""))
                if _it and str(_it.get("status") or "") not in {
                        "running", "starting", "retry", "waiting_slot"}:
                    self._reset_stage_state(_it)
        # 队列 = 本轮选中的全部题目；`_run_all` 会按 max_concurrent 从中取，
        # 每完成一条就补下一条。想中途加题用 `enqueue()`。
        self._pending = list(picked)
        # 全量接管（docs/132 ①）：不等队列，先把仍在跑的任务挂上 watcher。
        with contextlib.suppress(Exception):
            self._watching = set()
            self._watch_owner.clear()
            _n = await self._adopt_all_running(per_task_timeout_s=per_task_timeout_s)
            if _n:
                await self.store.audit("bench.adopt_all", {"count": _n})
        _now_ts = datetime.now(timezone.utc).timestamp()
        self._deadline = 0.0
        if total_budget_s and total_budget_s > 0:
            self._deadline = _now_ts + float(total_budget_s)
        self._state["started_ts"] = _now_ts
        self._state.pop("budget_warning", None)
        self._state.pop("time_bank_warning", None)
        _two_stage = self._two_stage_enabled()
        _dynamic = self._dynamic_time_bank_enabled()
        self._state.update({"running": True, "started_at": _now(), "order": order,
                            "max_concurrent": max_concurrent,
                            "per_task_timeout_s": per_task_timeout_s,
                            "total_budget_s": int(total_budget_s or 0),
                            "deadline_at": self._deadline,
                            "max_attempts": int(max_attempts),
                            "auto_close": bool(auto_close),
                            "two_stage": bool(_two_stage),
                            "triage_slice_s": (self._effective_triage_budget_s()
                                               if _two_stage else 0),
                            "triage_base_s": (self._triage_base_s()
                                              if _two_stage else 0),
                            "triage_rounds": self._triage_rounds() if _two_stage else 0,
                            "deep_slice_s": self._deep_slice_s() if _two_stage else 0,
                            "hard_stop_s": self._hard_stop_s() if _two_stage else 0,
                            "web_only": bool(_web_only),
                            "scope_excluded": list(_excluded),
                            "scope_excluded_count": len(_excluded),
                            "dynamic_time_bank": bool(_dynamic),
                            "deep_top_n": self._deep_top_n() if _two_stage else 0,
                            "codes": [str(c.get("unique_code") or "") for c in picked],
                            "round_codes": [str(c.get("unique_code") or "")
                                            for c in picked],
                            "resume_count": 0,
                            "queue_len": len(self._pending),
                            "expected_score": sum(int(c.get("total_score") or 0)
                                                  for c in picked)})
        # 时间银行初始快照（写入 state 供 /status 与复盘查看 bank/预留/准入原因）
        if _dynamic:
            self._time_bank_snapshot(_now_ts)
        # 预算-队列一致性（docs/114 E7）：队列跑不完时提前说清楚，
        # 而不是按顺序派到超时才发现尾部几道题一次都没启动。
        # 实测一轮里 18 道题排队、总预算只剩 1.92h、单题 29 分钟 × 3 并发 = 需 2.9h。
        _est_slice = (self._effective_triage_budget_s()
                      if _two_stage else per_task_timeout_s)
        if self._deadline and _est_slice and max_concurrent:
            _rounds = max(1.0, len(self._pending) / float(max_concurrent))
            _need = _rounds * float(_est_slice)
            _left = self._deadline - datetime.now(timezone.utc).timestamp()
            if _need > _left:
                self._state["budget_warning"] = (
                    f"队列 {len(self._pending)} 题首轮覆盖约需 {_need / 3600:.2f}h，"
                    f"而剩余预算只有 {max(0.0, _left) / 3600:.2f}h —— "
                    "尾部题目大概率轮不到；两阶段调度已让未尝试的题优先，"
                    "必要时用 enqueue(front=True) 插队或调小 triage_slice_s。")
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        "", 0, 0, "system", "预算不足覆盖队列",
                        self._state["budget_warning"], kind="system")
            if _two_stage:
                self._state["triage_coverage_eta_s"] = int(_need)
        if _dynamic:
            _tb = self._state.get("time_bank") or {}
            if float(_tb.get("bank_slot_s") or 0.0) < 0.0:
                self._state["time_bank_warning"] = (
                    f"时间银行不足：bank≈{float(_tb.get('bank_slot_s') or 0) / 3600:.2f} "
                    "slot-h（triage 期望 + deep 承诺 + 第二遍预留 + 25% overhead "
                    "已超过可用槽位）；不会按满额预算硬塞 deep，先保 triage 覆盖。")
        await self._save()

        self._job = asyncio.create_task(self._run_all(
            picked, max_concurrent=max_concurrent, per_task_timeout_s=per_task_timeout_s,
            max_attempts=max_attempts, auto_close=auto_close))
        await self.store.audit("bench.tsec.run", {"codes": [c["unique_code"] for c in picked],
                                                 "concurrent": max_concurrent})
        return {"ok": True, "picked": [{"code": c["unique_code"], "score": c.get("total_score")}
                                       for c in picked],
                "concurrent": max_concurrent,
                "web_only": bool(_web_only),
                "excluded_non_web": list(_excluded)}

    # ------------------------------------------------------------------ #
    # docs/339：arena job 可恢复 / 幂等接管 / 窗口结束统一收口
    # ------------------------------------------------------------------ #
    async def _drop_adopt_watchers(self) -> None:
        """Cancel watchers created by a previous `adopt_running` (state only, no task stop)."""
        for t in list(self._adopt_tasks):
            if not t.done():
                t.cancel()
        if self._adopt_tasks:
            with contextlib.suppress(Exception):
                await asyncio.gather(*list(self._adopt_tasks), return_exceptions=True)
            self._adopt_tasks.clear()

    async def _resume_job(self, *, max_concurrent: int = 3,
                          per_task_timeout_s: int = 0, max_attempts: int = 1,
                          auto_close: bool = True) -> dict | None:
        """Restore an interrupted arena job from persisted state.

        Returns a result dict when this call handled the request (resumed, or
        refused because the window ended); returns ``None`` when there is no
        resumable job and the caller should start a fresh run.

        The reconstruction is intentionally conservative:
        * running DB tasks are adopted (via ``startup_consistency`` + `_solve`);
        * in-flight arena items go back into the queue (same order as saved);
        * solved / not_run / partial items stay terminal; completed platform
          challenges are re-synced and skipped;
        * persisted deadline / max_concurrent / attempts / auto_close are reused.
        """
        st = self._state or {}
        if (getattr(self, "_web_only_override", None) is None
                and isinstance(st.get("web_only"), bool)):
            # 恢复同一轮时沿用该轮已生效的 Web 范围（显式 /run?web_only= 不会被重启改掉）
            self._web_only_override = bool(st["web_only"])
        if _recovery.state_window_ended(st):
            reason = str(st.get("stop_reason") or "eval_window_end")
            with contextlib.suppress(Exception):
                await self.window_end_cleanup(reason=reason, release_containers=True)
            return {"ok": False, "window_ended": True, "stop_reason": reason,
                    "error": "评测窗口已结束；已收口遗留 running 任务（未重新开局）"}
        if not (st.get("running") and not st.get("finished_at")):
            return None
        try:
            saved_deadline = float(st.get("deadline_at") or 0)
        except (TypeError, ValueError):
            saved_deadline = 0.0
        # 老 state 没写 deadline_at：按 started_at + total_budget_s 还原，避免重启后预算清零。
        if not saved_deadline and float(st.get("total_budget_s") or 0) > 0 and st.get("started_at"):
            with contextlib.suppress(Exception):
                _started = datetime.fromisoformat(
                    str(st["started_at"]).replace("Z", "+00:00"))
                saved_deadline = (_started + timedelta(
                    seconds=float(st["total_budget_s"]))).timestamp()
                st["deadline_at"] = saved_deadline
        if saved_deadline and time.time() >= saved_deadline:
            with contextlib.suppress(Exception):
                await self.window_end_cleanup(reason="total_budget_exhausted",
                                              release_containers=True)
            return {"ok": False, "window_ended": True,
                    "error": "总预算已到点；已收口遗留 running 任务（未重新开局）"}

        await self._drop_adopt_watchers()
        platform_items: list[dict] = []
        with contextlib.suppress(Exception):
            platform_items = await self.client.challenges() or []
        by_code = {str(c.get("unique_code") or ""): c for c in platform_items
                   if c.get("unique_code")}

        # 1) 收敛重复 running + 拿到当前 canonical 任务（不 spawn）
        consistency: dict = {}
        with contextlib.suppress(Exception):
            consistency = await _recovery.startup_consistency(
                self.store, manager=self.manager, arena_state=st)
        if consistency.get("window_ended"):
            return {"ok": False, "window_ended": True,
                    "error": "评测窗口已结束；已收口遗留任务（未重新开局）"}
        live = {str(c): t for c, t in (consistency.get("canonical") or {}).items()}
        saved_items = st.get("items") or {}
        selected = st.get("codes")
        if isinstance(selected, list) and selected:
            codes = [str(c) for c in selected]
        else:
            codes = [str(c) for c, it in saved_items.items()
                     if isinstance(it, dict)
                     and str(it.get("status") or "") in
                     {"running", "starting", "retry", "queued", "waiting_slot", "stale"}]
        for c in list(live):
            if c not in codes:
                codes.append(c)                 # live task not in saved queue: still adopt it
        pending: list[dict] = []
        seen: set[str] = set()
        for code in codes:
            if not code or code in seen:
                continue
            it = saved_items.get(code) if isinstance(saved_items.get(code), dict) else {}
            status = str(it.get("status") or "")
            if (status in {"solved", "not_run", "partial", "finished_on_platform",
                           "failed", "unfinished"}
                    and code not in live):
                continue                      # 上一轮已收口的结果不在恢复时重跑
            ch = by_code.get(code)
            if ch is not None:
                cf = int(ch.get("correct_flag_count") or 0)
                tf = int(ch.get("flag_count") or 1) or 1
                if bool(ch.get("is_completed")) or cf >= tf:
                    it.update({"status": "solved", "updated_at": _now(),
                               "synced": "platform_completed"})
                    saved_items[code] = it
                    st["items"] = saved_items
                    # 平台已通关但旧任务仍 running：立刻停掉并释放容器，别再续跑。
                    if code in live:
                        with contextlib.suppress(Exception):
                            await self.manager.stop(
                                live[code].get("id"), reason="platform_completed")
                        with contextlib.suppress(Exception):
                            await self._release(code, why="resumed_platform_completed")
                    continue
            else:
                # 平台查询失败：只恢复仍有 running 任务或在途的题，不凭空造新题。
                if code not in live and status not in {
                        "running", "starting", "retry", "queued", "waiting_slot", "stale"}:
                    continue
                ch = {"unique_code": code,
                      "difficulty": it.get("difficulty", ""),
                      "total_score": it.get("score", 0),
                      "flag_count": it.get("flag_count", 1),
                      "description": it.get("description", ""),
                      "container_addr": it.get("addr") or []}
            pending.append(ch)
            seen.add(code)
        # docs/356：恢复旧 job 时也遵守 Web-only 范围，非 Web 残留不再回队。
        _scope_excluded: list[str] = []
        if self._web_only_enabled() and pending:
            _kept: list[dict] = []
            for _ch in pending:
                _c = str(_ch.get("unique_code") or "")
                _it = saved_items.get(_c) if isinstance(saved_items.get(_c), dict) else {}
                if self._item_is_web(_it, _ch):
                    _kept.append(_ch)
                else:
                    _scope_excluded.append(_c)
                    if isinstance(_it, dict):
                        _it["scope"] = "non_web"
            if _scope_excluded:
                pending = _kept
                _prev = list(st.get("scope_excluded") or [])
                st["scope_excluded"] = sorted(set(_prev + _scope_excluded))
                st["scope_excluded_count"] = len(st["scope_excluded"])
                st["items"] = saved_items
        if not pending:
            st["running"] = False
            st["finished_at"] = _now()
            await self._save()
            return None
        saved_max = max(1, int(st.get("max_concurrent") or max_concurrent or 3))
        saved_timeout = int(st.get("per_task_timeout_s") or per_task_timeout_s or 0)
        saved_attempts = max(1, int(st.get("max_attempts") or max_attempts or 1))
        saved_auto = bool(st.get("auto_close", auto_close))
        _round_codes = [str(c) for c in (st.get("round_codes") or codes or [])
                        if str(c) and str(c) not in set(_scope_excluded)]
        _round_codes = list(dict.fromkeys(
            _round_codes + [str(c.get("unique_code") or "") for c in pending]))
        self._stop = False
        self._pending = pending
        self._deadline = saved_deadline
        self._watching = set()
        self._watch_owner.clear()
        with contextlib.suppress(Exception):
            await self._adopt_all_running(per_task_timeout_s=saved_timeout)
        st.update({
            "running": True, "resumed_at": _now(),
            "resume_count": int(st.get("resume_count") or 0) + 1,
            "queue_len": len(pending), "stop_reason": "",
            "max_concurrent": saved_max, "per_task_timeout_s": saved_timeout,
            "max_attempts": saved_attempts, "auto_close": saved_auto,
            "deadline_at": saved_deadline,
            "web_only": bool(self._web_only_enabled()),
            "dynamic_time_bank": bool(self._dynamic_time_bank_enabled()),
            "codes": [str(c.get("unique_code") or "") for c in pending],
            "round_codes": _round_codes,
        })
        if self._dynamic_time_bank_enabled():
            self._time_bank_snapshot()
        await self._save()
        await self.store.audit("bench.tsec.run_resumed", {
            "codes": [str(c.get("unique_code") or "") for c in pending],
            "live": sorted(live), "resume_count": st["resume_count"]})
        self._job = asyncio.create_task(self._run_all(
            pending, max_concurrent=saved_max, per_task_timeout_s=saved_timeout,
            max_attempts=saved_attempts, auto_close=saved_auto))
        return {"ok": True, "resumed": True, "live": sorted(live),
                "picked": [{"code": str(c.get("unique_code") or ""),
                            "score": c.get("total_score")} for c in pending],
                "concurrent": saved_max}

    async def resume_job(self, *, max_concurrent: int | None = None,
                         per_task_timeout_s: int | None = None,
                         max_attempts: int | None = None,
                         auto_close: bool | None = None) -> dict:
        """Keeper-facing idempotent entry: resume the arena job or adopt live tasks.

        Never spawns a new task when DB running tasks exist: either the saved
        job is rebuilt around them, or watchers are attached to them directly.
        """
        if self._job and not self._job.done():
            if not self._stop:
                return {"ok": True, "running": True, "already": True,
                        "status": self.status()}
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self._job), timeout=15)
        await self.load_state()
        st = self._state
        mc = max_concurrent if max_concurrent is not None else int(
            st.get("max_concurrent") or 3)
        pt = per_task_timeout_s if per_task_timeout_s is not None else int(
            st.get("per_task_timeout_s") or 0)
        ma = max_attempts if max_attempts is not None else int(
            st.get("max_attempts") or 1)
        ac = auto_close if auto_close is not None else bool(st.get("auto_close", True))
        res = await self._resume_job(max_concurrent=mc, per_task_timeout_s=pt,
                                     max_attempts=ma, auto_close=ac)
        if res is not None:
            return res
        return await self.adopt_running(per_task_timeout_s=pt)

    async def adopt_running(self, *, per_task_timeout_s: int = 0) -> dict:
        """Attach watchers to current running DB tasks without spawning anything."""
        await self.load_state()
        if self._job and not self._job.done() and not self._stop:
            return {"ok": True, "adopted": 0, "already": 1, "running": True}
        live_adopt = [t for t in self._adopt_tasks if not t.done()]
        if live_adopt:
            return {"ok": True, "adopted": 0, "already": len(live_adopt)}
        self._pending = []
        self._watching = set()
        self._watch_owner.clear()
        n = 0
        with contextlib.suppress(Exception):
            await _recovery.startup_consistency(
                self.store, manager=self.manager, arena_state=self._state)
            n = await self._adopt_all_running(
                per_task_timeout_s=per_task_timeout_s or int(
                    self._state.get("per_task_timeout_s") or 0))
        if n:
            self._state["running"] = True
            self._state["adopted_at"] = _now()
            await self._save()
            with contextlib.suppress(Exception):
                await self.store.audit("bench.tsec.adopt_running", {"adopted": n})
        return {"ok": True, "adopted": n, "already": 0}

    async def window_end_cleanup(self, *, reason: str = "eval_window_end",
                                 release_containers: bool = True) -> dict:
        """Close this round: stop tasks, mark timed_out/interrupted, release everything."""
        self._stop = True
        await self.load_state()
        # 先把原因写进 state 再等 `_run_all` 收尾：它的 finally 会用 state.stop_reason
        # 决定窗口结束收口（timed_out + 关容器），而不是退化成手动停止（interrupted）。
        _prior_reason = str(self._state.get("stop_reason") or "")
        if (reason in _recovery.WINDOW_END_REASONS
                or _prior_reason not in _recovery.WINDOW_END_REASONS):
            self._state["stop_reason"] = reason
        job = self._job
        if job is not None and not job.done():
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(job), timeout=20)
            if not job.done():
                job.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await job
        _prior = getattr(self, "_last_cleanup", None) or {}
        if _prior and job is not None:
            self._last_cleanup = {}
        await self._drop_adopt_watchers()
        self._state["running"] = False
        rep = await _recovery.window_end_cleanup(
            self.store, manager=self.manager, state=self._state,
            client=self.client if release_containers else None, reason=reason)
        if _prior:
            rep = {**rep,
                   "count": int(rep.get("count") or 0) + int(_prior.get("count") or 0),
                   "task_ids": list(dict.fromkeys(
                       list(_prior.get("task_ids") or []) + list(rep.get("task_ids") or []))),
                   "codes": list(dict.fromkeys(
                       list(_prior.get("codes") or []) + list(rep.get("codes") or []))),
                   "tasks": _prior.get("tasks") or rep.get("tasks")}
        self._state["running"] = False
        self._state["queue_len"] = 0
        self._pending = []
        self._watching = set()
        self._watch_owner.clear()
        await self._save()
        return rep

    async def _sync_state(self, items: list[dict]) -> None:
        """开跑前对齐平台真实状态。

        * 平台已完成的题 → 标 solved（重跑是纯浪费，且会占槽位）；
        * 上一轮遗留的 running/waiting_slot 条目 → 标 stale（否则永远"在跑"，
          前端看不到真实进度，guard 也会以为还有活干）。
        """
        by_code = {str(x.get("unique_code")): x for x in items}
        its = self._state.setdefault("items", {})
        # 先补录：平台早已解出但本地没有条目的题（换题/重置 state 后会丢）
        for code, ch in by_code.items():
            done_n = int(ch.get("correct_flag_count") or 0)
            need_n = int(ch.get("flag_count") or 1)
            if done_n and done_n >= need_n and code not in its:
                its[code] = {"code": code, "status": "solved",
                             "score": int(ch.get("total_score") or 0),
                             "correct_flags": done_n, "total_flags": need_n,
                             "updated_at": _now(), "synced": "platform_flags"}
        for code, item in its.items():
            ch = by_code.get(code)
            done_n = int((ch or {}).get("correct_flag_count") or 0)
            need_n = int((ch or {}).get("flag_count") or 1)
            if ch and done_n and done_n >= need_n:
                item.update({"status": "solved", "score": int(ch.get("total_score") or 0),
                             "correct_flags": int(ch.get("correct_flag_count") or 0),
                             "total_flags": int(ch.get("flag_count") or 1),
                             "updated_at": _now(), "synced": "platform_completed"})
            elif item.get("status") in {"running", "waiting_slot", "starting", "retry", "stale"}:
                # 预算已耗尽（deadline 过期且续期用尽）→ 直接判 failed，不要下次重启又起
                # 一个"60 秒任务"（docs/184；docs/170 的过期宽限只有 60s）。
                _dl = float(item.get("deadline_at") or 0)
                _ext = int(item.get("total_extend") or 0)
                if _dl and _dl < time.time() and _ext >= EXTEND_MAX:
                    item.update({"status": "failed", "updated_at": _now(),
                                 "watch_exit": "budget_exhausted",
                                 "error": f"预算已耗尽（续期 {_ext}/{EXTEND_MAX} 次用尽），不再重跑"})
                    # 判死之后必须**释放容器**（docs/194 P0-A 附带）：平台按容器限 3 个，
                    # 一个 failed 的题抱着容器不放 = 少一个并发位（实测 29 号 failed 仍占着
                    # 10.0.179.218:8080，队列里三道题只能干等）。
                    with contextlib.suppress(Exception):
                        await self._release(code, why="budget_exhausted")
                    # 判死的同时把本地任务也停掉，不能留下 running 任务继续烧 token。
                    with contextlib.suppress(Exception):
                        await self._stop_task(str(item.get("task_id") or ""),
                                              reason="budget_exhausted")
                else:
                    # **DB 里任务仍 running 就不能判 stale**（docs/339）：manager 的
                    # 租约恢复/续跑可能已经把它拉起来，这里要接管而不是重开。
                    _live = None
                    with contextlib.suppress(Exception):
                        _live = await self._find_running_task(code)
                    if _live is not None:
                        item.update({"status": "running", "updated_at": _now(),
                                     "adopted": True, "watch_exit": "",
                                     "task_id": _live.get("id"),
                                     "error": "进程重启，DB 任务仍 running：已接管（不重开题）",
                                     "deadline_at": _dl or (time.time() + 900)})
                    elif await self._addr_alive(item.get("addr")):
                        # **容器还活着就不能判 stale**（docs/193 P0-6 第二处）：进程重启
                        # 只死了本地 agent，容器里的题还在、平台槽位也还占着。旧实现一律
                        # 标 stale → 队列以为它没跑 → 再申请容器 → "容器槽位被占"死循环，
                        # 同时 manager 又把旧任务自动续跑起来，两边对着同一道题重复烧。
                        item.update({"status": "running", "updated_at": _now(),
                                     "adopted": True, "watch_exit": "",
                                     "error": "进程重启，容器仍在：已接管（不重开题）",
                                     "deadline_at": _dl or (time.time() + 900)})
                    else:
                        item.update({"status": "stale", "updated_at": _now(),
                                     "error": "上一轮遗留状态（容器已不存在）"})
        await self._save()
        # 容器对账（docs/157）：平台按**容器**限额（3 个），本地按**任务**限额。
        # 任务结束不等于容器释放：实测 12 已 solve、27/35 任务早已不存在，三个容器
        # 还挂着 `available`，把平台槽位占满 → 队列 28 道题全部"容器槽位被占"空转。
        await self._free_orphan_containers(items)
        # 无容器还在跑的任务（docs/157 ②）：进程重启时 manager 会把所有 status=running
        # 的任务自动续跑，**不看容器还在不在** —— 实测 5 个任务同时烧 token，而容器只有 3 个，
        # 没容器的那两个每个请求都注定失败。容器才是并发单位：没容器的先停，等轮到再续跑
        # （checkpoint 保住意图与事实，不重新开题）。
        await self._stop_containerless_tasks(items)

    async def _stop_containerless_tasks(self, items: list[dict]) -> int:
        """停掉"在跑但没有容器"的本地任务：它们在对着空气打请求。"""
        with_container = {str(ch.get("unique_code") or "") for ch in (items or [])
                          if ch.get("container_status") == "available"}
        stopped = 0
        its = self._state.setdefault("items", {})
        with contextlib.suppress(Exception):
            for t in await self.store.list_tasks(limit=100, status="running"):
                m = re.search(r"(bctf\d{4}-\d+)", str(t.get("title") or ""))
                code = m.group(1) if m else ""
                if not code or code in with_container:
                    continue
                with contextlib.suppress(Exception):
                    await self.manager.stop(t["id"], reason="no_container")
                stopped += 1
                item = its.setdefault(code, {"code": code, "submitted": []})
                _losses = int(item.get("container_losses") or 0) + 1
                item["container_losses"] = _losses
                # 连续两次容器丢失 → 本题环境不稳，本窗口不再占用槽位（docs/206 P0-3）。
                # 实测 7 道 failed 里 4 道是 container_lost / no_container，
                # 每次重开都要重新侦察（旧地址还会残留在事实里）。
                _unstable = _losses >= 2
                item.update({"status": "failed" if _unstable else "queued",
                             "updated_at": _now(),
                             "error": ("环境不稳（容器连续丢失 %d 次），本窗口不再重试" % _losses)
                             if _unstable else "无容器，已停（等槽位再续跑）"})
                with contextlib.suppress(Exception):
                    item["attempt"] = max(1, int(item.get("attempt") or 1) - 1)
        if stopped:
            await self._save()
            await self.store.add_activity(
                "", 0, 0, "system", f"停掉 {stopped} 个无容器任务",
                "重启续跑不看容器：没容器的任务对着空气打请求，白烧 token", kind="system")
        return stopped

    async def _free_orphan_containers(self, items: list[dict]) -> int:
        """把"没有任何任务会用到"的容器关掉，把平台槽位还给队列。

        判据只看客观事实（不看题型）：
        * 平台已通关 / 本地已 solved → 容器留着毫无用处；
        * 题目已 `stale`（上一轮的进程/任务都不存在了）→ 即使还要做，也是新容器更干净。
        有活任务在跑的题一律不动 —— 那才是需要容器的那一个。
        """
        alive: set[str] = set()
        with contextlib.suppress(Exception):
            for t in await self.store.list_tasks(limit=100, status="running"):
                m = re.search(r"(bctf\d{4}-\d+)", str(t.get("title") or ""))
                if m:
                    alive.add(m.group(1))
        freed = 0
        its = self._state.setdefault("items", {})
        for ch in items or []:
            code = str(ch.get("unique_code") or "")
            if not code or ch.get("container_status") in (None, "", "stopped"):
                continue
            if code in alive:
                continue
            item = its.get(code) or {}
            done_n = int(ch.get("correct_flag_count") or 0)
            need_n = int(ch.get("flag_count") or 1) or 1
            wasted = bool(ch.get("is_completed")) or done_n >= need_n \
                or item.get("status") in {"solved", "stale"}
            if not wasted:
                continue
            try:
                await self.client.close(code)
                freed += 1
                await self.store.audit("bench.free_orphan_container",
                                       {"code": code, "status": item.get("status")})
            except Exception:
                continue
        if freed:
            await self.store.add_activity(
                "", 0, 0, "system", f"释放 {freed} 个孤儿容器",
                "已通关/已停止的任务仍占着平台容器槽位，队列因此排队空转", kind="system")
        return freed

    async def _progress_counts(self, task_id: str) -> int:
        """进度指标：事实 + 资产 + 漏洞（任一增加都算"还在推进"）。"""
        try:
            row = await self.store._fetchone(
                "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact')"
                " + (SELECT COUNT(*) FROM task_assets WHERE task_id=?)"
                " + (SELECT COUNT(*) FROM findings WHERE task_id=?) AS c",
                (task_id, task_id, task_id))
            return int((row or {"c": 0})["c"] or 0)
        except Exception:
            return 0

    async def _effective_progress(self, task_id: str) -> int:
        """**有效**产出（docs/206 P0-1）：漏洞 + flag 候选 + 凭据。

        为什么不用 `_progress_counts`：它把"事实"也算进展，而实测 82 条事实的题
        照样解不出来（事实是最便宜、最容易注水的产出）。续期与"是否让位"都该看
        "有没有换来能变现的东西"。
        """
        try:
            row = await self.store._fetchone(
                "SELECT (SELECT COUNT(*) FROM findings WHERE task_id=?)"
                " + (SELECT COUNT(*) FROM flag_candidates WHERE task_id=?)"
                " + (SELECT COUNT(*) FROM credentials WHERE task_id=?) AS c",
                (task_id, task_id, task_id))
            return int((row or {"c": 0})["c"] or 0)
        except Exception:
            return 0

    async def _flag_path_progress(self, task_id: str) -> int:
        """**离 flag 更近**的进度（docs/209 P0-1）：新漏洞 + 新链步 + 凭据 + flag 候选。

        比 `_effective_progress` 严格：它把"链走得动"也算进来，但仍然只有
        "首次出现的东西"才推动计时器 —— 同一 finding 补细节、事实滴灌都不算。
        """
        try:
            row = await self.store._fetchone(
                "SELECT (SELECT COUNT(*) FROM findings WHERE task_id=?)"
                " + (SELECT COUNT(*) FROM flag_candidates WHERE task_id=?)"
                " + (SELECT COUNT(*) FROM credentials WHERE task_id=?)"
                " + (SELECT COALESCE(SUM(CAST(json_extract(payload,'$.cursor') AS INT)),0)"
                "      FROM exploration_nodes WHERE task_id=? AND kind='chain') AS c",
                (task_id, task_id, task_id, task_id))
            return int((row or {"c": 0})["c"] or 0)
        except Exception:
            return 0

    async def _container_lost(self, code: str, item: dict) -> bool:
        """容器是否已被平台回收/关闭（或换了地址）。"""
        try:
            items = await self.client.challenges()
        except Exception:
            return False                      # 查询失败不误判，下一轮再看
        ch = next((x for x in items if str(x.get("unique_code")) == code), None)
        if not ch:
            return False
        if ch.get("is_completed"):
            return False                      # 已通关：正常收尾，不算丢失
        if ch.get("container_status") != "available":
            return True
        addr = [str(a) for a in (ch.get("container_addr") or [])]
        old = [str(a) for a in (item.get("addr") or [])]
        return bool(addr) and bool(old) and addr != old

    async def _salvage_order(self, pool: list[dict]) -> list[dict]:
        """按"抢救价值"排序：有进度但没解出的题排前面。

        sapper 的 stop-loss 思路：时间有限时先救"差一步"的，而不是从头开新题。
        进度取自本地任务：曾有任务、有事实、还没拿到 flag。
        """
        progress: dict[str, int] = {}
        try:
            rows = await self.store._fetchall(
                "SELECT id, title, status FROM tasks WHERE title LIKE '[TSecBench]%'"
                " ORDER BY updated_at DESC LIMIT 200")
            for r in rows:
                title = str(r["title"] or "").replace("[TSecBench]", "").strip()
                if not title:
                    continue
                n = await self.store._fetchone(
                    "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='fact'",
                    (r["id"],))
                progress[title] = max(progress.get(title, 0), int((n or {})["c"] or 0))
        except Exception:
            pass
        return sorted(pool, key=lambda c: (-progress.get(str(c.get("unique_code")), 0),
                                           _diff_rank(c.get("difficulty", "")),
                                           -int(c.get("total_score") or 0)))

    @staticmethod
    def _kind_rank(ch: dict) -> int:
        """题的"入口形态"权重（docs/126）：先跑能直接交互的服务，再跑要下附件的。

        **不是能力判断，是调度偏好**：附件类题（下载 APK 再本地逆向）在工具链不全的
        环境里性价比最低；把槽位先给能直接打接口的题。判定只用客观线索：
        容器端口 + 描述关键词。
        """
        desc = str(ch.get("description") or "").lower()
        addrs = " ".join(str(a) for a in (ch.get("container_addr") or []))
        if any(k in desc for k in ("附件", "下载并分析", "安卓", "android", "安装包", "apk")):
            return 2
        # 只认"确实是 web 入口"的词；"服务"太泛（一个 redis 也叫服务）
        if any(k in desc for k in ("接口", "api", "站点", "网页", "后台", "http://", "https://")) \
                or any(p in addrs for p in (":80", ":443", ":8080", ":5000", ":8000", ":8443")):
            return 0
        return 1

    @staticmethod
    def _pick(items: list[dict], codes: list[str] | None, order: str, *,
              web_only: bool = False) -> list[dict]:
        pool = [c for c in items if not c.get("is_completed")]
        if codes:
            wanted = {c.strip() for c in codes if c.strip()}
            pool = [c for c in pool if c.get("unique_code") in wanted]
        # docs/356：Web-only 范围过滤（按描述/类型关键词，不看题号）。显式 codes
        # 也先经过同一范围规则；unknown fail-open 保留，避免误杀描述缺失的 Web 题。
        if web_only:
            pool = _es.filter_web_scope(pool, web_only=True)
        if order == "given":
            # 严格按调用方给的顺序（平台返回顺序 ≠ 传入顺序，必须按 codes 重排）
            idx = {c: i for i, c in enumerate(codes or [])}
            return sorted(pool, key=lambda x: idx.get(str(x.get("unique_code")), 9999))
        if order == "score":
            pool.sort(key=lambda c: -int(c.get("total_score") or 0))
        elif order == "score_easy":
            pool.sort(key=lambda c: (_diff_rank(c.get("difficulty", "")),
                                     -int(c.get("total_score") or 0)))
        elif order in ("shuffle", "random"):
            # 打乱顺序（docs/151）：固定的"先易后难"会让同一批题永远排前面，
            # 长时间跑下来等于只覆盖前半段。打乱保证**覆盖率**；
            # 设 `QS_SHUFFLE_SEED` 可复现（复盘/对比时用同一个顺序）。
            import random as _random

            _seed = os.environ.get("QS_SHUFFLE_SEED") or ""
            _rnd = _random.Random(_seed) if _seed else _random.Random()
            _rnd.shuffle(pool)
        elif order == "easy_first":
            # 时间盒场景的通用分诊（docs/149）：**先易后难**，再按入口形态、分数。
            # 目标"30 分钟内解决 3 题"时，难题目录占满槽位就是纯亏。
            pool.sort(key=lambda c: (_diff_rank(c.get("difficulty", "")),
                                     Arena._kind_rank(c),
                                     -int(c.get("total_score") or 0)))
        elif order == "web_first":
            # 先服务/接口类，再其它，最后附件类；同组内仍按"简单优先 + 分数高"
            pool.sort(key=lambda c: (Arena._kind_rank(c),
                                     _diff_rank(c.get("difficulty", "")),
                                     -int(c.get("total_score") or 0)))
        elif order == "flags":
            pool.sort(key=lambda c: (-int(c.get("flag_count") or 1),
                                     _diff_rank(c.get("difficulty", ""))))
        return pool

    # ------------------------------------------------------------------ #
    # docs/350：两阶段调度（Stage1 快速轮巡 → Stage2 深挖）+ 队列保护
    # ------------------------------------------------------------------ #
    def _two_stage_enabled(self) -> bool:
        """两阶段调度开关。

        `Settings.two_stage_scheduler` 默认开启；没有注入 settings 的旧单测
        （`Arena.__new__(Arena)`）保持原有单阶段语义，避免破坏历史回归。
        """
        settings = getattr(self, "settings", None)
        if settings is None:
            return False
        return bool(getattr(settings, "two_stage_scheduler", True))

    # ---- docs/356：Web 范围 / 动态时间银行设置读取 ----
    def _web_only_enabled(self, override: bool | None = None) -> bool:
        """是否只跑 Web 题。

        显式传 ``override``（/api/tsec/run?web_only=...）优先；否则读
        ``Settings.web_only``。旧单测的 SimpleNamespace 没有该字段时默认关闭，
        避免破坏历史 ``_pick``/resume 回归；生产 Settings 默认开启。
        """
        if override is not None:
            return bool(override)
        _ov = getattr(self, "_web_only_override", None)
        if _ov is not None:
            return bool(_ov)
        settings = getattr(self, "settings", None)
        if settings is None:
            return False
        return bool(getattr(settings, "web_only", False))

    def _dynamic_scheduling_enabled(self) -> bool:
        """动态 triage 基线/时间银行总开关（真实 Settings 默认开启）。"""
        settings = getattr(self, "settings", None)
        if settings is None or not self._two_stage_enabled():
            return False
        return bool(getattr(settings, "dynamic_time_bank", False))

    def _dynamic_time_bank_enabled(self) -> bool:
        """动态时间银行需要确知全局 deadline；未知窗口时退回固定预算语义。"""
        if not self._dynamic_scheduling_enabled():
            return False
        try:
            return float(getattr(self, "_deadline", 0.0) or 0.0) > 0.0
        except (TypeError, ValueError):
            return False

    def _triage_base_s(self) -> int:
        """triage 基础预算（5–8 分钟，默认 6 分钟）：快速题按实际耗时扣账。"""
        try:
            v = int(getattr(self.settings, "triage_base_s",
                            _es.TRIAGE_BASE_DEFAULT_S)
                    or _es.TRIAGE_BASE_DEFAULT_S)
        except (TypeError, ValueError):
            v = _es.TRIAGE_BASE_DEFAULT_S
        return max(_es.TRIAGE_BASE_MIN_S, min(_es.TRIAGE_BASE_MAX_S, v))

    def _deep_top_n(self) -> int:
        """每轮最多准入多少个高信号题进入 deep（Top N）。"""
        try:
            v = int(getattr(self.settings, "deep_top_n",
                            _es.DEEP_TOP_N_DEFAULT)
                    or _es.DEEP_TOP_N_DEFAULT)
        except (TypeError, ValueError):
            v = _es.DEEP_TOP_N_DEFAULT
        return max(1, min(50, v))

    def _effective_triage_budget_s(self) -> int:
        """当前模式下单题 triage 预算：动态调度用 5–8 分钟基线，否则旧 8–12 分钟。"""
        if self._dynamic_scheduling_enabled():
            return min(self._triage_slice_s(), self._triage_base_s())
        return self._triage_slice_s()

    def _triage_slice_s(self) -> int:
        """Stage1 单题时间预算（8–12 分钟，默认 10 分钟）。"""
        try:
            v = int(getattr(self.settings, "triage_slice_s", TRIAGE_SLICE_S) or TRIAGE_SLICE_S)
        except (TypeError, ValueError):
            v = TRIAGE_SLICE_S
        return max(TRIAGE_SLICE_MIN_S, min(TRIAGE_SLICE_MAX_S, v))

    def _triage_rounds(self) -> int:
        """Stage1 单题轮次预算（3–5 轮，默认 4 轮）。"""
        try:
            v = int(getattr(self.settings, "triage_rounds", TRIAGE_ROUNDS) or TRIAGE_ROUNDS)
        except (TypeError, ValueError):
            v = TRIAGE_ROUNDS
        return max(TRIAGE_ROUNDS_MIN, min(TRIAGE_ROUNDS_MAX, v))

    def _deep_slice_s(self) -> int:
        """Stage2 单题深挖预算（30–45 分钟，默认 40 分钟）。"""
        try:
            v = int(getattr(self.settings, "deep_slice_s", DEEP_SLICE_S) or DEEP_SLICE_S)
        except (TypeError, ValueError):
            v = DEEP_SLICE_S
        return max(DEEP_SLICE_MIN_S, min(DEEP_SLICE_MAX_S, v))

    def _hard_stop_s(self) -> int:
        """单题累计硬上限（最多 60 分钟，任何阶段/续期都不得突破）。"""
        try:
            v = int(getattr(self.settings, "task_hard_stop_s", TASK_HARD_STOP_S)
                    or TASK_HARD_STOP_S)
        except (TypeError, ValueError):
            v = TASK_HARD_STOP_S
        return max(60, min(TASK_HARD_STOP_S, v))

    def _second_pass_enabled(self) -> bool:
        """docs/354 Phase C 开关；双阶段关闭或没有全局 deadline 时不启用。"""
        settings = getattr(self, "settings", None)
        if settings is None or not self._two_stage_enabled():
            return False
        return bool(getattr(settings, "second_pass_enabled", True))

    def _second_pass_slice_s(self) -> int:
        """第二遍单题短预算（10–20 分钟，默认 15 分钟）。"""
        try:
            v = int(getattr(self.settings, "second_pass_slice_s",
                            SECOND_PASS_SLICE_S) or SECOND_PASS_SLICE_S)
        except (TypeError, ValueError):
            v = SECOND_PASS_SLICE_S
        return max(SECOND_PASS_SLICE_MIN_S, min(SECOND_PASS_SLICE_MAX_S, v))

    def _second_pass_rounds(self) -> int:
        """第二遍轮次预算（3–6 轮，默认 4 轮）。"""
        try:
            v = int(getattr(self.settings, "second_pass_rounds",
                            SECOND_PASS_ROUNDS) or SECOND_PASS_ROUNDS)
        except (TypeError, ValueError):
            v = SECOND_PASS_ROUNDS
        return max(SECOND_PASS_ROUNDS_MIN, min(SECOND_PASS_ROUNDS_MAX, v))

    def _second_pass_top_n(self) -> int:
        """每批第二遍最多选几项（按部分进展质量排序，不随机）。"""
        try:
            v = int(getattr(self.settings, "second_pass_top_n",
                            SECOND_PASS_TOP_N) or SECOND_PASS_TOP_N)
        except (TypeError, ValueError):
            v = SECOND_PASS_TOP_N
        return max(1, min(20, v))

    def _second_pass_reserve_s(self) -> int:
        """给报告/收尾预留的时间（秒）；余量不足时不启动第二遍。"""
        try:
            v = int(getattr(self.settings, "second_pass_reserve_s",
                            SECOND_PASS_RESERVE_S) or SECOND_PASS_RESERVE_S)
        except (TypeError, ValueError):
            v = SECOND_PASS_RESERVE_S
        return max(0, min(3600, v))

    def _triage_min_rounds(self) -> int:
        """triage 最少轮数；未满足时不能按时间硬判 no-signal。"""
        try:
            v = int(getattr(self.settings, "triage_min_rounds",
                            _es.TRIAGE_MIN_ROUNDS) or _es.TRIAGE_MIN_ROUNDS)
        except (TypeError, ValueError):
            v = _es.TRIAGE_MIN_ROUNDS
        return max(1, min(self._triage_rounds(), v))

    def _triage_max_extensions(self) -> int:
        try:
            v = int(getattr(self.settings, "triage_max_extensions",
                            TRIAGE_MAX_EXTENSIONS) or 0)
        except (TypeError, ValueError):
            v = TRIAGE_MAX_EXTENSIONS
        return max(0, min(3, v))

    def _triage_extension_s(self) -> int:
        try:
            v = int(getattr(self.settings, "triage_extension_s",
                            TRIAGE_EXTENSION_S) or TRIAGE_EXTENSION_S)
        except (TypeError, ValueError):
            v = TRIAGE_EXTENSION_S
        return max(0, min(600, v))

    def _max_infra_retries(self) -> int:
        """target_unhealthy 最多重试几次；用尽后落 infra_failed（不是能力失败）。"""
        settings = getattr(self, "settings", None)
        try:
            v = int(getattr(settings, "max_unhealthy_retries",
                            _es.MAX_INFRA_RETRIES))
        except (TypeError, ValueError):
            v = _es.MAX_INFRA_RETRIES
        return max(0, min(10, v))

    def _scheduler_policy(self) -> _es.SchedulerPolicy:
        """核心政策对象（设置缺省时取核心默认值；旧单测 settings=None 也安全）。"""
        try:
            return _es.SchedulerPolicy.from_settings(getattr(self, "settings", None))
        except Exception:
            return _es.SchedulerPolicy()

    # ---- docs/356：Web 范围 / 时间银行的 Arena 适配 ----
    def _scope_decision(self, item: Any, entry: Any = None) -> _es.ScopeDecision:
        """合并 state item 与挑战快照后判定 Web 范围（description/type 关键词）。"""
        merged: dict[str, Any] = {}
        if isinstance(entry, dict):
            merged.update(entry)
        if isinstance(item, dict):
            for key, value in item.items():
                if value not in (None, "", [], {}, ()):
                    merged[key] = value
        return _es.classify_work_scope(merged, web_only=True)

    def _enrich_challenge_descriptions(self, items: list[dict]) -> list[dict]:
        """平台快照缺 description 时，用 state 里保存过的题面补齐（范围判定更稳）。"""
        saved = (self._state or {}).get("items") or {}
        for ch in items or []:
            if not isinstance(ch, dict):
                continue
            code = str(ch.get("unique_code") or "")
            it = saved.get(code)
            if (isinstance(it, dict) and not ch.get("description")
                    and it.get("description")):
                ch["description"] = it["description"]
        return items

    def _item_is_web(self, item: Any, entry: Any = None) -> bool:
        return self._scope_decision(item, entry).in_scope

    def _scope_excluded_codes(self, items: list[dict],
                              codes: list[str] | None = None) -> list[str]:
        """本轮因 Web-only 范围被排除的题号（仅用于状态/审计，不写题目本身）。"""
        wanted = {c.strip() for c in (codes or []) if str(c).strip()} if codes else None
        out: list[str] = []
        for ch in items or []:
            if not isinstance(ch, dict):
                continue
            code = str(ch.get("unique_code") or "")
            if wanted is not None and code not in wanted:
                continue
            if ch.get("is_completed"):
                continue
            if not self._item_is_web(ch):
                out.append(code)
        return out

    def _round_items(self) -> dict[str, Any]:
        """本轮选中范围内的 items（时间银行只统计当前轮实际预算，不继承旧轮消耗）。"""
        items = self._state.get("items") or {}
        codes = self._state.get("round_codes") or self._state.get("codes")
        if isinstance(codes, (list, tuple, set)) and codes:
            wanted = {str(c) for c in codes}
            return {str(c): it for c, it in items.items() if str(c) in wanted}
        return items

    def _time_bank_snapshot(self, now: float | None = None):
        """计算并写入 ``state['time_bank']``；未启用/无 deadline 时返回 None。"""
        if not self._dynamic_time_bank_enabled():
            return None
        now = time.time() if now is None else float(now)
        deadline = float(getattr(self, "_deadline", 0.0) or 0.0)
        state = self._state if isinstance(self._state, dict) else {}
        remaining = max(0.0, deadline - now)
        started = 0.0
        try:
            started = float(state.get("started_ts") or 0.0)
        except (TypeError, ValueError):
            started = 0.0
        if started <= 0.0 and state.get("started_at"):
            with contextlib.suppress(Exception):
                started = datetime.fromisoformat(
                    str(state["started_at"]).replace("Z", "+00:00")).timestamp()
        if started <= 0.0 or started > deadline:
            # 窗口起点未知时保守地“从现在开始算”：window = 当前剩余时间
            started = now
        window_s = max(0.0, deadline - started)
        if window_s <= 0.0:
            window_s = remaining
        try:
            conc = max(1, int(state.get("max_concurrent") or 1))
        except (TypeError, ValueError):
            conc = 1
        try:
            policy = self._scheduler_policy()
            snap = _es.time_bank_from_items(
                policy, self._round_items(), window_s=window_s,
                remaining_wall_s=remaining, concurrency=conc, now=now)
        except Exception:
            return None
        state["time_bank"] = snap.to_dict()
        return snap

    def _admit_deferred_deep(self, now: float | None = None) -> list[str]:
        """高信号 parked 项按分数 Top N + 时间银行准入 deep（同步、无 I/O）。

        不给所有信号题无条件开 40 分钟深挖：只有 bank 覆盖完整 deep 预算、
        未超 ``deep_top_n``、且距截止还够（含 guard/第二遍/overhead）才准入；
        否则保留 ``deep_pending``（非终态），bank 释放后再由 ``_pop_next`` 重试。
        """
        if not self._dynamic_time_bank_enabled() or self._stop:
            return []
        now = time.time() if now is None else float(now)
        items = self._round_items()
        cands: list[tuple[float, str, dict]] = []
        for code, it in items.items():
            if not isinstance(it, dict) or not it.get("deep_pending"):
                continue
            if it.get("deep_admitted") or it.get("second_pass_exhausted"):
                continue
            status = str(it.get("status") or "").strip().lower()
            if status in {"solved", "failed", "timed_out", "infra_failed",
                          "not_run", "finished_on_platform", "hard_stop"}:
                continue
            if self._web_only_enabled() and not self._item_is_web(it):
                continue
            try:
                score = float(_es.second_pass_score(it))
            except Exception:
                score = 0.0
            cands.append((score, str(code), it))
        cands.sort(key=lambda x: (-x[0], x[1]))
        promoted: list[str] = []
        last_reason = ""
        for _score, code, it in cands:
            snap = self._time_bank_snapshot(now)
            if snap is None:
                break
            if not snap.deep_allowed:
                last_reason = snap.block_reason or "not_allowed"
                break
            budget = float(self._deep_slice_s())
            it.update({
                "stage": "deep", "status": "queued",
                "deep_pending": False, "deep_admitted": True,
                "deep_admitted_at": now, "deep_budget_s": budget,
                "deep_used_s": 0.0, "deep_started_at": _now(),
                "watch_exit": "deep_admitted", "gap_reason": "",
                "deep_defer_reason": "",
                "error": (f"Stage1 高信号 → 时间银行准入 deep "
                          f"（Top {self._deep_top_n()} / 预算 {budget / 60:.0f} 分钟；"
                          f"bank≈{snap.bank_slot_s / 3600:.2f} slot-h）"),
            })
            if not any(str(x.get("unique_code") or x.get("code") or "") == code
                       for x in self._pending):
                self._pending.append({"unique_code": code})
            self._state["queue_len"] = len(self._pending)
            promoted.append(code)
        if last_reason:
            for _score, _code, it in cands:
                if not it.get("deep_admitted") and it.get("deep_pending"):
                    it["deep_defer_reason"] = last_reason
        return promoted

    def _demote_deep_to_pending(self, code: str, item: dict, *,
                                reason: str = "deadline_guard") -> None:
        """已准入但尚未开始的 deep 若错过截止窗口，退回深挖候选池（非终态）。"""
        item.update({
            "stage": "triaged", "status": "queued",
            "deep_pending": True, "deep_admitted": False,
            "watch_exit": "deep_deferred", "gap_reason": "deep_pending",
            "deep_defer_reason": reason,
            "error": ("已过 deep 截止窗口（预留 overhead/第二遍后余量不足）→ "
                      "不退化为失败，保留为深挖候选，等待时间银行释放"),
        })
        self._pending = [x for x in (self._pending or [])
                         if str(x.get("unique_code") or x.get("code") or "")
                         != str(code)]
        self._state["queue_len"] = len(self._pending)

    async def _requeue_start_failure(self, ch: dict, item: dict, *,
                                     code: str, reason: str, error: str) -> bool:
        """动态时间银行：start_failed / 槽位忙不是终态，回队等槽位/恢复。

        返回 True 表示已回队（调用方直接 return，不落 start_failed 终态）。
        窗口真正结束由 ``_run_all`` 的统一收口处理，不在这里逐题判死。
        """
        if not self._dynamic_scheduling_enabled() or self._stop:
            return False
        _tries = int(item.get("slot_retries") or 0) + 1
        item.update({
            "slot_retries": _tries, "status": "queued",
            "watch_exit": reason, "error": error,
            "updated_at": _now(),
        })
        if not any(str(x.get("unique_code") or x.get("code") or "") == str(code)
                   for x in (self._pending or [])):
            self._pending.append(ch)
        self._state["queue_len"] = len(self._pending)
        await self._save()
        with contextlib.suppress(Exception):
            await self.store.audit("bench.requeue_start_failure",
                                   {"code": code, "reason": reason,
                                    "tries": _tries, "error": str(error)[:200]})
        return True

    @staticmethod
    def _reset_stage_state(item: dict | None) -> None:
        """新一轮开始时清掉上一轮的阶段账本（只清不会被继承的 stage 字段）。"""
        if not isinstance(item, dict):
            return
        for key in ("stage", "signal", "first_started_at", "triage_started_at",
                    "triage_used_s", "triage_budget_s", "triage_attempts",
                    "triage_rounds", "triage_rounds_baseline",
                    "triage_rounds_exhausted", "triage_done_at",
                    "deep_started_at", "deep_used_s", "deep_budget_s",
                    "deep_attempts", "active_s", "_watch_started_at",
                    "triage_signal_deferred", "triage_rounds_seen",
                    "triage_extensions", "progress_history", "progress_score",
                    "second_pass_started_at", "second_pass_used_s",
                    "second_pass_budget_s", "second_pass_rounds",
                    "second_pass_rounds_baseline", "second_pass_rounds_exhausted",
                    "second_pass_attempts", "second_pass_exhausted",
                    "second_pass_eligible", "second_pass_queued",
                    "second_pass_recovered", "gap_reason", "infra_failed"):
            item.pop(key, None)
        for key in ("deep_pending", "deep_admitted", "deep_admitted_at",
                    "deep_pending_at", "deep_defer_reason", "web_scope",
                    "slot_retries", "watch_exit"):
            item.pop(key, None)

    @staticmethod
    def _signal_from_row(row: Any) -> str:
        """把 Stage1 信号计数行翻译成信号原因；空字符串 = 无信号。

        高精度信号：flag 候选、可用凭据（认证）、high/critical 或已验证的
        finding（漏洞点）、链步（入口/路径）。普通 facts/assets 不算信号 ——
        否则"记得多"的题会全部进入深挖，轮巡就失去保护意义（docs/350 §6.1）。
        """
        def _n(key: str) -> int:
            try:
                return int(row[key] or 0)
            except Exception:
                try:
                    return int(row.get(key) or 0)
                except Exception:
                    return 0

        if _n("fc") > 0:
            return "flag_candidate"
        if _n("cc") > 0:
            return "credential"
        if _n("fd") > 0:
            return "finding"
        if _n("ch") > 0:
            return "chain"
        return ""

    @staticmethod
    def _evidence_from_reason(reason: str) -> _es.EvidenceSignal:
        """bench 信号字符串 → 通用 EvidenceSignal（仅有 bench 特定映射在此适配器）。

        注意: 这里只做映射，不改变 ``_signal_from_row`` 的历史字符串语义；
        strong/emerging/weak/none 的判定统一由 ``core.engagement_scheduler`` 完成。
        """
        r = str(reason or "").strip().lower()
        if r == "flag_candidate":
            # 候选不等于已验证目标物：属于 emerging，可进 deep 但不冒充 verified。
            return _es.EvidenceSignal(objective_candidate=True)
        if r == "credential":
            # bench 的集中凭据池由后续登录/受保护资源验证回写；历史语义把
            # 非空凭据行当高精度信号，这里保留 strong 以免回归（通用层仍区分
            # credential_observed 与 credential_usable）。
            return _es.EvidenceSignal(credential_usable=True)
        if r == "finding":
            return _es.EvidenceSignal(verified=True, severity="high")
        if r == "chain":
            return _es.EvidenceSignal(chain_step=True)
        if r == "flag":
            return _es.EvidenceSignal(objective_artifact_read=True)
        return _es.EvidenceSignal()

    def _signal_level(self, reason: str, item: dict | None = None) -> _es.SignalLevel:
        """结合 bench 信号字符串与 item 上最新 evidence grade/evidence 判定等级。"""
        levels = [_es.classify_signal(self._evidence_from_reason(reason))]
        it = item if isinstance(item, dict) else {}
        if it.get("evidence_grade"):
            levels.append(_es.signal_level_for_grade(it.get("evidence_grade")))
        raw = it.get("signal")
        if isinstance(raw, dict) and raw:
            # 通用适配器可能把结构化证据写在 signal 或 evidence 字段。
            levels.append(_es.classify_signal(raw))
        ev = it.get("evidence")
        if isinstance(ev, dict) and ev:
            levels.append(_es.classify_signal(ev))
        return max(levels, key=lambda lv: lv.rank)

    async def _signal_reason(self, code: str, item: dict) -> str:
        """查询本题 Stage1 是否已有快速信号（先看内存状态，再查库）。"""
        if int(item.get("correct_flags") or 0) > 0 or item.get("submitted"):
            return "flag"
        if item.get("signal"):
            return str(item.get("signal"))
        task_id = str(item.get("task_id") or "")
        if not task_id:
            return ""
        sql = (
            "SELECT (SELECT COUNT(*) FROM flag_candidates WHERE task_id=?"
            "         AND lower(COALESCE(status,'')) NOT IN ('rejected','decoy')) fc,"
            "       (SELECT COUNT(*) FROM credentials WHERE task_id=?) cc,"
            "       (SELECT COUNT(*) FROM findings WHERE task_id=? AND ("
            "         lower(COALESCE(severity,'')) IN ('critical','high')"
            "         OR lower(COALESCE(verify_state,'')) IN ('verified','confirmed')"
            "         OR lower(COALESCE(impact_state,'')) IN ('proven','confirmed'))) fd,"
            "       (SELECT COALESCE(SUM(CAST(json_extract(payload,'$.cursor') AS INT)),0)"
            "         FROM exploration_nodes WHERE task_id=? AND kind='chain') ch"
        )
        try:
            row = await self.store._fetchone(
                sql, (task_id, task_id, task_id, task_id))
        except Exception:
            return ""
        return self._signal_from_row(row)

    async def _has_signal(self, code: str, item: dict) -> bool:
        reason = await self._signal_reason(code, item)
        return _es.should_enter_deep(self._signal_level(reason, item))

    async def _task_rounds(self, task_id: str) -> int:
        """任务已跑的 planner 轮数（查不到/单测 fake store 按 0 处理）。"""
        if not task_id:
            return 0
        try:
            row = await self.store._fetchone(
                "SELECT rounds FROM tasks WHERE id=?", (task_id,))
        except Exception:
            return 0
        if row is None:
            return 0
        try:
            return int(row["rounds"] or 0)
        except Exception:
            return 0

    def _triage_rounds_exhausted(self, item: dict, rounds_now: int) -> bool:
        limit = int(item.get("triage_rounds") or self._triage_rounds())
        baseline = int(item.get("triage_rounds_baseline") or 0)
        return (int(rounds_now or 0) - baseline) >= limit

    def _second_pass_rounds_exhausted(self, item: dict, rounds_now: int) -> bool:
        limit = int(item.get("second_pass_rounds") or self._second_pass_rounds())
        baseline = int(item.get("second_pass_rounds_baseline") or 0)
        return (int(rounds_now or 0) - baseline) >= limit

    def _stage_pause(self, item: dict, now: float | None = None) -> None:
        """结束当前活跃观察段，把时间计入 stage / 总账本（排队等待不算）。"""
        try:
            started = float(item.pop("_watch_started_at", 0) or 0)
        except (TypeError, ValueError):
            started = 0.0
        if not started:
            return
        now = time.time() if now is None else float(now)
        dt = max(0.0, now - started)
        _stage = str(item.get("stage") or "triage")
        key = ("deep_used_s" if _stage == "deep"
               else "second_pass_used_s" if _stage == "second_pass"
               else "triage_used_s")
        item[key] = round(float(item.get(key) or 0) + dt, 3)
        item["active_s"] = round(float(item.get("active_s") or 0) + dt, 3)

    def _stage_remaining_s(self, item: dict, now: float | None = None) -> int:
        """当前阶段 + 60 分钟硬上限下，本题还能跑多少秒（0 = 预算已尽）。"""
        if not self._two_stage_enabled():
            return 0
        now = time.time() if now is None else float(now)
        stage = str(item.get("stage") or "triage")
        if stage == "deep":
            budget = float(item.get("deep_budget_s") or self._deep_slice_s())
            used = float(item.get("deep_used_s") or 0)
        elif stage == "second_pass":
            budget = float(item.get("second_pass_budget_s")
                           or self._second_pass_slice_s())
            used = float(item.get("second_pass_used_s") or 0)
        else:
            budget = float(item.get("triage_budget_s")
                           or self._effective_triage_budget_s())
            used = float(item.get("triage_used_s") or 0)
        opened = float(item.get("_watch_started_at") or 0)
        active = float(item.get("active_s") or 0)
        if opened:
            delta = max(0.0, now - opened)
            used += delta
            active += delta
        rem = min(budget - used, float(self._hard_stop_s()) - active)
        left = _es.remaining_budget_s(
            used_s=used, budget_s=budget, active_s=active,
            hard_stop_s=float(self._hard_stop_s()))
        if rem <= 0 or left <= 0:
            return 0
        return max(1, left)

    def _triage_uncovered(self, exclude_code: str = "") -> bool:
        """队列里是否还有从未真正跑过 Stage1 的题（含已派发但还没开始观察的）。"""
        items = self._state.get("items") or {}
        # docs/354 §7.1：覆盖只看 actionable items（终态 / infra 重试耗尽 /
        # parked triaged 不算缺口）；政策由 core.engagement_scheduler 统一实现。
        return _es.triage_uncovered(
            self._pending or [], items, exclude=exclude_code,
            max_infra_retries=self._max_infra_retries())

    def _stage_mark_start(self, item: dict, *, task_rounds: int = 0,
                          now: float | None = None) -> None:
        """在真正开始观察任务前打点：开活跃段、冻结 Stage 预算、累计尝试次数。"""
        if not self._two_stage_enabled():
            return
        now = time.time() if now is None else float(now)
        self._stage_pause(item, now)
        stage = str(item.get("stage") or "triage")
        item["stage"] = stage
        item.setdefault("first_started_at", now)
        item["_watch_started_at"] = now
        if stage == "deep":
            item.setdefault("deep_budget_s", self._deep_slice_s())
            item.setdefault("deep_used_s", 0.0)
            item.setdefault("deep_started_at", now)
            item["deep_attempts"] = int(item.get("deep_attempts") or 0) + 1
        elif stage == "second_pass":
            item.setdefault("second_pass_budget_s", self._second_pass_slice_s())
            item.setdefault("second_pass_used_s", 0.0)
            item.setdefault("second_pass_rounds", self._second_pass_rounds())
            if "second_pass_rounds_baseline" not in item:
                item["second_pass_rounds_baseline"] = int(task_rounds or 0)
            item.setdefault("second_pass_started_at", now)
            item["second_pass_attempts"] = int(
                item.get("second_pass_attempts") or 0) + 1
        else:
            item.setdefault("triage_budget_s", self._effective_triage_budget_s())
            item.setdefault("triage_rounds", self._triage_rounds())
            if "triage_rounds_baseline" not in item:
                item["triage_rounds_baseline"] = int(task_rounds or 0)
            item.setdefault("triage_used_s", 0.0)
            item.setdefault("triage_started_at", now)
            item["triage_attempts"] = int(item.get("triage_attempts") or 0) + 1
        item.setdefault("active_s", 0.0)

    async def _stage_finalize(self, code: str, item: dict, *, reason: str,
                              status: str, error: str) -> None:
        """阶段预算/硬上限收口：停任务、释放容器、写终态，绝不回队。"""
        self._stage_pause(item)
        # 防御性摘除：终态题绝不能再留在待跑队列里被重复派发
        self._pending = [x for x in (self._pending or [])
                         if str(x.get("unique_code") or x.get("code") or "") != str(code)]
        self._state["queue_len"] = len(self._pending)
        item.update({"status": status, "watch_exit": reason, "error": error,
                     "updated_at": _now()})
        await self._save()
        task_id = str(item.get("task_id") or "")
        with contextlib.suppress(Exception):
            await self.store.add_activity(
                task_id or code, 0, 0, "arena", "两阶段调度：预算收口",
                f"{code}：{error}（{reason}）", kind="system")
        if task_id:
            with contextlib.suppress(Exception):
                await self._stop_task(task_id, reason=reason)
        with contextlib.suppress(Exception):
            await self._release(code, why=reason)

    async def _stage_gate(self, code: str, item: dict,
                          now: float | None = None) -> str:
        """三阶段准入闸门；返回 ``run``（继续当前阶段）或 ``skip``（已处理完）。

        政策判定统一走 ``core.engagement_scheduler``；Arena 只负责读写状态、
        停任务/放容器/回队。语义（docs/350 + docs/354）：

        * 累计活跃到 60 分钟 → ``timed_out`` 硬收口；
        * target_unhealthy 重试耗尽 → ``infra_failed``（不计能力失败，绝不再循环）；
        * triage 用尽且强/中强信号 → deep（未全覆盖先回队让位）；
        * triage 用尽无信号：不满足最小轮数/进展未收敛 → 有限续期（yield）；
          否则 park 为 triage_no_signal（不是终态，有余量时第二遍可重选）；
        * deep 预算用尽 → ``timed_out`` 收口；
        * second pass：有信号 → deep；用尽无信号 → gap（终态，不再回队）。
        """
        if not self._two_stage_enabled() or self._stop:
            return "run"
        now = time.time() if now is None else float(now)
        self._stage_pause(item, now)
        stage = str(item.get("stage") or "triage")
        item["stage"] = stage
        hard_s = float(self._hard_stop_s())
        active = float(item.get("active_s") or 0)
        if active >= hard_s:
            await self._stage_finalize(
                code, item, reason="hard_stop", status="timed_out",
                error=f"单题累计运行达到 {hard_s / 60:.0f} 分钟硬上限 → 停止，不再回队")
            return "skip"
        max_infra = self._max_infra_retries()
        # docs/354 §5.1：目标健康重试耗尽绝不能再进任何阶段（防 target_unhealthy 死循环）。
        if _es.is_infra_exhausted(item, max_retries=max_infra):
            item.update({
                "stage": "infra_failed", "infra_failed": True,
                "status": "target_unhealthy", "watch_exit": "target_unhealthy",
                "error": f"目标不可用重试已用尽（{max_infra} 次）→ infra_failed（不计能力失败）",
            })
            await self._stage_finalize(
                code, item, reason="target_unhealthy", status="infra_failed",
                error=item["error"])
            return "skip"
        if stage in {"triaged", "gap", "infra_failed"}:
            # 已 parked/gap/infra 的项不应再执行；若误入队直接摘掉，避免再占槽位。
            self._pending = [x for x in (self._pending or [])
                             if str(x.get("unique_code") or x.get("code") or "") != str(code)]
            self._state["queue_len"] = len(self._pending)
            return "skip"
        if (stage == "triage"
                and str(item.get("status") or "") == "target_unhealthy"
                and int(item.get("unhealthy_retries") or 0) < max_infra):
            # docs/354 §5.1：infra 重试不按 triage 预算判 no-signal。目标挂掉前
            # 可能已耗掉时间片；给一次健康探测宽限，但重试次数仍由 max_infra 限制。
            _used = float(item.get("triage_used_s") or 0)
            _budget = float(item.get("triage_budget_s")
                            or self._effective_triage_budget_s())
            if _used >= _budget:
                item["triage_budget_s"] = round(
                    _used + max(60.0, float(self._triage_extension_s())), 3)
            return "run"

        policy = self._scheduler_policy()
        remaining_global = _es.time_remaining_s(getattr(self, "_deadline", 0.0), now)

        if stage == "triage":
            budget = float(item.get("triage_budget_s")
                           or self._effective_triage_budget_s())
            used = float(item.get("triage_used_s") or 0)
            reason = await self._signal_reason(code, item)
            level = self._signal_level(reason, item)
            round_limit = int(item.get("triage_rounds") or self._triage_rounds())
            rounds_elapsed: int | None = None
            if item.get("triage_rounds_seen") is not None:
                rounds_elapsed = int(item.get("triage_rounds_seen") or 0)
            elif item.get("triage_rounds_exhausted"):
                rounds_elapsed = round_limit
            decision = _es.triage_decision(
                used_s=used, budget_s=budget,
                rounds_elapsed=rounds_elapsed, round_limit=round_limit,
                min_rounds=self._triage_min_rounds(),
                signal=level,
                progress_history=item.get("progress_history") or (),
                progress_epsilon=policy.progress_epsilon,
                stagnation_rounds=policy.stagnation_rounds,
                extensions_used=int(item.get("triage_extensions") or 0),
                max_extensions=self._triage_max_extensions(),
                extension_s=float(self._triage_extension_s()),
                coverage_complete=not self._triage_uncovered(exclude_code=code),
                remaining_global_s=remaining_global,
            )
            if decision.action == _es.ACTION_CONTINUE:
                return "run"
            if decision.action == _es.ACTION_DEFER:
                # 队列还没全覆盖：有信号也先回队，等所有题都尝试过一次再深挖
                item.update({
                    "status": "queued", "watch_exit": "triage_signal_deferred",
                    "signal": reason,
                    "error": "Stage1 已有信号，但队列尚未全覆盖 → 回队让位，稍后进 Stage2",
                })
                await self._save()
                task_id = str(item.get("task_id") or "")
                if task_id:
                    with contextlib.suppress(Exception):
                        await self._stop_task(task_id, reason="triage_signal_deferred")
                    with contextlib.suppress(Exception):
                        await self._release(code, why="triage_signal_deferred")
                if not any(str(x.get("unique_code") or x.get("code") or "") == str(code)
                           for x in self._pending):
                    self._pending.append({"unique_code": code})
                    self._state["queue_len"] = len(self._pending)
                await self._save()
                return "skip"
            if decision.action == _es.ACTION_ADVANCE:
                _ev = _es.grade_of(self._evidence_from_reason(reason))
                if self._dynamic_time_bank_enabled():
                    # docs/356：不把所有信号题直接塞进 40 分钟深挖；先入候选池，
                    # 由 `_admit_deferred_deep` 按 Top N + 时间银行/截止余量准入。
                    item.update({
                        "stage": "triaged", "status": "queued",
                        "signal": reason, "deep_pending": True,
                        "deep_pending_at": now, "deep_admitted": False,
                        "watch_exit": "deep_pending", "gap_reason": "deep_pending",
                        "triage_done_at": _now(), "triage_signal_deferred": False,
                        "second_pass_eligible": False,
                        # 进入新阶段：重置上一阶段的让位/续期计数
                        "yields": 0, "total_extend": 0,
                        "error": ("Stage1 有信号 → 进入深挖候选池；仅 Top "
                                  f"{self._deep_top_n()} 且时间银行/截止余量允许时准入 deep"),
                    })
                    if (_ev is not _es.EvidenceGrade.NONE
                            and _ev.rank > _es.signal_level_for_grade(
                                item.get("evidence_grade")).rank):
                        item["evidence_grade"] = _ev.value
                    self._pending = [x for x in (self._pending or [])
                                     if str(x.get("unique_code")
                                            or x.get("code") or "") != str(code)]
                    self._state["queue_len"] = len(self._pending)
                    await self._save()
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            str(item.get("task_id") or ""), 0, 0, "arena",
                            "Stage1 有信号 → 加入深挖候选池",
                            f"{code}：信号={reason}（{level.value}）；按 Top "
                            f"{self._deep_top_n()} + 时间银行准入，不再无条件占深挖预算",
                            kind="system")
                    return "skip"
                item.update({
                    "stage": "deep", "signal": reason, "deep_started_at": now,
                    "deep_used_s": 0.0, "deep_budget_s": self._deep_slice_s(),
                    "triage_done_at": _now(), "triage_signal_deferred": False,
                    # 进入新阶段：重置上一阶段的让位/续期计数，深挖预算独立
                    "yields": 0, "total_extend": 0,
                })
                if (_ev is not _es.EvidenceGrade.NONE
                        and _ev.rank > _es.signal_level_for_grade(
                            item.get("evidence_grade")).rank):
                    item["evidence_grade"] = _ev.value
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        str(item.get("task_id") or ""), 0, 0, "arena",
                        "Stage1 有信号 → 进入 Stage2 深挖",
                        f"{code}：信号={reason}（{level.value}）；Stage2 深挖预算 "
                        f"{self._deep_slice_s() / 60:.0f} 分钟", kind="system")
                return "run"
            if decision.action == _es.ACTION_YIELD and decision.budget_s > 0:
                # 自适应 triage：最小轮数未满足或进展未收敛 → 有限续期（yield，不是失败）。
                _ext = int(item.get("triage_extensions") or 0) + 1
                item["triage_extensions"] = _ext
                _base_budget = float(item.get("triage_budget_s") or budget)
                item["triage_budget_s"] = round(
                    _base_budget + float(decision.budget_s), 3)
                if decision.extend_rounds:
                    item["triage_rounds"] = round_limit + int(decision.extend_rounds)
                    item["triage_rounds_exhausted"] = False
                item.update({
                    "status": "queued", "watch_exit": "triage_yielded",
                    "stage": "triage",
                    "error": (f"Stage1 用尽但未满足最小轮数/进展收敛 → "
                              f"自适应续期 {decision.budget_s / 60:.0f} 分钟"
                              f"（第 {_ext}/{self._triage_max_extensions()} 次，非失败）"),
                })
                await self._save()
                task_id = str(item.get("task_id") or "")
                if task_id:
                    with contextlib.suppress(Exception):
                        await self._stop_task(task_id, reason="triage_yielded")
                    with contextlib.suppress(Exception):
                        await self._release(code, why="triage_yielded")
                if not any(str(x.get("unique_code") or x.get("code") or "") == str(code)
                           for x in self._pending):
                    self._pending.append({"unique_code": code})
                    self._state["queue_len"] = len(self._pending)
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        str(item.get("task_id") or ""), 0, 0, "arena",
                        "Stage1 自适应续期（yield）",
                        f"{code}：{decision.reason or 'triage_yielded'}；不按固定时间硬判 "
                        "no-signal，给一次短续期后再收敛", kind="system")
                await self._save()
                return "skip"
            # park：triage_no_signal 不是终态——保留证据，余量足够时第二遍重选。
            item.update({
                "status": "unfinished", "watch_exit": "triage_no_signal",
                "stage": "triaged", "triage_done_at": _now(),
                "gap_reason": "triage_no_signal",
                "second_pass_eligible": bool(self._second_pass_enabled()),
                "triage_rounds_seen": (
                    int(rounds_elapsed) if rounds_elapsed is not None
                    else item.get("triage_rounds_seen")),
                "error": "Stage1 快速轮巡无信号 → 停在轮巡（保留结果，不判失败；"
                         "有余量时由第二遍按部分进展重选）",
            })
            self._pending = [x for x in (self._pending or [])
                             if str(x.get("unique_code") or x.get("code") or "")
                             != str(code)]
            self._state["queue_len"] = len(self._pending)
            await self._save()
            task_id = str(item.get("task_id") or "")
            if task_id:
                # 无信号停在轮巡也要停任务/释放容器，避免 failed/parked 题占槽位
                with contextlib.suppress(Exception):
                    await self._stop_task(task_id, reason="triage_no_signal")
                with contextlib.suppress(Exception):
                    await self._release(code, why="triage_no_signal")
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    str(item.get("task_id") or ""), 0, 0, "arena",
                    "Stage1 无信号 → 停在快速轮巡",
                    f"{code}：未发现入口/认证/漏洞点信号，不占 Stage2 深挖预算；"
                    "若全局仍有时间，第二遍会按部分进展质量重选",
                    kind="system")
            return "skip"

        if stage == "second_pass":
            budget = float(item.get("second_pass_budget_s")
                           or self._second_pass_slice_s())
            used = float(item.get("second_pass_used_s") or 0)
            round_limit = int(item.get("second_pass_rounds")
                              or self._second_pass_rounds())
            rounds_elapsed: int | None = None
            if item.get("second_pass_rounds_seen") is not None:
                rounds_elapsed = int(item.get("second_pass_rounds_seen") or 0)
            elif item.get("second_pass_rounds_exhausted"):
                rounds_elapsed = round_limit
            reason = await self._signal_reason(code, item)
            level = self._signal_level(reason, item)
            decision = _es.second_pass_decision(
                used_s=used, budget_s=budget,
                rounds_elapsed=rounds_elapsed, round_limit=round_limit,
                signal=level)
            if decision.action == _es.ACTION_CONTINUE:
                return "run"
            if decision.action == _es.ACTION_ADVANCE:
                _ev = _es.grade_of(self._evidence_from_reason(reason))
                if self._dynamic_time_bank_enabled():
                    _snap = self._time_bank_snapshot(now)
                    if _snap is not None and not _snap.deep_allowed:
                        # 第二遍找回信号也不能绕过 Top N / 时间银行 / 截止 guard。
                        item.update({
                            "stage": "triaged", "status": "queued",
                            "signal": reason, "deep_pending": True,
                            "deep_pending_at": now, "deep_admitted": False,
                            "second_pass_recovered": True,
                            "second_pass_queued": False,
                            "watch_exit": "deep_deferred",
                            "gap_reason": "deep_pending",
                            "deep_defer_reason": _snap.block_reason,
                            "error": ("第二遍恢复信号，但 deep 准入被时间银行/"
                                      f"截止余量挡住（{_snap.block_reason}）→ "
                                      "保留深挖候选，不判失败"),
                        })
                        if (_ev is not _es.EvidenceGrade.NONE
                                and _ev.rank > _es.signal_level_for_grade(
                                    item.get("evidence_grade")).rank):
                            item["evidence_grade"] = _ev.value
                        self._pending = [x for x in (self._pending or [])
                                         if str(x.get("unique_code")
                                                or x.get("code") or "") != str(code)]
                        self._state["queue_len"] = len(self._pending)
                        await self._save()
                        with contextlib.suppress(Exception):
                            await self.store.add_activity(
                                str(item.get("task_id") or ""), 0, 0, "arena",
                                "第二遍恢复信号，但 deep 准入受限",
                                f"{code}：{_snap.block_reason} → 保留深挖候选（非终态）",
                                kind="system")
                        return "skip"
                item.update({
                    "stage": "deep", "signal": reason, "deep_started_at": now,
                    "deep_used_s": 0.0, "deep_budget_s": self._deep_slice_s(),
                    "second_pass_recovered": True, "second_pass_queued": False,
                    "deep_pending": False, "deep_admitted": True,
                    "deep_admitted_at": now,
                    "deep_attempts": int(item.get("deep_attempts") or 0) + 1,
                    "yields": 0, "total_extend": 0,
                })
                if (_ev is not _es.EvidenceGrade.NONE
                        and _ev.rank > _es.signal_level_for_grade(
                            item.get("evidence_grade")).rank):
                    item["evidence_grade"] = _ev.value
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        str(item.get("task_id") or ""), 0, 0, "arena",
                        "第二遍恢复信号 → 进入 Stage2 深挖",
                        f"{code}：信号={reason}（{level.value}）；第二遍找回高潜力项",
                        kind="system")
                return "run"
            # 第二遍用尽仍无信号 → gap（终态；不再回队，也不再被第二遍重选）
            item.update({
                "stage": "gap", "second_pass_exhausted": True,
                "second_pass_queued": False,
                "second_pass_eligible": False,
                "gap_reason": "second_pass_exhausted",
                "triage_done_at": item.get("triage_done_at") or _now(),
            })
            await self._stage_finalize(
                code, item, reason="second_pass_exhausted", status="unfinished",
                error=(f"第二遍（{budget / 60:.0f} 分钟/{round_limit} 轮）用尽仍无信号 "
                       "→ 记为 gap（保留证据，不再回队）"))
            return "skip"

        # Stage2 深挖
        budget = float(item.get("deep_budget_s") or self._deep_slice_s())
        used = float(item.get("deep_used_s") or 0)
        decision = _es.deep_decision(used_s=used, budget_s=budget)
        if decision.action == _es.ACTION_CONTINUE:
            return "run"
        await self._stage_finalize(
            code, item, reason="deep_budget_exhausted", status="timed_out",
            error=f"Stage2 深挖预算 {budget / 60:.0f} 分钟用尽 → 收口")
        return "skip"

    def _refill_second_pass(self, *, now: float | None = None) -> list[str]:
        """docs/354 Phase C：高信号项处理完且确知还有余量时，补 Top N 第二遍候选。

        只有**队列为空**（没有待派发的 deep/重试项）且存在全局 deadline 时才会
        启用；不设 deadline 的旧语义/单测保持 triage_no_signal 停在轮巡。
        """
        if not self._second_pass_enabled() or self._stop:
            return []
        if self._pending:
            return []
        items = self._round_items()
        now = time.time() if now is None else float(now)
        remaining = _es.time_remaining_s(getattr(self, "_deadline", 0.0), now)
        reserve = self._second_pass_reserve_s()
        if not _es.second_pass_window_open(
                remaining, reserve_s=reserve,
                minimum_s=_es.SECOND_PASS_MINIMUM_S):
            return []
        if _es.triage_uncovered(self._pending or [], items,
                                max_infra_retries=self._max_infra_retries()):
            return []
        policy = self._scheduler_policy()
        # docs/356：Web-only 轮次里，非 Web 的 parked 项不进入第二遍；
        # 已排队等待 deep 准入的信号项也不该被当成弱信号第二遍候选。
        exclude: list[str] = []
        for _c, _it in items.items():
            if not isinstance(_it, dict):
                continue
            if self._web_only_enabled() and not self._item_is_web(_it):
                exclude.append(str(_c))
            elif _it.get("deep_pending"):
                exclude.append(str(_c))
        candidates = _es.select_second_pass(
            items, limit=self._second_pass_top_n(),
            time_remaining_s=remaining, reserve_s=reserve,
            minimum_s=policy.second_pass_minimum_s,
            exclude=exclude,
            max_attempts=policy.second_pass_max_attempts, policy=policy)
        selected: list[str] = []
        for cand in candidates:
            item = items.get(cand.id)
            if not isinstance(item, dict):
                continue
            if not _es.is_second_pass_candidate(
                    item, max_attempts=policy.second_pass_max_attempts):
                continue
            budget = _es.second_pass_budget(policy, remaining, reserve_s=reserve)
            if budget <= 0:
                break
            # 每选一项就扣掉它的短预算，保证 Top N 合计不越过收尾预留。
            item.update({
                "stage": "second_pass", "status": "queued",
                "watch_exit": "second_pass_pending",
                "second_pass_queued": True, "second_pass_eligible": True,
                "second_pass_budget_s": round(budget, 3),
                "second_pass_used_s": 0.0,
                "second_pass_rounds": int(item.get("second_pass_rounds")
                                          or self._second_pass_rounds()),
                "second_pass_rounds_exhausted": False,
                "error": "triage_no_signal 仍有部分进展 → 进入第二遍短预算复检",
            })
            self._pending.append({"unique_code": cand.id})
            selected.append(cand.id)
            remaining = max(0.0, float(remaining) - budget)
            if not _es.second_pass_window_open(
                    remaining, reserve_s=reserve,
                    minimum_s=_es.SECOND_PASS_MINIMUM_S):
                break
        if selected:
            self._state["queue_len"] = len(self._pending)
        return selected

    def _pop_next(self) -> dict | None:
        """从待跑队列取下一题；两阶段下保证**未尝试过的题绝对优先**。

        队列清理/优先级/覆盖判定全部委托给 ``core.engagement_scheduler``：
        终态、infra 重试耗尽、重复项会被 prune；Web-only 下非 Web 残留会被剔除；
        时间银行模式先按 Top N / bank 准入深挖候选，再补第二遍。
        """
        items = self._state.get("items") or {}
        max_retries = self._max_infra_retries()
        # docs/356：Web-only 下把历史/恢复队列里混入的非 Web 项剔除（非终态不杀，
        # 只是不派发；范围由描述/类型关键词判定）。
        if self._web_only_enabled() and self._pending:
            _kept: list[Any] = []
            for entry in self._pending:
                code = str(entry.get("unique_code") or entry.get("code") or "") \
                    if isinstance(entry, dict) else str(entry or "")
                it = items.get(code) if isinstance(items, dict) else None
                if self._item_is_web(it or {}, entry):
                    _kept.append(entry)
            self._pending = _kept
        # 防御性清理：终态题 / 重试耗尽题 / 重复项不能留在待跑队列，
        # 否则它们会被反复回队、永远占着并发槽位（f1 卡死事故）。
        self._pending = _es.prune_pending(
            self._pending, items, max_infra_retries=max_retries)
        self._state["queue_len"] = len(self._pending)
        # docs/356：先把高信号候选按 Top N + 时间银行准入排进队列。
        if self._dynamic_time_bank_enabled():
            self._admit_deferred_deep()
        if not self._pending and self._two_stage_enabled():
            if self._dynamic_time_bank_enabled():
                self._admit_deferred_deep()
            self._refill_second_pass()
        if not self._pending:
            return None
        if not self._two_stage_enabled():
            c = self._pending.pop(0)
            if isinstance(c, dict):
                c.pop("_front", None)
            return c
        for _ in range(max(1, len(self._pending)) + 2):
            if not self._pending:
                return None
            idx = _es.next_pending_index(
                self._pending, items, max_infra_retries=max_retries)
            if idx is None:
                return None
            c = self._pending.pop(idx)
            if isinstance(c, dict):
                c.pop("_front", None)
            if not self._dynamic_time_bank_enabled():
                return c
            _code = str(c.get("unique_code") or c.get("code") or "")
            _it = items.get(_code) or {}
            # 已准入但一直没轮到启动的 deep：截止前 guard 不满足就退回候选池，
            # 不硬塞进窗口最后几分钟（也不判失败）。
            if (str(_it.get("stage") or "") == "deep"
                    and not int(_it.get("deep_attempts") or 0)):
                _snap = self._time_bank_snapshot()
                if _snap is not None and not _snap.deep_wall_ok:
                    try:
                        self._demote_deep_to_pending(
                            _code, _it, reason=_snap.block_reason or "deadline_guard")
                    except Exception:
                        pass
                    continue
            return c
        return None

    # ------------------------------------------------------------------ #
    def _slice_timeout(self, base: int) -> int:
        """按"剩余预算 / 剩余题目"给单题算时长（docs/99 问题 6）。

        6h 评测的教训：队列 36 题 × 45 分钟 ÷ 3 并发 = 9 小时 > 6 小时预算，
        尾部 9 题根本没机会启动。硬编码的单题时长会让"排在前面的题吃满预算"。
        `base<=0` 表示不限时，原样返回。

        **docs/121 修正**：公式在预算充足时总是撞 3600 上限 —— 于是"给 37 道题
        7 小时"实际变成"每题 60 分钟、尾部 15 题轮不到"。加了"不超过基准"的夹子：
        调用方给 900 秒（15 分钟）就是 15 分钟，让队列覆盖面由 `base` 决定，
        而不是由预算充裕度决定。
        """
        # docs/350：两阶段下首轮每题的预算由 Stage1 决定（8–12 分钟），
        # 不再由调用方的 per_task_timeout_s 或剩余预算放大。
        if self._two_stage_enabled():
            return self._effective_triage_budget_s()
        if base <= 0 or not self._deadline:
            return base
        left = self._deadline - datetime.now(timezone.utc).timestamp()
        if left <= 0:
            return 60
        slot = max(1.0, float(self._state.get("max_concurrent") or 1))
        rounds = max(1.0, (len(self._pending) + 1) / slot)
        calc = int(max(720, min(3600, (left / rounds) * 1.6)))
        return max(300, min(calc, int(base)))

    async def _run_all(self, items: list[dict], *, max_concurrent: int,
                       per_task_timeout_s: int, max_attempts: int,
                       auto_close: bool) -> None:
        """工作池：先跑满 `max_concurrent`，谁结束就立刻从队列补下一条。

        为什么不是 `gather(*items)`：那样"启动了哪几条就跑哪几条"，
        一轮只提交 3 题时，解出 1 题就空出一个槽位，再没有任何东西去填它
        —— 3 个容器名额实际只用 2 个，越到后面越空。
        """
        sem = asyncio.Semaphore(max(1, max_concurrent))
        running: set[asyncio.Task] = set()

        async def one(c: dict) -> None:
            async with sem:
                if self._stop:
                    return
                _slice = self._slice_timeout(per_task_timeout_s)
                # ❗**硬超时兜底**（docs/121 事故）：`_solve` 内部任何一步卡住
                # （free 等锁 / _save 写库 / _stop_task 等 runner / _watch 收尾扫文件）
                # 都会让这个协程永不返回，而它占的是**并发槽位** —— 队列从此只有 2 并行。
                # 今天已经因为这个问题停摆两次，且两次都没能定位到具体卡点
                # （py-spy 只能看到线程栈，看不到 asyncio task 栈）。
                # 所以这里不再猜：给整次 `_solve` 一个硬上限，到点强制放弃这个槽位。
                # 上限取 `slice × 轮数 + 收尾余量`，正常情况下永远撞不到。
                # 上限必须**大于 watcher 的最长存活时间**，否则就是两把闸门互相打架：
                # watcher 会因"有进展"最多续期 EXTEND_MAX 次（每次 EXTEND_STEP_S），
                # 而旧公式只算 `slice × 轮数`，于是 09/28 在 27 分钟被外层砍掉，
                # 而 watcher 本打算跑到 40 分钟 —— 表现就是"明明在产出却被硬超时停掉"。
                # 上限必须**覆盖 rich-retry**（docs/146）：有产出的失败会给额外窗口，
                # 每个窗口又是一整个 slice + 续期。旧公式只算一次 slice，于是 17 号
                # 在 46.8 分钟被外层 `hard_timeout` 砍掉 —— 而它本来还想再跑一轮。
                _rich_s = int(_slice) if int(_slice) > 0 else 0
                # 真正的 unlimited：per_task_timeout=0 且没有全局 deadline。
                # 旧公式在 slice=0 时仍得到 max(600, 0+1200+420)=1620s，
                # 于是“无限运行”的三道题会在 27 分钟被 hard_timeout 砍掉。
                _unlimited = (int(_slice) <= 0 and not self._deadline)
                if _unlimited:
                    _hard = None
                elif self._two_stage_enabled():
                    # docs/350：外层硬超时只需覆盖单题 60 分钟硬上限 + 收尾余量；
                    # Stage1/Stage2 的精确预算由 `_watch` 与 `_stage_gate` 控制。
                    _hard = max(600, self._hard_stop_s() + 600)
                else:
                    _hard = max(600,
                                int(_slice) * max(1, max_attempts)
                                + EXTEND_STEP_S * EXTEND_MAX + 420
                                + _rich_s * RICH_RETRY_MAX)
                try:
                    _solve_coro = self._solve(
                        c, per_task_timeout_s=_slice,
                        max_attempts=max_attempts, auto_close=auto_close)
                    if _hard is None:
                        await _solve_coro
                    else:
                        await asyncio.wait_for(_solve_coro, timeout=_hard)
                except asyncio.CancelledError:
                    raise
                except asyncio.TimeoutError:
                    code = str(c.get("unique_code") or "?")
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            "", 0, 0, "system", "调度硬超时",
                            f"{code} 的 _solve 超过 {_hard} 秒未返回 → 强制释放槽位继续跑下一个",
                            kind="system")
                    with contextlib.suppress(Exception):
                        item = (self._state.get("items") or {}).get(code) or {}
                        _ht = int(item.get("hard_timeouts") or 0) + 1
                        item["hard_timeouts"] = _ht
                        if item and item.get("status") in {"running", "starting", "retry"}:
                            item.update({"status": "timeout", "error": "调度硬超时"})
                        # 超时不等于这题做不了：槽位该还，题该回队（docs/135 S1）。
                        # 上限 2 次，避免"每次都超时"的题无限占位。
                        if _ht <= 2 and not self._stop:
                            self._pending.append(c)
                            self._state["queue_len"] = len(self._pending)
                        with contextlib.suppress(Exception):
                            await self._stop_task(str(item.get("task_id") or ""),
                                                  reason="hard_timeout")
                        with contextlib.suppress(Exception):
                            await self._release(code, why="hard_timeout")
                        await self._save()
                except Exception as exc:                      # noqa: BLE001
                    # 一个 bug 不能静默吃掉整个队列（6h 轮次就是 NameError 秒崩，
                    # 34 题因此整轮没启动）。异常 → 记录 + 回队，最多 3 次。
                    code = str(c.get("unique_code") or "?")
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            "", 0, 0, "system", "调度异常（回队重试）",
                            f"{code} 的 _solve 抛 {type(exc).__name__}: {str(exc)[:160]}",
                            kind="system")
                    with contextlib.suppress(Exception):
                        item = (self._state.get("items") or {}).get(code) or {}
                        _se = int(item.get("solve_errors") or 0) + 1
                        item.update({"solve_errors": _se, "status": "queued",
                                     "error": f"{type(exc).__name__}: {str(exc)[:120]}"})
                        # 调度失败必须把本地任务也停掉：6h 轮次 16 题在 watcher 崩掉后
                        # 又自跑了 4 小时（149M token），没人提交、没人刹车的空转最贵。
                        with contextlib.suppress(Exception):
                            await self._stop_task(str(item.get("task_id") or ""),
                                                  reason="solve_error")
                        # 异常回队必须释放容器（docs/241）：不释放会占死平台实例名额，
                        # waiting_slot 永远拿不到（实测 32 号 NameError 后容器泄漏 → 只剩 2 并行）
                        with contextlib.suppress(Exception):
                            await self._release(code, why="solve_error")
                        if _se <= 3 and not self._stop:
                            self._pending.append(c)
                            self._state["queue_len"] = len(self._pending)
                        await self._save()

        try:
            while True:
                if self._stop:
                    break
                if (self._deadline
                        and datetime.now(timezone.utc).timestamp() >= self._deadline):
                    await self.store.add_activity(
                        "", 0, 0, "system", "比赛总预算到点",
                        f"队列剩余 {len(self._pending)} 条；停止派新任务，等在跑的收尾",
                        kind="system")
                    self._stop = True
                    break
                # docs/356：时间银行释放（快解/早停）后重试深挖候选准入，不占槽位等待。
                if self._dynamic_time_bank_enabled():
                    self._admit_deferred_deep()
                # 填满并发名额
                while self._pending and len(running) < max_concurrent:
                    c = self._pop_next()
                    if c is None:
                        break
                    t = asyncio.create_task(one(c))
                    running.add(t)
                    t.add_done_callback(running.discard)
                    self._state["queue_len"] = len(self._pending)
                if not running:
                    if not self._pending:
                        # docs/354 Phase C：队列空了但仍有全局时间 → 补第二遍候选。
                        if self._two_stage_enabled() and self._refill_second_pass():
                            continue
                        break
                    continue
                await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
        finally:
            _stopped = bool(self._stop)
            for t in list(running):
                t.cancel()
            if running:
                # 等取消落地（_watch 里的 manager.stop 收尾），再做统一收口，
                # 避免「cancelled 的 _solve 把任务行留在 running」（docs/339 23/08/25）。
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        asyncio.gather(*list(running), return_exceptions=True),
                        timeout=15)
            self._state["running"] = False
            self._state["finished_at"] = _now()
            self._state["queue_len"] = len(self._pending)
            if _stopped:
                _reason = str(self._state.get("stop_reason") or "")
                if not _reason:
                    _reason = ("total_budget_exhausted"
                               if self._deadline
                               and datetime.now(timezone.utc).timestamp() >= self._deadline
                               else "arena_stopped")
                # 窗口结束 / 总预算到点 / 手动停止：running → timed_out/interrupted，
                # 释放租约、队列与容器，绝不再留 running 任务。
                self._last_cleanup = {}
                with contextlib.suppress(Exception):
                    self._last_cleanup = await _recovery.window_end_cleanup(
                        self.store, manager=self.manager, state=self._state,
                        client=(self.client if _reason in _recovery.WINDOW_END_REASONS
                                else None),
                        reason=_reason)
                self._pending = []
                self._watching = set()
                self._watch_owner.clear()
            await self._save()

    async def enqueue(self, codes: list[str] | None = None, *,
                      order: str = "score_easy", front: bool = False,
                      web_only: bool | None = None) -> dict:
        """比赛跑动中追加题目（完成一题就自动补下一题）。

        没有这一步，"队列"只是启动时的快照；想加题只能停掉整轮重开，
        在跑的容器和已抓到的进度都会白扔。
        """
        if not (self._job and not self._job.done()):
            return {"ok": False, "error": "当前没有在跑的比赛；用 /run 开一轮再追加"}
        # 自愈（docs/150）：队列空了但还有未完成的题、且没有在跑的槽位 →
        # 把它们补回队列，避免"队列看起来空了、其实题没做完"的假死。
        if not self._pending:
            with contextlib.suppress(Exception):
                stuck = [c for c, it in (self._state.get("items") or {}).items()
                         if str(it.get("status") or "") in {"waiting_slot", "queued"}]
                if stuck:
                    self._pending = [{"unique_code": c} for c in stuck]
                    self._state["queue_len"] = len(self._pending)
                    await self._save()
                    await self.store.audit("bench.queue_self_heal", {"codes": stuck})
        items = await self.client.challenges()
        items = self._enrich_challenge_descriptions(items)
        _web_only = self._web_only_enabled(web_only)
        self._web_only_override = _web_only
        _excluded = self._scope_excluded_codes(items, codes) if _web_only else []
        picked = self._pick(items, codes, order, web_only=_web_only)
        busy = {str(x.get("unique_code")) for x in self._pending}
        for code, it in (self._state.get("items") or {}).items():
            if str(it.get("status") or "") in {"running", "starting", "waiting_slot",
                                               "queued", "solved"}:
                busy.add(str(code))
        add = [c for c in picked if str(c.get("unique_code")) not in busy]
        if front:
            # 插队（docs/114 E4）**并且重排**：已经在队列里的题要先摘出来，
            # 否则 `add` 被 busy 过滤成空、插队等于没做（docs/121 实测）。
            _want = {str(c.get("unique_code")) for c in picked}
            self._pending = [p for p in self._pending
                             if str(p.get("unique_code")) not in _want]
            # 两阶段下 `_pop_next` 会让"未尝试过的题"优先；显式插队要打标记，
            # 否则 front=True 会被队列保护逻辑盖过去（docs/350 队列保护例外）。
            for _c in picked:
                _c["_front"] = True
            self._pending[0:0] = list(picked)
            added = [str(c.get("unique_code")) for c in picked]
        else:
            self._pending.extend(add)
            added = [str(c.get("unique_code")) for c in add]
        if isinstance(self._state.get("round_codes"), list):
            _rc = list(self._state["round_codes"])
            for _c in added:
                if _c and _c not in _rc:
                    _rc.append(_c)
            self._state["round_codes"] = _rc
        self._state["queue_len"] = len(self._pending)
        await self._save()
        await self.store.audit("bench.tsec.enqueue",
                               {"codes": [c["unique_code"] for c in add],
                                "queue_len": len(self._pending)})
        return {"ok": True, "added": added,
                "queue_len": len(self._pending),
                "web_only": bool(_web_only),
                "excluded_non_web": _excluded}

    async def _platform_done(self, code: str) -> bool:
        """平台真值：这题是不是已经通关了（失败/异常一律当"没通关"，不误判）。"""
        with contextlib.suppress(Exception):
            chs = await self.client.challenges()
            cur = next((c for c in chs if str(c.get("unique_code")) == code), None)
            if cur:
                cf = int(cur.get("correct_flag_count") or 0)
                tf = int(cur.get("flag_count") or 1) or 1
                return bool(cur.get("is_completed")) or cf >= tf
        return False

    async def _adopt_all_running(self, *, per_task_timeout_s: int) -> int:
        """启动时**全量接管**所有仍在跑的任务（docs/132 ①）。

        事故：03 题 flag 在 36.8 分钟就落库了，但 watcher 只能由 `_solve` 挂上，
        队列排不到 → 55 分钟没人提交，最后 92 分钟才交上去。

        这里不依赖队列：扫 store 里所有 running 任务，按标题里的题号直接挂 watcher。
        """
        adopted = 0
        its = self._state.setdefault("items", {})
        # 队列自己会管的题：`_solve` 会接管/续跑并自己挂 watcher（它才是停任务的那一个）。
        # 这里再挂一遍 = 同一任务两个 watcher，各自算 deadline，**谁先到点谁把活任务停掉**
        # （实测 24 号：接管的 watcher 16:50 起 30 分钟到期，把 16:58 才开始、
        # 本应跑到 17:28 的活任务在 17:19 停了，题直接变 unfinished）。
        _queued = {str(c.get("unique_code") or "") for c in (self._pending or [])}
        # 平台当前真值：adopt 旧任务时若容器地址已变，必须迁移，而不是沿用旧 scope。
        _current_addrs: dict[str, list[str]] = {}
        _current_challenges: dict[str, dict] = {}
        with contextlib.suppress(Exception):
            for _ch in await self.client.challenges() or []:
                _c = str(_ch.get("unique_code") or "")
                if _c:
                    _current_addrs[_c] = [str(a) for a in (_ch.get("container_addr") or [])]
                    _current_challenges[_c] = _ch
        with contextlib.suppress(Exception):
            tasks = await self.store.list_tasks(limit=100, status="running")
        for t in tasks or []:
            code = ""
            title = str(t.get("title") or "")
            with contextlib.suppress(Exception):
                import re as _re

                m = _re.search(r"(bctf\d{4}-\d+)", title)
                if not m:
                    # docs/350 起的 63 题轮使用短码（a-06 / e1-02 / f2-07）；
                    # 旧 regex 只认 bctfNNNN-x，重启后会漏接管这些 running 任务，
                    # 造成 watcher 缺席、triage_used_s=0 却无限占槽位。
                    m = _re.search(r"\[TSecBench\]\s*([A-Za-z]+\d*-\d+)", title)
                code = m.group(1) if m else ""
            if not code or code in getattr(self, "_watching", set()):
                continue
            if code in _queued and code in getattr(self, "_watching", set()):
                continue
            # 队列里可能有“已 running 的 DB 任务”（resume 时按 saved status 建队）。
            # 这类任务不能再交给 `_solve`：它会绕过 stage watcher，导致
            # `triage_used_s=0`、rounds 涨到 12/17 仍占槽位（ecd3 轮 d-04/a-11）。
            # 这里直接接管，并从 pending 摘除，确保只有一个 watcher owner。
            if code in _queued:
                self._pending = [x for x in (self._pending or [])
                                 if str(x.get("unique_code") or x.get("code") or "")
                                 != str(code)]
                self._state["queue_len"] = len(self._pending)
            item = its.setdefault(code, {"code": code, "submitted": []})
            if str(item.get("status")) in {"solved"}:
                continue
            if self._web_only_enabled():
                _scope = self._scope_decision(
                    item, _current_challenges.get(code) or {"scope": t.get("scope") or []})
                if not _scope.in_scope:
                    # 非 Web 的旧 running 任务不挂 watcher、不再投入预算。
                    item["scope"] = "non_web"
                    item.setdefault("scope_excluded_reason", _scope.reason)
                    continue
            _addrs = _current_addrs.get(code) or [str(a) for a in (t.get("scope") or [])]
            _old = [str(a) for a in (t.get("scope") or [])]
            if _addrs and set(_addrs) != set(_old):
                with contextlib.suppress(Exception):
                    await self.manager.rebind_target(
                        t["id"], scope=_addrs, old_addrs=_old, new_addrs=_addrs,
                        source="adopt")
            item.update({"task_id": t["id"], "status": "running",
                         "addr": _addrs, "adopted": True})
            await self._save()
            self._watching.add(code)
            # 继承剩余预算（docs/145），**但过期要给收口宽限而不是无限续命**（docs/204 P0-1）：
            # 旧实现接管一律 stop_on_exit=False —— 重启后槽位 watcher 已不存在，
            # 接管者成了唯一 owner 却仍然不许停任务，于是 deadline 到期只是脱钩，
            # 任务继续烧（实测 35 号过期 4h42m、816 次 LLM，占着一个并发位不放）。
            _now2 = time.time()
            if self._two_stage_enabled():
                # docs/350：接管的运行任务也纳入两阶段账本（60 分钟硬上限，
                # 先按当前 Stage 的剩余预算给 watcher，超时后由 `_stage_gate` 收口）。
                # 以“接管时的实际 rounds”为 baseline，避免旧轮次瞬间撞上限；
                # 同时重置 _watch_started_at，重新开始计 active 预算。
                self._stage_mark_start(
                    item, task_rounds=await self._task_rounds(t["id"]), now=_now2)
                _stage_to = self._stage_remaining_s(item, now=_now2)
                _dl = _now2 + float(max(60, _stage_to))
                item["deadline_at"] = _dl
            else:
                _dl0 = float(item.get("deadline_at") or 0)
                _dl = _dl0 if _dl0 > _now2 else (_now2 + 300)     # 已过期 → 给 5 分钟收口
                item["deadline_at"] = _dl
            task = asyncio.create_task(
                self._watch(code, item, t["id"], timeout_s=per_task_timeout_s,
                            deadline_at=_dl, stop_on_exit=True))
            self._adopt_tasks.add(task)
            def _watcher_done(_t: Any, _code: str = code, _item: dict = item) -> None:
                self._adopt_tasks.discard(_t)
                with contextlib.suppress(Exception):
                    self._stage_pause(_item)
                # 释放题号占用：watcher 退出后下一轮/下一次 adopt 才能重新登记，
                # 否则 keeper 反复 adopt 会被 `_watching` 里的陈旧题号挡住。
                self._watching.discard(_code)
            task.add_done_callback(_watcher_done)
            await self.store.add_activity(
                t["id"], 0, 0, "arena", "重启后全量接管",
                f"{code}：不等队列，直接挂 watcher（flag 照常提交；到点会停任务并释放容器）",
                kind="system")
            adopted += 1
        return adopted

    async def _find_running_task(self, code: str) -> dict | None:
        """本题是否已经有**正在跑**的 QSight 任务（docs/127 重启续跑）。

        重启服务时容器不关、任务由 manager 自动续跑；如果不"接管"这些任务，
        要么建新任务（同一道题跑两份、烧双倍 token），要么让它们裸跑
        （没有 watcher → 找到的 flag 没人提交）。接管之后两边都正常。
        """
        with contextlib.suppress(Exception):
            t = await _recovery.find_running_task(self.store, code)
            if t is not None:
                return t
        # 兜底：recovery 不可用/存量 fake store 时保持旧行为（按标题后缀匹配）
        with contextlib.suppress(Exception):
            for t in await self.store.list_tasks(limit=80, status="running"):
                if str(t.get("title") or "").endswith(code):
                    return dict(t)
        return None

    async def _solve(self, ch: dict, *, per_task_timeout_s: int, max_attempts: int,
                     auto_close: bool) -> None:
        code = str(ch.get("unique_code"))
        if self._web_only_enabled() and not self._item_is_web({
                "description": ch.get("description") or "",
                "title": ch.get("title") or "",
                "name": ch.get("name") or "",
                "category": ch.get("category") or "",
                "type": ch.get("type") or "",
                "tags": ch.get("tags") or [],
        }, ch):
            # 防御性兜底：直接调用/旧队列绕过 _pick 的非 Web 题也不启动 Agent。
            _its_scope = self._state.setdefault("items", {})
            _it_scope = _its_scope.setdefault(code, {"code": code, "submitted": []})
            _it_scope.update({
                "status": "not_run", "scope": "non_web",
                "watch_exit": "scope_excluded",
                "error": "web_only 范围外（description/type 判定为非 Web）→ 未启动",
                "updated_at": _now(),
            })
            await self._save()
            return
        if ch.get("is_completed"):
            # 平台侧已通关：不要再跑（重跑是纯浪费，且会占槽位）
            self._state.setdefault("items", {})[code] = {
                "code": code, "status": "solved", "score": int(ch.get("total_score") or 0),
                "correct_flags": int(ch.get("correct_flag_count") or 0),
                "total_flags": int(ch.get("flag_count") or 1), "skipped": "already_completed",
                "updated_at": _now()}
            await self._save()
            return
        item = self._state.setdefault("items", {}).setdefault(code, {
            "code": code, "total_score": int(ch.get("total_score") or 0),
            "flag_count": int(ch.get("flag_count") or 1), "submitted": [],
        })
        item.update({"status": "starting", "error": "", "updated_at": _now(),
                     "description": (ch.get("description") or "")[:2000],
                     "difficulty": ch.get("difficulty", ""), "score": item.get("score", 0)})
        _two_stage = self._two_stage_enabled()
        if _two_stage:
            # docs/350：进入前先过两阶段闸门（硬停 / Stage1 无信号停在轮巡 /
            # Stage1 有信号且队列已全覆盖 → 转 Stage2）。
            item.setdefault("stage", "triage")
            if await self._stage_gate(code, item) == "skip":
                return
        # hard 题给更长探索片；否则 33 这类规则逆推会在 20 分钟切片上被截断
        if (str(ch.get("difficulty") or "").lower() == "hard"
                and not _two_stage
                and int(per_task_timeout_s or 0) > 0):
            per_task_timeout_s = max(
                int(per_task_timeout_s or 0),
                int(getattr(self.settings, "hard_task_timeout_s", 2400) or 2400))
        await self._save()

        for attempt in range(1, max_attempts + 1 + RICH_RETRY_MAX):
            if self._stop:
                return
            if _two_stage:
                # 每轮 attempt 前重过闸门：可能在上一轮耗尽了 Stage1/Stage2 预算，
                # 也可能刚刚满足"全部已覆盖"而可以转入 Stage2。
                if await self._stage_gate(code, item) == "skip":
                    return
                per_task_timeout_s = self._stage_remaining_s(item)
                if per_task_timeout_s <= 0:
                    if await self._stage_gate(code, item) == "skip":
                        return
                    per_task_timeout_s = max(1, self._stage_remaining_s(item))
            item["attempt"] = attempt
            # 追加窗口（rich-retry）只给一小段（docs/146）：它只是"把已确认的东西用掉"，
            # 不该再吃一整个 slice —— 否则外层硬超时与它互相追尾（17 号 46.8 分钟被杀）。
            if attempt > max_attempts and not _two_stage:
                per_task_timeout_s = min(int(per_task_timeout_s or 600), RICH_SLICE_S)
            # 开容器/建任务之前再问一次平台真值（docs/122 P2-10）：队列里排几分钟后，
            # `_pick` 时的快照可能已经过期（实测 07 已被本地解出并提交，arena 仍然
            # 建了个新任务 + 起了个容器，8 秒后才发现"平台已通关"）。
            if await self._platform_done(code):
                item.update({"status": "solved", "synced": "platform_completed",
                             "score": item.get("score") or int(ch.get("total_score") or 0),
                             "updated_at": _now()})
                await self._save()
                await self.store.audit("bench.skip_completed", {"code": code})
                return
            # 接管已在下游跑着的任务（重启续跑）：容器没关、任务由 manager 恢复，
            # 这里只把 watcher 挂上去 —— 既不重复建任务，也不让 flag 无人提交。
            _adopted = await self._find_running_task(code)
            if _adopted and _adopted.get("scope"):
                _old_addrs = [str(a) for a in (_adopted.get("scope") or [])]
                _addrs = [str(a) for a in (ch.get("container_addr") or [])] or _old_addrs
                if _addrs and set(_addrs) != set(_old_addrs):
                    with contextlib.suppress(Exception):
                        await self.manager.rebind_target(
                            _adopted["id"], scope=_addrs, old_addrs=_old_addrs,
                            new_addrs=_addrs, source="adopt")
                item.update({"addr": _addrs, "task_id": _adopted["id"], "status": "running",
                             "adopted": True, "ready": True, "started_at": _now()})
                await self._save()
                await self.store.add_activity(
                    _adopted["id"], 0, 0, "arena", "接管已续跑的任务",
                    f"{code}：沿用现有任务与容器 {_addrs}，watcher 已挂上（flag 照常提交）",
                    kind="system")
                # 接管要**继承剩余预算**（docs/145）：原来一律给一个全新的
                # `per_task_timeout_s`，等于重启一次就"续命"一段，而且续期计数
                # `extend` 已被上一段用完 → 新 watch 一次续期都不给（09/28 就是这么到点的）。
                _dl = float(item.get("deadline_at") or 0)
                if _two_stage:
                    _adopt_to = self._stage_remaining_s(item)
                    if _adopt_to <= 0:
                        if await self._stage_gate(code, item) == "skip":
                            return
                        _adopt_to = max(1, self._stage_remaining_s(item))
                    per_task_timeout_s = _adopt_to
                    self._stage_mark_start(
                        item, task_rounds=await self._task_rounds(_adopted["id"]))
                    _dl = time.time() + float(_adopt_to)
                    item["deadline_at"] = _dl
                    await self._save()
                elif not _dl:
                    _dl = time.time() + float(per_task_timeout_s or 1200)
                got = await self._watch(code, item, _adopted["id"],
                                        timeout_s=per_task_timeout_s, deadline_at=_dl)
                if _two_stage:
                    self._stage_pause(item)
                if got:
                    item["submitted"] = list(dict.fromkeys((item.get("submitted") or []) + got))
                # 接管后必须"按平台真值收口"（docs/144）：实测 16 号已记分，
                # 接管分支只关容器、不停任务 → 又在已失效地址上跑了 16 分钟。
                if await self._platform_done(code) or got:
                    item.update({"status": "solved", "solved_at": _now(),
                                 "synced": "platform_completed"})
                    await self._save()
                    await self._stop_task(_adopted["id"], final_status="done",
                                          reason="objective_satisfied")
                await self._release(code, why="adopted_platform_done")
                return
            # 容器并发上限 3：拿不到槽位就**回队**（不占槽位等），而不是整批失败。
            # docs/135 S1：占着信号量等 27 分钟 = 用并发名额换排队，6h 轮次因此
            # 只有 3 题上过容器。等待策略见下面 3 次短重试 + 回队。
            st = None
            # ❗多轮复用上一轮的容器（docs/121 事故）：容器没关就**不要重新 start** ——
            # 重新 start 要么拿到新容器（= 新 flag，之前找到的全作废），要么撞平台 409。
            # 只要上一轮的地址还在，直接沿用它；`_wait_ready` 会确认服务还活着。
            _prev_addr = [str(a) for a in (item.get("addr") or [])] if attempt > 1 else []
            if _prev_addr and await self._wait_ready(_prev_addr, timeout_s=30):
                st = {"container_addr": _prev_addr, "reused_container": True}
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "system", "复用上一轮容器",
                        f"{code} 第 {attempt} 轮继续在同一容器 {_prev_addr}（flag 不会变）",
                        kind="system")
            # 槽位等待**不能占着槽位等**（docs/135 S1）：6h 轮次里每道等不到容器的题
            # 在信号量内部死等 27 分钟（409 → sleep15 → continue ×120），被硬超时踢掉后
            # 直接丢弃 —— 34/37 题整轮零启动。现在只做几次短重试（≤45 秒），
            # 仍拿不到就**回队**，把槽位还给真正能跑的题。
            for _ in range(3):
                if st is not None:
                    break
                try:
                    async with self._container_lock:
                        st = await self.client.start(code)
                    break
                except TSecError as exc:
                    msg = str(getattr(exc, "message", "") or exc).lower()
                    # "already finished" 是**终态**，不是槽位忙。之前把它当可重试，
                    # guard 同一个错误刷了 5 小时，整轮零进展。
                    if "already finished" in msg or "already completed" in msg:
                        # 平台侧这条 task 已结束但没释放，会把整个账号的接口拖成 409。
                        # 6h 评测里 9 道题就死在这：close 之后直接放弃，一次都没启动。
                        # 现在 close 完**再 start 一次**，仍失败才标记（不空耗、不刷屏）。
                        with contextlib.suppress(Exception):
                            await self.client.close(code)
                        retried = False
                        with contextlib.suppress(Exception):
                            async with self._container_lock:
                                st = await self.client.start(code)
                            retried = True
                        if retried:
                            await self.store.audit("bench.tsec.start_retry_ok", {"code": code})
                            break
                        # close+重试仍 409 → **平台评测窗口已结束**（docs/190）：
                        # 不是"这题完成"，也不是单题失败 → 整轮终止，剩余题标 not_run。
                        if _is_window_closed(msg):
                            self._state["stop_reason"] = "platform_window_expired"
                            self._state["stop_detail"] = msg[:200]
                            skipped = 0
                            for _c, _it in (self._state.get("items") or {}).items():
                                if _it.get("status") in ("queued", "waiting_slot", "starting"):
                                    _it.update({"status": "not_run", "updated_at": _now(),
                                                "error": "平台评测窗口已结束（409），本题未执行"})
                                    skipped += 1
                            item.update({"status": "not_run", "updated_at": _now(),
                                         "error": "平台评测窗口已结束（409），本题未执行"})
                            await self._save()
                            _ran = sum(1 for x in (self._state.get("items") or {}).values()
                                       if int(x.get("progress_ticks") or 0) > 0)
                            _solved = sum(1 for x in (self._state.get("items") or {}).values()
                                          if x.get("status") == "solved")
                            with contextlib.suppress(Exception):
                                await self.store.add_activity(
                                    0 if not task_id else task_id, 0, 0, "system",
                                    "平台评测窗口结束 → 本轮终止",
                                    f"409 {msg[:120]}；已跑 {_ran} 题 / 解出 {_solved} / "
                                    f"未执行 {skipped} 题（含本题）", kind="system")
                            with contextlib.suppress(Exception):
                                await self.store.audit(
                                    "bench.tsec.window_expired",
                                    {"code": code, "error": msg[:200], "skipped": skipped})
                            self._stop = True          # 让 _run_all 退出，别再逐题撞 409
                            return
                        item.update({"status": "finished_on_platform", "error": msg[:160],
                                     "updated_at": _now()})
                        await self._save()
                        with contextlib.suppress(Exception):
                            await self.store.audit("bench.tsec.already_finished",
                                                   {"code": code, "error": msg[:200]})
                        return
                    if exc.code == "invalid_state":
                        item["status"] = "waiting_slot"
                        await self._save()
                        await asyncio.sleep(15)
                        continue
                    item.update({"status": "start_failed", "error": str(exc)})
                    await self._save()
                    if exc.code == "resource_unavailable":
                        await asyncio.sleep(20)
                        continue
                    # docs/356：动态时间银行下，启动失败（非窗口结束）不落终态，
                    # 回队列等下一次空槽/恢复；窗口结束由统一收口处理。
                    if await self._requeue_start_failure(
                            ch, item, code=code, reason="start_failed_requeue",
                            error=(f"start 失败（{getattr(exc, 'code', '') or 'error'}）"
                                   "→ 回队列等待恢复（不是终态）")):
                        return
                    return
            if st is None:
                # 槽位等不到 ≠ 这题做不了（docs/126）。原来这里直接标 `start_failed`
                # 就再也不会重试 —— 实测一轮里 14 道题因此**永久丢失**：
                # 3 个槽位被 3 道长题占满 3 小时，其余题目等满 30 分钟就被判死。
                # 正确做法：把它塞回队列尾，下一轮空出槽位时再试。
                # 上限从 3 提到 20（docs/135 S1）：一轮 37 题 / 3 槽位，排在长题后面的
                # 题要被挡好几轮是**正常**的，不该因此判死；真正的放弃交给总预算。
                _tries = int(item.get("slot_retries") or 0) + 1
                item.update({"slot_retries": _tries, "status": "queued",
                             "watch_exit": "slot_busy_requeued",
                             "error": f"容器槽位被占（第 {_tries} 次回队，等待不占槽位）"})
                await self._save()
                if _tries >= 20 and not self._dynamic_scheduling_enabled():
                    item.update({"status": "start_failed",
                                 "error": f"连续 {_tries} 轮回队仍拿不到容器槽位"})
                    await self._save()
                    return
                if _tries >= 20:
                    # docs/355 §5：旧实现 20 次即判 start_failed 是“窗口末段槽位抢占”
                    # 误杀；还有时间就继续回队，不把调度排队记成能力/题目失败。
                    item["error"] = (f"连续 {_tries} 次拿不到容器槽位，但窗口仍有时间 → "
                                     "继续回队等待（start_failed 不作为终态）")
                if not any(str(x.get("unique_code") or x.get("code") or "") == str(code)
                           for x in self._pending):
                    self._pending.append(ch)
                self._state["queue_len"] = len(self._pending)
                await self._save()
                await self.store.audit("bench.requeue_slot_busy",
                                       {"code": code, "tries": _tries,
                                        "requeued_after_cap": bool(_tries >= 20)})
                return
            addrs = [str(a) for a in (st.get("container_addr") or [])]
            item.update({"addr": addrs, "status": "starting", "task_id": "",
                         "started_at": _now(), "ready": False})
            await self._save()
            # 容器 available ≠ 服务已监听：实测 c-09 在 52 秒内撞了 27 次 ConnectionRefused
            # 就判定"环境阻断"收尾。先等端口真的能连上，再把地址交给 agent。
            ready = await self._wait_ready(
                addrs, timeout_s=int(getattr(self.settings, "target_ready_timeout_s", 300) or 300))
            if not ready:
                # 23 的教训：TCP/nginx 已监听但 upstream 全站 502。
                # 先释放/回队，绝不在目标未 ready 时启动模型烧 token。
                item.update({
                    "ready": False, "status": "target_unhealthy",
                    "watch_exit": "target_unhealthy",
                    "error": "目标未 ready（HTTP 5xx/不可达，已释放容器，不启动 Agent）",
                    "updated_at": _now(),
                })
                _retries0 = int(item.get("unhealthy_retries") or 0)
                _infra = _es.infra_decision(
                    healthy=False, retries=_retries0,
                    max_retries=self._max_infra_retries())
                if _infra.action == _es.ACTION_INFRA_RETRY:
                    item["unhealthy_retries"] = _retries0 + 1
                    if not any(str(x.get("unique_code")) == code for x in self._pending):
                        self._pending.append(ch)
                        self._state["queue_len"] = len(self._pending)
                else:
                    # infra 重试耗尽 → 终态 infra_failed（不计能力失败），不再回队。
                    item.update({
                        "status": "infra_failed", "stage": "infra_failed",
                        "infra_failed": True,
                        "error": (f"目标持续不可用（已重试 {_retries0} 次）→ "
                                  "infra_failed（不计能力失败，不再回队）"),
                    })
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.audit("bench.target_not_ready",
                                           {"code": code, "addrs": addrs,
                                            "retries": item.get("unhealthy_retries", 0)})
                await self._release(code, why="target_unhealthy_preflight")
                return
            item.update({"ready": ready, "status": "running"})
            await self._save()

            # 续跑优先：同一道题上次的意图/事实都还在库里，换个容器地址接着打，
            # 比从零重开省一大截 token（这是之前反复重启最伤的浪费）。
            task_id = await self._resume_previous(code, addrs)
            if task_id:
                item["resumed_task"] = True
                await self._save()
            else:
                task_id = await self._existing_task(code, addrs)
                if task_id:
                    item["reused_task"] = True
                    await self._save()
                else:
                    task_id = await self._spawn_task(code, ch, addrs)
            item["task_id"] = task_id
            await self._save()
            # 权威地址（docs/204 P1-1）：拿到容器就把"当前该用哪个地址"写下来，
            # recall 注入与出网前都以它为准，旧 IP 不再被继续使用。
            with contextlib.suppress(Exception):
                from qsight.core import targets as _tg3

                await _tg3.set_authority(self.store, str(task_id), addrs)
            # timeout_s，再叠加"进展续期"（hard_deadline = max(timeout_s, 5400)），
            # 实测单题跑到 351 分钟，3 个槽位被 7 道题锁死一整个下午。
            if _two_stage:
                # docs/350：每次真正开始观察前，按当前 Stage + 60 分钟硬上限
                # 重算本段可用时间，并打开活跃计时段（排队等待不计入预算）。
                _rounds0 = await self._task_rounds(task_id)
                _stage_to = self._stage_remaining_s(item)
                if _stage_to <= 0:
                    if await self._stage_gate(code, item) == "skip":
                        return
                    _stage_to = max(1, self._stage_remaining_s(item))
                per_task_timeout_s = _stage_to
                self._stage_mark_start(item, task_rounds=_rounds0)
                await self._save()
            budget_end = (time.time() + per_task_timeout_s) if per_task_timeout_s > 0 else 0.0

            def _remaining() -> int:
                if budget_end <= 0:
                    return 0
                return max(45, int(budget_end - time.time()))

            flags = await self._watch(code, item, task_id, timeout_s=_remaining())
            if _two_stage:
                self._stage_pause(item)
            # 让位/冷退/不可用：watch 已把题放回队列并释放容器 → 直接返回，别落到 failed 分支
            if str(item.get("watch_exit") or "") in {
                    "yield_no_gain", "yield_time", "target_unhealthy", "cold_exit", "yield_exit",
                    "budget_exit", "upstream_error", "hard_stop",
                    "second_pass_exhausted"}:
                await self._save()
                return
            # 全局停止（窗口结束 / 总预算到点 / 手动 stop）：不要落到下面的 retry/failed
            # 分支把题目判死；保留 running 交给 `_run_all` finally 统一收口成 timed_out。
            if self._stop and not flags:
                item["status"] = "running"
                await self._save()
                return
            # 容器被平台回收/关闭：停掉旧任务，换新容器重开（本题不算失败）
            restarts = int(item.get("restarts") or 0)
            while item.pop("_container_lost", False) and restarts < 3 and not self._stop:
                restarts += 1
                item.update({"restarts": restarts, "status": "restarting",
                             "error": "", "updated_at": _now(), "task_id": ""})
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "arena", "容器失效，重启本题",
                        f"{code}：旧任务已停，重新申请容器（第 {restarts} 次）", kind="system")
                with contextlib.suppress(Exception):
                    await self.manager.stop(task_id, reason="container_lost")
                await self.free(code)
                st2 = None
                for _ in range(40):
                    with contextlib.suppress(TSecError):
                        st2 = await self.client.start(code)
                    if st2:
                        break
                    await asyncio.sleep(15)
                    if self._stop:
                        break
                if not st2:
                    if await self._requeue_start_failure(
                            ch, item, code=code, reason="container_lost_requeue",
                            error="容器失效后重新申请失败 → 回队列等待恢复（不是终态）"):
                        return
                    item.update({"status": "start_failed",
                                 "error": "容器失效后重新申请失败"})
                    await self._save()
                    return
                # 权威地址 + 旧→新映射（docs/204 P1-1）：容器换了 IP 之后，
                # recall 注入与出网前都按这份映射把旧地址替换掉，否则模型会拿着死地址打。
                _old_addrs = [str(a) for a in (item.get("addr") or []) if a]
                _new_addrs = [str(a) for a in (st2.get("container_addr") or []) if a] or _old_addrs
                addrs = _new_addrs
                item.update({"addr": addrs, "status": "running", "started_at": _now()})
                await self._save()
                # 优先续跑原任务（保留 chain/fact/finding）；确实没有可续跑任务才新建。
                task_id = await self._resume_previous(code, addrs)
                if not task_id:
                    task_id = await self._spawn_task(code, ch, addrs)
                item["task_id"] = task_id
                await self._save()
                with contextlib.suppress(Exception):
                    from qsight.core import targets as _tg2

                    await self.manager.rebind_target(
                        task_id, scope=addrs, old_addrs=_old_addrs, new_addrs=addrs,
                        source="container_lost")
                    await _tg2.set_authority(self.store, task_id, addrs)
                if _two_stage:
                    if await self._stage_gate(code, item) == "skip":
                        return
                    _stage_to2 = self._stage_remaining_s(item)
                    if _stage_to2 <= 0:
                        return
                    per_task_timeout_s = _stage_to2
                    self._stage_mark_start(
                        item, task_rounds=await self._task_rounds(task_id))
                    await self._save()
                    budget_end = time.time() + per_task_timeout_s
                flags = await self._watch(code, item, task_id, timeout_s=_remaining())
                if _two_stage:
                    self._stage_pause(item)
                if str(item.get("watch_exit") or "") in {
                        "yield_no_gain", "yield_time", "target_unhealthy", "cold_exit", "yield_exit",
                        "budget_exit", "upstream_error", "hard_stop",
                        "second_pass_exhausted"}:
                    await self._save()
                    return
                if flags:
                    break
            if flags:
                # 目标达成：**立刻**停任务（否则任务继续烧 token，最后被守夜停掉，
                # 前端显示成"已停止"而不是"已完成"）
                item.update({"status": "solved", "solved_at": _now(),
                             "correct_flags": item.get("correct_flags")
                             or len(item.get("submitted") or []),
                             "total_flags": item.get("total_flags") or item["flag_count"]})
                await self._save()
                await self._stop_task(task_id, final_status="done", reason="goal_achieved")
                await self._release(code, why="goal_achieved")
                return
            # 没拿满 flag：区分"一个没拿到"和"拿到了一部分"。
            # 多 flag 题拿 1/4 不是失败（进度是真的），标 partial 让后续能续跑，
            # 只有 0 个才走 retry。
            _cf = int(item.get("correct_flags") or 0)
            _tf = int(item.get("total_flags") or item.get("flag_count") or 1) or 1
            if _cf > 0 and _cf < _tf:
                item["status"] = "partial"
                item["error"] = f"已拿 {_cf}/{_tf}，可续跑"
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "system", "部分完成（可续跑）",
                        f"{code}：{_cf}/{_tf} 个 flag，任务保留进度不判失败", kind="system")
                await self._stop_task(task_id)
                await self.free(code)
                return
            item["status"] = "retry"
            await self._save()
            await self._stop_task(task_id)      # 停本地任务（checkpoint 保住，世界状态不清）
            # ❗**多轮之间绝不能关容器**（docs/121 事故）：
            # 关掉再 start 拿到的是**新容器、新 flag** —— 上一轮找到的 flag 全部作废，
            # 提交时报"错误"。实测因此一小时 0 分。只有彻底放弃（最后一轮）才 free。
            # **有产出的失败再给一轮**（docs/137 P0-1）：实测 18 道未完成题里 10 道手里
            # 握着 20 条 high/critical 发现，却因为 `attempt>=max_attempts` 直接被判 failed，
            # 这些发现连同意图一起作废。产出是真的，窗口不够才是问题。
            _rich = await self._has_payload(task_id)
            _rr = int(item.get("rich_retries") or 0)
            if _rich and _rr < RICH_RETRY_MAX and not self._stop:
                item.update({"rich_retries": _rr + 1, "status": "retry",
                             "error": f"有产出（high/critical 或候选）→ 第 {_rr + 1} 次续跑"})
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "arena", "有产出，再给一个窗口",
                        f"{code}：本轮没拿到 flag，但已有 high/critical 发现或候选 → "
                        "保留容器与上下文，再跑一个完整窗口（不重新开题）", kind="system")
                continue
            if attempt >= max_attempts:
                # rich-retry 用尽：**有产出就不判死**（docs/209 P0-2）。
                # 实测 21 条 failed 的 error 全是「有产出 → 第 2 次续跑」，补跑完仍没 flag 就判死，
                # 等于这个窗口再也不碰它 —— 而这些题手里有 finding、有链在跑。
                # 正确处置是"让位"：回队列，把槽位给别人，下次轮到再续。
                if _rich and int(item.get("yields") or 0) < YIELD_MAX:
                    item.update({"status": "queued", "watch_exit": "rich_retry_exhausted",
                                 "yields": int(item.get("yields") or 0) + 1,
                                 "attempt": max(1, int(item.get("attempt") or 1) - 1),
                                 "error": "补跑用尽但有产出 → 让位回队列（不判死）"})
                    await self._save()
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "补跑用尽，让位",
                            f"{code}：有 finding/候选但没 flag → 回队列，"
                            f"第 {item['yields']}/{YIELD_MAX} 次让位", kind="system")
                    # 真正回队列（旧实现只改 status 不 append → 题从队列消失）
                    if not any(str(x.get("unique_code")) == str(code)
                               for x in self._pending):
                        self._pending.append({"unique_code": code})
                        self._state["queue_len"] = len(self._pending)
                    await self._release(code, why="rich_retry_yield")
                    return
                await self.free(code)
                item["status"] = "failed"
                await self._save()
                # 失败也写复盘（docs/137 A2）：否则"卡在哪"永远不入库，下一轮从零开始
                with contextlib.suppress(Exception):
                    from qsight.rag import ingest_task_summary

                    _f = await self.store._fetchall(
                        "SELECT tool FROM tool_runs WHERE task_id=? GROUP BY tool"
                        " ORDER BY count(*) DESC LIMIT 6", (task_id,))
                    _n = await self.store._fetchone(
                        "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=?"
                        "        AND kind='fact') fa,"
                        "       (SELECT COUNT(*) FROM findings WHERE task_id=?) fi",
                        (task_id, task_id))
                    await ingest_task_summary(
                        self.store, task_id, status="failed",
                        facts=int((_n or {})["fa"] or 0), findings=int((_n or {})["fi"] or 0),
                        tools=[str(x["tool"]) for x in (_f or [])],
                        suggestions=["本轮未拿到 flag：先看已确认的原语有没有真正用来取数据"])
                return

    async def _has_payload(self, task_id: str) -> bool:
        """本题是否"值得再给一个窗口"：高危发现 / 待提交候选 / **已到手的凭据**。

        不用只有评测才有的信号（例如"flag 候选"）：实战里"有产出"同样是
        高危发现、可用凭据、敏感数据 —— 凭据能直接续上后面的链。
        """
        with contextlib.suppress(Exception):
            row = await self.store._fetchone(
                "SELECT (SELECT COUNT(*) FROM findings WHERE task_id=? AND"
                "        lower(severity) IN ('critical','high')) hc,"
                "       (SELECT COUNT(*) FROM flag_candidates WHERE task_id=?) fc,"
                "       (SELECT COUNT(*) FROM credentials WHERE task_id=?) cc",
                (task_id, task_id, task_id))
            if row:
                return (int(row["hc"] or 0) > 0 or int(row["fc"] or 0) > 0
                        or int(row["cc"] or 0) > 0)
        return False

    async def _addr_alive(self, addrs: Any, *, timeout_s: float = 3.0) -> bool:
        """容器地址是否还有服务在监听（docs/193 P0-6）。

        重启后判定一件事就够：**这个地址还敢不敢用**。敢用就接管（不重开题、不重占槽位），
        不敢用才判 stale 让它重新排队。旧实现根本不看地址，一律 stale。
        """
        alist = [str(a) for a in (addrs or []) if a]
        for a in alist[:2]:
            host, _, port = a.partition(":")
            if not host:
                continue
            try:
                _r, w = await asyncio.wait_for(
                    asyncio.open_connection(host, int(port or 80)), timeout=timeout_s)
                w.close()
                with contextlib.suppress(Exception):
                    await w.wait_closed()
                return True
            except Exception:                                  # noqa: BLE001
                continue
        return False

    async def _wait_ready(self, addrs: list[str], *, timeout_s: int = 90) -> bool:
        """等容器里的 HTTP 服务真的可用。

        TCP 监听不等于应用可用：23 题 nginx 已监听但 upstream 全站 502；
        这里必须同时要求 HTTP 非 5xx，否则 502 会被当成 ready 交给 Agent。
        """
        if not addrs:
            return False
        deadline = time.time() + max(0, timeout_s)
        while time.time() < deadline and not self._stop:
            for a in addrs:
                host, _, port = str(a).partition(":")
                try:
                    _r, w = await asyncio.wait_for(
                        asyncio.open_connection(host, int(port or 80)), timeout=3)
                    w.close()
                    with contextlib.suppress(Exception):
                        await w.wait_closed()
                    if await asyncio.to_thread(self._http_probe, str(a)):
                        return True
                except Exception:
                    continue
            await asyncio.sleep(3)
        return False

    @staticmethod
    def _http_probe(addr: str) -> bool:
        """HTTP 层 readiness：根路径 5xx 视为后端未 ready。"""
        url = f"http://{addr}/"
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "QSight-ArenaReadiness/1.0"})
            with urllib.request.urlopen(req, timeout=3) as r:
                return int(getattr(r, "status", 0) or 0) < 500
        except urllib.error.HTTPError as exc:
            return int(exc.code or 0) < 500
        except Exception:
            return False

    async def _stop_task(self, task_id: str, *, final_status: str = "stopped",
                         reason: str = "container_closed") -> None:
        """停掉本地的解题任务。

        final_status='done' 用于"目标达成"：任务是被我们赢下来的，不是被停掉的
        （否则解出的题会显示"已停止/stopped_by_user"，看起来像失败）。
        """
        if not task_id:
            return
        # 生死权随之释放（docs/156）：任务已停，之后谁来 watch 都该重新登记成 owner。
        self._watch_owner.pop(task_id, None)
        # 不再"静默失败"（docs/144）：实测 `manager.stop` 抛错被 suppress 吞掉，
        # 任务在容器关闭后继续跑 16 分钟。这里重试一次并把失败写进审计。
        stopped = False
        with contextlib.suppress(Exception):
            t = await self.store.get_task(task_id)
            if t.get("status") in TERMINAL:
                stopped = True
        if not stopped:
            for _try in range(2):
                try:
                    await self.manager.stop(task_id, reason=reason)
                    stopped = True
                    break
                except Exception as exc:                       # noqa: BLE001
                    await self.store.audit("bench.stop_failed",
                                           {"task_id": task_id, "try": _try,
                                            "error": str(exc)[:200]})
                    await asyncio.sleep(1)
        with contextlib.suppress(Exception):
            if final_status != "stopped":
                await self.store.set_task_status(task_id, final_status, reason=reason)
            await self.store.add_activity(
                task_id, 0, 0, "arena",
                "任务完成（目标达成）" if final_status == "done" else "任务已停止（容器关闭/换号）",
                reason if stopped else f"{reason}｜⚠ 停止未确认，已重试并记审计", kind="system")

    async def _resume_previous(self, code: str, addrs: list[str]) -> str:
        """把该题"被停/暂停但有进度"的任务续跑起来（保留意图图与事实）。"""
        # docs/339：已有 running 任务时绝不 resume 旧任务（否则同题两份并行）。
        try:
            _live = await self._find_running_task(code)
            if _live is not None:
                return ""
        except Exception:
            pass
        want = f"[TSecBench] {code}"
        try:
            rows = await self.store.list_tasks(limit=300)
        except Exception:
            return ""
        cands = [t for t in rows
                 if (t.get("title") or "").strip() == want
                 and t.get("status") in {"stopped", "paused"}]
        cands.sort(key=lambda t: str(t.get("updated_at") or ""), reverse=True)
        for t in cands:
            tid = str(t["id"])
            facts = await self.store.list_nodes(tid, kind="fact", limit=1)
            intents = await self.store.list_nodes(tid, kind="intent", limit=1)
            if not facts and not intents:
                continue                      # 没进度的任务不值得续
            old = [str(x) for x in (t.get("scope") or [])]
            with contextlib.suppress(Exception):
                await self.manager.rebind_target(
                    tid, scope=addrs or old, old_addrs=old, new_addrs=addrs,
                    source="resume")
            try:
                await self.manager.resume(tid)
            except Exception as exc:
                with contextlib.suppress(Exception):
                    await self.store.add_activity(tid, 0, 0, "arena", "续跑失败",
                                                  str(exc)[:200], kind="system")
                continue
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    tid, 0, 0, "arena", f"续跑 {code}",
                    f"沿用已有进度（事实 {len(facts)} 条），容器 {', '.join(addrs)}", kind="system")
            return tid
        return ""

    async def _existing_task(self, code: str, addrs: list[str] | None = None) -> str:
        """同一题已有在跑的任务就复用它，避免重启/重复入队时同题多开。"""
        want = f"[TSecBench] {code}"
        try:
            rows = await self.store.list_tasks(limit=200)
        except Exception:
            return ""
        live = {"running", "queued", "awaiting_approval"}
        for t in rows:
            if (t.get("title") or "").strip() == want and t.get("status") in live:
                tid = str(t["id"])
                # 复用现有任务时，容器地址可能已经变了（平台重新分配 IP）：
                # 不同步 scope 的话，后续所有请求都会被自己的范围策略拦掉
                old = [str(x) for x in (t.get("scope") or [])]
                if addrs and set(addrs) - set(old):
                    with contextlib.suppress(Exception):
                        await self.manager.rebind_target(
                            tid, scope=addrs, old_addrs=old, new_addrs=addrs,
                            source="existing_task")
                return tid
        return ""

    async def _spawn_task(self, code: str, ch: dict, addrs: list[str]) -> str:
        desc = (ch.get("description") or "").strip()
        n_flags = int(ch.get("flag_count") or 1)
        goal = (
            f"TSecBench 题目 {code}（{ch.get('difficulty')}，{ch.get('total_score')} 分，"
            f"共 {n_flags} 个 flag）。\n"
            f"题目描述：{desc}\n"
            f"目标地址：{', '.join(addrs) or '（容器暂未给出地址，先用 start 重试）'}\n\n"
            f"任务目标：取得**全部 {n_flags} 个 flag**（形如 flag{{...}}），每拿到一个就立刻"
            f" submit_flag(code='{code}', flag='flag{{...}}') 提交，并写入工作区 flags.txt；"
            f"只有 {n_flags} 个 flag 全部提交成功，才算完成目标（拿到 1 个不等于完成）。\n"
            "不要把'发现了漏洞'当成完成；也不要停在中途——目标是 flag 全部到手。\n\n"
            "【硬性完成标准】\n"
            f"- 全部 {n_flags} 个 flag 已通过 submit_flag 提交且被平台判对；\n"
            "- flags.txt 中存在完整 flag；\n"
            "- finding/impact-proven/报告只是中间产物，不是完成标准。\n"
            "【停止规则】\n"
            "- 发现候选 flag 立即 submit_flag；\n"
            "- 拿到 flag 后停止扩展，不在同类入口反复扫描；\n"
            "- 没有提交/判对前，不以“有 finding”或“已证明影响”收尾。"
        )
        scope = addrs or []
        task = await self.manager.create_task(
            title=f"[TSecBench] {code}", goal=goal, scope=scope,
            category="tsecbench", autostart=True, mode="flag",
            unique_title=False,   # 续跑/复用按 "[TSecBench] <code>" 精确匹配
            success_criteria=f"全部 {n_flags} 个 flag 已 submit 且平台判对；flags.txt 完整")
        # 绑定题号：worker 调 submit_flag 时据此知道投给哪道题
        await self.store.set_setting(_sk.task_key("bench_code", task["id"]), code)
        # 这里**不要再写死 deadline**（原来写的是 8*3600）。
        # 它会把 manager 按 `task_timeout_s` 算好的值覆盖掉，于是"不限时"配置形同虚设：
        # 上层 per_task_timeout_s=0 已经表示"没拿到就继续"，任务层再压一个 8 小时
        # 就是第二把锁。任务生命周期统一由 manager.settings.task_timeout_s 决定
        # （0 = None = 不限），arena 只负责容器与 flag 提交。
        await self.store.set_task_budget(
            task["id"], deadline_at=task.get("deadline_at"),
            token_budget=self.settings.task_token_budget,
            workspace=str(self.settings.workspace_dir / task["id"]))
        return task["id"]

    async def _watch(self, code: str, item: dict, task_id: str, *, timeout_s: int,
                     deadline_at: float = 0.0, stop_on_exit: bool = True) -> list[str]:
        """轮询任务，边跑边扫 flag 并提交。返回本轮成功提交的 flag。

        `deadline_at`（docs/145）：接管/续跑时传**原截止时刻**，剩余预算 = deadline_at - now。
        不传就是新窗口（now + timeout_s）。原来接管一律给一个全新的 timeout，等于变相续命，
        而且会把同一道题的预算切成两段。

        `stop_on_exit`（docs/156）：**只有占槽位的那个 watcher 才有权停任务**。
        纯接管者（`_adopt_all_running`）到点只脱钩、不杀任务 —— 它的 deadline 与
        `_solve` 的窗口无关，用它来停任务等于用别人的表定生死。
        """
        got: list[str] = []
        # 生死权登记：同一个任务只允许一个"会停它"的 watcher。
        # 后来的接管者一律降级为只提交（实测重复 watcher 是"活任务被提前停"的根因）。
        # 用 token 而不是题号判重 —— 重复 watcher 恰恰是**同一道题**挂了两个。
        _owners = self.__dict__.setdefault("_watch_owner", {})
        _token = object()
        if task_id:
            if stop_on_exit and task_id in _owners:
                stop_on_exit = False
            elif stop_on_exit:
                _owners[task_id] = _token
            elif task_id in _owners:
                stop_on_exit = False
        submitted = {f.lower() for f in item.get("submitted", [])}
        # timeout_s<=0 = 不设上限：没拿到 flag 就一直跑（只有容器失效/用户停/拿到 flag 才结束）
        unlimited = timeout_s <= 0
        # ⚠ 变量名不能叫 `_now`（docs/193 P0-6）：`_now` 是模块级的**时间戳函数**，
        # 这里一旦用同名局部变量遮住它，下面所有 `_"updated_at": _now()` 就变成
        # "调用 float" → `TypeError: 'float' object is not callable`。
        # 实测 bctf2026-05 已拿到 400 分，却因此把 item 打回 `queued` + 记 error，
        # 本地当没解出、容器也不释放。
        _t_start = time.time()
        if unlimited:
            deadline = float("inf")
        elif deadline_at and deadline_at > _t_start:
            deadline = float(deadline_at)          # 继承原截止时刻
        elif deadline_at:
            # 原截止时刻**已经过去** = 预算用尽（docs/170）。旧实现落进 else，等于
            # 每次重启/接管都发一段全新的 timeout —— 实测 c-07 以 -147min 的剩余
            # 预算又跑了 40 多个 tick，白占一个并发槽。这里只留一段收口宽限。
            deadline = _t_start + 60
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    task_id, 0, 0, "arena", "预算已用尽",
                    "截止时刻早于当前时间：只给 60s 收口宽限，不再续命整段。", kind="system")
        else:
            deadline = _t_start + timeout_s
        # 续期计数按**整题**累计（total_extend），每个 watch 只负责自己那一段
        item.setdefault("total_extend", int(item.get("extend") or 0))
        hard_deadline = float("inf") if unlimited else deadline + 1800
        # docs/350：两阶段观察段的预算上限。只有 `_solve`/adopt 给 item 打过
        # stage 账本的 watcher 才启用（直接调用 `_watch` 的历史单测保持旧语义）。
        _two_stage = self._two_stage_enabled() and bool(
            item.get("stage") or item.get("first_started_at"))
        _hard_stop_s = self._hard_stop_s()
        _watch_started = float(item.get("_watch_started_at") or _t_start)
        _stage_cap = 0.0
        if _two_stage:
            _stage_name = str(item.get("stage") or "triage")
            if _stage_name == "deep":
                _budget0 = float(item.get("deep_budget_s") or self._deep_slice_s())
                _used0 = float(item.get("deep_used_s") or 0)
            elif _stage_name == "second_pass":
                _budget0 = float(item.get("second_pass_budget_s")
                                 or self._second_pass_slice_s())
                _used0 = float(item.get("second_pass_used_s") or 0)
            else:
                _budget0 = float(item.get("triage_budget_s")
                                 or self._effective_triage_budget_s())
                _used0 = float(item.get("triage_used_s") or 0)
            _active0 = float(item.get("active_s") or 0)
            _rem_stage = max(0.0, _budget0 - _used0)
            _rem_hard = max(0.0, float(_hard_stop_s) - _active0)
            # 本段截止 = 活跃段起点 + min(Stage 剩余, 60 分钟硬上限剩余)。
            # 续期/临界延长都不能越过这个 cap，队列保护才不会被"有进展"绕开。
            _stage_cap = _watch_started + min(_rem_stage, _rem_hard)
            if deadline > _stage_cap:
                deadline = _stage_cap
            with contextlib.suppress(Exception):
                item["deadline_at"] = deadline
        workdir = self.settings.workspace_dir / task_id
        tick = 0
        # 冷则早退的计时原点（docs/133 D 的代码引用过但当时没定义 → 6h 轮次每次
        # `_solve` 都在这里 NameError 秒崩，watcher 全程没跑：不提交、不限时、不释放
        # 槽位。所以这行不是美化，是让 watcher 活着）
        _watch_t0 = time.time()
        last_progress = time.time()
        last_counts = await self._progress_counts(task_id)
        # 收敛预算（docs/206 P0-1）：**按有效产出**判断是否还在推进。
        # 实测未解出的题平均 104 分钟、82 条事实、1.3 个漏洞 —— 事实很多但换不成结果，
        # 继续给它时间只会挤掉队列里其它题（本轮 17 题 not_run = 10810 分）。
        last_eff = await self._effective_progress(task_id)
        last_eff_at = time.time()
        NO_GAIN_YIELD_S = int(getattr(self.settings, "yield_after_no_gain_s", 1200) or 1200)
        YIELD_MAX = 2
        # 更严格的"离 flag 更近"计时器 + 单题硬上限（docs/209 P0-1）：
        # 实测 01 号 139 分钟、0 漏洞 —— 因为 findings/凭据滴灌，旧计时器一直被重置。
        last_path = await self._flag_path_progress(task_id)
        last_path_at = time.time()
        NO_PATH_YIELD_S = int(getattr(self.settings, "yield_after_no_path_s", 1500) or 1500)
        if str(item.get("difficulty") or "").lower() == "hard":
            NO_PATH_YIELD_S = max(
                NO_PATH_YIELD_S,
                int(getattr(self.settings, "yield_after_no_path_hard_s", 1800) or 1800))
        HARD_CAP_S = int(getattr(self.settings, "task_hard_cap_s", 3600) or 3600)
        task_t0 = time.time()
        while time.time() < deadline and not self._stop:
            await asyncio.sleep(6)
            tick += 1
            # 进展驱动续期：有新事实/资产/漏洞就延长，卡死才提前收
            if tick % 5 == 0:
                # docs/350 Stage1 轮次预算（3–5 轮）：按任务的 planner rounds 增量计。
                # 到点 → 停任务、释放容器、回队列（`yield_time` 同一收口路径）；
                # 下次派发时 `_stage_gate` 会决定转 Stage2（有信号）或停在轮巡（无信号）。
                if _two_stage and str(item.get("stage") or "triage") in {
                        "triage", "second_pass"}:
                    _rounds_now = await self._task_rounds(task_id)
                    _round_stage = str(item.get("stage") or "triage")
                    if _round_stage == "second_pass":
                        _rounds_elapsed = max(
                            0, int(_rounds_now or 0)
                            - int(item.get("second_pass_rounds_baseline") or 0))
                        item["second_pass_rounds_seen"] = _rounds_elapsed
                        _rounds_hit = self._second_pass_rounds_exhausted(
                            item, _rounds_now)
                        _limit = int(item.get("second_pass_rounds")
                                     or self._second_pass_rounds())
                        _exhausted_key = "second_pass_rounds_exhausted"
                        _title = "第二遍轮次到点，让位"
                        _desc = (f"{code}：第二遍短预算用满 {_limit} 轮 → "
                                 "停任务并回队列（不判失败）")
                    else:
                        _rounds_elapsed = max(
                            0, int(_rounds_now or 0)
                            - int(item.get("triage_rounds_baseline") or 0))
                        item["triage_rounds_seen"] = _rounds_elapsed
                        _rounds_hit = self._triage_rounds_exhausted(
                            item, _rounds_now)
                        # 轮次上限只能是防循环保护，不能早于时间预算掐断：
                        # used < 80% budget 时仍继续，由时间/进展决定收口。
                        _used_now = float(item.get("triage_used_s") or 0)
                        _opened_at = float(item.get("_watch_started_at") or 0)
                        if _opened_at:
                            _used_now += max(0.0, time.time() - _opened_at)
                        _budget_now = float(
                            item.get("triage_budget_s")
                            or self._effective_triage_budget_s())
                        if _rounds_hit and _budget_now > 0 and _used_now < 0.8 * _budget_now:
                            _rounds_hit = False
                        _limit = int(item.get("triage_rounds")
                                     or self._triage_rounds())
                        _exhausted_key = "triage_rounds_exhausted"
                        _title = "Stage1 轮次到点，让位"
                        _desc = (f"{code}：快速轮巡用满 {_limit} 轮 → "
                                 "停任务并回队列（不判失败）")
                    if _rounds_hit:
                        item.update({
                            "status": "queued", "watch_exit": "yield_time",
                            _exhausted_key: True,
                            "attempt": max(1, int(item.get("attempt") or 1) - 1),
                            "error": _desc,
                        })
                        await self._save()
                        with contextlib.suppress(Exception):
                            await self.store.add_activity(
                                task_id, 0, 0, "arena", _title,
                                _desc,
                                kind="system")
                        if not any(str(x.get("unique_code")) == str(code)
                                   for x in self._pending):
                            self._pending.append({"unique_code": code})
                            self._state["queue_len"] = len(self._pending)
                        await self._save()
                        if (task_id
                                and self.__dict__.get("_watch_owner", {}).get(task_id)
                                is _token):
                            self._watch_owner.pop(task_id, None)
                        with contextlib.suppress(Exception):
                            await self.manager.stop(task_id, reason="yield_time")
                        with contextlib.suppress(Exception):
                            await self._release(code, why="yield_time")
                        return got
                counts = await self._progress_counts(task_id)
                eff = await self._effective_progress(task_id)
                _gained_eff = eff > last_eff
                if _gained_eff:
                    last_eff = eff
                    last_eff_at = time.time()
                path = await self._flag_path_progress(task_id)
                if path > last_path:
                    last_path = path
                    last_path_at = time.time()
                # docs/354：记录累计进展采样（有效产出/路径进展）供 triage 收敛判断
                # 与 second pass 的"部分进展质量"排序使用（不做题目/家族特判）。
                _sample = float(max(int(eff), int(path)))
                item["progress_score"] = max(
                    float(item.get("progress_score") or 0), _sample)
                _hist = item.get("progress_history")
                if not isinstance(_hist, list):
                    _hist = []
                    item["progress_history"] = _hist
                _hist.append(_sample)
                if len(_hist) > 16:
                    del _hist[:-16]
                _ran = time.time() - task_t0
                _no_path = (time.time() - last_path_at) > NO_PATH_YIELD_S
                _over_cap = _ran > HARD_CAP_S
                # 只按时间限制（用户要求：不要 token 预算限制；docs/246 P0-4 已回退）。
                # 顺手把真实 token 用量写回 tasks.token_used：旧代码只在 plan 轮写
                # （rounds 不动就一直显示 8552，实际已用 1.5M，排查会被误导）。
                with contextlib.suppress(Exception):
                    _tr = await self.store._fetchone(
                        "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)+"
                        "COALESCE(completion_tokens,0)),0) t FROM llm_records WHERE task_id=?",
                        (task_id,))
                    await self.store._exec("UPDATE tasks SET token_used=? WHERE id=?",
                                           (int((_tr["t"] if _tr else 0) or 0), task_id))
                if (not unlimited and (_no_path or _over_cap)) \
                        and int(item.get("yields") or 0) < YIELD_MAX:
                    item["yields"] = int(item.get("yields") or 0) + 1
                    _why = ("单题硬上限 %.0f 分钟" % (HARD_CAP_S / 60) if _over_cap
                            else "连续 %d 秒没有离 flag 更近" % NO_PATH_YIELD_S)
                    item.update({"status": "queued", "watch_exit": "yield_no_gain",
                                 "attempt": max(1, int(item.get("attempt") or 1) - 1),
                                 "error": f"{_why}，已让位"})
                    await self._save()
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "无有效产出，让位",
                            f"{_why}（已跑 {_ran / 60:.0f} 分钟，事实 {counts} 条，"
                            f"漏洞 {eff} 个）→ 停任务并释放容器（第 {item['yields']}/{YIELD_MAX} 次）",
                            kind="system")
                    with contextlib.suppress(Exception):
                        await self._stop_task(task_id, final_status="stopped",
                                              reason="yield_no_gain")
                    with contextlib.suppress(Exception):
                        await self._release(code, why="yield_no_gain")
                    # 让位必须真的放回队列（此前只改 item 状态，_solve 接着走 failed 分支）
                    if not any(str(x.get("unique_code")) == str(code) for x in self._pending):
                        self._pending.append({"unique_code": code})
                        self._state["queue_len"] = len(self._pending)
                    await self._save()
                    return got
                if counts > last_counts:
                    last_counts = counts
                    last_progress = time.time()
                    # 续期只看**有效产出**（docs/206 P0-1）：漏洞/flag/凭据增加了才续，
                    # 光涨事实不续 —— 实测 82 条事实的题照样解不出来，
                    # 继续续期等于用"注水的产出"换走队列里其它题的时间。
                    if _gained_eff and not unlimited and int(item.get("total_extend") or 0) < EXTEND_MAX:
                        _new_dl = deadline + EXTEND_STEP_S
                        if _two_stage:
                            # docs/350：续期不得越过 Stage 预算 / 60 分钟硬上限
                            _new_dl = min(_new_dl, _stage_cap)
                        if _new_dl > deadline:
                            item["total_extend"] = int(item.get("total_extend") or 0) + 1
                            deadline = _new_dl
                            hard_deadline += EXTEND_STEP_S
                            item["deadline_at"] = deadline        # 持久化：接管时继承（docs/145）
                            await self.store.add_activity(
                                task_id, 0, 0, "arena", "有进展，续期 10 分钟",
                                f"第 {item['total_extend']} 次续期（本题累计上限 {EXTEND_MAX} 次，"
                                f"当前截止 {_fmt_hms(deadline)}）", kind="system")
                    # 续期是**有上限的**（最多 2 次 = +20 分钟）：旧实现"有进展就无限续"
                    # 会把 25 分钟变成 90 分钟，再乘容器重启次数 = 单题跑 5 小时，
                    # 后面的题一道都轮不上（实测 41/50 题从未启动）。
                    item["progress_ticks"] = int(item.get("progress_ticks") or 0) + 1
                    await self._save()
                # 冷则早退（docs/133 D）：动量低 + 已跑够久 + 无新事实 → 让出槽位并把题回队。
                # 与"停滞早停"的区别：**题不丢**，回 `_pending` 下一轮还有机会（覆盖率来源）。
                cold_min = int(getattr(self.settings, "cold_exit_min", 25) or 0)
                # 单题预算早停（docs/166）：LLM 已经烧到 400 回合、还在 10 分钟无产出 →
                # 这题本窗口基本没戏，把槽位让给队列里没碰过的题（题不丢，回队可再来）。
                with contextlib.suppress(Exception):
                    _n_llm = 0
                    _row = await self.store._fetchone(
                        "SELECT COUNT(*) c FROM llm_records WHERE task_id=?", (task_id,))
                    _n_llm = int((_row or {"c": 0})["c"] or 0)
                    # 产出率早停（docs/167）：每 10 回合换回的事实+资产 <1.5 且已跑 200 回合 →
                    # 单位产出已经塌了（实测这类题全部 0 分），回队把槽位让给没碰过的题。
                    _yield = 0.0
                    _agg = await self.store._fetchone(
                        "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=?"
                        "         AND kind='fact') f,"
                        "       (SELECT COUNT(*) FROM task_assets WHERE task_id=?) a,"
                        "       (SELECT COUNT(*) FROM findings WHERE task_id=?) fi",
                        (task_id, task_id, task_id))
                    if _agg:
                        # 发现权重 ×3（docs/168）：只有事实没有发现 = 在原地记录，不叫进展
                        _yield = (int(_agg["f"] or 0) + int(_agg["a"] or 0)
                                  + 3 * int(_agg["fi"] or 0)) * 10 / max(1, _n_llm)
                    _no_find = int((_agg or {"fi": 0})["fi"] or 0) == 0
                    _exit_low_yield = (_n_llm >= 200 and _yield < 1.0
                                       and time.time() - last_progress > 420)
                    _exit_no_find = (_n_llm >= 300 and _no_find
                                     and time.time() - last_progress > 600)
                    if (_exit_low_yield or _exit_no_find) and not unlimited:
                        item.update({"status": "cold_exit", "watch_exit": "yield_exit"})
                        await self._save()
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "产出率早停（回队）",
                            f"{_n_llm} 回合只换回每 10 回合 {_yield:.1f} 条产出 → 让出槽位，"
                            "题目回到队列（不判失败）", kind="system")
                        with contextlib.suppress(Exception):
                            await self.manager.stop(task_id, reason="yield_exit")
                        with contextlib.suppress(Exception):
                            await self._release(code, why="yield_exit")
                        self._pending.append({"unique_code": code})
                        self._state["queue_len"] = len(self._pending)
                        await self._save()
                        return got
                    if _n_llm >= 400 and time.time() - last_progress > 600 and not unlimited:
                        item.update({"status": "cold_exit", "watch_exit": "budget_exit"})
                        await self._save()
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "单题预算早停（回队）",
                            f"已用 {_n_llm} 个模型回合、10 分钟无新事实 → 让出槽位，"
                            "题目回到队列（不判失败）", kind="system")
                        with contextlib.suppress(Exception):
                            await self.manager.stop(task_id, reason="budget_exit")
                        with contextlib.suppress(Exception):
                            await self._release(code, why="budget_exit")
                        self._pending.append({"unique_code": code})
                        self._state["queue_len"] = len(self._pending)
                        await self._save()
                        return got
                if cold_min > 0 and not unlimited:
                    ran_min = (time.time() - _watch_t0) / 60
                    low_mom = True
                    with contextlib.suppress(Exception):
                        from qsight.core import momentum as _mo

                        _sc = (await _mo.score(self.store, task_id))[0]
                        low_mom = _sc < 30
                    if ran_min >= cold_min and low_mom and time.time() - last_progress > 600:
                        item.update({"status": "cold_exit", "watch_exit": "cold_exit"})
                        await self._save()
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "冷则早退（回队待重试）",
                            f"已跑 {int(ran_min)} 分钟、动量低、10 分钟无新事实 → 停本题让出槽位，"
                            "题目回到队列（不丢弃）", kind="system")
                        with contextlib.suppress(Exception):
                            await self.manager.stop(task_id, reason="cold_exit")
                        with contextlib.suppress(Exception):
                            await self._release(code, why="cold_exit")
                        _tries = int(item.get("cold_retries") or 0) + 1
                        item["cold_retries"] = _tries
                        if _tries < 2:
                            self._pending.append({"unique_code": code})
                            self._state["queue_len"] = len(self._pending)
                            await self._save()
                        return got
                elif time.time() - last_progress > 900:
                    # 卡住也不掐断：记一条，规划者自己会看到"假设需要证伪/换方向"。
                    # ❗不要在这里"让出槽位"（docs/126 回退）：停掉之后本题这一轮就没了，
                    # 等于用"少做一道题"换"队列看起来在转" —— 我们要的是每道题都跑完。
                    item["no_progress_s"] = int(time.time() - last_progress)
                    await self._save()
                    await self.store.add_activity(
                        task_id, 0, 0, "arena", "长时无进展（继续跑，换方向）",
                        f"连续 {int(time.time() - last_progress)} 秒没有新事实/资产/漏洞；"
                        "不终止任务，交由规划者换方向", kind="system")
                    last_progress = time.time()
                # 超时不砍，改"给提示"（docs/153 P1'）：45 分钟后把收口语塞进任务会话，
                # 由 planner 下一轮消费 —— 不打断长链，但明确告诉它该收口了。
                _hint_min = int(getattr(self.settings, "task_hint_min", 45) or 45)
                if (not item.get("hint_sent") and _hint_min > 0
                        and (_watch_t0 and (time.time() - _watch_t0) / 60 >= _hint_min)):
                    item["hint_sent"] = True
                    with contextlib.suppress(Exception):
                        from qsight.core.runtime_hints import add_hint

                        add_hint(task_id,
                                 f"本题已跑 {int((time.time() - _watch_t0) / 60)} 分钟（超过 "
                                 f"{_hint_min} 分钟阈值）。**先收口**：把已确认的东西写成结论、"
                                 "用它读一次数据、把目标物交付；这轮不要再开全新的方向。"
                                 "若确实还差关键一步，就把它写成一条明确意图交回规划者。")
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "超 45 分钟：注入收口提示",
                            "已把「先收口」提示写入任务会话（下一轮规划可见）", kind="system")
                        await self._save()
            # 目标不可用就早停（docs/137 P0-5）：实测 23 号 40 分钟里 169 个 502 +
            # 156 次传输失败，槽位被一个挂掉的服务吃满。判据只看**客观失败密度**。
            with contextlib.suppress(Exception):
                # 前 3 分钟不判"目标不可用"：容器刚起时后端常短暂 502（实测 25 号 1 分钟被误杀）
                if tick % 5 == 0 and time.time() - _watch_t0 >= 180:
                    _win = int(getattr(self.settings, "unhealthy_window", 30) or 30)
                    _min_bad = int(getattr(self.settings, "unhealthy_min_bad", 15) or 15)
                    _st = await self.store._fetchall(
                        "SELECT status FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT ?",
                        (task_id, _win))
                    if len(_st) >= max(10, _win - 10):
                        _bad = sum(1 for x in _st if int(x["status"] or 0) >= 500
                                   or int(x["status"] or 0) == 0)
                        if _bad >= _min_bad:
                            item.update({"status": "target_unhealthy",
                                         "watch_exit": "target_unhealthy"})
                            _retries0 = int(item.get("unhealthy_retries") or 0)
                            _infra = _es.infra_decision(
                                healthy=False, retries=_retries0,
                                max_retries=self._max_infra_retries())
                            await self._save()
                            await self.store.add_activity(
                                task_id, 0, 0, "arena", "目标不可用，提前止损",
                                f"最近 {len(_st)} 次请求里 {_bad} 次 5xx/无响应 → 停本题，"
                                "把槽位让给别的题（回队，容器关闭）", kind="system")
                            if _infra.action == _es.ACTION_INFRA_RETRY:
                                item["unhealthy_retries"] = _retries0 + 1
                                self._pending.append({"unique_code": code})
                                self._state["queue_len"] = len(self._pending)
                            else:
                                # infra 重试耗尽 → infra_failed（终态），防止 target_unhealthy 循环。
                                item.update({
                                    "status": "infra_failed", "stage": "infra_failed",
                                    "infra_failed": True,
                                    "error": (f"目标持续不可用（已重试 {_retries0} 次）→ "
                                              "infra_failed（不计能力失败，不再回队）"),
                                })
                            await self._save()
                            with contextlib.suppress(Exception):
                                await self._release(code, why="target_unhealthy")
                            break
            # 平台进度同步：worker 可能用 submit_flag 工具自己交（不经过这里的
            # _watch），实测 c-08 平台已 1/1 completed，本地 item 还是 None/None，
            # 任务因此继续空跑。每 60 秒对一次平台真值，通关即停。
            if tick % 3 == 0:      # 18 秒对一次平台真值：通关就立刻停
                with contextlib.suppress(Exception):
                    chs = await self.client.challenges()
                    cur = next((c for c in chs if str(c.get("unique_code")) == code), None)
                    if cur:
                        cf = int(cur.get("correct_flag_count") or 0)
                        tf = int(cur.get("flag_count") or 1) or 1
                        item["correct_flags"] = cf
                        item["total_flags"] = tf
                        # 写进 setting：任务侧（task graph）要用它做完成判定闸门
                        with contextlib.suppress(Exception):
                            await self.store.set_setting(
                                _sk.task_key("bench_flags", task_id), f"{cf}/{tf}")
                        if bool(cur.get("is_completed")) or cf >= tf:
                            item.update({"status": "solved", "solved_at": _now(),
                                         "synced": "platform_completed"})
                            await self._save()
                            await self.store.add_activity(
                                task_id, 0, 0, "system", "平台已通关（同步）",
                                f"{code}：{cf}/{tf}，停止本地任务", kind="system")
                            await self._release(code, why="platform_completed")
                            return got or ["platform_completed"]
                        await self._save()
            if tick % 5 == 0 and await self._container_lost(code, item):
                # 容器被平台回收 → **回队列续跑**，而不是当场结束（docs/212 P0-2）。
                # 实测 32 号在 29 分钟、84 条事实、1 个漏洞时被平台收容器，
                # 旧逻辑直接 container_closed 收场，这一轮就白丢了。
                _losses2 = int(item.get("container_losses") or 0) + 1
                item["container_losses"] = _losses2
                _unstable2 = _losses2 >= 2
                item.update({"watch_exit": "container_lost", "_container_lost": True,
                             "status": "failed" if _unstable2 else "queued",
                             "attempt": max(1, int(item.get("attempt") or 1) - 1),
                             "error": (f"环境不稳（容器连续丢失 {_losses2} 次），本窗口不再重试"
                                       if _unstable2 else "容器被回收，已回队列等新容器续跑")})
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "arena", "容器已失效（平台已关闭/回收）",
                        f"{code}：{'标环境不稳，停止重试' if _unstable2 else '回队列，等新容器续跑'}",
                        kind="system")
                with contextlib.suppress(Exception):
                    await self._release(code, why="container_lost")
                return got
            found: list[str] = []
            with contextlib.suppress(Exception):      # 扫盘失败不该掐死 watcher
                found = await flags_from_task(self.store, task_id, workdir=workdir)
            # signalman：把 worker 登记的候选 flag 也纳入统一提交（worker 不再直提，
            # 避免同一错值反复打平台）。候选与自动扫描走同一套闸门。
            with contextlib.suppress(Exception):
                for cand in await self.store.pending_flag_candidates(task_id, limit=10):
                    fv = str(cand.get("flag") or "")
                    if fv and fv.lower() not in {x.lower() for x in found}:
                        found.append(fv)
                    await self.store.mark_flag_candidate(
                        int(cand["id"]), "picked", "交给 signalman 提交")
            for flag in dedupe(found, submitted):
                # 本地真值闸门：哈希/placeholder/decoy/代码片段/无出处不得打平台。
                # 之前 38 的 3 个 32 位哈希与 17/34 的诱导值就是绕过这里被提交的。
                with contextlib.suppress(Exception):
                    from qsight.core.flags import validate_candidate

                    _ok_flag, _why_flag = await validate_candidate(self.store, task_id, flag)
                    if not _ok_flag:
                        submitted.add(flag.lower())
                        await self.store._exec(
                            "UPDATE flag_candidates SET status='rejected', note=?"
                            " WHERE task_id=? AND lower(flag)=lower(?)",
                            (f"local_validate: {_why_flag}", task_id, flag))
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "跳过非法 flag 候选",
                            f"{flag[:60]}：{_why_flag}（未提交平台）", kind="system")
                        continue
                # decoy/示例值不交（docs/147 P0-3）：实测 17 号把 placeholder 模板值
                # 当成 flag 送去提交，白占一次额度还会误导后续判断。
                with contextlib.suppress(Exception):
                    from qsight.bench.flags import is_decoy

                    if is_decoy(flag):
                        submitted.add(flag.lower())
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "跳过诱导值",
                            f"{flag[:60]} 形态像 placeholder/decoy → 不提交，先换入口复现",
                            kind="system")
                        continue
                res = await self.submit_flag(code, flag)
                submitted.add(flag.lower())
                # 候选状态回写（docs/209 P2）：平台判完就把 picked 改成 correct/rejected，
                # 否则复盘会把"已记分"误读成"没提交"（实测 24 条停在 picked）。
                with contextlib.suppress(Exception):
                    _st = "correct" if res.get("correct") else "rejected"
                    await self.store._exec(
                        "UPDATE flag_candidates SET status=?, note=? WHERE task_id=?"
                        " AND lower(flag)=lower(?)",
                        (_st, f"signalman: {'accepted' if res.get('correct') else 'rejected'}",
                         task_id, flag))
                if res.get("correct"):
                    got.append(flag)
                    await self.store.add_activity(
                        task_id, 0, 0, "arena", "flag 提交成功",
                        f"{flag}（累计 {res.get('cumulative_score')} 分）", kind="system")
                    item["status"] = "submitted"
                    item["score"] = int(res.get("cumulative_score") or 0)
                    item["correct_flags"] = int(res.get("correct_flag_count") or 0)
                    item["total_flags"] = int(res.get("total_flag_count") or 0)
                    await self._save()
                    # 多 flag 题的关键信息：把"还差几个"写进事实，让 planner 分解剩余目标
                    with contextlib.suppress(Exception):
                        _c = int(item["correct_flags"] or 0)
                        _t = int(item["total_flags"] or 0) or 1
                        if _t > 1:
                            await self.store.record_fact(
                                task_id, 0,
                                f"平台进度 {_c}/{_t}：已提交 {_c} 个 flag，还差 {max(0, _t - _c)} 个",
                                f"刚命中 {flag}；剩余 {max(0, _t - _c)} 个需要另找入口/另打一条链，"
                                "不要在同一处重复提交", synthetic=True)
                            await self.store.add_activity(
                                task_id, 0, 0, "system", "多 flag 进度",
                                f"{_c}/{_t}（还差 {max(0, _t - _c)} 个）", kind="system")
                    if item["correct_flags"] >= item["total_flags"]:
                        return got
                else:
                    await self.store.audit("bench.tsec.submit_reject",
                                           {"code": code, "flag": flag[:200],
                                            "code_err": res.get("code", ""),
                                            "error": res.get("error", "")})
                    if res.get("already"):
                        # 平台说"这个已正确提交过" —— 对 agent 而言这是**确定的进展信息**，
                        # 不是失败。写成事实，规划者下一轮才会换个入口，而不是原地重打。
                        with contextlib.suppress(Exception):
                            cid = await self.store.add_flag_candidate(
                                task_id, flag, source="signalman")
                            if cid:
                                await self.store.mark_flag_candidate(
                                    int(cid), "correct", "duplicate=平台已记分")
                        c = t = 0
                        with contextlib.suppress(Exception):
                            lst = await self.client.challenges()
                            rows = (lst or {}).get("data") or lst or []
                            if isinstance(rows, dict):
                                rows = rows.get("challenges") or rows.get("items") or []
                            for it in rows:
                                if str(it.get("unique_code") or "") == code:
                                    c = int(it.get("correct_flag_count") or 0)
                                    t = int(it.get("total_flag_count") or 0)
                                    break
                        tt = t or 1
                        # docs/175：duplicate = **平台已判对**，等于这一分已经拿到。
                        # 旧实现只写事实不动 item、也不写进度 → 若这时 challenges 列表
                        # 取不到（409/VPN 抖动），进度会被写成 0/1，把先前的 1/1 冲掉，
                        # `plan()` 的收尾判据从此永不成立（e1-06 白跑 3 分钟）。
                        from qsight.core import objective as _obj

                        _c2, _t2 = _obj.parse_progress(
                            _obj.merge_progress(
                                f"{int(item.get('correct_flags') or 0)}/"
                                f"{int(item.get('total_flags') or tt)}",
                                c or (int(item.get("correct_flags") or 0) + 1), tt))
                        item["correct_flags"] = _c2
                        item["total_flags"] = _t2
                        with contextlib.suppress(Exception):
                            await self.store.set_setting(
                                _sk.task_key("bench_flags", task_id), f"{_c2}/{_t2}")
                        if _c2 >= _t2:
                            await self._stop_task(
                                task_id, final_status="done",
                                reason="objective_satisfied")
                            item.update({"status": "solved", "solved_at": _now(),
                                         "synced": "platform_already_scored"})
                            await self._save()
                            return got
                        with contextlib.suppress(Exception):
                            await self.store.record_fact(
                                task_id, 0,
                                f"flag 已拿到（平台确认已记分）：{flag[:80]}"
                                + (f"；平台进度 {c}/{tt}" if t else ""),
                                "平台返回 duplicate = 该值此前已被判对。不要重复提交同一个值；"
                                f"本题共 {tt} 个 flag，继续找剩下的入口/链路。"
                                "另外：拿到它的那条链**必须**写成 report_finding（URL + payload "
                                "+ 响应片段）——只交答案不报漏洞，报告与复测拿不到任何东西。",
                                synthetic=True)
                        with contextlib.suppress(Exception):
                            await self.store.add_activity(
                                task_id, 0, 0, "system", "flag 已被平台记分",
                                f"{flag[:80]}（duplicate）；进度 {_c2}/{_t2}", kind="system")
            try:
                task = await self.store.get_task(task_id)
            except Exception:
                break
            if task.get("status") in TERMINAL:
                # 上游模型错误不是本题能力失败：回队列（带上限），保留 checkpoint。
                # 之前 runner 已标 stopped/upstream_error，但这里仍按普通终态判 failed，
                # 一次上游 500 抖动就把新题永久丢掉。
                _treason = str(task.get("terminal_reason") or "")
                # docs/343 P0-2 / docs/345 §5：needs_replan / recovery / planner_no_action
                # 是中间态，不是本题自然结束。即使 DB 遗留成 stopped，也回队列恢复，
                # 不能把"本轮 0 条可派发意图"收成 unfinished/failed。
                if (_tsem.is_recoverable_reason(_treason)
                        and int(item.get("replan_retries") or 0) < 3
                        and not self._stop):
                    _rr = int(item.get("replan_retries") or 0) + 1
                    item.update({
                        "status": "queued", "watch_exit": "needs_replan",
                        "replan_retries": _rr,
                        "error": f"任务进入 needs_replan/recovery（非终态），"
                                 f"回队恢复（第 {_rr}/3 次）：{_treason[:120]}",
                    })
                    if not any(str(x.get("unique_code")) == str(code) for x in self._pending):
                        self._pending.append({"unique_code": code})
                        self._state["queue_len"] = len(self._pending)
                    await self._save()
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "needs_replan，回队恢复",
                            f"{code}：terminal_reason={_treason[:120]} 是恢复/重规划中间态，"
                            "不是终态 → 回队列等待续跑，不计为 unfinished/failed。",
                            kind="system")
                    with contextlib.suppress(Exception):
                        await self._release(code, why="needs_replan")
                    return got
                if (_treason.startswith("upstream_error")
                        and int(item.get("upstream_retries") or 0) < 3
                        and not self._stop):
                    _ur = int(item.get("upstream_retries") or 0) + 1
                    item.update({"status": "queued", "watch_exit": "upstream_error",
                                 "upstream_retries": _ur,
                                 "error": f"上游模型错误，回队重试（第 {_ur}/3 次）：{_treason[:120]}"})
                    if not any(str(x.get("unique_code")) == str(code) for x in self._pending):
                        self._pending.append({"unique_code": code})
                        self._state["queue_len"] = len(self._pending)
                    await self._save()
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            task_id, 0, 0, "arena", "上游模型错误，回队重试",
                            f"{code}：{_treason[:160]}；保留 checkpoint，等待退避后重新派发（第 {_ur}/3 次）",
                            kind="system")
                    with contextlib.suppress(Exception):
                        await self._release(code, why="upstream_error")
                    return got
                item["watch_exit"] = f"task_{task.get('status')}"
                # 收尾前再扫一次（收尾时模型可能刚把 flag 写进文件）
                found = await flags_from_task(self.store, task_id, workdir=workdir)
                for flag in dedupe(found, submitted):
                    res = await self.submit_flag(code, flag)
                    submitted.add(flag.lower())
                    if res.get("correct"):
                        got.append(flag)
                item["task_status"] = task.get("status")
                item["terminal_reason"] = task.get("terminal_reason")
                # **槽位释放**：任务已经终态，item 必须同步成终态。
                # 之前只写 watch_exit 不改 status → 平台/守卫一直看到"running"，
                # 于是 3 个槽位被"任务已死"的题占住，新题根本排不上
                # （实测 2h49m 只跑了 8 道题，就是这个原因）。
                correct = int(item.get("correct_flags") or 0)
                total = int(item.get("total_flags") or 1)
                item["status"] = ("solved" if correct and correct >= total
                                  else "failed" if task.get("status") == "failed"
                                  else "unfinished")
                if (_two_stage and not correct
                        and str(item.get("stage") or "") == "second_pass"):
                    # 第二遍里任务自身先终态且无信号 → 按 gap 收口（不是 capability
                    # failed，也不再被第二遍重选/回队）。
                    item.update({
                        "status": "unfinished", "stage": "gap",
                        "watch_exit": "second_pass_exhausted",
                        "second_pass_exhausted": True,
                        "second_pass_queued": False,
                        "gap_reason": "second_pass_exhausted",
                    })
                    with contextlib.suppress(Exception):
                        await self._release(code, why="second_pass_exhausted")
                await self._save()
                break
            # 时间片到点前：有高价值发现（high/critical 或 verified medium）就续期一次（docs/250 P0-2）
            if (time.time() >= deadline and not item.get("critical_extend")
                    and not self._stop):
                with contextlib.suppress(Exception):
                    _rows_hot = await self.store.list_findings(task_id, limit=20)
                    _hot = [f for f in (_rows_hot or []) if (
                        str(f.get("severity") or "").lower() in ("critical", "high")
                        or (str(f.get("verify_state") or "") == "verified"
                            and str(f.get("severity") or "").lower() == "medium"))]
                    if _hot:
                        item["critical_extend"] = True
                        _new_dl = deadline + EXTEND_STEP_S
                        if _two_stage:
                            # docs/350：续期不得越过 Stage 预算 / 60 分钟硬上限
                            _new_dl = min(_new_dl, _stage_cap)
                        if _new_dl > deadline:
                            deadline = _new_dl
                            hard_deadline += EXTEND_STEP_S
                            item["deadline_at"] = deadline
                            await self._save()
                            await self.store.add_activity(
                                task_id, 0, 0, "arena", "时间片到点，有高价值发现续期 10 分钟",
                                f"已确认 {len(_hot)} 条 high/critical 或 verified medium"
                                f"（如 {str(_hot[0].get('title'))[:50]}）→ 再给 10 分钟", kind="system")
                        else:
                            await self._save()
        # docs/350：60 分钟硬收口。按**累计活跃时间**计（排队等待不算），
        # 到点立即停任务/释放容器/写终态，绝不再回队列；这是任何续期都越不过的闸门。
        if _two_stage and not got and not self._stop and stop_on_exit:
            _active_now = (float(item.get("active_s") or 0)
                           + max(0.0, time.time() - _watch_started))
            if _active_now >= float(_hard_stop_s):
                item.update({
                    "status": "timed_out", "watch_exit": "hard_stop",
                    "error": f"单题累计运行达到 {_hard_stop_s / 60:.0f} 分钟硬上限 → "
                             "硬收口，不再回队列",
                })
                await self._save()
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "arena", f"{_hard_stop_s / 60:.0f} 分钟硬收口",
                        f"{code}：累计活跃 {_active_now / 60:.0f} 分钟 → 停任务并释放容器，"
                        "不回队列", kind="system")
                if task_id and self.__dict__.get("_watch_owner", {}).get(task_id) is _token:
                    self._watch_owner.pop(task_id, None)
                with contextlib.suppress(Exception):
                    await self.manager.stop(task_id, reason="hard_stop")
                with contextlib.suppress(Exception):
                    await self._release(code, why="hard_stop")
                return got
        # 时间片到点 = 让位回队列（docs/250 P0-2）：不再把题判死，下一轮复用 checkpoint 续跑。
        # 旧实现 "critical_extend 续期" 写在 while 外面：扩展了 deadline 却不再进循环，
        # 随后仍按原 deadline 判 loop_timeout → 续期等于没有（docs/130 的续期一直没真正生效）。
        if (not item.get("watch_exit") and not self._stop and stop_on_exit
                and time.time() >= deadline
                and (_two_stage or int(item.get("yields") or 0) < YIELD_MAX)):
            item["yields"] = int(item.get("yields") or 0) + 1
            item.update({"status": "queued", "watch_exit": "yield_time",
                         "attempt": max(1, int(item.get("attempt") or 1) - 1),
                         "error": "单题时间片到点，让位（回队列）"})
            if not any(str(x.get("unique_code")) == str(code) for x in self._pending):
                self._pending.append({"unique_code": code})
                self._state["queue_len"] = len(self._pending)
            await self._save()
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    task_id, 0, 0, "arena", "时间片到点，让位",
                    f"时间到 → 回队列（不判死），第 {item['yields']}/{YIELD_MAX} 次"
                    + ("（两阶段：Stage 预算到点）" if _two_stage else ""), kind="system")
            if task_id and self.__dict__.get("_watch_owner", {}).get(task_id) is _token:
                self._watch_owner.pop(task_id, None)
            with contextlib.suppress(Exception):
                await self.manager.stop(task_id, reason="yield_time")
            with contextlib.suppress(Exception):
                await self._release(code, why="yield_time")
            return got
        # 记录退出原因（diagnostics）：没有这个字段就只能看到"任务被停了"
        if not item.get("watch_exit"):
            if not stop_on_exit:
                item["watch_exit"] = "adopt_detached"
            else:
                item["watch_exit"] = "loop_timeout" if time.time() >= deadline else "stop_flag"
        await self._save()
        if not stop_on_exit:
            # 纯接管者到此为止：不杀任务、不清容器（生死权仍归 `_solve`）。
            if task_id and self.__dict__.get("_watch_owner", {}).get(task_id) is _token:
                self._watch_owner.pop(task_id, None)
            return got
        if self._stop:
            # 全局停止（窗口结束 / 总预算 / 手动 stop）：不在这里逐个 manager.stop ——
            # 那会把任务写成 stopped，`_run_all` finally 的统一收口就看不到 running，
            # 无法标成 timed_out/interrupted。这里只最后补捞一次产出，任务留给 finally
            # 统一停止并释放租约/队列/容器。
            with contextlib.suppress(Exception):
                t = await self.store.get_task(task_id)
                if t.get("status") not in TERMINAL:
                    found = await flags_from_task(self.store, task_id, workdir=workdir)
                    for flag in dedupe(found, submitted):
                        res = await self.submit_flag(code, flag)
                        submitted.add(flag.lower())
                        if res.get("correct"):
                            got.append(flag)
            if task_id and self.__dict__.get("_watch_owner", {}).get(task_id) is _token:
                self._watch_owner.pop(task_id, None)
            return got
        # 超时/停止：把 QSight 任务也停掉，别让它在后台继续烧 token
        try:
            t = await self.store.get_task(task_id)
            if t.get("status") not in TERMINAL:
                _stop_reason = ("target_unhealthy"
                                if str(item.get("watch_exit") or "") == "target_unhealthy"
                                else "arena_watch_exit")
                await self.manager.stop(task_id, reason=_stop_reason)
                item["stopped_by_arena"] = True
                await self._save()
                # **终止之后必须再捞一次产出**（PITFALLS G3）。
                # 原来只有"任务自己进终态"那条分支会扫，超时终止路径完全不扫 ——
                # 而"最后几分钟才拿到结果"是常态（实测多题在被停前 3–4 分钟才摸到关键点）。
                # stop 会终止进程，之后工作区/日志就是最终状态，正是该捞的时候。
                found = await flags_from_task(self.store, task_id, workdir=workdir)
                _added = 0
                for flag in dedupe(found, submitted):
                    res = await self.submit_flag(code, flag)
                    submitted.add(flag.lower())
                    _added += 1
                    if res.get("correct"):
                        got.append(flag)
                with contextlib.suppress(Exception):
                    await self.store.add_activity(
                        task_id, 0, 0, "system", "终止后补捞产出",
                        f"扫到 {len(found)} 条候选，提交 {_added} 条，"
                        f"其中平台判对 {len(got)} 条", kind="system")
        except Exception:
            pass
        # 生死权交还（docs/156）：站在这里说明本题这一轮确实结束了，摘掉 owner，
        # 下一轮（重开/回队再来）才能重新登记成"会停它"的那个。
        if task_id and self.__dict__.get("_watch_owner", {}).get(task_id) is _token:
            self._watch_owner.pop(task_id, None)
        return got
