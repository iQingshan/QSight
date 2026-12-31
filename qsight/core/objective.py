"""目标达成的**即时停机**（docs/175）。

实测 e1-06：14:59:26 flag 被平台接受 +250，之后又跑了 6 条意图、3 分钟，
直到容器关闭才停。根因有两条：

1. 进度被写成 **0/1**（arena 在 duplicate 分支里从 challenges 列表取进度，
   取不到就默认 0），而 `plan()` 的收尾判据是「进度字符串 c>=t」→ 永远不触发；
2. 就算判据触发了，也要等**下一轮规划**才生效；一轮可能几分钟。
   而 `manager.stop()` 会 cancel 正在跑的任务 —— 但**不能在工具内部同步调用**
   （runner.stop 会 `await` 自己所属的 task → 自锁），所以这里用独立 task 延迟触发。

本模块只做三件事：写进度（单调不回退）、置"已达成"标记、安全地停任务。
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from typing import Any

#: 停机延迟（秒）：先把当前工具调用返回给模型，再停，避免半截响应
STOP_DELAY = 0.4


def parse_progress(value: str) -> tuple[int, int]:
    """`"2/3"` → (2, 3)；解析不了 → (0, 0)。"""
    m = re.match(r"\s*(\d+)\s*/\s*(\d+)", str(value or ""))
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def merge_progress(prev: str, correct: int, total: int) -> str:
    """进度只增不减（docs/175）：任何调用方拿不到平台数字时都不能把 1/1 写成 0/1。"""
    pc, pt = parse_progress(prev)
    c = max(int(correct or 0), pc)
    t = max(int(total or 0), pt)
    if t <= 0:
        t = 1
    c = min(c, t)
    return f"{c}/{t}"


def met(progress: str) -> bool:
    """进度是否已满足（c>=t 且 t>0）。"""
    c, t = parse_progress(progress)
    return t > 0 and c >= t


async def mark_met(ctx: Any, *, code: str = "", value: str = "") -> None:
    """把"目标已达成"写进上下文（同步可见），供工具层与规划层立即读。"""
    ctx.extra["objective_met"] = True
    with contextlib.suppress(Exception):
        await ctx.store.add_activity(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "system",
            "目标已达成 → 立刻停止", f"{value[:60]}（题号 {code or '?'}）", kind="system")


def is_met(ctx: Any) -> bool:
    return bool(getattr(ctx, "extra", None) and ctx.extra.get("objective_met"))


async def stop_soon(ctx: Any, *, reason: str = "objective_satisfied") -> None:
    """在**独立 task** 里延迟停任务（避免 runner.stop 自锁）。

    没有 manager（单测/sandbox）时只把任务状态写成 done，不影响调用方。
    """

    async def _run() -> None:
        await asyncio.sleep(STOP_DELAY)
        mgr = getattr(ctx, "manager", None)
        if mgr is not None:
            with contextlib.suppress(Exception):
                await mgr.stop(ctx.task_id, reason=reason)
                return
        with contextlib.suppress(Exception):
            await ctx.store.set_task_status(ctx.task_id, "done", reason=reason)

    with contextlib.suppress(Exception):
        loop = asyncio.get_running_loop()
        loop.create_task(_run())


async def on_flag_accepted(ctx: Any, *, value: str, note: str = "",
                           correct: int = 0, total: int = 0,
                           finding_id: int = 0, proof_id: str = "",
                           backfill: dict[str, Any] | None = None) -> str:
    """提交成功后的统一收口：写进度（单调）→ 标记达成 → 立即停。

    返回写入的进度字符串。
    """
    from qsight.core import flags as _flags
    from qsight.core import state_keys as _sk

    prev = ""
    with contextlib.suppress(Exception):
        prev = str(await ctx.store.get_setting(_sk.task_key("bench_flags", ctx.task_id), "") or "")
    value_prog = merge_progress(prev, correct, total)
    with contextlib.suppress(Exception):
        await ctx.store.set_setting(_sk.task_key("bench_flags", ctx.task_id), value_prog)
    code = ""
    with contextlib.suppress(Exception):
        code = await _flags._bench_code(ctx)
    if met(value_prog):
        await mark_met(ctx, code=code, value=value)
        # 目标证明（docs/177 D13）：实测 verify_goals 371 次**全部**返回
        # {"proven": []} —— 因为"flag 被平台记分"从来没有被当成目标证据。
        # 拿满分就是最硬的目标证明，这里直接落，别让它再空转。
        with contextlib.suppress(Exception):
            _ev = (f"平台已接受 flag 并记分（进度 {value_prog}）；"
                   f"提交记录见 flag_candidates / activity「系统直提交 flag」")
            # docs/350 §6.3：accepted flag 回填了 verified finding/proof 时，
            # 任务结果证明直接引用它们，形成 flag → finding → proof → goal 的闭环。
            _bf = backfill if isinstance(backfill, dict) else {}
            _fid = int(finding_id or _bf.get("finding_id") or 0)
            _pid = str(proof_id or _bf.get("proof_id") or "")
            if _fid:
                _ev += f"；已验证 finding #{_fid}（verified+proof）"
            if _pid:
                _ev += f"；proof {_pid}"
            # 平台记分是权威 observed 证据（不是模型自述）：显式走系统维护入口 +
            # source 留痕，避免任何未观察事实借"平台已接受"之名绕过门禁（docs/322）。
            from qsight.core import observed_gate as _og

            await _og.system_prove_all_goals(
                ctx.store, ctx.task_id, _ev, source="platform_flag_accepted")
            await ctx.store.add_activity(
                ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "system",
                "目标已证明", f"{_ev[:160]}", kind="system")
        await stop_soon(ctx)
    return value_prog


def _unused_ts() -> float:                 # pragma: no cover - 保留可观测时间戳
    return time.time()
