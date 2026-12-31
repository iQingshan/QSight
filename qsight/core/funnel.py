"""转化漏斗的硬闸门（docs/133 A）。

实测（12 题 / 80M token）：
```
事实 782 → 确认 144（18%）→ 发现 32（22%）→ 候选 3（9%）→ 提交 2
```
首发现中位数 7 分钟，但题均墙钟 40–99 分钟 —— **80% 时间花在"已经有证据之后"**。
根因不是能力不足，是**没人强制把证据转成结论**（01 拿着 24 条 confirmed 跑了 99 分钟）。

这里只做一件事：判断**哪一段转化卡住了**，并给出"这一轮只许做这个"的硬指令。
"""

from __future__ import annotations

import time
from typing import Any

#: Flag/benchmark modes only.  Generic assessment tasks must never receive the
#: flag-extraction gate: it told the planner "本轮只许提取 flag{...} 并提交" for
#: hours on a real assessment task that had already confirmed 2+ findings.
_FLAG_MODES = {"bench", "flag", "ctf", "eval", "tsec"}


async def _is_flag_mode(store: Any, task_id: str) -> bool:
    row = await _one(store, "SELECT mode FROM tasks WHERE id=?", (task_id,))
    return str((row or {})["mode"] or "").strip().lower() in _FLAG_MODES

#: 确认假设 ≥N 且发现为 0，超过这么多秒 → 卡在"落库"
CONCLUSION_AFTER = 600
#: 发现 ≥N 且候选为 0，超过这么多秒 → 卡在"提取可提交值"
EXTRACT_AFTER = 600
#: 有候选但没提交，超过这么多秒 → 卡在"提交"
SUBMIT_AFTER = 300


async def _one(store: Any, sql: str, args: tuple) -> Any:
    try:
        return await store._fetchone(sql, args)
    except Exception:
        return None


def _age_sec(stamp: Any) -> float:
    """时间戳年龄（秒）。兼容三种形态：ISO+时区、ISO 无时区、SQLite 的 `datetime('now')`。

    ⚠️ 无时区的一律按 UTC 处理 —— 否则`aware - naive` 会抛 TypeError，
    被 suppress 吞掉后一律返回 0，闸门永远不触发（第一版就是这个坑，测试直接抓到）。
    """
    import datetime as _dt

    try:
        s = str(stamp).replace("Z", "+00:00")
        t0 = _dt.datetime.fromisoformat(s)
        if t0.tzinfo is None:
            t0 = t0.replace(tzinfo=_dt.timezone.utc)
        return (_dt.datetime.now(_dt.timezone.utc) - t0).total_seconds()
    except Exception:
        return 0.0


async def stalled(store: Any, task_id: str) -> dict:
    """返回 {stage, detail} —— stage 为空表示没卡。"""
    if not await _is_flag_mode(store, task_id):
        # Non-bench tasks have no flag to extract/submit.  Assessment closure is
        # governed by engagement completion gates, not by this funnel.
        return {"stage": "", "detail": ""}
    conf = await _one(store, "SELECT COUNT(*) c, MIN(created_at) t FROM exploration_nodes"
                             " WHERE task_id=? AND kind='hypothesis' AND state='confirmed'",
                      (task_id,))
    n_conf = int((conf or {})["c"] or 0)
    fnd = await _one(store, "SELECT COUNT(*) c, MIN(created_at) t FROM findings WHERE task_id=?"
                            " AND COALESCE(status,'') <> 'merged'", (task_id,))
    n_fnd = int((fnd or {})["c"] or 0)
    cand = await _one(store, "SELECT COUNT(*) c, MIN(created_at) t FROM flag_candidates"
                             " WHERE task_id=? AND status IN ('pending','picked')", (task_id,))
    n_cand = int((cand or {})["c"] or 0)

    if n_cand and _age_sec(cand["t"]) > SUBMIT_AFTER:
        return {"stage": "submit", "detail": f"有 {n_cand} 条候选 flag，超过 "
                                             f"{int(_age_sec(cand['t']) // 60)} 分钟没提交"}
    if n_fnd >= 2 and not n_cand and _age_sec(fnd["t"]) > EXTRACT_AFTER:
        return {"stage": "extract", "detail": f"{n_fnd} 条发现，但没提取出可提交的值"}
    if n_conf >= 3 and not n_fnd and _age_sec(conf["t"]) > CONCLUSION_AFTER:
        return {"stage": "conclusion", "detail": f"{n_conf} 条确认方向，但一条发现都没落"}
    return {"stage": "", "detail": ""}


GATE_TEXT = {
    "submit": ("## 漏斗闸门：**提交**（本轮只许做这个）\n"
               "- 已经有候选 flag 却迟迟没提交 —— 这是**提交链路问题，不是解题问题**。\n"
               "- 本轮唯一动作：确认候选值来源 → `submit_flag` → 记录结果；不要再开新面。"),
    "extract": ("## 漏斗闸门：**提取**（本轮只许做这个）\n"
                "- 已经有 ≥2 条发现，但没有可提交的值。\n"
                "- 本轮唯一动作：从已确认的发现里**把数据读出来**（读文件/读表/读接口），"
                "提取形如 flag{...} 的值并提交；不要再开新面。"),
    "conclusion": ("## 漏斗闸门：**落库**（本轮只许做这个）\n"
                   "- 已经有 ≥3 条确认方向，但一条发现都没落成。\n"
                   "- 本轮唯一动作：把最有把握的那条写成 `report_finding`（URL + 请求 + 响应证据），"
                   "然后再谈下一步；不要再开新面。"),
}


async def gate(store: Any, task_id: str) -> str:
    """给 planner 的硬闸门文本（没卡就返回空串）。"""
    st = await stalled(store, task_id)
    if not st["stage"]:
        return ""
    return "\n\n" + GATE_TEXT[st["stage"]] + f"\n- 依据：{st['detail']}"


def allows(summary: str) -> bool:
    """闸门生效时，这条意图是否属于"该做的三类动作"（通用词面判断，不看题型）。"""
    s = str(summary or "")
    keys = ("提交", "submit", "发现", "finding", "落库", "记录", "提取", "读取", "导出",
            "证明", "利用", "复现", "flag")
    return any(k in s.lower() or k in s for k in keys)
