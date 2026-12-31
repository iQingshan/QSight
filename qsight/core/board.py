"""态势看板（Board）：把"每个任务现在什么状况"压成一段可读文本。

为什么需要它
------------
现在的规划者是**局部视角**：每轮只看自己任务内的意图和事实，没人从全局回看
"哪道题快成了 / 哪道题在原地打转 / 哪个方向的情报能转移到别的题"。

成熟做法把这一层单独拿出来（commander + board + watchdog 三层分离）。
这里先做最基础、零风险的一块：**聚合视图**。它只读不写，谁都能调。

设计原则
--------
1. **短**：目标 <60 行。看板要能整个塞进一次决策调用的上下文。
2. **客观**：只给计数和最近动作，不给"应该怎么做"的判断 —— 判断是调用方的事。
3. **能看出停滞**：`idle` 字段 = 距上一条活动的秒数，这是判断"卡住"的第一信号。
4. **不针对题型**：只有"事实/意图/假设/发现/耗时"这些通用维度。
"""

from __future__ import annotations

import time
from typing import Any

#: 各状态的中文短标签（看板是给人/模型看的，不是给机器解析的）
_STATUS = {"running": "跑", "queued": "排", "paused": "停", "done": "完",
           "failed": "败", "stopped": "停"}


async def task_row(store: Any, task_id: str) -> dict[str, Any]:
    """单题态势（一次查询聚合，避免 N+1）。"""
    row: dict[str, Any] = {"id": task_id, "title": "", "status": "", "idle_s": 0,
                           "facts": 0, "intents": 0, "open": 0, "hyp": 0,
                           "findings": 0, "verified": 0, "last": ""}
    try:
        t = await store.get_task(task_id)
    except Exception:
        return row
    row["title"] = str(t.get("title") or "")[:40]
    row["status"] = str(t.get("status") or "")
    for kind, key in (("fact", "facts"), ("intent", "intents"),
                      ("hypothesis", "hyp")):
        try:
            r = await store._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind=?",
                (task_id, kind))
            row[key] = int((r["c"] if r else 0) or 0)
        except Exception:
            pass
    try:
        r = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
            " AND kind='intent' AND state='open'", (task_id,))
        row["open"] = int((r["c"] if r else 0) or 0)
    except Exception:
        pass
    for sql, key in (
        ("SELECT COUNT(*) c FROM findings WHERE task_id=?"
         " AND COALESCE(status,'') <> 'merged'", "findings"),
        ("SELECT COUNT(*) c FROM findings WHERE task_id=? AND verify_state='verified'"
         " AND COALESCE(status,'') <> 'merged'",
         "verified"),
    ):
        try:
            r = await store._fetchone(sql, (task_id,))
            row[key] = int((r["c"] if r else 0) or 0)
        except Exception:
            pass
    try:
        r = await store._fetchone(
            "SELECT title, created_at FROM activity WHERE task_id=?"
            " ORDER BY seq DESC LIMIT 1", (task_id,))
        if r:
            row["last"] = str(r["title"] or "")[:40]
            import datetime as _dt

            ts = _dt.datetime.fromisoformat(str(r["created_at"]).replace("Z", "+00:00"))
            row["idle_s"] = int(max(0, time.time() - ts.timestamp()))
    except Exception:
        pass
    return row


async def render(store: Any, task_ids: list[str] | None = None,
                 *, limit: int = 12) -> str:
    """把若干任务的态势渲染成一段文本（给决策层看）。"""
    ids = list(task_ids or [])
    if not ids:
        try:
            rows = await store.list_tasks(limit=limit, status="running")
            ids = [str(r["id"]) for r in rows]
        except Exception:
            ids = []
    if not ids:
        return "（当前没有在跑的任务）"
    # 一次算完所有行，再渲染 + 汇总 —— 不要"渲染时算一遍、汇总时再算一遍"（N+1）
    rows = [await task_row(store, tid) for tid in ids[:limit]]
    out = ["id\t状态\t闲置\t事实\t意图(开放)\t假设\t发现(已验)\t最近动作"]
    for r in rows:
        idle = r["idle_s"]
        idle_s = f"{idle // 60}m" if idle >= 60 else f"{idle}s"
        out.append(
            f"{r['id']}\t{_STATUS.get(r['status'], r['status'])}\t{idle_s}\t{r['facts']}\t"
            f"{r['intents']}({r['open']})\t{r['hyp']}\t{r['findings']}({r['verified']})\t"
            f"{r['last']}")
    total_open = sum(r["open"] for r in rows)
    out.append(f"— 合计：{len(rows)} 个任务、{total_open} 条待执行意图")
    return "\n".join(out)
