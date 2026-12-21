"""交接文档（handover）：让任务"死得起、接得回"。

为什么需要（架构适配分析）
------------------------
我们的续跑靠 LangGraph checkpoint。问题是 checkpoint 是**状态**：一旦图走到
END（done/terminal），astream(None) 立刻返回空流，续跑 = 空转 —— b-01 今天
反复 goals_unmet 换了七八种解释，本质都是这个。

sapper-v2 的做法是**语义**：soldier 被回收前留一份 playbook，commander 崩了留
交接文档，watchdog 用 --continue 拉起来接着干。语义不依赖图状态，坏不掉。

所以这里补一份文件级 + 事实级的交接：
* `write()`：任务结束时（无论成功/失败/超时）把「当前假设 / 已排除 / 可用凭据 /
  下一步候选」压成 ≤800 字，写 workspace/handover.md，并落一条 synthetic 事实；
* `inject()`：任务启动时读最近一份，作为**第一条事实**注入，planner 立刻知道
  上一轮打到哪、什么别再试。

与 checkpoint 的关系：checkpoint 管「图走到哪」，handover 管「人知道什么」。
两者互补，不互相替代。
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

MAX_BODY = 800


async def snapshot(store: Any, task_id: str) -> str:
    """汇总成一份可读的交接文档（只陈述事实，不做判断）。"""
    lines: list[str] = []

    goals = await store.list_nodes(task_id, kind="goal", limit=20)
    if goals:
        open_goals = [g for g in goals if str(g.get("state")) != "proven"]
        lines.append("## 目标")
        for g in (open_goals or goals)[:5]:
            lines.append(f"- [{g.get('state')}] {str(g.get('summary'))[:100]}")

    hyps = await store.open_hypotheses(task_id, limit=3)
    if hyps:
        lines.append("\n## 当前假设")
        for h in hyps:
            lines.append(f"- {str(h.get('text'))[:120]}"
                         + (f"（判据：{str(h.get('criterion'))[:80]}）"
                            if h.get("criterion") else ""))

    dead = await store.dead_ends(task_id)
    if dead.get("idle"):
        lines.append("\n## 已排除（别再试）")
        for d in dead["idle"][:5]:
            lines.append(f"- {str(d)[:120]}")

    creds = await store._fetchall(
        "SELECT label, username, endpoint FROM credentials WHERE task_id=?"
        " ORDER BY id DESC LIMIT 5", (task_id,))
    if creds:
        lines.append("\n## 可用凭据")
        for c in creds:
            lines.append(f"- {c['label'] or '-'} / {c['username'] or '-'} @ {c['endpoint'] or '-'}")

    forms = await store._fetchall(
        "SELECT a.value FROM task_assets ta JOIN assets a ON a.id=ta.asset_id"
        " WHERE ta.task_id=? AND a.type IN ('form','param') ORDER BY a.id DESC LIMIT 6",
        (task_id,))
    if forms:
        lines.append("\n## 已知可交互面")
        for f in forms:
            lines.append(f"- {str(f['value'])[:100]}")

    findings = await store.list_findings(task_id, limit=5)
    if findings:
        lines.append("\n## 已上报发现")
        for f in findings:
            lines.append(f"- {str(f.get('title'))[:100]}（{f.get('severity')}）")

    recent = await store.list_activity(task_id, limit=40)
    tried = [a for a in recent if str(a.get("kind")) == "tool"]
    if tried:
        uniq: list[str] = []
        for a in tried:
            t = str(a.get("title") or "")[:70]
            if t and t not in uniq:
                uniq.append(t)
            if len(uniq) >= 8:
                break
        lines.append("\n## 最近做过的动作（别再重复）")
        for t in uniq:
            lines.append(f"- {t}")

    nexts = await store.list_nodes(task_id, kind="intent", limit=10)
    pend = [n for n in nexts if str(n.get("state")) in {"open", "blocked"}]
    if pend:
        lines.append("\n## 下一步候选（未完成的意图）")
        for n in pend[:4]:
            lines.append(f"- #{n.get('id')} {str(n.get('summary'))[:100]}")

    body = "\n".join(lines)
    return body[:MAX_BODY]


async def write(store: Any, task_id: str, *, reason: str = "") -> str:
    """任务结束时调用：写文件 + 落事实 + 记活动。失败不抛（不能影响收尾）。"""
    body = ""
    with contextlib.suppress(Exception):
        body = await snapshot(store, task_id)
    if not body.strip():
        return ""
    header = f"# 交接文档（{reason or '任务结束'}）\n\n"
    text = header + body
    with contextlib.suppress(Exception):
        row = await store.get_task(task_id)
        wd = Path(str((row or {}).get("workspace") or f"data/ws/{task_id}"))
        wd.mkdir(parents=True, exist_ok=True)
        (wd / "handover.md").write_text(text, encoding="utf-8")
    with contextlib.suppress(Exception):
        await store.record_fact(
            task_id, 0, "上一轮交接（重启后首先读这段）",
            text, synthetic=True)
    with contextlib.suppress(Exception):
        await store.add_activity(task_id, 0, 0, "system", "写交接文档",
                                 f"{len(text)} 字符：{reason or '任务结束'}", kind="system")
    return text


async def inject(store: Any, task_id: str) -> str:
    """任务启动时调用：把最近一份交接读出来作为事实注入（只注入一次）。"""
    got = ""
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " AND summary LIKE '上一轮交接%' ORDER BY id DESC LIMIT 1", (task_id,))
        if rows:
            got = str(rows[0]["detail"] or "")
    if not got:
        with contextlib.suppress(Exception):
            row = await store.get_task(task_id)
            wd = Path(str((row or {}).get("workspace") or f"data/ws/{task_id}"))
            f = wd / "handover.md"
            if f.is_file():
                got = f.read_text(encoding="utf-8")[:MAX_BODY]
    if not got:
        return ""
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "已注入上一轮交接",
            got[:400], kind="system")
    return got
