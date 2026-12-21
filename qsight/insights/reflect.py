"""任务复盘（reflection）：用**运行日志**反推能力短板，产出可复用的改进建议。

和"实时纠偏"不同，这里做的是**事后归因**：把一次任务的完整运行痕迹
（意图状态与结论、事实、工具成功率、token、重复请求、失败分布）统计出来，
让模型只做一件事——回答"这次为什么没做成、下次该改什么"，输出结构化建议：

    {
      "patterns":       ["同一手法重复派了 12 次（路径枚举）"],
      "ineffective":    ["对 /api/* 的猜测命中率 8%（0 产出）"],
      "missing":        ["缺少浏览器渲染能力，SPA 题拿不到动态接口"],
      "prompt_patches": ["planner 应要求：连续 2 轮同类动作必须换层"]
    }

建议写进知识库（RAG，kind=reflection），下次同类任务 `search_experience` 能命中；
同时写审计，前端可在「日志与洞察」里看到。这不是为某个 benchmark 服务的，
任何任务跑完都会复盘——积累的是"这类目标怎么打更快"。
"""

from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from qsight.llm.records import call_model

PROMPT = """你是渗透任务复盘者。给你一次任务的真实运行统计，判断“为什么没做成 / 下次怎么更快”，
输出**可执行的改进建议**（不是总结、不是表扬）。

只依据数据说话：
- 意图按状态与结论分布：大量 done 但 0 产出 = 方向无效；
- 同类意图占比过高 = 原地打转，需要“换层”（从猜路径 → 用已确认入口拿源码/凭据/更高权限）；
- 工具成功率低、同一 URL 反复请求 = 手法不适合该目标；
- token 高而事实少 = 提示词/工具没约束住（该加预算或强制写回）。

只输出 JSON：
{"patterns": ["..."], "ineffective": ["..."], "missing": ["..."], "prompt_patches": ["..."]}
每项 0–3 条，每条一句话、可执行、具体到“下次该怎么做”。
"""

_JSON_RE = re.compile(r"\{.*\}", re.S)


def _parse(text: str) -> dict:
    m = _JSON_RE.search(text or "")
    if not m:
        return {}
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {}
    out: dict[str, list[str]] = {}
    for k in ("patterns", "ineffective", "missing", "prompt_patches"):
        vals = data.get(k) or []
        if isinstance(vals, str):
            vals = [vals]
        out[k] = [str(v).strip()[:400] for v in vals if str(v).strip()][:3]
    return out


async def collect_stats(store: Any, task_id: str) -> dict:
    """把一次任务的运行痕迹压成统计（不取原文，控制 token）。"""
    task = await store.get_task(task_id)
    intents = await store.list_nodes(task_id, kind="intent", limit=400)
    facts = await store.list_nodes(task_id, kind="fact", limit=400)
    findings = await store.list_findings(task_id, limit=200)
    tools = await store._fetchall(
        "SELECT tool, COUNT(*) AS n, SUM(ok=0) AS bad, CAST(AVG(ms) AS INTEGER) AS avg_ms"
        " FROM tool_runs WHERE task_id=? GROUP BY tool ORDER BY n DESC", (task_id,))
    llm = await store._fetchone(
        "SELECT COUNT(*) AS calls, SUM(ok=0) AS fails,"
        " SUM(prompt_tokens+completion_tokens) AS tokens FROM llm_records WHERE task_id=?",
        (task_id,))
    dup = await store._fetchall(
        "SELECT url, COUNT(*) AS n FROM exchanges WHERE task_id=? GROUP BY url"
        " HAVING n > 2 ORDER BY n DESC LIMIT 5", (task_id,))
    return {
        "task": {"status": task.get("status"), "rounds": task.get("rounds"),
                 "terminal_reason": task.get("terminal_reason"),
                 "goal": (task.get("goal") or "")[:300]},
        "intents": {"total": len(intents),
                    "by_state": _count(i["state"] for i in intents),
                    "recent": [f"[{i['state']}] {str(i['summary'])[:100]}" for i in intents[-12:]]},
        "facts": {"total": len(facts),
                  "recent": [str(f["summary"])[:110] for f in facts[-10:]]},
        "findings": {"total": len(findings),
                     "recent": [f"{f['severity']} {str(f['title'])[:80]}" for f in findings[-5:]]},
        "tools": [{"tool": r["tool"], "calls": int(r["n"]), "failed": int(r["bad"] or 0),
                   "avg_ms": int(r["avg_ms"] or 0)} for r in tools[:8]],
        "llm": {"calls": int((llm or {})["calls"] or 0) if llm else 0,
                "failures": int((llm or {})["fails"] or 0) if llm else 0,
                "tokens": int((llm or {})["tokens"] or 0) if llm else 0},
        "repeat_urls": [{"url": r["url"][:120], "n": int(r["n"])} for r in dup],
    }


def _count(seq: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in seq:
        out[str(x)] = out.get(str(x), 0) + 1
    return out


def render_stats(stats: dict) -> str:
    lines = [f"目标：{stats['task']['goal']}",
             f"终态：{stats['task']['status']} / {stats['task']['terminal_reason']}，"
             f"轮次 {stats['task']['rounds']}",
             f"意图：{stats['intents']['total']} 条 {stats['intents']['by_state']}",
             f"事实：{stats['facts']['total']} 条；漏洞：{stats['findings']['total']} 条",
             f"LLM：{stats['llm']['calls']} 次调用 / {stats['llm']['tokens']} token / "
             f"失败 {stats['llm']['failures']}",
             "工具：" + "；".join(f"{t['tool']} {t['calls']}次(失败{t['failed']},{t['avg_ms']}ms)"
                                for t in stats["tools"]) if stats["tools"] else "工具：无"]
    if stats["intents"]["recent"]:
        lines.append("最近意图：\n" + "\n".join(f"- {x}" for x in stats["intents"]["recent"]))
    if stats["facts"]["recent"]:
        lines.append("最近事实：\n" + "\n".join(f"- {x}" for x in stats["facts"]["recent"]))
    if stats["repeat_urls"]:
        lines.append("重复请求：\n" + "\n".join(f"- {x['url']} ×{x['n']}"
                                              for x in stats["repeat_urls"]))
    return "\n".join(lines)


async def reflect_task(store: Any, model: Any, task_id: str) -> dict:
    """跑一次复盘，把建议写进知识库。返回结构化建议。"""
    stats = await collect_stats(store, task_id)
    try:
        resp = await call_model(model, [SystemMessage(PROMPT),
                                        HumanMessage(render_stats(stats))], store,
                                task_id=task_id, role="judge", purpose="reflect")
        advice = _parse(str(getattr(resp, "content", "")))
    except Exception as exc:
        advice = {"patterns": [], "ineffective": [], "missing": [],
                  "prompt_patches": [f"复盘调用失败：{type(exc).__name__}"]}

    flat = []
    for k in ("patterns", "ineffective", "missing", "prompt_patches"):
        flat += [f"[{k}] {v}" for v in advice.get(k) or []]
    if flat:
        body = (f"目标：{stats['task']['goal']}\n"
                f"终态：{stats['task']['status']} / {stats['task']['terminal_reason']}\n\n"
                + "\n".join(f"- {x}" for x in flat))
        with _suppress():
            await store.add_knowledge(
                title=f"复盘：{stats['task']['goal'][:40]}", body=body,
                kind="reflection", tags=["reflection", "postmortem"],
                task_id=task_id)
    with _suppress():
        await store.audit("task.reflect", {"task_id": task_id, "advice": advice,
                                           "stats": {k: stats[k] for k in ("llm", "intents")
                                                     if k in stats}})
    return {"task_id": task_id, "stats": stats, "advice": advice}


class _suppress:
    """极小的 suppress 包装，避免为了两行代码引入 contextlib 依赖噪音。"""

    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: Any) -> bool:
        return True
