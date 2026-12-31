"""可观测性与能力洞察：把 agent 日志变成“下一步该改什么”。

数据来源全部是已有表：
* ``activity``   —— 每一步（规划/意图/工具/审批/系统）
* ``tool_runs``  —— 工具维度（次数、成功率、耗时、决策）
* ``approvals``  —— 人工介入
* ``findings`` / ``assets`` / ``exploration_nodes`` —— 产出

输出两类：
* metrics：事实与分布（前端画图）
* suggestions：规则引擎给出的改进建议（人读，或回灌到 prompt/参数）

> v0.3 会把 suggestions 做成“实验”对象（A/B 两组配置），用同一批任务日志评估效果。
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

FAILURE_PATTERNS = [
    ("scope", re.compile(r"ScopeViolation|不在本任务授权范围|越界", re.I)),
    ("denied", re.compile(r"DENIED|审批被拒绝", re.I)),
    ("timeout", re.compile(r"timeout|超时", re.I)),
    ("network", re.compile(r"ConnectError|Timeout|DNS|Connection refused", re.I)),
    ("model", re.compile(r"model_error|rate.?limit|quota|429", re.I)),
    ("parse", re.compile(r"JSONDecode|解析失败|invalid", re.I)),
]


async def task_insights(store: Any, task_id: str) -> dict:
    task = await store.get_task(task_id)
    activity = await store.list_activity(task_id, limit=2000)
    tools = await store.tool_usage(task_id)
    approvals = await store.list_approvals(task_id=task_id, limit=500)
    findings = await store.list_findings(task_id)
    assets = await store.list_assets(task_id)
    nodes = await store.list_nodes(task_id, limit=2000)

    kinds = Counter(a["kind"] for a in activity)
    intents = [n for n in nodes if n["kind"] == "intent"]
    facts = [n for n in nodes if n["kind"] == "fact"]
    failed_intents = [n for n in intents if n["state"] == "done" and "no_result" in (n["detail"] or "")]
    steps = [int(m.group(1)) for a in activity
             if a["kind"] == "intent" and (m := re.search(r"步数\s*(\d+)", a["body"] or ""))]

    failures = Counter()
    for a in activity:
        blob = f"{a['title']} {a['body']}"
        for name, pat in FAILURE_PATTERNS:
            if pat.search(blob):
                failures[name] += 1

    tool_total = sum(int(t["n"]) for t in tools)
    tool_ok = sum(int(t["ok"] or 0) for t in tools)
    tool_ms = [float(t["avg_ms"] or 0) for t in tools]
    denied_tools = sum(1 for a in activity if "DENIED" in (a["body"] or ""))
    pending = [a for a in approvals if a["status"] == "pending"]
    decision = Counter(a["status"] for a in approvals)

    metrics = {
        "status": task["status"],
        "rounds": task["rounds"],
        "tokens": task["token_used"],
        "activity": dict(kinds),
        "intents": {"total": len(intents), "no_result": len(failed_intents),
                    "avg_steps": round(sum(steps) / len(steps), 1) if steps else 0,
                    "max_steps": max(steps) if steps else 0},
        "tools": [
            {"tool": t["tool"], "calls": int(t["n"]), "ok": int(t["ok"] or 0),
             "avg_ms": round(float(t["avg_ms"] or 0), 1)} for t in tools
        ],
        "tool_success_rate": round(tool_ok / tool_total, 3) if tool_total else None,
        "tool_avg_ms": round(sum(tool_ms) / len(tool_ms), 1) if tool_ms else 0,
        "approvals": {"pending": len(pending), "allow": decision.get("allow", 0),
                      "deny": decision.get("deny", 0)},
        "failures": dict(failures),
        "outputs": {"facts": len(facts), "assets": len(assets), "findings": len(findings)},
    }
    return {"task_id": task_id, "metrics": metrics, "suggestions": _suggest(metrics, task)}


def _suggest(m: dict, task: dict) -> list[dict]:
    out: list[dict] = []

    def add(code: str, level: str, title: str, detail: str) -> None:
        out.append({"code": code, "level": level, "title": title, "detail": detail})

    intents = m["intents"]
    total = max(1, intents["total"])
    if m["failures"].get("scope"):
        add("scope_attempts", "high", "检测到越界尝试",
            "日志里有被范围策略拦截的请求。确认是 scope 配错，还是目标内容在做提示注入诱导。")
    if m["failures"].get("denied", 0) >= 2:
        add("approval_denied", "medium", "审批拒绝偏多",
            "尝试拆分命令或换低风险手法；也可检查守卫规则是否误伤正常侦察。")
    if intents["no_result"] / total > 0.5 and (
        intents["total"] >= 2 or m["outputs"]["facts"] == 0
    ):
        add("intent_too_large", "high", "意图粒度过大 / 缺工具",
            "超过一半意图无产出。把意图拆小（单端点单参数），或补充对应工具（如 traffic/资产查询）。")
    if intents["avg_steps"] and intents["max_steps"] >= 0.8 * 20:
        add("budget_tight", "medium", "步数预算吃紧",
            "worker 常触顶。提高 QS_MAX_STEPS，或在 prompt 里要求先侦察后深入。")
    rate = m["tool_success_rate"]
    if rate is not None and rate < 0.7 and m["tools"]:
        add("tool_failures", "medium", "工具失败率偏高",
            "检查网络/代理与目标可达性；高频失败工具优先做超时与重试策略。")
    if m["failures"].get("model"):
        add("model_errors", "medium", "模型调用不稳定",
            "出现限流/超时/额度错误。配置 profile failover，或降低并发。")
    if m["tokens"] > 500_000:
        add("token_cost", "low", "token 消耗偏高",
            "开启上下文压缩、减少重复 overview、把摘要交给小模型。")
    if not m["outputs"]["facts"] and task["status"] in {"done", "failed"}:
        add("no_facts", "high", "任务没有产出任何事实",
            "检查 scope 是否可达、worker 是否有 http/bash 工具、模型是否能正确调用工具。")
    # 产出结构：动作很多但一条结论都没有 —— 这是"打点"而不是"定论"，
    # 也是"只交答案不报漏洞"的直接症状（实测三题 11919 请求 / 0 finding）。
    if m["outputs"]["facts"] >= 5 and m["outputs"]["findings"] == 0:
        add("no_findings", "high", "有事实但没有一条漏洞结论",
            "打到的点没被追成可复现的利用。检查 worker 是否在拿到目标数据后就走收尾："
            "finish_intent 的利用闭环闸只拦一次，若被绕过说明 report_finding 的门槛过高；"
            "也要确认 worker 工具集里有 report_finding。")
    if m["approvals"]["pending"]:
        add("pending_approvals", "medium", "审批积压",
            "有动作在等人。及时处理，或把重复出现的低风险命令加入 allow 规则。")
    if not out:
        add("healthy", "info", "运行健康",
            "没有发现明显问题。可继续扩大 scope 或提高并发来做压力验证。")
    return out


async def global_insights(store: Any, limit: int = 100) -> dict:
    tasks = await store.list_tasks(limit=limit)
    total_tokens = sum(int(t["token_used"] or 0) for t in tasks)
    status = Counter(t["status"] for t in tasks)
    tool_rows = await store._fetchall(
        "SELECT tool, COUNT(*) n, SUM(ok) ok, AVG(ms) avg_ms FROM tool_runs GROUP BY tool ORDER BY n DESC"
    )
    fail_rows = await store._fetchall(
        "SELECT action, COUNT(*) n FROM audit GROUP BY action ORDER BY n DESC LIMIT 20"
    )
    return {
        "tasks": {"total": len(tasks), **dict(status), "tokens": total_tokens},
        "tools": [{"tool": r["tool"], "calls": r["n"], "ok": int(r["ok"] or 0),
                   "avg_ms": round(float(r["avg_ms"] or 0), 1)} for r in tool_rows],
        "audit": [{"action": r["action"], "count": r["n"]} for r in fail_rows],
        "hint": "按任务查看 insights 可获得具体改进建议；跨任务趋势用于调参（并发/预算/prompt）。",
    }
