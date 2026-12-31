"""Structured compaction checkpoint (Phase 1).

Keeps only what the next planner/worker must not lose: scope, goal, auth
state, finding/evidence funnel, open gaps and unresolved side effects.
Old activity/repeated blocked history is intentionally dropped.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any


async def build(store: Any, task_id: str, *, max_goals: int = 5,
                max_findings: int = 6, max_gaps: int = 6) -> dict[str, Any]:
    out: dict[str, Any] = {"scope": [], "goal": "", "auth": {}, "intents": {},
                           "findings": [], "gaps": [], "replay_uncertain": [],
                           "source_first_blocks": 0}
    with contextlib.suppress(Exception):
        t = await store._fetchone("SELECT goal,scope FROM tasks WHERE id=?", (task_id,))
        if t:
            out["goal"] = str(t["goal"] or "")[:400]
            out["scope"] = json.loads(t["scope"] or "[]")
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state,COUNT(*) n FROM exploration_nodes WHERE task_id=? "
            "AND kind='intent' GROUP BY state", (task_id,))
        out["intents"] = {str(r["state"]): int(r["n"]) for r in rows or []}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,severity,verify_state,impact_state,title,status FROM findings "
            "WHERE task_id=? AND COALESCE(status,'')<>'merged' ORDER BY id DESC LIMIT ?",
            (task_id, max_findings))
        out["findings"] = [dict(r) for r in rows or []]
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=? "
            "AND kind='goal' ORDER BY id DESC LIMIT ?", (task_id, max_goals))
        for r in rows or []:
            p = json.loads(r["payload"] or "{}")
            out["gaps"].append({"id": r["id"], "state": r["state"],
                                "title": str(r["summary"] or "")[:160],
                                "reason": str(p.get("blocked_reason") or p.get("note") or "")[:180]})
    with contextlib.suppress(Exception):
        from qsight.core import auth_gate
        out["auth"] = await auth_gate.analyze(store, task_id)
    with contextlib.suppress(Exception):
        from qsight.core import replay_policy
        out["replay_uncertain"] = await replay_policy.uncertain(store, task_id, limit=5)
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n FROM activity WHERE task_id=? AND body LIKE '%Source-first%'", (task_id,))
        out["source_first_blocks"] = int((r or {"n": 0})["n"] or 0)
    return out


def render(cp: dict[str, Any], *, max_chars: int = 1100) -> str:
    if not cp:
        return ""
    a = cp.get("auth") or {}
    lines = ["## 结构化上下文检查点（compaction：旧活动已丢弃，以下必须保留）"]
    if cp.get("scope"):
        lines.append("- 授权范围：" + "；".join(str(x) for x in cp["scope"][:6])[:220])
    if cp.get("goal"):
        lines.append("- 当前目标：" + str(cp["goal"]).replace("\n", " ")[:260])
    lines.append("- 意图状态：" + "，".join(f"{k}={v}" for k, v in (cp.get("intents") or {}).items()))
    if a:
        lines.append(
            f"- 认证状态：blocked={a.get('blocked')} effective_cred={a.get('effective_credential')} "
            f"stale_cred={a.get('stale_credentials', 0)} "
            f"login_gate={a.get('login_gate_responses', 0)} "
            f"auth_fail={a.get('auth_failures', 0)}")
    fs = cp.get("findings") or []
    if fs:
        lines.append("- 已有 finding：" + "；".join(
            f"#{x.get('id')} {x.get('severity')}/{x.get('verify_state')}/{x.get('impact_state')} {str(x.get('title') or '')[:60]}"
            for x in fs[:4]))
    else:
        lines.append("- 已有 finding：0（不要重复验证已被否定的随机 token/登录页差异）")
    if cp.get("source_first_blocks"):
        lines.append(f"- source-first 历史拦截：{cp['source_first_blocks']} 次（checklist 为空应 fail-open，不要再走源码死胡同）")
    if cp.get("replay_uncertain"):
        lines.append("- 未确认工具副作用：" + "；".join(
            f"{x.get('tool')}[{x.get('policy')}] {str(x.get('target') or '')[:50]}"
            for x in cp["replay_uncertain"][:3]) + "；unsafe 不得盲目重试")
    gaps = [g for g in (cp.get("gaps") or []) if g.get("title")]
    if gaps:
        lines.append("- 未完成目标/卡点：" + "；".join(g["title"][:70] for g in gaps[:3]))
    lines.append("- 公开情报/产物：先 web_search→web_fetch 查 CVE/POC/路由线索并标来源，"
                 "回目标验证；长 Base64/二进制由 Python payload_artifacts 构造，不让模型硬吐。")
    lines.append("- Oracle 纪律：随机 token/__hash__/登录门禁页差异不算漏洞；"
                 "baseline + 对照 + 重复后才写 finding。")
    return "\n".join(lines)[:max_chars]


__all__ = ["build", "render"]
