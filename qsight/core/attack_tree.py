"""攻击树 / 状态机（docs/257 P1-1）。

为什么需要：复杂/组合漏洞不是"找到某个洞"就结束，而是
「当前状态（身份/会话/数据/权限）→ 动作 → 新状态 → ... → 目标」。
以前的上下文里只有零散 facts/意图；worker 倾向重复"卡在 admin"。
这里把已存在的 structures 合成一个紧凑的状态机视图（不新增存储）：
  * goals（open/proven）
  * findings（severity/verify_state）
  * chains（state、已完成/总步骤、blocked_on）
注入 planner 与利用型 worker，作为"从 open 且前置满足的分支挑下一步"的依据。
"""

from __future__ import annotations

import contextlib
import json
from typing import Any

#: 快照去重（内存级；重启后最多多写一次）
_LAST: dict[str, str] = {}


def _pl(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


async def render(store: Any, task_id: str, *, limit: int = 6) -> str:
    goals: list[dict] = []
    findings: list[dict] = []
    chains: list[dict] = []
    with contextlib.suppress(Exception):
        goals = await store._fetchall(
            "SELECT state, summary FROM exploration_nodes WHERE task_id=? AND kind='goal'"
            " ORDER BY id LIMIT 8", (task_id,))
    with contextlib.suppress(Exception):
        findings = await store.list_findings(task_id, limit=10)
    with contextlib.suppress(Exception):
        chains = await store._fetchall(
            "SELECT id, state, summary, payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='chain' ORDER BY id DESC LIMIT 10", (task_id,))
    if not goals and not findings and not chains:
        return ""
    lines = ["## 攻击树 / 状态机（挑“前置已满足”的 open 分支；别重复 blocked 分支）"]
    if goals:
        lines.append("- 目标：" + "；".join(
            f"[{g['state']}] {str(g['summary'] or '')[:50]}" for g in goals[:5]))
    ch_by_fid: dict[int, list[dict]] = {}
    for c in chains:
        p = _pl(c.get("payload"))
        fid = int(p.get("finding_id") or 0)
        if fid:
            ch_by_fid.setdefault(fid, []).append(c)
    if findings:
        lines.append("- 发现→链：")
        for f in findings[: limit]:
            sev = str(f.get("severity") or "")
            vs = str(f.get("verify_state") or "candidate")
            if sev not in ("critical", "high", "medium"):
                continue
            cs = ch_by_fid.get(int(f.get("id") or 0)) or []
            cdesc = ""
            if cs:
                parts = []
                for c in cs[:2]:
                    p = _pl(c.get("payload"))
                    steps = p.get("steps") or []
                    done = sum(1 for s in steps if str(s.get("state") or "") == "done")
                    opn = next((str(s.get("do") or "")[:50] for s in steps
                                if str(s.get("state") or "") != "done"), "")
                    parts.append(
                        f"chain#{c.get('id')}[{c.get('state')} {done}/{len(steps)}]"
                        + (f" 下一跳：{opn}" if opn else "")
                        + (f" 卡点：{str(p.get('blocked_on') or '')[:40]}"
                           if p.get("blocked_on") else ""))
                cdesc = " → " + "；".join(parts)
            lines.append(
                f"  - #{f.get('id')} [{sev}/{vs}] {str(f.get('title') or '')[:56]}{cdesc}")
    else:
        lines.append("- 发现：暂无高/中价值 finding（先补覆盖与证据，不要空转“取目标物”）")
    orphan = [c for c in chains if int(_pl(c.get("payload")).get("finding_id") or 0) not in
              {int(f.get("id") or 0) for f in findings}]
    if orphan:
        lines.append("- 其它链：" + "；".join(
            f"chain#{c.get('id')}[{c.get('state')}] {str(c.get('summary') or '')[:50]}"
            for c in orphan[:3]))
    text = "\n".join(lines)
    # docs/257 P1-1：持久化快照（只在变化时写，避免每次注入都写库）
    with contextlib.suppress(Exception):
        from qsight.core import state_keys as _sk

        key = _sk.task_key("attack_tree", task_id)
        if _LAST.get(task_id) != text:
            await store.set_setting(key, text[:12000])
            _LAST[task_id] = text
    return text
