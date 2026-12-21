"""Generic exploitation capability ledger.

This is intentionally *not* a vulnerability tool: a capability is a power the
agent has obtained (holder / verb / object) with evidence and confidence, not
a scanner or a list of mandatory probe templates.  It stores capabilities as
ordinary exploration fact nodes with payload subtype=capability, so existing
graph/evidence/report code continues to work.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any


def _payload(n: dict[str, Any]) -> dict[str, Any]:
    p = n.get("payload") or {}
    if isinstance(p, str):
        with contextlib.suppress(Exception):
            p = json.loads(p)
    return p if isinstance(p, dict) else {}


async def states(store: Any, task_id: str) -> dict[int, str]:
    """Return capability-id -> held/required/closed for planner hard gates."""
    out: dict[int, str] = {}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, payload FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " ORDER BY id DESC LIMIT 300", (task_id,))
        for r in rows or []:
            p = _payload(dict(r))
            if str(p.get("subtype") or "") == "capability":
                out[int(r["id"])] = str(p.get("status") or "held")
    return out


async def render(store: Any, task_id: str) -> str:
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, summary, payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='fact' ORDER BY id DESC LIMIT 300", (task_id,))
        caps = []
        for r in rows or []:
            p = _payload(dict(r))
            if str(p.get("subtype") or "") != "capability":
                continue
            caps.append((r["id"], p))
            if len(caps) >= 12:
                break
        if not caps:
            return ""
        lines = ["## 能力账本（held=已取得；required=还缺；closed=已证明不可达）"]
        for nid, p in reversed(caps):
            proof = p.get("proving_ids") or p.get("traffic_refs") or []
            verified = "✓" if p.get("verified") else "未验证"
            lines.append(
                f"- #{nid} [{p.get('status') or 'held'}] {p.get('holder') or '?'} "
                f"{p.get('verb') or '?'} {p.get('object') or '?'}"
                f"（{verified}; evidence={str(p.get('evidence') or '')[:90]}）。")
            if proof:
                lines.append(f"  proving: {str(proof)[:160]}")
        lines.append("目标链只能消费 held+verified 的能力；required 是下一步要取得的；"
                     "closed 不得再消费。能力是攻击者已具备的 power，不是 scope 权限。")
        return "\n" + "\n".join(lines)
    return ""
