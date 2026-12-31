"""One-shot cleanup of legacy auto-generated chain/follow-up artifacts.

LLM-led campaign mode no longer injects hardcoded chain goals/follow-up
scripts.  This helper removes *unfinished* legacy chain intents/goals from a
running task so the planner can replan from the world model without old
chain#xxx work crowding the queue.  It never deletes findings/evidence/facts;
only pending intents are cancelled and legacy goals are closed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from pathlib import Path
from typing import Any

_CHAIN_SUM_RE = re.compile(
    r"chain#\d+|漏洞→影响验证剧本|推进链\s+chain#|按剧本|目标链\s+g_[0-9a-f]+", re.I)
_CHAIN_KEYS = ("chain_key", "chain_template", "chain_finding_ids", "chain_expected_proof",
               "chain_impact", "chain_preconditions", "followup_key", "followup_kind",
               "followup_of")


def _payload(raw: Any) -> dict[str, Any]:
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


async def cleanup_task(store: Any, task_id: str) -> dict[str, Any]:
    tid = str(task_id or "")
    from qsight.core import goal_engine as ge
    from qsight.core import exploit_builder as eb

    out: dict[str, Any] = {"task_id": tid, "closed_goals": [], "cancelled_intents": [],
                           "mainline_closed": "", "errors": []}
    goals = []
    with contextlib.suppress(Exception):
        goals = list(await ge.goals(store, tid) or [])
    chain_goals = []
    for g in goals:
        if not isinstance(g, dict):
            continue
        if (str(g.get("goal_kind") or "") in ("followup", "candidate", "finding")
                or any(g.get(k) for k in ("chain_key", "chain_template", "followup_key", "followup_kind"))):
            chain_goals.append(g)
    chain_goal_ids = {str(g.get("id") or "") for g in chain_goals}
    for g in chain_goals:
        gid = str(g.get("id") or "")
        if not gid or str(g.get("state") or "") in ("closed", "done", "blocked"):
            continue
        with contextlib.suppress(Exception):
            await ge.update_goal(store, tid, gid, state="closed",
                                 note="legacy chain disabled — cleaned for LLM-led campaign")
            out["closed_goals"].append(gid)
    rows = []
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='intent' AND state IN ('open','running','paused')", (tid,)) or [])
    for r in rows:
        iid = int(r["id"] or 0)
        p = _payload(r["payload"])
        summary = str(r["summary"] or "")
        gid = str(p.get("goal_id") or p.get("p_goal_id") or "")
        is_chain = bool(_CHAIN_SUM_RE.search(summary))
        is_chain = is_chain or any(str(k) in p and p.get(k) for k in _CHAIN_KEYS)
        if gid and gid in chain_goal_ids:
            is_chain = True
        # Old goal-dispatch intents for follow-up goals often carry followup_of.
        if not is_chain and str(r["state"]) == "paused" and str(p.get("paused_by") or "") in (
                "mainline_gate", "mainline_closed"):
            # Only cancel paused chain-like summaries; generic steps stay.
            if "chain" in summary.lower() or "影响验证剧本" in summary:
                is_chain = True
        if not is_chain:
            continue
        p.update({"cancelled_reason": "legacy_chain_disabled",
                  "paused_by": "legacy_chain_disabled",
                  "cancelled_at": __import__("datetime").datetime.now(
                      __import__("datetime").timezone.utc).isoformat()})
        with contextlib.suppress(Exception):
            await store.update_node(
                iid, state="cancelled", payload=p,
                detail="旧 chain/followup 自动生成入口已禁用；由世界模型重新规划")
            out["cancelled_intents"].append(iid)
    # Close active mainline bound to cleaned chain work so planner can rebuild.
    with contextlib.suppress(Exception):
        await store._exec(
            "UPDATE exploration_nodes SET state='closed', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
            " WHERE task_id=? AND kind='chain' AND state IN ('open','running')", (tid,))
    with contextlib.suppress(Exception):
        ml = await eb.get_mainline(store, tid)
        if ml and str(ml.get("status") or "") == "active":
            await eb.close_mainline(
                store, tid, reason="legacy chain cleanup — replan from world model",
                outcome="replanned")
            out["mainline_closed"] = str(ml.get("id") or "")
    with contextlib.suppress(Exception):
        await store.add_activity(
            tid, 0, 0, "system", "旧 Chain 历史清理",
            f"关闭旧 followup goal {len(out['closed_goals'])} 个；取消旧 chain 意图 "
            f"{len(out['cancelled_intents'])} 条；旧主线 {out['mainline_closed'] or '—'} 已关闭；"
            "保留全部 finding/证据/事实，交由世界模型重新规划。", kind="system")
        await store.audit("legacy_chain.cleanup", out)
    return out


async def _main_async(db: str, task_id: str) -> None:
    from qsight.db.store import Store
    st = Store(Path(db))
    for a in ("init", "initialize", "open"):
        fn = getattr(st, a, None)
        if fn:
            with contextlib.suppress(Exception):
                await fn()
                break
    out = await cleanup_task(st, task_id)
    print(json.dumps(out, ensure_ascii=False, indent=2))


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", required=True)
    ap.add_argument("--db", default="data/qsight.db")
    a = ap.parse_args()
    asyncio.run(_main_async(a.db, a.task))


if __name__ == "__main__":
    main()


__all__ = ["cleanup_task", "main"]
