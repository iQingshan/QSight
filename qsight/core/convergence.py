"""Convergence check: at least one goal proven; others done/give-up; no new gain."""

from __future__ import annotations

import contextlib
from typing import Any


async def assess(store: Any, task_id: str) -> dict[str, Any]:
    out = {"should_stop": False, "proven_goals": 0, "open_goals": 0,
           "open_intents": 0, "running_intents": 0, "reason": ""}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,state FROM exploration_nodes WHERE task_id=? AND kind='goal'", (task_id,))
        states = [str(r["state"] or "") for r in rows or []]
        out["proven_goals"] = sum(1 for s in states if s == "proven")
        out["open_goals"] = sum(1 for s in states if s in ("open", "active"))
        r = await store._fetchone(
            "SELECT COALESCE(SUM(CASE WHEN state IN ('open','paused') THEN 1 ELSE 0 END),0) o,"
            " COALESCE(SUM(CASE WHEN state='running' THEN 1 ELSE 0 END),0) r "
            "FROM exploration_nodes WHERE task_id=? AND kind='intent'", (task_id,))
        out["open_intents"] = int((r or {"o": 0})["o"] or 0)
        out["running_intents"] = int((r or {"r": 0})["r"] or 0)
        out["should_stop"] = bool(out["proven_goals"] > 0 and out["open_intents"] == 0
                                  and out["running_intents"] == 0)
        out["reason"] = ("at least one goal proven and no active intents" if out["should_stop"]
                         else "active exploration or no proven goal yet")
    return out


def render(cp: dict[str, Any]) -> str:
    if not cp:
        return ""
    return ("- 收敛检查：" + f"proven_goals={cp.get('proven_goals', 0)} / "
            f"open_goals={cp.get('open_goals', 0)} / "
            f"open_intents={cp.get('open_intents', 0)} / running={cp.get('running_intents', 0)}"
            + ("；满足自动收敛条件" if cp.get("should_stop") else ""))


__all__ = ["assess", "render"]
