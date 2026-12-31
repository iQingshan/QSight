"""Verified-only cross-task experience gate (Phase 3).

Only tasks with at least one verified / impact-proven finding may write
reusable experience; unverified guesses and random-token diffs must not
become future knowledge.  Negative evidence stays in its own typed channel."""

from __future__ import annotations

import contextlib
from typing import Any


async def can_record(store: Any, task_id: str) -> tuple[bool, str]:
    n_verified = 0
    n_impact = 0
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COALESCE(SUM(CASE WHEN verify_state IN ('verified','impact-proven') "
            "OR impact_state IN ('impact-proven','proven') THEN 1 ELSE 0 END),0) n, "
            "COALESCE(SUM(CASE WHEN impact_state IN ('impact-proven','proven') THEN 1 ELSE 0 END),0) i "
            "FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'", (task_id,))
        n_verified = int((r or {"n": 0})["n"] or 0)
        n_impact = int((r or {"i": 0})["i"] or 0)
    if n_verified or n_impact:
        return True, f"verified={n_verified}, impact={n_impact}"
    return False, "only verified/impact-proven findings may enter reusable experience"


__all__ = ["can_record"]
