"""Task title normalization and uniqueness.

The title is the first thing an operator uses to tell tasks apart.  Multiple
tasks created from the same template used to share one title (the template
also overwrote any manually typed title), so the list became ambiguous.

Uniqueness belongs at the storage boundary: API, chat tools, benchmark runner
and target sharding all create tasks through ``Store.create_task``.  This
module keeps the rule pure and testable.
"""

from __future__ import annotations

import re
from typing import Iterable

MAX_TITLE_LEN = 200
DEFAULT_TITLE = "未命名任务"


def normalize_title(title: object, *, goal: object = "", fallback: str = DEFAULT_TITLE) -> str:
    """Collapse whitespace and fall back to the goal when the title is empty."""
    text = re.sub(r"\s+", " ", str(title or "")).strip()
    if not text:
        goal_text = re.sub(r"\s+", " ", str(goal or "")).strip()
        text = goal_text[:60].rstrip() or fallback
    return text[:MAX_TITLE_LEN]


def unique_title(base: object, existing: Iterable[object], *, goal: object = "",
                 fallback: str = DEFAULT_TITLE, max_len: int = MAX_TITLE_LEN) -> str:
    """Return ``base`` or ``base · 2`` / ``base · 3`` ... not already used.

    Existing duplicates are left untouched (old databases may already contain
    them); only newly created/renamed titles are guaranteed unique.  Callers
    that race on task creation must call this while holding the write lock.
    """
    wanted = normalize_title(base, goal=goal, fallback=fallback)
    used = {str(t) for t in existing if t is not None and str(t) != ""}
    if wanted not in used:
        return wanted
    limit = max(1, int(max_len or MAX_TITLE_LEN))
    n = 2
    while True:
        suffix = f" · {n}"
        head = wanted[:max(1, limit - len(suffix))].rstrip()
        candidate = f"{head}{suffix}"
        if candidate not in used:
            return candidate
        n += 1


__all__ = ["DEFAULT_TITLE", "MAX_TITLE_LEN", "normalize_title", "unique_title"]
