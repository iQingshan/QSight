"""Read-only capability metrics endpoint (qsight.core.capability_metrics)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from qsight.core import capability_metrics

router = APIRouter(prefix="/api/metrics", tags=["metrics"])


@router.get("/capabilities")
async def capabilities_metrics(request: Request, task_id: str = "",
                               limit_tasks: int = 200) -> dict:
    """Evidence/capability quality metrics aggregated from the Store.

    Optional ``task_id`` restricts the result to one task.  The endpoint is
    strictly read-only and never creates tables or changes task state.
    """
    return await capability_metrics.overview(
        request.app.state.store,
        limit_tasks=max(1, min(int(limit_tasks or 200), 500)),
        task_id=task_id or None,
    )
