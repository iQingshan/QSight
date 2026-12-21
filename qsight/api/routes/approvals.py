"""审批端点：待审批列表 + 决策（恢复被 interrupt 的 worker）。"""

from __future__ import annotations

from fastapi import APIRouter, Request

from qsight.api.schemas import DecisionRequest

router = APIRouter(prefix="/api/approvals", tags=["approvals"])


@router.get("")
async def list_approvals(request: Request, status: str | None = None, task_id: str | None = None,
                         limit: int = 100) -> dict:
    items = await request.app.state.store.list_approvals(status=status, task_id=task_id, limit=limit)
    return {"items": items, "total": len(items)}


@router.get("/{approval_id}")
async def get_approval(approval_id: int, request: Request) -> dict:
    return await request.app.state.store.get_approval(approval_id)


@router.post("/{approval_id}/decide")
async def decide(approval_id: int, body: DecisionRequest, request: Request) -> dict:
    return await request.app.state.manager.resolve_approval(approval_id, body.model_dump())
