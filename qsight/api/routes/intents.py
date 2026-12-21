"""意图级控制：steer（中途纠偏）/ kill（终止单条意图）。"""

from __future__ import annotations

from fastapi import APIRouter, Request

from qsight.api.schemas import SteerRequest

router = APIRouter(prefix="/api/tasks", tags=["intents"])


@router.post("/{task_id}/intents/{intent_id}/steer")
async def steer(task_id: str, intent_id: int, body: SteerRequest, request: Request) -> dict:
    ok = await request.app.state.manager.steer(task_id, intent_id, body.message)
    return {"ok": ok, "intent_id": intent_id}


@router.post("/{task_id}/intents/{intent_id}/kill")
async def kill(task_id: str, intent_id: int, request: Request) -> dict:
    ok = await request.app.state.manager.kill_intent(task_id, intent_id)
    return {"ok": ok, "intent_id": intent_id}
