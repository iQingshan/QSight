"""Task-level tiered autonomy API (operator-managed standing grants)."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from qsight.core import autonomy as _aut
from qsight.core import safety_fence as _sf

router = APIRouter(prefix="/api/tasks", tags=["autonomy"])


class StandingGrantIn(BaseModel):
    tool: str = Field(min_length=1, description="明确工具名（不能是 *）")
    action: str = Field(min_length=1, description="明确安全动作分类（不能是 *）")
    target: str = Field(min_length=1, description="明确目标（METHOD URL / bash:<hash>，不能是 *）")
    method: str = ""
    object_ids: list[str] = Field(default_factory=list)
    max_actions: int = Field(default=1, ge=1, le=200)
    ttl_s: int = Field(default=600, ge=1, le=86400)
    allow_mass: bool = False
    note: str = ""


class AutonomyProfileIn(BaseModel):
    mode: Literal["observe", "guarded", "bounded", "delegated"] = "guarded"
    standing_grants: list[StandingGrantIn] = Field(default_factory=list)
    note: str = ""


@router.get("/{task_id}/autonomy")
async def get_autonomy(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    settings = getattr(request.app.state, "settings", None)
    profile = await _aut.get_profile(store, task_id, settings=settings)
    card = await _aut.scorecard(store, task_id, settings=settings)
    brief = await _aut.strategy_brief(store, task_id, settings=settings)
    return {"ok": True, "profile": profile, "scorecard": card, "brief": brief}


@router.post("/{task_id}/autonomy")
async def set_autonomy(task_id: str, body: AutonomyProfileIn, request: Request) -> dict:
    store = request.app.state.store
    await store.get_task(task_id)
    settings = getattr(request.app.state, "settings", None)
    try:
        profile = await _aut.set_profile(
            store, task_id, mode=body.mode,
            standing_grants=[g.model_dump() for g in body.standing_grants],
            actor="operator", note=body.note, settings=settings,
            limits=_sf.SafetyLimits.from_settings(settings),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    card = await _aut.scorecard(store, task_id, settings=settings)
    brief = await _aut.strategy_brief(store, task_id, settings=settings)
    return {"ok": True, "profile": profile, "scorecard": card, "brief": brief}
