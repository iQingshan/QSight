"""拦截/审批路由（对齐 ARTEX /api/intercept/*）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/intercept", tags=["intercept"])


class RuleIn(BaseModel):
    pattern: str = Field(min_length=1)
    action: str = "deny"
    scope: str = "global"
    note: str = ""


class RulePatch(BaseModel):
    pattern: str | None = None
    action: str | None = None
    scope: str | None = None
    enabled: bool | None = None
    note: str | None = None


class JudgeIn(BaseModel):
    enabled: bool = True
    model: str = ""
    prompt: str = ""


class ToolCfgIn(BaseModel):
    require_approval: list[str] = Field(default_factory=list)
    auto_allow: list[str] = Field(default_factory=list)


@router.get("/rules")
async def rules(request: Request) -> dict:
    return {"items": await request.app.state.store.list_intercept_rules()}


@router.post("/rules")
async def add_rule(body: RuleIn, request: Request) -> dict:
    return await request.app.state.store.add_intercept_rule(body.pattern, body.action, body.scope, body.note)


@router.put("/rules/{rid}")
async def put_rule(rid: int, body: RulePatch, request: Request) -> dict:
    await request.app.state.store.update_intercept_rule(
        rid, **{k: v for k, v in body.model_dump().items() if v is not None})
    return {"ok": True}


@router.delete("/rules/{rid}")
async def del_rule(rid: int, request: Request) -> dict:
    await request.app.state.store.delete_intercept_rule(rid)
    return {"ok": True}


@router.post("/rules/{rid}/toggle")
async def toggle_rule(rid: int, request: Request) -> dict:
    rows = await request.app.state.store.list_intercept_rules()
    cur = next((r for r in rows if r["id"] == rid), None)
    if cur:
        await request.app.state.store.update_intercept_rule(rid, enabled=not cur["enabled"])
    return {"ok": True, "enabled": not (cur or {}).get("enabled", False)}


@router.get("/pending")
async def pending(request: Request, task_id: str | None = None) -> dict:
    return {"items": await request.app.state.store.list_approvals(status="pending", task_id=task_id)}


@router.get("/pending/summary")
async def pending_summary(request: Request) -> dict:
    items = await request.app.state.store.list_approvals(status="pending", limit=500)
    return {"count": len(items), "task_ids": sorted({i["task_id"] for i in items})}


@router.get("/pending/{pid}")
async def pending_one(pid: int, request: Request) -> dict:
    return await request.app.state.store.get_approval(pid)


@router.post("/pending/{pid}/decide")
async def decide(pid: int, body: dict, request: Request) -> dict:
    return await request.app.state.manager.resolve_approval(pid, body)


@router.get("/history")
async def history(request: Request, limit: int = 100) -> dict:
    rows = await request.app.state.store.list_approvals(limit=limit)
    return {"items": [r for r in rows if r["status"] != "pending"]}


@router.get("/history/{pid}")
async def history_one(pid: int, request: Request) -> dict:
    return await request.app.state.store.get_approval(pid)


@router.get("/history/{pid}/execution")
async def history_exec(pid: int, request: Request) -> dict:
    return {"approval_id": pid, "note": "命令执行输出记录在 activity（v0.6 起可按 approval 关联）"}


@router.get("/task/{task_id}")
async def task_intercept(task_id: str, request: Request) -> dict:
    return {"items": await request.app.state.store.list_approvals(task_id=task_id, limit=200)}


@router.get("/judge")
async def get_judge(request: Request) -> dict:
    return await request.app.state.store.get_setting("intercept.judge", {"enabled": False, "model": ""})


@router.put("/judge")
async def put_judge(body: JudgeIn, request: Request) -> dict:
    await request.app.state.store.set_setting("intercept.judge", body.model_dump())
    return {"ok": True}


@router.get("/tool-config")
async def get_tool_cfg(request: Request) -> dict:
    return await request.app.state.store.get_setting("intercept.tools", {"require_approval": [], "auto_allow": []})


@router.put("/tool-config")
async def put_tool_cfg(body: ToolCfgIn, request: Request) -> dict:
    await request.app.state.store.set_setting("intercept.tools", body.model_dump())
    return {"ok": True}


class JudgeEvalIn(BaseModel):
    command: str
    reason: str = ""


@router.post("/judge/evaluate")
async def judge_evaluate(body: JudgeEvalIn, request: Request) -> dict:
    """用当前 judge 配置评估一条命令（不执行、不落审批）。"""
    from qsight.intercept.judge import judge_command, risk_score
    score, reasons = risk_score(body.command)
    result = await judge_command(request.app.state.store, request.app.state.settings,
                                 body.command, body.reason)
    return {"command": body.command, "score": score, "reasons": reasons, "verdict": result}
