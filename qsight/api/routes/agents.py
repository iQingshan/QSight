"""Agent 角色配置端点。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from qsight.core.agents import builtin_prompt, get_default
from qsight.core.terminal import NotFound

router = APIRouter(prefix="/api/agents", tags=["agents"])


class AgentUpdate(BaseModel):
    name: str | None = None
    role: str | None = None
    prompt: str | None = None
    tools: list[str] | None = None
    llm_profile: str | None = None
    max_steps: int | None = Field(default=None, ge=1, le=100)
    temperature: float | None = Field(default=None, ge=0, le=2)
    enabled: bool | None = None


@router.get("")
async def list_agents(request: Request) -> dict:
    items = await request.app.state.store.list_agents()
    for a in items:
        a["builtin_prompt"] = builtin_prompt(a["key"])
    return {"items": items}


@router.get("/{key}")
async def get_agent(key: str, request: Request) -> dict:
    row = await request.app.state.store.get_agent(key)
    if not row:
        raise NotFound(f"agent {key} 不存在")
    row["builtin_prompt"] = builtin_prompt(key)
    return row


@router.post("")
async def create_agent(request: Request) -> dict:
    """新建自定义角色（key 不冲突时）。"""
    store = request.app.state.store
    body = await request.json()
    key = str(body.get("key") or "").strip()
    if not key:
        return {"ok": False, "error": "需要 key"}
    if await store.get_agent(key):
        return {"ok": False, "error": f"角色 {key} 已存在"}
    rec = await store.upsert_agent(
        key=key,
        name=str(body.get("name") or key),
        role=str(body.get("role") or key),
        prompt=str(body.get("prompt") or ""),
        tools=list(body.get("tools") or []),
        llm_profile=str(body.get("llm_profile") or ""),
        max_steps=int(body.get("max_steps") or 12),
        temperature=float(body.get("temperature") or 0.2),
        enabled=bool(body.get("enabled", True)),
    )
    await store.audit("agent.create", {"key": key})
    return rec


@router.put("/{key}")
async def update_agent(key: str, body: AgentUpdate, request: Request) -> dict:
    store = request.app.state.store
    cur = await store.get_agent(key)
    if not cur:
        raise NotFound(f"agent {key} 不存在")
    merged = {**cur, **{k: v for k, v in body.model_dump().items() if v is not None}}
    rec = await store.upsert_agent(
        key=key, name=merged["name"], role=merged["role"], prompt=merged.get("prompt", ""),
        tools=merged.get("tools") or [], llm_profile=merged.get("llm_profile", ""),
        max_steps=int(merged.get("max_steps", 20)), temperature=float(merged.get("temperature", 0.2)),
        enabled=bool(merged.get("enabled", True)),
    )
    await store.audit("agent.update", {"key": key, "tools": rec["tools"], "max_steps": rec["max_steps"]})
    return rec


@router.post("/{key}/reset")
async def reset_agent(key: str, request: Request) -> dict:
    store = request.app.state.store
    d = get_default(key)
    rec = await store.upsert_agent(key=d.key, name=d.name, role=d.role, prompt=d.prompt,
                                   tools=d.tools, llm_profile=d.llm_profile,
                                   max_steps=d.max_steps, temperature=d.temperature,
                                   enabled=d.enabled)
    await store.audit("agent.reset", {"key": key})
    return rec


class PromptBody(BaseModel):
    prompt: str = ""


class PreviewBody(BaseModel):
    prompt: str = ""
    vars: dict = Field(default_factory=dict)


VARS = {
    "planner": ["Goal", "Scope", "Overview", "MaxIntents"],
    "worker": ["Intent", "Assets", "Prior", "Constraints", "MaxSteps"],
    "goals": ["Engagement", "Scope"],
    "chat": ["TaskId", "Context"],
    "researcher": ["Query", "TopK"],
}


@router.get("/{key}/prompts")
async def get_prompts(key: str, request: Request) -> dict:
    row = await request.app.state.store.get_agent(key)
    if not row:
        raise NotFound(f"agent {key} 不存在")
    return {"prompt": row.get("prompt", ""), "builtin": builtin_prompt(key),
            "variables": VARS.get(key, [])}


@router.put("/{key}/prompt")
async def put_prompt(key: str, body: PromptBody, request: Request) -> dict:
    store = request.app.state.store
    row = await store.get_agent(key)
    if not row:
        raise NotFound(f"agent {key} 不存在")
    rec = await store.upsert_agent(key=key, name=row["name"], role=row["role"], prompt=body.prompt,
                                   tools=row["tools"], llm_profile=row.get("llm_profile", ""),
                                   max_steps=row["max_steps"], temperature=row["temperature"],
                                   enabled=row["enabled"])
    await store.audit("agent.prompt", {"key": key, "length": len(body.prompt)})
    return {"ok": True, "prompt": rec["prompt"]}


@router.post("/{key}/prompt/preview")
async def preview_prompt(key: str, body: PreviewBody, request: Request) -> dict:
    from qsight.prompts.renderer import render_system
    sample = {
        "goal": "对 example.com 做入口侦察", "scope": "example.com", "overview": "## 资产\n- #1 service:http://example.com",
        "max_intents": 3, "intent": "#1 入口侦察", "assets": "service:http://example.com", "prior": "（暂无）",
        "constraints": "（无）", "max_steps": 20, "engagement": "侦察 example.com",
    }
    try:
        out = render_system(key, {**sample, **body.vars}, override=body.prompt or None)
        return {"ok": True, "prompt": out}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


@router.post("/{key}/prompt/reset")
async def reset_prompt(key: str, request: Request) -> dict:
    store = request.app.state.store
    row = await store.get_agent(key)
    if not row:
        raise NotFound(f"agent {key} 不存在")
    await store.upsert_agent(key=key, name=row["name"], role=row["role"], prompt="",
                             tools=row["tools"], llm_profile=row.get("llm_profile", ""),
                             max_steps=row["max_steps"], temperature=row["temperature"],
                             enabled=row["enabled"])
    return {"ok": True, "builtin": builtin_prompt(key)}


@router.get("/{key}/variables")
async def variables(key: str) -> dict:
    return {"items": VARS.get(key, [])}


@router.put("/{key}/config")
async def put_config(key: str, body: AgentUpdate, request: Request) -> dict:
    return await update_agent(key, body, request)


@router.get("/{key}/triggers")
async def triggers(key: str, request: Request) -> dict:
    return {"items": []}


@router.post("/{key}/triggers")
async def add_trigger(key: str, request: Request) -> dict:
    return {"ok": True, "note": "触发器调度在 v0.6 提供"}


@router.get("/{key}/visibility")
async def visibility(key: str) -> dict:
    return {"agent": key, "visible": True}


@router.put("/{key}/visibility")
async def put_visibility(key: str) -> dict:
    return {"ok": True}
