"""第三批补充：conversations / mcp-server / asset-intercept / task intercept rules / agent wrapup。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["misc3"])


class ConvIn(BaseModel):
    title: str = "新对话"
    task_id: str = ""


class MsgIn(BaseModel):
    content: str


class McpIn(BaseModel):
    name: str = ""
    url: str = ""
    transport: str = "http"
    token: str = ""


class TokenIn(BaseModel):
    name: str = ""
    scopes: list[str] = Field(default_factory=lambda: ["read"])


class RuleIn(BaseModel):
    pattern: str
    action: str = "deny"


# ---------------- conversations ----------------
@router.get("/conversations")
async def conversations(request: Request) -> dict:
    return {"items": await request.app.state.store.list_chat_sessions(limit=100)}


@router.post("/conversations")
async def new_conversation(body: ConvIn, request: Request) -> dict:
    return await request.app.state.store.create_chat_session(title=body.title, task_id=body.task_id)


@router.get("/conversations/{cid}/messages")
async def conv_messages(cid: str, request: Request) -> dict:
    return {"items": await request.app.state.store.list_chat_messages(cid)}


@router.post("/conversations/{cid}/messages")
async def conv_send(cid: str, body: MsgIn, request: Request) -> dict:
    mgr = request.app.state.manager
    return await mgr.chat(message=body.content, session_id=cid)


@router.patch("/conversations/{cid}")
async def patch_conversation(cid: str, body: dict, request: Request) -> dict:
    await request.app.state.store._exec(
        "UPDATE chat_sessions SET title=? WHERE id=?", (str(body.get("title", ""))[:120], cid))
    return {"ok": True}


@router.patch("/conversations/{cid}/profile")
async def conv_profile(cid: str, body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting(f"conv.profile.{cid}", body)
    return {"ok": True}


@router.post("/conversations/{cid}/stop")
async def conv_stop(cid: str, request: Request) -> dict:
    return await request.app.state.manager.stop_chat(cid)


@router.get("/conversations/{cid}/status")
async def conv_status(cid: str, request: Request) -> dict:
    return request.app.state.manager.chat_status(cid)


@router.delete("/conversations/{cid}")
async def conv_delete(cid: str, request: Request) -> dict:
    store = request.app.state.store
    await store._exec("DELETE FROM chat_messages WHERE session_id=?", (cid,))
    await store._exec("DELETE FROM chat_sessions WHERE id=?", (cid,))
    return {"ok": True}


@router.post("/conversations/delete/batch")
async def conv_delete_batch(body: dict, request: Request) -> dict:
    store = request.app.state.store
    ids = [str(i) for i in (body.get("ids") or [])]
    done = 0
    for cid in ids:
        await store._exec("DELETE FROM chat_messages WHERE session_id=?", (cid,))
        await store._exec("DELETE FROM chat_sessions WHERE id=?", (cid,))
        done += 1
    await store.audit("chat.delete.batch", {"count": done})
    return {"ok": True, "count": done}


# ---------------- mcp server ----------------
@router.get("/mcp-server/settings")
async def mcp_settings(request: Request) -> dict:
    return await request.app.state.store.get_setting("mcp.server", {"enabled": False, "allowlist": ""})


@router.put("/mcp-server/settings")
async def mcp_settings_put(body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting("mcp.server", body)
    return {"ok": True}


@router.get("/mcp-server/tokens")
async def mcp_tokens(request: Request) -> dict:
    return {"items": await request.app.state.store.get_setting("mcp.tokens", [])}


@router.post("/mcp-server/tokens")
async def mcp_token_new(body: TokenIn, request: Request) -> dict:
    import secrets

    store = request.app.state.store
    items = await store.get_setting("mcp.tokens", [])
    token = f"artex_mcp_{secrets.token_urlsafe(24)}"
    rec = {"id": len(items) + 1, "name": body.name, "scopes": body.scopes, "revoked": False}
    items.append({**rec, "token": token})
    await store.set_setting("mcp.tokens", items)
    await store.audit("mcp.token.create", {"name": body.name, "scopes": body.scopes})
    return {**rec, "token": token, "shown_once": True}


@router.delete("/mcp-server/tokens/{tid}")
async def mcp_token_del(tid: int, request: Request) -> dict:
    store = request.app.state.store
    items = [t for t in await store.get_setting("mcp.tokens", []) if t.get("id") != tid]
    await store.set_setting("mcp.tokens", items)
    return {"ok": True}


@router.post("/mcp-server/tokens/{tid}/revoke")
async def mcp_token_revoke(tid: int, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("mcp.tokens", [])
    for t in items:
        if t.get("id") == tid:
            t["revoked"] = True
    await store.set_setting("mcp.tokens", items)
    return {"ok": True}


@router.get("/mcp-server/audit")
async def mcp_audit(request: Request) -> dict:
    rows = await request.app.state.store.list_audit(limit=200)
    return {"items": [r for r in rows if str(r["action"]).startswith("mcp.")]}


# ---------------- asset intercept rules ----------------
@router.get("/asset-intercept/rules")
async def asset_rules(request: Request) -> dict:
    return {"items": await request.app.state.store.get_setting("asset.intercept.rules", [])}


@router.post("/asset-intercept/rules")
async def asset_rule_add(body: RuleIn, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("asset.intercept.rules", [])
    rec = {"id": len(items) + 1, **body.model_dump(), "enabled": True}
    items.append(rec)
    await store.set_setting("asset.intercept.rules", items)
    return rec


@router.put("/asset-intercept/rules/{rid}")
async def asset_rule_put(rid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("asset.intercept.rules", [])
    for r in items:
        if r.get("id") == rid:
            r.update(body)
    await store.set_setting("asset.intercept.rules", items)
    return {"ok": True}


@router.delete("/asset-intercept/rules/{rid}")
async def asset_rule_del(rid: int, request: Request) -> dict:
    store = request.app.state.store
    items = [r for r in await store.get_setting("asset.intercept.rules", []) if r.get("id") != rid]
    await store.set_setting("asset.intercept.rules", items)
    return {"ok": True}


@router.post("/asset-intercept/rules/{rid}/toggle")
async def asset_rule_toggle(rid: int, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("asset.intercept.rules", [])
    for r in items:
        if r.get("id") == rid:
            r["enabled"] = not r.get("enabled", True)
    await store.set_setting("asset.intercept.rules", items)
    return {"ok": True}


# ---------------- task intercept rules ----------------
@router.get("/tasks/{task_id}/intercept-rules")
async def task_rules(task_id: str, request: Request) -> dict:
    return {"items": await request.app.state.store.get_setting(f"task.rules.{task_id}", [])}


@router.post("/tasks/{task_id}/intercept-rules")
async def task_rule_add(task_id: str, body: RuleIn, request: Request) -> dict:
    store = request.app.state.store
    key = f"task.rules.{task_id}"
    items = await store.get_setting(key, [])
    rec = {"id": len(items) + 1, **body.model_dump(), "enabled": True}
    items.append(rec)
    await store.set_setting(key, items)
    return rec


@router.put("/tasks/{task_id}/intercept-rules/{rid}")
async def task_rule_put(task_id: str, rid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    key = f"task.rules.{task_id}"
    items = await store.get_setting(key, [])
    for r in items:
        if r.get("id") == rid:
            r.update(body)
    await store.set_setting(key, items)
    return {"ok": True}


@router.delete("/tasks/{task_id}/intercept-rules/{rid}")
async def task_rule_del(task_id: str, rid: int, request: Request) -> dict:
    store = request.app.state.store
    key = f"task.rules.{task_id}"
    items = [r for r in await store.get_setting(key, []) if r.get("id") != rid]
    await store.set_setting(key, items)
    return {"ok": True}


@router.post("/tasks/{task_id}/intercept-rules/{rid}/toggle")
async def task_rule_toggle(task_id: str, rid: int, request: Request) -> dict:
    store = request.app.state.store
    key = f"task.rules.{task_id}"
    items = await store.get_setting(key, [])
    for r in items:
        if r.get("id") == rid:
            r["enabled"] = not r.get("enabled", True)
    await store.set_setting(key, items)
    return {"ok": True}


# ---------------- agent wrapup ----------------
@router.get("/agents/{key}/wrapup")
async def get_wrapup(key: str, request: Request) -> dict:
    return await request.app.state.store.get_setting(f"agent.wrapup.{key}", {"prompt": "", "enabled": True})


@router.put("/agents/{key}/wrapup")
async def put_wrapup(key: str, body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting(f"agent.wrapup.{key}", body)
    return {"ok": True}


@router.post("/agents/{key}/wrapup/reset")
async def reset_wrapup(key: str, request: Request) -> dict:
    await request.app.state.store.set_setting(f"agent.wrapup.{key}", {"prompt": "", "enabled": True})
    return {"ok": True}


@router.get("/agents/{key}/wrapup/task-timeout")
async def get_timeout(key: str, request: Request) -> dict:
    return await request.app.state.store.get_setting(f"agent.timeout.{key}", {"seconds": 3600})


@router.put("/agents/{key}/wrapup/task-timeout")
async def put_timeout(key: str, body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting(f"agent.timeout.{key}", body)
    return {"ok": True}


@router.post("/agents/{key}/wrapup/task-timeout/reset")
async def reset_timeout(key: str, request: Request) -> dict:
    await request.app.state.store.set_setting(f"agent.timeout.{key}", {"seconds": 3600})
    return {"ok": True}
