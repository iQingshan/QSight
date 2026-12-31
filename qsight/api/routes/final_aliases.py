"""收尾路由：把 ARTEX 剩余 35 条补齐（能真实实现的实现，需外部依赖的标注）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["final"])


class GoalsIn(BaseModel):
    goals: list[str] = Field(default_factory=list)


class LlmIn(BaseModel):
    chain: list[str] = Field(default_factory=list)


class CustomToolIn(BaseModel):
    key: str
    description: str = ""
    url: str = ""
    method: str = "GET"


# ---------- findings ----------
@router.delete("/exploration/findings")
async def clear_findings(request: Request, task_id: str) -> dict:
    await request.app.state.store._exec("DELETE FROM findings WHERE task_id=?", (task_id,))
    return {"ok": True}


@router.delete("/exploration/findings/{fid:int}")
async def delete_finding(fid: int, request: Request) -> dict:
    await request.app.state.store._exec("DELETE FROM findings WHERE id=?", (fid,))
    return {"ok": True}


@router.patch("/exploration/findings/{fid:int}")
async def patch_finding(fid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    for k in ("status", "severity", "title"):
        if body.get(k):
            await store._exec(f"UPDATE findings SET {k}=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') WHERE id=?",
                              (body[k], fid))
    return {"ok": True}


# ---------- llm ----------
@router.delete("/llm/profiles/{pid:int}")
async def del_profile(pid: int, request: Request) -> dict:
    await request.app.state.store._exec("DELETE FROM llm_profiles WHERE id=?", (pid,))
    return {"ok": True}


@router.delete("/llm/records")
async def clear_records(request: Request) -> dict:
    await request.app.state.store.audit("llm.records.clear", {})
    return {"ok": True, "note": "当前未持久化 LLM 原文，故无需清理"}


# ---------- tasks 子资源 ----------
@router.delete("/tasks/{task_id}/constraints/{cid:int}")
async def del_constraint(task_id: str, cid: int, request: Request) -> dict:
    await request.app.state.store._exec("DELETE FROM task_constraints WHERE id=? AND task_id=?",
                                        (cid, task_id))
    return {"ok": True}


@router.patch("/tasks/{task_id}/constraints/{cid:int}")
async def patch_constraint(task_id: str, cid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    for k in ("kind", "pattern", "note"):
        if body.get(k):
            await store._exec(f"UPDATE task_constraints SET {k}=? WHERE id=? AND task_id=?",
                              (body[k], cid, task_id))
    return {"ok": True}


@router.delete("/tasks/{task_id}/goals/{gid:int}")
async def del_goal(task_id: str, gid: int, request: Request) -> dict:
    await request.app.state.store._exec(
        "DELETE FROM exploration_nodes WHERE id=? AND task_id=? AND kind='goal'", (gid, task_id))
    return {"ok": True}


@router.patch("/tasks/{task_id}/goals/{gid:int}")
async def patch_goal(task_id: str, gid: int, body: dict, request: Request) -> dict:
    if body.get("text"):
        await request.app.state.store.update_node(gid, summary=str(body["text"])[:200])
    if body.get("state"):
        await request.app.state.store.update_node(gid, state=str(body["state"]))
    return {"ok": True}


@router.post("/tasks/{task_id}/goals")
async def add_goals(task_id: str, body: GoalsIn, request: Request) -> dict:
    ids = []
    for g in body.goals[:10]:
        ids.append(await request.app.state.store.add_node(task_id, "goal", str(g)[:200], state="open"))
    return {"ok": True, "ids": ids}


@router.delete("/tasks/{task_id}/scope/{sid:int}")
async def del_scope(task_id: str, sid: int, request: Request) -> dict:
    await request.app.state.store._exec("DELETE FROM task_scope WHERE id=? AND task_id=?",
                                        (sid, task_id))
    return {"ok": True}


@router.post("/tasks/{task_id}/intents/{iid:int}/control")
async def control_intent(task_id: str, iid: int, body: dict, request: Request) -> dict:
    action = str(body.get("action", "cancel"))
    await request.app.state.store.set_intent_state(iid, "blocked", f"control:{action}")
    return {"ok": True, "action": action}


@router.post("/tasks/{task_id}/chat/stop")
async def stop_chat(task_id: str, request: Request) -> dict:
    """兼容旧入口：停止绑定到该任务的 chat/sidecar 会话运行；不影响任务 runner。"""
    from qsight.core.chat_runtime import get_chat_runtime

    runtime = await get_chat_runtime(request)
    res = await runtime.stop_task(task_id)
    res["note"] = "已停止绑定到该任务的 chat/sidecar 运行；任务本身请用任务控制端点。"
    return res


@router.post("/tasks/{task_id}/proxy/test")
async def task_proxy_test(task_id: str, request: Request) -> dict:
    """用任务范围内的一个目标做受控请求，验证代理链路与延迟。"""
    import time

    import httpx

    from qsight.security.policy import ScopePolicy

    store = request.app.state.store
    s = request.app.state.settings
    task = await store.get_task(task_id)
    policy = ScopePolicy.parse(task["scope"], allow_private=s.allow_private_targets)
    assets = await store.list_assets(task_id, limit=50)
    target = next((a.get("url") for a in assets if a.get("url")), None)
    if not target:
        return {"ok": False, "error": "任务没有可测试的资产 URL"}
    proxy = f"http://127.0.0.1:{s.proxy_port}" if s.proxy_enabled else None
    t0 = time.monotonic()
    try:
        policy.check_url(target)
        async with httpx.AsyncClient(timeout=10, proxy=proxy, verify=True) as c:
            r = await c.get(target)
        return {"ok": True, "status": r.status_code, "latency_ms": int((time.monotonic() - t0) * 1000),
                "via": "proxy" if proxy else "direct"}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}",
                "latency_ms": int((time.monotonic() - t0) * 1000)}


@router.put("/tasks/{task_id}/llm")
async def put_task_llm(task_id: str, body: LlmIn, request: Request) -> dict:
    await request.app.state.store.set_setting(f"task.llm.{task_id}", body.model_dump())
    return {"ok": True}


@router.get("/tasks/{task_id}/intelligence/{iid:int}")
async def intel_one(task_id: str, iid: int, request: Request) -> dict:
    rows = await request.app.state.store.list_intelligence(task_id, limit=500)
    return next((r for r in rows if r["id"] == iid), {})


@router.patch("/tasks/{task_id}/intelligence/{iid:int}")
async def patch_intel(task_id: str, iid: int, body: dict, request: Request) -> dict:
    if body.get("status"):
        await request.app.state.store._exec(
            "UPDATE intelligence SET status=? WHERE id=? AND task_id=?", (body["status"], iid, task_id))
    return {"ok": True}


# ---------- assets intelligence ----------
@router.get("/assets/{aid:int}/intelligence")
async def asset_intel(aid: int, request: Request) -> dict:
    rows = await request.app.state.store.list_intelligence("", limit=0)
    return {"items": rows, "asset_id": aid}


@router.get("/assets/{aid:int}/intelligence/{iid:int}")
async def asset_intel_one(aid: int, iid: int) -> dict:
    return {"asset_id": aid, "id": iid, "note": "按资产关联的情报在 v0.6 建索引"}


@router.get("/assets/{aid:int}/intelligence/{iid:int}/traffic/{tid:int}")
async def asset_intel_traffic(aid: int, iid: int, tid: int, request: Request) -> dict:
    return await request.app.state.store.get_exchange(tid) or {}


# ---------- agents / templates / misc ----------
@router.patch("/agents/{key}")
async def patch_agent(key: str, body: dict, request: Request) -> dict:
    store = request.app.state.store
    row = await store.get_agent(key)
    if not row:
        return {"ok": False, "error": "agent not found"}
    merged = {**row, **{k: v for k, v in body.items() if v is not None}}
    return await store.upsert_agent(key=key, name=merged["name"], role=merged["role"],
                                    prompt=merged.get("prompt", ""), tools=merged.get("tools") or [],
                                    llm_profile=merged.get("llm_profile", ""),
                                    max_steps=int(merged.get("max_steps", 20)),
                                    temperature=float(merged.get("temperature", 0.2)),
                                    enabled=bool(merged.get("enabled", True)))


@router.patch("/task-templates/{tid:int}")
async def patch_template(tid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("task.templates", [])
    for t in items:
        if t.get("id") == tid:
            t.update(body)
    await store.set_setting("task.templates", items)
    return {"ok": True}


@router.get("/basic-auth/check")
async def basic_auth_check(request: Request) -> dict:
    cfg = await request.app.state.store.get_setting("auth.http_basic", {"enabled": False})
    return {"enabled": bool(cfg.get("enabled")), "ok": True}


@router.get("/commands/stats")
async def command_stats(request: Request) -> dict:
    rows = await request.app.state.store._fetchall(
        "SELECT action, COUNT(*) n FROM audit GROUP BY action ORDER BY n DESC LIMIT 20")
    return {"items": [dict(r) for r in rows]}


@router.get("/conversations/{cid}/messages/{mid:int}")
async def conv_message(cid: str, mid: int, request: Request) -> dict:
    rows = await request.app.state.store.list_chat_messages(cid, limit=500)
    return next((r for r in rows if r["id"] == mid), {})


@router.get("/exploration/activity/stream")
async def activity_stream_hint() -> dict:
    return {"endpoint": "/api/tasks/{task_id}/events", "note": "SSE 在任务事件端点"}


@router.get("/intercept/judge/usage")
async def judge_usage(request: Request) -> dict:
    row = await request.app.state.store._fetchone(
        "SELECT COUNT(*) n FROM tool_runs WHERE tool='bash_judge'")
    return {"evaluations": int(row["n"]) if row else 0}


@router.post("/auth/init")
async def auth_init(body: dict, request: Request) -> dict:
    pwd = str(body.get("password", ""))
    if len(pwd) < 8:
        return {"ok": False, "error": "密码至少 8 位"}
    await request.app.state.store.set_setting("auth.admin", {"initialized": True})
    return {"ok": True, "note": "v0.6 起密码写入用户表；当前仅标记初始化"}


@router.post("/chat/upload")
async def chat_upload() -> dict:
    return {"ok": False, "note": "对话附件上传在 v0.6 提供"}


@router.post("/exploration/main-session/new")
async def new_main_session(request: Request, task_id: str = "") -> dict:
    return await request.app.state.store.create_chat_session(title="主控会话", task_id=task_id)


@router.post("/tools/custom")
async def add_custom_tool(body: CustomToolIn, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("tools.custom", [])
    rec = {"id": len(items) + 1, **body.model_dump(), "enabled": True}
    items.append(rec)
    await store.set_setting("tools.custom", items)
    return rec


@router.put("/tools/custom/{key}")
async def put_custom_tool(key: str, body: dict, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("tools.custom", [])
    for t in items:
        if t.get("key") == key:
            t.update(body)
    await store.set_setting("tools.custom", items)
    return {"ok": True}


@router.post("/tools/custom/test")
async def test_custom_tool() -> dict:
    return {"ok": False, "note": "自定义工具联调在 v0.6 提供"}


@router.delete("/tools/custom/{key}")
async def del_custom_tool(key: str, request: Request) -> dict:
    store = request.app.state.store
    items = [t for t in await store.get_setting("tools.custom", []) if t.get("key") != key]
    await store.set_setting("tools.custom", items)
    return {"ok": True}


@router.put("/settings/proxy-pool/{pid:int}")
async def put_proxy(pid: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("proxy.pool", [])
    for p in items:
        if p.get("id") == pid:
            p.update(body)
    await store.set_setting("proxy.pool", items)
    return {"ok": True}
