"""第四批补充：skills 文件 / mcp 客户端 / llm 记录 / 任务文件别名 / exploration 导出。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["misc4"])


class McpIn(BaseModel):
    name: str
    url: str = ""
    transport: str = "http"
    token: str = ""


class SkillFileIn(BaseModel):
    content: str = ""


def _skills_root(request: Request):
    return request.app.state.settings.data_dir.parent / "skills"


# ---------------- skills ----------------
@router.get("/skills/missing")
async def skills_missing(request: Request) -> dict:
    root = _skills_root(request)
    return {"items": [] if root.exists() else ["skills 目录不存在"]}


@router.get("/skills/{name}/content")
async def skill_content(name: str, request: Request) -> dict:
    """返回技能主文件全文（SKILL.md 优先），供详情页直接展示。"""
    from qsight import skills as sk

    data_dir = request.app.state.settings.data_dir
    try:
        name = sk.normalize_name(name)
        text = sk.read_skill(data_dir, name, "SKILL.md")
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if not text:
        return {"ok": False, "error": "没有 SKILL.md"}
    return {"ok": True, "path": "SKILL.md", "size": len(text), "text": text[:200000]}


@router.post("/skills/upload")
async def skills_upload(request: Request, name: str = "", filename: str = "") -> dict:
    """接收 zip / tar.gz 原始字节（`application/octet-stream`）并安全解包到 skills/<name>/。

    也支持 multipart/form-data（字段 file=…、name=…），两条路都不依赖额外中间件。
    """
    from qsight import skills as sk

    data_dir = request.app.state.settings.data_dir
    ctype = request.headers.get("content-type", "")
    filename = filename or request.headers.get("x-filename", "")
    payload = b""
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        up = form.get("file")
        if up is None:
            return {"ok": False, "error": "缺少 file 字段"}
        payload = await up.read() if hasattr(up, "read") else bytes(up)
        filename = filename or getattr(up, "filename", "") or ""
        name = name or str(form.get("name") or "")
    else:
        payload = await request.body()
    if not payload:
        return {"ok": False, "error": "空请求体（需要 zip/tar.gz 字节）"}
    try:
        res = sk.install_archive(data_dir, payload, filename=filename, name=name)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:  # 损坏的压缩包等
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    await request.app.state.store.audit("skill.upload", {"name": res["name"],
                                                         "files": res["files"]})
    return res


@router.post("/skills/{name}/dirs")
async def skill_mkdir(name: str, request: Request) -> dict:
    from qsight import skills as sk

    try:
        name = sk.normalize_name(name)          # 技能名白名单，避免 ../../ 建目录
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    root = sk.root(request.app.state.settings.data_dir) / name
    root.mkdir(parents=True, exist_ok=True)
    return {"ok": True}


@router.get("/skills/{name}/files/{file:path}")
async def skill_read(name: str, file: str, request: Request) -> dict:
    from qsight import skills as sk

    try:
        p = sk.safe_file(request.app.state.settings.data_dir, name, file)
    except ValueError as exc:
        return {"ok": False, "exists": False, "content": "", "text": "", "error": str(exc)}
    if not p.is_file():
        return {"ok": False, "exists": False, "content": "", "text": "",
                "error": f"文件不存在：{file}"}
    body = p.read_text(encoding="utf-8", errors="replace")
    return {"ok": True, "exists": True, "content": body, "text": body,
            "size": len(body), "path": file}


@router.put("/skills/{name}/files/{file:path}")
async def skill_write(name: str, file: str, body: SkillFileIn, request: Request) -> dict:
    from qsight import skills as sk

    try:
        p = sk.safe_file(request.app.state.settings.data_dir, name, file)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body.content, encoding="utf-8")
    return {"ok": True, "size": len(body.content)}


@router.delete("/skills/{name}/files/{file:path}")
async def skill_delete(name: str, file: str, request: Request) -> dict:
    from qsight import skills as sk

    try:
        p = sk.safe_file(request.app.state.settings.data_dir, name, file)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if p.is_file():
        p.unlink()
    return {"ok": True}


@router.put("/skills/{name}/meta")
async def skill_meta(name: str, body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting(f"skill.meta.{name}", body)
    return {"ok": True}


@router.get("/skills/{name}/usage")
async def skill_usage(name: str, request: Request) -> dict:
    return await request.app.state.store.skill_usage(name)


# ---------------- mcp client ----------------
@router.get("/mcp")
async def mcp_list(request: Request) -> dict:
    return {"items": await request.app.state.store.get_setting("mcp.servers", [])}


@router.post("/mcp")
async def mcp_add(body: McpIn, request: Request) -> dict:
    store = request.app.state.store
    items = await store.get_setting("mcp.servers", [])
    rec = {"id": len(items) + 1, **body.model_dump(exclude={"token"}), "token_set": bool(body.token)}
    items.append({**rec, "token": body.token})
    await store.set_setting("mcp.servers", items)
    return rec


@router.put("/mcp/{mid}")
async def mcp_update(mid: int, body: McpIn, request: Request) -> dict:
    """改一条 MCP 配置（token 留空表示不修改）。"""
    store = request.app.state.store
    items = await store.get_setting("mcp.servers", [])
    hit = None
    for m in items:
        if int(m.get("id") or 0) == mid:
            hit = m
            break
    if hit is None:
        return {"ok": False, "error": "MCP 服务不存在"}
    hit.update({k: v for k, v in body.model_dump(exclude={"token"}).items() if v})
    if body.token:
        hit["token"] = body.token
        hit["token_set"] = True
    await store.set_setting("mcp.servers", items)
    await store.set_setting(f"mcp.tools.{mid}", {})     # 配置变了，工具缓存作废
    return {"ok": True, **{k: v for k, v in hit.items() if k != "token"}}


@router.delete("/mcp/{mid}")
async def mcp_del(mid: int, request: Request) -> dict:
    store = request.app.state.store
    items = [m for m in await store.get_setting("mcp.servers", []) if m.get("id") != mid]
    await store.set_setting("mcp.servers", items)
    return {"ok": True}


@router.get("/mcp/{mid}/tools")
async def mcp_tools(mid: int, request: Request, refresh: bool = False) -> dict:
    """真实连一次远端 MCP，拉 tools/list；结果缓存到 settings，失败返回结构化错误。"""
    from qsight import mcp_client

    store = request.app.state.store
    servers = await store.get_setting("mcp.servers", [])
    srv = next((s for s in servers if int(s.get("id") or 0) == mid), None)
    if not srv:
        return {"items": [], "ok": False, "error": "MCP 服务不存在"}
    cache = await store.get_setting(f"mcp.tools.{mid}", {})
    if cache and not refresh:
        return {**cache, "cached": True}
    res = await mcp_client.list_tools(str(srv.get("url") or ""), str(srv.get("token") or ""),
                                      headers=srv.get("headers") or None)
    payload = {"items": res.get("tools", []), "ok": res.get("ok", False),
               "error": res.get("error", ""), "server": res.get("server", {}),
               "protocol": res.get("protocol", ""), "ts": __import__("time").time()}
    if res.get("ok"):
        await store.set_setting(f"mcp.tools.{mid}", payload)
    else:
        await store.audit("mcp.tools.fail", {"id": mid, "error": res.get("error", "")[:200]})
    return {**payload, "cached": False}


@router.post("/mcp/{mid}/refresh")
async def mcp_refresh(mid: int, request: Request) -> dict:
    return await mcp_tools(mid, request, refresh=True)


# ---------------- llm ----------------
@router.get("/llm")
async def llm_overview(request: Request) -> dict:
    from qsight.llm.router import resolve_model
    _, meta = await resolve_model(request.app.state.store, request.app.state.settings)
    return {"effective": meta, "profiles": len(await request.app.state.store.list_profiles())}


@router.post("/llm")
async def llm_test_alias(body: dict, request: Request) -> dict:
    from qsight.llm.providers import build_chat_model
    from langchain_core.messages import HumanMessage
    import asyncio
    try:
        m = build_chat_model(provider=body.get("provider", "mock"), model=body.get("model", ""),
                             api_key=body.get("api_key", ""), base_url=body.get("base_url", ""))
        r = await asyncio.wait_for(m.ainvoke([HumanMessage(content="ping")]), timeout=20)
        return {"ok": True, "reply": str(getattr(r, "content", ""))[:100]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@router.post("/llm/pool/reset")
async def llm_pool_reset() -> dict:
    return {"ok": True, "note": "健康状态在下次调用时重新探测"}


@router.get("/llm/records/by-model")
async def llm_records_by_model(request: Request, task_id: str = "") -> dict:
    from qsight.llm import records as rec
    store = request.app.state.store
    return {"items": await rec.by_model(store, task_id=task_id),
            "summary": await rec.summary(store, task_id=task_id)}


@router.get("/llm/records/tasks")
async def llm_records_tasks(request: Request, limit: int = 100) -> dict:
    from qsight.llm import records as rec
    store = request.app.state.store
    items = await rec.by_task(store, limit=limit)
    tasks = {t["id"]: t.get("title") or t.get("goal", "")[:40]
             for t in await store.list_tasks(limit=200)}
    for it in items:
        it["title"] = tasks.get(it["task_id"], "") or ("（非任务调用）" if not it["task_id"] else "")
    return {"items": items, "summary": await rec.summary(store)}


@router.get("/llm/records/{rid}")
async def llm_record(rid: int, request: Request) -> dict:
    from qsight.llm import records as rec
    row = await rec.get_record(request.app.state.store, rid)
    return row or {"id": rid, "error": "not found"}


# ---------------- 任务文件别名 / 情报流量 ----------------
@router.get("/tasks/{task_id}/files/all")
async def files_all(task_id: str, request: Request) -> dict:
    from qsight import workspace as ws
    return {"items": ws.list_files(request.app.state.settings.workspace_dir, task_id, "")}


@router.get("/tasks/{task_id}/files/read")
async def files_read(task_id: str, request: Request, path: str = "") -> dict:
    from qsight import workspace as ws
    return ws.read_file(request.app.state.settings.workspace_dir, task_id, path)


@router.get("/tasks/{task_id}/files/preview")
async def files_preview(task_id: str, request: Request, path: str = "") -> dict:
    from qsight import workspace as ws
    return ws.read_file(request.app.state.settings.workspace_dir, task_id, path)


@router.get("/tasks/{task_id}/files/download", response_class=PlainTextResponse)
async def files_download(task_id: str, request: Request, path: str = "") -> str:
    from qsight import workspace as ws
    return ws.read_file(request.app.state.settings.workspace_dir, task_id, path).get("text", "")


@router.get("/tasks/{task_id}/files/archive")
async def files_archive(task_id: str, request: Request):
    """把任务工作区打成 zip 返回（真实实现）。"""
    import io
    import zipfile

    from fastapi.responses import StreamingResponse

    from qsight import workspace as ws

    root = request.app.state.settings.workspace_dir
    base = ws.task_dir(root, task_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in base.rglob("*"):
            if p.is_file():
                zf.write(p, arcname=str(p.relative_to(base)).replace("\\", "/"))
    buf.seek(0)
    await request.app.state.store.audit("task.files.archive", {"task_id": task_id})
    return StreamingResponse(buf, media_type="application/zip",
                             headers={"Content-Disposition": f'attachment; filename="{task_id}.zip"'})


@router.get("/tasks/{task_id}/intelligence/{intel_id}/traffic/{traffic_id}")
async def intel_traffic(task_id: str, intel_id: int, traffic_id: int, request: Request) -> dict:
    return await request.app.state.store.get_exchange(traffic_id) or {}


@router.post("/tasks/{task_id}/intelligence/{intel_id}/credentials/retry")
async def intel_retry(task_id: str, intel_id: int, request: Request) -> dict:
    """重新校验一条凭据情报：把情报正文里的 user:pass 逐条打到指定验证接口。

    请求体（都可选，但 url 必填才会真的发请求）：
        {"url": "...", "method": "POST", "user_field": "username",
         "pass_field": "password", "success_regex": "欢迎|dashboard",
         "extra": {"remember": "1"}}
    返回每条的 status/长度/是否命中成功特征。
    """
    import re

    import httpx

    store = request.app.state.store
    intel = await store._fetchone("SELECT * FROM intelligence WHERE id=? AND task_id=?",
                                  (intel_id, task_id))
    if not intel:
        return {"ok": False, "error": "情报不存在"}
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    url = str(body.get("url") or "")
    if not url:
        return {"ok": False, "error": "缺少验证接口 url（POST JSON: {\"url\": ...}）",
                "candidates": _cred_candidates(str(intel["body"]))}
    await request.app.state.store.audit(
        "intel.credentials.retry", {"task_id": task_id, "intel_id": intel_id, "url": url})
    cands = _cred_candidates(str(intel["body"]))
    if not cands:
        return {"ok": True, "tried": 0, "items": [], "note": "情报正文里没有 user:pass 形式的凭据"}
    uf = str(body.get("user_field") or "username")
    pf = str(body.get("pass_field") or "password")
    method = str(body.get("method") or "POST").upper()
    extra = body.get("extra") or {}
    pattern = str(body.get("success_regex") or "")
    rx = re.compile(pattern) if pattern else None
    results = []
    async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
        for user, pwd in cands[:20]:
            data = {uf: user, pf: pwd, **extra}
            try:
                if method == "GET":
                    resp = await client.get(url, params=data)
                else:
                    resp = await client.post(url, data=data)
                hit = bool(rx.search(resp.text)) if rx else (200 <= resp.status_code < 400)
                results.append({"user": user, "status": resp.status_code, "len": len(resp.text),
                                "hit": hit,
                                "excerpt": resp.text[:200] if hit else ""})
            except Exception as exc:
                results.append({"user": user, "status": 0, "hit": False,
                                "error": f"{type(exc).__name__}: {exc}"[:200]})
    good = [r for r in results if r.get("hit")]
    await store.set_setting(f"intel.creds.{intel_id}", results)
    if good:
        await store.add_intelligence(task_id, kind="credential", title="凭据校验命中",
                                     body="\n".join(f"{r['user']}: 命中" for r in good))
    return {"ok": True, "tried": len(results), "hits": len(good), "items": results}


def _cred_candidates(text: str) -> list[tuple[str, str]]:
    """从文本里抽取 user:pass / user,pass 形式的候选（去重、限长）。"""
    import re

    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for m in re.finditer(r"([A-Za-z0-9_.@\-]{1,64})\s*[:,|]\s*(\S{1,64})", text or ""):
        pair = (m.group(1), m.group(2))
        if pair[0].lower() in {"http", "https", "user", "username", "login"}:
            continue
        if pair in seen:
            continue
        seen.add(pair)
        out.append(pair)
    return out


@router.get("/tasks/{task_id}/asset-refs")
async def asset_refs(task_id: str, request: Request) -> dict:
    # 该端点要的是全部节点↔资产锚点，不能吃 UI 图的有界裁剪。
    graph = await request.app.state.store.graph(task_id, full=True)
    return {"items": graph["anchors"]}


# ---------------- exploration 导出 ----------------
@router.get("/exploration/findings/export")
async def findings_export(request: Request, task_id: str) -> dict:
    from qsight.api.routes.tasks import export_task
    data = await export_task(task_id, request)
    return {"markdown": data["markdown"]}


@router.get("/exploration/findings/asset-tree")
async def findings_asset_tree(request: Request, task_id: str) -> dict:
    assets = await request.app.state.store.list_assets(task_id)
    return {"items": [{"id": a["id"], "type": a["type"], "value": a["value"]} for a in assets]}


@router.get("/exploration/findings/groups")
async def findings_groups(request: Request, task_id: str = "") -> dict:
    items = await request.app.state.store.finding_groups(task_id)
    return {"items": items, "groups": len(items),
            "total": sum(i["count"] for i in items)}


@router.get("/exploration/main-sessions")
async def main_sessions(request: Request, task_id: str = "") -> dict:
    return {"items": await request.app.state.store.list_chat_sessions(limit=50)}


@router.get("/exploration/tokens")
async def exploration_tokens(request: Request, task_id: str) -> dict:
    stats = await request.app.state.store.task_stats()
    return {"tokens": stats.get("tokens", 0)}
