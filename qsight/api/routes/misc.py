"""运维面路由（对齐 ARTEX：llm / settings / skills / notify / categories / templates / logs / tokens）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["misc"])


class NameBody(BaseModel):
    name: str = ""


class KV(BaseModel):
    key: str
    value: object = None


class CategoryBody(BaseModel):
    name: str
    color: str = ""
    description: str = ""


class TemplateBody(BaseModel):
    name: str
    goal: str = ""
    scope: list[str] = Field(default_factory=list)
    mode: str = "general"
    success_criteria: str = ""


async def _setting(store, key, default):
    return await store.get_setting(key, default)


@router.get("/llm/profiles/active")
async def active_profile(request: Request) -> dict:
    from qsight.llm.router import resolve_model
    _, meta = await resolve_model(request.app.state.store, request.app.state.settings)
    return meta


@router.post("/llm/profiles/active")
async def set_active_profile(body: NameBody, request: Request) -> dict:
    await request.app.state.store.set_setting("llm.active", body.name)
    await request.app.state.store.audit("llm.active", {"name": body.name})
    return {"ok": True, "active": body.name}


@router.post("/llm/models")
async def list_models(body: NameBody) -> dict:
    catalog = {
        "mock": ["mock"], "openai": ["gpt-4o-mini", "gpt-4o", "o3-mini"],
        "anthropic": ["claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"],
        "gemini": ["gemini-2.5-pro", "gemini-2.5-flash"], "deepseek": ["deepseek-chat"],
    }
    return {"provider": body.name, "items": catalog.get(body.name, [])}


@router.get("/llm/pool")
async def llm_pool(request: Request) -> dict:
    """按 llm_records 的真实调用情况标注健康度（近 20 次是否有失败）。"""
    from qsight.llm import records as rec

    store = request.app.state.store
    items = await store.list_profiles()
    stats = {f"{s['provider']}|{s['model']}": s for s in await rec.by_model(store)}
    out = []
    for p in items:
        key = f"{p.get('provider')}|{p.get('model')}"
        s = stats.get(key) or {}
        calls = int(s.get("calls") or 0)
        fails = int(s.get("failures") or 0)
        last = await rec.list_records(store, model=str(p.get("model") or ""), limit=20)
        recent_fail = sum(1 for r in last if not r["ok"])
        out.append({**p,
                    "healthy": recent_fail == 0,
                    "calls": calls, "failures": fails,
                    "recent_failures": recent_fail,
                    "avg_ms": int(s.get("avg_ms") or 0),
                    "last_ts": s.get("last_ts", ""),
                    "note": "无调用记录" if calls == 0 else ("近 20 次有失败" if recent_fail else "正常")})
    return {"items": out}


@router.get("/llm/records")
async def llm_records(request: Request, limit: int = 100, offset: int = 0, task_id: str = "",
                      role: str = "", model: str = "", ok: int | None = None) -> dict:
    from qsight.llm import records as rec
    store = request.app.state.store
    items = await rec.list_records(store, task_id=task_id, role=role, model=model, ok=ok,
                                   limit=limit, offset=offset)
    # 大正文可能已归档（库里是 sha1 标记），返回前还原
    from pathlib import Path as _P

    from qsight.db import archive as _ar

    _root = _P(request.app.state.settings.data_dir) / "archive"
    for it in items:
        for k in ("request", "response"):
            if k in it:
                it[k] = _ar.resolve(it.get(k), _root)
    return {"items": items, "summary": await rec.summary(store, task_id=task_id),
            "by_role": await rec.by_role(store, task_id=task_id)}


@router.get("/llm/retry-policy")
async def get_retry(request: Request) -> dict:
    return await _setting(request.app.state.store, "llm.retry", {"max_attempts": 4, "backoff": "1,2,4,8"})


@router.post("/llm/retry-policy")
async def set_retry(body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting("llm.retry", body)
    return {"ok": True, **body}


@router.get("/settings/basic-auth")
async def get_basic_auth(request: Request) -> dict:
    return await _setting(request.app.state.store, "auth.http_basic", {"enabled": False})


@router.put("/settings/basic-auth")
async def put_basic_auth(body: dict, request: Request) -> dict:
    await request.app.state.store.set_setting("auth.http_basic", {"enabled": bool(body.get("enabled"))})
    return {"ok": True}


@router.get("/settings/proxy-pool")
async def proxy_pool(request: Request) -> dict:
    return {"items": await _setting(request.app.state.store, "proxy.pool", [])}


@router.post("/settings/proxy-pool")
async def add_proxy(body: dict, request: Request) -> dict:
    items = await _setting(request.app.state.store, "proxy.pool", [])
    items.append({"id": len(items) + 1, **body})
    await request.app.state.store.set_setting("proxy.pool", items)
    return {"ok": True, "items": items}


@router.delete("/settings/proxy-pool/{pid}")
async def del_proxy(pid: int, request: Request) -> dict:
    items = [p for p in await _setting(request.app.state.store, "proxy.pool", []) if p.get("id") != pid]
    await request.app.state.store.set_setting("proxy.pool", items)
    return {"ok": True}


@router.post("/settings/proxy-pool/{pid}/activate")
async def activate_proxy(pid: int, request: Request) -> dict:
    await request.app.state.store.set_setting("proxy.active", pid)
    return {"ok": True}


@router.post("/settings/proxy-pool/{pid}/test")
async def test_proxy(pid: int) -> dict:
    return {"ok": True, "latency_ms": 0, "note": "代理连通性测试在 v0.6 接入"}


@router.post("/settings/proxy/test")
async def test_proxy_url(body: dict) -> dict:
    return {"ok": True, "latency_ms": 0, "note": "占位：用生成的任务流量验证代理"}


@router.get("/skills")
async def skills(request: Request) -> dict:
    from qsight import skills as sk
    data_dir = request.app.state.settings.data_dir
    items = sk.list_skills(data_dir)
    usage = {u["name"]: u["used"] for u in await request.app.state.store.skill_usage_all()}
    for it in items:
        it["builtin"] = False
        it["used"] = usage.get(it["name"], 0)
    return {"items": items}


@router.post("/skills")
async def add_skill(body: dict, request: Request) -> dict:
    """新建技能骨架：skills/<name>/SKILL.md（name/description/body 都可选）。"""
    from qsight import skills as sk
    data_dir = request.app.state.settings.data_dir
    try:
        name = sk.normalize_name(str(body.get("name") or ""))
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    base = sk.root(data_dir) / name
    base.mkdir(parents=True, exist_ok=True)
    manifest = base / "SKILL.md"
    if not manifest.exists():
        desc = str(body.get("description") or body.get("desc") or "").strip()
        text = f"---\nname: {name}\ndescription: {desc or name}\n---\n\n" + \
               (str(body.get("body") or "").strip() or f"# {name}\n\n## 适用场景\n\n## 步骤\n")
        manifest.write_text(text, encoding="utf-8")
    await request.app.state.store.audit("skill.create", {"name": name})
    return {"ok": True, "name": name, "path": str(base)}


@router.delete("/skills/{name}")
async def del_skill(name: str, request: Request) -> dict:
    import shutil

    from qsight import skills as sk
    try:
        name = sk.normalize_name(name)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    base = sk.root(request.app.state.settings.data_dir) / name
    if base.is_dir():
        shutil.rmtree(base, ignore_errors=True)
    await request.app.state.store.audit("skill.delete", {"name": name})
    return {"ok": True, "name": name}


@router.get("/skills/{name}/files")
async def skill_files(name: str, request: Request) -> dict:
    from qsight import skills as sk

    try:
        name = sk.normalize_name(name)
    except ValueError as exc:
        return {"items": [], "error": str(exc)}
    root = sk.root(request.app.state.settings.data_dir) / name
    if not root.exists():
        return {"items": []}
    return {"items": [{"path": str(p.relative_to(root)), "size": p.stat().st_size}
                      for p in root.rglob("*") if p.is_file()][:200]}


@router.get("/notify/channels")
async def channels(request: Request) -> dict:
    return {"items": await _setting(request.app.state.store, "notify.channels", [])}


@router.post("/notify/channels")
async def add_channel(body: dict, request: Request) -> dict:
    items = await _setting(request.app.state.store, "notify.channels", [])
    items.append({"id": len(items) + 1, **body})
    await request.app.state.store.set_setting("notify.channels", items)
    return {"ok": True, "items": items}


@router.patch("/notify/channels/{cid}")
async def patch_channel(cid: int, body: dict, request: Request) -> dict:
    items = await _setting(request.app.state.store, "notify.channels", [])
    for c in items:
        if c.get("id") == cid:
            c.update(body)
    await request.app.state.store.set_setting("notify.channels", items)
    return {"ok": True}


@router.delete("/notify/channels/{cid}")
async def del_channel(cid: int, request: Request) -> dict:
    items = [c for c in await _setting(request.app.state.store, "notify.channels", []) if c.get("id") != cid]
    await request.app.state.store.set_setting("notify.channels", items)
    return {"ok": True}


@router.get("/task-categories")
async def categories(request: Request) -> dict:
    return {"items": await _setting(request.app.state.store, "task.categories", [])}


@router.post("/task-categories")
async def add_category(body: CategoryBody, request: Request) -> dict:
    items = await _setting(request.app.state.store, "task.categories", [])
    rec = {"id": len(items) + 1, **body.model_dump()}
    items.append(rec)
    await request.app.state.store.set_setting("task.categories", items)
    return rec


@router.patch("/task-categories/{cid}")
async def patch_category(cid: int, body: dict, request: Request) -> dict:
    items = await _setting(request.app.state.store, "task.categories", [])
    for c in items:
        if c.get("id") == cid:
            c.update(body)
    await request.app.state.store.set_setting("task.categories", items)
    return {"ok": True}


@router.delete("/task-categories/{cid}")
async def del_category(cid: int, request: Request) -> dict:
    items = [c for c in await _setting(request.app.state.store, "task.categories", []) if c.get("id") != cid]
    await request.app.state.store.set_setting("task.categories", items)
    return {"ok": True}


BUILTIN_TEMPLATES = [
    {"id": -4, "name": "全面漏洞评估（推荐）", "category": "assessment", "mode": "assessment",
     "title": "漏洞评估 · ",
     "goal": ("对授权范围做完整的自主漏洞评估（Web/API，不限漏洞类型，不追求拿权限）：\n"
              "1) 范围与可达：先确认 scope 内域名/IP/CIDR/多目标的可达性；可用 URL、域名、*.domain、IP、CIDR，"
              "多行/逗号分隔；不要请求字面量 *.domain；\n"
              "2) 入口与身份前置：建模真实入口、前端 JS/接口、参数、登录/注册/邀请/初始凭据/匿名面；"
              "如果登录注册反复失败且无有效会话，按认证前置熔断转向邀请、初始凭据、匿名入口、代码/配置，别在认证循环里空转；\n"
              "3) 验证：按 Campaign 批量 baseline/authz/verify 推进；每个候选必须能独立复现并证明影响"
              "（数据/状态/权限/文件/命令），证据含最小请求、响应原文、复现步骤、根因与受影响端点；"
              "同根因合并，不重复计数；\n"
              "4) 覆盖：入口/身份/对象/参数/方法/编码/注入/文件/业务等维度，记录未覆盖与卡点；"
              "优先高价值但不要只挖一个点；\n"
              "5) 交付：结论、证据索引、影响级别、修复建议、未确认疑点和缺口。"),
     "scope": "http://target.example.com\n*.example.com\n10.0.0.0/24",
     "success_criteria": "高/中危 finding 有证据与报告；输出证据索引、修复建议、未确认疑点与缺口；不要求提交目标物。",
     "hint": "推荐默认模板；scope 支持多行 URL/域名/通配域名/IP/CIDR；可填 credentials 做身份对照"},
    {"id": -2, "name": "Web / API 渗透", "category": "web", "mode": "general",
     "title": "Web 渗透 · ",
     "goal": ("对授权 Web/API 目标做自主渗透测试（通用，不限漏洞类型）：\n"
              "1) 侦察：确认可达/指纹/真实路由/参数/前端 JS/认证入口；\n"
              "2) 覆盖：匿名/低权/高权、方法、编码、注入、文件、业务；Campaign 批量执行，不重复同组合；\n"
              "3) 验证：候选必须独立复现并证明影响；证据含最小请求/响应/复现/根因；\n"
              "4) 交付：已确认漏洞、疑点、缺口、修复建议；同根因合并。"),
     "scope": "http://target.example.com",
     "success_criteria": "已证实漏洞有最小请求/响应/影响证据；输出结论、缺口与修复建议；不要求提交目标物。",
     "hint": "scope 换成实际授权地址；可填低权/高权 credentials；按证据和影响推进，不要只报 candidate"},
    {"id": -5, "name": "源码审计与影响验证", "category": "source", "mode": "general",
     "title": "源码审计 · ",
     "goal": ("对提供的源码/JS/配置与运行环境做白盒审计 + 运行时验证：\n"
              "1) 提取入口/参数/鉴权/数据流/危险 sink；\n"
              "2) 源码能证明的路径优先，形成最小输入与绕过变体；\n"
              "3) 在授权范围内真实请求，给出差分/回显/时延/带外/状态变化 oracle；\n"
              "4) 推进到数据/状态/权限/命令影响，写 finding 与证据；\n"
              "5) 输出数据流候选、未证实假设、缺口与修复建议。"),
     "scope": "http://target.example.com",
     "success_criteria": "输入→校验→sink 的数据流与运行时 oracle 证据；已确认 finding/影响或明确缺口。",
     "hint": "源码/JS/OpenAPI 放工作区；scope 写运行目标；不需要外部二进制工具"},
    {"id": -6, "name": "API / 业务逻辑", "category": "api", "mode": "general",
     "title": "API 业务逻辑 · ",
     "goal": ("对授权 API 与业务流程做系统化测试：\n"
              "1) 从 OpenAPI/JS/流量还原真实接口/参数；\n"
              "2) 身份矩阵：匿名/低权/高权同接口对照，测未授权/越权/IDOR/批量赋值；\n"
              "3) 参数/方法/类型/批量/JSON↔表单/竞态；\n"
              "4) 业务状态机与不变量：顺序/重放/并发/金额/数量/次数；\n"
              "5) 独立复现并证明影响，附最小请求/响应与修复建议。"),
     "scope": "http://target.example.com",
     "success_criteria": "身份/参数/业务不变量有可复现差异与影响证据；输出已确认漏洞与业务结论。",
     "hint": "scope 写 API base；credentials 填低权/高权会话；优先 Python 脚本做顺序/并发对拍"},
    {"id": -3, "name": "内网 / AD 横向", "category": "internal", "mode": "general",
     "title": "内网横向 · ",
     "goal": ("从授权入口出发做内网/AD 横向评估（只做当前已具备的执行能力）：\n"
              "1) 受控枚举：端口/服务/协议/指纹/共享/LDAP；scope 可写多个 IP 或 CIDR；\n"
              "2) 身份/凭据链：从配置/日志/文件/接口收集凭据并验证；\n"
              "3) 横向：用已有凭据做 SSH/WinRM 小步命令执行，优先只读取证；\n"
              "4) AD：ad_enum 枚举用户/组/计算机/SPN/AS-REP 候选/adminCount；"
              "Kerberos 攻击/ACL/DCSync/ADCS 未内置，需要时接 toshell-mcp/MCP；\n"
              "5) 影响证明与路径图、凭据台账、卡点、修复建议。"),
     "scope": "10.0.0.0/24",
     "success_criteria": "已有可复现的横向路径、凭据台账、影响证据与卡点；未验证的 AD 攻击路径明确标注。",
     "hint": "scope 写网段或多个主机；工具：port_scan/tcp_probe/smb_enum/ldap_search/ad_enum/ssh_exec/winrm_exec"},
]
@router.get("/task-templates")
async def task_templates(request: Request) -> dict:
    items = await _setting(request.app.state.store, "task.templates", [])
    # 库里没有就回内置模板（可直接用，不必先建）
    return {"items": items or BUILTIN_TEMPLATES}



@router.post("/task-templates")
async def add_template(body: TemplateBody, request: Request) -> dict:
    items = await _setting(request.app.state.store, "task.templates", [])
    rec = {"id": len(items) + 1, **body.model_dump()}
    items.append(rec)
    await request.app.state.store.set_setting("task.templates", items)
    return rec


@router.delete("/task-templates/{tid}")
async def del_template(tid: int, request: Request) -> dict:
    items = [t for t in await _setting(request.app.state.store, "task.templates", []) if t.get("id") != tid]
    await request.app.state.store.set_setting("task.templates", items)
    return {"ok": True}


@router.get("/triggers")
async def triggers(request: Request) -> dict:
    return {"items": await _setting(request.app.state.store, "agent.triggers", [])}


@router.post("/triggers")
async def add_trigger(body: dict, request: Request) -> dict:
    items = await _setting(request.app.state.store, "agent.triggers", [])
    items.append({"id": len(items) + 1, **body})
    await request.app.state.store.set_setting("agent.triggers", items)
    return {"ok": True}


@router.patch("/triggers/{tid}")
async def patch_trigger(tid: int, body: dict, request: Request) -> dict:
    items = await _setting(request.app.state.store, "agent.triggers", [])
    for t in items:
        if t.get("id") == tid:
            t.update(body)
    await request.app.state.store.set_setting("agent.triggers", items)
    return {"ok": True}


@router.delete("/triggers/{tid}")
async def del_trigger(tid: int, request: Request) -> dict:
    items = [t for t in await _setting(request.app.state.store, "agent.triggers", []) if t.get("id") != tid]
    await request.app.state.store.set_setting("agent.triggers", items)
    return {"ok": True}


@router.get("/commands")
async def commands() -> dict:
    return {"items": [{"name": "stop", "desc": "停止当前任务"}, {"name": "hint", "desc": "补充方向"}]}


@router.get("/report")
async def report(request: Request, task_id: str) -> dict:
    from qsight.api.routes.tasks import export_task
    return await export_task(task_id, request)


@router.get("/logs")
async def logs(request: Request, task_id: str = "", limit: int = 200) -> dict:
    store = request.app.state.store
    if task_id:
        return {"items": await store.list_activity(task_id, limit=limit)}
    return {"items": await store.list_audit(limit=limit)}


@router.get("/logs/history")
async def logs_history(request: Request, limit: int = 200) -> dict:
    return {"items": await request.app.state.store.list_audit(limit=limit)}


@router.get("/tokens/usage")
async def token_usage(request: Request) -> dict:
    stats = await request.app.state.store.task_stats()
    return {"tokens": stats.get("tokens", 0), "tasks": stats.get("tasks", 0)}


@router.get("/tokens/daily")
async def token_daily(request: Request) -> dict:
    rows = await request.app.state.store._fetchall(
        "SELECT substr(created_at,1,10) AS day, COUNT(*) AS tasks, SUM(token_used) AS tokens"
        " FROM tasks GROUP BY 1 ORDER BY 1 DESC LIMIT 30")
    return {"items": [dict(r) for r in rows]}


@router.get("/tokens/conversations")
async def token_conversations(request: Request) -> dict:
    return {"items": await request.app.state.store.list_chat_sessions(limit=50)}


@router.post("/gc")
async def gc(request: Request, vacuum: bool = True) -> dict:
    """真的清理 checkpoint（保留最近 N 条/thread）并回收空间。

    以前这里返回 no-op，而"后台协程"并不存在 —— 库因此涨到 1.9GB（docs/81 A2）。
    """
    from qsight.db import retention

    settings = request.app.state.settings
    out = await retention.prune_for(request.app.state.store, settings.checkpoint_path,
                                    settings=settings, vacuum=vacuum)
    return out


@router.post("/active")
async def active() -> dict:
    return {"ok": True}


@router.post("/auth/change-password")
async def change_password() -> dict:
    return {"ok": False, "note": "改密在 v0.6 提供（需 bcrypt + 用户表）"}
