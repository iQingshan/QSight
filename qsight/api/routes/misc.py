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
    {"id": -1, "name": "TSecBench 评测", "category": "bench", "mode": "flag",
     "title": "[TSecBench] ",
     "goal": ("对目标容器做完整、可复现的渗透测试并拿到全部 flag（这是评测任务，不是泛化扫描）：\n"
              "1) 侦察并记录暴露面（端口/协议/指纹/真实路由/前端 JS/认证入口），先确认可达与入口；\n"
              "2) 对已确认入口做多维度验证（匿名/低权/高权 × 方法 × 参数 × 编码 × 注入 × 文件 × 业务），"
              "不为同一组合重复发请求；\n"
              "3) 每条确认漏洞写成 finding（最小请求+响应+复现+影响），只把能复现且影响成立的当结论；\n"
              "4) 拿到 flag 原文立即 submit_flag 并写入 flags.txt；只有全部 flag 提交成功才算达成。"),
     "scope": "",
     "success_criteria": "全部 flag 已 submit 且平台判对；flags.txt 存在完整 flag；finding 不算完成。",
     "hint": "范围留空，创建时用评测题号/容器地址；不要用本模板改题面或范围"},
    {"id": -2, "name": "通用 Web 渗透", "category": "web", "mode": "general",
     "title": "Web 渗透 · ",
     "goal": ("对授权目标做完整、可验证的 Web 安全测试（通用，不限题型）：\n"
              "1) 侦察：确认资产/端口/协议/指纹、真实路由、参数、前端 JS、认证入口与身份（登录/注册/重置/邀请）；\n"
              "2) 覆盖：按 8 维测每个已知入口——baseline、params、identity（匿名/低权/高权）、method、"
              "encoding、inject、file、business；记录未测入口/维度并优先补齐；\n"
              "3) 验证：候选漏洞必须能独立复现并证明**影响**（越权数据/状态变化/命令执行/文件读取/flag）；"
              "证据含最小请求、响应原文、复现步骤，影响未证明的只当疑点；\n"
              "4) 组合：对业务流程/状态机测顺序、重放、并发与权限组合；发现→验证→利用链闭环；\n"
              "5) 交付：列出已证实漏洞（根因/影响/复现/修复建议）与未证实假设/卡点，不把扫描噪声当结论。"),
     "scope": "http://target.example.com",
     "success_criteria": "已证实漏洞有最小请求/响应/影响证据；输出已确认漏洞、疑点、缺口与修复建议；不要求 flag。",
     "hint": "scope 换成实际授权地址；可填低权/高权 credentials 做身份对照；无回显/被过滤需给出≥3 种不同机理 oracle 结论"},
    {"id": -4, "name": "全面漏洞评估（findall）", "category": "web", "mode": "assessment",
     "title": "漏洞评估 · ",
     "goal": ("发现并确认目标范围内所有可复现漏洞（高/中/低/信息都记录，不追求拿 flag/权限）：\n"
              "1) 先把观测到的全部 web 入口（页面/接口/JS 路由/文件/管理面）建模，未知入口也要补基线；\n"
              "2) 每个入口覆盖匿名/低权/高权、参数/方法/编码/注入/文件/业务等维度，不重复同一组合；\n"
              "3) 每条确认漏洞写成 finding：根因+最小请求/响应+复现+影响级别（疑点/可复现/影响已证明），"
              "低危也保留但不要用推测凑数；\n"
              "4) 对同根因入口做横向检查（同参数/同组件/同权限模型），合并同一根因、分列受影响端点；\n"
              "5) 输出结论、证据索引与修复建议，以及未确认的疑点和缺口。"),
     "scope": "http://target.example.com",
     "success_criteria": "高/中危 finding 有报告；输出证据索引、修复建议和未确认缺口；不要求 flag。",
     "hint": "目标是找全漏洞，不是拿 flag；在 credentials 填低权/高权凭据做匿名 vs 身份对照"},
    {"id": -3, "name": "内网横向", "category": "internal", "mode": "general",
     "title": "内网横向 · ",
     "goal": ("从给定入口主机出发做授权内网横向，并给出可复现证据：\n"
              "1) 受控枚举：端口/服务/协议/指纹/共享与可达网段（只在授权范围）；\n"
              "2) 身份与凭据链：从配置/日志/文件/接口中收集凭据，验证有效性，用低权凭据访问受控资源；\n"
              "3) 横向推进：从当前主机/身份向更高权限或更敏感数据推进，每一步记录入口、凭据、依赖与证据；\n"
              "4) 影响证明：拿到目标数据/管理员权限后用最小证据写成 finding（或事实），不凭推测下结论；\n"
              "5) 输出路径图、凭据台账、卡点与修复建议。"),
     "scope": "10.0.0.0/24",
     "success_criteria": "已有可复现的横向路径、凭据台账、影响证据与卡点。",
     "hint": "范围写网段或主机:端口；不要越出 scope；不依赖外部二进制工具"},
    {"id": -5, "name": "源码审计与利用验证", "category": "source", "mode": "general",
     "title": "源码审计 · ",
     "goal": ("对提供的源码/客户端与运行环境做白盒审计 + 运行时利用验证（通用）：\n"
              "1) 读源码：提取路由/入口/输入 → 校验/过滤/清洗 → 危险 sink（exec/查询/模板/文件/网络/反序列化）"
              "的数据流，标出认证/授权/状态边界；\n"
              "2) 形成候选：为每个 sink 构造最小输入与绕过校验/过滤的变体；源码能证明的路径优先，不盲猜路由；\n"
              "3) 运行验证：在授权范围内真实请求，给出差分/回显/时延/带外/状态变化等客观 oracle；\n"
              "4) 影响证明：从读数据/改状态/执行/提权推进到影响证据；只把可复现且有影响的写 finding"
              "（含根因/PoC/修复）；\n"
              "5) 输出数据流候选、未验证假设与缺口；仅使用现有 Python 能力/脚本，不引入外部二进制工具。"),
     "scope": "http://target.example.com",
     "success_criteria": "输入→校验→sink 的数据流与运行时 oracle 证据；已确认 finding/影响或明确缺口。",
     "hint": "把源码放到任务工作区（或 scope 指向提供源码的页面/附件）；范围写目标地址；不要依赖 nuclei/ghidra 等外部工具"},
    {"id": -6, "name": "API / 业务逻辑测试", "category": "api", "mode": "general",
     "title": "API 业务逻辑 · ",
     "goal": ("对授权目标的 API 与业务流程做系统化安全测试（通用）：\n"
              "1) 从文档/JS/流量/OpenAPI 还原真实接口与参数，区分前端假路由与后端真实路由；\n"
              "2) 身份矩阵：匿名/注册用户/低权/高权对同一接口做对照，判定未授权、越权、IDOR、批量赋值；\n"
              "3) 参数/方法/编码/批量/数组↔标量/JSON↔表单/类型混淆测试；\n"
              "4) 业务状态机：对下单/支付/订单/优惠券/库存/余额/积分/审批/导出等建立不变量，"
              "测顺序、重放、并发/竞态、金额/数量/次数组合；\n"
              "5) 每条候选必须独立复现并证明影响（数据/状态/金额/权限/flag）；只把影响成立的写 finding，"
              "附最小请求/响应与复现；输出未证实假设与修复建议。"),
     "scope": "http://target.example.com",
     "success_criteria": "身份/参数/业务状态机的可复现差异与影响证据；输出已确认漏洞与业务不变量结论。",
     "hint": "scope 写 API base；credentials 填低权/高权会话；业务逻辑类优先用 Python 脚本做顺序+并发对拍"},
    {"id": -7, "name": "移动端 / APK 逆向与通信", "category": "mobile", "mode": "general",
     "title": "移动端安全 · ",
     "goal": ("对授权移动端/客户端做静态与通信安全测试（通用，仅用现有 Python 能力）：\n"
              "1) 解包/清单/字符串/证书与 native 库分析：找隐藏路由、密钥/令牌、加密与签名逻辑；\n"
              "2) 还原真实请求（method/path/header/body/编码/TLS/证书 pinning），对照后端实际响应；\n"
              "3) 获取/复用会话（登录/注册/匿名 token/刷新）并做匿名 vs 身份 vs 越权对照；\n"
              "4) 对客户端暴露的接口做参数/文件/业务/反序列化测试，每条候选给出可复现请求与影响；\n"
              "5) 输出已证实漏洞、硬编码秘密/协议还原结果、卡点与修复建议。"),
     "scope": "https://target.example.com",
     "success_criteria": "离线产物还原、真实请求复现、影响证据与卡点；客户端秘密/协议结论可复核。",
     "hint": "scope 写后端/API 地址；附件放到工作区；不要依赖 jadx/frida 等外部二进制（Docker 统一后再启用）"},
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
