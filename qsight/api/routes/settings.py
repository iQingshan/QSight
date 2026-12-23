"""设置 / LLM profile 端点。"""

from __future__ import annotations

import re
import time
from pathlib import Path

from fastapi import APIRouter, Request
from langchain_core.messages import HumanMessage
from pydantic import BaseModel

from qsight.api.schemas import ProfileRequest, SettingsUpdate

router = APIRouter(prefix="/api", tags=["settings"])

ROOT = Path(__file__).resolve().parents[3]

#: 允许通过 API 修改的设置键：**从 config_view.EDITABLE 取**（唯一来源）。
#: 以前这里有一份独立清单，新增 chain_*/checkpoint_* 时漏同步，
#: 导致 /settings/effective 把它们标成 editable=False（docs/85 复盘）。
from qsight.config_view import EDITABLE  # noqa: E402

#: 只读展示（由代码/环境决定，不可在线改）
READONLY = ("data_dir", "db_url", "llm_provider", "llm_model", "require_login",
            "egress_rate_per_s", "proxy_port")


@router.get("/settings/effective")
async def effective_settings(request: Request) -> dict:
    """生效配置的唯一视图：每个键的当前值 + 来源（default/env/db/runtime）。

    排查"改了没生效"时先看这里，不用再去读三处合并代码（docs/81 B3）。
    """
    from qsight.config_view import diff_note, effective

    settings = request.app.state.settings
    db_values = await request.app.state.store.get_setting("overrides", {}) or {}
    # DB 里存的键是零散的，合并所有非默认设置
    for key in EDITABLE:
        v = await request.app.state.store.get_setting(key, None)
        if v is not None:
            db_values[key] = v
    rows = effective(settings, db_values, runtime=getattr(request.app.state, "runtime_cfg", {}))
    return {"items": rows, "changed": diff_note(rows)}


@router.get("/settings")
async def get_settings(request: Request) -> dict:
    s = request.app.state.settings
    values = {k: getattr(s, k) for k in sorted(EDITABLE)}
    readonly = {k: str(getattr(s, k)) for k in READONLY}
    return {**values, "_readonly": readonly}


#: 改了必须重启才生效的字段（监听地址/端口这类没法热切）
NEEDS_RESTART = {"port", "host"}


def _persist_env(changes: dict) -> list[str]:
    """把改动写回 .env，保证重启后还在（写不进去也不影响本次热加载）。"""
    env = ROOT / ".env"
    if not changes or not env.exists():
        return []
    try:
        text = env.read_text(encoding="utf-8")
    except Exception:
        return []
    written: list[str] = []
    for k, v in changes.items():
        key = f"QS_{k.upper()}"
        line = f"{key}={v}"
        if re.search(rf"^{key}=.*$", text, re.M):
            text = re.sub(rf"^{key}=.*$", line, text, flags=re.M)
        else:
            text = text.rstrip() + "\n" + line + "\n"
        written.append(key)
    try:
        env.write_text(text, encoding="utf-8")
    except Exception:
        return []
    return written


@router.put("/settings")
async def put_settings(body: SettingsUpdate, request: Request) -> dict:
    """热加载：内存里的 Settings 立刻生效；同时写回 .env 供重启后复用。"""
    s = request.app.state.settings
    # 记录本次进程内热改过的键：/settings/effective 才能标出 source=runtime
    runtime = getattr(request.app.state, "runtime_cfg", None)
    if runtime is None:
        runtime = {}
        request.app.state.runtime_cfg = runtime
    applied, restart_needed = {}, []
    for k, v in body.values.items():
        if k in EDITABLE:
            setattr(s, k, v)
            runtime[k] = v                 # ← 热加载：同一个 Settings 实例，立即生效
            applied[k] = v
            if k in NEEDS_RESTART:
                restart_needed.append(k)
    persisted = _persist_env(applied)
    await request.app.state.store.audit("settings.update",
                                       {"applied": applied, "persisted": persisted})
    return {
        "ok": True, "applied": applied,
        "hot": [k for k in applied if k not in NEEDS_RESTART],   # 已生效
        "restart_required": restart_needed,
        "persisted": persisted,                                   # 已写回 .env
    }


@router.get("/llm/profiles")
async def list_profiles(request: Request) -> dict:
    return {"items": await request.app.state.store.list_profiles()}


@router.post("/llm/profiles")
async def upsert_profile(body: ProfileRequest, request: Request) -> dict:
    rec = await request.app.state.store.upsert_profile(
        name=body.name, provider=body.provider, model=body.model, base_url=body.base_url,
        api_key=body.api_key, role=body.role, enabled=body.enabled,
    )
    await request.app.state.store.audit("llm.profile.upsert",
                                       {"name": body.name, "provider": body.provider, "model": body.model})
    rec.pop("api_key", None)
    return rec


@router.get("/audit")
async def audit(request: Request, limit: int = 100) -> dict:
    return {"items": await request.app.state.store.list_audit(limit=limit)}


class LLMTestRequest(BaseModel):
    provider: str = ""        # 留空 = 用当前生效配置（不要默认 mock）
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    name: str = ""


@router.get("/llm/effective")
async def llm_effective(request: Request) -> dict:
    from qsight.llm.router import resolve_model
    _, meta = await resolve_model(request.app.state.store, request.app.state.settings)
    return meta


@router.get("/llm/models")
async def llm_models(request: Request) -> dict:
    """当前生效模型 + 已配置档案 + 网关常见可选模型（供"添加模型"下拉用）。"""
    s = request.app.state.settings
    profiles = await request.app.state.store.list_profiles()
    for p in profiles:
        p.pop("api_key", None)
    return {
        "current": {"provider": s.llm_provider, "model": s.llm_model,
                    "base_url": s.llm_base_url,
                    "has_key": bool(s.llm_api_key),
                    "planner": s.planner_llm_model or s.llm_model,
                    "worker": s.worker_llm_model or s.llm_model,
                    # 角色分层路由（core/model_routing.py）：两档最终生效模型。
                    "strong": s.strong_model or s.planner_llm_model or s.llm_model,
                    "weak": s.weak_model or s.worker_llm_model or s.llm_model},
        "profiles": profiles,
        "suggested": [
            "deepseek-v4.1-flash", "deepseek-chat", "deepseek-reasoner",
            "blade", "glm-5.3", "claude-opus-5", "gpt-6.1",
        ],
    }


@router.post("/llm/test")
async def llm_test(body: LLMTestRequest, request: Request) -> dict:
    import asyncio

    from qsight.llm.providers import build_chat_model

    cfg = request.app.state.settings
    # 请求体没给就测「当前生效配置」：优先已启用的 DB profile，其次环境变量。
    # 以前这里直接读 .env，导致刚添加的模型档案点「测试连通」仍在测旧模型。
    explicit = any(str(x or "").strip() for x in
                   (body.provider, body.model, body.base_url, body.api_key, body.name))
    model = None
    if not explicit:
        from qsight.llm.router import resolve_model

        model, meta = await resolve_model(request.app.state.store, cfg)
        prov = str(meta.get("provider") or cfg.llm_provider)
        mdl = str(meta.get("model") or cfg.llm_model)
        base = ""
    else:
        prov = body.provider or cfg.llm_provider
        mdl = body.model or cfg.llm_model
        base = body.base_url or cfg.llm_base_url
        key = body.api_key or cfg.llm_api_key
        if not key and body.name:
            row = await request.app.state.store._fetchone(
                "SELECT api_key FROM llm_profiles WHERE name=?", (body.name,))
            key = (row["api_key"] if row else "") or ""
    t0 = time.monotonic()
    try:
        if model is None:
            model = build_chat_model(provider=prov, model=mdl, api_key=key, base_url=base)
        resp = await asyncio.wait_for(
            model.ainvoke([HumanMessage(content="ping: reply with pong")]), timeout=20)
        text = str(getattr(resp, "content", ""))[:200]
        return {"ok": True, "latency_ms": int((time.monotonic() - t0) * 1000),
                "reply": text, "provider": prov, "model": mdl}
    except Exception as e:
        return {"ok": False, "latency_ms": int((time.monotonic() - t0) * 1000),
                "error": f"{type(e).__name__}: {e}", "provider": body.provider, "model": body.model}
