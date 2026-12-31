"""设置 / LLM profile 端点。"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from langchain_core.messages import HumanMessage
from pydantic import BaseModel, ValidationError

from qsight import config_view as _config_view
from qsight.api.schemas import ProfileRequest, SettingsUpdate
from qsight.config import Settings
from qsight.config_schema import (
    EDITABLE,
    SCHEMA_KEYS,
    SETTINGS_BY_KEY,
    build_schema_payload,
    validate_patch,
)
from qsight.config_view import diff_note, effective

router = APIRouter(prefix="/api", tags=["settings"])

ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"
#: 默认写回仓库根 .env；测试可 monkeypatch 本变量或 ROOT / config_view.ENV_FILE。
ENV_FILE = _DEFAULT_ENV_FILE

#: 只读展示（由代码/环境决定，不可在线改）
READONLY = ("data_dir", "db_url", "llm_provider", "llm_model", "require_login",
            "egress_rate_per_s", "proxy_port")


def _env_path() -> Path:
    """解析 .env 路径，兼容测试对 ENV_FILE / ROOT / config_view.ENV_FILE 的 monkeypatch。"""
    if ENV_FILE != _DEFAULT_ENV_FILE:
        return Path(ENV_FILE)
    cv_env = getattr(_config_view, "ENV_FILE", _DEFAULT_ENV_FILE)
    if cv_env != _DEFAULT_ENV_FILE:
        return Path(cv_env)
    return Path(ROOT) / ".env"


def _runtime(request: Request) -> dict[str, Any]:
    runtime = getattr(request.app.state, "runtime_cfg", None)
    if runtime is None:
        runtime = {}
        request.app.state.runtime_cfg = runtime
    return runtime


async def _db_values(request: Request) -> dict[str, Any]:
    """DB 覆盖值只读兼容；本轮不写 DB。"""
    store = request.app.state.store
    raw = await store.get_setting("overrides", {}) or {}
    db_values: dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
    for key in SCHEMA_KEYS:
        value = await store.get_setting(key, None)
        if value is not None:
            db_values[key] = value
    return db_values


async def _effective_rows(request: Request) -> dict[str, dict[str, Any]]:
    return effective(
        request.app.state.settings,
        await _db_values(request),
        runtime=_runtime(request),
        env_file=_env_path(),
    )


@router.get("/settings/schema")
async def get_settings_schema(request: Request) -> dict:
    """设置页的唯一字段/校验/生效范围契约；secret 不返回值，只给 configured。"""
    settings = request.app.state.settings
    return build_schema_payload(settings, await _effective_rows(request))


@router.get("/settings/effective")
async def effective_settings(request: Request) -> dict:
    """生效配置的唯一视图：每个键的当前值 + 来源（runtime/db/env/default）。"""
    rows = await _effective_rows(request)
    return {"items": rows, "changed": diff_note(rows)}


@router.get("/settings")
async def get_settings(request: Request) -> dict:
    s = request.app.state.settings
    values: dict[str, Any] = {}
    secrets_configured: dict[str, bool] = {}
    for key in sorted(EDITABLE):
        spec = SETTINGS_BY_KEY[key]
        if spec.secret:
            values[key] = ""
            secrets_configured[key] = bool(getattr(s, key, ""))
        else:
            values[key] = getattr(s, key)
    readonly = {k: str(getattr(s, k)) for k in READONLY}
    return {**values, "_readonly": readonly, "_secrets_configured": secrets_configured}


def _env_value(value: Any) -> str:
    """把标量写成 python-dotenv 可解析的值；布尔用小写。"""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text == "":
        return ""
    if re.fullmatch(r"[A-Za-z0-9_./:@+\-]+", text):
        return text
    escaped = (text.replace("\\", "\\\\").replace('"', '\\"')
               .replace("\n", "\\n").replace("\r", "\\r"))
    return f'"{escaped}"'


def _persist_env(changes: dict[str, Any], *, removals: Iterable[str] = (),
                 env_path: str | Path | None = None) -> list[str]:
    """把变化写回 .env；``removals`` 中的键删除对应 QS_ 行。

    尽力而为：读/写失败不影响本次内存热加载，返回实际写入的 ``QS_*`` 名。
    """
    env = Path(env_path) if env_path is not None else _env_path()
    removal_keys = list(removals)
    if not changes and not removal_keys:
        return []
    if not env.exists():
        return []
    try:
        text = env.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    written: list[str] = []
    for k, v in changes.items():
        key = f"QS_{k.upper()}"
        line = f"{key}={_env_value(v)}"
        pattern = rf"^(?:export\s+)?{re.escape(key)}\s*=\s*.*$"
        if re.search(pattern, text, re.M):
            text = re.sub(pattern, line, text, flags=re.M)
        else:
            if text and not text.endswith(("\n", "\r")):
                text += "\n"
            text += line + "\n"
        written.append(key)
    for k in removal_keys:
        key = f"QS_{k.upper()}"
        text = re.sub(rf"^(?:export\s+)?{re.escape(key)}\s*=\s*.*(?:\r?\n|$)", "", text, flags=re.M)
    try:
        env.write_text(text, encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    return written


def _redact(key: str, value: Any) -> Any:
    return "<hidden>" if SETTINGS_BY_KEY[key].secret else value


def _reset_value(key: str, spec: Any) -> Any:
    """删除 .env/runtime 后的基线：进程环境或代码默认（由新 Settings 读取）。"""
    try:
        fresh = Settings(_env_file=str(_env_path()))
        return getattr(fresh, key)
    except Exception:
        return spec.default


def _body_errors(exc: ValidationError) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()) if x != "__root__")
        typ = str(err.get("type") or "")
        if typ == "extra_forbidden":
            msg = "不支持的请求字段"
        elif loc == "values":
            msg = "values 必须是对象"
        elif loc == "reset":
            msg = "reset 必须是字符串数组"
        else:
            msg = "请求体不合法"
        out.append({"key": loc, "message": msg})
    return out or [{"key": "", "message": "请求体不合法"}]


@router.put("/settings")
async def put_settings(request: Request) -> dict:
    """校验后热加载 + 写回 .env；失败不产生任何部分写入。"""
    try:
        raw = await request.json()
    except Exception:
        raise HTTPException(422, detail={"errors": [{"key": "", "message": "请求体必须是 JSON 对象"}]})
    try:
        body = SettingsUpdate.model_validate(raw)
    except ValidationError as exc:
        raise HTTPException(422, detail={"errors": _body_errors(exc)})

    s = request.app.state.settings
    runtime = _runtime(request)
    current = {key: getattr(s, key, spec.default) for key, spec in SETTINGS_BY_KEY.items()}
    # 旧前端把 GET /api/settings 的 `_secrets_configured` 也放进了全量 values；
    # 这是响应元数据而非设置项，兼容地忽略它（`_readonly` 同样处理）。
    values_in = dict(body.values)
    for key in ("_readonly", "_secrets_configured"):
        values_in.pop(key, None)
    parsed, reset_keys, errors = validate_patch(values_in, body.reset, current)
    if errors:
        raise HTTPException(422, detail={"errors": errors})

    empty_secret = [
        key for key, raw_value in values_in.items()
        if key in SETTINGS_BY_KEY and SETTINGS_BY_KEY[key].secret and raw_value == ""
    ]
    unchanged = [key for key in parsed if parsed[key] == current[key]]
    unchanged_set = set(unchanged)
    updates = {key: value for key, value in parsed.items() if key not in unchanged_set}
    skipped = sorted(set(unchanged) | set(empty_secret))

    # 环境文件先改；即便 .env 不存在/写失败，内存热加载仍继续（persisted=[]）。
    persisted = _persist_env(updates, removals=reset_keys) if (updates or reset_keys) else []

    raw_new: dict[str, Any] = {}
    for key in reset_keys:
        target = _reset_value(key, SETTINGS_BY_KEY[key])
        setattr(s, key, target)
        runtime.pop(key, None)
        raw_new[key] = target
    for key, value in updates.items():
        setattr(s, key, value)
        runtime[key] = value
        raw_new[key] = value

    applied = {key: _redact(key, raw_new[key]) for key in sorted(raw_new)}
    changed = {
        key: {"old": _redact(key, current[key]), "new": _redact(key, raw_new[key])}
        for key in sorted(raw_new)
    }
    hot = [key for key in sorted(raw_new) if SETTINGS_BY_KEY[key].effect == "hot"]
    new_task = [key for key in sorted(raw_new) if SETTINGS_BY_KEY[key].effect == "new_task"]
    restart_required = [key for key in sorted(raw_new) if SETTINGS_BY_KEY[key].effect == "restart"]

    # 刷新 Manager 的内部缓存（目前只有 max_active_tasks）；其余热更字段由读取点直读 Settings。
    if raw_new:
        manager = getattr(request.app.state, "manager", None)
        if manager is not None:
            hook = getattr(manager, "apply_runtime_settings", None)
            if callable(hook):
                await hook(raw_new)
            elif "max_active_tasks" in raw_new:
                setter = getattr(manager, "set_max_active_tasks", None)
                if callable(setter):
                    await setter(int(getattr(s, "max_active_tasks", 0) or 0))

    if raw_new:
        old_audit = {key: _redact(key, current[key]) for key in sorted(raw_new)}
        new_audit = {key: _redact(key, raw_new[key]) for key in sorted(raw_new)}
        await request.app.state.store.audit("settings.update", {
            "applied": applied,
            "old": old_audit,
            "new": new_audit,
            "changed": changed,
            "reset": reset_keys,
            "persisted": persisted,
            "skipped": skipped,
        })

    return {
        "ok": True,
        "applied": applied,
        "hot": hot,
        "new_task": new_task,
        "restart_required": restart_required,
        "persisted": persisted,
        "changed": changed,
        "skipped": skipped,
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
