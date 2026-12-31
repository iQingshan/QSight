"""OAST 管理端点（给设置页用，不是公开回调端点）。

* `GET /api/oast/status`：只读配置/可用性，**绝不回显 API Key**；
* `POST /api/oast/test`：用当前生效设置（可选临时覆盖，便于设置页测试草稿）执行
  provider 的连通性测试；失败仍返回 HTTP 200 + `ok:false`，供 UI 展示分项结果。

公开回连仍在 `api/routes/oast.py`（/oast/{token}、/oast/preflight）；本 router 由
app.py 以 `include_router(oast_admin.router)` 注册。鉴权沿用全局 `/api` 中间件。
"""

from __future__ import annotations

import copy
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from qsight.core.oast_providers.base import (
    clean_base,
    is_enabled,
    provider_name,
    relay_api_root,
    setting,
    ttl_seconds,
)
from qsight.core.oast_service import OastService, get_oast_service

router = APIRouter(prefix="/api/oast", tags=["oast"])

_SECRET_FIELDS = {"oast_relay_api_key", "oast_interactsh_token"}
_OVERRIDE_FIELDS = (
    "provider", "oast_provider", "oast_base_url", "oast_relay_api_base",
    "oast_relay_api_key", "oast_interactsh_server", "oast_interactsh_token",
)


class OastTestRequest(BaseModel):
    """全部可选：空 body/`{}` 表示测试当前生效配置；非空用于设置页临时测试草稿。"""

    model_config = ConfigDict(extra="ignore")

    provider: str | None = None
    oast_provider: str | None = None
    oast_base_url: str | None = None
    oast_relay_api_base: str | None = None
    oast_relay_api_key: str | None = None
    oast_interactsh_server: str | None = None
    oast_interactsh_token: str | None = None


def _settings_of(request: Request) -> Any:
    s = getattr(request.app.state, "settings", None)
    if s is not None:
        return s
    # 仅测试/极简 app 没有 state.settings 时回退；正常 lifespan 一定有。
    from qsight.config import get_settings

    return get_settings()


def _bool_secret(settings: Any, name: str) -> bool:
    return bool(str(setting(settings, name, "") or "").strip())


def _status_payload(settings: Any) -> dict[str, Any]:
    adv = get_oast_service().advice(settings=settings)
    return {
        "enabled": bool(is_enabled(settings)),
        "provider": adv.provider,
        "base": adv.base,
        "configured": bool(adv.configured),
        "usable": bool(adv.usable),
        "reason": adv.reason,
        "hint": adv.hint,
        "protocols": list(adv.protocols),
        "relay_api_base": relay_api_root(settings),
        "relay_api_key_configured": _bool_secret(settings, "oast_relay_api_key"),
        "interactsh_server": str(setting(settings, "oast_interactsh_server", "") or ""),
        "interactsh_token_configured": _bool_secret(settings, "oast_interactsh_token"),
        "token_ttl_s": ttl_seconds(settings),
        "agent_callback_host": str(setting(settings, "agent_callback_host", "") or ""),
        # 明确不返回任何密钥/Authorization；provider 名称仅用于 UI 展示。
    }


def _with_overrides(settings: Any, body: OastTestRequest | None) -> Any:
    if body is None:
        return settings
    updates = body.model_dump(exclude_unset=True)
    if not updates:
        return settings
    cfg = copy.copy(settings)
    for key, value in updates.items():
        if value is None:
            continue
        if key == "provider":
            key = "oast_provider"
        if key not in _OVERRIDE_FIELDS:
            continue
        if key in _SECRET_FIELDS and not str(value).strip():
            # 设置页密钥框留空 = 沿用已保存密钥，不能把已有 Key 清空。
            continue
        if key == "oast_provider" and not str(value).strip():
            continue
        try:
            setattr(cfg, key, value)
        except Exception:  # noqa: BLE001 - 不可写配置时忽略该覆盖，不泄露值
            continue
    return cfg


def _secret_endpoint_guard(original: Any, candidate: Any,
                           body: OastTestRequest | None) -> dict[str, Any] | None:
    """防止草稿测试把**已保存密钥**发往被覆盖的新端点。

    设置页允许临时覆盖 provider/base 做“测试连接”。如果只改 API 基址/Interactsh
    服务器、密钥框留空，照用已保存 Key 会把凭据发到新地址（SSRF/外带）。因此端点
    变化且未显式提供新密钥时拒绝测试（不发起网络请求）。
    """
    if body is None:
        return None
    updates = body.model_dump(exclude_unset=True)
    provider = provider_name(candidate)
    if provider == "relay":
        if not _bool_secret(original, "oast_relay_api_key"):
            return None
        explicit_key = bool(str(updates.get("oast_relay_api_key") or "").strip())
        if relay_api_root(candidate) != relay_api_root(original) and not explicit_key:
            detail = ("relay API 基址已变更：为避免把已保存的 API Key 发往新地址，"
                      "测试新网关时必须同时填写 API Key")
            return {"ok": False, "provider": "relay",
                    "checks": [{"name": "auth", "ok": False, "detail": detail}],
                    "error": detail}
    elif provider == "interactsh":
        if not _bool_secret(original, "oast_interactsh_token"):
            return None
        explicit_token = bool(str(updates.get("oast_interactsh_token") or "").strip())
        changed = (clean_base(setting(candidate, "oast_interactsh_server", ""))
                   != clean_base(setting(original, "oast_interactsh_server", "")))
        if changed and not explicit_token:
            detail = ("Interactsh 服务器已变更：为避免把已保存的 token 发往新地址，"
                      "测试时需同时填写 token")
            return {"ok": False, "provider": "interactsh",
                    "checks": [{"name": "register", "ok": False, "detail": detail}],
                    "error": detail}
    return None


@router.get("/status")
async def oast_status(request: Request) -> dict:
    """当前 provider/配置状态；API Key 只回布尔值，不回显内容。"""
    settings = _settings_of(request)
    return _status_payload(settings)


@router.post("/test")
async def oast_test(request: Request, body: OastTestRequest | None = None) -> dict:
    """测试连接。

    成功/失败均 200（用 `ok` 区分）：失败是诊断结果而非接口异常，设置页无需区分 4xx。
    relay 分项：`preflight`（公网 /oast/preflight）+ `auth`（带 Key 的 GET /api/v1/me）。
    """
    settings = _with_overrides(_settings_of(request), body)
    blocked = _secret_endpoint_guard(_settings_of(request), settings, body)
    if blocked is not None:
        return blocked
    try:
        res = await OastService().test_connection(settings=settings)
    except Exception as exc:  # noqa: BLE001 - 错误只暴露类型，避免把配置/Key 带出
        provider = provider_name(settings)
        return {"ok": False, "provider": provider, "checks": [],
                "error": f"测试执行失败（{type(exc).__name__}）"}
    out: dict[str, Any] = {
        "ok": bool(res.ok),
        "provider": res.provider,
        "checks": [dict(c) for c in (res.checks or []) if isinstance(c, dict)],
    }
    if res.error:
        out["error"] = str(res.error)
    return out
