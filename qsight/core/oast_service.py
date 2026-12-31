"""OAST 门面：工具 / 验证器 / 管理 API 统一通过这里访问 provider。

设计要点：
  * provider 按 token 前缀路由（rl_→relay、is_→interactsh、其余→local），而不是只看
    当前 `oast_provider`：任务中途改配置或进程重启后，旧 token 仍能找到正确通道。
  * 当前配置的可用性（advice）才看 `oast_enabled + oast_provider`；`oast_new` 在不可用
    时直接报原因，不生成死 URL；`oast_check` 不因禁用而拒绝读取已有命中。
  * relay 缓存由 `RelayOastProvider` 实例持有；配置变更时重建 provider（缓存随之失效，
    下次查询从 Gateway 重新拉取）。单进程部署，不做跨进程共享；Gateway 是持久源。
"""

from __future__ import annotations

from typing import Any

from qsight.core import callback as _cb

from .oast_providers.base import (
    OastAvailability,
    OastCheckResult,
    OastProviderError,
    OastTestResult,
    OastToken,
    OastUnavailable,
    hash_secret,
    is_enabled,
    provider_name,
    setting,
)
from .oast_providers.factory import (
    build_providers,
    provider_for_name,
    provider_for_token,
)


def _fingerprint(settings: Any) -> tuple[Any, ...]:
    return (
        str(setting(settings, "oast_base_url", "") or "").strip(),
        str(setting(settings, "oast_relay_api_base", "") or "").strip(),
        hash_secret(setting(settings, "oast_relay_api_key", "")),
        str(setting(settings, "oast_token_ttl_s", 86_400)),
        str(setting(settings, "oast_relay_timeout_s", 5.0)),
        str(setting(settings, "oast_interactsh_server", "https://oast.pro") or "").strip(),
        hash_secret(setting(settings, "oast_interactsh_token", "")),
    )


class OastService:
    def __init__(self, settings: Any = None) -> None:
        self._settings = settings
        self._providers: dict[str, Any] | None = None
        self._fingerprint: tuple[Any, ...] | None = None

    def _ensure(self, settings: Any) -> dict[str, Any]:
        fp = _fingerprint(settings)
        if self._providers is None or fp != self._fingerprint:
            self._providers = build_providers(settings)
            self._fingerprint = fp
        return self._providers

    def _resolve(self, settings: Any | None = None) -> Any:
        return self._settings if settings is None else settings

    def advice(self, settings: Any | None = None, *, port: int | None = None) -> OastAvailability:
        """当前配置的 OAST 可用性；只读配置，不发起网络请求。"""
        s = self._resolve(settings)
        providers = self._ensure(s)
        name = provider_name(s)
        av = provider_for_name(providers, name).availability()
        try:
            _port = int(port or getattr(s, "port", 8787) or 8787)
        except (TypeError, ValueError):
            _port = 8787
        av.candidates = list(_cb.candidates(_port))
        if not is_enabled(s):
            av.usable = False
            av.reason = "OAST 已禁用（QS_OAST_ENABLED=false）"
            av.hint = "在设置页开启 OAST，或继续使用带内证据（时间/报错/响应差异）"
        return av

    def current_provider_name(self, settings: Any | None = None) -> str:
        return provider_name(self._resolve(settings))

    async def create(self, *, task_id: str = "", intent_id: int = 0,
                     label: str = "", ttl_s: int | None = None,
                     settings: Any | None = None) -> OastToken:
        s = self._resolve(settings)
        providers = self._ensure(s)
        av = self.advice(s)
        if not av.usable:
            raise OastUnavailable(
                av.reason or "带外回连不可用", hint=av.hint, code="oast_unavailable",
            )
        provider = provider_for_name(providers, provider_name(s))
        return await provider.create(task_id=task_id, intent_id=intent_id,
                                     label=label, ttl_s=ttl_s)

    async def check(self, token: str, *, settings: Any | None = None) -> OastCheckResult:
        s = self._resolve(settings)
        providers = self._ensure(s)
        tok = str(token or "").strip()
        if not tok:
            raise OastProviderError("需要 token", code="oast_empty_token")
        return await provider_for_token(providers, tok).check(tok)

    async def delete(self, token: str, *, settings: Any | None = None) -> bool:
        s = self._resolve(settings)
        providers = self._ensure(s)
        tok = str(token or "").strip()
        if not tok:
            return False
        return await provider_for_token(providers, tok).delete(tok)

    async def test_connection(self, settings: Any | None = None) -> OastTestResult:
        s = self._resolve(settings)
        providers = self._ensure(s)
        provider = provider_for_name(providers, provider_name(s))
        return await provider.test_connection()


_SERVICE: OastService | None = None


def get_oast_service() -> OastService:
    """进程级单例：让 relay 缓存跨工具调用生效（单进程部署，见 docs/14）。"""
    global _SERVICE
    if _SERVICE is None:
        _SERVICE = OastService()
    return _SERVICE


def reset_oast_service() -> None:
    """测试用：丢弃 provider 实例与其内存缓存/会话。"""
    global _SERVICE
    _SERVICE = None
