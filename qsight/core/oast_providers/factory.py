"""provider 构造与 token 路由。"""

from __future__ import annotations

from typing import Any

from .base import INTERACTSH_TOKEN_PREFIX, RELAY_TOKEN_PREFIX, OastProvider
from .interactsh import InteractshOastProvider
from .local import LocalOastProvider
from .relay import RelayOastProvider


def build_providers(settings: Any = None) -> dict[str, OastProvider]:
    """构造三种 provider；不做网络请求，provider 的缓存随实例存活。"""
    return {
        "local": LocalOastProvider(settings),
        "relay": RelayOastProvider(settings),
        "interactsh": InteractshOastProvider(settings),
    }


def provider_for_token(providers: dict[str, OastProvider], token: str) -> OastProvider:
    """按 token 前缀路由：rl_→relay、is_→interactsh、其余→local（兼容旧 token）。

    不按当前 `oast_provider` 判断，因此任务中途改配置、或 QSight 重启后旧 token
    仍能找到对应存储；旧本地 token（12-hex/历史任意串）永远落 local。
    """
    tok = str(token or "").strip()
    if tok.startswith(RELAY_TOKEN_PREFIX):
        return providers["relay"]
    if tok.startswith(INTERACTSH_TOKEN_PREFIX):
        return providers["interactsh"]
    return providers["local"]


def provider_for_name(providers: dict[str, OastProvider], name: str) -> OastProvider:
    return providers.get(str(name or "").strip().lower(), providers["local"])
