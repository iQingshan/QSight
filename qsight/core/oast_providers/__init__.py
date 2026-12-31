"""OAST provider 实现：local（主服务内存）/ relay（独立 gateway）/ interactsh（可选）。"""

from __future__ import annotations

from .base import (
    HIT_KEYS,
    INTERACTSH_TOKEN_PREFIX,
    LOCAL_TOKEN_HEX_LEN,
    RELAY_TOKEN_PREFIX,
    OastAvailability,
    OastCheckResult,
    OastProvider,
    OastProviderError,
    OastTestResult,
    OastToken,
    OastUnavailable,
)
from .factory import build_providers, provider_for_token
from .interactsh import InteractshOastProvider
from .local import LocalOastProvider
from .relay import RelayOastProvider

__all__ = [
    "HIT_KEYS",
    "INTERACTSH_TOKEN_PREFIX",
    "LOCAL_TOKEN_HEX_LEN",
    "RELAY_TOKEN_PREFIX",
    "InteractshOastProvider",
    "LocalOastProvider",
    "OastAvailability",
    "OastCheckResult",
    "OastProvider",
    "OastProviderError",
    "OastTestResult",
    "OastToken",
    "OastUnavailable",
    "RelayOastProvider",
    "build_providers",
    "provider_for_token",
]
