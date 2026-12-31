"""OAST provider 的公共类型与纯工具函数。

provider 只负责「如何拿到回连地址 / 如何查询命中」，不直接决定工具文案；
`core/oast_service.py` 负责按配置与 token 前缀选择 provider，并统一报错语义。
"""

from __future__ import annotations

import hashlib
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

#: Gateway 签发的 token 前缀（回连 token 会出现在 URL 路径里，仅用于路由）。
RELAY_TOKEN_PREFIX = "rl_"
#: 可选 Interactsh provider 的本地复合 token 前缀；不是 Interactsh 协议的一部分。
INTERACTSH_TOKEN_PREFIX = "is_"

#: 本地 provider 仍用 12-hex token（与历史数据/旧测试兼容）。
LOCAL_TOKEN_HEX_LEN = 12

DEFAULT_TTL_S = 86_400
#: 与 gateway `ttl_s` 校验范围一致（1..2592000 秒，默认 86400）。
MIN_TTL_S = 1
MAX_TTL_S = 2_592_000

HIT_KEYS = ("ts", "method", "path", "ua", "body")


class OastProviderError(RuntimeError):
    """provider 层错误；`message`/`hint` 可直接展示给模型或设置页。

    约定：message 里**不得**出现 API Key 或 Authorization 头。HTTP 错误只报状态码，
    不把响应体/请求头原样拼进来，避免 relay 网关回显或记录敏感信息。
    """

    def __init__(self, message: str, *, hint: str = "", code: str = "oast_error",
                 status: int = 0, retryable: bool = False) -> None:
        self.message = str(message or "OAST 操作失败")
        self.hint = str(hint or "")
        self.code = str(code or "oast_error")
        self.status = int(status or 0)
        self.retryable = bool(retryable)
        super().__init__(self.message)


class OastUnavailable(OastProviderError):
    """当前配置不可用（未启用/缺少 base/Key/可选依赖等）。"""


@dataclass
class OastToken:
    token: str
    url: str
    provider: str
    expires_at: float | None = None
    label: str = ""


@dataclass
class OastCheckResult:
    hits: list[dict[str, Any]] = field(default_factory=list)
    complete: bool = True
    warning: str = ""
    expires_at: float | None = None


@dataclass
class OastTestResult:
    ok: bool
    provider: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""


@dataclass
class OastAvailability:
    """`configured` 忽略 enabled（密钥/地址是否齐全）；`usable` 包含 enabled。"""

    usable: bool
    configured: bool = False
    provider: str = "local"
    base: str = ""
    reason: str = ""
    hint: str = ""
    candidates: list[str] = field(default_factory=list)
    protocols: tuple[str, ...] = ("http",)

    def as_dict(self) -> dict[str, Any]:
        return {
            "usable": bool(self.usable),
            "configured": bool(self.configured),
            "provider": self.provider,
            "base": self.base,
            "reason": self.reason,
            "hint": self.hint,
            "candidates": list(self.candidates),
            "protocols": list(self.protocols),
        }


class OastProvider(ABC):
    """回连 provider 的最小接口（全部异步，工具层直接 await）。"""

    name: str = ""

    @abstractmethod
    def availability(self) -> OastAvailability:
        """只读配置判断，不发起网络请求。"""

    @abstractmethod
    async def create(self, *, task_id: str = "", intent_id: int = 0,
                     label: str = "", ttl_s: int | None = None) -> OastToken:
        ...

    @abstractmethod
    async def check(self, token: str) -> OastCheckResult:
        ...

    @abstractmethod
    async def delete(self, token: str) -> bool:
        ...

    @abstractmethod
    async def test_connection(self) -> OastTestResult:
        ...


def setting(settings: Any, name: str, default: Any = None) -> Any:
    if settings is None:
        return default
    try:
        value = getattr(settings, name, default)
    except Exception:  # noqa: BLE001 - 某些测试替身会抛属性异常
        return default
    return default if value is None else value


def clean_base(value: Any) -> str:
    return str(value or "").strip().rstrip("/")


def provider_name(settings: Any) -> str:
    raw = str(setting(settings, "oast_provider", "local") or "local").strip().lower()
    return raw if raw in {"local", "relay", "interactsh"} else "local"


def is_enabled(settings: Any) -> bool:
    raw = setting(settings, "oast_enabled", True)
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() not in {"0", "false", "no", "off", "disabled", ""}


def valid_http_url(value: Any) -> bool:
    try:
        parts = urlsplit(str(value or "").strip())
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except Exception:  # noqa: BLE001
        return False


def relay_api_root(settings: Any) -> str:
    """Gateway 管理 API 根地址；留空回退到回调 base。

    允许配置带 `/api` 或 `/api/v1` 后缀，统一收敛后由调用方补 `/api/v1`。
    """
    raw = clean_base(setting(settings, "oast_relay_api_base", "")
                     or setting(settings, "oast_base_url", ""))
    for suffix in ("/api/v1", "/api"):
        if raw.endswith(suffix):
            raw = raw[: -len(suffix)].rstrip("/")
            break
    return raw


def relay_api_url(settings: Any, path: str) -> str:
    root = relay_api_root(settings)
    return f"{root}/api/v1{path}" if root else ""


def ttl_seconds(settings: Any, ttl_s: int | None = None) -> int:
    raw = ttl_s if ttl_s is not None else setting(settings, "oast_token_ttl_s", DEFAULT_TTL_S)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = DEFAULT_TTL_S
    return max(MIN_TTL_S, min(MAX_TTL_S, value))


def hash_secret(value: Any) -> str:
    """配置指纹用；不用于持久化鉴权。"""
    return hashlib.sha256(str(value or "").encode("utf-8", "replace")).hexdigest()[:16]


def make_hit(*, ts: Any = "", method: Any = "", path: Any = "", ua: Any = "",
             body: Any = "") -> dict[str, str]:
    """统一输出旧 HIT 五字段，长度上限与 `core.oast.record` 一致。"""
    return {
        "ts": str(ts or "")[:64],
        "method": str(method or "")[:10],
        "path": str(path or "")[:400],
        "ua": str(ua or "")[:200],
        "body": str(body or "")[:2000],
    }


def _format_ts(value: Any) -> str:
    """把 ISO/epoch 时间转成 HIT 旧格式 `HH:MM:SS`（本地时区）。

    Gateway 的 `ts` 可能已是 `HH:MM:SS`；若是 ISO 字符串则转成本机时区，避免同一任务
    里 local 与 relay 命中时间相差一个 UTC 偏移。解析失败时原样截断，不编造时间。
    """
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        try:
            sec = float(value) / 1000.0 if float(value) > 1e11 else float(value)
            return datetime.fromtimestamp(sec, tz=timezone.utc).astimezone().strftime("%H:%M:%S")
        except (OverflowError, OSError, ValueError):
            return ""
    text = str(value).strip()
    if not text:
        return ""
    if "T" in text or text.endswith("Z"):
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone().strftime("%H:%M:%S")
        except ValueError:
            pass
    return text[:64]


def event_to_hit(event: Any, *, base: str = "") -> dict[str, str]:
    """把 gateway 的一条 event 归一化成旧 HIT 五字段（只读取已知字段）。

    gateway 的 `path` 是相对路径+query；旧 HIT 的 `path` 是完整 URL（verify_ssrf 还会
    把它当证据请求地址）。给了 `base` 时把 `/...` 还原成绝对 URL，保持旧语义。
    """
    if not isinstance(event, dict):
        return make_hit()
    ts_raw = event.get("ts")
    if ts_raw in (None, ""):
        ts_raw = event.get("received_at") or event.get("time") or ""
    path = str(event.get("path") or event.get("url") or "")
    if base and path.startswith("/"):
        path = clean_base(base) + path
    return make_hit(
        ts=_format_ts(ts_raw),
        method=event.get("method") or event.get("http_method") or "",
        path=path,
        ua=event.get("ua") or event.get("user_agent") or "",
        body=event.get("body") or "",
    )


def event_key(event: Any) -> str:
    """跨次轮询去重键：优先 gateway 的事件 id，没有则退化为内容哈希。"""
    if isinstance(event, dict):
        eid = event.get("id")
        if eid is not None and str(eid).strip() != "":
            return "id:" + str(eid)
        basis = [
            event.get("ts"), event.get("received_at"), event.get("method"),
            event.get("path"), event.get("ua"), event.get("body"),
            event.get("remote_ip"), event.get("source_ip"),
        ]
    else:
        basis = [event]
    raw = json.dumps(basis, ensure_ascii=False, sort_keys=True, default=str)
    return "h:" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]


def epoch_now() -> float:
    return time.time()
