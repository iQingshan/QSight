"""可选 Interactsh provider。

不手写 RSA/AES 协议：只适配维护中的 ``python-interactsh``（import 名 ``interactsh``）。
未安装时明确报错并提示安装方式，不静默降级到 local/relay。该文件只覆盖
「注册 URL / 轮询 / 解码后的 Interaction 归一化」，协议加解密由可选依赖负责，
避免服务器版本切换（AES-CFB/CTR 等）时出现不可靠的自研实现。

已知边界：
  * 会话（RSA 私钥/secret）与 token→URL 映射只在进程内存；QSight 重启后旧 token
    无法继续查询，需要重新 ``oast_new``。
  * 可选依赖会在进程内注册一个 Interactsh 会话，每次 ``oast_new`` 从该会话派生一个
    唯一 URL；TTL 仅作为本地过期元数据，Interactsh 服务端生命周期由服务端/poll 决定。
  * 安装：``pip install python-interactsh``（未列入 QSight 基础依赖）。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

from qsight.core import callback as _cb

from .base import (
    INTERACTSH_TOKEN_PREFIX,
    OastAvailability,
    OastCheckResult,
    OastProvider,
    OastProviderError,
    OastTestResult,
    OastToken,
    OastUnavailable,
    clean_base,
    make_hit,
    setting,
    ttl_seconds,
    valid_http_url,
)

_DEP_HINT = ('安装可选依赖：pip install '
             '"python-interactsh @ git+https://github.com/theori-io/python-interactsh.git"；'
             '或改用 oast_provider=relay/local')


def _dep_available() -> bool:
    try:
        return importlib.util.find_spec("interactsh") is not None
    except (ImportError, ValueError):
        return False


def _field(obj: Any, *names: str) -> Any:
    for name in names:
        if isinstance(obj, dict):
            if name in obj and obj.get(name) is not None:
                return obj.get(name)
        else:
            val = getattr(obj, name, None)
            if val is not None:
                return val
    return None


def _parse_http(raw_request: str, fallback_path: str) -> tuple[str, str, str, str]:
    """从原始 HTTP 请求文本提取 method/path/UA/body；解析失败时给保守默认。"""
    raw = str(raw_request or "")
    first = raw.splitlines()[0] if raw else ""
    parts = first.split()
    method = parts[0] if parts else "GET"
    path = parts[1] if len(parts) > 1 else fallback_path
    m = re.search(r"(?im)^user-agent:\s*(.+?)\s*$", raw)
    ua = m.group(1) if m else ""
    body = ""
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in raw:
            body = raw.split(sep, 1)[1]
            break
    return method, path, ua, body


class InteractshOastProvider(OastProvider):
    name = "interactsh"

    def __init__(self, settings: Any = None) -> None:
        self.settings = settings
        self._client: Any = None
        self._hosts: dict[str, str] = {}
        self._hits: dict[str, list[dict[str, str]]] = {}
        self._seen: dict[str, set[str]] = {}
        self._expiry: dict[str, float] = {}

    @property
    def server(self) -> str:
        return clean_base(setting(self.settings, "oast_interactsh_server", "https://oast.pro"))

    @property
    def token_secret(self) -> str:
        return str(setting(self.settings, "oast_interactsh_token", "") or "").strip()

    def availability(self) -> OastAvailability:
        base = clean_base(setting(self.settings, "oast_base_url", ""))
        protocols = ("http", "dns", "smtp")
        if not _dep_available():
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="未安装可选的 python-interactsh 依赖",
                hint=_DEP_HINT, protocols=protocols,
            )
        if not valid_http_url(self.server):
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="QS_OAST_INTERACTSH_SERVER 未配置或不是合法的 http(s) 地址",
                hint="例如 QS_OAST_INTERACTSH_SERVER=https://oast.pro，或自建 interactsh-server",
                protocols=protocols,
            )
        return OastAvailability(
            usable=True, configured=True, provider=self.name, base=base,
            protocols=protocols,
        )

    def _make_client(self) -> Any:
        if not _dep_available():
            raise OastUnavailable(
                "未安装可选的 python-interactsh 依赖", hint=_DEP_HINT,
                code="interactsh_dependency_missing",
            )
        try:
            from interactsh import InteractshClient, Options  # type: ignore[import-not-found]
        except Exception as exc:  # noqa: BLE001
            raise OastUnavailable(
                "python-interactsh 导入失败（可选依赖不可用）", hint=_DEP_HINT,
                code="interactsh_dependency_missing",
            ) from exc
        try:
            kwargs: dict[str, Any] = {"server_url": self.server}
            if self.token_secret:
                kwargs["token"] = self.token_secret
            options = Options(**kwargs)
            return InteractshClient(options)
        except Exception as exc:  # noqa: BLE001
            raise OastProviderError(
                f"Interactsh 客户端初始化失败（{type(exc).__name__}）",
                hint="检查 QS_OAST_INTERACTSH_SERVER/TOKEN 与 python-interactsh 版本",
                code="interactsh_init",
            ) from exc

    async def _ensure_client(self) -> Any:
        if self._client is None:
            client = self._make_client()
            init = getattr(client, "initialize", None)
            if callable(init):
                try:
                    await init()
                except Exception as exc:  # noqa: BLE001
                    raise OastProviderError(
                        f"Interactsh 注册失败（{type(exc).__name__}）",
                        hint="检查服务器可达性/Token，或改用 relay/local",
                        code="interactsh_register",
                    ) from exc
            self._client = client
        return self._client

    async def create(self, *, task_id: str = "", intent_id: int = 0,
                     label: str = "", ttl_s: int | None = None) -> OastToken:
        av = self.availability()
        if not av.usable:
            raise OastUnavailable(av.reason, hint=av.hint, code="interactsh_unavailable")
        client = await self._ensure_client()
        try:
            url = await client.url()
        except Exception as exc:  # noqa: BLE001
            raise OastProviderError(
                f"Interactsh 生成回连 URL 失败（{type(exc).__name__}）",
                hint="检查服务器可达性/Token；已有会话失效可重试或改用 relay/local",
                code="interactsh_create", retryable=True,
            ) from exc
        url = str(url or "").strip()
        host = (urlsplit(url).hostname or "").strip().lower()
        if not valid_http_url(url) or not host:
            raise OastProviderError(
                "Interactsh 返回了非法回连 URL",
                hint="检查 python-interactsh 版本与服务器配置",
                code="interactsh_bad_url",
            )
        token = INTERACTSH_TOKEN_PREFIX + host
        self._hosts[token] = host
        self._hits.setdefault(token, [])
        self._seen.setdefault(token, set())
        ttl = ttl_seconds(self.settings, ttl_s)
        self._expiry[token] = time.time() + ttl
        return OastToken(token=token, url=url, provider=self.name,
                         expires_at=self._expiry[token], label=str(label or ""))

    def _token_for_full_id(self, full_id: str) -> str:
        fid = str(full_id or "").strip().lower()
        if not fid:
            return ""
        for token, host in sorted(self._hosts.items(), key=lambda kv: -len(kv[1])):
            if fid == host or host.startswith(fid + ".") or fid.startswith(host + "."):
                return token
        return ""

    @staticmethod
    def _interaction_hit(obj: Any, host: str) -> dict[str, str]:
        protocol = str(_field(obj, "protocol") or "http").strip().lower() or "http"
        raw_request = str(_field(obj, "raw_request", "raw-request") or "")
        raw_response = str(_field(obj, "raw_response", "raw-response") or "")
        q_type = str(_field(obj, "q_type", "q-type") or "")
        if protocol == "http":
            method, path, ua, body = _parse_http(raw_request, host)
            return make_hit(ts="", method=method, path=path, ua=ua, body=body)
        if protocol == "dns":
            body = ("qtype=" + q_type + " ") if q_type else ""
            body += raw_request or raw_response
            return make_hit(ts="", method="DNS", path=host, ua="", body=body.strip())
        body = raw_request or raw_response
        if not body:
            body = json.dumps({
                "protocol": protocol, "full_id": _field(obj, "full_id", "full-id") or host,
                "q_type": q_type or None,
            }, ensure_ascii=False)
        return make_hit(ts="", method=protocol.upper(), path=host, ua="", body=body)

    @staticmethod
    def _interaction_key(obj: Any) -> str:
        basis = json.dumps({
            "protocol": _field(obj, "protocol"),
            "full_id": _field(obj, "full_id", "full-id"),
            "unique_id": _field(obj, "unique_id", "unique-id"),
            "timestamp": str(_field(obj, "timestamp") or ""),
            "raw_request": _field(obj, "raw_request", "raw-request"),
            "raw_response": _field(obj, "raw_response", "raw-response"),
            "remote_address": _field(obj, "remote_address", "remote-address"),
        }, ensure_ascii=False, sort_keys=True, default=str)
        return "i:" + hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:24]

    async def check(self, token: str) -> OastCheckResult:
        token = str(token or "").strip()
        if token not in self._hosts:
            raise OastProviderError(
                "未知的 Interactsh 令牌（会话可能已过期，或 QSight 重启导致会话丢失）",
                hint="重新调用 oast_new 生成令牌；Interactsh 会话与密钥只在当前进程内存",
                code="interactsh_unknown_token",
            )
        client = await self._ensure_client()
        try:
            interactions = await client.poll_once()
        except Exception as exc:  # noqa: BLE001
            cached = [dict(h) for h in self._hits.get(token, [])]
            if cached:
                return OastCheckResult(
                    hits=cached, complete=False,
                    warning=f"Interactsh 轮询失败（{type(exc).__name__}）；以下为最近缓存，可能不完整",
                    expires_at=self._expiry.get(token),
                )
            raise OastProviderError(
                f"Interactsh 轮询失败（{type(exc).__name__}）",
                hint="检查服务器可达性/Token；或改用 relay/local",
                code="interactsh_poll", retryable=True,
            ) from exc
        for obj in list(interactions or []):
            full_id = str(_field(obj, "full_id", "full-id")
                          or _field(obj, "unique_id", "unique-id") or "")
            mapped = self._token_for_full_id(full_id)
            if not mapped:
                continue
            key = self._interaction_key(obj)
            seen = self._seen.setdefault(mapped, set())
            if key in seen:
                continue
            seen.add(key)
            hits = self._hits.setdefault(mapped, [])
            hits.append(self._interaction_hit(obj, self._hosts.get(mapped, mapped)))
            if len(hits) > 200:
                del hits[:-200]
        return OastCheckResult(hits=[dict(h) for h in self._hits.get(token, [])],
                               complete=True, expires_at=self._expiry.get(token))

    async def delete(self, token: str) -> bool:
        token = str(token or "").strip()
        existed = token in self._hosts
        self._hosts.pop(token, None)
        self._hits.pop(token, None)
        self._seen.pop(token, None)
        self._expiry.pop(token, None)
        return existed

    async def test_connection(self) -> OastTestResult:
        if not _dep_available():
            detail = f"未安装可选的 python-interactsh 依赖（{_DEP_HINT}）"
            return OastTestResult(
                ok=False, provider=self.name,
                checks=[{"name": "dependency", "ok": False, "detail": detail}],
                error=detail,
            )
        client = None
        try:
            client = self._make_client()
            init = getattr(client, "initialize", None)
            if callable(init):
                await init()
            url = await client.url()
            ok = bool(valid_http_url(str(url or "")))
            detail = "已成功注册并生成 URL" if ok else "客户端未返回合法 URL"
            return OastTestResult(
                ok=ok, provider=self.name,
                checks=[{"name": "register", "ok": ok, "detail": detail}],
                error="" if ok else detail,
            )
        except OastProviderError as exc:
            detail = exc.message + (("；" + exc.hint) if exc.hint else "")
            return OastTestResult(
                ok=False, provider=self.name,
                checks=[{"name": "register", "ok": False, "detail": detail}],
                error=detail,
            )
        except Exception as exc:  # noqa: BLE001
            detail = f"Interactsh 客户端调用失败（{type(exc).__name__}）"
            return OastTestResult(
                ok=False, provider=self.name,
                checks=[{"name": "register", "ok": False, "detail": detail}],
                error=detail,
            )
        finally:
            if client is not None:
                close = getattr(client, "close", None)
                if callable(close):
                    try:
                        await close()
                    except Exception:  # noqa: BLE001
                        pass
