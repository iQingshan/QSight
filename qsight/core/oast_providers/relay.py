"""relay provider：通过独立 gateway 的 HTTP API 注册/拉取回连。

约定（与 gateway 对齐）：
  * `POST {api}/api/v1/tokens`，Bearer API Key；请求 `{task_id,intent_id,label,ttl_s}`；
    响应必须包含 `token`（`rl_` 前缀）与 `url`，本 provider **不伪造 URL**。
  * `GET {api}/api/v1/tokens/{token}/events?after_id=N`；事件按 id 去重，游标只在
    成功拉取后前移。查询失败有缓存则返回缓存 + `complete=False` 警告；无缓存直接抛错。
  * `GET {api}/api/v1/me` 仅用于设置页测试连接。

不做 WebSocket、不做后台轮询（当前配置无 poll 字段）；每次 `oast_check/verify_ssrf`
按 token 做一次增量拉取。缓存只在本进程内，gateway 才是持久源：重启后游标归零，
会重新拉取保留期内事件并按 id 去重。
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

import httpx

from qsight.core import callback as _cb

from .base import (
    RELAY_TOKEN_PREFIX,
    OastAvailability,
    OastCheckResult,
    OastProvider,
    OastProviderError,
    OastTestResult,
    OastToken,
    OastUnavailable,
    clean_base,
    event_key,
    event_to_hit,
    relay_api_root,
    relay_api_url,
    setting,
    ttl_seconds,
    valid_http_url,
)


class RelayOastProvider(OastProvider):
    name = "relay"

    def __init__(self, settings: Any = None) -> None:
        self.settings = settings
        self._hits: dict[str, list[dict[str, str]]] = {}
        self._seen: dict[str, set[str]] = {}
        self._cursor: dict[str, int] = {}
        self._expiry: dict[str, float] = {}

    # ---- 配置 ---------------------------------------------------------- #
    @property
    def base(self) -> str:
        return clean_base(setting(self.settings, "oast_base_url", ""))

    @property
    def api_root(self) -> str:
        return relay_api_root(self.settings)

    @property
    def api_key(self) -> str:
        return str(setting(self.settings, "oast_relay_api_key", "") or "").strip()

    @property
    def timeout(self) -> float:
        try:
            value = float(setting(self.settings, "oast_relay_timeout_s", 5.0))
        except (TypeError, ValueError):
            value = 5.0
        # 尊重 operator 显式配置的时间预算；<=0 视为无效，回退默认。
        return value if value > 0 else 5.0

    def availability(self) -> OastAvailability:
        base = self.base
        if not base:
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base="",
                reason="QS_OAST_BASE_URL 未配置（relay 需要目标可达的公网回调基址）",
                hint="填写 gateway 的公开回调基址；relay API 基址留空时也会回退到它",
                protocols=("http",),
            )
        if not valid_http_url(base):
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="QS_OAST_BASE_URL 不是合法的 http(s) 地址",
                hint="填写 gateway 的公开回调基址，例如 https://oast.example.com",
                protocols=("http",),
            )
        if _cb.is_loopback(base):
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="relay 回调基址是回环地址，目标机器连不到",
                hint="relay 必须使用目标可达的公网 gateway 地址；不要指向本机 QSight",
                protocols=("http",),
            )
        api = self.api_root
        if not valid_http_url(api):
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="QS_OAST_RELAY_API_BASE 未配置或不是合法的 http(s) 地址",
                hint="填写 gateway 根地址（如 https://oast.example.com）；留空时回退 QS_OAST_BASE_URL",
                protocols=("http",),
            )
        if not self.api_key:
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="QS_OAST_RELAY_API_KEY 未配置",
                hint="把 gateway 为当前 install 签发的 API Key 写入 QS_OAST_RELAY_API_KEY（或设置页）",
                protocols=("http",),
            )
        return OastAvailability(
            usable=True, configured=True, provider=self.name, base=base,
            protocols=("http",),
        )

    # ---- HTTP 基础设施 -------------------------------------------------- #
    def _require_api(self) -> None:
        if not valid_http_url(self.api_root):
            raise OastProviderError(
                "relay 未配置可用的 API 基址",
                hint="设置 QS_OAST_RELAY_API_BASE（留空回退 QS_OAST_BASE_URL）",
                code="relay_unconfigured",
            )
        if not self.api_key:
            raise OastProviderError(
                "relay 未配置 API Key",
                hint="设置 QS_OAST_RELAY_API_KEY（不要把 Key 写进 URL）",
                code="relay_unconfigured",
            )

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
            "User-Agent": "qsight-oast/relay",
        }

    async def _request(self, method: str, path: str, *, params: dict[str, Any] | None = None,
                       json_body: dict[str, Any] | None = None) -> httpx.Response:
        url = relay_api_url(self.settings, path)
        if not url:
            raise OastProviderError(
                "relay 未配置可用的 API 基址",
                hint="设置 QS_OAST_RELAY_API_BASE 或 QS_OAST_BASE_URL",
                code="relay_unconfigured",
            )
        try:
            async with httpx.AsyncClient(timeout=self.timeout, trust_env=False,
                                         follow_redirects=False) as client:
                return await client.request(
                    method, url, headers=self._headers(), params=params, json=json_body,
                )
        except httpx.TimeoutException as exc:
            raise OastProviderError(
                f"relay 请求超时（{self.timeout:g}s）",
                hint="检查 QSight 到 gateway 的网络/防火墙，或适当调大 QS_OAST_RELAY_TIMEOUT_S",
                code="relay_timeout", retryable=True,
            ) from exc
        except httpx.ConnectError as exc:
            raise OastProviderError(
                "relay 服务不可达（连接失败）",
                hint="检查 QS_OAST_RELAY_API_BASE、DNS/TLS 与 gateway 是否运行",
                code="relay_unreachable", retryable=True,
            ) from exc
        except httpx.HTTPError as exc:
            raise OastProviderError(
                f"relay 请求失败（{type(exc).__name__}）",
                hint="检查 relay API 基址、TLS 与网络连通性",
                code="relay_transport", retryable=True,
            ) from exc

    def _raise_status(self, resp: httpx.Response, *, context: str) -> None:
        status = int(resp.status_code)
        if 200 <= status < 300:
            return
        if status in (401, 403):
            raise OastProviderError(
                f"relay 鉴权失败（HTTP {status}）",
                hint="检查 QS_OAST_RELAY_API_KEY 是否与 gateway 中该 install 的 Key 一致（未泄露/未吊销）；"
                     "若 API 基址是 http://，gateway 的 Caddy 会对明文 /api/* 返回 403，应改用 https://",
                code="relay_auth", status=status,
            )
        if status == 429:
            raise OastProviderError(
                "relay 限流（HTTP 429）",
                hint="稍后重试；检查是否有其他任务高频创建/查询回连",
                code="relay_rate_limited", status=status, retryable=True,
            )
        if status in (404, 410):
            if context == "events":
                raise OastProviderError(
                    f"relay 中不存在该令牌或已过期（HTTP {status}）",
                    hint="令牌可能超过 TTL、已删除，或 gateway 数据库被重置；重新 oast_new 获取新令牌",
                    code="relay_token_missing", status=status,
                )
            if context == "delete":
                raise OastProviderError(
                    f"relay 未找到该令牌（HTTP {status}）",
                    hint="可能已过期或已删除",
                    code="relay_token_missing", status=status,
                )
            raise OastProviderError(
                f"relay API 返回 HTTP {status}",
                hint="检查 QS_OAST_RELAY_API_BASE 是否指向 gateway 根地址（不要包含 /api/v1）",
                code="relay_not_found", status=status,
            )
        if status >= 500:
            raise OastProviderError(
                f"relay 服务暂时不可用（HTTP {status}）",
                hint="稍后重试；查看 gateway/Caddy 日志与数据库状态",
                code="relay_server_error", status=status, retryable=True,
            )
        raise OastProviderError(
            f"relay 请求被拒绝（HTTP {status}）",
            hint="检查 relay API 基址与 gateway 版本",
            code="relay_http_error", status=status,
        )

    @staticmethod
    def _json(resp: httpx.Response) -> Any:
        try:
            return resp.json()
        except Exception as exc:  # noqa: BLE001 - 不把响应体拼进错误
            raise OastProviderError(
                "relay 响应不是合法 JSON",
                hint="检查 QS_OAST_RELAY_API_BASE 是否指向 gateway 根地址，或被代理返回了 HTML",
                code="relay_bad_json",
            ) from exc

    # ---- 缓存 ---------------------------------------------------------- #
    def _ensure_cache(self, token: str) -> None:
        self._hits.setdefault(token, [])
        self._seen.setdefault(token, set())
        self._cursor.setdefault(token, 0)

    def _drop_cache(self, token: str) -> None:
        self._hits.pop(token, None)
        self._seen.pop(token, None)
        self._cursor.pop(token, None)
        self._expiry.pop(token, None)

    def _cached(self, token: str) -> list[dict[str, str]]:
        return [dict(h) for h in self._hits.get(token, [])]

    @staticmethod
    def _event_id(event: Any) -> int:
        if not isinstance(event, dict):
            return 0
        raw = event.get("id")
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 0

    async def _fetch_events(self, token: str, after_id: int) -> tuple[list[Any], int]:
        """拉取单 token 事件；返回 (events, 新游标)。支持常见包裹/分页形状。"""
        cursor = max(0, int(after_id or 0))
        collected: list[Any] = []
        for _ in range(10):
            path = f"/tokens/{quote(token, safe='')}/events"
            resp = await self._request("GET", path, params={"after_id": cursor})
            self._raise_status(resp, context="events")
            data = self._json(resp)
            if isinstance(data, dict) and isinstance(data.get("data"), dict):
                data = data["data"]
            events: Any
            has_more = False
            raw_next: Any = None
            if isinstance(data, list):
                events = data
            elif isinstance(data, dict):
                # gateway 的正式字段是 hits；events/items/data 是旧版/兼容形状。
                events = data.get("hits")
                if events is None:
                    events = data.get("events")
                if events is None:
                    events = data.get("items")
                if events is None:
                    events = data.get("data")
                if events is None:
                    events = []
                if not isinstance(events, list):
                    raise OastProviderError(
                        "relay 事件响应格式不符合预期（events 不是数组）",
                        hint="检查 gateway 版本与 /api/v1/tokens/{token}/events 的响应字段",
                        code="relay_bad_events",
                    )
                has_more = bool(data.get("has_more") or data.get("more"))
                raw_next = data.get("next_after_id", data.get("next_cursor", data.get("cursor")))
            else:
                raise OastProviderError(
                    "relay 事件响应格式不符合预期",
                    hint="检查 gateway 版本与 /api/v1/tokens/{token}/events 的响应字段",
                    code="relay_bad_events",
                )
            collected.extend(events)
            max_seen = max([cursor] + [self._event_id(e) for e in events])
            next_cursor = cursor
            try:
                parsed_next = int(raw_next) if raw_next is not None else 0
            except (TypeError, ValueError):
                parsed_next = 0
            if parsed_next > cursor:
                next_cursor = parsed_next
            elif max_seen > cursor:
                next_cursor = max_seen
            # 只有 gateway 明确还有下一页、且游标确实前进时才继续；避免死循环。
            if not (has_more and next_cursor > cursor):
                cursor = next_cursor
                break
            cursor = next_cursor
        return collected, cursor

    # ---- provider 接口 -------------------------------------------------- #
    async def create(self, *, task_id: str = "", intent_id: int = 0,
                     label: str = "", ttl_s: int | None = None) -> OastToken:
        av = self.availability()
        if not av.usable:
            raise OastUnavailable(av.reason, hint=av.hint, code="relay_unavailable")
        self._require_api()
        ttl = ttl_seconds(self.settings, ttl_s)
        payload = {
            "task_id": str(task_id or "")[:64],
            "intent_id": int(intent_id or 0),
            "label": str(label or "")[:200],
            "ttl_s": ttl,
        }
        resp = await self._request("POST", "/tokens", json_body=payload)
        self._raise_status(resp, context="create")
        data = self._json(resp)
        if isinstance(data, dict) and isinstance(data.get("data"), dict) and "token" not in data:
            data = data["data"]
        if not isinstance(data, dict):
            raise OastProviderError(
                "relay 注册响应格式不符合预期",
                hint="检查 gateway 的 POST /api/v1/tokens 是否返回 {token,url}",
                code="relay_bad_create",
            )
        token = str(data.get("token") or "").strip()
        url = str(data.get("url") or data.get("callback_url") or "").strip()
        if not token.startswith(RELAY_TOKEN_PREFIX):
            raise OastProviderError(
                "relay 注册响应缺少预期前缀的 token",
                hint="gateway 必须签发 rl_ 前缀 token；检查 gateway 版本/响应字段",
                code="relay_bad_token",
            )
        if not valid_http_url(url):
            raise OastProviderError(
                "relay 注册响应缺少合法的回调 URL",
                hint="gateway 必须返回目标可访问的 url；QSight 不会自行拼接/伪造回连地址",
                code="relay_bad_url",
            )
        expires = self._parse_expiry(data.get("expires_at")) or (time.time() + ttl)
        self._ensure_cache(token)
        self._expiry[token] = expires
        self._cursor[token] = 0
        return OastToken(token=token, url=url, provider=self.name, expires_at=expires,
                         label=payload["label"])

    @staticmethod
    def _parse_expiry(raw: Any) -> float | None:
        if raw is None or raw == "":
            return None
        try:
            return float(raw)
        except (TypeError, ValueError):
            pass
        try:
            from datetime import datetime

            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            return dt.timestamp()
        except (TypeError, ValueError):
            return None

    async def check(self, token: str) -> OastCheckResult:
        token = str(token or "").strip()
        self._ensure_cache(token)
        self._require_api()
        after = int(self._cursor.get(token, 0) or 0)
        try:
            events, new_cursor = await self._fetch_events(token, after)
        except OastProviderError as exc:
            cached = self._cached(token)
            if cached:
                return OastCheckResult(
                    hits=cached, complete=False,
                    warning=f"relay 查询失败：{exc.message}；以下为最近缓存，可能不完整",
                    expires_at=self._expiry.get(token),
                )
            raise
        hits = self._hits[token]
        seen = self._seen[token]
        for event in events:
            key = event_key(event)
            if key in seen:
                continue
            seen.add(key)
            hits.append(event_to_hit(event, base=self.base))
        if len(hits) > 200:
            del hits[:-200]
        self._cursor[token] = max(after, int(new_cursor or 0))
        return OastCheckResult(hits=self._cached(token), complete=True,
                               expires_at=self._expiry.get(token))

    async def delete(self, token: str) -> bool:
        token = str(token or "").strip()
        self._require_api()
        resp = await self._request("DELETE", f"/tokens/{quote(token, safe='')}")
        if int(resp.status_code) in (200, 204):
            self._drop_cache(token)
            return True
        if int(resp.status_code) in (404, 405):
            # 旧 gateway 可能没有 DELETE；本地缓存仍清掉，但不伪称远端成功。
            self._drop_cache(token)
            return False
        self._raise_status(resp, context="delete")
        return False

    async def test_connection(self) -> OastTestResult:
        checks: list[dict[str, Any]] = []
        # 1) 公网回调 preflight（与启动自检同一端点/标记；不带 Key）。
        base = self.base
        if base:
            pre = await _cb.selfcheck(base, timeout=max(1.0, self.timeout))
            ok = bool(pre.get("ok"))
            detail = f"HTTP {int(pre.get('status') or 0)} · {int(pre.get('ms') or 0)}ms"
            if not ok:
                detail += "；" + str(pre.get("error") or "标记不匹配（/oast/preflight 未返回 qsight-oast）")[:160]
            checks.append({"name": "preflight", "ok": ok, "detail": detail})
        else:
            checks.append({"name": "preflight", "ok": False,
                           "detail": "QS_OAST_BASE_URL 未配置"})
        # 2) 带 Bearer Key 的 /api/v1/me（验证 API Key 与 relay API 可达）。
        api = self.api_root
        if not valid_http_url(api):
            checks.append({"name": "auth", "ok": False,
                           "detail": "QS_OAST_RELAY_API_BASE 未配置或不是合法 http(s) 地址"})
        elif not self.api_key:
            checks.append({"name": "auth", "ok": False,
                           "detail": "QS_OAST_RELAY_API_KEY 未配置"})
        else:
            auth_ok = False
            detail = ""
            try:
                resp = await self._request("GET", "/me")
                if int(resp.status_code) == 200:
                    auth_ok = True
                    detail = "HTTP 200 · API Key 通过鉴权"
                else:
                    self._raise_status(resp, context="me")
            except OastProviderError as exc:
                detail = exc.message
                if exc.hint:
                    detail += "；" + exc.hint[:160]
            checks.append({"name": "auth", "ok": auth_ok, "detail": detail})
        ok = bool(checks) and all(bool(c.get("ok")) for c in checks)
        error = ""
        if not ok:
            error = "；".join(f"{c.get('name')}: {c.get('detail')}" for c in checks
                              if not c.get("ok"))
        return OastTestResult(ok=ok, provider=self.name, checks=checks, error=error)
