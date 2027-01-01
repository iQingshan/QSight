"""资产搜索引擎适配器（FOFA / Hunter / Quake）与受控出站 HTTP 客户端。

本模块只负责「协议 + 规范化」：
* 每个 provider 的 API 地址由 :data:`PROVIDER_DEFS` 固定，``base_url`` 只能改成
  官方允许的 https 域名（防 SSRF；任务/worker 不能传任意 URL）；
* 429 / 超时 / 瞬时连接错误只做**有界**重试（指数退避 + 上限，429 遵循 Retry-After）；
* 任何错误信息与日志都不包含 API key（错误文本统一过 ``redact``）；
* 返回结果归一为 ``host/ip/port/url/title/product/raw_excerpt``，不保留大 banner。

scope 判定、分页、去重、导入在 :mod:`qsight.core.asset_search` 里完成。
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

import httpx

#: 支持的 provider（顺序即 UI/预览默认顺序）。
PROVIDER_KINDS: tuple[str, ...] = ("fofa", "hunter", "quake")

#: 硬上限（配置/请求只能收紧，不能放大）。
MAX_RESULTS_HARD = 500
PAGE_SIZE_HARD = 100
MAX_PAGES_HARD = 10
MAX_RETRIES_HARD = 5
MAX_TIMEOUT_S = 60.0
MIN_TIMEOUT_S = 0.5
MAX_RATE_LIMIT_S = 30.0
MAX_BACKOFF_S = 10.0
MAX_QUERY_CHARS = 1_000
MAX_URL_CHARS = 1_024

#: 明确标识客户端；FOFA 对默认 python UA 不友好，带 UA 时 key-only 可用。
USER_AGENT = "Mozilla/5.0 (compatible; QSight-AssetSearch/0.4; +https://qsight.local)"

#: 常见 Web 端口：协议未知时凭端口推断是否构造 http(s) URL。
_WEB_PORTS = frozenset({80, 443, 8000, 8001, 8080, 8443, 8888, 9443})

#: Quake service.name 里属于「传输/协议名」而非产品名的值。
_GENERIC_SERVICE_NAMES = frozenset({"http", "https", "tcp", "udp", "tls", "ssl", "http-proxy"})

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

#: 日志里出现的凭据型 query 参数（FOFA 的 key、Hunter 的 api-key 等）。
#: httpx 会在 INFO 级别打印完整请求 URL（含 query），所以这里在 logger 上统一脱敏，
#: 避免 API key 进入应用日志（不依赖调用方记得关日志）。
_URL_SECRET_RE = re.compile(
    r"([?&](?:key|api[-_]?key|apikey|token|access[-_]?token|secret|password)=)[^&\s\"']+",
    re.I,
)


def _scrub_log_arg(arg: Any) -> Any:
    if isinstance(arg, str):
        return _URL_SECRET_RE.sub(r"\1***", arg)
    if isinstance(arg, httpx.URL):
        return _URL_SECRET_RE.sub(r"\1***", str(arg))
    return arg


class _HttpxSecretFilter(logging.Filter):
    """把 httpx 请求日志参数里的 ``key=``/``api-key=``/``token=`` 等值替换为 ``***``。"""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.args, dict):
                record.args = {k: _scrub_log_arg(v) for k, v in record.args.items()}
            elif record.args:
                record.args = tuple(_scrub_log_arg(a) for a in record.args)
        except Exception:  # noqa: BLE001 - 日志脱敏失败不能影响请求
            pass
        return True


def install_httpx_secret_filter() -> None:
    """幂等地给 ``httpx`` logger 装上凭据脱敏 filter。"""
    logger = logging.getLogger("httpx")
    if not any(isinstance(f, _HttpxSecretFilter) for f in logger.filters):
        logger.addFilter(_HttpxSecretFilter())


install_httpx_secret_filter()


class ProviderError(Exception):
    """provider 调用失败（消息已脱敏，不含 key/请求 URL）。"""

    def __init__(self, message: str, *, code: str = "provider_error", status: int = 0,
                 retryable: bool = False, provider: str = "") -> None:
        super().__init__(message)
        self.message = str(message)
        self.code = str(code or "provider_error")
        self.status = int(status or 0)
        self.retryable = bool(retryable)
        self.provider = str(provider or "")


@dataclass(frozen=True)
class ProviderDef:
    kind: str
    label: str
    default_base_url: str
    path: str
    default_query_template: str
    default_ip_template: str
    key_setting: str
    email_setting: str
    base_url_setting: str
    allow_hosts: tuple[str, ...]
    env_key: str


PROVIDER_DEFS: dict[str, ProviderDef] = {
    "fofa": ProviderDef(
        kind="fofa",
        label="FOFA",
        default_base_url="https://fofa.info",
        path="/api/v1/search/all",
        default_query_template='domain="{domain}"',
        default_ip_template='ip="{target}"',
        key_setting="fofa_key",
        email_setting="fofa_email",
        base_url_setting="fofa_base_url",
        allow_hosts=("fofa.info",),
        env_key="QS_FOFA_KEY",
    ),
    "hunter": ProviderDef(
        kind="hunter",
        label="Hunter",
        default_base_url="https://hunter.qianxin.com",
        path="/openApi/search",
        default_query_template='domain="{domain}"',
        default_ip_template='ip="{target}"',
        key_setting="hunter_api_key",
        email_setting="",
        base_url_setting="hunter_base_url",
        allow_hosts=("hunter.qianxin.com",),
        env_key="QS_HUNTER_API_KEY",
    ),
    "quake": ProviderDef(
        kind="quake",
        label="Quake",
        default_base_url="https://quake.360.net",
        path="/api/v3/search/quake_service",
        default_query_template='domain:"{domain}"',
        default_ip_template='ip:"{target}"',
        key_setting="quake_api_key",
        email_setting="",
        base_url_setting="quake_base_url",
        allow_hosts=("quake.360.net",),
        env_key="QS_QUAKE_API_KEY",
    ),
}


def provider_def(kind: str) -> ProviderDef:
    key = str(kind or "").strip().lower()
    found = PROVIDER_DEFS.get(key)
    if found is None:
        raise ValueError(f"未知的 provider：{kind}")
    return found


@dataclass
class ProviderConfig:
    """单个 provider 的生效配置（secret 只在内存里，绝不进日志/响应）。"""

    kind: str
    enabled: bool = True
    base_url: str = ""
    email: str = ""
    api_key: str = ""
    query_template: str = ""
    raw_query: str = ""
    max_results: int = 100
    page_size: int = 50
    max_pages: int = 3
    timeout_s: float = 15.0
    rate_limit_s: float = 1.0
    max_retries: int = 2
    retry_backoff_s: float = 1.0

    @property
    def definition(self) -> ProviderDef:
        return provider_def(self.kind)

    @property
    def label(self) -> str:
        return self.definition.label

    @property
    def configured(self) -> bool:
        return bool(str(self.api_key or "").strip())

    @property
    def endpoint(self) -> str:
        return resolve_endpoint(self.kind, self.base_url or self.definition.default_base_url)


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def redact(text: Any, secrets: Iterable[str] = ()) -> str:
    """把已知凭据从文本里抹掉，并压成单行短文本。"""
    out = str(text or "")
    for secret in secrets or ():
        s = str(secret or "")
        if s and len(s) >= 3:
            out = out.replace(s, "***")
    out = re.sub(r"\s+", " ", out).strip()
    return out[:300]


def clamp_int(value: Any, *, default: int, low: int, high: int) -> int:
    try:
        got = int(value)
    except (TypeError, ValueError):
        return int(default)
    return max(int(low), min(int(high), got))


def clamp_float(value: Any, *, default: float, low: float, high: float) -> float:
    try:
        got = float(value)
    except (TypeError, ValueError):
        return float(default)
    if got != got:  # NaN
        return float(default)
    return max(float(low), min(float(high), got))


def validate_base_url(kind: str, url: Any, *, allow_empty: bool = False) -> str:
    """校验 provider base_url：https + 官方域名允许列表；返回 ``https://host`` 原点。

    只接受 origin（忽略/丢弃 path）；拒绝 userinfo、query、fragment、非 443 端口。
    这样任务/worker 即使能改 base_url 也无法把出站请求指向任意地址（防 SSRF）。
    """
    definition = provider_def(kind)
    raw = str(url or "").strip()
    if not raw:
        if allow_empty:
            return ""
        raise ValueError("base_url 不能为空")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise ValueError("base_url 不是合法 URL") from exc
    if parts.scheme.lower() != "https":
        raise ValueError("base_url 必须使用 https")
    if parts.username or parts.password:
        raise ValueError("base_url 不能包含用户名/口令")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("base_url 缺少主机名")
    if port not in (None, 443):
        raise ValueError("base_url 只允许默认 https 端口")
    if not any(host == allowed or host.endswith("." + allowed) for allowed in definition.allow_hosts):
        allowed = " / ".join(definition.allow_hosts)
        raise ValueError(f"{definition.label} base_url 只允许官方域名（{allowed}）")
    return f"https://{host}"


def resolve_endpoint(kind: str, base_url: Any) -> str:
    """把配置的 base_url 归一为固定 API endpoint（路径由适配器决定）。"""
    definition = provider_def(kind)
    origin = validate_base_url(kind, base_url or definition.default_base_url)
    return origin + definition.path


# --------------------------------------------------------------------------- #
# 基础类型 / 主机归一
# --------------------------------------------------------------------------- #
def normalize_host(value: Any) -> str:
    """小写、去空白/尾点/方括号，IP 字面量规范化。非法字符返回原小写串（由 scope 校验拒绝）。"""
    h = str(value or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    h = h.rstrip(".")
    if not h:
        return ""
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        return h


def valid_host(host: str) -> bool:
    """主机名或 IP 字面量是否合法（用于 scope 校验前的基础清洗）。"""
    h = normalize_host(host)
    if not h or len(h) > 253:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if ":" in h or "/" in h or " " in h:
        return False
    labels = h.split(".")
    if len(labels) < 2 and h != "localhost":
        return False
    return all(bool(_LABEL_RE.match(label)) for label in labels)


def _format_host_for_url(host: str) -> str:
    h = normalize_host(host)
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return h
    return f"[{ip}]" if ip.version == 6 else h


def _as_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _as_ip(value: Any) -> str:
    raw = str(value or "").strip().strip("[]")
    if not raw:
        return ""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = " ".join(str(x) for x in value if x is not None)
    s = re.sub(r"\s+", " ", str(value)).strip()
    return s[:limit]


def _first_str(raw: dict, *keys: str) -> str:
    for key in keys:
        value = raw.get(key)
        if isinstance(value, (list, tuple)):
            for item in value:
                if item not in (None, ""):
                    return str(item)
        elif value not in (None, ""):
            return str(value)
    return ""


def _strip_userinfo(url: str) -> str:
    """去掉 URL 中的 user:pass@（第三方返回的 URL 可能带凭据，不能写进资产/日志）。"""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if parts.username is None and parts.password is None:
        return url
    netloc = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        port = None
    if ":" in netloc:
        netloc = f"[{netloc}]"
    if port:
        netloc = f"{netloc}:{port}"
    return parts._replace(netloc=netloc).geturl()


def _canonical_url(scheme: str, host: str, port: int | None, path: str = "/", query: str = "") -> str:
    """规范化 URL：小写 scheme/host，默认端口省略，路径至少 ``/``，去 fragment。"""
    host_s = _format_host_for_url(host)
    port_part = ""
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port_part = f":{port}"
    path_s = path or "/"
    if not path_s.startswith("/"):
        path_s = "/" + path_s
    url = f"{scheme}://{host_s}{port_part}{path_s}"
    if query:
        url += f"?{query}"
    if len(url) > MAX_URL_CHARS:
        # 超长 query 对资产探测没有价值；截到上限（保留 scheme/host/path）
        url = url[:MAX_URL_CHARS]
    return url


def canonicalize_http_url(url: Any) -> str:
    """把 http(s) URL 归一成与预览一致的规范形态（小写 host、去默认端口/fragment）。

    非 http(s)、畸形或带 userinfo 的 URL 原样返回——由调用方（scope 校验）拒绝，
    这样导入时不会因为 ``https://HOST:443/path#x`` 这类写法产生重复资产。
    """
    raw = str(url or "").strip()
    if not raw or len(raw) > 4_096:
        return raw[:MAX_URL_CHARS]
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if parts.scheme.lower() not in ("http", "https"):
        return raw
    if parts.username is not None or parts.password is not None:
        return raw
    host = normalize_host(parts.hostname or "")
    if not host:
        return raw
    try:
        port = parts.port
    except ValueError:
        return raw
    scheme = parts.scheme.lower()
    if port is None:
        port = 443 if scheme == "https" else 80
    return _canonical_url(scheme, host, port, parts.path or "/", parts.query)


def _split_host_value(value: Any) -> tuple[str, int | None]:
    """解析裸 host / host:port / [v6]:port（非 URL 形态）。"""
    raw = str(value or "").strip()
    if not raw:
        return "", None
    if "://" in raw:
        return "", None
    raw = raw.split("/", 1)[0].strip()
    if raw.startswith("["):
        host, _, rest = raw.partition("]")
        return normalize_host(host.lstrip("[")), _as_port(rest.lstrip(":"))
    if raw.count(":") == 1:
        host, _, port = raw.partition(":")
        if port.isdigit():
            return normalize_host(host), _as_port(port)
    return normalize_host(raw), None


@dataclass
class _Extracted:
    """provider 原始结果 → 规范化之前的统一字段。"""

    raw_url: str = ""
    host: str = ""
    ip: str = ""
    port: Any = None
    title: str = ""
    product: str = ""
    protocol: str = ""
    service_name: str = ""
    banner: str = ""
    has_web: bool | None = None


def _normalize_extracted(provider: str, ex: _Extracted) -> dict[str, Any]:
    """统一规范化：host/ip/port/url/title/product/raw_excerpt。

    注意：这里不做 scope 判定。若 ``host`` 字段与 URL host 不一致，两者都保留，
    由 scope 校验以 ``host_url_mismatch`` 丢弃（防伪造 ``host`` 绕过范围检查）。
    """
    raw_url = str(ex.raw_url or "").strip()
    host_field = str(ex.host or "").strip()
    if "://" in host_field:
        if not raw_url:
            raw_url = host_field
        host_field = ""

    url_parsed = None
    url_host = ""
    url_port: int | None = None
    url_scheme = ""
    url_path = "/"
    url_query = ""
    if raw_url:
        try:
            parts = urlsplit(_strip_userinfo(raw_url))
        except ValueError:
            parts = None
        if parts is not None and parts.scheme.lower() in ("http", "https"):
            try:
                explicit_port = parts.port
            except ValueError:
                explicit_port = None
            url_host = normalize_host(parts.hostname or "")
            if url_host:
                url_scheme = parts.scheme.lower()
                url_port = explicit_port or (443 if url_scheme == "https" else 80)
                url_path = parts.path or "/"
                url_query = parts.query
                url_parsed = parts

    host_from_field, port_from_field = _split_host_value(host_field)
    host = host_from_field or url_host
    if not host:
        host = normalize_host(str(ex.ip or ""))

    raw_port = _as_port(ex.port)
    port: int | None = None
    if url_parsed is not None:
        port = url_port
    else:
        port = raw_port or port_from_field

    protocol = _text(ex.protocol, 32).lower()
    service_name = _text(ex.service_name, 32).lower()

    url = ""
    host_for_url = url_host if url_parsed is not None else host
    if url_parsed is not None:
        url = _canonical_url(url_scheme, host_for_url, url_port, url_path, url_query)
    elif host:
        web_signal = (
            bool(ex.has_web)
            or protocol in ("http", "https", "ws", "wss")
            or service_name in ("http", "https")
            or (port in _WEB_PORTS)
        )
        if web_signal:
            if port is None:
                scheme = "https" if (protocol in ("https", "tls", "ssl") or service_name == "https") else "http"
                port = 443 if scheme == "https" else 80
            else:
                scheme = "https" if (
                    protocol in ("https", "tls", "ssl")
                    or service_name == "https"
                    or port in (443, 8443, 9443)
                ) else "http"
            url = _canonical_url(scheme, host, port, "/", "")
        # 非 Web 服务（ssh/rdp/...）不伪造 URL：由导入层写成 host:port 的 service。

    ip = _as_ip(ex.ip)
    if not ip:
        ip = _as_ip(host)

    title = _text(ex.title, 300)
    product = _text(ex.product, 120)
    excerpt = _text(ex.banner, 240)

    return {
        "host": host,
        "ip": ip,
        "port": port,
        "url": url,
        "title": title,
        "product": product,
        "raw_excerpt": excerpt,
    }


def primary_asset_spec(item: dict[str, Any]) -> tuple[str, str]:
    """预览项 → 将写入 assets 的 ``(type, value)``（导入/去重都用同一把尺）。

    * 有 http(s) URL → ``service`` / URL；
    * 非 Web 服务（host:port）→ ``service`` / ``host:port``；
    * 只有主机 → ``host`` / host。
    """
    host = normalize_host(item.get("host"))
    url = str(item.get("url") or "").strip()
    port = _as_port(item.get("port"))
    if url:
        return "service", url[:512]
    if host:
        try:
            ip = ipaddress.ip_address(host)
            h = f"[{ip}]" if ip.version == 6 else host
        except ValueError:
            h = host
        if port:
            return "service", f"{h}:{port}"[:512]
        return "host", h[:512]
    return "", ""


def host_asset_key(host: str, port: int | None, url: str = "") -> str:
    """资产图里 host 节点的 value：非默认端口带 ``host:port``（与 asset_graph._host_of 对齐）。"""
    h = normalize_host(host)
    if not h:
        return ""
    if url:
        try:
            sp = urlsplit(url)
            p = sp.port
        except ValueError:
            p = None
        if p and p not in (80, 443):
            return f"{h}:{p}"
        return h
    p = _as_port(port)
    if p and p not in (80, 443):
        return f"{h}:{p}"
    return h


def _is_false_flag(value: Any) -> bool:
    if value is None or value is False or value == 0:
        return True
    if isinstance(value, str) and value.strip().lower() in ("", "0", "false", "no", "none"):
        return True
    return False


# --------------------------------------------------------------------------- #
# 受控 HTTP
# --------------------------------------------------------------------------- #
def _retry_after_seconds(resp: httpx.Response, *, fallback: float) -> float:
    raw = resp.headers.get("retry-after")
    if not raw:
        return fallback
    try:
        got = float(str(raw).strip())
    except (TypeError, ValueError):
        return fallback
    if got != got or got < 0:
        return fallback
    return min(got, MAX_BACKOFF_S)


def _error_detail(resp: httpx.Response, secrets: Iterable[str]) -> str:
    """从错误响应里取一段脱敏摘要；绝不包含请求 URL/参数。"""
    try:
        text = resp.text or ""
    except Exception:  # noqa: BLE001
        text = ""
    msg = ""
    try:
        data = resp.json()
        if isinstance(data, dict):
            for key in ("errmsg", "message", "msg", "error", "detail"):
                val = data.get(key)
                if isinstance(val, (str, int, float)) and not _is_false_flag(val):
                    msg = str(val)
                    break
    except Exception:  # noqa: BLE001
        pass
    if not msg:
        msg = text[:200]
    msg = redact(msg, secrets)
    return f"：{msg}" if msg else ""


async def request_json(
    method: str,
    url: str,
    *,
    provider: str,
    secrets: Iterable[str] = (),
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout_s: float = 15.0,
    max_retries: int = 2,
    backoff_s: float = 1.0,
) -> Any:
    """受控 JSON 请求：固定 UA、不跟随重定向、不读环境代理、有界重试。

    重试范围：HTTP 429、超时、瞬时网络/连接错误。其它 4xx/5xx 直接报错，避免重试风暴。
    """
    secrets = tuple(s for s in secrets or () if str(s or "").strip())
    timeout_s = clamp_float(timeout_s, default=15.0, low=MIN_TIMEOUT_S, high=MAX_TIMEOUT_S)
    retries = clamp_int(max_retries, default=2, low=0, high=MAX_RETRIES_HARD)
    backoff = clamp_float(backoff_s, default=1.0, low=0.0, high=MAX_BACKOFF_S)
    attempts = retries + 1
    base_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if headers:
        base_headers.update({str(k): str(v) for k, v in headers.items()})
    last_error: ProviderError | None = None
    for attempt in range(attempts):
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(timeout_s),
                trust_env=False,
                follow_redirects=False,
            ) as client:
                resp = await client.request(
                    method.upper(), url, params=params, headers=base_headers, json=json_body,
                )
        except httpx.TimeoutException:
            last_error = ProviderError(
                f"{provider} 请求超时（{timeout_s:g}s）", code="timeout",
                retryable=True, provider=provider,
            )
        except httpx.HTTPError as exc:
            last_error = ProviderError(
                f"{provider} 网络请求失败（{type(exc).__name__}）", code="transport",
                retryable=True, provider=provider,
            )
        else:
            status = int(resp.status_code)
            if 200 <= status < 300:
                try:
                    return resp.json()
                except ValueError:
                    raise ProviderError(
                        f"{provider} 返回了非 JSON 响应", code="bad_json",
                        status=status, provider=provider,
                    ) from None
            detail = _error_detail(resp, secrets)
            if status == 429:
                last_error = ProviderError(
                    f"{provider} 限流（HTTP 429）{detail}", code="rate_limited",
                    status=429, retryable=True, provider=provider,
                )
                if attempt < attempts - 1:
                    wait = _retry_after_seconds(resp, fallback=backoff * (2 ** attempt))
                    await asyncio.sleep(max(0.0, min(wait, MAX_BACKOFF_S)))
                    continue
                raise last_error
            if status in (401, 403):
                raise ProviderError(
                    f"{provider} 鉴权失败（HTTP {status}），请检查 API Key/套餐权限",
                    code="auth", status=status, provider=provider,
                )
            if status == 400:
                raise ProviderError(
                    f"{provider} 拒绝了查询（HTTP 400）{detail}", code="bad_request",
                    status=400, provider=provider,
                )
            if 300 <= status < 400:
                raise ProviderError(
                    f"{provider} 返回重定向（HTTP {status}），已按安全策略拒绝跟随",
                    code="redirect", status=status, provider=provider,
                )
            raise ProviderError(
                f"{provider} 返回 HTTP {status}{detail}", code="http_error",
                status=status, provider=provider,
            )
        # 可重试的异常路径（超时/网络错误）
        if attempt < attempts - 1:
            await asyncio.sleep(max(0.0, min(backoff * (2 ** attempt), MAX_BACKOFF_S)))
            continue
        raise last_error
    raise last_error or ProviderError(f"{provider} 请求失败", provider=provider)


# --------------------------------------------------------------------------- #
# Provider 适配器
# --------------------------------------------------------------------------- #
class AssetSearchProvider:
    """provider 适配器基类（接口对齐 docs/370 §3）。"""

    kind: str = ""
    label: str = ""

    def __init__(self, config: ProviderConfig) -> None:
        self.kind = str(config.kind or self.kind)
        self.config = config
        self.label = self.definition.label

    @property
    def definition(self) -> ProviderDef:
        return provider_def(self.kind)

    @property
    def endpoint(self) -> str:
        return resolve_endpoint(self.kind, self.config.base_url or self.definition.default_base_url)

    def _secrets(self) -> tuple[str, ...]:
        return tuple(s for s in (self.config.api_key,) if s)

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:  # pragma: no cover - 抽象
        raise NotImplementedError

    async def fetch_page(self, query: str, *, page: int, size: int) -> tuple[list[dict[str, Any]], bool]:
        """拉取一页并规范化；返回 ``(norm_items, has_more)``。"""
        raise NotImplementedError

    async def test_connection(self, query: str, *, size: int = 5) -> list[dict[str, Any]]:
        """连通性测试：只拉一页小样本，返回规范化结果。"""
        items, _ = await self.fetch_page(query, page=1, size=size)
        return items


class FofaProvider(AssetSearchProvider):
    kind = "fofa"
    #: 请求字段顺序必须与结果行（list）对齐；只取必要字段，不请求大 banner。
    FIELDS: tuple[str, ...] = ("host", "ip", "port", "title", "domain", "protocol", "server")

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        return _normalize_extracted("fofa", _Extracted(
            raw_url=_first_str(raw, "url"),
            host=_first_str(raw, "host", "hostname"),
            ip=_first_str(raw, "ip"),
            port=raw.get("port"),
            title=_first_str(raw, "title", "web_title"),
            product=_first_str(raw, "product", "server"),
            protocol=_first_str(raw, "protocol"),
            service_name=_first_str(raw, "service"),
            banner=_first_str(raw, "banner", "body"),
        ))

    async def fetch_page(self, query: str, *, page: int, size: int) -> tuple[list[dict[str, Any]], bool]:
        cfg = self.config
        key = str(cfg.api_key or "")
        q = str(query or "")
        if len(q.encode("utf-8")) > MAX_QUERY_CHARS:
            raise ProviderError("FOFA 查询语句过长", code="bad_query", provider="fofa")
        params: dict[str, Any] = {
            "key": key,
            "qbase64": base64.b64encode(q.encode("utf-8")).decode("ascii"),
            "fields": ",".join(self.FIELDS),
            "page": int(page),
            "size": int(size),
        }
        if cfg.email:
            params["email"] = cfg.email
        data = await request_json(
            "GET", self.endpoint, provider="fofa", secrets=self._secrets(), params=params,
            timeout_s=cfg.timeout_s, max_retries=cfg.max_retries, backoff_s=cfg.retry_backoff_s,
        )
        if not isinstance(data, dict):
            raise ProviderError("FOFA 响应格式异常", code="bad_response", provider="fofa")
        err = data.get("error")
        if not _is_false_flag(err):
            msg = data.get("errmsg") or data.get("message") or (err if isinstance(err, str) else "")
            raise ProviderError(
                f"FOFA 返回错误：{redact(msg or '未知错误', self._secrets())}",
                code="provider_error", provider="fofa",
            )
        rows = data.get("results")
        if rows is None:
            rows = data.get("data")
        items: list[dict[str, Any]] = []
        if isinstance(rows, list):
            for row in rows[: max(0, int(size)) * 2 + 5]:
                if isinstance(row, dict):
                    raw = dict(row)
                elif isinstance(row, (list, tuple)):
                    raw = dict(zip(self.FIELDS, row))
                elif isinstance(row, str):
                    raw = {"host": row}
                else:
                    continue
                if raw:
                    items.append(self.normalize(raw))
        total = 0
        try:
            total = int(data.get("total") or 0)
        except (TypeError, ValueError):
            total = 0
        if total > 0:
            has_more = int(page) * int(size) < total
        else:
            has_more = len(items) >= int(size)
        return items, has_more


class HunterProvider(AssetSearchProvider):
    kind = "hunter"
    #: Hunter 官方常见 page_size 为 10/50/100；其它值归一到最近档（向上取，结果由上层截断）。
    PAGE_SIZES = (10, 50, 100)

    def _page_size(self, size: int) -> int:
        wanted = max(1, int(size))
        for allowed in self.PAGE_SIZES:
            if wanted <= allowed:
                return allowed
        return self.PAGE_SIZES[-1]

    async def fetch_page(self, query: str, *, page: int, size: int) -> tuple[list[dict[str, Any]], bool]:
        cfg = self.config
        key = str(cfg.api_key or "")
        q = str(query or "")
        if len(q.encode("utf-8")) > MAX_QUERY_CHARS:
            raise ProviderError("Hunter 查询语句过长", code="bad_query", provider="hunter")
        # RFC 4648 base64url（+ → -, / → _），保留 padding；与官方示例/Go SDK 一致。
        encoded = base64.urlsafe_b64encode(q.encode("utf-8")).decode("ascii")
        params: dict[str, Any] = {
            "api-key": key,
            "search": encoded,
            "page": int(page),
            "page_size": self._page_size(size),
            "is_web": 3,  # 1=仅 Web 2=仅非 Web 3=全部
        }
        data = await request_json(
            "GET", self.endpoint, provider="hunter", secrets=self._secrets(), params=params,
            timeout_s=cfg.timeout_s, max_retries=cfg.max_retries, backoff_s=cfg.retry_backoff_s,
        )
        if not isinstance(data, dict):
            raise ProviderError("Hunter 响应格式异常", code="bad_response", provider="hunter")
        code = data.get("code")
        if not _is_false_flag(code) and str(code) != "200":
            msg = data.get("message") or data.get("msg") or data.get("error") or ""
            raise ProviderError(
                f"Hunter 返回错误（code={redact(code, self._secrets())}）："
                f"{redact(msg or '未知错误', self._secrets())}",
                code="provider_error", provider="hunter",
            )
        payload = data.get("data")
        rows: list[Any] = []
        if isinstance(payload, dict):
            arr = payload.get("arr")
            if arr is None:
                arr = payload.get("list") or payload.get("items")
            if isinstance(arr, list):
                rows = arr
        elif isinstance(payload, list):
            rows = payload
        items: list[dict[str, Any]] = []
        for raw in rows:
            if isinstance(raw, dict):
                items.append(self.normalize(raw))
        total = 0
        if isinstance(payload, dict):
            try:
                total = int(payload.get("total") or 0)
            except (TypeError, ValueError):
                total = 0
        requested = self._page_size(size)
        if total > 0:
            has_more = int(page) * requested < total
        else:
            has_more = len(items) >= requested
        return items, has_more

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        components = raw.get("component") or raw.get("components") or []
        names: list[str] = []
        if isinstance(components, list):
            for comp in components[:3]:
                if isinstance(comp, dict):
                    name = _text(comp.get("name") or comp.get("product") or "", 60)
                    version = _text(comp.get("version") or "", 30)
                    if name:
                        names.append(f"{name} {version}".strip())
                elif isinstance(comp, str) and comp.strip():
                    names.append(_text(comp, 60))
        elif isinstance(components, str):
            names.append(_text(components, 80))
        product = _first_str(raw, "product") or " / ".join(names) or _first_str(raw, "server")
        url = _first_str(raw, "url", "web_url")
        # url 存在时以 URL host 为准（Hunter 的 domain 字段有时是根域而非子域，不能当成不一致）。
        host = "" if url else _first_str(raw, "host", "domain")
        return _normalize_extracted("hunter", _Extracted(
            raw_url=url,
            host=host,
            ip=_first_str(raw, "ip"),
            port=raw.get("port"),
            title=_first_str(raw, "title", "web_title"),
            product=product,
            protocol=_first_str(raw, "protocol"),
            service_name=_first_str(raw, "service"),
            banner=_first_str(raw, "banner", "body"),
        ))


class QuakeProvider(AssetSearchProvider):
    kind = "quake"

    async def fetch_page(self, query: str, *, page: int, size: int) -> tuple[list[dict[str, Any]], bool]:
        cfg = self.config
        key = str(cfg.api_key or "")
        q = str(query or "")
        if len(q.encode("utf-8")) > MAX_QUERY_CHARS:
            raise ProviderError("Quake 查询语句过长", code="bad_query", provider="quake")
        start = max(0, (int(page) - 1) * int(size))
        body = {"query": q, "start": start, "size": int(size)}
        data = await request_json(
            "POST", self.endpoint, provider="quake", secrets=self._secrets(),
            headers={"X-QuakeToken": key, "Content-Type": "application/json"},
            json_body=body,
            timeout_s=cfg.timeout_s, max_retries=cfg.max_retries, backoff_s=cfg.retry_backoff_s,
        )
        if not isinstance(data, dict):
            raise ProviderError("Quake 响应格式异常", code="bad_response", provider="quake")
        code = data.get("code")
        if not _is_false_flag(code) and str(code) != "200":
            msg = data.get("message") or data.get("msg") or data.get("error") or ""
            raise ProviderError(
                f"Quake 返回错误（code={redact(code, self._secrets())}）："
                f"{redact(msg or '未知错误', self._secrets())}",
                code="provider_error", provider="quake",
            )
        rows = data.get("data")
        if isinstance(rows, dict):
            rows = rows.get("items") or rows.get("list") or rows.get("result")
        items: list[dict[str, Any]] = []
        if isinstance(rows, list):
            for raw in rows:
                if isinstance(raw, dict):
                    items.append(self.normalize(raw))
        total = 0
        meta = data.get("meta")
        if isinstance(meta, dict):
            pagination = meta.get("pagination")
            if isinstance(pagination, dict):
                try:
                    total = int(pagination.get("total") or 0)
                except (TypeError, ValueError):
                    total = 0
        if total > 0:
            has_more = start + int(size) < total
        else:
            has_more = len(items) >= int(size)
        return items, has_more

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        service = raw.get("service") if isinstance(raw.get("service"), dict) else {}
        http = service.get("http") if isinstance(service.get("http"), dict) else {}
        tls = service.get("tls") if isinstance(service.get("tls"), dict) else {}
        name = _text(service.get("name") or "", 32).lower()
        ip = _first_str(raw, "ip", "ip_str")
        host = _first_str(raw, "hostname", "host")
        if not host and http:
            host = _first_str(http, "host")
        if not host:
            host = _first_str(raw, "domain") or ip
        server = _first_str(http, "server") or _first_str(service, "server") or _first_str(service, "product")
        product = _first_str(raw, "product") or server
        if not product and name and name not in _GENERIC_SERVICE_NAMES:
            product = name
        protocol = "https" if (tls or name == "https") else ("http" if (http or name == "http") else name)
        has_web = bool(http) or name in ("http", "https")
        return _normalize_extracted("quake", _Extracted(
            host=host,
            ip=ip,
            port=raw.get("port"),
            title=_first_str(http, "title") or _first_str(raw, "title"),
            product=product,
            protocol=protocol,
            service_name=name,
            banner=_first_str(http, "body") or _first_str(raw, "banner"),
            has_web=has_web,
        ))


_ADAPTERS: dict[str, type[AssetSearchProvider]] = {
    "fofa": FofaProvider,
    "hunter": HunterProvider,
    "quake": QuakeProvider,
}


def build_provider(config: ProviderConfig) -> AssetSearchProvider:
    """按 kind 构造适配器（未知 kind 抛 ValueError）。"""
    definition = provider_def(config.kind)
    cls = _ADAPTERS.get(definition.kind)
    if cls is None:  # pragma: no cover - 与 PROVIDER_DEFS 保持一致
        raise ValueError(f"未知的 provider：{config.kind}")
    # 在构造时校验 base_url（allowlist/https），避免到发请求时才发现配置被篡改。
    resolve_endpoint(definition.kind, config.base_url or definition.default_base_url)
    return cls(config)


def default_query_template(kind: str) -> str:
    return provider_def(kind).default_query_template


def default_ip_template(kind: str) -> str:
    return provider_def(kind).default_ip_template


def render_query(template: str, target: str) -> str:
    """把查询模板里的 ``{domain}`` / ``{root_domain}`` / ``{target}`` / ``{ip}`` / ``{host}`` 替换为目标值。"""
    out = str(template or "")
    value = str(target or "")
    for key in ("domain", "root_domain", "target", "ip", "host"):
        out = out.replace("{" + key + "}", value)
    return out.strip()


__all__ = [
    "AssetSearchProvider", "FofaProvider", "HunterProvider", "QuakeProvider",
    "PROVIDER_DEFS", "PROVIDER_KINDS", "ProviderConfig", "ProviderDef", "ProviderError",
    "USER_AGENT", "build_provider", "canonicalize_http_url", "clamp_float", "clamp_int",
    "default_ip_template", "default_query_template", "host_asset_key", "normalize_host",
    "primary_asset_spec",
    "provider_def", "redact", "render_query", "request_json", "resolve_endpoint",
    "valid_host", "validate_base_url",
]
