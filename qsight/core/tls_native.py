"""原生 TLS legacy renegotiation 传输（http_request 的正向优化）。

背景（docs/329 / 328 / 326）：
  部分老旧 HTTPS 服务不支持 RFC 5746 secure renegotiation，本机 OpenSSL 3
  默认拒绝握手，报 ``[SSL: UNSAFE_LEGACY_RENEGOTIATION_DISABLED]``。
  以前只能让 worker 放弃 http_request 改用 bash 里的 curl/Python 原始 socket，
  既丢连接池/台账/审批，又多消耗步数。

这里把兼容握手收进工具层：

  * 仅对**实际出现 legacy renegotiation 错误**的 host 生效（按 host 记忆，
    挂在 task_memo 里跨意图共享），其余 host 继续使用默认 HTTP 客户端；
  * 用独立 SSLContext 设置 ``ssl.OP_LEGACY_SERVER_CONNECT``，**默认仍校验证书**
    （``create_default_context()``）；只有本题已有 ``_insecure`` 策略时才关闭校验；
  * 重试复用同一 httpx.AsyncClient 约定：``_egress_guard`` 逐跳门禁、
    follow_redirects、timeout、headers/body 全部保持不变；响应回到 http_request
    正常记账/落 exchange；
  * 重试仍失败时抛 :class:`LegacyRetryFailed`，由 http_request 用原 TLS 错误生成
    ``tool_tls`` 结论并附上自动重试的真实原因（不误写成目标不可达）。
"""

from __future__ import annotations

import time
from typing import Any

#: legacy renegotiation 错误特征（小写匹配 类型名 + 消息 + 异常链）。
LEGACY_MARKERS = (
    "unsafe_legacy_renegotiation_disabled",
    "unsafe legacy renegotiation disabled",
    "legacy renegotiation",
    "legacy_renegotiation",
    "legacy-renegotiation",
    "legacy server connect",
)
#: 证书校验类错误（自签/未知 CA/主机名不匹配等）——不能当成 legacy 重试。
_CERT_MARKERS = (
    "certificate_verify_failed",
    "certificate verify failed",
    "certificate verify error",
    "self signed",
    "self-signed",
    "unknown ca",
    "cert_verify",
)
#: 带 SSL 字样但其实"端口不是 TLS/协议选错"的错误，不混入 legacy 重试。
_NON_LEGACY_MARKERS = ("wrong_version_number", "wrong version number")


class LegacyRetryFailed(Exception):
    """默认客户端遇到 legacy renegotiation，原生兼容传输重试也失败。"""

    def __init__(self, original: BaseException, retry: BaseException) -> None:
        self.original = original
        self.retry = retry
        super().__init__(
            f"legacy TLS retry failed: {type(retry).__name__}: {str(retry)[:200]}")


def _chain_text(exc: Any) -> str:
    """异常链（含 __cause__/__context__/ExceptionGroup）→ 小写文本。"""
    if not isinstance(exc, BaseException):
        return str(exc or "").lower()
    out: list[str] = []
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        out.append(type(cur).__name__)
        out.append(str(cur))
        if isinstance(cur, BaseExceptionGroup):
            stack.extend(list(cur.exceptions))
        for nxt in (cur.__cause__, cur.__context__):
            if nxt is not None and id(nxt) not in seen:
                stack.append(nxt)
    return " ".join(out).lower()


def is_legacy_renegotiation_error(exc: Any) -> bool:
    """是否为本机拒绝 legacy renegotiation 的握手错误（含 httpx 包装/异常链）。"""
    blob = _chain_text(exc)
    if not blob:
        return False
    if any(m in blob for m in _NON_LEGACY_MARKERS):
        return False
    return any(m in blob for m in LEGACY_MARKERS)


def is_cert_verification_error(exc: Any) -> bool:
    """是否证书校验失败（自签/未知 CA/主机名不匹配等）。"""
    return any(m in _chain_text(exc) for m in _CERT_MARKERS)


def legacy_renegotiation_available() -> bool:
    """当前 Python/OpenSSL 是否暴露 OP_LEGACY_SERVER_CONNECT。"""
    import ssl

    return hasattr(ssl, "OP_LEGACY_SERVER_CONNECT")


def build_legacy_ssl_context(*, insecure: bool = False) -> Any:
    """构造允许 legacy renegotiation 的客户端 SSLContext。

    证书校验默认保持开启（``create_default_context`` → CERT_REQUIRED + 主机名校验）。
    ``insecure=True`` 只在调用方已按本题策略启用 ``_insecure`` 时传入。
    """
    import ssl

    if not hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        raise RuntimeError("当前 Python/OpenSSL 不支持 ssl.OP_LEGACY_SERVER_CONNECT")
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return ctx


#: ToolContext.extra keys holding HTTP client pools (closed by ``ToolContext.close_client``).
CLIENT_EXTRA_KEYS = ("_client", "_insecure_client",
                     "_legacy_tls_client", "_legacy_tls_insecure_client")


def legacy_client(ctx: Any, *, timeout_s: float = 30.0, insecure: bool = False) -> Any:
    """取/建允许 legacy renegotiation 的连接池（按 (证书策略) 缓存，挂逐跳 egress 门禁）。"""
    import httpx

    key = "_legacy_tls_insecure_client" if insecure else "_legacy_tls_client"
    cur = ctx.extra.get(key)
    if cur is None:
        cur = httpx.AsyncClient(
            timeout=timeout_s,
            verify=build_legacy_ssl_context(insecure=insecure),
            trust_env=False,
            follow_redirects=False,
            event_hooks={"request": [ctx._egress_guard]},
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=4))
        ctx.extra[key] = cur
    return cur


# --------------------------------------------------------------------------- #
# 按 host 记忆（task_memo，跨意图共享；值均为 JSON 可序列化基础类型）
# --------------------------------------------------------------------------- #
def _legacy_book(ctx: Any) -> dict:
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        if not isinstance(extra, dict):
            return {}
        memo = extra.get("task_memo")
        if not isinstance(memo, dict):
            memo = extra.setdefault("task_memo", {})
    book = memo.get("tls_legacy_hosts")
    if not isinstance(book, dict):
        book = {}
        memo["tls_legacy_hosts"] = book
    return book


def host_needs_legacy(ctx: Any, host: str) -> bool:
    """该 host 是否已被证实需要 legacy renegotiation 兼容握手（作用域仅此 host）。"""
    return bool(host) and str(host) in _legacy_book(ctx)


def mark_legacy_host(ctx: Any, host: str, *, reason: str = "") -> None:
    if not host:
        return
    try:
        _legacy_book(ctx)[str(host)] = {
            "at": round(time.time(), 3),
            "reason": str(reason or "")[:160],
        }
    except Exception:  # noqa: BLE001 - 记账失败不阻断请求
        pass


def _host_of(url: str) -> str:
    from qsight.core.surface import host_of

    return host_of(url)


def _is_https(url: str) -> bool:
    return str(url or "").strip().lower().startswith("https://")


def _client_for(ctx: Any, *, insecure: bool) -> Any:
    return ctx.insecure_client() if insecure else ctx.client()


def retry_failed_note(ctx: Any, exc: LegacyRetryFailed) -> str:
    """重试仍失败时追加给 worker 的说明（让结论知道内置兼容握手已试过）。"""
    policy = ("沿用本题「不校验证书」策略"
              if (getattr(ctx, "extra", None) or {}).get("_insecure")
              else "默认保持证书校验")
    return ("\n[原生 TLS 兼容握手] 已自动对该 host 尝试 `OP_LEGACY_SERVER_CONNECT` "
            f"兼容传输重试一次（{policy}），仍失败："
            f"{type(exc.retry).__name__}: {str(exc.retry)[:180]}。"
            "若确认目标可达，再按上面的原始传输层 fallback 验证。")


def used_legacy_note(ctx: Any) -> str:
    """成功走原生兼容传输时追加的提示（不含 TLS 失败标记，不触发失败计数）。"""
    mode = ("沿用本题「不校验证书」策略"
            if (getattr(ctx, "extra", None) or {}).get("_insecure")
            else "证书/主机名校验保持开启")
    return ("\n[TLS 兼容传输] 该 host 的服务器不支持 RFC 5746 安全重协商；"
            "已自动用原生 `OP_LEGACY_SERVER_CONNECT` 握手完成本次请求（" + mode
            + "）。后续对该 host 的 http_request 会自动复用此传输，无需改用 bash/curl。")


def established_tip(ctx: Any, host: str, *, insecure_after: bool = False) -> str:
    """host 已被证实需要/可用 legacy 兼容握手时，给失败结果补一句下一步。"""
    if not host_needs_legacy(ctx, host):
        return ""
    if insecure_after:
        return ("\n该 host 已确认可用 TLS legacy 兼容握手：下次请求会自动使用"
                "「兼容握手 + 不校验证书」传输，无需 bash/curl。")
    return ("\n该 host 已确认需要 TLS legacy 兼容握手：后续 http_request 会自动"
            "使用原生 `OP_LEGACY_SERVER_CONNECT` 传输（证书策略沿用本题"
            "设置），无需改用 bash/curl。")


def tool_run_note(used_legacy: bool) -> str:
    """tool_runs.error 里的成功备注（标明走了原生兼容传输）。"""
    return "tls:legacy_renegotiation" if used_legacy else ""


async def request_with_fallback(ctx: Any, method: str, url: str, *,
                                headers: dict[str, str] | None = None,
                                content: bytes | None = None,
                                follow_redirects: bool = False,
                                timeout: float = 30.0,
                                **extra: Any) -> tuple[Any, bool]:
    """发一个请求；仅在命中 legacy renegotiation 时按 host 原生重试一次。

    返回 ``(response, used_legacy)``。非 legacy 异常原样抛出；重试失败抛
    :class:`LegacyRetryFailed`（保留 original/retry 两个异常）。``EgressDenied``
    原样抛出，确保重试/重定向仍受同一出网门禁约束。
    """
    from qsight.core.egress_policy import EgressDenied

    host = _host_of(url)
    insecure = bool((getattr(ctx, "extra", None) or {}).get("_insecure"))
    kwargs = dict(headers=headers, content=content,
                  follow_redirects=follow_redirects, timeout=timeout, **extra)
    if host_needs_legacy(ctx, host):
        # 已记住的 host：直接走兼容传输，不再浪费一次必然失败的默认握手。
        resp = await ctx.legacy_tls_client(insecure=insecure).request(
            method, url, **kwargs)
        return resp, True
    try:
        resp = await _client_for(ctx, insecure=insecure).request(
            method, url, **kwargs)
        return resp, False
    except Exception as exc:  # noqa: BLE001
        if (not _is_https(url) or not legacy_renegotiation_available()
                or not is_legacy_renegotiation_error(exc)):
            raise
        try:
            resp = await ctx.legacy_tls_client(insecure=insecure).request(
                method, url, **kwargs)
        except EgressDenied:
            raise
        except Exception as retry_exc:  # noqa: BLE001
            if is_cert_verification_error(retry_exc) and not insecure:
                # 兼容握手已到达证书校验：记住 host；让 http_request 现有的证书
                # 分支切到 _insecure（下次请求自动使用 insecure+legacy 传输）。
                mark_legacy_host(ctx, host, reason="legacy handshake reached cert verify")
                raise
            raise LegacyRetryFailed(exc, retry_exc) from retry_exc
        mark_legacy_host(ctx, host, reason="legacy renegotiation fallback succeeded")
        return resp, True
