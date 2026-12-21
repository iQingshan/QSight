"""传输层失败 → **结论**（docs/159）。

实测：`tcp_probe` 7 次调用 6 次"失败"、`tls_inspect` 2 次 2 次"失败"，返回的都是
`ERROR: 连接失败：WinError 1225` / `SSL: WRONG_VERSION_NUMBER`。这两件事其实都是
关于目标的观察 —— 端口没服务 / 这个端口不是 TLS —— 但记成 `ok=False` 之后，
模型把它们当成"工具坏了"，于是反复重试同一个 host:port。

判据只看异常形态（不看题型）：连接被拒、超时、路由不可达、名字解析失败、
协议版本不符 —— 全是"这个地址/端口当前的状态"。
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

#: 归为"结论"的异常特征串（小写匹配 类型名 + 消息）
REFUSAL_MARKS = ("refused", "1225", "actively refused", "拒绝", "wrong_version_number",
                 "wrong version number", "no route", "unreachable", "getaddrinfo",
                 "name or service", "timed out", "timeout", "connect call failed",
                 "connecterror", "econnrefused")
#: 只表示"客户端在时限内没拿到响应"的超时（docs/326）：不能当成"目标没有服务"。
TIMEOUT_MARKS = ("timeout", "timed out", "超时")
#: 工具层 TLS 握手失败（docs/326 扩展）：OpenSSL 3 的 legacy renegotiation 拒绝等。
#: 这是**传输层证据**，不是"目标不可达/端口没服务/不是 TLS"。
TLS_LAYER_MARKS = (
    "unsafe_legacy_renegotiation_disabled", "unsafe legacy renegotiation disabled",
    "legacy renegotiation", "legacy_renegotiation", "legacy-renegotiation",
    "legacy server connect",
)
_TLS_HINT_RE = re.compile(
    r"(?:\bssl\b|\btls\b|sslerror|sslv\d|tlsv\d|ssl routines|tls handshake|certificate|"
    r"self[- ]signed|unknown ca|renegotiation)", re.I)
#: 这些虽然带 SSL 字样，却是"这个端口不是 TLS/协议选错"，仍是目标的观察结论。
_NON_TLS_LAYER_MARKS = ("wrong_version_number", "wrong version number",
                        "http request sent to https port", "https request sent to http port")


def _error_blob(exc: Any) -> str:
    """异常（含 cause/context）或纯文本 → 用于匹配的小写无关文本。"""
    if isinstance(exc, BaseException):
        parts = [type(exc).__name__, str(exc)]
        cause = exc.__cause__ or exc.__context__
        if cause is not None and cause is not exc:
            parts.extend((type(cause).__name__, str(cause)))
        return " ".join(parts)
    return str(exc or "")


def is_tls_layer_error(exc: Any) -> bool:
    """工具层 TLS 握手失败：本机客户端与目标的 TLS 协商/校验失败。

    识别 SSL ``UNSAFE_LEGACY_RENEGOTIATION_DISABLED`` / ``legacy renegotiation``，
    以及 httpx 包装后的 ``ConnectError`` + TLS/SSL 语义。普通的
    ``ConnectError: connection refused`` 仍属"目标端口拒绝"，不算这里。
    """
    blob = _error_blob(exc)
    low = blob.lower()
    if any(m in low for m in _NON_TLS_LAYER_MARKS):
        return False
    if any(m in low for m in TLS_LAYER_MARKS):
        return True
    return "connecterror" in low and bool(_TLS_HINT_RE.search(blob))


def is_conclusion(exc: BaseException) -> bool:
    """这个异常是"目标的观察"还是"我们这边出错了"。"""
    if is_tls_layer_error(exc):
        # 工具层 TLS 失败不等于目标不可达/没有服务：绝不能写成死结论。
        return False
    blob = f"{type(exc).__name__} {exc}".lower()
    return any(k in blob for k in REFUSAL_MARKS)


def is_timeout(exc: BaseException) -> bool:
    """工具层/传输层超时：是通道这次没返回，不等于目标不可达。"""
    blob = f"{type(exc).__name__} {exc}".lower()
    return any(k in blob for k in TIMEOUT_MARKS)


async def net_conclusion(ctx: Any, tool: str, host: str, port: int, exc: BaseException,
                         ms: int = 0) -> str:
    """把传输层失败写成结论（ok=True）并给出下一步；非结论类仍然记错误。"""
    port_txt = f":{int(port)}" if port else ""
    reason = f"{type(exc).__name__}: {str(exc)[:160]}"
    if is_tls_layer_error(exc):
        # tools TLS 失败 ≠ 目标不可达：独立 decision 记账（host_health 只统计
        # decision='allow' 且 ok=0 的真·传输层失败），并给出换传输层的 fallback。
        _low = _error_blob(exc).lower()
        _cert = any(k in _low for k in ("certificate", "self signed", "self-signed",
                                        "unknown ca", "cert_verify"))
        if _cert and isinstance(getattr(ctx, "extra", None), dict):
            ctx.extra["_insecure"] = True
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, tool, False, ms,
                                        "tool_tls", f"tls: {reason}"[:200],
                                        target=f"{host}{port_txt}")
        out = (f"工具层 TLS 失败：{host}{port_txt} 的 TLS 握手没有完成（{reason}）。\n"
               "这是**工具层/传输层 TLS 协商失败**（如本机 OpenSSL 3 拒绝 "
               "UNSAFE_LEGACY_RENEGOTIATION_DISABLED / legacy renegotiation，"
               "或 httpx ConnectError TLS），**不等于目标不可达**，也不等于端口没有服务或不是 TLS。\n"
               f"不要用同一个 {tool} 盲重试；换原始 HTTP 传输层验证"
               "（仍走 scope/egress 校验，仅限已授权范围）：\n"
               f"  ① `bash`：`curl -k 'https://{host}{port_txt}/...'`"
               "（-k 只用于已授权范围内的 TLS 传输层问题）；\n"
               "  ② `bash`：Python `ssl`/`socket`/`http.client` 直发原始 HTTP（可带认证头）；\n"
               f"  ③ `session_open(kind=\"tcp\", target=\"{host}{port_txt}\")` → "
               "`session_send(...)`（明文 HTTP）。\n"
               "拿到真实 HTTP 响应后 TLS 证据清零。")
        if _cert:
            out += "\n已为本题启用不校验证书的客户端（_insecure）；证书类 TLS 失败可直接重试 http_request。"
        return out
    if not is_conclusion(exc):
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, tool, False, ms,
                                        "allow", reason, target=f"{host}{port_txt}")
        return f"ERROR: 连接 {host}{port_txt} 失败：{reason}"
    if is_timeout(exc):
        # 工具层超时 ≠ 目标不可达：用独立 decision 记账（host_health 只统计
        # decision='allow' 且 ok=0 的真·传输层失败），并给出换传输层的 fallback。
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, tool, False, ms,
                                        "tool_timeout", f"timeout: {reason}"[:200],
                                        target=f"{host}{port_txt}")
        if tool == "http_request":
            return (f"工具层超时：{host}{port_txt} 的 HTTP 客户端在时限内没拿到响应（{reason}）。\n"
                    "这只说明**工具层/传输层这次超时**，**不等于目标不可达**（也没有证据说端口没服务）——"
                    "原始 TCP/Python 客户端可能仍然正常。\n"
                    "不要用同一个 http_request 盲重试；换传输层验证：\n"
                    f"  ① `session_open(kind=\"tcp\", target=\"{host}{port_txt}\")` → `session_send(session_id=…, "
                    f"data=\"GET / HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n\")`；\n"
                    "  ② `bash` 里的 Python `socket` / `http.client` 原始 HTTP（可带认证头）。"
                    "两条 fallback 仍走 scope/egress 校验。")
        return (f"工具层超时：{host}{port_txt} 在时限内没拿到响应（{reason}）。\n"
                "这是**工具层/传输层超时**，不是「目标不可达/没有服务」的结论；"
                "换传输层或端口再验证，别用同样的参数重试同一个端口。")
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, tool, True, ms,
                                    "conclusion", f"closed: {reason}",
                                    target=f"{host}{port_txt}")
    with contextlib.suppress(Exception):
        if isinstance(ctx.extra, dict):
            ctx.extra.setdefault("closed_ports", {})[f"{host}{port_txt}"] = reason[:120]
    return (f"结论：{host}{port_txt} **没有可用的服务监听**（{reason}）。\n"
            "这是关于目标的事实，不是工具故障：不要用同样的参数重试同一个端口。\n"
            "下一步二选一：①换端口（`port_scan` 一次扫多个）/ 换目标地址；"
            "②这个端口本来就该关，把结论写进 fact 后继续别的方向。")
