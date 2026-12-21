"""浏览器/协议/请求格式类 worker 工具（从 core/tools.py 的 build_worker_tools 迁出）。

每个函数显式接收 ``ctx``；依赖 ``http_request`` 的包装由 ``core/tools.py`` 绑定，
避免把整段闭包逻辑继续堆在结构护栏计数的函数里。
"""

from __future__ import annotations

import contextlib
import json
from typing import Any

from qsight.core import surface as _surface_mod
from qsight.core import tls_native as _tls_native
from qsight.core.terminal import ScopeViolation


def _host_of(url: str) -> str:
    return _surface_mod.host_of(url)


async def browse(ctx: Any, url: str = "", wait_ms: int = 1500, max_chars: int = 6000,
                 screenshot: bool = False, **_: Any) -> str:
    """真实浏览器渲染页面（JS 执行完）；浏览器不可用时降级为 HTTP 读取。"""
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    # 默认走共享浏览器适配器：SPA/JS 混淆/登录页必须执行 JS，并自动捕获网络请求。
    out = ""
    with contextlib.suppress(Exception):
        from qsight.core.browser_adapter import run_browser as _browser_run

        out = await _browser_run(
            ctx, action="open", url=url, wait_ms=wait_ms, max_chars=max_chars,
            screenshot=screenshot, _tool="browse")
    if out and not out.startswith("ERROR"):
        return out
    if out.startswith(("ERROR: 越界", "ERROR: 操作员接管中")):
        return out
    # 浏览器桥/Playwright 不可用才降级到旧的 HTTP 读取（可读 raw HTML/接口）。
    try:
        r, _ = await _tls_native.request_with_fallback(
            ctx, "GET", url, timeout=25)
    except Exception as exc:                                      # noqa: BLE001
        return (f"ERROR: 渲染/读取失败：{type(exc).__name__}: {str(exc)[:160]}"
                + (f"；浏览器失败：{out[:100]}" if out else "")
                + "（浏览器/网络不可用；先用 http_request 或读已有流量）")
    text = (r.text or "")[:max_chars]
    surf = _surface_mod.surface(r.text or "", url)
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "browse", True, 0, "allow",
                                    target=_host_of(url))
    return f"GET {url} -> {r.status_code}（{len(r.text or '')}B）\n" \
           f"{_surface_mod.surface_text(surf)}\n\n{text}"


async def browser_tool(ctx: Any, http_request: Any, **kwargs: Any) -> str:
    """worker 的 first-class 浏览器执行器（共享 context + 捕获/重放/会话/接管）。"""
    from qsight.core.browser_adapter import run_browser as _browser_run

    return await _browser_run(ctx, http_fn=http_request, **kwargs)


async def ws_probe(ctx: Any, url: str = "", **_: Any) -> str:
    """探测 WebSocket 升级是否被接受（返回握手状态，不建长连接）。"""
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    key = "QSight-probe-0000000000000000000="
    hdrs = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": key}
    try:
        r, _ = await _tls_native.request_with_fallback(
            ctx, "GET", url, headers=hdrs, timeout=20)
    except Exception as exc:                                       # noqa: BLE001
        return f"WS 探测失败：{type(exc).__name__}: {str(exc)[:120]}"
    ok = r.status_code == 101 or "websocket" in (r.headers.get("upgrade", "").lower())
    return (f"{url} → HTTP {r.status_code}｜Upgrade={r.headers.get('upgrade', '-')}"
            f"｜{'接受升级' if ok else '不接受升级'}")


async def graphql_introspect(ctx: Any, url: str = "", **_: Any) -> str:
    """跑一次 GraphQL introspection，返回 schema 里的类型与字段名。"""
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    q = {"query": "{__schema{types{name kind fields{name}}}}"}
    r, _ = await _tls_native.request_with_fallback(
        ctx, "POST", url, json=q, timeout=25)
    with contextlib.suppress(Exception):
        data = r.json()
        types = ((data.get("data") or {}).get("__schema") or {}).get("types") or []
        rows = [f"- {t.get('name')}（{t.get('kind')}）"
                + (":" + ",".join(f.get("name") for f in (t.get("fields") or [])[:8])
                   if t.get("fields") else "")
                for t in types[:40] if not str(t.get("name", "")).startswith("__")]
        if rows:
            return "GraphQL schema：\n" + "\n".join(rows)
    return f"introspection 不可用（HTTP {r.status_code}）：`{str(r.text or '')[:200]}`"


async def probe_format(ctx: Any, url: str = "", param: str = "q", value: str = "1",
                       body: str = "", **_: Any) -> str:
    """同一参数放 query/form/json 三种形态各打一次，看服务端接受哪种。"""
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    variants = [
        ("query", "GET", f"{url}{'&' if '?' in url else '?'}{param}={value}", None, {}),
        ("form", "POST", url, f"{param}={value}",
         {"Content-Type": "application/x-www-form-urlencoded"}),
        ("json", "POST", url, json.dumps({param: value}), {"Content-Type": "application/json"}),
    ]
    rows: list[str] = []
    for label, verb, u, b, h in variants:
        try:
            r, _ = await _tls_native.request_with_fallback(
                ctx, verb, u, content=b.encode() if b else None,
                headers=h, timeout=20)
            rows.append(f"- {label}: {r.status_code} · {len(r.text or '')}B")
        except Exception as exc:                                   # noqa: BLE001
            rows.append(f"- {label}: {type(exc).__name__}")
    return "请求格式探测：\n" + "\n".join(rows)


async def probe_api(ctx: Any, http_request: Any, url: str = "", method: str = "POST",
                    body: str = "", content_type: str = "application/json",
                    keys: Any = None, credential_id: int = 0, mode: str = "safe",
                    limit: int = 8, timeout_s: int = 20) -> str:
    """通用请求体字段探测（JSON/form；真实请求走 http_request 的安全/范围/台账）。"""
    from qsight.core.api_probe import probe_api as _probe_api

    return await _probe_api(
        ctx, http_request, url=url, method=method, body=body,
        content_type=content_type, keys=keys if isinstance(keys, list) else [],
        credential_id=credential_id, mode=mode, limit=limit, timeout_s=timeout_s)


async def credential_rule_infer(ctx: Any, samples: Any = None, targets: Any = None,
                                output_key: str = "output",
                                max_candidates: int = 8) -> str:
    """从样例逆推校验位/默认口令规则，并生成目标候选。"""
    from qsight.core.credential_rules import credential_rule_infer as _infer

    return await _infer(ctx, samples=samples, targets=targets,
                        output_key=output_key, max_candidates=max_candidates)
