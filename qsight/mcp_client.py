"""最小 MCP 客户端（v0.7）：只做我们真正需要的事——列出远端工具。

走 MCP Streamable HTTP 的三个步骤：

1. `POST initialize`（JSON-RPC 2.0），拿 `Mcp-Session-Id`；
2. `POST notifications/initialized`（通知，无返回值）；
3. `POST tools/list`，把工具名/描述/schema 拿回来。

省掉 SSE/stdio 两种传输：作为客户端它们对"列工具"这件事没有额外价值，
而 HTTP 一条路足够覆盖 `https://.../mcp` 这类服务端。失败一律返回结构化错误，
由调用方决定是否降级，不抛异常穿透到路由。
"""

from __future__ import annotations

import json
from typing import Any

DEFAULT_TIMEOUT = 20.0
PROTOCOL_VERSION = "2024-11-05"


def _headers(token: str, session_id: str = "", extra: dict | None = None) -> dict[str, str]:
    h = {"Content-Type": "application/json",
         "Accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": PROTOCOL_VERSION}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if session_id:
        h["Mcp-Session-Id"] = session_id
    if extra:
        h.update({k: str(v) for k, v in extra.items()})
    return h


def _parse_body(text: str) -> dict:
    """同时兼容纯 JSON 与 SSE 包裹（`data: {...}`）。"""
    text = (text or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {}
    out: dict = {}
    for line in text.splitlines():
        if line.startswith("data:"):
            chunk = line[5:].strip()
            try:
                out = json.loads(chunk)
            except json.JSONDecodeError:
                continue
    return out


async def _post(client: Any, url: str, payload: dict, headers: dict) -> tuple[dict, str]:
    resp = await client.post(url, json=payload, headers=headers)
    sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id") or ""
    return _parse_body(resp.text), sid


async def list_tools(url: str, token: str = "", *, timeout: float = DEFAULT_TIMEOUT,
                     headers: dict | None = None) -> dict:
    """返回 {ok, tools:[{name,description,input_schema}], error?, protocol, session}。"""
    import httpx

    if not url:
        return {"ok": False, "tools": [], "error": "未配置 MCP 服务地址"}
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            init, sid = await _post(client, url, {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": PROTOCOL_VERSION,
                           "capabilities": {"tools": {}},
                           "clientInfo": {"name": "QSight", "version": "0.7"}},
            }, _headers(token, extra=headers))
            if "error" in init:
                return {"ok": False, "tools": [], "error": str(init["error"])[:300]}
            if not init.get("result"):
                return {"ok": False, "tools": [],
                        "error": "目标不是有效的 MCP 端点（initialize 没有返回 result）"}
            server = (init.get("result") or {}).get("serverInfo") or {}
            h = _headers(token, sid, extra=headers)
            try:
                await client.post(url, json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                                  headers=h)
            except Exception:
                pass
            data, _ = await _post(client, url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                                "params": {}}, h)
            if "error" in data:
                return {"ok": False, "tools": [], "error": str(data["error"])[:300],
                        "server": server}
            if "result" not in data:
                return {"ok": False, "tools": [],
                        "error": "tools/list 无响应，可能不是 MCP 端点", "server": server}
            raw = ((data.get("result") or {}).get("tools")) or []
            tools = []
            for t in raw:
                if not isinstance(t, dict):
                    continue
                tools.append({"name": str(t.get("name") or ""),
                              "description": str(t.get("description") or "")[:400],
                              "input_schema": t.get("inputSchema") or {}})
            return {"ok": True, "tools": tools, "server": server,
                    "protocol": init.get("result", {}).get("protocolVersion", ""),
                    "session": bool(sid)}
    except Exception as exc:  # 网络/证书/超时都归一成结构化错误
        return {"ok": False, "tools": [], "error": f"{type(exc).__name__}: {exc}"[:300]}


async def call_tool(url: str, token: str, name: str, args: dict | None = None, *,
                    timeout: float = DEFAULT_TIMEOUT, headers: dict | None = None) -> dict:
    import httpx

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            init, sid = await _post(client, url, {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                           "clientInfo": {"name": "QSight", "version": "0.7"}}},
                _headers(token, extra=headers))
            if "error" in init:
                return {"ok": False, "error": str(init["error"])[:300]}
            h = _headers(token, sid, extra=headers)
            data, _ = await _post(client, url, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                "params": {"name": name, "arguments": args or {}}}, h)
            if "error" in data:
                return {"ok": False, "error": str(data["error"])[:300]}
            return {"ok": True, "result": data.get("result") or {}}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
