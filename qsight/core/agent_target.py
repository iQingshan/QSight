"""本地 Agent-as-target 观测服务（docs/263；纯 Python 标准库）。

Fake model endpoint：启动一个本地 HTTP 服务，记录目标 Agent 发给模型的请求，
并返回可配置的 OpenAI 兼容响应。用于 09 类“自带模型端点”的服务：
观察 system prompt/工具调用/协议，替换模型输出，驱动目标 Agent 行为。
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

_RECORDS: dict[str, list[dict[str, Any]]] = {}
_SERVERS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()


def _lan_ips() -> list[str]:
    """目标可达的本机 IPv4（docs/272）。

    旧实现按 getaddrinfo 顺序取前 4 个，Windows 上全是 fe80:: 链路本地 IPv6，
    远端目标永远连不上。现在只返回 IPv4，排除 127/169.254/fe80，支持环境变量指定
    目标可达地址（QS_AGENT_TARGET_HOST / QS_CALLBACK_HOST）。
    """
    out: list[str] = []

    def add(ip: str) -> None:
        ip = str(ip or "").strip()
        if not ip or ip in out or ":" in ip:
            return
        if ip.startswith(("127.", "169.254.", "0.0.0.0")):
            return
        out.append(ip)

    for key in ("QS_AGENT_TARGET_HOST", "QS_CALLBACK_HOST", "QS_OAST_HOST"):
        for x in str(os.environ.get(key) or "").split(","):
            add(x)
    env_n = len(out)
    with contextlib.suppress(Exception):
        for info in socket.getaddrinfo(socket.gethostname(), None,
                                       socket.AF_INET, socket.SOCK_STREAM):
            add(info[4][0])

    def _rank(ip: str) -> int:
        if ip.startswith("10."):
            return 0
        if ip.startswith(("172.", "192.168.")):
            return 1
        return 2

    # 保留环境变量指定的地址在前；其余私网 IPv4 优先（VPN 目标通常在这张网卡上）
    head, tail = out[:env_n], sorted(out[env_n:], key=_rank)
    return (head + tail)[:8]


def _make_handler(token: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _record(self, body: Any) -> None:
            with _LOCK:
                recs = _RECORDS.setdefault(token, [])
                if len(recs) < 500:
                    recs.append({
                        "ts": __import__("time").strftime("%H:%M:%S"),
                        "method": self.command,
                        "path": self.path,
                        "headers": {k: v[:300] for k, v in self.headers.items()},
                        "body": body,
                    })

        def _send_json(self, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:                              # noqa: N802
            n = int(self.headers.get("content-length", "0") or 0)
            raw = self.rfile.read(min(n, 2_000_000))
            try:
                body = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                body = raw.decode("utf-8", "replace")[:4000]
            self._record(body)
            with _LOCK:
                st = _SERVERS.get(token) or {}
                content = str(st.get("response") or "ok")
            self._send_json({
                "id": "chatcmpl-qsight-" + token[:8],
                "object": "chat.completion",
                "created": 0,
                "model": "fake-model",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            })

        def do_GET(self) -> None:                               # noqa: N802
            self._record(None)
            self._send_json({"ok": True, "ok_services": True, "model": "fake-model"})

        def log_message(self, *args: Any) -> None:
            return

    return Handler


def start(*, host: str = "0.0.0.0", port: int = 0, response: str = "ok") -> dict[str, Any]:
    token = uuid.uuid4().hex[:10]
    srv = ThreadingHTTPServer((host or "0.0.0.0", int(port or 0)), _make_handler(token))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    port2 = int(srv.server_address[1])
    urls: list[str] = []
    if host in ("0.0.0.0", ""):
        for ip in _lan_ips():
            urls.append(f"http://{ip}:{port2}/v1/chat/completions")
    if host not in ("0.0.0.0", "", "127.0.0.1"):
        urls.append(f"http://{host}:{port2}/v1/chat/completions")
    if not urls:
        urls.append(f"http://127.0.0.1:{port2}/v1/chat/completions")
    base_url = urls[0]
    with _LOCK:
        _RECORDS.setdefault(token, [])
        _SERVERS[token] = {"server": srv, "thread": thread, "host": host, "port": port2,
                           "response": str(response or "ok"), "urls": urls,
                           "base_url": base_url}
    return {"token": token, "host": host, "port": port2, "urls": urls,
            "base_url": base_url}


def records(token: str, *, limit: int = 20, clear: bool = False) -> list[dict[str, Any]]:
    with _LOCK:
        recs = list(_RECORDS.get(str(token), []))
        if clear:
            _RECORDS[str(token)] = []
    return recs[-max(1, min(100, int(limit or 20))):]


def set_response(token: str, response: str) -> bool:
    with _LOCK:
        st = _SERVERS.get(str(token))
        if not st:
            return False
        st["response"] = str(response or "ok")
        return True


def stop(token: str) -> bool:
    with _LOCK:
        st = _SERVERS.pop(str(token), None)
        _RECORDS.pop(str(token), None)  # docs/266：停服清理记录，避免无界增长
    if not st:
        return False
    with contextlib.suppress(Exception):
        st["server"].shutdown()
    with contextlib.suppress(Exception):
        st["server"].server_close()
    return True


def describe(token: str) -> str:
    with _LOCK:
        st = _SERVERS.get(str(token))
        urls = list(st.get("urls") or []) if st else []
        recs = len(_RECORDS.get(str(token), []))
    return json.dumps({"token": token, "urls": urls, "records": recs}, ensure_ascii=False)
