"""出站代理：让 curl / nmap / 任何子进程也只能访问任务授权范围。

Bash 工具启动子进程时会注入::

    HTTP_PROXY=http://127.0.0.1:<egress_port>
    HTTPS_PROXY=...   ALL_PROXY=...

代理对每个 CONNECT / 绝对 URI 请求做范围校验，越界返回 403 并记录安全事件。
这样即便模型被注入、或工具链内部自己发请求，也绕不过授权边界。
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from urllib.parse import urlsplit

from qsight.core.terminal import ScopeViolation
from qsight.security.policy import ScopePolicy

log = logging.getLogger("qsight.egress")

_MAX_HEAD = 32 * 1024


class EgressProxy:
    def __init__(self, policy: ScopePolicy, *, host: str = "127.0.0.1", port: int = 0,
                 on_violation=None) -> None:
        self.policy = policy
        self.host = host
        self._server: asyncio.AbstractServer | None = None
        self._port = port
        self._on_violation = on_violation

    @property
    def port(self) -> int:
        if self._server and self._server.sockets:
            return self._server.sockets[0].getsockname()[1]
        return self._port

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self._port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

    # ------------------------------------------------------------------ #
    def _deny(self, reason: str) -> bytes:
        if self._on_violation:
            self._on_violation(reason)
        log.warning("egress denied: %s", reason)
        body = f"QSight egress denied: {reason}".encode()
        return (b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                b"X-QSight-Deny: scope\r\nContent-Length: " + str(len(body)).encode() +
                b"\r\nConnection: close\r\n\r\n" + body)

    async def _read_head(self, reader: asyncio.StreamReader) -> tuple[str, list[str]] | None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            return None
        text = head.decode("latin-1", errors="replace")
        lines = text.split("\r\n")
        return lines[0], lines[1:]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            got = await self._read_head(reader)
            if not got:
                return
            request_line, headers = got
            parts = request_line.split()
            if len(parts) < 3:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            method, target, version = parts[0], parts[1], parts[2]

            if method.upper() == "CONNECT":
                host, _, port_s = target.partition(":")
                port = int(port_s or 443)
                try:
                    self.policy.check_host_port(host, port)
                except ScopeViolation as e:
                    writer.write(self._deny(str(e)))
                    await writer.drain()
                    return
                await self._tunnel(host, port, writer, reader, headers)
                return

            if not target.startswith(("http://", "https://")):
                writer.write(self._deny("只接受代理请求（缺少绝对 URI）"))
                await writer.drain()
                return
            try:
                self.policy.check_url(target)
            except ScopeViolation as e:
                writer.write(self._deny(str(e)))
                await writer.drain()
                return
            parts_url = urlsplit(target)
            host = parts_url.hostname or ""
            port = parts_url.port or (443 if parts_url.scheme == "https" else 80)
            path = parts_url.path or "/"
            if parts_url.query:
                path += "?" + parts_url.query
            await self._forward(method, host, port, path, version, headers, reader, writer)
        except Exception as e:  # 代理不允许因单条连接崩掉
            log.debug("egress handler error: %s", e)
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def _connect(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=20)

    async def _tunnel(self, host: str, port: int, client_w, client_r, headers: list[str]) -> None:
        up_r, up_w = await self._connect(host, port)
        client_w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_w.drain()
        await asyncio.gather(self._pipe(client_r, up_w), self._pipe(up_r, client_w),
                            return_exceptions=True)

    async def _forward(self, method, host, port, path, version, headers, client_r, client_w) -> None:
        up_r, up_w = await self._connect(host, port)
        keep = [h for h in headers if not h.lower().startswith(("proxy-connection:", "proxy-authorization:"))]
        if not any(h.lower().startswith("host:") for h in keep):
            keep.append(f"Host: {host}")
        req = f"{method} {path} {version}\r\n" + "\r\n".join(keep) + "\r\n\r\n"
        up_w.write(req.encode("latin-1"))
        await up_w.drain()
        # 客户端可能还有 body（Content-Length / chunked），用 pipe 双向搬运
        await asyncio.gather(self._pipe(client_r, up_w), self._pipe(up_r, client_w),
                            return_exceptions=True)

    @staticmethod
    async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await src.read(65536)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                dst.close()
