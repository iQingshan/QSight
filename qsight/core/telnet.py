"""Telnet / 裸终端协议客户端（通用能力，不含任何题目知识）。

为什么需要
---------
实测 c-07（"远程登录服务"，端口 23）：banner 是纯 IAC 协商字节
`fffd18 fffd20 fffd23 fffd27 fffd24`，**一个可读字符都没有**。
现有 `tcp_probe` 只是裸 TCP：它把 hex 原样回给模型，模型看到一堆 `\\xff\\xfd`
无法判断"这是 telnet，要先应答协商才会出现 login:"，于是空转到结束。

这不是某道题的问题——任何 telnet/裸终端服务（交换机、路由器、老式运维端口、
redis 之外的自研守护进程）都卡在同一处。所以补一个**协议层**能力：

* IAC 协商自动应答（默认拒绝所有选项，这是最保守也最通用的做法）；
* 剥离子协商与命令字节，只把可读文本给模型；
* 支持"多步脚本"：发一行 → 等提示符/超时 → 再发下一行（登录、菜单选择都能用）。

它不知道"这道题怎么打"，只负责把终端会话变成可读的往返文本。
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from typing import Any

IAC = 0xFF
DONT, DO, WONT, WILL = 0xFE, 0xFD, 0xFC, 0xFB
SB, SE = 0xFA, 0xF0


class TelnetFilter:
    """逐字节解析：吃掉 IAC 协商，吐出可读文本；对 DO/WILL 一律拒绝。"""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.replies = bytearray()
        self._state = 0          # 0=data 1=iac 2=opt 3=sb 4=sb-iac
        self._verb = 0

    def feed(self, data: bytes) -> str:
        out = bytearray()
        for b in data:
            if self._state == 0:
                if b == IAC:
                    self._state = 1
                else:
                    out.append(b)
            elif self._state == 1:
                if b in (WILL, WONT, DO, DONT):
                    self._verb = b
                    self._state = 2
                elif b == SB:
                    self._state = 3
                elif b == IAC:
                    # IAC IAC = 字面 0xFF，在文本流里无意义，直接丢弃
                    self._state = 0
                else:
                    self._state = 0
            elif self._state == 2:
                # 对端请求启用/关闭选项：一律拒绝，避免继续协商
                if self._verb == DO:
                    self.replies += bytes([IAC, WONT, b])
                elif self._verb == WILL:
                    self.replies += bytes([IAC, DONT, b])
                self._state = 0
            elif self._state == 3:
                if b == IAC:
                    self._state = 4
            elif self._state == 4:
                self._state = 0 if b == SE else 3
        return out.decode("utf-8", "replace")


_PROMPT = re.compile(r"(?i)(login[: ]|username[: ]|user[: ]|password[: ]|passwd[: ]|"
                     r"[#$>] ?$|\bmenu\b|请选择|请输入)")


async def _read_until(reader: asyncio.StreamReader, flt: TelnetFilter, writer: Any,
                      *, timeout_s: float, expect: str = "") -> str:
    """读到超时 / 提示符 / 期望正则为止，并把 IAC 应答写回去。"""
    text = ""
    rx = None
    if expect:
        with contextlib.suppress(re.error):
            rx = re.compile(expect, re.I)
    deadline = asyncio.get_event_loop().time() + timeout_s
    while True:
        left = deadline - asyncio.get_event_loop().time()
        if left <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(2048), timeout=left)
        except (asyncio.TimeoutError, TimeoutError):
            break
        except Exception:                     # noqa: BLE001
            break
        if not chunk:
            break
        text += flt.feed(chunk)
        if flt.replies:
            with contextlib.suppress(Exception):
                writer.write(bytes(flt.replies))
                flt.replies.clear()
                await writer.drain()
        if rx and rx.search(text):
            break
        if not expect and _PROMPT.search(text[-80:]):
            break
    return text


async def telnet_session(host: str, port: int = 23, *,
                         script: list[str] | None = None,
                         expect: str = "", timeout_s: float = 6.0,
                         total_timeout_s: float = 25.0) -> dict:
    """连上并跑一段交互脚本，返回每一步的往返文本。

    `script` 的每一项是"要发的一行"；空字符串表示"只读、不发送"。
    返回 {"banner": 首段文本, "steps": [{"sent","recv"}], "closed": bool}
    """
    steps: list[dict[str, str]] = []
    flt = TelnetFilter()
    banner = ""
    closed = False
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout_s)
    except Exception as exc:                  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}", "banner": "", "steps": []}

    with contextlib.suppress(Exception):
        banner = await _read_until(reader, flt, writer, timeout_s=timeout_s,
                                   expect=expect)
    deadline = asyncio.get_event_loop().time() + total_timeout_s
    for line in (script or []):
        if asyncio.get_event_loop().time() > deadline:
            break
        sent = ""
        if line:
            with contextlib.suppress(Exception):
                writer.write((line + "\r\n").encode())
                await writer.drain()
                sent = line
        recv = await _read_until(reader, flt, writer, timeout_s=timeout_s,
                                 expect=expect)
        steps.append({"sent": sent, "recv": recv})
    with contextlib.suppress(Exception):
        writer.close()
        await writer.wait_closed()
        closed = True
    return {"banner": banner, "steps": steps, "closed": closed}
