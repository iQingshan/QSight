"""带外回连地址的治理（docs/122 P0-1）。

OAST 端点一直存在，`oast_new` 也在 worker 工具集里，但 `QS_OAST_BASE_URL` 留空时它
只能返回 ERROR。实测 bctf2026-22 打了 91 次 `/api/federation/connect`：68×403、
14×415、**7×502**、一次 200 都没有 —— 502 意味着服务端真的发起了上游请求却连不上，
也就是「利用链已经打通，只差一个目标能回连的地址」。

这里只做三件事，都不含任何题型判断：

1. `local_ips()` / `candidates()`：把本机**可能被别的机器访问到**的地址列出来给人挑；
2. `selfcheck(base)`：确认这个 base 真的由我们自己服务着（`GET {base}/oast/preflight`）；
3. `advice(settings)`：一句话说清当前带外可用与否，供启动日志与 worker 事实块引用。

不探测外网、不猜拓扑 —— 选哪个地址、要不要打隧道是人的决策，模型只需要知道
「有没有、是哪个」。
"""

from __future__ import annotations

import contextlib
import socket
import time
from typing import Any

#: 自检用的固定端点（`/oast/preflight`，见 api/routes/oast.py）
PREFLIGHT_PATH = "/oast/preflight"


def _preflight_mark() -> str:
    """自检响应的标记串：确认对端是 QSight 的 OAST，而不是某个碰巧返回 200 的代理。

    定义在 `core/oast.py`（状态与能力同源），这里只做引用。
    """
    from qsight.core.oast import PREFLIGHT_MARK

    return PREFLIGHT_MARK


def local_ips() -> list[str]:
    """本机的 IPv4 地址（去掉回环）。拿不到就返回空列表，绝不抛。"""
    ips: set[str] = set()
    with contextlib.suppress(OSError):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # 不发包：UDP connect 只是让内核选出口地址
            s.connect(("8.8.8.8", 80))
            ips.add(s.getsockname()[0])
        finally:
            s.close()
    with contextlib.suppress(OSError):
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(str(info[4][0]))
    return sorted(i for i in ips if i and not i.startswith("127."))


def candidates(port: int = 8787) -> list[str]:
    """把本机地址拼成候选 base URL（只用于提示，不自动采用）。"""
    return [f"http://{ip}:{int(port)}" for ip in local_ips()]


def base_of(settings: Any) -> str:
    """当前配置的对外基地址（去空白、去尾斜杠）。"""
    return str(getattr(settings, "oast_base_url", "") or "").strip().rstrip("/")


def is_loopback(base: str) -> bool:
    b = str(base or "")
    return "127.0.0.1" in b or "localhost" in b or b.startswith("http://[::1]")


async def selfcheck(base: str, *, timeout: float = 4.0) -> dict:
    """确认 base 真的把 `/oast/preflight` 服务起来了。

    只验证「我们自己的服务在回应」，不验证「目标能不能访问到」——后者需要目标侧配合，
    属于 preflight 的人工步骤；这里要挡住的是**配了个根本不通的地址**这种低级错误。
    """
    import httpx

    url = str(base or "").rstrip("/") + PREFLIGHT_PATH
    t0 = time.perf_counter()
    try:
        with contextlib.suppress(Exception):
            import warnings

            warnings.filterwarnings("ignore")          # 自签证书自检，不必刷屏
        async with httpx.AsyncClient(timeout=timeout, verify=False,
                                     trust_env=False, follow_redirects=False) as c:
            r = await c.get(url)
        body = (r.text or "")[:200]
        ok = r.status_code == 200 and _preflight_mark() in body
        return {"ok": ok, "status": r.status_code, "url": url,
                "ms": int((time.perf_counter() - t0) * 1000), "body": body}
    except Exception as exc:                                  # noqa: BLE001
        return {"ok": False, "status": 0, "url": url,
                "ms": int((time.perf_counter() - t0) * 1000),
                "error": f"{type(exc).__name__}: {exc}"[:200]}


def advice(settings: Any, *, port: int | None = None) -> dict:
    """当前带外能力的结论 + 候选地址（给启动日志 / 事实块 / 工具报错复用）。"""
    base = base_of(settings)
    cand = candidates(int(port or getattr(settings, "port", 8787) or 8787))
    if base and not is_loopback(base):
        return {"usable": True, "base": base, "candidates": cand, "reason": ""}
    if base:
        reason = "配置的是回环地址，目标机器连不到"
    else:
        reason = "QS_OAST_BASE_URL 未配置"
    return {"usable": False, "base": base, "candidates": cand, "reason": reason}


def detect_route_ip(peer: str = "") -> str:
    """问操作系统：**去 peer 这个地址时，本机用哪个源地址**。

    为什么需要：OpenVPN 每次重连分到的地址会变（实测 10.254.1.34 → 10.254.1.68），
    把地址写死在配置里，下一次连接就全废 —— 而模型会照着这个错的地址一直试。
    UDP `connect()` 不发包，只让内核选路由，返回的就是目标眼中的"你"。
    """
    target = str(peer or "").strip() or "10.0.100.58"      # 靶场网关（VPN 内）
    with contextlib.suppress(Exception):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((target, 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            s.close()
    return ""


def _looks_like_vpn(ip: str) -> bool:
    """只有 10.x 才当"目标可能访问得到的地址"。

    实测：VPN 断开时路由探测会返回家庭/公司网卡（192.168.1.28），
    把它告诉模型等于让它对着一个目标永远访问不到的地址空等。
    """
    return str(ip or "").startswith("10.")


def advertise_host(settings: Any) -> str:
    """**目标机器看到的本机地址**（只取 host，不含 scheme/port）。

    优先级：
    1. `QS_OAST_BASE_URL` 里显式配的地址（人工判断最准）；
    2. 否则**自动探测**：问内核"去靶场网关走哪个源地址"（VPN 重连换 IP 也能跟上），
       且只接受 10.x（VPN 网段）；探测不到/不像 VPN 就返回空 —— 宁可不说，
       也不编一个目标访问不到的地址。
    """
    base = base_of(settings)
    if base and not is_loopback(base):
        try:
            from urllib.parse import urlsplit as _us

            host = (_us(base).hostname or "").strip()
            if host:
                return host
        except Exception:
            pass
    with contextlib.suppress(Exception):
        # 探测点必须是**走 VPN 的地址**（靶场网关），不能用公网域名：
        # 公网域名走默认路由，探测出来的是家里/公司出口网卡（实测 192.168.1.28）。
        peer = str(getattr(settings, "advertise_peer", "") or "").strip() or "10.0.100.58"
        ip = detect_route_ip(peer)
        return ip if _looks_like_vpn(ip) else ""
    return ""


def advertise_url(settings: Any, port: int) -> str:
    """把"我起了个监听在 port 的服务"翻译成**目标能访问的 URL**（拿不到就空串）。

    09 题就是这么卡的：它要伪造模型 API，却去请求目标自己的 `/v1/messages`（405），
    因为环境里从来没告诉它"目标眼中的你"是哪个地址、自己起的服务该怎么被访问。
    """
    host = advertise_host(settings)
    if not host or not port:
        return ""
    return f"http://{host}:{int(port)}"
