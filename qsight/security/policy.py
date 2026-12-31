"""范围策略（反制防护核心）：一切出站访问必须先过这里。

威胁模型
--------
目标站点可以返回任意内容（含提示注入），诱导 agent 去：
  * 访问内网/回环/云元数据（SSRF、横向、偷凭据）；
  * 攻击非授权主机（把 QSight 变成跳板）；
  * 解析到内网的域名（DNS rebinding）。

因此策略在**两处强制执行**：
  1. `http_request` / `web_fetch` 工具的传输层（逐跳校验，含重定向）；
  2. Bash 的 HTTP(S)_PROXY（`security/egress.py` 的本地代理），让 curl/nmap 也无法绕过。
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit


def urlsplit_all(text: str) -> list:
    """把文本里所有 http(s)://… 抽成 urlsplit 结果（学隐式域用，容错优先）。"""
    out = []
    for m in re.finditer(r"https?://[^\s'\"<>)\]},;]+", str(text or "")):
        with contextlib.suppress(Exception):
            out.append(urlsplit(m.group(0)))
    return out

from qsight.core.terminal import ScopeViolation

METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),   # AWS/GCP/Azure IMDS
    ipaddress.ip_address("100.100.100.200"),   # 阿里云
    ipaddress.ip_address("fd00:ec2::254"),     # AWS IPv6 IMDS
}


@dataclass(slots=True)
class ScopePolicy:
    """一条任务的授权范围。空范围 = 拒绝一切（fail-closed）。"""

    domains: set[str] = field(default_factory=set)      # example.com / *.example.com
    cidrs: list[ipaddress._BaseNetwork] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)         # 精确 URL 前缀
    ports: set[int] | None = None                       # None = 任意端口
    allow_private: bool = False                          # 仅当范围显式包含私网时才应开启
    allow_metadata: bool = False
    #: **隐式授权域**（docs/194 P0-B）：题面/前端产物里出现的域名。
    #: 它们不是"越界资产"，而是**题目自己给的攻击面** —— 实测 bctf2026-38 的正解是
    #: 前端 JS 里 hardcode 的 BOS 桶域名，被 scope 判越界后整题卡死，finding 已 verified
    #: 也用不上。这里只记录来源，便于审计与回滚。
    implicit: dict[str, str] = field(default_factory=dict)
    #: 目标响应显式给出的签名 artifact（BOS/OSS 等）。只授精确 host/port/path 前缀，
    #: 不放宽整个私网；由 targets.add_artifact_grant 记录 provenance。
    artifact_grants: list[dict] = field(default_factory=list)

    # ---------------- 构造 ----------------
    @classmethod
    def parse(cls, entries: list[str], *, allow_private: bool = False) -> "ScopePolicy":
        p = cls(allow_private=allow_private)
        for raw in entries:
            e = (raw or "").strip()
            if not e or e.startswith("#"):
                continue
            if e.startswith(("http://", "https://")):
                host = urlsplit(e).hostname or ""
                p.urls.add(e.rstrip("/"))
                if host:
                    p._add_host(host)
                continue
            if "/" in e:
                try:
                    net = ipaddress.ip_network(e, strict=False)
                    p.cidrs.append(net)
                    continue
                except ValueError:
                    pass
            # `host:port` 写法：host 进范围。**端口不做限制**——
            # 真实应用与 CTF 容器常在同一 host 上挂多个服务（前端 3000 + 后端 5002 等），
            # 只授权入口端口会让 agent 探测同主机其他服务时被自己的策略拦住
            # （实测 4 次"端口不在授权范围"、22 次"协议不允许(空)"，全是自伤）。
            # 范围的安全性由 host/CIDR 保证，端口不是安全边界。
            host, _port = _split_host_port(e)
            p._add_host(host)
        return p

    def _add_host(self, host: str) -> None:
        h = host.strip().lower().rstrip(".")
        if h.startswith("*."):
            h = h[2:]
        # 纯 IP 也进 domains，便于精确匹配；CIDR 另行判断
        self.domains.add(h)

    def rebind(self, entries: list[str], *, allow_private: bool = False) -> None:
        """**原地**替换范围字段。

        容器换号时，已经在跑的 worker ctx 仍持有同一个 policy 引用；如果这里
        新建对象再赋给 runner，旧 worker 会继续拿旧 scope。原地变更才能让
        所有派生上下文同时看到新目标。
        """
        new = type(self).parse(entries or [], allow_private=allow_private)
        self.domains = new.domains
        self.cidrs = new.cidrs
        self.urls = new.urls
        self.ports = new.ports
        self.allow_private = new.allow_private
        self.allow_metadata = new.allow_metadata
        self.implicit = new.implicit

    # ---------------- 判定 ----------------
    def _ip_allowed(self, ip: ipaddress._BaseAddress) -> bool:
        if ip in METADATA_IPS and not self.allow_metadata:
            return False
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            if not self.allow_private and not any(ip in n for n in self.cidrs):
                return False
        if self.cidrs and any(ip in n for n in self.cidrs):
            return True
        return not (self.cidrs and not any(ip in n for n in self.cidrs))

    def host_allowed(self, host: str) -> bool:
        h = (host or "").strip().lower().rstrip(".")
        if not h:
            return False
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            ip = None
        if ip is not None:
            if any(ip in n for n in self.cidrs):
                return True
            return ip in self._scope_ips() and self._ip_allowed(ip)
        for d in list(self.domains) + list(self.implicit):
            if h == d or h.endswith("." + d):
                return True
        return False

    def add_artifact_grant(self, grant: dict) -> None:
        if not isinstance(grant, dict) or not grant.get("host"):
            return
        try:
            g = {
                "host": str(grant.get("host") or "").lower(),
                "port": int(grant.get("port") or 80),
                "prefix": str(grant.get("prefix") or "/"),
                "method": str(grant.get("method") or "GET").upper(),
                "expires_at": float(grant.get("expires_at") or 0),
                "provenance": str(grant.get("provenance") or "")[:200],
            }
        except Exception:
            return
        if not g["host"] or not g["prefix"].startswith("/"):
            return
        # 同一 host/port/prefix 只保留一条
        self.artifact_grants = [
            x for x in self.artifact_grants
            if not (str(x.get("host")) == g["host"] and int(x.get("port") or 0) == g["port"]
                    and str(x.get("prefix")) == g["prefix"])
        ]
        self.artifact_grants.append(g)

    def replace_artifact_grants(self, grants: list[dict]) -> None:
        self.artifact_grants = []
        for g in grants or []:
            self.add_artifact_grant(g)

    def artifact_allowed(self, url: str, host: str, port: int) -> bool:
        import time
        from urllib.parse import urlsplit
        try:
            path = urlsplit(url).path or "/"
        except Exception:
            return False
        h = (host or "").lower()
        now = time.time()
        for g in self.artifact_grants:
            if int(g.get("port") or 0) != int(port or 0):
                continue
            if str(g.get("host") or "").lower() != h:
                continue
            if float(g.get("expires_at") or 0) and float(g.get("expires_at") or 0) < now:
                continue
            pref = str(g.get("prefix") or "/")
            if path == pref or path.startswith(pref):
                return True
        return False

    def learn_host(self, host: str, *, source: str = "") -> bool:
        """把"题目自带的域名"纳入隐式授权域（docs/194 P0-B）。

        只会被三类调用方使用：①题面文本 ②前端产物/JS 里出现的域名 ③显式扩权工具。
        纯 IP 不走这里（IP 必须显式在 scope 里）。
        """
        h = (host or "").strip().lower().rstrip(".")
        if not h or len(h) < 4 or "." not in h:
            return False
        if h in {"localhost", "example.com", "example.org", "w3.org", "schema.org"}:
            return False
        try:
            ipaddress.ip_address(h)
            return False                    # IP 不隐式放行
        except ValueError:
            pass
        if self.host_allowed(h):
            return False
        self.implicit[h] = str(source or "task_material")[:120]
        return True

    def implicit_hosts(self) -> list[str]:
        return sorted(self.implicit)

    #: 题面/前端文本里出现域名时要忽略的噪音
    _NOISE_HOSTS = ("w3.org", "schema.org", "example.com", "example.org", "localhost",
                    "googleapis.com", "gstatic.com", "jquery.com", "github.com",
                    "mozilla.org", "npmjs.com", "jsdelivr.net", "unpkg.com",
                    "fonts.googleapis.com", "cdnjs.cloudflare.com")

    def learn_hosts_from_text(self, text: str, *, source: str = "") -> int:
        """从题面/前端产物里学"隐式授权域"（docs/194 P0-B）。

        只认**看起来像应用域名**的串（`a.b.c`，带 http(s) 前缀的优先），
        排除静态 CDN / 规范文档域名，避免把整个互联网学进 scope。
        """
        blob = str(text or "")
        if not blob:
            return 0
        hosts: list[str] = []
        with contextlib.suppress(Exception):
            hosts += [u.hostname or "" for u in urlsplit_all(blob)]
        for m in re.finditer(r"https?://([A-Za-z0-9][\w.\-]{2,60})", blob):
            hosts.append(m.group(1))
        for m in re.finditer(r"\b([a-z0-9][a-z0-9\-]{1,40}(?:\.[a-z0-9\-]{2,40}){1,3})\b",
                             blob.lower()):
            hosts.append(m.group(1))
        added = 0
        for h in hosts:
            h = (h or "").strip().lower().rstrip(".")
            if not h or len(h) > 80:
                continue
            if h.endswith((".png", ".jpg", ".js", ".css", ".html", ".py", ".json")):
                continue
            if any(h == n or h.endswith("." + n) for n in self._NOISE_HOSTS):
                continue
            if h.count(".") < 1:
                continue
            if self.learn_host(h, source=source):
                added += 1
        return added

    def _scope_ips(self) -> set[ipaddress._BaseAddress]:
        out: set[ipaddress._BaseAddress] = set()
        for d in self.domains:
            try:
                out.add(ipaddress.ip_address(d))
            except ValueError:
                continue
        return out

    def resolve(self, host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return []
        seen, out = set(), []
        for info in infos:
            addr = info[4][0]
            if addr not in seen:
                seen.add(addr)
                out.append(addr)
        return out

    def check_url(self, url: str) -> None:
        """校验一个完整 URL；不通过直接抛 ScopeViolation。"""
        parts = urlsplit(url)
        # ws/wss 在 CTF 与真实应用里都是常见入口（websocket 接口），不能只放 http/https
        if parts.scheme not in {"http", "https", "ws", "wss"}:
            raise ScopeViolation(f"协议不允许：{parts.scheme or '(空)'}",
                                 hint="只允许 http/https/ws/wss")
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        artifact_ok = self.artifact_allowed(url, host, port)
        if self.ports is not None and port not in self.ports and not artifact_ok:
            raise ScopeViolation(f"端口 {port} 不在授权端口范围")
        if not self.host_allowed(host) and not artifact_ok:
            raise ScopeViolation(
                f"主机 {host} 不在本任务授权范围",
                hint="把目标加入任务 scope 后再试；越界请求会被记录为安全事件",
            )
        # DNS rebinding 防护：域名必须解析到范围内的地址
        if not _is_ip(host) and not artifact_ok:
            for addr in self.resolve(host):
                ip = ipaddress.ip_address(addr)
                if not self._ip_allowed(ip) or (
                    self.cidrs and not any(ip in n for n in self.cidrs) and not self.allow_private
                    and (ip.is_private or ip.is_loopback)
                ):
                    raise ScopeViolation(f"{host} 解析到不允许的地址 {addr}")

    def check_host_port(self, host: str, port: int) -> None:
        if self.ports is not None and port not in self.ports:
            raise ScopeViolation(f"端口 {port} 不在授权端口范围")
        if not self.host_allowed(host):
            raise ScopeViolation(f"主机 {host} 不在本任务授权范围")
        if not _is_ip(host):
            for addr in self.resolve(host):
                if not self._ip_allowed(ipaddress.ip_address(addr)):
                    raise ScopeViolation(f"{host} 解析到不允许的地址 {addr}")

    # ---------------- 展示 ----------------
    def describe(self) -> dict:
        return {
            "domains": sorted(self.domains),
            "cidrs": [str(c) for c in self.cidrs],
            "urls": sorted(self.urls),
            "ports": sorted(self.ports) if self.ports else "any",
            "allow_private": self.allow_private,
            "allow_metadata": self.allow_metadata,
            "implicit": dict(self.implicit),
            "artifact_grants": list(self.artifact_grants),
        }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _split_host_port(entry: str) -> tuple[str, int | None]:
    """把 `host:port` / `[v6]:port` 拆开；不是这种形态就原样返回。"""
    e = entry.strip()
    if e.startswith("["):                      # [::1]:8080
        host, _, rest = e.partition("]")
        port = rest.lstrip(":")
        return host.lstrip("["), (int(port) if port.isdigit() else None)
    if e.count(":") == 1:
        host, _, port = e.partition(":")
        if port.isdigit():
            return host, int(port)
    return e, None
