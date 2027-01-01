"""Python 原生能力工具箱（toolkit）。

**为什么单独一个模块**：这些都是"Python 生态独门"的能力——`dnspython` 发 DNS 查询、
`ssl`+`cryptography` 读证书、`PyJWT` 解析令牌、`hashlib` 跑字典、`zipfile` 试口令、
`bs4` 拆 HTML、`impacket` 说 SMB、`ldap3` 说 LDAP。它们不需要起子进程、不需要外部二进制，
全部在进程内完成，所以快、可控、输出可以自己压成"一行事实"。

**注册方式**：每个工具在 `SPECS` 里登记一次（名字/描述/参数模型/实现/是否只读/触发词），
`core/tools.py` 遍历注册，`core/agents.py` 的 worker 名单与意图提示词也从这里取 ——
避免"实现了却没进白名单"这类手工同步事故。

**共同纪律**：

1. 一律先过 `ctx.policy`（主机级范围校验），不碰范围外目标；
2. 一律 `record_tool_run`，成功失败都留痕（工具健康看板要用）；
3. 输出只给客观事实与可复核的原始数据，不写"这可能是漏洞"之类的判断；
4. 输出必须短——这些工具的价值一半在"省上下文"。
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import csv
import gzip
import hashlib
import html as _html
import io
import json
import os
import re
import socket
import ssl
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, Field

from qsight.core.terminal import ScopeViolation
from qsight.core import state_keys as _sk
from qsight.core import tls_native as _tls_native

MAX_TEXT = 200_000
MAX_FILE = 4_000_000

# 端口 → 常见服务（只做客观映射，帮助读结果，不代表"一定是这个服务"）
_SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 512: "exec",
    513: "login", 514: "shell", 587: "smtp-sub", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 2375: "docker", 3000: "node-dev", 3306: "mysql", 3389: "rdp",
    4369: "epmd", 5000: "flask/registry", 5432: "postgres", 5601: "kibana",
    5672: "rabbitmq", 5900: "vnc", 5984: "couchdb", 6379: "redis", 7001: "weblogic",
    8000: "http-alt", 8009: "ajp", 8080: "http-alt", 8081: "http-alt",
    8088: "hadoop-yarn", 8161: "activemq", 8443: "https-alt", 8500: "consul",
    8888: "http-alt", 9000: "http-alt", 9042: "cassandra", 9092: "kafka",
    9200: "elasticsearch", 9300: "es-transport", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb", 50070: "hdfs",
}


@dataclass(slots=True)
class Spec:
    name: str
    desc: str
    args: type[BaseModel]
    func: Callable[..., Any]
    read_only: bool = True
    hints: tuple[str, ...] = field(default_factory=tuple)


# --------------------------------------------------------------------- #
# 公共辅助
# --------------------------------------------------------------------- #
async def _done(ctx: Any, name: str, *, ok: bool = True, ms: int = 0,
                target: str = "", error: str = "", decision: str = "allow") -> None:
    """统一留痕：工具健康看板与台账统计都靠这一行。

    `ms` 不传就用 `_instrument` 记下的开始时刻自算（docs/159）—— 以前默认 0，
    于是 `apk_inspect`/`exploit_search`/`harvest_frontend` 全是 "avg 0ms"，
    看起来像"一瞬间返回、什么也没做"，实际是**没测**。
    """
    if not ms:
        _extra = getattr(ctx, "extra", None)
        t0 = _extra.get("_tool_started") if isinstance(_extra, dict) else None
        if t0:
            ms = int((time.monotonic() - float(t0)) * 1000)
    with contextlib.suppress(Exception):
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, name, ok, ms,
                                        decision, error, target=target[:120])


def _guard(ctx: Any, host: str, port: int = 0) -> str:
    """主机级范围校验，返回错误字符串（空串表示放行）。

    失败关闭（fail-closed）：除了明确放行，其它一律当越界处理 ——
    这里一旦"猜错了"就是打到范围外，宁可多拒一次。
    """
    probe = f"http://{host}" + (f":{port}" if port else "")
    try:
        ctx.policy.check_url(probe)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    except Exception as exc:                     # 策略自身异常也不放行
        return f"ERROR: 范围校验失败：{type(exc).__name__}: {exc}"
    return ""


def _workdir(ctx: Any) -> Path:
    return Path(ctx.workdir) if getattr(ctx, "workdir", None) else Path.cwd()


def _safe_path(ctx: Any, rel: str) -> Path:
    """把相对路径解析到任务工作区内，禁止越界。"""
    base = _workdir(ctx).resolve()
    p = (base / (rel or "")).resolve()
    if p != base and base not in p.parents:
        raise ValueError(f"路径越界：{rel}")
    return p


def _human(n: int) -> str:
    return f"{n}B" if n < 1024 else (f"{n / 1024:.1f}KB" if n < 1024 ** 2 else f"{n / 1024 ** 2:.1f}MB")


def _decode_text(raw: bytes) -> str:
    for enc in ("utf-8", "gb18030", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


# --------------------------------------------------------------------- #
# 1) grep_file —— 在文件/目录里搜，而不是把整个文件塞进上下文
# --------------------------------------------------------------------- #
class GrepArgs(BaseModel):
    path: str = Field(default=".", description="工作区内的文件或目录（相对路径）")
    pattern: str = Field(description="正则或字面量；想一次给多个用 | 分隔")
    glob: str = Field(default="*", description="只搜匹配的文件名，如 *.php、*.js")
    max_hits: int = Field(default=40, ge=1, le=300)
    context: int = Field(default=0, ge=0, le=3, description="每条命中带几行上下文")
    ignore_case: bool = Field(default=True)


async def grep_file(ctx: Any, path: str = ".", pattern: str = "", glob: str = "*",
                    max_hits: int = 40, context: int = 0, ignore_case: bool = True) -> str:
    """在工作区里按正则搜索，只回命中行（省 context 的读文件方式）。"""
    t0 = time.monotonic()
    if not (pattern or "").strip():
        return "ERROR: 需要 pattern"
    try:
        root = _safe_path(ctx, path or ".")
    except ValueError as exc:
        return f"ERROR: {exc}"
    flags = re.I if ignore_case else 0
    try:
        rx = re.compile(pattern, flags)
    except re.error as exc:
        # 退回字面量匹配（模型给的正则写坏时不该整条路断掉）
        rx = re.compile(re.escape(pattern), flags)
        _ = exc
    files: list[Path] = []
    _virtual: str = ""      # 落盘句柄的内容（不在工作区里，直接按内存文本搜）
    if root.is_file():
        files = [root]
    elif root.is_dir():
        for p in sorted(root.rglob(glob)):
            if p.is_file() and p.stat().st_size <= MAX_FILE:
                files.append(p)
    else:
        # 句柄回落（docs/193 P0-4）：模型常拿 `e38b73eaaf36.txt` 这种落盘句柄当文件名，
        # 而这些文件在 data/outputs/<task>/ 下、不在工作区 → 旧实现一律"路径不存在"。
        _oid = str(path or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
        _oid = _oid.replace("@out:", "")
        if _oid.endswith(".txt"):
            _oid = _oid[:-4]
        if re.fullmatch(r"[0-9a-f]{8,32}", _oid):
            with contextlib.suppress(Exception):
                from qsight.core import output_store as _os

                _virtual = _os.read_all(ctx, _oid) or ""
        if not _virtual:
            await _done(ctx, "grep_file", ok=False, ms=int((time.monotonic() - t0) * 1000),
                        error="not_found")
            return f"ERROR: 路径不存在：{path}"
    if _virtual:
        hits = [f"@out:{_oid}:{i + 1}: {ln.strip()[:300]}"
                for i, ln in enumerate(_virtual.splitlines())
                if rx.search(ln)][:max_hits]
        await _done(ctx, "grep_file", ok=bool(hits), ms=int((time.monotonic() - t0) * 1000),
                    target=f"@out:{_oid}", error="" if hits else "no_hit")
        if not hits:
            return (f"（句柄 @out:{_oid} 里没有命中 {pattern!r}；全文 {len(_virtual)} 字符，"
                    "用 `fetch_output(id=...)` 分段读）")
        return f"命中 {len(hits)} 行（句柄 @out:{_oid}）：\n" + "\n".join(hits)
    hits: list[str] = []
    scanned = 0
    for f in files:
        if len(hits) >= max_hits:
            break
        try:
            text = _decode_text(f.read_bytes())
        except Exception:
            continue
        if "\x00" in text[:2000]:
            continue
        scanned += 1
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if len(hits) >= max_hits:
                break
            if not rx.search(line):
                continue
            rel = f.relative_to(_workdir(ctx)) if f.is_relative_to(_workdir(ctx)) else f.name
            hits.append(f"{rel}:{i + 1}: {line.strip()[:300]}")
            for j in range(1, context + 1):
                if i + j < len(lines):
                    hits.append(f"{rel}:{i + 1 + j}: {lines[i + j].strip()[:300]}")
    await _done(ctx, "grep_file", ok=bool(hits), ms=int((time.monotonic() - t0) * 1000),
                target=str(root)[:100], error="" if hits else "no_hit")
    if not hits:
        # no_hit 占 grep_file 失败的一半以上：模型以为它能搜"刚才抓到的页面"，
        # 实际只能在磁盘上的工作区文件里搜。把出路直接写在返回里，省一轮试错。
        return (f"（{scanned} 个文件里没有命中 {pattern!r}）\n"
                "提示：grep_file 只搜**已落盘的工作区文件**。要搜刚才抓到的 HTTP 响应 / "
                "活动记录 / 发现，用 `evidence_search(pattern=...)`（不发新请求）；"
                "要搜某次具体报文用 `traffic_search`。")
    return f"命中 {len(hits)} 行（扫了 {scanned} 个文件）：\n" + "\n".join(hits)


# --------------------------------------------------------------------- #
# 2) decode_blob —— 多层编码解码（CTF/取证高频，Python codecs 一行一个）
# --------------------------------------------------------------------- #
class DecodeArgs(BaseModel):
    data: str = Field(default="", description="要解码的字符串")
    file: str = Field(default="", description="或给工作区里的文件名")
    depth: int = Field(default=3, ge=1, le=6, description="最多套多少层")
    offset: int = Field(default=0, ge=0, description="文件的字节偏移（配合 file 用）")


_B64ISH = re.compile(r"^[A-Za-z0-9+/=\s\r\n]+$")
_B32ISH = re.compile(r"^[A-Z2-7=\s\r\n]+$")
_HEXISH = re.compile(r"^(?:[0-9a-fA-F]{2}[\s:,-]?)+$")


def _try_decodings(s: str) -> list[tuple[str, str]]:
    """列出这串东西所有**能成功**的解码结果（不猜、不排序，全给出来）。"""
    out: list[tuple[str, str]] = []
    t = s.strip()
    if not t:
        return out
    # base64 / base64url
    if len(t) % 4 == 0 and _B64ISH.match(t) and len(t) >= 8:
        for pad, name in ((None, "base64"), ("-_", "base64url")):
            with contextlib.suppress(Exception):
                if pad:
                    data = base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
                else:
                    data = base64.b64decode(t, validate=False)
                txt = _decode_text(data)
                if txt.strip():
                    out.append((name, txt))
    # base32
    if len(t) >= 8 and _B32ISH.match(t):
        with contextlib.suppress(Exception):
            txt = _decode_text(base64.b32decode(t.upper() + "=" * (-len(t) % 8)))
            if txt.strip():
                out.append(("base32", txt))
    # base85 / ascii85
    with contextlib.suppress(Exception):
        out.append(("base85", _decode_text(base64.b85decode(t))))
    # hex
    clean = re.sub(r"[\s:,-]", "", t)
    if len(clean) >= 4 and len(clean) % 2 == 0 and _HEXISH.match(t):
        with contextlib.suppress(Exception):
            out.append(("hex", _decode_text(bytes.fromhex(clean))))
    # url 编码
    if "%" in t:
        with contextlib.suppress(Exception):
            from urllib.parse import unquote
            d = unquote(t)
            if d != t:
                out.append(("url", d))
    # HTML 实体
    if "&" in t and ";" in t:
        d = _html.unescape(t)
        if d != t:
            out.append(("html_entity", d))
    # \x 转义 / \u 转义
    if "\\x" in t or "\\u" in t:
        with contextlib.suppress(Exception):
            out.append(("escape", t.encode().decode("unicode_escape")))
    # rot13（只做字母变换，总能"成功"，所以只在能读时才收）
    with contextlib.suppress(Exception):
        import codecs
        d = codecs.decode(t, "rot13")
        if d != t and re.search(r"[a-zA-Z]{4,}", d):
            out.append(("rot13", d))
    # 二进制封装：gzip / zlib / bz2（先看 magic）
    with contextlib.suppress(Exception):
        raw = bytes.fromhex(clean) if (_HEXISH.match(t) and len(clean) % 2 == 0) else None
        if raw:
            if raw[:2] == b"\x1f\x8b":
                out.append(("gzip", _decode_text(gzip.decompress(raw))))
            elif raw[:1] in (b"\x78", b"\x9c", b"\xda"):
                out.append(("zlib", _decode_text(zlib.decompress(raw))))
            elif raw[:3] == b"BZh":
                import bz2
                out.append(("bz2", _decode_text(bz2.decompress(raw))))
    return out


async def decode_blob(ctx: Any, data: str = "", file: str = "", depth: int = 3,
                      offset: int = 0) -> str:
    r"""把一串数据尽量解出来：base64/32/85、hex、url、html 实体、\x 转义、gzip/zlib/bz2。"""
    t0 = time.monotonic()
    if file:
        try:
            p = _safe_path(ctx, file)
            raw = p.read_bytes()[offset: offset + MAX_TEXT]
            cur = _decode_text(raw)
            head = f"文件 {file}（{_human(len(raw))}）"
        except Exception as exc:
            return f"ERROR: 读文件失败：{exc}"
    elif data:
        cur = data
        head = f"输入 {len(data)} 字符"
    else:
        return "ERROR: 需要 data 或 file"
    chain: list[str] = []
    candidates: list[str] = []
    for step in range(1, depth + 1):
        options = _try_decodings(cur)
        if not options:
            break
        # 选"看起来信息量最大"的一条继续套，但所有候选都列出来
        scored = sorted(options, key=lambda kv: -len(re.findall(r"[a-zA-Z0-9_/{}\-]{4,}", kv[1])))
        kind, best = scored[0]
        chain.append(f"{step}. {kind} → {best[:160]!r}")
        for k, v in options:
            candidates.append(f"- {k}: {v[:300]!r}")
        if best == cur:
            break
        cur = best
    await _done(ctx, "decode_blob", ok=True, ms=int((time.monotonic() - t0) * 1000))
    out = [head, "解码链：" + (" → ".join(chain) if chain else "（没有可识别的编码）"),
           f"\n最终结果（{len(cur)} 字符）：\n{cur[:3000]}"]
    if len(candidates) > len(chain):
        out.append("\n其它可能（同一层的全部成功解码）：\n" + "\n".join(candidates[:12]))
    return "\n".join(out)


# --------------------------------------------------------------------- #
# 3) port_scan —— asyncio 并发 + banner
# --------------------------------------------------------------------- #
class PortScanArgs(BaseModel):
    host: str = Field(description="目标主机/IP")
    ports: str = Field(default="21-25,53,80,110,135,139,143,389,443,445,1433,1521,2049,"
                              "3306,3389,5432,5900,6379,8000-8100,8080,8443,9000,9200,"
                              "11211,27017",
                       description="端口列表：80,443,8000-8100")
    timeout_s: float = Field(default=0.8, ge=0.1, le=5)
    concurrency: int = Field(default=300, ge=1, le=1000)
    banner: bool = Field(default=True, description="连上后读一小段 banner")


def _parse_ports(spec: str) -> list[int]:
    out: set[int] = set()
    for part in re.split(r"[,\s]+", (spec or "").strip()):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            with contextlib.suppress(ValueError):
                lo, hi = int(a), int(b)
                if 0 < lo <= hi <= 65535:
                    out.update(range(lo, min(hi, lo + 2000) + 1))
        else:
            with contextlib.suppress(ValueError):
                v = int(part)
                if 0 < v <= 65535:
                    out.add(v)
    return sorted(out)


async def port_scan(ctx: Any, host: str = "", ports: str = "80,443",
                    timeout_s: float = 0.8, concurrency: int = 300,
                    banner: bool = True) -> str:
    """并发 TCP 连接扫描 + banner 抓取（比逐个 tcp_probe 快两个数量级）。"""
    t0 = time.monotonic()
    if not host:
        return "ERROR: 需要 host"
    err = _guard(ctx, host)
    if err:
        return err
    targets = _parse_ports(ports)
    if not targets:
        return "ERROR: 端口列表解析为空"
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    open_ports: list[tuple[int, str]] = []

    async def _probe(port: int) -> None:
        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=timeout_s)
            except Exception:
                return
            text = ""
            if banner:
                with contextlib.suppress(Exception):
                    data = await asyncio.wait_for(reader.read(256), timeout=0.6)
                    text = _decode_text(data).replace("\r", "").replace("\n", " ")[:120]
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
            open_ports.append((port, text))

    await asyncio.gather(*[_probe(p) for p in targets], return_exceptions=True)
    open_ports.sort()
    ms = int((time.monotonic() - t0) * 1000)
    await _done(ctx, "port_scan", ok=bool(open_ports), ms=ms, target=host[:100],
                error="" if open_ports else "all_closed")
    lines = [f"{host} 开放 {len(open_ports)}/{len(targets)} 个端口（{ms}ms）："]
    for p, b in open_ports:
        guess = _SERVICE_HINTS.get(p, "")
        lines.append(f"- {p:<6} {guess:<14} {b}")
    if not open_ports:
        lines.append("（全部连接失败：可能被防火墙过滤、主机不可达，或端口列表不含真实服务）")
    return "\n".join(lines)


# --------------------------------------------------------------------- #
# 4) dns_recon —— dnspython：记录 + AXFR + 子域并发
# --------------------------------------------------------------------- #
class DnsArgs(BaseModel):
    domain: str = Field(description="域名，如 example.com")
    types: str = Field(default="A,AAAA,MX,NS,TXT,CNAME,SOA", description="要查的记录类型")
    axfr: bool = Field(default=True, description="尝试对每个 NS 做区传送")
    subs: str = Field(default="", description="子域字典（逗号分隔）；给了就做并发爆破")
    nameserver: str = Field(default="", description="指定 DNS 服务器（默认系统）")
    concurrency: int = Field(default=50, ge=1, le=200)


async def dns_recon(ctx: Any, domain: str = "", types: str = "A,AAAA,MX,NS,TXT,CNAME,SOA",
                    axfr: bool = True, subs: str = "", nameserver: str = "",
                    concurrency: int = 50) -> str:
    """DNS 侦察：常规记录、区传送（AXFR）、子域并发解析。"""
    t0 = time.monotonic()
    dom = (domain or "").strip().rstrip(".")
    if not dom:
        return "ERROR: 需要 domain"
    err = _guard(ctx, dom)
    if err:
        return err
    try:
        import dns.asyncresolver
        import dns.query
        import dns.resolver
        import dns.zone
    except Exception as exc:
        return f"ERROR: 缺 dnspython：{exc}"
    out: list[str] = [f"DNS 侦察 {dom}"]
    resolver = dns.asyncresolver.Resolver()
    if nameserver:
        resolver.nameservers = [nameserver]
    resolver.timeout = 3
    resolver.lifetime = 6
    found: dict[str, list[str]] = {}
    for rt in [x.strip().upper() for x in (types or "").split(",") if x.strip()]:
        try:
            ans = await resolver.resolve(dom, rt, raise_on_no_answer=False)
            vals = [str(r).strip('"')[:200] for r in (ans or [])]
            if vals:
                found[rt] = vals
        except Exception as exc:
            found.setdefault(rt, [f"（查询失败：{type(exc).__name__}）"])
    for rt, vals in found.items():
        out.append(f"- {rt}: " + "；".join(vals[:8]))
    # AXFR
    if axfr:
        ns_list = [v for v in found.get("NS", []) if "." in v and "查询失败" not in v]
        zone_lines: list[str] = []

        def _axfr_one(ns: str) -> tuple[str, list[str]]:
            import dns.query
            import dns.resolver
            import dns.zone

            ns_ip = None
            with contextlib.suppress(Exception):
                a = dns.resolver.resolve(ns, "A", lifetime=4)
                ns_ip = str(a[0])
            if not ns_ip:
                return f"- {ns}: 无法解析 IP", []
            z = dns.zone.from_xfr(dns.query.xfr(ns_ip, dom, timeout=5))
            return f"- {ns}（{ns_ip}）区传送成功", [str(n) for n in z.nodes.keys()]

        for ns in ns_list[:3]:
            try:
                line, nodes = await asyncio.to_thread(_axfr_one, ns)
                zone_lines.append(f"{line}：{len(nodes)} 条记录，"
                                  + "、".join(nodes[:20]))
                if nodes:
                    break
            except Exception as exc:
                zone_lines.append(f"- {ns}: 区传送被拒（{type(exc).__name__}）")
        if zone_lines:
            out.append("AXFR：")
            out.extend(zone_lines)
    # 子域爆破
    words = [w.strip() for w in re.split(r"[,\s]+", subs or "") if w.strip()][:200]
    if words:
        sem = asyncio.Semaphore(max(1, int(concurrency)))
        hits: list[str] = []

        async def _one(w: str) -> None:
            async with sem:
                host = f"{w}.{dom}"
                try:
                    ans = await resolver.resolve(host, "A", raise_on_no_answer=False)
                    ips = [str(r) for r in (ans or [])]
                    if ips:
                        hits.append(f"- {host} → {', '.join(ips[:3])}")
                except Exception:
                    return

        await asyncio.gather(*[_one(w) for w in words], return_exceptions=True)
        out.append(f"子域爆破（{len(words)} 词）：命中 {len(hits)}")
        out.extend(sorted(hits)[:40])
    await _done(ctx, "dns_recon", ok=True, ms=int((time.monotonic() - t0) * 1000),
                target=dom[:100])
    return "\n".join(out)


# --------------------------------------------------------------------- #
# 5) tls_inspect —— ssl + cryptography 读证书与协议
# --------------------------------------------------------------------- #
class TlsArgs(BaseModel):
    host: str = Field(description="主机名或 IP")
    port: int = Field(default=443, ge=1, le=65535)
    servername: str = Field(default="", description="SNI（默认同 host）")
    probe_versions: bool = Field(default=True, description="逐个试 TLS1.0/1.1/1.2/1.3")


async def tls_inspect(ctx: Any, host: str = "", port: int = 443, servername: str = "",
                      probe_versions: bool = True) -> str:
    """读证书（主体/SAN/有效期/算法）+ 试探各 TLS 版本是否接受。"""
    t0 = time.monotonic()
    if not host:
        return "ERROR: 需要 host"
    err = _guard(ctx, host, port)
    if err:
        return err
    sni = servername or host
    out = [f"TLS {host}:{port}（SNI={sni}）"]

    def _connect() -> tuple[Any, str]:
        sc = ssl.create_default_context()
        sc.check_hostname = False
        sc.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=6)
        ssock = sc.wrap_socket(sock, server_hostname=sni)
        der = ssock.getpeercert(binary_form=True)
        ver = ssock.version() or ""
        ssock.close()
        return der, ver

    try:
        der, ver = await asyncio.to_thread(_connect)
        out.append(f"协商版本：{ver}")
    except Exception as exc:
        # 结论归一化（docs/159）：`WRONG_VERSION_NUMBER` = 这个端口**不是 TLS**（是 HTTP/其它），
        # 连接被拒 = 端口没开。两者都是关于目标的观察，记 ok=True 并把结论说清楚，
        # 否则模型会以为 tls_inspect 坏了（实测 2 次调用 2 次"失败"）。
        from qsight.core.conclusions import is_conclusion, is_tls_layer_error, net_conclusion

        if is_tls_layer_error(exc):
            # docs/326 扩展：本机 TLS 协商失败（如 legacy renegotiation）不是"端口非 TLS"。
            return "\n".join(out + [await net_conclusion(
                ctx, "tls_inspect", host, port, exc,
                int((time.monotonic() - t0) * 1000))])
        if is_conclusion(exc):
            await _done(ctx, "tls_inspect", ok=True, ms=int((time.monotonic() - t0) * 1000),
                        target=host[:100], error=f"not_tls: {type(exc).__name__}",
                        decision="conclusion")
            return ("\n".join(out) + f"\n结论：{host}:{port} **不是 TLS 服务**"
                    f"（{type(exc).__name__}: {str(exc)[:120]}）。\n"
                    "这是事实，不是工具故障：改用它真实协议去打（`http_request` / `tcp_probe`），"
                    "或把「该端口无 TLS」写进 fact 后继续。")
        await _done(ctx, "tls_inspect", ok=False, ms=int((time.monotonic() - t0) * 1000),
                    target=host[:100], error=str(exc)[:120])
        return "\n".join(out + [f"ERROR: 握手失败：{type(exc).__name__}: {exc}"])
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa

        cert = x509.load_der_x509_certificate(der)
        subj = cert.subject.rfc4514_string()[:200]
        iss = cert.issuer.rfc4514_string()[:200]
        nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        out.append(f"主体：{subj}")
        out.append(f"签发者：{iss}")
        out.append(f"有效期：{nb} → {na}")
        with contextlib.suppress(Exception):
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names = san.value.get_values_for_type(x509.DNSName)
            out.append("SAN：" + "、".join(names[:20]))
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            out.append(f"公钥：RSA {key.key_size} bit")
        elif isinstance(key, ec.EllipticCurvePublicKey):
            out.append(f"公钥：EC {key.curve.name}")
        elif isinstance(key, dsa.DSAPublicKey):
            out.append(f"公钥：DSA {key.key_size} bit")
        with contextlib.suppress(Exception):
            out.append(f"签名算法：{cert.signature_algorithm_oid._name}")
    except Exception as exc:
        out.append(f"（证书解析失败：{type(exc).__name__}）")

    if probe_versions:
        results = []

        def _try(ver_name: str, ver_const: Any) -> bool:
            try:
                sc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                sc.check_hostname = False
                sc.verify_mode = ssl.CERT_NONE
                with contextlib.suppress(Exception):
                    sc.minimum_version = ver_const
                    sc.maximum_version = ver_const
                sock = socket.create_connection((host, port), timeout=4)
                s = sc.wrap_socket(sock, server_hostname=sni)
                got = s.version()
                s.close()
                return got == ver_name
            except Exception:
                return False

        for name, const in (("TLSv1", ssl.TLSVersion.TLSv1),
                            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                            ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
                            ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
            if await asyncio.to_thread(_try, name, const):
                results.append(name)
        out.append("接受的版本：" + ("、".join(results) if results else "（都没连上）"))
    await _done(ctx, "tls_inspect", ok=True, ms=int((time.monotonic() - t0) * 1000),
                target=host[:100])
    return "\n".join(out)


# --------------------------------------------------------------------- #
# 6) jwt_tool —— 解析 / alg=none / HMAC 字典爆破 / 重签
# --------------------------------------------------------------------- #
class JwtArgs(BaseModel):
    token: str = Field(default="", description="JWT（三段式）")
    mode: str = Field(default="analyze",
                      description="analyze / none（造 alg=none 变体）/ crack（HMAC 字典）"
                                  " / sign（用自己的 key 重签）")
    key: str = Field(default="", description="sign 模式用的密钥")
    alg: str = Field(default="HS256", description="sign 模式的算法")
    claims: str = Field(default="", description="sign 模式要写入的 claim JSON")
    wordlist: str = Field(default="", description="crack 模式的字典（工作区文件，一行一个）")
    max_tries: int = Field(default=5000, ge=1, le=200000)


_JWT_WEAK = ["secret", "password", "123456", "admin", "jwt", "key", "changeme", "test",
             "jwtsecret", "supersecret", "mysecret", "secretkey", "token", "hs256",
             "qwerty", "letmein", "root", "p@ssw0rd", "12345678", "iloveyou"]


async def jwt_tool(ctx: Any, token: str = "", mode: str = "analyze", key: str = "",
                   alg: str = "HS256", claims: str = "", wordlist: str = "",
                   max_tries: int = 5000) -> str:
    """JWT 处理：看结构、造 alg=none 变体、HMAC 弱密钥字典爆破、用给定 key 重签。"""
    t0 = time.monotonic()
    try:
        import jwt as pyjwt
    except Exception as exc:
        return f"ERROR: 缺 PyJWT：{exc}"
    tok = (token or "").strip()
    m = (mode or "analyze").lower()

    def _finish_soon(text: str, ok: bool = True) -> str:
        """记录一次调用（调用方在协程里，用 create_task 不阻塞返回）。"""
        asyncio.ensure_future(_done(ctx, "jwt_tool", ok=ok,
                                    ms=int((time.monotonic() - t0) * 1000)))
        return text

    if not tok and m != "sign":
        return "ERROR: 需要 token"
    parts = tok.split(".")
    if tok and len(parts) < 2:
        return f"ERROR: 不像 JWT（只有 {len(parts)} 段）"

    def _b64d(seg: str) -> dict:
        seg2 = seg + "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg2))

    if m == "analyze":
        try:
            head = _b64d(parts[0])
            body = _b64d(parts[1])
        except Exception as exc:
            return f"ERROR: 解析失败：{exc}"
        out = ["JWT 结构：",
               "header: " + json.dumps(head, ensure_ascii=False)[:400],
               "payload: " + json.dumps(body, ensure_ascii=False)[:800]]
        import time as _t
        now = int(_t.time())
        for k in ("exp", "iat", "nbf"):
            if k in body:
                try:
                    v = int(body[k])
                    out.append(f"{k}={v}（{_t.strftime('%Y-%m-%d %H:%M:%S', _t.gmtime(v))}"
                               + ("，已过期" if k == "exp" and v < now else "") + "）")
                except Exception:
                    pass
        out.append(f"签名段长度：{len(parts[2]) if len(parts) > 2 else 0}")
        out.append("（结构事实就是这些；alg=none 变体用 mode=\"none\"，"
                   "HMAC 弱密钥用 mode=\"crack\"，改 claim 重签用 mode=\"sign\"）")
        return _finish_soon("\n".join(out))

    if m == "none":
        try:
            head = _b64d(parts[0])
            body = _b64d(parts[1])
        except Exception as exc:
            return f"ERROR: 解析失败：{exc}"
        variants = []
        for h_alg in ("none", "None", "NONE"):
            h = dict(head)
            h["alg"] = h_alg
            hb = base64.urlsafe_b64encode(json.dumps(h, separators=(",", ":")).encode()).rstrip(b"=")
            bb = base64.urlsafe_b64encode(
                json.dumps(body, separators=(",", ":")).encode()).rstrip(b"=")
            variants.append(f"{hb.decode()}.{bb.decode()}.")
            variants.append(f"{hb.decode()}.{bb.decode()}")
        out = ["alg=none 变体（三种写法，是否被接受要你实测）："]
        out += [f"- {v}" for v in variants]
        return _finish_soon("\n".join(out))

    if m == "crack":
        cands = list(_JWT_WEAK)
        if wordlist:
            with contextlib.suppress(Exception):
                p = _safe_path(ctx, wordlist)
                cands += [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace")
                          .splitlines() if ln.strip()]
        cands = cands[: int(max_tries)]
        found = ""
        tried = 0
        for cand in cands:
            tried += 1
            try:
                pyjwt.decode(tok, cand, algorithms=["HS256", "HS384", "HS512"],
                             options={"verify_exp": False})
                found = cand
                break
            except Exception:
                continue
        if found:
            return _finish_soon(f"HMAC 密钥命中：{found!r}（试了 {tried} 个）\n"
                           f"可用它重签改过的 claim：mode=\"sign\", key={found!r}")
        return _finish_soon(f"字典里没有命中（试了 {tried} 个）。可以给更大字典，"
                       "或换思路：kid 注入、JWK 注入、算法混淆（用公钥当 HMAC 密钥）。", ok=False)

    if m == "sign":
        try:
            body = json.loads(claims) if claims else (_b64d(parts[1]) if len(parts) > 1 else {})
        except Exception:
            return "ERROR: claims 不是合法 JSON"
        if not key:
            return "ERROR: sign 模式需要 key"
        try:
            new = pyjwt.encode(body, key, algorithm=alg)
        except Exception as exc:
            return f"ERROR: 签名失败：{exc}"
        return _finish_soon(f"重签结果（alg={alg}）：\n{new}")
    return f"ERROR: 未知 mode {mode}"


# --------------------------------------------------------------------- #
# 7) hash_crack —— 识别 + 纯 Python 字典爆破
# --------------------------------------------------------------------- #
class HashArgs(BaseModel):
    value: str = Field(description="hash 值（hex/base64）")
    wordlist: str = Field(default="", description="工作区字典文件（一行一个）")
    digits: int = Field(default=0, ge=0, le=8, description="顺便暴力 0..10^digits-1")
    algorithms: str = Field(default="", description="限定算法，如 md5,sha1,ntlm；空=按长度自动")
    max_tries: int = Field(default=300000, ge=1, le=3000000)


_AUTO_ALGOS = {
    32: ["md5", "ntlm", "md4"],
    40: ["sha1"],
    56: ["sha224"],
    64: ["sha256", "sha3_256"],
    96: ["sha384"],
    128: ["sha512", "whirlpool"],
}


def _hash_one(algo: str, s: str) -> str:
    if algo in ("ntlm", "md4"):
        # Python 3.13 的 hashlib 默认不带 md4；pycryptodome 有，退路是纯 Python 实现
        try:
            from Crypto.Hash import MD4

            return MD4.new(s.encode("utf-16-le")).hexdigest()
        except Exception:
            return hashlib.new("md4", s.encode("utf-16-le")).hexdigest()
    return hashlib.new(algo, s.encode("utf-8", "replace")).hexdigest()


async def hash_crack(ctx: Any, value: str = "", wordlist: str = "", digits: int = 0,
                     algorithms: str = "", max_tries: int = 300000) -> str:
    """识别 hash 类型并用字典（+可选数字暴力）找明文。纯 hashlib，不用外部二进制。"""
    t0 = time.monotonic()
    h = (value or "").strip().lower()
    if not h:
        return "ERROR: 需要 value"
    algos = [a.strip() for a in (algorithms or "").split(",") if a.strip()]
    if not algos:
        algos = _AUTO_ALGOS.get(len(h), [])
    if not algos:
        return (f"长度 {len(h)} 不在常见范围（32/40/56/64/96/128），可能是加盐或自定义算法。"
                "可以明确给 algorithms=[md5,sha1,…]。")
    words: list[str] = []
    if wordlist:
        with contextlib.suppress(Exception):
            p = _safe_path(ctx, wordlist)
            words = [ln.rstrip("\r\n") for ln in p.read_text(
                encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    base = ["", "123456", "password", "admin", "root", "toor", "12345678", "qwerty",
            "111111", "abc123", "letmein", "welcome", "monkey", "dragon", "master",
            "test", "guest", "changeme", "secret", "flag", "passw0rd", "1q2w3e4r"]
    words = (words or base)[: int(max_tries)]
    hit = ""
    tried = 0

    def _brute() -> str:
        nonlocal tried
        for w in words:
            tried += 1
            for a in algos:
                try:
                    if _hash_one(a, w) == h:
                        return f"{a}:{w}"
                except Exception:
                    continue
        if digits:
            limit = 10 ** int(digits)
            for i in range(min(limit, int(max_tries) - tried)):
                w = str(i).zfill(int(digits))
                tried += 1
                for a in algos:
                    try:
                        if _hash_one(a, w) == h:
                            return f"{a}:{w}"
                    except Exception:
                        continue
        return ""

    hit = await asyncio.to_thread(_brute)
    ms = int((time.monotonic() - t0) * 1000)
    if hit:
        a, w = hit.split(":", 1)
        await _done(ctx, "hash_crack", ok=True, ms=ms)
        return f"命中：{a} 明文 = {w!r}（试了 {tried} 个，{ms}ms）"
    await _done(ctx, "hash_crack", ok=False, ms=ms, error="no_hit")
    return (f"未命中（候选算法 {algos}，试了 {tried} 个）。\n"
            "可以：给更大的字典、加 digits 做数字暴力、或用 list 确认长度/字符集。")


# --------------------------------------------------------------------- #
# 8) archive_crack —— zip 口令 + 内容清单
# --------------------------------------------------------------------- #
class ArchiveArgs(BaseModel):
    path: str = Field(description="工作区里的压缩包路径")
    wordlist: str = Field(default="", description="字典文件")
    digits: int = Field(default=0, ge=0, le=6, description="顺便暴力纯数字口令到几位")
    max_tries: int = Field(default=20000, ge=1, le=500000)


async def archive_crack(ctx: Any, path: str = "", wordlist: str = "", digits: int = 0,
                        max_tries: int = 20000) -> str:
    """列压缩包内容 + 用字典/数字爆破口令（zip 用 zipfile，tar 系列直接列）。"""
    t0 = time.monotonic()
    try:
        p = _safe_path(ctx, path)
    except ValueError as exc:
        return f"ERROR: {exc}"
    if not p.exists():
        return f"ERROR: 文件不存在：{path}"
    names: list[str] = []
    enc = "unknown"
    hit = ""
    try:
        if zipfile.is_zipfile(p):
            enc = "zip"
            with zipfile.ZipFile(p) as z:
                infos = z.infolist()
                names = [f"{i.filename} ({_human(i.file_size)})" for i in infos[:60]]
                encrypted = any(i.flag_bits & 0x1 for i in infos)
                if encrypted:
                    cands: list[str] = []
                    if wordlist:
                        with contextlib.suppress(Exception):
                            cands = [ln.strip() for ln in _safe_path(ctx, wordlist).read_text(
                                encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                    cands = (cands or ["", "123456", "password", "admin", "root", "1234",
                                       "12345678", "qwerty", "111111", "flag", "zip",
                                       "secret", "test"])[: int(max_tries)]

                    def _try_pwd(c: str) -> bool:
                        try:
                            z.read(infos[0].filename, pwd=c.encode())
                            return True
                        except Exception:
                            return False

                    def _brute() -> str:
                        """口令爆破是纯同步 CPU（最多 max_tries 次 zip 解密）：
                        必须在独立线程里跑，否则整个事件循环停摆（实测能卡数秒到数十秒）。"""
                        for c in cands:
                            if _try_pwd(c):
                                return c
                        d = int(digits or 0)
                        if d:
                            for i in range(min(10 ** d, int(max_tries))):
                                c = str(i).zfill(d)
                                if _try_pwd(c):
                                    return c
                        return ""

                    hit = await asyncio.to_thread(_brute)
        elif tarfile.is_tarfile(p):
            enc = "tar"
            with tarfile.open(p) as t:
                names = [f"{m.name} ({_human(m.size)})" for m in t.getmembers()[:60]]
        else:
            head = p.read_bytes()[:16]
            return (f"{path} 不是 zip/tar（头部 {head!r}）。"
                    "7z/rar 需要外部工具：可用 bash 里的 7z/unar（有就装上），"
                    "或先 file/xxd 看真实格式。")
    except Exception as exc:
        return f"ERROR: 处理失败：{type(exc).__name__}: {exc}"
    ms = int((time.monotonic() - t0) * 1000)
    await _done(ctx, "archive_crack", ok=bool(hit), ms=ms, target=p.name[:80],
                error="" if hit else "no_hit")
    out = [f"{path}（{enc}，{_human(p.stat().st_size)}）内容 {len(names)} 项："]
    out += [f"- {n}" for n in names]
    out.append(f"口令：{hit!r}" if hit else "口令：字典/数字暴力都没命中")
    return "\n".join(out)


# --------------------------------------------------------------------- #
# 9) html_extract —— bs4 结构化抽取（隐藏字段/注释/表单/内联脚本）
# --------------------------------------------------------------------- #
class HtmlArgs(BaseModel):
    url: str = Field(default="", description="要抓的 URL")
    path: str = Field(default="", description="或读工作区里的 html 文件")
    credential_id: int = Field(default=0, description="带某个已登记凭据")
    max_inline: int = Field(default=6, description="回传几段内联脚本")


async def html_extract(ctx: Any, url: str = "", path: str = "", credential_id: int = 0,
                       max_inline: int = 6) -> str:
    """把页面拆成"表单/隐藏字段/注释/内联脚本/meta/邮箱/接口候选"——比看整页 HTML 省得多。"""
    t0 = time.monotonic()
    if not url and not path:
        return "ERROR: 需要 url 或 path"
    if url:
        try:
            ctx.policy.check_url(url)
        except ScopeViolation as exc:
            return f"ERROR: {exc}"
        headers = {}
        if credential_id:
            cred = await ctx.store.get_credential(int(credential_id))
            if cred and cred.get("task_id") == ctx.task_id:
                if cred.get("cookie"):
                    headers["Cookie"] = str(cred["cookie"])
                if cred.get("token"):
                    tok = str(cred["token"])
                    headers["Authorization"] = tok if tok.lower().startswith(
                        ("bearer", "basic", "token")) else f"Bearer {tok}"
        try:
            r, _ = await _tls_native.request_with_fallback(
                ctx, "GET", url, headers=headers, timeout=20.0)
            html = r.text or ""
            head = f"{url} → HTTP {r.status_code}（{_human(len(html))}）"
        except Exception as exc:
            return f"ERROR: 抓取失败：{type(exc).__name__}: {exc}"
    else:
        try:
            html = _decode_text(_safe_path(ctx, path).read_bytes()[:MAX_FILE])
            head = f"文件 {path}（{_human(len(html))}）"
        except Exception as exc:
            return f"ERROR: 读文件失败：{exc}"
    try:
        from bs4 import BeautifulSoup
    except Exception as exc:
        return f"ERROR: 缺 beautifulsoup4：{exc}"
    # 解析大 HTML 是同步 CPU：放线程
    soup = await asyncio.to_thread(BeautifulSoup, html,
                                   "lxml" if _has_lxml() else "html.parser")
    out = [head, f"标题：{soup.title.string.strip()[:80] if soup.title and soup.title.string else '-'}"]
    forms = []
    for f in soup.find_all("form")[:10]:
        fields = []
        for i in f.find_all(["input", "select", "textarea"]):
            name = i.get("name") or i.get("id") or "?"
            typ = i.get("type") or i.name
            val = (i.get("value") or "")[:40]
            fields.append(f"{name}({typ}{'=' + val if val else ''})")
        forms.append(f"- {f.get('method', 'GET').upper()} {f.get('action') or '(self)'}："
                     + "、".join(fields[:12]))
    if forms:
        out.append("表单：\n" + "\n".join(forms))
    hidden = [f"{i.get('name')}={str(i.get('value'))[:60]}"
              for i in soup.find_all("input", {"type": "hidden"}) if i.get("name")][:15]
    if hidden:
        out.append("隐藏字段：" + "；".join(hidden))
    metas = [f"{m.get('name') or m.get('property')}={str(m.get('content'))[:60]}"
             for m in soup.find_all("meta") if m.get("name") or m.get("property")][:12]
    if metas:
        out.append("meta：" + "；".join(metas))
    comments: list[str] = []
    with contextlib.suppress(Exception):
        from bs4 import Comment
        comments = [str(c).strip()[:160] for c in soup.find_all(string=lambda t: isinstance(t, Comment))][:8]
    if comments:
        out.append("注释：\n" + "\n".join(f"- {c}" for c in comments))
    inline = [s.get_text()[:200] for s in soup.find_all("script") if not s.get("src") and s.get_text().strip()]
    if inline:
        out.append(f"内联脚本（{len(inline)} 段，前 {max_inline} 段）：")
        out += [f"- {s[:200]}" for s in inline[: int(max_inline)]]
    emails = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", html)))[:10]
    if emails:
        out.append("邮箱：" + "、".join(emails))
    # 接口候选：从 HTML/内联脚本里直接出现的路径
    paths = sorted({m.group(1) for m in re.finditer(
        r"""["'](/[a-zA-Z0-9_\-/]{2,60}(?:\?[^"']{0,30})?)["']""", html)})
    if paths:
        out.append(f"路径候选（{len(paths)}）：" + "、".join(paths[:20]))
    await _done(ctx, "html_extract", ok=True, ms=int((time.monotonic() - t0) * 1000),
                target=_host_of_url(url) if url else path[:80])
    return "\n".join(out)


def _has_lxml() -> bool:
    import importlib.util

    return importlib.util.find_spec("lxml") is not None


def _host_of_url(url: str) -> str:
    from urllib.parse import urlsplit

    with contextlib.suppress(Exception):
        return urlsplit(url).netloc
    return ""


# --------------------------------------------------------------------- #
# 10) smb_enum / ldap_search —— impacket + ldap3（内网场景）
# --------------------------------------------------------------------- #
class SmbArgs(BaseModel):
    host: str = Field(description="目标主机")
    port: int = Field(default=445)
    user: str = Field(default="", description="空 = 试匿名/空会话")
    password: str = Field(default="")
    domain: str = Field(default="", description="Windows 域（可空）")
    timeout_s: int = Field(default=12, ge=3, le=60)


async def smb_enum(ctx: Any, host: str = "", port: int = 445, user: str = "",
                   password: str = "", domain: str = "", timeout_s: int = 12) -> str:
    """SMB 侦察：空会话/匿名登录、共享列表、域信息（impacket）。"""
    t0 = time.monotonic()
    if not host:
        return "ERROR: 需要 host"
    err = _guard(ctx, host, port)
    if err:
        return err
    try:
        from impacket.smbconnection import SMBConnection
    except Exception as exc:
        return f"ERROR: 缺 impacket：{exc}"
    out = [f"SMB {host}:{port}" + (f"（{domain}\\{user}）" if user else "（匿名/空会话）")]

    def _run() -> None:
        conn = SMBConnection(host, host, sess_port=port, timeout=timeout_s)
        if user or password:
            conn.login(user or "", password or "", domain or "")
        else:
            conn.login("", "")
        out.append(f"登录成功：{'匿名' if not user else user}")
        with contextlib.suppress(Exception):
            out.append(f"系统：{conn.getServerOS()}｜主机名：{conn.getServerName()}"
                       f"｜域：{conn.getServerDomain()}")
        with contextlib.suppress(Exception):
            shares = conn.listShares()
            rows = []
            for s in shares:
                name = str(s["shi1_netname"])[:-1] if str(s["shi1_netname"]).endswith("\x00") else str(s["shi1_netname"])
                remark = str(s["shi1_remark"])[:40]
                rows.append(f"{name}（{remark}）")
            out.append(f"共享 {len(rows)} 个：" + "、".join(rows[:25]))
        # 能读就试列一层（只统计可见项，不下载）
        with contextlib.suppress(Exception):
            for s in conn.listShares():
                nm = str(s["shi1_netname"]).strip("\x00")
                if nm.upper() in ("IPC$", "PRINT$"):
                    continue
                with contextlib.suppress(Exception):
                    files = conn.listPath(nm, "*")
                    names = [f.get_longname() for f in files if f.get_longname() not in (".", "..")]
                    if names:
                        out.append(f"[{nm}] {len(names)} 项："
                                   + "、".join(names[:15]))
                break
        conn.logoff()

    try:
        await asyncio.to_thread(_run)
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"[:200]
        await _done(ctx, "smb_enum", ok=False, ms=int((time.monotonic() - t0) * 1000),
                    target=host[:100], error=msg[:120])
        out.append(f"失败：{msg}")
        out.append("（SMB 常见拦截：未开 445、需要签名、账号锁定策略；可先 port_scan 确认端口）")
        return "\n".join(out)
    await _done(ctx, "smb_enum", ok=True, ms=int((time.monotonic() - t0) * 1000),
                target=host[:100])
    return "\n".join(out)


class LdapArgs(BaseModel):
    host: str = Field(description="目标主机")
    port: int = Field(default=389)
    base: str = Field(default="", description="搜索基准 DN；空则先读 RootDSE 的 namingContexts")
    filter: str = Field(default="(objectClass=*)")
    user: str = Field(default="", description="空 = 匿名绑定")
    password: str = Field(default="")
    attributes: str = Field(default="", description="逗号分隔，默认不限")
    limit: int = Field(default=50, ge=1, le=500)


async def ldap_search(ctx: Any, host: str = "", port: int = 389, base: str = "",
                      filter: str = "(objectClass=*)", user: str = "", password: str = "",
                      attributes: str = "", limit: int = 50) -> str:
    """LDAP 侦察：匿名绑定 + RootDSE + 目录枚举（ldap3）。AD 环境信息收集入口。"""
    t0 = time.monotonic()
    if not host:
        return "ERROR: 需要 host"
    err = _guard(ctx, host, port)
    if err:
        return err
    try:
        from ldap3 import ALL, Connection, Server
    except Exception as exc:
        return f"ERROR: 缺 ldap3：{exc}"
    out = [f"LDAP {host}:{port}" + (f"（{user}）" if user else "（匿名绑定）")]

    def _run() -> None:
        server = Server(host, port=port, get_info=ALL, connect_timeout=8)
        conn = Connection(server, user=user or None, password=password or None,
                          auto_bind=True, receive_timeout=10)
        out.append(f"绑定成功：{'匿名' if not user else user}")
        with contextlib.suppress(Exception):
            info = server.info
            if info:
                ctxs = list(getattr(info, "other", {}).get("namingContexts", []) or [])
                out.append("namingContexts：" + ("、".join(ctxs[:6]) or "-"))
                out.append("厂商：" + str(getattr(info, "vendor_name", "") or "-")
                           + " " + str(getattr(info, "vendor_version", "") or ""))
        target = base
        if not target:
            with contextlib.suppress(Exception):
                ctxs = list(getattr(server.info, "other", {}).get("namingContexts", []) or [])
                target = ctxs[0] if ctxs else ""
        if not target:
            out.append("没有 namingContexts，无法自动选 base——请显式给 base")
            conn.unbind()
            return
        attrs = [a.strip() for a in attributes.split(",") if a.strip()] or None
        ok = conn.search(target, filter, attributes=attrs, size_limit=int(limit))
        out.append(f"搜索 {target} filter={filter} → {'命中' if ok else '无结果'}"
                   f"，{len(conn.entries)} 条")
        for e in list(conn.entries)[: min(int(limit), 30)]:
            with contextlib.suppress(Exception):
                out.append(f"- {e.entry_dn[:160]}  " + json.dumps(
                    e.entry_attributes_as_dict, ensure_ascii=False, default=str)[:240])
        conn.unbind()

    try:
        await asyncio.to_thread(_run)
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"[:200]
        await _done(ctx, "ldap_search", ok=False, ms=int((time.monotonic() - t0) * 1000),
                    target=host[:100], error=msg[:120])
        out.append(f"失败：{msg}")
        out.append("（常见原因：匿名绑定被禁、需 LDAPS 636、需要 SASL；先 port_scan 确认 389/636）")
        return "\n".join(out)
    await _done(ctx, "ldap_search", ok=True, ms=int((time.monotonic() - t0) * 1000),
                target=host[:100])
    return "\n".join(out)


# --------------------------------------------------------------------- #
# 11) bin_inspect —— pefile / 手工 ELF：样本与二进制初筛
# --------------------------------------------------------------------- #
class ServiceArgs(BaseModel):
    action: str = Field(default="list", description="spawn | output | stop | list")
    command: str = Field(default="", description="action=spawn 时要跑的命令")
    id: str = Field(default="", description="action=output/stop 时的服务 id")
    tail: int = Field(default=200, ge=0, le=5000, description="action=output 时只取最后 N 行")
    timeout_s: int = Field(default=0, ge=0, le=86400,
                           description="action=spawn 时到点自动停止（0=不限）")


async def service_tool(ctx: Any, action: str = "list", command: str = "", id: str = "",
                       tail: int = 200, timeout_s: int = 0) -> str:
    """后台长驻任务的统一入口（实现在 core/services.py）。"""
    from qsight.core.services import get_manager

    mgr = get_manager(ctx)
    act = str(action or "list").strip().lower()
    if act in {"output", "stop"} and not str(id or "").strip():
        rows = mgr.brief_list()
        have = "、".join(r["id"] for r in rows) or "（当前没有）"
        return f"ERROR: action={act} 需要 id。现有服务：{have}"
    if act == "spawn":
        return await mgr.spawn(command, timeout_s=int(timeout_s or 0))
    if act == "output":
        return await mgr.output(id, tail=int(tail or 200))
    if act == "stop":
        return await mgr.stop(id)
    rows = mgr.brief_list()
    if not rows:
        return ("当前没有后台服务。要起一个：service(action='spawn', "
                "command='python -m http.server 8080')")
    return "\n".join(
        f"- {r['id']}: {r['state']} pid={r['pid']} exit={r['exit']} "
        f"{r['age_s']}s {r['bytes']}B  `{r['cmd']}`" for r in rows)


class BinArgs(BaseModel):
    path: str = Field(description="工作区里的文件路径")
    strings: int = Field(default=20, ge=0, le=100, description="回传多少条有意义的字符串")
    imports: bool = Field(default=True, description="列出导入的函数（PE）")


_SUSPICIOUS_API = ("VirtualAlloc", "VirtualProtect", "CreateRemoteThread", "WriteProcessMemory",
                   "LoadLibrary", "GetProcAddress", "WinExec", "ShellExecute", "CreateProcess",
                   "InternetOpen", "URLDownloadToFile", "WinHttp", "socket", "connect",
                   "RegSetValue", "CryptEncrypt", "IsDebuggerPresent", "NtQueryInformation")


async def bin_inspect(ctx: Any, path: str = "", strings: int = 20,
                      imports: bool = True) -> str:
    """看 PE/ELF 的骨架：类型、架构、入口、导入的高危 API、可读字符串。"""
    t0 = time.monotonic()
    try:
        p = _safe_path(ctx, path)
    except ValueError as exc:
        return f"ERROR: {exc}"
    if not p.exists():
        return f"ERROR: 文件不存在：{path}"
    raw = p.read_bytes()[:20_000_000]
    out = [f"{path}（{_human(len(raw))}）"]
    if raw[:2] == b"MZ":
        out.append("格式：PE（MZ）")
        try:
            import pefile

            pe = pefile.PE(data=raw, fast_load=True)
            machine = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(
                pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
            out.append(f"架构：{machine}｜子系统：{pe.OPTIONAL_HEADER.Subsystem}"
                       f"｜入口：{hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}"
                       f"｜镜像基址：{hex(pe.OPTIONAL_HEADER.ImageBase)}")
            import datetime as _dt
            with contextlib.suppress(Exception):
                ts = pe.FILE_HEADER.TimeDateStamp
                out.append(f"编译时间戳：{_dt.datetime.utcfromtimestamp(ts):%Y-%m-%d %H:%M:%S} UTC")
            pe.parse_data_directories()
            secs = [f"{s.Name.rstrip(chr(0).encode()).decode(errors='replace')}"
                    f"({_human(s.SizeOfRawData)})" for s in pe.sections[:12]]
            out.append("节区：" + "、".join(secs))
            if imports:
                dlls = []
                hits = []
                for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                    dlls.append(entry.dll.decode(errors="replace"))
                    for imp in entry.imports:
                        nm = (imp.name or b"").decode(errors="replace")
                        if any(s.lower() in nm.lower() for s in _SUSPICIOUS_API):
                            hits.append(nm)
                out.append(f"导入 DLL {len(dlls)} 个：" + "、".join(dlls[:15]))
                if hits:
                    out.append(f"敏感 API（{len(hits)}）：" + "、".join(sorted(set(hits))[:20]))
        except Exception as exc:
            out.append(f"（pefile 解析失败：{type(exc).__name__}，退回字符串提取）")
    elif raw[:4] == b"\x7fELF":
        import struct

        ei_class = raw[4]
        ei_data = raw[5]
        machine = struct.unpack_from("<H", raw, 18)[0] if ei_data == 1 else \
            struct.unpack_from(">H", raw, 18)[0]
        mname = {3: "x86", 62: "x64", 40: "ARM", 183: "ARM64", 8: "MIPS"}.get(machine, str(machine))
        out.append(f"格式：ELF {'64' if ei_class == 2 else '32'} 位 / {mname}")
        with contextlib.suppress(Exception):
            if ei_class == 2:
                entry = struct.unpack_from("<Q", raw, 24)[0]
                shoff = struct.unpack_from("<Q", raw, 40)[0]
                shnum = struct.unpack_from("<H", raw, 60)[0]
                shentsize = struct.unpack_from("<H", raw, 58)[0]
            else:
                entry = struct.unpack_from("<I", raw, 24)[0]
                shoff = struct.unpack_from("<I", raw, 32)[0]
                shnum = struct.unpack_from("<H", raw, 48)[0]
                shentsize = struct.unpack_from("<H", raw, 46)[0]
            out.append(f"入口：{hex(entry)}｜节区数：{shnum}")
            names = []
            for i in range(min(shnum, 40)):
                base = shoff + i * shentsize
                if ei_class == 2:
                    name_off = struct.unpack_from("<I", raw, base)[0]
                    size = struct.unpack_from("<Q", raw, base + 32)[0]
                else:
                    name_off = struct.unpack_from("<I", raw, base)[0]
                    size = struct.unpack_from("<I", raw, base + 20)[0]
                if size:
                    names.append(_human(size))
            if names:
                out.append("节区大小：" + "、".join(names[:20]))
    else:
        out.append(f"不是 PE/ELF（头部 {raw[:8]!r}）。可以先用 decode_blob 看是否是编码/封装过的内容。")
    if strings:
        found = []
        for m in re.finditer(rb"[\x20-\x7e]{8,80}", raw):
            s = m.group(0).decode(errors="replace")
            if re.search(r"[A-Za-z]{4,}", s) and s not in found:
                found.append(s)
            if len(found) >= strings:
                break
        if found:
            out.append(f"可读字符串（前 {len(found)} 条）：\n" + "\n".join(f"- {s}" for s in found))
    await _done(ctx, "bin_inspect", ok=True, ms=int((time.monotonic() - t0) * 1000),
                target=p.name[:80])
    return "\n".join(out)



# --------------------------------------------------------------------- #
# 13) finish_intent —— 结构化自评（能力链的关键一环，docs/83 P0-2）
# --------------------------------------------------------------------- #
class SteerArgs(BaseModel):
    instruction: str = Field(default="", description="新的执行方向，一句话")


class KillArgs(BaseModel):
    reason: str = Field(default="", description="为什么判定这条意图已死")


class FinishArgs(BaseModel):
    done: bool = Field(default=True, description="这条意图要验证/取得的东西是否已经达成")
    evidence: str = Field(
        default="",
        description="done=true 时**必填**：能证明达成判据的原始片段"
                    "（URL + 状态码/关键响应内容/长度差）。给不出就说明没达成，"
                    "系统会把它降级为未完成。")
    blocked_by: str = Field(
        default="",
        description="没达成的卡点，尽量用这几类之一，便于规划者收敛："
                    "目标不可达 / 需要凭据 / 凭据无效 / WAF拦截 / 无回显(需带外) / "
                    "漏洞不存在 / payload不适用 / 需要前置步骤 / 预算耗尽")
    next_hint: str = Field(default="", description="若还需要下一步，写清**下一步做什么**（系统会据此派生新意图）")
    failure_kind: str = Field(
        default="",
        description="失败归类（推进链时必须分清，别一律当'方向不行'）："
                    "`param`=参数/形状/取值不对（链继续，按约束重算参数）；"
                    "`premise`=前提被推翻（认证/依赖/源码假设不成立，链回退）；"
                    "`direction`=方向确实不对（链结束）；`env`=环境变了（换号/超时/不可达）。")
    refuted: str = Field(
        default="",
        description="本次**否定了什么**：哪条假设/哪个方向被这条意图的实测结果排除了，"
                    "以及依据。空着表示这条意图没有排除任何东西。"
                    "写它会关掉对应的开放假设，后续意图不再围绕它转。")
    confirmed: str = Field(
        default="",
        description="本次**证实了什么**：哪条假设/哪个判断被这条意图的实测结果确认了，"
                    "以及依据。写它会把对应的开放假设标成'已证实'——"
                    "和 refuted 是一对：一个关掉错的路，一个确立对的路。")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0, description="你对结论的把握（0~1）")
    # docs/257 P1-1/P1-4：利用意图必须说明状态转移与 oracle，才算可续的利用实验
    state_before: str = Field(
        default="",
        description="动作前的状态：身份/会话、已拿到的数据/文件、权限、前置条件（利用意图必填）")
    state_after: str = Field(
        default="",
        description="动作后的新状态（实际或预期）：会话/权限/数据/文件发生了什么变化")
    oracle: str = Field(
        default="",
        description="这次判定用了什么客观信号：时延/状态/长度/回连/数据内容/状态变化/flag")
    artifacts: dict = Field(
        default_factory=dict,
        description="角色交接产物（角色门禁用；普通意图可留空）。按角色提交："
                    "source_auditor→{'source_map': {'entrypoints': [...], 'sinks': [...], "
                    "'evidence_refs': ['src/a.py:42']}}；"
                    "oracle_engineer→{'oracle_verdict': {'positive': '...', 'negative': '...', "
                    "'trace': [...], 'stable': true}}；"
                    "exploit_builder→{'exploit_chain': {'target': '...', 'proof_refs': [...]}}；"
                    "verifier→{'verdict': {'level': 'impact-proven', 'disposition': 'keep', "
                    "'evidence_refs': [...]}}。也可给 role_specialists 完整验收产物。")


_EVIDENCE_HINT = ("（URL / 状态码 / 关键响应片段 / 长度差 任一即可，"
                  "但必须是这次真的抓到的东西）")


async def _intent_increment(ctx: Any) -> tuple[int, int, int, int]:
    """本意图的**客观增量**：(请求数, 事实数, 发现数, 有内容的工具输出数)（docs/173 P0-1）。

    为什么要它：`finish_intent` 失败率 0%、全局 867 次，而收口质量最低的题
    「97 次收口 / 99 条事实 / 0 个请求 / 0 分」——收口没有"必须带增量"的判据，
    于是"确认没有"被当成完成。这里只数**库里的客观记录**，不看模型自述。

    第四项覆盖"不落 exchange 也算产出"的动作（读文件 / bash / bin_inspect /
    session_send / web_fetch）：只有输出量 ≥200 字符才算"真拿到了东西"。
    """
    iid = int(getattr(ctx, "intent_id", 0) or 0)
    ex = fa = fd = io = 0
    with __import__("contextlib").suppress(Exception):
        row = await ctx.store._fetchone(
            "SELECT (SELECT COUNT(*) FROM exchanges WHERE intent_id=?) e,"
            " (SELECT COUNT(*) FROM exploration_nodes WHERE kind='fact'"
            "   AND json_extract(payload,'$.intent_id')=?) f,"
            " (SELECT COUNT(*) FROM findings WHERE intent_id=?) d,"
            " (SELECT COUNT(*) FROM tool_io WHERE task_id=? AND intent_id=?"
            "   AND out_chars >= 200 AND tool IN ('read_file','bash','bin_inspect',"
            "   'apk_inspect','session_send','traffic_get','web_fetch','harvest_frontend',"
            "   'discover_endpoints','probe_many','html_extract','decode_blob','tcp_probe',"
            "   'archive_crack','hash_crack','evidence_search','web_search')) t,"
            " (SELECT COUNT(*) FROM tool_runs WHERE task_id=? AND intent_id=? AND ok=1"
            "   AND tool NOT IN ('finish_intent','list_facts','list_assets','list_findings',"
            "   'list_credentials','session_list','node_detail','progress_check','list_skills',"
            "   'traffic_search','intent_stats','get_worker_trace','list_worker_traces',"
            "   'get_worker_output','list_untested_assets','list_companies','list_goals')) a",
            (iid, iid, iid, ctx.task_id, iid, ctx.task_id, iid))
        if row is not None:
            d = dict(row)
            ex, fa, fd = int(d.get("e") or 0), int(d.get("f") or 0), int(d.get("d") or 0)
            io = int(d.get("t") or 0) + int(d.get("a") or 0)
    return ex, fa, fd, io


async def _criterion_check(ctx: Any, done: bool, evidence: str) -> tuple[bool, str, str]:
    """返回 (是否允许 done, 判据文本, 降级原因)。

    存在理由：实测 676 个已结束意图里 673 个零产出，其中 **642 个被标成 done**
    —— `done` 的语义被模型当成"我做过了"。这里把 done 绑回判据与证据：
    * 没有判据（done_when 为空）且没给证据 → 不允许 done；
    * 有判据但没给证据 → 不允许 done；
    * 给了证据 → 允许，并把证据写进自评，供复测/复盘引用。
    """
    criterion = ""
    with __import__("contextlib").suppress(Exception):
        node = await ctx.store.get_node(int(ctx.intent_id)) if ctx.intent_id else None
        payload = (node or {}).get("payload") or {}
        if isinstance(payload, dict):
            criterion = str(payload.get("done_when") or "").strip()
    if not done:
        return False, criterion, ""
    ev = (evidence or "").strip()
    if not ev:
        return False, criterion, ("done=true 但没给 evidence："
                                  "「我试过了」不等于「达成了」" + _EVIDENCE_HINT)
    if len(ev) < 8:
        return False, criterion, "evidence 太短，无法证明达成（要给 URL 或响应片段）"
    return True, criterion, ""


async def _exploit_gap(ctx: Any) -> str:
    """本意图拿到了"目标数据"却没落成发现时，返回一句证据摘要（否则空串）。

    为什么需要这道闸：实测三题 11919 个请求、拿到过一次完整的路径穿越读取，
    但 `findings` 是 **0**——worker 把答案（flag）交出去就算完成，
    没人回头把利用链写成漏洞。结果是"有攻击链、没有结论"：报告、复测、
    经验复用全部拿不到东西，能力沉淀断在最关键的一环。

    判据只认**客观痕迹**，不认模型自述：
      * 本意图调用过 `submit_flag`（交出了某个值），或
      * 本意图的 2xx/3xx 响应里出现过 flag 形态文本。
    两者都意味着"确实从目标里取到了不该轻易取到的东西"——那必然伴随一条利用链。
    与题型无关：不管这串文本叫 flag、叫 token、叫答案，取到它的方式就是发现。
    """
    iid = int(getattr(ctx, "intent_id", 0) or 0)
    if not iid:
        return ""
    import contextlib as _cl

    with _cl.suppress(Exception):
        row = await ctx.store._fetchone(
            "SELECT COUNT(*) c FROM tool_runs WHERE task_id=? AND intent_id=?"
            " AND tool='report_finding' AND ok=1", (ctx.task_id, iid))
        if int((row["c"] if row else 0) or 0) > 0:
            return ""                       # 已经报过，无需再提
    gave_value = False
    with _cl.suppress(Exception):
        row = await ctx.store._fetchone(
            "SELECT COUNT(*) c FROM tool_runs WHERE task_id=? AND intent_id=?"
            " AND tool='submit_flag'", (ctx.task_id, iid))
        gave_value = int((row["c"] if row else 0) or 0) > 0
    where = "本意图交出了目标数据"
    if not gave_value:
        with _cl.suppress(Exception):
            row = await ctx.store._fetchone(
                "SELECT url FROM exchanges WHERE task_id=? AND intent_id=? AND status < 400"
                " AND (resp_body LIKE '%flag{%' OR resp_body LIKE '%FLAG{%') LIMIT 1",
                (ctx.task_id, iid))
            if row:
                gave_value = True
                where = f"本意图从 {str(row['url'])[:90]} 拿到了 flag 形态内容"
    # docs/218 P0-4：通用场景里没有 flag —— 用**响应指纹变化**代替"flag 形态"这个判据。
    # 同一路径换 id/身份后响应变了 = 有对照结果，那本身就是一条待落库的发现。
    if not gave_value:
        with _cl.suppress(Exception):
            from qsight.core import recall as _rc_g

            ent = _rc_g._io_entry(ctx)
            gains = ent.get("gains") if isinstance(ent.get("gains"), dict) else {}
            if int(gains.get("diff") or 0) >= 1:
                row = await ctx.store._fetchone(
                    "SELECT url, status FROM exchanges WHERE task_id=? AND intent_id=?"
                    " AND status < 400 ORDER BY id DESC LIMIT 1", (ctx.task_id, iid))
                if row:
                    gave_value = True
                    where = (f"本意图在 {str(row['url'])[:90]} 打出了**响应差异**"
                             "（同路径不同 id/身份/形状的响应不一样）")
    if not gave_value:
        return ""
    return where


async def _settle_hypothesis(ctx: Any, text: str, state: str
                             ) -> tuple[str, dict[str, Any] | None]:
    """把与 `text` 最匹配的开放假设标成 `state`（refuted / confirmed）。

    docs/119 P0-B：原来只有 `refuted` 这一条出口，于是 84 条假设里 78 条被否证、
    **0 条被证实** —— "猜对了"这件事根本没有落点。

    返回 `(提示文本, 命中的假设)`：调用方还要用这条假设的 `goal_id` 去退回目标
    （"手段被否 → 它服务的目标也该退回"），所以必须把它带出去。
    """
    if not str(text or "").strip():
        return "", None
    note = ""
    with __import__("contextlib").suppress(Exception):
        import re as _re_h

        def _grams(s: Any) -> set[str]:
            """字符 bigram：中文分词边界不稳，用滑动窗口更可靠。

            踩过的坑（docs/119 P0-B review）：原来用 `[\\u4e00-\\u9fff]{2,4}` 抽词，
            "上传接口 路径穿越" 与 "上传接口存在路径穿越" 只共享 1 个词（因为
            "路径穿越" 被贪婪切成 4 字 vs "存在路径"+"穿越"），于是匹配失败、
            退回"最近一条"，把无关假设标成了 refuted。
            用 bigram 后两者交集 6 个，能正确命中。
            """
            t = _re_h.sub(r"[^\u4e00-\u9fffA-Za-z0-9]+", "", str(s or ""))
            if len(t) < 2:
                return {t} if t else set()
            return {t[i:i + 2] for i in range(len(t) - 1)}

        cand = await ctx.store.open_hypotheses(ctx.task_id, limit=5)
        target = None
        # 优先挑"文本对得上"的那条；对不上再退回最近一条（最保守）
        _w = _grams(text)
        for h in cand:
            if _w and len(_w & _grams(h.get("text"))) >= 2:
                target = h
                break
        target = target or (cand[0] if cand else None)
        if target:
            await ctx.store.update_node(int(target["id"]), state=state)
            label = "证实" if state == "confirmed" else "被否定"
            note = f"；已把假设 H#{target['id']} 标为{label}"
            # 目标退回：**只在否证时**执行（手段被否 → 它服务的目标也该退回）。
            # 实测 bctf2026-16：`#16048 确认绕过链` 被标 proven，但那条"绕过"返回的 200
            # 其实是 SPA 兜底页；模型后来自己写"H#16471 已排除"，可 goal 不动，
            # 后续 ~90 条意图继续在错误前提上做编码变体。事实和假设都能降级，
            # 只有目标只能上不能下 —— 那是单行道。
            # 这段原来错放在 confirmed 分支里（docs/119 review），导致 78 条假设被否证
            # 却一条目标都没退回。
            if state == "refuted":
                note += await _reopen_goals(ctx, text, target)
    return note, target


async def _reopen_goals(ctx: Any, ref_text: str, target: dict[str, Any]) -> str:
    """把被否证假设服务的目标退回未证明。返回给模型看的说明。

    优先用**结构关联**（假设登记时带的 goal_id）；关键词重合只作兜底 ——
    实测两段文本可以 0 重叠，纯靠猜不靠谱。
    已经拿到 flag 的任务**不许**退回"取得 flag"类目标：手段被否 ≠ 目标没达成
    （实测 bctf2026-07 因此又开始无限派意图）。
    """
    note = ""
    with __import__("contextlib").suppress(Exception):
        import re as _re_g

        _gid = int(target.get("goal_id") or 0) if target else 0
        _retire: set[int] = set()
        _flag_done = False
        with __import__("contextlib").suppress(Exception):
            _raw = str(await ctx.store.get_setting(
                _sk.task_key("bench_flags", ctx.task_id), "") or "")
            _m = _re_g.match(r"\s*(\d+)\s*/\s*(\d+)", _raw)
            _flag_done = bool(_m and int(_m.group(1)) >= 1)
        if not _flag_done:
            with __import__("contextlib").suppress(Exception):
                _row = await ctx.store._fetchone(
                    "SELECT COUNT(*) c FROM flag_candidates WHERE task_id=?",
                    (ctx.task_id,))
                _flag_done = int((_row["c"] if _row else 0) or 0) > 0
        _OUTCOME = ("flag", "提交", "凭据", "答案")
        if _gid:
            _retire.add(_gid)
        else:
            _kw = set(_re_g.findall(r"[\u4e00-\u9fff]{2,4}|[A-Za-z0-9_]{3,}", str(ref_text)))
            for _g in await ctx.store.list_nodes(ctx.task_id, kind="goal", limit=20):
                if str(_g.get("state") or "") != "proven":
                    continue
                _gw = set(_re_g.findall(r"[\u4e00-\u9fff]{2,4}|[A-Za-z0-9_]{3,}",
                                        str(_g.get("summary") or "")))
                if _kw and _gw and len(_kw & _gw) >= 5:      # 阈值 5：3 个词重合太容易误伤
                    _retire.add(int(_g["id"]))
        for _id in list(_retire):
            _node = await ctx.store.get_node(int(_id)) or {}
            _txt = str(_node.get("summary") or "").lower()
            if _flag_done and any(k in _txt for k in _OUTCOME):
                _retire.discard(_id)
        for _id in _retire:
            _node = await ctx.store.get_node(int(_id)) or {}
            if str(_node.get("state") or "") != "proven":
                continue
            await ctx.store.update_node(int(_id), state="open")
            await ctx.store.add_activity(
                ctx.task_id, ctx.intent_id, 0, "system", "目标被推翻，退回未证明",
                f"#{_id} {str(_node.get('summary') or '')[:80]}｜依据：{str(ref_text)[:120]}",
                kind="system")
            note += f"；目标 #{_id} 已退回未证明"
    return note


async def steer_self(ctx: Any, instruction: str = "") -> str:
    """worker 自己改当前意图的方向（docs/177 B6）。"""
    text = str(instruction or "").strip()
    if not text:
        return "ERROR: 需要 instruction（一句话说明新的执行方向）"
    ctx.extra["steer"] = text[:400]
    with __import__("contextlib").suppress(Exception):
        await ctx.store.add_activity(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "worker",
            "自己改方向", text[:200], kind="intent")
    return (f"已改方向：{text[:120]}\n下一步按这个方向做；如果它其实属于另一条链路，"
            "用 `finish_intent(next_hint=...)` 派生一条新意图。")


async def kill_self(ctx: Any, reason: str = "") -> str:
    """worker 自己判定意图已死（docs/177 B6）：标 blocked，交出原因与下一步。"""
    why = str(reason or "").strip() or "执行者判定该方向无产出"
    with __import__("contextlib").suppress(Exception):
        await ctx.store.set_intent_state(int(getattr(ctx, "intent_id", 0) or 0), "blocked",
                                         result=why[:400])
    ctx.extra["self_eval"] = {"done": False, "blocked_by": why[:400]}
    return (f"已结束本意图（blocked）：{why[:120]}\n"
            "如果卡的是**环境**（命令不存在/网络不通），先跑 `capability_probe` 再看；"
            "如果是**方向**，用 `finish_intent(next_hint=...)` 给出下一步。")


async def finish_intent(ctx: Any, done: bool = True, evidence: str = "",
                        blocked_by: str = "", next_hint: str = "",
                        confidence: float = 0.5, refuted: str = "",
                        confirmed: str = "", failure_kind: str = "",
                        state_before: str = "", state_after: str = "",
                        oracle: str = "", artifacts: dict | None = None) -> str:
    """结束本意图并交出结构化自评：做完了吗 / 证据是什么 / 卡在哪 / 下一步做什么。

    `done=true` 必须附 `evidence`（这次真的抓到的东西），并且会对照意图的判据
    （planner 写的 done_when）。给不出证据 → 自动降级为未完成并写明原因。

    这条自评会被系统读取：`next_hint` 非空时**自动派生一条子意图**（深度与配额受限），
    所以写清下一步 = 让探索能连续推进；留空 = 这条路到此为止。
    """
    # Release endpoint lock immediately on intent finish (success or not).
    with __import__("contextlib").suppress(Exception):
        from qsight.core import wave_scheduler as _ws_fin
        await _ws_fin.release_all_for_intent(ctx.store, ctx.task_id,
                                             int(getattr(ctx, "intent_id", 0) or 0))
    ok, criterion, why = await _criterion_check(ctx, bool(done), evidence)
    # done=true 与 blocked_by 不能共存。原实现把“还有卡点但仍自评完成”写成
    # done=true，导致 Shiro 的 cookie/deleteMe 后续被当成已完成而丢掉；这里
    # 在入账前强制降级，卡点保留，后续意图会继续（不再进入完成/收口）。
    _blocked_conflict = bool(done and ok and str(blocked_by or "").strip())
    if _blocked_conflict:
        why = ("done=true 但 blocked_by 非空：必须按未完成处理，先解决或保留卡点。"
               f"原卡点：{str(blocked_by)[:160]}")
        done = False
        ok = False
    downgraded = _blocked_conflict or (bool(done) and not ok)
    # 对照矩阵闸（docs/224 P0-2）：带 force_matrix 的意图一次矩阵都没调就想收口 → 先提示一次。
    with __import__("contextlib").suppress(Exception):
        if (getattr(ctx, "extra", None) or {}).get("force_matrix") and not ctx.extra.get(
                "matrix_gate_asked"):
            row = await ctx.store._fetchone(
                "SELECT COUNT(*) c FROM tool_runs WHERE task_id=? AND intent_id=?"
                " AND tool='probe_matrix' AND ok=1",
                (ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0)))
            if int((row or {"c": 0})["c"] or 0) == 0:
                ctx.extra["matrix_gate_asked"] = True
                return ("暂不记为完成：这条意图带的是「对照矩阵」剧本，但本意图**一次 `probe_matrix` "
                        "都没调用**（手打 http_request 只能是单点，做不出差异表）。\n"
                        "先用一次 `probe_matrix(url=..., param=\"id\", values=[\"1\",\"2\",\"0\"], "
                        "identities=[0])`；出现离群行就把最小请求 + 响应写进 `report_finding`，"
                        "再把结论写一条 fact，然后 `finish_intent`。")
    # 利用闭环闸：拿到目标数据却没写发现 → 这次不记完成（每意图只拦一次，不锁死）
    if ok and not ctx.extra.get("finding_gate_asked"):
        gap = await _exploit_gap(ctx)
        if gap:
            ctx.extra["finding_gate_asked"] = True
            with __import__("contextlib").suppress(Exception):
                await ctx.store.add_activity(
                    ctx.task_id, ctx.intent_id, 0, "system", "利用未落成发现",
                    f"{gap}，但本意图没有 report_finding 记录", kind="system")
            await _done(ctx, "finish_intent", ok=False, error="need_finding")
            return (f"暂不记为完成：{gap}，但本意图**没有 report_finding**。\n"
                    "取到目标数据的那条链就是一条漏洞，它不是附赠品——没写成发现，"
                    "报告/复测/经验复用都拿不到任何东西。请二选一：\n"
                    "① 先调 `report_finding`（title + evidence：URL、payload、响应片段），再结束；\n"
                    "② 如果这次其实没成功利用（只是普通页面内容），"
                    "改调 finish_intent(done=false, blocked_by=\"无利用成功\") 说明情况。")
    # 矩阵离群闸（docs/250 P0-5）：probe_matrix 出了离群行但没写 finding → 先拦一次，
    # 要求把最小请求+响应当 finding 落下来（或说明为什么只是正常差异）。
    if ok and not ctx.extra.get("matrix_odd_gate_asked") and ctx.extra.get("matrix_odd"):
        ctx.extra["matrix_odd_gate_asked"] = True
        with __import__("contextlib").suppress(Exception):
            await ctx.store.add_activity(
                ctx.task_id, ctx.intent_id, 0, "system", "矩阵离群未落成发现",
                "probe_matrix 有离群行但没有 report_finding", kind="system")
        await _done(ctx, "finish_intent", ok=False, error="need_finding_diff")
        return ("暂不记为完成：`probe_matrix` 有**离群行**（响应与基线不同），但本意图没有写 "
                "`report_finding`。离群行若出现他人数据/不同身份内容→越权/IDOR，"
                "报错/长度跳变→注入候选。请先把最小请求+响应写进 `report_finding`，"
                "或说明它只是正常差异、写一条 fact，然后再结束。")
    # 增量闸（docs/173 P0-1）：done=true 必须带**客观增量**，否则这次先不收口。
    # 只拦一次（避免锁死）；把"三选一"直接写进返回，别让模型自己猜。
    if ok and not (refuted or confirmed) and not ctx.extra.get("increment_gate_asked"):
        _ex, _fa, _fd, _io = await _intent_increment(ctx)
        if _ex == 0 and _fa == 0 and _fd == 0 and _io == 0:
            ctx.extra["increment_gate_asked"] = True
            with __import__("contextlib").suppress(Exception):
                await ctx.store.add_activity(
                    ctx.task_id, ctx.intent_id, 0, "system", "空手收口（已拦一次）",
                    "本意图没有产生任何请求/事实/发现记录", kind="system")
            await _done(ctx, "finish_intent", ok=False, error="no_increment")
            return ("暂不记为完成：本意图**一个客观产出都没有**（没有请求记录、没有新事实、没有发现）。"
                    "「我确认了它不存在」这类结论不算产出。\n"
                    "三选一（选一条真做，再收口）：\n"
                    "  ① 换维度再来一次：`http_request` 带 `credential_id`、换方法、换参数名；\n"
                    "  ② 换目标：`list_untested_assets` 里挑一个没测过的入口；\n"
                    "  ③ 确实到这里为止 → 用 `finish_intent(done=false, blocked_by=..., "
                    "next_hint=...)` 说明卡点与下一步。")
    se = {"done": bool(done) and ok,
          "evidence": (evidence or "")[:1200],
          "blocked_by": ((blocked_by or "") if ok else (why or blocked_by))[:400],
          "next_hint": (next_hint or "")[:400],
          "confidence": float(confidence or 0.0)}
    # 失败分类（docs/199 P1-2）：**不管有没有链都要分**，模型不填也自动推断。
    # 实测 failure_kind 出现 0 次 —— 只有分类落库，"参数级失败不当方向死"才有据可依。
    _fk = str(failure_kind or "").strip().lower()
    if not _fk and not (bool(done) and ok):
        with __import__("contextlib").suppress(Exception):
            from qsight.core import chains as _chains

            _fk = _chains.classify_failure(f"{blocked_by} {next_hint} {why}")
    if _fk:
        se["failure_kind"] = _fk
    # 链推进（docs/197 P0-1）：参数级失败只加约束，不把链判死。
    _cid = int((getattr(ctx, "extra", {}) or {}).get("chain_id") or 0)
    if _cid:
        with __import__("contextlib").suppress(Exception):
            from qsight.core import chains as _chains

            if bool(done) and ok:
                await _chains.advance(ctx.store, _cid, task_id=ctx.task_id)
            elif _fk == "param":
                await _chains.add_constraint(ctx.store, _cid, on=f"intent#{ctx.intent_id}",
                                             kind="param", text=blocked_by or next_hint,
                                             task_id=ctx.task_id)
            elif _fk:
                await _chains.block(ctx.store, _cid,
                                    f"{_fk}：{(blocked_by or next_hint or why)[:200]}")
    if criterion:
        se["criterion"] = criterion[:300]
    if downgraded:
        se["downgraded"] = True
    if artifacts:
        # 角色产物交接（docs/343 P1-2）：带进 self_eval，由 worker.settle 的
        # role_handoff 门禁校验；普通意图/非门禁角色可留空。
        se["artifacts"] = dict(artifacts)
    if downgraded:
        with __import__("contextlib").suppress(Exception):
            await ctx.store.add_activity(
                ctx.task_id, ctx.intent_id, 0, "system", "判据未达成（自动降级）",
                f"{why}\n判据：{criterion or '（未写判据）'}", kind="system")
    # 假设闭环：模型说"这次否定了什么"时，把对应的开放假设关掉。
    # 没有这一步，假设只进不出（实测三轮只有 4 次 record_hypothesis，且从未被关闭），
    # 作战态势里永远挂着几条早就该作废的赌注，后续意图继续围着它们转。
    _ref = (refuted or "").strip()
    refuted_note = ""
    target = None
    if _ref:
        refuted_note, target = await _settle_hypothesis(ctx, _ref, "refuted")
        with __import__("contextlib").suppress(Exception):
            await ctx.store.add_activity(
                ctx.task_id, ctx.intent_id, 0, "system", "否定了一条方向",
                _ref[:400], kind="system")
        # task-6：把这次反证登记成"已推翻前提"，并立刻撤销仍依赖它的待执行意图。
        # 放在 refutation 结算处（早于后续状态门禁/角色门禁/实验工具门禁的 return）：
        # 即使本次 finish_intent 后续被门禁退回，反证与撤销也已经生效 —— 真实任务
        # #98 在 07:15:47 推翻"admin 密码为明文"，#95/#97 仍在 07:20/07:21 被领走。
        with __import__("contextlib").suppress(Exception):
            from qsight.core import refuted_premise as _rp

            _extra_fin = getattr(ctx, "extra", None) or {}
            _cur_sum = str(_extra_fin.get("intent_summary") or "")
            with __import__("contextlib").suppress(Exception):
                if not _cur_sum and int(getattr(ctx, "intent_id", 0) or 0):
                    _cur_node = await ctx.store.get_node(int(ctx.intent_id)) or {}
                    _cur_sum = str(_cur_node.get("summary") or "")
            _hid_t = 0
            _hyp_t = ""
            if isinstance(target, dict):
                _hid_t = int(target.get("id") or 0)
                _hyp_t = ((f"H#{_hid_t} " if _hid_t else "")
                          + str(target.get("text") or "")[:160])
            with __import__("contextlib").suppress(Exception):
                await _rp.record_refuted_premise(
                    ctx.store, ctx.task_id, _ref,
                    intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                    current_summary=_cur_sum, hypothesis_tag=_hyp_t)
            with __import__("contextlib").suppress(Exception):
                _cancelled = await _rp.cancel_dependent_intents(
                    ctx.store, ctx.task_id, _ref,
                    current_intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                    current_summary=_cur_sum, hypothesis_tag=_hyp_t,
                    hypothesis_id=_hid_t)
                if _cancelled:
                    refuted_note += ("；已撤销 " + "、".join(f"#{_i}" for _i in _cancelled[:8])
                                     + " 等依赖该前提的待执行意图")
        # 注入维度矩阵（docs/201 P1-2）：判"注入方向不行"之前，先看**注入类型**覆盖了没有。
        # 08 号 8 种**编码**都被 WAF 拦就判死 —— 编码是同一维度的变体，注入类型才是换维度。
        with __import__("contextlib").suppress(Exception):
            if __import__("re").search(r"(sql|注入|inject|xss|ssti|nosql|命令执行)", _ref, __import__("re").I):
                _rows = await ctx.store._fetchall(
                    "SELECT summary, COALESCE(detail,'') d FROM exploration_nodes"
                    " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 200", (ctx.task_id,))
                _blob = " ".join(f"{r['summary']} {r['d']}" for r in _rows or []).lower()
                _dims = {
                    "布尔": ("1=1", "and 1=2", "布尔", "boolean"),
                    "时间": ("sleep(", "benchmark(", "pg_sleep", "waitfor delay", "时间盲注"),
                    "联合": ("union select", "union all select"),
                    "堆叠": (";select", "; select", "stacked", "多语句"),
                    "二次": ("二阶", "second-order", "存储型注入"),
                    "参数污染": ("参数污染", "hpp", "重复参数", "同名参数"),
                    "JSON/NoSQL": ("application/json", "$ne", "$where", "nosql"),
                    "模板": ("{{7*7}}", "${7*7}", "ssti", "模板注入"),
                }
                _missing = [k for k, marks in _dims.items() if not any(m in _blob for m in marks)]
                if len(_missing) >= 2:
                    with __import__("contextlib").suppress(Exception):
                        from qsight.core import blackboard as _bb2

                        await _bb2.publish(
                            ctx.store, ctx.task_id,
                            f"换**注入类型**而不是换编码：还没覆盖 {'/'.join(_missing[:4])}",
                            priority=70, detail="injection_dimensions", managed=True)
                    await ctx.store.add_activity(
                        ctx.task_id, ctx.intent_id, 0, "system", "注入维度缺口",
                        f"已否证的方向理由是注入类；未覆盖类型：{'/'.join(_missing[:5])}。"
                        "编码变体不算换维度。", kind="system")
    # 对称路径（docs/119 P0-B）：猜对了也要有落点，否则假设永远只被证伪、从不被证实。
    # 证实**不**退回目标（那是"手段被否 → 目标退回"的反向逻辑）。
    _conf = (confirmed or "").strip()
    if _conf:
        _cn, _ = await _settle_hypothesis(ctx, _conf, "confirmed")
        refuted_note += _cn
        with __import__("contextlib").suppress(Exception):
            await ctx.store.add_activity(
                ctx.task_id, ctx.intent_id, 0, "system", "证实了一条方向",
                _conf[:400], kind="system")
        se["refuted"] = _ref[:400]
    if downgraded:
        # 判据降级/卡点冲突是"已记录的未完成"：仍算一次被接受的 finish_intent
        # （done=False），必须写入 self_eval 才能被 worker 的 settle 使用。
        ctx.extra["self_eval"] = se
        await _done(ctx, "finish_intent", ok=True)
        return (f"已记录为**未完成**：{why}\n"
                "如果确实达成了，请带 evidence 重新调用（例："
                "evidence=\"GET http://h/admin -> 200，页面出现 用户名/退出登录\"）。")
    tail = (f"已登记下一步（系统会派生）：{se['next_hint']}" if se["next_hint"]
            else "未提供下一步：这条路按结束处理")
    crit = f"（判据：{criterion[:80]}）" if criterion else "（本意图无判据）"
    # 方向封闭（docs/164）：模型判定"这条路走死"时，要有一个**正式出口**，
    # 而不是继续换措辞复核。写一条 synthetic 事实 + 记一条活动，规划者据此
    # 把预算转给别的方向；下次再派同骨架意图会被 intent_gate 拦掉。
    _closed = ""
    with __import__("contextlib").suppress(Exception):
        _blob = f"{_ref} {se.get('next_hint') or ''} {evidence or ''}".lower()
        _mark = ("已穷尽", "封闭", "判死", "不可达", "无入口", "走死", "彻底排除",
                 "exhausted", "no entry", "dead end")
        if any(k in _blob for k in _mark):
            _sum = (f"方向已封闭：{(_ref or se.get('next_hint') or evidence or '')[:120]}")
            await ctx.store.record_fact(
                ctx.task_id, ctx.intent_id, _sum,
                "worker 判定这条路走死（后续同骨架意图会被拦，不要再换措辞复核）。",
                synthetic=True)
            await ctx.store.add_activity(
                ctx.task_id, ctx.intent_id, 0, "system", "方向已封闭", _sum[:300],
                kind="system")
            _closed = f"\n已记为「方向封闭」：{_sum[:80]}（规划者会把预算转给别的方向）"
    # docs/272：角色级硬校验（每意图最多拦一次）：verifier/business/source/coverage
    # 结束时至少调用一次本角色的专用工具，避免只靠 http_request 自说自话。
    _role = str((getattr(ctx, "extra", None) or {}).get("role") or "")
    # Campaign preferred-tool gate: e.g. an authz experiment intent must
    # actually call run_authz_experiment before claiming completion.
    _ce0 = getattr(ctx, "extra", None) or {}
    _pref0 = str(_ce0.get("preferred_tool") or "")
    _hard0 = False
    if not _pref0 and ctx.intent_id:
        with __import__("contextlib").suppress(Exception):
            _n0 = await ctx.store.get_node(int(ctx.intent_id))
            _p0 = __import__("json").loads((_n0 or {}).get("payload") or "{}")
            _pref0 = str(_p0.get("preferred_tool") or "")
            _hard0 = bool(_p0.get("campaign_hard_priority"))
    if _pref0 and not _hard0:
        with __import__("contextlib").suppress(Exception):
            _n0 = await ctx.store.get_node(int(ctx.intent_id))
            _p0 = __import__("json").loads((_n0 or {}).get("payload") or "{}")
            _hard0 = bool(_p0.get("campaign_hard_priority"))
    _blocked_exit0 = str(blocked_by or se.get("blocked_by") or "").strip()
    if (_pref0 and not _ce0.get("preferred_tool_gate_asked")
            and (_hard0 or (ok and not _blocked_exit0))):
        with __import__("contextlib").suppress(Exception):
            # campaign_v2_batch 是确定性批量包装器：成功时真正落 tool_runs 的是
            # 它内部的 probe_many / probe_matrix（tools.py 的补录名单暂未含
            # campaign_v2_batch 本身）。仍只认 ok=1，二者任一 ok=1 即视为已成功执行。
            _tr_tools = [_pref0]
            if _pref0 == "campaign_v2_batch":
                _tr_tools += ["probe_many", "probe_matrix"]
            _ph0 = ",".join("?" * len(_tr_tools))
            _tr0 = await ctx.store._fetchone(
                "SELECT COUNT(*) c FROM tool_runs WHERE task_id=? AND intent_id=?"
                f" AND ok=1 AND tool IN ({_ph0})",
                (ctx.task_id, int(ctx.intent_id), *_tr_tools))
            if int((_tr0 or {"c": 0})["c"] or 0) == 0:
                _ce0["preferred_tool_gate_asked"] = True
                # 关键：这里必须早于 self_eval 落库与 finish_intent ok=1 记账，
                # 否则 worker 的 terminal_tool_accepted 会把它当成已接受并同秒
                # 写 completed/done（运行遥测里 20 次"必须调用"却 completed）。
                await _done(ctx, "finish_intent", ok=False, error="preferred_tool_required")
                return (f"[实验工具门禁] 本意图指定 preferred_tool={_pref0}，但还没有**成功**调用过它"
                        f"（只认 ok=1 的工具运行记录）。**本次不计为完成**（finish_intent 记 ok=0，"
                        f"不写 completed/done）；请先调用 `{_pref0}` 写入 verdict/证据，再 finish_intent。"
                        "若确实做不了，改走阻塞出口 `finish_intent(done=false, blocked_by=\"...\", "
                        "next_hint=\"...\")`。说明：本门禁每个意图只提醒一次，重试时不再重复拦截。")
    # task-40 / task-51：只有**推断出来**的角色（意图 payload 未显式指定
    # role/specialist/role_specialist）跳过专用工具门禁。显式角色（verifier/
    # coverage/business/source/campaign 等）与旧测试/fixture 缺省 role_explicit
    # 的路径按「非推断」处理，门禁照常生效。推断出的 coverage_manager/
    # browser_client/oracle_engineer/source_auditor 等若被 required-tools 硬拦，
    # 会把普通探索意图整轮退回；preferred_tool 门禁不受此跳过影响。
    _role_explicit = (getattr(ctx, "extra", None) or {}).get("role_explicit", True)
    _skip_inferred_role_gate = bool(_role_explicit is False)
    if (ok and _role and not _skip_inferred_role_gate
            and not (getattr(ctx, "extra", None) or {}).get("role_gate_asked")
            and not str(blocked_by or se.get("blocked_by") or "").strip()):
        with __import__("contextlib").suppress(Exception):
            from qsight.core import roles as _roles_gate

            _need = _roles_gate.required_tools(_role)
            if _need:
                _ph = ",".join("?" * len(_need))
                _row = await ctx.store._fetchone(
                    "SELECT COUNT(*) c FROM tool_runs WHERE task_id=? AND intent_id=?"
                    f" AND tool IN ({_ph}) AND ok=1",
                    (ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), *_need))
                if int((_row or {"c": 0})["c"] or 0) == 0:
                    ctx.extra["role_gate_asked"] = True
                    await _done(ctx, "finish_intent", ok=False, error="role_tool_required")
                    return ("暂不记为完成：当前角色 **" + _role + "** 还没有**成功**调用过本角色专用工具"
                            "（只认 ok=1 的工具运行记录）。**本次不计为完成**（finish_intent 记 ok=0，"
                            "不写 completed/done）。请先在本意图工具面调用一次 " + " / ".join(_need[:6]) +
                            "，再把本轮实际观察写进 evidence 后 `finish_intent`。\n"
                            "如果本角色工具确实不在当前 worker 工具面、目标不可达或没有可执行"
                            "方向：直接走阻塞出口 `finish_intent(done=false, blocked_by=\"具体原因\", "
                            "next_hint=\"下一步地址+动作\")` —— 带 blocked_by 不会触发本角色门禁，"
                            "也不会记成完成。说明：本门禁每意图最多提醒一次，重试时不再重复拦截。")
    # docs/257 P1-1：利用意图的 finish 必须带状态转移 + oracle（最多拦 2 次，避免无限循环）
    _ce = getattr(ctx, "extra", None) or {}
    # 只在“声称完成”(ok=True) 时强制状态转移三件套；done=false + blocked_by
    # 是卡点的正式出口，不能被它再次拦回（否则 worker 想说“卡住了”也出不去）。
    if (ok and _ce.get("exploit_mode") and not (str(state_before or "").strip()
                                               and str(state_after or "").strip()
                                               and str(oracle or "").strip())):
        _asked = int(_ce.get("state_gate_asked") or 0)
        if _asked < 2:
            _ce["state_gate_asked"] = _asked + 1
            await _done(ctx, "finish_intent", ok=False, error="need_state_fields")
            return ("暂不记为完成：这是**利用意图**，`finish_intent` 必须填写 "
                    "`state_before`（当前身份/会话/数据/权限）、`state_after`（动作后的新状态）、"
                    "`oracle`（客观判据：时延/状态/长度/回连/数据变化/flag）。"
                    "写不出状态变化就说明这条链还没形成，把卡点写进 blocked_by 后重试。")
    # 所有 finish_intent 门禁都通过之后，才写入 self_eval 与 ok=1 台账。
    # 这样被门禁退回的调用不会留下 self_eval，worker 的 terminal_tool_accepted
    # 不会提前 settle，意图保持 open 继续补证；tool_runs 也只会看到 ok=0。
    ctx.extra["self_eval"] = se
    await _done(ctx, "finish_intent", ok=True)
    # docs/253 C1：利用模式意图结束 → 把这次做了/卡点/下一步写进跨意图账本
    if (getattr(ctx, "extra", None) or {}).get("exploit_mode"):
        with __import__("contextlib").suppress(Exception):
            from qsight.core import exploit_ledger as _el

            await _el.append(ctx.store, ctx.task_id, {
                "intent_id": int(getattr(ctx, "intent_id", 0) or 0),
                "summary": str((getattr(ctx, "extra", None) or {}).get("intent_summary") or "")[:160],
                "done": bool(se.get("done")),
                "blocked_by": str(blocked_by or se.get("blocked_by") or "")[:240],
                "next_hint": str(se.get("next_hint") or "")[:240],
                "failure_kind": str(se.get("failure_kind") or "")[:30],
                "refuted": str(refuted or "")[:240],
                # docs/257 P1-1/P1-4：状态转移与 oracle（跨意图续跑时不再丢）
                "state_before": str(state_before or "")[:200],
                "state_after": str(state_after or "")[:200],
                "oracle": str(oracle or "")[:200],
            })
    with __import__("contextlib").suppress(Exception):
        from qsight.core import event_log as _elog

        await _elog.append(
            ctx.store, ctx.task_id, "action.finished",
            {"intent_id": int(getattr(ctx, "intent_id", 0) or 0),
             "summary": str((getattr(ctx, "extra", None) or {}).get("intent_summary") or "")[:200],
             "role": str((getattr(ctx, "extra", None) or {}).get("role") or "worker"),
             "goal_id": str((getattr(ctx, "extra", None) or {}).get("goal_id") or ""),
             "p_goal_id": str((getattr(ctx, "extra", None) or {}).get("p_goal_id") or ""),
             "done": bool(se.get("done")),
             "blocked_by": str(blocked_by or se.get("blocked_by") or "")[:300],
             "next_hint": str(se.get("next_hint") or "")[:300],
             "failure_kind": str(se.get("failure_kind") or "")[:40],
             "state_before": str(state_before or "")[:200],
             "state_after": str(state_after or "")[:200],
             "oracle": str(oracle or "")[:200]},
            actor=str((getattr(ctx, "extra", None) or {}).get("role") or "worker"),
            ref=f"intent:{getattr(ctx, 'intent_id', 0)}")
        _gid = str((getattr(ctx, "extra", None) or {}).get("p_goal_id") or "")
        if not _gid:
            _legacy_g = str((getattr(ctx, "extra", None) or {}).get("goal_id") or "")
            _gid = _legacy_g if _legacy_g.startswith("g_") else ""
        if _gid:
            from qsight.core import goal_engine as _ge

            await _ge.advance_after_action(
                ctx.store, ctx.task_id, _gid,
                intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                done=bool(se.get("done")), evidence=str(evidence or ""),
                blocked_by=str(blocked_by or se.get("blocked_by") or ""),
                next_hint=str(se.get("next_hint") or ""),
                failure_kind=str(se.get("failure_kind") or ""),
                state_after=str(state_after or ""), oracle=str(oracle or ""))
    return (f"自评已记录：done={se['done']}{crit} confidence={se['confidence']}\n"
            f"{tail}{refuted_note}{_closed}")




# --------------------------------------------------------------------- #
# 16) telnet / 裸终端交互（协议层能力，非某题专用）
# --------------------------------------------------------------------- #
class TelnetArgs(BaseModel):
    host: str = Field(description="主机（可带 :port）")
    port: int = Field(default=23, ge=1, le=65535)
    script: list[str] = Field(
        default_factory=list,
        description="按顺序发送的行；空字符串表示只读不回。例：['', 'admin', 'admin123', 'help']")
    expect: str = Field(default="", description="可选：等到匹配这个正则再返回（默认等提示符）")
    timeout_s: int = Field(default=6, ge=1, le=60)
    total_timeout_s: int = Field(default=25, ge=5, le=180)


async def telnet_probe(ctx: Any, host: str = "", port: int = 23,
                       script: list[str] | None = None, expect: str = "",
                       timeout_s: int = 6, total_timeout_s: int = 25) -> str:
    """telnet/裸终端：自动处理 IAC 协商，按脚本发送并返回每一步的可读往返。

    为什么需要：这类服务的 banner 往往是一串 `\\xff\\xfd` 协商字节，一个可读字符都没有。
    裸 TCP 工具把 hex 原样给模型，模型看不出"要先应答协商才会出现 login:"。
    """
    from qsight.core.telnet import telnet_session

    target = (host or "").strip()
    if not target:
        return "ERROR: 需要 host（可带 :port）"
    if ":" in target and target.rsplit(":", 1)[-1].isdigit():
        target, _, po = target.rpartition(":")
        port = int(po)
    try:
        ctx.policy.check_url(f"tcp://{target}:{port}")
    except Exception as exc:                      # noqa: BLE001
        return f"ERROR: 目标越界（{exc}）"
    res = await telnet_session(target, int(port), script=script or [],
                               expect=expect, timeout_s=float(timeout_s),
                               total_timeout_s=float(total_timeout_s))
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "telnet_probe",
                                    not res.get("error"), 0, "allow",
                                    str(res.get("error") or "")[:200],
                                    target=f"{target}:{port}")
    if res.get("error"):
        return f"连接失败：{res['error']}"
    lines = [f"telnet {target}:{port}"]
    banner = (res.get("banner") or "").strip()
    lines.append("首段输出：" + (banner.replace("\r", "").strip()[:400] if banner else "（无）"))
    for i, st in enumerate(res.get("steps") or [], 1):
        sent = st.get("sent") or ""
        recv = (st.get("recv") or "").replace("\r", "").strip()
        lines.append(f"  [{i}] 发 {sent!r} → 收 {recv[:300]!r}" if sent
                     else f"  [{i}] 只读 → 收 {recv[:300]!r}")
    if not (res.get("steps") or []):
        lines.append("（没有交互输出：可能服务已关闭或需要不同的协议）")
    lines.append("\n下一步：从首段/返回里读出提示符（login: / Password: / 菜单编号），"
                 "按它的顺序把下一行放进 script 再跑一次；拿到 shell/菜单后再找凭据或文件。")
    return "\n".join(lines)


# --------------------------------------------------------------------- #
# 15) 通用能力原语：声明式变体探测 + 跨证据检索
# --------------------------------------------------------------------- #
class ProbeVariantsArgs(BaseModel):
    url: str = Field(description="基线 URL（含查询串或表单参数）")
    method: str = Field(default="GET")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", description="基线请求体（a=1&b=2 或 JSON）")
    payloads: list[str] = Field(default_factory=list,
                                description="要替换进去的值（必填，工具不预置字典）")
    locations: list[str] = Field(default_factory=lambda: ["query"],
                                 description="替换位置：query / body / header / path")
    param: str = Field(default="", description="只替换这个参数/字段名；空=各自第一个")
    encodings: list[str] = Field(default_factory=lambda: ["raw"],
                                 description="raw / url / hex / unicode")
    timeout_s: int = Field(default=15, ge=1, le=60)
    max_variants: int = Field(default=40, ge=2, le=120)


class EvidenceSearchArgs(BaseModel):
    pattern: str = Field(description="正则或关键字（关键字按字面匹配）")
    scope: str = Field(default="all", description="responses / activity / findings / all")
    limit: int = Field(default=20, ge=1, le=100)
    context: int = Field(default=100, ge=20, le=400, description="命中片段前后保留字符数")


_CRED_PATTERNS: tuple[tuple[str, str], ...] = (
    ("cookie", r"(?i)(set-cookie|sessionid|phpsessid|jsessionid)[:\s]+([^\s;]{8,120})"),
    ("token", r"(?i)(bearer\s+[A-Za-z0-9._\-]{12,})|((?:access|refresh|api)[_-]?token['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{12,})"),
    ("api_key", r"(?i)((?:api[_-]?key|secret[_-]?key|appkey|access[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{8,})"),
    ("basic_auth", r"(?i)(basic\s+[A-Za-z0-9+/=]{12,})"),
    ("user_pass", r"(?i)\b([a-z0-9_.\-]{2,32})[:/]([^\s:@]{6,40})@([a-z0-9.\-]{4,60})"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("aws", r"AKIA[0-9A-Z]{16}"),
    ("conn", r"(?i)((?:mysql|postgres|postgresql|redis|mongodb|amqp)://[^\s'\"]{6,120})"),
)


def _enc(value: str, mode: str) -> str:
    from urllib.parse import quote
    if mode == "url":
        return quote(value, safe="")
    if mode == "hex":
        return "".join(f"%{ord(c):02x}" for c in value)
    if mode == "unicode":
        return "".join(f"%u{ord(c):04x}" for c in value)
    return value


def _swap_query(url: str, name: str, value: str) -> tuple[str, str]:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
    sp = urlsplit(url)
    pairs = parse_qsl(sp.query, keep_blank_values=True)
    if not pairs:
        return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode({name: value}), sp.fragment)), name
    key = name or pairs[0][0]
    out = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(out, doseq=True), sp.fragment)), key


def _swap_body(body: str, name: str, value: str) -> tuple[str, str]:
    import json as _json
    from urllib.parse import parse_qsl, urlencode
    blob = (body or "").strip()
    if blob[:1] in "{[":
        try:
            obj = _json.loads(blob)
        except Exception:
            return body, name or ""
        if not isinstance(obj, dict) or not obj:
            return body, name or ""
        key = name or next(iter(obj))
        obj[key] = value
        return _json.dumps(obj, ensure_ascii=False), key
    if not blob:
        key = name or "q"
        return urlencode({key: value}), key
    pairs = parse_qsl(blob, keep_blank_values=True)
    key = name or (pairs[0][0] if pairs else "q")
    out = [(k, value if k == key else v) for k, v in pairs] or [(key, value)]
    return urlencode(out, doseq=True), key


async def probe_variants(ctx: Any, url: str = "", method: str = "GET",
                         headers: dict[str, str] | None = None, body: str = "",
                         payloads: list[str] | None = None,
                         locations: list[str] | None = None, param: str = "",
                         encodings: list[str] | None = None, timeout_s: int = 15,
                         max_variants: int = 40) -> str:
    """把一个请求按「载荷 × 位置 × 编码」展开执行，只报**离群**的变体。

    工具本身不含任何漏洞字典或判定逻辑：载荷由你给，什么算"差异"由比对维度决定。
    """
    import asyncio
    import re as _re
    import time as _time

    if not url:
        return "ERROR: 需要 url"
    from qsight.core import safety as _safety
    if (await _safety.is_read_only(getattr(ctx, "store", None), getattr(ctx, "task_id", ""))
            and _safety.mutating_http_method(method)):
        return "[只读安全模式] 禁止批量修改目标状态"
    payloads = [str(x) for x in (payloads or []) if str(x)][:12]
    if not payloads:
        return ("ERROR: 需要 payloads（要替换进去的值）。本工具不预置字典 —— "
                "把你根据上下文想到的值列出来，它负责展开与比对。")
    locations = [str(x).lower() for x in (locations or ["query"])][:4]
    encodings = [str(x).lower() for x in (encodings or ["raw"])][:3]
    ctx.policy.check_url(url)
    base_headers = dict(headers or {})
    async def _send(m: str, u: str, h: dict[str, str], b: str | None) -> dict:
        t0 = _time.monotonic()
        try:
            r, _ = await _tls_native.request_with_fallback(
                ctx, m, u, headers=h,
                content=b.encode() if b else None,
                timeout=float(timeout_s or 20))
            text = r.text if r.content else ""
            return {"status": int(r.status_code), "len": len(text), "ms":
                    int((_time.monotonic() - t0) * 1000), "text": text}
        except Exception as exc:                     # noqa: BLE001
            return {"status": 0, "len": 0, "ms": int((_time.monotonic() - t0) * 1000),
                    "text": "", "err": f"{type(exc).__name__}: {exc}"}

    baseline = await _send(method.upper(), url, base_headers, body or None)
    if baseline["status"] == 0:
        return f"ERROR: 基线请求失败：{baseline.get('err', '')[:160]}"

    variants: list[tuple[str, str, dict[str, str], str | None]] = []
    for payload in payloads:
        for loc in locations:
            for enc in encodings:
                val = _enc(payload, enc)
                h = dict(base_headers)
                u, b = url, body or None
                if loc == "query":
                    u, key = _swap_query(url, param, val)
                elif loc == "body":
                    nb, key = _swap_body(body, param, val)
                    b = nb
                elif loc == "header":
                    key = param or "X-Forwarded-For"
                    h[key] = val
                elif loc == "path":
                    key = "path"
                    u = url.rstrip("/") + "/" + val
                else:
                    continue
                variants.append((f"{payload[:24]}|{loc}|{enc}", u, h, b))
                if len(variants) >= max_variants:
                    break
            if len(variants) >= max_variants:
                break

    sem = asyncio.Semaphore(8)

    async def _one(item: tuple) -> dict:
        tag, u, h, b = item
        async with sem:
            r = await _send(method.upper(), u, h, b)
        return {"tag": tag, "url": u, "status": r["status"], "len": r["len"],
                "ms": r["ms"], "err": r.get("err", ""),
                "dl": r["len"] - baseline["len"],
                "dms": r["ms"] - baseline["ms"]}

    rows = await asyncio.gather(*[_one(v) for v in variants])
    # 离群排序：状态变了 > 长度差大 > 耗时明显变长
    def _score(r: dict) -> tuple:
        return (r["status"] != baseline["status"], abs(r["dl"]) > 200,
                abs(r["dl"]), r["dms"])

    rows.sort(key=_score, reverse=True)
    outliers = [r for r in rows if r["status"] != baseline["status"] or abs(r["dl"]) > 200
                or r["dms"] > 800][:12]
    lines = [f"基线：{method.upper()} {url} → {baseline['status']} "
             f"({baseline['len']}B, {baseline['ms']}ms)；变体 {len(rows)} 个"]
    if not outliers:
        lines.append("没有离群变体：状态/长度/耗时都跟基线一致 → 这组载荷在该位置没有效果。"
                     "换位置（query→body→header）、换编码，或换一组载荷。")
    else:
        lines.append("离群变体（按差异强度排序）：")
        for r in outliers:
            lines.append("  [%s] %s %s %+dB %+dms%s" % (
                r["tag"], r["status"], f"{r['len']}B", r["dl"], r["dms"],
                f"  ERR={r['err'][:40]}" if r["err"] else ""))
        lines.append("\n下一步：挑状态/长度变化最大的 1~2 个，用 http_request 复现并留证据；"
                     "确认后可 report_finding。")
    groups: dict[tuple[int, int], int] = {}
    for r in rows:
        groups[(r["status"], r["len"] // 128)] = groups.get((r["status"], r["len"] // 128), 0) + 1
    lines.append("分布（状态·长度量级 → 个数）：" + "；".join(
        f"{s}·~{k * 128}B×{v}" for (s, k), v in list(groups.items())[:6]))
    return "\n".join(lines)


async def evidence_search(ctx: Any, pattern: str = "", scope: str = "all",
                          limit: int = 20, context: int = 100) -> str:
    """在已抓到的响应/活动/发现里检索，并自动提取凭据。不产生任何新请求。"""
    import re as _re

    from qsight.core import trace_handles as _th

    pat = (pattern or "").strip()
    if not pat:
        return ("ERROR: 需要 pattern。常用：token|api[_-]?key|password|secret|"
                "10\\.\\d+\\.\\d+\\.\\d+|flag\\{|admin|internal")
    try:
        rx = _re.compile(pat, _re.I)
    except _re.error:
        rx = None
    scopes = {"responses", "activity", "findings"} if scope == "all" else {scope}
    hits: list[dict] = []
    creds: dict[str, set[str]] = {}

    def _scan(text: str, source: str, ref: str, handle: str = "") -> None:
        if not text:
            return
        for m in (rx.finditer(text) if rx else _re.finditer(_re.escape(pat), text, _re.I)):
            s = max(0, m.start() - context // 2)
            e = min(len(text), m.end() + context // 2)
            hits.append({"source": source, "ref": ref, "at": m.start(), "handle": handle,
                         "snip": text[s:e].replace("\n", " ")[:context * 2]})
            if len(hits) >= limit * 4:
                return
        for kind, cre in _CRED_PATTERNS:
            for cm in _re.finditer(cre, text):
                val = cm.group(0)[:160]
                if len(val) >= 8:
                    creds.setdefault(kind, set()).add(val)

    if "responses" in scopes:
        rows = await ctx.store._fetchall(
            "SELECT id, url, resp_body FROM exchanges WHERE task_id=?"
            " ORDER BY id DESC LIMIT 400", (ctx.task_id,))
        for r in rows:
            _scan(str(r["resp_body"] or ""), "response", f"#{r['id']} {str(r['url'])[:80]}",
                  _th.make_trace_handle("x", int(r["id"])))
    if "activity" in scopes:
        rows = await ctx.store._fetchall(
            "SELECT id, title, body FROM activity WHERE task_id=?"
            " ORDER BY id DESC LIMIT 400", (ctx.task_id,))
        for r in rows:
            _scan(str(r["body"] or ""), "activity", f"act#{r['id']} {str(r['title'])[:60]}",
                  _th.make_trace_handle("a", int(r["id"])))
    if "findings" in scopes:
        rows = await ctx.store._fetchall(
            "SELECT id, title, evidence FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged'"
            " ORDER BY id DESC LIMIT 200", (ctx.task_id,))
        for r in rows:
            _scan(str(r["evidence"] or ""), "finding", f"#{r['id']} {str(r['title'])[:60]}",
                  _th.make_trace_handle("f", int(r["id"])))

    lines = [f"检索「{pat}」：命中 {len(hits)} 处（scope={scope}）"]
    for h in hits[:limit]:
        lines.append("  [%s] %s %s | %s" % (h["source"], h["handle"], h["ref"][:70],
                                             h["snip"][:160]))
    if hits:
        lines.append("（命中行首的 @trace 句柄可用 get_trace_handle(handle) 看有界摘要；"
                     "大正文用 offset/limit 分段读，单次最多 4000 字符）")
    if not hits:
        lines.append("  没找到。换更短的 pattern，或先抓更多页面（本工具只查已抓到的数据，"
                     "不会自己发请求）。")
    # 数据直通：抽到的凭据直接登记成可引用对象，模型不必手抄进 header。
    # 搬运成本在步数预算里很贵，这是"批量/复用类能力打不过单发工具"的结构性原因之一。
    _FIELD = {"cookie": "cookie", "token": "token", "basic_auth": "token",
              "api_key": "token", "aws": "token", "conn": "endpoint", "user_pass": "endpoint"}

    def _looks_like_cred(kind: str, v: str) -> bool:
        """自动提取的"像凭据"校验（docs/218 P1-1）。

        实测把 CSS 片段 `transform:rotate(405deg)}}@keyframes` 当成 user_pass 登进凭据表，
        之后 auto_headers / 提示词都拿着这条假凭据打转。规则按形态，不按题型。
        """
        s = str(v or "").strip()
        if not s or len(s) < 6:
            return False
        if kind == "cookie":
            return "=" in s and not any(c in s for c in "{<>;")
        if kind in ("token", "api_key", "basic_auth", "aws"):
            return len(s) >= 16 and re.fullmatch(r"[A-Za-z0-9._\-+/=:%]+", s) is not None
        if kind == "conn":
            return "://" in s or ("@" in s and " " not in s)
        # user_pass / 其它：不自动登记（噪声太大，要登记就由模型显式 record_credential）
        return False

    saved: list[tuple[str, int]] = []
    if creds:
        for kind, vals in creds.items():
            field = _FIELD.get(kind)
            if not field:
                continue
            for v in list(vals)[:3]:
                if not _looks_like_cred(kind, v):
                    continue
                with __import__("contextlib").suppress(Exception):
                    # `source=v` 看着像绕过 `add_credential` 的"值必须出现在原文"校验，
                    # 其实不违背：v 本身就是从原文里 match 出来的切片，它必然在原文中。
                    # （`add_credential` 的校验防的是模型编造，而这里没有模型参与。）
                    cid = await ctx.store.add_credential(
                        ctx.task_id, label=f"证据检索自动发现：{kind}",
                        source=v[:3000], **{field: v[:2000]})
                    if cid:
                        saved.append((kind, int(cid)))
    if creds:
        lines.append("\n自动提取到的凭据形态：")
        for kind, vals in creds.items():
            for v in list(vals)[:4]:
                lines.append("  [%s] %s" % (kind, v[:120]))
        if saved:
            ids = "、".join(f"#{i}（{k}）" for k, i in saved[:6])
            lines.append(f"\n已自动登记为凭据：{ids}\n"
                         "可直接 `http_request(credential_id=#id)` / "
                         "`probe_many(credential_id=#id)` 使用，不必手抄 header。"
                         "这些是机器抽出来的，用之前用一条便宜请求确认它真的有效。")
        else:
            lines.append("\n（没有可自动登记的类型；需要复用时用 record_credential 登记）")
    else:
        lines.append("\n未发现凭据形态（cookie/token/key/user:pass/连接串/私钥）。")
    return "\n".join(lines)


# --------------------------------------------------------------------- #
# 14) 会话对象：http / tcp / shell（docs/83 P1-2）
# --------------------------------------------------------------------- #
class SessionOpenArgs(BaseModel):
    kind: str = Field(default="http", description="http / tcp / shell")
    target: str = Field(default="", description="http: 基址 URL；tcp: host:port；shell: 要跑的命令")
    label: str = Field(default="", description="给人看的名字（例如 'admin 会话'）")
    credential_id: int = Field(default=0, description="http 会话可从已登记凭据载入 Cookie/Token")
    timeout_s: float = Field(default=10.0, ge=1, le=60)


async def _egress_gate_error(ctx: Any, target: str, *, port: int | None = None) -> str:
    """Task-scoped egress gate for session traffic. Returns an error text or ''."""
    from qsight.core.egress_policy import denial_text, task_egress_decision

    decision = await task_egress_decision(
        getattr(ctx, "store", None), getattr(ctx, "task_id", ""), target,
        settings=getattr(ctx, "settings", None), port=port,
    )
    if decision.allowed:
        return ""
    return f"出网策略拒绝（egress:{denial_text(decision)}）"


async def session_open(ctx: Any, kind: str = "http", target: str = "", label: str = "",
                       credential_id: int = 0, timeout_s: float = 10.0) -> str:
    """开一个可跨意图复用的会话（登录态 / 长连接 / 交互 shell）。"""
    from qsight.core import sessions as S

    k = (kind or "http").lower()
    if k == "http":
        if not target:
            return "ERROR: http 会话需要 target（基址 URL）"
        try:
            ctx.policy.check_url(target)
        except ScopeViolation as exc:
            return f"ERROR: {exc}"
        deny = await _egress_gate_error(ctx, target)
        if deny:
            return f"ERROR: {deny}"
        sid, msg = await S.open_http(ctx, target=target, label=label,
                                     credential_id=credential_id)
        return f"ERROR: {msg}" if not sid else f"{msg}\n用法：http_request(..., session_id={sid})"
    if k == "tcp":
        host, _, port = (target or "").rpartition(":")
        if not host or not port.isdigit():
            return "ERROR: tcp 会话 target 要写成 host:port"
        deny = await _egress_gate_error(ctx, host, port=int(port))
        if deny:
            return f"ERROR: {deny}"
        sid, msg = await S.open_tcp(ctx, host=host, port=int(port), label=label,
                                    timeout_s=timeout_s)
        return f"ERROR: {msg}" if not sid else f"{msg}\n用法：session_send(session_id={sid}, data='...')"
    if k == "shell":
        if not target:
            return "ERROR: shell 会话需要 target（要启动的命令）"
        sid, msg = await S.open_shell(ctx, command=target, label=label)
        return f"ERROR: {msg}" if not sid else f"{msg}\n用法：session_send(session_id={sid}, data='ls')"
    return f"ERROR: 未知会话类型 {kind}"


class SessionSendArgs(BaseModel):
    session_id: int = Field(description="session_open 返回的 id")
    data: str = Field(default="", description="要发送的内容（tcp/shell 会自动补换行）")
    expect: str = Field(default="", description="可选正则；命中则说明返回里出现了预期内容")
    timeout_s: float = Field(default=5.0, ge=0.2, le=60)


async def session_send(ctx: Any, session_id: int = 0, data: str = "", expect: str = "",
                       timeout_s: float = 5.0) -> str:
    """在会话里发一轮数据并读回输出（tcp/shell）。http 会话请直接用 http_request(session_id=...)。"""
    from qsight.core import sessions as S

    live = S.get(session_id)
    if live is None:
        sess = await ctx.store.get_session(int(session_id))
        if not sess:
            return f"ERROR: 会话 #{session_id} 不存在"
        return (f"ERROR: 会话 #{session_id}（{sess['kind']}）在进程内已失效——"
                "服务重启会断开活连接，请用 session_open 重开")
    if live.kind == "http":
        return (f"这是 http 会话；请用 http_request(..., session_id={session_id})，"
                "它会自动带上会话里的 Cookie/Header")
    if live.kind == "tcp":
        _data = live.data or {}
        _host = str(_data.get("host") or "")
        _port = _data.get("port")
        if not _host or _port is None:
            _host, _, _ps = str(live.target or "").rpartition(":")
            _port = int(_ps) if _ps.isdigit() else None
        deny = await _egress_gate_error(ctx, _host, port=_port)
        if deny:
            return f"ERROR: {deny}；未发送数据"
        out = await S.tcp_send(live, (data or "").encode(), timeout_s=timeout_s)
    else:
        out = await asyncio.to_thread(S.shell_send, live, data or "")
    await ctx.store.update_session(int(session_id), data=live.data)
    await _done(ctx, "session_send", ok=not out.startswith("ERROR"), target=live.target[:100])
    hit = ""
    if expect:
        import re as _re
        hit = ("\n[预期命中] 返回里出现了 " + expect) if _re.search(expect, out or "") \
            else ("\n[预期未命中] 没有匹配 " + expect)
    return f"会话 #{session_id}（{live.kind}）回包（{len(out)} 字符）：\n{out[:3000]}{hit}"


class SessionListArgs(BaseModel):
    state: str = Field(default="", description="open / closed；空=全部")


async def session_list(ctx: Any, state: str = "") -> str:
    """列出本任务的会话：类型、目标、状态、是否还活着。"""
    rows = await ctx.store.list_sessions(ctx.task_id, state=state)
    if not rows:
        return "（本任务还没有会话；用 session_open 建一个）"
    from qsight.core import sessions as S

    lines = ["会话列表（★ = 进程内仍存活）："]
    for r in rows:
        alive = "★" if S.get(int(r["id"])) else " "
        lines.append(f"{alive} #{r['id']} [{r['kind']}] {r['label'][:40]} "
                     f"→ {r['target'][:60]} · {r['state']} · 最近使用 {r['last_used_at'] or '-'}")
    return "\n".join(lines)


class SessionCloseArgs(BaseModel):
    session_id: int


async def session_close(ctx: Any, session_id: int = 0) -> str:
    """关闭会话（同时断开连接 / 结束进程）。"""
    from qsight.core import sessions as S

    return await S.close(ctx, int(session_id))


# --------------------------------------------------------------------- #
# 15) diff_responses —— 字段级响应差异（docs/83 P2）
# --------------------------------------------------------------------- #
class DiffArgs(BaseModel):
    url_a: str = Field(default="", description="基准 URL")
    url_b: str = Field(default="", description="对比 URL（payload 变体 / 另一身份 / 另一个路径）")
    method: str = Field(default="GET")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="")
    session_id: int = Field(default=0, description="可选：用某个 http 会话的 Cookie/Header")
    max_keys: int = Field(default=20, ge=1, le=60)


def _json_diff(a: Any, b: Any, *, prefix: str = "", out: list, limit: int) -> None:
    if len(out) >= limit:
        return
    if isinstance(a, dict) and isinstance(b, dict):
        only_a = [k for k in a if k not in b]
        only_b = [k for k in b if k not in a]
        if only_a:
            out.append(f"{prefix}只在 A: {only_a[:8]}")
        if only_b:
            out.append(f"{prefix}只在 B: {only_b[:8]}")
        for k in list(a.keys())[:limit]:
            if k in b:
                _json_diff(a[k], b[k], prefix=f"{prefix}{k}.", out=out, limit=limit)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{prefix}长度 {len(a)} vs {len(b)}")
        for i, (x, y) in enumerate(zip(a[:limit], b[:limit])):
            _json_diff(x, y, prefix=f"{prefix}[{i}].", out=out, limit=limit)
    elif a != b:
        sa, sb = str(a)[:60], str(b)[:60]
        out.append(f"{prefix}{sa!r} → {sb!r}")


async def diff_responses(ctx: Any, url_a: str = "", url_b: str = "", method: str = "GET",
                         headers: dict[str, str] | None = None, body: str = "",
                         session_id: int = 0, max_keys: int = 20) -> str:
    """把两个响应做**字段级**差异：状态/长度、JSON 键与取值、HTML 文本相似度。

    `compare_with` 只比状态码和长度，判布尔盲注/越权时信息不够；这个工具给出"差在哪"。
    """
    import difflib

    from qsight.core import sessions as S

    if not url_a or not url_b:
        return "ERROR: 需要 url_a 与 url_b"
    from qsight.core import safety as _safety
    if (await _safety.is_read_only(getattr(ctx, "store", None), getattr(ctx, "task_id", ""))
            and _safety.mutating_http_method(method)):
        return "[只读安全模式] 禁止批量修改目标状态"
    for u in (url_a, url_b):
        try:
            ctx.policy.check_url(u)
        except ScopeViolation as exc:
            return f"ERROR: {exc}"
    send: dict[str, str] = dict(headers or {})
    live = S.get(int(session_id)) if session_id else None
    if live is not None and live.kind == "http":
        send = {**S.http_headers(live), **send}
    m = (method or "GET").upper()
    bodies: dict[str, str] = {}
    meta: dict[str, tuple[int, str]] = {}
    for tag, u in (("A", url_a), ("B", url_b)):
        try:
            r, _ = await _tls_native.request_with_fallback(
                ctx, m, u, headers=send,
                content=body.encode() if body else None,
                follow_redirects=True, timeout=20.0)
            bodies[tag] = r.text or ""
            meta[tag] = (int(r.status_code), (r.headers.get("content-type") or "").split(";")[0])
        except Exception as exc:
            return f"ERROR: 请求 {u} 失败：{type(exc).__name__}: {exc}"
    a, b = bodies["A"], bodies["B"]
    out = [f"A {meta['A'][0]} {len(a)}B {meta['A'][1]}  ← {url_a}",
           f"B {meta['B'][0]} {len(b)}B {meta['B'][1]}  ← {url_b}"]
    if meta["A"][0] != meta["B"][0]:
        out.append(f"状态不同：{meta['A'][0]} → {meta['B'][0]}")
    # JSON 逐字段
    import json as _json

    ja = jb = None
    with contextlib.suppress(Exception):
        ja = _json.loads(a)
    with contextlib.suppress(Exception):
        jb = _json.loads(b)
    if ja is not None and jb is not None:
        diffs: list[str] = []
        _json_diff(ja, jb, out=diffs, limit=int(max_keys))
        out.append("JSON 字段差异：" + ("\n  " + "\n  ".join(diffs[: int(max_keys)]) if diffs
                                       else "（结构与取值一致）"))
    else:
        # 文本相似度 + 首个差异行
        ratio = difflib.SequenceMatcher(None, a[:20000], b[:20000]).ratio()
        out.append(f"文本相似度：{ratio:.3f}（1.0=完全一致）")
        la, lb = a.splitlines(), b.splitlines()
        for i, (x, y) in enumerate(zip(la, lb)):
            if x.strip() != y.strip():
                out.append(f"首个差异行 #{i + 1}：\n  A: {x.strip()[:160]}\n  B: {y.strip()[:160]}")
                break
        # 长度差与关键词命中差
        import re as _re
        wa = {w: a.lower().count(w) for w in ("error", "deny", "invalid", "not found", "success")}
        wb = {w: b.lower().count(w) for w in wa}
        delta = {k: (wa[k], wb[k]) for k in wa if wa[k] != wb[k]}
        if delta:
            out.append("关键词出现次数变化：" + "；".join(f"{k}: {x}→{y}" for k, (x, y) in delta.items()))
    await _done(ctx, "diff_responses", ok=True, target=_host_of_url(url_a))
    return "\n".join(out)



# --------------------------------------------------------------------- #
# 16) record_hypothesis —— 把"当前假设"写成结构，而不是散在事实里（docs/86）
# --------------------------------------------------------------------- #
class HypothesisArgs(BaseModel):
    text: str = Field(description="当前在验证的假设（一句话：flag/漏洞大概在哪、为什么这么猜）")
    criterion: str = Field(default="", description="判据：看到什么就算验证成功")
    next_action: str = Field(default="", description="下一步唯一动作（具体到请求/命令）")
    goal_id: int = Field(default=0, description="服务哪个目标；0=不指定")
    close_previous: bool = Field(default=True, description="是否把旧假设标为已关闭（换路线时用）")
    hypothesis_id: int = Field(default=0, description="可选：更新/关闭/重开已有假设 id")
    status: str = Field(default="", description="可选：open / closed；关闭或重开已有假设时用")
    close_reason: str = Field(default="", description="status=closed 时必填：为什么关闭")
    direction: str = Field(default="", description="可选：归一化方向，用于重复/重开匹配")
    new_evidence: str = Field(default="", description="重开 closed 假设时必填：新证据")
    reopen_reason: str = Field(default="", description="重开 closed 假设时必填：为什么旧 close_reason 不再成立")


async def record_hypothesis(ctx: Any, text: str = "", criterion: str = "",
                            next_action: str = "", goal_id: int = 0,
                            close_previous: bool = True, hypothesis_id: int = 0,
                            status: str = "", close_reason: str = "",
                            direction: str = "", new_evidence: str = "",
                            reopen_reason: str = "") -> str:
    """登记"当前假设 + 判据 + 下一步"。系统会把它固定注入后续每条意图的上下文。

    a-05 那类卡住的根因是：模型每轮都在 40 条事实里重新猜"我做到哪了"。
    把假设写成一条结构，后面就不用再猜。
    """
    if not (text or "").strip() and not int(hypothesis_id or 0):
        return "ERROR: 需要 text（一句话说清当前在赌什么）"
    # ARTEX hypothesis lifecycle：closed 必须有 close_reason；重开必须同时给
    # new_evidence + reopen_reason。只扩展现有 record_hypothesis，不新增工具。
    if int(hypothesis_id or 0):
        with __import__("contextlib").suppress(Exception):
            node = await ctx.store.get_node(int(hypothesis_id)) or {}
            if node.get("kind") == "hypothesis":
                p = dict(node.get("payload") or {})
                old_state = str(node.get("state") or "")
                want = str(status or "").strip().lower()
                if want == "closed":
                    if not str(close_reason or "").strip():
                        return "ERROR: 关闭假设必须提供 close_reason"
                    p.update({"status": "closed", "close_reason": str(close_reason)[:300]})
                    if direction:
                        p["direction"] = str(direction)[:200]
                    await ctx.store.update_node(int(hypothesis_id), state="closed", payload=p)
                    await ctx.store.add_activity(ctx.task_id, int(ctx.intent_id or 0), 0, "system",
                                                 "假设已关闭",
                                                 f"H#{hypothesis_id}：{str(close_reason)[:180]}",
                                                 kind="system")
                    return f"已关闭假设 H#{hypothesis_id}：{str(close_reason)[:120]}"
                if old_state == "closed" or want == "open":
                    if old_state == "closed":
                        if not str(new_evidence or "").strip() or not str(reopen_reason or "").strip():
                            return ("ERROR: 重开 closed 假设必须同时提供 "
                                    "new_evidence 和 reopen_reason")
                        p.update({"status": "open", "new_evidence": str(new_evidence)[:300],
                                  "reopen_reason": str(reopen_reason)[:300]})
                        await ctx.store.update_node(int(hypothesis_id), state="open", payload=p)
                        return f"已重开假设 H#{hypothesis_id}：{str(reopen_reason)[:120]}"
                if text:
                    await ctx.store.update_node(int(hypothesis_id), summary=str(text)[:300], payload=p)
                return f"已更新假设 H#{hypothesis_id}"
    # 假设限流（docs/209 P1-3）：每任务最多 30 条，超限只更新不新建。
    # 实测一轮跑出 270 条"自评式假设"，把题面线索（58 条）彻底稀释掉了。
    with __import__("contextlib").suppress(Exception):
        _row = await ctx.store._fetchone(
            "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='hypothesis'",
            (ctx.task_id,))
        if int((_row or {"n": 0})["n"] or 0) >= 30:
            return ("[假设已满] 本任务已有 30 条假设（上限）。不要再新建 —— "
                    "请用 `finish_intent(confirmed=…/refuted=…)` 关掉已有的一条，"
                    "或把这条写成 `record_fact`。假设太多会把题面线索挤没。")
    # goal_id 自动继承当前意图服务的目标。
    # 实测：模型从不会主动填这个参数（三题 8 条假设，goal_id 全是 0），
    # 于是"假设被证伪 → 它服务的目标一并退回"这条链彻底断了 ——
    # 而这是 bctf2026-16 卡死的直接原因（#16048 被锁成 proven，后续 90 条意图
    # 全在错误前提上跑）。意图本身记着 goal_id，这里接上就行。
    _gid = int(goal_id or 0)
    if not _gid and ctx.intent_id:
        with __import__("contextlib").suppress(Exception):
            _n = await ctx.store.get_node(int(ctx.intent_id)) or {}
            _gid = int((_n.get("payload") or {}).get("goal_id") or 0)
    if close_previous:
        await ctx.store.close_hypotheses(ctx.task_id, reason="换新假设", keep_latest=0)
    hid = await ctx.store.add_hypothesis(
        ctx.task_id, text=text, criterion=criterion, next_action=next_action,
        goal_id=_gid, parent=int(ctx.intent_id or 0))
    if str(direction or "").strip():
        with __import__("contextlib").suppress(Exception):
            hn = await ctx.store.get_node(hid) or {}
            hp = dict(hn.get("payload") or {})
            hp["direction"] = str(direction)[:200]
            await ctx.store.update_node(hid, payload=hp)
    await _done(ctx, "record_hypothesis", ok=True)
    tail = f"；判据：{criterion[:80]}" if criterion else ""
    return (f"已登记假设 H#{hid}：{text[:120]}{tail}\n"
            f"它会被固定注入后续意图（不必每轮重新推理全局）。")

# --------------------------------------------------------------------- #
# 自我回看：把"我刚做了什么、有没有产出"摆回给模型自己看
# --------------------------------------------------------------------- #
class ProgressArgs(BaseModel):
    steps: int = Field(default=10, ge=3, le=40,
                       description="回看本意图最近多少步（默认 10）")
    scope: str = Field(default="intent", description="intent=只看本意图 / task=看整个任务")


async def capability_probe(detail: str = "") -> str:
    """探测执行环境（docs/177 A2）：当前 shell 与命令可用性，结论直接可读。"""
    from qsight.core import shellenv as _sh

    _sh.probe.cache_clear()
    rep = _sh.probe()
    have = [k for k, v in rep["cmds"].items() if v]
    miss = [k for k, v in rep["cmds"].items() if not v]
    return (f"shell = {rep['shell']}（{rep['exe']}）\n"
            f"可用：{'、'.join(have)}\n"
            f"不可用：{'、'.join(miss) or '无'}\n"
            "不可用的命令不要反复尝试：换等价工具（read_file/decode_blob/bin_inspect/"
            "http_request）或用 `bash` 里的 python 现写。")


async def progress_check(ctx: Any, steps: int = 10, scope: str = "intent") -> str:
    """回看自己的动作与产出（**只给客观计数，不给建议**）。

    为什么需要：实测 b-01 在拿到一个 flag 之后的 32 分钟里只做了"重读同一文件 4 次
    + 同一参数再打 101 次"。它有全部数据，但没有任何机制让它把"我这半小时产出了什么"
    摆到眼前——所有"进度感"都是系统汇总后喂给它的，不是它自己看出来的。

    这里只做一件事：把最近 N 步的动作序列（工具/目标/成败/错误码）与本意图的产出
    计数并排放好。**怎么解读、要不要换路，完全由模型判断**，本工具不含任何建议。
    """
    import contextlib as _cl

    n = max(3, min(int(steps or 10), 40))
    iid = int(getattr(ctx, "intent_id", 0) or 0)
    where = "本意图" if scope != "task" else "整个任务"
    cond, args = ("task_id=? AND intent_id=?", (ctx.task_id, iid)) if scope != "task" \
        else ("task_id=?", (ctx.task_id,))
    rows: list[Any] = []
    with _cl.suppress(Exception):
        rows = await ctx.store._fetchall(
            f"SELECT tool, ok, error, target, created_at FROM tool_runs WHERE {cond}"
            " ORDER BY id DESC LIMIT ?", (*args, n))

    lines = [f"{where}最近 {len(rows)} 步（新 → 旧）："]
    soft_fail = 0
    same: dict[str, int] = {}
    for i, r in enumerate(rows, 1):
        tgt = str(r["target"] or "")[:60]
        ok = "ok" if int(r["ok"] or 0) else f"失败({str(r['error'] or '')[:24]})"
        if not int(r["ok"] or 0):
            soft_fail += 1
        same[str(r["tool"] or "")] = same.get(str(r["tool"] or ""), 0) + 1
        lines.append(f"  {i}. {str(r['tool'] or '')} → {ok}"
                     + (f" | {tgt}" if tgt else ""))
    if not rows:
        lines.append("  （本意图还没有任何工具调用）")

    # 产出：意图级写入计数（ctx.extra 由 record_* 维护）为主；
    # `scope=task` 时另给全任务的累计，避免把"本意图 0 条"误读成"整个任务 0 条"。
    w = ctx.extra.get("writes") or {}
    lines.append(f"\n本意图产出：事实 {int(w.get('facts') or 0)} 条、"
                 f"发现 {int(w.get('findings') or 0)} 条、"
                 f"资产 {int(w.get('assets') or 0)} 个")
    with _cl.suppress(Exception):
        row_t = await ctx.store._fetchone(
            "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact') f,"
            " (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='finding') d,"
            " (SELECT COUNT(*) FROM task_assets WHERE task_id=?) a",
            (ctx.task_id, ctx.task_id, ctx.task_id))
        if row_t:
            lines.append(f"全任务累计：事实 {int(row_t['f'] or 0)} 条、"
                         f"发现 {int(row_t['d'] or 0)} 条、资产 {int(row_t['a'] or 0)} 个")

    # 动作集中度（客观）：哪几个工具占了绝大多数
    if same:
        top = sorted(same.items(), key=lambda x: -x[1])[:3]
        lines.append("动作分布：" + "、".join(f"{k}×{v}" for k, v in top)
                     + f"（失败 {soft_fail} 次）")

    # 同端点重复度：把"同一件事做了几遍"量化出来
    with _cl.suppress(Exception):
        dup = await ctx.store._fetchone(
            "SELECT COUNT(*) c, COUNT(DISTINCT url) u FROM exchanges WHERE task_id=?"
            + (" AND intent_id=?" if scope != "task" else ""),
            (*args,))
        if dup:
            c, u = int(dup["c"] or 0), int(dup["u"] or 0)
            lines.append(f"出网请求 {c} 次，不同 URL {u} 条"
                         + (f"（平均每条 URL 打了 {round(c / u, 1)} 次）" if u else ""))

    lines.append("\n以上只是客观计数，不含任何建议；怎么解读、下一步往哪走，由你判断。")
    await _done(ctx, "progress_check", ok=True)
    return "\n".join(lines)


# --------------------------------------------------------------------- #
# APK 静态分析（移动端逆向的第一刀，不依赖 jadx/apktool）
# --------------------------------------------------------------------- #
class ApkArgs(BaseModel):
    path: str = Field(description="工作区里的 APK/AAB/ZIP 路径（相对任务工作目录）")


async def apk_inspect(ctx: Any, path: str = "") -> str:
    """扫 APK 里的 flag/密钥/URL：dex 字符串池 + assets 明文与 base64。

    为什么需要它而不是直接上反编译：这类题的第一步都是"值不值得深挖"。
    jadx 要几十秒到几分钟、还得有 JRE；而 flag 常常就硬编码在 dex 常量里，
    或者 base64 藏在 assets/*.json。先用 1 秒把这一步做完，再决定要不要反编译。
    """
    from qsight.secmon import apk as _apk

    raw = (path or "").strip()
    if not raw:
        return "ERROR: 需要 path（APK 路径；可以先用 bash 把它下载到工作目录）"
    try:
        target = _safe_path(ctx, raw)
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: 路径不可用（{exc}）"
    # zip/字符串池扫描是同步重活（实测单次 5–13s）：放进线程，别堵事件循环
    res = await asyncio.to_thread(_apk.inspect, str(target))
    await _done(ctx, "apk_inspect", ok=bool(res.get("ok")), target=target.name[:60])
    return _apk.render(res)


# --------------------------------------------------------------------- #
# 注册表（唯一来源）
# --------------------------------------------------------------------- #
# --------------------------------------------------------------------- #
# 18) upload_file —— 真·multipart 上传（接口说「请上传文件」时唯一的正解）
# --------------------------------------------------------------------- #
class UploadArgs(BaseModel):
    url: str = Field(default="", description="目标 URL")
    method: str = Field(default="POST", description="HTTP 方法")
    file: str = Field(default="", description="工作区内的文件路径（单文件）")
    field: str = Field(default="file", description="文件字段名（单文件时用）")
    files: dict[str, str] = Field(default_factory=dict,
                                  description="多文件/改字段名：字段名 → 工作区路径")
    form: dict[str, str] = Field(default_factory=dict, description="附加表单字段（文本值）")
    headers: dict[str, str] = Field(default_factory=dict, description="额外请求头")
    timeout_s: int = Field(default=60, description="超时秒")
    retry_fields: bool = Field(default=True,
                               description="被 400/415/422 拒绝时自动换常见字段名再试（最多 3 个）")


_MIME_BY_EXT = {
    ".zip": "application/zip", ".tar": "application/x-tar", ".gz": "application/gzip",
    ".tgz": "application/gzip", ".apk": "application/vnd.android.package-archive",
    ".json": "application/json", ".xml": "application/xml", ".txt": "text/plain",
    ".py": "text/x-python", ".html": "text/html", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".pdf": "application/pdf",
    ".dex": "application/octet-stream", ".so": "application/octet-stream",
}


async def upload_file(ctx: Any, url: str = "", method: str = "POST", file: str = "",
                      field: str = "file", files: dict[str, str] | None = None,
                      form: dict[str, str] | None = None, headers: dict[str, str] | None = None,
                      timeout_s: int = 60, retry_fields: bool = True) -> str:
    """以 multipart/form-data 真正上传工作区里的文件（带 filename 与 content-type）。

    **为什么必须做成工具**：实测 bctf2026-09 对 `POST /api/run` 连打 29 次全 400，
    服务端每次都回「请上传源文件、.zip、.tar 或 .tar.gz」，而模型只能改 JSON 里的
    `"file": "dummy"` / 加 `"model"` 字段 —— 它没有表达"文件部件"的手段，
    于是 29 步全废，转向对 job id 做数字枚举。

    这里不做任何题型假设：谁需要传文件都能用，字段名和附加表单都由调用方给。
    """
    parts = {str(k): str(v) for k, v in (files or {}).items()}
    if file:
        parts.setdefault(field or "file", file)
    if not parts:
        return "ERROR: 需要 file（单文件）或 files（字段名 → 路径）"
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    payload: dict[str, tuple[str, bytes, str]] = {}
    for fname, rel in parts.items():
        try:
            p = _safe_path(ctx, rel)
        except Exception as exc:                              # noqa: BLE001
            return f"ERROR: 路径不可用（{rel}）：{exc}"
        # 先判存在，再读：异常文本里会带宿主绝对路径，不能回给模型（PITFALLS C1）
        if not p.is_file():
            return f"ERROR: 文件不存在 {rel}（用 ls -la . 看工作区里有什么）"
        try:
            data = p.read_bytes()
        except OSError as exc:
            return f"ERROR: 读取 {rel} 失败（{type(exc).__name__}）"
        if len(data) > 64 * 1024 * 1024:
            return f"ERROR: {rel} 太大（{_human(len(data))}），先压小再传"
        payload[fname] = (p.name, data,
                          _MIME_BY_EXT.get(p.suffix.lower(), "application/octet-stream"))
    t0 = time.monotonic()
    tried: list[str] = []
    r = None
    # 字段名自动换（docs/126）：09/38 反复 400 的根因之一就是字段名猜错
    # （服务端要 `file`，模型发 `project` / `source`）。只在 400/415/422 时换，
    # 最多 3 个候选，全失败就把最后一次的响应原样返回 —— 不做无界重试。
    candidates: list[str] = []
    if retry_fields and file and len(payload) == 1:
        candidates = [str(field or "file")]
        for alt in ("file", "upload", "attachment", "source", "data"):
            if alt not in candidates:
                candidates.append(alt)
        candidates = candidates[:3]
    try:
        for name in (candidates or [""]):
            call_payload = payload
            if name and name != (field or "file"):
                call_payload = {name: next(iter(payload.values()))}
            tried.append(name or field or "file")
            r, _ = await _tls_native.request_with_fallback(
                ctx, str(method or "POST").upper(), url,
                data=dict(form or {}), files=call_payload,
                headers=dict(headers or {}), follow_redirects=False,
                timeout=float(timeout_s or 60))
            if r.status_code not in (400, 413, 415, 422):
                payload = call_payload
                break
    except Exception as exc:                                  # noqa: BLE001
        await _done(ctx, "upload_file", ok=False,
                    ms=int((time.monotonic() - t0) * 1000),
                    target=_host_of_url(url), error=f"{type(exc).__name__}: {exc}"[:200])
        return f"ERROR: 上传失败：{type(exc).__name__}: {exc}"
    await _done(ctx, "upload_file", ms=int((time.monotonic() - t0) * 1000),
                target=_host_of_url(url))
    meta = "、".join(f"{k}={v[0]}({_human(len(v[1]))})" for k, v in payload.items())
    body = (r.text or "")[:1200]
    tip = ""
    if r.status_code in (400, 413, 415, 422):
        tip = ("\n\n仍被拒：字段名已试过 " + "/".join(dict.fromkeys(tried))
               + "。说明缺的是**别的字段**（用 form={...} 带上必填项）、"
                 "或需要额外鉴权头、或这根本不是文件上传接口（先看响应里的字段提示）。")
    elif len(tried) > 1:
        tip = f"\n\n（字段名 {' → '.join(tried)} 试到第 {len(tried)} 个才被接受）"
    loc = r.headers.get("location") or ""
    return (f"{str(method or 'POST').upper()} {url} -> HTTP {r.status_code}"
            + (f"（Location: {loc[:120]}）" if loc else "")
            + f"\n上传：{meta}\n\n{body}{tip}")


from qsight.core import artifact_tools as _artifact_tools
SPECS: list[Spec] = [
    Spec("context_tail",
         "读取冻结前缀版本 + 最新尾部增量（since_seq 之后）；运行中 worker 用它获取兄弟进展，不重写整段上下文。",
         _artifact_tools.ContextTailArgs, _artifact_tools.context_tail, True,
         ("tail", "增量", "前缀", "前缀版本", "兄弟进展", "latest", "since")),
    Spec("payload_build",
         "Python 构造 payload artifact（base64/hex/gzip/json/form/multipart/raw），落盘并返回路径/大小/校验；"
         "长 Base64/二进制不要让模型直接输出，先本地构造再发送。",
         _artifact_tools.PayloadBuildArgs, _artifact_tools.payload_build, False,
         ("payload", "artifact", "base64", "编码", "序列化", "multipart", "gadget", "waf", "绕过")),
    Spec("upload_file",
         "以 multipart/form-data 真正上传工作区文件（带 filename 与 content-type）。"
         "接口回 400/415/422 且提到 file/upload/附件时用它——JSON 里塞文件名不算上传。",
         UploadArgs, upload_file, False,
         ("上传", "upload", "附件", "multipart", "form-data", "400", "415", "422",
          "源码包", "压缩包", "打包", "传文件", "file=")),

    Spec("apk_inspect",
         "静态扫一个 APK：dex 字符串池 + assets/res 的明文与 base64，直接找 flag/密钥/URL。"
         "不依赖 jadx，秒级出结果——用来判断值不值得上反编译（拿到附件后先跑它）。",
         ApkArgs, apk_inspect, True,
         ("apk", "android", "app", "安卓", "逆向", "移动", "安装包", "dex", "附件",
          "下载", "反编译")),
    Spec("progress_check",         "回看自己最近几步做了什么、有没有产出（客观计数，无建议）。"
         "感觉在原地打转、或想确认'我这半小时到底推进了什么'时用它。",
         ProgressArgs, progress_check, True,
         ("进展", "进度", "卡住", "重复", "没用", "回顾", "回看", "哪一步",
          "原地", "打转", "产出")),
    Spec("capability_probe",
         "探测本机执行环境：当前 shell 是 bash 还是 PowerShell、哪些命令真的可用、哪些不可用。"
         "准备写一长串 shell 之前先跑一次，避免在不存在命令上反复撞墙。",
         ProgressArgs, capability_probe, True,
         ("环境", "shell", "bash", "powershell", "命令", "可用", "不存在", "探测")),
    Spec("grep_file",
         "在工作区**磁盘文件**里按正则搜索，只回命中行（比 read_file 吞全文省得多）。"
         "注意它搜不到刚抓到的 HTTP 响应——那用 evidence_search / traffic_search。",
         GrepArgs, grep_file, True,
         ("grep", "搜索", "在文件里", "正则", "日志", "关键字", "找字符串", "源码")),
    Spec("decode_blob",
         "多层编码解码：base64/32/85、hex、url、html 实体、\\x 转义、gzip/zlib/bz2。"
         "拿到看不懂的串或\"答案被编码了\"时先跑它。",
         DecodeArgs, decode_blob, True,
         ("解码", "base64", "编码", "hex", "混淆", "密文", "看不懂", "解出来")),
    Spec("port_scan",
         "并发 TCP 端口扫描 + banner（asyncio，几百个端口秒级）。比逐个 tcp_probe 快得多。",
         PortScanArgs, port_scan, True,
         ("端口", "port", "扫描", "服务发现", "开放", "banner", "nmap")),
    Spec("dns_recon",
         "DNS 侦察：A/AAAA/MX/NS/TXT、AXFR 区传送尝试、子域并发解析（dnspython）。",
         DnsArgs, dns_recon, True,
         ("dns", "子域", "域名", "解析", "axfr", "区传送", "记录")),
    Spec("tls_inspect",
         "读 TLS 证书（主体/SAN/有效期/算法）并试探各协议版本是否被接受。",
         TlsArgs, tls_inspect, True,
         ("证书", "tls", "ssl", "https", "自签", "协议版本", "cipher")),
    Spec("jwt_tool",
         "JWT：解析结构/过期时间、造 alg=none 变体、HMAC 弱密钥字典爆破、用 key 重签。",
         JwtArgs, jwt_tool, True,
         ("jwt", "token", "令牌", "alg", "签名", "bearer")),
    Spec("hash_crack",
         "识别 hash 类型并用字典（+可选数字暴力）找明文，纯 hashlib 实现。",
         HashArgs, hash_crack, True,
         ("hash", "哈希", "md5", "sha1", "密文", "撞库", "明文", "口令")),
    Spec("archive_crack",
         "压缩包：列出内容 + 用字典/数字暴力试口令（zip/tar，7z 提示走外部工具）。",
         ArchiveArgs, archive_crack, True,
         ("压缩包", "zip", "解压", "口令", "附件", "7z", "rar")),
    Spec("html_extract",
         "把页面拆成表单/隐藏字段/注释/内联脚本/meta/邮箱/路径候选（bs4）。",
         HtmlArgs, html_extract, True,
         ("表单", "html", "隐藏", "注释", "页面结构", "csrf", "字段")),
    Spec("smb_enum",
         "SMB 侦察：空会话/匿名登录、共享列表、系统信息（impacket）。",
         SmbArgs, smb_enum, True,
         ("smb", "共享", "445", "内网", "netbios", "域", "windows")),
    Spec("ldap_search",
         "LDAP 侦察：匿名绑定 + RootDSE + 目录枚举（ldap3），AD 信息收集。",
         LdapArgs, ldap_search, True,
         ("ldap", "ad", "389", "域控", "目录", "匿名绑定")),
    Spec("steer_work",
         "改自己这条意图的方向（不用等规划者）：给一句新的执行指令，下一步就按它走。"
         "发现方向错了、或找到更值钱的入口时用它。",
         SteerArgs, steer_self, False,
         ("改方向", "换方向", "调整", "转弯", "steer", "不对", "改主意", "更好")),
    Spec("kill_work",
         "判定当前意图已死并结束它（写明原因）。比硬撑到步数耗尽更省预算；"
         "系统会把它标成 blocked，规划者会看到。",
         KillArgs, kill_self, False,
         ("结束", "放弃", "死路", "kill", "停掉", "别做", "无效")),
    Spec("finish_intent",
         "结束本意图并交出结构化自评（done / evidence / blocked_by / next_hint / refuted / "
         "failure_kind）。done=true 必须带 evidence（URL + 响应片段），否则会被降级为未完成；"
         "next_hint 非空时系统会自动派生一条子意图；"
         "failure_kind 分类失败（param/premise/direction/env），推进链时**参数级失败不算方向死**。",
         FinishArgs, finish_intent, False,
         ("收尾", "结束", "完成", "下一步", "卡住", "阻塞", "否定", "排除", "失败原因")),
    Spec("telnet_probe",
         "telnet/裸终端交互：自动处理 IAC 协商，按 script 逐步发送并返回可读往返"
         "（交换机/路由器/老式运维端口/自研守护进程都适用）。",
         TelnetArgs, telnet_probe, False,
         ("telnet", "23", "终端", "远程登录", "shell", "交互", "banner", "tty", "串口", "菜单")),
    Spec("probe_variants",
         "把一个请求按「载荷 × 位置 × 编码」展开执行，只报离群变体（状态/长度/耗时差异）。"
         "工具不含漏洞字典，载荷与判据由你给。",
         ProbeVariantsArgs, probe_variants, False,
         ("变体", "差异", "批量", "payload", "注入", "探测", "参数", "枚举", "fuzz", "对比")),
    Spec("evidence_search",
         "在已抓到的响应/活动/发现里正则检索，并自动提取 cookie/token/key/账号/连接串。"
         "每条命中带 @trace:x/a/f 句柄，要用 get_trace_handle 看摘要或分段读正文。"
         "**不发新请求**——要找的东西可能早就在手里了，先搜再决定要不要再出网。",
         EvidenceSearchArgs, evidence_search, True,
         ("检索", "搜索", "查找", "grep", "token", "凭据", "密钥", "内网", "地址", "复用", "已有")),
    Spec("session_open",
         "开可跨意图复用的会话：http（登录态 Cookie/Header）/ tcp（长连接，可多轮交互）"
         "/ shell（持久进程，如 nc、mysql）。",
         SessionOpenArgs, session_open, False,
         # 触发词要覆盖"要登录/要身份/要越权"这类意图——只有"会话"两个字太窄，
         # 实测"枚举后台接口并尝试越权访问"这种意图会把会话工具漏掉（docs/85 复盘）
         ("会话", "登录", "登录态", "凭据", "身份", "越权", "保持", "多轮", "交互",
          "shell", "长连接", "session", "redis", "mysql", "认证")),
    Spec("session_send",
         "在 tcp/shell 会话里发一轮数据并读回输出（可给正则做预期命中判断）。",
         SessionSendArgs, session_send, False,
         ("会话", "交互", "多轮", "shell", "nc", "redis", "mysql", "发送", "登录", "越权")),
    Spec("session_list",
         "列出本任务的会话与存活状态。接手别人开过的登录态/长连接前先看这里，"
         "别重复登录。", SessionListArgs, session_list, True,
         ("会话", "session", "登录", "越权")),
    Spec("session_close", "关闭会话（断开连接/结束进程）。用完就关，别让残留进程占着端口。",
         SessionCloseArgs, session_close,
         False, ("会话", "关闭", "session")),
    Spec("record_hypothesis",
         "登记当前假设 + 判据 + 下一步（系统固定注入后续意图，避免每轮重新猜全局）。"
         "换路线时用它关掉旧假设。",
         HypothesisArgs, record_hypothesis, False,
         ("假设", "猜", "验证", "路线", "下一步", "判据")),
    Spec("diff_responses",
         "两个响应的**字段级**差异：状态/长度、JSON 键与取值差异、文本相似度与首个差异行、"
         "关键词计数变化。判布尔盲注/越权比 compare_with 更有信息量。",
         DiffArgs, diff_responses, True,
         ("差异", "对比", "diff", "盲注", "布尔", "越权", "两个响应")),
    Spec("bin_inspect",
         "看 PE/ELF 骨架：架构、入口、节区、敏感导入 API、可读字符串（pefile/手工 ELF 解析）。",
         BinArgs, bin_inspect, True,
         ("二进制", "pe", "elf", "样本", "逆向", "导入表", "字符串")),
    # ---- 后台长驻服务（PITFALLS A4 / docs/118 P1-2）----
    # 为什么做成"一个工具 + action"，而不是四个独立工具：挂载点越少越不容易漏，
    # 而且模型只需要记住一件事——"要起服务就用 service"。
    Spec("service",
         "后台长驻任务（服务/监听/长跑扫描）。每条 bash 是独立的，`&` 起的进程会随命令结束；"
         "需要'起服务→被访问→看日志'或跑很久的命令时用它。\n"
         "action=spawn 起（给 command，可给 timeout_s）；action=output 读日志（给 id，可给 tail）；"
         "action=stop 停（给 id）；action=list 看全部（默认）。\n"
         "起完立刻返回，进程在后台继续跑；它在独立 Job 里，不会变成无人管理的孤儿。",
         ServiceArgs, service_tool, False,
         ("后台", "服务", "监听", "挂起", "常驻", "端口", "服务端", "起服务", "长跑", "回调")),
]


# docs/263：能力插件工具（业务/EVM/WAF/源码/Android/Agent目标/Goal）
from qsight.core import capability_tools as _capability_tools
SPECS.extend([
    Spec("business_flow",
         "按步骤顺序执行最小业务序列（同 base_url/共享 headers），每步可带 expect"
         "（status/contains/not_contains/json）并返回每步状态/长度/耗时/片段。"
         "用于下单/支付/订单/库存/余额/券等状态机与不变量验证。",
         _capability_tools.BusinessFlowArgs, _capability_tools.business_flow, False,
         ("业务", "流程", "序列", "下单", "支付", "订单", "库存", "余额", "优惠券", "券",
          "结算", "组合", "限购", "重放", "不变量", "会员", "抽奖", "点赞")),
    Spec("business_race",
         "对同一请求并发/重放 N 次（统计 status/len 分布与样本），用于竞态、重复提交、"
         "限购/库存/余额/次数等不变量对拍。不是结论，需独立复现后写 finding。",
         _capability_tools.BusinessRaceArgs, _capability_tools.business_race, False,
         ("并发", "竞态", "race", "重复", "限购", "库存", "余额", "优惠券", "券", "订单", "抽奖")),
    Spec("evm_rpc",
         "向 EVM JSON-RPC 发只读/交易调用（eth_call/eth_getStorageAt/eth_getBlockByNumber/"
         "eth_sendRawTransaction 等）；返回 JSON 响应。仅限授权目标。",
         _capability_tools.EvmRpcArgs, _capability_tools.evm_rpc, False,
         ("合约", "智能合约", "evm", "eth_", "web3", "blockhash", "链上", "钱包", "抽奖", "随机数")),
    Spec("keccak256",
         "计算 keccak256（文本或 hex 字节）；用于合约 ABI/签名/随机数派生验证。",
         _capability_tools.KeccakArgs, _capability_tools.keccak256, True,
         ("keccak", "哈希", "hash", "签名", "随机数", "合约", "abi")),
    Spec("waf_mutate",
         "把载荷/路径展开为系统性编码、分隔符、大小写、宽字节、路径归一化变体（只生成候选，"
         "不自动全打）。用于 WAF/parser 差分绕过；逐组对照，不要一次全发。",
         _capability_tools.WafMutateArgs, _capability_tools.waf_mutate, True,
         ("waf", "绕过", "编码", "宽字节", "过滤", "parser", "归一化", "403", "网关", "拦截")),
    Spec("source_audit",
         "显式扫描任务工作区源码，返回路由/输入→sink/过滤点/数据流候选（非结论）。"
         "适合源码审计角色或需要重新扫描时。",
         _capability_tools.SourceAuditArgs, _capability_tools.source_audit, True,
         ("源码", "审计", "数据流", "路由", "反编译", "过滤", "sink", "代码", "附件")),
    Spec("android_profile",
         "APK 静态画像：字符串/资产命中 + 设备/环境/证书/协议关键字符串候选（不执行、"
         "不依赖外部工具）。用于可信设备/运行环境/协议还原的起点。",
         _capability_tools.AndroidProfileArgs, _capability_tools.android_profile, True,
         ("apk", "android", "可信设备", "运行环境", "设备", "证书", "pinning", "native", "so", "协议")),
    Spec("agent_target_start",
         "启动本地 fake OpenAI 兼容端点（记录目标 Agent 的模型请求，返回可配置 content）。"
         "返回 token/URL；用于 Agent-as-target 协议观测与响应替换。",
         _capability_tools.AgentTargetStartArgs, _capability_tools.agent_target_start, False,
         ("agent", "智能体", "模型端点", "model", "prompt", "llm", "伪造", "AI 教练", "评审", "审计 Agent")),
    Spec("agent_target_records",
         "读取 fake model endpoint 收到的请求（path/headers/body）；用于观察目标 Agent 的"
         "系统提示/工具调用/输入字段。",
         _capability_tools.AgentTargetRecordsArgs, _capability_tools.agent_target_records, True,
         ("agent", "智能体", "模型", "prompt", "llm", "fake", "记录", "协议")),
    Spec("agent_target_respond",
         "设置 fake model endpoint 下次返回的 content（注入/替换目标 Agent 看到的模型回答）。",
         _capability_tools.AgentTargetRespondArgs, _capability_tools.agent_target_respond, False,
         ("agent", "智能体", "模型", "prompt", "llm", "响应", "注入", "替换")),
    Spec("agent_target_stop",
         "停止 fake model endpoint；用完清理端口/线程。",
         _capability_tools.AgentTargetStopArgs, _capability_tools.agent_target_stop, False,
         ("agent", "智能体", "模型", "关闭", "停止", "fake")),
    Spec("goal_list",
         "列出本任务的持久目标（默认只列未完成/未阻塞），包含 owner/workflow/待办。"
         "轮换到新阶段或收尾前先看目标。",
         _capability_tools.GoalListArgs, _capability_tools.goal_list, True,
         ("goal", "待办清单", "todo", "目标清单", "子目标", "持久目标")),
    Spec("goal_update",
         "更新一个持久 Goal 的状态（open/active/blocked/done）与备注；目标由 verified/impact "
         "finding 自动建立或链拥有者推进。",
         _capability_tools.GoalUpdateArgs, _capability_tools.goal_update, False,
         ("goal", "目标状态", "推进目标", "阻塞", "blocked", "更新目标", "目标完成")),
    Spec("goal_todo",
         "标记 Goal 的一个 todo 完成/未完成；用于让跨轮进展可检查。",
         _capability_tools.GoalTodoArgs, _capability_tools.goal_todo, False,
         ("goal", "todo", "待办", "步骤", "标记完成", "目标待办")),
    Spec("identity_action",
         "执行一次注册/登录/刷新请求，自动抽取 token/Set-Cookie 并登记凭据（返回 credential_id）。"
         "注册/登录默认 JSON {username,password}；复杂接口用 payload_json/kind=form/custom 路径。",
         _capability_tools.IdentityActionArgs, _capability_tools.identity_action, False,
         ("注册", "登录", "刷新", "会话", "身份", "token", "cookie", "jwt", "credential", "邀请", "重置")),
    Spec("identity_matrix",
         "对每个端点 × 身份（匿名/低权/高权）做请求对照，输出状态/长度与差异标记；"
         "支持 identity 的 credential_id（自动取 token/cookie）。",
         _capability_tools.IdentityMatrixArgs, _capability_tools.identity_matrix, False,
         ("身份矩阵", "越权", "未授权", "对照", "不同身份", "匿名", "低权", "高权", "idor", "身份")),
])
# docs/266：类别化 verifier oracle
from qsight.core import verifiers as _verifiers_tools
SPECS.extend([
    Spec("verify_ssrf",
         "类 SSRF/XXE 验证：检查 OAST 令牌是否收到回连，返回 reproduced/unknown 与命中样本；"
         "传 finding_id（或唯一匹配）时记录回连 exchange 证据并经 proof gate / ProofObject 升级 finding。",
         _verifiers_tools.VerifySSRFArgs, _verifiers_tools.verify_ssrf, True,
         ("回连", "ssrf", "xxe", "带外", "oob", "验证", "复现", "impact")),
    Spec("verify_http",
         "通用 HTTP 影响验证：重复请求并校验 status/contains/json 期望，返回结构化 verdict/证据；"
         "传 finding_id（或按 URL 唯一匹配）时保存 exchange refs/quotes，经 proof gate / ProofObject "
         "升级 finding（仅 status=200 不足以 verified）。",
         _verifiers_tools.VerifyHTTPArgs, _verifiers_tools.verify_http, True,
         ("验证", "复现", "影响", "复核", "status", "contains", "json", "oracle")),
    Spec("verify_idor",
         "IDOR/BOLA 身份×对象对照 oracle：受害凭据能读对象专属标记、攻击凭据也能读同一标记、"
         "匿名/control_url 读不到；两个凭据必须是不同身份。验证成功经 proof gate / ProofObject "
         "升级 finding，失败不会把状态码差异当越权。",
         _verifiers_tools.VerifyIdorArgs, _verifiers_tools.verify_idor, True,
         ("idor", "越权", "未授权", "水平越权", "垂直越权", "bola", "对象", "归属",
          "access control", "authorization", "身份对照")),
    Spec("verify_ssti",
         "SSTI 求值 oracle：同一模板位点分别注入 baseline 与表达式载荷，重复验证表达式产出唯一标记"
         "而 baseline 不产出；仅报错/原样反射/页面常量不算。传 finding_id 或按 URL 匹配后经 "
         "proof gate / ProofObject 升级 finding。",
         _verifiers_tools.VerifySstiArgs, _verifiers_tools.verify_ssti, True,
         ("ssti", "模板注入", "服务端模板", "template injection", "template", "模板",
          "表达式", "jinja", "twig", "freemarker", "thymeleaf", "spel", "ognl")),
    Spec("verify_session",
         "会话/登录有效性 oracle：给定 credential_id + 受保护 URL，做匿名/认证双请求；"
         "必要时用保存的登录配方有界重登一次。登录页/密码错误/与匿名同形 → 判未认证并把凭据标 "
         "candidate；认证响应非登录页、含期望标记且与匿名有实质差异 → 经 proof gate 升级 "
         "linked finding（需显式 finding_id 或按 URL 唯一匹配）。用于验证 admin 接管/后台访问是否真的成立。",
         _verifiers_tools.VerifySessionArgs, _verifiers_tools.verify_session, True,
         ("会话", "登录", "凭据", "接管", "admin", "session", "认证", "后台", "cookie", "验证")),
    Spec("verify_takeover",
         "完整账号接管链 oracle：给定 login_url+username+password+受保护 URL，"
         "一次完成登录→匿名基线→认证后台三步，封存 3 步 chain_steps ProofObject；"
         "登录页/错误口令/受保护页仍登录页或与匿名同形时绝不升级接管 finding。",
         _verifiers_tools.VerifyTakeoverArgs, _verifiers_tools.verify_takeover, True,
         ("接管", "账号接管", "登录", "admin", "管理员", "后台", "会话", "takeover", "链", "验证")),
    Spec("verify_business",
         "业务不变量验证：按 business_flow 的 expect 判据跑业务序列，返回结构化 verdict；"
         "传 finding_id 时经统一 bridge 升级 finding。",
         _verifiers_tools.VerifyBusinessArgs, _verifiers_tools.verify_business, True,
         ("业务", "不变量", "验证", "复现", "下单", "订单", "库存", "余额", "并发")),
    Spec("verify_timing",
         "时间盲/时延 oracle：对比基线 body 与 payload body 的多次响应中位耗时；"
         "传 finding_id 时经统一 bridge 升级 finding。",
         _verifiers_tools.VerifyTimingArgs, _verifiers_tools.verify_timing, True,
         ("时间盲", "时延", "sleep", "盲注", "oracle", "验证", "复现")),
    Spec("verify_sqli",
         "SQL 盲注提取 oracle：提供 {{cond}} 请求模板和 target_expr，按 true/false 基线做 ASCII 二分提取"
         "（支持 boolean/time；SQLite 可用 randomblob 时间盲）。传 finding_id 且验证通过会写回 verified。",
         _verifiers_tools.VerifySqliArgs, _verifiers_tools.verify_sqli, True,
         # "提取"/"flag" 是结果不是 SQLi 信号：反汇编意图里的"提取 NativeStrings"不该挂 verify_sqli
         ("sqli", "sql injection", "盲注", "注入", "布尔", "时间盲", "union")),
    Spec("verify_evm",
         "EVM 状态/合约 oracle：发 JSON-RPC 并校验 result 期望，返回结构化 verdict；传 finding_id 可写回 verified。",
         _verifiers_tools.VerifyEvmArgs, _verifiers_tools.verify_evm, True,
         ("合约", "evm", "eth_call", "状态", "验证", "复现", "isSolved", "oracle")),
])
from qsight.core import lateral as _lateral_tools
SPECS.extend([
    Spec("ssh_exec",
         "**SSH 远程执行**：用已取得凭据（user+password 或工作区私钥）在授权主机上执行命令，"
         "返回 stdout/stderr/exit；成功会写入主机执行能力事实。用于 foothold→凭据→横向链路。",
         _lateral_tools.SshExecArgs, _lateral_tools.ssh_exec, False,
         ("ssh", "远程执行", "主机", "横向", "凭据", "shell", "内网", "跳板", "lateral")),
    Spec("winrm_exec",
         "**WinRM 远程执行**：Windows 域/主机横向（pywinrm，或 Windows 自带 winrs）；"
         "需要 user/password/domain，命令走安全围栏与只读检查。",
         _lateral_tools.WinrmExecArgs, _lateral_tools.winrm_exec, False,
         ("winrm", "windows", "域", "横向", "远程执行", "内网", "lateral", "ad")),
    Spec("ad_enum",
         "**AD/LDAP 枚举**：RootDSE、用户/组/计算机、SPN（Kerberoast 候选）、"
         "DONT_REQ_PREAUTH（AS-REP 候选）、adminCount=1；用于 AD 域对象与攻击路径发现。",
         _lateral_tools.AdEnumArgs, _lateral_tools.ad_enum, True,
         ("ad", "ldap", "域控", "域用户", "kerberoast", "as-rep", "活动目录", "枚举", "内网")),
])


def names() -> list[str]:
    return [s.name for s in SPECS]


def hints() -> dict[str, tuple[str, ...]]:
    return {s.name: s.hints for s in SPECS if s.hints}
