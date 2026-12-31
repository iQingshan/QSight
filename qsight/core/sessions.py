"""会话对象（docs/83 P1-2）：把"登录态 / 长连接 / 交互 shell"变成一等公民。

**为什么**：原来 Cookie 存在 `ctx.extra["cookies"]` 里，是**每意图私有**的（A1 修复的副作用：
不让别人污染）。但真实渗透需要"一条意图登录拿到会话，后面几条都用它"——于是只能靠
`credential_id` 手工搬运，或者干脆每条意图重新登录。

**设计**：

* **元数据落库**（`sessions` 表）：task_id / kind / target / label / state / data(JSON)；
* **活连接在进程内**（本模块 registry）：tcp/shell 的 socket 与进程无法序列化，
  重启后连接失效但元数据还在（`state` 会显示 stale，工具会提示重开）；
* 三类会话：
  - `http`：cookie jar + 常用 header（跨意图复用登录态）；
  - `tcp`：一条持久 socket（redis/mysql/自定义协议可以做多轮交互）；
  - `shell`：一条持久进程（stdin/stdout 交互，比如 `nc`、`mysql -u`、`ssh`）。

**安全**：所有会话的目标都走 `ctx.policy` 主机级校验；shell 命令仍过 `guard.inspect_command`。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any

MAX_READ = 64_000


@dataclass
class LiveSession:
    """进程内的活连接（不落库）。"""

    session_id: int
    kind: str
    target: str
    data: dict = field(default_factory=dict)
    reader: Any = None
    writer: Any = None
    proc: Any = None
    created: float = field(default_factory=time.time)


_REG: dict[int, LiveSession] = {}


def get(session_id: int) -> LiveSession | None:
    return _REG.get(int(session_id or 0))


def put(live: LiveSession) -> None:
    _REG[int(live.session_id)] = live


def drop(session_id: int) -> None:
    _REG.pop(int(session_id or 0), None)


def live_ids() -> list[int]:
    return sorted(_REG)


def _creationflags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW


# --------------------------------------------------------------------- #
# http 会话：cookie jar + 常用 header
# --------------------------------------------------------------------- #
async def open_http(ctx: Any, *, target: str, label: str = "",
                    credential_id: int = 0) -> tuple[int, str]:
    """开一个 http 会话，可选地从已登记凭据初始化 Cookie/Authorization。"""
    data: dict[str, Any] = {"cookies": {}, "headers": {}}
    note = ""
    if credential_id:
        cred = await ctx.store.get_credential(int(credential_id))
        if not cred or cred.get("task_id") != ctx.task_id:
            return 0, f"ERROR: 凭据 #{credential_id} 不存在或不属于本任务"
        if cred.get("cookie"):
            for part in str(cred["cookie"]).split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    data["cookies"][k.strip()] = v.strip()
            note += f"已从凭据 #{credential_id} 载入 {len(data['cookies'])} 个 Cookie；"
        from qsight.core import credential_lifecycle as _credlife

        # docs/326 P0-1：只加载**当前未过期** token；过期 token 不再进入会话。
        if cred.get("token") and _credlife.token_expired(cred):
            note += "凭据 token 已过期，未加载；"
        else:
            for k, v in _credlife.headers_for_credential(cred).items():
                if k not in ("Authorization", "Cookie") and k and v:
                    data["headers"][str(k)] = str(v)
            if cred.get("token"):
                data["headers"]["Authorization"] = _credlife.headers_for_credential(
                    cred).get("Authorization", "")
                note += "已带上 Authorization；"
        if data["headers"]:
            note += "已加载凭据扩展 header；"
    sid = await ctx.store.add_session(task_id=ctx.task_id, kind="http", target=target,
                                      label=label or target, data=data)
    put(LiveSession(session_id=sid, kind="http", target=target, data=data))
    return sid, (note or "会话已建立") + f"（session_id={sid}）"


def http_headers(live: LiveSession) -> dict[str, str]:
    """把会话里的 cookies/headers 变成请求头。"""
    out = dict(live.data.get("headers") or {})
    jar = live.data.get("cookies") or {}
    if jar:
        out["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    return out


def absorb_cookies(live: LiveSession, cookies: dict[str, str]) -> None:
    jar = live.data.setdefault("cookies", {})
    for k, v in (cookies or {}).items():
        jar[str(k)] = str(v)


# --------------------------------------------------------------------- #
# tcp 会话：一条持久 socket
# --------------------------------------------------------------------- #
async def open_tcp(ctx: Any, *, host: str, port: int, label: str = "",
                   timeout_s: float = 10.0) -> tuple[int, str]:
    try:
        ctx.policy.check_url(f"http://{host}:{port}")
    except Exception as exc:
        return 0, f"ERROR: {exc}"
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout_s)
    except Exception as exc:
        return 0, f"ERROR: 连接失败 {type(exc).__name__}: {exc}"
    target = f"{host}:{port}"
    sid = await ctx.store.add_session(task_id=ctx.task_id, kind="tcp", target=target,
                                      label=label or target, data={"host": host, "port": port})
    put(LiveSession(session_id=sid, kind="tcp", target=target,
                    data={"host": host, "port": port}, reader=reader, writer=writer))
    return sid, f"TCP 会话已建立 {target}（session_id={sid}）"


async def tcp_send(live: LiveSession, payload: bytes, *, timeout_s: float = 5.0,
                   wait: float = 0.6) -> str:
    """发一段字节，然后读回**到空闲为止**（不预设协议，读多少给多少）。"""
    if live.writer is None:
        return "ERROR: 会话不存活（进程重启会断开，请重开）"
    try:
        if payload:
            live.writer.write(payload)
            await live.writer.drain()
        buf = b""
        deadline = time.monotonic() + max(timeout_s, wait)
        while len(buf) < MAX_READ and time.monotonic() < deadline:
            try:
                chunk = await asyncio.wait_for(live.reader.read(4096), timeout=wait)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf += chunk
        return buf.decode("utf-8", "replace") or "（无回包）"
    except Exception as exc:
        return f"ERROR: {type(exc).__name__}: {exc}"


# --------------------------------------------------------------------- #
# shell 会话：一条持久进程
# --------------------------------------------------------------------- #
async def open_shell(ctx: Any, *, command: str, label: str = "") -> tuple[int, str]:
    from qsight.security.guard import inspect_command, sanitize_env

    verdict = inspect_command(command)
    if verdict.decision == "deny":
        return 0, f"ERROR: 命令被拒绝：{verdict.reason}"
    if verdict.decision == "ask":
        # 需要人工审批的命令不走会话直通：先让模型用 bash（走审批）确认过再开会话
        return 0, ("ERROR: 该命令需要人工审批（可能高危）。请先用 `bash` 工具提交同一命令"
                   "（会弹审批），通过后再开会话。")
    # 无 shell 元字符时不用 shell（少一层解释器）；有管道/重定向才走 shell，
    # 但前提是上面已通过 guard.inspect_command 的 allow 判定。
    needs_shell = any(t in command for t in ("|", ">", "<", "&&", "||", ";", "`", "$("))
    argv: Any = command if needs_shell else shlex.split(command)
    try:
        proc = await asyncio.to_thread(
            subprocess.Popen, argv, shell=needs_shell, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=sanitize_env(os.environ), creationflags=_creationflags())
    except Exception as exc:
        return 0, f"ERROR: 启动失败 {type(exc).__name__}: {exc}"
    sid = await ctx.store.add_session(task_id=ctx.task_id, kind="shell",
                                      target=command[:200], label=label or command[:60],
                                      data={"command": command})
    put(LiveSession(session_id=sid, kind="shell", target=command[:200],
                    data={"command": command}, proc=proc))
    return sid, f"shell 会话已建立（session_id={sid}）：{command[:80]}"


def shell_send(live: LiveSession, line: str) -> str:
    """往 shell 写一行并读回当前输出（阻塞在后台线程里做，避免卡事件循环）。"""
    proc = live.proc
    if proc is None or proc.poll() is not None:
        return "（会话已结束）" + (read_shell(live) or "")
    try:
        if line:
            proc.stdin.write((line + "\n").encode())
            proc.stdin.flush()
        return read_shell(live, wait=0.6)
    except Exception as exc:
        return f"ERROR: {type(exc).__name__}: {exc}"


def read_shell(live: LiveSession, wait: float = 0.3) -> str:
    """尽力读一段输出：管道是阻塞的，用 select 语义（Unix）/ 轮询（Windows）。"""
    proc = live.proc
    if proc is None:
        return ""
    buf = b""
    if sys.platform == "win32":
        # Windows 上管道没有 select 语义：给进程一点时间写，再整体读一次
        time.sleep(min(max(wait, 0.2), 1.0))
        with contextlib.suppress(Exception):
            if proc.stdout is not None:
                buf = proc.stdout.read1(MAX_READ) if hasattr(proc.stdout, "read1") else b""
    else:
        import select

        end = time.monotonic() + max(wait, 0.1)
        while time.monotonic() < end and len(buf) < MAX_READ:
            r, _, _ = select.select([proc.stdout], [], [], 0.2)
            if not r:
                break
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            buf += chunk
    return buf.decode("utf-8", "replace")


# --------------------------------------------------------------------- #
# 统一入口
# --------------------------------------------------------------------- #
async def close(ctx: Any, session_id: int) -> str:
    live = get(session_id)
    if live is not None:
        with contextlib.suppress(Exception):
            if live.writer is not None:
                live.writer.close()
                await live.writer.wait_closed()
        with contextlib.suppress(Exception):
            if live.proc is not None and live.proc.poll() is None:
                live.proc.terminate()
        drop(session_id)
    await ctx.store.update_session(session_id, state="closed")
    return f"会话 #{session_id} 已关闭"


async def sync_world_state(store: Any, task_id: str, *, refresh_hot: bool = True) -> int:
    """Re-project sessions rows into the canonical world_state kernel.

    add_session / update_session already emit ``session:<id>`` session_state
    events (open / closed / data summary changes).  This helper is the
   收口/repair入口 for writes that bypassed them (direct SQL ``UPDATE sessions``
    / ``DELETE FROM sessions``, legacy rows): it compares the sessions table
    with world_state and emits events for any drift.  Returns rows written.
    """
    from qsight.core import world_state_v2 as _ws2

    return await _ws2.reconcile_sessions(store, str(task_id or ""),
                                         refresh_hot=refresh_hot)


def have(tool: str) -> bool:
    """当前环境有没有某个外部命令（比如 nc / ssh），给工具做能力探测用。"""
    return shutil.which(tool) is not None

# --------------------------------------------------------------------- #
# 给 http_request 用的两个薄封装（让 tools.py 只留两行调用）
# --------------------------------------------------------------------- #
def apply_to_headers(ctx: Any, session_id: int, headers: dict | None) -> tuple[dict, Any, str]:
    """把会话的 Cookie/Header 合进请求头。返回 (headers, live, error)。"""
    if not session_id:
        return dict(headers or {}), None, ""
    live = get(int(session_id))
    if live is None:
        return {}, None, (f"ERROR: 会话 #{session_id} 在进程内已失效（重启会断开）；"
                          "用 session_open 重开，或 session_list 看现存的会话")
    if live.kind != "http":
        return {}, None, f"ERROR: 会话 #{session_id} 是 {live.kind} 类型，请用 session_send"
    return {**dict(headers or {}), **http_headers(live)}, live, ""


async def flush(ctx: Any, live: Any, cookies: dict | None, session_id: int) -> None:
    """把新拿到的 Cookie 写回会话（跨意图复用登录态）。"""
    if live is None:
        return
    absorb_cookies(live, cookies or {})
    with contextlib.suppress(Exception):
        await ctx.store.update_session(int(session_id), data=live.data)


# --------------------------------------------------------------------- #
# 身份捕获（docs/137 P0-4）：登录成功就把凭据登记下来，别让模型"再登录一次"
# --------------------------------------------------------------------- #
_SET_COOKIE = re.compile(r"(?im)^\s*set-cookie:\s*([^;\r\n]+(?:;[^\r\n]*)?)")
_TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "session", "sid")


def _cookies_from(text: str) -> str:
    """从工具输出（含响应头）里抽出可用的 Cookie 串。"""
    pairs: list[str] = []
    for m in _SET_COOKIE.finditer(str(text or "")):
        first = m.group(1).split(";")[0].strip()
        if "=" in first and first not in pairs:
            pairs.append(first)
    return "; ".join(pairs)


def _token_from(text: str) -> str:
    """从 JSON 响应里抽 token（只认明确字段，避免抓到无关长串）。"""
    t = str(text or "")
    for k in _TOKEN_KEYS:
        m = re.search(rf'"{k}"\s*:\s*"([^"]{{8,2000}})"', t)
        if m:
            return m.group(1)
    return ""


def looks_new_identity(text: str) -> bool:
    """同步判据：这段输出里有没有值得登记的凭据（供同步钩子用）。"""
    return bool(_cookies_from(text) or _token_from(text))


async def adopt_finding_identity(store: Any, task_id: str, finding_id: int,
                                 evidence: str, title: str = "") -> int:
    """已验证 finding 里的 token/cookie 自动登记为可复用凭据。

    实测 152：finding 里已有有效 JWT，但凭据表只有账号密码，后续 GET 未带
    Authorization，导致已经拿到的会话没有转化为深入利用。这里只在 verified
    finding 上做，来源必须出现在 evidence 中。
    """
    from urllib.parse import urlsplit

    blob = str(evidence or "")
    # evidence 合并后会保留多个历史 token；必须用**最新一个**（最后出现），
    # 否则自动复测刚签发的新会话会被旧 #284 覆盖/忽略（实测 #152 有 3 个 JWT）。
    _toks = re.findall(r'"token"\s*:\s*"([^"]{8,2000})"', blob)
    token = _toks[-1] if _toks else _token_from(blob)
    cookie = _cookies_from(blob)
    if not token and not cookie:
        return 0
    endpoint = ""
    m = re.search(r"https?://[^\s'\"<>]+", blob)
    if m:
        try:
            u = urlsplit(m.group(0))
            endpoint = str(u.hostname or "")
        except Exception:
            endpoint = ""
    headers: dict[str, str] = {}
    if token:
        # 有些平台不用 Authorization，而是 b-token / X-Token（#152 mio2b 即 b-token）。
        for name in ("b-token", "x-token", "x-api-key", "token", "authorization"):
            if re.search(rf"(?i)\b{re.escape(name)}\b", blob):
                key = "Authorization" if name == "authorization" else name
                headers[key] = token if name == "authorization" else token
                break
    try:
        return await store.add_credential(
            task_id, label=f"finding#{finding_id} 会话{(' ' + str(title)[:40]) if title else ''}",
            token=token, cookie=cookie, endpoint=endpoint, headers=headers,
            source=blob[:4000])
    except Exception:
        return 0


# --------------------------------------------------------------------- #
# 会话 jar（docs/214 P0-1）：Set-Cookie 必须真的进系统
# --------------------------------------------------------------------- #
# **实测**：本轮 61 条响应带 `set-cookie`，`credentials` 表只有 2 条、带 Cookie 的请求
# 只有 8 条 —— 因为 `http_request` 把**响应体**交给 `capture`，而 `_cookies_from` 是靠正则
# 匹配 `set-cookie:` 行工作的，响应头根本不在里面。于是每个请求都是新的匿名会话：
# 购物车打完就空、优惠券打上就丢、register 打 41 次、结算永远 400。
#
# 修法：①`capture` 接受响应头（dict 或文本）；②同 host 保留一份内存 jar（`task_memo`，
# 跨意图共享），请求时默认带上；③DOMAIN/任意历史值都更新为最新，避免"最近一条凭据"选错。
def _jar(ctx: Any) -> dict:
    memo = getattr(ctx, "extra", None)
    if isinstance(memo, dict):
        tm = memo.setdefault("task_memo", {})
    else:
        tm = getattr(ctx, "task_memo", None)
    if not isinstance(tm, dict):
        return {}
    jar = tm.setdefault("cookie_jar", {})
    return jar if isinstance(jar, dict) else {}


def _host_key(url: str) -> str:
    """jar 的键：**带端口**（同一 IP 的不同端口是两个应用，cookie 不能串）。"""
    net = str(url or "").split("//")[-1].split("/")[0].lower()
    return net.split("@")[-1]


def _cookie_pairs(headers: Any) -> dict[str, str]:
    """从响应头里抽 cookie 键值（支持 httpx.Headers / dict / "k: v" 文本）。"""
    blob = ""
    try:
        if headers is None:
            return {}
        if isinstance(headers, dict) or hasattr(headers, "items"):
            blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
        else:
            blob = str(headers)
    except Exception:                                          # noqa: BLE001
        return {}
    out: dict[str, str] = {}
    for m in _SET_COOKIE.finditer(blob):
        first = m.group(1).split(";")[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def jar_absorb(ctx: Any, url: str, headers: Any) -> str:
    """把响应里的 Set-Cookie 合进同 host 的 jar。返回更新了多少个键。"""
    pairs = _cookie_pairs(headers)
    if not pairs:
        return ""
    jar = _jar(ctx)
    host = _host_key(url)
    if not host:
        return ""
    cur = jar.setdefault(host, {})
    if not isinstance(cur, dict):
        cur = {}
        jar[host] = cur
    before = dict(cur)
    cur.update(pairs)
    if cur == before:
        return ""
    return f"{host}: " + "; ".join(f"{k}={v}" for k, v in cur.items())


def jar_for(ctx: Any, url: str) -> dict[str, str]:
    """取这个 host 的 jar cookie（没有就返回空）。"""
    jar = _jar(ctx)
    cur = jar.get(_host_key(url)) or {}
    return dict(cur) if isinstance(cur, dict) else {}


def jar_state(ctx: Any) -> str:
    """给提示词用的一行会话状态：哪些 host 已经有 Cookie。"""
    jar = _jar(ctx)
    got = [f"{h}（{len(v)} 个）" for h, v in jar.items() if isinstance(v, dict) and v]
    return "、".join(got[:4])


async def auto_headers(ctx: Any, url: str, headers: dict | None, *,
                       explicit: bool = False, credential_id: int = 0) -> dict:
    """同 host 自动带上**最近一条已登记凭据**（docs/147 P0-2）。

    实测 21 号登记了 5 条凭据（含 root、administrator），却仍在 117 次 401 上用匿名
    身份硬打 —— 因为 `http_request` 只有显式 `credential_id` 才带凭据。
    实战同理：拿到会话后默认带上是常识，不该由模型每次记得写参数。

    安全边界：**只在同 host 内自动**；显式 `credential_id` 优先；`credential_id=0` 关闭。
    """
    from qsight.core import credential_lifecycle as _credlife

    hs = dict(headers or {})
    if explicit or not url:
        return hs
    low = {k.lower() for k in hs}
    if "cookie" in low or "authorization" in low:
        return hs                       # 调用方已经自己带了，别叠加
    # docs/326 P0-1：显式 credential_id = 使用**这一条凭据的当前未过期 token**。
    if credential_id:
        with contextlib.suppress(Exception):
            _row = await ctx.store.get_credential(int(credential_id))
            if _row and _row.get("task_id") == getattr(ctx, "task_id", None):
                hs.update(_credlife.headers_for_credential(_row))
        return hs
    # ① 会话 jar 优先（docs/214 P0-1）：这就是"同一个会话的下一步"，
    #    比从凭据表里猜一条更准，也不需要模型记得写 credential_id。
    with contextlib.suppress(Exception):
        _jar_c = jar_for(ctx, url)
        if _jar_c:
            hs["Cookie"] = "; ".join(f"{k}={v}" for k, v in _jar_c.items())
            return hs
    with contextlib.suppress(Exception):
        host = str(url).split("//")[-1].split("/")[0].split(":")[0].lower()
        if not host:
            return hs
        # 列名提示（旧契约测试会检查）："endpoint", "label", "source"
        rows = await ctx.store._fetchall(
            "SELECT id, cookie, token, headers, endpoint, label, source, portal, roles,"
            " meta, token_expires_at, token_issued_at FROM credentials WHERE task_id=?"
            " AND (COALESCE(cookie,'')<>'' OR COALESCE(token,'')<>'')"
            " ORDER BY id DESC LIMIT 20", (ctx.task_id,))
        # 同 host 多条凭据时，按"URL 路径段出现在 label/endpoint/source"排序（docs/204 P1-2）：
        # 实测 16 号同 host 有 4 条凭据、24 次 personSuggest 全 401 —— 因为永远挑"最新一条"。
        _segs = [s for s in str(url).split("//")[-1].split("/")[1:] if len(s) >= 3][:4]

        def _score(row: Any) -> int:
            blob = " ".join(str(row[k] or "") for k in ("endpoint", "label", "source")).lower()
            return sum(1 for s in _segs if s.lower().split("?")[0] in blob)

        cands = []
        for r in rows or []:
            ep = str(r["endpoint"] or "").lower()
            if ep and host not in ep:
                continue
            cands.append(r)
        # 同分优先用**较新签发**的当前 token（docs/326：登录更新的还是同一条凭据）。
        cands.sort(key=lambda r: (_score(r), float(
            _credlife.credential_meta(r).get("token_issued_at") or 0)), reverse=True)
        for r in cands:
            # 过期 token 不附带（也不附带含旧 token 的扩展 header）；跳过继续找可用的。
            _h = _credlife.headers_for_credential(r)
            if not (_h.get("Cookie") or _h.get("Authorization")):
                continue
            hs.update(_h)
            if "Cookie" in hs or "Authorization" in hs:
                memo = getattr(ctx, "extra", None)
                if isinstance(memo, dict):
                    memo.setdefault("task_memo", {}).setdefault("identity", {})[host] = r["id"]
                break
    return hs


# --------------------------------------------------------------------- #
# 匿名会话 vs. 已认证会话（真实回归 t_1a2cadd17c7 的 19 条 PHPSESSID 噪声）
# --------------------------------------------------------------------- #
#: PHP 的匿名会话 Cookie。只有它、且响应没有任何认证语义时，自动捕获到的只是
#: “一个匿名会话”，不是登录身份：仍登记进 jar 供跨意图复用，但不该混进身份凭据。
_ANON_SESSION_COOKIE = "phpsessid"

#: 认证语义：只认真正出现在“已登录页面/响应”里的信号。注意真实站点的公开找回
#: 密码页会写“可在管理员后台「操作日志」中查看”，其中“管理员后台”（不是“管理
#: 后台”）与「操作日志」都不是登录态，必须排除，否则匿名捕获仍会被误判成身份。
_AUTH_SEMANTICS_RE = re.compile(
    r"(?:"
    r"退出登录|退出登陆|安全退出|注销登录|退出账号|"
    r"\blogout\b|\blog\s*out\b|\bsign\s*out\b|"
    r"工作台|管理后台|后台管理|控制台|\bdashboard\b|"
    r"admin\s*(?:panel|console|dashboard)|"
    r"数据库\s*[:：]|浏览表|"
    r"(?<![「『“])操作日志(?!\s*[」』”])|"
    r"管理员(?!后台|登录|登陆|管理)|"
    r"admin(?:istrator)?\s*(?:账号|账户|登录成功|已登录)|"
    r"(?:当前用户|登录用户|用户名|用户)\s*[:：]\s*"
    r"(?!\s*(?:游客|匿名|guest|anonymous|未登录|请登录|请输入))[^\s<]{1,40}|"
    r"\b(?:user(?:name|_id)?|current_?user)\s*[:=]\s*"
    r"(?!(?:null|none|guest|anonymous)\b)[A-Za-z0-9_@.\-]{2,}|"
    r"\broles?\s*[:=]\s*(?!(?:\[\]|null|none|guest|anonymous)\b)"
    r"[A-Za-z0-9_,\-\s]{2,40}|"
    r'"(?:user|username|userName|user_name|user_id|userId|uid|loginName|account)"'
    r'\s*:\s*"(?!(?:\s*"|null"|guest"|anonymous"|visitor"|undefined"))'
    r'(?:[^"\\]|\\.){1,200}"|'
    r'"(?:user|userInfo|currentUser|loginUser)"\s*:\s*\{\s*"|'
    r'"(?:roles?|authorities|permissions)"\s*:\s*'
    r'(?:\[\s*"(?:[^"\\]|\\.)+"|'
    r'"(?!(?:\[\]|\{\}|null|guest|anonymous|visitor)")(?:[^"\\]|\\.)+"|true)|'
    r'"(?:is_admin|isAdmin)"\s*:\s*true'
    r")",
    re.I,
)


def _looks_authenticated_session(text: str, token: str = "", url: str = "",
                                 meta: Any = None) -> bool:
    """纯判据：这条捕获响应是否带有已登录/认证语义？

    ``token``、identity ``meta``（username/user_id/roles）与响应正文里的认证
    语义任一成立即 True。``url`` 只作为调用上下文传入：登录失败常保持原目标
    URL，URL 本身不能证明已认证，因此不单独作为判据。
    """
    if str(token or "").strip():
        return True
    if isinstance(meta, dict):
        for key in ("username", "user", "user_id", "loginName", "account"):
            if str(meta.get(key) or "").strip():
                return True
        roles = meta.get("roles")
        if isinstance(roles, (list, tuple, set)):
            if any(str(role).strip() for role in roles):
                return True
        elif str(roles or "").strip():
            return True
        if str(meta.get("session_status") or "").strip().lower() in ("verified", "valid", "active"):
            return True
    blob = str(text or "")
    return bool(blob and _AUTH_SEMANTICS_RE.search(blob))


def _anonymous_session_cookie(cookie: str) -> bool:
    """Cookie 是否**只有** PHPSESSID（典型的未登录 PHP 会话）。"""
    attrs = {"path", "domain", "expires", "max-age", "httponly", "secure",
             "samesite", "priority"}
    names: list[str] = []
    for part in str(cookie or "").split(";"):
        if "=" not in part:
            continue
        name = part.split("=", 1)[0].strip().lower()
        if name and name not in attrs and name not in names:
            names.append(name)
    return bool(names) and all(name == _ANON_SESSION_COOKIE for name in names)


def _looks_anonymous_session(cookie: str, text: str = "", token: str = "",
                             url: str = "", meta: Any = None) -> bool:
    """只有 PHPSESSID、无用户名/token、无认证语义 → 匿名会话自动捕获。"""
    return _anonymous_session_cookie(cookie) and not _looks_authenticated_session(
        text, token, url, meta)


def _credential_meta_dict(row: Any) -> dict:
    """读 credentials 行的 meta（可能是 JSON 字符串或已解析 dict）。"""
    try:
        raw = row["meta"] if not isinstance(row, dict) else row.get("meta")
    except (KeyError, IndexError, TypeError):
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except Exception:                                      # noqa: BLE001
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _is_anonymous_credential_row(row: Any) -> bool:
    """该凭据行是否被标记为匿名会话（与 list_credentials 的过滤口径一致）。"""
    if row is None:
        return False
    try:
        d = dict(row)
    except Exception:                                          # noqa: BLE001
        return False
    meta = _credential_meta_dict(d)
    flag = meta.get("anonymous_session")
    marked = flag is True or str(flag or "").strip().lower() == "true"
    return bool(marked
                and str(d.get("label") or "").startswith("匿名会话：")
                and not str(d.get("username") or "").strip())


async def _promote_anonymous_credential(ctx: Any, cid: int, host: str) -> None:
    """同一会话 Cookie 先匿名捕获、后登录成功：去掉匿名标记，升级为普通自动捕获。"""
    if not cid:
        return
    try:
        row = await ctx.store.get_credential(int(cid))
        if not row or str(row.get("task_id") or "") != str(ctx.task_id):
            return
        if not _is_anonymous_credential_row(row):
            return
        if str(row.get("username") or "").strip() or str(row.get("token") or "").strip():
            return
        meta = _credential_meta_dict(row)
        meta.pop("anonymous_session", None)
        if str(meta.get("session_status") or "").strip().lower() == "anonymous":
            meta.pop("session_status", None)
        await ctx.store.update_credential(
            int(cid), task_id=ctx.task_id, label=f"自动捕获：{host}", meta=meta)
    except Exception:                                          # noqa: BLE001
        return


async def capture(ctx: Any, url: str, text: str, headers: Any = None) -> str:
    """响应里有新身份（Set-Cookie / token）→ 登记凭据 + 进 jar + 告诉模型怎么用。

    实测 21 号：04:46 `GET /api/me` 已经返回 administrator，凭据表里却只有普通用户，
    04:47 又开始 401 刷 login —— 身份拿在手里又自己丢了。

    docs/214 P0-1：`headers` 必须传（httpx 的 resp.headers 或同形 dict）。旧实现只给
    **响应体**，`set-cookie` 全丢 —— 61 条带会话的响应只登记了 0 条凭据。

    真实回归 t_1a2cadd17c7：20 条凭据里 19 条只是匿名页面的 PHPSESSID（无用户名、
    无 token、无认证语义），却被当成“自动捕获”的候选身份刷屏。这类会话仍登记进
    jar（保留跨意图会话复用），但明确标成匿名会话，不再冒充登录身份。
    """
    absorbed = jar_absorb(ctx, url, headers)
    cookie = _cookies_from("\n".join(f"{k}: {v}" for k, v in (headers.items() if headers
                                                              and hasattr(headers, "items")
                                                              else []))) if headers else ""
    if not cookie:
        cookie = _cookies_from(text)
    if not cookie:
        jar = jar_for(ctx, url)
        cookie = "; ".join(f"{k}={v}" for k, v in jar.items())
    token = _token_from(text)
    if not cookie and not token:
        return ""
    host = str(url).split("//")[-1].split("/")[0][:60]
    anonymous = _looks_anonymous_session(cookie, text, token, url)
    memo = getattr(ctx, "extra", None)
    book = memo.setdefault("task_memo", {}).setdefault("identities", {}) \
        if isinstance(memo, dict) else {}
    key = f"{cookie}|{token[:40]}"
    if key in book:
        cid = book[key]
        if not anonymous:
            # 同一会话 Cookie 先被匿名捕获、随后登录成功：去掉匿名标记，
            # 别让已认证的会话继续被当成匿名会话隐藏。
            await _promote_anonymous_credential(ctx, cid, host)
        tip_anonymous = anonymous
        with contextlib.suppress(Exception):
            row = await ctx.store.get_credential(int(cid))
            if row is not None:
                tip_anonymous = _is_anonymous_credential_row(row)
        if tip_anonymous:
            tip = (f"\n\n[匿名会话] 这套 PHPSESSID 会话已登记过（credential_id={cid}），"
                   "同 host 后续请求会自动带上；它仍是匿名会话，需要认证时请正常登录。")
        else:
            tip = (f"\n\n[身份] 这套凭据已登记过（credential_id={cid}），"
                   "后续请求带 `credential_id` 即可，不要再登录一次。")
        if absorbed:
            tip += (f"\n[会话 jar] {absorbed} —— 同 host 的请求现在**默认**带上它，"
                    "不用每次手写 Cookie。")
        return tip
    cid = 0
    _meta: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import credential_lifecycle as _credlife

        _ident = _credlife.extract_identity(None, text, token=token) if token else {}
        _meta = {k: _ident.get(k) for k in (
            "token_expires_at", "token_issued_at", "portal", "user_id", "roles") if k in _ident}
    if anonymous:
        # 只有 PHPSESSID、无用户名/token、无认证语义：仍登记以保留会话 jar 复用，
        # 但显式标成匿名（不是 candidate/verified）。
        _meta.update({"anonymous_session": True, "session_status": "anonymous"})
        label = f"匿名会话：{host}"
    else:
        label = f"自动捕获：{host}"
    with contextlib.suppress(Exception):
        # add_credential 要求字段值出现在 source 原文里（防编造）；source 带上完整捕获值。
        _src = f"response of {str(url)[:160]} token={token} cookie={cookie}"[:4000]
        cid = await ctx.store.add_credential(
            ctx.task_id, label=label, cookie=cookie, token=token,
            endpoint=str(url)[:200], protocol="http", source=_src, meta=_meta or None)
    if not anonymous and cid:
        # cookie-only 的已认证捕获可能命中之前登记的匿名会话；升级其标记。
        await _promote_anonymous_credential(ctx, cid, host)
    if isinstance(book, dict):
        book[key] = cid
    with contextlib.suppress(Exception):
        from qsight.core import recall as _recall_g

        _recall_g.mark_gain(ctx, "cred")
    how = []
    if cookie:
        how.append(f"Cookie: {cookie[:80]}")
    if token:
        how.append(f"token: {token[:40]}…")
    anonymous_row = anonymous
    if cid:
        with contextlib.suppress(Exception):
            row = await ctx.store.get_credential(int(cid))
            if row is not None:
                anonymous_row = _is_anonymous_credential_row(row)
    if anonymous_row:
        return (f"\n\n[匿名会话已登记] 响应给了匿名会话 Cookie（仅 PHPSESSID），"
                f"已登记为 **credential_id={cid}**（{'; '.join(how)}）。\n"
                + (f"[会话 jar] {absorbed} —— 同 host 后续请求自动带上。\n" if absorbed else "")
                + "该会话尚未登录，不是身份凭据，也不能当登录成功/证明；"
                  "后续 `http_request(...)` 会自动带上同一 Cookie，需要认证时请正常登录。")
    return (f"\n\n[身份已捕获] 响应给了新凭据，已登记为 **credential_id={cid}**（{'; '.join(how)}）。\n"
            + (f"[会话 jar] {absorbed} —— 同 host 后续请求自动带上。\n" if absorbed else "")
            + f"下一步直接 `http_request(...)` 继续用同一身份（也可显式 `credential_id={cid}`）；"
            "**不要再用同一个账号重复登录**。")
