"""Real intranet / AD / lateral execution primitives.

Adds the missing executable leg after foothold discovery:
  * ssh_exec   — real SSH command execution (paramiko, key or password)
  * winrm_exec — WinRM command execution (pywinrm if present, else Windows winrs)
  * ad_enum    — LDAP directory enumeration with AS-REP / Kerberoast / adminCount hints

Every target passes scope + egress + safety checks; destructive commands are
blocked in read-only mode.  Successful execution writes a capability fact so
the foothold/world model can move from "foothold" to "lateral".
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class SshExecArgs(BaseModel):
    host: str = Field(description="目标主机（必须在 scope 内）")
    port: int = Field(default=22, ge=1, le=65535)
    user: str = Field(default="", description="SSH 用户")
    password: str = Field(default="", description="SSH 密码（与 key_path 二选一）")
    key_path: str = Field(default="", description="工作区内私钥路径；空则用密码")
    command: str = Field(description="要执行的命令（建议最小只读命令）")
    timeout_s: int = Field(default=35, ge=5, le=120)


class WinrmExecArgs(BaseModel):
    host: str = Field(description="目标主机（必须在 scope 内）")
    port: int = Field(default=5985, ge=1, le=65535)
    user: str = Field(description="Windows 用户名")
    password: str = Field(default="", description="密码")
    domain: str = Field(default="", description="域；可空")
    command: str = Field(description="要执行的命令")
    timeout_s: int = Field(default=35, ge=5, le=120)


class AdEnumArgs(BaseModel):
    host: str = Field(description="域控 / LDAP 主机")
    port: int = Field(default=389, ge=1, le=65535)
    base: str = Field(default="", description="Base DN；空则自动从 RootDSE 读取")
    user: str = Field(default="", description="UPN 或 DOMAIN\\user；空 = 匿名绑定")
    password: str = Field(default="")
    limit: int = Field(default=80, ge=5, le=500)


async def _preflight(ctx: Any, host: str, port: int, command: str = "") -> str:
    from qsight.core.toolkit import _egress_gate_error, _guard
    err = _guard(ctx, host, port)
    if err:
        return err
    try:
        deny = await _egress_gate_error(ctx, host, port=port)
        if deny:
            return "ERROR: " + deny
    except Exception:
        pass
    from qsight.core import safety as _safety
    if await _safety.is_read_only(ctx.store, ctx.task_id) and _safety.destructive_shell(command or ""):
        return "ERROR: 只读安全模式，禁止远程破坏性/写入命令；先用 id/whoami/ls/cat 取证。"
    with contextlib.suppress(Exception):
        from qsight.security import guard as _g
        v = _g.inspect_command(command or "")
        if getattr(v, "decision", "allow") == "deny":
            return "ERROR: " + str(getattr(v, "note", "命令被守卫拒绝"))
        if getattr(v, "decision", "allow") == "ask":
            return "ERROR: 命令需要人工审批；请改用只读命令，或先 request_tool_approval。"
    return ""


async def _record_exec(ctx: Any, host: str, port: int, tool: str, ok: bool,
                       user: str, command: str, output: str) -> None:
    with contextlib.suppress(Exception):
        await ctx.store.add_activity(
            ctx.task_id, int(ctx.intent_id or 0), 0, "system", f"{tool} 远程执行",
            f"{user or 'anonymous'}@{host}:{port} → {'成功' if ok else '失败'}；"
            f"cmd={command[:120]}；out={output[:300]}", kind="system")
    if not ok:
        return
    with contextlib.suppress(Exception):
        summary = f"{tool} 远程命令执行成功：{user or 'anonymous'}@{host}:{port}"
        fid = await ctx.store.record_fact(
            ctx.task_id, int(ctx.intent_id or 0), summary,
            f"command={command[:300]}\noutput={output[:1000]}", [])
        node = await ctx.store.get_node(fid) or {}
        payload = dict(node.get("payload") or {})
        _is_ad = tool == "ad_enum"
        payload.update({
            "subtype": "capability", "status": "held", "holder": user or "agent",
            "verb": "enumerate_ad" if _is_ad else "execute_command",
            "object": f"{host}:{port}",
            "precondition": "valid credential + reachable service",
            "evidence": output[:600], "confidence": "observed", "verified": True,
            "kind": "ad_enum" if _is_ad else "lateral_exec", "host": host, "port": port, "tool": tool,
        })
        await ctx.store.update_node(fid, payload=payload)


async def ssh_exec(ctx: Any, host: str = "", port: int = 22, user: str = "",
                   password: str = "", key_path: str = "", command: str = "",
                   timeout_s: int = 35) -> str:
    """Real SSH command execution with scope/egress/safety checks."""
    t0 = time.monotonic()
    if not host or not command:
        return "ERROR: 需要 host 和 command"
    err = await _preflight(ctx, host, int(port), command)
    if err:
        return err
    try:
        import paramiko
    except Exception:
        return "ERROR: 缺 paramiko；安装 `pip install paramiko` 或改用 ssh_exec 依赖组。"
    key_file = ""
    if key_path:
        with contextlib.suppress(Exception):
            from qsight.core.toolkit import _safe_path
            key_file = str(_safe_path(ctx, key_path))
        if not key_file or not Path(key_file).is_file():
            return f"ERROR: key_path 不存在或越界: {key_path}"
    def _run() -> tuple[int, str, str]:
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            cli.connect(host, port=int(port), username=user, password=password or None,
                        key_filename=key_file or None, timeout=min(float(timeout_s), 20),
                        banner_timeout=min(float(timeout_s), 20),
                        auth_timeout=min(float(timeout_s), 20), look_for_keys=not bool(key_file),
                        allow_agent=False)
            _in, out, err = cli.exec_command(command, timeout=float(timeout_s))
            so = out.read(32000).decode("utf-8", "replace")
            se = err.read(12000).decode("utf-8", "replace")
            rc = out.channel.recv_exit_status()
            return int(rc), so, se
        finally:
            with contextlib.suppress(Exception):
                cli.close()
    try:
        rc, so, se = await asyncio.wait_for(asyncio.to_thread(_run), timeout=float(timeout_s) + 5)
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"[:240]
        await _record_exec(ctx, host, int(port), "ssh_exec", False, user, command, msg)
        return f"SSH {user}@{host}:{port} 失败：{msg}"
    out = (f"SSH {user}@{host}:{port} exit={rc}\n--- stdout ---\n{so[:12000]}"
           + (f"\n--- stderr ---\n{se[:4000]}" if se else ""))
    await _record_exec(ctx, host, int(port), "ssh_exec", True, user, command, so[:2000] or se[:1000])
    return out


async def winrm_exec(ctx: Any, host: str = "", port: int = 5985, user: str = "",
                     password: str = "", domain: str = "", command: str = "",
                     timeout_s: int = 35) -> str:
    """WinRM remote command execution (pywinrm preferred, else Windows winrs)."""
    t0 = time.monotonic()
    if not host or not user or not command:
        return "ERROR: 需要 host / user / command"
    err = await _preflight(ctx, host, int(port), command)
    if err:
        return err
    full_user = f"{domain}\\{user}" if domain and "\\" not in user and "@" not in user else user
    out_text = ""
    try:
        import winrm  # type: ignore
        proto = "https" if int(port) == 5986 else "http"
        s = winrm.Session(f"{proto}://{host}:{port}/wsman", auth=(full_user, password),
                          transport="ntlm")
        r = await asyncio.wait_for(asyncio.to_thread(s.run_cmd, command), timeout=float(timeout_s) + 5)
        out_text = (f"WinRM {full_user}@{host}:{port} exit={r.status_code}\n"
                    f"--- stdout ---\n{r.std_out.decode('utf-8', 'replace')[:12000]}"
                    + (f"\n--- stderr ---\n{r.std_err.decode('utf-8', 'replace')[:4000]}" if r.std_err else ""))
        rc = int(r.status_code)
    except ImportError:
        winrs = shutil.which("winrs")
        if not winrs:
            return ("ERROR: 未安装 pywinrm，且本机没有 winrs（Windows）。"
                    "请 `pip install pywinrm`，或用 ssh_exec / smb_enum。")
        cmd = [winrs, f"-r:http://{host}:{port}/wsman", f"-u:{full_user}",
               f"-p:{password}", command]
        p = await asyncio.to_thread(
            __import__("subprocess").run, cmd, capture_output=True, timeout=float(timeout_s) + 5)
        rc = int(p.returncode or 0)
        out_text = (f"WinRM(winrs) {full_user}@{host}:{port} exit={rc}\n"
                    + p.stdout.decode("utf-8", "replace")[:12000]
                    + (f"\n--- stderr ---\n{p.stderr.decode('utf-8', 'replace')[:4000]}" if p.stderr else ""))
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"[:240]
        await _record_exec(ctx, host, int(port), "winrm_exec", False, full_user, command, msg)
        return f"WinRM {full_user}@{host}:{port} 失败：{msg}"
    await _record_exec(ctx, host, int(port), "winrm_exec", rc == 0, full_user, command, out_text[:2000])
    return out_text


async def ad_enum(ctx: Any, host: str = "", port: int = 389, base: str = "",
                  user: str = "", password: str = "", limit: int = 80) -> str:
    """AD/LDAP enumeration: domain info, users, groups, SPN/AS-REP/admin hints."""
    t0 = time.monotonic()
    if not host:
        return "ERROR: 需要 host"
    err = await _preflight(ctx, host, int(port), "")
    if err:
        return err
    try:
        from ldap3 import ALL, Connection, Server
    except Exception:
        return "ERROR: 缺 ldap3；安装 `pip install ldap3` 或 AD 依赖组。"
    def _run() -> list[str]:
        out: list[str] = [f"AD / LDAP {host}:{port}" + (f"（{user}）" if user else "（匿名绑定）")]
        server = Server(host, port=int(port), get_info=ALL, connect_timeout=8)
        conn = Connection(server, user=user or None, password=password or None,
                          auto_bind=True, receive_timeout=15)
        try:
            info = server.info
            base_dn = base or ""
            with contextlib.suppress(Exception):
                other = getattr(info, "other", {}) or {}
                ctxs = list(other.get("namingContexts") or [])
                dns = list(other.get("dnsHostName") or [])
                out.append("namingContexts：" + ("、".join(ctxs[:7]) or "-"))
                if dns:
                    out.append("dnsHostName：" + "、".join(str(x) for x in dns[:3]))
                base_dn = base_dn or (ctxs[0] if ctxs else "")
                out.append("RootDSE 可用：" + str(bool(ctxs)))
            if not base_dn:
                out.append("没有 base DN；请显式传 base")
                return out
            queries = [
                ("users", "(objectClass=user)", "sAMAccountName,displayName,servicePrincipalName,adminCount,userAccountControl,memberOf,description", 60),
                ("groups", "(objectClass=group)", "cn,member,description", 40),
                ("computers", "(objectClass=computer)", "cn,dNSHostName,operatingSystem", 40),
            ]
            for label, flt, attrs, lim in queries:
                with contextlib.suppress(Exception):
                    ok = conn.search(base_dn, flt, attributes=attrs.split(","), size_limit=int(limit or 80))
                    entries = list(conn.entries)
                    out.append(f"{label}: {len(entries)} 条")
                    asrep, kerb, admins = [], [], []
                    for e in entries[: min(int(limit or 80), 25)]:
                        d = e.entry_attributes_as_dict
                        def _v(k: str) -> list[str]:
                            x = d.get(k) or []
                            return [str(i) for i in (x if isinstance(x, list) else [x])]
                        sam = _v("sAMAccountName") or _v("cn") or [str(getattr(e, "entry_dn", ""))]
                        spn = _v("servicePrincipalName")
                        uac = _v("userAccountControl")
                        if spn:
                            kerb.append(sam[0])
                        if uac and any((int(x) & 0x400000) for x in uac if x.isdigit()):
                            asrep.append(sam[0])
                        if _v("adminCount") and _v("adminCount")[0] == "1":
                            admins.append(sam[0])
                        out.append(f"  - {sam[0]}  " + json.dumps(
                            {k: v for k, v in d.items() if v and k in ("displayName", "servicePrincipalName", "adminCount", "userAccountControl", "description")},
                            ensure_ascii=False, default=str)[:220])
                    if asrep:
                        out.append("  [AS-REP 候选 DONT_REQ_PREAUTH] " + "、".join(asrep[:15]))
                    if kerb:
                        out.append("  [Kerberoast SPN 候选] " + "、".join(kerb[:15]))
                    if admins:
                        out.append("  [adminCount=1] " + "、".join(admins[:15]))
            out.append("提示：枚举到候选不等于攻击成功；继续验证凭据/票据并记录证据。")
            return out
        finally:
            with contextlib.suppress(Exception):
                conn.unbind()
    try:
        lines = await asyncio.wait_for(asyncio.to_thread(_run), timeout=45)
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"[:240]
        await _record_exec(ctx, host, int(port), "ad_enum", False, user, "ldap", msg)
        return f"AD/LDAP {host}:{port} 失败：{msg}"
    txt = "\n".join(lines)
    await _record_exec(ctx, host, int(port), "ad_enum", True, user, "ldap enum", txt[:2000])
    return txt


__all__ = ["SshExecArgs", "WinrmExecArgs", "AdEnumArgs", "ssh_exec", "winrm_exec", "ad_enum"]
