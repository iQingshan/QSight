"""Autonomous foothold / intranet campaign projection.

QSight's operator story is not "a scanner": it is an autonomous red-team
operator that goes from external entry points to a foothold, credentials,
pivots and internal lateral movement.  This module projects the world model
into that campaign view and proposes *next moves* (LLM decides, not a script).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

_PRIVATE_RE = re.compile(r"^(10\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|::1|fc|fd)", re.I)


def _host(u: str) -> str:
    u = str(u or "")
    if "//" not in u:
        u = "http://" + u
    try:
        return (urlsplit(u).hostname or "").lower()
    except Exception:
        return ""


def _private(host: str) -> bool:
    h = str(host or "").strip("[]").lower()
    if not h:
        return False
    if h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
        return True
    if _PRIVATE_RE.match(h):
        return True
    try:
        return ipaddress.ip_address(h).is_private
    except Exception:
        return False


def build(world: dict[str, Any]) -> dict[str, Any]:
    caps = [c for c in (world.get("capabilities") or []) if isinstance(c, dict)]
    kinds = {str(c.get("kind") or "") for c in caps}
    entities = world.get("entities") or {}
    authz = world.get("authorization") or {}
    task = world.get("task") or {}
    scope = [str(x) for x in (task.get("scope") or []) if x]
    scope_hosts = {_host(x) for x in scope if _host(x)}
    assets_hosts = {str(h).lower() for h in (entities.get("hosts") or []) if h}
    internal_hosts = sorted(h for h in assets_hosts if h not in scope_hosts)
    private_hosts = sorted(h for h in assets_hosts if _private(h))
    creds = list(entities.get("credentials") or [])
    identities = authz.get("identities") or []
    authenticated = int((authz.get("summary") or {}).get("authenticated") or 0)
    verified_caps = [c for c in caps if c.get("verified") or c.get("impact_proven")]
    cap_kinds_verified = {str(c.get("kind") or "") for c in verified_caps}
    rce = bool(kinds & {"command_execution", "rce"})
    rce_verified = bool(cap_kinds_verified & {"command_execution", "rce"})
    lateral_exec = bool(kinds & {"lateral_exec"})
    lateral_exec_verified = bool(cap_kinds_verified & {"lateral_exec"})
    ad_enum_done = bool(kinds & {"ad_enum"})
    ssrf = "ssrf" in kinds
    file_read = "file_read" in kinds
    identity_primitive = bool(kinds & {"identity_access", "credential", "session_reuse"})
    impact = int((world.get("metrics") or {}).get("impact_proven") or 0)

    stages = [
        {"key": "recon", "label": "外部侦察与入口建模", "done": bool(entities.get("endpoints"))},
        {"key": "initial", "label": "初始入口/原语", "done": bool(rce or ssrf or identity_primitive or file_read)},
        {"key": "foothold", "label": "主机立足 / 命令执行", "done": bool(rce_verified or impact and rce)},
        {"key": "credential", "label": "凭据/会话获取", "done": bool(creds or authenticated)},
        {"key": "pivot", "label": "内网可达 / 代理", "done": bool(ssrf or internal_hosts)},
        {"key": "lateral", "label": "内网横向", "done": bool(lateral_exec_verified or (internal_hosts and (creds or authenticated) and (rce_verified or ssrf)))},
        {"key": "objective", "label": "目标数据/影响交付", "done": bool(impact)},
    ]
    order = ["recon", "initial", "foothold", "credential", "pivot", "lateral", "objective"]
    done_keys = {s["key"] for s in stages if s["done"]}
    current = "recon"
    for k in order:
        if k in done_keys:
            current = k
    stage_idx = order.index(current)

    entrypoints = []
    for c in caps:
        if str(c.get("kind") or "") in ("command_execution", "rce", "ssrf", "file_read",
                                        "file_listing", "identity_access", "credential",
                                        "sql_injection"):
            entrypoints.append({
                "id": c.get("id"), "kind": c.get("kind"), "label": c.get("label"),
                "finding_id": c.get("finding_id"), "verified": bool(c.get("verified")),
                "impact_proven": bool(c.get("impact_proven")),
                "effects": c.get("effects") or [],
            })
    entrypoints = entrypoints[:20]
    footholds = []
    if rce_verified:
        footholds.append({"kind": "host_exec", "label": "已获得命令执行 / 主机立足原语",
                          "evidence": [c.get("finding_id") for c in verified_caps if c.get("kind") in ("command_execution", "rce")]})
    if lateral_exec_verified:
        footholds.append({"kind": "host_exec", "label": "已通过 SSH/WinRM 取得内网主机远程执行",
                          "evidence": []})
    if ad_enum_done:
        footholds.append({"kind": "ad_enum", "label": "已枚举 AD/LDAP 域对象/SPN/AS-REP 候选",
                          "evidence": []})
    if authenticated or creds:
        footholds.append({"kind": "identity", "label": f"已掌握凭据/身份：{len(creds)} 凭据，{authenticated} 已认证身份",
                          "evidence": []})
    if ssrf:
        footholds.append({"kind": "pivot", "label": "存在 SSRF / 内网请求原语（可作内网跳板）", "evidence": []})
    if file_read:
        footholds.append({"kind": "file_access", "label": "存在文件读取/目录枚举原语（配置、凭据、源码）", "evidence": []})

    next_moves: list[dict[str, Any]] = []
    def move(stage: str, action: str, why: str, tools: list[str], priority: int) -> None:
        if len(next_moves) < 8:
            next_moves.append({"id": f"F{len(next_moves) + 1}", "stage": stage, "action": action,
                               "why": why, "suggested_tools": tools, "priority": priority})
    if rce and not rce_verified:
        move("foothold", "验证命令执行并落地主机立足：拿到命令回显/写 webshell 后读取 hostname、id、uname、env、/etc/hosts",
             "已看到命令执行原语，但还没形成可复用的 host foothold", ["run_authz_experiment", "bash", "http_request"], 99)
    if rce_verified and not creds:
        move("credential", "在已立足主机读取配置/环境/历史/密钥（应用配置、.env、DB 配置、SSH key），把凭据/会话写回世界模型",
             "有命令执行立足点，下一步应把主机访问转成凭据/身份能力", ["bash", "http_request", "record_credential"], 98)
    if ssrf:
        move("pivot", "用 SSRF 探测内网：先读元数据/本机服务，再对私网 IP 的常见管理端口做最小发现；标记 internal_hosts",
             "SSRF 是进入内网的跳板，当前缺少内网主机/服务图谱", ["http_request", "probe_many", "tcp_probe", "port_scan"], 97)
    if creds and not lateral_exec_verified:
        move("lateral", "复用凭据做真实横向：SSH/WinRM 登录内网主机执行只读命令（id/whoami/hostname）；"
             "成功后把主机执行能力与凭据写回；同步用 smb_enum/port_scan 发现域控", 
             "已有凭据但尚未形成内网横向立足点", ["ssh_exec", "winrm_exec", "smb_enum", "ldap_search", "port_scan"], 96)
    if ad_enum_done and not impact:
        move("ad", "AD 域控接管推进：对枚举出的 SPN/AS-REP/adminCount 候选做凭据与 Kerberos 验证，"
             "确认域控可达后用已获取域凭据 WinRM/SMB 横向到域控；记录管理员会话/域权限证据",
             "已枚举 AD 对象，下一步把枚举转成域控/域管权限", ["ad_enum", "winrm_exec", "ssh_exec", "smb_enum", "hash_crack"], 93)
    if (creds or authenticated) and rce_verified and not impact:
        move("objective", "用主机执行+凭据证明真实影响：读取目标数据/配置/其他主机；把影响证据回写 finding",
             "已有 host foothold + identity，下一步应交付 impact-proven", ["bash", "http_request", "verify_http"], 95)
    if internal_hosts and not impact:
        move("lateral", f"对 {len(internal_hosts)} 个内部主机做服务识别与凭据复用，优先管理面/数据库/域控；记录可达路径",
             "已发现内网主机，需要把可达性变成真实横向证据", ["tcp_probe", "port_scan", "http_request", "identity_action"], 94)
    if not (rce or ssrf or identity_primitive or file_read):
        move("initial", "先完成低噪声入口/JS/源码/API 建模，寻找第一枚可用原语；不要开局大字典",
             "尚无初始入口/原语", ["harvest_frontend", "discover_endpoints", "recon_fusion", "http_request"], 80)
    if impact and not next_moves:
        move("objective", "已有 impact-proven：聚合根因簇，补齐证据与受影响对象，输出可交付结论/缺口",
             "目标影响已证明，进入收口", ["report_finding", "verify_finding"], 70)

    return {
        "schema": 1,
        "stage": current, "stage_label": next((s["label"] for s in stages if s["key"] == current), current),
        "progress": int(round(100 * (stage_idx + 1) / len(order))),
        "stages": stages,
        "footholds": footholds,
        "entrypoints": entrypoints,
        "internal_hosts": internal_hosts[:40],
        "private_hosts": private_hosts[:40],
        "identities": [{"label": i.get("label"), "privileged": i.get("privileged"),
                        "has_session": i.get("has_session")} for i in identities[:10]],
        "next_moves": next_moves,
        "note": "自主打点/内网推进建议由世界模型缺口生成，LLM 决定具体动作；不是固定 chain。",
    }


__all__ = ["build"]
