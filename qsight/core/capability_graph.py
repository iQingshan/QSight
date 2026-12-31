"""LLM-led capability/effect graph for campaign planning.

The graph describes *what effects are available* and *what preconditions they
need*; it deliberately does NOT encode fixed exploit chains.  The LLM is asked
to reason backwards from the campaign objective and compose capabilities
itself.  Existing chain templates are examples/skills, never hard gates.
"""

from __future__ import annotations

import re
from typing import Any


def _has(text: str, pattern: str) -> bool:
    return bool(re.search(pattern, text, re.I))


def derive_capabilities(findings: list[dict[str, Any]],
                        credentials: list[dict[str, Any]],
                        facts: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Turn verified/finding observations into effect-style capabilities."""
    caps: list[dict[str, Any]] = [{
        "id": "web_request", "kind": "network", "label": "HTTP 请求 / 页面读取",
        "preconditions": ["scope 内有可达目标"], "effects": ["http_observation"],
        "source": "baseline", "confidence": "high",
    }]
    for f in findings or []:
        if str(f.get("status") or "") == "merged":
            continue
        text = " ".join(str(f.get(k) or "") for k in
                        ("title", "vulnclass", "root_cause", "evidence", "verify_note"))
        parts = str(f.get("affected_endpoints") or "")
        text += " " + parts
        verified = str(f.get("verify_state") or "") in ("verified", "impact-proven")
        impact = str(f.get("impact_state") or "") in ("impact-proven", "proven")
        fid = int(f.get("id") or 0)
        effects: list[str] = []
        kinds: list[str] = []
        if _has(text, r"rce|远程代码执行|命令执行|command execution|execute_command|webshell"):
            kinds.append("command_execution"); effects.append("host_command")
        if _has(text, r"文件读取|任意文件|file read|lfi|path traversal|路径穿越|目录穿越|源码泄露|read_file"):
            kinds.append("file_read"); effects.append("file_content")
        if _has(text, r"文件清单|文件列表|file listing|directory listing|文件管理接口|文件管理|file_exposure"):
            kinds.append("file_listing"); effects.append("file_inventory")
        if _has(text, r"sql\s*注入|sqli|sql injection"):
            kinds.append("sql_injection"); effects.append("database_read")
        if _has(text, r"ssrf|服务端请求伪造"):
            kinds.append("ssrf"); effects.append("internal_http")
        if _has(text, r"鉴权|认证绕过|未授权|匿名可|越权|idor|auth(?:entication|orization)?\s*bypass|anonymous|硬编码.*(?:token|key|macid)|macid|localstorage"):
            kinds.append("identity_access"); effects.extend(["identity_access", "session_reuse"])
        if _has(text, r"上传|upload"):
            kinds.append("file_upload"); effects.append("file_write")
        if _has(text, r"敏感|password|凭据|credential|token|密钥|secret|pii|个人信息"):
            kinds.append("data_exposure"); effects.append("sensitive_data")
        for k in dict.fromkeys(kinds or ["observation"]):
            cap_effects = list(dict.fromkeys(effects or ["observation"]))
            caps.append({
                "id": f"finding:{fid}:{k}", "kind": k,
                "label": str(f.get("title") or k)[:120], "finding_id": fid,
                "severity": str(f.get("severity") or ""),
                "preconditions": ["目标可达", "动作在 scope/ROE 内"],
                "effects": cap_effects,
                "source": f"finding #{fid}", "verified": verified,
                "impact_proven": impact,
                "confidence": "high" if verified else "medium",
            })
    for c in credentials or []:
        cid = int(c.get("id") or 0)
        label = str(c.get("label") or c.get("username") or f"credential #{cid}")[:100]
        has_secret = bool(c.get("password") or c.get("token") or c.get("cookie")
                          or c.get("headers"))
        caps.append({
            "id": f"credential:{cid}", "kind": "credential",
            "label": f"凭据：{label}", "credential_id": cid,
            "preconditions": ["存在可登录的业务/管理面", "凭据未失效"],
            "effects": ["credential"] + (["session"] if c.get("cookie") or c.get("token") else []),
            "source": "credential store", "verified": has_secret,
            "impact_proven": False, "confidence": "high" if has_secret else "low",
        })
    # Real execution/AD capabilities written by lateral tools (ssh_exec,
    # winrm_exec, ad_enum) as capability facts.  They are observed effects,
    # not planned promises.
    for fact in facts or []:
        try:
            p = fact.get("payload") if isinstance(fact.get("payload"), dict) else {}
            if p.get("subtype") != "capability" or p.get("status") != "held":
                continue
            kind = str(p.get("kind") or p.get("verb") or "capability")
            caps.append({
                "id": f"fact:{fact.get('id')}:{kind}", "kind": kind,
                "label": str(fact.get("summary") or kind)[:120],
                "preconditions": [], "effects": [str(p.get("verb") or kind)],
                "source": f"fact #{fact.get('id')}", "verified": bool(p.get("verified")),
                "impact_proven": False, "confidence": "high",
                "fact_host": p.get("host"), "fact_port": p.get("port"),
            })
        except Exception:
            continue
    return caps


def render_planner_block(caps: list[dict[str, Any]], *, max_chars: int = 1100) -> str:
    """Compact capability ledger + LLM-led composition instruction."""
    strong = [c for c in caps if c.get("kind") != "web_request"][:10]
    lines = [
        "## 能力/效果图（LLM 自主组合；不写死链条）",
        "把目标倒推：当前缺什么效果？哪条能力能补？前置条件是否成立？不成立就先建立哪个中间能力？",
    ]
    if strong:
        for c in strong:
            tags = []
            if c.get("verified"):
                tags.append("已验证")
            elif c.get("confidence"):
                tags.append(str(c["confidence"]))
            if c.get("impact_proven"):
                tags.append("impact-proven")
            lines.append(f"- {c['kind']}｜{c['label']} → {', '.join(c.get('effects') or [])}"
                         + (f"｜{', '.join(tags)}" if tags else ""))
    else:
        lines.append("- 暂无已验证原语：先用低噪声被动/JS/单点验证建立第一个能力。")
    lines += [
        "- 组合由你决定：能力只代表“效果 + 前置”，不是固定 exploit chain；不要机械照搬 chain_templates。",
        "- 先补前置再谈交付；失败写 negative evidence；拿到目标物/影响证据先交付；不越 ROE。",
    ]
    return "\n".join(lines)[:max_chars]


def render_worker_block(caps: list[dict[str, Any]], *, max_chars: int = 700) -> str:
    if not caps:
        return ""
    lines = ["## 当前可用能力（供组合，不是脚本）"]
    for c in caps[:8]:
        if c.get("kind") == "web_request":
            continue
        lines.append(f"- {c['kind']}: {c['label']} → {', '.join(c.get('effects') or [])}")
    lines.append("执行时检查前置条件；缺前置先写 gap/交接，不要硬编不成立的链。")
    return "\n".join(lines)[:max_chars]


__all__ = ["derive_capabilities", "render_planner_block", "render_worker_block"]
