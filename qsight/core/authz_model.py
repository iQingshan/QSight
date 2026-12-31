"""Authorization / business-logic reasoning model.

Authorization bugs are not just "change an id": they are Actor × Action ×
Object × Context × State.  This module derives the available identity/context
graph and explicit test invariants so the LLM can generate differential
experiments instead of blind endpoint scanning.
"""

from __future__ import annotations

import json
import re
from typing import Any

_PRIV_RE = re.compile(r"admin|administrator|root|superuser|system|ops|manage|管理员|超管", re.I)
_OBJECT_HINT_RE = re.compile(
    r"user|order|bill|invoice|contract|file|document|account|profile|member|"
    r"tenant|org|device|report|record|档案|订单|合同|账单|用户|资料|文件|设备|报告", re.I)


def _endpoints_from_findings(findings: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for f in findings or []:
        raw = f.get("affected_endpoints") or f.get("endpoint") or ""
        if isinstance(raw, str):
            try:
                arr = json.loads(raw)
            except Exception:
                arr = [raw]
        elif isinstance(raw, (list, tuple)):
            arr = list(raw)
        else:
            arr = [raw]
        for e in arr:
            e = str(e or "").strip()
            if e and e not in out:
                out.append(e[:200])
    return out[:40]


def build(findings: list[dict[str, Any]],
          credentials: list[dict[str, Any]],
          endpoints: list[str]) -> dict[str, Any]:
    identities: list[dict[str, Any]] = [{
        "id": "anonymous", "label": "匿名 / 未登录", "roles": ["anonymous"],
        "has_session": False, "privileged": False, "source": "baseline",
    }]
    for c in credentials or []:
        cid = int(c.get("id") or 0)
        roles_raw = c.get("roles") or ""
        if isinstance(roles_raw, str):
            try:
                roles = json.loads(roles_raw) if roles_raw.strip().startswith("[") else [roles_raw]
            except Exception:
                roles = [roles_raw]
        elif isinstance(roles_raw, (list, tuple)):
            roles = list(roles_raw)
        else:
            roles = []
        raw_label = str(c.get("label") or c.get("username") or f"凭据 #{cid}")[:90]
        # "自动捕获：host" may repeat for several sessions; add identity id /
        # username so the LLM (and experiment cards) can tell identities apart.
        label = raw_label
        uname = str(c.get("username") or "").strip()
        if uname and uname not in raw_label:
            label = f"{raw_label} · {uname[:40]}"
        if label.strip() in {"自动捕获", "anonymous"} or label.count("自动捕获") and not uname:
            label = f"{label} #{cid}"
        role_text = " ".join(str(x) for x in roles) + " " + str(c.get("username") or "")
        identities.append({
            "id": f"credential:{cid}", "label": label,
            "username": str(c.get("username") or "")[:80],
            "roles": [str(x)[:40] for x in roles if str(x)] or ["authenticated"],
            "has_session": bool(c.get("cookie") or c.get("token") or c.get("headers")),
            "privileged": bool(_PRIV_RE.search(role_text)),
            "source": str(c.get("source") or "credential store")[:80],
        })
    objects: list[str] = []
    for e in endpoints or []:
        if _OBJECT_HINT_RE.search(str(e)):
            if str(e) not in objects:
                objects.append(str(e)[:160])
    object_labels: list[str] = []
    for f in findings or []:
        if str(f.get("status") or "") == "merged":
            continue
        text = str(f.get("title") or "")
        # Titles are labels, NOT endpoints.  Putting a sentence like
        # "/password_reset 用户枚举：..." into objects made probe_matrix call
        # an invalid target and every authz verdict became inconclusive.
        ep = str(f.get("endpoint") or "").strip().split("?", 1)[0]
        if ep and (_OBJECT_HINT_RE.search(ep) or _OBJECT_HINT_RE.search(text)) and ep not in objects:
            objects.append(ep[:160])
        if _OBJECT_HINT_RE.search(text) and text not in object_labels:
            object_labels.append(text[:140])
    objects = objects[:30]
    priv = [i for i in identities if i.get("privileged")]
    auth = [i for i in identities if i["id"] != "anonymous"]
    invariants: list[dict[str, Any]] = [
        {"id": "anon_no_private", "text": "匿名身份不应读取/操作已认证或私有对象", "status": "to_test"},
        {"id": "user_no_other_object", "text": "普通用户 A 不应读取/修改用户 B 的对象", "status": "to_test"},
    ]
    if priv:
        invariants.append({"id": "low_no_admin_action", "text": "低权/普通用户不应调用管理员动作", "status": "to_test"})
    invariants.append({"id": "tenant_isolation", "text": "租户/组织 A 不应访问租户/组织 B 的对象", "status": "to_test"})
    invariants.append({"id": "business_state", "text": "业务状态不变量：已支付/已关闭/已撤销的对象不应被重复操作", "status": "to_test"})
    gaps: list[str] = []
    if len(auth) == 0:
        gaps.append("尚未发现可用登录身份/会话：匿名面之外无法做越权与业务逻辑对照")
    elif len(auth) == 1:
        gaps.append("只有一个已发现身份：需要第二个用户/租户/角色才能做水平/垂直越权对照")
    if not priv:
        gaps.append("尚未发现管理员/高权身份：垂直越权只能先测匿名/低权可达边界")
    if not objects:
        gaps.append("尚未识别业务对象（user/order/file/tenant 等）：先通过 JS/接口/页面建模对象")
    if not endpoints:
        gaps.append("尚未发现可测入口：先完成 JS/被动/接口发现")
    return {
        "schema": 1, "identities": identities, "objects": objects,
        "object_labels": object_labels,
        "invariants": invariants, "gaps": gaps,
        "summary": {
            "identities": len(identities), "authenticated": len(auth),
            "privileged": len(priv), "objects": len(objects),
            "contrast_pairs": max(0, len(identities) - 1),
        },
    }


def render_planner_block(authz: dict[str, Any], *, max_chars: int = 800) -> str:
    if not authz:
        return ""
    s = authz.get("summary") or {}
    ids = authz.get("identities") or []
    lines = [
        "## 身份/越权/业务逻辑模型（必须优先强化）",
        f"- 身份：{s.get('identities', 0)}（已认证 {s.get('authenticated', 0)}，高权 {s.get('privileged', 0)}）；"
        f"业务对象：{s.get('objects', 0)}；可做身份对照对：{s.get('contrast_pairs', 0)}",
        "- 使用 Actor × Action × Object × Context × State 做差分验证：匿名 vs 低权 vs 高权 / A vs B 用户 / 租户 A vs B / 正常 vs 异常业务状态。",
    ]
    if ids:
        lines.append("- 已知身份：" + "；".join(
            f"{i.get('label')}（{'高权' if i.get('privileged') else '普通'}{'/有会话' if i.get('has_session') else ''}）"
            for i in ids[:5]))
    if authz.get("invariants"):
        lines.append("- 待验证授权不变量：" + "；".join(
            str(x.get("text")) for x in authz["invariants"][:5]))
    if authz.get("gaps"):
        lines.append("- 身份缺口：" + "；".join(authz["gaps"][:4]))
    lines.append("- 只做授权范围内、最小影响对照；不要批量修改业务对象；发现越权后升级到 data/impact 证明。")
    return "\n".join(lines)[:max_chars]


__all__ = ["build", "render_planner_block"]
