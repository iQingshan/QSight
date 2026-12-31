"""Generate authorization/business-logic differential experiments.

These are *experiment cards*, not a fixed exploit checklist: each card names an
invariant, actor pair, target and expected contrast.  The LLM may adopt, merge,
re-order or discard them based on the world model; execution still goes
through the normal intent / scope / safety gates.
"""

from __future__ import annotations

import json
import re
import hashlib
from typing import Any

_OBJ_RE = re.compile(
    r"user|order|bill|invoice|contract|file|document|account|profile|member|"
    r"tenant|org|device|report|record|档案|订单|合同|账单|用户|资料|文件|设备|报告",
    re.I,
)
_ADMIN_RE = re.compile(r"admin|manage|internal|permission|role|config|setting|管理|后台|权限|角色|配置", re.I)
_BIZ_RE = re.compile(
    r"pay|refund|approve|audit|submit|create|update|delete|order|bill|"
    r"合同|订单|支付|退款|审批|创建|更新|删除", re.I)


def _endpoint_list(authz: dict[str, Any], endpoints: list[str]) -> list[str]:
    out: list[str] = []
    for e in (endpoints or []) + list(authz.get("objects") or []):
        e = str(e or "").strip()
        # Strict target shape: a URL/path, never a finding title sentence
        # ("/password_reset 用户枚举：..." was leaking into probe_matrix).
        if ((e.startswith("/") or e.startswith("http"))
                and not re.search(r"\s|[：，。；！？]", e)):
            if e not in out:
                out.append(e[:200])
    return out


def build(authz: dict[str, Any], endpoints: list[str],
          findings: list[dict[str, Any]] | None = None,
          operations: list[dict[str, Any]] | None = None,
          signals: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    ids = list(authz.get("identities") or [])
    anon = next((i for i in ids if i.get("id") == "anonymous"), {"label": "匿名"})
    auth = [i for i in ids if i.get("id") != "anonymous"]
    priv = [i for i in ids if i.get("privileged")]
    eps = _endpoint_list(authz, endpoints)
    obj_eps = [e for e in eps if _OBJ_RE.search(e)][:10]
    admin_eps = [e for e in eps if _ADMIN_RE.search(e)][:6]
    # Target quality from observed traffic: never spend authz cards on paths
    # that are uniformly 404/dead; prefer paths with an auth-vs-anon contrast.
    from urllib.parse import urlsplit
    sig_map = signals or {}

    def _path(e: str) -> str:
        try:
            u = urlsplit(e)
            return (u.path if u.scheme else e.split("?", 1)[0]).rstrip("/") or "/"
        except Exception:
            return e

    def _dead(e: str) -> bool:
        s = sig_map.get(_path(e)) or sig_map.get(_path(e) + "/") or {}
        all_st = list(s.get("anon") or []) + list(s.get("auth") or [])
        return bool(all_st) and all(str(x) in ("404", "405", "410") for x in all_st)

    def _contrast(e: str) -> int:
        s = sig_map.get(_path(e)) or sig_map.get(_path(e) + "/") or {}
        a = {str(x) for x in (s.get("auth") or [])}
        b = {str(x) for x in (s.get("anon") or [])}
        if a and b and a != b:
            return 2
        if "200" in a and ("401" in b or "403" in b or "404" in b):
            return 3
        return 0

    obj_eps = [e for e in obj_eps if not _dead(e)]
    admin_eps = [e for e in admin_eps if not _dead(e)]
    admin_eps.sort(key=lambda e: -_contrast(e))
    cases: list[dict[str, Any]] = []

    def add(kind: str, actor_a: str, actor_b: str, endpoint: str, invariant: str,
            how: str, priority: int, reason: str) -> None:
        if len(cases) >= 40:
            return
        # Stable content-addressed id: when endpoints/actors change (e.g. a
        # finding-title target is fixed to a real endpoint), the old verdict
        # must not be reused for the new experiment.
        _sig = f"{kind}|{endpoint}|{actor_a}|{actor_b}|{invariant}".encode("utf-8", "ignore")
        cid = "authz-" + hashlib.sha1(_sig).hexdigest()[:8]
        if any(c["endpoint"] == endpoint and c["actor_a"] == actor_a and c["actor_b"] == actor_b
               and c["invariant"] == invariant for c in cases):
            return
        cases.append({
            "id": cid, "kind": kind, "actor_a": actor_a, "actor_b": actor_b,
            "endpoint": endpoint, "invariant": invariant, "how": how,
            "priority": priority, "reason": reason,
            "expected": "对照出现对象/字段/权限差异 → 记录证据并升级 finding；无差异 → negative evidence",
            "source": "authz_model + world endpoints",
        })

    # anonymous vs authenticated on private/object-bearing endpoints
    for e in obj_eps[:6]:
        if auth:
            add("anonymous_contrast", str(anon.get("label")), str(auth[0].get("label")),
                e, "匿名不应读取/修改已认证或私有对象",
                "先匿名基线，再用已有身份/会话重放同一请求；比较状态码、字段、对象范围",
                96, "对象型入口是越权/敏感数据的第一优先")
    # horizontal A/B
    if len(auth) >= 2:
        a, b = auth[0], auth[1]
        for e in obj_eps[:8]:
            add("horizontal_idor", str(a.get("label")), str(b.get("label")), e,
                "用户/租户 A 不应读取或修改用户/租户 B 的对象",
                "用 A 的会话请求 B 的对象 id/username/tenant 参数，再反向对照；只读优先",
                94, "已有两个身份上下文，可直接做水平越权")
    # vertical low -> admin
    if priv and auth:
        low = next((i for i in auth if not i.get("privileged")), auth[0])
        for e in (admin_eps or obj_eps[:4])[:6]:
            add("vertical_privilege", str(low.get("label")), str(priv[0].get("label")), e,
                "低权/普通用户不应调用管理员或高权动作",
                "用低权身份调用管理/高权动作，和匿名/高权对照；不要批量写",
                92, "存在高权身份线索，优先验证垂直越权")
    # business state transitions from observed endpoints/findings
    biz_eps = [e for e in eps if _BIZ_RE.search(e)][:6]
    for e in biz_eps[:4]:
        # Generic /api/status endpoints are not a business-object invariant:
        # require an action/state word plus an object-ish path.
        if not _OBJ_RE.search(e):
            continue
        add("business_state", "baseline_state", "mutated_or_replayed_state", e,
            "业务状态不变量：已支付/已关闭/已撤销对象不应被重复操作",
            "记录初始业务状态 → 单对象 canary/重复提交/并发一次 → 对照状态是否被错误推进；不批量写",
            84, "存在业务动作/状态型入口，优先验证状态机与重复提交逻辑")
    # authz-related findings become explicit follow-up experiments
    for f in findings or []:
        if str(f.get("status") or "") == "merged":
            continue
        # Only verified findings may spawn impact-upgrade experiments; a
        # candidate false positive must not consume authz priority/budget.
        if str(f.get("verify_state") or "") not in ("verified", "impact-proven"):
            continue
        if not re.search(r"越权|idor|鉴权|认证绕过|匿名|未授权|权限|auth|authorization|anonymous", str(f.get("title") or ""), re.I):
            continue
        ep = str(f.get("endpoint") or "")
        add("impact_upgrade", "已验证/候选身份原语", "目标业务对象", ep or "finding#%s" % f.get("id"),
            "已确认的身份/授权原语必须证明到真实数据或对象影响",
            "复用 finding 的 MACid/token/session/匿名请求访问他人对象；只读优先，写操作单对象 canary",
            98, f"finding #{f.get('id')} 身份类问题 → 优先升级影响")
    # Source/JS/OpenAPI operations: parameters + auth metadata become
    # first-class differential experiments (e.g. /api/orders/{id}).
    for op in (operations or [])[:40]:
        if not isinstance(op, dict):
            continue
        path = str(op.get("endpoint") or op.get("path") or "")
        method = str(op.get("method") or "ANY").upper()
        params = list(op.get("params") or [])
        if not path:
            continue
        if _dead(path):
            continue
        param_names = [str(p.get("name") or "") for p in params if isinstance(p, dict)]
        object_like = bool(_OBJ_RE.search(path)) or "{" in path or any(
            _OBJ_RE.search(x) or x.lower() in ("id", "uid", "userid", "orderid", "tenant") for x in param_names)
        if not object_like and not params:
            continue
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            how = ("先匿名/低权对单对象做最小只读对照；写入类只允许单对象 canary，"
                   "记录请求响应与业务状态前后变化")
        else:
            how = ("匿名/低权/高权分别请求同一操作；替换 path/query 的对象 id 或租户参数，"
                   "比较状态码、字段、对象范围与业务状态")
        add("source_operation", str(anon.get("label")), str(auth[0].get("label") if auth else "匿名"),
            f"{method} {path[:160]}", "同一操作应按身份/对象/租户/业务状态返回不同授权边界",
            how + (f"；参数：{', '.join(param_names[:5])}" if param_names else ""),
            88 if method in ("GET", "HEAD") else 80,
            "来自 JS/source map/OpenAPI 联合建模的操作参数与鉴权要求")
    return cases[:40]


def render_planner_block(cases: list[dict[str, Any]], *, max_chars: int = 1000) -> str:
    if not cases:
        return ""
    lines = ["## 越权/业务逻辑差分化实验（LLM 可采纳/改写/丢弃；不是固定脚本）"]
    for c in cases[:8]:
        lines.append(
            f"- [{c['kind']}·P{c['priority']}] {c['endpoint']} ｜ {c['actor_a']} vs {c['actor_b']} ｜ 不变量：{c['invariant']}")
        lines.append(f"  做法：{c['how']} ｜ 依据：{c['reason']}")
    lines.append("- 只做 scope/ROE 内最小对照；先只读，写入只允许单对象 canary；有差异先写证据再升级 impact。")
    return "\n".join(lines)[:max_chars]


__all__ = ["build", "render_planner_block"]
