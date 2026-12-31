"""World Reasoner：站在 ``world_state`` 之上的前提推理层（通用，无任务硬编码）。

World State 回答"系统现在相信什么"；本模块回答"**现在到底能做什么、缺什么、哪些旧事实
不能再信**"：

* 为候选动作**推导前提**（auth / session_valid / workspace_mounted / route_reachable /
  service_epoch），逐项判定 satisfied / unmet，并给出可执行的补救动作；
* 综合世界状态自动给出候选（已登记路由、题面假设里的动作），渲染 planner 上下文：
  ``satisfied`` / ``unmet`` / ``available actions`` / ``stale facts``；
* 给出重启后的失效入口：级联把该目标上的服务、会话、路由、工作区、版本标 stale，同时
  让旧负证据失效（重启/换世代后不得再当 closed 拦截）；
* 与题面假设（``brief_hypotheses``）和负证据（``negative_evidence``）对接：
  候选带 ``hypothesis`` 关联、被 closed 负证据拦下的候选不算 available；
  同方向未测维度/新入口仍可继续（负证据只在已测范围生效）。

设计约束：

* 纯函数层 ``infer_preconditions`` / ``check_candidate`` / ``analyze`` / ``render`` 只读
  snapshot 或 ``WorldState``，不需要 store，方便测试与回放；
* store 层 ``planner_context`` / ``available_actions`` / ``invalidate_after_restart``
  所有异常都吞掉（planner 路径不能因推理层坏掉），绝不输出密码/token/cookie；
* 不修改 task.py；planner 只需新增一行::

      from qsight.core import world_reasoner as _wr
      _rctx = await _wr.planner_context(store, task_id, brief=f"{goal}\\n{scope}",
                                        max_chars=1400)
      if _rctx:
          system += "\\n\\n" + _rctx
"""

from __future__ import annotations

import contextlib
import copy
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from qsight.core import world_state as wsmod

__all__ = [
    "PRECONDITION_KINDS",
    "KIND_LABELS",
    "REMEDY_HINTS",
    "infer_preconditions",
    "check_candidate",
    "evaluate_candidate",
    "stale_facts",
    "analyze",
    "plan",
    "render",
    "render_plan",
    "load_state",
    "analyze_store",
    "reason",
    "planner_context",
    "render_context",
    "available_actions",
    "unmet_actions",
    "invalidate_state",
    "invalidate_after_restart",
]

#: 统一的前提种类与固定展示顺序
PRECONDITION_KINDS = ("auth", "session_valid", "workspace_mounted", "route_reachable",
                      "service_epoch")

KIND_LABELS = {
    "auth": "身份认证",
    "session_valid": "会话有效",
    "workspace_mounted": "工作区已挂载",
    "route_reachable": "路由可达",
    "service_epoch": "服务世代正确",
}

REMEDY_HINTS = {
    "auth": "获取有效身份：登录/刷新凭据（identity_action 或登录路由；不要复用失效凭据/会话）",
    "session_valid": "重新登录或续期该账号会话，拿到新的有效会话后再重试（旧会话已失效）",
    "workspace_mounted": "重新挂载/激活工作区并确认 mounted=true（必要时重新 import/上传）后再重试",
    "route_reachable": "复核路由：GET/HEAD 或重新发现真实入口；404/5xx 先换入口或等目标恢复",
    "service_epoch": "复核当前目标世代/地址并重新探测服务（重启/迁移后旧地址、旧路由、旧会话不得复用）",
}

#: 未满足行里的短补法（完整补法在 remedies 区块统一展开，避免重复占满上下文）
_SHORT_REMEDY = {
    "auth": "重新登录/续期身份",
    "session_valid": "重新建立有效会话",
    "workspace_mounted": "重新挂载工作区",
    "route_reachable": "复核路由",
    "service_epoch": "复核服务世代/重新探测",
}

_SYNONYMS = {
    "auth": ("auth", "authentication", "authenticated", "login", "signin", "sign-in",
             "credential", "credentials", "identity", "认证", "登录", "登陆", "鉴权", "凭据"),
    "session_valid": ("session", "session_valid", "session_open", "sid", "cookie", "会话",
                      "登录态", "有效会话"),
    "workspace_mounted": ("workspace", "workspace_mounted", "workspace_mount", "mounted",
                          "mount", "工作区", "挂载"),
    "route_reachable": ("route", "route_reachable", "reachable", "reachability", "endpoint",
                        "api", "url", "path", "路由", "可达", "入口"),
    "service_epoch": ("service_epoch", "target_epoch", "epoch", "service", "service_alive",
                      "service_up", "generation", "service_generation", "世代", "服务", "版本"),
}

_AUTH_HINT_RE = re.compile(
    r"(?i)(登录|登陆|认证|鉴权|授权|凭据|会话|令牌|登录态|session|cookie|token|credential|"
    r"auth|sign[ -]?in|login)")
_SESSION_HINT_RE = re.compile(r"(?i)(会话|登录态|cookie|session|sid)")
_WS_HINT_RE = re.compile(r"(?i)(工作区|挂载|workspace|mount(?:ed)?|主题|theme)")
_LOGIN_ACTION_RE = re.compile(
    r"^\s*(?:重新|再次)?(?:登录|登陆|认证|注册|login|sign\s*in|signin|sign\s*up|register|"
    r"authenticate|refresh\s+session|续期)", re.I)
_VERIFY_ACTION_RE = re.compile(
    r"^\s*(?:重新)?(?:复核|验证|探测|重试|确认|recheck|verify|probe|reprobe|health\s*check|"
    r"restart|重启)", re.I)
_MOUNT_ACTION_RE = re.compile(
    r"^\s*(?:重新)?(?:挂载|激活|卸载|导入|上传|发布|mount|unmount|activate|deactivate|"
    r"import|upload|publish|deploy)", re.I)
_URL_RE = re.compile(r"https?://[^\s`'\"<>，。；;、）)]+", re.I)

_GENERIC_HINTS = (
    "登录", "认证", "会话", "主题", "模板", "渲染", "挂载", "上传", "导入", "激活", "查询",
    "关联", "注入", "命令", "源码", "入口", "路由", "接口", "权限", "越权", "flag",
    "ssrf", "ssti", "rce", "upload", "login", "auth", "session", "render", "theme",
    "template", "mount",
)
_STOP_TOKENS = frozenset({
    "get", "post", "put", "delete", "patch", "http", "https", "www", "com", "the", "and",
    "for", "with", "from", "this", "that", "api", "url", "path", "host", "port", "request",
})
_SECRET_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "cookie", "cookies", "authorization", "secret",
    "api_key", "apikey", "headers", "header", "raw", "body",
})
_AUTH_ACTION_KINDS = frozenset({
    "login", "auth", "authenticate", "register", "signup", "sign_in", "reauth",
    "refresh_session", "refresh_token", "get_session",
})
_VERIFY_ACTION_KINDS = frozenset({
    "verify", "recheck", "probe", "reprobe", "healthcheck", "health_check", "confirm",
    "restart", "reverify",
})
_MOUNT_ACTION_KINDS = frozenset({
    "mount", "unmount", "activate", "deactivate", "import", "upload", "publish", "deploy",
})
_BAD_CRED = frozenset({"expired", "invalid", "blocked", "stale", "disabled"})
_BAD_SERVICE = frozenset({"down", "offline", "closed", "unreachable", "dead", "failed"})


# --------------------------------------------------------------------------- #
# 小工具：状态归一 / 文本 / 目标解析
# --------------------------------------------------------------------------- #
def _empty_state() -> dict[str, Any]:
    return {
        "task_id": "", "target_epoch": {}, "addr_map": {}, "active_workspace": "",
        "services": {}, "ports": {}, "accounts": {}, "credentials": {}, "sessions": {},
        "workspaces": {}, "routes": {}, "versions": {}, "notes": {}, "edges": [],
    }


def _state_dict(state: Any) -> dict[str, Any]:
    """把 ``WorldState`` / snapshot / 普通 dict 归一为含全部键的状态 dict。"""
    raw: Any = state
    if raw is None:
        raw = {}
    elif hasattr(raw, "snapshot") and callable(getattr(raw, "snapshot")):
        with contextlib.suppress(Exception):
            raw = raw.snapshot()
    if isinstance(raw, Mapping) and isinstance(raw.get("world_state"), Mapping):
        raw = raw.get("world_state")
    out = _empty_state()
    if isinstance(raw, Mapping):
        for key in out:
            val = raw.get(key)
            if isinstance(out[key], dict):
                out[key] = dict(val) if isinstance(val, Mapping) else {}
            elif isinstance(out[key], list):
                out[key] = list(val) if isinstance(val, (list, tuple, set)) else []
            elif val is not None:
                out[key] = val
    return out


def _s(value: Any) -> str:
    return str(value or "").strip()


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _as_mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _s(value).lower() in {"1", "true", "yes", "y", "on", "required", "require", "mandatory"}


def _falsy(value: Any) -> bool:
    if value is False:
        return True
    return _s(value).lower() in {"0", "false", "no", "n", "off", "none", "anonymous", "not_required"}


def _clip(text: Any, limit: int = 120) -> str:
    one = " ".join(str(text or "").split())
    if limit <= 0:
        return ""
    return one if len(one) <= limit else one[: max(0, limit - 1)].rstrip() + "…"


def _path_only(value: Any) -> str:
    raw = _s(value)
    if not raw:
        return ""
    with contextlib.suppress(Exception):
        if "://" in raw:
            raw = urlsplit(raw).path or "/"
    return raw.split("?", 1)[0].split("#", 1)[0] or "/"


def _hostport(host: Any, port: Any = 0) -> str:
    h = _s(host).lower()
    if not h:
        return ""
    return wsmod._hostport(h, int(port or 0))


def _prose(candidate: Mapping[str, Any]) -> str:
    """候选的描述性文字（不含 URL/path，避免 ``/login`` 被误判为"需要登录"）。"""
    bits: list[str] = []
    for key in ("short", "label", "title", "action", "summary", "description", "detail", "name"):
        val = candidate.get(key)
        if isinstance(val, str) and val.strip():
            bits.append(val)
    text = " ".join(bits)
    text = _URL_RE.sub(" ", text)
    # 反引号里的路径不影响"要不要登录"的语义
    text = re.sub(r"`[^`]*`", " ", text)
    return text


def _is_anonymous(identity: Any) -> bool:
    return _s(identity).lower() in {"anonymous", "anon", "guest", "none", "unauthenticated", ""}


def _safe_public_candidate(c: Mapping[str, Any]) -> dict[str, Any]:
    """供负证据评估/调用方使用的脱敏候选（不含密码/token/cookie/headers/body 原文）。"""
    out: dict[str, Any] = {}
    for key, val in c.items():
        if str(key).lower() in _SECRET_KEYS:
            continue
        out[key] = val
    return out


# --------------------------------------------------------------------------- #
# 候选归一化
# --------------------------------------------------------------------------- #
def _is_auth_action(c: Mapping[str, Any], prose: str) -> bool:
    kind = _s(c.get("kind") or c.get("type") or c.get("action_kind")).lower()
    return (kind in _AUTH_ACTION_KINDS or _truthy(c.get("auth_action"))
            or bool(_LOGIN_ACTION_RE.search(prose or "")))


def _is_verify_action(c: Mapping[str, Any], prose: str) -> bool:
    kind = _s(c.get("kind") or c.get("type") or c.get("action_kind")).lower()
    return (kind in _VERIFY_ACTION_KINDS or _truthy(c.get("allow_stale"))
            or _truthy(c.get("reverify")) or bool(_VERIFY_ACTION_RE.search(prose or "")))


def _is_mount_action(c: Mapping[str, Any], prose: str) -> bool:
    kind = _s(c.get("kind") or c.get("type") or c.get("action_kind")).lower()
    return (kind in _MOUNT_ACTION_KINDS
            or bool(_MOUNT_ACTION_RE.search(prose or "")))


def _normalise_candidate(cand: Any, idx: int = 0) -> dict[str, Any]:
    if isinstance(cand, str):
        c: dict[str, Any] = {"action": cand}
    elif isinstance(cand, Mapping):
        c = dict(cand)
    else:
        c = {"action": str(cand or "")}
    cid = _s(c.get("id") or c.get("key") or c.get("candidate_id") or f"A{idx + 1}")
    c["id"] = cid
    # 允许把前提写成带参数的 dict（如 {"kind":"session_valid","session_id":"7"}），
    # 其中的上下文参数提升到候选级别，判定时可直接使用。
    for req_key in ("requires", "preconditions", "needs"):
        for item in _as_list(c.get(req_key)):
            if not isinstance(item, Mapping):
                continue
            for src, dst in (("account", "account"), ("username", "account"),
                             ("workspace", "workspace"), ("session_id", "session_id"),
                             ("session", "session_id"), ("url", "url"), ("path", "path"),
                             ("method", "method"), ("host", "host"),
                             ("expected_epoch", "expected_epoch")):
                if item.get(src) not in (None, "") and c.get(dst) in (None, ""):
                    c[dst] = item[src]
    if not c.get("kind"):
        c["kind"] = "route" if (c.get("method") or c.get("url")) else "candidate"
    # 从自然语言里找完整 URL（没有显式 url 时）
    if not _s(c.get("url")):
        m = _URL_RE.search(" ".join(_s(c.get(k)) for k in ("action", "detail", "summary", "title")))
        if m:
            c["url"] = m.group(0).rstrip(".,;")
    return c


def _target_parts(c: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    """解析候选的目标：method / url / host / port / path / scheme / hostkey。"""
    method = _s(c.get("method") or c.get("http_method")).upper()
    url_raw = _s(c.get("url"))
    path_hint = _s(c.get("path") or c.get("route") or "")
    host = ""
    port = 0
    scheme = ""
    path = ""
    if url_raw:
        if "://" in url_raw:
            up = wsmod._parse_target(url_raw)
            host = str(up.get("host") or "").lower()
            port = int(up.get("port") or 0)
            scheme = str(up.get("scheme") or "").lower()
            path = str(up.get("path") or "/")
        elif url_raw.startswith("/"):
            path = _path_only(url_raw)
        elif "/" in url_raw or ":" in url_raw:
            up = wsmod._parse_target("//" + url_raw)
            host = str(up.get("host") or "").lower()
            port = int(up.get("port") or 0)
            path = str(up.get("path") or "/")
        else:
            path = "/" + url_raw.lstrip("/")
    if not path and path_hint:
        if "://" in path_hint:
            up = wsmod._parse_target(path_hint)
            host = host or str(up.get("host") or "").lower()
            port = port or int(up.get("port") or 0)
            scheme = scheme or str(up.get("scheme") or "").lower()
            path = str(up.get("path") or "/")
        else:
            path = _path_only(path_hint)
    explicit_port = int(c.get("port") or 0)
    host_in = _s(c.get("host") or c.get("target_host"))
    if host_in:
        hp = wsmod._parse_target(host_in, port_hint=explicit_port)
        host = str(hp.get("host") or "").lower() or host
        port = port or int(hp.get("port") or 0)
        scheme = scheme or str(hp.get("scheme") or "").lower()
    if not host:
        for key in ("target", "service", "hostport"):
            val = _s(c.get(key))
            if not val:
                continue
            if key == "service" and val in state.get("services", {}):
                hp = wsmod._parse_target(val)
                host = str(hp.get("host") or "").lower()
                port = port or int(hp.get("port") or 0)
                break
            if key == "service" and not ("." in val or ":" in val or "localhost" in val.lower()):
                continue
            hp = wsmod._parse_target(val, port_hint=explicit_port)
            if hp.get("host"):
                host = str(hp["host"]).lower()
                port = port or int(hp.get("port") or 0)
                scheme = scheme or str(hp.get("scheme") or "").lower()
                break
    port = port or explicit_port
    if host and not port:
        # 裸 host 时如果只有一个服务/路由，可借用其端口；否则保持 0（匹配全部端口）
        with contextlib.suppress(Exception):
            for s in (state.get("services") or {}).values():
                if str(s.get("host") or "").lower() == host and int(s.get("port") or 0):
                    port = int(s.get("port") or 0)
                    break
    if host and not scheme:
        for s in (state.get("services") or {}).values():
            if str(s.get("host") or "").lower() == host and (
                    not port or not s.get("port") or int(s.get("port") or 0) == port):
                scheme = str(s.get("scheme") or "").lower()
                if scheme:
                    break
    scheme = scheme or "http"
    hostkey = _hostport(host, port) if host else ""
    if not url_raw and host:
        url = f"{scheme}://{hostkey}{path or '/'}"
    elif host:
        url = f"{scheme}://{hostkey}{path or '/'}" if not url_raw.startswith("http") else url_raw
    else:
        url = url_raw
    return {
        "method": method, "url": url, "url_raw": url_raw, "host": host, "port": int(port or 0),
        "hostkey": hostkey, "scheme": scheme, "path": path,
    }


def _primary_host(state: Mapping[str, Any]) -> tuple[str, int]:
    services = state.get("services") or {}
    if len(services) == 1:
        svc = next(iter(services.values()))
        return str(svc.get("host") or "").lower(), int(svc.get("port") or 0)
    active = _s(state.get("active_workspace"))
    w = (state.get("workspaces") or {}).get(active)
    if isinstance(w, Mapping) and w.get("host"):
        return str(w.get("host") or "").lower(), int(w.get("port") or 0)
    addrs = _as_list((state.get("target_epoch") or {}).get("addrs"))
    if len(addrs) == 1:
        hp = wsmod._parse_target(addrs[0])
        if hp.get("host"):
            return str(hp["host"]).lower(), int(hp.get("port") or 0)
    hosts: list[tuple[str, int]] = []
    for s in (state.get("services") or {}).values():
        pair = (str(s.get("host") or "").lower(), int(s.get("port") or 0))
        if pair[0] and pair not in hosts:
            hosts.append(pair)
    if len(hosts) == 1:
        return hosts[0]
    return "", 0


def _match_route(state: Mapping[str, Any], parts: Mapping[str, Any],
                 c: Mapping[str, Any]) -> dict[str, Any] | None:
    routes = state.get("routes") or {}
    if not routes:
        return None
    explicit = _s(c.get("route_key") or c.get("route"))
    if explicit and explicit in routes:
        r = routes.get(explicit)
        return r if isinstance(r, Mapping) else None
    method = _s(parts.get("method")).upper()
    path = _path_only(parts.get("path")) if parts.get("path") else ""
    host = _s(parts.get("host")).lower()
    port = int(parts.get("port") or 0)
    best: Mapping[str, Any] | None = None
    best_score = -10**6
    for key, r in routes.items():
        if not isinstance(r, Mapping):
            continue
        rm = _s(r.get("method") or str(key).split(" ", 1)[0] or "*").upper()
        if method and rm not in ("*", method):
            continue
        rpath = _path_only(r.get("path") or r.get("url") or "") if (r.get("path") or r.get("url")) else ""
        if path and rpath and rpath != path:
            continue
        if path and not rpath:
            continue
        if not path and rpath not in ("", "/"):
            continue
        if host and r.get("host") and not wsmod._host_matches(r, host, port):
            continue
        score = 0
        if method and rm == method:
            score += 4
        elif rm == "*":
            score += 1
        if r.get("stale"):
            score -= 3
        st = _s(r.get("status")).lower()
        if st in ("ok", "auth_required"):
            score += 2
        if r.get("verified"):
            score += 1
        if score > best_score:
            best, best_score = r, score
    return dict(best) if best is not None else None


def _resolve_context(state: Mapping[str, Any], c: Mapping[str, Any]) -> dict[str, Any]:
    """把候选放到世界里：解析目标、匹配路由、补全 host/workspace/account/session。"""
    parts = _target_parts(c, state)
    route = _match_route(state, parts, c)
    if route is not None:
        if not parts.get("host") and route.get("host"):
            parts["host"] = str(route.get("host") or "").lower()
            parts["port"] = int(route.get("port") or 0) or int(parts.get("port") or 0)
            parts["hostkey"] = _hostport(parts["host"], parts["port"])
        if not parts.get("path") and route.get("path"):
            parts["path"] = _path_only(route.get("path"))
        if not parts.get("method"):
            rm = _s(route.get("method")).upper()
            parts["method"] = "" if rm == "*" else rm
        if not parts.get("url_raw") and route.get("url"):
            parts["url"] = _s(route.get("url"))
    parts["route"] = route
    if not parts.get("host"):
        ph, pp = _primary_host(state)
        if ph:
            parts["host"] = ph
            parts["port"] = pp
            parts["hostkey"] = _hostport(ph, pp)
    route = parts.get("route") if isinstance(parts.get("route"), Mapping) else None
    # workspace
    ws_key = _s(c.get("workspace") or c.get("workspace_id") or c.get("ws"))
    if not ws_key and route is not None:
        ws_key = _s(route.get("workspace"))
    if not ws_key:
        workspaces = state.get("workspaces") or {}
        if state.get("active_workspace"):
            ws_key = _s(state.get("active_workspace"))
        elif len(workspaces) == 1:
            ws_key = _s(next(iter(workspaces)))
    parts["workspace"] = ws_key
    # session id
    sid = c.get("session_id") or c.get("session") or c.get("sid")
    if isinstance(sid, Mapping):
        sid = sid.get("id") or sid.get("key") or sid.get("session_id") or ""
    if isinstance(sid, (list, tuple)):
        sid = sid[0] if sid else ""
    parts["session_id"] = _s(sid)
    # account
    account = _s(c.get("account") or c.get("username") or c.get("user") or c.get("account_name"))
    if not account:
        sess = (state.get("sessions") or {}).get(parts["session_id"]) if parts.get("session_id") else None
        if isinstance(sess, Mapping):
            account = _s(sess.get("account"))
    if not account and route is not None:
        account = _s(route.get("account"))
    if not account and ws_key:
        w = (state.get("workspaces") or {}).get(ws_key)
        if isinstance(w, Mapping):
            account = _s(w.get("account"))
    if _is_anonymous(account):
        account = ""
    parts["account"] = account
    return parts


# --------------------------------------------------------------------------- #
# 前提推导
# --------------------------------------------------------------------------- #
def _canon_kind(raw: Any) -> str:
    txt = _s(raw).lower().replace("-", "_").replace(" ", "_")
    if not txt:
        return ""
    if txt in PRECONDITION_KINDS:
        return txt
    for kind, names in _SYNONYMS.items():
        if txt in names or any(name == txt for name in names):
            return kind
    for kind, names in _SYNONYMS.items():
        if any(name and (name in txt or txt in name) for name in names):
            return kind
    return "unknown:" + _s(raw)[:40]


def _explicit_requirements(c: Mapping[str, Any]) -> list[str] | None:
    raw: Any = None
    for key in ("requires", "require", "preconditions", "precondition", "needs", "needed"):
        if key in c and c.get(key) not in (None, "", [], (), {}):
            raw = c.get(key)
            break
    if raw is None:
        return None
    items = raw if isinstance(raw, (list, tuple, set)) else [raw]
    kinds: list[str] = []
    for item in items:
        if isinstance(item, Mapping):
            name = item.get("kind") or item.get("name") or item.get("type") or item.get("precondition")
            if name:
                kind = _canon_kind(name)
                if kind and kind not in kinds:
                    kinds.append(kind)
        else:
            kind = _canon_kind(item)
            if kind and kind not in kinds:
                kinds.append(kind)
    return kinds


def _has_sessions_for(state: Mapping[str, Any], account: str) -> bool:
    if not account:
        return bool(state.get("sessions"))
    low = _s(account).lower()
    for s in (state.get("sessions") or {}).values():
        if _s(s.get("account")).lower() == low:
            return True
        cid = _s(s.get("credential_id"))
        cred = (state.get("credentials") or {}).get(cid)
        if isinstance(cred, Mapping) and low in {
                _s(cred.get("account")).lower(), _s(cred.get("username")).lower()}:
            return True
    return False


def _has_route_target(c: Mapping[str, Any], parts: Mapping[str, Any]) -> bool:
    return bool(_s(c.get("url")) or _s(c.get("path")) or _s(c.get("endpoint"))
                or _s(c.get("route_key")) or _s(c.get("route")) or parts.get("route")
                or (_s(parts.get("path")) and _s(parts.get("method"))))


def _infer_kinds(state: Mapping[str, Any], c: Mapping[str, Any],
                 parts: Mapping[str, Any]) -> list[str]:
    explicit = _explicit_requirements(c)
    if explicit is not None:
        return [k for k in explicit if k]
    prose = _prose(c)
    kinds: list[str] = []
    auth_action = _is_auth_action(c, prose)
    verify_action = _is_verify_action(c, prose)
    mount_action = _is_mount_action(c, prose)
    route = parts.get("route") if isinstance(parts.get("route"), Mapping) else None
    account = _s(parts.get("account"))
    identity = c.get("identity")
    # auth
    if not auth_action:
        needs_auth = (_truthy(c.get("requires_auth")) or _truthy(c.get("auth"))
                      or bool(account) or (not _is_anonymous(identity) and bool(_s(identity)))
                      or bool(parts.get("session_id")) or bool(c.get("credential_id"))
                      or (route is not None and route.get("requires_auth") is True)
                      or bool(_AUTH_HINT_RE.search(prose)))
        if _falsy(c.get("auth")) and not (route is not None and route.get("requires_auth") is True):
            needs_auth = False
        if needs_auth:
            kinds.append("auth")
    # session
    if not auth_action:
        needs_session = (bool(parts.get("session_id")) or _truthy(c.get("require_session"))
                         or bool(_SESSION_HINT_RE.search(prose))
                         or (bool(account) and _has_sessions_for(state, account))
                         or (route is not None and bool(route.get("account"))
                             and _has_sessions_for(state, _s(route.get("account")))))
        if needs_session:
            kinds.append("session_valid")
    # workspace
    if not mount_action:
        explicit_ws = _s(c.get("workspace") or c.get("workspace_id") or c.get("ws"))
        route_ws = _s(route.get("workspace")) if route is not None else ""
        if explicit_ws or route_ws or _WS_HINT_RE.search(prose):
            kinds.append("workspace_mounted")
    # route
    if _has_route_target(c, parts):
        kinds.append("route_reachable")
    # service epoch: 有目标上下文就检查
    if parts.get("host") or route is not None or state.get("target_epoch") or state.get("services"):
        kinds.append("service_epoch")
    # 显式 allow_stale / verify 也保留 service_epoch（判定里对失效更宽容）
    _ = verify_action
    return kinds


def _match_account(entity: Mapping[str, Any], account: str) -> bool:
    low = _s(account).lower()
    if not low:
        return False
    for key in ("account", "username", "user", "user_id", "name"):
        if _s(entity.get(key)).lower() == low:
            return True
    label = _s(entity.get("label")).lower()
    if label and (label == low or label.split(":")[-1] == low or label.endswith(":" + low)):
        return True
    return False


def _session_matches_account(state: Mapping[str, Any], session: Mapping[str, Any],
                             account: str) -> bool:
    low = _s(account).lower()
    if not low:
        return False
    if _s(session.get("account")).lower() == low:
        return True
    cid = _s(session.get("credential_id"))
    cred = (state.get("credentials") or {}).get(cid)
    if isinstance(cred, Mapping) and _match_account(cred, account):
        return True
    return False


def _cred_usable(cred: Mapping[str, Any]) -> bool:
    if cred.get("stale"):
        return False
    return _s(cred.get("status") or "unknown").lower() not in _BAD_CRED


def _session_usable(state: Mapping[str, Any], session: Mapping[str, Any]) -> bool:
    if session.get("stale"):
        return False
    if _s(session.get("status") or "").lower() != "open":
        return False
    cid = _s(session.get("credential_id"))
    if cid:
        cred = (state.get("credentials") or {}).get(cid)
        if isinstance(cred, Mapping) and not _cred_usable(cred):
            return False
    return True


def _status_brief(kind: str, key: str, ent: Mapping[str, Any]) -> str:
    label = KIND_LABELS.get(kind, kind)
    if kind == "credential":
        return f"凭据 #{key} {ent.get('status') or 'unknown'}" + (
            f"（{ent.get('stale_reason')}）" if ent.get("stale_reason") else "")
    if kind == "session":
        return f"会话 #{key} {ent.get('status') or 'unknown'}" + (
            f"（{ent.get('stale_reason')}）" if ent.get("stale_reason") else "")
    return f"{label} #{key}"


def _remedy_text(kind: str, parts: Mapping[str, Any], c: Mapping[str, Any]) -> str:
    account = _s(parts.get("account"))
    workspace = _s(parts.get("workspace"))
    if kind == "auth":
        target = account or "当前账号"
        return f"重新登录/获取有效身份（{target}）后再试：不要复用已失效凭据/会话"
    if kind == "session_valid":
        target = account or _s(parts.get("session_id")) or "当前账号"
        return f"重新登录/续期 {target} 的会话，拿到新的 open 会话后再试"
    if kind == "workspace_mounted":
        target = workspace or "当前工作区"
        return f"重新挂载/激活工作区 `{target}` 并确认 mounted=true（必要时重新 import/上传）后再试"
    if kind == "route_reachable":
        method = _s(parts.get("method")) or "GET"
        target = _s(parts.get("url")) or _s(parts.get("path")) or "目标入口"
        return f"先复核路由 `{method} {target}`：GET/HEAD 或重新发现真实入口；404/5xx 先换入口或等恢复"
    if kind == "service_epoch":
        target = _s(parts.get("hostkey")) or _s(parts.get("host")) or "目标服务"
        return (f"先复核目标世代/地址 `{target}` 并重新探测服务：重启/迁移后旧地址、"
                "旧路由、旧会话不得复用；确认后再重新标记路由/会话/工作区")
    return REMEDY_HINTS.get(kind, "先补齐该前提后再重试")


def _eval_auth(state: Mapping[str, Any], parts: Mapping[str, Any],
               c: Mapping[str, Any]) -> tuple[bool, str]:
    account = _s(parts.get("account"))
    creds = list((state.get("credentials") or {}).values())
    sessions = list((state.get("sessions") or {}).values())
    cred_id = _s(c.get("credential_id") or c.get("cred_id"))
    if cred_id:
        cred = (state.get("credentials") or {}).get(cred_id)
        if not isinstance(cred, Mapping):
            return False, f"指定凭据 #{cred_id} 不存在"
        creds = [cred]
        sessions = [s for s in sessions if _s(s.get("credential_id")) == cred_id]
    elif account:
        creds = [x for x in creds if _match_account(x, account)]
        sessions = [x for x in sessions if _session_matches_account(state, x, account)]
        if not creds and not sessions:
            return False, f"账号 `{account}` 无凭据/会话记录（需先登录）"
    good_creds = [x for x in creds if _cred_usable(x)]
    good_sessions = [x for x in sessions if _session_usable(state, x)]
    if good_creds or good_sessions:
        bits: list[str] = []
        if good_creds:
            ids = ",".join(_s(x.get("key") or x.get("id")) for x in good_creds[:3])
            bits.append(f"有效凭据 #{ids}")
        if good_sessions:
            ids = ",".join(_s(x.get("key") or x.get("id")) for x in good_sessions[:3])
            bits.append(f"开放会话 #{ids}")
        who = f"账号 `{account}`：" if account else ""
        return True, who + "、".join(bits)
    bad: list[str] = []
    for x in creds[:3]:
        if not _cred_usable(x):
            bad.append(_status_brief("credential", _s(x.get("key") or x.get("id")), x))
    for x in sessions[:3]:
        if not _session_usable(state, x):
            bad.append(_status_brief("session", _s(x.get("key") or x.get("id")), x))
    if bad:
        return False, "无有效凭据/会话：" + "；".join(bad)
    return False, "无凭据/会话记录（需先登录获取身份）"


def _eval_session(state: Mapping[str, Any], parts: Mapping[str, Any],
                  _c: Mapping[str, Any]) -> tuple[bool, str]:
    sessions = state.get("sessions") or {}
    sid = _s(parts.get("session_id"))
    if sid:
        s = sessions.get(sid)
        if not isinstance(s, Mapping):
            return False, f"会话 #{sid} 不存在（需重新登录建立新会话）"
        if _session_usable(state, s):
            who = f"（账号 {s.get('account')}）" if s.get("account") else ""
            return True, f"会话 #{sid} open{who}"
        reason = _s(s.get("stale_reason") or s.get("status") or "stale")
        return False, f"会话 #{sid} 不可用（{reason}）"
    account = _s(parts.get("account"))
    if account:
        pool = [s for s in sessions.values() if _session_matches_account(state, s, account)]
        who = f"账号 `{account}` "
    else:
        pool = list(sessions.values())
        who = ""
    good = [s for s in pool if _session_usable(state, s)]
    if good:
        ids = ",".join(_s(x.get("key") or x.get("id")) for x in good[:3])
        return True, f"{who}开放会话 #{ids}"
    if pool:
        bits = [_status_brief("session", _s(x.get("key") or x.get("id")), x) for x in pool[:3]]
        return False, f"{who}无有效会话：" + "；".join(bits)
    return False, f"{who}无会话记录（需重新登录建立会话）"


def _eval_workspace(state: Mapping[str, Any], parts: Mapping[str, Any],
                    _c: Mapping[str, Any]) -> tuple[bool, str]:
    key = _s(parts.get("workspace"))
    workspaces = state.get("workspaces") or {}
    if not key:
        return False, "未指定工作区且无活动/唯一工作区（先确认工作区）"
    w = workspaces.get(key)
    if not isinstance(w, Mapping):
        return False, f"工作区 `{key}` 未登记（先 set_workspace/挂载确认）"
    if w.get("stale"):
        reason = _s(w.get("stale_reason") or "stale")
        return False, f"工作区 `{key}` 已失效（{reason}）；需重新挂载/激活"
    mounted = w.get("mounted")
    if mounted is True:
        extra = f"（mount={_clip(w.get('mount'), 50)}）" if w.get("mount") else ""
        return True, f"工作区 `{key}` 已挂载{extra}"
    if mounted is False:
        return False, f"工作区 `{key}` 未挂载（mounted=false）"
    return False, f"工作区 `{key}` 挂载状态未知（mounted 未确认；需重新挂载）"


def _eval_route(parts: Mapping[str, Any], _c: Mapping[str, Any]) -> tuple[bool, str]:
    r = parts.get("route")
    if not isinstance(r, Mapping):
        target = _s(parts.get("url")) or _s(parts.get("path")) or "(未提供 URL/路径)"
        return False, f"路由未登记/未发现：{target}"
    key = _s(r.get("key"))
    status = _s(r.get("status")).lower()
    if r.get("stale"):
        reason = _s(r.get("stale_reason") or "stale")
        return False, f"路由 `{key}` 已失效（{reason}）；需重新确认可达"
    if status == "ok":
        return True, f"路由 `{key}` 可达（ok）"
    if status == "auth_required":
        return True, f"路由 `{key}` 可达（需身份）"
    if status == "known":
        return False, f"路由 `{key}` 仅发现未验证（status=known）"
    if status == "not_found":
        return False, f"路由 `{key}` 不存在（404/not_found）"
    if status == "error":
        code = r.get("http_status")
        return False, f"路由 `{key}` 请求失败" + (f"（HTTP {code}）" if code else "（error）")
    if status == "stale":
        return False, f"路由 `{key}` 已失效（stale）"
    return False, f"路由 `{key}` 状态未知（{status or 'unknown'}）"


def _addr_matches(addr: Any, host: str, port: int) -> bool:
    raw = _s(addr)
    if not raw or not host:
        return False
    hp = wsmod._parse_target(raw)
    ah = str(hp.get("host") or "").lower()
    if not ah:
        ah = raw.lower().split("://")[-1].split("/")[0].split(":")[0]
    if ah != host.lower():
        return False
    ap = int(hp.get("port") or 0)
    if ap and port and ap != int(port):
        return False
    return True


def _expected_int(c: Mapping[str, Any], keys: Iterable[str]) -> int | None:
    for key in keys:
        if key not in c:
            continue
        val = c.get(key)
        if isinstance(val, Mapping):
            val = val.get("epoch", val.get("generation"))
        if isinstance(val, bool) or val in (None, ""):
            continue
        try:
            return int(val)
        except (TypeError, ValueError):
            continue
    return None


def _find_service(state: Mapping[str, Any], host: str, port: int) -> tuple[str, Mapping[str, Any]] | None:
    if not host:
        return None
    for key, svc in (state.get("services") or {}).items():
        if not isinstance(svc, Mapping):
            continue
        sh = str(svc.get("host") or "").lower()
        sp = int(svc.get("port") or 0)
        if not sh or sh != host.lower():
            continue
        if sp and port and sp != int(port):
            continue
        return _s(key), svc
    return None


def _eval_epoch(state: Mapping[str, Any], parts: Mapping[str, Any],
                c: Mapping[str, Any], *, verify: bool,
                explicit: bool = False) -> tuple[bool, str]:
    epoch_obj = state.get("target_epoch") if isinstance(state.get("target_epoch"), Mapping) else {}
    cur: int | None = None
    if epoch_obj.get("epoch") not in (None, ""):
        with contextlib.suppress(Exception):
            cur = int(epoch_obj.get("epoch"))
    expected = _expected_int(c, ("expected_epoch", "target_epoch", "epoch", "service_epoch"))
    if expected is not None:
        if cur is None:
            return False, f"当前目标世代未登记，无法确认候选期望的 epoch {expected}"
        if expected != cur:
            return False, f"候选基于旧世代 epoch {expected}，当前 epoch {cur}（需重新确认状态）"
    host = _s(parts.get("host")).lower()
    port = int(parts.get("port") or 0)
    if host:
        addr_map = state.get("addr_map") if isinstance(state.get("addr_map"), Mapping) else {}
        for old, new in addr_map.items():
            if _addr_matches(old, host, port):
                return False, f"地址 `{_s(old)}` 已迁移到 `{_s(new)}`（旧地址状态不可复用）"
        for old in _as_list(epoch_obj.get("old")):
            if _addr_matches(old, host, port):
                return False, f"地址 `{_s(old)}` 属于旧世代（已失效，需重新确认）"
        found = _find_service(state, host, port)
        if found is not None:
            key, svc = found
            exp_gen = _expected_int(c, ("expected_generation", "service_generation", "generation"))
            if exp_gen is not None:
                got = int(svc.get("generation") or 0)
                if got != exp_gen:
                    return False, (f"服务 `{key}` 世代已变为 {got}（候选基于 generation {exp_gen}）")
            if svc.get("stale"):
                reason = _s(svc.get("stale_reason") or "stale")
                if not verify:
                    return False, f"服务 `{key}` 已失效（{reason}）；重启/失效后需重新确认"
                return True, f"复核动作允许针对失效服务 `{key}` 重新确认（{reason}）"
            if _s(svc.get("status")).lower() in _BAD_SERVICE:
                return False, f"服务 `{key}` 当前状态 {svc.get('status')}（不可用）"
            return True, f"服务 `{key}` 属于当前世代" + (f"（epoch {cur}）" if cur is not None else "")
        addrs = _as_list(epoch_obj.get("addrs"))
        for addr in addrs:
            if _addr_matches(addr, host, port):
                return True, f"地址 `{_hostport(host, port)}` 属于当前目标世代" + (
                    f"（epoch {cur}）" if cur is not None else "")
        return True, "未发现旧地址/旧世代冲突" + (f"（当前 epoch {cur}）" if cur is not None else "")
    if explicit:
        return False, "候选未提供目标主机/地址，无法确认服务世代（需指定 host 或 url）"
    return True, "未指定目标主机（跳过世代校验）"


def _eval_precondition(kind: str, state: Mapping[str, Any], parts: Mapping[str, Any],
                       c: Mapping[str, Any], *, verify: bool,
                       explicit: bool = False) -> tuple[bool, str]:
    if kind == "auth":
        return _eval_auth(state, parts, c)
    if kind == "session_valid":
        return _eval_session(state, parts, c)
    if kind == "workspace_mounted":
        return _eval_workspace(state, parts, c)
    if kind == "route_reachable":
        return _eval_route(parts, c)
    if kind == "service_epoch":
        return _eval_epoch(state, parts, c, verify=verify, explicit=explicit)
    return False, f"未知前提 {kind}（无法确认，按未满足处理）"


def infer_preconditions(state: Any, candidate: Any) -> list[dict[str, Any]]:
    """推导并判定候选动作的前提（纯函数；``state`` 可为 WorldState/snapshot/dict）。

    返回每项 ``{"kind", "label", "satisfied", "detail", "remedy"}``；``kind`` 依次属于
    ``PRECONDITION_KINDS``（未知显式前提保留 ``unknown:*``）。候选可显式给
    ``requires``/``preconditions``（覆盖自动推导），否则按路由/账号/工作区/文本推断。
    """
    st = _state_dict(state)
    c = _normalise_candidate(candidate)
    parts = _resolve_context(st, c)
    prose = _prose(c)
    verify = _is_verify_action(c, prose)
    explicit_req = _explicit_requirements(c) is not None
    out: list[dict[str, Any]] = []
    for kind in _infer_kinds(st, c, parts):
        ok, detail = _eval_precondition(kind, st, parts, c, verify=verify, explicit=explicit_req)
        out.append({
            "kind": kind,
            "label": KIND_LABELS.get(kind, kind),
            "satisfied": bool(ok),
            "detail": detail,
            "remedy": "" if ok else _remedy_text(kind, parts, c),
        })
    return out


def _action_text(c: Mapping[str, Any]) -> str:
    for key in ("short", "label", "summary", "title", "action", "description", "detail", "name"):
        val = c.get(key)
        if isinstance(val, str) and val.strip():
            return _clip(val, 120)
    method = _s(c.get("method")).upper()
    url = _s(c.get("url"))
    if method or url:
        return _clip(f"{method} {url}".strip(), 120)
    return f"候选 {c.get('id') or ''}".strip()


def check_candidate(state: Any, candidate: Any, *, index: int = 0) -> dict[str, Any]:
    """判定单个候选：返回带 ``preconditions`` / ``unmet`` / ``available`` 的结果 dict。"""
    st = _state_dict(state)
    c = _normalise_candidate(candidate, index)
    parts = _resolve_context(st, c)
    prose = _prose(c)
    verify = _is_verify_action(c, prose)
    explicit_req = _explicit_requirements(c) is not None
    preconditions: list[dict[str, Any]] = []
    for kind in _infer_kinds(st, c, parts):
        ok, detail = _eval_precondition(kind, st, parts, c, verify=verify, explicit=explicit_req)
        preconditions.append({
            "kind": kind,
            "label": KIND_LABELS.get(kind, kind),
            "satisfied": bool(ok),
            "detail": detail,
            "remedy": "" if ok else _remedy_text(kind, parts, c),
        })
    missing = [p for p in preconditions if not p["satisfied"]]
    remedies: list[dict[str, str]] = []
    seen_remedy: set[str] = set()
    for p in missing:
        text = _s(p.get("remedy"))
        if text and text not in seen_remedy:
            seen_remedy.add(text)
            remedies.append({"kind": p["kind"], "text": text})
    satisfied = all(p["satisfied"] for p in preconditions)
    # 自动推导前提时至少要有一项；显式 requires: [] 表示"无前提"
    explicit = _explicit_requirements(c)
    if explicit is not None and len(explicit) == 0:
        satisfied = True
    raw_hyp = _s(c.get("hypothesis") or c.get("hypothesis_id") or c.get("brief_hypothesis"))
    candidate_view = _safe_public_candidate(c)
    candidate_view["id"] = _s(c.get("id"))
    if not candidate_view.get("endpoints") and parts.get("path"):
        candidate_view["endpoints"] = [_s(parts.get("path"))]
    if not candidate_view.get("methods") and parts.get("method"):
        candidate_view["methods"] = [_s(parts.get("method"))]
    if not candidate_view.get("identities") and not candidate_view.get("identity") and parts.get("account"):
        candidate_view["identities"] = [_s(parts.get("account"))]
    if not candidate_view.get("url") and parts.get("url"):
        candidate_view["url"] = _s(parts.get("url"))
    return {
        "id": _s(c.get("id")),
        "kind": _s(c.get("kind")) or "candidate",
        "action": _action_text(c),
        "detail": _clip(c.get("detail") or c.get("description") or c.get("action") or "", 300),
        "method": _s(parts.get("method")),
        "url": _s(parts.get("url")),
        "host": _s(parts.get("host")),
        "port": int(parts.get("port") or 0),
        "path": _s(parts.get("path")),
        "workspace": _s(parts.get("workspace")),
        "account": _s(parts.get("account")),
        "session_id": _s(parts.get("session_id")),
        "hypothesis": raw_hyp,
        "source": _s(c.get("source")) or "candidate",
        "preconditions": preconditions,
        "satisfied": bool(satisfied),
        "available": bool(satisfied),
        "blocked": False,
        "blocked_by_negative": False,
        "unmet": [p["kind"] for p in missing],
        "unmet_details": [{"kind": p["kind"], "detail": p["detail"]} for p in missing],
        "remedies": remedies,
        "remedy": "；".join(r["text"] for r in remedies),
        "negative": None,
        "candidate": candidate_view,
    }


# 兼容命名：纯函数版候选评估（注意：store 层异步评估见 ``analyze_store``）
evaluate_candidate = check_candidate


# --------------------------------------------------------------------------- #
# 失效事实
# --------------------------------------------------------------------------- #
def _collect_stale_facts(state: Mapping[str, Any]) -> list[dict[str, Any]]:
    st = _state_dict(state)
    facts: list[dict[str, Any]] = []

    def add(kind: str, key: str, reason: str, detail: str) -> None:
        facts.append({"kind": kind, "key": key, "reason": reason, "detail": detail})

    epoch = st.get("target_epoch") if isinstance(st.get("target_epoch"), Mapping) else {}
    addr_map = st.get("addr_map") if isinstance(st.get("addr_map"), Mapping) else {}
    old_addrs = [_s(x) for x in _as_list(epoch.get("old")) if _s(x)]
    covered_old = set(old_addrs)
    for old in old_addrs:
        hp = wsmod._parse_target(old)
        oh, op = str(hp.get("host") or ""), int(hp.get("port") or 0)
        new_target = ""
        for ok, nv in addr_map.items():
            if _addr_matches(ok, oh, op):
                new_target = _s(nv)
                break
        detail = f"旧地址 `{old}` 已失效" + (f"（已迁移到 `{new_target}`）" if new_target else "（旧世代）")
        add("epoch", old, "old_address", detail)
    for old, new in addr_map.items():
        if any(_addr_matches(old, str(wsmod._parse_target(x).get("host") or ""),
                             int(wsmod._parse_target(x).get("port") or 0)) for x in covered_old):
            continue
        add("epoch", _s(old), "address_migrated", f"旧地址 `{_s(old)}` 已迁移到 `{_s(new)}`（旧状态不可复用）")

    for key, svc in (st.get("services") or {}).items():
        if not isinstance(svc, Mapping):
            continue
        if svc.get("stale"):
            reason = _s(svc.get("stale_reason") or "stale")
            extra = ""
            if int(svc.get("restart_count") or 0) > 0:
                extra = f"；重启×{int(svc.get('restart_count') or 0)}"
            add("service", _s(key), reason, f"服务 `{_s(key)}` 已失效（{reason}{extra}）")
        elif _s(svc.get("status")).lower() in _BAD_SERVICE:
            add("service", _s(key), _s(svc.get("status")), f"服务 `{_s(key)}` 当前 {_s(svc.get('status'))}（不可用）")
    for key, port in (st.get("ports") or {}).items():
        if not isinstance(port, Mapping):
            continue
        state_txt = _s(port.get("state")).lower()
        if port.get("stale") or state_txt in ("closed", "down"):
            reason = _s(port.get("stale_reason") or state_txt or "stale")
            add("port", _s(key), reason, f"端口 `{_s(key)}` 已失效/关闭（{reason}）")
    for key, cred in (st.get("credentials") or {}).items():
        if not isinstance(cred, Mapping):
            continue
        status_txt = _s(cred.get("status") or "unknown").lower()
        if cred.get("stale") or status_txt in _BAD_CRED:
            why = _s(cred.get("stale_reason") or status_txt)
            acct = f"（账号 {cred.get('account')}）" if cred.get("account") else ""
            add("credential", _s(key), why,
                f"凭据 #{_s(key)}{acct} 已失效：{status_txt}/{why}")
    for key, sess in (st.get("sessions") or {}).items():
        if not isinstance(sess, Mapping):
            continue
        if sess.get("stale") or _s(sess.get("status") or "").lower() != "open":
            why = _s(sess.get("stale_reason") or sess.get("status") or "stale")
            acct = f"（账号 {sess.get('account')}）" if sess.get("account") else ""
            add("session", _s(key), why,
                f"会话 #{_s(key)}{acct} 已失效：{_s(sess.get('status') or 'stale')}/{why}")
    for key, w in (st.get("workspaces") or {}).items():
        if not isinstance(w, Mapping):
            continue
        if w.get("stale"):
            why = _s(w.get("stale_reason") or "stale")
            add("workspace", _s(key), why, f"工作区 `{_s(key)}` 已失效（{why}）；mounted 状态需重新确认")
        elif w.get("mounted") is False:
            add("workspace", _s(key), "not_mounted", f"工作区 `{_s(key)}` 未挂载（mounted=false）")
    for key, r in (st.get("routes") or {}).items():
        if not isinstance(r, Mapping):
            continue
        status_txt = _s(r.get("status") or "unknown").lower()
        if r.get("stale"):
            why = _s(r.get("stale_reason") or "stale")
            add("route", _s(key), why, f"路由 `{_s(key)}` 已失效（{why}）")
        elif status_txt in ("not_found", "error", "stale"):
            code = f"（HTTP {r.get('http_status')}）" if r.get("http_status") else ""
            add("route", _s(key), status_txt, f"路由 `{_s(key)}` 当前 {status_txt}{code}（不可用）")
    for key, ver in (st.get("versions") or {}).items():
        if isinstance(ver, Mapping) and ver.get("stale"):
            why = _s(ver.get("stale_reason") or "stale")
            add("version", _s(key), why, f"版本 `{_s(key)}`={_s(ver.get('version'))} 已失效（{why}）")
    for key, note in (st.get("notes") or {}).items():
        if isinstance(note, Mapping) and note.get("stale"):
            why = _s(note.get("stale_reason") or "stale")
            add("note", _s(key), why, f"资源/笔记 `{_s(key)}` 已失效（{why}）")
    for key, acc in (st.get("accounts") or {}).items():
        if isinstance(acc, Mapping) and (acc.get("stale") or _s(acc.get("status")).lower() == "invalid"):
            why = _s(acc.get("stale_reason") or acc.get("status") or "stale")
            add("account", _s(key), why, f"账号 `{_s(key)}` 已失效（{why}）")
    return facts


def stale_facts(state: Any, *, limit: int | None = 12) -> list[dict[str, Any]]:
    """列出不能再当现状用的失效事实（服务/会话/路由/工作区/凭据/旧地址…）。"""
    facts = _collect_stale_facts(state)
    if limit is None:
        return facts
    lim = max(0, int(limit or 0))
    return facts[:lim]


# --------------------------------------------------------------------------- #
# 题面假设 / 负证据对接
# --------------------------------------------------------------------------- #
def _fallback_hypotheses(items: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seq = items if isinstance(items, (list, tuple)) else [items]
    for i, item in enumerate(seq or []):
        if isinstance(item, Mapping):
            h = dict(item)
        elif isinstance(item, str) and item.strip():
            h = {"title": item, "summary": item, "hypothesis": item}
        else:
            continue
        h.setdefault("id", f"BH{i + 1}")
        h.setdefault("title", h.get("summary") or h.get("hypothesis") or h.get("claim") or "")
        h.setdefault("summary", h.get("hypothesis") or h.get("claim") or h.get("title") or "")
        h.setdefault("actions", [])
        h.setdefault("hypothesis", h.get("summary") or h.get("title") or "")
        out.append(h)
    return out


def _normalise_hypotheses(brief: Any = None, hypotheses: Any = None) -> list[dict[str, Any]]:
    """把题面/假设列表归一为非 guard 的假设（借用 brief_hypotheses，失败时降级）。"""
    bh = None
    with contextlib.suppress(Exception):
        from qsight.core import brief_hypotheses as bhmod
        bh = bhmod
    raw: Any = None
    if hypotheses is not None:
        raw = hypotheses
    elif brief is not None:
        with contextlib.suppress(Exception):
            if bh is not None and isinstance(brief, Mapping) and (
                    "hypotheses" in brief or "signals" in brief):
                raw = brief.get("hypotheses") or []
            elif bh is not None:
                data = bh.analyze_brief(brief)
                raw = data.get("hypotheses") or []
    if raw is None and brief is not None and not isinstance(brief, Mapping):
        raw = []
    out: list[dict[str, Any]] = []
    if bh is not None:
        with contextlib.suppress(Exception):
            out = [dict(h) for h in bh._normalise_hypotheses(raw or [])]
    if not out:
        out = _fallback_hypotheses(raw or [])
    # 过滤 guard（纪律约束不是候选动作）
    out = [h for h in out if _s(h.get("role")).lower() not in ("guard", "discipline")]
    for i, h in enumerate(out):
        if not h.get("id"):
            h["id"] = f"BH{i + 1}"
        if not h.get("title"):
            h["title"] = h.get("summary") or h.get("key") or ""
        if not isinstance(h.get("actions"), list):
            h["actions"] = []
    return out[:8]


def _resolve_hypothesis_ref(raw: Any, hyps: list[dict[str, Any]]) -> str:
    r = _s(raw)
    if not r:
        return ""
    rl = r.lower()
    for h in hyps:
        ids = {_s(h.get(k)).lower() for k in ("id", "key", "family") if _s(h.get(k))}
        if rl in ids:
            return _s(h.get("id"))
    if len(rl) >= 3:
        for h in hyps:
            hay = " ".join([_s(h.get("title")), _s(h.get("summary")), _s(h.get("key")),
                            _s(h.get("family"))]).lower()
            if rl in hay:
                return _s(h.get("id"))
    return r


def _auto_match_hypothesis(action: Mapping[str, Any], hyps: list[dict[str, Any]]) -> str:
    if not hyps:
        return ""
    text = " ".join([_s(action.get("action")), _s(action.get("detail")), _s(action.get("url")),
                     _s(action.get("path")), _s(action.get("method"))]).lower()
    path = _s(action.get("path")).lower()
    best_id = ""
    best_score = 0
    for h in hyps:
        hay_bits = [_s(h.get(k)) for k in ("id", "key", "family", "title", "summary", "tactic")]
        hay_bits.extend(_s(t) for t in _as_list(h.get("tags")))
        for a in _as_list(h.get("actions")):
            if isinstance(a, Mapping):
                hay_bits.extend([_s(a.get(k)) for k in ("short", "summary", "action", "criterion")])
        hay = " ".join(hay_bits).lower()
        score = 0
        if path and path not in ("/", "") and path in hay:
            score += 4
        tokens = set(re.findall(r"[a-z][a-z0-9_-]{2,}", text)) - _STOP_TOKENS
        for tok in tokens:
            if tok in hay:
                score += 1
        for kw in _GENERIC_HINTS:
            if kw in text and kw in hay:
                score += 2
        if score > best_score:
            best_score, best_id = score, _s(h.get("id"))
    return best_id if best_score >= 2 else ""


def _apply_hypothesis_links(actions: list[dict[str, Any]], hyps: list[dict[str, Any]]) -> None:
    for a in actions:
        raw = _s(a.get("hypothesis"))
        if raw:
            a["hypothesis"] = _resolve_hypothesis_ref(raw, hyps) or raw
        else:
            a["hypothesis"] = _auto_match_hypothesis(a, hyps)


def _hypothesis_views(hyps: list[dict[str, Any]],
                      actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id = {_s(a.get("id")): a for a in actions}
    views: list[dict[str, Any]] = []
    known: set[str] = set()

    def build(h: Mapping[str, Any]) -> None:
        hid = _s(h.get("id"))
        if not hid or hid in known:
            return
        known.add(hid)
        linked = [_s(a.get("id")) for a in actions
                  if _s(a.get("hypothesis")).lower() == hid.lower()]
        val = h.get("priority")
        with contextlib.suppress(Exception):
            val = int(val)
        views.append({
            "id": hid,
            "title": _clip(h.get("title") or h.get("summary") or h.get("key") or "", 80),
            "summary": _clip(h.get("summary") or h.get("hypothesis") or "", 180),
            "priority": val if isinstance(val, int) else None,
            "tactic": _s(h.get("tactic")),
            "key": _s(h.get("key")),
            "candidates": linked,
        })

    for h in hyps:
        if isinstance(h, Mapping):
            build(h)
    for a in actions:
        hid = _s(a.get("hypothesis"))
        if hid and hid not in known:
            build({"id": hid, "title": ""})
    _ = by_id
    return views


def _refresh_plan(plan: dict[str, Any]) -> None:
    actions = plan.get("actions") or []
    plan["satisfied"] = [a["id"] for a in actions if a.get("satisfied")]
    plan["unmet"] = [a["id"] for a in actions if not a.get("satisfied")]
    plan["blocked"] = [a["id"] for a in actions if a.get("blocked")]
    plan["available"] = [a["id"] for a in actions if a.get("available")]
    plan["unmet_preconditions"] = {
        a["id"]: list(a.get("unmet") or []) for a in actions if a.get("unmet")}
    plan["remedies"] = _collect_remedies(actions)
    plan["hypotheses"] = _hypothesis_views(plan.get("hypotheses") or [], actions)
    plan["counts"] = {
        "actions": len(actions), "satisfied": len(plan["satisfied"]),
        "unmet": len(plan["unmet"]), "available": len(plan["available"]),
        "blocked": len(plan["blocked"]), "stale_facts": len(plan.get("stale_facts") or []),
    }


def _collect_remedies(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bucket: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for a in actions:
        for p in a.get("preconditions") or []:
            if p.get("satisfied"):
                continue
            text = _s(p.get("remedy")) or REMEDY_HINTS.get(p.get("kind"), "")
            if not text:
                continue
            key = (_s(p.get("kind")), text)
            if key not in bucket:
                bucket[key] = {"kind": key[0], "text": text, "actions": []}
                order.append(key)
            if a["id"] not in bucket[key]["actions"]:
                bucket[key]["actions"].append(a["id"])
    return [bucket[k] for k in order]


# --------------------------------------------------------------------------- #
# 候选生成 / 纯函数分析
# --------------------------------------------------------------------------- #
def _derive_candidates(state: Mapping[str, Any], hyps: list[dict[str, Any]],
                       *, limit: int = 16) -> list[dict[str, Any]]:
    lim = max(0, int(limit))
    out: list[dict[str, Any]] = []
    # 给世界状态路由留出至少一半名额：题面假设动作是方向，已登记路由才是可落地的候选。
    hyp_cap = min(max(2, lim // 3), 6) if hyps else 0
    for h in hyps:
        if len(out) >= hyp_cap:
            break
        hid = _s(h.get("id"))
        for j, a in enumerate(_as_list(h.get("actions"))[:2]):
            if len(out) >= hyp_cap:
                break
            if not isinstance(a, Mapping):
                continue
            aid = _s(a.get("id")) or f"{hid}.A{j + 1}"
            short = _s(a.get("short") or a.get("summary") or a.get("action") or a.get("title"))
            detail = _s(a.get("action") or a.get("summary") or short)
            out.append({
                "id": aid, "kind": "hypothesis_action", "short": short or detail,
                "summary": short or detail, "action": short or detail, "detail": detail,
                "hypothesis": hid, "tools": list(_as_list(a.get("tools"))),
                "tactic": _s(a.get("tactic") or h.get("tactic")), "source": "brief",
            })
    routes = state.get("routes") or {}
    route_cap = max(0, lim - len(out))
    if route_cap and routes:
        def rank(k: str) -> tuple[int, int, str]:
            r = routes.get(k) if isinstance(routes.get(k), Mapping) else {}
            st = _s(r.get("status")).lower()
            return (1 if r.get("stale") else 0,
                    0 if st in ("ok", "auth_required") else 1, str(k))
        for ri, k in enumerate(sorted(routes, key=rank)[:route_cap]):
            r = routes.get(k) if isinstance(routes.get(k), Mapping) else {}
            mid = _s(r.get("method") or str(k).split(" ", 1)[0] or "*").upper()
            url = _s(r.get("url") or "")
            rid = f"R{ri + 1}"
            out.append({
                "id": rid, "kind": "route", "short": f"{mid} {url}".strip(),
                "summary": f"{mid} {url}".strip(), "action": f"{mid} {url}".strip(),
                "method": "" if mid == "*" else mid, "url": url,
                "host": _s(r.get("host")), "port": int(r.get("port") or 0),
                "path": _s(r.get("path")), "workspace": _s(r.get("workspace")),
                "account": _s(r.get("account")), "requires_auth": r.get("requires_auth"),
                "source": "world_state",
            })
    return out[:lim]


def _candidate_list(candidates: Any) -> list[Any] | None:
    if candidates is None:
        return None
    if isinstance(candidates, (str, Mapping)):
        return [candidates]
    try:
        return list(candidates)
    except TypeError:
        return [candidates]


def analyze(
    state: Any,
    candidates: Any = None,
    *,
    brief: Any = None,
    hypotheses: Any = None,
    limit: int = 16,
    stale_limit: int = 12,
    negative: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """纯函数前提分析：给定世界状态与候选（缺省自动从题面/路由生成），返回结构化 plan。"""
    st = _state_dict(state)
    hyps = _normalise_hypotheses(brief, hypotheses)
    lim = max(0, int(16 if limit is None else limit))
    raw = _candidate_list(candidates)
    if raw is None:
        cand_list = _derive_candidates(st, hyps, limit=lim)
    else:
        cand_list = raw[:lim] if lim else []
    actions: list[dict[str, Any]] = []
    used: dict[str, int] = {}
    for i, cand in enumerate(cand_list):
        act = check_candidate(st, cand, index=i)
        base = _s(act.get("id"))
        count = used.get(base, 0)
        used[base] = count + 1
        if count:
            new_id = f"{base}-{count + 1}"
            act["id"] = new_id
            if isinstance(act.get("candidate"), dict):
                act["candidate"]["id"] = new_id
        actions.append(act)
    _apply_hypothesis_links(actions, hyps)
    passed = negative if isinstance(negative, Mapping) else {}
    for act in actions:
        neg = passed.get(act["id"])
        if isinstance(neg, Mapping):
            act["negative"] = dict(neg)
            act["blocked"] = bool(neg.get("blocked"))
            act["blocked_by_negative"] = act["blocked"]
            act["available"] = bool(act.get("satisfied")) and not act["blocked"]
    all_stale = _collect_stale_facts(st)
    epoch = copy.deepcopy(st.get("target_epoch") or {})
    plan: dict[str, Any] = {
        "task_id": _s(st.get("task_id")),
        "epoch": epoch,
        "addr_map": dict(st.get("addr_map") or {}),
        "actions": actions,
        "satisfied": [], "unmet": [], "available": [], "blocked": [],
        "unmet_preconditions": {}, "remedies": [],
        "stale_facts": all_stale[: max(0, int(stale_limit))],
        "stale_total": len(all_stale),
        "hypotheses": [dict(h) for h in hyps],
        "negative_checked": bool(passed), "negative_records": len(passed),
        "negative_invalidated": 0, "counts": {},
    }
    _refresh_plan(plan)
    return plan


plan = analyze


# --------------------------------------------------------------------------- #
# 渲染
# --------------------------------------------------------------------------- #
def _hyp_state_label(action: Mapping[str, Any] | None) -> str:
    if not action:
        return "已省略"
    if action.get("blocked"):
        return "负证据拦截"
    if action.get("available"):
        return "可行动作"
    missing = [str(x) for x in (action.get("unmet") or [])]
    return "缺 " + ",".join(missing) if missing else "前提未满足"


def _render_action_line(action: Mapping[str, Any], *, show_missing: bool) -> str:
    aid = _s(action.get("id"))
    text = _clip(action.get("action") or action.get("detail") or "", 92)
    bits: list[str] = []
    pre = [p for p in (action.get("preconditions") or []) if isinstance(p, Mapping)]
    if show_missing:
        miss = [p for p in pre if not p.get("satisfied")]
        if miss:
            bits.append("缺：" + "、".join(
                f"{_s(p.get('kind'))}（{_clip(p.get('detail'), 46)}）" for p in miss[:4]))
            shorts: list[str] = []
            for p in miss:
                hint = _SHORT_REMEDY.get(_s(p.get("kind")))
                if hint and hint not in shorts:
                    shorts.append(hint)
            if shorts:
                bits.append("先补：" + "、".join(shorts[:4]))
    else:
        ok = [_s(p.get("kind")) for p in pre if p.get("satisfied")]
        if ok:
            bits.append("前提满足：" + ",".join(ok))
    if action.get("hypothesis"):
        bits.append(f"假设 {_s(action.get('hypothesis'))}")
    if action.get("blocked"):
        bits.append("✗ 负证据 closed 拦截")
    return f"- [{aid}] {text}" + ("｜" + "｜".join(bits) if bits else "")


def render_plan(plan: Mapping[str, Any], *, limit: int = 8, max_chars: int = 2600) -> str:
    """把 ``analyze``/``analyze_store`` 的结果渲染成有界的 planner 提示块。"""
    if not isinstance(plan, Mapping):
        return ""
    actions = [a for a in (plan.get("actions") or []) if isinstance(a, Mapping)]
    stale = [f for f in (plan.get("stale_facts") or []) if isinstance(f, Mapping)]
    hyps = [h for h in (plan.get("hypotheses") or []) if isinstance(h, Mapping)]
    neg_actions = [a for a in actions if isinstance(a.get("negative"), Mapping)]
    neg_records = int(plan.get("negative_records") or 0)
    neg_checked = bool(plan.get("negative_checked"))
    if not actions and not stale and not hyps and not (neg_records and neg_checked):
        return ""
    lim = max(1, int(limit or 8))
    lines: list[str] = ["## 世界状态前提推理（World Reasoner；状态会漂移，先看 unmet / stale 再行动）"]
    epoch = plan.get("epoch") if isinstance(plan.get("epoch"), Mapping) else {}
    if epoch:
        bits = ["epoch " + _s(epoch.get("epoch") or "0")]
        addrs = [_s(x) for x in _as_list(epoch.get("addrs")) if _s(x)]
        old = [_s(x) for x in _as_list(epoch.get("old")) if _s(x)]
        if addrs:
            bits.append("当前地址 " + ", ".join(addrs[:3]))
        if old:
            bits.append("旧地址 " + ", ".join(old[:3]) + "（已失效）")
        lines.append("- 当前目标世代：" + "｜".join(bits))

    lines.append("### 已满足（satisfied）")
    sat = [a for a in actions if a.get("satisfied")]
    if sat:
        for a in sat[:lim]:
            lines.append(_render_action_line(a, show_missing=False))
        if len(sat) > lim:
            lines.append(f"- ……另有 {len(sat) - lim} 个已满足前提的候选未展开")
    else:
        lines.append("- 无")

    lines.append("### 未满足（unmet；先补前提，不要重放）")
    unmet = [a for a in actions if not a.get("satisfied")]
    if unmet:
        for a in unmet[:lim]:
            lines.append(_render_action_line(a, show_missing=True))
        if len(unmet) > lim:
            lines.append(f"- ……另有 {len(unmet) - lim} 个缺前提候选未展开")
    else:
        lines.append("- 无")

    lines.append("### 可行动作（available actions）")
    avail = [a for a in actions if a.get("available")]
    blocked = [a for a in actions if a.get("blocked")]
    if avail:
        for a in avail[:lim]:
            bits = []
            if a.get("hypothesis"):
                bits.append(f"对应假设 {_s(a.get('hypothesis'))}")
            if a.get("method") or a.get("url"):
                bits.append("目标 " + _clip(f"{_s(a.get('method'))} {_s(a.get('url'))}".strip(), 80))
            lines.append(f"- [{_s(a.get('id'))}] {_clip(a.get('action') or '', 92)}"
                         + ("｜" + "｜".join(bits) if bits else ""))
        if len(avail) > lim:
            lines.append(f"- ……另有 {len(avail) - lim} 个可行动作未展开")
    else:
        lines.append("- 暂无；先按上面 unmet 的“先补”补齐前提（或换未测维度/入口）")
    if blocked:
        for a in blocked[:lim]:
            neg = a.get("negative") if isinstance(a.get("negative"), Mapping) else {}
            lines.append(f"- [{_s(a.get('id'))}] {_clip(a.get('action') or '', 80)} — ✗ 被 closed 负证据拦截"
                         + (f"：{_clip(neg.get('reason'), 80)}" if neg.get("reason") else ""))
    remedies = [r for r in (plan.get("remedies") or []) if isinstance(r, Mapping)]
    if remedies:
        lines.append("- 补前提动作（remedy；先做这些再重试 unmet 候选）：")
        for r in remedies[:lim]:
            lines.append(f"  - {{补前提}} {_clip(r.get('text'), 150)}")

    lines.append("### 失效事实（stale facts；不得当现状复用）")
    if stale:
        for f in stale[:lim]:
            lines.append("- " + _clip(f.get("detail") or f.get("key") or "", 170))
        total = int(plan.get("stale_total") or len(stale))
        if total > len(stale[:lim]):
            lines.append(f"- ……另有 {total - len(stale[:lim])} 条失效/不可用事实未展开")
    else:
        lines.append("- 无")

    if hyps:
        lines.append("### 题面假设关联（Brief Hypotheses；题面解析，非事实）")
        by_id = {_s(a.get("id")): a for a in actions}
        for h in hyps[:lim]:
            hid = _s(h.get("id"))
            p_txt = ""
            if isinstance(h.get("priority"), int):
                p_txt = f"[P{h.get('priority')}] "
            title = _clip(h.get("title") or h.get("summary") or "", 62)
            linked = [_s(x) for x in _as_list(h.get("candidates"))]
            if linked:
                desc = "；".join(f"{cid}（{_hyp_state_label(by_id.get(cid))}）" for cid in linked[:4])
                if len(linked) > 4:
                    desc += f"；另 {len(linked) - 4} 个"
            else:
                desc = "暂无对应候选"
            lines.append(f"- {hid} {p_txt}{title}：{desc}".replace("  ", " "))
        if len(hyps) > lim:
            lines.append(f"- ……另有 {len(hyps) - lim} 条假设未展开")

    blocked_any = False
    if neg_checked and (neg_actions or neg_records):
        lines.append("### 负证据校验（Negative Evidence；只在已测范围生效）")
        invalid = int(plan.get("negative_invalidated") or 0)
        if invalid:
            lines.append(f"- 已失效 {invalid} 条旧负证据（重启/世代变化）：不得再当 closed 拦截，相关方向需重新取证")
        if not neg_actions:
            lines.append(f"- 台账有 {neg_records} 条记录；本批候选未命中 closed 方向")
        for a in neg_actions[:lim]:
            neg = a.get("negative") if isinstance(a.get("negative"), Mapping) else {}
            if neg.get("blocked"):
                blocked_any = True
                line = (f"- [{_s(a.get('id'))}] 被 closed 负证据拦截"
                        + (f"：{_clip(neg.get('reason'), 90)}" if neg.get("reason") else ""))
                if a.get("hypothesis"):
                    line += f"｜涉及假设 {_s(a.get('hypothesis'))}"
                lines.append(line)
                unc = [_s(x) for x in _as_list(neg.get("uncovered_hypotheses")) if _s(x)]
                if unc:
                    lines.append("  仍可继续（未覆盖假设/新维度）："
                                 + "；".join(_clip(x, 44) for x in unc[:2]))
            else:
                unc = [_s(x) for x in _as_list(neg.get("uncovered_hypotheses")) if _s(x)]
                newd = [_s(x) for x in _as_list(neg.get("new_dimensions")) if _s(x)]
                bits = []
                if newd:
                    bits.append("新维度 " + ",".join(newd[:3]))
                if unc:
                    bits.append("未覆盖 " + "；".join(_clip(x, 34) for x in unc[:2]))
                if bits:
                    lines.append(f"- [{_s(a.get('id'))}] 未被拦截；" + "；".join(bits))
        if not blocked_any:
            lines.append("- 无 closed 命中；同方向换未覆盖维度/新入口仍可继续")

    text = "\n".join(lines)
    try:
        cap = int(max_chars or 0)
    except (TypeError, ValueError):
        cap = 0
    if cap > 0 and len(text) > cap:
        suffix = "\n…（前提推理已截断）"
        if cap <= len(suffix):
            return text[:cap]
        text = text[: cap - len(suffix)].rstrip() + suffix
    return text


def render(
    plan_or_state: Any,
    candidates: Any = None,
    *,
    brief: Any = None,
    hypotheses: Any = None,
    limit: int = 8,
    max_chars: int = 2600,
    **kwargs: Any,
) -> str:
    """同步渲染：可传 ``analyze`` 的 plan，或直接传状态/候选（内部先 analyze）。"""
    if isinstance(plan_or_state, Mapping) and "actions" in plan_or_state and "available" in plan_or_state:
        plan_obj = plan_or_state
    else:
        analyze_kw = {k: v for k, v in kwargs.items()
                      if k in ("stale_limit", "negative")}
        plan_obj = analyze(plan_or_state, candidates, brief=brief, hypotheses=hypotheses,
                           limit=kwargs.get("action_limit", 16), **analyze_kw)
    return render_plan(plan_obj, limit=limit, max_chars=max_chars)


# --------------------------------------------------------------------------- #
# store 层：加载 / 异步分析 / 负证据 / planner 入口
# --------------------------------------------------------------------------- #
async def load_state(store: Any, task_id: str, *, use_live: bool = True,
                     **build_kwargs: Any) -> dict[str, Any]:
    """读取（优先事件化活状态）并返回世界状态 snapshot dict；失败返回空状态。"""
    ws_obj: Any = None
    if use_live and not build_kwargs:
        with contextlib.suppress(Exception):
            from qsight.core import world_state_hooks as hooks

            ws_obj = await hooks.live_state(store, task_id)
    if ws_obj is None:
        with contextlib.suppress(Exception):
            ws_obj = await wsmod.WorldState.build_from_store(store, task_id, **build_kwargs)
    return _state_dict(ws_obj)


async def _negative_summary(store: Any, task_id: str) -> tuple[int, int, list[dict[str, Any]]]:
    recs: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        from qsight.core import negative_evidence as nmod

        recs = await nmod.load_negatives(store, task_id, valid_only=False)
    active = [r for r in recs if _s(r.get("state") or "active") != "invalidated"]
    invalid = [r for r in recs if _s(r.get("state") or "active") == "invalidated"]
    return len(active), len(invalid), recs


async def analyze_store(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    hypotheses: Any = None,
    candidates: Any = None,
    limit: int = 16,
    stale_limit: int = 12,
    include_negative: bool = True,
    state: Any = None,
) -> dict[str, Any]:
    """store 层分析：活状态 + 题面假设 + 负证据拦截 + 失效事实。"""
    st = _state_dict(state) if state is not None else await load_state(store, task_id)
    try:
        plan_obj = analyze(st, candidates, brief=brief, hypotheses=hypotheses,
                           limit=limit, stale_limit=stale_limit)
    except Exception:                                      # noqa: BLE001
        plan_obj = analyze({}, [], limit=0, stale_limit=0)
    if not include_negative:
        return plan_obj
    try:
        from qsight.core import negative_evidence as nmod
    except Exception:                                      # noqa: BLE001
        return plan_obj
    neg_checked = False
    for act in plan_obj.get("actions") or []:
        cand = act.get("candidate") if isinstance(act.get("candidate"), Mapping) else {}
        try:
            res = await nmod.evaluate_candidate(store, task_id, dict(cand))
        except Exception:                                  # noqa: BLE001
            continue
        if not isinstance(res, Mapping):
            continue
        neg_checked = True
        group = res.get("group") if isinstance(res.get("group"), Mapping) else {}
        neg = {
            "blocked": bool(res.get("blocked")),
            "allowed": bool(res.get("allowed", not res.get("blocked"))),
            "reason": _clip(res.get("reason"), 200),
            "by": list(_as_list(res.get("by"))),
            "uncovered_hypotheses": [_s(x) for x in _as_list(res.get("uncovered_hypotheses")) if _s(x)],
            "new_dimensions": [_s(x) for x in _as_list(res.get("new_dimensions")) if _s(x)],
            "group_closure": _s(group.get("closure")),
        }
        act["negative"] = neg
        act["blocked"] = bool(neg["blocked"])
        act["blocked_by_negative"] = act["blocked"]
        act["available"] = bool(act.get("satisfied")) and not act["blocked"]
    active_n, invalid_n, _recs = await _negative_summary(store, task_id)
    plan_obj["negative_checked"] = bool(neg_checked)
    plan_obj["negative_records"] = active_n
    plan_obj["negative_invalidated"] = invalid_n
    _refresh_plan(plan_obj)
    return plan_obj


reason = analyze_store


async def planner_context(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    hypotheses: Any = None,
    candidates: Any = None,
    limit: int = 8,
    max_chars: int = 2400,
    action_limit: int = 16,
    stale_limit: int = 12,
    include_negative: bool = True,
    state: Any = None,
) -> str:
    """给 planner 的一行入口：分析 + 负证据 + 渲染（任何异常/无内容返回空串）。"""
    try:
        plan_obj = await analyze_store(
            store, task_id, brief=brief, hypotheses=hypotheses, candidates=candidates,
            limit=action_limit, stale_limit=stale_limit,
            include_negative=include_negative, state=state)
        return render_plan(plan_obj, limit=limit, max_chars=max_chars)
    except Exception:                                      # noqa: BLE001
        return ""


async def render_context(store: Any, task_id: str, **kwargs: Any) -> str:
    """``planner_context`` 的别名（与 world_state.render_context 命名对齐）。"""
    return await planner_context(store, task_id, **kwargs)


async def available_actions(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    hypotheses: Any = None,
    candidates: Any = None,
    limit: int = 16,
    include_negative: bool = True,
    state: Any = None,
) -> list[dict[str, Any]]:
    """当前可执行的候选（前提全满足且未被 closed 负证据拦截）。"""
    plan_obj = await analyze_store(
        store, task_id, brief=brief, hypotheses=hypotheses, candidates=candidates,
        limit=limit, include_negative=include_negative, state=state)
    return [a for a in (plan_obj.get("actions") or []) if a.get("available")]


async def unmet_actions(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    hypotheses: Any = None,
    candidates: Any = None,
    limit: int = 16,
    include_negative: bool = True,
    state: Any = None,
) -> list[dict[str, Any]]:
    """缺前提的候选（含 precondition 明细与 remedy）。"""
    plan_obj = await analyze_store(
        store, task_id, brief=brief, hypotheses=hypotheses, candidates=candidates,
        limit=limit, include_negative=include_negative, state=state)
    return [a for a in (plan_obj.get("actions") or []) if not a.get("satisfied")]


# --------------------------------------------------------------------------- #
# 重启失效
# --------------------------------------------------------------------------- #
def _known_hosts(ws: Any) -> list[str]:
    """从 WorldState 里收集所有需要级联失效的目标地址（target="" 时用）。"""
    out: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        key = _s(value)
        if key and key not in seen:
            seen.add(key)
            out.append(key)

    for key in (getattr(ws, "services", None) or {}):
        add(key)
    epoch = getattr(ws, "target_epoch", None) or {}
    if isinstance(epoch, Mapping):
        for addr in _as_list(epoch.get("addrs")):
            add(addr)
        for addr in _as_list(epoch.get("old")):
            add(addr)
    for s in (getattr(ws, "sessions", None) or {}).values():
        if isinstance(s, Mapping) and s.get("host"):
            add(_hostport(s.get("host"), s.get("port")))
    for r in (getattr(ws, "routes", None) or {}).values():
        if isinstance(r, Mapping) and r.get("host"):
            add(_hostport(r.get("host"), r.get("port")))
    for w in (getattr(ws, "workspaces", None) or {}).values():
        if isinstance(w, Mapping) and w.get("host"):
            add(_hostport(w.get("host"), w.get("port")))
    return out


def _merge_changed(dst: dict[str, list[str]], src: Any) -> None:
    if not isinstance(src, Mapping):
        return
    for key in ("services", "ports", "sessions", "routes", "workspaces", "versions"):
        vals = [_s(x) for x in _as_list(src.get(key)) if _s(x)]
        bucket = dst.setdefault(key, [])
        for v in vals:
            if v not in bucket:
                bucket.append(v)


async def invalidate_state(ws: Any, *, target: str = "", targets: Iterable[Any] | None = None,
                           reason: str = "restart", evidence: str = "",
                           at: Any = None) -> dict[str, Any]:
    """就地让 WorldState 上的旧事实失效：服务/会话/路由/工作区/版本/笔记 + 落盘。

    ``target`` 给定时只作用于该目标；否则依次用显式 ``targets``、当前世代地址、
    所有服务地址、以及会话/路由/工作区上的 host。``kind="restart"`` 会累加重启计数。
    """
    addrs: list[str] = []
    if _s(target):
        addrs = [_s(target)]
    elif targets:
        addrs = [_s(x) for x in targets if _s(x)]
    else:
        epoch = getattr(ws, "target_epoch", None) or {}
        if isinstance(epoch, Mapping):
            addrs = [_s(x) for x in _as_list(epoch.get("addrs")) if _s(x)]
        if not addrs:
            addrs = [_s(x) for x in (getattr(ws, "services", None) or {}) if _s(x)]
        if not addrs:
            addrs = _known_hosts(ws)
    addrs = list(dict.fromkeys(a for a in addrs if a))
    changed: dict[str, list[str]] = {"services": [], "ports": [], "sessions": [],
                                      "routes": [], "workspaces": [], "versions": [],
                                      "notes": []}
    ev = _clip(evidence or f"目标重启信号（{reason}）", 400)
    for addr in addrs:
        with contextlib.suppress(Exception):
            res = await ws.invalidate_service(addr, kind="restart", reason=reason,
                                              evidence=ev, at=at)
            _merge_changed(changed, res)
    # 笔记没有挂在 invalidate_service 的级联里：按 host 补标 stale
    for key, note in (getattr(ws, "notes", None) or {}).items():
        if not isinstance(note, dict) or note.get("stale"):
            continue
        nh = _s(note.get("host"))
        if not nh:
            continue
        hit = False
        for addr in addrs:
            hp = wsmod._parse_target(addr)
            if _addr_matches(addr, nh, int(note.get("port") or 0)) or (
                    hp.get("host") and str(hp.get("host")).lower() == nh.lower()):
                hit = True
                break
        if hit:
            wsmod._mark_stale(note, reason=reason, evidence=ev,
                              at=wsmod._iso(at), status="stale")
            changed["notes"].append(_s(key))
    with contextlib.suppress(Exception):
        await ws.save()
    return {"ok": bool(addrs), "targets": addrs, "changed": changed,
            "stale_notes": len(changed["notes"])}


async def invalidate_after_restart(
    store: Any,
    task_id: str,
    *,
    target: str = "",
    reason: str = "restart",
    evidence: str = "",
    at: Any = None,
    invalidate_negative: bool = True,
) -> dict[str, Any]:
    """重启后失效入口：级联 stale（服务/会话/路由/工作区/版本/笔记）+ 旧负证据失效。

    先走事件化钩子 ``world_state_hooks.on_restart``（保持活状态缓存/落盘一致）；
    若它没找到任何可失效地址且未显式给 ``target``，用本模块的 ``invalidate_state``
    按实体 host 兜底。返回里带 ``stale`` / ``stale_counts`` 供调用方/测试核对。
    """
    tid = _s(task_id)
    out: dict[str, Any] = {
        "ok": False, "task_id": tid, "target": _s(target), "world_state": {},
        "negative_evidence_invalidated": [], "stale": {}, "stale_counts": {},
    }
    if not tid:
        return out
    ws_res: dict[str, Any] = {}
    try:
        from qsight.core import world_state_hooks as hooks

        ws_res = await hooks.on_restart(store, tid, target=_s(target), reason=reason,
                                        evidence=evidence, at=at) or {}
    except Exception:                                      # noqa: BLE001
        ws_res = {}
    did = bool(ws_res.get("ok")) and (
        bool(_s(target)) or bool(ws_res.get("invalidated")) or int(ws_res.get("stale_notes") or 0) > 0)
    if not did:
        # 兜底：按实体 host 收集地址（例如没有 service 资产、只有 session/route/workspace）
        try:
            ws_obj = await wsmod.WorldState.build_from_store(
                store, tid, persist=True, now=at, check_stale=False)
            fb = await invalidate_state(ws_obj, target=_s(target), reason=reason,
                                        evidence=evidence, at=at)
            if fb.get("ok"):
                ws_res = {
                    "ok": True, "fallback": True,
                    "invalidated": list(fb.get("targets") or []),
                    "stale_notes": int(fb.get("stale_notes") or 0),
                    "changed": fb.get("changed") or {},
                }
        except Exception:                                  # noqa: BLE001
            pass
    out["world_state"] = ws_res
    out["ok"] = bool(ws_res.get("ok"))
    if invalidate_negative:
        with contextlib.suppress(Exception):
            from qsight.core import negative_evidence as nmod

            ids = await nmod.invalidate_on_restart(
                store, tid, reason=f"target restarted: {_clip(reason or evidence or 'restart', 80)}")
            out["negative_evidence_invalidated"] = [int(x) for x in _as_list(ids)
                                                    if str(x).isdigit()]
    # 失效后重建（叠加持久化标记）统计 stale：ws/sessions/routes 等
    try:
        ws_after = await wsmod.WorldState.build_from_store(
            store, tid, persist=True, now=at, check_stale=False)
        snap = ws_after.snapshot()
        stale_map = {
            "services": [k for k, v in (snap.get("services") or {}).items()
                         if isinstance(v, Mapping) and v.get("stale")],
            "sessions": [k for k, v in (snap.get("sessions") or {}).items()
                         if isinstance(v, Mapping) and v.get("stale")],
            "routes": [k for k, v in (snap.get("routes") or {}).items()
                       if isinstance(v, Mapping) and v.get("stale")],
            "workspaces": [k for k, v in (snap.get("workspaces") or {}).items()
                           if isinstance(v, Mapping) and v.get("stale")],
            "credentials": [k for k, v in (snap.get("credentials") or {}).items()
                            if isinstance(v, Mapping) and v.get("stale")],
        }
        out["stale"] = stale_map
        out["stale_counts"] = {k: len(v) for k, v in stale_map.items()}
    except Exception:                                      # noqa: BLE001
        pass
    return out
