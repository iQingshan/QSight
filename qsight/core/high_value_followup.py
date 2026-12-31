"""docs/327 P1: high-value finding follow-up chains.

Three finding families must not stop at the first proof but get a concrete,
high-priority follow-up intent (dispatched through the persistent Goal engine):

* ``credential_impact`` — weak/default credential or a verified high finding
  that carries an authenticated session.  The follow-up **must** attempt the
  authenticated business impact: call the current credential via
  ``http_request(credential_id=...)`` (or ``identity_action(... probe_urls=...)``
  when a login is still needed) against config / biz / datasource endpoints.
  Token expiry/401 is handled by the credential lifecycle (same row auto
  re-login + replay); login-only proof stays ``vulnerable`` until an
  authenticated business response is written back to the finding.
* ``user_enumeration`` — confirm the oracle, then probe rate limiting, SMS
  sending abuse / captcha bypass and account-takeover paths.
* ``key_leakage`` — validate what the leaked key can actually do **only when
  the provider endpoint is inside the task's outbound scope** (egress policy).
  Out-of-scope provider keys must not be sent; the follow-up only records the
  scope boundary + offline capability assessment.

The module is intentionally pure/async helpers only: ``goal_engine`` calls
``ensure_followup_goals`` from ``ensure_chain_goals`` and renders the stored
script when dispatching the goal.  This keeps planner/refill hooks unchanged.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

KIND_CREDENTIAL = "credential_impact"
KIND_ENUM = "user_enumeration"
KIND_KEY = "key_leakage"
KIND_IMPACT = "impact_upgrade"
KINDS = (KIND_CREDENTIAL, KIND_ENUM, KIND_KEY, KIND_IMPACT)

#: concrete business surfaces the docs/327 P1 chain expects to try.
_BUSINESS_FAMILIES: tuple[tuple[str, str], ...] = (
    ("config", "/api/config"),
    ("biz", "/api/biz/orders"),
    ("datasource", "/api/datasource"),
)
MAX_ENDPOINTS = 4

# --------------------------------------------------------------------------- #
# classification
# --------------------------------------------------------------------------- #
_ENUM_RE = re.compile(
    r"用户枚举|账号枚举|用户名枚举|手机号枚举|邮箱枚举|"
    r"user\s*enumeration|username\s*enumeration|account\s*enumeration|"
    r"(?:用户|账号|用户名|手机号|邮箱).{0,14}(?:枚举|存在性|是否存在)|"
    r"(?:已注册|未注册|已存在|不存在).{0,28}(?:手机号|账号|用户|返回|验证码|提示)|"
    r"(?:已注册|未注册).{0,24}(?:code|验证码|请检查|号码不存在)",
    re.I,
)

_WEAK_CRED_RE = re.compile(
    r"弱口令|弱密码|默认口令|默认密码|默认凭据|默认账号|默认用户|初始口令|初始密码|"
    r"种子(?:管理员|账号|用户|口令|密码|凭据)|"
    r"弱\s*(?:password|credential|pass)|default\s+(?:admin\s+)?(?:account|credential|password)|"
    r"weak\s+(?:password|credential)|hard[-\s]?coded\s+(?:admin\s+)?(?:credential|password)|"
    r"(?:源码|前端|注释|配置).{0,12}(?:泄露|暴露|硬编码).{0,16}(?:账号|口令|密码|凭据)|"
    r"(?:硬编码|固定|通用).{0,8}(?:口令|密码|凭据)",
    re.I,
)

#: credential/session context used for "verified high" findings that are not
#: explicitly weak-password titled (e.g. verified JWT / login bypass finding).
_AUTH_CONTEXT_RE = re.compile(
    r"口令|密码|password|passwd|凭据|credential|登录|login|signin|token|cookie|"
    r"session|会话|jwt|admin|管理员|sys_admin|认证|鉴权|authorization|authorisation|"
    r"身份|账号|account",
    re.I,
)

#: verified medium (or higher) findings that stop at "auth bypass / anonymous
#: read / hardcoded client credential" must get an impact-upgrade follow-up.
_IMPACT_UPGRADE_RE = re.compile(
    r"鉴权|认证绕过|绕过.*(?:鉴权|认证|校验)|未授权|匿名(?:可|访问|调用)|"
    r"硬编码|localStorage|sessionStorage|MACid|macid|token|越权|IDOR|"
    r"访问控制|auth(?:entication|orization)?\s*bypass|anonymous|hardcoded|"
    r"接口匿名|业务接口.*匿名",
    re.I,
)

_KEY_RE = re.compile(
    r"API[\s_-]?key|access[\s_-]?key|secret[\s_-]?key|secretKey|appkey|app[\s_-]?key|"
    r"securityJsCode|AIza[0-9A-Za-z_-]{15,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk-[A-Za-z0-9_-]{16,}|高德.{0,8}key|(?:百度|腾讯|谷歌|google|amap|阿里云|aws).{0,16}key|"
    r"(?:密钥|key|token|secret).{0,12}(?:泄露|暴露|硬编码)|"
    r"(?:泄露|暴露|硬编码).{0,12}(?:密钥|key|token|secret)",
    re.I,
)


def _text(finding: dict[str, Any]) -> str:
    return "\n".join(str(finding.get(k) or "") for k in
                     ("title", "evidence", "repro", "verify_note"))


def _severity(finding: dict[str, Any]) -> str:
    return str(finding.get("severity") or "").strip().lower()


def followup_reason(finding: dict[str, Any]) -> str:
    """More specific reason inside a kind (weak_credential/verified_high/...)."""
    text = _text(finding)
    if _ENUM_RE.search(text):
        return "user_enumeration"
    if _WEAK_CRED_RE.search(text):
        return "weak_credential"
    if _KEY_RE.search(text):
        return "key_leakage"
    if (str(finding.get("verify_state") or "").strip().lower() == "verified"
            and _severity(finding) in ("high", "critical")
            and _AUTH_CONTEXT_RE.search(text)):
        return "verified_high"
    if (str(finding.get("verify_state") or "").strip().lower() == "verified"
            and _severity(finding) in ("medium", "high", "critical")
            and str(finding.get("impact_state") or "").strip().lower()
            not in ("impact-proven", "proven", "confirmed")
            and _IMPACT_UPGRADE_RE.search(text)):
        return "verified_impact_upgrade"
    return ""


def classify_finding(finding: Any) -> str:
    """Return the follow-up kind for a finding row/dict (``""`` when none)."""
    if not isinstance(finding, dict):
        return ""
    reason = followup_reason(finding)
    if reason == "user_enumeration":
        return KIND_ENUM
    if reason in ("weak_credential", "verified_high"):
        return KIND_CREDENTIAL
    if reason == "key_leakage":
        return KIND_KEY
    if reason == "verified_impact_upgrade":
        return KIND_IMPACT
    return ""


def needs_followup(finding: Any) -> bool:
    return bool(classify_finding(finding))


# --------------------------------------------------------------------------- #
# weak password / verified high -> authenticated business impact
# --------------------------------------------------------------------------- #
_EXCLUDE_PATH_RE = re.compile(
    r"login|logout|signin|signup|register|captcha|verify|/code|getcode|checkcode|"
    r"static|assets|\.js($|\?)|\.css|\.png|\.jpe?g|\.ico|\.svg|\.woff|\.map|"
    r"health|favicon|swagger|api-docs|actuator|webjars|sockjs", re.I)
_BIZ_LIKE_RE = re.compile(
    r"config|biz|business|datasource|data[-_]source|order|user|profile|info|list|detail|"
    r"query|search|record|account|setting|dict|role|menu|dept|notice|log|data|manage|"
    r"system|resource", re.I)


def _clean_path(value: Any) -> str:
    p = str(value or "").strip()
    p = re.split(r"[?#]", p, maxsplit=1)[0]
    p = p.rstrip(".,;:)]}）")
    if not p.startswith("/") or len(p) > 160 or " " in p:
        return ""
    low = p.lower()
    if _EXCLUDE_PATH_RE.search(low):
        return ""
    if not _BIZ_LIKE_RE.search(low):
        return ""
    return p


async def _business_endpoints(store: Any, task_id: str, text: str) -> list[str]:
    found: list[str] = []

    def _add(value: Any) -> None:
        p = _clean_path(value)
        if p and p not in found:
            found.append(p)

    for m in re.finditer(r"/[A-Za-z0-9_\-./]+", str(text or "")):
        _add(m.group(0))
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT path FROM exchanges WHERE task_id=? AND status>0"
            " GROUP BY path ORDER BY MAX(id) DESC LIMIT 500", (task_id,))
        for r in rows or []:
            _add(dict(r).get("path"))
    with contextlib.suppress(Exception):
        from qsight.core import coverage as _cov

        g = await _cov.gaps(store, task_id) or {}
        for p in (g.get("known") or []):
            _add(p)
    # text endpoints first (explicitly tied to the finding), then observed ones.
    selected = list(found[:2])
    for fam, seed in _BUSINESS_FAMILIES:
        if not any(fam in p.lower() for p in selected):
            if seed not in selected:
                selected.append(seed)
    for p in found:
        if p not in selected and len(selected) < MAX_ENDPOINTS:
            selected.append(p)
    return selected[:MAX_ENDPOINTS]


async def _credential_rows(store: Any, task_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sql in (
        "SELECT * FROM credentials WHERE task_id=?"
        " ORDER BY COALESCE(updated_at,'') DESC, id DESC",
        "SELECT * FROM credentials WHERE task_id=? ORDER BY id DESC",
    ):
        try:
            rows = await store._fetchall(sql, (task_id,))
            out = [dict(r) for r in rows or []]
            break
        except Exception:                                      # noqa: BLE001
            continue
    return out


def _pick_credential(rows: list[dict[str, Any]], text: str) -> dict[str, Any] | None:
    from qsight.core import credential_lifecycle as _cl

    if not rows:
        return None
    low = str(text or "").lower()
    best: tuple[float, int] | None = None
    chosen: dict[str, Any] | None = None
    for idx, row in enumerate(rows):
        score = 0.0
        user = str(row.get("username") or "")
        meta = _cl.credential_meta(row)
        if user and user.lower() in low:
            score += 6
        state = _cl.token_state(row)
        has_token = bool(row.get("token"))
        has_cookie = bool(str(row.get("cookie") or ""))
        if has_token or has_cookie:
            score += 4
            if state == "valid" or has_cookie:
                score += 3
            elif state == "expired":
                score -= 1
        if _cl.can_auto_relogin(row):
            score += 2
        for role in (meta.get("roles") or []):
            if role and str(role).lower() in low:
                score += 1.5
        if str(meta.get("portal") or "") and str(meta.get("portal")).lower() in low:
            score += 0.8
        key = (score, -idx)
        if best is None or key > best:
            best, chosen = key, row
    return chosen


def _extract_login_pair(text: str) -> tuple[str, str]:
    t = str(text or "")
    m = re.search(
        r'["\']?(loginName|login_name|username|userName|user_name|account|user|login)["\']?'
        r'\s*[:=]\s*["\']?([^"\'\s,;}{]{2,80})["\']?'
        r'[^\n]{0,140}?["\']?(password|passwd|pwd|pass)["\']?\s*[:=]\s*["\']?'
        r'([^"\'\s,;}{]{2,120})', t, re.I)
    if m:
        return m.group(2), m.group(4)
    for line in t.splitlines():
        if not re.search(r"账号|口令|密码|凭据|credential|password|passwd|admin", line, re.I):
            continue
        for m in re.finditer(
                r'(?<![\w/])([A-Za-z0-9_.@-]{2,40})\s*/\s*([^\s，。,;；\'"<>]{4,80})', line):
            pwd = m.group(2)
            if "/" in pwd or "\\" in pwd:
                continue
            return m.group(1), pwd
    m = re.search(
        r'(?:username|user|loginName|account|login)[=:]\s*([A-Za-z0-9_.@-]{2,40})'
        r'.{0,100}?(?:password|passwd|pwd)[=:]\s*([^\s&"\'，,;；]{4,80})', t, re.I)
    if m:
        return m.group(1), m.group(2)
    return "", ""


def _extract_login_payload(text: str) -> dict[str, Any]:
    for m in re.finditer(r"\{[^{}\n]{0,600}\}", str(text or "")):
        chunk = m.group(0)
        if not re.search(r"(?i)(password|passwd|pwd)", chunk):
            continue
        with contextlib.suppress(Exception):
            obj = json.loads(chunk)
            if isinstance(obj, dict) and obj:
                return obj
    return {}


def _login_url_from_text(text: str) -> str:
    t = str(text or "")
    m = re.search(
        r'(?i)\b(?:POST|GET|PUT)\s+(https?://[^\s"\'<>]+|'
        r'/[A-Za-z0-9_\-./]*(?:login|signin|auth|token)[A-Za-z0-9_\-./?=&]*)', t)
    if m:
        return m.group(1).rstrip('"\'`，。,;；)')
    m = re.search(
        r'(?i)(https?://[^\s"\'<>]*(?:login|signin|auth|token)[^\s"\'<>]*)', t)
    if m:
        return m.group(1).rstrip('"\'`，。,;；)')
    m = re.search(r'(?i)(/[A-Za-z0-9_\-./]*(?:login|signin|auth|token)[A-Za-z0-9_\-./?=&]*)', t)
    return m.group(1).rstrip('"\'`，。,;；)') if m else ""


async def _latest_login_exchange(store: Any, task_id: str) -> tuple[str, str]:
    """(full url, request body) of the latest observed login-like exchange."""
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT url, path, req_body FROM exchanges WHERE task_id=? AND"
            " (lower(path) LIKE '%login%' OR lower(path) LIKE '%signin%'"
            "  OR lower(path) LIKE '%auth%' OR lower(path) LIKE '%token%')"
            " ORDER BY id DESC LIMIT 1", (task_id,))
        if row:
            d = dict(row)
            return str(d.get("url") or d.get("path") or ""), str(d.get("req_body") or "")
    return "", ""


async def _base_url(store: Any, task_id: str) -> str:
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT url FROM exchanges WHERE task_id=? AND url LIKE 'http%'"
            " ORDER BY id DESC LIMIT 1", (task_id,))
        if row:
            u = urlsplit(str(dict(row).get("url") or ""))
            if u.scheme and u.netloc:
                return f"{u.scheme}://{u.netloc}"
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
        scope = task.get("scope")
        if isinstance(scope, str):
            with contextlib.suppress(Exception):
                scope = json.loads(scope)
        if isinstance(scope, (list, tuple)):
            for entry in scope:
                s = str(entry or "").strip()
                if not s:
                    continue
                if "://" in s:
                    u = urlsplit(s)
                    if u.scheme and u.netloc:
                        return f"{u.scheme}://{u.netloc}"
                elif " " not in s and "/" not in s:
                    return f"http://{s}"
    return ""


def _login_payload_for_row(row: dict[str, Any] | None) -> dict[str, Any]:
    if not row:
        return {}
    from qsight.core import credential_lifecycle as _cl

    meta = _cl.credential_meta(row)
    payload: dict[str, Any] = {}
    extra = meta.get("login_extra")
    if isinstance(extra, dict):
        payload.update(extra)
    portal = str(meta.get("portal") or "")
    if portal:
        payload.setdefault("portal", portal)
    u_field = str(meta.get("login_user_field") or "username")
    p_field = str(meta.get("login_pass_field") or "password")
    user = str(row.get("username") or "")
    pwd = str(row.get("password") or "")
    if user:
        payload[u_field] = user
    if pwd:
        payload[p_field] = pwd
    if not payload:
        return {}
    return payload if (user or pwd) else {}


async def _build_credential(store: Any, task_id: str, finding: dict[str, Any], *,
                            settings: Any = None) -> dict[str, Any] | None:
    from qsight.core import credential_lifecycle as _cl

    del settings
    fid = int(finding.get("id") or 0)
    text = _text(finding)
    reason = followup_reason(finding)
    creds = await _credential_rows(store, task_id)
    row = _pick_credential(creds, text)
    cid = int(row.get("id") or 0) if row else 0
    if row is not None:
        exp_state = _cl.token_state(row)
        can_relogin = bool(_cl.can_auto_relogin(row))
        has_token = bool(row.get("token"))
        has_cookie = bool(str(row.get("cookie") or ""))
        usable_now = bool(has_cookie or (has_token and (
            exp_state == "valid" or can_relogin)))
    else:
        exp_state, can_relogin, has_token, has_cookie, usable_now = "none", False, False, False, False
    if reason == "verified_high" and not usable_now:
        # a verified high finding without a usable session has nothing to replay.
        return None
    login_first = not usable_now

    eps = await _business_endpoints(store, task_id, text)
    base = await _base_url(store, task_id)

    def _full(path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return (base.rstrip("/") + path) if base else path

    urls = [_full(p) for p in eps]
    login_ex_url, login_ex_body = await _latest_login_exchange(store, task_id)
    steps: list[dict[str, str]] = []

    def _add(do: str, expect: str) -> None:
        steps.append({"n": len(steps) + 1, "do": do, "expect": expect})

    if login_first:
        user, pwd = _extract_login_pair(text)
        payload = _login_payload_for_row(row) or _extract_login_payload(text)
        if not user and row is not None:
            user = str(row.get("username") or "")
        if not pwd and row is not None:
            pwd = str(row.get("password") or "")
        if not user:
            user, pwd = _extract_login_pair(text)
        if not payload and not user:
            user, pwd = _extract_login_pair(login_ex_body)
        meta_login_url = ""
        method, kind = "POST", "json"
        if row is not None:
            rm = _cl.credential_meta(row)
            meta_login_url = str(rm.get("login_url") or "")
            method = str(rm.get("login_method") or "POST").upper()
            kind = str(rm.get("login_kind") or "json").lower()
        login_url = (meta_login_url or _login_url_from_text(text) or login_ex_url or "")
        if not payload and user and pwd:
            payload = {"username": user, "password": pwd}
        payload_txt = json.dumps(payload, ensure_ascii=False) if payload else ""
        probe_txt = json.dumps(urls[:3], ensure_ascii=False)
        args = [f'action="login"']
        if login_url:
            args.append(f'path="{login_url}"')
        args.append(f'method="{method}"')
        args.append(f'kind="{kind}"')
        if payload_txt:
            args.append(f"payload_json='{payload_txt}'")
        if user:
            args.append(f'username="{user}"')
        if pwd:
            args.append(f'password="{pwd}"')
        if cid:
            args.append(f"credential_id={cid}")
        if row is not None:
            portal = str(_cl.credential_meta(row).get("portal") or "")
            if portal:
                args.append(f'portal="{portal}"')
        args.append(f"probe_urls={probe_txt}")
        call = "identity_action(" + ", ".join(args) + ")"
        _add(
            f"台账里还没有可用会话：用 finding #{fid} 证据里的有效账号口令真实登录一次：`{call}`。"
            "登录成功会登记/更新**同一条**凭据（不要另 record_credential 新建重复 token 凭据），"
            "并立刻用新 token 重放 probe_urls。不要手工复制旧 token 写 header；"
            "payload_json 的字段名/portal 按证据原样，若被字段名/验证码挡住就照证据修正后重试一次。",
            "拿到有效 token/Set-Cookie 并写回同一条凭据；probe_urls 返回非登录接口的状态码/摘要")
        cid_txt = str(cid) if cid else "identity_action 返回的 credential_id"
        if len(eps) > 3 or not urls:
            rest = "、".join(urls[3:]) if len(urls) > 3 else "、".join(urls)
            if rest:
                _add(
                    f"若 probe_urls 只覆盖前 3 个业务入口：继续用 `http_request(url=..., method=\"GET\", "
                    f"credential_id={cid_txt})` 访问其余入口 {rest}（逐个）；若 probe_urls 已经返回业务数据，"
                    "跳过重复请求，直接进入写证据步骤。",
                    "剩余入口都有状态码与响应摘要（2xx 业务数据才算出货）")
    else:
        label = str(row.get("label") or row.get("username") or "current-session")
        state_txt = exp_state + ("/可自动重登" if exp_state == "expired" and can_relogin else "")
        _add(
            f"用当前凭据 #{cid}（{label}，token_state={state_txt}）直接访问业务接口，"
            f"不要手工粘贴旧 token：`http_request(url=\"{urls[0]}\", method=\"GET\", "
            f"credential_id={cid})`。http_request 会从台账取该行**当前** token；token 已过期或返回 401 "
            "会自动用保存的登录配方重登一次并重放（同一 credential_id，不新建凭据）。",
            "非登录接口的 2xx 业务响应（配置/业务列表/数据源），或重登后仍 401/403 的权限结论")
        rest = "、".join(f'"{u}"' for u in urls[1:])
        if rest:
            _add(
                f"对其余业务入口同样带 credential_id={cid} 逐个 GET：{rest}（一次一个 http_request，"
                "看 status/长度/JSON 字段）；必须覆盖 config、biz、datasource 三个族，"
                "同一路径不要用旧 token 或匿名重复试。",
                "每个入口都有状态码与响应摘要；2xx 且返回配置/业务/数据源内容才算认证后数据")

    who = f"credential #{cid}" if not login_first else (
        f"credential #{cid}" if cid else "identity_action 返回的 credential_id")
    _add(
        f"任一入口带 {who} 的当前 token 拿到 **认证后的业务数据/配置/数据源信息/状态变化** → "
        f"立刻写回 finding #{fid}（report_finding 更新/合并）：evidence 追加『携带 credential "
        f"{who} 当前 token GET /api/... -> 200，响应字段/记录原文…』并 record_fact。"
        "只有认证后业务数据才允许 impact-proven；仅有登录 200+token+角色只能算 vulnerable"
        "（proof gate 会卡住 login-only 的 impact-proven）。",
        f"finding #{fid} 证据升级为 impact-proven（带认证后业务数据）或有据的阻断结论")
    _add(
        "若重登后仍 401/403，或入口 404 无业务数据：record_fact 写清卡点（缺权限/接口不存在/需审批），"
        "**不要把旧 token 的 401 当作无影响**，也不要重复登录同一请求；给出一条下一步"
        "（换一个已观测到的业务入口或记录当前角色可见边界）。",
        "区分 token 过期（自动重登后成功）与真实权限拒绝；无影响结论必须有据")

    label = ("弱口令登录成功 → 认证后业务影响（config/biz/datasource）"
             if reason == "weak_credential" else
             "已验证高危 → 认证后业务影响（config/biz/datasource）")
    summary = (f"高价值跟进：finding #{fid} {label}"
               + (f"｜用当前凭据 #{cid} 访问业务接口，拿到认证后数据才算 impact-proven"
                  if not login_first else
                  "｜先用 finding 里的有效账号口令登录并立即 probe_urls 业务接口"))
    if reason == "weak_credential":
        summary = (f"高价值跟进：finding #{fid} 弱口令 → 当前凭据 #{cid} 访问 "
                   f"{'、'.join(eps[:3])} 业务接口，拿认证后数据证 impact-proven")
        if login_first:
            summary = (f"高价值跟进：finding #{fid} 弱口令已登录 → 用 finding 里的有效账号口令 "
                       f"identity_action 登录并 probe {'、'.join(eps[:3])} 拿认证后业务数据")
    objective = (f"用 finding #{fid} 的当前凭据执行认证后业务影响验证：访问 {'、'.join(eps)}；"
                 "token 过期/401 交给 credential 生命周期自动重登一次，不得当作无影响；"
                 "只有认证后业务数据/状态变化才可 impact-proven。")
    return {
        "kind": KIND_CREDENTIAL,
        "reason": reason,
        "label": label,
        "finding_id": fid,
        "title": f"高价值跟进：finding #{fid} {label}",
        "summary": summary[:300],
        "objective": objective,
        "done_when": (f"至少一个业务接口用当前凭据拿到 2xx 业务数据/状态变化并把请求+响应写进 "
                      f"finding #{fid}（impact-proven）；否则有据 blocked_by 且区分 token 过期/权限拒绝"),
        "priority": 92 if reason == "weak_credential" else 88,
        "workflow": "identity_authz",
        "owner": "chain_owner",
        "script": steps,
        "endpoints": eps,
        "credential_id": cid,
        "scope_ok": True,
        "blocked_reason": "",
        "dedupe_key": (f"credential_impact:cred:{cid}" if cid
                       else f"credential_impact:f{fid}"),
    }


# --------------------------------------------------------------------------- #
# user enumeration -> rate limit / SMS / account takeover
# --------------------------------------------------------------------------- #
def _enum_endpoint(text: str) -> str:
    for m in re.finditer(r"/[A-Za-z0-9_\-./]{2,}", str(text or "")):
        p = m.group(0).rstrip(".,;:)]}）")
        low = p.lower()
        if any(x in low for x in (".js", ".css", ".png", ".ico", ".svg", ".java")):
            continue
        if any(x in low for x in ("user", "code", "getcode", "exists", "check", "register",
                                  "sms", "captcha", "verify", "findpwd", "reset")):
            return p
    return ""


def _build_enumeration(finding: dict[str, Any]) -> dict[str, Any]:
    fid = int(finding.get("id") or 0)
    text = _text(finding)
    ep = _enum_endpoint(text) or "finding 证据里的用户枚举端点"
    steps = [
        {"n": 1,
         "do": f"固定枚举原语并复现对照：对 `{ep}` 先发『已注册 vs 未注册』正/负对照各一次，"
               "确认差异仍成立；再按需小批量（≤20）枚举有效手机号/账号，记录命中数量与样本。"
               "不要无限跑库。",
         "expect": "原语可复现，拿到少量有效账号样本（或确认枚举只在此端点）"},
        {"n": 2,
         "do": f"测限频/风控：对同一手机号或同一 IP 在短窗口内连续请求 `{ep}`（先 5 次；"
               "必要时增至 10 次），观察是否出现 429、图形验证码、冷却提示或封禁；"
               "记录第几次开始被拦、响应文案与恢复时间。",
         "expect": "给出限频阈值/是否缺失的结论（429/图形码 或 一直 code=0 都算结论）"},
        {"n": 3,
         "do": "测短信轰炸/验证码滥用：对已注册且可控的测试手机号重复触发『发送验证码』"
               "（有上限，≤10 次），看是否有每日上限/图形码/冷却/频控；同时检查手机号参数是否可篡改、"
               "验证码是否回显/固定/可复用/可爆破、是否存在给任意用户发短信的接口。"
               "控制请求量避免真实骚扰。",
         "expect": "是否可无限制触发真实短信或绕过验证码，有请求+响应证据"},
        {"n": 4,
         "do": "测账号接管路径：用枚举出的账号走 忘记密码/重置密码/验证码登录/绑定手机号/邀请注册 "
               "流程，检查验证码与归属校验是否缺失（是否可对他人账号重置或登录）；"
               "只使用授权的测试账号，不实际改非测试账号口令。",
         "expect": "拿到他人会话/重置链路证据则升级为账号接管 finding；否则写清缺哪一步"},
        {"n": 5,
         "do": f"把结论写回 finding #{fid}（或同根因追加证据）：限频缺失/短信滥用/验证码绕过/"
               "账号接管分别写清请求+响应；若都不可行，record_fact 记否定结论与 blocked_by，"
               "不要停在『只是用户枚举』。",
         "expect": "finding 从 candidate 升级为 verified/impact，或给出有据的阻断结论"},
    ]
    summary = (f"高价值跟进：finding #{fid} 用户枚举 → 限频/短信/账号接管探针 "
               f"({ep[:60]})")[:300]
    return {
        "kind": KIND_ENUM,
        "reason": "user_enumeration",
        "label": "用户枚举 → 限频/短信/账号接管",
        "finding_id": fid,
        "title": f"高价值跟进：finding #{fid} 用户枚举 → 限频/短信/账号接管探针",
        "summary": summary,
        "objective": (f"把 finding #{fid} 的用户枚举（{ep}）推进到利用/影响层："
                      "枚举扩大 + 限频/短信轰炸/验证码绕过 + 账号接管路径，并写回证据。"),
        "done_when": "限频阈值、短信触发能力、账号接管路径三者均有实测结论或明确不可行证据",
        "priority": 86,
        "workflow": "identity_authz",
        "owner": "chain_owner",
        "script": steps,
        "endpoints": [ep] if ep.startswith("/") else [],
        "credential_id": 0,
        "scope_ok": True,
        "blocked_reason": "",
        "dedupe_key": f"user_enumeration:{ep}",
    }


# --------------------------------------------------------------------------- #
# key leakage -> capability/impact validation (only when scope permits)
# --------------------------------------------------------------------------- #
_KEY_PROVIDERS: tuple[dict[str, Any], ...] = (
    {
        "id": "amap", "name": "高德地图 Web 服务",
        "endpoint": "https://restapi.amap.com/v3/ip",
        "detect": re.compile(
            r"高德|amap|restapi\.amap\.com|webapi\.amap\.com|uri\.amap\.com|"
            r"jsapi\.amap\.com|securityJsCode", re.I),
        "key_re": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])"),
        "probe": ('http_request(url="https://restapi.amap.com/v3/ip?key=<替换为 finding '
                  '证据里的 Web 服务 key>", method="GET", timeout_s=15)'),
        "note": "高德 key 分 Web 服务 key 与 JS API key（后者需 securityJsCode，不能直接调 restapi）",
    },
    {
        "id": "google_maps", "name": "Google Maps",
        "endpoint": "https://maps.googleapis.com/maps/api/geocode/json",
        "detect": re.compile(r"AIza[0-9A-Za-z_-]{15,}|googleapis\.com|google\s*maps|谷歌地图", re.I),
        "key_re": re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
        "probe": ('http_request(url="https://maps.googleapis.com/maps/api/geocode/json'
                  '?address=Beijing&key=<key>", method="GET", timeout_s=15)'),
        "note": "",
    },
    {
        "id": "baidu_map", "name": "百度地图",
        "endpoint": "https://api.map.baidu.com/geocoding/v3/",
        "detect": re.compile(r"百度地图|api\.map\.baidu\.com|map\.baidu\.com|百度.{0,8}ak", re.I),
        "key_re": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])"),
        "probe": ('http_request(url="https://api.map.baidu.com/geocoding/v3/?address=北京市'
                  '&output=json&ak=<key>", method="GET", timeout_s=15)'),
        "note": "",
    },
    {
        "id": "tencent_map", "name": "腾讯地图",
        "endpoint": "https://apis.map.qq.com/ws/geocoder/v1/",
        "detect": re.compile(r"腾讯地图|apis\.map\.qq\.com|lbs\.qq\.com", re.I),
        "key_re": re.compile(r"(?<![0-9A-Za-z-])[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}(?![0-9A-Za-z-])"),
        "probe": ('http_request(url="https://apis.map.qq.com/ws/geocoder/v1/?address=北京市'
                  '&key=<key>", method="GET", timeout_s=15)'),
        "note": "",
    },
    {
        "id": "github", "name": "GitHub token",
        "endpoint": "https://api.github.com/user",
        "detect": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                             r"github.{0,12}token|github.{0,12}key", re.I),
        "key_re": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
        "probe": ('http_request(url="https://api.github.com/user", method="GET", '
                  'headers={"Authorization": "token <key>"}, timeout_s=15)'),
        "note": "",
    },
    {
        "id": "openai", "name": "OpenAI API key",
        "endpoint": "https://api.openai.com/v1/models",
        "detect": re.compile(r"openai|sk-[A-Za-z0-9_-]{20,}", re.I),
        "key_re": re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
        "probe": ('http_request(url="https://api.openai.com/v1/models", method="GET", '
                  'headers={"Authorization": "Bearer <key>"}, timeout_s=15)'),
        "note": "",
    },
    {
        "id": "aws", "name": "AWS Access Key",
        "endpoint": "https://sts.amazonaws.com/",
        "detect": re.compile(r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|aws.{0,12}(?:access|key)|亚马逊", re.I),
        "key_re": re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
        "probe": ('按 AWS SigV4 调 sts.amazonaws.com GetCallerIdentity（可用 bash 的 boto3 '
                  '或只做本地能力研判，未签名请求不能证明 key 有效）'),
        "note": "仅凭 AKIA id 不能验证，需要配对 secret 或签名能力",
    },
)


def _provider_for(text: str) -> dict[str, Any]:
    for p in _KEY_PROVIDERS:
        if p["detect"].search(str(text or "")):
            return p
    return {}


def _key_values(text: str, provider: dict[str, Any]) -> list[str]:
    pat = provider.get("key_re") if provider else None
    if not pat:
        return []
    return list(dict.fromkeys(m.group(0) for m in pat.finditer(str(text or ""))))


async def _scope_decision(store: Any, task_id: str, url: str,
                          settings: Any = None) -> tuple[bool, str]:
    if not url:
        return False, "provider_not_identified"
    try:
        from qsight.core import egress_policy as _egp

        decision = await _egp.task_egress_decision(
            store, task_id, url, settings=settings)
        if bool(getattr(decision, "allowed", False)):
            return True, ""
        return False, f"{getattr(decision, 'code', 'denied')}: {getattr(decision, 'reason', '')}"[:240]
    except Exception as exc:                                   # noqa: BLE001
        return False, f"egress policy unavailable: {type(exc).__name__}: {exc}"[:200]


async def _build_key(store: Any, task_id: str, finding: dict[str, Any], *,
                     settings: Any = None) -> dict[str, Any]:
    fid = int(finding.get("id") or 0)
    text = _text(finding)
    provider = _provider_for(text)
    pid = str(provider.get("id") or "unknown")
    pname = str(provider.get("name") or "未识别的第三方 key")
    endpoint = str(provider.get("endpoint") or "")
    keys = _key_values(text, provider)
    scope_ok, reason = await _scope_decision(store, task_id, endpoint, settings)
    digest = hashlib.sha1(keys[0].encode("utf-8", "replace")).hexdigest()[:10] if keys else ""
    dedupe_key = (f"key_leakage:{pid}:{digest}" if digest else f"key_leakage:{pid}:f{fid}")
    steps: list[dict[str, str]] = []
    why = ""

    def _add(do: str, expect: str) -> None:
        steps.append({"n": len(steps) + 1, "do": do, "expect": expect})

    if provider and scope_ok:
        hint = str(provider.get("note") or "")
        _add(
            f"授权范围检查通过：{pname} 的验证端点 {endpoint} 在任务 scope 内。"
            f"用 finding #{fid} 证据里的 key 做**一次只读最小验证**：`"
            f"{provider.get('probe')}`；把 <key> 替换成证据里的真实 key。"
            "一次即可，不批量、不跑高费用接口；记录 status 与响应关键字段（如 status/info/infocode）。",
            "拿到明确鉴权结果：key 可用返回数据，或返回 key 无效/类型不符的错误码")
        _add(
            f"若 key 可用：再追加一个只读能力探针确认可调用服务/配额提示，评估影响"
            f"（他人配额/账单、可获取的数据/地理能力）；把请求+响应原文写回 finding #{fid} 的 evidence，"
            "并把影响级别按真实能力调整（仅证明前端暴露但 key 无效 → 保持原级别）。",
            "写清 key 可用能力与影响（impact-proven 需有真实调用数据），或明确 key 无效/类型不符")
        _add(
            "若返回 INVALID_USER_KEY/权限错误：区分『这是 JS API key/需要 securityJsCode，不能直接调 "
            f"Web 服务 API』与『key 已失效』——这是能力边界证据，不算漏洞不存在。{hint or ''} "
            "把结论写回 finding，标注『未实测到的能力』，不要虚报 impact。",
            f"finding #{fid} 记录能力/影响结论或无效原因（不丢 original verified）")
        _add(
            "全过程不得把 key 发给授权范围外的 provider；测完在 fact 里写结论与请求量，避免重复烧配额。",
            "只在 scope 内验证；无范围外请求")
    else:
        why = reason if not scope_ok and endpoint else (
            "未识别出可验证的第三方 provider（无法自动判定验证端点）" if not endpoint else reason)
        _add(
            f"高价值跟进已触发，但**不要把泄露的 key 发送给范围外第三方**：{pname} 的验证端点"
            f"（{endpoint or '未知'}）不在当前任务出网 scope 内或无法确认（{why}）。"
            "不要自行 add_task_scope，也不要对 provider 发 http_request/curl。",
            "确认没有向范围外 host 发送 key；只做本地研判")
        extra_note = str(provider.get("note") or "") if provider else ""
        _add(
            f"只做本地/离线研判并写回 finding #{fid}：从已有前端源码/证据确认 key 类型与使用位置、"
            "是否需要 securityJsCode/配对 secret；说明若 key 有效可能造成什么能力（配额/地理编码/静态图等），"
            f"但必须标注『未实测』。{extra_note}",
            "finding/fact 写出本地研判结论（key 类型、潜在能力、未实测边界）")
        _add(
            "在 finding/record_fact 记录 scope 边界：『第三方 provider 不在授权范围，未发送 key；"
            "需操作员扩权后才能验证能力/配额』；severity/impact 保持已有 verified 级别，不虚报 impact-proven。"
            "若该 key 实际属于 scope 内的目标 API（不是第三方），才可用 http_request 带 key 在 scope 内实测一次。",
            f"finding #{fid} 保留 verified/原级别并记录 blocked_by=scope；无范围外请求")

    label = ("密钥泄露 → 授权范围内验证能力/影响" if scope_ok and provider
             else "密钥泄露 → 第三方不在 scope：只做本地研判并记录边界")
    summary = (f"高价值跟进：finding #{fid} 密钥泄露 → "
               + (f"在授权范围验证 {pname} key 能力/影响" if scope_ok and provider
                  else f"{pname} 不在 scope：不外发 key，只做本地研判+记录边界"))[:300]
    return {
        "kind": KIND_KEY,
        "reason": "key_leakage",
        "label": label,
        "finding_id": fid,
        "title": f"高价值跟进：finding #{fid} {label}",
        "summary": summary,
        "objective": (f"验证 finding #{fid} 泄露 key 的实际能力/影响；"
                      + (f"仅限授权 scope 内的 {pname} 只读最小验证。" if scope_ok and provider
                         else "第三方 provider 不在 scope → 不发送 key，只记录边界与本地研判。")),
        "done_when": ("用泄露 key 完成一次只读 provider 验证并把能力/影响写回 finding；否则有据 blocked_by"
                      if scope_ok and provider else
                      "未向范围外发送 key；finding/fact 记录 key 类型/潜在能力/scope 边界"),
        "priority": 84 if scope_ok and provider else 60,
        "workflow": "verify",
        "owner": "chain_owner",
        "script": steps,
        "endpoints": [endpoint] if endpoint else [],
        "credential_id": 0,
        "provider": pid,
        "scope_ok": bool(scope_ok and provider),
        "blocked_reason": "" if scope_ok and provider else str(why),
        "dedupe_key": dedupe_key,
    }


# --------------------------------------------------------------------------- #
# public builder + Goal engine integration
# --------------------------------------------------------------------------- #
async def build_followup(store: Any, task_id: str, finding: dict[str, Any], *,
                         settings: Any = None) -> dict[str, Any] | None:
    """Build the follow-up spec for one finding (None when not applicable)."""
    if not isinstance(finding, dict):
        return None
    kind = classify_finding(finding)
    if not kind:
        return None
    if not int(finding.get("id") or 0):
        return None
    if kind == KIND_ENUM:
        return _build_enumeration(finding)
    if kind == KIND_KEY:
        return await _build_key(store, task_id, finding, settings=settings)
    if kind == KIND_IMPACT:
        return _build_impact_upgrade(finding)
    return await _build_credential(store, task_id, finding, settings=settings)


def _build_impact_upgrade(finding: dict[str, Any]) -> dict[str, Any]:
    """Verified auth/bypass finding -> prove real business impact, not just reachability."""
    fid = int(finding.get("id") or 0)
    text = _text(finding)
    urls: list[str] = []
    for m in re.finditer(r"https?://[^\s\"'<>，。；;）)]+", text):
        u = m.group(0).rstrip(".,;)]}")
        if u not in urls:
            urls.append(u)
        if len(urls) >= 6:
            break
    paths = []
    for m in re.finditer(r"(?:^|\s)(/[A-Za-z0-9_./-]{3,120})", text):
        p = m.group(1).rstrip(".,;:)]}")
        if p not in paths and not p.lower().startswith(("/static", "/assets", "/js")):
            paths.append(p)
        if len(paths) >= 6:
            break
    endpoints = list(dict.fromkeys(urls + paths))[:8]
    title = f"影响升级：finding #{fid} {str(finding.get('title') or '')[:120]}"
    objective = (
        f"不要停在 medium/可达性。复用 finding #{fid} 的已确认原语（MACid/token/匿名接口/硬编码凭据），"
        "证明真实业务后果：读取他人或其他对象的敏感数据、越过身份边界、或可复现的业务状态变化；"
        "把请求+响应差异写回 finding 的 impact_state=impact-proven，或明确记录 gap。")
    script = [
        {"do": ("读取 finding 证据，提取已确认原语（MACid/token/localStorage 值/匿名接口路径/参数）"
                "和参照请求；记录当前身份基线（匿名 vs 已认证/不同用户）。"),
         "expect": "明确可复用的原语、目标端点与差异对照基线", "kind": "observe"},
        {"do": ("复用同一原语访问业务对象：切换用户/订单/合同/档案/账单元数据或查询参数，"
                "对比匿名/低权/目标身份的响应；只读优先，不批量修改。"),
         "expect": "返回不同身份的敏感数据、他人对象或权限提升的信号", "kind": "exploit"},
        {"do": ("用最小可复现请求/对照验证真实影响（读取他人数据/PII/业务记录，或单对象 canary 状态变化）；"
                "把原始请求、响应差异和证据引用写回 finding，经 verify_finding/report_finding 升级 impact。"),
         "expect": "impact_state=impact-proven 或明确 gap（缺会话/对象/权限/范围）", "kind": "result"},
    ]
    # Same root cause reported twice with slightly different titles/evidence
    # (e.g. original + independent recheck) must share one follow-up goal.
    _canon = re.split(r"[，,]", str(finding.get("title") or ""), maxsplit=1)[0]
    _canon = re.sub(r"[（(][^）)]*[）)]", "", _canon)
    _canon = re.sub(r"\s+", "", _canon.lower())[:180]
    _key = "impact_upgrade:" + hashlib.sha1(_canon.encode("utf-8")).hexdigest()[:16]
    return {
        "kind": KIND_IMPACT,
        "title": title[:300],
        "objective": objective[:600],
        "workflow": "identity_authz",
        "owner": "chain_owner",
        "priority": 88,
        "reason": "verified_impact_upgrade",
        "label": "影响升级",
        "dedupe_key": _key,
        "summary": f"影响升级 finding #{fid}：从可达/绕过到真实数据或业务影响",
        "script": script,
        "done_when": "finding impact_state=impact-proven（有请求+响应差异证据）或明确 gap",
        "endpoints": endpoints,
        "scope_ok": True,
    }


async def ensure_followup_goals(store: Any, task_id: str) -> int:
    """Create one persistent follow-up Goal per classified high-value root cause.

    Called from ``goal_engine.ensure_chain_goals`` (planner + refill hot path).
    Dedupe is by the built root key (credential id / provider key hash / enum
    endpoint), so duplicate findings for the same root cause do not spend two
    follow-up intents.
    """
    # LLM-led campaign mode disables legacy hardcoded follow-up/chain goal
    # injection.  Opt in only for compatibility/debug experiments.
    import os as _os_legacy
    if str(_os_legacy.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() not in (
            "1", "true", "yes", "on"):
        return 0
    from qsight.core import goal_engine as _ge

    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, title, severity, verify_state, impact_state, evidence, repro,"
            " verify_note, status, proof_level, evidence_quotes FROM findings"
            " WHERE task_id=? AND COALESCE(status,'open') NOT IN ('closed','merged')"
            " ORDER BY CASE lower(trim(severity)) WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
            " WHEN 'medium' THEN 2 ELSE 3 END, id DESC LIMIT 80", (task_id,))
    if not rows:
        return 0
    existing = await _ge.goals(store, task_id)
    keys = {str(g.get("followup_key") or "") for g in existing
            if str(g.get("followup_key") or "")}
    made = 0
    for raw in rows:
        f = dict(raw)
        # Classification itself is the gate: low/info key-leak titles (e.g.
        # "前端 bundle 泄露高德 web 服务 key") are actionable here even when
        # the generic finding_actionable() keyword list would not match them.
        if not classify_finding(f):
            continue
        if (str(f.get("verify_state") or "") == "verified"
                and str(f.get("impact_state") or "") == "impact-proven"):
            continue                       # 影响已经证明，不再派重复的跟进链
        try:
            built = await build_followup(store, task_id, f)
        except Exception:                                      # noqa: BLE001
            continue
        if not built:
            continue
        key = str(built.get("dedupe_key") or "")
        if key and key in keys:
            continue
        fid = int(f.get("id") or 0)
        wf = str(built.get("workflow") or "identity_authz")
        await _ge.create_goal(
            store, task_id,
            title=str(built.get("title") or f"高价值跟进：finding #{fid}")[:300],
            objective=str(built.get("objective") or "")[:600],
            finding_id=fid, workflow=wf,
            owner=str(built.get("owner") or "chain_owner"),
            priority=int(built.get("priority") or 80),
            todos=[str(s.get("do") or "") for s in (built.get("script") or [])],
            goal_kind="followup",
            extra={
                "followup_of": fid,
                "followup_kind": str(built.get("kind") or ""),
                "followup_key": key,
                "followup_reason": str(built.get("reason") or ""),
                "followup_label": str(built.get("label") or ""),
                "intent_summary": str(built.get("summary") or "")[:300],
                "script": built.get("script") or [],
                "done_when": str(built.get("done_when") or ""),
                "credential_id": int(built.get("credential_id") or 0),
                "endpoints": built.get("endpoints") or [],
                "scope_ok": bool(built.get("scope_ok", True)),
                "blocked_reason": str(built.get("blocked_reason") or ""),
                "key_provider": str(built.get("provider") or ""),
            })
        if key:
            keys.add(key)
        made += 1
    return made


__all__ = [
    "KIND_CREDENTIAL", "KIND_ENUM", "KIND_KEY", "KINDS",
    "followup_reason", "classify_finding", "needs_followup",
    "build_followup", "ensure_followup_goals",
]
