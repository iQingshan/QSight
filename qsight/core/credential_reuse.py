"""凭据复用图 + 深挖链规划（verified 原语 → 未复用凭据/影响 → 认证面）。

为什么需要
----------
现场反复出现「原语有了，链没打通」：

* 匿名文件读取读到了 DB/应用凭据（账号口令、DB 配置、内部地址），但没人拿它去登录；
* RCE 能执行命令，但没人从配置读到数据库并证明数据层影响；
* SQLi 能改口令，但没人在受控前提下重置后登录；
* SSRF 能打内网，但没人把内网入口的响应读出来；
* 于是 planner 反复重派同一句「用漏洞 #x 证明影响」，同一原语被重放几十次。

本模块把「凭据 / 原语 / 认证面」建成一个**小型复用图**，再按
``chain_templates`` 的通用模板生成**具体的多步深挖链**：

* 图节点：``primitive``（来自 finding 的 file_read / rce / sqli / ssrf / ...）、
  ``secret``（从证据原文解析出的账号口令 / DB 配置 / 内部 URL）、``surface``
  （登录 / 管理面 / DB 管理面 / 内网入口）；
* 凭据状态：``unused``（未复用）/ ``tried_failed``（有失败线索，如 DB #1045 拒绝）/
  ``session_verified``（已有 cookie/token 会话）；失败线索来自 exploit_ledger、
  exploit_builder 证据、negative_evidence 与近期意图摘要——**已试死的凭据不再派同一条链**；
* 每条链带：``preconditions``、逐步 ``script``（do + expect + proof）、``expected_proof``、
  ``impact``、``dedupe_key``、``priority`` 与 canary / stop-at-proof 纪律。

对外入口（全部 async、失败安全、无 import 副作用）：

* ``build_reuse_graph(store, task_id)``
* ``chain_plans(store, task_id, limit=6)``
* ``chain_focus(store, task_id)``
* ``render_chain_context(store, task_id, max_chars=900)`` —— planner 的「深挖链优先」块
* ``render_worker_chain(store, task_id, payload, max_chars=900)`` —— worker 的链执行纪律
* ``ensure_chain_goals(store, task_id, limit=2)`` —— 把链变成持久 Goal（followup + script）
* ``extract_secrets(text)`` / ``classify_primitive(finding)`` —— 纯函数，便于单测

本模块不写 finding/safety/coverage，也不修改任何安全门禁；只读取任务证据并生成
建议与 Goal（Goal 的派单仍走 goal_engine 既有路径）。
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from qsight.core import chain_templates as _tpl

# --------------------------------------------------------------------------- #
# 正则与常量
# --------------------------------------------------------------------------- #
_ENV_LINE_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Za-z][A-Za-z0-9_]{1,48})\s*=\s*(.+?)\s*$")
_PHP_PAIR_RE = re.compile(
    r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*=>\s*['\"]([^'\"]+)['\"]")
_INLINE_PAIR_RE = re.compile(
    r"(?i)\b(user(?:name)?|pass(?:word)?|pwd|host|port|db|database)\s*[=:]\s*"
    r"['\"]?([^\s'\"&,;<>，；。]{1,120})")
_QUOTED_PAIR_RE = re.compile(
    r"(?i)[\"']?(?<![A-Za-z_])(?:username|user|login|account)[\"']?\s*[:=]\s*[\"']([^\"'\s]{2,64})[\"']"
    r"[^\n]{0,160}?[\"']?(?<![A-Za-z_])(?:password|passwd|pwd|pass)[\"']?\s*[:=]\s*[\"']([^\"'\s]{3,120})[\"']")
_LABEL_PAIR_RE = re.compile(
    r"(?:账号|用户名|账户)\s*[：:=]\s*([A-Za-z0-9_.@+\-]{2,64})"
    r"[^\n]{0,60}?(?:口令|密码)\s*[：:=]\s*([^\s，,；;]{3,120})")
_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\},;，。；）】]+")
_PATH_RE = re.compile(
    r"(?<![\w:/])(/(?:[A-Za-z0-9_\-]+/)*[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9]{1,6})?"
    r"(?:\?[A-Za-z0-9_=&%.\-]+)?)")
_SSRF_ENTRY_RE = re.compile(
    r"(https?://[^\s\"'<>]+?[?&](?:url|uri|target|dest|redirect|u|link|src|fetch|proxy)=)", re.I)
_USER_KEY_RE = re.compile(r"(?:^|_)(?:USER(?:NAME)?|ACCOUNT|LOGIN)$")
_PASS_KEY_RE = re.compile(r"(?:^|_)(?:PASS(?:WORD)?|PWD)$")
_USER_OK_RE = re.compile(r"^[A-Za-z0-9_.@+\-]{2,64}$")
_SECRET_OK_RE = re.compile(r"^[^\s'\"<>`{}]{3,120}$")
_FAIL_RE = re.compile(
    r"1045|access\s+denied|登录失败|登陆失败|认证失败|鉴权失败|invalid\s+(?:credential|password|login)|"
    r"wrong\s+password|账号或密码错误|用户名或密码错误|permission\s+denied|not\s+authori[sz]ed|"
    r"\b401\b|\b403\b|认证拒绝|拒绝登录", re.I)
_SUCCESS_RE = re.compile(
    r"登录成功|登陆成功|login\s+success|logged\s+in|set-cookie|签发.{0,8}(?:token|cookie)|"
    r"会话建立|认证通过", re.I)

_SQLI_RE = re.compile(r"sql\s*注入|sql\s*injection|\bsqli\b|注入点|盲注", re.I)
_SSRF_RE = re.compile(
    r"\bssrf\b|服务端请求伪造|内网页面查看器|url\s*参数.{0,12}(?:抓取|访问|请求)|"
    r"(?:服务端|服务器).{0,12}(?:访问|抓取|请求).{0,12}(?:内网|内部|本机|127\.0\.0\.1|172\.|localhost)", re.I)
_RCE_RE = re.compile(r"\brce\b|命令执行|代码执行|command\s+exec|远程命令执行", re.I)
_LISTING_RE = re.compile(
    r"文件清单|文件系统清单|目录枚举|文件管理接口|文件系统.{0,6}(?:清单|枚举|泄露)|"
    r"directory\s+listing|file\s+list", re.I)
_FILEREAD_RE = re.compile(
    r"任意文件读取|文件读取|文件泄露|任意文件读|路径穿越|目录穿越|\blfi\b|file\s+read|"
    r"path\s+traversal", re.I)
_AUTH_RE = re.compile(r"未授权|越权|\bidor\b|弱口令|默认口令|登录绕过|认证绕过|auth\s+bypass|授权缺失", re.I)
_RESET_LIKE_RE = re.compile(
    r"password_reset|password\s*reset|reset_password|重置密码|密码重置|找回密码|forgot|findpwd|"
    r"/reset(?:/|\b)|reset\s+password", re.I)
_LFI_LIKE_RE = re.compile(r"\blfi\b|穿越|traversal|file=|filepath=|path=|(?:^|[?&])f=|\bf\s*参数", re.I)

#: 原语「下一跳影响是否已经证明」的判据：必须有**同类的 verified + impact-proven** finding
#: 命中标记才算已证明（候选/其他类型 finding 里的关键字不算，避免 RCE 链被 SQLi 证据误消）。
_IMPACT_MARKERS: dict[str, re.Pattern[str]] = {
    "rce": re.compile(
        r"current_user\s*\(|@@version|information_schema|mysql\s*>|\bselect\b[^\n]{0,80}\bfrom\b|"
        r"\bdatabase\s*\(\)|mysqli|PDO\s*\(|sqlite3|psql", re.I),
    "ssrf": re.compile(
        r"(?:内网|internal).{0,24}(?:管理面|设置页|phpMyAdmin|Git|DB\s*管理|登录页|标题|首页)|"
        r"(?:phpMyAdmin|设置页|管理面|内部\s*Git).{0,24}(?:200|回显|源码|内容|标题)", re.I),
    "sqli": re.compile(r"重置.{0,24}登录成功|reset.{0,24}login|新密码.{0,24}登录|改密.{0,16}登录", re.I),
    "file_read": re.compile(r"登录成功|set-cookie|认证后|authenticated|credential\s+reuse|凭据复用", re.I),
    "file_listing": re.compile(r"登录成功|set-cookie|认证后|authenticated|凭据复用", re.I),
}


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _clip(value: Any, limit: int = 400) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _as_dict(row: Any) -> dict[str, Any]:
    if isinstance(row, dict):
        return dict(row)
    try:
        return dict(row)
    except Exception:                                          # noqa: BLE001
        return {}


def _clean_value(value: Any) -> str:
    text = str(value or "").strip().strip("'\"").rstrip(",;").strip()
    if re.search(r"%[0-9A-Fa-f]{2}", text):
        with contextlib.suppress(Exception):
            text = unquote(text)
    return text


def _looks_user(value: str) -> bool:
    v = str(value or "").strip()
    if not v or not _USER_OK_RE.match(v):
        return False
    if re.search(r"(?i)^(?:user(?:name)?|account|login|password|passwd|none|null|n/a)$", v):
        return False
    # 明显是占位符/路径/SQL 片段的值不当账号
    if any(ch in v for ch in "'\"<>()*`") or ".." in v or "/" in v:
        return False
    return True


def _looks_secret(value: str) -> bool:
    v = str(value or "").strip()
    if not v or not _SECRET_OK_RE.match(v):
        return False
    if not re.search(r"[A-Za-z0-9]", v):
        return False
    if re.search(r"(?i)^(?:password|passwd|pwd|pass|secret|changeme|your[_-]|example|placeholder|\*+)$", v):
        return False
    if "{{" in v or "}}" in v or v.startswith("$"):
        return False
    return True


def _is_private_host(host: str) -> bool:
    h = str(host or "").strip().lower().strip("[]")
    if not h:
        return False
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    if h.endswith((".internal", ".local", ".lan", ".intranet", ".corp")):
        return True
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b = int(parts[0]), int(parts[1])
        if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127:
            return True
    return False


def _is_internal_url(url: str) -> bool:
    try:
        return _is_private_host(urlsplit(str(url or "")).hostname or "")
    except Exception:                                          # noqa: BLE001
        return False


def _usable_internal(url: str) -> bool:
    """可作为 SSRF 目标的内部 URL：有路径/端口，或不是裸回环地址。"""
    try:
        if not _is_internal_url(url):
            return False
        sp = urlsplit(str(url or ""))
        host = (sp.hostname or "").lower()
        if sp.path not in ("", "/") or sp.port:
            return True
        return host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0")
    except Exception:                                          # noqa: BLE001
        return False


def _url_key(url: str, limit: int = 40) -> str:
    s = re.sub(r"^https?://", "", str(url or "")).rstrip("/")
    s = re.sub(r"[^A-Za-z0-9_.\-]+", "_", s)
    return s[:limit] or "surface"


def _short_hash(*parts: Any) -> str:
    blob = "|".join(str(p or "") for p in parts)
    return hashlib.sha1(blob.encode("utf-8", "ignore")).hexdigest()[:10]


def _host_of(url: str) -> str:
    try:
        sp = urlsplit(str(url or ""))
        return (sp.hostname or "") + (f":{sp.port}" if sp.port else "")
    except Exception:                                          # noqa: BLE001
        return ""


def _origin_from_scope(scope: Any) -> str:
    values: list[Any] = []
    if isinstance(scope, str):
        raw = scope.strip()
        if raw.startswith("["):
            with contextlib.suppress(Exception):
                values = list(json.loads(raw) or [])
        else:
            values = [raw]
    elif isinstance(scope, (list, tuple, set)):
        values = list(scope)
    for item in values:
        m = re.match(r"(https?://[^/\s,]+)", str(item or "").strip())
        if m:
            return m.group(1).rstrip("/")
    return ""


async def _fetchall(store: Any, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(sql, params)
    except Exception:                                          # noqa: BLE001
        return []
    return [_as_dict(r) for r in (rows or [])]


async def _fetchone(store: Any, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any]:
    try:
        row = await store._fetchone(sql, params)
    except Exception:                                          # noqa: BLE001
        return {}
    return _as_dict(row) if row else {}


async def _setting(store: Any, key: str, default: Any = None) -> Any:
    try:
        val = await store.get_setting(key, default)
    except Exception:                                          # noqa: BLE001
        return default
    if isinstance(val, str):
        try:
            return json.loads(val)
        except Exception:                                      # noqa: BLE001
            return default
    return default if val is None else val


# --------------------------------------------------------------------------- #
# 证据解析（纯函数）
# --------------------------------------------------------------------------- #
def extract_secrets(text: Any) -> list[dict[str, Any]]:
    """从任意证据文本里解析「账号+口令」对（env / PHP 数组 / inline / JSON / 中文标签）。

    只返回形状合法的值；SQL 注入 payload、占位符等噪声会被过滤。返回值按
    ``(username.lower(), password)`` 去重。
    """
    blob = str(text or "")
    if not blob.strip():
        return []
    pairs: dict[str, str] = {}
    for m in _ENV_LINE_RE.finditer(blob):
        key = m.group(1).upper()
        val = _clean_value(m.group(2))
        if val and len(val) <= 240:
            pairs.setdefault(key, val)
    for m in _PHP_PAIR_RE.finditer(blob):
        pairs.setdefault(m.group(1).upper(), m.group(2).strip())
    for m in _INLINE_PAIR_RE.finditer(blob):
        pairs.setdefault("INLINE_" + m.group(1).upper(), m.group(2).strip())

    host = (pairs.get("DB_HOST") or pairs.get("MYSQL_HOST") or pairs.get("INLINE_HOST")
            or pairs.get("HOST") or "")
    port = (pairs.get("DB_PORT") or pairs.get("MYSQL_PORT") or pairs.get("INLINE_PORT")
            or pairs.get("PORT") or "")
    database = (pairs.get("DB_DATABASE") or pairs.get("DB_NAME") or pairs.get("DATABASE")
                or pairs.get("INLINE_DB") or pairs.get("INLINE_DATABASE") or "")

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _reset_derived(password: str) -> bool:
        """该口令是否来自「重置口令」的 payload/结果（不是泄露的静态凭据）？"""
        if not re.search(r"new_password|newPassword|new_pass|新密码|重置为|批量重置|mass_reset",
                         blob, re.I):
            return False
        for m in re.finditer(re.escape(password), blob):
            ctx = blob[max(0, m.start() - 90): m.start() + len(password) + 20]
            if re.search(r"new_password|newPassword|new_pass|新密码|重置为|mass_reset|hacked",
                         ctx, re.I):
                return True
        return False

    def _add(username: Any, password: Any, pair_key: str = "") -> None:
        u, p = _clean_value(username), _clean_value(password)
        if not _looks_user(u) or not _looks_secret(p):
            return
        if _reset_derived(p):
            return
        if (u.lower(), p) in seen:
            return
        seen.add((u.lower(), p))
        key = pair_key.upper()
        is_db = bool(re.search(r"(?:^|_)DB(?:_|$)|MYSQL|DATABASE", key))
        is_service = bool(re.search(r"(?i)^SVC|BACKUP|APP_|ADMIN", key)) and "DB" not in key
        # 同段配置里给出了 host（如 PHP 的 host/user/pass/name 或 db.conf），按 DB 凭据处理
        if not is_db and not is_service and host:
            is_db = True
        if is_service:
            is_db = False
        out.append({
            "username": u, "password": p,
            "kind": "db" if is_db else "app",
            "host": str(host)[:120] if is_db else "",
            "port": str(port)[:8] if is_db else "",
            "database": str(database)[:80] if is_db else "",
            "pair_key": key,
        })

    users = [k for k in pairs if _USER_KEY_RE.search(k)]
    passes = {k for k in pairs if _PASS_KEY_RE.search(k)}
    used_pass: set[str] = set()
    for uk in users:
        prefix = (uk.rsplit("_", 1)[0] + "_") if "_" in uk else ""
        cands = [prefix + s for s in ("PASS", "PASSWORD", "PWD", "PASSWD")]
        pk = next((c for c in cands if c in passes and c not in used_pass), None)
        if pk:
            used_pass.add(pk)
            _add(pairs[uk], pairs[pk], uk)
    if not out and len(users) == 1 and len(passes) == 1:
        _add(pairs[users[0]], pairs[next(iter(passes))], users[0])

    for m in _QUOTED_PAIR_RE.finditer(blob):
        _add(m.group(1), m.group(2), "quoted")
    for m in _LABEL_PAIR_RE.finditer(blob):
        _add(m.group(1), m.group(2), "label")
    return out


def extract_urls(text: Any) -> list[str]:
    out: list[str] = []
    for m in _URL_RE.finditer(str(text or "")):
        u = m.group(0).rstrip(".,;:'\"`")
        if u and u not in out:
            out.append(u)
    return out


def extract_paths(text: Any) -> list[str]:
    out: list[str] = []
    for m in _PATH_RE.finditer(str(text or "")):
        p = m.group(1).rstrip(".,;:")
        if not p or p in out or len(p) > 120:
            continue
        low = p.lower()
        if any(x in low for x in (".conf", ".sql", ".zip", ".xlsx", ".pdf", ".png", ".jpg", ".css",
                                  ".js", ".ico", ".woff", ".map", "..")):
            continue
        out.append(p)
    return out


def extract_ssrf_entry(text: Any) -> str:
    """从证据里提取 SSRF 输入点的 URL 前缀（含 ``url=`` 等参数名，末尾为 ``=``）。"""
    m = _SSRF_ENTRY_RE.search(str(text or ""))
    return m.group(1) if m else ""


def extract_nested_urls(text: Any) -> list[str]:
    """从 ``?url=http://...`` 这类 SSRF 参数里提取嵌套目标 URL（用于识别内网目标）。"""
    out: list[str] = []
    for m in re.finditer(
            r"[?&](?:url|uri|target|dest|redirect|u|link|fetch|proxy)=([^&\s\"'<>]+)",
            str(text or ""), re.I):
        val = m.group(1).strip()
        if re.search(r"%[0-9A-Fa-f]{2}", val):
            with contextlib.suppress(Exception):
                val = unquote(val)
        if val.startswith(("http://", "https://")) and val not in out:
            out.append(val)
    return out


def classify_primitive(finding: Any) -> str:
    """把 finding 归类为通用原语：sqli / ssrf / rce / file_listing / file_read / auth。"""
    if not isinstance(finding, dict):
        return ""
    title = str(finding.get("title") or "")
    # 1) 标题优先（原语类别是 finding 的声明，避免被合并进来的其它 finding 文本带偏）
    for kind, pat in (("sqli", _SQLI_RE), ("ssrf", _SSRF_RE), ("rce", _RCE_RE),
                      ("file_listing", _LISTING_RE), ("file_read", _FILEREAD_RE)):
        if pat.search(title):
            return kind
    if _AUTH_RE.search(title):
        return "auth"
    # 2) 标题无明显类别时才看证据，且只用**强信号**（不要被 "cmd=" / "内网页面查看器"
    #    这类出现在别的 finding 合并文本里的词误判成 RCE/SSRF）。
    blob = " ".join(str(finding.get(k) or "") for k in
                    ("evidence", "repro", "verify_note", "root_cause"))
    if _SQLI_RE.search(blob):
        return "sqli"
    if re.search(r"\bssrf\b|服务端请求伪造", blob, re.I):
        return "ssrf"
    if _RCE_RE.search(blob):
        return "rce"
    if _LISTING_RE.search(blob):
        return "file_listing"
    if _FILEREAD_RE.search(blob):
        return "file_read"
    return ""


def _is_verified(finding: dict[str, Any]) -> bool:
    state = str(finding.get("verify_state") or "").strip().lower()
    impact = str(finding.get("impact_state") or "").strip().lower()
    status = str(finding.get("status") or "").strip().lower()
    return state in ("verified", "confirmed", "reproduced", "reproducible") or \
        impact in ("impact-proven", "proven") or status == "verified"


def _finding_text(finding: Any) -> str:
    if not isinstance(finding, dict):
        return str(finding or "")
    return "\n".join(str(finding.get(k) or "") for k in
                     ("title", "evidence", "repro", "verify_note", "root_cause"))


# --------------------------------------------------------------------------- #
# 失败线索 / 面解析
# --------------------------------------------------------------------------- #
def _surface_kind(url: str) -> str:
    low = str(url or "").lower()
    if re.search(r"phpmyadmin|/pma(?:/|\b)|adminer|dbadmin|db_admin", low):
        return "db_admin"
    if re.search(r"login|signin|sign_in|/auth(?:/|$|\?)|/sso|/session", low):
        return "login"
    if re.search(r"admin|console|manage|settings|/internal/|/ops/|dashboard|/internal", low):
        return "admin"
    return ""


async def _attempt_corpus(store: Any, tid: str) -> list[str]:
    """收集「之前试过什么、结果如何」的文本块（有界；用于识别已试死凭据）。"""
    chunks: list[str] = []
    ledger = await _setting(store, f"task.exploit_ledger.{tid}", [])
    if isinstance(ledger, list):
        for row in ledger[-80:]:
            if isinstance(row, dict):
                chunks.append(" ".join(str(row.get(k) or "") for k in
                                       ("summary", "next_hint", "state_before", "state_after",
                                        "oracle", "blocked_by", "refuted", "failure_kind")))
    eb = await _setting(store, f"task.exploit_builder.{tid}", {})
    cur = eb.get("current") if isinstance(eb, dict) else None
    if isinstance(cur, dict):
        for ev in (cur.get("evidence") or [])[-60:]:
            if isinstance(ev, dict):
                chunks.append(str(ev.get("text") or ev.get("summary") or ""))
            else:
                chunks.append(str(ev))
        for st in (cur.get("steps") or [])[-40:]:
            if isinstance(st, dict):
                chunks.append(" ".join(str(st.get(k) or "") for k in
                                       ("action", "failure_reason", "result", "expected_evidence")))
    ne = await _setting(store, f"task.negative_evidence.{tid}", {})
    recs = ne.get("records") if isinstance(ne, dict) else None
    if isinstance(recs, list):
        for rec in recs[-60:]:
            if isinstance(rec, dict):
                chunks.append(" ".join(str(rec.get(k) or "") for k in
                                       ("direction", "conclusion", "invalidation_reason", "hypotheses")))
    rows = await _fetchall(
        store,
        "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'"
        " ORDER BY id DESC LIMIT 80", (tid,))
    chunks.extend(str(r.get("summary") or "") for r in rows)
    return [c for c in chunks if c.strip()]


def _attempt_state(secret: dict[str, Any], cred_row: dict[str, Any] | None,
                   chunks: list[str]) -> tuple[str, str]:
    """返回 (state, attempt_snippet)。state ∈ unused / tried_failed / session_verified。"""
    if cred_row is not None and (str(cred_row.get("cookie") or "").strip()
                                 or str(cred_row.get("token") or "").strip()):
        return "session_verified", ""
    user = str(secret.get("username") or "").lower()
    if not user or len(user) < 3:
        return "unused", ""
    # 用户名按「词边界」匹配：tidesec 不能命中 tidesec_backup；admin 不能命中 administrator，
    # 也不能命中 URL 路径里的 /admin 或 phpMyAdmin。
    pat = re.compile(r"(?<![A-Za-z0-9_.@\-/])" + re.escape(user) + r"(?![A-Za-z0-9_.@\-])", re.I)
    for c in chunks:
        if not pat.search(c):
            continue
        mf = _FAIL_RE.search(c)
        if mf:
            matches = list(pat.finditer(c))
            m = min(matches, key=lambda x: abs(x.start() - mf.start())) if matches else mf
            lo = max(0, min(m.start(), mf.start()) - 50)
            hi = min(len(c), max(m.end(), mf.end()) + 80)
            return "tried_failed", _clip(c[lo:hi], 220)
    return "unused", ""


def _collect_surfaces(texts: list[str], origin: str) -> list[dict[str, Any]]:
    """从证据里收集登录 / 管理 / DB 管理面（绝对 URL；相对路径按 origin 补全）。"""
    found: dict[str, dict[str, Any]] = {}

    def _add(url: str) -> None:
        url = str(url or "").strip().rstrip(".,;:'\"`")
        if not url:
            return
        if url.startswith("/"):
            # 文件系统绝对路径（ls/日志里的 /var/www/...）不是 HTTP 路由，不能拼到 origin 上
            if re.match(r"^/(?:var|etc|usr|tmp|proc|opt|root|home|bin|sbin|lib|boot|run|srv|mnt|media)/", url):
                return
            if not origin:
                return
            url = origin.rstrip("/") + url
        if not url.startswith(("http://", "https://")):
            return
        try:
            if urlsplit(url).path in ("", "/") and not _surface_kind(url):
                return
        except Exception:                                      # noqa: BLE001
            return
        low = url.lower()
        if "url=" in low and _surface_kind(url) in ("", "admin") and "?" in url:
            return                                             # SSRF 输入点不是真实认证面
        kind = _surface_kind(url)
        if not kind:
            return
        rec = found.setdefault(url, {"url": url, "kind": kind,
                                     "internal": _is_internal_url(url), "seen": 0})
        rec["seen"] += 1

    for text in texts:
        for u in extract_urls(text):
            _add(u)
        for p in extract_paths(text):
            _add(p)
    # 去掉被更长 URL 前缀覆盖的截断重复（adva vs advanced.php）
    recs = sorted(found.values(), key=lambda x: -len(str(x.get("url") or "")))
    kept: list[dict[str, Any]] = []
    for rec in recs:
        u = str(rec.get("url") or "")
        if any(k["url"].startswith(u) and k["url"] != u for k in kept):
            continue
        kept.append(rec)
    return kept


def _order_surfaces(surfaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def _rank(s: dict[str, Any]) -> tuple[int, int, str]:
        url = str(s.get("url") or "")
        low = url.lower()
        kind = s.get("kind")
        if kind == "db_admin":
            pri = 0
        elif kind == "login":
            pri = 0 if re.search(r"/login/?$|/signin/?$", low) else 1
        else:
            if re.search(r"settings|console|advanced|internal/", low):
                pri = 0
            elif re.search(r"dashboard|manage|console", low):
                pri = 1
            elif re.search(r"/admin/?$", low):
                pri = 2
            else:
                pri = 3
        return (pri, -int(s.get("seen") or 0), url)

    out = [s for s in surfaces if s.get("kind") in ("login", "admin", "db_admin")]
    out.sort(key=_rank)
    return out


# --------------------------------------------------------------------------- #
# 复用图
# --------------------------------------------------------------------------- #
async def build_reuse_graph(store: Any, task_id: Any) -> dict[str, Any]:
    """读取任务证据，构建 credential reuse graph（失败安全，任何读取异常都按缺失处理）。"""
    tid = str(task_id or "")
    graph: dict[str, Any] = {
        "task_id": tid, "origin": "", "primitives": [], "secrets": [], "surfaces": [],
        "edges": [], "unused_credentials": [], "tried_failed": [], "keys": [],
        "ssrf_entry": "", "internal_targets": [], "read_only": False, "findings": 0,
    }
    if not tid or store is None:
        return graph
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = _as_dict(await store.get_task(tid) or {})
    graph["origin"] = _origin_from_scope(task.get("scope"))
    with contextlib.suppress(Exception):
        from qsight.core import safety as _safety

        graph["read_only"] = bool(await _safety.is_read_only(store, tid))

    rows = await _fetchall(
        store,
        "SELECT id, title, severity, verify_state, impact_state, status, evidence, repro,"
        " verify_note, endpoint, parameter, target, vulnclass, root_cause"
        " FROM findings WHERE task_id=? ORDER BY id", (tid,))
    findings = [r for r in rows if str(r.get("id") or "").isdigit()]
    graph["findings"] = len(findings)
    active = [f for f in findings if str(f.get("status") or "").strip().lower() != "merged"]
    texts_all = [_finding_text(f) for f in findings]
    if not graph["origin"]:
        for f in findings:
            for u in extract_urls(_finding_text(f)):
                m = re.match(r"(https?://[^/\s,]+)", u)
                if m:
                    graph["origin"] = m.group(1).rstrip("/")
                    break
            if graph["origin"]:
                break

    # --- primitives ---------------------------------------------------------
    prims: list[dict[str, Any]] = []
    kind_by_fid: dict[int, str] = {}
    for _f in active:
        _k = classify_primitive(_f)
        if _k:
            kind_by_fid[int(_f.get("id") or 0)] = _k
    for f in active:
        fid = int(f.get("id") or 0)
        kind = classify_primitive(f)
        if not kind:
            continue
        text = _finding_text(f)
        verified = _is_verified(f)
        impact_proven = str(f.get("impact_state") or "").strip().lower() in ("impact-proven", "proven")
        marker = _IMPACT_MARKERS.get(kind)
        # 下一跳影响已证明 = 另一条**同类**的 verified + impact-proven finding 命中该原语的
        # 影响标记（别的类型 finding 里的关键字不算；候选/未验证也不算）。
        used = False
        if marker:
            for o in active:
                oid = int(o.get("id") or 0)
                if oid == fid or kind_by_fid.get(oid) != kind:
                    continue
                if str(o.get("impact_state") or "").strip().lower() not in ("impact-proven", "proven"):
                    continue
                if not _is_verified(o):
                    continue
                if marker.search(_finding_text(o)):
                    used = True
                    break
        prims.append({
            "id": f"finding:{fid}", "finding_id": fid, "kind": kind,
            "title": str(f.get("title") or "")[:200],
            "severity": str(f.get("severity") or "").lower(),
            "verified": bool(verified), "impact_proven": bool(impact_proven),
            "unused_impact": bool(not used),
            "endpoint": str(f.get("endpoint") or "")[:160],
            "parameter": str(f.get("parameter") or "")[:40],
            "url": (extract_urls(text) or [""])[0][:220],
            "evidence": _clip(text, 1600),
            "ref": f"finding#{fid}",
        })
    graph["primitives"] = prims

    # --- secrets from evidence ---------------------------------------------
    corpus: dict[tuple[str, str], dict[str, Any]] = {}

    def _merge_secret(sec: dict[str, Any], fid: int, snippet: str) -> None:
        key = (str(sec.get("username") or "").lower(), str(sec.get("password") or ""))
        if not key[0] or not key[1]:
            return
        rec = corpus.get(key)
        if rec is None:
            rec = {
                "id": "secret:" + _short_hash(key[0], key[1]),
                "username": sec["username"], "password": sec["password"],
                "kind": sec.get("kind") or "app",
                "host": str(sec.get("host") or ""), "port": str(sec.get("port") or ""),
                "database": str(sec.get("database") or ""),
                "source_findings": [], "evidence_refs": [], "snippet": _clip(snippet, 220),
                "credential_id": 0, "state": "unused", "attempt_snippet": "",
            }
            corpus[key] = rec
        rec["source_findings"] = sorted(set(rec["source_findings"] + ([fid] if fid else [])))
        if fid:
            ref = f"finding#{fid}"
            if ref not in rec["evidence_refs"]:
                rec["evidence_refs"].append(ref)
        # 保留更完整的 DB 连接信息
        for k in ("host", "port", "database"):
            if sec.get(k) and not rec.get(k):
                rec[k] = str(sec[k])
        if rec["kind"] != "db" and sec.get("kind") == "db":
            rec["kind"] = "db"

    for f in findings:
        fid = int(f.get("id") or 0)
        text = _finding_text(f)
        for sec in extract_secrets(text):
            _merge_secret(sec, fid, text)
        keys = re.findall(r"(?im)^\s*(?:export\s+)?([A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS))\s*=\s*(\S+)",
                          text)
        for k, v in keys:
            graph["keys"].append({"name": k, "value_preview": _clip(v, 12) + "…",
                                  "finding_id": fid})

    # --- credentials table (authoritative for existing sessions) -----------
    creds: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        creds = [_as_dict(c) for c in (await store.list_credentials(tid, limit=80) or [])]
    credential_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for c in creds:
        u = str(c.get("username") or "").strip().lower()
        pwd = str(c.get("password") or "")
        if u and pwd:
            credential_by_key.setdefault((u, pwd), c)
            _merge_secret({"username": str(c.get("username") or ""), "password": pwd,
                           "kind": "db" if re.search(r"mysql|db|数据库", str(c.get("label") or ""), re.I)
                           else "app"},
                          0, str(c.get("source") or c.get("label") or ""))

    chunks = await _attempt_corpus(store, tid)
    secrets = list(corpus.values())
    for sec in secrets:
        u = sec["username"].lower()
        # 凭据台账按 (username, password) **精确**匹配：同一用户名的不同口令不能继承
        # 另一条凭据的 cookie/token（否则 SQLi 重置出的新口令会被误当成已有会话）。
        row = credential_by_key.get((u, str(sec.get("password") or "")))
        if row is not None:
            sec["credential_id"] = int(row.get("id") or 0)
            sec["credential_label"] = str(row.get("label") or "")
            sec["has_session"] = bool(str(row.get("cookie") or "").strip()
                                      or str(row.get("token") or "").strip())
        state, snippet = _attempt_state(sec, row, chunks)
        sec["state"] = state
        sec["attempt_snippet"] = snippet
        if state == "session_verified":            # 能确认复用的凭据不再算「未用」
            sec["attempt_snippet"] = ""
    graph["secrets"] = secrets
    graph["unused_credentials"] = [
        s for s in secrets if s["state"] == "unused" and s.get("username") and s.get("password")]
    graph["tried_failed"] = [s for s in secrets if s["state"] == "tried_failed"]

    # --- surfaces -----------------------------------------------------------
    extra_texts: list[str] = []
    for sec in secrets:
        if sec.get("host") or sec.get("port"):
            extra_texts.append(f"DB_HOST={sec.get('host') or ''} DB_PORT={sec.get('port') or ''}")
    surfaces = _order_surfaces(_collect_surfaces(texts_all + extra_texts, graph["origin"]))
    # 明确来自配置的认证面（PMA_URL / ADMIN_CONSOLE）即使不在 finding 文本里也纳入
    for f in findings:
        text = _finding_text(f)
        for m in re.finditer(r"(?im)\b(?:PMA_URL|DB_ADMIN_URL|ADMIN_CONSOLE|ADMIN_URL|CONSOLE_URL)\s*=\s*(\S+)", text):
            u = m.group(1).strip().strip("'\"")
            if u:
                s = _collect_surfaces([u], graph["origin"])
                seen_urls = {str(x.get("url") or "") for x in surfaces}

                def _is_dup(u2: str) -> bool:
                    if u2 in seen_urls:
                        return True
                    return any(o.startswith(u2) and o != u2 for o in seen_urls) or \
                        any(u2.startswith(o) and u2 != o for o in seen_urls)

                add = [x for x in s if not _is_dup(str(x.get("url") or ""))]
                if add:
                    surfaces = _order_surfaces(surfaces + add)
    graph["surfaces"] = surfaces

    # --- SSRF entry + internal targets -------------------------------------
    ssrf_prims = [p for p in prims if p["kind"] == "ssrf"]
    for p in ssrf_prims:
        entry = extract_ssrf_entry(p.get("evidence") or "")
        if not entry:
            with contextlib.suppress(Exception):
                raw = await _fetchone(store, "SELECT evidence, repro FROM findings WHERE id=? AND task_id=?",
                                      (p["finding_id"], tid))
                entry = extract_ssrf_entry(f"{raw.get('evidence') or ''} {raw.get('repro') or ''}")
        if entry:
            graph["ssrf_entry"] = entry
            break
    internal: list[str] = []
    # 先放 SSRF 原语自身证据里观测到的内网目标（最直接可达），再补其它 finding 泄露的内部地址
    for _p in ssrf_prims:
        _blob = f"{_p.get('evidence') or ''} {_p.get('url') or ''}"
        for u in extract_nested_urls(_blob) + extract_urls(_blob):
            if _usable_internal(u) and u not in internal:
                internal.append(u)
    for text in texts_all:
        for u in extract_urls(text):
            if _usable_internal(u) and u not in internal:
                internal.append(u)
        for u in extract_nested_urls(text):
            if _usable_internal(u) and u not in internal:
                internal.append(u)
        for m in re.finditer(r"(?im)^\s*(?:SVC_BACKUP_HOST|INTERNAL_HOST|DB_HOST|GIT_HOST)\s*=\s*(\S+)",
                             text):
            host = m.group(1).strip().strip("'\"")
            u = f"http://{host}"
            if _is_private_host(host) and _usable_internal(u) and u not in internal:
                internal.append(u)
    graph["internal_targets"] = internal[:12]

    # --- edges --------------------------------------------------------------
    edges: list[dict[str, Any]] = []
    secret_ids_by_fid: dict[int, list[str]] = {}
    for sec in secrets:
        for fid in sec["source_findings"]:
            secret_ids_by_fid.setdefault(int(fid), []).append(sec["id"])
    for p in prims:
        for sid in secret_ids_by_fid.get(int(p["finding_id"]), []):
            edges.append({"from": p["id"], "to": sid, "kind": "yields"})
    for sec in secrets:
        targets = _pick_surfaces(surfaces, sec)
        if targets:
            edges.append({"from": sec["id"], "to": f"surface:{targets[0]}", "kind": "authenticates"})
    for p in ssrf_prims:
        for u in internal[:6]:
            edges.append({"from": p["id"], "to": f"internal:{u}", "kind": "reaches"})
    graph["edges"] = edges
    return graph


def _lfi_like(primitive: dict[str, Any]) -> bool:
    blob = f"{primitive.get('title') or ''} {primitive.get('evidence') or ''} {primitive.get('endpoint') or ''}"
    return bool(_LFI_LIKE_RE.search(blob))


# --------------------------------------------------------------------------- #
# 链规划（纯函数：graph → plans）
# --------------------------------------------------------------------------- #
def _pick_surfaces(surfaces: list[dict[str, Any]], sec: dict[str, Any]
                   ) -> tuple[str, str] | None:
    """按凭据类型挑选 (login_url, surface_url)。"""
    dbadmins = [s["url"] for s in surfaces if s.get("kind") == "db_admin"]
    logins = [s["url"] for s in surfaces if s.get("kind") == "login"]
    admins = [s["url"] for s in surfaces if s.get("kind") == "admin"]
    if sec.get("kind") == "db":
        if dbadmins:
            return dbadmins[0], dbadmins[0]
        if logins:
            return logins[0], (admins[0] if admins else logins[0])
        if admins:
            return admins[0], admins[0]
        return None
    login = logins[0] if logins else (admins[0] if admins else "")
    if not login:
        return None
    surface = admins[0] if admins else login
    return login, surface


def _ssrf_note(url: str, graph: dict[str, Any]) -> str:
    entry = str(graph.get("ssrf_entry") or "")
    if not _is_internal_url(url):
        return ""
    if entry:
        return (f"（内网/本机地址：经已确认 SSRF 入口 {entry}{url} 只读访问；"
                "若 SSRF 未确认，先直连确认可达性，仍不可达就 blocked_by）")
    return ("（内网/本机地址：直连可能不可达；经已确认 SSRF 入口或 RCE 本机访问；"
            "不可达就 blocked_by 并记录入口）")


def _preconditions(*items: tuple[str, bool, str]) -> list[dict[str, Any]]:
    return [{"claim": claim, "satisfied": bool(sat), "evidence_ref": ref}
            for claim, sat, ref in items]


def _base_priority(tmpl: Any, primitive: dict[str, Any], *, unused_cred: bool = False,
                   unused_impact: bool = False, extra: int = 0) -> int:
    prio = int(getattr(tmpl, "priority", 90))
    if primitive.get("verified"):
        prio += 2
    if primitive.get("impact_proven"):
        prio += 1
    if unused_cred:
        prio += 1
    if unused_impact:
        prio += 1
    return max(60, min(99, prio + int(extra or 0)))


def _secret_label(sec: dict[str, Any]) -> str:
    return f"{sec.get('username')}/{sec.get('password')}"


def _make_secret_plan(primitive: dict[str, Any], sec: dict[str, Any], template_key: str,
                      login_url: str, surface_url: str, graph: dict[str, Any]) -> dict[str, Any]:
    tmpl = _tpl.get(template_key)
    assert tmpl is not None
    fid = int(primitive.get("finding_id") or 0)
    # 优先用 finding 证据里出现过的完整请求 URL（带 ?f=env / ?cmd=id 等真实参数），
    # 让 worker 能直接最小重放泄露源；没有 URL 时退回 endpoint。
    source = primitive.get("url") or primitive.get("endpoint") or "finding 证据里的原始请求"
    source_txt = f"finding #{fid} 的 {source}"
    cred_label = _secret_label(sec)
    cred_ref = (f"credential #{sec['credential_id']}" if sec.get("credential_id")
                else f"finding #{fid} 证据")
    slots = {
        "source": source_txt, "cred_label": cred_label, "cred_ref": cred_ref,
        "login_url": login_url, "surface_url": surface_url,
        "login_note": _ssrf_note(login_url, graph),
        "ssrf_entry": str(graph.get("ssrf_entry") or "（未确认 SSRF 入口）"),
        "source_finding": str(fid), "primitive": primitive.get("kind") or "",
    }
    rendered = _tpl.render(tmpl, slots)
    dedupe = f"chain:{template_key}:f{fid}:{_short_hash(sec['username'], surface_url)}"
    priority = _base_priority(tmpl, primitive, unused_cred=True,
                              extra=1 if _is_internal_url(login_url) and graph.get("ssrf_entry") else 0)
    why = (f"finding #{fid}（{primitive.get('verify_state') or ('verified' if primitive.get('verified') else 'candidate')}）"
           f"已泄露凭据 {sec['username']}，且该凭据未复用 → 登录 {_host_of(login_url) or login_url}")
    summary = (f"深挖链[{tmpl.title}]：用 finding #{fid} 泄露的 {sec['username']} 凭据登录 "
               f"{_host_of(login_url) or login_url} → 访问 {_host_of(surface_url) or surface_url} "
               "取认证后证据（非破坏性，拿到证明即停）")
    objective = (f"把 finding #{fid}（{primitive.get('kind')}）泄露的凭据 {sec['username']} 真正用起来："
                 + rendered["objective"])
    done_when = (f"finding #{fid} 证据升级：凭据 {sec['username']} 登录成功（会话/角色）且 "
                 f"{surface_url} 返回匿名不可读的认证后内容；否则有据 blocked_by"
                 "（区分凭据失败 / 入口不可达 / 无权限），不要重复登录同一组合")
    return {
        "template": template_key,
        "title": tmpl.title,
        "summary": summary[:300],
        "objective": objective[:600],
        "done_when": done_when[:400],
        "priority": priority,
        "owner": "chain_owner",
        "workflow": tmpl.workflow,
        "finding_ids": [fid],
        "credential_ids": ([int(sec["credential_id"])] if sec.get("credential_id") else []),
        "endpoints": [u for u in dict.fromkeys([login_url, surface_url]) if u],
        "dedupe_key": dedupe,
        "preconditions": _preconditions(
            (f"finding #{fid} 已确认 {primitive.get('kind')} 原语并泄露 {cred_label}", True, f"finding#{fid}"),
            (f"凭据 {sec['username']} 未复用（无会话、无失败记录）", True,
             (f"credential#{sec['credential_id']}" if sec.get("credential_id") else f"finding#{fid}")),
            (f"登录面 {login_url}", True, "surface"),
            (f"认证后入口 {surface_url}", True, "surface"),
        ),
        "expected_proof": rendered["expected_proof"],
        "impact": rendered["impact"],
        "script": rendered["steps"],
        "canary": rendered["canary"],
        "stop_at_proof": True,
        "destructive": False,
        "requires_write_consent": False,
        "unused_credential": True,
        "unused_impact": bool(primitive.get("unused_impact", True)),
        "why": why,
        "credential_username": sec["username"],
        "credential_state": sec.get("state") or "unused",
        "credential_kind": sec.get("kind") or "app",
        "sort_rank": 0 if sec.get("kind") == "db" else 2,
        "source_finding": fid,
    }


def _best_db_secret(primitive: dict[str, Any], unused: list[dict[str, Any]],
                    graph: dict[str, Any]) -> dict[str, Any] | None:
    db = [s for s in unused if s.get("kind") == "db"]
    linked = [s for s in db if int(primitive.get("finding_id") or 0) in (s.get("source_findings") or [])]
    return (linked or db or [None])[0]


def _db_host(graph: dict[str, Any]) -> str:
    for sec in graph.get("secrets") or []:
        if sec.get("kind") == "db" and (sec.get("host") or sec.get("port")):
            host = str(sec.get("host") or "127.0.0.1")
            port = str(sec.get("port") or "")
            return f"{host}:{port}" if port else host
    return "127.0.0.1:3306"


def _make_rce_plan(primitive: dict[str, Any], graph: dict[str, Any]) -> dict[str, Any]:
    tmpl = _tpl.get("rce_config_db")
    assert tmpl is not None
    fid = int(primitive.get("finding_id") or 0)
    unused = graph.get("unused_credentials") or []
    sec = _best_db_secret(primitive, unused, graph)
    source = primitive.get("url") or primitive.get("endpoint") or "finding 证据里的命令执行请求"
    if "?" not in str(source) and primitive.get("parameter"):
        source = f"{source}（{primitive.get('parameter')} 参数）"
    slots = {
        "source": f"finding #{fid} 的 {source}",
        "source_finding": str(fid), "db_host": _db_host(graph),
        "ssrf_entry": str(graph.get("ssrf_entry") or "（未确认 SSRF 入口）"),
        "cred_label": (_secret_label(sec) if sec else "从配置里读到的 DB 凭据"),
        "db_access_note": ("；若本机没有 mysql 客户端，经已确认 SSRF 入口访问 DB 管理面做等价只读验证"
                           if graph.get("ssrf_entry") else ""),
    }
    rendered = _tpl.render(tmpl, slots)
    dedupe = f"chain:rce_config_db:f{fid}"
    priority = _base_priority(tmpl, primitive, unused_cred=bool(sec),
                              unused_impact=bool(primitive.get("unused_impact", True)))
    summary = (f"深挖链[RCE→配置→DB]：用 finding #{fid} 的 RCE 只读读取 DB 配置，"
               "以该凭据只读连接数据库拿 current_user()/1 行数据证明数据层影响（不写库，命中即停）")
    objective = (f"finding #{fid} 已有 {primitive.get('kind')} 原语，但还没有数据层影响证据："
                 + rendered["objective"])
    done_when = (f"finding #{fid} 证据补上 RCE→配置→DB：出现 SELECT current_user()/database() 或 1 行业务数据"
                 "（只读、无写操作）；否则有据 blocked_by（无 DB 配置/无客户端/连接拒绝/权限拒绝）")
    return {
        "template": "rce_config_db", "title": tmpl.title, "summary": summary[:300],
        "objective": objective[:600], "done_when": done_when[:400],
        "priority": priority, "owner": "chain_owner", "workflow": tmpl.workflow,
        "finding_ids": [fid],
        "credential_ids": ([int(sec["credential_id"])] if sec and sec.get("credential_id") else []),
        "endpoints": [str(graph.get("ssrf_entry") or "")] if graph.get("ssrf_entry") else [],
        "dedupe_key": dedupe,
        "preconditions": _preconditions(
            (f"finding #{fid} 已确认 RCE 原语", bool(primitive.get("verified")), f"finding#{fid}"),
            ("可从配置/环境读到 DB 连接信息", True, f"finding#{fid}"),
            (f"DB 可达（{_db_host(graph)}）或可经 SSRF 访问 DB 管理面", True,
             str(graph.get("ssrf_entry") or "finding 证据")),
        ),
        "expected_proof": rendered["expected_proof"],
        "impact": rendered["impact"], "script": rendered["steps"],
        "canary": rendered["canary"], "stop_at_proof": True,
        "destructive": False, "requires_write_consent": False,
        "unused_credential": bool(sec),
        "unused_impact": bool(primitive.get("unused_impact", True)),
        "why": f"finding #{fid} RCE 已验证，但 DB 层影响尚未证明 → 用 RCE 读配置并只读连 DB",
        "credential_username": (sec.get("username") if sec else ""),
        "credential_state": (sec.get("state") if sec else ""),
        "credential_kind": "db" if sec else "",
        "sort_rank": 1,
        "source_finding": fid,
    }


def _reset_endpoint(primitive: dict[str, Any]) -> str:
    ep = str(primitive.get("endpoint") or "")
    if ep:
        return ep
    blob = f"{primitive.get('title') or ''} {primitive.get('evidence') or ''}"
    for p in extract_paths(blob):
        if _RESET_LIKE_RE.search(p):
            return p
    for u in extract_urls(blob):
        if _RESET_LIKE_RE.search(u):
            return u
    return "finding 证据里的口令重置入口"


def _target_account(primitive: dict[str, Any], graph: dict[str, Any]) -> str:
    blob = f"{primitive.get('title') or ''} {primitive.get('evidence') or ''}"
    for pat in (r"命中账号\s*[:：]?\s*#?\d*\s*([A-Za-z0-9_.@+\-]{2,40})",
                r"username\"?\s*[:=]\s*\"?([A-Za-z0-9_.@+\-]{2,40})",
                r"重置.{0,12}(?:账号|用户)\s*([A-Za-z0-9_.@+\-]{2,40})"):
        m = re.search(pat, blob)
        if m and _looks_user(m.group(1)):
            return m.group(1)
    if re.search(r"\badmin\b", blob, re.I):
        return "admin"
    for sec in graph.get("unused_credentials") or []:
        if _looks_user(sec.get("username") or ""):
            return str(sec["username"])
    return "admin"


def _make_sqli_plan(primitive: dict[str, Any], graph: dict[str, Any]) -> dict[str, Any]:
    tmpl = _tpl.get("sqli_password_reset_login")
    assert tmpl is not None
    fid = int(primitive.get("finding_id") or 0)
    surfaces = graph.get("surfaces") or []
    logins = [s["url"] for s in surfaces if s.get("kind") == "login"]
    admins = [s["url"] for s in surfaces if s.get("kind") == "admin"]
    login_url = logins[0] if logins else (admins[0] if admins else "finding 证据里观测到的登录入口")
    surface_url = admins[0] if admins else login_url
    acct = _target_account(primitive, graph)
    if graph.get("read_only"):
        write_step = ("当前是只读安全模式：**不要重置任何口令**；改用只读提取（password hash / 字段 / 账号列表）"
                      "证明注入影响，并在 finding 里写清未验证登录的原因与限制。")
    else:
        write_step = (f"若环境允许写入：只重置 1 个测试账号 {acct} 为唯一随机口令"
                      "（禁止 `OR 1=1` 批量重置；记录 affected=1、其余账号不变、必要时可回滚）；"
                      "若只读/禁止写入则跳过本步，改用只读提取（password hash / 字段）证明影响，"
                      "并在 finding 写清限制。")
    slots = {
        "reset_endpoint": _reset_endpoint(primitive), "target_account": acct,
        "login_url": login_url, "surface_url": surface_url,
        "source_finding": str(fid), "write_step": write_step,
    }
    rendered = _tpl.render(tmpl, slots)
    dedupe = f"chain:sqli_password_reset_login:f{fid}:{_short_hash(acct, surface_url)}"
    priority = _base_priority(tmpl, primitive)
    summary = (f"深挖链[SQLi→单账号重置→登录]：finding #{fid} 的注入入口先只读证明，"
               f"再在允许写入时仅重置 1 个账号（{acct}）并登录访问认证后入口取最小证明（禁止批量重置）")
    objective = (f"finding #{fid} 已有 SQL 注入证据，但还没有登录/认证后影响："
                 + rendered["objective"])
    done_when = (f"finding #{fid} 证据补上 SQLi→（允许时）单账号重置→登录→认证后响应；"
                 "只读环境则补只读提取证据并写清限制；否则有据 blocked_by")
    return {
        "template": "sqli_password_reset_login", "title": tmpl.title, "summary": summary[:300],
        "objective": objective[:600], "done_when": done_when[:400],
        "priority": priority, "owner": "chain_owner", "workflow": tmpl.workflow,
        "finding_ids": [fid], "credential_ids": [], "endpoints": [login_url, surface_url],
        "dedupe_key": dedupe,
        "preconditions": _preconditions(
            (f"finding #{fid} 已确认/候选 SQL 注入（{primitive.get('verified') and 'verified' or 'candidate'}）",
             bool(primitive.get("verified")), f"finding#{fid}"),
            (f"可控测试账号 {acct}（非批量）", True, f"finding#{fid}"),
            (f"登录面 {login_url}", True, "surface"),
            ("允许写入（否则只用只读提取）", not graph.get("read_only"), "safety"),
        ),
        "expected_proof": rendered["expected_proof"],
        "impact": rendered["impact"], "script": rendered["steps"],
        "canary": rendered["canary"], "stop_at_proof": True,
        "destructive": True, "requires_write_consent": True,
        "unused_credential": False,
        "unused_impact": bool(primitive.get("unused_impact", True)),
        "why": f"finding #{fid} SQLi 已能改口令但未转成登录/认证后影响 → 单账号重置→登录（最小化）",
        "credential_username": acct,
        "credential_state": "reset_target",
        "credential_kind": "",
        "sort_rank": 3,
        "source_finding": fid,
        "read_only": bool(graph.get("read_only")),
    }


def _internal_targets(primitive: dict[str, Any], graph: dict[str, Any]) -> list[str]:
    out: list[str] = []
    blob = f"{primitive.get('evidence') or ''} {primitive.get('url') or ''}"
    for u in extract_urls(blob):
        if _usable_internal(u) and u not in out:
            out.append(u)
    for u in extract_nested_urls(blob):
        if _usable_internal(u) and u not in out:
            out.append(u)
    for u in graph.get("internal_targets") or []:
        if u not in out and _usable_internal(u):
            out.append(u)
    # 入口自身（公网 host）不算内网目标
    entry = str(graph.get("ssrf_entry") or "")
    entry_host = _host_of(entry)
    out = [u for u in out if _host_of(u) != entry_host]
    return out[:5]


def _internal_goal(targets: list[str]) -> str:
    blob = " ".join(targets).lower()
    if "phpmyadmin" in blob or "/pma" in blob:
        return "读取 phpMyAdmin 登录页/版本（只读，不爆破登录、不写库）"
    if "git" in blob:
        return "读取内部 Git 仓库页面/配置（只读，不推送、不修改）"
    if "settings" in blob or "internal" in blob or "admin" in blob:
        return "读取内部管理/设置页（只读）"
    return "读取该内网入口的标题与首页内容（只读）"


def _make_ssrf_plan(primitive: dict[str, Any], targets: list[str],
                    graph: dict[str, Any]) -> dict[str, Any]:
    tmpl = _tpl.get("ssrf_internal")
    assert tmpl is not None
    fid = int(primitive.get("finding_id") or 0)
    entry = str(graph.get("ssrf_entry") or "")
    if not entry:
        entry = (primitive.get("endpoint") or primitive.get("url")
                 or "finding 证据里的 SSRF 输入点")
    first = targets[0]
    internal_host = _host_of(first) or first
    slots = {
        "source": f"finding #{fid} 的 SSRF 证据",
        "ssrf_entry": entry if str(entry).endswith("=") else (str(entry).rstrip("?&") + "="),
        "internal_host": internal_host,
        "internal_targets": "、".join(targets[:5]),
        "internal_goal": _internal_goal(targets),
        "source_finding": str(fid),
    }
    rendered = _tpl.render(tmpl, slots)
    dedupe = f"chain:ssrf_internal:f{fid}:{_short_hash(internal_host)}"
    priority = _base_priority(tmpl, primitive, unused_impact=bool(primitive.get("unused_impact", True)))
    summary = (f"深挖链[SSRF→内网]：用 finding #{fid} 的 SSRF 输入点只读访问内网 {internal_host} "
               "及已观测入口，取内网回显（管理面/源码/配置）作影响证明（不爆破、不写，命中即停）")
    objective = (f"finding #{fid} 已有 SSRF 证据，但还没有可复现的内网影响："
                 + rendered["objective"])
    done_when = (f"finding #{fid} 证据补上经 SSRF 读到的内网响应原文（标题/源码/配置）；"
                 "否则有据 blocked_by（入口不可达/需登录/协议不支持/出网受限）")
    return {
        "template": "ssrf_internal", "title": tmpl.title, "summary": summary[:300],
        "objective": objective[:600], "done_when": done_when[:400],
        "priority": priority, "owner": "chain_owner", "workflow": tmpl.workflow,
        "finding_ids": [fid], "credential_ids": [], "endpoints": [entry, first],
        "dedupe_key": dedupe,
        "preconditions": _preconditions(
            (f"finding #{fid} SSRF 输入点（{entry}）", bool(primitive.get("verified")), f"finding#{fid}"),
            (f"内网目标 {internal_host} 已观测", True, f"finding#{fid}"),
            ("允许只读 GET 内网目标", not graph.get("read_only"), "safety"),
        ),
        "expected_proof": rendered["expected_proof"],
        "impact": rendered["impact"], "script": rendered["steps"],
        "canary": rendered["canary"], "stop_at_proof": True,
        "destructive": False, "requires_write_consent": False,
        "unused_credential": False,
        "unused_impact": bool(primitive.get("unused_impact", True)),
        "why": f"finding #{fid} SSRF 已确认但内网影响未证明 → 只读访问 {internal_host} 取回显",
        "credential_username": "",
        "credential_state": "",
        "credential_kind": "",
        "sort_rank": 3,
        "source_finding": fid,
    }


def plans_from_graph(graph: dict[str, Any], *, limit: int = 6) -> list[dict[str, Any]]:
    """纯函数：credential reuse graph → 具体的多步深挖链（按优先级排序）。"""
    if not isinstance(graph, dict):
        return []
    prims = [p for p in (graph.get("primitives") or []) if isinstance(p, dict)]
    secrets = [s for s in (graph.get("secrets") or []) if isinstance(s, dict)]
    surfaces = [s for s in (graph.get("surfaces") or []) if isinstance(s, dict)]
    unused = [s for s in secrets if s.get("state") == "unused" and s.get("username") and s.get("password")]
    plans: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(plan: dict[str, Any] | None) -> None:
        if not plan:
            return
        key = str(plan.get("dedupe_key") or "")
        if not key or key in seen:
            return
        seen.add(key)
        plans.append(plan)

    # 1) file_read / file_listing（verified）→ 泄露凭据 → 登录 → 认证后入口
    file_prims = [p for p in prims if p.get("kind") in ("file_read", "file_listing")
                  and (p.get("verified") or p.get("impact_proven"))]
    file_prims.sort(key=lambda p: (0 if p.get("kind") == "file_read" else 1,
                                   -int(p.get("finding_id") or 0)))
    for p in file_prims:
        fid = int(p.get("finding_id") or 0)
        linked = [s for s in unused if fid in (s.get("source_findings") or [])]
        linked.sort(key=lambda s: (0 if s.get("kind") == "db" else 1, str(s.get("username") or "")))
        made_here = 0
        for sec in linked:
            if made_here >= 3:
                break
            chosen = _pick_surfaces(surfaces, sec)
            if not chosen:
                continue
            login_url, surface_url = chosen
            tkey = ("lfi_creds_login" if (p.get("kind") == "file_read" and _lfi_like(p))
                    else "file_read_secret_auth")
            _add(_make_secret_plan(p, sec, tkey, login_url, surface_url, graph))
            made_here += 1

    # 2) RCE → 配置 → DB（仅在 DB 层影响尚未证明时）
    rce_prims = sorted([p for p in prims if p.get("kind") == "rce"
                        and (p.get("verified") or p.get("impact_proven"))],
                       key=lambda p: -int(p.get("finding_id") or 0))
    for p in rce_prims:
        if p.get("unused_impact") is False:
            continue
        _add(_make_rce_plan(p, graph))

    # 3) SQLi（密码重置类）→ 单账号重置 → 登录 → 认证后入口
    sqli_prims = sorted([p for p in prims if p.get("kind") == "sqli"],
                        key=lambda p: (0 if p.get("verified") else 1,
                                       -int(p.get("finding_id") or 0)))
    for p in sqli_prims:
        blob = f"{p.get('title') or ''} {p.get('evidence') or ''} {p.get('endpoint') or ''}"
        if not _RESET_LIKE_RE.search(blob):
            continue
        _add(_make_sqli_plan(p, graph))

    # 4) SSRF → 内网目标（只读回显）
    ssrf_prims = sorted([p for p in prims if p.get("kind") == "ssrf"],
                        key=lambda p: (0 if p.get("verified") else 1,
                                       -int(p.get("finding_id") or 0)))
    for p in ssrf_prims:
        targets = _internal_targets(p, graph)
        if not targets:
            continue
        _add(_make_ssrf_plan(p, targets, graph))

    def _sort_key(x: dict[str, Any]) -> tuple[int, int, str, str]:
        try:
            rank = int(x.get("sort_rank")) if x.get("sort_rank") is not None else 9
        except (TypeError, ValueError):
            rank = 9
        return (-int(x.get("priority") or 0), rank,
                str(x.get("template") or ""), str(x.get("dedupe_key") or ""))

    plans.sort(key=_sort_key)
    try:
        lim = max(1, int(limit or 1))
    except (TypeError, ValueError):
        lim = 6
    return plans[:lim]


async def chain_plans(store: Any, task_id: Any, *, limit: int = 6) -> list[dict[str, Any]]:
    """读取任务证据 → 生成按优先级排序的深挖链方案。"""
    try:
        graph = await build_reuse_graph(store, task_id)
        return plans_from_graph(graph, limit=limit)
    except Exception:                                          # noqa: BLE001
        return []


async def chain_focus(store: Any, task_id: Any, *, limit: int = 6) -> dict[str, Any]:
    """链优先视图：是否存在可执行深挖链 / 未用凭据 / 已验证原语。"""
    try:
        graph = await build_reuse_graph(store, task_id)
        plans = plans_from_graph(graph, limit=limit)
    except Exception:                                          # noqa: BLE001
        graph, plans = {}, []
    unused = list(graph.get("unused_credentials") or [])
    tried = list(graph.get("tried_failed") or [])
    verified = [p for p in (graph.get("primitives") or []) if p.get("verified")]
    reason = ""
    if plans:
        reason = (f"{len(verified)} 个已验证原语 + {len(unused)} 个未复用凭据 → "
                  f"{len(plans)} 条深挖链可执行（优先于新面）")
    elif unused:
        reason = f"{len(unused)} 个未复用凭据，但缺可用登录面/触发原语"
    return {
        "active": bool(plans),
        "plans": plans,
        "graph": graph,
        "unused_credentials": unused,
        "tried_failed": tried,
        "verified_primitives": verified,
        "reason": reason,
    }


# --------------------------------------------------------------------------- #
# 渲染（planner / worker）
# --------------------------------------------------------------------------- #
def _fit_lines(head: list[str], blocks: list[str], tail: list[str], max_chars: int) -> str:
    cap = max(0, int(max_chars or 0))
    if cap <= 0:
        return ""
    text = "\n".join(head + tail)
    if len(text) > cap:
        return text[: max(0, cap - 1)].rstrip() + "…"
    chosen: list[str] = []
    for blk in blocks:
        trial = "\n".join(head + chosen + [blk] + tail)
        if len(trial) <= cap:
            chosen.append(blk)
            continue
        room = cap - len("\n".join(head + chosen + tail)) - 2
        if room >= 60:
            chosen.append(blk[: room - 1].rstrip() + "…")
        break
    return "\n".join(head + chosen + tail)


def _short_attempt(sec: dict[str, Any]) -> str:
    """把失败线索压成约 90 字以内的「为什么试死」（围绕失败标记截取）。"""
    s = str(sec.get("attempt_snippet") or "").replace("\n", " ")
    m = _FAIL_RE.search(s)
    seg = s[max(0, m.start() - 34): m.end() + 24] if m else s[:76]
    return _clip(seg.strip(), 92)


async def render_chain_context(store: Any, task_id: Any, *, max_chars: int = 900,
                               limit: int = 3) -> str:
    """planner 用的「深挖链优先」块（有界、失败安全、无副作用；无链无凭据时返回 ""）。"""
    import os as _os_legacy
    if str(_os_legacy.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() not in (
            "1", "true", "yes", "on"):
        return ""
    try:
        focus = await chain_focus(store, task_id, limit=max(1, int(limit or 3)))
    except Exception:                                          # noqa: BLE001
        return ""
    plans = focus.get("plans") or []
    unused = focus.get("unused_credentials") or []
    tried = focus.get("tried_failed") or []
    if not plans and not unused:
        return ""
    try:
        cap = int(max_chars or 0)
    except (TypeError, ValueError):
        cap = 900
    if cap <= 0:
        return ""
    verified = focus.get("verified_primitives") or []
    head = ["## 深挖链优先（verified 原语有未用凭据/影响 → 先打穿链，再开新面）"]
    cnt = (f"- 已验证原语 {len(verified)} 条 ｜ 未复用凭据 {len(unused)} 个 ｜ "
           f"已试死 {len(tried)} 个")
    head.append(cnt)
    if unused and not plans:
        names = "、".join(str(s.get("username")) for s in unused[:4])
        head.append(f"- 未复用凭据：{names}（缺登录面/已确认原语，先补入口再登录）")
    if tried and cap >= 560:
        # 已试死的 (凭据,入口) 放在头部（预算充足时）：planner 不再重派被 #1045/401 拒过的
        # 同一组合；预算紧时让位给链方案（链本身已排除已试死凭据）。
        bits = []
        for sec in tried[:2]:
            snip = _short_attempt(sec)
            bits.append(f"{sec.get('username')}" + (f"（{snip}）" if snip else ""))
        head.append("- 已试死（不要重复同一组合）：" + "；".join(bits))
    # 预算自适应：900 字给完整 3 段（触发/步骤/证明/影响）；360 字给两行紧凑段；
    # 极小预算只给一行，保证 planner 在 320~900 的共享预算里也能看到链。
    use_full = cap >= 560
    use_compact = cap >= 220
    blocks: list[str] = []
    for i, plan in enumerate(plans[: max(1, int(limit or 3))], 1):
        steps = plan.get("script") or []
        if use_full:
            block = [
                f"- 链{i}｜优先级 {plan.get('priority')}｜{plan.get('template')}｜{_clip(plan.get('title'), 80)}",
                f"  触发：{_clip(plan.get('why'), 112)}",
                f"  步骤：{' → '.join(_clip(s.get('do'), 34) for s in steps[:3] if isinstance(s, dict))}",
                f"  预期证明：{_clip(plan.get('expected_proof'), 96)}",
                f"  影响：{_clip(plan.get('impact'), 60)}",
            ]
        elif use_compact:
            block = [
                f"- 链{i}｜{plan.get('priority')}｜{_clip(plan.get('title'), 62)}",
                f"  触发：{_clip(plan.get('why'), 92)} ｜ 证明：{_clip(plan.get('expected_proof'), 92)}",
            ]
        else:
            block = [f"- 链{i}｜{_clip(plan.get('title'), 56)}"]
        blocks.append("\n".join(block))
    tail: list[str] = []
    if cap >= 200:
        tail.append("- 规则：本轮优先派链（chain_owner，按 script 同会话走完）；新面/参数扫描/同族枚举排在链之后；"
                    "链 blocked 或走完才开新面。")
    text = _fit_lines(head, blocks, tail, cap)
    return text if len(text) <= cap else text[: max(0, cap - 1)].rstrip() + "…"


async def render_worker_chain(store: Any, task_id: Any, payload: Any = None, *,
                              max_chars: int = 900) -> str:
    """worker 的链执行纪律：仅当本条意图是深挖链（followup_kind=chain_*）时返回文本。"""
    p = payload if isinstance(payload, dict) else {}
    fkind = str(p.get("followup_kind") or "")
    # dispatch_goal_intents 透传 followup_kind（模板名，如 lfi_creds_login）；兼容
    # planner 自写的 chain:* 形式与显式 chain_key/chain_template。
    is_chain = (fkind.startswith("chain:") or fkind in _tpl.TEMPLATES
                or bool(p.get("chain_key")) or bool(p.get("chain_template")))
    if not is_chain:
        return ""
    try:
        cap = int(max_chars or 0)
    except (TypeError, ValueError):
        cap = 900
    if cap <= 0:
        return ""
    lines = ["## 深挖链执行纪律（本条是链式利用意图：同会话走完整条链）"]
    proof = str(p.get("chain_expected_proof") or p.get("expected_proof") or "").strip()
    impact = str(p.get("chain_impact") or p.get("impact") or "").strip()
    if proof:
        lines.append(f"- 预期证明：{_clip(proof, 180)}")
    if impact:
        lines.append(f"- 影响：{_clip(impact, 120)}")
    lines.extend((
        "- 按 script 顺序在**同一会话**里走：登录成功→拿会话→访问认证后入口→写回 finding；"
        "不要中途换方向、重扫新面或重复登录同一 (凭据,入口)。",
        "- " + _tpl.CANARY_RULE,
        "- " + _tpl.STOP_RULE,
        "- " + _tpl.FAILURE_RULE,
        "- 写回：`report_finding`（根因=凭据复用/链路影响，带请求+响应原文）+ `record_fact`；"
        "finish_intent 写 state_before（匿名/泄露凭据）→ state_after（会话/认证后数据）→ oracle（可观测差异）。",
    ))
    text = "\n".join(lines)
    return text if len(text) <= cap else text[: max(0, cap - 1)].rstrip() + "…"


# --------------------------------------------------------------------------- #
# Goal 集成（多步链意图 → 持久 followup Goal → goal_engine.dispatch_goal_intents）
# --------------------------------------------------------------------------- #
async def _close_finished_chain_goals(store: Any, ge: Any, tid: str,
                                      existing: list[dict[str, Any]] | None = None) -> int:
    """链意图已 done → 关闭对应 followup Goal，避免下一轮重派同一条链。"""
    closed = 0
    try:
        gs = existing if existing is not None else await ge.goals(store, tid)
    except Exception:                                          # noqa: BLE001
        return 0
    for g in gs or []:
        try:
            key = str(g.get("followup_key") or "")
            if not key.startswith("chain:"):
                continue
            if str(g.get("state") or "") in ("done", "closed", "blocked"):
                continue
            gid = str(g.get("id") or "")
            if not gid:
                continue
            row = await store._fetchone(
                "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND state='done' AND json_extract(payload,'$.p_goal_id')=?", (tid, gid))
            if int((row or {"n": 0})["n"] or 0) > 0:
                await ge.update_goal(store, tid, gid, state="done",
                                     note="深挖链意图已完成（按 script 取证）")
                with contextlib.suppress(Exception):
                    await ge._append(store, tid, "goal.closed",
                                     {"id": gid, "state": "done"}, actor="chain_owner",
                                     ref=f"goal:{gid}")
                closed += 1
        except Exception:                                      # noqa: BLE001
            continue
    return closed


async def ensure_chain_goals(store: Any, task_id: Any, *, limit: int = 2) -> int:
    """把深挖链方案变成持久 followup Goal（带完整多步 script），交给既有派单路径。"""
    import os as _os_legacy
    if str(_os_legacy.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() not in (
            "1", "true", "yes", "on"):
        return 0
    tid = str(task_id or "")
    if not tid or store is None:
        return 0
    try:
        from qsight.core import goal_engine as ge
    except Exception:                                          # noqa: BLE001
        return 0
    try:
        existing = await ge.goals(store, tid)
    except Exception:                                          # noqa: BLE001
        existing = []
    try:
        await _close_finished_chain_goals(store, ge, tid, existing=existing)
    except Exception:                                          # noqa: BLE001
        pass
    try:
        focus = await chain_focus(store, tid, limit=8)
    except Exception:                                          # noqa: BLE001
        return 0
    plans = focus.get("plans") or []
    if not plans:
        return 0
    keys = {str(g.get("followup_key") or "") for g in existing
            if str(g.get("followup_key") or "")}
    made = 0
    try:
        lim = max(1, int(limit or 1))
    except (TypeError, ValueError):
        lim = 2
    for plan in plans:
        if made >= lim:
            break
        key = str(plan.get("dedupe_key") or "")
        if not key or key in keys:
            continue
        # 同模板已有 open/running 意图 → 不重复建 Goal
        try:
            row = await store._fetchone(
                "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND state IN ('open','running') AND json_extract(payload,'$.followup_kind')=? LIMIT 1",
                (tid, str(plan.get("template") or "")))
            if row:
                continue
        except Exception:                                      # noqa: BLE001
            pass
        cid = int((plan.get("credential_ids") or [0])[0] or 0)
        try:
            await ge.create_goal(
                store, tid,
                title=f"深挖链：{str(plan.get('title') or '')[:180]}",
                objective=str(plan.get("objective") or "")[:600],
                finding_id=0,
                workflow=str(plan.get("workflow") or "identity_authz"),
                owner="chain_owner",
                priority=int(plan.get("priority") or 90),
                todos=[str(s.get("do") or "") for s in (plan.get("script") or [])],
                goal_kind="followup",
                extra={
                    "followup_of": 0,
                    "followup_kind": str(plan.get("template") or ""),
                    "followup_key": key,
                    "followup_reason": "chain_reuse",
                    "followup_label": str(plan.get("title") or ""),
                    "intent_summary": str(plan.get("summary") or "")[:300],
                    "script": plan.get("script") or [],
                    "done_when": str(plan.get("done_when") or ""),
                    "credential_id": cid,
                    "endpoints": list(plan.get("endpoints") or []),
                    "scope_ok": True,
                    "blocked_reason": "",
                    "chain_key": key,
                    "chain_template": str(plan.get("template") or ""),
                    "chain_finding_ids": list(plan.get("finding_ids") or []),
                    "chain_preconditions": plan.get("preconditions") or [],
                    "chain_expected_proof": str(plan.get("expected_proof") or ""),
                    "chain_impact": str(plan.get("impact") or ""),
                    "chain_canary": str(plan.get("canary") or ""),
                    "chain_read_only": bool(plan.get("read_only")),
                })
        except Exception:                                      # noqa: BLE001
            continue
        keys.add(key)
        made += 1
    return made


__all__ = [
    "build_reuse_graph",
    "chain_plans",
    "chain_focus",
    "plans_from_graph",
    "ensure_chain_goals",
    "render_chain_context",
    "render_worker_chain",
    "extract_secrets",
    "extract_urls",
    "extract_paths",
    "extract_ssrf_entry",
    "classify_primitive",
]
