"""行 → dict 的映射与几个纯函数 helper（docs/124 §2.3 拆分时从 store.py 抽出）。

这些函数原本是 `db/store.py` 类定义之后的模块级 helper。拆 mixin 时用 AST 行范围
只搬了类体，类后面的内容会被丢掉 —— 所以单独成文件，并补上测试：
行映射是最容易"看着一样、字段少一个"的地方（前端依赖 `scope`/`meta`/`payload`
已经是解析好的对象，不是 JSON 字符串）。
"""

from __future__ import annotations

import json
import re
from typing import Any

#: 静态资源后缀：这类 URL 作为"资产"没有探测价值（bctf 实测大量 404 就是它们）
_STATIC_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".css", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".webm", ".avi", ".zip", ".tar", ".gz", ".7z", ".rar", ".apk",
)


def _as_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        got = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def _as_list(value: Any) -> list:
    if isinstance(value, list):
        return value
    if not value:
        return []
    try:
        got = json.loads(value)
    except (TypeError, ValueError):
        return []
    return got if isinstance(got, list) else []


def _task_row(row: Any) -> dict:
    """tasks 表一行 → 前端/图用的 dict（scope 已经是 list）。"""
    d = dict(row)
    d["scope"] = [str(x) for x in _as_list(d.get("scope"))]
    d["coverage_enabled"] = bool(d.get("coverage_enabled"))
    for k in ("rounds", "token_used", "max_workers", "token_budget"):
        d[k] = int(d.get(k) or 0)
    return d


def _node_row(row: Any) -> dict:
    """exploration_nodes 一行 → dict（payload 已经是 dict）。"""
    d = dict(row)
    d["payload"] = _as_dict(d.get("payload"))
    return d


def _asset_row(row: Any) -> dict:
    """assets 一行 → dict（meta 已经是 dict）。"""
    d = dict(row)
    d["meta"] = _as_dict(d.get("meta"))
    d["verified"] = bool(d.get("verified"))
    d["port"] = int(d["port"]) if d.get("port") else None
    return d


def _intent_of(row: Any) -> int:
    """安全取 `intent_id`（有些只读查询不带这一列，缺列就归 0 而不是抛 KeyError）。"""
    try:
        return int(row["intent_id"] or 0)
    except Exception:
        return 0


def _clean_asset_value(value: str) -> str:
    """清洗资产值的脏形态：`b'http://x/y'`、URL 里嵌的 `b'host'`、多余引号/空白。

    实测覆盖率列表里出现过 `http://b'10.0.169.42'/api/x` —— httpx 在畸形 URL 上
    会返回 bytes，拼进字符串后就成了这样。这种值后面做匹配、展示、复测全是错的。
    """
    import re

    v = str(value or "").strip()
    # URL 里**嵌着**的 b'…' / b"…"（不是整体包着，是中间某一段）
    v = re.sub(r"\bb'([^']{1,200})'", r"\1", v)
    v = re.sub(r'\bb"([^"]{1,200})"', r"\1", v)
    # 整体包着的
    if v[:2] in {"b'", 'b"'} and v[-1:] == v[1]:
        v = v[2:-1]
    v = v.strip().strip("'\"").strip()
    return v[:512]


def _is_static_url(value: str) -> bool:
    """是不是纯静态资源（这类 URL 当资产没有探测价值）。"""
    v = str(value or "").strip().lower()
    if not v:
        return False
    path = v.split("?", 1)[0].split("#", 1)[0]
    return path.endswith(_STATIC_EXT)


def _finding_entity(title: str, evidence: str) -> tuple[str, str, tuple[str, ...]] | None:
    """从标题/证据里抽"同实体"标识：主机 + 路径族 + 参数集合。

    用途只有一个：`report_finding` 判断两条发现是不是同一个根因（换成合并证据而不是
    再插一条）。抽不出来就返回 None —— 宁可多记一条，也不要把不同漏洞合并掉。
    """
    import re
    from urllib.parse import parse_qs, urlsplit

    blob = f"{title or ''} {evidence or ''}"
    m = re.search(r"https?://[^\s)\]\"'<>]{4,300}", blob)
    if not m:
        return None
    try:
        sp = urlsplit(m.group(0))
        host = (sp.hostname or "").lower()
        if not host:
            return None
        segs = [s for s in (sp.path or "/").split("/") if s][:2]
        params = tuple(sorted(parse_qs(sp.query, keep_blank_values=True).keys()))
        return host, "/" + "/".join(segs), params
    except Exception:
        return None


def _finding_code_fingerprint(title: str, evidence: str) -> tuple[str, tuple[str, ...]] | None:
    """源码级发现的"同根因"指纹（docs/214 P0-5）。

    **实测**：29 号同一处 `buildSettlement` int32 溢出被记成 4 条 finding（标题措辞不同、
    证据是源码行、没有 URL，`_finding_entity` 抽不出实体就直接放行）—— 复测 4 次、
    建 4 条链，观测面板上"挖到 4 个洞"全是假的。

    指纹 = 漏洞类型 + 关键标识符（函数名/字段名/路径名）。两者都抽不出就返回 None
    （宁可多记一条，也不要把不同漏洞合并掉）。
    """
    import re

    blob = f"{title or ''} {evidence or ''}"
    low = blob.lower()
    kind = ""
    for pat, name in (("溢出", "overflow"), ("overflow", "overflow"),
                      ("注入", "injection"), ("injection", "injection"),
                      ("越权", "idor"), ("idor", "idor"), ("未授权", "authz"),
                      ("绕过", "bypass"), ("bypass", "bypass"),
                      ("反序列化", "deser"), ("deserialization", "deser"),
                      ("路径穿越", "traversal"), ("traversal", "traversal"),
                      ("泄露", "leak"), ("leak", "leak"),
                      ("rce", "rce"), ("ssrf", "ssrf"), ("xss", "xss")):
        if pat.lower() in low:
            kind = name
            break
    ids: list[str] = []
    for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]{5,}", blob):
        tok = m.group(0)
        if tok.lower() in _CODE_STOP:
            continue
        if tok not in ids:
            ids.append(tok)
    if not kind or not ids:
        return None
    return kind, tuple(sorted(ids[:8]))


#: 源码指纹里要忽略的通用标识符（框架/语言层，不是漏洞特征）
_CODE_STOP = {
    "server", "client", "string", "return", "import", "package", "function", "struct",
    "error", "request", "response", "content", "length", "status", "value", "token",
    "session", "cookie", "header", "config", "result", "message", "detail", "number",
    "int32", "int64", "uint32", "float", "boolean", "public", "private", "static",
    "func", "var", "const", "type", "interface", "http", "https", "json", "yaml",
    "src", "main", "internal", "index", "default", "params", "query", "body",
}


def _finding_same_root(a_title: str, a_ev: str, b_title: str, b_ev: str) -> bool:
    """两条 finding 是不是同一个根因（源码级）。共享类型 + 至少一个特异标识符。"""
    fa = _finding_code_fingerprint(a_title, a_ev)
    fb = _finding_code_fingerprint(b_title, b_ev)
    if not fa or not fb or fa[0] != fb[0]:
        return False
    shared = set(fa[1]) & set(fb[1])
    if len(shared) >= 2:
        return True
    return any(len(s) >= 10 for s in shared)


# ---------------------------------------------------------------------------
# docs/327: same-root-cause identity beyond exact title / first URL.
#
# Real duplicates from the arena:
#   #236 / #238 - the same hard-coded admin/admin123456 credential is found
#                 through app.js and reported with slightly different titles;
#   #239 / #240 - the same AMap frontend key-class leak is found in the JS
#                 bundle and again in index.html (different key literals and
#                 different first URLs, same target + same root cause).
# Exact title matching and "first URL host/path/params" matching both miss
# these.  The identity below keeps the dimensions that decide whether two
# findings are really the same root cause, and refuses to merge when entry,
# parameter, credential or privilege explicitly differ.
# ---------------------------------------------------------------------------

_FINDING_URL_RE = re.compile(r"https?://[^\s)\]\"'<>，。；、（）`]+")
_FINDING_REQUEST_RE = re.compile(
    r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(https?://[^\s)\]\"'<>，。；、（）`]+|/[^\s)\]\"'<>，。；、（）`]+)",
    re.I,
)
_FINDING_CRED_SLASH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([a-z][a-z0-9_.-]{1,39})\s*[/／]\s*"
    r"([A-Za-z0-9!@#$%^&*_.+=?-]{4,80})(?![A-Za-z0-9_./-])"
)
_FINDING_CRED_COLON_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([a-z][a-z0-9_.-]{1,39})\s*[:：]\s*"
    r"([A-Za-z0-9!@#$%^&*_.+=?-]{4,80})(?![A-Za-z0-9_./-])"
)
_FINDING_USER_FIELD_RE = re.compile(
    r"(?:loginName|username|user_name|account|login|账号|用户名)\s*[\"']?\s*[:=：]\s*[\"']?"
    r"([A-Za-z0-9_.@-]{2,64})", re.I,
)
_FINDING_PASS_FIELD_RE = re.compile(
    r"(?<![A-Za-z])(?:password|passwd|pwd|pass|密码|口令)\s*[\"']?\s*[:=：]\s*[\"']?"
    r"([^\s\"',;，。；&<>]{3,64})", re.I,
)
_FINDING_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{12,}|"
    r"[0-9a-fA-F]{24,96}|[A-Za-z0-9_-]{32,}={0,2})(?![A-Za-z0-9])"
)
_FINDING_FILE_EXT_RE = re.compile(
    r"\.(?:js|mjs|cjs|css|html?|json|png|jpe?g|gif|svg|ico|map|woff2?|ttf|eot|"
    r"txt|xml|yaml|yml|php|jsp|aspx?|do|action)(?:$|[?#])", re.I,
)
_FINDING_CRED_USER_STOP = {
    "http", "https", "js", "static", "assets", "asset", "api", "src", "css",
    "img", "image", "images", "index", "www", "app", "dist", "build", "public",
    "get", "post", "put", "patch", "delete", "head", "options",
    "auth", "authorization", "bearer", "content", "cookie", "host", "origin",
    "referer", "accept", "user", "token", "type", "charset", "timeout", "proxy",
}


def _finding_primary_url(text: str) -> str:
    """第一条真实 URL；没有 scheme 时退回 ``GET /path`` 形式的请求行。"""
    blob = str(text or "")
    m = _FINDING_URL_RE.search(blob)
    if m:
        return m.group(0).rstrip(".,;:")
    m = _FINDING_REQUEST_RE.search(blob)
    if m:
        return m.group(1).rstrip(".,;:")
    return ""


def _finding_primary_host(text: str) -> str:
    """第一条 URL 的 host:port；非 URL 证据返回空串。"""
    url = _finding_primary_url(text)
    if not url.lower().startswith(("http://", "https://")):
        return ""
    try:
        from urllib.parse import urlsplit

        return (urlsplit(url).netloc or "").lower().rstrip(".")
    except Exception:
        return ""


def _finding_norm_path(path: str) -> str:
    """规范化路径，动态 id 段归一成 ``{id}``，让 /orders/1 与 /orders/2 同族。"""
    raw = str(path or "/").split("?", 1)[0].split("#", 1)[0]
    raw = re.sub(r"/+", "/", raw).strip()
    if not raw:
        return "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    raw = raw.rstrip("/") or "/"
    segs: list[str] = []
    for seg in raw.split("/"):
        s = seg.lower()
        if not s:
            continue
        # 数字对象 id、UUID、长 hex、常见 hash 文件名前的动态段
        if (s.isdigit() or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27,}", s)
                or re.fullmatch(r"[0-9a-f]{16,}", s)):
            s = "{id}"
        segs.append(s)
    return "/" + "/".join(segs)


def _finding_primary_path(text: str) -> str:
    url = _finding_primary_url(text)
    if not url:
        return ""
    try:
        from urllib.parse import urlsplit

        sp = urlsplit(url if "://" in url else "http://placeholder" + url)
        return _finding_norm_path(sp.path or "/")
    except Exception:
        return ""


def _finding_params(text: str) -> tuple[str, ...]:
    """证据里出现的请求参数名（URL query / request body / 显式参数说明）。"""
    blob = str(text or "")
    names: set[str] = set()
    try:
        from urllib.parse import parse_qs, urlsplit

        for m in _FINDING_URL_RE.finditer(blob):
            try:
                sp = urlsplit(m.group(0).rstrip(".,;:"))
                for k in parse_qs(sp.query, keep_blank_values=True).keys():
                    if k:
                        names.add(k.lower())
            except Exception:
                pass
        for m in _FINDING_REQUEST_RE.finditer(blob):
            raw = m.group(1).rstrip(".,;:")
            if raw.startswith(("http://", "https://")):
                continue
            if "?" in raw:
                for k in parse_qs(raw.split("?", 1)[1], keep_blank_values=True).keys():
                    if k:
                        names.add(k.lower())
    except Exception:
        pass
    # 显式请求 body（JSON / 表单）里的字段名。只在 body 标记后挖，避免把
    # 响应 JSON 的字段误当成受影响参数（否则不同参数会被错误合并）。
    for m in re.finditer(
            r"(?:body\s*=|body\s*:|--data-raw\s+['\"]?)\s*(\{[^\n]{0,4000}\}|[A-Za-z_][\w-]*=[^\s'\"}]+)",
            blob, re.I):
        body = m.group(1)
        if body.lstrip().startswith("{"):
            for k in re.findall(r"[\"']([A-Za-z_][\w-]*)[\"']\s*:", body):
                names.add(k.lower())
        else:
            for k in re.findall(r"(?:^|&)([A-Za-z_][\w-]*)=", body):
                names.add(k.lower())
    for m in re.finditer(r"(?:参数|param(?:eter)?)\s*[:：=]?\s*[`'\"]?([A-Za-z_][\w-]{0,40})",
                         blob, re.I):
        names.add(m.group(1).lower())
    return tuple(sorted(n for n in names if n))


def _finding_creds(text: str) -> set[str]:
    """提取文本里的显式账号口令对，统一成 ``user:password``。"""
    blob = str(text or "")
    found: set[str] = set()
    for m in list(_FINDING_CRED_SLASH_RE.finditer(blob)) + list(_FINDING_CRED_COLON_RE.finditer(blob)):
        user, pwd = m.group(1), m.group(2)
        ul, pl = user.lower(), pwd.lower()
        if ul in _FINDING_CRED_USER_STOP or len(user) < 2:
            continue
        is_slash = "/" in m.group(0) or "／" in m.group(0)
        # 冒号形式必须像口令（带数字/符号）；避免 Authorization: Bearer 之类误命中。
        if not is_slash:
            if not re.search(r"[0-9!@#$%^&*_.=+-]", pwd):
                continue
        else:
            # 斜杠形式：口令带数字，或明确空格分隔的账号/口令，或像 testuser/testpassword。
            spaced = bool(re.search(r"\s[/／]\s", m.group(0)))
            if not (re.search(r"[0-9!@#$%^&*_.=+-]", pwd) or spaced
                    or re.search(r"(?:user|pass|test|admin|root)", ul + pl)):
                continue
        if "." in pwd and _FINDING_FILE_EXT_RE.search(pwd):
            continue
        if re.fullmatch(r"[0-9a-f]{16,}", pwd):
            continue
        if pwd.isdigit() and "." in user:
            continue
        # 纯路径形状（首段全小写常见目录名）不当作口令。
        if pwd.isalpha() and "." in user:
            continue
        found.add(f"{ul}:{pl}")
    users = [m.group(1) for m in _FINDING_USER_FIELD_RE.finditer(blob)]
    pwds = [m.group(1) for m in _FINDING_PASS_FIELD_RE.finditer(blob)]
    if users and pwds:
        if len(users) * len(pwds) <= 16:
            for u in users:
                for p in pwds:
                    found.add(f"{u.lower()}:{p.lower()}")
        else:
            for u, p in zip(users, pwds):
                found.add(f"{u.lower()}:{p.lower()}")
    return found


def _finding_privileges(text: str) -> set[str]:
    """只认显式 role(s)/roleName 字段，避免把标题里的“管理员”误当身份。"""
    blob = str(text or "")
    privs: set[str] = set()
    for m in re.finditer(
            r"[\"'](?:roles?|roleName|role_name)[\"']\s*:\s*"
            r"(?:\[([^\]]*)\]|[\"']([^\"']+)[\"'])", blob, re.I):
        raw = m.group(1) if m.group(1) is not None else (m.group(2) or "")
        for tok in re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,40}|[\u4e00-\u9fff]{2,20}", raw):
            if tok.lower() in {"roles", "role", "rolename", "role_name"}:
                continue
            privs.add(tok.lower())
    return privs


def _finding_secrets(text: str) -> set[str]:
    """密钥/长 token 字面量（用于没有 provider 的通用 secret leak）。"""
    blob = str(text or "")
    out = {m.group(0).lower() for m in _FINDING_SECRET_RE.finditer(blob)}
    # 不含纯中文/纯日期的长数字
    return {x for x in out if any(c.isalpha() for c in x)}


def _finding_kind(title: str, evidence: str) -> tuple[str, str]:
    """粗粒度根因类型 + 子类型（目前只有第三方前端 key 的 provider）。"""
    blob = f"{title or ''} {evidence or ''}"
    low = blob.lower()
    creds = _finding_creds(blob)
    # 1) 第三方前端 key/secret 泄露（#239/#240 同族）。必须先于弱口令判断：
    #    证据里可能顺带出现 testuser/testpassword 之类线索。
    provider = ""
    if any(k in low for k in ("高德", "amap", "securityjscode")):
        provider = "amap"
    elif any(k in low for k in ("百度地图", "bmap")):
        provider = "baidu_map"
    elif any(k in low for k in ("腾讯地图", "qqmap", "map.qq")):
        provider = "qq_map"
    elif any(k in low for k in ("谷歌地图", "google maps", "maps.googleapis")):
        provider = "google_map"
    secret_word = any(k in low for k in (
        "key", "密钥", "secret", "securityjscode", "凭据", "accesskey", "api_key",
        "apikey", "token 泄露", "令牌泄露"))
    exposed = any(k in low for k in ("泄露", "硬编码", "暴露", "明文", "leak", "exposed"))
    if provider and secret_word and exposed:
        return "thirdparty_key_leak", provider
    # 2) 弱/默认口令（同一账号口令 + 登录成功或明确的弱口令措辞）
    weak_words = ("弱口令", "弱密码", "默认口令", "默认密码", "默认账号", "默认凭据",
                  "弱凭据", "default password", "weak password", "weak credential",
                  "default credential", "硬编码口令", "硬编码密码")
    login_success = bool(
        re.search(r"\b(?:post|get)\b[^\n]{0,260}login", low)
        and (("token" in low and ("200" in low or '"ok":true' in low.replace(" ", "")))
             or "登录成功" in blob or "login success" in low))
    if creds and (any(k in low for k in weak_words) or login_success):
        return "weak_credential", ""
    # 3) 具体注入/服务端类型
    if "sql注入" in low or "sqli" in low or ("sql" in low and "注入" in low):
        return "sql_injection", ""
    if "xss" in low or "跨站脚本" in low:
        return "xss", ""
    if any(k in low for k in ("命令注入", "command injection", "远程代码执行", "rce",
                              "代码执行", "模板注入", "ssti", "任意命令")):
        return "command_injection", ""
    if "ssrf" in low or "服务端请求伪造" in low:
        return "ssrf", ""
    if any(k in low for k in ("路径穿越", "目录遍历", "任意文件读取", "任意文件下载",
                              "file read", "path traversal", "lfi")):
        return "path_traversal", ""
    if any(k in low for k in ("反序列化", "deserialization", "deserial")):
        return "deserialization", ""
    if any(k in low for k in ("文件上传", "file upload", "upload")):
        return "file_upload", ""
    if any(k in low for k in ("csrf", "跨站请求伪造")):
        return "csrf", ""
    if any(k in low for k in ("开放重定向", "open redirect")):
        return "open_redirect", ""
    if any(k in low for k in ("越权", "idor", "水平越权", "垂直越权", "权限绕过",
                              "访问控制", "授权缺失", "authz", "unauthorized access to")):
        return "access_control", ""
    if any(k in low for k in ("未授权", "信息泄露", "敏感信息", "泄露", "exposure", "leak")):
        return "exposure", ""
    return "", ""


def _finding_same_cause(a_title: str, a_ev: str, b_title: str, b_ev: str) -> bool:
    """同一任务内两条 finding 是否同根因（docs/327 的确定性去重规则）。

    合并条件（满足其一，且显式冲突维度不冲突）：
    * 标题规范化后相同；
    * 同根因类型 + 同主目标 host + 同入口路径（参数不冲突）—— 覆盖 SQLi/越权等；
    * 同类型 + 同 host + 同 provider（第三方前端 key 泄露，如 #239/#240）；
    * 同类型 + 同 host (同主目标) + 共享同一账号口令（弱口令/凭据泄露，如 #236/#238）；
    * 旧 ``_finding_entity`` 同实体 / ``_finding_same_root`` 源码指纹（保持兼容）。

    显式不同 credential 或 privilege 时绝不合并；入口或参数明确不同也不合并。
    """
    at, bt = str(a_title or "").strip(), str(b_title or "").strip()
    if at and at.casefold() == bt.casefold():
        return True
    a_ev, b_ev = str(a_ev or ""), str(b_ev or "")
    ka, sa = _finding_kind(at, a_ev)
    kb, sb = _finding_kind(bt, b_ev)
    if ka and kb and ka != kb:
        return False
    if sa and sb and sa != sb:
        return False
    ah, bh = _finding_primary_host(a_ev), _finding_primary_host(b_ev)
    if ah and bh and ah != bh:
        return False
    ac, bc = _finding_creds(f"{at}\n{a_ev}"), _finding_creds(f"{bt}\n{b_ev}")
    apr, bpr = _finding_privileges(a_ev), _finding_privileges(b_ev)
    if apr and bpr and not (apr & bpr):
        return False
    if ac and bc and not (ac & bc):
        # 两个显式账号/凭据完全不同（不同用户/不同口令/不同 key）→ 独立 finding。
        return False
    same_host = bool(ah and bh and ah == bh)
    ap, bp = _finding_primary_path(a_ev), _finding_primary_path(b_ev)
    # 第三方前端 key 泄露：同一目标、同一 provider 的同一类泄露，不同文件里的
    # 不同 key 字面量仍是同一根因（#239 bundle / #240 index.html）。
    if ka == "thirdparty_key_leak" and kb == ka and same_host:
        if sa and sb and sa == sb:
            return True
        if _finding_secrets(a_ev) & _finding_secrets(b_ev):
            return True
        return False
    # 弱口令/凭据泄露：共享同一个显式账号口令 + 同一主目标即可合并。
    if ka == "weak_credential" and kb == ka:
        if (ac & bc) and (not ah or not bh or same_host):
            return True
        return False
    # 同类型 + 同 host + 同入口路径：参数明确不相交则分开；否则同根因。
    if ka and kb and ka == kb and same_host and ap and bp and ap == bp:
        apms, bpms = _finding_params(a_ev), _finding_params(b_ev)
        if apms and bpms and not (set(apms) & set(bpms)):
            return False
        return True
    # 旧同实体规则（host + 前两段路径 + 参数集合完全一致）保持兼容。
    ea, eb = _finding_entity(at, a_ev), _finding_entity(bt, b_ev)
    if ea and eb and ea == eb:
        if ac and bc and not (ac & bc):
            return False
        return True
    # 源码级无 URL 发现走旧的类型+标识符指纹。
    if not ah and not bh and _finding_same_root(at, a_ev, bt, b_ev):
        return True
    return False


def _curl_from_exchange(ex: Any) -> str:
    """把一条观测到的请求还原成可粘贴复验的 curl。"""
    if not ex:
        return ""
    get = ex.get if isinstance(ex, dict) else (lambda k, d=None: ex[k] if k in ex.keys() else d)
    method = str(get("method") or "GET").upper()
    url = str(get("url") or "")
    if not url:
        return ""
    body = str(get("req_body") or "")
    parts = [f"curl -s -i -X {method} '{url}'"]
    if body:
        head = get("req_headers") or ""
        try:
            hdrs = json.loads(head) if isinstance(head, str) and head.strip().startswith("{") else {}
        except Exception:
            hdrs = {}
        ctype = str((hdrs or {}).get("content-type") or (hdrs or {}).get("Content-Type") or "")
        if not ctype:
            ctype = "application/json" if body.lstrip()[:1] in "[{" else \
                "application/x-www-form-urlencoded"
        escaped = body.replace("'", "'\\''")[:2000]
        parts.append(f"-H 'Content-Type: {ctype}'")
        parts.append(f"--data-raw '{escaped}'")
    return " \\\n  ".join(parts)
