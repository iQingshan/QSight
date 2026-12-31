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
    # 破坏性文件动作优先于"文件上传/信息泄露"：未授权 DELETE 是 file_deletion。
    if any(k in low for k in ("文件删除", "任意文件删除", "删除文件", "file deletion",
                              "file delete", "deleted file")):
        return "file_deletion", ""
    if any(k in low for k in ("文件上传", "file upload", "upload")):
        return "file_upload", ""
    if any(k in low for k in ("csrf", "跨站请求伪造")):
        return "csrf", ""
    if any(k in low for k in ("开放重定向", "open redirect")):
        return "open_redirect", ""
    if any(k in low for k in ("越权", "idor", "水平越权", "垂直越权", "权限绕过",
                              "访问控制", "授权缺失", "authz", "unauthorized access to")):
        return "access_control", ""
    # docs/359 P0-2：响应里返回 password / 敏感字段（同一根因、多个端点）单独归一类，
    # 才能跨端点合并成一条 finding（affected_endpoints 列表保留每个入口）。
    if any(k in low for k in (
            "敏感字段", "敏感属性", "password字段", "password 字段",
            "字段返回", "字段泄露", "字段暴露", "sensitive field", "sensitive_field",
            "返回 password", "返回password", "password 泄露", "password 暴露",
            "password泄露", "password暴露", "密码字段", "返回密码", "密码明文",
            "明文密码", "password 明文", "password hash", "密码哈希")):
        return "sensitive_field_exposure", ""
    if any(k in low for k in ("未授权", "信息泄露", "敏感信息", "泄露", "exposure", "leak")):
        return "exposure", ""
    return "", ""


# docs/360 P0-2：**只有文件内容/清单暴露族允许跨端点合并**。上一版把
# sensitive_field_exposure / exposure / info_disclosure 也列进来，于是任意两个
# "响应里出现 password 字样" 的页面（/dev/diag.php、/login、/password_reset、
# /admin）就被并成一条，再叠加 HTML 标签/命令输出里抽出的 `/title`、`/script`、
# CDN URL、`/etc/passwd` 当成"共同端点"，#6 因此变成多端点大杂烩。
# 敏感字段暴露 / 泛信息暴露只允许同一主端点内合并；跨端点必须有文件族证据。
_FINDING_CROSS_ENDPOINT_FAMILIES = frozenset({"file_exposure"})
_FINDING_CROSS_ENDPOINT_KINDS = _FINDING_CROSS_ENDPOINT_FAMILIES
_FINDING_SAME_ENDPOINT_KINDS = frozenset({
    "sql_injection", "command_injection", "xss", "ssrf", "path_traversal",
    "file_upload", "access_control", "weak_credential", "deserialization",
    "sensitive_field_exposure", "exposure", "info_disclosure", "file_exposure",
    "file_deletion", "thirdparty_key_leak", "open_redirect", "csrf"})
_FINDING_ROOT_STOP_RE = re.compile(
    r"https?://[^\s)\]\"'<>，。；、（）`]+"
    r"|\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[^\s)\]\"'<>，。；、（）`]+"
    r"|(?<![\w:])/(?:[A-Za-z0-9_.{}~%-]+/?)+")
_FINDING_ROOT_STOP_RE_EP = re.compile(r"(?<![\w:])/(?:[A-Za-z0-9_.{}~%-]+/?)+")
_FINDING_ROOT_FILLER = (
    "疑似", "可能存在", "可能存在漏洞", "存在", "漏洞", "问题", "缺陷", "点", "位置",
    "页面", "接口", "端点", "入口", "路径", "参数", "该", "这个", "这条", "一个",
    "的", "在", "与", "和", "及", "并", "导致", "造成", "发现", "确认", "验证", "疑似存在",
)
_FINDING_EXPOSURE_SYNONYMS = ("暴露", "泄露", "泄漏", "泄露", "返回", "回显")

# docs/359 P0-2：历史 finding 的 vulnclass 是不同回合/不同工具写进来的，
# 同一根因经常被写成不同字面（如 sensitive_field_exposure / unauthorized_file_read /
# unauthorized_access / file_upload）。对账时用"漏洞族"归一才能把旧重复行合并；
# 同时保留原始 vulnclass 给报告/兼容读取方。
_FINDING_FAMILY_CROSS_ENDPOINT = _FINDING_CROSS_ENDPOINT_FAMILIES
_FINDING_FAMILY_SAME_ENDPOINT = frozenset({
    "sql_injection", "command_injection", "xss", "ssrf", "path_traversal",
    "file_upload", "access_control", "weak_credential", "deserialization",
    "sensitive_field_exposure", "exposure", "info_disclosure", "file_exposure",
    "file_deletion", "thirdparty_key_leak", "open_redirect", "csrf",
})


def _finding_class_family(vulnclass: str = "", title: str = "",
                          root_cause: str = "") -> str:
    """把不同时期的 vulnclass / 标题 / 根因短语归到稳定的"漏洞族"。

    只用于判断"是否同一类根因"，不改写任何原始 vulnclass。判定以标题+根因
    为主、vulnclass 兜底：历史行可能把文件清单泄露写成 file_upload 或
    sensitive_field_exposure，反过来把敏感字段返回写成 exposure，必须靠
    文本语义纠正，否则永远无法合并。
    """
    vc = str(vulnclass or "").strip().lower()
    head = re.split(r"[/,;|]+", vc)[0].strip() if vc else ""
    text = f"{title or ''}\n{root_cause or ''}".lower()
    low = f"{vc}\n{text}"
    # 破坏性动作优先于"文件"泛词：文件删除不是文件读取。
    if (any(k in text for k in ("删除", "delete", "file deletion", "destructive"))
            or head in ("file_delete", "file_deletion", "destructive_action")):
        if any(k in low for k in ("文件", "file", "路径", "path", "目录")):
            return "file_deletion"
    if (("sql" in low and ("注入" in low or "injection" in low))
            or re.search(r"\bsqli?\b", low)):
        return "sql_injection"
    if any(k in low for k in (
            "命令执行", "命令注入", "远程代码执行", "代码执行", "command injection",
            "remote code execution", "任意命令", "模板注入", "ssti")) or re.search(r"\brce\b", low):
        return "command_injection"
    if "ssrf" in low or "服务端请求伪造" in low:
        return "ssrf"
    if "xss" in low or "跨站脚本" in low:
        return "xss"
    # 文件清单/文件读取/静态前缀：同族可以跨端点合并（#7/#14/#18/#19/#20）。
    file_words = (
        "文件系统", "文件清单", "文件读取", "文件管理", "文件内容", "敏感文件",
        "目录清单", "目录枚举", "静态前缀", "文件枚举", "文件目录", "任意文件读",
        "未授权读取", "file_read", "file read",
        "file listing", "file system", "directory listing", "arbitrary file",
        "file exposure", "file_exposure",
    )
    field_words = (
        "敏感字段", "敏感属性", "password字段", "password 字段", "字段返回",
        "字段泄露", "字段暴露", "返回 password", "返回password", "password 泄露",
        "password 暴露", "password泄露", "password暴露", "密码字段", "返回密码",
        "密码明文", "明文密码", "password 明文", "password hash", "密码哈希",
        "sensitive field", "sensitive_field", "敏感信息暴露",
    )
    if (any(k in low for k in file_words)
            or head in ("unauthorized_file_read", "file_read", "file_exposure",
                        "file_disclosure", "lfi")):
        # "敏感字段返回"里若没有文件/清单/路径线索，不能因为泛词"敏感"误归文件族。
        if not (any(k in text for k in field_words) and not any(
                k in text for k in ("文件", "目录", "路径", "清单", "files"))):
            return "file_exposure"
    if any(k in low for k in field_words) or head == "sensitive_field_exposure":
        return "sensitive_field_exposure"
    if head in ("thirdparty_key_leak",) or "thirdparty_key_leak" in vc:
        return "thirdparty_key_leak"
    if any(k in low for k in ("弱口令", "弱密码", "默认口令", "默认密码", "弱凭据",
                              "default password", "weak password", "weak credential",
                              "default credential")) or head == "weak_credential":
        return "weak_credential"
    if any(k in low for k in ("反序列化", "deserialization", "deserial")) or head == "deserialization":
        return "deserialization"
    if any(k in low for k in ("文件上传", "file upload")) or head == "file_upload":
        return "file_upload"
    if "csrf" in low or "跨站请求伪造" in low:
        return "csrf"
    if "open redirect" in low or "开放重定向" in low:
        return "open_redirect"
    if any(k in low for k in ("路径穿越", "目录遍历", "任意文件下载", "path traversal")) or head == "path_traversal":
        return "path_traversal"
    if any(k in low for k in ("越权", "idor", "权限绕过", "访问控制", "授权缺失",
                              "authz", "unauthorized access")) or head in (
            "access_control", "unauthorized_access", "idor"):
        return "access_control"
    if any(k in low for k in ("信息泄露", "敏感信息", "泄露", "exposure", "leak",
                              "info_disclosure")) or head in ("exposure", "info_disclosure"):
        return "exposure"
    return head or "other"


# docs/360 P0-2：端点抽取只认"真的 HTTP 请求目标"，不要从 HTML 标签、命令输出、
# 响应正文里抠路径。历史实现把 `</title>`、`<script>` 抽成 `/title`、`/script`，
# 把 CDN URL 当成受影响端点，把 `cat /etc/passwd` 输出抽成 `/etc/passwd` ——
# 这些假端点又成了"跨端点同根因"的依据，导致 #6 把互不相关的页面并进来。
_FINDING_STATIC_ENDPOINT_EXT = (
    ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".webm", ".avi",
)
#: 只有在"裸文本"（标题/非请求行）里才当作噪声的 HTML 标签名；URL/请求行里的同名
#: 路径可能是真实路由，不按这个表误杀。
_FINDING_HTML_TAG_SEGMENTS = frozenset({
    "title", "script", "style", "head", "body", "html", "meta", "link", "div",
    "span", "form", "input", "button", "option", "textarea", "label", "select",
    "img", "svg", "br", "hr", "table", "tr", "td", "th", "ul", "ol", "li", "a",
    "p", "pre", "code", "h1", "h2", "h3", "h4", "h5", "h6", "noscript",
})
#: 操作系统文件路径的首段：裸文本里出现这些通常是 RCE 命令/输出里的文件路径，
#: 不是 HTTP 端点（`/dev/diag.php` 这类真实路由首段 `dev` 不在此表）。
_FINDING_OS_ROOTS = frozenset({
    "etc", "proc", "sys", "tmp", "root", "home", "var", "usr", "bin", "sbin",
    "lib", "lib64", "boot", "run", "opt", "app", "srv", "mnt", "media",
})
_FINDING_JUNK_EXACT = frozenset({
    "/dev/null", "/dev/zero",
})
_FINDING_HTML_TAG_RE = re.compile(r"<!--.*?-->|<[^>]{0,2000}>", re.S)


def _finding_url_host(url: str) -> str:
    try:
        from urllib.parse import urlsplit

        return (urlsplit(str(url or "")).netloc or "").strip().lower().rstrip(".")
    except Exception:
        return ""


def _finding_host_port(host: str) -> tuple[str, str]:
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return "", ""
    if h.count(":") == 1:
        name, port = h.split(":", 1)
        if port.isdigit():
            return name, port
    return h, ""


def _finding_hosts_compatible(ref: str, other: str) -> bool:
    """host 兼容：相同；或一方没写端口而主机名相同（target 常不带端口）。

    两边都写了显式且不同的端口 → 不同服务，不算同一目标（CDN/内网回显仍会过滤）。
    """
    if not ref or not other:
        return True
    rn, rp = _finding_host_port(ref)
    on, op = _finding_host_port(other)
    if rn != on:
        return False
    return not (rp and op) or rp == op


def _finding_request_url_host(text: str) -> str:
    """第一条 `METHOD http://...` 请求行的 host（优先于正文里先出现的 CDN URL）。"""
    for m in _FINDING_REQUEST_RE.finditer(str(text or "")):
        raw = str(m.group(1) or "")
        if raw.lower().startswith(("http://", "https://")):
            return _finding_url_host(raw)
    return ""


def _finding_endpoint_is_junk(path: Any, *, bare_path: bool = False) -> bool:
    """路径是否显然不是 Web 端点（HTML 标签、静态资源、OS 文件路径等）。"""
    p = str(path or "").strip().lower()
    if not p or p == "/" or not p.startswith("/") or p.startswith("//"):
        return True
    if len(p) > 180:
        return True
    if any(ch in p for ch in (" ", "?", "&", "=", "<", ">", "(", ")", "，", "。",
                              ";", ",", "|", "*", "\\", '"', "'")):
        return True
    # 裸路径里的 `/dev`、`/tmp` 等通常是命令输出/正文里的文件系统路径；但
    # URL/请求行里真的去请求 `GET /dev/` 时它是真实入口，不能按 OS 路径误杀。
    if p in _FINDING_JUNK_EXACT and bare_path:
        return True
    segs = [s for s in p.split("/") if s]
    if not segs:
        return True
    # 只有整条路径就是一个 HTML 标签名时才当垃圾（`</title>`→`/title`、`<script>`→
    # `/script`）；真实路由的中间段完全可能叫 `a`/`p`/`form`（如 `/api/a`）。
    if len(segs) == 1 and segs[0] in _FINDING_HTML_TAG_SEGMENTS:
        return True
    if any(segs[-1].endswith(ext) for ext in _FINDING_STATIC_ENDPOINT_EXT):
        return True
    if bare_path and segs[0] in _FINDING_OS_ROOTS:
        return True
    return False


def _finding_endpoint_paths(text: str, *, host: str = "", bare: bool = True) -> list[str]:
    """从标题/证据里抽"真的 HTTP 请求目标"（去 query、去重、保留出现顺序）。

    * 证据里的 URL / `METHOD /path` 请求行：保留，但跳过与 `host` 不同的外部主机
      （CDN、内网回显里的其他 host）—— 它们不是本 finding 的入口。
    * 裸路径（没有方法/URL 的 `/x`）：只从标题等调用方指定可裸扫的文本里抽；
      证据正文默认 `bare=False`，避免把 HTML 标签、命令输出、响应正文里的路径
      当成端点。调用方要裸扫证据时须显式传 `bare=True`，且 OS 路径仍会被过滤。
    """
    blob = str(text or "")
    out: list[str] = []
    seen: set[str] = set()
    ref_host = str(host or "").strip().lower().rstrip(".")
    if not ref_host:
        ref_host = _finding_request_url_host(blob)
    if not ref_host:
        m0 = _FINDING_URL_RE.search(blob)
        ref_host = _finding_url_host(m0.group(0)) if m0 else ""

    def _add(path: Any, *, is_bare: bool = False) -> None:
        p = str(path or "").strip().strip("`'\"")
        p = p.split("?", 1)[0].split("#", 1)[0].strip()
        if not p or p.startswith("//"):
            return
        if not p.startswith("/"):
            p = "/" + p
        if p == "/" or _finding_endpoint_is_junk(p, bare_path=is_bare):
            return
        key = p.rstrip("/").lower() or "/"
        if len(key) > 1 and key not in seen:
            seen.add(key)
            out.append(key)

    for m in _FINDING_URL_RE.finditer(blob):
        raw = m.group(0).rstrip(".,;:，。；）)】]")
        h = _finding_url_host(raw)
        if ref_host and h and not _finding_hosts_compatible(ref_host, h):
            continue
        try:
            from urllib.parse import urlsplit

            _add(urlsplit(raw).path or "/")
        except Exception:
            continue
    for m in _FINDING_REQUEST_RE.finditer(blob):
        raw = m.group(1).rstrip(".,;:，。；）)】]")
        if raw.lower().startswith(("http://", "https://")):
            h = _finding_url_host(raw)
            if ref_host and h and not _finding_hosts_compatible(ref_host, h):
                continue
            try:
                from urllib.parse import urlsplit

                _add(urlsplit(raw).path or "/")
            except Exception:
                pass
            continue
        _add(raw)
    if bare:
        # 去掉 HTML 标签与完整 URL，避免 `</title>`、`<script src=...>`、`//host/x`
        # 被当成路径；再去掉查询串/参数，只保留裸路径。
        clean = _FINDING_HTML_TAG_RE.sub(" ", blob)
        clean = _FINDING_URL_RE.sub(" ", clean)
        clean = _FINDING_REQUEST_RE.sub(" ", clean)
        for m in _FINDING_ROOT_STOP_RE_EP.finditer(clean):
            _add(m.group(0).rstrip(".,;:，。；）)】]"), is_bare=True)
    return out


def _finding_clean_endpoint_list(values: Any, *, host: str = "") -> list[str]:
    """清洗一组 affected endpoints：URL 抽路径、外部 host/HTML/OS 路径/静态资源丢弃。"""
    out: list[str] = []
    ref_host = str(host or "").strip().lower().rstrip(".")
    for item in values or []:
        text = str(item or "").strip()
        if not text:
            continue
        if text.lower().startswith(("http://", "https://")):
            h = _finding_url_host(text)
            if ref_host and h and not _finding_hosts_compatible(ref_host, h):
                continue
            for ep in _finding_endpoint_paths(text, host=ref_host):
                if ep not in out:
                    out.append(ep)
        elif text.startswith("/"):
            # 已有 affected_endpoints 里的裸路径按"非请求行"口径校验：OS 文件路径
            # (`/etc/passwd`、`/tmp`)、HTML 标签、静态资源直接丢弃。
            _bare_candidate = text.split("?", 1)[0].split("#", 1)[0].strip().lower()
            if _finding_endpoint_is_junk(_bare_candidate, bare_path=True):
                continue
            for ep in _finding_endpoint_paths("GET " + text, host=ref_host):
                if ep not in out:
                    out.append(ep)
    return out


def _finding_parse_params(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        raw = [str(x) for x in value]
    else:
        raw = re.split(r"[,;，；\s]+", str(value or ""))
    out: list[str] = []
    for item in raw:
        for name in re.split(r"[,;，；\s]+", str(item or "")):
            name = name.strip().lower()
            if name and name not in out and re.fullmatch(r"[a-z_][\w.\-\[\]]{0,63}", name):
                out.append(name)
    return out


def _finding_root_cause_text(title: str, evidence: str = "", explicit: str = "") -> str:
    """归一化根因短语：去 URL/路径/请求行/版本号与通用填充词。"""
    raw = str(explicit or title or "").strip()
    if not raw:
        return ""
    text = _FINDING_ROOT_STOP_RE.sub(" ", raw)
    text = re.sub(r"\b(?:critical|high|medium|low|info|severity)\b", " ", text, flags=re.I)
    text = text.lower()
    # 只保留中英文/数字（把标点/括号/斜杠等折叠为空格）
    text = re.sub(r"[^0-9a-z\u4e00-\u9fff]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    for word in _FINDING_ROOT_FILLER:
        text = text.replace(word, " ")
    text = re.sub(r"\s+", " ", text).strip()
    # “敏感字段暴露 / 敏感字段返回”这类同一根因的措辞归一。
    for word in _FINDING_EXPOSURE_SYNONYMS:
        text = text.replace(word, "泄露")
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _finding_root_cause_tokens(text: str) -> set[str]:
    low = str(text or "").lower()
    tokens: set[str] = {w for w in re.findall(r"[a-z][a-z0-9_]{1,}", low)}
    for run in re.findall(r"[\u4e00-\u9fff]+", low):
        if len(run) == 1:
            tokens.add(run)
        else:
            tokens.update(run[i:i + 2] for i in range(len(run) - 1))
    return {t for t in tokens if t not in {"确认", "验证", "检查", "测试", "漏洞", "问题"}}


def _finding_same_root_cause_phrase(a: dict[str, Any], b: dict[str, Any]) -> bool:
    ra, rb = str(a.get("root_cause") or ""), str(b.get("root_cause") or "")
    if not ra or not rb:
        return False
    if ra == rb:
        return True
    # 仅对允许跨端点合并的文件暴露族做近似匹配（“文件系统清单”≈“文件清单”）。
    # 敏感字段/泛 exposure 不再按相似根因短语跨端点合并。
    af = str(a.get("family") or "")
    bf = str(b.get("family") or "")
    if af != bf or af not in _FINDING_CROSS_ENDPOINT_FAMILIES:
        return False
    ta, tb = _finding_root_cause_tokens(ra), _finding_root_cause_tokens(rb)
    if not ta or not tb:
        return False
    return (len(ta & tb) / max(1, min(len(ta), len(tb)))) >= 0.6


def _finding_identity(title: str, evidence: str = "", *, target: str = "",
                      endpoint: str = "", parameter: Any = "",
                      vulnclass: str = "", root_cause: str = "",
                      bare_evidence: bool = True) -> dict[str, Any]:
    """docs/359 P0-2：结构化根因身份 (target, endpoint, parameter, vulnclass, root_cause)。

    ``target`` 缺省取证据里第一条 URL 的 host；``endpoint`` 取主端点路径；
    ``parameter`` 取 URL query / 请求 body / 显式参数；``vulnclass`` 缺省用确定性
    漏洞类型分类；``root_cause`` 缺省由标题去掉端点/版本/填充词后归一。
    """
    title_s, ev = str(title or ""), str(evidence or "")
    kind, _subtype = _finding_kind(title_s, ev)
    host = str(target or "").strip().lower()
    if host.startswith(("http://", "https://")):
        try:
            from urllib.parse import urlsplit

            host = (urlsplit(host).netloc or "").lower().rstrip(".")
        except Exception:
            pass
    host = host.rstrip("/")
    if not host:
        # 优先用真实请求行的 host；避免证据开头是 CDN <script src> 时把 CDN 当目标
        # host、把随后的真实 URL 全过滤掉。
        host = _finding_request_url_host(ev) or _finding_primary_host(ev)
    # 证据正文认 URL / 请求行；裸路径默认也扫，但会先剥 HTML 标签并过滤 OS 路径
    # (`/title`/`/script`/`/etc/passwd` 不进)。清理存量时传 ``bare_evidence=False``
    # 只保留真实请求目标（用于把 #5/#16 这类正文里提到的旁支端点清掉）。
    endpoints = _finding_endpoint_paths(ev, host=host, bare=bare_evidence)
    ep = str(endpoint or "").strip()
    if ep:
        ep = ep.split("?", 1)[0].strip().lower()
        if not ep.startswith("/"):
            _parsed = _finding_endpoint_paths(f"GET {ep}", host=host)
            ep = _parsed[0] if _parsed else ""
        if _finding_endpoint_is_junk(ep, bare_path=False):
            ep = ""
        if ep and ep != "/" and ep not in endpoints:
            endpoints.insert(0, ep)
    if not ep:
        for candidate in reversed(_finding_endpoint_paths(title_s, host=host)):
            if candidate not in endpoints:
                endpoints.insert(0, candidate)
    if not ep and endpoints:
        ep = endpoints[0]
    if not ep:
        _fallback = _finding_primary_path(ev)
        ep = "" if _finding_endpoint_is_junk(_fallback, bare_path=True) else _fallback
    params = _finding_parse_params(parameter)
    if not params:
        params = list(_finding_params(ev))
    vc = str(vulnclass or kind or "").strip().lower()
    rc = _finding_root_cause_text(title_s, ev, str(root_cause or ""))
    if not rc:
        rc = vc
    return {
        "target": host,
        "endpoint": ep,
        "endpoints": endpoints,
        "parameter": ",".join(params),
        "params": params,
        "vulnclass": vc,
        "vulnclass_derived": kind,
        "family": _finding_class_family(vc, title_s, rc),
        "root_cause": rc,
        "explicit_root_cause": bool(str(root_cause or "").strip()),
        "dedupe_key": "|".join((host, ep, ",".join(params), vc, rc)),
        "root_cause_key": "|".join((host, ",".join(params), vc, rc)),
    }


def _finding_identity_match(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """两个结构化身份是否是同一根因（不依赖标题字面/首个 URL 的启发式）。"""
    if not a or not b:
        return False
    ah, bh = str(a.get("target") or ""), str(b.get("target") or "")
    if ah and bh and ah != bh:
        return False
    av, bv = str(a.get("vulnclass") or ""), str(b.get("vulnclass") or "")
    ra, rb = str(a.get("root_cause") or ""), str(b.get("root_cause") or "")
    af = str(a.get("family") or "") or _finding_class_family(av, "", ra)
    bf = str(b.get("family") or "") or _finding_class_family(bv, "", rb)
    same_class = bool(av and bv and av == bv)
    same_family = bool(af and bf and af == bf)
    cross_family = bool(same_family and af in _FINDING_CROSS_ENDPOINT_FAMILIES)
    # docs/360 P0-2：不同 vulnclass 只有在"文件暴露族"的历史别名间（如
    # file_upload / unauthorized_file_read / sensitive_field_exposure + 文件清单
    # 根因）才允许按同族核对；其他类型必须字面同类，避免把 SQLi/越权/敏感字段
    # 或 genuinely different vulnerability classes 按泛族并掉。
    if av and bv and not same_class and not cross_family:
        return False
    if not same_class and not cross_family:
        return False
    aps, bps = set(a.get("params") or []), set(b.get("params") or [])
    if aps and bps and not (aps & bps):
        return False
    ae, be = str(a.get("endpoint") or ""), str(b.get("endpoint") or "")
    same_endpoint = bool(ae and be and ae == be)
    if not _finding_same_root_cause_phrase(a, b):
        # 同一端点 + 同一 vulnclass + 参数不冲突（已在上方校验）视为同一根因；
        # 即使两个标题措辞不同（如 “SQL注入” vs “登录接口布尔盲注”）。
        if same_class and av in _FINDING_SAME_ENDPOINT_KINDS and same_endpoint:
            return True
        if same_family and af in _FINDING_FAMILY_SAME_ENDPOINT and same_endpoint:
            return True
        # 只有文件清单/文件读取族允许跨端点同根因（#7/#14/#18/#19/#20）：
        # 受影响端点集合有交集即可，不要求主端点字面相同。敏感字段/泛 exposure
        # 不再走这里（#6 误并 #8/#9/#15 的教训）。
        if cross_family:
            aeps = set(a.get("endpoints") or []) | ({ae} if ae else set())
            beps = set(b.get("endpoints") or []) | ({be} if be else set())
            if aeps & beps:
                return True
        return False
    # 显式 root_cause：文件暴露族同根因可跨端点合并（端点进 affected list）；
    # 其他类型仍要求同一主端点。
    if a.get("explicit_root_cause") and b.get("explicit_root_cause"):
        return bool(cross_family or same_endpoint)
    # 跨端点只对文件暴露族开放；其余类型要求端点一致。
    if cross_family:
        return True
    return same_endpoint


def _finding_same_cause(a_title: str, a_ev: str, b_title: str, b_ev: str,
                        *, a_identity: dict[str, Any] | None = None,
                        b_identity: dict[str, Any] | None = None) -> bool:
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
    a_ev, b_ev = str(a_ev or ""), str(b_ev or "")
    aid: dict[str, Any] | None = None
    bid: dict[str, Any] | None = None
    try:
        aid = a_identity if isinstance(a_identity, dict) else _finding_identity(at, a_ev)
        bid = b_identity if isinstance(b_identity, dict) else _finding_identity(bt, b_ev)
    except Exception:
        aid = bid = None
    # docs/360 P0-2：显式不同的权限/凭据是硬冲突，必须先于"同根因身份"判断；
    # 否则同一端点 + 同一参数、只是 admin vs user 权限不同的两条 SQLi 会被当重复
    # （archived test_finding_dedup_327 的 4 条独立期望）。
    ac, bc = _finding_creds(f"{at}\n{a_ev}"), _finding_creds(f"{bt}\n{b_ev}")
    apr, bpr = _finding_privileges(a_ev), _finding_privileges(b_ev)
    if apr and bpr and not (apr & bpr):
        return False
    if ac and bc and not (ac & bc):
        # 两个显式账号/凭据完全不同（不同用户/不同口令/不同 key）→ 独立 finding。
        return False
    if at and at.casefold() == bt.casefold():
        # 同标题合并保留，但不能无视结构化冲突（不同 target / vulnclass /
        # 两个都显式给出的不相交 parameter 仍是两条 —— docs/359 的去重键含参数）。
        if aid and bid:
            _ah, _bh = str(aid.get("target") or ""), str(bid.get("target") or "")
            if _ah and _bh and _ah != _bh:
                return False
            _av, _bv = str(aid.get("vulnclass") or ""), str(bid.get("vulnclass") or "")
            if _av and _bv and _av != _bv:
                return False
            _aps, _bps = set(aid.get("params") or []), set(bid.get("params") or [])
            if _aps and _bps and not (_aps & _bps):
                return False
            _ae, _be = str(aid.get("endpoint") or ""), str(bid.get("endpoint") or "")
            _af = str(aid.get("family") or "")
            if _ae and _be and _ae != _be and _af not in _FINDING_CROSS_ENDPOINT_FAMILIES:
                return False
        return True
    # docs/359 P0-2：先走结构化根因身份（target + endpoint/root_cause + parameter +
    # vulnclass + root_cause）；命中即同一根因（显式冲突维度仍由身份函数拒绝）。
    if aid and bid:
        try:
            if _finding_identity_match(aid, bid):
                return True
        except Exception:
            pass
    ka, sa = _finding_kind(at, a_ev)
    kb, sb = _finding_kind(bt, b_ev)
    if ka and kb and ka != kb:
        return False
    if sa and sb and sa != sb:
        return False
    ah, bh = _finding_primary_host(a_ev), _finding_primary_host(b_ev)
    if ah and bh and ah != bh:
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


# --------------------------------------------------------------------------- #
# docs/360 P0-1：disposition / verify_state 归一（不自动判否定）
# --------------------------------------------------------------------------- #
#: 旧版（docs/359 首版）迁移把 legacy fixed + candidate/unverified/suspect/verified
#: 自动写成 not_reproduced。这等于把"没验证/没复测"当成"已证伪"，会导致
#: #10/#11/#13 这类真实候选被误标成否定。新迁移只回落到 open + 保留/恢复原状态；
#: 本 helper 还会识别旧迁移留下的 note 并把被误写的行修复回真实状态。
_LEGACY_NEG_MIGRATION_RE = re.compile(
    r"legacy fixed \+ verify_state=(candidate|unverified|suspect|verified)\s*→\s*"
    r"verify_state=not_reproduced")
_LEGACY_NEG_MIGRATION_SUFFIX_RE = re.compile(
    r"\[状态迁移\] legacy fixed \+ verify_state=[^\n]*?→[^\n]*?"
    r"verify_state=not_reproduced[^\n]*")
_KNOWN_VERIFY_STATES = frozenset({
    "candidate", "unverified", "suspect", "verified", "not_reproduced", "discarded",
})
_RESTORE_NOTE_MARK = "[状态修复]"


def finding_proof_ok(proof_level: Any, evidence_quotes: Any) -> bool:
    """与 proof_gate.proof_sufficient 同口径的最小证明门槛（rows 层不反向依赖 core）。"""
    try:
        level = int(proof_level or 0)
    except (TypeError, ValueError):
        level = 0
    return level >= 3 and bool(str(evidence_quotes or "").strip())


def finding_legacy_negative_origin(note: Any) -> str:
    """旧迁移把什么真实状态误写成 not_reproduced？没有旧迁移痕迹返回空串。"""
    m = _LEGACY_NEG_MIGRATION_RE.search(str(note or ""))
    return m.group(1) if m else ""


# --------------------------------------------------------------------------- #
# 自动候选来源标识（_auto_cand 降噪）
# --------------------------------------------------------------------------- #
#: 自动候选（流量指纹 + 敏感字段反推）的标题前缀。旧库没有 ``origin`` 列时用它
#: 识别；新行除了标题前缀还写 ``origin='auto_candidate'``。
AUTO_CANDIDATE_TITLE_PREFIX = "疑似敏感信息暴露"
AUTO_CANDIDATE_ORIGIN = "auto_candidate"


def finding_origin_of(row: dict[str, Any] | Any) -> str:
    """finding 的来源：``auto_candidate``（自动候选）或 ``""``（显式上报/旧行）。

    兼容旧库：没有 ``origin`` 列（或列为空）的旧自动候选按标题前缀识别。
    """
    def _get(key: str) -> Any:
        if isinstance(row, dict):
            return row.get(key, "")
        try:
            return row[key]
        except Exception:
            return ""

    origin = str(_get("origin") or "").strip().lower()
    if origin:
        return origin
    if str(_get("title") or "").startswith(AUTO_CANDIDATE_TITLE_PREFIX):
        return AUTO_CANDIDATE_ORIGIN
    return ""


def finding_is_auto_candidate(row: dict[str, Any] | Any) -> bool:
    """是否由 ``_auto_cand`` 自动生成（不可作为显式 finding 的 canonical）。"""
    return finding_origin_of(row) == AUTO_CANDIDATE_ORIGIN


async def ensure_finding_origin_column(store: Any) -> bool:
    """懒迁移：给老库的 findings 补 ``origin`` 列（幂等；失败返回 False）。

    不放在 ``db/base.py`` 的集中迁移里，是为了让本次改动自包含在 write scope 内：
    任何写 findings 的路径（report/merge）先调用本函数即可；列缺失时调用方退回
    "标题前缀"兼容判断，不会因为 ALTER 失败而报错。
    """
    if getattr(store, "_finding_origin_col_ready", False):
        return True
    try:
        # 不使用 store._write_lock / _exec：本函数可能在调用方已持有写锁时执行
        # （merge_findings -> _merge_findings_unlocked），而 _WriteLock 不是可重入的
        # asyncio.Lock，嵌套获取会死锁。直接走主连接执行幂等 ALTER 即可。
        cur = await store.db.execute("PRAGMA table_info(findings)")
        rows = await cur.fetchall()
        await cur.close()
        cols = {str(r["name"]) for r in rows}
        if "origin" not in cols:
            await store.db.execute(
                "ALTER TABLE findings ADD COLUMN origin TEXT NOT NULL DEFAULT ''")
            await store.db.commit()
        try:
            store._finding_origin_col_ready = True
        except Exception:
            pass
        return True
    except Exception:
        return False


def _finding_note_append(note: str, suffix: str, limit: int = 1000) -> str:
    text = str(note or "")
    suffix = str(suffix or "")
    if not suffix or suffix in text:
        return text
    if len(text) + 1 + len(suffix) > limit:
        text = text[:max(0, limit - len(suffix) - 1)].rstrip()
    return (text + "\n" + suffix) if text else suffix


def finding_normalize_state(row: dict[str, Any] | Any) -> dict[str, Any]:
    """对单条 finding 行做诚实的 disposition / verify_state / impact_state 归一。

    规则（docs/360 修正）：

    * ``fixed`` 只允许 **proof-backed verified**；不满足时 disposition/status 回落
      ``open``，但 **verify_state 保留原值**（candidate/unverified/suspect/discarded）
      或对 verified-but-no-proof 降为 suspect、缺失时补 unverified ——
      **绝不把 candidate/unverified 自动写成 not_reproduced**。
    * 旧版迁移生成的 ``legacy fixed + verify_state=candidate → not_reproduced``
      痕迹（且当前仍是 not_reproduced、非 merged）会被修复回迁移前状态（candidate
      等），并追加 ``[状态修复]`` 说明；幂等，已修复后不会反复改。
    * ``not_reproduced`` / ``discarded`` 只来自显式复核/丢弃，不会被本函数凭空产生；
      已有显式否定保持不变。
    """
    def _get(key: str, default: Any = "") -> Any:
        if isinstance(row, dict):
            return row.get(key, default)
        try:
            return row[key]
        except Exception:
            return default

    orig_status = str(_get("status") or "").strip().lower()
    orig_disp = str(_get("disposition") or "").strip().lower()
    orig_verify = str(_get("verify_state") or "").strip().lower()
    orig_impact = str(_get("impact_state") or "").strip().lower()
    orig_note = str(_get("verify_note") or "")
    merged = orig_status == "merged"
    verify = orig_verify or "unverified"
    impact = orig_impact or "suspected"
    suffixes: list[str] = []
    restored = False
    origin = finding_legacy_negative_origin(orig_note)

    # 1) 修复旧迁移的自动否定（仅非 merged、当前仍为 not_reproduced、且确有旧痕迹）。
    if origin and not merged and verify == "not_reproduced":
        restored = True
        verify = origin
        if verify == "verified" and not finding_proof_ok(
                _get("proof_level"), _get("evidence_quotes")):
            verify = "suspect"
        suffixes.append(
            f"{_RESTORE_NOTE_MARK} 旧迁移将 legacy fixed + verify_state={origin} 误记为 "
            f"not_reproduced → 恢复 verify_state={verify}（仅表示待验证，不代表已否定；"
            "需独立复测后才能判 not_reproduced）")

    # 2) legacy status → disposition 映射。
    disp = orig_disp
    if disp not in ("open", "fixed", "accepted"):
        disp = ("fixed" if orig_status == "fixed" else
                "accepted" if orig_status in ("accepted", "risk_accepted") else "open")
    if not merged:
        if orig_status == "fixed" and disp != "fixed":
            disp = "fixed"
        elif orig_status in ("accepted", "risk_accepted") and disp != "accepted":
            disp = "accepted"
    new_disp = disp
    new_status = "merged" if merged else disp

    # 3) fixed 门禁：只允许 proof-backed verified；失败回落 open 但保留诚实 verify。
    proof_ok = verify == "verified" and finding_proof_ok(
        _get("proof_level"), _get("evidence_quotes"))
    if disp == "fixed" and not proof_ok:
        new_disp = "open"
        if not merged:
            new_status = "open"
            if verify == "verified":
                verify = "suspect"            # 无 proof 的 verified 不是 verified，也不是否定
            elif verify not in _KNOWN_VERIFY_STATES:
                verify = "unverified"
            if impact in ("impact-proven", "vulnerable"):
                impact = "suspected"
        shown_origin = origin if (restored and orig_verify == "not_reproduced") else (
            orig_verify or "unverified")
        suffixes.append(
            f"[状态迁移] legacy fixed + verify_state={shown_origin} → disposition=open, "
            f"verify_state={verify}（fixed 只允许 proof-backed verified；"
            "未复测不自动判为已否定/not_reproduced）")
    elif not merged:
        new_status = disp

    # 4) 非 verified 不得携带 vulnerable/impact-proven（与 proof gate 一致）。
    if not merged and verify != "verified" and impact in ("impact-proven", "vulnerable"):
        impact = "suspected"

    new_note = orig_note
    for suffix in suffixes:
        new_note = _finding_note_append(new_note, suffix)

    changed = (
        new_status != orig_status or new_disp != orig_disp
        or verify != orig_verify or impact != orig_impact
        or new_note != orig_note
    )
    return {
        "status": new_status,
        "disposition": new_disp,
        "verify_state": verify,
        "impact_state": impact,
        "verify_note": new_note,
        "changed": changed,
        "restored_from_negative": restored,
        "legacy_negative_origin": origin,
    }


# --------------------------------------------------------------------------- #
# docs/360 P0-2：敏感字段值检测（只认"字段=真实值"，不认 HTML 表单字段名）
# --------------------------------------------------------------------------- #
_SENSITIVE_VALUE_FIELDS = (
    "password", "passwd", "pwd", "token", "secret", "apikey", "api_key",
    "access_key", "private_key", "session", "idcard", "id_card", "phone",
    "mobile", "email", "工号", "员工号", "身份证", "银行卡", "密钥",
)
_SENSITIVE_FIELD_ALT = "|".join(
    re.escape(f) for f in sorted(_SENSITIVE_VALUE_FIELDS, key=len, reverse=True))
_SENSITIVE_JSON_RE = re.compile(
    r"""["'](?P<k>""" + _SENSITIVE_FIELD_ALT + r""")["']\s*:\s*"""
    r"""(?:"(?P<v1>[^"\n]{3,200})"|'(?P<v2>[^'\n]{3,200})')""", re.I)
_SENSITIVE_ASSIGN_RE = re.compile(
    r"""(?<![\w-])(?P<k>""" + _SENSITIVE_FIELD_ALT + r""")\s*=\s*"""
    r"""(?:"(?P<v1>[^"\n]{3,200})"|'(?P<v2>[^'\n]{3,200})'|"""
    r"""(?P<v3>[^\s"'&<>#,;]{3,200}))""", re.I)
_SENSITIVE_COLON_RE = re.compile(
    r"""(?<![\w-])(?P<k>""" + _SENSITIVE_FIELD_ALT + r""")\s*[:：]\s*"""
    r"""(?:"(?P<v1>[^"\n]{3,200})"|'(?P<v2>[^'\n]{3,200})'|"""
    r"""(?P<v3>[A-Za-z0-9!@#$%^&*_.+\-]{6,200}))""", re.I)
_SENSITIVE_PLACEHOLDERS = frozenset({
    "password", "passwd", "pwd", "token", "secret", "apikey", "api_key",
    "undefined", "null", "none", "true", "false", "nan", "example", "placeholder",
    "changeme", "your_password", "yourpassword", "password123", "密码", "口令",
    "******", "***", "****", "*****", "<password>", "{{password}}", "${password}",
    "%s", "***hidden***", "redacted", "********",
})


def _finding_inside_html_tag(text: str, pos: int) -> bool:
    """match 是否落在 HTML 标签内部（`<input name="password" ...>`）。"""
    lt = text.rfind("<", 0, max(0, pos))
    gt = text.rfind(">", 0, max(0, pos))
    return lt > gt and text.find(">", pos) != -1


def _finding_sensitive_value_ok(field: str, value: Any) -> bool:
    v = str(value or "").strip()
    if len(v) < 4 or len(v) > 200:
        return False
    low = v.lower()
    if low in _SENSITIVE_PLACEHOLDERS:
        return False
    if low == str(field or "").lower():
        return False
    if v[0] in "{<[%" or v[:2] in ("{{", "${", "<%"):
        return False
    if set(v) <= set("*•·.-_xX "):
        return False
    if any(ord(ch) < 9 for ch in v):
        return False
    return True


def _finding_sensitive_value_hits(text: Any) -> list[dict[str, Any]]:
    """返回响应文本里"敏感字段 = 真实值"的命中列表。

    与旧实现的关键区别：**字段名出现不算命中**。`<input name="password">`、
    `type="password"`、HTML 里 "password" 文案、`cat /etc/passwd` 的命令回显
    都不会命中；只有 JSON/表单/`key=value`/`key: value` 里带非占位值才算。
    """
    blob = str(text or "")
    if not blob:
        return []
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for source, regex in (("json", _SENSITIVE_JSON_RE),
                          ("assign", _SENSITIVE_ASSIGN_RE),
                          ("colon", _SENSITIVE_COLON_RE)):
        for m in regex.finditer(blob):
            if _finding_inside_html_tag(blob, m.start()):
                continue
            field = str(m.group("k") or "").strip().lower()
            value = ""
            for name in ("v1", "v2", "v3"):
                try:
                    value = str(m.group(name) or "")
                except IndexError:
                    value = ""
                if value:
                    break
            if not _finding_sensitive_value_ok(field, value):
                continue
            key = (field, value.lower())
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "field": field,
                "value": value[:80],
                "source": source,
                "offset": int(m.start()),
            })
    return hits
