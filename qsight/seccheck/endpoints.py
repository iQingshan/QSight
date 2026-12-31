"""从 HTML / JS 里把**真实存在的接口路径**扒出来。

为什么需要它：实测任务里 worker 花大量步数盲猜文件名（`approve_api.php`、
`admin_backup.php`…），撞 20 次 404 被熔断后还在猜。前端资源里本来就写着真实路由，
先读页面/脚本，再决定测什么，比猜有效一个数量级。

纯函数，不碰网络，方便单测。
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

#: 静态资源后缀：这些不是"接口"，跟着测没意义
STATIC_EXT = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2",
    ".ttf", ".eot", ".map", ".mp4", ".webm", ".pdf", ".zip", ".gz", ".png?v=",
)

#: HTML 里的引用点
# 注意：不收 content= —— meta 描述会被当成路径（"/width=device-width, initial-scale=1"）
_HTML_ATTRS = re.compile(
    r'(?:href|src|action|data-url|data-href)\s*=\s*["\']([^"\'>]{2,200})["\']', re.I)

#: JS / JSON 里的字符串字面量路径（含 query 也无所谓，最后会去掉）
_JS_PATH = re.compile(r"""["'`](/(?!/)[A-Za-z0-9_\-./~%]{2,90}(?:\?[^"'`\s]{0,120})?)["'`]""")
#: 绝对 URL 字面量
_JS_URL = re.compile(r"""["'`](https?://[^"'`\s<>]{6,200})["'`]""")
#: 常见前端调用点：fetch('/x')、axios.post('/x')、url: '/x'
_CALL_HINT = re.compile(r"(?:fetch|axios(?:\.\w+)?|ajax|\$\.\w+|open)\(\s*[\"'`]([^\"'`]{2,200})[\"'`]")

#: 明显不是业务路径的前缀/文件
_NOISE_PREFIX = ("/_next/", "/static/", "/assets/", "/__webpack", "/node_modules",
                 "/.well-known/acme", "/favicon", "/robots.txt")
#: 带空格/等号（参数被拼进路径）、或明显是描述的字符串，一律不算接口
_INVALID_PATH = re.compile(r"[\s=<>{}|\^\[\]]")
_NOISE_PATH = re.compile(r"^/(?:\.|#|javascript:)|^//|^/\*")


def _norm_path(raw: str) -> str:
    """归一成 '/path'（丢掉 query / fragment / 尾部的点号与多余空白）。"""
    p = (raw or "").strip().rstrip(".,;)\"'")
    if not p:
        return ""
    if p.startswith("http://") or p.startswith("https://"):
        sp = urlsplit(p)
        p = sp.path or "/"
    p = p.split("#", 1)[0].split("?", 1)[0]
    if not p.startswith("/"):
        p = "/" + p.lstrip("./")
    while "//" in p:
        p = p.replace("//", "/")
    if len(p) < 2:
        return ""
    low = p.lower()
    if any(low.startswith(x) for x in _NOISE_PREFIX) or _NOISE_PATH.match(low):
        return ""
    if low.endswith(STATIC_EXT) or any(low.endswith(e) for e in STATIC_EXT):
        return ""
    if _INVALID_PATH.search(p):
        return ""
    return p[:120]


def extract_paths(html: str, base_url: str) -> list[dict]:
    """从 HTML 文本里提候选路径（含内联 JS）。返回 [{path, url, source}]。"""
    out: dict[str, dict] = {}
    base = base_url or ""
    base_host = urlsplit(base).netloc

    def add(raw: str, source: str) -> None:
        p = _norm_path(raw)
        if not p:
            return
        if p in out:
            return
        out[p] = {"path": p, "url": (urljoin(base, p) if base else p), "source": source}

    for m in _HTML_ATTRS.finditer(html or ""):
        add(m.group(1), "html")
    for m in _JS_PATH.finditer(html or ""):
        add(m.group(1), "js")
    for m in _CALL_HINT.finditer(html or ""):
        add(m.group(1), "js-call")
    for m in _JS_URL.finditer(html or ""):
        u = m.group(1)
        if not base_host or urlsplit(u).netloc == base_host:      # 只留同源
            add(u, "js-url")
    return list(out.values())


def extract_js_refs(html: str, base_url: str, *, limit: int = 6) -> list[str]:
    """页面里引用的同源 JS 文件（用于二次提取，限制数量避免请求爆炸）。"""
    base_host = urlsplit(base_url).netloc
    refs: list[str] = []
    for m in _HTML_ATTRS.finditer(html or ""):
        raw = m.group(1)
        if not raw.lower().split("?")[0].endswith(".js"):
            continue
        u = urljoin(base_url, raw)
        if base_host and urlsplit(u).netloc != base_host:
            continue
        if u not in refs:
            refs.append(u)
    return refs[:max(0, limit)]


def interesting(paths: list[dict], *, known: set[str] | None = None,
               limit: int = 40) -> list[dict]:
    """排序只做"便于浏览"的粗排，并给每条打上客观属性；**测哪个由模型决定**。

    属性：`tested`（本任务已请求过）、`has_query`（路径里出现过参数）、`ext`（脚本后缀）。
    """
    known = known or set()
    for d in paths:
        d["tested"] = d["path"] in known
        d["has_query"] = "?" in str(d.get("path") or "")
        d["ext"] = ("script" if str(d["path"]).lower().endswith(
            (".php", ".jsp", ".aspx", ".action", ".do", ".json")) else "")

    def score(d: dict) -> tuple:
        p = d["path"].lower()
        api = any(k in p for k in ("/api", "/v1", "/v2", "/v3", "/graphql", "rest/", "/rpc"))
        verb = any(k in p for k in ("login", "admin", "upload", "download", "export", "import",
                                    "query", "exec", "debug", "config", "backup", "user", "auth",
                                    "token", "reset", "search", "report", "file", "flag"))
        ext = p.endswith((".json", ".xml", ".action", ".do", ".php", ".jsp", ".aspx"))
        return (0 if p in known else 1, api, verb, ext, -len(p))

    return sorted(paths, key=score, reverse=True)[:limit]
