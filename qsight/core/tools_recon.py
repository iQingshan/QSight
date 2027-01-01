"""前端/端点侦察工具（从 core/tools.py 的 build_worker_tools 迁出，供结构护栏保持可读）。

导出函数都接收显式 ``ctx``（ToolContext）；``core/tools.py`` 里只保留绑定 ctx 的薄包装。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from qsight.core import tls_native as _tls_native
from qsight.core import surface as _surface_mod
from qsight.core.terminal import ScopeViolation


def _host_of(url: str) -> str:
    return _surface_mod.host_of(url)


async def _fetch_js(ctx: Any, u: str) -> str:
    with contextlib.suppress(Exception):
        ctx.policy.check_url(u)
        r, _ = await _tls_native.request_with_fallback(
            ctx, "GET", u, timeout=20)
        if r.status_code == 200:
            return r.text or ""
    return ""


async def _collect_frontend(ctx: Any, url: str, max_chunks: int,
                            *, include_blob: bool = False) -> dict:
    """抓入口页 + 清单 + runtime chunk 映射，返回端点/路由/权限码/凭据。"""
    page = await _fetch_js(ctx, url)
    if not page:
        return {}
    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', page, re.I)
    # 模块预加载（Vite/ESM 构建）：<link rel="modulepreload" href="/js/xxx.js">
    scripts += re.findall(
        r'<link[^>]+rel=["\'](?:modulepreload|preload)["\'][^>]+href=["\']([^"\']+\.js)["\']',
        page, re.I)
    js_urls: list[str] = [urljoin(url, s) for s in scripts]
    # CRA/manifest 清单：补上 index 没引到的 chunk
    for mf in ("asset-manifest.json",):
        txt = await _fetch_js(ctx, urljoin(url, mf))
        if txt:
            with contextlib.suppress(Exception):
                for v in (json.loads(txt).get("files") or {}).values():
                    if isinstance(v, str) and v.endswith(".js"):
                        js_urls.append(urljoin(url, v))
    js_urls = list(dict.fromkeys(js_urls))
    texts: list[str] = []
    prefix = ""
    # 全量 chunk 枚举（docs/226 P0-1）：Vite/ESM/qiankun 的 SPA 入口只引 index，
    # 真正的接口常量散在几百个懒加载 chunk 里（实测某站 458 个 chunk，主 bundle 里
    # 0 个目标接口）。这里 BFS 展开所有 `./x.js` / `import()` 引用、并发下载，
    # 上限 max_chunks；优先 user / api / token / auth / login / request 等名字的 chunk。
    seen = set(js_urls)
    queue = list(js_urls)
    cap = max(1, int(max_chunks or 8))
    re_js = re.compile(r'["\']([^"\'*\s]{1,200}?\.js)["\']')
    prio = re.compile(r"(user|api|token|auth|login|account|request|service|http|config|"
                      r"main|index|app|entry|runtime)", re.I)

    def _expand(u: str, body: str) -> None:
        nonlocal prefix
        mm = re.search(r'var\s+p\s*=\s*["\']([^"\']+)["\']', body)
        if mm:
            prefix = prefix or mm.group(1)
        base_dir = u.rsplit("/", 1)[0] + "/"
        for chunk in re_js.findall(body)[:80]:
            if chunk.startswith(("http://", "https://", "data:")):
                cu = chunk
            elif chunk.startswith("/"):
                cu = urljoin(url, chunk)
            elif chunk.startswith(("./", "../")):
                cu = urljoin(base_dir, chunk)
            elif "/" in chunk:
                cu = urljoin(url, chunk)
            else:
                cu = urljoin(url, (prefix or "") + chunk)
            if cu and cu not in seen and cu.startswith(("http://", "https://")):
                seen.add(cu)
                queue.append(cu)

    sem = asyncio.Semaphore(6)

    async def _get(u: str) -> str:
        async with sem:
            return await _fetch_js(ctx, u)

    while queue and len(texts) < cap:
        queue.sort(key=lambda x: (0 if prio.search(x) else 1, len(x)))
        batch, queue = queue[:8], queue[8:]
        got = await asyncio.gather(*[_get(u) for u in batch])
        for u, body in zip(batch, got):
            if not body:
                continue
            texts.append(body)
            _expand(u, body)
            if len(texts) >= cap:
                break
    chunk_refs = len(seen)
    blob = page + "\n" + "\n".join(texts)
    eps: list[str] = []
    for pat in (r"fetch\(['\"]([^'\"]+)", r"href=['\"]([^'\"]+)",
                r"(?:axios|http)\.(?:get|post)\(['\"]([^'\"]+)",
                r"url\s*:\s*['\"](/[^'\"]+)", r"['\"](/(?:api|rest|v\d)[\w\-./{}?=&]*)['\"]",
                # 任意 /a/b 形态的路径常量（chunk 里的接口常量；不是 /assets/ /js/ 这类静态）
                r"['\"](/(?:[A-Za-z][\w\-]{1,24}/){1,4}[\w\-{}.]{1,40})['\"]"):
        eps += re.findall(pat, blob)
    routes = re.findall(r"path\s*:\s*['\"](/[^'\"]*)['\"]", blob)
    perms = re.findall(r"['\"]([A-Z][A-Z0-9_]{3,}|[a-z][\w]*:[\w]+:[\w]+)['\"]", blob)
    creds = re.findall(r"(AKIA[0-9A-Z]{16}|['\"](?:secret|apiKey|token)['\"]\s*:\s*['\"][^'\"]{6,})",
                       blob, re.I)
    creds = [c[0] if isinstance(c, tuple) else c for c in creds]

    def _clean(items: list[str], *, drop_asset: bool = True) -> list[str]:
        out: list[str] = []
        for x in items:
            x = str(x).strip()
            # Same-origin absolute anchors (e.g. http://host/forms/SY_REGISTERXIN.SOUTH)
            # are real endpoints; previously _clean dropped them because they
            # did not start with '/'.
            if x.startswith(("http://", "https://")):
                p_ = urlsplit(x)
                if _host_of(x) == _host_of(url):
                    x = p_.path + (("?" + p_.query) if p_.query else "")
            if not x.startswith("/") or x.startswith("//"):
                continue
            if drop_asset and (x.startswith("/static/") or x.endswith((".js", ".css", ".png",
                                                                      ".jpg", ".svg", ".woff",
                                                                      ".woff2", ".map"))):
                continue
            if x not in out:
                out.append(x)
        return out

    creds_u = list(dict.fromkeys(creds))[:10]
    perms_u = [p for p in dict.fromkeys(perms) if p not in creds_u]
    eps_clean = _clean(eps)
    eps_clean = [e for e in eps_clean if not re.match(r"^/(assets|js|css|img|fonts?|static|media)/", e)]
    out = {"chunks": len(texts), "chunks_total": chunk_refs, "endpoints": eps_clean,
           "routes": _clean(routes), "perms": perms_u[:60], "creds": creds_u}
    if include_blob:
        out["blob"] = blob
        out["js_texts"] = texts
        out["page"] = page
    return out


_FORM_FIELD_RE = re.compile(
    r"""<(?:input|select|textarea|button)\b[^>]*\bname\s*=\s*["']?([^"'\s>]+)""", re.I)
_QUERY_KEY_RE = re.compile(r"""[?&]([A-Za-z_][\w.\-\[\]]{0,40})=(?=[^&"'\s]*)""")
_JS_BODY_OBJ_RE = re.compile(
    r"""(?:data|params|body|query|payload|fields|form|json|variables)\s*[:=]\s*"""
    r"""(\{[^{}]{0,3500}\})""", re.I)
_JS_STRINGIFY_RE = re.compile(r"""JSON\.stringify\(\s*(\{[^{}]{0,3500}\})""", re.I)
_URL_PARAMS_RE = re.compile(
    r"""(?:new\s+URLSearchParams|URLSearchParams)\s*\(\s*(\{[^{}]{0,2000}\})""", re.I)
_JS_KEY_RE = re.compile(r"""["']([A-Za-z_][A-Za-z0-9_.\-]{1,40})["']\s*:""")
_JS_BARE_KEY_RE = re.compile(
    r"""(?:^|[,{]\s*)([A-Za-z_][A-Za-z0-9_.\-]{1,40})\s*:""")
_PARAM_HINT_RE = re.compile(
    r"(?i)(?:^|[_.\-])(id|user|uid|name|file|path|url|page|size|sort|q|query|cmd|action|type|"
    r"lang|code|flag|secret|debug|admin|role|token|key|email|phone|password|passwd|amount|"
    r"price|order|item|object|target|redirect|callback|next|include|template|format|filter)($|[_.\-])")
_JS_META_KEYS = frozenset({
    "type", "value", "label", "message", "msg", "status", "code", "data", "result", "error",
    "success", "path", "method", "headers", "timeout", "response", "request", "body", "params",
    "query", "payload", "fields", "form", "json", "variables", "key", "keys", "items", "list",
    "rows", "total", "href", "src", "className", "style", "children", "props", "state", "options",
    "enabled", "disabled", "visible", "hidden", "default", "required", "placeholder", "title",
})


def _keys_of_object(blob: str) -> set[str]:
    out = {str(m) for m in _JS_KEY_RE.findall(blob or "") if len(str(m)) <= 42}
    out |= {str(m) for m in _JS_BARE_KEY_RE.findall(blob or "") if len(str(m)) <= 42}
    return out


def extract_param_candidates(page: str = "", js_texts: list[str] | None = None) -> dict[str, list[str]]:
    """Extract *candidate request parameters* from real page/JS artefacts.

    Pure function (no network, no writes) so the extraction rules are testable.
    Sources are kept separate by confidence:

    * ``form`` - HTML input/select/textarea/button ``name=`` attributes;
    * ``query`` - real query keys in links/fetch URLs;
    * ``js_body`` - keys inside request-like object literals (``data/params/body/
      query/payload/fields/form/json/variables = {...}``, ``JSON.stringify({...})``,
      ``new URLSearchParams({...})``);
    * ``js_key`` - high-signal parameter names appearing as JSON-like keys anywhere.
    """
    page = str(page or "")
    js_texts = [str(x or "") for x in (js_texts or [])]
    blob = page + "\n" + "\n".join(js_texts)
    form: list[str] = []
    for name in _FORM_FIELD_RE.findall(page):
        name = str(name).strip()
        if name and name not in form:
            form.append(name)
    query: list[str] = []
    for name in _QUERY_KEY_RE.findall(blob):
        name = str(name).strip()
        if name and name not in query and name.lower() not in ("_", "t", "timestamp"):
            query.append(name)
    js_body: list[str] = []
    for rx in (_JS_BODY_OBJ_RE, _JS_STRINGIFY_RE, _URL_PARAMS_RE):
        for obj in rx.findall(blob):
            for name in _keys_of_object(obj):
                if name.lower() in _JS_META_KEYS or name in js_body:
                    continue
                js_body.append(name)
    js_key: list[str] = []
    for name in _keys_of_object(blob):
        low = name.lower()
        if low in _JS_META_KEYS or name in js_key or name in form or name in query or name in js_body:
            continue
        if _PARAM_HINT_RE.search(name):
            js_key.append(name)
    return {"form": form[:60], "query": query[:60],
            "js_body": js_body[:80], "js_key": js_key[:80]}


async def mine_params(ctx: Any, url: str = "", max_chunks: int = 24,
                      max_candidates: int = 120, **_: Any) -> str:
    """从入口页 + 同源 JS/表单挖**真实参数名**，写入任务参数候选供 planner 使用。

    与 ``harvest_frontend``（找端点）互补：本工具只找 request 参数位，不猜路径、
    不发爆破请求。结果存入 ``task_memo``（全局候选 + 入口 URL 的 candidate_params），
    由 ``endpoints.summary`` / planner 的“参数空间”提示继续消费。
    """
    if not str(url or "").strip():
        return "ERROR: 需要 url"
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    data = await _collect_frontend(ctx, url, max(1, int(max_chunks or 24)), include_blob=True)
    if not data:
        return "ERROR: 入口页取不到内容（地址不通或需要鉴权）"
    with contextlib.suppress(Exception):
        ctx.task_memo["param_base_url"] = str(url)
    found = extract_param_candidates(str(data.get("page") or ""),
                                     list(data.get("js_texts") or []))
    names: list[str] = []
    for group in ("form", "js_body", "query", "js_key"):
        for name in found.get(group) or []:
            if name not in names:
                names.append(name)
    names = names[: max(1, int(max_candidates or 120))]
    if not names:
        return (f"未从 {url} 的页面/JS 中提取到参数候选。"
                "可改用 discover_endpoints 找入口，或检查页面是否由客户端渲染/需要登录。")
    from qsight.core import endpoints as _eps

    _eps.note_param_candidates(ctx, names, source="mine_params", endpoint=str(url))
    # Mine the extracted endpoint paths too: candidate names are global; endpoint
    # book entries get the same candidates so `param_space` can suggest testing
    # them against the real paths.
    for ep in (data.get("endpoints") or [])[:30]:
        try:
            _eps.note_param_candidates(ctx, names, source="mine_params", endpoint=str(ep))
        except Exception:
            continue
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "mine_params", True, 0,
                                    "allow", target=_host_of(url))
    parts = [f"参数挖掘 {url}：从 {data.get('chunks', 0)} 个 JS chunk + 页面中提取 {len(names)} 个候选参数"]
    labels = {"form": "表单 name", "js_body": "JS 请求体对象", "query": "URL 查询键",
              "js_key": "JS 高频字段名"}
    for group in ("form", "js_body", "query", "js_key"):
        vals = (found.get(group) or [])[:24]
        if vals:
            parts.append(f"## {labels[group]}（{len(found.get(group) or [])}）\n- " + "、".join(vals))
    parts.append("下一步：把这些参数名用于 `probe_many` 的 query/body、"
                 "`probe_matrix` 的 param 或 `probe_api` 的字段变异；"
                 "一次只改一个参数位，并先做基线与对照。"
                 "已写入任务参数候选，planner 后续会在“接口契约/参数空间”中看到。")
    return "\n\n".join(parts)


async def harvest_frontend(ctx: Any, url: str = "", max_chunks: int = 40, **_: Any) -> str:
    """抓入口页 + 清单 + 同源 JS chunk，提取端点/路由/权限码/硬编码凭据。"""
    if not str(url or "").strip():
        return "ERROR: 需要 url"
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    data = await _collect_frontend(ctx, url, max_chunks, include_blob=True)
    if not data:
        return "ERROR: 入口页取不到内容（地址不通或需要鉴权）"
    with contextlib.suppress(Exception):
        ctx.task_memo["param_base_url"] = str(url)
    with contextlib.suppress(Exception):
        await ctx.store.insert_assets(
            ctx.task_id,
            [{"type": "endpoint", "value": e, "url": e} for e in data["endpoints"][:60]],
            ctx.intent_id)
    # 前端侦察顺手挖参数名：端点 + 表单字段 + JS 请求体键一起沉淀，避免
    # “有端点但不知道参数位”导致后续只能盲猜/换值（docs/129 P1-3）。
    param_found = extract_param_candidates(
        str(data.get("page") or ""), list(data.get("js_texts") or []))
    param_names: list[str] = []
    for _group in ("form", "js_body", "query", "js_key"):
        for _name in param_found.get(_group) or []:
            if _name not in param_names:
                param_names.append(_name)
    if param_names:
        with contextlib.suppress(Exception):
            from qsight.core import endpoints as _eps

            _eps.note_param_candidates(ctx, param_names[:160], source="harvest_frontend",
                                       endpoint=str(url))
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "harvest_frontend", True, 0,
                                    "allow", target=_host_of(url))
    # 前端产物里出现的主机 = 题目自带的第三方面（docs/194 P0-B）。
    learned = 0
    with contextlib.suppress(Exception):
        learned = ctx.policy.learn_hosts_from_text(
            "\n".join([str(url)] + list(data.get("endpoints") or [])
                      + list(data.get("creds") or [])),
            source="harvest_frontend")
    parts = [f"前端侦察 {url}：{data['chunks']} 个 chunk 已读"
             f"（入口页共引用 {data.get('chunks_total', data['chunks'])} 个 chunk）"]
    if learned:
        parts.append(f"## 新纳入范围的主机（{learned} 个，来自前端产物）\n"
                     + "\n".join(f"- {h}" for h in ctx.policy.implicit_hosts()[:10]))
    parts.append("## 端点候选\n" + ("\n".join(f"- {e}" for e in data["endpoints"][:40])
                                    or "（无）"))
    parts.append("## 路由\n" + ("\n".join(f"- {r}" for r in data["routes"][:30]) or "（无）"))
    parts.append("## 权限码候选\n" + ("\n".join(f"- {p}" for p in data["perms"][:40]) or "（无）"))
    if data["creds"]:
        parts.append("## 硬编码凭据\n" + "\n".join(f"- {c}" for c in data["creds"]))
    if param_names:
        parts.append("## 参数候选（来自表单/JS/查询键，未验证）\n- "
                     + "、".join(param_names[:40])
                     + "\n这些是真实页面/JS 中出现的参数名；下一步用 probe_matrix/probe_many/probe_api "
                       "一次只测一个参数位，先做基线与身份对照。")
    # 覆盖台账用（docs/226 P0-1）：把"前端抽出多少端点 / 读了多少 chunk"落 fact
    with contextlib.suppress(Exception):
        await ctx.store.record_fact(
            ctx.task_id, ctx.intent_id,
            f"前端侦察 {url}：抽到 {len(data['endpoints'])} 个端点、读 {data['chunks']} 个 chunk"
            f"（入口页共引用 {data.get('chunks_total', data['chunks'])} 个）",
            ("端点候选：" + "、".join(data["endpoints"][:30])[:900]
             + ("\n参数候选：" + "、".join(param_names[:40]) if param_names else ""))[:1800],
            synthetic=True)
    return "\n\n".join(parts)


async def perm_tree(ctx: Any, url: str = "", max_chunks: int = 8, **_: Any) -> str:
    """按前缀归组权限点与路由（越权/菜单枚举用）。"""
    if not str(url or "").strip():
        return "ERROR: 需要 url"
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    data = await _collect_frontend(ctx, url, max_chunks)
    if not data:
        return "ERROR: 入口页取不到内容"
    groups: dict[str, list[str]] = {}
    for p in data["perms"]:
        head = p.split("_")[0] if "_" in p else ":".join(p.split(":")[:1])
        groups.setdefault(head, []).append(p)
    rows = [f"- {k}: {', '.join(v[:8])}" for k, v in sorted(groups.items())]
    return ("## 权限点（按前缀归组）\n" + ("\n".join(rows) or "（无）")
            + "\n\n## 路由\n" + ("\n".join(f"- {r}" for r in data["routes"][:40]) or "（无）"))


async def discover_endpoints(ctx: Any, url: str = "", paths: list[str] | None = None,
                             methods: list[str] | None = None,
                             timeout_s: int = 15, follow_js: bool = True,
                             **_: Any) -> str:
    """从页面 + 同源 JS 里挖真实存在的接口路径，并探测存活后登记为资产。"""
    if not str(url or "").strip():
        return "ERROR: 需要 url"
    try:
        ctx.policy.check_url(url)
    except ScopeViolation as exc:
        return f"ERROR: {exc}"
    base = str(url).rstrip("/")
    cand = [str(x) for x in (paths or [])]
    if follow_js and not cand:
        data = await _collect_frontend(ctx, str(url), 24)
        cand = list(data.get("endpoints") or [])
    # 已抓到的 JS 文本里再抽一遍（docs/226 P0-5）：discover 以前只吃"已见过的流量"，
    # chunk 里 /a/b 形态的接口常量一条都不认识。
    if follow_js:
        with contextlib.suppress(Exception):
            jr = await ctx.store._fetchall(
                "SELECT resp_body FROM exchanges WHERE task_id=? AND"
                " (url LIKE '%.js%' OR resp_body LIKE '%function%')"
                " ORDER BY id DESC LIMIT 8", (ctx.task_id,))
            for r in jr or []:
                for p_ in re.findall(
                        r"""['"](/(?:[A-Za-z][\w\-]{1,24}/){1,4}[\w\-{}.]{1,40})['"]""",
                        str(r["resp_body"] or ""))[:80]:
                    if p_ in cand or re.match(
                            r"^/(assets|js|css|img|fonts?|static|media)/", p_):
                        continue
                    cand.append(p_)
    if not cand:
        with contextlib.suppress(Exception):
            rows = await ctx.store.list_assets(ctx.task_id, limit=300)
            cand = [str(x["value"]) for x in rows if str(x.get("type")) == "endpoint"][:60]
    if not cand:
        return "（没挖到候选路径：先跑 harvest_frontend，或用 paths=[...] 直接给）"
    rows_out: list[str] = []
    alive = 0
    for p_ in cand[:60]:
        u = p_ if str(p_).startswith("http") else f"{base}/{str(p_).lstrip('/')}"
        try:
            ctx.policy.check_url(u)
        except ScopeViolation:
            rows_out.append(f"- {p_} → 越界跳过")
            continue
        try:
            r, _ = await _tls_native.request_with_fallback(
                ctx, str((methods or ["GET"])[0]), u,
                timeout=float(timeout_s or 20))
        except Exception as exc:                               # noqa: BLE001
            rows_out.append(f"- {p_} → {type(exc).__name__}")
            continue
        if r.status_code != 404:
            alive += 1
            rows_out.append(f"- {p_} → {r.status_code} · {len(r.text or '')}B")
            with contextlib.suppress(Exception):
                await ctx.store.insert_assets(
                    ctx.task_id, [{"type": "endpoint", "value": p_, "url": u}], ctx.intent_id)
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "discover_endpoints", True, 0,
                                    "allow", target=_host_of(base))
    return f"端点存活 {alive}/{len(cand)}：\n" + "\n".join(rows_out)
