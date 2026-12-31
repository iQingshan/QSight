"""真实的**联网检索**（docs/173 P2-3）：`web_search` / `web_fetch`。

为什么不再走"离线索引"：离线索引要么过期、要么体积不可控，而目标环境明明有
出网能力（LLM 网关、OAST 都能连通）。所以直接查：
* `web_search`：DuckDuckGo HTML 端（无需 key）→ 失败再退 GitHub 代码/仓库搜索；
* `web_fetch`：取正文并去标签，截断返回。

**工具不可用必须落成事实**（用户明确要求）：任何失败都写一条合成事实 +
在 `task_memo["dead_tools"]` 计死次数，`guards.dead_tool_gate` 之后会拦掉盲目重试。
"""

from __future__ import annotations

import contextlib
import html
import re
from typing import Any

#: 单次返回字符数上限
MAX_CHARS = 6000
#: 命中条数上限
MAX_HITS = 8

_DDG = "https://html.duckduckgo.com/html/"
_BING = "https://www.bing.com/search"
_SOGOU = "https://www.sogou.com/web"
_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_GH = "https://api.github.com/search/repositories"
_TAG = re.compile(r"(?is)<(script|style)[^>]*>.*?</\1>")
_TAGS = re.compile(r"(?s)<[^>]+>")
_WS = re.compile(r"[ \t\r\f\v]+")
_RESULT = re.compile(r"(?is)<a\b([^>]*)>(.*?)</a>")
_HREF = re.compile(r"""(?is)href\s*=\s*["']([^"']+)["']""")
_CLS = re.compile(r"""(?is)class\s*=\s*["']([^"']*)["']""")


def _anchors(body: str) -> tuple[list[tuple[str, str]], list[str]]:
    """解析搜索结果：返回 ([(href, title)], [snippet])。

    不做"属性顺序 + 引号"假设 —— DDG 的 HTML 端会改版，单引号/双引号、
    `class` 在 `href` 前后都出现过；按锚点逐个判断 class 更稳。
    """
    hits: list[tuple[str, str]] = []
    snips: list[str] = []
    for attrs, inner in _RESULT.findall(str(body or "")):
        _m = _CLS.search(attrs)
        cls = _m.group(1) if _m else ""
        if "result__snippet" in cls:
            snips.append(_text(inner))
            continue
        if "result__a" not in cls:
            continue
        href = (_HREF.search(attrs).group(1) if _HREF.search(attrs) else "")
        if href:
            hits.append((href, _text(inner)))
    return hits, snips


def _text(blob: str) -> str:
    """HTML → 纯文本（去脚本/样式/标签 + 反转义 + 压空白）。"""
    s = _TAG.sub(" ", str(blob or ""))
    s = _TAGS.sub(" ", s)
    s = html.unescape(s)
    s = _WS.sub(" ", s)
    return re.sub(r"\n{3,}", "\n\n", s).strip()


def _memo(ctx: Any, name: str) -> dict:
    extra = getattr(ctx, "extra", None)
    bucket = extra if isinstance(extra, dict) else None
    tm = getattr(ctx, "task_memo", None)
    if bucket is not None:
        tm = bucket.setdefault("task_memo", tm if isinstance(tm, dict) else {})
    if not isinstance(tm, dict):
        tm = {}
    val = tm.setdefault(name, {})
    return val if isinstance(val, dict) else {}


async def mark_unavailable(ctx: Any, tool: str, why: str, *, target: str = "") -> None:
    """把"这个工具在本环境不可用"写成事实，并计入死工具表（供 pre_gate 拦截）。"""
    dead = _memo(ctx, "dead_tools")
    key = f"{tool}:{target.split('?')[0][:60]}" if target else tool
    prev = dead.get(key) if isinstance(dead.get(key), dict) else {}
    dead[key] = {"n": int(prev.get("n") or 0) + 1, "why": str(why)[:120],
                 "alt": str(prev.get("alt") or "")}
    # 同时按**工具名**累计一份：`dead_tool_gate` 在目标不同时也要能拦住这个工具
    _pn = dead.get(tool) if isinstance(dead.get(tool), dict) else {}
    dead[tool] = {"n": int(_pn.get("n") or 0) + 1, "why": str(why)[:120],
                  "alt": str(_pn.get("alt") or "")}
    seen = _memo(ctx, "tool_fail_fact")
    if key in seen:
        return
    seen[key] = 1
    with contextlib.suppress(Exception):
        await ctx.store.record_fact(
            ctx.task_id, ctx.intent_id,
            f"{tool} 在本环境不可用（{target or '默认'}）：{str(why)[:80]}",
            "工具/环境层面的结论，不是目标的性质。换等价手段或换方向，不要重复调用同一工具。",
            synthetic=True)


_BING_ITEM = re.compile(r'(?is)<li class="b_algo".*?<h2>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>')


async def _bing(client: Any, q: str, n: int) -> list[str]:
    r = await client.get(_BING, params={"q": q, "count": str(n)},
                         headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                                  "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"},
                         follow_redirects=True)
    if r.status_code != 200:
        return []
    hits = []
    for href, title in _BING_ITEM.findall(r.text or "")[:n]:
        hits.append(f"- {_text(title)[:120]}\n  {href[:180]}")
    return hits


async def _nvd(client: Any, q: str, n: int) -> list[str]:
    key = re.sub(r"^.*?(cve-\d{4}-\d+)", r"\1", q, flags=re.I)
    r = await client.get(_NVD, params={"keywordSearch": (key if key != q else q),
                                       "resultsPerPage": str(n)},
                         headers={"User-Agent": "QSight/1.0"}, follow_redirects=True)
    if r.status_code != 200:
        return []
    out = []
    for v in ((r.json() or {}).get("vulnerabilities") or [])[:n]:
        cve = (v or {}).get("cve") or {}
        desc = next((d.get("value", "") for d in cve.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        out.append(f"- [NVD] {cve.get('id', '?')} {desc[:200]}")
    return out


async def _github(client: Any, q: str, n: int) -> list[str]:
    r = await client.get(_GH, params={"q": f"{q} exploit OR poc", "per_page": n},
                         headers={"Accept": "application/vnd.github+json",
                                  "User-Agent": "QSight/1.0"}, follow_redirects=True)
    if r.status_code != 200:
        return []
    return [f"- [GitHub] {it.get('full_name')} ★{it.get('stargazers_count', 0)}\n"
            f"  {str(it.get('description') or '')[:180]}"
            for it in ((r.json() or {}).get("items") or [])[:n]]


async def _ddg(client: Any, q: str, n: int) -> list[str]:
    r = await client.get(_DDG, params={"q": q},
                         headers={"User-Agent": "Mozilla/5.0 (compatible; QSight/1.0)"},
                         follow_redirects=True)
    if r.status_code != 200:
        return []
    links, snips = _anchors(r.text or "")
    out = []
    for i, (href, title) in enumerate(links[:n]):
        snip = snips[i][:200] if i < len(snips) else ""
        out.append(f"- {title[:120]}\n  {href[:180]}" + (f"\n  {snip}" if snip else ""))
    return out


async def web_search(ctx: Any, query: str = "", limit: int = 5) -> str:
    """联网搜索（DuckDuckGo HTML → GitHub 兜底）。失败即落事实，返回可读结论。"""
    q = str(query or "").strip()
    if not q:
        return "ERROR: 需要 query"
    n = max(1, min(int(limit or 5), MAX_HITS))
    hits: list[str] = []
    err = ""
    client = ctx.client(timeout_s=25.0)
    # 后端按**实测可达性**排序（docs/178）：DDG 在本机不可达，只做兜底
    for name, fn in (("nvd", _nvd), ("bing", _bing), ("github", _github), ("ddg", _ddg)):
        if hits:
            break
        with contextlib.suppress(Exception):
            hits = await fn(client, q, n)
            if not hits:
                err = err or f"{name}: 无结果"
    if not hits:
        await mark_unavailable(ctx, "web_search", err or "无结果/不可达", target=q[:60])
        return (f"ERROR: 联网检索不可用（{err or '无结果'}）：{q}\n"
                "已把「本环境无法联网检索」写成事实，不要重复调用。\n"
                "改用：`search_experience`（本地经验库）、`harvest_frontend`（从目标自己拿信息）、"
                "或直接分析已抓到的响应/版本号。")
    with contextlib.suppress(Exception):
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "web_search", True, 0,
                                        "allow", target=q[:80])
    _intel_note = ""
    with contextlib.suppress(Exception):
        from qsight.core import intel_pipeline as _ip
        _joined = q + "\n" + "\n".join(hits)
        _cves = _ip.extract_cves(_joined)
        _vers = _ip.extract_versions(_joined)
        await _ip.cache_put(ctx.store, ctx.task_id, f"search:{q[:180]}",
                            {"query": q, "hits": hits, "cves": _cves,
                             "versions": _vers, "source": "public_intel"})
        _intel_note = ("\n[公开情报缓存] CVE=" + (",".join(_cves[:6]) or "-")
                       + " · versions=" + (",".join(_vers[:6]) or "-")
                       + "；外部情报不可直接当目标事实，必须回目标验证。")
    return f"联网检索 `{q}` 命中 {len(hits)} 条：\n" + "\n".join(hits) + _intel_note


async def web_fetch(ctx: Any, url: str = "", max_chars: int = MAX_CHARS) -> str:
    """取一个 URL 的正文（去标签 + 截断）。"""
    u = str(url or "").strip()
    if not u.startswith(("http://", "https://")):
        return "ERROR: 需要 http(s) URL"
    client = ctx.client(timeout_s=30.0)
    try:
        r = await client.get(u, headers={"User-Agent": "Mozilla/5.0 (compatible; QSight/1.0)"})
    except Exception as exc:                                       # noqa: BLE001
        await mark_unavailable(ctx, "web_fetch", str(exc)[:100], target=u[:60])
        return f"ERROR: 取不到 {u}（{str(exc)[:100]}）"
    body = _text(r.text or "")
    cap = max(500, min(int(max_chars or MAX_CHARS), 20000))
    with contextlib.suppress(Exception):
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "web_fetch", True, 0,
                                        "allow", target=u[:80])
    _intel_note = ""
    with contextlib.suppress(Exception):
        from qsight.core import intel_pipeline as _ip
        _cves = _ip.extract_cves(body + "\n" + u)
        _vers = _ip.extract_versions(body[:4000])
        await _ip.cache_put(ctx.store, ctx.task_id, f"fetch:{u[:200]}",
                            {"url": u, "status": r.status_code, "excerpt": body[:2000],
                             "cves": _cves, "versions": _vers,
                             "source": _ip.source_record(u, excerpt=body[:500]),
                             "trust": "untrusted_external"})
        _intel_note = ("\n[来源引用] " + u + " · fetched via web_fetch"
                       + ((" · CVE=" + ",".join(_cves[:6])) if _cves else "")
                       + "；外部网页只是线索，必须用目标响应复核。")
    head = f"{r.status_code} · {len(body)} 字符 · {u}\n"
    return head + (body[:cap] + ("\n…（已截断）" if len(body) > cap else "")) + _intel_note
