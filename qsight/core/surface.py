"""响应解析与攻击面抽取（纯函数，不碰状态）。

两个职责，都是"把一次响应的已知信息榨干"，没有任何打法规定：

1. ``host_of`` —— 从 URL 取 ``host:port``（纯字符串，避开 httpx 在畸形 URL 上的 bytes 返回值）；
2. ``surface`` 一族 —— 从 HTML/JS 抽出**可交互面**：表单 action/方法/字段名、
   带查询串的入口、脚本里写死的接口。

第 2 项存在的原因：侦察命中的 200 页面本身不产生价值，值钱的是"这页里有什么可以打"。
以前这些信息要模型再调 ``html_extract`` / ``discover_endpoints`` 才拿得到，实测
3.4k 条 200 响应绝大多数被浪费（模型只看到"表单2/输入5"的计数就往下走）。
现在把它们作为请求结果的一部分直接给出：模型的判断力全保留，只省掉"再问一次"的成本。

本模块只做客观抽取，不判断有无漏洞 —— 判断留给模型。
"""

from __future__ import annotations

import contextlib
import re
from typing import Any
from urllib.parse import urljoin

import httpx

__all__ = ["host_of", "surface", "surface_text", "surface_tips"]


def host_of(url: str) -> str:
    """取 host:port（纯字符串处理，避免 httpx.URL().netloc 在极端 URL 上返回 bytes）。"""
    from urllib.parse import urlsplit as _us

    try:
        sp = _us(str(url))
        return f"{sp.hostname}:{sp.port}" if sp.port else (sp.hostname or "")[:120]
    except Exception:
        return str(url)[:120]


_FORM_BLOCK = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_FIELD_TAG = re.compile(r"<(input|textarea|select)\b([^>]*)>", re.I)
_ATTR = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""")
_LINK_HREF = re.compile(r"""<a\s[^>]*href\s*=\s*["']([^"']+)["']""", re.I)
_JS_PATH = re.compile(
    r"""["'`(](/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-{}.:]+)*(?:\?[^"'`\s]*)?)["'`)]""")
_JS_ABS = re.compile(r"""["'`](https?://[^"'`\s<>]{6,160})["'`]""")
_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf",
             ".css", ".map", ".mp4", ".webp")


def _attrs(raw: str) -> dict[str, str]:
    """把标签属性串解析成字典（HTML 不保证闭合/引号，所以三种取值形式都吃）。"""
    out: dict[str, str] = {}
    for m in _ATTR.finditer(raw or ""):
        val = m.group(3)
        if val is None:
            val = m.group(4)
        if val is None:
            val = m.group(5) or ""
        out[m.group(1).lower()] = val
    return out


def _abs(url: str, base: str) -> str:
    try:
        return urljoin(base, (url or "").strip()) or base
    except Exception:
        return url or base


def surface(text: str, base_url: str, *, max_forms: int = 6, max_params: int = 10,
            max_endpoints: int = 12) -> dict[str, Any]:
    """从响应体抽出可交互面：``forms`` / ``params`` / ``endpoints``。"""
    body = (text or "")[:600_000]
    if "<" not in body:
        return {}
    forms: list[dict[str, Any]] = []
    for m in _FORM_BLOCK.finditer(body):
        fat = _attrs(m.group(1))
        fields: list[dict[str, str]] = []
        for fm in _FIELD_TAG.finditer(m.group(2)):
            fa = _attrs(fm.group(2))
            name = (fa.get("name") or "").strip()
            if not name:
                continue
            fields.append({"n": name[:40], "t": (fa.get("type") or fm.group(1).lower())[:12]})
        forms.append({"action": _abs(fat.get("action") or base_url, base_url)[:220],
                      "method": (fat.get("method") or "GET").upper()[:6],
                      "fields": fields[:14]})
        if len(forms) >= max_forms:
            break
    if not forms:
        # 无 <form> 标签的 SPA / JS 提交页：字段还在，提交地址只能靠脚本推
        loose: list[dict[str, str]] = []
        for fm in _FIELD_TAG.finditer(body):
            fa = _attrs(fm.group(2))
            name = (fa.get("name") or fa.get("id") or "").strip()
            if name:
                loose.append({"n": name[:40],
                              "t": (fa.get("type") or fm.group(1).lower())[:12]})
            if len(loose) >= 10:
                break
        if loose:
            forms.append({"action": base_url[:220], "method": "?", "fields": loose})
    params: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for lm in _LINK_HREF.finditer(body):
        href = lm.group(1)
        if "?" not in href or href.startswith(("mailto:", "javascript:", "#", "tel:")):
            continue
        full = _abs(href, base_url)
        try:
            sp = httpx.URL(full)
            names = [str(k)[:32] for k in list(sp.params.keys())[:6]]
            key_path = f"{sp.scheme}://{sp.netloc}{(sp.path or '/')}"
        except Exception:
            continue
        if not names or (key_path, tuple(names)) in seen:
            continue
        seen.add((key_path, tuple(names)))
        params.append({"url": full[:220], "names": names})
        if len(params) >= max_params:
            break
    endpoints: list[str] = []
    # httpx 的 URL.netloc 是 **bytes**（历史兼容），拿它做 `in str` 会 TypeError。
    # 这个坑真实发生过：整段抽取被静默吞掉，生产环境 89 条含表单的响应一条资产都没落地。
    host = ""
    with contextlib.suppress(Exception):
        from urllib.parse import urlsplit as _us

        sp0 = _us(str(base_url))
        host = (sp0.hostname or "").lower()
    for m in _JS_PATH.finditer(body):
        p = m.group(1).split("#")[0][:140]
        if not p or p.lower().endswith(_SKIP_EXT) or p in ("/", "/index.html"):
            continue
        if len(p) < 3 or re.fullmatch(r"/\d+", p):
            continue
        if p not in endpoints:
            endpoints.append(p)
        if len(endpoints) >= max_endpoints:
            break
    for m in _JS_ABS.finditer(body):
        u = m.group(1)[:160]
        if host and host not in u.lower():
            continue
        if u.lower().endswith(_SKIP_EXT) or u in endpoints:
            continue
        endpoints.append(u)
        if len(endpoints) >= max_endpoints:
            break
    out: dict[str, Any] = {}
    if forms:
        out["forms"] = forms
    if params:
        out["params"] = params
    if endpoints:
        out["endpoints"] = endpoints
    return out


def surface_text(surf: dict[str, Any]) -> str:
    """把抽取结果压成模型能直接读的几行。"""
    lines: list[str] = []
    for f in surf.get("forms") or []:
        names = ",".join(x["n"] for x in f.get("fields") or []) or "-"
        hidden = [x["n"] for x in f.get("fields") or [] if x.get("t") == "hidden"]
        extra = f"（隐藏字段 {','.join(hidden)}）" if hidden else ""
        lines.append(f"表单 {f.get('method')} {f.get('action')} 字段: {names}{extra}")
    if surf.get("params"):
        lines.append("带参入口: " + " | ".join(
            f"{p['url']} [{','.join(p['names'])}]" for p in surf["params"][:6]))
    if surf.get("endpoints"):
        lines.append("脚本内接口: " + " ".join(surf["endpoints"][:12]))
    return "[可交互面]\n" + "\n".join(lines) if lines else ""


def surface_tips(surf: dict[str, Any]) -> list[str]:
    """给出**可执行**的下一步调用（参数名与地址都用真实值，不写死流程）。"""
    tips: list[str] = []
    for f in (surf.get("forms") or []):
        fields = f.get("fields") or []
        if not fields or f.get("method") == "?":
            continue
        name = fields[0]["n"]
        action = f.get("action") or ""
        if f.get("method") == "GET":
            sep = "&" if "?" in action else "?"
            tips.append(f'`http_scan(url="{action}{sep}{name}=1", param="{name}")`')
        else:
            body = "&".join(f"{x['n']}=1" for x in fields[:4])
            tips.append(f'`http_scan(method="{f["method"]}", url="{action}", '
                        f'param="{name}", body="{body}")`')
        if len(tips) >= 2:
            break
    for p in (surf.get("params") or []):
        if p.get("names"):
            tips.append(f'`http_scan(url="{p["url"]}", param="{p["names"][0]}")`')
        if len(tips) >= 4:
            break
    return list(dict.fromkeys(tips))
