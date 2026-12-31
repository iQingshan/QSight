"""原始报文重建（docs/196）：把一条 exchange 还原成**能直接粘进 Burp Repeater** 的包。

为什么单独一层
--------------
前端的"漏洞详情"要给人看两样东西：结论 + **可复现的数据包**。
`exchanges` 表里存的是 method/host/path/url/status/req_body/resp_body（+ 报文头两列），
直接把 body 摊在页面上是没法用的 —— 复现的人需要：

* 请求行 + `Host` + 真实头（Cookie / Authorization / Content-Type / Content-Length）；
* 响应状态行 + 响应头 + 正文；
* 一份等价的 curl（不想开 Burp 的时候用）。

历史数据没有报文头（`req_headers` 为空），这里按 body 形态**合成**一份最小可用头，
并在返回里标记 `synthesized=True`，让人知道"这是补出来的，不是原样"。
"""

from __future__ import annotations

import json
import re
from typing import Any

from urllib.parse import urlsplit

#: 正文形态 → 需要补的 Content-Type
_JSON_HEAD = re.compile(r"^\s*[\{\[]")
_FORM_HEAD = re.compile(r"^[A-Za-z0-9_.\-\[\]]+=[^\n&]*(&[A-Za-z0-9_.\-\[\]]+=[^\n&]*)*$")
_XML_HEAD = re.compile(r"^\s*<(\?xml|soap|envelope)", re.I)

_REASONS = {
    200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
    301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified",
    307: "Temporary Redirect", 308: "Permanent Redirect",
    400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 406: "Not Acceptable", 408: "Request Timeout",
    409: "Conflict", 413: "Payload Too Large", 415: "Unsupported Media Type",
    418: "I'm a teapot", 422: "Unprocessable Entity", 429: "Too Many Requests",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
    503: "Service Unavailable", 504: "Gateway Timeout",
}


def _guess_content_type(body: str, method: str = "") -> str:
    b = str(body or "")
    if not b.strip():
        return ""
    if _JSON_HEAD.match(b):
        return "application/json"
    if _XML_HEAD.match(b):
        return "application/xml"
    if _FORM_HEAD.match(b.strip()):
        return "application/x-www-form-urlencoded"
    if str(method).upper() in {"POST", "PUT", "PATCH"}:
        return "text/plain"
    return ""


def _host_header(url: str, host: str) -> str:
    """Host 头要带端口（非默认端口），否则 Burp 里会打到 80。"""
    try:
        p = urlsplit(url)
    except Exception:                                     # noqa: BLE001
        return host or ""
    h = p.hostname or host or ""
    if p.port and p.port not in (80, 443):
        return f"{h}:{p.port}"
    return h


def _target(url: str, path: str) -> str:
    """请求行里的 path+query（没有 schema/host）。"""
    try:
        p = urlsplit(url)
    except Exception:                                     # noqa: BLE001
        return path or "/"
    q = f"?{p.query}" if p.query else ""
    return f"{p.path or '/'}{q}"


def _headers_from_text(raw: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in str(raw or "").splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k:
            out.append((k, v))
    return out


def build_request(ex: dict[str, Any], *, base_headers: dict[str, str] | None = None) -> dict[str, Any]:
    """返回 {raw, synthesized, headers}。`raw` 可直接粘进 Burp Repeater。"""
    url = str(ex.get("url") or "")
    method = str(ex.get("method") or "GET").upper()
    body = str(ex.get("req_body") or "")
    stored = _headers_from_text(ex.get("req_headers") or "")
    have = {k.lower() for k, _ in stored}
    # 历史数据没存原始头 → 这份包是"补出来的"（前端会标注出来，别让人误当原样）
    synthesized = not bool(stored)

    lines: list[tuple[str, str]] = []
    host = _host_header(url, str(ex.get("host") or ""))
    if "host" not in have and host:
        # Host 由 URL 决定，不算"补出来的头"（真实请求一定带它）
        lines.append(("Host", host))
    for k, v in stored:
        if k.lower() in {"content-length", "connection"}:
            continue                    # 这两个由重建逻辑统一算，避免和真实长度冲突
        lines.append((k, v))
    for k, v in (base_headers or {}).items():
        if k.lower() not in have | {x[0].lower() for x in lines}:
            lines.append((k, v))
            synthesized = True
    # QSight 出网固定带这个 UA（tools.http_request），补上让包更像原样
    if "user-agent" not in have | {x[0].lower() for x in lines}:
        lines.append(("User-Agent", "QSight/0.9"))

    if body:
        if not ({"content-type"} & have):
            ct = _guess_content_type(body, method)
            if ct:
                lines.append(("Content-Type", ct))
                synthesized = True
        n = len(body.encode("utf-8", "replace"))
        if not any(k.lower() == "content-length" for k, _ in stored):
            lines.append(("Content-Length", str(n)))
            synthesized = True

    raw = f"{method} {_target(url, str(ex.get('path') or '/'))} HTTP/1.1\n"
    raw += "\n".join(f"{k}: {v}" for k, v in lines)
    raw += "\nConnection: close\n\n"
    raw += body
    return {"raw": raw, "synthesized": synthesized,
            "headers": {k: v for k, v in lines}}


def build_response(ex: dict[str, Any]) -> dict[str, Any]:
    status = int(ex.get("status") or 0)
    body = str(ex.get("resp_body") or "")
    stored = _headers_from_text(ex.get("resp_headers") or "")
    synthesized = False
    lines = list(stored)
    have = {k.lower() for k, _ in lines}
    if not lines:
        synthesized = True
        ct = ("application/json" if _JSON_HEAD.match(body.strip() or "x")
              else "text/html; charset=utf-8")
        lines = [("Content-Type", ct)]
    if "content-length" not in have:
        lines.append(("Content-Length", str(len(body.encode("utf-8", "replace")))))
        synthesized = True
    reason = _REASONS.get(status, "")
    raw = f"HTTP/1.1 {status} {reason}".rstrip() + "\n"
    raw += "\n".join(f"{k}: {v}" for k, v in lines)
    raw += "\n\n" + body
    return {"raw": raw, "synthesized": synthesized}


def build_curl(ex: dict[str, Any]) -> str:
    """等价 curl：不开 Burp 时一行粘进终端。"""
    url = str(ex.get("url") or "")
    method = str(ex.get("method") or "GET").upper()
    body = str(ex.get("req_body") or "")
    parts = [f"curl -i -sS -X {method} '{url}'"]
    for k, v in _headers_from_text(ex.get("req_headers") or ""):
        if k.lower() in {"content-length", "connection", "host"}:
            continue
        parts.append(f"  -H '{k}: {v}'")
    if body:
        ct = _guess_content_type(body, method)
        if ct and "content-type" not in str(ex.get("req_headers") or "").lower():
            parts.append(f"  -H 'Content-Type: {ct}'")
        esc = body.replace("'", "'\\''")
        parts.append(f"  --data-raw '{esc}'")
    return " \\\n".join(parts)


def packets_for_exchanges(exchanges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ex in exchanges:
        req = build_request(ex)
        resp = build_response(ex)
        out.append({
            "exchange_id": ex.get("id"),
            "method": str(ex.get("method") or "GET").upper(),
            "url": ex.get("url") or "",
            "status": ex.get("status") or 0,
            "ts": ex.get("ts") or "",
            "intent_id": ex.get("intent_id") or 0,
            "request_raw": req["raw"],
            "request_synthesized": req["synthesized"],
            "response_raw": resp["raw"],
            "response_synthesized": resp["synthesized"],
            "curl": build_curl(ex),
        })
    return out


# --------------------------------------------------------------------------- #
# 从 finding 反查它引用了哪些流量
# --------------------------------------------------------------------------- #
_REF_PATTERNS = (
    re.compile(r"exchange[#_\s:=]*(\d{1,7})", re.I),
    re.compile(r"traffic[#_\s:=]*(\d{1,7})", re.I),
)


def ref_ids(finding: dict[str, Any]) -> list[int]:
    """finding 里显式引用的 exchange id（traffic_refs 优先，其次证据文本里的 #N）。"""
    ids: list[int] = []
    raw = finding.get("traffic_refs")
    if raw:
        try:
            val = json.loads(raw) if isinstance(raw, str) else raw
            if isinstance(val, list):
                ids += [int(x) for x in val if str(x).isdigit()]
        except Exception:                                 # noqa: BLE001
            pass
    for key in ("evidence", "repro", "report"):
        blob = str(finding.get(key) or "")
        for pat in _REF_PATTERNS:
            ids += [int(m.group(1)) for m in pat.finditer(blob)]
    seen, out = set(), []
    for i in ids:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def urls_in(finding: dict[str, Any], *, limit: int = 8) -> list[str]:
    """证据文本里出现的 URL（用于在没有显式引用时按地址回找流量）。"""
    blob = " ".join(str(finding.get(k) or "") for k in ("evidence", "repro", "report", "title"))
    # 只吃 URL 合法字符集：中文标点（，。）与括号会被排除，避免把"URL，然后"当成地址
    raw = re.findall(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", blob)
    out, seen = [], set()
    for u in raw:
        u = u.rstrip(".,;:!?)]}'\"")
        if u and u not in seen:
            seen.add(u)
            out.append(u)
        if len(out) >= limit:
            break
    return out
