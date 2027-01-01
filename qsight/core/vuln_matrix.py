"""攻击面测试矩阵 + 自动差分探测 + 命中后利用链升级。

目标不是再写一个 verifier，而是补“挖洞”的发动机：

1. **矩阵**：从 endpoint book / 已观测流量 / 参数候选 / 已登记凭据生成
   ``端点 × 参数 × 漏洞类 × 身份`` 的候选行，按信息增益排序（未测参数/端点、
   类先验、参数名信号、身份要求、历史命中/失败、已有 finding 覆盖）。
2. **自动差分探测**：对选中的高优行调用既有确定性探测（``scan_param``）或
   专用编排（IDOR 多身份同对象对照、SSRF OAST 回连）。每个内部请求都走
   ``scan_param(child_preflight=True)`` / 只读 GET 的 per-request 安全围栏；
   写方法被拦截时如实记录 blocked，不绕过审批。
3. **利用链**：命中后按类生成下一步链（SQLi→提数据/凭据→重置/登录→admin；
   SSRF→内网/metadata→凭据）；可选自动写 auto_candidate finding 并投递
   高优 follow-up intent，让 planner/worker 继续打，而不是停在单点信号。

这里只做**候选**与路线：所有信号都标为 auto_candidate（medium 封顶），
不直接 verified；仍由已有 proof gate / 专用 verifier 收口。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import re
import time
from collections import Counter
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlsplit

from qsight.core import endpoints as _eps

CLASSES: tuple[str, ...] = (
    "sqli", "xss", "ssti", "ssrf", "cmdi", "file_read", "idor", "business_logic",
)
CLASS_LABELS = {
    "sqli": "SQL 注入", "xss": "XSS", "ssti": "SSTI", "ssrf": "SSRF",
    "cmdi": "命令注入", "file_read": "文件读取/路径穿越", "idor": "IDOR/越权",
    "business_logic": "业务逻辑", "upload": "文件上传",
}

#: 类先验（0..100）。数值越高越先测；后续按参数/端点/身份/历史加减。
CLASS_BASE: dict[str, int] = {
    "sqli": 96, "ssti": 92, "ssrf": 90, "cmdi": 88, "idor": 86,
    "business_logic": 84, "file_read": 80, "xss": 74,
}

#: scan_param 的 kind（traversal 对应 file_read）。
SCAN_KIND = {
    "sqli": "sqli", "xss": "xss", "ssti": "ssti", "cmdi": "cmdi",
    "file_read": "traversal", "business_logic": "business",
}
SIGNAL_KEYS: dict[str, tuple[str, ...]] = {
    "sqli": ("sql_error", "sql_boolean_diff"),
    "xss": ("xss_reflected",),
    "ssti": ("ssti_eval",),
    "cmdi": ("rce_cmdi",),
    "file_read": ("file_read",),
    "ssrf": ("ssrf_oast",),
    "idor": ("idor_shared_object", "idor_anonymous_object"),
    "business_logic": ("business_param_accepted",),
}
MAX_PARAMS_PER_ENDPOINT = 10
MAX_ENDPOINTS = 40
HISTORY_LIMIT = 500

_PARAM_SKIP = frozenset({
    "_", "_token", "__token", "csrf", "csrf_token", "authenticity_token", "captcha",
    "submit", "button", "image.x", "image.y",
})
_ID_RE = re.compile(
    r"(?:^|[_-])(id|uid|user|account|order|item|object|record|doc|file|pid|gid|tenant|"
    r"org|project|post|comment|message|invoice|bid|aid|key)($|[_-])|(?:Id|ID)$", re.I)
_URL_RE = re.compile(
    r"url|uri|link|redirect|next|callback|webhook|host|domain|ip|target|dest|proxy|"
    r"image|avatar|fetch|load|import|source|site|return|continue|goto", re.I)
_TEMPLATE_RE = re.compile(
    r"template|tpl|theme|render|preview|content|html|report|mail|email|subject|"
    r"layout|skin|body|message|title|name|lang|page", re.I)
_FILE_RE = re.compile(
    r"file|path|filename|download|upload|template|include|require|page|doc|document|"
    r"attachment|backup|export|import|resource|img|image|log|src|source|dir|folder", re.I)
_BUSINESS_RE = re.compile(
    r"price|amount|quantity|qty|count|coupon|discount|role|status|approved|approve|"
    r"balance|limit|stock|points|total|fee|cost|credit|refund|order|pay|cart|withdraw|"
    r"transfer|invite|redeem|vip|quota|plan|admin|is_admin|salary|money", re.I)
_SQL_HINT_RE = re.compile(r"^(q|query|search|keyword|sort|order|filter|where|id|uid|"
                          r"username|email|name|code|type|status)$", re.I)


def _norm_text(value: Any) -> str:
    return " ".join(str(value or "").split()).strip()


def _path_of(url: str) -> str:
    try:
        return urlsplit(str(url or "")).path or "/"
    except Exception:
        return "/"


def _host_of(url: str) -> str:
    try:
        return str(urlsplit(str(url or "")).netloc or "")
    except Exception:
        return ""


def _body_fields(body: str) -> dict[str, Any]:
    b = str(body or "").strip()
    if not b:
        return {}
    try:
        obj = json.loads(b)
        if isinstance(obj, dict):
            return dict(obj)
    except Exception:
        pass
    if "=" in b:
        with contextlib.suppress(Exception):
            return {k: (v[0] if isinstance(v, list) else v)
                    for k, v in parse_qs(b, keep_blank_values=True).items()}
    return {}


def _param_value(url: str, body: str, param: str) -> str:
    with contextlib.suppress(Exception):
        q = parse_qs(urlsplit(str(url or "")).query, keep_blank_values=True)
        if param in q:
            v = q[param]
            return str(v[0] if isinstance(v, list) and v else (v or ""))
    fields = _body_fields(body)
    if param in fields:
        return str(fields[param])
    return ""


def _method_of_key(key: str) -> str:
    return (str(key or "").split(" ", 1)[0] or "GET").upper()


def _path_of_key(key: str) -> str:
    rest = str(key or "").split(" ", 1)[-1]
    rest = rest.split("?", 1)[0]
    return "/" + rest.split("/", 1)[-1] if "/" in rest and not rest.startswith("/") else rest


def _url_for_key(key: str, url_map: Mapping[str, str], base_url: str) -> str:
    if key in url_map:
        return str(url_map[key] or "")
    rest = str(key or "").split(" ", 1)[-1].strip()
    if not rest:
        return ""
    if rest.startswith(("http://", "https://")):
        return rest
    base = str(base_url or "").strip()
    if base:
        if rest.startswith("/"):
            return base.rstrip("/") + rest
        scheme = urlsplit(base).scheme or "http"
        return f"{scheme}://{rest}"
    if rest.startswith("/"):
        return ""
    return f"http://{rest}"


def _hint_bonus(cls: str, param: str, path: str, method: str) -> tuple[int, list[str]]:
    p, ep = str(param or ""), str(path or "")
    bonus = 0
    why: list[str] = []
    if cls == "sqli" and _SQL_HINT_RE.search(p):
        bonus += 8
        why.append("查询/ID 参数")
    if cls == "ssti" and _TEMPLATE_RE.search(p + " " + ep):
        bonus += 14
        why.append("模板/渲染信号")
    if cls == "ssrf" and _URL_RE.search(p + " " + ep):
        bonus += 16
        why.append("URL/回调参数")
    if cls == "idor" and (_ID_RE.search(p) or re.search(r"/\d+(?:/|$)", ep)):
        bonus += 16
        why.append("对象 ID/路径")
    if cls == "business_logic" and _BUSINESS_RE.search(p + " " + ep):
        bonus += 16
        why.append("业务字段/入口")
    if cls == "file_read" and _FILE_RE.search(p + " " + ep):
        bonus += 12
        why.append("文件/路径信号")
    if cls == "xss" and method in ("GET", "POST") and re.search(r"q|search|name|title|comment|message|content|bio|url|redirect", p, re.I):
        bonus += 5
        why.append("反射型输入位")
    if cls == "cmdi" and re.search(r"cmd|command|exec|ping|host|ip|target|domain|hostname|query|search", p, re.I):
        bonus += 8
        why.append("命令/主机参数")
    if cls in ("ssti", "business_logic") and method in ("POST", "PUT", "PATCH"):
        bonus += 3
        why.append("写入口")
    return bonus, why


def _matrix_key(endpoint_key: str, param: str, cls: str, identity: str) -> str:
    return "|".join([str(endpoint_key), str(param), str(cls), str(identity)])


def _finding_key(endpoint: str, param: str, cls: str) -> str:
    return "|".join([_path_of(endpoint).rstrip("/").lower(), str(param or "").lower(),
                     str(cls or "").lower()])


async def _load_existing_findings(store: Any, task_id: str) -> set[str]:
    out: set[str] = set()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT title, endpoint, parameter, vulnclass FROM findings"
            " WHERE task_id=? AND COALESCE(status,'')<>'merged'", (task_id,)) or []
        for r in rows:
            cls = str(r["vulnclass"] or "").strip().lower()
            if cls not in CLASSES:
                continue
            out.add(_finding_key(str(r["endpoint"] or ""), str(r["parameter"] or ""), cls))
    return out


async def _load_surfaces(ctx: Any) -> tuple[dict[str, dict[str, Any]], str, list[dict[str, Any]]]:
    """Merge endpoint book + recent exchanges + parameter candidates into surfaces."""
    store = getattr(ctx, "store", None)
    tid = str(getattr(ctx, "task_id", "") or "")
    if store is None or not tid:
        return {}, "", []
    base_url = str((getattr(ctx, "task_memo", {}) or {}).get("param_base_url") or "")
    try:
        book = dict(_eps._memo(ctx))
    except Exception:
        book = {}
    url_map: dict[str, str] = {}
    body_map: dict[str, str] = {}
    values: dict[tuple[str, str], str] = {}
    exchange_n: dict[str, int] = {}
    auth_keys: set[str] = set()
    recent: list[Any] = []
    with contextlib.suppress(Exception):
        recent = list(await store._fetchall(
            "SELECT method,url,req_body,resp_body,status FROM exchanges WHERE task_id=?"
            " ORDER BY id DESC LIMIT 300", (tid,)) or [])
    for r in recent:
        method = str(r["method"] or "GET").upper()
        url = str(r["url"] or "")
        key = _eps.key_of(method, url)
        if key not in url_map:
            url_map[key] = url
        if r["req_body"] and not body_map.get(key):
            body_map[key] = str(r["req_body"])
        exchange_n[key] = exchange_n.get(key, 0) + 1
        if int(r["status"] or 0) in (401, 403):
            auth_keys.add(key)
        for name in parse_qs(urlsplit(url).query, keep_blank_values=True):
            values.setdefault((key, name), _param_value(url, str(r["req_body"] or ""), name))
        for name in _body_fields(str(r["req_body"] or "")):
            values.setdefault((key, name), _param_value(url, str(r["req_body"] or ""), name))
        if key not in book:
            ent = {"status": 0, "params": sorted(set(parse_qs(urlsplit(url).query)) |
                                                set(_body_fields(str(r["req_body"] or "")))),
                   "resp_keys": sorted(_eps._json_keys(str(r["resp_body"] or ""))),
                   "auth": False, "n": 0, "codes": []}
            book[key] = ent
    for key, ent in list(book.items()):
        if not isinstance(ent, dict):
            continue
        if not url_map.get(key):
            u = _url_for_key(key, url_map, base_url)
            if u:
                url_map[key] = u
        ent["n"] = max(int(ent.get("n") or 0), int(exchange_n.get(key, 0)))
        if exchange_n.get(key):
            ent["auth"] = bool(ent.get("auth")) or key in auth_keys
    surfaces: dict[str, dict[str, Any]] = {}
    for key, ent in book.items():
        if len(surfaces) >= MAX_ENDPOINTS:
            break
        url = url_map.get(key) or _url_for_key(key, url_map, base_url)
        if not url:
            continue
        method = _method_of_key(key)
        path = _eps.key_of(method, url).split(" ", 1)[-1]
        path = "/" + path.split("/", 1)[-1] if "/" in path and not path.startswith("/") else path
        surfaces[key] = {
            "key": key, "method": method, "url": url, "path": path, "body": body_map.get(key, ""),
            "params": list(ent.get("params") or []),
            "candidate_params": list(ent.get("candidate_params") or []),
            "resp_keys": list(ent.get("resp_keys") or []),
            "n": int(ent.get("n") or 0), "auth": bool(ent.get("auth")),
            "values": {p: v for (k, p), v in values.items() if k == key},
        }
    return surfaces, base_url, recent


async def _identity_options(store: Any, task_id: str, *, limit: int = 2) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"label": "anonymous", "credential_id": 0}]
    creds: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        creds = list(await store.list_credentials(task_id, limit=6) or [])
    for c in creds:
        if len(out) - 1 >= max(0, int(limit)):
            break
        cid = int(c.get("id") or 0)
        if not cid:
            continue
        # Password-only rows have no usable session for differential probing.
        if not (str(c.get("token") or "").strip() or str(c.get("cookie") or "").strip()
                or str(c.get("headers") or "").strip()):
            continue
        who = str(c.get("username") or c.get("label") or f"cred#{cid}")[:24]
        out.append({"label": f"cred#{cid}:{who}", "credential_id": cid})
    return out


def _param_list(surface: Mapping[str, Any], global_cands: Mapping[str, str],
                max_params: int = MAX_PARAMS_PER_ENDPOINT) -> list[str]:
    tried = {str(x) for x in (surface.get("params") or [])}
    cand = {str(x) for x in (surface.get("candidate_params") or [])}
    resp = {str(x) for x in (surface.get("resp_keys") or [])
            if _eps._PARAMISH.search(str(x))}
    glob = {str(x) for x in global_cands}
    ordered: list[str] = []
    for group in (cand, tried, resp, glob):
        for name in sorted(group):
            if not name or name in ordered or name.lower() in _PARAM_SKIP or len(name) > 48:
                continue
            ordered.append(name)
    return ordered[:max_params]


def _priority_score(
    cls: str, *, surface: Mapping[str, Any], param: str, identity: str,
    identity_ids: Sequence[int], hist: Mapping[str, Any], existing: set[str],
    is_global: bool,
) -> tuple[int, list[str]]:
    score = int(CLASS_BASE.get(cls, 60))
    reasons = [f"{CLASS_LABELS.get(cls, cls)} 类先验"]
    bonus, why = _hint_bonus(cls, param, str(surface.get("path") or ""),
                             str(surface.get("method") or "GET"))
    score += bonus
    reasons.extend(why)
    tried = {str(x) for x in (surface.get("params") or [])}
    cands = {str(x) for x in (surface.get("candidate_params") or [])}
    if param in cands and param not in tried:
        score += 9
        reasons.append("挖掘参数未测")
    elif param not in tried:
        score += 4
        reasons.append("参数未在请求中出现")
    if is_global:
        score += 2
    n = int(surface.get("n") or 0)
    if n == 0:
        score += 8
        reasons.append("端点未测")
    elif n <= 2:
        score += 4
    elif n > 10:
        score -= 4
    if identity != "anonymous" and identity != "multi":
        score += 3
        if surface.get("auth"):
            score += 4
        if cls in ("idor", "business_logic"):
            score += 4
    if identity == "multi":
        score += 7 if len(identity_ids) >= 3 else 4
    if cls == "sqli" and str(surface.get("method") or "") in ("POST", "PUT", "PATCH"):
        score += 2
    if cls == "business_logic" and str(surface.get("method") or "") in ("POST", "PUT", "PATCH"):
        score += 5
    if cls == "xss" and str(surface.get("method") or "") == "GET":
        score += 3
    if _finding_key(str(surface.get("url") or ""), param, cls) in existing:
        score -= 38
        reasons.append("已有 finding 覆盖")
    attempts = int(hist.get("attempts") or 0)
    if hist.get("hit"):
        score -= 60
        reasons.append("已命中")
    elif attempts >= 2:
        score -= 20
        reasons.append("多次未中")
    elif attempts == 1:
        score -= 8
        reasons.append("测过一次")
    if hist.get("blocked"):
        score -= 10
        reasons.append("曾因审批被拦")
    return max(1, min(130, score)), list(dict.fromkeys(reasons))[:5]


async def build_matrix(ctx: Any, *, classes: Sequence[str] | None = None,
                       max_rows: int = 400, include_identities: bool = True) -> dict[str, Any]:
    """Build the ranked test matrix (no network requests)."""
    store = getattr(ctx, "store", None)
    tid = str(getattr(ctx, "task_id", "") or "")
    surfaces, base_url, recent = await _load_surfaces(ctx)
    wanted = tuple(classes or CLASSES)
    wanted = tuple(c for c in wanted if c in CLASSES)
    identities = await _identity_options(store, tid, limit=2) if include_identities else [
        {"label": "anonymous", "credential_id": 0}]
    all_ids = [int(x["credential_id"]) for x in identities]
    global_cands = _eps.param_candidates(ctx)
    existing = await _load_existing_findings(store, tid)
    memo = ctx.task_memo if isinstance(getattr(ctx, "task_memo", None), dict) else {}
    matrix_state = memo.setdefault("vuln_matrix", {}) if isinstance(memo, dict) else {}
    history = matrix_state.get("history") if isinstance(matrix_state.get("history"), dict) else {}
    rows: list[dict[str, Any]] = []
    for key, surface in surfaces.items():
        params = _param_list(surface, global_cands)
        if not params:
            continue
        for param in params:
            is_global = param not in set(surface.get("params") or []) and \
                param not in set(surface.get("candidate_params") or [])
            pval = str(surface["values"].get(param) or "")
            for cls in wanted:
                if cls == "idor":
                    if len(all_ids) < 2 or not pval:
                        continue
                    ident = "multi"
                    hkey = _matrix_key(key, param, cls, ident)
                    hist = history.get(hkey) if isinstance(history.get(hkey), dict) else {}
                    score, why = _priority_score(
                        cls, surface=surface, param=param, identity=ident,
                        identity_ids=all_ids, hist=hist, existing=existing,
                        is_global=is_global)
                    rows.append({
                        "row_id": hashlib.sha1(hkey.encode()).hexdigest()[:12],
                        "endpoint_key": key, "url": surface["url"], "method": surface["method"],
                        "path": surface["path"], "param": param, "param_value": pval,
                        "vuln_class": cls, "identity": ident, "identity_ids": list(all_ids),
                        "credential_id": 0, "priority": score, "reasons": why,
                        "body": surface["body"], "auth": surface["auth"],
                    })
                    continue
                ident_options = identities if include_identities else identities[:1]
                for ident in ident_options:
                    hkey = _matrix_key(key, param, cls, str(ident["label"]))
                    hist = history.get(hkey) if isinstance(history.get(hkey), dict) else {}
                    score, why = _priority_score(
                        cls, surface=surface, param=param, identity=str(ident["label"]),
                        identity_ids=all_ids, hist=hist, existing=existing,
                        is_global=is_global)
                    rows.append({
                        "row_id": hashlib.sha1(hkey.encode()).hexdigest()[:12],
                        "endpoint_key": key, "url": surface["url"], "method": surface["method"],
                        "path": surface["path"], "param": param, "param_value": pval,
                        "vuln_class": cls, "identity": str(ident["label"]),
                        "identity_ids": all_ids,
                        "credential_id": int(ident["credential_id"]),
                        "priority": score, "reasons": why,
                        "body": surface["body"], "auth": surface["auth"],
                    })
    rows.sort(key=lambda r: (-int(r["priority"]), str(r["vuln_class"]),
                             str(r["path"]), str(r["param"]), str(r["identity"])))
    rows = rows[: max(1, int(max_rows or 400))]
    counts_cls = Counter(r["vuln_class"] for r in rows)
    counts_id = Counter(r["identity"] for r in rows)
    return {
        "rows": rows,
        "total": len(rows),
        "surfaces": len(surfaces),
        "credentials": len(all_ids) - 1,
        "base_url": base_url,
        "counts_by_class": {c: int(counts_cls.get(c, 0)) for c in CLASSES},
        "counts_by_identity": dict(counts_id),
        "params": {k: _param_list(s, global_cands) for k, s in list(surfaces.items())[:20]},
        "recent_exchanges": len(recent),
    }


def select_rows(rows: Sequence[Mapping[str, Any]], max_rows: int = 8) -> list[dict[str, Any]]:
    """Pick a class-diverse top slice (one per class first, then fill)."""
    limit = max(1, min(30, int(max_rows or 8)))
    picked: list[dict[str, Any]] = []
    seen: set[str] = set()
    for cls in CLASSES:
        for r in rows:
            if str(r.get("vuln_class")) == cls and str(r.get("row_id")) not in seen:
                picked.append(dict(r))
                seen.add(str(r.get("row_id")))
                break
        if len(picked) >= limit:
            return picked[:limit]
    if len(picked) < limit:
        counts = Counter(str(r.get("vuln_class")) for r in picked)
        for r in rows:
            rid = str(r.get("row_id"))
            if rid in seen or counts[str(r.get("vuln_class"))] >= 3:
                continue
            picked.append(dict(r))
            seen.add(rid)
            counts[str(r.get("vuln_class"))] += 1
            if len(picked) >= limit:
                break
    return picked[:limit]


def _signal_evidence(row: Mapping[str, Any], signals: Mapping[str, Any],
                     result: Mapping[str, Any] | None = None) -> str:
    lines = [
        f"{row.get('method')} {row.get('url')} 参数={row.get('param')} "
        f"身份={row.get('identity')} 类={row.get('vuln_class')}",
    ]
    for k, vals in (signals or {}).items():
        if isinstance(vals, (list, tuple)):
            lines.append(f"{k}: " + "；".join(str(x)[:240] for x in list(vals)[:3]))
        else:
            lines.append(f"{k}: {str(vals)[:300]}")
    if isinstance(result, Mapping):
        for p in list(result.get("probes") or [])[:3]:
            if p.get("indicators"):
                lines.append("probe: " + str(p.get("payload"))[:80] + " -> "
                             + "；".join(str(x) for x in p.get("indicators")[:3]))
    return "\n".join(lines)[:1800]


async def _probe_scan(ctx: Any, row: Mapping[str, Any], *, timeout_s: float,
                      max_payloads: int, role: str) -> dict[str, Any]:
    from qsight.core.scan import scan_param

    kind = SCAN_KIND.get(str(row["vuln_class"]))
    if not kind:
        return {"status": "skipped", "signals": {}, "note": "no scan adapter"}
    raw = await scan_param(
        ctx, url=str(row["url"]), param=str(row["param"]), kind=kind,
        method=str(row["method"]), body=str(row.get("body") or ""),
        max_payloads=max(1, int(max_payloads or 4)), timeout_s=timeout_s,
        credential_id=int(row.get("credential_id") or 0),
        child_preflight=True, role=role,
    )
    if not str(raw).lstrip().startswith("{"):
        return {"status": "error", "signals": {}, "note": str(raw)[:300]}
    with contextlib.suppress(Exception):
        result = json.loads(raw)
    if not isinstance(result, dict):
        return {"status": "error", "signals": {}, "note": "invalid scan json"}
    if result.get("blocked"):
        return {"status": "blocked", "signals": {}, "result": result,
                "note": "安全围栏拦截（需要 scoped 授权/审批）"}
    allowed_keys = set(SIGNAL_KEYS.get(str(row["vuln_class"]), ()))
    signals = {k: v for k, v in (result.get("signals") or {}).items() if k in allowed_keys}
    # A signal is only accepted when the class-specific detector fired; generic
    # headers/exposure signals never become candidates from this route.
    return {
        "status": "hit" if signals else "miss", "signals": signals, "result": result,
        "evidence": _signal_evidence(row, signals, result),
    }


async def _probe_idor(ctx: Any, row: Mapping[str, Any], *, timeout_s: float,
                      role: str) -> dict[str, Any]:
    from qsight.core import sessions as _sessions
    from qsight.core.capability_tools import _http_one

    method = str(row.get("method") or "GET").upper()
    if method not in ("GET", "HEAD"):
        return {"status": "deferred_write", "signals": {},
                "note": "IDOR 写方法自动探测需审批；已生成矩阵行与 follow-up，走人工/授权路径"}
    url = str(row.get("url") or "")
    param = str(row.get("param") or "")
    if param and param not in parse_qs(urlsplit(url).query, keep_blank_values=True):
        return {"status": "deferred", "signals": {},
                "note": "对象参数不在 GET query（路径/body 对象 ID 请用 probe_matrix/verify_idor 路径）"}
    ids = [int(x) for x in (row.get("identity_ids") or [])]
    if len(ids) < 2:
        return {"status": "deferred", "signals": {}, "note": "缺少可用身份"}
    timeout = max(2.0, float(timeout_s or 20))
    results: list[dict[str, Any]] = []
    for cid in ids:
        hdrs: dict[str, str] = {"User-Agent": "QSight-matrix/1.0"}
        if cid:
            with contextlib.suppress(Exception):
                hdrs.update(await _sessions.auto_headers(ctx, url, hdrs, credential_id=cid))
            if not any(k.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token")
                       for k in hdrs):
                results.append({"credential_id": cid, "label": f"cred#{cid}", "skipped": True})
                continue
        r = await _http_one(ctx, method, url, headers=hdrs, timeout=timeout,
                            follow_redirects=True, body_limit=8000)
        status = int(r.get("status") or 0)
        body = str(r.get("body") or "")
        with contextlib.suppress(Exception):
            await ctx.store.add_exchange(
                task_id=ctx.task_id, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                method=method, url=url, status=status, req_body="", resp_body=body,
                req_headers=f"qsight-identity: cred#{cid or 0}",
                resp_headers=json.dumps(r.get("headers") or {}, ensure_ascii=False))
        results.append({
            "credential_id": cid, "label": "anonymous" if not cid else f"cred#{cid}",
            "status": status, "len": len(body), "ok": bool(r.get("ok")),
            "body": body, "hash": hashlib.sha1(body.encode("utf-8", "replace")).hexdigest(),
        })
    good = [x for x in results if not x.get("skipped") and x.get("ok")
            and 200 <= int(x.get("status") or 0) < 400 and int(x.get("len") or 0) >= 40]
    groups: dict[str, list[dict[str, Any]]] = {}
    for x in good:
        groups.setdefault(str(x["hash"]), []).append(x)
    signals: dict[str, list[str]] = {}
    for _h, grp in groups.items():
        cids = {int(x["credential_id"]) for x in grp}
        if len(grp) < 2:
            continue
        names = "、".join(sorted(str(x["label"]) for x in grp))
        detail = (f"{method} {url} 同对象多身份返回相同内容（{names}，"
                  f"len={grp[0]['len']}，status={grp[0]['status']}）；需 verify_idor 确认真实受害标记")
        if 0 in cids:
            signals.setdefault("idor_anonymous_object", []).append(detail)
        if len({c for c in cids if c > 0}) >= 2:
            signals.setdefault("idor_shared_object", []).append(detail)
    if not signals:
        return {"status": "miss", "signals": {}, "identities": [
            {"label": x["label"], "status": x.get("status"), "len": x.get("len"),
             "skipped": bool(x.get("skipped"))} for x in results]}
    return {"status": "hit", "signals": signals,
            "evidence": _signal_evidence(row, signals),
            "identities": [{"label": x["label"], "status": x.get("status"),
                            "len": x.get("len"), "skipped": bool(x.get("skipped"))}
                           for x in results]}


async def _probe_ssrf(ctx: Any, row: Mapping[str, Any], *, timeout_s: float,
                      max_payloads: int, role: str) -> dict[str, Any]:
    from qsight.core.oast_service import get_oast_service
    from qsight.core.scan import scan_param

    svc = get_oast_service()
    adv = svc.advice(settings=getattr(ctx, "settings", None))
    if not getattr(adv, "usable", False):
        return {"status": "deferred_no_oast", "signals": {},
                "note": "OAST 不可用；SSRF 行已生成，需带外通道或带内差异验证"}
    try:
        tok = await svc.create(
            task_id=str(ctx.task_id), intent_id=int(getattr(ctx, "intent_id", 0) or 0),
            label=f"vuln_matrix:{row.get('path')}:{row.get('param')}",
            settings=getattr(ctx, "settings", None))
    except Exception as exc:  # noqa: BLE001
        return {"status": "deferred_no_oast", "signals": {},
                "note": f"OAST token 创建失败：{type(exc).__name__}"}
    raw = await scan_param(
        ctx, url=str(row["url"]), param=str(row["param"]), kind="ssrf",
        method=str(row["method"]), body=str(row.get("body") or ""),
        payloads=[tok.url], max_payloads=1, timeout_s=timeout_s,
        credential_id=int(row.get("credential_id") or 0),
        child_preflight=True, role=role,
    )
    try:
        result = json.loads(raw) if str(raw).lstrip().startswith("{") else {}
    except Exception:
        result = {}
    if result.get("blocked"):
        return {"status": "blocked", "signals": {}, "result": result,
                "note": "安全围栏拦截（需要 scoped 授权/审批）"}
    await asyncio.sleep(0.3)
    try:
        checked = await svc.check(tok.token, settings=getattr(ctx, "settings", None))
    except Exception as exc:  # noqa: BLE001
        return {"status": "unknown", "signals": {}, "result": result,
                "note": f"OAST 回连查询失败：{type(exc).__name__}"}
    hits = [h for h in (getattr(checked, "hits", None) or []) if isinstance(h, dict)]
    if not hits:
        return {"status": "miss" if getattr(checked, "complete", True) else "unknown",
                "signals": {}, "result": result, "oast_token": tok.token}
    detail = (f"OAST 命中：{tok.url}；{len(hits)} 次回连；"
              + "；".join(str(h.get("remote_addr") or h.get("ip") or h.get("path") or "hit")[:80]
                         for h in hits[:3]))
    signals = {"ssrf_oast": [detail]}
    return {"status": "hit", "signals": signals, "result": result,
            "evidence": _signal_evidence(row, signals, result), "oast_token": tok.token}


async def _auto_report(ctx: Any, row: Mapping[str, Any], signals: Mapping[str, Any],
                       evidence: str, *, run_count: int) -> dict[str, Any]:
    """Create/merge an auto_candidate finding (medium cap) for a matrix hit."""
    store = getattr(ctx, "store", None)
    if store is None:
        return {"ok": False, "reason": "no_store"}
    tid = str(ctx.task_id)
    path = str(row.get("path") or "/")
    param = str(row.get("param") or "")
    cls = str(row.get("vuln_class") or "")
    title = (f"[自动挖掘] {CLASS_LABELS.get(cls, cls)} 候选："
             f"{row.get('method')} {path} 参数 {param or '—'}")
    try:
        if run_count >= 4:
            return {"ok": False, "reason": "per_run_cap"}
        with contextlib.suppress(Exception):
            cnt = await store._fetchone(
                "SELECT COUNT(*) c FROM findings WHERE task_id=? AND"
                " lower(COALESCE(origin,''))='auto_candidate'", (tid,))
            if int((cnt or {"c": 0})["c"] or 0) >= 16:
                return {"ok": False, "reason": "task_cap"}
        severity = "high" if cls in ("sqli", "ssti", "ssrf", "cmdi", "file_read") else "medium"
        kwargs = {
            "target": _host_of(str(row.get("url") or "")),
            "endpoint": path, "parameter": param, "vulnclass": cls,
            "root_cause": f"auto_matrix:{cls}", "origin": "auto_candidate",
        }
        fid = 0
        try:
            res = await store.report_finding_ex(
                tid, int(getattr(ctx, "intent_id", 0) or 0), title, severity,
                evidence, **kwargs)
            fid = int((res or {}).get("id") or 0)
        except Exception:
            fid = int(await store.report_finding(
                tid, int(getattr(ctx, "intent_id", 0) or 0), title, severity,
                evidence, **kwargs) or 0)
        if fid:
            with contextlib.suppress(Exception):
                await store._exec(
                    "UPDATE findings SET verify_state='candidate' WHERE id=? AND"
                    " COALESCE(verify_state,'') IN ('','unverified')", (fid,))
                await store.add_activity(
                    tid, int(getattr(ctx, "intent_id", 0) or 0), 0, "system",
                    "自动挖掘候选发现",
                    f"#{fid} {title}；信号：{', '.join(signals.keys())}；"
                    "来源=auto_candidate（medium 封顶），需验证后升级",
                    kind="finding")
        return {"ok": bool(fid), "id": fid, "title": title,
                "origin": "auto_candidate"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"[:160]}


def _chain_plan(cls: str, row: Mapping[str, Any], signals: Mapping[str, Any],
                finding_id: int = 0) -> dict[str, Any]:
    url = str(row.get("url") or "")
    path = str(row.get("path") or "/")
    param = str(row.get("param") or "")
    fref = f"（finding #{finding_id}）" if finding_id else ""
    if cls == "sqli":
        summary = (
            f"SQLi 命中后升级：对 {path} 参数 {param} 用 verify_sqli/verify_timing 提取最小数据/凭据"
            f"（只读或单对象 canary，遵守审批），若得到 admin/口令哈希/重置入口，走单对象重置→登录→"
            f"管理后台并读取受保护资源；每一步证据写回{fref}。")
        steps = ["确认 injectable oracle（正/负对照）", "提取库名/表/最小数据或凭据",
                 "若为重置/登录链：单对象 canary → 登录 → 后台/目标数据", "report_finding + 证据"]
    elif cls == "ssrf":
        summary = (
            f"SSRF 命中后升级：用 OAST/verify_ssrf 绑定回连证据，探测内网/metadata/后端服务，"
            f"读取最小响应或凭据并写回{fref}；拿到云/内网凭据后复用访问下一跳。")
        steps = ["verify_ssrf 绑定回连", "内网/metadata/backend 探测", "提取数据或凭据", "写回 finding/目标物"]
    elif cls == "ssti":
        summary = (
            f"SSTI 命中后升级：先用 template_probe 确认引擎，再用 verify_ssti 证明求值；"
            f"从求值升级到读文件/命令执行，把读取的配置/密钥/flag 写回{fref}。")
        steps = ["确认模板引擎与求值", "读取配置/密钥/文件", "尝试命令执行或 OAST 盲打", "写回 finding"]
    elif cls == "cmdi":
        summary = (
            f"命令注入命中后升级：用 verify_http/verify_timing 确认回显或时延，读取文件/凭据，"
            f"建立会话或上传 webshell→RCE；把命令回显/读取内容写回{fref}。")
        steps = ["确认回显/时间盲 oracle", "读配置/凭据/flag", "建立会话或上传→RCE", "写回 finding"]
    elif cls == "file_read":
        summary = (
            f"文件读取命中后升级：读配置/源码/密钥，发现凭据就 record_credential/登录；访问受保护资源；"
            f"若存在上传/写入口，继续上传→访问→RCE；把文件内容写回{fref}。")
        steps = ["读配置文件/源码/密钥", "凭据登记与登录", "访问后台/业务数据", "若有上传→webshell→RCE"]
    elif cls == "idor":
        summary = (
            f"IDOR 命中后升级：用 verify_idor 以两个真实身份+对象标记确认，换对象/身份扩大影响"
            f"（读他人数据/改状态/管理字段），必要时横向到 admin/租户；写回{fref}。")
        steps = ["verify_idor 双身份+对象标记", "换对象/租户扩大影响", "读写敏感字段/状态", "写回 finding"]
    elif cls == "xss":
        summary = (
            f"XSS 命中后升级：用 browser 打开 {url} 确认脚本执行/存储型触发；判断能否窃取会话或"
            f"触发管理员操作；用浏览器/流量证据写回{fref}。")
        steps = ["浏览器确认执行", "确认存储型/管理后台触发", "会话/CSRF/权限影响", "写回 finding"]
    elif cls == "business_logic":
        summary = (
            f"业务逻辑命中后升级：用 verify_business 重放最小合法序列，核对金额/库存/次数/权限不变量，"
            f"再测并发/重放/跳过步骤；把状态前后差异写回{fref}。")
        steps = ["最小合法序列 baseline", "单变量篡改/重放/并发", "回读金额/库存/次数/权限", "写回 finding"]
    elif cls == "upload":
        summary = (
            f"上传命中后升级：回读上传文件确认落盘，尝试访问/执行→RCE；记录 webshell/命令回显并写回{fref}。")
        steps = ["回读上传文件", "访问/执行", "建立命令通道/读目标数据", "写回 finding"]
    else:
        summary = f"命中后升级：对 {path} 继续验证影响并利用，写回{fref}。"
        steps = ["确认影响", "扩大影响/取数据", "写回 finding"]
    return {"class": cls, "label": CLASS_LABELS.get(cls, cls), "finding_id": int(finding_id or 0),
            "steps": steps, "summary": summary}


async def _publish_chain(ctx: Any, plan: Mapping[str, Any], *, priority: int = 94) -> int:
    with contextlib.suppress(Exception):
        from qsight.core import blackboard as _bb

        return int(await _bb.publish(
            ctx.store, ctx.task_id, str(plan.get("summary") or "")[:300],
            priority=priority, detail=f"auto_chain:{plan.get('class')}", managed=True) or 0)
    return 0


async def _history_update(ctx: Any, row: Mapping[str, Any], status: str,
                          signals: Mapping[str, Any]) -> None:
    with contextlib.suppress(Exception):
        state = ctx.task_memo.setdefault("vuln_matrix", {})
        hist = state.setdefault("history", {})
        key = _matrix_key(str(row.get("endpoint_key") or ""), str(row.get("param") or ""),
                          str(row.get("vuln_class") or ""), str(row.get("identity") or ""))
        cur = hist.get(key) if isinstance(hist.get(key), dict) else {}
        cur["attempts"] = int(cur.get("attempts") or 0) + 1
        cur["last_status"] = status
        cur["last_at"] = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        cur["hit"] = bool(cur.get("hit") or status == "hit")
        if status == "hit":
            cur["last_signals"] = list(signals.keys())
        if status == "blocked":
            cur["blocked"] = True
        hist[key] = cur
        if len(hist) > HISTORY_LIMIT:
            for old in list(hist)[: len(hist) - HISTORY_LIMIT]:
                hist.pop(old, None)
        state["last_run"] = {"at": cur["last_at"], "status": status}


async def run_matrix(
    ctx: Any, *, classes: str = "", max_rows: int = 8, timeout_s: float = 15.0,
    max_payloads: int = 4, include_identities: bool = True,
    auto_report: bool = True, auto_chain: bool = True, mode: str = "run",
    max_matrix_rows: int = 400,
) -> dict[str, Any]:
    """Build + optionally execute the matrix. Returns a JSON-able summary."""
    from qsight.core import tool_guard as _tg

    raw_classes = [c.strip().lower() for c in str(classes or "").split(",") if c.strip()]
    wanted = [c for c in raw_classes if c in CLASSES]
    if raw_classes and not wanted:
        return {"error": f"未知漏洞类：{','.join(raw_classes)}；可选 {','.join(CLASSES)}"}
    matrix = await build_matrix(ctx, classes=wanted or None, max_rows=max_matrix_rows,
                                include_identities=include_identities)
    rows = list(matrix.get("rows") or [])
    selected = select_rows(rows, max_rows=max_rows) if str(mode or "run") == "run" else []
    role = ""
    with contextlib.suppress(Exception):
        role = str(_tg.actual_role(ctx, default="worker") or "worker")
    compact_rows = [{
        k: r.get(k) for k in ("row_id", "vuln_class", "path", "method", "param",
                              "identity", "priority", "reasons", "auth")
    } for r in rows[:12]]
    summary: dict[str, Any] = {
        "mode": str(mode or "run"),
        "matrix": {k: matrix[k] for k in ("total", "surfaces", "credentials", "counts_by_class",
                                          "counts_by_identity", "recent_exchanges")},
        "top": compact_rows,
        "selected": [{"row_id": r["row_id"], "class": r["vuln_class"], "endpoint": r["path"],
                      "param": r["param"], "identity": r["identity"],
                      "priority": r["priority"], "reasons": r["reasons"]} for r in selected],
        "executed": [], "signals": [], "candidate_findings": [], "chains": [],
        "notes": [],
    }
    if str(mode or "run") != "run" or not selected:
        if not rows:
            summary["notes"].append(
                "矩阵为空：先 harvest_frontend/mine_params/discover_endpoints，"
                "并至少发过真实请求建立 endpoint book 与参数值。")
        return summary
    reported = 0
    chain_classes: set[str] = set()
    for row in selected:
        cls = str(row["vuln_class"])
        try:
            if cls == "idor":
                res = await _probe_idor(ctx, row, timeout_s=timeout_s, role=role)
            elif cls == "ssrf":
                res = await _probe_ssrf(ctx, row, timeout_s=timeout_s,
                                        max_payloads=max_payloads, role=role)
            else:
                res = await _probe_scan(ctx, row, timeout_s=timeout_s,
                                        max_payloads=max_payloads, role=role)
        except Exception as exc:  # noqa: BLE001 - one matrix row must not kill the run
            res = {"status": "error", "signals": {}, "note": f"{type(exc).__name__}: {exc}"[:200]}
        status = str(res.get("status") or "miss")
        signals = dict(res.get("signals") or {})
        await _history_update(ctx, row, status, signals)
        entry = {"row_id": row["row_id"], "class": cls, "endpoint": row["path"],
                 "param": row["param"], "identity": row["identity"],
                 "status": status, "signals": {k: v for k, v in signals.items()},
                 "note": str(res.get("note") or "")[:200]}
        finding_id = 0
        if status == "hit":
            entry["evidence"] = str(res.get("evidence") or "")[:1200]
            summary["signals"].append({
                "class": cls, "endpoint": row["path"], "param": row["param"],
                "identity": row["identity"], "signals": signals,
                "evidence": entry["evidence"],
            })
            if auto_report:
                rep = await _auto_report(ctx, row, signals, entry["evidence"], run_count=reported)
                if rep.get("ok"):
                    reported += 1
                    finding_id = int(rep.get("id") or 0)
                    summary["candidate_findings"].append(rep)
                elif rep.get("reason") in ("per_run_cap", "task_cap"):
                    summary["notes"].append(f"auto_candidate 上限：{rep.get('reason')}")
            if auto_chain and cls not in chain_classes and len(summary["chains"]) < 3:
                plan = _chain_plan(cls, row, signals, finding_id=finding_id)
                intent_id = await _publish_chain(ctx, plan)
                if intent_id:
                    summary["chains"].append({**plan, "intent_id": intent_id})
                    chain_classes.add(cls)
        elif status == "blocked":
            summary["notes"].append(
                f"#{row['path']} {row['param']} {cls} 被安全围栏拦截，未执行；需要 scoped 授权/审批")
        summary["executed"].append(entry)
    summary["blocked"] = sum(1 for x in summary["executed"] if x["status"] == "blocked")
    return summary


__all__ = ["CLASSES", "CLASS_LABELS", "build_matrix", "select_rows", "run_matrix", "_chain_plan"]
