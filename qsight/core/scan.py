"""参数级确定性探测（http_scan 的实现）。

从 `core/tools.py` 拆出来的原因：`build_worker_tools` 已经 2100+ 行，塞不下新能力。

它做的是"同一个参数、一批确定性 payload、看响应差异"：XSS 反射、SQL 报错与布尔差、
路径遍历、命令注入回显、SSTI 求值、IDOR 相邻 id、安全响应头、暴露文件、默认口令。
所有结果都是**客观量 + 检测线索**，成立与否、怎么定级由模型判断 —— 这里不写结论，
也不规定"先测什么后测什么"。参数可以放在查询串（GET）或请求体（POST/JSON）里，
因为表单登录类和接口类的参数只在体里，塞进查询串等于没测。
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from typing import Any

from qsight.core.surface import host_of
from qsight.core import tls_native as _tls_native

__all__ = ["scan_param"]


class _Unreachable(Exception):
    """基线请求连不上（端口关闭/超时）：结论，不是工具故障（docs/159）。"""


async def scan_param(ctx: Any, *, url: str = "", param: str = "", kind: str = "auto",
                     method: str = "GET", body: str = "", headers: dict[str, str] | None = None,
                     payloads: list[str] | None = None, max_payloads: int = 6,
                     timeout_s: int = 20, output_limit: int = 24_000,
                     credential_id: int = 0, child_preflight: bool = False,
                     role: str = "worker") -> str:
    """对单个参数做**确定性**探测：XSS 反射 / SQL 报错与布尔差 / 路径遍历 / 命令注入 /
    SSTI / IDOR / 安全头。

    返回结构化 JSON（probes + signals）。signals 只是检测器给出的线索，
    是否成立、定级多少由你判断；证据（请求 URL + 响应片段）必须写进 report_finding。
    """
    import re as _re
    from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

    if not url:
        return "ERROR: 需要 url"
    verb = (method or "GET").upper()
    pr = urlparse(url)
    qs = parse_qs(pr.query, keep_blank_values=True)
    body_tpl = body or ""
    body_fields: dict[str, Any] = {}
    body_is_json = body_tpl.strip()[:1] in ("{", "[")
    if body_is_json:
        with contextlib.suppress(Exception):
            obj = json.loads(body_tpl)
            if isinstance(obj, dict):
                body_fields = dict(obj)
    elif body_tpl:
        body_fields = {k: (v[0] if isinstance(v, list) else v)
                       for k, v in parse_qs(body_tpl, keep_blank_values=True).items()}
    name = param or (next(iter(qs), "") or next(iter(body_fields), ""))
    name = name or "q"
    base_val = (qs.get(name) or [None])[0]
    if base_val is None:
        base_val = body_fields.get(name)
    base_val = str(base_val if base_val not in (None, "") else "1")

    def with_param(value: str) -> tuple[str, str | None, dict[str, str]]:
        """返回 (目标 URL, 请求体, 需要在本次请求上覆盖的头)。

        查询串系方法走 URL；其余方法把值放进请求体 —— 表单登录/JSON 接口的参数
        只在体里，塞进查询串等于没测。
        """
        if verb in {"GET", "HEAD", "OPTIONS", "DELETE"}:
            q = dict(qs)
            q[name] = [value]
            return urlunparse(pr._replace(query=urlencode(q, doseq=True))), None, {}
        if body_is_json:
            payload = dict(body_fields)
            payload[name] = value
            return url, json.dumps(payload, ensure_ascii=False), {
                "Content-Type": "application/json"}
        if body_tpl:
            pairs = [(k, v) for k, v in body_fields.items() if k != name]
            pairs.append((name, value))
            return url, urlencode(pairs, doseq=True), {
                "Content-Type": "application/x-www-form-urlencoded"}
        return url, urlencode({name: value}), {
            "Content-Type": "application/x-www-form-urlencoded"}

    kinds = {"xss", "sqli", "traversal", "idor", "headers", "cmdi", "ssti"} \
        if kind == "auto" else {kind}
    custom = [p for p in (payloads or []) if isinstance(p, str) and p][:8]
    family: list[tuple[str, str]] = []          # (family, payload)
    if custom:
        for p in custom:
            family.append((kind if kind != "auto" else "custom", p))
    else:
        if "xss" in kinds:
            family += [("xss", p) for p in ("<script>alert(1)</script>",
                                            '"><svg onload=alert(1)>')]
        if "sqli" in kinds:
            family += [("sqli", p) for p in ("'", "1 OR 1=1", "1 AND 1=2",
                                             '" OR "1"="1')]
        if "traversal" in kinds:
            names = ("secret.txt", ".env", "config.php", "backup.zip", "id_rsa",
                     "../private/secret.txt")
            family += [("traversal", f"{'../' * d}{fn}")
                       for fn in names for d in (1, 2)][:max_payloads * 2]
        if "cmdi" in kinds:
            family += [("cmdi", p) for p in (";id", "|id", "`id`", "$(id)")]
        if "ssti" in kinds:
            family += [("ssti", p) for p in ("{{7*7}}", "${7*7}", "<%= 7*7 %>")]
        if "business" in kinds:
            low_name = name.lower()
            if _re.search(
                    r"price|amount|total|cost|fee|balance|credit|discount|coupon|refund|"
                    r"money|pay|salary|limit|quota", low_name):
                vals_b = ("-1", "0", "0.01", "99999999")
            elif _re.search(r"qty|quantity|count|stock|num|points|integral|inventory", low_name):
                vals_b = ("-1", "0", "999999", "1")
            elif _re.search(
                    r"role|admin|is_admin|approved|approve|status|level|permission|"
                    r"privilege|vip|type", low_name):
                vals_b = ("admin", "superadmin", "true", "1", "approved", "0")
            elif _re.search(r"coupon|discount|promo|code|voucher", low_name):
                vals_b = ("FREE", "0", "100", "999999")
            else:
                vals_b = ("-1", "0", "true", "admin", "999999")
            family += [("business", p) for p in vals_b]
    family = family[: max(1, max_payloads) * 4]

    probes: list[dict[str, Any]] = []
    probed_urls: list[str] = []
    signals: dict[str, list[str]] = {}
    headers_seen: dict[str, str] = {}

    def add_signal(key: str, detail: str) -> None:
        signals.setdefault(key, [])
        if detail not in signals[key]:
            signals[key].append(detail[:300])

    SQL_ERR = _re.compile(
        r"(sql syntax|sqlstate|unterminated|you have an error in your sql|"
        r"sqlite3\.|operationalerror|pg_query|ora-\d{4,5}|mysql_fetch|"
        r"unrecognized token|no such column|quoted string|near \".*\": syntax error)",
        _re.I)
    SECRETS = ("root:x:0:", "FLAG=", "DB_PASS", "PRIVATE KEY", "BEGIN RSA",
               "[core]", "password")

    async def probe(value: str, *, note: str = "") -> dict[str, Any] | None:
        from qsight.core.terminal import ScopeViolation

        target, req_body, h_extra = with_param(value)
        try:
            ctx.policy.check_url(target)
        except ScopeViolation as exc:
            await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_scan", False, 0,
                                            "deny", str(exc)[:200])
            return None
        req_key = target + ("|" + req_body if req_body else "")
        if req_key not in probed_urls:
            probed_urls.append(req_key)
        started = time.monotonic()
        hdrs = {"User-Agent": "QSight-scan/0.7"}
        hdrs.update(headers or {})
        hdrs.update(h_extra)
        if credential_id:
            with contextlib.suppress(Exception):
                from qsight.core import sessions as _sessions_scan

                hdrs.update(await _sessions_scan.auto_headers(
                    ctx, target, hdrs, credential_id=int(credential_id)))
        if child_preflight:
            try:
                from qsight.core import safety_fence as _sf_scan

                _dec = await _sf_scan.preflight(
                    ctx, "http_request",
                    {"url": target, "method": verb, "body": req_body or ""},
                    role=str(role or "worker"))
            except Exception as _exc:  # noqa: BLE001 - child gate must fail closed
                from qsight.core import safety_fence as _sf_scan

                _dec = _sf_scan.fail_closed(
                    ctx, "http_request",
                    {"url": target, "method": verb, "body": req_body or ""}, _exc)
            if not _dec.allowed:
                return {"blocked": True, "url": target, "method": verb.upper(),
                        "reason": str(getattr(_dec, "reason", "") or "safety"),
                        "message": str(getattr(_dec, "message", "") or ""),
                        "payload": value}
        try:
            # 与 http_request 共用原生 TLS legacy 兼容（按 host 自动重试一次），
            # 否则多参数扫描打到旧 TLS 服务时会全部记成 tool_tls。
            resp, _ = await _tls_native.request_with_fallback(
                ctx, verb, target, headers=hdrs,
                content=req_body.encode() if req_body else None,
                timeout=float(timeout_s or 20))
        except Exception as exc:
            # 结论归一化（docs/159）：连不上 = 目标不可达/端口关闭，是**观察**不是故障。
            # 记 ok=True + `conclusion`，让健康看板别把它算成工具坏了。
            from qsight.core.conclusions import is_conclusion as _is_conc
            from qsight.core.conclusions import is_tls_layer_error as _is_tls_layer

            if _is_tls_layer(exc):
                # docs/326 扩展：工具层 TLS 失败不是"目标不可达/没有服务"。
                await ctx.store.record_tool_run(
                    ctx.task_id, ctx.intent_id, "http_scan", False,
                    int((time.monotonic() - started) * 1000), "tool_tls",
                    str(exc)[:200], target=host_of(target))
                return None

            _ok = _is_conc(exc)
            await ctx.store.record_tool_run(
                ctx.task_id, ctx.intent_id, "http_scan", _ok,
                int((time.monotonic() - started) * 1000),
                "conclusion" if _ok else "allow", str(exc)[:200],
                target=host_of(target))
            if _ok:
                raise _Unreachable(f"{verb} {target} 无响应：{type(exc).__name__}: {str(exc)[:120]}")
            return None
        text = resp.text if resp.content else ""
        for k, v in resp.headers.items():
            headers_seen.setdefault(k.lower(), v)
        with contextlib.suppress(Exception):
            await ctx.store.add_exchange(
                task_id=ctx.task_id, intent_id=ctx.intent_id, method=verb, url=target,
                status=resp.status_code, req_body=req_body or "", resp_body=text)
        return {"payload": value, "url": target, "status": resp.status_code,
                "len": len(text), "text": text, "note": note,
                "ctype": resp.headers.get("content-type", "")}

    try:
        baseline = await probe(base_val, note="baseline")
    except _Unreachable as exc:
        # 目标自身不可达：返回结构化结论（保持 JSON 形态，扫描器调用方照常解析）
        return json.dumps({"reachable": False, "probes": [], "signals": [],
                           "conclusion": f"{exc} → 该地址当前没有服务响应；"
                                         "换地址/换端口，或先确认容器还在"},
                          ensure_ascii=False)
    if baseline is None:
        return "ERROR: 基线请求失败（检查范围策略/目标可达性）"
    if baseline.get("blocked"):
        return json.dumps({
            "reachable": True, "blocked": True, "baseline_blocked": baseline,
            "probes": [], "signals": {},
            "note": "基线请求被安全围栏拦截；本次矩阵行未执行，"
                    "需要 scoped 授权/审批后才能继续。",
        }, ensure_ascii=False)[:4000]
    blocked_probe: dict[str, Any] | None = None
    for fam, payload in family:
        try:
            got = await probe(payload)
        except _Unreachable:
            probes.append({"family": fam, "payload": payload, "error": "target_unreachable"})
            continue
        if got is None:
            probes.append({"family": fam, "payload": payload, "error": "request failed"})
            continue
        if got.get("blocked"):
            blocked_probe = {"family": fam, "payload": payload,
                             "reason": got.get("reason"), "message": got.get("message"),
                             "url": got.get("url")}
            probes.append({**blocked_probe, "blocked": True})
            break
        text, ctype = got["text"], got["ctype"]
        row = {"family": fam, "payload": payload, "status": got["status"],
               "len": got["len"], "reflected": False, "indicators": []}
        # --- XSS：payload 原样出现在 HTML 里（未转义）
        if fam == "xss" and payload in text and "html" in ctype.lower():
            row["reflected"] = True
            row["indicators"].append("payload 未转义反射")
            add_signal("xss_reflected", f"{got['url']} payload={payload}")
        # --- SQLi：报错 / 布尔差异
        if fam.startswith("sqli"):
            m = SQL_ERR.search(text)
            if m:
                row["indicators"].append(f"SQL 报错：{m.group(0)[:60]}")
                add_signal("sql_error", f"{got['url']} -> {m.group(0)[:80]}")
            if "1 OR 1=1" in payload and got["len"] != baseline["len"]:
                row["indicators"].append(f"长度差 {got['len'] - baseline['len']}")
            if "1 AND 1=2" in payload and got["len"] != baseline["len"]:
                row["indicators"].append(f"假条件长度差 {got['len'] - baseline['len']}")
            if {"1 OR 1=1", "1 AND 1=2"} <= {p for _, p in family}:
                ors = next((p for p in probes if p.get("payload") == "1 OR 1=1"), None)
                ands = next((p for p in probes if p.get("payload") == "1 AND 1=2"), None)
                if ors and ands and ors.get("len") != ands.get("len"):
                    add_signal("sql_boolean_diff",
                               f"OR={ors.get('len')} AND={ands.get('len')} baseline={baseline['len']}")
        # --- 目录遍历：读到敏感内容
        if fam == "traversal":
            hit = [s for s in SECRETS if s.lower() in text.lower()]
            if hit and "404" not in str(got["status"]):
                row["indicators"].append(f"敏感内容：{','.join(hit[:3])}")
                add_signal("file_read", f"{got['url']} 命中 {','.join(hit[:3])}")
        # --- 命令注入：命令执行回显（比盲测可靠得多）
        if fam == "cmdi":
            m_cmd = _re.search(r"uid=\d+\([^)]*\)\s+gid=\d+", text or "")
            if m_cmd:
                row["indicators"].append(f"命令回显：{m_cmd.group(0)[:60]}")
                add_signal("rce_cmdi", f"{got['url']} -> {m_cmd.group(0)[:80]}")
        # --- SSTI：模板表达式被求值（payload 未回显但结果出现）
        if (fam == "ssti" and "49" in (text or "") and payload not in (text or "")
                and "49" not in str(baseline.get("text") or "")):
            row["indicators"].append("模板表达式疑似求值(49)")
            add_signal("ssti_eval", f"{got['url']} payload={payload}")
        if fam == "business":
            _neg = _re.search(
                r"(invalid|illegal|not allowed|forbidden|denied|must be|required|"
                r"invalid value|out of range|非法|无效|错误|失败|不允许|必须|超出|范围)",
                text or "", _re.I)
            _accepted = 200 <= int(got.get("status") or 0) < 400 and not _neg
            _changed = (got["len"] != baseline["len"] or text != baseline["text"])
            _base_rejected = int(baseline.get("status") or 0) >= 400
            if _accepted and (_changed or _base_rejected):
                row["indicators"].append(
                    "业务参数被接受" + ("（基线本应拒绝）" if _base_rejected else ""))
                add_signal(
                    "business_param_accepted",
                    f"{got['url']} payload={payload} status={got.get('status')} "
                    f"baseline={baseline.get('status')}/{baseline['len']} len={got['len']}")
        probes.append(row)

    # --- IDOR：枚举相邻 id，看是否返回**不同对象**
    if "idor" in kinds and not custom:
        if _re.fullmatch(r"\d+", str(base_val)):
            bodies: dict[str, tuple[str, int]] = {str(base_val): (baseline["text"][:400],
                                                                  baseline["len"])}
            for nid in {"1", "2", "3"} - {str(base_val)}:
                got = await probe(nid)
                if got and not got.get("blocked") and int(got.get("status") or 0) < 400:
                    bodies[nid] = (got["text"][:400], got["len"])
                    probes.append({"family": "idor", "payload": nid,
                                   "status": got["status"], "len": got["len"],
                                   "indicators": []})
            distinct = {v[0] for v in bodies.values()}
            if len(bodies) >= 2 and len(distinct) >= 2:
                add_signal("idor_diff",
                           "不同 id 返回不同对象：" + ",".join(
                               f"id={k}(len={v[1]})" for k, v in sorted(bodies.items())))

    # --- 安全响应头
    if "headers" in kinds:
        missing = [h for h in ("content-security-policy", "x-frame-options",
                               "strict-transport-security", "x-content-type-options")
                   if h not in headers_seen]
        if missing:
            add_signal("missing_security_headers", ",".join(missing))

    # --- 敏感文件/备份暴露（robots + 常见备份名） -------------------
    if "exposure" in kinds:
        from urllib.parse import urljoin

        paths = ["/robots.txt", "/.git/config", "/.env", "/backup.zip", "/www.zip",
                 "/backup.tar.gz", "/config.php.bak"]
        for p in paths:
            target = urljoin(url, p)
            ctx.policy.check_url(target)
            try:
                resp, _ = await _tls_native.request_with_fallback(
                    ctx, "GET", target, timeout=float(timeout_s or 20))
            except Exception:
                continue
            body = resp.text if resp.content else ""
            with contextlib.suppress(Exception):
                await ctx.store.add_exchange(task_id=ctx.task_id, intent_id=ctx.intent_id, method="GET", url=target,
                                             status=resp.status_code, req_body="",
                                             resp_body=body)
            probes.append({"family": "exposure", "payload": p, "status": resp.status_code,
                           "len": len(body)})
            if resp.status_code >= 400:
                continue
            if p == "/robots.txt":
                dis = _re.findall(r"(?im)^\s*disallow:\s*(\S+)", body)
                if dis:
                    add_signal("robots_disclosure", f"{target} -> {','.join(dis[:6])}")
                for d in dis[:6]:
                    dis_url = urljoin(url, d)
                    ctx.policy.check_url(dis_url)
                    with contextlib.suppress(Exception):
                        r2, _ = await _tls_native.request_with_fallback(
                            ctx, "GET", dis_url, timeout=float(timeout_s or 20))
                        probes.append({"family": "exposure", "payload": d,
                                       "status": r2.status_code, "len": len(r2.text)})
                        if r2.status_code < 400 and r2.text:
                            add_signal("exposed_path",
                                       f"{dis_url} ({r2.status_code},{len(r2.text)}B)")
                continue
            if p.endswith((".zip", ".gz")):
                add_signal("sensitive_file",
                           f"{target} 可下载（{len(body)}B）")
                continue
            hit = [s for s in SECRETS if s.lower() in body.lower()]
            if p == "/.git/config" and "[core]" in body:
                hit.append("[core]")
            if hit:
                add_signal("sensitive_file", f"{target} 命中 {','.join(hit[:3])}")

    # --- 默认口令（极小字典，真实 POST） ---------------------------
    if "weak_cred" in kinds:
        from urllib.parse import urljoin

        login_url = url if _re.search(r"(login|signin)", url, _re.I) else urljoin(url, "/login")
        pairs = [("admin", "admin"), ("admin", "password"), ("admin", "123456"),
                 ("root", "root")]
        for user, pwd in pairs[: max(2, max_payloads)]:
            ctx.policy.check_url(login_url)
            try:
                resp, _ = await _tls_native.request_with_fallback(
                    ctx, "POST", login_url,
                    data={"username": user, "password": pwd},
                    timeout=float(timeout_s or 20))
            except Exception:
                continue
            body = resp.text if resp.content else ""
            cookie = resp.headers.get("set-cookie", "")
            ok = resp.status_code < 400 and bool(
                cookie or _re.search(r"(欢迎|dashboard|管理|logout|成功)", body, _re.I))
            probes.append({"family": "weak_cred", "payload": f"{user}:{pwd}",
                           "status": resp.status_code, "len": len(body),
                           "indicators": ["登录成功"] if ok else []})
            if ok:
                add_signal("weak_credential",
                           f"{login_url} {user}:{pwd} -> {resp.status_code} "
                           f"cookie={cookie[:80]}")
                admin_url = urljoin(url, "/admin")
                with contextlib.suppress(Exception):
                    ctx.policy.check_url(admin_url)
                    hdrs = {"Cookie": cookie.split(";")[0]} if cookie else {}
                    r3, _ = await _tls_native.request_with_fallback(
                        ctx, "GET", admin_url, headers=hdrs,
                        timeout=float(timeout_s or 20))
                    if r3.status_code < 400:
                        add_signal("post_auth_access",
                                   f"{admin_url} -> {r3.status_code} {(r3.text or '')[:200]}")
                break

    # 扫描到的**端点**登记为资产：去掉查询串（payload 不是资产，否则覆盖度会被污染）
    try:
        from urllib.parse import urlsplit as _urlsplit

        eps: list[dict[str, Any]] = []
        seen_ep: set[str] = set()
        for u in probed_urls:
            sp = _urlsplit(u)
            ep = f"{sp.scheme}://{sp.netloc}{sp.path or '/'}"
            if ep in seen_ep:
                continue
            seen_ep.add(ep)
            eps.append({"type": "endpoint", "value": ep, "url": ep})
            if len(eps) >= 8:
                break
        if eps:
            await ctx.store.insert_assets(ctx.task_id, eps)
    except Exception:
        pass
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_scan", True, 0, "allow",
                                    target=host_of(url))
    out = {"url": url, "param": name, "kind": kind,
           "baseline": {"status": baseline["status"], "len": baseline["len"],
                        "headers": headers_seen},
           "probes": probes[:24], "signals": signals,
           "blocked": bool(blocked_probe),
           **({"blocked_probe": blocked_probe} if blocked_probe else {}),
           "hint": "signals 是检测线索；请在 report_finding 里附上 url + payload + 响应片段作为证据。"}
    await ctx.store.add_activity(
        ctx.task_id, ctx.intent_id, 0, ctx.worker, f"scan {url} [{kind}]",
        json.dumps({"param": name, "signals": {k: v[:2] for k, v in signals.items()}},
                   ensure_ascii=False)[:1500], kind="tool")
    text = json.dumps(out, ensure_ascii=False, indent=2)
    return text[: output_limit]

# ------------------------------------------------------------------ #
