"""可运行能力工具（docs/263）：业务序列/并发、EVM、WAF 变异、源码、Android、Goal、Agent 目标。

纯 Python；不依赖外部二进制。工具都遵循同一约束：
- 目标 URL 先过 `ctx.policy.check_url`（fail-closed）；
- 输出有界（截断响应体、保留状态/长度/耗时/关键片段）；
- 不把"候选"写成结论——要 worker 自己写 finding/evidence。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin

from pydantic import BaseModel, Field

from qsight.core import agent_target as _agent_target
from qsight.core import event_log, goal_engine
from qsight.core.egress_policy import task_egress_decision


# ------------------------------------------------------------------ #
# HTTP 辅助（scope 校验 + 有界输出）
# ------------------------------------------------------------------ #
def _scope_error(ctx: Any, url: str) -> str:
    pol = getattr(ctx, "policy", None)
    if pol is None:
        return ""
    try:
        pol.check_url(url)
        return ""
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: 范围校验失败：{exc}"


async def _egress_error(ctx: Any, url: str) -> str:
    """Task-scoped egress gate (fail-closed): store task scope + settings."""
    decision = await task_egress_decision(
        getattr(ctx, "store", None), getattr(ctx, "task_id", ""), url,
        settings=getattr(ctx, "settings", None),
    )
    if decision.allowed:
        return ""
    return f"ERROR: 范围校验失败（egress:{decision.code}）：{decision.reason}"


def _trim(text: Any, n: int = 300) -> str:
    s = str(text or "")
    return s if len(s) <= n else s[:n] + f"…(+{len(s) - n})"


async def _throttle_http(ctx: Any, url: str) -> None:
    """Per-host pacing for helper requests that build their own httpx client."""
    with contextlib.suppress(Exception):
        from qsight.core import limiter as _limiter_mod
        _s = getattr(ctx, "settings", None)
        await _limiter_mod.process_limiter(
            int(getattr(_s, "req_per_sec", 12) or 12),
            int(getattr(_s, "req_per_min", 240) or 240)).acquire(url)


async def _http_one(ctx: Any, method: str, url: str, *, headers: dict | None = None,
                    body: str = "", json_body: Any = None, timeout: float = 30.0,
                    follow_redirects: bool = False, body_limit: int = 300) -> dict[str, Any]:
    import httpx

    from qsight.core import safety as _safety
    if (await _safety.is_read_only(getattr(ctx, "store", None), getattr(ctx, "task_id", ""))
            and _safety.mutating_http_method(method)):
        return {"ok": False, "error": "[只读安全模式] 禁止修改目标状态",
                "url": url, "method": method.upper()}
    err = await _egress_error(ctx, url)
    if err:
        return {"ok": False, "error": err, "url": url, "method": method}
    err = _scope_error(ctx, url)
    if err:
        return {"ok": False, "error": err, "url": url, "method": method}
    await _throttle_http(ctx, url)
    kw: dict[str, Any] = {"headers": headers or {}, "timeout": timeout,
                          "follow_redirects": follow_redirects}
    req_kw: dict[str, Any] = {}
    if json_body is not None:
        req_kw["json"] = json_body
    elif body:
        req_kw["content"] = str(body).encode("utf-8", "replace")
    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(**kw, verify=False) as client:
            r = await client.request(method.upper(), url, **req_kw)
        ms = int((time.monotonic() - t0) * 1000)
        # 重定向后的最终 URL 也必须在 scope 内
        try:
            final = str(r.url)
            if final and final != url:
                e2 = await _egress_error(ctx, final) or _scope_error(ctx, final)
                if e2:
                    return {"ok": False, "error": e2, "url": url, "method": method}
        except Exception:
            pass
        text = r.text
        return {"ok": True, "method": method.upper(), "url": url, "final_url": str(r.url),
                "status": int(r.status_code), "len": len(text), "ms": ms,
                "headers": {k: v for k, v in list(r.headers.items())[:12]},
                "body": _trim(text, int(body_limit or 300))}
    except Exception as exc:                                  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {_trim(exc, 180)}",
                "url": url, "method": method.upper(), "ms": int((time.monotonic() - t0) * 1000)}


async def _http_full(ctx: Any, method: str, url: str, *, headers: dict | None = None,
                     body: str = "", json_body: Any = None, form: dict | None = None,
                     timeout: float = 30.0) -> dict[str, Any]:
    """需要完整响应体/全部 Set-Cookie 的场景（身份自动化/凭据抽取）。"""
    import httpx

    from qsight.core import safety as _safety
    if (await _safety.is_read_only(getattr(ctx, "store", None), getattr(ctx, "task_id", ""))
            and _safety.mutating_http_method(method)):
        return {"ok": False, "error": "[只读安全模式] 禁止修改目标状态", "status": 0,
                "text": "", "set_cookies": []}
    err = await _egress_error(ctx, url)
    if err:
        return {"ok": False, "error": err, "status": 0, "text": "", "set_cookies": []}
    err = _scope_error(ctx, url)
    if err:
        return {"ok": False, "error": err, "status": 0, "text": "", "set_cookies": []}
    await _throttle_http(ctx, url)
    kw: dict[str, Any] = {"headers": headers or {}, "timeout": timeout,
                          "follow_redirects": False}
    req_kw: dict[str, Any] = {}
    if form:
        req_kw["data"] = form
    elif json_body is not None:
        req_kw["json"] = json_body
    elif body:
        req_kw["content"] = str(body).encode("utf-8", "replace")
    try:
        async with httpx.AsyncClient(verify=False, **kw) as client:
            r = await client.request(method.upper(), url, **req_kw)
        cookies: list[str] = []
        with contextlib.suppress(Exception):
            cookies = list(r.headers.get_list("set-cookie"))
        return {"ok": True, "status": int(r.status_code), "url": url,
                "headers": {k: v for k, v in r.headers.items()},
                "set_cookies": cookies, "text": r.text[:20000],
                "location": str(r.headers.get("location") or "")}
    except Exception as exc:                                  # noqa: BLE001
        return {"ok": False, "status": 0, "text": "",
                "error": f"{type(exc).__name__}: {_trim(exc, 180)}"}


def _tokens_in(obj: Any) -> list[str]:
    keys = {"token", "access_token", "accesstoken", "accessToken", "id_token",
            "idtoken", "jwt", "session_token", "sessionid", "session_id",
            "api_key", "apikey", "auth_token"}
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                if str(k).lower() in {z.lower() for z in keys} and isinstance(x, str) and len(x) >= 6:
                    if x not in out:
                        out.append(x)
                walk(x)
        elif isinstance(v, list):
            for x in v[:20]:
                walk(x)

    with contextlib.suppress(Exception):
        walk(obj)
    return out


def _identity_headers(it: dict[str, Any], base: dict[str, Any]) -> dict[str, str]:
    h = dict(base)
    h.update({str(k): str(v) for k, v in (it.get("headers") or {}).items()})
    if it.get("token"):
        h["Authorization"] = f"Bearer {it['token']}"
    if it.get("cookie"):
        h["Cookie"] = str(it["cookie"])
    return h



    if not isinstance(expect, dict) or not expect:
        return True, ""
    notes: list[str] = []
    if "status" in expect:
        want = expect["status"]
        wants = want if isinstance(want, list) else [want]
        if status not in [int(x) for x in wants]:
            notes.append(f"status={status} != {wants}")
    if "contains" in expect:
        vals = expect["contains"]
        vals = vals if isinstance(vals, list) else [vals]
        for v in vals:
            if str(v) not in text:
                notes.append(f"缺内容 {v!r}")
    if "not_contains" in expect:
        vals = expect["not_contains"]
        vals = vals if isinstance(vals, list) else [vals]
        for v in vals:
            if str(v) in text:
                notes.append(f"不应出现 {v!r}")
    if "json" in expect:
        want = expect["json"]
        if not isinstance(body_json, dict):
            notes.append("响应不是 JSON 对象")
        elif isinstance(want, dict):
            for k, v in want.items():
                if body_json.get(k) != v:
                    notes.append(f"json.{k}={body_json.get(k)!r} != {v!r}")
    return not notes, "; ".join(notes)


# ------------------------------------------------------------------ #
# 业务序列 / 并发
# ------------------------------------------------------------------ #
def _expect_check(expect: Any, status: int, text: str, body_json: Any) -> tuple[bool, str]:
    if not isinstance(expect, dict) or not expect:
        return True, ""
    notes: list[str] = []
    if "status" in expect:
        want = expect["status"]
        wants = want if isinstance(want, list) else [want]
        if status not in [int(x) for x in wants]:
            notes.append(f"status={status} != {wants}")
    if "contains" in expect:
        vals = expect["contains"]
        vals = vals if isinstance(vals, list) else [vals]
        for v in vals:
            if str(v) not in text:
                notes.append(f"缺内容 {v!r}")
    if "not_contains" in expect:
        vals = expect["not_contains"]
        vals = vals if isinstance(vals, list) else [vals]
        for v in vals:
            if str(v) in text:
                notes.append(f"不应出现 {v!r}")
    if "json" in expect:
        want = expect["json"]
        if not isinstance(body_json, dict):
            notes.append("响应不是 JSON 对象")
        elif isinstance(want, dict):
            for k, v in want.items():
                if body_json.get(k) != v:
                    notes.append(f"json.{k}={body_json.get(k)!r} != {v!r}")
    return not notes, "; ".join(notes)


class BusinessFlowArgs(BaseModel):
    base_url: str = Field(description="目标基址/授权入口（如 http://host:port）")
    steps_json: str = Field(default="[]", description=(
        "步骤 JSON 数组：每个元素 {method,path|url,headers,body,json,label,expect}；"
        "expect 支持 status/contains/not_contains/json；path 相对 base_url。"))
    headers: dict[str, str] = Field(default_factory=dict, description="所有步骤共享的请求头/Cookie/认证")
    timeout_s: float = Field(default=30.0, description="单步超时秒")
    stop_on_fail: bool = Field(default=False, description="判据失败即停止后续步骤")
    max_steps: int = Field(default=20, description="最多执行步数（安全上限）")


async def business_flow(ctx: Any, base_url: str = "", steps_json: str = "[]",
                        headers: dict[str, str] | None = None, timeout_s: float = 30.0,
                        stop_on_fail: bool = False, max_steps: int = 20) -> str:
    try:
        steps = json.loads(steps_json or "[]")
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: steps_json 不是合法 JSON：{exc}"
    if not isinstance(steps, list) or not steps:
        return "ERROR: steps_json 为空；给至少一步 {method,path,body|json,expect}"
    shared = dict(headers or {})
    out: list[dict[str, Any]] = []
    for i, st in enumerate(steps[: max(1, min(40, int(max_steps or 20)))], 1):
        if not isinstance(st, dict):
            out.append({"n": i, "ok": False, "error": "step 不是对象"})
            continue
        method = str(st.get("method") or "GET").upper()
        url = str(st.get("url") or "")
        if not url:
            path = str(st.get("path") or "/")
            url = urljoin(str(base_url).rstrip("/") + "/", path.lstrip("/")) if base_url else path
        h = dict(shared)
        h.update({str(k): str(v) for k, v in (st.get("headers") or {}).items()})
        jb = st.get("json") if "json" in st else None
        body = str(st.get("body") or "")
        r = await _http_one(ctx, method, url, headers=h, body=body, json_body=jb,
                            timeout=float(timeout_s or 30), body_limit=12000)
        if not r.get("ok"):
            out.append({"n": i, "label": st.get("label") or "", **r})
            if stop_on_fail:
                break
            continue
        bj = None
        with contextlib.suppress(Exception):
            _parsed = json.loads(str(r.get("body") or ""))
            if isinstance(_parsed, (dict, list)):
                bj = _parsed
        okx, why = _expect_check(st.get("expect"), int(r.get("status") or 0),
                                 str(r.get("body") or ""), bj)
        out.append({"n": i, "label": st.get("label") or "", "ok": okx, "note": why,
                    "status": r.get("status"), "len": r.get("len"), "ms": r.get("ms"),
                    "url": r.get("url"), "body": _trim(r.get("body"), 300)})
        if stop_on_fail and not okx:
            break
    data = {"ok": all(x.get("ok") for x in out), "steps": out,
            "finished": len(out), "total": len(steps)}
    return json.dumps(data, ensure_ascii=False)[:8000]


class BusinessRaceArgs(BaseModel):
    url: str = Field(description="要并发/重放的目标 URL（必须授权）")
    method: str = Field(default="POST", description="HTTP 方法")
    headers: dict[str, str] = Field(default_factory=dict, description="请求头/Cookie/认证")
    body: str = Field(default="", description="原始请求体（可选）")
    json_body: str = Field(default="", description="JSON 请求体字符串（可选，优先于 body）")
    count: int = Field(default=8, description="并发总次数（1..60）")
    workers: int = Field(default=8, description="并发 worker 数（1..20）")
    timeout_s: float = Field(default=30.0, description="单请求超时秒")


async def business_race(ctx: Any, url: str = "", method: str = "POST",
                        headers: dict[str, str] | None = None, body: str = "",
                        json_body: str = "", count: int = 8, workers: int = 8,
                        timeout_s: float = 30.0) -> str:
    n = max(1, min(60, int(count or 8)))
    w = max(1, min(20, int(workers or 8)))
    jb: Any = None
    if json_body:
        try:
            jb = json.loads(json_body)
        except Exception:
            jb = None
    sem = asyncio.Semaphore(w)

    async def one(i: int) -> dict[str, Any]:
        async with sem:
            r = await _http_one(ctx, method, url, headers=dict(headers or {}), body=body,
                                json_body=jb, timeout=float(timeout_s or 30))
            r["i"] = i
            return r

    res = await asyncio.gather(*(one(i) for i in range(n)))
    errs = [r for r in res if not r.get("ok")]
    ok = [r for r in res if r.get("ok")]
    dist: dict[str, int] = {}
    for r in ok:
        key = f"{r.get('status')}/{r.get('len')}"
        dist[key] = dist.get(key, 0) + 1
    out = {"total": n, "ok": len(ok), "errors": len(errs),
           "errors_detail": [r.get("error") for r in errs[:5]],
           "distribution(status/len)": dist,
           "samples": [{k: r.get(k) for k in ("i", "status", "len", "ms", "body")}
                       for r in (ok or res)[:16]],
           "note": "观察是否出现应失败却成功/应限一次却多次/金额/库存不一致；不是结论，需独立复现"}
    return json.dumps(out, ensure_ascii=False)[:8000]


# ------------------------------------------------------------------ #
# EVM / 合约
# ------------------------------------------------------------------ #
class EvmRpcArgs(BaseModel):
    url: str = Field(description="EVM JSON-RPC 地址（如 http://host:8545）")
    method: str = Field(default="eth_blockNumber", description="JSON-RPC 方法：eth_call/eth_getStorageAt/eth_getBlockByNumber/eth_sendRawTransaction...")
    params_json: str = Field(default="[]", description="JSON 参数数组")
    timeout_s: float = Field(default=30.0, description="超时秒")


async def evm_rpc(ctx: Any, url: str = "", method: str = "eth_blockNumber",
                  params_json: str = "[]", timeout_s: float = 30.0) -> str:
    try:
        params = json.loads(params_json or "[]")
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: params_json 不是合法 JSON：{exc}"
    payload = {"jsonrpc": "2.0", "id": 1, "method": str(method or "eth_blockNumber"),
               "params": params if isinstance(params, list) else [params]}
    import httpx

    err = await _egress_error(ctx, url)
    if err:
        return err
    err = _scope_error(ctx, url)
    if err:
        return err
    await _throttle_http(ctx, url)
    try:
        async with httpx.AsyncClient(verify=False, timeout=float(timeout_s or 30)) as client:
            r = await client.post(url, json=payload)
        data = None
        with contextlib.suppress(Exception):
            data = r.json()
        return json.dumps({"ok": 200 <= r.status_code < 300, "status": r.status_code,
                           "response": data if data is not None else _trim(r.text, 1200)},
                          ensure_ascii=False)[:8000]
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: EVM RPC 失败：{type(exc).__name__}: {_trim(exc, 200)}"


class KeccakArgs(BaseModel):
    data: str = Field(default="", description="UTF-8 文本（与 data_hex 二选一）")
    data_hex: str = Field(default="", description="十六进制字节串（如 0x... 或裸 hex）")


async def keccak256(ctx: Any, data: str = "", data_hex: str = "") -> str:
    try:
        from Crypto.Hash import keccak
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: 本环境无 pycryptodome keccak：{exc}"
    if data_hex:
        raw = data_hex[2:] if data_hex.lower().startswith("0x") else data_hex
        try:
            b = bytes.fromhex(raw)
        except Exception as exc:                              # noqa: BLE001
            return f"ERROR: data_hex 非法：{exc}"
    else:
        b = str(data or "").encode("utf-8")
    h = keccak.new(digest_bits=256)
    h.update(b)
    return json.dumps({"keccak256": "0x" + h.hexdigest(), "bytes": len(b)})


# ------------------------------------------------------------------ #
# WAF / parser 变异
# ------------------------------------------------------------------ #
class WafMutateArgs(BaseModel):
    payload: str = Field(description="原始载荷/路径/参数值")
    limit: int = Field(default=60, description="最多返回变体数（<=120）")


async def waf_mutate(ctx: Any, payload: str = "", limit: int = 60) -> str:
    raw = str(payload or "")
    out: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(label: str, value: str) -> None:
        if value and value not in seen:
            seen.add(value)
            out.append({"label": label, "value": value})

    add("raw", raw)
    add("urlencode", quote(raw, safe=""))
    add("double_urlencode", quote(quote(raw, safe=""), safe=""))
    # 空格/分隔符
    if " " in raw:
        for label, ch in (("space:+", "+"), ("space:%20", "%20"), ("space:%09", "%09"),
                          ("space:%0b", "%0b"), ("space:/**/", "/**/")):
            add(label, raw.replace(" ", ch))
    # 关键字符编码
    reps = (("%27", "'"), ("%22", '"'), ("%3c", "<"), ("%3e", ">"), ("%2f", "/"),
            ("%5c", "\\"), ("%00", "\x00"), ("%bf%27", "'"), ("%ef%bc%87", "'"),
            ("%u0027", "'"), ("%u0022", '"'), ("%2527", "'"), ("%2522", '"'))
    for label, ch in reps:
        if ch in raw:
            add("encode:" + label, raw.replace(ch, label))
    # 路径归一化/目录穿越
    if ".." in raw or "/" in raw:
        add("dot:%2e%2e%2f", raw.replace("../", "%2e%2e%2f").replace("..\\", "%2e%2e%5c"))
        add("dot:..%2f", raw.replace("../", "..%2f").replace("..\\", "..%5c"))
        add("dot:..;/", raw.replace("../", "..;/").replace("..\\", "..;\\"))
        add("dot:....//", raw.replace("../", "....//"))
        add("slash:backslash", raw.replace("/", "\\"))
    # 关键词大小写/空白（只需给候选，由调用者做差分）
    if raw:
        add("case:swap", raw.swapcase())
        add("wrap:single", "'" + raw + "'")
        add("wrap:double", '"' + raw + '"')
    out = out[: max(1, min(120, int(limit or 60)))]
    return json.dumps({"input": raw, "count": len(out), "variants": out,
                       "note": "逐组对照目标响应；不要把全部变体一次打出去"},
                      ensure_ascii=False)[:8000]


# ------------------------------------------------------------------ #
# 源码 / Android
# ------------------------------------------------------------------ #
class SourceAuditArgs(BaseModel):
    force: bool = Field(default=False, description="忽略 90s 缓存重新扫描")


async def source_audit(ctx: Any, force: bool = False) -> str:
    from qsight.core import source_map as _sm

    text = _sm.render(getattr(ctx, "workdir", ""), force=bool(force))
    return text or "（工作区没有发现源码候选；确认源码在任务工作区内，或先用 bash/read_file 查看附件）"


class AndroidProfileArgs(BaseModel):
    path: str = Field(default="", description="工作区内的 APK 路径")
    limit: int = Field(default=40, description="返回字符串条数上限")


async def android_profile(ctx: Any, path: str = "", limit: int = 40) -> str:
    from qsight.secmon import apk as _apk

    base = Path(str(getattr(ctx, "workdir", ".") or ".")).resolve()
    p = Path(path)
    if not p.is_absolute():
        p = (base / p).resolve()
    if not str(p).startswith(str(base)):
        return "ERROR: 路径越界（只能读任务工作区）"
    if not p.exists():
        return f"ERROR: 文件不存在：{path}"
    res = _apk.inspect(str(p))
    lines = []
    if not res.get("ok"):
        lines.append(f"ERROR: {res.get('error')}")
    else:
        lines.append(f"APK: {path}（扫描 {int(res.get('entries') or 0)} 个条目）")
        hits = res.get("hits") or []
        if hits:
            lines.append("候选命中:")
            lines += [f"- {h.get('where')}: {str(h.get('value'))[:200]}" for h in hits[:10]]
    # 额外：环境/设备/协议关键词 + 路径/URL（纯字符串扫描，不执行）
    kws = ("isTrusted", "trusted", "root", "emulator", "frida", "xposed", "build.", "fingerprint",
           "attest", "certificate", "pinning", "device", "nonce", "debug", "safety")
    found: list[str] = []
    with contextlib.suppress(Exception):
        with zipfile.ZipFile(p) as zf:
            for name in zf.namelist():
                if not name.endswith((".dex", ".xml", ".json", ".js", ".so")):
                    continue
                if zf.getinfo(name).file_size > 8_000_000:
                    continue
                blob = zf.read(name)
                for m in re.finditer(rb"[\x20-\x7e]{6,200}", blob):
                    s = m.group(0).decode("latin-1", "ignore")
                    low = s.lower()
                    if any(k in low for k in kws) or re.search(r"https?://|/api/|/v\d/", s):
                        if s not in found:
                            found.append(f"{name}: {s[:220]}")
                        if len(found) >= max(1, min(100, int(limit or 40))):
                            break
                if len(found) >= max(1, min(100, int(limit or 40))):
                    break
    if found:
        lines.append("环境/设备/协议候选（原始字符串，需核对上下文）:")
        lines += ["- " + x for x in found[: max(1, min(100, int(limit or 40)))]]
    return "\n".join(lines)[:9000]


# ------------------------------------------------------------------ #
# 身份生命周期自动化（注册/登录/刷新/多身份矩阵）
# ------------------------------------------------------------------ #
class IdentityActionArgs(BaseModel):
    action: str = Field(default="login", description="register/login/refresh/custom")
    base_url: str = Field(default="", description="目标基址")
    path: str = Field(default="", description="注册/登录/刷新/自定义路径")
    method: str = Field(default="POST", description="HTTP 方法")
    kind: str = Field(default="json", description="请求体格式：json / form")
    headers: dict[str, str] = Field(default_factory=dict, description="附加请求头")
    payload_json: str = Field(default="", description="自定义 JSON/表单 body（优先）")
    username: str = Field(default="", description="表单/JSON 默认用户名字段")
    password: str = Field(default="", description="表单/JSON 默认密码字段")
    cookie: str = Field(default="", description="refresh/custom 携带的 Cookie")
    token: str = Field(default="", description="refresh/custom 携带的 Bearer token")
    note: str = Field(default="", description="凭据来源备注")
    timeout_s: float = Field(default=30.0, description="超时秒")
    credential_id: int = Field(default=0, description="已登记凭据 id：登录成功更新同一条凭据（不新建）")
    portal: str = Field(default="", description="登录 portal/租户（写入会话元数据，自动重登沿用）")
    probe_urls: list[str] = Field(default_factory=list,
                                  description="登录成功后立刻用新 token 重放的认证探测 URL（最多 3 个）")


async def identity_action(ctx: Any, action: str = "login", base_url: str = "",
                          path: str = "", method: str = "POST", kind: str = "json",
                          headers: dict[str, str] | None = None, payload_json: str = "",
                          username: str = "", password: str = "", cookie: str = "",
                          token: str = "", note: str = "", timeout_s: float = 30.0,
                          credential_id: int = 0, portal: str = "",
                          probe_urls: list[str] | str | None = None,
                          probe_url: str = "") -> str:
    """执行一次注册/登录/刷新，抽取 token/Set-Cookie 并登记/更新**同一条**凭据。

    docs/326 P0-1/P0-2：登录成功 → 提取 token/过期时间/userId/roles/portal →
    更新当前 credential（同一个 id）→ 可选立即用新 token 重放 probe_urls。
    """
    act = str(action or "login").lower()
    input_token = token
    h = dict(headers or {})
    if token:
        h["Authorization"] = f"Bearer {token}"
    if cookie:
        h["Cookie"] = cookie
    url = str(path or "")
    if base_url and not url.startswith(("http://", "https://")):
        from urllib.parse import urljoin
        url = urljoin(str(base_url).rstrip("/") + "/", url.lstrip("/"))
    if not url:
        return "ERROR: 需要 base_url+path 或完整 path/URL"
    payload: Any = None
    body = ""
    if payload_json:
        with contextlib.suppress(Exception):
            payload = json.loads(payload_json)
    if payload is None and payload_json:
        body = payload_json
    elif payload is None and act in ("register", "login"):
        payload = {"username": username, "password": password}
    form = None
    if str(kind or "json").lower() == "form":
        form = payload if isinstance(payload, dict) else {
            "username": username, "password": password}
        payload = None
    sent_payload = form if form is not None else (payload if isinstance(payload, dict) else None)
    r = await _http_full(ctx, method, url, headers=h, body=body, json_body=payload,
                         form=form, timeout=float(timeout_s or 30))
    if not r.get("ok"):
        return json.dumps({"ok": False, "action": act, "error": r.get("error")}, ensure_ascii=False)
    text = str(r.get("text") or "")
    obj = None
    with contextlib.suppress(Exception):
        obj = json.loads(text)
    tokens = _tokens_in(obj)
    if not tokens and input_token and act not in ("refresh",):
        tokens = [input_token]
    cookies = list(r.get("set_cookies") or [])
    from qsight.core import credential_lifecycle as _credlife

    try:
        res = await _credlife.record_identity_outcome(
            ctx, action=act, url=url, method=method, kind=kind,
            username=username, password=password, tokens=tokens, cookies=cookies,
            text=text, status=int(r.get("status") or 0), payload=sent_payload,
            headers=dict(headers or {}), note=note, portal=portal,
            credential_id=int(credential_id or 0), token=input_token, cookie=cookie,
            protocol="https" if url.startswith("https") else "http",
            timeout_s=float(timeout_s or 30))
    except Exception as exc:                                  # noqa: BLE001
        return json.dumps({"ok": False, "action": act, "error": f"凭据登记失败：{exc}"},
                          ensure_ascii=False)
    cid = int(res.get("credential_id") or 0)
    ids = [cid] if cid else []
    row = None
    with contextlib.suppress(Exception):
        row = await ctx.store.get_credential(cid) if cid else None
    # res["ok"] already rejects HTTP 200 login pages / explicit login errors;
    # do not overwrite that with a status-code-only check.
    out = {"ok": (200 <= int(r.get("status") or 0) < 400) and bool(res.get("ok")),
           "action": act,
           "status": r.get("status"), "url": url, "location": r.get("location") or "",
           "token_count": len(tokens), "cookie_count": len(cookies),
           "credential_ids": ids,
           "credential_id": cid,
           "login_failed": act == "login" and not bool(res.get("ok")),
           "token_preview": [t[:8] + "…" for t in tokens[:3]],
           "session": _credlife.credential_summary(row) if row else {},
           "body_preview": _trim(text, 500)}
    # docs/326 P0-2：登录成功立即用同一个 credential 的新 token 重放小探测（原子闭环）。
    raw_probes: list[str] = []
    if probe_url:
        raw_probes.append(str(probe_url))
    if isinstance(probe_urls, str):
        raw_probes.extend([probe_urls] if probe_urls else [])
    elif isinstance(probe_urls, (list, tuple)):
        raw_probes.extend([str(u) for u in probe_urls if str(u or "").strip()])
    if raw_probes and ids and out["ok"]:
        from urllib.parse import urlsplit
        root = str(base_url or "").rstrip("/")
        if not root:
            _u = urlsplit(url)
            root = f"{_u.scheme}://{_u.netloc}"
        resolved = []
        for p in raw_probes[:3]:
            p = str(p).strip()
            if not p:
                continue
            if not p.startswith(("http://", "https://")):
                p = urljoin(root + "/", p.lstrip("/"))
            resolved.append(p)
        if resolved:
            pr = await _credlife.replay_authenticated_probe(ctx, cid, resolved,
                                                            timeout_s=float(timeout_s or 20))
            out["probes"] = pr.get("probes") or []
            out["probe_summary"] = pr.get("summary") or ""
            out["probe_ok"] = bool(pr.get("ok"))
            out["relogin_during_probe"] = bool(pr.get("relogin"))
            with contextlib.suppress(Exception):
                _row2 = await ctx.store.get_credential(cid) if cid else None
                if _row2:
                    out["session"] = _credlife.credential_summary(_row2)
    return json.dumps(out, ensure_ascii=False)[:9000]


class IdentityMatrixArgs(BaseModel):
    base_url: str = Field(default="", description="目标基址（endpoints 可为相对路径）")
    endpoints_json: str = Field(default="[]", description="端点列表：字符串或 {path,method}")
    identities_json: str = Field(default="[]", description=(
        "身份列表：{name, headers, cookie, token, credential_id}；credential_id 会从台账取 token/cookie"))
    method: str = Field(default="GET", description="默认方法")
    headers: dict[str, str] = Field(default_factory=dict, description="共享请求头")
    timeout_s: float = Field(default=20.0, description="单请求超时秒")


async def identity_matrix(ctx: Any, base_url: str = "", endpoints_json: str = "[]",
                          identities_json: str = "[]", method: str = "GET",
                          headers: dict[str, str] | None = None,
                          timeout_s: float = 20.0) -> str:
    """对每个 (端点 × 身份) 发请求，返回状态/长度对照与差异标记。"""
    try:
        eps = json.loads(endpoints_json or "[]")
        ids = json.loads(identities_json or "[]")
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: JSON 解析失败：{exc}"
    if not isinstance(eps, list) or not eps or not isinstance(ids, list) or not ids:
        return "ERROR: 需要 endpoints_json 与 identities_json 各至少 1 项"
    from urllib.parse import urljoin
    identities: list[dict[str, Any]] = []
    for it in ids[:10]:
        if not isinstance(it, dict):
            continue
        it = dict(it)
        cid = int(it.get("credential_id") or 0)
        if cid:
            row = None
            with contextlib.suppress(Exception):
                row = await ctx.store._fetchone(
                    "SELECT * FROM credentials WHERE id=? AND task_id=?",
                    (cid, ctx.task_id))
            if row:
                from qsight.core import credential_lifecycle as _credlife

                if row["token"] and not it.get("token") and not _credlife.token_expired(row):
                    it["token"] = row["token"]
                if row["cookie"] and not it.get("cookie"):
                    it["cookie"] = row["cookie"]
                if not it.get("headers"):
                    _hdr = _credlife.headers_for_credential(row)
                    it["headers"] = {k: v for k, v in _hdr.items()
                                     if k not in ("Authorization", "Cookie")}
        it.setdefault("name", f"id{cid or len(identities) + 1}")
        identities.append(it)
    if not identities:
        return "ERROR: 没有有效身份"
    rows: list[dict[str, Any]] = []
    for ep in eps[:30]:
        path = str(ep.get("path") or ep) if isinstance(ep, dict) else str(ep)
        m = str(ep.get("method") or method or "GET") if isinstance(ep, dict) else str(method or "GET")
        url = path if path.startswith(("http://", "https://")) else (
            urljoin(str(base_url).rstrip("/") + "/", path.lstrip("/")) if base_url else path)
        per: list[dict[str, Any]] = []
        for it in identities:
            _hused = _identity_headers(it, headers or {})
            r = await _http_one(ctx, m, url, headers=_hused,
                                timeout=float(timeout_s or 20))
            with contextlib.suppress(Exception):
                # 覆盖矩阵按 exchanges 统计身份对照；不落 exchange 会让 identity_action
                # 语义覆盖增长、但端点 identity 维度永远为 0。
                await ctx.store.add_exchange(
                    task_id=ctx.task_id, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                    method=m, url=url, status=int(r.get("status") or 0),
                    req_body="", resp_body=str(r.get("body") or ""),
                    req_headers="\n".join(f"{k}: {v}" for k, v in _hused.items()),
                    resp_headers="\n".join(f"{k}: {v}" for k, v in (r.get("headers") or {}).items()))
            per.append({"identity": it.get("name"), "ok": bool(r.get("ok")),
                        "status": r.get("status"), "len": r.get("len"),
                        "ms": r.get("ms"), "error": r.get("error") or ""})
        sigs = {(x["status"], x["len"]) for x in per if x.get("ok")}
        rows.append({"endpoint": path, "method": m, "identities": per,
                     "diff": len(sigs) > 1 or any(not x.get("ok") for x in per)})
    return json.dumps({"rows": rows, "endpoints": len(rows),
                       "identities": [x.get("name") for x in identities]},
                      ensure_ascii=False)[:12000]



class AgentTargetStartArgs(BaseModel):
    host: str = Field(default="0.0.0.0", description="监听地址；远端目标保持 0.0.0.0，返回可达 IPv4/base_url")
    port: int = Field(default=0, description="端口，0=随机")
    response: str = Field(default="ok", description="返回给目标的模型回答内容")


async def agent_target_start(ctx: Any, host: str = "0.0.0.0", port: int = 0,
                             response: str = "ok") -> str:
    try:
        st = _agent_target.start(host=host, port=port, response=response)
    except Exception as exc:                                  # noqa: BLE001
        return f"ERROR: 启动 fake model endpoint 失败：{type(exc).__name__}: {exc}"
    with contextlib.suppress(Exception):
        await event_log.append(ctx.store, ctx.task_id, "agent_target.start",
                               {"token": st["token"], "port": st["port"],
                                "urls": st["urls"], "base_url": st.get("base_url", "")},
                               actor="worker", ref=f"token:{st['token']}")
    return ("Fake model endpoint 已启动（记录目标的模型请求；用 agent_target_records 读）：\n"
            + json.dumps(st, ensure_ascii=False))


class AgentTargetRecordsArgs(BaseModel):
    token: str = Field(description="agent_target_start 返回的 token")
    limit: int = Field(default=20, description="返回最近 N 条")
    clear: bool = Field(default=False, description="读后清空记录")


async def agent_target_records(ctx: Any, token: str = "", limit: int = 20,
                               clear: bool = False) -> str:
    recs = _agent_target.records(token, limit=limit, clear=clear)
    out = []
    for r in recs:
        b = r.get("body")
        out.append({"ts": r.get("ts"), "method": r.get("method"), "path": r.get("path"),
                    "headers": r.get("headers"), "body": b if isinstance(b, str) else b})
    return json.dumps({"token": token, "count": len(out), "records": out},
                      ensure_ascii=False)[:12000]


class AgentTargetRespondArgs(BaseModel):
    token: str = Field(description="agent_target_start 返回的 token")
    response: str = Field(description="下次 fake 模型返回的 content")


async def agent_target_respond(ctx: Any, token: str = "", response: str = "ok") -> str:
    ok = _agent_target.set_response(token, response)
    return "已更新 fake 模型响应" if ok else "ERROR: token 不存在"


class AgentTargetStopArgs(BaseModel):
    token: str = Field(description="要关闭的 fake endpoint token")


async def agent_target_stop(ctx: Any, token: str = "") -> str:
    ok = _agent_target.stop(token)
    if ok:
        with contextlib.suppress(Exception):
            await event_log.append(ctx.store, ctx.task_id, "agent_target.stop",
                                   {"token": token}, actor="worker", ref=f"token:{token}")
    return "fake endpoint 已停止" if ok else "ERROR: token 不存在"


# ------------------------------------------------------------------ #
# Goal 工具（让 planner/worker 可以推进持久目标）
# ------------------------------------------------------------------ #
class GoalListArgs(BaseModel):
    open_only: bool = Field(default=True, description="只列未完成/未阻塞的")


async def goal_list(ctx: Any, open_only: bool = True) -> str:
    gs = await (goal_engine.open_goals(ctx.store, ctx.task_id) if open_only
                else goal_engine.goals(ctx.store, ctx.task_id))
    return goal_engine.render_goals(gs, limit=12) or "（暂无持久目标）"


class GoalUpdateArgs(BaseModel):
    goal_id: str = Field(description="goal id（g_...）")
    state: str = Field(default="active", description="open/active/blocked/done")
    note: str = Field(default="", description="推进/阻塞说明")


async def goal_update(ctx: Any, goal_id: str = "", state: str = "active", note: str = "") -> str:
    if not goal_id:
        return "ERROR: 需要 goal_id"
    st = str(state or "active")
    await goal_engine.update_goal(ctx.store, ctx.task_id, goal_id, state=st, note=note)
    return f"goal {goal_id} → {st}" + (f"：{note[:120]}" if note else "")


class GoalTodoArgs(BaseModel):
    goal_id: str = Field(description="goal id")
    todo_id: str = Field(default="", description="todo id（t0/t1...）")
    done: bool = Field(default=True, description="完成/取消完成")


async def goal_todo(ctx: Any, goal_id: str = "", todo_id: str = "", done: bool = True) -> str:
    if not goal_id:
        return "ERROR: 需要 goal_id"
    await goal_engine.todo_done(ctx.store, ctx.task_id, goal_id, todo_id, bool(done))
    return f"goal {goal_id} todo {todo_id or '(none)'} done={bool(done)}"


# Exported arg classes for toolkit registration
__all__ = [
    "BusinessFlowArgs", "business_flow", "BusinessRaceArgs", "business_race",
    "EvmRpcArgs", "evm_rpc", "KeccakArgs", "keccak256", "WafMutateArgs", "waf_mutate",
    "SourceAuditArgs", "source_audit", "AndroidProfileArgs", "android_profile",
    "AgentTargetStartArgs", "agent_target_start", "AgentTargetRecordsArgs", "agent_target_records",
    "AgentTargetRespondArgs", "agent_target_respond", "AgentTargetStopArgs", "agent_target_stop",
    "GoalListArgs", "goal_list", "GoalUpdateArgs", "goal_update", "GoalTodoArgs", "goal_todo",
    "IdentityActionArgs", "identity_action", "IdentityMatrixArgs", "identity_matrix",
]
