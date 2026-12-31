"""批量 HTTP 探测：差异表 + 台账去重 + 可交互面落库（从 12-07 完整实现迁出）。

本模块只依赖 ``ctx``（ToolContext）和通用 core 能力，避免继续把批量逻辑堆进
``core/tools.py``。它保留旧实现的客观量分组/离群、台账去重与可交互面抽取，
同时接入当前的出网门禁与凭据/会话指纹，保证与 ``http_request`` 共用同一份台账。
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any

from qsight.core import ledger as _ledger_mod
from qsight.core import surface as _surface_mod
from qsight.core import tls_native as _tls_native
from qsight.core.egress_policy import EgressDenied, task_egress_decision
from qsight.core.terminal import ScopeViolation


def _host_of(url: str) -> str:
    return _surface_mod.host_of(url)


def _surface_assets(surf: dict[str, Any]) -> list[dict[str, Any]]:
    """把 surface() 的输出翻译成可落库的 form/param 资产（app_model 会消费）。"""
    assets: list[dict[str, Any]] = []
    for f in surf.get("forms") or []:
        if f.get("fields"):
            assets.append({
                "type": "form", "value": f.get("action") or "",
                "url": f.get("action") or "", "method": f.get("method") or "",
                "fields": f.get("fields") or [],
            })
    for p in surf.get("params") or []:
        for name in p.get("names") or []:
            assets.append({
                "type": "param", "value": f"{p.get('url')}#{name}", "url": p.get("url") or "",
            })
    return assets


def _bucket(rec: dict[str, Any]) -> tuple:
    """分组键：状态 + 长度量级 + 标题/跳转（全是客观量，不含漏洞判断）。"""
    kb = int(rec.get("size", 0) // 512)
    return (rec.get("status"), kb, (rec.get("title") or rec.get("loc") or "")[:24])


async def probe_many(
    ctx: Any,
    *,
    urls: list[str] | None = None,
    method: str = "GET",
    body: str = "",
    headers: dict[str, str] | None = None,
    timeout_s: int = 20,
    asset_ids: list[int] | None = None,
    pages: list[str] | None = None,
    dedupe: bool = True,
    total_timeout_s: float = 30,
    credential_id: int = 0,
    concurrency: int = 6,
    follow_redirects: bool = True,
    **_: Any,
) -> str:
    """一次打一批同族目标，返回差异表/分组/可交互面，并给后续 http_request 留台账。"""
    m = str(method or "GET").upper()
    if m not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        return f"ERROR: 不支持的方法 {m}"
    targets: list[str] = [str(u).strip() for u in (urls or []) if str(u or "").strip()]
    if asset_ids:
        with contextlib.suppress(Exception):
            from qsight.db import asset_graph as _ag

            for u in await _ag.urls_of(ctx.store, ctx.task_id, asset_ids):
                if str(u or "").strip():
                    targets.append(str(u).strip())
    targets += [str(p) if str(p).startswith("http") else f"http://{_host_of(str(p))}{p}"
                for p in (pages or [])]
    if dedupe:
        targets = list(dict.fromkeys(t for t in targets if t))
    if not targets:
        return "ERROR: 需要 urls（1~40 个，同族目标一次打完）或 asset_ids（已登记的资产）"
    targets = targets[:40]

    send = dict(headers or {})
    session_extra = ""
    if credential_id:
        cred = await ctx.store.get_credential(int(credential_id))
        if not cred or cred.get("task_id") != ctx.task_id:
            return f"ERROR: 凭据 #{credential_id} 不存在或不属于本任务（先 list_credentials）"
        low = {k.lower() for k in send}
        if cred.get("cookie") and "cookie" not in low:
            send["Cookie"] = str(cred["cookie"])
        if cred.get("token") and "authorization" not in low:
            tok = str(cred["token"])
            send["Authorization"] = tok if tok.lower().startswith(
                ("bearer", "basic", "token")) else f"Bearer {tok}"
        session_extra = f"cred:{credential_id}"
    jar = ctx.extra.setdefault("cookies", {})
    if jar and "cookie" not in {k.lower() for k in send}:
        send["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    session_fp = _ledger_mod.session_fp(ctx.extra.get("cookies"), session_extra)
    led = _ledger_mod.for_task(ctx.task_id)
    idem = m in getattr(_ledger_mod, "IDEMPOTENT", {"GET", "HEAD"})

    skip: list[str] = []
    todo: list[str] = []
    for u in targets:
        if dedupe and idem:
            ent = led.get(_ledger_mod.make_sig(m, u, body, session=session_fp))
            if ent is not None and int(getattr(ent, "status", 0) or 0) < 500:
                skip.append(u)
                continue
        todo.append(u)
    if not todo:
        return (f"本批 {len(targets)} 条在近期都探测过（方法/URL/请求体/会话全部相同），"
                "已全部跳过；结果不会有新信息。要么换路径与参数、换会话再打，"
                "要么对这些已命中的页面做参数级探测（http_scan），或直接基于已有响应推进利用。")

    deadline = time.monotonic() + max(0.5, float(total_timeout_s or 30))
    # Stealth runtime: observed WAF/blue-team signals clamp this batch's
    # concurrency and add spacing; the LLM still chooses what to probe.
    _delay = 0.0
    try:
        from qsight.core import stealth as _stealth_rt
        _st = await _stealth_rt.analyze(ctx.store, ctx.task_id)
        _conc = int(_st.get("recommended_concurrency") or concurrency or 6)
        concurrency = min(int(concurrency or 6), _conc)
        _delay = float(_st.get("recommended_delay_s") or 0.0)
    except Exception:
        pass
    sync = asyncio.Semaphore(max(1, min(int(concurrency or 6), 12)))
    timed_out = False
    rows: list[dict[str, Any]] = []

    async def _row(u: str) -> dict[str, Any]:
        nonlocal timed_out
        if _delay > 0:
            await asyncio.sleep(_delay)
        async with sync:
            rec: dict[str, Any] = {"url": u, "status": 0, "size": 0, "ms": 0,
                                   "title": "", "loc": "", "err": "", "surf": {},
                                   "timeout": False, "tls": ""}
            left = deadline - time.monotonic()
            if timed_out or left <= 0.05:
                rec["err"] = "超时（整批上限），已快速止损"
                rec["timeout"] = True
                return rec
            try:
                eg = await task_egress_decision(
                    ctx.store, ctx.task_id, u, settings=getattr(ctx, "settings", None))
                eg_ok = False
                if not eg.allowed:
                    if eg.approval_required:
                        from qsight.core.egress_approval import approved_override

                        eg_ok = await approved_override(ctx.store, ctx.task_id, eg)
                    if not eg_ok:
                        rec["err"] = f"越界（egress:{eg.code}），跳过"
                        return rec
                try:
                    ctx.policy.check_url(u)
                except ScopeViolation:
                    if not eg_ok:
                        rec["err"] = "越界，跳过"
                        return rec
                left = deadline - time.monotonic()
                if left <= 0.05:
                    timed_out = True
                    rec["err"] = "超时（整批上限），已快速止损"
                    rec["timeout"] = True
                    return rec
                per = max(0.2, min(float(timeout_s or 20), left))
                t0 = time.monotonic()
                try:
                    r, _used_legacy = await asyncio.wait_for(
                        _tls_native.request_with_fallback(
                            ctx, m, u, headers=send,
                            content=body.encode() if body else None,
                            follow_redirects=follow_redirects, timeout=per),
                        timeout=per)
                except (asyncio.TimeoutError, TimeoutError):
                    timed_out = True
                    rec["ms"] = int((time.monotonic() - t0) * 1000)
                    rec["err"] = "超时（单请求/整批上限），已快速止损"
                    rec["timeout"] = True
                    return rec
                rec["tls"] = "legacy" if _used_legacy else ""
                text = str(getattr(r, "text", "") or "")
                status = int(getattr(r, "status_code", 0) or 0)
                rurl = str(getattr(r, "url", "") or u)
                hdr = getattr(r, "headers", {}) or {}
                ctype = str(hdr.get("content-type") or "").lower()
                title = ""
                with contextlib.suppress(Exception):
                    import re as _re

                    mm = _re.search(r"<title[^>]*>(.*?)</title>", text, _re.I | _re.S)
                    if mm:
                        title = _re.sub(r"\s+", " ", mm.group(1)).strip()[:80]
                rec.update({"status": status, "size": len(text),
                            "ms": int((time.monotonic() - t0) * 1000),
                            "title": title, "loc": str(hdr.get("location") or "")[:80]})
                if status < 400 and ("html" in ctype or "<form" in text or "<script" in text):
                    with contextlib.suppress(Exception):
                        surf = _surface_mod.surface(text, rurl)
                        rec["surf"] = surf or {}
                        assets = _surface_assets(rec["surf"])
                        if assets:
                            await ctx.store.insert_assets(ctx.task_id, assets[:24], ctx.intent_id)
                with contextlib.suppress(Exception):
                    ep = _surface_mod.host_of(rurl)
                    if ep:
                        await ctx.store.insert_assets(
                            ctx.task_id,
                            [{"type": "endpoint", "value": f"{rurl.split('?', 1)[0]}",
                              "url": rurl.split("?", 1)[0]}], ctx.intent_id)
                sig = _ledger_mod.make_sig(m, u, body, session=session_fp)
                with contextlib.suppress(Exception):
                    ex_id = await ctx.store.add_exchange(
                        task_id=ctx.task_id, intent_id=int(ctx.intent_id or 0), method=m,
                        url=rurl, status=status, req_body=body or "", resp_body=text,
                        request_sig=sig)
                    led.put(sig, exchange_id=ex_id, status=status,
                            summary=f"HTTP {status} · {len(text)}B · {title}"[:400],
                            size=len(text), ms=rec["ms"])
                    led.note_real()
            except EgressDenied as exc:
                rec["err"] = f"越界（egress:{exc.decision.code}）"
            except ScopeViolation:
                rec["err"] = "越界，跳过"
            except Exception as exc:                                # noqa: BLE001
                rec["err"] = f"{type(exc).__name__}: {str(exc)[:120]}"
            return rec

    rows = list(await asyncio.gather(*[_row(u) for u in todo]))
    with contextlib.suppress(Exception):
        await ctx.store.record_tool_run(
            ctx.task_id, ctx.intent_id, "probe_many", True,
            int(sum(r.get("ms", 0) for r in rows)), "allow",
            target=_host_of(todo[0]),)

    head = (f"批量探测 {len(rows)} 条（{m}，并发 {min(6, len(rows))}）"
            + (f"另有 {len(skip)} 条同签名近期已探测，已跳过" if skip else ""))
    lines = [head + "："]
    # 这些 `- URL → 状态 · 长度B` 行同时是负证据分类器（source_negative_gates）的输入格式。
    for r in rows:
        if r.get("err"):
            lines.append(f"- {r['url']} → {r['err']}")
        else:
            tail = r.get("title") or (f"-> {r['loc']}" if r.get("loc") else "")
            lines.append(f"- {r['url']} → {r['status']} · {r['size']}B · {tail[:60]}")
    lines.append("#  状态  长度    耗时   路径 -> 标题/跳转")
    for i, r in enumerate(rows, 1):
        if r.get("err"):
            lines.append(f"{i:<2} ERR   {'-':<6} {'-':<6} {r['url']} -> {r['err']}")
        else:
            size = f"{r['size']}B" if r["size"] < 1024 else f"{r['size'] / 1024:.1f}KB"
            note = r.get("title") or (f"-> {r['loc']}" if r.get("loc") else "")
            lines.append(f"{i:<2} {r['status']:<5} {size:<7} {r['ms']:>4}ms "
                         f"{r['url'][:90]} -> {note[:50]}")

    groups: dict[tuple, list[int]] = {}
    for i, r in enumerate(rows, 1):
        if r.get("err"):
            continue
        groups.setdefault(_bucket(r), []).append(i)
    if groups:
        parts = []
        for key, idxs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            status, kb, label = key
            parts.append(f"{status}·~{kb * 512}B·{label or '-'} ×{len(idxs)}"
                         f"（#{','.join(map(str, idxs[:8]))}）")
        lines.append("\n分组（同组 = 状态+长度量级+标题一致）：" + "；".join(parts[:8]))
        out_i = [i for _key, idxs in groups.items() if len(idxs) == 1 for i in idxs]
        if out_i and len(groups) > 1:
            lines.append("离群（各自独占一组，值得先看这几行）：#" + ",".join(map(str, out_i[:10])))

    surf_lines: list[str] = []
    tips: list[str] = []
    for r in rows:
        surf = r.get("surf") or {}
        if not surf:
            continue
        label = _surface_mod.surface_text(surf)
        surf_lines.append(f"{r['url']} -> " + label.replace("[可交互面]\n", ""))
        with contextlib.suppress(Exception):
            tips += _surface_mod.surface_tips(surf)
    if surf_lines:
        lines.append(f"\n可交互面（本批 {len(surf_lines)} 条页面抽到，可直接 http_scan 打参数）：")
        lines.extend("  " + x for x in surf_lines[:12])
    if tips:
        lines.append("\n[可用能力] " + "；".join(dict.fromkeys(tips))[:600])
    if timed_out:
        lines.append("\n提示：已有请求超时/到批次上限，已快速止损；超时行不代表响应一致。")
    if any(r.get("tls") == "legacy" for r in rows):
        lines.append("\n[TLS 兼容传输] 部分/全部条目命中 legacy renegotiation：已由工具层自动用原生 "
                     "`OP_LEGACY_SERVER_CONNECT` 握手完成（证书策略沿用本题设置），"
                     "后续该 host 的请求会自动复用。")
    lines.append("\n提示：要正文用 http_request(force=True) 或 traffic_get；"
                 "要对某条做参数级探测用 http_scan。")
    return "\n".join(lines)
