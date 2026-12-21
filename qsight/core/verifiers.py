"""类别化验证 oracle（docs/266）——独立验证，不把状态码差异直接当影响。

工具返回结构化 verdict/evidence；验证成功（reproduced）时经统一桥
（proof_gate.promote_finding_from_verification）附带 exchange 证据引用、走 proof gate、
store.verify_finding + ProofObject 升级 linked finding；不满足则记录 proof gap。
（docs/359 P0-2：验证成功不能停留在 candidate。）
"""

from __future__ import annotations

import contextlib
import json
import statistics
from typing import Any
from urllib.parse import quote

from pydantic import BaseModel, Field

from qsight.core import oast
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
        return int(await ctx.store.add_exchange(
            task_id=ctx.task_id, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
            method=payload.get("method") or "GET", url=payload.get("url") or "",
            status=int(payload.get("status") or 0),
            req_body=str(payload.get("req_body") or ""),
            resp_body=str(payload.get("resp_body") or ""),
            req_headers=str(payload.get("req_headers") or ""),
            resp_headers=str(payload.get("resp_headers") or "")))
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
        if len(path) >= 2 and path != "/" and path not in paths:
            paths.append(path)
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
        hit = any(u in blob for u in norm_urls)
        if not hit:
            hit = any(p in blob for p in paths)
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
        retests=list(retests or []), extra=extra or {})
    if candidates and not wb.get("candidate_ids"):
        wb["candidate_ids"] = candidates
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
                "UPDATE findings SET traffic_refs=?, updated_at=datetime('now')"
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
            "UPDATE findings SET evidence=?, updated_at=datetime('now') WHERE task_id=? AND id=?",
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
    hits = oast.hits_of(token)
    need = max(1, int(min_hits or 1))
    ok = len(hits) >= need
    if not ok:
        return json.dumps({"kind": "ssrf/oast", "verdict": "unknown",
                           "token": token, "hits": len(hits), "sample": hits[:5],
                           "writeback": None, "exchange_refs": [],
                           "note": "没有观察到回连：确认目标可达性/回连地址/协议，或改用带内 oracle"},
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


async def verify_http(ctx: Any, url: str = "", method: str = "GET",
                      headers: dict[str, str] | None = None, body: str = "",
                      json_body: str = "", expect_status: int = 0, expect_contains: str = "",
                      expect_not_contains: str = "", expect_json: str = "",
                      repeat: int = 1, timeout_s: float = 25.0,
                      finding_id: int = 0) -> str:
    jb = _jsonish(json_body) if json_body else None
    ej = _jsonish(expect_json) if expect_json else None
    reps = max(1, min(5, int(repeat or 1)))
    has_expect = bool(expect_status or expect_contains or expect_not_contains or expect_json)
    has_content_expect = bool(expect_contains or expect_not_contains or expect_json)
    results: list[dict[str, Any]] = []
    texts: list[str] = []
    response_meta: list[tuple[int, int, str, dict[str, Any]]] = []
    ok_all = has_expect
    for _ in range(reps):
        r = await _http_full(ctx, method, url, headers=headers or {}, body=body,
                             json_body=jb, timeout=float(timeout_s or 25))
        if not r.get("ok"):
            results.append({"ok": False, "error": r.get("error")})
            ok_all = False
            continue
        text = str(r.get("text") or "")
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
    return json.dumps({"kind": "http", "verdict": "reproduced" if ok_all else "unknown",
                       "url": url, "repeats": reps, "results": results,
                       "writeback": writeback, "exchange_refs": exchange_refs,
                       "note": ("命中期望判据，已附 exchange 证据并尝试经 proof gate 升级 "
                                "linked finding；writeback.gate 为 verified 或 gap"
                                if ok_all else
                                "未命中/缺少期望判据；没有 reproduced 结论")},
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


__all__ = ["VerifySSRFArgs", "verify_ssrf", "VerifyHTTPArgs", "verify_http",
           "VerifyBusinessArgs", "verify_business", "VerifyTimingArgs", "verify_timing",
           "VerifySqliArgs", "verify_sqli",
           "VerifyEvmArgs", "verify_evm"]
