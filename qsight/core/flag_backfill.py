"""accepted-flag → finding/proof backfill (docs/350 §6.3).

When the platform accepts a submitted flag (``submit_flag`` returns
accepted/correct), the task has a **verified outcome** but historically had no
finding/proof explaining it: 20 solved tasks produced only 2 verified
findings.  This module records the accepted flag as a dedicated, verified
task-outcome finding:

* the accepted platform response is persisted in an ``activity`` row and used
  as the evidence quote; the originating exchange(s) that contained the flag
  are linked as extra evidence refs when available;
* the finding is written with ``proof_level=3`` / ``proof_basis=executed-live``
  and a sealed Proof Object 2.0 certificate whose oracle is the platform
  submit verdict;
* the task-scoped outcome record ``task.flag_outcome.<task_id>`` links the
  accepted flag to the finding/proof, and when progress is met the same
  finding/proof are cited when marking the task goals proven.

Boundary (no overclaim): the certificate asserts only "the platform accepted
this flag / task outcome verified".  It does **not** assert a vulnerability
exploit chain or an impact; ``impact_state`` stays ``suspected``.  Assessment
mode tasks are not flag tasks, so nothing is backfilled for them.

All entry points are idempotent and fail-soft; callers may wrap them in
``contextlib.suppress``.  This module never raises for a rejected flag or an
assessment task — it returns a ``skipped`` reason instead.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping

from qsight.core import state_keys as _sk

#: severity of the task-outcome finding (important result, not a vuln claim).
SEVERITY = "high"
#: proof strength: real executed result with an authoritative platform oracle.
PROOF_LEVEL = 3
PROOF_BASIS = "executed-live"
SOURCE = "flag_accepted_backfill"

_MARKER_VERSION = "v1"
_MARKER_RE = re.compile(r"<!-- qsight:flag-backfill:v1:([0-9a-f]{16}) -->")

#: flag candidate statuses that mean "the platform accepted this flag"
#: (same vocabulary as eval_ops.ACCEPTED_FLAG_STATUSES).
ACCEPTED_CANDIDATE_STATUSES = frozenset(
    {"correct", "synced", "accepted", "already_correct"})

_ACCEPT_WORDS = frozenset(
    {"correct", "accepted", "accept", "ok", "success", "succeeded", "passed",
     "already_correct", "duplicate", "synced", "yes", "true", "1"})
_REJECT_WORDS = frozenset(
    {"rejected", "reject", "incorrect", "wrong", "failed", "fail", "error",
     "invalid", "denied", "no", "false", "0"})

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def flag_fingerprint(value: Any) -> str:
    """Stable short fingerprint of a flag value (never the value itself)."""
    return hashlib.sha256(str(value or "").strip().encode("utf-8")).hexdigest()[:16]


def finding_marker(value: Any) -> str:
    """Hidden marker that makes the backfilled finding idempotent."""
    return f"<!-- qsight:flag-backfill:{_MARKER_VERSION}:{flag_fingerprint(value)} -->"


def finding_title(code: str = "", task_id: str = "", fingerprint: str = "") -> str:
    """Title for the task-outcome finding (explicitly a flag result)."""
    base = f"平台已接受 flag（任务结果已验证）：{code or task_id or 'unknown'}"
    return f"{base}（{fingerprint[:8]}）" if fingerprint else base


def acceptance_signal(response: Any) -> bool | None:
    """Read an accepted/rejected signal from a platform response mapping.

    Returns ``True`` / ``False`` when the response states a verdict, ``None``
    when it carries no verdict (e.g. a duplicate-only response).  Never guesses
    from an ``error`` field: ``duplicate`` responses include an error message
    but are still accepted by the submitter.
    """
    if isinstance(response, (bytes, bytearray)):
        with contextlib.suppress(Exception):
            response = response.decode("utf-8")
    if isinstance(response, str):
        with contextlib.suppress(Exception):
            parsed = json.loads(response)
            if isinstance(parsed, Mapping):
                response = parsed
    if not isinstance(response, Mapping):
        return None
    for key in ("correct", "is_correct", "accepted", "ok", "success", "passed"):
        if key not in response:
            continue
        value = response.get(key)
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            low = value.strip().lower()
            if low in _ACCEPT_WORDS:
                return True
            if low in _REJECT_WORDS:
                return False
    for key in ("status", "result", "verdict"):
        low = str(response.get(key) or "").strip().lower()
        if low in _ACCEPT_WORDS:
            return True
        if low in _REJECT_WORDS:
            return False
    return None


def accepted_from_response(response: Any, *, accepted: bool | None = None) -> bool:
    """Whether a submission should be treated as platform-accepted.

    An explicit rejection in the response always wins; the caller's
    ``accepted`` flag (e.g. ``SubmitResult.ok``) covers responses that carry
    no verdict such as the duplicate/already-correct branch.
    """
    signal = acceptance_signal(response)
    if signal is False:
        return False
    if accepted is not None:
        return bool(accepted)
    return signal is True


def _response_text(response: Any) -> str:
    if response is None:
        return ""
    if isinstance(response, str):
        return response.strip()[:2000]
    try:
        if isinstance(response, Mapping):
            text = json.dumps(dict(response), ensure_ascii=False, sort_keys=True, default=str)
        else:
            text = json.dumps(response, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        text = str(response)
    return text.strip()[:2000]


def _response_int(response: Any, *keys: str) -> int | None:
    if not isinstance(response, Mapping):
        return None
    for key in keys:
        if key not in response or response.get(key) is None:
            continue
        try:
            return int(response[key])
        except (TypeError, ValueError):
            continue
    return None


def _metrics_line(*, awarded: int, cumulative: int, correct_count: int | None,
                  total_count: int | None, duplicate: bool) -> str:
    cc = "?" if correct_count is None else str(int(correct_count))
    tt = "?" if total_count is None else str(int(total_count))
    return (
        f"accepted=true; awarded={int(awarded or 0)}; cumulative={int(cumulative or 0)};"
        f" correct_flag_count={cc}; total_flag_count={tt};"
        f" duplicate={'true' if duplicate else 'false'}"
    )


async def _task_info(store: Any, task_id: str) -> dict[str, Any]:
    task: Any = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
    return dict(task) if isinstance(task, Mapping) else {}


async def is_assessment_task(store: Any, task_id: str) -> bool:
    """True for assessment-mode tasks (they have no accepted-flag outcome)."""
    task = await _task_info(store, task_id)
    mode = str(task.get("mode") or "").strip().lower()
    # An explicit flag/bench task is never an assessment task, even if its
    # challenge description happens to mention "漏洞评估".
    if mode == "flag":
        return False
    if mode == "assessment":
        return True
    with contextlib.suppress(Exception):
        from qsight.core.engagement import is_assessment_task as _eng_is_assessment

        return bool(_eng_is_assessment(task))
    text = " ".join(str(task.get(k) or "") for k in ("title", "goal"))
    return any(x in text for x in (
        "漏洞评估", "所有可复现漏洞", "全面漏洞评估", "确认目标范围内所有可复现"))


# --------------------------------------------------------------------------- #
# Evidence lookup / activity record
# --------------------------------------------------------------------------- #
async def _originating_exchanges(store: Any, task_id: str, flag: str,
                                 *, limit: int = 3) -> list[dict[str, Any]]:
    """Exchanges whose request/response/url actually contained the flag."""
    rows: Any = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, method, url, status, resp_body, req_body, req_headers"
            " FROM exchanges WHERE task_id=?"
            " AND (instr(COALESCE(resp_body,''), ?) > 0"
            " OR instr(COALESCE(req_body,''), ?) > 0"
            " OR instr(COALESCE(url,''), ?) > 0)"
            " ORDER BY id DESC LIMIT ?",
            (task_id, flag, flag, flag, max(1, int(limit))))
    return [dict(r) for r in rows or []]


def _acceptance_title(code: str, fingerprint: str) -> str:
    return f"flag 回填：平台已接受 flag（{code or 'task'} / {fingerprint[:8]}）"


def _activity_body(*, task_id: str, flag: str, code: str, fingerprint: str,
                   accept_line: str, response_text: str, note: str,
                   source: str) -> str:
    lines = [
        "accepted flag backfill record（平台判对回填）",
        f"task_id: {task_id}",
        f"flag: {flag}",
        f"flag_fingerprint: {fingerprint}",
        f"code: {code or '-'}",
        f"source: {source}",
        accept_line,
    ]
    if note:
        lines.append(f"note: {note}")
    if response_text:
        lines.append(f"平台响应原文：{response_text}")
    else:
        lines.append("平台响应原文：（未提供；accepted 由提交结果确认）")
    return "\n".join(lines)


async def _find_activity(store: Any, task_id: str, title: str) -> dict[str, Any] | None:
    row = None
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id, title, body FROM activity WHERE task_id=? AND title=?"
            " ORDER BY id DESC LIMIT 1", (task_id, title))
    return dict(row) if row else None


async def _ensure_acceptance_activity(store: Any, *, task_id: str, intent_id: int,
                                      code: str, flag: str, fingerprint: str,
                                      accept_line: str, response_text: str,
                                      note: str, source: str) -> tuple[int, str]:
    """Create (or reuse) the authoritative acceptance activity; return (id, body)."""
    title = _acceptance_title(code, fingerprint)
    lock = getattr(store, "_write_lock", None)
    db = getattr(store, "db", None)

    async def _find() -> dict[str, Any] | None:
        row = await store._fetchone(
            "SELECT id, body FROM activity WHERE task_id=? AND title=?"
            " ORDER BY id DESC LIMIT 1", (task_id, title))
        return dict(row) if row else None

    if lock is not None and db is not None:
        # Serialise check+insert so two concurrent backfills do not duplicate.
        async with lock:
            row = await _find()
            if row is not None:
                return int(row["id"]), str(row.get("body") or "")
            body = _activity_body(
                task_id=task_id, flag=flag, code=code, fingerprint=fingerprint,
                accept_line=accept_line, response_text=response_text,
                note=note, source=source)
            cur = await db.execute(
                "INSERT INTO activity(task_id,seq,intent_id,worker,kind,title,body,created_at)"
                " VALUES(?, (SELECT COALESCE(MAX(seq),0)+1 FROM activity WHERE task_id=?),"
                " ?,?,?,?,?,?)",
                (task_id, task_id, int(intent_id or 0), "flag_backfill", "system",
                 title, body, _utc_now()))
            await db.commit()
            aid = int(cur.lastrowid or 0)
        if aid:
            with contextlib.suppress(Exception):
                hook = getattr(store, "on_activity", None)
                if hook is not None:
                    await hook({"task_id": task_id, "id": aid, "intent_id": int(intent_id or 0),
                                "worker": "flag_backfill", "kind": "system",
                                "title": title, "body": body, "created_at": _utc_now()})
            return aid, body
        return 0, body

    row = None
    with contextlib.suppress(Exception):
        row = await _find()
    if row is not None:
        return int(row["id"]), str(row.get("body") or "")
    body = _activity_body(
        task_id=task_id, flag=flag, code=code, fingerprint=fingerprint,
        accept_line=accept_line, response_text=response_text,
        note=note, source=source)
    with contextlib.suppress(Exception):
        await store.add_activity(task_id, int(intent_id or 0), 0, "flag_backfill",
                                 title, body, kind="system")
    with contextlib.suppress(Exception):
        row = await _find()
    if row is not None:
        return int(row["id"]), str(row.get("body") or body)
    return 0, body


def _pick_quote(activity_body: str, response_text: str, accept_line: str) -> str:
    """Pick a verbatim quote that exists in the referenced activity body."""
    body = str(activity_body or "")
    for candidate in (response_text[:600], accept_line):
        text = str(candidate or "").strip()
        if len(text) >= 4 and text in body:
            return text
    head = body[:400].strip()
    return head if len(head) >= 4 else ""


# --------------------------------------------------------------------------- #
# Finding lookup / writes
# --------------------------------------------------------------------------- #
def _looks_like_flag_outcome(row: Mapping[str, Any], flag: str) -> bool:
    """True for an existing finding that already claims the flag outcome.

    Only such rows are adopted/updated; an unrelated vulnerability finding that
    happens to mention the flag is never upgraded to verified (no overclaim).
    """
    title = str(row.get("title") or "")
    evidence = str(row.get("evidence") or "")
    report = str(row.get("report") or "")
    blob = f"{title}\n{evidence}\n{report}"
    if flag not in blob:
        return False
    title_low = title.lower()
    title_is_outcome = any(x in title_low for x in (
        "flag", "目标物", "accepted", "平台已接受", "任务结果", "task outcome"))
    if not title_is_outcome:
        return False
    blob_low = blob.lower()
    return any(x in blob_low for x in (
        "平台", "accepted", "correct", "目标物", "已被平台确认", "submit"))


async def _find_existing_finding(store: Any, task_id: str, flag: str,
                                 marker: str) -> tuple[dict[str, Any] | None, bool]:
    """Return (finding, marked).  Prefer our marker, then a flag-outcome row."""
    row = None
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT * FROM findings WHERE task_id=?"
            " AND instr(COALESCE(evidence,''), ?) > 0"
            " AND COALESCE(status,'') <> 'merged' ORDER BY id LIMIT 1",
            (task_id, marker))
    if row:
        return dict(row), True
    rows: Any = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT * FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged'"
            " AND (instr(COALESCE(evidence,''), ?) > 0"
            " OR instr(COALESCE(title,''), ?) > 0"
            " OR instr(COALESCE(report,''), ?) > 0) ORDER BY id",
            (task_id, flag, flag, flag))
    for r in rows or []:
        item = dict(r)
        if marker in str(item.get("evidence") or ""):
            return item, True
        if _looks_like_flag_outcome(item, flag):
            # A verified row we did not create already has its own proof; do
            # not rewrite it — a dedicated task-outcome finding is created.
            state = str(item.get("verify_state") or "").strip().lower()
            if state == "verified":
                continue
            return item, False
    return None, False


def _merge_int_refs(raw: Any, extra: list[int]) -> list[int]:
    out: list[int] = []
    values = raw
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            values = json.loads(raw or "[]")
    for source in (values if isinstance(values, (list, tuple)) else [], extra):
        for item in source:
            try:
                eid = int(item)
            except (TypeError, ValueError):
                continue
            if eid > 0 and eid not in out:
                out.append(eid)
    return out[:60]


def _merge_evidence(old: Any, new: str, marker: str, proof_id: str) -> str:
    old_s = str(old or "").strip()
    if not old_s:
        return new[:40000]
    if marker not in old_s:
        return (old_s + "\n---\n" + new)[:40000]
    if proof_id and f"proof_id={proof_id}" in old_s:
        return old_s
    return (old_s + "\n---\n" + new)[:40000]


def _evidence_text(*, marker: str, flag: str, code: str, task_id: str,
                   fingerprint: str, accept_line: str, response_text: str,
                   note: str, refs: list[str], act_id: int, source: str,
                   proof_id: str = "", proof_digest: str = "") -> str:
    lines = [
        marker,
        f"平台已接受 flag（任务结果已验证）：{flag}",
        f"题号：{code or '?'}；任务：{task_id}；flag 指纹：{fingerprint}",
        "结论：平台 submit 判定该 flag 正确（accepted/correct），目标物已交付；"
        "本条只证明任务结果，不声明具体漏洞利用链或影响等级。",
        f"提交指标：{accept_line}",
    ]
    if note:
        lines.append(f"提交说明：{note}")
    if response_text:
        lines.append(f"平台响应原文：{response_text}")
    lines.append("证据引用：" + "；".join(refs))
    if act_id:
        lines.append(f"接受记录：activity:{act_id}")
    if proof_id:
        lines.append(f"证明证书：proof_id={proof_id} proof_digest={proof_digest}")
    lines.append(f"回填来源：{source}")
    return "\n".join(lines)[:40000]


def _report_text(*, code: str, task_id: str, fingerprint: str, progress: str,
                 finding_id: int, act_id: int, ex_ids: list[int],
                 proof_id: str, proof_digest: str, awarded: int,
                 cumulative: int) -> str:
    refs = [f"activity:{act_id}"] + [f"exchange:{eid}" for eid in ex_ids]
    proof_line = (f"证明证书：proof_id={proof_id}，digest={proof_digest}。"
                  if proof_id else "证明证书：未落库，需补证。")
    return (
        f"平台已接受 flag（题号 {code or '?'}，任务 {task_id}，flag 指纹 {fingerprint}）："
        f"提交结果 accepted=true，awarded={int(awarded or 0)}，cumulative={int(cumulative or 0)}，"
        f"当前进度 {progress or '?'}。\n"
        f"已验证结果：finding #{finding_id} 由平台 submit 判定支撑（oracle=平台判对）；"
        f"证据引用：{'；'.join(refs)}。{proof_line}\n"
        "范围声明：本结论只证明目标物提交成功并被平台判对，不等同于具体漏洞利用链或影响等级证明。"
    )[:4000]


async def _insert_finding(store: Any, *, task_id: str, intent_id: int, title: str,
                          severity: str, evidence: str, traffic_refs: list[int],
                          repro: str, report: str, proof_level: int,
                          proof_basis: str, evidence_quotes: str,
                          verify_note: str, impact_state: str, ts: str) -> int:
    async with store._write_lock:
        cur = await store.db.execute(
            "INSERT INTO findings(task_id,intent_id,title,severity,evidence,traffic_refs,"
            "repro,report,proof_level,proof_basis,evidence_quotes,counterevidence,"
            "verify_state,verified_by,verify_note,impact_state,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (task_id, int(intent_id or 0), title, severity, evidence,
             json.dumps(traffic_refs), repro, report, int(proof_level),
             proof_basis, evidence_quotes, "", "verified", -1, verify_note[:1000],
             impact_state, ts, ts))
        fid = int(cur.lastrowid or 0)
        await store.db.commit()
    return fid


async def _update_finding(store: Any, task_id: str, finding_id: int, *,
                          title: str, evidence: str, traffic_refs: list[int],
                          repro: str, report: str, proof_level: int,
                          proof_basis: str, evidence_quotes: str,
                          verify_note: str, impact_state: str, ts: str) -> None:
    await store._exec(
        "UPDATE findings SET title=?, evidence=?, traffic_refs=?, repro=?, report=?,"
        " proof_level=?, proof_basis=?, evidence_quotes=?, verify_state='verified',"
        " verified_by=-1, verify_note=?, impact_state=?, updated_at=?"
        " WHERE task_id=? AND id=?",
        (title, evidence[:80000], json.dumps(traffic_refs), repro, report[:8000],
         int(proof_level), proof_basis[:80], evidence_quotes[:4000], verify_note[:1000],
         impact_state, ts, task_id, int(finding_id)))


async def _ensure_finding_node(store: Any, *, task_id: str, intent_id: int,
                               finding_id: int, title: str, evidence: str,
                               severity: str, fingerprint: str,
                               existing: dict[str, Any] | None) -> int:
    """Keep the exploration_node copy (if any) in sync with the finding."""
    nid = 0
    if existing is not None and int(existing.get("id") or 0) == int(finding_id):
        row = None
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='finding'"
                " AND payload LIKE ? ORDER BY id DESC LIMIT 1",
                (task_id, f'%"finding_id":{int(finding_id)}%'))
        if row:
            nid = int(row["id"])
        if nid and existing.get("evidence") and str(existing.get("evidence")) != evidence:
            with contextlib.suppress(Exception):
                await store.update_node(
                    nid, detail=evidence, summary=title,
                    payload={"severity": severity, "finding_id": int(finding_id),
                             "source": SOURCE, "flag_fingerprint": fingerprint})
            return nid
    if nid:
        return nid
    with contextlib.suppress(Exception):
        nid = await store.add_node(
            task_id, "finding", title, detail=evidence,
            payload={"severity": severity, "finding_id": int(finding_id),
                     "source": SOURCE, "flag_fingerprint": fingerprint},
            state="open", worker="flag_backfill")
        if nid and int(intent_id or 0):
            await store.add_edge(task_id, int(intent_id or 0), nid, "proves")
    return nid


async def _build_and_store_proof(store: Any, *, task_id: str, finding_id: int,
                                 flag: str, code: str, fingerprint: str,
                                 intent_id: int, quote: str, accept_line: str,
                                 response_text: str, note: str,
                                 evidence_refs: list[str], act_id: int,
                                 ex_ids: list[int], exchanges: list[dict[str, Any]],
                                 task: dict[str, Any], awarded: int, cumulative: int,
                                 correct_count: int | None, total_count: int | None,
                                 duplicate: bool) -> Any:
    """Build + persist the Proof Object 2.0 certificate for the accepted flag."""
    from qsight.core import proof_object as _po

    scope = ""
    for ex in exchanges:
        url = str(ex.get("url") or "").strip()
        if url:
            scope = url[:512]
            break
    if not scope:
        raw_scope = task.get("scope")
        if isinstance(raw_scope, str):
            with contextlib.suppress(Exception):
                raw_scope = json.loads(raw_scope)
        if isinstance(raw_scope, (list, tuple)):
            for item in raw_scope:
                if str(item or "").strip():
                    scope = str(item).strip()[:512]
                    break
    if not scope:
        scope = f"task:{task_id}"

    minimal = f"submit_flag(code='{code}', flag='{flag}')"
    if exchanges:
        ex = exchanges[0]
        minimal += (f"；取到该值的目标请求：{str(ex.get('method') or 'GET').upper()}"
                    f" {str(ex.get('url') or '').strip()}")
    cc = "?" if correct_count is None else str(int(correct_count))
    tt = "?" if total_count is None else str(int(total_count))
    positive = (
        f"平台 submit 响应判定接受：{accept_line[:500]}；"
        f"awarded={int(awarded or 0)}，correct_flag_count={cc}/{tt}"
        + (f"；{note}" if note else "")
    )
    negative = (
        "对照：只有平台判对（accepted/correct，或 duplicate=已正确提交）才触发回填；"
        "correct=false/error 的提交不会创建或升级 finding。"
        "本次接受的依据是平台响应/提交结果；证书不声明具体漏洞利用链或影响。"
    )
    oracle = (
        "平台 submit 判定（correct/accepted/duplicate already-correct）为最终真值；"
        "flag_candidates 状态（若已登记）与平台响应一致"
    )
    proof_id = "po_flag_" + hashlib.sha256(
        f"{task_id}|{flag}".encode("utf-8")).hexdigest()[:24]
    proof = _po.build_proof_object(
        claim=(
            f"平台已接受 flag（题号 {code or task_id}）：任务目标物已交付并经平台判对"
            "（仅声明任务结果，不声明具体漏洞利用链或影响）"
        ),
        scope_asset=scope,
        minimal_request=minimal[:4000],
        positive_control=positive[:4000],
        negative_control=negative,
        oracle=oracle,
        counterevidence="",
        proof_level=PROOF_LEVEL,
        proof_basis=PROOF_BASIS,
        evidence_refs=evidence_refs,
        quotes=[quote, accept_line],
        retests=[
            "平台判对后重复提交返回 duplicate/already-correct，同样视为已接受"
        ] if duplicate else [],
        assumptions=[
            "平台 submit 判定是目标物正确性的最终真值",
            "本证书只证明任务结果（flag 被平台接受），不等同于漏洞利用链或影响证明",
        ],
        expires_if=[
            "平台判定被撤销或题目重置",
            "flag 提交被平台改判为错误",
        ],
        verifier="platform:flag_submit",
        created_by="flag_backfill",
        proof_id=proof_id,
        task_id=task_id,
        finding_id=int(finding_id),
        extra={
            "source": SOURCE,
            "code": code,
            "flag_fingerprint": fingerprint,
            "accepted_activity_id": int(act_id),
            "exchange_ids": list(ex_ids),
            "awarded": int(awarded or 0),
            "cumulative": int(cumulative or 0),
            "correct_flag_count": correct_count,
            "total_flag_count": total_count,
            "duplicate": bool(duplicate),
        },
    )
    return await _po.store_proof(
        store, task_id, proof, require_verified=True,
        actor="flag_backfill", intent_id=int(intent_id or 0))


# --------------------------------------------------------------------------- #
# Task outcome link
# --------------------------------------------------------------------------- #
async def _current_progress(store: Any, task_id: str) -> str:
    value = ""
    with contextlib.suppress(Exception):
        value = str(await store.get_setting(
            _sk.task_key("bench_flags", task_id), "") or "")
    return value


async def _compute_progress(store: Any, task_id: str, correct_count: int | None,
                            total_count: int | None) -> tuple[str, bool]:
    """Merge accepted counts into the monotonic progress and return (progress, met)."""
    try:
        from qsight.core.objective import merge_progress, met, parse_progress
    except Exception:
        return await _current_progress(store, task_id), False
    prev = await _current_progress(store, task_id)
    pc, pt = parse_progress(prev)
    if correct_count is None and total_count is None:
        return prev, met(prev)
    progress = merge_progress(prev, int(correct_count or 0), int(total_count or 0))
    if progress != prev:
        with contextlib.suppress(Exception):
            await store.set_setting(_sk.task_key("bench_flags", task_id), progress)
    return progress, met(progress)


async def _link_outcome(store: Any, task_id: str, *, flag: str, code: str,
                        finding_id: int, proof_id: str, proof_digest: str,
                        act_id: int, awarded: int, cumulative: int,
                        correct_count: int | None, total_count: int | None,
                        source: str) -> dict[str, Any]:
    """Write task.flag_outcome.<task_id> linking the accepted flag to its proof.

    When the flag progress is met, the same finding/proof are cited when
    marking the task goals proven (system maintenance path, idempotent).
    """
    fingerprint = flag_fingerprint(flag)
    progress, is_met = await _compute_progress(
        store, task_id, correct_count, total_count)
    key = _sk.task_key("flag_outcome", task_id)
    prev: Any = {}
    with contextlib.suppress(Exception):
        prev = await store.get_setting(key, {}) or {}
    if not isinstance(prev, dict):
        prev = {}
    entry = {
        "flag_fingerprint": fingerprint,
        "code": code,
        "finding_id": int(finding_id or 0),
        "proof_id": proof_id,
        "proof_digest": proof_digest,
        "accepted_activity_id": int(act_id or 0),
        "awarded": int(awarded or 0),
        "cumulative": int(cumulative or 0),
        "correct_flag_count": correct_count,
        "total_flag_count": total_count,
        "progress": progress,
        "met": bool(is_met),
        "updated_at": _utc_now(),
        "source": source,
    }
    flags: list[dict[str, Any]] = []
    for old in prev.get("flags") or []:
        if not isinstance(old, dict):
            continue
        if str(old.get("flag_fingerprint") or "") == fingerprint:
            continue
        flags.append(dict(old))
    flags.append(entry)
    outcome: dict[str, Any] = {
        "accepted": True,
        "status": "solved" if is_met else "accepted",
        "outcome": "solved" if is_met else "accepted_flag",
        "met": bool(is_met),
        "task_id": task_id,
        "code": code,
        "flag_fingerprint": fingerprint,
        "finding_id": int(finding_id or 0),
        "proof_id": proof_id,
        "proof_digest": proof_digest,
        "accepted_activity_id": int(act_id or 0),
        "awarded": int(awarded or 0),
        "cumulative": int(cumulative or 0),
        "correct_flag_count": correct_count,
        "total_flag_count": total_count,
        "progress": progress,
        "flags": flags,
        "finding_ids": [int(f["finding_id"]) for f in flags
                        if int(f.get("finding_id") or 0)],
        "proof_ids": [str(f["proof_id"]) for f in flags if f.get("proof_id")],
        "flag_fingerprints": [str(f["flag_fingerprint"]) for f in flags],
        "source": SOURCE,
        "updated_at": _utc_now(),
    }
    # Link the task outcome to the goals: only when the accepted flag closes
    # the task's flag progress, mirroring objective.on_flag_accepted (system
    # maintenance path).  Never marks goals for a partially accepted task.
    if is_met:
        ev = (
            f"平台已接受 flag 并记分（进度 {progress}）；任务结果 finding #{int(finding_id or 0)}"
            f"（verified+proof_level={PROOF_LEVEL}）；"
            + (f"proof {proof_id}；" if proof_id else "")
            + f"平台响应/提交记录见 activity:{int(act_id or 0)}"
        )
        proven = 0
        with contextlib.suppress(Exception):
            from qsight.core import observed_gate as _og

            proven = int(await _og.system_prove_all_goals(
                store, task_id, ev, source="flag_accepted_backfill") or 0)
        outcome["goals_proven"] = proven
        outcome["goal_evidence"] = ev
    with contextlib.suppress(Exception):
        await store.set_setting(key, outcome)
    # One audit activity linking the task result to the finding/proof.
    act_title = f"flag 回填：任务结果已关联（{code or 'task'} / {fingerprint[:8]}）"
    if await _find_activity(store, task_id, act_title) is None:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "flag_backfill", act_title,
                f"accepted=true；outcome={outcome['outcome']}；finding #{int(finding_id or 0)}；"
                f"proof {proof_id or '-'}；progress {progress or '?'}；"
                f"accepted_activity_id={int(act_id or 0)}",
                kind="system")
    return outcome


# --------------------------------------------------------------------------- #
# Public entry points
# --------------------------------------------------------------------------- #
async def backfill_accepted_flag(
    target: Any = None,
    task_id: str = "",
    flag: str = "",
    *,
    value: str = "",
    ctx: Any = None,
    store: Any = None,
    code: str = "",
    response: Any = None,
    raw: Any = None,
    accepted: bool | None = None,
    ok: bool | None = None,
    awarded: int = 0,
    cumulative: int = 0,
    correct_count: int | None = None,
    total_count: int | None = None,
    note: str = "",
    duplicate: bool = False,
    intent_id: int = 0,
    source: str = "flag_submit",
    link_outcome: bool = True,
) -> dict[str, Any]:
    """Create/update the verified flag-outcome finding + proof for one accepted flag.

    ``target`` may be a ``Store`` or a run context (``ctx`` with ``.store`` /
    ``.task_id`` / ``.intent_id``).  The accepted platform response is passed
    via ``response``/``raw`` (e.g. ``SubmitResult.raw``); an explicit
    ``accepted=True`` is required when the response carries no verdict (the
    duplicate/already-correct branch).

    Returns a JSON-friendly dict; never raises for a rejected flag or an
    assessment task (returns ``skipped``).
    """
    if ctx is not None:
        target = ctx
    if target is not None and getattr(target, "store", None) is not None:
        store = store or getattr(target, "store")
        task_id = task_id or str(getattr(target, "task_id", "") or "")
        intent_id = intent_id or int(getattr(target, "intent_id", 0) or 0)
    elif target is not None and store is None:
        store = target
    flag = str(flag or value or "").strip()
    task_id = str(task_id or "").strip()
    code = str(code or "").strip()
    raw_response = response if response is not None else raw
    if ok is not None and accepted is None:
        accepted = bool(ok)

    result: dict[str, Any] = {
        "ok": False, "accepted": False, "skipped": "",
        "finding_id": 0, "proof_id": "", "proof_digest": "",
        "activity_id": 0, "outcome_key": "", "created": False, "updated": False,
        "code": code, "flag_fingerprint": flag_fingerprint(flag), "source": source,
    }
    if store is None or not task_id:
        result["skipped"] = "missing_store_or_task"
        return result
    if not flag:
        result["skipped"] = "missing_flag"
        return result

    # Assessment mode is not a flag task: never backfill a flag outcome there.
    with contextlib.suppress(Exception):
        if await is_assessment_task(store, task_id):
            result["skipped"] = "assessment_mode"
            return result

    if not accepted_from_response(raw_response, accepted=accepted):
        result["skipped"] = "not_accepted"
        return result
    result["accepted"] = True

    resp_map = raw_response if isinstance(raw_response, Mapping) else {}
    if resp_map:
        if not awarded:
            awarded = int(_response_int(resp_map, "awarded", "score") or 0)
        if not cumulative:
            cumulative = int(_response_int(
                resp_map, "cumulative_score", "cumulative") or 0)
        if correct_count is None:
            correct_count = _response_int(
                resp_map, "correct_flag_count", "correct_count")
        if total_count is None:
            total_count = _response_int(
                resp_map, "total_flag_count", "total_count")
        if not duplicate and resp_map.get("duplicate"):
            duplicate = True

    task = await _task_info(store, task_id)
    if not code:
        with contextlib.suppress(Exception):
            code = str(await store.get_setting(
                _sk.task_key("bench_code", task_id), "") or "")
    fingerprint = flag_fingerprint(flag)
    marker = finding_marker(flag)
    task_key = _sk.task_key("flag_outcome", task_id)
    result["outcome_key"] = task_key

    existing, marked = await _find_existing_finding(store, task_id, flag, marker)
    existing_proofs: list[Any] = []
    if existing is not None:
        with contextlib.suppress(Exception):
            from qsight.core import proof_object as _po

            existing_proofs = await _po.list_proofs(
                store, task_id, finding_id=int(existing["id"]), verified_only=True)
    if (existing is not None and marked and existing_proofs
            and str(existing.get("verify_state") or "").lower() == "verified"
            and str(existing.get("evidence_quotes") or "").strip()):
        # Idempotent replay: finding + certificate already exist.  Still make
        # sure the task outcome link/goal evidence exists.
        proof = existing_proofs[-1]
        act = await _find_activity(store, task_id, _acceptance_title(code, fingerprint))
        act_id = int(act["id"]) if act else 0
        outcome: dict[str, Any] = {}
        if link_outcome:
            with contextlib.suppress(Exception):
                outcome = await _link_outcome(
                    store, task_id, flag=flag, code=code,
                    finding_id=int(existing["id"]), proof_id=proof.proof_id,
                    proof_digest=proof.certificate_digest, act_id=act_id,
                    awarded=awarded, cumulative=cumulative,
                    correct_count=correct_count, total_count=total_count,
                    source=source)
        result.update({
            "ok": True, "finding_id": int(existing["id"]),
            "proof_id": proof.proof_id, "proof_digest": proof.certificate_digest,
            "activity_id": act_id, "created": False, "updated": False,
            "skipped": "already_backfilled", "idempotent": True,
            "outcome": outcome,
        })
        return result

    # ---- build the acceptance record (platform response as evidence) ------
    response_text = _response_text(raw_response)
    accept_line = _metrics_line(
        awarded=awarded, cumulative=cumulative, correct_count=correct_count,
        total_count=total_count, duplicate=duplicate)
    act_id, act_body = await _ensure_acceptance_activity(
        store, task_id=task_id, intent_id=intent_id, code=code, flag=flag,
        fingerprint=fingerprint, accept_line=accept_line,
        response_text=response_text, note=note, source=source)
    quote = _pick_quote(act_body, response_text, accept_line)
    if not act_id or not quote:
        result["skipped"] = "no_acceptance_evidence"
        return result
    # Keep both the verbatim platform response and the normalised verdict line
    # in the finding quotes; the Proof Object carries the same two quotes.
    quotes_text = (quote + "\n---\n" + accept_line)[:4000]

    exchanges = await _originating_exchanges(store, task_id, flag)
    ex_ids = [int(ex["id"]) for ex in exchanges if int(ex.get("id") or 0)]
    refs = [f"activity:{int(act_id)}"] + [f"exchange:{eid}" for eid in ex_ids]
    traffic_refs = _merge_int_refs(
        (existing or {}).get("traffic_refs"), ex_ids)
    repro = ""
    if exchanges:
        with contextlib.suppress(Exception):
            from qsight.db.rows import _curl_from_exchange

            repro = "\n\n".join(
                _curl_from_exchange(ex) for ex in exchanges[:2] if ex)
    ts = _utc_now()
    title = finding_title(code, task_id, fingerprint)
    if existing is not None and str(existing.get("title") or "").strip():
        title = str(existing["title"]).strip()
    severity = str((existing or {}).get("severity") or "").strip().lower()
    if _SEVERITY_ORDER.get(severity, -1) < _SEVERITY_ORDER[SEVERITY]:
        severity = SEVERITY
    proof_note = (
        f"system:flag_accepted_backfill；accepted=true；activity:{int(act_id)}；"
        f"code={code or '-'}；flag_fingerprint={fingerprint}"
    )[:1000]
    evidence = _evidence_text(
        marker=marker, flag=flag, code=code, task_id=task_id,
        fingerprint=fingerprint, accept_line=accept_line,
        response_text=response_text, note=note, refs=refs,
        act_id=int(act_id), source=source)
    report = _report_text(
        code=code, task_id=task_id, fingerprint=fingerprint, progress="",
        finding_id=int((existing or {}).get("id") or 0), act_id=int(act_id),
        ex_ids=ex_ids, proof_id="", proof_digest="", awarded=awarded,
        cumulative=cumulative)

    fid = int((existing or {}).get("id") or 0)
    if existing is not None and fid:
        old_evidence = str(existing.get("evidence") or "")
        merged_evidence = _merge_evidence(old_evidence, evidence, marker, "")
        old_report = str(existing.get("report") or "").strip()
        merged_report = old_report or report
        old_repro = str(existing.get("repro") or "")
        await _update_finding(
            store, task_id, fid, title=title, evidence=merged_evidence,
            traffic_refs=traffic_refs, repro=old_repro or repro,
            report=merged_report, proof_level=PROOF_LEVEL,
            proof_basis=PROOF_BASIS, evidence_quotes=quotes_text,
            verify_note=proof_note, impact_state="suspected", ts=ts)
        result["updated"] = True
    else:
        fid = await _insert_finding(
            store, task_id=task_id, intent_id=intent_id, title=title,
            severity=severity, evidence=evidence, traffic_refs=traffic_refs,
            repro=repro, report=report, proof_level=PROOF_LEVEL,
            proof_basis=PROOF_BASIS, evidence_quotes=quotes_text,
            verify_note=proof_note, impact_state="suspected", ts=ts)
        result["created"] = True
    if not fid:
        result["skipped"] = "finding_insert_failed"
        return result

    # ---- proof certificate (preserve the verified-proof policy) -----------
    stored_proof: Any = None
    proof_error = ""
    try:
        stored_proof = await _build_and_store_proof(
            store, task_id=task_id, finding_id=fid, flag=flag, code=code,
            fingerprint=fingerprint, intent_id=intent_id, quote=quote,
            accept_line=accept_line, response_text=response_text, note=note,
            evidence_refs=refs, act_id=int(act_id), ex_ids=ex_ids,
            exchanges=exchanges, task=task, awarded=awarded,
            cumulative=cumulative, correct_count=correct_count,
            total_count=total_count, duplicate=duplicate)
    except Exception as exc:  # noqa: BLE001 - fail-soft; finding still has proof fields
        proof_error = f"{type(exc).__name__}: {exc}"[:300]
    proof_id = str(getattr(stored_proof, "proof_id", "") or "")
    proof_digest = str(getattr(stored_proof, "certificate_digest", "") or "")

    # ---- attach proof identity + task-outcome link to the finding ---------
    if stored_proof is not None:
        finalize_note = (
            f"system:flag_accepted_backfill；accepted=true；activity:{int(act_id)}；"
            f"proof_id={proof_id}；proof_digest={proof_digest}；"
            f"code={code or '-'}；flag_fingerprint={fingerprint}"
        )[:1000]
        proof_citation = _evidence_text(
            marker=marker, flag=flag, code=code, task_id=task_id,
            fingerprint=fingerprint, accept_line=accept_line,
            response_text=response_text, note=note, refs=refs,
            act_id=int(act_id), source=source, proof_id=proof_id,
            proof_digest=proof_digest)
        row = None
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT evidence, report, traffic_refs FROM findings"
                " WHERE task_id=? AND id=?", (task_id, fid))
        row_d = dict(row) if row is not None else {}
        old_ev = str(row_d.get("evidence") or evidence)
        old_rep = str(row_d.get("report") or "")
        old_refs = row_d.get("traffic_refs") if row_d else traffic_refs
        new_ev = _merge_evidence(old_ev, proof_citation, marker, proof_id)
        report_text = _report_text(
            code=code, task_id=task_id, fingerprint=fingerprint, progress="",
            finding_id=fid, act_id=int(act_id), ex_ids=ex_ids,
            proof_id=proof_id, proof_digest=proof_digest,
            awarded=awarded, cumulative=cumulative)
        if not old_rep.strip():
            new_rep = report_text
        elif f"proof_id={proof_id}" not in old_rep:
            new_rep = (old_rep.rstrip() + "\n" + report_text)[:8000]
        else:
            new_rep = old_rep
        with contextlib.suppress(Exception):
            await store._exec(
                "UPDATE findings SET evidence=?, report=?, traffic_refs=?,"
                " verify_note=?, updated_at=? WHERE task_id=? AND id=?",
                (new_ev[:80000], new_rep[:8000],
                 json.dumps(_merge_int_refs(old_refs, ex_ids)),
                 finalize_note, _utc_now(), task_id, fid))
    else:
        if proof_error:
            with contextlib.suppress(Exception):
                await store._exec(
                    "UPDATE findings SET verify_note=?, updated_at=?"
                    " WHERE task_id=? AND id=?",
                    ((proof_note + f"；proof_store_error={proof_error}")[:1000],
                     _utc_now(), task_id, fid))

    # ---- exploration node + task outcome ----------------------------------
    final_evidence = evidence
    with contextlib.suppress(Exception):
        ev_row = await store._fetchone(
            "SELECT evidence FROM findings WHERE task_id=? AND id=?", (task_id, fid))
        if ev_row is not None and str(ev_row["evidence"] or "").strip():
            final_evidence = str(ev_row["evidence"])
    await _ensure_finding_node(
        store, task_id=task_id, intent_id=int(intent_id),
        finding_id=fid, title=title, evidence=final_evidence, severity=severity,
        fingerprint=fingerprint, existing=existing)

    outcome: dict[str, Any] = {}
    if link_outcome:
        with contextlib.suppress(Exception):
            outcome = await _link_outcome(
                store, task_id, flag=flag, code=code, finding_id=fid,
                proof_id=proof_id, proof_digest=proof_digest, act_id=int(act_id),
                awarded=awarded, cumulative=cumulative,
                correct_count=correct_count, total_count=total_count,
                source=source)

    result.update({
        "ok": True, "finding_id": int(fid), "proof_id": proof_id,
        "proof_digest": proof_digest, "activity_id": int(act_id),
        "proof_error": proof_error, "outcome": outcome,
        "evidence_refs": refs, "quote": quote,
    })
    return result


async def backfill_accepted_flags(
    target: Any = None,
    task_id: str = "",
    *,
    limit: int = 200,
    code: str = "",
    source: str = "reconcile_accepted_flags",
) -> dict[str, Any]:
    """Reconcile already-accepted flag candidates into findings/proofs.

    Covers acceptances written outside ``flags.try_submit`` (e.g. the arena
    signalman watcher only sets the candidate status to ``correct``).  Safe and
    idempotent to call on finished/restored tasks; accepted candidates whose
    finding/proof already exist are simply counted as skipped.
    """
    store = target
    if target is not None and getattr(target, "store", None) is not None:
        store = getattr(target, "store")
        task_id = task_id or str(getattr(target, "task_id", "") or "")
    task_id = str(task_id or "").strip()
    out: dict[str, Any] = {
        "ok": True, "scanned": 0, "backfilled": 0, "skipped": 0,
        "created": 0, "updated": 0, "results": [], "errors": [],
    }
    rows: Any = []
    with contextlib.suppress(Exception):
        statuses = sorted(ACCEPTED_CANDIDATE_STATUSES)
        marks = ",".join("?" for _ in statuses)
        sql = (
            "SELECT id, task_id, flag, intent_id, status, note, source FROM flag_candidates"
            " WHERE lower(COALESCE(status,'')) IN (" + marks + ")"
        )
        args: list[Any] = list(statuses)
        if task_id:
            sql += " AND task_id=?"
            args.append(task_id)
        sql += " ORDER BY id LIMIT ?"
        args.append(max(1, int(limit or 200)))
        rows = await store._fetchall(sql, args)
    for row in rows or []:
        item = dict(row)
        out["scanned"] += 1
        tid = str(item.get("task_id") or "")
        flag = str(item.get("flag") or "").strip()
        if not tid or not flag:
            out["skipped"] += 1
            continue
        item_code = code
        if not item_code:
            with contextlib.suppress(Exception):
                item_code = str(await store.get_setting(
                    _sk.task_key("bench_code", tid), "") or "")
        # Stable synthetic response: the candidate row is the accepted outcome
        # recorded by the submit path; keep its note as the platform verdict.
        resp = {
            "correct": True,
            "status": str(item.get("status") or "correct"),
            "source": "flag_candidates",
            "candidate_note": str(item.get("note") or ""),
            "recovered": True,
        }
        try:
            res = await backfill_accepted_flag(
                store, tid, flag, code=item_code, response=resp,
                accepted=True, note=str(item.get("note") or "平台候选状态 accepted/correct"),
                intent_id=int(item.get("intent_id") or 0),
                source=source)
        except Exception as exc:  # noqa: BLE001 - one bad row must not stop the scan
            out["errors"].append(f"candidate#{item.get('id')}: {type(exc).__name__}: {exc}"[:200])
            out["skipped"] += 1
            continue
        if res.get("ok") and not res.get("skipped"):
            out["backfilled"] += 1
            if res.get("created"):
                out["created"] += 1
            if res.get("updated"):
                out["updated"] += 1
        elif res.get("skipped") in {"already_backfilled", "assessment_mode"}:
            out["skipped"] += 1
        else:
            out["skipped"] += 1
            if res.get("skipped") and res.get("skipped") not in {"already_backfilled"}:
                out["errors"].append(
                    f"candidate#{item.get('id')}: {res.get('skipped')}"[:200])
        out["results"].append({
            "candidate_id": int(item.get("id") or 0),
            "task_id": tid,
            "flag_fingerprint": res.get("flag_fingerprint", ""),
            "finding_id": res.get("finding_id", 0),
            "proof_id": res.get("proof_id", ""),
            "skipped": res.get("skipped", ""),
            "created": bool(res.get("created")),
            "updated": bool(res.get("updated")),
        })
    return out


reconcile_accepted_flags = backfill_accepted_flags


__all__ = [
    "ACCEPTED_CANDIDATE_STATUSES",
    "PROOF_BASIS",
    "PROOF_LEVEL",
    "SEVERITY",
    "SOURCE",
    "acceptance_signal",
    "accepted_from_response",
    "backfill_accepted_flag",
    "backfill_accepted_flags",
    "finding_marker",
    "finding_title",
    "flag_fingerprint",
    "is_assessment_task",
    "reconcile_accepted_flags",
]
