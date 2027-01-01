"""Proof-strength consistency gate for findings.

``verify_state='verified'`` (and an impact state of ``vulnerable`` /
``impact-proven``) is only trustworthy when the finding carries real proof
evidence: ``proof_level >= 3`` **and** non-empty ``evidence_quotes``.

This module is the single source of truth for that predicate.  Store write
paths, the auto-retest pipeline, report generation and the startup
reconciliation pass all use it instead of re-implementing their own checks.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from qsight.core import evidence_snapshot as _evidence_snapshot

MIN_VERIFIED_PROOF_LEVEL = 3

#: Impact states that assert an exploitable / proven impact.
VERIFIED_IMPACT_STATES = ("vulnerable", "impact-proven")

#: SQL predicate for a finding that keeps claiming verification without enough
#: proof.  Wrap with parentheses when combining with OR.
INSUFFICIENT_PROOF_SQL = (
    "(COALESCE(proof_level,0) < 3 OR TRIM(COALESCE(evidence_quotes,'')) = '')"
)

#: SQL predicate for a verification that is actually backed by proof.
PROOF_CONSISTENT_VERIFIED_SQL = (
    "(COALESCE(verify_state,'') = 'verified' AND COALESCE(proof_level,0) >= 3"
    " AND TRIM(COALESCE(evidence_quotes,'')) <> '')"
)

PROOF_GATE_NOTE = (
    "[proof gate] verified 需要 proof_level>=3 且非空 evidence_quotes，已降为 suspect"
)

#: docs/326: a verified weak/default-credential finding (login success with
#: token + user/role evidence) is provable at ``vulnerable``.  ``impact-proven``
#: still needs authenticated business data/state evidence beyond the login
#: response itself.
CREDENTIAL_IMPACT_CAP = "vulnerable"

#: note appended when a token-expiry/401 observation is (correctly) not used to
#: downgrade a credential finding: it only says the current session is stale.
TRANSIENT_AUTH_NOTE = (
    "[proof gate] token 过期/401 只说明当前会话失效，不能当作“无认证后影响”的反证；"
    "弱口令登录成功证明保持 verified（影响级别最高 vulnerable）"
)


def _as_level(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def proof_sufficient(proof_level: Any, evidence_quotes: Any) -> bool:
    """True when the stored proof meets the verified-finding gate."""
    return (_as_level(proof_level) >= MIN_VERIFIED_PROOF_LEVEL
            and bool(str(evidence_quotes or "").strip()))


def effective_verify_state(requested_state: Any, proof_level: Any,
                           evidence_quotes: Any) -> str:
    """Normalize a requested verify state through the proof gate.

    A ``verified`` claim without sufficient proof becomes ``suspect``; every
    other state is returned unchanged.
    """
    state = str(requested_state or "").strip().lower()
    if state == "verified" and not proof_sufficient(proof_level, evidence_quotes):
        return "suspect"
    return state


def verified_with_proof(row: Mapping[str, Any] | Any) -> bool:
    """True when a finding row/dict is ``verified`` *and* proof-backed."""
    if row is None:
        return False
    try:
        state = row["verify_state"]
        level = row["proof_level"]
        quotes = row["evidence_quotes"]
    except (KeyError, IndexError, TypeError):
        getter = getattr(row, "get", None)
        if getter is None:
            return False
        state = getter("verify_state")
        level = getter("proof_level")
        quotes = getter("evidence_quotes")
    return str(state or "").strip().lower() == "verified" and proof_sufficient(level, quotes)


async def record_proof_gap(store: Any, task_id: str, finding_id: int, *,
                           source: str = "", detail: str = "",
                           intent_id: int = 0) -> None:
    """验证/复测确认成功、但 proof gate 不足以升级 verified 时留下显式缺口。

    docs/359 P0-2：不能把「验证成功但 finding 仍 candidate/suspect」静默掉。
    写一条可检索的 system activity（标题同时带中文与 ``proof gap``），并把简短
    原因追加到 finding.verify_note。全部是 best-effort，失败不影响主流程。
    """
    import contextlib

    fid = int(finding_id or 0)
    reason = str(detail or "").strip()[:700]
    body = (f"finding #{fid} 验证成功但未升级 verified（proof gap）"
            + (f"｜来源：{source}" if source else "")
            + (f"｜{reason}" if reason else ""))
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, int(intent_id or 0), 0, "system",
            "验证回写缺口（proof gap）", body[:900], kind="system")
    with contextlib.suppress(Exception):
        from qsight.core import event_log as _elog

        await _elog.append(
            store, task_id, "finding.proof_gap",
            {"finding_id": fid, "source": str(source or "")[:80],
             "detail": reason[:400]},
            actor="system", ref=f"finding:{fid}")
    if not fid:
        return
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COALESCE(verify_note,'') verify_note FROM findings WHERE task_id=? AND id=?",
            (task_id, fid))
        if row is not None:
            old = str(row["verify_note"] or "")
            suffix = "[" + (f"proof gap:{source} " if source else "proof gap ") + (
                reason or "proof gate 不足") + "]"
            suffix = suffix[:240]
            if suffix not in old:
                new = (old[:max(0, 1000 - len(suffix) - 1)] + "\n" + suffix)[:1000]
                await store._exec(
                    "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
                    (new, task_id, fid))


#: Prefix written by ``record_proof_gap``.  Kept next to the cleanup helpers so the
#: writer and the cleanup agree on the exact fragment shape.
_PROOF_GAP_PREFIX = "[proof gap"


def strip_proof_gap_notes(note: str) -> str:
    """Remove historical ``[proof gap...]`` fragments from a finding verify note.

    ``record_proof_gap`` appends a bracketed gap fragment when a verification
    cannot be promoted.  Once the finding really is promoted (or was already
    verified+proof) such a historical fragment turns into a contradiction on a
    verified finding — finding #8 carried ``proof_id=...`` next to
    ``[proof gap:verify_finding ... 未写入 verified。]``.  Only gap fragments are
    removed: ``[已并入 #N]``, ``[反证审计:...]``, ``proof_id=...`` and
    free-form notes are preserved.  A fragment may be unclosed because
    ``record_proof_gap`` truncates its suffix to 240 chars; it then runs to the
    end of its line.
    """
    text = str(note or "")
    low = text.lower()
    if _PROOF_GAP_PREFIX not in low:
        return text
    out: list[str] = []
    i = 0
    while True:
        j = low.find(_PROOF_GAP_PREFIX, i)
        if j < 0:
            out.append(text[i:])
            break
        out.append(text[i:j])
        k = j + len(_PROOF_GAP_PREFIX)
        if text[k:k + 1] == "]":
            # Bare legacy marker: drop the marker only, keep any trailing prose.
            i = k + 1
        else:
            nl = text.find("\n", k)
            limit = len(text) if nl < 0 else nl
            # Bracket-balanced scan so a reason containing ``issues=[a, b]`` is
            # still removed as one fragment, while a trailing ``[已并入 #N]`` on
            # the same line survives.  Unclosed (truncated) fragments end at EOL.
            depth = 1
            end = -1
            for pos in range(k, limit):
                ch = text[pos]
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        end = pos
                        break
            i = (end + 1) if end >= 0 else limit
        while i < len(text) and text[i] in " \t":
            i += 1
    cleaned = "".join(out)
    cleaned = re.sub(r"[ \t]+\n", "\n", cleaned)
    cleaned = re.sub(r"\n{2,}", "\n", cleaned)
    return cleaned.strip()


_PROOF_ID_IN_NOTE_RE = re.compile(
    r"proof_id=([A-Za-z0-9_.:\-]+)(?:\s+proof_digest=([A-Za-z0-9_.:\-]+))?")


def _proof_identity_from_note(note: str) -> tuple[str, str]:
    """Return the (proof_id, proof_digest) already recorded in a verify note."""
    m = _PROOF_ID_IN_NOTE_RE.search(str(note or ""))
    if not m:
        return "", ""
    return str(m.group(1) or ""), str(m.group(2) or "")


async def _latest_proof_for_finding(store: Any, task_id: str,
                                    finding_id: int) -> tuple[str, str]:
    """Newest stored ProofObject linked to a finding (for the already_verified note)."""
    try:
        from qsight.core import proof_object as _po

        chain = await _po.get_proof_chain(store, task_id)
    except Exception:                                          # noqa: BLE001 - best effort
        return "", ""
    for item in reversed(list(chain or [])):
        try:
            if int(getattr(item, "finding_id", 0) or 0) != int(finding_id or 0):
                continue
            pid = str(getattr(item, "proof_id", "") or "")
            if pid:
                return pid, str(getattr(item, "certificate_digest", "") or "")
        except (TypeError, ValueError):
            continue
    return "", ""


def _append_proof_suffix(note: str, proof_id: str, proof_digest: str = "",
                         *, limit: int = 1000) -> str:
    """Append ``proof_id=... proof_digest=...`` to a note without duplicating it."""
    text = str(note or "").rstrip()
    pid = str(proof_id or "").strip()
    if not pid:
        return text[:limit]
    if f"proof_id={pid}" in text:
        return text[:limit]
    suffix = f"\nproof_id={pid}" + (
        f" proof_digest={proof_digest}" if str(proof_digest or "").strip() else "")
    if not text:
        return suffix.lstrip("\n")[:limit]
    if len(text) + len(suffix) <= limit:
        return text + suffix
    # Preserve trailing bracket markers (e.g. ``[已并入 #N]``) when the body has
    # to be trimmed: cut the free-form middle, never the markers at the tail.
    tail_match = re.search(r"(?:\n?\[[^\]\n]{1,160}\]\s*)+$", text)
    tail = tail_match.group(0).strip() if tail_match else ""
    body = text[:tail_match.start()].rstrip() if tail_match else text
    tail_budget = max(0, limit - len(suffix))
    if tail and len(tail) > tail_budget:
        tail = tail[-tail_budget:] if tail_budget else ""
    reserve = len(suffix) + (len(tail) + 1 if tail else 0)
    head = body[:max(0, limit - reserve)].rstrip()
    combined = (head + ("\n" if head and tail else "") + tail + suffix)
    return combined[:limit]


async def _clean_verified_note(store: Any, task_id: str,
                               finding_id: int) -> tuple[str, str]:
    """Clean stale proof-gap text on an already verified+proof finding and ensure
    its proof_id suffix is present.  Returns the effective (proof_id, digest)."""
    try:
        row = await store._fetchone(
            "SELECT COALESCE(verify_note,'') verify_note FROM findings"
            " WHERE task_id=? AND id=?", (task_id, int(finding_id or 0)))
    except Exception:                                          # noqa: BLE001 - best effort
        return "", ""
    if row is None:
        return "", ""
    try:
        old_note = str(row["verify_note"] or "")
    except (KeyError, IndexError, TypeError):
        return "", ""
    clean_note = strip_proof_gap_notes(old_note)
    proof_id, proof_digest = _proof_identity_from_note(clean_note)
    if not proof_id:
        proof_id, proof_digest = await _latest_proof_for_finding(store, task_id, finding_id)
    new_note = _append_proof_suffix(clean_note, proof_id, proof_digest)
    if new_note != old_note:
        with contextlib.suppress(Exception):
            await store._exec(
                "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
                (new_note[:1000], task_id, int(finding_id or 0)))
    return proof_id, proof_digest


# --------------------------------------------------------------------------- #
# docs/359 P0-2: verification success -> finding verified bridge
# --------------------------------------------------------------------------- #
#: Minimum quote length accepted by Proof Object validation.
_MIN_QUOTE_CHARS = 4


def _quote_lines(text: Any, *, limit: int = 8) -> list[str]:
    """Split a quote block into non-empty lines usable by the proof gate."""
    out: list[str] = []
    for line in str(text or "").splitlines():
        value = line.strip()
        if len(value) < _MIN_QUOTE_CHARS or value in out:
            continue
        out.append(value[:400])
        if len(out) >= limit:
            break
    return out


def _traffic_ref_ids(value: Any) -> list[int]:
    if isinstance(value, str):
        with contextlib.suppress(Exception):
            value = json.loads(value or "[]")
    out: list[int] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            with contextlib.suppress(TypeError, ValueError):
                eid = int(item)
                if eid > 0 and eid not in out:
                    out.append(eid)
    return out


def _first_url(*values: Any) -> str:
    for value in values:
        match = re.search(r"https?://[^\s'\"<>)\]}]+", str(value or ""))
        if match:
            return match.group(0).rstrip(".,;，。；）】")[:512]
    return ""


async def _exchange_ids_for_quotes(store: Any, task_id: str, quotes: Sequence[str],
                                   *, limit: int = 8) -> list[int]:
    """Find the newest exchanges whose response body contains any quote."""
    if not quotes:
        return []
    out: list[int] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, resp_body FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 400",
            (task_id,))
        for row in rows or []:
            body = str(row["resp_body"] or "")
            if not any(q and q in body for q in quotes):
                continue
            eid = int(row["id"] or 0)
            if eid > 0 and eid not in out:
                out.append(eid)
            if len(out) >= limit:
                break
    return out


async def _attach_exchange_evidence(store: Any, task_id: str, finding: dict[str, Any],
                                    exchange_ids: Sequence[int], evidence_append: str) -> list[int]:
    """Attach exchange ids and a human-readable proof record to a finding."""
    fid = int(finding.get("id") or 0)
    merged: list[int] = _traffic_ref_ids(finding.get("traffic_refs"))
    for eid in exchange_ids:
        with contextlib.suppress(TypeError, ValueError):
            value = int(eid)
            if value > 0 and value not in merged:
                merged.append(value)
    if not fid:
        return merged
    if merged != _traffic_ref_ids(finding.get("traffic_refs")):
        with contextlib.suppress(Exception):
            await store._exec(
                "UPDATE findings SET traffic_refs=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
                " WHERE task_id=? AND id=?",
                (json.dumps(merged[:60]), task_id, fid))
            finding["traffic_refs"] = json.dumps(merged[:60])
    block = str(evidence_append or "").strip()
    old = str(finding.get("evidence") or "")
    if block and block[:240] not in old:
        new = (old + ("\n\n" if old else "") + block)[:80000]
        with contextlib.suppress(Exception):
            await store._exec(
                "UPDATE findings SET evidence=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
                " WHERE task_id=? AND id=?",
                (new, task_id, fid))
            finding["evidence"] = new
    return merged


async def record_verification_evidence(
    store: Any, task_id: str, finding_id: int, *,
    source: str = "", exchange_ids: Sequence[int] = (),
    exchange_payloads: Sequence[Mapping[str, Any]] = (),
    evidence_append: str = "", intent_id: int = 0, worker: str = "",
    activity_title: str = "", activity_body: str = "",
) -> dict[str, Any]:
    """Record exchange refs / quotes for a retest or verification result.

    Used by the ``fixed`` path (which must not rewrite ``verify_state``) and by
    callers that only want to persist evidence.  Best-effort: returns the ids
    actually attached and never raises on a missing finding.
    """
    fid = int(finding_id or 0)
    ids: list[int] = []
    for eid in exchange_ids or []:
        with contextlib.suppress(TypeError, ValueError):
            value = int(eid)
            if value > 0 and value not in ids:
                ids.append(value)
    for payload in exchange_payloads or []:
        if not isinstance(payload, Mapping):
            continue
        with contextlib.suppress(Exception):
            eid = int(await store.add_exchange(
                task_id=task_id, intent_id=int(intent_id or 0),
                method=str(payload.get("method") or "GET").upper(),
                url=str(payload.get("url") or ""),
                status=int(payload.get("status") or 0),
                req_body=str(payload.get("req_body") or payload.get("body") or ""),
                resp_body=str(payload.get("resp_body") or payload.get("text") or ""),
                req_headers=str(payload.get("req_headers") or ""),
                resp_headers=str(payload.get("resp_headers") or "")))
            if eid > 0 and eid not in ids:
                ids.append(eid)
    finding: dict[str, Any] = {}
    if fid:
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT * FROM findings WHERE task_id=? AND id=?", (task_id, fid))
            if row is not None:
                finding = dict(row)
    if not finding:
        return {"finding_id": fid, "attached": False, "exchange_ids": ids,
                "traffic_refs": []}
    refs = await _attach_exchange_evidence(store, task_id, finding, ids, evidence_append)
    if activity_title or activity_body:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, int(intent_id or 0), 0, str(worker or "system"),
                str(activity_title or "验证证据回写")[:120],
                str(activity_body or evidence_append or "")[:900], kind="system")
    return {"finding_id": fid, "attached": True, "exchange_ids": ids,
            "traffic_refs": refs}


async def promote_finding_from_verification(
    store: Any, task_id: str, finding_id: int, *,
    source: str = "verify",
    intent_id: int = 0,
    worker: str = "",
    note: str = "",
    success_detail: str = "",
    positive: str = "",
    negative: str = "",
    oracle: str = "",
    evidence_quotes: str = "",
    proof_level: int = 3,
    proof_basis: str = "executed-live",
    counterevidence: str = "",
    exchange_ids: Sequence[int] = (),
    exchange_payloads: Sequence[Mapping[str, Any]] = (),
    evidence_append: str = "",
    activity_title: str = "",
    activity_body: str = "",
    minimal_request: str = "",
    scope_asset: str = "",
    retests: Sequence[str] = (),
    verifier: str = "",
    extra: Mapping[str, Any] | None = None,
    reopen_fixed: bool = True,
) -> dict[str, Any]:
    """Promote a reproduced verification to a proof-backed verified finding.

    docs/359 P0-2: every verify path (``verify_*`` / ``verify_finding`` /
    LLM retester) must use this bridge instead of only recording a verdict.

    Flow: record exchange refs + evidence -> check independence / same-intent ->
    require proof_level>=3 + non-empty quotes + controls -> ``store.verify_finding``
    (the authoritative proof gate / critic) -> build + store a ``ProofObject``
    -> reopen disposition=fixed when a still-reproducible bug is confirmed.

    Whenever a successful reproduction cannot be promoted (no linked finding,
    same intent, missing controls/quotes, critic downgrade or proof-object
    error) an explicit ``record_proof_gap`` entry is written.  Callers should
    surface the returned ``gate`` / ``gap`` in their tool output.
    """
    import contextlib as _ctx

    fid = int(finding_id or 0)
    src = str(source or "verify")[:80]
    iid = int(intent_id or 0)
    worker_name = str(worker or src or "system")[:80]
    basis = str(proof_basis or "").strip().lower() or "executed-live"
    detail = str(success_detail or note or "").strip()[:500]
    ids: list[int] = []
    for eid in exchange_ids or []:
        with _ctx.suppress(TypeError, ValueError):
            value = int(eid)
            if value > 0 and value not in ids:
                ids.append(value)
    for payload in exchange_payloads or []:
        if not isinstance(payload, Mapping):
            continue
        with _ctx.suppress(Exception):
            eid = int(await store.add_exchange(
                task_id=task_id, intent_id=iid,
                method=str(payload.get("method") or "GET").upper(),
                url=str(payload.get("url") or ""),
                status=int(payload.get("status") or 0),
                req_body=str(payload.get("req_body") or payload.get("body") or ""),
                resp_body=str(payload.get("resp_body") or payload.get("text") or ""),
                req_headers=str(payload.get("req_headers") or ""),
                resp_headers=str(payload.get("resp_headers") or "")))
            if eid > 0 and eid not in ids:
                ids.append(eid)

    async def _gap(reason: str, *, gap_kind: str, state: str = "",
                   detail_text: str = "", refs: Sequence[int] = ()) -> dict[str, Any]:
        text = detail_text or reason
        await record_proof_gap(
            store, task_id, fid, source=src,
            detail=(f"{detail}；{text}" if detail else text)[:700], intent_id=iid)
        return {"finding_id": fid, "verify_state": state, "gate": "gap",
                "promoted": False, "gap": gap_kind, "detail": text[:400],
                "exchange_refs": [f"exchange:{x}" for x in refs or ids],
                "evidence_refs": [f"exchange:{x}" for x in refs or ids]}

    if not fid:
        return await _gap(
            f"{src} 验证成功，但没有 linked finding（未传 finding_id 且未能按证据唯一匹配）；"
            "请先 report_finding 或显式传 finding_id。",
            gap_kind="no_linked_finding")
    row = None
    with _ctx.suppress(Exception):
        row = await store._fetchone(
            "SELECT * FROM findings WHERE task_id=? AND id=?", (task_id, fid))
    if row is None:
        return await _gap(
            f"{src} 验证成功，但 finding #{fid} 不存在/不属于本任务。",
            gap_kind="finding_not_found", refs=[])
    finding = dict(row)
    finding_intent = int(finding.get("intent_id") or 0)

    # Quotes that came from real exchanges are attached even when the
    # independence/proof gate later refuses promotion, so the evidence is not
    # silently lost.
    quotes = _quote_lines(evidence_quotes)
    if not ids and quotes:
        ids.extend(await _exchange_ids_for_quotes(store, task_id, quotes))
    block = str(evidence_append or "").strip()
    if not block:
        lines = [f"[{src} 独立复现｜proof_level={int(proof_level or 0)}]"]
        if detail:
            lines.append(detail[:400])
        if positive:
            lines.append("正对照：" + str(positive)[:300])
        if negative:
            lines.append("负对照：" + str(negative)[:300])
        if oracle:
            lines.append("oracle：" + str(oracle)[:400])
        if ids:
            lines.append(" ".join(f"exchange:{x}" for x in ids[:10]))
        block = "\n".join(lines)
    refs = await _attach_exchange_evidence(store, task_id, finding, ids, block)

    if finding_intent == iid:
        return await _gap(
            "复核意图与原始发现意图相同；独立复核必须来自另一条意图（或独立 retester）。",
            gap_kind="same_intent",
            state=str(finding.get("verify_state") or ""), refs=refs)

    if (str(finding.get("verify_state") or "").strip().lower() == "verified"
            and proof_sufficient(finding.get("proof_level"), finding.get("evidence_quotes"))):
        if reopen_fixed and (
                str(finding.get("disposition") or "").strip().lower() == "fixed"
                or str(finding.get("status") or "").strip().lower() == "fixed"):
            with _ctx.suppress(Exception):
                await store.set_finding_disposition(
                    task_id, fid, "open", intent_id=iid,
                    note=f"{src} 再次复现成功 → disposition 重新打开")
        # 已经是 verified+proof：清掉历史失败验证残留的 “[proof gap:...]” 注记
        # （如 finding #8 的“未写入 verified”），并确保 proof_id 后缀在位。
        # 失败路径不调用这里，当前这次 gap 仍由 record_proof_gap 保留。
        note_proof_id, note_proof_digest = await _clean_verified_note(store, task_id, fid)
        result = {"finding_id": fid, "verify_state": "verified", "gate": "verified",
                  "promoted": False, "already_verified": True,
                  "exchange_refs": [f"exchange:{x}" for x in refs],
                  "evidence_refs": [f"finding:{fid}"] + [f"exchange:{x}" for x in refs]}
        if note_proof_id:
            result["proof_id"] = note_proof_id
            if note_proof_digest:
                result["proof_digest"] = note_proof_digest
        return result

    # Proof gate: verified requires controls + proof_level>=3 + verbatim quotes.
    _quotes = quotes
    missing: list[str] = []
    if not str(positive or "").strip():
        missing.append("positive")
    if not str(negative or "").strip():
        missing.append("negative")
    if not str(oracle or "").strip():
        missing.append("oracle")
    if int(proof_level or 0) < MIN_VERIFIED_PROOF_LEVEL:
        missing.append(f"proof_level>={MIN_VERIFIED_PROOF_LEVEL}")
    if not _quotes:
        missing.append("evidence_quotes")
    if basis not in ("executed-live", "executed-lab"):
        missing.append("proof_basis=executed-live")
    if missing:
        return await _gap(
            "验证器判定复现成功，但缺少 " + "、".join(missing)
            + "，proof gate 未放行，finding 保持 "
            + repr(str(finding.get("verify_state") or "candidate"))
            + "；请用 verify_finding 补全正/负对照、oracle、proof_level 与逐字 quotes。",
            gap_kind="proof_gate", state=str(finding.get("verify_state") or ""),
            refs=refs)

    try:
        # The authoritative write is about to set verified: never carry a stale
        # “[proof gap:... 未写入 verified。]” fragment into the new note.
        promote_note = strip_proof_gap_notes(str(note or detail or "")) or f"{src} 独立复现"
        result = await store.verify_finding(
            task_id, fid, intent_id=iid, result="verified",
            note=promote_note[:1000],
            proof_level=int(proof_level or 0),
            proof_basis=basis[:80],
            evidence_quotes=str(evidence_quotes or "")[:4000],
            counterevidence=str(counterevidence or "")[:2000])
    except Exception as exc:                                   # noqa: BLE001
        return await _gap(
            f"{src} 复现成功，但 verify_finding 写回失败："
            f"{type(exc).__name__}: {str(exc)[:200]}",
            gap_kind="verify_error", state=str(finding.get("verify_state") or ""),
            refs=refs)
    state = str(result.get("verify_state") or "suspect")
    if state != "verified":
        issues = ", ".join(str(x) for x in
                           (result.get("critique") or {}).get("issue_codes", [])[:6])
        return await _gap(
            f"{src} 复现成功，但 store proof gate/critic 未放行为 verified"
            f"（state={state}" + (f", issues={issues}" if issues else "") + "）。",
            gap_kind="proof_gate", state=state, refs=refs)
    if reopen_fixed and (
            str(finding.get("disposition") or "").strip().lower() == "fixed"
            or str(finding.get("status") or "").strip().lower() == "fixed"):
        with _ctx.suppress(Exception):
            await store.set_finding_disposition(
                task_id, fid, "open", intent_id=iid,
                note=f"{src} 再次复现成功 → disposition 重新打开")

    # Auditable verification activity; its id becomes a proof evidence ref.
    act_id = 0
    try:
        act_title = activity_title or f"{src} 独立复现与回写"
        act_body = activity_body or "\n".join(
            [detail[:300], f"finding #{fid} gate=verified",
             block[:500],
             " ".join(f"exchange:{x}" for x in refs[:10])]).strip()
        seq = await store.add_activity(
            task_id, iid, 0, worker_name, str(act_title)[:120],
            str(act_body or detail)[:1800], kind="system")
        arow = await store._fetchone(
            "SELECT id FROM activity WHERE task_id=? AND seq=?", (task_id, int(seq or 0)))
        act_id = int(arow["id"]) if arow else 0
    except Exception:                                          # noqa: BLE001
        act_id = 0

    proof_id = ""
    proof_digest = ""
    proof_error = ""
    proof_refs = [f"finding:{fid}"]
    if act_id:
        proof_refs.append(f"activity:{act_id}")
    proof_refs.extend(f"exchange:{x}" for x in refs[:12])
    try:
        from qsight.core import proof_object as _po

        first_ex = None
        for x in (refs or [])[:1]:
            with _ctx.suppress(Exception):
                erow = await store._fetchone(
                    "SELECT method, url, req_body FROM exchanges WHERE task_id=? AND id=?",
                    (task_id, int(x)))
                if erow is not None:
                    first_ex = dict(erow)
        scope = (str(scope_asset or "").strip()
                 or str(finding.get("target") or "").strip()
                 or str(finding.get("endpoint") or "").strip()
                 or (str((first_ex or {}).get("url") or "").strip())
                 or _first_url(finding.get("evidence"), finding.get("report"))
                 or f"finding:{fid}")
        min_req = str(minimal_request or "").strip()
        if not min_req and first_ex:
            min_req = (f"{first_ex.get('method') or 'GET'} {first_ex.get('url') or ''} "
                       f"body={str(first_ex.get('req_body') or '')[:500]}")
        if not min_req:
            min_req = (str(finding.get("repro") or "").strip()
                       or str(finding.get("evidence") or "").strip()
                       or f"finding #{fid}")
        proof = _po.build_proof_object(
            claim=(str(finding.get("title") or "").strip() or f"finding #{fid}")[:300],
            scope_asset=scope[:512],
            minimal_request=min_req[:4000],
            positive_control=str(positive or "")[:1000],
            negative_control=str(negative or "")[:1000],
            oracle=str(oracle or "")[:2000],
            counterevidence=str(counterevidence or "")[:1000],
            proof_level=int(proof_level or 0),
            proof_basis=basis,
            evidence_refs=proof_refs[:16],
            quotes=_quotes,
            retests=list(retests or [])[:8] or [f"{src}: independent verification"],
            verifier=(str(verifier or "").strip()
                      or (f"{src}:intent:{iid}" if iid else f"{src}:independent")),
            created_by=worker_name,
            task_id=str(task_id or ""),
            finding_id=fid,
            proof_id="",
            extra={"intent_id": iid, "source": src,
                   **dict(extra or {})},
        )
        stored = await _po.store_proof(
            store, task_id, proof, require_verified=True, actor=worker_name,
            intent_id=iid)
        proof_id = str(getattr(stored, "proof_id", "") or "")
        proof_digest = str(getattr(stored, "certificate_digest", "") or "")
        if proof_id:
            with _ctx.suppress(Exception):
                nrow = await store._fetchone(
                    "SELECT COALESCE(verify_note,'') verify_note FROM findings"
                    " WHERE task_id=? AND id=?", (task_id, fid))
                old_note = str(nrow["verify_note"] or "") if nrow else ""
                # Success: historical gap fragments are stale now; drop them
                # before appending the new proof_id suffix (keep other markers).
                clean_note = strip_proof_gap_notes(old_note)
                await store._exec(
                    "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
                    (_append_proof_suffix(clean_note, proof_id, proof_digest),
                     task_id, fid))
    except Exception as exc:                                   # noqa: BLE001
        proof_error = f"{type(exc).__name__}: {str(exc)[:180]}"
        await record_proof_gap(
            store, task_id, fid, source=f"{src}.proof_object",
            detail=f"finding 已升级 verified，但 ProofObject 生成/存储失败：{proof_error}",
            intent_id=iid)
    return {"finding_id": fid, "verify_state": "verified", "gate": "verified",
            "promoted": True, "already_verified": False,
            "proof_id": proof_id, "proof_digest": proof_digest,
            "proof_error": proof_error,
            "exchange_refs": [f"exchange:{x}" for x in refs],
            "evidence_refs": proof_refs}


# --------------------------------------------------------------------------- #
# Reopening a negatively reviewed finding: evidence freshness gate
# --------------------------------------------------------------------------- #
#: Terminal verify states that close a finding negatively.  Reopening one as
#: ``verified`` requires exchanges produced *after* the latest negation.
NEGATIVE_VERIFY_STATES = frozenset({"not_reproduced", "discarded"})

#: Activity title written by store.verify_finding / the contradiction audit:
#: ``复核发现 #<finding_id>：<state>``.
_REVIEW_ACTIVITY_RE = re.compile(r"^复核发现 #(\d+)：(\S+)\s*$")


def _as_utc_datetime(value: Any) -> datetime | None:
    """Parse an ISO/SQLite timestamp into an aware UTC datetime (or None)."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


async def negative_review_time(
    store: Any, task_id: str, finding_id: int, *, current_state: str = "",
) -> dict[str, Any]:
    """Resolve the timestamp of the most recent negative review of a finding.

    The returned dict has ``at`` (raw timestamp), ``source`` and ``parsed``.
    Resolution order (documented so callers/tests can rely on it):

    1. **Review activity** — the latest ``复核发现 #<id>：<state>`` activity
       whose state is a :data:`NEGATIVE_VERIFY_STATES` value *and* matches the
       finding's current state.  This is the reliable writer path used by
       ``store.verify_finding`` and the contradiction audit; its ``created_at``
       is the exact moment the negative verdict was recorded.
    2. **``findings.updated_at``** — fallback when no such activity exists
       (legacy rows, ``discard_finding`` / ``manual_review_finding`` which do
       not log a review activity, or a state written by another path) or when
       the latest review activity has a different state than the current one
       (e.g. ``not_reproduced`` activity followed by a manual discard).
    3. **``findings.created_at``** — last resort when ``updated_at`` is empty
       or unparseable.

    If none of these yields a parseable timestamp, ``parsed`` is False and
    callers must treat the negative verdict as undated (fail closed on
    reopening).
    """
    fid = int(finding_id or 0)
    state = str(current_state or "").strip().lower()
    activity_state = ""
    activity_at = ""
    try:
        rows = await store._fetchall(
            "SELECT title, created_at FROM activity WHERE task_id=? AND title LIKE ?"
            " ORDER BY id DESC LIMIT 5",
            (task_id, f"复核发现 #{fid}：%")) or []
    except Exception:
        rows = []
    for row in rows:
        try:
            title = str(_row_get(row, "title") or "")
            created_at = str(_row_get(row, "created_at") or "")
        except Exception:
            continue
        match = _REVIEW_ACTIVITY_RE.match(title.strip())
        if not match or int(match.group(1)) != fid:
            continue
        activity_state = match.group(2).strip().lower()
        activity_at = created_at
        break
    if (state in NEGATIVE_VERIFY_STATES
            and activity_state == state
            and _as_utc_datetime(activity_at) is not None):
        return {"at": activity_at, "source": "activity", "parsed": True,
                "activity_state": activity_state, "current_state": state}

    updated_at = ""
    created_at = ""
    try:
        row = await store._fetchone(
            "SELECT COALESCE(updated_at,'') updated_at,"
            " COALESCE(created_at,'') created_at FROM findings"
            " WHERE task_id=? AND id=?", (task_id, fid))
    except Exception:
        row = None
    if row is not None:
        updated_at = str(_row_get(row, "updated_at") or "")
        created_at = str(_row_get(row, "created_at") or "")
    at = ""
    source = ""
    if _as_utc_datetime(updated_at) is not None:
        at, source = updated_at, "findings.updated_at"
    elif _as_utc_datetime(created_at) is not None:
        at, source = created_at, "findings.created_at"
    return {"at": at, "source": source,
            "parsed": _as_utc_datetime(at) is not None,
            "activity_state": activity_state, "current_state": state}


def normalize_exchange_ids(value: Any, *, limit: int = 20) -> list[int]:
    """Parse ``evidence_exchange_ids`` (comma/space separated or a sequence)."""
    if isinstance(value, str):
        raw: list[Any] = re.findall(r"\d+", value)
    elif isinstance(value, (list, tuple, set)):
        raw = list(value)
    else:
        raw = [value]
    out: list[int] = []
    for item in raw:
        with contextlib.suppress(TypeError, ValueError):
            eid = int(item)
            if eid > 0 and eid not in out:
                out.append(eid)
                if len(out) >= limit:
                    break
    return out


async def new_evidence_after_negative(
    store: Any, task_id: str, finding_id: int, exchange_ids: Any, *,
    current_state: str = "",
) -> dict[str, Any]:
    """Check whether supplied exchanges are evidence created after negation.

    Only exchanges that belong to ``task_id`` and whose ``ts`` is **strictly
    later** than the latest negative review time (see
    :func:`negative_review_time`) count as new evidence.  Same-second or older
    exchanges, unknown ids and exchanges of another task do not count.  The
    caller must still pass the normal proof gate afterwards: this function
    only answers "may this negative finding be reopened at all?".
    """
    state = str(current_state or "").strip().lower()
    ids = normalize_exchange_ids(exchange_ids)
    negative = await negative_review_time(
        store, task_id, finding_id, current_state=state)
    negative_dt = _as_utc_datetime(negative.get("at"))
    out: dict[str, Any] = {
        "state": state,
        "negated_at": str(negative.get("at") or ""),
        "negated_at_source": str(negative.get("source") or ""),
        "negated_at_parsed": negative_dt is not None,
        "activity_state": str(negative.get("activity_state") or ""),
        "exchange_ids": ids,
        "valid_ids": [],
        "invalid_ids": [],
        "newer_ids": [],
        "older_ids": [],
        "exchange_ts": {},
        "has_new_evidence": False,
    }
    if not ids:
        return out
    rows: list[Any] = []
    try:
        placeholders = ",".join("?" for _ in ids)
        rows = await store._fetchall(
            "SELECT id, ts FROM exchanges WHERE task_id=? AND id IN (" + placeholders + ")",
            (task_id, *ids)) or []
    except Exception:
        rows = []
    found: dict[int, str] = {}
    for row in rows:
        try:
            eid = int(_row_get(row, "id") or 0)
            ts = str(_row_get(row, "ts") or "")
        except Exception:
            continue
        if eid in ids:
            found[eid] = ts
    for eid in ids:
        if eid not in found:
            out["invalid_ids"].append(eid)
            continue
        ts = found[eid]
        out["valid_ids"].append(eid)
        out["exchange_ts"][eid] = ts
        ts_dt = _as_utc_datetime(ts)
        if negative_dt is not None and ts_dt is not None and ts_dt > negative_dt:
            out["newer_ids"].append(eid)
        else:
            out["older_ids"].append(eid)
    out["has_new_evidence"] = bool(out["newer_ids"])
    return out


# --------------------------------------------------------------------------- #
# Weak/default credential grading (docs/326)
# --------------------------------------------------------------------------- #

_CREDENTIAL_CONTEXT_RE = re.compile(
    r"(?:弱口令|弱密码|默认口令|默认密码|默认凭据|默认账号|初始密码|"
    r"种子(?:管理员|账号|用户|口令|密码|凭据)|"
    r"seed\s+(?:admin\s+)?(?:account|credential|password)|"
    r"default\s+(?:admin\s+)?(?:account|credential|password)|"
    r"weak\s+(?:password|credential)|valid\s+(?:default\s+|seed\s+)?credential|"
    r"credential|password|passwd|口令|密码|凭据)",
    re.I,
)

#: A 200 / ok:true / Set-Cookie / explicit login-success response.
_LOGIN_SUCCESS_RE = re.compile(
    r"(?:\"ok\"\s*:\s*true|'ok'\s*:\s*true|\bok\s*[:=]\s*true|"
    r"登录成功|登陆成功|认证成功|成功登录|login\s+(?:success(?:ful)?|succeeded)|"
    r"successful\s+login|"
    r"(?:HTTP|status|状态(?:码)?|→|->|=>)\s*[:：]?\s*200\b|\b200\s+OK\b|"
    r"set-cookie\s*:\s*[^\n]{0,200}(?:session|token|auth)|"
    r"\"(?:access_)?token\"\s*:)",
    re.I | re.S,
)

#: Session material returned by a successful login (JWT / token / cookie).
_LOGIN_SESSION_RE = re.compile(
    r"(?:eyJ[A-Za-z0-9_\-]{6,}|set-cookie\s*:|"
    r"\"?(?:access[_-]?token|token|session|sessionid|jsessionid|jwt|authorization)\"?\s*[:=]|"
    r"(?:token|cookie|session|会话|jwt)\s*(?:已|被)?(?:返回|签发|写入|保存|获得|获取|下发|建立))",
    re.I,
)

#: User identity / role evidence in the login response.
_LOGIN_IDENTITY_RE = re.compile(
    r"(?:\"user(?:Id|Name|name)?\"\s*:|loginName|userName|user_id|"
    r"\"roles?\"\s*[:=]|sys_admin|super[_-]?admin|\badmin\b|管理员|角色|权限|"
    r"用户(?:对象|信息)?\s*[:：])",
    re.I,
)

#: An authenticated request that actually goes beyond the login call.
_AUTH_ACCESS_RE = re.compile(
    r"(?:"
    r"(?:认证后|认证态|已认证|登录后|登录成功(?:之)?后)[^。\n]{0,24}?"
    r"(?:访问|请求|调用|读取|查询|拉取|获取|重放|GET|POST|PUT|PATCH|DELETE|/api|业务|接口|数据)"
    r"|(?:携带|带上|带着|带|使用|复用|用)[^。\n]{0,24}?"
    r"(?:token|cookie|session|会话|凭据|credential)[^。\n]{0,30}?"
    r"(?:访问|请求|调用|GET|POST|PUT|PATCH|DELETE|读取|查询|拉取|获取|重放|/api|业务|接口|数据)"
    r"|(?:token|cookie|session|会话|credential)[^。\n]{0,24}?"
    r"(?:访问|请求|重放|调用)[^。\n]{0,16}?"
    r"(?:GET|POST|PUT|PATCH|DELETE|/api|业务|接口|数据)"
    r"|Authorization\s*[:：=]\s*Bearer\s+\S+|Bearer\s+[A-Za-z0-9_\-.]{8,}"
    r"|(?:authenticated|authorized|post-login)\s+(?:request|replay|access|call|api)"
    r"|(?:with|using)\s+(?:the\s+)?(?:new\s+|valid\s+|authenticated\s+|admin\s+)?"
    r"(?:token|session|cookie|credential)[^.\n]{0,30}?"
    r"(?:GET|POST|access|request|api|/api|returned|200|2\d\d)"
    r")",
    re.I,
)

#: Concrete business / data evidence, not merely a login response.
_BUSINESS_DATA_RE = re.compile(
    r"(?:业务数据|敏感数据|真实数据|隐私数据|配置数据|数据库|数据泄露|越权|"
    r"未授权(?:访问|数据)|订单|用户列表|用户信息|个人信息|手机号|身份证|银行卡|"
    r"余额|库存|支付记录|流水|"
    r"读取到|读到了|拿到[^。\n]{0,12}(?:数据|配置|记录|文件)|"
    r"(?:读取|获取|拿到)[^。\n]{0,12}(?:配置|数据|记录|列表)|"
    r"返回[^。\n]{0,24}(?:数据|记录|列表|配置|订单|用户信息)|"
    r"响应[^。\n]{0,24}(?:数据|记录|列表|配置|订单)|"
    r"状态变化|修改成功|写入成功|更新成功|删除成功|创建成功|命令执行|代码执行|flag\{|"
    r"(?:business|sensitive|private|users?|orders?|configs?)\s+"
    r"(?:data|list|records?|info|details?))",
    re.I,
)

_AUTH_OK_RESULT_RE = re.compile(
    r"(?:->|=>|→|返回|响应|status|状态码?|returned|returns|returning|HTTP)\s*[:：]?\s*2\d\d\b",
    re.I,
)

_UNAUTHORIZED_RE = re.compile(
    r"(?:\b401\b|unauthori[sz]ed|未认证|未授权(?:访问)?)", re.I)
_CREDENTIAL_REJECT_RE = re.compile(
    r"(?:密码错误|用户名或密码错误|错误(?:的)?(?:密码|口令)|口令错误|凭据无效|"
    r"账号(?:或密码)?错误|账号被?锁定|锁定\s*15|wrong\s+password|"
    r"invalid\s+(?:credentials?|password)|login\s+failed|登录失败|认证失败)",
    re.I,
)
_TOKEN_EXPIRY_RE = re.compile(
    r"(?:(?:token|jwt|cookie|session|会话|凭据|credential)[^\n。]{0,30}?"
    r"(?:过期|失效|expired?|stale|旧)|"
    r"(?:过期|失效|expired?|旧)[^\n。]{0,20}?(?:token|jwt|凭据|会话))",
    re.I,
)
_FRESH_RETRY_RE = re.compile(
    r"(?:(?:重新登录|重登|再次登录|新(?:的)?\s*(?:token|会话)|fresh\s+token|relogin|re-login)"
    r".{0,80}?(?:仍|还是|依然|仍然)?\s*401|"
    r"(?:重新登录|重登|再次登录).{0,80}?(?:后|之后).{0,20}?401)",
    re.I | re.S,
)
_AUTH_CONTEXT_RE = re.compile(
    r"(?:token|jwt|cookie|session|会话|credential|凭据|authorization|bearer|"
    r"认证|权限|接口|/api)",
    re.I,
)


def _row_get(row: Any, key: str) -> Any:
    if row is None:
        return ""
    if isinstance(row, Mapping):
        return row.get(key) or ""
    try:
        return row[key] or ""
    except (KeyError, IndexError, TypeError):
        return getattr(row, key, "") or ""


def _proof_text(row: Any) -> str:
    """Text that can carry proof for a finding (title/evidence/quotes only)."""
    if isinstance(row, str):
        return row
    return "\n".join(str(_row_get(row, key)) for key in
                     ("title", "evidence", "evidence_quotes"))


def has_login_success_evidence(text: Any) -> bool:
    """True when *text* shows a credential login actually succeeded.

    Requires a credential/password context plus (1) a 200 / ok:true / explicit
    login-success response, (2) returned session material (token/JWT/cookie),
    and (3) a user/role identity (admin, userId, roles, sys_admin...).
    """
    value = str(text or "")
    return bool(
        _CREDENTIAL_CONTEXT_RE.search(value)
        and _LOGIN_SUCCESS_RE.search(value)
        and _LOGIN_SESSION_RE.search(value)
        and _LOGIN_IDENTITY_RE.search(value)
    )


def has_authenticated_business_evidence(text: Any) -> bool:
    """True when *text* contains post-login business/data access evidence.

    A login response alone (200 + token/user/roles) is explicitly not enough.
    The text must describe an authenticated request *beyond* login and either
    concrete data/business content or a 2xx result for that authenticated call.
    """
    value = str(text or "")
    access = _AUTH_ACCESS_RE.search(value)
    if not access:
        return False
    # Only look *after* the authenticated access marker: the login response's
    # own "200" (which precedes a later stale-token 401) must not count.
    tail = value[access.start():]
    return bool(_BUSINESS_DATA_RE.search(tail) or _AUTH_OK_RESULT_RE.search(tail))


def credential_login_only(row: Any) -> bool:
    """True for a weak/default-credential finding proven only by login success."""
    text = _proof_text(row)
    return bool(has_login_success_evidence(text)
                and not has_authenticated_business_evidence(text))


def transient_auth_failure(text: Any) -> bool:
    """True when 401/expired-token text is not a refutation of auth impact.

    A 401 caused by a stale/expired token (or an unreconfirmed 401 on an
    authenticated call) only says the *current session* is invalid.  It must
    not be used to claim the valid credential has no authenticated impact.
    Explicit credential rejection (wrong password) or a fresh re-login that
    still returns 401 is a substantive refutation and returns False.
    """
    value = str(text or "")
    if not _UNAUTHORIZED_RE.search(value):
        return False
    if _CREDENTIAL_REJECT_RE.search(value):
        return False
    if _FRESH_RETRY_RE.search(value):
        return False
    if _TOKEN_EXPIRY_RE.search(value):
        return True
    # Any unconfirmed 401 on top of a login-success proof is inconclusive:
    # it may be a stale token/cookie. A credential rejection or fresh re-login
    # that still fails was already handled above.
    return True


def effective_impact_state(requested_state: Any, row: Any) -> str:
    """Cap an impact-state claim using proof strength and docs/326 grading.

    * no proof_level>=3 + evidence_quotes -> ``suspected``;
    * login-only weak/default-credential proof -> at most ``vulnerable``;
    * ``impact-proven`` is kept only when authenticated business/data evidence
      is present (for credential findings).
    """
    state = str(requested_state or "suspected").strip().lower()
    if state not in ("suspected", "vulnerable", "impact-proven"):
        state = "suspected"
    level = _row_get(row, "proof_level") if not isinstance(row, str) else 0
    quotes = _row_get(row, "evidence_quotes") if not isinstance(row, str) else ""
    if not proof_sufficient(level, quotes):
        return "suspected"
    if state == "impact-proven" and credential_login_only(row):
        return CREDENTIAL_IMPACT_CAP
    return state


# --------------------------------------------------------------------------- #
# Completion hardening (all flags default OFF; legacy semantics unchanged)
# --------------------------------------------------------------------------- #
def _flag_enabled(store: Any, name: str, default: bool = False, *,
                  settings: Any = None) -> bool:
    return _evidence_snapshot.setting_enabled(store, name, default, settings=settings)


def _row_int(row: Any, key: str, default: int = 0) -> int:
    value = _row_get(row, key) if not isinstance(row, str) else default
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return int(default)


async def _valid_proof_certs(store: Any, task_id: str) -> tuple[dict[int, Any], dict[str, Any]]:
    """Return ``{finding_id: ProofObject}`` for offline-valid certificates in the chain.

    The whole stored chain must verify (hash links + offline policy).  A tampered or
    broken chain yields no valid certificates (fail-closed when the flag is on).
    """
    info: dict[str, Any] = {"length": 0, "ok": False, "head_digest": "",
                            "chain_digest": "", "errors": []}
    try:
        from qsight.core import proof_object as _po

        chain = list(await _po.get_proof_chain(store, task_id) or [])
        info["length"] = len(chain)
        if not chain:
            info["ok"] = True
            return {}, info
        chain_ok = await _po.verify_stored_chain(store, task_id, require_verified=False)
        info["ok"] = bool(chain_ok.ok)
        info["head_digest"] = str(getattr(chain_ok, "head_digest", "") or "")
        info["chain_digest"] = str(getattr(chain_ok, "chain_digest", "") or "")
        info["errors"] = list(getattr(chain_ok, "errors", []) or [])[:10]
        if not chain_ok.ok:
            return {}, info
        valid: dict[int, Any] = {}
        for proof in chain:
            off = _po.offline_verify(proof, require_verified=True)
            if not (off.ok and off.verified):
                continue
            fid = int(getattr(proof, "finding_id", 0) or 0)
            if fid > 0:
                valid[fid] = proof       # chain is oldest -> newest; keep newest
        return valid, info
    except Exception as exc:                                     # noqa: BLE001
        info["errors"] = [f"{type(exc).__name__}: {exc}"[:200]]
        return {}, info


class ProofCertGate:
    """Per-task completion gate for ``require_proof_cert`` /
    ``evidence_snapshot_required`` / ``strict_goal_evidence``.

    With all flags off (default) every ``check()`` is exactly the legacy
    ``verified_with_proof`` predicate, so existing callers/tests keep their
    semantics.  With flags on, the same rows additionally need a valid stored
    ProofObject, intact snapshots for every bound exchange (and quotes present in
    those snapshots), and/or relevant goal evidence.
    """

    def __init__(self, store: Any, task_id: str, *, settings: Any = None) -> None:
        self.store = store
        self.task_id = str(task_id or "")
        self.settings = settings
        self.require_cert = _flag_enabled(store, "require_proof_cert", False, settings=settings)
        self.require_snapshot = _flag_enabled(
            store, "evidence_snapshot_required", False, settings=settings)
        self.strict_goal = _flag_enabled(
            store, "strict_goal_evidence", False, settings=settings)
        self.active = self.require_cert or self.require_snapshot
        self._certs: dict[int, Any] | None = None
        self.chain: dict[str, Any] = {"length": 0, "ok": True, "head_digest": "",
                                      "chain_digest": "", "errors": []}
        self._snap_cache: dict[Any, dict[str, Any]] = {}

    async def prepare(self) -> "ProofCertGate":
        if self._certs is None:
            if self.require_cert:
                self._certs, self.chain = await _valid_proof_certs(self.store, self.task_id)
            else:
                self._certs = {}
        return self

    async def check(self, row: Any, *, settings: Any = None) -> tuple[bool, str]:
        """Return ``(ok, why)`` for one finding row under the enabled flags."""
        if not verified_with_proof(row):
            return False, "verify_state/proof fields insufficient (need verified + proof_level>=3 + quotes)"
        if settings is not None:
            self.require_cert = _flag_enabled(
                self.store, "require_proof_cert", self.require_cert, settings=settings)
            self.require_snapshot = _flag_enabled(
                self.store, "evidence_snapshot_required", self.require_snapshot,
                settings=settings)
        if not (self.require_cert or self.require_snapshot):
            return True, ""
        await self.prepare()
        fid = _row_int(row, "id")
        if self.require_cert:
            cert = (self._certs or {}).get(fid)
            if cert is None:
                detail = ""
                if self.chain.get("errors"):
                    detail = "（proof chain errors: " + "; ".join(self.chain["errors"][:2]) + "）"
                return False, (f"finding #{fid} has no offline-valid ProofObject certificate"
                               f"{detail}")
        if self.require_snapshot:
            refs = _evidence_snapshot.coerce_exchange_ids(_row_get(row, "traffic_refs"))
            quotes = _evidence_snapshot.quote_lines(_row_get(row, "evidence_quotes"))
            key = (tuple(refs), tuple(quotes))
            res = self._snap_cache.get(key)
            if res is None:
                res = await _evidence_snapshot.verify_refs(
                    self.store, self.task_id, refs, require_snapshot=True,
                    require_complete=True, quotes=quotes, require_quotes=True)
                self._snap_cache[key] = res
            if not res.get("ok"):
                return False, "snapshot gate: " + "; ".join(res.get("errors") or ["failed"])
        return True, ""

    async def ok(self, row: Any, *, settings: Any = None) -> bool:
        return bool((await self.check(row, settings=settings))[0])


async def proof_cert_gate(store: Any, task_id: str, *, settings: Any = None) -> ProofCertGate:
    """Build (and pre-load) a :class:`ProofCertGate` for a task."""
    gate = ProofCertGate(store, task_id, settings=settings)
    return await gate.prepare()


async def verified_with_proof_checked(store: Any, task_id: str, row: Any, *,
                                      settings: Any = None) -> tuple[bool, str]:
    """Legacy predicate + flag-gated certificate/snapshot checks for one finding."""
    gate = await proof_cert_gate(store, task_id, settings=settings)
    return await gate.check(row, settings=settings)


async def filter_proof_backed_findings(store: Any, task_id: str,
                                       findings: Sequence[Any], *,
                                       settings: Any = None) -> list[Any]:
    """Drop findings that fail the flag-gated certificate/snapshot checks."""
    gate = await proof_cert_gate(store, task_id, settings=settings)
    if not gate.active:
        return list(findings or [])
    shadow = await proof_gate_shadow_enabled(store, task_id, settings=settings)
    out: list[Any] = []
    for row in findings or []:
        ok, why = await gate.check(row, settings=settings)
        if ok:
            out.append(row)
        elif shadow:
            # 灰度：保留为 proof，但记录本应被拦下的原因，供观察误伤后再切 enforce。
            await note_proof_gate_shadow(store, task_id, gate="proof_cert/snapshot",
                                         why=why)
            out.append(row)
    return out


async def proof_gate_shadow_enabled(store: Any, task_id: str, *,
                                    settings: Any = None) -> bool:
    """Whether the strong evidence gates should only observe (not block) failures."""
    return _flag_enabled(store, "proof_gate_shadow", False, settings=settings)


async def note_proof_gate_shadow(store: Any, task_id: str, *, gate: str,
                                 why: str) -> bool:
    """Record one distinct shadow-gate failure as activity (deduped per task)."""
    tid = str(task_id or "").strip()
    if not tid or store is None:
        return False
    try:
        key = f"proof_gate_shadow:{tid}"
        seen = await store.get_setting(key, {}) or {}
        if not isinstance(seen, dict):
            seen = {}
        digest = hashlib.sha1(f"{gate}:{why}".encode("utf-8", "replace")).hexdigest()[:12]
        if digest in seen:
            return False
        seen[digest] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if len(seen) > 60:
            for old in list(seen)[: len(seen) - 60]:
                seen.pop(old, None)
        await store.set_setting(key, seen)
        await store.add_activity(
            tid, 0, 0, "system", "证据强门禁 shadow（未阻断）",
            f"{gate} 本应拦截但当前为灰度观察：{str(why)[:500]}；"
            "切 enforce 前请先核对是否误伤真实证据。",
            kind="system")
        return True
    except Exception:  # noqa: BLE001 - shadow logging must never break a gate
        return False


# Generic goal/evidence words that carry no target-specific meaning.  Kept small:
# domain words like 管理员/密码/登录/会话/注入/文件/用户/数据 are NOT filtered.
_GENERIC_GOAL_TERMS = frozenset({
    "目标", "任务", "漏洞", "验证", "测试", "确认", "证据", "结果", "发现", "成功",
    "复现", "系统", "需要", "当前", "可以", "进行", "是否", "所有", "相关", "通过",
    "完成", "检查", "分析", "利用", "证明", "影响", "取得", "获取", "获得", "存在",
    "多个", "一个", "以及", "并且", "我们", "这个", "那个", "已经", "没有", "不能",
    "范围", "级别", "流程", "步骤", "方式", "方法", "可能", "应该", "必须",
    "finding", "findings", "verified", "proof", "vuln_chain", "goal", "evidence",
    "observed", "the", "and", "for", "with", "from", "that", "this", "task", "test",
    "check", "result", "true", "false", "none", "null",
})


def goal_evidence_terms(text: Any) -> set[str]:
    """Extract target-specific terms from a goal (URLs/paths/ASCII words/CJK bigrams)."""
    raw = str(text or "").lower()
    terms: set[str] = set()
    for url in re.findall(r"https?://[^\s'\"<>，。；）)\]]+", raw):
        terms.add(url.rstrip(".,;:，。；）)]"))
    for tok in re.findall(r"[a-z0-9_][a-z0-9_./:-]{2,}", raw):
        tok = tok.strip(".:/-")
        if len(tok) >= 3 and tok not in _GENERIC_GOAL_TERMS:
            terms.add(tok)
            for part in re.split(r"[/:._-]+", tok):
                if len(part) >= 3 and part not in _GENERIC_GOAL_TERMS:
                    terms.add(part)
    for seq in re.findall(r"[\u4e00-\u9fff]{2,}", raw):
        for i in range(len(seq) - 1):
            gram = seq[i:i + 2]
            if gram not in _GENERIC_GOAL_TERMS:
                terms.add(gram)
    return terms


def goal_evidence_relevant(goal_text: Any, evidence_text: Any) -> bool:
    """True when the evidence shares at least one target-specific term with the goal."""
    ev = str(evidence_text or "").lower()
    if not ev.strip():
        return False
    terms = goal_evidence_terms(goal_text)
    return bool(terms) and any(term in ev for term in terms)


async def _augment_goal_evidence(store: Any, task_id: str, evidence: Any) -> str:
    """Append titles/claims of explicitly referenced proofs/findings for relevance checks."""
    ev = str(evidence or "")
    extra: list[str] = []
    try:
        from qsight.core import proof_object as _po

        ids = list(dict.fromkeys(re.findall(r"\bpo_[A-Za-z0-9]+\b", ev)))[:8]
        for pid in ids:
            proof = await _po.get_proof(store, task_id, pid)
            if proof is not None:
                extra.append(str(getattr(proof, "claim", "") or ""))
                extra.append(str(getattr(proof, "scope_asset", "") or ""))
    except Exception:                                            # noqa: BLE001
        pass
    try:
        fids = list(dict.fromkeys(
            int(x) for x in re.findall(r"(?:finding|发现)\s*#?\s*(\d+)", ev, re.I)))[:8]
        if fids:
            marks = ",".join("?" for _ in fids)
            rows = await store._fetchall(
                f"SELECT id,title,evidence FROM findings WHERE task_id=? AND id IN ({marks})",
                (task_id, *fids))
            for r in rows or []:
                d = dict(r)
                extra.append(str(d.get("title") or ""))
    except Exception:                                            # noqa: BLE001
        pass
    return (ev + " " + " ".join(x for x in extra if x)).strip()


async def goal_evidence_ok(store: Any, task_id: str, goal_text: Any,
                           evidence_text: Any) -> bool:
    """Strict goal/evidence relevance check with proof/finding reference enrichment."""
    ev = await _augment_goal_evidence(store, task_id, evidence_text)
    return goal_evidence_relevant(goal_text, ev)


async def strict_goal_evidence_gate(store: Any, task_id: str, *,
                                    settings: Any = None) -> tuple[bool, str]:
    """Check every proven exploration goal's evidence is relevant to its text.

    Enabled only by ``strict_goal_evidence`` (default off).  A proven goal with
    empty evidence or no target-specific overlap is rejected with the goal ids;
    the helper never mutates the goals.  Integration points: ``engagement``
    completion/assessment gates.  ``task.auto_prove_goals``/``finalize`` can call
    this helper as well (not modified in this change due to write scope).
    """
    if not _flag_enabled(store, "strict_goal_evidence", False, settings=settings):
        return True, ""
    try:
        rows = await store._fetchall(
            "SELECT id,summary,detail,state FROM exploration_nodes"
            " WHERE task_id=? AND kind='goal'", (task_id,))
    except Exception as exc:                                     # noqa: BLE001
        return False, f"strict goal evidence gate: cannot read goals ({type(exc).__name__})"
    bad: list[int] = []
    checked = 0
    for r in rows or []:
        d = dict(r)
        if str(d.get("state") or "") != "proven":
            continue
        checked += 1
        goal_text = str(d.get("summary") or "")
        evidence_text = str(d.get("detail") or "")
        if not evidence_text.strip():
            bad.append(int(d.get("id") or 0))
            continue
        if not await goal_evidence_ok(store, task_id, goal_text, evidence_text):
            bad.append(int(d.get("id") or 0))
    if bad:
        return False, ("严格目标证据门禁：已证明目标 "
                       + "、".join(f"#{x}" for x in bad[:8])
                       + " 的证明证据为空或与目标文本不相关（strict_goal_evidence）")
    return True, ""


__all__ = [
    "MIN_VERIFIED_PROOF_LEVEL",
    "VERIFIED_IMPACT_STATES",
    "INSUFFICIENT_PROOF_SQL",
    "PROOF_CONSISTENT_VERIFIED_SQL",
    "PROOF_GATE_NOTE",
    "CREDENTIAL_IMPACT_CAP",
    "TRANSIENT_AUTH_NOTE",
    "NEGATIVE_VERIFY_STATES",
    "proof_sufficient",
    "effective_verify_state",
    "verified_with_proof",
    "has_login_success_evidence",
    "has_authenticated_business_evidence",
    "credential_login_only",
    "transient_auth_failure",
    "effective_impact_state",
    "ProofCertGate",
    "proof_cert_gate",
    "verified_with_proof_checked",
    "filter_proof_backed_findings",
    "proof_gate_shadow_enabled",
    "note_proof_gate_shadow",
    "goal_evidence_terms",
    "goal_evidence_relevant",
    "goal_evidence_ok",
    "strict_goal_evidence_gate",
    "record_verification_evidence",
    "promote_finding_from_verification",
    "negative_review_time",
    "normalize_exchange_ids",
    "new_evidence_after_negative",
]
