"""Auditable quality metrics for a task (evidence/proof/claim consistency).

These are deliberately *observable* counts, not a claimed ground-truth
precision: we can prove that every currently-verified finding has a proof-backed
quote, that high/critical findings were verified, and that no currently-verified
finding claims an admin takeover while the task has no valid admin session.
"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
from typing import Any, Iterable, Mapping

from qsight.core import impact_evidence as _ie

#: ``verify_state`` values that count as a verified finding.  Kept here so
#: telemetry / run scorecard use exactly the same definition as quality metrics.
VERIFIED_STATES: frozenset[str] = frozenset({"verified", "impact-proven"})
#: ``impact_state`` values that count as impact-proven.
IMPACT_PROVEN_STATES: frozenset[str] = frozenset({"impact-proven", "proven"})

_TAKEOVER_STRONG_RE = re.compile(
    r"接管|account\s+takeover|已获得.{0,8}(?:admin|管理员).{0,6}(?:会话|权限|控制)", re.I)
_LOGIN_SUCCESS_RE = re.compile(
    r"成功登录|登录成功|已登录|logged\s+in|session[_ ]?valid", re.I)
# A generic "login succeeded" is not an application-admin takeover. Require
# admin/back-office context in the finding's own title/root cause; phpMyAdmin
# (or a same-named helper) must not trip the admin-word branch.
_ADMIN_CONTEXT_RE = re.compile(
    r"管理员|后台|管理面板|管理控制台|dashboard|/ops/|administrator|"
    r"(?<![a-z])admin(?![a-z])", re.I)
_TAKEOVER_NEG_RE = re.compile(
    r"未|没有|无法|不能|失败|错误|无效|并非|不是|排除|未成功|"
    r"failed|invalid|unable|not\s+successful|cannot", re.I)


def _row(row: Any, key: str, default: Any = "") -> Any:
    if isinstance(row, Mapping):
        return row.get(key, default)
    try:
        return row[key]
    except Exception:
        return default


def _meta(row: Any) -> dict[str, Any]:
    raw = _row(row, "meta", {})
    if isinstance(raw, dict):
        return raw
    try:
        val = json.loads(raw or "{}")
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


def _admin_credential_valid(row: Any) -> bool:
    meta = _meta(row)
    username = str(_row(row, "username", "") or meta.get("username") or "").strip().lower()
    if username not in ("admin", "administrator"):
        return False
    status = str(meta.get("session_status") or "").strip().lower()
    if status == "verified":
        return True
    return meta.get("session_valid") is True and status not in ("candidate", "expired", "stale")


def is_proof_backed(row: Any) -> bool:
    """True when a finding carries proof-level>=3 and a non-empty quote.

    This is the *primary* definition of "verified" for KPI ratios
    (``tokens_per_verified`` / ``verified_per_million_tokens``).  Raw
    ``verify_state`` counts are still reported alongside it for comparison.
    """
    try:
        level = int(_row(row, "proof_level", 0) or 0)
    except (TypeError, ValueError):
        level = 0
    quotes = str(_row(row, "evidence_quotes", "") or "").strip()
    return level >= 3 and bool(quotes)


def _finding_proof_backed(row: Any) -> bool:
    """Backward-compatible private alias for :func:`is_proof_backed`."""
    return is_proof_backed(row)


def _proof_finding_id(proof: Any) -> int:
    raw: Any = None
    if isinstance(proof, Mapping):
        raw = proof.get("finding_id")
    else:
        raw = getattr(proof, "finding_id", None)
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def _impact_proof_map(impact_rows: Iterable[Any],
                      proof_rows: Iterable[Any]) -> dict[int, list[Any]]:
    """Associate ProofObjects to impact-proven findings.

    Proofs with a positive ``finding_id`` are bound to that finding. Proofs
    without one (e.g. hand-written test fixtures) are attached only when the
    association is unambiguous: exactly one impact-proven finding, or exactly
    one impact-proven chain claim. Otherwise they are ignored.
    """
    rows = list(impact_rows or [])
    by_fid: dict[int, list[Any]] = {}
    unassigned: list[Any] = []
    for p in proof_rows or []:
        fid = _proof_finding_id(p)
        if fid > 0:
            by_fid.setdefault(fid, []).append(p)
        else:
            unassigned.append(p)
    chain_claims = [r for r in rows if _ie.is_chain_claim(r)]
    out: dict[int, list[Any]] = {}
    for r in rows:
        try:
            fid = int(_row(r, "id", 0) or 0)
        except (TypeError, ValueError):
            fid = 0
        ps = list(by_fid.get(fid, []))
        if unassigned and (
                len(rows) == 1
                or (len(chain_claims) == 1 and r is chain_claims[0])):
            ps = ps + list(unassigned)
        out[fid] = ps
    return out


def _root_cause_key(row: Any) -> str:
    """Normalized dedupe key for a finding's root cause.

    Uses the stored ``root_cause_key`` when present (target|params|vulnclass|
    root_cause, see db/rows.py). Old rows / partial queries fall back to a
    normalized ``root_cause`` / ``title`` so the count stays meaningful.
    """
    raw = str(_row(row, "root_cause_key", "") or "").strip()
    if raw:
        return "key:" + re.sub(r"\s+", " ", raw).strip().lower()
    for field in ("root_cause", "title"):
        val = str(_row(row, field, "") or "").strip()
        if val:
            return field + ":" + re.sub(r"\s+", " ", val).strip().lower()
    return ""


def _takeover_claim(row: Any) -> bool:
    blob = " ".join(str(_row(row, k, "") or "") for k in
                    ("title", "root_cause", "evidence", "verify_note"))
    for m in _TAKEOVER_STRONG_RE.finditer(blob):
        window = blob[max(0, m.start() - 24):m.end() + 24]
        if _TAKEOVER_NEG_RE.search(window):
            continue
        return True
    claim_ctx = " ".join(str(_row(row, k, "") or "") for k in ("title", "root_cause"))
    if not _ADMIN_CONTEXT_RE.search(claim_ctx):
        return False
    for m in _LOGIN_SUCCESS_RE.finditer(blob):
        window = blob[max(0, m.start() - 24):m.end() + 24]
        if _TAKEOVER_NEG_RE.search(window):
            continue
        return True
    return False


def summarize_quality(
    *,
    findings: Iterable[Any] | None,
    credentials: Iterable[Any] | None,
    corrections: Iterable[Any] | None,
    proofs: Iterable[Any] | None = None,
    tokens: int = 0,
    llm_calls: int = 0,
    traffic: Mapping[Any, Iterable[Any]] | None = None,
) -> dict[str, Any]:
    """Compute quality/proof consistency metrics from already-fetched rows.

    ``traffic`` optionally maps finding id -> bound exchange rows
    (finding.traffic_refs + proof evidence_refs). When omitted, chain impact
    binding can only be satisfied by a ``chain_steps`` ProofObject; chain
    claims linked to a real impact response in traffic are counted as
    ``impact_proven_chain_bound_by_traffic`` / ``impact_proven_chain_gap=0``
    only when traffic is supplied (see :func:`task_quality`).
    """
    rows = [r for r in (findings or []) if str(_row(r, "status", "") or "") != "merged"]
    verified = [r for r in rows if str(_row(r, "verify_state", "") or "") in VERIFIED_STATES]
    proof_verified = [r for r in verified if _finding_proof_backed(r)]
    # Merged duplicates are not independent findings (so they stay out of the
    # canonical headcount), but a merged row with verified+proof is still real
    # verification work.  Expose it separately so merged evidence is not lost
    # and tokens/verified can be read under both scopes.
    merged_rows = [r for r in (findings or [])
                   if str(_row(r, "status", "") or "").strip().lower() == "merged"]
    merged_verified_proof = [
        r for r in merged_rows
        if str(_row(r, "verify_state", "") or "") in VERIFIED_STATES
        and _finding_proof_backed(r)]
    impact_proven = [r for r in rows if str(_row(r, "impact_state", "") or "").lower()
                     in IMPACT_PROVEN_STATES]
    impact_proven_proof = [r for r in impact_proven if r in proof_verified]
    refuted = [r for r in rows if str(_row(r, "verify_state", "") or "") in
               ("not_reproduced", "discarded")]
    high_critical = [r for r in rows if str(_row(r, "severity", "") or "").lower()
                     in ("high", "critical")]
    high_crit_refuted = [r for r in high_critical if str(
        _row(r, "verify_state", "") or "") in ("not_reproduced", "discarded")]
    high_crit_assessable = [r for r in high_critical if r not in high_crit_refuted]
    high_crit_proof = [r for r in high_critical if _finding_proof_backed(r)
                       and str(_row(r, "verify_state", "") or "") in
                       ("verified", "impact-proven")]
    unverified_high = [r for r in high_crit_assessable if r not in high_crit_proof]

    valid_admin = any(_admin_credential_valid(c) for c in (credentials or []))
    takeover_claims = [r for r in verified if _takeover_claim(r)]
    takeover_unbacked = [] if valid_admin else takeover_claims

    downgrades = 0
    for c in corrections or []:
        old = str(_row(c, "old_status", "") or "").lower()
        new = str(_row(c, "new_status", "") or "").lower()
        if old in ("verified", "impact-proven") and new in (
                "refuted", "not_reproduced", "discarded"):
            downgrades += 1

    n_verified = len(verified)
    n_proof = len(proof_verified)
    tokens = int(tokens or 0)
    llm_calls = int(llm_calls or 0)
    proof_rows = list(proofs or [])
    chain_proofs = 0
    chain_steps_total = 0
    for p in proof_rows:
        steps: Any = []
        if isinstance(p, Mapping):
            steps = p.get("chain_steps")
            if not steps and isinstance(p.get("extra"), Mapping):
                steps = p.get("extra", {}).get("chain_steps")
        else:
            extra = getattr(p, "extra", None)
            if isinstance(extra, Mapping):
                steps = extra.get("chain_steps")
        if isinstance(steps, (list, tuple)) and steps:
            chain_proofs += 1
            chain_steps_total += len(steps)

    # ---- chain impact evidence binding (诚实口径) ----------------------- #
    traffic_map: Mapping[Any, Any] = traffic if isinstance(traffic, Mapping) else {}
    proof_map = _impact_proof_map(impact_proven, proof_rows)
    impact_with_chain_proof = 0
    chain_claim_ids: list[int] = []
    chain_gap_ids: list[int] = []
    chain_without_chain_steps = 0
    chain_bound_by_traffic = 0
    for r in impact_proven:
        try:
            fid = int(_row(r, "id", 0) or 0)
        except (TypeError, ValueError):
            fid = 0
        row_proofs = proof_map.get(fid, [])
        row_steps = _ie.proof_chain_steps(row_proofs)
        if row_steps:
            impact_with_chain_proof += 1
        if not _ie.is_chain_claim(r):
            continue
        chain_claim_ids.append(fid)
        flows = traffic_map.get(fid)
        if flows is None:
            flows = traffic_map.get(str(fid))
        ev = _ie.evaluate_chain_impact(r, flows or [], row_proofs)
        bound = bool(ev.get("bound"))
        if not row_steps:
            chain_without_chain_steps += 1
        if not bound:
            chain_gap_ids.append(fid)
        elif not row_steps:
            chain_bound_by_traffic += 1

    rc_keys = [_root_cause_key(r) for r in verified]
    distinct_root_causes = len({k for k in rc_keys if k})

    def _ratio(num: int, den: int) -> float:
        return round(num / den, 4) if den else 0.0

    return {
        "findings_total": len(rows),
        "verified": n_verified,
        "proof_verified": n_proof,
        "proof_coverage": _ratio(n_proof, n_verified),
        "impact_proven": len(impact_proven),
        "impact_proven_with_proof": len(impact_proven_proof),
        "impact_proven_rate": _ratio(len(impact_proven_proof), n_proof),
        "proof_objects": len(proof_rows),
        "proofs_with_chain_steps": chain_proofs,
        "chain_steps_total": chain_steps_total,
        "chain_proof_coverage": _ratio(chain_proofs, len(proof_rows)),
        "impact_proven_with_chain_proof": impact_with_chain_proof,
        "impact_proven_chain_claim": len(chain_claim_ids),
        "impact_proven_chain_gap": len(chain_gap_ids),
        "impact_proven_chain_claim_ids": chain_claim_ids,
        "impact_proven_chain_gap_ids": chain_gap_ids,
        # 链式声明但 ProofObject 无 chain_steps（即使 traffic 已绑定真实影响也缺
        # 结构化链证明）；用于区分"缺正式链证明"与"证据完全未绑定"。
        "impact_proven_chain_claim_without_chain_steps": chain_without_chain_steps,
        # 链式声明无 chain_steps、但绑定流量中确有真实影响响应（未封顶）。
        "impact_proven_chain_bound_by_traffic": chain_bound_by_traffic,
        "verified_distinct_root_causes": distinct_root_causes,
        "verified_distinct_root_causes_rate": _ratio(distinct_root_causes, n_verified),
        "refuted": len(refuted),
        "high_critical_total": len(high_critical),
        "refuted_high_critical": len(high_crit_refuted),
        "assessable_high_critical": len(high_crit_assessable),
        "high_critical_verified_proof": len(high_crit_proof),
        "high_critical_verified_proof_rate": _ratio(len(high_crit_proof), len(high_critical)),
        "high_critical_verified_proof_rate_assessable": _ratio(
            len(high_crit_proof), len(high_crit_assessable)),
        "unverified_high_critical": len(unverified_high),
        "verified_takeover_claims": len(takeover_claims),
        "verified_takeover_without_valid_admin_session": len(takeover_unbacked),
        "valid_admin_session": bool(valid_admin),
        "verified_claim_downgrades": downgrades,
        "tokens": tokens,
        "llm_calls": llm_calls,
        # 口径（2026-01 修正）：主指标优先 proof-backed verified（proof_level>=3
        # 且 evidence_quotes 非空），raw verify_state 计数保留为 *_raw 对照。
        # 这样 tokens_per_verified / verified_per_million_tokens 不会被“无引用
        # 的 verified”稀释，同时仍可审计原始 verified 口径。
        "verified_raw": n_verified,
        "verified_proof_backed": n_proof,
        "verified_merged_proof_backed": len(merged_verified_proof),
        "verified_total_proof_backed": n_proof + len(merged_verified_proof),
        "tokens_per_verified_basis": "proof_backed",
        "tokens_per_verified": round(tokens / n_proof) if n_proof else 0,
        "tokens_per_verified_total": (
            round(tokens / (n_proof + len(merged_verified_proof)))
            if (n_proof + len(merged_verified_proof)) else 0),
        "tokens_per_verified_raw": round(tokens / n_verified) if n_verified else 0,
        "tokens_per_proof_verified": round(tokens / n_proof) if n_proof else 0,
        "tokens_per_impact": round(tokens / len(impact_proven_proof)) if impact_proven_proof else 0,
        "tokens_per_impact_raw": round(tokens / len(impact_proven)) if impact_proven else 0,
        "verified_per_million_tokens": round(n_proof * 1_000_000 / tokens, 2) if tokens else 0.0,
        "verified_per_million_tokens_total": (
            round((n_proof + len(merged_verified_proof)) * 1_000_000 / tokens, 2)
            if tokens else 0.0),
        "verified_per_million_tokens_raw": (
            round(n_verified * 1_000_000 / tokens, 2) if tokens else 0.0),
    }


async def task_quality(store: Any, task_id: str) -> dict[str, Any]:
    """Fetch current rows and return :func:`summarize_quality` for one task."""
    tid = str(task_id or "")
    findings: list[Any] = []
    credentials: list[Any] = []
    corrections: list[Any] = []
    proofs: list[Any] = []
    tokens = 0
    calls = 0
    with contextlib.suppress(Exception):
        findings = await store._fetchall(
            "SELECT id,title,COALESCE(evidence,'') evidence,COALESCE(root_cause,'') root_cause,"
            " COALESCE(verify_state,'') verify_state,COALESCE(impact_state,'') impact_state,"
            " COALESCE(proof_level,0) proof_level,COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(severity,'') severity,COALESCE(status,'') status,"
            " COALESCE(verify_note,'') verify_note,"
            " COALESCE(root_cause_key,'') root_cause_key,"
            " COALESCE(traffic_refs,'[]') traffic_refs"
            " FROM findings WHERE task_id=?", (tid,)) or []
    with contextlib.suppress(Exception):
        credentials = await store._fetchall(
            "SELECT id,username,meta FROM credentials WHERE task_id=?", (tid,)) or []
    with contextlib.suppress(Exception):
        corrections = await store._fetchall(
            "SELECT old_status,new_status FROM claim_corrections WHERE task_id=?",
            (tid,)) or []
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) n, COALESCE(SUM(COALESCE(prompt_tokens,0)"
            "+COALESCE(completion_tokens,0)),0) t FROM llm_records WHERE task_id=?",
            (tid,))
        calls = int((row["n"] if row is not None else 0) or 0)
        tokens = int((row["t"] if row is not None else 0) or 0)
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po

        proofs = await _po.get_proof_chain(store, tid)
    traffic: dict[int, list[Any]] = {}
    with contextlib.suppress(Exception):
        traffic = await _chain_traffic(store, tid, findings, proofs)
    return summarize_quality(findings=findings, credentials=credentials,
                             corrections=corrections, proofs=proofs,
                             tokens=tokens, llm_calls=calls, traffic=traffic)


def task_quality_sync(conn: sqlite3.Connection, task_id: str) -> dict[str, Any]:
    """Synchronous variant of :func:`task_quality` for read-only SQLite CLIs.

    Chain-impact traffic binding is not loaded here (no exchanges fetch), so
    ``impact_proven_chain_bound_by_traffic`` stays 0; every other metric is
    computed identically from the same rows.  ``conn.row_factory`` must be
    ``sqlite3.Row``.  Older/partial test schemas without ``root_cause_key`` /
    ``traffic_refs`` are tolerated via a reduced projection.
    """
    tid = str(task_id or "")

    def _dicts(sql: str, args: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]

    try:
        findings = _dicts(
            "SELECT id,title,COALESCE(evidence,'') evidence,COALESCE(root_cause,'') root_cause,"
            " COALESCE(verify_state,'') verify_state,COALESCE(impact_state,'') impact_state,"
            " COALESCE(proof_level,0) proof_level,COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(severity,'') severity,COALESCE(status,'') status,"
            " COALESCE(verify_note,'') verify_note,"
            " COALESCE(root_cause_key,'') root_cause_key,"
            " COALESCE(traffic_refs,'[]') traffic_refs"
            " FROM findings WHERE task_id=?", (tid,))
    except sqlite3.OperationalError:
        findings = _dicts(
            "SELECT id,title,COALESCE(evidence,'') evidence,COALESCE(root_cause,'') root_cause,"
            " COALESCE(verify_state,'') verify_state,COALESCE(impact_state,'') impact_state,"
            " COALESCE(proof_level,0) proof_level,COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(severity,'') severity,COALESCE(status,'') status,"
            " COALESCE(verify_note,'') verify_note"
            " FROM findings WHERE task_id=?", (tid,))
    try:
        credentials = _dicts(
            "SELECT id,username,meta FROM credentials WHERE task_id=?", (tid,))
    except sqlite3.OperationalError:
        credentials = []
    try:
        corrections = _dicts(
            "SELECT old_status,new_status FROM claim_corrections WHERE task_id=?", (tid,))
    except sqlite3.OperationalError:
        corrections = []
    calls = tokens = 0
    try:
        row = conn.execute(
            "SELECT COUNT(*) n, COALESCE(SUM(COALESCE(prompt_tokens,0)"
            "+COALESCE(completion_tokens,0)),0) t FROM llm_records WHERE task_id=?",
            (tid,)).fetchone()
        if row is not None:
            calls = int(row["n"] or 0)
            tokens = int(row["t"] or 0)
    except sqlite3.OperationalError:
        pass
    proofs: list[Any] = []
    try:
        prow = conn.execute(
            "SELECT value FROM settings WHERE key=?",
            (f"proof.v2.{tid}",)).fetchone()
        if prow is not None:
            doc = json.loads(prow["value"] or "{}")
            if isinstance(doc, dict):
                proofs = list(doc.get("items") or [])
    except Exception:  # noqa: BLE001 - corrupt/absent proof doc must not break metrics
        proofs = []
    return summarize_quality(
        findings=findings, credentials=credentials, corrections=corrections,
        proofs=proofs, tokens=tokens, llm_calls=calls)


async def _chain_traffic(store: Any, task_id: str, findings: Iterable[Any],
                         proofs: Iterable[Any]) -> dict[int, list[Any]]:
    """Load bound traffic for impact-proven chain claims (traffic_refs + proof refs)."""
    rows = [r for r in (findings or [])
            if str(_row(r, "status", "") or "") != "merged"
            and str(_row(r, "impact_state", "") or "").lower()
            in ("impact-proven", "proven")]
    chain_rows = [r for r in rows if _ie.is_chain_claim(r)]
    if not chain_rows:
        return {}
    proof_map = _impact_proof_map(rows, list(proofs or []))
    refs_by_fid: dict[int, list[int]] = {}
    all_ids: list[int] = []
    for r in chain_rows:
        try:
            fid = int(_row(r, "id", 0) or 0)
        except (TypeError, ValueError):
            fid = 0
        ids = _ie.bound_exchange_ids(row=r, proofs=proof_map.get(fid, []))
        refs_by_fid[fid] = ids
        for eid in ids:
            if eid not in all_ids:
                all_ids.append(eid)
    if not all_ids:
        return {fid: [] for fid in refs_by_fid}
    all_ids = all_ids[:400]
    exchanges: dict[int, Any] = {}
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        marks = ",".join("?" for _ in all_ids)
        with contextlib.suppress(Exception):
            ex_rows = await fetchall(
                "SELECT id,method,url,status,req_body,resp_body FROM exchanges"
                f" WHERE task_id=? AND id IN ({marks})",
                (str(task_id), *all_ids)) or []
            for ex in ex_rows:
                try:
                    eid = int(_row(ex, "id", 0) or 0)
                except (TypeError, ValueError):
                    continue
                if eid > 0:
                    exchanges[eid] = dict(ex) if not isinstance(ex, Mapping) else ex
    out: dict[int, list[Any]] = {}
    for fid, ids in refs_by_fid.items():
        out[fid] = [exchanges[e] for e in ids if e in exchanges]
    return out


__all__ = [
    "IMPACT_PROVEN_STATES", "VERIFIED_STATES", "is_proof_backed", "summarize_quality",
    "task_quality", "task_quality_sync",
]
