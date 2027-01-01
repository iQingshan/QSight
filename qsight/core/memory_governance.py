"""Knowledge回灌治理：verified-only 写入闸门、可追溯 provenance、可撤回记忆。

问题：经验库（RAG）过去只要调用 ``add_knowledge`` / ``ingest`` 就会写入，没人
核对"这条经验背后有没有 verified / proof-backed / impact-proven 证据"，也缺少
统一的撤回和审计入口。

本模块提供（不改 ``experience_gate`` / ``capability_transfer`` 的既有语义）：

* ``authorize_write`` - 写入前闸门。``rag_verified_only`` 关闭时完全放行（旧行为）；
  开启时只允许来源任务带 verified / proof-backed / impact-proven 证据的经验进入
  可复用记忆。证据判定复用 ``experience_gate.can_record``，并额外识别
  ``proof_level>=3 + evidence_quotes 非空`` 的 proof-backed finding。
* ``record_knowledge_provenance`` - 每条新记忆写一行治理记录（证据状态、证据
  finding id、是否过闸、来源），写入失败只告警，不阻断旧路径。
* ``audit_knowledge`` / ``provenance_stats`` - 审计现存记忆：证据是否仍有效、
  是否已被撤回、哪些需要按证据失效撤回。
* ``withdraw_task_knowledge`` - 按来源任务或 knowledge id 撤回：只标记
  ``knowledge.status='deprecated'`` + 治理表 ``withdrawn``，不物理删除。
* ``withdraw_invalid_knowledge`` - 之前带 verified 证据写入、但来源任务现在已无
  有效证据的记忆，批量标记撤回（幂等）。

治理数据放在独立表 ``knowledge_governance`` / ``knowledge_governance_events``，
由 :func:`ensure_schema` 懒迁移 + 幂等建表（不修改 ``db/schema.sql`` 与
``db/base.py``，也不依赖 store 的集中迁移）。

CLI::

    python -m qsight.core.memory_governance audit [--db data/qsight.db]
    python -m qsight.core.memory_governance stats
    python -m qsight.core.memory_governance withdraw --task-id T [--reason ...]
    python -m qsight.core.memory_governance withdraw --knowledge-id N
    python -m qsight.core.memory_governance withdraw-invalid [--include-missing-tasks]
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qsight.core import experience_gate

SCHEMA_VERSION = 1
GOVERNANCE_TABLE = "knowledge_governance"
EVENTS_TABLE = "knowledge_governance_events"
VERIFIED_EVIDENCE_STATES = ("verified", "proof-backed", "impact-proven")
UNVERIFIED_STATE = "unverified"
MIN_PROOF_LEVEL = 3
TRUTHY = frozenset({"1", "true", "yes", "y", "on"})
_VERIFIED_ONLY_ENV = ("QS_RAG_VERIFIED_ONLY", "ARTEX_RAG_VERIFIED_ONLY")
_SCHEMA_READY_ATTR = "_memory_governance_ready"

logger = logging.getLogger(__name__)

_DDL = (
    f"""
    CREATE TABLE IF NOT EXISTS {GOVERNANCE_TABLE} (
        knowledge_id     INTEGER PRIMARY KEY,
        source_task_id   TEXT NOT NULL DEFAULT '',
        kind             TEXT NOT NULL DEFAULT '',
        evidence_state   TEXT NOT NULL DEFAULT 'unverified',
        evidence_refs    TEXT NOT NULL DEFAULT '[]',
        evidence_detail  TEXT NOT NULL DEFAULT '{{}}',
        gated            INTEGER NOT NULL DEFAULT 0,
        status           TEXT NOT NULL DEFAULT 'active',
        source           TEXT NOT NULL DEFAULT '',
        recorded_at      TEXT NOT NULL DEFAULT '',
        withdrawn_at     TEXT NOT NULL DEFAULT '',
        withdraw_reason  TEXT NOT NULL DEFAULT ''
    )
    """,
    f"CREATE INDEX IF NOT EXISTS idx_kgov_task ON {GOVERNANCE_TABLE}(source_task_id, status)",
    f"CREATE INDEX IF NOT EXISTS idx_kgov_status ON {GOVERNANCE_TABLE}(status)",
    f"""
    CREATE TABLE IF NOT EXISTS {EVENTS_TABLE} (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        ts               TEXT NOT NULL,
        action           TEXT NOT NULL,
        knowledge_id     INTEGER NOT NULL DEFAULT 0,
        source_task_id   TEXT NOT NULL DEFAULT '',
        evidence_state   TEXT NOT NULL DEFAULT '',
        reason           TEXT NOT NULL DEFAULT '',
        detail           TEXT NOT NULL DEFAULT '{{}}'
    )
    """,
    f"CREATE INDEX IF NOT EXISTS idx_kgov_events_task ON {EVENTS_TABLE}(source_task_id, id)",
)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _json_loads(raw: Any, default: Any) -> Any:
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw) if raw else default
    except Exception:
        return default


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value == 1
    return str(value).strip().lower() in TRUTHY


def _proof_backed(state: Any, proof_level: Any, quotes: Any) -> bool:
    if str(state or "").strip().lower() != "verified":
        return False
    try:
        level = int(float(proof_level or 0))
    except (TypeError, ValueError):
        level = 0
    return level >= MIN_PROOF_LEVEL and bool(str(quotes or "").strip())


def _empty_evidence(task_id: str = "") -> dict[str, Any]:
    return {
        "task_id": task_id,
        "task_found": False,
        "qualified": False,
        "state": UNVERIFIED_STATE,
        "verified": 0,
        "proof_backed": 0,
        "impact_proven": 0,
        "findings_total": 0,
        "evidence_refs": [],
        "gate_ok": False,
        "reason": "no_source_task" if not task_id else "no_verified_evidence",
    }


# --------------------------------------------------------------------------- #
# schema (idempotent lazy migration)
# --------------------------------------------------------------------------- #
async def ensure_schema(store: Any) -> bool:
    """Create governance tables/indexes if missing.  Idempotent and safe.

    Deliberately mirrors ``db.rows.ensure_finding_origin_column``: it runs on the
    main connection without taking ``store._write_lock`` so callers may invoke it
    from inside their own write paths without deadlocking.  Never raises.
    """
    if getattr(store, _SCHEMA_READY_ATTR, False):
        return True
    try:
        db = store.db
        for statement in _DDL:
            await db.execute(statement)
        await db.commit()
        with contextlib.suppress(Exception):
            setattr(store, _SCHEMA_READY_ATTR, True)
        return True
    except Exception as exc:
        logger.warning("memory governance: ensure_schema failed: %s", exc)
        return False


# --------------------------------------------------------------------------- #
# setting resolution
# --------------------------------------------------------------------------- #
def resolve_verified_only(*, explicit: Any = None, settings: Any = None,
                          store: Any = None) -> bool:
    """Resolve ``rag_verified_only``: explicit > env > settings/store > default False."""
    if explicit is not None:
        return _truthy(explicit)
    for env_name in _VERIFIED_ONLY_ENV:
        raw = os.environ.get(env_name)
        if raw is not None and raw.strip() != "":
            return _truthy(raw)
    candidates: list[Any] = []
    if settings is not None:
        candidates.append(settings)
    if store is not None:
        candidates.append(getattr(store, "settings", None))
    for candidate in candidates:
        if candidate is None:
            continue
        if isinstance(candidate, Mapping):
            if "rag_verified_only" in candidate:
                return _truthy(candidate.get("rag_verified_only"))
            continue
        value = getattr(candidate, "rag_verified_only", None)
        if value is not None:
            return _truthy(value)
    try:
        from qsight.config import get_settings

        return _truthy(getattr(get_settings(), "rag_verified_only", False))
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# evidence evaluation (reuse experience_gate)
# --------------------------------------------------------------------------- #
async def evaluate_task_evidence(store: Any, task_id: str) -> dict[str, Any]:
    """Evaluate whether a task currently backs reusable memory with real evidence.

    ``qualified`` is true when the task has at least one verified / proof-backed
    / impact-proven finding.  Detection mirrors (and delegates to)
    ``experience_gate.can_record`` so the existing verified-only semantics stay
    the single source of truth; proof-backed state is reported separately.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return _empty_evidence("")
    rows: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        raw = await store._fetchall(
            "SELECT id, COALESCE(verify_state,'unverified') verify_state,"
            " COALESCE(impact_state,'suspected') impact_state,"
            " COALESCE(proof_level,0) proof_level,"
            " COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(status,'') status, COALESCE(disposition,'open') disposition"
            " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'",
            (tid,))
        rows = [dict(r) for r in (raw or [])]
    n_verified = n_proof = n_impact = 0
    refs: list[int] = []
    for row in rows:
        state = str(row.get("verify_state") or "").strip().lower()
        impact = str(row.get("impact_state") or "").strip().lower()
        is_verified = state == "verified" or state == "impact-proven" or impact in (
            "impact-proven", "proven")
        is_impact = impact in ("impact-proven", "proven")
        is_proof = _proof_backed(state, row.get("proof_level"), row.get("evidence_quotes"))
        if is_verified:
            n_verified += 1
        if is_proof:
            n_proof += 1
        if is_impact:
            n_impact += 1
        if is_verified or is_proof or is_impact:
            with contextlib.suppress(TypeError, ValueError):
                fid = int(row.get("id") or 0)
                if fid > 0 and fid not in refs:
                    refs.append(fid)
    gate_ok = False
    gate_reason = ""
    with contextlib.suppress(Exception):
        gate_ok, gate_reason = await experience_gate.can_record(store, tid)
        gate_ok = bool(gate_ok)
    task_found = False
    with contextlib.suppress(Exception):
        task_row = await store._fetchone("SELECT id FROM tasks WHERE id=?", (tid,))
        task_found = task_row is not None
    qualified = bool(gate_ok or n_proof or n_impact)
    if qualified:
        state = "impact-proven" if n_impact else ("proof-backed" if n_proof else "verified")
        reason = str(gate_reason or state)
    else:
        state = UNVERIFIED_STATE
        reason = str(gate_reason or (
            "only verified/proof-backed/impact-proven findings may enter reusable memory"))
    return {
        "task_id": tid,
        "task_found": task_found,
        "qualified": qualified,
        "state": state,
        "verified": n_verified,
        "proof_backed": n_proof,
        "impact_proven": n_impact,
        "findings_total": len(rows),
        "evidence_refs": refs,
        "gate_ok": gate_ok,
        "reason": reason,
    }


async def may_write_experience(store: Any, task_id: str, *, verified_only: Any = None,
                               settings: Any = None) -> tuple[bool, dict[str, Any]]:
    """(allowed, evidence) helper for callers that only need a yes/no verdict."""
    evidence = await evaluate_task_evidence(store, task_id)
    if not resolve_verified_only(explicit=verified_only, settings=settings, store=store):
        return True, evidence
    return bool(str(task_id or "").strip() and evidence["qualified"]), evidence


# --------------------------------------------------------------------------- #
# write gate + provenance recording
# --------------------------------------------------------------------------- #
async def record_event(store: Any, *, action: str, knowledge_id: int = 0,
                       source_task_id: str = "", evidence_state: str = "",
                       reason: str = "", detail: Mapping[str, Any] | None = None,
                       ts: str = "") -> bool:
    """Append a governance audit event (best effort; never raises)."""
    if not await ensure_schema(store):
        return False
    try:
        await store._exec(
            f"INSERT INTO {EVENTS_TABLE}(ts, action, knowledge_id, source_task_id,"
            " evidence_state, reason, detail) VALUES(?,?,?,?,?,?,?)",
            (ts or _utc_now(), str(action or "")[:80], int(knowledge_id or 0),
             str(source_task_id or ""), str(evidence_state or "")[:40],
             str(reason or "")[:500], _json_dumps(dict(detail or {}))[:4000]))
        return True
    except Exception as exc:
        logger.debug("memory governance: record_event failed: %s", exc)
        return False


async def authorize_write(store: Any, *, task_id: str = "", kind: str = "experience",
                          source: str = "rag.ingest", verified_only: Any = None,
                          settings: Any = None) -> dict[str, Any]:
    """Decide whether a knowledge write may proceed.

    When ``rag_verified_only`` is off (default) the decision is always allowed so
    legacy behaviour is untouched; the evidence snapshot is still evaluated so
    provenance statistics remain meaningful.  When on, only tasks with
    verified / proof-backed / impact-proven evidence pass.
    """
    tid = str(task_id or "").strip()
    gated = resolve_verified_only(explicit=verified_only, settings=settings, store=store)
    evidence = await evaluate_task_evidence(store, tid) if tid else _empty_evidence("")
    allowed = (not gated) or bool(tid and evidence["qualified"])
    decision: dict[str, Any] = {
        "allowed": allowed,
        "gated": gated,
        "verified_only": gated,
        "task_id": tid,
        "kind": kind or "",
        "source": source or "",
        "evidence": evidence,
        "evidence_state": evidence["state"] if evidence["qualified"] else UNVERIFIED_STATE,
        "evidence_refs": list(evidence.get("evidence_refs") or []),
        "reason": ("verified_only_disabled" if not gated
                   else (str(evidence.get("reason") or "verified_evidence_required")
                         if not allowed else str(evidence.get("reason") or "verified"))),
    }
    if not allowed:
        await record_event(
            store, action="write_blocked", source_task_id=tid,
            evidence_state=evidence["state"],
            reason=f"verified_only: {decision['reason']}",
            detail={"kind": kind, "source": source,
                    "findings_total": evidence.get("findings_total", 0),
                    "verified": evidence.get("verified", 0)})
        if tid:
            with contextlib.suppress(Exception):
                await store.add_activity(
                    tid, 0, 0, "system", "经验未入库（verified-only）",
                    f"verified-only 闸门：{kind or 'experience'} 未通过证据校验；"
                    f"{decision['reason']}",
                    kind="system")
    elif gated:
        await record_event(
            store, action="write_allowed", source_task_id=tid,
            evidence_state=decision["evidence_state"],
            reason=f"verified_only: {decision['reason']}",
            detail={"kind": kind, "source": source,
                    "evidence_refs": decision["evidence_refs"]})
    return decision


async def record_knowledge_provenance(store: Any, knowledge_id: int, *,
                                      task_id: str = "", kind: str = "",
                                      title: str = "", decision: Mapping[str, Any] | None = None,
                                      source: str = "") -> bool:
    """Attach provenance/evidence metadata to a written knowledge row (best effort)."""
    if not int(knowledge_id or 0):
        return False
    try:
        if not await ensure_schema(store):
            return False
        decision = dict(decision or {})
        tid = str(task_id or decision.get("task_id") or "").strip()
        evidence = decision.get("evidence")
        if not isinstance(evidence, Mapping):
            evidence = (await evaluate_task_evidence(store, tid) if tid
                        else _empty_evidence(""))
        state = str(evidence.get("state") or UNVERIFIED_STATE) if evidence.get(
            "qualified") else UNVERIFIED_STATE
        gated = 1 if (decision.get("verified_only") and decision.get("allowed")) else 0
        refs = _json_dumps(list(evidence.get("evidence_refs") or []))
        detail = _json_dumps({
            "verified": int(evidence.get("verified") or 0),
            "proof_backed": int(evidence.get("proof_backed") or 0),
            "impact_proven": int(evidence.get("impact_proven") or 0),
            "findings_total": int(evidence.get("findings_total") or 0),
            "task_found": bool(evidence.get("task_found")),
            "gate_ok": bool(evidence.get("gate_ok")),
        })
        src = str(source or decision.get("source") or "")[:120]
        await store._exec(
            f"INSERT INTO {GOVERNANCE_TABLE}(knowledge_id, source_task_id, kind,"
            " evidence_state, evidence_refs, evidence_detail, gated, status, source,"
            " recorded_at) VALUES(?,?,?,?,?,?,?, 'active', ?, ?)"
            " ON CONFLICT(knowledge_id) DO UPDATE SET"
            " source_task_id=excluded.source_task_id, kind=excluded.kind,"
            " evidence_state=excluded.evidence_state, evidence_refs=excluded.evidence_refs,"
            " evidence_detail=excluded.evidence_detail, gated=excluded.gated,"
            " source=excluded.source, recorded_at=excluded.recorded_at",
            (int(knowledge_id), tid, str(kind or "")[:60], state, refs, detail, gated,
             src, _utc_now()))
        return True
    except Exception as exc:
        logger.warning("memory governance: record provenance failed for knowledge #%s: %s",
                       knowledge_id, exc)
        return False


# --------------------------------------------------------------------------- #
# audit / stats
# --------------------------------------------------------------------------- #
_AUDIT_SQL = (
    "SELECT k.id, k.kind, k.title, k.task_id,"
    " COALESCE(k.status,'active') status, COALESCE(k.retract_reason,'') retract_reason,"
    " k.created_at, COALESCE(k.hits,0) hits,"
    " g.evidence_state g_evidence_state, g.evidence_refs g_evidence_refs,"
    " g.evidence_detail g_evidence_detail, g.gated g_gated, g.status g_status,"
    " g.source g_source, g.withdrawn_at g_withdrawn_at,"
    " g.withdraw_reason g_withdraw_reason, g.recorded_at g_recorded_at"
    f" FROM knowledge k LEFT JOIN {GOVERNANCE_TABLE} g ON g.knowledge_id=k.id"
)
_AUDIT_FALLBACK_SQL = (
    "SELECT id, kind, title, task_id, created_at FROM knowledge"
)


async def _audit_rows(store: Any, *, limit: int, include_inactive: bool) -> list[dict[str, Any]]:
    sql = _AUDIT_SQL
    if not include_inactive:
        sql += " WHERE COALESCE(k.status,'active')='active'"
    sql += " ORDER BY k.id DESC LIMIT ?"
    try:
        rows = await store._fetchall(sql, (int(limit),))
        return [dict(r) for r in (rows or [])]
    except Exception:
        # Very old DBs may predate status/hits; still audit what exists.
        try:
            rows = await store._fetchall(
                _AUDIT_FALLBACK_SQL + " ORDER BY id DESC LIMIT ?", (int(limit),))
            return [dict(r) for r in (rows or [])]
        except Exception:
            return []


async def audit_knowledge(store: Any, *, limit: int = 500,
                          include_inactive: bool = True) -> dict[str, Any]:
    """Audit stored knowledge against current evidence.

    Returns per-row provenance/evidence state plus a summary:

    * ``evidence_state`` - state recorded at write time (or inferred for legacy
      rows that have no governance row);
    * ``evidence_valid`` - whether the source task *currently* has qualifying
      evidence (``None`` when the row has no source task);
    * ``evidence_invalidated`` - was recorded as verified/proof-backed/
      impact-proven but the evidence is no longer valid;
    * ``needs_withdrawal`` - active row that should be withdrawn by
      :func:`withdraw_invalid_knowledge`.
    """
    verified_only = resolve_verified_only(store=store)
    await ensure_schema(store)
    rows = await _audit_rows(store, limit=limit, include_inactive=include_inactive)
    evidence_cache: dict[str, dict[str, Any]] = {}

    async def _evidence(task_id: str) -> dict[str, Any]:
        if task_id not in evidence_cache:
            evidence_cache[task_id] = (
                await evaluate_task_evidence(store, task_id) if task_id
                else _empty_evidence(""))
        return evidence_cache[task_id]

    items: list[dict[str, Any]] = []
    for row in rows:
        tid = str(row.get("task_id") or "").strip()
        evidence = await _evidence(tid)
        gov_state = str(row.get("g_evidence_state") or "").strip()
        governed = bool(gov_state or row.get("g_status"))
        recorded_state = gov_state or (
            str(evidence.get("state") or UNVERIFIED_STATE) if evidence.get("qualified")
            else UNVERIFIED_STATE)
        row_status = str(row.get("status") or "active")
        gov_status = str(row.get("g_status") or "")
        withdrawn = row_status != "active" or gov_status == "withdrawn"
        evidence_valid: bool | None = bool(evidence.get("qualified")) if tid else None
        trusted_at_write = recorded_state in VERIFIED_EVIDENCE_STATES
        evidence_invalidated = bool(
            tid and trusted_at_write and not evidence.get("qualified"))
        needs_withdrawal = bool(evidence_invalidated and not withdrawn)
        refs_raw = row.get("g_evidence_refs")
        if refs_raw is None and governed:
            refs_raw = "[]"
        items.append({
            "id": int(row.get("id") or 0),
            "kind": str(row.get("kind") or ""),
            "title": str(row.get("title") or ""),
            "task_id": tid,
            "status": row_status,
            "withdrawn": withdrawn,
            "retract_reason": str(row.get("retract_reason") or ""),
            "evidence_state": recorded_state,
            "evidence_valid": evidence_valid,
            "evidence_invalidated": evidence_invalidated,
            "needs_withdrawal": needs_withdrawal,
            "task_found": bool(evidence.get("task_found")),
            "governed": governed,
            "gated": bool(row.get("g_gated")),
            "source": str(row.get("g_source") or ""),
            "evidence_refs": _json_loads(refs_raw, []) if refs_raw is not None else [],
            "evidence_counts": {
                "verified": int(evidence.get("verified") or 0),
                "proof_backed": int(evidence.get("proof_backed") or 0),
                "impact_proven": int(evidence.get("impact_proven") or 0),
                "findings_total": int(evidence.get("findings_total") or 0),
            },
            "withdrawn_at": str(row.get("g_withdrawn_at") or ""),
            "withdraw_reason": str(row.get("g_withdraw_reason") or ""),
            "recorded_at": str(row.get("g_recorded_at") or ""),
            "created_at": str(row.get("created_at") or ""),
            "hits": int(row.get("hits") or 0),
        })
    active = [item for item in items if not item["withdrawn"]]
    by_state = Counter(item["evidence_state"] for item in items)
    by_kind = Counter(item["kind"] for item in items)
    by_status = {
        "active": len(active),
        "withdrawn": len(items) - len(active),
    }
    needs = [item["id"] for item in items if item["needs_withdrawal"]]
    summary = {
        "total": len(items),
        "active": len(active),
        "withdrawn": len(items) - len(active),
        "governed": sum(1 for item in items if item["governed"]),
        "ungoverned": sum(1 for item in items if not item["governed"]),
        "by_evidence_state": dict(sorted(by_state.items())),
        "by_kind": dict(sorted(by_kind.items())),
        "by_status": by_status,
        "verified": int(by_state.get("verified", 0)) + int(by_state.get("proof-backed", 0)) + int(
            by_state.get("impact-proven", 0)),
        "unverified": int(by_state.get("unverified", 0)),
        "invalidated": len(needs),
        "needs_withdrawal": needs,
        "verified_only": verified_only,
        "schema_version": SCHEMA_VERSION,
    }
    return {
        "ok": True,
        "verified_only": verified_only,
        "total": len(items),
        "summary": summary,
        "items": items,
        "needs_withdrawal": needs,
    }


async def provenance_stats(store: Any, *, limit: int = 500) -> dict[str, Any]:
    """Compact provenance statistics derived from :func:`audit_knowledge`."""
    audit = await audit_knowledge(store, limit=limit)
    stats = dict(audit["summary"])
    stats["verified_only"] = audit["verified_only"]
    stats["total"] = audit["total"]
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            f"SELECT action, COUNT(*) n FROM {EVENTS_TABLE} GROUP BY action")
        stats["events"] = {str(r["action"]): int(r["n"] or 0) for r in (rows or [])}
    return stats


knowledge_provenance_stats = provenance_stats


# --------------------------------------------------------------------------- #
# read-side filtering (used by rag.search / playbook_for)
# --------------------------------------------------------------------------- #
async def verified_task_ids(store: Any, task_ids: Iterable[str]) -> set[str]:
    """Return the subset of ``task_ids`` that currently have qualifying evidence."""
    allowed: set[str] = set()
    seen: set[str] = set()
    for raw in task_ids or ():
        tid = str(raw or "").strip()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        with contextlib.suppress(Exception):
            evidence = await evaluate_task_evidence(store, tid)
            if evidence.get("qualified"):
                allowed.add(tid)
    return allowed


async def filter_knowledge_rows(store: Any, rows: Iterable[Any], *,
                                verified_only: Any = None,
                                settings: Any = None) -> list[dict[str, Any]]:
    """Drop rows that are not backed by current evidence when verified-only is on.

    With the gate disabled (default) rows are returned unchanged.  With the gate
    enabled only active rows whose ``task_id`` currently has verified / proof-
    backed / impact-proven evidence survive; rows without a source task are
    excluded (never verified).
    """
    materialized = [dict(row) for row in (rows or [])]
    if not materialized:
        return []
    if not resolve_verified_only(explicit=verified_only, settings=settings, store=store):
        return materialized
    task_ids = [str(row.get("task_id") or "") for row in materialized]
    allowed = await verified_task_ids(store, task_ids)
    out: list[dict[str, Any]] = []
    for row in materialized:
        if str(row.get("status") or "active") != "active":
            continue
        tid = str(row.get("task_id") or "").strip()
        if tid and tid in allowed:
            out.append(row)
    return out


# --------------------------------------------------------------------------- #
# withdrawal (mark, never hard delete)
# --------------------------------------------------------------------------- #
async def _withdraw_rows(store: Any, targets: Sequence[Mapping[str, Any]], *,
                         reason: str, ts: str) -> list[int]:
    """Mark knowledge rows + governance rows withdrawn atomically; keep originals."""
    if not targets:
        return []
    if not await ensure_schema(store):
        return []
    evidence_cache: dict[str, dict[str, Any]] = {}
    for row in targets:
        tid = str(row.get("task_id") or "").strip()
        if tid and tid not in evidence_cache:
            evidence_cache[tid] = await evaluate_task_evidence(store, tid)
    withdrawn_ids: list[int] = []
    clean_reason = (reason or "withdrawn")[:500]
    async with store._write_lock:
        for row in targets:
            kid = int(row.get("id") or 0)
            if not kid:
                continue
            tid = str(row.get("task_id") or "").strip()
            evidence = evidence_cache.get(tid) or _empty_evidence(tid)
            state = (str(evidence.get("state") or UNVERIFIED_STATE)
                     if evidence.get("qualified") else UNVERIFIED_STATE)
            await store.db.execute(
                "UPDATE knowledge SET status='deprecated', retract_reason=?"
                " WHERE id=? AND COALESCE(status,'active')='active'",
                (clean_reason, kid))
            await store.db.execute(
                f"INSERT INTO {GOVERNANCE_TABLE}(knowledge_id, source_task_id, kind,"
                " evidence_state, evidence_refs, evidence_detail, gated, status, source,"
                " recorded_at, withdrawn_at, withdraw_reason)"
                " VALUES(?,?,?,?,?,?,0,'withdrawn','withdraw',?,?,?)"
                " ON CONFLICT(knowledge_id) DO UPDATE SET status='withdrawn',"
                " withdrawn_at=excluded.withdrawn_at,"
                " withdraw_reason=excluded.withdraw_reason",
                (kid, tid, str(row.get("kind") or "")[:60], state,
                 _json_dumps(list(evidence.get("evidence_refs") or [])),
                 _json_dumps({"verified": int(evidence.get("verified") or 0),
                              "proof_backed": int(evidence.get("proof_backed") or 0),
                              "impact_proven": int(evidence.get("impact_proven") or 0)}),
                 ts, ts, clean_reason))
            await store.db.execute(
                f"INSERT INTO {EVENTS_TABLE}(ts, action, knowledge_id, source_task_id,"
                " evidence_state, reason, detail) VALUES(?,?,?,?,?,?,?)",
                (ts, "withdraw", kid, tid, state, clean_reason,
                 _json_dumps({"kind": str(row.get("kind") or ""),
                              "previous_state": state})))
            withdrawn_ids.append(kid)
        await store.db.commit()
    for row in targets:
        kid = int(row.get("id") or 0)
        tid = str(row.get("task_id") or "").strip()
        if not kid:
            continue
        with contextlib.suppress(Exception):
            await store.add_activity(
                tid, 0, 0, "system", f"经验 #{kid} 已撤回",
                f"{clean_reason}（来源任务证据失效或人工撤回；保留原件仅标记 deprecated）",
                kind="system")
    return withdrawn_ids


async def withdraw_task_knowledge(store: Any, task_id: str = "", *, source_task_id: str = "",
                                  knowledge_id: int = 0, reason: str = "",
                                  now: str = "") -> dict[str, Any]:
    """Withdraw (mark deprecated, never delete) knowledge by source task or id.

    Idempotent: already-withdrawn rows are reported in ``already_withdrawn_ids``
    and their timestamps/reasons are not rewritten.
    """
    tid = str(task_id or source_task_id or "").strip()
    kid = int(knowledge_id or 0)
    ts = now or _utc_now()
    clean_reason = (reason or ("来源任务撤回" if tid else "人工撤回"))[:500]
    if not kid and not tid:
        return {"ok": False, "error": "missing_identifier", "withdrawn_ids": [],
                "count": 0, "reason": clean_reason, "mode": "mark"}
    await ensure_schema(store)
    try:
        if kid:
            rows = await store._fetchall(
                "SELECT id, task_id, kind, title, COALESCE(status,'active') status"
                " FROM knowledge WHERE id=?", (kid,))
            if not rows:
                return {"ok": False, "error": "knowledge_not_found", "withdrawn_ids": [],
                        "count": 0, "knowledge_id": kid, "reason": clean_reason,
                        "mode": "mark"}
        else:
            rows = await store._fetchall(
                "SELECT id, task_id, kind, title, COALESCE(status,'active') status"
                " FROM knowledge WHERE task_id=? ORDER BY id", (tid,))
    except Exception as exc:
        return {"ok": False, "error": f"query_failed: {type(exc).__name__}: {exc}",
                "withdrawn_ids": [], "count": 0, "reason": clean_reason, "mode": "mark"}
    materialized = [dict(r) for r in (rows or [])]
    targets = [r for r in materialized if str(r.get("status") or "active") == "active"]
    already = [int(r["id"]) for r in materialized
               if str(r.get("status") or "active") != "active"]
    withdrawn_ids = await _withdraw_rows(store, targets, reason=clean_reason, ts=ts)
    effective_task = tid or (str(targets[0].get("task_id") or "") if targets else "")
    return {
        "ok": True,
        "mode": "mark",
        "knowledge_id": kid,
        "task_id": effective_task,
        "count": len(withdrawn_ids),
        "withdrawn_ids": withdrawn_ids,
        "already_withdrawn_ids": already,
        "reason": clean_reason,
        "withdrawn_at": ts if withdrawn_ids else "",
        "deleted": False,
    }


async def withdraw_invalid_knowledge(store: Any, *, include_missing_tasks: bool = False,
                                     limit: int = 500, reason: str = "evidence_invalidated",
                                     now: str = "") -> dict[str, Any]:
    """Withdraw memory recorded as verified whose source evidence has since failed.

    Only rows that were backed by verified / proof-backed / impact-proven
    evidence when recorded are candidates; never-verified legacy rows are left
    alone (use :func:`withdraw_task_knowledge` for manual cleanup).
    """
    ts = now or _utc_now()
    await ensure_schema(store)
    try:
        rows = await store._fetchall(
            "SELECT g.knowledge_id id, g.source_task_id task_id, k.kind kind,"
            " COALESCE(k.status,'active') status"
            f" FROM {GOVERNANCE_TABLE} g JOIN knowledge k ON k.id=g.knowledge_id"
            " WHERE g.status='active' AND COALESCE(k.status,'active')='active'"
            " AND g.evidence_state IN ('impact-proven','proof-backed','verified')"
            " ORDER BY g.knowledge_id LIMIT ?", (int(limit),))
    except Exception as exc:
        return {"ok": False, "error": f"query_failed: {type(exc).__name__}: {exc}",
                "withdrawn_ids": [], "count": 0, "reason": reason}
    materialized = [dict(r) for r in (rows or [])]
    evidence_cache: dict[str, dict[str, Any]] = {}
    targets: list[dict[str, Any]] = []
    skipped_missing: list[int] = []
    for row in materialized:
        tid = str(row.get("task_id") or "").strip()
        if not tid:
            continue
        if tid not in evidence_cache:
            evidence_cache[tid] = await evaluate_task_evidence(store, tid)
        evidence = evidence_cache[tid]
        if evidence.get("qualified"):
            continue
        if not evidence.get("task_found") and not include_missing_tasks:
            skipped_missing.append(int(row.get("id") or 0))
            continue
        targets.append(row)
    withdrawn_ids = await _withdraw_rows(store, targets, reason=reason or "evidence_invalidated",
                                         ts=ts)
    return {
        "ok": True,
        "mode": "mark",
        "count": len(withdrawn_ids),
        "withdrawn_ids": withdrawn_ids,
        "checked": len(materialized),
        "skipped_missing_tasks": skipped_missing,
        "include_missing_tasks": bool(include_missing_tasks),
        "reason": reason or "evidence_invalidated",
        "withdrawn_at": ts if withdrawn_ids else "",
        "deleted": False,
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _print_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True))


def _default_db_path() -> Path:
    try:
        from qsight.config import get_settings

        return Path(get_settings().data_dir) / "qsight.db"
    except Exception:
        return Path(os.environ.get("QS_DATA_DIR", "").strip() or "data") / "qsight.db"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.memory_governance",
        description="Knowledge provenance audit, statistics and withdrawal.",
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=None, help="path to qsight.db (default: data/qsight.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", parents=[common], help="audit stored knowledge provenance")
    audit.add_argument("--limit", type=int, default=500)
    audit.add_argument("--active-only", action="store_true")

    stats = sub.add_parser("stats", parents=[common], help="compact provenance statistics")
    stats.add_argument("--limit", type=int, default=500)

    withdraw = sub.add_parser("withdraw", parents=[common], help="mark knowledge withdrawn")
    withdraw.add_argument("--task-id", default="")
    withdraw.add_argument("--source-task-id", default="")
    withdraw.add_argument("--knowledge-id", type=int, default=0)
    withdraw.add_argument("--reason", default="")

    invalid = sub.add_parser("withdraw-invalid", parents=[common],
                             help="withdraw verified memory whose evidence failed")
    invalid.add_argument("--include-missing-tasks", action="store_true")
    invalid.add_argument("--limit", type=int, default=500)
    invalid.add_argument("--reason", default="evidence_invalidated")
    return parser


async def _run_cli(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    from qsight.db.store import Store

    db_path = Path(args.db) if args.db else _default_db_path()
    store = Store(db_path)
    await store.init()
    try:
        if args.command == "audit":
            result = await audit_knowledge(
                store, limit=args.limit, include_inactive=not args.active_only)
            return (0 if result["ok"] else 1), result
        if args.command == "stats":
            result = await provenance_stats(store, limit=args.limit)
            return 0, result
        if args.command == "withdraw":
            result = await withdraw_task_knowledge(
                store, task_id=args.task_id, source_task_id=args.source_task_id,
                knowledge_id=args.knowledge_id, reason=args.reason)
            return (0 if result.get("ok") else 1), result
        if args.command == "withdraw-invalid":
            result = await withdraw_invalid_knowledge(
                store, include_missing_tasks=args.include_missing_tasks,
                limit=args.limit, reason=args.reason)
            return (0 if result.get("ok") else 1), result
        return 2, {"error": f"unknown command: {args.command}"}
    finally:
        with contextlib.suppress(Exception):
            await store.close()


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.  Returns 0 on success, 1 on failed operation, 2 on error."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        import asyncio

        code, result = asyncio.run(_run_cli(args))
        _print_json(result)
        return code
    except Exception as exc:
        print(f"memory_governance: error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "EVENTS_TABLE", "GOVERNANCE_TABLE", "SCHEMA_VERSION", "VERIFIED_EVIDENCE_STATES",
    "audit_knowledge", "authorize_write", "ensure_schema", "evaluate_task_evidence",
    "filter_knowledge_rows", "knowledge_provenance_stats", "main", "may_write_experience",
    "provenance_stats", "record_event", "record_knowledge_provenance",
    "resolve_verified_only", "verified_task_ids", "withdraw_invalid_knowledge",
    "withdraw_task_knowledge",
]


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess/CLI tests
    raise SystemExit(main())
