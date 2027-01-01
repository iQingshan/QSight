"""Report-level human acceptance records (auditable, append-only).

A finding-level ``verify_state`` answers "did the system verify this finding?".
It does not answer "did a human accept this report / evidence set?".  This
module records that separate decision without changing task completion: the
automatic terminal state and all existing gates stay exactly as they were.

Each record captures the reviewer, the decision (``accepted`` / ``rejected`` /
``uncertain``), notes, the SHA-256 of the report that was reviewed and the
evidence digest at review time, plus a timestamp.  Records are stored in
``report_acceptance`` with UPDATE/DELETE triggers (append a new decision instead
of rewriting history), and each record also writes an ``activity`` row and a
``decision_receipts`` entry so the decision is visible in the normal audit views.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable

DECISIONS = ("accepted", "rejected", "uncertain")
_DECISION_ALIASES = {
    "accept": "accepted", "accepted": "accepted", "approve": "accepted",
    "approved": "accepted", "pass": "accepted", "ok": "accepted",
    "reject": "rejected", "rejected": "rejected", "deny": "rejected",
    "denied": "rejected", "fail": "rejected", "failed": "rejected",
    "uncertain": "uncertain", "unknown": "uncertain", "needs_review": "uncertain",
    "pending": "uncertain",
}
TABLE = "report_acceptance"
SCHEMA = "qsight.report_acceptance/1.0"

_DDL: tuple[str, ...] = (
    f"CREATE TABLE IF NOT EXISTS {TABLE} ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " task_id TEXT NOT NULL,"
    " reviewer TEXT NOT NULL DEFAULT 'operator',"
    " decision TEXT NOT NULL DEFAULT 'uncertain',"
    " notes TEXT NOT NULL DEFAULT '',"
    " report_digest TEXT NOT NULL DEFAULT '',"
    " evidence_digest TEXT NOT NULL DEFAULT '',"
    " report_source TEXT NOT NULL DEFAULT '',"
    " meta TEXT NOT NULL DEFAULT '{}',"
    " created_at TEXT NOT NULL DEFAULT '')",
    f"CREATE INDEX IF NOT EXISTS idx_report_acceptance_task ON {TABLE}(task_id, id DESC)",
    f"CREATE TRIGGER IF NOT EXISTS trg_{TABLE}_no_update"
    f" BEFORE UPDATE ON {TABLE}"
    " BEGIN SELECT RAISE(ABORT, 'report acceptance records are append-only'); END",
    f"CREATE TRIGGER IF NOT EXISTS trg_{TABLE}_no_delete"
    f" BEFORE DELETE ON {TABLE}"
    " BEGIN SELECT RAISE(ABORT, 'report acceptance records are append-only'); END",
)

__all__ = [
    "SCHEMA", "TABLE", "DECISIONS", "normalize_decision", "ensure_tables",
    "record_acceptance", "list_acceptances", "acceptance_summary",
    "current_report_digest", "latest_acceptance",
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(text: Any) -> str:
    text = "" if text is None else str(text)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_decision(value: Any) -> str:
    """Map common spellings to one of ``accepted/rejected/uncertain``."""
    raw = str(value or "").strip().lower()
    if raw in _DECISION_ALIASES:
        return _DECISION_ALIASES[raw]
    raise ValueError(f"acceptance decision must be one of {', '.join(DECISIONS)}, got {value!r}")


async def _exec(store: Any, sql: str, args: Iterable[Any] = ()) -> None:
    lock = getattr(store, "_write_lock", None)
    if lock is not None and getattr(lock, "inside", False):
        await store.db.execute(sql, tuple(args))
        await store.db.commit()
    else:
        await store._exec(sql, tuple(args))


async def ensure_tables(store: Any) -> bool:
    if store is None or not hasattr(store, "get_task"):
        return False
    try:
        for sql in _DDL:
            await _exec(store, sql)
        return True
    except Exception:                                            # noqa: BLE001
        return False


async def _current_report(store: Any, task_id: str) -> dict[str, Any]:
    """Latest task report body (knowledge kind='report'); empty when absent."""
    # Prefer the shared locator so acceptance and run_artifact agree on the
    # report digest (knowledge report -> report_state path -> workspace).
    with contextlib.suppress(Exception):
        from qsight.core import run_artifact as _ra

        rep = await _ra._latest_report(
            store, task_id, settings=getattr(store, "settings", None))
        if rep.get("body"):
            return {"body": str(rep.get("body") or ""), "id": int(rep.get("id") or 0),
                    "title": str(rep.get("title") or ""),
                    "created_at": str(rep.get("created_at") or ""),
                    "source": str(rep.get("source") or "")}
    try:
        row = await store._fetchone(
            "SELECT id, title, body, created_at FROM knowledge"
            " WHERE task_id=? AND kind='report' ORDER BY id DESC LIMIT 1", (task_id,))
    except Exception:                                            # noqa: BLE001
        row = None
    if row is None:
        return {"body": "", "id": 0, "title": "", "created_at": "", "source": ""}
    d = dict(row)
    return {"body": str(d.get("body") or ""), "id": int(d.get("id") or 0),
            "title": str(d.get("title") or ""), "created_at": str(d.get("created_at") or ""),
            "source": "knowledge:report"}


async def current_report_digest(store: Any, task_id: str) -> str:
    """SHA-256 of the latest task report body, or ``""`` when there is none."""
    rep = await _current_report(store, str(task_id or ""))
    return _sha256(rep["body"]) if rep["body"] else ""


async def record_acceptance(store: Any, task_id: str, *, reviewer: str = "operator",
                            decision: str = "accepted", notes: str = "",
                            report_digest: str = "", evidence_digest: str = "",
                            report_source: str = "", meta: dict[str, Any] | None = None,
                            write_activity: bool = True,
                            write_receipt: bool = True) -> dict[str, Any]:
    """Append one report-level acceptance decision and audit it.

    ``report_digest`` defaults to the SHA-256 of the latest report body;
    ``evidence_digest`` defaults to :func:`qsight.core.run_artifact.evidence_digest_for_task`
    (best-effort if that module/DB is unavailable).  The automatic task state is
    never modified here.
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id is required for report acceptance")
    if not await ensure_tables(store):
        raise RuntimeError("report acceptance table is unavailable")
    dec = normalize_decision(decision)
    who = str(reviewer or "").strip() or "operator"
    notes_text = str(notes or "")[:2000]
    rsrc = str(report_source or "").strip()
    rd = str(report_digest or "").strip()
    ed = str(evidence_digest or "").strip()
    if not rd:
        rep = await _current_report(store, tid)
        if rep["body"]:
            rd = _sha256(rep["body"])
            rsrc = rsrc or rep["source"]
    if not ed:
        with contextlib.suppress(Exception):
            from qsight.core import run_artifact as _ra

            ed = str(await _ra.evidence_digest_for_task(store, tid) or "")
    ts = _now()
    meta_obj: dict[str, Any] = dict(meta or {}) if isinstance(meta, dict) else {}
    try:
        await _exec(
            store,
            f"INSERT INTO {TABLE}(task_id,reviewer,decision,notes,report_digest,"
            "evidence_digest,report_source,meta,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (tid, who[:120], dec, notes_text, rd[:80], ed[:80], rsrc[:120],
             json.dumps(meta_obj, ensure_ascii=False, default=str)[:4000], ts))
        row = await store._fetchone(
            f"SELECT * FROM {TABLE} WHERE task_id=? ORDER BY id DESC LIMIT 1", (tid,))
        rec = dict(row or {})
    except Exception as exc:                                     # noqa: BLE001
        raise RuntimeError(f"failed to record report acceptance: {type(exc).__name__}: {exc}") from exc
    activity_seq = 0
    if write_activity:
        with contextlib.suppress(Exception):
            body = (
                f"reviewer={who}；decision={dec}；report_digest={rd[:16] or '-'}；"
                f"evidence_digest={ed[:16] or '-'}"
                + (f"；notes={notes_text}" if notes_text else "")
            )
            activity_seq = await store.add_activity(
                tid, 0, 0, who, f"人工验收：{dec}", body[:1800], kind="system")
    receipt_id = 0
    if write_receipt:
        with contextlib.suppress(Exception):
            from qsight.core import decision_receipts as _dr

            refs = []
            if rd:
                refs.append(f"report:{rd[:16]}")
            if ed:
                refs.append(f"evidence:{ed[:16]}")
            await _dr.record(
                store, tid, decision=f"acceptance:{dec}",
                rule="report_acceptance",
                evidence_refs=refs,
                affected=f"reviewer={who}",
                changed=f"report acceptance={dec}")
            rr = await store._fetchone(
                "SELECT MAX(id) id FROM decision_receipts WHERE task_id=?", (tid,))
            receipt_id = int((rr or {"id": 0})["id"] or 0)
    return {"ok": True, "record": rec, "activity_seq": int(activity_seq),
            "receipt_id": receipt_id, "report_digest": rd, "evidence_digest": ed}


async def _rows(store: Any, task_id: str, *, limit: int = 50,
                decision: str = "") -> list[dict[str, Any]]:
    if not await ensure_tables(store):
        return []
    tid = str(task_id or "").strip()
    sql = f"SELECT * FROM {TABLE} WHERE task_id=?"
    args: list[Any] = [tid]
    if decision:
        sql += " AND decision=?"
        args.append(normalize_decision(decision))
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(500, int(limit or 50))))
    try:
        rows = await store._fetchall(sql, tuple(args))
    except Exception:                                            # noqa: BLE001
        return []
    out: list[dict[str, Any]] = []
    for r in rows or []:
        d = dict(r)
        try:
            d["meta"] = json.loads(d.get("meta") or "{}")
        except (TypeError, ValueError):
            d["meta"] = {}
        out.append(d)
    return out


async def list_acceptances(store: Any, task_id: str, *, limit: int = 50,
                           decision: str = "") -> list[dict[str, Any]]:
    """List acceptance records newest-first (optionally filtered by decision)."""
    return await _rows(store, task_id, limit=limit, decision=decision)


async def latest_acceptance(store: Any, task_id: str) -> dict[str, Any] | None:
    rows = await _rows(store, task_id, limit=1)
    return rows[0] if rows else None


async def acceptance_summary(store: Any, task_id: str) -> dict[str, Any]:
    """Compact current acceptance state (latest decision + counts + staleness).

    A report that changed after the latest acceptance is flagged ``stale`` but the
    earlier acceptance is never rewritten or deleted.
    """
    tid = str(task_id or "").strip()
    rows = await _rows(store, tid, limit=500)
    counts = {name: 0 for name in DECISIONS}
    for r in rows:
        dec = str(r.get("decision") or "")
        if dec in counts:
            counts[dec] += 1
    latest = rows[0] if rows else None
    current_digest = await current_report_digest(store, tid) if rows else ""
    stale = bool(
        latest is not None
        and current_digest
        and str(latest.get("report_digest") or "")
        and str(latest.get("report_digest") or "") != current_digest
    )
    return {
        "task_id": tid,
        "decision": str(latest.get("decision") or "") if latest else "",
        "state": ("accepted" if latest and latest.get("decision") == "accepted"
                  else "rejected" if latest and latest.get("decision") == "rejected"
                  else "uncertain" if latest else "pending"),
        "accepted": bool(latest and latest.get("decision") == "accepted"),
        "reviewer": str(latest.get("reviewer") or "") if latest else "",
        "accepted_at": str(latest.get("created_at") or "") if latest else "",
        "report_digest": str(latest.get("report_digest") or "") if latest else "",
        "evidence_digest": str(latest.get("evidence_digest") or "") if latest else "",
        "notes": str(latest.get("notes") or "") if latest else "",
        "counts": counts,
        "total": len(rows),
        "current_report_digest": current_digest,
        "stale": stale,
        "staleness_reason": ("report changed after acceptance" if stale else ""),
        "latest": latest,
    }
