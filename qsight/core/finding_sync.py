"""全量同步 finding 的交付/审计投影：报告、claims、fact_state。

审计 docs/369 第 4 条指出：负向 finding 的旧报告、claims 更正账本和
fact_state 投影之间存在历史残留（例如强证书恢复后 claims 仍为 refuted、
fact_state 仍为旧 verify 状态、负向 finding 仍留着旧正向报告）。

此模块只以 ``findings`` 行作为主状态，重新计算并补齐以下**可重建投影**：

* ``findings.report``：负向结论不再保留旧正向报告（置空）；
* ``claims`` / ``claim_corrections``：每条 finding 一条 claim；
  proof-backed verified → ``verified``，负向 → ``refuted``，其余 →
  ``candidate``。已有 claim 状态不一致时通过 ``claims.correct`` 追加更正，
  不静默改写历史；
* ``fact_state``：每条 finding 一条 ``finding_state`` 投影（status 为
  ``active``/``refuted``），由 ``fact_state.ingest`` 同步到 world_state。

幂等：每次先比较当前值，只有确实不一致才写；重复运行不增加行/更正记录。
默认 dry-run（临时副本），``--apply`` 前做 SQLite online backup。

CLI::

    python -m qsight.core.finding_sync --db data/qsight.db --task t_xxx [--apply]
    python -m qsight.core.finding_sync --db data/qsight.db --all-tasks [--apply]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

NEGATIVE_VERIFY_STATES = {
    "not_reproduced", "not-reproduced", "notreproduced", "discarded",
    "false_positive", "false-positive", "invalid", "refuted", "rejected",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


def backup_sqlite(db_path: Path | str, *, backup_root: Path | str | None = None) -> dict[str, Any]:
    src_path = Path(db_path).resolve()
    if not src_path.is_file():
        raise FileNotFoundError(src_path)
    root = Path(backup_root).resolve() if backup_root else src_path.parent
    root.mkdir(parents=True, exist_ok=True)
    out_dir = root / f"backup_{time.strftime('%Y%m%d_%H%M%S')}_before_finding_sync"
    suffix = 1
    while out_dir.exists():
        suffix += 1
        out_dir = root / f"backup_{time.strftime('%Y%m%d_%H%M%S')}_before_finding_sync_{suffix}"
    out_dir.mkdir(parents=True)
    dst_path = out_dir / "qsight.db"
    src = sqlite3.connect(str(src_path), timeout=30.0)
    dst = sqlite3.connect(str(dst_path))
    try:
        with dst:
            src.backup(dst, pages=512, sleep=0.05)
        dst.execute("PRAGMA journal_mode=DELETE")
        integrity = str(dst.execute("PRAGMA integrity_check").fetchone()[0])
        dst.commit()
    finally:
        src.close()
        dst.close()
    if integrity != "ok":
        raise RuntimeError(f"backup integrity_check failed: {integrity}")
    return {"path": str(dst_path), "integrity_check": integrity}


def expected_claim_status(row: Any) -> str:
    """Map a finding row to the claim-ledger status it should project."""
    from qsight.core.proof_gate import verified_with_proof

    state = str(row["verify_state"] or "").strip().lower()
    if state in NEGATIVE_VERIFY_STATES:
        return "refuted"
    if state == "verified" and verified_with_proof(dict(row)):
        return "verified"
    return "candidate"


async def sync_task(store: Any, task_id: str, *, apply: bool = True) -> dict[str, Any]:
    """Reconcile report/claims/fact_state for every finding in one task."""
    from qsight.core import claims as _claims
    from qsight.core import fact_state as _fact_state

    tid = str(task_id or "").strip()
    rows = [dict(r) for r in await store._fetchall(
        "SELECT * FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " ORDER BY id", (tid,)) or []]
    report_cleared: list[int] = []
    claims_added: list[int] = []
    claims_corrected: list[int] = []
    facts_synced: list[int] = []
    await _claims.ensure(store)
    await _fact_state.ensure_tables(store)
    for row in rows:
        fid = int(row["id"])
        state = str(row["verify_state"] or "").strip().lower()
        negative = state in NEGATIVE_VERIFY_STATES
        claim_status = expected_claim_status(row)

        # 1) report: negative findings must not keep a stale positive report.
        if negative and str(row.get("report") or "").strip():
            report_cleared.append(fid)
            if apply:
                await store._exec(
                    "UPDATE findings SET report='', updated_at=? WHERE task_id=? AND id=?",
                    (_now(), tid, fid))
                await store.db.commit()

        # 2) claims: one claim per finding; corrections are append-only.
        source = f"finding:{fid}"
        claim = await store._fetchone(
            "SELECT id,status FROM claims WHERE task_id=? AND source=? ORDER BY id DESC LIMIT 1",
            (tid, source)) if apply else None
        # Dry-run still reports what would change by reading the current claim.
        if not apply:
            with contextlib.suppress(Exception):
                claim = await store._fetchone(
                    "SELECT id,status FROM claims WHERE task_id=? AND source=? ORDER BY id DESC LIMIT 1",
                    (tid, source))
        if claim is None:
            claims_added.append(fid)
            if apply:
                await _claims.add(
                    store, tid,
                    f"finding #{fid} {str(row.get('title') or '')[:120]} 的验证结论为 "
                    f"{state or 'candidate'}",
                    claim_status,
                    evidence_refs=[f"finding:{fid}"], source=source)
        else:
            prior = str(claim["status"] or "")
            if prior != claim_status:
                claims_corrected.append(fid)
                if apply:
                    await _claims.correct(
                        store, tid, int(claim["id"]), new_status=claim_status,
                        reason=(f"[全量同步] findings.verify_state={state or 'candidate'}"
                                f" → claim {claim_status}"),
                        evidence_refs=[f"finding:{fid}"], affected=f"finding:{fid}")

        # 3) fact_state: active for verified/candidate, refuted for negative.
        expected_status = "refuted" if negative else "active"
        expected_value = f"{row.get('severity') or ''}/{state or 'candidate'}/" \
                         f"{row.get('impact_state') or ''}"
        fs = await store._fetchone(
            "SELECT status,value FROM fact_state WHERE task_id=? AND subject=?"
            " AND predicate='finding_state' ORDER BY version DESC LIMIT 1",
            (tid, f"finding:{fid}"))
        if fs is None or str(fs["status"] or "") != expected_status \
                or str(fs["value"] or "") != expected_value:
            facts_synced.append(fid)
            if apply:
                await _fact_state.ingest(
                    store, tid, "", subject=f"finding:{fid}", predicate="finding_state",
                    value=expected_value, status=expected_status,
                    source_kind="finding", source_id=fid,
                    evidence_refs=[f"finding:{fid}"],
                    confidence=0.9 if expected_status == "refuted" or claim_status == "verified"
                    else 0.6)
    changed = bool(report_cleared or claims_added or claims_corrected or facts_synced)
    if apply and changed:
        with contextlib.suppress(Exception):
            await store.add_activity(
                tid, 0, 0, "system", "发现结论全量同步",
                f"报告清空 {len(report_cleared)} 条（负向）；claims 新增 {len(claims_added)}/"
                f"更正 {len(claims_corrected)}；fact_state 同步 {len(facts_synced)} 条",
                kind="system")
    return {
        "task_id": tid, "findings": len(rows), "changed": changed,
        "report_cleared": report_cleared,
        "claims_added": claims_added, "claims_corrected": claims_corrected,
        "fact_state_synced": facts_synced,
    }


async def sync_database(db_path: Path | str, *, task_ids: Sequence[str] | None = None,
                        all_tasks: bool = False) -> dict[str, Any]:
    from qsight.db.store import Store

    st = Store(Path(db_path))
    await st.init()
    try:
        if all_tasks:
            ids = [str(r["id"]) for r in await st._fetchall(
                "SELECT id FROM tasks ORDER BY id") or []]
        else:
            ids = [str(x) for x in (task_ids or []) if str(x).strip()]
        results = [await sync_task(st, tid, apply=True) for tid in ids]
        return {"tasks": len(results), "changed": any(r["changed"] for r in results),
                "results": results}
    finally:
        await st.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="全量同步 finding 报告 / claims / fact_state 投影")
    parser.add_argument("--db", default="data/qsight.db")
    parser.add_argument("--task", action="append", default=None, help="目标任务 id，可重复")
    parser.add_argument("--all-tasks", action="store_true", help="同步库内全部任务")
    parser.add_argument("--apply", action="store_true", help="写入 --db；否则只在临时副本 dry-run")
    parser.add_argument("--summary-out", default="")
    args = parser.parse_args(argv)
    if not args.all_tasks and not args.task:
        parser.error("需要 --task TASK 或 --all-tasks")
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        print(json.dumps({"ok": False, "error": f"DB 不存在：{db_path}"}, ensure_ascii=False))
        return 2
    summary: dict[str, Any] = {"ok": True, "db": str(db_path),
                               "mode": "apply" if args.apply else "dry-run"}
    try:
        if args.apply:
            summary["backup"] = backup_sqlite(db_path)
            summary["result"] = asyncio.run(sync_database(
                db_path, task_ids=args.task, all_tasks=args.all_tasks))
        else:
            with tempfile.TemporaryDirectory(prefix="qsight_finding_sync_") as tmp:
                copy_info = backup_sqlite(db_path, backup_root=tmp)
                summary["copy"] = copy_info["path"]
                summary["result"] = asyncio.run(sync_database(
                    copy_info["path"], task_ids=args.task, all_tasks=args.all_tasks))
    except Exception as exc:  # noqa: BLE001
        summary["ok"] = False
        summary["error"] = f"{type(exc).__name__}: {exc}"
    text = json.dumps(summary, ensure_ascii=False, indent=2)
    if args.summary_out:
        out = Path(args.summary_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    print(text)
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
