"""Repair stale reports left on findings that are no longer positive.

Companion to the runtime write path (``verify_finding`` / ``discard_finding`` /
merge / contradiction) which now clears ``findings.report`` on a negative
verdict.  This maintenance command applies the same rule to existing rows and
can archive stale worker-written final reports once the system final report
exists.

CLI defaults to a throw-away copy; ``--apply`` takes a SQLite online backup
first.  It never changes verify_state/proof fields and never invents a report.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any, Sequence

from qsight.core.finding_proof_restore import backup_sqlite


NEGATIVE = ("not_reproduced", "discarded")
MARKER = "<!-- qsight:assessment-final-report:v1 -->"
WORKER_FINAL_NAMES = ("final_report.md", "final_assessment_report.md")


async def _store(db_path: Path | str):
    from qsight.db.store import Store

    st = Store(Path(db_path))
    await st.init()
    return st


async def clear_negative_reports(db_path: Path | str, task_ids: Sequence[str]) -> list[dict[str, Any]]:
    from qsight.core import decision_receipts as dr

    st = await _store(db_path)
    out: list[dict[str, Any]] = []
    try:
        for tid in task_ids:
            rows = await st._fetchall(
                "SELECT id FROM findings WHERE task_id=? AND COALESCE(report,'')<>''"
                " AND verify_state IN ('not_reproduced','discarded') ORDER BY id", (tid,)) or []
            ids = [int(r["id"]) for r in rows]
            for fid in ids:
                await st._exec(
                    "UPDATE findings SET report='', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
                    " WHERE task_id=? AND id=? AND verify_state IN ('not_reproduced','discarded')",
                    (tid, fid))
            if ids:
                await st.db.commit()
                await st.add_activity(
                    tid, 0, 0, "system", "清理已否定 finding 的旧报告",
                    "以下 finding 的 verify_state 已为否定，旧正向 report 不再作为交付物："
                    + "、".join(f"#{x}" for x in ids), kind="system")
                await dr.record(
                    st, tid, decision="clear_negative_finding_reports",
                    rule="report must not outlive not_reproduced/discarded",
                    evidence_refs=[f"finding:{x}" for x in ids],
                    affected=",".join(f"finding:{x}" for x in ids)[:300],
                    changed="report cleared; verify_state/proof untouched")
            out.append({"task_id": tid, "cleared": ids})
    finally:
        await st.close()
    return out


async def archive_stale_worker_finals(db_path: Path | str, task_ids: Sequence[str],
                                      workspace_dir: Path | str | None = None) -> list[dict[str, Any]]:
    """Archive worker ``final_*.md`` files once a system final report exists."""
    st = await _store(db_path)
    out: list[dict[str, Any]] = []
    try:
        for tid in task_ids:
            rows = await st._fetchall(
                "SELECT id,body FROM knowledge WHERE task_id=? AND kind='report'"
                " AND tags LIKE '%assessment-final%' ORDER BY id DESC LIMIT 1", (tid,)) or []
            has_system = bool(rows and MARKER in str(rows[0]["body"] or ""))
            if not has_system:
                out.append({"task_id": tid, "archived": [], "system_final": False})
                continue
            # Store has no settings attribute; callers pass --workspace-dir or
            # the conventional data/workspaces path.
            root = (Path(workspace_dir) if workspace_dir else Path("data/workspaces")) / tid
            archived: list[str] = []
            for name in WORKER_FINAL_NAMES:
                p = root / name
                if not p.is_file():
                    continue
                with contextlib.suppress(OSError):
                    if MARKER in p.read_text(encoding="utf-8", errors="ignore"):
                        continue
                    target = root / (p.stem + ".worker" + p.suffix)
                    if target.exists():
                        target = root / f"{p.stem}.worker.archive{p.suffix}"
                    p.rename(target)
                    archived.append(f"{name}->{target.name}")
            if archived:
                await st.add_activity(
                    tid, 0, 0, "system", "归档旧 worker 报告",
                    "系统终稿已生成；旧 worker 报告改名保留："
                    + "、".join(archived), kind="system")
            out.append({"task_id": tid, "archived": archived, "system_final": True})
    finally:
        await st.close()
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="清理已否定 finding 的旧报告（默认 dry-run）")
    parser.add_argument("--db", default="data/qsight.db")
    parser.add_argument("--tasks", required=True, help="逗号分隔 task id")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--archive-stale-final", action="store_true",
                        help="系统终稿存在时，把 worker final_*.md 改名为 *.worker.md")
    parser.add_argument("--workspace-dir", default="")
    parser.add_argument("--backup-root", default="")
    args = parser.parse_args(argv)
    tasks = [x.strip() for x in args.tasks.replace("，", ",").split(",") if x.strip()]
    db = Path(args.db).resolve()
    summary: dict[str, Any] = {"ok": True, "db": str(db), "mode": "apply" if args.apply else "dry-run"}
    try:
        if args.apply:
            root = Path(args.backup_root).resolve() if args.backup_root else None
            summary["backup"] = backup_sqlite(db, backup_root=root)
            target = db
        else:
            import tempfile

            tmp = tempfile.TemporaryDirectory(prefix="qsight_report_cleanup_")
            info = backup_sqlite(db, backup_root=tmp.name)
            target = Path(info["path"])
            summary["copy"] = str(target)
        summary["cleared"] = asyncio.run(clear_negative_reports(target, tasks))
        if args.archive_stale_final:
            summary["archived"] = asyncio.run(archive_stale_worker_finals(
                target, tasks, args.workspace_dir or None))
    except Exception as exc:  # noqa: BLE001
        summary["ok"] = False
        summary["error"] = f"{type(exc).__name__}: {exc}"
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
