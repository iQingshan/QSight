"""CLI diagnostics + maintenance for evidence-event storage (docs/359).

Read-only by default::

    python -m qsight.core.evidence_events
    python -m qsight.core.evidence_events --task t_xxx
    python -m qsight.core.evidence_events --task t_xxx --json
    python -m qsight.core.evidence_events --db data/qsight.db

Write actions (open the real Store, run migration + maintenance, print the
before/after storage report)::

    python -m qsight.core.evidence_events --migrate
    python -m qsight.core.evidence_events --rotate --keep-hot 800
    python -m qsight.core.evidence_events --compact --keep-hot 800 \\
        --keep-planner 8 --vacuum

The same entry point is wired into ``python -m qsight.core.evidence_events`` and
``python -m qsight.core.evidence_event_store``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from qsight.core import evidence_event_store as _evs
from qsight.core import evidence_events as _ee


class _ReadOnlyStore:
    """Minimal async facade over a read-only SQLite connection (diagnostics)."""

    def __init__(self, path: Path) -> None:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        self.path = Path(path)
        self.con = sqlite3.connect(uri, uri=True, timeout=10.0)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA query_only=ON")

    async def _fetchall(self, sql: str, args: Sequence[Any] = ()) -> list[dict[str, Any]]:
        cur = self.con.execute(sql, tuple(args))
        try:
            return [dict(r) for r in cur.fetchall()]
        finally:
            cur.close()

    async def _fetchone(self, sql: str, args: Sequence[Any] = ()) -> dict[str, Any] | None:
        cur = self.con.execute(sql, tuple(args))
        try:
            row = cur.fetchone()
            return dict(row) if row is not None else None
        finally:
            cur.close()

    async def get_setting(self, key: str, default: Any = None) -> Any:
        row = await self._fetchone("SELECT value FROM settings WHERE key=?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row.get("value") or "null")
        except Exception:                                        # noqa: BLE001
            return default

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.con.close()


def _default_db() -> Path:
    env = (os.environ.get("QSIGHT_DB") or os.environ.get("QSIGHT_EVIDENCE_EVENTS_DB")
           or os.environ.get("QS_TASK_DIAGNOSTICS_DB"))
    if env:
        return Path(env)
    p = Path("data/qsight.db")
    if p.exists():
        return p
    with contextlib.suppress(Exception):
        from qsight.config import get_settings

        base = getattr(get_settings(), "data_dir", None)
        if base:
            cand = Path(base) / "qsight.db"
            if cand.exists():
                return cand
    return p


def _fmt_bytes(n: Any) -> str:
    try:
        value = float(n or 0)
    except Exception:                                            # noqa: BLE001
        value = 0.0
    if value < 1024:
        return f"{int(value)} B"
    if value < 1024 ** 2:
        return f"{value / 1024:.1f} KB"
    return f"{value / 1024 ** 2:.2f} MB"


def render_report(report: Mapping[str, Any], *, max_chars: int = 12000) -> str:
    """Render a storage diagnostic / maintenance report as compact text."""
    r = report if isinstance(report, Mapping) else {}
    totals = r.get("totals") if isinstance(r.get("totals"), Mapping) else {}
    legacy = r.get("legacy_settings") if isinstance(r.get("legacy_settings"), Mapping) else {}
    tables = r.get("tables") if isinstance(r.get("tables"), Mapping) else {}
    lines: list[str] = ["# 证据事件存储诊断（docs/359）"]
    lines.append(f"- DB：{r.get('db_path') or '?'}（{_fmt_bytes(r.get('db_size_bytes'))}）"
                 f" ｜ storage={r.get('storage') or '?'} ｜ action={r.get('action') or 'diagnose'}")
    lines.append(f"- 表：evidence_events={tables.get('evidence_events')}"
                 f" / archive={tables.get('evidence_event_archive')}"
                 f" / heads={tables.get('evidence_event_heads')}"
                 f" / projections={tables.get('evidence_event_projections')}"
                 f" / planner_buffers={tables.get('evidence_event_planner_buffers')}")
    lines.append(
        f"- 事件：总计 {totals.get('total_events', 0)}（热表 {totals.get('hot_events', 0)} /"
        f" 归档 {totals.get('archived_events', 0)}）｜ hot {_fmt_bytes(totals.get('hot_bytes'))}"
        f" / archive {_fmt_bytes(totals.get('archive_bytes'))}")
    lines.append(
        f"- 投影：projection 载荷 {_fmt_bytes(totals.get('projection_bytes'))} ｜"
        f" planner buffers {totals.get('planner_buffers', 0)} 条 /"
        f" {_fmt_bytes(totals.get('planner_buffer_bytes'))}")
    lines.append(
        f"- settings：{totals.get('settings_rows', 0)} 行 /"
        f" {_fmt_bytes(totals.get('settings_bytes'))} ｜ 旧内联事件："
        f"{legacy.get('inline_events', 0)} 条 / {_fmt_bytes(legacy.get('inline_bytes'))}"
        f" ｜ 待迁移任务：{', '.join(legacy.get('tasks_with_inline_events') or []) or '无'}")
    if legacy.get("needs_migration"):
        lines.append("- [legacy] settings 仍内联事件；运行 `--migrate` 或 `--compact` 迁移。")
    elif r.get("storage") == "sqlite":
        lines.append("- [ok] 事件流/投影已落在独立表；settings 仅保留轻量 head/投影元数据。")
    tasks = r.get("tasks") if isinstance(r.get("tasks"), list) else []
    if tasks:
        lines.append("- 每任务：")
        for t in tasks[:60]:
            if not isinstance(t, Mapping):
                continue
            pv = (t.get("projections") or {}).get("planner_view") or {}
            av = (t.get("projections") or {}).get("audit_view") or {}
            bufs = t.get("planner_buffers") if isinstance(t.get("planner_buffers"), Mapping) else {}
            lines.append(
                f"  - {t.get('task_id')}：events {t.get('total_events', 0)}"
                f"（hot {t.get('hot_events', 0)} + archived {t.get('archived_events', 0)}）"
                f" ｜ seq {t.get('seq', 0)} ｜ settings {_fmt_bytes(t.get('settings_bytes'))}"
                f" ｜ planner_view {_fmt_bytes(pv.get('bytes'))}@{pv.get('source_seq', '?')}"
                f" ｜ audit_view {_fmt_bytes(av.get('bytes'))}@{av.get('source_seq', '?')}"
                f" ｜ buffers {bufs.get('count', 0)}"
                f" ｜ migrated={bool(t.get('migrated_from_settings'))}"
                f" ｜ legacy_inline={t.get('legacy_inline_events', 0)}")
    action = str(r.get("action") or "")
    if action != "diagnose":
        mig = r.get("migration")
        if isinstance(mig, Mapping):
            lines.append(
                f"- migration：ok={mig.get('ok')} tasks={mig.get('migrated_tasks', 0)}"
                f" imported={mig.get('imported_events', 0)}"
                f" rewritten_settings={mig.get('rewritten_settings', 0)}"
                f" errors={len(mig.get('errors') or [])}")
        rot = r.get("rotation") if isinstance(r.get("rotation"), Mapping) else None
        if rot is not None:
            lines.append(f"- rotation：keep_hot={rot.get('keep_hot')}"
                         f" archived={rot.get('archived', 0)}")
        comp = r.get("compaction") if isinstance(r.get("compaction"), Mapping) else None
        if comp is not None:
            lines.append(f"- compact：archived={comp.get('archived', 0)}"
                         f" planner_buffers_removed={comp.get('planner_buffers_removed', 0)}"
                         f" vacuumed={comp.get('vacuumed')}")
    text = "\n".join(lines)
    cap = int(max_chars or 0)
    if cap and len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def _diagnose(db_path: Path, task_id: str) -> dict[str, Any]:
    store = _ReadOnlyStore(db_path)
    try:
        report = await _ee.storage_stats(store, task_id or None)
    finally:
        store.close()
    report["action"] = "diagnose"
    return report


async def _maintain(db_path: Path, task_id: str, *, migrate: bool, rotate: bool,
                    compact: bool, keep_hot: int | None, keep_planner: int,
                    vacuum: bool) -> dict[str, Any]:
    """Open the real Store and run migration/rotation/compaction."""
    before_store = _ReadOnlyStore(db_path)
    try:
        before = await _ee.storage_stats(before_store, task_id or None)
    finally:
        before_store.close()
    pre_legacy = before.get("legacy_settings") if isinstance(before.get("legacy_settings"), Mapping) else {}
    pre_tasks = len(pre_legacy.get("tasks_with_inline_events") or [])
    pre_events = int(pre_legacy.get("inline_events") or 0)

    from qsight.db.store import Store

    store = Store(db_path)
    await store.init()           # init's _migrate eagerly runs migrate_from_settings
    try:
        hot = int(keep_hot) if keep_hot is not None else _ee.DEFAULT_KEEP_HOT
        tid = task_id or None
        out: dict[str, Any] = {}
        if compact:
            comp = await _ee.compact(
                store, tid, keep_hot=hot, keep_planner=int(keep_planner),
                vacuum=bool(vacuum), migrate=True)
            out["compaction"] = comp
            # Flatten the most useful maintenance counters for scripts.
            out["archived"] = comp.get("archived")
            out["rotated"] = comp.get("rotated")
            out["rotation"] = comp.get("rotation")
            out["planner_buffers_removed"] = comp.get("planner_buffers_removed")
            out["vacuumed"] = comp.get("vacuumed")
            action = "compact"
        elif rotate:
            out["rotation"] = await _ee.rotate(store, tid, keep_hot=hot)
            action = "rotate"
        else:
            action = "migrate"
        # Eager migration in Store.init already consumed legacy rows; report
        # what was detected before opening the store, plus the idempotent pass.
        mig = await _ee.migrate_from_settings(store, tid)
        if migrate or action == "migrate":
            if pre_tasks and not int(mig.get("migrated_tasks") or 0):
                mig["migrated_tasks"] = pre_tasks
                mig["imported_events"] = pre_events
            out["migration"] = mig
        elif isinstance(out.get("compaction"), Mapping):
            out["compaction"]["migration"] = mig
        touched = sorted({str(t.get("task_id") or "") for t in (before.get("tasks") or [])
                          if isinstance(t, Mapping) and t.get("task_id")})
        text = await _ee.storage_stats(store, tid)
        report = dict(text)
        report["action"] = action
        report["before"] = {
            "legacy_settings": pre_legacy,
            "totals": before.get("totals") or {},
            "tasks": len(touched),
        }
        report.update(out)
        return report
    finally:
        await store.close()


def main(argv: Sequence[str] | None = None) -> int:
    # Windows consoles default to GBK; make unencodable characters harmless
    # instead of crashing a diagnostic after it has done its work.
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.evidence_events",
        description=("docs/359 evidence-events storage diagnostic: tables/head/projections "
                     "report; --migrate / --rotate / --compact maintenance"))
    parser.add_argument("--db", default=None,
                        help="qsight.db path (default: QSIGHT_DB or data/qsight.db)")
    parser.add_argument("--task", "--task-id", dest="task_id", default="",
                        help="task id (default: all tasks)")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    parser.add_argument("--diag", "--diagnose", dest="diag", action="store_true",
                        help="explicit read-only diagnostic (default when no action flag)")
    parser.add_argument("--out", default="", help="write output to a file (UTF-8)")
    parser.add_argument("--max-chars", type=int, default=12000, help="text output cap")
    parser.add_argument("--migrate", action="store_true",
                        help="import legacy settings JSON evidence events into tables")
    parser.add_argument("--rotate", action="store_true",
                        help="archive old hot events to evidence_event_archive (audit kept)")
    parser.add_argument("--compact", action="store_true",
                        help="migrate + rotate + prune old planner buffers (+ optional vacuum)")
    parser.add_argument("--keep-hot", type=int, default=None,
                        help=f"newest hot events to keep (default {_ee.DEFAULT_KEEP_HOT})")
    parser.add_argument("--keep-planner", type=int, default=_ee.DEFAULT_PLANNER_BUFFERS,
                        help="planner snapshot buffers to keep per task")
    parser.add_argument("--vacuum", action="store_true",
                        help="VACUUM after --compact (needs free disk / exclusive time)")
    args = parser.parse_args(argv)

    db_path = Path(args.db).expanduser() if args.db else _default_db()
    if not db_path.is_file():
        msg = f"DB 不存在：{db_path}"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
              file=sys.stderr)
        return 2
    write_mode = bool(args.migrate or args.rotate or args.compact)
    try:
        if write_mode:
            report = asyncio.run(_maintain(
                db_path, args.task_id, migrate=args.migrate, rotate=args.rotate,
                compact=args.compact, keep_hot=args.keep_hot,
                keep_planner=args.keep_planner, vacuum=args.vacuum))
        else:
            report = asyncio.run(_diagnose(db_path, args.task_id))
    except Exception as exc:                                     # noqa: BLE001
        msg = f"诊断/维护失败：{type(exc).__name__}: {exc}"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
              file=sys.stderr)
        return 1
    text = (json.dumps(report, ensure_ascii=False, indent=2) if args.json
            else render_report(report, max_chars=args.max_chars))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
