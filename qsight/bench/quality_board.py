"""Read-only quality board across QSight tasks.

Usage::

    python -m qsight.bench.quality_board --db data/qsight.db --limit 10
    python -m qsight.bench.quality_board --task t_1a2c76cf68f --task t_1a2c8096eeb --out data/bench/quality_board.md
    python -m qsight.bench.quality_board --task t_1a2ccbba458 --scorecard

The board only reads SQLite and reuses :func:`qsight.core.quality_metrics.summarize_quality`.
It is an internal, auditable scorecard (proof coverage / session consistency /
cost per verified), not an external benchmark claim.  ``--scorecard`` adds the
RunScorecard columns / detail (time-to-verified, finish_intent return rate,
worker concurrency, prompt-token stats, merged rate, safety counters) from
``qsight.core.run_scorecard``.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from qsight.core.quality_metrics import task_quality_sync as _task_quality_sync
from qsight.core.run_scorecard import render_scorecard_markdown, task_scorecard_sync


def _dict(row: Any) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def task_quality_sync(conn: sqlite3.Connection, task_id: str) -> dict[str, Any]:
    """Synchronous variant of ``quality_metrics.task_quality`` for read-only CLI use."""
    if conn.row_factory is None:
        conn.row_factory = sqlite3.Row
    return _task_quality_sync(conn, task_id)


def collect(db_path: str | Path, *, task_ids: list[str] | None = None,
            limit: int = 10, include_scorecard: bool = False) -> list[dict[str, Any]]:
    path = Path(db_path).resolve()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if task_ids:
            marks = ",".join("?" for _ in task_ids)
            tasks = [dict(r) for r in conn.execute(
                f"SELECT id,title,status,rounds,token_used,created_at,updated_at"
                f" FROM tasks WHERE id IN ({marks})", tuple(task_ids)).fetchall()]
            by_id = {t["id"]: t for t in tasks}
            tasks = [by_id[t] for t in task_ids if t in by_id]
        else:
            tasks = [dict(r) for r in conn.execute(
                "SELECT id,title,status,rounds,token_used,created_at,updated_at"
                " FROM tasks ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()]
        out: list[dict[str, Any]] = []
        for t in tasks:
            q = task_quality_sync(conn, t["id"])
            item: dict[str, Any] = {
                "id": t["id"], "title": t.get("title") or "", "status": t.get("status") or "",
                "rounds": int(t.get("rounds") or 0),
                "created_at": t.get("created_at") or "",
                "token_used": int(t.get("token_used") or 0),
                "quality": q,
            }
            if include_scorecard:
                item["scorecard"] = task_scorecard_sync(conn, t["id"])
            out.append(item)
        return out
    finally:
        conn.close()


def render_markdown(items: list[dict[str, Any]], *,
                    title: str = "QSight Quality Board") -> str:
    has_scorecard = any(isinstance(it.get("scorecard"), dict) for it in items)
    cols = [
        "Task", "Status", "Rounds", "Tokens", "Calls", "Verified", "Proof cov",
        "Impact-proven", "Chain proofs", "HC proof/assessable", "Unverified HC",
        "Admin session", "Takeover no session",
        "Tokens/verified",
    ]
    if has_scorecard:
        cols += ["Time-to-verified", "Finish return", "Worker conc avg/peak",
                 "Worker prompt avg/P95", "Merged rate", "Safety/guard"]
    lines = [
        f"# {title}",
        "",
        f"- 生成时间（UTC）：{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        "- 数据来源：本任务库只读计算；指标定义见 `qsight/core/quality_metrics.py`。",
        "- 说明：这是内部可审计指标（proof 覆盖、会话一致性、成本），不是外部/公开基准结论；"
        "tokens 取 `llm_records` 总量。",
        "",
        "| " + " | ".join(cols) + " |",
        "| " + " | ".join("---" for _ in cols) + " |",
    ]
    for it in items:
        q = it.get("quality") or {}
        hc = f"{int(q.get('high_critical_verified_proof') or 0)}/{int(q.get('assessable_high_critical') or 0)}"
        row = [
            f"`{it.get('id')}`", str(it.get("status") or ""), str(it.get("rounds") or 0),
            f"{int(q.get('tokens') or 0):,}", str(int(q.get("llm_calls") or 0)),
            str(int(q.get("verified") or 0)),
            str(q.get("proof_coverage", 0)),
            str(int(q.get("impact_proven") or 0)),
            f"{int(q.get('proofs_with_chain_steps') or 0)}/{int(q.get('proof_objects') or 0)}",
            hc,
            str(int(q.get("unverified_high_critical") or 0)),
            "yes" if q.get("valid_admin_session") else "no",
            str(int(q.get("verified_takeover_without_valid_admin_session") or 0)),
            f"{int(q.get('tokens_per_verified') or 0):,}",
        ]
        if has_scorecard:
            sc = it.get("scorecard") or {}
            t2v = sc.get("time_to_verified_s")
            t2v_s = (
                f"{t2v}s ({sc.get('verified_at_source') or 'none'}/"
                f"{sc.get('verified_at_confidence') or 'none'})"
                if t2v is not None else "n/a")
            row += [
                t2v_s,
                f"{float(sc.get('finish_intent_return_rate') or 0) * 100:.2f}%",
                f"{sc.get('worker_concurrency_avg', 0)}/{sc.get('worker_concurrency_peak', 0)}",
                f"{sc.get('worker_prompt_tokens_avg', 0)}/{sc.get('worker_prompt_tokens_p95', 0)}",
                f"{float(sc.get('merged_rate') or 0) * 100:.2f}%",
                f"{sc.get('safety_events', 0)} ({sc.get('safety_tool_events', 0)}s/"
                f"{sc.get('guard_pre_blocks', 0)}g)",
            ]
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "## 任务标题", ""]
    for it in items:
        lines.append(f"- `{it.get('id')}`：{str(it.get('title') or '')[:160]}")
    lines.append("")
    scs = [it["scorecard"] for it in items if isinstance(it.get("scorecard"), dict)]
    if scs:
        lines += [render_scorecard_markdown(scs, title="QSight Run Scorecard")]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only QSight quality board")
    ap.add_argument("--db", default="data/qsight.db")
    ap.add_argument("--task", action="append", default=[], help="task id (repeatable)")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--out", default="", help="write markdown to this path")
    ap.add_argument("--scorecard", action="store_true",
                    help="include RunScorecard columns/detail (time-to-verified, concurrency, ...)")
    args = ap.parse_args(argv)
    items = collect(args.db, task_ids=args.task or None, limit=max(1, args.limit),
                    include_scorecard=bool(args.scorecard))
    md = render_markdown(items)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        print(f"wrote {out} ({len(items)} tasks)")
    else:
        print(md)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
