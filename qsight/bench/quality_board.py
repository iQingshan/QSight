"""Read-only quality board across QSight tasks.

Usage::

    python -m qsight.bench.quality_board --db data/qsight.db --limit 10
    python -m qsight.bench.quality_board --task t_1a2c76cf68f --task t_1a2c8096eeb --out data/bench/quality_board.md

The board only reads SQLite and reuses :func:`qsight.core.quality_metrics.summarize_quality`.
It is an internal, auditable scorecard (proof coverage / session consistency /
cost per verified), not an external benchmark claim.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from qsight.core.quality_metrics import summarize_quality


def _dict(row: Any) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def task_quality_sync(conn: sqlite3.Connection, task_id: str) -> dict[str, Any]:
    """Synchronous variant of ``quality_metrics.task_quality`` for read-only CLI use."""
    findings = [dict(r) for r in conn.execute(
        "SELECT id,title,COALESCE(evidence,'') evidence,COALESCE(root_cause,'') root_cause,"
        " COALESCE(verify_state,'') verify_state,COALESCE(impact_state,'') impact_state,"
        " COALESCE(proof_level,0) proof_level,COALESCE(evidence_quotes,'') evidence_quotes,"
        " COALESCE(severity,'') severity,COALESCE(status,'') status,"
        " COALESCE(verify_note,'') verify_note"
        " FROM findings WHERE task_id=?", (task_id,)).fetchall()]
    credentials = [dict(r) for r in conn.execute(
        "SELECT id,username,meta FROM credentials WHERE task_id=?", (task_id,)).fetchall()]
    corrections = [dict(r) for r in conn.execute(
        "SELECT old_status,new_status FROM claim_corrections WHERE task_id=?",
        (task_id,)).fetchall()]
    row = conn.execute(
        "SELECT COUNT(*) n, COALESCE(SUM(COALESCE(prompt_tokens,0)"
        "+COALESCE(completion_tokens,0)),0) t FROM llm_records WHERE task_id=?",
        (task_id,)).fetchone()
    proofs: list[Any] = []
    try:
        prow = conn.execute(
            "SELECT value FROM settings WHERE key=?",
            (f"proof.v2.{task_id}",)).fetchone()
        if prow is not None:
            doc = json.loads(prow["value"] or "{}")
            if isinstance(doc, dict):
                proofs = list(doc.get("items") or [])
    except Exception:
        proofs = []
    return summarize_quality(
        findings=findings, credentials=credentials, corrections=corrections,
        proofs=proofs,
        tokens=int((row["t"] if row else 0) or 0),
        llm_calls=int((row["n"] if row else 0) or 0))


def collect(db_path: str | Path, *, task_ids: list[str] | None = None,
            limit: int = 10) -> list[dict[str, Any]]:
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
            out.append({
                "id": t["id"], "title": t.get("title") or "", "status": t.get("status") or "",
                "rounds": int(t.get("rounds") or 0),
                "created_at": t.get("created_at") or "",
                "token_used": int(t.get("token_used") or 0),
                "quality": q,
            })
        return out
    finally:
        conn.close()


def render_markdown(items: list[dict[str, Any]], *,
                    title: str = "QSight Quality Board") -> str:
    cols = [
        "Task", "Status", "Rounds", "Tokens", "Calls", "Verified", "Proof cov",
        "Impact-proven", "Chain proofs", "HC proof/assessable", "Unverified HC",
        "Admin session", "Takeover no session",
        "Tokens/verified",
    ]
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
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "## 任务标题", ""]
    for it in items:
        lines.append(f"- `{it.get('id')}`：{str(it.get('title') or '')[:160]}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only QSight quality board")
    ap.add_argument("--db", default="data/qsight.db")
    ap.add_argument("--task", action="append", default=[], help="task id (repeatable)")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--out", default="", help="write markdown to this path")
    args = ap.parse_args(argv)
    items = collect(args.db, task_ids=args.task or None, limit=max(1, args.limit))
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
