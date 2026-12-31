"""Quality board CLI/read-only aggregation tests."""

from __future__ import annotations

import sqlite3

from qsight.bench.quality_board import render_markdown, task_quality_sync


def test_task_quality_sync_computes_from_sqlite():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
    CREATE TABLE findings(task_id TEXT, id INTEGER, title TEXT, evidence TEXT,
      root_cause TEXT, verify_state TEXT, impact_state TEXT, proof_level INTEGER,
      evidence_quotes TEXT, severity TEXT, status TEXT, verify_note TEXT);
    CREATE TABLE credentials(task_id TEXT, id INTEGER, username TEXT, meta TEXT);
    CREATE TABLE claim_corrections(task_id TEXT, old_status TEXT, new_status TEXT);
    CREATE TABLE llm_records(task_id TEXT, prompt_tokens INTEGER, completion_tokens INTEGER);
    """)
    conn.execute(
        "INSERT INTO findings VALUES('t1',1,'RCE','ev','rc','verified','impact-proven',"
        "3,'uid=33','critical','open','vn')")
    conn.execute("INSERT INTO findings VALUES('t1',2,'SQLi','ev','rc','candidate',"
                 "'suspected',0,'','high','open','vn')")
    conn.execute("INSERT INTO llm_records VALUES('t1',300,50)")
    conn.commit()
    q = task_quality_sync(conn, "t1")
    assert q["verified"] == 1 and q["proof_verified"] == 1
    assert q["proof_coverage"] == 1.0
    assert q["high_critical_total"] == 2
    assert q["unverified_high_critical"] == 1
    assert q["tokens"] == 350 and q["tokens_per_verified"] == 350


def test_render_markdown_contains_quality_columns():
    items = [{
        "id": "t1", "title": "回归", "status": "stopped", "rounds": 3, "tokens": 1,
        "quality": {"tokens": 2102628, "llm_calls": 92, "verified": 1,
                    "proof_coverage": 1.0, "impact_proven": 1,
                    "proof_objects": 1, "proofs_with_chain_steps": 1,
                    "chain_steps_total": 2,
                    "high_critical_verified_proof": 1,
                    "assessable_high_critical": 2, "unverified_high_critical": 1,
                    "valid_admin_session": True,
                    "verified_takeover_without_valid_admin_session": 0,
                    "tokens_per_verified": 2102628},
    }]
    md = render_markdown(items)
    assert "QSight Quality Board" in md
    assert "Tokens/verified" in md
    assert "Impact-proven" in md
    assert "Chain proofs" in md
    assert "| 1/2 |" in md
    assert "2102628" in md or "2,102,628" in md
    assert "not an external" not in md  # Chinese note is used
    assert "不是外部/公开基准结论" in md
