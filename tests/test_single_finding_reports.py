"""Deterministic single-finding report backfill for the high/medium report gate."""

from __future__ import annotations

import asyncio

from qsight.reports.final_report import (_backfill_missing_finding_reports,
                                         _fallback_finding_report)


def _finding(**over):
    base = {"id": 273, "title": "源码泄露暴露 admin 固定口令，导致管理员接管",
            "severity": "high", "verify_state": "verified", "impact_state": "suspected",
            "proof_level": 3, "proof_basis": "executed-live",
            "evidence": "readsrc.php 返回 config.inc.php，含 ADMIN_PASSWORD=123123；"
                        "admin/123123 登录 /dashboard 成功。",
            "evidence_quotes": "define('ADMIN_PASSWORD', '123123')",
            "repro": "curl /files/readsrc.php?f=/var/www/html/inc/config.inc.php",
            "root_cause": "任意文件读取 + 硬编码管理员口令",
            "endpoint": "/files/readsrc.php", "parameter": "f",
            "vulnclass": "source_leak", "report": ""}
    base.update(over)
    return base


def test_fallback_report_contains_evidence_and_marks_status():
    md = _fallback_finding_report(_finding())
    assert "# finding #273" in md
    assert "已确认（verified+proof）" in md
    assert "ADMIN_PASSWORD" in md
    assert "readsrc.php" in md
    assert "系统在终稿阶段按库内既有记录确定性补全" in md
    # A candidate is clearly marked and not presented as confirmed.
    cand = _fallback_finding_report(_finding(
        verify_state="candidate", proof_level=0, evidence_quotes=""))
    assert "未验证候选/疑点" in cand
    assert "不得对外表述为已确认漏洞" in cand


def test_backfill_updates_only_report_and_preserves_verify_proof():
    class _Store:
        def __init__(self):
            self.rows = [_finding()]
            self.updates = []
            self.activities = []

        async def _fetchall(self, sql, params=()):
            return self.rows

        async def _exec(self, sql, args=()):
            self.updates.append((sql, args))

        async def add_activity(self, *a, **kw):
            self.activities.append((a, kw))

    store = _Store()
    filled = asyncio.run(_backfill_missing_finding_reports(store, "t_demo"))
    assert filled == [273]
    sql, args = store.updates[0]
    assert "SET report=?" in sql and "WHERE task_id=? AND id=?" in sql
    assert "verify_state" not in sql and "proof_level" not in sql
    assert isinstance(args[0], str) and "ADMIN_PASSWORD" in args[0]
    assert args[1:] == ("t_demo", 273)
    assert store.activities
