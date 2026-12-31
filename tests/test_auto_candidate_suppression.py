"""Auto-candidate suppression when an explicit finding already covers the endpoint."""

from __future__ import annotations

import asyncio

from qsight.core import tools_support as ts
from qsight.reports.final_report import _merge_covered_auto_candidates


def test_explicit_finding_covers_auto_candidate_same_endpoint():
    rows = [
        {"id": 273, "title": "源码泄露暴露 admin 口令，导致管理员接管",
         "status": "open", "origin": "explicit", "endpoint": "/files/readsrc.php",
         "severity": "high"},
        {"id": 275, "title": "疑似敏感信息暴露：GET /files/readsrc.php 返回 password 等字段",
         "status": "open", "origin": "auto_candidate", "endpoint": "/files/readsrc.php",
         "severity": "medium"},
    ]
    assert ts._auto_candidate_covered(rows, "files/readsrc.php") == 273
    assert ts._auto_candidate_covered(rows, "files/other.php") == 0
    # Full URL endpoint also matches.
    rows[0]["endpoint"] = "http://target/files/readsrc.php?f=x"
    assert ts._auto_candidate_covered(rows, "files/readsrc.php") == 273


def test_auto_cand_does_not_create_when_explicit_cover_exists(monkeypatch):
    created = []

    class _Store:
        async def _fetchall(self, sql, params=()):
            return [{"id": 273, "title": "源码泄露 admin 口令", "status": "open",
                     "origin": "explicit", "endpoint": "/files/readsrc.php",
                     "severity": "high"}]

        async def _fetchone(self, sql, params=()):
            return {"c": 0}

        async def report_finding(self, *a, **kw):
            created.append((a, kw))
            return 999

    class _Ctx:
        task_id = "t_demo"
        intent_id = 1
        extra = {"task_memo": {"resp_sigs": {"x": 1}, "mode": "engagement"}}
        store = _Store()

    async def _noop(*a, **kw):
        return None

    monkeypatch.setattr(ts, "_finding_sensitive_value_hits",
                        lambda text: [{"field": "password"}])
    monkeypatch.setattr(ts, "ensure_finding_origin_column", _noop)
    asyncio.run(ts._auto_cand(_Ctx(), "http://target/files/readsrc.php?f=/x",
                              "GET", 200, "password=real-secret " * 8))
    assert created == []


def test_auto_cand_still_creates_without_explicit_cover(monkeypatch):
    created = []

    class _Store:
        async def _fetchall(self, sql, params=()):
            return []

        async def _fetchone(self, sql, params=()):
            return {"c": 0}

        async def report_finding(self, *a, **kw):
            created.append((a, kw))
            return 999

        async def _exec(self, sql, args=()):
            return None

        async def add_activity(self, *a, **kw):
            return None

    class _Ctx:
        task_id = "t_demo"
        intent_id = 1
        extra = {"task_memo": {"resp_sigs": {"x": 1}, "mode": "engagement"}}
        store = _Store()

    async def _noop(*a, **kw):
        return None

    monkeypatch.setattr(ts, "_finding_sensitive_value_hits",
                        lambda text: [{"field": "password"}])
    monkeypatch.setattr(ts, "ensure_finding_origin_column", _noop)
    asyncio.run(ts._auto_cand(_Ctx(), "http://target/files/new.php",
                              "GET", 200, "password=real-secret " * 8))
    assert created, "auto candidate should be created when no explicit cover exists"
    assert created[0][1].get("origin") == "auto_candidate"


def test_existing_covered_auto_candidate_is_marked_merged():
    class _Store:
        def __init__(self):
            self.rows = [
                {"id": 273, "title": "源码泄露 admin 口令", "status": "open",
                 "origin": "explicit", "endpoint": "/files/readsrc.php",
                 "severity": "high", "verify_state": "verified"},
                {"id": 275, "title": "疑似敏感信息暴露：GET /files/readsrc.php",
                 "status": "open", "origin": "auto_candidate",
                 "endpoint": "/files/readsrc.php", "severity": "medium",
                 "verify_state": "candidate"},
            ]
            self.updates = []
            self.activities = []

        async def _fetchall(self, sql, params=()):
            return self.rows

        async def _exec(self, sql, args=()):
            self.updates.append((sql, args))

        async def add_activity(self, *a, **kw):
            self.activities.append((a, kw))

    store = _Store()
    merged = asyncio.run(_merge_covered_auto_candidates(store, "t_demo"))
    assert merged == [275]
    assert len(store.updates) == 1
    assert "status='merged'" in store.updates[0][0]
    assert store.updates[0][1] == ("t_demo", 275)
