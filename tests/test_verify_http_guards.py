"""Regression guards for verify_http: login POST / negative expectations / path linking."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from qsight.core import verifiers


def _ctx():
    return SimpleNamespace(task_id="t_demo", intent_id=1, store=None)


def test_verify_http_rejects_login_post_and_negative_login_expectation():
    r = json.loads(asyncio.run(verifiers.verify_http(
        _ctx(), url="http://target/login", method="POST",
        body="username=zhangwei&password=123456",
        expect_contains="用户名或密码错误")))
    assert r["verdict"] == "unknown"
    assert "verify_takeover" in r["hint"]
    assert r["writeback"] is None

    r2 = json.loads(asyncio.run(verifiers.verify_http(
        _ctx(), url="http://target/phpmyadmin/login.php", method="GET",
        expect_contains="用户名或密码错误")))
    assert r2["verdict"] == "unknown"
    assert "verify_takeover" in r2["hint"]


class _FindingStore:
    def __init__(self, rows):
        self.rows = rows

    async def _fetchall(self, sql, params=()):
        return self.rows


def _row(fid, title, evidence, verify_state="candidate"):
    return {
        "id": fid, "intent_id": 0, "title": title, "evidence": evidence,
        "report": "", "verify_state": verify_state, "vulnclass": "",
        "root_cause": "", "parameter": "", "endpoint": "", "target": "",
        "affected_endpoints": "[]",
    }


def test_auto_link_does_not_match_login_suffix_inside_phpmyadmin_path():
    rows = [
        _row(4, "泄露的 svc_backup 凭据可登录 phpMyAdmin 读取 users 表",
             "POST http://target/phpmyadmin/login.php -> users 表 zhangwei/123456"),
    ]
    ctx = SimpleNamespace(task_id="t_demo", intent_id=55,
                          store=_FindingStore(rows))
    fid, cands = asyncio.run(verifiers._resolve_linked_finding_general(
        ctx, urls=["http://target/login"], tokens=[]))
    assert fid == 0
    assert cands == []


def test_auto_link_still_matches_exact_login_endpoint():
    rows = [
        _row(5, "弱口令 admin/123123 可登录", "POST http://target/login -> 工作台"),
        _row(4, "phpMyAdmin 链", "POST http://target/phpmyadmin/login.php -> users 表"),
    ]
    ctx = SimpleNamespace(task_id="t_demo", intent_id=1,
                          store=_FindingStore(rows))
    fid, cands = asyncio.run(verifiers._resolve_linked_finding_general(
        ctx, urls=["http://target/login"], tokens=[]))
    assert fid == 5
    assert cands == [5]
