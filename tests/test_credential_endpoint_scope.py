"""Cross-endpoint credential status isolation and ambiguous login-outcome facts."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from qsight.core import credential_lifecycle as cl
from qsight.core import credential_state as cs
from qsight.core import fact_state as fs


class _Store:
    def __init__(self, rows):
        self.rows = rows

    async def _fetchall(self, sql, params=()):
        return self.rows


def _cred(cid, login_url, username="admin", password="123123"):
    return {
        "id": cid, "task_id": "t_demo", "username": username,
        "password": password, "label": f"login:{username}",
        "meta": json.dumps({"login_url": login_url, "session_status": "verified"}),
    }


def test_find_existing_is_scoped_to_login_endpoint():
    rows = [_cred(4, "http://target/login")]
    ctx = SimpleNamespace(task_id="t_demo", store=_Store(rows))
    found = asyncio.run(cl._find_existing(
        ctx, username="admin", password="123123",
        url="http://target/login"))
    assert found and int(found["id"]) == 4
    # Same username/password at the phpMyAdmin MySQL login must not hijack #4.
    assert asyncio.run(cl._find_existing(
        ctx, username="admin", password="123123",
        url="http://target/phpmyadmin/login.php")) is None


def test_mixed_or_multi_endpoint_login_fact_is_not_classified_as_outcome():
    mixed = ("同模式横向验证：弱口令 admin/123123 仅主应用 /login 有效，"
             "phpMyAdmin 与口令复用均不成立；zhangwei/123456 用户名或密码错误")
    assert fs._login_outcome_scope(mixed) is None
    cls = fs.classify(mixed)
    assert cls is None or cls[1] != "login_outcome"

    fail = "POST /phpmyadmin/login.php admin/123123 登录失败：Access denied"
    assert fs._login_outcome_scope(fail) == {
        "ok": False, "path": "/phpmyadmin/login.php"}
    ok = "POST /login admin/123123 登录成功，进入工作台"
    assert fs._login_outcome_scope(ok) == {"ok": True, "path": "/login"}


def test_set_status_for_username_filters_by_endpoint_and_skips_ambiguous(monkeypatch):
    rows = [
        _cred(4, "http://target/login"),
        _cred(9, "http://target/phpmyadmin/login.php"),
    ]
    calls = []

    async def fake_set_status(store, task_id, cid, status, reason=""):
        calls.append((task_id, cid, status, reason))
        return True

    monkeypatch.setattr(cs, "set_status", fake_set_status)
    store = _Store(rows)
    assert asyncio.run(cs.set_status_for_username(
        store, "t_demo", "admin", "candidate", "x",
        url_path="/phpmyadmin/login.php")) == 1
    assert [c[1] for c in calls] == [9]

    calls.clear()
    assert asyncio.run(cs.set_status_for_username(
        store, "t_demo", "admin", "verified", "y", url_path="/login")) == 1
    assert [c[1] for c in calls] == [4]

    calls.clear()
    # Generic fact with no endpoint: ambiguous when multiple rows share username.
    assert asyncio.run(cs.set_status_for_username(
        store, "t_demo", "admin", "candidate", "z")) == 0
    assert calls == []
