"""记录事实时的一致性门禁：candidate 凭据不得被写成“会话有效/admin 已接管”。"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from qsight.core import tools
from qsight.core.credential_lifecycle import login_response_failed


class _Store:
    async def _fetchall(self, sql: str, params=()):
        return [
            {"id": 605, "username": "admin",
             "meta": json.dumps({"session_status": "candidate", "session_valid": False,
                                 "username": "admin"})},
            {"id": 606, "username": "test_qa_01",
             "meta": json.dumps({"session_status": "verified", "session_valid": True,
                                 "username": "test_qa_01"})},
        ]


def _ctx():
    return SimpleNamespace(store=_Store(), task_id="t_demo")


def _conflict(summary: str, detail: str = "") -> str:
    return asyncio.run(tools._session_claim_conflict(_ctx(), summary, detail))


def test_candidate_admin_claim_blocked():
    msg = _conflict(
        "密码重置链（#242）已完整闭环：匿名重置 admin 密码并成功登录接管 admin"
        "（credential#605），会话有效",
        "随后 POST /login -> 200 session username=admin 成功接管")
    assert msg.startswith("ERROR:")
    assert "#605" in msg and "candidate" in msg


def test_generic_admin_session_claim_blocked_when_none_verified():
    msg = _conflict("已获得 admin 会话，可以探索后台管理面")
    assert msg.startswith("ERROR:")


def test_negative_session_statement_allowed():
    assert _conflict("使用 cred#605 访问 /ops/events.php 返回登录页；会话无效") == ""
    assert _conflict("admin 登录失败：用户名或密码错误") == ""
    assert _conflict("凭据 #605 session_valid=false，认证失败，不是有效会话") == ""


def test_verified_non_admin_credential_allowed():
    assert _conflict(
        "测试账号 test_qa_01 登录成功，credential#606 会话有效") == ""


def test_admin_claim_blocked_when_no_admin_credential_exists():
    class _NoAdminStore:
        async def _fetchall(self, sql: str, params=()):
            return []

    ctx = SimpleNamespace(store=_NoAdminStore(), task_id="t_demo")
    msg = asyncio.run(
        tools._session_claim_conflict(ctx, "已成功登录 admin 并接管管理员账号", ""))
    assert msg.startswith("ERROR:")


def test_http_200_login_error_is_not_login_success():
    page = "<html><title>TideSec - 登录</title>用户名或密码错误</html>"
    assert login_response_failed(page, status=200) is True
    assert login_response_failed('{"ok": true, "token": "abc"}', status=200) is False
    assert login_response_failed("", status=401) is True
    assert login_response_failed("<title>TideSec - 登录</title>", status=200) is False
