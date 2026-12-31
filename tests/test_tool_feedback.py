"""Tool feedback: executable verify_takeover/verify_session routes and credential listing."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from qsight.core import tools
from qsight.core import verifiers


def _build_tools(monkeypatch, store):
    ctx = tools.ToolContext(store=store, task_id="t_demo", intent_id=0)
    # Build the real worker tool closures without the heavy instrumentation layer.
    monkeypatch.setattr(tools, "_instrument", lambda ctx, ts, role="worker": ts)
    return {t.name: t for t in tools.build_worker_tools(ctx)}, ctx


class _CredentialStore:
    def __init__(self):
        self.list_limits: list[int] = []

    async def list_credentials(self, task_id, *, limit=20):
        self.list_limits.append(int(limit))
        return [
            {"id": 10, "label": "匿名会话：target", "username": "",
             "endpoint": "http://target/", "meta": {"anonymous_session": True}},
            {"id": 11, "label": "匿名会话：target", "username": "",
             "endpoint": "http://target/login", "meta": json.dumps({"anonymous_session": True})},
            {"id": 12, "label": "自动捕获：target", "username": "",
             "endpoint": "http://target/api", "meta": {"anonymous_session": False}},
            {"id": 13, "label": "后台 admin", "username": "admin",
             "endpoint": "http://target/login", "meta": {"anonymous_session": True}},
            {"id": 14, "label": "匿名会话：带用户名", "username": "bob",
             "endpoint": "http://target/", "meta": {"anonymous_session": True}},
            {"id": 15, "label": "匿名会话：缺标记", "username": "",
             "endpoint": "http://target/", "meta": {}},
        ]

    async def _fetchall(self, *args, **kwargs):
        return []

    async def _fetchone(self, *args, **kwargs):
        return None


def test_list_credentials_filters_only_anonymous_jar_sessions(monkeypatch):
    store = _CredentialStore()
    by_name, _ = _build_tools(monkeypatch, store)
    out = asyncio.run(by_name["list_credentials"].ainvoke({}))
    assert store.list_limits and store.list_limits[0] > 20
    body, note = out.split("\n\n另有", 1)
    ids = {row["id"] for row in json.loads(body)}
    assert ids == {12, 13, 14, 15}
    assert "另有 2 条匿名会话仅在 jar，不列为身份凭据" in "另有" + note


class _SessionGateStore:
    def __init__(self, rows):
        self.rows = rows

    async def _fetchall(self, sql, params=()):
        return self.rows

    async def _fetchone(self, *args, **kwargs):
        return None


def test_record_fact_session_gate_points_to_takeover_and_session(monkeypatch):
    store = _SessionGateStore([
        {"id": 605, "username": "admin",
         "meta": json.dumps({"session_status": "candidate", "session_valid": False})},
    ])
    by_name, _ = _build_tools(monkeypatch, store)
    out = asyncio.run(by_name["record_fact"].ainvoke({
        "summary": "成功登录 admin 并接管管理员账号（credential#605），会话有效",
        "detail": "已登录",
    }))
    assert out.startswith("ERROR:")
    assert "#605" in out
    assert "verify_takeover(login_url, username, password, protected_url, expect_contains, finding_id=N)" in out
    assert "list_credentials" in out
    assert "verify_session(credential_id, url, finding_id=N)" in out
    assert "HTTP 200 登录页" in out and "重置回显" in out and "不能证明会话" in out


def test_record_fact_admin_claim_without_verified_admin_points_to_verify_takeover(monkeypatch):
    store = _SessionGateStore([])
    by_name, _ = _build_tools(monkeypatch, store)
    out = asyncio.run(by_name["record_fact"].ainvoke({
        "summary": "已成功登录 admin 并接管管理员账号",
    }))
    assert out.startswith("ERROR:")
    assert "verify_takeover" in out and "verify_session" in out
    assert "list_credentials" in out


def test_record_fact_observed_quote_error_mentions_verbatim_copy_and_traffic_get(monkeypatch):
    class _ExchangeStore:
        async def _fetchone(self, sql, params=()):
            if "FROM exchanges" in sql:
                return {"resp_body": "HTTP 200\nwelcome admin-panel real-response"}
            return None

        async def _fetchall(self, *args, **kwargs):
            return []

    store = _ExchangeStore()
    by_name, _ = _build_tools(monkeypatch, store)
    out = asyncio.run(by_name["record_fact"].ainvoke({
        "summary": "响应中出现了后台欢迎页",
        "detail": "resp_body 含 welcome",
        "provenance_ref": "exchange:42",
        "observed_quote": "这是模型自己写的请求体",
    }))
    assert out.startswith("ERROR: observed_quote")
    assert "逐字复制 exchange/activity 响应原文（>=4 字符）" in out
    assert "traffic_get" in out
    assert "请求体/模型自述不算" in out


class _FindingStore:
    async def _fetchone(self, sql, params=()):
        if "FROM findings" in sql:
            return {"title": "管理员账号接管", "repro": "", "vulnclass": "",
                    "evidence": "密码重置后成功登录 admin 并接管管理员账号"}
        return None

    async def _fetchall(self, *args, **kwargs):
        return []


def test_verify_finding_admin_gate_points_to_takeover_and_session(monkeypatch):
    store = _FindingStore()
    by_name, _ = _build_tools(monkeypatch, store)
    out = asyncio.run(by_name["verify_finding"].ainvoke({
        "finding_id": 273,
        "result": "verified",
        "note": "已成功登录 admin 并接管管理员账号",
        "positive": "登录接口返回成功",
        "negative": "错误口令不能登录",
        "oracle": "认证后页面与匿名页面不同",
        "proof_level": 3,
    }))
    assert out.startswith("暂不记为 verified")
    assert "verify_takeover(login_url, username, password, protected_url, expect_contains, finding_id=273)" in out
    assert "list_credentials" in out
    assert "verify_session(credential_id, url, finding_id=273)" in out
    assert "HTTP 200 登录页" in out and "重置回显" in out and "不能证明会话" in out


def test_http_request_missing_url_explains_single_and_batch(monkeypatch):
    by_name, _ = _build_tools(monkeypatch, SimpleNamespace())
    out = asyncio.run(by_name["http_request"].ainvoke({"url": ""}))
    assert out.startswith("ERROR: 需要 url")
    assert "单条必须传完整 url" in out
    assert "批量用 urls=[...]" in out


def _verify_http_result(monkeypatch, response, **kwargs):
    async def fake_http_full(ctx, method, url, **kw):
        return response

    monkeypatch.setattr(verifiers, "_http_full", fake_http_full)
    ctx = SimpleNamespace(store=object(), task_id="t_demo", intent_id=0)
    return json.loads(asyncio.run(verifiers.verify_http(
        ctx, url="http://target/ops/events.php", **kwargs)))


def test_verify_http_302_returns_takeover_and_session_hint(monkeypatch):
    res = _verify_http_result(
        monkeypatch,
        {"ok": True, "status": 302, "text": "", "headers": {"location": "/login"}},
        expect_contains="操作日志")
    assert res["verdict"] == "unknown"
    assert "verify_takeover" in res["hint"]
    assert "list_credentials" in res["hint"] and "verify_session" in res["hint"]
    assert "302" in res["hint"] and "verify_takeover" in res["note"]


def test_verify_http_login_page_and_plain_miss_return_chain_hint(monkeypatch):
    login = _verify_http_result(
        monkeypatch,
        {"ok": True, "status": 200, "headers": {},
         "text": "<title>TideSec - 登录</title>请先登录"},
        expect_contains="操作日志")
    assert login["verdict"] == "unknown"
    assert "登录页" in login["hint"] and "verify_takeover" in login["hint"]

    miss = _verify_http_result(
        monkeypatch,
        {"ok": True, "status": 200, "headers": {}, "text": "public page content"})
    assert miss["verdict"] == "unknown"
    assert "verify_takeover" in miss["hint"]
    assert "verify_session" in miss["hint"] and "list_credentials" in miss["hint"]
