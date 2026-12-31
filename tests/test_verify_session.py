"""Structured session verifier: anonymous/auth differential oracle."""

from __future__ import annotations

import asyncio
import json

from qsight.core import verifiers
from qsight.core import agents


class _Store:
    def __init__(self):
        self.activities = []

    async def get_credential(self, cid):
        return {"id": int(cid), "task_id": "t_demo", "username": "admin",
                "meta": json.dumps({"session_status": "candidate",
                                    "session_valid": False})}

    async def add_activity(self, *a, **kw):
        self.activities.append((a, kw))


class _Ctx:
    def __init__(self):
        self.store = _Store()
        self.task_id = "t_demo"
        self.intent_id = 1
        self.policy = None
        self.extra = {}


def _run(monkeypatch, auth_resp, baseline_resp, expect=""):
    calls = {"status": [], "bridge": [], "http": 0}

    async def fake_http(ctx, method, url, **kw):
        # First call is anonymous baseline, second is authenticated.
        calls["http"] += 1
        return baseline_resp if calls["http"] == 1 else auth_resp

    async def fake_auto_headers(ctx, url, headers, **kw):
        headers = dict(headers or {})
        headers["Cookie"] = "PHPSESSID=test"
        return headers

    async def fake_set_status(store, task_id, cid, status, reason=""):
        calls["status"].append((int(cid), status, reason))
        return True

    async def fake_bridge(ctx, finding_id, **kw):
        calls["bridge"].append(kw)
        return {"gate": "verified", "finding_id": 242, "exchange_refs": [11, 12]}

    monkeypatch.setattr(verifiers, "_http_one", fake_http)
    monkeypatch.setattr("qsight.core.sessions.auto_headers", fake_auto_headers)
    monkeypatch.setattr("qsight.core.credential_state.set_status", fake_set_status)
    monkeypatch.setattr(verifiers, "_bridge_verify_success", fake_bridge)

    res = asyncio.run(verifiers.verify_session(
        _Ctx(), credential_id=605, url="http://target/ops/events.php",
        expect_contains=expect, allow_relogin=False))
    return json.loads(res), calls


def test_authenticated_protected_page_promotes(monkeypatch):
    baseline = {"ok": True, "status": 200, "len": 40,
                "body": "<title>TideSec - 登录</title> 请先登录",
                "headers": {"content-type": "text/html"}, "final_url": "http://target/ops/events.php"}
    auth = {"ok": True, "status": 200, "len": 200,
            "body": "<title>操作日志</title>\n<div>管理后台</div>\nadmin events 42",
            "headers": {"content-type": "text/html"}, "final_url": "http://target/ops/events.php"}
    res, calls = _run(monkeypatch, auth, baseline, expect="管理后台")
    assert res["verdict"] == "authenticated"
    assert res["writeback"]["gate"] == "verified"
    assert calls["status"][-1][1] == "verified"
    assert calls["bridge"], "proof bridge must be called"
    assert calls["bridge"][0]["proof_level"] == 3
    assert "管理后台" in calls["bridge"][0]["evidence_quotes"]
    steps = calls["bridge"][0]["extra"]["chain_steps"]
    assert [s["step"] for s in steps] == [
        "anonymous_baseline", "authenticated_protected_response"]
    assert steps[0]["login_like"] is True and steps[1]["login_like"] is False
    # Auth headers are redacted before exchange storage.
    payloads = calls["bridge"][0]["exchange_payloads"]
    assert len(payloads) == 2
    assert "PHPSESSID" not in str(payloads[1].get("req_headers"))


def test_login_page_response_is_not_authenticated(monkeypatch):
    login = {"ok": True, "status": 200, "len": 80,
             "body": "<title>TideSec - 登录</title>用户名或密码错误",
             "headers": {"content-type": "text/html"}, "final_url": "http://target/ops/events.php"}
    res, calls = _run(monkeypatch, login, login)
    assert res["verdict"] == "not_authenticated"
    assert res["writeback"] is None
    assert calls["status"][-1][1] == "candidate"
    assert calls["bridge"] == []


def test_identical_anonymous_and_auth_response_is_not_authenticated(monkeypatch):
    page = {"ok": True, "status": 200, "len": 100,
            "body": "<title>公开首页</title> public content for everyone",
            "headers": {"content-type": "text/html"}, "final_url": "http://target/"}
    res, calls = _run(monkeypatch, page, page, expect="管理后台")
    assert res["verdict"] == "not_authenticated"
    assert calls["bridge"] == []
    assert "未包含期望标记" in res["reason"] or "无实质差异" in res["reason"]


def test_verify_session_is_routed_for_session_intents():
    tools = agents.worker_tools_for("用 admin 会话验证 /ops/events.php 是否返回管理后台")
    assert "verify_session" in tools


def test_verify_session_links_unique_takeover_finding_by_credential_ref(monkeypatch):
    class _FallbackStore(_Store):
        async def _fetchall(self, sql, params=()):
            return [{"id": 273, "title": "源码泄露暴露 admin 口令，导致管理员接管",
                     "evidence": "登录成功；verify_session(credential_id=658) verdict=authenticated",
                     "root_cause": "管理员接管"}]

    ctx = _Ctx()
    ctx.store = _FallbackStore()
    calls = {"bridge": [], "n": 0}

    baseline = {"ok": True, "status": 200, "len": 20,
                "body": "<title>登录</title>请先登录", "headers": {},
                "final_url": "http://target/dashboard"}
    auth = {"ok": True, "status": 200, "len": 100,
            "body": "<title>管理后台</title>dashboard admin panel",
            "headers": {}, "final_url": "http://target/dashboard"}

    async def fake_http(ctx, method, url, **kw):
        calls["n"] += 1
        return baseline if calls["n"] == 1 else auth

    async def fake_headers(ctx, url, headers, **kw):
        return {**(headers or {}), "Cookie": "PHPSESSID=x"}

    async def fake_status(*a, **kw):
        return True

    async def fake_bridge(ctx, finding_id, **kw):
        calls["bridge"].append(int(finding_id))
        return {"gate": "verified", "finding_id": finding_id, "exchange_refs": [1, 2]}

    monkeypatch.setattr(verifiers, "_http_one", fake_http)
    monkeypatch.setattr("qsight.core.sessions.auto_headers", fake_headers)
    monkeypatch.setattr("qsight.core.credential_state.set_status", fake_status)
    monkeypatch.setattr(verifiers, "_bridge_verify_success", fake_bridge)

    res = json.loads(asyncio.run(verifiers.verify_session(
        ctx, credential_id=658, url="http://target/dashboard", allow_relogin=False)))
    assert res["verdict"] == "authenticated"
    assert calls["bridge"] == [273]
    assert res["writeback"]["finding_id"] == 273


def test_chain_steps_attach_exchange_refs_in_order():
    steps = [{"step": "a"}, {"step": "b", "exchange_ref": "exchange:99"}]
    out = verifiers._chain_steps_with_exchanges(steps, [11, 12])
    assert out[0]["exchange_ref"] == "exchange:11"
    assert out[1]["exchange_ref"] == "exchange:99"


def test_verify_session_backfills_chain_proof_for_already_verified_finding(monkeypatch):
    from types import SimpleNamespace

    class _ChainStore(_Store):
        async def _fetchone(self, sql, params=()):
            return {"title": "源码泄露导致管理员接管"}

    ctx = _Ctx()
    ctx.store = _ChainStore()
    calls = {"proof": None, "stored": 0, "n": 0}
    baseline = {"ok": True, "status": 200, "len": 20,
                "body": "<title>登录</title>请先登录", "headers": {},
                "final_url": "http://target/dashboard"}
    auth = {"ok": True, "status": 200, "len": 100,
            "body": "<title>管理后台</title>dashboard", "headers": {},
            "final_url": "http://target/dashboard"}

    async def fake_http(ctx, method, url, **kw):
        calls["n"] += 1
        return baseline if calls["n"] == 1 else auth

    async def fake_headers(ctx, url, headers, **kw):
        return {**(headers or {}), "Cookie": "PHPSESSID=x"}

    async def fake_status(*a, **kw):
        return True

    async def fake_bridge(ctx, finding_id, **kw):
        return {"gate": "verified", "already_verified": True, "finding_id": finding_id,
                "exchange_refs": ["exchange:11", "exchange:12"]}

    def fake_build(**kw):
        calls["proof"] = kw
        return SimpleNamespace(proof_id="po_chain", certificate_digest="dg_chain")

    async def fake_store_proof(*a, **kw):
        calls["stored"] += 1
        return SimpleNamespace(proof_id="po_chain", certificate_digest="dg_chain")

    monkeypatch.setattr(verifiers, "_http_one", fake_http)
    monkeypatch.setattr("qsight.core.sessions.auto_headers", fake_headers)
    monkeypatch.setattr("qsight.core.credential_state.set_status", fake_status)
    monkeypatch.setattr(verifiers, "_bridge_verify_success", fake_bridge)
    monkeypatch.setattr("qsight.core.proof_object.build_proof_object", fake_build)
    monkeypatch.setattr("qsight.core.proof_object.store_proof", fake_store_proof)

    res = json.loads(asyncio.run(verifiers.verify_session(
        ctx, credential_id=658, url="http://target/dashboard", finding_id=273,
        allow_relogin=False)))
    assert res["verdict"] == "authenticated"
    assert res["writeback"]["chain_proof_id"] == "po_chain"
    assert calls["stored"] == 1
    steps = calls["proof"]["extra"]["chain_steps"]
    assert len(steps) == 2
    assert steps[0]["exchange_ref"] == "exchange:11"
    assert steps[1]["exchange_ref"] == "exchange:12"


def test_verify_session_auto_links_verified_takeover_finding_by_credential_ref(monkeypatch):
    class _VerifiedStore(_Store):
        async def _fetchall(self, sql, params=()):
            return [{"id": 273, "title": "源码泄露导致管理员接管",
                     "evidence": "verify_session(credential_id=658) verdict=authenticated",
                     "root_cause": "管理员接管", "verify_state": "verified",
                     "status": "open"}]

    ctx = _Ctx()
    ctx.store = _VerifiedStore()
    calls = {"bridge": [], "n": 0}
    baseline = {"ok": True, "status": 200, "len": 20,
                "body": "<title>登录</title>请先登录", "headers": {},
                "final_url": "http://target/dashboard"}
    auth = {"ok": True, "status": 200, "len": 100,
            "body": "<title>管理后台</title>dashboard", "headers": {},
            "final_url": "http://target/dashboard"}

    async def fake_http(ctx, method, url, **kw):
        calls["n"] += 1
        return baseline if calls["n"] == 1 else auth

    async def fake_headers(ctx, url, headers, **kw):
        return {**(headers or {}), "Cookie": "PHPSESSID=x"}

    async def fake_status(*a, **kw):
        return True

    async def fake_bridge(ctx, finding_id, **kw):
        calls["bridge"].append(int(finding_id))
        return {"gate": "verified", "finding_id": finding_id, "exchange_refs": []}

    monkeypatch.setattr(verifiers, "_http_one", fake_http)
    monkeypatch.setattr("qsight.core.sessions.auto_headers", fake_headers)
    monkeypatch.setattr("qsight.core.credential_state.set_status", fake_status)
    monkeypatch.setattr(verifiers, "_bridge_verify_success", fake_bridge)
    res = json.loads(asyncio.run(verifiers.verify_session(
        ctx, credential_id=658, url="http://target/dashboard", allow_relogin=False)))
    assert res["verdict"] == "authenticated"
    assert calls["bridge"] == [273]


def test_verify_session_does_not_duplicate_chain_proof(monkeypatch):
    from types import SimpleNamespace

    class _ChainStore(_Store):
        async def _fetchone(self, sql, params=()):
            return {"title": "源码泄露导致管理员接管"}

    ctx = _Ctx()
    ctx.store = _ChainStore()
    calls = {"stored": 0, "n": 0}
    baseline = {"ok": True, "status": 200, "len": 20,
                "body": "<title>登录</title>请先登录", "headers": {},
                "final_url": "http://target/dashboard"}
    auth = {"ok": True, "status": 200, "len": 100,
            "body": "<title>管理后台</title>dashboard", "headers": {},
            "final_url": "http://target/dashboard"}

    async def fake_http(ctx, method, url, **kw):
        calls["n"] += 1
        return baseline if calls["n"] == 1 else auth

    async def fake_headers(ctx, url, headers, **kw):
        return {**(headers or {}), "Cookie": "PHPSESSID=x"}

    async def fake_status(*a, **kw):
        return True

    async def fake_bridge(ctx, finding_id, **kw):
        return {"gate": "verified", "already_verified": True, "finding_id": finding_id,
                "exchange_refs": ["exchange:11", "exchange:12"]}

    async def fake_get_chain(*a, **kw):
        return [SimpleNamespace(finding_id=273, extra={"chain_steps": [{"step": "x"}]})]

    async def fake_store_proof(*a, **kw):
        calls["stored"] += 1
        return SimpleNamespace(proof_id="po_new", certificate_digest="dg")

    monkeypatch.setattr(verifiers, "_http_one", fake_http)
    monkeypatch.setattr("qsight.core.sessions.auto_headers", fake_headers)
    monkeypatch.setattr("qsight.core.credential_state.set_status", fake_status)
    monkeypatch.setattr(verifiers, "_bridge_verify_success", fake_bridge)
    monkeypatch.setattr("qsight.core.proof_object.get_proof_chain", fake_get_chain)
    monkeypatch.setattr("qsight.core.proof_object.store_proof", fake_store_proof)
    res = json.loads(asyncio.run(verifiers.verify_session(
        ctx, credential_id=658, url="http://target/dashboard", finding_id=273,
        allow_relogin=False)))
    assert res["verdict"] == "authenticated"
    assert res["writeback"].get("chain_proof_skipped") == "already_has_chain_steps"
    assert calls["stored"] == 0
