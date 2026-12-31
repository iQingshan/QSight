"""Full takeover chain verifier: password login -> anonymous baseline -> auth page."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from qsight.core import verifiers
from qsight.core import agents


def _ctx():
    return SimpleNamespace(task_id="t_demo", intent_id=7, extra={},
                           store=object(), worker="tester")


def _auth_page():
    return {"ok": True, "status": 200, "len": 120,
            "body": "<title>管理后台</title>\n<div>操作日志</div>\nadmin panel",
            "headers": {"content-type": "text/html"},
            "final_url": "http://target/ops/events.php"}


def _login_page():
    return {"ok": True, "status": 200, "len": 30,
            "body": "<title>TideSec - 登录</title>请先登录",
            "headers": {"content-type": "text/html"},
            "final_url": "http://target/ops/events.php"}


def _wire(monkeypatch, *, login_status=302, login_text="", login_ok=True,
          auth_resp=None, baseline_resp=None):
    calls = {"bridge": [], "status": [], "http": 0, "identity": [], "login_requests": []}

    async def fake_http_full(ctx, method, url, **kw):
        calls["login_requests"].append({"method": method, "url": url, **kw})
        return {"ok": True, "status": login_status, "text": login_text,
                "set_cookies": ["PHPSESSID=abc"] if login_ok else [],
                "headers": {}, "location": "/dashboard" if login_ok else ""}

    async def fake_identity(ctx, **kw):
        calls["identity"].append(kw)
        return {"ok": bool(login_ok), "credential_id": 700 if login_ok else 701}

    async def fake_http_one(ctx, method, url, **kw):
        calls["http"] += 1
        return baseline_resp if calls["http"] == 1 else auth_resp

    async def fake_headers(ctx, url, headers, **kw):
        return {**(headers or {}), "Cookie": "PHPSESSID=abc"}

    async def fake_status(store, task_id, cid, status, reason=""):
        calls["status"].append((int(cid), status, reason))
        return True

    async def fake_bridge(ctx, finding_id, **kw):
        calls["bridge"].append({"finding_id": int(finding_id), **kw})
        return {"gate": "verified", "finding_id": int(finding_id),
                "exchange_refs": ["exchange:21", "exchange:22", "exchange:23"]}

    monkeypatch.setattr("qsight.core.capability_tools._http_full", fake_http_full)
    monkeypatch.setattr("qsight.core.credential_lifecycle.record_identity_outcome",
                        fake_identity)
    monkeypatch.setattr(verifiers, "_http_one", fake_http_one)
    monkeypatch.setattr("qsight.core.sessions.auto_headers", fake_headers)
    monkeypatch.setattr("qsight.core.credential_state.set_status", fake_status)
    monkeypatch.setattr(verifiers, "_bridge_verify_success", fake_bridge)
    return calls


def test_takeover_chain_success_has_three_steps_and_redacts_password(monkeypatch):
    calls = _wire(monkeypatch, auth_resp=_auth_page(), baseline_resp=_login_page())
    res = json.loads(asyncio.run(verifiers.verify_takeover(
        _ctx(), login_url="http://target/login", username="admin", password="123123",
        protected_url="http://target/ops/events.php", expect_contains="操作日志",
        finding_id=273)))
    assert res["verdict"] == "authenticated"
    assert res["writeback"]["gate"] == "verified"
    assert calls["bridge"], "bridge must be called"
    bridge = calls["bridge"][0]
    steps = bridge["extra"]["chain_steps"]
    assert [s["step"] for s in steps] == [
        "password_login", "anonymous_baseline", "authenticated_protected_response"]
    assert len(bridge["exchange_payloads"]) == 3
    login_req = bridge["exchange_payloads"][0]["req_body"]
    assert "123123" not in login_req and "<redacted>" in login_req
    assert "操作日志" in bridge["evidence_quotes"]
    assert calls["status"][-1][1] == "verified"


def test_takeover_login_failure_never_upgrades(monkeypatch):
    calls = _wire(monkeypatch, login_status=200, login_text="用户名或密码错误",
                  login_ok=False, auth_resp=_auth_page(), baseline_resp=_login_page())
    res = json.loads(asyncio.run(verifiers.verify_takeover(
        _ctx(), login_url="http://target/login", username="admin", password="wrong",
        protected_url="http://target/ops/events.php", finding_id=273)))
    assert res["verdict"] == "not_authenticated"
    assert calls["bridge"] == []
    assert res["writeback"] is None


def test_takeover_login_ok_but_protected_page_login_is_not_authenticated(monkeypatch):
    calls = _wire(monkeypatch, login_status=302, login_ok=True,
                  auth_resp=_login_page(), baseline_resp=_login_page())
    res = json.loads(asyncio.run(verifiers.verify_takeover(
        _ctx(), login_url="http://target/login", username="admin", password="123123",
        protected_url="http://target/ops/events.php", finding_id=273)))
    assert res["verdict"] == "not_authenticated"
    assert calls["bridge"] == []
    assert calls["status"][-1][1] == "candidate"
    assert res["writeback"] is None


def test_verify_takeover_is_routed_for_takeover_intents():
    tools = agents.worker_tools_for("验证管理员登录后的账号接管与后台访问")
    assert "verify_takeover" in tools


def test_takeover_custom_field_names_and_redaction(monkeypatch):
    calls = _wire(monkeypatch, auth_resp=_auth_page(), baseline_resp=_login_page())
    res = json.loads(asyncio.run(verifiers.verify_takeover(
        _ctx(), login_url="http://target/login.php", username="root",
        password="pma-super-secret", protected_url="http://target/ops/events.php",
        expect_contains="操作日志", username_field="pma_username",
        password_field="pma_password", finding_id=273)))
    assert res["verdict"] == "authenticated"
    login_req = calls["login_requests"][0]
    assert login_req["form"] == {
        "pma_username": "root", "pma_password": "pma-super-secret"}
    assert "username" not in login_req["form"]
    assert "password" not in login_req["form"]
    assert login_req["json_body"] is None
    assert calls["identity"][0]["payload"] == login_req["form"]
    login_req_body = calls["bridge"][0]["exchange_payloads"][0]["req_body"]
    assert "pma_username=root" in login_req_body
    assert "pma_password=<redacted>" in login_req_body
    assert "pma-super-secret" not in login_req_body


def test_takeover_payload_json_keeps_values_and_does_not_inject_default_fields(monkeypatch):
    calls = _wire(monkeypatch, auth_resp=_auth_page(), baseline_resp=_login_page())
    payload_json = json.dumps({
        "pma_username": "json-admin", "extra": "keep-me"})
    res = json.loads(asyncio.run(verifiers.verify_takeover(
        _ctx(), login_url="http://target/login.php", username="fallback-admin",
        password="json-password-secret", protected_url="http://target/ops/events.php",
        expect_contains="操作日志", kind="json", payload_json=payload_json,
        username_field="pma_username", password_field="pma_password",
        finding_id=273)))
    assert res["verdict"] == "authenticated"
    login_req = calls["login_requests"][0]
    sent = login_req["json_body"]
    assert sent == {
        "pma_username": "json-admin", "extra": "keep-me",
        "pma_password": "json-password-secret"}
    assert "username" not in sent and "password" not in sent
    assert login_req["form"] is None
    stored = json.loads(calls["bridge"][0]["exchange_payloads"][0]["req_body"])
    assert stored == {
        "pma_username": "json-admin", "extra": "keep-me",
        "pma_password": "<redacted>"}


@pytest.mark.parametrize("secret_key", ["password", "passwd", "pwd", "token", "access_token"])
def test_takeover_redacts_secret_field_aliases(monkeypatch, secret_key):
    calls = _wire(monkeypatch, auth_resp=_auth_page(), baseline_resp=_login_page())
    payload = {"username": "admin", "password": "default-password-secret"}
    payload[secret_key] = "alias-secret-value"
    res = json.loads(asyncio.run(verifiers.verify_takeover(
        _ctx(), login_url="http://target/login", username="admin",
        password="form-password-secret", protected_url="http://target/ops/events.php",
        expect_contains="操作日志", payload_json=json.dumps(payload), finding_id=273)))
    assert res["verdict"] == "authenticated"
    req_body = calls["bridge"][0]["exchange_payloads"][0]["req_body"]
    assert "<redacted>" in req_body
    assert "default-password-secret" not in req_body
    assert "alias-secret-value" not in req_body
    assert "form-password-secret" not in req_body


def test_takeover_schema_exposes_custom_field_defaults():
    fields = verifiers.VerifyTakeoverArgs.model_fields
    assert fields["username_field"].default == "username"
    assert fields["password_field"].default == "password"
