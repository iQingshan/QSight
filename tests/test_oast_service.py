"""OAST provider/service 回归：local 兼容、relay 轮询/去重/失败、路由与设置 API 脱敏。"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import httpx
import pytest
import respx
from fastapi import FastAPI

from qsight.api.routes import oast_admin
from qsight.config import Settings
from qsight.core import callback, oast, tools as tools_mod, verifiers
from qsight.core.oast_providers import (
    InteractshOastProvider,
    LocalOastProvider,
    OastProviderError,
    OastUnavailable,
    RelayOastProvider,
)
from qsight.core.oast_providers.factory import build_providers, provider_for_token
from qsight.core.oast_service import OastService, reset_oast_service
from qsight.core.tools import ToolContext

SECRET = "qsgw_do_not_leak_this_secret_123456"
TOKEN = "rl_" + "a" * 16
TOKEN_URL = f"https://oast.example/oast/{TOKEN}"
KEY = "qsgw_key_id_very_secret_value"


def _settings(**overrides) -> Settings:
    values = dict(
        oast_enabled=True,
        oast_provider="local",
        oast_base_url="",
        oast_relay_api_base="",
        oast_relay_api_key="",
        oast_token_ttl_s=86_400,
        oast_relay_timeout_s=1.0,
        agent_callback_host="",
        oast_interactsh_server="https://oast.pro",
        oast_interactsh_token="",
        port=8787,
    )
    values.update(overrides)
    return Settings(**values)


def _relay_settings(**overrides) -> Settings:
    values = dict(
        oast_provider="relay",
        oast_base_url="https://oast.example",
        oast_relay_api_base="https://oast.example",
        oast_relay_api_key=KEY,
    )
    values.update(overrides)
    return _settings(**values)


@pytest.fixture(autouse=True)
def _clean_oast_state():
    oast.HITS.clear()
    reset_oast_service()
    yield
    oast.HITS.clear()
    reset_oast_service()


def _events_payload(hits: list[dict], *, next_id: int, has_more: bool = False) -> dict:
    return {"ok": True, "token": TOKEN, "hits": hits, "next_after_id": next_id,
            "has_more": has_more, "expired": False}


def _hit(eid: int, *, path: str = "/callback?x=1", body: str = "payload",
         ts: str = "12:34:56") -> dict:
    return {"id": eid, "ts": ts, "method": "POST", "path": path,
            "ua": "target-ua/1.0", "body": body, "task_id": "t_1", "intent_id": 2,
            "label": "ssrf"}


# --------------------------------------------------------------------------- #
# local / routing
# --------------------------------------------------------------------------- #
async def test_local_create_check_keeps_12hex_and_old_hit_shape():
    svc = OastService(_settings(oast_base_url="http://oast.example"))
    tok = await svc.create(task_id="t_1", intent_id=2, label="xxe")
    assert re.fullmatch(r"[0-9a-f]{12}", tok.token)
    assert tok.url == f"http://oast.example/oast/{tok.token}"
    assert tok.provider == "local"

    oast.record(tok.token, method="GET", url="http://oast.example/oast/%s/hit" % tok.token,
                ua="target", body="a=1")
    res = await svc.check(tok.token)
    assert res.complete and len(res.hits) == 1
    assert set(res.hits[0]) == {"ts", "method", "path", "ua", "body"}
    assert res.hits[0]["method"] == "GET" and res.hits[0]["body"] == "a=1"

    # 历史/任意本地 token 也必须继续落 local；没有新前缀不改变旧行为。
    oast.HITS["deadbeefcafe"].append(
        {"ts": "00:00:01", "method": "GET", "path": "/old", "ua": "", "body": ""})
    old = await svc.check("deadbeefcafe")
    assert old.hits and old.hits[0]["path"] == "/old"
    assert await svc.delete("deadbeefcafe") is True
    assert await svc.check("deadbeefcafe") == type(old)(hits=[], complete=True)


async def test_token_prefix_routing_and_unknown_provider_falls_back_local():
    providers = build_providers(_settings())
    assert isinstance(provider_for_token(providers, "deadbeefcafe"), LocalOastProvider)
    assert isinstance(provider_for_token(providers, "arbitrary-old-token"), LocalOastProvider)
    assert isinstance(provider_for_token(providers, TOKEN), RelayOastProvider)
    assert isinstance(provider_for_token(providers, "is_abc.oast.pro"), InteractshOastProvider)

    # 配置改成 local 后，旧 rl_ token 仍由 relay provider 处理（会按 relay 配置报错，
    # 而不是去读 local HITS）。
    svc = OastService(_settings(oast_base_url="http://oast.example"))
    with pytest.raises(OastProviderError) as ei:
        await svc.check(TOKEN)
    assert "relay" in str(ei.value).lower()


def test_advice_enabled_and_provider_config():
    svc = OastService()
    local_ok = svc.advice(_settings(oast_base_url="http://oast.example"))
    assert local_ok.usable and local_ok.configured and local_ok.provider == "local"
    assert local_ok.candidates  # 旧错误提示仍能附候选地址
    local_loop = svc.advice(_settings(oast_base_url="http://127.0.0.1:8787"))
    assert not local_loop.usable and "回环" in local_loop.reason

    disabled = svc.advice(_settings(oast_base_url="http://oast.example", oast_enabled=False))
    assert not disabled.usable and disabled.configured and "禁用" in disabled.reason

    relay_missing_key = svc.advice(_settings(
        oast_provider="relay", oast_base_url="https://oast.example",
        oast_relay_api_base="https://oast.example", oast_relay_api_key=""))
    assert not relay_missing_key.usable and not relay_missing_key.configured
    assert "API_KEY" in relay_missing_key.reason
    relay_ok = svc.advice(_relay_settings())
    assert relay_ok.usable and relay_ok.configured and relay_ok.provider == "relay"
    # 回调 base = gateway 域名，不代表本机 QSight 可达地址。
    assert callback.advice(_relay_settings())["base"] == "https://oast.example"


async def test_interactsh_missing_dependency_is_actionable(monkeypatch):
    from qsight.core.oast_providers import interactsh as ix

    monkeypatch.setattr(ix, "_dep_available", lambda: False)
    svc = OastService(_settings(oast_provider="interactsh"))
    av = svc.advice(_settings(oast_provider="interactsh"))
    assert not av.usable and av.provider == "interactsh"
    assert "python-interactsh" in (av.reason + av.hint) and "pip install" in av.hint
    with pytest.raises(OastUnavailable) as ei:
        await svc.create(task_id="t", label="x",
                         settings=_settings(oast_provider="interactsh"))
    assert "python-interactsh" in (ei.value.message + ei.value.hint)


# --------------------------------------------------------------------------- #
# relay HTTP (respx)
# --------------------------------------------------------------------------- #
async def test_relay_register_fetch_dedupe_and_cursor():
    settings = _relay_settings()
    svc = OastService(settings)
    register_body = {
        "ok": True, "token": TOKEN, "url": TOKEN_URL, "ttl_s": 86400,
        "expires_at": "2027-01-15T08:00:00.000Z", "created_at": "2026-12-31T08:00:00.000Z",
    }
    with respx.mock(assert_all_called=False) as mock:
        post = mock.post("https://oast.example/api/v1/tokens").mock(
            return_value=httpx.Response(200, json=register_body))
        hits = [_hit(1), _hit(2, path="/second", body="two")]
        events = mock.get(
            f"https://oast.example/api/v1/tokens/{TOKEN}/events").mock(
            return_value=httpx.Response(200, json=_events_payload(hits, next_id=2)))
        tok = await svc.create(task_id="t_1", intent_id=2, label="ssrf")
        assert tok.token == TOKEN and tok.url == TOKEN_URL
        assert tok.provider == "relay" and tok.expires_at
        sent = json.loads(post.calls[0].request.content)
        assert sent == {"task_id": "t_1", "intent_id": 2, "label": "ssrf", "ttl_s": 86400}
        assert post.calls[0].request.headers["authorization"] == f"Bearer {KEY}"

        first = await svc.check(TOKEN)
        assert first.complete and len(first.hits) == 2
        assert first.hits[0] == {"ts": "12:34:56", "method": "POST",
                                 "path": "https://oast.example/callback?x=1",
                                 "ua": "target-ua/1.0", "body": "payload"}
        assert events.calls[0].request.url.params["after_id"] == "0"

        # 第二次从游标 2 拉取；即使 gateway 重复返回 1/2 也按 id 去重。
        second = await svc.check(TOKEN)
        assert events.calls[1].request.url.params["after_id"] == "2"
        assert len(second.hits) == 2 and second.complete
        assert [h["path"] for h in second.hits] == [
            "https://oast.example/callback?x=1", "https://oast.example/second"]


async def test_relay_401_is_clear_and_never_leaks_key():
    settings = _relay_settings(oast_relay_api_key=SECRET)
    svc = OastService(settings)
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"https://oast.example/api/v1/tokens/{TOKEN}/events").mock(
            return_value=httpx.Response(401, json={"detail": "unauthorized"}))
        with pytest.raises(OastProviderError) as ei:
            await svc.check(TOKEN)
    msg = ei.value.message + ei.value.hint
    assert "鉴权失败" in msg and "HTTP 401" in msg
    assert SECRET not in msg and SECRET not in repr(ei.value)


async def test_relay_timeout_is_clear_and_never_leaks_key():
    settings = _relay_settings(oast_relay_api_key=SECRET)
    svc = OastService(settings)
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"https://oast.example/api/v1/tokens/{TOKEN}/events").mock(
            side_effect=httpx.ReadTimeout("timed out"))
        with pytest.raises(OastProviderError) as ei:
            await svc.check(TOKEN)
    msg = ei.value.message + ei.value.hint
    assert "超时" in msg
    assert SECRET not in msg and SECRET not in repr(ei.value)


async def test_relay_create_failure_has_no_url_and_no_local_fallback():
    settings = _relay_settings(oast_relay_api_key=SECRET)
    svc = OastService(settings)
    with respx.mock(assert_all_called=False) as mock:
        mock.post("https://oast.example/api/v1/tokens").mock(
            return_value=httpx.Response(503, json={"detail": "down"}))
        with pytest.raises(OastProviderError) as ei:
            await svc.create(task_id="t_1", intent_id=1, label="x")
    msg = ei.value.message + ei.value.hint
    assert "503" in msg and SECRET not in msg
    assert not oast.HITS  # 不静默降级 local，不伪造回连 URL


async def test_relay_check_failure_keeps_cache_but_marks_incomplete():
    settings = _relay_settings()
    svc = OastService(settings)
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"https://oast.example/api/v1/tokens/{TOKEN}/events").mock(
            side_effect=[
                httpx.Response(200, json=_events_payload([_hit(1)], next_id=1)),
                httpx.Response(503, json={"detail": "down"}),
            ])
        first = await svc.check(TOKEN)
        assert first.complete and len(first.hits) == 1
        second = await svc.check(TOKEN)
    assert second.complete is False
    assert len(second.hits) == 1 and "缓存" in second.warning and "503" in second.warning


async def test_relay_me_and_preflight_checks(monkeypatch):
    settings = _relay_settings(oast_relay_api_key=SECRET)
    with respx.mock(assert_all_called=False) as mock:
        pre = mock.get("https://oast.example/oast/preflight").mock(
            return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
        me = mock.get("https://oast.example/api/v1/me").mock(
            return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
        res = await OastService(settings).test_connection(settings=settings)
    assert res.ok
    assert [c["name"] for c in res.checks] == ["preflight", "auth"]
    assert pre.called and me.called
    assert me.calls[0].request.headers["authorization"] == f"Bearer {SECRET}"
    assert SECRET not in json.dumps(res.__dict__, ensure_ascii=False)

    with respx.mock(assert_all_called=False) as mock:
        mock.get("https://oast.example/oast/preflight").mock(
            return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
        mock.get("https://oast.example/api/v1/me").mock(
            return_value=httpx.Response(401, json={"detail": "unauthorized"}))
        bad = await OastService(settings).test_connection(settings=settings)
    assert bad.ok is False
    assert {c["name"]: c["ok"] for c in bad.checks} == {"preflight": True, "auth": False}
    assert SECRET not in json.dumps(bad.__dict__, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# verify_ssrf / worker 聚合
# --------------------------------------------------------------------------- #
async def test_verify_ssrf_uses_service_and_keeps_hit_evidence(monkeypatch):
    token = "deadbeefcafe"
    oast.HITS[token].append({"ts": "00:00:01", "method": "POST", "path": "/cb",
                             "ua": "target", "body": "leaked"})
    ctx = SimpleNamespace(task_id="t_1", intent_id=2, settings=_settings(oast_base_url="http://oast.example"),
                          store=None)
    calls: list[dict] = []

    async def _bridge(ctx, finding_id, **kwargs):
        calls.append({"finding_id": finding_id, **kwargs})
        return {"gate": "verified", "exchange_refs": [7]}

    monkeypatch.setattr(verifiers, "_bridge_verify_success", _bridge)
    out = json.loads(await verifiers.verify_ssrf(ctx, token=token, min_hits=1))
    assert out["verdict"] == "reproduced" and out["hits"] == 1
    assert out["writeback"] == {"gate": "verified", "exchange_refs": [7]}
    assert calls and calls[0]["tokens"] == [token]
    assert any(p["req_body"] == "leaked" for p in calls[0]["exchange_payloads"])


async def test_verify_ssrf_distinguishes_no_hit_from_query_failure(monkeypatch):
    ctx = SimpleNamespace(task_id="t_1", intent_id=2, settings=_settings(
        oast_base_url="http://oast.example"), store=None)
    no_hit = json.loads(await verifiers.verify_ssrf(ctx, token="deadbeefcafe"))
    assert no_hit["verdict"] == "unknown" and "没有观察到回连" in no_hit["note"]
    assert no_hit["writeback"] is None

    from qsight.core import oast_service as _os

    class _Broken:
        async def check(self, token, *, settings=None):
            raise OastProviderError("relay 鉴权失败（HTTP 401）", hint="检查 API Key", code="relay_auth")

    monkeypatch.setattr(_os, "get_oast_service", lambda: _Broken())
    failed = json.loads(await verifiers.verify_ssrf(ctx, token="deadbeefcafe"))
    assert failed["verdict"] == "unknown" and failed["writeback"] is None
    assert "查询回连失败" in failed["note"] and "不代表没有回连" in failed["note"]
    assert "没有观察到回连" not in failed["note"]


# --------------------------------------------------------------------------- #
# worker 工具：oast_new/oast_check 走 service，错误不被伪装成“暂无回连”
# --------------------------------------------------------------------------- #
async def test_worker_oast_new_and_check_local_compat(monkeypatch):
    store = _ActivityStore()
    by_name, _ = _oast_tools(
        monkeypatch, _settings(oast_base_url="http://oast.example"), store=store)
    out = str(await by_name["oast_new"].ainvoke({"label": "ssrf"}))
    m = re.search(r"回连地址：(\S+)\n令牌：([0-9a-f]{12})", out)
    assert m, out
    url, token = m.group(1), m.group(2)
    assert url == f"http://oast.example/oast/{token}"
    assert store.activities and "生成回连地址" == store.activities[0][0][4]
    assert token in str(store.activities[0][0][5])

    oast.record(token, method="POST", url=f"{url}/payload", ua="target", body="stolen")
    report = str(await by_name["oast_check"].ainvoke({"token": token}))
    assert "命中 1 次" in report and "stolen" in report
    assert "暂无回连" not in report


async def test_worker_oast_check_failure_is_not_reported_as_no_hit(monkeypatch):
    settings = _relay_settings(oast_relay_api_key=SECRET)
    by_name, _ = _oast_tools(monkeypatch, settings)
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"https://oast.example/api/v1/tokens/{TOKEN}/events").mock(
            return_value=httpx.Response(401, json={"detail": "unauthorized"}))
        out = str(await by_name["oast_check"].ainvoke({"token": TOKEN}))
    assert out.startswith("ERROR: 查询回连失败")
    assert "暂无回连" not in out and "不代表没有回连" in out
    assert SECRET not in out


async def test_worker_oast_new_relay_failure_has_no_fake_url(monkeypatch):
    settings = _relay_settings(oast_relay_api_key=SECRET)
    store = _ActivityStore()
    by_name, _ = _oast_tools(monkeypatch, settings, store=store)
    with respx.mock(assert_all_called=False) as mock:
        mock.post("https://oast.example/api/v1/tokens").mock(
            return_value=httpx.Response(503, json={"detail": "down"}))
        out = str(await by_name["oast_new"].ainvoke({"label": "x"}))
    assert out.startswith("ERROR: 生成回连地址失败")
    assert "回连地址：" not in out and "503" in out and SECRET not in out
    assert "本机候选地址" in out
    assert not store.activities and not oast.HITS


async def test_worker_oast_new_unavailable_includes_reason_and_candidates(monkeypatch):
    store = _ActivityStore()
    by_name, _ = _oast_tools(monkeypatch, _settings(oast_base_url=""), store=store)
    out = str(await by_name["oast_new"].ainvoke({"label": "ssrf"}))
    assert out.startswith("ERROR: 带外回连不可用")
    assert "QS_OAST_BASE_URL 未配置" in out
    assert "本机候选地址" in out
    assert "回连地址：" not in out
    assert not store.activities and not oast.HITS


# --------------------------------------------------------------------------- #
# admin API
# --------------------------------------------------------------------------- #
def _admin_app(settings: Settings) -> FastAPI:
    app = FastAPI()
    app.include_router(oast_admin.router)
    app.state.settings = settings
    return app


class _ActivityStore:
    def __init__(self) -> None:
        self.activities: list[tuple[tuple, dict]] = []

    async def add_activity(self, *args, **kwargs):
        self.activities.append((args, kwargs))


def _oast_tools(monkeypatch, settings: Settings, store=None):
    monkeypatch.setattr(tools_mod, "_instrument", lambda ctx, ts, role="worker": ts)
    ctx = ToolContext(store=store or _ActivityStore(), task_id="t_demo", intent_id=7,
                      settings=settings)
    return {t.name: t for t in tools_mod.build_worker_tools(ctx)}, ctx


async def test_admin_status_and_test_never_echo_key():
    settings = _relay_settings(oast_relay_api_key=SECRET)
    app = _admin_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://qsight.test") as client:
        status = await client.get("/api/oast/status")
        assert status.status_code == 200
        st = status.json()
        assert st["provider"] == "relay" and st["enabled"] is True
        assert st["base"] == "https://oast.example"
        assert st["configured"] is True and st["usable"] is True
        assert st["relay_api_key_configured"] is True
        assert SECRET not in status.text

        with respx.mock(assert_all_called=False) as mock:
            mock.get("https://oast.example/oast/preflight").mock(
                return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
            mock.get("https://oast.example/api/v1/me").mock(
                return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
            # 前端约定：POST JSON `{}` 可用；不需要任何必填字段。
            resp = await client.post("/api/oast/test", json={})
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True and body["provider"] == "relay"
        assert [c["name"] for c in body["checks"]] == ["preflight", "auth"]
        assert SECRET not in resp.text


async def test_admin_test_returns_200_ok_false_on_auth_failure_without_key():
    settings = _relay_settings(oast_relay_api_key=SECRET)
    app = _admin_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://qsight.test") as client:
        with respx.mock(assert_all_called=False) as mock:
            mock.get("https://oast.example/oast/preflight").mock(
                return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
            mock.get("https://oast.example/api/v1/me").mock(
                return_value=httpx.Response(401, json={"detail": "unauthorized"}))
            resp = await client.post("/api/oast/test", json={})
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is False and body["provider"] == "relay"
        assert body.get("error") and "auth" in body["error"]
        assert SECRET not in resp.text


async def test_admin_test_draft_cannot_send_saved_key_to_new_endpoint():
    settings = _relay_settings(oast_relay_api_key=SECRET)
    app = _admin_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://qsight.test") as client:
        with respx.mock(assert_all_called=False) as mock:
            evil = mock.get("https://evil.example/api/v1/me").mock(
                return_value=httpx.Response(200, json={"ok": True}))
            resp = await client.post("/api/oast/test", json={
                "oast_provider": "relay",
                "oast_relay_api_base": "https://evil.example",
            })
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is False
        assert body["checks"][0]["name"] == "auth" and body["checks"][0]["ok"] is False
        assert "Key" in body["error"]
        assert SECRET not in resp.text
        assert not evil.called  # 没有把已保存 Key 发往被覆盖的新端点


async def test_admin_test_accepts_empty_body():
    settings = _relay_settings()
    app = _admin_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://qsight.test") as client:
        with respx.mock(assert_all_called=False) as mock:
            mock.get("https://oast.example/oast/preflight").mock(
                return_value=httpx.Response(200, json={"ok": True, "mark": "qsight-oast"}))
            mock.get("https://oast.example/api/v1/me").mock(
                return_value=httpx.Response(200, json={"ok": True}))
            resp = await client.post("/api/oast/test")
        assert resp.status_code == 200 and resp.json()["ok"] is True


async def test_admin_status_disabled_and_local_configured():
    settings = _settings(oast_base_url="http://oast.example", oast_enabled=False)
    app = _admin_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://qsight.test") as client:
        st = (await client.get("/api/oast/status")).json()
    assert st["provider"] == "local" and st["enabled"] is False
    assert st["configured"] is True and st["usable"] is False
    assert "禁用" in st["reason"]


# --------------------------------------------------------------------------- #
# callback.advertise_host: relay 不得把 gateway 域名误当本机服务地址
# --------------------------------------------------------------------------- #
def test_advertise_host_does_not_use_gateway_domain_for_relay(monkeypatch):
    monkeypatch.setattr(callback, "detect_route_ip", lambda peer="": "10.9.8.7")
    relay = _settings(oast_provider="relay", oast_base_url="https://oast.example")
    assert callback.advertise_host(relay) == "10.9.8.7"
    relay_explicit = _settings(oast_provider="relay", oast_base_url="https://oast.example",
                               agent_callback_host="10.1.2.3:9999")
    assert callback.advertise_host(relay_explicit) == "10.1.2.3"
    local = _settings(oast_provider="local", oast_base_url="http://10.5.6.7:8787")
    assert callback.advertise_host(local) == "10.5.6.7"
    monkeypatch.setattr(callback, "detect_route_ip", lambda peer="": "192.168.1.28")
    assert callback.advertise_host(relay) == ""  # 非 VPN 地址宁可不说
