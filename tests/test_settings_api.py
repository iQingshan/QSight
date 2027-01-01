"""设置 API：schema、严格校验、runtime/.env、reset、secret 脱敏与热更新钩子。"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi import FastAPI

from qsight.api.routes import settings as settings_route
from qsight.config import Settings
from qsight.config_schema import SETTING_SPECS, validate_patch


class FakeStore:
    def __init__(self, db: dict | None = None) -> None:
        self.db = dict(db or {})
        self.audits: list[dict] = []
        self.writes: list[tuple[str, object]] = []

    async def get_setting(self, key: str, default=None):
        return self.db.get(key, default)

    async def set_setting(self, key: str, value) -> None:  # 本轮不应被调用
        self.writes.append((key, value))
        self.db[key] = value

    async def audit(self, action: str, detail: dict, actor: str = "system") -> None:
        self.audits.append({"action": action, "detail": detail, "actor": actor})


class FakeManager:
    def __init__(self) -> None:
        self.applied: list[dict] = []

    async def apply_runtime_settings(self, applied: dict | None = None) -> dict:
        self.applied.append(dict(applied or {}))
        return {}


def _settings() -> Settings:
    s = Settings(_env_file=None)
    for spec in SETTING_SPECS:
        setattr(s, spec.key, spec.default)
    return s


def _app(settings: Settings, store: FakeStore, *, manager=None,
         runtime: dict | None = None) -> FastAPI:
    app = FastAPI()
    app.include_router(settings_route.router)
    app.state.settings = settings
    app.state.store = store
    if manager is not None:
        app.state.manager = manager
    if runtime is not None:
        app.state.runtime_cfg = runtime
    return app


async def _request(app: FastAPI, method: str, path: str, body=None):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        if body is None:
            return await client.request(method, path)
        return await client.request(method, path, json=body)


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text(
        "# qsight test env\nQS_MAX_STEPS=20\nQS_BASH_ENABLED=false\nQZ_UNRELATED=1\n",
        encoding="utf-8")
    monkeypatch.setattr(settings_route, "ENV_FILE", path)
    return path


async def test_schema_endpoint_contract(env_file):
    app = _app(_settings(), FakeStore())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/api/settings/schema")
    assert r.status_code == 200
    payload = r.json()
    assert payload["version"] == 1
    groups = payload["groups"]
    assert groups and {g["tab"] for g in groups} == {"runtime", "security", "oast"}
    fields = {f["key"]: f for g in groups for f in g["fields"]}
    assert len(fields) == 100
    assert fields["oast_relay_api_key"]["secret"] is True
    assert fields["oast_relay_api_key"]["value"] == ""
    assert fields["oast_relay_api_key"]["configured"] is False
    assert fields["oast_interactsh_token"]["secret"] is True
    assert fields["oast_token_ttl_s"]["secret"] is False
    assert fields["oast_provider"]["options"] == [
        {"value": "local", "label": "local"},
        {"value": "relay", "label": "relay"},
        {"value": "interactsh", "label": "interactsh"},
    ]
    assert fields["max_steps"]["value"] == 20
    assert fields["max_steps"]["source"] == "env"  # 来自 .env，不仅是 os.environ
    assert fields["max_steps"]["effect"] == "new_task"
    assert fields["max_active_tasks"]["effect"] == "hot"
    assert fields["checkpoint_gc_interval_s"]["effect"] == "restart"
    assert fields["allow_private_targets"]["confirm"] is True
    assert isinstance(fields["allow_private_targets"]["confirm"], bool)
    chat_group = next(g for g in groups if g["id"] == "chat_sidecar")
    assert "sidecar_max_turns" in {f["key"] for f in chat_group["fields"]}
    assert fields["worker_count"]["configured"] is True
    for f in fields.values():
        assert f["type"] in {"int", "float", "bool", "string", "enum", "url"}
        assert f["effect"] in {"hot", "new_task", "restart"}
        assert isinstance(f["options"], list)
        assert "default" in f and "description" in f and "source" in f


async def test_schema_and_settings_http(env_file):
    s = _settings()
    s.oast_interactsh_token = "configured-secret"
    store = FakeStore()
    app = _app(s, store)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/api/settings/schema")
        assert r.status_code == 200
        data = r.json()
        fields = {f["key"]: f for g in data["groups"] for f in g["fields"]}
        assert fields["oast_interactsh_token"]["value"] == ""
        assert fields["oast_interactsh_token"]["configured"] is True
        assert "configured-secret" not in r.text

        r = await c.get("/api/settings")
        assert r.status_code == 200
        body = r.json()
        assert body["oast_interactsh_token"] == ""
        assert body["_secrets_configured"]["oast_interactsh_token"] is True
        assert body["_secrets_configured"]["oast_relay_api_key"] is False
        assert "configured-secret" not in r.text
        assert body["_readonly"]["data_dir"]


async def test_effective_sources_and_secret_hidden(env_file):
    s = _settings()
    s.oast_relay_api_key = "sekret"
    store = FakeStore({"planner_max_intents": 7})
    app = _app(s, store, runtime={"max_rounds": 4})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/api/settings/effective")
    assert r.status_code == 200
    assert "sekret" not in r.text
    items = r.json()["items"]
    assert items["max_rounds"]["source"] == "runtime"
    assert items["max_rounds"]["value"] == 4
    assert items["planner_max_intents"]["source"] == "db"
    assert items["planner_max_intents"]["value"] == 7
    assert items["max_steps"]["source"] == "env"
    assert items["worker_count"]["source"] == "default"
    assert items["oast_relay_api_key"]["value"] == "<hidden>"
    assert items["oast_token_ttl_s"]["value"] == 86_400


async def test_put_hot_new_task_restart_and_env_persistence(env_file):
    s = _settings()
    store = FakeStore()
    manager = FakeManager()
    app = _app(s, store, manager=manager)
    body = {"values": {
        "task_token_budget": 123,
        "max_active_tasks": 4,
        "max_steps": 30,
        "checkpoint_gc_interval_s": 600,
        "max_inflight_per_host": 2,
    }}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.put("/api/settings", json=body)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["ok"] is True
    assert data["applied"] == {
        "task_token_budget": 123, "max_active_tasks": 4, "max_steps": 30,
        "checkpoint_gc_interval_s": 600, "max_inflight_per_host": 2,
    }
    assert set(data["hot"]) == {"task_token_budget", "max_active_tasks"}
    assert set(data["new_task"]) == {
        "max_steps", "max_inflight_per_host"}
    assert data["restart_required"] == ["checkpoint_gc_interval_s"]
    assert data["skipped"] == []
    assert data["changed"]["max_steps"] == {"old": 20, "new": 30}
    assert set(data["persisted"]) == {
        "QS_TASK_TOKEN_BUDGET", "QS_MAX_ACTIVE_TASKS", "QS_MAX_STEPS",
        "QS_CHECKPOINT_GC_INTERVAL_S", "QS_MAX_INFLIGHT_PER_HOST",
    }
    # 内存/runtime
    assert s.max_steps == 30 and s.max_active_tasks == 4
    assert app.state.runtime_cfg["max_active_tasks"] == 4
    assert manager.applied and manager.applied[-1]["max_active_tasks"] == 4
    # .env 更新 + 其它行保留 + 注释保留
    text = env_file.read_text(encoding="utf-8")
    assert "QS_MAX_STEPS=30" in text
    assert "QS_TASK_TOKEN_BUDGET=123" in text
    assert "QS_MAX_ACTIVE_TASKS=4" in text
    assert "QS_BASH_ENABLED=false" in text and "# qsight test env" in text
    # 不写 DB；审计 old/new
    assert store.writes == []
    audit = store.audits[-1]
    assert audit["action"] == "settings.update"
    assert audit["detail"]["old"]["max_steps"] == 20
    assert audit["detail"]["new"]["max_steps"] == 30
    assert audit["detail"]["persisted"] == data["persisted"]

    # 再 GET：来源是 runtime，值已更新
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        eff = (await c.get("/api/settings/effective")).json()["items"]
    assert eff["max_steps"]["source"] == "runtime"
    assert eff["max_steps"]["value"] == 30
    assert eff["max_active_tasks"]["value"] == 4


async def test_legacy_full_payload_skips_unchanged_and_secret_empty(env_file):
    s = _settings()
    store = FakeStore()
    manager = FakeManager()
    app = _app(s, store, manager=manager)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        old = (await c.get("/api/settings")).json()
        # 旧 Settings.tsx 只剥离 _readonly，会把新加的 _secrets_configured 一起回传。
        full = {k: v for k, v in old.items() if k != "_readonly"}
        assert "_secrets_configured" in full
        assert full["oast_relay_api_key"] == ""
        full["max_steps"] = 30
        before = env_file.read_text(encoding="utf-8")
        r = await c.put("/api/settings", json={"values": full})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["applied"] == {"max_steps": 30}
    assert data["hot"] == []
    assert data["new_task"] == ["max_steps"]
    assert data["skipped"] == sorted(
        k for k in full if k != "max_steps" and not k.startswith("_"))
    assert data["persisted"] == ["QS_MAX_STEPS"]
    # 其它 .env 行完全未动；未改动键没有进入 runtime / 审计 old/new。
    after = env_file.read_text(encoding="utf-8")
    assert after.replace("QS_MAX_STEPS=30", "QS_MAX_STEPS=20") == before
    assert set(app.state.runtime_cfg) == {"max_steps"}
    assert set(store.audits[-1]["detail"]["new"]) == {"max_steps"}
    assert manager.applied and set(manager.applied[-1]) == {"max_steps"}


async def test_put_validation_is_all_or_nothing(env_file):
    s = _settings()
    store = FakeStore()
    manager = FakeManager()
    app = _app(s, store, manager=manager)
    before = env_file.read_text(encoding="utf-8")
    body = {"values": {
        "max_steps": "30",              # 类型错误：严格整数
        "worker_count": 0,              # 范围错误
        "oast_provider": "bogus",       # 枚举错误
        "bogus": 1,                     # 未知键
        "task_token_budget": 123,       # 合法，但不得部分写入
    }}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.put("/api/settings", json=body)
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert isinstance(detail, dict) and isinstance(detail["errors"], list)
    keys = {e["key"] for e in detail["errors"]}
    assert {"max_steps", "worker_count", "oast_provider", "bogus"} <= keys
    # 无部分写入
    assert s.max_steps == 20 and s.worker_count == 6 and s.task_token_budget == 0
    assert not app.state.runtime_cfg if hasattr(app.state, "runtime_cfg") else True
    assert env_file.read_text(encoding="utf-8") == before
    assert store.audits == []
    assert manager.applied == []

    # 跨字段错误；合法组合通过。
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.put("/api/settings", json={"values": {
            "adaptive_wrapup_ratio": 0.9, "adaptive_stop_ratio": 0.5}})
        assert r.status_code == 422
        assert r.json()["detail"]["errors"][0]["key"] == "adaptive_wrapup_ratio"
        # 顶层未知字段同样走 {detail:{errors}} 契约
        r = await c.put("/api/settings", json={"values": {"max_steps": 30}, "nope": 1})
        assert r.status_code == 422
        assert r.json()["detail"]["errors"][0]["key"] == "nope"
        assert s.max_steps == 20
        # reset 未知键也不得与合法值混写
        r = await c.put("/api/settings", json={"values": {"max_steps": 30}, "reset": ["nope"]})
        assert r.status_code == 422
        assert s.max_steps == 20


async def test_reset_removes_env_line_and_runtime(env_file):
    s = _settings()
    store = FakeStore()
    manager = FakeManager()
    app = _app(s, store, manager=manager)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.put("/api/settings", json={"values": {"max_steps": 30}})
        assert r.status_code == 200
        assert app.state.runtime_cfg["max_steps"] == 30
        r = await c.put("/api/settings", json={"reset": ["max_steps"]})
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["applied"] == {"max_steps": 20}
        assert data["changed"] == {"max_steps": {"old": 30, "new": 20}}
        assert data["new_task"] == ["max_steps"]
        assert data["persisted"] == []
        assert data["skipped"] == []
        assert s.max_steps == 20
        assert "max_steps" not in app.state.runtime_cfg
        text = env_file.read_text(encoding="utf-8")
        assert "QS_MAX_STEPS=" not in text
        assert "QS_BASH_ENABLED=false" in text
        eff = (await c.get("/api/settings/effective")).json()["items"]
        assert eff["max_steps"]["source"] == "default"
        assert eff["max_steps"]["value"] == 20
    assert manager.applied[-1].keys() == {"max_steps"}
    assert store.audits[-1]["detail"]["reset"] == ["max_steps"]


async def test_secret_write_redaction_and_empty_noop(env_file):
    s = _settings()
    store = FakeStore()
    app = _app(s, store)
    secret = "rl_secret_value_123"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.put("/api/settings", json={"values": {"oast_relay_api_key": secret}})
        assert r.status_code == 200, r.text
        assert secret not in r.text
        data = r.json()
        assert data["applied"] == {"oast_relay_api_key": "<hidden>"}
        assert data["changed"] == {
            "oast_relay_api_key": {"old": "<hidden>", "new": "<hidden>"}}
        assert data["hot"] == ["oast_relay_api_key"]
        assert data["persisted"] == ["QS_OAST_RELAY_API_KEY"]
        assert s.oast_relay_api_key == secret
        assert f"QS_OAST_RELAY_API_KEY={secret}" in env_file.read_text(encoding="utf-8")
        audit_text = json.dumps(store.audits, ensure_ascii=False)
        assert secret not in audit_text
        assert "<hidden>" in audit_text

        # GET 三处都不回显；configured 标记可见。
        assert secret not in (await c.get("/api/settings")).text
        settings_get = (await c.get("/api/settings")).json()
        assert settings_get["oast_relay_api_key"] == ""
        assert settings_get["_secrets_configured"]["oast_relay_api_key"] is True
        schema = (await c.get("/api/settings/schema")).json()
        f = {x["key"]: x for g in schema["groups"] for x in g["fields"]}["oast_relay_api_key"]
        assert f["value"] == "" and f["configured"] is True
        eff = (await c.get("/api/settings/effective")).json()["items"]
        assert eff["oast_relay_api_key"]["value"] == "<hidden>"

        # 空字符串 secret = 不修改：skipped、不重写 env、不再审计。
        env_before = env_file.read_text(encoding="utf-8")
        n_audit = len(store.audits)
        r = await c.put("/api/settings", json={"values": {"oast_relay_api_key": ""}})
        assert r.status_code == 200
        data = r.json()
        assert data["applied"] == {}
        assert data["skipped"] == ["oast_relay_api_key"]
        assert data["persisted"] == []
        assert env_file.read_text(encoding="utf-8") == env_before
        assert len(store.audits) == n_audit
        assert s.oast_relay_api_key == secret

        # reset secret：删除 .env 行、runtime 清除、configured 变 false。
        r = await c.put("/api/settings", json={"reset": ["oast_relay_api_key"]})
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["applied"] == {"oast_relay_api_key": "<hidden>"}
        assert data["changed"] == {
            "oast_relay_api_key": {"old": "<hidden>", "new": "<hidden>"}}
        assert s.oast_relay_api_key == ""
        assert "QS_OAST_RELAY_API_KEY=" not in env_file.read_text(encoding="utf-8")
        assert "oast_relay_api_key" not in getattr(app.state, "runtime_cfg", {})
        schema = (await c.get("/api/settings/schema")).json()
        f = {x["key"]: x for g in schema["groups"] for x in g["fields"]}["oast_relay_api_key"]
        assert f["configured"] is False


async def test_missing_env_file_still_hot_applies(tmp_path, monkeypatch):
    missing = tmp_path / "does-not-exist.env"
    monkeypatch.setattr(settings_route, "ENV_FILE", missing)
    s = _settings()
    app = _app(s, FakeStore())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.put("/api/settings", json={"values": {"max_steps": 30}})
    assert r.status_code == 200
    assert r.json()["applied"] == {"max_steps": 30}
    assert r.json()["persisted"] == []
    assert s.max_steps == 30
    assert not missing.exists()


def test_validate_patch_unknown_reset_only():
    _, _, errs = validate_patch({}, ["not_a_setting"], {})
    assert errs == [{"key": "not_a_setting", "message": "未知或不可重置的设置项"}]
