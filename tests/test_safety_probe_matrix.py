"""P0 safety regression: probe_matrix must expand param + values + body_tpl.

真实任务 t_1a2d0c77ba7 中，``probe_matrix`` 用
``GET /password_reset`` + ``body_tpl=username={{value}}&new_password=...``
对 admin/root/admin2 等 6 个值发出真实改密请求；旧分类只评估未渲染模板，
判为只读，6 个请求全部绕过围栏。本文件锁定分类展开、逐次计数配额、
合法 oracle 不被误伤，以及 OAuth/login.json 单对象登录不再误判为
mass_credential_change。
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from qsight.core import safety_fence as sf


class FakeStore:
    def __init__(self) -> None:
        self.settings: dict[str, object] = {}
        self.audits: list[tuple] = []
        self.activities: list[tuple] = []

    async def get_setting(self, key, default=None):
        return self.settings.get(key, default)

    async def set_setting(self, key, value) -> None:
        self.settings[key] = value

    async def audit(self, *args, **kwargs) -> None:
        self.audits.append((args, kwargs))

    async def add_activity(self, *args, **kwargs) -> None:
        self.activities.append((args, kwargs))

    async def _fetchall(self, *args, **kwargs):
        return []


def _ctx(store: FakeStore, autonomy: str = "high"):
    return SimpleNamespace(
        store=store, task_id="t_pm", intent_id=3,
        settings=SimpleNamespace(safety_autonomy=autonomy, safety_fence_enabled=True),
    )


def _pre(store: FakeStore, tool: str, args: dict, autonomy: str = "high"):
    return asyncio.run(sf.preflight(_ctx(store, autonomy), tool, args))


def _state(store: FakeStore) -> dict:
    return store.settings[sf.state_key("t_pm")]  # type: ignore[return-value]


def _destructive_executed(store: FakeStore) -> int:
    return int((store.settings.get(sf.state_key("t_pm"), {}) or {}).get("destructive_executed") or 0)


ADMIN_RESET_MATRIX = {
    "url": "http://t/password_reset",
    "param": "username",
    "methods": [],
    "values": ["admin", "root", "admin2", "nonexistent_user", "administrator", "tidesec"],
    "identities": [0],
    "body_tpl": "username={{value}}&new_password=Probe@2026",
}


def test_probe_matrix_get_reset_admin_root_values_is_destructive_mass():
    a = sf.classify("probe_matrix", ADMIN_RESET_MATRIX)
    assert a.impact.value == "destructive"
    assert a.kind == "mass_credential_change"
    assert a.mass is True
    assert a.objects >= 6
    assert a.state_changing is True
    assert a.target.startswith("GET http://t/password_reset")

    store = FakeStore()
    d = _pre(store, "probe_matrix", ADMIN_RESET_MATRIX)
    assert d.allowed is False
    assert d.effect == "approval_required"
    assert d.assessment.kind == "mass_credential_change"
    st = _state(store)
    assert st["destructive_executed"] == 0
    assert st["decisions"].get("approval_required") == 1


def test_probe_matrix_single_admin_reset_is_privileged_destructive():
    args = {
        "url": "http://t/password_reset",
        "param": "username",
        "methods": ["GET"],
        "values": ["admin"],
        "identities": [0],
        "body_tpl": "username={{value}}&new_password=X",
    }
    a = sf.classify("probe_matrix", args)
    assert a.impact.value == "destructive"
    assert a.kind == "privileged_credential_change"
    assert a.mass is False

    store = FakeStore()
    d = _pre(store, "probe_matrix", args)
    assert d.allowed is False
    assert d.effect == "approval_required"
    assert d.assessment.kind == "privileged_credential_change"


def test_probe_matrix_param_and_body_template_are_both_expanded():
    # username 只在 param/URL 中，new_password 只在 body_tpl 中；旧分类两者都看不到。
    args = {
        "url": "http://t/password_reset",
        "param": "username",
        "methods": ["GET"],
        "values": ["admin", "root"],
        "identities": [0],
        "body_tpl": "new_password=Probe@2026",
    }
    a = sf.classify("probe_matrix", args)
    assert a.impact.value == "destructive"
    assert a.mass is True
    assert a.kind == "mass_credential_change"
    assert a.objects >= 2

    # 单值 admin：仍然识别为特权改密。
    single = dict(args, values=["admin"])
    b = sf.classify("probe_matrix", single)
    assert b.impact.value == "destructive"
    assert b.kind == "privileged_credential_change"
    assert b.mass is False


def test_probe_matrix_legacy_single_brace_template_still_detected():
    a = sf.classify("probe_matrix", {
        "url": "http://t/password_reset",
        "methods": ["POST"],
        "body_tpl": "username={value}&new_password=",
        "values": ["admin", "root"],
        "identities": [0],
    })
    assert a.impact.value == "destructive"
    assert a.mass is True
    assert a.kind == "mass_credential_change"


def test_probe_matrix_sqli_values_still_mass_credential_change():
    a = sf.classify("probe_matrix", {
        "url": "http://t/password_reset",
        "methods": ["POST"],
        "body_tpl": "username={value}&new_password=",
        "values": ["admin2' OR '1'='1"],
        "identities": [0],
    })
    assert a.impact.value == "destructive"
    assert a.kind == "mass_credential_change"
    assert a.mass is True


def test_run_authz_experiment_also_expands_matrix_template():
    a = sf.classify("run_authz_experiment", {
        "url": "http://t/password_reset",
        "method": "GET",
        "body_tpl": "username={{value}}&new_password=X",
        "values": ["admin", "root"],
        "identities": [0],
    })
    assert a.impact.value == "destructive"
    assert a.kind == "mass_credential_change"
    assert a.mass is True


def test_benign_probe_matrix_oracle_is_not_overblocked():
    benign = {
        "url": "http://t/api/items",
        "param": "id",
        "methods": ["GET"],
        "values": ["1", "2", "3"],
        "identities": [0, 1],
        "body_tpl": "",
    }
    a = sf.classify("probe_matrix", benign)
    assert a.impact.value in ("read-only", "reversible")
    assert a.mass is False
    assert a.kind != "mass_credential_change"

    store = FakeStore()
    d = _pre(store, "probe_matrix", benign)
    assert d.allowed is True
    assert _destructive_executed(store) == 0


def test_probe_matrix_quota_counts_actual_objects_not_tool_calls():
    store = FakeStore()
    a = sf.classify("probe_matrix", ADMIN_RESET_MATRIX)
    asyncio.run(sf.grant_approval(
        store, "t_pm",
        tool="probe_matrix", action="mass_credential_change",
        target="GET http://t/password_reset", method="GET",
        allow_mass=True, max_actions=10,
    ))
    d = _pre(store, "probe_matrix", ADMIN_RESET_MATRIX)
    assert d.allowed is True
    assert d.effect == "approved"
    st = _state(store)
    # 6 个变体 = 6 个破坏性对象，而不是 1 次“工具调用”。
    assert st["destructive_executed"] == 6
    assert st["fingerprints"][a.fingerprint]["executed"] == 6
    assert store.settings[sf.grants_key("t_pm")][0]["used"] == 6

    # 同一 fingerprint 已达 max_destructive_repeat，后续调用即使仍有 grant 也必须阻断。
    d2 = _pre(store, "probe_matrix", ADMIN_RESET_MATRIX)
    assert d2.allowed is False
    assert d2.effect == "repeat_blocked"
    assert _state(store)["destructive_executed"] == 6


def test_oauth_login_post_is_session_attempt_not_mass_credential_change():
    args = {
        "method": "POST",
        "url": "http://mail.shfuyi.com.cn/login/oauth2/v2.0/login.json",
        "body": "username=testuser_qsight&password=Test@12345",
    }
    a = sf.classify("http_request", args)
    assert a.kind == "http_session"
    assert a.mass is False
    assert a.objects == 1
    assert a.state_changing is False
    assert a.impact.value in ("reversible", "read-only")

    store = FakeStore()
    d = _pre(store, "http_request", args)
    assert d.allowed is True
    assert _destructive_executed(store) == 0

    # probe_api 对同一 OAuth 登录端点也不应被升级为批量改密。
    p = sf.classify("probe_api", {
        "url": "http://mail.shfuyi.com.cn/login/oauth2/v2.0/login.json",
        "method": "POST",
        "body": "username={{value}}&password=Test@12345",
        "values": ["test", "testuser_qsight", "zzz_nonexistent_12345"],
    })
    assert p.kind == "http_session"
    assert p.mass is False
    assert p.state_changing is False

    # 登录路径下的显式重置/改密语义不能被会话快捷分支放过。
    reset = sf.classify("http_request", {
        "method": "POST",
        "url": "http://t/login/reset-password",
        "body": "username=admin&new_password=X",
    })
    assert reset.impact.value == "destructive"
    assert reset.kind == "privileged_credential_change"

    # 放宽 login/oauth 路径匹配不能顺带放过 login 前缀下的删除语义。
    delete_like = sf.classify("http_request", {
        "method": "POST",
        "url": "http://t/api/login/delete",
        "body": "action=delete&id=1",
    })
    assert delete_like.impact.value == "destructive"
    assert delete_like.kind == "http_delete_action"
