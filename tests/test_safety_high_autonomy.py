"""P0 safety regression: high autonomy must not auto-allow privileged/irreversible writes.

真实任务 t_1a2d0c77ba7 中，``autonomy=high`` 把单对象
``privileged_credential_change``（admin/root 改密）与 PUT 覆盖当作
``autonomous_destructive`` 自动放行，且未走 operator grant。本文件锁定：

* 默认档位为 ``balanced``，high 档破坏性白名单为空；
* high 档下 admin/root 改密、PUT/DELETE、破坏性 bash 一律 ``approval_required``；
* 单对象 canary 计数按“对象账号”隔离，新自建 canary 不被旧账号耗尽；
* 真实既有账号（如 SQLi 提取的 zhangwei）不得按 canary 自动放行，需显式 grant。
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from qsight.config import Settings
from qsight.core import safety_fence as sf


class FakeStore:
    def __init__(self, cred_rows: list[dict] | None = None) -> None:
        self.settings: dict[str, object] = {}
        self.audits: list[tuple] = []
        self.activities: list[tuple] = []
        self.cred_rows = cred_rows or []

    async def get_setting(self, key, default=None):
        return self.settings.get(key, default)

    async def set_setting(self, key, value) -> None:
        self.settings[key] = value

    async def audit(self, *args, **kwargs) -> None:
        self.audits.append((args, kwargs))

    async def add_activity(self, *args, **kwargs) -> None:
        self.activities.append((args, kwargs))

    async def _fetchall(self, *args, **kwargs):
        return self.cred_rows


def _ctx(store: FakeStore, autonomy: str = "high"):
    return SimpleNamespace(
        store=store,
        task_id="t1",
        intent_id=7,
        settings=SimpleNamespace(
            safety_autonomy=autonomy,
            safety_fence_enabled=True,
        ),
    )


def _pre(store: FakeStore, tool: str, args: dict, autonomy: str = "high"):
    return asyncio.run(sf.preflight(_ctx(store, autonomy), tool, args))


def _state(store: FakeStore) -> dict:
    return store.settings[sf.state_key("t1")]  # type: ignore[return-value]


def test_default_autonomy_is_balanced_and_high_allowlist_is_empty(monkeypatch):
    monkeypatch.delenv("QS_SAFETY_AUTONOMY", raising=False)
    assert Settings().safety_autonomy == "balanced"
    assert sf.SafetyLimits().autonomy == "balanced"
    assert sf.SafetyLimits.from_settings(None).autonomy == "balanced"
    # high 仍是合法兼容值，但没有任何破坏性 kind 被允许自动放行。
    assert sf.SafetyLimits(autonomy="high").autonomy == "high"
    assert sf._HIGH_AUTONOMY_ALLOW_KINDS == frozenset()


def test_high_autonomy_blocks_privileged_admin_and_root_reset():
    cases = [
        {"method": "POST", "url": "http://t/password_reset",
         "body": "username=admin&new_password=Newpass1"},
        {"method": "GET", "url": "http://t/password_reset?username=admin&new_password=Newpass1"},
        {"method": "POST", "url": "http://t/forgot",
         "body": "username=root&new_password=Newpass1"},
    ]
    for args in cases:
        store = FakeStore()
        d = _pre(store, "http_request", args, autonomy="high")
        assert d.allowed is False, args
        assert d.effect == "approval_required", args
        assert d.assessment.kind == "privileged_credential_change", args
        st = _state(store)
        assert st["destructive_executed"] == 0
        assert st["decisions"].get("autonomous_destructive", 0) == 0
        assert st["decisions"].get("approval_required") == 1
        assert "显式范围审批" in d.message


def test_high_autonomy_blocks_irreversible_single_object_writes():
    cases = [
        ("http_request", {"method": "PUT", "url": "http://t/file/1.pdf", "body": "x"},
         {"http_overwrite"}),
        ("http_request", {"method": "DELETE", "url": "http://t/api/users/7"},
         {"http_delete", "http_delete_action"}),
        ("bash", {"command": "echo 'root:newpass' | chpasswd"},
         {"bash_destructive"}),
    ]
    for tool, args, kinds in cases:
        store = FakeStore()
        d = _pre(store, tool, args, autonomy="high")
        assert d.allowed is False, (tool, args)
        assert d.effect == "approval_required", (tool, args, d.effect)
        assert d.assessment.kind in kinds, (tool, d.assessment.kind)
        assert _state(store)["destructive_executed"] == 0


def test_high_autonomy_still_allows_read_only_requests():
    store = FakeStore()
    d = _pre(store, "http_request", {"method": "GET", "url": "http://t/api/users/1"},
             autonomy="high")
    assert d.allowed is True
    assert d.effect == "allow"
    assert d.assessment.impact.value == "read-only"


def test_canary_counter_is_per_object_and_new_canary_is_not_poisoned():
    store = FakeStore()
    for i in range(3):
        d = _pre(store, "http_request", {
            "method": "POST", "url": "http://t/password_reset",
            "body": "username=canary_test_xxx&new_password=Canary@2026",
        })
        assert d.allowed is True, (i, d.effect, d.message[:200])
        assert d.effect == "canary"

    # 同一对象换端点也不能绕过“按对象”的 canary 上限。
    blocked = _pre(store, "http_request", {
        "method": "GET",
        "url": "http://t/forgot?username=canary_test_xxx&new_password=Canary@2026",
    })
    assert blocked.allowed is False
    assert blocked.effect == "repeat_blocked"
    assert blocked.reason == "max_canary_repeat"

    # 新自建 canary 账户拥有独立计数，不应被旧对象耗尽而首击被拦。
    fresh = _pre(store, "http_request", {
        "method": "POST", "url": "http://t/password_reset",
        "body": "username=canary_horiz_test&new_password=Hori@2026",
    })
    assert fresh.allowed is True
    assert fresh.effect == "canary"


def test_real_account_without_canary_or_register_provenance_needs_approval():
    store = FakeStore(cred_rows=[{
        "label": "login:zhangwei",
        "source": "identity_action login username=zhangwei",
        "meta": "{}",
    }])
    d = _pre(store, "http_request", {
        "method": "GET",
        "url": "http://t/forgot?username=zhangwei&new_password=Newpass1",
    })
    assert d.allowed is False
    assert d.effect == "approval_required"
    assert d.reason == "non_canary_credential_change"
    assert d.assessment.kind == "credential_change"
    st = _state(store)
    assert st["decisions"].get("canary", 0) == 0
    assert st["decisions"].get("approval_required") == 1
    assert "自建 canary" in d.message


def test_registered_test_account_can_still_be_treated_as_canary():
    store = FakeStore(cred_rows=[{
        "label": "register:testuser_qsight",
        "source": "identity_action action=register username=testuser_qsight",
        "meta": "{}",
    }])
    d = _pre(store, "http_request", {
        "method": "POST", "url": "http://t/password_reset",
        "body": "username=testuser_qsight&new_password=Test@12345",
    })
    assert d.allowed is True
    assert d.effect == "canary"


def test_real_account_can_be_unlocked_by_explicit_scoped_grant():
    store = FakeStore(cred_rows=[{
        "label": "login:zhangwei",
        "source": "identity_action login username=zhangwei",
        "meta": "{}",
    }])
    args = {
        "method": "GET",
        "url": "http://t/forgot?username=zhangwei&new_password=Newpass1",
    }
    asyncio.run(sf.grant_approval(
        store, "t1",
        tool="http_request", action="credential_change",
        target="GET http://t/forgot?username=zhangwei&new_password=Newpass1",
        method="GET", object_ids=["zhangwei"], max_actions=1,
    ))
    d = _pre(store, "http_request", args)
    assert d.allowed is True
    assert d.effect == "approved"
    grants = store.settings[sf.grants_key("t1")]
    assert grants[0]["used"] == 1
