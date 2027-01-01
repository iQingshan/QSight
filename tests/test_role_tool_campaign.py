"""Role/tool/campaign regression tests.

Covers:
* coverage_manager's runtime tool surface includes campaign_v2_batch and
  run_authz_experiment (previously 12/12 campaign_v2_batch calls were denied);
* Campaign V2 baseline/authz intents carry an explicit valid role instead of the
  invalid ``role="evidence"`` that fell through to summary inference;
* campaign_planner authz-experiment seeds use the same role;
* tool_adoption no longer treats ``.php`` / ``.js`` URL targets as source-audit
  signals (parameter-fuzz intents were pushed to source_audit).
"""

from __future__ import annotations

from typing import Any

from qsight.core import campaign_planner, campaign_v2, role_policy, roles, tool_adoption
from qsight.core import world_model


class FakeStore:
    def __init__(self) -> None:
        self.nodes: dict[int, dict[str, Any]] = {}
        self.activities: list[tuple] = []
        self.audits: list[tuple] = []
        self._next = 100

    async def _fetchall(self, sql: str, args: tuple = ()):
        return []

    async def _fetchone(self, sql: str, args: tuple = ()):
        # campaign_planner counts existing authz_experiment intents
        return {"c": 0}

    async def add_intent(self, task_id: str, summary: str, *args, technique: str = "") -> int:
        iid = self._next
        self._next += 1
        self.nodes[iid] = {"id": iid, "state": "open", "summary": summary,
                           "payload": {"technique": technique}}
        return iid

    async def get_node(self, iid: int) -> dict:
        return dict(self.nodes.get(int(iid)) or {})

    async def update_node(self, iid: int, **kwargs) -> None:
        node = self.nodes.setdefault(int(iid), {"id": int(iid), "payload": {}})
        if "payload" in kwargs:
            node["payload"] = dict(kwargs["payload"] or {})

    async def add_activity(self, *args, **kwargs) -> None:
        self.activities.append(args)

    async def audit(self, *args, **kwargs) -> None:
        self.audits.append(args)

    async def set_setting(self, *args, **kwargs) -> None:
        return None

    async def get_setting(self, *args, **kwargs):
        return {}


def _only_payload(store: FakeStore) -> tuple[int, str, dict]:
    assert len(store.nodes) == 1, store.nodes
    iid, node = next(iter(store.nodes.items()))
    return iid, str(node.get("summary") or ""), dict(node.get("payload") or {})


def test_coverage_manager_can_call_campaign_tools():
    tools = roles.tools_for("coverage_manager")
    for name in ("campaign_v2_batch", "run_authz_experiment"):
        assert name in tools
        assert name in roles.required_tools("coverage_manager")
        allowed, reason = role_policy.check_tool_allowed("coverage_manager", name)
        assert allowed is True, reason
    # Still not a shell role.
    assert role_policy.check_tool_allowed("coverage_manager", "bash")[0] is False


async def test_campaign_v2_baseline_uses_coverage_manager_role():
    store = FakeStore()
    world = {"entities": {"endpoints": ["http://x/admin/default.php", "http://x/login.php"]}}

    n = await campaign_v2.ensure_next_batch_intent(store, "t_c2", world)
    assert n == 1
    _, summary, payload = _only_payload(store)
    assert payload["campaign_v2_kind"] == "baseline"
    assert payload["preferred_tool"] == "campaign_v2_batch"
    assert payload["role"] == "coverage_manager"
    assert payload["mainline_role"] == "evidence"
    inferred = roles.infer_role(summary, payload)
    assert inferred == "coverage_manager"
    assert role_policy.check_tool_allowed(inferred, payload["preferred_tool"])[0] is True


async def test_campaign_v2_authz_uses_coverage_manager_role():
    store = FakeStore()
    world = {"entities": {"endpoints": ["http://x/user/1", "http://x/order?id=1"]}}

    n = await campaign_v2.ensure_next_batch_intent(store, "t_c2", world)
    assert n == 1
    _, summary, payload = _only_payload(store)
    assert payload["campaign_v2_kind"] == "authz"
    assert payload["preferred_tool"] == "campaign_v2_batch"
    assert payload["role"] == "coverage_manager"
    assert payload.get("matrix_url")
    inferred = roles.infer_role(summary, payload)
    assert inferred == "coverage_manager"
    assert role_policy.check_tool_allowed(inferred, payload["preferred_tool"])[0] is True


async def test_campaign_planner_authz_experiment_uses_coverage_manager(monkeypatch):
    store = FakeStore()
    world = {
        "experiments": [{
            "id": "authz-1", "kind": "anonymous_contrast", "priority": 85,
            "invariant": "低权用户不得调用管理员动作",
            "endpoint": "http://x/user/1",
        }],
        "experiment_results": {},
        "authorization": {"summary": {"authenticated": 1}},
        "gaps": [],
    }

    async def _fake_build(_store, _task_id):
        return world

    monkeypatch.setattr(world_model, "build", _fake_build)
    n = await campaign_planner.ensure_authz_experiment_intent(store, "t_authz")
    assert n == 1

    _, summary, payload = _only_payload(store)
    assert payload["preferred_tool"] == "run_authz_experiment"
    assert payload["role"] == "coverage_manager"
    assert payload["campaign_hard_priority"] is True
    inferred = roles.infer_role(summary, payload)
    assert inferred == "coverage_manager"
    assert role_policy.check_tool_allowed(inferred, "run_authz_experiment")[0] is True


def test_source_signal_ignores_php_and_js_url_targets():
    param_php = "参数发散：/admin/default.php 用通用参数词表做对照（命中差异即写 finding）"
    param_js = "对 https://mail.shfuyi.com.cn/alimail/static/app.js 做参数发散：fields/projection 对照"
    authz = ('执行 authz 实验 authz-1：调用 run_authz_experiment(experiment_id="x")；'
             "不变量：低权不应调用；对象：http://122.51.19.64:18080/internal/settings/admin.php")

    for text in (param_php, param_js, authz):
        rec = tool_adoption.recommend_tools(text)
        assert rec["preferred_tool"] != "source_audit", (text, rec)
        assert rec["fallback_tool"] != "source_audit", (text, rec)

    # Real source / data-flow signals must still route to source_audit.
    for text in ("源码/数据流：src/app.py 的 sink 过滤点",
                 "读取 config.php 源码并审计数据流"):
        rec = tool_adoption.recommend_tools(text)
        assert rec["preferred_tool"] == "source_audit", (text, rec)

    # URL/path targets are removed, but `src/...` remains searchable.
    stripped = tool_adoption._strip_url_targets(
        "看 https://x/y/admin.php 和 /login.php 的 src/app.py 源码")
    assert "admin.php" not in stripped
    assert "/login.php" not in stripped
    assert "src/app.py" in stripped
