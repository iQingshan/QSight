"""Runtime role boundary tests (task-25)."""

from __future__ import annotations

from types import SimpleNamespace

from qsight.core import role_policy as rp


def test_worker_and_unknown_roles_keep_all_tools():
    worker = rp.policy_for("worker")
    assert worker.allowed_tools is None
    assert rp.check_tool_allowed("worker", "bash")[0] is True
    assert rp.check_tool_allowed("worker", "not_a_real_tool")[0] is True
    unknown = rp.policy_for("no-such-role")
    assert unknown.allowed_tools is None
    assert rp.check_tool_allowed("no-such-role", "whatever")[0] is True


def test_verifier_is_read_only_and_cannot_call_shell_or_write():
    p = rp.policy_for("verifier")
    assert p.read_only is True
    assert p.write_scope == "none"
    assert rp.check_tool_allowed("verifier", "bash") == (
        False, "role_denied:verifier:bash")
    assert rp.check_tool_allowed("verifier", "write_file")[0] is False
    assert rp.check_tool_allowed("verifier", "upload_file")[0] is False
    assert rp.check_tool_allowed("verifier", "verify_finding")[0] is True
    assert rp.check_tool_allowed("verifier", "http_request")[0] is True
    assert rp.check_tool_allowed("verifier", "read_file")[0] is True
    assert rp.check_tool_allowed("verifier", "fetch_output")[0] is True
    assert rp.check_tool_allowed("verifier", "finish_intent")[0] is True


def test_critic_is_read_only_but_exploit_builder_keeps_action_surface():
    critic = rp.policy_for("critic")
    assert critic.read_only is True
    assert rp.check_tool_allowed("critic", "bash")[0] is False
    assert rp.check_tool_allowed("critic", "report_finding")[0] is True

    exploit = rp.policy_for("exploit_builder")
    assert exploit.read_only is False
    assert exploit.write_scope == "target"
    for name in ("bash", "write_file", "upload_file", "http_request", "probe_matrix"):
        assert rp.check_tool_allowed("exploit_builder", name)[0] is True, name


def test_planner_allowlist_is_the_planner_surface_not_worker_shell():
    p = rp.policy_for("planner")
    assert p.allowed_tools is not None
    for name in ("graph_overview", "add_intent", "prove_goal", "list_facts",
                 "get_worker_output", "kill_work", "steer_work"):
        assert rp.check_tool_allowed("planner", name)[0] is True, name
    assert rp.check_tool_allowed("planner", "bash")[0] is False
    assert rp.check_tool_allowed("planner", "http_request")[0] is False


def test_common_tools_let_non_core_roles_finish_and_record():
    # coverage_manager's additive tool list does not include finish_intent /
    # record_fact; the common safe set must keep completion working under enforce.
    for name in ("finish_intent", "record_fact", "report_finding", "load_skill"):
        assert rp.check_tool_allowed("coverage_manager", name)[0] is True, name
    assert rp.check_tool_allowed("coverage_manager", "bash")[0] is False


def test_source_auditor_can_unzip_with_bash_but_cannot_upload():
    p = rp.policy_for("source_auditor")
    assert rp.check_tool_allowed("source_auditor", "bash")[0] is True
    assert rp.check_tool_allowed("source_auditor", "upload_file")[0] is False
    assert rp.check_tool_allowed("source_auditor", "write_file")[0] is False
    assert p.write_scope == "local_workspace"


def test_required_artifacts_and_tools_come_from_handoff_and_roles():
    assert rp.required_artifacts("verifier") == ("verdict",)
    assert rp.required_artifacts("source_auditor") == ("source_map",)
    assert rp.required_artifacts("oracle_engineer") == ("oracle_verdict",)
    assert rp.required_artifacts("exploit_builder") == ("exploit_chain",)
    assert rp.required_artifacts("worker") == ()
    assert "verify_finding" in rp.required_tools("verifier")
    assert "source_audit" in rp.required_tools("source_auditor")


def test_child_role_boundaries():
    assert rp.check_child_role("worker", "source_auditor")[0] is True
    assert rp.check_child_role("planner", "verifier")[0] is True
    assert rp.check_child_role("verifier", "exploit_builder")[0] is False
    assert rp.check_child_role("verifier", "source_auditor")[0] is True
    assert rp.check_child_role("critic", "exploit_builder")[0] is False
    assert rp.check_child_role("worker", "worker")[0] is False
    assert rp.check_child_role("worker", "not-a-role")[0] is False
    assert "exploit_builder" not in rp.child_roles_for("verifier")


def test_mode_and_actual_role_resolution():
    assert rp.mode(SimpleNamespace(role_boundary_mode="off")) == "off"
    assert rp.mode(SimpleNamespace(role_boundary_mode="enforce")) == "enforce"
    assert rp.mode(SimpleNamespace()) == "advisory"
    assert rp.mode(SimpleNamespace(role_boundary_mode="bogus")) == "advisory"

    ctx = SimpleNamespace(extra={"role": "verifier"})
    assert rp.actual_role(ctx, default="worker") == "verifier"
    ctx2 = SimpleNamespace(extra={})
    assert rp.actual_role(ctx2, default="planner") == "planner"
    assert rp.actual_role(SimpleNamespace(extra={}), default="") == "worker"
    # Alias normalization matches roles.py.
    assert rp.normalize_role("oracle") in {"oracle_engineer", "oracle"}
    assert rp.normalize_role("exploit_builder") == "exploit_builder"


def test_aliases_expose_policy():
    assert rp.get_policy("verifier") is rp.policy_for("verifier")
    assert rp.role_policy("verifier") is rp.policy_for("verifier")
    assert rp.is_tool_allowed("verifier", "bash") is False
    assert rp.allowed_tools_for("worker") is None
