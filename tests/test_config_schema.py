"""设置 schema、Pydantic 校验与 effective 来源。"""

from __future__ import annotations

import pytest

from qsight import config_view
from qsight.config import Settings
from qsight.config_schema import (
    EDITABLE,
    GROUPS,
    SETTINGS_BY_KEY,
    SETTING_SPECS,
    build_schema_payload,
    validate_patch,
)

LEGACY_EDITABLE = {
    "adaptive_budget_enabled", "adaptive_stagnation_rounds",
    "adaptive_stagnation_stop_rounds", "adaptive_stop_action", "adaptive_wrapup_ratio",
    "allow_private_targets", "approval_ttl_s", "bash_enabled", "bash_requires_approval",
    "chain_derive_enabled", "chain_max_depth", "chain_max_derived", "chat_max_turns",
    "checkpoint_gc_interval_s", "checkpoint_keep_done", "checkpoint_keep_per_thread",
    "history_budget_chars", "history_keep_tail", "max_rounds", "max_steps",
    "oast_base_url", "operator_takeover_enabled", "output_handle_chars",
    "planner_max_intents", "proxy_enabled", "rag_enabled", "rag_top_k", "req_per_min",
    "req_per_sec", "sandbox_backend", "sandbox_cpus", "sandbox_image",
    "sandbox_memory_mb", "sandbox_network", "sandbox_pids", "settle_turns",
    "task_budget_hard", "task_max_llm_calls", "task_sandbox", "task_timeout_s",
    "task_token_budget", "tool_output_kb", "tool_timeout_s", "wake_debounce_ms",
    "worker_count",
}

REQUIRED_NEW = {
    "max_active_tasks", "max_inflight_per_host", "planner_parallel", "max_open_intents",
    "max_intents_total", "fallback_intent_cap", "no_progress_rounds_to_stop",
    "coverage_autopilot", "planner_context_max_chars", "planner_context_section_budget",
    "planner_section_low_cap_chars", "planner_section_medium_cap_chars",
    "planner_section_high_cap_chars", "planner_max_tokens", "worker_tool_routing",
    "worker_terminal_early_stop", "worker_stall_blocked_steps", "worker_stall_min_steps",
    "worker_self_check_every", "tactic_cards_limit", "exploit_max_steps", "deep_mode_round",
    "adaptive_token_budget", "adaptive_time_budget_s", "adaptive_stop_ratio",
    "oast_enabled", "oast_provider", "oast_relay_api_base", "oast_relay_api_key",
    "oast_token_ttl_s", "oast_relay_timeout_s", "agent_callback_host",
    "oast_interactsh_server", "oast_interactsh_token", "sidecar_max_turns",
    "sidecar_action_enabled", "sidecar_writeback_enabled",
}


def _settings() -> Settings:
    s = Settings(_env_file=None)
    for spec in SETTING_SPECS:
        setattr(s, spec.key, spec.default)
    return s


def test_schema_covers_legacy_and_required_new_fields():
    keys = {s.key for s in SETTING_SPECS}
    assert len(keys) == len(SETTING_SPECS) == 100
    assert keys == set(EDITABLE)
    assert LEGACY_EDITABLE <= keys
    assert REQUIRED_NEW <= keys
    assert {s.key for s in SETTING_SPECS if s.secret} == {
        "oast_relay_api_key", "oast_interactsh_token",
    }
    # token 数值/有效期不是凭据；不能沿用 "token" 子串启发式误判成 secret。
    assert SETTINGS_BY_KEY["oast_token_ttl_s"].secret is False
    assert SETTINGS_BY_KEY["oast_token_ttl_s"].type == "int"
    assert SETTINGS_BY_KEY["adaptive_token_budget"].secret is False


def test_schema_defaults_match_settings_and_groups_are_valid():
    groups = {g.id: g for g in GROUPS}
    assert {s.group for s in SETTING_SPECS} <= set(groups)
    for spec in SETTING_SPECS:
        field = Settings.model_fields[spec.key]
        assert spec.default == field.default, spec.key
        assert groups[spec.group].tab in {"runtime", "security", "oast"}
        if spec.type == "enum":
            assert spec.options, spec.key
            assert spec.default in {o.value for o in spec.options}, spec.key
        if spec.type in {"int", "float"}:
            assert spec.min is not None and spec.max is not None, spec.key
            assert spec.min <= spec.default <= spec.max, spec.key


@pytest.mark.parametrize("key", ["max_steps", "max_active_tasks", "task_token_budget"])
def test_int_validation_is_strict_and_bounded(key):
    spec = SETTINGS_BY_KEY[key]
    _, _, errs = validate_patch({key: True}, [], {})
    assert errs and errs[0]["key"] == key
    _, _, errs = validate_patch({key: "20"}, [], {})
    assert errs
    _, _, errs = validate_patch({key: int(spec.max) + 1}, [], {})
    assert errs and "不能大于" in errs[0]["message"]
    values, _, errs = validate_patch({key: int(spec.min)}, [], {})
    assert not errs and values[key] == spec.min


def test_float_bool_enum_and_url_validation():
    values, _, errs = validate_patch({"adaptive_wrapup_ratio": 0.5}, [], {})
    assert not errs and values["adaptive_wrapup_ratio"] == 0.5
    _, _, errs = validate_patch({"adaptive_wrapup_ratio": "0.5"}, [], {})
    assert errs
    _, _, errs = validate_patch({"bash_enabled": "true"}, [], {})
    assert errs
    _, _, errs = validate_patch({"oast_provider": "nope"}, [], {})
    assert errs and "local" in errs[0]["message"]
    values, _, errs = validate_patch({"oast_provider": "relay"}, [], {})
    assert not errs and values["oast_provider"] == "relay"
    # URL 字段允许留空（用于 oast_base_url/relay 基地址），但非空必须 http(s)。
    values, _, errs = validate_patch({"oast_base_url": ""}, [], {})
    assert not errs and values["oast_base_url"] == ""
    _, _, errs = validate_patch({"oast_base_url": "ftp://example.test"}, [], {})
    assert errs
    _, _, errs = validate_patch({"sandbox_image": "  image  "}, [], {})
    assert not errs
    values, _, _ = validate_patch({"sandbox_image": "  image  "}, [], {})
    assert values["sandbox_image"] == "image"


def test_unknown_keys_and_reset_conflicts_are_rejected_together():
    values, reset, errs = validate_patch(
        {"max_steps": 30, "bogus": 1, "task_timeout_s": 5},
        ["worker_count", "bogus2", "max_steps"], {})
    # 同一 key 同时出现在 values/reset 时整项拒绝，不应用其中任何一个。
    assert values == {"task_timeout_s": 5}
    assert "worker_count" in reset
    keys = {e["key"] for e in errs}
    assert {"bogus", "bogus2", "max_steps"} <= keys
    assert any("同时" in e["message"] for e in errs if e["key"] == "max_steps")


def test_secret_empty_is_noop_but_nonempty_validates_as_string():
    values, _, errs = validate_patch(
        {"oast_relay_api_key": "", "oast_interactsh_token": "tok"}, [], {})
    assert not errs
    assert "oast_relay_api_key" not in values
    assert values["oast_interactsh_token"] == "tok"
    _, _, errs = validate_patch({"oast_relay_api_key": 123}, [], {})
    assert errs and errs[0]["key"] == "oast_relay_api_key"


def test_cross_field_adaptive_ratios_and_stagnation():
    _, _, errs = validate_patch(
        {"adaptive_wrapup_ratio": 0.9, "adaptive_stop_ratio": 0.5}, [], {})
    assert errs and errs[0]["key"] == "adaptive_wrapup_ratio"
    # 只改其中一个时，与当前生效的另一个比较。
    _, _, errs = validate_patch(
        {"adaptive_wrapup_ratio": 0.9}, [], {"adaptive_stop_ratio": 0.5})
    assert errs
    _, _, errs = validate_patch(
        {"adaptive_stagnation_rounds": 9, "adaptive_stagnation_stop_rounds": 8}, [], {})
    assert errs and errs[0]["key"] == "adaptive_stagnation_rounds"
    values, _, errs = validate_patch(
        {"adaptive_wrapup_ratio": 0.7, "adaptive_stop_ratio": 0.9}, [], {})
    assert not errs and values["adaptive_stop_ratio"] == 0.9


def test_cross_field_planner_section_caps():
    _, _, errs = validate_patch(
        {"planner_section_low_cap_chars": 5_000, "planner_section_medium_cap_chars": 3_000}, [], {})
    assert errs and errs[0]["key"] == "planner_section_low_cap_chars"
    _, _, errs = validate_patch(
        {"planner_context_max_chars": 4_000, "planner_section_high_cap_chars": 8_000}, [], {})
    assert errs and errs[0]["key"] == "planner_section_high_cap_chars"
    values, _, errs = validate_patch(
        {"planner_section_low_cap_chars": 500, "planner_section_medium_cap_chars": 1_000,
         "planner_section_high_cap_chars": 2_000, "planner_context_max_chars": 10_000}, [], {})
    assert not errs and values["planner_section_high_cap_chars"] == 2_000


def test_reset_uses_schema_defaults_for_cross_validation():
    # reset 后高价值段回落 4000，但低价值被改成 5000 → 合并后的终态仍然非法。
    current = {s.key: s.default for s in SETTING_SPECS}
    current["planner_section_low_cap_chars"] = 5_000
    _, _, errs = validate_patch(
        {}, ["planner_section_low_cap_chars"], current)
    # 低价值 reset 回 900 后恢复合法。
    assert not errs
    _, _, errs = validate_patch(
        {"planner_section_low_cap_chars": 5_000}, [], {})
    # 单独把 low 改 5000、medium 保持默认 2000 → 非法。
    assert errs


def test_effective_source_priority_and_env_file(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\nQS_MAX_STEPS=33\nexport QS_BASH_ENABLED=false\nQS_UNRELATED=1\n",
        encoding="utf-8")
    monkeypatch.setenv("ARTEX_WORKER_COUNT", "3")
    monkeypatch.delenv("QS_WORKER_COUNT", raising=False)
    s = _settings()
    rows = config_view.effective(
        s, {"planner_max_intents": 7, "max_rounds": 9},
        runtime={"max_rounds": 4}, env_file=env_file)
    assert rows["max_steps"]["source"] == "env"
    assert rows["bash_enabled"]["source"] == "env"
    assert rows["worker_count"]["source"] == "env"
    assert rows["planner_max_intents"]["source"] == "db"
    assert rows["max_rounds"]["source"] == "runtime"
    assert rows["max_rounds"]["value"] == 4
    assert rows["sandbox_cpus"]["source"] == "default"
    # .env 中的 QS_ 键能被识别；ARTEX_ 进程环境也能识别。
    assert "max_steps" in config_view.env_file_keys(env_file)
    assert "bash_enabled" in config_view.env_file_keys(env_file)


def test_effective_hides_only_declared_secrets():
    s = _settings()
    s.oast_relay_api_key = "rl_secret_value"
    s.oast_token_ttl_s = 123
    rows = config_view.effective(s, {}, env_file="/nonexistent/.env")
    assert rows["oast_relay_api_key"]["value"] == "<hidden>"
    assert rows["oast_interactsh_token"]["value"] == "<hidden>"
    # token 数值不是凭据，必须能看到真实值，否则无法核对 TTL。
    assert rows["oast_token_ttl_s"]["value"] == 123
    assert rows["task_token_budget"]["value"] == 0
    assert config_view._is_secret("oast_relay_api_key") is True
    assert config_view._is_secret("oast_token_ttl_s") is False
    assert config_view._is_secret("llm_api_key") is True


def test_schema_payload_secret_values_and_configured():
    s = _settings()
    s.oast_relay_api_key = "s3cr3t-value"
    rows = config_view.effective(s, {}, env_file="/nonexistent/.env")
    payload = build_schema_payload(s, rows)
    assert payload["version"] == 1
    by_key = {f["key"]: f for g in payload["groups"] for f in g["fields"]}
    assert by_key["oast_relay_api_key"]["value"] == ""
    assert by_key["oast_relay_api_key"]["configured"] is True
    assert by_key["oast_relay_api_key"]["secret"] is True
    assert by_key["oast_interactsh_token"]["configured"] is False
    assert by_key["worker_count"]["value"] == 6
    assert by_key["worker_count"]["source"] == "default"
    assert by_key["worker_count"]["configured"] is True
    assert by_key["max_inflight_per_host"]["default"] == 4
    assert by_key["max_inflight_per_host"]["value"] == 4
    assert by_key["max_inflight_per_host"]["source"] == "default"
    assert "s3cr3t-value" not in str(payload)
    tabs = {g["tab"] for g in payload["groups"]}
    assert tabs == {"runtime", "security", "oast"}
    assert all(f["options"] for f in by_key.values() if f["type"] == "enum")
