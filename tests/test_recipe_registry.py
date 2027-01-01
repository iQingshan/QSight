"""Offline tests for ``core.recipe_registry`` (metadata / references / coverage).

The registry only stores references to existing playbooks, adapters, verifiers,
oracle modules and worker tools; these tests assert those references resolve to
real capabilities and that gaps are declared rather than hidden.
"""

from __future__ import annotations

import dataclasses
import importlib
import json
import socket

import pytest

from qsight.core import agent_security_pack
from qsight.core import recipe_registry as rr
from qsight.core import web_capability_pack as web_pack

_ORIG_CONNECT = socket.socket.connect
_ORIG_CONNECT_EX = socket.socket.connect_ex


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def _guard(address):
        host = address[0] if isinstance(address, tuple) and address else address
        if str(host or "") not in ("127.0.0.1", "::1", "localhost") and not str(host or "").startswith("127."):
            raise AssertionError("recipe registry tests must stay offline")

    def _connect(self, address, *args, **kwargs):
        _guard(address)
        return _ORIG_CONNECT(self, address, *args, **kwargs)

    def _connect_ex(self, address, *args, **kwargs):
        _guard(address)
        return _ORIG_CONNECT_EX(self, address, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", _connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _connect_ex)


# --------------------------------------------------------------------------- #
# Registry completeness / validation
# --------------------------------------------------------------------------- #
def test_required_recipes_registered_with_semver_versions():
    ids = rr.recipe_ids()
    assert ids == [recipe.id for recipe in rr.RECIPES]
    assert len(ids) == len(set(ids)) == 11
    for required in rr.REQUIRED_RECIPE_IDS:
        assert required in ids
    assert rr.REGISTRY_VERSION == "1.0.0"
    for recipe in rr.recipes():
        assert rr.SEMVER_RE.match(recipe.version), recipe.id
        assert recipe.version == "1.0.0"
        assert recipe.status in rr.STATUSES
        assert recipe.title and recipe.summary
        assert recipe.evidence_contract and recipe.roles and recipe.tools
        assert recipe.needs_oracle is True
        assert recipe.oracles
        assert recipe.applies_to and recipe.coverage_tags
        assert all(tag == tag.lower() for tag in recipe.coverage_tags)
        assert all(role in web_pack.KNOWN_ROLES for role in recipe.roles)


def test_builtin_registry_validates_cleanly():
    assert rr.validate() == []
    report = rr.validation_report()
    assert report["ok"] is True
    assert report["errors"] == []
    assert report["registry_version"] == rr.REGISTRY_VERSION
    assert report["recipe_count"] == 11
    assert report["recipe_ids"] == rr.recipe_ids()
    assert report["check_counts"]["playbooks"] == 11
    assert report["check_counts"]["specialist_adapters"] == 1
    assert report["check_counts"]["verifiers"] == 7
    assert report["check_counts"]["oracles"] == len(rr.ORACLE_CAPABILITIES)
    assert report["check_counts"]["tools"] >= 40
    # xss legitimately has no dedicated verifier -> warning, not error
    assert any("xss" in warning and "verifier" in warning for warning in report["warnings"])


def test_playbook_coverage_is_complete_and_gaps_are_declared():
    cov = rr.coverage()
    all_playbooks = list(web_pack.playbook_ids())
    assert cov["playbooks_total"] == len(all_playbooks) == 11
    assert cov["playbooks_referenced"] == sorted(all_playbooks)
    assert cov["uncovered_playbooks"] == []
    assert cov["playbook_coverage_ratio"] == 1.0
    assert cov["missing_required"] == []
    assert cov["adapters_referenced"] == ["ai-app-assessment"]
    assert "firmware-binary" in cov["adapters_unreferenced"]
    assert cov["verifiers_referenced"] == sorted([
        "verify_business", "verify_http", "verify_session", "verify_sqli", "verify_ssrf",
        "verify_takeover", "verify_timing",
    ])
    assert cov["verifiers_unreferenced"] == ["verify_evm"]
    assert cov["oracles_referenced"] == sorted(rr.ORACLE_CAPABILITIES)
    assert cov["asi_referenced"] == list(agent_security_pack.ASI_IDS)
    assert cov["asi_missing"] == []
    assert cov["partial"] == ["xss", "modern-web"]
    assert cov["with_gaps"]
    assert cov["gap_count"] == sum(len(recipe.gaps) for recipe in rr.recipes())
    assert cov["needs_oracle"] == rr.recipe_ids()
    # every recipe without playbooks must declare gaps (no silent hole)
    for recipe in rr.recipes():
        if not recipe.playbooks:
            assert recipe.gaps, recipe.id
            assert any("playbook" in gap for gap in recipe.gaps), recipe.id


def test_references_resolve_to_real_modules_and_capabilities():
    tools = rr.known_tools()
    verifiers = rr.known_verifiers()
    adapters = rr.known_specialist_adapters()
    assert {"verify_http", "verify_sqli", "verify_ssrf", "verify_session", "verify_takeover",
            "verify_business", "verify_timing", "verify_evm"} <= verifiers
    assert {"ai-app-assessment", "firmware-binary", "raw-line-protocol"} <= adapters
    assert {"http_request", "sqlmap_scan", "upload_file", "browser", "agent_target_start",
            "verify_takeover", "run_oracle"} <= tools
    for cap_id, cap in rr.ORACLE_CAPABILITIES.items():
        module = importlib.import_module(cap["module"])
        functions = cap.get("functions") or ()
        assert functions, cap_id
        for name in functions:
            assert callable(getattr(module, name)), f"{cap_id}: {cap['module']}.{name}"
        for tool in cap.get("tools") or ():
            assert tool in tools, f"{cap_id}: {tool}"
    for recipe in rr.recipes():
        assert set(recipe.playbooks) <= set(web_pack.playbook_ids()), recipe.id
        assert set(recipe.specialist_adapters) <= adapters, recipe.id
        assert set(recipe.verifiers) <= verifiers, recipe.id
        assert set(recipe.oracles) <= set(rr.ORACLE_CAPABILITIES), recipe.id
        assert set(recipe.tools) <= tools, recipe.id
        assert set(recipe.roles) <= set(web_pack.KNOWN_ROLES), recipe.id
        assert set(recipe.owasp_ids) <= set(agent_security_pack.OWASP_BY_ID), recipe.id


def test_required_recipe_metadata_matches_task_scope():
    required = {recipe.id: recipe for recipe in rr.recipes() if recipe.id in rr.REQUIRED_RECIPE_IDS}
    assert set(required) == set(rr.REQUIRED_RECIPE_IDS)

    # SQLi, auth-takeover, IDOR, SSRF, upload: canonical playbook + verifier refs
    assert required["sqli"].playbooks == ("sqli_nosqli", "blind_oracle")
    assert set(required["sqli"].verifiers) == {"verify_sqli", "verify_timing"}
    assert "sqlmap_scan" in required["sqli"].tools and "run_oracle" in required["sqli"].tools
    assert required["auth-takeover"].playbooks == ("auth_session",)
    assert set(required["auth-takeover"].verifiers) == {"verify_takeover", "verify_session"}
    assert required["idor"].playbooks == ("access_control",)
    assert "run_authz_experiment" in required["idor"].tools
    assert required["ssrf"].playbooks == ("ssrf_callback",)
    assert required["ssrf"].verifiers == ("verify_ssrf",)
    assert "oast" in required["ssrf"].oracles
    assert required["file-upload"].playbooks == ("file_lfi_upload",)
    assert "upload_file" in required["file-upload"].tools

    # XSS is honest about being partial (no dedicated playbook/verifier)
    xss = required["xss"]
    assert xss.status == "partial"
    assert xss.playbooks == () and xss.verifiers == ()
    assert any("playbook" in gap for gap in xss.gaps)
    assert any("verify_xss" in gap for gap in xss.gaps)
    assert {"browser", "dalfox_scan", "oast_new"} <= set(xss.tools)
    assert {"browser-runtime", "oast"} <= set(xss.oracles)
    assert xss.needs_oracle is True

    # Modern Web covers SPA / GraphQL / OAuth / JWT with explicit gaps
    modern = required["modern-web"]
    assert modern.status == "partial"
    assert {"spa", "graphql", "oauth", "jwt"} <= set(modern.applies_to)
    assert {"spa", "graphql", "oauth", "jwt"} <= set(modern.coverage_tags)
    assert modern.playbooks == ("browser_capture_replay", "auth_session")
    assert {"verify_session", "verify_takeover", "verify_http"} <= set(modern.verifiers)
    assert any("verify_graphql" in gap for gap in modern.gaps)

    # AI Agent Security integrates the new pack + mcp audit + existing adapter/playbook
    ai = required["ai-agent-security"]
    assert ai.status == "active"
    assert ai.playbooks == ("ai_web",)
    assert ai.specialist_adapters == ("ai-app-assessment",)
    assert ai.owasp_ids == agent_security_pack.ASI_IDS
    assert {"agent-security-pack", "mcp-audit", "agent-target", "ai-app-assessment-plan"} <= set(ai.oracles)
    assert {"agent_target_start", "agent_target_records", "agent_target_stop", "verify_finding"} <= set(ai.tools)
    assert {"llm", "rag", "mcp", "agent", "skills", "memory", "a2a"} <= set(ai.applies_to)
    assert any("34" in gap for gap in ai.gaps)
    assert any("近似" in gap for gap in ai.gaps)

    # extra recipes cover the remaining playbooks
    assert required.get("command-injection") is None  # not required, but registered below
    by_id = {recipe.id: recipe for recipe in rr.recipes()}
    assert by_id["command-injection"].playbooks == ("command_injection", "blind_oracle")
    assert by_id["ssti"].playbooks == ("ssti_template",)
    assert by_id["business-logic"].playbooks == ("business_state_race",)


# --------------------------------------------------------------------------- #
# Lookup / aliases / filters
# --------------------------------------------------------------------------- #
def test_aliases_and_filters():
    assert rr.resolve_id("spa") == "modern-web"
    assert rr.resolve_id("graphql") == "modern-web"
    assert rr.resolve_id("mcp") == "ai-agent-security"
    assert rr.resolve_id("SQL-INJECTION") == "sqli"
    assert rr.resolve_id("not-a-recipe") is None
    assert rr.get_recipe("spa").id == "modern-web"
    assert rr.get_recipe("ai-agent").id == "ai-agent-security"

    assert [recipe.id for recipe in rr.list_recipes(tag="ssrf")] == ["ssrf"]
    assert [recipe.id for recipe in rr.list_recipes(tag="graphql")] == ["modern-web"]
    assert [recipe.id for recipe in rr.list_recipes(tech="graphql")] == ["idor", "modern-web"]
    assert [recipe.id for recipe in rr.list_recipes(tech="spa")] == ["xss", "modern-web"]
    assert [recipe.id for recipe in rr.list_recipes(tech="mcp")] == ["ai-agent-security"]
    assert [recipe.id for recipe in rr.list_recipes(status="partial")] == ["xss", "modern-web"]
    assert rr.list_recipes(oracle=False) == []
    assert len(rr.list_recipes(oracle=True)) == 11
    cards = rr.catalog(tag="ssrf")
    assert len(cards) == 1 and cards[0]["id"] == "ssrf"
    assert "evidence_contract" not in cards[0]  # cards stay compact
    assert rr.catalog()[0]["gap_count"] == len(rr.get_recipe(rr.catalog()[0]["id"]).gaps)


def test_show_recipe_resolves_existing_playbooks_verifiers_oracles():
    payload = rr.show_recipe("sqli")
    assert payload is not None
    assert payload["schema"] == rr.SCHEMA
    assert payload["id"] == "sqli"
    assert payload["complete"] is True
    assert not any(value for value in payload["missing"].values())
    assert payload["recipe"]["playbooks"] == ["sqli_nosqli", "blind_oracle"]
    resolved_pb = {item["id"]: item for item in payload["resolved"]["playbooks"]}
    for playbook_id in ("sqli_nosqli", "blind_oracle"):
        pb = web_pack.get_playbook(playbook_id)
        assert resolved_pb[playbook_id]["stage_ids"] == list(pb.stage_ids)
        assert resolved_pb[playbook_id]["evidence"] == list(pb.evidence)
        assert resolved_pb[playbook_id]["oracle"] == list(pb.oracle)
    assert all(item["exists"] for item in payload["resolved"]["verifiers"])
    assert {item["name"] for item in payload["resolved"]["verifiers"]} == {"verify_sqli", "verify_timing"}
    for oracle in payload["resolved"]["oracles"]:
        assert oracle["resolved"] is True
        assert oracle["missing_functions"] == []
        assert oracle["module"].startswith("qsight.core.")
    assert all(item["exists"] for item in payload["resolved"]["tools"])
    assert payload["evidence_contract"] == payload["recipe"]["evidence_contract"]
    assert len(payload["evidence_contract"]) >= 3
    assert "qsight.core.web_capability_pack#sqli_nosqli" in payload["sources"]
    assert "qsight.core.verifiers.verify_sqli" in payload["sources"]
    assert payload["aliases"] and "sql-injection" in payload["aliases"]


def test_show_xss_and_ai_recipes_make_gaps_and_integration_visible():
    xss = rr.show_recipe("xss")
    assert xss["complete"] is True  # no dangling refs; gaps are explicit
    assert xss["resolved"]["playbooks"] == []
    assert xss["resolved"]["verifiers"] == []
    assert xss["gaps"]
    assert "qsight.core.verifiers." not in " ".join(xss["sources"])

    ai = rr.show_recipe("agent-security")
    assert ai["id"] == "ai-agent-security"
    assert ai["complete"] is True
    assert [adapter["name"] for adapter in ai["resolved"]["specialist_adapters"]] == ["ai-app-assessment"]
    assert [pb["id"] for pb in ai["resolved"]["playbooks"]] == ["ai_web"]
    ai_oracles = {oracle["id"]: oracle for oracle in ai["resolved"]["oracles"]}
    for expected in ("agent-security-pack", "mcp-audit", "agent-target", "ai-app-assessment-plan",
                     "oast", "verify-http"):
        assert expected in ai_oracles and ai_oracles[expected]["resolved"] is True
    assert "qsight.core.web_capability_pack#ai_web" in ai["sources"]
    assert "qsight.core.verifiers.verify_http" in ai["sources"]
    assert any("agent_target" in item or "AIAppAssessmentAdapter" in item for item in ai["evidence_contract"])
    assert rr.show_recipe("does-not-exist") is None


# --------------------------------------------------------------------------- #
# Registration / validation of new or broken recipes
# --------------------------------------------------------------------------- #
def test_registering_a_valid_custom_recipe_keeps_registry_valid():
    base = rr.get_recipe("sqli")
    custom = dataclasses.replace(base, id="sqli-custom", title="Custom SQLi recipe")
    registry = rr.RecipeRegistry([*rr.RECIPES, custom])
    assert "sqli-custom" in registry.names()
    assert registry.get("sqli-custom").title == "Custom SQLi recipe"
    assert registry.validate() == []
    assert registry.coverage()["missing_required"] == []
    assert custom.id in registry.coverage()["by_tag"]["sqli"]


def test_duplicate_registration_is_rejected():
    registry = rr.RecipeRegistry([rr.get_recipe("sqli")])
    with pytest.raises(ValueError):
        registry.register(rr.get_recipe("sqli"))
    replaced = rr.RecipeRegistry()
    replaced.register(rr.get_recipe("sqli"))
    updated = dataclasses.replace(rr.get_recipe("sqli"), version="1.2.3")
    replaced.register(updated, replace=True)
    assert replaced.get("sqli").version == "1.2.3"


def test_invalid_recipe_references_are_reported_by_validate():
    bad = dataclasses.replace(
        rr.get_recipe("sqli"),
        id="bad-recipe",
        version="1.0",
        status="weird",
        playbooks=("no-such-playbook",),
        specialist_adapters=("no-such-adapter",),
        verifiers=("verify_nope",),
        oracles=("no-such-oracle",),
        tools=("no_such_tool",),
        roles=("no_such_role",),
        owasp_ids=("ASI99",),
    )
    registry = rr.RecipeRegistry([*rr.RECIPES, bad])
    errors = registry.validate()
    joined = "\n".join(errors)
    for needle in ("引用未知 playbook", "引用未知 specialist adapter", "引用未知 verifier",
                   "引用未知 oracle 能力", "引用未知 worker 工具", "version 非 semver",
                   "status 非法", "role 未在 web_capability_pack.KNOWN_ROLES", "引用未知 ASI"):
        assert needle in joined, needle
    assert not registry.validation_report()["ok"]
    # the broken entry must not be silently hidden by show()
    shown = registry.show("bad-recipe")
    assert shown["complete"] is False
    assert shown["missing"]["playbooks"] == ["no-such-playbook"]
    assert shown["missing"]["verifiers"] == ["verify_nope"]
    assert shown["missing"]["tools"] == ["no_such_tool"]


def test_missing_required_recipes_are_reported():
    registry = rr.RecipeRegistry([rr.get_recipe("sqli")])
    errors = registry.validate()
    assert any("缺少必需 recipe" in error for error in errors)
    assert registry.coverage()["missing_required"] == [rid for rid in rr.REQUIRED_RECIPE_IDS if rid != "sqli"]


def test_recipe_metadata_apart_from_references_has_no_duplicate_playbook_bodies():
    # Recipes are references + contracts, not copies of playbook stages/actions.
    for recipe in rr.recipes():
        data = recipe.as_dict()
        assert "stages" not in data
        assert "actions" not in data
        assert "stage_ids" not in data
        assert len(data["evidence_contract"]) >= 3


# --------------------------------------------------------------------------- #
# Manifest / CLI
# --------------------------------------------------------------------------- #
def test_manifest_is_deterministic_and_complete():
    first = rr.manifest()
    second = rr.manifest()
    assert first == second
    assert first["schema"] == rr.SCHEMA
    assert first["registry_version"] == rr.REGISTRY_VERSION
    assert first["recipe_count"] == 11
    assert len(first["recipes"]) == 11
    assert first["coverage"]["playbook_coverage_ratio"] == 1.0
    assert first["validation"]["ok"] is True
    assert first["aliases"]["spa"] == "modern-web"
    assert "qsight.core.web_capability_pack" in first["sources"]["playbooks"]
    assert "agent_security_pack" in " ".join(first["sources"]["agent_security"])


def test_cli_list_show_validate(capsys):
    assert rr.main(["list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["registry_version"] == rr.REGISTRY_VERSION
    assert len(payload["recipes"]) == 11
    assert {card["id"] for card in payload["recipes"]} >= set(rr.REQUIRED_RECIPE_IDS)

    assert rr.main(["list", "--tag", "ssrf", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert [card["id"] for card in filtered["recipes"]] == ["ssrf"]

    assert rr.main(["list", "--tech", "graphql", "--json"]) == 0
    assert [card["id"] for card in json.loads(capsys.readouterr().out)["recipes"]] == ["idor", "modern-web"]

    assert rr.main(["show", "sqli", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["id"] == "sqli"
    assert shown["complete"] is True
    assert [pb["id"] for pb in shown["resolved"]["playbooks"]] == ["sqli_nosqli", "blind_oracle"]

    assert rr.main(["show", "spa", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["id"] == "modern-web"

    assert rr.main(["show", "does-not-exist"]) == 2
    captured = capsys.readouterr()
    assert "未找到 recipe" in captured.err

    assert rr.main(["validate", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True and report["errors"] == []

    assert rr.main(["validate"]) == 0
    assert "validate: OK" in capsys.readouterr().out

    assert rr.main(["list"]) == 0
    text = capsys.readouterr().out
    assert "sqli@1.0.0" in text and "ai-agent-security@1.0.0" in text
