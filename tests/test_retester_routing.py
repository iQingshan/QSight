"""Retester routing: credential/session tools, system prompt, and authenticated proof."""

from __future__ import annotations

import json

from langchain_core.tools import StructuredTool

from qsight.graphs import retester


EXPECTED_TOOLS = {
    "http_request", "bash", "record_fact", "search_experience", "run_oracle",
    "list_credentials", "verify_takeover", "verify_session",
}


def _session_output(kind: str, verdict: str) -> str:
    return json.dumps({
        "kind": kind,
        "verdict": verdict,
        "protected_url": "http://target/ops/events.php",
    }, ensure_ascii=False)


def test_retester_tool_names_include_credentials_and_session_verifiers():
    assert set(retester.RETESTER_TOOL_NAMES) == EXPECTED_TOOLS
    assert {
        "http_request", "bash", "record_fact", "search_experience", "run_oracle",
    } <= set(retester.RETESTER_TOOL_NAMES)
    assert {
        "list_credentials", "verify_takeover", "verify_session",
    } <= set(retester.RETESTER_TOOL_NAMES)


def test_reproduced_ok_treats_authenticated_takeover_and_session_as_evidence():
    evidence = "GET http://target/ops/events.php 返回操作日志"
    assert retester.reproduced_ok(
        evidence, _session_output("takeover", "authenticated"), "仍可复现") is True
    assert retester.reproduced_ok(
        "", _session_output("session", "authenticated"), "仍可复现") is True


def test_reproduced_ok_does_not_count_not_authenticated_as_evidence():
    evidence = "GET http://target/ops/events.php 返回操作日志"
    assert retester.reproduced_ok(
        evidence, _session_output("takeover", "not_authenticated"), "仍可复现") is False
    assert retester.reproduced_ok(
        evidence, _session_output("session", "not_authenticated"), "仍可复现") is False
    assert retester.reproduced_ok(
        evidence,
        json.dumps({"verdict": "not_authenticated",
                    "url": "http://target/ops/events.php"}),
        "仍可复现") is False


def test_build_retester_graph_binds_only_retester_tool_names(monkeypatch):
    def dummy(name: str):
        async def run(x: str = "") -> str:
            return name

        return StructuredTool.from_function(coroutine=run, name=name, description=name)

    worker_names = sorted(EXPECTED_TOOLS | {"report_finding", "verify_finding", "list_assets"})
    monkeypatch.setattr(retester, "build_worker_tools",
                        lambda ctx: [dummy(name) for name in worker_names])

    class _Model:
        def __init__(self) -> None:
            self.bound: list[str] = []

        def bind_tools(self, tools):
            self.bound = [t.name for t in tools]
            return self

    model = _Model()
    graph = retester.build_retester_graph(model=model, store=object(), ctx=object())
    assert graph is not None
    assert set(model.bound) == EXPECTED_TOOLS
    assert "report_finding" not in model.bound
    assert "verify_finding" not in model.bound
