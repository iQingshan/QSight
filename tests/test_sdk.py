"""Thin Python SDK contract tests (no network)."""

from __future__ import annotations

import json

import httpx
import pytest

from qsight.sdk import QSightClient, QSightSDKError


def _client(handler):
    return QSightClient("http://qsight.test", token="tok", transport=httpx.MockTransport(handler))


def test_sdk_headers_and_frontier_endpoints():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.headers.get("authorization"),
                     str(request.url.query)))
        if request.url.path == "/api/frontier/status":
            return httpx.Response(200, json={"schema": "qsight.frontier_status/1.0"})
        if request.url.path == "/api/tasks/t1/artifact":
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/api/tasks/t1/run-summary":
            return httpx.Response(200, json={"task_id": "t1", "scorecard": {}})
        return httpx.Response(200, json={"ok": True})

    client = _client(handler)
    assert client.get_frontier_status()["schema"].startswith("qsight.frontier_status")
    client.export_artifact("t1", public=True)
    client.get_run_summary("t1")
    client.record_acceptance("t1", decision="accepted", reviewer="r")
    client.get_campaign("t1", extra_tasks=["t2"])
    client.assess_agent_bundle({"system_prompt": "hi"})
    client.audit_mcp_tools([{"name": "safe_search", "description": "Search"}])
    client.list_benchmarks()
    client.list_recipes()
    assert all(item[2] == "Bearer tok" for item in seen)
    paths = [item[1] for item in seen]
    assert "/api/frontier/status" in paths
    assert "/api/tasks/t1/artifact" in paths
    assert "/api/tasks/t1/run-summary" in paths
    assert "/api/tasks/t1/acceptance" in paths
    assert "/api/frontier/agent-security/assess" in paths
    assert "/api/frontier/bench/registry" in paths
    # extra_tasks is forwarded as a comma-separated list.
    assert any("extra_tasks=t2" in item[3] for item in seen)


def test_sdk_error_surfaces_status_and_detail():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "task not found"})

    client = _client(handler)
    with pytest.raises(QSightSDKError) as exc:
        client.get_task("missing")
    assert exc.value.status == 404
    assert "task not found" in str(exc.value)


def test_sdk_request_body_contracts():
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append((request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(200, json={"ok": True})

    client = _client(handler)
    client.create_assessment(goal="authorized assessment", scope=["https://authorized.test"])
    client.export_artifact("t1", public=False, include_evidence=True, reason="audit")
    client.assess_agent_bundle({"system_prompt": "hello"}, target="agent-a")
    assert bodies[0][0] == "/api/tasks"
    assert bodies[0][1]["scope"] == ["https://authorized.test"]
    assert bodies[0][1]["autostart"] is False
    assert bodies[1][1]["public"] is False and bodies[1][1]["include_evidence"] is True
    assert bodies[2][0] == "/api/frontier/agent-security/assess"
    assert bodies[2][1]["target"] == "agent-a"
