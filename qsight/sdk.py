"""Small, dependency-light Python SDK for QSight's REST API.

This is a deliberately thin client (not a second control plane): it wraps the
same `/api` endpoints the UI/CLI use, including the 2027 frontier read models
(frontier status, run summary, artifact preview/export, campaign, acceptance,
Agent Security, benchmarks, recipes). It does not bypass scope/approval or
auto-start tasks.

Usage::

    from qsight.sdk import QSightClient

    client = QSightClient("http://127.0.0.1:8787", token="...")
    print(client.get_frontier_status())
    client.create_assessment(goal="...", scope=["https://authorized.example"])

Environment fallbacks: ``QSIGHT_BASE_URL`` and ``QSIGHT_TOKEN``.
"""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import quote

import httpx


class QSightSDKError(RuntimeError):
    def __init__(self, status: int, message: str, payload: Any = None) -> None:
        super().__init__(f"QSight SDK {status}: {message}")
        self.status = status
        self.payload = payload


class QSightClient:
    """Synchronous REST client. Use ``httpx.AsyncClient`` directly for async apps."""

    def __init__(self, base_url: str = "", token: str = "", *, timeout: float = 30.0,
                 transport: httpx.BaseTransport | None = None) -> None:
        self.base_url = (base_url or os.environ.get("QSIGHT_BASE_URL")
                         or "http://127.0.0.1:8787").rstrip("/")
        self.token = token or os.environ.get("QSIGHT_TOKEN", "")
        self.timeout = timeout
        self.transport = transport

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def _request(self, method: str, path: str, *, json_body: Any = None,
                 params: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}{path}"
        kwargs: dict[str, Any] = {"headers": self.headers, "timeout": self.timeout}
        if params:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body
        with httpx.Client(transport=self.transport) as client:
            resp = client.request(method, url, **kwargs)
        try:
            payload = resp.json()
        except Exception:
            payload = resp.text
        if resp.status_code >= 400:
            message = payload.get("detail") if isinstance(payload, dict) else str(payload)
            raise QSightSDKError(resp.status_code, str(message)[:500], payload)
        return payload

    # ---- health / tasks -------------------------------------------------
    def health(self) -> dict[str, Any]:
        return self._request("GET", "/api/health")

    def create_assessment(self, *, goal: str, scope: list[str], title: str = "",
                          success_criteria: str = "", category: str = "general",
                          autostart: bool = False) -> dict[str, Any]:
        body: dict[str, Any] = {
            "title": title, "goal": goal, "scope": scope,
            "success_criteria": success_criteria, "category": category,
            "autostart": bool(autostart),
        }
        return self._request("POST", "/api/tasks", json_body=body)

    def get_task(self, task_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/tasks/{quote(task_id, safe='')}")

    # ---- frontier read models / actions ---------------------------------
    def get_frontier_status(self) -> dict[str, Any]:
        return self._request("GET", "/api/frontier/status")

    def get_run_summary(self, task_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/tasks/{quote(task_id, safe='')}/run-summary")

    def preview_artifact(self, task_id: str, *, public: bool = True) -> dict[str, Any]:
        return self._request("GET", f"/api/tasks/{quote(task_id, safe='')}/artifact",
                             params={"public": "true" if public else "false"})

    def export_artifact(self, task_id: str, *, public: bool = True,
                        include_evidence: bool = False, include_events: bool = True,
                        include_trace: bool = True, reason: str = "sdk") -> dict[str, Any]:
        return self._request("POST", f"/api/tasks/{quote(task_id, safe='')}/artifact",
                             json_body={"public": public, "include_evidence": include_evidence,
                                        "include_events": include_events,
                                        "include_trace": include_trace, "reason": reason})

    def record_acceptance(self, task_id: str, *, decision: str = "accepted",
                          reviewer: str = "operator", notes: str = "",
                          report_digest: str = "", evidence_digest: str = "") -> dict[str, Any]:
        return self._request("POST", f"/api/tasks/{quote(task_id, safe='')}/acceptance",
                             json_body={"decision": decision, "reviewer": reviewer,
                                        "notes": notes, "report_digest": report_digest,
                                        "evidence_digest": evidence_digest})

    def get_acceptance(self, task_id: str, *, limit: int = 50) -> dict[str, Any]:
        return self._request("GET", f"/api/tasks/{quote(task_id, safe='')}/acceptance",
                             params={"limit": int(limit)})

    def get_campaign(self, task_id: str, *, include_business: bool = False,
                     extra_tasks: list[str] | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"include_business": "true" if include_business else "false"}
        if extra_tasks:
            params["extra_tasks"] = ",".join(extra_tasks)
        return self._request("GET", f"/api/tasks/{quote(task_id, safe='')}/campaign",
                             params=params)

    def get_longhorizon_shadow(self, task_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/tasks/{quote(task_id, safe='')}/longhorizon")

    def sync_longhorizon(self, task_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/tasks/{quote(task_id, safe='')}/longhorizon/sync",
                             json_body={})

    def assess_agent_bundle(self, bundle: dict[str, Any], *, target: str = "",
                            include_live_bridge: bool = False) -> dict[str, Any]:
        return self._request("POST", "/api/frontier/agent-security/assess",
                             json_body={"bundle": bundle, "target": target,
                                        "include_live_bridge": include_live_bridge})

    def audit_mcp_tools(self, tools: list[dict[str, Any]] | dict[str, Any],
                        *, config: dict[str, Any] | None = None,
                        server_name: str = "") -> dict[str, Any]:
        body: dict[str, Any] = {"tools": tools, "server_name": server_name}
        if config is not None:
            body["config"] = config
        return self._request("POST", "/api/frontier/agent-security/mcp-audit", json_body=body)

    def list_benchmarks(self) -> dict[str, Any]:
        return self._request("GET", "/api/frontier/bench/registry")

    def list_benchmark_artifacts(self) -> dict[str, Any]:
        return self._request("GET", "/api/frontier/bench/artifacts")

    def list_recipes(self) -> dict[str, Any]:
        return self._request("GET", "/api/frontier/recipes")

    def skills_audit(self) -> dict[str, Any]:
        return self._request("GET", "/api/frontier/skills/audit")

    def memory_audit(self) -> dict[str, Any]:
        return self._request("GET", "/api/frontier/memory/audit")


__all__ = ["QSightClient", "QSightSDKError"]


def _main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="QSight SDK quick CLI")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--token", default="")
    ap.add_argument("command", choices=["status", "benchmarks", "recipes", "skills"], nargs="?",
                    default="status")
    ap.add_argument("--task", default="")
    args = ap.parse_args(argv)
    client = QSightClient(args.base_url, args.token)
    if args.command == "status":
        data = client.get_frontier_status()
    elif args.command == "benchmarks":
        data = client.list_benchmarks()
    elif args.command == "recipes":
        data = client.list_recipes()
    else:
        data = client.skills_audit()
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
