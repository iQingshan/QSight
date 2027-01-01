"""Unified tool guard / role boundary integration tests (task-25)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from qsight.core import output_store, tool_guard as tg
from qsight.core import tools as T


class FakeStore:
    def __init__(self) -> None:
        self.runs: list[tuple] = []
        self.activities: list[tuple] = []

    async def record_tool_run(self, *args, **kwargs) -> None:
        self.runs.append(args)

    async def record_tool_io(self, *args, **kwargs) -> None:
        return None

    async def add_activity(self, *args, **kwargs) -> None:
        self.activities.append(args)

    async def get_setting(self, *args, **kwargs):
        return {}

    async def set_setting(self, *args, **kwargs) -> None:
        return None

    async def audit(self, *args, **kwargs) -> None:
        return None

    async def record_fact(self, *args, **kwargs) -> None:
        return None


class FakeCtx:
    def __init__(self, role: str = "worker", *, role_mode: str = "advisory",
                 guard_mode: str = "shadow") -> None:
        self.store = FakeStore()
        self.task_id = "t_guard"
        self.intent_id = 7
        self.extra = {"role": role} if role else {}
        self.settings = SimpleNamespace(role_boundary_mode=role_mode, tool_guard_mode=guard_mode)
        self.workdir = "."
        self.policy = SimpleNamespace(check_url=lambda url: None)


class CmdArgs(BaseModel):
    command: str = ""


def _tool(fn, name: str = "bash", args_schema=CmdArgs) -> StructuredTool:
    return StructuredTool.from_function(coroutine=fn, name=name, description="test tool",
                                        args_schema=args_schema)


def test_source_classification_covers_all_channels():
    assert tg.source_for_tool("record_fact") == "builtin"
    assert tg.source_for_tool("finish_intent") == "builtin"
    assert tg.source_for_tool("mcp_srv_search") == "mcp"
    assert tg.source_for_tool("bash") == "shell"
    assert tg.source_for_tool("service") == "shell"
    assert tg.source_for_tool("http_request") == "http"
    assert tg.source_for_tool("probe_http") == "http"
    assert tg.source_for_tool("web_fetch") == "http"
    assert tg.source_for_tool("browser") == "browser"
    assert tg.source_for_tool("browse") == "browser"
    assert tg.source_for_tool("graph_walk") == "plugin"
    assert tg.source_for_tool("ffuf_scan") == "plugin"
    assert tg.source_for_tool("subagent_run") == "custom"
    assert tg.source_for_tool("fetch_output") == "custom"
    # metadata override wins (e.g. a future plugin registers under a custom name)
    assert tg.source_for_tool("my_thing", metadata={"source": "plugin"}) == "plugin"
    assert tg.classify_source("mcp_a_b") == "mcp"
    assert tg.get_source("bash") == "shell"
    assert tg.tool_source("browser") == "browser"


def test_guard_mode_resolution_and_actual_role():
    assert tg.guard_mode(SimpleNamespace(tool_guard_mode="off")) == "off"
    assert tg.guard_mode(SimpleNamespace(tool_guard_mode="enforce")) == "enforce"
    assert tg.guard_mode(SimpleNamespace(tool_guard_mode="shadow")) == "shadow"
    assert tg.guard_mode(SimpleNamespace(tool_guard_mode="bogus")) == "shadow"
    assert tg.tool_guard_mode(SimpleNamespace()) == "shadow"

    assert tg.actual_role(FakeCtx("verifier"), default="worker") == "verifier"
    assert tg.actual_role(FakeCtx(""), default="planner") == "planner"
    assert tg.actual_role(SimpleNamespace(extra={}), default="planner") == "planner"


@pytest.mark.asyncio
async def test_advisory_records_would_block_without_blocking():
    ctx = FakeCtx("verifier", role_mode="advisory", guard_mode="shadow")
    d = await tg.admit(ctx, "bash", {"command": "id"}, role="worker")
    assert d.allowed is True
    assert d.would_block is True
    assert d.blocked_by == ""  # advisory never sets a blocking decision
    assert d.role == "verifier"
    assert d.source == "shell"
    assert d.role_mode == "advisory" and d.mode == "shadow"
    assert d.recorded is True
    assert len(ctx.store.runs) == 1
    row = ctx.store.runs[0]
    assert row[2] == "bash" and row[5] == "guard_shadow" and row[3] == 0
    assert "role_denied:verifier:bash" in row[6]
    status = tg.guard_status(ctx)
    assert status["would_block"] == 1 and status["blocked"] == 0


@pytest.mark.asyncio
async def test_role_enforce_blocks_and_writes_guard_block_ledger():
    ctx = FakeCtx("verifier", role_mode="enforce", guard_mode="shadow")
    d = await tg.admit(ctx, "bash", {"command": "id"}, role="worker")
    assert d.allowed is False
    assert d.blocked_by == "role_policy"
    assert d.would_block is True
    assert "角色边界" in d.message and "bash" in d.message
    assert d.recorded is True
    row = ctx.store.runs[0]
    assert row[5] == "guard_block" and row[3] == 0
    assert tg.guard_status(ctx)["blocked"] == 1


@pytest.mark.asyncio
async def test_tool_guard_enforce_also_blocks_role_violation_when_role_advisory():
    ctx = FakeCtx("verifier", role_mode="advisory", guard_mode="enforce")
    d = await tg.admit(ctx, "bash", {"command": "id"}, role="worker")
    assert d.allowed is False and d.blocked_by == "role_policy"


@pytest.mark.asyncio
async def test_shadow_allows_worker_tools_and_records_no_noise():
    ctx = FakeCtx("worker")
    d = await tg.admit(ctx, "bash", {"command": "id"}, role="worker")
    assert d.allowed is True and d.would_block is False
    assert d.record_normal is False
    assert ctx.store.runs == []


@pytest.mark.asyncio
async def test_guard_off_and_role_off_is_a_noop():
    ctx = FakeCtx("verifier", role_mode="off", guard_mode="off")
    d = await tg.admit(ctx, "bash", {"command": "id"}, role="worker")
    assert d.allowed is True and d.would_block is False
    assert d.mode == "off" and d.role_mode == "off"
    assert ctx.store.runs == []


@pytest.mark.asyncio
async def test_mcp_call_gets_tool_run_with_source_and_risk():
    ctx = FakeCtx("worker")
    d = await tg.admit(ctx, "mcp_srv_search", {"query": "x"}, role="worker")
    assert d.allowed is True
    assert d.source == "mcp"
    assert d.record_normal is True
    assert d.risk.get("opaque_remote") is True
    await tg.note_result(ctx, d, ms=12, ok=True)
    assert len(ctx.store.runs) == 1
    row = ctx.store.runs[0]
    assert row[2] == "mcp_srv_search" and row[3] == 1 and row[5] == "allow"
    assert "source=mcp" in row[6] and "opaque_remote=true" in row[6]
    assert row[4] == 12


@pytest.mark.asyncio
async def test_fetch_output_and_probe_http_are_recorded():
    ctx = FakeCtx("worker")
    d = await tg.admit(ctx, "fetch_output", {"id": "abc"}, role="worker")
    assert d.source == "custom" and d.record_normal is True
    await tg.note_result(ctx, d, ms=3, ok=True)
    d2 = await tg.admit(ctx, "probe_http", {"url": "http://127.0.0.1/"}, role="worker")
    assert d2.source == "http" and d2.record_normal is True
    await tg.note_result(ctx, d2, ms=5, ok=True)
    assert [r[2] for r in ctx.store.runs] == ["fetch_output", "probe_http"]
    assert all(r[5] == "allow" for r in ctx.store.runs)


@pytest.mark.asyncio
async def test_existing_safety_fence_still_blocks_in_shadow_mode(monkeypatch):
    ctx = FakeCtx("worker", role_mode="advisory", guard_mode="shadow")

    async def blocked_preflight(*args, **kwargs):
        return SimpleNamespace(allowed=False, effect="approval_required",
                               reason="no_scoped_grant:none",
                               message="[已拦·安全围栏] test")

    monkeypatch.setattr("qsight.core.safety_fence.preflight", blocked_preflight)
    d = await tg.admit(ctx, "probe_http", {"url": "http://x/", "method": "POST"},
                       role="worker", apply_existing=True, policy_tool="http_request")
    assert d.allowed is False
    assert d.blocked_by == "safety_fence"
    assert "[已拦·安全围栏]" in d.message
    assert ctx.store.runs and ctx.store.runs[0][5] == "guard_block"


@pytest.mark.asyncio
async def test_guard_call_blocks_before_running_and_runs_allowed(monkeypatch):
    called = {"n": 0}

    async def fn() -> str:
        called["n"] += 1
        return "ok"

    ctx = FakeCtx("verifier", role_mode="enforce", guard_mode="shadow")
    out = await tg.guard_call(ctx, "bash", {"command": "id"}, fn, role="worker")
    assert "角色边界" in out and called["n"] == 0

    ctx2 = FakeCtx("worker", role_mode="enforce", guard_mode="shadow")
    out2 = await tg.guard_call(ctx2, "mcp_x_y", {}, fn, role="worker")
    assert out2 == "ok" and called["n"] == 1
    assert ctx2.store.runs and ctx2.store.runs[0][2] == "mcp_x_y"


@pytest.mark.asyncio
async def test_instrument_uses_real_subrole_not_builder_default():
    called = {"n": 0}

    async def fn(command: str = "") -> str:
        called["n"] += 1
        return "ok"

    ctx = FakeCtx("verifier", role_mode="enforce", guard_mode="shadow")
    wrapped = T._instrument(ctx, [_tool(fn)], role="worker")[0]
    out = await wrapped.coroutine(command="id")
    assert "角色边界" in out
    assert "verifier" in out
    assert called["n"] == 0
    assert ctx.store.runs and ctx.store.runs[0][5] == "guard_block"


def test_mcp_tools_are_marked_and_classified_as_mcp():
    ctx = SimpleNamespace(
        mcp_servers={"srv": {"url": "http://127.0.0.1:9999/mcp", "token": ""}},
        mcp_tool_cache={"srv": {"tools": [{"name": "lookup", "description": "d",
                                           "inputSchema": {"type": "object"}}]}},
    )
    tools = T._mcp_tools(ctx)
    assert [t.name for t in tools] == ["mcp_srv_lookup"]
    assert tools[0].metadata.get("source") == "mcp"
    assert tg.source_for_tool(tools[0].name, tool=tools[0]) == "mcp"


def test_fetch_output_tool_carries_custom_source_for_guard():
    tool = output_store.make_fetch_tool(SimpleNamespace())
    assert tool.name == "fetch_output"
    assert tool.metadata.get("source") == "custom"
    assert tg.source_for_tool(tool.name, tool=tool) == "custom"


@pytest.mark.asyncio
async def test_subagent_forwards_allowed_tools_and_enforces_child_roles(monkeypatch):
    import qsight.graphs.subagents as sa
    import qsight.graphs.worker as worker_mod

    captured: dict = {}
    calls = {"build": 0}

    class FakeGraph:
        async def ainvoke(self, state, cfg):
            return {"results": [{"terminal": "completed", "steps": 1,
                                 "self_eval": {"done": True}}]}

    def fake_build(**kwargs):
        calls["build"] += 1
        captured.update(kwargs)
        return FakeGraph()

    monkeypatch.setattr(worker_mod, "build_worker_subgraph", fake_build)

    class Parent:
        def __init__(self, role: str, role_mode: str):
            self.store = FakeStore()
            self.task_id = "t_parent"
            self.intent_id = 3
            self.extra = {"role": role}
            self.settings = SimpleNamespace(role_boundary_mode=role_mode,
                                            tool_guard_mode="shadow")

        def derive(self, **over):
            child = SimpleNamespace(store=self.store, task_id=self.task_id,
                                    intent_id=0, extra={}, settings=self.settings,
                                    worker="subagent")
            return child

    allowed = {"read_file", "record_fact"}
    res = await sa.run_subagent(
        model=SimpleNamespace(), parent_ctx=Parent("worker", "enforce"),
        role="critic", objective="review evidence", allowed_tools=allowed)
    assert res["ok"] is True
    assert calls["build"] == 1
    assert captured["allowed_tools"] == allowed
    assert captured["ctx"].extra["role"] == "critic"

    # verifier -> exploit_builder is outside the verifier child allow-list.
    res2 = await sa.run_subagent(
        model=SimpleNamespace(), parent_ctx=Parent("verifier", "enforce"),
        role="exploit_builder", objective="write exploit")
    assert res2["ok"] is False and "角色边界" in res2["error"]
    assert calls["build"] == 1
    assert res2["role"] == "exploit_builder" if "role" in res2 else True

    # advisory only records; the subagent is still created.
    res3 = await sa.run_subagent(
        model=SimpleNamespace(), parent_ctx=Parent("verifier", "advisory"),
        role="exploit_builder", objective="write exploit")
    assert res3["ok"] is True
    assert calls["build"] == 2
