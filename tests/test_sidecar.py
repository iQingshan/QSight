"""Finding Sidecar: read-only boundary, action gating, proposals and writeback safety."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from langchain_core.messages import AIMessageChunk

from qsight.api.routes import chat as chat_route
from qsight.core import runtime_hints, safety
from qsight.core.chat_runtime import ChatRuntime
from qsight.core.sidecar_tools import SidecarContext, build_sidecar_tools
from qsight.core.terminal import QSightError
from qsight.db.store import Store


def _settings(tmp_path: Path, **over: Any) -> SimpleNamespace:
    vals = dict(
        chat_max_turns=4, sidecar_max_turns=4, sidecar_action_enabled=True,
        sidecar_writeback_enabled=True, workspace_dir=tmp_path / "ws",
        data_dir=tmp_path / "data", allow_private_targets=True,
        chat_tool_timeout_s=5.0,
    )
    vals.update(over)
    return SimpleNamespace(**vals)


def _chunk(text: str, *, usage: tuple[int, int] | None = None) -> AIMessageChunk:
    kw: dict[str, Any] = {"content": text}
    if usage is not None:
        kw["usage_metadata"] = {"input_tokens": usage[0], "output_tokens": usage[1],
                                "total_tokens": usage[0] + usage[1]}
    return AIMessageChunk(**kw)


def _tool_chunk(name: str, args: dict, call_id: str = "call_1") -> AIMessageChunk:
    return AIMessageChunk(
        content="",
        tool_call_chunks=[{"name": name, "args": json.dumps(args, ensure_ascii=False),
                           "id": call_id, "index": 0}],
    )


class FakeStreamingModel:
    """脚本：每个 turn 一组 AIMessageChunk；允许多包一层 turn 列表。"""

    def __init__(self, turns: list[list[Any]]):
        self.turns = list(turns)
        if (len(self.turns) == 1 and isinstance(self.turns[0], list)
                and self.turns[0] and all(isinstance(x, list) for x in self.turns[0])):
            self.turns = list(self.turns[0])
        self.i = 0
        self.tools: list[str] = []
        self.seen_messages: list[Any] = []

    def bind_tools(self, tools: Any, **kwargs: Any) -> "FakeStreamingModel":
        self.tools = [getattr(t, "name", str(t)) for t in tools]
        return self

    async def astream(self, messages: Any, *args: Any, **kwargs: Any):
        self.seen_messages.append(list(messages))
        if self.i >= len(self.turns):
            raise RuntimeError("fake model script exhausted")
        turn = self.turns[self.i]
        self.i += 1
        for chunk in turn:
            yield chunk


class FakeManager:
    def __init__(self, store: Store):
        self.store = store
        self.calls: list[tuple[str, Any]] = []
        self.created: list[str] = []

    async def create_task(self, **kw: Any) -> dict:
        self.calls.append(("create_task", kw))
        task = await self.store.create_task(
            title=kw.get("title") or kw.get("goal", "")[:60],
            goal=kw.get("goal", ""), scope=list(kw.get("scope") or []))
        self.created.append(task["id"])
        return task

    async def pause(self, task_id: str) -> None:
        self.calls.append(("pause", task_id))

    async def resume(self, task_id: str) -> None:
        self.calls.append(("resume", task_id))

    async def stop(self, task_id: str) -> None:
        self.calls.append(("stop", task_id))

    async def continue_task(self, task_id: str, message: str = "") -> dict:
        self.calls.append(("continue_task", task_id))
        return {"ok": True}


def _make_app(store: Store, settings: Any, model: Any) -> tuple[FastAPI, ChatRuntime, Any]:
    manager = FakeManager(store)
    app = FastAPI()

    @app.exception_handler(QSightError)
    async def _qs_error(_req: Request, exc: QSightError):
        return JSONResponse({"error": exc.message, "hint": exc.hint}, status_code=exc.status)

    app.include_router(chat_route.router)
    app.state.store = store
    app.state.settings = settings
    app.state.manager = manager
    runtime = ChatRuntime(store=store, manager=manager, settings=settings,
                          model_resolver=lambda cfg, session: (model, {"model": "fake-sidecar"}))
    app.state.chat_runtime = runtime
    return app, runtime, manager


def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _parse_sse(text: str) -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        if not block.strip() or block.lstrip().startswith(":"):
            continue
        event = "message"
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            out.append((event, json.loads("\n".join(data_lines))))
    return out


@pytest.fixture
async def store(tmp_path: Path):
    st = Store(tmp_path / "sidecar.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
def settings(tmp_path: Path):
    return _settings(tmp_path)


async def _seed(store: Store, title: str = "SQLi in login") -> tuple[dict, dict]:
    task = await store.create_task(title="t", goal="test target", scope=["example.com"])
    f = await store.report_finding_ex(task["id"], 0, title, "high", "evidence text", endpoint="/login")
    return task, f


READ_TOOLS = {"get_finding", "get_proof", "get_exchange", "search_traffic",
              "list_facts", "get_goal", "get_scope"}
ACTION_TOOLS = {"probe_http", "oast_new", "oast_check", "propose_hint",
                "propose_sub_finding", "propose_new_task", "propose_new_evidence"}


async def test_read_toolset_has_no_action_or_write_tools(store, settings):
    task, f = await _seed(store)
    read_ctx = SidecarContext(store=store, manager=None, settings=settings,
                              task_id=task["id"], finding_id=f["id"], mode="read")
    read_names = {t.name for t in build_sidecar_tools(read_ctx)}
    assert read_names == READ_TOOLS
    assert not (read_names & ACTION_TOOLS)
    action_ctx = SidecarContext(store=store, manager=None, settings=settings,
                                task_id=task["id"], finding_id=f["id"], mode="action")
    action_names = {t.name for t in build_sidecar_tools(action_ctx)}
    assert action_names == READ_TOOLS | ACTION_TOOLS
    # 行动开关关闭时，即使 ctx.mode=action 也不得暴露行动工具
    off = _settings(Path("/nonexistent"), sidecar_action_enabled=False)
    off_ctx = SidecarContext(store=store, manager=None, settings=off,
                             task_id=task["id"], finding_id=f["id"], mode="action")
    assert {t.name for t in build_sidecar_tools(off_ctx)} == READ_TOOLS


async def test_read_run_uses_only_read_tools_prompt_and_valid_citations(store, settings):
    task, f = await _seed(store, "SQLi in login")
    model = FakeStreamingModel([
        [_tool_chunk("get_finding", {"finding_id": 0}, "c_read")],
        [_chunk(f"Confirmed from finding#{f['id']} and traffic#999; proof:po_missing "
                f"and finding#{f['id']}.", usage=(10, 8))],
    ])
    app, runtime, _ = _make_app(store, settings, model)
    async with _client(app) as client:
        created = (await client.post("/api/chat/sessions", json={"finding_id": f["id"]})).json()
        sid = created["session"]["id"]
        assert created["session"]["mode"] == "read"
        resp = await client.post("/api/chat/stream", json={"session_id": sid, "message": "analyze"})
        events = _parse_sse(resp.text)
    assert events[0][0] == "session" and events[-1][0] == "done"
    # 只读工具面来自运行时实际 bind_tools；无 probe/提案
    assert set(model.tools) == READ_TOOLS
    tool_names = {d["tool"] for n, d in events if n == "tool.start"}
    assert tool_names == {"get_finding"}
    # 引用：只保留真实且同 task 的 finding；伪 traffic/proof 丢弃
    citations = events[-1][1]["message"]["citations"]
    assert [(c["kind"], c["ref"], c["target_id"]) for c in citations] == [
        ("finding", f"finding#{f['id']}", f["id"])]
    citation_events = [d for n, d in events if n == "citation"]
    assert len(citation_events) == 1 and citation_events[0]["kind"] == "finding"
    # system 固定只读与引用规则 + 焦点摘要
    system = str(getattr(model.seen_messages[0][0], "content", ""))
    assert "只读模式" in system and "finding#<id>" in system and "SQLi in login" in system
    # 只读没有副作用：只新增 chat 消息，不产生 finding/task 变更
    assert len(await store.list_findings(task["id"])) == 1
    assert len(await store.list_tasks()) == 1
    assert await store._fetchall(
        "SELECT * FROM sidecar_evidence WHERE session_id=?", (sid,)) == []
    assert await store._fetchall(
        "SELECT * FROM chat_proposals WHERE session_id=?", (sid,)) == []
    # tool 输出确被 untrusted_data 围栏包裹
    tool_result = next(d for n, d in events if n == "tool.result")
    assert "<untrusted_data" in tool_result["result_excerpt"]


async def test_action_mode_requires_confirm_and_feature_flag(store, settings):
    task, f = await _seed(store)
    model = FakeStreamingModel([])
    app, runtime, _ = _make_app(store, settings, model)
    async with _client(app) as client:
        created = (await client.post("/api/chat/sessions", json={"finding_id": f["id"]})).json()
        sid = created["session"]["id"]
        # 缺 confirm
        r = await client.patch(f"/api/chat/sessions/{sid}", json={"mode": "action"})
        assert r.status_code == 400 and "confirm" in r.json()["error"]
        # 创建时直接 action 也必须 confirm
        r = await client.post("/api/chat/sessions", json={"finding_id": f["id"], "mode": "action"})
        assert r.status_code == 400
        # 功能开关关闭
        settings.sidecar_action_enabled = False
        r = await client.patch(f"/api/chat/sessions/{sid}", json={"mode": "action", "confirm": True})
        assert r.status_code == 400 and "行动模式未启用" in r.json()["error"]
        r = await client.post("/api/chat/sessions",
                              json={"finding_id": f["id"], "mode": "action", "confirm": True})
        assert r.status_code == 400
        # 重新开启，显式确认后可切到 action；切回 read 不需要 confirm
        settings.sidecar_action_enabled = True
        r = await client.patch(f"/api/chat/sessions/{sid}", json={"mode": "action", "confirm": True})
        assert r.status_code == 200 and r.json()["session"]["mode"] == "action"
        assert r.json()["session"]["policy"]["read_only"] is False
        r = await client.patch(f"/api/chat/sessions/{sid}", json={"mode": "read"})
        assert r.status_code == 200 and r.json()["session"]["mode"] == "read"
        # 普通 chat 会话不允许切到 read/action；无 finding 不允许新建 read/action
        chat_sess = (await client.post("/api/chat/sessions", json={"title": "plain"})).json()["session"]
        r = await client.patch(f"/api/chat/sessions/{chat_sess['id']}",
                               json={"mode": "action", "confirm": True})
        assert r.status_code == 400
        r = await client.post("/api/chat/sessions", json={"mode": "read"})
        assert r.status_code == 400


async def test_propose_hint_requires_confirm_and_does_not_resume(store, settings):
    task, f = await _seed(store)
    await store.set_task_status(task["id"], "paused")
    runtime_hints.take_hints(task["id"])
    model = FakeStreamingModel([
        [_tool_chunk("propose_hint", {"message": "check the reset endpoint", "resume": False})],
    ])
    app, runtime, manager = _make_app(store, settings, model)
    async with _client(app) as client:
        sid = (await client.post("/api/chat/sessions",
                                 json={"finding_id": f["id"], "mode": "action", "confirm": True})).json()["session"]["id"]
        resp = await client.post("/api/chat/stream", json={"session_id": sid, "message": "what next?"})
        events = _parse_sse(resp.text)
        assert events[-1][0] == "done"
        assert set(model.tools) == READ_TOOLS | ACTION_TOOLS
        assert "probe_http" in model.tools and "propose_hint" in model.tools
        prop = next(d for n, d in events if n == "action.proposed")["proposal"]
        assert prop["kind"] == "hint" and prop["status"] == "pending"
        assert prop["payload"]["resume"] is False
        # 确认前：没有入队、没有恢复
        assert runtime_hints.peek(task["id"]) == []
        assert manager.calls == []
        assert (await store.get_task(task["id"]))["status"] == "paused"
        r = await client.post(f"/api/chat/proposals/{prop['id']}/confirm", json={"confirm": True})
        assert r.status_code == 200 and r.json()["proposal"]["status"] == "applied"
        assert runtime_hints.peek(task["id"]) == ["check the reset endpoint"]
        assert manager.calls == []  # 默认不自动 resume
        assert (await store.get_task(task["id"]))["status"] == "paused"
        # 重复确认幂等：不重复入队
        r2 = await client.post(f"/api/chat/proposals/{prop['id']}/confirm", json={"confirm": True})
        assert r2.status_code == 200
        assert runtime_hints.peek(task["id"]) == ["check the reset endpoint"]
    runtime_hints.take_hints(task["id"])


async def test_sub_finding_stays_unverified_and_new_evidence_keeps_verification(store, settings):
    task, parent = await _seed(store, "SQLi in login")
    # 把父 finding 置为已验证，验证写回不会破坏/抬高它。
    await store._exec(
        "UPDATE findings SET verify_state='verified', impact_state='vulnerable', proof_level=3,"
        " proof_basis='executed-live', evidence_quotes='quoted evidence' WHERE id=?",
        (parent["id"],))
    model = FakeStreamingModel([
        [_tool_chunk("propose_sub_finding", {
            "title": "Child info leak via same endpoint", "severity": "low",
            "evidence": "child evidence here", "parent_finding_id": parent["id"]})],
        [_tool_chunk("propose_new_evidence", {
            "finding_id": parent["id"], "evidence": "new observed evidence", "note": "retest"})],
    ])
    app, runtime, _ = _make_app(store, settings, model)
    async with _client(app) as client:
        sid = (await client.post("/api/chat/sessions",
                                 json={"finding_id": parent["id"], "mode": "action", "confirm": True})).json()["session"]["id"]
        # --- 子 finding ---
        resp = await client.post("/api/chat/stream", json={"session_id": sid, "message": "make child"})
        events = _parse_sse(resp.text)
        prop = next(d for n, d in events if n == "action.proposed")["proposal"]
        assert prop["kind"] == "sub_finding" and prop["payload"]["task_id"] == task["id"]
        assert prop["finding_id"] == parent["id"]
        r = await client.post(f"/api/chat/proposals/{prop['id']}/confirm", json={"confirm": True})
        assert r.status_code == 200
        child_id = int(r.json()["applied_ref"])
        child = await store.get_finding(task["id"], child_id)
        assert child is not None
        assert child["parent_finding_id"] == parent["id"]
        assert child["origin"] == "sidecar"
        assert child["verify_state"] == "unverified"
        assert child["impact_state"] == "suspected"
        assert child["proof_level"] == 0
        # 父 finding 完全未被写回流程改动
        parent_after = await store.get_finding(task["id"], parent["id"])
        assert parent_after["verify_state"] == "verified"
        assert parent_after["impact_state"] == "vulnerable"
        assert parent_after["proof_level"] == 3
        # --- 追加证据 ---
        before = await store.get_finding(task["id"], parent["id"])
        resp = await client.post("/api/chat/stream", json={"session_id": sid, "message": "add evidence"})
        events = _parse_sse(resp.text)
        prop2 = next(d for n, d in events if n == "action.proposed")["proposal"]
        assert prop2["kind"] == "new_evidence"
        r = await client.post(f"/api/chat/proposals/{prop2['id']}/confirm", json={"confirm": True})
        assert r.status_code == 200
        after = await store.get_finding(task["id"], parent["id"])
        assert after["evidence"].endswith("new observed evidence") or "new observed evidence" in after["evidence"]
        assert after["verify_state"] == before["verify_state"] == "verified"
        assert after["impact_state"] == before["impact_state"] == "vulnerable"
        assert after["proof_level"] == before["proof_level"] == 3
        assert after["evidence_quotes"] == before["evidence_quotes"]
        assert after["title"] == before["title"] and after["severity"] == before["severity"]
        assert after["disposition"] == before["disposition"]


async def test_cross_task_finding_and_exchange_rejected(store, settings):
    task, f = await _seed(store, "mine")
    other = await store.create_task(title="other", goal="g", scope=["other.test"])
    of = await store.report_finding_ex(other["id"], 0, "other bug", "low", "other evidence")
    oex = await store.add_exchange(task_id=other["id"], method="GET",
                                   url="http://other.test/x", status=200, resp_body="x")
    model = FakeStreamingModel([
        [_tool_chunk("propose_new_evidence", {"finding_id": of["id"], "evidence": "steal"})],
        [_chunk("无法跨任务写回。", usage=(2, 2))],
    ])
    app, runtime, manager = _make_app(store, settings, model)
    async with _client(app) as client:
        sid = (await client.post("/api/chat/sessions",
                                 json={"finding_id": f["id"], "mode": "action", "confirm": True})).json()["session"]["id"]
        resp = await client.post("/api/chat/stream", json={"session_id": sid, "message": "cross task"})
        events = _parse_sse(resp.text)
        assert events[-1][0] == "done"
        tr = next(d for n, d in events if n == "tool.result")
        assert tr["status"] == "error"
        assert "不属于当前任务" in tr["result_excerpt"]
        assert await store.list_chat_proposals(session_id=sid) == []
        # 即使绕过工具、直接落一条伪造提案，confirm 也必须按 task 归属拒绝
        forged = await store.create_chat_proposal(
            session_id=sid, kind="new_evidence", task_id=task["id"], finding_id=of["id"],
            payload={"finding_id": of["id"], "evidence": "forged", "exchange_ids": [oex]},
            evidence_ids=[])
        r = await client.post(f"/api/chat/proposals/{forged['id']}/confirm", json={"confirm": True})
        assert r.status_code == 400
        assert (await store.get_chat_proposal(forged["id"]))["status"] == "pending"
        assert (await store.get_finding(other["id"], of["id"]))["evidence"] == "other evidence"
        # 跨 task exchange 同样拒绝
        forged2 = await store.create_chat_proposal(
            session_id=sid, kind="new_evidence", task_id=task["id"], finding_id=f["id"],
            payload={"finding_id": f["id"], "evidence": "forged ex", "exchange_ids": [oex]},
            evidence_ids=[])
        r2 = await client.post(f"/api/chat/proposals/{forged2['id']}/confirm", json={"confirm": True})
        assert r2.status_code == 400
        assert (await store.get_finding(task["id"], f["id"]))["evidence"] == "evidence text"


async def test_action_probe_default_write_blocked_and_scope_guard(store, settings):
    task, f = await _seed(store)
    ctx = SidecarContext(store=store, manager=None, settings=settings,
                         task_id=task["id"], finding_id=f["id"], mode="action")
    tools = {t.name: t for t in build_sidecar_tools(ctx)}
    probe = tools["probe_http"]
    # 默认禁止写方法；不能触网
    r = await probe.ainvoke({"url": "http://example.com/x", "method": "POST",
                             "body": "a=1", "allow_mutating": False})
    assert isinstance(r, str) and "allow_mutating=true" in r
    # 任务只读模式：即使显式允许写也拦截
    await safety.set_read_only(store, task["id"], True)
    try:
        r = await probe.ainvoke({"url": "http://example.com/x", "method": "POST",
                                 "body": "a=1", "allow_mutating": True})
        assert "只读安全模式" in r
    finally:
        await safety.set_read_only(store, task["id"], False)
    # 不在 scope 的 host：请求前拦截
    r = await probe.ainvoke({"url": "http://not-allowed.invalid/x", "method": "GET"})
    assert isinstance(r, str) and ("越界" in r or "ERROR" in r)
    assert await store.list_exchanges(task_id=task["id"]) == []
    # 没有 create 任何 exchange/evidence
    rows = await store._fetchall("SELECT * FROM exchanges WHERE task_id=?", (task["id"],))
    assert rows == []


async def test_probe_http_success_writes_only_traffic_and_sidecar_draft(store, settings):
    task, f = await _seed(store)
    sid = (await store.create_chat_session(
        title="action", task_id=task["id"], finding_id=f["id"], mode="action"))["id"]
    ctx = SidecarContext(store=store, manager=None, settings=settings,
                         task_id=task["id"], finding_id=f["id"], session_id=sid,
                         run_id="r_x", mode="action", current_call_id="call_probe")
    tools = {t.name: t for t in build_sidecar_tools(ctx)}
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://example.com/x").mock(
            return_value=httpx.Response(200, text="probe response body",
                                        headers={"X-Test": "1"}))
        result = await tools["probe_http"].ainvoke({"url": "http://example.com/x", "method": "GET"})
    assert "exchange#" in result and "evidence#" in result
    assert "probe response body" in result and "<untrusted_data" in result
    ex = await store.list_exchanges(task_id=task["id"])
    assert len(ex) == 1 and ex[0]["method"] == "GET" and ex[0]["status"] == 200
    assert ex[0]["resp_body"] == "probe response body"
    ev = await store.list_sidecar_evidence(sid)
    assert len(ev) == 1 and ev[0]["tool"] == "probe_http" and ev[0]["call_id"] == "call_probe"
    assert ev[0]["response_payload"]["status"] == 200
    # 只写旁路草稿与真实流量；不自动新增/修改 finding 或 fact
    assert len(await store.list_findings(task["id"])) == 1
    assert await store._fetchall(
        "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='fact'", (task["id"],)) == []


async def test_propose_new_task_confirm_creates_task(store, settings):
    task, f = await _seed(store)
    model = FakeStreamingModel([
        [_tool_chunk("propose_new_task", {"goal": "new scan", "scope": ["example.org"],
                                          "title": "follow-up"})],
    ])
    app, runtime, manager = _make_app(store, settings, model)
    async with _client(app) as client:
        sid = (await client.post("/api/chat/sessions",
                                 json={"finding_id": f["id"], "mode": "action", "confirm": True})).json()["session"]["id"]
        resp = await client.post("/api/chat/stream", json={"session_id": sid, "message": "new task"})
        events = _parse_sse(resp.text)
        prop = next(d for n, d in events if n == "action.proposed")["proposal"]
        assert prop["kind"] == "new_task" and manager.created == []
        r = await client.post(f"/api/chat/proposals/{prop['id']}/confirm", json={"confirm": True})
        assert r.status_code == 200
        assert len(manager.created) == 1
        assert r.json()["applied_ref"] == manager.created[0]


async def test_hint_resume_flag_only_continues_non_running_task(store, settings):
    task, f = await _seed(store)
    runtime_hints.take_hints(task["id"])
    model = FakeStreamingModel([])
    app, runtime, manager = _make_app(store, settings, model)
    async with _client(app) as client:
        sid = (await client.post("/api/chat/sessions",
                                 json={"finding_id": f["id"], "mode": "action", "confirm": True})).json()["session"]["id"]
        # paused 任务：即使 resume=true 也不调用 continue_task
        await store.set_task_status(task["id"], "paused")
        p1 = await store.create_chat_proposal(
            session_id=sid, kind="hint", task_id=task["id"], finding_id=f["id"],
            payload={"task_id": task["id"], "message": "hint paused", "resume": True},
            evidence_ids=[])
        r = await client.post(f"/api/chat/proposals/{p1['id']}/confirm", json={"confirm": True})
        assert r.status_code == 200 and manager.calls == []
        # done 任务且显式 resume=true：确认后允许调用 continue_task（仍需用户点确认）
        await store.set_task_status(task["id"], "done")
        p2 = await store.create_chat_proposal(
            session_id=sid, kind="hint", task_id=task["id"], finding_id=f["id"],
            payload={"task_id": task["id"], "message": "hint resume", "resume": True},
            evidence_ids=[])
        r = await client.post(f"/api/chat/proposals/{p2['id']}/confirm", json={"confirm": True})
        assert r.status_code == 200 and manager.calls == [("continue_task", task["id"])]
        assert runtime_hints.peek(task["id"]) == ["hint paused", "hint resume"]
    runtime_hints.take_hints(task["id"])
