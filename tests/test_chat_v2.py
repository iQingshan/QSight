"""Chat v2: migration, SSE order, streaming, stop, regenerate and confirm-gated actions.

所有测试用临时 SQLite + fake streaming model，不触网、不调用真实 LLM。
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from langchain_core.messages import AIMessageChunk

from qsight.api.routes import chat as chat_route
from qsight.api.routes import misc3 as misc3_route
from qsight.core.chat_runtime import ChatRuntime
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


def _steps(*turns: list[Any]):
    """fake model 的脚本：每个 turn 是一组 AIMessageChunk。"""
    return list(turns)


class FakeStreamingModel:
    def __init__(self, turns: list[list[Any]]):
        self.turns = list(turns)
        # 容忍 _steps([[...], [...]]) 这种多包一层的外层列表。
        if (len(self.turns) == 1 and isinstance(self.turns[0], list)
                and self.turns[0]
                and all(isinstance(x, list) for x in self.turns[0])):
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


class SlowModel(FakeStreamingModel):
    async def astream(self, messages: Any, *args: Any, **kwargs: Any):
        self.seen_messages.append(list(messages))
        yield _chunk("part1 ")
        await asyncio.sleep(0.05)
        yield _chunk("part2 ")
        await asyncio.sleep(5)
        yield _chunk("part3")


class FakeManager:
    """manager 只用于 create/pause/resume/stop/continue；unused manager.chat 不实现。"""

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


def _make_app(store: Store, settings: Any, model: Any,
              manager: Any = None) -> tuple[FastAPI, ChatRuntime, Any]:
    manager = manager or FakeManager(store)
    app = FastAPI()

    @app.exception_handler(QSightError)
    async def _qs_error(_req: Request, exc: QSightError):
        return JSONResponse({"error": exc.message, "hint": exc.hint}, status_code=exc.status)

    app.include_router(chat_route.router)
    app.include_router(misc3_route.router)
    app.state.store = store
    app.state.settings = settings
    app.state.manager = manager
    runtime = ChatRuntime(store=store, manager=manager, settings=settings,
                          model_resolver=lambda cfg, session: (model, {"model": "fake-model"}))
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
    st = Store(tmp_path / "chat.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
def settings(tmp_path: Path):
    return _settings(tmp_path)


async def _task_and_finding(store: Store, title: str = "SQLi in login") -> tuple[dict, dict]:
    task = await store.create_task(title="t", goal="test target", scope=["example.com"])
    f = await store.report_finding_ex(task["id"], 0, title, "high", "ev", endpoint="/login")
    return task, f


async def test_old_chat_tables_migrate_and_serialize(store, tmp_path: Path):
    """旧库只有最小 chat 表：init 后补列/建表/建索引，旧消息按 done 读。"""
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE chat_sessions (id TEXT PRIMARY KEY, task_id TEXT NOT NULL DEFAULT '',"
        " title TEXT NOT NULL DEFAULT '新对话', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
        "CREATE TABLE chat_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,"
        " role TEXT NOT NULL, content TEXT NOT NULL, tool_calls TEXT NOT NULL DEFAULT '[]',"
        " created_at TEXT NOT NULL);"
        "INSERT INTO chat_sessions VALUES('c_old','','旧会话','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00');"
        "INSERT INTO chat_messages(session_id,role,content,tool_calls,created_at)"
        " VALUES('c_old','assistant','old reply','[{\"tool\":\"list_tasks\"}]','2026-01-01T00:00:00+00:00');")
    con.commit()
    con.close()
    old = Store(db)
    await old.init()
    try:
        cols = {r["name"] for r in await old._fetchall("PRAGMA table_info(chat_sessions)")}
        assert {"finding_id", "mode", "policy", "parent_session_id", "metadata"} <= cols
        mcols = {r["name"] for r in await old._fetchall("PRAGMA table_info(chat_messages)")}
        assert {"run_id", "status", "citations", "tool_events", "prompt_tokens",
                "completion_tokens", "error", "meta"} <= mcols
        assert "parent_finding_id" in {r["name"] for r in await old._fetchall(
            "PRAGMA table_info(findings)")}
        sess = await old.get_chat_session("c_old")
        assert sess and sess["mode"] == "chat" and sess["finding_id"] == 0
        msgs = await old.list_chat_messages("c_old")
        assert msgs[0]["status"] == "done" and msgs[0]["citations"] == []
        assert msgs[0]["tool_calls"] == [{"tool": "list_tasks"}]
        # 新索引必须存在（ALTER 之后创建）。
        idx = {r["name"] for r in await old._fetchall("PRAGMA index_list(chat_messages)")}
        assert "idx_chat_msg_run" in idx
        sidx = {r["name"] for r in await old._fetchall("PRAGMA index_list(chat_sessions)")}
        assert "idx_chat_session_finding" in sidx
    finally:
        await old.close()


async def test_stream_text_events_and_persistence(store, settings):
    model = FakeStreamingModel(_steps([
        [_chunk("Hello "), _chunk("world", usage=(3, 2))],
    ]))
    app, runtime, _ = _make_app(store, settings, model)
    async with _client(app) as client:
        resp = await client.post("/api/chat/stream", json={"message": "hi", "task_id": ""})
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")
        events = _parse_sse(resp.text)
    names = [n for n, _ in events]
    assert names[0] == "session" and names[-1] == "done"
    assert "assistant.delta" in names and "error" not in names and "stopped" not in names
    assert names.index("assistant.delta") < names.index("done")
    session_ev = events[0][1]
    assert session_ev["run_id"] and session_ev["assistant_message_id"]
    assert session_ev["assistant_message"]["content"] == ""
    assert session_ev["user_message"]["content"] == "hi"
    done = events[-1][1]
    assert done["message"]["content"] == "Hello world"
    assert done["message"]["status"] == "done"
    assert done["usage"]["total_tokens"] == 5
    assert done["model"] == "fake-model"
    sid = session_ev["session"]["id"]
    msgs = await store.list_chat_messages(sid)
    assert [m["role"] for m in msgs] == ["user", "assistant"]
    assert msgs[1]["content"] == "Hello world"
    assert msgs[1]["tool_events"] == [] and msgs[1]["citations"] == []
    # 无 task 的通用聊天不产生 task token 记录
    assert not await store._fetchall("SELECT * FROM llm_records WHERE task_id<>''")
    # 会话状态在结束后归 idle
    async with _client(app) as client:
        st = (await client.get(f"/api/chat/sessions/{sid}/status")).json()
        assert st["active"] is False and st["running"] is False


async def test_stream_tool_order_and_history(store, settings):
    await store.create_task(title="listed", goal="g", scope=["example.com"])
    model = FakeStreamingModel(_steps([
        [_tool_chunk("list_tasks", {"limit": 5}, "call_list")],
        [_chunk("There is one task.", usage=(5, 4))],
    ]))
    app, runtime, _ = _make_app(store, settings, model)
    async with _client(app) as client:
        resp = await client.post("/api/chat/stream", json={"message": "list tasks"})
        events = _parse_sse(resp.text)
    names = [n for n, _ in events]
    assert names[0] == "session" and names[-1] == "done"
    assert "tool.start" in names and "tool.result" in names
    assert names.index("tool.start") < names.index("tool.result") < names.index("done")
    start = next(d for n, d in events if n == "tool.start")
    result = next(d for n, d in events if n == "tool.result")
    assert start["tool"] == "list_tasks" and isinstance(start["args"], dict)
    assert result["call_id"] == "call_list" and result["status"] == "ok"
    assert result["ms"] >= 0 and result["result_excerpt"]
    final = events[-1][1]["message"]
    assert final["content"] == "There is one task."
    assert final["tool_events"][0]["tool"] == "list_tasks"
    assert final["tool_calls"][0]["tool"] == "list_tasks"
    # 第二次模型调用看到了 ToolMessage 回填
    second_msgs = model.seen_messages[1]
    assert any(getattr(m, "type", "") == "tool" for m in second_msgs)
    assert any("listed" in str(getattr(m, "content", "")) for m in second_msgs
               if getattr(m, "type", "") == "tool")


async def test_stop_endpoint_persists_partial_and_emits_stopped(store, settings):
    model = SlowModel([])
    app, runtime, _ = _make_app(store, settings, model)
    run = await runtime.start_run(message="slow")
    # 等到至少一个 delta 已发出再停止，避免慢机器上的固定 sleep 竞态。
    for _ in range(100):
        if any(e.get("event") == "assistant.delta" for e in run.events):
            break
        await asyncio.sleep(0.02)
    assert any(e.get("event") == "assistant.delta" for e in run.events)
    async with _client(app) as client:
        resp = await client.post(f"/api/chat/sessions/{run.session_id}/stop")
        assert resp.status_code == 200
        stop = resp.json()
        assert stop["ok"] is True and stop["active"] is True
    await asyncio.wait_for(runtime.wait_run(run), 5)
    names = [e["event"] for e in run.events]
    assert "stopped" in names and "done" not in names and "error" not in names
    assert names.index("stopped") > names.index("assistant.delta")
    stopped = next(e["data"] for e in run.events if e["event"] == "stopped")
    assert stopped["reason"] == "user_stop"
    assert stopped["message"]["status"] == "stopped"
    assert stopped["message"]["content"].startswith("part1 ")
    msgs = await store.list_chat_messages(run.session_id)
    assert msgs[-1]["status"] == "stopped"
    assert msgs[-1]["content"].startswith("part1 ")
    assert (await runtime.status(run.session_id))["active"] is False


async def test_regenerate_reuses_user_and_marks_old_superseded(store, settings):
    model = FakeStreamingModel(_steps([
        [_chunk("first answer", usage=(2, 2))],
        [_chunk("second answer", usage=(2, 3))],
    ]))
    app, runtime, _ = _make_app(store, settings, model)
    r1 = await runtime.start_run(message="same question")
    await runtime.wait_run(r1)
    old = [m for m in await store.list_chat_messages(r1.session_id) if m["role"] == "assistant"][0]
    r2 = await runtime.start_run(
        session_id=r1.session_id, message="ignored because regenerate",
        regenerate_message_id=old["id"])
    await runtime.wait_run(r2)
    all_msgs = await store.list_chat_messages(r1.session_id, include_superseded=True)
    assert [m["role"] for m in all_msgs] == ["user", "assistant", "assistant"]
    assert [m["status"] for m in all_msgs] == ["done", "superseded", "done"]
    assert len([m for m in all_msgs if m["role"] == "user"]) == 1
    assert all_msgs[-1]["content"] == "second answer"
    visible = await store.list_chat_messages(r1.session_id)
    assert [m["status"] for m in visible] == ["done", "done"]
    assert len([m for m in visible if m["role"] == "user"]) == 1


async def test_stop_immediately_after_start_still_finalizes(store, settings):
    """task 还没被调度就 stop 的竞态：不取消未开始的协程，启动后立刻落 stopped。"""
    model = SlowModel([])
    app, runtime, _ = _make_app(store, settings, model)
    run = await runtime.start_run(message="stop before start")
    res = await runtime.stop_session(run.session_id)
    assert res["ok"] is True
    await asyncio.wait_for(runtime.wait_run(run), 5)
    assert run.status == "stopped"
    assert "stopped" in [e["event"] for e in run.events]
    msgs = await store.list_chat_messages(run.session_id)
    assert msgs[-1]["status"] == "stopped"
    assert (await runtime.status(run.session_id))["active"] is False


async def test_create_task_requires_confirmation_and_is_idempotent(store, settings):
    model = FakeStreamingModel(_steps([
        [_tool_chunk("create_task", {"goal": "scan target", "scope": ["example.com"], "title": "demo"})],
    ]))
    app, runtime, manager = _make_app(store, settings, model)
    async with _client(app) as client:
        resp = await client.post("/api/chat/stream", json={"message": "create a task"})
        events = _parse_sse(resp.text)
        names = [n for n, _ in events]
        assert names[0] == "session" and names[-1] == "done"
        assert "action.proposed" in names
        assert manager.created == [] and manager.calls == []
        proposed = next(d for n, d in events if n == "action.proposed")["proposal"]
        assert proposed["kind"] == "create_task" and proposed["status"] == "pending"
        assert proposed["payload"]["scope"] == ["example.com"]
        sid = events[0][1]["session"]["id"]
        pending = (await client.get("/api/chat/sessions/%s/messages" % sid)).json()["proposals"]
        assert len(pending) == 1 and pending[0]["status"] == "pending"
        # 未确认前不建任务
        assert manager.created == []
        # 拒绝 confirm=true 缺失
        bad = await client.post(f"/api/chat/proposals/{proposed['id']}/confirm", json={})
        assert bad.status_code == 400
        assert manager.created == []
        ok = await client.post(f"/api/chat/proposals/{proposed['id']}/confirm", json={"confirm": True})
        assert ok.status_code == 200
        data = ok.json()
        assert data["ok"] is True and data["proposal"]["status"] == "applied"
        assert data["applied_ref"] in manager.created
        assert len(manager.created) == 1
        again = await client.post(f"/api/chat/proposals/{proposed['id']}/confirm", json={"confirm": True})
        assert again.status_code == 200 and again.json()["proposal"]["status"] == "applied"
        assert len(manager.created) == 1  # 重复确认幂等
        listed = (await client.get(f"/api/chat/proposals?session_id={sid}")).json()["items"]
        assert listed[0]["status"] == "applied" and listed[0]["applied_ref"] == data["applied_ref"]


async def test_control_task_proposal_can_be_rejected(store, settings):
    task = await store.create_task(title="victim", goal="g", scope=["example.com"])
    model = FakeStreamingModel(_steps([
        [_tool_chunk("control_task", {"task_id": task["id"], "action": "pause"})],
    ]))
    app, runtime, manager = _make_app(store, settings, model)
    async with _client(app) as client:
        resp = await client.post("/api/chat/stream", json={"message": "pause it"})
        events = _parse_sse(resp.text)
        assert events[-1][0] == "done"
        prop = next(d for n, d in events if n == "action.proposed")["proposal"]
        assert manager.calls == []
        rej = await client.post(f"/api/chat/proposals/{prop['id']}/reject", json={})
        assert rej.status_code == 200 and rej.json()["proposal"]["status"] == "rejected"
        assert manager.calls == []
        # rejected 不能确认；再次 reject 幂等
        bad = await client.post(f"/api/chat/proposals/{prop['id']}/confirm", json={"confirm": True})
        assert bad.status_code == 400
        again = await client.post(f"/api/chat/proposals/{prop['id']}/reject", json={})
        assert again.status_code == 200 and again.json()["proposal"]["status"] == "rejected"


async def test_sync_endpoint_and_conversations_compat(store, settings):
    model = FakeStreamingModel(_steps([
        [_chunk("sync answer", usage=(1, 1))],
    ]))
    app, runtime, _ = _make_app(store, settings, model)
    async with _client(app) as client:
        r = await client.post("/api/chat", json={"message": "hello sync"})
        assert r.status_code == 200
        data = r.json()
        assert data["reply"] == "sync answer" and data["session_id"]
        assert data["stopped"] is False and data["message"]["content"] == "sync answer"
        assert data["session"]["id"] == data["session_id"]
        # 旧 conversations 别名使用同一运行时/存储；创建、读消息与重命名均可用
        c = await client.post("/api/conversations", json={"title": "legacy"})
        assert c.status_code == 200 and c.json()["title"] == "legacy"
        cid = c.json()["id"]
        m = await client.get(f"/api/conversations/{cid}/messages")
        assert m.status_code == 200 and m.json()["items"] == []
        p = await client.patch(f"/api/conversations/{cid}", json={"title": "renamed"})
        assert p.status_code == 200
        assert (await store.get_chat_session(cid))["title"] == "renamed"
