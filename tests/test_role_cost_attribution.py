"""Role cost attribution: ``llm_records.role_detail`` and role cost breakdown.

Regression: every worker model call was recorded with ``role='worker'`` while the
real sub-role lived in ``ctx.extra['role']`` (verifier / chain_owner /
source_auditor / exploit_builder / browser_client ...).  Per-sub-role cost was
therefore invisible.  The new ``role_detail`` column records that sub-role while
the original ``role`` field keeps its historical meaning (worker/planner/...).
"""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage

from qsight.db.store import Store
from qsight.llm import records as llm_records

#: llm_records as it existed before role_detail was introduced.
LEGACY_LLM_RECORDS_DDL = """
CREATE TABLE llm_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_chars INTEGER NOT NULL DEFAULT 0,
    reply_chars INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    error TEXT NOT NULL DEFAULT '',
    request TEXT NOT NULL DEFAULT '',
    response TEXT NOT NULL DEFAULT ''
);
"""


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "role_cost.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


class _FakeModel:
    """Minimal non-streaming model stub (also supports tool binding)."""

    _llm_type = "fake"
    model_name = "fake-model"
    max_tokens = 0

    def __init__(self, *, fail: bool = False):
        self.fail = fail

    def bind_tools(self, tools):
        return self

    async def ainvoke(self, messages):
        if self.fail:
            raise ValueError("synthetic model failure")
        return AIMessage(content="ok", usage_metadata={
            "input_tokens": 12, "output_tokens": 3, "total_tokens": 15})


class _FakeStreamModel:
    _llm_type = "fake"
    model_name = "fake-stream-model"
    max_tokens = 0

    async def astream(self, messages):
        yield AIMessageChunk(content="hello ")
        yield AIMessageChunk(content="world", usage_metadata={
            "input_tokens": 9, "output_tokens": 4, "total_tokens": 13})


async def _add(store: Store, task_id: str, role: str, role_detail: str, *,
               prompt_tokens: int = 0, completion_tokens: int = 0, latency_ms: int = 0,
               prompt_chars: int = 0, ok: bool = True) -> int:
    rid = await llm_records.record(
        store, task_id=task_id, role=role, role_detail=role_detail, purpose="test",
        provider="fake", model="fake-model", prompt_chars=prompt_chars,
        prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
        latency_ms=latency_ms, ok=ok)
    assert rid > 0
    return rid


# --------------------------------------------------------------------------- #
# 1) legacy database migration is idempotent and preserves old rows
# --------------------------------------------------------------------------- #
async def test_legacy_db_migration_adds_role_detail_idempotently(tmp_path):
    db = tmp_path / "legacy_role_cost.db"
    con = sqlite3.connect(db)
    con.executescript(LEGACY_LLM_RECORDS_DDL)
    con.execute(
        "INSERT INTO llm_records(ts,task_id,role,purpose,provider,model,prompt_chars,"
        "prompt_tokens,completion_tokens,latency_ms,ok,error,request,response) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("2026-01-01T00:00:00+00:00", "t_legacy", "worker", "intent#1", "deepseek",
         "deepseek-chat", 400, 100, 10, 1000, 1, "", "req", "resp"))
    con.commit()
    con.close()

    st = Store(db)
    await st.init()
    try:
        cols = {r["name"] for r in await st._fetchall("PRAGMA table_info(llm_records)")}
        assert {"role_detail", "finish_reason", "max_tokens", "intent_id"} <= cols
        legacy = (await llm_records.list_records(st, task_id="t_legacy"))[0]
        assert legacy["role"] == "worker"
        assert legacy["role_detail"] == ""
        assert legacy["prompt_tokens"] == 100 and legacy["completion_tokens"] == 10

        # Old rows (empty role_detail) still show up in the cost breakdown.
        bd = await llm_records.role_cost_breakdown(st, "t_legacy")
        assert len(bd) == 1
        assert bd[0]["role"] == "worker" and bd[0]["role_detail"] == ""
        assert bd[0]["calls"] == 1 and bd[0]["tokens"] == 110
        assert bd[0]["avg_prompt_tokens"] == 100 and bd[0]["avg_ms"] == 1000

        names = {r["name"] for r in await st._fetchall("SELECT name FROM schema_migrations")}
        assert "014_llm_role_detail" in names
        idx = {r["name"] for r in await st._fetchall("PRAGMA index_list(llm_records)")}
        assert "idx_llm_role_detail" in idx
    finally:
        await st.close()

    # Re-opening the migrated DB must not fail or duplicate the column.
    st2 = Store(db)
    await st2.init()
    try:
        cols2 = {r["name"] for r in await st2._fetchall("PRAGMA table_info(llm_records)")}
        assert "role_detail" in cols2
        rows = await llm_records.list_records(st2, task_id="t_legacy")
        assert len(rows) == 1 and rows[0]["role_detail"] == ""
    finally:
        await st2.close()


# --------------------------------------------------------------------------- #
# 2) record() / call_model() / stream_model() persist role_detail
# --------------------------------------------------------------------------- #
async def test_record_persists_role_detail_and_keeps_legacy_default(store):
    rid = await llm_records.record(
        store, task_id="t_rec", role="worker", role_detail="verifier", purpose="p",
        prompt_tokens=100, completion_tokens=20, latency_ms=500, prompt_chars=1000)
    legacy_id = await llm_records.record(
        store, task_id="t_rec", role="planner", purpose="p",
        prompt_tokens=300, completion_tokens=30, latency_ms=1500, prompt_chars=3000)
    assert rid and legacy_id

    rec = await llm_records.get_record(store, rid)
    assert rec["role"] == "worker" and rec["role_detail"] == "verifier"
    assert rec["prompt_tokens"] == 100 and rec["completion_tokens"] == 20

    legacy = await llm_records.get_record(store, legacy_id)
    assert legacy["role"] == "planner" and legacy["role_detail"] == ""

    filtered = await llm_records.list_records(store, task_id="t_rec", role_detail="verifier")
    assert [r["id"] for r in filtered] == [rid]


async def test_call_model_records_role_detail_on_success_and_failure(store):
    resp = await llm_records.call_model(
        _FakeModel(), [HumanMessage("hi")], store, task_id="t_call", role="worker",
        role_detail="chain_owner", purpose="intent#7", intent_id=7)
    assert resp.content == "ok"

    rows = await llm_records.list_records(store, task_id="t_call")
    assert len(rows) == 1
    assert rows[0]["role"] == "worker" and rows[0]["role_detail"] == "chain_owner"
    assert rows[0]["intent_id"] == 7 and rows[0]["ok"] == 1
    assert rows[0]["prompt_tokens"] == 12 and rows[0]["completion_tokens"] == 3

    with pytest.raises(ValueError):
        await llm_records.call_model(
            _FakeModel(fail=True), [HumanMessage("hi")], store, task_id="t_call",
            role="worker", role_detail="source_auditor", purpose="intent#8")

    rows = await llm_records.list_records(store, task_id="t_call")
    assert rows[0]["role"] == "worker" and rows[0]["role_detail"] == "source_auditor"
    assert rows[0]["ok"] == 0 and "synthetic model failure" in rows[0]["error"]


async def test_stream_model_records_role_detail_including_fallback(store):
    agg = await llm_records.stream_model(
        _FakeStreamModel(), [HumanMessage("hi")], store, task_id="t_stream",
        role="worker", role_detail="browser_client", purpose="stream")
    assert agg.content == "hello world"

    rows = await llm_records.list_records(store, task_id="t_stream")
    assert len(rows) == 1
    assert rows[0]["role"] == "worker" and rows[0]["role_detail"] == "browser_client"
    assert rows[0]["prompt_tokens"] == 9 and rows[0]["completion_tokens"] == 4

    # Models without astream fall back to call_model and must keep role_detail.
    await llm_records.stream_model(
        _FakeModel(), [HumanMessage("hi")], store, task_id="t_stream_fallback",
        role="worker", role_detail="exploit_builder", purpose="stream-fallback")
    fallback_rows = await llm_records.list_records(store, task_id="t_stream_fallback")
    assert len(fallback_rows) == 1
    assert fallback_rows[0]["role"] == "worker"
    assert fallback_rows[0]["role_detail"] == "exploit_builder"


# --------------------------------------------------------------------------- #
# 3) role_cost_breakdown groups by role + role_detail
# --------------------------------------------------------------------------- #
async def test_role_cost_breakdown_groups_by_role_and_role_detail(store):
    await _add(store, "t_cost", "worker", "", prompt_tokens=100, completion_tokens=10,
               latency_ms=1000, prompt_chars=400)                       # legacy row
    await _add(store, "t_cost", "worker", "", prompt_tokens=300, completion_tokens=30,
               latency_ms=3000, prompt_chars=1200)                      # legacy row
    await _add(store, "t_cost", "worker", "verifier", prompt_tokens=200, completion_tokens=20,
               latency_ms=2000, prompt_chars=800)
    await _add(store, "t_cost", "worker", "verifier", prompt_tokens=400, completion_tokens=40,
               latency_ms=4000, prompt_chars=1600, ok=False)
    await _add(store, "t_cost", "worker", "chain_owner", prompt_tokens=50, completion_tokens=5,
               latency_ms=500, prompt_chars=200)
    await _add(store, "t_cost", "planner", "", prompt_tokens=500, completion_tokens=50,
               latency_ms=5000, prompt_chars=2000)
    # Another task must not leak into the breakdown.
    await _add(store, "t_other", "worker", "verifier", prompt_tokens=999, completion_tokens=99,
               latency_ms=9999, prompt_chars=9999)

    rows = await llm_records.role_cost_breakdown(store, "t_cost")
    by_key = {(r["role"], r["role_detail"]): r for r in rows}
    assert set(by_key) == {
        ("worker", ""), ("worker", "verifier"), ("worker", "chain_owner"), ("planner", ""),
    }

    legacy = by_key[("worker", "")]
    assert legacy["calls"] == 2 and legacy["failures"] == 0
    assert legacy["prompt_tokens"] == 400 and legacy["completion_tokens"] == 40
    assert legacy["tokens"] == 440
    assert legacy["avg_prompt_tokens"] == 200 and legacy["avg_prompt_chars"] == 800
    assert legacy["avg_ms"] == 2000 and legacy["max_ms"] == 3000

    verifier = by_key[("worker", "verifier")]
    assert verifier["calls"] == 2 and verifier["failures"] == 1
    assert verifier["prompt_tokens"] == 600 and verifier["completion_tokens"] == 60
    assert verifier["tokens"] == 660
    assert verifier["avg_prompt_tokens"] == 300 and verifier["avg_prompt_chars"] == 1200
    assert verifier["avg_ms"] == 3000 and verifier["max_ms"] == 4000

    chain = by_key[("worker", "chain_owner")]
    assert chain["calls"] == 1 and chain["tokens"] == 55
    assert chain["avg_prompt_tokens"] == 50 and chain["avg_ms"] == 500

    planner = by_key[("planner", "")]
    assert planner["calls"] == 1 and planner["tokens"] == 550
    assert planner["avg_prompt_tokens"] == 500 and planner["avg_ms"] == 5000

    # Optional role filter only narrows the breakdown.
    worker_rows = await llm_records.role_cost_breakdown(store, "t_cost", role="worker")
    assert {r["role"] for r in worker_rows} == {"worker"}
    assert len(worker_rows) == 3

    # Existing by_role() keeps its original semantics (role only, no detail split).
    by_role = {r["role"]: r for r in await llm_records.by_role(store, task_id="t_cost")}
    assert by_role["worker"]["calls"] == 5
    assert by_role["planner"]["calls"] == 1


# --------------------------------------------------------------------------- #
# 4) worker passes the real sub-role in role_detail, role stays "worker"
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("subrole,expected", [
    ("verifier", "verifier"),
    ("chain_owner", "chain_owner"),
    ("browser_client", "browser_client"),
    ("", "worker"),
    (None, "worker"),
])
async def test_worker_call_model_records_real_subrole(store, monkeypatch, subrole, expected):
    import qsight.graphs.worker as worker_mod

    # Build the real worker subgraph without the heavy tool catalogue; the
    # model call path (agent -> call_model -> record) is exercised for real.
    monkeypatch.setattr(worker_mod, "build_worker_tools", lambda ctx: [])
    extra: dict = {"allow_subagent": False}
    if subrole is not None:
        extra["role"] = subrole
    ctx = SimpleNamespace(
        store=store,
        task_id="t_worker_role",
        extra=extra,
        settings=SimpleNamespace(
            task_max_llm_calls=0, task_token_budget=0, task_budget_hard=False,
            worker_self_check_every=0, intent_min_steps=0,
            worker_stall_blocked_steps=0, worker_stall_min_steps=0,
            history_budget_chars=48_000, history_keep_tail=12, settle_turns=0,
            worker_tool_routing="hints"),
        worker="worker",
        intent_id=0,
    )
    graph = worker_mod.build_worker_subgraph(model=_FakeModel(), ctx=ctx, max_steps=4)
    state = {"intent": {"id": 1, "summary": "verify finding #1"},
             "intent_id": 1, "steps": 0, "messages": [HumanMessage("start")]}
    out = await graph.nodes["agent"].bound.afunc(state)
    assert out["steps"] == 1

    rows = await llm_records.list_records(store, task_id="t_worker_role")
    assert len(rows) == 1
    rec = rows[0]
    assert rec["role"] == "worker"          # original role semantics unchanged
    assert rec["role_detail"] == expected   # real sub-role for cost attribution
    assert rec["purpose"] == "intent#1" and rec["intent_id"] == 1
    assert rec["ok"] == 1 and rec["prompt_tokens"] == 12 and rec["completion_tokens"] == 3
