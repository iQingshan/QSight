"""Control-plane integration in the tool layer (task-38).

Covers:
* guard blocks probes after a question is resolved, while close-out tools
  (record_fact / report_finding / finish_intent) stay callable;
* legacy intents without a claim identity are allowed;
* lost claim maps to a ``claim_lost`` tool_run;
* state-changing actions take object locks after the safety fence and before
  ``_orig`` runs (conflict blocks the second writer; same attempt re-enters);
* record_fact attaches ``question_key`` to the fact payload and resolves the
  question only after fact_state.ingest emitted its world-state event;
* report_finding resolves the question, invalidate_fact reopens it;
* fact writing keeps working with intent_id=0 or an unavailable control plane.
"""

from __future__ import annotations

import re

import pytest
from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from qsight.config import Settings
from qsight.core import control_plane as cp
from qsight.core import tools as T
from qsight.core.safety_fence import Assessment, FenceDecision, Impact
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "cp_tool_hooks.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store, title: str = "cp hooks") -> str:
    task = await store.create_task(title=title, goal="test", scope=["http://target.test"])
    return task["id"]


def _ctx(store, task_id: str, intent_id: int) -> T.ToolContext:
    return T.ToolContext(store=store, task_id=task_id, intent_id=intent_id,
                         settings=Settings(_env_file=None))


async def _attempt(store, tid: str, qkey: str, *, summary: str = "", claim: bool = True,
                   worker: str = "w1") -> tuple[int, str]:
    """Create an intent that answers ``qkey`` and claim it through the control plane."""
    summary = summary or f"GET http://target.test{qkey.rsplit('|', 1)[-1]} 页面基线"
    payload = {"question_key": qkey}
    payload, ident = await cp.prepare_intent(store, tid, summary, payload)
    iid = await store.add_node(tid, "intent", summary, payload=payload)
    if claim:
        res = await cp.claim_attempt(store, tid, iid, worker=worker)
        assert res.get("ok"), res
    return iid, str(ident["question_key"])


def _plain_tools(monkeypatch, ctx: T.ToolContext) -> dict[str, object]:
    """Real worker tool closures without the heavy instrumentation layer."""
    monkeypatch.setattr(T, "_instrument", lambda c, ts, role="worker": ts)
    return {t.name: t for t in T.build_worker_tools(ctx)}


async def _tool_runs(store, tid: str) -> list[dict]:
    rows = await store._fetchall(
        "SELECT tool,ok,decision,error FROM tool_runs WHERE task_id=? ORDER BY id", (tid,))
    return [dict(r) for r in rows or []]


async def _question(store, tid: str, qkey: str) -> dict:
    row = await store._fetchone(
        "SELECT * FROM questions WHERE task_id=? AND question_key=?", (tid, qkey))
    return dict(row or {})


def _fid(out: str) -> int:
    m = re.search(r"#(\d+)", str(out))
    assert m, out
    return int(m.group(1))


def _write_assessment(*, object_ids=(), target: str = "", url: str = "",
                      state_changing: bool = True,
                      impact: Impact = Impact.REVERSIBLE) -> Assessment:
    return Assessment(impact=impact, kind="test_write", summary="test write",
                      tool="probe_write", target=target, url=url,
                      object_ids=tuple(object_ids), state_changing=state_changing,
                      target_side=True)


class _WriteArgs(BaseModel):
    url: str = ""
    object_id: str = ""


# --------------------------------------------------------------------------- #
# 1) Guard
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_guard_blocks_probe_after_resolution_but_allows_closeout(store):
    tid = await _task(store)
    qkey = "explore:target.test|surface_baseline|/api/profile"
    iid, qkey = await _attempt(store, tid, qkey)
    ctx = _ctx(store, tid, iid)
    assert await cp.assert_tool_allowed(ctx, "http_request") is None

    res = await cp.resolve_question(
        store, tid, qkey, resolved_by="fact", resolved_by_ref="fact:1",
        resolver_intent_id=iid)
    assert res.get("resolved")

    # Probe is blocked; close-out / evidence tools stay callable.
    msg = await T._control_plane_guard(ctx, "http_request")
    assert msg and "信息问题已解决" in msg
    for name in ("finish_intent", "record_fact", "report_finding"):
        assert await T._control_plane_guard(ctx, name) is None, name

    runs = [r for r in await _tool_runs(store, tid) if r["tool"] == "http_request"]
    assert len(runs) == 1
    assert int(runs[0]["ok"]) == 0
    assert runs[0]["decision"] == "control_plane"
    assert runs[0]["error"] == "question_resolved"


@pytest.mark.asyncio
async def test_guard_allows_legacy_intent_without_claim_identity(store):
    tid = await _task(store)
    # Legacy intent node: no question_key / claim_token in payload.
    legacy = await store.add_node(tid, "intent", "GET http://target.test/legacy",
                                  payload={"technique": "recon"})
    for iid in (legacy, 0):
        ctx = _ctx(store, tid, iid)
        assert await T._control_plane_guard(ctx, "http_request") is None
    assert not [r for r in await _tool_runs(store, tid) if r["decision"] == "control_plane"]


@pytest.mark.asyncio
async def test_guard_maps_lost_claim_to_claim_lost(store):
    tid = await _task(store)
    iid, _qkey = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/orders")
    ctx = _ctx(store, tid, iid)
    # Simulate an expired lease (claim no longer held by this attempt).
    await store.db.execute(
        "UPDATE attempt_claims SET lease_until=0 WHERE task_id=? AND intent_id=?", (tid, iid))
    await store.db.commit()

    msg = await T._control_plane_guard(ctx, "http_request")
    assert msg and ("租约" in msg or "claim" in msg)
    runs = [r for r in await _tool_runs(store, tid) if r["tool"] == "http_request"]
    assert len(runs) == 1
    assert int(runs[0]["ok"]) == 0
    assert runs[0]["decision"] == "control_plane"
    assert runs[0]["error"] == "claim_lost"


@pytest.mark.asyncio
async def test_instrument_guard_blocks_before_execution(store):
    tid = await _task(store)
    iid, qkey = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/profile")
    await cp.resolve_question(
        store, tid, qkey, resolved_by="fact", resolved_by_ref="fact:1",
        resolver_intent_id=iid)
    ctx = _ctx(store, tid, iid)

    executed: list[str] = []

    async def _orig(url: str = "") -> str:
        executed.append(url)
        return "EXECUTED"

    tool = StructuredTool.from_function(
        coroutine=_orig, name="http_request", description="probe",
        args_schema=_WriteArgs)
    wrapped = T._instrument(ctx, [tool], role="worker")[0]
    out = await wrapped.ainvoke({"url": "http://target.test/api/profile"})

    assert "信息问题已解决" in str(out)
    assert executed == [], "blocked call must never execute _orig"
    runs = [r for r in await _tool_runs(store, tid) if r["tool"] == "http_request"]
    assert len(runs) == 1
    assert int(runs[0]["ok"]) == 0 and runs[0]["decision"] == "control_plane"
    assert runs[0]["error"] == "question_resolved"


# --------------------------------------------------------------------------- #
# 2) Object locks
# --------------------------------------------------------------------------- #
def test_lock_objects_uses_object_ids_then_target_or_url_fallback():
    a = _write_assessment(object_ids=("user:42",), target="target:api",
                          url="http://target.test/api/users/42")
    assert T._control_plane_lock_objects(a, {"url": "http://target.test/other"}) == ["user:42"]

    b = _write_assessment(target="target:api", url="http://target.test/api/users/42")
    assert T._control_plane_lock_objects(b, {"url": "http://target.test/other"}) == ["target:api"]

    c = _write_assessment(url="http://target.test/api/users/42")
    assert T._control_plane_lock_objects(c, {}) == ["http://target.test/api/users/42"]

    # Argument fallback when the assessment carries neither target nor url.
    d = _write_assessment()
    assert T._control_plane_lock_objects(d, {"target": "arg:target"}) == ["arg:target"]
    assert T._control_plane_lock_objects(d, {"url": "http://target.test/arg"}) == ["http://target.test/arg"]

    # Read-only actions take no locks; credential-changing/destructive ones do.
    ro = _write_assessment(state_changing=False, impact=Impact.READ_ONLY,
                           target="target:api")
    assert T._control_plane_lock_objects(ro, {}) == []
    cred = _write_assessment(state_changing=False, impact=Impact.CREDENTIAL_CHANGING,
                             target="target:api")
    assert T._control_plane_lock_objects(cred, {}) == ["target:api"]
    destructive = _write_assessment(state_changing=False, impact=Impact.DESTRUCTIVE,
                                    target="target:admin")
    assert T._control_plane_lock_objects(destructive, {}) == ["target:admin"]


@pytest.mark.asyncio
async def test_object_lock_conflict_blocks_second_writer_and_reentrant_allowed(store):
    tid = await _task(store)
    iid1, _ = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/users/42")
    iid2, _ = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/users/43")
    ctx1, ctx2 = _ctx(store, tid, iid1), _ctx(store, tid, iid2)
    assessment = _write_assessment(object_ids=("user:42",), target="target:api")

    assert await T._control_plane_locks(ctx1, "probe_write", {}, assessment) is None
    row = await store._fetchone(
        "SELECT intent_id FROM object_locks WHERE task_id=? AND object_key='user:42'", (tid,))
    assert int(row["intent_id"]) == iid1

    # Same-attempt re-entry is allowed and keeps ownership.
    assert await T._control_plane_locks(ctx1, "probe_write", {}, assessment) is None
    row = await store._fetchone(
        "SELECT intent_id FROM object_locks WHERE task_id=? AND object_key='user:42'", (tid,))
    assert int(row["intent_id"]) == iid1

    # Another attempt on the same object is blocked and recorded.
    msg = await T._control_plane_locks(ctx2, "probe_write", {}, assessment)
    assert msg and "对象写锁" in msg and "user:42" in msg
    row = await store._fetchone(
        "SELECT intent_id FROM object_locks WHERE task_id=? AND object_key='user:42'", (tid,))
    assert int(row["intent_id"]) == iid1, "conflicting writer must not steal the lock"
    runs = [r for r in await _tool_runs(store, tid) if r["tool"] == "probe_write"]
    assert len(runs) == 1
    assert int(runs[0]["ok"]) == 0 and runs[0]["decision"] == "control_plane"
    assert runs[0]["error"] == "object_locked"

    # Once the holder releases its attempt/locks, the next writer can acquire.
    await cp.release_attempt(store, tid, iid1, reason="done")
    assert await T._control_plane_locks(ctx2, "probe_write", {}, assessment) is None
    row = await store._fetchone(
        "SELECT intent_id FROM object_locks WHERE task_id=? AND object_key='user:42'", (tid,))
    assert int(row["intent_id"]) == iid2


@pytest.mark.asyncio
async def test_object_lock_falls_back_to_target_when_object_ids_empty(store):
    tid = await _task(store)
    iid1, _ = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/users/42")
    iid2, _ = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/users/43")
    ctx1, ctx2 = _ctx(store, tid, iid1), _ctx(store, tid, iid2)
    assessment = _write_assessment(target="target:api")

    assert await T._control_plane_locks(ctx1, "probe_write", {}, assessment) is None
    msg = await T._control_plane_locks(ctx2, "probe_write", {}, assessment)
    assert msg and "target:api" in msg
    row = await store._fetchone(
        "SELECT intent_id FROM object_locks WHERE task_id=? AND object_key='target:api'", (tid,))
    assert int(row["intent_id"]) == iid1


@pytest.mark.asyncio
async def test_instrument_acquires_object_lock_before_executing_write(store, monkeypatch):
    tid = await _task(store)
    iid1, _ = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/users/42")
    iid2, _ = await _attempt(
        store, tid, "explore:target.test|surface_baseline|/api/users/43")
    ctx1, ctx2 = _ctx(store, tid, iid1), _ctx(store, tid, iid2)
    assessment = _write_assessment(object_ids=("user:42",), target="target:api")

    async def _preflight(ctx, tool, args=None, *, role="worker", limits=None):
        return FenceDecision(effect="allow", impact=assessment.impact,
                             assessment=assessment, allowed=True, reason="test")

    # Only the fence decision is faked; the control-plane lock path is real.
    monkeypatch.setattr(T._safety_fence, "preflight", _preflight)

    executed: list[tuple[str, str]] = []

    async def _orig(url: str = "", object_id: str = "") -> str:
        executed.append((url, object_id))
        return "written"

    def _wrap(ctx):
        tool = StructuredTool.from_function(
            coroutine=_orig, name="probe_write", description="state-changing write",
            args_schema=_WriteArgs)
        return T._instrument(ctx, [tool], role="worker")[0]

    wrapped1, wrapped2 = _wrap(ctx1), _wrap(ctx2)
    args = {"url": "http://target.test/api/users/42", "object_id": "user:42"}

    out1 = await wrapped1.ainvoke(args)
    assert "written" in str(out1)
    assert len(executed) == 1

    # Same attempt re-enters the same object: allowed, executes again.
    out1b = await wrapped1.ainvoke(args)
    assert "written" in str(out1b)
    assert len(executed) == 2

    # Second attempt: lock conflict must short-circuit before _orig.
    out2 = await wrapped2.ainvoke({"url": "http://target.test/api/users/43", "object_id": "user:42"})
    assert "对象写锁" in str(out2)
    assert len(executed) == 2, "conflicting writer must not execute _orig"
    runs = [r for r in await _tool_runs(store, tid)
            if r["tool"] == "probe_write" and r["decision"] == "control_plane"]
    assert len(runs) == 1
    assert int(runs[0]["ok"]) == 0 and runs[0]["error"] == "object_locked"

    # After the first attempt releases its claim/locks, the second may execute.
    await cp.release_attempt(store, tid, iid1, reason="done")
    out2b = await wrapped2.ainvoke({"url": "http://target.test/api/users/43", "object_id": "user:42"})
    assert "written" in str(out2b)
    assert len(executed) == 3


# --------------------------------------------------------------------------- #
# 3) record_fact hook
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_record_fact_attaches_question_key_and_resolves_after_world_state_event(
        store, monkeypatch):
    tid = await _task(store)
    qkey = "explore:target.test|surface_baseline|/api/profile"
    iid, qkey = await _attempt(store, tid, qkey)
    ctx = _ctx(store, tid, iid)
    by_name = _plain_tools(monkeypatch, ctx)

    out = await by_name["record_fact"].ainvoke({
        "summary": "GET /api/profile 返回 200 与用户字段",
        "detail": "响应包含 user_id=7 与 email 字段",
        "state_subject": "GET /api/profile", "state_predicate": "http_status",
        "state_value": "200", "state_status": "active",
    })
    assert out.startswith("已记录事实 #")
    assert "控制面" in out and "问题" in out and "finish_intent" in out
    fid = _fid(out)

    fact = await store.get_node(fid)
    payload = dict(fact.get("payload") or {})
    assert payload.get("question_key") == qkey
    # Existing payload written by the store is preserved.
    assert int(payload.get("intent_id") or 0) == iid
    assert "asset_ids" in payload

    qrow = await _question(store, tid, qkey)
    assert qrow.get("status") == "resolved"
    assert str(qrow.get("resolved_by_ref") or "") == f"fact:{fid}"

    # The hook ran after fact_state.ingest emitted its world-state event.
    events = await store._fetchall(
        "SELECT seq,kind FROM evidence_events WHERE task_id=? ORDER BY seq", (tid,))
    ws = [int(e["seq"]) for e in events or []
          if str(e["kind"]) in ("world_state_set", "world_state_invalidated")]
    assert ws, "fact_state.ingest should emit a world-state event"
    assert int(qrow.get("resolved_event_seq") or 0) >= max(ws)

    # Second intent on a different question keeps its own key on its own fact.
    qkey2 = "explore:target.test|surface_baseline|/api/orders"
    iid2, qkey2 = await _attempt(store, tid, qkey2)
    ctx2 = _ctx(store, tid, iid2)
    by_name2 = _plain_tools(monkeypatch, ctx2)
    out2 = await by_name2["record_fact"].ainvoke({
        "summary": "GET /api/orders 返回 403",
        "detail": "无权限",
    })
    assert out2.startswith("已记录事实 #")
    fact2 = await store.get_node(_fid(out2))
    assert dict(fact2.get("payload") or {}).get("question_key") == qkey2


@pytest.mark.asyncio
async def test_record_fact_survives_missing_intent_or_control_plane(store, monkeypatch):
    tid = await _task(store)

    async def _boom(*args, **kwargs):
        raise RuntimeError("control plane unavailable")

    monkeypatch.setattr(cp, "on_fact_recorded", _boom)
    monkeypatch.setattr(cp, "current_question", _boom)

    # intent_id=0: legacy/system fact, no question key, hook is a no-op.
    ctx0 = _ctx(store, tid, 0)
    by_name0 = _plain_tools(monkeypatch, ctx0)
    out0 = await by_name0["record_fact"].ainvoke({
        "summary": "系统兜底观察：目标首页可达", "detail": "HTTP 200"})
    assert out0.startswith("已记录事实 #")
    assert "控制面" not in out0
    fact0 = await store.get_node(_fid(out0))
    assert "question_key" not in dict(fact0.get("payload") or {})

    # Claimed intent with control plane functions raising: fact still written.
    qkey = "explore:target.test|surface_baseline|/api/health"
    iid, _qkey = await _attempt(store, tid, qkey)
    ctx = _ctx(store, tid, iid)
    by_name = _plain_tools(monkeypatch, ctx)
    out = await by_name["record_fact"].ainvoke({
        "summary": "GET /api/health 返回 200", "detail": "ok"})
    assert out.startswith("已记录事实 #")
    assert "控制面" not in out
    qrow = await _question(store, tid, qkey)
    assert qrow.get("status") == "open"
    # Fallback to the intent node JSON still attaches the key.
    fact = await store.get_node(_fid(out))
    assert dict(fact.get("payload") or {}).get("question_key") == qkey


@pytest.mark.asyncio
async def test_superseded_attempt_writes_late_fact_without_derivation(store, monkeypatch):
    tid = await _task(store)
    qkey = "explore:target.test|surface_baseline|/api/late"
    iid, qkey = await _attempt(store, tid, qkey)
    await store.update_node(iid, state="running")
    # Another attempt resolved the question; this worker is now superseded.
    await cp.resolve_question(
        store, tid, qkey, resolved_by="fact", resolved_by_ref="fact:99",
        resolver_intent_id=99999)
    ctx = _ctx(store, tid, iid)
    by_name = _plain_tools(monkeypatch, ctx)

    out = await by_name["record_fact"].ainvoke({
        "summary": "GET /api/late 返回 200（迟到观察）", "detail": "late",
        "state_subject": "late-subject", "state_predicate": "late_state",
        "state_value": "observed", "state_status": "active",
    })
    assert "迟到证据" in out
    fid = _fid(out)
    fact = await store.get_node(fid)
    assert dict(fact.get("payload") or {}).get("late_evidence") is True
    # No world-state projection/derivation for late evidence.
    evs = await store._fetchall(
        "SELECT payload FROM evidence_events WHERE task_id=?"
        " AND kind IN ('world_state_set','world_state_invalidated')", (tid,))
    assert all("late-subject" not in str(e["payload"] or "") for e in evs or [])
    # A superseded attempt also cannot create a new finding.
    rep = await by_name["report_finding"].ainvoke({
        "title": "late finding", "severity": "high", "evidence": "late"})
    assert str(rep).startswith("ERROR:") and "迟到" in str(rep)
    _fc = await store._fetchone(
        "SELECT COUNT(*) c FROM findings WHERE task_id=?", (tid,))
    assert int(_fc["c"] if _fc else 0) == 0


# --------------------------------------------------------------------------- #
# 4) report_finding hook
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_report_finding_resolves_question_and_keeps_return(store, monkeypatch):
    tid = await _task(store)
    qkey = "explore:target.test|surface_baseline|/api/profile"
    iid, qkey = await _attempt(store, tid, qkey)
    ctx = _ctx(store, tid, iid)
    by_name = _plain_tools(monkeypatch, ctx)

    out = await by_name["report_finding"].ainvoke({
        "title": "profile 接口未授权泄露用户信息", "severity": "high",
        "evidence": "GET /api/profile 返回 user_id=7 与 email 字段",
        "vulnclass": "info_disclosure", "endpoint": "/api/profile",
    })
    assert out.startswith("已上报漏洞 #")
    assert "已排进自动复测队列" in out  # original return semantics preserved
    assert "控制面" in out and "问题" in out
    fid = _fid(out)

    qrow = await _question(store, tid, qkey)
    assert qrow.get("status") == "resolved"
    assert str(qrow.get("resolved_by_ref") or "") == f"finding:{fid}"

    # Finding still exists as an exploration node/finding record.
    finding = await store._fetchone(
        "SELECT id,title FROM findings WHERE task_id=? AND id=?", (tid, fid))
    assert finding is not None
    assert "profile" in str(finding["title"])


# --------------------------------------------------------------------------- #
# 5) invalidate_fact hook
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_invalidate_fact_reopens_resolved_question(store, monkeypatch):
    tid = await _task(store)
    qkey = "explore:target.test|surface_baseline|/api/profile"
    iid, qkey = await _attempt(store, tid, qkey)
    fid = await store.record_fact(tid, iid, "GET /api/profile 返回 200", "detail")
    res = await cp.on_fact_recorded(store, tid, iid, int(fid),
                                    "GET /api/profile 返回 200", "detail")
    assert res.get("resolved") is True
    assert (await _question(store, tid, qkey)).get("status") == "resolved"

    ctx = _ctx(store, tid, iid)
    by_name = _plain_tools(monkeypatch, ctx)
    out = await by_name["invalidate_fact"].ainvoke({
        "node_id": fid, "reason": "后续独立证据推翻了该观察"})
    assert out == f"已作废事实 #{fid}"  # return semantics unchanged

    qrow = await _question(store, tid, qkey)
    assert qrow.get("status") == "open"
    assert str(qrow.get("resolved_by_ref") or "") == ""
    fact = await store.get_node(fid)
    assert fact.get("state") in ("stale", "refuted")
