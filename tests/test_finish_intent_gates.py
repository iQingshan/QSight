"""finish_intent preferred_tool / role gates must really block the first attempt.

Regression for the runtime finding: the gate message said "必须调用 / 暂不记为完成",
yet the same second recorded ``completed`` + ``done`` and ``tool_runs.finish_intent ok=1``
because ``self_eval`` and ``_done(ok=True)`` were written before the gates ran.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from qsight.core import toolkit

EVIDENCE = "GET /admin -> 200，响应出现用户数据"


class FakeStore:
    def __init__(self, payload: dict | None = None) -> None:
        self.payload = dict(payload or {})
        self.runs: list[dict] = []
        self.activities: list[tuple] = []

    async def get_node(self, iid: int) -> dict:
        # Real store returns the payload JSON column as text; finish_intent
        # parses it with json.loads to read preferred_tool / campaign_hard_priority.
        return {"id": iid, "state": "open", "payload": json.dumps(self.payload)}

    async def _fetchone(self, sql: str, args: tuple = ()):
        s = " ".join(sql.split())
        if "SELECT (SELECT COUNT(*) FROM exchanges" in s:
            # enough objective increment to pass the increment gate
            return {"e": 1, "f": 0, "d": 0, "t": 0, "a": 0}
        if "tool='report_finding'" in s:
            return {"c": self._ok_count("report_finding")}
        if "tool='submit_flag'" in s:
            return {"c": 0}
        if "tool='probe_matrix'" in s:
            return {"c": self._ok_count("probe_matrix")}
        if "SELECT url FROM exchanges" in s:
            return None
        if "tool=?" in s and "ok=1" in s:
            return {"c": self._ok_count(args[2])}
        if "tool IN" in s and "ok=1" in s:
            return {"c": self._ok_count(*args[2:])}
        return None

    async def _fetchall(self, sql: str, args: tuple = ()):
        return []

    async def _exec(self, sql: str, args: tuple = ()) -> None:
        return None

    def _ok_count(self, *names: str) -> int:
        return sum(1 for r in self.runs if r["tool"] in names and r["ok"])

    async def record_tool_run(self, task_id, intent_id, name, ok, ms, decision, error,
                              target: str = "") -> None:
        self.runs.append({"task_id": task_id, "intent_id": intent_id, "tool": name,
                          "ok": bool(ok), "ms": ms, "decision": decision,
                          "error": error, "target": target})

    async def add_activity(self, *args, **kwargs) -> None:
        self.activities.append(args)

    async def record_fact(self, *args, **kwargs) -> None:
        return None


def _ctx(store: FakeStore, *, role: str = "worker", intent_id: int = 7,
         extra: dict | None = None) -> SimpleNamespace:
    ex = {"role": role, "increment_gate_asked": True}
    if extra:
        ex.update(extra)
    return SimpleNamespace(store=store, task_id="t_gate", intent_id=intent_id, extra=ex)


def _finish_runs(store: FakeStore) -> list[dict]:
    return [r for r in store.runs if r["tool"] == "finish_intent"]


async def test_denied_preferred_tool_run_does_not_satisfy_gate():
    payload = {"preferred_tool": "campaign_v2_batch", "campaign_hard_priority": True}
    store = FakeStore(payload)
    # A guard-denied call (ok=0) must NOT count as "called".
    store.runs.append({"tool": "campaign_v2_batch", "ok": False, "error": "guard:role_not_allowed"})
    ctx = _ctx(store)

    out = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)

    assert "[实验工具门禁]" in out
    assert "不计为完成" in out
    assert "self_eval" not in ctx.extra
    runs = _finish_runs(store)
    assert len(runs) == 1
    assert runs[0]["ok"] is False
    assert runs[0]["error"] == "preferred_tool_required"


async def test_preferred_tool_gate_accepts_after_ok1_tool_call():
    payload = {"preferred_tool": "campaign_v2_batch", "campaign_hard_priority": True}
    store = FakeStore(payload)
    ctx = _ctx(store)

    first = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)
    assert "不计为完成" in first
    assert "self_eval" not in ctx.extra

    store.runs.append({"tool": "campaign_v2_batch", "ok": True, "error": ""})
    second = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)

    assert "自评已记录" in second
    assert (ctx.extra.get("self_eval") or {}).get("done") is True
    runs = _finish_runs(store)
    assert [(r["ok"], r["error"]) for r in runs] == [(False, "preferred_tool_required"), (True, "")]


async def test_role_gate_blocks_until_required_tool_ok1():
    store = FakeStore()
    # ok=0 run of a required tool must not satisfy the role gate.
    store.runs.append({"tool": "identity_matrix", "ok": False, "error": "guard:role_denied"})
    ctx = _ctx(store, role="coverage_manager")

    first = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)
    assert "还没有**成功**调用过本角色专用工具" in first
    assert "self_eval" not in ctx.extra
    runs = _finish_runs(store)
    assert len(runs) == 1 and runs[0]["ok"] is False
    assert runs[0]["error"] == "role_tool_required"

    # coverage_manager's tool surface now includes campaign_v2_batch, so one
    # successful campaign run is enough to satisfy the role gate.
    store.runs.append({"tool": "campaign_v2_batch", "ok": True, "error": ""})
    second = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)
    assert "自评已记录" in second
    assert (ctx.extra.get("self_eval") or {}).get("done") is True
    assert _finish_runs(store)[-1]["ok"] is True


async def test_campaign_v2_preferred_gate_accepts_inner_probe_ok1():
    """campaign_v2_batch is a wrapper; its inner probe_many/probe_matrix is what
    currently lands in tool_runs (tools.py ledger list has no campaign_v2_batch)."""
    payload = {"preferred_tool": "campaign_v2_batch", "campaign_hard_priority": True}
    store = FakeStore(payload)
    store.runs.append({"tool": "probe_many", "ok": True, "error": ""})
    ctx = _ctx(store)

    out = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)

    assert "自评已记录" in out
    assert [r["ok"] for r in _finish_runs(store)] == [True]
    assert (ctx.extra.get("self_eval") or {}).get("done") is True


async def test_worker_role_has_no_role_gate():
    store = FakeStore()
    ctx = _ctx(store, role="worker")

    out = await toolkit.finish_intent(ctx, done=True, evidence=EVIDENCE)

    assert "自评已记录" in out
    assert (ctx.extra.get("self_eval") or {}).get("done") is True
    runs = _finish_runs(store)
    assert len(runs) == 1 and runs[0]["ok"] is True and runs[0]["error"] == ""


async def test_explicit_blocked_by_exit_still_works_for_gated_role():
    store = FakeStore()
    ctx = _ctx(store, role="coverage_manager")

    out = await toolkit.finish_intent(ctx, done=False, evidence="",
                                      blocked_by="目标入口不可达", next_hint="换入口")

    assert "自评已记录" in out
    se = ctx.extra.get("self_eval") or {}
    assert se.get("done") is False
    assert "目标入口不可达" in str(se.get("blocked_by") or "")
    runs = _finish_runs(store)
    assert len(runs) == 1 and runs[0]["ok"] is True


async def test_downgraded_finish_still_records_self_eval():
    store = FakeStore()
    ctx = _ctx(store)

    out = await toolkit.finish_intent(ctx, done=True, evidence="")

    assert "已记录为**未完成**" in out
    se = ctx.extra.get("self_eval") or {}
    assert se.get("done") is False
    assert se.get("downgraded") is True
    runs = _finish_runs(store)
    assert len(runs) == 1 and runs[0]["ok"] is True
