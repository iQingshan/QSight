"""能力账本写入闸门：held 能力不得引用未 verified 的 finding 作为证明。"""

from __future__ import annotations

import pytest

from qsight.core import tools
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "capability_gate.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def _tools(monkeypatch, store: Store, task_id: str):
    ctx = tools.ToolContext(store=store, task_id=task_id, intent_id=0)
    monkeypatch.setattr(tools, "_instrument", lambda ctx, ts, role="worker": ts)
    return {t.name: t for t in tools.build_worker_tools(ctx)}


@pytest.mark.asyncio
async def test_held_capability_rejects_unverified_finding_proof(store, monkeypatch):
    task = await store.create_task(title="cap gate", goal="test", scope=["http://example.test"])
    tid = task["id"]
    fid = await store.report_finding(tid, 0, "未授权命令执行 /dev/diag.php cmd", "critical",
                                     evidence="cmd=id 返回 uid=33(www-data)")
    await store._exec(
        "UPDATE findings SET verify_state='not_reproduced', proof_level=0 WHERE task_id=? AND id=?",
        (tid, fid))
    seq = await store.add_activity(tid, 0, 0, "system", "test observation",
                                   "cmd=id -> uid=33(www-data)", kind="tool")
    row = await store._fetchone("SELECT id FROM activity WHERE task_id=? AND seq=?", (tid, seq))
    aid = int(row["id"])
    by_name = _tools(monkeypatch, store, tid)

    args = {
        "summary": "已取得命令执行能力", "detail": "cmd=id 返回 uid=33(www-data)",
        "capability_status": "held", "capability_holder": "匿名攻击者",
        "capability_verb": "execute_command", "capability_object": "/dev/diag.php cmd",
        "capability_proving": str(fid),
        "provenance_ref": f"activity:{aid}", "observed_quote": "uid=33(www-data)",
    }
    out = await by_name["record_fact"].ainvoke(args)
    assert out.startswith("ERROR: capability held")
    assert f"#{fid}" in out and "not verified" not in out
    cnt = await store._fetchone(
        "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='fact'"
        " AND json_extract(payload,'$.subtype')='capability'", (tid,))
    assert int(cnt["c"] or 0) == 0

    # Once the finding is independently verified, the same capability may be recorded.
    await store._exec(
        "UPDATE findings SET verify_state='verified', proof_level=3 WHERE task_id=? AND id=?",
        (tid, fid))
    ok = await by_name["record_fact"].ainvoke(args)
    assert "已记录能力" in ok and "verified=True" in ok
