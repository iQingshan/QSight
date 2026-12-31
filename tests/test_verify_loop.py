"""Convergence guards for ``verify_finding``.

Covers the two failure modes observed on intent #116 / finding #1:

* a finding already in ``not_reproduced`` / ``discarded`` state was retried with
  ``verify_finding(result=verified)`` ten times in a row (all proof gaps);
* repeated proof-gap attempts had no hard ceiling per intent+finding.

All tests build a throw-away SQLite store under ``tmp_path``; they never touch
``data/qsight.db``.
"""

from __future__ import annotations

from typing import Any

import pytest

from qsight.core import tools
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "verify_loop.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _new_task(store: Store) -> str:
    t = await store.create_task(
        title="verify loop guard", goal="verify finding convergence",
        scope=["http://example.test"])
    return t["id"]


async def _new_finding(store: Store, task_id: str, *, intent_id: int = 50,
                       state: str = "candidate", note: str = "",
                       title: str = "未授权命令执行（/dev/diag.php cmd）",
                       evidence: str = "POST /dev/diag.php cmd=id 返回 uid=33") -> int:
    fid = await store.report_finding(
        task_id, intent_id, title, "high", evidence=evidence)
    await store._exec(
        "UPDATE findings SET verify_state=?, verify_note=? WHERE task_id=? AND id=?",
        (state, note, task_id, fid))
    return int(fid)


def _build_tools(monkeypatch, store: Store, *, task_id: str, intent_id: int):
    ctx = tools.ToolContext(store=store, task_id=task_id, intent_id=intent_id)
    # Build the real worker tool closures without the heavy instrumentation layer.
    monkeypatch.setattr(tools, "_instrument", lambda ctx, ts, role="worker": ts)
    return {t.name: t for t in tools.build_worker_tools(ctx)}, ctx


async def _fetch(store: Store, sql: str, params: tuple[Any, ...]) -> dict:
    row = await store._fetchone(sql, params)
    return dict(row) if row is not None else {}


@pytest.mark.parametrize("state,result", [
    ("not_reproduced", "verified"),
    ("not_reproduced", "reproduced"),
    ("discarded", "verified"),
])
async def test_verified_retry_on_negative_finding_is_rejected(
        store, monkeypatch, state, result):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state=state, note="已否定：重放无差异")
    before = await _fetch(
        store, "SELECT verify_state, verify_note FROM findings WHERE task_id=? AND id=?",
        (tid, fid))
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": result,
        "positive": "正对照：cmd=id 返回 uid=33",
        "negative": "负对照：无 cmd 参数无回显",
        "oracle": "只有命令执行能解释该回显",
        "proof_level": 3, "evidence_quotes": "uid=33",
    })

    assert "已否定，不要重复验证" in out
    assert "新 finding" in out and "人工复核" in out
    after = await _fetch(
        store, "SELECT verify_state, verify_note FROM findings WHERE task_id=? AND id=?",
        (tid, fid))
    # The terminal rejection must not rewrite state/note or append a proof gap.
    assert after["verify_state"] == state
    assert after["verify_note"] == before["verify_note"]
    assert "[proof gap" not in after["verify_note"]


async def test_not_reproduced_writeback_semantics_are_unchanged(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state="candidate")
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放后无差异",
    })

    assert "not_reproduced" in out
    row = await _fetch(
        store, "SELECT verify_state FROM findings WHERE task_id=? AND id=?", (tid, fid))
    assert row["verify_state"] == "not_reproduced"


async def test_terminal_writeback_still_allowed_after_verified_retry_cap(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state="candidate")
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)
    verified_payload = {"finding_id": fid, "result": "verified"}

    for _ in range(3):
        out = await by_name["verify_finding"].ainvoke(verified_payload)
        assert "暂不记为 verified" in out
    cap_out = await by_name["verify_finding"].ainvoke(verified_payload)
    assert "已达硬上限 3 次" in cap_out

    # Ending the review (suspect / not_reproduced / refuted) is never blocked
    # by the verified retry cap and does not consume another attempt.
    suspect_out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": "suspect", "note": "证据不足，暂不定论",
    })
    assert "已停止复核" not in suspect_out and "硬上限" not in suspect_out
    assert "已记录复核结论" in suspect_out

    neg_out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放后无差异",
    })
    assert "已停止复核" not in neg_out and "硬上限" not in neg_out
    assert "已记录复核结论" in neg_out
    row = await _fetch(
        store, "SELECT verify_state FROM findings WHERE task_id=? AND id=?", (tid, fid))
    assert row["verify_state"] == "not_reproduced"


async def test_first_verification_attempt_is_not_blocked(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state="candidate")
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    # Missing controls: handled by the existing proof gate, never by the new
    # terminal/retry guards.
    out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": "verified",
    })

    assert "暂不记为 verified" in out
    assert "已否定" not in out and "硬上限" not in out
    row = await _fetch(
        store, "SELECT verify_state FROM findings WHERE task_id=? AND id=?", (tid, fid))
    assert row["verify_state"] == "candidate"


async def test_verify_finding_retry_cap_is_hard_and_scoped(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state="candidate")
    fid_other = await _new_finding(
        store, tid, state="candidate",
        title="敏感信息暴露：/api/profile 返回真实凭据",
        evidence="GET /api/profile 返回他人的手机号与邮箱")
    assert fid_other != fid
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)
    payload = {"finding_id": fid, "result": "verified"}

    outs = [await by_name["verify_finding"].ainvoke(payload) for _ in range(3)]
    for out in outs:
        assert "暂不记为 verified" in out
        assert "硬上限" not in out and "已否定" not in out

    # 4th attempt on the same intent+finding is rejected before any gate/write.
    cap_out = await by_name["verify_finding"].ainvoke(payload)
    assert "已达硬上限 3 次" in cap_out
    assert "不要继续重试同一 finding" in cap_out
    assert "新 finding" in cap_out and "人工复核" in cap_out

    # The cap is hard: another retry still gets the terminal message.
    again = await by_name["verify_finding"].ainvoke(payload)
    assert "已达硬上限 3 次" in again

    # It is scoped per (intent, finding): another finding in the same intent and
    # the same finding in another intent both still get their first attempt.
    other_finding = await by_name["verify_finding"].ainvoke({
        "finding_id": fid_other, "result": "verified"})
    assert "暂不记为 verified" in other_finding
    assert "硬上限" not in other_finding

    other_intent_tools, _ = _build_tools(
        monkeypatch, store, task_id=tid, intent_id=117)
    other_intent = await other_intent_tools["verify_finding"].ainvoke(payload)
    assert "暂不记为 verified" in other_intent
    assert "硬上限" not in other_intent

    row = await _fetch(
        store, "SELECT verify_state FROM findings WHERE task_id=? AND id=?", (tid, fid))
    assert row["verify_state"] == "candidate"
