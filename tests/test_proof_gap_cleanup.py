"""Proof-gap note cleanup on verified findings.

Regression (finding #8 of task ``t_1a2cadd17c7``): after the finding was
successfully promoted to ``verified`` with a ProofObject, a later failed
verification appended::

    [proof gap:verify_finding verify_finding(#8) 声称管理员登录成功/接管，
     但当前没有有效 admin 会话凭据；未写入 verified。]

so a ``verified`` finding carried a “未写入 verified” contradiction next to its
``proof_id``.  A successful promotion and the ``already_verified`` branch must
drop such historical fragments and keep/append the proof_id suffix, while other
markers (``[已并入 #N]`` etc.) are preserved.  Failure paths still keep the
current gap.
"""

from __future__ import annotations

import pytest

from qsight.core.proof_gate import (
    _append_proof_suffix,
    promote_finding_from_verification,
    strip_proof_gap_notes,
)
from qsight.db.base import now as db_now
from qsight.db.store import Store

TITLE = "未授权信息泄露：/api/export 匿名可读取用户手机号"
EVIDENCE = "GET /api/export?id=1 -> 200 records=3 phone=13800000001"
QUOTES = "phone=13800000001"
GAP_8 = ("[proof gap:verify_finding verify_finding(#8) 声称管理员登录成功/接管，"
         "但当前没有有效 admin 会话凭据；未写入 verified。]")

# Controls that pass the store proof gate + critic (no fatal contradiction).
PROMOTE_KW = dict(
    source="verify_finding",
    worker="tester",
    positive="1=1 返回 3 行",
    negative="1=2 返回 0 行",
    oracle="仅布尔条件控制结果集，说明条件被拼接进 SQL 执行",
    evidence_quotes=QUOTES,
    proof_level=3,
    proof_basis="executed-live",
)


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "proof_gap_cleanup.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store) -> str:
    t = await store.create_task(
        title="proof gap cleanup", goal="verify verify_note proof gap cleanup",
        scope=["http://target.test"])
    return t["id"]


async def _add_finding(store, task_id: str, **kw) -> int:
    data = {
        "task_id": task_id, "intent_id": 10, "title": TITLE, "severity": "high",
        "status": "open", "evidence": EVIDENCE, "impact_state": "suspected",
        "verify_state": "candidate", "proof_level": 0, "proof_basis": "",
        "evidence_quotes": "", "verify_note": "", "counterevidence": "",
        "disposition": "open", "created_at": db_now(), "updated_at": db_now(),
    }
    data.update(kw)
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _get(store, fid: int) -> dict:
    row = await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,))
    return dict(row) if row else {}


# --------------------------------------------------------------------------- #
# Pure cleanup helper
# --------------------------------------------------------------------------- #
def test_strip_proof_gap_notes_keeps_proof_id_and_merge_marker():
    note = ("LLM 独立复测仍可复现：备份凭据泄露\n"
            "proof_id=po_existing proof_digest=dig_existing\n"
            "[已并入 #21]\n" + GAP_8)
    clean = strip_proof_gap_notes(note)
    assert "proof gap" not in clean.lower()
    assert "未写入 verified" not in clean
    assert "proof_id=po_existing proof_digest=dig_existing" in clean
    assert "[已并入 #21]" in clean
    assert clean.startswith("LLM 独立复测仍可复现")


def test_strip_proof_gap_notes_handles_brackets_in_reason_and_truncation():
    note = ("开头\n"
            "[proof gap:retester.fixed 原因含 issues=[a, b] 的缺口]\n"
            "[反证审计:takeover_unproven]\n"
            "[proof gap:verify_finding 被 240 字截断未闭合的旧注记\n"
            "[已并入 #5]\n结尾")
    clean = strip_proof_gap_notes(note)
    assert "proof gap" not in clean.lower()
    assert "[反证审计:takeover_unproven]" in clean
    assert "[已并入 #5]" in clean
    assert "开头" in clean and "结尾" in clean


def test_strip_proof_gap_notes_bare_marker_keeps_trailing_prose_and_merge_marker():
    clean = strip_proof_gap_notes(
        "[proof gap] PWNED ... disabled:exec,passthru,system\n[已并入 #238]")
    assert "[proof gap]" not in clean
    assert "PWNED" in clean and "disabled:exec,passthru,system" in clean
    assert "[已并入 #238]" in clean


def test_strip_proof_gap_notes_noop_without_gap():
    note = "复核通过：响应包含 phone=13800000001\n[已并入 #9]"
    assert strip_proof_gap_notes(note) == note
    assert strip_proof_gap_notes("") == ""


def test_append_proof_suffix_is_idempotent_and_keeps_markers():
    note = "note\n[已并入 #3]"
    appended = _append_proof_suffix(note, "po_2", "dg_2")
    assert appended == "note\n[已并入 #3]\nproof_id=po_2 proof_digest=dg_2"
    assert _append_proof_suffix(appended, "po_2", "dg_2") == appended


def test_append_proof_suffix_truncates_body_but_keeps_merge_marker():
    note = "长" * 990 + "\n[已并入 #12]"
    out = _append_proof_suffix(note, "po_long", "dg_long")
    assert len(out) <= 1000
    assert "[已并入 #12]" in out
    assert out.endswith("proof_id=po_long proof_digest=dg_long")


# --------------------------------------------------------------------------- #
# promote_finding_from_verification: success / already_verified / failure
# --------------------------------------------------------------------------- #
async def test_successful_promotion_cleans_stale_gap_and_appends_proof_id(store):
    tid = await _task(store)
    fid = await _add_finding(store, tid, verify_note="旧注记\n" + GAP_8 + "\n[已并入 #7]")
    res = await promote_finding_from_verification(
        store, tid, fid, intent_id=20,
        note="独立复测仍可复现\n" + GAP_8 + "\n[已并入 #7]", **PROMOTE_KW)

    assert res["gate"] == "verified" and res["promoted"] is True
    pid, digest = res["proof_id"], res["proof_digest"]
    assert pid and digest
    row = await _get(store, fid)
    assert row["verify_state"] == "verified"
    note = row["verify_note"]
    assert "proof gap" not in note.lower()
    assert "未写入 verified" not in note
    assert "[已并入 #7]" in note
    assert f"proof_id={pid}" in note
    assert f"proof_digest={digest}" in note
    assert note.count("proof_id=") == 1


async def test_already_verified_cleans_legacy_gap_and_keeps_existing_proof_id(store):
    tid = await _task(store)
    fid = await _add_finding(
        store, tid,
        title=TITLE + "（已复核）",
        verify_state="verified", proof_level=3, proof_basis="executed-live",
        evidence_quotes=QUOTES,
        verify_note=("LLM 独立复测仍可复现：备份凭据泄露\n"
                     "proof_id=po_existing proof_digest=dg_existing\n"
                     "[已并入 #21]\n" + GAP_8))

    res = await promote_finding_from_verification(
        store, tid, fid, intent_id=20, note="再次复测仍可复现", **PROMOTE_KW)

    assert res["gate"] == "verified"
    assert res["already_verified"] is True and res["promoted"] is False
    assert res["proof_id"] == "po_existing"
    assert res["proof_digest"] == "dg_existing"
    row = await _get(store, fid)
    assert row["verify_state"] == "verified"
    note = row["verify_note"]
    assert "proof gap" not in note.lower()
    assert "未写入 verified" not in note
    assert "proof_id=po_existing proof_digest=dg_existing" in note
    assert note.count("proof_id=") == 1
    assert "[已并入 #21]" in note


async def test_already_verified_appends_proof_id_from_chain_when_note_lacks_it(store):
    tid = await _task(store)
    fid = await _add_finding(store, tid)
    first = await promote_finding_from_verification(
        store, tid, fid, intent_id=20, note="独立复测仍可复现", **PROMOTE_KW)
    pid, digest = first["proof_id"], first["proof_digest"]
    assert first["promoted"] is True and pid

    # Simulate a legacy verified note: stale gap + merge marker, no proof_id.
    await store._exec(
        "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
        ("旧注记\n[已并入 #5]\n" + GAP_8, tid, fid))

    second = await promote_finding_from_verification(
        store, tid, fid, intent_id=21, note="再次复测仍可复现", **PROMOTE_KW)

    assert second["gate"] == "verified" and second["already_verified"] is True
    assert second["proof_id"] == pid and second["proof_digest"] == digest
    row = await _get(store, fid)
    note = row["verify_note"]
    assert "proof gap" not in note.lower()
    assert "[已并入 #5]" in note
    assert f"proof_id={pid}" in note
    assert f"proof_digest={digest}" in note
    assert note.count("proof_id=") == 1


async def test_failed_promotion_keeps_current_gap(store):
    tid = await _task(store)
    fid = await _add_finding(store, tid)
    res = await promote_finding_from_verification(
        store, tid, fid, intent_id=20, note="复测成功",
        positive="", negative="1=2 返回 0 行",
        oracle="仅布尔条件控制结果集，说明条件被拼接进 SQL 执行",
        evidence_quotes=QUOTES, proof_level=3, proof_basis="executed-live")

    assert res["gate"] == "gap" and res["gap"] == "proof_gate"
    row = await _get(store, fid)
    assert row["verify_state"] == "candidate"
    note = row["verify_note"]
    assert "[proof gap:" in note
    assert "缺少 positive" in note
    assert "proof_id=" not in note
