"""Convergence guards for ``verify_finding``.

Covers the failure modes observed on intent #116 / finding #1:

* a finding already in ``not_reproduced`` / ``discarded`` state was retried with
  ``verify_finding(result=verified)`` ten times in a row (all proof gaps);
* repeated proof-gap attempts had no hard ceiling per intent+finding;
* switching intent reopened the same finding and restarted the per-intent
  counter, bypassing the ceiling entirely.

New guards (task-21):

* **Global quota** — verified/reproduced attempts for one finding are capped at
  ``VERIFY_FINDING_MAX_ATTEMPTS`` across *all* intents of a task.  The count is
  persisted both per ``(task, intent, finding)`` and globally per
  ``(task, finding)``; reading takes ``max(global, sum(per-intent))`` so the two
  records of the same attempts are never double-counted.  Terminal writebacks
  (``not_reproduced`` / ``suspect`` / ``refuted`` ...) stay allowed and never
  consume quota.
* **Fresh evidence after negation** — a ``not_reproduced`` / ``discarded``
  finding may only be reopened as ``verified`` when ``evidence_exchange_ids``
  contains an exchange of this task whose ``ts`` is strictly later than the
  latest negation time.  Negation time comes from the latest matching
  ``复核发现 #<id>：<negative_state>`` activity (reliable writer path), falling
  back to ``findings.updated_at`` (then ``created_at``) for legacy rows /
  ``discard_finding`` / manual review.  Undated negations fail closed.  No new
  evidence means rejection without state/note writes, proof gaps or quota
  consumption.  New evidence only unlocks the *existing* proof gate — controls,
  oracle, proof_level and verbatim quotes are still required.

All tests build a throw-away SQLite store under ``tmp_path``; they never touch
``data/qsight.db``.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from qsight.core import tools
from qsight.core.proof_gate import (
    NEGATIVE_VERIFY_STATES,
    negative_review_time,
    new_evidence_after_negative,
)
from qsight.db.store import Store

# Benign non-RCE leak finding: passes oracle_quality / command-evidence gates.
FINDING_TITLE = "未授权信息泄露：/api/export 匿名可读取用户手机号"
FINDING_EVIDENCE = "GET /api/export?id=1 -> 200 records=3 phone=13800000001"
QUOTE = "phone=13800000001"
EXCHANGE_BODY = "records=3 phone=13800000001 email=user@example.test"
EXCHANGE_URL = "http://example.test/api/export?id=1"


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


async def _leak_finding(store: Store, task_id: str, *, state: str = "candidate",
                        note: str = "", title: str = FINDING_TITLE,
                        evidence: str = FINDING_EVIDENCE) -> int:
    """A finding that fits the benign data-leak proof fixture."""
    return await _new_finding(
        store, task_id, state=state, note=note,
        title=title, evidence=evidence)


def _build_tools(monkeypatch, store: Store, *, task_id: str, intent_id: int):
    ctx = tools.ToolContext(store=store, task_id=task_id, intent_id=intent_id)
    # Build the real worker tool closures without the heavy instrumentation layer.
    monkeypatch.setattr(tools, "_instrument", lambda ctx, ts, role="worker": ts)
    return {t.name: t for t in tools.build_worker_tools(ctx)}, ctx


async def _fetch(store: Store, sql: str, params: tuple[Any, ...]) -> dict:
    row = await store._fetchone(sql, params)
    return dict(row) if row is not None else {}


async def _finding(store: Store, task_id: str, finding_id: int) -> dict:
    return await _fetch(
        store,
        "SELECT verify_state, verify_note, proof_level, evidence_quotes, updated_at"
        " FROM findings WHERE task_id=? AND id=?", (task_id, finding_id))


async def _activity_count(store: Store, task_id: str) -> int:
    row = await _fetch(
        store, "SELECT COUNT(*) AS n FROM activity WHERE task_id=?", (task_id,))
    return int(row.get("n") or 0)


def _per_key(task_id: str, intent_id: int, finding_id: int) -> str:
    return f"verify_finding.attempts.{task_id}.{int(intent_id)}.{int(finding_id)}"


def _global_key(task_id: str, finding_id: int) -> str:
    return f"verify_finding.attempts.global.{task_id}.{int(finding_id)}"


async def _attempt_settings(store: Store) -> dict[str, int]:
    """All persisted verify_finding attempt counters (int values only)."""
    rows = await store._fetchall(
        "SELECT key, value FROM settings WHERE key LIKE 'verify_finding.attempts.%'"
        " ORDER BY key") or []
    out: dict[str, int] = {}
    for row in rows:
        data = dict(row)
        try:
            out[str(data["key"])] = int(json.loads(str(data["value"])))
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
    return out


async def _add_exchange(store: Store, task_id: str, *, ts: str = "",
                        body: str = EXCHANGE_BODY, intent_id: int = 0,
                        url: str = EXCHANGE_URL) -> int:
    eid = int(await store.add_exchange(
        task_id=task_id, intent_id=intent_id, method="GET", url=url,
        status=200, resp_body=body))
    if ts:
        await store._exec(
            "UPDATE exchanges SET ts=? WHERE task_id=? AND id=?",
            (ts, task_id, eid))
    return eid


def _shift_ts(ts: str, *, seconds: int) -> str:
    parsed = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (parsed + timedelta(seconds=seconds)).astimezone(timezone.utc).isoformat(
        timespec="seconds")


async def _review_time(store: Store, task_id: str, finding_id: int,
                       state: str = "not_reproduced") -> str:
    row = await _fetch(
        store,
        "SELECT created_at FROM activity WHERE task_id=? AND title=?"
        " ORDER BY id DESC LIMIT 1",
        (task_id, f"复核发现 #{int(finding_id)}：{state}"))
    return str(row.get("created_at") or "")


def _verified_payload(finding_id: int, *, exchange_ids: str = "",
                      **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "finding_id": int(finding_id),
        "result": "verified",
        "note": "独立复核：同端点不同参数的真实数据差异",
        "positive": "GET /api/export?id=1 返回 records=3 与手机号 phone=13800000001",
        "negative": "GET /api/export?id=999 返回 records=0 且无手机号",
        "oracle": "只有有效 id 才返回真实手机号，空结果对照排除缓存与噪声",
        "proof_level": 3,
        "evidence_quotes": QUOTE,
        "evidence_exchange_ids": exchange_ids,
    }
    payload.update(overrides)
    return payload


# --------------------------------------------------------------------------- #
# Negative terminal state: no new evidence => reject, no writes, no quota use
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("state,result", [
    ("not_reproduced", "verified"),
    ("not_reproduced", "reproduced"),
    ("discarded", "verified"),
])
async def test_verified_retry_on_negative_finding_is_rejected(
        store, monkeypatch, state, result):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state=state, note="已否定：重放无差异")
    before = await _finding(store, tid, fid)
    activity_before = await _activity_count(store, tid)
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": result,
        "positive": "正对照：cmd=id 返回 uid=33",
        "negative": "负对照：无 cmd 参数无回显",
        "oracle": "只有命令执行能解释该回显",
        "proof_level": 3, "evidence_quotes": "uid=33",
    })

    # Terminal rejection with an actionable hint; no state/note/gap/quota writes.
    assert "已否定，不要重复验证" in out
    assert "新 finding" in out and "人工复核" in out
    assert "提供新 exchange" in out and "另建新 finding/人工复核" in out
    assert "evidence_exchange_ids" in out
    assert "未提供 evidence_exchange_ids" in out
    # No activity exists for the direct-SQL negative row, so updated_at is the
    # documented fallback time source and must be surfaced to the caller.
    assert "findings.updated_at" in out
    after = await _finding(store, tid, fid)
    # The terminal rejection must not rewrite state/note or append a proof gap.
    assert after["verify_state"] == state
    assert after["verify_note"] == before["verify_note"]
    assert "[proof gap" not in after["verify_note"]
    assert await _activity_count(store, tid) == activity_before
    assert await _attempt_settings(store) == {}


async def test_not_reproduced_writeback_semantics_are_unchanged(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _new_finding(store, tid, state="candidate")
    by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    out = await by_name["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放后无差异",
    })

    assert "not_reproduced" in out
    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "not_reproduced"
    # Terminal writeback is recorded as a review activity (the reliable time
    # source for a later fresh-evidence check) and does not consume quota.
    assert await _review_time(store, tid, fid) != ""
    assert await _attempt_settings(store) == {}
    assert "[proof gap" not in row["verify_note"]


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
    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "not_reproduced"
    # Terminal writebacks neither bump nor reset the counters.
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 3,
        _global_key(tid, fid): 3,
    }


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
    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "candidate"
    # A verified attempt that reaches the proof gate consumes one attempt in
    # both the per-intent and the global counter.
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 1,
        _global_key(tid, fid): 1,
    }


# --------------------------------------------------------------------------- #
# Global quota: per-intent cap message preserved, cross-intent cap added
# --------------------------------------------------------------------------- #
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

    # 4th attempt on the same intent+finding is rejected before any gate/write,
    # with the preserved per-intent terminal message.
    cap_out = await by_name["verify_finding"].ainvoke(payload)
    assert "已达硬上限 3 次" in cap_out
    assert "本意图 #116" in cap_out
    assert "不要继续重试同一 finding" in cap_out
    assert "新 finding" in cap_out and "人工复核" in cap_out
    assert "跨意图全局" not in cap_out

    # The cap is hard/idempotent: repeated calls neither execute nor bump.
    again = await by_name["verify_finding"].ainvoke(payload)
    assert "已达硬上限 3 次" in again
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 3,
        _global_key(tid, fid): 3,
    }

    # Another finding in the same intent still gets its first attempt.
    other_finding = await by_name["verify_finding"].ainvoke({
        "finding_id": fid_other, "result": "verified"})
    assert "暂不记为 verified" in other_finding
    assert "硬上限" not in other_finding
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 3,
        _per_key(tid, 116, fid_other): 1,
        _global_key(tid, fid): 3,
        _global_key(tid, fid_other): 1,
    }

    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "candidate"


async def test_cross_intent_global_quota_blocks_reopen_and_is_idempotent(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)
    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    tools_118, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=118)
    payload = {"finding_id": fid, "result": "verified"}

    # 2 attempts on intent 116, then 1 on intent 117: all reach the proof gate.
    for _ in range(2):
        out = await tools_116["verify_finding"].ainvoke(payload)
        assert "暂不记为 verified" in out and "硬上限" not in out
    out_117 = await tools_117["verify_finding"].ainvoke(payload)
    assert "暂不记为 verified" in out_117 and "硬上限" not in out_117
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 2,
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 3,
    }

    # 117's second attempt is blocked by the global quota even though its
    # per-intent count is only 1.
    before = await _finding(store, tid, fid)
    activity_before = await _activity_count(store, tid)
    cap_117 = await tools_117["verify_finding"].ainvoke(payload)
    assert "跨意图全局" in cap_117 and "全局" in cap_117
    assert "已达硬上限 3 次" in cap_117
    assert "本意图 #117 已用 1 次" in cap_117
    assert "不要换意图继续重试同一 finding" in cap_117
    assert "新 finding" in cap_117 and "人工复核" in cap_117

    # A brand-new intent is blocked too; capped calls add no state/note/activity.
    cap_118 = await tools_118["verify_finding"].ainvoke(payload)
    assert "跨意图全局" in cap_118 and "已达硬上限 3 次" in cap_118
    assert "本意图 #118 已用 0 次" in cap_118
    again = await tools_118["verify_finding"].ainvoke(payload)
    assert "跨意图全局" in again
    after = await _finding(store, tid, fid)
    assert after["verify_state"] == "candidate"
    assert after["verify_note"] == before["verify_note"]
    assert after["verify_note"].count("[proof gap") == before["verify_note"].count("[proof gap")
    assert await _activity_count(store, tid) == activity_before
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 2,
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 3,
    }

    # Terminal writeback is still allowed at the cap and does not consume quota.
    neg = await tools_118["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放无差异",
    })
    assert "已记录复核结论" in neg and "硬上限" not in neg
    assert (await _finding(store, tid, fid))["verify_state"] == "not_reproduced"
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 2,
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 3,
    }


async def test_legacy_per_intent_counts_are_included_in_global_quota(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    # Pre-global data: counters exist only under per-intent keys (2 + 1 = 3).
    await store.set_setting(_per_key(tid, 116, fid), 2)
    await store.set_setting(_per_key(tid, 117, fid), 1)
    tools_118, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=118)

    out = await tools_118["verify_finding"].ainvoke({
        "finding_id": fid, "result": "verified"})
    assert "跨意图全局" in out and "已达硬上限 3 次" in out
    assert "本意图 #118 已用 0 次" in out
    assert (await _finding(store, tid, fid))["verify_state"] == "candidate"
    # Capped call does not backfill a global key or bump per-intent counts.
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 2,
        _per_key(tid, 117, fid): 1,
    }


async def test_new_evidence_does_not_bypass_global_quota(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    # Exhaust the global budget, then close the finding negatively (allowed).
    for _ in range(3):
        await tools_116["verify_finding"].ainvoke({"finding_id": fid, "result": "verified"})
    neg = await tools_116["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放无差异",
    })
    assert "已记录复核结论" in neg
    neg_time = await _review_time(store, tid, fid)
    new_eid = await _add_exchange(store, tid, ts=_shift_ts(neg_time, seconds=60))
    before = await _finding(store, tid, fid)
    activity_before = await _activity_count(store, tid)

    # Fresh evidence passes the new-evidence gate but the global hard cap is
    # independent and still terminal: no state/note/gap write, no extra attempt.
    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    out = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=str(new_eid)))
    assert "跨意图全局" in out and "已达硬上限 3 次" in out
    assert "暂不记为 verified" not in out
    after = await _finding(store, tid, fid)
    assert after["verify_state"] == "not_reproduced"
    assert after["verify_note"] == before["verify_note"]
    assert await _activity_count(store, tid) == activity_before
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 3,
        _global_key(tid, fid): 3,
    }


async def test_global_and_per_intent_counts_are_not_double_counted(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    # Both records exist for the same 2 attempts.  Summing them would give 4
    # and wrongly block; max(global=2, per-intent sum=2) allows the 3rd attempt.
    await store.set_setting(_per_key(tid, 116, fid), 1)
    await store.set_setting(_per_key(tid, 117, fid), 1)
    await store.set_setting(_global_key(tid, fid), 2)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    out = await tools_116["verify_finding"].ainvoke({
        "finding_id": fid, "result": "verified"})
    assert "暂不记为 verified" in out
    assert "硬上限" not in out and "跨意图全局" not in out
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 2,
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 3,
    }

    # The next attempt from any intent is now at the global cap.
    tools_118, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=118)
    capped = await tools_118["verify_finding"].ainvoke({
        "finding_id": fid, "result": "verified"})
    assert "跨意图全局" in capped and "已达硬上限 3 次" in capped


async def test_global_quota_reservation_is_atomic_across_concurrent_intents(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    workers = []
    for intent_id in (200, 201, 202, 203, 204, 205):
        by_name, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=intent_id)
        workers.append(by_name["verify_finding"])

    # Six different intents race to verify the same finding: exactly three may
    # reach the proof gate; the rest must see the terminal global-cap message.
    outputs = await asyncio.gather(*(
        worker.ainvoke({"finding_id": fid, "result": "verified"})
        for worker in workers))
    allowed = [out for out in outputs if "暂不记为 verified" in out]
    capped = [out for out in outputs if "已达硬上限 3 次" in out]
    assert len(allowed) == 3, outputs
    assert len(capped) == 3, outputs
    assert all("跨意图全局" in out for out in capped)

    settings = await _attempt_settings(store)
    assert settings[_global_key(tid, fid)] == 3
    per_keys = {key: value for key, value in settings.items()
                if key.startswith(f"verify_finding.attempts.{tid}.")}
    assert sum(per_keys.values()) == 3
    assert len(per_keys) == 3 and set(per_keys.values()) == {1}
    assert (await _finding(store, tid, fid))["verify_state"] == "candidate"


async def test_quota_cleanup_resets_only_target_finding(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    fid_other = await _leak_finding(
        store, tid,
        title="未授权信息泄露：/api/orders 匿名可读取用户订单",
        evidence="GET /api/orders?id=1 -> 200 orders=2 balance=99.5")
    assert fid_other != fid
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    # Exhaust fid and consume one attempt on another finding.
    for _ in range(3):
        await tools_116["verify_finding"].ainvoke({"finding_id": fid, "result": "verified"})
    await tools_116["verify_finding"].ainvoke({"finding_id": fid_other, "result": "verified"})
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 3,
        _per_key(tid, 116, fid_other): 1,
        _global_key(tid, fid): 3,
        _global_key(tid, fid_other): 1,
    }

    # Cleaning this finding's counters (task/finding cleanup or manual reset)
    # releases its budget without touching another finding's counters.
    await store._exec(
        "DELETE FROM settings WHERE key IN (?,?)",
        (_per_key(tid, 116, fid), _global_key(tid, fid)))
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid_other): 1,
        _global_key(tid, fid_other): 1,
    }

    eid = await _add_exchange(store, tid)
    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    out = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=str(eid)))
    assert "已记录复核结论" in out and "→ verified" in out
    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "verified"
    assert row["proof_level"] >= 3
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid_other): 1,
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 1,
        _global_key(tid, fid_other): 1,
    }


# --------------------------------------------------------------------------- #
# Fresh evidence after negation: reopen only with exchanges newer than negation
# --------------------------------------------------------------------------- #
async def test_new_evidence_after_not_reproduced_reopens_and_still_runs_proof_gate(
        store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)

    # 1) One failed attempt on the candidate (consumes 1 attempt, writes a gap).
    miss = await tools_116["verify_finding"].ainvoke({"finding_id": fid, "result": "verified"})
    assert "暂不记为 verified" in miss
    # 2) Terminal negative writeback: allowed, writes the review activity that
    #    provides the reliable negation timestamp; no quota consumed.
    neg = await tools_116["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "首轮重放无差异",
    })
    assert "已记录复核结论" in neg
    neg_time = await _review_time(store, tid, fid)
    assert neg_time
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 1,
        _global_key(tid, fid): 1,
    }

    # 3) Evidence produced AFTER negation: strictly later exchange ts.
    new_eid = await _add_exchange(store, tid, ts=_shift_ts(neg_time, seconds=60))
    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)

    # 4) Fresh evidence unlocks the gate, but the ORIGINAL controls gate still
    #    rejects a payload without positive/negative/oracle.
    incomplete = _verified_payload(
        fid, exchange_ids=str(new_eid), positive="", negative="")
    gate_out = await tools_117["verify_finding"].ainvoke(incomplete)
    assert "暂不记为 verified" in gate_out
    assert "positive（正对照）" in gate_out and "negative（同请求形状的负对照）" in gate_out
    failed_row = await _finding(store, tid, fid)
    assert failed_row["verify_state"] == "not_reproduced"  # not promoted
    assert "[proof gap" in failed_row["verify_note"]
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 1,
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 2,
    }

    # 5) Same fresh evidence + full controls/quotes passes the original proof
    #    gate and promotes to verified; the stale proof gap is cleaned.
    out = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=str(new_eid)))
    assert "已记录复核结论" in out and "→ verified" in out
    assert "暂不记为 verified" not in out
    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "verified"
    assert int(row["proof_level"]) >= 3
    assert QUOTE in str(row["evidence_quotes"])
    assert "proof gap" not in str(row["verify_note"]).lower()
    assert "proof_id=" in str(row["verify_note"])
    assert await _attempt_settings(store) == {
        _per_key(tid, 116, fid): 1,
        _per_key(tid, 117, fid): 2,
        _global_key(tid, fid): 3,
    }


async def test_discarded_finding_reopens_with_new_evidence_using_updated_at_fallback(
        store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    # discard_finding writes no review activity: negation time must fall back
    # to findings.updated_at.
    await store.discard_finding(tid, fid, intent_id=50, reason="证据不足，丢弃")
    row = await _finding(store, tid, fid)
    assert row["verify_state"] == "discarded"
    assert await _review_time(store, tid, fid, "discarded") == ""
    neg = await negative_review_time(store, tid, fid, current_state="discarded")
    assert neg["source"] == "findings.updated_at"
    assert neg["at"] == row["updated_at"]

    new_eid = await _add_exchange(
        store, tid, ts=_shift_ts(str(row["updated_at"]), seconds=60))
    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    out = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=str(new_eid)))

    assert "已记录复核结论" in out and "→ verified" in out
    row_done = await _finding(store, tid, fid)
    assert row_done["verify_state"] == "verified"
    assert "proof gap" not in str(row_done["verify_note"]).lower()
    assert await _attempt_settings(store) == {
        _per_key(tid, 117, fid): 1,
        _global_key(tid, fid): 1,
    }


async def test_old_or_same_second_evidence_is_rejected_after_negation(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)
    neg = await tools_116["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放无差异",
    })
    assert "已记录复核结论" in neg
    neg_time = await _review_time(store, tid, fid)
    assert neg_time

    # Exchanges exist (one before negation, one in the same second): neither is
    # "produced after negation", so both are old evidence.
    old_eid = await _add_exchange(store, tid, ts=_shift_ts(neg_time, seconds=-120))
    same_eid = await _add_exchange(store, tid, ts=neg_time)
    before = await _finding(store, tid, fid)
    activity_before = await _activity_count(store, tid)

    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    out = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=f"{old_eid},{same_eid}"))

    assert "已否定，不要重复验证" in out
    assert "旧证据" in out and "不晚于否定时间" in out
    assert f"#{old_eid}" in out and f"#{same_eid}" in out
    assert "来源：activity" in out
    assert "提供新 exchange" in out and "另建新 finding/人工复核" in out
    after = await _finding(store, tid, fid)
    assert after["verify_state"] == "not_reproduced"
    assert after["verify_note"] == before["verify_note"]
    assert "[proof gap" not in after["verify_note"]
    assert await _activity_count(store, tid) == activity_before
    assert await _attempt_settings(store) == {}


async def test_newer_evidence_mixed_with_old_evidence_reopens(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)
    await tools_116["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放无差异",
    })
    neg_time = await _review_time(store, tid, fid)
    old_eid = await _add_exchange(store, tid, ts=_shift_ts(neg_time, seconds=-60))
    new_eid = await _add_exchange(store, tid, ts=_shift_ts(neg_time, seconds=60))
    gate = await new_evidence_after_negative(
        store, tid, fid, f"{old_eid},{new_eid}", current_state="not_reproduced")
    assert gate["has_new_evidence"] is True
    assert gate["newer_ids"] == [new_eid]
    assert gate["older_ids"] == [old_eid]

    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    out = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=f"{old_eid},{new_eid}"))
    assert "已记录复核结论" in out and "→ verified" in out
    assert (await _finding(store, tid, fid))["verify_state"] == "verified"


async def test_new_exchange_not_supplied_or_foreign_is_not_discovered(store, monkeypatch):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid)
    tools_116, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=116)
    await tools_116["verify_finding"].ainvoke({
        "finding_id": fid, "result": "not_reproduced", "note": "重放无差异",
    })
    neg_time = await _review_time(store, tid, fid)

    # A genuinely newer exchange exists in this task, but the caller did not
    # pass evidence_exchange_ids: it must not be auto-discovered as new evidence.
    new_eid = await _add_exchange(store, tid, ts=_shift_ts(neg_time, seconds=60))
    tools_117, _ = _build_tools(monkeypatch, store, task_id=tid, intent_id=117)
    before = await _finding(store, tid, fid)

    no_ids = await tools_117["verify_finding"].ainvoke(_verified_payload(fid))
    assert "已否定，不要重复验证" in no_ids
    assert "未提供 evidence_exchange_ids" in no_ids
    assert "来源：activity" in no_ids

    # Exchanges of another task (even with a newer ts) and unknown ids do not
    # count as new evidence for this finding.
    other_tid = await _new_task(store)
    foreign_eid = await _add_exchange(
        store, other_tid, ts=_shift_ts(neg_time, seconds=120))
    assert foreign_eid != new_eid
    foreign = await tools_117["verify_finding"].ainvoke(
        _verified_payload(fid, exchange_ids=f"{foreign_eid},999999"))
    assert "已否定，不要重复验证" in foreign
    assert "无效证据" in foreign and f"#{foreign_eid}" in foreign and "#999999" in foreign
    assert "新 exchange" in foreign

    after = await _finding(store, tid, fid)
    assert after["verify_state"] == "not_reproduced"
    assert after["verify_note"] == before["verify_note"]
    assert "[proof gap" not in after["verify_note"]
    assert await _attempt_settings(store) == {}


# --------------------------------------------------------------------------- #
# Freshness helper: timestamp source + fail-closed behaviour
# --------------------------------------------------------------------------- #
async def test_negative_review_time_uses_latest_matching_activity(store):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid, state="not_reproduced")
    await store._exec(
        "UPDATE findings SET updated_at=? WHERE task_id=? AND id=?",
        ("2027-01-01T10:00:00+00:00", tid, fid))
    for ts, title in (
        ("2027-01-01T10:00:05+00:00", f"复核发现 #{fid}：not_reproduced"),
        ("2027-01-01T10:05:00+00:00", f"复核发现 #{fid}：verified"),
        ("2027-01-01T10:10:00+00:00", f"复核发现 #{fid}：not_reproduced"),
    ):
        seq = await store.add_activity(tid, 116, 0, "system", title, "t", kind="system")
        # add_activity stamps "now"; pin the ordered review moments explicitly.
        await store._exec(
            "UPDATE activity SET created_at=? WHERE task_id=? AND seq=?",
            (ts, tid, int(seq)))

    neg = await negative_review_time(store, tid, fid, current_state="not_reproduced")
    assert neg["source"] == "activity"
    assert neg["at"] == "2027-01-01T10:10:00+00:00"
    assert neg["parsed"] is True


async def test_negative_review_time_falls_back_when_state_not_in_activity(store):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid, state="discarded")
    await store.add_activity(
        tid, 116, 0, "system", f"复核发现 #{fid}：not_reproduced", "t", kind="system")
    await store._exec(
        "UPDATE findings SET updated_at=? WHERE task_id=? AND id=?",
        ("2027-01-02T00:00:00+00:00", tid, fid))

    neg = await negative_review_time(store, tid, fid, current_state="discarded")
    assert neg["source"] == "findings.updated_at"
    assert neg["at"] == "2027-01-02T00:00:00+00:00"
    assert neg["activity_state"] == "not_reproduced"


async def test_undated_negation_fails_closed(store):
    tid = await _new_task(store)
    fid = await _leak_finding(store, tid, state="not_reproduced")
    # No review activity and no parseable findings timestamps.
    await store._exec(
        "UPDATE findings SET updated_at=?, created_at=? WHERE task_id=? AND id=?",
        ("not-a-date", "", tid, fid))
    eid = await _add_exchange(store, tid, ts="2027-01-03T00:00:00+00:00")

    neg = await negative_review_time(store, tid, fid, current_state="not_reproduced")
    assert neg["parsed"] is False and neg["at"] == ""
    gate = await new_evidence_after_negative(
        store, tid, fid, eid, current_state="not_reproduced")
    assert gate["has_new_evidence"] is False
    assert gate["negated_at_parsed"] is False
    assert gate["older_ids"] == [eid]

    out = tools._verify_negative_reopen_rejection(fid, "not_reproduced", gate)
    assert "无法确定最近一次否定时间" in out
    assert "拒绝重开" in out


def test_negative_states_constant_matches_tools_guard():
    assert tools._VERIFY_FINDING_NEGATIVE_STATES == set(NEGATIVE_VERIFY_STATES)
