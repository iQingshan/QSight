"""漏洞后半程流水线（docs/248 → docs/257/261）：自动「独立复测 + 报告」。

- 机械 retester（core/retester.py）秒级先跑；
- 这里：LLM retester（graphs/retester.py）→ reproduced → 结构化报告；
- verified-无报告：直接补报告；candidate：LLM 复测；
- 递归上限 120（30 实测频繁 GraphRecursionError）；失败最多重试 3 次；
- 全局并发信号量（默认 2）：避免批量 drain 把 LLM 端点打爆（实测 500 上游错误）；
- 只在真实 LLM（非 mock）时启用。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from typing import Any

_TASKS: set[asyncio.Task] = set()
_INFLIGHT: set[int] = set()
_MAX_TRIES = 3
_RETEST_RECURSION = 120
#: 同时进行的复测/报告数（跨任务）；上游已恢复时 2 个（故障时由冷却/重试窗口兜底）
_SEM = asyncio.Semaphore(2)
#: 上游 5xx/限流时的冷却截止（避免在故障窗口内继续打）
_COOLDOWN_UNTIL = 0.0
_COOLDOWN_S = 30.0
#: 上游失败耗尽重试后，恢复窗口多久可再试一次（LLM 网关故障恢复后自动解冻）
_UPSTREAM_RETRY_AFTER = 600.0


def enabled(ctx: Any) -> bool:
    st = getattr(ctx, "settings", None)
    if st is None:
        return False
    prov = str(getattr(st, "llm_provider", "mock") or "mock")
    return prov not in ("mock", "", "none")


async def _done_ids(store: Any, tid: str) -> list[int]:
    from qsight.core import state_keys as _sk

    with contextlib.suppress(Exception):
        raw = await store.get_setting(_sk.task_key("auto_pipeline", tid), [])
        if isinstance(raw, str):
            raw = json.loads(raw)
        return [int(x) for x in (raw or [])]
    return []


async def _set_done(store: Any, tid: str, done: list[int]) -> None:
    from qsight.core import state_keys as _sk

    with contextlib.suppress(Exception):
        await store.set_setting(_sk.task_key("auto_pipeline", tid),
                                json.dumps(list(dict.fromkeys(done))[-200:]))


def _queue_allowed(finding_id: int, verified: bool, done_ids: set[int],
                   tries: dict, inflight: set[int]) -> bool:
    """verified-无报告优先补报告；candidate 按 tries 规则决定是否重试。"""
    fid = int(finding_id)
    if fid in inflight:
        return False
    entry = tries.get(str(fid))
    if verified:
        # verified 且无报告：即使之前作为 candidate 排过（done 无 tries），也必须补报告
        if fid in done_ids and entry is not None and not _retry_allowed(entry):
            return False
        return True
    if fid in done_ids:
        return _retry_allowed(entry)
    return True


def _retry_allowed(entry: Any) -> bool:
    """判断一个 tries 记录是否还允许排队（兼容旧 int 记录）。"""
    if isinstance(entry, dict):
        n = int(entry.get("n") or 0)
        ts = float(entry.get("ts") or 0)
        kind = str(entry.get("kind") or "other")
    else:
        n = int(entry or 0)
        ts = 0.0
        kind = "legacy" if n else "other"
    if 0 < n < _MAX_TRIES:
        return True
    # 老版本 int 记录（无法区分故障类型）给一次恢复机会；上游故障按窗口恢复
    if (n >= _MAX_TRIES and kind in ("upstream", "legacy")
            and (ts == 0 or time.time() - ts >= _UPSTREAM_RETRY_AFTER)):
        return True
    return False


async def _bump_tries(store: Any, tid: str, finding_id: int, *, kind: str = "other") -> int:
    from qsight.core import state_keys as _sk

    key = _sk.task_key("auto_pipeline_tries", tid)
    tries: dict = {}
    with contextlib.suppress(Exception):
        raw = await store.get_setting(key, {})
        if isinstance(raw, str):
            raw = json.loads(raw)
        if isinstance(raw, dict):
            tries = raw
    old = tries.get(str(finding_id))
    old_n = int(old.get("n") or 0) if isinstance(old, dict) else int(old or 0)
    n = old_n + 1
    tries[str(finding_id)] = {"n": n, "ts": time.time(), "kind": kind}
    with contextlib.suppress(Exception):
        await store.set_setting(key, json.dumps(tries))
    return n


async def _clear_tries(store: Any, tid: str, finding_id: int) -> None:
    from qsight.core import state_keys as _sk

    key = _sk.task_key("auto_pipeline_tries", tid)
    tries: dict = {}
    with contextlib.suppress(Exception):
        raw = await store.get_setting(key, {})
        if isinstance(raw, str):
            raw = json.loads(raw)
        if isinstance(raw, dict):
            tries = raw
        tries.pop(str(finding_id), None)
        await store.set_setting(key, json.dumps(tries))


async def process_finding(ctx: Any, finding_id: int) -> None:
    """独立会话复测 → 写报告。verified-无报告直接报告；失败可重试。"""
    store = ctx.store
    settings = getattr(ctx, "settings", None)
    tid = str(getattr(ctx, "task_id", "") or "")
    fid = int(finding_id)
    try:
        global _COOLDOWN_UNTIL
        _wait = _COOLDOWN_UNTIL - time.time()
        if _wait > 0:
            await asyncio.sleep(min(30.0, _wait))
        async with _SEM:
            # Materialise advisory root-cause clusters before retesting this
            # finding: duplicates must not fan out into repeated retests/reports.
            with contextlib.suppress(Exception):
                from qsight.core import finding_merge as _fm

                await _fm.merge_clusters(store, tid)
            from qsight.core.tools import ToolContext
            from qsight.graphs.retester import build_retester_graph
            from qsight.llm.router import resolve_agent_model
            from qsight.reports import generator

            row = await store._fetchone(
                "SELECT id, verify_state, COALESCE(status,'') status, COALESCE(report,'') report, severity,"
                " proof_level, evidence_quotes"
                " FROM findings WHERE id=?", (fid,))
            if not row or str(row["status"] or "") == "merged":
                return
            vs = str(row["verify_state"] or "candidate")
            has_report = bool(str(row["report"] or "").strip())
            if vs == "verified":
                from qsight.core.proof_gate import proof_sufficient

                if not proof_sufficient(row["proof_level"], row["evidence_quotes"]):
                    # 旧进程/旧库里残留的 verified-无 proof：在流水线第一次
                    # 碰到它时也修复，而不是等到下一次启动对账。
                    await store.reconcile_proof_consistency(tid)
                    row = await store._fetchone(
                        "SELECT id, verify_state, COALESCE(report,'') report, severity,"
                        " proof_level, evidence_quotes FROM findings WHERE id=?", (fid,))
                    if not row:
                        return
                    vs = str(row["verify_state"] or "candidate")
                    has_report = bool(str(row["report"] or "").strip())
            if vs != "verified":
                # Mechanical replay is already enqueued at report time; only
                # high/critical ambiguity deserves a full LLM retester turn.
                # low/medium candidates stay candidate (cheap mechanical
                # evidence remains available) instead of burning 174 retester
                # calls on routine re-checks.
                if str(row["severity"] or "").lower() not in ("high", "critical"):
                    return
                rctx = ToolContext(store=store, task_id=tid,
                                   policy=getattr(ctx, "policy", None), settings=settings,
                                   workdir=getattr(ctx, "workdir", "."))
                cfg = await store.get_agent("retester") or {}
                model, _ = await resolve_agent_model(store, settings, cfg, role="main")
                graph = build_retester_graph(model=model, store=store, ctx=rctx,
                                             checkpointer=None)
                out = await graph.ainvoke(
                    {"finding_id": fid},
                    {"configurable": {"thread_id": f"auto-retest:{fid}"},
                     "recursion_limit": _RETEST_RECURSION})
                verdict = str((out or {}).get("verdict") or "unknown")
                if verdict != "reproduced":
                    await _clear_tries(store, tid, fid)
                    return
                # docs/359 P0-2：retester settle 已通过统一桥（exchange 证据引用 +
                # quotes -> proof gate -> store.verify_finding + ProofObject）处理
                # reproduced；这里只消费 writeback，不再用 apply_retest_reproduction
                # 直接改状态（那会丢掉 proof_id 或绕过本次新增证据）。
                _wb = dict((out or {}).get("writeback") or {})
                _after = await store._fetchone(
                    "SELECT verify_state, proof_level, evidence_quotes"
                    " FROM findings WHERE id=?", (fid,))
                _proof_ok = False
                if _after is not None:
                    from qsight.core.proof_gate import proof_sufficient

                    _proof_ok = (str(_after["verify_state"] or "") == "verified"
                                 and proof_sufficient(_after["proof_level"],
                                                      _after["evidence_quotes"]))
                if _proof_ok and _wb.get("gate") == "verified":
                    if _wb.get("promoted"):
                        with contextlib.suppress(Exception):
                            from qsight.core import event_log as _elog

                            await _elog.append(
                                store, tid, "finding.verified",
                                {"finding_id": fid, "result": "verified",
                                 "note": "自动 LLM 复测复现",
                                 "proof_id": str(_wb.get("proof_id") or "")},
                                actor="verifier", ref=f"finding:{fid}")
                elif _wb.get("gate") == "gap":
                    # settle 的 bridge 已写 proof gap（含 exchange/quote 证据不足原因）。
                    pass
                else:
                    # 兜底：任何 reproduced 但未 verified 的路径都必须留显式 gap。
                    from qsight.core.proof_gate import record_proof_gap

                    await record_proof_gap(
                        store, tid, fid, source="retester.reproduced",
                        detail="复测 reproduced，但 finding 未通过 proof gate"
                               "（proof_level>=3 + evidence_quotes + ProofObject）"
                               f"或缺少 writeback 记录（gate={_wb.get('gate', '')}）；"
                               "请用 verify_finding(positive/negative/oracle/proof_level/"
                               "evidence_quotes) 补全。")
            elif has_report:
                await _clear_tries(store, tid, fid)
                return                                  # 已 verified 且有报告 → 无需处理
            cfg2 = await store.get_agent("reporter") or {}
            model2, _ = await resolve_agent_model(store, settings, cfg2, role="main")
            res = await generator.generate_finding_report(store, model2, fid)
            if isinstance(res, dict) and res.get("ok") is False:
                raise RuntimeError(f"reporter failed: {res.get('reason', '')}")
            await _clear_tries(store, tid, fid)
    except Exception as exc:                                  # noqa: BLE001
        _msg = str(exc)
        _up = any(k in _msg for k in ("InternalServerError", "500", "429", "RateLimit"))
        if _up:
            _COOLDOWN_UNTIL = max(_COOLDOWN_UNTIL, time.time() + _COOLDOWN_S)
        n = await _bump_tries(store, tid, fid, kind=("upstream" if _up else "other"))
        with contextlib.suppress(Exception):
            await store.add_activity(tid, 0, 0, "system", "finding 流水线失败",
                                     f"{type(exc).__name__}: {str(exc)[:160]}（第 {n} 次）",
                                     kind="system")
        if n < _MAX_TRIES:
            done = await _done_ids(store, tid)
            await _set_done(store, tid, [x for x in done if int(x) != fid])
    finally:
        _INFLIGHT.discard(fid)


def schedule(ctx: Any, finding_id: int) -> None:
    """后台调度 finding 流水线（非阻塞）。mock/离线环境直接跳过。"""
    if not enabled(ctx):
        return
    fid = int(finding_id)
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    _INFLIGHT.add(fid)
    t = loop.create_task(process_finding(ctx, fid))
    _TASKS.add(t)
    t.add_done_callback(_TASKS.discard)


async def schedule_pending(ctx: Any, store: Any, *, limit: int = 2) -> int:
    """找需要后半程的 finding 并排队：candidate，或 verified 但没有 report。"""
    if not enabled(ctx):
        return 0
    tid = str(getattr(ctx, "task_id", "") or "")
    if not tid:
        return 0
    done = await _done_ids(store, tid)
    # 失败重试恢复：done 里但 tries 在 (0, _MAX_TRIES) 的是上次异常失败的，重新排队
    from qsight.core import state_keys as _sk
    tries: dict = {}
    with contextlib.suppress(Exception):
        raw = await store.get_setting(_sk.task_key("auto_pipeline_tries", tid), {})
        if isinstance(raw, str):
            raw = json.loads(raw)
        if isinstance(raw, dict):
            tries = raw
    done_set = set(done)
    rows = await store._fetchall(
        "SELECT id, verify_state, COALESCE(report,'') report FROM findings WHERE task_id=?"
        " AND COALESCE(status,'') <> 'merged'"
        " AND (COALESCE(verify_state,'')='candidate'"
        "      OR (verify_state='verified' AND COALESCE(report,'')=''))"
        # 先补 verified-无报告（便宜且直接产出），再排队 candidate 复测
        " ORDER BY CASE WHEN COALESCE(verify_state,'')='verified' THEN 0 ELSE 1 END,"
        " CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
        " WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id DESC LIMIT 80", (tid,))
    todo = [int(r["id"]) for r in rows or []
            if _queue_allowed(int(r["id"]),
                              str(r["verify_state"] or "") == "verified",
                              done_set, tries, _INFLIGHT)][: max(1, int(limit))]
    if todo:
        for fid in todo:
            schedule(ctx, fid)
            done.append(fid)
        await _set_done(store, tid, done)
        with contextlib.suppress(Exception):
            await store.add_activity(tid, 0, 0, "system", "finding 自动复测/报告排队",
                                     f"{len(todo)} 条：{todo}", kind="system")
    return len(todo)


async def drain(timeout_s: float = 5.0) -> None:
    if not _TASKS:
        return
    with contextlib.suppress(Exception):
        await asyncio.wait(set(_TASKS), timeout=timeout_s)
