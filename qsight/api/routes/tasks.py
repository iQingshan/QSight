"""任务端点：创建、列表、详情、控制、图、活动、SSE。"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from qsight.api.schemas import ControlRequest, CreateShardTasksRequest, CreateTaskRequest
from qsight.core import state_keys as _sk

router = APIRouter(prefix="/api/tasks", tags=["tasks"])


def _sse(event: str, data: dict, *, seq: int | None = None) -> str:
    head = f"event: {event}\n"
    if seq is not None:
        head += f"id: {seq}\n"
    return head + f"data: {json.dumps(data, ensure_ascii=False)}\n\n"


async def _live_token_used(store: Any, task_ids: list[str]) -> dict[str, int]:
    """实时 token 用量：一次 GROUP BY 查询 ``llm_records``，返回 {task_id: total}。

    ``tasks.token_used`` 只在规划边界刷新，运行中会滞后（真实回归 t_1a2cadd17c7：
    07:15 实际 6.1M 时仍显示 4.37M）。列表/详情读取一律以 ``llm_records`` 的权威
    SUM 为准，且一次查完所有任务，避免 N+1。只返回**有记录**的任务，调用方对
    不在返回里的任务保留原值。
    """
    ids = list(dict.fromkeys(str(t or "") for t in (task_ids or []) if str(t or "")))
    if not ids:
        return {}
    marks = ",".join("?" for _ in ids)
    rows = await store._fetchall(
        "SELECT task_id, COALESCE(SUM(COALESCE(prompt_tokens,0)"
        "+COALESCE(completion_tokens,0)),0) AS token_total"
        " FROM llm_records WHERE task_id IN (" + marks + ") GROUP BY task_id",
        tuple(ids))
    out: dict[str, int] = {}
    for row in rows or []:
        try:
            tid = str(row["task_id"] or "")
            if tid:
                out[tid] = int(row["token_total"] or 0)
        except (KeyError, IndexError, TypeError, ValueError):
            continue
    return out


def _apply_live_token_used(items: list[dict], totals: dict[str, int]) -> None:
    """把实时 SUM 覆盖到任务 dict 的 ``token_used``；无记录的任务保留原值。"""
    for item in items or []:
        if not isinstance(item, dict):
            continue
        tid = str(item.get("id") or "")
        if tid in (totals or {}):
            item["token_used"] = int(totals[tid])


# --------------------------------------------------------------------------- #
# 问题 / 尝试 control-plane read model
# --------------------------------------------------------------------------- #

_CLAIM_TOKEN_PREFIX_LEN = 6
_QUESTION_SUMMARY_LIMIT = 280
_QUESTION_TEXT_LIMIT = 240
_QUESTION_REASON_LIMIT = 200
_ATTEMPT_INTENTS_PER_QUESTION = 12


def _question_clip(raw: Any, limit: int) -> str:
    text = " ".join(str(raw or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def _question_token_prefix(raw: Any) -> str:
    """只外发 claim token 的短前缀；完整 token 永不进入任何响应。"""
    return str(raw or "")[:_CLAIM_TOKEN_PREFIX_LEN]


def _question_iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts or 0)))


def _question_payload(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        got = json.loads(raw or "{}")
    except Exception:  # noqa: BLE001
        return {}
    return got if isinstance(got, dict) else {}


def _question_flag(raw: Any) -> bool:
    if isinstance(raw, str):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    return bool(raw)


def _question_lease(raw: Any, now: float) -> dict[str, Any]:
    try:
        until = float(raw or 0)
    except (TypeError, ValueError):
        until = 0.0
    return {
        "lease_until": until,
        "lease_remaining_s": max(0, int(round(until - now))) if until > now else 0,
        "lease_alive": bool(until > now),
    }


def _question_attempt_cancel(attempt_status: Any, cancel_requested: Any,
                             resolved_self: Any, intent_state: Any,
                             question_status: Any) -> tuple[bool, bool, bool]:
    """Return (resolved_self, cancel_requested, superseded) for one attempt.

    A normal attempt that finished (done/failed) *before* the question was later
    resolved is history, not a superseded attempt.  A queued/running attempt that
    was still open when the question resolved is superseded.
    """
    resolved = _question_flag(resolved_self)
    cancel = bool(
        _question_flag(cancel_requested) or str(attempt_status or "") == "superseded")
    finished_ok = str(intent_state or "") in ("done", "completed", "failed") and not cancel
    superseded = bool(
        cancel
        or (str(question_status or "") == "resolved" and not resolved and not finished_ok))
    return resolved, cancel, superseded


async def _question_rows(store: Any, sql: str,
                         args: tuple[Any, ...]) -> tuple[list[dict[str, Any]], bool]:
    """Read one control-plane table; missing table / read error -> empty + False."""
    try:
        rows = await store._fetchall(sql, args)
        return [dict(r) for r in (rows or [])], True
    except Exception:  # noqa: BLE001 - legacy DB without control-plane tables
        return [], False


async def _question_intents(store: Any, task_id: str,
                            intent_ids: set[int]) -> dict[int, dict[str, Any]]:
    """Summary/state/worker + selected payload flags for intents holding claims."""
    out: dict[int, dict[str, Any]] = {}
    ids = sorted(i for i in intent_ids if i)
    for start in range(0, len(ids), 400):
        chunk = ids[start:start + 400]
        marks = ",".join("?" for _ in chunk)
        with contextlib.suppress(Exception):
            rows = await store._fetchall(
                "SELECT id,state,summary,worker,payload FROM exploration_nodes"
                f" WHERE task_id=? AND id IN ({marks})", (task_id, *chunk)) or []
            for r in rows:
                d = dict(r)
                out[int(d.get("id") or 0)] = {
                    "summary": _question_clip(d.get("summary"), _QUESTION_SUMMARY_LIMIT),
                    "state": str(d.get("state") or ""),
                    "worker": str(d.get("worker") or ""),
                    "payload": _question_payload(d.get("payload")),
                }
    return out


async def _question_attempt_intents(
        store: Any, task_id: str, questions: list[dict[str, Any]],
        claimed_ids: set[int]) -> tuple[list[dict[str, Any]], int, int]:
    """Intents attached to these questions that do NOT currently hold an attempt claim.

    ``attempt_claims`` only has rows while a lease is held.  Queued (open) attempts,
    finished/failed attempts and attempts cancelled/superseded when another attempt
    resolved the question would otherwise vanish from the board.  SQL selects only
    the few payload flags needed (never the full payload / claim token).
    """
    by_key = {str(q.get("question_key") or ""): q for q in questions}
    keys = sorted(k for k in by_key if k)
    if not keys:
        return [], 0, 0
    raw: list[dict[str, Any]] = []
    for start in range(0, len(keys), 200):
        chunk = keys[start:start + 200]
        marks = ",".join("?" for _ in chunk)
        with contextlib.suppress(Exception):
            rows = await store._fetchall(
                "SELECT id,state,summary,worker,created_at,updated_at,"
                " json_extract(payload,'$.question_key') AS qkey,"
                " json_extract(payload,'$.cancel_requested') AS cancel_requested,"
                " json_extract(payload,'$.attempt_status') AS attempt_status,"
                " json_extract(payload,'$.cancel_reason') AS cancel_reason,"
                " json_extract(payload,'$.superseded_by') AS superseded_by,"
                " json_extract(payload,'$.question_resolved_by_self') AS resolved_self,"
                " json_extract(payload,'$.claim_released') AS claim_released"
                " FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                f" AND json_extract(payload,'$.question_key') IN ({marks})"
                " ORDER BY id DESC", (task_id, *chunk)) or []
            raw.extend(dict(r) for r in rows)
    items: list[dict[str, Any]] = []
    for r in raw:
        iid = int(r.get("id") or 0)
        if not iid or iid in claimed_ids:
            continue
        qkey = str(r.get("qkey") or "")
        q = by_key.get(qkey)
        if q is None:
            continue
        qstatus = str(q.get("status") or "open")
        state = str(r.get("state") or "")
        resolved_self, cancel_requested, superseded = _question_attempt_cancel(
            r.get("attempt_status"), r.get("cancel_requested"),
            r.get("resolved_self"), state, qstatus)
        if superseded:
            attempt_state = "superseded"
        elif qstatus == "resolved" and resolved_self:
            attempt_state = "finished"
        elif state in ("done", "completed"):
            attempt_state = "finished"
        elif state == "failed":
            attempt_state = "failed"
        elif state == "cancelled":
            attempt_state = "cancelled"
        elif state == "open":
            attempt_state = "queued"
        elif state in ("running", "active", "paused"):
            attempt_state = "no_lease"
        else:
            attempt_state = "inactive"
        items.append({
            "task_id": task_id,
            "question_key": qkey,
            "intent_id": iid,
            "intent_summary": _question_clip(r.get("summary"), _QUESTION_SUMMARY_LIMIT),
            "intent_state": state,
            "intent_worker": str(r.get("worker") or ""),
            "attempt_state": attempt_state,
            "cancel_requested": bool(cancel_requested),
            "superseded": bool(superseded),
            "attempt_status": str(r.get("attempt_status") or ""),
            "cancel_reason": _question_clip(r.get("cancel_reason"), _QUESTION_REASON_LIMIT),
            "superseded_by": _question_clip(r.get("superseded_by"), _QUESTION_REASON_LIMIT),
            "resolved_self": bool(resolved_self),
            "claim_released": _question_flag(r.get("claim_released")),
            "created_at": str(r.get("created_at") or ""),
            "updated_at": str(r.get("updated_at") or ""),
        })
    items.sort(key=lambda it: (-int(it["intent_id"]), str(it["question_key"])))
    total = len(items)
    queued = sum(1 for it in items if it["attempt_state"] == "queued")
    kept: list[dict[str, Any]] = []
    per_key: dict[str, int] = {}
    for it in items:
        key = str(it["question_key"])
        if per_key.get(key, 0) >= _ATTEMPT_INTENTS_PER_QUESTION:
            continue
        per_key[key] = per_key.get(key, 0) + 1
        kept.append(it)
    return kept, total, queued


@router.post("")
async def create_task(body: CreateTaskRequest, request: Request) -> dict:
    """建任务；带 `bench_code` 时先启动题目容器，再把容器地址并入 scope。

    否则手动建的 TSecBench 任务是"对着空气打"——容器没起，所有请求都连接失败。
    """
    scope = list(body.scope or [])
    bench_code = (getattr(body, "bench_code", "") or "").strip()
    container_info: dict = {}
    if bench_code:
        arena = getattr(request.app.state, "arena", None)
        if arena is not None:
            try:
                st = await arena.client.start(bench_code)
                addrs = [str(a) for a in (st.get("container_addr") or [])]
                scope = list(dict.fromkeys(scope + addrs))
                container_info = {"code": bench_code, "container_addr": addrs}
            except Exception as exc:
                return {"ok": False, "stage": "start_container",
                        "error": f"启动题目容器失败：{exc}"}
    if not scope:
        return {"ok": False, "stage": "scope",
                "error": "scope 为空：请显式给出授权范围，或带 bench_code 让平台容器地址自动补全"}
    task = await request.app.state.manager.create_task(
        title=body.title, goal=body.goal, scope=scope, category=body.category,
        max_workers=body.max_workers, mode=body.mode,
        success_criteria=body.success_criteria,
    )
    if bench_code:
        with contextlib.suppress(Exception):
            await request.app.state.store.set_setting(_sk.task_key("bench_code", task["id"]), bench_code)
    # 初始凭据（docs/248 P0-2）：低权/高权对照身份，授权矩阵需要
    for _c in (getattr(body, "credentials", None) or []):
        if not isinstance(_c, dict):
            continue
        with contextlib.suppress(Exception):
            await request.app.state.store.add_credential(
                task["id"],
                label=str(_c.get("label") or _c.get("name") or "")[:200],
                username=str(_c.get("username") or ""), password=str(_c.get("password") or ""),
                token=str(_c.get("token") or ""), cookie=str(_c.get("cookie") or ""),
                endpoint=str(_c.get("endpoint") or ""), protocol=str(_c.get("protocol") or ""),
                source=str(_c.get("source") or _c.get("label") or "task-input"))
    return {**task, **({"container": container_info} if container_info else {})}


@router.post("/shards")
async def create_shard_tasks_route(body: CreateShardTasksRequest,
                                   request: Request) -> dict:
    """多目标分片：每个目标 host 建一个独立任务（shard）。

    单目标等价于普通创建；多目标时由进程级 ``max_active_tasks`` 控制同时运行的
    shard 数，避免所有 worker 在一个任务里对多个目标形成蜂群。``bench_code`` 不
    适用于分片（一个容器对应一题），请用普通创建或显式 scope。
    """
    if str(getattr(body, "bench_code", "") or "").strip():
        return {"ok": False, "stage": "shard",
                "error": "分片创建不支持 bench_code；请用普通建任务或显式 scope"}
    from qsight.core.target_shards import create_shard_tasks as _create_shards

    res = await _create_shards(
        request.app.state.manager, title=body.title, goal=body.goal,
        scope=list(body.scope or []), max_workers=body.max_workers,
        category=body.category, mode=body.mode,
        success_criteria=body.success_criteria, link=bool(getattr(body, "link", True)))
    if not res.get("ok"):
        return res
    creds = list(getattr(body, "credentials", None) or [])
    if creds:
        for _t in res.get("tasks") or []:
            _tid = str(_t.get("id") or "")
            if not _tid:
                continue
            for _c in creds:
                if not isinstance(_c, dict):
                    continue
                with contextlib.suppress(Exception):
                    await request.app.state.store.add_credential(
                        _tid,
                        label=str(_c.get("label") or _c.get("name") or "")[:200],
                        username=str(_c.get("username") or ""),
                        password=str(_c.get("password") or ""),
                        token=str(_c.get("token") or ""),
                        cookie=str(_c.get("cookie") or ""),
                        endpoint=str(_c.get("endpoint") or ""),
                        protocol=str(_c.get("protocol") or ""),
                        source=str(_c.get("source") or _c.get("label") or "shard-input"))
    return res


@router.get("")
async def list_tasks(request: Request, limit: int = 50, offset: int = 0,
                     status: str | None = None, brief: int = 0) -> dict:
    # 分页：列表页每 4 秒轮询一次，一次拉全部 = 常态压力（payload、序列化、重渲染）。
    # `brief=1` 去掉 goal/scope 这类大字段（列表里只显示标题/状态/产出）。
    limit = max(1, min(200, int(limit or 50)))
    offset = max(0, int(offset or 0))
    store = request.app.state.store
    items = await store.list_tasks(limit=limit, status=status, offset=offset)
    with contextlib.suppress(Exception):
        _apply_live_token_used(
            items, await _live_token_used(store, [str(t.get("id") or "") for t in items]))
    counts = await store.task_counts_map([t["id"] for t in items])
    total = len(items)
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM tasks" + (" WHERE status=?" if status else ""),
            (status,) if status else ())
        total = int((row["c"] if row else len(items)) or len(items))
    # 已提交 flag 的任务 = 目标达成；done 但没 flag 只是"收尾"，别混为一谈
    solved_tasks: set[str] = set()
    solved_codes: set[str] = set()
    with contextlib.suppress(Exception):
        arena = getattr(request.app.state, "arena", None)
        state = (arena.status().get("state") or {}) if arena else {}
        for code, it in (state.get("items") or {}).items():
            if it.get("status") == "solved":
                solved_codes.add(str(code))
                if it.get("task_id"):
                    solved_tasks.add(str(it["task_id"]))
    for t in items:
        t["counts"] = counts.get(t["id"], {"facts": 0, "assets": 0, "findings": 0})
        _code = (t.get("title") or "").replace("[TSecBench]", "").strip()
        t["achieved"] = t["id"] in solved_tasks or _code in solved_codes
        if t.get("status") == "done" and not t["achieved"]:
            t["status_label"] = "未达成（收尾）"
        elif t["achieved"]:
            t["status_label"] = "已完成"
        else:
            t["status_label"] = {"running": "进行中", "queued": "排队中",
                                 "stopped": "已停止", "failed": "失败",
                                 "paused": "已暂停"}.get(t.get("status") or "", t.get("status") or "")
    if brief:
        # 列表页只要这些；goal 是最大的字段（单条几千字），必须排除。
        # **scope 要带上**：它是列表里"范围"那一列的唯一数据源，去掉之后
        # 整列全是 `—`（docs/122 实测）。scope 只有 1–3 个短串，代价可忽略。
        keep = {"id", "title", "status", "category", "rounds", "counts", "achieved",
                "status_label", "created_at", "updated_at", "started_at", "finished_at",
                "terminal_reason", "token_used", "max_workers", "scope"}
        items = [{k: v for k, v in t.items() if k in keep} for t in items]
    return {"items": items, "total": total, "limit": limit, "offset": offset,
            "has_more": offset + len(items) < total}


@router.get("/{task_id}")
async def get_task(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    task = await store.get_task(task_id)
    with contextlib.suppress(Exception):
        _apply_live_token_used([task], await _live_token_used(store, [task_id]))
    ov = await store.overview(task_id)
    return {**task, "counts": ov.node_stats, "coverage": ov.coverage}


@router.post("/{task_id}/control")
async def control(task_id: str, body: ControlRequest, request: Request) -> dict:
    mgr = request.app.state.manager
    if body.action == "pause":
        await mgr.pause(task_id)
    elif body.action == "resume":
        await mgr.resume(task_id)
    else:
        await mgr.stop(task_id, reason=body.reason or "user_stop")
    return {"ok": True, "action": body.action, "reason": body.reason or "user_stop"}


@router.get("/{task_id}/graph")
async def graph(task_id: str, request: Request, limit: int | None = None, full: bool = False,
                anchor_limit: int | None = None, fields: str = "full") -> dict:
    """任务探索图（默认有界：最近节点 + 活跃主线；`?full=1` 或 `?limit` 覆盖全量取完整图）。

    长任务的全量图可达 1MB+（500+ 节点 / 900+ 锚点），UI 只需其中很小一部分；
    默认裁剪与 `total_* / truncated / limit` 元数据见 `GraphRepo.graph`。
    """
    await request.app.state.store.get_task(task_id)
    return await request.app.state.store.graph(
        task_id, limit=limit, full=full, anchor_limit=anchor_limit, fields=fields)


@router.get("/{task_id}/activity")
async def activity(task_id: str, request: Request, after_seq: int = 0, limit: int = 100) -> dict:
    store = request.app.state.store
    if int(after_seq or 0) <= 0:
        # Initial page load must show the LATEST activity, not the oldest 100.
        # Previously after_seq=0 returned seq 1..100, so a refreshed task page
        # looked frozen on hour-old logs while the task was still running.
        limit = max(1, min(500, int(limit or 100)))
        rows = await store._fetchall(
            "SELECT * FROM activity WHERE task_id=? ORDER BY seq DESC LIMIT ?",
            (task_id, limit),
        )
        items = [dict(r) for r in reversed(list(rows or []))]
    else:
        items = await store.list_activity(task_id, after_seq=after_seq, limit=limit)
    return {"items": items, "last_seq": items[-1]["seq"] if items else after_seq}


@router.get("/{task_id}/questions")
async def task_questions(task_id: str, request: Request) -> dict[str, Any]:
    """问题 / 尝试只读面板：问题、尝试租约、排队/历史尝试、动作租约、等待者、对象锁与计数。

    - 只读；任务已结束（done / failed / stopped）时同样可读；
    - 旧库没有 control-plane 表时返回空数组 + ``available=false``，不抛 500；
    - 完整 ``claim_token`` 永不外发，只给 6 位前缀（租约以 owner/lease 为准）。
    """
    store = request.app.state.store
    task = await store.get_task(task_id)
    now = time.time()
    from qsight.core import control_plane as _cp

    available = True
    try:
        raw_questions = await _cp.list_questions(store, task_id)
        questions = [dict(q) for q in (raw_questions or []) if q is not None]
    except Exception:  # noqa: BLE001 - control-plane tables may be absent in old DBs
        questions = []
        available = False
    for q in questions:
        q["status"] = str(q.get("status") or "open")
        if not isinstance(q.get("expected_assertions"), list):
            q["expected_assertions"] = []
    q_by_key = {str(q.get("question_key") or ""): q for q in questions}

    raw_attempts, ok_attempts = await _question_rows(
        store,
        "SELECT * FROM attempt_claims WHERE task_id=?"
        " ORDER BY question_key, slot, intent_id", (task_id,))
    raw_actions, ok_actions = await _question_rows(
        store, "SELECT * FROM action_claims WHERE task_id=? ORDER BY action_key", (task_id,))
    raw_locks, ok_locks = await _question_rows(
        store, "SELECT * FROM object_locks WHERE task_id=? ORDER BY object_key", (task_id,))
    raw_waiters, ok_waiters = await _question_rows(
        store,
        "SELECT * FROM action_waiters WHERE task_id=? ORDER BY action_key, question_key",
        (task_id,))
    if not (ok_attempts and ok_actions and ok_locks and ok_waiters):
        available = False

    intent_ids = {
        int(r.get("intent_id") or 0)
        for r in raw_attempts + raw_actions + raw_locks + raw_waiters
    }
    intent_ids.discard(0)
    intent_meta = await _question_intents(store, task_id, intent_ids)

    def _meta(iid: Any) -> dict[str, Any]:
        return intent_meta.get(int(iid or 0)) or {}

    claimed_ids: set[int] = set()
    attempts: list[dict[str, Any]] = []
    for r in raw_attempts:
        iid = int(r.get("intent_id") or 0)
        claimed_ids.add(iid)
        m = _meta(iid)
        p = m.get("payload") or {}
        qkey = str(r.get("question_key") or "")
        qstatus = str((q_by_key.get(qkey) or {}).get("status") or "open")
        lease = _question_lease(r.get("lease_until"), now)
        resolved_self, cancel_requested, superseded = _question_attempt_cancel(
            p.get("attempt_status"), p.get("cancel_requested"),
            p.get("question_resolved_by_self"), m.get("state"), qstatus)
        if superseded:
            attempt_state = "superseded"
        elif not lease["lease_alive"]:
            attempt_state = "lease_expired"
        elif qstatus == "resolved":
            attempt_state = "resolving"
        else:
            attempt_state = "active"
        attempts.append({
            **lease,
            "task_id": task_id,
            "question_key": qkey,
            "question_status": qstatus,
            "intent_id": iid,
            "slot": int(r.get("slot") or 0),
            "worker": str(r.get("worker") or ""),
            "claim_token_prefix": _question_token_prefix(r.get("claim_token")),
            "created_at": str(r.get("created_at") or ""),
            "updated_at": str(r.get("updated_at") or ""),
            "intent_summary": m.get("summary") or "",
            "intent_state": m.get("state") or "",
            "intent_worker": m.get("worker") or "",
            "attempt_state": attempt_state,
            "cancel_requested": bool(cancel_requested),
            "superseded": bool(superseded),
            "attempt_status": str(p.get("attempt_status") or ""),
            "cancel_reason": _question_clip(p.get("cancel_reason"), _QUESTION_REASON_LIMIT),
            "superseded_by": _question_clip(p.get("superseded_by"), _QUESTION_REASON_LIMIT),
            "resolved_self": bool(resolved_self),
        })

    action_claims: list[dict[str, Any]] = []
    for r in raw_actions:
        iid = int(r.get("intent_id") or 0)
        m = _meta(iid)
        p = m.get("payload") or {}
        qkey = str(p.get("question_key") or "")
        qstatus = str((q_by_key.get(qkey) or {}).get("status") or "")
        lease = _question_lease(r.get("lease_until"), now)
        resolved_self, cancel_requested, superseded = _question_attempt_cancel(
            p.get("attempt_status"), p.get("cancel_requested"),
            p.get("question_resolved_by_self"), m.get("state"), qstatus)
        action_claims.append({
            **lease,
            "task_id": task_id,
            "action_key": str(r.get("action_key") or ""),
            "intent_id": iid,
            "worker": m.get("worker") or "",
            "claim_token_prefix": _question_token_prefix(r.get("claim_token")),
            "created_at": str(r.get("created_at") or ""),
            "updated_at": str(r.get("updated_at") or ""),
            "intent_summary": m.get("summary") or "",
            "intent_state": m.get("state") or "",
            "intent_worker": m.get("worker") or "",
            "question_key": qkey,
            "question_status": qstatus,
            "cancel_requested": bool(cancel_requested),
            "superseded": bool(superseded),
        })

    object_locks: list[dict[str, Any]] = []
    for r in raw_locks:
        iid = int(r.get("intent_id") or 0)
        m = _meta(iid)
        p = m.get("payload") or {}
        lease = _question_lease(r.get("lease_until"), now)
        object_locks.append({
            **lease,
            "task_id": task_id,
            "object_key": str(r.get("object_key") or ""),
            "intent_id": iid,
            "worker": m.get("worker") or "",
            "claim_token_prefix": _question_token_prefix(r.get("claim_token")),
            "created_at": str(r.get("created_at") or ""),
            "updated_at": str(r.get("updated_at") or ""),
            "intent_summary": m.get("summary") or "",
            "intent_state": m.get("state") or "",
            "intent_worker": m.get("worker") or "",
            "action_key": str(p.get("action_key") or ""),
            "question_key": str(p.get("question_key") or ""),
        })

    action_waiters: list[dict[str, Any]] = []
    for r in raw_waiters:
        iid = int(r.get("intent_id") or 0)
        m = _meta(iid)
        qkey = str(r.get("question_key") or "")
        q = q_by_key.get(qkey) or {}
        action_waiters.append({
            "task_id": task_id,
            "action_key": str(r.get("action_key") or ""),
            "question_key": qkey,
            "intent_id": iid,
            "created_at": str(r.get("created_at") or ""),
            "intent_summary": m.get("summary") or "",
            "intent_state": m.get("state") or "",
            "intent_worker": m.get("worker") or "",
            "question_status": str(q.get("status") or ""),
            "question_text": _question_clip(q.get("question_text"), _QUESTION_TEXT_LIMIT),
        })

    attempt_intents, intents_total, queued = await _question_attempt_intents(
        store, task_id, questions, claimed_ids)

    open_n = sum(1 for q in questions if str(q.get("status") or "open") == "open")
    resolved_n = sum(1 for q in questions if str(q.get("status") or "") == "resolved")
    counts = {
        "questions": len(questions),
        "open": open_n,
        "resolved": resolved_n,
        "other": max(0, len(questions) - open_n - resolved_n),
        "attempts": len(attempts),
        "active_attempts": sum(
            1 for a in attempts if a.get("attempt_state") in ("active", "resolving")),
        "queued_attempts": int(queued),
        "attempt_intents": len(attempt_intents),
        "attempt_intents_total": int(intents_total),
        "action_claims": len(action_claims),
        "action_waiters": len(action_waiters),
        "object_locks": len(object_locks),
    }
    return {
        "task_id": task_id,
        "task_status": str(task.get("status") or ""),
        "available": bool(available),
        "generated_at": _question_iso(now),
        "server_time": now,
        "questions": questions,
        "attempt_claims": attempts,
        "attempt_intents": attempt_intents,
        "action_claims": action_claims,
        "action_waiters": action_waiters,
        "object_locks": object_locks,
        "counts": counts,
    }


@router.get("/{task_id}/events")
async def events(task_id: str, request: Request, after_seq: int = 0) -> StreamingResponse:
    store = request.app.state.store
    bus = request.app.state.bus
    await store.get_task(task_id)

    async def gen():
        last = after_seq
        for item in await store.list_activity(task_id, after_seq=last, limit=500):
            last = max(last, int(item["seq"]))
            yield _sse("activity", item, seq=int(item["seq"]))
        async with bus.subscribe(task_id) as q:
            while True:
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                seq = int(evt.get("seq", 0))
                if seq and seq <= last:
                    continue
                last = max(last, seq)
                yield _sse("activity", evt, seq=seq or None)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no",
                                      "Connection": "keep-alive"})


@router.get("/{task_id}/summary")
async def task_summary(task_id: str, request: Request, since: int = 0) -> dict:
    """任务页的**合并快照**：把 loadSide 的 6 个请求合成 1 个。

    前端每收到一条要紧事件就刷一次侧栏，原来一次就是 6 个请求（其中 graph 48KB）。
    这里只返回"轻量字段 + 变更版本号"：`graph_version` 没变，前端就不拉 graph。

    `since` 是前端已知的最新 activity seq，留着给未来做增量用。
    """
    store = request.app.state.store
    task = await store.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    findings = await store.list_findings(task_id, limit=50)
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po

        await _po.attach_finding_proofs(store, findings, task_id=task_id)
    assets = await store.list_assets(task_id, limit=200)
    approvals = await store.list_approvals(status="pending", task_id=task_id)
    node_stats: dict = {}
    edge_stats: dict = {}
    state_rows: list[Any] = []
    seq_row: dict = {}
    with contextlib.suppress(Exception):
        node_stats = dict(await store._fetchone(
            "SELECT COUNT(*) c, COALESCE(MAX(id),0) m, COALESCE(MAX(updated_at),'') u"
            " FROM exploration_nodes WHERE task_id=?", (task_id,)) or {})
        edge_stats = dict(await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_edges WHERE task_id=?", (task_id,)) or {})
        anchor_stats = dict(await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_anchors WHERE task_id=?", (task_id,)) or {})
        state_rows = list(await store._fetchall(
            "SELECT id, kind, state FROM exploration_nodes WHERE task_id=? ORDER BY id",
            (task_id,)) or [])
        seq_row = dict(await store._fetchone(
            "SELECT COALESCE(MAX(seq),0) s FROM activity WHERE task_id=?", (task_id,)) or {})
    # 版本号只用于"要不要重新拉 graph"，不参与业务判断。
    # 带上 state 指纹与锚点数：同一秒内完成的原地状态切换（有界图按 state 选节点）
    # 也能触发刷新，不会因为 updated_at 只有秒级精度而漏掉。
    state_fp = hashlib.sha1("|".join(
        f"{int(r['id'])}:{r['kind']}:{r['state']}" for r in state_rows).encode("utf-8")
    ).hexdigest()[:12] if state_rows else ""
    graph_version = (int(node_stats.get("c") or 0), int(node_stats.get("m") or 0),
                     str(node_stats.get("u") or ""),
                     state_fp, int(edge_stats.get("c") or 0), int(anchor_stats.get("c") or 0))
    return {
        "task": task,
        "findings": [{"id": f["id"], "title": f["title"], "severity": f.get("severity"),
                      "verify_state": f.get("verify_state"),
                      # 列表里要显示一段证据；完整证据（可能上万字）按需用 /api/findings/{id} 取
                      "evidence": (f.get("evidence") or "")[:240],
                      "evidence_truncated": len(f.get("evidence") or "") > 240,
                      "intent_id": f.get("intent_id"), "updated_at": f.get("updated_at"),
                      # Proof Object 证书摘要（proof_id / certificate_digest / verified）
                      "proof": f.get("proof"), "proof_digest": f.get("proof_digest") or "",
                      "proof_verified": bool(f.get("proof_verified"))}
                     for f in findings],
        "assets": [{"id": a["id"], "type": a.get("type"), "value": a.get("value"),
                    "url": a.get("url")} for a in assets],
        "approvals": [{"id": a["id"], "action": a.get("action"),
                       "note": (a.get("note") or "")[:200]} for a in approvals],
        "graph_version": "%s.%s.%s.%s.%s.%s" % graph_version,
        "last_seq": int(seq_row.get("s") or 0),
        "since": int(since or 0),
    }


@router.get("/{task_id}/findings")
async def task_findings(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    items = await store.list_findings(task_id)
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po

        await _po.attach_finding_proofs(store, items, task_id=task_id)
    return {"items": items, "total": len(items)}


@router.get("/{task_id}/finding-pool")
async def task_finding_pool(task_id: str, request: Request) -> dict:
    """发现池：候选 / 已确认 / 未复现 / 已丢弃（前端用来展示流水线状态）。"""
    await request.app.state.store.get_task(task_id)
    return await request.app.state.store.finding_pool(task_id, limit=50)


@router.post("/{task_id}/findings/{finding_id}/review")
async def task_finding_review(task_id: str, finding_id: int, request: Request) -> dict:
    """人工复核一条发现：确认或丢弃。"""
    body = await request.json()
    result = str(body.get("result") or "verified")
    note = str(body.get("note") or "")
    proof_kwargs: dict[str, Any] = {}
    if body.get("proof_level") is not None:
        with contextlib.suppress(TypeError, ValueError):
            proof_kwargs["proof_level"] = int(body.get("proof_level"))
    if body.get("evidence_quotes") is not None:
        proof_kwargs["evidence_quotes"] = str(body.get("evidence_quotes") or "")
    if body.get("proof_basis"):
        proof_kwargs["proof_basis"] = str(body.get("proof_basis") or "")
    if body.get("counterevidence"):
        proof_kwargs["counterevidence"] = str(body.get("counterevidence") or "")
    try:
        return await request.app.state.store.manual_review_finding(
            task_id, int(finding_id), result=result, note=note, **proof_kwargs)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{task_id}/assets")
async def task_assets(task_id: str, request: Request) -> dict:
    items = await request.app.state.store.list_assets(task_id)
    return {"items": items, "total": len(items)}


@router.get("/{task_id}/approvals")
async def task_approvals(task_id: str, request: Request) -> dict:
    items = await request.app.state.store.list_approvals(task_id=task_id)
    return {"items": items, "total": len(items)}


@router.get("/{task_id}/tools")
async def task_tools(task_id: str, request: Request) -> dict:
    return {"items": await request.app.state.store.tool_usage(task_id)}


@router.post("/{task_id}/continue")
async def continue_task(task_id: str, body: dict, request: Request) -> dict:
    message = str(body.get("message") or "")
    return await request.app.state.manager.continue_task(task_id, message)


@router.get("/{task_id}/model")
async def task_model(task_id: str, request: Request) -> dict[str, Any]:
    rt = request.app.state.manager._runners.get(task_id)
    if not rt:
        return {"running": False}
    return {"running": True, "status": rt.status,
            "scope": rt.policy.describe()}


@router.get("/{task_id}/export")
async def export_task(task_id: str, request: Request) -> dict:
    """导出任务结果（JSON + Markdown），用于复盘或比赛提交。"""
    from qsight.core import proof_object as _po

    store = request.app.state.store
    task = await store.get_task(task_id)
    ov = await store.overview(task_id)
    nodes = await store.list_nodes(task_id, limit=2000)
    findings = await store.list_findings(task_id)
    proofs: list = []
    proof_summaries: list[dict] = []
    proof_chain = {"length": 0, "ok": True, "verified": False, "head_digest": ""}
    try:
        await _po.attach_finding_proofs(store, findings, task_id=task_id)
        proofs = await _po.get_proof_chain(store, task_id)
        proof_summaries = [_po.proof_summary(p) for p in proofs]
        _cv = _po.verify_chain(proofs, require_verified=False)
        proof_chain = {"length": _cv.length, "ok": _cv.ok,
                       "verified": _cv.verified, "head_digest": _cv.head_digest,
                       "chain_digest": _cv.chain_digest, "errors": _cv.errors[:10]}
    except Exception:  # noqa: BLE001 - export stays available without proofs
        proofs = []
        proof_summaries = []
    from qsight.observability.insights import task_insights

    ins = await task_insights(store, task_id)
    lines = [
        f"# {task['title'] or task['goal'][:40]}",
        "",
        f"- 任务 ID：`{task_id}`",
        f"- 状态：{task['status']}（{task.get('terminal_reason') or '-'}）",
        f"- 范围：{', '.join(task['scope'])}",
        f"- 轮次：{task['rounds']}；token≈{task['token_used']}",
        "",
        "## 目标",
        *[f"- [{g.state}] {g.text}" for g in ov.goals],
        "",
        "## 事实",
        *[f"- #{f.id} {f.summary}" for f in ov.recent_facts],
        "",
        "## 漏洞",
        *[f"- [{f.severity}] {f.title}（证据：{f.evidence[:120]}）" for f in ov.recent_findings],
        *(["", "## 证明对象（Proof Object）",
           *[_po.render_proof_markdown(p, heading="###") + "\n" for p in proofs]]
          if proofs else []),
        "",
        "## 改进建议",
        *[f"- {s['title']}：{s['detail']}" for s in ins["suggestions"]],
    ]
    return {
        "task_id": task_id,
        "json": {"task": task, "counts": ov.node_stats,
                 "goals": [{"id": g.id, "text": g.text, "state": g.state} for g in ov.goals],
                 "findings": findings,
                 "proofs": proof_summaries, "proof_chain": proof_chain,
                 "insights": ins, "nodes": len(nodes)},
        "markdown": "\n".join(lines),
    }
