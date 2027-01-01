"""黑板（blackboard）：优先级 + 租约 + 依赖 + 抢占（docs/128 / 133）。

`plan → Send 几条 → collect 等最慢那条` 是 **push（派单）** 模型：
实测 4 worker 理论吞吐 ~30 次 LLM/分钟，实际只有 11.5 —— 每批被最慢那条拖住。

黑板把"派单"换成"抢单"：

* `publish()`：planner/工具/事件都能投递候选，带 **priority** 与 **requires**；
* `claim()`：worker 按"依赖已满足 + 租约空闲 + 优先级最高"抢活（原子 UPDATE）；
* `release()`：跑完/放弃时归还；
* `boost()`：**抢占** —— 出现 flag 候选/上传打通/凭据到手时投一条高优任务，
  同时把"低优且久无进展"的意图 pause 掉（可恢复，不是 kill）；
* `derive_exploit()`：critical/high 发现落库 → 自动派生"用它"的意图（docs/133 B）。

状态仍存在 `exploration_nodes`（表结构不动，用 payload 里的字段），
所以重启、恢复、审计、前端全部沿用现有链路。
"""

from __future__ import annotations

import contextlib
import re
import json
import sqlite3
import time
from collections.abc import Mapping
from typing import Any, Iterable

#: 默认优先级（planner 投递时可用）
DEFAULT_PRIORITY = 50
#: 租约时长（秒）：worker 领了不跑，过期自动回到可领
LEASE_S = 900
#: 抢占时 pause 的低优阈值
LOW_PRIORITY = 30
#: 单次 claim 最多返回几条
MAX_CLAIM = 12


def _p(node: dict) -> dict:
    raw = node.get("payload")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            got = json.loads(raw)
            return got if isinstance(got, dict) else {}
    return {}


def _cp_managed(payload: Mapping[str, Any]) -> bool:
    """Whether an intent participates in the question/attempt control plane.

    ``Store.add_intent`` attaches ``question_key``/``action_key`` to every
    non-blocked intent; a planner may also request parallel slots explicitly
    via ``allow_parallel``/``parallel_policy``.  Legacy candidates created by
    ``blackboard.publish`` or raw ``add_node`` calls carry none of these and
    keep the old lease-only claim path.  (``task.py`` still enforces
    ``claim_attempt`` at execution time for everything it runs.)
    """
    return bool(payload.get("question_key") or payload.get("action_key")
                or payload.get("allow_parallel") or payload.get("parallel_policy"))


#: 同一条意图（summary 完全一致）最多重复投递几次（docs/135 S3）
REPEAT_MAX = 3
#: 单任务意图配额（docs/147 P1-5）：超过后只允许高优意图（取数据/提交/复核）
# 一轮授权渗透经常需要 >120 条意图才能把 finding 的深度验证走完；
# 但高优（>=70）本来就不受配额限制。这里只放宽低优背景探索，仍受 loop breaker 约束。
INTENT_QUOTA = 240


def fingerprint(summary: str) -> str:
    """意图指纹（docs/168 起统一实现在 `core/normalize.py`）。"""
    from qsight.core import normalize as _nz

    return _nz.intent_fingerprint(summary)


async def publish(store: Any, task_id: str, summary: str, *, priority: int = DEFAULT_PRIORITY,
                  requires: list[str] | None = None, asset_ids: list[int] | None = None,
                  detail: str = "", worker: str = "", blocked_ok: bool = True,
                  managed: bool = False,
                  payload_hint: dict | None = None) -> int:
    """投递一条候选任务（= 一个 open 意图，带优先级与依赖）。

    **去重是必须的**（docs/135 S3）：16 题在 10 小时里投了 3882 条完全相同的
    「立刻提交/验证 flag 候选 #1」，每条都被领走、跑 4 步、0 事实地结束，
    然后被再投一次 —— 黑板变成原地打转的跑步机。
    规则：同 summary 已有节点就复用它；同一 summary 反复投到 `REPEAT_MAX`
    仍无产出 → 不再新建，只记一条"这条路已经走空"的客观事实。

    ``managed=True``（task-42）：把 planner 的 ``payload_hint`` 并入 payload，
    按控制面身份挂上 question_key/action_key 等字段，确保 questions 行存在，
    并合并同一 ``(question_key, action_key)`` 的活跃意图（含并发插入时唯一索引
    报 IntegrityError 的回退）。默认 ``managed=False`` 保持旧的纯文本黑板行为。
    """
    # 发现未使用 → 压低"开新面"的意图（docs/148 P5）：实测 6 条 high/critical
    # 落在 4 道题上、0 个目标物，模型却继续开新面。这里的处理是**降权**而不是拦截。
    _demote = False
    with contextlib.suppress(Exception):
        if not any(k in str(summary) for k in ("取数据", "读一次", "提交", "复核")):
            row = await store._fetchone(
                "SELECT COUNT(*) c FROM findings WHERE task_id=? AND"
                " lower(severity) IN ('critical','high')"
                " AND COALESCE(status,'') <> 'merged'", (task_id,))
            # 有未使用的高危发现 → 所有"开新面"的意图都让路（docs/153 P6）
            _demote = int((row or {})["c"] or 0) > 0 or int(priority) < 70 and False
    key = str(summary)[:300]
    # 意图配额（docs/147 P1-5）：单题意图数已经爆到 262 条时，低优意图不再入库，
    # 把窗口留给"取数据/提交/复核"这类真正推进目标的动作。
    with contextlib.suppress(Exception):
        if int(priority) < 70:
            n = await store._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                (task_id,))
            if int((n or {})["c"] or 0) >= INTENT_QUOTA:
                await store.add_activity(
                    task_id, 0, 0, "system", "意图配额用尽",
                    f"已投 {INTENT_QUOTA} 条意图，低优方向暂停入库（取数据/提交/复核不受限）",
                    kind="system")
                return 0
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id, state, payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND summary=? ORDER BY id DESC LIMIT 1", (task_id, key))
        prev = dict(row) if row else {}
        if prev:
            p = _p(prev)
            n = int(p.get("repeat") or 0) + 1
            p["repeat"] = n
            await store.update_node(int(prev["id"]), payload=p)
            if str(prev.get("state") or "") in {"open", "running"}:
                return int(prev["id"])          # 已经有一模一样的在排队/在跑
            if n >= REPEAT_MAX:
                await store.add_activity(
                    task_id, 0, 0, "system", "重复投递抑制",
                    f"「{key[:70]}」已投递 {n} 次且每次都没有新产出 → 不再新建这条，"
                    "要么换手段，要么这条路已经走空", kind="system")
                return int(prev["id"])
    # 指纹级抑制（docs/161）：**同一 payload/路径被 blocked 过，就不再重派**。
    # 实测 34 号最后 8 条意图里有 5 条 blocked，内容是同一个 `studio.php?action=import`
    # —— 摘要措辞不同就复活，等于把已知走不通的路反复烧。
    if blocked_ok:
        fp = fingerprint(key)
        with contextlib.suppress(Exception):
            rows = await store._fetchall(
                "SELECT id, summary, state FROM exploration_nodes WHERE task_id=? AND"
                " kind='intent' AND state='blocked' ORDER BY id DESC LIMIT 200", (task_id,))
            for r in rows or []:
                if fingerprint(str(r["summary"] or "")) == fp:
                    await store.add_activity(
                        task_id, 0, 0, "system", "已 blocked 的同指纹意图，不再重派",
                        f"「{key[:70]}」与 #{r['id']} 是同一个动作且已判死 → 换手段或换目标",
                        kind="system")
                    return int(r["id"])
    # ------------------------------------------------------------------ #
    # Control-plane managed publish (task-42).  Legacy publish() keeps the
    # old payload/node shape; managed publish computes the canonical
    # question/action identity from payload_hint, ensures the question row,
    # attaches the CP fields and merges an active same-(question, action)
    # intent (also across a concurrent insert via the partial unique index).
    # ------------------------------------------------------------------ #
    _hint: dict[str, Any] = {}
    _cp_fields: dict[str, Any] = {}
    _cp_question_key = ""
    _cp_action_key = ""
    if managed:
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp

            _hint = dict(payload_hint) if isinstance(payload_hint, Mapping) else {}
            _ident = _cp.compute_identity(
                key, _hint, technique=str(_hint.get("technique") or ""))
            _cp_question_key = str(
                _hint.get("question_key") or _ident.get("question_key") or "")
            _cp_action_key = str(
                _hint.get("action_key") or _ident.get("action_key") or "")
            await _cp.ensure_question(store, task_id, _ident, key)
            if _cp_action_key:
                _dup = int(await _cp.active_action_intent(
                    store, task_id, _cp_action_key,
                    question_key=_cp_question_key) or 0)
                if _dup:
                    with contextlib.suppress(Exception):
                        await store.add_activity(
                            task_id, _dup, 0, "system", "动作重复合并",
                            f"「{key[:120]}」与意图 #{_dup} 是同一动作"
                            f"（{_cp_action_key[:160]}）→ 复用已有意图，不新建",
                            kind="system")
                    return _dup
            # Explicit planner values win; canonical ones fill the gaps.
            for _k in ("question_key", "action_key", "resolution_policy",
                       "expected_assertions", "lane", "max_parallel",
                       "side_effect", "object_ids"):
                if _hint.get(_k) in (None, "", []):
                    _cp_fields[_k] = _ident.get(_k)
            _cp_fields["question_key"] = _cp_question_key
            _cp_fields["action_key"] = _cp_action_key
    _req = list(requires) if requires is not None else list(_hint.get("requires") or [])
    _aids = list(asset_ids) if asset_ids is not None else list(_hint.get("asset_ids") or [])
    payload = {**_hint,
               "priority": min(int(priority), 35) if _demote else int(priority),
               "requires": _req,
               "asset_ids": _aids, "published_at": time.time(), **_cp_fields}
    if _demote:
        payload["demoted"] = "unused_findings"
    try:
        iid = await store.add_node(task_id, "intent", key, detail=detail,
                                   state="open", payload=payload, worker=worker)
    except sqlite3.IntegrityError:
        # Another writer won the (task, question, action) race.  The partial
        # unique index is the cross-process arbiter; return the winner.
        if not _cp_action_key:
            raise
        _existing = int(await _cp.active_action_intent(
            store, task_id, _cp_action_key, question_key=_cp_question_key) or 0)
        if not _existing:
            raise
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, _existing, 0, "system", "动作重复合并",
                f"「{key[:120]}」与意图 #{_existing} 是同一动作"
                f"（{_cp_action_key[:160]}）→ 复用已有意图，不新建",
                kind="system")
        return _existing
    # 写回唤醒（docs/365）：新意图落库后非阻塞通知同进程等待者；DB 仍是事实源。
    # 这里不 await/不做 IO；总线关闭或没有等待者时只是一次内存递增。
    if iid:
        with contextlib.suppress(Exception):
            from qsight.core import wake_bus as _wake_bus

            _wake_bus.notify(task_id, "intent_published", source=str(worker or "blackboard"))
    return iid


async def satisfied(store: Any, task_id: str, requires: list[str]) -> bool:
    """依赖是否已满足：在**事实**的文本里找关键词（登录态/上传/凭据/回连…）。

    刻意做得宽松：宁可多放行，也不要因为措辞不同把整条链锁死。
    没写 requires 的意图永远可领。
    """
    if not requires:
        return True
    text = ""
    with contextlib.suppress(Exception):
        rows = await store.list_nodes(task_id, kind="fact", limit=400) or []
        text = " ".join(f"{r.get('summary') or ''} {r.get('detail') or ''}" for r in rows)
    if not text:
        return False
    return all(any(tok and tok in text for tok in [req]) for req in requires)


async def claim(store: Any, task_id: str, worker: str, *, limit: int = 1,
                lease_s: int = LEASE_S,
                exclude_ids: Iterable[int] | None = None,
                lane_limits: Mapping[str, int] | None = None) -> list[dict]:
    """原子地领 n 条：依赖已满足 + 租约空闲 + 优先级最高。

    ``exclude_ids``：本次不要领取的节点（pull-drain 用来排除本轮 plan 里
    尚未 start 的分支，以及本 worker 已处理过的意图，避免重复执行）。
    ``lane_limits``：可选的分通道并发上限（``primary``/``verify``）。验证意图
    走独立通道后，refill/drain 不能用探索名额去领超过验证通道容量的意图；
    限制在 claim 内与 running 计数一起检查，避免先领后塞。
    """
    limit = max(1, min(MAX_CLAIM, int(limit or 1)))
    now = time.time()
    claimed: list[dict] = []
    _cp_cancelled: list[int] = []
    _cp_upgraded: list[tuple[int, str]] = []
    excluded: set[int] = set()
    for _x in (exclude_ids or ()):
        with contextlib.suppress(Exception):
            excluded.add(int(_x))
    _lane_caps: dict[str, int] = {}
    if lane_limits is not None:
        for _lk, _lv in lane_limits.items():
            with contextlib.suppress(Exception):
                _lane_caps[str(_lk)] = max(0, int(_lv or 0))
    # Compute the auth circuit state BEFORE taking the write lock: analyze()
    # reads credentials/exchanges and world_state, and any write it performs
    # must not run under the non-reentrant store write lock (self-deadlock
    # observed in production: claim() → auth_gate.analyze() → world_state
    # get_hot() → ensure() → _exec() waiting for the lock claim() already holds).
    _auth_blocked = False
    with contextlib.suppress(Exception):
        from qsight.core import auth_gate as _auth_claim
        _auth_blocked = bool((await _auth_claim.analyze(store, task_id)).get("blocked"))
    with contextlib.suppress(Exception):
        async with store._write_lock:
            rows = await store._fetchall(
                "SELECT id, summary, detail, payload FROM exploration_nodes"
                " WHERE task_id=? AND kind='intent' AND state='open'"
                " ORDER BY COALESCE(CAST(json_extract(payload,'$.priority') AS INTEGER), 50) DESC,"
                "          id DESC LIMIT 60", (task_id,))
            with contextlib.suppress(Exception):
                from qsight.core.wave_scheduler import puct_score as _puct
                rows = sorted(rows, key=lambda rr: _puct(
                    prior=min(1.0, max(0.0, float(_p(dict(rr)).get("priority") or 50) / 100.0)),
                    parent_visits=1, visits=0,
                    reward=float(_p(dict(rr)).get("priority") or 50) / 100.0), reverse=True)
            # Pre-claim class admission (not merely post-hoc pause): keep at
            # most 2 running intents per primary attack class.  A single RCE
            # root can otherwise fan out to 5 concurrent file-read intents
            # before enforce_cap gets a chance to pause open ones.
            _active_cls: dict[str, int] = {}
            _lane_mod = None
            _active_lanes: dict[str, int] = {}
            if _lane_caps:
                from qsight.core import scheduling_lanes as _lane_mod
                _run_lanes = await store._fetchall(
                    "SELECT summary, payload FROM exploration_nodes WHERE task_id=? "
                    "AND kind='intent' AND state='running'", (task_id,)) or []
                for _rr in _run_lanes:
                    _rd = dict(_rr)
                    _lane = _lane_mod.classify_lane(str(_rd.get("summary") or ""), _p(_rd))
                    _active_lanes[_lane] = int(_active_lanes.get(_lane) or 0) + 1
            with contextlib.suppress(Exception):
                from qsight.core.exploration_quota import primary_class as _pc
                _run = await store._fetchall(
                    "SELECT summary FROM exploration_nodes WHERE task_id=? "
                    "AND kind='intent' AND state='running'", (task_id,)) or []
                for _rr in _run:
                    _c = _pc(str(_rr["summary"] or ""))
                    if _c:
                        _active_cls[_c] = _active_cls.get(_c, 0) + 1
            from qsight.core.exploration_quota import primary_class as _pc2
            for r in rows:
                if len(claimed) >= limit:
                    break
                if int(r["id"]) in excluded:
                    continue
                p = _p(dict(r))
                _lane = ""
                if _lane_caps and _lane_mod is not None:
                    _lane = _lane_mod.classify_lane(str(r["summary"] or ""), p)
                    _cap = int(_lane_caps.get(_lane, 0) or 0)
                    if _cap <= 0 or int(_active_lanes.get(_lane) or 0) >= _cap:
                        continue
                # For control-plane intents the claim rows are authoritative;
                # the payload lease is only a mirror.  A stale mirror left by
                # an interrupted/requeued attempt must not hide an open intent
                # forever (observed: asset_search intent created by planner,
                # open with no claim rows but payload lease_until in future).
                if (not _cp_managed(p)
                        and float(p.get("lease_until") or 0) > now):  # 别人正在跑
                    continue
                if not await satisfied(store, task_id, list(p.get("requires") or [])):
                    continue
                if _auth_blocked:
                    from qsight.core.auth_gate import is_auth_retry as _is_auth_retry
                    if _is_auth_retry(str(r["summary"] or "")):
                        continue
                _cand_cls = _pc2(str(r["summary"] or ""))
                if _cand_cls and int(_active_cls.get(_cand_cls) or 0) >= 2:
                    continue
                # Endpoint-level mutual exclusion: one in-flight intent per
                # target/method/identity/object; released at finish or TTL.
                _lock = ""
                with contextlib.suppress(Exception):
                    import re as _re
                    _m = _re.search(r"https?://[^\s\)\]'\"]+",
                                    f"{r['summary'] or ''} {p}")
                    if _m:
                        from qsight.core.wave_scheduler import endpoint_lock_key, try_acquire
                        _lock = endpoint_lock_key(
                            _m.group(0).rstrip(".,;"), str(p.get("method") or "GET"),
                            str(p.get("credential_id") or p.get("identity") or "anon"),
                            str(p.get("object") or p.get("object_id") or ""))
                        if not await try_acquire(store, task_id, int(r["id"]), _lock):
                            continue
                # Control-plane claim (task-39): question slot + exact-action
                # single-flight + object locks.  Called while this write lock
                # is held; control_plane._write_guard detects the held lock
                # and does not re-acquire it.  Only CP-managed intents are
                # routed here; legacy publish/raw intents keep the old path.
                # task-42: claim_attempt(mark_running=True) commits state=running,
                # worker, payload and the claim rows atomically in one commit.
                _cp_res: dict[str, Any] = {}
                if _cp_managed(p):
                    try:
                        from qsight.core import control_plane as _cp

                        _cp_res = await _cp.claim_attempt(
                            store, task_id, int(r["id"]), worker=worker,
                            lease_s=lease_s, mark_running=True,
                            extra_payload={"_endpoint_lock": _lock} if _lock else None) or {}
                    except Exception:  # noqa: BLE001 - fail closed, keep legacy intents claimable
                        _cp_res = {"ok": False, "reason": "claim_error"}
                    if not _cp_res.get("ok"):
                        _why = str(_cp_res.get("reason") or "claim_failed")
                        if _lock:
                            with contextlib.suppress(Exception):
                                from qsight.core.wave_scheduler import release as _release_ep

                                await _release_ep(store, task_id, int(r["id"]), _lock)
                        if _why == "question_resolved":
                            # The question already has an answer: do not leave
                            # this attempt queued as if it could still run.
                            _cpay = dict(p)
                            _cpay.update({
                                "cancel_requested": True,
                                "attempt_status": "superseded",
                                "cancel_reason": "question_resolved",
                            })
                            if _cp_res.get("question_key"):
                                _cpay["question_key"] = str(_cp_res["question_key"])
                            with contextlib.suppress(Exception):
                                await store.db.execute(
                                    "UPDATE exploration_nodes SET state='cancelled', payload=?,"
                                    " updated_at=? WHERE task_id=? AND id=? AND state='open'",
                                    (json.dumps(_cpay, ensure_ascii=False),
                                     time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                                     task_id, int(r["id"])))
                                await store.db.commit()
                            # Clean any stale (expired) rows fenced by this
                            # intent's own token; there is no live claim here
                            # (claim_attempt returned question_resolved).
                            with contextlib.suppress(Exception):
                                from qsight.core import control_plane as _cp_qr

                                await _cp_qr.release_attempt(
                                    store, task_id, int(r["id"]), reason="question_resolved")
                            _cp_cancelled.append(int(r["id"]))
                        continue
                    # Use the payload returned by the control plane (claim_token,
                    # claim_slot, lease_owner/lease_until, question_key/action_key,
                    # _endpoint_lock, ...), not our stale read.  claim_attempt
                    # already marked the node running (including the
                    # already_claimed path) and committed claims + payload, so
                    # there is no second node UPDATE/commit here.
                    p = dict(_cp_res.get("payload") or p)
                    if _cp_res.get("auto_parallel_upgraded"):
                        # Include in the returned claim payload; the activity is
                        # appended after the claim write lock is released.
                        p["auto_parallel_upgraded"] = True
                        _cp_upgraded.append((
                            int(r["id"]),
                            str(_cp_res.get("question_key")
                                or p.get("question_key") or "")))
                else:
                    # Legacy (non-CP managed) intents keep the old separate
                    # node UPDATE/commit path verbatim.
                    if _lock:
                        p["_endpoint_lock"] = _lock
                    p.update({"lease_owner": str(worker)[:40], "lease_until": now + lease_s})
                    try:
                        await store.db.execute(
                            "UPDATE exploration_nodes SET state='running', payload=?, worker=?,"
                            " updated_at=? WHERE id=?",
                            (json.dumps(p, ensure_ascii=False), str(worker)[:40],
                             time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                             int(r["id"])))
                        await store.db.commit()
                    except Exception:
                        if _lock:
                            with contextlib.suppress(Exception):
                                from qsight.core.wave_scheduler import release as _release_ep2

                                await _release_ep2(store, task_id, int(r["id"]), _lock)
                        continue
                claimed.append({"id": int(r["id"]), "summary": str(r["summary"] or ""),
                                "detail": str(r["detail"] or ""), "payload": p})
                if _lane:
                    _active_lanes[_lane] = int(_active_lanes.get(_lane) or 0) + 1
                if _cand_cls:
                    _active_cls[_cand_cls] = int(_active_cls.get(_cand_cls) or 0) + 1
    for _cid in _cp_cancelled:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, _cid, 0, "system", "问题已解决，排队意图取消",
                "question_resolved：该问题已有事实/验证结果，取消排队尝试（不执行）",
                kind="system")
    for _uid, _qkey in _cp_upgraded:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, _uid, 0, "system", "问题自动升级为两路并发",
                f"同一问题 {_qkey or '-'} 的主尝试停滞超时，"
                "控制面自动放开第二个并发槽（两路并发）",
                kind="system")
    return claimed


async def touch(store: Any, task_id: str, node_id: int, *, worker: str = "",
                lease_s: int = LEASE_S) -> None:
    """给正在跑的意图打租约（幂等）：别人看到租约未过期就不会重复领。"""
    with contextlib.suppress(Exception):
        node = await store.get_node(int(node_id))
        p = _p(node)
        p.update({"lease_owner": str(worker)[:40], "lease_until": time.time() + lease_s})
        await store.update_node(int(node_id), payload=p)
    # Extend control-plane attempt/action/object leases for token-bearing
    # intents (legacy intents have no claim_token -> no-op).
    with contextlib.suppress(Exception):
        from qsight.core import control_plane as _cp

        await _cp.touch_attempt(store, task_id, int(node_id), lease_s=lease_s, worker=worker)


async def release(store: Any, node_id: int, *, state: str = "open", reason: str = "",
                  claim_token: str = "") -> None:
    """归还租约（跑完=done / 放弃=open / 卡死=open+清租约）。

    ``claim_token`` fences stale workers: when supplied it must match the
    intent's current payload ``claim_token``; when omitted only legacy intents
    (no control-plane claim token) are released.  A stale/no-token release of a
    token-bearing intent is a no-op and must not clobber a newer worker's lease
    or control-plane claim.
    """
    task_id = ""
    current_token = ""
    applied = False
    with contextlib.suppress(Exception):
        # Hold the store write lock across "verify token -> clear lease/set
        # state -> delete control-plane claims" so a concurrent claim() cannot
        # slip between the open state and the claim release (which would let
        # the release delete the new worker's claim).
        async with store._write_lock:
            row = await store._fetchone(
                "SELECT task_id, payload FROM exploration_nodes WHERE id=?",
                (int(node_id),))
            if row is None:
                return
            task_id = str(row["task_id"] or "")
            p = _p({"payload": row["payload"]})
            current_token = str(p.get("claim_token") or "")
            want = str(claim_token or "")
            if want and want != current_token:
                return
            if not want and current_token:
                # Token-bearing intent: a legacy no-token release cannot fence
                # the current owner; require the matching claim_token.
                return
            p.pop("lease_owner", None)
            p.pop("lease_until", None)
            if reason:
                p["release_reason"] = reason[:120]
            await store.db.execute(
                "UPDATE exploration_nodes SET state=?, payload=?, updated_at=? WHERE id=?",
                (state, json.dumps(p, ensure_ascii=False),
                 time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), int(node_id)))
            await store.db.commit()
            applied = True
            if current_token and task_id:
                # release_attempt is fenced by the payload token we just
                # verified and runs under this same held lock.
                with contextlib.suppress(Exception):
                    from qsight.core import control_plane as _cp

                    await _cp.release_attempt(store, task_id, int(node_id), reason=reason)
    # 释放回 open = 重新有活可领；通知等待者，但不改变任何 DB 语义。
    if applied and state == "open" and task_id:
        with contextlib.suppress(Exception):
            from qsight.core import wake_bus as _wake_bus

            _wake_bus.notify(task_id, "intent_released", source="blackboard")


async def boost(store: Any, task_id: str, summary: str, *, priority: int = 95,
                requires: list[str] | None = None, preempt: bool = True) -> dict:
    """抢占：投一条高优任务，并把低优、久无进展的 open 意图 pause 掉。"""
    iid = await publish(store, task_id, summary, priority=priority, requires=requires,
                        managed=True)
    paused = 0
    if preempt:
        with contextlib.suppress(Exception):
            rows = await store._fetchall(
                "SELECT id, payload FROM exploration_nodes"
                " WHERE task_id=? AND kind='intent' AND state='open' AND created_at < ?",
                (task_id, time.strftime("%Y-%m-%dT%H:%M:%S+00:00",
                                        time.gmtime(time.time() - 1200))))
            for r in rows:
                p = _p(dict(r))
                if int(p.get("priority") or DEFAULT_PRIORITY) >= LOW_PRIORITY:
                    continue
                p["paused_by"] = f"preempt:{iid}"
                await store.update_node(int(r["id"]), state="paused", payload=p)
                paused += 1
    return {"id": iid, "paused": paused}


async def derive_exploit(store: Any, task_id: str, finding_id: int, title: str,
                         severity: str) -> int:
    """critical/high 发现落库 → 立刻派生一条「用它」的意图（docs/133 B）。

    priority=85，同一发现只派生一次。
    实测 01 拿着 24 条 confirmed / 1 条发现跑了 99 分钟 —— 没有「洞→成果」的自动驱动。
    """
    if str(severity).lower() not in ("critical", "high"):
        return 0
    with contextlib.suppress(Exception):
        from qsight.core import exploration_quota as _eq
        _ok, _why = await _eq.can_derive(store, task_id, int(finding_id))
        if not _ok:
            return 0
        exists = await store._fetchone(
            "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND json_extract(payload,'$.derived_from_finding')=? LIMIT 1",
            (task_id, int(finding_id)))
        if exists:
            return 0
        iid = await publish(store, task_id,
                            f"利用 #{finding_id}「{str(title)[:48]}」把数据/权限/后果落到实处"
                            "（取证并提取结果）",
                            priority=85, detail=f"derived_from_finding={finding_id}",
                            worker="finding", managed=True,
                            payload_hint={"technique": "exploit",
                                          "object_ids": [f"finding:{finding_id}"],
                                          "derived_from_finding": int(finding_id)})
        node = await store.get_node(int(iid))
        pl = _p(node)
        pl["derived_from_finding"] = int(finding_id)
        await store.update_node(int(iid), payload=pl)
        return int(iid)
    return 0


def pending_sync(state: Any) -> int:
    """图状态里记录的"本轮之后还剩多少可领"（同步、零 IO）。

    `after_collect` 是同步条件边，不能 await；所以由 `collect` 在收尾时把
    `blackboard_depth` 写进状态，这里只读。没有这个字段就按 0 处理（回 planner）。
    """
    with contextlib.suppress(Exception):
        return int((state or {}).get("blackboard_depth") or 0)
    return 0


async def depth(store: Any, task_id: str, *, limit: int = 60) -> int:
    """当前可领条数（依赖满足 + 租约空闲）。给 collect 写状态用。"""
    now = time.time()
    out = 0
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state='open' LIMIT ?", (task_id, limit))
        for r in rows:
            p = _p(dict(r))
            if float(p.get("lease_until") or 0) > now:
                continue
            if await satisfied(store, task_id, list(p.get("requires") or [])):
                out += 1
    return out


async def stats(store: Any, task_id: str) -> dict:
    """黑板状态（给可观测/planner 用）：各优先级深度、租约占用、依赖未满足数。"""
    out = {"open": 0, "running": 0, "high": 0, "leased": 0, "blocked": 0}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent'", (task_id,))
        now = time.time()
        for r in rows:
            st = str(r["state"] or "")
            p = _p(dict(r))
            if st == "open":
                out["open"] += 1
                if int(p.get("priority") or DEFAULT_PRIORITY) >= 80:
                    out["high"] += 1
                if not await satisfied(store, task_id, list(p.get("requires") or [])):
                    out["blocked"] += 1
            elif st == "running":
                out["running"] += 1
                if float(p.get("lease_until") or 0) > now:
                    out["leased"] += 1
    return out
