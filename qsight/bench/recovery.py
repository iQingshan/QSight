"""Evaluation runtime recovery: idempotent adoption + window-end cleanup.

docs/339 §4.1.2 / §5.2 separate three objects that used to be conflated:

* **server** — the FastAPI process (``Manager`` owns task runners + leases);
* **arena job** — the persisted ``bench.tsec.state`` run (queue + items);
* **task** — one ``tasks`` row executed from a checkpoint.

The old recovery paths each reconciled only their own object: after a crash
``Manager`` lease recovery resumed old running tasks while the keeper / arena
re-ran and spawned new tasks (or marked the old items failed).  This module is
the single, idempotent place that answers "which live task owns this challenge
code?" and "what must be closed when the window ends?".

Both sides call it:

* ``Manager.init`` → :func:`startup_consistency` *before* lease recovery/resume;
* ``Arena.run`` / ``Arena.resume_job`` → :func:`startup_consistency` so a
  restarted arena adopts current running tasks instead of spawning duplicates;
* ``Arena`` window end / ``POST /api/tsec/cleanup`` → :func:`window_end_cleanup`;
* ``tmp/eval_keeper.py`` fallback → :func:`cleanup_window_end_sync` when the
  server is already gone and the HTTP cleanup cannot run.
* final ledger closure → :func:`final_reconcile_sync` / ``qsight.core.eval_reconcile``
  (platform challenges ↔ arena items ↔ tasks DB; audit is read-only, only an
  explicit ``apply=True`` writes).

Every function here is safe to call repeatedly: terminal tasks are left alone,
missing leases/queue rows are no-ops, and cleanup only mutates ``running`` rows.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from qsight.core import task_leases

#: Setting key holding the persisted arena job state.
ARENA_STATE_KEY = "bench.tsec.state"

BENCH_TITLE_PREFIX = "[TSecBench]"
CODE_RE = re.compile(r"(bctf\d{4}-\d+)")
#: Short challenge codes used by the 63-challenge round (``a-06``, ``e1-02``,
#: ``f2-07`` ...).  Only matched for benchmark-shaped objects (``[TSecBench]``
#: title / explicit code fields / raw code string), never arbitrary task text.
SHORT_CODE_RE = re.compile(r"([a-z]\d{0,2}-[a-z]?\d{1,3})")

#: A task that is actually executing (the only state the runtime "adopts").
RUNNING_STATUS = "running"
#: Window-end statuses (docs/339 §5.2: 超时/窗口结束统一把 running → timed_out/interrupted).
WINDOW_END_STATUS = "timed_out"
INTERRUPTED_STATUS = "interrupted"

#: Reasons that mean "the evaluation window is over; never auto-resume".
WINDOW_END_REASONS = frozenset({
    "platform_window_expired", "eval_window_end", "window_end",
    "total_budget_exhausted",
})

#: Task statuses that are final (adoption must not touch these).
TERMINAL_TASK_STATUSES = frozenset({
    "done", "failed", "stopped", "paused", "timed_out", "interrupted",
    "cancelled", "canceled", "error", "not_run",
})

#: Arena item statuses that mean work was in flight when the runtime stopped.
ACTIVE_ITEM_STATUSES = frozenset({
    "running", "starting", "retry", "queued", "waiting_slot", "stale",
})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ts() -> float:
    return time.time()


# --------------------------------------------------------------------------- #
# pure helpers
# --------------------------------------------------------------------------- #
def bench_code(value: Any) -> str:
    """Extract the benchmark challenge code from a task/item.

    Supports both the old ``bctf2026-23`` form and the short codes used by the
    63-challenge round (``a-06``, ``e1-02``, ``f2-07`` ...).  Accepts a task dict
    (``title``), a challenge dict (``unique_code`` / ``code``) or a raw string.
    Short codes are only parsed from benchmark-shaped inputs (``[TSecBench]``
    title prefix, explicit code fields, ``tsecbench`` category, or a raw code
    string), so ordinary task titles are never mistaken for a challenge.
    Returns ``""`` when the value is not a bench object.
    """
    if isinstance(value, dict):
        title = str(value.get("title") or "")
        text = " ".join(str(value.get(k) or "") for k in
                        ("title", "code", "unique_code", "name"))
        m = CODE_RE.search(text)
        if m:
            return m.group(1)
        for candidate in (str(value.get("code") or "").strip(),
                          str(value.get("unique_code") or "").strip()):
            m = SHORT_CODE_RE.fullmatch(candidate)
            if m:
                return m.group(1)
        category = str(value.get("category") or "").lower()
        if BENCH_TITLE_PREFIX in title:
            tail = title.split(BENCH_TITLE_PREFIX, 1)[1]
            m = SHORT_CODE_RE.search(tail)
            if m:
                return m.group(1)
        if "tsecbench" in category:
            m = SHORT_CODE_RE.fullmatch(title.strip())
            if m:
                return m.group(1)
        return ""
    text = str(value or "").strip()
    m = CODE_RE.search(text)
    if m:
        return m.group(1)
    m = SHORT_CODE_RE.fullmatch(text)
    if m:
        return m.group(1)
    if BENCH_TITLE_PREFIX in text:
        m = SHORT_CODE_RE.search(text.split(BENCH_TITLE_PREFIX, 1)[1])
        if m:
            return m.group(1)
    return ""


def is_bench_task(task: Any) -> bool:
    return bool(bench_code(task))


def window_end_status(task: Any, *, status: str | None = None) -> str:
    """Terminal status for a task closed at window end.

    Benchmark tasks become ``timed_out``; anything else that happened to be
    running is ``interrupted``.  An explicit ``status`` overrides the mapping.
    """
    if status:
        return str(status)
    return WINDOW_END_STATUS if bench_code(task) else INTERRUPTED_STATUS


def state_window_ended(state: Any) -> bool:
    """Whether a persisted arena state says the evaluation window is over."""
    if not isinstance(state, dict):
        return False
    if state.get("window_ended_at"):
        return True
    if str(state.get("stop_reason") or "") in WINDOW_END_REASONS:
        return True
    return False


def cleanup_arena_items(state: dict, *, reason: str = "eval_window_end",
                        status: str | None = None,
                        codes: Iterable[str] | None = None) -> dict:
    """Mark in-flight arena items terminal inside ``state`` (in place).

    * ``running`` / ``starting`` / ``retry`` → ``timed_out``;
    * ``queued`` / ``waiting_slot`` → ``not_run`` (window ended before dispatch).

    Idempotent: already terminal items are left untouched.  Returns counts.
    """
    wanted = {bench_code(c) for c in codes} if codes else None
    counts: dict[str, int] = {}
    items = state.setdefault("items", {})
    for code, item in list(items.items()):
        if not isinstance(item, dict):
            continue
        if wanted is not None and bench_code(code) not in wanted:
            continue
        cur = str(item.get("status") or "")
        if cur in {"running", "starting", "retry"}:
            new_status = status or (WINDOW_END_STATUS if reason in WINDOW_END_REASONS
                                    else INTERRUPTED_STATUS)
            item.update({
                "status": new_status,
                "watch_exit": "window_end",
                "updated_at": _now(),
                "error": "评测窗口结束：任务已统一收口为 %s（%s）" % (new_status, reason),
            })
            counts[new_status] = counts.get(new_status, 0) + 1
        elif cur in {"queued", "waiting_slot"}:
            item.update({
                "status": "not_run",
                "watch_exit": "window_end",
                "updated_at": _now(),
                "error": "评测窗口结束：本题未执行",
            })
            counts["not_run"] = counts.get("not_run", 0) + 1
    state["running"] = False
    state["queue_len"] = 0
    state["finished_at"] = _now()
    state["stop_reason"] = reason
    if reason in WINDOW_END_REASONS:
        state["window_ended_at"] = _now()
    return counts


# --------------------------------------------------------------------------- #
# async runtime helpers (Store + Manager)
# --------------------------------------------------------------------------- #
async def list_running_tasks(store: Any, *, limit: int = 500) -> list[dict]:
    """All DB tasks whose status is ``running`` (fresh dicts, newest first)."""
    rows = await store.list_tasks(limit=limit, status=RUNNING_STATUS)
    out: list[dict] = []
    for t in rows or []:
        d = dict(t)
        if str(d.get("status") or RUNNING_STATUS) == RUNNING_STATUS:
            out.append(d)
    return out


async def running_codes(store: Any, *, limit: int = 500) -> set[str]:
    """Challenge codes that currently have a live DB task."""
    return {c for c in (bench_code(t) for t in await list_running_tasks(store, limit=limit)) if c}


async def _active_lease_ids(store: Any) -> set[str]:
    active: set[str] = set()
    with contextlib.suppress(Exception):
        now = _ts()
        for lease in await task_leases.list_leases(store, state="active", limit=500):
            if float(lease.get("expires_at") or 0) > now:
                active.add(str(lease.get("task_id") or ""))
    return active


async def find_running_task(store: Any, code: str, *, limit: int = 500,
                            exclude: Iterable[str] = ()) -> dict | None:
    """Return the current running DB task for a challenge code (or ``None``).

    Matches by parsed challenge code (so titles like ``[TSecBench] bctf...``
    and bare codes both work).  Prefers a task with an unexpired lease, then
    the most recently created one.
    """
    want = bench_code(code) or str(code or "")
    if not want:
        return None
    ex = {str(x) for x in exclude if x}
    try:
        rows = await list_running_tasks(store, limit=limit)
    except Exception:
        return None
    matches = [t for t in rows
               if str(t.get("id") or "") not in ex and bench_code(t) == want]
    if not matches:
        return None
    active = await _active_lease_ids(store)
    # active lease first; then oldest first (the original task keeps its progress)
    matches.sort(key=lambda t: (str(t.get("id") or "") in active,
                                -_created_sort_key(t)))
    return matches[0]


def _created_sort_key(task: dict) -> float:
    raw = str(task.get("created_at") or "")
    if not raw:
        return 0.0
    with contextlib.suppress(Exception):
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    return 0.0


async def running_peer_for(store: Any, task: dict, *, limit: int = 500) -> dict | None:
    """Another *running* DB task for the same bench code (``None`` if unique)."""
    code = bench_code(task)
    if not code:
        return None
    return await find_running_task(store, code, limit=limit,
                                   exclude=[str(task.get("id") or "")])


async def release_task_resources(store: Any, task_id: str, *,
                                 reason: str = "runtime_cleanup",
                                 drop_queue: bool = True) -> dict:
    """Release any active lease + durable-queue row for ``task_id``.

    Never requeues: used when a task is being retired (window end / duplicate),
    so the manager's recovery loop cannot immediately re-run it.  Idempotent.
    """
    out = {"lease_released": False, "queue_removed": False}
    tid = str(task_id or "")
    if not tid:
        return out
    with contextlib.suppress(Exception):
        lease = await task_leases.get_lease(store, tid)
        if lease and str(lease.get("state") or "") == task_leases.LEASE_ACTIVE:
            out["lease_released"] = bool(await task_leases.release(
                store, tid, str(lease.get("owner") or ""),
                reason=str(reason)[:200], requeue=False))
    if drop_queue:
        with contextlib.suppress(Exception):
            out["queue_removed"] = bool(await task_leases.queue_remove(store, tid))
    return out


async def stop_running_task(store: Any, task: dict, *, manager: Any = None,
                            status: str | None = None,
                            reason: str = "eval_window_end",
                            client: Any = None) -> dict:
    """Close one running task and release its lease / queue / container.

    The task status becomes ``timed_out`` (bench) or ``interrupted`` (other),
    or ``status`` when explicitly supplied.  If a live runner exists it is
    cancelled through ``manager.stop`` first; a task that raced to ``done`` is
    never downgraded.  Idempotent: a non-running task is only tidied (lease /
    queue release) and reported with ``changed=False``.
    """
    d = dict(task or {})
    tid = str(d.get("id") or "")
    if not tid:
        return {"id": "", "changed": False, "status": "", "code": "", "released": {}}
    cur = d
    with contextlib.suppress(Exception):
        cur = await store.get_task(tid)
    code = bench_code(cur)
    if str(cur.get("status") or "") != RUNNING_STATUS:
        rel = await release_task_resources(store, tid, reason=reason)
        return {"id": tid, "changed": False, "status": str(cur.get("status") or ""),
                "code": code, "released": rel}
    if status:
        final = str(status)
    elif reason in WINDOW_END_REASONS:
        final = window_end_status(cur)
    else:
        final = INTERRUPTED_STATUS
    if manager is not None:
        with contextlib.suppress(Exception):
            await manager.stop(tid, reason=reason)
    # manager.stop / runner.stop writes "stopped"; override with the truthful
    # window-end status unless the runner actually finished as "done" meanwhile.
    with contextlib.suppress(Exception):
        fresh = await store.get_task(tid)
        fresh_status = str(fresh.get("status") or "")
        if fresh_status == "done":
            final = "done"
        elif fresh_status != final:
            await store.set_task_status(tid, final, reason=reason)
    rel = await release_task_resources(store, tid, reason=reason)
    with contextlib.suppress(Exception):
        await store.add_activity(
            tid, 0, 0, "system", "任务收口（%s）" % reason,
            "running → %s；租约/队列已释放%s" % (
                final, "；容器已释放" if (client is not None and code) else ""),
            kind="system")
    with contextlib.suppress(Exception):
        await store.audit("eval.runtime_closed", {
            "task_id": tid, "code": code, "status": final, "reason": reason,
            "lease_released": rel.get("lease_released"),
            "queue_removed": rel.get("queue_removed"),
        })
    if client is not None and code:
        with contextlib.suppress(Exception):
            await client.close(code)
    return {"id": tid, "changed": True, "status": final, "code": code,
            "released": rel}


async def cleanup_running_tasks(store: Any, *, manager: Any = None,
                                reason: str = "eval_window_end",
                                status: str | None = None,
                                codes: Iterable[str] | None = None,
                                client: Any = None) -> dict:
    """Close every ``running`` task (optionally only ``codes``) at window end."""
    wanted = {bench_code(c) for c in codes} if codes else None
    tasks = await list_running_tasks(store)
    if wanted is not None:
        tasks = [t for t in tasks if bench_code(t) in wanted]
    cleaned: list[dict] = []
    closed_codes: list[str] = []
    for t in tasks:
        res = await stop_running_task(store, t, manager=manager, status=status,
                                      reason=reason, client=client)
        cleaned.append(res)
        c = str(res.get("code") or "")
        if c and c not in closed_codes:
            closed_codes.append(c)
    return {
        "cleaned": cleaned,
        "count": sum(1 for c in cleaned if c.get("changed")),
        "task_ids": [c["id"] for c in cleaned if c.get("changed")],
        "codes": closed_codes,
    }


async def window_end_cleanup(store: Any, *, manager: Any = None,
                             state: dict | None = None, client: Any = None,
                             reason: str = "eval_window_end",
                             codes: Iterable[str] | None = None) -> dict:
    """The single window-end closure: tasks + leases + queue + arena items.

    Safe to call from the arena worker pool's ``finally``, the HTTP cleanup
    endpoint, or startup recovery.  Reads/persists ``bench.tsec.state`` when
    ``state`` is not supplied; mutates the supplied ``state`` in place too.
    """
    loaded_state = state
    if loaded_state is None:
        with contextlib.suppress(Exception):
            got = await store.get_setting(ARENA_STATE_KEY, {}) or {}
            if isinstance(got, dict):
                loaded_state = got
    cleanup = await cleanup_running_tasks(
        store, manager=manager, reason=reason, client=client, codes=codes)
    item_counts: dict[str, int] = {}
    if isinstance(loaded_state, dict):
        # 没有对应 DB running 任务、但 arena item 仍记着 running 的容器也要释放
        # （任务已被外部停掉/丢失时容器可能还占着平台 3 个槽位）。
        item_active_codes: list[str] = []
        for c, it in (loaded_state.get("items") or {}).items():
            if isinstance(it, dict) and str(it.get("status") or "") in {
                    "running", "starting", "retry"}:
                cc = bench_code(c) or str(c)
                if cc:
                    item_active_codes.append(cc)
        if client is not None:
            closed = set(cleanup.get("codes") or [])
            for c in item_active_codes:
                if c in closed:
                    continue
                with contextlib.suppress(Exception):
                    await client.close(c)
                    closed.add(c)
                    cleanup["codes"].append(c)
        item_counts = cleanup_arena_items(loaded_state, reason=reason, codes=codes)
        with contextlib.suppress(Exception):
            await store.set_setting(ARENA_STATE_KEY, loaded_state)
    result = {
        "ok": True,
        "window_ended": True,
        "reason": reason,
        "at": _now(),
        "count": cleanup["count"],
        "task_ids": cleanup["task_ids"],
        "codes": cleanup["codes"],
        "tasks": cleanup,
        "items": item_counts,
    }
    with contextlib.suppress(Exception):
        await store.audit("eval.window_end_cleanup", {
            "reason": reason, "count": cleanup["count"],
            "task_ids": cleanup["task_ids"], "codes": cleanup["codes"],
            "items": item_counts,
        })
    return result


def _choose_canonical(group: list[dict], preferred_id: str,
                      active_ids: set[str]) -> dict:
    """Pick the one running task to keep for a challenge code.

    Order of trust: arena-state reference → unique live lease → oldest task
    (the one that already carries checkpoint/progress).
    """
    by_id = {str(t.get("id") or ""): t for t in group}
    if preferred_id and preferred_id in by_id:
        return by_id[preferred_id]
    live = [t for t in group if str(t.get("id") or "") in active_ids]
    if len(live) == 1:
        return live[0]
    return sorted(group, key=lambda t: (_created_sort_key(t),
                                        str(t.get("id") or "")))[0]


async def startup_consistency(store: Any, *, manager: Any = None,
                              arena_state: dict | None = None,
                              dedupe: bool = True,
                              cleanup_window_end: bool = True) -> dict:
    """Reconcile runtime state at startup / before a new arena job.

    Two jobs, both idempotent:

    1. **Window already over** (persisted state carries a window-end reason):
       close all running tasks (→ ``timed_out`` / ``interrupted``), release
       leases, queue rows and containers, mark arena items terminal.  Returns
       ``window_ended=True`` so the caller must not resume/spawn anything.
    2. **Mid-window restart**: group running tasks by challenge code and keep
       exactly one canonical task per code (the arena-referenced one, or the
       task holding a live lease, else the oldest).  Extra duplicate running
       tasks are marked ``interrupted`` and their lease/queue released, so
       manager lease recovery cannot resurrect a second runner.

    Returns a report including ``canonical`` (``code -> task``) and the list of
    running tasks; the caller must adopt these instead of spawning new tasks.
    """
    state = arena_state
    if state is None:
        with contextlib.suppress(Exception):
            got = await store.get_setting(ARENA_STATE_KEY, {}) or {}
            if isinstance(got, dict):
                state = got
    if cleanup_window_end and state_window_ended(state):
        reason = str((state or {}).get("stop_reason") or "eval_window_end")
        rep = await window_end_cleanup(store, manager=manager, state=state,
                                       reason=reason)
        return {
            "window_ended": True,
            "reason": reason,
            "cleaned": rep.get("task_ids") or [],
            "cleaned_tasks": rep,
            "canonical": {},
            "running": [],
            "duplicates": [],
            "stopped_duplicates": [],
        }
    tasks = await list_running_tasks(store)
    preferred: dict[str, str] = {}
    items = (state or {}).get("items") or {}
    if isinstance(items, dict):
        for code, it in items.items():
            if isinstance(it, dict) and it.get("task_id"):
                preferred[bench_code(code) or str(code)] = str(it["task_id"])
    active = await _active_lease_ids(store)
    groups: dict[str, list[dict]] = {}
    for t in tasks:
        c = bench_code(t)
        if c:
            groups.setdefault(c, []).append(t)
    canonical: dict[str, dict] = {}
    stopped: list[dict] = []
    state_changed = False
    if dedupe:
        for code, group in groups.items():
            keep = _choose_canonical(group, preferred.get(code, ""), active)
            canonical[code] = keep
            for t in group:
                if str(t.get("id") or "") == str(keep.get("id") or ""):
                    continue
                res = await stop_running_task(
                    store, t, manager=manager, status=INTERRUPTED_STATUS,
                    reason="duplicate_running_task")
                stopped.append(res)
            # Point the arena item at the surviving task so it is adopted as-is.
            if isinstance(state, dict) and isinstance(state.get("items"), dict):
                its = state["items"]
                it = its.get(code) if isinstance(its.get(code), dict) else None
                if it is None:
                    it = {"code": code, "submitted": []}
                    its[code] = it
                if str(it.get("status") or "") != "solved":
                    changed = (str(it.get("task_id") or "") != str(keep.get("id") or "")
                               or str(it.get("status") or "") in {"stale", "queued",
                                                                   "waiting_slot", "starting"}
                               or not it.get("adopted"))
                    it.update({"task_id": keep.get("id"), "status": "running",
                               "adopted": True, "watch_exit": "",
                               "updated_at": _now(), "error": ""})
                    if changed:
                        it["error"] = "启动一致性：复用当前 running 任务（不重开题）"
                        state["updated_at"] = _now()
                        state_changed = True
    else:
        for code, group in groups.items():
            canonical[code] = _choose_canonical(group, preferred.get(code, ""), active)
    if isinstance(state, dict) and (stopped or state_changed):
        with contextlib.suppress(Exception):
            await store.set_setting(ARENA_STATE_KEY, state)
    if stopped:
        with contextlib.suppress(Exception):
            await store.audit("eval.startup_dedup", {
                "kept": {c: str(t.get("id") or "") for c, t in canonical.items()},
                "stopped": [s.get("id") for s in stopped if s.get("changed")],
                "reason": "duplicate_running_task",
            })
    return {
        "window_ended": False,
        "reason": "",
        "cleaned": [],
        "cleaned_tasks": {},
        "running": tasks,
        "canonical": canonical,
        "duplicates": [s.get("id") for s in stopped],
        "stopped_duplicates": [s.get("id") for s in stopped if s.get("changed")],
    }


# --------------------------------------------------------------------------- #
# synchronous DB fallback (keeper, when the server process is already gone)
# --------------------------------------------------------------------------- #
def cleanup_window_end_sync(db_path: str | os.PathLike[str], *,
                            reason: str = "eval_window_end") -> dict:
    """Synchronous window-end closure directly against the SQLite DB.

    Used by ``tmp/eval_keeper.py`` when the HTTP cleanup endpoint is
    unreachable (server exited before the window timer fired).  Mirrors
    :func:`window_end_cleanup`: tasks running → ``timed_out`` / ``interrupted``,
    active leases → released (never requeued), queue rows dropped, arena items
    terminal.  Idempotent; returns a summary.
    """
    path = os.fspath(db_path)
    if not os.path.exists(path):
        return {"ok": False, "error": "db missing", "count": 0, "cleaned": []}
    now_iso = _now()
    now_ts = _ts()
    con = sqlite3.connect(path, timeout=30)
    con.row_factory = sqlite3.Row
    try:
        tables = {str(r[0]) for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "tasks" not in tables:
            return {"ok": False, "error": "tasks table missing", "count": 0, "cleaned": []}
        cleaned: list[dict] = []
        rows = con.execute(
            "SELECT id, title, status FROM tasks WHERE status='running'").fetchall()
        for r in rows:
            tid = str(r["id"])
            task = {"id": tid, "title": r["title"]}
            final = window_end_status(task)
            con.execute(
                "UPDATE tasks SET status=?, terminal_reason=?, finished_at=?, updated_at=?"
                " WHERE id=? AND status='running'",
                (final, reason, now_iso, now_iso, tid))
            if "task_leases" in tables:
                con.execute(
                    "UPDATE task_leases SET state='released', released_at=?, updated_at=?,"
                    " release_reason=? WHERE task_id=? AND state='active'",
                    (now_ts, now_ts, str(reason)[:200], tid))
            if "task_queue" in tables:
                con.execute("DELETE FROM task_queue WHERE task_id=?", (tid,))
            cleaned.append({"id": tid, "code": bench_code(task), "status": final})
        # Window over: nothing should remain queued for auto-resume.
        if "task_queue" in tables:
            qrows = con.execute("SELECT task_id FROM task_queue").fetchall()
            for qr in qrows:
                tid2 = str(qr[0])
                trow = con.execute(
                    "SELECT title, status FROM tasks WHERE id=?", (tid2,)).fetchone()
                if (trow is None or bench_code(trow["title"])
                        or str(trow["status"] or "") in
                        {"running", "timed_out", "interrupted", "stopped", "failed",
                         "done", "cancelled", "canceled"}):
                    con.execute("DELETE FROM task_queue WHERE task_id=?", (tid2,))
        if "settings" in tables:
            row = con.execute("SELECT value FROM settings WHERE key=?",
                              (ARENA_STATE_KEY,)).fetchone()
            state = None
            if row and row[0]:
                with contextlib.suppress(Exception):
                    state = json.loads(row[0])
            if isinstance(state, dict):
                cleanup_arena_items(state, reason=reason)
                state["stop_reason"] = reason
                state["window_ended_at"] = now_iso
                state["running"] = False
                state["queue_len"] = 0
                state["finished_at"] = now_iso
                state["updated_at"] = now_iso
                con.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES(?,?,?)"
                    " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                    " updated_at=excluded.updated_at",
                    (ARENA_STATE_KEY, json.dumps(state, ensure_ascii=False,
                                                 default=str), now_iso))
        if "audit" in tables:
            with contextlib.suppress(Exception):
                con.execute(
                    "INSERT INTO audit(ts, action, detail) VALUES(?,?,?)",
                    (now_iso, "eval.window_end_cleanup_sync",
                     json.dumps({"reason": reason, "count": len(cleaned),
                                 "cleaned": cleaned}, ensure_ascii=False)))
        con.commit()
        return {
            "ok": True, "reason": reason, "count": len(cleaned),
            "cleaned": cleaned,
            "codes": sorted({c["code"] for c in cleaned if c["code"]}),
        }
    finally:
        con.close()


# --------------------------------------------------------------------------- #
# final ledger bridge (platform challenges ↔ arena items ↔ tasks DB)
# --------------------------------------------------------------------------- #
def final_reconcile_sync(
    db_path: str | os.PathLike[str],
    *,
    apply: bool = False,
    platform_challenges: Any = None,
    platform_file: str | os.PathLike[str] | None = None,
    arena_state: dict | None = None,
    backup: bool = True,
    backup_dir: str | os.PathLike[str] | None = None,
    force: bool = False,
    now: str | None = None,
) -> dict:
    """Bridge the bench recovery layer to :mod:`qsight.core.eval_reconcile`.

    Audit is the default and is read-only.  Passing ``apply=True`` is the only
    way this function writes: it runs the single-transaction finalization
    (missing arena items, orphan running tasks, final statuses, metadata) and
    verifies it before committing.  ``cleanup_window_end_sync`` closes running
    tasks/leases/queue first; a keeper can then call this to close the *ledger*
    (the 63 platform codes vs 52 arena items / 46 tasks case in docs/350).
    """
    from qsight.core import eval_reconcile

    if apply:
        return eval_reconcile.apply_reconcile(
            db_path, platform_challenges=platform_challenges,
            platform_file=platform_file, arena_state=arena_state,
            backup=backup, backup_dir=backup_dir, force=force, now=now)
    return eval_reconcile.build_report(
        db_path, platform_challenges=platform_challenges,
        platform_file=platform_file, arena_state=arena_state, now=now)
