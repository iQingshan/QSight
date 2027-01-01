"""Long-horizon **shadow mode**: create/sync canonical state, observe, never drive a live task.

``longhorizon_state`` already owns the canonical plan / counters / budget /
terminal state machine and ``longhorizon_integration`` maps QSight task rows and
settings onto it.  Neither is wired into the runner.  This module adds a
*shadow* layer that can be wired later without changing scheduling semantics:

* :func:`sync_state` -- idempotently create the canonical state for a QSight
  task (single-flight in-process lock + ``TaskStateStore.create_task``'s own
  lock; an existing state is never overwritten).  It reads ``goal``,
  ``success_criteria`` (as acceptance when no explicit acceptance is given),
  scope (metadata), and builds an explicit budget from ``Settings.max_steps`` /
  ``Settings.task_timeout_s`` (or explicit overrides / ``unlimited=True``).
* :func:`shadow_report` -- read-only comparison of QSight task state vs the
  canonical shadow state: plan/steps proxy, budget/deadline, terminal status
  and reason, plus explicit divergences.  It does **not** change the QSight
  task or its scheduling.

Safety rules
------------
1. **While the QSight task is still running (non-finished), the shadow never
   drives the canonical state machine.**  ``advance=True`` is ignored with
   ``drive.action="observe_only"`` even when planner/verifier callbacks are
   supplied; ``inspect`` is not called.  This holds for ``queued``, ``running``,
   ``paused``, ``interrupted`` and any unknown status; only explicitly finished
   statuses (``done``, ``completed``, ``failed``, ``stopped``, ``timed_out``,
   ``timeout``, ``cancelled``, ``canceled``) may be advanced.
2. **Shadow results are never written to the QSight task's terminal fields by
   default.**  Writing canonical terminal state back through
   ``longhorizon_integration.project_terminal_to_task`` requires the separate
   explicit argument ``project_terminal=True``; even then it is refused while
   the QSight task is not finished, when the canonical state is not terminal,
   or when the canonical state is missing/corrupt.
3. ``shadow_report`` by default only creates canonical state if missing
   (``sync=True``); with ``sync=False`` it is a pure read.  ``advance=False``
   never calls ``inspect``.
4. Corrupt canonical state is reported (``ok=False`` /
   ``error="canonical_state_corrupt"``) and never overwritten.

Fit / non-fit
-------------
Shadows fit finished tasks (post-terminal comparison, replaying planner /
verifier callbacks against the canonical machine) and live tasks in
observe-only mode.  They do **not** fit as a replacement for the runner's
planner/worker loop: the shadow has no worker execution path, and QSight's
intents are not equivalent to canonical plan steps (the report labels the
intent/round comparison as a non-equivalent proxy).  No runner/config/API
wiring is done here.

Public API
----------
``sync_state(store, task=None, *, task_id="", acceptance=None, plan=None,
budget=None, settings=None, unlimited=False, overrides=None, now=None,
metadata=None) -> TaskState``
``shadow_report(store, task_id=None, *, task=None, now=None, sync=True,
advance=False, planner=None, verifier=None, redispatch_after_s=None,
project_terminal=False, ...) -> dict``
``shadow_snapshot(store, task_id, *, sync=True, now=None) -> dict | None``
    Lightweight read-only snapshot (``None`` if the canonical state is absent).
``main(argv=None) -> int``
    CLI: ``python -m qsight.core.longhorizon_shadow sync|report --task-id ID``
    (``--db PATH`` optional, defaults to ``Settings.db_path``); ``--plan FILE``,
    ``--advance``, ``--no-sync``, ``--project-terminal``, ``--unlimited``.

No runner / task / worker / tools / config / API files are modified.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import re
import sys
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qsight.core import longhorizon_integration as lhi
from qsight.core import longhorizon_state as lh

__all__ = [
    "SCHEMA_VERSION",
    "SHADOW_KIND",
    "FINISHED_TASK_STATUSES",
    "ACTIVE_TASK_STATUSES",
    "ShadowError",
    "ShadowTaskNotFound",
    "sync_state",
    "shadow_report",
    "shadow_snapshot",
    "main",
]

SCHEMA_VERSION = 1
SHADOW_KIND = "qsight.longhorizon_shadow"

#: QSight statuses after which the runner no longer drives the task.  Only these
#: may be advanced in shadow mode (with explicit ``advance=True``).
FINISHED_TASK_STATUSES = frozenset({
    "done", "completed", "failed", "stopped", "timed_out", "timeout",
    "cancelled", "canceled",
})
#: Statuses where the task may still be driven / resumed by QSight.
ACTIVE_TASK_STATUSES = frozenset({
    "queued", "running", "paused", "interrupted", "awaiting_approval",
})

#: In-process single-flight locks keyed by (event loop, store, task).
_LOCKS: dict[tuple[int, int, str], asyncio.Lock] = {}

_MASK_PATTERNS = (
    re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s]+)@"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|"
               r"cookie|session(?:id)?|jwt)\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;&<>\]})]+)"),
)


class ShadowError(ValueError):
    """Invalid shadow-mode input."""


class ShadowTaskNotFound(ShadowError):
    """The QSight task row does not exist."""


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _one_line(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value or "").replace("\x00", " ").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."


def _mask_text(value: Any, limit: int = 200) -> str:
    """Mask obvious inline secrets in free text shown in the report."""
    text = _one_line(value, 2000)
    if not text:
        return ""
    text = _MASK_PATTERNS[0].sub(r"\1***@", text)
    text = _MASK_PATTERNS[1].sub("***", text)
    text = _MASK_PATTERNS[2].sub(lambda m: f"{m.group(1)} ***", text)
    text = _MASK_PATTERNS[3].sub(lambda m: f"{m.group(1)}=***", text)
    return _one_line(text, limit)


def _now_ts(value: Any = None) -> float:
    if value is None:
        return time.time()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value or "").strip()
    if text:
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError as exc:
            raise ShadowError(f"invalid now value: {value!r}") from exc
    raise ShadowError(f"invalid now value: {value!r}")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(timespec="seconds")


def _raw_store(store: Any) -> Any:
    return store.store if isinstance(store, lh.TaskStateStore) else store


def _state_store(store: Any) -> lh.TaskStateStore:
    return lhi.task_store(store)


def _lock_for(raw_store: Any, task_id: str) -> asyncio.Lock:
    try:
        loop_id = id(asyncio.get_running_loop())
    except RuntimeError:  # pragma: no cover - sync callers only
        loop_id = 0
    key = (loop_id, id(raw_store), task_id)
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


async def _load_task(raw_store: Any, task_id: str) -> dict[str, Any] | None:
    if not task_id:
        return None
    getter = getattr(raw_store, "get_task", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            row = await getter(task_id)
            if isinstance(row, Mapping):
                return dict(row)
    fetchone = getattr(raw_store, "_fetchone", None)
    if callable(fetchone):
        with contextlib.suppress(Exception):
            row = await fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
            if row is not None:
                return dict(row)
    return None


def _task_status(task: Mapping[str, Any] | None) -> str:
    return str((task or {}).get("status") or "").strip().lower()


def _task_finished(task: Mapping[str, Any] | None) -> bool:
    return _task_status(task) in FINISHED_TASK_STATUSES


def _qsight_class(status: Any) -> str:
    text = str(status or "").strip().lower()
    if text in ("done", "completed", "success"):
        return "completed"
    if text in ("failed",):
        return "failed"
    if text in ("stopped", "cancelled", "canceled"):
        return "stopped"
    if text in ("timed_out", "timeout"):
        return "timeout"
    if text in ("queued", "running"):
        return "active"
    if text in ("paused",):
        return "paused"
    if text in ("interrupted", "awaiting_approval"):
        return "interrupted"
    return text or "unknown"


def _canonical_class(status: Any) -> str:
    text = str(status or "").strip().lower()
    if text == "completed":
        return "completed"
    if text == "failed":
        return "failed"
    if text == "stopped":
        return "stopped"
    if text == "timeout":
        return "timeout"
    return "active" if text == "running" else (text or "unknown")


def _plan_step_brief(step: Mapping[str, Any]) -> dict[str, Any]:
    dispatch = step.get("dispatch") if isinstance(step.get("dispatch"), Mapping) else {}
    return {
        "id": str(step.get("id") or ""),
        "title": _mask_text(step.get("title"), 160),
        "status": str(step.get("status") or ""),
        "attempts": int(step.get("attempts") or 0),
        "verdict": str(step.get("verdict") or ""),
        "dispatch_key": str(dispatch.get("key") or step.get("idempotency_key") or ""),
        "started_at": step.get("started_at"),
        "finished_at": step.get("finished_at"),
    }


async def _intent_summary(raw_store: Any, task_id: str) -> dict[str, Any]:
    """Read-only proxy for QSight's work state (intents, not canonical steps)."""
    fetchall = getattr(raw_store, "_fetchall", None)
    if not callable(fetchall):
        return {"intents_total": 0, "intents_by_state": {}}
    try:
        rows = await fetchall(
            "SELECT state, COUNT(*) AS n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " GROUP BY state", (task_id,)) or []
    except Exception:
        return {"intents_total": 0, "intents_by_state": {}}
    counts: dict[str, int] = {}
    for row in rows:
        data = dict(row)
        state = str(data.get("state") or "unknown")
        try:
            counts[state] = int(data.get("n") or 0)
        except (TypeError, ValueError):
            counts[state] = 0
    return {"intents_total": sum(counts.values()), "intents_by_state": counts}


# --------------------------------------------------------------------------- #
# Canonical state creation / sync
# --------------------------------------------------------------------------- #


async def sync_state(
    store: Any,
    task: Mapping[str, Any] | str | None = None,
    *,
    task_id: str = "",
    acceptance: Any = None,
    plan: Any = None,
    budget: Mapping[str, Any] | None = None,
    settings: Any = None,
    unlimited: bool = False,
    overrides: Mapping[str, Any] | None = None,
    now: Any = None,
    metadata: Mapping[str, Any] | None = None,
) -> lh.TaskState:
    """Idempotently create (or return) the canonical state for a QSight task.

    * Existing canonical state is returned unchanged -- plan, counters, budget
      and terminal state are never overwritten by a sync.
    * In-process single-flight lock + ``create_task``'s own lock make concurrent
      calls create exactly one state (revision 1).
    * ``settings`` defaults to ``store.settings`` when present.  Budget is
      explicit and materialised from ``Settings.max_steps`` /
      ``Settings.task_timeout_s`` (plus overrides), or ``unlimited=True``.
    * ``acceptance`` falls back to task acceptance keys, then to
      ``success_criteria``; ``plan`` is used only when the state is created.

    Raises :class:`ShadowTaskNotFound` when the QSight task row is missing and
    propagates :class:`longhorizon_state.TaskStateError` for corrupt state or
    invalid plan/budget input.
    """
    raw_store = _raw_store(store)
    if isinstance(task, str):
        task_id = str(task_id or task).strip()
        task = None
    task_map: dict[str, Any] = {}
    if isinstance(task, Mapping):
        task_map = dict(task)
        task_id = str(task_id or task_map.get("id") or task_map.get("task_id") or "").strip()
    elif task is not None:
        task_id = str(task_id or getattr(task, "id", "") or "").strip()
        task_map = {
            "id": task_id,
            "goal": getattr(task, "goal", ""),
            "title": getattr(task, "title", ""),
            "scope": getattr(task, "scope", None),
        }
    task_id = str(task_id or "").strip()
    if not task_id:
        raise ShadowTaskNotFound("task id is required")
    loaded = await _load_task(raw_store, task_id)
    if loaded is None:
        raise ShadowTaskNotFound(f"task not found: {task_id}")
    task_map = {**loaded, **task_map}

    st = _state_store(store)
    lock = _lock_for(raw_store, task_id)
    async with lock:
        existing = await st.get(task_id)
        if existing is not None:
            return existing
        effective_settings = settings if settings is not None else getattr(raw_store, "settings", None)
        if acceptance is not None:
            criteria = lh.normalize_acceptance(acceptance, strict=False)
        else:
            criteria = lhi.acceptance_from_task(task_map)
            if not criteria:
                success = str(task_map.get("success_criteria") or "").strip()
                if success:
                    criteria = lh.normalize_acceptance([success], strict=False)
        if budget is not None:
            budget_map = lh.normalize_budget(budget, unlimited=unlimited)
        else:
            budget_map = lhi.budget_from_settings(
                effective_settings, unlimited=unlimited, overrides=overrides)
        meta: dict[str, Any] = {
            "shadow": True,
            "shadow_kind": SHADOW_KIND,
            "synced_from_status": str(task_map.get("status") or ""),
        }
        if metadata:
            meta.update(dict(metadata))
        return await lhi.create_state_for_task(
            st,
            task_map,
            acceptance=criteria,
            plan=plan,
            budget=budget_map,
            unlimited=unlimited,
            now=now,
            metadata=meta,
        )


# --------------------------------------------------------------------------- #
# Shadow report
# --------------------------------------------------------------------------- #


def _step_counts(state: lh.TaskState | None) -> dict[str, int]:
    counts = {name: 0 for name in lh.STEP_STATUSES}
    if state is not None:
        for step in state.plan:
            status = str(step.get("status") or "")
            counts[status] = counts.get(status, 0) + 1
    counts["total"] = len(state.plan) if state is not None else 0
    return counts


async def shadow_report(
    store: Any,
    task_id: str | None = None,
    *,
    task: Mapping[str, Any] | str | None = None,
    now: Any = None,
    sync: bool = True,
    advance: bool = False,
    planner: Any = None,
    verifier: Any = None,
    redispatch_after_s: float | None = None,
    project_terminal: bool = False,
    acceptance: Any = None,
    plan: Any = None,
    budget: Mapping[str, Any] | None = None,
    settings: Any = None,
    unlimited: bool = False,
    overrides: Mapping[str, Any] | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare a QSight task with its canonical shadow state (never drives a live task).

    See the module docstring for the safety rules.  ``advance=True`` only runs
    one ``TaskStateStore.inspect`` transition when the QSight task is already
    finished; ``project_terminal=True`` is the only way to write the canonical
    terminal state back to the QSight task (and is still refused while the task
    is not finished).
    """
    raw_store = _raw_store(store)
    if isinstance(task, str) and not task_id:
        task_id = task
        task = None
    tid = str(task_id or (task.get("id") if isinstance(task, Mapping) else "") or "").strip()
    ts = _now_ts(now)
    generated = _iso(ts)
    base: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "kind": SHADOW_KIND,
        "shadow": True,
        "generated_at": generated,
        "task_id": tid,
    }
    if not tid:
        return {**base, "ok": False, "error": "missing_task_id", "canonical": None}
    task_row = await _load_task(raw_store, tid)
    if task_row is None:
        return {**base, "ok": False, "error": "task_not_found", "canonical": None}

    st = _state_store(store)
    corrupt_error = ""
    sync_error = ""
    state: lh.TaskState | None = None
    try:
        state = await st.get(tid)
    except lh.TaskStateError as exc:
        corrupt_error = str(exc)
    created = False
    if state is None and not corrupt_error and sync:
        try:
            state = await sync_state(
                raw_store, task_row, task_id=tid, acceptance=acceptance, plan=plan,
                budget=budget, settings=settings, unlimited=unlimited,
                overrides=overrides, now=ts, metadata=metadata)
            created = True
        except (ShadowError, lh.TaskStateError, ValueError) as exc:
            sync_error = f"{type(exc).__name__}: {exc}"

    task_finished = _task_finished(task_row)
    task_class = _qsight_class(task_row.get("status"))

    # -- optional shadow drive (never while the QSight task is running) ---- #
    drive: dict[str, Any] = {
        "requested": bool(advance), "performed": False, "action": "not_requested",
        "changed": False, "reason": "", "step_id": "", "verdict": "",
        "attempt": 0, "terminal": False, "report_pending": False,
    }
    if advance:
        if corrupt_error:
            drive.update(action="canonical_state_corrupt", reason=corrupt_error)
        elif sync_error:
            drive.update(action="canonical_sync_failed", reason=sync_error)
        elif state is None:
            drive.update(action="canonical_missing", reason="no canonical state")
        elif not task_finished:
            drive.update(action="observe_only", reason="task_active_observe_only")
        else:
            try:
                result = await st.inspect(
                    tid, ts, planner=planner, verifier=verifier,
                    redispatch_after_s=redispatch_after_s)
            except Exception as exc:  # noqa: BLE001 - shadow must report, not crash
                drive.update(action="error", reason=f"{type(exc).__name__}: {exc}")
            else:
                drive.update(
                    performed=True, action=str(result.action),
                    changed=bool(result.changed), reason=str(result.reason),
                    step_id=str(result.step_id), verdict=str(result.verdict),
                    attempt=int(result.attempt or 0), terminal=bool(result.terminal),
                    report_pending=bool(result.report_pending),
                )
                if result.state is not None:
                    state = result.state

    # -- derived / comparison --------------------------------------------- #
    intent_info = await _intent_summary(raw_store, tid)
    derived = state.derived() if state is not None else None
    mapped_terminal = lhi.terminal_update_for_qsight(state) if state is not None else None
    canonical_terminal = bool(state.is_terminal) if state is not None else False
    canonical_class = _canonical_class(state.status) if state is not None else None
    step_counts = _step_counts(state)
    plan_steps = [_plan_step_brief(step) for step in (state.plan if state is not None else [])]

    divergences: list[str] = []
    if corrupt_error:
        divergences.append("canonical_state_corrupt")
    elif sync_error:
        divergences.append("canonical_sync_failed")
    elif state is None:
        divergences.append("canonical_state_missing")
    else:
        if canonical_class != task_class:
            divergences.append(
                f"terminal_class_mismatch: canonical={canonical_class} qsight={task_class}")
        if canonical_terminal and not task_finished:
            divergences.append("canonical_terminal_but_qsight_not_finished")
        if task_finished and not canonical_terminal:
            divergences.append("qsight_finished_but_canonical_not_terminal")
        if (not canonical_terminal) and task_class == "paused":
            divergences.append("canonical_active_but_qsight_paused")
        max_steps = (state.budget or {}).get("max_steps")
        if max_steps is not None and len(state.plan) > int(max_steps):
            divergences.append("canonical_plan_exceeds_max_steps")
        if state.deadline_at is not None and ts >= float(state.deadline_at) and not task_finished:
            divergences.append("canonical_deadline_passed_but_task_active")
        qsight_deadline = task_row.get("deadline_at")
        if state.unlimited and qsight_deadline:
            divergences.append("canonical_unlimited_but_qsight_deadline_present")

    terminal_cmp = {
        "canonical": {
            "status": state.status if state is not None else None,
            "class": canonical_class,
            "terminal": canonical_terminal,
            "terminal_reason": state.terminal_reason if state is not None else None,
            "report_pending": bool(state.report_pending) if state is not None else None,
            "report_status": (state.report or {}).get("status") if state is not None else None,
        },
        "qsight": {
            "status": str(task_row.get("status") or ""),
            "class": task_class,
            "terminal": task_finished,
            "terminal_reason": str(task_row.get("terminal_reason") or ""),
        },
        "mapped_terminal_update": mapped_terminal,
        "agree": None if state is None else bool(canonical_class == task_class),
        "divergences": [d for d in divergences if d.startswith(
            ("terminal_class", "canonical_terminal", "qsight_finished", "canonical_active",
             "canonical_state"))],
    }
    plan_cmp = {
        "canonical": {
            "total_steps": len(state.plan) if state is not None else 0,
            "plan_version": int(state.plan_version) if state is not None else 0,
            "current_step_id": (derived or {}).get("current_step_id", ""),
            "first_non_success_id": (derived or {}).get("first_non_success_id", ""),
            "progress": float(state.progress) if state is not None else 0.0,
        },
        "qsight": {
            "intents_total": intent_info.get("intents_total", 0),
            "intents_by_state": intent_info.get("intents_by_state", {}),
            "rounds": int(task_row.get("rounds") or 0),
            "plan_rounds": int(task_row.get("plan_rounds") or 0),
            "refill_rounds": int(task_row.get("refill_rounds") or 0),
        },
        "comparable": False,
        "note": "QSight has no canonical step list; intents/rounds are a non-equivalent proxy.",
    }
    steps_cmp = {
        "canonical": {
            **step_counts,
            "current_step_id": (derived or {}).get("current_step_id", ""),
            "first_non_success_id": (derived or {}).get("first_non_success_id", ""),
        },
        "qsight": {"intents_by_state": intent_info.get("intents_by_state", {})},
        "comparable": False,
        "note": "Canonical step statuses vs QSight intent states; not a 1:1 mapping.",
    }
    canonical_budget = dict(state.budget or {}) if state is not None else None
    deadline_at = state.deadline_at if state is not None else None
    budget_cmp = {
        "canonical": {
            "mode": (canonical_budget or {}).get("mode"),
            "budget": canonical_budget,
            "deadline_at": deadline_at,
            "deadline_iso": _iso(deadline_at) if deadline_at is not None else None,
            "deadline_remaining_s": (round(float(deadline_at) - ts, 3)
                                     if deadline_at is not None else None),
            "unlimited": bool(state.unlimited) if state is not None else None,
        },
        "qsight": {
            "deadline_at": task_row.get("deadline_at"),
            "token_budget": int(task_row.get("token_budget") or 0),
            "token_used": int(task_row.get("token_used") or 0),
            "rounds": int(task_row.get("rounds") or 0),
            "max_workers": int(task_row.get("max_workers") or 0),
        },
        "deadline_present_match": (deadline_at is not None) == bool(task_row.get("deadline_at")),
        "budget_divergences": [d for d in divergences if d.startswith(
            ("canonical_plan_exceeds", "canonical_deadline_passed", "canonical_unlimited"))],
        "note": "Canonical budget models steps/attempts/time; QSight token budget is not modelled.",
    }

    # -- explicit terminal projection (only when requested and safe) ------- #
    projection: dict[str, Any] = {
        "requested": bool(project_terminal), "applied": False, "update": None,
        "skipped_reason": "",
    }
    qsight_after = {
        "status": str(task_row.get("status") or ""),
        "terminal_reason": str(task_row.get("terminal_reason") or ""),
    }
    if project_terminal:
        if corrupt_error:
            projection["skipped_reason"] = "canonical_state_corrupt"
        elif sync_error:
            projection["skipped_reason"] = "canonical_sync_failed"
        elif state is None:
            projection["skipped_reason"] = "canonical_missing"
        elif not state.is_terminal:
            projection["skipped_reason"] = "canonical_not_terminal"
        elif not task_finished:
            projection["skipped_reason"] = "task_not_finished_observe_only"
        else:
            try:
                update = await lhi.project_terminal_to_task(raw_store, state)
            except Exception as exc:  # noqa: BLE001 - report projection failure
                projection["skipped_reason"] = f"projection_error: {type(exc).__name__}: {exc}"
            else:
                if update is None:
                    projection["skipped_reason"] = "canonical_not_terminal"
                else:
                    projection["applied"] = True
                    projection["update"] = update
                    qsight_after = {"status": update.get("status"),
                                    "terminal_reason": update.get("reason")}

    ok = not (corrupt_error or sync_error)
    error = ("canonical_state_corrupt" if corrupt_error else
             ("canonical_sync_failed" if sync_error else ""))
    mode = "read_only"
    if advance:
        mode = "driven" if drive.get("performed") else "observe_only"
    return {
        **base,
        "ok": ok,
        **({"error": error} if error else {}),
        "errors": [corrupt_error or sync_error] if (corrupt_error or sync_error) else [],
        "mode": mode,
        "shadow_only": True,
        "writes_to_qsight_task": bool(projection["applied"]),
        "fit": {
            "observe_running_task": True,
            "drive_finished_task": True,
            "drive_running_task": False,
            "replace_runner": False,
            "reason_no_runner_replacement": (
                "The shadow has no worker execution path, QSight intents are not canonical "
                "plan steps, and inspect() only transitions canonical state; runner/scheduler "
                "wiring is intentionally out of scope."),
        },
        "task": {
            "task_id": tid,
            "title": _mask_text(task_row.get("title"), 120),
            "status": str(task_row.get("status") or ""),
            "status_class": task_class,
            "finished": task_finished,
            "terminal_reason": str(task_row.get("terminal_reason") or ""),
            "goal_present": bool(str(task_row.get("goal") or "").strip()),
            "scope": [_mask_text(item, 200) for item in (task_row.get("scope") or [])][:50]
            if isinstance(task_row.get("scope"), (list, tuple)) else [],
            "rounds": int(task_row.get("rounds") or 0),
            "plan_rounds": int(task_row.get("plan_rounds") or 0),
            "refill_rounds": int(task_row.get("refill_rounds") or 0),
            "token_budget": int(task_row.get("token_budget") or 0),
            "token_used": int(task_row.get("token_used") or 0),
            "deadline_at": task_row.get("deadline_at"),
            "started_at": task_row.get("started_at"),
            "finished_at": task_row.get("finished_at"),
        },
        "canonical": derived,
        "plan_steps": plan_steps,
        "comparison": {
            "plan": plan_cmp,
            "steps": steps_cmp,
            "budget": budget_cmp,
            "terminal": terminal_cmp,
        },
        "divergences": divergences,
        "drive": drive,
        "projection": projection,
        "qsight_after": qsight_after,
        "writes": {
            "canonical_state_created": created,
            "canonical_state_advanced": bool(drive.get("changed")),
            "qsight_task_terminal_written": bool(projection["applied"]),
            "canonical_state_written_at_all": bool(
                created or drive.get("changed") or projection["applied"]),
        },
        "notes": [
            "Shadow mode: the canonical state machine is never advanced while the QSight "
            "task is still running (queued/running/paused/interrupted/unknown).",
            "QSight task terminal fields are written only with project_terminal=True and "
            "only when both the task is finished and the canonical state is terminal.",
            "QSight intents/rounds are shown as a non-equivalent proxy for canonical plan steps.",
            "Sync is idempotent: existing canonical state is never overwritten.",
            "Fit: post-terminal comparison/replay and live observe-only shadowing. Not a "
            "runner replacement: the shadow has no worker execution path and does not "
            "enqueue QSight work.",
        ],
    }


async def shadow_snapshot(store: Any, task_id: str, *, sync: bool = True,
                          now: Any = None) -> dict[str, Any] | None:
    """Lightweight read-only snapshot of the canonical shadow state."""
    report = await shadow_report(store, task_id, now=now, sync=sync, advance=False,
                                 project_terminal=False)
    if not report.get("ok") or report.get("canonical") is None:
        return None
    canonical = report["canonical"]
    return {
        "task_id": report["task_id"],
        "mode": "shadow",
        "canonical_status": canonical.get("status"),
        "terminal": canonical.get("terminal"),
        "terminal_reason": canonical.get("terminal_reason"),
        "plan_version": canonical.get("plan_version"),
        "progress": canonical.get("progress"),
        "current_step_id": canonical.get("current_step_id"),
        "revision": canonical.get("revision"),
        "budget": canonical.get("budget"),
        "deadline_at": canonical.get("deadline_at"),
        "report_pending": canonical.get("report_pending"),
        "qsight_status": report["task"]["status"],
        "divergences": report.get("divergences", []),
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _resolve_db_path(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit)
    try:
        from qsight.config import get_settings

        return Path(get_settings().db_path)
    except Exception:
        return Path("data") / "qsight.db"


async def _run_cli(args: argparse.Namespace) -> dict[str, Any]:
    db_path = _resolve_db_path(args.db)
    if not db_path.exists():
        return {"ok": False, "error": "db_not_found", "db": str(db_path)}
    from qsight.db.store import Store

    store = Store(db_path)
    await store.init()
    try:
        plan: Any = None
        if getattr(args, "plan", ""):
            plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
        budget: Any = None
        if getattr(args, "budget", ""):
            budget = json.loads(Path(args.budget).read_text(encoding="utf-8"))
        if args.command == "sync":
            state = await sync_state(
                store, task_id=args.task_id, plan=plan, budget=budget,
                unlimited=bool(getattr(args, "unlimited", False)))
            return {"ok": True, "task_id": args.task_id,
                    "created_or_existing": state.task_id,
                    "state": state.derived(),
                    "plan_steps": [_plan_step_brief(step) for step in state.plan]}
        if args.command == "report":
            report = await shadow_report(
                store, args.task_id, sync=not bool(getattr(args, "no_sync", False)),
                advance=bool(getattr(args, "advance", False)),
                project_terminal=bool(getattr(args, "project_terminal", False)),
                plan=plan, budget=budget,
                unlimited=bool(getattr(args, "unlimited", False)))
            return report
        return {"ok": False, "error": "unknown_command"}
    finally:
        with contextlib.suppress(Exception):
            await store.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.longhorizon_shadow",
        description="Long-horizon shadow mode for QSight tasks (read-only unless explicitly driven).")
    parser.add_argument("--db", default="", help="SQLite DB path (default: Settings.db_path)")
    sub = parser.add_subparsers(dest="command", required=True)

    sync_parser = sub.add_parser("sync", help="idempotently create canonical state for a task")
    sync_parser.add_argument("--task-id", required=True)
    sync_parser.add_argument("--plan", default="", help="JSON file with a canonical plan")
    sync_parser.add_argument("--budget", default="", help="JSON file with a canonical budget")
    sync_parser.add_argument("--unlimited", action="store_true")

    report_parser = sub.add_parser("report", help="print the shadow comparison report")
    report_parser.add_argument("--task-id", required=True)
    report_parser.add_argument("--plan", default="", help="plan used only if state is created")
    report_parser.add_argument("--budget", default="", help="budget used only if state is created")
    report_parser.add_argument("--no-sync", action="store_true",
                               help="do not create canonical state if it is missing")
    report_parser.add_argument("--advance", action="store_true",
                               help="advance one canonical transition (finished tasks only)")
    report_parser.add_argument("--project-terminal", action="store_true",
                               help="explicitly write canonical terminal state to the QSight task")
    report_parser.add_argument("--unlimited", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; prints JSON and returns a process exit code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # argparse help / error
        return int(exc.code or 0)
    try:
        result = asyncio.run(_run_cli(args))
    except (ShadowError, lh.TaskStateError, json.JSONDecodeError, OSError, ValueError) as exc:
        result = {"ok": False, "error": type(exc).__name__, "detail": str(exc)}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover - CLI
    sys.exit(main())
