"""Thin integration adapters for ``longhorizon_state`` (docs/358 P0).

Kept separate from the core state machine on purpose: ``longhorizon_state`` has
no dependency on QSight task rows, runner, arena or tools.  These helpers are
the only place that knows how a QSight task row / Settings / task status maps
onto the canonical state, so the lead can wire arena / runner / adopt without
touching this core logic.

Public API
----------
``budget_from_settings(settings, *, unlimited=False, overrides=None, **kw)``
    Explicit budget dict: ``settings.max_steps`` -> ``max_steps`` and
    ``settings.task_timeout_s`` -> ``task_timeout_s`` (plus explicit
    overrides / core defaults for the other caps).  ``unlimited=True`` wins
    over everything and stores ``None`` for every cap and the deadline.
``acceptance_from_task(task, *, default=None)``
    Reads ``acceptance`` / ``acceptance_criteria`` / ``done_when`` from a task
    mapping/row; falls back to ``default`` or ``[]``.
``create_state_for_task(store, task, *, acceptance=None, plan=None, budget=None,
settings=None, unlimited=False, overrides=None, now=None, metadata=None)``
    Idempotently creates the canonical state for a task row (``id``, ``goal``,
    ``title``, ``scope``).  Uses ``TaskStateStore.create_task`` so an existing
    state is never overwritten.
``terminal_update_for_qsight(state)``
    Pure mapping from the canonical terminal state to QSight's task status /
    terminal reason vocabulary (``done`` / ``completed``, ``stopped`` /
    ``manual_stop``, ``timed_out`` / ``budget_exhausted``, ``failed`` /
    ``budget_exhausted`` or ``unrecoverable``).  Returns ``None`` while the
    state is still running; the precise core reason stays in ``detail``.
``project_terminal_to_task(store, state)``
    Optional convenience: calls ``store.set_task_status(...)`` with that
    mapping.  Only terminal states are projected; report state is left to the
    report flow (``TaskStateStore.record_report``).

Example wiring (runner / adopt / keeper only trigger inspect)::

    from qsight.core import longhorizon_state as lh
    from qsight.core import longhorizon_integration as lhi

    st = lh.TaskStateStore(store)
    state = await lhi.create_state_for_task(
        st, task, settings=settings, plan=None, unlimited=bool(mode == "unlimited"),
    )
    result = await st.inspect(
        task_id, now=time.time(),
        planner=planner_fn,           # state_dict -> strict plan JSON / list
        verifier=verifier_fn,         # (state_dict, step_dict) -> StepVerdict | None
        redispatch_after_s=60.0,
    )
    if result.action == "dispatched":
        payload = lh.build_dispatch_context(result)
        await enqueue_step(payload)   # dedupe on payload["dispatch_key"]
    elif result.terminal:
        await lhi.project_terminal_to_task(store, result.state)
        if result.state.report_pending:
            await finalize_assessment_report(store, task_id, ...)
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from qsight.core import longhorizon_state as lh

__all__ = [
    "acceptance_from_task",
    "budget_from_settings",
    "create_state_for_task",
    "project_terminal_to_task",
    "terminal_update_for_qsight",
    "task_store",
]

#: Settings attributes that translate directly to the canonical budget.
_SETTINGS_BUDGET_FIELDS = ("max_steps", "task_timeout_s")


def _field(source: Any, name: str, default: Any = None) -> Any:
    if source is None:
        return default
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def task_store(store: Any) -> lh.TaskStateStore:
    """Return ``store`` as a ``TaskStateStore`` (accepts a raw ``Store``)."""
    if isinstance(store, lh.TaskStateStore):
        return store
    return lh.TaskStateStore(store)


def budget_from_settings(
    settings: Any = None,
    *,
    unlimited: bool = False,
    overrides: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Build an explicit budget from Settings + overrides (never hidden).

    Only ``max_steps`` and ``task_timeout_s`` are read from ``settings``;
    every other cap comes from explicit overrides or the documented core
    limited preset.  The result is fully materialised in ``state.budget`` (and
    the timeout also as ``state.deadline_at``) so no default is implicit.
    """
    raw: dict[str, Any] = {}
    if settings is not None:
        for name in _SETTINGS_BUDGET_FIELDS:
            if isinstance(settings, Mapping):
                if name in settings:
                    raw[name] = settings[name]
            elif hasattr(settings, name):
                raw[name] = getattr(settings, name)
    if overrides:
        raw.update(dict(overrides))
    raw.update(kwargs)
    if unlimited:
        return lh.normalize_budget(unlimited=True)
    return lh.normalize_budget(raw)


def acceptance_from_task(task: Any, *, default: Any = None) -> list[str]:
    """Acceptance criteria from a task row (``acceptance``/``done_when``...)."""
    raw: Any = None
    if isinstance(task, Mapping):
        for key in ("acceptance", "acceptance_criteria", "done_when"):
            value = task.get(key)
            if value not in (None, "", [], ()):
                raw = value
                break
    if raw in (None, "", [], ()):
        raw = default
    return lh.normalize_acceptance(raw, strict=False)


async def create_state_for_task(
    store: Any,
    task: Any,
    *,
    acceptance: Any = None,
    plan: Any = None,
    budget: Mapping[str, Any] | None = None,
    settings: Any = None,
    unlimited: bool = False,
    overrides: Mapping[str, Any] | None = None,
    now: Any = None,
    metadata: Mapping[str, Any] | None = None,
) -> lh.TaskState:
    """Idempotently create the canonical long-horizon state for a task row.

    ``task`` needs ``id`` (or ``task_id``) and ``goal`` (or ``title``); other
    keys (``acceptance``, ``scope``) are optional.  Existing state is returned
    unchanged (``TaskStateStore.create_task`` semantics).  Pass
    ``unlimited=True`` for the explicit no-timeout/no-count mode.
    """
    st = task_store(store)
    if isinstance(task, Mapping):
        task_map = dict(task)
    else:
        task_map = {
            "id": getattr(task, "id", None),
            "goal": getattr(task, "goal", ""),
            "title": getattr(task, "title", ""),
            "scope": getattr(task, "scope", None),
        }
    task_id = str(task_map.get("id") or task_map.get("task_id") or "").strip()
    goal = str(task_map.get("goal") or task_map.get("title") or "").strip()
    criteria = (
        lh.normalize_acceptance(acceptance, strict=False)
        if acceptance is not None
        else acceptance_from_task(task_map)
    )
    if budget is None:
        budget = budget_from_settings(settings, unlimited=unlimited, overrides=overrides)
    meta: dict[str, Any] = {"source": "qsight.task"}
    if task_map.get("title"):
        meta["title"] = str(task_map.get("title"))
    if task_map.get("scope") is not None:
        meta["scope"] = task_map.get("scope")
    if metadata:
        meta.update(dict(metadata))
    return await st.create_task(
        task_id,
        goal=goal,
        acceptance=criteria,
        plan=plan,
        budget=budget,
        unlimited=unlimited,
        now=now,
        metadata=meta,
    )


def terminal_update_for_qsight(state: Any) -> dict[str, Any] | None:
    """Map a canonical terminal state to ``set_task_status`` status + reason.

    Returns ``None`` while the state is not terminal.  ``detail`` preserves the
    precise core ``terminal_reason`` for logs/UI.  The mapping keeps QSight's
    terminal vocabulary (``done``/``completed``, ``stopped``/``manual_stop``,
    ``timed_out``/``budget_exhausted``, ``failed``/``budget_exhausted`` or
    ``unrecoverable``) so terminal guards accept it.
    """
    if isinstance(state, lh.InspectResult):
        state = state.state
    if state is None:
        return None
    st = state if isinstance(state, lh.TaskState) else lh.TaskState.from_dict(state)
    if not st.is_terminal:
        return None
    detail = st.terminal_reason
    if st.status == "completed":
        status, reason = "done", "completed"
    elif st.status == "stopped":
        status, reason = "stopped", "manual_stop"
    elif st.status == "timeout":
        status, reason = "timed_out", "budget_exhausted"
    else:
        status = "failed"
        if detail.endswith("_exhausted") or detail == "max_steps_exceeded":
            reason = "budget_exhausted"
        else:
            reason = "unrecoverable"
    return {
        "task_id": st.task_id,
        "status": status,
        "reason": reason,
        "detail": detail,
        "report_pending": st.report_pending,
    }


async def project_terminal_to_task(store: Any, state: Any) -> dict[str, Any] | None:
    """Project a terminal canonical state onto the QSight task row (optional).

    No-op for non-terminal states.  Uses ``store.set_task_status`` (from a raw
    Store or a TaskStateStore); does not generate reports.
    """
    update = terminal_update_for_qsight(state)
    if update is None:
        return None
    target = store.store if isinstance(store, lh.TaskStateStore) else store
    setter = getattr(target, "set_task_status", None)
    if not callable(setter):
        raise lh.TaskStateError("store has no set_task_status(); cannot project terminal state")
    await setter(update["task_id"], update["status"], reason=update["reason"])
    return update
