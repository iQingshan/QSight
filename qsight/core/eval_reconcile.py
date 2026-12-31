"""Final evaluation-ledger reconciliation (docs/350 §5.8 / §6.7).

The 63-challenge round ended with three views that disagreed:

* platform ``/challenges`` list — 63 challenge codes (the authoritative universe);
* ``settings['bench.tsec.state']['items']`` — only 52 items, 11 platform codes never
  received an arena item at all;
* ``tasks`` table — 46 rows, one per attempted challenge.

This module is the single, explicit finalization path for that ledger.  It has two
strictly separated modes:

* **audit** (default, read-only): reads SQLite with ``mode=ro`` and never writes a
  row, setting, lease, queue entry or audit record.  It reports what would change;
* **apply** (``--apply`` / ``apply`` subcommand): re-reads inside one
  ``BEGIN IMMEDIATE`` transaction, writes only the planned reconciliation, appends
  one ``eval.final_reconcile`` audit row, then verifies the result in the same
  transaction before committing.  If post-verification still finds auto-fixable
  drift the transaction is rolled back.

Final statuses (all four requested by docs/350):

``solved``
    Platform completion (``is_completed`` or ``correct_flag_count >= flag_count``)
    or, when the platform completion flag is unavailable, an arena item marked
    ``solved`` / a task that finished ``done``.
``target_unhealthy``
    Unhealthy target / container evidence (item status or ``watch_exit``, task
    ``terminal_reason`` in target_unhealthy/container_lost).
``timed_out``
    Evaluation window ended (item ``timed_out``, task ``timed_out``/``interrupted``,
    or a window-end terminal reason).
``not_run``
    Everything else: attempted but unsolved (stopped/yield) and never-dispatched.

The platform list is the authoritative **set of challenges**; when completion
flags are absent the module falls back to the local solved evidence and records a
``platform_completion_unverified`` warning.  Disagreement where the platform says
"not completed" but local state says solved is never silently rewritten: the code
is listed in ``conflicts`` and ``apply`` leaves that code's status untouched for
operator review.

CLI::

    python -m qsight.core.eval_reconcile audit  --db data/qsight.db \\
        [--platform-file tmp/platform_challenges.json] [--report tmp/report.json]
    python -m qsight.core.eval_reconcile apply  --db data/qsight.db \\
        [--platform-file ...] [--force] [--no-backup] [--report ...]

``--platform-file`` accepts the raw platform ``/challenges`` response (a list, or
``{"challenges": [...]}`` / ``{"items": [...]}``) or a plain list of codes.  With
no platform file the 63 codes recorded in ``bench.tsec.state['codes']`` are used
(the platform list captured when the round started) and completion is inferred.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import importlib
import json
import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

STATE_KEY = "bench.tsec.state"
LEDGER_KIND = "qsight.eval_reconcile.report"
SCHEMA_VERSION = 1

FINAL_STATUSES = ("solved", "not_run", "target_unhealthy", "timed_out")

#: Task statuses that still mean "the runtime considers this task live".
ACTIVE_TASK_STATUSES = frozenset({
    "running", "queued", "pending", "starting", "retrying", "waiting",
    "waiting_slot", "stale", "investigating",
})
TERMINAL_TASK_STATUSES = frozenset({
    "done", "failed", "stopped", "paused", "timed_out", "interrupted",
    "cancelled", "canceled", "error", "not_run",
})
SOLVED_TERMINAL_REASONS = frozenset({
    "goal_achieved", "goals_proven", "objective_satisfied", "completed",
    "flag_all", "goals_met", "goal_complete", "evidence_satisfied",
})
UNHEALTHY_REASONS = frozenset({"target_unhealthy", "container_lost"})
WINDOW_END_REASONS = frozenset({
    "platform_window_expired", "eval_window_end", "window_end", "window_ended",
    "total_budget_exhausted", "final_reconcile_window_end",
})

ORIGIN = "eval.final_reconcile"


class ReconcileError(ValueError):
    """Bad input / unsafe apply precondition (CLI exit code 2)."""


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _now_iso(now: str | None = None) -> str:
    if now:
        return str(now)
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_int(value: Any, default: int = 0) -> int:
    parsed = _int_or_none(value)
    return default if parsed is None else parsed


def _created_key(task: Mapping[str, Any]) -> tuple[float, str]:
    raw = str(task.get("created_at") or "")
    ts = 0.0
    if raw:
        with contextlib.suppress(Exception):
            ts = datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    return (ts, str(task.get("id") or ""))


def code_of(value: Any) -> str:
    """Challenge code for a task/item/challenge (short ``a-06`` or ``bctf2026-23``)."""
    recovery = importlib.import_module("qsight.bench.recovery")
    return recovery.bench_code(value)


def _is_bench_title(title: Any) -> bool:
    text = str(title or "").strip()
    return text.startswith("[TSecBench]") or "[TSecBench]" in text


def _is_bench_task(task: Mapping[str, Any]) -> bool:
    if code_of(task):
        return True
    return _is_bench_title(task.get("title"))


# --------------------------------------------------------------------------- #
# platform challenge normalization
# --------------------------------------------------------------------------- #
def platform_completed(challenge: Mapping[str, Any] | None) -> bool | None:
    """True/False when the platform state is known, else None.

    Mirrors the arena's own rule: ``is_completed`` OR full correct-flag count.
    """
    if not isinstance(challenge, Mapping):
        return None
    flag = challenge.get("is_completed")
    if isinstance(flag, bool):
        if flag:
            return True
    correct = _int_or_none(challenge.get("correct_flag_count"))
    total = _int_or_none(challenge.get("flag_count"))
    if total is None:
        total = _int_or_none(challenge.get("total_flag_count"))
    if correct is not None and total and total > 0 and correct >= total:
        return True
    if isinstance(flag, bool):
        return False
    return None


def _platform_awarded_score(challenge: Mapping[str, Any]) -> int | None:
    for key in ("score", "awarded_score", "got_score", "earned_score"):
        if key in challenge:
            parsed = _int_or_none(challenge.get(key))
            if parsed is not None:
                return parsed
    return None


def normalize_platform_challenges(raw: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Normalize a platform ``/challenges`` payload into plain dicts.

    Accepts a list of dicts, a list of code strings, or a mapping with
    ``challenges`` / ``items`` / ``data``.  Order is preserved; duplicate codes
    are dropped and reported in the returned warnings.
    """
    warnings: list[str] = []
    if raw is None:
        return [], warnings
    if isinstance(raw, Mapping):
        payload: Any = None
        for key in ("challenges", "items", "data", "tasks"):
            if key in raw:
                payload = raw.get(key)
                break
        if payload is None:
            raw = [raw]
        else:
            raw = payload
    if isinstance(raw, (str, os.PathLike)):
        raw = [raw]
    if not isinstance(raw, Iterable):
        warnings.append("platform challenge payload is not a list; ignored")
        return [], warnings

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in raw:
        if isinstance(entry, str):
            code = code_of(entry) or entry.strip()
            if not code:
                continue
            if code in seen:
                warnings.append(f"duplicate platform code ignored: {code}")
                continue
            seen.add(code)
            out.append({"code": code, "is_completed": None})
            continue
        if not isinstance(entry, Mapping):
            continue
        code = ""
        for key in ("unique_code", "code", "id"):
            code = code_of(entry.get(key)) or str(entry.get(key) or "").strip()
            if code:
                break
        code = code or code_of(entry)
        if not code:
            continue
        if code in seen:
            warnings.append(f"duplicate platform code ignored: {code}")
            continue
        seen.add(code)
        item: dict[str, Any] = {
            "code": code,
            "is_completed": entry.get("is_completed") if isinstance(entry.get("is_completed"), bool) else None,
            "correct_flag_count": _int_or_none(entry.get("correct_flag_count")),
            "flag_count": _int_or_none(entry.get("flag_count") or entry.get("total_flag_count")),
            "total_score": _int_or_none(entry.get("total_score")),
            "score": _platform_awarded_score(entry),
        }
        for key in ("difficulty", "description"):
            if entry.get(key):
                item[key] = str(entry.get(key))[:2000]
        out.append(item)
    return out, warnings


def load_platform_file(path: str | os.PathLike[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Read a saved platform ``/challenges`` JSON payload (UTF-8, BOM tolerant)."""
    target = Path(path)
    if not target.exists():
        raise ReconcileError(f"platform challenge file not found: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReconcileError(f"cannot read platform challenge file {target}: {exc}") from exc
    return normalize_platform_challenges(raw)


async def fetch_platform_challenges(settings: Any = None) -> list[dict[str, Any]]:
    """Best-effort live ``GET /challenges`` (read-only network call).

    Raises :class:`ReconcileError` with the platform's message when the round is
    already closed (``409 invalid_state ... already finished``).
    """
    bench_mod = importlib.import_module("qsight.bench.tsecbench")
    TSecBench = bench_mod.TSecBench
    TSecError = bench_mod.TSecError

    if settings is None:
        from qsight.config import Settings

        settings = Settings()
    base = str(getattr(settings, "bench_base_url", "") or "")
    token = str(getattr(settings, "bench_token", "") or "")
    if not (base and token):
        raise ReconcileError("QS_BENCH_BASE_URL / QS_BENCH_TOKEN are not configured")
    try:
        items = await TSecBench(base, token, timeout=20, retries=1).challenges()
    except TSecError as exc:
        raise ReconcileError(
            f"platform /challenges unavailable ({exc.status} {exc.code}: {exc.message})"
        ) from exc
    except Exception as exc:  # noqa: BLE001 - network errors are input errors here
        raise ReconcileError(f"platform /challenges failed: {type(exc).__name__}: {exc}") from exc
    if not isinstance(items, list):
        raise ReconcileError("platform /challenges returned a non-list payload")
    return items


# --------------------------------------------------------------------------- #
# read-only snapshot
# --------------------------------------------------------------------------- #
def _ro_connect(db_path: str | os.PathLike[str]) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.exists():
        raise ReconcileError(f"database not found: {path}")
    uri = path.resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=15)
    con.row_factory = sqlite3.Row
    return con


def _table_exists(con: sqlite3.Connection, name: str) -> bool:
    row = con.execute(
        "SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def _columns(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return set()


def _snapshot_from_conn(
    con: sqlite3.Connection,
    *,
    db_path: str = "",
    arena_state: Mapping[str, Any] | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []
    tasks: list[dict[str, Any]] = []
    if _table_exists(con, "tasks"):
        cols = _columns(con, "tasks")
        wanted = ["id", "title", "status", "terminal_reason", "created_at",
                  "updated_at", "started_at", "finished_at"]
        selected = [c for c in wanted if c in cols]
        if selected:
            rows = con.execute(
                "SELECT " + ", ".join(f'"{c}"' for c in selected) +
                " FROM tasks ORDER BY created_at, id"
            ).fetchall()
            tasks = [dict(r) for r in rows]
    else:
        warnings.append("tasks table missing")

    state: Any = arena_state
    if state is None and _table_exists(con, "settings"):
        row = con.execute("SELECT value FROM settings WHERE key=?", (STATE_KEY,)).fetchone()
        if row is not None and row[0]:
            try:
                state = json.loads(row[0])
            except (TypeError, json.JSONDecodeError):
                warnings.append("bench.tsec.state is not valid JSON; ignored")
                state = None
    if state is not None and not isinstance(state, Mapping):
        warnings.append("bench.tsec.state is not a JSON object; ignored")
        state = None

    active_leases: list[str] = []
    if _table_exists(con, "task_leases"):
        try:
            active_leases = [
                str(r[0]) for r in con.execute(
                    "SELECT task_id FROM task_leases WHERE state='active'")
            ]
        except sqlite3.Error:
            warnings.append("task_leases could not be read")
    queued: list[str] = []
    if _table_exists(con, "task_queue"):
        try:
            queued = [str(r[0]) for r in con.execute("SELECT task_id FROM task_queue")]
        except sqlite3.Error:
            warnings.append("task_queue could not be read")

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "qsight.eval_reconcile.snapshot",
        "db_path": str(db_path),
        "captured_at": captured_at or _now_iso(),
        "tasks": tasks,
        "arena_state": copy.deepcopy(dict(state)) if isinstance(state, Mapping) else None,
        "active_lease_task_ids": active_leases,
        "queued_task_ids": queued,
        "warnings": warnings,
    }


def load_snapshot(
    db_path: str | os.PathLike[str],
    *,
    arena_state: Mapping[str, Any] | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Read tasks + arena state + lease/queue ids from SQLite **read-only**."""
    con = _ro_connect(db_path)
    try:
        return _snapshot_from_conn(
            con, db_path=str(db_path), arena_state=arena_state, captured_at=captured_at)
    finally:
        with contextlib.suppress(Exception):
            con.close()


# --------------------------------------------------------------------------- #
# pure analysis / plan
# --------------------------------------------------------------------------- #
def _derive(
    code: str,
    *,
    challenge: Mapping[str, Any] | None,
    item: Mapping[str, Any] | None,
    group: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Derive the final status for one platform code and pick the canonical task."""
    completed = platform_completed(challenge)
    item_status = _norm(item.get("status")) if item else ""
    watch = _norm(item.get("watch_exit")) if item else ""
    statuses = [_norm(t.get("status")) for t in group]
    reasons = {_norm(t.get("terminal_reason")) for t in group}
    done_tasks = [t for t in group if _norm(t.get("status")) == "done"]
    solved_local = item_status == "solved" or bool(done_tasks)
    unhealthy = (
        item_status == "target_unhealthy"
        or watch in UNHEALTHY_REASONS
        or bool(reasons & UNHEALTHY_REASONS)
    )
    window = (
        item_status == "timed_out"
        or bool(set(statuses) & {"timed_out", "interrupted"})
        or bool(reasons & WINDOW_END_REASONS)
    )

    conflict = ""
    if completed is False and solved_local:
        # Platform says "not completed" while local state says solved.  Never
        # silently downgrade a solved item / done task; flag for review instead.
        conflict = "platform_not_completed_but_local_solved"
        final = "solved"
    elif completed is True or solved_local:
        final = "solved"
    elif unhealthy:
        final = "target_unhealthy"
    elif window:
        final = "timed_out"
    else:
        final = "not_run"

    # Canonical task: arena-referenced task first, then a done task for solved
    # codes, else the oldest task (matches recovery._choose_canonical's intent).
    by_id = {str(t.get("id") or ""): t for t in group}
    preferred = str(item.get("task_id") or "") if item else ""
    if preferred and preferred in by_id:
        canonical = by_id[preferred]
    elif final == "solved" and done_tasks:
        canonical = sorted(done_tasks, key=_created_key)[0]
    elif group:
        canonical = sorted(group, key=_created_key)[0]
    else:
        canonical = None
    return {
        "code": code,
        "platform_completed": completed,
        "item_status": item_status,
        "task_statuses": statuses,
        "final_status": final,
        "canonical_task_id": str(canonical.get("id") or "") if canonical else "",
        "conflict": conflict,
        "unhealthy": unhealthy,
        "window": window,
    }


def _analyze(
    snapshot: Mapping[str, Any],
    *,
    platform_challenges: Any = None,
    platform_source: str = "",
    now: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Core pure analysis.  Returns ``(report, apply_plan)``."""
    ts = _now_iso(now)
    warnings: list[str] = list(snapshot.get("warnings") or [])
    tasks = [
        dict(t) for t in (snapshot.get("tasks") or [])
        if isinstance(t, Mapping) and t.get("id")
    ]
    state_raw = snapshot.get("arena_state")
    state: dict[str, Any] | None = (
        copy.deepcopy(dict(state_raw)) if isinstance(state_raw, Mapping) else None
    )
    active_leases = {str(x) for x in (snapshot.get("active_lease_task_ids") or [])}
    queued = {str(x) for x in (snapshot.get("queued_task_ids") or [])}

    # ---- platform truth --------------------------------------------------- #
    explicit_platform = platform_challenges is not None
    if platform_challenges is None and snapshot.get("platform_challenges") is not None:
        platform_challenges = snapshot.get("platform_challenges")
        explicit_platform = True
    challenges: list[dict[str, Any]]
    if explicit_platform:
        challenges, p_warnings = normalize_platform_challenges(platform_challenges)
        warnings.extend(p_warnings)
        source = platform_source or "snapshot"
        if not challenges:
            warnings.append("platform challenge list is empty")
    else:
        challenges = []
        seen: set[str] = set()
        state_codes = state.get("codes") if isinstance(state, Mapping) else None
        if isinstance(state_codes, list) and state_codes:
            for entry in state_codes:
                if isinstance(entry, Mapping):
                    raw_code = entry.get("unique_code") or entry.get("code") or ""
                else:
                    raw_code = entry
                code = code_of(raw_code) or str(raw_code or "").strip()
                if not code or code in seen:
                    continue
                seen.add(code)
                challenges.append({"code": code, "is_completed": None})
            source = "arena_state.codes"
            warnings.append(
                "platform completion flags unavailable; final status inferred from "
                "arena item / task evidence (platform codes from bench.tsec.state.codes)")
        else:
            observed: list[str] = []
            if isinstance(state, Mapping) and isinstance(state.get("items"), Mapping):
                observed.extend(
                    code_of(k) or str(k) for k in state["items"].keys() if str(k or "").strip())
            for t in tasks:
                c = code_of(t)
                if c:
                    observed.append(c)
            for code in observed:
                if code and code not in seen:
                    seen.add(code)
                    challenges.append({"code": code, "is_completed": None})
            source = "observed_codes"
            warnings.append("no platform challenge list and no arena state codes; "
                            "falling back to observed item/task codes")

    platform_codes: list[str] = []
    challenge_by_code: dict[str, dict[str, Any]] = {}
    for ch in challenges:
        code = str(ch.get("code") or "")
        if not code or code in challenge_by_code:
            continue
        platform_codes.append(code)
        challenge_by_code[code] = ch
    platform_set = set(platform_codes)
    completions = {c: platform_completed(challenge_by_code[c]) for c in platform_codes}
    completion_known = any(v is not None for v in completions.values())
    if platform_codes and not completion_known and explicit_platform:
        warnings.append(
            "platform challenge snapshot has no completion flags; final status inferred "
            "from arena item / task evidence")
    if platform_codes and not completion_known and not explicit_platform:
        pass  # already warned above
    total_score_from_platform = (
        sum(_as_int(challenge_by_code[c].get("total_score")) for c in platform_codes)
        if platform_codes and all(challenge_by_code[c].get("total_score") is not None
                                  for c in platform_codes) else None
    )

    # ---- arena items ------------------------------------------------------ #
    items: dict[str, dict[str, Any]] = {}
    item_key_issues: list[dict[str, Any]] = []
    raw_items = state.get("items") if isinstance(state, Mapping) else None
    if isinstance(raw_items, Mapping):
        for key, val in raw_items.items():
            if not isinstance(val, Mapping):
                item_key_issues.append({"key": str(key), "issue": "not_object"})
                continue
            computed = code_of(key) or str(key or "").strip()
            if not computed:
                computed = code_of(val)
            if not computed:
                item_key_issues.append({"key": str(key), "issue": "no_code"})
                continue
            if computed in items:
                item_key_issues.append({"key": str(key), "issue": "duplicate_code"})
                continue
            items[computed] = copy.deepcopy(dict(val))
    elif isinstance(raw_items, list):
        for val in raw_items:
            if not isinstance(val, Mapping):
                continue
            computed = code_of(val) or code_of(val.get("code") or "") or code_of(val.get("unique_code") or "")
            if not computed:
                continue
            if computed in items:
                item_key_issues.append({"key": computed, "issue": "duplicate_code"})
                continue
            items[computed] = copy.deepcopy(dict(val))
    elif raw_items is not None:
        warnings.append("arena state items is neither an object nor a list; ignored")

    # ---- tasks ------------------------------------------------------------ #
    bench_tasks: list[tuple[str, dict[str, Any]]] = []
    non_bench = 0
    malformed_bench: list[dict[str, Any]] = []
    for task in tasks:
        code = code_of(task)
        if not code:
            if _is_bench_task(task):
                malformed_bench.append(task)
            else:
                non_bench += 1
            continue
        bench_tasks.append((code, task))
    tasks_by_id = {str(t.get("id") or ""): t for t in tasks}
    tasks_by_code: dict[str, list[dict[str, Any]]] = {}
    for code, task in bench_tasks:
        tasks_by_code.setdefault(code, []).append(task)
    for group in tasks_by_code.values():
        group.sort(key=_created_key)

    # ---- derive final status per platform code ---------------------------- #
    per_code: dict[str, dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []
    for code in platform_codes:
        d = _derive(code, challenge=challenge_by_code.get(code), item=items.get(code),
                    group=tasks_by_code.get(code, []))
        per_code[code] = d
        if d["conflict"]:
            conflicts.append({
                "code": code,
                "kind": d["conflict"],
                "platform_completed": False,
                "item_status": d["item_status"],
                "task_statuses": d["task_statuses"],
                "final_status": d["final_status"],
                "message": "platform says not completed but local solved evidence exists; "
                           "left untouched for operator review",
            })

    # ---- drift classification -------------------------------------------- #
    missing_codes = [c for c in platform_codes if c not in items]
    extra_codes = sorted(c for c in items if c not in platform_set)
    dangling: list[dict[str, Any]] = []
    for code, item in items.items():
        tid = str(item.get("task_id") or "")
        if not tid:
            continue
        if tid not in tasks_by_id:
            dangling.append({"code": code, "task_id": tid, "reason": "task_missing"})
        else:
            owner_code = code_of(tasks_by_id[tid]) or ""
            if owner_code != code:
                dangling.append({"code": code, "task_id": tid,
                                 "reason": "task_code_mismatch", "task_code": owner_code})

    # canonical ids per platform code (used for duplicate detection)
    canonical_ids = {c: per_code[c]["canonical_task_id"] for c in platform_codes}
    duplicate_tasks: list[dict[str, Any]] = []
    duplicate_active: list[dict[str, Any]] = []
    for code in platform_codes:
        group = tasks_by_code.get(code, [])
        canon = canonical_ids.get(code, "")
        for t in group:
            tid = str(t.get("id") or "")
            if canon and tid == canon:
                continue
            entry = {
                "task_id": tid,
                "code": code,
                "status": _norm(t.get("status")),
                "terminal_reason": str(t.get("terminal_reason") or ""),
                "active": _norm(t.get("status")) in ACTIVE_TASK_STATUSES,
            }
            duplicate_tasks.append(entry)
            if entry["active"]:
                duplicate_active.append(entry)

    # tasks not belonging to any platform code: only *active* ones are orphans
    # that finalization must close; terminal rows are historical and stay as-is.
    unmanaged_tasks: list[dict[str, Any]] = []
    orphan_tasks: list[dict[str, Any]] = []
    for code, group in sorted(tasks_by_code.items()):
        if code in platform_set:
            continue
        for t in group:
            entry = {
                "task_id": str(t.get("id") or ""),
                "code": code,
                "status": _norm(t.get("status")),
                "terminal_reason": str(t.get("terminal_reason") or ""),
                "reason": "code_not_in_platform",
                "active": _norm(t.get("status")) in ACTIVE_TASK_STATUSES,
            }
            unmanaged_tasks.append(entry)
            if entry["active"]:
                orphan_tasks.append(entry)
    for t in malformed_bench:
        entry = {
            "task_id": str(t.get("id") or ""),
            "code": "",
            "status": _norm(t.get("status")),
            "terminal_reason": str(t.get("terminal_reason") or ""),
            "reason": "unparseable_bench_code",
            "active": _norm(t.get("status")) in ACTIVE_TASK_STATUSES,
        }
        unmanaged_tasks.append(entry)
        if entry["active"]:
            orphan_tasks.append(entry)
    for entry in duplicate_active:
        item = dict(entry)
        item["reason"] = "duplicate_task_for_code"
        orphan_tasks.append(item)
    orphan_tasks.sort(key=lambda x: (x.get("code") or "", x.get("task_id") or ""))

    # ---- plan ------------------------------------------------------------- #
    new_state: dict[str, Any] | None = copy.deepcopy(state) if state is not None else None
    new_items: dict[str, dict[str, Any]] = copy.deepcopy(items)
    task_updates: dict[str, dict[str, Any]] = {}
    lease_releases: set[str] = set()
    queue_removals: set[str] = set()
    actions: list[dict[str, Any]] = []
    changes: dict[str, Any] = {
        "arena_items_added": [],
        "arena_items_updated": [],
        "arena_items_removed": [],
        "tasks_updated": [],
        "leases_released": [],
        "queue_removed": [],
        "state_updated": False,
        "state_codes_updated": False,
        "final_metadata_updated": False,
    }
    item_updates_detail: dict[str, dict[str, Any]] = {}

    def _plan_task(tid: str, code: str, new_status: str, reason: str | None,
                   *, why: str, is_orphan: bool = False) -> None:
        old = tasks_by_id.get(tid) or {}
        old_status = _norm(old.get("status"))
        old_reason = str(old.get("terminal_reason") or "")
        update: dict[str, Any] = {"status": new_status, "updated_at": ts}
        if reason is not None:
            update["terminal_reason"] = reason
        if new_status in {"done", "stopped", "timed_out", "interrupted", "failed", "cancelled"}:
            update["finished_at"] = str(old.get("finished_at") or ts)
        task_updates[tid] = update
        entry = {
            "task_id": tid,
            "code": code,
            "from_status": old_status,
            "to_status": new_status,
            "from_reason": old_reason,
            "to_reason": reason if reason is not None else old_reason,
            "reason": why,
            "orphan": is_orphan,
        }
        changes["tasks_updated"].append(entry)
        actions.append({"kind": "task_update", **entry})
        if tid in active_leases:
            lease_releases.add(tid)
            changes["leases_released"].append(tid)
            actions.append({"kind": "lease_release", "task_id": tid, "code": code})
        if tid in queued:
            queue_removals.add(tid)
            changes["queue_removed"].append(tid)
            actions.append({"kind": "queue_remove", "task_id": tid, "code": code})

    if new_state is not None:
        # 1) preserve-and-remove arena items for codes not in the platform list
        orphan_items: dict[str, Any] = {}
        if isinstance(new_state.get("reconciled_orphan_items"), Mapping):
            orphan_items.update(dict(new_state["reconciled_orphan_items"]))
        for code in extra_codes:
            removed = new_items.pop(code, None)
            if removed is None:
                continue
            archived = dict(removed)
            archived.setdefault("code", code)
            archived["reconciled_at"] = ts
            archived["reconciled_reason"] = "item code not in platform challenge list"
            orphan_items.setdefault(code, archived)
            changes["arena_items_removed"].append(code)
            actions.append({"kind": "arena_item_remove", "code": code,
                            "from_status": _norm(removed.get("status")),
                            "reason": "item code not in platform challenge list"})
        if changes["arena_items_removed"]:
            new_state["reconciled_orphan_items"] = orphan_items

        # 2) per-code item + task reconciliation
        for code in platform_codes:
            d = per_code[code]
            final = d["final_status"]
            conflict = bool(d["conflict"])
            canonical = d["canonical_task_id"]
            existing = new_items.get(code)
            ch = challenge_by_code.get(code) or {}

            if existing is None:
                # Create the missing arena item from platform + task evidence.
                # Awarded score: prefer the platform's per-challenge score; a
                # solved missing item with no recorded score stays at 0 (never
                # inflate it from total_score — see the e1-02 score anomaly).
                awarded = _int_or_none(ch.get("score")) if final == "solved" else 0
                new_item: dict[str, Any] = {
                    "code": code,
                    "status": final,
                    "task_id": canonical,
                    "submitted": [],
                    "score": _as_int(awarded),
                    "total_score": _as_int(ch.get("total_score")) if ch.get("total_score") is not None else 0,
                    "flag_count": _as_int(ch.get("flag_count"), 1) if ch.get("flag_count") is not None else 1,
                    "error": (
                        "final reconcile: platform challenge has no arena item; both "
                        "item and task ledger were reconciled"
                        if canonical else
                        "final reconcile: platform challenge was not executed in this round"
                    ),
                    "updated_at": ts,
                    "reconciled_at": ts,
                    "source": "final_reconcile",
                }
                for key in ("difficulty", "description"):
                    if ch.get(key):
                        new_item[key] = ch[key]
                new_items[code] = new_item
                changes["arena_items_added"].append(code)
                actions.append({
                    "kind": "arena_item_add",
                    "code": code,
                    "to_status": final,
                    "task_id": canonical,
                    "reason": "platform code has no arena item",
                })
            else:
                item = copy.deepcopy(existing)
                desired_task = canonical
                old_task = str(item.get("task_id") or "")
                old_status = _norm(item.get("status"))
                changed_fields: dict[str, Any] = {}
                if str(item.get("code") or "") != code:
                    item["code"] = code
                    changed_fields["code"] = {"from": str(existing.get("code") or ""), "to": code}
                if old_task != desired_task:
                    item["task_id"] = desired_task
                    changed_fields["task_id"] = {"from": old_task, "to": desired_task}
                if not conflict and old_status != final:
                    item["status"] = final
                    changed_fields["status"] = {"from": old_status, "to": final}
                if changed_fields:
                    item["updated_at"] = ts
                    item["reconciled_at"] = ts
                    new_items[code] = item
                    detail = {"code": code, "fields": changed_fields}
                    item_updates_detail[code] = detail
                    changes["arena_items_updated"].append(detail)
                    actions.append({
                        "kind": "arena_item_update",
                        "code": code,
                        "fields": changed_fields,
                        "reason": "arena item disagrees with platform/task ledger",
                    })

            # ---- task actions for this code (never touch conflicted codes) --
            if conflict:
                continue
            for t in tasks_by_code.get(code, []):
                tid = str(t.get("id") or "")
                st = _norm(t.get("status"))
                reason = str(t.get("terminal_reason") or "")
                is_duplicate = bool(canonical and tid != canonical)
                if is_duplicate:
                    # Active duplicates are closed below with the other orphans.
                    continue
                if st in ACTIVE_TASK_STATUSES:
                    if final == "solved":
                        _plan_task(tid, code, "done", "platform_completed",
                                   why="final status solved: close running task as done")
                    elif final == "target_unhealthy":
                        _plan_task(tid, code, "stopped", "target_unhealthy",
                                   why="final status target_unhealthy: close running task")
                    elif final == "timed_out":
                        _plan_task(tid, code, "timed_out", "final_reconcile_window_end",
                                   why="final status timed_out: close running task")
                    else:
                        _plan_task(tid, code, "stopped", "final_reconcile_not_run",
                                   why="final status not_run: close running task")
                elif final == "solved" and st != "done":
                    # Platform/item truth says solved while the task ended otherwise:
                    # upgrade the task to done (never downgrade a done task).
                    new_reason = reason if reason in SOLVED_TERMINAL_REASONS else "platform_completed"
                    _plan_task(tid, code, "done", new_reason,
                               why="final status solved: align task status to done")
                # terminal non-done tasks for not_run/timed_out/target_unhealthy are
                # kept as historical facts; the final item is the summary status.

        # 3) close active orphan / duplicate tasks (codes outside the platform or
        #    active duplicates for a platform code)
        orphan_ids = {e["task_id"] for e in orphan_tasks}
        for t in bench_tasks:
            _, task = t
            tid = str(task.get("id") or "")
            if tid not in orphan_ids:
                continue
            if _norm(task.get("status")) not in ACTIVE_TASK_STATUSES:
                continue
            code = code_of(task)
            reason = "final_reconcile_duplicate" if code in platform_set else "final_reconcile_orphan"
            _plan_task(tid, code, "stopped", reason,
                       why="active task is not represented by the final platform ledger",
                       is_orphan=True)
        for task in malformed_bench:
            tid = str(task.get("id") or "")
            if tid not in orphan_ids or _norm(task.get("status")) not in ACTIVE_TASK_STATUSES:
                continue
            _plan_task(tid, "", "stopped", "final_reconcile_orphan",
                       why="active bench task has no parseable challenge code", is_orphan=True)

        # stale leases / queue rows on already-terminal tasks
        for tid in sorted(active_leases):
            if tid in lease_releases:
                continue
            task = tasks_by_id.get(tid)
            if task is None:
                stale = True
            else:
                stale = (
                    _is_bench_task(task)
                    and _norm(task.get("status")) not in ACTIVE_TASK_STATUSES
                )
            if stale:
                lease_releases.add(tid)
                changes["leases_released"].append(tid)
                actions.append({"kind": "lease_release", "task_id": tid,
                                "code": code_of(task) if task else "",
                                "reason": "stale active lease on terminal task"})
        for tid in sorted(queued):
            if tid in queue_removals:
                continue
            task = tasks_by_id.get(tid)
            code = code_of(task) if task else ""
            stale = task is None or (
                _is_bench_task(task)
                and (_norm(task.get("status")) not in ACTIVE_TASK_STATUSES
                     or code not in platform_set)
            )
            if stale:
                queue_removals.add(tid)
                changes["queue_removed"].append(tid)
                actions.append({"kind": "queue_remove", "task_id": tid, "code": code,
                                "reason": "stale queue row for final ledger"})
        for tid in sorted(lease_releases):
            if tid not in changes["leases_released"]:
                changes["leases_released"].append(tid)
        for tid in sorted(queue_removals):
            if tid not in changes["queue_removed"]:
                changes["queue_removed"].append(tid)

        # 4) state-level fields
        if list(new_state.get("codes") or []) != platform_codes:
            new_state["codes"] = list(platform_codes)
            changes["state_codes_updated"] = True
            actions.append({"kind": "state_update", "what": "codes",
                            "from": len(new_state.get("codes") or []),
                            "to": len(platform_codes),
                            "reason": "platform challenge list is the authoritative universe"})
        order = new_state.get("order")
        if isinstance(order, list):
            filtered = [c for c in order if str(c) in platform_set]
            if filtered != order:
                new_state["order"] = filtered
                actions.append({"kind": "state_update", "what": "order",
                                "reason": "drop codes not in platform challenge list"})
        if new_state.get("running") is True:
            new_state["running"] = False
            new_state["queue_len"] = 0
            if not new_state.get("finished_at"):
                new_state["finished_at"] = ts
            if not new_state.get("stop_reason"):
                new_state["stop_reason"] = "final_reconcile"
            actions.append({"kind": "state_update", "what": "running",
                            "reason": "finalization closes the arena job flag"})
        new_state["items"] = new_items

    # ---- counts ----------------------------------------------------------- #
    final_counts = Counter(per_code[c]["final_status"] for c in platform_codes)
    tried_codes = [c for c in platform_codes if tasks_by_code.get(c)]
    not_attempted = len(platform_codes) - len(tried_codes)
    score_total: int | None = None
    expected_score = state.get("expected_score") if isinstance(state, Mapping) else None
    if expected_score is not None:
        score_total = _as_int(expected_score)
    elif total_score_from_platform is not None:
        score_total = total_score_from_platform
    elif items:
        score_total = sum(_as_int(v.get("total_score")) for v in items.values())

    score = 0
    score_anomalies: list[dict[str, Any]] = []
    for code in platform_codes:
        if per_code[code]["final_status"] != "solved":
            continue
        ch = challenge_by_code.get(code) or {}
        item = items.get(code) or {}
        awarded = _int_or_none(ch.get("score"))
        if awarded is None:
            awarded = _int_or_none(item.get("score"))
        if awarded is None and ch.get("is_completed") is True:
            awarded = _int_or_none(ch.get("total_score"))
        awarded = 0 if awarded is None else awarded
        score += awarded
        total = _int_or_none(ch.get("total_score"))
        if total is None:
            total = _int_or_none(item.get("total_score"))
        correct = _int_or_none(ch.get("correct_flag_count"))
        if correct is None:
            correct = _int_or_none(item.get("correct_flags"))
        flags = _int_or_none(ch.get("flag_count"))
        if flags is None:
            flags = _int_or_none(item.get("total_flags"))
        full = correct is not None and flags is not None and flags > 0 and correct >= flags
        if total and awarded < total and (full or flags is None or correct is None):
            score_anomalies.append({
                "code": code,
                "awarded_score": awarded,
                "total_score": total,
                "correct_flags": correct,
                "total_flags": flags,
                "message": "challenge is solved with full flags but the recorded awarded "
                           "score is below total_score; verify against the platform score",
            })

    counts = {
        "platform": len(platform_codes),
        "arena_items_before": len(items),
        "arena_items_after": len(new_items) if new_state is not None else None,
        "tasks": len(tasks),
        "bench_tasks": len(bench_tasks),
        "solved": final_counts.get("solved", 0),
        "not_run": final_counts.get("not_run", 0),
        "target_unhealthy": final_counts.get("target_unhealthy", 0),
        "timed_out": final_counts.get("timed_out", 0),
        "tried": len(tried_codes),
        "tried_tasks": len(bench_tasks),
        "attempted_unsolved": max(0, len(tried_codes) - final_counts.get("solved", 0)),
        "not_attempted": not_attempted,
        "unstarted_not_run": sum(
            1 for c in platform_codes
            if per_code[c]["final_status"] == "not_run" and not tasks_by_code.get(c)),
        "infra_failures": final_counts.get("target_unhealthy", 0),
        "score": score,
        "score_total": score_total,
        "expected_score": _int_or_none(expected_score),
        "score_anomalies": len(score_anomalies),
        "conflicts": len(conflicts),
        "orphan_tasks": len(orphan_tasks),
        "missing_arena_items": len(missing_codes),
        "extra_arena_items": len(extra_codes),
        "duplicate_tasks": len(duplicate_tasks),
        "dangling_item_task_ids": len(dangling),
    }

    # ---- final metadata (designed to be idempotent) ----------------------- #
    finalized = False
    metadata_current = True
    if new_state is not None:
        old_block = new_state.get("final_reconcile") if isinstance(new_state.get("final_reconcile"), Mapping) else None
        block_at = str((old_block or {}).get("at") or ts)
        desired_block: dict[str, Any] = {
            "version": SCHEMA_VERSION,
            "at": block_at,
            "platform_source": source,
            "platform_count": len(platform_codes),
            "counts": {
                "solved": counts["solved"],
                "not_run": counts["not_run"],
                "target_unhealthy": counts["target_unhealthy"],
                "timed_out": counts["timed_out"],
                "tried": counts["tried"],
                "not_attempted": counts["not_attempted"],
                "infra_failures": counts["infra_failures"],
                "score": counts["score"],
                "score_total": counts["score_total"],
            },
            "ok": not conflicts,
            "conflicts": [{"code": c["code"], "kind": c["kind"]} for c in conflicts],
        }
        if old_block != desired_block:
            new_state["final_reconcile"] = desired_block
            changes["final_metadata_updated"] = True
            metadata_current = False
            actions.append({
                "kind": "state_update", "what": "final_reconcile",
                "reason": "record final ledger metadata",
            })
        finalized = True
        if new_state != state:
            new_state["updated_at"] = ts
            changes["state_updated"] = True

    has_changes = bool(
        task_updates or lease_releases or queue_removals or changes["state_updated"]
        or changes["arena_items_added"] or changes["arena_items_updated"]
        or changes["arena_items_removed"] or changes["state_codes_updated"]
        or changes["final_metadata_updated"]
        or any(a.get("kind") == "state_update" for a in actions)
    )

    # ---- issues / warnings ------------------------------------------------ #
    issues: list[dict[str, Any]] = []
    if state is None:
        issues.append({
            "code": "arena_state_missing",
            "severity": "critical",
            "targets": [],
            "message": "bench.tsec.state is missing; finalization cannot write arena items",
        })
    if missing_codes:
        issues.append({
            "code": "missing_arena_items",
            "severity": "critical",
            "targets": missing_codes,
            "message": f"{len(missing_codes)} platform challenge(s) have no arena item: "
                       f"{', '.join(missing_codes)}",
        })
    if extra_codes:
        issues.append({
            "code": "extra_arena_items",
            "severity": "critical",
            "targets": extra_codes,
            "message": f"{len(extra_codes)} arena item(s) are not in the platform challenge list: "
                       f"{', '.join(extra_codes)}",
        })
    if dangling:
        issues.append({
            "code": "dangling_item_task_ids",
            "severity": "warning",
            "targets": [d["code"] for d in dangling],
            "message": f"{len(dangling)} arena item(s) reference a missing/mismatched task",
        })
    if orphan_tasks:
        issues.append({
            "code": "orphan_tasks",
            "severity": "critical",
            "targets": [e["task_id"] for e in orphan_tasks],
            "message": f"{len(orphan_tasks)} active task(s) are not represented by the platform ledger",
        })
    if conflicts:
        issues.append({
            "code": "ledger_conflicts",
            "severity": "critical",
            "targets": [c["code"] for c in conflicts],
            "message": f"{len(conflicts)} code(s) have a platform/local solved disagreement; "
                       "left for operator review",
        })
    if item_key_issues:
        warnings.append(f"arena item key issues: {item_key_issues}")
    if score_anomalies:
        warnings.append(
            "solved score anomalies: " + ", ".join(a["code"] for a in score_anomalies))
    if unmanaged_tasks:
        active_n = sum(1 for e in unmanaged_tasks if e["active"])
        warnings.append(
            f"{len(unmanaged_tasks)} historical/unmanaged bench task(s) exist outside the "
            f"platform list ({active_n} active); terminal rows are preserved as history")
    if duplicate_tasks:
        warnings.append(f"{len(duplicate_tasks)} duplicate task row(s) for platform codes")
    running_tasks = [
        str(t.get("id") or "") for _code, t in bench_tasks
        if _norm(t.get("status")) in ACTIVE_TASK_STATUSES
        and str(t.get("id") or "") not in task_updates
    ]
    if running_tasks:
        issues.append({
            "code": "running_tasks_at_finalize",
            "severity": "critical",
            "targets": sorted(running_tasks),
            "message": f"{len(running_tasks)} task(s) are still active after the plan; "
                       "they are either conflicted or unlinked",
        })
    # de-dup warnings preserving order
    warnings = list(dict.fromkeys(warnings))

    ledger_ok = not issues
    ok = ledger_ok and not has_changes
    summary = {
        "ok": ok,
        "ledger_ok": ledger_ok,
        "finalized": finalized and metadata_current and not has_changes,
        "conflicts": len(conflicts),
        "warnings": len(warnings),
        "issues": len(issues),
        "pending_actions": len(actions),
        "changes": has_changes,
        "platform_source": source,
        "platform_completion_known": completion_known,
    }

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": LEDGER_KIND,
        "mode": "audit",
        "ok": ok,
        "read_only": True,
        "generated_at": ts,
        "inputs": {
            "db_path": str(snapshot.get("db_path") or ""),
            "captured_at": snapshot.get("captured_at"),
            "task_rows": len(tasks),
            "non_bench_tasks": non_bench,
            "arena_state_present": state is not None,
            "active_lease_task_ids": sorted(active_leases),
            "queued_task_ids": sorted(queued),
            "warnings": list(snapshot.get("warnings") or []),
        },
        "platform": {
            "source": source,
            "count": len(platform_codes),
            "completion_known": completion_known,
            "completed": sum(1 for c in platform_codes if completions[c] is True),
            "codes": platform_codes,
        },
        "observed": {
            "arena_items": len(items),
            "arena_item_status_counts": dict(sorted(Counter(
                _norm(v.get("status")) or "unknown" for v in items.values()).items())),
            "tasks": len(tasks),
            "task_status_counts": dict(sorted(Counter(
                _norm(t.get("status")) or "unknown" for t in tasks).items())),
            "bench_tasks": len(bench_tasks),
        },
        "counts": counts,
        "final_status_by_code": {
            c: {
                "status": per_code[c]["final_status"],
                "task_id": per_code[c]["canonical_task_id"],
                "item_status": per_code[c]["item_status"],
                "task_statuses": per_code[c]["task_statuses"],
                "conflict": per_code[c]["conflict"] or None,
            }
            for c in platform_codes
        },
        "drift": {
            "missing_arena_items": missing_codes,
            "extra_arena_items": extra_codes,
            "dangling_item_task_ids": dangling,
            "orphan_tasks": orphan_tasks,
            "duplicate_tasks": duplicate_tasks,
            "unmanaged_tasks": unmanaged_tasks,
            "status_mismatches": changes["arena_items_updated"],
            "tasks_updated": changes["tasks_updated"],
            "leases_released": changes["leases_released"],
            "queue_removed": changes["queue_removed"],
            "state_codes_updated": changes["state_codes_updated"],
        },
        "conflicts": conflicts,
        "score_anomalies": score_anomalies,
        "warnings": warnings,
        "issues": issues,
        "actions": actions,
        "changes": changes,
        "summary": summary,
    }
    plan = {
        "state": new_state,
        "state_changed": bool(changes["state_updated"]),
        "task_updates": task_updates,
        "lease_releases": sorted(lease_releases),
        "queue_removals": sorted(queue_removals),
        "has_changes": has_changes,
        "changes": changes,
    }
    return report, plan


# --------------------------------------------------------------------------- #
# public read-only audit
# --------------------------------------------------------------------------- #
def build_report(
    db_path: str | os.PathLike[str] | None = None,
    *,
    snapshot: Mapping[str, Any] | None = None,
    platform_challenges: Any = None,
    platform_file: str | os.PathLike[str] | None = None,
    platform_source: str = "",
    arena_state: Mapping[str, Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Read-only final-ledger audit (never opens a writable SQLite handle)."""
    source = platform_source
    if platform_file is not None and platform_challenges is None:
        platform_challenges, p_warnings = load_platform_file(platform_file)
        source = source or "platform_file"
    else:
        p_warnings = []
    if snapshot is None:
        if db_path is None:
            raise ReconcileError("db_path or snapshot is required")
        snapshot = load_snapshot(db_path, arena_state=arena_state)
    report, _plan = _analyze(
        snapshot, platform_challenges=platform_challenges,
        platform_source=source, now=now)
    if p_warnings:
        report["warnings"] = list(dict.fromkeys([*p_warnings, *report["warnings"]]))
    report["mode"] = "audit"
    report["read_only"] = True
    return report


# --------------------------------------------------------------------------- #
# explicit apply
# --------------------------------------------------------------------------- #
def _backup_db(
    db_path: str | os.PathLike[str],
    *,
    arena_state: Mapping[str, Any] | None = None,
    backup_dir: str | os.PathLike[str] | None = None,
) -> str:
    path = Path(db_path)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    root = Path(backup_dir) if backup_dir else (
        path.parent / f"backup_{stamp}_before_final_reconcile")
    root.mkdir(parents=True, exist_ok=True)
    dst = root / path.name
    src = _ro_connect(path)
    try:
        out = sqlite3.connect(str(dst))
        try:
            src.backup(out)
        finally:
            out.close()
    finally:
        with contextlib.suppress(Exception):
            src.close()
    if arena_state is not None:
        with contextlib.suppress(Exception):
            (root / "arena_state.json").write_text(
                json.dumps(arena_state, ensure_ascii=False, indent=1, default=str),
                encoding="utf-8")
    return str(root)


def _execute_plan(
    con: sqlite3.Connection,
    plan: Mapping[str, Any],
    *,
    now: str,
    now_ts: float,
) -> None:
    """Apply one plan inside the caller's open transaction."""
    for tid, update in plan["task_updates"].items():
        sets = ["status=?", "updated_at=?"]
        args: list[Any] = [update["status"], update["updated_at"]]
        if "terminal_reason" in update:
            sets.append("terminal_reason=?")
            args.append(update["terminal_reason"])
        if "finished_at" in update:
            sets.append("finished_at=?")
            args.append(update["finished_at"])
        args.append(tid)
        con.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id=?", args)

    if plan["lease_releases"] and _table_exists(con, "task_leases"):
        for tid in plan["lease_releases"]:
            con.execute(
                "UPDATE task_leases SET state='released', released_at=?, updated_at=?,"
                " release_reason=? WHERE task_id=? AND state='active'",
                (now_ts, now_ts, "final_reconcile", tid))
    if plan["queue_removals"] and _table_exists(con, "task_queue"):
        for tid in plan["queue_removals"]:
            con.execute("DELETE FROM task_queue WHERE task_id=?", (tid,))

    if plan["state"] is not None and plan["state_changed"]:
        state = plan["state"]
        state["updated_at"] = now
        if _table_exists(con, "settings"):
            con.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES(?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                " updated_at=excluded.updated_at",
                (STATE_KEY, json.dumps(state, ensure_ascii=False, default=str), now))


def apply_reconcile(
    db_path: str | os.PathLike[str],
    *,
    platform_challenges: Any = None,
    platform_file: str | os.PathLike[str] | None = None,
    platform_source: str = "",
    arena_state: Mapping[str, Any] | None = None,
    backup: bool = True,
    backup_dir: str | os.PathLike[str] | None = None,
    force: bool = False,
    now: str | None = None,
) -> dict[str, Any]:
    """Explicitly finalize the ledger (writes arena state + tasks in one transaction).

    Refuses to run while the arena state still says ``running=True`` unless
    ``force=True``.  A verified backup is written before any mutation unless
    ``backup=False``.  Raises :class:`ReconcileError` when the arena state is
    missing or verification fails (the transaction is rolled back).
    """
    ts = _now_iso(now)
    source = platform_source
    if platform_file is not None and platform_challenges is None:
        platform_challenges, _ = load_platform_file(platform_file)
        source = source or "platform_file"

    # Pre-flight guard + backup (read-only).
    pre = load_snapshot(db_path, arena_state=arena_state, captured_at=ts)
    state = pre.get("arena_state")
    if not isinstance(state, Mapping):
        raise ReconcileError(
            "bench.tsec.state (arena state) is missing; refusing to finalize without it")
    if state.get("running") is True and not force:
        raise ReconcileError(
            "arena state still reports running=True; the evaluation window is not closed. "
            "Refusing to mutate the ledger (pass force=True / --force only after it is closed).")
    pre_report, pre_plan = _analyze(
        pre, platform_challenges=platform_challenges, platform_source=source, now=ts)
    if pre_report["platform"]["source"] == "observed_codes":
        raise ReconcileError(
            "no platform challenge list available (bench.tsec.state.codes is missing and no "
            "platform snapshot was supplied); refusing to finalize against an inferred universe. "
            "Pass platform_challenges / --platform-file (or populate state.codes first).")
    if not pre_plan["has_changes"]:
        # Already reconciled: a true no-op (no backup dir, no audit row, no write).
        out = dict(pre_report)
        out["mode"] = "apply"
        out["read_only"] = False
        out["applied"] = {k: ([] if isinstance(v, list) else v)
                          for k, v in pre_report["changes"].items()}
        out["applied_actions"] = []
        out["verified"] = True
        out["backup"] = None
        out["verification"] = {
            "checked": True, "ok": bool(pre_report["ok"]),
            "pending_actions": 0, "conflicts": len(pre_report["conflicts"]),
            "issues": [i["code"] for i in pre_report["issues"]],
        }
        return out
    backup_path: str | None = None
    if backup:
        backup_path = _backup_db(db_path, arena_state=state, backup_dir=backup_dir)

    con = sqlite3.connect(str(db_path), timeout=30)
    con.row_factory = sqlite3.Row
    import time as _time

    now_ts = _time.time()
    try:
        con.execute("BEGIN IMMEDIATE")
        snap = _snapshot_from_conn(
            con, db_path=str(db_path), arena_state=arena_state, captured_at=ts)
        report, plan = _analyze(
            snap, platform_challenges=platform_challenges,
            platform_source=source, now=ts)
        if not plan["has_changes"]:
            con.rollback()
            out = dict(report)
            out["mode"] = "apply"
            out["read_only"] = False
            out["applied"] = {k: ([] if isinstance(v, list) else v)
                              for k, v in report["changes"].items()}
            out["verified"] = True
            out["backup"] = backup_path
            out["verification"] = {
                "checked": True, "ok": bool(report["ok"]),
                "pending_actions": 0, "conflicts": len(report["conflicts"]),
            }
            return out

        _execute_plan(
            con, plan, now=ts, now_ts=now_ts)

        # Verify inside the same transaction (sees the uncommitted writes).
        post_snap = _snapshot_from_conn(
            con, db_path=str(db_path), arena_state=None, captured_at=ts)
        post_report, post_plan = _analyze(
            post_snap, platform_challenges=platform_challenges,
            platform_source=source, now=ts)
        if post_plan["has_changes"] or post_plan["task_updates"]:
            con.rollback()
            raise ReconcileError(
                "post-apply verification still found pending ledger drift; transaction rolled back")
        verified = True
        audit_detail = {
            "at": ts,
            "platform_source": report["platform"]["source"],
            "platform_count": report["platform"]["count"],
            "applied": plan["changes"],
            "counts": post_report["counts"],
            "conflicts": [c["code"] for c in post_report["conflicts"]],
            "verified": verified,
        }
        if _table_exists(con, "audit"):
            con.execute(
                "INSERT INTO audit(ts, actor, action, detail) VALUES(?,?,?,?)",
                (ts, "system", ORIGIN,
                 json.dumps(audit_detail, ensure_ascii=False, default=str)))
        con.commit()

        out = dict(post_report)
        out["mode"] = "apply"
        out["read_only"] = False
        out["applied"] = plan["changes"]
        out["applied_actions"] = report["actions"]
        out["before"] = {
            "observed": report["observed"],
            "drift": report["drift"],
            "issues": report["issues"],
            "actions": report["actions"],
            "counts": report["counts"],
        }
        out["verified"] = verified
        out["backup"] = backup_path
        out["verification"] = {
            "checked": True, "ok": bool(post_report["ok"]),
            "pending_actions": len(post_report["actions"]),
            "conflicts": len(post_report["conflicts"]),
            "issues": [i["code"] for i in post_report["issues"]],
        }
        return out
    except Exception:
        with contextlib.suppress(Exception):
            con.rollback()
        raise
    finally:
        with contextlib.suppress(Exception):
            con.close()


def reconcile(
    db_path: str | os.PathLike[str],
    *,
    apply: bool = False,
    platform_challenges: Any = None,
    platform_file: str | os.PathLike[str] | None = None,
    platform_source: str = "",
    arena_state: Mapping[str, Any] | None = None,
    backup: bool = True,
    backup_dir: str | os.PathLike[str] | None = None,
    force: bool = False,
    now: str | None = None,
) -> dict[str, Any]:
    """Single entry point: ``apply=False`` is the read-only audit, ``apply=True`` writes.

    Same split as the CLI's ``audit`` / ``apply`` subcommands and the recovery
    bridge; no other function mutates the database.
    """
    if apply:
        return apply_reconcile(
            db_path, platform_challenges=platform_challenges,
            platform_file=platform_file, platform_source=platform_source,
            arena_state=arena_state, backup=backup, backup_dir=backup_dir,
            force=force, now=now)
    return build_report(
        db_path, platform_challenges=platform_challenges,
        platform_file=platform_file, platform_source=platform_source,
        arena_state=arena_state, now=now)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.eval_reconcile",
        description=(
            "Final evaluation-ledger reconciliation: platform challenges <-> "
            "bench.tsec.state arena items <-> tasks DB. audit is read-only; "
            "apply is the only mode that writes (one transaction, verified)."
        ),
    )
    parser.add_argument("command", nargs="?", choices=("audit", "apply"), default="audit",
                        help="audit (default, read-only) or apply (explicit finalization)")
    parser.add_argument("--db", default=None, help="path to qsight.db (default: data/qsight.db)")
    parser.add_argument("--data-dir", default=None, help="data dir when --db is omitted")
    parser.add_argument("--platform-file", default=None,
                        help="saved platform /challenges JSON (list or {challenges:[...]})")
    parser.add_argument("--arena-state", default=None,
                        help="JSON file overriding bench.tsec.state (audit/testing only)")
    parser.add_argument("--fetch-platform", action="store_true",
                        help="try live GET /challenges before falling back to state codes")
    parser.add_argument("--from-state", action="store_true",
                        help="use bench.tsec.state.codes as the platform code list")
    parser.add_argument("--report", default=None, help="write the JSON report to this path")
    parser.add_argument("--force", action="store_true",
                        help="apply even when the arena state still says running=True")
    parser.add_argument("--no-backup", action="store_true",
                        help="skip the pre-apply SQLite backup")
    parser.add_argument("--backup-dir", default=None, help="explicit backup directory")
    parser.add_argument("--now", default=None, help="fixed timestamp (tests/reproducibility)")
    return parser


def _default_db_path(data_dir: str | None = None) -> Path:
    if data_dir:
        return Path(data_dir) / "qsight.db"
    env = os.environ.get("QS_DATA_DIR")
    if env:
        return Path(env) / "qsight.db"
    with contextlib.suppress(Exception):
        from qsight.config import Settings

        return Path(Settings().data_dir) / "qsight.db"
    return Path("data") / "qsight.db"


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    db_path = args.db or _default_db_path(args.data_dir)
    try:
        platform_challenges: Any = None
        source = ""
        if args.platform_file:
            platform_challenges, _ = load_platform_file(args.platform_file)
            source = "platform_file"
        elif args.fetch_platform:
            import asyncio

            try:
                platform_challenges = asyncio.run(fetch_platform_challenges())
                source = "live"
            except ReconcileError as exc:
                print(f"eval_reconcile: live platform fetch unavailable: {exc}", file=sys.stderr)
                if args.command == "apply" and not args.from_state:
                    print("eval_reconcile: refusing apply without a platform snapshot; "
                          "pass --platform-file or --from-state", file=sys.stderr)
                    return 2
                print("eval_reconcile: falling back to bench.tsec.state.codes", file=sys.stderr)
                platform_challenges = None
                source = ""
        arena_state = None
        if args.arena_state:
            arena_state = json.loads(Path(args.arena_state).read_text(encoding="utf-8-sig"))
            if not isinstance(arena_state, dict):
                raise ReconcileError("--arena-state JSON must be an object")

        if args.command == "apply":
            report = apply_reconcile(
                db_path, platform_challenges=platform_challenges,
                platform_source=source, arena_state=arena_state,
                backup=not args.no_backup, backup_dir=args.backup_dir,
                force=bool(args.force), now=args.now)
        else:
            report = build_report(
                db_path, platform_challenges=platform_challenges,
                platform_source=source, arena_state=arena_state, now=args.now)
    except ReconcileError as exc:
        print(f"eval_reconcile: error: {exc}", file=sys.stderr)
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"eval_reconcile: error: {exc}", file=sys.stderr)
        return 2

    payload = json.dumps(report, ensure_ascii=False, indent=1, default=str)
    if args.report:
        target = Path(args.report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if report.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    for _stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            _stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
