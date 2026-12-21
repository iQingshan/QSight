"""Evaluation / ops diagnostics (read-only, advisory-only).

This module answers two operational questions for a TSecBench-style evaluation
round, using only what is already persisted (SQLite ``data/qsight.db``, the
arena state stored under the ``bench.tsec.state`` setting, keeper/guard state
files under ``tmp/`` and an optional read-only probe of the running server):

1. **Per-task funnel / behaviour metrics** (``compute_ops_metrics``):
   candidate -> verified -> impact-proven -> flag, time-to-first-fact / finding
   / oracle / verified / impact-proven / flag, repeat & closed direction rates,
   mainline switches, false closures, oracle instability and source-first
   adherence.
   With ``hard_score=True`` (CLI ``--hard-score``) it also attaches an
   acceptance-first block (``compute_acceptance_score``): only accepted flag /
   score / time-to-flag are primary; all candidate/funnel metrics are marked
   informational (docs/344, docs/345).
2. **Consistency audit** (``audit_consistency``): does arena / keeper / guard /
   server agree with the DB running-task count, are there orphan containers or
   duplicate waiting-slot entries, and what is a *safe*, operator-confirmed
   recovery plan?

Design constraints
------------------
* **Pure diagnostics.** No task is stopped, no container is closed, no state
  file is rewritten, no queue entry is created.  ``audit`` only *suggests*
  recovery steps; every step carries ``auto_execute: False`` and
  ``requires_operator_confirmation: True``.
* **Read-only DB access.** The loader opens SQLite with ``mode=ro`` and never
  runs DDL/DML.  Only whitelisted setting keys are read; flag values and
  secrets are never selected or emitted (only counts/statuses).
* **No third-party dependencies.** SQLite, HTTP probe and JSON only.
* **Deterministic.** Metrics/audits are JSON with a SHA-256 ``fingerprint``
  over a canonical payload; task records are processed in task-id order.

Definitions (also embedded in the metrics ``definitions`` block)
-----------------------------------------------------------------
* ``candidates`` = rows in ``findings`` for the task;
  ``verified`` = ``verify_state == "verified"``;
  ``impact_proven`` = ``impact_state == "impact-proven"``;
  ``flags_accepted`` = flag candidates with status ``correct``/``synced``
  (or arena ``correct_flags``, whichever is larger);
  ``flag_achieved`` = accepted flag, arena solved, or terminal reason
  ``goal_achieved``/``goals_proven``.
* ``time_to_first_*_s`` = seconds from ``started_at`` (fallback
  ``created_at``) to the earliest fact node, finding row/node, or *accepted*
  flag candidate (fallback arena ``solved_at``).  ``null`` when absent.
  ``time_to_first_oracle_s`` = earliest oracle_gate / run_oracle activity
  (``activity`` tool rows/markers, oracle ``tool_runs`` or oracle exploration
  nodes); ``time_to_first_verified_s`` / ``time_to_first_impact_proven_s`` =
  earliest timestamp at which a finding became verified / impact-proven
  (findings ``updated_at`` plus explicit verify/impact activity markers).
* ``repeat_intent_rate`` = intent nodes whose ``payload.repeat >= 1`` divided by
  all intent nodes (``repeat`` is incremented by the blackboard when the same
  intent summary is re-submitted).
* ``closed_direction_rate`` = ``closed_directions / (intents +
  closed_directions)`` where ``closed_directions`` is the number of distinct
  active ``task.negative_evidence`` direction keys plus the number of
  ``task.closed_dirs`` entries.
* ``mainline_switches`` = ``len(task.exploit_builder.<task_id>.history)``;
  ``mainline_bound_intent_rate`` = intents whose payload has ``mainline_id`` /
  all intents.
* ``false_closures`` = negative-evidence records with ``closure == "closed"``
  that are later contradicted by a verified finding or an accepted flag
  (explicit reopen reason, or a later verified/flag event without a provably
  different scope).  ``closed_negative_directions`` is the number of closed
  negative-evidence records and ``false_closure_rate`` = false_closures /
  closed_negative_directions.  Legacy ``task.closed_dirs`` entries are counted
  in ``closed_directions`` but carry no closure timestamp, so they are not
  audited as false closures.
* ``oracle_unstable`` = any of: arena ``container_losses >= 2``,
  ``unhealthy_retries >= 2``, arena ``watch_exit`` in
  ``{target_unhealthy, container_lost}``, task ``terminal_reason`` in
  ``{target_unhealthy, container_lost}``, or an arena error containing
  "环境不稳" (the arena's own "environment unstable" marker).
* ``source_first_adherence`` = for tasks where source-first state says
  ``detected.needed`` (or ``strong``): ``adhered`` when at least one source
  observation/proof ref was recorded, otherwise ``not_adhered``; tasks that
  were not detected as needing it are ``not_needed``; missing state is
  ``no_state``.  The overall rate is adhered / needed.

CLI
---
::

    python -m qsight.core.eval_ops metrics [--db PATH] [--tmp-dir DIR]
    python -m qsight.core.eval_ops audit   [--db PATH] [--tmp-dir DIR]
        [--server-url http://127.0.0.1:8787] [--server-status snapshot.json]
        [--no-pid-check] [--report out.json] [--allow-issues]
    python -m qsight.core.eval_ops report  [...]      # metrics + audit
    python -m qsight.core.eval_ops snapshot [...]     # raw collected snapshot

``audit`` and ``report`` exit ``1`` when an inconsistency is found (unless
``--allow-issues``), ``0`` when clean, and ``2`` on input errors.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import sqlite3
import subprocess
import sys
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qsight.core import state_keys as _sk

__all__ = [
    "SCHEMA_VERSION",
    "METRICS_KIND",
    "ACCEPTANCE_KIND",
    "AUDIT_KIND",
    "REPORT_KIND",
    "OpsDiagnosticsError",
    "default_db_path",
    "default_tmp_dir",
    "load_ops_snapshot",
    "compute_ops_metrics",
    "compute_per_task_metrics",
    "compute_acceptance_score",
    "acceptance_metric_roles",
    "audit_consistency",
    "probe_server",
    "probe_pid_alive",
    "canonical_json",
    "report_to_json",
    "main",
]

SCHEMA_VERSION = 1
METRICS_KIND = "qsight.eval_ops.metrics"
ACCEPTANCE_KIND = "qsight.eval_ops.acceptance"
AUDIT_KIND = "qsight.eval_ops.audit"
REPORT_KIND = "qsight.eval_ops.report"
SNAPSHOT_KIND = "qsight.eval_ops.snapshot"

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Flag candidate statuses that mean "the platform accepted this flag".
ACCEPTED_FLAG_STATUSES = frozenset({"correct", "synced", "accepted", "already_correct"})
REJECTED_FLAG_STATUSES = frozenset({"rejected", "invalid", "wrong", "incorrect"})
PICKED_FLAG_STATUSES = frozenset({"picked", "pending", "submitted", "candidate"})

#: Hard acceptance scoring (docs/344/345): only the platform-accepted outcome is
#: primary.  Candidate/funnel metrics stay available but are labelled informational.
ACCEPTANCE_PRIMARY_FIELDS: tuple[str, ...] = (
    "accepted", "flags_accepted", "expected_flags", "score", "time_to_flag_s",
)
ACCEPTANCE_INFORMATIONAL_FIELDS: tuple[str, ...] = (
    "status", "terminal_reason", "declared_flag_achieved", "flag_candidates",
    "flags_rejected", "flags_picked", "candidates", "verified", "impact_proven",
    "retracted", "verified_rate", "impact_proven_rate", "impact_proven_given_verified",
    "intents", "repeat_intent_rate", "oracle_events", "mainline_switches",
    "false_closure_rate", "source_first_adherence", "wall_seconds", "token_used",
)

#: Arena item statuses that are considered active (in flight).
ACTIVE_ARENA_STATUSES = frozenset({"running", "starting"})
WAITING_STATUS = "waiting_slot"
TERMINAL_TASK_STATUSES = frozenset({"done", "stopped", "failed", "cancelled", "canceled",
                                    "error", "timed_out", "interrupted"})
SOLVED_TERMINAL_REASONS = frozenset({"goal_achieved", "goals_proven"})
UNSTABLE_TERMINAL_REASONS = frozenset({"target_unhealthy", "container_lost"})
UNSTABLE_WATCH_EXITS = frozenset({"target_unhealthy", "container_lost"})
#: Arena item statuses that mean "this item no longer needs a container".
RELEASE_CANDIDATE_ARENA_STATUSES = frozenset({"solved", "failed", "target_unhealthy"})
#: Settings keys we are allowed to read (never credentials / proof / hosts).
SETTINGS_ALLOW_PREFIXES = (
    "task.exploit_builder.",
    "task.source_first.",
    "task.negative_evidence.",
    "task.closed_dirs.",
    "task.bench_flags.",
)
#: Oracle gate / run_oracle activity: tool names, marker text and node kinds.
ORACLE_ACTIVITY_TOOLS = frozenset({"run_oracle", "oracle_gate", "oracle_auto", "oracle_lab"})
ORACLE_ACTIVITY_MARKERS = ("[oracle lab]", "[oracle auto]")
ORACLE_NODE_KINDS = frozenset({"oracle", "oracle_gate", "oracle_auto", "oracle_lab", "run_oracle"})
#: Negative-evidence closure levels that mean "direction closed".
CLOSED_NEGATIVE_CLOSURE = "closed"
#: ``invalidation_reason`` markers that explicitly say the closure was contradicted.
CONTRADICTION_REASON_MARKERS = (
    "verified",
    "impact-proven",
    "impact_proven",
    "contradict",
    "confirmed",
    "reopen",
    "false closure",
    "翻案",
    "证实",
    "命中",
)
ARENA_SETTING_KEY = "bench.tsec.state"

_ROUND_TOLERANCE_S = 300.0
_MAX_RECOVERY_TARGETS = 12


class OpsDiagnosticsError(ValueError):
    """Invalid / unreadable input for evaluation-ops diagnostics."""


# ---------------------------------------------------------------------------
# small helpers


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_ts(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime (or None)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            text = str(value).strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
        except (TypeError, ValueError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_or_none(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat() if dt is not None else None


def _seconds_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return round((end - start).total_seconds(), 3)


def _rate(num: float, den: float) -> float:
    return float(num) / float(den) if den else 0.0


def _round(value: float | int | None, digits: int = 6) -> float | int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    return round(float(value), digits)


def _int_or_zero(value: Any) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _norm_state(value: Any) -> str:
    return _norm(value).replace("_", "-").replace(" ", "-")


def _task_id(task: Mapping[str, Any]) -> str:
    return str(task.get("id") or task.get("task_id") or "")


def _setting_obj(settings: Mapping[str, Any], key: str) -> Any:
    """Return a setting value, parsing JSON strings; raw strings pass through."""
    if not isinstance(settings, Mapping):
        return None
    if key not in settings:
        return None
    raw = settings.get(key)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return raw
    return raw


def _node_payload(node: Mapping[str, Any]) -> dict[str, Any]:
    payload = node.get("payload")
    if isinstance(payload, Mapping):
        return dict(payload)
    if isinstance(payload, str) and payload.strip():
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            return {}
        return dict(parsed) if isinstance(parsed, Mapping) else {}
    return {}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return []


def _first_ts(values: Iterable[Any]) -> datetime | None:
    parsed = [_parse_ts(v) for v in values]
    parsed = [p for p in parsed if p is not None]
    return min(parsed) if parsed else None


def _numeric_stats(values: Iterable[float | int | None], *, digits: int = 3) -> dict[str, Any]:
    clean = [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)]
    clean.sort()
    if not clean:
        return {"available": 0, "mean_s": None, "median_s": None, "min_s": None, "max_s": None}
    mid = len(clean) // 2
    median = clean[mid] if len(clean) % 2 else (clean[mid - 1] + clean[mid]) / 2.0
    return {
        "available": len(clean),
        "mean_s": round(sum(clean) / len(clean), digits),
        "median_s": round(median, digits),
        "min_s": round(clean[0], digits),
        "max_s": round(clean[-1], digits),
    }


def canonical_json(obj: Any) -> str:
    """Compact, key-sorted JSON used for fingerprinting."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def report_to_json(report: Mapping[str, Any]) -> str:
    """Pretty, key-sorted JSON; equal reports produce identical text."""
    return json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)


def _with_fingerprint(payload: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    out.pop("fingerprint", None)
    out["fingerprint"] = hashlib.sha256(canonical_json(out).encode("utf-8")).hexdigest()
    return out


def _load_json_file(path: str | os.PathLike[str], *, label: str) -> Any:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise OpsDiagnosticsError(f"cannot read {label} {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise OpsDiagnosticsError(f"invalid JSON in {label} {path}: {exc}") from exc


# ---------------------------------------------------------------------------
# snapshot loading (read-only)


def default_db_path(settings: Any = None) -> Path:
    """Resolve the main DB: env override, then settings ``data_dir``/``qsight.db``."""
    env = os.environ.get("QS_EVAL_OPS_DB")
    if env:
        return Path(env)
    if settings is None:
        try:
            from qsight.config import get_settings

            settings = get_settings()
        except Exception:  # pragma: no cover - standalone / config unavailable
            settings = None
    base: Any = None
    if isinstance(settings, Mapping):
        base = settings.get("data_dir")
    elif settings is not None:
        base = getattr(settings, "data_dir", None)
    if not base:
        base = REPO_ROOT / "data"
    return Path(base) / "qsight.db"


def default_tmp_dir(settings: Any = None) -> Path:
    """Resolve the tmp directory holding keeper/guard state files."""
    env = os.environ.get("QS_EVAL_OPS_TMP")
    if env:
        return Path(env)
    return REPO_ROOT / "tmp"


def _connect_ro(db_path: str | os.PathLike[str]) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.exists():
        raise OpsDiagnosticsError(f"database not found: {path}")
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn
    except sqlite3.Error as exc:
        raise OpsDiagnosticsError(f"cannot open database read-only {path}: {exc}") from exc


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    try:
        row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def _load_rows(conn: sqlite3.Connection, table: str, sql: str, warnings: list[str]) -> list[dict[str, Any]]:
    if not _table_exists(conn, table):
        warnings.append(f"table '{table}' is missing; using an empty list")
        return []
    try:
        return [dict(r) for r in conn.execute(sql).fetchall()]
    except sqlite3.Error as exc:
        warnings.append(f"cannot read table '{table}': {exc}")
        return []


def _load_optional_rows(
    conn: sqlite3.Connection, table: str, sql: str, warnings: list[str]
) -> list[dict[str, Any]]:
    """Like :func:`_load_rows` but an absent table is not a warning.

    ``activity`` / ``tool_runs`` are optional enrichment sources: older DB
    snapshots did not have them and their absence must not turn a healthy
    snapshot into a noisy one.  A *present* table that cannot be read still
    produces a warning.
    """
    if not _table_exists(conn, table):
        return []
    try:
        return [dict(r) for r in conn.execute(sql).fetchall()]
    except sqlite3.Error as exc:
        warnings.append(f"cannot read optional table '{table}': {exc}")
        return []


#: KPI-relevant ``activity`` projection.  Only the columns needed to locate
#: oracle / verification / impact events are selected; the raw ``body`` (tool
#: output, which may contain secrets or flag values) is never returned.  The
#: boolean hints are computed in SQL so a snapshot is both compact and
#: privacy-safe, while still carrying the event timestamps.
_ACTIVITY_KPI_SQL = (
    "SELECT id, task_id, kind, title, created_at,"
    " CASE WHEN lower(kind) IN ('oracle','oracle_gate','oracle_auto','oracle_lab')"
    " OR (lower(kind) IN ('tool','system') AND (lower(title) LIKE '%oracle%'"
    " OR body LIKE '%[Oracle Lab]%' OR body LIKE '%[Oracle Auto]%')) THEN 1 ELSE 0 END AS oracle_hint,"
    " CASE WHEN lower(title) = 'verify_finding'"
    " AND (body LIKE '%→ verified%' OR body LIKE '%-> verified%') THEN 1 ELSE 0 END AS verified_hint,"
    " CASE WHEN (lower(kind) IN ('system','proof','finding','oracle')"
    " OR lower(title) IN ('verify_finding','critic','proof_gate','update_finding'))"
    " AND (body LIKE '%impact-proven%' OR body LIKE '%impact_proven%') THEN 1 ELSE 0 END AS impact_hint"
    " FROM activity WHERE"
    " lower(kind) IN ('oracle','oracle_gate','oracle_auto','oracle_lab')"
    " OR (lower(kind) IN ('tool','system') AND (lower(title) LIKE '%oracle%'"
    " OR body LIKE '%[Oracle Lab]%' OR body LIKE '%[Oracle Auto]%'))"
    " OR (lower(title) = 'verify_finding' AND (body LIKE '%→ verified%' OR body LIKE '%-> verified%'))"
    " OR ((lower(kind) IN ('system','proof','finding','oracle')"
    " OR lower(title) IN ('verify_finding','critic','proof_gate','update_finding'))"
    " AND (body LIKE '%impact-proven%' OR body LIKE '%impact_proven%'))"
    " ORDER BY id"
)

#: Oracle-relevant ``tool_runs`` projection (parameters/errors are never read).
_ORACLE_TOOL_RUNS_SQL = (
    "SELECT id, task_id, tool, ok, ms, created_at FROM tool_runs"
    " WHERE lower(tool) LIKE '%oracle%' ORDER BY id"
)


def _load_settings(conn: sqlite3.Connection, warnings: list[str]) -> dict[str, Any]:
    if not _table_exists(conn, "settings"):
        warnings.append("table 'settings' is missing; arena/task states unavailable")
        return {}
    out: dict[str, Any] = {}
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    except sqlite3.Error as exc:
        warnings.append(f"cannot read settings: {exc}")
        return {}
    for row in rows:
        key = str(row["key"])
        if key != ARENA_SETTING_KEY and not any(key.startswith(p) for p in SETTINGS_ALLOW_PREFIXES):
            continue
        raw = row["value"]
        try:
            out[key] = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, json.JSONDecodeError):
            out[key] = raw
    return out


def _read_keeper_state(tmp_dir: Path, warnings: list[str]) -> dict[str, Any] | None:
    path = tmp_dir / "eval_keeper_state.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"cannot read keeper state {path}: {exc}")
        return None
    return dict(data) if isinstance(data, Mapping) else None


def _read_guard_state(tmp_dir: Path, warnings: list[str]) -> dict[str, Any] | None:
    released_path = tmp_dir / "sched_released.json"
    round_path = tmp_dir / "guard_round.txt"
    if not released_path.exists() and not round_path.exists():
        return None
    released: list[str] = []
    round_value = ""
    if released_path.exists():
        try:
            raw = json.loads(released_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, Mapping):
                released = [str(x) for x in _as_list(raw.get("released"))]
            else:
                released = [str(x) for x in _as_list(raw)]
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"cannot read guard released set {released_path}: {exc}")
    if round_path.exists():
        try:
            round_value = round_path.read_text(encoding="utf-8-sig").strip()
        except OSError as exc:
            warnings.append(f"cannot read guard round {round_path}: {exc}")
    return {"released": released, "round": round_value, "present": True}


def _normalize_guard_state(guard_state: Any) -> dict[str, Any] | None:
    if guard_state is None:
        return None
    if isinstance(guard_state, (list, tuple, set)):
        return {"released": [str(x) for x in guard_state], "round": "", "present": True}
    if not isinstance(guard_state, Mapping):
        return None
    if not guard_state:
        return None
    return {
        "released": [str(x) for x in _as_list(guard_state.get("released"))],
        "round": str(guard_state.get("round") or guard_state.get("guard_round") or "").strip(),
        "present": True,
    }


def normalize_server_status(server_status: Any) -> dict[str, Any] | None:
    """Normalize a captured ``/api/tsec/status`` response or probe payload.

    Accepted shapes:
    * raw ``/api/tsec/status`` JSON (``running``/``state``/...), or
    * a probe payload ``{"alive": true, "health": {...}, "tsec_status": {...}}``.
    """
    if server_status is None:
        return None
    if not isinstance(server_status, Mapping):
        return None
    out = dict(server_status)
    if "tsec_status" not in out and "state" in out and "running" in out:
        out["tsec_status"] = {k: out[k] for k in ("running", "state", "stop_reason", "base_url", "token_set") if k in out}
        out.setdefault("alive", True)
    return out


def load_ops_snapshot(
    db_path: str | os.PathLike[str] | None = None,
    tmp_dir: str | os.PathLike[str] | None = None,
    *,
    arena_state: Mapping[str, Any] | None = None,
    keeper_state: Mapping[str, Any] | None = None,
    guard_state: Mapping[str, Any] | Sequence[str] | None = None,
    server_status: Mapping[str, Any] | None = None,
    guard_pid_alive: bool | None = None,
    probe_pids: bool = True,
    captured_at: str | None = None,
    settings: Any = None,
) -> dict[str, Any]:
    """Collect a plain, JSON-serializable diagnostics snapshot (DB is read-only).

    Explicit ``arena_state`` / ``keeper_state`` / ``guard_state`` override what
    is read from the DB/settings and tmp directory; that is useful for offline
    analysis and tests.  Missing optional sources are recorded as ``None`` and
    surface as skipped audit checks, never as crashes.
    """
    db = Path(db_path) if db_path is not None else default_db_path(settings)
    tmp = Path(tmp_dir) if tmp_dir is not None else default_tmp_dir(settings)
    warnings: list[str] = []

    conn = _connect_ro(db)
    try:
        tasks = _load_rows(
            conn,
            "tasks",
            "SELECT id, title, status, terminal_reason, created_at, updated_at, started_at,"
            " finished_at, mode, rounds, token_used FROM tasks ORDER BY id",
            warnings,
        )
        findings = _load_rows(
            conn,
            "findings",
            "SELECT id, task_id, severity, status, verify_state, impact_state, proof_level,"
            " created_at, updated_at FROM findings ORDER BY id",
            warnings,
        )
        flag_candidates = _load_rows(
            conn,
            "flag_candidates",
            "SELECT id, task_id, status, source, created_at FROM flag_candidates ORDER BY id",
            warnings,
        )
        nodes = _load_rows(
            conn,
            "exploration_nodes",
            "SELECT id, task_id, kind, state, payload, created_at, updated_at FROM exploration_nodes"
            " WHERE kind IN ('fact','finding','intent','goal','hypothesis','oracle','oracle_gate',"
            "'oracle_auto','oracle_lab','run_oracle') ORDER BY id",
            warnings,
        )
        activity = _load_optional_rows(conn, "activity", _ACTIVITY_KPI_SQL, warnings)
        oracle_tool_runs = _load_optional_rows(conn, "tool_runs", _ORACLE_TOOL_RUNS_SQL, warnings)
        loaded_settings = _load_settings(conn, warnings)
    finally:
        with contextlib.suppress(Exception):
            conn.close()

    for node in nodes:
        payload = node.get("payload")
        if isinstance(payload, str) and payload.strip():
            try:
                parsed = json.loads(payload)
                node["payload"] = parsed if isinstance(parsed, Mapping) else {}
            except json.JSONDecodeError:
                node["payload"] = {}
        elif not isinstance(payload, Mapping):
            node["payload"] = {}

    resolved_arena: Any = arena_state if arena_state is not None else loaded_settings.get(ARENA_SETTING_KEY)
    if resolved_arena is not None and not isinstance(resolved_arena, Mapping):
        warnings.append("arena state is not a JSON object; ignoring it")
        resolved_arena = None
    if resolved_arena is None and any(_norm(t.get("status")) == "running" for t in tasks):
        warnings.append("no arena state found while the DB reports running tasks")

    resolved_keeper: Any = keeper_state if keeper_state is not None else _read_keeper_state(tmp, warnings)
    if resolved_keeper is not None and not isinstance(resolved_keeper, Mapping):
        warnings.append("keeper state is not a JSON object; ignoring it")
        resolved_keeper = None

    resolved_guard: Any = guard_state
    if resolved_guard is None:
        resolved_guard = _read_guard_state(tmp, warnings)
    else:
        resolved_guard = _normalize_guard_state(resolved_guard)

    normalized_server = normalize_server_status(server_status)
    if probe_pids and resolved_keeper is not None and guard_pid_alive is None:
        guard_pid = resolved_keeper.get("guard_pid")
        if guard_pid is not None:
            guard_pid_alive = probe_pid_alive(guard_pid)

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": SNAPSHOT_KIND,
        "captured_at": captured_at or _now_iso(),
        "db_path": str(db),
        "tmp_dir": str(tmp),
        "tasks": tasks,
        "findings": findings,
        "flag_candidates": flag_candidates,
        "nodes": nodes,
        "activity": activity,
        "oracle_tool_runs": oracle_tool_runs,
        "settings": loaded_settings,
        "arena_state": dict(resolved_arena) if isinstance(resolved_arena, Mapping) else None,
        "keeper_state": dict(resolved_keeper) if isinstance(resolved_keeper, Mapping) else None,
        "guard_state": resolved_guard,
        "server_status": normalized_server,
        "guard_pid_alive": guard_pid_alive,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# arena / server / guard extraction helpers


def _arena_items(arena_state: Any) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Return ``(items, duplicate_codes, malformed_codes)`` for an arena state.

    ``items`` is normalized so every entry has string ``code`` and (possibly
    empty) ``task_id``.  A dict ``items`` mapping and a list of item objects are
    both accepted; duplicate codes in list form are reported (never silently
    merged) so an audit can flag them.
    """
    items: list[dict[str, Any]] = []
    malformed: list[str] = []
    if not isinstance(arena_state, Mapping):
        return items, [], []
    raw = arena_state.get("items")
    pairs: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if not isinstance(value, Mapping):
                malformed.append(str(key))
                continue
            item = dict(value)
            code = str(item.get("code") or item.get("unique_code") or key)
            item["code"] = code
            item["task_id"] = str(item.get("task_id") or "")
            pairs.append((code, item))
    elif isinstance(raw, (list, tuple)):
        for index, value in enumerate(raw):
            if not isinstance(value, Mapping):
                malformed.append(f"#{index}")
                continue
            item = dict(value)
            code = str(item.get("code") or item.get("unique_code") or f"#{index}")
            item["code"] = code
            item["task_id"] = str(item.get("task_id") or "")
            pairs.append((code, item))
    counts = Counter(code for code, _ in pairs)
    duplicates = sorted(code for code, n in counts.items() if n > 1)
    items = [item for _, item in pairs]
    return items, duplicates, malformed


def _arena_status_counts(items: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts = Counter(_norm(item.get("status")) or "unknown" for item in items)
    return {key: counts[key] for key in sorted(counts)}


def _item_flag_counts(item: Mapping[str, Any]) -> tuple[int, int]:
    total = item.get("total_flags")
    if total is None:
        total = item.get("flag_count")
    return _int_or_zero(item.get("correct_flags")), _int_or_zero(total)


def _arena_item_solved(item: Mapping[str, Any]) -> bool:
    status = _norm(item.get("status"))
    if status == "solved":
        return True
    correct, total = _item_flag_counts(item)
    return total > 0 and correct >= total


def _submitted_is_complete(item: Mapping[str, Any]) -> bool:
    correct, total = _item_flag_counts(item)
    return total == 0 or correct >= total


def _server_tsec(server_status: Any) -> dict[str, Any] | None:
    if not isinstance(server_status, Mapping):
        return None
    tsec = server_status.get("tsec_status")
    if isinstance(tsec, Mapping):
        return dict(tsec)
    if "state" in server_status and "running" in server_status:
        return dict(server_status)
    return None


def _server_alive(server_status: Any) -> bool | None:
    if not isinstance(server_status, Mapping):
        return None
    alive = server_status.get("alive")
    if isinstance(alive, bool):
        return alive
    health = server_status.get("health")
    if isinstance(health, Mapping) and "ok" in health:
        return bool(health.get("ok"))
    return None


def _server_active_task_ids(tsec: Mapping[str, Any]) -> list[str]:
    state = tsec.get("state") if isinstance(tsec.get("state"), Mapping) else {}
    items, _, _ = _arena_items({"items": state.get("items")})
    return sorted({str(it["task_id"]) for it in items if _norm(it.get("status")) in ACTIVE_ARENA_STATUSES and it.get("task_id")})


# ---------------------------------------------------------------------------
# per-task metrics


def _mainline_summary(state: Any) -> dict[str, Any]:
    if not isinstance(state, Mapping) or not state:
        return {"present": False, "id": "", "status": "", "switches": 0, "steps": 0}
    history = state.get("history")
    switches = len(history) if isinstance(history, (list, tuple)) else 0
    current = state.get("current")
    if not isinstance(current, Mapping):
        # Legacy shape: the state itself may be a single mainline record.
        if state.get("id") and ("status" in state or "steps" in state):
            current = state
            switches = 0
        else:
            current = {}
    steps = current.get("steps")
    return {
        "present": bool(current) or switches > 0,
        "id": str(current.get("id") or ""),
        "status": str(current.get("status") or ""),
        "switches": switches,
        "steps": len(steps) if isinstance(steps, (list, tuple)) else 0,
    }


def _source_first_summary(state: Any, *, key_present: bool) -> dict[str, Any]:
    if not key_present or not isinstance(state, Mapping) or not state:
        return {
            "present": False,
            "built": False,
            "needed": False,
            "score": 0,
            "candidates": 0,
            "checklist_items": 0,
            "observations": 0,
            "proof_refs": 0,
            "adhered": None,
            "adherence": "no_state",
        }
    detected = state.get("detected") if isinstance(state.get("detected"), Mapping) else {}
    checklist = _as_list(state.get("checklist"))
    observations = _as_list(state.get("observations"))
    proofs = _as_list(state.get("proof_refs"))
    candidates = _as_list(state.get("candidates"))
    needed = bool(detected.get("needed")) or bool(detected.get("strong"))
    if not needed and not detected and checklist:
        # Older state without `detected`: a non-empty checklist means source-first was needed.
        needed = True
    recorded = len(observations) + len(proofs) > 0
    if not needed:
        adhered: bool | None = None
        label = "not_needed"
    elif recorded:
        adhered = True
        label = "adhered"
    else:
        adhered = False
        label = "not_adhered"
    return {
        "present": True,
        "built": bool(state.get("built")),
        "needed": needed,
        "score": _int_or_zero(detected.get("score")),
        "candidates": len(candidates),
        "checklist_items": len(checklist),
        "observations": len(observations),
        "proof_refs": len(proofs),
        "adhered": adhered,
        "adherence": label,
    }


def _closed_dir_count(raw: Any) -> int:
    if isinstance(raw, str):
        return len([line for line in raw.splitlines() if line.strip()])
    if isinstance(raw, (list, tuple, set)):
        return len([item for item in raw if str(item).strip()])
    return 0


def _negative_evidence_summary(state: Any) -> tuple[int, int]:
    """Return ``(active_distinct_directions, records)`` for a negative-evidence state."""
    if not isinstance(state, Mapping):
        return 0, 0
    records = [r for r in _as_list(state.get("records")) if isinstance(r, Mapping)]
    active = [r for r in records if _norm(r.get("state") or "active") not in {"invalidated", "expired", "resolved", "retired"}]
    keys = set()
    for index, rec in enumerate(active):
        key = str(rec.get("direction_key") or rec.get("direction") or f"#{index}")
        keys.add(key)
    return len(keys), len(records)


def _flag_row_status(row: Mapping[str, Any]) -> set[str]:
    """Classify a flag candidate row into accepted / rejected / picked buckets."""
    status = _norm(row.get("status"))
    if status in ACCEPTED_FLAG_STATUSES:
        return {"accepted"}
    if status in REJECTED_FLAG_STATUSES:
        return {"rejected"}
    return {"picked"}


def _parse_bench_flags(raw: Any) -> tuple[int, int] | None:
    """Parse a ``"1/1"`` task.bench_flags value into ``(accepted, total)``."""
    if raw is None:
        return None
    if isinstance(raw, Mapping):
        raw = f"{raw.get('accepted', raw.get('correct', 0))}/{raw.get('total', 0)}"
    if isinstance(raw, (list, tuple)) and len(raw) == 2:
        return _int_or_zero(raw[0]), _int_or_zero(raw[1])
    if isinstance(raw, str) and "/" in raw:
        left, _, right = raw.partition("/")
        return _int_or_zero(left), _int_or_zero(right)
    return None


def _negative_records(state: Any) -> list[dict[str, Any]]:
    """Return the raw negative-evidence records (dict copies) for a task."""
    if not isinstance(state, Mapping):
        return []
    return [dict(r) for r in _as_list(state.get("records")) if isinstance(r, Mapping)]


def _is_oracle_activity(row: Mapping[str, Any]) -> bool:
    """Whether an ``activity`` row is oracle_gate / run_oracle activity.

    Matching is deliberately narrow: a planner/intent text that merely mentions
    "run_oracle" is *not* oracle activity.  Only tool/system rows whose title or
    body carries an oracle marker (or rows tagged by the loader's oracle_hint)
    count.
    """
    if row.get("oracle_hint"):
        return True
    kind = _norm(row.get("kind"))
    title = _norm(row.get("title"))
    if kind in ORACLE_NODE_KINDS or title in ORACLE_ACTIVITY_TOOLS:
        return True
    if kind in {"tool", "system"} and "oracle" in title:
        return True
    body = _norm(row.get("body"))
    if body and kind in {"tool", "system", "proof"} and any(m in body for m in ORACLE_ACTIVITY_MARKERS):
        return True
    return False


def _is_oracle_node(node: Mapping[str, Any]) -> bool:
    kind = _norm(node.get("kind"))
    if kind in ORACLE_NODE_KINDS:
        return True
    payload = _node_payload(node)
    for key in ("event", "event_type", "type", "kind", "source"):
        value = _norm(payload.get(key))
        if value in ORACLE_NODE_KINDS or value in ORACLE_ACTIVITY_TOOLS:
            return True
        if value.startswith("oracle_") or value in {"run_oracle", "oracle_gate"}:
            return True
    return False


def _is_oracle_tool_run(row: Mapping[str, Any]) -> bool:
    tool = _norm(row.get("tool"))
    return tool in ORACLE_ACTIVITY_TOOLS or "oracle" in tool


def _is_verified_activity(row: Mapping[str, Any]) -> bool:
    """A successful ``verify_finding`` event (not a failed/downgraded attempt)."""
    if row.get("verified_hint"):
        return True
    title = _norm(row.get("title"))
    body = _norm(row.get("body"))
    if title == "verify_finding" or title.startswith("verify_finding"):
        return "→ verified" in body or "-> verified" in body
    return False


def _is_impact_activity(row: Mapping[str, Any]) -> bool:
    """An explicit impact-proven event marker, ignoring planner/worker prose."""
    if row.get("impact_hint"):
        return True
    kind = _norm(row.get("kind"))
    title = _norm(row.get("title"))
    if kind not in {"system", "proof", "finding", "oracle"} and title not in {
        "verify_finding",
        "critic",
        "proof_gate",
        "update_finding",
    }:
        return False
    body = _norm(row.get("body"))
    return "impact-proven" in body or "impact_proven" in body


def _scope_of(row: Any) -> dict[str, Any]:
    """Extract an optional direction scope from a finding/flag/negative row."""
    if not isinstance(row, Mapping):
        return {}
    scope: dict[str, Any] = {}
    for key in ("target", "host", "port"):
        value = row.get(key)
        if value not in (None, ""):
            scope[key] = value
    endpoints = (
        _as_list(row.get("endpoints"))
        or _as_list(row.get("endpoint"))
        or _as_list(row.get("paths"))
    )
    clean = [str(e).strip() for e in endpoints if str(e).strip()]
    if clean:
        scope["endpoints"] = clean
    direction = str(row.get("direction_key") or "").strip()
    if direction:
        scope["direction_key"] = direction
    return scope


def _scope_host(scope: Mapping[str, Any]) -> str:
    raw = _norm(scope.get("host") or scope.get("target"))
    if not raw or raw.startswith("["):
        return raw
    if raw.count(":") == 1:
        return raw.split(":", 1)[0]
    return raw


def _norm_endpoint(value: Any) -> str:
    text = _norm(value).split("?", 1)[0].split("#", 1)[0]
    return text.rstrip("/") or "/"


def _scope_could_contradict(closed_scope: Mapping[str, Any], event_scope: Mapping[str, Any]) -> bool:
    """True when a verified/flag event can contradict a closed direction.

    When the event carries no structured scope we cannot rule it out (same-task
    fallback).  When both sides expose a scope, a different host/port or a
    disjoint endpoint set proves it belongs to another direction.
    """
    if not event_scope:
        return True
    closed_host = _scope_host(closed_scope)
    event_host = _scope_host(event_scope)
    if closed_host and event_host and closed_host != event_host:
        return False
    closed_port = closed_scope.get("port")
    event_port = event_scope.get("port")
    if closed_port not in (None, "") and event_port not in (None, "") and str(closed_port) != str(event_port):
        return False
    closed_eps = {_norm_endpoint(e) for e in _as_list(closed_scope.get("endpoints"))}
    event_eps = {_norm_endpoint(e) for e in _as_list(event_scope.get("endpoints"))}
    if closed_eps and event_eps:
        return any(
            a == b or a.startswith(b + "/") or b.startswith(a + "/")
            for a in closed_eps
            for b in event_eps
        )
    closed_dir = _norm(closed_scope.get("direction_key"))
    event_dir = _norm(event_scope.get("direction_key"))
    if closed_eps and event_dir:
        return any(c in event_dir for c in closed_eps)
    if event_eps and closed_dir:
        return any(e in closed_dir for e in event_eps)
    return True


def _task_metrics(
    task: Mapping[str, Any],
    *,
    findings: list[Mapping[str, Any]],
    flag_rows: list[Mapping[str, Any]],
    nodes: list[Mapping[str, Any]],
    arena_item: Mapping[str, Any] | None,
    mainline_state: Any,
    source_first_state: Any,
    source_first_key_present: bool,
    negative_state: Any,
    closed_dirs_raw: Any,
    bench_flags_raw: Any,
    activity: list[Mapping[str, Any]],
    oracle_tool_runs: list[Mapping[str, Any]],
    as_of: datetime | None,
) -> dict[str, Any]:
    tid = _task_id(task)
    start = _parse_ts(task.get("started_at")) or _parse_ts(task.get("created_at"))
    finished = _parse_ts(task.get("finished_at"))
    end = finished or as_of
    wall = _seconds_between(start, end)

    fact_times = [n.get("created_at") for n in nodes if _norm(n.get("kind")) == "fact"]
    finding_times = [f.get("created_at") for f in findings] + [
        n.get("created_at") for n in nodes if _norm(n.get("kind")) == "finding"
    ]
    accepted_flag_times = [
        r.get("created_at") for r in flag_rows if "accepted" in _flag_row_status(r)
    ]
    first_fact = _first_ts(fact_times)
    first_finding = _first_ts(finding_times)
    first_flag = _first_ts(accepted_flag_times)
    if first_flag is None and arena_item is not None and _arena_item_solved(arena_item):
        first_flag = _parse_ts(arena_item.get("solved_at"))

    # Funnel from the findings table (candidate -> verified -> impact-proven).
    candidates = len(findings)
    verified = sum(1 for f in findings if _norm_state(f.get("verify_state")) == "verified")
    impact = sum(
        1 for f in findings if _norm_state(f.get("impact_state")) in {"impact-proven", "proven"}
    )
    retracted = sum(
        1
        for f in findings
        if _norm_state(f.get("verify_state")) in {"not-reproduced", "retracted", "false-positive"}
    )

    accepted_flags = 0
    rejected_flags = 0
    picked_flags = 0
    for row in flag_rows:
        bucket = _flag_row_status(row)
        if "accepted" in bucket:
            accepted_flags += 1
        elif "rejected" in bucket:
            rejected_flags += 1
        else:
            picked_flags += 1

    arena_correct, arena_total = _item_flag_counts(arena_item) if arena_item is not None else (0, 0)
    bench = _parse_bench_flags(bench_flags_raw)
    bench_accepted, bench_total = bench if bench is not None else (0, 0)
    flags_accepted = max(accepted_flags, arena_correct, bench_accepted)
    expected_flags = arena_total or bench_total or None
    terminal_reason = _norm(task.get("terminal_reason"))
    arena_solved = bool(arena_item is not None and _arena_item_solved(arena_item))
    flag_achieved = bool(
        flags_accepted > 0
        or arena_solved
        or terminal_reason in SOLVED_TERMINAL_REASONS
        or (bench is not None and bench_accepted > 0)
    )

    # Repeat / closed direction signals.
    intents = [n for n in nodes if _norm(n.get("kind")) == "intent"]
    intent_payloads = [_node_payload(n) for n in intents]
    repeat_intents = 0
    repeat_attempts = 0
    for payload in intent_payloads:
        repeat = _int_or_zero(payload.get("repeat"))
        if repeat >= 1:
            repeat_intents += 1
        repeat_attempts += repeat
    blocked_intents = sum(1 for n in intents if _norm(n.get("state")) == "blocked")
    expired_intents = sum(1 for n in intents if _norm(n.get("state")) == "expired")
    negative_directions, negative_records = _negative_evidence_summary(negative_state)
    closed_dirs = _closed_dir_count(closed_dirs_raw)
    closed_directions = negative_directions + closed_dirs
    direction_pool = len(intents) + closed_directions

    mainline = _mainline_summary(mainline_state)
    mainline_bound = sum(1 for payload in intent_payloads if payload.get("mainline_id"))

    source_first = _source_first_summary(source_first_state, key_present=source_first_key_present)

    # KPI events: oracle_gate / run_oracle activity, verified / impact-proven.
    oracle_times: list[datetime] = []
    for row in activity:
        if _is_oracle_activity(row):
            ts = _parse_ts(row.get("created_at") or row.get("updated_at"))
            if ts is not None:
                oracle_times.append(ts)
    for row in oracle_tool_runs:
        if not _is_oracle_tool_run(row):
            continue
        ts = _parse_ts(row.get("created_at") or row.get("updated_at"))
        if ts is not None:
            oracle_times.append(ts)
    for node in nodes:
        if _is_oracle_node(node):
            ts = _parse_ts(node.get("created_at") or node.get("updated_at"))
            if ts is not None:
                oracle_times.append(ts)
    first_oracle = min(oracle_times) if oracle_times else None

    verified_times: list[datetime] = []
    verified_events: list[tuple[datetime, dict[str, Any]]] = []
    for finding in findings:
        if _norm_state(finding.get("verify_state")) == "verified":
            ts = _parse_ts(
                finding.get("verified_at")
                or finding.get("verify_at")
                or finding.get("updated_at")
                or finding.get("created_at")
            )
            if ts is not None:
                verified_times.append(ts)
                verified_events.append((ts, _scope_of(finding)))
    for node in nodes:
        if _norm(node.get("kind")) == "finding":
            payload = _node_payload(node)
            if _norm_state(payload.get("verify_state")) == "verified" or _norm(node.get("state")) == "verified":
                ts = _parse_ts(payload.get("verified_at") or node.get("updated_at") or node.get("created_at"))
                if ts is not None:
                    verified_times.append(ts)
                    verified_events.append((ts, _scope_of(payload) or _scope_of(node)))
    for row in activity:
        if _is_verified_activity(row):
            ts = _parse_ts(row.get("created_at") or row.get("updated_at"))
            if ts is not None:
                verified_times.append(ts)
                verified_events.append((ts, _scope_of(row)))
    first_verified = min(verified_times) if verified_times else None

    impact_times: list[datetime] = []
    for finding in findings:
        if _norm_state(finding.get("impact_state")) in {"impact-proven", "proven"}:
            ts = _parse_ts(
                finding.get("impact_proven_at")
                or finding.get("impact_at")
                or finding.get("updated_at")
                or finding.get("created_at")
            )
            if ts is not None:
                impact_times.append(ts)
    for node in nodes:
        if _norm(node.get("kind")) == "finding":
            payload = _node_payload(node)
            if _norm_state(payload.get("impact_state")) in {"impact-proven", "proven"}:
                ts = _parse_ts(payload.get("impact_proven_at") or node.get("updated_at") or node.get("created_at"))
                if ts is not None:
                    impact_times.append(ts)
    for row in activity:
        if _is_impact_activity(row):
            ts = _parse_ts(row.get("created_at") or row.get("updated_at"))
            if ts is not None:
                impact_times.append(ts)
    first_impact = min(impact_times) if impact_times else None

    # False-closure audit: a negative direction closed earlier and later
    # contradicted by a verified finding or an accepted flag.
    flag_events: list[tuple[datetime, dict[str, Any]]] = []
    for row in flag_rows:
        if "accepted" in _flag_row_status(row):
            ts = _parse_ts(row.get("created_at") or row.get("updated_at"))
            if ts is not None:
                flag_events.append((ts, _scope_of(row)))
    if arena_item is not None and _arena_item_solved(arena_item):
        ts = _parse_ts(arena_item.get("solved_at"))
        if ts is not None:
            flag_events.append((ts, _scope_of(arena_item)))
    if not flag_events and flag_achieved and finished is not None:
        flag_events.append((finished, {}))
    neg_records = _negative_records(negative_state)
    closed_negative_directions = 0
    false_closures = 0
    contradiction_events = verified_events + flag_events
    for record in neg_records:
        if (
            _norm(record.get("closure")) != CLOSED_NEGATIVE_CLOSURE
            and _norm(record.get("state")) != CLOSED_NEGATIVE_CLOSURE
        ):
            continue
        closed_negative_directions += 1
        closed_at = _parse_ts(
            record.get("closed_at")
            or record.get("timestamp")
            or record.get("created_at")
            or record.get("updated_at")
        )
        invalid_at = _parse_ts(record.get("invalidated_at"))
        reason = _norm(record.get("invalidation_reason"))
        reopened = bool(reason) and any(marker in reason for marker in CONTRADICTION_REASON_MARKERS)
        if reopened and (closed_at is None or invalid_at is None or invalid_at >= closed_at):
            false_closures += 1
            continue
        if closed_at is None:
            continue
        record_scope = _scope_of(record)
        for event_at, event_scope in contradiction_events:
            if event_at <= closed_at:
                continue
            if invalid_at is not None and event_at > invalid_at and not reopened:
                continue
            if _scope_could_contradict(record_scope, event_scope):
                false_closures += 1
                break

    # Oracle / environment instability signals.
    signals: list[str] = []
    container_losses = 0
    unhealthy_retries = 0
    watch_exit = ""
    if arena_item is not None:
        container_losses = _int_or_zero(arena_item.get("container_losses"))
        unhealthy_retries = _int_or_zero(arena_item.get("unhealthy_retries"))
        watch_exit = _norm(arena_item.get("watch_exit"))
        if container_losses >= 2:
            signals.append("container_losses>=2")
        if unhealthy_retries >= 2:
            signals.append("unhealthy_retries>=2")
        if watch_exit in UNSTABLE_WATCH_EXITS:
            signals.append(f"watch_exit={watch_exit}")
        if "环境不稳" in str(arena_item.get("error") or ""):
            signals.append("arena_error=环境不稳")
    if terminal_reason in UNSTABLE_TERMINAL_REASONS:
        signals.append(f"terminal_reason={terminal_reason}")

    return {
        "task_id": tid,
        "title": str(task.get("title") or ""),
        "bench_code": str(arena_item.get("code") or "") if arena_item is not None else "",
        "status": _norm(task.get("status")),
        "terminal_reason": terminal_reason,
        "mode": str(task.get("mode") or ""),
        "rounds": _int_or_zero(task.get("rounds")),
        "token_used": _int_or_zero(task.get("token_used")),
        "started_at": _iso_or_none(start),
        "finished_at": _iso_or_none(finished),
        "wall_seconds": wall,
        # arena view
        "arena_status": _norm(arena_item.get("status")) if arena_item is not None else "",
        "arena_attempt": _int_or_zero(arena_item.get("attempt")) if arena_item is not None else 0,
        "arena_score": _int_or_zero(arena_item.get("score")) if arena_item is not None else 0,
        "arena_watch_exit": watch_exit,
        "arena_flags_correct": arena_correct,
        "arena_flags_total": arena_total,
        # funnel
        "candidates": candidates,
        "verified": verified,
        "impact_proven": impact,
        "retracted": retracted,
        "verified_rate": _round(_rate(verified, candidates), 6),
        "impact_proven_rate": _round(_rate(impact, candidates), 6),
        "impact_proven_given_verified": _round(_rate(impact, verified), 6),
        "flag_candidates": len(flag_rows),
        "flags_accepted": flags_accepted,
        "flags_rejected": rejected_flags,
        "flags_picked": picked_flags,
        "expected_flags": expected_flags,
        "flag_achieved": flag_achieved,
        "solved": flag_achieved,
        # time to first
        "first_fact_at": _iso_or_none(first_fact),
        "first_finding_at": _iso_or_none(first_finding),
        "first_flag_at": _iso_or_none(first_flag),
        "time_to_first_fact_s": _seconds_between(start, first_fact),
        "time_to_first_finding_s": _seconds_between(start, first_finding),
        "time_to_first_flag_s": _seconds_between(start, first_flag),
        "first_oracle_at": _iso_or_none(first_oracle),
        "first_verified_at": _iso_or_none(first_verified),
        "first_impact_proven_at": _iso_or_none(first_impact),
        "time_to_first_oracle_s": _seconds_between(start, first_oracle),
        "time_to_first_verified_s": _seconds_between(start, first_verified),
        "time_to_first_impact_proven_s": _seconds_between(start, first_impact),
        "oracle_events": len(oracle_times),
        # repeat / closed direction
        "intents": len(intents),
        "repeat_intents": repeat_intents,
        "repeat_attempts": repeat_attempts,
        "repeat_intent_rate": _round(_rate(repeat_intents, len(intents)), 6),
        "blocked_intents": blocked_intents,
        "expired_intents": expired_intents,
        "negative_directions": negative_directions,
        "negative_records": negative_records,
        "closed_dirs": closed_dirs,
        "closed_directions": closed_directions,
        "closed_direction_rate": _round(_rate(closed_directions, direction_pool), 6),
        "closed_negative_directions": closed_negative_directions,
        "false_closures": false_closures,
        "false_closure_rate": _round(_rate(false_closures, closed_negative_directions), 6),
        # mainline
        "mainline_present": mainline["present"],
        "mainline_id": mainline["id"],
        "mainline_status": mainline["status"],
        "mainline_steps": mainline["steps"],
        "mainline_switches": mainline["switches"],
        "mainline_bound_intents": mainline_bound,
        "mainline_bound_intent_rate": _round(_rate(mainline_bound, len(intents)), 6),
        # oracle instability
        "container_losses": container_losses,
        "unhealthy_retries": unhealthy_retries,
        "oracle_instability_events": container_losses + unhealthy_retries,
        "oracle_unstable": bool(signals),
        "oracle_unstable_signals": sorted(set(signals)),
        # source-first
        "source_first_state_present": source_first["present"],
        "source_first_built": source_first["built"],
        "source_first_needed": source_first["needed"],
        "source_first_score": source_first["score"],
        "source_first_candidates": source_first["candidates"],
        "source_first_checklist_items": source_first["checklist_items"],
        "source_first_observations": source_first["observations"],
        "source_first_proof_refs": source_first["proof_refs"],
        "source_first_adherence": source_first["adherence"],
        "source_first_adhered": source_first["adhered"],
    }


def _infer_as_of(snapshot: Mapping[str, Any]) -> datetime | None:
    explicit = _parse_ts(snapshot.get("captured_at"))
    if explicit is not None:
        return explicit
    candidates: list[Any] = []
    for key in ("tasks", "findings", "flag_candidates", "nodes"):
        for row in _as_list(snapshot.get(key)):
            if isinstance(row, Mapping):
                candidates.extend([row.get("updated_at"), row.get("created_at"), row.get("finished_at")])
    arena = snapshot.get("arena_state")
    if isinstance(arena, Mapping):
        candidates.append(arena.get("updated_at"))
        items, _, _ = _arena_items(arena)
        for item in items:
            candidates.extend([item.get("updated_at"), item.get("solved_at")])
    parsed = [p for p in (_parse_ts(v) for v in candidates) if p is not None]
    # Without a capture clock, use the newest timestamp in the snapshot as the
    # observation horizon (deterministic for a fixed snapshot).
    return max(parsed) if parsed else None


def _index_by_task(rows: Iterable[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    out: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        out[str(row.get("task_id") or "")].append(row)
    return out


def _build_per_task(snapshot: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    tasks = sorted(
        (dict(t) for t in _as_list(snapshot.get("tasks")) if isinstance(t, Mapping) and _task_id(t)),
        key=_task_id,
    )
    findings_by_task = _index_by_task(r for r in _as_list(snapshot.get("findings")) if isinstance(r, Mapping))
    flags_by_task = _index_by_task(r for r in _as_list(snapshot.get("flag_candidates")) if isinstance(r, Mapping))
    nodes_by_task = _index_by_task(r for r in _as_list(snapshot.get("nodes")) if isinstance(r, Mapping))
    activity_by_task = _index_by_task(r for r in _as_list(snapshot.get("activity")) if isinstance(r, Mapping))
    oracle_rows = snapshot.get("oracle_tool_runs")
    if oracle_rows is None:
        oracle_rows = snapshot.get("tool_runs")
    oracle_runs_by_task = _index_by_task(r for r in _as_list(oracle_rows) if isinstance(r, Mapping))
    settings = snapshot.get("settings") if isinstance(snapshot.get("settings"), Mapping) else {}
    as_of = _infer_as_of(snapshot)

    arena_items, _, _ = _arena_items(snapshot.get("arena_state"))
    arena_by_task: dict[str, dict[str, Any]] = {}
    for item in sorted(arena_items, key=lambda it: str(it.get("code") or "")):
        tid = str(item.get("task_id") or "")
        if tid and tid not in arena_by_task:
            arena_by_task[tid] = item

    per_task: dict[str, dict[str, Any]] = {}
    for task in tasks:
        tid = _task_id(task)
        sf_key = _sk.task_key("source_first", tid)
        mainline_state = _setting_obj(settings, _sk.task_key("exploit_builder", tid))
        sf_state = _setting_obj(settings, sf_key)
        negative_state = _setting_obj(settings, _sk.task_key("negative_evidence", tid))
        closed_dirs = _setting_obj(settings, _sk.task_key("closed_dirs", tid))
        bench_flags = _setting_obj(settings, _sk.task_key("bench_flags", tid))
        per_task[tid] = _task_metrics(
            task,
            findings=findings_by_task.get(tid, []),
            flag_rows=flags_by_task.get(tid, []),
            nodes=nodes_by_task.get(tid, []),
            arena_item=arena_by_task.get(tid),
            mainline_state=mainline_state,
            source_first_state=sf_state,
            source_first_key_present=sf_key in settings,
            negative_state=negative_state,
            closed_dirs_raw=closed_dirs,
            bench_flags_raw=bench_flags,
            activity=activity_by_task.get(tid, []),
            oracle_tool_runs=oracle_runs_by_task.get(tid, []),
            as_of=as_of,
        )
    return per_task, {"as_of": as_of, "arena_items": arena_items, "tasks": tasks}


def _aggregate_overall(per_task: Mapping[str, Mapping[str, Any]], snapshot: Mapping[str, Any]) -> dict[str, Any]:
    rows = list(per_task.values())
    n = len(rows)

    def total(key: str) -> int:
        return sum(_int_or_zero(r.get(key)) for r in rows)

    candidates = total("candidates")
    verified = total("verified")
    impact = total("impact_proven")
    solved = sum(1 for r in rows if r.get("flag_achieved"))
    intents = total("intents")
    repeat_intents = total("repeat_intents")
    closed = total("closed_directions")
    closed_negative = total("closed_negative_directions")
    false_closures = total("false_closures")
    mainline_tasks = sum(1 for r in rows if r.get("mainline_present"))
    mainline_switches = total("mainline_switches")
    mainline_bound = total("mainline_bound_intents")
    unstable = sum(1 for r in rows if r.get("oracle_unstable"))
    oracle_tasks = sum(1 for r in rows if _int_or_zero(r.get("oracle_events")) > 0)
    verified_tasks = sum(1 for r in rows if r.get("time_to_first_verified_s") is not None)
    impact_tasks = sum(1 for r in rows if r.get("time_to_first_impact_proven_s") is not None)
    sf_present = sum(1 for r in rows if r.get("source_first_state_present"))
    sf_needed = sum(1 for r in rows if r.get("source_first_needed"))
    sf_adhered = sum(1 for r in rows if r.get("source_first_adhered") is True)

    task_status = Counter(str(t.get("status") or "unknown") for t in _as_list(snapshot.get("tasks")) if isinstance(t, Mapping))
    arena_items, _, _ = _arena_items(snapshot.get("arena_state"))

    overall: dict[str, Any] = {
        "tasks": n,
        "solved": solved,
        "solved_rate": _round(_rate(solved, n), 6),
        "candidates": candidates,
        "verified": verified,
        "impact_proven": impact,
        "flags_accepted": total("flags_accepted"),
        "verified_rate": _round(_rate(verified, candidates), 6),
        "impact_proven_rate": _round(_rate(impact, candidates), 6),
        "impact_proven_given_verified": _round(_rate(impact, verified), 6),
        "flag_achieved_tasks": solved,
        "flag_task_rate": _round(_rate(solved, n), 6),
        "intents": intents,
        "repeat_intents": repeat_intents,
        "repeat_attempts": total("repeat_attempts"),
        "repeat_intent_rate": _round(_rate(repeat_intents, intents), 6),
        "blocked_intents": total("blocked_intents"),
        "expired_intents": total("expired_intents"),
        "negative_directions": total("negative_directions"),
        "closed_dirs": total("closed_dirs"),
        "closed_directions": closed,
        "closed_direction_rate": _round(_rate(closed, intents + closed), 6),
        "closed_negative_directions": closed_negative,
        "false_closures": false_closures,
        "false_closure_rate": _round(_rate(false_closures, closed_negative), 6),
        "tasks_with_false_closures": sum(1 for r in rows if _int_or_zero(r.get("false_closures")) > 0),
        "mainline_tasks": mainline_tasks,
        "mainline_switches": mainline_switches,
        "tasks_with_mainline_switches": sum(1 for r in rows if _int_or_zero(r.get("mainline_switches")) > 0),
        "mainline_bound_intents": mainline_bound,
        "mainline_bound_intent_rate": _round(_rate(mainline_bound, intents), 6),
        "oracle_unstable_tasks": unstable,
        "oracle_unstable_rate": _round(_rate(unstable, n), 6),
        "oracle_instability_events": total("oracle_instability_events"),
        "oracle_activity_events": total("oracle_events"),
        "tasks_with_oracle_activity": oracle_tasks,
        "verified_tasks": verified_tasks,
        "impact_proven_tasks": impact_tasks,
        "source_first_state_tasks": sf_present,
        "source_first_needed_tasks": sf_needed,
        "source_first_adhered_tasks": sf_adhered,
        "source_first_adherence_rate": _round(_rate(sf_adhered, sf_needed), 6),
        "source_first_observations": total("source_first_observations"),
        "source_first_proof_refs": total("source_first_proof_refs"),
        "time_to_first": {
            "fact": _numeric_stats(r.get("time_to_first_fact_s") for r in rows),
            "finding": _numeric_stats(r.get("time_to_first_finding_s") for r in rows),
            "oracle": _numeric_stats(r.get("time_to_first_oracle_s") for r in rows),
            "verified": _numeric_stats(r.get("time_to_first_verified_s") for r in rows),
            "impact_proven": _numeric_stats(r.get("time_to_first_impact_proven_s") for r in rows),
            "flag": _numeric_stats(r.get("time_to_first_flag_s") for r in rows),
        },
        "wall_seconds": _numeric_stats(r.get("wall_seconds") for r in rows),
        "token_used": total("token_used"),
        "tokens_per_task": _round(_rate(total("token_used"), n), 2),
        "task_status_counts": {k: task_status[k] for k in sorted(task_status)},
        "arena_status_counts": _arena_status_counts(arena_items),
    }
    return overall


_DEFINITIONS: dict[str, str] = {
    "funnel": (
        "candidates = findings rows for the task; verified = verify_state 'verified'; "
        "impact_proven = impact_state 'impact-proven'; flags_accepted = accepted flag candidates "
        "(correct/synced) or arena correct_flags or task.bench_flags accepted, whichever is larger; "
        "flag_achieved = flags_accepted>0 or arena solved or terminal_reason goal_achieved/goals_proven."
    ),
    "time_to_first": (
        "seconds from started_at (fallback created_at) to earliest fact node / finding row or node / "
        "accepted flag candidate (fallback arena solved_at); oracle = earliest oracle_gate/run_oracle activity "
        "(activity tool/system rows or markers, oracle tool_runs, oracle exploration nodes); verified = earliest "
        "verified finding timestamp (updated_at or explicit verified_at) or successful verify_finding activity; "
        "impact_proven = earliest impact-proven finding timestamp or explicit impact-proven activity. "
        "null when that event is absent; overall uses mean/median/min/max over available tasks."
    ),
    "repeat_intent_rate": (
        "intent nodes whose payload.repeat >= 1 divided by all intent nodes; repeat is the blackboard's "
        "same-summary resubmission counter."
    ),
    "closed_direction_rate": (
        "closed_directions / (intents + closed_directions); closed_directions = distinct active "
        "task.negative_evidence direction keys + non-empty task.closed_dirs entries."
    ),
    "false_closure": (
        "a task.negative_evidence record with closure == 'closed' (or state == 'closed') that is later "
        "contradicted by a verified finding or an accepted flag (flag candidate correct/synced, arena solved, "
        "or flag_achieved fallback at finished_at). Contradicted = explicit invalidation/reopen reason "
        "mentioning verified/contradict/confirmed/reopen/翻案/证实, or a later verified/flag event whose "
        "structured scope (host/port/endpoints) is not provably a different direction; events after a "
        "non-contradiction invalidation (e.g. target version change) do not count. "
        "false_closure_rate = false_closures / closed_negative_directions; legacy closed_dirs have no "
        "closure timestamp and are excluded from this audit."
    ),
    "mainline_switches": (
        "len(task.exploit_builder.<task_id>.history) = archived mainlines (start_mainline/replace switches); "
        "mainline_bound_intent_rate = intents with payload.mainline_id / all intents."
    ),
    "oracle_unstable": (
        "any of: arena container_losses>=2; unhealthy_retries>=2; arena watch_exit target_unhealthy/container_lost; "
        "task terminal_reason target_unhealthy/container_lost; arena error containing '环境不稳'."
    ),
    "source_first_adherence": (
        "needed = source_first detected.needed or detected.strong; adhered = at least one observation/proof_ref "
        "recorded; not_needed = not detected; no_state = no source_first setting. Rate = adhered/needed."
    ),
}


# ---------------------------------------------------------------------------
# acceptance-first ("hard") scoring
# ---------------------------------------------------------------------------

def acceptance_metric_roles() -> dict[str, list[str]]:
    """硬验收评分下各指标的角色分类（纯元数据，可被 UI/报告直接引用）。

    **Primary** 只有：是否被平台接受（accepted）、accepted flag 数、期望 flag 数、
    平台 score、time-to-flag。其余候选/漏斗/行为指标一律 **informational**：
    它们仍可用于排障，但不参与硬验收的成功/失败判定。
    """
    return {
        "primary": ["accepted", "accepted_tasks", "acceptance_rate", "flags_accepted",
                    "expected_flags", "flags_completion_rate", "all_accepted", "score",
                    "score_per_task", "time_to_flag_s", "time_to_flag"],
        "informational": list(ACCEPTANCE_INFORMATIONAL_FIELDS),
    }


def compute_acceptance_score(
    snapshot_or_metrics: Mapping[str, Any],
    *,
    hard: bool = True,
) -> dict[str, Any]:
    """Acceptance-first scorecard: accepted flag / score / time-to-flag 为主 KPI。

    接受原始 snapshot，也接受 ``compute_ops_metrics()`` 的输出（幂等、可组合）。

    - ``accepted``（hard=True）= 平台 accepted flag（``flags_accepted > 0``）或
      arena 给出了分数（``arena_score > 0``）；仅凭自身宣告的
      ``flag_achieved``（如 terminal_reason=goals_proven）**不算** accepted，
      只作为 informational 的 ``declared_flag_achieved`` 保留。
    - primary：``accepted`` / ``flags_accepted`` / ``score`` / ``time_to_flag_s``
      （以及 aggregate 的 accepted_tasks / acceptance_rate / flags_completion_rate）。
    - informational：候选、verified、impact_proven、flag 候选/拒绝、intents、
      oracle 事件、mainline、false closure、source-first、耗时/token 等；全部带
      ``role: "informational", scored: False`` 标记，不参与成败判定。
    - ``hard=False`` 时退回 legacy 的 ``flag_achieved`` 口径，仅供对照诊断。

    纯函数：不修改入参；输出按 task_id 排序，确定性可复现。
    """
    if not isinstance(snapshot_or_metrics, Mapping):
        raise OpsDiagnosticsError("snapshot must be an object")
    per_task_raw = snapshot_or_metrics.get("per_task")
    overall_raw = snapshot_or_metrics.get("overall")
    if isinstance(per_task_raw, Mapping) and isinstance(overall_raw, Mapping):
        per_task: dict[str, Mapping[str, Any]] = {
            str(k): v for k, v in per_task_raw.items() if isinstance(v, Mapping)
        }
        overall: Mapping[str, Any] = overall_raw
    else:
        built, _meta = _build_per_task(snapshot_or_metrics)
        per_task = built
        overall = _aggregate_overall(per_task, snapshot_or_metrics)

    tasks: dict[str, dict[str, Any]] = {}
    total_flags = 0
    total_score = 0
    total_expected = 0
    has_expected = False
    ttf_values: list[float | None] = []
    for tid in sorted(per_task):
        m = per_task[tid]
        flags_accepted = max(0, _int_or_zero(m.get("flags_accepted")))
        score = max(0, _int_or_zero(m.get("arena_score")))
        declared = bool(m.get("flag_achieved"))
        # 硬口径只看平台接受结果：accepted flag 或平台给的 score。
        accepted = (flags_accepted > 0 or score > 0) if hard else declared
        raw_expected = m.get("expected_flags")
        expected = (
            max(0, int(raw_expected))
            if isinstance(raw_expected, (int, float)) and not isinstance(raw_expected, bool)
            else None
        )
        if expected is not None:
            has_expected = True
            total_expected += expected
        ttf = m.get("time_to_first_flag_s")
        if not isinstance(ttf, (int, float)) or isinstance(ttf, bool):
            ttf = None
        ttf_values.append(ttf)
        total_flags += flags_accepted
        total_score += score

        informational: dict[str, Any] = {"role": "informational", "scored": False}
        for key in ACCEPTANCE_INFORMATIONAL_FIELDS:
            if key == "declared_flag_achieved":
                informational[key] = declared
            elif key in m:
                informational[key] = m.get(key)
        tasks[tid] = {
            "task_id": tid,
            "accepted": accepted,
            "flags_accepted": flags_accepted,
            "expected_flags": expected,
            "declared_flag_achieved": declared,
            "score": score,
            "arena_score": score,
            "time_to_flag_s": ttf,
            "primary": {
                "accepted": accepted,
                "flags_accepted": flags_accepted,
                "score": score,
                "time_to_flag_s": ttf,
            },
            "informational": informational,
            "candidate_metrics_informational": True,
        }

    accepted_tasks = sum(1 for row in tasks.values() if row["accepted"])
    n = len(tasks)
    ttf_stats = _numeric_stats(ttf_values)
    overall_acceptance: dict[str, Any] = {
        "tasks": n,
        "accepted_tasks": accepted_tasks,
        "not_accepted_tasks": n - accepted_tasks,
        "acceptance_rate": _round(_rate(accepted_tasks, n), 6),
        "all_accepted": bool(n > 0 and accepted_tasks == n),
        "flags_accepted": total_flags,
        "expected_flags": total_expected if has_expected else None,
        "flags_completion_rate": (
            _round(_rate(total_flags, total_expected), 6)
            if has_expected and total_expected > 0 else None
        ),
        "score": total_score,
        "score_per_task": _round(_rate(total_score, n), 2),
        "time_to_flag_s": ttf_stats,
        "time_to_flag": ttf_stats,
    }
    info_overall: dict[str, Any] = {"role": "informational", "scored": False}
    info_overall["flags_rejected"] = sum(
        _int_or_zero(m.get("flags_rejected")) for m in per_task.values())
    info_overall["flags_picked"] = sum(
        _int_or_zero(m.get("flags_picked")) for m in per_task.values())
    for key in ("candidates", "verified", "impact_proven", "verified_rate",
                "impact_proven_rate", "impact_proven_given_verified", "flag_candidates",
                "flags_rejected", "flags_picked", "intents", "repeat_intent_rate",
                "oracle_events", "mainline_switches", "false_closure_rate",
                "source_first_adherence_rate", "wall_seconds", "token_used",
                "tokens_per_task"):
        if key in overall:
            info_overall[key] = overall.get(key)
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": ACCEPTANCE_KIND,
        "mode": "hard" if hard else "diagnostic",
        "hard": bool(hard),
        "primary_metrics": ["accepted", "flags_accepted", "score", "time_to_flag_s"],
        "informational_metrics": list(ACCEPTANCE_INFORMATIONAL_FIELDS),
        "metric_roles": acceptance_metric_roles(),
        "acceptance_rule": (
            "accepted = flags_accepted > 0 or arena_score > 0; "
            "declared flag_achieved is informational only."
        ),
        "overall": overall_acceptance,
        "informational": info_overall,
        "per_task": tasks,
    }


def compute_per_task_metrics(snapshot: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """``{task_id: metrics}`` sorted by task id for a snapshot mapping."""
    if not isinstance(snapshot, Mapping):
        raise OpsDiagnosticsError("snapshot must be an object")
    per_task, _ = _build_per_task(snapshot)
    return per_task


def compute_ops_metrics(
    snapshot: Mapping[str, Any],
    *,
    hard_score: bool = False,
) -> dict[str, Any]:
    """Compute per-task and overall funnel/behaviour metrics for a snapshot.

    ``hard_score=True`` additionally attaches an ``acceptance`` block
    (``compute_acceptance_score``) and a ``scoring`` marker: only accepted
    flag / score / time-to-flag are primary; candidate/funnel metrics are
    informational.  Legacy fields are kept unchanged for backward compatibility.
    """
    if not isinstance(snapshot, Mapping):
        raise OpsDiagnosticsError("snapshot must be an object")
    per_task, meta = _build_per_task(snapshot)
    overall = _aggregate_overall(per_task, snapshot)
    as_of = meta["as_of"]
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": METRICS_KIND,
        "as_of": _iso_or_none(as_of),
        "tasks": len(per_task),
        "per_task": per_task,
        "overall": overall,
        "definitions": _DEFINITIONS,
    }
    if hard_score:
        roles = acceptance_metric_roles()
        payload["acceptance"] = compute_acceptance_score(payload, hard=True)
        payload["scoring"] = {
            "mode": "hard",
            "primary_metrics": roles["primary"],
            "informational_metrics": roles["informational"],
            "candidate_metrics_role": "informational",
        }
    return _with_fingerprint(payload)


# ---------------------------------------------------------------------------
# consistency audit


def _issue(
    check_id: str,
    code: str,
    severity: str,
    message: str,
    *,
    targets: Iterable[Any] | None = None,
    evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    clean_targets = sorted({str(x) for x in (targets or []) if str(x).strip()})
    return {
        "check_id": check_id,
        "code": code,
        "severity": severity,
        "message": message,
        "targets": clean_targets,
        "evidence": dict(evidence or {}),
    }


def _make_check(
    check_id: str,
    title: str,
    *,
    issues: Iterable[dict[str, Any]] = (),
    evidence: Mapping[str, Any] | None = None,
    detail: str = "",
    skipped_reason: str | None = None,
) -> dict[str, Any]:
    issue_list = list(issues)
    if skipped_reason is not None:
        return {
            "id": check_id,
            "title": title,
            "status": "skip",
            "severity": "info",
            "detail": skipped_reason,
            "evidence": dict(evidence or {}),
            "issues": [],
        }
    severities = {i["severity"] for i in issue_list}
    if "critical" in severities:
        status, severity = "fail", "critical"
    elif "warning" in severities:
        status, severity = "warn", "warning"
    else:
        status, severity = "pass", "info"
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "severity": severity,
        "detail": detail or ("ok" if not issue_list else f"{len(issue_list)} issue(s)"),
        "evidence": dict(evidence or {}),
        "issues": issue_list,
    }


def _unstable_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _recovery_catalog() -> dict[str, dict[str, Any]]:
    """Advisory recovery recipes keyed by issue code (never executed by this module)."""
    inspect = "inspect"
    operator = "operator"
    return {
        "db_running_without_arena_item": {
            "priority": "P0",
            "action": "reconcile_db_running_without_arena_slot",
            "why": (
                "DB reports running task(s) with no matching running/starting arena item; these may be "
                "orphan server-side tasks or stale DB status."
            ),
            "mutating": True,
            "steps": [
                (inspect, "Re-run the read-only audit to confirm the mismatch is persistent: "
                          "`python -m qsight.core.eval_ops audit --db <db> --tmp-dir <tmp>`."),
                (inspect, "Read-only: GET {base}/api/tsec/status and compare running item task_ids with "
                          "DB running ids: {targets}. Check each task's updated_at / rounds for recent progress."),
                (operator, "Only after confirming a task is stale and owns no live container, an operator may "
                           "POST {base}/api/tasks/<task_id>/control with "
                           "{\"action\":\"stop\",\"reason\":\"eval_ops_reconcile\"}. Never run automatically."),
            ],
        },
        "arena_active_without_db_running": {
            "priority": "P0",
            "action": "verify_orphan_container_before_release",
            "why": (
                "Arena has running/starting item(s) whose DB task is not running (missing or terminal); "
                "this is the primary orphan-container signal."
            ),
            "mutating": True,
            "steps": [
                (inspect, "Read-only: GET {base}/api/tsec/status and inspect item(s) {targets}: status, "
                          "task_id, addr, updated_at. Confirm the referenced DB task state and that no other "
                          "running item owns the same container."),
                (inspect, "Read-only: check keeper/guard state and recent logs before changing anything; "
                          "avoid closing a container that a just-restarted task is adopting."),
                (operator, "If and only if the item is confirmed stale/orphan, an operator may "
                           "POST {base}/api/tsec/close?code=<code> (or let arena's own orphan cleanup run). "
                           "Never automated by eval_ops."),
            ],
        },
        "arena_active_without_task_id": {
            "priority": "P1",
            "action": "observe_active_item_without_task_id",
            "why": "An active arena item has no task_id yet; it may be a transient start or lost bookkeeping.",
            "mutating": False,
            "steps": [
                (inspect, "Re-audit after 30-60s. If the item is still running/starting without a task_id, "
                          "inspect {base}/api/tsec/status and arena logs read-only; do not close it automatically."),
            ],
        },
        "db_running_exceeds_capacity": {
            "priority": "P0",
            "action": "review_running_tasks_over_arena_capacity",
            "why": "More DB tasks are running than the arena's max_concurrent; extra tasks may be orphan or stale.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: list DB running tasks and arena running/starting items; map each running "
                          "task to a container and check updated_at for progress."),
                (operator, "Only after operator review may confirmed-stale extra tasks be stopped via the task "
                           "control API; do not mass-kill and do not restart the server from this diagnostic."),
            ],
        },
        "arena_active_exceeds_capacity": {
            "priority": "P0",
            "action": "review_arena_active_items_over_capacity",
            "why": "Arena exposes more running/starting items than max_concurrent; possible duplicate starts or orphan containers.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: compare active item task_ids/addr with DB running tasks and server status; "
                          "look for duplicate task_ids or items whose DB task is terminal."),
                (operator, "If a duplicate/orphan is confirmed, operator may close only that code via "
                           "POST {base}/api/tsec/close?code=<code>; keep legitimate running tasks untouched."),
            ],
        },
        "server_unreachable": {
            "priority": "P0",
            "action": "restore_server_health_via_keeper",
            "why": "The read-only /api/health probe failed, so the server-side running-task view cannot be verified.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: retry GET {base}/api/health and inspect the keeper log/state; "
                          "do not start a second server while one may still be alive."),
                (inspect, "The existing keeper is designed to restart the server; check whether it is alive and "
                          "whether a restart is already in progress."),
                (operator, "If keeper is not handling it, operator may restart the server at a safe point; "
                           "eval_ops itself never restarts or kills processes."),
            ],
        },
        "server_without_db_running": {
            "priority": "P0",
            "action": "reconcile_server_running_without_db_task",
            "why": "Server-side arena reports running item(s) whose task is not running in the DB.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: fetch /api/tsec/status and compare each active item's task_id/addr with "
                          "DB tasks; inspect task status/updated_at and arena item updated_at."),
                (operator, "After confirming the task is terminal/missing, operator may reconcile via "
                           "POST {base}/api/tsec/close?code=<code> after checking no container is still in use."),
            ],
        },
        "db_without_server_running": {
            "priority": "P0",
            "action": "reconcile_db_running_missing_from_server",
            "why": "DB running tasks are not present among server-side active arena items.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: verify the server probe snapshot is fresh and /api/tsec/status is reachable; "
                          "check whether the tasks just finished and the DB is awaiting reconciliation."),
                (operator, "If confirmed stale after grace period, operator may stop the affected task via "
                           "POST {base}/api/tasks/<task_id>/control (operator-confirmed only)."),
            ],
        },
        "server_vs_arena_state_mismatch": {
            "priority": "P2",
            "action": "compare_server_memory_with_persisted_arena_state",
            "why": (
                "In-memory server arena state differs from the persisted bench.tsec.state; this can be a normal "
                "short save lag, or a real divergence."
            ),
            "mutating": False,
            "steps": [
                (inspect, "Re-sample both views after 10-15s (arena persists state at most every 5s); only a "
                          "persistent difference matters."),
                (inspect, "If persistent, inspect server log and keep the server's in-memory state as the live view; "
                          "do not overwrite the settings row while the server is running."),
            ],
        },
        "arena_running_flag_mismatch": {
            "priority": "P1",
            "action": "inspect_arena_running_flag_vs_items",
            "why": "arena_state.running disagrees with the presence of active/db-running tasks; possibly a transitional or stale state.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: check /api/tsec/status running flag, stop_reason, and item/DB running sets; "
                          "re-audit shortly to separate a transition from a stuck state."),
            ],
        },
        "arena_state_unavailable": {
            "priority": "P1",
            "action": "restore_arena_state_visibility",
            "why": "The DB reports running tasks but no persisted arena state was found, so arena/DB consistency cannot be verified.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: GET {base}/api/tsec/status (if the server is up) and inspect whether "
                          "bench.tsec.state is missing from settings; capture a snapshot for offline audit."),
                (operator, "Do not edit benchmark tasks or force a new round from diagnostics; fix visibility first "
                           "and only then consider operator-led recovery."),
            ],
        },
        "keeper_round_stale": {
            "priority": "P1",
            "action": "verify_keeper_round_start",
            "why": "Keeper's round_start differs by more than 5 minutes from the earliest task; the keeper may be tracking a previous round.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: compare tmp/eval_keeper_state.json round_start with MIN(tasks.created_at); "
                          "check keeper log for a start/reset line. Do not edit the DB."),
                (operator, "If the keeper is confirmed stale, an operator may restart the keeper so it derives "
                           "round_start from the DB; do not delete state files without operator review."),
            ],
        },
        "keeper_round_missing": {
            "priority": "P2",
            "action": "inspect_keeper_state_file",
            "why": "Keeper state exists but has no round_start; window tracking / release-set reset may be unreliable.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect tmp/eval_keeper_state.json and keeper log; confirm the keeper is "
                          "running and reached its start block."),
            ],
        },
        "guard_pid_not_alive": {
            "priority": "P1",
            "action": "restore_sched_guard_process",
            "why": "The guard pid recorded by the keeper is not alive; slot refill and release fallback are not running.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: verify the pid via tasklist and check keeper log for a restart attempt; "
                          "the keeper normally restarts the guard within ~60s."),
                (operator, "If it stays down, an operator may start the existing tmp/sched_guard.py; "
                           "do not kill the keeper or arena to do so."),
            ],
        },
        "guard_pid_missing": {
            "priority": "P2",
            "action": "inspect_keeper_guard_tracking",
            "why": "Keeper state has no guard_pid; the keeper may not be tracking/restarting the guard.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect keeper state/log; confirm whether the guard was started by this keeper."),
            ],
        },
        "guard_round_mismatch": {
            "priority": "P1",
            "action": "align_guard_release_round",
            "why": (
                "guard_round.txt differs from keeper round_start; the guard may reset its released set on the next "
                "loop and/or treat this round's releases as stale."
            ),
            "mutating": False,
            "steps": [
                (inspect, "Read-only: compare tmp/guard_round.txt and keeper round_start; inspect guard log for "
                          "'new round, reset released' lines."),
                (operator, "If persistent, operator may restart the guard after confirming both round values; "
                           "do not rewrite the released set blindly."),
            ],
        },
        "guard_round_missing": {
            "priority": "P2",
            "action": "inspect_guard_round_file",
            "why": "Guard state exists without a round marker; release-set reset behavior cannot be verified.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect tmp/guard_round.txt and tmp/sched_guard.log; confirm the guard "
                          "is alive and has completed at least one loop."),
            ],
        },
        "orphan_container_candidate": {
            "priority": "P0",
            "action": "verify_and_release_orphan_container",
            "why": "An arena item is still active but its DB task is not running; a container may be orphaned.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: GET {base}/api/tsec/status and inspect {targets}: status, task_id, addr, "
                          "updated_at; confirm the DB task is terminal/missing and no other item shares the container."),
                (inspect, "Read-only: check keeper/guard logs and the released marker list to avoid closing a "
                          "container that was just adopted by a restarted task."),
                (operator, "After confirmation, an operator may release the specific code via "
                           "POST {base}/api/tsec/close?code=<code>. eval_ops never closes or kills anything."),
            ],
        },
        "terminal_item_not_released": {
            "priority": "P0",
            "action": "release_confirmed_terminal_container",
            "why": "A solved/failed arena item still has a container address but is absent from the guard released set; the slot may be leaked.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: verify the item result is durably recorded (solved/failed, flags/accepted state) "
                          "and compare with the guard released set and sched_guard.log."),
                (inspect, "Read-only: check that the code is not currently running under a new attempt/task before "
                          "releasing its old container."),
                (operator, "If confirmed, an operator may POST {base}/api/tsec/close?code=<code> for {targets} "
                           "and let the guard/arena record it; never automated."),
            ],
        },
        "stale_release_marker": {
            "priority": "P1",
            "action": "review_stale_guard_released_markers",
            "why": (
                "Codes marked released by the guard are active/queued again in the current round; the marker can "
                "suppress release of a new container for the same code."
            ),
            "mutating": True,
            "steps": [
                (inspect, "Read-only: inspect the current arena status for {targets}; confirm whether each code is "
                          "queued/running under a new attempt and whether an old container is actually closed."),
                (operator, "After confirming the old container is closed and the code is active again, an operator "
                           "may remove that code from tmp/sched_released.json (with the guard paused or aware). "
                           "Do not clear the whole file; never automated."),
            ],
        },
        "duplicate_arena_item_code": {
            "priority": "P0",
            "action": "resolve_duplicate_arena_item_entries",
            "why": "The arena items list contains duplicate code entries; running/waiting checks may double-count and release may target the wrong entry.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: dump the duplicate entries for {targets} and compare task_id/status/updated_at; "
                          "prefer the live /api/tsec/status view."),
                (operator, "If the live server is healthy, let arena reconcile; avoid editing settings or closing "
                           "containers until duplicates are understood (operator-confirmed)."),
            ],
        },
        "waiting_slot_duplicate_task": {
            "priority": "P0",
            "action": "deduplicate_waiting_slot_entries",
            "why": "Multiple waiting_slot entries reference the same task; a duplicate start/enqueue can leak a slot.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: inspect {targets} in /api/tsec/status and DB task status; confirm whether a "
                          "container is already running for the task."),
                (inspect, "Read-only: check sched_guard.log for repeated enqueue/close lines around the affected codes."),
                (operator, "Only after confirming no legitimate running container, an operator may close the "
                           "duplicate code via POST {base}/api/tsec/close?code=<code>. Keep at most one waiter."),
            ],
        },
        "waiting_slot_while_task_running": {
            "priority": "P1",
            "action": "inspect_waiting_slot_for_running_task",
            "why": "A waiting_slot item references a task that is already running in the DB; bookkeeping is duplicated.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: compare the waiting item with the running item/container for task(s) "
                          "{targets}; do not close the running container or stop the task."),
                (inspect, "Wait for the running atttempt to finish or for the waiting item to be reconciled by the "
                          "arena; re-audit to confirm it clears."),
            ],
        },
        "waiting_slot_for_terminal_task": {
            "priority": "P1",
            "action": "reconcile_stale_waiting_slot_item",
            "why": "A waiting_slot item references a DB task that is already terminal; it will never be started under that task.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect {targets} and confirm the DB task is terminal; check whether the "
                          "waiting item is merely a stale attempt record."),
                (inspect, "Re-audit after the next arena cycle; if persistent, an operator may requeue the challenge "
                          "for a fresh attempt via the normal UI/API (not by editing DB state)."),
            ],
        },
        "waiting_slot_for_missing_task": {
            "priority": "P1",
            "action": "reconcile_waiting_slot_with_missing_task",
            "why": "A waiting_slot item references a task_id that does not exist in the DB.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect {targets} and search DB tasks for the referenced id; check server "
                          "logs for a create-task failure."),
                (inspect, "Do not enqueue duplicates while the item is in waiting_slot; re-audit after arena cycles."),
            ],
        },
        "waiting_slot_backlog": {
            "priority": "P2",
            "action": "review_waiting_slot_backlog",
            "why": "More waiting_slot items exist than the arena concurrency capacity; this may indicate slots are not being released.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect running items and guard released set / logs for terminal-but-unreleased "
                          "codes; review orphan container findings in the same audit."),
            ],
        },
        # -- final ledger (docs/350 §5.8): platform challenges ↔ arena items ↔ tasks DB
        "missing_arena_items": {
            "priority": "P1",
            "action": "final_reconcile_missing_arena_items",
            "why": "Platform challenge(s) have no arena item; the final ledger is incomplete until the missing items are written.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: `python -m qsight.core.eval_reconcile audit --db <db> "
                          "--platform-file <saved /challenges JSON>` and review missing_arena_items: {targets}."),
                (operator, "With the window closed, an operator runs `python -m qsight.core.eval_reconcile apply "
                           "--db <db> --platform-file <file>` (single transaction, backup + verification). "
                           "Never hand-edit bench.tsec.state."),
            ],
        },
        "extra_arena_items": {
            "priority": "P1",
            "action": "final_reconcile_extra_arena_items",
            "why": "Arena item(s) are not in the platform challenge list; the platform list is the authoritative universe.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: inspect item(s) {targets}; confirm the platform list is complete and current."),
                (operator, "Let `python -m qsight.core.eval_reconcile apply` archive them under "
                           "state.reconciled_orphan_items (removed from items) instead of hand-deleting state."),
            ],
        },
        "orphan_tasks": {
            "priority": "P1",
            "action": "final_reconcile_orphan_tasks",
            "why": "Active DB task(s) are not represented by the platform list / arena items (no matching arena item or duplicate for a code).",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: inspect active task(s) {targets} and their titles/codes; confirm they are not a live arena job."),
                (operator, "After the window is closed, `python -m qsight.core.eval_reconcile apply` closes them "
                           "(stopped + final_reconcile_* reason) and releases their lease/queue rows. "
                           "Terminal historical rows are preserved."),
            ],
        },
        "ledger_conflicts": {
            "priority": "P0",
            "action": "review_final_ledger_conflicts",
            "why": "Platform says a challenge is not completed while local state (solved arena item / done task) says solved; auto-apply refuses to rewrite solved evidence.",
            "mutating": False,
            "steps": [
                (inspect, "Read-only: inspect code(s) {targets} in the platform /challenges payload, arena item and task terminal_reason; "
                          "verify the submitted flags/score."),
                (operator, "Resolve the factual disagreement first (e.g. confirm platform score for e1-02), then re-run "
                           "`python -m qsight.core.eval_reconcile audit`."),
            ],
        },
        "dangling_item_task_ids": {
            "priority": "P2",
            "action": "final_reconcile_dangling_item_refs",
            "why": "An arena item references a task_id that is missing or belongs to a different challenge code.",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: inspect item task_id reference(s) {targets} against the tasks table."),
                (operator, "`python -m qsight.core.eval_reconcile apply` re-links to the canonical task or clears the stale id."),
            ],
        },
        "running_tasks_at_finalize": {
            "priority": "P0",
            "action": "final_reconcile_running_tasks",
            "why": "Task(s) would still be active after final reconciliation (conflicted or unlinked).",
            "mutating": True,
            "steps": [
                (inspect, "Read-only: inspect active task(s) {targets}; resolve any ledger conflict first."),
                (operator, "Re-run `python -m qsight.core.eval_reconcile apply` after conflicts are resolved."),
            ],
        },
    }


def _recovery_spec(code: str) -> dict[str, Any]:
    catalog = _recovery_catalog()
    if code in catalog:
        return catalog[code]
    return {
        "priority": "P2",
        "action": "manual_review",
        "why": "Unclassified consistency issue; review the check evidence before acting.",
        "mutating": False,
        "steps": [
            ("inspect", "Read-only: inspect the check evidence and re-run the audit to confirm the issue persists."),
        ],
    }


def _build_recovery_plan(
    issues: Sequence[Mapping[str, Any]],
    *,
    base_url: str = "http://127.0.0.1:8787",
) -> dict[str, Any]:
    """Turn issues into an ordered, advisory-only recovery plan (never executed)."""
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    grouped: dict[str, dict[str, Any]] = {}
    for issue in issues:
        code = str(issue.get("code") or "")
        if not code:
            continue
        slot = grouped.setdefault(code, {"targets": set(), "severity": set(), "messages": []})
        slot["targets"].update(str(t) for t in _as_list(issue.get("targets")) if str(t).strip())
        slot["severity"].add(str(issue.get("severity") or "warning"))
        slot["messages"].append(str(issue.get("message") or ""))
    steps: list[dict[str, Any]] = []
    ordered = sorted(grouped.items(), key=lambda kv: (order.get(_recovery_spec(kv[0])["priority"], 9), kv[0]))
    for index, (code, slot) in enumerate(ordered, start=1):
        spec = _recovery_spec(code)
        targets = sorted(slot["targets"])
        shown = targets[:_MAX_RECOVERY_TARGETS]
        target_one = shown[0] if shown else "<target>"
        target_csv = ", ".join(shown) if shown else "<target>"
        rendered_steps = []
        for kind, text in spec["steps"]:
            rendered = (
                str(text)
                .replace("{base}", base_url.rstrip("/"))
                .replace("{targets}", target_csv)
                .replace("{target}", target_one)
            )
            rendered_steps.append(
                {
                    "kind": kind,
                    "description": rendered,
                    "mutating": kind == "operator",
                    "auto_execute": False,
                }
            )
        steps.append(
            {
                "id": f"R{index}",
                "priority": spec["priority"],
                "code": code,
                "action": spec["action"],
                "targets": shown,
                "targets_truncated": max(0, len(targets) - len(shown)),
                "why": spec["why"],
                "mutating": bool(spec["mutating"]),
                "auto_execute": False,
                "requires_operator_confirmation": True,
                "severity": "critical" if "critical" in slot["severity"] else "warning",
                "steps": rendered_steps,
            }
        )
    notes = [
        "Advisory only: no step was executed, no task was stopped and no container was closed.",
        "Read-only checks come first; every mutating API/CLI action requires explicit operator confirmation.",
        "Re-run this audit after each operator action and stop if the issue is resolved.",
    ]
    if not steps:
        notes.insert(0, "No inconsistencies were found; no recovery action is suggested.")
    return {
        "mode": "advisory_only",
        "auto_execute": False,
        "requires_operator_confirmation": True,
        "mutating": any(step["mutating"] for step in steps),
        "base_url": base_url.rstrip("/"),
        "steps": steps,
        "notes": notes,
    }


def audit_consistency(
    snapshot: Mapping[str, Any],
    *,
    guard_pid_alive: bool | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Audit runtime state against DB running tasks; return issues + safe recovery plan.

    The function is pure: it only reads the supplied snapshot mapping.  No
    network call, process check, file write, task stop or container close is
    performed here.
    """
    if not isinstance(snapshot, Mapping):
        raise OpsDiagnosticsError("snapshot must be an object")
    snap = snapshot
    if guard_pid_alive is None:
        guard_pid_alive = _unstable_or_none(snap.get("guard_pid_alive"))

    tasks = [dict(t) for t in _as_list(snap.get("tasks")) if isinstance(t, Mapping) and _task_id(t)]
    tasks_by_id = {_task_id(t): t for t in tasks}
    db_running = sorted(_task_id(t) for t in tasks if _norm(t.get("status")) == "running")
    db_running_set = set(db_running)
    task_status = Counter(_norm(t.get("status")) or "unknown" for t in tasks)

    arena_state = snap.get("arena_state") if isinstance(snap.get("arena_state"), Mapping) else None
    arena_items, duplicate_codes, malformed_codes = _arena_items(arena_state)
    arena_by_code: dict[str, dict[str, Any]] = {}
    for item in arena_items:
        arena_by_code.setdefault(str(item.get("code") or ""), item)
    status_counts = _arena_status_counts(arena_items)
    active_items = [it for it in arena_items if _norm(it.get("status")) in ACTIVE_ARENA_STATUSES]
    active_task_ids = sorted({str(it.get("task_id")) for it in active_items if it.get("task_id")})
    waiting_items = [it for it in arena_items if _norm(it.get("status")) == WAITING_STATUS]
    arena_running_count = sum(1 for it in arena_items if _norm(it.get("status")) == "running")
    arena_starting_count = sum(1 for it in arena_items if _norm(it.get("status")) == "starting")

    keeper_state = snap.get("keeper_state") if isinstance(snap.get("keeper_state"), Mapping) else None
    guard_state = _normalize_guard_state(snap.get("guard_state"))
    released_set: set[str] | None = set(guard_state["released"]) if guard_state is not None else None
    server_status = normalize_server_status(snap.get("server_status"))
    srv_tsec = _server_tsec(server_status)
    srv_active_ids = _server_active_task_ids(srv_tsec) if srv_tsec is not None else None

    checks: list[dict[str, Any]] = []
    all_issues: list[dict[str, Any]] = []

    def add(check: dict[str, Any]) -> None:
        checks.append(check)
        all_issues.extend(check["issues"])

    # -- check: arena item key sanity (duplicate / malformed entries) --------
    key_issues: list[dict[str, Any]] = []
    if duplicate_codes:
        key_issues.append(
            _issue(
                "arena_item_keys",
                "duplicate_arena_item_code",
                "critical",
                f"arena items contain duplicate code entries: {', '.join(duplicate_codes)}",
                targets=duplicate_codes,
                evidence={"duplicate_codes": duplicate_codes},
            )
        )
    if malformed_codes:
        key_issues.append(
            _issue(
                "arena_item_keys",
                "malformed_arena_item",
                "warning",
                f"arena items contain non-object entries: {', '.join(malformed_codes)}",
                targets=malformed_codes,
                evidence={"malformed_codes": malformed_codes},
            )
        )
    add(
        _make_check(
            "arena_item_keys",
            "arena item keys are unique and well-formed",
            issues=key_issues,
            evidence={"item_count": len(arena_items), "duplicate_codes": duplicate_codes},
            skipped_reason=None if arena_state is not None else "arena state not available",
        )
    )

    # -- check: DB running tasks vs arena active items -----------------------
    c1_issues: list[dict[str, Any]] = []
    capacity = _int_or_zero((arena_state or {}).get("max_concurrent"))
    arena_flag = (arena_state or {}).get("running") if arena_state is not None else None
    if arena_state is None:
        if db_running:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "arena_state_unavailable",
                    "warning",
                    f"DB reports {len(db_running)} running task(s) but no arena state is available to verify them",
                    targets=db_running,
                    evidence={"db_running": db_running},
                )
            )
        add(
            _make_check(
                "db_running_vs_arena",
                "DB running tasks agree with arena active items",
                issues=c1_issues,
                evidence={"db_running": db_running},
                skipped_reason=None if db_running else "no DB running tasks and no arena state",
            )
        )
    else:
        db_without_arena = sorted(db_running_set - set(active_task_ids))
        arena_without_db = sorted(set(active_task_ids) - db_running_set)
        no_task_active = sorted(str(it.get("code")) for it in active_items if not it.get("task_id"))
        if db_without_arena:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "db_running_without_arena_item",
                    "critical",
                    f"{len(db_without_arena)} DB running task(s) have no arena running/starting item: "
                    f"{', '.join(db_without_arena)}",
                    targets=db_without_arena,
                    evidence={
                        "db_running": db_running,
                        "arena_active_task_ids": active_task_ids,
                        "db_running_without_arena": db_without_arena,
                    },
                )
            )
        if arena_without_db:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "arena_active_without_db_running",
                    "critical",
                    f"{len(arena_without_db)} arena active task(s) are not running in the DB: "
                    f"{', '.join(arena_without_db)}",
                    targets=arena_without_db,
                    evidence={
                        "db_running": db_running,
                        "arena_active_task_ids": active_task_ids,
                        "arena_active_without_db": arena_without_db,
                    },
                )
            )
        if no_task_active:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "arena_active_without_task_id",
                    "warning",
                    f"{len(no_task_active)} arena active item(s) have no task_id: {', '.join(no_task_active)}",
                    targets=no_task_active,
                    evidence={"codes": no_task_active},
                )
            )
        if isinstance(arena_flag, bool) and arena_flag is False and active_items:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "arena_running_flag_mismatch",
                    "warning",
                    f"arena.running is false while {len(active_items)} item(s) are running/starting",
                    targets=[str(it.get("code")) for it in active_items],
                    evidence={"arena_running_flag": arena_flag, "active_codes": [str(it.get("code")) for it in active_items]},
                )
            )
        elif isinstance(arena_flag, bool) and arena_flag is True and not active_items and db_running:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "arena_running_flag_mismatch",
                    "warning",
                    "arena.running is true but no arena item is running/starting while DB reports running tasks",
                    targets=db_running,
                    evidence={"arena_running_flag": arena_flag, "db_running": db_running},
                )
            )
        if capacity and len(db_running) > capacity:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "db_running_exceeds_capacity",
                    "critical",
                    f"DB running task count {len(db_running)} exceeds arena max_concurrent {capacity}",
                    targets=db_running,
                    evidence={"db_running": len(db_running), "max_concurrent": capacity},
                )
            )
        if capacity and len(active_items) > capacity:
            c1_issues.append(
                _issue(
                    "db_running_vs_arena",
                    "arena_active_exceeds_capacity",
                    "critical",
                    f"arena active item count {len(active_items)} exceeds max_concurrent {capacity}",
                    targets=[str(it.get("code")) for it in active_items],
                    evidence={"active_items": len(active_items), "max_concurrent": capacity},
                )
            )
        add(
            _make_check(
                "db_running_vs_arena",
                "DB running tasks agree with arena active items",
                issues=c1_issues,
                evidence={
                    "db_running": db_running,
                    "arena_running": sorted(
                        str(it.get("task_id")) for it in arena_items
                        if _norm(it.get("status")) == "running" and it.get("task_id")
                    ),
                    "arena_starting": sorted(
                        str(it.get("task_id")) for it in arena_items
                        if _norm(it.get("status")) == "starting" and it.get("task_id")
                    ),
                    "arena_running_flag": arena_flag,
                    "arena_queue_len": (arena_state or {}).get("queue_len"),
                    "max_concurrent": capacity or None,
                    "arena_status_counts": status_counts,
                },
                detail=(
                    f"DB running={len(db_running)}; arena running={arena_running_count}"
                    f" (+starting={arena_starting_count}); max_concurrent={capacity or 'n/a'}"
                ),
            )
        )

    # -- checks: server probe (optional, never required for purity) ----------
    alive = _server_alive(server_status)
    if server_status is None:
        add(
            _make_check(
                "server_reachable",
                "server health probe is reachable",
                skipped_reason="server probe not supplied (use --server-url or --server-status)",
                evidence={"server_status_supplied": False},
            )
        )
    else:
        srv_issues: list[dict[str, Any]] = []
        srv_evidence = {
            "base_url": server_status.get("base_url") if isinstance(server_status, Mapping) else None,
            "alive": alive,
            "checked_at": server_status.get("checked_at"),
            "health": server_status.get("health"),
            "errors": _as_list(server_status.get("errors")),
        }
        if alive is False:
            srv_issues.append(
                _issue(
                    "server_reachable",
                    "server_unreachable",
                    "critical",
                    "server /api/health probe failed; server-side running-task view cannot be verified",
                    evidence=srv_evidence,
                )
            )
        add(
            _make_check(
                "server_reachable",
                "server health probe is reachable",
                issues=srv_issues,
                evidence=srv_evidence,
                detail="health ok" if alive else "",
                skipped_reason=None if alive is not None else "captured server status has no health/alive flag",
            )
        )

    if srv_tsec is None:
        add(
            _make_check(
                "server_vs_db_running",
                "server-side active arena items agree with DB running tasks",
                skipped_reason="server tsec status not supplied",
                evidence={"server_status_supplied": server_status is not None},
            )
            if server_status is None
            else _make_check(
                "server_vs_db_running",
                "server-side active arena items agree with DB running tasks",
                skipped_reason="server status has no tsec status payload",
            )
        )
    else:
        srv_issues = []
        srv_set = set(srv_active_ids or [])
        srv_without_db = sorted(srv_set - db_running_set)
        db_without_srv = sorted(db_running_set - srv_set)
        server_state = srv_tsec.get("state") if isinstance(srv_tsec.get("state"), Mapping) else {}
        srv_items, _, _ = _arena_items({"items": server_state.get("items")})
        no_task_srv = sorted(
            str(it.get("code")) for it in srv_items
            if _norm(it.get("status")) in ACTIVE_ARENA_STATUSES and not it.get("task_id")
        )
        if srv_without_db:
            srv_issues.append(
                _issue(
                    "server_vs_db_running",
                    "server_without_db_running",
                    "critical",
                    f"server reports {len(srv_without_db)} active task(s) not running in DB: "
                    f"{', '.join(srv_without_db)}",
                    targets=srv_without_db,
                    evidence={"server_active_task_ids": sorted(srv_set), "db_running": db_running},
                )
            )
        if db_without_srv:
            srv_issues.append(
                _issue(
                    "server_vs_db_running",
                    "db_without_server_running",
                    "critical",
                    f"{len(db_without_srv)} DB running task(s) are absent from the server's active items: "
                    f"{', '.join(db_without_srv)}",
                    targets=db_without_srv,
                    evidence={"server_active_task_ids": sorted(srv_set), "db_running": db_running},
                )
            )
        if no_task_srv:
            srv_issues.append(
                _issue(
                    "server_vs_db_running",
                    "server_active_without_task_id",
                    "warning",
                    f"server active item(s) without task_id: {', '.join(no_task_srv)}",
                    targets=no_task_srv,
                    evidence={"codes": no_task_srv},
                )
            )
        add(
            _make_check(
                "server_vs_db_running",
                "server-side active arena items agree with DB running tasks",
                issues=srv_issues,
                evidence={
                    "db_running": db_running,
                    "server_active_task_ids": sorted(srv_set),
                    "server_running_flag": srv_tsec.get("running"),
                    "server_queue_len": server_state.get("queue_len"),
                },
                detail=f"DB running={len(db_running)}; server active={len(srv_set)}",
            )
        )

    if arena_state is None or srv_tsec is None:
        add(
            _make_check(
                "server_vs_arena_state",
                "server in-memory arena state agrees with persisted arena state",
                skipped_reason="both server tsec status and persisted arena state are required",
            )
        )
    else:
        server_state = srv_tsec.get("state") if isinstance(srv_tsec.get("state"), Mapping) else {}
        srv_items, srv_dups, _ = _arena_items({"items": server_state.get("items")})
        srv_by_code: dict[str, dict[str, Any]] = {}
        for item in srv_items:
            srv_by_code.setdefault(str(item.get("code")), item)
        persisted_by_code = {str(it.get("code")): it for it in arena_items}
        only_server = sorted(set(srv_by_code) - set(persisted_by_code))
        only_persisted = sorted(set(persisted_by_code) - set(srv_by_code))
        status_diff = []
        for code in sorted(set(srv_by_code) & set(persisted_by_code)):
            s_status = _norm(srv_by_code[code].get("status"))
            p_status = _norm(persisted_by_code[code].get("status"))
            if s_status != p_status:
                status_diff.append({"code": code, "server": s_status, "persisted": p_status})
        srv_queue = server_state.get("queue_len")
        p_queue = (arena_state or {}).get("queue_len")
        srv_flag = srv_tsec.get("running")
        p_flag = (arena_state or {}).get("running")
        mismatches: list[dict[str, Any]] = []
        if only_server or only_persisted or status_diff:
            mismatches.append(
                {
                    "only_in_server": only_server,
                    "only_in_persisted": only_persisted,
                    "status_diff": status_diff,
                }
            )
        if srv_queue != p_queue:
            mismatches.append({"queue_len": {"server": srv_queue, "persisted": p_queue}})
        if srv_flag != p_flag:
            mismatches.append({"running_flag": {"server": srv_flag, "persisted": p_flag}})
        sv_issues: list[dict[str, Any]] = []
        if mismatches:
            targets = sorted(set(only_server) | set(only_persisted) | {d["code"] for d in status_diff})
            sv_issues.append(
                _issue(
                    "server_vs_arena_state",
                    "server_vs_arena_state_mismatch",
                    "warning",
                    "server in-memory arena state differs from persisted bench.tsec.state "
                    f"(items only-server={len(only_server)}, only-persisted={len(only_persisted)}, "
                    f"status-diff={len(status_diff)}; queue={srv_queue} vs {p_queue}; "
                    f"running={srv_flag} vs {p_flag})",
                    targets=targets,
                    evidence={
                        "only_in_server": only_server,
                        "only_in_persisted": only_persisted,
                        "status_diff": status_diff,
                        "queue_len": {"server": srv_queue, "persisted": p_queue},
                        "running_flag": {"server": srv_flag, "persisted": p_flag},
                        "server_duplicate_codes": srv_dups,
                    },
                )
            )
        add(
            _make_check(
                "server_vs_arena_state",
                "server in-memory arena state agrees with persisted arena state",
                issues=sv_issues,
                evidence={
                    "server_items": len(srv_items),
                    "persisted_items": len(arena_items),
                    "only_in_server": only_server,
                    "only_in_persisted": only_persisted,
                    "status_diff_count": len(status_diff),
                    "queue_len": {"server": srv_queue, "persisted": p_queue},
                    "running_flag": {"server": srv_flag, "persisted": p_flag},
                },
                detail="in-memory and persisted views match"
                if not mismatches
                else "views differ (may be a normal <=5s persistence lag; re-sample)",
            )
        )

    # -- checks: keeper round / guard pid / guard round ----------------------
    keeper_issues: list[dict[str, Any]] = []
    if keeper_state is None:
        add(
            _make_check(
                "keeper_round",
                "keeper round_start matches the DB round",
                skipped_reason="keeper state not found",
            )
        )
    else:
        keeper_round = _parse_ts(keeper_state.get("round_start"))
        db_round = _first_ts(t.get("created_at") for t in tasks)
        k_evidence = {
            "keeper_round_start": keeper_state.get("round_start"),
            "db_round_start": _iso_or_none(db_round),
        }
        if keeper_round is None:
            keeper_issues.append(
                _issue(
                    "keeper_round",
                    "keeper_round_missing",
                    "warning",
                    "keeper state has no parseable round_start",
                    evidence=k_evidence,
                )
            )
        elif db_round is not None and abs((keeper_round - db_round).total_seconds()) > _ROUND_TOLERANCE_S:
            keeper_issues.append(
                _issue(
                    "keeper_round",
                    "keeper_round_stale",
                    "warning",
                    f"keeper round_start {keeper_state.get('round_start')} differs from DB round start "
                    f"{_iso_or_none(db_round)} by more than {int(_ROUND_TOLERANCE_S)}s",
                    evidence=k_evidence,
                )
            )
        add(
            _make_check(
                "keeper_round",
                "keeper round_start matches the DB round",
                issues=keeper_issues,
                evidence=k_evidence,
                detail=(
                    f"delta={_seconds_between(db_round, keeper_round)}s"
                    if keeper_round is not None and db_round is not None
                    else ""
                ),
            )
        )

    guard_pid = keeper_state.get("guard_pid") if keeper_state is not None else None
    if keeper_state is None and guard_state is None:
        add(
            _make_check(
                "guard_process",
                "guard pid tracked by keeper is alive",
                skipped_reason="keeper/guard state not found",
            )
        )
    elif guard_pid is None:
        add(
            _make_check(
                "guard_process",
                "guard pid tracked by keeper is alive",
                issues=[
                    _issue(
                        "guard_process",
                        "guard_pid_missing",
                        "warning",
                        "keeper state does not contain a guard_pid",
                        evidence={"keeper_keys": sorted(keeper_state) if keeper_state else []},
                    )
                ],
                evidence={"guard_pid": None, "guard_pid_alive": guard_pid_alive},
            )
        )
    else:
        gp_issues: list[dict[str, Any]] = []
        if guard_pid_alive is False:
            gp_issues.append(
                _issue(
                    "guard_process",
                    "guard_pid_not_alive",
                    "warning",
                    f"guard pid {guard_pid} from keeper state is not alive",
                    targets=[str(guard_pid)],
                    evidence={
                        "guard_pid": guard_pid,
                        "guard_pid_alive": guard_pid_alive,
                        "guard_restart_at": keeper_state.get("guard_restart_at") if keeper_state else None,
                    },
                )
            )
        add(
            _make_check(
                "guard_process",
                "guard pid tracked by keeper is alive",
                issues=gp_issues,
                evidence={"guard_pid": guard_pid, "guard_pid_alive": guard_pid_alive},
                skipped_reason=None if guard_pid_alive is not None else "pid liveness not probed",
            )
        )

    if guard_state is None:
        add(
            _make_check(
                "guard_round",
                "guard round marker matches keeper round_start",
                skipped_reason="guard state not found",
            )
        )
    else:
        g_issues: list[dict[str, Any]] = []
        g_round = str(guard_state.get("round") or "").strip()
        k_round_raw = str((keeper_state or {}).get("round_start") or "").strip()
        g_evidence = {"guard_round": g_round, "keeper_round_start": k_round_raw or None}
        if not g_round:
            g_issues.append(
                _issue(
                    "guard_round",
                    "guard_round_missing",
                    "warning",
                    "guard state has no round marker (tmp/guard_round.txt empty/missing)",
                    evidence=g_evidence,
                )
            )
        elif k_round_raw and g_round != k_round_raw:
            g_issues.append(
                _issue(
                    "guard_round",
                    "guard_round_mismatch",
                    "warning",
                    f"guard round marker {g_round!r} differs from keeper round_start {k_round_raw!r}",
                    evidence=g_evidence,
                )
            )
        add(
            _make_check(
                "guard_round",
                "guard round marker matches keeper round_start",
                issues=g_issues,
                evidence=g_evidence,
            )
        )

    # -- checks: orphan containers / release coverage / stale markers --------
    orphan_active: list[dict[str, Any]] = []
    orphan_terminal: list[dict[str, Any]] = []
    if arena_state is None:
        add(
            _make_check(
                "orphan_containers",
                "no arena item holds a container without a live DB task",
                skipped_reason="arena state not available",
            )
        )
    else:
        for item in active_items:
            tid = str(item.get("task_id") or "")
            code = str(item.get("code") or "")
            if not tid:
                # Already reported via db_running_vs_arena; keep for the findings block.
                orphan_active.append(
                    {
                        "code": code,
                        "task_id": "",
                        "arena_status": _norm(item.get("status")),
                        "task_status": None,
                        "reason": "active_item_without_task_id",
                        "addr": _as_list(item.get("addr")),
                        "updated_at": item.get("updated_at"),
                    }
                )
            elif tid not in db_running_set:
                task = tasks_by_id.get(tid)
                orphan_active.append(
                    {
                        "code": code,
                        "task_id": tid,
                        "arena_status": _norm(item.get("status")),
                        "task_status": _norm(task.get("status")) if task else "missing",
                        "reason": "active_item_task_not_running",
                        "addr": _as_list(item.get("addr")),
                        "updated_at": item.get("updated_at"),
                    }
                )
        for item in arena_items:
            status = _norm(item.get("status"))
            if status not in RELEASE_CANDIDATE_ARENA_STATUSES and not (
                status == "submitted" and _submitted_is_complete(item)
            ):
                continue
            code = str(item.get("code") or "")
            addr = _as_list(item.get("addr"))
            if not addr:
                continue
            if released_set is not None and code in released_set:
                continue
            # Without a guard released set we cannot tell whether the container was
            # released by arena itself; report it separately as unknown coverage.
            if released_set is None:
                continue
            task = tasks_by_id.get(str(item.get("task_id") or ""))
            orphan_terminal.append(
                {
                    "code": code,
                    "task_id": str(item.get("task_id") or ""),
                    "arena_status": status,
                    "task_status": _norm(task.get("status")) if task else "missing",
                    "reason": "terminal_item_without_release_marker",
                    "addr": addr,
                    "updated_at": item.get("updated_at"),
                }
            )
        o_issues: list[dict[str, Any]] = []
        if orphan_active:
            o_issues.append(
                _issue(
                    "orphan_containers",
                    "orphan_container_candidate",
                    "critical",
                    f"{len(orphan_active)} arena active item(s) have no matching DB running task "
                    f"(orphan container candidates): {', '.join(x['code'] for x in orphan_active)}",
                    targets=[x["code"] for x in orphan_active],
                    evidence={"orphan_active": orphan_active},
                )
            )
        if orphan_terminal:
            o_issues.append(
                _issue(
                    "orphan_containers",
                    "terminal_item_not_released",
                    "critical",
                    f"{len(orphan_terminal)} terminal arena item(s) still have an address but are not in the "
                    f"guard released set: {', '.join(x['code'] for x in orphan_terminal)}",
                    targets=[x["code"] for x in orphan_terminal],
                    evidence={"orphan_terminal": orphan_terminal},
                )
            )
        add(
            _make_check(
                "orphan_containers",
                "no arena item holds a container without a live DB task",
                issues=o_issues,
                evidence={
                    "active_items": len(active_items),
                    "orphan_active": len(orphan_active),
                    "orphan_terminal": len(orphan_terminal),
                    "release_state_known": released_set is not None,
                },
                detail=(
                    f"orphan active={len(orphan_active)}, terminal-not-released={len(orphan_terminal)}"
                ),
            )
        )

    # -- check: stale guard release markers ----------------------------------
    stale_markers: list[dict[str, Any]] = []
    if released_set is not None and arena_state is not None:
        for code in sorted(released_set):
            item = arena_by_code.get(code)
            if item is None:
                continue
            status = _norm(item.get("status"))
            if status and status not in {"solved", "submitted", "failed", "target_unhealthy"}:
                stale_markers.append(
                    {
                        "code": code,
                        "arena_status": status,
                        "task_id": str(item.get("task_id") or ""),
                        "updated_at": item.get("updated_at"),
                    }
                )
    sr_issues: list[dict[str, Any]] = []
    if stale_markers:
        sr_issues.append(
            _issue(
                "stale_release_markers",
                "stale_release_marker",
                "warning",
                f"{len(stale_markers)} code(s) are in the guard released set but active/queued again: "
                f"{', '.join(x['code'] for x in stale_markers)}",
                targets=[x["code"] for x in stale_markers],
                evidence={"stale_markers": stale_markers},
            )
        )
    add(
        _make_check(
            "stale_release_markers",
            "guard released markers only cover closed attempts",
            issues=sr_issues,
            evidence={"released_count": len(released_set) if released_set is not None else None,
                      "stale_markers": stale_markers},
            skipped_reason=None
            if released_set is not None and arena_state is not None
            else "guard released set and/or arena state not available",
        )
    )

    # -- check: waiting_slot integrity ---------------------------------------
    ws_issues: list[dict[str, Any]] = []
    waiting_codes = [str(it.get("code")) for it in waiting_items]
    duplicate_waiting_codes = sorted({c for c in waiting_codes if waiting_codes.count(c) > 1})
    waiting_by_task: dict[str, list[str]] = defaultdict(list)
    for item in waiting_items:
        tid = str(item.get("task_id") or "")
        if tid:
            waiting_by_task[tid].append(str(item.get("code")))
    duplicate_waiting_tasks = {tid: sorted(codes) for tid, codes in sorted(waiting_by_task.items()) if len(codes) > 1}
    running_waits = [it for it in waiting_items if str(it.get("task_id") or "") in db_running_set]
    terminal_waits = [
        it for it in waiting_items
        if str(it.get("task_id") or "") and str(it.get("task_id")) not in db_running_set
    ]
    missing_waits = [it for it in terminal_waits if str(it.get("task_id")) not in tasks_by_id]
    terminal_existing_waits = [it for it in terminal_waits if str(it.get("task_id")) in tasks_by_id]
    if duplicate_waiting_codes:
        ws_issues.append(
            _issue(
                "waiting_slot_integrity",
                "waiting_slot_duplicate_task",
                "critical",
                f"waiting_slot contains duplicate code entries: {', '.join(duplicate_waiting_codes)}",
                targets=duplicate_waiting_codes,
                evidence={"duplicate_waiting_codes": duplicate_waiting_codes},
            )
        )
    if duplicate_waiting_tasks:
        ws_issues.append(
            _issue(
                "waiting_slot_integrity",
                "waiting_slot_duplicate_task",
                "critical",
                f"multiple waiting_slot items reference the same task: {duplicate_waiting_tasks}",
                targets=list(duplicate_waiting_tasks),
                evidence={"duplicate_waiting_tasks": duplicate_waiting_tasks},
            )
        )
    if running_waits:
        ws_issues.append(
            _issue(
                "waiting_slot_integrity",
                "waiting_slot_while_task_running",
                "warning",
                "waiting_slot item(s) reference task(s) that are already running: "
                + ", ".join(f"{it.get('code')}->{it.get('task_id')}" for it in running_waits),
                targets=[str(it.get("code")) for it in running_waits],
                evidence={
                    "waiting": [{"code": it.get("code"), "task_id": it.get("task_id")} for it in running_waits],
                    "db_running": db_running,
                },
            )
        )
    if terminal_existing_waits:
        ws_issues.append(
            _issue(
                "waiting_slot_integrity",
                "waiting_slot_for_terminal_task",
                "warning",
                "waiting_slot item(s) reference terminal DB task(s): "
                + ", ".join(f"{it.get('code')}->{it.get('task_id')}" for it in terminal_existing_waits),
                targets=[str(it.get("code")) for it in terminal_existing_waits],
                evidence={
                    "waiting": [
                        {
                            "code": it.get("code"),
                            "task_id": it.get("task_id"),
                            "task_status": _norm(tasks_by_id[str(it.get("task_id"))].get("status")),
                        }
                        for it in terminal_existing_waits
                    ]
                },
            )
        )
    if missing_waits:
        ws_issues.append(
            _issue(
                "waiting_slot_integrity",
                "waiting_slot_for_missing_task",
                "warning",
                "waiting_slot item(s) reference task_id(s) not present in DB: "
                + ", ".join(f"{it.get('code')}->{it.get('task_id')}" for it in missing_waits),
                targets=[str(it.get("code")) for it in missing_waits],
                evidence={
                    "waiting": [{"code": it.get("code"), "task_id": it.get("task_id")} for it in missing_waits]
                },
            )
        )
    if capacity and len(waiting_items) > capacity:
        ws_issues.append(
            _issue(
                "waiting_slot_integrity",
                "waiting_slot_backlog",
                "warning",
                f"{len(waiting_items)} waiting_slot items exceed max_concurrent {capacity}; slots may not be "
                "released promptly",
                targets=waiting_codes,
                evidence={"waiting_slot": len(waiting_items), "max_concurrent": capacity},
            )
        )
    waiting_duplicates = len(duplicate_waiting_codes) + sum(len(v) - 1 for v in duplicate_waiting_tasks.values())
    add(
        _make_check(
            "waiting_slot_integrity",
            "waiting_slot has no duplicate/stale entries",
            issues=ws_issues,
            evidence={
                "waiting_slot": len(waiting_items),
                "waiting_codes": waiting_codes,
                "duplicate_waiting_codes": duplicate_waiting_codes,
                "duplicate_waiting_tasks": duplicate_waiting_tasks,
                "running_waiting": [str(it.get("code")) for it in running_waits],
                "terminal_waiting": [str(it.get("code")) for it in terminal_existing_waits],
                "missing_waiting": [str(it.get("code")) for it in missing_waits],
                "max_concurrent": capacity or None,
            },
            skipped_reason=None if arena_state is not None else "arena state not available",
            detail=f"waiting_slot={len(waiting_items)}, duplicates={waiting_duplicates}",
        )
    )

    # -- check: final ledger (platform challenges vs arena items vs tasks) ----
    # Only runs when a platform /challenges payload was supplied (e.g.
    # ``--platform-file``); without it the 63-code universe is unknown and the
    # regular runtime checks above remain the whole audit.
    final_ledger_evidence: dict[str, Any] | None = None
    platform_payload = snap.get("platform_challenges")
    if platform_payload is not None:
        from qsight.core import eval_reconcile as _eval_reconcile

        rec = _eval_reconcile.build_report(
            snapshot={
                "tasks": tasks,
                "arena_state": arena_state,
                "platform_challenges": platform_payload,
            },
            platform_source=str(snap.get("platform_source") or "snapshot"),
        )
        fl_issues: list[dict[str, Any]] = []
        for issue in rec.get("issues", []):
            fl_issues.append(
                _issue(
                    "final_ledger",
                    str(issue.get("code") or "final_ledger_issue"),
                    "warning" if issue.get("severity") == "warning" else "critical",
                    str(issue.get("message") or issue.get("code") or "final ledger drift"),
                    targets=issue.get("targets") or [],
                    evidence={
                        "counts": rec.get("counts"),
                        "missing_arena_items": rec.get("drift", {}).get("missing_arena_items"),
                        "extra_arena_items": rec.get("drift", {}).get("extra_arena_items"),
                        "orphan_tasks": rec.get("drift", {}).get("orphan_tasks"),
                        "conflicts": rec.get("conflicts"),
                    },
                )
            )
        counts = rec.get("counts", {})
        final_ledger_evidence = {
            "platform_source": rec.get("platform", {}).get("source"),
            "platform_count": rec.get("platform", {}).get("count"),
            "counts": counts,
            "missing_arena_items": rec.get("drift", {}).get("missing_arena_items"),
            "extra_arena_items": rec.get("drift", {}).get("extra_arena_items"),
            "orphan_tasks": rec.get("drift", {}).get("orphan_tasks"),
            "conflicts": rec.get("conflicts"),
            "unmanaged_tasks": len(rec.get("drift", {}).get("unmanaged_tasks") or []),
            "score_anomalies": rec.get("score_anomalies"),
            "warnings": rec.get("warnings"),
            "apply_hint": "python -m qsight.core.eval_reconcile apply --db <db> --platform-file <file>",
        }
        add(
            _make_check(
                "final_ledger",
                "platform challenges, arena items and DB tasks agree",
                issues=fl_issues,
                evidence=final_ledger_evidence,
                detail=(
                    f"platform={counts.get('platform')} solved={counts.get('solved')} "
                    f"not_run={counts.get('not_run')} target_unhealthy={counts.get('target_unhealthy')} "
                    f"timed_out={counts.get('timed_out')} tried={counts.get('tried')} "
                    f"not_attempted={counts.get('not_attempted')} "
                    f"infra_failures={counts.get('infra_failures')} score={counts.get('score')}"
                ),
            )
        )

    # -- summary -------------------------------------------------------------
    counts = Counter(issue["severity"] for issue in all_issues)
    check_status_counts = Counter(c["status"] for c in checks)
    ok = not all_issues
    orphan_count = len(orphan_active) + len(orphan_terminal)
    summary = {
        "ok": ok,
        "issues": len(all_issues),
        "critical": counts.get("critical", 0),
        "warning": counts.get("warning", 0),
        "checks": len(checks),
        "checks_passed": check_status_counts.get("pass", 0),
        "checks_warned": check_status_counts.get("warn", 0),
        "checks_failed": check_status_counts.get("fail", 0),
        "checks_skipped": check_status_counts.get("skip", 0),
        "db_running": len(db_running),
        "db_running_task_ids": db_running,
        "db_status_counts": {k: task_status[k] for k in sorted(task_status)},
        "arena_running": arena_running_count,
        "arena_starting": arena_starting_count,
        "arena_active_task_ids": active_task_ids,
        "arena_status_counts": status_counts,
        "server_supplied": server_status is not None,
        "server_alive": alive,
        "server_active_task_ids": srv_active_ids,
        "keeper_round_start": keeper_state.get("round_start") if keeper_state else None,
        "guard_pid": guard_pid,
        "guard_pid_alive": guard_pid_alive,
        "orphan_containers": orphan_count,
        "orphan_active": len(orphan_active),
        "orphan_terminal": len(orphan_terminal),
        "waiting_slot": len(waiting_items),
        "waiting_slot_duplicates": waiting_duplicates,
        "stale_release_markers": [x["code"] for x in stale_markers],
        "released_count": len(released_set) if released_set is not None else None,
        "final_ledger_ok": (not fl_issues) if final_ledger_evidence is not None else None,
        "final_ledger_counts": (
            final_ledger_evidence.get("counts") if final_ledger_evidence is not None else None
        ),
        "auto_execute": False,
    }

    resolved_base = base_url
    if not resolved_base and isinstance(server_status, Mapping):
        resolved_base = str(server_status.get("base_url") or "") or None
    plan = _build_recovery_plan(all_issues, base_url=resolved_base or "http://127.0.0.1:8787")

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": AUDIT_KIND,
        "as_of": _iso_or_none(_infer_as_of(snap)),
        "inputs": {
            "db_path": snap.get("db_path"),
            "tmp_dir": snap.get("tmp_dir"),
            "has_arena_state": arena_state is not None,
            "has_keeper_state": keeper_state is not None,
            "has_guard_state": guard_state is not None,
            "has_server_status": server_status is not None,
            "server_alive": alive,
            "guard_pid_alive": guard_pid_alive,
            "snapshot_warnings": _as_list(snap.get("warnings")),
        },
        "summary": summary,
        "checks": checks,
        "issues": all_issues,
        "findings": {
            "orphan_active": orphan_active,
            "orphan_terminal": orphan_terminal,
            "stale_release_markers": stale_markers,
            "waiting_slot_items": [
                {"code": it.get("code"), "task_id": it.get("task_id"), "updated_at": it.get("updated_at")}
                for it in waiting_items
            ],
            "duplicate_arena_item_codes": duplicate_codes,
        },
        "recovery_plan": plan,
    }
    return _with_fingerprint(payload)


# ---------------------------------------------------------------------------
# server / process probes (read-only)


def probe_server(
    base_url: str = "http://127.0.0.1:8787",
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Read-only GET of ``/api/health`` and ``/api/tsec/status``.

    Never POSTs, never triggers a run/stop/enqueue/close.  Returns a normalized
    probe payload suitable for ``audit_consistency``.
    """
    base = str(base_url or "").rstrip("/")
    out: dict[str, Any] = {
        "base_url": base,
        "checked_at": _now_iso(),
        "alive": None,
        "health": None,
        "tsec_status": None,
        "errors": [],
    }
    if not base:
        out["errors"].append("empty server url")
        out["alive"] = False
        return out

    def get_json(path: str) -> Any:
        req = urllib.request.Request(base + path, method="GET", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw)

    try:
        health = get_json("/api/health")
        out["health"] = health
        if isinstance(health, Mapping):
            out["alive"] = bool(health.get("ok", True))
        else:
            out["alive"] = True
    except Exception as exc:  # noqa: BLE001 - probe must never crash diagnostics
        out["errors"].append(f"health: {type(exc).__name__}: {exc}")

    try:
        status = get_json("/api/tsec/status")
        out["tsec_status"] = status if isinstance(status, Mapping) else None
        if out["alive"] is None and out["tsec_status"] is not None:
            out["alive"] = True
    except Exception as exc:  # noqa: BLE001
        out["errors"].append(f"tsec/status: {type(exc).__name__}: {exc}")

    if out["alive"] is None:
        out["alive"] = False
    return out


def probe_pid_alive(pid: Any) -> bool | None:
    """Best-effort process liveness check (read-only).

    Returns True/False, or None when the check could not be performed.  Used
    only by the CLI for the guard pid recorded in keeper state; never kills.
    """
    try:
        number = int(pid)
    except (TypeError, ValueError):
        return False
    if number <= 0:
        return False
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {number}", "/NH"],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception:  # noqa: BLE001
            return None
        out = proc.stdout or ""
        return str(number) in out
    try:
        os.kill(number, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None
    return True


# ---------------------------------------------------------------------------
# CLI


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.eval_ops",
        description=(
            "Read-only evaluation/ops diagnostics: per-task funnel/behaviour metrics and a consistency "
            "audit with an advisory-only recovery plan (never stops tasks or closes containers)."
        ),
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=None, help="path to qsight.db (default: settings data_dir/qsight.db)")
    common.add_argument("--tmp-dir", default=None, help="directory with keeper/guard state files (default: <repo>/tmp)")
    common.add_argument("--arena-state", default=None, help="JSON file overriding bench.tsec.state")
    common.add_argument("--keeper-state", default=None, help="JSON file overriding eval_keeper_state.json")
    common.add_argument("--guard-state", default=None, help="JSON file overriding sched_released.json/guard_round.txt")
    common.add_argument("--server-status", default=None, help="captured /api/tsec/status or probe payload JSON")
    common.add_argument("--server-url", default=None, help="read-only GET probe of /api/health and /api/tsec/status")
    common.add_argument(
        "--platform-file", default=None,
        help="saved platform /challenges JSON; enables the final_ledger check "
             "(platform challenges <-> arena items <-> tasks DB)",
    )
    common.add_argument("--no-pid-check", action="store_true", help="do not probe guard pid liveness via tasklist")
    common.add_argument(
        "--hard-score", action="store_true",
        help="attach acceptance-first scoring: accepted flag/score/time-to-flag primary; "
             "candidate/funnel metrics marked informational",
    )
    common.add_argument("--report", default=None, help="also write the JSON report to this path")

    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("metrics", "per-task and overall funnel / time / repeat / mainline / oracle / source-first metrics"),
        ("audit", "consistency audit (DB vs arena/keeper/guard/server) + safe recovery plan"),
        ("report", "combined metrics + audit report"),
        ("snapshot", "dump the raw read-only snapshot used by metrics/audit"),
    ):
        sub.add_parser(name, parents=[common], help=help_text)
    for name in ("audit", "report"):
        sub.choices[name].add_argument(
            "--allow-issues", action="store_true", help="exit 0 even when consistency issues are found"
        )
    return parser


def _snapshot_from_args(args: argparse.Namespace) -> tuple[dict[str, Any], bool | None]:
    arena_state = _load_json_file(args.arena_state, label="arena state") if args.arena_state else None
    keeper_state = _load_json_file(args.keeper_state, label="keeper state") if args.keeper_state else None
    guard_state = _load_json_file(args.guard_state, label="guard state") if args.guard_state else None
    server_status = _load_json_file(args.server_status, label="server status") if args.server_status else None
    for label, value in (
        ("arena state", arena_state),
        ("keeper state", keeper_state),
        ("server status", server_status),
    ):
        if value is not None and not isinstance(value, Mapping):
            raise OpsDiagnosticsError(f"{label} JSON must be an object")
    if guard_state is not None and not isinstance(guard_state, (Mapping, list, tuple)):
        raise OpsDiagnosticsError("guard state JSON must be an object or list")
    if args.server_url and server_status is None:
        server_status = probe_server(args.server_url)

    guard_pid_alive: bool | None = None
    explicit_guard = guard_state is not None
    tmp_dir = Path(args.tmp_dir) if args.tmp_dir else default_tmp_dir()
    if not args.no_pid_check:
        try:
            effective_keeper = keeper_state
            if effective_keeper is None:
                path = tmp_dir / "eval_keeper_state.json"
                if path.exists():
                    effective_keeper = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(effective_keeper, Mapping) and effective_keeper.get("guard_pid") is not None:
                guard_pid_alive = probe_pid_alive(effective_keeper.get("guard_pid"))
        except Exception:  # noqa: BLE001 - liveness is best-effort
            guard_pid_alive = None

    snapshot = load_ops_snapshot(
        args.db,
        args.tmp_dir,
        arena_state=arena_state if isinstance(arena_state, Mapping) else None,
        keeper_state=keeper_state if isinstance(keeper_state, Mapping) else None,
        guard_state=guard_state if explicit_guard else None,
        server_status=server_status if isinstance(server_status, Mapping) else None,
        guard_pid_alive=guard_pid_alive,
        probe_pids=not args.no_pid_check,
    )
    platform_file = getattr(args, "platform_file", None)
    if platform_file:
        platform_path = Path(platform_file)
        if not platform_path.exists():
            raise OpsDiagnosticsError(f"platform file not found: {platform_path}")
        platform_payload = json.loads(platform_path.read_text(encoding="utf-8-sig"))
        snapshot["platform_challenges"] = platform_payload
        snapshot["platform_source"] = "platform_file"
    return snapshot, guard_pid_alive


def _write_report(path: str | None, report: Mapping[str, Any]) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report_to_json(report) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.  Returns process exit code: 0 clean, 1 issues (audit/report), 2 input error."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        snapshot, guard_pid_alive = _snapshot_from_args(args)
        if args.command == "snapshot":
            _write_report(args.report, snapshot)
            print(report_to_json(snapshot))
            return 0
        if args.command == "metrics":
            report = compute_ops_metrics(
                snapshot, hard_score=bool(getattr(args, "hard_score", False)))
            _write_report(args.report, report)
            print(report_to_json(report))
            return 0
        if args.command == "audit":
            report = audit_consistency(snapshot, guard_pid_alive=guard_pid_alive)
            _write_report(args.report, report)
            print(report_to_json(report))
            if not report["summary"]["ok"] and not getattr(args, "allow_issues", False):
                return 1
            return 0
        if args.command == "report":
            metrics = compute_ops_metrics(
                snapshot, hard_score=bool(getattr(args, "hard_score", False)))
            audit = audit_consistency(snapshot, guard_pid_alive=guard_pid_alive)
            report = _with_fingerprint(
                {
                    "schema_version": SCHEMA_VERSION,
                    "kind": REPORT_KIND,
                    "as_of": audit.get("as_of"),
                    "metrics": metrics,
                    "audit": audit,
                }
            )
            _write_report(args.report, report)
            print(report_to_json(report))
            if not audit["summary"]["ok"] and not getattr(args, "allow_issues", False):
                return 1
            return 0
        raise OpsDiagnosticsError(f"unknown command: {args.command}")  # pragma: no cover
    except (OpsDiagnosticsError, OSError, json.JSONDecodeError) as exc:
        print(f"eval_ops: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    for _stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
