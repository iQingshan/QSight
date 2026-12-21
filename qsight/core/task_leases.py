"""Cross-process task worker leases, crash recovery, durable queue and metrics.

A small control-plane layer that lets more than one worker/process coordinate
ownership of a task.  It owns three SQLite tables created lazily on the
existing :class:`qsight.db.store.Store` (no existing table is touched):

``task_leases``
    One row per task: current/last owner, state, expiry, heartbeat timestamps,
    attempt counter, optional JSON payload and priority.
``task_queue``
    Durable pending-work list (``task_id``, priority, payload, enqueue time).
``task_lease_recoveries``
    Append-only audit of stale leases recovered by the scan or by a stale
    takeover (drives the cumulative ``recovered`` metric).

Semantics
---------
* A lease is ``active`` while ``expires_at > now``.  It is *stale* as soon as
  ``expires_at <= now``; no flag needs to be flipped for that to be true.
* ``acquire`` succeeds when the task has no lease, its lease was ``released``
  or ``recovered``, or its active lease is stale.  Acquiring a stale lease is
  a *stale takeover*: the attempt counter is incremented, the previous owner
  is logged, and the lease is fenced (the old owner's ``renew`` / ``release``
  now return ``None`` / ``False``).  The same owner may call ``acquire`` again
  while the lease is alive; that is an idempotent renewal.
* ``renew`` (and its alias ``heartbeat``) only works for the current owner of
  an unexpired lease.  Once the lease expires it is lost and must be acquired
  again.
* ``release`` works for the current owner of an active lease (even if it just
  expired but has not been taken over).  ``requeue=True`` puts the task back
  on the durable queue.  Repeated release by the same owner is idempotent.
* ``recover_stale`` is the crash-recovery scan: every active lease whose
  expiry has passed is atomically marked ``recovered``, audited, optionally
  re-enqueued and returned.  Running it twice is safe: the second scan finds
  nothing and never double-counts.
* ``queue_add`` / ``queue_peek`` / ``queue_remove`` persist pending work;
  ``claim_next`` combines "take the highest-priority queued task" with
  ``acquire`` for a simple worker loop.

All functions take the store first.  Pass ``store=None`` to use a
process-local in-memory fallback (tests, offline tools); that fallback is
shared by every caller in the same process and cleared with ``reset_memory``.
Store-backed calls go through the existing async store surface
(``_fetchone`` / ``_fetchall`` / ``_exec`` / ``add_activity``) and use SQLite
compare-and-swap guards so competing processes cannot both win a lease, a
recovery or a queue claim.

Timestamps (``now``, ``expires_at``, ...) are epoch seconds compatible with
``time.time()``.  Every function accepts an explicit ``now`` for deterministic
tests and replay.

Worker loop sketch::

    lease = await task_leases.claim_next(store, owner="worker-1", ttl_s=90)
    if lease is not None:
        task_id = lease["task_id"]
        while still_working:
            lease = await task_leases.heartbeat(
                store, task_id, "worker-1", ttl_s=90)
            if lease is None:       # expired or taken over: stop working
                break
        else:
            await task_leases.release(
                store, task_id, "worker-1", requeue=should_retry)

Startup and metrics::

    recovered = await task_leases.recover_stale(store)
    stats = await task_leases.metrics(store)   # running/stale/queue/recovered

The module is intentionally generic: it knows nothing about how a task is
executed, what a payload means, or which tools are used.
"""

from __future__ import annotations

import contextlib
import copy
import json
import math
import os
import socket
import time
import uuid
from typing import Any

__all__ = [
    "DEFAULT_PEEK_LIMIT",
    "DEFAULT_QUEUE_PRIORITY",
    "DEFAULT_RECOVERY_LIMIT",
    "DEFAULT_TTL_S",
    "LEASE_ACTIVE",
    "LEASE_RECOVERED",
    "LEASE_RELEASED",
    "LEASE_STATES",
    "LeaseError",
    "RECOVERY_ACTIVITY_TITLE",
    "acquire",
    "claim_next",
    "ensure_schema",
    "get_lease",
    "heartbeat",
    "list_leases",
    "list_recoveries",
    "metrics",
    "owner_is_dead_local",
    "queue_add",
    "queue_peek",
    "queue_remove",
    "recover_stale",
    "release",
    "renew",
    "reset_memory",
]

#: Default lease time-to-live in seconds.  Workers should heartbeat well before
#: this (e.g. every TTL / 3) so a live worker never loses its lease.
DEFAULT_TTL_S = 90.0
#: Priority used when a queue item / lease does not specify one (higher first).
DEFAULT_QUEUE_PRIORITY = 50
#: Default ``queue_peek`` page size.
DEFAULT_PEEK_LIMIT = 10
#: Default number of stale leases one ``recover_stale`` pass handles.
DEFAULT_RECOVERY_LIMIT = 100

LEASE_ACTIVE = "active"
LEASE_RELEASED = "released"
LEASE_RECOVERED = "recovered"
LEASE_STATES = (LEASE_ACTIVE, LEASE_RELEASED, LEASE_RECOVERED)

#: Activity title written (best effort) when a stale lease is recovered.
RECOVERY_ACTIVITY_TITLE = "任务租约恢复"

#: How many compare-and-swap rounds ``acquire`` attempts under contention.
_ACQUIRE_RETRIES = 8
#: Default upper bound on candidates ``claim_next`` inspects in one call.
_DEFAULT_CLAIM_SCAN = 32
#: Cap on the text stored for a release reason / recovery reason.
_MAX_REASON = 200

_DDL = (
    "CREATE TABLE IF NOT EXISTS task_leases ("
    " task_id TEXT PRIMARY KEY,"
    " owner TEXT NOT NULL DEFAULT '',"
    " state TEXT NOT NULL DEFAULT 'active',"
    " expires_at REAL NOT NULL DEFAULT 0,"
    " acquired_at REAL NOT NULL DEFAULT 0,"
    " renewed_at REAL NOT NULL DEFAULT 0,"
    " heartbeat_at REAL NOT NULL DEFAULT 0,"
    " updated_at REAL NOT NULL DEFAULT 0,"
    " attempt INTEGER NOT NULL DEFAULT 1,"
    " priority INTEGER NOT NULL DEFAULT 50,"
    " payload TEXT NOT NULL DEFAULT '{}',"
    " release_reason TEXT NOT NULL DEFAULT '',"
    " released_at REAL,"
    " recovered_at REAL,"
    " recovery_id TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS idx_task_leases_state_expiry"
    " ON task_leases(state, expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_task_leases_owner ON task_leases(owner)",
    "CREATE TABLE IF NOT EXISTS task_queue ("
    " task_id TEXT PRIMARY KEY,"
    " priority INTEGER NOT NULL DEFAULT 50,"
    " payload TEXT NOT NULL DEFAULT '{}',"
    " enqueued_at REAL NOT NULL DEFAULT 0,"
    " updated_at REAL NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_task_queue_order"
    " ON task_queue(priority DESC, enqueued_at ASC, task_id ASC)",
    "CREATE TABLE IF NOT EXISTS task_lease_recoveries ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " task_id TEXT NOT NULL,"
    " previous_owner TEXT NOT NULL DEFAULT '',"
    " via TEXT NOT NULL DEFAULT 'scan',"
    " attempt INTEGER NOT NULL DEFAULT 0,"
    " detail TEXT NOT NULL DEFAULT '{}',"
    " created_at REAL NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_task_lease_recoveries_task"
    " ON task_lease_recoveries(task_id, id)",
)

#: Process-local fallback used when ``store is None``.  Shared deliberately:
#: two callers in one process can exercise the acquire/takeover protocol.
_MEMORY: dict[str, Any] = {
    "leases": {},        # task_id -> lease row (same shape as the DB row)
    "queue": {},         # task_id -> queue item
    "recoveries": [],    # append-only recovery events
    "seq": 0,            # recovery event id counter
}


class LeaseError(ValueError):
    """Invalid lease/queue input (empty id, bad TTL, bad state, bad payload)."""


# --------------------------------------------------------------------------- #
# validation / conversion helpers
# --------------------------------------------------------------------------- #
def _task_id(value: Any) -> str:
    tid = str(value).strip() if value is not None else ""
    if not tid:
        raise LeaseError("task_id is required")
    return tid


def _owner(value: Any) -> str:
    who = str(value).strip() if value is not None else ""
    if not who:
        raise LeaseError("owner is required")
    return who


def owner_is_dead_local(owner: Any) -> bool:
    """Return True only when *owner* names a dead PID on this host.

    Owner format used by Manager is ``manager:<host>:<pid>:<token>``.  A
    process restart can leave an unexpired active lease behind with the old
    PID; treating that as a live worker blocks resume for the whole TTL.
    Foreign hosts and unknown owner formats return False (conservative).
    """
    try:
        parts = str(owner or "").strip().split(":")
        if len(parts) < 3 or parts[0] not in {"manager", "worker", "qsight"}:
            return False
        host = parts[1].strip().lower()
        pid = int(parts[2])
    except (TypeError, ValueError, IndexError):
        return False
    if pid <= 0 or host != socket.gethostname().lower():
        return False
    if pid == os.getpid():
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if handle:
                # On Windows a terminated/lingering PID may still return a
                # handle from OpenProcess (observed after force-kill).  Ask
                # for the executable name: a real live process resolves it,
                # a zombie/exited PID fails.
                buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                ok = ctypes.windll.kernel32.QueryFullProcessImageNameW(
                    handle, 0, buf, ctypes.byref(size))
                ctypes.windll.kernel32.CloseHandle(handle)
                if not ok:
                    return True
                return False
            err = int(ctypes.get_last_error() or 0)
            # Access denied means the PID exists but belongs to another account.
            return err != 5
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return False
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except OSError:
        return False


def _ttl(value: Any) -> float:
    try:
        ttl = float(value)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"ttl_s must be a number, got {value!r}") from exc
    if not math.isfinite(ttl) or ttl <= 0:
        raise LeaseError(f"ttl_s must be a positive finite number, got {value!r}")
    return ttl


def _clock(value: Any) -> float:
    if value is None:
        return time.time()
    try:
        ts = float(value)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"now must be an epoch timestamp, got {value!r}") from exc
    if not math.isfinite(ts):
        raise LeaseError(f"now must be finite, got {value!r}")
    return ts


def _priority(value: Any, default: int = DEFAULT_QUEUE_PRIORITY) -> int:
    if value is None:
        return int(default)
    if isinstance(value, bool):
        raise LeaseError(f"priority must be an integer, got {value!r}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"priority must be an integer, got {value!r}") from exc


def _limit(value: Any, default: int | None) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool):
        raise LeaseError(f"limit must be an integer, got {value!r}")
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"limit must be an integer, got {value!r}") from exc
    return max(0, n)


def _payload(value: Any) -> dict:
    """Validate a JSON-serialisable mapping and return a detached copy."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise LeaseError("payload must be a dict")
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"payload is not JSON-serializable: {exc}") from exc
    return copy.deepcopy(value)


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _decode_mapping(raw: Any) -> dict:
    if isinstance(raw, dict):
        return copy.deepcopy(raw)
    if isinstance(raw, str) and raw:
        try:
            got = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        return got if isinstance(got, dict) else {}
    return {}


def _same(a: float, b: float) -> bool:
    """Compare two epoch/expiry floats that round-tripped through SQLite REAL."""
    return abs(a - b) <= 1e-9


def _public_lease(row: Any) -> dict:
    """Convert a DB row / memory row into the documented lease dict."""
    d = dict(row)
    released_at = d.get("released_at")
    recovered_at = d.get("recovered_at")
    return {
        "task_id": str(d.get("task_id") or ""),
        "owner": str(d.get("owner") or ""),
        "state": str(d.get("state") or ""),
        "expires_at": float(d.get("expires_at") or 0.0),
        "acquired_at": float(d.get("acquired_at") or 0.0),
        "renewed_at": float(d.get("renewed_at") or 0.0),
        "heartbeat_at": float(d.get("heartbeat_at") or 0.0),
        "updated_at": float(d.get("updated_at") or 0.0),
        "attempt": int(d.get("attempt") or 0),
        "priority": int(d["priority"]) if d.get("priority") is not None else DEFAULT_QUEUE_PRIORITY,
        "payload": _decode_mapping(d.get("payload")),
        "release_reason": str(d.get("release_reason") or ""),
        "released_at": float(released_at) if released_at is not None else None,
        "recovered_at": float(recovered_at) if recovered_at is not None else None,
    }


def _public_queue_item(row: Any) -> dict:
    d = dict(row)
    return {
        "task_id": str(d.get("task_id") or ""),
        "priority": int(d["priority"]) if d.get("priority") is not None else DEFAULT_QUEUE_PRIORITY,
        "payload": _decode_mapping(d.get("payload")),
        "enqueued_at": float(d.get("enqueued_at") or 0.0),
        "updated_at": float(d.get("updated_at") or 0.0),
    }


def _public_recovery(row: Any) -> dict:
    d = dict(row)
    return {
        "id": int(d.get("id") or 0),
        "task_id": str(d.get("task_id") or ""),
        "previous_owner": str(d.get("previous_owner") or ""),
        "via": str(d.get("via") or ""),
        "attempt": int(d.get("attempt") or 0),
        "detail": _decode_mapping(d.get("detail")),
        "created_at": float(d.get("created_at") or 0.0),
    }


# --------------------------------------------------------------------------- #
# schema
# --------------------------------------------------------------------------- #
async def ensure_schema(store: Any) -> None:
    """Create the lease/queue/recovery tables if missing (idempotent).

    Public operations call this lazily, so callers only need to invoke it
    explicitly if they want schema creation separated from first use.  With
    ``store=None`` (memory backend) it is a no-op.
    """
    if store is None:
        return
    if getattr(store, "_task_leases_ready", False):
        return
    for ddl in _DDL:
        await store._exec(ddl)
    with contextlib.suppress(Exception):
        setattr(store, "_task_leases_ready", True)


# --------------------------------------------------------------------------- #
# memory fallback
# --------------------------------------------------------------------------- #
def reset_memory() -> None:
    """Clear process-local leases/queue/recoveries; store-backed data is untouched."""
    _MEMORY["leases"].clear()
    _MEMORY["queue"].clear()
    _MEMORY["recoveries"].clear()
    _MEMORY["seq"] = 0


def _mem_record_recovery(task_id: str, previous_owner: str, via: str, attempt: int,
                         detail: dict, ts: float) -> None:
    _MEMORY["seq"] += 1
    _MEMORY["recoveries"].append({
        "id": _MEMORY["seq"],
        "task_id": task_id,
        "previous_owner": previous_owner,
        "via": via,
        "attempt": int(attempt),
        "detail": copy.deepcopy(detail),
        "created_at": float(ts),
    })


def _mem_acquire(tid: str, who: str, ttl: float, ts: float, payload: dict | None,
                 priority: int | None) -> dict | None:
    exp = ts + ttl
    row = _MEMORY["leases"].get(tid)
    if row is None:
        row = {
            "task_id": tid, "owner": who, "state": LEASE_ACTIVE, "expires_at": exp,
            "acquired_at": ts, "renewed_at": ts, "heartbeat_at": ts, "updated_at": ts,
            "attempt": 1,
            "priority": priority if priority is not None else DEFAULT_QUEUE_PRIORITY,
            "payload": copy.deepcopy(payload) if payload is not None else {},
            "release_reason": "", "released_at": None, "recovered_at": None,
            "recovery_id": "",
        }
        _MEMORY["leases"][tid] = row
        lease = _public_lease(row)
        lease["takeover"] = False
        lease["stolen_from"] = None
        return lease

    state = str(row["state"] or "")
    old_owner = str(row["owner"] or "")
    old_exp = float(row["expires_at"] or 0.0)
    old_attempt = int(row["attempt"] or 0)
    if (state == LEASE_ACTIVE and old_exp > ts
            and not owner_is_dead_local(old_owner)):
        if old_owner != who:
            return None
        row["expires_at"] = exp
        row["renewed_at"] = ts
        row["heartbeat_at"] = ts
        row["updated_at"] = ts
        if payload is not None:
            row["payload"] = copy.deepcopy(payload)
        if priority is not None:
            row["priority"] = int(priority)
        lease = _public_lease(row)
        lease["takeover"] = False
        lease["stolen_from"] = None
        return lease

    takeover = state == LEASE_ACTIVE          # active but expired -> stale takeover
    row["owner"] = who
    row["state"] = LEASE_ACTIVE
    row["expires_at"] = exp
    row["acquired_at"] = ts
    row["renewed_at"] = ts
    row["heartbeat_at"] = ts
    row["updated_at"] = ts
    row["attempt"] = old_attempt + 1
    if priority is not None:
        row["priority"] = int(priority)
    if payload is not None:
        row["payload"] = copy.deepcopy(payload)
    row["release_reason"] = ""
    row["released_at"] = None
    row["recovered_at"] = None
    if takeover:
        row["recovery_id"] = "rec_" + uuid.uuid4().hex
        _mem_record_recovery(
            tid, old_owner, "takeover", old_attempt,
            {"expired_at": old_exp, "stale_s": round(max(0.0, ts - old_exp), 3)}, ts)
    lease = _public_lease(row)
    lease["takeover"] = takeover
    lease["stolen_from"] = old_owner if takeover else None
    return lease


def _mem_renew(tid: str, who: str, ttl: float, ts: float) -> dict | None:
    row = _MEMORY["leases"].get(tid)
    if (row is None or str(row["state"]) != LEASE_ACTIVE or str(row["owner"]) != who
            or float(row["expires_at"] or 0.0) <= ts):
        return None
    row["expires_at"] = ts + ttl
    row["renewed_at"] = ts
    row["heartbeat_at"] = ts
    row["updated_at"] = ts
    return _public_lease(row)


def _mem_release(tid: str, who: str, ts: float, reason: str, requeue: bool,
                 payload: dict | None, priority: int | None) -> bool:
    row = _MEMORY["leases"].get(tid)
    if row is None:
        return False
    state = str(row["state"] or "")
    if state == LEASE_ACTIVE and str(row["owner"] or "") == who:
        row["state"] = LEASE_RELEASED
        row["released_at"] = ts
        row["updated_at"] = ts
        row["release_reason"] = reason
    elif not (state == LEASE_RELEASED and str(row["owner"] or "") == who):
        return False
    if requeue:
        _mem_queue_add(
            tid,
            payload=payload if payload is not None else copy.deepcopy(row["payload"]),
            priority=priority if priority is not None else int(row["priority"]),
            ts=ts)
    return True


def _mem_queue_add(tid: str, payload: dict | None, priority: int | None, ts: float) -> dict:
    queue = _MEMORY["queue"]
    cur = queue.get(tid)
    if cur is None:
        cur = {
            "task_id": tid,
            "priority": priority if priority is not None else DEFAULT_QUEUE_PRIORITY,
            "payload": copy.deepcopy(payload) if payload is not None else {},
            "enqueued_at": ts,
            "updated_at": ts,
        }
        queue[tid] = cur
    else:
        if priority is not None:
            cur["priority"] = int(priority)
        if payload is not None:
            cur["payload"] = copy.deepcopy(payload)
        cur["updated_at"] = ts
    return _public_queue_item(cur)


def _mem_queue_peek(limit: int) -> list[dict]:
    items = sorted(
        _MEMORY["queue"].values(),
        key=lambda it: (-int(it["priority"]), float(it["enqueued_at"]), str(it["task_id"])),
    )
    return [_public_queue_item(it) for it in items[:limit]]


def _mem_recover_stale(ts: float, requeue: bool, limit: int, reason: str) -> list[dict]:
    candidates = [
        row for row in _MEMORY["leases"].values()
        if str(row["state"]) == LEASE_ACTIVE
        and (float(row["expires_at"] or 0.0) <= ts
             or owner_is_dead_local(row.get("owner")))
    ]
    candidates.sort(key=lambda r: (float(r["expires_at"]), str(r["task_id"])))
    out: list[dict] = []
    for row in candidates[:limit]:
        tid = str(row["task_id"])
        old_owner = str(row["owner"] or "")
        old_exp = float(row["expires_at"] or 0.0)
        old_attempt = int(row["attempt"] or 0)
        stale_s = round(max(0.0, ts - old_exp), 3)
        row["state"] = LEASE_RECOVERED
        row["recovered_at"] = ts
        row["updated_at"] = ts
        row["recovery_id"] = "rec_" + uuid.uuid4().hex
        _mem_record_recovery(
            tid, old_owner, "scan", old_attempt,
            {"expired_at": old_exp, "stale_s": stale_s, "reason": reason[:_MAX_REASON]}, ts)
        lease = _public_lease(row)
        lease["requeued"] = False
        if requeue:
            _mem_queue_add(tid, payload=copy.deepcopy(row["payload"]),
                           priority=int(row["priority"]), ts=ts)
            lease["requeued"] = True
        out.append(lease)
    return out


# --------------------------------------------------------------------------- #
# store-backed audit helpers
# --------------------------------------------------------------------------- #
async def _record_recovery(store: Any, *, task_id: str, previous_owner: str, via: str,
                          attempt: int, detail: dict, now: float) -> None:
    await store._exec(
        "INSERT INTO task_lease_recoveries(task_id, previous_owner, via, attempt, detail,"
        " created_at) VALUES(?,?,?,?,?,?)",
        (task_id, previous_owner, via, int(attempt), _dumps(detail), now))


async def _add_recovery_activity(store: Any, task_id: str, body: str) -> None:
    """Mirror a recovery into the task activity feed; never block recovery."""
    add = getattr(store, "add_activity", None)
    if add is None:
        return
    with contextlib.suppress(Exception):
        await add(task_id, 0, 0, "system", RECOVERY_ACTIVITY_TITLE, body[:600], kind="system")


# --------------------------------------------------------------------------- #
# lease lifecycle
# --------------------------------------------------------------------------- #
async def acquire(store: Any, task_id: Any, owner: Any, *, ttl_s: float = DEFAULT_TTL_S,
                  now: float | None = None, payload: dict | None = None,
                  priority: int | None = None) -> dict | None:
    """Acquire (or take over) the lease for ``task_id``.

    Returns the lease dict on success and ``None`` when another live owner
    holds it.  ``payload`` / ``priority`` are only written when supplied
    (otherwise the previous values are kept).  The returned dict additionally
    carries ``takeover`` (bool) and ``stolen_from`` (previous owner or None);
    ``takeover=True`` means an expired active lease was reclaimed.

    The same owner calling ``acquire`` while its lease is alive simply extends
    it (idempotent).  After expiry the lease is lost: a different owner may
    take it over and the old owner can no longer renew/release it.
    """
    tid = _task_id(task_id)
    who = _owner(owner)
    ttl = _ttl(ttl_s)
    ts = _clock(now)
    p = _payload(payload) if payload is not None else None
    prio = _priority(priority) if priority is not None else None
    if store is None:
        return _mem_acquire(tid, who, ttl, ts, p, prio)
    await ensure_schema(store)
    exp = ts + ttl
    p_json = _dumps(p) if p is not None else None

    for _ in range(_ACQUIRE_RETRIES):
        row = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
        if row is None:
            new_prio = prio if prio is not None else DEFAULT_QUEUE_PRIORITY
            await store._exec(
                "INSERT INTO task_leases(task_id, owner, state, expires_at, acquired_at,"
                " renewed_at, heartbeat_at, updated_at, attempt, priority, payload,"
                " release_reason, released_at, recovered_at, recovery_id)"
                " VALUES(?,?,?,?,?,?,?,?,1,?,?,'',NULL,NULL,'')"
                " ON CONFLICT(task_id) DO NOTHING",
                (tid, who, LEASE_ACTIVE, exp, ts, ts, ts, ts, new_prio,
                 p_json if p_json is not None else "{}"),
            )
            got = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
            if (got is not None and str(got["owner"]) == who
                    and str(got["state"]) == LEASE_ACTIVE and int(got["attempt"]) == 1
                    and _same(float(got["expires_at"]), exp)):
                lease = _public_lease(got)
                lease["takeover"] = False
                lease["stolen_from"] = None
                return lease
            continue                                    # lost the insert race; re-read

        state = str(row["state"] or "")
        old_owner = str(row["owner"] or "")
        old_exp = float(row["expires_at"] or 0.0)
        old_attempt = int(row["attempt"] or 0)
        old_priority = int(row["priority"]) if row["priority"] is not None else DEFAULT_QUEUE_PRIORITY
        old_payload = str(row["payload"] or "{}")

        if (state == LEASE_ACTIVE and old_exp > ts
                and not owner_is_dead_local(old_owner)):
            if old_owner != who:
                return None                             # someone else is alive
            # same-owner idempotent acquire -> renew
            await store._exec(
                "UPDATE task_leases SET expires_at=?, renewed_at=?, heartbeat_at=?,"
                " updated_at=?, priority=?, payload=?"
                " WHERE task_id=? AND owner=? AND state='active' AND expires_at=?",
                (exp, ts, ts, ts, prio if prio is not None else old_priority,
                 p_json if p_json is not None else old_payload, tid, who, old_exp),
            )
            got = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
            if (got is not None and str(got["owner"]) == who
                    and str(got["state"]) == LEASE_ACTIVE
                    and _same(float(got["expires_at"]), exp)):
                lease = _public_lease(got)
                lease["takeover"] = False
                lease["stolen_from"] = None
                return lease
            continue

        # No live owner: the row is free (released/recovered) or its active
        # lease expired (stale takeover).  CAS against the exact row we read so
        # two competing processes can never both win.
        takeover = state == LEASE_ACTIVE
        token = ("rec_" + uuid.uuid4().hex if takeover
                 else str(row["recovery_id"] or ""))
        new_attempt = old_attempt + 1
        await store._exec(
            "UPDATE task_leases SET owner=?, state='active', expires_at=?, acquired_at=?,"
            " renewed_at=?, heartbeat_at=?, updated_at=?, attempt=?, priority=?, payload=?,"
            " release_reason='', released_at=NULL, recovered_at=NULL, recovery_id=?"
            " WHERE task_id=? AND state=? AND owner=? AND expires_at=? AND attempt=?",
            (who, exp, ts, ts, ts, ts, new_attempt,
             prio if prio is not None else old_priority,
             p_json if p_json is not None else old_payload, token,
             tid, state, old_owner, old_exp, old_attempt),
        )
        got = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
        if not (got is not None and str(got["state"]) == LEASE_ACTIVE
                and str(got["owner"]) == who and int(got["attempt"]) == new_attempt
                and _same(float(got["expires_at"]), exp)):
            continue                                    # lost the CAS; re-read

        lease = _public_lease(got)
        lease["takeover"] = takeover
        lease["stolen_from"] = old_owner if takeover else None
        if takeover:
            stale_s = round(max(0.0, ts - old_exp), 3)
            await _record_recovery(
                store, task_id=tid, previous_owner=old_owner, via="takeover",
                attempt=old_attempt,
                detail={"expired_at": old_exp, "stale_s": stale_s}, now=ts)
            await _add_recovery_activity(
                store, tid,
                f"worker {who} 接管了 {old_owner or '?'} 已过期的租约"
                f"（原第 {old_attempt} 次尝试已过期 {stale_s:.1f}s；新尝试 #{new_attempt}）")
        return lease
    return None


async def renew(store: Any, task_id: Any, owner: Any, *, ttl_s: float = DEFAULT_TTL_S,
                now: float | None = None) -> dict | None:
    """Extend a live lease held by ``owner``; return the new lease or ``None``.

    Strict fencing: a lease that has reached ``expires_at`` is already lost —
    renewal fails even if nobody has taken it over yet.  The caller must
    ``acquire`` again (which may take over the stale row) to continue.
    """
    tid = _task_id(task_id)
    who = _owner(owner)
    ttl = _ttl(ttl_s)
    ts = _clock(now)
    if store is None:
        return _mem_renew(tid, who, ttl, ts)
    await ensure_schema(store)
    exp = ts + ttl
    await store._exec(
        "UPDATE task_leases SET expires_at=?, renewed_at=?, heartbeat_at=?, updated_at=?"
        " WHERE task_id=? AND owner=? AND state='active' AND expires_at > ?",
        (exp, ts, ts, ts, tid, who, ts),
    )
    row = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
    if (row is None or str(row["state"]) != LEASE_ACTIVE
            or str(row["owner"] or "") != who
            or float(row["expires_at"] or 0.0) <= ts):
        return None
    return _public_lease(row)


async def heartbeat(store: Any, task_id: Any, owner: Any, *, ttl_s: float = DEFAULT_TTL_S,
                    now: float | None = None) -> dict | None:
    """Keep-alive alias of :func:`renew` (confirms liveness, extends expiry)."""
    return await renew(store, task_id, owner, ttl_s=ttl_s, now=now)


async def release(store: Any, task_id: Any, owner: Any, *, now: float | None = None,
                  reason: str = "", requeue: bool = False,
                  payload: dict | None = None,
                  priority: int | None = None) -> bool:
    """Release a lease held by ``owner``.

    Returns ``True`` when the caller owned the lease and it is now released
    (repeating the call after a successful release is idempotent and also
    returns ``True``).  Returns ``False`` for unknown tasks or leases now owned
    by someone else, so a stale worker cannot release a new owner's lease.

    With ``requeue=True`` the task is (re-)added to the durable queue, using
    the supplied payload/priority or the released lease's values otherwise.
    """
    tid = _task_id(task_id)
    who = _owner(owner)
    ts = _clock(now)
    reason_txt = str(reason or "")[:_MAX_REASON]
    p = _payload(payload) if payload is not None else None
    prio = _priority(priority) if priority is not None else None
    if store is None:
        return _mem_release(tid, who, ts, reason_txt, requeue, p, prio)
    await ensure_schema(store)
    row = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
    if row is None:
        return False
    state = str(row["state"] or "")
    if state != LEASE_ACTIVE:
        if state == LEASE_RELEASED and str(row["owner"] or "") == who:
            if requeue:
                lease = _public_lease(row)
                await queue_add(store, tid,
                                payload=p if p is not None else lease["payload"],
                                priority=prio if prio is not None else lease["priority"],
                                now=ts)
            return True
        return False
    if str(row["owner"] or "") != who:
        return False
    lease = _public_lease(row)
    await store._exec(
        "UPDATE task_leases SET state='released', released_at=?, updated_at=?,"
        " release_reason=? WHERE task_id=? AND state='active' AND owner=?",
        (ts, ts, reason_txt, tid, who),
    )
    got = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
    if not (got is not None and str(got["state"]) == LEASE_RELEASED
            and str(got["owner"] or "") == who):
        return False
    if requeue:
        await queue_add(store, tid,
                        payload=p if p is not None else lease["payload"],
                        priority=prio if prio is not None else lease["priority"],
                        now=ts)
    return True


async def get_lease(store: Any, task_id: Any) -> dict | None:
    """Return the lease row for ``task_id`` (any state) or ``None``."""
    tid = _task_id(task_id)
    if store is None:
        row = _MEMORY["leases"].get(tid)
        return _public_lease(row) if row is not None else None
    await ensure_schema(store)
    row = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
    return _public_lease(row) if row is not None else None


async def list_leases(store: Any, *, state: str | None = None, owner: Any = None,
                      limit: int | None = None, now: float | None = None) -> list[dict]:
    """List leases, newest update first.

    ``state`` accepts the stored states (``active`` / ``released`` /
    ``recovered``) plus two derived views: ``running`` (active and unexpired)
    and ``stale`` (active and expired).  ``active`` includes both.
    """
    ts = _clock(now)
    want = str(state).strip().lower() if state is not None else None
    who = _owner(owner) if owner is not None else None
    lim = _limit(limit, None)

    def _matches(row: Any) -> bool:
        d = dict(row)
        st = str(d.get("state") or "")
        exp = float(d.get("expires_at") or 0.0)
        if who is not None and str(d.get("owner") or "") != who:
            return False
        if want is None:
            return True
        if want == "active":
            return st == LEASE_ACTIVE
        if want == "running":
            return st == LEASE_ACTIVE and exp > ts
        if want == "stale":
            return st == LEASE_ACTIVE and exp <= ts
        if want in (LEASE_RELEASED, LEASE_RECOVERED):
            return st == want
        raise LeaseError(
            f"unknown lease state {state!r}; expected active/running/stale/released/recovered")

    if store is None:
        rows = [_MEMORY["leases"][k] for k in _MEMORY["leases"]]
        rows = [r for r in rows if _matches(r)]
        rows.sort(key=lambda r: (-float(r.get("updated_at") or 0.0), str(r.get("task_id") or "")))
        picked = rows[:lim] if lim is not None else rows
        return [_public_lease(r) for r in picked]

    await ensure_schema(store)
    where: list[str] = []
    args: list[Any] = []
    if who is not None:
        where.append("owner=?")
        args.append(who)
    if want is None:
        pass
    elif want == "active":
        where.append("state='active'")
    elif want == "running":
        where.append("state='active' AND expires_at > ?")
        args.append(ts)
    elif want == "stale":
        where.append("state='active' AND expires_at <= ?")
        args.append(ts)
    elif want in (LEASE_RELEASED, LEASE_RECOVERED):
        where.append("state=?")
        args.append(want)
    else:
        raise LeaseError(
            f"unknown lease state {state!r}; expected active/running/stale/released/recovered")
    sql = "SELECT * FROM task_leases"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY updated_at DESC, task_id ASC"
    if lim is not None:
        sql += " LIMIT ?"
        args.append(lim)
    rows = await store._fetchall(sql, args)
    return [_public_lease(r) for r in rows]


async def recover_stale(store: Any, *, now: float | None = None, requeue: bool = True,
                        limit: int = DEFAULT_RECOVERY_LIMIT,
                        reason: str = "lease expired") -> list[dict]:
    """Crash-recovery scan: reclaim every active lease that has expired.

    Each stale lease is atomically flipped to ``recovered`` (only one process
    can win it), logged in ``task_lease_recoveries``, reported to the task's
    activity feed (best effort) and, when ``requeue`` is true, put back on the
    durable queue so a worker can pick it up via :func:`claim_next`.
    Returns the recovered lease dicts, each with an extra ``requeued`` bool.

    Safe to run concurrently or repeatedly: losers of the CAS skip the row and
    a second scan of the same state returns an empty list (no double counting).
    """
    ts = _clock(now)
    lim = _limit(limit, DEFAULT_RECOVERY_LIMIT) or 0
    reason_txt = str(reason or "lease expired")[:_MAX_REASON]
    if store is None:
        return _mem_recover_stale(ts, bool(requeue), lim, reason_txt)
    await ensure_schema(store)
    rows = await store._fetchall(
        "SELECT * FROM task_leases WHERE state='active'"
        " ORDER BY expires_at ASC, task_id ASC LIMIT ?", (max(lim * 4, 100),))
    rows = [r for r in rows
            if float(r["expires_at"] or 0.0) <= ts
            or owner_is_dead_local(r["owner"])][:lim]
    out: list[dict] = []
    for row in rows:
        tid = str(row["task_id"] or "")
        old_owner = str(row["owner"] or "")
        old_exp = float(row["expires_at"] or 0.0)
        old_attempt = int(row["attempt"] or 0)
        token = "rec_" + uuid.uuid4().hex
        await store._exec(
            "UPDATE task_leases SET state='recovered', recovered_at=?, updated_at=?,"
            " recovery_id=? WHERE task_id=? AND state='active' AND owner=?"
            " AND expires_at=? AND attempt=?",
            (ts, ts, token, tid, old_owner, old_exp, old_attempt),
        )
        got = await store._fetchone("SELECT * FROM task_leases WHERE task_id=?", (tid,))
        if not (got is not None and str(got["state"]) == LEASE_RECOVERED
                and str(got["recovery_id"] or "") == token):
            continue                                    # another process won this row
        stale_s = round(max(0.0, ts - old_exp), 3)
        lease = _public_lease(got)
        lease["requeued"] = False
        await _record_recovery(
            store, task_id=tid, previous_owner=old_owner, via="scan", attempt=old_attempt,
            detail={"expired_at": old_exp, "stale_s": stale_s, "reason": reason_txt}, now=ts)
        if requeue:
            await queue_add(store, tid, payload=lease["payload"],
                            priority=lease["priority"], now=ts)
            lease["requeued"] = True
        await _add_recovery_activity(
            store, tid,
            f"worker {old_owner or '?'} 的租约已过期 {stale_s:.1f}s（第 {old_attempt} 次尝试）"
            f"{'，已重新入队等待接管' if requeue else '，未重新入队'}")
        out.append(lease)
    return out


# --------------------------------------------------------------------------- #
# durable queue
# --------------------------------------------------------------------------- #
async def queue_add(store: Any, task_id: Any, *, payload: dict | None = None,
                    priority: int | None = None, now: float | None = None) -> dict:
    """Add (or update) a durable queue item; idempotent per ``task_id``.

    Re-adding an existing task updates only the fields supplied (priority
    and/or payload) and keeps its original ``enqueued_at`` so queue order is
    stable.  A new item defaults to priority 50.
    """
    tid = _task_id(task_id)
    ts = _clock(now)
    p = _payload(payload) if payload is not None else None
    prio = _priority(priority) if priority is not None else None
    if store is None:
        return _mem_queue_add(tid, p, prio, ts)
    await ensure_schema(store)
    await store._exec(
        "INSERT INTO task_queue(task_id, priority, payload, enqueued_at, updated_at)"
        " VALUES(?,?,?,?,?)"
        " ON CONFLICT(task_id) DO UPDATE SET"
        " priority=CASE WHEN ?=1 THEN excluded.priority ELSE task_queue.priority END,"
        " payload=CASE WHEN ?=1 THEN excluded.payload ELSE task_queue.payload END,"
        " updated_at=excluded.updated_at",
        (tid, prio if prio is not None else DEFAULT_QUEUE_PRIORITY,
         _dumps(p) if p is not None else "{}", ts, ts,
         1 if prio is not None else 0, 1 if p is not None else 0),
    )
    row = await store._fetchone("SELECT * FROM task_queue WHERE task_id=?", (tid,))
    if row is None:
        raise LeaseError(f"failed to persist queue item for task {tid!r}")
    return _public_queue_item(row)


async def queue_peek(store: Any, *, limit: int = DEFAULT_PEEK_LIMIT) -> list[dict]:
    """Return up to ``limit`` queued items without removing them.

    Order: higher ``priority`` first, then FIFO by ``enqueued_at``, then
    ``task_id`` for a deterministic tie-break.  Peeking never mutates the
    queue.
    """
    lim = _limit(limit, DEFAULT_PEEK_LIMIT)
    if lim is not None and lim <= 0:
        return []
    if store is None:
        return _mem_queue_peek(lim if lim is not None else len(_MEMORY["queue"]))
    await ensure_schema(store)
    rows = await store._fetchall(
        "SELECT * FROM task_queue ORDER BY priority DESC, enqueued_at ASC, task_id ASC LIMIT ?",
        (lim,))
    return [_public_queue_item(r) for r in rows]


async def _queue_get(store: Any, task_id: str) -> dict | None:
    if store is None:
        row = _MEMORY["queue"].get(task_id)
        return _public_queue_item(row) if row is not None else None
    await ensure_schema(store)
    row = await store._fetchone("SELECT * FROM task_queue WHERE task_id=?", (task_id,))
    return _public_queue_item(row) if row is not None else None


async def queue_remove(store: Any, task_id: Any) -> bool:
    """Remove a queue item (used when a worker claims or a task is cancelled)."""
    tid = _task_id(task_id)
    if store is None:
        return _MEMORY["queue"].pop(tid, None) is not None
    await ensure_schema(store)
    row = await store._fetchone("SELECT task_id FROM task_queue WHERE task_id=?", (tid,))
    if row is None:
        return False
    await store._exec("DELETE FROM task_queue WHERE task_id=?", (tid,))
    return True


async def claim_next(store: Any, owner: Any, *, ttl_s: float = DEFAULT_TTL_S,
                     now: float | None = None, max_scan: int = _DEFAULT_CLAIM_SCAN) -> dict | None:
    """Claim the highest-priority queued task for ``owner``.

    Peeks the queue in priority order, acquires the first task it can own and
    removes that queue item.  Tasks currently leased by another live worker
    are skipped.  If the queue item was concurrently removed/re-enqueued while
    we were acquiring, the lease is released again and the next candidate is
    tried.  Returns the lease (with ``takeover``/``stolen_from`` extras) or
    ``None`` when nothing was claimable after at most ``max_scan`` candidates.
    """
    who = _owner(owner)
    ttl = _ttl(ttl_s)
    ts = _clock(now)
    try:
        tries = int(max_scan)
    except (TypeError, ValueError) as exc:
        raise LeaseError(f"max_scan must be an integer, got {max_scan!r}") from exc
    tries = max(1, tries)
    tried: set[str] = set()
    for _ in range(tries):
        # peek just far enough to reach the first candidate we have not tried
        items = await queue_peek(store, limit=len(tried) + 1)
        item = next((it for it in items if it["task_id"] not in tried), None)
        if item is None:
            return None
        tried.add(item["task_id"])
        lease = await acquire(
            store, item["task_id"], who, ttl_s=ttl, now=ts,
            payload=item["payload"], priority=item["priority"])
        if lease is None:
            continue
        current = await _queue_get(store, item["task_id"])
        if current is not None and _same(current["enqueued_at"], item["enqueued_at"]):
            await queue_remove(store, item["task_id"])
            return lease
        if lease.get("takeover") and current is None:
            # The previous owner had already removed the queue row when it
            # started, then died: our stale takeover is the recovery.  Keep it.
            return lease
        # The queue row changed under us (claimed by someone else, re-enqueued
        # with a new enqueue time, or removed after a clean release): undo our
        # acquisition and try the next candidate.
        await release(store, item["task_id"], who, now=ts, reason="queue item changed")
    return None


# --------------------------------------------------------------------------- #
# metrics / audit views
# --------------------------------------------------------------------------- #
async def metrics(store: Any, *, now: float | None = None) -> dict[str, int]:
    """Snapshot counts for dashboards.

    ``running``   active leases that have not expired (workers that should be alive)
    ``stale``     active leases past expiry (crashed workers, not yet recovered/taken over)
    ``queue``     items waiting in the durable queue
    ``recovered`` cumulative stale leases recovered (scan recoveries + stale takeovers)
    """
    ts = _clock(now)
    if store is None:
        leases = list(_MEMORY["leases"].values())
        running = sum(1 for r in leases
                      if r["state"] == LEASE_ACTIVE and float(r["expires_at"]) > ts)
        stale = sum(1 for r in leases
                    if r["state"] == LEASE_ACTIVE and float(r["expires_at"]) <= ts)
        return {
            "running": running,
            "stale": stale,
            "queue": len(_MEMORY["queue"]),
            "recovered": len(_MEMORY["recoveries"]),
        }
    await ensure_schema(store)
    row = await store._fetchone(
        "SELECT"
        " (SELECT COUNT(*) FROM task_leases WHERE state='active' AND expires_at > ?) AS running,"
        " (SELECT COUNT(*) FROM task_leases WHERE state='active' AND expires_at <= ?) AS stale,"
        " (SELECT COUNT(*) FROM task_queue) AS queue,"
        " (SELECT COUNT(*) FROM task_lease_recoveries) AS recovered",
        (ts, ts))
    keys = ("running", "stale", "queue", "recovered")
    if row is None:
        return {k: 0 for k in keys}
    available = row.keys() if hasattr(row, "keys") else keys
    return {k: int(row[k] or 0) if k in available else 0 for k in keys}


async def list_recoveries(store: Any, *, task_id: Any = None,
                          limit: int = 50) -> list[dict]:
    """Audit trail behind the ``recovered`` metric, newest first."""
    lim = _limit(limit, 50)
    if lim is not None and lim <= 0:
        return []
    tid = _task_id(task_id) if task_id is not None else None
    if store is None:
        rows = [r for r in _MEMORY["recoveries"]
                if tid is None or r["task_id"] == tid]
        rows = list(reversed(rows))
        return [_public_recovery(r) for r in (rows[:lim] if lim is not None else rows)]
    await ensure_schema(store)
    if tid is None:
        rows = await store._fetchall(
            "SELECT * FROM task_lease_recoveries ORDER BY id DESC LIMIT ?", (lim,))
    else:
        rows = await store._fetchall(
            "SELECT * FROM task_lease_recoveries WHERE task_id=? ORDER BY id DESC LIMIT ?",
            (tid, lim))
    return [_public_recovery(r) for r in rows]
