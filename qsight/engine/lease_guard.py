"""Task-runner glue for :mod:`qsight.core.task_leases`.

``qsight.core.task_leases`` is deliberately generic (SQLite leases, heartbeat,
fencing, recovery, durable queue).  This module is the thin lifecycle adapter
between that primitive and the task runner/manager:

* :class:`TaskLeaseGuard` acquires the lease for a task before a run starts,
  renews it from a background heartbeat coroutine while the graph is running
  and releases it when the run ends (finish / failure / cancel / lease loss).
* :func:`leased_entry` decorates the runner entrypoints so the acquire/release
  bracket cannot be forgotten.  Nested entrypoints (``resume`` may fall back to
  ``start``) share one lease through a re-entrant depth counter.
* When renewal fails the lease is lost: the attached runner task is cancelled
  and the release that follows puts the task back on the durable queue, so the
  manager's recovery loop can resume it from the checkpoint.  A hard process
  crash skips all of this and the manager's stale-lease scan requeues the task
  once the TTL expires.

Failure policy: lease bookkeeping is *fail-open* for unexpected errors.  If the
lease table cannot be read at acquire time the run proceeds without a lease
(old single-process behaviour); a failed renew only logs and retries; a failed
release is left to TTL expiry + recovery.  Losing an *established* lease is the
one case that stops the run, because another worker may already own the task.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import os
import socket
import uuid
from typing import Any, Callable, TypeVar

from qsight.core import task_leases

log = logging.getLogger("qsight.leases")

_F = TypeVar("_F", bound=Callable[..., Any])

#: Sensible defaults when the settings object does not carry lease knobs.
DEFAULT_TTL_S = 180.0
DEFAULT_HEARTBEAT_S = 30.0

#: Task states in which a failed renewal is not a live-run lease loss: the
#: runner is already finishing, paused or awaiting a resume/retry.
_NO_LOSS_TASK_STATUSES = frozenset({
    "done", "stopped", "failed", "paused", "timed_out", "interrupted", "cancelled",
})


def default_owner(prefix: str = "worker") -> str:
    """Build a process-unique lease owner: ``prefix:host:pid:random``.

    The random suffix matters: after a crash + restart the pid may be reused,
    and two managers in one process (tests) must not look like the same owner.
    """
    host = socket.gethostname() or "host"
    return f"{prefix}:{host}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def _effective_ttl(value: Any, default: float = DEFAULT_TTL_S) -> float:
    try:
        ttl = float(value)
    except (TypeError, ValueError):
        return float(default)
    return ttl if ttl > 0 else float(default)


def _effective_heartbeat(ttl: float, value: Any, default: float = DEFAULT_HEARTBEAT_S) -> float:
    """Heartbeat interval clamped to (0, ttl): renew at least 3x per TTL."""
    try:
        hb = float(value)
    except (TypeError, ValueError):
        hb = 0.0
    if hb <= 0:
        hb = min(float(default), ttl / 3.0)
    if hb >= ttl:
        hb = ttl / 3.0
    return max(0.05, hb)


class TaskLeaseGuard:
    """Lifecycle adapter: acquire → heartbeat loop → release (optionally requeue)."""

    def __init__(self, store: Any, task_id: str, *, owner: str | None = None,
                 ttl_s: Any = DEFAULT_TTL_S, heartbeat_s: Any = None,
                 payload: dict | None = None, priority: int | None = None,
                 enabled: bool = True) -> None:
        self.store = store
        self.task_id = str(task_id)
        self.owner = str(owner or default_owner("runner"))
        self.ttl_s = _effective_ttl(ttl_s)
        self.heartbeat_s = _effective_heartbeat(self.ttl_s, heartbeat_s)
        self.payload = dict(payload) if isinstance(payload, dict) else None
        self.priority = priority
        self.enabled = bool(enabled)

        #: True while we hold a live lease (False before acquire / after loss).
        self.held = False
        #: True when an acquire attempt was refused because another owner is alive.
        self.blocked = False
        #: True once an established lease expired or was taken over.
        self.lost = False
        #: True when the lease was actually acquired (we must release it).
        self.acquired = False
        #: Attempt number of the latest lease returned by the store.
        self.attempt = 0
        #: Number of successful renewals (heartbeats).
        self.renew_count = 0
        #: Last error seen by acquire/release/heartbeat (diagnostics only).
        self.error = ""
        #: Whether release succeeded (None until release is attempted).
        self.released: bool | None = None

        self._depth = 0
        self._releasing = False
        self._hb_task: asyncio.Task | None = None
        self._run_task: asyncio.Task | None = None
        self._last_lease: dict | None = None
        self._blocked_notified = False

    # ------------------------------------------------------------------ #
    # wiring
    # ------------------------------------------------------------------ #
    def attach(self, task: asyncio.Task | None) -> None:
        """Remember the asyncio task to cancel if the lease is lost mid-run."""
        self._run_task = task

    def snapshot(self) -> dict:
        """Small JSON-friendly view for status endpoints / debugging."""
        lease = self._last_lease or {}
        return {
            "task_id": self.task_id,
            "owner": self.owner,
            "enabled": self.enabled,
            "held": self.held,
            "acquired": self.acquired,
            "blocked": self.blocked,
            "lost": self.lost,
            "attempt": self.attempt,
            "renew_count": self.renew_count,
            "ttl_s": self.ttl_s,
            "heartbeat_s": self.heartbeat_s,
            "expires_at": lease.get("expires_at"),
            "state": lease.get("state"),
            "error": self.error,
        }

    # ------------------------------------------------------------------ #
    # acquire / release
    # ------------------------------------------------------------------ #
    async def acquire(self) -> bool:
        """Acquire (or renew) the lease and start the heartbeat.

        Returns ``True`` when the caller may run, ``False`` when another live
        owner holds the task.  Re-entrant: nested calls only bump a depth
        counter so ``resume()`` → ``start()`` does not double-release.
        """
        if not self.enabled:
            return True
        if self._depth > 0:
            self._depth += 1
            return True
        try:
            lease = await task_leases.acquire(
                self.store, self.task_id, self.owner, ttl_s=self.ttl_s,
                payload=self.payload, priority=self.priority)
        except asyncio.CancelledError:
            raise
        except Exception as exc:                     # fail-open: old behaviour
            self.error = f"{type(exc).__name__}: {exc}"
            self.acquired = False
            self.held = False
            self._depth = 1
            log.warning("task %s: lease acquire failed (%s); running without a lease",
                        self.task_id, self.error)
            return True
        if lease is None:
            self.blocked = True
            self.acquired = False
            self.held = False
            log.warning("task %s: lease held by another live worker; skip run", self.task_id)
            await self._notify_blocked()
            return False
        self.blocked = False
        self.lost = False
        self.acquired = True
        self.held = True
        self.error = ""
        self.released = None
        self.attempt = int(lease.get("attempt") or 0)
        self._last_lease = lease
        self._depth = 1
        # A task that is actually running must not stay in the durable pending
        # queue (crash recovery may have enqueued it before this acquire).
        with contextlib.suppress(Exception):
            await task_leases.queue_remove(self.store, self.task_id)
        self._start_heartbeat()
        return True

    async def release(self, *, reason: str = "", requeue: bool = False) -> bool:
        """Release the lease at the outermost level; stop heartbeating first.

        ``requeue=True`` (or a lost lease) puts the task on the durable queue so
        the manager can resume it from the checkpoint.  Repeated/never-acquired
        releases are safe no-ops.
        """
        if self._depth > 0:
            self._depth -= 1
            if self._depth > 0:
                return self.held
        else:
            self._depth = 0
        if not self.acquired:
            self.held = False
            return False
        self.acquired = False
        was_lost = self.lost
        self.held = False
        self._releasing = True
        self._run_task = None
        await self._stop_heartbeat()
        actual_requeue = bool(requeue or was_lost)
        txt = str(reason or "")
        if was_lost:
            txt = (txt + "; " if txt else "") + "lease lost"
        try:
            ok = await task_leases.release(
                self.store, self.task_id, self.owner,
                reason=txt[:200], requeue=actual_requeue)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            log.warning("task %s: lease release failed (%s); TTL recovery will handle it",
                        self.task_id, self.error)
            ok = False
        finally:
            self._releasing = False
        self.released = bool(ok)
        return self.released

    # ------------------------------------------------------------------ #
    # heartbeat
    # ------------------------------------------------------------------ #
    def _start_heartbeat(self) -> None:
        if self._hb_task is None or self._hb_task.done():
            self._hb_task = asyncio.create_task(
                self._heartbeat_loop(), name=f"lease-heartbeat-{self.task_id}")

    async def _stop_heartbeat(self) -> None:
        hb, self._hb_task = self._hb_task, None
        if hb is not None and not hb.done():
            hb.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await hb

    async def _heartbeat_loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(self.heartbeat_s)
            except asyncio.CancelledError:
                return
            if not self.held or not self.acquired:
                return
            try:
                lease = await task_leases.heartbeat(
                    self.store, self.task_id, self.owner, ttl_s=self.ttl_s)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                # Transient failure: try again next tick.  If the store stays
                # broken the lease simply expires and recovery takes over.
                self.error = f"{type(exc).__name__}: {exc}"
                log.warning("task %s: lease heartbeat failed (%s); retrying",
                            self.task_id, self.error)
                continue
            if lease is None:
                await self._on_lost()
                return
            self._last_lease = lease
            self.attempt = int(lease.get("attempt") or self.attempt or 0)
            self.renew_count += 1

    async def _on_lost(self) -> None:
        """Renewal failed: fence ourselves and stop the attached runner task.

        A heartbeat can race with our own release (normal finish/pause) or the
        task may already be terminal.  Those are not live-lease losses: keep
        the normal release path (no requeue) and emit no lease-lost log/audit.
        """
        # Releasing (or already released) is our own doing, never a loss.
        if self._releasing or self.released is True or not self.acquired:
            self.held = False
            self._run_task = None
            return
        # Finished / paused tasks are tearing down on purpose; don't cancel,
        # log or requeue them just because a late heartbeat saw no lease.
        status = ""
        with contextlib.suppress(Exception):
            if self.store is not None:
                task = await self.store.get_task(self.task_id)
                status = str((task or {}).get("status") or "").strip().lower()
        if status in _NO_LOSS_TASK_STATUSES:
            self.held = False
            self._run_task = None
            return
        # The lease row may already be released (e.g. another cleanup path).
        lease: dict | None = None
        with contextlib.suppress(Exception):
            lease = await task_leases.get_lease(self.store, self.task_id)
        if (lease is None
                or str(lease.get("state") or "") == task_leases.LEASE_RELEASED):
            self.held = False
            self._run_task = None
            return
        # Only now is this a genuinely lost live lease.
        self.lost = True
        self.held = False
        log.warning("task %s: lease lost (expired or taken over); cancelling run",
                    self.task_id)
        with contextlib.suppress(Exception):
            await self.store.add_activity(
                self.task_id, 0, 0, "system", "任务租约丢失",
                f"worker {self.owner} 的租约已过期或被接管；停止本地执行并回队等待续跑",
                kind="system")
        with contextlib.suppress(Exception):
            await self.store.audit("task.lease_lost",
                                   {"task_id": self.task_id, "owner": self.owner})
        run_task = self._run_task
        if (run_task is not None and not run_task.done()
                and run_task is not asyncio.current_task() and not self._releasing):
            run_task.cancel()

    async def _notify_blocked(self) -> None:
        if self._blocked_notified:
            return
        self._blocked_notified = True
        with contextlib.suppress(Exception):
            await self.store.add_activity(
                self.task_id, 0, 0, "system", "任务租约被占用",
                "该任务当前由其他 worker 持有有效租约；本进程不重复启动，"
                "等待租约释放/过期后再由恢复扫描接管", kind="system")
        with contextlib.suppress(Exception):
            await self.store.audit("task.lease_busy",
                                   {"task_id": self.task_id, "owner": self.owner})


def leased_entry(fn: _F) -> _F:
    """Decorate an async runner entrypoint with acquire → run → release.

    * If another live worker owns the task the wrapped method is skipped
      (returns ``None``) and the DB is left untouched.
    * Finish / failure / cancellation all release the lease.
    * Cancellation is re-raised so existing pause/stop semantics are unchanged;
      the release happens in ``finally``, and only a *lost* lease requeues.
    """

    @functools.wraps(fn)
    async def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        guard = getattr(self, "_lease_guard", None)
        if guard is None:
            return await fn(self, *args, **kwargs)
        if not await guard.acquire():
            return None
        outcome = "finished"
        try:
            return await fn(self, *args, **kwargs)
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except BaseException:
            outcome = "failed"
            raise
        finally:
            with contextlib.suppress(Exception):
                await guard.release(reason=f"runner:{outcome}")

    return wrapper  # type: ignore[return-value]
