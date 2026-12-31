"""SQLite persistence for the standalone QSight OAST gateway.

Design notes
------------
* The gateway is a *separate* public service.  This module only uses the Python
  standard library (``sqlite3``) so the gateway image stays small and has no
  dependency on the main QSight application.
* Every operation opens its own short-lived connection.  SQLite connections are
  not shared between threads, so FastAPI's threadpool workers can never trip
  over ``check_same_thread``.  Writes are additionally serialised with an
  in-process lock and ``BEGIN IMMEDIATE`` (which also protects against a second
  process touching the same database file).
* WAL mode + ``busy_timeout`` are enabled so concurrent callbacks and API polls
  do not fail with "database is locked".
* Tokens are bearer-capability URLs: whoever holds a callback URL can only
  generate hits for that token, never read events.  Reading requires the API
  key.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

#: Callback tokens issued by this gateway always start with this prefix so the
#: main QSight app can route ``rl_`` tokens to the relay provider.
TOKEN_PREFIX = "rl_"

#: Token shape accepted on callbacks.  Generated tokens are
#: ``rl_`` + ``secrets.token_urlsafe(24)`` (32 url-safe characters).  Rejecting
#: everything else before touching SQLite is defence in depth on top of
#: parameterised queries (unknown/malformed tokens never reach the database).
TOKEN_RE = re.compile(r"rl_[A-Za-z0-9_-]{16,64}")

#: Default token lifetime (seconds) when the request does not send ``ttl_s``.
DEFAULT_TOKEN_TTL_S = 86_400
#: Hard upper bound for a token lifetime (30 days).
MAX_TOKEN_TTL_S = 2_592_000
#: Expired tokens (and their events) are kept this long before being purged.
DEFAULT_EXPIRED_GRACE_S = 3_600
#: Upper bound on simultaneously stored tokens (including expired ones that are
#: still inside the grace period).
DEFAULT_MAX_TOKENS = 10_000
#: Global upper bound on stored events; the oldest events are dropped first.
DEFAULT_MAX_EVENTS = 500_000
#: A single token keeps at most this many hits (the newest ones win).
MAX_EVENTS_PER_TOKEN = 200

#: Callback input limits.  ``BODY_READ_LIMIT`` is enforced while streaming the
#: request; the remainder of a large body is never read.
BODY_READ_LIMIT = 65_536
BODY_STORE_LIMIT = 2_000
PATH_LIMIT = 400
UA_LIMIT = 200
METHOD_LIMIT = 10

#: Milliseconds SQLite waits for a competing writer before giving up.
BUSY_TIMEOUT_MS = 5_000


class TokenLimitReached(RuntimeError):
    """Raised when the configured token cap is full and no expired token can be freed."""


class TokenStoreError(RuntimeError):
    """Raised for unrecoverable storage problems (e.g. token allocation failure)."""


def is_valid_token(token: Any) -> bool:
    """Return True only for gateway-issued token shapes (``rl_`` + 16..64 chars)."""
    return isinstance(token, str) and TOKEN_RE.fullmatch(token) is not None


def iso_utc(ts: float) -> str:
    """Format a Unix timestamp as UTC ISO-8601 with millisecond precision (``...Z``)."""
    return (
        datetime.fromtimestamp(float(ts), tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _dump_ref(value: Any) -> str | None:
    """Serialise an optional task/intent reference while preserving its JSON type."""
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("task_id and intent_id must be strings or integers")
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _load_ref(raw: Any) -> Any:
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return raw


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tokens (
    token      TEXT PRIMARY KEY,
    task_id    TEXT,
    intent_id  TEXT,
    label      TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_expires_at ON tokens (expires_at);

CREATE TABLE IF NOT EXISTS events (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    token  TEXT NOT NULL,
    ts     REAL NOT NULL,
    method TEXT NOT NULL,
    path   TEXT NOT NULL,
    ua     TEXT NOT NULL,
    body   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_token_id ON events (token, id);
"""


def _event_dict(row: sqlite3.Row, *, include_token: bool = False) -> dict[str, Any]:
    event: dict[str, Any] = {
        "id": int(row["id"]),
        "ts": iso_utc(row["ts"]),
        "method": row["method"],
        "path": row["path"],
        "ua": row["ua"],
        "body": row["body"],
        "task_id": _load_ref(row["task_id"]),
        "intent_id": _load_ref(row["intent_id"]),
        "label": row["label"] or "",
    }
    if include_token:
        event["token"] = row["token"]
    return event


_EVENT_COLUMNS = (
    "e.id AS id, e.ts AS ts, e.method AS method, e.path AS path, e.ua AS ua, e.body AS body, "
    "e.token AS token, t.task_id AS task_id, t.intent_id AS intent_id, t.label AS label"
)


class OASTStore:
    """Thread-safe SQLite-backed token + event store."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        clock: Callable[[], float] | None = None,
        default_ttl_s: int = DEFAULT_TOKEN_TTL_S,
        max_ttl_s: int = MAX_TOKEN_TTL_S,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        max_events: int = DEFAULT_MAX_EVENTS,
        max_events_per_token: int = MAX_EVENTS_PER_TOKEN,
        expired_grace_s: int = DEFAULT_EXPIRED_GRACE_S,
    ) -> None:
        path = str(db_path)
        if not path or path == ":memory:":
            raise ValueError("db_path must be a filesystem path (in-memory SQLite is not supported)")
        self.db_path = path
        self._clock: Callable[[], float] = clock or time.time
        self.default_ttl_s = int(default_ttl_s)
        self.max_ttl_s = int(max_ttl_s)
        self.max_tokens = int(max_tokens)
        self.max_events = int(max_events)
        # The per-token cap is a product invariant (200 oldest hits dropped);
        # still clamp so a misconfiguration can never make it unbounded.
        self.max_events_per_token = max(1, min(int(max_events_per_token), MAX_EVENTS_PER_TOKEN))
        self.expired_grace_s = int(expired_grace_s)
        if self.default_ttl_s < 1 or self.max_ttl_s < 1 or self.default_ttl_s > self.max_ttl_s:
            raise ValueError("default_ttl_s must be between 1 and max_ttl_s")
        if self.max_tokens < 1 or self.max_events < 1 or self.expired_grace_s < 0:
            raise ValueError("max_tokens/max_events must be >= 1 and expired_grace_s >= 0")
        self._write_lock = threading.Lock()

    # ------------------------------------------------------------------ time
    def now(self) -> float:
        """Current time according to the injected clock."""
        return float(self._clock())

    # ------------------------------------------------------------ connections
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,  # explicit transactions only
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def init(self) -> None:
        """Create the data directory, enable WAL and make sure the schema exists."""
        parent = Path(self.db_path).expanduser().parent
        parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            journal_mode = str(mode[0] if mode else "").lower()
            if journal_mode != "wal":
                raise RuntimeError(
                    f"SQLite WAL mode could not be enabled for {self.db_path!r} (got {journal_mode!r}); "
                    "use a local filesystem rather than a network share"
                )
            conn.executescript(_SCHEMA_SQL)
        finally:
            conn.close()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # --------------------------------------------------------------- helpers
    def _purge_expired(self, conn: sqlite3.Connection, cutoff: float) -> dict[str, int]:
        """Delete tokens with ``expires_at <= cutoff`` and all of their events."""
        cur = conn.execute(
            "DELETE FROM events WHERE token IN (SELECT token FROM tokens WHERE expires_at <= ?)",
            (float(cutoff),),
        )
        deleted_events = int(cur.rowcount or 0)
        cur = conn.execute("DELETE FROM tokens WHERE expires_at <= ?", (float(cutoff),))
        deleted_tokens = int(cur.rowcount or 0)
        return {"tokens": deleted_tokens, "events": deleted_events}

    def purge_expired(self, *, now: float | None = None, grace_s: int | None = None) -> dict[str, int]:
        """Remove tokens that have been expired for longer than the grace period."""
        current = self.now() if now is None else float(now)
        grace = self.expired_grace_s if grace_s is None else int(grace_s)
        with self._write() as conn:
            return self._purge_expired(conn, current - grace)

    # ---------------------------------------------------------------- tokens
    def create_token(
        self,
        *,
        task_id: str | int | None = None,
        intent_id: str | int | None = None,
        label: str = "",
        ttl_s: int | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Create a token, purge expired data and enforce the token cap."""
        current = self.now() if now is None else float(now)
        ttl = self.default_ttl_s if ttl_s is None else int(ttl_s)
        ttl = max(1, min(ttl, self.max_ttl_s))
        label_text = "" if label is None else str(label)
        task_ref = _dump_ref(task_id)
        intent_ref = _dump_ref(intent_id)
        expires_at = current + ttl

        with self._write() as conn:
            # Routine cleanup: tokens expired for more than the grace period.
            self._purge_expired(conn, current - self.expired_grace_s)
            count = int(conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0])
            if count >= self.max_tokens:
                # Under capacity pressure, already-expired tokens lose their
                # grace period first.  Live tokens are never evicted.
                self._purge_expired(conn, current)
                count = int(conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0])
            if count >= self.max_tokens:
                raise TokenLimitReached(f"token limit reached ({self.max_tokens} live tokens)")

            token = ""
            for _ in range(8):
                candidate = TOKEN_PREFIX + secrets.token_urlsafe(24)
                try:
                    conn.execute(
                        "INSERT INTO tokens (token, task_id, intent_id, label, created_at, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (candidate, task_ref, intent_ref, label_text, current, expires_at),
                    )
                except sqlite3.IntegrityError:
                    continue  # astronomically unlikely collision; try again
                token = candidate
                break
            if not token:
                raise TokenStoreError("could not allocate a unique token")
            # A fresh token starts with no history (relevant only if a token was reused oddly).
            conn.execute("DELETE FROM events WHERE token = ?", (token,))

        return {
            "token": token,
            "created_at": current,
            "expires_at": expires_at,
            "ttl_s": ttl,
            "task_id": _load_ref(task_ref),
            "intent_id": _load_ref(intent_ref),
            "label": label_text,
        }

    def get_token(self, token: str) -> dict[str, Any] | None:
        """Return token metadata or None for unknown/malformed tokens."""
        if not is_valid_token(token):
            return None
        with self._read() as conn:
            row = conn.execute(
                "SELECT token, task_id, intent_id, label, created_at, expires_at "
                "FROM tokens WHERE token = ?",
                (token,),
            ).fetchone()
        if row is None:
            return None
        return {
            "token": row["token"],
            "task_id": _load_ref(row["task_id"]),
            "intent_id": _load_ref(row["intent_id"]),
            "label": row["label"] or "",
            "created_at": float(row["created_at"]),
            "expires_at": float(row["expires_at"]),
        }

    def delete_token(self, token: str) -> int:
        """Delete a token and its events.  Idempotent; returns the number of events removed."""
        if not is_valid_token(token):
            return 0
        with self._write() as conn:
            cur = conn.execute("DELETE FROM events WHERE token = ?", (token,))
            deleted_events = int(cur.rowcount or 0)
            conn.execute("DELETE FROM tokens WHERE token = ?", (token,))
        return deleted_events

    # ---------------------------------------------------------------- events
    def record_event(
        self,
        token: str,
        *,
        method: str,
        path: str,
        ua: str,
        body: str,
        now: float | None = None,
    ) -> str:
        """Record one callback hit.

        Returns ``"recorded"``, ``"unknown"`` (missing/malformed token) or
        ``"expired"`` (TTL elapsed; the hit is deliberately *not* stored).
        """
        if not is_valid_token(token):
            return "unknown"
        current = self.now() if now is None else float(now)
        with self._write() as conn:
            row = conn.execute("SELECT expires_at FROM tokens WHERE token = ?", (token,)).fetchone()
            if row is None:
                return "unknown"
            if float(row["expires_at"]) <= current:
                return "expired"
            conn.execute(
                "INSERT INTO events (token, ts, method, path, ua, body) VALUES (?, ?, ?, ?, ?, ?)",
                (token, current, str(method), str(path), str(ua), str(body)),
            )
            # Keep only the newest max_events_per_token hits for this token.
            conn.execute(
                "DELETE FROM events WHERE token = ? AND id <= ("
                "  SELECT id FROM events WHERE token = ? ORDER BY id DESC LIMIT 1 OFFSET ?"
                ")",
                (token, token, self.max_events_per_token),
            )
            # Global cap: drop the oldest events anywhere in the database.
            total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            if total > self.max_events:
                cutoff_row = conn.execute(
                    "SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?",
                    (self.max_events - 1,),
                ).fetchone()
                if cutoff_row is not None:
                    conn.execute("DELETE FROM events WHERE id <= ?", (int(cutoff_row["id"]),))
        return "recorded"

    def list_events(self, token: str, *, after_id: int = 0, limit: int = 200) -> tuple[list[dict[str, Any]], bool]:
        """Return (hits, has_more) for one token, ascending by id, ids > after_id."""
        if not is_valid_token(token):
            return [], False
        fetch = max(1, int(limit)) + 1
        with self._read() as conn:
            rows = conn.execute(
                f"SELECT {_EVENT_COLUMNS} FROM events e JOIN tokens t ON t.token = e.token "
                "WHERE e.token = ? AND e.id > ? ORDER BY e.id ASC LIMIT ?",
                (token, int(after_id), fetch),
            ).fetchall()
        has_more = len(rows) > int(limit)
        return [_event_dict(row) for row in rows[: int(limit)]], has_more

    def list_all_events(self, *, after_id: int = 0, limit: int = 200) -> tuple[list[dict[str, Any]], bool]:
        """Return (hits, has_more) across all tokens, ascending by id, ids > after_id."""
        fetch = max(1, int(limit)) + 1
        with self._read() as conn:
            rows = conn.execute(
                f"SELECT {_EVENT_COLUMNS} FROM events e JOIN tokens t ON t.token = e.token "
                "WHERE e.id > ? ORDER BY e.id ASC LIMIT ?",
                (int(after_id), fetch),
            ).fetchall()
        has_more = len(rows) > int(limit)
        return [_event_dict(row, include_token=True) for row in rows[: int(limit)]], has_more

    # --------------------------------------------------------------- support
    def counts(self) -> dict[str, int]:
        """Row counts, used by tests and for diagnostics."""
        with self._read() as conn:
            tokens = int(conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0])
            events = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        return {"tokens": tokens, "events": events}
