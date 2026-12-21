"""SQLite storage for the append-only evidence event stream (docs/359 storage fix).

Before this module the whole ``evidence_events`` stream and both read models lived
inside one ``settings.value`` JSON blob per task (observed: 350 KB stream +
277 KB audit view + 24 KB planner view for a single task).  Every append
rewrote all of that JSON and every projection refresh rewrote the audit view
again.  This module moves the data into dedicated SQLite tables:

``evidence_events``
    Hot append-only event rows.  ``PRIMARY KEY(task_id, seq)`` plus explicit
    ``(task_id, seq)`` / ``(task_id, kind, seq)`` / ``(task_id, dedupe_key)``
    indexes.  Rows are only inserted, never updated in place.
``evidence_event_archive``
    Rotated rows (same shape + ``archived_at`` / ``archive_reason``).  Old
    events are *moved* here, never deleted, so the complete hash chain and the
    audit history stay available while the hot table stays bounded.
``evidence_event_heads``
    One lightweight materialised head per task (seq / count / hash / archive
    watermarks).  This is what gets mirrored into the old settings key so
    existing observability code still sees a small ``task.evidence_events.*``
    document.
``evidence_event_projections``
    Current ``planner_view`` / ``audit_view`` snapshot per task (upserted).
``evidence_event_planner_buffers``
    Bounded ring buffer of recent planner snapshots (old rows are pruned).

The public API stays in :mod:`qsight.core.evidence_events`; this module only
contains SQL primitives, retention and read-only storage statistics.
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Iterable, Mapping

EVENTS_TABLE = "evidence_events"
ARCHIVE_TABLE = "evidence_event_archive"
HEADS_TABLE = "evidence_event_heads"
PROJECTIONS_TABLE = "evidence_event_projections"
PLANNER_BUFFER_TABLE = "evidence_event_planner_buffers"

STORAGE_SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64

#: Per-task hot rows before append auto-rotates older rows to the archive.
DEFAULT_HOT_LIMIT = 1000
#: How many newest rows stay hot after a rotation / compaction.
DEFAULT_KEEP_HOT = 800
#: Bounded ring buffer size for planner projection snapshots.
DEFAULT_PLANNER_BUFFERS = 8

#: All DDL is idempotent and is also present in ``qsight/db/schema.sql``.
DDL: tuple[str, ...] = (
    "CREATE TABLE IF NOT EXISTS evidence_events ("
    " task_id TEXT NOT NULL,"
    " seq INTEGER NOT NULL,"
    " id TEXT NOT NULL DEFAULT '',"
    " kind TEXT NOT NULL,"
    " ts TEXT NOT NULL DEFAULT '',"
    " actor TEXT NOT NULL DEFAULT 'system',"
    " ref TEXT NOT NULL DEFAULT '',"
    " payload TEXT NOT NULL DEFAULT '{}',"
    " dedupe_key TEXT NOT NULL DEFAULT '',"
    " prev_hash TEXT NOT NULL DEFAULT '',"
    " hash TEXT NOT NULL DEFAULT '',"
    " body TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (task_id, seq))",
    "CREATE INDEX IF NOT EXISTS idx_evidence_events_task_seq"
    " ON evidence_events(task_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_events_task_kind_seq"
    " ON evidence_events(task_id, kind, seq)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_events_task_dedupe"
    " ON evidence_events(task_id, dedupe_key)",
    "CREATE TABLE IF NOT EXISTS evidence_event_archive ("
    " task_id TEXT NOT NULL,"
    " seq INTEGER NOT NULL,"
    " id TEXT NOT NULL DEFAULT '',"
    " kind TEXT NOT NULL,"
    " ts TEXT NOT NULL DEFAULT '',"
    " actor TEXT NOT NULL DEFAULT 'system',"
    " ref TEXT NOT NULL DEFAULT '',"
    " payload TEXT NOT NULL DEFAULT '{}',"
    " dedupe_key TEXT NOT NULL DEFAULT '',"
    " prev_hash TEXT NOT NULL DEFAULT '',"
    " hash TEXT NOT NULL DEFAULT '',"
    " body TEXT NOT NULL DEFAULT '',"
    " archived_at TEXT NOT NULL DEFAULT '',"
    " archive_reason TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (task_id, seq))",
    "CREATE INDEX IF NOT EXISTS idx_evidence_event_archive_task_seq"
    " ON evidence_event_archive(task_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_event_archive_task_kind_seq"
    " ON evidence_event_archive(task_id, kind, seq)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_event_archive_task_dedupe"
    " ON evidence_event_archive(task_id, dedupe_key)",
    "CREATE TABLE IF NOT EXISTS evidence_event_heads ("
    " task_id TEXT PRIMARY KEY,"
    " schema INTEGER NOT NULL DEFAULT 1,"
    " seq INTEGER NOT NULL DEFAULT 0,"
    " event_count INTEGER NOT NULL DEFAULT 0,"
    " first_seq INTEGER NOT NULL DEFAULT 0,"
    " last_seq INTEGER NOT NULL DEFAULT 0,"
    " updated_at TEXT NOT NULL DEFAULT '',"
    " head_hash TEXT NOT NULL DEFAULT '',"
    " archived_count INTEGER NOT NULL DEFAULT 0,"
    " archived_through_seq INTEGER NOT NULL DEFAULT 0,"
    " storage TEXT NOT NULL DEFAULT 'sqlite',"
    " migrated_from_settings INTEGER NOT NULL DEFAULT 0,"
    " migrated_at TEXT NOT NULL DEFAULT '',"
    " compacted_at TEXT NOT NULL DEFAULT '')",
    "CREATE TABLE IF NOT EXISTS evidence_event_projections ("
    " task_id TEXT NOT NULL,"
    " view TEXT NOT NULL,"
    " source_seq INTEGER NOT NULL DEFAULT 0,"
    " generated_at TEXT NOT NULL DEFAULT '',"
    " payload TEXT NOT NULL DEFAULT '{}',"
    " updated_at TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (task_id, view))",
    "CREATE INDEX IF NOT EXISTS idx_evidence_event_projections_view"
    " ON evidence_event_projections(view, task_id)",
    "CREATE TABLE IF NOT EXISTS evidence_event_planner_buffers ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " task_id TEXT NOT NULL,"
    " source_seq INTEGER NOT NULL DEFAULT 0,"
    " generated_at TEXT NOT NULL DEFAULT '',"
    " payload TEXT NOT NULL DEFAULT '{}',"
    " created_at TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS idx_evidence_event_planner_buffers_task"
    " ON evidence_event_planner_buffers(task_id, id DESC)",
)


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")


def _loads(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8", "ignore")
        except Exception:                                        # noqa: BLE001
            return default
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except Exception:                                        # noqa: BLE001
            return default
    return default


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:                                            # noqa: BLE001
        return default


def sql_available(store: Any) -> bool:
    """True when ``store`` is an initialised SQLite Store (not a fake/ro store)."""
    return (
        getattr(store, "_db", None) is not None
        and hasattr(store, "_write_lock")
        and hasattr(store, "_fetchall")
    )


async def _rows(store: Any, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
    try:
        got = await store._fetchall(sql, tuple(args)) or []
        return [dict(r) for r in got]
    except Exception:                                            # noqa: BLE001
        return []


async def ensure_schema(store: Any) -> bool:
    """Create the evidence-event tables/indexes if missing (idempotent)."""
    if not sql_available(store):
        return False
    async with store._write_lock:
        for stmt in DDL:
            await store.db.execute(stmt)
        await store.db.commit()
    return True


# --------------------------------------------------------------------------- #
# read helpers
# --------------------------------------------------------------------------- #
async def head(store: Any, task_id: str) -> dict[str, Any] | None:
    rows = await _rows(store, "SELECT * FROM evidence_event_heads WHERE task_id=?",
                       (str(task_id),))
    return rows[0] if rows else None


async def all_heads(store: Any) -> list[dict[str, Any]]:
    return await _rows(store, "SELECT * FROM evidence_event_heads ORDER BY task_id")


async def event_rows(store: Any, task_id: str, *, kind: str = "",
                     limit: int | None = None, ascending: bool = True,
                     include_archived: bool = True) -> list[dict[str, Any]]:
    """Return raw ``{seq, kind, body}`` rows from hot + archive, ordered by seq.

    ``limit`` follows the historical ``list_events`` semantics: newest N rows
    are selected, then returned ascending (default) or descending.
    """
    tid = str(task_id or "")
    if not tid:
        return []
    cols = ("task_id, seq, id, kind, ts, actor, ref, payload, dedupe_key, prev_hash,"
            " hash, body")
    selects = [f"SELECT {cols} FROM evidence_events WHERE task_id=?"]
    args: list[Any] = [tid]
    if include_archived:
        selects.append(f"SELECT {cols} FROM evidence_event_archive WHERE task_id=?")
        args.append(tid)
    sql = f"SELECT {cols} FROM (" + " UNION ALL ".join(selects) + ")"
    if kind:
        sql += " WHERE kind=?"
        args.append(str(kind))
    cap: int | None = None
    if limit is not None:
        try:
            cap = max(0, int(limit))
        except Exception:                                        # noqa: BLE001
            cap = 0
        if cap == 0:
            return []
    if cap is not None:
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(cap)
    else:
        sql += " ORDER BY seq " + ("ASC" if ascending else "DESC")
    rows = await _rows(store, sql, args)
    if cap is not None and ascending:
        rows.reverse()
    return rows


async def event_by_dedupe(store: Any, task_id: str, dedupe_key: str) -> dict[str, Any] | None:
    dkey = str(dedupe_key or "")
    if not dkey:
        return None
    rows = await _rows(
        store,
        "SELECT seq, body, dedupe_key FROM ("
        " SELECT seq, body, dedupe_key FROM evidence_events WHERE task_id=? AND dedupe_key=?"
        " UNION ALL"
        " SELECT seq, body, dedupe_key FROM evidence_event_archive"
        " WHERE task_id=? AND dedupe_key=?) LIMIT 1",
        (str(task_id), dkey, str(task_id), dkey))
    return rows[0] if rows else None


async def get_projection(store: Any, task_id: str, view: str) -> dict[str, Any] | None:
    rows = await _rows(
        store,
        "SELECT task_id, view, source_seq, generated_at, payload, updated_at"
        " FROM evidence_event_projections WHERE task_id=? AND view=?",
        (str(task_id), str(view)))
    if not rows:
        return None
    row = rows[0]
    payload = _loads(row.get("payload"), {})
    return {
        "task_id": str(row.get("task_id") or task_id),
        "view": str(row.get("view") or view),
        "source_seq": _int(row.get("source_seq")),
        "generated_at": str(row.get("generated_at") or ""),
        "updated_at": str(row.get("updated_at") or ""),
        "payload": dict(payload) if isinstance(payload, Mapping) else {},
    }


async def planner_buffers(store: Any, task_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
    rows = await _rows(
        store,
        "SELECT id, task_id, source_seq, generated_at, payload, created_at"
        " FROM evidence_event_planner_buffers WHERE task_id=? ORDER BY id DESC LIMIT ?",
        (str(task_id), max(1, int(limit or 20))))
    out: list[dict[str, Any]] = []
    for row in rows:
        payload = _loads(row.get("payload"), {})
        out.append({**row, "payload": dict(payload) if isinstance(payload, Mapping) else {}})
    return out


# --------------------------------------------------------------------------- #
# write helpers (all callers must hold the asyncio per-task lock; these take
# Store's own write lock so writers stay serialised with the rest of the app)
# --------------------------------------------------------------------------- #
async def _aggregate_on(conn: Any, table: str, task_id: str) -> dict[str, int]:
    cur = await conn.execute(
        f"SELECT COUNT(*) n, COALESCE(MIN(seq),0) mn, COALESCE(MAX(seq),0) mx,"
        f" COALESCE(SUM(LENGTH(body)),0) bytes FROM {table} WHERE task_id=?",
        (task_id,))
    row = await cur.fetchone()
    await cur.close()
    if row is None:
        return {"n": 0, "mn": 0, "mx": 0, "bytes": 0}
    return {"n": _int(row["n"]), "mn": _int(row["mn"]), "mx": _int(row["mx"]),
            "bytes": _int(row["bytes"])}


async def _refresh_head_on(conn: Any, task_id: str, *, updated_at: str = "",
                           migrated: bool = False, compacted: bool = False) -> dict[str, Any]:
    tid = str(task_id)
    hot = await _aggregate_on(conn, EVENTS_TABLE, tid)
    arc = await _aggregate_on(conn, ARCHIVE_TABLE, tid)
    cur = await conn.execute(
        f"SELECT seq, ts, hash FROM {EVENTS_TABLE} WHERE task_id=? ORDER BY seq DESC LIMIT 1",
        (tid,))
    last = await cur.fetchone()
    await cur.close()
    if last is None:
        cur = await conn.execute(
            f"SELECT seq, ts, hash FROM {ARCHIVE_TABLE} WHERE task_id=? ORDER BY seq DESC LIMIT 1",
            (tid,))
        last = await cur.fetchone()
        await cur.close()
    cur = await conn.execute(
        "SELECT updated_at, migrated_at, compacted_at FROM evidence_event_heads WHERE task_id=?",
        (tid,))
    old = await cur.fetchone()
    await cur.close()
    old_updated = str(old["updated_at"] or "") if old is not None else ""
    old_migrated_at = str(old["migrated_at"] or "") if old is not None else ""
    old_compacted_at = str(old["compacted_at"] or "") if old is not None else ""

    total = hot["n"] + arc["n"]
    seq = max(hot["mx"], arc["mx"])
    firsts = [x for x in (hot["mn"], arc["mn"]) if x > 0]
    first_seq = min(firsts) if firsts else 0
    last_row_seq = _int(last["seq"]) if last is not None else 0
    last_seq = max(seq, last_row_seq)
    head_hash = str(last["hash"] or "") if last is not None else GENESIS_HASH
    now = now_iso()
    upd = updated_at or (str(last["ts"] or "") if last is not None else "") or old_updated or now
    migrated_at = now if migrated else old_migrated_at
    compacted_at = now if compacted else old_compacted_at
    await conn.execute(
        "INSERT INTO evidence_event_heads(task_id, schema, seq, event_count, first_seq,"
        " last_seq, updated_at, head_hash, archived_count, archived_through_seq, storage,"
        " migrated_from_settings, migrated_at, compacted_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,'sqlite',?,?,?)"
        " ON CONFLICT(task_id) DO UPDATE SET"
        " schema=excluded.schema, seq=excluded.seq, event_count=excluded.event_count,"
        " first_seq=excluded.first_seq, last_seq=excluded.last_seq,"
        " updated_at=excluded.updated_at, head_hash=excluded.head_hash,"
        " archived_count=excluded.archived_count,"
        " archived_through_seq=excluded.archived_through_seq, storage='sqlite',"
        " migrated_from_settings=MAX(evidence_event_heads.migrated_from_settings,"
        " excluded.migrated_from_settings),"
        " migrated_at=CASE WHEN excluded.migrated_at<>'' THEN excluded.migrated_at"
        " ELSE evidence_event_heads.migrated_at END,"
        " compacted_at=CASE WHEN excluded.compacted_at<>'' THEN excluded.compacted_at"
        " ELSE evidence_event_heads.compacted_at END",
        (tid, STORAGE_SCHEMA_VERSION, seq, total, first_seq, last_seq, upd, head_hash,
         arc["n"], arc["mx"], 1 if migrated else 0, migrated_at, compacted_at))
    cur = await conn.execute("SELECT * FROM evidence_event_heads WHERE task_id=?", (tid,))
    row = await cur.fetchone()
    await cur.close()
    return dict(row) if row is not None else {}


async def _insert_events(conn: Any, task_id: str, events: Iterable[Mapping[str, Any]]) -> int:
    sql = (
        "INSERT OR IGNORE INTO evidence_events(task_id, seq, id, kind, ts, actor, ref,"
        " payload, dedupe_key, prev_hash, hash, body) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
    inserted = 0
    for ev in events:
        if not isinstance(ev, Mapping):
            continue
        payload = ev.get("payload")
        body = _dumps(dict(ev))
        cur = await conn.execute(sql, (
            str(task_id), _int(ev.get("seq")), str(ev.get("id") or ""),
            str(ev.get("kind") or ""), str(ev.get("ts") or ""),
            str(ev.get("actor") or "system"), str(ev.get("ref") or ""),
            _dumps(payload if isinstance(payload, Mapping) else {}),
            str(ev.get("dedupe_key") or ""), str(ev.get("prev_hash") or ""),
            str(ev.get("hash") or ""), body))
        inserted += max(0, int(cur.rowcount or 0))
        await cur.close()
    return inserted


async def _rotate_on(conn: Any, task_id: str, keep_hot: int, *, reason: str = "rotate") -> int:
    """Move hot rows older than the newest ``keep_hot`` rows into the archive."""
    tid = str(task_id)
    keep = max(0, int(keep_hot))
    cur = await conn.execute(
        f"SELECT seq FROM {EVENTS_TABLE} WHERE task_id=? ORDER BY seq DESC LIMIT -1 OFFSET ?",
        (tid, keep))
    rows = await cur.fetchall()
    await cur.close()
    if not rows:
        return 0
    cutoff = max(_int(r[0]) for r in rows)
    cur = await conn.execute(
        f"INSERT OR IGNORE INTO {ARCHIVE_TABLE}(task_id, seq, id, kind, ts, actor, ref,"
        " payload, dedupe_key, prev_hash, hash, body, archived_at, archive_reason)"
        f" SELECT task_id, seq, id, kind, ts, actor, ref, payload, dedupe_key, prev_hash,"
        f" hash, body, ?, ? FROM {EVENTS_TABLE} WHERE task_id=? AND seq<=?",
        (now_iso(), str(reason or "rotate"), tid, cutoff))
    await cur.close()
    cur = await conn.execute(
        f"DELETE FROM {EVENTS_TABLE} WHERE task_id=? AND seq<=?", (tid, cutoff))
    moved = max(0, int(cur.rowcount or 0))
    await cur.close()
    return moved


async def append_events(store: Any, task_id: str, events: Iterable[Mapping[str, Any]], *,
                        hot_limit: int = 0, keep_hot: int | None = None,
                        updated_at: str = "") -> dict[str, Any]:
    """Atomically insert rows (+ optional auto-rotation) and refresh the head."""
    tid = str(task_id or "")
    evs = [dict(e) for e in events if isinstance(e, Mapping)]
    async with store._write_lock:
        conn = store.db
        inserted = await _insert_events(conn, tid, evs)
        archived = 0
        lim = _int(hot_limit)
        if lim > 0:
            agg = await _aggregate_on(conn, EVENTS_TABLE, tid)
            if agg["n"] > lim:
                target = lim if keep_hot is None else max(0, min(_int(keep_hot), lim))
                if agg["n"] > target:
                    archived = await _rotate_on(conn, tid, target, reason="auto")
        upd = updated_at or (str(evs[-1].get("ts") or "") if evs else "")
        head_row = await _refresh_head_on(conn, tid, updated_at=upd)
        await conn.commit()
    return {"inserted": inserted, "archived": archived, "head": head_row}


async def refresh_head(store: Any, task_id: str, *, updated_at: str = "",
                       migrated: bool = False, compacted: bool = False) -> dict[str, Any]:
    tid = str(task_id or "")
    async with store._write_lock:
        head_row = await _refresh_head_on(store.db, tid, updated_at=updated_at,
                                          migrated=migrated, compacted=compacted)
        await store.db.commit()
    return head_row


async def save_projection(store: Any, task_id: str, view: str, *, source_seq: int,
                          generated_at: str, payload: Mapping[str, Any],
                          planner_buffer: bool = False,
                          keep_buffers: int = DEFAULT_PLANNER_BUFFERS) -> None:
    tid = str(task_id or "")
    now = now_iso()
    body = _dumps(dict(payload))
    async with store._write_lock:
        conn = store.db
        await conn.execute(
            "INSERT INTO evidence_event_projections(task_id, view, source_seq,"
            " generated_at, payload, updated_at) VALUES(?,?,?,?,?,?)"
            " ON CONFLICT(task_id, view) DO UPDATE SET source_seq=excluded.source_seq,"
            " generated_at=excluded.generated_at, payload=excluded.payload,"
            " updated_at=excluded.updated_at",
            (tid, str(view), _int(source_seq), str(generated_at or now), body, now))
        if planner_buffer:
            await conn.execute(
                "INSERT INTO evidence_event_planner_buffers(task_id, source_seq,"
                " generated_at, payload, created_at) VALUES(?,?,?,?,?)",
                (tid, _int(source_seq), str(generated_at or now), body, now))
            keep = _int(keep_buffers, DEFAULT_PLANNER_BUFFERS)
            if keep <= 0:
                await conn.execute(
                    "DELETE FROM evidence_event_planner_buffers WHERE task_id=?", (tid,))
            else:
                await conn.execute(
                    "DELETE FROM evidence_event_planner_buffers WHERE task_id=?"
                    " AND id NOT IN (SELECT id FROM evidence_event_planner_buffers"
                    " WHERE task_id=? ORDER BY id DESC LIMIT ?)",
                    (tid, tid, keep))
        await conn.commit()


async def rotate_events(store: Any, task_id: str | None = None, *,
                        keep_hot: int = DEFAULT_KEEP_HOT,
                        reason: str = "rotate") -> dict[str, Any]:
    """Archive all but the newest ``keep_hot`` hot rows per task (audit kept)."""
    await ensure_schema(store)
    keep = max(0, _int(keep_hot, DEFAULT_KEEP_HOT))
    tids: list[str] = []
    if task_id:
        tids = [str(task_id)]
    else:
        rows = await _rows(
            store,
            "SELECT task_id FROM evidence_event_heads"
            " UNION SELECT DISTINCT task_id FROM evidence_events"
            " UNION SELECT DISTINCT task_id FROM evidence_event_archive"
            " ORDER BY task_id")
        tids = [str(r.get("task_id")) for r in rows if r.get("task_id")]
    out_tasks: list[dict[str, Any]] = []
    total_moved = 0
    for tid in tids:
        async with store._write_lock:
            conn = store.db
            moved = await _rotate_on(conn, tid, keep, reason=reason)
            head_row = await _refresh_head_on(conn, tid, compacted=bool(moved))
            await conn.commit()
        total_moved += moved
        out_tasks.append({
            "task_id": tid, "archived": moved, "seq": _int(head_row.get("seq")),
            "event_count": _int(head_row.get("event_count")),
            "archived_count": _int(head_row.get("archived_count")),
            "archived_through_seq": _int(head_row.get("archived_through_seq")),
        })
    return {"ok": True, "keep_hot": keep, "archived": total_moved,
            "rotated": total_moved, "tasks": out_tasks}


async def prune_planner_buffers(store: Any, task_id: str | None = None, *,
                                keep: int = DEFAULT_PLANNER_BUFFERS) -> dict[str, Any]:
    """Delete old planner snapshot rows, keeping the newest ``keep`` per task."""
    await ensure_schema(store)
    cap = max(0, _int(keep, DEFAULT_PLANNER_BUFFERS))
    tids: list[str] = []
    if task_id:
        tids = [str(task_id)]
    else:
        rows = await _rows(
            store,
            "SELECT DISTINCT task_id FROM evidence_event_planner_buffers ORDER BY task_id")
        tids = [str(r.get("task_id")) for r in rows if r.get("task_id")]
    removed = 0
    out_tasks: list[dict[str, Any]] = []
    for tid in tids:
        async with store._write_lock:
            conn = store.db
            if cap <= 0:
                cur = await conn.execute(
                    "DELETE FROM evidence_event_planner_buffers WHERE task_id=?", (tid,))
            else:
                cur = await conn.execute(
                    "DELETE FROM evidence_event_planner_buffers WHERE task_id=?"
                    " AND id NOT IN (SELECT id FROM evidence_event_planner_buffers"
                    " WHERE task_id=? ORDER BY id DESC LIMIT ?)",
                    (tid, tid, cap))
            gone = max(0, int(cur.rowcount or 0))
            await cur.close()
            await conn.commit()
        removed += gone
        out_tasks.append({"task_id": tid, "removed": gone})
    return {"ok": True, "keep": cap, "removed": removed, "tasks": out_tasks}


async def optimize(store: Any, *, vacuum: bool = False) -> dict[str, Any]:
    """Checkpoint the WAL and optionally VACUUM (explicit maintenance only)."""
    if not sql_available(store):
        return {"ok": False, "reason": "sql store unavailable"}
    out: dict[str, Any] = {"ok": True, "vacuum": bool(vacuum)}
    async with store._write_lock:
        try:
            cur = await store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            await cur.fetchall()
            await cur.close()
        except Exception as exc:                                 # noqa: BLE001
            out["wal_checkpoint_error"] = f"{type(exc).__name__}:{exc}"
        if vacuum:
            try:
                await store.db.execute("VACUUM")
                out["vacuumed"] = True
            except Exception as exc:                             # noqa: BLE001
                out["vacuum_error"] = f"{type(exc).__name__}:{exc}"
        await store.db.commit()
    return out


# --------------------------------------------------------------------------- #
# read-only storage statistics / migration signals (used by CLI diagnostics)
# --------------------------------------------------------------------------- #
_LEGACY_KEY_PREFIX = "task.evidence_events."
_LEGACY_ALIAS_PREFIX = "task.evidence_events_planner_view."


def legacy_key_parts(key: str) -> tuple[str, str] | None:
    """Return ``(task_id, kind)`` for legacy evidence settings keys.

    ``kind`` is one of ``stream`` / ``planner_view`` / ``audit_view`` /
    ``planner_view_alias``.  Returns ``None`` for unrelated keys.
    """
    k = str(key or "")
    if k.startswith(_LEGACY_ALIAS_PREFIX):
        tid = k[len(_LEGACY_ALIAS_PREFIX):]
        return (tid, "planner_view_alias") if tid else None
    if not k.startswith(_LEGACY_KEY_PREFIX):
        return None
    rest = k[len(_LEGACY_KEY_PREFIX):]
    if rest.endswith(".planner_view"):
        tid = rest[: -len(".planner_view")]
        return (tid, "planner_view") if tid else None
    if rest.endswith(".audit_view"):
        tid = rest[: -len(".audit_view")]
        return (tid, "audit_view") if tid else None
    return (rest, "stream") if rest else None


async def _table_names(store: Any) -> set[str]:
    rows = await _rows(store, "SELECT name FROM sqlite_master WHERE type='table'")
    return {str(r.get("name") or "") for r in rows}


async def legacy_settings_rows(store: Any) -> list[dict[str, Any]]:
    """Read legacy evidence settings rows; tolerant of old/missing databases."""
    rows = await _rows(
        store,
        "SELECT key, value, updated_at FROM settings"
        " WHERE key LIKE 'task.evidence_events.%'"
        " OR key LIKE 'task.evidence_events_planner_view.%'")
    out: list[dict[str, Any]] = []
    for row in rows:
        key = str(row.get("key") or "")
        parts = legacy_key_parts(key)
        if parts is None:
            continue
        raw = row.get("value")
        doc = _loads(raw, None)
        inline_events = 0
        if parts[1] == "stream" and isinstance(doc, Mapping):
            events = doc.get("events")
            if isinstance(events, list):
                inline_events = len(events)
        out.append({
            "key": key, "task_id": parts[0], "kind": parts[1],
            "bytes": len(raw.encode("utf-8", "ignore")) if isinstance(raw, str) else len(raw or b""),
            "inline_events": inline_events,
            "valid": isinstance(doc, (Mapping, list)),
        })
    return out


def _setting_kind(key: str) -> str:
    parts = legacy_key_parts(key)
    return parts[1] if parts else "other"


async def storage_stats(store: Any, task_id: str | None = None) -> dict[str, Any]:
    """Collect a compact, JSON-serialisable storage report (read-only)."""
    tid_filter = str(task_id or "").strip()
    names = await _table_names(store)
    tables = {
        name: name in names
        for name in (EVENTS_TABLE, ARCHIVE_TABLE, HEADS_TABLE, PROJECTIONS_TABLE,
                     PLANNER_BUFFER_TABLE)
    }
    sql_ready = all(tables.values())

    legacy = await legacy_settings_rows(store)
    task_ids: set[str] = set()
    if tid_filter:
        task_ids.add(tid_filter)
    for row in legacy:
        task_ids.add(str(row["task_id"]))
    if sql_ready:
        for table in (HEADS_TABLE, EVENTS_TABLE, ARCHIVE_TABLE, PROJECTIONS_TABLE,
                      PLANNER_BUFFER_TABLE):
            got = await _rows(store, f"SELECT DISTINCT task_id FROM {table}")
            for r in got:
                if r.get("task_id"):
                    task_ids.add(str(r["task_id"]))
    elif not legacy and "settings" not in names:
        task_ids = set()

    tasks: list[dict[str, Any]] = []
    totals: dict[str, int] = {
        "tasks": 0, "hot_events": 0, "archived_events": 0, "total_events": 0,
        "hot_bytes": 0, "archive_bytes": 0, "planner_buffers": 0,
        "planner_buffer_bytes": 0, "projection_bytes": 0,
        "settings_rows": 0, "settings_bytes": 0, "legacy_inline_events": 0,
        "legacy_inline_bytes": 0,
    }
    legacy_modes: list[str] = []

    for tid in sorted(t for t in task_ids if t):
        head_row: dict[str, Any] = {}
        if sql_ready:
            got = await _rows(store, "SELECT * FROM evidence_event_heads WHERE task_id=?",
                              (tid,))
            head_row = got[0] if got else {}
        hot = {"n": 0, "mn": 0, "mx": 0, "bytes": 0}
        arc = {"n": 0, "mn": 0, "mx": 0, "bytes": 0}
        if sql_ready:
            hot = await _rows(
                store,
                "SELECT COUNT(*) n, COALESCE(MIN(seq),0) mn, COALESCE(MAX(seq),0) mx,"
                " COALESCE(SUM(LENGTH(body)),0) bytes FROM evidence_events WHERE task_id=?",
                (tid,))
            hot = hot[0] if hot else hot
            arc = await _rows(
                store,
                "SELECT COUNT(*) n, COALESCE(MIN(seq),0) mn, COALESCE(MAX(seq),0) mx,"
                " COALESCE(SUM(LENGTH(body)),0) bytes FROM evidence_event_archive"
                " WHERE task_id=?", (tid,))
            arc = arc[0] if arc else arc
        projections: dict[str, dict[str, Any]] = {}
        if sql_ready:
            for row in await _rows(
                    store,
                    "SELECT view, source_seq, generated_at, LENGTH(payload) bytes"
                    " FROM evidence_event_projections WHERE task_id=?", (tid,)):
                projections[str(row.get("view") or "")] = {
                    "source_seq": _int(row.get("source_seq")),
                    "bytes": _int(row.get("bytes")),
                    "generated_at": str(row.get("generated_at") or ""),
                }
        buffers = {"count": 0, "bytes": 0}
        if sql_ready:
            got = await _rows(
                store,
                "SELECT COUNT(*) n, COALESCE(SUM(LENGTH(payload)),0) bytes"
                " FROM evidence_event_planner_buffers WHERE task_id=?", (tid,))
            if got:
                buffers = {"count": _int(got[0].get("n")), "bytes": _int(got[0].get("bytes"))}
        setting_rows: list[dict[str, Any]] = []
        inline_events = 0
        inline_bytes = 0
        for row in legacy:
            if str(row["task_id"]) != tid:
                continue
            setting_rows.append({
                "kind": row["kind"], "bytes": row["bytes"],
                "inline_events": row["inline_events"], "valid": row["valid"]})
            if row["inline_events"]:
                inline_events += int(row["inline_events"])
                inline_bytes += int(row["bytes"])
        if inline_events:
            legacy_modes.append(tid)
        task = {
            "task_id": tid,
            "seq": _int(head_row.get("seq")),
            "event_count": _int(head_row.get("event_count")) or (hot["n"] + arc["n"]),
            "last_seq": _int(head_row.get("last_seq")),
            "first_seq": _int(head_row.get("first_seq")),
            "head_hash": str(head_row.get("head_hash") or ""),
            "updated_at": str(head_row.get("updated_at") or ""),
            "storage": str(head_row.get("storage") or ("sqlite" if sql_ready else "settings")),
            "migrated_from_settings": bool(head_row.get("migrated_from_settings")),
            "migrated_at": str(head_row.get("migrated_at") or ""),
            "compacted_at": str(head_row.get("compacted_at") or ""),
            "hot_events": _int(hot["n"]), "archived_events": _int(arc["n"]),
            "hot_bytes": _int(hot["bytes"]), "archive_bytes": _int(arc["bytes"]),
            "archived_through_seq": _int(head_row.get("archived_through_seq")),
            "projections": projections,
            "planner_buffers": buffers,
            "settings": setting_rows,
            "settings_bytes": sum(int(x["bytes"]) for x in setting_rows),
            "legacy_inline_events": inline_events,
            "legacy_inline_bytes": inline_bytes,
        }
        task["total_events"] = task["hot_events"] + task["archived_events"]
        tasks.append(task)
        totals["tasks"] += 1
        totals["hot_events"] += task["hot_events"]
        totals["archived_events"] += task["archived_events"]
        totals["total_events"] += task["total_events"]
        totals["hot_bytes"] += task["hot_bytes"]
        totals["archive_bytes"] += task["archive_bytes"]
        totals["planner_buffers"] += buffers["count"]
        totals["planner_buffer_bytes"] += buffers["bytes"]
        totals["projection_bytes"] += sum(int(v["bytes"]) for v in projections.values())
        totals["settings_rows"] += len(setting_rows)
        totals["settings_bytes"] += task["settings_bytes"]
        totals["legacy_inline_events"] += inline_events
        totals["legacy_inline_bytes"] += inline_bytes

    db_path = getattr(store, "path", None)
    db_size = 0
    try:
        from pathlib import Path as _Path
        if db_path is not None and _Path(str(db_path)).is_file():
            db_size = _Path(str(db_path)).stat().st_size
    except Exception:                                            # noqa: BLE001
        db_size = 0

    if legacy_modes:
        storage_mode = "mixed-legacy-settings" if sql_ready else "settings-legacy"
    else:
        storage_mode = "sqlite" if sql_ready else ("settings" if legacy else "absent")
    return {
        "ok": True,
        "storage": storage_mode,
        "schema": STORAGE_SCHEMA_VERSION,
        "generated_at": now_iso(),
        "db_path": str(db_path or ""),
        "db_size_bytes": db_size,
        "tables": tables,
        "legacy_settings": {
            "rows": len(legacy),
            "bytes": sum(int(r["bytes"]) for r in legacy),
            "tasks_with_inline_events": legacy_modes,
            "inline_events": totals["legacy_inline_events"],
            "inline_bytes": totals["legacy_inline_bytes"],
            "needs_migration": bool(legacy_modes),
        },
        "retention": {
            "hot_limit": DEFAULT_HOT_LIMIT,
            "keep_hot": DEFAULT_KEEP_HOT,
            "planner_buffers": DEFAULT_PLANNER_BUFFERS,
            "archive": "evidence_event_archive (audit rows kept, never deleted)",
        },
        "totals": totals,
        "tasks": tasks,
    }


if __name__ == "__main__":                                # pragma: no cover - CLI
    from qsight.core.evidence_events_cli import main as _cli_main

    raise SystemExit(_cli_main())
