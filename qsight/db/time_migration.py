"""One-shot normalization of legacy naive-UTC timestamps.

Old SQLite writes used ``datetime('now')`` (``YYYY-MM-DD HH:MM:SS``, no zone).
New writes use UTC ISO-8601 with ``+00:00``.  Leaving both formats in one
column breaks string ordering (space sorts before ``T``).  At startup we
rewrite only the exact naive-UTC shape in timestamp-like TEXT columns; all
other values are left untouched.  Idempotent via ``schema_migrations``.
"""

from __future__ import annotations

import re
from typing import Any

MARKER = "020_utc_timestamp_normalization"
_NAIVE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)$")
_TS_NAMES = {
    "ts", "created_at", "updated_at", "started_at", "finished_at", "deadline_at",
    "first_seen", "last_seen", "built_at", "captured_at", "approved_at", "decided_at",
    "expires_at", "expired_at", "last_hit_at", "used_at", "issued_at", "applied_at",
    "enqueued_at", "acquired_at", "renewed_at", "heartbeat_at", "released_at",
    "recovered_at", "migrated_at", "compacted_at", "generated_at", "archived_at",
}


def normalize_naive_utc(value: Any) -> Any:
    """``2026-12-31 10:00:00`` -> ``2026-12-31T10:00:00+00:00``; others unchanged."""
    if not isinstance(value, str):
        return value
    m = _NAIVE.match(value.strip())
    if not m:
        return value
    return f"{m.group(1)}T{m.group(2)}+00:00"


async def normalize_legacy_timestamps(store: Any, *, commit: bool = True) -> int:
    """Normalize legacy timestamp strings; returns number of rewritten cells."""
    db = store.db
    cur = await db.execute("SELECT name FROM schema_migrations WHERE name=?", (MARKER,))
    if await cur.fetchone():
        await cur.close()
        return 0
    await cur.close()

    cur = await db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
        " AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'knowledge_fts%'"
    )
    tables = [str(r["name"]) for r in await cur.fetchall()]
    await cur.close()

    changed = 0
    for table in tables:
        if table in {"schema_migrations"}:
            continue
        try:
            cur = await db.execute(f'PRAGMA table_info("{table}")')
            cols = [dict(r) for r in await cur.fetchall()]
            await cur.close()
            ts_cols = [c for c in cols
                       if str(c.get("name") or "") in _TS_NAMES
                       and "TEXT" in str(c.get("type") or "").upper()]
            if not ts_cols:
                continue
            for col in ts_cols:
                name = str(col["name"])
                cur = await db.execute(
                    f'SELECT rowid AS _rid, "{name}" AS _v FROM "{table}"'
                    f' WHERE "{name}" IS NOT NULL'
                )
                rows = await cur.fetchall()
                await cur.close()
                for row in rows:
                    old = row["_v"]
                    new = normalize_naive_utc(old)
                    if new != old:
                        await db.execute(
                            f'UPDATE "{table}" SET "{name}"=? WHERE rowid=?',
                            (new, row["_rid"]),
                        )
                        changed += 1
        except Exception:                                  # noqa: BLE001 - 启动迁移永不阻塞
            continue
    await db.execute(
        "INSERT OR IGNORE INTO schema_migrations(name,applied_at) VALUES(?,?)",
        (MARKER, __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat(timespec="seconds")),
    )
    if commit:
        await db.commit()
    return changed


__all__ = ["MARKER", "normalize_legacy_timestamps", "normalize_naive_utc"]
