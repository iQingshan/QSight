"""Public-intel pipeline helpers (Phase 2): query plan, CVE/version extraction,
per-task cache and source attribution.  Execution stays in existing
web_search/web_fetch tools; results must be verified against the target."""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_VER = re.compile(r"\b(?:v|version[=: ]*)?(\d+\.\d+(?:\.\d+){0,3})\b", re.I)


def queries(text: str, *, limit: int = 8) -> list[str]:
    t = str(text or "").strip()
    out = [t[:200]] if t else []
    for m in _CVE.findall(t):
        out.append(f"{m.upper()} exploit PoC github")
    for m in re.finditer(r"([A-Za-z][A-Za-z0-9_.-]{2,40})\s*(?:v|版本)?\s*(\d+\.\d+(?:\.\d+){0,2})", t):
        product, ver = m.group(1), m.group(2)
        out.append(f"{product} {ver} CVE exploit PoC")
    seen: list[str] = []
    for q in out:
        if q and q not in seen:
            seen.append(q)
    return seen[:limit]


def extract_cves(text: str) -> list[str]:
    return list(dict.fromkeys(x.upper() for x in _CVE.findall(str(text or ""))))


def extract_versions(text: str) -> list[str]:
    return list(dict.fromkeys(_VER.findall(str(text or ""))))[:20]


def source_record(url: str, title: str = "", excerpt: str = "",
                  *, fetched_at: str = "") -> dict[str, Any]:
    """Attach to a fact/intel note; never treat a blog as target evidence."""
    return {"url": str(url or "")[:500], "title": str(title or "")[:200],
            "excerpt": str(excerpt or "")[:1000], "fetched_at": fetched_at,
            "trust": "untrusted_external", "must_verify_on_target": True}


async def cache_put(store: Any, task_id: str, key: str, payload: Any) -> None:
    with contextlib.suppress(Exception):
        async with store._write_lock:
            await store.db.execute(
                "CREATE TABLE IF NOT EXISTS intel_cache("
                "task_id TEXT, key TEXT, payload TEXT, created_at TEXT,"
                " PRIMARY KEY(task_id,key))")
            await store.db.execute(
                "INSERT OR REPLACE INTO intel_cache(task_id,key,payload,created_at)"
                " VALUES(?,?,?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'))",
                (task_id, str(key)[:240], json.dumps(payload, ensure_ascii=False)[:60000]))
            await store.db.commit()


async def cache_get(store: Any, task_id: str, key: str) -> Any:
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT payload FROM intel_cache WHERE task_id=? AND key=?",
            (task_id, str(key)[:240]))
        if row:
            return json.loads(row["payload"] or "null")
    return None


__all__ = ["queries", "extract_cves", "extract_versions", "source_record",
           "cache_put", "cache_get"]
