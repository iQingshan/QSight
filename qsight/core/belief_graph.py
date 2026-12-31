"""Lightweight JTMS-style truth maintenance for task beliefs.

Records support/defeat/dependency edges and, when a belief is invalidated,
pauses/expires dependent open intents instead of letting a false RCE spawn a
tail of file-read / exec intents.
"""

from __future__ import annotations

import contextlib
import json
from datetime import datetime, timezone
from typing import Any


async def ensure_table(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS belief_edges("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT,"
            " src_kind TEXT, src_id INTEGER, dst_kind TEXT, dst_id INTEGER,"
            " relation TEXT, active INTEGER DEFAULT 1, created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")


async def link(store: Any, task_id: str, *, src_kind: str, src_id: int,
               dst_kind: str, dst_id: int, relation: str = "supports") -> None:
    await ensure_table(store)
    with contextlib.suppress(Exception):
        await store._exec(
            "INSERT INTO belief_edges(task_id,src_kind,src_id,dst_kind,dst_id,relation)"
            " VALUES(?,?,?,?,?,?)", (task_id, src_kind, int(src_id or 0),
                                    dst_kind, int(dst_id or 0), relation))


async def invalidate_intent(store: Any, task_id: str, intent_id: int,
                            reason: str) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "UPDATE exploration_nodes SET state='paused', payload=json_set("
            "COALESCE(payload,'{}'), '$.paused_by','belief_invalidated',"
            " '$.invalidated_reason', ?) WHERE task_id=? AND id=? AND "
            "kind='intent' AND state IN ('open','paused')", (reason[:300], task_id, int(intent_id)))


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _capability_proving_ids(payload: Any) -> set[int]:
    """Extract positive proving node/finding ids from a capability payload."""
    raw = payload.get("proving_ids") if isinstance(payload, dict) else None
    if isinstance(raw, str):
        tokens = raw.replace("#", ",").split(",")
    elif isinstance(raw, (list, tuple, set)):
        tokens = list(raw)
    elif isinstance(raw, (int, float)) and not isinstance(raw, bool):
        tokens = [raw]
    else:
        return set()
    out: set[int] = set()
    for token in tokens:
        if isinstance(token, bool):
            continue
        raw_token = str(token).strip().lstrip("#")
        if not raw_token.isdigit():
            continue
        num = int(raw_token)
        if num > 0:
            out.add(num)
    return out


async def _invalidate_capabilities(store: Any, task_id: str, finding_id: int,
                                   reason: str) -> dict[str, Any]:
    """Close capability facts whose proof cites the refuted finding.

    Only ``kind='fact'`` nodes with ``payload.subtype='capability'`` and
    ``payload.proving_ids`` containing this finding are touched.  Capabilities
    that do not cite the finding stay held, and patterns are revoked only for
    the matched capability nodes of *this* task.  Best-effort: never raises.
    """
    out: dict[str, Any] = {
        "capabilities_closed": 0, "capability_ids": [],
        "patterns_revoked": 0, "pattern_ids": [],
    }
    fid = _as_int(finding_id)
    fetchall = getattr(store, "_fetchall", None)
    exec_ = getattr(store, "_exec", None)
    if fid <= 0 or not callable(fetchall) or not callable(exec_):
        return out
    try:
        rows = await fetchall(
            "SELECT id, payload FROM exploration_nodes WHERE task_id=? AND kind='fact'",
            (task_id,)) or []
    except Exception:
        return out
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    clean_reason = str(reason or "")[:300]
    matched: list[int] = []
    for row in rows:
        try:
            nid = int(row["id"])
            raw_payload = row["payload"]
            payload = raw_payload if isinstance(raw_payload, dict) else json.loads(
                raw_payload or "{}")
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        if str(payload.get("subtype") or "").strip().lower() != "capability":
            continue
        if fid not in _capability_proving_ids(payload):
            continue
        matched.append(nid)
        # Repeated invalidation for the same finding is a no-op (no duplicate
        # metadata rewrite / activity churn).
        already = (
            str(payload.get("status") or "held").strip().lower() == "closed"
            and not payload.get("verified")
            and _as_int(payload.get("invalidated_by_finding")) == fid
        )
        if already:
            continue
        payload["status"] = "closed"
        payload["verified"] = False
        payload["invalidated_by_finding"] = fid
        payload["invalidated_reason"] = clean_reason
        payload["invalidated_at"] = now_iso
        payload["updated_at"] = now_iso
        try:
            await exec_(
                "UPDATE exploration_nodes SET state='closed', payload=?, updated_at=?"
                " WHERE task_id=? AND id=?",
                (json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                 now_iso, task_id, nid))
        except Exception:
            continue
        out["capabilities_closed"] += 1
        out["capability_ids"].append(nid)
    # Revoke transfer patterns for every matched capability node (including
    # ones already closed earlier) so a retry after a partial failure heals.
    with contextlib.suppress(Exception):
        from qsight.core import capability_transfer as _ct
        for nid in matched:
            revoked = await _ct.revoke_patterns_by_source_node(
                store, source_task_id=task_id, source_node_id=nid,
                reason=f"finding #{fid} invalidated: {clean_reason}")
            for pattern in revoked or []:
                out["patterns_revoked"] += 1
                out["pattern_ids"].append(str(pattern.get("id") or ""))
    return out


async def invalidate_finding(store: Any, task_id: str, finding_id: int,
                             reason: str = "verification rejected") -> dict[str, Any]:
    await ensure_table(store)
    out = {"finding_id": int(finding_id or 0), "intents_paused": 0}
    with contextlib.suppress(Exception):
        await store._exec(
            "UPDATE findings SET verify_state='not_reproduced', impact_state='suspected', "
            "verify_note=COALESCE(verify_note,'') || ? WHERE task_id=? AND id=?",
            (f"\n[belief invalidated] {reason[:300]}", task_id, int(finding_id or 0)))
        rows = await store._fetchall(
            "SELECT id,summary,payload FROM exploration_nodes WHERE task_id=? "
            "AND kind='intent' AND state IN ('open','paused','running')", (task_id,)) or []
        for r in rows:
            p = json.loads(r["payload"] or "{}")
            deps = {int(x) for x in (p.get("depends_on_findings") or p.get("finding_ids") or [])}
            text = str(r["summary"] or "")
            if int(finding_id) in deps or f"#{finding_id}" in text or f"finding #{finding_id}" in text:
                await invalidate_intent(store, task_id, int(r["id"]), reason)
                out["intents_paused"] += 1
        await store.add_activity(
            task_id, 0, 0, "system", "JTMS 失效传播",
            f"finding #{finding_id} 失效：{reason[:120]}；暂停 {out['intents_paused']} 条依赖意图",
            kind="system")
        with contextlib.suppress(Exception):
            from qsight.core import prefix_tail as _pt_b
            await _pt_b.append(store, task_id, "belief_invalidated",
                               {"finding_id": int(finding_id or 0), "reason": reason[:200]})
        with contextlib.suppress(Exception):
            from qsight.core import fact_state as _fs_b
            await _fs_b.invalidate_source(store, task_id, "finding", int(finding_id or 0),
                                          reason=reason or "finding invalidated")
    # Capability ledger + transfer patterns are invalidated even if an earlier
    # best-effort propagation step above failed.
    with contextlib.suppress(Exception):
        _cap_out = await _invalidate_capabilities(
            store, task_id, int(finding_id or 0), reason)
        out.update(_cap_out)
    return out


async def dependency_graph(store: Any, task_id: str) -> list[dict[str, Any]]:
    await ensure_table(store)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT * FROM belief_edges WHERE task_id=? AND active=1 ORDER BY id", (task_id,))
        return [dict(r) for r in rows or []]
    return []


__all__ = ["ensure_table", "link", "invalidate_intent", "invalidate_finding",
           "dependency_graph"]
