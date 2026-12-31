"""Claim ledger + corrections (Café Security claims.yaml / CORRECTIONS pattern)."""

from __future__ import annotations
import contextlib
import json
from typing import Any


async def ensure(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " task_id TEXT, text TEXT, status TEXT, evidence_refs TEXT DEFAULT '[]',"
            " source TEXT DEFAULT '', created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')),"
            " updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        await store._exec(
            "CREATE TABLE IF NOT EXISTS claim_corrections(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " task_id TEXT, claim_id INTEGER, old_status TEXT, new_status TEXT,"
            " reason TEXT, evidence_refs TEXT DEFAULT '[]', affected TEXT DEFAULT '',"
            " created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")


async def add(store: Any, task_id: str, text: str, status: str,
              evidence_refs: list[Any] | None = None, *, source: str = "",
              claim_id: int = 0) -> int:
    await ensure(store)
    if claim_id:
        await store._exec(
            "UPDATE claims SET status=?, text=?, evidence_refs=?, source=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') "
            "WHERE task_id=? AND id=?",
            (status, text[:1000], json.dumps(evidence_refs or [], ensure_ascii=False),
             source[:300], task_id, int(claim_id)))
        return int(claim_id)
    async with store._write_lock:
        cur = await store.db.execute(
            "INSERT INTO claims(task_id,text,status,evidence_refs,source) VALUES(?,?,?,?,?)",
            (task_id, text[:1000], status, json.dumps(evidence_refs or [], ensure_ascii=False),
             source[:300]))
        cid = int(cur.lastrowid or 0)
        await cur.close()
        await store.db.commit()
    return cid


async def correct(store: Any, task_id: str, claim_id: int, *, new_status: str,
                  reason: str, evidence_refs: list[Any] | None = None,
                  affected: str = "") -> None:
    await ensure(store)
    r = await store._fetchone("SELECT status FROM claims WHERE task_id=? AND id=?",
                              (task_id, int(claim_id)))
    old = str((r or {"status": ""})["status"] or "")
    await store._exec("UPDATE claims SET status=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') WHERE task_id=? AND id=?",
                      (new_status, task_id, int(claim_id)))
    await store._exec(
        "INSERT INTO claim_corrections(task_id,claim_id,old_status,new_status,reason,"
        "evidence_refs,affected) VALUES(?,?,?,?,?,?,?)",
        (task_id, int(claim_id), old, new_status, reason[:1000],
         json.dumps(evidence_refs or [], ensure_ascii=False), affected[:500]))


async def listing(store: Any, task_id: str) -> list[dict[str, Any]]:
    await ensure(store)
    with contextlib.suppress(Exception):
        rows = await store._fetchall("SELECT * FROM claims WHERE task_id=? ORDER BY id", (task_id,))
        return [dict(r) for r in rows or []]
    return []


async def record_finding_refutation(
    store: Any, task_id: str, finding_id: int, *, title: str = "",
    reason: str = "", evidence_refs: list[Any] | None = None,
    affected: str = "", old_status: str = "verified",
    new_status: str = "refuted",
) -> int:
    """把一条 finding 的"已验证"claim 更正为否定状态（claim + correction）。

    claims / claim_corrections 是 correction / 审计层，**不是新的唯一事实源**：
    finding 行本身仍是主状态；这里只记录"曾经认为 verified，后因反证被否定"的
    可追溯更正（world_state_v2 会把 claims 投影成实体，但不会反向写入 findings）。

    幂等：同一 finding 反复被反证/重新验证时复用同一条 claim；重复调用仍会追加
    一条 correction（审计需要看到每一次更正），不会产生重复 claim 行。
    """
    await ensure(store)
    fid = int(finding_id or 0)
    source = f"finding:{fid}"
    _title = str(title or "").strip()[:160]
    text = (f"finding #{fid}" + (f" {_title}" if _title else "")
            + f" 的验证结论为 {old_status}")
    refs = list(evidence_refs or [f"finding:{fid}"])
    row = None
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id,status FROM claims WHERE task_id=? AND source=? ORDER BY id DESC LIMIT 1",
            (task_id, source))
    if row:
        claim_id = int(row["id"])
        prior = str(row["status"] or old_status)
        if prior == new_status:
            # 重新验证后再次被反证：把旧 claim 复位到"曾认为 verified"再写 correction，
            # 避免出现 old_status == new_status 的空更正。
            prior = old_status
        await add(store, task_id, text, prior, refs, source=source, claim_id=claim_id)
    else:
        claim_id = await add(store, task_id, text, old_status, refs, source=source)
    await correct(store, task_id, claim_id, new_status=new_status, reason=reason,
                  evidence_refs=refs, affected=affected or source)
    return claim_id


__all__ = ["ensure", "add", "correct", "listing", "record_finding_refutation"]
