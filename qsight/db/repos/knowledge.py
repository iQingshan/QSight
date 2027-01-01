"""Store 的 knowledge 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from qsight.core.contracts import Fact, Finding, Goal, Intent, Overview, Trace
from qsight.core.flags import FLAG_RE
from qsight.core.terminal import NotFound
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


class KnowledgeRepo(StoreBase):
    """knowledge 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def add_knowledge(self, *, title: str, body: str, kind: str = "experience",
                            tags: list[str] | None = None, task_id: str = "",
                            embedding: bytes | None = None,
                            source: str = "store.add_knowledge",
                            governed: bool = False,
                            verified_only: bool | None = None) -> int:
        """Insert a knowledge row.

        Since the docs/369 audit the memory-governance gate is enforced at this
        *single write point* rather than only in ``rag.ingest``: callers that
        bypassed the RAG entry (API, tools, reports, playbook writers) could
        otherwise write reusable memory while ``rag_verified_only`` was on.
        ``governed=True`` is for ``rag.ingest`` which already ran its own gate
        and records provenance itself.
        """
        decision: dict | None = None
        if not governed:
            from qsight.core import memory_governance as _mg

            try:
                decision = await _mg.authorize_write(
                    self, task_id=task_id, kind=kind, source=source,
                    verified_only=verified_only)
            except Exception as exc:  # noqa: BLE001
                fail_closed = False
                with contextlib.suppress(Exception):
                    fail_closed = _mg.resolve_verified_only(
                        explicit=verified_only, store=self)
                if fail_closed:
                    return 0
                decision = {"allowed": True, "gated": False, "verified_only": False,
                            "task_id": task_id, "kind": kind, "source": source,
                            "evidence": None, "evidence_state": "unverified",
                            "evidence_refs": [], "reason": "governance_unavailable"}
            if not decision.get("allowed"):
                return 0
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO knowledge(kind,title,body,tags,task_id,embedding,created_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (kind, title[:300], body, _dumps(tags or []), task_id, embedding, now()),
            )
            await self.db.commit()
            kid = int(cur.lastrowid or 0)
        if not governed and kid:
            with contextlib.suppress(Exception):
                await _mg.record_knowledge_provenance(
                    self, kid, task_id=task_id, kind=kind, title=title,
                    decision=decision, source=source)
        return kid
    async def search_knowledge(self, query: str, limit: int = 5) -> list[dict]:
        q = " OR ".join(w for w in query.replace('"', " ").split() if len(w) > 1) or query
        rows: list[Any] = []
        try:
            rows = await self._fetchall(
                "SELECT k.*, bm25(knowledge_fts) AS score FROM knowledge_fts"
                " JOIN knowledge k ON k.id = knowledge_fts.rowid"
                " WHERE knowledge_fts MATCH ? ORDER BY score LIMIT ?", (q, limit))
        except Exception:
            rows = []
        if not rows:
            # 中文分词不理想时回落到 LIKE（保证召回）
            like = f"%{query}%"
            rows = await self._fetchall(
                "SELECT *, 0 AS score FROM knowledge WHERE title LIKE ? OR body LIKE ? OR tags LIKE ?"
                " ORDER BY id DESC LIMIT ?", (like, like, like, limit))
        out = []
        for r in rows:
            d = dict(r)
            d["tags"] = _loads(d.get("tags"), [])
            d.pop("embedding", None)
            out.append(d)
        return out
    async def list_knowledge(self, limit: int = 50) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM knowledge ORDER BY id DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            d = dict(r)
            d["tags"] = _loads(d.get("tags"), [])
            d.pop("embedding", None)
            out.append(d)
        return out
    async def delete_knowledge(self, kid: int) -> None:
        await self._exec("DELETE FROM knowledge WHERE id=?", (kid,))
    async def record_exposures(self, *, knowledge_ids: list[int], task_id: str = "",
                               intent_id: int = 0, query: str = "") -> None:
        """记一次"这些经验被检索出来给模型看了"。"""
        ids = [int(k) for k in knowledge_ids if k]
        if not ids:
            return
        ts = now()
        async with self._write_lock:
            await self.db.executemany(
                "INSERT INTO knowledge_exposure(knowledge_id,task_id,intent_id,query,ts)"
                " VALUES(?,?,?,?,?)",
                [(k, task_id, int(intent_id or 0), (query or "")[:200], ts) for k in ids])
            await self.db.commit()
    async def pending_exposures(self, task_id: str, *, limit: int = 400) -> list[dict]:
        rows = await self._fetchall(
            "SELECT id, knowledge_id, ts FROM knowledge_exposure"
            " WHERE task_id=? AND adopted=0 ORDER BY id LIMIT ?", (task_id, limit))
        return [dict(r) for r in rows]
    async def mark_adoptions(self, pairs: list[tuple[int, str]]) -> int:
        """把「曝光 → 后续真的用了这条经验里的工具」标成已采纳。"""
        if not pairs:
            return 0
        async with self._write_lock:
            await self.db.executemany(
                "UPDATE knowledge_exposure SET adopted=1, adopted_tool=? WHERE id=?", 
                [((t or "")[:40], int(i)) for i, t in pairs])
            await self.db.commit()
        return len(pairs)
    async def knowledge_adoption(self) -> dict[int, dict]:
        """每条经验的曝光/采纳统计（曝光 <3 条时样本太小，调用方自己决定怎么用）。"""
        rows = await self._fetchall(
            "SELECT knowledge_id, COUNT(*) AS exposures, COALESCE(SUM(adopted),0) AS adopted"
            " FROM knowledge_exposure GROUP BY knowledge_id")
        return {int(r["knowledge_id"]): {"exposures": int(r["exposures"]),
                                         "adopted": int(r["adopted"])} for r in rows}
    async def knowledge_health(self, *, limit: int = 30) -> list[dict]:
        """经验库健康度看板：曝光、采纳率、命中次数。只呈现数字。"""
        rows = await self._fetchall(
            "SELECT k.id, k.kind, k.title, k.status, COALESCE(k.hits,0) AS hits,"
            " (SELECT COUNT(*) FROM knowledge_exposure e WHERE e.knowledge_id=k.id) AS exposures,"
            " (SELECT COUNT(*) FROM knowledge_exposure e WHERE e.knowledge_id=k.id"
            "  AND e.adopted=1) AS adopted"
            " FROM knowledge k ORDER BY COALESCE(k.hits,0) DESC, k.id DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            exp = int(r["exposures"] or 0)
            out.append({**dict(r), "rate": round(int(r["adopted"] or 0) / exp, 3) if exp else None})
        return out
    async def retract_knowledge(self, *, task_id: str = "", knowledge_id: int = 0,
                                reason: str = "") -> int:
        """让沉淀的经验失效（来源任务的结论被推翻时）。

        Gatyusha：来源证据失效会影响经验可用性，并向已使用它的执行流程传递撤回。
        """
        if knowledge_id:
            await self._exec(
                "UPDATE knowledge SET status='deprecated', retract_reason=? WHERE id=?",
                ((reason or "")[:500], knowledge_id))
            await self.add_activity(task_id or "", 0, 0, "system",
                                    f"经验 #{knowledge_id} 已撤回", (reason or "")[:300], kind="system")
            return 1
        if not task_id:
            return 0
        rows = await self._fetchall(
            "SELECT id FROM knowledge WHERE task_id=? AND status='active'", (task_id,))
        for r in rows:
            await self._exec(
                "UPDATE knowledge SET status='deprecated', retract_reason=? WHERE id=?",
                ((reason or "来源任务结论被推翻")[:500], int(r["id"])))
        return len(rows)
    async def bump_knowledge_hits(self, ids: list[int]) -> None:
        """召回计数：让"哪条经验真的被用过"可观测（否则 RAG 是黑盒）。"""
        if not ids:
            return
        marks = ",".join("?" for _ in ids)
        await self._exec(
            f"UPDATE knowledge SET hits=COALESCE(hits,0)+1, last_hit_at=? WHERE id IN ({marks})",
            (now(), *[int(i) for i in ids]))
    async def knowledge_vectors(self) -> list[dict]:
        rows = await self._fetchall(
            "SELECT id, kind, title, body, tags, task_id, hits, last_hit_at, created_at,"
            " status, embedding"
            " FROM knowledge WHERE embedding IS NOT NULL ORDER BY id DESC LIMIT 500")
        return [{"id": r["id"], "kind": r["kind"], "title": r["title"], "body": r["body"],
                 "tags": _loads(r["tags"], []), "task_id": r["task_id"] or "",
                 "hits": int(r["hits"] or 0), "last_hit_at": r["last_hit_at"] or "",
                 "created_at": r["created_at"], "status": r["status"] or "active",
                 "embedding": r["embedding"]} for r in rows]
