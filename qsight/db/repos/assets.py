"""Store 的 assets 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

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
from qsight.db.rows import _asset_row, _clean_asset_value, _is_static_url
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


#: 合并 provenance 时按列表追加（去重 + 截断）的 meta 键；其它键新值覆盖旧值。
_MERGE_LIST_KEYS = ("asset_search", "asset_search_providers")
#: 单个资产最多保留多少条外部测绘来源（避免资产 meta 无限膨胀）。
_ASSET_SEARCH_MAX_SOURCES = 20


def _merge_meta_lists(old: Any, new: Any, *, key: str) -> list:
    """合并两个 provenance 列表：去重、保序（旧在前、新在后）、保留最近 N 条。"""
    out: list = []
    seen: set[str] = set()
    for value in list(old or []) + list(new or []):
        if key == "asset_search" and isinstance(value, dict):
            ident = "|".join(str(value.get(k) or "") for k in
                             ("provider", "query", "fetched_at", "title", "product"))
        else:
            ident = str(value)
        if ident in seen:
            continue
        seen.add(ident)
        out.append(value)
    if key == "asset_search":
        return out[-_ASSET_SEARCH_MAX_SOURCES:]
    return out[-50:]


def _merge_asset_meta(existing: Any, incoming: Any) -> dict:
    """把新观测合并进已有 asset.meta：来源列表追加合并，其余顶层键以新值为准。

    这样外部测绘导入时不会擦掉既有 meta（例如 seed 标记或其它来源写入的字段），
    同一资产被多次/多个 provider 命中时 ``asset_search`` 来源列表只增不减。
    """
    base = dict(existing) if isinstance(existing, dict) else {}
    new = dict(incoming) if isinstance(incoming, dict) else {}
    merged: dict = {**base}
    for key, value in new.items():
        if key in _MERGE_LIST_KEYS and isinstance(value, list):
            merged[key] = _merge_meta_lists(merged.get(key), value, key=key)
        else:
            merged[key] = value
    return merged


class AssetsRepo(StoreBase):
    """assets 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def insert_assets(self, task_id: str, assets: list[dict], owner_node: int = 0, *,
                            merge_meta: bool = False) -> list[int]:
        """批量 upsert 资产并建立任务关联。

        ``merge_meta=True`` 时，命中 ``(type, value)`` 的既有资产不再用新 meta 整体覆盖，
        而是把 ``asset_search`` / ``asset_search_providers`` 列表追加合并（其它顶层键
        以新值为准）；默认 ``False`` 保持旧行为（meta 覆盖）。
        """
        ids: list[int] = []
        ts = now()
        for a in assets:
            atype = str(a.get("type") or "endpoint")[:32]
            value = str(a.get("value") or a.get("url") or a.get("ip") or "")[:512]
            # 清洗 bytes-repr 脏值（例如 b'http://host/path' → http://host/path）
            value = _clean_asset_value(value)
            if not value:
                continue
            extra = {k: v for k, v in a.items() if k not in {"type", "value", "url", "ip", "port"}}
            async with self._write_lock:
                if merge_meta and extra:
                    cur = await self.db.execute(
                        "SELECT meta FROM assets WHERE type=? AND value=?", (atype, value))
                    prev = await cur.fetchone()
                    await cur.close()
                    if prev is not None:
                        extra = _merge_asset_meta(_loads(prev["meta"], {}), extra)
                await self.db.execute(
                    "INSERT INTO assets(type,value,url,ip,port,meta,first_seen,last_seen,"
                    "first_task,last_task)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET"
                    " last_seen=excluded.last_seen, meta=excluded.meta,"
                    " last_task=excluded.last_task",
                    (atype, value,
                     _clean_asset_value(str(a.get("url") or "")) or None, a.get("ip"), a.get("port"),
                     _dumps(extra),
                     ts, ts, task_id, task_id),
                )
                cur = await self.db.execute("SELECT id FROM assets WHERE type=? AND value=?", (atype, value))
                row = await cur.fetchone()
                await self.db.commit()
            if row:
                aid = int(row["id"])
                ids.append(aid)
                await self._exec("INSERT OR IGNORE INTO task_assets(task_id,asset_id) VALUES(?,?)",
                                 (task_id, aid))
                if owner_node:
                    await self._exec(
                        "INSERT OR IGNORE INTO exploration_anchors(task_id,node_id,asset_id) VALUES(?,?,?)",
                        (task_id, owner_node, aid),
                    )
        # 资产图谱（P1-4）：补父子边 endpoint→host→root_domain。失败不影响写入。
        if ids:
            with contextlib.suppress(Exception):
                from qsight.db import asset_graph as _ag
                await _ag.link_assets(self, task_id, assets)
        return ids
    async def _merge_into(self, fid: int, evidence: str, intent_id: int, task_id: str,
                          title: str, *, note: str = "重复漏洞已合并") -> None:
        """把新证据并进已有漏洞行。"""
        old = ""
        row = await self._fetchone("SELECT evidence FROM findings WHERE id=?", (fid,))
        old = str((row or {})["evidence"] or "") if row else ""
        extra = (evidence or "")[:800]
        if extra and extra not in old:
            merged = (old + f"\n---\n{note}：" + extra)[-8000:]
            await self._exec("UPDATE findings SET evidence=?, updated_at=? WHERE id=?",
                             (merged, now(), fid))
        if intent_id:
            await self.add_activity(task_id, intent_id, 0, "system", note,
                                    f"#{fid} {title[:120]}", kind="system")
    async def list_assets(self, task_id: str | None = None, *, limit: int = 200) -> list[dict]:
        if task_id:
            rows = await self._fetchall(
                "SELECT a.* FROM assets a JOIN task_assets ta ON a.id=ta.asset_id"
                " WHERE ta.task_id=? ORDER BY a.last_seen DESC LIMIT ?", (task_id, limit)
            )
        else:
            rows = await self._fetchall("SELECT * FROM assets ORDER BY last_seen DESC LIMIT ?", (limit,))
        return [_asset_row(r) for r in rows]
    async def mark_asset_verified(self, asset_id: int, task_id: str) -> None:
        """标记资产"被某任务验证过"（资产图与探索图分离后的跨任务语义）。"""
        row = await self._fetchone("SELECT verified_by FROM assets WHERE id=?", (asset_id,))
        if not row:
            return
        ids = _loads(row["verified_by"], []) or []
        if task_id not in ids:
            ids.append(task_id)
        await self._exec("UPDATE assets SET verified=1, verified_by=? WHERE id=?",
                         (_dumps(ids[-50:]), asset_id))
    async def verified_assets(self, *, limit: int = 200) -> list[dict]:
        """跨任务已验证资产（复用决策的依据：这个资产别人已经打通过）。"""
        rows = await self._fetchall(
            "SELECT * FROM assets WHERE verified=1 ORDER BY last_seen DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]
    async def asset_tasks(self, asset_id: int) -> list[dict]:
        rows = await self._fetchall(
            "SELECT t.id, t.title, t.status FROM task_assets ta JOIN tasks t ON t.id=ta.task_id"
            " WHERE ta.asset_id=? ORDER BY t.created_at DESC", (asset_id,))
        return [dict(r) for r in rows]
    async def untested_assets(self, task_id: str, limit: int = 50) -> list[dict]:
        """还没被测过的资产——只返回**能直接打**的（有 scheme 的 URL / host:port）。

        相对路径（`/apps?q=`）这类脏值会让"覆盖未测资产"的意图去打一个发不出去的
        地址，必然零产出；宁可不出现在补测清单里。
        """
        rows = await self._fetchall(
            "SELECT a.* FROM assets a JOIN task_assets ta ON ta.asset_id=a.id"
            " WHERE ta.task_id=? AND a.id NOT IN"
            " (SELECT asset_id FROM exploration_anchors WHERE task_id=?)"
            " AND (a.value LIKE 'http://%' OR a.value LIKE 'https://%'"
            "      OR a.value GLOB '[0-9]*:[0-9]*' OR a.value GLOB '*.*')"
            " AND a.value NOT LIKE '/%' AND a.value NOT LIKE '% %'"
            " ORDER BY a.id LIMIT ?", (task_id, task_id, max(limit * 6, 60)))
        out = [_asset_row(r) for r in rows if not _is_static_url(str(r["value"] or ""))]
        return out[:limit]
