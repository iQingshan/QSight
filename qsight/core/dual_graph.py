"""Dual-graph read model: exploration graph (nodes/edges) + asset graph + anchors.

This is the ARTEX-style split:
  upper: exploration_nodes / exploration_edges (spawns/yields/derived_from/proves)
  lower: assets + asset_edges (host->service->endpoint->parameter/identity/object)
  join:  exploration_anchors (node -> asset, relation typed)
The function is conservative/idempotent; it only adds missing graph rows and
never deletes findings or exploration nodes.
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

_OBJ_RE = re.compile(
    r"user|order|bill|invoice|contract|file|document|account|profile|member|"
    r"tenant|org|product|report|record|档案|订单|合同|账单|用户|资料|文件|设备|报告", re.I)


async def ensure_schema(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS asset_edges ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,"
            "parent_id INTEGER NOT NULL, child_id INTEGER NOT NULL,"
            "kind TEXT NOT NULL, first_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')),"
            "UNIQUE(task_id, parent_id, child_id, kind))")
    with contextlib.suppress(Exception):
        await store._exec("ALTER TABLE exploration_anchors ADD COLUMN relation TEXT DEFAULT 'observed_on'")


async def anchor_stats(store: Any, task_id: str) -> dict[str, Any]:
    """Typed anchor coverage: objective asset facts vs cognitive nodes."""
    out = {"anchors": 0, "node_anchors": 0, "finding_anchors": 0,
           "untyped": 0, "relations": {}}
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n, COUNT(DISTINCT node_id) nodes FROM exploration_anchors "
            "WHERE task_id=?", (task_id,))
        out["anchors"] = int((r or {"n": 0})["n"] or 0)
        out["node_anchors"] = int((r or {"nodes": 0})["nodes"] or 0)
        rows = await store._fetchall(
            "SELECT COALESCE(relation,'observed_on') rel, COUNT(*) n FROM exploration_anchors "
            "WHERE task_id=? GROUP BY relation", (task_id,))
        out["relations"] = {str(x["rel"]): int(x["n"]) for x in rows or []}
        r2 = await store._fetchone(
            "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='finding' "
            "AND id IN (SELECT node_id FROM exploration_anchors WHERE task_id=?)",
            (task_id, task_id))
        out["finding_anchors"] = int((r2 or {"n": 0})["n"] or 0)
    return out


async def _anchor(store: Any, tid: str, node_id: int, asset_id: int, relation: str) -> bool:
    if not node_id or not asset_id:
        return False
    row = await store._fetchone(
        "SELECT 1 x FROM exploration_anchors WHERE task_id=? AND node_id=? AND asset_id=? LIMIT 1",
        (tid, node_id, asset_id))
    if row:
        return False
    with contextlib.suppress(Exception):
        await store._exec(
            "INSERT INTO exploration_anchors(task_id,node_id,asset_id,relation) VALUES(?,?,?,?)",
            (tid, node_id, asset_id, relation))
        return True
    return False


async def _edge(store: Any, tid: str, a: int, b: int, kind: str, meta: dict | None = None) -> bool:
    if not a or not b or a == b:
        return False
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT 1 x FROM asset_edges WHERE task_id=? AND parent_id=? AND child_id=? AND kind=? LIMIT 1",
            (tid, a, b, kind))
        if row:
            return False
        await store._exec(
            "INSERT INTO asset_edges(task_id,parent_id,child_id,kind,first_seen)"
            " VALUES(?,?,?,?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'))",
            (tid, a, b, kind))
        return True
    return False


async def backfill(store: Any, task_id: str) -> dict[str, Any]:
    tid = str(task_id or "")
    if not tid:
        return {}
    await ensure_schema(store)
    task = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    _scope_base = ""
    with contextlib.suppress(Exception):
        _scope_base = str((task.get("scope") or [""])[0] or "")
    assets = []
    with contextlib.suppress(Exception):
        assets = [dict(r) for r in await store._fetchall(
            "SELECT a.id,a.type,a.value,a.url,a.ip,a.port FROM assets a JOIN task_assets ta"
            " ON ta.asset_id=a.id WHERE ta.task_id=?", (tid,)) or []]
    by_key = {(str(a.get("type")), str(a.get("value"))): int(a.get("id")) for a in assets}
    endpoints = [a for a in assets if str(a.get("type")) in ("endpoint", "url", "web")]
    ids: list[int] = []

    async def get_asset(atype: str, value: str, url: str = "", ip: str = "", port: Any = None) -> int:
        key = (atype, value[:512])
        if key in by_key:
            return by_key[key]
        try:
            res = await store.insert_assets(tid, [{"type": atype, "value": value[:512], "url": url,
                                                  "ip": ip, "port": port}], 0)
            aid = int((res or [0])[0] or 0)
        except Exception:
            aid = 0
        if aid:
            by_key[key] = aid
            ids.append(aid)
        return aid

    added = {"assets": 0, "asset_edges": 0, "anchors": 0, "exploration_edges": 0}
    for ep in endpoints:
        eid = int(ep["id"])
        u = str(ep.get("url") or ep.get("value") or "")
        if "//" not in u:
            u = "http://" + u
        try:
            us = urlsplit(u)
            host = (us.hostname or "").lower()
            port = us.port or (443 if us.scheme == "https" else 80)
        except Exception:
            continue
        if not host and _scope_base:
            with contextlib.suppress(Exception):
                _sb = urlsplit(_scope_base if "://" in _scope_base else "http://" + _scope_base)
                host = (_sb.hostname or "").lower()
                port = us.port or _sb.port or (443 if _sb.scheme == "https" else 80)
                u = f"{_sb.scheme or 'http'}://{host}:{port}{us.path or '/'}"
        if not host:
            continue
        hid = await get_asset("host", host, ip=host)
        sid = await get_asset("service", f"{host}:{port}", url=f"{us.scheme}://{host}:{port}", ip=host, port=port)
        if hid and sid and await _edge(store, tid, hid, sid, "exposes"):
            added["asset_edges"] += 1
        if sid and await _edge(store, tid, sid, eid, "contains"):
            added["asset_edges"] += 1
        params = list(parse_qs(us.query).keys()) + re.findall(r"\{([^}/]+)\}", us.path)
        for p in list(dict.fromkeys(x for x in params if x))[:10]:
            pid = await get_asset("parameter", p)
            if pid and await _edge(store, tid, eid, pid, "accepts"):
                added["asset_edges"] += 1
        # Object / tenant graph: endpoint operates_on object; object belongs_to tenant.
        if _OBJ_RE.search(us.path):
            oid = await get_asset("object", f"object:{us.path[:180]}")
            if oid and await _edge(store, tid, eid, oid, "operates_on"):
                added["asset_edges"] += 1
            q = parse_qs(us.query)
            for key in ("tenant", "tenant_id", "org", "org_id", "orgId"):
                for val in (q.get(key) or [])[:3]:
                    tid_a = await get_asset("tenant", str(val)[:100])
                    if oid and tid_a and await _edge(store, tid, oid, tid_a, "belongs_to"):
                        added["asset_edges"] += 1
    # Credential identities anchored to endpoints they can authenticate.
    creds = []
    with contextlib.suppress(Exception):
        creds = [dict(r) for r in await store._fetchall(
            "SELECT id,label,username,endpoint FROM credentials WHERE task_id=?", (tid,)) or []]
    for c in creds[:20]:
        label = str(c.get("username") or c.get("label") or f"credential:{c.get('id')}")[:100]
        iid = await get_asset("identity", label)
        ep = str(c.get("endpoint") or "")
        if iid and ep:
            eid0 = next((int(a["id"]) for a in endpoints
                         if str(a.get("url") or a.get("value") or "") == ep), 0)
            if eid0 and await _edge(store, tid, eid0, iid, "requires_identity"):
                added["asset_edges"] += 1
    # Backfill anchors: facts/hypotheses via payload.asset_ids, findings via endpoint.
    nodes = []
    with contextlib.suppress(Exception):
        nodes = [dict(r) for r in await store._fetchall(
            "SELECT id,kind,summary,payload FROM exploration_nodes WHERE task_id=? AND kind IN"
            " ('fact','hypothesis','finding')", (tid,)) or []]
    endpoints_by_value = {str(a.get("value")): int(a["id"]) for a in endpoints}
    endpoints_by_url = {str(a.get("url")): int(a["id"]) for a in endpoints if a.get("url")}
    findings = []
    with contextlib.suppress(Exception):
        findings = [dict(r) for r in await store._fetchall(
            "SELECT id,intent_id,endpoint FROM findings WHERE task_id=?", (tid,)) or []]
    f_by_id = {int(f["id"]): f for f in findings}
    for n in nodes:
        try:
            p = json.loads(n.get("payload") or "{}")
        except Exception:
            p = {}
        nr = "observed_on" if n.get("kind") == "fact" else "derived_from"
        if n.get("kind") == "finding":
            nr = "affects"
            fid = int(p.get("finding_id") or n["id"])
            f = f_by_id.get(fid) or {}
            ep = str(f.get("endpoint") or "")
            aid = endpoints_by_url.get(ep) or next((v for k, v in endpoints_by_value.items() if ep and ep in k), 0)
            if aid and await _anchor(store, tid, int(n["id"]), aid, nr):
                added["anchors"] += 1
            iid = int(f.get("intent_id") or p.get("intent_id") or 0)
            if iid:
                with contextlib.suppress(Exception):
                    cur = await store._exec(
                        "INSERT OR IGNORE INTO exploration_edges(task_id,from_id,to_id,kind) VALUES(?,?,?,?)",
                        (tid, iid, int(n["id"]), "yields"))
                    added["exploration_edges"] += int(bool(getattr(cur, "rowcount", 0)))
        else:
            for aid0 in (p.get("asset_ids") or [])[:10]:
                if await _anchor(store, tid, int(n["id"]), int(aid0), nr):
                    added["anchors"] += 1
            # Facts carry entities like path:/api/foo; anchor those paths too.
            for ent in (p.get("entities") or [])[:20]:
                if isinstance(ent, str) and ent.startswith("path:"):
                    path0 = ent[5:].rstrip("/") or "/"
                    for val, aid0 in endpoints_by_value.items():
                        if val.rstrip("/") == path0 or (path0 != "/" and val.startswith(path0 + "/")):
                            if await _anchor(store, tid, int(n["id"]), aid0, "observed_on"):
                                added["anchors"] += 1
            if n.get("kind") == "hypothesis":
                clue = str(p.get("clue") or "") + " " + str(n.get("summary") or "")
                for val, aid0 in endpoints_by_value.items():
                    if val and val in clue and await _anchor(store, tid, int(n["id"]), aid0, "derived_from"):
                        added["anchors"] += 1
                # Hypothesis text usually contains a path (/api/foo), not the
                # full URL; resolve path fragments to endpoint assets too.
                for frag in re.findall(r"/[A-Za-z0-9_./{}:-]{2,}", clue)[:10]:
                    frag_n = frag.rstrip("/.,;:")
                    if len(frag_n) < 3:
                        continue
                    for val, aid0 in endpoints_by_value.items():
                        try:
                            ep_path = urlsplit(val).path.rstrip("/") if "://" in val else val.split("?", 1)[0].rstrip("/")
                        except Exception:
                            ep_path = ""
                        if ep_path and (ep_path == frag_n or ep_path.startswith(frag_n + "/") or frag_n in ep_path):
                            if await _anchor(store, tid, int(n["id"]), aid0, "derived_from"):
                                added["anchors"] += 1
                            break
    added["assets"] = len(ids)
    stats = {"assets": len(assets) + len(ids), "asset_edges": 0, "anchors": 0}
    with contextlib.suppress(Exception):
        stats["asset_edges"] = int((await store._fetchone(
            "SELECT COUNT(*) c FROM asset_edges WHERE task_id=?", (tid,)) or {"c": 0})["c"] or 0)
        stats["anchors"] = int((await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_anchors WHERE task_id=?", (tid,)) or {"c": 0})["c"] or 0)
    with contextlib.suppress(Exception):
        await store.set_setting(f"task.dual_graph.v7.{tid}", {"backfilled": True, "added": added, "stats": stats})
    return {"added": added, **stats}


__all__ = ["ensure_schema", "backfill"]
