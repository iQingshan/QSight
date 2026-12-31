"""资产图谱（P1-4）：给资产加上父子边，并让新任务继承同 scope 的历史拓扑。

问题：`assets` 是"全局唯一键 + 每任务关联"的平表，agent 读到的只是一个列表，
看不到"哪个域名下有哪些主机、哪些端点"；而且每道新任务都从零开始扫 ——
ARTEX 的第二波攻势抵达时已有完整外部拓扑，我们每次都重新踩一遍。

这里补两件事，都不改现有表结构语义：
1. `asset_edges(parent_id, child_id, kind)`：endpoint→host→root_domain 的父子边；
2. `import_prior(task_id, scope)`：新任务按 scope 把历史资产挂过来（标 prior=1），
   于是第一轮规划就能看到"已知 12 个端点、3 台主机"，而不是空白。

放在独立模块而不是 Store 方法里：`tests/test_structure.py` 对 Store 的方法数有棘轮，
新能力应该长在仓储模块而不是继续把类撑大。
"""

from __future__ import annotations

import contextlib
from typing import Any, Iterable
from urllib.parse import urlsplit

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS asset_edges ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " task_id TEXT NOT NULL,"
    " parent_id INTEGER NOT NULL,"
    " child_id INTEGER NOT NULL,"
    " kind TEXT NOT NULL,"
    " first_seen TEXT NOT NULL,"
    " UNIQUE(parent_id, child_id, kind))",
    "CREATE INDEX IF NOT EXISTS idx_asset_edges_task ON asset_edges(task_id, kind)",
)


async def ensure_schema(store: Any) -> None:
    for stmt in _SCHEMA:
        with contextlib.suppress(Exception):
            await store.db.execute(stmt)
    with contextlib.suppress(Exception):
        await store.db.commit()


def _host_of(url: str) -> str:
    try:
        sp = urlsplit(str(url))
        if sp.hostname:
            return f"{sp.hostname}:{sp.port}" if sp.port else sp.hostname
    except Exception:                                    # noqa: BLE001
        return ""
    return ""


def _root_of(host: str) -> str:
    parts = [p for p in str(host or "").split(":")[0].split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


async def _asset_id(store: Any, atype: str, value: str) -> int:
    row = await store._fetchone("SELECT id FROM assets WHERE type=? AND value=?", (atype, value))
    return int(row["id"]) if row else 0


async def add_edge(store: Any, task_id: str, parent_id: int, child_id: int, kind: str) -> None:
    if not parent_id or not child_id or parent_id == child_id:
        return
    with contextlib.suppress(Exception):
        await store._exec(
            "INSERT OR IGNORE INTO asset_edges(task_id,parent_id,child_id,kind,first_seen)"
            " VALUES(?,?,?,?,?)", (task_id, parent_id, child_id, kind, _now()))


def _now() -> str:
    from qsight.db.store import now

    return now()


async def link_assets(store: Any, task_id: str, assets: Iterable[dict]) -> None:
    """给刚写入的资产补齐父子边：endpoint→host，host→root_domain。

    只连**已存在的** host / root_domain 资产，不为了连边去造新资产
    —— 资产列表是覆盖度的分母，凭空多出来的"host 资产"会污染统计。
    host/subdomain 由 subfinder_enum / 手工登记负责。
    """
    endpoints: list[str] = []
    hosts: set[str] = set()
    for a in assets or []:
        atype = str(a.get("type") or "")
        value = str(a.get("value") or "")
        url = str(a.get("url") or "")
        if atype in {"endpoint", "form", "param", "app", "fingerprint"} and "://" in url:
            endpoints.append(url)
        elif atype in {"subdomain", "host"}:
            hosts.add(value.split("|")[0].strip().lower())
        elif atype == "service":
            h = _host_of(value) or value.split("|")[0].strip().lower()
            if h and "." in h and "://" not in h:
                hosts.add(h)
    for url in endpoints[:200]:
        h = _host_of(url)
        if h:
            hosts.add(h)

    for host in list(hosts)[:200]:
        if not host or "://" in host:
            continue
        hid = await _asset_id(store, "host", host)
        if not hid:
            continue
        root = _root_of(host)
        if root and "." in root:
            rid_ = await _asset_id(store, "root_domain", root)
            if rid_:
                await add_edge(store, task_id, rid_, hid, "has_host")
    for url in endpoints[:200]:
        h = _host_of(url)
        if not h:
            continue
        hid = await _asset_id(store, "host", h)
        if not hid:
            continue
        with contextlib.suppress(Exception):
            eid = await _asset_id(store, "endpoint", url)
            if eid:
                await add_edge(store, task_id, hid, eid, "has_endpoint")


async def urls_of(store: Any, task_id: str, asset_ids: Iterable[int],
                  *, limit: int = 60) -> list[str]:
    """把已登记的资产 id 展开成可请求的 URL（数据直通，省掉模型手抄）。

    实测动机：`discover_endpoints` 扒出 20 条真实路由后，模型得自己挑几个、拼成 URL
    再塞进批量工具；`evidence_search` 抽出 token 后要手抄进 header。这个搬运成本在
    20 步预算里非常贵，也是 `http_request` 11058 次 vs `probe_many` 238 次的
    结构性原因之一（单发不需要组装参数）。

    只展开"有明确可请求形态"的资产：带 `url` 的端点/主机，或带 `host:port` 的服务。
    **域名类不拼路径**——拼什么路径是模型的判断，不该由这里代它决定。

    注意：必须用 SQL 直接按 id 过滤。早期版本是先 `LIMIT 2000` 再在 Python 里筛，
    而单个任务实测已有一千多个资产（b-02 = 1018），再多一点就会**静默返回空**。
    """
    ids = sorted({int(x) for x in (asset_ids or []) if str(x).isdigit()})[:limit]
    if not ids:
        return []
    marks = ",".join("?" * len(ids))
    rows = await store._fetchall(
        "SELECT a.id, a.type, a.value, a.url, a.port FROM assets a"
        " JOIN task_assets ta ON ta.asset_id=a.id"
        f" WHERE ta.task_id=? AND a.id IN ({marks})", (task_id, *ids))
    out: list[str] = []
    for a in rows:
        url = str(a["url"] or "").strip()
        if url:
            out.append(url)
            continue
        host = str(a["value"] or "").strip()
        port = a["port"] or 0
        if host and port and "://" not in host:
            scheme = "https" if int(port) in (443, 8443) else "http"
            out.append(f"{scheme}://{host}:{int(port)}/")
    return out


async def graph(store: Any, task_id: str, *, limit: int = 300) -> dict:
    """返回该任务的资产树（root → host → endpoint），供 UI/规划侧读取。"""
    rows = await store._fetchall(
        "SELECT e.kind, p.type AS ptype, p.value AS pvalue, c.type AS ctype, c.value AS cvalue"
        " FROM asset_edges e JOIN assets p ON p.id=e.parent_id"
        " JOIN assets c ON c.id=e.child_id WHERE e.task_id=? LIMIT ?", (task_id, limit))
    roots: dict[str, dict] = {}
    for r in rows:
        root_key = str(r["pvalue"])[:120]
        node = roots.setdefault(root_key, {"value": root_key, "type": r["ptype"], "children": []})
        node["children"].append({"value": str(r["cvalue"])[:160], "type": r["ctype"],
                                 "kind": r["kind"]})
    return {"roots": list(roots.values())[:60], "edges": len(rows)}


async def import_prior(store: Any, task_id: str, scope: Iterable[str], *, limit: int = 120) -> int:
    """把同 scope 的历史资产挂到新任务（标 prior=1），避免每道题从零开始。

    匹配规则：资产 host 落在 scope 的任一 host/域名之内（子域也算命中）。
    只挂"拓扑类"资产（host/subdomain/endpoint/service/root_domain），不挂表单/参数
    ——参数是任务内的瞬时发现，跨任务硬塞会误导。
    """
    scopes = []
    for s in scope or []:
        s = str(s or "").strip().lower()
        if not s:
            continue
        scopes.append(_host_of(s) or s.split("/")[0])
    if not scopes:
        return 0
    rows = await store._fetchall(
        "SELECT id, type, value, url FROM assets WHERE type IN"
        " ('host','subdomain','endpoint','service','root_domain')"
        " ORDER BY last_seen DESC LIMIT 3000")
    picked: list[int] = []
    for r in rows:
        val = str(r["url"] or r["value"] or "").lower()
        host = _host_of(val) or str(r["value"] or "").lower()
        if not host:
            continue
        if any(host == s or host.endswith("." + s) or s.endswith("." + host) for s in scopes):
            picked.append(int(r["id"]))
        if len(picked) >= limit:
            break
    if not picked:
        return 0
    for aid in picked:
        with contextlib.suppress(Exception):
            await store._exec("INSERT OR IGNORE INTO task_assets(task_id,asset_id) VALUES(?,?)",
                              (task_id, aid))
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "继承历史资产",
            f"按 scope {','.join(scopes[:3])} 继承 {len(picked)} 条历史资产（prior=1）："
            "开局即有拓扑，不必重新扫一遍。", kind="system")
    return len(picked)
