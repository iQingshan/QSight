"""Tiered working-set / capsule builder (Phase 1 context governance).

L0 evidence stays in DB (retrievable on demand).  The planner sees only a
bounded capsule: global invariants + current frontier facts/assets/intents/
findings + negative assertions.  Caps should be recalled explicitly via
node_detail / traffic_get / evidence_search instead of injected in full.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any
from urllib.parse import urlsplit

DEFAULT_CAPS = {"facts": 15, "assets": 20, "intents": 12, "findings": 8}


async def _effective_scope(store: Any, task_id: str) -> list[str]:
    """Task effective scope entries (``tasks.scope`` + manual ``task_scope`` rows).

    Best-effort: a store without task/scope loaders (or a load failure) yields an
    empty list, which callers treat as "scope unknown, keep task-linked assets
    only" instead of falling back to the global assets table.
    """
    task: Any = None
    getter = getattr(store, "get_task", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            task = await getter(task_id)
    extra: list[Any] = []
    lister = getattr(store, "list_task_scope", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            extra = list(await lister(task_id) or [])
    try:
        from qsight.core.egress_policy import merge_task_scope

        return merge_task_scope(task or {}, extra)
    except Exception:                                        # noqa: BLE001
        return []


def _asset_host(asset: dict[str, Any]) -> str:
    """Host part of an asset value/url ('' for relative paths and wildcard roots)."""
    raw = str(asset.get("url") or asset.get("value") or "").strip()
    if not raw or raw.startswith("/") or raw.startswith("*."):
        return ""
    candidate = raw if "://" in raw else "//" + raw
    try:
        return (urlsplit(candidate).hostname or "").lower()
    except ValueError:
        return ""


def _asset_in_scope(asset: dict[str, Any], scope: list[str]) -> bool:
    """Keep meta/relative assets; host-bearing assets must match the task scope.

    ``task_assets`` is already the authoritative per-task link.  The scope check
    is defense-in-depth for tasks whose linked assets include a host outside the
    authorised scope (e.g. an out-of-scope IP that leaked into the shared asset
    graph).  The shared ``assets`` table is global, so it must never be the only
    filter used for planner context.
    """
    raw = str(asset.get("value") or asset.get("url") or "").strip()
    if not raw:
        return False
    if raw.startswith("*."):                # root_domain marker, e.g. *.example.com
        return True
    if raw.startswith("/") and "://" not in raw:
        return True                         # task-linked relative endpoint (no host)
    host = _asset_host(asset)
    if not host or not scope:
        return True                         # nothing host-bearing/scope unknown
    try:
        from qsight.core.egress_policy import policy_for_scope

        # Same host matcher used by the task egress gate (wildcard covers apex +
        # subdomains, CIDR/IP rules included).
        return bool(policy_for_scope(scope)._match_host(host))
    except Exception:                                        # noqa: BLE001
        return True


async def build(store: Any, task_id: str, *, caps: dict[str, int] | None = None,
                frontier: str = "") -> dict[str, Any]:
    c = {**DEFAULT_CAPS, **(caps or {})}
    out: dict[str, Any] = {"task_id": task_id, "caps": c, "facts": [], "assets": [],
                           "intents": [], "findings": [], "negative": [], "archived": {}}
    with contextlib.suppress(Exception):
        f = await store._fetchall(
            "SELECT id,summary,state,payload FROM exploration_nodes WHERE task_id=? "
            "AND kind='fact' ORDER BY id DESC LIMIT ?", (task_id, c["facts"]))
        out["facts"] = [{"id": r["id"], "summary": str(r["summary"] or "")[:180],
                         "state": r["state"]} for r in f or []]
        r = await store._fetchone("SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? "
                                  "AND kind='fact'", (task_id,))
        out["archived"]["facts_total"] = int((r or {"n": 0})["n"] or 0)
    # Generic state cards: subject/predicate/value/status; not keyword-specific.
    with contextlib.suppress(Exception):
        from qsight.core import fact_state as _fs
        from qsight.core import world_state_v2 as _ws2
        await _fs.backfill(store, task_id)
        await _ws2.backfill_from_fact_state(store, task_id)
        _hot = await _ws2.get_hot(store, task_id)
        _states = []
        for _h in (_hot.get("states") or []):
            _val = _h.get("value")
            if isinstance(_val, dict):
                _val = _val.get("text") or json.dumps(_val, ensure_ascii=False)
            _states.append({"subject": str(_h.get("entity") or "").split(":", 1)[-1],
                            "predicate": _h.get("attribute"), "value": str(_val or ""),
                            "status": _h.get("status"), "version": _h.get("version", 1),
                            "source_kind": "world_state"})
        out["states"] = _states
        out["hot_snapshot"] = _hot.get("snapshot_id")
    with contextlib.suppress(Exception):
        # 只投影本任务 task_assets 关联的资产，并按任务 scope 兜底过滤；绝不能
        # 再从全库 assets 表直接取最近 N 条（否则 planner 会看到其它任务/越界资产）。
        scope = await _effective_scope(store, task_id)
        rows = await store._fetchall(
            "SELECT a.id,a.value,a.url,a.type FROM assets a"
            " JOIN task_assets ta ON ta.asset_id=a.id"
            " WHERE ta.task_id=? ORDER BY a.id DESC", (task_id,))
        kept: list[dict[str, Any]] = []
        for r in rows or []:
            item = {"id": r["id"], "value": str(r["value"] or "")[:140],
                    "url": str(r["url"] or "")[:140], "type": str(r["type"] or "")}
            if _asset_in_scope(item, scope):
                kept.append(item)
        out["assets"] = [{"id": x["id"], "value": x["value"], "url": x["url"]}
                         for x in kept[:c["assets"]]]
        # 任务口径：本任务关联且落在 scope 内的资产总数（不是全库资产数）。
        out["archived"]["assets_total"] = len(kept)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,label,username,password,token,cookie,meta FROM credentials "
            "WHERE task_id=? ORDER BY id DESC LIMIT 10", (task_id,))
        out["credentials"] = [{"id": r["id"], "label": str(r["label"] or "")[:60],
                               "username": str(r["username"] or ""),
                               "has_password": bool(r["password"]),
                               "has_cookie": bool(r["cookie"]),
                               "has_token": bool(r["token"]),
                               "meta": str(r["meta"] or "")[:160]} for r in rows or []]
    with contextlib.suppress(Exception):
        from qsight.core import gate_assertions
        out["negative"] = [a.get("name") for a in await gate_assertions.all_assertions(store, task_id)
                           if a.get("builtin")]
    with contextlib.suppress(Exception):
        from qsight.core import prefix_tail
        pref = await prefix_tail.snapshot(store, task_id)
        out["prefix"] = {"version": pref.get("version"), "hash": pref.get("hash"),
                         "verified": len(pref.get("verified") or [])}
        out["tail"] = await prefix_tail.tail(store, task_id, since_seq=int(pref.get("seq") or 0),
                                             limit=8)
    with contextlib.suppress(Exception):
        from qsight.core import convergence
        out["convergence"] = await convergence.assess(store, task_id)
    if frontier:
        out["frontier"] = str(frontier)[:200]
    return out


def render(cp: dict[str, Any], *, max_chars: int = 1700) -> str:
    if not cp:
        return ""
    lines = ["## 当前工作胶囊（只给当前 frontier，完整内容按需 node_detail/traffic_get）"]
    if cp.get("frontier"):
        lines.append("- 当前 frontier：" + str(cp["frontier"]))
    arch = cp.get("archived") or {}
    lines.append(f"- 归档规模：facts {arch.get('facts_total', 0)} / assets {arch.get('assets_total', 0)} / "
                 f"intents {arch.get('intents_total', 0)}（未全量注入）")
    f = cp.get("facts") or []
    lines.append("- 活跃 facts（最近/相关）：" + ("；".join(
        f"#{x['id']} {str(x.get('summary') or '')[:72]}" for x in f[:8]) or "无"))
    _hot = {"registration_state", "credential_state", "session_state", "login_outcome", "blocker_state", "finding_state"}
    sf = [x for x in (cp.get("states") or []) if x.get("predicate") in _hot][:10]
    if sf:
        lines.append("- **事实状态卡（当前值优先）**：" + "；".join(
            f"{x.get('subject')}/{x.get('predicate')}={str(x.get('value') or '')[:55]}"
            f"[{x.get('status')}]" for x in sf[:10]))
    cr = cp.get("credentials") or []
    if cr:
        lines.append("- 凭据台账（注意匿名 cookie 不是有效会话）：" + "；".join(
            f"#{x['id']} user={x.get('username') or '?'} pw={int(x.get('has_password', False))} "
            f"cookie={int(x.get('has_cookie', False))}" for x in cr[:6]))
    a = cp.get("assets") or []
    lines.append("- 活跃 assets：" + ("；".join(
        f"{str(x.get('value') or x.get('url') or '')[:60]}" for x in a[:8]) or "无"))
    ints = cp.get("intents") or []
    lines.append("- 活跃 intents：" + ("；".join(
        f"#{x['id']}({x['state']}) {str(x.get('summary') or '')[:55]}" for x in ints[:8]) or "无"))
    fs = cp.get("findings") or []
    lines.append("- findings：" + ("；".join(
        f"#{x['id']} {x['severity']}/{x['verify_state']}/{x['impact_state']}" for x in fs[:6]) or "0"))
    neg = cp.get("negative") or []
    lines.append("- 已知否决断言：" + ("，".join(neg[:8]) or "无"))
    if cp.get("prefix"):
        lines.append(f"- 冻结前缀：v{cp['prefix'].get('version')} / "
                     f"verified {cp['prefix'].get('verified', 0)} / hash {cp['prefix'].get('hash')}")
    if cp.get("tail"):
        lines.append("- 尾部增量：" + "；".join(
            f"{x.get('kind')} {str(x.get('payload'))[:80]}" for x in cp["tail"][:5]))
    if cp.get("convergence"):
        lines.append(__import__("qsight.core.convergence", fromlist=["render"]).render(cp["convergence"]))
    lines.append("- 详情请按 ID 取：node_detail / traffic_get / evidence_search / expand_digest；不要要求全量事实/资产进上下文。")
    return "\n".join(lines)[:max_chars]


def render_pinned(cp: dict[str, Any], *, max_chars: int = 850) -> str:
    """Pinned state block prepended before any truncation."""
    _hot = {"registration_state", "credential_state", "session_state", "login_outcome", "blocker_state", "finding_state"}
    sf = [x for x in (cp.get("states") or []) if x.get("predicate") in _hot][:10]
    cr = cp.get("credentials") or []
    if not sf and not cr:
        return ""
    lines = ["## 当前事实状态卡（高优先级；同一状态以最新为准，不得重复已做操作）"]
    for x in sf[:10]:
        lines.append(f"- [{x.get('status')}] {x.get('subject')} / {x.get('predicate')} = "
                     f"{str(x.get('value') or '')[:95]} (v{x.get('version', 1)})")
    for x in cr[:5]:
        lines.append(f"- credential #{x['id']} user={x.get('username') or '?'} "
                     f"pw={int(x.get('has_password', False))} cookie={int(x.get('has_cookie', False))}")
    return "\n".join(lines)[:max_chars]

__all__ = ["DEFAULT_CAPS", "build", "render", "render_pinned"]
