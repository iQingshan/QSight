"""Campaign V2: deterministic batch planner for fast surface/baseline/authz work.

One intent = one batch experiment (probe_many / probe_matrix / verify_finding),
not one endpoint.  This cuts LLM calls and makes coverage measurable while
keeping the worker pool free to run 8-10 disjoint shards.
"""

from __future__ import annotations

import re
import os
from typing import Any

_HIGH_RE = re.compile(
    r"admin|internal|manage|upload|file|export|import|search|query|login|auth|"
    r"user|order|bill|pay|refund|role|tenant|api|dev|ops|debug|diag|ping|run|exec|"
    r"管理|后台|上传|文件|导出|搜索|登录|用户|订单|支付|角色|租户|接口", re.I)
_OBJ_RE = re.compile(r"\{[^}]+\}|/\d+(?:/|$)|user|order|bill|file|member|tenant|org|product|account", re.I)


def single_loop_enabled() -> bool:
    """Default: Campaign V2 is the single planner/dispatcher write path.
    Set QS_SINGLE_CAMPAIGN_LOOP=0 only for legacy controller A/B debugging.
    """
    v = os.environ.get("QS_SINGLE_CAMPAIGN_LOOP", "1").strip().lower()
    return v not in ("0", "false", "off", "no", "legacy")


async def release_legacy_paused(store: Any, task_id: str) -> int:
    """Single loop: old mainline paused its intents and nobody resumes them.

    Release only intents carrying legacy ``mainline_id``; user-paused intents
    (or new Campaign V2 intents) are untouched.  They were real pending work,
    not cancelled directions, so they return to the open queue.
    """
    rows = []
    with __import__("contextlib").suppress(Exception):
        rows = await store._fetchall(
            "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent' "
            "AND state='paused' AND json_extract(payload,'$.mainline_id') IS NOT NULL",
            (task_id,)) or []
    if not rows:
        return 0
    ids = [int(r["id"]) for r in rows]
    with __import__("contextlib").suppress(Exception):
        await store._exec(
            "UPDATE exploration_nodes SET state='open', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') "
            "WHERE task_id=? AND kind='intent' AND state='paused' "
            "AND json_extract(payload,'$.mainline_id') IS NOT NULL", (task_id,))
        await store.add_activity(
            task_id, 0, 0, "system", "释放旧主线暂停意图",
            f"单 Campaign Loop 接管：恢复 {len(ids)} 条被旧 mainline 暂停的待办意图 "
            f"（{', '.join('#' + str(x) for x in ids[:12])}）", kind="system")
    return len(ids)


def _score(url: str) -> int:
    u = str(url or "").lower()
    s = 0
    if _HIGH_RE.search(u):
        s += 2
    if "?" in u or _OBJ_RE.search(u):
        s += 2
    if any(x in u for x in ("login", "admin", "upload", "export", "ping", "run", "exec", "search")):
        s += 2
    return s


def build(world: dict[str, Any], task_id: str = "") -> dict[str, Any]:
    eps = [str(e) for e in ((world.get("entities") or {}).get("endpoints") or []) if e]
    # Add source/JS/OpenAPI endpoints which may not be in assets yet.
    rf = world.get("recon_fusion") or {}
    for p in rf.get("endpoints") or []:
        if p not in eps:
            eps.append(str(p))
    eps = list(dict.fromkeys(eps))
    ranked = sorted(eps, key=_score, reverse=True)
    creds = [int(c.get("id") or 0) for c in ((world.get("entities") or {}).get("credentials") or [])
             if int(c.get("id") or 0)]
    auth_ids = [0] + creds[:3]
    _stealth = world.get("stealth") or {}
    _conc = int(_stealth.get("recommended_concurrency") or 4)
    tasks: list[dict[str, Any]] = []
    # Baseline: batched probe_many, 8 URLs per intent.
    for i in range(0, len(ranked), 8):
        chunk = ranked[i:i + 8]
        tasks.append({
            "id": f"base-{i // 8 + 1}", "kind": "baseline",
            "title": f"批量基线 batch-{i // 8 + 1}",
            "endpoints": chunk, "identity": 0,
            "tool": "probe_many", "priority": 70 if i else 80,
            "concurrency": _conc,
            "done_when": "已调用 probe_many 批量发送并记录状态/长度/指纹；无新入口写 negative",
        })
    # Authz: only object-like/high-value endpoints; one probe_matrix per endpoint.
    obj_eps = [e for e in ranked if _OBJ_RE.search(e)][:8]
    for i, e in enumerate(obj_eps):
        tasks.append({
            "id": f"authz-{i + 1}", "kind": "authz",
            "title": f"身份/对象差分 authz-{i + 1}",
            "endpoints": [e], "identities": auth_ids[:4],
            "tool": "probe_matrix", "priority": 92 - i,
            "done_when": "调用 probe_matrix，用匿名+已存凭据换对象/身份对照；离群行必须原文复核",
        })
    # Verification queue: verified but not impact-proven first.
    for f in world.get("findings") or []:
        if not isinstance(f, dict):
            continue
        if str(f.get("verify_state") or "") in ("verified", "impact-proven") and str(f.get("impact_state") or "") not in ("impact-proven", "proven"):
            tasks.append({
                "id": f"verify-{f.get('id')}", "kind": "verify", "finding_id": int(f.get("id") or 0),
                "title": f"影响验证 finding #{f.get('id')}",
                "endpoints": [str(f.get("endpoint") or "")], "tool": "verify_finding",
                "priority": 95, "done_when": "机械重放 + 影响证据；升级 impact-proven 或写 blocked",
            })
    tasks.sort(key=lambda t: -int(t.get("priority") or 0))
    return {
        "schema": 2, "task_id": task_id, "endpoints_total": len(eps),
        "surface": {"total": len(eps), "high_value": sum(1 for e in eps if _score(e) >= 4),
                    "ranked": ranked[:60]},
        "batches": tasks, "counts": {
            "total": len(tasks), "baseline": sum(1 for t in tasks if t["kind"] == "baseline"),
            "authz": sum(1 for t in tasks if t["kind"] == "authz"),
            "verify": sum(1 for t in tasks if t["kind"] == "verify"),
        },
        "note": "一个 intent = 一个批量实验；LLM 只在离群/歧义时介入。",
    }


async def ensure_next_batch_intent(store: Any, task_id: str, world: dict[str, Any]) -> int:
    """Seed one open batch intent (if none active) for Campaign V2."""
    plan = build(world, task_id)
    tasks = plan.get("batches") or []
    if not tasks:
        return 0
    rows = []
    try:
        rows = await store._fetchall(
            "SELECT state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'", (task_id,)) or []
    except Exception:
        pass
    used: set[str] = set()
    for r in rows:
        try:
            p = __import__("json").loads(r["payload"] or "{}")
        except Exception:
            p = {}
        tid0 = str(p.get("campaign_v2_task_id") or "")
        if tid0:
            used.add(tid0)
            if str(r["state"] or "") in ("open", "running", "paused"):
                return 0
    pending = [t for t in tasks if str(t["id"]) not in used]
    if not pending:
        return 0
    t = pending[0]
    kind = str(t.get("kind") or "")
    if kind == "baseline":
        summary = (f"Campaign V2 批量基线 {t['id']}：用 probe_many 批量请求 {len(t['endpoints'])} 个入口"
                   f"（匿名，no auto credential），记录状态/长度/指纹，标出新入口/异常。"
                   "直接调用 campaign_v2_batch() 即可。")
        payload_extra = {"urls": t["endpoints"], "preferred_tool": "campaign_v2_batch",
                         # 显式角色：摘要里的“入口/批量基线”会被 infer_role 判为
                         # coverage_manager；campaign_v2_batch 已加入该角色工具面，
                         # 这里不再落无效的 role="evidence" 让推断重新决定。
                         "role": "coverage_manager"}
    elif kind == "authz":
        summary = (f"Campaign V2 身份/对象差分 {t['id']}：对 {t['endpoints'][0][:120]} 调 probe_matrix，"
                   f"身份 {t.get('identities')}；匿名必须 anonymous=true；离群行原文复核。"
                   "直接调用 campaign_v2_batch() 即可。")
        payload_extra = {"matrix_url": t["endpoints"][0], "identities": t.get("identities") or [0],
                         "preferred_tool": "campaign_v2_batch",
                         "role": "coverage_manager"}
    else:
        summary = (f"Campaign V2 影响验证 {t['id']}：对 finding #{t.get('finding_id')} 做最小复现 + impact 升级；"
                   "机械重放优先，证据原文写回。")
        payload_extra = {"finding_id": t.get("finding_id")}
    iid = await store.add_intent(task_id, summary[:300], [], [], technique=f"campaign_v2_{kind}")
    node = await store.get_node(iid) or {}
    p = dict(node.get("payload") or {})
    p.update({"campaign_v2_task_id": t["id"], "campaign_v2_kind": kind,
              "campaign_hard_priority": True, "priority": int(t.get("priority") or 80),
              "preferred_tool": (payload_extra.get("preferred_tool") if payload_extra.get("preferred_tool") else t.get("tool")),
              "steps": 14, "source": "campaign_v2",
              "mainline_role": "evidence", "role": "evidence", "purpose": "evidence",
              "evidence_only": True, "done_when": t.get("done_when")})
    p.update(payload_extra)
    await store.update_node(iid, payload=p)
    with __import__("contextlib").suppress(Exception):
        await store.add_activity(task_id, iid, 0, "system", f"Campaign V2 派单 {t['id']}",
                                 summary, kind="system")
    return 1


__all__ = ["build", "ensure_next_batch_intent"]
