"""漏洞详情/复测/统计/血缘（对齐 ARTEX /api/exploration/findings/*）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel

router = APIRouter(prefix="/api/exploration/findings", tags=["findings"])


class RetestIn(BaseModel):
    note: str = ""
    fix_version: str = ""


@router.get("/stats")
async def stats(request: Request, task_id: str = "") -> dict:
    rows = await request.app.state.store.list_findings(task_id or None, limit=1000)
    by = {}
    for r in rows:
        by[r["severity"]] = by.get(r["severity"], 0) + 1
    return {"total": len(rows), "by_severity": by}


@router.get("/retests/active")
async def active_retests(request: Request) -> dict:
    items = await request.app.state.store.list_retests(status="running", limit=100)
    return {"items": items, "count": len(items)}


@router.get("/{fid}")
async def finding(fid: int, request: Request) -> dict:
    store = request.app.state.store
    rows = await store.list_findings(None, limit=1000)
    rec = next((r for r in rows if r["id"] == fid), {})
    if rec:
        try:
            from qsight.core import proof_object as _po

            await _po.attach_finding_proofs(store, [rec], task_id=str(rec.get("task_id") or ""))
        except Exception:  # noqa: BLE001
            pass
    return rec


@router.get("/{fid}/detail")
async def detail(fid: int, request: Request) -> dict:
    """漏洞详情（docs/196）：结论 + **可直接粘进 Burp 的完整数据包**。

    取包顺序（缺一不可，实测 finding 的 traffic_refs 经常是空的）：

    1. `traffic_refs` 里显式登记的 exchange id；
    2. 证据/复现文本里出现的 `exchange#N` / `traffic#N`；
    3. 证据文本里出现的 URL，按地址回找最近一次同 URL 的请求；
    4. 兜底：产出这条 finding 的那条意图最近打过的几条请求。

    返回里带 `how` 字段说明每条包是怎么找出来的，避免"看起来像复现但其实不是"。
    """
    from qsight.core import packets as _pk

    store = request.app.state.store
    rows = await store.list_findings(None, limit=2000)
    rec = dict(next((r for r in rows if r["id"] == fid), {}) or {})
    if not rec:
        return {"ok": False, "error": "finding not found"}
    task_id = str(rec.get("task_id") or "")
    try:
        from qsight.core import proof_object as _po

        await _po.attach_finding_proofs(store, [rec], task_id=task_id)
    except Exception:  # noqa: BLE001
        pass

    picked: list[dict] = []
    seen: set[int] = set()

    async def _add(ids: list[int], how: str) -> None:
        for eid in ids:
            if eid in seen or len(picked) >= 6:
                continue
            ex = await store.get_exchange(int(eid))
            if not ex or str(ex.get("task_id") or "") != task_id:
                continue
            seen.add(eid)
            ex["how"] = how
            picked.append(ex)

    await _add(_pk.ref_ids(rec), "explicit")
    if len(picked) < 6:
        for url in _pk.urls_in(rec):
            hit = await store._fetchone(
                "SELECT id FROM exchanges WHERE task_id=? AND url=? ORDER BY id DESC LIMIT 1",
                (task_id, url))
            if hit:
                await _add([int(hit["id"])], "by_url")
    if not picked and int(rec.get("intent_id") or 0):
        cand = await store._fetchall(
            "SELECT id FROM exchanges WHERE task_id=? AND intent_id=?"
            " ORDER BY id DESC LIMIT 4", (task_id, int(rec["intent_id"])))
        await _add([int(r["id"]) for r in cand or []], "same_intent")
    if not picked:
        cand = await store._fetchall(
            "SELECT id FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 3", (task_id,))
        await _add([int(r["id"]) for r in cand or []], "recent")

    task = {}
    with_dummy = 0
    try:
        task = await store.get_task(task_id) or {}
        with_dummy = 0
    except Exception:                                     # noqa: BLE001
        task = {}
    intent = {}
    if int(rec.get("intent_id") or 0):
        try:
            intent = await store.get_node(int(rec["intent_id"])) or {}
        except Exception:                                 # noqa: BLE001
            intent = {}

    from qsight.core import findings_flow as _ff
    pool = {}
    try:
        pool = await _ff.pool(store, task_id) if hasattr(_ff, "pool") else {}
    except Exception:                                     # noqa: BLE001
        pool = {}

    return {
        "ok": True,
        "finding": rec,
        "task": {"id": task_id, "title": task.get("title") or "",
                 "scope": task.get("scope") or "[]", "status": task.get("status") or ""},
        "intent": {"id": rec.get("intent_id") or 0,
                   "summary": (intent.get("summary") or "")[:400],
                   "state": intent.get("state") or ""},
        "packets": _pk.packets_for_exchanges(picked),
        "pool": pool,
        "proof": rec.get("proof"),
        "proofs": rec.get("proofs") or [],
    }


@router.get("/{fid}/lineage")
async def lineage(fid: int, request: Request) -> dict:
    store = request.app.state.store
    nodes = await store._fetchall(
        "SELECT * FROM exploration_nodes WHERE kind='finding' AND payload LIKE ?", (f"%\"finding_id\": {fid}%",))
    if not nodes:
        return {"nodes": [], "edges": []}
    nid = nodes[0]["id"]
    edges = await store._fetchall(
        "SELECT * FROM exploration_edges WHERE from_id=? OR to_id=?", (nid, nid))
    return {"nodes": [{"id": nid, "summary": nodes[0]["summary"], "state": nodes[0]["state"]}],
            "edges": [dict(e) for e in edges]}


@router.get("/{fid}/retests")
async def retests(fid: int, request: Request) -> dict:
    store = request.app.state.store
    items = await store.list_retests(finding_id=fid, limit=100)
    return {"items": items, "count": len(items),
            "latest": items[0] if items else None}


@router.post("/{fid}/retests")
async def start_retest(fid: int, body: RetestIn, request: Request) -> dict:
    """真实复测：构建 retester 子图并后台执行，结论回写 findings 状态与 retests 历史。"""
    import asyncio

    from qsight.core.tools import ToolContext
    from qsight.graphs.retester import build_retester_graph
    from qsight.llm.router import resolve_agent_model
    from qsight.security.policy import ScopePolicy

    store = request.app.state.store
    rows = await store.list_findings(None, limit=1000)
    rec = next((r for r in rows if r["id"] == fid), None)
    if not rec:
        return {"ok": False, "error": "finding not found"}
    task = await store.get_task(rec["task_id"])
    cfg = await store.get_agent("retester") or {}
    model, _ = await resolve_agent_model(store, request.app.state.settings, cfg, role="main")
    ctx = ToolContext(store=store, task_id=rec["task_id"],
                      policy=ScopePolicy.parse(task["scope"],
                                               allow_private=request.app.state.settings.allow_private_targets),
                      settings=request.app.state.settings, tool_timeout_s=60)
    graph = build_retester_graph(model=model, store=store, ctx=ctx,
                                 checkpointer=request.app.state.manager._checkpointer)
    retest_id = await store.record_retest_start(finding_id=fid, task_id=rec["task_id"],
                                                note=body.note)

    async def run() -> None:
        try:
            await graph.ainvoke({"finding_id": fid, "retest_id": retest_id, "note": body.note},
                                {"configurable": {"thread_id": f"retest:{retest_id}"},
                                 "recursion_limit": 20})
        except Exception as exc:  # 失败也要结掉这条记录，否则 /retests/active 会一直挂着
            await store.record_retest_result(retest_id=retest_id, finding_id=fid,
                                             verdict="unknown", status="unknown",
                                             evidence=f"执行失败：{type(exc).__name__}: {exc}"[:500])
            await store.audit("finding.retest.error", {"finding_id": fid, "error": str(exc)[:300]})

    asyncio.create_task(run())
    await store.audit("finding.retest.start", {"finding_id": fid, "note": body.note,
                                               "retest_id": retest_id})
    return {"ok": True, "finding_id": fid, "retest_id": retest_id, "status": "running"}


@router.post("/{fid}/deepen")
async def deepen(fid: int, request: Request) -> dict:
    """漏洞深挖：把这条 finding 的上下文变成新的意图，交给任务图继续跑。"""
    store = request.app.state.store
    rows = await store.list_findings(None, limit=1000)
    rec = next((r for r in rows if r["id"] == fid), None)
    if not rec:
        return {"ok": False, "error": "finding not found"}
    task_id = str(rec["task_id"])
    intent_id = int(rec.get("intent_id") or 0)
    assets = await store.intent_assets(intent_id) if intent_id else []
    summary = (f"深挖漏洞 #{fid}「{rec['title']}」：确认影响范围与可利用条件，"
               f"产出可复现证据与修复建议")
    iid = await store.add_intent(task_id, summary[:300], [int(a["id"]) for a in assets],
                                 [intent_id] if intent_id else [])
    await store.add_activity(task_id, iid, 0, "retester", "漏洞深挖意图",
                             f"来自 finding #{fid}", kind="intent")
    if int(rec.get("intent_id") or 0):
        await store.add_edge(task_id, int(rec["intent_id"]), iid, "deepen")
    await store.audit("finding.deepen", {"finding_id": fid, "intent_id": iid})
    manager = request.app.state.manager
    running = bool(manager._runners.get(task_id))
    return {"ok": True, "finding_id": fid, "intent_id": iid, "task_id": task_id,
            "assets": [a["id"] for a in assets], "task_running": running,
            "note": "意图已建好；任务在跑时下一轮规划会带上它，否则用 continue 唤醒"}


@router.post("/{fid}/generate-report")
async def gen_report(fid: int, request: Request) -> dict:
    store = request.app.state.store
    rows = await store.list_findings(None, limit=1000)
    rec = next((r for r in rows if r["id"] == fid), None)
    if not rec:
        return {"ok": False, "error": "finding not found"}
    md = f"# {rec['title']}\n\n- 等级：{rec['severity']}\n- 状态：{rec['status']}\n\n## 证据\n{rec['evidence']}"
    proof_summaries: list = []
    try:
        from qsight.core import proof_object as _po

        proofs = await _po.list_proofs(store, str(rec.get("task_id") or ""), finding_id=fid)
        if proofs:
            md += "\n\n## 证明对象（Proof Object）\n\n" + "\n\n".join(
                _po.render_proof_markdown(p) for p in proofs)
            proof_summaries = [_po.proof_summary(p) for p in proofs]
    except Exception:  # noqa: BLE001
        proof_summaries = []
    return {"ok": True, "markdown": md, "proofs": proof_summaries}


# --------------------------------------------------------------------------- #
# Critic / self-check + retraction review queue (docs/332 P1)
# --------------------------------------------------------------------------- #
class CriticReviewIn(BaseModel):
    task_id: str = ""
    #: critique = run the offline critic only; retract / downgrade = queue a
    #: persisted review request for the finding.
    mode: str = "critique"
    reason: str = ""
    evidence: str = ""
    auto_apply: bool = False


class CriticDecisionIn(BaseModel):
    approve: bool = True
    note: str = ""
    decided_by: str = "operator"


@router.get("/critic/reviews")
async def critic_reviews(request: Request, task_id: str = "",
                         status: str = "pending", finding_id: int = 0) -> dict:
    """List persisted critic requests (pending by default; status='' lists all)."""
    from qsight.core import critic

    items = await critic.pending_reviews(
        request.app.state.store, task_id, finding_id=finding_id, status=status)
    return {"ok": True, "items": items, "total": len(items)}


@router.post("/critic/reviews/{review_id}/decision")
async def critic_review_decision(review_id: str, body: CriticDecisionIn,
                                 request: Request) -> dict:
    """Approve (apply downgrade/retraction) or reject one pending review."""
    from fastapi import HTTPException

    from qsight.core import critic

    try:
        return await critic.resolve_review(
            request.app.state.store, review_id, approve=body.approve,
            decided_by=body.decided_by, note=body.note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{fid}/critic")
async def critic_finding_endpoint(fid: int, body: CriticReviewIn,
                                  request: Request) -> dict:
    """Critique a finding, or queue its retraction/downgrade for human review.

    ``mode=critique`` returns the deterministic critic report without changing
    anything.  ``mode=retract`` / ``mode=downgrade`` creates a pending request
    (idempotent while one is pending); proof fields are never modified here.
    """
    from fastapi import HTTPException

    from qsight.core import critic

    store = request.app.state.store
    row = await store._fetchone(
        "SELECT * FROM findings WHERE id=? AND task_id=?" if body.task_id
        else "SELECT * FROM findings WHERE id=?",
        (int(fid), body.task_id) if body.task_id else (int(fid),))
    if not row:
        raise HTTPException(status_code=404, detail="finding not found")
    rec = dict(row)
    mode = str(body.mode or "critique").strip().lower()
    if mode == "critique":
        return {"ok": True, "finding_id": int(fid),
                "critique": critic.critique_finding(rec)}
    if mode in ("retract", "retraction"):
        result = await critic.request_retraction(
            store, str(rec["task_id"]), int(fid), reason=body.reason,
            evidence=body.evidence, requested_by="api", auto_apply=body.auto_apply)
    elif mode == "downgrade":
        result = await critic.request_downgrade(
            store, str(rec["task_id"]), int(fid), reason=body.reason,
            evidence=body.evidence, requested_by="api", auto_apply=body.auto_apply)
    else:
        raise HTTPException(status_code=400, detail="mode must be critique, retract or downgrade")
    return {"ok": True, "finding_id": int(fid), "request": result}
