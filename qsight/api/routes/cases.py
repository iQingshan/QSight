"""漏洞归并（finding cases）路由，settings 持久化版本。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/exploration", tags=["cases"])
KEY = "finding.cases"


class CaseIn(BaseModel):
    title: str = ""
    finding_ids: list[int] = Field(default_factory=list)


class ReportIn(BaseModel):
    markdown: str = ""


async def _cases(store):
    return await store.get_setting(KEY, [])


@router.get("/finding-cases")
async def list_cases(request: Request) -> dict:
    return {"items": await _cases(request.app.state.store)}


@router.post("/finding-cases")
async def create_case(body: CaseIn, request: Request) -> dict:
    store = request.app.state.store
    items = await _cases(store)
    rec = {"id": len(items) + 1, "title": body.title or f"漏洞组 {len(items) + 1}",
           "members": body.finding_ids, "report": "", "created_at": None}
    items.append(rec)
    await store.set_setting(KEY, items)
    await store.audit("finding.case.create", {"id": rec["id"], "members": body.finding_ids})
    return rec


@router.get("/finding-cases/{cid}")
async def get_case(cid: int, request: Request) -> dict:
    return next((c for c in await _cases(request.app.state.store) if c["id"] == cid), {})


@router.get("/finding-cases/{cid}/members")
async def case_members(cid: int, request: Request) -> dict:
    case = next((c for c in await _cases(request.app.state.store) if c["id"] == cid), None)
    return {"items": (case or {}).get("members", [])}


@router.delete("/finding-cases/{cid}/members/{fid}")
async def remove_member(cid: int, fid: int, request: Request) -> dict:
    store = request.app.state.store
    items = await _cases(store)
    for c in items:
        if c["id"] == cid:
            c["members"] = [m for m in c.get("members", []) if m != fid]
    await store.set_setting(KEY, items)
    return {"ok": True}


@router.put("/finding-cases/{cid}/report")
async def put_report(cid: int, body: ReportIn, request: Request) -> dict:
    store = request.app.state.store
    items = await _cases(store)
    for c in items:
        if c["id"] == cid:
            c["report"] = body.markdown
    await store.set_setting(KEY, items)
    return {"ok": True, "length": len(body.markdown)}


@router.get("/finding-case-suggestions")
async def suggestions() -> dict:
    return {"items": [], "note": "AI 归并建议在 v0.6 接入 judge 图"}


@router.post("/finding-case-suggestions/{sid}")
async def decide_suggestion(sid: int) -> dict:
    return {"ok": False, "note": "归并建议决策在 v0.6 提供"}


@router.get("/finding-case-review")
async def review_status() -> dict:
    return {"status": "idle"}


@router.post("/finding-case-review")
async def start_review(request: Request) -> dict:
    """真实执行归并：取任务最近两条漏洞 → judge 判定 → 落 case。"""
    import asyncio

    from qsight.graphs.finding_merge import build_merge_graph
    from qsight.llm.router import resolve_agent_model

    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    task_id = str(body.get("task_id") or "")
    store = request.app.state.store
    rows = await store.list_findings(task_id or None, limit=2)
    cfg = await store.get_agent("judge") or {}
    model, _ = await resolve_agent_model(store, request.app.state.settings, cfg, role="main")
    graph = build_merge_graph(model=model, store=store)

    async def run() -> None:
        out = await graph.ainvoke({"task_id": task_id, "findings": rows})
        await store.add_activity(task_id or "merge", 0, 0, "judge", "归并判定",
                                 f"{out.get('decision')}：{out.get('reason','')}", kind="system")

    asyncio.create_task(run())
    await store.audit("finding.case.review", {"task_id": task_id, "candidates": len(rows)})
    return {"ok": True, "candidates": len(rows), "status": "running"}
