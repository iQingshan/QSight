"""RAG 知识库端点（含复盘闭环 playbook）。"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from qsight.rag import ingest, search
from qsight.rag.playbook import distill, list_playbooks
from qsight.rag.pgvector import get_index

router = APIRouter(prefix="/api/knowledge", tags=["knowledge"])


class KnowledgeAdd(BaseModel):
    title: str = Field(min_length=2, max_length=300)
    body: str = Field(min_length=2)
    tags: list[str] = Field(default_factory=list)
    kind: str = "experience"


@router.get("")
async def list_knowledge(request: Request, limit: int = 50) -> dict:
    items = await request.app.state.store.list_knowledge(limit=limit)
    return {"items": items, "total": len(items)}


@router.get("/search")
async def search_knowledge(request: Request, q: str, k: int = 5) -> dict:
    return {"items": await search(request.app.state.store, q, k=k)}


@router.post("")
async def add_knowledge(body: KnowledgeAdd, request: Request) -> dict:
    store = request.app.state.store
    kid = await ingest(store, title=body.title, body=body.body, kind=body.kind, tags=body.tags)
    await store.audit("knowledge.add", {"id": kid, "title": body.title})
    return {"id": kid}


@router.get("/playbooks")
async def get_playbooks(request: Request, limit: int = 50) -> dict:
    items = await list_playbooks(request.app.state.store, limit=limit)
    return {"items": items, "total": len(items)}


@router.post("/distill")
async def distill_task(request: Request, task_id: str, force: bool = False) -> dict:
    store = request.app.state.store
    task = await store.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="task not found")
    try:
        status = task["status"]
    except Exception:
        status = dict(task).get("status")
    if status != "done" and not force:
        raise HTTPException(status_code=409, detail=f"task not finished: {status}")
    card = await distill(store, task_id)
    await store.audit("knowledge.distill", {"task_id": task_id, "kid": (card or {}).get("id")})
    return {"ok": bool(card), "card": card}


@router.post("/reindex")
async def reindex_vector(request: Request) -> dict:
    settings = getattr(request.app.state, "settings", None)
    index = get_index(settings)
    if index is None:
        return {"ok": False, "reason": "pgvector disabled", "total": 0, "indexed": 0}
    try:
        await index.ensure_schema()
        stats = await index.reindex(request.app.state.store, limit=5000)
    finally:
        await index.close()
    await request.app.state.store.audit("knowledge.reindex", stats)
    return {"ok": True, **stats}


@router.delete("/{kid}")
async def delete_knowledge(kid: int, request: Request) -> dict:
    await request.app.state.store.delete_knowledge(kid)
    await request.app.state.store.audit("knowledge.delete", {"id": kid})
    return {"ok": True}
