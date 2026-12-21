"""对话端点：全局助手 + 任务内会话。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/chat", tags=["chat"])


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    session_id: str = ""
    task_id: str = ""


@router.post("")
async def chat(body: ChatRequest, request: Request) -> dict:
    return await request.app.state.manager.chat(
        message=body.message, session_id=body.session_id or None, task_id=body.task_id,
    )


@router.get("/sessions")
async def sessions(request: Request, limit: int = 50) -> dict:
    return {"items": await request.app.state.store.list_chat_sessions(limit=limit)}


@router.get("/sessions/{session_id}/messages")
async def messages(session_id: str, request: Request) -> dict:
    session = await request.app.state.store.get_chat_session(session_id)
    items = await request.app.state.store.list_chat_messages(session_id)
    return {"session": session, "items": items}
