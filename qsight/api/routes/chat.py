"""对话端点（Chat v2 + Finding Sidecar）。

统一走 ``qsight.core.chat_runtime.ChatRuntime``；旧 ``/api/chat`` 同步返回保持兼容。
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from qsight.core.chat_runtime import get_chat_runtime
from qsight.core.terminal import InvalidRequest

router = APIRouter(prefix="/api/chat", tags=["chat"])


class ChatRequest(BaseModel):
    message: str = Field(default="", max_length=4000)
    session_id: str = ""
    task_id: str = ""
    finding_id: int = 0
    mode: str = ""
    regenerate_message_id: int = 0
    confirm: bool = False


class SessionIn(BaseModel):
    task_id: str = ""
    finding_id: int = 0
    mode: str = ""
    title: str = ""
    confirm: bool = False
    parent_session_id: str = ""


class SessionPatch(BaseModel):
    title: str | None = None
    mode: str | None = None
    confirm: bool = False


class ConfirmIn(BaseModel):
    confirm: bool = False


def _sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


@router.post("")
async def chat(body: ChatRequest, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    result = await runtime.chat_sync(
        message=body.message, session_id=body.session_id, task_id=body.task_id,
        finding_id=body.finding_id, mode=body.mode, confirm=body.confirm,
        regenerate_message_id=body.regenerate_message_id)
    if result.get("status") == "error":
        # 旧同步接口失败语义：抛错给调用方；会话/部分消息已落库，前端可刷新历史。
        raise HTTPException(status_code=502, detail=result.get("error") or "对话生成失败")
    return result


@router.post("/stream")
async def chat_stream(body: ChatRequest, request: Request):
    runtime = await get_chat_runtime(request)
    run = await runtime.start_run(
        message=body.message, session_id=body.session_id, task_id=body.task_id,
        finding_id=body.finding_id, mode=body.mode, confirm=body.confirm,
        regenerate_message_id=body.regenerate_message_id)

    async def gen():
        try:
            async for ev in runtime.iter_events(run):
                if ev.get("event") == "__ping__":
                    yield ": ping\n\n"
                    continue
                yield _sse(str(ev.get("event") or "message"), ev.get("data") or {})
        except asyncio.CancelledError:
            raise
        except Exception as exc:                           # noqa: BLE001
            # 响应头已发出，异常只能作为终态 error 交给前端（若 run 尚未结束）。
            if not run.terminal:
                data = {"run_id": run.run_id, "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                        "retryable": False}
                run.publish("error", data)
                yield _sse("error", data)

    return StreamingResponse(
        gen(), media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        })


@router.get("/sessions")
async def sessions(request: Request, task_id: str = "", finding_id: int | None = None,
                   mode: str = "", limit: int = 50) -> dict:
    runtime = await get_chat_runtime(request)
    items = await runtime.list_sessions(
        task_id=task_id, finding_id=finding_id, mode=mode, limit=limit)
    return {"items": items}


@router.post("/sessions")
async def create_session(body: SessionIn, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    return await runtime.create_session(
        task_id=body.task_id, finding_id=body.finding_id, mode=body.mode,
        title=body.title, confirm=body.confirm, parent_session_id=body.parent_session_id)


@router.get("/sessions/{session_id}")
async def get_session(session_id: str, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    return {"session": await runtime.get_session(session_id)}


@router.patch("/sessions/{session_id}")
async def patch_session(session_id: str, body: SessionPatch, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    session = await runtime.update_session(
        session_id, title=body.title, mode=body.mode, confirm=body.confirm)
    return {"ok": True, "session": session}


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: str, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    return await runtime.delete_session(session_id)


@router.post("/sessions/{session_id}/stop")
async def stop_session(session_id: str, request: Request, run_id: str = "") -> dict:
    runtime = await get_chat_runtime(request)
    return await runtime.stop_session(session_id, run_id=run_id)


@router.get("/sessions/{session_id}/status")
async def session_status(session_id: str, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    return await runtime.status(session_id)


@router.get("/sessions/{session_id}/messages")
async def messages(session_id: str, request: Request, include_superseded: bool = False) -> dict:
    runtime = await get_chat_runtime(request)
    return await runtime.get_messages(session_id, include_superseded=include_superseded)


@router.get("/proposals")
async def proposals(request: Request, session_id: str = "", status: str = "") -> dict:
    runtime = await get_chat_runtime(request)
    items = await runtime.list_proposals(session_id=session_id, status=status)
    return {"items": items}


@router.post("/proposals/{proposal_id}/confirm")
async def confirm_proposal(proposal_id: int, body: ConfirmIn, request: Request) -> dict:
    if not body.confirm:
        raise InvalidRequest("确认写回必须显式传 confirm=true")
    runtime = await get_chat_runtime(request)
    return await runtime.confirm_proposal(proposal_id)


@router.post("/proposals/{proposal_id}/reject")
async def reject_proposal(proposal_id: int, request: Request) -> dict:
    runtime = await get_chat_runtime(request)
    return await runtime.reject_proposal(proposal_id)


__all__ = ["router", "ChatRequest", "SessionIn", "SessionPatch", "ConfirmIn", "_sse"]
