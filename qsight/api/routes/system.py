"""系统端点：健康检查、版本、统计、鉴权。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from qsight import __version__
from qsight.api.auth import require_user, sign
from qsight.api.schemas import LoginRequest
from qsight.core.terminal import InvalidRequest

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health")
async def health() -> dict:
    return {"ok": True}


@router.get("/version")
async def version() -> dict:
    return {"version": __version__, "edition": "qsight"}


@router.get("/stats")
async def stats(request: Request) -> dict:
    store = request.app.state.store
    mgr = request.app.state.manager
    # tokens 用 llm_records 的真实统计（tasks.token_used 历史数据全是 0）
    used = await store.token_usage()
    return {**(await store.task_stats()), **mgr.status(),
            "tokens": used["tokens"], "tokens_prompt": used["prompt_tokens"],
            "tokens_reply": used["reply_tokens"], "llm_calls": used["llm_calls"]}


@router.get("/stats/throughput")
async def throughput(request: Request, days: int = 7) -> dict:
    """近 N 天的真实吞吐（按天统计新建 / 完成）。"""
    return await request.app.state.store.throughput(days)


@router.get("/auth/status")
async def auth_status(request: Request) -> dict:
    s = request.app.state.settings
    return {"require_login": s.require_login, "provider": "hmac"}


@router.post("/auth/login")
async def login(body: LoginRequest, request: Request) -> dict:
    s = request.app.state.settings
    if not s.admin_password:
        raise InvalidRequest("服务端未配置管理员密码（QS_ADMIN_PASSWORD）")
    if body.password != s.admin_password:
        raise InvalidRequest("密码错误")
    return {"token": sign(s), "expires_in": s.jwt_ttl_s}


@router.get("/me")
async def me(user: dict = Depends(lambda: {"sub": "anonymous"})) -> dict:  # 占位，实际由中间件校验
    return user
