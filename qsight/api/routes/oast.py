"""带外回连收集端点（OAST-lite）。

目标（XXE / SSRF / 盲注）如果能访问到 QSight，任何指向到 `/oast/{token}` 的请求
都会被记录下来，worker 用 `oast_check(token)` 读取。

**状态在 `core/oast.py`**（docs/124 §2.6）：这个文件只做 HTTP 翻译，
不持有状态 —— 否则工具层要反向 import 路由层才能读回连。
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from qsight.core import oast as store

router = APIRouter(prefix="/oast", tags=["oast"])

_PIXEL = bytes.fromhex(
    "47494638396101000100800000ffffff00000021f90401000000002c00000000010001000002024401003b")


@router.get("/preflight")
async def preflight(request: Request) -> dict:
    """自检端点（docs/122 P0-1）：确认对外基地址真的指向本服务。

    必须注册在 `/{token}` 之前，否则会被当成一个 token 收走（FastAPI 按注册顺序匹配）。
    返回体带固定标记，`core/callback.selfcheck` 用它区分「本服务」和「碰巧 200 的代理」。
    """
    return {"ok": True, "mark": store.PREFLIGHT_MARK,
            "base": str(request.base_url).rstrip("/")}


@router.api_route("/{token}", methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"])
async def collect(token: str, request: Request) -> Response:  # noqa: D401
    body = ""
    try:
        raw = await request.body()
        body = raw[:2000].decode("utf-8", "replace")
    except Exception:
        pass
    store.record(token, method=request.method, url=str(request.url),
                 ua=request.headers.get("user-agent", ""), body=body)
    return Response(content=_PIXEL, media_type="image/gif")


def hits_of(token: str):
    """兼容旧调用点（`core/tools.py` 已改指向 `core/oast`）。"""
    return store.hits_of(token)
