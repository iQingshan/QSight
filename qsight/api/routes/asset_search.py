"""资产搜索引擎 API（docs/370 P0）：FOFA / Hunter / Quake 配置、测试、预览、导入、历史。

契约要点（与前端 asset-ui 对齐）：
* provider 状态/响应只暴露 ``api_key_configured`` / ``email_configured`` 布尔，绝不回显密钥；
* 预览不写任何资产；导入时服务端重新做 ScopePolicy 判定，忽略客户端传入的 in_scope/duplicate；
* 所有范围外条目只计数（``dropped`` / ``out_of_scope``），不自动扩 scope；
* 密钥只写：PUT 里的 ``api_key`` 空串/缺省 = 保持现有；非空写入 Settings（内存）+ ``.env``。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from qsight.core import asset_search as svc
from qsight.core.asset_search import ProviderConfigError
from qsight.core.asset_search_providers import PROVIDER_KINDS

router = APIRouter(prefix="/api", tags=["asset-search"])


class ProviderPatch(BaseModel):
    """局部配置更新；未知字段忽略（前端可回传完整 provider 对象）。"""

    model_config = ConfigDict(extra="ignore")

    enabled: Any = None
    base_url: Any = None
    email: Any = None
    api_key: Any = None
    query_template: Any = None
    raw_query: Any = None
    max_results: Any = None
    page_size: Any = None
    max_pages: Any = None
    timeout_s: Any = None
    rate_limit_s: Any = None
    max_retries: Any = None
    retry_backoff_s: Any = None


class TestRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    kind: str = ""
    query: Any = None


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    providers: Any = None
    raw_query: Any = None
    query_template: Any = None
    max_results: Any = None


class ImportRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    items: Any = None
    preview_id: Any = ""
    run_id: Any = ""


def _http_error(exc: ProviderConfigError) -> HTTPException:
    detail: dict[str, Any] = {"error": exc.message}
    if exc.field:
        detail["field"] = exc.field
    return HTTPException(status_code=exc.status, detail=detail)


@router.get("/asset-search/providers")
async def list_providers(request: Request) -> dict:
    """三家 provider 的启用/配置状态（无密钥、无邮箱原文）。"""
    return await svc.list_providers(request.app.state.store, request.app.state.settings)


@router.put("/asset-search/providers/{kind}")
async def update_provider(kind: str, body: ProviderPatch, request: Request) -> dict:
    """局部更新 provider 配置；``api_key`` 只写（空串/缺省 = 保持现有密钥）。"""
    key = str(kind or "").strip().lower()
    if key not in PROVIDER_KINDS:
        raise HTTPException(status_code=404, detail=f"未知的 provider：{kind}")
    try:
        cfg, meta = await svc.update_provider_config(
            request.app.state.store, request.app.state.settings, key,
            body.model_dump(exclude_unset=True),
        )
    except ProviderConfigError as exc:
        raise _http_error(exc) from None
    return {
        "ok": True,
        "provider": svc.provider_status(cfg, settings=request.app.state.settings),
        "persisted": meta.get("persisted", []),
        "skipped": meta.get("skipped", []),
    }


@router.post("/asset-search/test")
async def test_provider(body: TestRequest, request: Request) -> dict:
    """单 provider 连通性/查询测试；provider 侧错误以 ``ok=false + error`` 返回（HTTP 200）。"""
    try:
        return await svc.test_provider(
            request.app.state.store, request.app.state.settings,
            body.kind, str(body.query or ""),
        )
    except ProviderConfigError as exc:
        raise _http_error(exc) from None


@router.post("/tasks/{task_id}/asset-search/preview")
async def preview_task_assets(task_id: str, request: Request,
                              body: PreviewRequest | None = None) -> dict:
    """执行检索并返回 scope 判定/去重；不写 assets（仅持久化 run 摘要与预览缓存）。"""
    body = body or PreviewRequest()
    try:
        return await svc.preview_assets(
            request.app.state.store, request.app.state.settings, task_id,
            providers=body.providers,
            raw_query=str(body.raw_query or ""),
            query_template=str(body.query_template or ""),
            max_results=body.max_results,
        )
    except ProviderConfigError as exc:
        raise _http_error(exc) from None


@router.post("/tasks/{task_id}/asset-search/import")
async def import_task_assets(task_id: str, request: Request,
                             body: ImportRequest | None = None) -> dict:
    """导入用户选中的条目；服务端重新过 scope（越界只跳过，不写资产）。"""
    body = body or ImportRequest()
    try:
        return await svc.import_assets(
            request.app.state.store, request.app.state.settings, task_id, body.items,
            preview_id=str(body.preview_id or ""), run_id=str(body.run_id or ""),
        )
    except ProviderConfigError as exc:
        raise _http_error(exc) from None


@router.get("/tasks/{task_id}/asset-search/runs")
async def task_asset_search_runs(task_id: str, request: Request, limit: int = 20) -> dict:
    """任务最近的测绘运行摘要（预览 + 导入结果），新→旧，不含密钥。"""
    return await svc.list_runs(request.app.state.store, task_id, limit=limit)
