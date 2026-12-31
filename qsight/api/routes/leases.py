"""任务租约 / 崩溃恢复的观测与运维端点（qsight.core.task_leases）。

跨进程任务租约让 runner 在真正开跑前取得任务所有权，运行中靠心跳续租；
进程崩溃后过期租约由 Manager 的恢复扫描回收、重新入队并从 checkpoint 续跑。
这里把这些状态暴露成只读指标，并提供一个幂等的手动恢复触发入口。
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request

from qsight.core import task_leases
from qsight.core.terminal import InvalidRequest

router = APIRouter(prefix="/api", tags=["leases"])


def _store(request: Request) -> Any:
    return request.app.state.store


def _lease_config(request: Request) -> dict:
    """当前进程生效的租约配置（与 TaskLeaseGuard 实际取值一致）。"""
    settings = getattr(request.app.state, "settings", None)
    try:
        ttl = float(getattr(settings, "lease_ttl_s", 180.0))
    except (TypeError, ValueError):
        ttl = 180.0
    if ttl <= 0:
        ttl = 180.0
    try:
        hb = float(getattr(settings, "lease_heartbeat_s", 0) or 0)
    except (TypeError, ValueError):
        hb = 0.0
    if hb <= 0 or hb >= ttl:
        hb = ttl / 3.0
    mgr = getattr(request.app.state, "manager", None)
    return {
        "enabled": bool(getattr(settings, "lease_enabled", True)),
        "ttl_s": ttl,
        "heartbeat_s": hb,
        "recovery_interval_s": float(getattr(settings, "lease_recovery_interval_s", 30) or 0),
        "owner": str(getattr(mgr, "_lease_owner", "") or ""),
        "recovered_at_startup": int(getattr(mgr, "_lease_recovered_at_startup", 0) or 0),
    }


@router.get("/leases/metrics")
async def lease_metrics(request: Request) -> dict:
    """租约指标：running（存活）/ stale（过期待回收）/ queue（待补位）/ recovered（累计回收）。

    顶层直接给四个数字（方便脚本 `curl | jq .running`），同时保留嵌套
    ``metrics`` 与当前进程的租约配置，前端/看板可按需要取用。
    """
    now = time.time()
    m = await task_leases.metrics(_store(request), now=now)
    return {
        "metrics": m,
        **m,
        "now": now,
        **_lease_config(request),
    }


@router.get("/leases")
async def lease_list(request: Request, state: str | None = None, owner: str | None = None,
                     limit: int = 50) -> dict:
    """租约列表（state 可为 active/running/stale/released/recovered；默认全部）。"""
    lim = max(1, min(int(limit or 50), 500))
    try:
        items = await task_leases.list_leases(
            _store(request), state=state, owner=owner or None, limit=lim)
    except task_leases.LeaseError as exc:
        raise InvalidRequest(str(exc)) from exc
    m = await task_leases.metrics(_store(request))
    return {"items": items, "total": len(items), "metrics": m}


@router.get("/leases/recoveries")
async def lease_recoveries(request: Request, task_id: str | None = None,
                           limit: int = 50) -> dict:
    """崩溃恢复审计（task_lease_recoveries，最新在前）：谁在何时被谁接管。"""
    lim = max(1, min(int(limit or 50), 500))
    items = await task_leases.list_recoveries(
        _store(request), task_id=task_id or None, limit=lim)
    return {"items": items, "total": len(items)}


@router.post("/leases/recover")
async def recover_leases(request: Request) -> dict:
    """手动触发一次租约恢复扫描 + 队列补位（幂等：没有过期租约就什么都不做）。"""
    mgr = getattr(request.app.state, "manager", None)
    if mgr is not None and hasattr(mgr, "recover_leases"):
        out = await mgr.recover_leases()
        return {"ok": True, "recovered": int(out.get("recovered") or 0),
                "resumed": int(out.get("resumed") or 0),
                "items": list(out.get("items") or [])}
    recovered = await task_leases.recover_stale(
        _store(request), requeue=True, reason="api recover")
    return {"ok": True, "recovered": len(recovered), "resumed": 0,
            "items": [str(x.get("task_id") or "") for x in recovered]}


@router.get("/tasks/{task_id}/lease")
async def task_lease(task_id: str, request: Request) -> dict:
    """单个任务的当前租约（含是否处于有效持有窗口）。"""
    lease = await task_leases.get_lease(_store(request), task_id)
    now = time.time()
    held = bool(lease and lease.get("state") == task_leases.LEASE_ACTIVE
                and float(lease.get("expires_at") or 0.0) > now)
    return {"task_id": task_id, "lease": lease, "held": held, "now": now}
