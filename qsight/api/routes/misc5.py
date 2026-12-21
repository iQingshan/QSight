"""第五批补充：notify / settings 工具 / system 备份 / agents 删除 / logs stream。

注意：`POST /api/agents` 的**唯一定义**在 `routes/agents.py`
（它带重复 key 校验、llm_profile/max_steps/enabled 等完整字段）。
这里曾有一份更弱的同名实现，因为路由按注册顺序匹配而永远收不到请求 ——
`tests/test_routes_unique.py` 现在会拦这种"两份实现、一份是死代码"的情况。
"""

from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import APIRouter, Request

router = APIRouter(prefix="/api", tags=["misc5"])


@router.get("/notify/meta")
async def notify_meta() -> dict:
    return {"channels": ["email", "feishu", "dingtalk", "wecom", "telegram", "webhook"]}


@router.get("/notify/deliveries")
async def deliveries(request: Request) -> dict:
    return {"items": await request.app.state.store.get_setting("notify.deliveries", [])}


@router.post("/notify/deliveries/{did}/retry")
async def retry_delivery(did: int) -> dict:
    return {"ok": False, "note": "投递重试在 v0.6 提供"}


@router.post("/notify/channels/{cid}/test")
async def test_channel(cid: int) -> dict:
    return {"ok": False, "note": "渠道连通性测试在 v0.6 提供"}


@router.post("/settings/python/detect")
async def detect_python() -> dict:
    import sys

    return {"found": True, "version": sys.version.split()[0], "path": sys.executable}


@router.post("/settings/web-search/test")
async def test_search() -> dict:
    return {"ok": False, "note": "web_search 后端测试在 v0.6 提供"}


@router.post("/settings/proxy-pool/import")
async def import_proxies(body: dict, request: Request) -> dict:
    raw = str(body.get("text", "")).splitlines()
    store = request.app.state.store
    items = await store.get_setting("proxy.pool", [])
    for line in raw[:200]:
        if line.strip():
            items.append({"id": len(items) + 1, "url": line.strip()})
    await store.set_setting("proxy.pool", items)
    return {"ok": True, "count": len(items)}


@router.post("/settings/proxy-pool/test-all")
async def test_all_proxies() -> dict:
    return {"ok": True, "items": [], "note": "批量探测在 v0.6 提供"}


@router.get("/system/backup/status")
async def backup_status(request: Request) -> dict:
    root = request.app.state.settings.data_dir
    size = sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) if root.exists() else 0
    return {"data_dir": str(root), "size_bytes": size,
            "last_backup": await request.app.state.store.get_setting("backup.last", None)}


@router.post("/system/backup/restore")
async def backup_restore() -> dict:
    return {"ok": False, "note": "恢复需重启并由守护脚本换装，v0.6 提供"}


@router.get("/system/backup/export")
async def backup_export(request: Request) -> dict:
    root = request.app.state.settings.data_dir
    return {"ok": False, "note": "在线导出在 v0.6 提供",
            "files": len(list(root.rglob("*"))) if root.exists() else 0}


@router.delete("/agents/{key}")
async def delete_agent(key: str, request: Request) -> dict:
    store = request.app.state.store
    await store._exec("DELETE FROM agents WHERE key=?", (key,))
    await store.audit("agent.delete", {"key": key})
    return {"ok": True}


@router.get("/chat/mentions")
async def chat_mentions() -> dict:
    agents = ["planner", "worker", "chat", "researcher", "reporter", "retester", "judge", "auto"]
    return {"items": [{"key": a, "mention": f"@{a}"} for a in agents]}


@router.get("/logs/stream")
async def logs_stream() -> dict:
    return {"status": "use /api/tasks/{id}/events for SSE"}
