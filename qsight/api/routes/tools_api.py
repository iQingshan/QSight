"""工具目录（对齐 ARTEX /api/tools）。"""

from __future__ import annotations

import contextlib
import re
from pathlib import Path

from fastapi import APIRouter, Request
from pydantic import BaseModel

router = APIRouter(prefix="/api/tools", tags=["tools"])

SRC = ("qsight/core/tools.py", "qsight/core/chat_tools.py")


class ToolPatch(BaseModel):
    description: str | None = None
    enabled: bool | None = None


def _names() -> list[str]:
    out: set[str] = set()
    for f in SRC:
        text = Path(f).read_text(encoding="utf-8")
        out |= set(re.findall(r'_tool\("([a-z_]+)"', text))
    # 工具箱是按 SPECS 循环注册的，源码正则扫不到 —— 直接取注册表
    with contextlib.suppress(Exception):
        from qsight.core import toolkit

        out |= set(toolkit.names())
    return sorted(out)


@router.get("")
async def list_tools(request: Request) -> dict:
    overrides = await request.app.state.store.get_setting("tools.overrides", {})
    items = []
    for name in _names():
        ov = overrides.get(name, {})
        items.append({"key": name, "description": ov.get("description", ""),
                      "enabled": ov.get("enabled", True), "builtin": True})
    return {"items": items, "total": len(items)}


@router.put("/{key}")
async def patch_tool(key: str, body: ToolPatch, request: Request) -> dict:
    store = request.app.state.store
    overrides = await store.get_setting("tools.overrides", {})
    cur = overrides.get(key, {})
    if body.description is not None:
        cur["description"] = body.description
    if body.enabled is not None:
        cur["enabled"] = body.enabled
    overrides[key] = cur
    await store.set_setting("tools.overrides", overrides)
    await store.audit("tool.override", {"key": key, **cur})
    return {"key": key, **cur}


@router.post("/{key}/reset")
async def reset_tool(key: str, request: Request) -> dict:
    store = request.app.state.store
    overrides = await store.get_setting("tools.overrides", {})
    overrides.pop(key, None)
    await store.set_setting("tools.overrides", overrides)
    return {"ok": True}
