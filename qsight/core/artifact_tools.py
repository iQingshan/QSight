"""Worker-facing payload artifact builder (Phase 2 wiring)."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from qsight.core import payload_artifacts as _pa


class PayloadBuildArgs(BaseModel):
    kind: str = Field(description="raw/base64/base64url/hex/gzip/json/form/urlencode/multipart")
    data: str = Field(default="", description="原始数据（字符串）")
    params_json: str = Field(default="", description="json/form 或 multipart 参数（JSON 对象）")
    filename: str = Field(default="artifact.bin", description="落盘文件名")


class ContextTailArgs(BaseModel):
    since_seq: int = Field(default=0, description="上次读取的 tail 序号")


async def context_tail(ctx: Any, since_seq: int = 0, **_: Any) -> str:
    from qsight.core import prefix_tail
    pref = await prefix_tail.snapshot(ctx.store, ctx.task_id)
    rows = await prefix_tail.tail(ctx.store, ctx.task_id, since_seq=int(since_seq or 0), limit=20)
    return json.dumps({"prefix_version": pref.get("version"),
                       "prefix_seq": pref.get("seq"), "tail": rows},
                      ensure_ascii=False)[:12000]


async def payload_build(ctx: Any, kind: str = "raw", data: str = "",
                        params_json: str = "", filename: str = "artifact.bin",
                        **_: Any) -> str:
    params: dict[str, Any] = {}
    raw_data: Any = data
    if params_json:
        with contextlib.suppress(Exception):
            obj = json.loads(params_json)
            if isinstance(obj, dict):
                params = obj
                if kind in ("json", "form") and not data:
                    raw_data = obj
    blob = _pa.build(kind, raw_data, **params)
    check = _pa.validate(kind, blob)
    root = Path(str(getattr(ctx, "workdir", "") or f"data/workspaces/{ctx.task_id}")) / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    import hashlib
    h = hashlib.sha1(blob).hexdigest()[:12]
    safe = "".join(ch for ch in str(filename or "artifact.bin") if ch.isalnum() or ch in "._-")[:80] or "artifact.bin"
    path = root / f"{h}_{safe}"
    path.write_bytes(blob)
    with contextlib.suppress(Exception):
        await ctx.store.add_activity(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "worker", "payload artifact",
            f"kind={kind} bytes={len(blob)} path={path}", kind="tool")
    return json.dumps({"ok": True, "kind": kind, "bytes": len(blob), "path": str(path),
                       "sha1": h, "check": check,
                       "note": "artifact built locally; send it explicitly and verify impact"},
                      ensure_ascii=False)


__all__ = ["PayloadBuildArgs", "payload_build", "ContextTailArgs", "context_tail"]
