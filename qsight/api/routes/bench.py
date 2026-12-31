"""比赛/批量评测适配：导入题目 → 批量跑 → 汇总导出（可经 VPN 提交）。

设计成“协议无关”：题目用 JSON 导入，结果用 JSON/Markdown 导出；
若配置了 `QS_BENCH_BASE_URL` / `QS_BENCH_TOKEN`，提交时向
`{base}/{QS_BENCH_SUBMIT_PATH}` POST 结果，适配 TSecBench 这类平台。
"""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from qsight.core.terminal import InvalidRequest

router = APIRouter(prefix="/api/bench", tags=["bench"])


class BenchTask(BaseModel):
    title: str = ""
    goal: str
    scope: list[str] = Field(min_length=1)
    deadline_minutes: int = Field(default=60, ge=1, le=1440)


class BenchImport(BaseModel):
    tasks: list[BenchTask]
    autostart: bool = True


@router.post("/import")
async def import_tasks(body: BenchImport, request: Request) -> dict:
    mgr = request.app.state.manager
    out = []
    for t in body.tasks:
        task = await mgr.create_task(title=t.title or t.goal[:40], goal=t.goal, scope=t.scope,
                                     category="bench", autostart=False)
        from datetime import datetime, timedelta, timezone
        deadline = (datetime.now(timezone.utc) + timedelta(minutes=t.deadline_minutes)).isoformat()
        await request.app.state.store.set_task_budget(
            task["id"], deadline_at=deadline,
            token_budget=request.app.state.settings.task_token_budget,
            workspace=str(request.app.state.settings.workspace_dir / task["id"]),
        )
        if body.autostart:
            await mgr.start(task["id"])
        out.append({"id": task["id"], "title": task["title"], "status": task["status"]})
    return {"items": out}


@router.get("/results")
async def results(request: Request, ids: str = "") -> dict:
    store = request.app.state.store
    wanted = [x for x in ids.split(",") if x.strip()]
    tasks = [await store.get_task(i) for i in wanted] if wanted else await store.list_tasks(limit=100)
    rows = []
    for t in tasks:
        ov = await store.overview(t["id"])
        rows.append({
            "id": t["id"], "status": t["status"], "terminal_reason": t.get("terminal_reason"),
            "rounds": t["rounds"], "tokens": t["token_used"],
            "facts": ov.node_stats.get("facts", 0), "assets": ov.node_stats.get("assets", 0),
            "findings": ov.node_stats.get("findings", 0),
        })
    done = sum(1 for r in rows if r["status"] == "done")
    return {"items": rows, "summary": {"total": len(rows), "done": done,
                                       "tokens": sum(r["tokens"] for r in rows),
                                       "findings": sum(r["findings"] for r in rows)}}


@router.post("/submit/{task_id}")
async def submit(task_id: str, request: Request) -> dict:
    store = request.app.state.store
    s = request.app.state.settings
    from qsight.api.routes.tasks import export_task

    data = await export_task(task_id, request)
    if not s.bench_base_url:
        return {"submitted": False, "reason": "未配置 QS_BENCH_BASE_URL（可先人工提交）", "payload": data}
    url = s.bench_base_url.rstrip("/") + "/" + s.bench_submit_path.lstrip("/")
    headers = {"Authorization": f"Bearer {s.bench_token}"} if s.bench_token else {}
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(url, json={"task_id": task_id, "result": data["json"]}, headers=headers)
        await store.audit("bench.submit", {"task_id": task_id, "status": r.status_code})
        return {"submitted": r.status_code < 400, "status": r.status_code, "url": url,
                "payload": data}
    except Exception as e:
        return {"submitted": False, "reason": f"{type(e).__name__}: {e}", "url": url, "payload": data}


@router.post("/pull")
async def pull(request: Request) -> dict:
    """从比赛平台拉题并入库（需要 QS_BENCH_BASE_URL；字段做归一化）。"""
    from qsight.bench.client import BenchClient

    s = request.app.state.settings
    if not s.bench_base_url:
        return {"ok": False, "reason": "未配置 QS_BENCH_BASE_URL（可改用 /import 手工导入）"}
    client = BenchClient(s.bench_base_url, s.bench_token, submit_path=s.bench_submit_path)
    try:
        tasks = await client.pull_tasks()
    except Exception as e:
        return {"ok": False, "reason": f"{type(e).__name__}: {e}"}
    out = []
    for t in tasks[:50]:
        task = await request.app.state.manager.create_task(
            title=t["title"], goal=t["goal"], scope=t["scope"], category="bench")
        out.append({"id": task["id"], "source_id": t["id"]})
    return {"ok": True, "imported": out}


@router.get("/compare")
async def compare(request: Request, ids: str = "") -> dict:
    """批量对比：每题是否完成、有无漏洞、token 与轮次，给出通过率。"""
    store = request.app.state.store
    wanted = [x for x in ids.split(",") if x.strip()]
    tasks = [await store.get_task(i) for i in wanted] if wanted else await store.list_tasks(limit=100)
    rows = []
    for t in tasks:
        ov = await store.overview(t["id"])
        passed = t["status"] == "done" and ov.node_stats.get("findings", 0) > 0
        rows.append({"id": t["id"], "title": t["title"], "status": t["status"],
                     "passed": passed, "rounds": t["rounds"], "tokens": t["token_used"],
                     "findings": ov.node_stats.get("findings", 0)})
    total = max(1, len(rows))
    return {"items": rows,
            "summary": {"total": len(rows), "passed": sum(1 for r in rows if r["passed"]),
                        "pass_rate": round(sum(1 for r in rows if r["passed"]) / total, 3),
                        "tokens": sum(r["tokens"] for r in rows)}}
