"""TSecBench 评测对接（v0.8）：VPN 体检、拉题、启停容器、提交 flag、整轮编排。

不触碰 agent 决策：这里只是"平台接口 + 编排"，解题仍由 QSight 通用任务图完成。
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel

from qsight.bench.arena import Arena
from qsight.bench.tsecbench import TSecBench, TSecError, preflight_and_summary

router = APIRouter(prefix="/api/tsec", tags=["tsec"])


class SubmitIn(BaseModel):
    code: str
    flag: str


def get_arena(request: Request) -> Arena:
    arena = getattr(request.app.state, "arena", None)
    if arena is None:
        s = request.app.state.settings
        client = TSecBench(getattr(s, "bench_base_url", "") or "", getattr(s, "bench_token", ""))
        arena = Arena(store=request.app.state.store, manager=request.app.state.manager,
                      settings=s, client=client)
        request.app.state.arena = arena
    return arena


@router.get("/status")
async def status(request: Request) -> dict:
    arena = get_arena(request)
    await arena.load_state()
    s = request.app.state.settings
    return {**arena.status(),
            "base_url": getattr(s, "bench_base_url", ""),
            "token_set": bool(getattr(s, "bench_token", ""))}


@router.post("/preflight")
async def preflight(request: Request) -> dict:
    arena = get_arena(request)
    return await preflight_and_summary(arena.client)


@router.get("/challenges")
async def challenges(request: Request) -> dict:
    arena = get_arena(request)
    try:
        items = await arena.client.challenges()
    except TSecError as exc:
        return {"ok": False, "error": str(exc), "code": exc.code}
    return {"ok": True, "items": items, "total": len(items),
            "score_total": sum(int(c.get("total_score") or 0) for c in items),
            "completed": sum(1 for c in items if c.get("is_completed"))}


@router.post("/start")
async def start(request: Request, code: str) -> dict:
    arena = get_arena(request)
    try:
        return {"ok": True, **(await arena.client.start(code))}
    except TSecError as exc:
        return {"ok": False, "code": exc.code, "error": exc.message}


@router.post("/close")
async def close(request: Request, code: str) -> dict:
    return await get_arena(request).free(code)


@router.get("/hint")
async def hint(request: Request, code: str) -> dict:
    arena = get_arena(request)
    try:
        return {"ok": True, **(await arena.client.hint(code))}
    except TSecError as exc:
        return {"ok": False, "code": exc.code, "error": exc.message}


@router.post("/submit")
async def submit(body: SubmitIn, request: Request) -> dict:
    return await get_arena(request).submit_flag(body.code, body.flag)


@router.post("/run")
async def run(request: Request, codes: str = "", max_concurrent: int = 3,
              per_task_timeout_s: int = 0, max_attempts: int = 1,
              auto_close: bool = True, order: str = "score_easy",
              total_budget_s: int = 0,
              web_only: bool | None = None) -> dict:
    arena = get_arena(request)
    wanted = [c.strip() for c in codes.split(",") if c.strip()] if codes else None
    return await arena.run(codes=wanted, max_concurrent=max_concurrent,
                           per_task_timeout_s=per_task_timeout_s,
                           max_attempts=max_attempts, auto_close=auto_close, order=order,
                           total_budget_s=total_budget_s, web_only=web_only)


@router.post("/enqueue")
async def enqueue(request: Request, codes: str = "", order: str = "score_easy",
                  front: bool = False, web_only: bool | None = None) -> dict:
    """比赛跑动中追加题目：空出来的并发名额会被立刻补上。

    `front=true` 插到队首（docs/114 E4）：已经跑过一轮、离结果最近的题最该优先，
    排队尾在预算不足时等于永远轮不到。
    """
    arena = get_arena(request)
    wanted = [c.strip() for c in codes.split(",") if c.strip()] if codes else None
    return await arena.enqueue(wanted, order=order, front=front, web_only=web_only)


@router.post("/stop")
async def stop(request: Request) -> dict:
    return await get_arena(request).stop()


@router.post("/resume")
async def resume(request: Request) -> dict:
    """幂等恢复（docs/339）：恢复被中断的 arena job / 接管当前 running 任务。

    供 keeper 在服务重启后调用：DB 里还有 running 任务时**不要**再调 `/run`
    重新开局，而是走这里 —— 有持久化 job 就重建队列接管，否则只挂 watcher。
    """
    arena = get_arena(request)
    return await arena.resume_job()


@router.post("/adopt")
async def adopt(request: Request) -> dict:
    """只接管当前 running 任务（不重建队列、不新建任务）。"""
    arena = get_arena(request)
    return await arena.adopt_running()


@router.post("/cleanup")
async def cleanup(request: Request, reason: str = "eval_window_end") -> dict:
    """窗口结束统一收口：running → timed_out/interrupted，释放租约/队列/容器。"""
    arena = get_arena(request)
    return await arena.window_end_cleanup(reason=reason or "eval_window_end")
