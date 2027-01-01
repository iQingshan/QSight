"""FastAPI 应用装配。"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from qsight import __version__
from qsight.api.auth import verify
from qsight.api.routes import (agents, approvals, asset_search, assets, autonomy, browser, cases, chat, domain, exploration, files, final_aliases, findings_extra, frontier, intents, knowledge, leases, misc5,
                               tasks_extra, misc, misc2, misc3, misc4, intercept, tools_api, traffic, workspace_api,
    observability, oast, oast_admin, operator, proofs, metrics_api, safety, world,
                               settings as settings_route, system, tasks)
from qsight.config import Settings, get_settings
from qsight.core.terminal import QSightError
from qsight.db.store import Store
from qsight.engine.bus import EventBus
from qsight.engine.manager import Manager

log = logging.getLogger("qsight.api")

AUTH_WHITELIST = {"/api/health", "/api/version", "/api/auth/status", "/api/auth/login"}


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or get_settings()
    os.environ.setdefault("QS_LLM_MAX_CONCURRENCY", str(s.llm_max_concurrency))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        s.ensure_dirs()
        store = Store(s.db_path)
        await store.init()
        # 派单硬规则（docs/161/162）：钩住**所有**建意图的路径（工具 + 规划者直调 store）
        try:
            from qsight.graphs import planner_context as _pc

            async def _intent_gate(task_id: str, summary: str) -> tuple[bool, str]:
                return await _pc.intent_gate(store, task_id, summary)

            store.intent_gate_hook = _intent_gate
        except Exception as exc:                                  # noqa: BLE001
            log.warning("intent_gate 未启用：%s", exc)
        bus = EventBus()
        manager = Manager(store=store, settings=s, bus=bus)
        await manager.init()
        app.state.store, app.state.bus, app.state.manager = store, bus, manager
        app.state.settings = s
        log.info("QSight %s started, db=%s", __version__, s.db_path)
        # 带外回连自检（docs/122 P0-1）：配了地址就确认它真的指向本服务；没配就显式告警。
        # 不告警的代价是实测过的：bctf2026-22 打了 91 次 SSRF、7 次 502，一次 200 都没有，
        # 因为回连地址根本不存在，而模型直到最后都以为是自己载荷写错了。
        from qsight.core import callback as _cb

        _adv = _cb.advice(s)
        if not _adv["usable"]:
            log.warning("带外回连不可用（%s）：SSRF/XXE/盲打只能靠带内证据。候选地址：%s",
                        _adv["reason"], ", ".join(_adv["candidates"]) or "（无）")
        elif str(getattr(s, "oast_provider", "local") or "local") == "local":
            # 本地回连端点就是本进程；lifespan 阶段 uvicorn 还没开始监听，
            # 此时 HTTP 自检必然 ConnectError（之前每次启动都误报失败）。
            # 设置页的 POST /api/oast/test 会在服务启动后做真实自检。
            log.info("带外回连使用本地端点 %s（服务启动后可接收回调；设置页可测试）",
                     _adv["base"])
        else:
            _chk = await _cb.selfcheck(_adv["base"])
            if _chk.get("ok"):
                log.info("带外回连自检通过：%s（%sms）", _chk["url"], _chk["ms"])
            else:
                log.warning("带外回连自检失败：%s -> %s（目标机器可能仍然访问不到）",
                            _chk["url"], _chk.get("error") or _chk.get("status"))
        # 孤儿回收（docs/114 A5 / docs/115）：Job Object 上线后新进程不会变孤儿，
        # 但服务重启前的残留、以及 Job 创建失败回落到 taskkill 的路径仍需要兜底。
        _reap_stop = asyncio.Event()
        from qsight.sandbox.reaper import reaper_loop as _reaper_loop

        _reap_task = asyncio.create_task(
            _reaper_loop(interval=60.0, min_age=120.0, stop=_reap_stop))
        try:
            yield
        finally:
            _reap_stop.set()
            try:
                await asyncio.wait_for(_reap_task, timeout=3)
            except Exception:                     # 含 TimeoutError
                _reap_task.cancel()      # 别让 to_thread 的回收线程泄漏在关闭阶段
            await manager.close()
            await store.close()

    app = FastAPI(title="QSight", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json")

    app.add_middleware(
        CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=True,
        allow_methods=["*"], allow_headers=["*"],
    )
    # 压缩：实测 activity 200 → 18%、graph → 20%、traffic → 12%。
    # 前端"打开页面就顿一下"里，很大一部分是在等这几十上百 KB 明文 JSON。
    app.add_middleware(GZipMiddleware, minimum_size=1024)

    @app.middleware("http")
    async def static_cache(request: Request, call_next):
        """给带 hash 的构建产物加长缓存。

        之前 /_next/static/* 没有 Cache-Control/ETag：每次点页面浏览器都要重新下载
        13 个 JS/CSS（≈120KB），本地也不便宜。文件名带 hash，内容变了 URL 就会变，
        所以可以放心 immutable。
        """
        resp = await call_next(request)
        _path = request.url.path
        if _path.startswith("/_next/static/"):
            resp.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
        elif not _path.startswith("/api/") and not _path.startswith("/_next/"):
            # docs/264：HTML 入口不带 hash；服务端重建后浏览器必须拿新壳（页面 chunk 本身带 hash）
            resp.headers.setdefault("Cache-Control", "no-cache, no-store, must-revalidate")
        return resp

    @app.middleware("http")
    async def auth_middleware(request: Request, call_next):
        if s.require_login and request.url.path.startswith("/api") and request.url.path not in AUTH_WHITELIST:
            header = request.headers.get("authorization", "")
            if not header.lower().startswith("bearer "):
                return JSONResponse({"error": "未登录", "hint": "POST /api/auth/login 获取令牌"},
                                    status_code=401)
            try:
                verify(s, header.split(" ", 1)[1])
            except Exception as e:
                return JSONResponse({"error": f"令牌无效：{e}"}, status_code=401)
        return await call_next(request)

    @app.exception_handler(QSightError)
    async def qsight_error_handler(_: Request, exc: QSightError):
        body = {"error": exc.message}
        if exc.hint:
            body["hint"] = exc.hint
        return JSONResponse(body, status_code=exc.status)

    for r in (system.router, tasks.router, intents.router, approvals.router, oast.router, oast_admin.router,
              assets.router, asset_search.router, settings_route.router, observability.router,
              agents.router, knowledge.router, chat.router, files.router,
              domain.router, exploration.router, tasks_extra.router, misc.router, intercept.router, traffic.router, misc2.router, misc3.router, misc4.router, findings_extra.router, tools_api.router):
        app.include_router(r)
    app.include_router(world.router)
    app.include_router(frontier.router)

    # 安全围栏：状态查询 + 显式 scoped approval（仅操作员可授权）
    app.include_router(safety.router)
    app.include_router(autonomy.router)

    app.include_router(workspace_api.router)

    app.include_router(cases.router)

    app.include_router(misc5.router)

    app.include_router(final_aliases.router)

    app.include_router(proofs.router)

    app.include_router(operator.router)

    app.include_router(browser.router)

    app.include_router(leases.router)

    app.include_router(metrics_api.router)

    web_out = Path(__file__).resolve().parents[2] / "web" / "out"      # Next.js 静态导出
    web_dist = Path(__file__).resolve().parents[2] / "web" / "dist"    # 兼容旧 Vite 构建
    static_dir = web_out if web_out.is_dir() else (web_dist if web_dist.is_dir() else None)
    if static_dir is not None:
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="web")

    return app


app = create_app()
