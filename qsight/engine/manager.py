"""任务生命周期管理（v0.2）：创建、启动、暂停、恢复、停止、审批恢复。

不再持有 planner/worker 循环：每个任务只对应一个 `TaskRunner`，内部是一张
LangGraph 任务图 + checkpointer。暂停 = 取消 asyncio task；恢复 = 从 checkpoint 继续。
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from qsight.config import Settings
from qsight.core.terminal import InvalidRequest, NotFound
from qsight.core import terminal_semantics as _tsem
from qsight.core import task_leases
from qsight.engine.bus import EventBus
from qsight.engine.active_tasks import ActiveTaskLimiter
from qsight.engine.lease_guard import default_owner
from qsight.engine.runner import TaskRunner
from qsight.llm.router import resolve_agent_model, resolve_model
from qsight.security.policy import ScopePolicy

log = logging.getLogger("qsight.manager")


class Manager:
    def __init__(self, *, store: Any, settings: Settings, bus: EventBus) -> None:
        self.store = store
        self.settings = settings
        # 让只接收 store 的治理模块（证据快照/记忆/长程 shadow 等）读到同一份
        # 热更新 Settings，而不是回落到启动时的全局 env 缓存。
        with contextlib.suppress(Exception):
            store.settings = settings
        self.bus = bus
        self._runners: dict[str, TaskRunner] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        #: 进程级并发任务闸门（0=不限制）。上限可经 PUT /api/settings 热更新；
        #: 用可动态改限的 ActiveTaskLimiter，而不是创建时固化的 Semaphore。
        self._active_limit = max(0, int(getattr(settings, "max_active_tasks", 0) or 0))
        self._active_limiter: ActiveTaskLimiter = ActiveTaskLimiter(self._active_limit)
        #: 旧属性仅保留给旧测试/外部注入 fallback；新 Manager 不再使用它。
        self._active_sem: asyncio.Semaphore | None = None
        self._checkpointer: AsyncSqliteSaver | None = None
        self._cp_cm: Any = None
        #: 正在跑的对话（session_id -> 是否被要求停止），供 /conversations/{id}/stop 用
        self._chat_stop: dict[str, bool] = {}
        self._chat_active: dict[str, dict] = {}
        #: 每个任务被"自动拉起"过几次（PITFALLS A4）。上限 3 次，防止坏任务无限重启。
        self._restarts: dict[str, int] = {}
        #: 跨进程任务租约 owner：本 Manager 进程唯一（崩溃重启后 pid 可能复用，加随机后缀）。
        self._lease_owner = default_owner("manager")
        #: 启动恢复扫描本次回收的过期租约数（观测用）。
        self._lease_recovered_at_startup = 0
        #: 后台租约恢复/队列补位协程。
        self._lease_task: asyncio.Task | None = None

    # ------------------------------------------------------------------ #
    async def init(self) -> None:
        self.settings.ensure_dirs()
        self._cp_cm = AsyncSqliteSaver.from_conn_string(str(self.settings.checkpoint_path))
        self._checkpointer = await self._cp_cm.__aenter__()
        async def _relay_activity(ev: Any) -> None:
            # SSE 推送优先；随后把 activity 级事件交给 World State 钩子（目标地址迁移 /
            # 重启）。即使任务当前没有 runner，也能让旧状态失效并落盘（docs/337 §3.2）。
            with contextlib.suppress(Exception):
                await self.bus.publish(ev)
            with contextlib.suppress(Exception):
                from qsight.core import world_state_hooks as _ws_hooks

                if isinstance(ev, dict):
                    await _ws_hooks.on_activity(self.store, str(ev.get("task_id") or ""), ev)

        self.store.on_activity = _relay_activity
        await self._seed_agents()
        # docs/339：启动一致性必须在任何租约恢复/续跑**之前**跑 ——
        # 先把窗口结束残留收口、把同题重复 running 收敛成一个，再让租约恢复去续跑。
        # 否则恢复出来的旧任务会和 arena 接管/新开的任务并存。
        await self._startup_consistency()
        # 跨进程租约：先回收上一进程崩溃遗留的过期租约并重新入队，再续跑本进程任务。
        if self._leases_enabled():
            await self._lease_startup_recovery()
        await self._resume_running()
        if self._leases_enabled():
            # 崩溃任务已在 recover_stale 里重新入队；立刻补位（已在跑的会被跳过）。
            with contextlib.suppress(Exception):
                await self._lease_drain_queue()
        self._gc_task = asyncio.create_task(self._checkpoint_gc_loop())
        self._sup_task = asyncio.create_task(self._supervise_loop())
        # docs/257 P0-1：已结束任务（stopped/done）的 finding 周期补齐
        self._drain_task = asyncio.create_task(self._drain_findings_loop())
        # 后台崩溃恢复：过期租约 → 重新入队 → 从 checkpoint 拉起。
        if self._leases_enabled():
            self._lease_task = asyncio.create_task(self._lease_recovery_loop())
        # 全局调度决策层（docs/118 P2）：默认关闭，开了才拉起
        self._cmd_stop: asyncio.Event | None = None
        self._cmd_task: asyncio.Task | None = None
        if bool(getattr(self.settings, "commander_enabled", False)):
            # 注意：这里**不能用 contextlib.suppress 包**（docs/118 review）——
            # 第一版把 import 路径写错了（llm.resolve 而非 llm.router），
            # 被 suppress 吞掉后 commander 永远静默不启用，"开了等于没开"。
            # 初始化失败必须看得见。
            try:
                from qsight.engine.commander import Commander
                from qsight.llm.router import resolve_agent_model

                _cfg = await self.store.get_agent("planner") or {}
                _model, _ = await resolve_agent_model(
                    self.store, self.settings, _cfg, role="planner")
                self._cmd_stop = asyncio.Event()
                _cmd = Commander(store=self.store, settings=self.settings,
                                 manager=self, model=_model)
                self._cmd_task = asyncio.create_task(_cmd.loop(self._cmd_stop))
                log.info("commander 已启用（每 %ss 一轮）", _cmd.interval)
            except Exception as exc:
                log.warning("commander 启用失败：%s: %s", type(exc).__name__, exc)

    async def _supervise_loop(self) -> None:
        """长跑保活：DB 里 `running` 但进程已经没了 → 自动拉起（PITFALLS A4）。

        为什么需要：`runner.start()` 抛异常时 `_run` 的 finally 只把 asyncio.Task
        pop 掉，**DB 状态还是 running** —— 任务就此静默死亡，前端一直显示"运行中"，
        队列也以为槽位被占着。这与 sapper 的 watchdog 规则 5 是同一件事：
        只保证"进程还活着"，不做任何策略判断。

        保守设计（避免误判）：
        * 只处理 DB 里 `status='running'` 的（用户 stop → `stopped`，正常完成 → `done`）；
        * `_tasks` 里有未完成的任务就跳过（包括"卡住但还活着"的情况，不干涉）；
        * 每个任务最多拉起 3 次，超过就放弃并记一条 activity；
        * 连续两轮确认后才动手（刚完成但 DB 还没写完的任务不能误重启）。
        """
        interval = int(getattr(self.settings, "supervise_interval_s", 45) or 0)
        if interval <= 0:
            return
        pending: set[str] = set()          # 上一轮观察到"可疑"的任务
        while True:
            try:
                await asyncio.sleep(interval)
                rows = await self.store.list_tasks(limit=80, status="running")
                suspect: set[str] = set()
                for t in rows:
                    tid = str(t["id"])
                    tk = self._tasks.get(tid)
                    if tk is not None and not tk.done():
                        continue                                  # 还活着
                    if self._restarts.get(tid, 0) >= 3:
                        continue                                  # 放弃
                    suspect.add(tid)
                # 连续两轮都"可疑"才重启（刚完成、DB 尚未落盘的任务会自然从列表消失）
                for tid in suspect & pending:
                    self._restarts[tid] = self._restarts.get(tid, 0) + 1
                    with contextlib.suppress(Exception):
                        await self.store.add_activity(
                            tid, 0, 0, "system", "进程丢失，自动拉起",
                            f"第 {self._restarts[tid]} 次；从 checkpoint 继续，不重新开始",
                            kind="system")
                    with contextlib.suppress(Exception):
                        await self.start(tid)
                pending = suspect
            except asyncio.CancelledError:
                return
            except Exception as exc:
                log.warning("supervise 轮询失败：%s: %s", type(exc).__name__, exc)

    async def _checkpoint_gc_loop(self) -> None:
        """checkpoint 保留策略的后台执行者（docs/81 A2）。

        以前 `/api/gc` 只回一句"后台协程负责"，而根本没有这个协程，
        于是 checkpoint 库无限增长（实测 9 题 1.9 GB）。
        """
        from qsight.db import retention

        interval = int(getattr(self.settings, "checkpoint_gc_interval_s", 1800) or 0)
        if interval <= 0:
            return
        path = self.settings.checkpoint_path
        while True:
            try:
                await asyncio.sleep(interval)
                # 有任务在跑时不做 VACUUM（需要独占锁，会挡住写入）；
                # 空闲时才顺带回收空间，否则空闲页会一直堆着（实测占到 89%）。
                busy = False
                with contextlib.suppress(Exception):
                    row = await self.store._fetchone(
                        "SELECT COUNT(*) c FROM tasks WHERE status IN ('running','queued')")
                    busy = int((row["c"] if row else 0) or 0) > 0
                out = await retention.prune_for(self.store, path, settings=self.settings,
                                                vacuum=not busy)
                if out.get("removed_checkpoints"):
                    log.info("checkpoint GC: 删 %s 条，库 %s MB",
                             out["removed_checkpoints"], out.get("size_mb"))
            except asyncio.CancelledError:
                return
            except Exception as exc:      # 清理失败不能拖垮调度
                log.warning("checkpoint GC 失败：%s: %s", type(exc).__name__, exc)

    async def _seed_agents(self) -> None:
        from qsight.core.agents import DEFAULTS, merged_tool_defaults

        for a in DEFAULTS:
            row = await self.store.get_agent(a.key)
            if row is None:
                await self.store.upsert_agent(
                    key=a.key, name=a.name, role=a.role, prompt=a.prompt, tools=a.tools,
                    llm_profile=a.llm_profile, max_steps=a.max_steps,
                    temperature=a.temperature, enabled=a.enabled,
                )
                continue
            # docs/268 P0-1：老库工具迁移。不能只判断"子集"：历史残留的
            # httpx_probe/nuclei_scan/subfinder_enum 会让条件永远为 false，
            # 新工具（identity/verify/business/evm/...) 就永远加不进去。
            merged = merged_tool_defaults(row.get("tools") or [], a.tools)
            if merged != list(row.get("tools") or []):
                await self.store.upsert_agent(
                    key=row["key"], name=row["name"], role=row["role"], prompt=row["prompt"],
                    tools=merged, llm_profile=row.get("llm_profile", ""),
                    max_steps=row["max_steps"], temperature=row["temperature"],
                    enabled=row["enabled"],
                )

    async def _resume_running(self) -> None:
        """进程重启后，把仍处于 running 的任务从 checkpoint 续跑。

        **僵尸防护（docs/122 P1-7）**：进程被强杀/机器重启时，DB 里会留下一批
        status=running、但实际上早已没人跑的任务。无条件续跑它们的代价实测极大：
        bctf2026-09 的容器已经关了、地址还被回收给了另一道题，它醒来后对着别人的
        容器打了 50 分钟（12.7M tokens / 0 产出）。
        判据用"最后活动时间"而不是 status：真在跑的任务每个工具调用都会留痕，
        `resume_stale_min`（默认 15 分钟）比单次工具超时（10 分钟）还长，
        所以"15 分钟零活动"只可能是进程没了。
        """
        for t in await self.store.list_tasks(limit=200, status="running"):
            tid = str(t["id"])
            if self._leases_enabled() and await self._lease_held_elsewhere(tid):
                # 另一个活进程还持有有效租约：不要抢跑，等它释放或过期后由恢复扫描接管。
                log.info("skip resume %s: lease held by another live worker", tid)
                continue
            try:
                await self._resume_existing_task(t)
            except Exception as e:  # pragma: no cover
                log.warning("resume task %s failed: %s", tid, e)

    async def _startup_consistency(self) -> dict:
        """幂等启动一致性（docs/339）：窗口结束收口 + 同题重复 running 去重。

        这是 manager 与 arena 共用的唯一入口（``qsight.bench.recovery``）：
        * 若持久化的 arena job 已标记窗口结束 → 把遗留 running 统一收口为
          ``timed_out`` / ``interrupted``，释放租约/队列/容器，后续不再续跑；
        * 否则同题只保留一个 running（优先 arena 当前引用的 / 持有活租约的），
          其余标 ``interrupted`` 并释放租约，避免租约恢复再造出第二个 runner。

        失败只告警，不能拦住服务启动；没有 bench 模块时保持原行为。
        """
        try:
            from qsight.bench.recovery import startup_consistency

            report = await startup_consistency(self.store, manager=self)
        except Exception as exc:                       # noqa: BLE001
            log.warning("startup consistency failed: %s: %s", type(exc).__name__, exc)
            return {}
        if report.get("window_ended"):
            log.warning("startup consistency: window ended, closed %s running task(s)",
                        len(report.get("cleaned") or []))
        elif report.get("stopped_duplicates"):
            log.warning("startup consistency: stopped duplicate running task(s): %s",
                        report.get("stopped_duplicates"))
        if report.get("window_ended") or report.get("stopped_duplicates"):
            with contextlib.suppress(Exception):
                await self.store.audit("task.startup_consistency", {
                    "window_ended": bool(report.get("window_ended")),
                    "cleaned": report.get("cleaned") or [],
                    "stopped_duplicates": report.get("stopped_duplicates") or [],
                })
        return report

    async def _task_idle_minutes(self, t: dict) -> float | None:
        """距最后一次活动过去了多少分钟；读不到时间戳时返回 None（按"不算僵尸"处理）。"""
        try:
            last = await self.store._fetchone(
                "SELECT MAX(created_at) m FROM activity WHERE task_id=?", (t["id"],))
            stamp = (last["m"] if last else None) or t.get("updated_at")
            if not stamp:
                return None
            import datetime as _dt

            return (_dt.datetime.now(_dt.timezone.utc)
                    - _dt.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
                    ).total_seconds() / 60
        except Exception as e:                       # pragma: no cover
            log.warning("stale check %s failed: %s", t.get("id"), e)
            return None

    async def _resume_existing_task(self, t: dict) -> bool:
        """把一个 DB 里仍是 running 的任务从 checkpoint 续跑；返回是否已排程。

        包含僵尸防护（docs/122 P1-7）：超过 `resume_stale_min` 分钟零活动就标
        stopped + stale_resume，不浪费 token。租约恢复队列补位也走这里。
        """
        tid = str(t["id"])
        tk = self._tasks.get(tid)
        if tk is not None and not tk.done():
            return False
        # docs/339：同题已经有另一个 running 任务时，绝不再拉起第二个。
        # 这是 lease recovery 与 arena 接管并发时的最后一道闸：旧任务若在队列里
        # 等补位，而 arena 已经接管/新建了当前 running 任务，就直接把旧任务收口。
        try:
            from qsight.bench.recovery import release_task_resources, running_peer_for

            peer = await running_peer_for(self.store, t)
            if peer is not None and str(peer.get("id") or "") != tid:
                await self.store.set_task_status(
                    tid, "interrupted", reason="duplicate_running_task")
                await release_task_resources(self.store, tid,
                                             reason="duplicate_running_task")
                await self.store.add_activity(
                    tid, 0, 0, "system", "跳过重复续跑",
                    "同题已有运行任务 %s（当前 running）；本任务不再拉起，"
                    "租约/队列已释放" % str(peer.get("id") or ""), kind="system")
                await self.store.audit("task.resume_skipped_duplicate", {
                    "task_id": tid, "peer": str(peer.get("id") or "")})
                log.warning("skip duplicate resume %s (peer %s is running)",
                            tid, peer.get("id"))
                return False
        except Exception as exc:                       # noqa: BLE001
            log.warning("duplicate resume check %s failed: %s: %s",
                        tid, type(exc).__name__, exc)
        stale_min = int(getattr(self.settings, "resume_stale_min", 15) or 0)
        if stale_min > 0:
            idle = await self._task_idle_minutes(t)
            if idle is not None and idle > stale_min:
                await self.store.set_task_status(tid, "stopped", reason="stale_resume")
                await self.store.add_activity(
                    tid, 0, 0, "system", "跳过续跑（僵尸任务）",
                    f"状态是 running，但已 {int(idle)} 分钟没有任何活动"
                    f"（> {stale_min} 分钟），判定为进程重启残留；"
                    "需要继续请显式 resume（会重新拿容器/白扔 token）。",
                    kind="system")
                await self.store.audit("task.resume_skipped_stale",
                                       {"task_id": tid, "idle_min": int(idle)})
                return False
        runner = await self._build_runner(t)
        self._runners[tid] = runner
        task = asyncio.create_task(self._guarded(self._resume_existing(runner)))
        runner.attach(task)
        self._tasks[tid] = task
        log.info("resumed task %s from checkpoint", tid)
        return True

    async def _drain_findings_once(self) -> int:
        """docs/257 P0-1：对已结束任务的 finding 做补齐（candidate 复测 / verified-无报告写报告）。"""
        from qsight.core.tools import ToolContext
        from qsight.graphs import finding_pipeline as _fp
        from qsight.security.policy import ScopePolicy

        total = 0
        rows = []
        with contextlib.suppress(Exception):
            rows += await self.store.list_tasks(limit=30, status="stopped")
            rows += await self.store.list_tasks(limit=30, status="done")
        for t in rows:
            tid = str(t["id"])
            with contextlib.suppress(Exception):
                row = await self.store._fetchone(
                    "SELECT COUNT(*) c FROM findings WHERE task_id=? AND ("
                    " COALESCE(verify_state,'')='candidate'"
                    " OR (verify_state='verified' AND COALESCE(report,'')=''))"
                    " AND COALESCE(status,'') <> 'merged'", (tid,))
                if not int((row or {"c": 0})["c"] or 0):
                    continue
                pol = ScopePolicy.parse(t.get("scope") or [],
                                        allow_private=self.settings.allow_private_targets)
                ctx = ToolContext(store=self.store, task_id=tid, policy=pol,
                                  settings=self.settings,
                                  workdir=self.settings.workspace_dir / tid)
                total += await _fp.schedule_pending(ctx, self.store, limit=1)
            if total >= 2:
                break
        return total

    async def _drain_findings_loop(self) -> None:
        while True:
            try:
                with contextlib.suppress(Exception):
                    await self._drain_findings_once()
                await asyncio.sleep(90)
            except asyncio.CancelledError:
                return
            except Exception as exc:                          # noqa: BLE001
                log.warning("finding drain failed: %s: %s", type(exc).__name__, exc)
                await asyncio.sleep(90)

    async def _resume_existing(self, runner: TaskRunner) -> None:
        try:
            await runner.resume()
        except Exception as e:
            log.warning("resume %s failed, fallback to start: %s", runner.task_id, e)
            with contextlib.suppress(Exception):
                await runner.start()          # 没有 checkpoint（从未跑过）→ 正常起跑
                return
            await self.store.set_task_status(runner.task_id, "failed", reason=f"resume: {e}")
        finally:
            self._tasks.pop(runner.task_id, None)

    # ------------------------------------------------------------------ #
    # 跨进程任务租约（qsight.core.task_leases）：崩溃恢复 / 队列补位
    # ------------------------------------------------------------------ #
    def _leases_enabled(self) -> bool:
        return bool(getattr(self.settings, "lease_enabled", True))

    async def _lease_held_elsewhere(self, task_id: str) -> bool:
        """是否由*其他*活着的 worker 持有有效租约（本进程 owner 不算）。"""
        try:
            lease = await task_leases.get_lease(self.store, task_id)
        except Exception:
            return False
        if not lease or str(lease.get("state") or "") != task_leases.LEASE_ACTIVE:
            return False
        if str(lease.get("owner") or "") == self._lease_owner:
            return False
        # Same-host owner PID already gone: the lease is logically stale even
        # inside TTL.  Do not block startup/resume for a dead local worker.
        if task_leases.owner_is_dead_local(lease.get("owner")):
            return False
        return float(lease.get("expires_at") or 0.0) > time.time()

    async def _audit_recovered(self, recovered: list[dict], via: str) -> None:
        for lease in recovered or []:
            tid = str(lease.get("task_id") or "")
            log.warning("stale task lease recovered (%s): task=%s owner=%s attempt=%s",
                        via, tid, lease.get("owner"), lease.get("attempt"))
            with contextlib.suppress(Exception):
                await self.store.audit(
                    "task.lease_recovered",
                    {"task_id": tid, "owner": lease.get("owner"),
                     "attempt": lease.get("attempt"), "via": via})

    async def _lease_startup_recovery(self) -> list[dict]:
        """启动恢复扫描：回收上一进程崩溃遗留的过期租约并重新入队。

        幂等（recover_stale 带 CAS）；失败只告警，不阻塞服务启动。
        """
        try:
            recovered = await task_leases.recover_stale(
                self.store, requeue=True, reason="startup recovery")
        except Exception as exc:                     # 租约扫描失败不能拦住服务启动
            log.warning("lease startup recovery failed: %s: %s", type(exc).__name__, exc)
            return []
        self._lease_recovered_at_startup = len(recovered)
        if recovered:
            await self._audit_recovered(recovered, "startup")
        return recovered

    async def _lease_recover_once(self) -> dict:
        """一轮崩溃恢复：扫描过期租约 → 重新入队 → 补位持久队列里的任务。"""
        recovered: list[dict] = []
        try:
            recovered = await task_leases.recover_stale(
                self.store, requeue=True, reason="periodic recovery")
        except Exception as exc:
            log.warning("lease recovery scan failed: %s: %s", type(exc).__name__, exc)
        if recovered:
            await self._audit_recovered(recovered, "periodic")
        resumed = await self._lease_drain_queue()
        return {"recovered": len(recovered), "resumed": resumed,
                "items": [str(x.get("task_id") or "") for x in recovered]}

    async def recover_leases(self) -> dict:
        """手动触发一次租约恢复 + 队列补位（API / 运维入口）。"""
        return await self._lease_recover_once()

    async def _lease_drain_queue(self, *, limit: int = 20) -> int:
        """把持久队列里仍应运行的崩溃任务从 checkpoint 重新拉起。

        队列只由 ``recover_stale(requeue=True)`` 写入：任务在 DB 里仍是
        ``running`` 才有意义。真正跑起来后 runner 拿到租约时会删掉队列行；
        本方法自己删除的只有「已不再可跑」（终态 / 任务已删）的残留项。
        """
        try:
            items = await task_leases.queue_peek(self.store, limit=limit)
        except Exception as exc:
            log.warning("lease queue peek failed: %s: %s", type(exc).__name__, exc)
            return 0
        resumed = 0
        for item in items:
            tid = str(item.get("task_id") or "")
            if not tid:
                continue
            tk = self._tasks.get(tid)
            if tk is not None and not tk.done():
                continue                     # 本进程已在跑；runner 拿到租约后会清队列行
            try:
                task = await self.store.get_task(tid)
            except Exception:
                await self._lease_queue_drop(tid, "task missing")
                continue
            if str(task.get("status") or "") != "running":
                await self._lease_queue_drop(tid, f"status={task.get('status')}")
                continue
            if await self._lease_held_elsewhere(tid):
                continue                     # 别的活进程持有：等它心跳，或过期后下一轮接管
            try:
                if await self._resume_existing_task(task):
                    resumed += 1
                else:
                    # 可能是僵尸防护把行标成了 stopped：立刻清掉队列残留，别等下一轮。
                    try:
                        fresh = await self.store.get_task(tid)
                    except Exception:
                        fresh = {}
                    if str(fresh.get("status") or "") != "running":
                        await self._lease_queue_drop(tid, f"status={fresh.get('status')}")
            except Exception as exc:
                log.warning("lease queue resume %s failed: %s: %s",
                            tid, type(exc).__name__, exc)
        return resumed

    async def _lease_queue_drop(self, task_id: str, why: str) -> None:
        with contextlib.suppress(Exception):
            await task_leases.queue_remove(self.store, task_id)
        log.info("drop queued lease task %s (%s)", task_id, why)

    async def _lease_recovery_loop(self) -> None:
        """后台崩溃恢复轮询：过期租约 → 重新入队 → 从 checkpoint 续跑。"""
        interval = float(getattr(self.settings, "lease_recovery_interval_s", 30) or 0)
        if interval <= 0:
            return
        while True:
            try:
                await asyncio.sleep(interval)
                await self._lease_recover_once()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                log.warning("lease recovery loop failed: %s: %s", type(exc).__name__, exc)

    async def close(self) -> None:
        # docs/257：服务关闭不判"用户停止" —— 保留 running 状态，下次启动从 checkpoint 续跑
        for tid in list(self._runners):
            rt = self._runners.get(tid)
            with contextlib.suppress(Exception):
                if rt is not None:
                    await rt.stop(preserve_status=True)
            _t = self._tasks.get(tid)
            if _t is not None and not _t.done():
                _t.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await _t
        # 关掉后台协程，别在关闭阶段还在拉起任务
        for _t in (getattr(self, "_sup_task", None), getattr(self, "_gc_task", None),
                   getattr(self, "_cmd_task", None), getattr(self, "_drain_task", None),
                   getattr(self, "_lease_task", None)):
            if _t is not None:
                with contextlib.suppress(Exception):
                    _t.cancel()
        if getattr(self, "_cmd_stop", None) is not None:
            with contextlib.suppress(Exception):
                self._cmd_stop.set()
        if self._cp_cm is not None:
            with contextlib.suppress(Exception):
                await self._cp_cm.__aexit__(None, None, None)
            self._cp_cm = None

    # ------------------------------------------------------------------ #
    async def create_task(self, *, title: str, goal: str, scope: list[str], category: str = "general",
                          max_workers: int | None = None, autostart: bool = True,
                          mode: str = "general", success_criteria: str = "",
                          unique_title: bool = True) -> dict:
        scope = [s.strip() for s in scope if s and s.strip()]
        if not scope:
            raise InvalidRequest("scope 不能为空：必须先声明授权范围（域名/IP/CIDR/URL）")
        policy = ScopePolicy.parse(scope, allow_private=self.settings.allow_private_targets)
        if not (policy.domains or policy.cidrs or policy.urls):  # pragma: no cover
            raise InvalidRequest("scope 解析后为空，请检查格式")
        task = await self.store.create_task(
            title=title or goal[:60], goal=goal, scope=scope, category=category,
            max_workers=max_workers or self.settings.worker_count,
            mode=mode, success_criteria=success_criteria, unique_title=unique_title,
        )
        await self._seed_assets(task["id"], scope)
        from datetime import datetime, timedelta, timezone

        _ttl = int(getattr(self.settings, "task_timeout_s", 0) or 0)
        # task_timeout_s<=0 = 不限时：评测要求"没拿到就继续"，不该被固定时长砍掉
        deadline = ((datetime.now(timezone.utc) + timedelta(seconds=_ttl)).isoformat()
                    if _ttl > 0 else None)
        workspace = str(self.settings.workspace_dir / task["id"])
        await self.store.set_task_budget(
            task["id"], deadline_at=deadline, token_budget=self.settings.task_token_budget,
            workspace=workspace,
        )
        # 创建响应必须反映 set_task_budget 写入后的生效值：旧实现直接返回
        # create_task 时的默认行，导致 POST /api/tasks 响应 token_budget=1,500,000
        # 而 DB 已经是 6,000,000（真实回归 t_1a2cadd17c7）。
        task.update({
            "token_budget": int(self.settings.task_token_budget),
            "deadline_at": deadline,
            "workspace": workspace,
        })
        await self.store.audit("task.create", {"task_id": task["id"], "scope": scope})
        if autostart:
            await self.start(task["id"])
        return task

    async def _seed_assets(self, task_id: str, scope: list[str]) -> None:
        import ipaddress
        from urllib.parse import urlsplit

        seeds: list[dict] = []
        for entry in scope:
            try:
                if entry.startswith(("http://", "https://")):
                    seeds.append({"type": "service", "value": entry, "url": entry,
                                  "meta": {"seed": True, "host": urlsplit(entry).hostname or ""}})
                    continue
                if "/" in entry:
                    ipaddress.ip_network(entry, strict=False)
                    seeds.append({"type": "ip", "value": entry, "meta": {"seed": True, "cidr": True}})
                    continue
                ip = ipaddress.ip_address(entry)
                seeds.append({"type": "ip", "value": entry, "url": f"http://{entry}",
                              "meta": {"seed": True, "host": entry}})
            except ValueError:
                seeds.append({"type": "root_domain", "value": entry, "url": f"http://{entry}",
                              "meta": {"seed": True, "host": entry}})
        if seeds:
            await self.store.insert_assets(task_id, seeds, 0)

    # ------------------------------------------------------------------ #
    async def start(self, task_id: str) -> None:
        if task_id in self._tasks and not self._tasks[task_id].done():
            return
        task = await self.store.get_task(task_id)
        runner = await self._build_runner(task)
        self._runners[task_id] = runner
        t = asyncio.create_task(self._guarded(self._run(runner)))
        runner.attach(t)
        self._tasks[task_id] = t

    async def _build_runner(self, task: dict) -> TaskRunner:
        task_id = task["id"]
        planner_cfg = await self.store.get_agent("planner") or {}
        worker_cfg = await self.store.get_agent("worker") or {}
        goals_cfg = await self.store.get_agent("goals") or {}
        model, meta = await resolve_agent_model(
            self.store, self.settings, planner_cfg, role="planner")
        worker_model, wmeta = await resolve_agent_model(
            self.store, self.settings, worker_cfg, role="worker")
        # docs/344/345：planner/oracle/exploit 等强角色走 strong profile，worker 默认
        # weak profile；两档都没配置时 strong 回落到当前模型（保持旧行为）。
        strong_model, smeta = await resolve_agent_model(
            self.store, self.settings, None, role="oracle_engineer")
        reviewer_model, rmeta = await resolve_agent_model(
            self.store, self.settings, None, role="reviewer")
        # docs/253 C6：利用阶段模型单独解析（仅当 pentest agent 配了 llm_profile；否则跟随 worker）
        _pentest_cfg = await self.store.get_agent("pentest") or {}
        _exploit_model = None
        if str(_pentest_cfg.get("llm_profile") or "").strip():
            with contextlib.suppress(Exception):
                _exploit_model, _ = await resolve_agent_model(
                    self.store, self.settings, _pentest_cfg)
        await self.store.audit("llm.resolve", {"task_id": task_id, **meta, "worker": wmeta,
                                               "strong": smeta, "reviewer": rmeta})
        await self.store.add_activity(
            task_id, 0, 0, "system", "模型已选择",
            f"planner={meta.get('provider')}/{meta.get('model')} "
            f"worker={wmeta.get('provider')}/{wmeta.get('model')} "
            f"strong={smeta.get('provider')}/{smeta.get('model')} "
            f"reviewer={rmeta.get('provider')}/{rmeta.get('model')}", kind="system",
        )
        return TaskRunner(
            task=task, store=self.store, settings=self.settings, model=model,
            checkpointer=self._checkpointer, planner_cfg=planner_cfg, worker_cfg=worker_cfg,
            worker_model=worker_model, strong_model=strong_model, goals_cfg=goals_cfg,
            reviewer_model=reviewer_model, exploit_model=_exploit_model,
            lease_owner=self._lease_owner,
        )

    async def _run(self, runner: TaskRunner) -> None:
        try:
            await runner.start()
        finally:
            self._tasks.pop(runner.task_id, None)

    async def _guarded(self, coro: Any) -> None:
        """Run a task/runner coroutine under the process-wide active-task limit.

        ``max_active_tasks=0`` (default) is a no-op.  When enabled, excess
        shard tasks wait here instead of starting another planner/worker pool;
        cancellation (pause/stop) while queued propagates normally.
        """
        limiter = getattr(self, "_active_limiter", None)
        if limiter is not None:
            acquired = False
            try:
                await limiter.acquire()
                acquired = True
                await coro
            except BaseException:
                if not acquired:
                    # 排队期间被取消：coroutine 还没被 await，主动 close 避免泄漏警告。
                    close = getattr(coro, "close", None)
                    if callable(close):
                        close()
                raise
            finally:
                if acquired:
                    await limiter.release()
            return
        # 旧测试路径：object.__new__(Manager) 后直接注入 _active_sem。
        sem = getattr(self, "_active_sem", None)
        if sem is None:
            await coro
            return
        async with sem:
            await coro

    async def set_max_active_tasks(self, limit: int) -> int:
        """热更新 ``max_active_tasks`` 对应的动态闸门，返回规范化后的新上限。"""
        n = max(0, int(limit or 0))
        self._active_limit = n
        with contextlib.suppress(Exception):
            setattr(self.settings, "max_active_tasks", n)
        limiter = getattr(self, "_active_limiter", None)
        if limiter is not None:
            # 调大/0 唤醒等待者；调小不抢占运行中任务，只限制后续准入。
            await limiter.set_limit(n)
        return n

    async def apply_runtime_settings(self, applied: dict[str, Any] | None = None) -> dict[str, Any]:
        """PUT /api/settings 成功后的热更新钩子。

        目前只有 ``max_active_tasks`` 需要刷新 Manager 内部缓存；其余热更字段由
        读取点直接读共享的 ``Settings`` 实例。``applied`` 省略时按当前 Settings
        重新同步一次上限（供启动后/运维修复使用）。
        """
        keys = set(applied or {})
        if applied is None:
            value = getattr(self.settings, "max_active_tasks", 0)
        elif "max_active_tasks" in keys:
            value = applied["max_active_tasks"]
        else:
            return {"max_active_tasks": self._active_limit}
        await self.set_max_active_tasks(int(value or 0))
        return {"max_active_tasks": self._active_limit}

    def runner(self, task_id: str) -> TaskRunner:
        rt = self._runners.get(task_id)
        if not rt:
            raise NotFound(f"任务 {task_id} 未在运行")
        return rt

    # ------------------------------------------------------------------ #
    async def pause(self, task_id: str) -> None:
        await self.runner(task_id).pause()
        await self.store.audit("task.pause", {"task_id": task_id})

    async def _requeue_operator_paused(self, task_id: str) -> None:
        """重新排队操作者暂停的尝试（仅 operator_pause；主线/状态暂停不复活）。

        必须在 runner 恢复启动之前执行，否则恢复的第一轮看不到这些开放意图。
        恢复本身不因 control-plane 记账失败而中止。
        """
        with contextlib.suppress(Exception):
            task = await self.store.get_task(task_id)
            if not task or str(task.get("status") or "") in {"done", "failed"}:
                return
            from qsight.core import control_plane as _cp_resume

            await _cp_resume.requeue_task_paused(
                self.store, task_id, reason="operator_resume")

    async def resume(self, task_id: str) -> None:
        task = await self.store.get_task(task_id)
        if task["status"] in {"done", "failed"}:
            raise InvalidRequest(f"任务已结束（{task['status']}），不能恢复")
        rt = self._runners.get(task_id)
        if not rt:
            # 租约护栏：别的活 worker 还持有该任务时不要抢跑（等它释放/过期后恢复扫描接管）。
            if self._leases_enabled() and await self._lease_held_elsewhere(task_id):
                raise InvalidRequest("任务正由其他 worker 持有租约运行，请等待其结束或租约过期后再恢复")
            # 先让操作者暂停的尝试重新可派发，再创建/启动 runner。
            await self._requeue_operator_paused(task_id)
            # 进程重启/被停过的任务：从 checkpoint 继续，不要重新开始（否则白烧一遍 token）
            rt = await self._build_runner(task)
            self._runners[task_id] = rt
            await self.store.set_task_status(task_id, "running")
            rt._paused = False
            t = asyncio.create_task(self._guarded(self._resume_existing(rt)))
            rt.attach(t)
            self._tasks[task_id] = t
            await self.store.add_activity(task_id, 0, 0, "system", "从断点续跑",
                                          "复用已有意图/事实，不重新开始", kind="system")
            await self.store.audit("task.resume_from_checkpoint", {"task_id": task_id})
            return
        # 任务 DB scope 可能已被 arena 迁移；复用旧 runner 时绝不能继续用旧 ScopePolicy。
        with contextlib.suppress(Exception):
            await rt.ensure_scope(list(task.get("scope") or []))
        # 复用已有 runner 同样先重新排队，再恢复执行。
        await self._requeue_operator_paused(task_id)
        rt._paused = False
        t = asyncio.create_task(self._guarded(self._resume(rt)))
        rt.attach(t)
        self._tasks[task_id] = t
        await self.store.audit("task.resume", {"task_id": task_id})

    async def rebind_target(self, task_id: str, *, scope: list[str],
                            old_addrs: list[str] | None = None,
                            new_addrs: list[str] | None = None,
                            source: str = "migration") -> dict:
        """容器换号后的统一重绑入口（DB + policy + 迁移映射 + 旧 intent 收口）。"""
        from qsight.core import targets as _tg

        task = await self.store.get_task(task_id)
        old = [str(x) for x in (old_addrs if old_addrs is not None else (task.get("scope") or []))
               if str(x).strip()]
        new = [str(x) for x in (new_addrs or scope or []) if str(x).strip()]
        entries = [str(x) for x in (scope or new or []) if str(x).strip()]
        await self.store.update_task_target(task_id, scope=entries, old_addrs=old, new_addrs=new)
        await _tg.record_move(self.store, task_id, old, new)
        await _tg.set_authority(self.store, task_id, new or entries)
        epoch = await _tg.bump_target_epoch(self.store, task_id, new or entries,
                                            source=source, old=old)
        # 旧 host 的开放意图立刻失效，避免 planner 继续喂死地址
        for old_addr in old:
            with contextlib.suppress(Exception):
                await self.store._exec(
                    "UPDATE exploration_nodes SET state='expired', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
                    " WHERE task_id=? AND kind='intent' AND state IN ('open','running')"
                    " AND (summary LIKE ? OR detail LIKE ?)",
                    (task_id, f"%{old_addr}%", f"%{old_addr}%"))
        with contextlib.suppress(Exception):
            await self.store.record_fact(
                task_id, 0,
                f"目标地址变更为 {', '.join(new or entries) or '（未知）'}（target epoch {epoch.get('epoch')}）",
                f"旧地址：{', '.join(old) or '—'}；旧地址及旧 epoch 的资产/意图已失效。",
                synthetic=True)
            await self.store.add_activity(
                task_id, 0, 0, "system", "目标地址迁移",
                f"epoch={epoch.get('epoch')} source={source} 旧={', '.join(old) or '—'} 新={', '.join(new or entries) or '—'}",
                kind="system")
        rt = self._runners.get(task_id)
        if rt is not None:
            await rt.rebind_target(entries)
        await self.store.audit("task.target_rebind",
                               {"task_id": task_id, "epoch": epoch.get("epoch"),
                                "old": old, "new": new, "source": source})
        return {"ok": True, "epoch": epoch, "scope": entries}

    async def _resume(self, rt: TaskRunner) -> None:
        try:
            await rt.resume()
        finally:
            self._tasks.pop(rt.task_id, None)

    async def stop(self, task_id: str, *, reason: str = "user_stop") -> None:
        rt = self._runners.get(task_id)
        if rt:
            await rt.stop(reason=reason)
        t = self._tasks.get(task_id)
        if t and not t.done():
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        # docs/343/345：needs_replan/recovery 不是终态——即使被暂停/让位，
        # 也只写 paused（可恢复），不写 stopped，更不收口 Goal/意图。
        _recoverable = _tsem.is_recoverable_reason(reason)
        await self.store.set_task_status(
            task_id, "paused" if _recoverable else "stopped", reason=reason)
        with contextlib.suppress(Exception):
            await self.store.refresh_task_tokens(task_id)
        if _recoverable:
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    task_id, 0, 0, "system", "needs_replan：暂停等待恢复（非终态）",
                    f"stop reason={reason!r} 属于恢复/重规划中间态 → 写 paused，"
                    "不写 stopped，不收口 Goal/意图。", kind="system")
            await self.store.audit("task.stop", {"task_id": task_id, "reason": reason,
                                                 "recoverable": True})
            return
        # arena/user stop 等路径不走 runner._settle；这里统一收口 Goal，
        # 否则 stopped 任务的 Objective/Candidate Goal 会一直挂 open/active。
        with contextlib.suppress(Exception):
            from qsight.core import goal_engine as _ge_stop
            await _ge_stop.reconcile_goals(self.store, task_id)
        with contextlib.suppress(Exception):
            from qsight.core import intents as _in_stop
            await _in_stop.expire_terminal_intents(self.store, task_id, f"stopped:{reason}")
        await self.store.audit("task.stop", {"task_id": task_id, "reason": reason})
        # 评估类任务：停止/user_stop/wrapup/预算退出等终态自动出终稿报告。
        # 幂等（runner.stop 已生成则跳过）；不调用模型、不阻塞停止、不改 finding 状态。
        with contextlib.suppress(Exception):
            from qsight.reports.final_report import finalize_assessment_report

            await finalize_assessment_report(
                self.store, task_id, reason=reason,
                workspace_dir=getattr(self.settings, "workspace_dir", None))

    async def retry_task_report(self, task_id: str, *, force: bool = False) -> dict:
        """重试任务终稿（docs/358 P2）：只对已终态任务；pending/模板兜底可重试升级。

        终态由 ``finalize_assessment_report`` 之前先落库；本方法不会把运行中的任务写停，
        也不会因报告失败回滚任务终态。失败状态保存在 ``task.report.<task_id>``。
        """
        from qsight.reports.final_report import retry_task_report

        return await retry_task_report(
            self.store, task_id, force=force,
            workspace_dir=getattr(self.settings, "workspace_dir", None))

    async def task_report_state(self, task_id: str) -> dict:
        """读取任务终稿状态（report_pending / last_error / report_id / report_link）。"""
        from qsight.reports.final_report import get_report_state

        return await get_report_state(self.store, task_id)

    # ------------------------------------------------------------------ #
    async def resolve_approval(self, approval_id: int, decision: dict) -> dict:
        rec = await self.store.get_approval(approval_id)
        if rec["status"] != "pending":
            raise InvalidRequest(f"审批已处理：{rec['status']}")
        payload = {"decision": "allow" if decision.get("decision") == "allow" else "deny",
                   "note": decision.get("note", ""), "decided_by": decision.get("decided_by", "human")}
        await self.store.decide_approval(approval_id, payload)
        await self.store.audit("approval.resolve", {"approval_id": approval_id, "task_id": rec["task_id"],
                                                   "decision": payload})
        rt = self._runners.get(rec["task_id"])
        if not rt:
            return {**rec, "decision": payload, "resumed": False}
        t = asyncio.create_task(self._guarded(self._resume_with(rt, payload)))
        rt.attach(t)
        self._tasks[rec["task_id"]] = t
        return {**rec, "decision": payload, "resumed": True}

    async def _resume_with(self, rt: TaskRunner, decision: dict) -> None:
        try:
            await rt.resume_with(decision)
        finally:
            self._tasks.pop(rt.task_id, None)

    async def delete(self, task_id: str, *, runs_dir: Path | str | None = None) -> None:
        """停止并删除任务相关数据（工作区一并清理）。

        删除前把关键可审计数据（task/findings/activity/llm/tool/proofs、
        quality/telemetry/scorecard）归档到 ``data/bench/runs/<task_id>.json``；
        归档失败**不阻止删除**，但会写 warning 日志与 ``task.delete.archive_failed``
        审计记录。归档在 stop() 之后、DELETE 之前执行，确保抓到的是终态数据。
        """
        import shutil

        with contextlib.suppress(Exception):
            await self.stop(task_id)
        self._runners.pop(task_id, None)
        store = self.store
        await self._archive_before_delete(task_id, runs_dir=runs_dir)
        for sql in (
            "DELETE FROM exploration_anchors WHERE task_id=?",
            "DELETE FROM exploration_edges WHERE task_id=?",
            "DELETE FROM exploration_nodes WHERE task_id=?",
            "DELETE FROM task_assets WHERE task_id=?",
            "DELETE FROM task_scope WHERE task_id=?",
            "DELETE FROM task_constraints WHERE task_id=?",
            "DELETE FROM intelligence WHERE task_id=?",
            "DELETE FROM activity WHERE task_id=?",
            "DELETE FROM findings WHERE task_id=?",
            "DELETE FROM approvals WHERE task_id=?",
            "DELETE FROM chat_sessions WHERE task_id=?",
            "DELETE FROM tasks WHERE id=?",
        ):
            await store._exec(sql, (task_id,))
        with contextlib.suppress(Exception):
            shutil.rmtree(self.settings.workspace_dir / task_id, ignore_errors=True)

    async def _archive_before_delete(self, task_id: str, *,
                                     runs_dir: Path | str | None = None) -> dict:
        """Archive a delete-time snapshot; never raises, logs+audits failure."""
        from qsight.core.run_scorecard import archive_task_snapshot

        target: Path
        if runs_dir is not None:
            target = Path(runs_dir)
        else:
            data_dir = getattr(self.settings, "data_dir", None) or Path("data")
            target = Path(data_dir) / "bench" / "runs"
        try:
            res = await archive_task_snapshot(
                self.store, task_id, runs_dir=target, reason="delete")
        except Exception as exc:  # noqa: BLE001 - archive must never block delete
            res = {"ok": False, "task_id": task_id, "path": "", "error":
                   f"{type(exc).__name__}: {exc}"}
        if res.get("ok"):
            log.info("任务 %s 删除前已归档快照：%s（%s bytes）",
                     task_id, res.get("path"), res.get("bytes"))
            with contextlib.suppress(Exception):
                await self.store.audit("task.delete.archive", {
                    "task_id": task_id, "path": res.get("path"),
                    "bytes": res.get("bytes"), "ok": True})
        else:
            log.warning("任务 %s 删除前归档失败（继续删除）：%s",
                        task_id, res.get("error"))
            with contextlib.suppress(Exception):
                await self.store.audit("task.delete.archive_failed", {
                    "task_id": task_id, "path": res.get("path"),
                    "error": str(res.get("error") or "")[:600], "ok": False})
        # Unified run artifact (manifest + evidence snapshots + report + trace)
        # next to the compact delete snapshot.  Best-effort: artifact failure
        # must never block task deletion; it is logged and audited instead.
        artifact: dict[str, Any] = {"ok": False, "path": ""}
        with contextlib.suppress(Exception):
            from qsight.core import run_artifact as _ra

            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(task_id or "")) or "unknown"
            artifact = await _ra.export_run_artifact(
                self.store, task_id, out_dir=target / f"{safe}.artifact",
                settings=getattr(self, "settings", None), reason="delete")
        if artifact.get("ok"):
            log.info("任务 %s 删除前已导出 run artifact：%s（manifest=%s）",
                     task_id, artifact.get("path"), artifact.get("manifest_digest"))
            with contextlib.suppress(Exception):
                await self.store.audit("task.delete.artifact", {
                    "task_id": task_id, "path": artifact.get("path"),
                    "manifest_digest": artifact.get("manifest_digest"),
                    "ok": True})
        else:
            log.warning("任务 %s 删除前 run artifact 导出失败（继续删除）：%s",
                        task_id, artifact.get("error") or "unknown")
            with contextlib.suppress(Exception):
                await self.store.audit("task.delete.artifact_failed", {
                    "task_id": task_id, "path": artifact.get("path"),
                    "error": str(artifact.get("error") or "")[:600], "ok": False})
        return res

    async def continue_task(self, task_id: str, message: str = "") -> dict:
        """任务结束后继续（追加提示 → 回到 plan）。"""
        task = await self.store.get_task(task_id)
        if task["status"] in {"running", "paused"}:
            raise InvalidRequest("任务仍在运行，请先暂停或等待结束")
        runner = self._runners.get(task_id)
        if runner is None:
            runner = await self._build_runner(task)
            self._runners[task_id] = runner
        t = asyncio.create_task(self._guarded(self._continue(runner, message)))
        runner.attach(t)
        self._tasks[task_id] = t
        await self.store.audit("task.continue", {"task_id": task_id, "message": message})
        return {"ok": True, "task_id": task_id}

    async def _continue(self, runner: TaskRunner, message: str) -> None:
        try:
            await runner.continue_task(message)
        except Exception as e:
            await self.store.set_task_status(runner.task_id, "failed", reason=f"continue: {e}")
        finally:
            self._tasks.pop(runner.task_id, None)

    async def steer(self, task_id: str, intent_id: int, message: str) -> bool:
        """用户纠偏：暂停全部旧意图、关闭旧主线，然后把纠偏交给 planner 重新规划。

        旧的实现只把一段 `plan_note` 塞进当前图状态，既不暂停其他意图，
        也不保证 planner 会读到；而且 UI 在未打开探索图时根本没有 intent_id，
        点击“纠偏”会直接静默返回。现在改为明确的任务级纠偏流程。
        """
        msg = str(message or "").strip()[:1000]
        if not msg:
            return False
        task = await self.store.get_task(task_id)
        if not task:
            return False
        from qsight.core import runtime_hints as _rh

        # 1) 暂停所有未终态意图（open / running / paused），标记 user_steer，
        #    防止旧方向继续被派发或被主线恢复逻辑重新拉起。
        rows = await self.store._fetchall(
            "SELECT id, state, payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='intent' AND state IN ('open','running','paused')", (task_id,))
        paused = 0
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
        for row in rows or []:
            with contextlib.suppress(Exception):
                payload = {}
                with contextlib.suppress(Exception):
                    payload = json.loads(row["payload"] or "{}") or {}
                payload.update({
                    "paused_by": "user_steer",
                    "paused_reason": "user_steer",
                    "paused_at": now,
                    "steer_message": msg[:500],
                })
                await self.store.update_node(
                    int(row["id"]), state="paused", payload=payload,
                    detail="用户纠偏：暂停旧意图，等待按纠偏重新规划")
                paused += 1
        # 2) 关闭旧主线，避免旧 active mainline 的门禁继续暂停新纠偏意图。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_steer

            await _eb_steer.close_mainline(
                self.store, task_id,
                reason=f"user_steer: {msg[:160]}", outcome="replanned")
        # 3) 持久化纠偏（重启后也可见）+ 当轮 runtime hint。
        key = f"task.user_corrections.{task_id}"
        corrections = list(await self.store.get_setting(key, []) or [])
        corrections.append(msg[:1000])
        await self.store.set_setting(key, corrections[-8:])
        _rh.add_hint(task_id, f"用户纠偏：{msg}\n"
                              "（旧意图已全部暂停、旧主线已关闭；请只根据纠偏重新规划，"
                              "不要再派旧方向。）")
        await self.store.add_activity(
            task_id, 0, 0, "system", "用户纠偏：暂停旧意图并重新规划",
            f"暂停 {paused} 条 open/running/paused 意图；旧主线关闭；"
            f"纠偏内容：{msg[:500]}", kind="system")
        await self.store.audit("task.steer", {"task_id": task_id, "intent_id": intent_id,
                                              "message": msg, "paused": paused})
        # 4) 取消当前执行并重新进入规划（无活跃意图时 resume 会从 plan 重新开始）。
        rt = self._runners.get(task_id)
        if rt is not None and str(task.get("status") or "") == "running":
            with contextlib.suppress(Exception):
                await rt.pause()
        if str(task.get("status") or "") in {"done", "failed"}:
            await self.store.set_task_status(task_id, "stopped", reason="user_steer_replan")
        with contextlib.suppress(Exception):
            await self.resume(task_id)
        return True

    # ------------------------------------------------------------------ #
    # 对话 Agent
    # ------------------------------------------------------------------ #
    async def chat(self, *, message: str, session_id: str | None = None,
                   task_id: str = "") -> dict:
        from langchain_core.messages import AIMessage, HumanMessage

        from qsight.core.chat_tools import ChatContext, build_chat_tools
        from qsight.graphs.chat import build_chat_graph, render_chat_system
        from qsight.rag import search as rag_search

        session = await self.store.get_chat_session(session_id) if session_id else None
        if session is None:
            session = await self.store.create_chat_session(title=message[:40] or "新对话",
                                                          task_id=task_id)
        sid = session["id"]
        await self.store.add_chat_message(sid, "user", message)

        cfg = await self.store.get_agent("chat") or {}
        model, meta = await resolve_agent_model(self.store, self.settings, cfg, role="chat")
        tools = build_chat_tools(ChatContext(store=self.store, manager=self,
                                             workspace_root=self.settings.workspace_dir,
                                             task_id=task_id,
                                             data_dir=self.settings.data_dir,
                                             session_id=sid))
        allowed = set(cfg.get("tools") or [])
        if allowed:
            tools = [t for t in tools if t.name in allowed]

        context = ""
        if self.settings.rag_enabled:
            hits = await rag_search(self.store, message, k=self.settings.rag_top_k)
            context = "\n".join(f"- [{h['kind']}] {h['title']}: {h['body'][:200]}" for h in hits)
        from qsight import skills as _skills
        skill_index = _skills.render_index(self.settings.data_dir)
        if skill_index:
            context = (context + "\n\n" + skill_index).strip()

        system = render_chat_system(cfg.get("prompt") or "", task_id=task_id, context=context)
        graph = build_chat_graph(model=model, tools=tools, system=system,
                                 max_turns=self.settings.chat_max_turns,
                                 store=self.store, session_id=sid, task_id=task_id,
                                 should_stop=lambda: bool(self._chat_stop.get(sid)))

        history = await self.store.list_chat_messages(sid, limit=40)
        msgs: list[Any] = []
        for m in history[:-1]:
            msgs.append(HumanMessage(m["content"]) if m["role"] == "user"
                        else AIMessage(m["content"]))
        msgs.append(HumanMessage(message))

        self._chat_stop[sid] = False
        self._chat_active[sid] = {"started_at": time.time(), "task_id": task_id}
        stopped = False
        try:
            out = await graph.ainvoke({"messages": msgs, "task_id": task_id},
                                      {"recursion_limit": 2 * self.settings.chat_max_turns + 4})
        finally:
            stopped = bool(self._chat_stop.pop(sid, False))
            self._chat_active.pop(sid, None)
        replies = [m for m in out.get("messages", []) if isinstance(m, AIMessage)]
        answer = (replies[-1].content if replies else "") or "（没有生成回复）"
        calls: list[dict] = []
        for m in replies:
            for c in (getattr(m, "tool_calls", None) or []):
                calls.append({"tool": c.get("name"), "args": c.get("args")})
        await self.store.add_chat_message(sid, "assistant", str(answer), calls)
        await self.store.audit("chat.message", {"session_id": sid, "task_id": task_id,
                                                "tools": [c["tool"] for c in calls]})
        return {"session_id": sid, "reply": str(answer), "tool_calls": calls,
                "model": meta.get("model"), "task_id": task_id, "stopped": stopped}

    async def stop_chat(self, session_id: str) -> dict:
        """请求停止某会话正在进行的对话（在 agent 回合边界生效，保住已产生的输出）。"""
        active = session_id in self._chat_active
        if active:
            self._chat_stop[session_id] = True
        await self.store.audit("chat.stop", {"session_id": session_id, "active": active})
        return {"ok": True, "active": active, "session_id": session_id}

    def chat_status(self, session_id: str) -> dict:
        info = self._chat_active.get(session_id)
        return {"session_id": session_id, "running": bool(info),
                "stop_requested": bool(self._chat_stop.get(session_id)),
                **(info or {})}

    async def kill_intent(self, task_id: str, intent_id: int) -> bool:
        """v0.2 的意图在 `Send` 分支内，无法单条取消；这里改为标记意图 blocked 并记录。"""
        await self.store.set_intent_state(intent_id, "blocked", "killed_by_user")
        await self.store.audit("intent.kill", {"task_id": task_id, "intent_id": intent_id})
        return True

    def status(self) -> dict:
        return {
            "active": len(self._runners),
            "running": sum(1 for r in self._runners.values() if r.status == "running"),
            "paused": sum(1 for r in self._runners.values() if r.status == "paused"),
            "awaiting_approval": sum(1 for r in self._runners.values() if r.status == "awaiting_approval"),
            "subscribers": self.bus.subscriber_count(),
        }
