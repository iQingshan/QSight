"""任务运行器（v0.2）：薄封装，把「任务图」跑起来并消费其流。

与 v0.1 的 `TaskRuntime`（自建唤醒/去抖/调度）不同，这里**不含调度逻辑**：

* 启动：`graph.astream(input, config, stream_mode="updates", durability="async")`
* 暂停：取消 asyncio task；状态由 checkpointer 保存，`astream(None, config)` 从断点继续
* 审批：流里出现 `__interrupt__` 即挂起；`astream(Command(resume=...), config)` 恢复
* 收尾：读最终 state 的 `terminal` 落库

业务事实（节点/边/资产/漏洞/活动）由工具与节点直接落库，运行器只做“跑 + 记账 + 可观测”。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from langchain_core.language_models import BaseChatModel
from langgraph.types import Command

from qsight.config import Settings
from qsight.core import handover, model_routing, wake_bus
from qsight.core.adaptive_budget import STOP, WRAPUP, AdaptiveBudget
from qsight.core.tools import ToolContext
from qsight.engine.lease_guard import TaskLeaseGuard, leased_entry
from qsight.graphs.task import build_task_graph
from qsight.graphs.worker import build_worker_subgraph
from qsight.sandbox import build_sandbox
from qsight.security.egress import EgressProxy
from qsight.security.policy import ScopePolicy
from qsight.core import state_keys as _sk
from qsight.core import terminal_semantics as _tsem

log = logging.getLogger("qsight.runner")


def _task_wake(settings: Any, task_id: str) -> Any:
    """构造 ToolContext.wake 回调：只在总线启用时返回可调用对象。

    tools.py 的 ``ctx.woken`` 负责把 fact/asset/finding/intent/goal 写回通知到
    这里；这里只做一次非阻塞的进程内 generation 递增，不读写 DB。
    """
    if not wake_bus.enabled(settings):
        return None
    tid = str(task_id or "")

    def _wake(event: str = "") -> None:
        with contextlib.suppress(Exception):
            wake_bus.notify(tid, str(event or "worker_write"), source="worker")

    return _wake

#: 跨 stop/resume 需要续存的**认知**键（docs/122 P1-7 / docs/127）。
#: 刻意不含任何身份类键（cookies/credentials）—— 那些每次重建才对。
#: `endpoints`/`perception` 是 L1/L2 的台账：重启后如果丢了，模型会以为"我没建模过"，
#: 于是把同一个接口再摸一遍（实测这正是重复打 44 次的成因之一）。
_MEMO_PERSIST = frozenset({"variants", "_net_dead", "_enum_nudged", "_loop_nudged",
                           "tls_notes", "proto_notes", "endpoints", "perception", "repeats",
                           "adaptive_budget"})


#: docs/253 C1：触发"长程利用模式"的意图特征（finding 驱动 / 源码审计 / 取目标物 / 会话 / 授权矩阵）
_EXPLOIT_RE = None


def _is_exploit_intent(summary: str, payload: Any) -> bool:
    """判断某条意图是否进入利用模式（步数 20→40、加独立渗透视角+利用账本）。"""
    global _EXPLOIT_RE
    if _EXPLOIT_RE is None:
        import re as _re
        _EXPLOIT_RE = _re.compile(
            r"取目标物|用漏洞\s*#|证明影响|推进链|升级验证|会话获取|凭据利用|授权矩阵|"
            r"登录剧本|利用|绕过|exploit|payload|rce|ssti|命令执行|读文件|提权|接管|"
            r"拿到会话|读取?\s*flag|继续利用", _re.I)
    if isinstance(payload, dict):
        if payload.get("exploit_mode"):
            return True
        if str(payload.get("technique") or "") in ("exploit", "impact"):
            return True
        if int(payload.get("finding_id") or 0) > 0:
            return True
    return bool(_EXPLOIT_RE.search(str(summary or "")))


def _load_intent_sync(settings: Any, intent_id: int) -> tuple[str, dict]:
    """同步读意图 summary/payload（worker_factory 是同步的）。读不到返回空。"""
    import sqlite3 as _sq
    try:
        db = Path(settings.data_dir) / "qsight.db"
        c = _sq.connect(db, timeout=5)
        row = c.execute("SELECT summary, payload FROM exploration_nodes WHERE id=?",
                        (int(intent_id),)).fetchone()
        c.close()
        if not row:
            return "", {}
        try:
            pl = json.loads(row[1]) if row[1] else {}
        except Exception:
            pl = {}
        return str(row[0] or ""), (pl if isinstance(pl, dict) else {})
    except Exception:
        return "", {}


def _load_agent_sync(settings: Any, key: str) -> dict:
    """同步读 agents 表的一行（pentest 的 prompt/max_steps）。"""
    import sqlite3 as _sq
    try:
        db = Path(settings.data_dir) / "qsight.db"
        c = _sq.connect(db, timeout=5)
        row = c.execute("SELECT prompt, max_steps FROM agents WHERE key=?",
                        (str(key),)).fetchone()
        c.close()
        if not row:
            return {}
        return {"prompt": str(row[0] or ""), "max_steps": int(row[1] or 0)}
    except Exception:
        return {}


def _exploit_prompt(settings: Any) -> str:
    """复用已 seed 的「独立渗透」agent prompt 作为利用阶段视角（去掉冲突措辞）。"""
    p = str((_load_agent_sync(settings, "pentest") or {}).get("prompt") or "")
    if not p:
        try:
            from qsight.core.agents import PENTEST_PROMPT as p  # type: ignore
        except Exception:
            p = ""
    p = p.replace(
        "你同时是自己的规划者和执行者——没有别人给你派活，也没有别人替你把关，所有判断和动手都由你完成。",
        "本条利用意图里你拥有完整的利用判断权：所有判断和动手都由你完成；"
        "意图之外的新线索写进 fact 交给规划者。")
    p = p.replace("用 TodoWrite 记下来（每条一项）", "用 record_fact 记成一条策略事实")
    p = p.replace("更新 TodoWrite", "更新这条事实")
    return p.strip()


def _load_mcp_sync(settings: Any) -> tuple[list[dict], dict[str, list[dict]]]:
    """同步读 MCP 配置与工具缓存（runner 构造是同步的，不能 await）。"""
    import json as _json
    import sqlite3

    try:
        db = Path(settings.data_dir) / "qsight.db"
        c = sqlite3.connect(db, timeout=5)
        row = c.execute("SELECT value FROM settings WHERE key='mcp.servers'").fetchone()
        servers = _json.loads(row[0]) if row and row[0] else []
        cache: dict[str, list[dict]] = {}
        for srv in servers:
            r = c.execute("SELECT value FROM settings WHERE key=?",
                          (f"mcp.tools.{srv.get('id')}",)).fetchone()
            if r and r[0]:
                cache[str(srv.get("id"))] = (_json.loads(r[0]) or {}).get("items") or []
        c.close()
        return servers or [], cache
    except Exception:
        return [], {}


class TaskRunner:
    def __init__(self, *, task: dict, store: Any, settings: Settings, model: BaseChatModel,
                 checkpointer: Any, planner_cfg: dict | None = None,
                 worker_cfg: dict | None = None, worker_model: BaseChatModel | None = None,
                 goals_cfg: dict | None = None,
                 reviewer_model: BaseChatModel | None = None,
                 exploit_model: BaseChatModel | None = None,
                 strong_model: BaseChatModel | None = None,
                 lease_owner: str | None = None) -> None:
        self.task = task
        self.task_id: str = task["id"]
        self.store = store
        self.settings = settings
        self.model = model
        self.worker_model = worker_model or model
        self._exploit_model_explicit = exploit_model is not None
        # docs/253 C6：利用阶段可单独配模型（pentest agent 的 llm_profile），用于 A/B 对照
        self.exploit_model = exploit_model or self.worker_model
        # docs/344/345：强角色（planner/oracle/exploit/critic/verifier）用 strong profile。
        # 未传 strong_model 时回落到 worker（保持旧行为，不影响直接构造 TaskRunner 的调用方）。
        self.strong_model = strong_model or self.exploit_model or self.worker_model
        # 审查者可以换更强的模型（settings.reviewer_llm_model）；没配就跟随主模型
        self.reviewer_model = reviewer_model or model
        self.checkpointer = checkpointer
        self.planner_cfg = planner_cfg or {}
        self.worker_cfg = worker_cfg or {}
        self.goals_cfg = goals_cfg or {}
        self.policy = ScopePolicy.parse(task.get("scope") or [], allow_private=settings.allow_private_targets)
        self._scope_entries = [str(x) for x in (task.get("scope") or []) if str(x).strip()]
        # 隐式授权域（docs/194 P0-B）：题面里出现的域名 = 题目自己给的攻击面。
        # 实测 bctf2026-38 的正解是前端 JS hardcode 的云存储桶域名，被 scope 判越界后
        # 整题卡死 —— 这里在起跑时就把题面文本里的域名学进来（前端产物随后再补）。
        with contextlib.suppress(Exception):
            self.policy.learn_hosts_from_text(
                f"{task.get('goal') or ''}\n{task.get('description') or ''}",
                source="task_goal")
        self.workdir = settings.workspace_dir / self.task_id
        self.workdir.mkdir(parents=True, exist_ok=True)

        self._egress: EgressProxy | None = None
        self._proxy: Any = None
        self._task: asyncio.Task | None = None
        self._paused = False
        self._stopped = False
        self._done = False
        self._interrupted = False
        # 跨进程任务租约（qsight.core.task_leases）：真正开跑前拿所有权并起心跳，
        # 结束/失败/取消时释放；进程崩溃时由 Manager 的恢复扫描重新入队。
        # 入口方法上的 @leased_entry 负责 acquire/release 配对（可重入）。
        self._lease_guard = TaskLeaseGuard(
            store, self.task_id, owner=lease_owner,
            ttl_s=getattr(settings, "lease_ttl_s", 180.0),
            heartbeat_s=getattr(settings, "lease_heartbeat_s", None),
            payload={"title": str(task.get("title") or "")[:120],
                     "mode": str(task.get("mode") or "general")},
            enabled=bool(getattr(settings, "lease_enabled", True)),
        )

        self.sandbox = build_sandbox(settings)
        worker_steps = int(self.worker_cfg.get("max_steps") or settings.max_steps)
        # TSecBench hard 题需要更长的单意图探索；不能把普通题的 7 步上限原样套上去。
        _hard_task = ("tsecbench" in str(task.get("title") or "").lower()
                      and "hard" in str(task.get("goal") or "").lower())
        _hard_min_steps = (int(getattr(settings, "hard_worker_steps", 20) or 20)
                           if _hard_task else 0)
        if _hard_min_steps:
            worker_steps = max(worker_steps, _hard_min_steps)
        # P1-1：把 MCP 服务器与工具缓存带进上下文（工具构建时据此生成 mcp_* 工具）。
        # 构造是同步的，所以直接读 SQLite 一次（不经过 aiosqlite）。
        mcp_servers, mcp_cache = _load_mcp_sync(settings)

        self.ctx = ToolContext(
            store=store, task_id=self.task_id, policy=self.policy, worker="worker", settings=settings,
            wake=_task_wake(settings, self.task_id),
            workdir=self.workdir, tool_timeout_s=settings.tool_timeout_s,
            tool_output_kb=settings.tool_output_kb, bash_enabled=settings.bash_enabled,
            bash_requires_approval=settings.bash_requires_approval,
            max_steps=worker_steps, sandbox=self.sandbox,
            sandbox_memory_mb=settings.sandbox_memory_mb, sandbox_pids=settings.sandbox_pids,
            sandbox_network=settings.sandbox_network,
            mcp_servers=mcp_servers, mcp_tool_cache=mcp_cache,
        )
        # 时间感知（docs/114 E2）：把本任务的 deadline 放进共享 memo，
        # worker 的【执行环境】块会据此算出"剩余 N 分钟"，并在剩余不多时提醒收敛。
        # 没有这一条，模型不知道自己在被切，前 50 分钟全花在扩散上。
        self.ctx.extra.setdefault("task_memo", {})["deadline_at"] = self.task.get("deadline_at")
        self.ctx.extra["task_mode"] = str(task.get("mode") or "general")
        self.ctx.extra["success_criteria"] = str(task.get("success_criteria") or "")
        # P1 自适应成本/收益预算：账本挂在共享 task_memo 上，随 memo 续存/落盘。
        self._adaptive = AdaptiveBudget.from_settings(
            settings, task_id=self.task_id, memo=self.ctx.extra["task_memo"])
        allowed = set(self.worker_cfg.get("tools") or []) or None
        # 每个意图一份独立上下文与子图：并发时不共享 Cookie jar / 计数 / intent_id（docs/81 A1）
        def _worker_factory(intent_id: int) -> Any:
            wctx = self.ctx.derive(intent_id=intent_id, worker="worker")
            if _hard_min_steps:
                wctx.extra["hard_min_steps"] = _hard_min_steps
            _steps = worker_steps
            _role = "worker"
            # docs/253 C1：利用型意图进入长程模式（步数 20→40，独立渗透视角 + 利用账本）
            try:
                _summ, _pl = _load_intent_sync(settings, intent_id)
                if _is_exploit_intent(_summ, _pl):
                    wctx.extra["exploit_mode"] = True
                    wctx.extra["exploit_prompt"] = _exploit_prompt(settings)
                    _steps = max(worker_steps, int(getattr(settings, "exploit_max_steps", 40) or 40))
                # docs/263：专业角色（附加提示/工具 profile；不减少核心工具）
                from qsight.core import roles as _roles

                _role = _roles.infer_role(_summ, _pl)
                if _role and _role != "worker":
                    wctx.extra["role"] = _role
                    _pl_dict = _pl if isinstance(_pl, dict) else {}
                    _variant = str(_pl_dict.get("role_variant")
                                   or _pl_dict.get("prompt_variant") or "")
                    if _variant:
                        wctx.extra["role_variant"] = _variant
                    from qsight.core import role_specialists as _rspec

                    _flags = _rspec.role_flags(_role)
                    if _role == "chain_owner" or _flags.get("exploit_mode"):
                        wctx.extra.setdefault("exploit_mode", True)
                        wctx.extra.setdefault("exploit_prompt", _exploit_prompt(settings))
                        _steps = max(_steps, int(getattr(settings, "exploit_max_steps", 40) or 40))
                    else:
                        _steps = max(_steps, int(_flags.get("min_steps") or 28))
            except Exception:
                pass
            # 角色分层模型路由：oracle/exploit/chain_owner 等强角色用 strong_model，
            # 其余（worker/source_auditor/browser_client/...）默认 worker_model；
            # 仅当 pentest agent 显式配了 llm_profile 时才覆盖利用阶段模型。
            _exploit_mode = bool((wctx.extra or {}).get("exploit_mode"))
            _route_role = _role
            if _exploit_mode and model_routing.tier_for_role(_role) != model_routing.TIER_STRONG:
                _route_role = "exploit_builder"
            if _exploit_mode and self._exploit_model_explicit:
                _wmodel = self.exploit_model
            else:
                _wmodel = model_routing.model_for_role(
                    _route_role, strong_model=self.strong_model,
                    weak_model=self.worker_model, default_model=self.worker_model,
                )
            # Phase 2: evidence-gated escalation.  Cheap worker stays default;
            # only concrete high-signal evidence (stack/binary/WAF/business
            # chain) hands this one intent to the strong model.  No role-wide
            # switch and no global cost blow-up.
            with contextlib.suppress(Exception):
                from qsight.core import model_escalation as _me
                import sqlite3 as _sq

                _ev_txt = str(_summ or "")
                _c = _sq.connect(Path(self.settings.data_dir) / "qsight.db", timeout=2)
                try:
                    _facts = _c.execute(
                        "SELECT substr(summary,1,300) FROM exploration_nodes "
                        "WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 8",
                        (self.task_id,)).fetchall()
                finally:
                    _c.close()
                _ev_txt += "\n" + "\n".join(str(x[0] or "") for x in _facts)
                _esc = _me.recommend(_ev_txt)
                if (_esc.get("escalate") and self.strong_model is not None
                        and _wmodel is not self.strong_model):
                    _wmodel = self.strong_model
                    wctx.extra["model_tier"] = "strong"
                    wctx.extra["escalated_reason"] = ",".join(_esc.get("signals") or [])
            wctx.extra["model_tier"] = (
                "strong" if wctx.extra.get("escalated_reason")
                else model_routing.tier_for_role(_route_role))
            return build_worker_subgraph(
                model=_wmodel, ctx=wctx, max_steps=_steps,
                prompt=str(self.worker_cfg.get("prompt") or ""), allowed_tools=allowed,
            )

        self.worker = _worker_factory(0)
        self.worker_factory = _worker_factory
        self.graph = build_task_graph(
            store=store, settings=settings, model=model, ctx=self.ctx,
            worker_subgraph=self.worker, worker_factory=_worker_factory,
            checkpointer=checkpointer,
            task_id=self.task_id, goal=task["goal"], scope=", ".join(task["scope"]),
            agent_prompt=str(self.planner_cfg.get("prompt") or ""),
            goals_prompt=str(self.goals_cfg.get("prompt") or ""),
            reviewer_model=self.reviewer_model,
        )

    # ------------------------------------------------------------------ #
    async def _load_artifact_grants(self) -> None:
        with contextlib.suppress(Exception):
            from qsight.core import targets as _tg

            self.policy.replace_artifact_grants(
                await _tg.load_artifact_grants(self.store, self.task_id))

    async def rebind_target(self, scope: list[str]) -> None:
        """容器换号时刷新内存里的 ScopePolicy / EgressProxy，而不是只改 DB。

        这是迁移失败的核心：DB 有新 scope，但正在运行的 runner 还拿着旧对象。
        """
        entries = [str(x) for x in (scope or []) if str(x).strip()]
        # **原地** rebind：已经在跑的 worker ctx 持有同一个 policy 引用，不能换对象。
        self.policy.rebind(entries, allow_private=self.settings.allow_private_targets)
        new = self.policy
        with contextlib.suppress(Exception):
            task = await self.store.get_task(self.task_id)
            new.learn_hosts_from_text(
                f"{task.get('goal') or ''}\n{task.get('description') or ''}",
                source="target_rebind")
        await self._load_artifact_grants()
        for g in await self._grants_to_policy():
            new.add_artifact_grant(g)
        if self._egress is not None:
            with contextlib.suppress(Exception):
                await self._egress.stop()
            self._egress = None
        self.ctx.policy = self.policy
        self._scope_entries = entries
        if self.policy.domains or self.policy.cidrs or self.policy.urls:
            self._egress = EgressProxy(self.policy, on_violation=self._on_violation)
            with contextlib.suppress(OSError):
                await self._egress.start()
                self.ctx.egress_url = self._egress.url
        else:
            self.ctx.egress_url = ""
        with contextlib.suppress(Exception):
            from qsight.core import targets as _tg2

            cur = await _tg2.current_target_epoch(self.store, self.task_id)
            if cur:
                self.ctx.extra["target_epoch"] = cur
        # World State 事件化（docs/337 §3.2）：epoch/地址变化/容器重建 -> 旧状态失效并落盘。
        with contextlib.suppress(Exception):
            from qsight.core import world_state_hooks as _ws_hooks

            await _ws_hooks.on_rebind(self.store, self.task_id, entries)

    async def _grants_to_policy(self) -> list[dict]:
        from qsight.core import targets as _tg

        return await _tg.load_artifact_grants(self.store, self.task_id)

    async def ensure_scope(self, scope: list[str]) -> None:
        entries = [str(x) for x in (scope or []) if str(x).strip()]
        if sorted(set(entries)) != sorted(set(self._scope_entries or [])):
            await self.rebind_target(entries)

    # ------------------------------------------------------------------ #
    @property
    def config(self) -> dict:
        return {
            "configurable": {"thread_id": f"task:{self.task_id}"},
            # recursion_limit 是 LangGraph 的**超级步**上限，不是轮数。
            # 之前写的是 `2 * max_rounds + 40`：一改成 max_rounds=0（不限轮），
            # 它就退化成 40，图跑几轮就抛 "Recursion limit of 40 reached"。
            # 现在固定给一个足够大的值，真正的时长由 arena 的单题 90 分钟兜底
            # （到点 manager.stop 会取消 asyncio 任务，不会真的无限跑）。
            "recursion_limit": 100_000,
        }

    @property
    def status(self) -> str:
        if self._done:
            return "done"
        if self._stopped:
            return "stopped"
        if self._interrupted:
            return "awaiting_approval"
        if self._paused:
            return "paused"
        return "running"

    @property
    def lease_status(self) -> dict:
        """Lease state for this runner (owner/holding/attempt/renewals)."""
        return self._lease_guard.snapshot()

    @leased_entry
    async def start(self) -> None:
        task = await self.store.get_task(self.task_id)
        # 先注入上一轮交接：planner 第一次读事实就知道"打到哪、什么别再试"。
        # 这是语义层的续跑，与 checkpoint（状态层）互补。
        with contextlib.suppress(Exception):
            _prev = await handover.inject(self.store, self.task_id)
            if _prev:
                self.task = dict(task or {})
        await self.store.set_task_status(self.task_id, "running")
        await self._restore_memo()
        await self._load_artifact_grants()
        await self.store.add_activity(self.task_id, 0, 0, "system", "任务启动",
                                      f"范围：{', '.join(task['scope'])}", kind="system")
        if self.policy.domains or self.policy.cidrs or self.policy.urls:
            self._egress = EgressProxy(self.policy, on_violation=self._on_violation)
            with contextlib.suppress(OSError):
                await self._egress.start()
                self.ctx.egress_url = self._egress.url
        try:
            from qsight.proxy.runner import ProxyRunner

            self._proxy = ProxyRunner(self.settings, self.store, task_id=self.task_id)
            proxy_url = await self._proxy.start()
            if proxy_url:
                self.ctx.egress_url = proxy_url
                self.ctx.extra["proxy_active"] = True
            await self._consume_with_deadline(self.graph.astream(
                {"task_id": self.task_id, "goal": task["goal"]}, self.config,
                stream_mode="updates", durability="async",
            ))
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            await self.store.set_task_status(self.task_id, "failed", reason="timeout")
            await self.store.add_activity(self.task_id, 0, 0, "system", "任务超时", "到达 deadline", kind="system")
            with contextlib.suppress(Exception):
                from qsight.core import goal_engine as _ge_to
                await _ge_to.reconcile_goals(self.store, self.task_id)
            with contextlib.suppress(Exception):
                from qsight.core import intents as _in_to
                await _in_to.expire_terminal_intents(self.store, self.task_id, "timeout")
            # 评估任务超时也要留下终稿：候选/已确认/证据引用/缺口/修复建议。
            with contextlib.suppress(Exception):
                from qsight.reports.final_report import finalize_assessment_report

                await finalize_assessment_report(
                    self.store, self.task_id, reason="timeout",
                    workspace_dir=getattr(self.settings, "workspace_dir", None))
            self._done = True
        except Exception as e:
            # 上游 500/超时属于基础设施，不应把任务标成不可重试的 failed；
            # 标成 stopped + upstream_error，交给 arena 回队/换时间片续跑。
            _up = False
            with contextlib.suppress(Exception):
                from qsight.llm.records import is_upstream_error as _is_up
                _up = bool(_is_up(e))
            if _up:
                log.warning("task %s upstream model error: %s", self.task_id, e)
                await self.store.set_task_status(
                    self.task_id, "stopped", reason=f"upstream_error: {type(e).__name__}: {str(e)[:160]}")
                await self.store.add_activity(
                    self.task_id, 0, 0, "system", "上游模型错误",
                    f"{type(e).__name__}: {str(e)[:200]}；任务让位，等待回队续跑",
                    kind="system")
                with contextlib.suppress(Exception):
                    from qsight.core import goal_engine as _ge_up
                    await _ge_up.reconcile_goals(self.store, self.task_id)
                with contextlib.suppress(Exception):
                    from qsight.core import intents as _in_up
                    await _in_up.expire_terminal_intents(
                        self.store, self.task_id, f"upstream_error:{type(e).__name__}")
            else:
                log.exception("task %s failed", self.task_id)
                await self.store.set_task_status(self.task_id, "failed", reason=f"{type(e).__name__}: {e}")
                await self.store.add_activity(self.task_id, 0, 0, "system", "任务失败", str(e), kind="system")
                with contextlib.suppress(Exception):
                    from qsight.core import goal_engine as _ge_fail
                    await _ge_fail.reconcile_goals(self.store, self.task_id)
                with contextlib.suppress(Exception):
                    from qsight.core import intents as _in_fail
                    await _in_fail.expire_terminal_intents(
                        self.store, self.task_id, f"failed:{type(e).__name__}")
                # 非基础设施类失败同样是终态：评估任务留下确定性终稿报告。
                with contextlib.suppress(Exception):
                    from qsight.reports.final_report import finalize_assessment_report

                    await finalize_assessment_report(
                        self.store, self.task_id, reason="failed",
                        workspace_dir=getattr(self.settings, "workspace_dir", None))
            self._done = True
        finally:
            # 后台服务统一回收（docs/118 P1-2）：任务结束/失败/被停都要收，
            # 否则它们会活过任务，变成没人管的进程（PITFALLS A4 的反面）。
            await self._close_services()
            if self._egress:
                await self._egress.stop()
                self._egress = None
            if self._proxy is not None:
                await self._proxy.stop()
            await self.ctx.close_client()          # 释放任务级连接池
            await self.sandbox.close()

    async def _close_services(self) -> None:
        """回收这个任务起的所有后台服务（docs/118 P1-2）。"""
        with contextlib.suppress(Exception):
            from qsight.core.services import get_manager

            mgr = get_manager(self.ctx)
            await mgr.close_all()

    async def _reset_checkpoint_recovery_counters(self) -> dict[str, Any]:
        """清掉 checkpoint 里上次收尾/重规划留下的控制位（不动消息/事实/目标）。

        只重置 ``done`` / ``terminal`` / ``needs_replan`` / ``replan_streak``：
        操作者 resume 一个 stopped=unrecoverable 的任务时，旧 checkpoint 里
        ``done=True, terminal=unrecoverable, replan_streak=5`` 会被原样继承，
        首次 0 派发就又立刻落到 unrecoverable。这里只清计数与终态残留，
        报告/目标/事实/发现/证据节点都在 store 里，不受影响。
        """
        out: dict[str, Any] = {"reset": False, "patched": []}
        with contextlib.suppress(Exception):
            snap = await self.graph.aget_state(self.config)
            values = (getattr(snap, "values", None) or {}) if snap else {}
            if not values:
                return out
            patch: dict[str, Any] = {}
            if values.get("done"):
                patch["done"] = False
            if str(values.get("terminal") or ""):
                patch["terminal"] = ""
            if values.get("needs_replan"):
                patch["needs_replan"] = False
            if int(values.get("replan_streak") or 0) != 0:
                patch["replan_streak"] = 0
            if patch:
                await self.graph.aupdate_state(self.config, patch)
                out["reset"] = True
                out["patched"] = sorted(patch)
        return out

    @leased_entry
    async def resume(self) -> None:
        """暂停后继续（从最后一个 checkpoint）。

        关键分支：**没有 checkpoint 时必须从头跑**。实测 b-01：任务被判
        goals_unmet 结束后 checkpoint 已被清掉，`astream(None)` 直接返回空流 →
        `_consume` 收到 0 个事件 → 立刻 finalize → 又是 goals_unmet，
        "续跑"变成 2 秒空转（容器开了 8 秒就关）。这里先探测 checkpoint。

        操作者 resume 一个 stopped=unrecoverable 的任务时，还会自动：
        重置 mainline 的耗尽/恢复计数（必要时归档旧线开新线）并把 checkpoint 里
        残留的 done/terminal/needs_replan/replan_streak 清掉，无需手工改 DB。
        """
        self._paused = False
        self._done = False
        self._stopped = False
        self._interrupted = False
        await self.store.set_task_status(self.task_id, "running")
        await self._restore_memo()
        await self._load_artifact_grants()
        # 先探测 checkpoint 的终态（在重置计数之前）：done/terminal 残留 → 需从头续跑。
        has_ckpt = False
        stuck = False
        with contextlib.suppress(Exception):
            snap = await self.graph.aget_state(self.config)
            _vals = (getattr(snap, "values", None) or {}) if snap else {}
            has_ckpt = bool(_vals) or bool(getattr(snap, "next", None))
            # 断点里 done/terminal 已置位 = 图已走到 END。此时 astream(None) 会
            # 立刻结束（b-01 实测：续跑 0 秒又 goals_unmet，容器开了 8 秒就关）。
            stuck = bool(_vals.get("done")) or bool(str(_vals.get("terminal") or ""))
        # 操作者恢复：自动重置主线状态 + 恢复计数（unrecoverable / 耗尽主线不再死锁）。
        with contextlib.suppress(Exception):
            from qsight.core import replan_recovery as _rr_resume

            _resume_rec = await _rr_resume.recover_operator_resume(
                self.store, self.task_id, settings=self.settings,
                reason="operator_resume")
            if isinstance(_resume_rec, dict) and (
                    _resume_rec.get("recovered") or _resume_rec.get("counters_reset")):
                await self.store.add_activity(
                    self.task_id, 0, 0, "system", "操作者 resume：自动恢复主线/计数",
                    f"mainline={_resume_rec.get('mainline_action') or '—'}"
                    f" {_resume_rec.get('old_mainline_id') or '—'}→"
                    f"{_resume_rec.get('mainline_id') or '—'}；"
                    f"重置：{', '.join(_resume_rec.get('counters_reset') or []) or '—'}；"
                    "report/goal/findings 保留。", kind="system")
        # 操作者恢复/继续：清掉上一轮的 adaptive STOP 决策，否则 adaptive_stop_action=stop
        # 时下一次 plan 会立刻再次以 budget_exhausted 收尾（恢复变成空转）。
        with contextlib.suppress(Exception):
            self._reset_adaptive_for_operator()
        # 清掉 checkpoint 里旧的终态/重规划计数，避免续跑即 unrecoverable。
        await self._reset_checkpoint_recovery_counters()
        # 恢复屏障：外部 stop 可能收口了 Goal / expired 了意图；
        # 恢复时先重新激活 Goal，若没有任何活跃意图必须重新进入 plan，
        # 避免出现“running 但 0 intent/0 active goal”的僵尸任务（08 的教训）。
        _active_intents = 0
        with contextlib.suppress(Exception):
            from qsight.core import goal_engine as _ge_resume

            await _ge_resume._reactivate_task_goals(self.store, self.task_id)
            await _ge_resume.ensure_chain_goals(self.store, self.task_id)
        with contextlib.suppress(Exception):
            _row = await self.store._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                " AND kind='intent' AND state IN ('open','running')", (self.task_id,))
            _active_intents = int((_row or {"c": 0})["c"] or 0)
        if _active_intents == 0:
            await self.store.add_activity(
                self.task_id, 0, 0, "system", "恢复屏障：无活跃意图，重新规划",
                "检测到 running 但没有 open/running intent（通常来自外部 stop 后恢复）；"
                "保留已有 Goal/发现，重新进入 plan，不丢进度。", kind="system")
            await self.start()
            return
        if (not has_ckpt) or stuck:
            await self.store.add_activity(
                self.task_id, 0, 0, "system", "无可用断点/已终结，从头续跑",
                "复用库里的意图/事实作为上下文，图从 intake 重放", kind="system")
            await self.start()
            return
        await self._consume(self.graph.astream(None, self.config, stream_mode="updates",
                                               durability="async"))

    async def _consume_with_deadline(self, stream: Any) -> None:
        deadline = self.task.get("deadline_at")
        if not deadline:
            await self._consume(stream)
            return
        from datetime import datetime, timezone

        try:
            dt = datetime.fromisoformat(str(deadline))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            remaining = (dt - datetime.now(timezone.utc)).total_seconds()
        except ValueError:
            remaining = None
        if remaining is None:
            await self._consume(stream)
            return
        if remaining <= 0:
            await stream.aclose()  # type: ignore[attr-defined]
            raise asyncio.TimeoutError
        await asyncio.wait_for(self._consume(stream), timeout=remaining)
        remaining = (dt - datetime.now(timezone.utc)).total_seconds()
        if remaining <= 0:
            raise asyncio.TimeoutError

    @leased_entry
    async def resume_with(self, decision: dict) -> None:
        """审批决策恢复：`Command(resume=...)`。"""
        self._interrupted = False
        await self.store.set_task_status(self.task_id, "running")
        await self._consume(self.graph.astream(Command(resume=decision), self.config,
                                               stream_mode="updates", durability="async"))

    async def _consume(self, stream: Any) -> None:
        try:
            await self._consume_inner(stream)
        finally:
            with contextlib.suppress(Exception):
                await handover.write(self.store, self.task_id,
                                     reason=f"consume 结束({self.status if hasattr(self, 'status') else ''})")

    async def _consume_inner(self, stream: Any) -> None:
        async for updates in stream:
            if not isinstance(updates, dict):
                continue
            if "__interrupt__" in updates:
                await self._on_interrupt(updates["__interrupt__"])
                return
            for node, payload in updates.items():
                await self._on_update(node, payload)
        await self._settle()

    async def _on_interrupt(self, interrupts: Any) -> None:
        self._interrupted = True
        values = []
        for it in interrupts or []:
            values.append(getattr(it, "value", it))
        await self.store.set_task_status(self.task_id, "running")
        await self.store.add_activity(self.task_id, 0, 0, "system", "等待人工审批",
                                      str(values)[:800], kind="approval")
        await self.store.audit("task.interrupt", {"task_id": self.task_id, "interrupts": str(values)[:2000]})

    async def _on_update(self, node: str, payload: Any) -> None:
        if node == "work" and isinstance(payload, dict):
            for r in payload.get("results") or []:
                await self.store.add_activity(
                    self.task_id, int(r.get("intent_id", 0)), 0, "worker", "worker 回传",
                    f"{r.get('terminal')} 事实{r.get('facts', 0)} 资产{r.get('assets', 0)} "
                    f"漏洞{r.get('findings', 0)} 步数{r.get('steps', 0)}", kind="intent",
                )
        with contextlib.suppress(Exception):
            await self._observe_adaptive(node, payload)
        # World State 事件化（docs/337 §3.2）：每个图更新都对齐目标世代 / host_health /
        # TTL，并把事件后的活状态落盘，供下一轮 planner 的 render_context 直接读到。
        with contextlib.suppress(Exception):
            from qsight.core import world_state_hooks as _ws_hooks

            await _ws_hooks.on_graph_update(self.store, self.task_id, node, payload)

    async def _observe_adaptive(self, node: str, payload: Any) -> None:
        """P1 自适应预算钩子：把图更新里的轮次/token/正向产出记进任务账本。

        成本来自 plan 回传的 round 与 llm_records 汇总；收益来自 worker results
        （facts/findings，可选 verified/impact）。决策变化时写活动；每个 plan 轮
        都持久化 adaptive 快照并刷新 tasks.updated_at（facts 只记分、不再清零停滞）。
        """
        ab = getattr(self, "_adaptive", None)
        if ab is None or not isinstance(payload, dict):
            return
        if node == "plan":
            if payload.get("round") is not None:
                ab.record_round(int(payload["round"]))
            with contextlib.suppress(Exception):
                row = await self.store._fetchone(
                    "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)"
                    "+COALESCE(completion_tokens,0)),0) t FROM llm_records WHERE task_id=?",
                    (self.task_id,))
                if row:
                    ab.sync_tokens(int((row["t"] if isinstance(row, dict) else row[0]) or 0))
        elif node == "work":
            for r in payload.get("results") or []:
                if not isinstance(r, dict):
                    continue
                iid = int(r.get("intent_id") or 0)
                for kind, field in (("fact", "facts"), ("finding", "findings"),
                                    ("verified", "verified"), ("impact", "impact")):
                    try:
                        n = int(r.get(field) or 0)
                    except (TypeError, ValueError):
                        n = 0
                    if n > 0:
                        ab.record_gain(kind, count=n,
                                       dedupe_key=f"work:{iid}:{kind}" if iid else None)
        before = str(ab.state.get("decision") or "")
        decision = ab.evaluate()
        memo = self.ctx.extra.setdefault("task_memo", {})
        memo["adaptive_budget"] = ab.state
        if decision in (WRAPUP, STOP):
            memo["converge"] = True
        _changed = decision != before
        if _changed:
            await self.store.add_activity(
                self.task_id, 0, 0, "system", "自适应预算",
                f"决策={decision}（{ab.state.get('reason')}）"
                f" tokens={ab.tokens_used}/{ab.token_budget}"
                f" rounds={ab.rounds} stagnation={ab.stagnation_rounds}",
                kind="system")
        # 每个规划轮都持久化一次：快照不再只靠“决策变化/自然收尾”才落盘
        # （2027-01-01 实测长任务 settings 停在 rounds=24/tokens=40.8M，而实际已 41 轮/48.9M）。
        # work 阶段只在本轮决策变化时落盘，避免每个 worker 回传都写一次 settings。
        if node == "plan" or _changed:
            await ab.persist(self.store, memo)
        if node == "plan":
            # tasks.updated_at 随规划轮刷新；列表页/值守才能看出任务仍在推进。
            with contextlib.suppress(Exception):
                await self.store._exec(
                    "UPDATE tasks SET updated_at=? WHERE id=?",
                    (datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     self.task_id))

    async def _settle(self) -> None:
        state = await self.graph.aget_state(self.config)
        values = state.values if state else {}
        terminal = str(values.get("terminal") or "")
        # docs/343 P0-2 / docs/345 §5：只有允许的终态原因才能落 tasks 终态。
        # needs_replan / recovery / planner_no_action / 空 terminal 的 done 残留
        # 都不是终态——不能把"本轮没派出去"写成 stopped/goals_unmet。
        if _tsem.is_recoverable_reason(terminal):
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    self.task_id, 0, 0, "system", "needs_replan（非终态）",
                    f"terminal={terminal!r} 是恢复/重规划原因，不写 tasks 终态；"
                    "保留 checkpoint 等待续跑/重试。", kind="system")
            return
        if not (values.get("done") or _tsem.is_allowed_terminal_reason(terminal)):
            # done 残留但没有允许终态原因（旧 checkpoint / 零派发误写）→ 不收尾。
            return
        if not _tsem.is_allowed_terminal_reason(terminal):
            # done=True 但 terminal 为空/未知：同样不能凭 done 落终态。
            return
        if values.get("done") or terminal:
            self._done = True
            with contextlib.suppress(Exception):
                await self._save_memo()      # P1 自适应预算/认知账本自然收尾也落盘
            # goals_unmet 语义 = "这轮跑完但没解出"，不是程序崩溃。
            # 标 failed 会让人以为是 bug，也丢掉"可重跑"的语义；统一成 stopped + reason，
            # 由 guard 按平台 is_completed 决定是否重跑。
            status = _tsem.terminal_status(terminal)
            await self.store.set_task_status(self.task_id, status, reason=terminal or "completed")
            with contextlib.suppress(Exception):
                await self.store.refresh_task_tokens(self.task_id)
            if values.get("round"):
                await self.store.bump_task_round(self.task_id, int(values["round"]))
            # 评估类任务：正常收尾（goals_proven / goals_unmet / budget_exhausted / wrapup
            # 收敛等）自动生成终稿报告；在 _learn/reflect 等可选步骤之前完成，收尾更及时。
            with contextlib.suppress(Exception):
                from qsight.reports.final_report import finalize_assessment_report

                await finalize_assessment_report(
                    self.store, self.task_id, reason=terminal or status,
                    workspace_dir=getattr(self.settings, "workspace_dir", None))
            await self._learn()
            await self._learn_episodes()
            await self._learn_cases()
            # docs/257 P0-1：任务终态做一次 finding final drain（不让停下的题留下未验证发现）
            with contextlib.suppress(Exception):
                from qsight.graphs import finding_pipeline as _fp
                await _fp.schedule_pending(self.ctx, self.store)
            # docs/265：任务完成自动收口持久 Goal（不把已完成目标一直挂在看板）
            with contextlib.suppress(Exception):
                from qsight.core import goal_engine as _ge_fin
                await _ge_fin.reconcile_goals(self.store, self.task_id)
            with contextlib.suppress(Exception):
                from qsight.core import intents as _in_fin
                await _in_fin.expire_terminal_intents(
                    self.store, self.task_id, f"terminal:{status}:{terminal}")
            # 事后复盘：用运行日志产出能力改进建议（异步，不阻塞收尾）
            with contextlib.suppress(Exception):
                import asyncio as _asyncio

                from qsight.insights.reflect import reflect_task as _reflect

                _asyncio.create_task(_reflect(self.store, self.model, self.task_id))
            # 2027 frontier：可选自动导出脱敏 run artifact（默认关；手动 API/CLI 始终可用）。
            with contextlib.suppress(Exception):
                if bool(getattr(self.settings, "run_artifact_auto", False)):
                    from qsight.core.run_artifact import export_run_artifact

                    await export_run_artifact(
                        self.store, self.task_id, public=True, include_evidence=False,
                        settings=self.settings, reason="auto")
            with contextlib.suppress(Exception):
                wake_bus.clear(self.task_id)
            return
        self._paused = True

    async def _learn_cases(self) -> None:
        """把独立复核通过的发现蒸馏成可复用案例（跨任务召回）。

        与 playbook（题族打法）、episode（成功动作序列）互补：
        案例记的是「这类漏洞在这个指纹下的具体证据形态与复现路径」。
        """
        try:
            from qsight.rag import ingest

            rows = await self.store._fetchall(
                "SELECT id, title, severity, evidence FROM findings"
                " WHERE task_id=? AND verify_state='verified'"
                " AND COALESCE(status,'') <> 'merged' LIMIT 5", (self.task_id,))
            if not rows:
                return
            facts = await self.store._fetchall(
                "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                " ORDER BY id DESC LIMIT 10", (self.task_id,))
            fingerprint = " / ".join(str(f["summary"])[:40] for f in facts[:3])
            for r in rows:
                await ingest(
                    self.store,
                    title=f"案例｜{str(r['title'])[:50]}",
                    body=("## 指纹线索\n" + fingerprint +
                          f"\n\n## 漏洞\n{str(r['title'])[:200]}（{r['severity']}）" +
                          f"\n\n## 证据形态\n{str(r['evidence'])[:1200]}"),
                    kind="case", tags=["case", str(r["severity"])], task_id=self.task_id)
        except Exception:
            pass

    async def _learn_episodes(self) -> None:
        """情景记忆：把出过货的动作序列写进经验库（kind='episode'）。"""
        try:
            from qsight.rag import ingest

            eps = await self.store.successful_episodes(self.task_id, limit=3)
            task = await self.store.get_task(self.task_id)
            goal = str(task.get("goal") or "")[:200]
            for e in eps:
                await ingest(
                    self.store,
                    title=f"动作序列｜{e['summary'][:40]}",
                    body=("## 目标\n" + goal + "\n\n## 意图\n" + e["summary"] +
                          f"\n\n## 动作序列\n{e['tool_sequence']}" +
                          f"\n\n## 产出\n事实 {e['facts']} 条 / 漏洞 {e['findings']} 条"),
                    kind="episode", tags=["episode"], task_id=self.task_id)
        except Exception:
            pass

    async def _learn(self) -> None:
        """任务结束沉淀经验（RAG）；先过闸门，避免把流水账写进知识库。"""
        try:
            from qsight.observability.insights import task_insights
            from qsight.rag import already_learned, ingest, ingest_task_summary, is_duplicate, should_ingest

            if await already_learned(self.store, self.task_id):
                return
            ins = await task_insights(self.store, self.task_id)
            m = ins["metrics"]
            ok, reason = should_ingest(facts=m["outputs"]["facts"],
                                      findings=m["outputs"]["findings"], status=m["status"])
            if not ok:
                log.info("skip experience ingest for %s (%s)", self.task_id, reason)
                await self.store.add_activity(self.task_id, 0, 0, "system", "经验未入库",
                                              reason, kind="system")
                return
            title = f"[{m['status']}] {(await self.store.get_task(self.task_id))['goal'][:60]}"
            if await is_duplicate(self.store, title=title, body=" ".join(t["tool"] for t in m["tools"])):
                log.info("skip duplicate experience for %s", self.task_id)
                await self.store.add_activity(self.task_id, 0, 0, "system", "经验未入库",
                                              "duplicate", kind="system")
                return
            await ingest_task_summary(
                self.store, self.task_id, status=m["status"], facts=m["outputs"]["facts"],
                findings=m["outputs"]["findings"],
                tools=[t["tool"] for t in m["tools"]],
                suggestions=[s["code"] for s in ins["suggestions"]],
            )
            # docs/253 C3：利用账本 → 通用利用经验（供后续任务召回）
            with contextlib.suppress(Exception):
                from qsight.core import exploit_ledger as _el

                _led = await _el._rows(self.store, self.task_id)
                if _led:
                    _body = "\n".join(
                        f"- {str(e.get('summary') or '')[:80]} | 结果:{e.get('done')} | "
                        f"卡点:{str(e.get('blocked_by') or e.get('refuted') or '')[:80]} | "
                        f"下一步:{str(e.get('next_hint') or '')[:80]}"
                        for e in _led[-8:])
                    await ingest(
                        self.store,
                        title=f"利用账本｜{str((await self.store.get_task(self.task_id)).get('goal') or '')[:40]}",
                        body=_body[:4000], kind="experience",
                        tags=["exploit_ledger"], task_id=self.task_id)
            await self.store.add_activity(self.task_id, 0, 0, "system", "经验已入库", reason, kind="system")
            # 复盘闭环：再提炼一张"这类目标怎么打"的打法卡片（playbook）
            with contextlib.suppress(Exception):
                from qsight.rag.playbook import distill as _distill

                await _distill(self.store, self.task_id)
        except Exception as e:  # 学习失败不影响任务状态
            log.warning("ingest experience failed: %s", e)

    @leased_entry
    async def continue_task(self, message: str = "") -> None:
        """任务结束后继续：追加提示并跳回 plan 节点，复用同一 checkpoint 线程。"""
        from langgraph.types import Command

        from qsight.graphs.task import add_runtime_hint

        if message:
            add_runtime_hint(self.task_id, message)
        self._done = False
        self._stopped = False
        self._paused = False
        await self.store.set_task_status(self.task_id, "running")
        # 操作者「继续」同样自动恢复：清终态/恢复计数，耗尽主线自动换线（保留 report/goal）。
        with contextlib.suppress(Exception):
            from qsight.core import replan_recovery as _rr_continue

            _cont_rec = await _rr_continue.recover_operator_resume(
                self.store, self.task_id, settings=self.settings,
                reason="operator_continue")
            if isinstance(_cont_rec, dict) and _cont_rec.get("recovered"):
                await self.store.add_activity(
                    self.task_id, 0, 0, "system", "操作者继续：自动恢复主线/计数",
                    f"mainline={_cont_rec.get('mainline_action') or '—'}"
                    f" {_cont_rec.get('old_mainline_id') or '—'}→"
                    f"{_cont_rec.get('mainline_id') or '—'}；"
                    "report/goal/findings 保留。", kind="system")
        with contextlib.suppress(Exception):
            self._reset_adaptive_for_operator()
        await self.store.add_activity(self.task_id, 0, 0, "human", "继续任务",
                                      message or "（未附加提示）", kind="system")
        cmd = Command(update={"done": False, "plan": [], "results": [], "terminal": "",
                              "needs_replan": False, "replan_streak": 0}, goto="plan")
        await self._consume(self.graph.astream(cmd, self.config, stream_mode="updates",
                                               durability="async"))

    def _on_violation(self, reason: str) -> None:
        asyncio.create_task(self.store.audit("egress.deny", {"task_id": self.task_id, "reason": reason}))

    # ------------------------------------------------------------------ #
    def attach(self, task: asyncio.Task) -> None:
        self._task = task
        self._lease_guard.attach(task)

    async def pause(self) -> None:
        self._paused = True
        if self._task and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        with contextlib.suppress(Exception):
            wake_bus.clear(self.task_id)
        await self.store.set_task_status(self.task_id, "paused")
        # 操作者暂停：running 尝试立即转 paused_by='operator_pause' 并释放
        # claim/action/object lock；resume 时只把这类尝试重新排队。
        # claim 回收失败不能影响本地已完成的暂停状态。
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp_pause

            await _cp_pause.pause_task_claims(
                self.store, self.task_id, reason="operator_pause")

    async def stop(self, *, preserve_status: bool = False,
                   reason: str = "stopped_by_user") -> None:
        """停止本地执行。preserve_status=True 仅用于**服务关闭**：
        保留 DB 的 running 状态，下次启动按 `_resume_running` 从 checkpoint 续跑
        （docs/257：此前 close() 调 stop() 会把正在跑的题标成 stopped/user_stop，
        重启后永不恢复 —— 08/32 就是这样丢的）。

        reason 由 Manager.stop 传入（user_stop / yield_exit / budget_exit / wrapup 等），
        直接调用时默认 stopped_by_user；终态停止后自动生成评估终稿报告（幂等）。
        """
        # 交接文档：不管因为什么停（用户停/超时/失败），先把打到哪留下来
        with contextlib.suppress(Exception):
            await handover.write(self.store, self.task_id, reason="runner.stop")
        with contextlib.suppress(Exception):
            await self._save_memo()
        self._stopped = True
        if self._task and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        with contextlib.suppress(Exception):
            wake_bus.clear(self.task_id)
        if preserve_status:
            return
        await self.store.set_task_status(self.task_id, "stopped", reason=reason)
        with contextlib.suppress(Exception):
            await self.store.refresh_task_tokens(self.task_id)
        # 评估类任务：停止（user_stop/arena 让位/预算退出/wrapup 等）时自动出终稿报告。
        # 可恢复的中间态（needs_replan/recovery）不算终态，不出终稿。
        if not _tsem.is_recoverable_reason(reason):
            with contextlib.suppress(Exception):
                from qsight.reports.final_report import finalize_assessment_report

                await finalize_assessment_report(
                    self.store, self.task_id, reason=reason,
                    workspace_dir=getattr(self.settings, "workspace_dir", None))
        # docs/253 C3：被 arena 停掉/被用户停掉的任务也要沉淀经验（此前只有自然 finalize 才跑
        # _learn，本轮 4 道已解出的题 knowledge 里一条都没有 —— 学习链断了）
        with contextlib.suppress(Exception):
            await self._learn()
        # docs/257 P0-1：任务停止时 final drain（verified-无报告 / candidate 都收掉）
        with contextlib.suppress(Exception):
            from qsight.graphs import finding_pipeline as _fp
            await _fp.schedule_pending(self.ctx, self.store)

    async def _restore_memo(self) -> None:
        """续存回来后把认知装回 memo（docs/122 P1-7）。只装白名单里的键，其余重建。"""
        with contextlib.suppress(Exception):
            saved = await self.store.get_setting(_sk.task_key("memo", self.task_id), {})
            if isinstance(saved, str):        # 老格式/被转义的 JSON 串
                saved = json.loads(saved)
            if isinstance(saved, dict) and saved:
                memo = self.ctx.extra.setdefault("task_memo", {})
                memo.update({k: v for k, v in saved.items() if k in _MEMO_PERSIST})
                log.info("memo restored for %s: %s", self.task_id, sorted(saved))
        await self._restore_adaptive()

    async def _restore_adaptive(self) -> None:
        """恢复任务级自适应预算账本（memo 与 settings 表取进度更全的一份）。"""
        with contextlib.suppress(Exception):
            memo = self.ctx.extra.setdefault("task_memo", {})
            self._adaptive = await AdaptiveBudget.load(
                self.store, self.task_id, settings=self.settings, memo=memo)

    def _reset_adaptive_for_operator(self) -> None:
        """操作者 resume/continue 后让 adaptive 账本不再处于 STOP（保留已用 tokens/轮次）。"""
        import time as _time

        memo = self.ctx.extra.setdefault("task_memo", {})
        if not isinstance(memo, dict):
            return
        ab = getattr(self, "_adaptive", None)
        if ab is not None and isinstance(getattr(ab, "state", None), dict):
            ab.state["stagnation_rounds"] = 0
            ab.state["round_has_gain"] = False
            ab.state["last_gain_round"] = int(ab.state.get("rounds") or 0)
            ab.state["decision"] = "continue"
            ab.state["reason"] = "operator_resume"
            ab.state["updated_at"] = _time.time()
            memo["adaptive_budget"] = ab.state
            memo.pop("converge", None)
            return
        raw = memo.get("adaptive_budget")
        if isinstance(raw, dict):
            new = dict(raw)
            new["stagnation_rounds"] = 0
            new["round_has_gain"] = False
            new["decision"] = "continue"
            new["reason"] = "operator_resume"
            memo["adaptive_budget"] = new
        memo.pop("converge", None)

    async def _save_memo(self) -> None:
        """把"认知"部分落盘（docs/122 P1-7）。

        只存**认知**，不存身份：变体台账、已确认不可达的外网源、盲枚举提醒位。
        Cookie/凭据仍然按意图私有 —— 重放时它们应该重新获取，而不是被继承。
        体积上限 32KB：变体台账最多 200 条，超了先丢最早的一半 url 明细。
        """
        memo = self.ctx.extra.get("task_memo")
        if not isinstance(memo, dict):
            return
        data = {k: v for k, v in memo.items() if k in _MEMO_PERSIST}
        if data:
            text = json.dumps(data, ensure_ascii=False, default=str)
            if len(text) > 32_000:
                for key, ent in list((data.get("variants") or {}).items()):
                    if isinstance(ent, dict):
                        ent.pop("urls", None)
            # 存 dict 而不是字符串：set_setting/get_setting 已经负责序列化，
            # 存字符串会在 get_setting 里原样返回（`_loads` 解析失败就退回原值）。
            await self.store.set_setting(_sk.task_key("memo", self.task_id), data)
        # P1 自适应预算：同时写 task.adaptive_budget.<id>（和 memo 互为备份）
        ab = getattr(self, "_adaptive", None)
        if ab is not None:
            with contextlib.suppress(Exception):
                await ab.persist(self.store, memo)

    async def steer(self, intent_id: int, message: str) -> bool:
        """子图实例没有独立 thread，把纠偏写进父图状态，下一轮 plan 会看到 `steer`。"""
        try:
            await self.graph.aupdate_state(self.config, {"plan_note": f"steer[{intent_id}]: {message}"})
            return True
        except Exception:
            return False
