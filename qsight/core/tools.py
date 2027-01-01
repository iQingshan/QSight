"""工具层：把双图 + 真实执行能力暴露给 LLM。

安全约束（对应 docs/12）：

  * 所有出站 HTTP 必须经 ``ScopePolicy`` 校验（含重定向逐跳校验）；
  * Bash 先过 ``guard.inspect_command``，deny 直接拒绝，ask 走人工审批；
  * 任何工具调用先过 ``core/safety_fence.py``：按影响分级，破坏性/批量动作默认拒绝
    （需显式 scoped approval），重复破坏与写入风暴直接阻断；只读/单对象 oracle 优先；
  * 子进程环境经 ``sanitize_env`` 清洗，代理指向任务级 egress 代理；
  * 外部内容一律经 ``fence`` 包裹后再进模型上下文。

**本文件是 2026-12-12 重建版**：原文件在 03:0x 被一次错误的编码往返写坏（详见
`docs/161-tools-py-事故与恢复.md`）。重建以 `_recovery/tools.orig.pyc`（损坏前 29 秒的
字节码）为规范，函数签名/工具名/描述/提示语文案逐条对齐；实现下沉到
`core/toolkit.py`（26 个 Python 原生工具）与 `core/tools_arsenal.py`（武器层），
这里只做注册、统一守卫与少量胶水。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from langchain_core.tools import BaseTool, StructuredTool
from pydantic import BaseModel, Field

from qsight.core import conclusions as _concl
from qsight.core import credential_lifecycle as _credlife
from qsight.core import endpoints as _endpoints
from qsight.core import extract as _extract
from qsight.core import findings_flow as _ff
from qsight.core import flags as _flags
from qsight.core import ledger as _ledger_mod
from qsight.core import limiter as _limiter_mod
from qsight.core import oracle_gate as _oracle_gate
from qsight.core import output_store as _out_store
from qsight.core import safety_fence as _safety_fence
from qsight.core import sessions as _sessions
from qsight.core import surface as _surface_mod
from qsight.core import tls_native as _tls_native
from qsight.core import tool_guard as _tool_guard
from qsight.core.egress_policy import EgressDenied, denial_text, task_egress_decision
from qsight.core.scan import scan_param
from qsight.core.terminal import ScopeViolation
from qsight.core.tool_schemas import (
    AddIntentArgs, ApprovalArgs, AssetSearchArgs, BashArgs, BrowseArgs, BrowserArgs, CompanyScopeArgs, ConstraintsArgs,
    RequestSafetyGrantArgs, SafetyStatusArgs,
    CredentialArgs, CredentialRuleArgs, DiscardFindingArgs, DiscoverArgs, ExpandDigestArgs, ExploitSearchArgs,
    GetTraceHandleArgs, GoalMetArgs, GraphOverviewArgs, GraphqlArgs, HarvestArgs, HttpRequestArgs, HttpScanArgs,
    InsertAssetsArgs, IntelArgs, InvalidateFactArgs, KillWorkArgs, ListAssetsArgs,
    ListCompaniesArgs, ListFactsArgs, ListFindingsArgs, ListGoalsArgs, ListProofsArgs,
    ListUntestedArgs, MineParamsArgs, VulnMatrixArgs,
    NodeDetailArgs, OastCheckArgs, OastNewArgs, PermTreeArgs, ProbeApiArgs, ProbeFormatArgs,
    ProbeMatrixArgs, ProbeManyArgs, AuthzRunArgs, ReconFusionArgs, CampaignV2BatchArgs,
    ProveGoalArgs, ReadFileArgs, RecordExperienceArgs, RecordFactArgs, ReportFindingArgs,
    SearchExperienceArgs, SearchTracesArgs, SetGoalsArgs, SkillArgs, SkillListArgs, SqlmapArgs,
    SteerWorkArgs, SubmitFlagArgs, TaskScopeArgs, TcpProbeArgs, TrafficGetArgs, TrafficSearchArgs,
    RevTemplateArgs, RunOracleArgs, VerifyFindingArgs, WebFetchArgs, WorkerOutputArgs, WorkerTraceArgs,
    WriteFileArgs, WsProbeArgs, FlagHuntArgs,
)
from qsight.core.toolkit import SPECS as _TOOLKIT_SPECS
from qsight.core.toolkit import Spec as _Spec
from qsight.core.toolkit import _done, _guard, _safe_path
from qsight.core.tools_arsenal import arsenal_specs as _arsenal_specs
# 联网检索（docs/173 P2-3）：真实出网查 CVE/EXP/文档；不可用即落事实
from qsight.core.webtools import mark_unavailable as _mark_unavailable
from qsight.core.webtools import web_fetch as _web_fetch
from qsight.core.webtools import web_search as _web_search
# 逆向模板（docs/173 P2-1）：无 r2/ghidra 时给可直接跑的脚本
from qsight.core.rev_templates import kinds as _rev_kinds
from qsight.core.rev_templates import template as _rev_template
from qsight.core.tools_approval import _ask, approval_enabled
from qsight.core.tools_proof import (
    _proof_capabilities, _proof_exchange_ids, _proof_scope_asset, _proof_url_in_text,
    _store_verified_finding_proof)
from qsight.core.tools_sandbox import (
    _MEMO_SHARED, _SPILL_AT, _TASK_SANDBOX_DEFAULT, _TASK_SANDBOX_DOCKER, _TASK_SANDBOX_OFF,
    _TASK_SANDBOX_ON, _bash_fail_closed, _bash_via_task_sandbox, _build_task_sandbox, _memo,
    _spill_output, _task_sandbox_mode, _task_sandbox_proxy, _task_sandbox_raw,
    _task_sandbox_root, _task_sandbox_scope)
from qsight.core.tools_support import (
    _SENSITIVE_KEYS, _auto_cand, _auto_flag_hunt, _build_multipart, _goal_text, _scope_tool,
    tool_profile_for)

def _fmt(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1, default=str)


class _ListCredentialsArgs(BaseModel):
    """list_credentials 是只读查询，不能复用 record_credential 的 source 必填 schema。"""

    limit: int = Field(default=20, ge=1, le=200, description="最多返回多少条非匿名身份凭据")


def _host_of(url: str) -> str:
    """取 host:port（纯字符串处理，避免 httpx.URL().netloc 在极端 URL 上返回 bytes）。"""
    return _surface_mod.host_of(url)


#: 兼容旧接口：结构提取与提示语实现在 `core/surface.py`
_surface = _surface_mod.surface
_surface_text = _surface_mod.surface_text
_surface_tips = _surface_mod.surface_tips
_abs_url = _surface_mod._abs
_attrs = _surface_mod._attrs


#: 证书类错误的特征串（靶场/内网自签极常见）
_TLS_MARKS = ("wrong_version_number", "certificate_verify_failed", "self signed",
              "self-signed", "unknown ca", "certificate", "ssl", "tls", "eof occurred")


def _is_tls_error(msg: str) -> bool:
    """证书类错误：靶场/内网资产常见，值得用不校验证书的客户端重试一次。"""
    low = (msg or "").lower()
    return any(m in low for m in _TLS_MARKS)


def _is_conn_error(exc: BaseException) -> bool:
    """连接被拒/超时/不可达 → 关于目标的观察（不是工具故障）。"""
    return _concl.is_conclusion(exc)


def _is_proto_error(exc: BaseException) -> bool:
    """连上了但对方**不是 HTTP**（有响应、无状态行）——docs/186 P2-2。"""
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    return ("remoteprotocol" in name or "no response line" in msg
            or "wrong version number" in msg
            or ("protocol" in name and "http" in msg))



def _alt_scheme(url: str) -> str:
    """猜错协议时给出该换的 URL（http↔https）。"""
    u = str(url or "")
    if u.startswith("https://"):
        return "http://" + u[len("https://"):]
    if u.startswith("http://"):
        return "https://" + u[len("http://"):]
    return ""


#: 进程级限流器（每任务共享，避免把目标打挂）
_LIMITER = None


def _limiter() -> Any:
    global _LIMITER
    if _LIMITER is None:
        _LIMITER = _limiter_mod.process_limiter()
    return _LIMITER


async def _throttle(key: str = "", *, per_sec: int = 0, per_min: int = 0) -> None:
    """Per-host request pacing (process-wide, shared across tasks).

    Best-effort: a limiter failure must never block a request, but the normal
    path waits instead of silently dropping the throttle (the old expression
    called a non-existent ``ProcessLimiter.acquire`` and was swallowed).
    """
    with contextlib.suppress(Exception):
        lim = _limiter_mod.process_limiter(
            int(per_sec or 12) or 12, int(per_min or 240) or 240)
        await lim.acquire(key)


#: 当前任务的 HTTP 台账（跨意图复用，命中即不出网）
_LEDGER: dict[str, Any] = {}


def _ledger(ctx: Any = None) -> Any:
    tid = str(getattr(ctx, "task_id", "") or "")
    if not tid:
        return next(iter(_LEDGER.values()), None)
    led = _LEDGER.get(tid)
    if led is None:
        led = _ledger_mod.for_task(tid)
        _LEDGER[tid] = led
    return led


async def _ledger_from_db(led: Any, sig: str) -> Any:
    """台账内存未命中时回落数据库（进程重启后仍能复用上次响应）。"""
    with contextlib.suppress(Exception):
        return led.get(sig)
    return None


# --------------------------------------------------------------------------- #
# 工具构造
# --------------------------------------------------------------------------- #
def _tool(name: str, desc: str, schema: Any, fn: Any, read_only: bool = True) -> BaseTool:
    """建一个 LangChain 工具。**自动丢弃函数不认识的参数**（schema 比实现宽是常态）。"""
    import inspect as _inspect

    try:
        params = _inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_var = any(p.kind == p.VAR_KEYWORD for p in params.values())
    if params and not has_var:
        allowed = {k for k, p in params.items()
                   if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)}
        _orig = fn

        async def _filtered(**kw: Any) -> Any:
            return await _orig(**{k: v for k, v in kw.items() if k in allowed})

        fn = _filtered
    t = StructuredTool.from_function(coroutine=fn, name=name, description=desc,
                                     args_schema=schema)
    t.metadata = {**(t.metadata or {}), "read_only": read_only}
    return t


def _spec_to_tool(spec: _Spec, ctx: "ToolContext" | None = None) -> BaseTool:
    """把 toolkit 的 Spec 变成 LangChain 工具（把 ctx 绑进去）。"""
    if ctx is None:
        return _tool(spec.name, spec.desc, spec.args, spec.func, spec.read_only)

    async def _bound(**kw: Any) -> Any:
        return await spec.func(ctx, **kw)

    return _tool(spec.name, spec.desc, spec.args, _bound, spec.read_only)


# --------------------------------------------------------------------------- #
# Observed provenance 校验（docs/320/322）：统一实现在 core/observed_gate.py。
# 这里保留原有函数名作为别名，供 verify_finding / verify_* 等既有调用使用。
# --------------------------------------------------------------------------- #
from qsight.core import observed_gate as _observed_gate  # noqa: E402

_payload_dict = _observed_gate.payload_dict
_observed_fact_ok = _observed_gate.observed_fact_ok
_nodes_by_ids = _observed_gate.nodes_by_ids
_verified_finding_ids = _observed_gate.verified_finding_ids
_provenance_facts = _observed_gate.provenance_facts
_unobserved_fact_hits = _observed_gate.unobserved_fact_hits


def _instrument(ctx: "ToolContext", tools: list[BaseTool], *, role: str = "worker") -> list[BaseTool]:
    """给每个工具套一层"计量 + 通道健康度"：统一在这里包，对 50+ 个工具零侵入。"""
    out: list[BaseTool] = []
    # task-25: the real executing role (specialist/subagent) lives in
    # ctx.extra["role"]; the ``role`` arg is only the builder default.
    try:
        _actual_role = _tool_guard.actual_role(ctx, default=role or "worker")
    except Exception:  # pragma: no cover - defensive
        _actual_role = role or "worker"
    for tool in tools:
        orig = getattr(tool, "coroutine", None)
        if orig is None:
            out.append(tool)
            continue

        async def _run(_orig=orig, _name=tool.name, _tool_obj=tool, **kw: Any) -> Any:
            from qsight.core import hints as _hint

            started = time.monotonic()
            ctx.extra["_tool_started"] = started      # 供 toolkit._done 自算 ms
            # 目标已达成 → 不再执行任何"往前打"的动作（docs/175）。
            # 停机是异步的（要等本次返回），这几百毫秒里模型仍会继续调工具；
            # 这里直接挡住，避免又多发一堆请求/写一堆无用事实。
            if _name not in ("submit_flag", "finish_intent", "record_fact",
                             "report_finding", "goal_met"):
                with contextlib.suppress(Exception):
                    from qsight.core import objective as _obj

                    if _obj.is_met(ctx):
                        return ("[目标已达成] 本题的 flag 已交付并记分，任务正在停止 —— "
                                "不要再做任何探索动作。需要的话只用 "
                                "`report_finding` 把利用链写清楚。")
            # task-25：统一 guard（角色边界 + 旁路台账）。默认 shadow 只记录；
            # role_boundary_mode / tool_guard_mode 的 enforce 才会在这里阻断。
            # 注意：既有 safety_fence/oracle/hints/source 闸门仍保持原顺序与强度，
            # 本层不替代它们（apply_existing=False）。
            _guard = None
            try:
                _guard = await _tool_guard.admit(
                    ctx, _name, kw, role=_actual_role, tool_obj=_tool_obj,
                    apply_existing=False)
            except Exception:  # noqa: BLE001 - guard must never crash a tool call
                _guard = None
            if _guard is not None and not _guard.allowed:
                with contextlib.suppress(Exception):
                    if not _guard.recorded:
                        await ctx.store.record_tool_run(
                            ctx.task_id, ctx.intent_id, _name, False, 0,
                            "guard_block", str(_guard.blocked_by or "role_policy")[:200],
                            target=_guard.source)
                return _guard.message or (
                    "[已拦·角色边界] 该工具调用被运行时角色策略拦截。")
            # task-38：控制面守卫，先于安全围栏与任何执行。问题已解决/尝试被取代/
            # claim 失效后只允许 QUIESCE_ALLOW_TOOLS（record_*/report_finding/finish_intent
            # 等收尾动作）；探测类工具在这里直接短路，不进入安全围栏/oracle/hints。
            _cp_blk = await _control_plane_guard(ctx, _name)
            if _cp_blk:
                return _cp_blk
            # 安全围栏（破坏性高影响动作，docs/safety fence）：先于 oracle/hints/source
            # 等闸门执行，确保被拦动作不会触达任何可能写状态的前置步骤。
            # 破坏性/批量动作默认拒绝（需显式 scoped approval），重复与写入风暴直接中断。
            try:
                _sf = await _safety_fence.preflight(ctx, _name, kw, role=_actual_role)
            except Exception as _sf_exc:                     # noqa: BLE001 - 兜底必须 fail-closed
                _sf = _safety_fence.fail_closed(ctx, _name, kw, _sf_exc)
            if not _sf.allowed:
                with contextlib.suppress(Exception):
                    await ctx.store.record_tool_run(
                        ctx.task_id, ctx.intent_id, _name, False, 0,
                        f"safety:{_sf.effect}", str(_sf.reason)[:200])
                return _sf.message or "[已拦·安全围栏] 该动作被安全围栏拦截。"
            # task-38：围栏放行后、执行前，对状态变更动作取对象写锁。同一对象同一时刻
            # 只允许一个尝试写入（同一尝试重入放行）；冲突时不执行 _orig。
            _cp_lock_blk = await _control_plane_locks(
                ctx, _name, kw, getattr(_sf, "assessment", None))
            if _cp_lock_blk:
                return _cp_lock_blk
            # probe_matrix 的“纯可逆写矩阵”在外层会被按只读 oracle 放行；其内部
            # 逐变体真正出网前还要再过一次单请求 preflight（见 probe_matrix 循环），
            # 否则可逆写会绕过写预算/凭据变更/canary 计数。
            _matrix_child_gate = bool(
                _name in ("probe_matrix", "campaign_v2_batch")
                and _sf.allowed
                and str(getattr(_sf, "effect", "") or "") in ("allow", "disabled"))
            if _matrix_child_gate:
                ctx.extra["_matrix_child_gate"] = True
            _ob = None
            if _name in _oracle_gate.GATED_TOOLS:
                _ob = await _oracle_gate.gate_async(ctx, _name, kw)
            _blk = _ob if _ob is not None else _hint.pre_check(ctx, _name, kw)
            if _blk is not None:            # 独白短路 / 变体熔断：不执行，直接给事实
                _t = str(_blk)
                _i, _j = _t.find("["), _t.find("]")
                _tag = _t[_i + 1:_j][:24] if 0 <= _i < _j else ""
                await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, _name, True, 0,
                                                f"pre_block:{_tag}" if _tag else "pre_block")
                with contextlib.suppress(Exception):
                    await ctx.store.add_activity(
                        ctx.task_id, ctx.intent_id, 0, _name, f"跳过 {_name}",
                        _t[:200], kind="tool")
                return _blk
            from qsight.core import source_negative_gates as _sng

            _sng_blk = await _sng.pre_tool_gate(ctx, _name, kw, role=role)
            if _sng_blk:
                with contextlib.suppress(Exception):
                    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, _name, True, 0,
                                                    "pre_block:source_first")
                with contextlib.suppress(Exception):
                    await ctx.store.add_activity(
                        ctx.task_id, ctx.intent_id, 0, _name, f"跳过 {_name}",
                        str(_sng_blk)[:200], kind="tool")
                return _sng_blk
            _rjid = 0
            _call_id = ""
            _call_tok = None
            with contextlib.suppress(Exception):
                from qsight.core import replay_policy as _rp_j
                _rjid = await _rp_j.before(ctx, _name, kw)
                from qsight.core import evidence_integrity as _ei_t
                _call_id = _ei_t.new_call_id()
                ctx.extra["_tool_call_id"] = _call_id
                _call_tok = _ei_t.set_current_call(_call_id)
                await _ei_t.register_call(ctx.store, ctx.task_id, ctx.intent_id,
                                          _name, _call_id, _rjid)
            result = await _orig(**kw)
            if _matrix_child_gate:
                with contextlib.suppress(Exception):
                    ctx.extra.pop("_matrix_child_gate", None)
            with contextlib.suppress(Exception):
                from qsight.core import replay_policy as _rp_j2
                await _rp_j2.after(ctx, _rjid, result)
            with contextlib.suppress(Exception):
                ctx.extra.pop("_tool_call_id", None)
                if _call_tok is not None:
                    from qsight.core import evidence_integrity as _ei_t2
                    _ei_t2.reset_current_call(_call_tok)
            with contextlib.suppress(Exception):
                await _sng.observe_tool_result(ctx, _name, kw, result, role=role)
            text = result if isinstance(result, str) else str(result)
            # World State 事件化（docs/337 §3.2）：真实工具结果 -> 世界状态（健康/端口/
            # 登录注册/import-mount/路由状态/notes 关系图）。失败静默，不影响工具返回。
            with contextlib.suppress(Exception):
                from qsight.core import world_state_hooks as _ws_hooks

                await _ws_hooks.observe_tool(ctx.store, ctx.task_id, _name, kw, text)
            # 活动流节流（docs/165）：http_request 实测 900+ 次/5 分钟，把关键事件
            # （意图/发现/系统）全刷没了。这里只留"有信息量"的那些：失败、慢、或每第 5 次。
            _log_activity = True
            if _name in ("http_request", "probe_many", "bash", "read_file", "evidence_search"):
                _cnt = _memo(ctx, "_act_cnt")
                _k = _cnt.get(_name, 0) + 1
                _cnt[_name] = _k
                _bad = ("ERROR" in text[:200]) or ("[拒绝]" in text[:200])
                if not _bad and (_k % 5) != 1:
                    _log_activity = False
            if _log_activity:
                with contextlib.suppress(Exception):
                    await ctx.store.add_activity(
                        ctx.task_id, ctx.intent_id, 0, _name, _name,
                        (f"{int((time.monotonic() - started) * 1000)}ms · {len(text)}B · "
                         + (text[:160].replace("\n", " ") if text else "（空）")), kind="tool")
            # 工具使用台账（docs/173 P1-1）：绑定闸要知道"专用工具用没用过"
            _used = _memo(ctx, "used_tools")
            _used[_name] = int(_used.get(_name) or 0) + 1
            # 台账补录（docs/222 P1）：下面这几个工具自己没调 `record_tool_run`，
            # 于是 report_finding / probe_matrix 在 tool_runs 里永远是 0 行（误导读数）。
            if _name in ("report_finding", "verify_finding", "probe_matrix", "campaign_v2_batch",
                         "run_authz_experiment", "flag_hunt",
                         "probe_format", "diff_responses", "identity_action",
                         "identity_matrix", "business_flow", "business_race",
                         "verify_ssrf", "verify_http", "verify_session", "verify_takeover",
                         "verify_business", "verify_timing",
                         "verify_evm", "verify_sqli", "evm_rpc", "keccak256", "waf_mutate", "source_audit",
                         "android_profile", "agent_target_start", "agent_target_records",
                         "agent_target_respond", "agent_target_stop", "goal_list",
                         "goal_update", "goal_todo", "asset_search", "vuln_matrix"):
                with contextlib.suppress(Exception):
                    await ctx.store.record_tool_run(
                        ctx.task_id, ctx.intent_id, _name, True,
                        int((time.monotonic() - started) * 1000), "allow")
            # 增益口径补全（docs/218 P1-3）：`http_scan` / `probe_many` / `probe_matrix` /
            # `bash`（手搓 curl）产生的 2xx 以前都不计增益 → 这类意图 8 步就被判"无增益"砍掉。
            if _name in ("http_scan", "probe_many", "probe_matrix", "probe_variants", "bash",
                         "sqlmap_scan", "http_request"):
                with contextlib.suppress(Exception):
                    from qsight.core import recall as _rc_t

                    _hits = len(re.findall(r"(?:HTTP\s*)?\b20[0-9]\b", text[:4000]))
                    if _hits and _name != "http_request":
                        _rc_t.mark_gain(ctx, "scan" if _name != "bash" else "shell",
                                        min(3, _hits))
            # 侦察计数（docs/173 P0-3）：只有真的做过入口发现，才解除"先侦察"强制
            if _name in ("harvest_frontend", "discover_endpoints", "probe_many", "http_scan"):
                _rc = _memo(ctx, "recon_calls")
                _rc["n"] = int(_rc.get("n") or 0) + 1
            # 工具失败即结论（docs/166 → 173 通用化）：**任何**工具失败都要落成事实并计死工具，
            # 否则模型会换关键词反复重试（实测 bash 46% 失败、exploit_search 88% 失败）。
            # 入参错误（"需要 url/需要 query"）不是"环境不可用"（docs/183 P1-1）：
            # 实测 bctf2026-09 因 4 次 `ERROR: 需要 url` 把 http_request 判死，
            # 而该任务 http_request 成功过 56 次 —— 工具被自己的闸门误杀。
            # 注意：本模块没有顶层 `import re`，这里用前缀判断（零依赖、更快）。
            _head40 = str(text)[:40]
            _arg_err = any(_head40.startswith(p) for p in (
                "ERROR: 需要", "ERROR: 缺少", "ERROR: 缺参数", "ERROR: missing",
                "ERROR: invalid", "ERROR: 参数", "ERROR: url", "ERROR: 需要参数"))
            # **我方策略输出不是"工具故障"**（docs/194 P0-A）：
            # `[拒绝]`（防重复/防打转）、`[目标已达成]`、`[越界·需裁决]`、`[重复…]`
            # 都是我们自己写的短路口径。旧实现把它们当失败累计，于是"同一请求被拒 3 次"
            # 就直接把 http_request 判成"本环境不可用"，整题后半段发不出任何请求
            # （35/38 两题各 41/38 次跳过，最后 20 分钟只能翻旧流量）。
            _self_policy = str(text).startswith(("[拒绝]", "[目标已达成]", "[越界", "[重复",
                                                "[已拦", "[预算"))
            _failed = (not _arg_err) and (not _self_policy) and (
                text.startswith("ERROR") or (
                    _name == "bash" and "exit=" in text[:400] and "exit=0" not in text[:400]))
            if _failed:
                _why = text[:90].replace("\n", " ")
                _meth = str(kw.get("method") or "").upper()
                _tgt = str(kw.get("host") or kw.get("target") or kw.get("url")
                           or kw.get("query") or kw.get("path") or kw.get("command") or "")[:60]
                _dead = _memo(ctx, "dead_tools")
                # key 带 method：同一个路径换 body/method 是**新输入**，不该被旧记录连坐
                # （实测 38：file/raw 的 16 次畸形 multipart 把正确形状也一起禁了）。
                _base = _tgt.split("?")[0][:60]
                _k2 = f"{_name}:{_meth}:{_base}" if _meth else (
                    f"{_name}:{_base}" if _base else _name)
                _prev = _dead.get(_k2) if isinstance(_dead.get(_k2), dict) else {}
                _dead[_k2] = {"n": int(_prev.get("n") or 0) + 1, "why": _why,
                              "target": _base, "method": _meth}
                # **不再累加工具级总账**（docs/194 P0-A）：一条路径的失败不能升级成
                # "这个工具全题不可用"。
                _seen = _memo(ctx, "tool_fail_fact")
                if _k2 not in _seen:
                    _seen[_k2] = 1
                    with contextlib.suppress(Exception):
                        _alts = [x for x in ("http_request", "tcp_probe", "bash", "probe_many",
                                             "read_file", "decode_blob", "web_search")
                                 if x != _name]
                        await ctx.store.record_fact(
                            ctx.task_id, ctx.intent_id,
                            # **只描述"这个目标 + 这个方法"**，绝不写成"工具不可用"
                            # （docs/194 P0-A：旧文案让模型以为整个工具坏了，之后不再尝试）。
                            f"{_name} {_meth or ''} {_tgt or '默认目标'} 连续失败"
                            f"（{_why[:60]}）；同一路径换 body/method/身份会重新计数",
                            "这是**这一个请求形状**的结论，不是工具坏、也不是目标死。"
                            f"换输入再试：{' / '.join(_alts[:4])}；"
                            "换 method、换参数名、换 credential_id、换端点都算新输入。",
                            synthetic=True)
            # 情报搜索失败 → 自动降级到真实联网检索一次（docs/173 P2-3）
            if _name == "exploit_search" and text.startswith("ERROR"):
                with contextlib.suppress(Exception):
                    from qsight.core import webtools as _wt

                    _q = str(kw.get("query") or "")
                    if _q:
                        text = await _wt.web_search(ctx, _q, limit=5)
                        result = text
            _structured = text.lstrip()[:1] in ("{", "[")
            with contextlib.suppress(Exception):
                _n = _hint.note_call(ctx, _name, kw, text,
                                     int((time.monotonic() - started) * 1000))
                if (_n and isinstance(result, str) and not _structured
                        and not str(text).lstrip().startswith("ERROR")):
                    # 错误契约：ERROR 必须在最前面（失败计数/测试都按前缀判）；
                    # 提示不能把 ERROR 挤到后面去。
                    result = _n + result
            with contextlib.suppress(Exception):
                _final = result if isinstance(result, str) else str(result)
                await ctx.store.record_tool_io(
                    task_id=ctx.task_id, tool=_name, out_chars=len(_final),
                    intent_id=ctx.intent_id, role=role,
                    ms=int((time.monotonic() - started) * 1000),
                    out_lines=_final.count("\n") + 1,
                    spill=1 if ("已落盘" in _final or "全文 " in _final) else 0)
            with contextlib.suppress(Exception):
                await _tool_guard.note_result(
                    ctx, _guard,
                    ms=int((time.monotonic() - started) * 1000),
                    ok=not (isinstance(result, str)
                            and result.lstrip().startswith("ERROR")))
            return result

        out.append(StructuredTool.from_function(coroutine=_run, name=tool.name,
                                                description=tool.description or "",
                                                args_schema=tool.args_schema))
    return out


# --------------------------------------------------------------------------- #
# task-38：控制面（问题/尝试/对象写锁）在工具层的接线
# --------------------------------------------------------------------------- #
_CP_RESOLVED_TAIL = (
    "；同问题竞争尝试已停止，本尝试不要再发起新探测，保存必要证据后 finish_intent 收尾。")


def _control_plane_error_code(message: str) -> str:
    """把控制面守卫文案归一成 tool_runs.error 的稳定短码。"""
    text = str(message or "")
    if "信息问题已解决" in text:
        return "question_resolved"
    if "尝试" in text or "租约" in text or "claim" in text.lower():
        return "claim_lost"
    return "control_plane_block"


async def _control_plane_guard(ctx: "ToolContext", name: str) -> str | None:
    """控制面守卫（task-38）：问题已解决/尝试被取代/claim 失效时拦探测。

    必须在安全围栏之前调用；返回非空字符串时调用方不执行工具，直接把它作为
    工具结果返回，并记一条 ``ok=False, decision="control_plane"`` 的 tool_run。
    控制面内部异常时放行（后续安全围栏仍独立生效，原有 fail-closed 语义不变）。
    """
    try:
        from qsight.core import control_plane as _cp
    except Exception:  # pragma: no cover - defensive
        return None
    try:
        msg = await _cp.assert_tool_allowed(ctx, name)
    except Exception:  # noqa: BLE001 - guard must never crash the tool layer
        return None
    if not msg:
        return None
    with contextlib.suppress(Exception):
        await ctx.store.record_tool_run(
            ctx.task_id, int(ctx.intent_id or 0), name, False, 0,
            "control_plane", _control_plane_error_code(msg)[:200])
    return str(msg)


def _control_plane_lock_objects(assessment: Any,
                                args: dict[str, Any] | None = None) -> list[str]:
    """从安全围栏评估推出需要加对象写锁的键（task-38）。

    仅状态变更动作需要锁；优先用 ``assessment.object_ids``，为空时依次回退到
    ``assessment.target`` / ``assessment.url`` / 本次调用参数里的 target/url。
    """
    if assessment is None:
        return []
    impact = getattr(assessment, "impact", None)
    impact_val = str(getattr(impact, "value", impact) or "")
    state_changing = bool(getattr(assessment, "state_changing", False))
    if not state_changing and impact_val not in ("credential-changing", "destructive"):
        return []
    raw = getattr(assessment, "object_ids", ()) or ()
    if isinstance(raw, str):
        raw = [raw]
    objs = [str(x).strip() for x in raw if x is not None and str(x).strip()]
    if not objs:
        a = args or {}
        fallback = ""
        for cand in (
            getattr(assessment, "target", ""),
            getattr(assessment, "url", ""),
            a.get("target"),
            a.get("url"),
        ):
            s = str(cand or "").strip()
            if s:
                fallback = s
                break
        if fallback:
            objs = [fallback]
    return list(dict.fromkeys(objs))[:20]


async def _control_plane_locks(ctx: "ToolContext", name: str,
                               args: dict[str, Any] | None,
                               assessment: Any) -> str | None:
    """对象写锁（task-38）：安全围栏放行后、执行 ``_orig`` 前调用。

    返回非空字符串表示其他活跃尝试占用同一对象，调用方不执行工具；同一尝试
    重入由 ``control_plane.acquire_object_locks`` 放行。被拦时记一条
    ``ok=False, decision="control_plane", error="object_locked"`` 的 tool_run。
    """
    # Local workspace writes are not target-side mutations: guard allows them
    # for wrap-up, and they must not be blocked by a lost target claim/object
    # lock.  Target effects are still covered by the safety fence + object locks.
    if str(name or "") in {"write_file", "record_fact", "report_finding",
                           "record_hypothesis", "insert_assets"}:
        return None
    objs = _control_plane_lock_objects(assessment, args)
    if not objs:
        return None
    try:
        from qsight.core import control_plane as _cp
    except Exception:  # pragma: no cover - defensive
        return None
    try:
        msg = await _cp.acquire_object_locks(
            ctx.store, ctx.task_id, int(ctx.intent_id or 0), objs, reason=name)
    except Exception:  # noqa: BLE001 - lock failure must never crash the tool layer
        return None
    if not msg:
        return None
    with contextlib.suppress(Exception):
        await ctx.store.record_tool_run(
            ctx.task_id, int(ctx.intent_id or 0), name, False, 0,
            "control_plane", "object_locked")
    return str(msg)


async def _fact_question_key(ctx: "ToolContext") -> str:
    """当前意图的 question_key（task-38）：控制面优先，意图节点 JSON 兜底。"""
    iid = int(getattr(ctx, "intent_id", 0) or 0)
    if not iid:
        return ""
    qkey = ""
    with contextlib.suppress(Exception):
        from qsight.core import control_plane as _cp
        payload, _q = await _cp.current_question(ctx.store, ctx.task_id, iid)
        qkey = str((payload or {}).get("question_key") or "")
    if not qkey:
        with contextlib.suppress(Exception):
            node = await ctx.store.get_node(iid) or {}
            qkey = str((node.get("payload") or {}).get("question_key") or "")
    return qkey[:300]


async def _attach_fact_question_key(ctx: "ToolContext", fact_id: int) -> None:
    """把产生事实的意图所回答的 question_key 并入事实 payload（保留已有字段）。"""
    qkey = await _fact_question_key(ctx)
    if not qkey:
        return
    with contextlib.suppress(Exception):
        node = await ctx.store.get_node(int(fact_id)) or {}
        payload = dict(node.get("payload") or {})
        if not str(payload.get("question_key") or ""):
            payload["question_key"] = qkey
            await ctx.store.update_node(int(fact_id), payload=payload)


def _control_plane_resolved_note(res: Any, what: str) -> str:
    """问题被本条写回解决时，追加到工具返回末尾的简短提示（否则为空串）。"""
    if not isinstance(res, dict) or not res.get("resolved"):
        return ""
    ref = str(res.get("resolved_by_ref") or res.get("resolved_by") or "")[:120]
    return ("\n[控制面] 该问题已由本条" + str(what or "记录") + "解决"
            + (f"（{ref}）" if ref else "") + _CP_RESOLVED_TAIL)


# --------------------------------------------------------------------------- #
# 任务上下文
# --------------------------------------------------------------------------- #
@dataclass
class ToolContext:
    """一次工具调用的执行上下文（worker/planner 各一份，状态共享靠 `extra`）。

    字段刻意宽松：`runner.py` 会把 settings 里的一串运行参数（sandbox/mcp/bash/超时）
    直接塞进来，工具层只读自己要用的那几个。新增字段请走 `extra`，不要再动签名。
    """

    store: Any
    task_id: str
    policy: Any = None
    intent_id: int = 0
    worker: str = "worker"
    settings: Any = None
    workdir: str = "."
    model: Any = None
    wake: Any = None
    manager: Any = None
    sandbox: Any = None
    mcp_servers: Any = None
    mcp_tool_cache: Any = None
    tool_timeout_s: float = 30.0
    tool_output_kb: int = 64
    bash_enabled: bool = True
    bash_requires_approval: bool = False
    max_steps: int = 24
    sandbox_memory_mb: int = 0
    sandbox_pids: int = 0
    sandbox_network: str = ""
    intent_step_budget: int = 12
    session_id: str = ""
    extra: dict = field(default_factory=dict)
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    # ------------------------------------------------------------------ #
    @property
    def task_memo(self) -> dict:
        """任务级共享记忆（跨意图存活，随 memo 续存）。"""
        return self.extra.setdefault(_MEMO_SHARED, {})

    @property
    def data_dir(self) -> Any:
        return getattr(self.settings, "data_dir", None)

    @property
    def workspace_root(self) -> Any:
        return getattr(self.settings, "workspace_dir", None)

    @property
    def egress_url(self) -> str:
        """任务级 egress 代理地址（runner 启动时会写进来，所以必须可写）。"""
        val = self.extra.get("egress_url")
        if val:
            return str(val)
        return str(getattr(self.settings, "egress_proxy_url", "") or "")

    @egress_url.setter
    def egress_url(self, value: Any) -> None:
        self.extra["egress_url"] = str(value or "")

    def derive(self, **over: Any) -> "ToolContext":
        """派生一份上下文（每个意图一份）：共享认知，重置身份与计数。"""
        memo = self.extra.setdefault(_MEMO_SHARED, {})      # 先建在父层，子上下文才共享同一份
        base = {f: getattr(self, f) for f in ("store", "task_id", "policy", "intent_id",
                                             "worker", "settings", "workdir", "model", "wake",
                                             "manager", "sandbox", "mcp_servers",
                                             "mcp_tool_cache", "tool_timeout_s",
                                             "tool_output_kb", "bash_enabled",
                                             "bash_requires_approval", "max_steps",
                                             "sandbox_memory_mb", "sandbox_pids",
                                             "sandbox_network", "intent_step_budget")}
        shared: dict = {_MEMO_SHARED: memo}
        for key in ("ledger", "limiter", "tls_notes", "proto_notes"):
            if key in self.extra:
                shared[key] = self.extra[key]
        base.update(over)
        base["extra"] = shared
        return ToolContext(**base)

    # ---- HTTP 客户端（任务级复用：连接池 + 连接数上限） ----
    async def _egress_guard(self, request: Any) -> None:
        """Per-request fail-closed gate (also covers redirects and paths that
        use ``ctx.client()`` directly instead of ``http_request``).

        An out-of-scope target only passes when the task has an *approved*
        persistent egress handoff for the same host+port.  The guard never
        creates a handoff (redirect hops must not spam the operator queue).
        """
        decision = await task_egress_decision(
            self.store, self.task_id, str(request.url), settings=self.settings)
        if not decision.allowed:
            from qsight.core.egress_approval import approved_override

            if not await approved_override(self.store, self.task_id, decision):
                raise EgressDenied(decision)
        # 出网已获准后再占用目标侧的速率窗口；覆盖默认/legacy/insecure 客户端、
        # 重定向逐跳以及 probe_many（它们共用这一 event hook）。
        await _throttle(
            str(request.url),
            per_sec=int(getattr(self.settings, "req_per_sec", 12) or 12),
            per_min=int(getattr(self.settings, "req_per_min", 240) or 240))

    def client(self, *, timeout_s: float = 30.0, follow_redirects: bool = False) -> Any:
        """取任务级共享 AsyncClient（懒创建，复用连接）。"""
        import httpx

        key = "_client"
        cur = self.extra.get(key)
        if cur is None:
            cur = httpx.AsyncClient(timeout=timeout_s, verify=True, trust_env=False,
                                    follow_redirects=follow_redirects,
                                    event_hooks={"request": [self._egress_guard]},
                                    limits=httpx.Limits(max_connections=8,
                                                        max_keepalive_connections=8))
            self.extra[key] = cur
        return cur

    def insecure_client(self, *, timeout_s: float = 30.0) -> Any:
        """不校验证书的客户端：靶场/内网资产常用，证书错误该用它重试。"""
        import httpx

        cur = self.extra.get("_insecure_client")
        if cur is None:
            cur = httpx.AsyncClient(timeout=timeout_s, verify=False, trust_env=False,
                                    follow_redirects=False,
                                    event_hooks={"request": [self._egress_guard]},
                                    limits=httpx.Limits(max_connections=4,
                                                        max_keepalive_connections=4))
            self.extra["_insecure_client"] = cur
        return cur

    def legacy_tls_client(self, *, timeout_s: float = 30.0,
                          insecure: bool = False) -> Any:
        """允许 legacy renegotiation 的原生客户端（仅按 host 标记的目标使用；见 tls_native）。"""
        return _tls_native.legacy_client(self, timeout_s=timeout_s, insecure=insecure)

    @property
    def http_client(self) -> Any:
        return self.extra.get("_client")

    @http_client.setter
    def http_client(self, client: Any) -> None:
        # 测试/复用外部客户端：仅替换连接池，不改 scope/限速/台账逻辑
        self.extra["_client"] = client

    async def close_client(self) -> None:
        for key in _tls_native.CLIENT_EXTRA_KEYS:
            cur = self.extra.pop(key, None)
            if cur is not None:
                with contextlib.suppress(Exception):
                    await cur.aclose()

    # ---- 杂项 ----
    def thread_id(self) -> str:
        return str(self.extra.get("thread_id") or self.task_id)

    def woken(self, event: str = "") -> None:
        """标记"有新产出"：编排层据此提前醒来（不阻塞）。"""
        with contextlib.suppress(Exception):
            self.extra.setdefault("wake_events", []).append(event)
        wake = getattr(self, "wake", None)
        if callable(wake):
            with contextlib.suppress(Exception):
                wake(event)




# --------------------------------------------------------------------------- #
# 小助手：写回类工具公用
# --------------------------------------------------------------------------- #
def _bump(ctx: ToolContext, kind: str, n: int = 1) -> None:
    w = ctx.extra.setdefault("writes", {"facts": 0, "assets": 0, "findings": 0})
    w[kind] = int(w.get(kind, 0)) + n


async def _sync_candidate(store: Any, task_id: str, value: str, code: str) -> None:
    """提交成功后把候选标 synced（实现在 `core/flags.py`）。"""
    with contextlib.suppress(Exception):
        await _flags.sync_candidate(store, task_id, value, code)


async def _experience_with_external(query: str, limit: int, rows: Any) -> list[Any]:
    """本地经验优先；剩余名额补 TscanPlus 外部参考（docs/330，只读/待验证）。"""
    out = list(rows or [])
    try:
        remaining = max(0, int(limit) - len(out))
        if remaining <= 0:
            return out
        from qsight.rag import tscanplus as _tscan

        out.extend(await _tscan.search(query or "", k=min(remaining, 5)) or [])
    except Exception:  # noqa: BLE001 - 外部知识源失败不影响本地经验检索
        pass
    return out


# --------------------------------------------------------------------------- #
# worker 工具
# --------------------------------------------------------------------------- #

#: 事实写入层的一致性门禁：worker 可以把"用某凭据访问后得到登录页"写成事实，
#: 但不能把 candidate/expired 凭据写成"会话有效 / admin 已登录 / 已接管"。
#: 事故：task t_1a2c76cf68f 中 #605 在 15:28 已是 candidate，worker 仍写出
#: "密码重置链已闭环…成功登录接管 admin…会话有效"（fact #10486），planner 据此
#: 继续派发"用 admin 会话访问后台"的意图，实际全是匿名登录页响应。
_SESSION_POS_RE = re.compile(
    r"(?:会话|登录态|session|cookie|凭据)\s*(?:仍然|仍|现在|已)?\s*(?:有效|可用|成功|保持|已验证)"
    r"|(?:已登录|登录成功|成功登录|已成功登录)"
    r"|(?:成功接管|已接管|接管(?:了)?\s*(?:管理员|admin))"
    r"|(?:已获得|拿到|取得|拥有)\s*(?:了)?\s*(?:有效)?\s*(?:的)?\s*(?:admin|管理员)?\s*(?:权限|会话|控制权|控制)"
    r"|(?:(?:admin|管理员)\s*会话\s*(?:已|仍然)?\s*(?:建立|有效|可用|成功))"
    r"|(?:session[_ ]?valid\s*[=:]\s*true)"
    r"|(?:authenticated\s+as\s+admin)"
    r"|(?:有效\s*(?:的)?\s*(?:admin|管理员)?\s*(?:会话|session|cookie))"
    r"|(?:密码重置|password[ _]reset)[^。；\n]{0,24}(?:完整闭环|已闭环|闭环|成功接管)"
    r"|(?:会话有效性[^。；\n]{0,10}(?:已确认|确认))", re.I)
_SESSION_NEG_RE = re.compile(
    r"(?:无效|失效|失败|不可用|未登录|未建立|未成功|未确认|无法确认|不能证明|无法证明|"
    r"不足以证明|被还原|已过期|过期|不是有效|并非有效|未验证|不确定|不能当作|不是|并非|"
    r"未能|没有建立|未获得|未接管|没有接管|不成立|没有)", re.I)
_CRED_REF_RE = re.compile(
    r"(?:credential|cred|凭据)(?:\s*[_#]?\s*id)?\s*[#:=：]?\s*(\d{1,7})", re.I)


def _session_verify_guide(finding_id: Any = "N") -> str:
    """可执行的会话验证路由：把“重新登录后证明”落成确定的工具调用。"""
    fid = str(finding_id if finding_id not in (None, "") else "N")
    return (
        "下一步：调用 verify_takeover(login_url, username, password, protected_url, "
        f"expect_contains, finding_id={fid}) 一次完成登录→匿名基线→认证后页面；"
        "已有凭据时先 list_credentials 取 id，再调用 "
        f"verify_session(credential_id, url, finding_id={fid})。"
        "登录字段名不是 username/password 时，补传 username_field/password_field。"
        "HTTP 200 登录页/密码重置回显/与匿名同形响应都不能证明会话，不能当接管证据。"
    )


def _claims_valid_session(*texts: Any) -> bool:
    """True only when text makes an affirmative session-valid/admin-login claim.

    Negation in a small window around the match means the sentence is reporting
    failure ("会话无效/登录失败/不是有效会话") and must be allowed through.
    """
    text = "\n".join(str(t or "") for t in texts)
    if not text.strip():
        return False
    for m in _SESSION_POS_RE.finditer(text):
        window = text[max(0, m.start() - 24):min(len(text), m.end() + 24)]
        if _SESSION_NEG_RE.search(window):
            continue
        return True
    return False


async def _session_claim_conflict(ctx: "ToolContext", summary: str, detail: str) -> str:
    """Return an ERROR string when a fact asserts a session that is not valid.

    This is a *write gate* for record_fact, not a replacement for proof: a
    verified credential still has to be established through login and a
    non-login authenticated response.  It stops the known failure mode where a
    reset/failed login is narrated as "admin session valid" and then poisons
    planner memory.
    """
    if not _claims_valid_session(summary, detail):
        return ""
    text = f"{summary}\n{detail}"
    ids = {int(x) for x in _CRED_REF_RE.findall(text) if str(x).isdigit()}
    admin_claim = bool(re.search(r"\badmin(?:istrator)?\b|管理员", text, re.I))
    try:
        rows = await ctx.store._fetchall(
            "SELECT id,username,meta FROM credentials WHERE task_id=?", (ctx.task_id,)) or []
    except Exception:
        return ""
    bad: list[tuple[int, str, Any, str]] = []
    good = 0
    admin_rows = 0
    admin_good = 0
    for r in rows:
        try:
            cid = int(r["id"])
        except (TypeError, ValueError):
            continue
        try:
            meta = json.loads(r["meta"] or "{}")
        except Exception:
            meta = {}
        status = str(meta.get("session_status") or "").lower()
        valid = meta.get("session_valid")
        username = str(r["username"] or "").strip()
        is_admin = username.lower() in ("admin", "administrator") or (
            str(meta.get("username") or "").strip().lower() in ("admin", "administrator"))
        verified = (status == "verified") or (
            valid is True and status not in ("candidate", "expired", "stale"))
        if is_admin:
            admin_rows += 1
            admin_good += int(verified)
        if cid in ids:
            if verified:
                good += 1
            else:
                bad.append((cid, status or "unverified", valid, username))
        elif admin_claim and is_admin and not ids:
            if not verified:
                bad.append((cid, status or "unverified", valid, username))
    if bad:
        seen: set[int] = set()
        parts = []
        for cid, status, valid, username in bad:
            if cid in seen:
                continue
            seen.add(cid)
            parts.append(f"#{cid} {username or ''}（{status}, session_valid={valid}）")
        return ("ERROR: 不能把该结论记录为事实：它声称会话有效/admin 已登录/已接管，"
                "但凭据 " + "、".join(parts[:4]) + " 当前不是有效认证会话。"
                "请改写为“未建立有效会话/仅匿名登录页”并保留真实证据。"
                + _session_verify_guide("N"))
    if ids and good:
        return ""
    if admin_claim and not ids and not admin_good:
        return ("ERROR: 不能把该结论记录为事实：它声称 admin 会话有效/已登录/已接管，"
                "但本任务当前没有任何 verified 的 admin 凭据。"
                + _session_verify_guide("N"))
    return ""


def _trace_handle_reader(ctx: "ToolContext"):
    """按 @trace 句柄读取有界摘要 / 分段正文；worker/planner 共用（只读）。"""
    async def get_trace_handle(handle: str = "", offset: int = 0, limit: int = 0) -> str:
        from qsight.core import trace_handles as _th

        try:
            return await _th.get_trace_handle(ctx, handle, offset=offset, limit=limit)
        except Exception as exc:
            return f"ERROR: get_trace_handle 读取失败：{type(exc).__name__}: {str(exc)[:160]}"

    return get_trace_handle


#: verify_finding 收敛护栏：同一 (task, intent, finding) 的 verified 尝试硬上限，
#: 以及同一 (task, finding) 跨意图合计的全局硬上限（两者都取该值）。
#: 真实事故 #116：对已 not_reproduced 的 finding #1 连续 10 次 verify_finding
#: 全部拿到 proof gap，陷入验证循环；之后又出现换意图重开同一 finding 的绕过。
#: 尝试次数达到上限后必须返回终态提示。
#: not_reproduced / suspect / refuted 等“结束复核”的写回不计数、不受限。
VERIFY_FINDING_MAX_ATTEMPTS = 3
#: 已被否定/丢弃的终态：不允许无新证据再以 verified 重试（见 proof_gate 新证据门槛）。
_VERIFY_FINDING_NEGATIVE_STATES = frozenset({"not_reproduced", "discarded"})
#: 全局尝试计数 key 的前缀（其后是 task_id.finding_id）。
_VERIFY_GLOBAL_KEY_PREFIX = "verify_finding.attempts.global."


def _verify_attempt_key(task_id: Any, intent_id: Any, finding_id: Any) -> str:
    """同一 (task, intent, finding) 的尝试计数 key（落 settings 表，跨进程存活）。"""
    return (f"verify_finding.attempts.{str(task_id or '')}."
            f"{int(intent_id or 0)}.{int(finding_id or 0)}")


def _verify_attempt_global_key(task_id: Any, finding_id: Any) -> str:
    """同一 (task, finding) 跨意图合计的尝试计数 key（与 per-intent 计数并存）。"""
    return (f"{_VERIFY_GLOBAL_KEY_PREFIX}{str(task_id or '')}."
            f"{int(finding_id or 0)}")


def _verify_attempt_int(value: Any) -> int:
    """尽力把缓存/settings 值转成非负整数；坏值按 0 处理。"""
    try:
        parsed = int(value or 0)
    except (TypeError, ValueError):
        try:
            parsed = int(json.loads(str(value)))
        except Exception:
            parsed = 0
    return max(0, parsed)


def _cached_verify_attempts(ctx: "ToolContext") -> dict[str, int]:
    """本上下文内存里的尝试计数（settings 写失败时的兜底）。"""
    try:
        raw = ctx.extra.get("_verify_attempts")
    except Exception:
        raw = None
    if not isinstance(raw, dict):
        return {}
    out: dict[str, int] = {}
    for key, value in raw.items():
        count = _verify_attempt_int(value)
        if count:
            out[str(key)] = count
    return out


async def _verify_finding_state(ctx: "ToolContext", finding_id: int) -> str:
    """读取 finding 当前 verify_state；读不到/异常返回空串（不阻断正常验证）。"""
    try:
        row = await ctx.store._fetchone(
            "SELECT verify_state FROM findings WHERE task_id=? AND id=?",
            (ctx.task_id, int(finding_id or 0)))
    except Exception:
        return ""
    if row is None:
        return ""
    try:
        return str(row["verify_state"] or "").strip().lower()
    except (KeyError, IndexError, TypeError):
        try:
            return str(dict(row).get("verify_state") or "").strip().lower()
        except Exception:
            return ""


async def _verify_attempt_count(ctx: "ToolContext", finding_id: int) -> int:
    """已用尝试次数：优先持久化值，并与本上下文内存计数取较大值。"""
    key = _verify_attempt_key(ctx.task_id, ctx.intent_id, finding_id)
    cached = _cached_verify_attempts(ctx).get(key, 0)
    persisted = 0
    try:
        persisted = _verify_attempt_int(await ctx.store.get_setting(key, 0))
    except Exception:
        persisted = 0
    return max(cached, persisted)


async def _verify_attempt_total_count(ctx: "ToolContext", finding_id: int) -> int:
    """同一 (task, finding) 跨意图合计的 verified 尝试次数。

    全局 key 与各 per-intent key 记录的是同一批尝试（每次 verified 尝试两者同时 +1），
    所以读取时取 ``max(global, 各 per-intent 计数之和)``，**不能把两者相加**，
    否则会重复计数。这样既能覆盖只写了 per-intent 旧数据的库，也能容忍其中一侧
    写入失败。
    """
    fid = int(finding_id or 0)
    tid = str(ctx.task_id or "")
    gkey = _verify_attempt_global_key(tid, fid)
    per_prefix = f"verify_finding.attempts.{tid}."

    def _is_per_intent_key(key: str) -> bool:
        if key == gkey or not key.startswith(per_prefix):
            return False
        parts = key[len(per_prefix):].split(".")
        if len(parts) != 2 or not parts[0].isdigit():
            return False
        try:
            if int(parts[1]) != fid:
                return False
        except (TypeError, ValueError):
            return False
        return True

    cached = _cached_verify_attempts(ctx)
    cached_global = cached.get(gkey, 0)
    cached_intents = sum(
        count for key, count in cached.items()
        if _is_per_intent_key(key))

    persisted_global = 0
    try:
        persisted_global = _verify_attempt_int(await ctx.store.get_setting(gkey, 0))
    except Exception:
        persisted_global = 0
    persisted_intents = 0
    try:
        rows = await ctx.store._fetchall(
            "SELECT key, value FROM settings WHERE key LIKE ?",
            ("verify_finding.attempts.%",)) or []
    except Exception:
        rows = []
    for row in rows:
        try:
            key = str(row["key"] or "")
            value = row["value"]
        except (KeyError, IndexError, TypeError):
            try:
                as_dict = dict(row)
                key = str(as_dict.get("key") or "")
                value = as_dict.get("value")
            except Exception:
                continue
        if _is_per_intent_key(key):
            persisted_intents += _verify_attempt_int(value)
    return max(cached_global, cached_intents, persisted_global, persisted_intents)


async def _write_verify_attempt_counters(ctx: "ToolContext", finding_id: int,
                                         per_n: int, total_n: int) -> None:
    """把 per-intent 与 global 计数写入 settings（调用方负责串行化/回滚）。"""
    key = _verify_attempt_key(ctx.task_id, ctx.intent_id, finding_id)
    gkey = _verify_attempt_global_key(ctx.task_id, finding_id)
    store = ctx.store
    db = getattr(store, "db", None)
    if db is None:
        # 轻量假 store（单测）没有 db 连接：退回 set_setting，失败忽略。
        for attempt_key, count in ((key, per_n), (gkey, total_n)):
            try:
                await store.set_setting(attempt_key, count)
            except Exception:
                pass
        return
    from qsight.db.base import now as _db_now

    ts = _db_now()
    try:
        for attempt_key, count in ((key, per_n), (gkey, total_n)):
            await db.execute(
                "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                " updated_at=excluded.updated_at",
                (attempt_key, json.dumps(count), ts))
        await db.commit()
    except Exception:
        with contextlib.suppress(Exception):
            await db.rollback()
        raise


async def _reserve_verify_attempt(ctx: "ToolContext", finding_id: int) -> dict[str, Any]:
    """原子地检查 per-intent / 跨意图全局上限；放行时两个计数同时 +1。

    返回 ``{"allowed", "reason", "attempts", "total"}``；``reason`` 为
    ``per_intent``（保留原提示）或 ``global``（跨意图终态提示）。检查与自增在
    store 写锁内完成，避免多个意图并发验证同一 finding 时同时通过上限检查。
    """
    fid = int(finding_id or 0)

    async def _reserve() -> dict[str, Any]:
        attempts = await _verify_attempt_count(ctx, fid)
        if attempts >= VERIFY_FINDING_MAX_ATTEMPTS:
            return {"allowed": False, "reason": "per_intent",
                    "attempts": attempts, "total": 0}
        total = await _verify_attempt_total_count(ctx, fid)
        if total >= VERIFY_FINDING_MAX_ATTEMPTS:
            return {"allowed": False, "reason": "global",
                    "attempts": attempts, "total": total}
        per_n = attempts + 1
        total_n = total + 1
        try:
            cache = ctx.extra.setdefault("_verify_attempts", {})
            cache[_verify_attempt_key(ctx.task_id, ctx.intent_id, fid)] = per_n
            cache[_verify_attempt_global_key(ctx.task_id, fid)] = total_n
        except Exception:
            pass
        try:
            await _write_verify_attempt_counters(ctx, fid, per_n, total_n)
        except Exception:
            pass
        return {"allowed": True, "reason": "", "attempts": per_n, "total": total_n}

    lock = getattr(ctx.store, "_write_lock", None)
    if lock is not None and getattr(ctx.store, "db", None) is not None:
        if getattr(lock, "inside", False):
            # 调用方已持有 store 写锁（非重入）：直接执行，避免自锁。
            return await _reserve()
        async with lock:
            return await _reserve()
    return await _reserve()


def _verify_negative_reopen_rejection(
        finding_id: int, state: str, gate: dict[str, Any]) -> str:
    """否定终态下缺少“否定之后的新证据”时的可执行拒绝提示。"""
    fid = int(finding_id or 0)
    neg_at = str(gate.get("negated_at") or "")
    neg_src = str(gate.get("negated_at_source") or "")
    exchange_ids = list(gate.get("exchange_ids") or [])
    newer = list(gate.get("newer_ids") or [])
    older = list(gate.get("older_ids") or [])
    invalid = list(gate.get("invalid_ids") or [])
    lines = [
        f"已否定，不要重复验证：finding #{fid} 已是 {state}（终态），"
        "本次 result=verified 已被拒绝，未写入任何状态、未记 proof gap。",
    ]
    if neg_at:
        lines.append(
            f"最近一次否定时间：{neg_at}（来源：{neg_src or '未知'}）；"
            "要以 verified 重开，evidence_exchange_ids 必须指向 ts 严格晚于该时间的 exchange。")
    else:
        lines.append(
            "无法确定最近一次否定时间（缺少可解析的 `复核发现 #<id>：not_reproduced` activity，"
            "且 findings.updated_at / created_at 不可用），按“无新证据”处理，拒绝重开。")
    if not exchange_ids:
        lines.append("本次未提供 evidence_exchange_ids（新证据）。")
    else:
        if older:
            lines.append(
                f"旧证据（exchange ts 不晚于否定时间或无法解析）："
                f"{', '.join('#' + str(x) for x in older[:8])}。")
        if invalid:
            lines.append(
                f"无效证据（exchange 不存在或不属于本任务）："
                f"{', '.join('#' + str(x) for x in invalid[:8])}。")
        if not newer:
            lines.append("本次提供的 evidence_exchange_ids 中没有任何一条是否定之后新产生的 exchange。")
    lines.append(
        "请提供新 exchange（evidence_exchange_ids，且该 exchange 的 ts 必须晚于最近否定时间）"
        "或另建新 finding/人工复核；通过新证据门槛后仍需走原有 "
        "positive/negative/oracle/proof_level/evidence_quotes 证明门禁，不会放宽。")
    return "\n".join(lines)


def build_worker_tools(ctx: ToolContext) -> list[BaseTool]:
    """worker 的全部工具（含 toolkit/arsenal 注册表 + MCP 远端工具）。"""
    from qsight import skills as _skills
    from qsight.core import blackboard as _bb
    from qsight.rag import search as _rag_search

    # ---------------- HTTP ----------------
    async def http_request(url: str = "", method: str = "GET", body: str = "",
                           headers: dict[str, str] | None = None,
                           credential_id: int = 0, session_id: str = "",
                           anonymous: bool = False,
                           compare_with: str = "", force: bool = False,
                           allow_placeholders: bool = False, follow_redirects: bool = True,
                           timeout_s: int = 30, urls: list[str] | None = None,
                           detail: str = "full", files: Any = None,
                           fields: dict[str, str] | None = None,
                           **_: Any) -> str:
        """发一次真实 HTTP 请求（范围校验/凭据注入/去重台账/落盘都在里面）。

        `files` / `fields`：**multipart 由工具构造**（docs/201 P1-1）。
        手搓 boundary 是 09 号整轮 400 的根因（`Did not find CR at end of boundary`），
        所以这里直接接住：给 `files={"project": "<内容>"}` 或
        `files=[{"field":"project","filename":"a.zip","content":"..."}]`。

        TLS：legacy renegotiation 会自动用原生 OP_LEGACY_SERVER_CONNECT 重试一次
        （默认仍校验证书，除非本题已启用不校验证书策略），无需改用 bash/curl。
        """
        from qsight.core import hints as _hint

        url = str(url or "").strip()
        if not url:
            return ("ERROR: 需要 url：单条必须传完整 url（如 https://host/path）；"
                    "批量用 urls=[...]")
        # 授权渗透的只读安全模式：禁止对目标做删改（本地分析仍可执行）。
        from qsight.core import safety as _safety
        if (await _safety.is_read_only(ctx.store, ctx.task_id)
                and _safety.mutating_http_method(method)):
            return (f"[只读安全模式] 禁止 {str(method or 'GET').upper()} {url[:100]}："
                    "授权渗透当前仅允许 GET/HEAD/OPTIONS。请用只读回显验证，"
                    "不要删除/修改目标数据；需要扩权/改状态先走人工审批。")
        if files:
            body, headers = _build_multipart(files, fields or {}, dict(headers or {}),
                                             method=method)
        with contextlib.suppress(Exception):
            from qsight.core import stealth as _stealth_gate
            _sd = await _stealth_gate.before_request(ctx.store, ctx.task_id, url)
            if _sd > 0:
                await asyncio.sleep(min(float(_sd), 10.0))
        if urls:
            got = await build_worker_tools._batch(urls, method, body, headers, timeout_s)
            return got
        # 容器换号后旧地址作废（docs/197 P0-3）：出网前按 addr_map 纠正，
        # 而不是拿着死地址反复请求（29/01/34 都栽在这）。
        with contextlib.suppress(Exception):
            from qsight.core import targets as _tg

            url = _tg.remap(url, await _tg.load_map(ctx.store, ctx.task_id))
        # 任务级出网门禁（fail-closed）：tasks.scope + 手工 task_scope + settings 敏感开关。
        _eg = await task_egress_decision(
            ctx.store, ctx.task_id, url, settings=getattr(ctx, "settings", None))
        _eg_approved = False
        if not _eg.allowed:
            if _eg.approval_required:
                # 范围外目标走现有 operator handoff 引擎：持久化记录（phase=egress），
                # 只有操作员批准过同一 host+port 才放行；pending/denied/handed_back 一律拒绝。
                from qsight.core.egress_approval import request_egress_approval

                _eg_approved, _eg_rec = await request_egress_approval(
                    ctx.store, ctx.task_id, _eg, intent_id=ctx.intent_id)
                if not _eg_approved:
                    _hid = str((_eg_rec or {}).get("id") or "")
                    _hstatus = str((_eg_rec or {}).get("status") or "")
                    with contextlib.suppress(Exception):
                        _note = f"egress_approval:{_eg.code}"
                        if _hid:
                            _note += f":{_hid}"
                        await ctx.store.record_tool_run(
                            ctx.task_id, ctx.intent_id, "http_request", False, 0,
                            "deny", _note, target=_host_of(url))
                    if _hstatus == "pending":
                        return (f"[越界·等待人工审批] `{url[:90]}` 不在当前任务出网范围"
                                f"（{denial_text(_eg)}）。\n"
                                f"已登记人工审批单 `{_hid}`（phase=egress, status=pending），"
                                "批准前不会发出任何请求。\n"
                                "操作员可在「操作员接管」队列批准或拒绝；批准后重试本请求即可。")
                    if _hstatus:
                        return (f"[越界·审批未通过] `{url[:90]}` 不在当前任务出网范围"
                                f"（{denial_text(_eg)}）。\n"
                                f"该目标的人工审批单 `{_hid}` 状态为 {_hstatus}，不会出网。\n"
                                "请改用范围内的目标；如确属本题资产，让操作员把它纳入任务范围"
                                "（add_task_scope）后再试。")
                    return (f"[越界·egress] `{url[:90]}` 不在当前任务出网范围"
                            f"（{denial_text(_eg)}）。\n"
                            "人工审批记录当前不可用（fail-closed），请求未发出。")
            else:
                _host = _host_of(url)
                return (f"[越界·egress] `{url[:90]}` 不在当前任务出网范围"
                        f"（{denial_text(_eg)}）。\n"
                        f"如果这个主机是本题自带的，用 `add_task_scope(values=[\"{_host}\"])` "
                        "纳入后再试；内网/回环/云元数据等敏感地址需要显式允许，不能靠扩权绕过。")
        try:
            ctx.policy.check_url(url)
        except ScopeViolation as exc:
            if not _eg_approved:
                # 越界要给出**可执行的下一步**（docs/194 P0-B）：旧文案只说"记 fact 说明需扩权"，
                # 而扩权工具当时根本没进 worker 的工具表 —— 38 号 11 次撞墙后只能放弃，
                # 而它的正解就在那个域名上（finding 已 verified）。
                _host = str(url).split("//")[-1].split("/")[0].split(":")[0]
                return (f"[越界·需裁决] `{url[:90]}` 不在当前授权范围（{exc}）。\n"
                        f"如果这个主机是**本题自带的**（题面提到、或页面/JS 里出现），"
                        f"直接把它纳进来即可：`add_task_scope(values=[\"{_host}\"])`。\n"
                        "其它选择：1) 换等价入口；2) 把结论写成 fact 说明需扩权；3) 放弃这个方向。")
            # 已批准出网例外：旧 ScopePolicy 的同一范围判断让位于持久化审批记录；
            # 真正的逐跳门禁仍由 _egress_guard 按 egress 策略 + 审批记录复核。
        # 同主机凭据自动附带（docs/137 P0-4）
        real_headers = dict(headers or {})
        try:
            _cred_id = int(credential_id or 0)
        except Exception:
            _cred_id = 0
        if anonymous:
            # Anonymous baseline is a security-critical identity context:
            # never auto-attach captured cookies / Authorization / session.
            _cred_id = 0
            session_id = ""
            real_headers = {k: v for k, v in real_headers.items()
                            if k.lower() not in ("authorization", "cookie")}
        # docs/326 P0-1：显式凭据先检查当前 token 是否过期；过期则先自动重登（最多 1 次）。
        _cred_state: dict[str, Any] = {}
        if _cred_id:
            with contextlib.suppress(Exception):
                _cred_state = await _credlife.preflight(ctx, _cred_id, url=url)
        if _cred_id and _cred_state.get("error") and not _cred_state.get("ok"):
            return (f"ERROR: 凭据 #{_cred_id} 不可用：{_cred_state.get('error')}"
                    "（先 list_credentials 确认；不要用旧/别的任务的 credential id 重放）")
        if not anonymous:
            with contextlib.suppress(Exception):
                real_headers = await _sessions.auto_headers(ctx, url, real_headers,
                                                            credential_id=_cred_id)
        if not anonymous and not _cred_id and real_headers.get("Authorization"):
            # 自动注入的同 host 凭据也走同一生命周期（401 时同样只自动重登一次）。
            with contextlib.suppress(Exception):
                _auth_host = str(url).split("//")[-1].split("/")[0].split(":")[0].lower()
                _picked = _memo(ctx, "identity").get(_auth_host)
                if _picked:
                    _rowp = await ctx.store.get_credential(int(_picked))
                    if _rowp and _rowp.get("task_id") == ctx.task_id:
                        _cred_id = int(_picked)
                        _cred_state = {
                            "credential_id": _cred_id, "auto": True,
                            "token_hash": _credlife.token_hash(_rowp.get("token")),
                            "token_state": _credlife.token_state(_rowp),
                        }
        _live_sess = None
        if session_id:
            try:
                real_headers, _live_sess, _sess_err = _sessions.apply_to_headers(
                    ctx, int(session_id or 0), real_headers)
            except Exception as exc:                           # noqa: BLE001
                return f"ERROR: session_id 无效：{exc}"
            if _sess_err:
                return _sess_err
        hdrs = {"User-Agent": "QSight/0.9"}
        hdrs.update(real_headers)

        led = _ledger(ctx)
        session_fp = ""
        with contextlib.suppress(Exception):
            _cred_fp = f"cred:{credential_id}" if credential_id else ""
            if _cred_id:
                # token 轮换后请求签名必须变化，否则会命中旧 401 的台账记录。
                _cred_fp = f"cred:{_cred_id}:{_cred_state.get('token_hash') or '-'}"
            session_fp = _ledger_mod.session_fp(ctx.extra.get("cookies"),
                                                _cred_fp)
        verb = str(method or "GET").upper()
        sig = _ledger_mod.make_sig(verb, url, body, session=session_fp)
        counts = _memo(ctx, "req_counts")
        counts[sig] = int(counts.get(sig, 0)) + 1
        remembered = (_memo(ctx, "req_summary")).get(sig, "")
        if not force and verb in getattr(_ledger_mod, "IDEMPOTENT", {"GET", "HEAD"}):
            with contextlib.suppress(Exception):
                hit = led.get(sig) or await _ledger_from_db(led, sig)
                if hit is not None:
                    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_request",
                                                    True, 0, "allow", "ledger_hit",
                                                    target=_host_of(url))
                    return (f"[台账命中 #{hit.exchange_id}] 同一请求 {hit.age()} 秒前打过，本次未出网。\n"
                            f"上次结果：{hit.summary}\n"
                            f"要全文 → traffic_get(exchange_id={hit.exchange_id})；"
                            f"确实要重发 → force=True")
        if counts[sig] > 3 and not force:
            await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_request", True, 0,
                                            "allow", "duplicate_replay", target=_host_of(url))
            from qsight.core import replay as _replay

            return await _replay.replay(ctx.store, led, sig, counts, remembered)
        # force 也不是无限通行证（docs/173 收尾）：同一请求手打 force 超过 2 次
        # 说明它在原地打转，直接拒掉并给出"该换什么"。
        if force and not (getattr(ctx, "extra", None) or {}).get("_oracle_probe"):
            _fc = _memo(ctx, "force_counts")
            _fc[sig] = int(_fc.get(sig, 0)) + 1
            if int(_fc[sig]) > 2:
                await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_request", True,
                                                0, "allow", "force_capped", target=_host_of(url))
                return ("[拒绝] 同一请求已经 force 重发 2 次，第 3 次不再出网 —— "
                        "同样的输入不会有不同的输出。\n"
                        f"上次结果：{remembered or '（见 traffic_search）'}\n"
                        "要新信息，改的是**输入**：换 `credential_id`（身份）、换 method、"
                        "换参数名/类型、换端点（`list_untested_assets`），或换端口（`port_scan`）。")

        started = time.monotonic()
        _auth_note = str(_cred_state.get("note") or "")
        # Per-credential validity: a candidate/expired cookie is NOT an
        # authenticated session.  The task kept calling candidate admin #605
        # "valid" and probing backend pages that only returned the login page.
        try:
            _crow = _cred_state.get("row") if isinstance(_cred_state, dict) else None
            _cmeta = json.loads((_crow or {}).get("meta") or "{}") if isinstance(_crow, dict) else {}
        except Exception:
            _cmeta = {}
        _cst = str(_cmeta.get("session_status") or "").strip().lower()
        if _cred_id and (_cst in ("candidate", "expired", "stale")
                        or _cmeta.get("session_valid") is False):
            _auth_note = ((_auth_note + "\n") if _auth_note else "") + (
                f"[凭据状态] 凭据 #{_cred_id} 是 {_cst or 'invalid'}"
                f"（session_valid={_cmeta.get('session_valid')}），不是有效认证会话；"
                "本次响应不能当作“已登录/admin 会话”证据。先重新登录并验证 Set-Cookie/认证后页面。")
        _used_legacy_tls = False
        try:
            # 原生 TLS legacy renegotiation 兼容（docs/329）：仅该 host 自动重试一次。
            resp, _used_legacy_tls = await _tls_native.request_with_fallback(
                ctx, verb, url, headers=hdrs,
                content=body.encode() if body else None,
                follow_redirects=follow_redirects,
                timeout=float(timeout_s or 30))
        except _tls_native.LegacyRetryFailed as exc:
            # 原错误仍按 tool_tls 记；附上原生重试的真实原因，不写成目标不可达。
            _tls_out = await _concl.net_conclusion(
                ctx, "http_request", *_split_host(url), exc.original,
                int((time.monotonic() - started) * 1000))
            return _tls_out + _tls_native.retry_failed_note(ctx, exc)
        except EgressDenied as exc:
            _d = exc.decision
            with contextlib.suppress(Exception):
                await ctx.store.record_tool_run(
                    ctx.task_id, ctx.intent_id, "http_request", False,
                    int((time.monotonic() - started) * 1000), "deny",
                    f"egress:{_d.code}", target=_host_of(url))
            return (f"[越界·egress] `{url[:90]}` 请求被任务出网策略拦截"
                    f"（{denial_text(_d)}）。")
        except Exception as exc:                                    # noqa: BLE001
            if _concl.is_tls_layer_error(exc):
                # docs/326 扩展：legacy renegotiation / ConnectError TLS 是工具层 TLS 失败，
                # 不是证书不匹配（切 _insecure 修不好），更不能写成"目标不可达"。
                _tls_out = await _concl.net_conclusion(
                    ctx, "http_request", *_split_host(url), exc,
                    int((time.monotonic() - started) * 1000))
                return _tls_out + _tls_native.established_tip(ctx, _host_of(url))
            if _is_tls_error(str(exc)):
                ctx.extra["_insecure"] = True
                alt = _alt_scheme(url)
                tip = (f"\n协议/证书不匹配：已切到「不校验证书」模式，可直接重试；"
                       + (f"也可以换协议试 `{alt}`。" if alt else ""))
                tip += _tls_native.established_tip(ctx, _host_of(url), insecure_after=True)
                await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_request",
                                                False, int((time.monotonic() - started) * 1000),
                                                "allow", f"tls: {type(exc).__name__}",
                                                target=_host_of(url))
                return f"ERROR: {type(exc).__name__}: {str(exc)[:200]}{tip}"
            if _is_proto_error(exc):
                # 端口通了但**不是 HTTP**（无状态行）：直接指向协议工具（docs/186 P2-2）。
                # 实测 bctf2026-02：8300 是裸 TCP 菜单，GET 打了 3 次 RemoteProtocolError。
                _h, _p = _split_host(url)
                await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_request", True,
                                                0, "conclusion", "not_http", target=_host_of(url))
                return (f"[不是 HTTP 服务] `{url[:80]}` 连上了但**没有 HTTP 状态行**"
                        f"（{type(exc).__name__}）。这不是工具坏了，是协议不对：\n"
                        f"  ① `tcp_probe(host=\"{_h}\", port={_p})` 看 banner / 菜单；\n"
                        f"  ② 需要多轮交互 → `session_open(protocol=\"tcp\", host=..., port=...)` "
                        "再 `session_send`；\n"
                        "  ③ 若是 RPC 类服务（JSON-RPC/以太坊），用 `http_request` 打 **POST /**，"
                        "body 用标准 RPC 方法（如 eth_blockNumber），不要用 GET 猜路径。\n"
                        "不要把它记成“工具不可用”，也不要继续用 GET 试。")
            if _is_conn_error(exc):
                # 协议/端口自适应（docs/166）：同一 host 连续传输层失败 → 别再加 HTTP，
                # 直接给出"换层"的可执行命令。实测 c-09 对 7860 打了 64 次、成功 0 次。
                # docs/326：超时是**工具层/传输层**证据，不是"目标没有服务"——不计入
                # http_fail_streak，也不写"HTTP 层不可用"结论；交给 net_conclusion 给出换传输层 fallback。
                _to_exc = bool(getattr(_concl, "is_timeout", lambda _e: False)(exc))
                if _to_exc:
                    return await _concl.net_conclusion(
                        ctx, "http_request", *_split_host(url), exc,
                        int((time.monotonic() - started) * 1000))
                _hk = _host_of(url)
                _fail = _memo(ctx, "http_fail_streak")
                _fail[_hk] = int(_fail.get(_hk, 0)) + 1
                _n = _fail[_hk]
                _out = await _concl.net_conclusion(ctx, "http_request", *_split_host(url), exc,
                                                   int((time.monotonic() - started) * 1000))
                if _n >= 3:
                    _h, _p = _split_host(url)
                    with contextlib.suppress(Exception):
                        await ctx.store.record_fact(
                            ctx.task_id, ctx.intent_id,
                            f"{_hk} 的 HTTP 层不可用（连续 {_n} 次传输层失败）",
                            f"改打端口/协议：port_scan(\"{_h}\") → tcp_probe(host=\"{_h}\", port=<开放端口>)；"
                            "不要把同一个 host 的 HTTP 请求再发一遍。", synthetic=True)
                    _out += (f"\n**换层**：这个 host 的 HTTP 已经连续 {_n} 次失败 → "
                             f"`port_scan(\"{_h}\")` 看真实开放端口，"
                             f"`tcp_probe(host=\"{_h}\", port=<端口>)` 直接对话协议层。")
                return _out
            await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "http_request", False,
                                            int((time.monotonic() - started) * 1000),
                                            "allow", f"{type(exc).__name__}: {exc}"[:200],
                                            target=_host_of(url))
            return f"ERROR: {type(exc).__name__}: {str(exc)[:200]}"

        text = resp.text or ""
        ms = int((time.monotonic() - started) * 1000)
        # docs/326 P0-1：401（token 过期）→ 自动重登一次并用同一凭据的新 token 重放。
        if int(getattr(resp, "status_code", 0) or 0) == 401 and _cred_id and not _cred_state.get("refreshed"):
            _relog: dict[str, Any] = {}
            with contextlib.suppress(Exception):
                _relog = await _credlife.handle_401(ctx, _cred_id, body_text=text)
            if _relog.get("relogin"):
                with contextlib.suppress(Exception):
                    _newrow = await ctx.store.get_credential(_cred_id)
                    _cred_state["token_hash"] = _credlife.token_hash((_newrow or {}).get("token"))
                    _cred_state["token_state"] = _credlife.token_state(_newrow)
                _cred_state["refreshed"] = True
                _replay_headers = dict(headers or {})
                with contextlib.suppress(Exception):
                    _replay_headers = await _sessions.auto_headers(
                        ctx, url, _replay_headers, credential_id=_cred_id)
                if _live_sess is not None:
                    _replay_headers, _, _ = _sessions.apply_to_headers(
                        ctx, int(session_id or 0), _replay_headers)
                _replay_hdrs = {"User-Agent": "QSight/0.9"}
                _replay_hdrs.update(_replay_headers)
                try:
                    resp, _replay_legacy = await _tls_native.request_with_fallback(
                        ctx, verb, url, headers=_replay_hdrs,
                        content=body.encode() if body else None,
                        follow_redirects=follow_redirects,
                        timeout=float(timeout_s or 30))
                    _used_legacy_tls = _used_legacy_tls or _replay_legacy
                    text = resp.text or ""
                    ms = int((time.monotonic() - started) * 1000)
                    hdrs = _replay_hdrs
                    real_headers = _replay_headers
                    _portal = ((_relog.get("meta") or {}).get("portal") or "-")
                    _auth_note = (f"[认证重放] 凭据 #{_cred_id} 返回 401 → 已用保存的账号"
                                  f"自动重登 1 次（同一 portal={_portal}），并用新 token 重放 → "
                                  f"HTTP {resp.status_code}。")
                    if int(resp.status_code) == 401:
                        _auth_note += "重登后仍 401 → 这是权限/接口拒绝，不是 token 过期。"
                    elif int(resp.status_code) < 400:
                        _auth_note += "认证后请求成功；立即记录响应差异/证据。"
                except Exception as exc:                    # noqa: BLE001
                    _auth_note = (f"[认证重放] 自动重登成功，但重放请求异常："
                                  f"{type(exc).__name__}: {str(exc)[:120]}")
            else:
                _reason = _relog.get("error") or "未尝试"
                _auth_note += (f"[认证] 凭据 #{_cred_id} 返回 401，自动重登未完成：{_reason}。"
                               "若 token 已过期，此 401 不能当作权限拒绝。")
        if int(getattr(resp, "status_code", 0) or 0) == 401 and _cred_id and _cred_state.get("refreshed") \
                and "重登后仍 401" not in _auth_note and "[认证重放]" not in _auth_note:
            _auth_note += "\n[认证] 当前 token 是刚重登取得仍 401 → 判定为权限/接口拒绝，不是 token 过期。"
        # 会话失效的另一种常见形态：HTTP 200 但返回登录页（PHP/ASP.NET 后台）。
        # 这不能被当作“认证后 200”。用 candidate/expired 凭据访问后台时，
        # 自动尝试保存的登录配方一次，并明确标记仍未建立有效会话。
        _login_path = bool(re.search(
            r"/(?:login|signin|log-in|sign_in)\b|phpmyadmin/login", str(url), re.I))
        _login_page_re = re.compile(
            r"<title>[^<]*(?:登录|Login|Sign\s*in)|用户名或密码错误|请先登录|您还未登录", re.I)
        _login_like = bool(_cred_id and not _login_path
                           and _login_page_re.search(text[:6000]))
        if _login_like:
            if not _cred_state.get("refreshed"):
                _lp_lg: dict[str, Any] = {}
                with contextlib.suppress(Exception):
                    _lp_lg = await _credlife.relogin(ctx, _cred_id, reason="login_page_response")
                if _lp_lg.get("ok"):
                    _cred_state["refreshed"] = True
                    with contextlib.suppress(Exception):
                        _newrow = await ctx.store.get_credential(_cred_id)
                        _cred_state["token_hash"] = _credlife.token_hash((_newrow or {}).get("token"))
                        _cred_state["token_state"] = _credlife.token_state(_newrow)
                    _auth_note += (f"\n[认证重放] 凭据 #{_cred_id} 返回登录页 → 已用保存的账号"
                                   "自动重登 1 次；下一次请求将使用新会话（本次响应仍是登录页，请重放）。")
                else:
                    _auth_note += (f"\n[认证失效] 凭据 #{_cred_id} 返回登录页，自动重登未完成："
                                   f"{_lp_lg.get('error') or '未尝试'}；该凭据不是有效认证会话，"
                                   "本次 200 登录页不能当作后台/认证后访问证据。")
                    with contextlib.suppress(Exception):
                        from qsight.core import credential_state as _cs_lp
                        await _cs_lp.set_status(
                            ctx.store, ctx.task_id, _cred_id, "candidate",
                            reason="login_page_response; relogin failed")
            else:
                _auth_note += (f"\n[认证失效] 凭据 #{_cred_id} 重登后仍返回登录页；"
                               "未建立有效会话，不能当作后台/认证后访问证据。")
                with contextlib.suppress(Exception):
                    from qsight.core import credential_state as _cs_lp2
                    await _cs_lp2.set_status(
                        ctx.store, ctx.task_id, _cred_id, "candidate",
                        reason="login_page_after_relogin")
        # docs/83 http 会话：把本次响应的 Set-Cookie 写回会话（跨意图复用登录态）。
        if _live_sess is not None:
            with contextlib.suppress(Exception):
                _new_ck = _sessions._cookie_pairs(resp.headers)
                await _sessions.flush(ctx, _live_sess, _new_ck, int(session_id))
        eid = 0
        with contextlib.suppress(Exception):
            # 报文头也落库（docs/196）：前端要展示"能直接粘进 Burp 重放"的完整数据包。
            # add_exchange 是 kw-only，两个 header 参数都要显式传（第 3 次签名漂移了，
            # 所以这里仍然包在 suppress 外层，但账已经记进 docs/196）。
            _reqh = "\n".join(f"{k}: {v}" for k, v in (hdrs or {}).items())
            _resph = "\n".join(f"{k}: {v}" for k, v in dict(resp.headers or {}).items())
            eid = await ctx.store.add_exchange(
                task_id=ctx.task_id, intent_id=int(ctx.intent_id or 0), method=verb,
                url=url, status=resp.status_code, req_body=body or "", resp_body=text,
                req_headers=_reqh, resp_headers=_resph)
        # 可交互面落库（docs/88）：响应的 form/param 是下一轮 http_scan 的真实靶点，
        # 不能只把计数给模型看。资产写入失败不影响本次响应返回。
        _surf: dict[str, Any] = {}
        _rurl = str(getattr(resp, "url", "") or url)
        with contextlib.suppress(Exception):
            _ep = _rurl.split("?", 1)[0]
            await ctx.store.insert_assets(
                ctx.task_id, [{"type": "endpoint", "value": _ep, "url": _ep}], ctx.intent_id)
        _ctype = str((resp.headers or {}).get("content-type") or "").lower()
        if int(resp.status_code or 0) < 400 and (
                "html" in _ctype or "<form" in (text or "") or "<script" in (text or "")):
            with contextlib.suppress(Exception):
                from qsight.core.tools_probe import _surface_assets as _to_assets

                _surf = _surface_mod.surface(text or "", _rurl) or {}
                _sa = _to_assets(_surf)
                if _sa:
                    await ctx.store.insert_assets(ctx.task_id, _sa[:24], ctx.intent_id)
        with contextlib.suppress(Exception):
            _memo(ctx, "req_summary")[sig] = f"HTTP {resp.status_code} · {len(text)}B · {url[:80]}"
            led.put(sig, exchange_id=eid, status=int(resp.status_code or 0),
                    summary=_memo(ctx, "req_summary")[sig],
                    size=len(text or ""), ms=ms)
            # 存活入口台账（docs/164）：闸门被触发时用它给出"从这里继续"
            if resp.status_code < 400:
                live = _memo(ctx, "live_urls")
                key = url.split("#", 1)[0]
                if key in live:
                    live.remove(key)
                live.insert(0, key)
                del live[12:]
        with contextlib.suppress(Exception):
            _endpoints.note(ctx, verb, url, resp.status_code, text, body)
        # 客观增益（docs/214 P0-3 / 216 P0-C）：新路径 +2、已知路径的新 2xx +1、
        # **同一路径出现新的响应指纹 +2**（越权/布尔注入就是靠这个信号，旧口径不算它）。
        with contextlib.suppress(Exception):
            from qsight.core import recall as _rc

            _pth = str(url).split("//", 1)[-1].split("/", 1)[-1].split("?")[0]
            _sigs = _memo(ctx, "resp_sigs")
            _skey = _pth[:120]
            _sig = f"{resp.status_code}|{len(text)}|{hash(text[:400])}"
            _seen_sig = _sigs.get(_skey)
            if resp.status_code < 400:
                if _rc.seen_path(ctx, _pth):
                    _rc.mark_gain(ctx, "resp")
                else:
                    _rc.mark_gain(ctx, "newpath", 2)
            if _seen_sig is None:
                _sigs[_skey] = _sig
            elif _seen_sig != _sig:
                _sigs[_skey] = _sig
                _rc.mark_gain(ctx, "diff", 2)
                _sig_changed = True
            else:
                _sig_changed = False
        # 候选发现（docs/218 P0-4）：worker 从不调 report_finding（全场 0 次），
        # 那就从**流量**里反推：同一路径响应指纹变化 + 正文出现敏感字段 → 自动生成 candidate。
        with contextlib.suppress(Exception):
            if locals().get("_sig_changed"):
                await _auto_cand(ctx, url, verb, resp.status_code, text)
        await ctx.store.record_tool_run(
            ctx.task_id, ctx.intent_id, "http_request", True, ms, "allow",
            _tls_native.tool_run_note(_used_legacy_tls), target=_host_of(url))
        head = _surf or (_surface_mod.surface(text, url) if text else {})
        head_txt = _surface_mod.surface_text(head) if head else ""
        # 路径级零增益提示（docs/197 P2）：同一 (path, status, 长度) 已经出现 ≥5 次，
        # 说明这条路径再怎么打也不会有新信息 —— 换维度或换链，别换措辞。
        _zg = ""
        with contextlib.suppress(Exception):
            from urllib.parse import urlsplit as _us

            _p = _us(url)
            _path_q = (_p.path or "/") + (f"?{_p.query}" if _p.query else "")
            _gb = _memo(ctx, "gain_book")
            _gk = f"{verb} {_path_q[:60]}|{resp.status_code}|{len(text)}"
            _gb[_gk] = int(_gb.get(_gk, 0)) + 1
            if _gb[_gk] in (5, 8, 12):
                _zg = (f"\n\n[零增益 ×{_gb[_gk]}] `{_path_q[:60]}` 已经 {_gb[_gk]} 次"
                       f"返回同样的 {resp.status_code}/{len(text)}B。同样的输入不会有新输出：\n"
                       "  · 换维度：method / 参数名 / 参数位置（body↔query↔header）/ 编码 / 身份；\n"
                       "  · 或换一条链：`list_findings` 看哪条漏洞只差最后一步。")
        head_txt += _zg
        if _auth_note:
            head_txt += "\n" + _auth_note
        # Response-level check: using a credential but getting the login page is
        # not authenticated access; make that explicit instead of letting a 200
        # login page become a "valid session" fact.
        with contextlib.suppress(Exception):
            if _cred_id and re.search(
                    r"<title>[^<]*(?:登录|Login|Sign\s*in)|用户名或密码错误|请先登录|您还未登录",
                    text[:6000], re.I):
                head_txt += ("\n[认证失败] 使用凭据 #" + str(_cred_id)
                             + " 得到的响应是登录页/登录错误；该凭据未建立有效会话，"
                               "不能当作认证后/admin 访问。")
        if _used_legacy_tls:
            head_txt += _tls_native.used_legacy_note(ctx)
        # 失败累积换层（docs/167）：任何 <400 之外的结果都算这个 host 的失败
        # （4xx/5xx/空响应），连续 3 次就要求换协议层。c-09 实测 64 次请求 0 成功、
        # 却一次 tcp_probe 都没发 —— 因为旧判据只认"传输层异常"。
        _hk2 = _host_of(url)
        _fs = _memo(ctx, "http_fail_streak")
        if resp.status_code >= 400 or not (text or "").strip():
            _fs[_hk2] = int(_fs.get(_hk2, 0)) + 1
        else:
            _fs[_hk2] = 0
        if _fs[_hk2] >= 3:
            _h2, _p2 = _split_host(url)
            with contextlib.suppress(Exception):
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    f"{_hk2} 的 HTTP 层连续 {_fs[_hk2]} 次无产出（4xx/5xx/空响应）",
                    "换协议层：先 port_scan 看开放端口，再对非 HTTP 端口 tcp_probe；"
                    "不要把同一路径的 HTTP 请求再发一遍。", synthetic=True)
            head_txt += (f"\n**换层**：{_hk2} 已连续 {_fs[_hk2]} 次 HTTP 无产出。"
                         f"下一步 `port_scan(\"{_h2}\")` → 对非 80/443 端口 "
                         f"`tcp_probe(host=\"{_h2}\", port=<端口>)`，别再打 HTTP。")
        if str(detail or "").lower() == "summary":
            _body_hash = __import__("hashlib").sha1(
                re.sub(r"\s+", " ", text[:16000]).strip().encode("utf-8", "ignore")).hexdigest()[:12]
            _body_keys = ""
            if text.lstrip().startswith("{"):
                with contextlib.suppress(Exception):
                    _j = __import__("json").loads(text)
                    if isinstance(_j, dict):
                        _body_keys = ",".join(list(_j.keys())[:8])
            return (f"GET {url} -> HTTP {resp.status_code}（{len(text)}B，{ms}ms）"
                    + (f" exchange#{eid}" if eid else "")
                    + f"\n[body] sha1:{_body_hash} keys:{_body_keys}"
                    + f"\n[摘要]{head_txt}")
        body_out = await _spill_output(ctx, text[:6000], tag="http")
        extra = ""
        if compare_with:
            extra = await _compare(url, text, compare_with)
        from qsight.core import recall as _recall
        nxt = _recall.tool_hints(head_txt + text[:2000])
        # 身份捕获（docs/194 P1-F）：登录响应的 Set-Cookie/token 自动落凭据并告知 id。
        # 旧实现里 `sessions.capture` 写好了却**没有任何调用点** —— 35 号明明登录成功
        # （exchange #292 有 Set-Cookie），后面的意图却一直在"返回登录页"里打转。
        _idn = ""
        with contextlib.suppress(Exception):
            # docs/214 P0-1：**响应头必须一起传** —— 旧实现只给响应体，
            # `set-cookie` 全部漏掉（本轮 61 条带会话的响应 → 0 条凭据）。
            _idn = await _sessions.capture(ctx, url, text, headers=resp.headers)
        # 401/403 且凭据是自动注入的 → 提示"这条可能不属于该服务"，并给出下一条候选（docs/204 P1-2）。
        _auth_hint = ""
        with contextlib.suppress(Exception):
            if resp.status_code in (401, 403) and not credential_id and (
                    "Cookie" in real_headers or "Authorization" in real_headers):
                _rows = await ctx.store._fetchall(
                    "SELECT id, label FROM credentials WHERE task_id=? AND endpoint LIKE ?"
                    " ORDER BY id DESC LIMIT 4", (ctx.task_id, f"%{_host_of(url)}%"))
                _others = [f"#{r['id']} {str(r['label'])[:24]}" for r in _rows or []]
                if _others:
                    _auth_hint = (f"\n\n[凭据可能不匹配] 这是自动注入的凭据，返回 {resp.status_code}。"
                                  "同 host 还有：" + "、".join(_others[:3])
                                  + "。换一条试：`http_request(..., credential_id=<id>)`；"
                                    "或重新登录拿新会话（登录响应的 Set-Cookie 会自动登记）。")
        # 可读介质 → 自动找目标物（docs/199 P1-1）：不靠模型自觉。
        # **只扫远端响应**（docs/201 P0-1）：本地文件与命令输出里写着我们自己的占位符。
        _hunt = ""
        with contextlib.suppress(Exception):
            _hunt = await _auto_flag_hunt(ctx, text, where=f"HTTP {resp.status_code} {url[:60]}")
        # 目标一致性（docs/201 P0-2）：这个 host 像不像本题？不像就记账，planner 会避开它。
        with contextlib.suppress(Exception):
            from qsight.core import hypotheses as _hyp

            _goal = await _goal_text(ctx)
            if _goal:
                await _hyp.note_response(ctx.store, ctx.task_id, _host_of(url), text, _goal)
        return (f"{verb} {url} -> HTTP {resp.status_code}（{len(text)}B，{ms}ms）"
                + (f" exchange#{eid}" if eid else "")
                + f"\n[摘要]{head_txt}"
                + f"\n\n{body_out}{extra}{nxt}{_idn}{_hunt}{_auth_hint}")

    async def probe_matrix(url: str = "", param: str = "", values: Any = None,
                           identities: Any = None, methods: Any = None,
                           body_tpl: str = "", timeout_s: int = 20,
                           total_timeout_s: int = 30) -> str:
        """**对照矩阵**：一次跑完"基线 → 换标识 → 换身份 → 换方法"，输出差异表。

        为什么（docs/216 P0-B）：实测通用任务 249 条请求里，**没有一次**做过
        "同一入口换 id / 换身份"的对照 —— 越权、IDOR、布尔注入这三类中高危漏洞
        全靠对照，逐条手打又会被单端点预算和步数预算掐死（每条意图平均只有 5 个请求）。
        这里把 4–8 个对照请求压成**一步**，并在表里直接标出离群行。
        """
        base = str(url or "").strip()
        if not base:
            return ("ERROR: 需要 url：单条必须传完整 url（如 https://host/path）；"
                    "批量用 urls=[...]")
        from urllib.parse import quote as _quote

        _vals = [str(v) for v in (values or []) if str(v) != ""][:8] or [""]
        _ids = [int(i) for i in (identities or [])][:4] or [0]
        _meths = [str(m).strip().upper() for m in (methods or []) if str(m).strip()][:3]
        if not _meths:
            _meths = [""]
        rows: list[dict[str, Any]] = []
        # 单请求与整组矩阵**都**要有墙钟上限：httpx 的超时是 connect/read 分阶段
        # 计时，20s 的单请求 + 串行多行会把一次 probe_matrix 拖到 36s 以上；
        # wait_for 给每次调用和整个矩阵一个硬 deadline，超时立即止损返回已有行。
        _deadline = time.monotonic() + max(1.0, float(total_timeout_s or 30))
        _stop = False
        _timed_out = 0
        _blocked = 0
        _child_gate = bool((ctx.extra or {}).get("_matrix_child_gate"))
        for meth in _meths:
            if _stop:
                break
            for ident in _ids:
                if _stop:
                    break
                for v in _vals:
                    if _stop:
                        break
                    u = base
                    if param and v:
                        sep = "&" if "?" in u else "?"
                        u = f"{u}{sep}{param}={_quote(v)}"
                    body = str(body_tpl or "").replace("{{value}}", v)
                    _left = _deadline - time.monotonic()
                    if _left <= 0.05:
                        _stop = True
                        _timed_out += 1
                        break
                    _per = max(0.2, min(float(timeout_s or 20), _left))
                    # 非破坏性矩阵（尤其是纯可逆写 oracle）外层可能只做只读放行
                    # （docs/366 §3.2 #3）。逐变体出网前按真实渲染出的 method/url/body
                    # 重新过一次安全围栏，使写预算、凭据 canary 与破坏性审批对
                    # “真正要发的请求”生效，而不是只对最坏分类生效。
                    if _child_gate:
                        try:
                            _child = await _safety_fence.preflight(
                                ctx, "http_request", {
                                    "url": u, "method": meth or "GET", "body": body,
                                    "credential_id": int(ident or 0),
                                    "anonymous": int(ident or 0) == 0,
                                },
                                role=str((ctx.extra or {}).get("role") or "worker"),
                            )
                        except Exception as _gexc:  # noqa: BLE001
                            _child = _safety_fence.fail_closed(
                                ctx, "http_request",
                                {"url": u, "method": meth or "GET", "body": body}, _gexc)
                        if not _child.allowed:
                            rows.append({
                                "label": f"{meth or 'GET'} i={ident} "
                                         f"{param or '—'}={v or '—'}",
                                "status": "BLOCKED", "len": "", "blocked": True,
                                "sig": f"BLOCKED|{getattr(_child, 'effect', '')}",
                                "error": str(getattr(_child, "reason", "") or ""),
                                "message": str(getattr(_child, "message", "") or ""),
                                "url": u[:110],
                            })
                            _blocked += 1
                            _stop = True
                            break
                    try:
                        out = await asyncio.wait_for(
                            http_request(url=u, method=meth or "GET", body=body,
                                         credential_id=int(ident or 0),
                                         anonymous=(int(ident or 0) == 0),
                                         timeout_s=_per, detail="summary", force=True),
                            timeout=_per)
                    except (asyncio.TimeoutError, TimeoutError):
                        rows.append({"label": f"{meth or 'GET'} i={ident} "
                                             f"{param or '—'}={v or '—'}",
                                     "status": "TIMEOUT", "len": "", "sig": "TIMEOUT|",
                                     "url": u[:110], "timeout": True})
                        _timed_out += 1
                        _stop = True
                        break
                    st = len_txt = ""
                    m = re.search(r"HTTP (\d{3})（(\d+)B", str(out))
                    if m:
                        st, len_txt = m.group(1), m.group(2)
                    else:
                        m2 = re.search(r"HTTP (\d{3})", str(out))
                        st = m2.group(1) if m2 else "ERR"
                    _bm = re.search(r"\[body\] sha1:([0-9a-f]+)(?: keys:([^\n]*))?", str(out))
                    _body = _bm.group(1) if _bm else ""
                    _keys = (_bm.group(2) or "").strip() if _bm else ""
                    sig = f"{st}|{len_txt}|{_body}"
                    rows.append({"label": f"{meth or 'GET'} i={ident} {param or '—'}={v or '—'}",
                                 "status": st, "len": len_txt, "sig": sig,
                                 "body": _body, "keys": _keys,
                                 "url": u[:110]})
        if not rows:
            return "矩阵没有发出任何请求（检查 url/参数）。"
        sigs = [r["sig"] for r in rows
                if not r.get("timeout") and not r.get("blocked")]
        common = max(set(sigs), key=sigs.count) if sigs else ""
        table = ["| # | 变体 | 状态 | 长度 | 内容指纹/字段 | 与基线 |", "|---|---|---|---|---|---|"]
        odd: list[str] = []
        for i, r in enumerate(rows, 1):
            same = ("**已拦**" if r.get("blocked") else "超时" if r.get("timeout")
                    else "一致" if r["sig"] == common else "**不同**")
            table.append(f"| {i} | `{r['label']}` | {r['status']} | {r['len']} | "
                         f"{r.get('body','') or '—'}{(' · ' + r['keys'][:36]) if r.get('keys') else ''} | {same} |")
            if not r.get("timeout") and not r.get("blocked") and r["sig"] != common:
                odd.append(f"- `{r['label']}` → {r['status']} {r['len']}B body:{r.get('body','') or '—'}"
                           f"{(' keys:' + r['keys'][:60]) if r.get('keys') else ''}　{r['url']}")
        if odd:
            # docs/250 P0-5：矩阵出现离群行 → 记下来，finish_intent 时提醒/拦一次（差异→finding）
            with contextlib.suppress(Exception):
                ctx.extra["matrix_odd"] = list(odd[:4])
        with contextlib.suppress(Exception):
            from qsight.core import recall as _rcm

            if odd:
                _rcm.mark_gain(ctx, "matrix", len(odd))
        head = (f"## 对照矩阵：{base[:100]}（{len(rows)} 个变体，基线 {common}）\n"
                + "\n".join(table))
        if odd:
            tail = "\n\n**离群行**（响应与基线不同 = 有信息量）：\n" + "\n".join(odd[:8])
        elif _blocked:
            tail = (f"\n\n⚠ 安全围栏逐请求预检拦截了 {_blocked} 个变体（见上表 **已拦** 行）："
                    "未执行的变体不能据此判断“响应一致”。需要时用 `safety_status` 查看状态，"
                    "或 `request_safety_grant` 申请精确授权；等待期间改用只读/最小证明路径。")
        elif _timed_out:
            tail = ("\n\n⚠ 请求超时 / 总时长到点，已**快速止损**并返回已有结果；"
                    "超时行不代表“响应一致”，不要据此加值或下结论。")
        else:
            tail = ("\n\n全部变体响应一致：这个参数位/身份位**没有**差异 → 换维度"
                    "（换参数名、换对象类型、换路径、换方法），别在同一维度上继续加值。")
        if _blocked and odd:
            tail += (f"\n\n⚠ 另有 {_blocked} 个变体被安全围栏逐请求预检拦截，未执行；"
                     "上表 **已拦** 行不计入离群判断。")
        verdict = ("\n\n判读：离群行里若出现**他人数据/更大数据量/不同身份的内容** → 越权/IDOR，"
                   "**同长度但 body 指纹/字段不同也算离群**；把最小请求 + 响应原文写进 `report_finding`；"
                   "若出现报错/长度跳变 → 注入候选，"
                   "用 `probe_format` / 布尔对照再确认一次。") if odd else ""
        return head + tail + verdict

    async def run_authz_experiment(experiment_id: str = "", url: str = "",
                                   param: str = "", values: Any = None,
                                   identities: Any = None, method: str = "",
                                   body_tpl: str = "", timeout_s: int = 20,
                                   total_timeout_s: int = 30) -> str:
        """执行 authz 实验卡：匿名/已存凭据差分 → 记录 verdict（需复核）。"""
        eid = str(experiment_id or "").strip()
        card = None
        with contextlib.suppress(Exception):
            from qsight.core import world_model as _wm
            _world = await _wm.build(ctx.store, ctx.task_id)
            for e in _world.get("experiments") or []:
                if str(e.get("id") or "") == eid:
                    card = e
                    break
        if eid and card is None:
            return f"ERROR: 实验卡 {eid} 不存在；先 GET /api/tasks/{ctx.task_id}/world 查看 experiments。"
        target = str(url or (card or {}).get("endpoint") or "").strip()
        if not target:
            return "ERROR: 需要 experiment_id 或 url"
        if target.startswith("/"):
            # Cards may store a relative endpoint (e.g. /password_reset);
            # probe_matrix/http_request need an absolute target inside scope.
            with contextlib.suppress(Exception):
                _task = await ctx.store.get_task(ctx.task_id) or {}
                _base = str((_task.get("scope") or [""])[0] or "").rstrip("/")
                if _base.startswith("http"):
                    target = _base + target
        ids = [int(i) for i in (identities or [])][:5]
        if not ids:
            ids = [0]
            with contextlib.suppress(Exception):
                rows = await ctx.store._fetchall(
                    "SELECT id FROM credentials WHERE task_id=? ORDER BY id DESC LIMIT 4",
                    (ctx.task_id,))
                ids += [int(r["id"]) for r in rows or [] if int(r["id"]) not in ids]
        head = f"## 执行 authz 实验 {eid or '临时'}\n- 目标：{target}\n- 身份：{ids}\n"
        if card:
            head += f"- 不变量：{card.get('invariant')}\n- 做法：{card.get('how')}\n"
        try:
            text = await probe_matrix(url=target, param=param, values=values or [],
                                      identities=ids, methods=[method] if method else [],
                                      body_tpl=body_tpl, timeout_s=timeout_s,
                                      total_timeout_s=total_timeout_s)
        except Exception as e:
            text = f"ERROR: {e}"
        verdict = "inconclusive"
        note = "执行完成，未见明确离群差异；换对象/参数/身份维度。"
        if "离群行" in text and "**不同**" in text:
            verdict = "violated"
            note = "差分矩阵出现离群行（响应状态/长度不同）；这是初判，必须用原文/字段/对象范围复核后再 report_finding。"
        if "ERROR" in text[:80]:
            note = text[:300]
        rec = ""
        if eid:
            with contextlib.suppress(Exception):
                from qsight.core import campaign_planner as _cp
                await _cp.record_experiment_result(
                    ctx.store, ctx.task_id, eid, verdict, note=note,
                    evidence_ref="auto-authz-probe")
                rec = f"\n[实验记录] {eid} → {verdict}；{note[:180]}"
        return (head + "\n" + text + rec +
                "\n\n下一步：有离群/差异 → 取最小请求+响应原文复核，再 report_finding；"
                "无差异 → 保留 negative evidence，换维度或标 passed。")

    async def recon_fusion(path: str = "", text: str = "", base_url: str = "",
                           source: str = "") -> str:
        """源码/JS/source map/OpenAPI → 入口/参数/鉴权 → 世界模型 + authz 实验卡。"""
        from qsight.core import recon_fusion as _rf
        out = await _rf.ingest(ctx.store, ctx.task_id, text=text, path=path,
                               base_url=base_url, source=source)
        if not out.get("ok"):
            return "ERROR: " + str(out.get("error") or "recon_fusion failed")
        st = out.get("stats") or {}
        return (f"源码/JS/API 联合建模完成：kind={out.get('kind')} · "
                f"{st.get('endpoints', 0)} 入口 / {st.get('operations', 0)} 操作 / "
                f"{st.get('params', 0)} 参数；已写入世界模型 task.recon_fusion；"
                "下一步可用 run_authz_experiment 执行新生成的 source_operation 实验卡。")

    async def asset_search(providers: list[str] | None = None, raw_query: str = "",
                           query_template: str = "", max_results: int = 0) -> str:
        """**外部资产测绘工具**：按任务 scope 根域查询 FOFA/Hunter/Quake，自动过滤无效/范围外/重复资产并把有效资产写入本任务资产表，随后继续全域测试。"""
        from qsight.core import asset_search as _as

        settings = getattr(ctx, "settings", None)
        if settings is None:
            return ("ERROR: 资产测绘需要应用设置（providers/密钥配置）；"
                    "请确认任务 runner 已注入 settings。")
        try:
            res = await _as.collect_assets(
                ctx.store, settings, ctx.task_id,
                providers=providers or None,
                raw_query=str(raw_query or ""),
                query_template=str(query_template or ""),
                max_results=(int(max_results) if int(max_results or 0) > 0 else None),
            )
        except Exception as exc:  # noqa: BLE001 - tool must report, not crash worker
            return f"ERROR: 资产测绘失败：{type(exc).__name__}: {str(exc)[:300]}"
        pv = res.get("preview") or {}
        imp = res.get("import") or {}
        counts = res.get("counts") or {}
        errors = list(res.get("errors") or [])
        if not res.get("ok"):
            detail = "；".join(
                f"{e.get('provider') or '?'}: {str(e.get('error') or e.get('code') or '')[:180]}"
                for e in errors[:4] if isinstance(e, dict)
            )
            return ("ERROR: 外部资产测绘未取得可用结果。请检查已配置的引擎密钥/查询"
                    + (f"（{detail}）" if detail else "。"))
        roots = res.get("root_domains") or []
        providers_used = res.get("providers") or pv.get("providers") or []
        queries = pv.get("queries") or []
        lines = ["## 外部资产测绘完成（自动过滤并导入）"]
        if roots:
            lines.append("- 根域：" + "、".join(str(x) for x in roots[:4]))
        if providers_used:
            lines.append("- 引擎：" + "、".join(str(x) for x in providers_used[:6]))
        if queries:
            lines.append("- 查询：" + "；".join(
                f"{q.get('provider')}: {str(q.get('query') or '')[:100]}"
                for q in queries[:4] if isinstance(q, dict)))
        lines.append(
            f"- 检索：获取 {int(counts.get('fetched') or 0)} 条，范围内 {int(counts.get('in_scope') or 0)} 条，"
            f"范围外/无效丢弃 {int(counts.get('dropped') or 0)} 条，重复 {int(counts.get('duplicates') or 0)} 条")
        if imp:
            lines.append(
                f"- 入库：新增 {int(imp.get('imported') or 0)} 个资产，"
                f"已存在/合并 {int(imp.get('duplicates') or 0)} 个，"
                f"越界/无效跳过 {int(imp.get('out_of_scope') or 0) + int(imp.get('invalid') or 0)} 个")
        if errors:
            lines.append("- 部分引擎错误：" + "；".join(
                f"{e.get('provider') or '?'}: {str(e.get('error') or '')[:100]}"
                for e in errors[:3] if isinstance(e, dict)))
        lines.append("有效资产已进入本任务资产表；继续用 `list_assets` 查看新资产，并在新增 host/服务上推进全域测试（不要重复测绘）。")
        return "\n".join(lines)

    async def _batch(urls: list[str], method: str, body: str,
                     headers: dict[str, str] | None, timeout_s: int,
                     total_timeout_s: float = 30.0) -> str:
        """``http_request(urls=[...])`` 的批量入口：复用 probe_many 的台账与门禁。"""
        from qsight.core.tools_probe import probe_many as _pm

        return await _pm(ctx, urls=urls, method=method, body=body, headers=headers,
                         timeout_s=timeout_s, total_timeout_s=total_timeout_s)

    async def campaign_v2_batch() -> str:
        """执行当前意图绑定的 Campaign V2 批量任务（确定性，不额外规划）。"""
        import json as _json
        n = await ctx.store.get_node(int(ctx.intent_id)) or {}
        p = _json.loads(n.get("payload") or "{}")
        kind = str(p.get("campaign_v2_kind") or "")
        if kind == "baseline":
            urls = [str(x) for x in (p.get("urls") or []) if x][:20]
            if not urls:
                return "ERROR: Campaign V2 baseline 没有 urls"
            out = await probe_many(urls=urls, method="GET", timeout_s=20, total_timeout_s=45,
                                   concurrency=int(p.get("concurrency") or 4))
            return f"[Campaign V2 baseline {p.get('campaign_v2_task_id')}]\n{out}"
        if kind == "authz":
            url = str(p.get("matrix_url") or "")
            if not url:
                return "ERROR: Campaign V2 authz 没有 matrix_url"
            out = await probe_matrix(url=url, identities=p.get("identities") or [0],
                                     timeout_s=20, total_timeout_s=35)
            return f"[Campaign V2 authz {p.get('campaign_v2_task_id')}]\n{out}"
        return "ERROR: 当前 intent 不是 Campaign V2 baseline/authz 批量任务"

    build_worker_tools._batch = _batch                        # 供 http_request 内部复用

    async def _compare(a: str, a_text: str, b: str) -> str:
        with contextlib.suppress(Exception):
            ctx.policy.check_url(b)
            r, _ = await _tls_native.request_with_fallback(ctx, "GET", b, timeout=20.0)
            b_text = r.text or ""
            same = a_text == b_text
            return (f"\n\n[对比] {b[:80]} -> HTTP {r.status_code} · {len(b_text)}B "
                    f"· 与 {a[:60]} {'完全一致' if same else '有差异'}")
        return ""

    async def probe_many(urls: list[str] | None = None, method: str = "GET", body: str = "",
                         headers: dict[str, str] | None = None, timeout_s: int = 20,
                         asset_ids: list[int] | None = None, pages: list[str] | None = None,
                         dedupe: bool = True, total_timeout_s: int = 30,
                         **_: Any) -> str:
        """一次打一批同族地址，返回差异表/分组/可交互面（比一条条发省步数）。"""
        from qsight.core.tools_probe import probe_many as _pm

        return await _pm(ctx, urls=urls, method=method, body=body, headers=headers,
                         timeout_s=timeout_s, asset_ids=asset_ids, pages=pages,
                         dedupe=dedupe, total_timeout_s=total_timeout_s)

    async def http_scan(url: str = "", param: str = "", kind: str = "auto", method: str = "GET",
                        body: str = "", headers: dict[str, str] | None = None,
                        payloads: list[str] | None = None, max_payloads: int = 6,
                        timeout_s: int = 20) -> str:
        """对单个参数做**确定性**探测（XSS/报错/布尔/遍历/命令注入/SSTI/IDOR/安全头）。"""
        return await scan_param(ctx, url=url, param=param, kind=kind, method=method, body=body,
                                headers=headers, payloads=payloads,
                                max_payloads=max_payloads, timeout_s=timeout_s)

    # ---------------- 目标物检索（docs/197 P0-2）----------------
    async def flag_hunt(text: str = "", path: str = "", max_files: int = 40) -> str:
        """在"手上的可读介质"里找目标物（flag / 密钥 / 凭据 / 配置线索）。

        为什么要这个工具：本轮 16 条 finding（9 条 verified）只换来 1 个 flag 候选 ——
        "拿到了源码/配置/DB/文件系统"之后没有任何系统动作去**在里面找 flag**，
        全靠模型自己想起来。
        """
        from qsight.core import targets as _tg

        blobs: list[tuple[str, str]] = []
        if str(text or "").strip():
            blobs.append(("传入文本", str(text)))
        base = None
        with contextlib.suppress(Exception):
            base = Path(str(getattr(ctx, "workdir", "") or "."))
        if str(path or "").strip():
            with contextlib.suppress(Exception):
                p = Path(str(path))
                if not p.is_absolute() and base is not None:
                    p = base / p
                if p.is_dir():
                    for f in sorted(p.rglob("*"))[:max_files]:
                        if f.is_file() and f.stat().st_size <= 2_000_000:
                            blobs.append((str(f.name),
                                          f.read_text(encoding="utf-8", errors="replace")))
                elif p.is_file():
                    blobs.append((p.name, p.read_text(encoding="utf-8", errors="replace")))
        if not blobs and base is not None:
            with contextlib.suppress(Exception):
                for f in sorted(base.rglob("*"))[:max_files]:
                    if f.is_file() and f.stat().st_size <= 2_000_000 and \
                            f.suffix.lower() in {".txt", ".log", ".json", ".html", ".js", ".py",
                                                ".go", ".php", ".java", ".sql", ".env", ".yml",
                                                ".yaml", ".conf", ".ini", ".sh", ".md", ""}:
                        blobs.append((str(f.relative_to(base)),
                                      f.read_text(encoding="utf-8", errors="replace")))
        if not blobs:
            return ("没有可检索的介质：把要查的文本放进 `text=`，或给 `path=`"
                    "（工作区里的源码/配置/日志），或先用 read_file 把产物读进来。")
        flags: list[str] = []
        secrets: list[str] = []
        for name, blob in blobs:
            got = _tg.scan_text(blob)
            for f in got["flags"]:
                if f not in flags:
                    flags.append(f)
                    with contextlib.suppress(Exception):
                        await ctx.store.add_flag_candidate(
                            ctx.task_id, f, intent_id=int(ctx.intent_id or 0),
                            source=f"flag_hunt:{name}"[:120])
            secrets += [s for s in got["secrets"] if s not in secrets]
        out = [f"检索 {len(blobs)} 份介质（{', '.join(n for n, _ in blobs[:6])}）"]
        if flags:
            out.append("## 找到目标物\n" + "\n".join(f"- `{f}`" for f in flags[:10]))
            out.append("下一步：`submit_flag(flag=...)` 提交；同时把取到它的那条链写成 "
                       "`report_finding`（URL + payload + 响应片段）。")
        else:
            out.append("## 没有目标物\n这些介质里没有 flag 形态的串。"
                       "别反复扫同一批文件 —— 换介质（数据库/环境变量/备份/上传目录/"
                       "进程内存）或换入口。")
        if secrets:
            out.append("## 顺手找到的密钥/凭据线索（可作为下一步的凭据）\n"
                       + "\n".join(f"- `{s[:80]}`" for s in secrets[:8])
                       + "\n用 `record_credential` 登记后带 `credential_id` 去用。")
        with contextlib.suppress(Exception):
            await ctx.store.add_activity(ctx.task_id, ctx.intent_id, 0, "worker", "flag_hunt",
                                         f"{len(blobs)} 份介质，命中 {len(flags)} 个", kind="tool")
        return "\n\n".join(out)

    async def submit_flag(flag: str = "", code: str = "", note: str = "",
                             direct: bool = True, **_: Any) -> str:
        """提交 flag（有出处才提交，平台判对即记分）。"""
        val = str(flag or "").strip()
        if not val:
            return "ERROR: 需要 flag"
        # 诱导值不提交、也不登记（docs/209 P0-3）
        with contextlib.suppress(Exception):
            from qsight.core import flags as _fl

            if _fl.is_decoy(val):
                with contextlib.suppress(Exception):
                    await ctx.store.record_fact(
                        ctx.task_id, ctx.intent_id,
                        f"诱导值：{val[:60]} 形态像 placeholder/fake，不提交",
                        "题目会故意放这种值；换入口找真 flag。", synthetic=True)
                return (f"[跳过诱导值] `{val[:60]}` 形态像 placeholder/fake/sample，"
                        "提交不会记分。换入口继续找真值。")
        # 先做本地真值校验再登记：无格式/无出处/哈希/代码片段不污染候选池。
        from qsight.core import flags as _flv

        _vok, _vwhy = await _flv.validate_candidate(ctx.store, ctx.task_id, val)
        if not _vok:
            return (f"未登记（{_vwhy}）。\n"
                    "只有真实出现在响应/文件、且格式合法的 flag 才能进入候选池。")
        with contextlib.suppress(Exception):
            # 签名是 (task_id, flag, *, intent_id, source)（docs/170）
            await ctx.store.add_flag_candidate(ctx.task_id, val,
                                              intent_id=int(ctx.intent_id or 0),
                                              source="worker")
        res = await _flags.try_submit(ctx, val)
        if res.get("submitted"):
            _text = (f"提交结果：{'✅ 平台已接受' if res.get('ok') else '❌ 被拒'}"
                     f"（{str(res.get('note'))[:160]}）")
            if res.get("ok") and res.get("finding_id"):
                _kind = "verified+proof" if res.get("proof_id") else "verified"
                _text += (f"\n已回填任务结果：finding #{int(res['finding_id'])}（{_kind}）"
                          + (f"，proof {res['proof_id']}" if res.get("proof_id") else ""))
            return _text
        if res.get("skipped") == "no_platform":
            return (f"已登记候选 `{val[:80]}`（等待 arena/platform 统一提交）。\n"
                    "候选来自真实响应/文件；平台对账由 arena 完成。")
        return (f"未提交（{res.get('skipped')}）。\n"
                "需要「出处」：这个值必须真的在响应/文件里出现过；"
                "如果是你推出来的，先把它写进 fact 并说明依据。")

    # ---------------- shell ----------------
    async def bash_run(command: str = "", timeout_s: int = 120, cwd: str = "",
                          reason: str = "", **_: Any) -> str:
        """在工作区里跑一条 shell 命令（受审批与命令守卫约束）。"""
        cmd = str(command or "").strip()
        if not cmd:
            return "ERROR: 需要 command"
        from qsight.core import safety as _safety_b
        if (await _safety_b.is_read_only(ctx.store, ctx.task_id)
                and _safety_b.destructive_shell(cmd)):
            return ("[只读安全模式] 禁止经网络对目标做删改（POST/PUT/PATCH/DELETE/"
                    "数据写入命令）。本地读取/写证据脚本可以继续；需要改目标状态先走人工审批。")
        from qsight.security import guard as _guard_mod

        verdict = _guard_mod.inspect_command(cmd)
        if getattr(verdict, "decision", "allow") == "deny":
            return f"[拒绝] {getattr(verdict, 'note', '命令被守卫拒绝')}"
        if getattr(verdict, "decision", "allow") == "ask" and approval_enabled(ctx):
            d = await _ask(command=cmd, reason=getattr(verdict, "note", ""), tool="bash", ctx=ctx)
            if d.get("decision") != "allow":
                return f"[审批未通过] {d.get('note', '')}"
        workdir = Path(cwd) if cwd else Path(ctx.workdir or ".")
        started = time.monotonic()
        with contextlib.suppress(Exception):
            _ = await _throttle("bash")
        # QS_TASK_SANDBOX 默认 on → 走受控执行层（core.task_sandbox.run_command）；
        # 只有显式 off 才走旧路径。开启后任何不可用/拒绝都 fail-closed：
        # _bash_via_task_sandbox 只返回 ERROR 文本，绝不回落到下面的旧执行路径。
        _sb_mode = _task_sandbox_mode(ctx)
        if _sb_mode != "off":
            return await _bash_via_task_sandbox(
                ctx, cmd, timeout_s=timeout_s, cwd=cwd, started=started, mode=_sb_mode)
        # 环境清洗（docs/12）：`sanitize_env` 只接受 base，代理/egress 走 extra 注入
        base_env = dict(os.environ)
        if ctx.extra.get("proxy"):
            base_env["HTTPS_PROXY"] = base_env["HTTP_PROXY"] = str(ctx.extra["proxy"])
        elif getattr(ctx, "egress_url", ""):
            base_env["HTTPS_PROXY"] = base_env["HTTP_PROXY"] = str(ctx.egress_url)
        base_env.setdefault("PYTHONIOENCODING", "utf-8")
        # bash 启动垫片（docs/177）：Git Bash 里没有 python3，靠 BASH_ENV 注入别名
        with contextlib.suppress(Exception):
            _rc = _sh.bash_env_file()
            if _rc:
                base_env["BASH_ENV"] = _rc
        # 项目自带工具目录（jadx + 自带 JRE）进 PATH（docs/179）：它们不在系统 PATH 里，
        # 探测不会再报"jadx 不可用"
        with contextlib.suppress(Exception):
            _prefix = _sh.env_path_prefix()
            if _prefix:
                base_env["PATH"] = _prefix + os.pathsep + base_env.get("PATH", "")
        # 执行器按**探测结果**选（docs/177 A1）：本机没有 bash 时不能拿 cmd.exe 硬跑
        # bash 语法（实测 `ls -la .` → exit=1 965 次），改用 PowerShell + 命令翻译。
        from qsight.core import shellenv as _sh
        from qsight.core import winflags as _winflags

        argv, _exec_text = _sh.wrap(cmd)
        _shell = _sh.shell_name()
        if _shell == "pwsh" and not _exec_text.strip().startswith("$OutputEncoding"):
            _exec_text = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                          + _exec_text)
            argv = argv[:-1] + [_exec_text]
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=str(workdir), stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_guard_mod.sanitize_env(base_env),
                creationflags=_winflags.NO_WINDOW)
            out, err = await asyncio.wait_for(proc.communicate(), timeout=float(timeout_s or 120))
            rc = proc.returncode
        except asyncio.TimeoutError:
            return f"ERROR: 命令超时（{timeout_s}s）。缩短范围或加 timeout_s。"
        text = (out or b"").decode("utf-8", "replace")
        err_text = (err or b"").decode("utf-8", "replace")
        ms = int((time.monotonic() - started) * 1000)
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "bash", rc == 0, ms,
                                        "allow", "" if rc == 0 else f"exit={rc}",
                                        target=cmd[:180])
        # bash 下载/生成的文件进台账（docs/226 P0-3）：worker 常用 curl 直接把 JS/包下到工作区，
        # 这些文件不进 exchanges、覆盖台账看不到 —— 记 fact + asset，台账才知道"下了 1/458 个 chunk"。
        with contextlib.suppress(Exception):
            _wd = Path(workdir) if workdir else None
            if _wd is not None and _wd.exists():
                _new_files = []
                for _f in _wd.rglob("*"):
                    if not _f.is_file():
                        continue
                    try:
                        _st = _f.stat()
                    except Exception:                              # noqa: BLE001
                        continue
                    if _st.st_mtime >= started - 2 and _st.st_size >= 512:
                        _new_files.append((_f, _st.st_size))
                for _f, _sz in _new_files[:4]:
                    _rel = str(_f.relative_to(_wd)).replace("\\", "/")[:160]
                    await ctx.store.record_fact(
                        ctx.task_id, ctx.intent_id,
                        f"bash 产出文件 {_rel}（{_sz}B）",
                        f"来源命令：{cmd[:120]}", synthetic=True)
                    await ctx.store.insert_assets(
                        ctx.task_id, [{"type": "file", "value": _rel}], ctx.intent_id)
        # 失败必须带**原因**（docs/167）：实测 347 次 bash 失败的正文是空的，
        # 模型只看到 exit=1，无从修正 —— 等于把"写脚本打 exploit"这条路废掉。
        if rc != 0:
            _hint = ""
            low = (err_text + "\n" + text).lower()
            if "command not found" in low or "不是内部或外部命令" in err_text:
                _hint = "命令不存在：确认拼写/是否在当前 PATH（`where <cmd>` 查）。"
            elif "no such file or directory" in low or "系统找不到指定的路径" in err_text:
                _hint = "路径不存在：用工作区相对路径（cwd 已经是工作区），先 `ls` 确认文件在不在。"
            elif "syntaxerror" in low or "invalid syntax" in low:
                _hint = "脚本语法错误：把报错行号周围贴出来重看，别整段重写。"
            elif "permission denied" in low or "拒绝访问" in err_text:
                _hint = "权限不足：换输出目录（写 spill/），或改用手写的 HTTP 工具而非本地文件操作。"
            elif rc == 255:
                _hint = "exit=255 多见于 ssh/工具自身参数错误：把命令拆成两步先验证前半段。"
            _err_tail = err_text.strip()[-1500:] or "（stderr 为空：说明命令成功解析但自身返回非 0）"
            _body = await _spill_output(ctx, text[:4000], tag="bash")
            _seen = _memo(ctx, "bash_fail")
            _sig = f"{rc}:{cmd[:60]}"
            _recur = int(_seen.get(_sig, 0)) + 1
            _seen[_sig] = _recur
            _extra = ""
            if _recur >= 2:
                with contextlib.suppress(Exception):
                    await ctx.store.record_fact(
                        ctx.task_id, ctx.intent_id,
                        f"同一条命令失败 {_recur} 次：`{cmd[:60]}`（exit={rc}）",
                        (_err_tail[:300] or "stderr 为空"),
                        synthetic=True)
                _extra = ("\n**别再原样重跑**：这条命令已经失败 ≥2 次。"
                          "要么按上面的原因改，要么换手段（http_request / python 一行脚本 / 手动构造）。")
            return (f"[exit={rc} {ms}ms]\n"
                    f"--- stdout ---\n{_body if _body.strip() else '（空）'}\n"
                    f"--- stderr ---\n{_err_tail}\n"
                    + (f"**原因提示**：{_hint}\n" if _hint else "") + _extra)
        body = await _spill_output(ctx, text[:8000], tag="bash")
        # 本地命令输出**不扫目标物**（docs/201 P0-1）：工作区里的 handover/flags.txt/日志
        # 本来就有我们自己写的 flag{...} 占位符，扫它们会制造假候选，
        # 并让"提交 flag"这一步的前提（result_ready）永远为真。
        _hunt0 = ""
        return (f"[exit=0 {ms}ms]\n{body}{_hunt0}" if body.strip()
                else f"[exit=0 {ms}ms]（无输出）")

    # ---------------- oracle lab ----------------
    async def run_oracle(**kw: Any) -> str:
        """Oracle Lab：正/负对照各重复 ≥3 次；稳定后同目标才放行盲 oracle 批量提取。"""
        _act = str(kw.get("action") or "control").strip().lower() or "control"
        if _act in ("control", "plan", "auto"):
            _pre = _oracle_gate.preflight_oracle_call(ctx, _act, kw)
            if _pre:
                return _pre
        return await _oracle_gate.run_oracle_tool(
            ctx, http_probe=http_request, bash_probe=bash_run, **kw)

    # ---------------- 写回 ----------------
    async def record_fact(summary: str = "", detail: str = "",
                          asset_ids: list[int] | None = None,
                          capability_status: str = "", capability_holder: str = "",
                          capability_verb: str = "", capability_object: str = "",
                          capability_precondition: str = "",
                          capability_proving: str = "",
                          provenance_ref: str = "", observed_quote: str = "",
                          state_subject: str = "", state_predicate: str = "",
                          state_value: str = "", state_status: str = "") -> str:
        """记录一条事实（结论/观察）。同一摘要会合并证据，不会重复计数。"""
        if not str(summary or "").strip():
            return "ERROR: 需要 summary"
        _sess_err = await _session_claim_conflict(ctx, str(summary), str(detail))
        if _sess_err:
            return _sess_err
        # Question already resolved by another attempt / claim lost: this is
        # late evidence.  It may be persisted, but must not project into world
        # state, derive follow-ups or write the capability ledger.
        _late_info: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            if int(ctx.intent_id or 0):
                from qsight.core import control_plane as _cp_late

                _late_info = await _cp_late.attempt_quiesce_info(
                    ctx.store, ctx.task_id, int(ctx.intent_id or 0))
        _late = bool(_late_info.get("late_evidence"))
        _prov_ref = str(provenance_ref or "").strip()
        _quote = str(observed_quote or "").strip()
        _prov_payload: dict[str, Any] = {}
        if _prov_ref:
            # 容错归一化：模型常写 #123 / exchange#123 / activity#123。统一成
            # exchange:<id> / activity:<id> 再落库，门禁只认这一种规范形式。
            from qsight.core import observed_gate as _og_prov

            _parsed = _og_prov.parse_provenance_ref(_prov_ref)
            if _parsed is None:
                return ("ERROR: provenance_ref 格式不支持；请用 exchange:<id> 或 activity:<id>"
                        "（也接受 #123 / exchange#123 / activity#123 自动归一化）。"
                        "例：exchange:42 或 activity:17")
            _kind, _ident = _parsed
            _row = None
            _corpus = ""
            if _kind in ("", "exchange"):
                _row = await ctx.store._fetchone(
                    "SELECT resp_body FROM exchanges WHERE task_id=? AND id=?",
                    (ctx.task_id, _ident))
                if _row is not None:
                    _kind = "exchange"
                    _corpus = str(_row["resp_body"] or "")
            if _row is None and _kind in ("", "activity"):
                _row = await ctx.store._fetchone(
                    "SELECT body FROM activity WHERE task_id=? AND id=?",
                    (ctx.task_id, _ident))
                if _row is not None:
                    _kind = "activity"
                    _corpus = str(_row["body"] or "")
            if _row is None:
                return (f"ERROR: provenance_ref {_prov_ref!r} 没找到对应的真实响应/工具输出；"
                        "请用 exchange:<id> 或 activity:<id>（也接受 #123 / exchange#123 / "
                        "activity#123），id 必须属于本任务且真实存在。")
            _prov_ref = f"{_kind}:{_ident}"
            if len(_quote) < 4 or _quote not in _corpus:
                return ("ERROR: observed_quote 不来自指定真实响应/工具输出；"
                        "不能把模型自己写入的输入/回显当观察。"
                        "请逐字复制 exchange/activity 响应原文（>=4 字符）；"
                        "可 traffic_get 后重试，请求体/模型自述不算。")
            _prov_payload = {"observed": True, "provenance_ref": _prov_ref,
                             "observed_quote": _quote[:500]}
        _cs = str(capability_status or "").strip().lower()
        if _cs:
            if _late:
                return ("ERROR: 本尝试已被取代/迟到，只能把观察记录为迟到 fact，"
                        "不能再写入能力账本或派生后续能力。")
            if _cs not in {"held", "required", "closed"}:
                return "ERROR: capability_status 必须是 held / required / closed"
            if not capability_verb.strip() or not capability_object.strip():
                return "ERROR: 能力账本需要 capability_verb 和 capability_object"
            if not str(detail or "").strip():
                return "ERROR: 能力账本需要 detail/evidence"
            if _cs == "held" and not _prov_payload:
                return ("ERROR: capability held 必须带 provenance_ref（exchange/activity）"
                        " 和 observed_quote；没有真实观察来源的“能力已取得”只能是 required。")
            try:
                _pids = [int(x.strip()) for x in str(capability_proving or "").replace("#", ",").split(",")
                         if x.strip().isdigit()]
            except Exception:
                _pids = []
            _cap_payload = {
                "subtype": "capability", "status": _cs,
                "holder": str(capability_holder or "agent")[:120],
                "verb": str(capability_verb)[:120], "object": str(capability_object)[:240],
                "precondition": str(capability_precondition)[:240],
                "evidence": str(detail)[:800], "confidence": "observed",
                "proving_ids": _pids, "verified": bool(_pids) and _cs == "held",
            }
            _cap_payload.update(_prov_payload)
            # 能力账本不能把未验证/已反证的 finding 当成“已取得能力”的证明。
            # 真实事故 #133：proving_ids=[1]，但 #1 已被复核为 not_reproduced，
            # 仍被写成 held + verified=True，继续驱动 RCE 链。这里在写入前拦截；
            # 非 finding 节点 id（fact/exchange）不受影响。
            if _cs == "held":
                _bad_proving: list[int] = []
                with contextlib.suppress(Exception):
                    from qsight.core import capability_ledger as _cl_guard

                    _bad_proving = await _cl_guard.unverified_proving_finding_ids(
                        ctx.store, ctx.task_id, capability=_cap_payload,
                        proving_ids=_pids, capability_status="held")
                if _bad_proving:
                    _bad_txt = "、".join(f"#{_bid}" for _bid in _bad_proving[:8])
                    return ("ERROR: capability held 的 proving_ids 指向未 verified/已被否定的 "
                            f"finding {_bad_txt}；这些 finding 不能作为“已取得能力”的证明。"
                            "请先用独立复核将其升级为 verified，或把该能力改记为 required；"
                            "不要把未确认结论写进能力账本。")
                # 绑定真实 proof 元数据（ProofObject id / proof_level / verified_at），
                # 便于后续反证、迁移与审计；只有存在真实 finding 时才写，不伪造。
                with contextlib.suppress(Exception):
                    from qsight.core import capability_ledger as _cl_meta

                    _meta = await _cl_meta.proving_proof_meta(
                        ctx.store, ctx.task_id, _pids)
                    _proofs = [_meta[f] for f in _pids if f in _meta]
                    if _proofs:
                        _cap_payload["proving_proofs"] = _proofs
                        _cap_payload["proof_ids"] = [
                            str(m.get("proof_id") or "") for m in _proofs
                            if str(m.get("proof_id") or "").strip()]
            async with ctx.write_lock:
                cid = await ctx.store.add_node(
                    ctx.task_id, "fact", str(summary)[:300], detail=str(detail)[:4000],
                    state="confirmed", payload=_cap_payload)
            _bump(ctx, "facts")
            # task-38：事实节点带上产出它的意图所回答的问题（保留能力 payload）。
            await _attach_fact_question_key(ctx, int(cid))
            await ctx.store.add_activity(
                ctx.task_id, int(ctx.intent_id or 0), int(cid), "system", "能力账本",
                f"{_cs}: {_cap_payload['holder']} {_cap_payload['verb']} {_cap_payload['object']}",
                kind="system")
            return (f"已记录能力 #{cid} [{_cs}] "
                    f"{_cap_payload['holder']} {_cap_payload['verb']} {_cap_payload['object']}"
                    f"（verified={_cap_payload['verified']}）")
        # 事实通胀门槛（docs/194 P1-G）：**同一件事**只记一条。
        # 实测 38 号用 18 条事实反复证明"compress/convert 只回 taskId 无回显"，
        # 68 条事实里 45 条是 endpoint；recall 按词面挑，越写越偏。
        # 判据刻意保守：同 semantic_key **且** 去掉数字后的前 10 字相同才算重复 ——
        # 只挡"换个说法重讲同一观察"，不挡"同一接口的不同结论"。
        with contextlib.suppress(Exception):
            _paths = "|".join(sorted({p.lower() for p in
                                      re.findall(r"/[A-Za-z0-9_\-.]{2,40}", str(summary))})[:2])
            _head = re.sub(r"[\s0-9]+", "", str(summary).lower())[:10]
            # 只有**同一批路径 + 同样开头**才算"换个说法重讲同一观察"；
            # 不同路径（compress vs convert）、不同开头（GET 返回 405 vs POST 返回 taskId）
            # 一律放行 —— 宁漏不误。
            _key = f"{_paths}|{_head}" if (_paths and _head) else ""
            _mem = _memo(ctx, "fact_keys")
            if _key and _key in _mem:
                _n = int(_mem[_key]) + 1
                _mem[_key] = _n
                if _n >= 2:
                    return (f"[已有同类结论] 这条与已有事实几乎同义（第 {_n} 次）。"
                            "**不要重复写**：新证据请补进原结论（`invalidate_fact` 后重写），"
                            "或者直接拿它去推进下一步。")
            elif _key:
                _mem[_key] = 1
        async with ctx.write_lock:
            fid = await ctx.store.record_fact(ctx.task_id, ctx.intent_id, summary, detail,
                                              asset_ids or [])
        if _prov_payload:
            _fn = await ctx.store.get_node(fid) or {}
            _fp = dict(_fn.get("payload") or {})
            _fp.update(_prov_payload)
            await ctx.store.update_node(fid, payload=_fp)
        _bump(ctx, "facts")
        # task-38：事实节点带上产出它的意图所回答的问题（保留已有 payload）。
        await _attach_fact_question_key(ctx, int(fid))
        if _late:
            # Persist the observation only.  No fact_state.ingest, no world
            # state, no follow-up/registration/conflict derivation, no gain
            # credit.  The fact node carries late_evidence for audit.
            with contextlib.suppress(Exception):
                _ln = await ctx.store.get_node(int(fid)) or {}
                _lp = dict(_ln.get("payload") or {})
                _lp.update({"late_evidence": True,
                            "late_reason": str(_late_info.get("cancel_reason")
                                               or "question_resolved_or_claim_lost")[:160]})
                await ctx.store.update_node(int(fid), payload=_lp)
            return (f"已记录迟到证据 #{fid}（问题已解决/本尝试已被取代："
                    "不写入世界状态，不派生后续意图，也不计入能力账本）。")
        # Generic state projection: subject/predicate/value/status; same-key
        # newer state supersedes old state.  No password-specific special case.
        with contextlib.suppress(Exception):
            from qsight.core import fact_state as _fs_f
            _pn = {}
            with contextlib.suppress(Exception):
                _fn0 = await ctx.store.get_node(fid) or {}
                _pn = dict(_fn0.get("payload") or {})
            await _fs_f.ingest(
                ctx.store, ctx.task_id, f"{summary}\n{detail}", fact_id=int(fid),
                source_kind="fact", source_id=int(fid),
                evidence_refs=([_pn.get("provenance_ref")] if _pn.get("provenance_ref") else []),
                subject=str(state_subject or ""), predicate=str(state_predicate or ""),
                value=str(state_value or ""), status=str(state_status or ""))
        # task-38：世界状态事件已在 fact_state.ingest 发出，再解决控制面问题，
        # 这样 resolved_event_seq 指向真实 world-state 事件，worker delta 才有意义。
        _cp_note = ""
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp_fact
            _cp_res = await _cp_fact.on_fact_recorded(
                ctx.store, ctx.task_id, int(ctx.intent_id or 0), int(fid),
                str(summary or ""), str(detail or ""))
            _cp_note = _control_plane_resolved_note(_cp_res, "事实")
        with contextlib.suppress(Exception):
            from qsight.core import registration as _reg_f
            await _reg_f.seed_followup(ctx.store, ctx.task_id, f"{summary}\n{detail}",
                                       source=f"fact:{fid}")
        # 单一 Exploit 主线（docs/337 P0-1）：worker 落事实 → 自动作为证据挂到它绑定的
        # 主线步骤（负结论标 supports=False）；不直接推进步骤，由 worker 完成/发现推进。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_fact
            from qsight.core import guards as _g_fact

            _neg_fact = bool(_g_fact.is_negative_conclusion(f"{summary} {detail}"))
            await _eb_fact.note_intent_artifact(
                ctx.store, ctx.task_id, ctx.intent_id, kind="fact", ref_id=fid,
                text=str(summary or ""), detail=str(detail or ""),
                supports=not _neg_fact)
        # 事实冲突检测（docs/183 P1-3）：新结论和旧结论对同一 host 说反话时，
        # 不要两条并存 —— 写一条 activity 并派生"验证哪条为真"的意图。
        with contextlib.suppress(Exception):
            from qsight.core import conflict as _cf

            _recent = await ctx.store._fetchall(
                "SELECT summary, COALESCE(detail,'') detail FROM exploration_nodes"
                " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 200", (ctx.task_id,))
            _blob = f"{summary} {detail}"
            _facts = [dict(r) for r in _recent or []]
            _hit = _cf.find_conflict(_blob, _facts)
            _num = None if _hit else _cf.find_numeric_conflict(_blob, _facts)
            if _num:
                _fld, _v, _oldf = _num
                await ctx.store.add_activity(
                    ctx.task_id, ctx.intent_id, 0, "system", "数值矛盾",
                    f"{_fld}={_v} 与 #{_oldf.get('id')} 冲突 —— 需要一条裁决意图",
                    kind="system")
                ctx.extra["_conflict_note"] = f"{_fld} 存在互斥数值"
                _hit = (_fld, _oldf)
            if _hit:
                _ent, _old = _hit
                _cnt = _memo(ctx, "conflict_rounds")
                _cnt["n"] = int(_cnt.get("n") or 0) + 1
                await ctx.store.add_activity(
                    ctx.task_id, ctx.intent_id, 0, "system", "事实冲突",
                    f"{_ent}：新结论与 #{_old.get('id')} 相反 —— 需要一条验证意图",
                    kind="system")
                if int(_cnt["n"]) <= 3:
                    await ctx.store.add_intent(
                        ctx.task_id,
                        f"验证哪条为真：{_ent} 到底可达/可用吗（重放一次已知请求，"
                        "把结果写成事实并 invalidate_fact 掉另一条）", [], [],
                        technique="verify_conflict")
                    ctx.extra["_conflict_note"] = f"{_ent} 存在相反结论"
        # 产出判定（docs/173 P0-1）：**否定/封闭型结论不计产出**。
        # 实测事实里 36% 是"不存在/不可达/越界/不可利用"，它们被当成产出，
        # 于是收口闸永远能通过、yield_rate 永远"正常"，空转被合法化。
        with contextlib.suppress(Exception):
            from qsight.core import guards as _g

            from qsight.core import yieldbook as _yb

            _yb.mark(ctx, str(summary or ""), str(detail or ""))
            if _g.is_negative_conclusion(f"{summary} {detail}"):
                ctx.extra["last_fact_no_yield"] = True
        ctx.woken("fact_added")
        with contextlib.suppress(Exception):
            from qsight.core import recall as _rc0

            _rc0.mark_gain(ctx, "fact")
        return f"已记录事实 #{fid}" + _cp_note

    async def insert_assets(assets: list[dict[str, Any]] | None = None) -> str:
        """登记资产（url/host/credential/endpoint 等）。"""
        async with ctx.write_lock:
            ids = await ctx.store.insert_assets(ctx.task_id, list(assets or []), ctx.intent_id)
        _bump(ctx, "assets", len(ids))
        ctx.woken("assets_added")
        with contextlib.suppress(Exception):
            from qsight.core import recall as _rc1

            if ids:
                _rc1.mark_gain(ctx, "asset", len(ids))
        return f"已登记 {len(ids)} 个资产：{ids}"

    async def report_finding(title: str = "", severity: str = "medium", evidence: str = "",
                             detail: str = "", vulnclass: str = "", root_cause: str = "",
                             endpoint: str = "", parameter: str = "") -> str:
        """上报漏洞（带证据；会自动排一次复测）。"""
        with contextlib.suppress(Exception):
            if int(ctx.intent_id or 0):
                from qsight.core import control_plane as _cp_rep_late

                _ri = await _cp_rep_late.attempt_quiesce_info(
                    ctx.store, ctx.task_id, int(ctx.intent_id or 0))
                if _ri.get("late_evidence"):
                    return ("ERROR: 本尝试已被取代/迟到，不能上报新漏洞；"
                            "只能 record_fact 留作迟到证据并 finish_intent 收尾。")
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "medium"
        ev = (evidence or "").strip()
        if detail:
            ev = (ev + "\n\n[详情]\n" + detail.strip())[:20000]
        _merged = False
        _merge_res: dict = {}
        async with ctx.write_lock:
            _report_ex = getattr(ctx.store, "report_finding_ex", None)
            if _report_ex is not None:
                _identity_kw = {
                    "vulnclass": str(vulnclass or ""), "root_cause": str(root_cause or ""),
                    "endpoint": str(endpoint or ""), "parameter": str(parameter or ""),
                }
                if any(_identity_kw.values()):
                    _merge_res = await _report_ex(
                        ctx.task_id, ctx.intent_id, title, severity, ev, **_identity_kw)
                else:
                    _merge_res = await _report_ex(
                        ctx.task_id, ctx.intent_id, title, severity, ev)
                fid = int(_merge_res.get("id") or 0)
                _merged = bool(_merge_res.get("merged"))
            else:
                if any((vulnclass, root_cause, endpoint, parameter)):
                    fid = await ctx.store.report_finding(
                        ctx.task_id, ctx.intent_id, title, severity, ev,
                        vulnclass=str(vulnclass or ""), root_cause=str(root_cause or ""),
                        endpoint=str(endpoint or ""), parameter=str(parameter or ""))
                else:
                    fid = await ctx.store.report_finding(
                        ctx.task_id, ctx.intent_id, title, severity, ev)
            if not _merged:
                # 新 finding 才进入候选态；同根因合并绝不能把 canonical 的
                # verified/suspect 状态降回 candidate。
                await ctx.store._exec(
                    "UPDATE findings SET verify_state='candidate' WHERE id=?"
                    " AND COALESCE(verify_state,'') NOT IN ('verified')", (fid,))
                with contextlib.suppress(Exception):
                    from qsight.core import event_log as _elog

                    await _elog.append(
                        ctx.store, ctx.task_id, "finding.reported",
                        {"finding_id": int(fid), "title": str(title or "")[:200],
                         "severity": severity}, actor="worker", ref=f"finding:{fid}")
        if _merged:
            # 同一根因：证据/端点/引文/流量引用已由 store.merge_findings 合并。
            # 不再 _bump(findings)、排复测、派生 exploit intent 或 chain/goal，
            # 避免重复报告与重复目标链。
            # 单一 Exploit 主线：合并后的 finding 仍是有效结果证据 → 记录并推进绑定步骤。
            with contextlib.suppress(Exception):
                from qsight.core import exploit_builder as _eb_fnd_m

                await _eb_fnd_m.note_intent_artifact(
                    ctx.store, ctx.task_id, ctx.intent_id, kind="finding", ref_id=fid,
                    text=str(title or ""), detail=str(ev or "")[:2000], advance=True,
                    result=f"finding #{fid}: {str(title or '')[:200]}")
            # task-38：同根因合并也算本次尝试上报了漏洞 → 通知控制面（verify: 问题
            # 由 on_finding_recorded 自己跳过）。返回语义保持不变，仅追加可选提示。
            _cp_note_m = ""
            with contextlib.suppress(Exception):
                from qsight.core import control_plane as _cp_fnd_m
                _cp_res_m = await _cp_fnd_m.on_finding_recorded(
                    ctx.store, ctx.task_id, int(ctx.intent_id or 0), int(fid),
                    str(title or ""))
                _cp_note_m = _control_plane_resolved_note(_cp_res_m, "漏洞上报")
            return (
                f"同根因合并：新证据已并入既有 finding #{fid}（canonical），未新建 "
                "finding / 探索节点 / 复测任务 / 利用链或 goal。\n"
                f"受影响端点、证据、引文与流量引用已追加；后续复核/利用请继续使用 "
                f"finding_id={fid}。"
            ) + _cp_note_m
        _bump(ctx, "findings")
        # 单一 Exploit 主线（docs/337 P0-1）：可复现 finding = 主线步骤达到判据 → 自动
        # 记证据并 advance 当前步骤，恢复下一步骤已绑定的意图。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_fnd

            await _eb_fnd.note_intent_artifact(
                ctx.store, ctx.task_id, ctx.intent_id, kind="finding", ref_id=fid,
                text=str(title or ""), detail=str(ev or "")[:2000], advance=True,
                result=f"finding #{fid}: {str(title or '')[:200]}")
        ctx.woken("finding_added")
        with contextlib.suppress(Exception):
            from qsight.core import recall as _rc2

            _rc2.mark_gain(ctx, "finding")
        with contextlib.suppress(Exception):
            from qsight.core import retester as _retester

            _retester.enqueue(ctx.store, ctx, fid)
        # 洞→成果的自动驱动（docs/133 B / docs/193 P1-6）：critical/high 落库后立刻派生
        # 一条"用它"的意图。这段接线在某次重构里丢了 —— 实测 50 条 finding 全 open、
        # 0 条被利用，活动里只有 9 次"利用未落成发现"的事后提醒，没有一条主动派单。
        _derived = 0
        _chain = 0
        with contextlib.suppress(Exception):
            from qsight.core import blackboard as _bb2

            _derived = await _bb2.derive_exploit(ctx.store, ctx.task_id, int(fid), title, severity)
        # 洞 → 链（docs/197 P0-1）：一条 finding 自动变成"从漏洞到 flag"的链，
        # 而不是一条孤立的"用它取证"意图（那样只走一步就收口，拿不到 flag）。
        with contextlib.suppress(Exception):
            from qsight.core import chains as _chains
            from qsight.core import engagement as _eng3
            import os as _os_legacy_report

            await _eng3.ensure_mode(ctx)
            # docs/253 C4：low/medium/info 不再自动造"漏洞→flag"链（实测会产出大量
            # "用低价值发现取目标物"的空转链）；high/critical 才建，medium 等 verified 后
            # 由 findings_flow 派利用意图。
            _legacy_chain_ok = str(_os_legacy_report.environ.get(
                "QS_LEGACY_CHAIN_GOALS", "0")).lower() in ("1", "true", "yes", "on")
            if _legacy_chain_ok and str(severity or "").lower() in ("critical", "high"):
                _chain = await _chains.from_finding(ctx.store, ctx.task_id, int(fid), title, ev,
                                                    bench=_eng3.is_bench(ctx))
                ctx.extra["chain_id"] = int(_chain)
        _tips = []
        if _derived:
            _tips.append(f"已自动派生意图 #{_derived}")
        if _chain:
            _tips.append(f"已建立利用链 chain#{_chain}（{_chain} 步：漏洞→后果→flag）")
        # 通用执行面沉淀（docs/204 P1-3）：这条漏洞如果是"能执行任意查询/命令"，
        # 把端点登记成 surface 资产 —— 后续"枚举 catalog / 定向查"就不用每次重拼。
        with contextlib.suppress(Exception):
            from qsight.core import packets as _pk

            _blob = f"{title} {ev}"
            if any(k in _blob for k in ("SQL", "sql", "命令执行", "RCE", "exec",
                                        "任意查询", "代码执行", "模板注入", "SSTI")):
                _urls = _pk.urls_in({"evidence": _blob})
                if _urls:
                    await ctx.store.insert_assets(
                        ctx.task_id,
                        [{"type": "surface", "value": _urls[0][:200], "url": _urls[0][:200]}],
                        ctx.intent_id)
                    _tips.append(f"已登记执行面 surface：{_urls[0][:60]}")
                    await ctx.store.add_activity(
                        ctx.task_id, ctx.intent_id, 0, "system", "执行面登记",
                        f"{_urls[0][:80]}（先枚举 catalog/表，再定向查，别重复拼同一条）",
                        kind="system")
        _tip = ("\n" + "；".join(_tips) + "。下一步按链推进，别停在'记录了一条漏洞'。") if _tips else ""
        with contextlib.suppress(Exception):
            from qsight.core import fact_state as _fs_rep
            await _fs_rep.ingest(
                ctx.store, ctx.task_id, f"{title}\n{evidence}\n{detail}",
                source_kind="finding", source_id=int(fid),
                evidence_refs=[f"finding:{fid}", f"intent:{ctx.intent_id}"],
                # task-44: finding_state 实体必须始终是 finding:{fid}（而不是
                # endpoint）。候选上报（authority 2）与证明/复核写回
                # （verifiers.py 的 source_kind="proof"，authority 3）因此共享
                # 同一个 entity_id=finding:finding:{fid}；否则候选写在
                # finding:<endpoint> 上，authority 围栏和 verify:finding:N
                # 对账都匹配不到 verified 行。
                subject=f"finding:{fid}",
                predicate="finding_state",
                value=f"{severity}/{vulnclass or 'finding'}"[:180],
                status="active")
        # task-38：finding 已落库且 finding_state 事件已发出后，通知控制面解决
        # 当前探索问题（verify: 问题由 on_finding_recorded 自己跳过）。
        _cp_note = ""
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp_fnd
            _cp_res = await _cp_fnd.on_finding_recorded(
                ctx.store, ctx.task_id, int(ctx.intent_id or 0), int(fid),
                str(title or ""))
            _cp_note = _control_plane_resolved_note(_cp_res, "漏洞上报")
        return (f"已上报漏洞 #{fid}（这是漏洞 ID；探索节点 ID 用 list_findings 查）。\n"
                "已排进自动复测队列：重放复现 → 标为已确认；不复现 → 仍是候选，"
                f"需另一条意图独立复核（verify_finding(finding_id={fid}, result=…)）。"
                + _tip + _cp_note)

    async def web_search(query: str = "", limit: int = 5) -> str:
        """联网检索（docs/173 P2-3）：不可用会写事实并熔断。"""
        from qsight.core import webtools as _wt

        return await _wt.web_search(ctx, query, limit=limit)

    async def web_fetch(url: str = "", max_chars: int = 6000) -> str:
        """取 URL 正文（去标签 + 截断）。"""
        from qsight.core import webtools as _wt

        return await _wt.web_fetch(ctx, url, max_chars=max_chars)

    async def _rev_template_tool(kind: str = "elf", detail: str = "") -> str:
        """返回一段可直接执行的逆向脚本（docs/173 P2-1）。"""
        from qsight.core import rev_templates as _rt

        return _rt.template(kind, detail)

    # ---------------- 查询 ----------------
    async def list_assets(limit: int = 50) -> str:
        rows = await ctx.store.list_assets(ctx.task_id, limit=limit)
        return _fmt([{k: r[k] for k in ("id", "type", "value", "url")} for r in rows])

    async def list_findings(limit: int = 20) -> str:
        rows = await ctx.store.list_findings(ctx.task_id, limit=limit)
        return _fmt([{k: r[k] for k in ("id", "title", "severity", "status", "verify_state")}
                     for r in rows])

    async def node_detail(node_id: int = 0) -> str:
        n = await ctx.store.get_node(int(node_id))
        if not n:
            return f"没找到节点 #{node_id}"
        return _fmt({"id": n.get("id"), "kind": n.get("kind"), "summary": n.get("summary"),
                     "detail": str(n.get("detail") or "")[:4000],
                     "payload": n.get("payload")})

    async def get_worker_trace(intent_id: int = 0, limit: int = 40) -> str:
        from qsight.core import trace_handles as _th
        return await _th.search_trace_handles(
            ctx, intent=int(intent_id or 0), include_self=True,
            source="activity", limit=limit, preview_chars=200)

    async def search_all_worker_traces(query: str = "", exclude_intent: int = 0,
                                       limit: int = 10, tool: str = "",
                                       intent: int = 0) -> str:
        from qsight.core import trace_handles as _th
        return await _th.search_trace_handles(
            ctx, query=query, tool=tool, intent=int(intent or 0),
            exclude_intent=exclude_intent or ctx.intent_id, limit=limit)

    async def traffic_search(q: str = "", limit: int = 10, query: str = "",
                                host: str = "", **_: Any) -> str:
        # repo 是 kw-only 且参数叫 `q`（docs/170：原来用 `query=` → TypeError）
        rows = await ctx.store.list_exchanges(task_id=ctx.task_id,
                                              q=(q or query or host), limit=limit)
        return _fmt([{"id": r["id"], "method": r["method"], "url": r["url"],
                      "status": r["status"]} for r in rows])

    async def traffic_get(exchange_id: int = 0) -> str:
        ex = await ctx.store.get_exchange(int(exchange_id))
        if not ex:
            return f"没找到请求 #{exchange_id}"
        return (f"{ex.get('method')} {ex.get('url')} -> {ex.get('status')}\n"
                f"--- 响应（前 6000 字节）---\n{str(ex.get('resp_body'))[:6000]}")

    # ---------------- 凭据 / OAST ----------------
    async def record_credential(label: str = "", username: str = "", secret: str = "",
                                    endpoint: str = "", kind: str = "password",
                                    note: str = "", password: str = "",
                                    token: str = "", cookie: str = "",
                                    protocol: str = "", source: str = "",
                                    **_: Any) -> str:
        """登记一条可用凭据（后续请求用 credential_id 复用，不要重复登录）。"""
        secret = secret or password or token or cookie
        kind = kind if (password or token or cookie) == "" else (
            "password" if password else ("token" if token else "cookie"))
        # repo 的列按类型分（password/token/cookie），没有 `secret`/`kind`/`note`
        # （docs/170：原来这样传 → TypeError 被工具层吞掉，凭据一条都登记不上）
        _kw: dict[str, Any] = {"label": label, "username": username,
                               "endpoint": endpoint, "protocol": protocol,
                               "source": source or ("note:" + note if note else "tool")}
        if token or kind == "token":
            _kw["token"] = secret
        elif cookie or kind == "cookie":
            _kw["cookie"] = secret
        else:
            _kw["password"] = secret
        cid = await ctx.store.add_credential(ctx.task_id, **_kw)
        with contextlib.suppress(Exception):
            _memo(ctx, "_cred_count")["n"] = int(_memo(ctx, "_cred_count").get("n") or 0) + 1
            ctx.extra["_cred_count"] = _memo(ctx, "_cred_count")["n"]
        return f"已登记凭据 #{cid}（后续 http_request(credential_id={cid}) 直接带）"

    async def list_credentials(limit: int = 20, **_: Any) -> str:
        try:
            _limit = max(1, min(200, int(limit or 20)))
        except (TypeError, ValueError):
            _limit = 20
        # sessions.capture 会把“匿名会话：…”标记成 anonymous_session=true。
        # 这类条目只在 cookie jar 里有用，不是身份凭据；多取一些，避免它们
        # 把真正的账号/Token/Cookie 挤出前 N 条。空 username 才可判匿名，
        # 带 username 或未同时带两个标记的条目一律保留。
        _fetch_limit = min(1000, max(200, _limit * 5))
        rows = await ctx.store.list_credentials(ctx.task_id, limit=_fetch_limit) or []
        out = []
        anonymous = 0
        for r in rows:
            meta = r.get("meta")
            if isinstance(meta, str):
                with contextlib.suppress(Exception):
                    meta = json.loads(meta or "{}")
            if not isinstance(meta, dict):
                meta = {}
            _is_anon = (
                (meta.get("anonymous_session") is True
                 or str(meta.get("anonymous_session") or "").strip().lower() == "true")
                and str(r.get("label") or "").startswith("匿名会话：")
                and not str(r.get("username") or "").strip()
            )
            if _is_anon:
                anonymous += 1
                continue
            if len(out) >= _limit:
                continue
            item = {"id": r["id"], "label": r.get("label"), "username": r.get("username"),
                    "endpoint": r.get("endpoint")}
            with contextlib.suppress(Exception):
                _sum = _credlife.credential_summary(r)
                item.update({"portal": _sum.get("portal"), "roles": _sum.get("roles"),
                             "user_id": _sum.get("user_id"),
                             "token_state": _sum.get("token_state"),
                             "token_expires_at": _sum.get("token_expires_at")})
            out.append(item)
        text = _fmt(out)
        if anonymous:
            text += (f"\n\n另有 {anonymous} 条匿名会话仅在 jar，"
                     "不列为身份凭据")
        return text

    async def oast_new(label: str = "") -> str:
        from qsight.core.oast_providers.base import OastProviderError
        from qsight.core.oast_service import get_oast_service

        svc = get_oast_service()
        s = getattr(ctx, "settings", None)
        adv = svc.advice(settings=s)
        _cand = "、".join(adv.candidates or []) or "（无）"
        if not adv.usable:
            return (f"ERROR: 带外回连不可用（{adv.reason}）。"
                    + ("本机候选地址：" + _cand)
                    + "。改用带内等价信号：时间/报错/响应差异/二次请求副作用。")
        try:
            _iid = int(getattr(ctx, "intent_id", 0) or 0)
        except (TypeError, ValueError):
            _iid = 0
        try:
            tok = await svc.create(task_id=str(getattr(ctx, "task_id", "") or ""),
                                   intent_id=_iid, label=label, settings=s)
        except OastProviderError as exc:
            _hint = (exc.hint + "。") if exc.hint else ""
            return (f"ERROR: 生成回连地址失败（{exc.message}）。" + _hint
                    + "本机候选地址：" + _cand
                    + "。改用带内等价信号：时间/报错/响应差异/二次请求副作用。")
        except Exception as exc:  # noqa: BLE001 - 工具层不把未预期异常抛给图
            return (f"ERROR: 生成回连地址失败（{type(exc).__name__}）。"
                    + "本机候选地址：" + _cand
                    + "。改用带内等价信号：时间/报错/响应差异/二次请求副作用。")
        url, token = tok.url, tok.token
        await ctx.store.add_activity(
            ctx.task_id, _iid, 0, ctx.worker, "生成回连地址",
            f"{url}｜{label}"[:400], kind="tool")
        return (f"回连地址：{url}\n令牌：{token}\n\n"
                "把它放进载荷（XML 外部实体 SYSTEM \"...\"、SSRF 的 url 参数等），"
                f"然后用 oast_check(token=\"{token}\") 看有没有回连。\n"
                "前提：目标必须能访问到上面这个地址；出不了网就改用带内证据。")

    async def oast_check(token: str = "") -> str:
        from qsight.core.oast_providers.base import OastProviderError
        from qsight.core.oast_service import get_oast_service

        tok = str(token or "").strip()
        if not tok:
            return "ERROR: 需要 token"
        try:
            res = await get_oast_service().check(tok, settings=getattr(ctx, "settings", None))
        except OastProviderError as exc:
            _hint = (exc.hint + "。") if exc.hint else ""
            return (f"ERROR: 查询回连失败（{exc.message}）。" + _hint
                    + "这不代表没有回连；确认 OAST provider/令牌后重试，或改用带内取证方式。")
        except Exception as exc:  # noqa: BLE001
            return (f"ERROR: 查询回连失败（{type(exc).__name__}）。"
                    "这不代表没有回连；确认 OAST provider/令牌后重试，或改用带内取证方式。")
        hits = [h for h in (getattr(res, "hits", None) or []) if isinstance(h, dict)]
        warning = str(getattr(res, "warning", "") or "")
        if not hits:
            if not getattr(res, "complete", True):
                return (f"令牌 {tok}：查询未完成（{warning or '通道异常'}）；"
                        "这不代表没有回连，确认 OAST 通道/令牌后重试，或改用带内取证方式。")
            return (f"令牌 {tok}：暂无回连。"
                    "（也可能目标根本访问不到这个地址，可换带内取证方式）")
        lines = [f"{h.get('ts', '')} {h.get('method', '')} {h.get('path', '')}"
                 + (f" ua={h.get('ua')}" if h.get("ua") else "")
                 + (f" body={str(h.get('body') or '')[:120]}" if h.get("body") else "")
                 for h in hits[-10:]]
        out = f"令牌 {tok}：命中 {len(hits)} 次\n" + "\n".join(lines)
        if warning:
            out += f"\n注意：{warning}"
        return out

    # ---------------- 情报 / 经验 ----------------
    async def exploit_search(query: str = "", limit: int = 5) -> str:
        """查公开情报（NVD/GitHub）；内网不可达时立刻告知，不要反复重试。"""
        q = (query or "").strip()
        if not q:
            return "ERROR: 需要查询关键词"
        # 失败即结论（docs/167）：连续失败 ≥2 次直接短路，不再出网、不再烧回合
        _dead = int(_memo(ctx, "_net_dead").get("n") or 0)
        if _dead >= 2:
            return ("（公开情报源在本环境不可达，已连续失败 "
                    f"{_dead} 次，本次跳过）沿用已有事实：改用 search_experience 查本地经验库，"
                    "或直接分析目标行为/版本；确实要重试就换关键词再试一次。")
        out: list[str] = []
        client = ctx.client(timeout_s=25.0)
        with contextlib.suppress(Exception):
            r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                 params={"keywordSearch": q, "resultsPerPage": 3})
            if r.status_code == 200:
                for v in ((r.json() or {}).get("vulnerabilities") or [])[:3]:
                    cve = v.get("cve") or {}
                    desc = next((d.get("value", "") for d in cve.get("descriptions", [])
                                 if d.get("lang") == "en"), "")
                    out.append(f"[NVD] {cve.get('id', '?')} {desc[:200]}")
        with contextlib.suppress(Exception):
            r = await client.get("https://api.github.com/search/repositories",
                                 params={"q": f"{q} poc OR exploit", "per_page": int(limit or 5)})
            if r.status_code == 200:
                for it in ((r.json() or {}).get("items") or [])[:limit]:
                    out.append(f"[GitHub] {it.get('full_name')} ★{it.get('stargazers_count', 0)}")
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "exploit_search",
                                        bool(out), 0, "allow" if out else "conclusion",
                                        "" if out else "net_unreachable", target=q[:80])
        if not out:
            # 情报源不可达不是"这次运气差"：记一条事实 + 拉高熔断计数，
            # 免得每轮都花一个回合重试（实测 6 次调用 6 次失败）。
            _memo(ctx, "_net_dead")["n"] = int(_memo(ctx, "_net_dead").get("n") or 0) + 1
            with contextlib.suppress(Exception):
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    "公开情报源（NVD/GitHub）在本环境不可达",
                    f"已连续失败 {_memo(ctx, '_net_dead')['n']} 次；改用 search_experience、"
                    "已抓到的响应/JS，或直接分析目标行为。", synthetic=True)
            return ("（公开情报源在本环境不可达，已记为事实）改用 search_experience 查本地经验库，"
                    "或直接分析目标行为/版本。")
        return f"公开情报检索：{q}\n" + "\n".join(out)

    async def search_experience(query: str = "", limit: int = 5) -> str:
        _task = await ctx.store.get_task(ctx.task_id)
        if str((_task or {}).get("category") or "") in {"tsecbench", "benchmark", "eval"}:
            return "（评测闭卷模式：不召回其他任务的历史经验）"
        rows = await _rag_search(ctx.store, query, k=limit)
        rows = await _experience_with_external(query, limit, rows)
        return _fmt(rows) if rows else "（经验库里没有相近做法）"

    async def record_experience(title: str = "", body: str = "", tags: list[str] | None = None) -> str:
        from qsight.core import experience_gate as _eg
        _ok, _why = await _eg.can_record(ctx.store, ctx.task_id)
        if not _ok:
            return ("暂不入经验库：本任务还没有 verified/impact-proven finding；"
                    "未验证的猜测、登录门禁页或随机 token 差异不能沉淀为跨任务经验。"
                    f"（{_why}）")
        kid = await ctx.store.add_knowledge(task_id=ctx.task_id, title=title, body=body,
                                           tags=list(tags or []))
        return f"已记录经验 #{kid}"

    async def record_intelligence(kind: str = "", value: str = "", source: str = "",
                                         title: str = "", body: str = "",
                                         **_: Any) -> str:
        kind = kind or title
        value = value or body
        # repo 是 (task_id, *, kind, title, body, intent_id)（docs/170：传 value=/source= 会 TypeError）
        iid = await ctx.store.add_intelligence(ctx.task_id, kind=kind or "note",
                                               title=(title or value)[:200] or "note",
                                               body=value or source,
                                               intent_id=int(ctx.intent_id or 0))
        return f"已记录情报 #{iid}"

    async def invalidate_fact(node_id: int = 0, reason: str = "", hard: bool = False,
                                **_: Any) -> str:
        # repo 是 (task_id, node_id, *, reason, hard)（docs/170：原来把 node_id 当 task_id 传）
        await ctx.store.invalidate_fact(ctx.task_id, int(node_id), reason=reason, hard=hard)
        with contextlib.suppress(Exception):
            from qsight.core import fact_state as _fs_inv
            await _fs_inv.invalidate_source(ctx.store, ctx.task_id, "fact", int(node_id),
                                            reason=reason or "fact invalidated")
        # task-38：失效后重开由该事实解决的信息问题（不复活被取消的尝试）。
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp_inv
            await _cp_inv.on_fact_invalidated(
                ctx.store, ctx.task_id, int(node_id), reason=str(reason or ""))
        return f"已作废事实 #{node_id}"

    # ---------------- 技能 ----------------
    async def list_skills() -> str:
        if ctx.settings is None:
            return "（未配置技能目录）"
        items = _skills.list_skills(ctx.settings.data_dir)
        return "\n".join(f"- {i['name']}: {i['description'] or '（无说明）'}" for i in items) \
            if items else "（暂无技能包）"

    async def load_skill(name: str = "", file: str = "SKILL.md") -> str:
        if ctx.settings is None:
            return "ERROR: 未配置技能目录"
        try:
            text = _skills.read_skill(ctx.settings.data_dir, name, file)
        except ValueError as exc:
            return f"ERROR: {exc}"
        await _skills.record_usage(ctx.store, name, task_id=ctx.task_id, actor="worker")
        with contextlib.suppress(Exception):
            from qsight.core import event_log as _elog

            await _elog.append(ctx.store, ctx.task_id, "skill.loaded",
                               {"skill": str(name or ""), "file": str(file or "SKILL.md")},
                               actor="worker", ref=f"skill:{name}")
        return text[:20000]

    # ---------------- 审批 / 漏洞状态 ----------------
    async def request_tool_approval(command: str = "", reason: str = "") -> str:
        # 审批关闭时不建记录、不阻塞：直接告诉模型"继续执行"（docs/171）
        if not approval_enabled(ctx):
            return "审批已关闭：不需要申请，直接执行即可（危险动作请自行说明理由）。"
        d = await _ask(command=command, reason=reason, tool="manual", ctx=ctx)
        return "审批通过，可继续" if d.get("decision") == "allow" else \
            f"审批被拒绝：{d.get('note', '')}"

    async def safety_status() -> str:
        """查看当前任务的安全围栏状态、有效授权与待审批申请。"""
        try:
            st = await _safety_fence.status(
                ctx.store, ctx.task_id, settings=getattr(ctx, "settings", None))
        except Exception as exc:  # noqa: BLE001
            return f"ERROR: 读取安全围栏状态失败：{type(exc).__name__}: {exc}"
        slim = {
            "enabled": st.get("enabled"),
            "impact_counts": st.get("counts"),
            "blocked_total": st.get("blocked_total"),
            "canary_total": st.get("canary_total"),
            "active_grants": st.get("active_grants"),
            "grant_requests_pending": st.get("grant_requests_pending"),
            "grant_requests": st.get("grant_requests"),
            "canaries": st.get("canaries"),
            "canary_registry_mode": st.get("canary_registry_mode"),
            "writes": st.get("writes"),
            "recent_events": st.get("events", [])[-3:],
        }
        return ("安全围栏状态（只读；授权必须由操作员批准）：\n"
                + json.dumps(slim, ensure_ascii=False, indent=2)[:5000])

    async def request_safety_grant(tool: str = "*", action: str = "*", target: str = "*",
                                   method: str = "", object_ids: list[str] | None = None,
                                   max_actions: int = 1, ttl_s: int = 600,
                                   allow_mass: bool = False, note: str = "",
                                   reason: str = "") -> str:
        """提交 scoped 安全授权**申请**（仅登记待审批，绝不自动授予）。"""
        try:
            req = await _safety_fence.create_grant_request(
                ctx.store, ctx.task_id, tool=tool, action=action, target=target,
                method=method, object_ids=object_ids or [], max_actions=max_actions,
                ttl_s=ttl_s, allow_mass=allow_mass, note=note, reason=reason,
                requested_by="worker",
                limits=_safety_fence.SafetyLimits.from_ctx(ctx),
            )
        except Exception as exc:  # noqa: BLE001
            return f"ERROR: 登记安全授权申请失败：{type(exc).__name__}: {exc}"
        return (
            f"已登记待审批安全授权申请 {req.get('id')}（仍为未授权状态，动作不会自动放行）。\n"
            f"请求范围：tool={req.get('tool')} action={req.get('action')} "
            f"target={req.get('target')} method={req.get('method') or '—'} "
            f"object_ids={req.get('object_ids')} allow_mass={req.get('allow_mass')} "
            f"max_actions={req.get('max_actions')} ttl_s={req.get('ttl_s')}。\n"
            "请操作员在「审批中心 → 安全授权」中批准或拒绝；不要重复提交同一申请，"
            "也不要把“已申请”当成“已授权”。等待期间改用只读/最小证明路径。"
        )

    async def discard_finding(finding_id: int = 0, reason: str = "") -> str:
        # repo 是 (task_id, finding_id, *, intent_id, reason)（docs/170：`by=` 不存在）
        await ctx.store.discard_finding(ctx.task_id, int(finding_id),
                                        intent_id=int(ctx.intent_id or 0), reason=reason)
        with contextlib.suppress(Exception):
            from qsight.core import belief_graph as _bg_discard
            await _bg_discard.invalidate_finding(
                ctx.store, ctx.task_id, int(finding_id),
                reason=f"discard_finding: {reason or 'discarded'}")
        return f"已丢弃候选 #{finding_id}"

    async def verify_finding(finding_id: int = 0, result: str = "verified",
                             note: str = "", positive: str = "",
                             negative: str = "", oracle: str = "",
                             evidence_quotes: str = "", evidence_exchange_ids: str = "",
                             proof_level: int = 0,
                             proof_basis: str = "", counterevidence: str = "") -> str:
        # 参数名必须与 repo 签名一致（`intent_id=`，不是 `by=`）：实测 c-03 每次都
        # 撞 `TypeError: unexpected keyword argument 'by'`，于是"复核落成 finding"
        # 这一整类意图永远收不了口，反复重派（5 条同义意图）。
        # 复核不是“再发一次同样的请求”：verified 必须带正/负对照和
        # 因果 oracle；否则只会把验证码提示/形状差异当成密码有效（hfsz #214）。
        # 验证器 verdict 用 reproduced；统一别名到 verified（仍要过下面的证据门禁）。
        _fid_now = int(finding_id or 0)
        _iid_now = int(ctx.intent_id or 0)

        async def _gate_gap(detail: str) -> None:
            """docs/359 P0-2: a claimed verified that fails the gate is a proof gap."""
            with contextlib.suppress(Exception):
                from qsight.core.proof_gate import record_proof_gap

                await record_proof_gap(
                    ctx.store, ctx.task_id, _fid_now, source="verify_finding",
                    detail=detail, intent_id=_iid_now)

        if str(result or "").strip().lower() in ("reproduced", "reproducible"):
            result = "verified"
        # ---- 收敛护栏：只约束 result=verified 的重试 ----
        # 真实事故 #116：finding #1 早已 not_reproduced，却仍被同一意图连续 10 次
        # verify_finding(verified) 试探；这里直接拒绝，不写状态、不记 proof gap。
        # 注意：not_reproduced / suspect / refuted 等“结束复核”的写回永远放行，
        # 不占重试上限 —— 否则已失败 3 次后连否定结论都落不了库。
        if str(result) == "verified":
            _cur_state = await _verify_finding_state(ctx, _fid_now)
            if _cur_state in _VERIFY_FINDING_NEGATIVE_STATES:
                # 否定终态重开：只认“否定之后新产生的 exchange”作为新证据。
                # 门槛不过时不写状态、不记 proof gap、不占验证额度；过了仍走原证明门禁。
                from qsight.core import proof_gate as _pg_fresh

                _ev_gate = await _pg_fresh.new_evidence_after_negative(
                    ctx.store, ctx.task_id, _fid_now, evidence_exchange_ids,
                    current_state=_cur_state)
                if not _ev_gate.get("has_new_evidence"):
                    return _verify_negative_reopen_rejection(
                        _fid_now, _cur_state, _ev_gate)
            # 同一 intent+finding 的 verified 尝试次数硬上限：达到上限后本次调用
            # 不再执行、不再写状态，避免 proof gap 无限循环。
            async with ctx.write_lock:
                _reserved = await _reserve_verify_attempt(ctx, _fid_now)
                if not _reserved.get("allowed"):
                    _attempts = int(_reserved.get("attempts") or 0)
                    if _reserved.get("reason") == "per_intent":
                        return (f"已停止复核：本意图 #{_iid_now} 对 finding #{_fid_now} 的 "
                                f"verify_finding(verified) 尝试已达硬上限 "
                                f"{VERIFY_FINDING_MAX_ATTEMPTS} 次，本次不再执行、不再记录 proof gap。\n"
                                f"不要继续重试同一 finding 的 verified 结论：同一意图+同一 finding 最多验证 "
                                f"{VERIFY_FINDING_MAX_ATTEMPTS} 次。请保留现有结论并转向报告/收尾；"
                                "如确有新证据，请另走新 finding 或人工复核；"
                                "若确认应否定，可直接 result=not_reproduced/suspect 结束复核。")
                    # 跨意图全局硬上限：换意图也不能把同一 finding 重新打开继续刷。
                    return (f"已停止复核：finding #{_fid_now} 在本任务内的跨意图全局 "
                            f"verify_finding(verified) 尝试已达硬上限 "
                            f"{VERIFY_FINDING_MAX_ATTEMPTS} 次"
                            f"（本意图 #{_iid_now} 已用 {_attempts} 次），"
                            "本次不再执行、不再记录 proof gap。\n"
                            f"不要换意图继续重试同一 finding：同一 finding 在 task 内所有意图合计最多验证 "
                            f"{VERIFY_FINDING_MAX_ATTEMPTS} 次。请保留现有结论并转向报告/收尾；"
                            "如确有新证据，请另走新 finding 或人工复核；"
                            "若确认应否定，可直接 result=not_reproduced/suspect 结束复核。")
        if str(result or "").strip().lower() in (
                "not_reproduced", "refuted", "false_positive", "false-positive", "discarded"):
            with contextlib.suppress(Exception):
                from qsight.core import belief_graph as _bg_refute
                await _bg_refute.invalidate_finding(
                    ctx.store, ctx.task_id, int(finding_id or 0),
                    reason=f"verify_finding result={result}")
        if str(result) == "verified" and (
                not str(positive or "").strip() or not str(negative or "").strip()
                or not str(oracle or "").strip()):
            await _gate_gap(
                f"verify_finding(#{_fid_now}, result=verified) 缺少 positive/negative/oracle；"
                "未写入 verified。")
            return ("暂不记为 verified：独立复核必须同时给出 "
                    "positive（正对照）、negative（同请求形状的负对照）、"
                    "oracle（为何正负差异只能由这个漏洞解释）。\n"
                    "仅重放同一响应、用“请输入正确的验证码”之类消息推断密码有效不算；"
                    "看不到反事实差异时请改传 result=suspect / not_reproduced。")
        if str(result) == "verified":
            with contextlib.suppress(Exception):
                from qsight.core import oracle_quality as _oq
                _fmeta = await ctx.store._fetchone(
                    "SELECT title, COALESCE(repro,'') repro, COALESCE(vulnclass,'') vulnclass,"
                    " COALESCE(evidence,'') evidence, COALESCE(evidence_quotes,'') evidence_quotes,"
                    " COALESCE(verify_note,'') verify_note FROM findings"
                    " WHERE task_id=? AND id=?", (ctx.task_id, _fid_now))
                _meta_blob = " ".join(str(_fmeta[k] or "") for k in (
                    "title", "repro", "vulnclass")) if _fmeta is not None else ""
                _rce_claim = bool(re.search(
                    r"命令执行|命令注入|command\s+(?:execution|injection)|cmd=|shell\s+exec",
                    _meta_blob, re.I)) and not bool(re.search(
                    r"上传|upload|webshell", _meta_blob, re.I))

                async def _downgrade_fake_rce(why: str) -> None:
                    """A rejected command-evidence claim is not just a proof gap:
                    if the finding's *existing* proof is also only demo commands /
                    a fixed command map, keep the false 'verified' from surviving
                    later attempt failures (observed with #212/#214)."""
                    if _fmeta is None:
                        return
                    _existing = "\n".join(str(_fmeta[k] or "") for k in (
                        "evidence", "evidence_quotes", "verify_note"))
                    _old = _oq.assess_command_evidence(_existing)
                    if _old.get("verdict") != "fixed_command_echo":
                        return
                    await ctx.store._exec(
                        "UPDATE findings SET verify_state='not_reproduced',"
                        " impact_state='suspected', proof_level=0, proof_basis=''"
                        " WHERE task_id=? AND id=?", (ctx.task_id, _fid_now))
                    with contextlib.suppress(Exception):
                        from qsight.core import belief_graph as _bg_down
                        await _bg_down.invalidate_finding(
                            ctx.store, ctx.task_id, _fid_now,
                            f"oracle_quality: {why}; existing proof = {_old.get('verdict')}")

                # Include the negative/control field: it is where fixed-command
                # fallbacks such as "uid=33 for unknown command" are recorded.
                _oq_text = "\n".join(x for x in (str(evidence_quotes or ""),
                                                 str(positive or ""), str(negative or ""),
                                                 str(oracle or "")) if x)
                _oq_res = _oq.classify_diff("", _oq_text)
                if _oq_res.get("verdict") in ("login_gate_noise", "random_token_noise"):
                    await _gate_gap(
                        f"verify_finding(#{_fid_now}) oracle_quality={_oq_res.get('verdict')}；"
                        "登录门禁页/随机 token 差异不能记为 verified。")
                    return ("暂不记为 verified：oracle_quality 判定为 "
                            f"{_oq_res.get('verdict')}（{_oq_res.get('reason', '')}）；"
                            "请改用真实业务数据差异或提供对照后重试。")
                _cmd_res = _oq.assess_command_evidence(_oq_text)
                if _cmd_res.get("noise"):
                    await _gate_gap(
                        f"verify_finding(#{_fid_now}) command_evidence={_cmd_res.get('verdict')}；"
                        "固定命令映射/仅示例命令不能当任意 RCE。")
                    await _downgrade_fake_rce(str(_cmd_res.get("verdict") or "command_evidence"))
                    return ("暂不记为 verified：oracle_quality 判定为 "
                            f"{_cmd_res.get('verdict')}（{_cmd_res.get('reason', '')}）；"
                            "请用不存在的命令/随机 echo 命令/任意文件读取做对照，确认不是固定映射。")
                if _rce_claim and _cmd_res.get("verdict") == "not_command_evidence":
                    await _gate_gap(
                        f"verify_finding(#{_fid_now}) RCE 结论缺少可核验的命令输出/对照证据。")
                    await _downgrade_fake_rce("rce_without_command_evidence")
                    return ("暂不记为 verified：这是 RCE/命令执行类 finding，"
                            "必须给出命令回显 + 任意命令对照（随机 echo / 不存在命令 / 不存在的路径），"
                            "只有文字描述或示例命令不算。")
                from qsight.core import gate_assertions as _ga_f
                _ga_res = await _ga_f.evaluate(ctx.store, ctx.task_id, _oq_text, scope="general")
                if _ga_res.get("reject"):
                    await _gate_gap(
                        f"verify_finding(#{_fid_now}) gate_assertion={_ga_res.get('name')}；"
                        "编译断言否决。")
                    with contextlib.suppress(Exception):
                        from qsight.core import belief_graph as _bg_f
                        await _bg_f.invalidate_finding(
                            ctx.store, ctx.task_id, _fid_now,
                            f"gate assertion: {_ga_res.get('name')}")
                    await _downgrade_fake_rce("gate_assertion")
                    return ("暂不记为 verified：gate assertion 命中 "
                            f"{_ga_res.get('name')}（{_ga_res.get('reason', '')}）。")
        if str(result) == "verified":
            # 第 3 条：高价值“接管/登录成功”结论的验证时门禁。
            # 事故 #242：verify_http 只命中重置响应“命中 1 个账号”就被标成
            # verified/impact-proven，实际 admin 登录返回 200 登录页、凭据失效。
            # 事后审计能撤销，但更便宜的是在写入 verified 前要求有效 admin 会话。
            with contextlib.suppress(Exception):
                _trow = await ctx.store._fetchone(
                    "SELECT title, COALESCE(repro,'') repro, COALESCE(vulnclass,'') vulnclass,"
                    " COALESCE(evidence,'') evidence FROM findings"
                    " WHERE task_id=? AND id=?", (ctx.task_id, _fid_now))
                _claim_text = (" ".join(str(_trow[k] or "") for k in
                                        ("title", "repro", "vulnclass", "evidence"))
                               if _trow is not None else "")
                _claim_text += (f"\n{note}\n{positive}\n{oracle}\n{evidence_quotes}")
                if (_claims_valid_session(_claim_text)
                        and re.search(r"\badmin(?:istrator)?\b|管理员", _claim_text, re.I)):
                    _claim_err = await _session_claim_conflict(ctx, _claim_text, "")
                    if _claim_err:
                        await _gate_gap(
                            f"verify_finding(#{_fid_now}) 声称管理员登录成功/接管，"
                            "但当前没有有效 admin 会话凭据；未写入 verified。")
                        return ("暂不记为 verified：该结论声称管理员登录成功/账号接管，"
                                "但当前没有有效的 admin 会话凭据（candidate/expired 不能当证明）。"
                                + _session_verify_guide(_fid_now or "N") +
                                "若只有密码重置接口回显，只能按未授权重置/影响未证实处理。")
        _verify_note = (str(note or "") +
                        (f"\n正对照：{positive}" if str(positive or "").strip() else "") +
                        (f"\n负对照：{negative}" if str(negative or "").strip() else "") +
                        (f"\noracle：{oracle}" if str(oracle or "").strip() else ""))[:1000]
        if str(result) == "verified" and str(proof_basis or "").strip().lower() == "static-analysis-unexecuted":
            await _gate_gap(
                f"verify_finding(#{_fid_now}) proof_basis=static-analysis-unexecuted；"
                "未执行的静态结论不能记为 verified。")
            return "暂不记为 verified：未执行的静态结论只能算 suspect/静态线索，不能当作已执行验证。"
        if str(result) == "verified":
            if int(proof_level or 0) < 3:
                await _gate_gap(
                    f"verify_finding(#{_fid_now}) proof_level={int(proof_level or 0)}<3；"
                    "proof gate 未放行。")
                return ("暂不记为 verified：proof_level 必须 >=3（真实数据/关键影响），"
                        "1=报错/差异，2=结构操纵，3=真实数据，4=关键影响。")
            # Exchange-bound quotes: when the worker provides real exchange ids,
            # derive verbatim quotes from those response bodies instead of
            # requiring it to retype exact lines from memory.  This fixes the
            # high-value SQLi case (#220) where verification kept failing with
            # "quote not found" while real traffic existed.
            _ex_ids = list(dict.fromkeys(
                int(x) for x in re.findall(r"\d+", str(evidence_exchange_ids or ""))[:20]))[:20]
            _bound_ex: list[Any] = []
            if _ex_ids:
                try:
                    _ph = ",".join("?" for _ in _ex_ids)
                    _bound_ex = await ctx.store._fetchall(
                        "SELECT id, url, resp_body AS body FROM exchanges"
                        " WHERE task_id=? AND id IN (" + _ph + ")",
                        (ctx.task_id, *_ex_ids)) or []
                except Exception:
                    _bound_ex = []
                if len(_bound_ex) < len(_ex_ids):
                    _found = {int(r["id"]) for r in _bound_ex}
                    _missing = [str(x) for x in _ex_ids if int(x) not in _found]
                    await _gate_gap(
                        f"verify_finding(#{_fid_now}) evidence_exchange_ids 不属于本任务："
                        f"{','.join(_missing[:6])}；proof gate 未放行。")
                    return ("暂不记为 verified：evidence_exchange_ids 包含不存在或不属于本任务的 "
                            "exchange id。请用 traffic_search/traffic_get 确认本任务 exchange id。")
                if not str(evidence_quotes or "").strip():
                    _auto: list[str] = []
                    for _er in _bound_ex:
                        _blob = str(_er["body"] or "")
                        _lines = [x.strip() for x in _blob.splitlines()
                                  if 8 <= len(x.strip()) <= 240]
                        _pref = [x for x in _lines if re.search(
                            r"UPDATE|命中|密码|uid=|root:|成功|error|ok|token|session|上传|upload",
                            x, re.I)]
                        for _ln in (_pref[:3] or _lines[:3]):
                            if _ln not in _auto:
                                _auto.append(_ln)
                    if _auto:
                        evidence_quotes = "\n".join(_auto[:6])
            _quotes = [x.strip() for x in str(evidence_quotes or "").splitlines()
                       if len(x.strip()) >= 4]
            if not _quotes:
                await _gate_gap(
                    f"verify_finding(#{_fid_now}) 缺少 evidence_quotes（逐字引用）；"
                    "proof gate 未放行。")
                return "暂不记为 verified：必须提供 evidence_quotes，逐字引用绑定响应/输出中的关键行。"
            _f = await ctx.store._fetchone(
                "SELECT evidence, COALESCE(report,'') report FROM findings WHERE task_id=? AND id=?",
                (ctx.task_id, int(finding_id)))
            _ev_txt = str(_f["evidence"] or "") if _f else ""
            _rp_txt = str(_f["report"] or "") if _f else ""
            _ev_all = f"{_ev_txt}\n{_rp_txt}"
            _ex = await ctx.store._fetchall(
                "SELECT id, resp_body AS body FROM exchanges WHERE task_id=? "
                "ORDER BY id DESC LIMIT 200",
                (ctx.task_id,))
            # docs/326: identity_action/login 的 200 响应（token + user/roles）常被
            # 原样保存为 credential.source；它也是已校验的真实响应，允许作为
            # 弱口令登录成功 finding 的 evidence_quotes 来源。
            try:
                _cred_rows = await ctx.store._fetchall(
                    "SELECT source FROM credentials WHERE task_id=?", (ctx.task_id,))
            except Exception:
                _cred_rows = []
            # observed 事实的 observed_quote 也是已核验的逐字观察，可作 quote 的合法来源
            # （例如来自 activity 的工具输出，未必进 exchanges）。
            try:
                _frows = await _provenance_facts(ctx.store, ctx.task_id)
            except Exception:
                _frows = []
            _obs_quotes = [str(r["payload"].get("observed_quote") or "")
                           for r in _frows if r.get("observed_ok")]
            _corpus = _ev_all
            _corpus += "\n" + "\n".join(str(x["body"] or "") for x in (_ex or []))
            _corpus += "\n" + "\n".join(str(x["body"] or "") for x in (_bound_ex or []))
            _corpus += "\n" + "\n".join(
                str(x["source"] or "") for x in (_cred_rows or []))
            _corpus += "\n" + "\n".join(q for q in _obs_quotes if q)
            _miss = [q for q in _quotes if q not in _corpus]
            if _miss:
                await _gate_gap(
                    f"verify_finding(#{_fid_now}) 有 {len(_miss)} 条 evidence_quotes "
                    "在绑定证据/响应里找不到逐字文本；proof gate 未放行。")
                return (f"暂不记为 verified：有 {len(_miss)} 条 evidence_quotes 在绑定证据/"
                        "响应里找不到逐字文本（不能凭记忆复述）。请从真实响应重新引用，"
                        "或者降为 suspect。")
            # docs/320：不能只靠未观察事实（模型自述/输入回显）把 finding 记为 verified。
            # 允许 observed 事实（#id 引用 / observed_quote 命中）、已复核发现，或出现在
            # 真实 exchange 响应里的逐字引用（上面的 quote 校验已保证来自绑定材料）。
            _ref_ids = list(dict.fromkeys(
                int(x) for x in re.findall(r"#(\d{1,7})", _ev_all)))[:50]
            _ref_nodes = await _nodes_by_ids(ctx.store, ctx.task_id, _ref_ids)
            _ref_verified = await _verified_finding_ids(ctx.store, ctx.task_id, _ref_ids)
            _ref_obs: set[int] = set()
            _ref_unobs: set[int] = set()
            for _nid in _ref_ids:
                _n = _ref_nodes.get(_nid)
                if _n is None or str(_n.get("kind") or "") != "fact":
                    continue
                if await _observed_fact_ok(ctx.store, ctx.task_id, _n):
                    _ref_obs.add(_nid)
                elif _nid not in _ref_verified:
                    _ref_unobs.add(_nid)
            _obs_content: set[int] = set()
            _unobs_content: set[int] = set()
            _obs_quote_hit = False
            for _fr in _frows:
                _fdet = str(_fr.get("detail") or "").strip()
                _fsum = str(_fr.get("summary") or "").strip()
                _matched = ((len(_fdet) >= 12 and _fdet in _ev_all)
                            or (len(_fsum) >= 8 and _fsum in _ev_all))
                if _fr.get("observed_ok"):
                    _oq = str(_fr["payload"].get("observed_quote") or "")
                    if _oq and (_oq in _ev_all
                                or any(_oq in q or q in _oq for q in _quotes)):
                        _obs_quote_hit = True
                    if _matched:
                        _obs_content.add(int(_fr["id"]))
                elif _matched:
                    _unobs_content.add(int(_fr["id"]))
            _has_exchange_quote = any(
                q in str(x["body"] or "") for q in _quotes for x in (_ex or []))
            _observed_support = bool(
                _ref_obs or _ref_verified or _obs_content or _obs_quote_hit
                or _has_exchange_quote)
            _unobserved = sorted(_ref_unobs | _unobs_content)
            if _unobserved and not _observed_support:
                await _gate_gap(
                    f"verify_finding(#{_fid_now}) 绑定证据只靠未观察事实 "
                    f"#{_unobserved[0]}，没有 observed 事实/真实响应引用/已复核发现支撑；"
                    "proof gate 未放行。")
                return ("暂不记为 verified：绑定证据只靠未观察事实 "
                        f"#{_unobserved[0]}（payload.observed!=true，或仅模型自述/输入回显），"
                        "没有 observed 事实、真实响应逐字引用或已复核发现支撑。"
                        "请从真实响应重新引用 evidence_quotes，或先用 record_fact("
                        "provenance_ref='exchange:<id>'|'activity:<id>', "
                        "observed_quote='…') 固化 observed 事实；否则请降为 suspect。")
        _proof_meta: dict[str, Any] = {}
        _state_final = str(result or "")
        if str(result) == "verified":
            # docs/359 P0-2: verified success must attach exchange refs/quotes,
            # go through store.verify_finding + ProofObject, and record a proof
            # gap when any gate (or the certificate) fails.
            from qsight.core.proof_gate import promote_finding_from_verification

            _quotes_bridge = [x.strip() for x in str(evidence_quotes or "").splitlines()
                              if len(x.strip()) >= 4]
            _matched_ex_ids: list[int] = []
            for _x in (_ex or []):
                _body_x = str(_x["body"] or "")
                if not any(q in _body_x for q in _quotes_bridge):
                    continue
                try:
                    _eid_x = int(_x["id"] or 0)
                except (KeyError, TypeError, ValueError):
                    _eid_x = 0
                if _eid_x and _eid_x not in _matched_ex_ids:
                    _matched_ex_ids.append(_eid_x)
                if len(_matched_ex_ids) >= 8:
                    break
            _wb = await promote_finding_from_verification(
                ctx.store, ctx.task_id, _fid_now,
                source="verify_finding", intent_id=_iid_now,
                worker=str(getattr(ctx, "worker", "") or "worker"),
                note=_verify_note, success_detail=_verify_note[:400],
                positive=str(positive or ""), negative=str(negative or ""),
                oracle=str(oracle or ""), evidence_quotes=str(evidence_quotes or ""),
                proof_level=int(proof_level or 0),
                proof_basis=str(proof_basis or ""),
                counterevidence=str(counterevidence or ""),
                exchange_ids=_matched_ex_ids,
                retests=[f"verify_finding: independent intent={_iid_now}, controls + quotes"],
                verifier=(f"verify_finding:intent:{_iid_now}" if _iid_now
                          else "verify_finding:independent"),
                extra={"controls": {"positive": str(positive)[:300],
                                    "negative": str(negative)[:300],
                                    "oracle": str(oracle)[:300]}})
            if _wb.get("gap") == "same_intent":
                return ("ERROR: 复核必须来自不同意图：原始发现意图不能给自己作证\n"
                        "复核必须由**另一条意图**发起：派一条新意图重新触发这个漏洞，"
                        "再用那条意图的 worker 调 verify_finding。")
            _state_final = str(_wb.get("verify_state") or "")
            if _wb.get("gate") != "verified":
                if _wb.get("gap") in ("finding_not_found", "verify_error", "no_linked_finding"):
                    return f"ERROR: {_wb.get('detail') or _wb.get('gap')}"
                if _state_final in ("suspect", "not_reproduced", "discarded"):
                    return (f"已记录复核结论：#{finding_id} → {_state_final}"
                            f"（proof gap 已记录：{_wb.get('gap') or 'proof_gate'}）")
                return (f"暂不记为 verified：{_wb.get('detail') or 'proof gate 未放行'}"
                        "（proof gap 已记录）")
            _proof_meta = {
                "proof_id": str(_wb.get("proof_id") or ""),
                "proof_digest": str(_wb.get("proof_digest") or ""),
            }
            _proof_meta = {k: v for k, v in _proof_meta.items() if v}
        else:
            try:
                _res = await ctx.store.verify_finding(
                    ctx.task_id, int(finding_id), intent_id=ctx.intent_id,
                    result=result, note=_verify_note,
                    proof_level=int(proof_level or 0),
                    proof_basis=str(proof_basis or ""),
                    evidence_quotes=str(evidence_quotes or ""),
                    counterevidence=str(counterevidence or ""))
                _state_final = str((_res or {}).get("verify_state") or result)
            except ValueError as exc:
                return (f"ERROR: {exc}\n复核必须由**另一条意图**发起：派一条新意图重新触发这个漏洞，"
                        "再用那条意图的 worker 调 verify_finding。")
        with contextlib.suppress(Exception):
            from qsight.core import event_log as _elog

            _kind = ("finding.verified" if _state_final == "verified"
                     else "finding.discarded" if _state_final in ("discarded", "not_reproduced")
                     else "finding.suspect")
            _payload = {"finding_id": int(finding_id), "result": _state_final,
                        "note": str(_verify_note or "")[:400]}
            _payload.update(_proof_meta)
            await _elog.append(ctx.store, ctx.task_id, _kind,
                               _payload,
                               actor="worker", ref=f"finding:{finding_id}")
        return f"已记录复核结论：#{finding_id} → {_state_final}"

    # ---------------- 文件 ----------------
    def _as_handle(path: str) -> str:
        """把"看起来像落盘句柄"的路径归一成纯 id（`x.txt` / `@out:x` / `outputs/…/x.txt`）。"""
        raw = str(path or "").strip().replace("\\", "/")
        raw = raw.rsplit("/", 1)[-1]
        raw = raw.replace("@out:", "")
        if raw.endswith(".txt"):
            raw = raw[:-4]
        return raw if re.fullmatch(r"[0-9a-f]{8,32}", raw) else ""

    async def read_file(path: str = "", offset: int = 0, limit: int = 20000) -> str:
        resolved = True
        try:
            p = _safe_path(ctx, path)
        except Exception as exc:                                   # noqa: BLE001
            resolved, p = False, None
            _err = str(exc)
        if not resolved:
            _oid = _as_handle(path)
            if _oid:
                return _out_store.read(ctx, _oid, offset=offset, limit=limit)
            return f"ERROR: {_err}"
        if not p.exists():
            # 落盘句柄不在工作区里（在 data/outputs/<task>/）—— 模型照旧写文件名来读，
            # 实测 499 次 "文件不存在" 全砸在这（docs/193 P0-4）。这里直接回落句柄层。
            _oid = _as_handle(path)
            if _oid:
                got = _out_store.read(ctx, _oid, offset=offset, limit=limit)
                if not got.startswith("ERROR:"):
                    return got
            return f"ERROR: 文件不存在：{path}"
        text = p.read_text(encoding="utf-8", errors="replace")
        # 本地文件同样不扫（同上）：自动目标物只作用于**远端响应**。
        return await _spill_output(ctx, text[offset:offset + limit], tag="file")

    async def write_file(path: str = "", content: str = "") -> str:
        try:
            p = _safe_path(ctx, path)
        except Exception as exc:                                   # noqa: BLE001
            return f"ERROR: {exc}"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content or "", encoding="utf-8")
        await ctx.store.add_activity(ctx.task_id, ctx.intent_id, 0, ctx.worker,
                                     f"写文件 {path}", f"{len(content or '')} chars", kind="tool")
        return f"已写入 {path}（{len(content or '')} 字符）"

    # ---------------- 前端/端点（实现下沉到 tools_recon.py） ----------------
    from qsight.core import tools_recon as _recon

    async def harvest_frontend(**kw: Any) -> str:
        return await _recon.harvest_frontend(ctx, **kw)

    async def perm_tree(**kw: Any) -> str:
        return await _recon.perm_tree(ctx, **kw)

    async def discover_endpoints(**kw: Any) -> str:
        return await _recon.discover_endpoints(ctx, **kw)

    async def mine_params(**kw: Any) -> str:
        return await _recon.mine_params(ctx, **kw)

    async def vuln_matrix(**kw: Any) -> str:
        from qsight.core import vuln_matrix as _vm

        out = await _vm.run_matrix(ctx, **kw)
        return json.dumps(out, ensure_ascii=False)[:16000]

    # ---------------- 浏览器/协议/请求格式（实现下沉到 tools_protocol.py） ----------------
    from qsight.core import tools_protocol as _proto

    async def browse(**kw: Any) -> str:
        return await _proto.browse(ctx, **kw)

    async def browser_tool(**kw: Any) -> str:
        return await _proto.browser_tool(ctx, http_request, **kw)

    async def ws_probe(**kw: Any) -> str:
        return await _proto.ws_probe(ctx, **kw)

    async def graphql_introspect(**kw: Any) -> str:
        return await _proto.graphql_introspect(ctx, **kw)

    async def probe_format(**kw: Any) -> str:
        return await _proto.probe_format(ctx, **kw)

    async def probe_api(**kw: Any) -> str:
        return await _proto.probe_api(ctx, http_request, **kw)

    async def credential_rule_infer(**kw: Any) -> str:
        return await _proto.credential_rule_infer(ctx, **kw)

    async def tcp_probe(host: str = "", port: int = 0, send: str = "", telnet: bool = False,
                        read_timeout_s: float = 3.0, max_bytes: int = 8192, note: str = "",
                        script: list[str] | None = None, **_: Any) -> str:
        """原始 TCP 交互（telnet/redis/memcached/PWN 服务）：连接 → 发送 → 读回。"""
        if not host or not int(port or 0):
            return "ERROR: 需要 host 与 port"
        with contextlib.suppress(Exception):
            ctx.policy.check_host_port(host, int(port))
        started = time.monotonic()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)),
                                                    timeout=8)
        except Exception as exc:                                   # noqa: BLE001
            return await _concl.net_conclusion(ctx, "tcp_probe", host, int(port), exc,
                                               int((time.monotonic() - started) * 1000))
        chunks: list[bytes] = []
        try:
            with contextlib.suppress(Exception):
                banner = await asyncio.wait_for(reader.read(4096),
                                                timeout=min(1.5, read_timeout_s))
                if banner:
                    chunks.append(banner)
            for line in ([str(x) for x in (script or [])] or ([send] if send else [])):
                writer.write(line.encode("utf-8", "replace") + b"\r\n")
                with contextlib.suppress(Exception):
                    await writer.drain()
                with contextlib.suppress(Exception):
                    resp = await asyncio.wait_for(reader.read(max_bytes // 2),
                                                  timeout=max(2.0, read_timeout_s))
                    if resp:
                        chunks.append(resp)
                await asyncio.sleep(0.4)
            while sum(len(c) for c in chunks) < max_bytes:
                try:
                    data = await asyncio.wait_for(reader.read(4096), timeout=read_timeout_s)
                except asyncio.TimeoutError:
                    break
                if not data:
                    break
                chunks.append(data)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
        body = b"".join(chunks).decode("utf-8", "replace")[:max_bytes]
        ms = int((time.monotonic() - started) * 1000)
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "tcp_probe", True, ms,
                                        "allow", target=f"{host}:{port}")
        return f"TCP {host}:{port}（{ms}ms）\n{body or '（无响应）'}"

    async def sqlmap_scan(url: str = "", data: str = "", level: int = 1, risk: int = 1,
                          technique: str = "", timeout_s: int = 180, **_: Any) -> str:
        """用 sqlmap 做确定性注入检测（装了才跑，没有就明说）。"""
        exe = "tools/bin/sqlmap.py"
        if not Path(exe).exists():
            alt = Path("tools/bin/sqlmap")
            exe = str(alt) if alt.exists() else ""
        if not exe:
            return ("（本机没有 sqlmap）改用手工确定性判断：`' and 1=1 -- -` vs `' and 1=2 -- -` "
                    "的响应差异，或 http_scan(kind='sqli')。")
        cmd = ["python", exe, "-u", url, "--batch", f"--level={int(level)}", f"--risk={int(risk)}"]
        if data:
            cmd += ["--data", data]
        if technique:
            cmd += [f"--technique={technique}"]
        from qsight.core import winflags as _winflags2

        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            creationflags=_winflags2.NO_WINDOW)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=float(timeout_s or 180))
        except asyncio.TimeoutError:
            with contextlib.suppress(Exception):
                proc.kill()
            return f"ERROR: sqlmap 超时（{timeout_s}s）"
        return await _spill_output(ctx, (out or b"").decode("utf-8", "replace")[:8000],
                                   tag="sqlmap")

    async def arsenal_enabled(enabled: bool = True, **_: Any) -> str:
        """武器层（nuclei/ffuf/subfinder…）开关：关掉后只会用 Python 内建手段。"""
        ctx.extra["arsenal_enabled"] = bool(enabled)
        return "武器层已" + ("开启" if enabled else "关闭")

    local = [
        _tool("arsenal_enabled", "武器层（nuclei/ffuf/subfinder…）开关。",
              ApprovalArgs, arsenal_enabled),
        _tool("http_request", "发一次 HTTP 请求（自动走范围校验，响应按不可信数据处理）。这是最通用的入口，代价是**每次都要出网**：同一族的多个 URL 用 urls=[...] 并发，"
                             "近期打过的同一请求会直接复用上次结果（标台账命中）而不重新出网。", HttpRequestArgs, http_request),
        _tool("probe_many", "一次探测多个 URL（1~40 个），返回差异表 + 分组/离群：同族爆破、路径枚举、参数值批量对比都该用它，而不是逐个 http_request。",
              ProbeManyArgs, probe_many),
        _tool("http_scan", "对单个参数做确定性探测：XSS 反射/SQL 报错与布尔差/遍历/命令注入/SSTI/"
                           "IDOR/安全头。返回结构化 JSON（probes + signals），结论自己给。",
              HttpScanArgs, http_scan),
        _tool("submit_flag", "提交 flag：只在值真的在响应/文件里出现过时提交；平台判对即记分。",
              SubmitFlagArgs, submit_flag),
        _tool("flag_hunt", "在**手上已有的可读介质**里找目标物：源码/配置/日志/数据库导出/"
                          "工作区产物。给 text= 或 path=（不给就扫工作区）。"
                          "命中 flag 会直接登记候选；顺带找出密钥/凭据线索。",
              FlagHuntArgs, flag_hunt, read_only=True),
        _tool("harvest_frontend", "采集 SPA 的全部 JS chunk（不只首页引用的那几个），提取路径字面量/路由/权限码/硬编码凭据。前端是 SPA 时，"
                             "先跑它比逐个猜路径高效得多。", HarvestArgs, harvest_frontend),
        _tool("discover_endpoints", "从一个页面及其同源 JS 里提取**真实存在的接口路径**并登记为资产。要测之前先跑它，别猜文件名（猜路径是实测里最烧步数的失败模式）。",
              DiscoverArgs, discover_endpoints),
        _tool("mine_params", "从入口页/同源 JS/表单中挖**真实参数名**（表单 name、URL 查询键、JS 请求体字段），"
                             "写入任务参数候选供后续 probe_many/probe_matrix/probe_api 使用；只做侦察，不发爆破请求。"
                             "发现接口后应先跑它，再决定注入/越权/业务逻辑方向。",
              MineParamsArgs, mine_params, read_only=True),
        _tool("vuln_matrix", "从当前攻击面（端点×参数×身份）自动生成漏洞测试矩阵并按信息增益排序，"
                             "可执行高优行做自动差分探测（SQLi/XSS/SSTI/SSRF/命令注入/文件读取/IDOR/业务逻辑）。"
                             "命中后自动写入 auto_candidate 候选并投递利用链 follow-up；写请求逐条走安全围栏，"
                             "被拦如实返回 blocked。先用 harvest_frontend/mine_params 补攻击面和参数。",
              VulnMatrixArgs, vuln_matrix),
        _tool("perm_tree", "从前端代码重建权限点清单（权限码 + 路由映射），给越权/IDOR 测试提供靶点列表。", PermTreeArgs,
              perm_tree, read_only=True),
        _tool("browse", "用真实浏览器渲染页面（等 JS 执行完），返回渲染后的正文/链接/脚本/表单/localStorage/Cookie 名/控制台错误。"
                             "SPA、JS 路由、登录流之后看真实 DOM 用它。", BrowseArgs,
              browse, read_only=True),
        _tool("browser",
              "真实浏览器执行器（共享 Playwright context，默认绑定浏览器题）：action=open 渲染 SPA/JS 混淆/登录/验证码页并自动捕获全部 HTTP 流量；"
              "fill/click/press/eval 交互登录/挑战；capture 看网络捕获，report 出捕获→重放报告；"
              "replay 用同一会话重放某条捕获请求（走 http_request 的范围/出网门禁，自动带浏览器 Cookie）；"
              "session_export/session_import 在浏览器与 worker 会话/Cookie 间通用交接；"
              "takeover 发起验证码/短信/2FA 操作员接管。浏览器题优先用它，别只对原始 HTML 做正则。",
              BrowserArgs, browser_tool, read_only=False),
        _tool("ws_probe", "WebSocket 握手探测：握手状态/响应头/可选发帧回显，并用外站 Origin 再握一次做对照。只陈述结果，不判定是否可利用。", WsProbeArgs, ws_probe, read_only=True),
        _tool("graphql_introspect", "对 GraphQL endpoint 跑 introspection，一次拿全 Query/Mutation 字段与参数；"
                             "被关闭时给出最小探测与替代入口。", GraphqlArgs,
              graphql_introspect, read_only=True),
        _tool("probe_format", "接口一直 400/415 时用它：用 json/form/multipart/xml 等形态各打一次，告诉你哪种被接受（比反复猜 Content-Type 省几十步）"
                             "。",
              ProbeFormatArgs, probe_format, read_only=True),
        _tool("probe_api", "**通用请求体/组件探测**：解析 JSON/form 响应 schema，对字段做缺失、null、"
                            "类型替换；mode=mass 时测 role/admin/companyId/userId 等批量赋值。"
                            "适合 REST API、表单接口、登录后的对象读写；不是只给 JSON 用。",
              ProbeApiArgs, probe_api),
        _tool("credential_rule_infer", "**默认口令/校验位规则逆推**：输入样例（输入字段 + 要逆推的 output）"
                                        " 与目标账号，搜索数字和/日期/base36/哈希/加减乘异或等简单公式并生成候选。"
                                        " 只生成候选，不验证；worker 必须再用登录接口 + PoW 实际登录。",
              CredentialRuleArgs, credential_rule_infer, read_only=True),
        _tool("probe_matrix", "**对照矩阵**：给定入口，一次跑完「基线 / 换 id / 换身份 / 换方法」"
                              "并输出差异表，直接标出离群行 —— 越权、IDOR、布尔注入都靠它。"
                              "比逐条手打省 4–8 步，也不会被单端点预算掐。",
              ProbeMatrixArgs, probe_matrix, read_only=True),
        _tool("run_authz_experiment", "**执行 authz 实验卡**：读取 `authz-*` 实验卡，"
                                      "自动用匿名+已存凭据做对照矩阵，并回写 verdict/证据线索；"
                                      "优先用这个把越权实验卡落到真实请求。", AuthzRunArgs,
              run_authz_experiment, read_only=True),
        _tool("recon_fusion", "**源码/JS/OpenAPI 联合建模**：解析工作区内的 OpenAPI、JS、"
                              "source map 或直接文本，抽取入口/方法/参数/鉴权，写入世界模型并"
                              "生成对应 authz 实验卡。", ReconFusionArgs,
              recon_fusion, read_only=True),
        _tool("asset_search",
              "**外部资产测绘工具**：当任务 scope 是根域/通配符（如 *.example.com）或需要补全"
              "全域资产时调用。自动按根域查询已配置的 FOFA/Hunter/Quake，过滤范围外/无效/重复"
              "资产，把有效资产写入本任务资产表（含 host/root_domain/service/来源），随后继续"
              "全域渗透测试；无需先预览或手动导入。providers 可留空用已启用引擎。",
              AssetSearchArgs, asset_search, read_only=False),
        _tool("campaign_v2_batch", "**执行 Campaign V2 批量任务**：当前 intent 绑定的 baseline/authz 批量矩阵；"
                                    "一次调用完成整批，不要逐端点手打。", CampaignV2BatchArgs,
              campaign_v2_batch, read_only=True),
        _tool("tcp_probe", "原始 TCP 交互（telnet/redis/memcached/PWN 服务）：连接→发送→读回。",
              TcpProbeArgs, tcp_probe, read_only=True),
        _tool("sqlmap_scan", "用 sqlmap 验证 SQL 注入并取库名（比手搓 payload 稳定）。", SqlmapArgs,
              sqlmap_scan),
        _tool("bash", "执行 shell（bash）。grep/awk/sed/strings 等可用；路径用正斜杠。",
              BashArgs, bash_run),
        _tool("run_oracle",
              "Oracle Lab：盲 oracle 的**正/负重复对照**。盲注/不回显/逐字符提取/命令注入盲打前先用它："
              "给 positive/negative 两个对照（或含 {payload} 的 template）与固定 match 标记，"
              "各重复 ≥3 次；全命中/全不命中且重复一致才判 stable，之后同目标才允许批量提取。action=\"auto\" 自动完成 plan+对照+写入 oracle_gate+首块提取（modes 按 file/status/length/time 回退，probe_template 自定义逐候选探针）；之后 run_oracle(action=\"extract\", max_chunks=1) 自动推进分块提取并返回 state={...} 进度；action=plan/run/chunk/apply/status/reset 可手动控制；action=\"control\"（默认）是旧用法。"
              "HTTP 探针走 http_request（范围/egress 原样校验）；bash 探针走 bash（守卫/沙箱原样生效）。"
              "可传 prefix（已知固定前缀）自动生成 fixed-prefix/base64/hex 的逐候选 match 表。"
              "预检：缺 predicate/positive/negative 直接拒绝（不建计划/不登记/不探测）；"
              "同 target+predicate+plan hash 重复调用返回 duplicate_result 不重跑；"
              "不稳定只允许一次 fallback，之后必须换 hypothesis/oracle 类型。",
              RunOracleArgs, run_oracle),
        _tool("record_fact", "记录一条事实（结论/观察）。同一摘要合并证据，不重复计数。",
              RecordFactArgs, record_fact),
        _tool("insert_assets", "登记资产（url/host/endpoint/credential 等）。",
              InsertAssetsArgs, insert_assets),
        _tool("report_finding", "把真实触发的利用写成漏洞结论（title 说清**根因**，evidence 给 URL + payload + 响应片段）"
                             "。不是只记 payload：根因决定它还能用在哪，影响决定它值多少。",
              ReportFindingArgs, report_finding),
        _tool("list_assets", "列出本任务已发现的资产，用于给意图选锚点。", ListAssetsArgs, list_assets, read_only=True),
        _tool("list_findings", "列出本任务已确认漏洞（标题/等级/状态）。",
              ListFindingsArgs, list_findings, read_only=True),
        _tool("node_detail", "查看任意节点完整内容（摘要+证据+payload）。",
              NodeDetailArgs, node_detail, read_only=True),
        _tool("get_worker_trace", "读取某条意图的执行步骤原文（工具调用与回传）。想知道「之前那条路具体怎么试的」时用它，比重新跑一遍便宜。", WorkerTraceArgs,
              get_worker_trace, read_only=True),
        _tool("search_all_worker_traces", "跨 work 检索执行轨迹（activity + tool_runs），复用别人的观察。"
              "只返回 @trace:a/t 句柄 + 有界预览，不返回大正文；"
              "看摘要/分段读用 get_trace_handle(handle)。",
              SearchTracesArgs, search_all_worker_traces, read_only=True),
        _tool("get_trace_handle", "按 @trace 句柄读取一条执行轨迹/证据（a=activity / t=tool_run / "
              "x=exchange / f=finding / e=归档证据）。默认只返回有界摘要 + @out 归档句柄；"
              "大正文用 offset/limit 分段读（单次最多 4000 字符）。句柄来自 "
              "search_all_worker_traces / get_worker_trace / evidence_search。",
              GetTraceHandleArgs, _trace_handle_reader(ctx), read_only=True),
        _tool("traffic_search", "在已留痕流量里按 URL/响应关键字检索（**不发新请求**；要找某次打过什么先用它）。",
              TrafficSearchArgs, traffic_search, read_only=True),
        _tool("traffic_get", "读取某条流量的请求/响应片段（不可信数据；同样是**读已有记录**，不出网）。", TrafficGetArgs, traffic_get,
              read_only=True),
        _tool("record_credential", "登记拿到的账号/密码/Token/Cookie（fields 必须能在 source 原文中找到）。后续意图可直接复用，"
                             "避免每个意图重新登录。",
              CredentialArgs, record_credential),
        _tool("list_credentials", "列出本任务已登记的账号/口令/Token/Cookie 及其用法（自动隐藏仅在 jar 的匿名会话）。需要身份的时候先查，别用猜的口令去撞。", _ListCredentialsArgs, list_credentials, read_only=True),
        _tool("oast_new", "生成一个可回连的 URL（给 XXE/SSRF/盲打载荷用）；配合 oast_check 看是否收到回连。", OastNewArgs, oast_new),
        _tool("oast_check", "查看某个回连令牌有没有被访问过（带外验证）。", OastCheckArgs, oast_check, read_only=True),
        _tool("exploit_search", "查公开情报：NVD 的 CVE 描述 + GitHub 上的公开 PoC 仓库。指纹出产品/版本后可以用它判断已知漏洞与利用代码是否存在。",
              ExploitSearchArgs, exploit_search, read_only=True),
        _tool("web_search", "**真实联网检索**（DuckDuckGo → GitHub 兜底）：查 CVE/EXP/默认口令/"
                            "框架指纹/报错文案/协议文档。exploit_search 失败时会自动降级到它。",
              ExploitSearchArgs, web_search, read_only=True),
        _tool("web_fetch", "取一个 URL 的正文（去标签、截断）。读文档/源码/公开 EXP 用，比手搓 curl 省回合。",
              WebFetchArgs, web_fetch, read_only=True),
        _tool("rev_template", "逆向**可运行模板**（纯标准库）：elf/pe/struct/xor/crc/rc4/strings/pattern/stack。本环境没有 r2/ghidra/frida，别手写解析器 —— 取模板、改常量、直接跑。",
              RevTemplateArgs, _rev_template_tool, read_only=True),
        _tool("search_experience", "从历史任务经验库检索做法与坑（RAG）。", SearchExperienceArgs,
              search_experience, read_only=True),
        _tool("record_experience", "把可复用的经验写进经验库（任务结束后也能被检索到）。", RecordExperienceArgs,
              record_experience),
        _tool("record_intelligence", "记录情报（kind/value/source）。", IntelArgs, record_intelligence),
        _tool("invalidate_fact", "推翻或降级一条旧结论（前提变了：凭据失效、角色变更、接口消失）。保留原始记录，但后续方向会被告知重核。", InvalidateFactArgs, invalidate_fact),
        _tool("list_skills", "列出可用技能包（api-recon / playwright-cli / scopesentry）。", SkillListArgs, list_skills, read_only=True),
        _tool("load_skill", "按名字加载技能方法论（SKILL.md 或附件），加载即计数。", SkillArgs, load_skill, read_only=True),
        _tool("request_tool_approval", "高风险动作前申请人工审批（阻塞直到有人决策）。", ApprovalArgs,
              request_tool_approval),
        _tool("safety_status", "查看当前任务的安全围栏状态：计数、有效 scoped 授权、待审批申请、已登记 canary。",
              SafetyStatusArgs, safety_status, read_only=True),
        _tool("request_safety_grant", "被安全围栏拦截时，为精确的 tool/action/target 申请操作员 scoped 授权。"
                                     "只登记待审批申请，不会自动授予；批量动作须 allow_mass 并列出 object_ids。",
              RequestSafetyGrantArgs, request_safety_grant),
        _tool("discard_finding", "显式丢弃一条证明不了的候选发现（带原因），不进入报告也不计入目标。", DiscardFindingArgs, discard_finding),
        _tool("verify_finding", "独立复核一条发现：用**不同意图**重新触发，给出 verified / not_reproduced / suspect。"
                             "原始发现意图不能给自己作证。verified 需 positive/negative/oracle + proof_level>=3；"
                             "若真实响应已在 exchanges 中，传 evidence_exchange_ids（逗号分隔）让系统自动抽取逐字 quotes，"
                             "避免手抄 quote 不匹配。", VerifyFindingArgs,
               verify_finding),
        _tool("read_file", "读取工作区文件（大文件会落盘分段给）。", ReadFileArgs, read_file,
              read_only=True),
        _tool("write_file", "写入任务工作区内的文件（路径穿越被拒绝）。", WriteFileArgs, write_file),
        # 扩权必须**在执行侧**可用（docs/194 P0-B）：旧实现只把这个工具给了 planner，
        # 而撞越界的是 worker。题面自带的云存储/第三方域名靠它一句话纳进来。
        _tool("add_task_scope", "把题面/前端产物里出现的主机纳入本任务范围（立即生效）。"
                               "遇到 `[越界·需裁决]` 且确认是本题自带的域名时用它。",
              TaskScopeArgs, _scope_tool(ctx)),
    ]
    registry = [_spec_to_tool(s, ctx) for s in _TOOLKIT_SPECS]
    # 武器层开关（arsenal_enabled=false 时只保留 Python 内建手段）
    if ctx.extra.get("arsenal_enabled", True):
        for name, desc, args_model, fn in _arsenal_specs(ctx,
                                                         ledger_getter=lambda: _ledger(ctx)):
            local.append(_tool(name, desc, args_model, fn))
    # 通用能力适配器（graph_walk/template_probe/race_experiment/blind_extract）：实现下沉到 tools_adapters.py
    from qsight.core.tools_adapters import build_capability_tools as _cap_tools
    local += _cap_tools(ctx)
    local += _mcp_tools(ctx)
    return _instrument(ctx, local + registry, role="worker")


def _mcp_tools(ctx: ToolContext) -> list[BaseTool]:
    """把配置里的 MCP server 提供的远端工具接进来（没配就返回空）。

    `ctx.mcp_servers` 形如 {名字: {"url":..., "token":...}}，`ctx.mcp_tool_cache`
    是上次拉到的工具清单缓存（避免每次构建都发网络请求）。
    """
    servers = getattr(ctx, "mcp_servers", None) or {}
    cache = getattr(ctx, "mcp_tool_cache", None) or {}
    if not isinstance(servers, dict) or not servers:
        return []
    out: list[BaseTool] = []
    try:
        from qsight.mcp_client import call_tool as _mcp_call
    except Exception:
        return []
    for sname, spec in servers.items():
        spec = spec if isinstance(spec, dict) else {"url": str(spec)}
        url, token = str(spec.get("url") or ""), str(spec.get("token") or "")
        if not url:
            continue
        tools = (cache.get(sname) or {}).get("tools") or []
        for t in tools:
            rname = str((t or {}).get("name") or "")
            if not rname:
                continue
            desc = str((t or {}).get("description") or f"[MCP:{sname}] {rname}")[:600]
            schema = (t or {}).get("inputSchema") or {}

            async def _proxy(_name=rname, _surl=url, _tok=token, **kw: Any) -> Any:
                try:
                    res = await _mcp_call(_surl, _tok, _name, dict(kw))
                except Exception as exc:                          # noqa: BLE001
                    return f"ERROR: MCP 调用失败：{type(exc).__name__}: {str(exc)[:160]}"
                return res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)[:8000]

            tool_name = f"mcp_{sname}_{rname}"[:60]
            out.append(_tool(tool_name, desc, None, _proxy, read_only=False))
            with contextlib.suppress(Exception):
                out[-1].args_schema = schema if isinstance(schema, dict) else None
            with contextlib.suppress(Exception):
                out[-1].metadata = {
                    **(out[-1].metadata or {}),
                    "source": "mcp", "mcp": True, "remote": True,
                    "read_only": False,
                }
    return out


# --------------------------------------------------------------------------- #
# planner 工具
# --------------------------------------------------------------------------- #
def build_planner_tools(ctx: ToolContext) -> list[BaseTool]:
    """planner 的工具：读态势、派意图、判目标。"""
    from qsight.rag import search as _rag_search

    async def graph_overview(include_coverage: bool = True) -> str:
        ov = await ctx.store.overview(ctx.task_id)
        if not include_coverage:
            ov.coverage = {}
        return ov.render()

    async def add_intent(summary: str = "", asset_ids: list[int] | None = None,
                         parents: list[int] | None = None, goal_id: int = 0,
                         parent_intent: int = 0,
                         depends_on: list[int] | None = None) -> str:
        """派一条意图（规划者唯一产出手段）。同一句话重复派单只留一条。"""
        # 派单硬规则（docs/161）在 **store 层**（`intent_gate_hook`，启动时绑定）：
        # 被拦的意图仍建节点但置 `blocked`，并进「方向已封闭」清单。
        # 这里不再自己调闸门 —— core 不许 import graphs（tests/test_structure.py）。
        for n in await ctx.store.list_nodes(ctx.task_id, kind="intent", limit=200):
            if str(n.get("summary") or "").strip() == str(summary or "").strip():
                if str(n.get("state") or "") == "blocked":
                    return (f"[暂不派单] 与已拦意图 #{n['id']} 相同："
                            f"{str(n.get('detail') or '')[:400]}")
                return f"意图已存在 #{n['id']}（不要重复派单，请换方向或收尾）"
        async with ctx.write_lock:
            iid = await ctx.store.add_intent(
                ctx.task_id, summary, asset_ids or [], parents or [],
                parent_intent=int(parent_intent or 0),
                depends_on=list(depends_on or []), goal_id=int(goal_id or 0))
        _st, _why = "open", ""
        with contextlib.suppress(Exception):
            _row = await ctx.store._fetchone(
                "SELECT state, detail FROM exploration_nodes WHERE id=?", (iid,))
            if _row is not None:
                _st, _why = str(_row["state"] or "open"), str(_row["detail"] or "")
        if _st == "blocked":
            return f"[暂不派单] {_why[:500]}"
        ctx.extra.setdefault("emitted", []).append(
            {"id": iid, "summary": summary, "asset_ids": asset_ids or []})
        ctx.woken("intent_added")
        return f"已登记意图 #{iid}：{summary}"

    async def list_facts(limit: int = 20) -> str:
        ov = await ctx.store.overview(ctx.task_id, limit=limit)
        return "\n".join(f"#{f.id} {f.summary}" for f in ov.recent_facts) or "（无事实）"

    async def prove_goal(goal_id: int, evidence: str = "", proof_id: str = "") -> str:
        """标记目标达成。**要求证据能落地**：必须引用本任务里 observed 事实、真实请求/
        响应、已复核发现、提交记录或已存储的 Proof Object 证书；未观察事实（模型自述/
        输入回显）不能单独证明目标。"""
        ev = (evidence or "").strip()
        pid = (proof_id or "").strip()
        if pid and pid not in ev:
            ev = (ev + f"\nproof:{pid}").strip() if ev else f"proof:{pid}"
        if len(ev) < 8:
            return ("ERROR: prove_goal 需要可核查的证据 —— 至少写清：哪条事实 / 哪个请求 / "
                    "哪条提交记录或哪个证明证书证明了它。可用 list_facts / list_findings / "
                    "list_proofs / traffic_search 找。")
        async with ctx.write_lock:
            ok, why = await _observed_gate.prove_goal(
                ctx.store, ctx.task_id, int(goal_id), ev, source="tool.prove_goal")
        if not ok:
            return (f"ERROR: 证据没有落到本任务的任何记录上（{why}）。\n"
                    "可引用的东西：observed 事实 id（#12，payload.observed=true）、已复核发现 id、"
                    "真实流量 id/URL、提交记录、已存储的 Proof Object 证书（proof_id 参数，"
                    "或 evidence 里写 proof:<proof_id>）。未观察事实请先用 record_fact("
                    "provenance_ref='exchange:<id>'|'activity:<id>', observed_quote='…') 固化。")
        ctx.woken("goal_proven")
        return f"目标 #{goal_id} 已标记达成（证据已核对：{why}）"

    async def _evidence_supported(ev: str) -> tuple[bool, str]:
        """证据里是否引用了本任务真实存在且**可核验**的记录。返回 (是否通过, 说明)。

        docs/320：节点 id 只有 observed 事实（payload.observed=true 且 provenance
        可复核）和已复核发现（verify_state=verified）算数；未观察事实（模型自述/
        输入回显）不能单独证明目标。真实 URL/exchange、真实提交记录仍可直接引用。
        """
        return await _observed_gate.evidence_supported(ctx.store, ctx.task_id, ev)

    async def list_assets(limit: int = 50) -> str:
        rows = await ctx.store.list_assets(ctx.task_id, limit=limit)
        return _fmt([{k: r[k] for k in ("id", "type", "value", "url")} for r in rows])

    async def list_findings(limit: int = 20) -> str:
        rows = await ctx.store.list_findings(ctx.task_id, limit=limit)
        return _fmt([{"id": r["id"], "title": r["title"], "severity": r["severity"],
                      "verify_state": r.get("verify_state")} for r in rows])

    async def list_goals() -> str:
        rows = await ctx.store.list_nodes(ctx.task_id, kind="goal", limit=50)
        return _fmt([{"id": r["id"], "summary": r["summary"], "state": r["state"]} for r in rows])

    async def list_proofs(finding_id: int = 0, limit: int = 10) -> str:
        """列出本任务的 Proof Object 证明证书（证明目标时可把 proof_id 传给 prove_goal）。"""
        from qsight.core import proof_object as _po

        proofs = await _po.list_proofs(
            ctx.store, ctx.task_id,
            finding_id=int(finding_id or 0) or None,
            limit=max(1, int(limit or 10)))
        if not proofs:
            return "（还没有证明证书：verify_finding 通过且证据达标后会自动生成）"
        rows = []
        for p in proofs:
            off = _po.offline_verify(p, require_verified=True)
            rows.append({
                "proof_id": p.proof_id, "finding_id": p.finding_id,
                "digest": p.certificate_digest[:16] + "…",
                "claim": str(p.claim or "")[:100],
                "proof_level": p.proof_level, "proof_basis": p.proof_basis,
                "sequence": p.sequence, "verified": bool(off.ok and off.verified),
            })
        return (_fmt(rows) + "\n把 proof_id 传给 prove_goal(goal_id, proof_id=...) "
                "即可用证书证明目标。")

    async def node_detail(node_id: int = 0) -> str:
        n = await ctx.store.get_node(int(node_id))
        return _fmt(n) if n else f"没找到节点 #{node_id}"

    async def get_worker_trace(intent_id: int = 0, limit: int = 40) -> str:
        from qsight.core import trace_handles as _th
        return await _th.search_trace_handles(
            ctx, intent=int(intent_id or 0), include_self=True,
            source="activity", limit=limit, preview_chars=200)

    async def list_worker_traces(limit: int = 20, intent_id: int = 0, **_: Any) -> str:
        # intent_trace_summary 只接受 task_id（docs/170）
        rows = await ctx.store.intent_trace_summary(ctx.task_id) or []
        if intent_id:
            rows = [r for r in rows if int((r or {}).get("intent_id") or 0) == int(intent_id)]
        return _fmt(list(rows)[:max(1, int(limit or 20))])


    async def list_companies() -> str:
        return _fmt(await ctx.store.list_companies())

    async def add_company_scope(company: str = "", scope: str = "",
                                    value: str = "", kind: str = "",
                                    **_: Any) -> str:
        scope = scope or value
        company = company or kind or "default"
        # repo 要 company_id（int）；名字先查表（docs/170）
        _cid = 0
        with contextlib.suppress(Exception):
            for _c in await ctx.store.list_companies():
                if str((_c or {}).get('name') or '') == str(company):
                    _cid = int((_c or {}).get('id') or 0)
                    break
        if not _cid:
            return ("ERROR: 没有这家公司：%s（先用 list_companies 看名字；"
                    "本任务范围的授权用 add_task_scope）" % company)
        await ctx.store.add_company_scope(_cid, str(scope), kind=kind or "domain")
        return f"已把 {scope} 纳入 {company} 的资产范围"

    add_task_scope = _scope_tool(ctx)          # 定义在模块级，worker/planner 共用

    async def capability_probe(detail: str = "") -> str:
        """探测执行环境能力（docs/177 A2）：哪些命令真的有、该用什么替代。"""
        from qsight.core import shellenv as _sh

        _sh.probe.cache_clear()          # 每次显式探测都重新测（环境可能变）
        rep = _sh.probe()
        rows = [f"shell = {rep['shell']}（{rep['exe']}）"]
        have = [k for k, v in rep["cmds"].items() if v]
        miss = [k for k, v in rep["cmds"].items() if not v]
        rows.append("可用：" + "、".join(have))
        rows.append("不可用：" + ("、".join(miss) or "无"))
        text = "\n".join(rows)
        with contextlib.suppress(Exception):
            await ctx.store.record_fact(
                ctx.task_id, ctx.intent_id, _sh.capability_fact(),
                "这是本机**实测**的执行环境结论（不是猜测）。不可用的命令不要反复尝试："
                "换等价手段（read_file / decode_blob / bin_inspect / http_request）或用 "
                "`bash` 里的 python 现写。", synthetic=True)
        return text

    async def list_untested_assets(limit: int = 30) -> str:
        rows = await ctx.store.untested_assets(ctx.task_id, limit=limit)
        return _fmt(rows)

    async def goal_met(evidence: str = "", proof_id: str = "", **_: Any) -> str:
        """宣布任务完成（把所有目标标记为已证明）。

        **与 prove_goal 共用同一 observed 证据门禁**（docs/322）：`evidence` 必须落到
        本任务真实 observed 事实 / verified finding / exchange / 提交记录上；未观察
        事实（模型自述、输入回显）不能靠这个"一键完成"工具绕过。
        """
        ev = (evidence or "").strip()
        pid = (proof_id or "").strip()
        if pid and pid not in ev:
            ev = (ev + f"\nproof:{pid}").strip() if ev else f"proof:{pid}"
        if len(ev) < 8:
            return ("ERROR: goal_met 与 prove_goal 共用 observed 证据门禁 —— 至少写清："
                    "哪条 observed 事实 / 哪个真实请求 / 哪条已复核发现或提交记录 / 哪个"
                    "已存 Proof Object 证书证明了所有目标。")
        ok, why = await _observed_gate.evidence_supported(ctx.store, ctx.task_id, ev)
        if not ok:
            return (f"ERROR: goal_met 证据没有落到本任务的任何记录上（{why}）。\n"
                    "未观察事实不能证明目标：请先 record_fact(provenance_ref='exchange:<id>'|"
                    "'activity:<id>', observed_quote='…') 固化，或改用 prove_goal 引用 observed 证据。")
        async with ctx.write_lock:
            n, _why = await _observed_gate.prove_all_goals(
                ctx.store, ctx.task_id, ev, source="tool.goal_met")
        if n == 0 and _why and _why != why:
            return f"ERROR: goal_met 未能标记目标（{_why}）"
        ctx.woken("goal_proven")
        return f"已把 {n} 个目标标记为达成（证据已核对：{why}）"

    async def expand_digest(node_id: int = 0, digest_id: int = 0, **_: Any) -> str:
        node_id = node_id or digest_id
        n = await ctx.store.get_node(int(node_id))
        return _fmt(n) if n else f"没找到节点 #{node_id}"

    async def get_worker_output(intent_id: int = 0) -> str:
        # intent_yields(task_id, *, limit)（docs/170）：按列过滤
        rows = await ctx.store.intent_yields(ctx.task_id) or []
        if intent_id:
            rows = [r for r in rows if int((r or {}).get("intent_id") or 0)
                    == int(intent_id)]
        return _fmt(rows)

    async def kill_work(intent_id: int = 0, reason: str = "") -> str:
        # 签名是 (intent_id, state, result)（docs/170）
        await ctx.store.set_intent_state(int(intent_id or 0), "blocked",
                                         result=str(reason or "")[:400])
        return f"已终止意图 #{intent_id}（blocked）"

    async def steer_work(intent_id: int = 0, instruction: str = "",
                              message: str = "", **_: Any) -> str:
        instruction = instruction or message
        await ctx.store.update_node(int(intent_id or 0),
                                    payload={"steer": str(instruction or "")[:500]})
        return f"已给意图 #{intent_id} 下达纠偏指令"

    async def set_goals(goals: list[str] | None = None) -> str:
        n = 0
        for g in goals or []:
            with contextlib.suppress(Exception):
                await ctx.store.add_node(ctx.task_id, "goal", str(g), state="open")
                n += 1
        return f"已设置 {n} 个目标"

    async def set_constraints(allow: list[str] | None = None,
                             deny: list[str] | None = None) -> str:
        for v in allow or []:
            await ctx.store.add_constraint(ctx.task_id, "allow", v)
        for v in deny or []:
            await ctx.store.add_constraint(ctx.task_id, "deny", v)
        return f"已追加约束：allow {len(allow or [])} 条 / deny {len(deny or [])} 条"

    async def search_experience(query: str = "", limit: int = 5) -> str:
        _task = await ctx.store.get_task(ctx.task_id)
        if str((_task or {}).get("category") or "") in {"tsecbench", "benchmark", "eval"}:
            return "（评测闭卷模式：不召回其他任务的历史经验）"
        rows = await _rag_search(ctx.store, query, k=limit)
        rows = await _experience_with_external(query, limit, rows)
        return _fmt(rows) if rows else "（经验库里没有相近做法）"

    tools = [
        _tool("graph_overview", "读取任务态势：目标、待领取/运行意图、图规模、近期事实与漏洞、覆盖率。",
              GraphOverviewArgs, graph_overview, read_only=True),
        _tool("add_intent", "从 frontier 派一条意图（规划者唯一产出手手段）：无新方向时不要调用。",
              AddIntentArgs, add_intent),
        _tool("list_facts", "读取已确认事实，判断某方向是否已覆盖。", ListFactsArgs, list_facts,
              read_only=True),
        _tool("prove_goal", "用证据证明目标达成；全部目标达成后任务收尾。", ProveGoalArgs, prove_goal),
        _tool("list_assets", "列出本任务已发现的资产，用于给意图加锚点。", ListAssetsArgs,
              list_assets, read_only=True),
        _tool("search_experience", "从历史任务经验库检索做法与坑（RAG）。", SearchExperienceArgs,
              search_experience, read_only=True),
        _tool("list_findings", "列出本任务已确认漏洞（标题/等级/状态）。", ListFindingsArgs,
              list_findings, read_only=True),
        _tool("list_goals", "列出本任务的终极目标及其状态（open/proven），判断还差哪一条。", ListGoalsArgs, list_goals, read_only=True),
        _tool("list_proofs", "列出本任务已存的 Proof Object 证明证书（proof_id / digest / 等级 / 作用的 finding）。"
              "证明目标时可把 proof_id 传给 prove_goal。", ListProofsArgs, list_proofs, read_only=True),
        _tool("node_detail", "查看任意节点完整内容（摘要+证据+payload）。", NodeDetailArgs,
              node_detail, read_only=True),
        _tool("get_worker_trace", "读取某条意图的执行步骤原文（工具调用与回传）。想知道「之前那条路具体怎么试的」"
              "时用它，比重新跑一遍便宜。", WorkerTraceArgs, get_worker_trace,
              read_only=True),
        _tool("get_trace_handle", "按 @trace 句柄读取一条执行轨迹/证据（a=activity / t=tool_run / "
              "x=exchange / f=finding / e=归档证据）。默认只返回有界摘要 + @out 归档句柄；"
              "大正文用 offset/limit 分段读（单次最多 4000 字符）。句柄来自 get_worker_trace。",
              GetTraceHandleArgs, _trace_handle_reader(ctx), read_only=True),
        _tool("list_worker_traces", "列出本任务各意图的步骤数概览（哪条烧得最多、哪条空转），用于挑出该收口或该砍的方向。", WorkerTraceArgs,
              list_worker_traces, read_only=True),
        _tool("list_companies", "列出公司及其资产范围条数，用于确认覆盖率分母的口径。", ListCompaniesArgs, list_companies,
              read_only=True),
        _tool("add_company_scope", "把域名/CIDR/关键词纳入某公司资产范围。", CompanyScopeArgs,
              add_company_scope),
        _tool("add_task_scope", "把目标纳入本任务测试范围（覆盖率分母）。", TaskScopeArgs,
              add_task_scope),
        _tool("capability_probe", "探测本机执行环境：当前 shell、哪些命令可用、哪些不可用（结论会写成事实，避免反复撞同一堵墙）。",
          ListUntestedArgs, capability_probe, read_only=True),
    _tool("list_untested_assets", "列出范围内**还没有任何意图锚定**的资产 —— 这是覆盖率的真实缺口，优先从这里派单。", ListUntestedArgs,
              list_untested_assets, read_only=True),
        _tool("goal_met", "宣布任务完成（把所有目标标记为已证明）。", GoalMetArgs, goal_met),
        _tool("expand_digest", "展开折叠节点（cold digest）的内容。", ExpandDigestArgs,
              expand_digest, read_only=True),
        _tool("get_worker_output", "查看某条意图的最终产出与它产出的全部事实，判断这条路是否已经走完。", WorkerOutputArgs,
              get_worker_output, read_only=True),
        _tool("kill_work", "终止某条意图（标 blocked，不再重派）。", KillWorkArgs, kill_work),
        _tool("steer_work", "给某条正在跑（或下一轮）的意图下达纠偏指令，让它换维度而不是重复。", SteerWorkArgs, steer_work),
        _tool("set_goals", "设置/追加终极目标（运行时改目标用）。目标要能被证据证明，否则收不了尾。", SetGoalsArgs, set_goals),
        _tool("set_constraints", "追加操作约束（allow/deny）。", ConstraintsArgs, set_constraints),
    ]
    return _instrument(ctx, tools, role="planner")


def _split_host(url: str) -> tuple[str, int]:
    host = _host_of(url)
    if ":" in host:
        h, _, p = host.partition(":")
        with contextlib.suppress(Exception):
            return h, int(p)
        return h, 0
    return host, 0
