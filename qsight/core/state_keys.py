"""跨模块 settings 键的**单一来源**（docs/124 §2.7）。

系统里有几组"用 settings 表当消息总线"的契约，写方和读方常常不在一个模块：

```
task.bench_flags.<task_id>   arena/提交动作 写 → 收尾闸门 读
task.bench_code.<task_id>    arena 写        → submit_flag 读
task.memo.<task_id>          runner 写       → runner 读（跨 stop/resume）
task.phase.<task_id>         planner 写      → planner 读
task.assetmap./topology./rules./llm.
mcp.servers / tokens / tools
```

以前这些键是散落在各处的 f-string。改一个名字，另一端就静默读空 —— 这类 bug
不会报错，只会让功能"看起来没生效"（本项目已经踩过一次：`_settle_hypothesis`
丢了 `target`，78 条否证假设零目标回退）。

这里只做两件事：**给出键的唯一构造方式**，以及**读写的薄封装**（类型与默认值集中）。
不引入新的存储机制。
"""

from __future__ import annotations

from typing import Any

#: 单个任务作用域的键前缀（都带 task_id）
TASK_KEYS = {
    "bench_flags": "task.bench_flags.{task_id}",
    "bench_code": "task.bench_code.{task_id}",
    "memo": "task.memo.{task_id}",
    "phase": "task.phase.{task_id}",
    "assetmap": "task.assetmap.{task_id}",
    "topology": "task.topology.{task_id}",
    "rules": "task.rules.{task_id}",
    "llm": "task.llm.{task_id}",
    # docs/168：被判死的路径骨架清单（写方 planner_context，读方 add_intent 钩子）
    "closed_dirs": "task.closed_dirs.{task_id}",
    # docs/168：连续空转轮次（collect 退避用）
    "empty_rounds": "task.empty_rounds.{task_id}",
    # docs/250：finding 后半程 / 授权矩阵 / 凭据利用 的进度键（之前漏注册 → KeyError 被 suppress 吞掉，
    # 导致 docs/248 的 P0-2/3/4 全部静默失效）
    "auto_pipeline": "task.auto_pipeline.{task_id}",
    "authz_done": "task.authz_done.{task_id}",
    "cred_used": "task.cred_used.{task_id}",
    # docs/253：跨意图利用试验账本 / 规划者历史经验只注入一次标记
    "exploit_ledger": "task.exploit_ledger.{task_id}",
    "planner_recall": "task.planner_recall.{task_id}",
    # docs/257 P0-1：finding 流水线失败重试计数
    "auto_pipeline_tries": "task.auto_pipeline_tries.{task_id}",
    # docs/257 P1-1：攻击树快照（可观测/续跑；同时注入 planner/worker）
    "attack_tree": "task.attack_tree.{task_id}",
    # P1 自适应成本/收益预算：任务级账本快照（与 task.memo 里的 adaptive_budget 互为备份）
    "adaptive_budget": "task.adaptive_budget.{task_id}",
    # docs/335 §5.3：单一 Exploit 主线（exploit_builder.py 写/读；每题一条当前主线，旧线归档在 history）
    "exploit_builder": "task.exploit_builder.{task_id}",
    # docs/335 §5.7：通用负证据台账（negative_evidence.py 写/读；closed 只在已测范围/维度内有效）
    "negative_evidence": "task.negative_evidence.{task_id}",
    # docs/335 §5.5：Source-first 模式（source_first.py 写/读；检测、handler→sink 清单与源码观察/proof refs）
    "source_first": "task.source_first.{task_id}",
    # 假设引擎：结构化假设排序与生命周期（hypothesis_engine.py 写/读）
    "hypothesis_engine": "task.hypothesis_engine.{task_id}",
    # Oracle Auto 不稳定/耗尽后的 oracle failure 台账（oracle_fallback.py 写/读；
    # 与 oracle_gate 的 stable 对照记录分离 —— 这里的事件永远不放行 gate）
    "oracle_failures": "task.oracle_failures.{task_id}",
    # docs/350 §6.3：accepted flag → finding/proof 回填后的任务结果记录
    # （flag_backfill.py 写；报告/对账可读 finding_id / proof_id / progress）
    "flag_outcome": "task.flag_outcome.{task_id}",
    # docs/357 P1：通用信息价值排序快照（info_value.py 写；planner/审计读）
    "info_value": "task.info_value.{task_id}",
    # 场景化意图优先级快照（intent_priority.py 写；solver/planner/诊断读）
    "intent_priority": "task.intent_priority.{task_id}",
    # 破坏性高影响动作安全围栏（safety_fence.py 写；活动流/诊断/API 读）
    "safety_state": "task.safety.state.{task_id}",
    "safety_grants": "task.safety.grants.{task_id}",
    "safety_canaries": "task.safety.canaries.{task_id}",
    "safety_grant_requests": "task.safety.grant_requests.{task_id}",
    # docs/357 P2：append-only 证据事件流（evidence_events.py 写；投影见下两键）
    "evidence_events": "task.evidence_events.{task_id}",
    "evidence_events_planner_view": "task.evidence_events.{task_id}.planner_view",
    "evidence_events_audit_view": "task.evidence_events.{task_id}.audit_view",
    # docs/359 列出的顶层前缀别名（与 .planner_view 同一份投影；兼容按前缀排查/测试）
    "evidence_events_planner_view_alias": "task.evidence_events_planner_view.{task_id}",
    # docs/359 P1-1：证据适用性/冲突最新快照（solver_controller tick / record_evidence 写；诊断读）
    "evidence_applicability": "task.evidence_applicability.{task_id}",
    # docs/359 P1-4：覆盖/验证/报告就绪与自动收口信号（task_convergence 写；诊断/planner 读）
    "readiness": "task.readiness.{task_id}",
    # docs/359 P1-3：任务诊断汇总（task_diagnostics 可选持久化；CLI/API 读）
    "diagnostics": "task.diagnostics.{task_id}",
    # docs/359 P1-2：意图 churn 快照（intent_churn 写；planner/CLI 读：取消原因、family/retry 上限）
    "intent_churn": "task.intent_churn.{task_id}",
    # docs/358 P0：长程任务唯一状态（longhorizon_state.py 写/读；计划/计数/预算/租约/报告状态都在这一份 JSON 里）
    "longhorizon_state": "task.longhorizon_state.{task_id}",
    # 任务级自治级别与 standing grants（autonomy.py 写/读；safety_fence observe 强制只读）
    "autonomy_profile": "task.autonomy.profile.{task_id}",
    # 上一轮独立 Critic 复核结论（task.py 写；autonomy.strategy_brief 下轮读）
    "last_critique": "task.last_critique.{task_id}",
}

#: 全局键（不带 task_id）
GLOBAL_KEYS = {
    "mcp_servers": "mcp.servers",
    "mcp_tokens": "mcp.tokens",
    "mcp_tools": "mcp.tools.{server_id}",
}


def task_key(name: str, task_id: str) -> str:
    """`task_key("bench_flags", tid)` → `task.bench_flags.<tid>`。未知名字直接报错。"""
    tpl = TASK_KEYS.get(str(name))
    if tpl is None:
        raise KeyError(f"未知的 task 作用域键：{name}（可选：{', '.join(sorted(TASK_KEYS))}）")
    return tpl.format(task_id=str(task_id or ""))


def global_key(name: str, **kw: Any) -> str:
    tpl = GLOBAL_KEYS.get(str(name))
    if tpl is None:
        raise KeyError(f"未知的全局键：{name}（可选：{', '.join(sorted(GLOBAL_KEYS))}）")
    return tpl.format(**kw)


# --------------------------------------------------------------------- #
# 常用键的读写封装（类型与默认值集中在这里）
# --------------------------------------------------------------------- #
async def get_flag_progress(store: Any, task_id: str, default: str = "") -> str:
    """`"2/3"` 形态：已提交成功 / 总 flag 数（收尾闸门读它）。"""
    got = await store.get_setting(task_key("bench_flags", task_id), default)
    return str(got or default)


async def set_flag_progress(store: Any, task_id: str, value: str) -> None:
    await store.set_setting(task_key("bench_flags", task_id), str(value))


async def get_bench_code(store: Any, task_id: str, default: str = "") -> str:
    got = await store.get_setting(task_key("bench_code", task_id), default)
    return str(got or default)


async def set_bench_code(store: Any, task_id: str, code: str) -> None:
    await store.set_setting(task_key("bench_code", task_id), str(code))


async def get_phase(store: Any, task_id: str) -> dict:
    got = await store.get_setting(task_key("phase", task_id), {})
    return got if isinstance(got, dict) else {}


async def set_phase(store: Any, task_id: str, value: dict) -> None:
    await store.set_setting(task_key("phase", task_id), dict(value or {}))


async def get_memo(store: Any, task_id: str) -> dict:
    got = await store.get_setting(task_key("memo", task_id), {})
    return got if isinstance(got, dict) else {}


async def set_memo(store: Any, task_id: str, value: dict) -> None:
    await store.set_setting(task_key("memo", task_id), dict(value or {}))
