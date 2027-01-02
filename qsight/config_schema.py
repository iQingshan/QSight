"""设置项的声明式 schema 与校验。

这里是设置页、``GET /api/settings/schema``、``PUT /api/settings`` 校验以及
``EDITABLE`` 白名单的**唯一来源**。字段默认值直接取自 :class:`qsight.config.Settings`，
避免 schema 与运行时配置漂移。

生效范围（``effect``）只有三类：

* ``hot``：读取点每次读同一个 ``Settings`` 实例，保存后下一次使用即生效；
* ``new_task``：在创建任务/Runner/Worker 子图时快照，已有任务不回溯；
* ``restart``：只在进程启动时读取一次，必须重启。

部分字段严格说是“下一个意图/下一次 GC”生效，统一归到 ``new_task`` 并在
``effect_note`` 说明，不夸大成热更新。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Annotated, Any, Literal, Mapping
from urllib.parse import urlsplit

from pydantic import Field, StringConstraints, TypeAdapter, ValidationError

from qsight.config import Settings

SCHEMA_VERSION = 1

FieldType = Literal["int", "float", "bool", "string", "enum", "url"]
Effect = Literal["hot", "new_task", "restart"]
Tab = Literal["runtime", "security", "oast"]


@dataclass(frozen=True)
class SettingOption:
    value: str
    label: str


@dataclass(frozen=True)
class SettingSpec:
    key: str
    label: str
    type: FieldType
    description: str
    group: str
    effect: Effect
    effect_note: str = ""
    default: Any = None
    min: float | None = None
    max: float | None = None
    step: float | None = None
    unit: str = ""
    options: tuple[SettingOption, ...] = ()
    secret: bool = False
    confirm: bool = False
    advanced: bool = False
    max_length: int | None = None


@dataclass(frozen=True)
class SettingGroup:
    id: str
    label: str
    tab: Tab
    description: str
    order: int


GROUPS: tuple[SettingGroup, ...] = (
    SettingGroup("budget", "预算与硬停止", "runtime", "单任务 token、LLM 调用和墙钟上限；0 表示不限制（墙钟仅新任务写入）。", 10),
    SettingGroup("adaptive", "自适应成本与收敛", "runtime", "按 token、墙钟、无收益轮次给出 wrapup/stop 决策；账本阈值在新任务初始化时快照。", 20),
    SettingGroup("scheduling", "并发与调度", "runtime", "进程并发上限、每任务意图并发、规划轮次/意图上限与链式派生。", 30),
    SettingGroup("context", "规划上下文与 Worker 行为", "runtime", "规划上下文分段预算、历史裁剪阈值、工具路由和 worker 提前收尾行为。", 40),
    SettingGroup("limits", "工具、限流与代理", "runtime", "单次工具超时、输出上限、每主机速率窗口与 MITM 代理留痕。", 50),
    SettingGroup("chat_sidecar", "对话、RAG 与 Sidecar", "runtime", "对话轮次、RAG 召回以及 Finding Sidecar 的轮次、行动与写回开关。", 60),
    SettingGroup("frontier", "2027 前沿运行面", "runtime", "写回唤醒、pull-drain、统一 guard、角色边界、上下文压缩、证据快照、人工验收与记忆治理；高风险项默认 shadow/off，可灰度。", 65),
    SettingGroup("security", "访问边界与审批", "security", "私网访问、bash 审批、受控执行与操作员接管等安全边界；改动前请确认风险。", 70),
    SettingGroup("sandbox", "沙箱运行时", "security", "沙箱后端、镜像、网络、CPU/内存/PID 限额；在任务 Runner 创建时构建。", 75),
    SettingGroup("oast", "OAST 带外回连", "oast", "回调基地址、provider（local/relay/interactsh）、relay API 与密钥；密钥只写不读。", 80),
    SettingGroup("asset_search", "资产测绘（FOFA / Hunter / Quake）", "runtime", "外部资产搜索引擎的全局开关、默认限额、超时/限速与凭据；凭据只写不读，provider 级配置走 /api/asset-search/providers。", 85),
    SettingGroup("retention", "Checkpoint 保留", "runtime", "checkpoint 保留条数与后台 GC 间隔；轮转策略在下次 GC 读取，GC 周期仅启动时读取。", 90),
)

_MISSING = object()


def _default(key: str) -> Any:
    field = Settings.model_fields.get(key)
    if field is None:
        raise KeyError(f"schema 引用了 Settings 中不存在的字段：{key}")
    return field.default


def _opts(*pairs: tuple[str, str]) -> tuple[SettingOption, ...]:
    return tuple(SettingOption(value, label) for value, label in pairs)


def _spec(
    key: str,
    *,
    group: str,
    label: str,
    type: FieldType,
    description: str,
    effect: Effect,
    effect_note: str = "",
    default: Any = _MISSING,
    min: float | None = None,
    max: float | None = None,
    step: float | None = None,
    unit: str = "",
    options: tuple[SettingOption, ...] = (),
    secret: bool = False,
    confirm: bool = False,
    advanced: bool = False,
    max_length: int | None = None,
) -> SettingSpec:
    if key not in Settings.model_fields:
        raise KeyError(f"schema 引用了 Settings 中不存在的字段：{key}")
    return SettingSpec(
        key=key,
        label=label,
        type=type,
        description=description,
        group=group,
        effect=effect,
        effect_note=effect_note,
        default=_default(key) if default is _MISSING else default,
        min=min,
        max=max,
        step=step,
        unit=unit,
        options=options,
        secret=secret,
        confirm=confirm,
        advanced=advanced,
        max_length=max_length,
    )


#: 每个 schema 字段都在此定义；顺序即组内展示顺序。
SETTING_SPECS: tuple[SettingSpec, ...] = (
    # ---- 预算 / 硬停止 ----
    _spec(
        "task_token_budget", group="budget", label="任务 token 预算", type="int",
        description="单任务 token 上限；0=不限制。>0 时进入软提示/硬门禁，硬停还要求打开“硬预算开关”。",
        effect="hot", min=0, max=2_000_000_000, step=1, unit="tokens",
        effect_note="下一次规划/worker 模型调用边界读取；已有任务的 DB token_budget 列不回溯。",
    ),
    _spec(
        "task_max_llm_calls", group="budget", label="单任务 LLM 调用上限", type="int",
        description="单任务跨意图累计 LLM 调用上限；0=不限制。达到后在下一次模型调用前收尾。",
        effect="hot", min=0, max=1_000_000, step=1, unit="次",
        effect_note="规划与 worker 每次调用模型前读取；已发出的单次请求不打断。",
    ),
    _spec(
        "task_budget_hard", group="budget", label="硬预算开关", type="bool",
        description="开启后 token/LLM 调用到线会在下一次边界强制以 budget_exhausted 收尾；关闭时只做软提示。",
        effect="hot", confirm=True,
        effect_note="下一次规划/worker 边界读取；不会打断在途模型调用。",
    ),
    _spec(
        "task_timeout_s", group="budget", label="任务墙钟超时", type="int",
        description="单任务墙钟上限（秒）；0=不限制。>0 时仅在创建任务时写入 deadline。",
        effect="new_task", min=0, max=604_800, step=1, unit="秒",
        effect_note="创建任务时写入 deadline，已有任务不回溯。",
    ),
    # ---- 自适应 ----
    _spec(
        "adaptive_budget_enabled", group="adaptive", label="自适应预算", type="bool",
        description="按 token、墙钟、无收益轮次给出 wrapup/stop 决策的总开关。",
        effect="new_task", effect_note="Runner 初始化 AdaptiveBudget 时快照；已有任务沿用旧账本配置。",
    ),
    _spec(
        "adaptive_token_budget", group="adaptive", label="自适应 token 预算", type="int",
        description="自适应账本 token 预算；0=回落到 task_token_budget。",
        effect="new_task", min=0, max=2_000_000_000, step=1, unit="tokens",
        effect_note="Runner 初始化时快照；已有任务不回溯。",
    ),
    _spec(
        "adaptive_time_budget_s", group="adaptive", label="自适应墙钟预算", type="int",
        description="自适应账本墙钟预算（秒）；0=回落到 task_timeout_s。",
        effect="new_task", min=0, max=604_800, step=1, unit="秒",
        effect_note="Runner 初始化时快照；已有任务不回溯。",
    ),
    _spec(
        "adaptive_wrapup_ratio", group="adaptive", label="软收尾比例", type="float",
        description="用量达到该比例时建议收尾（0–1，默认 0.8）。",
        effect="new_task", min=0, max=1, step=0.05,
        effect_note="自适应账本阈值在新任务快照；planner 的 token 软提示下一次规划会读新值。",
    ),
    _spec(
        "adaptive_stop_ratio", group="adaptive", label="停止比例", type="float",
        description="用量达到该比例时给出 stop：0=禁用比例停止；默认 1.0。",
        effect="new_task", min=0, max=5, step=0.05,
        effect_note="Runner 初始化时快照；已有任务不回溯。",
    ),
    _spec(
        "adaptive_stagnation_rounds", group="adaptive", label="停滞收尾轮次", type="int",
        description="连续多少轮没有正向收益建议收尾；0=关闭该阈值。",
        effect="new_task", min=0, max=10_000, step=1, unit="轮",
        effect_note="Runner 初始化时快照；已有任务不回溯。",
    ),
    _spec(
        "adaptive_stagnation_stop_rounds", group="adaptive", label="停滞停止轮次", type="int",
        description="连续多少轮没有正向收益给出 stop；0=关闭该阈值。",
        effect="new_task", min=0, max=10_000, step=1, unit="轮",
        effect_note="Runner 初始化时快照；已有任务不回溯。",
    ),
    _spec(
        "adaptive_stop_action", group="adaptive", label="自适应 STOP 动作", type="enum",
        description="stop=下一次规划边界以 budget_exhausted 终止任务（默认）；converge=只收口不终止。",
        effect="hot", options=_opts(("converge", "converge（只收口）"), ("stop", "stop（终止任务）")),
        confirm=True,
        effect_note="规划边界实时读取；不会打断在途 worker。",
    ),
    # ---- 并发 / 调度 ----
    _spec(
        "max_active_tasks", group="scheduling", label="进程并发任务上限", type="int",
        description="进程级同时运行的任务数；0=不限制。超过上限的任务在内存队列等待。",
        effect="hot", min=0, max=128, step=1, unit="个",
        effect_note="保存后立即调整动态闸门；调小不抢占运行中任务，只暂停新准入直到 active 低于新上限。",
    ),
    _spec(
        "max_inflight_per_host", group="scheduling", label="每主机在途意图上限", type="int",
        description="同一 host 同时在途的 worker 意图数；默认 4，0=不限制。多目标任务防止单目标饿死其它目标。",
        effect="new_task", min=0, max=64, step=1, unit="个",
        effect_note="Task 图构建时创建按 host 的信号量；已有任务不回溯。",
    ),
    _spec(
        "verify_lane_enabled", group="scheduling", label="验证意图独立通道", type="bool",
        description="verifier/critic/oracle_engineer 意图使用独立信号量与 host 闸门，不占探索/利用的 worker 槽。",
        effect="new_task",
        effect_note="Task 图构建时创建通道；已有任务不回溯。仍走端点互斥与全部安全门禁。",
    ),
    _spec(
        "verify_lane_concurrency", group="scheduling", label="验证通道全局并发", type="int",
        description="验证通道最多同时跑几条；按 worker_count 收紧，不会超过主通道容量。",
        effect="new_task", min=1, max=8, step=1, unit="条",
        effect_note="Task 图构建时创建；已有任务不回溯。",
    ),
    _spec(
        "verify_lane_per_host", group="scheduling", label="验证通道每主机并发", type="int",
        description="验证通道在同一 host 上的独立在途上限；0=不限制。与 max_inflight_per_host 分开计数。",
        effect="new_task", min=0, max=32, step=1, unit="个",
        effect_note="Task 图构建时创建；已有任务不回溯。",
    ),
    _spec(
        "worker_count", group="scheduling", label="默认每任务并发意图", type="int",
        description="新建任务的默认 max_workers；单任务可在创建请求里覆盖。",
        effect="new_task", min=1, max=16, step=1, unit="个",
        effect_note="创建任务时写入 tasks.max_workers；已有任务不回溯。",
    ),
    _spec(
        "planner_parallel", group="scheduling", label="规划并行路数", type="int",
        description="同一轮用不同提问角度并行询问 planner 的路数；越多越耗 token。",
        effect="hot", min=1, max=8, step=1, unit="路",
    ),
    _spec(
        "planner_max_intents", group="scheduling", label="每轮最大意图数", type="int",
        description="单次规划最多派发的意图数。",
        effect="hot", min=1, max=64, step=1, unit="条",
    ),
    _spec(
        "max_rounds", group="scheduling", label="最大规划轮次", type="int",
        description="任务最多规划轮次；0=不限轮数。到达上限后收尾。",
        effect="hot", min=0, max=10_000, step=1, unit="轮",
    ),
    _spec(
        "max_steps", group="scheduling", label="单意图默认最大步数", type="int",
        description="worker ReAct 的默认步数上限；Agent 配置的 max_steps 可覆盖。",
        effect="new_task", min=1, max=200, step=1, unit="步",
        effect_note="Runner 创建 worker 时快照；已有任务不回溯。",
    ),
    _spec(
        "max_open_intents", group="scheduling", label="活跃意图上限", type="int",
        description="open/running 意图的软上限；超限暂停低优 open，不暂停 running。",
        effect="hot", min=1, max=1_000, step=1, unit="条",
    ),
    _spec(
        "max_intents_total", group="scheduling", label="在途意图总上限", type="int",
        description="open/running/blocked 意图总上限，用于压低派单并发；撞线后不再阻断已成功的目标。",
        effect="hot", min=1, max=100_000, step=1, unit="条",
    ),
    _spec(
        "fallback_intent_cap", group="scheduling", label="兜底意图上限", type="int",
        description="同一任务兜底意图的总条数上限；实测防止同一入口被反复派单。",
        effect="hot", min=1, max=1_000, step=1, unit="条",
    ),
    _spec(
        "no_progress_rounds_to_stop", group="scheduling", label="零产出停机轮次", type="int",
        description="连续多少轮零有效产出后由 planner 硬停；0=禁用。",
        effect="hot", min=0, max=10_000, step=1, unit="轮",
    ),
    _spec(
        "wake_debounce_ms", group="scheduling", label="唤醒去抖", type="int",
        description="worker 完成后合并规划前的等待毫秒数（实现上限 2000ms）。",
        effect="hot", min=0, max=2_000, step=50, unit="ms",
    ),
    _spec(
        "coverage_autopilot", group="scheduling", label="覆盖自动补测", type="bool",
        description="规划无新意图时，自动对未覆盖资产生成补测意图。",
        effect="hot",
    ),
    _spec(
        "chain_derive_enabled", group="scheduling", label="链式派生", type="bool",
        description="意图收尾带 next_hint 时自动派生下一条意图。",
        effect="hot",
    ),
    _spec(
        "chain_max_depth", group="scheduling", label="链最大深度", type="int",
        description="链式派生允许的最大层数（1=只派生一层）。",
        effect="hot", min=1, max=10, step=1, unit="层",
    ),
    _spec(
        "chain_max_derived", group="scheduling", label="单任务最大派生数", type="int",
        description="单任务由链式派生出的意图总数上限。",
        effect="hot", min=1, max=1_000, step=1, unit="条",
    ),
    # ---- 上下文 / worker 行为 ----
    _spec(
        "planner_context_max_chars", group="context", label="规划上下文硬上限", type="int",
        description="planner system/context 的总字符硬预算（默认 64K；调小可省 token/延迟，调大更完整）。",
        effect="hot", min=4_000, max=200_000, step=500, unit="字符",
    ),
    _spec(
        "planner_context_section_budget", group="context", label="规划上下文分段预算", type="bool",
        description="开启后按固定/高/中/低价值段压缩，不再简单从尾部截断。",
        effect="hot",
    ),
    _spec(
        "planner_section_low_cap_chars", group="context", label="低价值段上限", type="int",
        description="历史/账本/统计等低价值段落的摘要上限（字符）。",
        effect="hot", min=100, max=20_000, step=100, unit="字符",
    ),
    _spec(
        "planner_section_medium_cap_chars", group="context", label="中价值段上限", type="int",
        description="预算吃紧时中价值段落的压缩上限（字符）。",
        effect="hot", min=100, max=40_000, step=100, unit="字符",
    ),
    _spec(
        "planner_section_high_cap_chars", group="context", label="高价值段上限", type="int",
        description="总预算仍超限时高价值段落的压缩上限（字符）。",
        effect="hot", min=100, max=80_000, step=100, unit="字符",
    ),
    _spec(
        "planner_max_tokens", group="context", label="规划单次输出上限", type="int",
        description="单次 planner 模型调用的 completion token 上限。",
        effect="hot", min=500, max=200_000, step=500, unit="tokens",
    ),
    _spec(
        "history_budget_chars", group="context", label="历史预算字符", type="int",
        description="单次模型调用携带历史的字符预算；超出折叠成台账而不是删除。",
        effect="new_task", min=1_000, max=1_000_000, step=1_000, unit="字符",
        effect_note="worker 子图按意图构建时读取；已启动意图不回溯，新意图/新任务生效。",
    ),
    _spec(
        "history_keep_tail", group="context", label="完整保留最近消息数", type="int",
        description="历史窗口里保持完整、不折叠的最近消息条数。",
        effect="new_task", min=1, max=200, step=1, unit="条",
        effect_note="worker 子图构建时读取；已启动意图不回溯。",
    ),
    _spec(
        "output_handle_chars", group="context", label="输出句柄阈值", type="int",
        description="单条工具输出超过该字符数就落句柄，头部仍留在上下文。",
        effect="new_task", min=200, max=100_000, step=100, unit="字符",
        effect_note="worker 子图构建时读取；已启动意图不回溯。",
    ),
    _spec(
        "settle_turns", group="context", label="收尾写回轮数", type="int",
        description="意图预算耗尽后给多少轮“只写不探”的收尾机会；0=直接结算。",
        effect="new_task", min=0, max=20, step=1, unit="轮",
        effect_note="worker 子图构建时读取；已启动意图不回溯。",
    ),
    _spec(
        "worker_tool_routing", group="context", label="Worker 工具路由", type="enum",
        description="hints=核心工具常驻+按意图按需绑定；profile=旧的按角色常驻工具集。",
        effect="new_task", options=_opts(("hints", "hints（按需绑定）"), ("profile", "profile（旧行为）")),
        effect_note="worker 子图按意图构建/绑定工具时读取；已绑定工具缓存不回溯。",
    ),
    _spec(
        "worker_terminal_early_stop", group="context", label="终态提前结算", type="bool",
        description="finish_intent/kill_work 被系统接受后立刻结算，不再多跑一轮 LLM。",
        effect="hot",
    ),
    _spec(
        "worker_stall_blocked_steps", group="context", label="停滞早停步数", type="int",
        description="连续多少个工具步全是拦截/重复/空手时提前收尾；0=关闭。",
        effect="hot", min=0, max=50, step=1, unit="步",
    ),
    _spec(
        "worker_stall_min_steps", group="context", label="停滞判定最小步数", type="int",
        description="意图至少执行这么多步后才启用停滞早停。",
        effect="hot", min=1, max=100, step=1, unit="步",
    ),
    _spec(
        "worker_self_check_every", group="context", label="Worker 自检间隔", type="int",
        description="worker 每多少步做一次中途自检；0=关闭。",
        effect="hot", min=0, max=100, step=1, unit="步",
    ),
    _spec(
        "tactic_cards_limit", group="context", label="手法卡注入上限", type="int",
        description="每次注入的通用手法卡最大数量。",
        effect="hot", min=1, max=20, step=1, unit="张",
    ),
    _spec(
        "exploit_max_steps", group="context", label="利用阶段步数", type="int",
        description="利用型意图的长程步数上限（普通意图仍用 max_steps）。",
        effect="new_task", min=1, max=200, step=1, unit="步",
        effect_note="worker 子图按意图构建时读取；已启动意图不回溯。",
    ),
    _spec(
        "deep_mode_round", group="context", label="深度模式起始轮", type="int",
        description="规划轮次达到该值后进入深度模式：停止铺广度，转验证/链/换假设。",
        effect="hot", min=1, max=100, step=1, unit="轮",
    ),
    # ---- 工具 / 限流 / 代理 ----
    _spec(
        "tool_timeout_s", group="limits", label="工具超时", type="int",
        description="单次 bash/http 等工具调用的超时时间。",
        effect="new_task", min=1, max=3_600, step=1, unit="秒",
        effect_note="Runner 创建 ToolContext 时快照；已有任务不回溯。",
    ),
    _spec(
        "tool_output_kb", group="limits", label="工具输出上限", type="int",
        description="单条工具输出最多保留的 KB 数，超出写 spill 文件。",
        effect="new_task", min=1, max=1_024, step=1, unit="KB",
        effect_note="Runner 创建 ToolContext/Sandbox 时快照；已有任务不回溯。",
    ),
    _spec(
        "req_per_sec", group="limits", label="每主机每秒请求数", type="int",
        description="每主机 HTTP 请求滚动窗口上限（每秒）。",
        effect="hot", min=1, max=1_000, step=1, unit="次/秒",
    ),
    _spec(
        "req_per_min", group="limits", label="每主机每分钟请求数", type="int",
        description="每主机 HTTP 请求滚动窗口上限（每分钟）。",
        effect="hot", min=1, max=60_000, step=1, unit="次/分",
    ),
    _spec(
        "proxy_enabled", group="limits", label="任务代理留痕", type="bool",
        description="任务启动时为该任务拉起本地 MITM 代理记录流量；需要 mitmproxy。",
        effect="new_task", advanced=True,
        effect_note="任务 Runner 启动时按设置决定是否拉起；已有任务不回溯。",
    ),
    # ---- chat / sidecar / RAG ----
    _spec(
        "chat_max_turns", group="chat_sidecar", label="对话最大工具轮次", type="int",
        description="普通对话会话允许的最大工具调用轮次。",
        effect="hot", min=1, max=50, step=1, unit="轮",
        effect_note="下一次对话请求读取；进行中的对话不回溯。",
    ),
    _spec(
        "sidecar_max_turns", group="chat_sidecar", label="Sidecar 最大轮次", type="int",
        description="Finding Sidecar 独立会话的最大模型轮次；不占主任务预算。",
        effect="hot", min=1, max=50, step=1, unit="轮",
        effect_note="下一次 Sidecar 会话读取；进行中的会话不回溯。",
    ),
    _spec(
        "sidecar_action_enabled", group="chat_sidecar", label="Sidecar 行动模式", type="bool",
        description="允许 Sidecar 进入行动模式；用户仍须在会话内显式选择 action 并确认。",
        effect="hot", confirm=True,
        effect_note="下一次 Sidecar 请求读取。",
    ),
    _spec(
        "sidecar_writeback_enabled", group="chat_sidecar", label="Sidecar 写回开关", type="bool",
        description="允许 Sidecar 的建议经用户确认后写回主任务（hint/子 finding/证据等）。",
        effect="hot", confirm=True,
        effect_note="下一次 Sidecar 请求读取；已生成的提案不受影响。",
    ),
    _spec(
        "rag_enabled", group="chat_sidecar", label="RAG 启用", type="bool",
        description="关闭后对话/检索不检索、不注入经验。",
        effect="hot",
    ),
    _spec(
        "rag_top_k", group="chat_sidecar", label="RAG 召回条数", type="int",
        description="每次检索注入的经验条数。",
        effect="hot", min=1, max=50, step=1, unit="条",
    ),
    # ---- 安全 ----
    _spec(
        "allow_private_targets", group="security", label="允许访问内网", type="bool",
        description="默认关闭；开启后仍只允许 scope 内私网/回环地址，但会显著扩大可访问面。",
        effect="new_task", confirm=True,
        effect_note="新建任务的 ScopePolicy 会使用新值；已有任务策略不回溯。",
    ),
    _spec(
        "bash_enabled", group="security", label="允许 bash", type="bool",
        description="关闭后 worker 只能走 HTTP 等非 shell 工具。",
        effect="new_task", confirm=True,
        effect_note="Runner 创建 ToolContext 时快照；已有任务不回溯。",
    ),
    _spec(
        "bash_requires_approval", group="security", label="高危命令需审批", type="bool",
        description="开启时 ask 档命令挂起等人工放行；关闭后按规则直接放行，请谨慎。",
        effect="new_task", confirm=True,
        effect_note="已有任务仍保留创建时的审批上下文；新任务生效。",
    ),
    _spec(
        "task_sandbox", group="security", label="受控执行模式", type="enum",
        description="通用 bash 的执行路径：on/host=本机受控层；docker=容器；off=旧执行路径（逃生开关）。",
        effect="hot", options=_opts(
            ("on", "on（受控执行）"), ("host", "host（同 on）"),
            ("docker", "docker（容器）"), ("off", "off（旧路径）")),
        confirm=True,
        effect_note="每次 bash 读取；但进程环境变量 QS_TASK_SANDBOX 非空时环境变量优先，PUT 无法覆盖。",
    ),
    _spec(
        "approval_wait_operator", group="security", label="旧审批通道等待操作员", type="bool",
        description="开启后 tools_approval._ask 不再无人值守自动放行，而是等待操作员在审批中心决定；超时按拒绝处理。",
        effect="new_task", confirm=True,
        effect_note="Runner 创建 ToolContext 时快照；已有任务不回溯。默认关以保持旧语义。",
    ),
    _spec(
        "approval_wait_timeout_s", group="security", label="旧审批通道等待超时", type="int",
        description="approval_wait_operator 开启时，单次等待操作员决定的上限（秒）；超时自动拒绝。",
        effect="new_task", min=1, max=600, step=1, unit="秒", advanced=True,
    ),
    _spec(
        "safety_canary_mode", group="security", label="Canary 归属模式", type="enum",
        description="prefer=显式登记优先、旧命名/来源启发式兜底；strict=只认显式登记表，未登记账号一律走审批。",
        effect="hot",
        options=_opts(("prefer", "prefer（登记优先）"), ("strict", "strict（只认登记）")),
    ),
    _spec(
        "operator_takeover_enabled", group="security", label="允许操作员接管", type="bool",
        description="关闭后 captcha/SMS/2FA/浏览器人工接管 API 均拒绝；egress 审批不受影响。",
        effect="hot",
    ),
    _spec(
        "approval_ttl_s", group="security", label="审批有效期", type="int",
        description="历史保留字段；当前审批记录/过期清理尚未读取该值，本轮仅保持兼容并可持久化。",
        effect="hot", min=1, max=2_592_000, step=1, unit="秒", advanced=True,
        effect_note="当前没有消费点，保存不会改变审批行为（待审批模块接入）。",
    ),
    # ---- 沙箱 ----
    _spec(
        "sandbox_backend", group="sandbox", label="沙箱后端", type="enum",
        description="auto=有 docker 则用 docker，否则 local；local 仅适合开发环境。",
        effect="new_task", options=_opts(("auto", "auto"), ("local", "local"), ("docker", "docker")),
        effect_note="Runner 创建沙箱对象时快照；已有任务不回溯。",
    ),
    _spec(
        "sandbox_image", group="sandbox", label="沙箱镜像", type="string",
        description="Docker 沙箱使用的镜像名。",
        effect="new_task", max_length=255,
        effect_note="Runner 创建沙箱对象时快照；已有任务不回溯。",
    ),
    _spec(
        "sandbox_network", group="sandbox", label="沙箱网络模式", type="enum",
        description="bridge=可联网；none=无网络。",
        effect="new_task", options=_opts(("bridge", "bridge"), ("none", "none")),
        effect_note="Runner 创建沙箱对象时快照；已有任务不回溯。",
    ),
    _spec(
        "sandbox_cpus", group="sandbox", label="沙箱 CPU 限额", type="float",
        description="Docker 沙箱分配的 CPU 核数。",
        effect="new_task", min=0.1, max=64, step=0.1, unit="核",
        effect_note="Runner 创建沙箱对象时快照；已有任务不回溯。",
    ),
    _spec(
        "sandbox_memory_mb", group="sandbox", label="沙箱内存限额", type="int",
        description="沙箱可用内存（MB）。",
        effect="new_task", min=64, max=262_144, step=64, unit="MB",
        effect_note="Runner 创建 TaskContext 时快照；已有任务不回溯。",
    ),
    _spec(
        "sandbox_pids", group="sandbox", label="沙箱 PID 限额", type="int",
        description="沙箱允许的最大进程数。",
        effect="new_task", min=16, max=100_000, step=1, unit="个",
        effect_note="Runner 创建 TaskContext 时快照；已有任务不回溯。",
    ),
    # ---- OAST ----
    _spec(
        "oast_base_url", group="oast", label="回调基地址", type="url",
        description="目标可访问的带外回调基地址（local 模式）；留空自动探测。",
        effect="hot", max_length=2_048,
        effect_note="下一次 OAST 注册/回连生成读取；已生成的 token 不回溯。",
    ),
    _spec(
        "oast_enabled", group="oast", label="启用带外回连", type="bool",
        description="关闭后不再为 SSRF/XXE/盲打等注册 OAST token 或提示带外通道可用。",
        effect="hot",
        effect_note="下一次 OAST 可用性检查/注册读取。",
    ),
    _spec(
        "oast_provider", group="oast", label="OAST Provider", type="enum",
        description="local=主服务内存接收；relay=独立公网 gateway；interactsh=可选外部服务。",
        effect="hot", options=_opts(("local", "local"), ("relay", "relay"), ("interactsh", "interactsh")),
        effect_note="下一次 OAST token 注册/检查读取。",
    ),
    _spec(
        "oast_relay_api_base", group="oast", label="Relay API 基地址", type="url",
        description="relay gateway 的管理 API 基地址；留空回退 oast_base_url。",
        effect="hot", max_length=2_048,
    ),
    _spec(
        "oast_relay_api_key", group="oast", label="Relay API Key", type="string",
        description="relay gateway 的 API Key（Bearer）。只写不读，留空表示不修改。",
        effect="hot", secret=True, max_length=1_024,
        effect_note="下一次 relay 调用读取；保存后写入 .env，但 API/审计不回显。",
    ),
    _spec(
        "oast_token_ttl_s", group="oast", label="OAST Token TTL", type="int",
        description="relay 注册 token 的生命周期（秒）。",
        effect="hot", min=1, max=604_800, step=60, unit="秒",
    ),
    _spec(
        "oast_relay_timeout_s", group="oast", label="Relay 请求超时", type="float",
        description="访问 relay gateway 管理 API 的超时时间（秒）。",
        effect="hot", min=0.5, max=60, step=0.5, unit="秒",
    ),
    _spec(
        "agent_callback_host", group="oast", label="回调主机地址", type="string",
        description="relay/interactsh 模式下本机服务被目标访问的 host（用于 advertise_url）；留空自动探测。",
        effect="hot", max_length=255,
    ),
    _spec(
        "oast_interactsh_server", group="oast", label="Interactsh 服务地址", type="url",
        description="interactsh provider 使用的服务端 URL。",
        effect="hot", max_length=2_048,
    ),
    _spec(
        "oast_interactsh_token", group="oast", label="Interactsh Token", type="string",
        description="interactsh 可选认证 token。只写不读，留空表示不修改。",
        effect="hot", secret=True, max_length=1_024,
        effect_note="下一次 interactsh 调用读取；保存后写入 .env，但 API/审计不回显。",
    ),
    # ---- 资产测绘（docs/370）----
    _spec(
        "asset_search_enabled", group="asset_search", label="启用资产测绘", type="bool",
        description="关闭后资产测绘 preview 直接拒绝；单 provider 连通性测试仍可用。",
        effect="hot",
        effect_note="下一次 preview 读取。",
    ),
    _spec(
        "asset_search_providers", group="asset_search", label="默认启用 Provider", type="string",
        description="逗号分隔的默认启用列表：fofa,hunter,quake；单个 provider 的 enabled 可在测绘配置里覆盖。",
        effect="hot", max_length=200,
    ),
    _spec(
        "asset_search_max_results", group="asset_search", label="单 Provider 最大结果数", type="int",
        description="单 provider 单次 preview 最多保留多少条结果；请求里的 max_results 可再收紧。",
        effect="hot", min=1, max=500, step=1, unit="条",
    ),
    _spec(
        "asset_search_page_size", group="asset_search", label="单页条数", type="int",
        description="每次向 provider 请求的条数（1..100；Hunter 会归一到 10/50/100）。",
        effect="hot", min=1, max=100, step=1, unit="条",
    ),
    _spec(
        "asset_search_max_pages", group="asset_search", label="最大页数", type="int",
        description="单 provider 每个查询最多翻几页，与最大结果数共同截断。",
        effect="hot", min=1, max=10, step=1, unit="页",
    ),
    _spec(
        "asset_search_timeout_s", group="asset_search", label="Provider 请求超时", type="float",
        description="单次访问资产搜索引擎 API 的超时时间（秒）。",
        effect="hot", min=0.5, max=60, step=0.5, unit="秒",
    ),
    _spec(
        "asset_search_rate_limit_s", group="asset_search", label="Provider 限速间隔", type="float",
        description="同一 provider 相邻请求的最小间隔（秒）；每 provider 串行队列。",
        effect="hot", min=0, max=30, step=0.1, unit="秒",
    ),
    _spec(
        "asset_search_max_retries", group="asset_search", label="429/超时重试次数", type="int",
        description="429、超时与瞬时连接错误的有界重试次数；其它 4xx 不重试。",
        effect="hot", min=0, max=5, step=1, unit="次",
    ),
    _spec(
        "asset_search_retry_backoff_s", group="asset_search", label="重试退避基数", type="float",
        description="指数退避的基数（秒）；实际等待有上限，429 优先遵循 Retry-After（有上限）。",
        effect="hot", min=0, max=10, step=0.1, unit="秒",
    ),
    _spec(
        "fofa_base_url", group="asset_search", label="FOFA API 根地址", type="url",
        description="必须为 https 且属于 fofa.info 允许域名；仅 origins 生效，固定路径由适配器拼接。",
        effect="hot", max_length=512,
    ),
    _spec(
        "hunter_base_url", group="asset_search", label="Hunter API 根地址", type="url",
        description="必须为 https 且属于 hunter.qianxin.com。",
        effect="hot", max_length=512,
    ),
    _spec(
        "quake_base_url", group="asset_search", label="Quake API 根地址", type="url",
        description="必须为 https 且属于 quake.360.net。",
        effect="hot", max_length=512,
    ),
    _spec(
        "fofa_email", group="asset_search", label="FOFA 账号邮箱", type="string",
        description="FOFA 可选的 email 参数；只写不读，留空表示不修改/不发送。",
        effect="hot", secret=True, max_length=255,
    ),
    _spec(
        "fofa_key", group="asset_search", label="FOFA API Key", type="string",
        description="FOFA API Key；只写不读，留空表示不修改。",
        effect="hot", secret=True, max_length=512,
        effect_note="下一次 provider 调用读取；保存后写入 .env，但 API/审计/活动不回显。",
    ),
    _spec(
        "hunter_api_key", group="asset_search", label="Hunter API Key", type="string",
        description="奇安信 Hunter api-key；只写不读，留空表示不修改。",
        effect="hot", secret=True, max_length=512,
        effect_note="下一次 provider 调用读取；保存后写入 .env，但 API/审计/活动不回显。",
    ),
    _spec(
        "quake_api_key", group="asset_search", label="Quake API Key", type="string",
        description="360 Quake X-QuakeToken；只写不读，留空表示不修改。",
        effect="hot", secret=True, max_length=512,
        effect_note="下一次 provider 调用读取；保存后写入 .env，但 API/审计/活动不回显。",
    ),
    # ---- checkpoint 保留 ----
    _spec(
        "checkpoint_keep_per_thread", group="retention", label="每线程保留 Checkpoint", type="int",
        description="每个任务 thread 保留的 checkpoint 条数；其余由 GC 清理。",
        effect="hot", min=1, max=10_000, step=1, unit="条", advanced=True,
        effect_note="下一次后台 GC/ /api/gc 读取；不会立即清理。",
    ),
    _spec(
        "checkpoint_keep_done", group="retention", label="已结束任务保留条数", type="int",
        description="已结束任务只保留的最后 checkpoint 条数。",
        effect="hot", min=1, max=10_000, step=1, unit="条", advanced=True,
        effect_note="下一次后台 GC/ /api/gc 读取。",
    ),
    _spec(
        "checkpoint_gc_interval_s", group="retention", label="Checkpoint GC 间隔", type="int",
        description="后台 checkpoint GC 的轮询间隔（秒）；0=关闭后台 GC，仅手动 /api/gc。",
        effect="restart", min=0, max=604_800, step=60, unit="秒", advanced=True,
        effect_note="Manager 初始化启动 GC 循环时读取一次；修改后需重启进程。",
    ),
    # ---- 2027 前沿运行面 ----
    _spec(
        "wake_bus_enabled", group="frontier", label="写回唤醒总线", type="bool",
        description="publish/完成写入后通过进程内有界总线唤醒等待者；DB 仍是唯一事实源，不改变调度屏障。",
        effect="hot",
    ),
    _spec(
        "shared_todo_enabled", group="frontier", label="共享 todo / 攻击链提示", type="bool",
        description="planner 只读合并持久 todo 与 attack_chain 下一步；不新增写者。",
        effect="hot",
    ),
    _spec(
        "pull_drain_enabled", group="frontier", label="Pull-drain 灰度", type="bool",
        description="worker 完成当前意图后继续从黑板领取少量意图；默认关，不消除 work→collect 结构屏障。",
        effect="hot",
    ),
    _spec(
        "pull_drain_max", group="frontier", label="Pull-drain 每 worker 追加条数", type="int",
        description="单个 work 分支完成当前意图后最多再领取的意图数。", effect="hot",
        min=0, max=12, step=1, unit="条",
    ),
    _spec(
        "pull_drain_barrier_free", group="frontier", label="Pull-drain 无屏障实验模式", type="bool",
        description="开启后每轮 fanout 只发一条 work 分支，由 work 内部 pull-drain 续领；work→collect 不再等待并行兄弟分支，但每轮只有一个 work 分支（并发退化）。默认关。",
        effect="hot", confirm=True,
    ),
    _spec(
        "tool_guard_mode", group="frontier", label="统一工具 guard", type="enum",
        description="off=关闭；shadow=记录/审计但不改行为；enforce=按 guard 策略阻断。", effect="hot",
        options=_opts(("off", "off（关闭）"), ("shadow", "shadow（只记录）"), ("enforce", "enforce（阻断）")),
    ),
    _spec(
        "role_boundary_mode", group="frontier", label="角色边界硬校验", type="enum",
        description="off=不校验；advisory=记录越界并提示；enforce=按角色工具/写入策略阻断。", effect="hot",
        options=_opts(("off", "off（关闭）"), ("advisory", "advisory（记录提示）"), ("enforce", "enforce（阻断）")),
    ),
    _spec(
        "worker_context_profile", group="frontier", label="Worker 上下文压缩", type="enum",
        description="off=保持旧行为；compact=按预算裁剪动态段并保留安全/契约/当前意图。", effect="new_task",
        options=_opts(("off", "off（旧行为）"), ("compact", "compact（压缩）")),
        effect_note="worker 子图构建时读取。",
    ),
    _spec(
        "worker_context_max_chars", group="frontier", label="Worker 动态上下文字符预算", type="int",
        description="compact 模式下 worker 动态上下文的目标上限（不裁静态安全/契约段）。", effect="new_task",
        min=4_000, max=100_000, step=500, unit="字符",
    ),
    _spec(
        "evidence_snapshot_enabled", group="frontier", label="不可变证据快照", type="bool",
        description="新 exchange 写入时保存完整请求/响应与哈希的内容寻址快照。", effect="hot",
    ),
    _spec(
        "evidence_snapshot_required", group="frontier", label="验证必须匹配快照", type="bool",
        description="开启后 verify/finding 校验要求对应证据快照存在且哈希匹配；默认关。", effect="hot",
        confirm=True,
    ),
    _spec(
        "require_proof_cert", group="frontier", label="完成/能力必须带 Proof 证书", type="bool",
        description="开启后 proof-backed 收口要求可离线验证的 ProofObject；默认保持旧语义。", effect="hot",
        confirm=True,
    ),
    _spec(
        "strict_goal_evidence", group="frontier", label="目标证据强相关", type="bool",
        description="开启后 goal_met 证据需与目标文本相关，不能只凭任意 verified finding。", effect="hot",
        confirm=True,
    ),
    _spec(
        "proof_gate_shadow", group="frontier", label="证据强门禁灰度观察", type="bool",
        description="开启后 require_proof_cert / evidence_snapshot_required / strict_goal_evidence 仍执行检查并记录 activity，但失败时不阻断收口；用于切 enforce 前观察误伤。",
        effect="hot",
    ),
    _spec(
        "autonomy_brief_enabled", group="frontier", label="自主决策简报", type="bool",
        description="planner 每轮注入“自主决策协议 / 当前主线下一步 / 策略记忆”简报，让模型主导策略选择、系统负责约束与证据；默认开。",
        effect="hot",
    ),
    _spec(
        "autonomy_critic_enabled", group="frontier", label="独立 LLM Critic 复核", type="bool",
        description="每轮候选意图派发前用独立 critic 角色复核（可删除/改写候选）；模型失败或解析失败时 fail-open；默认开，每轮增加一次 LLM 调用。",
        effect="hot",
    ),
    _spec(
        "run_artifact_auto", group="frontier", label="自动导出 Run Artifact", type="bool",
        description="任务结束后自动写可复现 manifest（默认关；手动导出始终可用）。", effect="hot",
    ),
    _spec(
        "skill_provenance_mode", group="frontier", label="Skill 来源校验", type="enum",
        description="off=关闭；advisory=校验并记录但不阻断；enforce=缺失/篡改时拒绝加载。", effect="hot",
        options=_opts(("off", "off（关闭）"), ("advisory", "advisory（记录）"), ("enforce", "enforce（阻断）")),
    ),
    _spec(
        "rag_verified_only", group="frontier", label="记忆只回灌已验证经验", type="bool",
        description="开启后 RAG/经验回灌只接受带 verified/proof 证据的任务；默认关。", effect="hot",
    ),
)

#: 设置页默认只展示这些“关键项”；其余统一归入高级配置，可由“显示全部配置”展开。
#: 后端校验/API 仍支持全部 121 项，不删减能力，只收敛默认界面。
_BASIC_KEYS = frozenset({
    # 预算（用户最常调整）
    "task_token_budget", "task_max_llm_calls", "task_budget_hard", "task_timeout_s",
    # 自适应
    "adaptive_budget_enabled", "adaptive_stop_action",
    # 并发
    "max_active_tasks", "worker_count",
    # 目标限流
    "req_per_sec", "req_per_min",
    # 对话/Sidecar
    "sidecar_action_enabled", "sidecar_writeback_enabled",
    # 安全边界
    "allow_private_targets", "bash_enabled", "bash_requires_approval",
    "task_sandbox", "operator_takeover_enabled", "sandbox_backend",
    # OAST 主配置（详细 TTL/Interactsh 在高级项）
    "oast_enabled", "oast_provider", "oast_base_url", "oast_relay_api_base",
    "oast_relay_api_key",
})
SETTING_SPECS = tuple(
    replace(spec, advanced=(spec.key not in _BASIC_KEYS))
    for spec in SETTING_SPECS
)

SETTINGS_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in SETTING_SPECS}
SCHEMA_KEYS: tuple[str, ...] = tuple(spec.key for spec in SETTING_SPECS)
#: 兼容旧名：路由、effective 与旧测试都从 config_view re-export 的 EDITABLE 取。
EDITABLE: frozenset[str] = frozenset(SCHEMA_KEYS)
EDITABLE_HINT = EDITABLE

if len(SETTINGS_BY_KEY) != len(SETTING_SPECS):  # pragma: no cover - import 期自检
    raise RuntimeError("config_schema 存在重复字段定义")


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #
def _error(key: str, message: str) -> dict[str, str]:
    return {"key": key, "message": message}


@lru_cache(maxsize=None)
def _adapter_for(key: str) -> TypeAdapter[Any]:
    spec = SETTINGS_BY_KEY[key]
    if spec.type == "int":
        ann = Annotated[int, Field(strict=True, ge=spec.min, le=spec.max)]
    elif spec.type == "float":
        ann = Annotated[float, Field(strict=True, allow_inf_nan=False, ge=spec.min, le=spec.max)]
    elif spec.type == "bool":
        ann = Annotated[bool, Field(strict=True)]
    elif spec.type in ("string", "url"):
        ann = Annotated[str, StringConstraints(strip_whitespace=True, max_length=spec.max_length)]
    else:  # pragma: no cover - enum 走独立分支
        ann = str
    return TypeAdapter(ann)


def _message_for(spec: SettingSpec, exc: ValidationError) -> str:
    err = exc.errors()[0]
    typ = str(err.get("type") or "")
    if typ in ("less_than_equal", "greater_than_equal"):
        if typ == "less_than_equal":
            return f"不能大于 {spec.max}"
        return f"不能小于 {spec.min}"
    if spec.type == "int":
        return "必须是整数"
    if spec.type == "float":
        return "必须是数字"
    if spec.type == "bool":
        return "必须是布尔值"
    if typ == "string_too_long":
        return f"长度不能超过 {spec.max_length} 个字符"
    return "必须是字符串"


def _validate_one(spec: SettingSpec, raw: Any) -> Any:
    """按 schema 校验单个值；返回规范化后的值，失败抛 ValueError(中文消息)。"""
    if spec.type == "enum":
        allowed = [opt.value for opt in spec.options]
        if not isinstance(raw, str) or raw not in allowed:
            raise ValueError(f"必须是以下值之一：{' / '.join(allowed)}")
        return raw
    try:
        value = _adapter_for(spec.key).validate_python(raw)
    except ValidationError as exc:
        raise ValueError(_message_for(spec, exc)) from None
    if spec.type == "url":
        if value:
            parts = urlsplit(value)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                raise ValueError("必须是 http(s) URL 或留空")
    return value


def _cross_errors(final: Mapping[str, Any], touched: set[str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def g(key: str) -> Any:
        return final.get(key, SETTINGS_BY_KEY[key].default)

    # 自适应比例
    if touched & {"adaptive_wrapup_ratio", "adaptive_stop_ratio"}:
        wrap, stop = float(g("adaptive_wrapup_ratio") or 0), float(g("adaptive_stop_ratio") or 0)
        if wrap > 0 and stop > 0 and wrap > stop:
            key = "adaptive_wrapup_ratio" if "adaptive_wrapup_ratio" in touched else "adaptive_stop_ratio"
            out.append(_error(key, "软收尾比例不能大于停止比例"))
    # 自适应停滞轮次
    if touched & {"adaptive_stagnation_rounds", "adaptive_stagnation_stop_rounds"}:
        wrap_r = int(g("adaptive_stagnation_rounds") or 0)
        stop_r = int(g("adaptive_stagnation_stop_rounds") or 0)
        if wrap_r > 0 and stop_r > 0 and wrap_r > stop_r:
            key = ("adaptive_stagnation_rounds" if "adaptive_stagnation_rounds" in touched
                   else "adaptive_stagnation_stop_rounds")
            out.append(_error(key, "停滞收尾轮次不能大于停滞停止轮次"))
    # 规划上下文分段上限
    section_keys = {
        "planner_section_low_cap_chars", "planner_section_medium_cap_chars",
        "planner_section_high_cap_chars", "planner_context_max_chars",
    }
    if touched & section_keys:
        low = int(g("planner_section_low_cap_chars"))
        med = int(g("planner_section_medium_cap_chars"))
        high = int(g("planner_section_high_cap_chars"))
        total = int(g("planner_context_max_chars"))
        if not (low <= med <= high <= total):
            candidates = (
                "planner_section_low_cap_chars", "planner_section_medium_cap_chars",
                "planner_section_high_cap_chars", "planner_context_max_chars",
            )
            key = next((k for k in candidates if k in touched), candidates[0])
            out.append(_error(key, "分段上限必须满足 低价值 ≤ 中价值 ≤ 高价值 ≤ 规划上下文总上限"))
    return out


def validate_patch(
    values: Mapping[str, Any] | None,
    reset: list[str] | tuple[str, ...] | None,
    current: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], list[str], list[dict[str, str]]]:
    """校验一次设置补丁。

    返回 ``(规范化后的 values, 去重后的 reset, errors)``。**不修改**任何状态；
    调用方只有在 ``errors`` 为空时才能写入 runtime/.env。空字符串 secret 会被
    忽略（视为不修改），并由路由计入 ``skipped``。
    """
    values = dict(values or {})
    reset_in = list(dict.fromkeys(reset or []))
    base = {key: (current or {}).get(key, spec.default) for key, spec in SETTINGS_BY_KEY.items()}
    errors: list[dict[str, str]] = []

    conflicts = set(values) & set(reset_in)
    parsed: dict[str, Any] = {}
    for key, raw in values.items():
        if key in conflicts:
            continue
        spec = SETTINGS_BY_KEY.get(key)
        if spec is None:
            errors.append(_error(str(key), "未知或不可修改的设置项"))
            continue
        if spec.secret and raw == "":
            continue
        try:
            parsed[key] = _validate_one(spec, raw)
        except ValueError as exc:
            errors.append(_error(key, str(exc)))

    reset_keys: list[str] = []
    for key in reset_in:
        if key in conflicts:
            continue
        if key not in SETTINGS_BY_KEY:
            errors.append(_error(str(key), "未知或不可重置的设置项"))
            continue
        reset_keys.append(key)
    for key in conflicts:
        errors.append(_error(str(key), "同一设置项不能同时出现在 values 和 reset 中"))

    if errors:
        return parsed, reset_keys, errors

    final = dict(base)
    for key in reset_keys:
        final[key] = SETTINGS_BY_KEY[key].default
    final.update(parsed)
    touched = set(parsed) | set(reset_keys)
    errors.extend(_cross_errors(final, touched))
    return parsed, reset_keys, errors


# --------------------------------------------------------------------------- #
# GET /api/settings/schema 的字段拼装
# --------------------------------------------------------------------------- #
def build_schema_payload(settings: Any, rows: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """把 schema 元数据与当前生效值/来源拼成前端契约。"""
    groups: list[dict[str, Any]] = []
    for group in sorted(GROUPS, key=lambda g: g.order):
        specs = [s for s in SETTING_SPECS if s.group == group.id]
        if not specs:
            continue
        fields: list[dict[str, Any]] = []
        for order, spec in enumerate(specs, 1):
            row = rows.get(spec.key) or {}
            source = str(row.get("source") or "default")
            actual = getattr(settings, spec.key, spec.default)
            if spec.secret:
                value: Any = ""
                configured = bool(actual)
            else:
                value = row.get("value", actual)
                configured = True
            item: dict[str, Any] = {
                "key": spec.key,
                "label": spec.label,
                "type": spec.type,
                "description": spec.description,
                "default": spec.default,
                "options": [{"value": o.value, "label": o.label} for o in spec.options],
                "effect": spec.effect,
                "effect_note": spec.effect_note,
                "secret": spec.secret,
                "confirm": spec.confirm,
                "advanced": spec.advanced,
                "order": order,
                "value": value,
                "source": source,
                "configured": configured,
            }
            if spec.min is not None:
                item["min"] = spec.min
            if spec.max is not None:
                item["max"] = spec.max
            if spec.step is not None:
                item["step"] = spec.step
            if spec.unit:
                item["unit"] = spec.unit
            fields.append(item)
        groups.append({
            "id": group.id,
            "label": group.label,
            "tab": group.tab,
            "description": group.description,
            "order": group.order,
            "fields": fields,
        })
    return {"version": SCHEMA_VERSION, "groups": groups}


__all__ = [
    "EDITABLE", "EDITABLE_HINT", "GROUPS", "SCHEMA_KEYS", "SCHEMA_VERSION",
    "SETTINGS_BY_KEY", "SETTING_SPECS", "SettingGroup", "SettingOption", "SettingSpec",
    "build_schema_payload", "validate_patch",
]
