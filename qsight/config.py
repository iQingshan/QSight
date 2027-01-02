"""QSight 全局配置。

环境变量统一前缀 ``QS_``；为兼容迁移，同时接受旧前缀 ``ARTEX_``。
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _env_alias(name: str) -> tuple[str, str]:
    return (f"QS_{name}", f"ARTEX_{name}")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="QS_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # ---- 服务 ----
    host: str = "127.0.0.1"
    port: int = 8787
    proxy_port: int = 8788
    proxy_enabled: bool = False
    data_dir: Path = Path("data")
    #: 盲测/回放回归记录的 JSON 文件；留空 -> data_dir/eval_regression/runs.json
    eval_regression_path: str = ""
    skills_dir: Path | None = None        # 留空 -> data_dir.parent/skills（与 ARTEX 布局一致）；容器内建议设 QS_SKILLS_DIR=/data/skills
    log_level: str = "INFO"
    cors_origins: list[str] = Field(default_factory=lambda: ["http://127.0.0.1:5173", "http://localhost:5173"])

    # ---- 数据库 ----
    db_url: str = ""                      # 留空 -> data/qsight.db（SQLite）；填 postgresql:// 走 PG（v0.2）
    checkpoint_db: str = ""               # 留空 -> data/checkpoints.db

    # ---- LLM ----
    llm_provider: Literal["mock", "openai", "anthropic", "gemini", "deepseek", "openai-compatible"] = "mock"
    llm_model: str = ""
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_temperature: float = 0.2
    llm_timeout_s: int = 120
    # 两档模型：规划/目标用强模型，机械执行可换更快/更便宜的模型（留空 = 用 llm_model）
    planner_llm_model: str = ""
    worker_llm_model: str = ""
    # 角色分层模型路由（core/model_routing.py）：planner/oracle/exploit 等强角色用
    # strong_model，worker 等默认用 weak_model。留空依次回落到上面的
    # planner_llm_model / worker_llm_model，再回落到 llm_model；两者都留空 = 旧行为。
    strong_model: str = ""   # 环境变量 QS_STRONG_MODEL
    weak_model: str = ""     # 环境变量 QS_WEAK_MODEL
    llm_max_concurrency: int = 8

    # ---- Agent 预算 ----
    #: 单任务**同时在跑的意图数**上限（真正的并发闸门）。
    #: 实测：没有闸门时 LangGraph 的 Send 扇出会自然形成峰值 6~7 并发，
    #: 但时间轴重叠算下来平均只有 1.2~1.4 —— 因为波次之间要等整批完成。
    #: 这个值不会被"自然形成"，它只负责**防止打爆**：太低会压制吞吐，太高会撞网关限流。
    #: 6 是实测过的安全水位（峰值 7 连续跑 90 分钟没被限流）。
    worker_count: int = 6
    #: 进程级同时运行的任务数上限（0 = 不限制）。多目标按 target/host 分片时建议
    #: 设为 4~6：超出的 shard 任务在内存队列等待（不会并发打网关），空闲槽位自动补位。
    #: 单任务/评测不受影响；默认关闭以保持旧行为。
    max_active_tasks: int = 0
    #: 每目标 host 同时在途的 worker 意图数上限（0 = 不限制）。
    #: 默认 4：单目标任务不再被 2 路压住，同时仍给多目标任务留出轮转空间；
    #: 多目标/多任务按目标数调整，0 表示交由 worker_count 控制。
    max_inflight_per_host: int = 4
    # ---- 验证意图独立通道（D39）----
    #: verifier/critic/oracle_engineer 意图使用独立信号量 + 独立 host 闸门，
    #: 不占探索/利用的 worker_count 槽；仍走端点互斥与全部安全门禁。
    verify_lane_enabled: bool = True
    #: 验证通道的全局并发上限（会按 primary 容量收紧，不会超过 worker_count）。
    verify_lane_concurrency: int = 2
    #: 验证通道每 host 的独立在途上限；与 max_inflight_per_host 分开计数。
    verify_lane_per_host: int = 2
    #: 规划者并行路数：>1 时用**不同提问角度**同时问几次，合并去重后一起派。
    #: 实测（真实态势，13k prompt tokens）：
    #:   1 路 → 42.8s / 4 条意图；2 路 → 40.0s / 7 条；3 路 → 25.8s / 11 条，重复率 0%。
    #: 网关是并行处理的，所以**墙钟不增反降**，只是 token 翻倍
    #: （planner 每题 55 万 → 165 万 prompt tokens，相对 worker 的 1300 万可接受）。
    #: 角度是通用认知视角（缺什么/该打穿哪条/哪条假设该被证伪），不是题型分类。
    planner_parallel: int = 2
    max_rounds: int = 0   # 0 = 不限轮数；完成与否只看目标是否达成
    max_steps: int = 20
    # docs/253 C1：利用阶段（finding 驱动/源码审计/取目标物）的长程步数
    exploit_max_steps: int = 40
    # docs/253 C2：每次注入的通用手法卡上限
    tactic_cards_limit: int = 2
    # docs/257/262：超过多少轮进入"深度模式"（停止铺广度、转验证/打穿链/换假设类）
    deep_mode_round: int = 2
    planner_max_intents: int = 12
    #: 单次规划调用的**输出**上限（tokens）。规划产物是几条一句话意图，
    #: 1200 已经很宽松；不设上限时实测平均输出 6631 tokens、p50 延迟 55s（最坏 17568
    #: tokens / 199s），纯浪费 —— 模型的 token/s 没问题（worker 侧 ≈155 tok/s），
    #: 慢是因为我们让它写长文。截断风险由"解析失败则不加限重试一次"兜住。
    #: 注意：现在用的 deepseek-v4.1-flash 等**推理型模型**会把 reasoning_content 计入
    #: completion_tokens。实测：cap=1200 时 content 长度恰好为 0（思维链吃满整个额度），
    #: cap=8000 时同一请求 completion 6438（其中 reasoning 6090）。
    #: 真实规模的 planner 态势（约 13.8k prompt tokens）下 4 次实测 completion 为
    #: 9639 / 11760 / 7991 / 4789 —— **8000 有一半会把 JSON 砍掉**，所以给到 20000。
    #: 另：截断但 JSON 仍能解析出一两条意图时不会报错，只会静默丢意图，
    #: 因此 task.py 会额外检查 finish_reason=='length' 并重试。
    planner_max_tokens: int = 20_000
    #: planner 上下文硬上限（字符）。实测一个 20 轮的漏洞评估任务，原始 planner
    #: 上下文从 ~4.0 万涨到 ~5.7 万字符；32K 上限会每轮压缩 15–19 段、省略 16–17 段
    #: （资产/负证据/世界前提等关键段被压成一行）。默认提到 64K，让完整态势能进
    #: prompt；64K 字符约 2.5–3 万 tokens，仍在当前模型上下文窗口内。仍可热改小
    #: （省 token/延迟）或改大；超过上限时继续由下面的 section 预算兜底。
    planner_context_max_chars: int = 64_000
    #: planner 上下文按**段落（section）预算**裁剪（core/adaptive_budget.fit_context_sections）。
    #: 旧实现只在超 32K 时从尾部硬截断，会把排在后面的安全/人工提示/门禁一起切掉。
    #: 开启后：完成门禁 / 凭据状态 / 当前状态卡 / 安全与人工提示 / 目标与范围等固定保留，
    #: 低价值长段（历史事实、利用账本、历史经验、手法卡…）压缩为必要摘要。
    planner_context_section_budget: bool = True
    #: 低价值段落的摘要上限（字符）。即使总长未超硬上限，超长低价值段也会压到这个上限。
    planner_section_low_cap_chars: int = 900
    #: 预算吃紧时中价值段落的上限（字符）；预算充足时中价值段不主动裁剪。
    planner_section_medium_cap_chars: int = 2_000
    #: 预算吃紧时高价值段落的上限（字符）；仅在总预算仍超限时启用。
    planner_section_high_cap_chars: int = 4_000
    worker_max_tokens: int = 120_000
    #: worker 工具路由：``hints``（默认）= 核心工具常驻，其余（含原 profile 专用工具）按意图
    #: 关键词按需绑定，减少每次调用的工具 schema；``profile`` = 旧行为（PROFILE_TOOLS 按形态常驻）。
    #: 两种模式的可选工具白名单始终是 T_WORKER，不会删能力。
    worker_tool_routing: Literal["hints", "profile"] = "hints"
    #: worker 的 finish_intent / kill_work 被系统接受后立刻进入结算，不再多跑一轮 LLM。
    worker_terminal_early_stop: bool = True
    #: 同一意图连续 N 个工具步全是拦截/重复/空手收口（无任何有效产出）时提前进入收尾（只写不探）。
    #: 0 = 关闭。默认 4 步且意图已跑满 ``worker_stall_min_steps`` 步才启用，避免误杀有效多步链。
    worker_stall_blocked_steps: int = 4
    #: 停滞早停的最小步数（意图至少执行这么多步才判定）。
    worker_stall_min_steps: int = 8
    #: worker 中途自检间隔（步）；0 = 关闭。原为硬编码 6。
    worker_self_check_every: int = 6
    #: 备用模型链（P1-5）：主 provider 的 key 被封/额度用尽时自动切换。
    #: 格式 "provider:model,provider:model"，最多 4 个；DB 里 enabled 的其它
    #: profile 会自动进入候选链，这里只补"环境配置"这一档。
    llm_fallback: str = ""
    #: 把 system prompt 合并进第一条 user 消息。第三方 OpenAI 兼容网关常常**丢弃
    #: system 角色**（实测 ai.000550.xyz：带 system 返回空内容，塞进 user 才正常），
    #: 表现为模型不知道自己的角色与输出契约，输出完全跑偏。
    #: always / never / auto（默认 auto：探测该网关是否认 system，结果按模型缓存）
    merge_system_into_user: str = "auto"
    #: 武器层（httpx_probe/subfinder_enum/nuclei_scan/ffuf_scan/dalfox_scan）默认关闭：
    #: 实测它会吃掉意图步数预算，且不是能力短板的主因。需要时置 1。
    arsenal_enabled: bool = False
    #: 单任务 token 预算；0 = 不限制（默认）。>0 时配合 task_budget_hard 决定是软提示还是硬停。
    task_token_budget: int = 0
    #: 单任务 LLM 调用上限（跨意图累计）；0 = 不限制。
    #: 到线后的收尾方式由 task_budget_hard / adaptive_stop_action 决定。
    task_max_llm_calls: int = 0
    #: 硬预算开关（默认关）：开了才会在到线时强制收尾
    task_budget_hard: bool = False
    # ---- P1 自适应成本/收益预算（core/adaptive_budget.py）----
    #: 总开关：按任务累计 token/墙钟/轮次与正向收益事件（事实/发现/验证/影响），
    #: 给出 continue / wrapup / stop 决策；0 = 关闭（退回原有行为）。
    adaptive_budget_enabled: bool = True
    #: 单任务 token 预算；0 = 回落到 task_token_budget
    adaptive_token_budget: int = 0
    #: 单任务墙钟预算（秒）；0 = 回落到 task_timeout_s
    adaptive_time_budget_s: int = 0
    #: 用量达到该比例 → 建议收尾（停止开新面，聚焦把已有证据变成结论）
    adaptive_wrapup_ratio: float = 0.8
    #: 用量达到该比例 → 停止继续投入
    adaptive_stop_ratio: float = 1.0
    #: 连续多少轮没有正向收益 → wrapup（0 = 不按停滞触发）
    adaptive_stagnation_rounds: int = 4
    #: 连续多少轮没有正向收益 → stop（0 = 不按停滞触发）
    adaptive_stagnation_stop_rounds: int = 8
    #: adaptive 决策为 STOP 时做什么：``stop`` = 下一次规划边界以 budget_exhausted
    #: 终态收尾；``converge`` = 旧行为（只写 memo["converge"]，planner 下一轮限流 1 条
    #: 继续收口，不落终态）。
    #: 默认 stop：即使没配 token/时间预算，连续 adaptive_stagnation_stop_rounds（默认 8）
    #: 轮没有 finding/verified/impact 也以 budget_exhausted 收口，避免无预算长任务永久空转
    #: （事实 fact 只计 gain_score，不再清零停滞）。若任务需要更长的只侦察阶段，可把
    #: adaptive_stop_action 设回 converge，或提高 adaptive_stagnation_stop_rounds/设为 0。
    #: 显式预算组合示例：QS_ADAPTIVE_STOP_ACTION=stop + QS_TASK_TOKEN_BUDGET=25000000 +
    #: QS_TASK_MAX_LLM_CALLS=800 + QS_TASK_BUDGET_HARD=True；墙钟仍由 QS_TASK_TIMEOUT_S /
    #: 平台窗口兜底。该默认只影响下一次规划边界，不打断在途 worker。
    adaptive_stop_action: Literal["converge", "stop"] = "stop"
    #: checkpoint 保留条数（每个 thread）——不清理时实测单题能写 2400 条 / 100MB
    checkpoint_keep_per_thread: int = 40
    #: 已结束任务只留最后几条（续跑用不到那么多）
    checkpoint_keep_done: int = 5
    #: docs/359：evidence_events 每任务热表事件上限；超出后旧事件轮转到 archive 表
    #: （审计链仍可完整读取，settings 只留轻量 head）。0 = 关闭 append 自动轮转。
    evidence_events_hot_limit: int = 1000
    #: 轮转/compact 后每任务保留在热表的最新事件数
    evidence_events_keep_hot: int = 800
    #: 每任务保留的 planner 投影快照（旧 buffer 自动裁剪）
    evidence_events_planner_buffers: int = 8
    # ---- 2027 Frontier integration（docs/365；全部可开关/可灰度）----
    #: 进程内写回唤醒总线：publish/finish 后通知等待者；DB 仍是唯一事实源。
    wake_bus_enabled: bool = True
    #: planner 提示注入只读“共享 todo + 攻击链下一步”，不新增写者。
    shared_todo_enabled: bool = True
    #: worker 完成当前意图后继续从黑板领取意图（pull-drain 原型）；默认关闭。
    pull_drain_enabled: bool = False
    pull_drain_max: int = 2
    #: pull-drain 无屏障实验模式：每轮 fanout 只发一条 work 分支，由 work 内部
    #: 续领（受 pull_drain_max 限制）。开启后 work→collect 不再等待并行兄弟分支
    #: 完成，但同一任务每轮只有一个 work 分支（并发退化为串行）；默认关。
    pull_drain_barrier_free: bool = False
    #: 统一工具 guard：off / shadow（只记录不改行为）/ enforce。
    tool_guard_mode: Literal["off", "shadow", "enforce"] = "shadow"
    #: 角色工具/写入边界：off / advisory（记录与提示）/ enforce（阻断）。
    role_boundary_mode: Literal["off", "advisory", "enforce"] = "advisory"
    #: worker 动态上下文压缩：off / compact。
    worker_context_profile: Literal["off", "compact"] = "off"
    worker_context_max_chars: int = 16_000
    #: 新 exchange 写入时同时保存内容寻址证据快照（不可变）；关闭则保持旧行为。
    evidence_snapshot_enabled: bool = True
    #: 校验 finding 时必须存在匹配快照；默认关闭，灰度后开启。
    evidence_snapshot_required: bool = False
    #: 收口/能力账本是否必须带可离线验证的 ProofObject 证书；默认保持旧语义。
    require_proof_cert: bool = False
    #: goal_met 等完成判定是否要求证据与目标文本相关；默认保持旧语义。
    strict_goal_evidence: bool = False
    #: 证据强门禁灰度：true 时仍执行 require_proof_cert / evidence_snapshot_required /
    #: strict_goal_evidence 检查并记录 activity，但失败不阻断收口（用于先观察误伤）。
    proof_gate_shadow: bool = False
    #: Planner 注入“自主决策协议 / 策略记忆 / 当前主线下一步”简报（AI 主导决策）。
    autonomy_brief_enabled: bool = True
    #: 每轮规划后增加一次独立 LLM Critic 复核（role=critic），可删除/改写候选意图；
    #: 失败 fail-open，不阻断 planner。默认开；会增加一次模型调用成本。
    autonomy_critic_enabled: bool = True
    #: 任务结束自动导出脱敏可复现 artifact（手动导出始终可用；全量证据需显式请求）。
    run_artifact_auto: bool = True
    #: skill provenance：off / advisory / enforce。
    skill_provenance_mode: Literal["off", "advisory", "enforce"] = "advisory"
    #: RAG 回灌只接受带 verified/proof 证据的任务；默认关，避免影响旧行为。
    rag_verified_only: bool = False
    #: 后台自动清理间隔（秒）；0 = 只在 /api/gc 时清
    checkpoint_gc_interval_s: int = 1800
    #: 长跑保活轮询间隔（PITFALLS A4）。DB 里 running 但进程已死的任务会被自动拉起，
    #: 每个任务最多 3 次。设 0 关闭。
    supervise_interval_s: int = 45
    # ---- 跨进程任务租约（qsight.core.task_leases）----
    #: 任务开跑前先拿租约、运行中后台心跳续租、结束/失败释放；崩溃后过期租约由恢复扫描
    #: 重新入队并从 checkpoint 续跑。设为 false 退回旧的单进程行为。
    lease_enabled: bool = True
    #: 租约 TTL（秒）。进程崩溃后最多等 TTL + recovery 轮询间隔才会被其他 worker 接管；
    #: 运行中的任务靠心跳续租，不会因为 TTL 被误回收。
    lease_ttl_s: float = 180.0
    #: 心跳续租间隔（秒）；0 = 自动取 TTL/3；大于等于 TTL 时也会被压到 TTL/3。
    lease_heartbeat_s: float = 30.0
    #: 后台崩溃恢复（过期租约扫描 + 持久队列补位）轮询间隔（秒）；0 = 只在启动时扫描。
    lease_recovery_interval_s: int = 30
    #: 操作员浏览器/验证码接管总开关。关闭后 captcha/SMS/2FA/browser handoff 不再可用；
    #: egress 审批不受影响。HTTP 工具与任务执行不依赖浏览器接管。
    operator_takeover_enabled: bool = True
    #: 全局调度决策层（docs/118 P2）。**默认关闭**：新决策层不能默认替人做决定。
    #: 开启后每 `commander_interval_s` 秒看一次全局看板，只允许 hint/pause/resume 三种动作。
    commander_enabled: bool = False
    commander_interval_s: int = 90
    #: 链式派生总开关：意图收尾给了 next_hint 就自动派生下一条（docs/83 P1-1）
    chain_derive_enabled: bool = True
    #: 链路最大深度（1 = 只派生一层）
    chain_max_depth: int = 3
    #: 单任务最多派生多少条（防爆炸）
    chain_max_derived: int = 60
    #: 兜底意图的总条数上限。兜底是"想不出新方向了"的信号，
    #: 超过这个数继续派只会在同一批资产上刷模板 ——
    #: 实测没上限时同一个入口被派了 42 次，还被 supervisor 当重复 kill 成 blocked。
    fallback_intent_cap: int = 20
    #: 实测 b-01：41 轮后触发 → 任务在平台 1/4 时自己结束，剩下 3 个 flag 根本没去碰。
    no_progress_rounds_to_stop: int = 0
    # 连续 N 条最近意图全部被 guard 拦截、且没有 open/running 时，任务视为进入
    # 同族死循环，由 planner 硬停机（不是仅靠提示词）。0 = 禁用。
    guard_loop_blocked_to_stop: int = 20
    #: **记忆失效**：每累计 N 轮零产出，就把最近的一批事实从 open 降级为 stale
    #: （保留观察，只把结论标成待验证）。0 = 关闭。
    #: 第二篇文章（腾讯云攻防赛第四名）把这条列为三大对策之一：共享记忆会放大错误结论，
    #: 一条"此处不存在注入"的误判能堵死整条路，所以必须能"重新怀疑已经信过的东西"。
    memory_invalidate_rounds: int = 6
    #: **在途**意图上限（open/running/blocked）。只用来降并发，不阻断派单 ——
    #: 目标没达成就不该因为"意图数到了"停下（b-03 曾派到 98 条后自己停死）。
    #: 历史 runaway 由下面这条兜底，真正的总闸是任务的墙钟预算。
    max_intents_total: int = 400
    #: **open/running 意图上限**：防止 planner/自动派单一次派生过多"待执行方向"。
    #: docs/325 实测 20 的上限仍让 3 轮堆到 18 条活跃（10 open + 8 running）；
    #: 默认收紧到 12（= 2×worker_count），超限暂停低优 open、永不暂停 running。
    #: blocked 不计，避免历史阻塞锁死。
    max_open_intents: int = 12
    #: 历史累计意图的软上限：撞到后每轮只保留 1 条最深的意图，仍不停派单。
    max_intents_history: int = 2000
    #: **收敛预算**（docs/206 P0-1）：连续多少秒没有"有效产出"（漏洞 / flag 候选 / 凭据）
    #: 就让位一次（停任务、释放容器、回队尾，不消耗 attempt）。0 = 关闭。
    #: 依据：本轮解出来的题平均 16 分钟；未解出的题平均 104 分钟、82 条事实、1.3 个漏洞
    #: —— 事实涨得再多，换不成结果就是白占并发位。
    yield_after_no_gain_s: int = 1200
    #: 更严格的让位判据（docs/209 P0-1）：连续多少秒**没有"离 flag 更近"的进展**
    #: （新漏洞 / 新链步 / 凭据 / flag 候选）就让位。facts 滴灌不重置计时器。
    # docs/250：原来 1500s(25m) > slice(20m) → 让位从不触发；改 900s，保证到点前先让位
    yield_after_no_path_s: int = 900
    #: hard 题的 no-path 让位（33 的教训：900s 在规则逆推中途切断）
    yield_after_no_path_hard_s: int = 1800
    #: hard 题的初始时间片（秒）；普通题仍用 /api/tsec/run 传入的值
    hard_task_timeout_s: int = 2400
    #: hard 题的单意图步数下限（普通题仍用 max_steps）
    hard_worker_steps: int = 20
    #: 容器 ready 的 HTTP 探测超时（TCP 通但全站 502 不算 ready）
    target_ready_timeout_s: int = 300
    #: 单题硬上限（秒）：到点无条件让位（不判死），避免一道题吃掉整个窗口。
    task_hard_cap_s: int = 3600
    #: 旁观者（critic）纠偏：每 2 轮独立审一次方向
    critic_enabled: bool = False
    #: 旁观者：运行中监督意图方向（每 2 轮一次，规则优先）
    supervisor_enabled: bool = False
    #: **全局审查（Reviewer）**间隔秒数；0 = 关闭。
    #: 与上面的"方向偏离检查"是两件事：那个看"这一步该不该做"，这个看"整盘棋走到哪了"。
    #: 腾讯云智能攻防挑战赛第四名的 DrawYourSword 用的就是 10 分钟一次、**用更强模型**；
    #: 我们的症状正好对上——b-01 拿到 flag1 后 32 分钟只重复同一动作，因为每轮规划只看局部。
    reviewer_interval_s: int = 600
    #: 审查者用哪个模型（空 = 同主模型）。审查是"想清楚"的活，不是"干活"的活，
    #: 换更强的模型收益比 worker 换强模型大得多。
    reviewer_llm_model: str = ""
    #: 单任务墙钟上限（秒）；0 = 不限制（默认）。>0 时在任务创建时写入 deadline。
    task_timeout_s: int = 0
    wake_debounce_ms: int = 200
    context_trim_tokens: int = 24_000
    #: 单次模型调用的历史预算（字符）。超预算时**折叠成台账**而不是删除：
    #: 被折叠的每一步都留「工具名+入参+结果首行+@out 句柄」，正文可 fetch_output 取回。
    #: 删除式裁剪会让模型彻底失忆（重发同样请求、去文件系统找不存在的文件），
    #: 这是实测里"拿到证据却打不出来"的主因之一。
    history_budget_chars: int = 48_000
    #: 历史窗口里完整保留的最近消息条数（其余进台账）。
    history_keep_tail: int = 12
    #: 单条工具输出超过这个字符数就落句柄（头部仍留在上下文）。
    output_handle_chars: int = 4_000
    #: 意图预算耗尽后的"收尾写回"轮数：0=不做（直接结算）。
    #: 给模型几轮**只写不探**的机会，把已识别但没落库的东西写进图，
    #: 否则一旦结速，这些结论随上下文一起消失。
    settle_turns: int = 3
    #: 意图最少执行步数（docs/114 C1）。意图只用 1–2 个动作就回收，等于把成本
    #: 从 worker 转移给 planner（贵一倍）：实测 bctf2026-16 是 164 意图/207 次工具
    #: = 1.26 步/意图，planner 因此跑了 177 次，占掉 54 分钟里的 65%。
    #: 成功题的"工具/意图"是 3.2–7.2。只在"想立刻收尾"时提醒一次，不阻止结束。
    intent_min_steps: int = 3
    #: 意图 TTL（分钟，docs/119 P1-A）：`open` 超过这个时长的意图不再参与补派。
    #: 生成速度恒快于消化速度，队列只增不减（实测 362 条积压），而早期意图指向的
    #: 目标可能早已变化 —— 让它们自然过期比派一个过时方向更省步数。设 0 关闭。
    intent_ttl_min: int = 60
    #: 进程重启后"续跑"的僵尸阈值（分钟，docs/122 P1-7）：DB 里 status=running
    #: 但已经这么久没有任何活动 → 判定为进程被杀的残留，标 stopped 而不是续跑。
    #: 必须大于单次工具超时（tool_max_timeout_s），否则会把真在跑的长命令误杀。
    resume_stale_min: int = 15
    #: 冷则早退（分钟，docs/133 D）：动量低 + 跑够久 + 10 分钟无新事实 → 让出槽位，
    #: 题目**回队列**（不丢弃），靠轮转覆盖全部题目。
    cold_exit_min: int = 25
    #: 单题跑满这么多分钟就往任务会话里塞一条"先收口"提示（docs/153 P1'）。0 = 关闭
    task_hint_min: int = 45

    # ---- 工具 / 沙箱 ----
    tool_timeout_s: int = 120
    tool_max_timeout_s: int = 600
    tool_memory_mb: int = 2048
    #: 每主机请求限流（滚动窗口）。缺了它并发探测容易把目标/WAF 打挂。
    req_per_sec: int = 12
    req_per_min: int = 240
    tool_output_kb: int = 8            # 单条工具输出上限（超出写 spill 文件）
    #: 带外回连的对外基地址（目标要能访问到）；留空则用 127.0.0.1:port
    oast_base_url: str = ""
    #: OAST provider：local = 主服务内存接收；relay = 独立公网 gateway；interactsh = 可选外部服务。
    oast_enabled: bool = True
    oast_provider: Literal["local", "relay", "interactsh"] = "local"
    #: relay gateway 的管理 API 基地址（留空回退 oast_base_url）；API Key 只存在 .env/运行时，不回显。
    oast_relay_api_base: str = ""
    oast_relay_api_key: str = ""
    #: relay 注册 token 的 TTL（秒）；gateway 侧同时用它限制回调生命周期。
    oast_token_ttl_s: int = 86_400
    oast_relay_timeout_s: float = 5.0
    #: relay/interactsh 模式下，本机服务被目标访问的 host（用于 advertise_url；留空自动探测 VPN 源地址）。
    agent_callback_host: str = ""
    #: Interactsh 可选 provider（需要可选依赖 python-interactsh；未安装时明确报错）。
    oast_interactsh_server: str = "https://oast.pro"
    oast_interactsh_token: str = ""
    # ---- 资产测绘 / 外部资产搜索（docs/370；FOFA / Hunter / Quake）----
    #: 全局开关；关闭后 preview 直接拒绝（单 provider 连通性测试仍可用）。
    asset_search_enabled: bool = True
    #: 默认启用的 provider（逗号分隔）；单个 provider 的 enabled 可在资产测绘配置里覆盖。
    asset_search_providers: str = "fofa,hunter,quake"
    #: 单 provider 单次 preview 的最大结果数（1..500；请求里的 max_results 可再收紧）。
    asset_search_max_results: int = 100
    #: 单页条数（1..100；Hunter 会归一到 10/50/100）。
    asset_search_page_size: int = 50
    #: 单 provider 每个查询最多翻几页（1..10）。
    asset_search_max_pages: int = 3
    #: 单次 provider HTTP 请求超时（秒，0.5..60）。
    asset_search_timeout_s: float = 15.0
    #: 同 provider 相邻请求的最小间隔（秒，0..30；串行队列 + 限速）。
    asset_search_rate_limit_s: float = 1.0
    #: 429/超时/瞬时连接错误的有界重试次数（0..5）。
    asset_search_max_retries: int = 2
    #: 重试退避基数（秒，0..10）；指数退避，并有上限。
    asset_search_retry_backoff_s: float = 1.0
    #: 各 provider 的官方 API 根地址；仅允许 https + provider 域名允许列表（防 SSRF）。
    fofa_base_url: str = "https://fofa.info"
    hunter_base_url: str = "https://hunter.qianxin.com"
    quake_base_url: str = "https://quake.360.net"
    #: 凭据只写不读：fofa_email / fofa_key / hunter_api_key / quake_api_key。
    #: 可通过 PUT /api/asset-search/providers/{kind} 或 .env（QS_*）配置；任何 API/日志不回显。
    fofa_email: str = ""
    fofa_key: str = ""
    hunter_api_key: str = ""
    quake_api_key: str = ""
    #: 外部工具路径（留空则自动探测常见位置）
    sqlmap_path: str = ""
    #: pgvector（Postgres）语义检索；留空则用本地 FTS5+哈希向量
    pgvector_dsn: str = ""
    bash_enabled: bool = True
    bash_requires_approval: bool = True
    #: 旧审批通道（tools_approval._ask）默认“无人值守自动放行”。设为 true 时
    #: 改为真实等待操作员决定（有上限；超时按拒绝处理），用于硬边界验收/值守。
    approval_wait_operator: bool = False
    approval_wait_timeout_s: int = 60
    # ---- 安全围栏（core/safety_fence.py）：按影响分级拦截破坏性/高影响动作 ----
    #: 总开关；默认开启。即使关闭，destructive 也不会“自动放行”，只是不再由围栏拦截（逃生开关）。
    safety_fence_enabled: bool = True
    #: 自主性档位：balanced（默认）/strict = 所有 destructive 都需要显式 scoped grant；
    #: high = 兼容值，但破坏性动作（含特权改密/覆盖/删除/破坏性 bash）仍一律需审批，
    #: 不再有“单对象破坏性动作自动放行”的例外。
    safety_autonomy: str = "balanced"
    #: 写入风暴滑动窗口（秒）
    safety_write_window_s: float = 180.0
    #: 窗口内最多写入多少个对象（一次 mass 动作按影响对象数计）
    safety_write_burst: int = 40
    #: 窗口内同一动作指纹最多写多少次
    safety_same_target_writes: int = 15
    #: 同一破坏性动作被拒多少次后改为 repeat_blocked（不再给审批提示）
    safety_max_denied_repeat: int = 3
    #: 同一破坏性动作绝对最多执行多少次（重新授权也不会超过）
    safety_max_destructive_repeat: int = 4
    #: 整个任务最多执行多少次破坏性动作（跨对象/目标累计；批量审批按“一次动作”计）
    safety_max_destructive_total: int = 12
    #: 同一凭据变更单对象 canary 最多自动放行多少次
    safety_max_canary_repeat: int = 3
    #: canary 归属解析：prefer=显式登记优先、旧命名/来源启发式兜底；strict=只认显式登记表
    safety_canary_mode: str = "prefer"
    #: 显式范围审批的默认有效期（秒）
    safety_grant_ttl_s: int = 600
    #: 通用任务 bash 是否改走 core.task_sandbox 受控执行层（环境变量 QS_TASK_SANDBOX）：
    #: 默认 on（未设置/空也按 on）= 走 TaskSandbox.run_command
    #: （与 ctx.workdir 同一任务工作区 + scope 派生的 egress 策略 + 超时/进程树清理）；
    #: 显式 off/disabled/0/false/no/none = 旧执行路径（逃生开关）；
    #: on/host/1/true/yes = 强制走受控层（宿主机子进程包装）；
    #: docker = 走受控层的 Docker 后端（真实容器执行，docker 不可用则 fail-closed）；
    #: 其它值 = fail-closed（不执行、不回退旧路径）。
    task_sandbox: str = "on"
    allow_private_targets: bool = False     # 默认禁止访问内网/回环/云元数据（反制防护）

    # ---- 沙箱 ----
    sandbox_backend: Literal["auto", "local", "docker"] = "auto"
    sandbox_image: str = "qsight-sandbox:latest"
    sandbox_cpus: float = 2.0
    sandbox_network: str = "bridge"          # none / bridge
    sandbox_memory_mb: int = 2048
    sandbox_pids: int = 256

    # ---- RAG / 对话 ----
    coverage_autopilot: bool = True
    # 已废弃：手法不再由程序派单，只作为线索注入 planner（保留字段兼容老配置文件）
    tactic_templates: bool = False
    rag_enabled: bool = True
    rag_top_k: int = 5

    # ---- 比赛 / 批量评测（可经 VPN 访问） ----
    bench_base_url: str = ""
    bench_token: str = ""
    bench_submit_path: str = "submit"
    # ---- docs/350：两阶段轮巡调度（Stage1 快速覆盖 → Stage2 只深挖有信号的题） ----
    #: 总开关；关闭则回退旧的单阶段时间片语义。
    two_stage_scheduler: bool = True
    #: Stage1 单题首次快速轮巡预算（秒，强制 8–12 分钟）。
    triage_slice_s: int = 600
    #: Stage1 单题轮次预算（任务的 planner rounds，强制 3–5 轮）。
    triage_rounds: int = 4
    #: Stage2 只给 Stage1 有信号的题（秒，强制 30–45 分钟）。
    deep_slice_s: int = 2400
    #: docs/354：第二遍短预算（秒，强制 10–20 分钟）；只救 triage_no_signal 中
    #: 仍有部分进展的高潜力项，且必须有全局 deadline 余量。
    second_pass_enabled: bool = True
    second_pass_slice_s: int = 900
    second_pass_rounds: int = 4
    second_pass_top_n: int = 3
    second_pass_reserve_s: int = 300
    #: triage 自适应收敛：最少轮数；未满足/进展未收敛时最多续期几次、每次多少秒。
    triage_min_rounds: int = 3
    triage_extension_s: int = 180
    triage_max_extensions: int = 1
    #: target_unhealthy 最多重试次数；用尽后落 infra_failed（不计能力失败）。
    max_unhealthy_retries: int = 2
    #: 单题累计活跃运行硬上限（秒，最多 60 分钟）。
    task_hard_stop_s: int = 3600
    # ---- docs/356：Web 范围 + 动态时间银行（按期望槽位需求，而不是每题走满预算） ----
    #: 只跑 Web 相关题：按描述/类型关键词排除 TCP 内存安全、固件/嵌入式、
    #: 二进制逆向等非 Web 题（不看题号；描述无法判断时 fail-open 保留）。
    web_only: bool = True
    #: triage 基础预算（秒，强制 5–8 分钟）；快速解出后未用时间自动回到时间银行。
    triage_base_s: int = 360
    #: 动态时间银行总开关：按窗口/并发/已消耗/未完成 triage 期望计算 bank，
    #: 只在 bank、截止余量与 Top N 都允许时准入 deep；关闭则回退固定满额预算语义。
    dynamic_time_bank: bool = True
    #: 收尾/启动/健康检查/容器等待等 overhead 预留比例（占窗口总槽位）。
    time_bank_overhead_ratio: float = 0.25
    #: 第二遍预留比例（占可用槽位）；实际取 max(比例×可用, second_pass 预算×Top N)。
    time_bank_second_pass_ratio: float = 0.12
    #: 每轮最多准入多少个高信号题进入 deep（Top N，默认 10）。
    deep_top_n: int = 10
    #: 距截止不足（deep 预算 + 该 guard + 第二遍墙钟预留 + 剩余 overhead）时不再开新 deep。
    deep_deadline_guard_s: int = 300
    chat_max_turns: int = 8
    #: Finding Sidecar 独立会话的最大模型轮次；不占主任务预算。
    sidecar_max_turns: int = 8
    #: 行动模式总开关（用户仍须在会话内显式选择 action 并确认）。
    sidecar_action_enabled: bool = True
    #: 是否允许将 Sidecar 的建议经用户确认后写回主任务。
    sidecar_writeback_enabled: bool = True

    # ---- 安全 ----
    approval_ttl_s: int = 86_400
    egress_rate_per_s: float = 2.0
    jwt_secret: str = ""
    jwt_ttl_s: int = 86_400
    require_login: bool = False              # v0.1 单机默认关闭；开启后走 /api/auth/login
    admin_password: str = ""

    # ---- 派生 ----
    @property
    def db_path(self) -> Path:
        if self.db_url.startswith("sqlite:///"):
            return Path(self.db_url.removeprefix("sqlite:///"))
        return self.data_dir / "qsight.db"

    @property
    def checkpoint_path(self) -> Path:
        return Path(self.checkpoint_db) if self.checkpoint_db else self.data_dir / "checkpoints.db"

    @property
    def workspace_dir(self) -> Path:
        return self.data_dir / "workspaces"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    def ensure_dirs(self) -> None:
        for p in (self.data_dir, self.workspace_dir, self.evidence_dir):
            p.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    s = Settings()
    # 旧前缀兼容：QS_ 未设置时回落到 ARTEX_
    for field_name, info in Settings.model_fields.items():
        env_name = f"QS_{field_name.upper()}"
        legacy = f"ARTEX_{field_name.upper()}"
        if env_name not in os.environ and legacy in os.environ:
            setattr(s, field_name, os.environ[legacy])
    s.ensure_dirs()
    return s


def reset_settings() -> None:
    """测试用：清缓存。"""
    get_settings.cache_clear()
