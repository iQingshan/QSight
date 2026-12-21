"""docs/354 通用评估调度政策层（纯策略）。

这一层只回答四类问题，不依赖 TSecBench / DB / 网络 / 模型：

1. **覆盖**：哪些待跑项是 actionable 的？哪些已覆盖？下一项该跑谁？
2. **信号**：结构化证据属于 strong / emerging / weak / none 哪一级？
3. **预算与收敛**：triage 是否用尽？是否满足最小轮数 + 进展收敛？
   什么时候进 deep / 第二遍 / 归档为 gap？
4. **终态语义**：yield / triage_no_signal / infra_failed / gap / verified /
   impact 各自是什么，哪些是终态、哪些只是让位或待定。

bench、assessment、code-audit、firmware、network 等适配器只负责把各自的
资产/执行状态映射成 ``WorkItem`` 或 dict，并把本模块的决策落到执行层。
这里**不出现**任何题目编号、flag、具体业务家族名。
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from enum import Enum
from typing import Any

# --------------------------------------------------------------------------- #
# 预算默认值 / 范围（适配器按领域配置，政策层给安全默认）
# --------------------------------------------------------------------------- #
TRIAGE_MIN_S = 8 * 60
TRIAGE_MAX_S = 12 * 60
TRIAGE_DEFAULT_S = 10 * 60
TRIAGE_MIN_ROUNDS = 3
TRIAGE_MAX_ROUNDS = 5
TRIAGE_DEFAULT_ROUNDS = 4
TRIAGE_EXTENSION_S = 180
TRIAGE_MAX_EXTENSIONS = 1

DEEP_MIN_S = 30 * 60
DEEP_MAX_S = 45 * 60
DEEP_DEFAULT_S = 40 * 60

SECOND_PASS_MIN_S = 10 * 60
SECOND_PASS_MAX_S = 20 * 60
SECOND_PASS_DEFAULT_S = 15 * 60
SECOND_PASS_MIN_ROUNDS = 3
SECOND_PASS_MAX_ROUNDS = 6
SECOND_PASS_DEFAULT_ROUNDS = 4
SECOND_PASS_TOP_N = 3
SECOND_PASS_RESERVE_S = 5 * 60
SECOND_PASS_MINIMUM_S = 60

TASK_HARD_STOP_S = 60 * 60
TASK_HARD_STOP_MIN_S = 60
MAX_INFRA_RETRIES = 2

# --------------------------------------------------------------------------- #
# docs/356：Web 范围判定（按描述/类型关键词，不按题号/家族前缀硬编码）
# --------------------------------------------------------------------------- #
SCOPE_WEB = "web"
SCOPE_NON_WEB = "non_web"
SCOPE_UNKNOWN = "unknown"

#: 强非 Web 领域词：固件 / 嵌入式 / 二进制逆向 / TCP 行协议 / 内存安全。
#: 命中这些词时优先判为非 Web（即使描述里提到“控制台/管理后台”等 Web 词）。
NON_WEB_KEYWORDS: tuple[str, ...] = (
    "firmware", "固件", "嵌入式", "embedded", "mcu", "elf",
    "可执行文件", "executable", "逆向分析", "逆向工程", "反汇编",
    "disassembl", "decompil", "ghidra", "ida pro", "binary reverse",
    "tcp 行协议", "tcp行协议", "tcp line protocol", "line protocol",
    "行协议", "内存安全", "memory safety", "memory corruption",
    "缓冲区溢出", "堆溢出", "栈溢出", "use-after-free", "uaf",
    "kernel module", "内核驱动", "pwn", "pwntools", "rop chain",
    "iot 设备", "智能门锁", "工业网关", "序列号校验", "许可证校验",
    "授权客户端", "设备固件", "固件镜像",
)

#: Web 入口/交互线索：只在没有强非 Web 关键词时用来确认范围。
WEB_KEYWORDS: tuple[str, ...] = (
    "http", "https", "web", "webapp", "网站", "网页", "站点", "门户",
    "接口", "api", "后台", "管理面板", "控制面板", "控制台", "管理平台",
    "管理后台", "登录", "url", "浏览器", "cookie", "session", "jwt",
    "oauth", "csrf", "sql", "xss", "ssrf", "idor", "ssti", "上传",
    "文件上传", "模板", "反序列化", "前端", "域名", "反向代理", "代理",
    "业务系统", "电商", "商城", "工作流", "云函数", "对象存储", "s3",
    "云存储", "代码审计", "代码编辑器", "报表", "文档协作", "内容管理",
    "python", "javascript", "沙箱", "代码执行", "执行服务", "脚本", "在线",
    "应用平台", "推理服务", "模型", "演示平台", "数据库", "知识库",
    "webhook", "openapi", "restful", "graphql", "swagger", "oauth2",
)

_NON_WEB_TYPES = frozenset({
    "firmware", "embedded", "pwn", "binary", "reverse", "reversing", "re",
    "tcp", "memory", "kernel", "misc-pwn", "iot",
})
_WEB_TYPES = frozenset({"web", "http", "webapp", "web-app", "web-security", "api"})


@dataclass(frozen=True)
class ScopeDecision:
    """一次 Web 范围判定结果（``in_scope`` 为最终是否应保留）。"""

    in_scope: bool
    scope: str = SCOPE_UNKNOWN
    reason: str = ""
    matched: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "in_scope": bool(self.in_scope),
            "scope": self.scope,
            "reason": self.reason,
            "matched": list(self.matched),
        }


def _scope_pattern(keyword: str) -> re.Pattern[str]:
    """ASCII 短词用边界匹配（避免 api 命中 capital）；中文/短语用子串匹配。"""
    kw = str(keyword or "").strip().lower()
    if re.fullmatch(r"[a-z0-9_\- ]+", kw):
        return re.compile(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])")
    return re.compile(re.escape(kw))


_SCOPE_PATTERN_CACHE: dict[str, re.Pattern[str]] = {}


def _scope_hits(text: str, keywords: Iterable[str]) -> list[str]:
    hits: list[str] = []
    for kw in keywords:
        pat = _SCOPE_PATTERN_CACHE.get(kw)
        if pat is None:
            pat = _scope_pattern(kw)
            _SCOPE_PATTERN_CACHE[kw] = pat
        if pat.search(text):
            hits.append(str(kw))
    return hits


def _scope_fields(item: Any) -> tuple[str, str]:
    """从 mapping / 对象 / 纯字符串中抽取 (正文, 类型元数据)，统一小写。"""
    if item is None:
        return "", ""
    if isinstance(item, str):
        return item.lower(), ""
    keys = (
        "description", "desc", "title", "name", "summary", "goal",
        "objective", "prompt", "category", "type", "kind", "family",
        "challenge_type", "tags", "keywords", "scope", "targets",
        "container_addr", "addr",
    )
    parts: list[str] = []
    for key in keys:
        if isinstance(item, Mapping):
            value = item.get(key)
        else:
            value = getattr(item, key, None)
        if value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            parts.append(" ".join(str(x) for x in value))
        elif isinstance(value, Mapping):
            parts.append(" ".join(str(x) for x in value.values()))
        else:
            parts.append(str(value))
    meta_keys = ("category", "type", "kind", "family", "challenge_type",
                 "tags", "keywords")
    meta_parts: list[str] = []
    for key in meta_keys:
        if isinstance(item, Mapping):
            value = item.get(key)
        else:
            value = getattr(item, key, None)
        if value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            meta_parts.append(" ".join(str(x) for x in value))
        else:
            meta_parts.append(str(value))
    return " ".join(parts).lower(), " ".join(meta_parts).lower()


def classify_work_scope(item: Any, *, web_only: bool = True) -> ScopeDecision:
    """判断一个题目/工作项是否属于 Web 范围（通用关键词规则，无题号硬编码）。

    规则顺序：

    1. 强非 Web 关键词（固件/嵌入式/ELF/可执行文件/逆向/TCP 行协议/内存安全…）
       或类型元数据（firmware/pwn/reverse/binary…）→ ``non_web``；
    2. Web 关键词（HTTP/站点/门户/接口/后台/登录/上传/SQL/XSS…）或类型元数据
       （web/http/webapp…）→ ``web``；
    3. 只出现 TCP/socket 且没有任何 Web 线索 → ``non_web``（纯 TCP 服务）；
    4. 其余（描述不足/无法判断）→ ``unknown``，但 **fail-open 保留**
       （``in_scope=True``），避免把描述缺失的 Web 题误杀。

    ``web_only=False`` 时始终 ``in_scope=True``，仅记录判定供审计/报告。
    """
    text, meta = _scope_fields(item)
    non_hits = _scope_hits(text, NON_WEB_KEYWORDS)
    type_non = [t for t in _NON_WEB_TYPES if re.search(
        r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", meta)]
    if non_hits or type_non:
        scope = SCOPE_NON_WEB
        reason = "non_web_keyword"
        matched = tuple(non_hits + type_non)
    else:
        web_hits = _scope_hits(text, WEB_KEYWORDS)
        type_web = [t for t in _WEB_TYPES if re.search(
            r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", meta)]
        if web_hits or type_web:
            scope = SCOPE_WEB
            reason = "web_keyword"
            matched = tuple(web_hits + type_web)
        else:
            tcp_hits = _scope_hits(text, ("tcp", "socket", "raw socket", "line protocol"))
            if tcp_hits:
                scope = SCOPE_NON_WEB
                reason = "tcp_only_service"
                matched = tuple(tcp_hits)
            else:
                scope = SCOPE_UNKNOWN
                reason = "unknown_keep"
                matched = ()
    if not web_only:
        return ScopeDecision(True, scope, "web_only_disabled:" + reason, matched)
    return ScopeDecision(scope != SCOPE_NON_WEB, scope, reason, matched)


def is_web_scope(item: Any) -> bool:
    """该题目/工作项是否应保留在 Web-only 轮次中（unknown fail-open）。"""
    return classify_work_scope(item, web_only=True).in_scope


def web_scope_of(item: Any) -> ScopeDecision:
    """``classify_work_scope(item, web_only=True)`` 的别名。"""
    return classify_work_scope(item, web_only=True)


def filter_web_scope(items: Iterable[Any], *, web_only: bool = True) -> list[Any]:
    """按 Web 范围过滤（保序）；``web_only=False`` 原样返回。"""
    if not web_only:
        return list(items or ())
    return [it for it in (items or ()) if is_web_scope(it)]


def partition_web_scope(items: Iterable[Any], *,
                         web_only: bool = True) -> tuple[list[Any], list[Any]]:
    """拆成 (保留, 排除) 两组，便于 Arena 在状态里记录被过滤的非 Web 题。"""
    included: list[Any] = []
    excluded: list[Any] = []
    for it in items or ():
        if not web_only or is_web_scope(it):
            included.append(it)
        else:
            excluded.append(it)
    return included, excluded


# --------------------------------------------------------------------------- #
# docs/356：动态时间银行（按期望槽位需求，而不是“每题走满预算”）
# --------------------------------------------------------------------------- #
TIME_BANK_OVERHEAD_RATIO = 0.25
TIME_BANK_SECOND_PASS_RATIO = 0.12
TRIAGE_BASE_MIN_S = 5 * 60
TRIAGE_BASE_MAX_S = 8 * 60
TRIAGE_BASE_DEFAULT_S = 6 * 60
DEEP_TOP_N_DEFAULT = 10
DEEP_DEADLINE_GUARD_S = 5 * 60


@dataclass(frozen=True)
class TimeBankSnapshot:
    """某一时刻的时间银行快照（单位：槽位秒，槽位秒 = 墙钟秒 × 并发）。

    ``bank_slot_s`` = 可用槽位 − 第二遍预留 − 已消耗 − 未完成 triage 期望
    − 已准入 deep 尚未消耗的承诺。快速解出的题只按实际耗时扣账，未用的
    triage 基线时间自动回到银行，供后续 deep / 第二遍使用。
    """

    enabled: bool = True
    window_s: float = 0.0
    remaining_wall_s: float = 0.0
    concurrency: int = 1
    total_slot_s: float = 0.0
    overhead_slot_s: float = 0.0
    usable_slot_s: float = 0.0
    second_pass_reserve_slot_s: float = 0.0
    spent_slot_s: float = 0.0
    triage_remaining_slot_s: float = 0.0
    deep_committed_slot_s: float = 0.0
    bank_slot_s: float = 0.0
    deep_top_n: int = 0
    deep_admitted: int = 0
    deep_slots_left: int = 0
    deep_wall_ok: bool = False
    deep_allowed: bool = False
    block_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "window_s": round(float(self.window_s), 3),
            "remaining_wall_s": round(float(self.remaining_wall_s), 3),
            "concurrency": int(self.concurrency),
            "total_slot_s": round(float(self.total_slot_s), 3),
            "overhead_slot_s": round(float(self.overhead_slot_s), 3),
            "usable_slot_s": round(float(self.usable_slot_s), 3),
            "second_pass_reserve_slot_s": round(
                float(self.second_pass_reserve_slot_s), 3),
            "spent_slot_s": round(float(self.spent_slot_s), 3),
            "triage_remaining_slot_s": round(
                float(self.triage_remaining_slot_s), 3),
            "deep_committed_slot_s": round(
                float(self.deep_committed_slot_s), 3),
            "bank_slot_s": round(float(self.bank_slot_s), 3),
            "deep_top_n": int(self.deep_top_n),
            "deep_admitted": int(self.deep_admitted),
            "deep_slots_left": int(self.deep_slots_left),
            "deep_wall_ok": bool(self.deep_wall_ok),
            "deep_allowed": bool(self.deep_allowed),
            "block_reason": self.block_reason,
        }


def time_bank_snapshot(
    *,
    window_s: float,
    remaining_wall_s: float | None = None,
    concurrency: int = 1,
    overhead_ratio: float = TIME_BANK_OVERHEAD_RATIO,
    second_pass_ratio: float = TIME_BANK_SECOND_PASS_RATIO,
    triage_base_s: float = TRIAGE_BASE_DEFAULT_S,
    deep_s: float = DEEP_DEFAULT_S,
    second_pass_s: float = SECOND_PASS_DEFAULT_S,
    second_pass_top_n: int = SECOND_PASS_TOP_N,
    deep_top_n: int = DEEP_TOP_N_DEFAULT,
    deep_deadline_guard_s: float = DEEP_DEADLINE_GUARD_S,
    spent_slot_s: float = 0.0,
    triage_remaining_count: int = 0,
    triage_remaining_s: float | None = None,
    deep_committed_slot_s: float = 0.0,
    deep_admitted: int = 0,
    min_deep_bank_s: float = 0.0,
) -> TimeBankSnapshot:
    """纯函数：按窗口/并发/已发生消耗计算时间银行与 deep 准入结论。"""
    window = max(0.0, float(window_s or 0.0))
    rem = window if remaining_wall_s is None else max(
        0.0, min(window, float(remaining_wall_s)))
    conc = max(1, int(concurrency or 1))
    over_ratio = max(0.0, min(0.8, float(overhead_ratio)))
    sp_ratio = max(0.0, min(0.5, float(second_pass_ratio)))
    total = window * conc
    overhead = total * over_ratio
    usable = max(0.0, total - overhead)
    sp_base = max(0.0, float(second_pass_s or 0.0)) * max(
        1, int(second_pass_top_n or 1))
    sp_reserve = min(usable, max(sp_base, usable * sp_ratio))
    spent = max(0.0, float(spent_slot_s or 0.0))
    triage_rem = (max(0.0, float(triage_remaining_s))
                  if triage_remaining_s is not None
                  else max(0, int(triage_remaining_count or 0))
                  * max(0.0, float(triage_base_s or 0.0)))
    deep_committed = max(0.0, float(deep_committed_slot_s or 0.0))
    bank = usable - sp_reserve - spent - triage_rem - deep_committed
    top_n = max(1, int(deep_top_n or 1))
    admitted = max(0, int(deep_admitted or 0))
    slots_left = max(0, top_n - admitted)
    deep_budget = max(1.0, float(deep_s or 1.0))
    # 距截止太近：剩余墙钟必须覆盖 deep 自身 + 收尾 guard + 第二遍墙钟预留
    # + 本段剩余时间里的 overhead 份额。
    sp_wall = max(0.0, float(second_pass_s or 0.0)) * max(
        1, int(second_pass_top_n or 1)) / conc
    wall_need = (deep_budget + max(0.0, float(deep_deadline_guard_s or 0.0))
                 + sp_wall + rem * over_ratio)
    wall_ok = rem >= wall_need
    reasons: list[str] = []
    if slots_left <= 0:
        reasons.append("deep_top_n_exhausted")
    if bank < deep_budget + max(0.0, float(min_deep_bank_s or 0.0)):
        reasons.append("time_bank_insufficient")
    if not wall_ok:
        reasons.append("deadline_guard")
    return TimeBankSnapshot(
        enabled=True,
        window_s=window,
        remaining_wall_s=rem,
        concurrency=conc,
        total_slot_s=round(total, 3),
        overhead_slot_s=round(overhead, 3),
        usable_slot_s=round(usable, 3),
        second_pass_reserve_slot_s=round(sp_reserve, 3),
        spent_slot_s=round(spent, 3),
        triage_remaining_slot_s=round(triage_rem, 3),
        deep_committed_slot_s=round(deep_committed, 3),
        bank_slot_s=round(bank, 3),
        deep_top_n=top_n,
        deep_admitted=admitted,
        deep_slots_left=slots_left,
        deep_wall_ok=wall_ok,
        deep_allowed=not reasons,
        block_reason=",".join(reasons),
    )


def time_bank_accounting(
    items: Mapping[str, Any] | Iterable[Any],
    *,
    now: float | None = None,
    triage_base_s: float = TRIAGE_BASE_DEFAULT_S,
    deep_s: float = DEEP_DEFAULT_S,
) -> dict[str, Any]:
    """从 WorkItem / Arena item 汇总已消耗、待消耗与已准入 deep 数量。"""
    ts = time.time() if now is None else float(now)
    pairs: list[tuple[str, Any]] = []
    if isinstance(items, Mapping):
        pairs = [(str(k), v) for k, v in items.items()]
    else:
        for it in items or ():
            pairs.append((str(_read(it, "id", "") or _read(it, "code", "") or ""), it))
    spent = 0.0
    triage_remaining = 0.0
    triage_count = 0
    deep_committed = 0.0
    deep_admitted = 0
    done_statuses = {
        "solved", "verified", "impact", "finished", "finished_on_platform",
        "done", "unfinished", "triaged", "timed_out", "failed", "timeout",
        "start_failed", "hard_stop", "not_run", "gap", "capability_gap",
        "infra_failed", "excluded",
    }
    for _code, it in pairs:
        if not isinstance(it, Mapping) and not hasattr(it, "status"):
            continue
        stage = str(_read(it, "stage", "") or "").strip().lower()
        status = str(_read(it, "status", "") or "").strip().lower()
        opened = _as_float(_read(it, "_watch_started_at", 0) or 0)
        open_delta = max(0.0, ts - opened) if opened > 0 else 0.0
        active = max(0.0, _as_float(_read(it, "active_s", 0) or 0))
        spent += active + open_delta
        admitted = bool(_read(it, "deep_admitted", False))
        depth_attempts = _as_int(_read(it, "deep_attempts", 0) or 0)
        if admitted or depth_attempts > 0 or stage == "deep" or _read(
                it, "deep_started_at", None):
            deep_admitted += 1
        # deep 已准入但未收口：剩余 deep 预算视为承诺，防止重复花同一笔钱
        if stage == "deep" and status not in done_statuses and (
                admitted or depth_attempts > 0):
            budget_d = _as_float(_read(it, "deep_budget_s", 0)
                                 or deep_s) or deep_s
            used_d = _as_float(_read(it, "deep_used_s", 0) or 0) + open_delta
            deep_committed += max(0.0, float(budget_d) - used_d)
        # 还没真正完成 triage 的 actionable 项：按基线预算计入“未来要花的钱”
        if (status not in done_statuses and stage in {"", "triage"}
                and not bool(_read(it, "triage_done_at", None))
                and not bool(_read(it, "deep_pending", False))
                and not bool(_read(it, "deep_admitted", False))):
            budget_t = _as_float(_read(it, "triage_budget_s", 0)
                                 or triage_base_s) or triage_base_s
            budget_t = min(float(budget_t), float(triage_base_s)) \
                if not _read(it, "triage_budget_s", None) else float(budget_t)
            used_t = _as_float(_read(it, "triage_used_s", 0) or 0) + open_delta
            remaining = max(0.0, float(budget_t) - used_t)
            if remaining > 0:
                triage_remaining += remaining
                triage_count += 1
    return {
        "spent_slot_s": round(spent, 3),
        "triage_remaining_slot_s": round(triage_remaining, 3),
        "triage_remaining_count": triage_count,
        "deep_committed_slot_s": round(deep_committed, 3),
        "deep_admitted": deep_admitted,
    }


def time_bank_from_items(
    policy: "SchedulerPolicy",
    items: Mapping[str, Any] | Iterable[Any],
    *,
    window_s: float,
    remaining_wall_s: float | None = None,
    concurrency: int = 1,
    now: float | None = None,
) -> TimeBankSnapshot:
    """结合 SchedulerPolicy + WorkItem/Arena item 计算时间银行快照。"""
    acc = time_bank_accounting(
        items, now=now,
        triage_base_s=float(getattr(policy, "triage_base_s",
                                    TRIAGE_BASE_DEFAULT_S)),
        deep_s=float(getattr(policy, "deep_s", DEEP_DEFAULT_S)))
    return time_bank_snapshot(
        window_s=window_s,
        remaining_wall_s=remaining_wall_s,
        concurrency=concurrency,
        overhead_ratio=float(getattr(policy, "overhead_ratio",
                                     TIME_BANK_OVERHEAD_RATIO)),
        second_pass_ratio=float(getattr(policy, "second_pass_bank_ratio",
                                        TIME_BANK_SECOND_PASS_RATIO)),
        triage_base_s=float(getattr(policy, "triage_base_s",
                                    TRIAGE_BASE_DEFAULT_S)),
        deep_s=float(getattr(policy, "deep_s", DEEP_DEFAULT_S)),
        second_pass_s=float(getattr(policy, "second_pass_s",
                                    SECOND_PASS_DEFAULT_S)),
        second_pass_top_n=int(getattr(policy, "second_pass_top_n",
                                      SECOND_PASS_TOP_N)),
        deep_top_n=int(getattr(policy, "deep_top_n", DEEP_TOP_N_DEFAULT)),
        deep_deadline_guard_s=float(getattr(policy, "deep_deadline_guard_s",
                                            DEEP_DEADLINE_GUARD_S)),
        spent_slot_s=float(acc["spent_slot_s"]),
        triage_remaining_count=int(acc["triage_remaining_count"]),
        triage_remaining_s=float(acc["triage_remaining_slot_s"]),
        deep_committed_slot_s=float(acc["deep_committed_slot_s"]),
        deep_admitted=int(acc["deep_admitted"]),
    )


class EvidenceGrade(str, Enum):
    """结构化证据等级（docs/354 §1/§4）：观察 != 可用，partial != verified。"""

    NONE = "none"
    WEAK = "weak"
    PARTIAL = "partial"
    VERIFIED = "verified"
    IMPACT = "impact"

    @property
    def rank(self) -> int:
        return _GRADE_RANK[self]


class SignalLevel(str, Enum):
    """信号等级：决定是否值得从 triage 进入 deep。"""

    NONE = "none"
    WEAK = "weak"
    EMERGING = "emerging"
    STRONG = "strong"

    @property
    def rank(self) -> int:
        return _SIGNAL_RANK[self]


class WorkState(str, Enum):
    """docs/354 §2 的通用状态机（终态见 ``TERMINAL_STATES``）。"""

    NEW = "new"
    HEALTH_CHECK = "health_check"
    TRIAGE = "triage"
    DEEP = "deep"
    SECOND_PASS = "second_pass"
    VERIFIED = "verified"
    IMPACT = "impact"
    GAP = "gap"
    INFRA_FAILED = "infra_failed"


#: 兼容旧命名：其它适配器可以按习惯 import State / EngagementState。
State = WorkState
EngagementState = WorkState

TERMINAL_STATES = frozenset({
    WorkState.VERIFIED, WorkState.IMPACT, WorkState.GAP, WorkState.INFRA_FAILED,
})
ACTIVE_STATES = frozenset(set(WorkState) - set(TERMINAL_STATES))


class YieldReason(str, Enum):
    """非终态的让位/待定原因：yield 不是 failure，no-signal 不是终态。"""

    TRIAGE_YIELDED = "triage_yielded"
    DEEP_YIELDED = "deep_yielded"
    TRIAGE_NO_SIGNAL = "triage_no_signal"
    SECOND_PASS_PENDING = "second_pass_pending"
    SECOND_PASS_EXHAUSTED = "second_pass_exhausted"
    INFRA_RETRY = "infra_retry"


YIELD_REASONS = frozenset({
    YieldReason.TRIAGE_YIELDED.value,
    YieldReason.DEEP_YIELDED.value,
    YieldReason.TRIAGE_NO_SIGNAL.value,
    YieldReason.SECOND_PASS_PENDING.value,
    YieldReason.INFRA_RETRY.value,
})

#: 只有明确结果/明确耗尽才允许终态；yield / no-signal 不在其中。
TERMINAL_REASONS = frozenset({
    "solved", "verified", "impact", "gap", "capability_gap",
    "infra_failed", "hard_stop", "budget_exhausted",
    "second_pass_exhausted",
})


_GRADE_RANK = {
    EvidenceGrade.NONE: 0,
    EvidenceGrade.WEAK: 1,
    EvidenceGrade.PARTIAL: 2,
    EvidenceGrade.VERIFIED: 3,
    EvidenceGrade.IMPACT: 4,
}
_SIGNAL_RANK = {
    SignalLevel.NONE: 0,
    SignalLevel.WEAK: 1,
    SignalLevel.EMERGING: 2,
    SignalLevel.STRONG: 3,
}


def _coerce_grade(value: Any) -> EvidenceGrade:
    if isinstance(value, EvidenceGrade):
        return value
    try:
        return EvidenceGrade(str(value or "none").strip().lower())
    except ValueError:
        return EvidenceGrade.NONE


def _coerce_signal(value: Any) -> SignalLevel:
    if isinstance(value, SignalLevel):
        return value
    if isinstance(value, EvidenceGrade):
        return signal_level_for_grade(value)
    if isinstance(value, EvidenceSignal):
        return value.level
    if isinstance(value, Mapping):
        return classify_signal(value)
    try:
        return SignalLevel(str(value or "none").strip().lower())
    except ValueError:
        return SignalLevel.NONE


def _coerce_state(value: Any) -> WorkState:
    if isinstance(value, WorkState):
        return value
    try:
        return WorkState(str(value or "new").strip().lower())
    except ValueError:
        return WorkState.NEW


def _read(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------- #
# 证据 / 信号模型
# --------------------------------------------------------------------------- #
@dataclass
class EvidenceSignal:
    """通用结构化证据输入（由程序从可验证 artifact 计算，不由模型自报）。

    字段刻意保持领域中立：

    * strong：已证实的 finding / 影响 / 稳定 oracle / 关键目标物已读取 /
      已确认可用的凭据；
    * emerging：中等 finding、source→sink 映射完成、可复现响应差异、
      关键状态已建立、格式/协议已解析、部分稳定 oracle、链步推进、
      目标物候选；
    * weak：仅观察到凭据/会话（未验证可用）、资产枚举、静态读取、
      单次异常。

    与具体题目/家族无关；bench 的 ``flag_candidate`` 等只是适配器映射。
    """

    # --- strong ---
    verified: bool = False
    impact_proven: bool = False
    severity: str = ""                  # critical | high | medium | low | info
    oracle_stable: bool = False
    objective_artifact_read: bool = False
    credential_usable: bool = False
    # --- emerging ---
    medium_finding: bool = False
    objective_candidate: bool = False
    source_map_complete: bool = False
    reproducible_differential: bool = False
    state_established: bool = False
    artifact_parsed: bool = False
    oracle_partial: bool = False
    chain_step: bool = False
    # --- weak ---
    credential_observed: bool = False
    assets_enumerated: bool = False
    static_reads: int = 0
    single_anomaly: bool = False
    # --- scoring ---
    progress_delta: float = 0.0
    expected_impact: float = 0.0
    novelty: float = 0.0
    cost: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> EvidenceSignal:
        if not isinstance(data, Mapping):
            return cls()
        known = {f.name for f in fields(cls)}
        return cls(**{k: data[k] for k in known if k in data})

    def to_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @property
    def grade(self) -> EvidenceGrade:
        return grade_of(self)

    @property
    def level(self) -> SignalLevel:
        return classify_signal(self)


def grade_of(signal: EvidenceSignal | Mapping[str, Any]) -> EvidenceGrade:
    """把结构化证据映射为 ``none -> weak -> partial -> verified -> impact``。"""
    s = signal if isinstance(signal, EvidenceSignal) else EvidenceSignal.from_dict(signal)
    sev = str(s.severity or "").strip().lower()
    if s.impact_proven:
        return EvidenceGrade.IMPACT
    if (s.verified or sev in {"critical", "high"} or s.oracle_stable
            or s.objective_artifact_read or s.credential_usable):
        return EvidenceGrade.VERIFIED
    if (s.medium_finding or sev == "medium" or s.source_map_complete
            or s.reproducible_differential or s.state_established
            or s.artifact_parsed or s.oracle_partial or s.chain_step
            or s.objective_candidate):
        return EvidenceGrade.PARTIAL
    if (s.credential_observed or s.assets_enumerated or s.static_reads > 0
            or s.single_anomaly or sev in {"low", "info"}):
        return EvidenceGrade.WEAK
    return EvidenceGrade.NONE


def signal_level_for_grade(grade: EvidenceGrade | str) -> SignalLevel:
    g = _coerce_grade(grade)
    if g in (EvidenceGrade.VERIFIED, EvidenceGrade.IMPACT):
        return SignalLevel.STRONG
    if g == EvidenceGrade.PARTIAL:
        return SignalLevel.EMERGING
    if g == EvidenceGrade.WEAK:
        return SignalLevel.WEAK
    return SignalLevel.NONE


def classify_signal(signal: EvidenceSignal | Mapping[str, Any]) -> SignalLevel:
    """strong / emerging / weak / none 四级信号（见 docs/354 §4）。"""
    s = signal if isinstance(signal, EvidenceSignal) else EvidenceSignal.from_dict(signal)
    if (s.impact_proven or s.verified or str(s.severity or "").lower() in {"critical", "high"}
            or s.oracle_stable or s.objective_artifact_read or s.credential_usable):
        return SignalLevel.STRONG
    if (s.medium_finding or str(s.severity or "").lower() == "medium"
            or s.objective_candidate or s.source_map_complete
            or s.reproducible_differential or s.state_established
            or s.artifact_parsed or s.oracle_partial or s.chain_step):
        return SignalLevel.EMERGING
    if (s.credential_observed or s.assets_enumerated or s.static_reads > 0
            or s.single_anomaly
            or str(s.severity or "").lower() in {"low", "info"}):
        return SignalLevel.WEAK
    return SignalLevel.NONE


def should_enter_deep(level: SignalLevel | str) -> bool:
    """只有 strong / emerging 才直接进入 deep；weak 只记录，不直接深挖。"""
    return _coerce_signal(level).rank >= SignalLevel.EMERGING.rank


def signal_score(signal: EvidenceSignal | Mapping[str, Any]) -> float:
    """通用信号评分（docs/354 §4.5）。

    ``0.4 * evidence_strength + 0.3 * progress_delta + 0.2 * expected_impact
    + 0.1 * novelty - cost_penalty``
    """
    s = signal if isinstance(signal, EvidenceSignal) else EvidenceSignal.from_dict(signal)
    strength = _GRADE_RANK[grade_of(s)] / 4.0
    progress = max(0.0, min(1.0, float(s.progress_delta or 0.0)))
    impact = max(0.0, min(1.0, float(s.expected_impact or 0.0)))
    novelty = max(0.0, min(1.0, float(s.novelty or 0.0)))
    cost = max(0.0, float(s.cost or 0.0))
    return round(0.4 * strength + 0.3 * progress + 0.2 * impact
                 + 0.1 * novelty - cost, 6)


def evidence_from_mapping(data: Mapping[str, Any] | None) -> EvidenceSignal:
    return EvidenceSignal.from_dict(data)


#: 便于适配器使用的同义名（语义与 grade_of / classify_signal 完全一致）。
evidence_grade = grade_of
signal_level = classify_signal


def _evidence_of(item: Any) -> tuple[EvidenceGrade, EvidenceSignal]:
    """读取 WorkItem / Arena item 上的最新证据等级与信号细节。"""
    grade = _coerce_grade(_read(item, "evidence_grade", EvidenceGrade.NONE))
    raw_signal = _read(item, "signal", None)
    evidence = EvidenceSignal()
    if isinstance(raw_signal, Mapping):
        # WorkItem.signal 可以直接存 EvidenceSignal 字段；
        # 也允许 {"evidence": {...}} 包一层。
        nested = raw_signal.get("evidence")
        if isinstance(nested, Mapping):
            evidence = EvidenceSignal.from_dict(nested)
        elif any(k in raw_signal for k in {f.name for f in fields(EvidenceSignal)}):
            evidence = EvidenceSignal.from_dict(raw_signal)
    if evidence.grade.rank > grade.rank:
        grade = evidence.grade
    level = _coerce_signal(_read(item, "signal_level", SignalLevel.NONE))
    from_grade = signal_level_for_grade(grade)
    if from_grade.rank > level.rank:
        level = from_grade
    return grade, evidence


def _resolved_level(item: Any) -> SignalLevel:
    """WorkItem / Arena item 的最新信号等级（显式 level 与证据等级取高者）。"""
    grade, _ = _evidence_of(item)
    level = _coerce_signal(_read(item, "signal_level", SignalLevel.NONE))
    from_grade = signal_level_for_grade(grade)
    return level if level.rank >= from_grade.rank else from_grade


# --------------------------------------------------------------------------- #
# 预算 / 决策
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SchedulerPolicy:
    """纯策略参数。默认值对齐 docs/350/354；适配器可按领域覆盖。"""

    triage_s: float = TRIAGE_DEFAULT_S
    triage_rounds: int = TRIAGE_DEFAULT_ROUNDS
    triage_min_rounds: int = TRIAGE_MIN_ROUNDS
    triage_extension_s: float = TRIAGE_EXTENSION_S
    triage_max_extensions: int = TRIAGE_MAX_EXTENSIONS
    deep_s: float = DEEP_DEFAULT_S
    second_pass_s: float = SECOND_PASS_DEFAULT_S
    second_pass_rounds: int = SECOND_PASS_DEFAULT_ROUNDS
    second_pass_top_n: int = SECOND_PASS_TOP_N
    second_pass_reserve_s: float = SECOND_PASS_RESERVE_S
    second_pass_minimum_s: float = SECOND_PASS_MINIMUM_S
    second_pass_max_attempts: int = 1
    hard_stop_s: float = TASK_HARD_STOP_S
    max_infra_retries: int = MAX_INFRA_RETRIES
    progress_epsilon: float = 0.0
    stagnation_rounds: int = 2
    # docs/356：动态时间银行 / deep 准入（默认关闭以保持 SchedulerPolicy()
    # 的历史语义；Settings.dynamic_time_bank 默认开启时由 from_settings 打开）。
    time_bank_enabled: bool = False
    triage_base_s: float = TRIAGE_BASE_DEFAULT_S
    overhead_ratio: float = TIME_BANK_OVERHEAD_RATIO
    second_pass_bank_ratio: float = TIME_BANK_SECOND_PASS_RATIO
    deep_top_n: int = DEEP_TOP_N_DEFAULT
    deep_deadline_guard_s: float = DEEP_DEADLINE_GUARD_S

    @classmethod
    def from_settings(cls, settings: Any) -> SchedulerPolicy:
        """从任意带同名属性的 settings 对象构造（无 bench 依赖）。"""
        if settings is None:
            return cls()

        def _clamped(name: str, default: float, lo: float, hi: float) -> float:
            raw = getattr(settings, name, default)
            try:
                val = float(raw if raw not in (None, "") else default)
            except (TypeError, ValueError):
                val = float(default)
            return max(lo, min(hi, val))

        return cls(
            triage_s=_clamped("triage_slice_s", TRIAGE_DEFAULT_S, TRIAGE_MIN_S, TRIAGE_MAX_S),
            triage_rounds=int(_clamped("triage_rounds", TRIAGE_DEFAULT_ROUNDS,
                                       TRIAGE_MIN_ROUNDS, TRIAGE_MAX_ROUNDS)),
            triage_min_rounds=int(_clamped(
                "triage_min_rounds", TRIAGE_MIN_ROUNDS, 1, TRIAGE_MAX_ROUNDS)),
            triage_extension_s=_clamped(
                "triage_extension_s", TRIAGE_EXTENSION_S, 0, 600),
            triage_max_extensions=int(_clamped(
                "triage_max_extensions", TRIAGE_MAX_EXTENSIONS, 0, 3)),
            deep_s=_clamped("deep_slice_s", DEEP_DEFAULT_S, DEEP_MIN_S, DEEP_MAX_S),
            second_pass_s=_clamped("second_pass_slice_s", SECOND_PASS_DEFAULT_S,
                                   SECOND_PASS_MIN_S, SECOND_PASS_MAX_S),
            second_pass_rounds=int(_clamped(
                "second_pass_rounds", SECOND_PASS_DEFAULT_ROUNDS,
                SECOND_PASS_MIN_ROUNDS, SECOND_PASS_MAX_ROUNDS)),
            second_pass_top_n=int(_clamped("second_pass_top_n", SECOND_PASS_TOP_N, 1, 20)),
            second_pass_reserve_s=_clamped(
                "second_pass_reserve_s", SECOND_PASS_RESERVE_S, 0, 3600),
            second_pass_minimum_s=_clamped(
                "second_pass_minimum_s", SECOND_PASS_MINIMUM_S, 1, 600),
            second_pass_max_attempts=int(_clamped(
                "second_pass_max_attempts", 1, 1, 3)),
            hard_stop_s=_clamped("task_hard_stop_s", TASK_HARD_STOP_S,
                                 TASK_HARD_STOP_MIN_S, TASK_HARD_STOP_S),
            max_infra_retries=int(_clamped("max_unhealthy_retries", MAX_INFRA_RETRIES,
                                           0, 10)),
            progress_epsilon=_clamped("triage_progress_epsilon", 0.0, 0.0, 10.0),
            stagnation_rounds=int(_clamped("triage_stagnation_rounds", 2, 1, 10)),
            time_bank_enabled=bool(getattr(settings, "dynamic_time_bank", False)),
            triage_base_s=_clamped("triage_base_s", TRIAGE_BASE_DEFAULT_S,
                                   TRIAGE_BASE_MIN_S, TRIAGE_BASE_MAX_S),
            overhead_ratio=_clamped("time_bank_overhead_ratio",
                                    TIME_BANK_OVERHEAD_RATIO, 0.0, 0.8),
            second_pass_bank_ratio=_clamped("time_bank_second_pass_ratio",
                                            TIME_BANK_SECOND_PASS_RATIO, 0.0, 0.5),
            deep_top_n=int(_clamped("deep_top_n", DEEP_TOP_N_DEFAULT, 1, 50)),
            deep_deadline_guard_s=_clamped("deep_deadline_guard_s",
                                           DEEP_DEADLINE_GUARD_S, 0, 3600),
        )

    def budget_for(self, stage: WorkState | str) -> dict[str, float]:
        """返回某阶段的预算字典（duration + rounds）。"""
        try:
            st = stage if isinstance(stage, WorkState) else WorkState(str(stage).lower())
        except ValueError:
            return {}
        if st == WorkState.TRIAGE:
            return {"budget_s": float(self.triage_s), "rounds": int(self.triage_rounds)}
        if st == WorkState.DEEP:
            return {"budget_s": float(self.deep_s), "rounds": 0}
        if st == WorkState.SECOND_PASS:
            return {"budget_s": float(self.second_pass_s),
                    "rounds": int(self.second_pass_rounds)}
        return {}


ACTION_CONTINUE = "continue"
ACTION_ADVANCE = "advance"
ACTION_DEFER = "defer"
ACTION_YIELD = "yield"
ACTION_PARK = "park"
ACTION_FINALIZE = "finalize"
ACTION_GAP = "gap"
ACTION_INFRA_RETRY = "infra_retry"
ACTION_INFRA_FAILED = "infra_failed"


@dataclass(frozen=True)
class StageDecision:
    """一次闸门判断的结果。

    ``terminal`` 只对明确终态（gap / infra_failed / finalize）为真；
    ``yield`` / ``park`` / ``defer`` / ``infra_retry`` 都**不是** failure。
    """

    action: str
    reason: str = ""
    next_state: WorkState | None = None
    terminal: bool = False
    budget_s: float = 0.0
    extend_rounds: int = 0


def progress_converged(history: Sequence[float], *, epsilon: float = 0.0,
                       window: int = 2) -> bool:
    """进展是否已收敛。

    ``history`` 是**累计进展采样**（越大表示产出越多）。最近 ``window`` 个
    采样的增量都不超过 ``epsilon`` → 收敛。样本不足 2 个时（没有进展证据）
    视为收敛，避免把"还没采样"误判成"仍在持续推进"。
    """
    samples: list[float] = []
    for value in history or ():
        try:
            samples.append(float(value))
        except (TypeError, ValueError):
            continue
    if len(samples) < 2:
        return True
    deltas = [max(0.0, samples[i] - samples[i - 1]) for i in range(1, len(samples))]
    recent = deltas[-max(1, int(window or 1)):]
    return all(delta <= float(epsilon) for delta in recent)


def remaining_budget_s(*, used_s: float, budget_s: float, active_s: float = 0.0,
                       hard_stop_s: float = 0.0) -> int:
    """当前阶段还剩多少秒（同时受阶段预算与单 WorkItem 硬上限约束）。"""
    left = max(0.0, float(budget_s) - float(used_s))
    if hard_stop_s and float(hard_stop_s) > 0:
        left = min(left, max(0.0, float(hard_stop_s) - float(active_s)))
    return int(left)


def triage_decision(
    *,
    used_s: float,
    budget_s: float,
    rounds_elapsed: int | None = None,
    round_limit: int | None = None,
    min_rounds: int = 0,
    signal: SignalLevel | EvidenceGrade | str = SignalLevel.NONE,
    progress_history: Sequence[float] = (),
    progress_epsilon: float = 0.0,
    stagnation_rounds: int = 2,
    extensions_used: int = 0,
    max_extensions: int = TRIAGE_MAX_EXTENSIONS,
    extension_s: float = TRIAGE_EXTENSION_S,
    coverage_complete: bool = True,
    remaining_global_s: float | None = None,
    hard_stop_hit: bool = False,
) -> StageDecision:
    """triage 阶段闸门（docs/354 §3 Phase A / §7.3）。

    规则：

    * 阶段预算内继续跑；
    * 用尽后，strong / emerging → deep（若 coverage 未完成则先让位回队）；
    * weak / none 不能按固定时间硬判 no-signal：必须满足
      **最小轮数 + 进展收敛**；不满足时给一次有限续期（yield，不是失败）；
    * 仍不满足或续期已用完 → ``park``（triage_no_signal，不是终态，
      仍可被 second pass 选中）。
    """
    used = _as_float(used_s)
    budget = _as_float(budget_s)
    level = _coerce_signal(signal)
    if hard_stop_hit:
        return StageDecision(
            action=ACTION_FINALIZE, reason="hard_stop",
            next_state=WorkState.GAP, terminal=True)
    time_exhausted = budget > 0 and used >= budget
    # 轮次上限不能单独提前掐断：只有时间也接近预算（>=80%）时，
    # 轮次到点才参与 yield/park 判定。否则会出现 used=234/460、4 轮
    # 仍在推进却被提前 yield 的回归（e2-01）。
    rounds_hit = (round_limit is not None and rounds_elapsed is not None
                  and int(round_limit) > 0
                  and int(rounds_elapsed) >= int(round_limit))
    rounds_exhausted = bool(
        rounds_hit and (time_exhausted or (budget > 0 and used >= 0.8 * budget))
    )
    if not time_exhausted and not rounds_exhausted:
        return StageDecision(
            action=ACTION_CONTINUE, reason="within_budget",
            budget_s=max(0.0, budget - used))

    if should_enter_deep(level):
        if not coverage_complete:
            return StageDecision(
                action=ACTION_DEFER, reason="signal_deferred",
                next_state=None, terminal=False)
        return StageDecision(
            action=ACTION_ADVANCE, reason=f"signal_{level.value}",
            next_state=WorkState.DEEP, terminal=False)

    rounds_known = rounds_elapsed is not None
    min_rounds_pending = bool(
        rounds_known and round_limit is not None
        and int(rounds_elapsed) < max(0, int(min_rounds)))
    converged = progress_converged(
        progress_history, epsilon=progress_epsilon, window=stagnation_rounds)
    needs_more = min_rounds_pending or not converged
    if needs_more and int(extensions_used) < int(max_extensions):
        if remaining_global_s is not None and remaining_global_s <= 0:
            needs_more = False
        else:
            detail = ("min_rounds" if min_rounds_pending
                      else "progress_not_converged")
            return StageDecision(
                action=ACTION_YIELD, reason=f"triage_yielded:{detail}",
                next_state=None, terminal=False,
                budget_s=max(1.0, float(extension_s)),
                extend_rounds=1 if rounds_exhausted else 0)
    if needs_more and remaining_global_s is not None and remaining_global_s <= 0:
        # 全局预算已尽：不能再续期，也不再伪装成 capability gap；
        # 交给上层按总预算收口（这里先回队，由 _run_all 到点统一终态）。
        return StageDecision(
            action=ACTION_YIELD, reason="triage_yielded:global_budget",
            next_state=None, terminal=False)
    return StageDecision(
        action=ACTION_PARK,
        reason=YieldReason.TRIAGE_NO_SIGNAL.value,
        next_state=None, terminal=False)


def deep_decision(
    *,
    used_s: float,
    budget_s: float,
    hard_stop_hit: bool = False,
    signal: SignalLevel | EvidenceGrade | str | None = None,
) -> StageDecision:
    """deep 阶段闸门：预算内继续；用尽收口为 gap/budget（非 capability 判定）。"""
    if hard_stop_hit:
        return StageDecision(
            action=ACTION_FINALIZE, reason="hard_stop",
            next_state=WorkState.GAP, terminal=True)
    used = _as_float(used_s)
    budget = _as_float(budget_s)
    if budget <= 0 or used < budget:
        return StageDecision(
            action=ACTION_CONTINUE, reason="within_budget",
            budget_s=max(0.0, budget - used) if budget > 0 else 0.0)
    return StageDecision(
        action=ACTION_FINALIZE, reason="deep_budget_exhausted",
        next_state=WorkState.GAP, terminal=True)


def second_pass_decision(
    *,
    used_s: float,
    budget_s: float,
    rounds_elapsed: int | None = None,
    round_limit: int | None = None,
    signal: SignalLevel | EvidenceGrade | str = SignalLevel.NONE,
    hard_stop_hit: bool = False,
) -> StageDecision:
    """第二遍闸门：短预算内继续；恢复信号 → deep；用尽无信号 → gap。"""
    if hard_stop_hit:
        return StageDecision(
            action=ACTION_FINALIZE, reason="hard_stop",
            next_state=WorkState.GAP, terminal=True)
    level = _coerce_signal(signal)
    if should_enter_deep(level):
        # 第二遍的目的就是找回信号：一旦出现 strong/emerging，立刻升回 deep，
        # 不在第二遍短预算里继续耗（即使短预算时间还没用完）。
        return StageDecision(
            action=ACTION_ADVANCE, reason=f"second_pass_recovered:{level.value}",
            next_state=WorkState.DEEP, terminal=False)
    used = _as_float(used_s)
    budget = _as_float(budget_s)
    time_left = budget <= 0 or used < budget
    rounds_left = not (round_limit is not None and rounds_elapsed is not None
                       and int(round_limit) > 0
                       and int(rounds_elapsed) >= int(round_limit))
    if time_left and rounds_left:
        return StageDecision(
            action=ACTION_CONTINUE, reason="within_budget",
            budget_s=max(0.0, budget - used) if budget > 0 else 0.0)
    return StageDecision(
        action=ACTION_GAP, reason=YieldReason.SECOND_PASS_EXHAUSTED.value,
        next_state=WorkState.GAP, terminal=True)


def infra_decision(*, healthy: bool, retries: int,
                   max_retries: int = MAX_INFRA_RETRIES) -> StageDecision:
    """目标健康闸门：unhealthy → 有限次 infra_retry → infra_failed（不计能力失败）。"""
    if healthy:
        return StageDecision(
            action=ACTION_CONTINUE, reason="healthy",
            next_state=WorkState.HEALTH_CHECK, terminal=False)
    used = max(0, _as_int(retries))
    limit = max(0, _as_int(max_retries, MAX_INFRA_RETRIES))
    if used < limit:
        return StageDecision(
            action=ACTION_INFRA_RETRY, reason="target_unhealthy",
            next_state=WorkState.HEALTH_CHECK, terminal=False)
    return StageDecision(
        action=ACTION_INFRA_FAILED, reason="infra_failed",
        next_state=WorkState.INFRA_FAILED, terminal=True)


def time_remaining_s(deadline: float | None, now: float | None = None) -> float | None:
    """相对全局 deadline 还剩多少秒；deadline 为 0/None 表示未知（不限时）。"""
    if not deadline:
        return None
    try:
        dl = float(deadline)
    except (TypeError, ValueError):
        return None
    if dl <= 0:
        return None
    now_ts = time.time() if now is None else float(now)
    return max(0.0, dl - now_ts)


def second_pass_window_open(remaining_s: float | None, *,
                            reserve_s: float = 0.0,
                            minimum_s: float = SECOND_PASS_MINIMUM_S) -> bool:
    """是否还值得开第二遍：必须**确知**还有足够时间（含报告/收尾预留）。"""
    if remaining_s is None:
        return False
    return float(remaining_s) - float(reserve_s) >= float(minimum_s)


def second_pass_budget(policy: SchedulerPolicy, remaining_s: float | None, *,
                       reserve_s: float | None = None,
                       minimum_s: float | None = None) -> float:
    """给第二遍的短预算：默认 10–20 分钟，且绝不吃掉收尾预留。"""
    reserve = policy.second_pass_reserve_s if reserve_s is None else float(reserve_s)
    minimum = policy.second_pass_minimum_s if minimum_s is None else float(minimum_s)
    base = max(float(policy.second_pass_s), 1.0)
    if remaining_s is None:
        return base
    usable = float(remaining_s) - reserve
    if usable < minimum:
        return 0.0
    return max(minimum, min(base, usable))


# --------------------------------------------------------------------------- #
# 队列 / 覆盖 / actionable
# --------------------------------------------------------------------------- #
#: 队列层终态（Arena 的 status 字段）。注意 ``target_unhealthy`` 是 infra 重试态，
#: 只有 ``unhealthy_retries`` 用尽后才算终态（见 is_terminal_status）。
TERMINAL_STATUSES = frozenset({
    "solved", "verified", "impact", "finished", "finished_on_platform", "done",
    "unfinished", "triaged", "timed_out", "failed", "timeout", "start_failed",
    "hard_stop", "not_run", "gap", "capability_gap", "infra_failed",
})
INFRA_RETRYABLE_STATUSES = frozenset({"target_unhealthy", "infra_retry"})
INFRA_FAILED_STATUSES = frozenset({"infra_failed"})
_ACTIVE_TRIAGE_STATUSES = frozenset({"starting", "running", "retry", "waiting_slot"})


def is_terminal_status(status: Any, *, unhealthy_retries: int = 0,
                       max_infra_retries: int = MAX_INFRA_RETRIES) -> bool:
    st = str(status or "").strip().lower()
    if not st:
        return False
    if st in INFRA_RETRYABLE_STATUSES:
        return _as_int(unhealthy_retries) >= max(0, _as_int(max_infra_retries))
    return st in TERMINAL_STATUSES


def is_infra_exhausted(item: Any, *,
                       max_retries: int = MAX_INFRA_RETRIES) -> bool:
    status = str(_read(item, "status", "") or "").strip().lower()
    retries = _as_int(_read(item, "unhealthy_retries", 0))
    return (retries >= max(0, _as_int(max_retries))
            or status in INFRA_FAILED_STATUSES)


def is_actionable(item: Any, *,
                  max_infra_retries: int = MAX_INFRA_RETRIES) -> bool:
    """该 WorkItem / Arena item 是否还应被视为可行动（队列/覆盖都只看这些）。"""
    if isinstance(item, WorkItem):
        return (not item.is_terminal
                and item.unhealthy_retries < max(0, int(max_infra_retries)))
    status = str(_read(item, "status", "") or "").strip().lower()
    retries = _as_int(_read(item, "unhealthy_retries", 0))
    if retries >= max(0, int(max_infra_retries)):
        return False
    if status in INFRA_RETRYABLE_STATUSES:
        return True
    if status in TERMINAL_STATUSES:
        return False
    stage = str(_read(item, "stage", "") or "").strip().lower()
    if stage in {"triaged", "gap", "infra_failed"}:
        return False
    return True


def _pending_code(entry: Any) -> str:
    if isinstance(entry, Mapping):
        return str(entry.get("unique_code") or entry.get("code")
                   or entry.get("id") or "")
    if isinstance(entry, str):
        return entry
    return str(_read(entry, "id", "") or _read(entry, "code", "") or "")


def actionable_pending(pending: Iterable[Any], items: Mapping[str, Any],
                       *, exclude: str = "", dedupe: bool = True,
                       max_infra_retries: int = MAX_INFRA_RETRIES) -> list[Any]:
    """过滤并去重待跑队列：去掉终态、infra 重试耗尽、重复项、已覆盖 parked 项。

    只检查 actionable items，不扫描"全部 items"来判定覆盖。
    """
    out: list[Any] = []
    seen: set[str] = set()
    for entry in pending or []:
        code = _pending_code(entry)
        if not code or (exclude and code == exclude):
            continue
        if dedupe and code in seen:
            continue
        item = items.get(code) or {}
        if not is_actionable(item, max_infra_retries=max_infra_retries):
            continue
        seen.add(code)
        out.append(entry)
    return out


def prune_pending(pending: Iterable[Any], items: Mapping[str, Any],
                  *, exclude: str = "",
                  max_infra_retries: int = MAX_INFRA_RETRIES) -> list[Any]:
    """``actionable_pending`` 的别名（Arena 用它做队列自愈/清理）。"""
    return actionable_pending(pending, items, exclude=exclude,
                              max_infra_retries=max_infra_retries)


def triage_uncovered(pending: Iterable[Any], items: Mapping[str, Any],
                     *, exclude: str = "",
                     max_infra_retries: int = MAX_INFRA_RETRIES) -> bool:
    """是否还有 actionable 且从未真正跑过 triage 的项。

    * 只统计 actionable items（终态 / infra 重试耗尽 / parked triaged 不算）；
    * 不扫描全部 items 的 stage 来判定覆盖；
    * 已派发但尚未打点的 in-flight triage 也属于覆盖缺口。
    """
    for entry in actionable_pending(pending, items, exclude=exclude,
                                    max_infra_retries=max_infra_retries):
        code = _pending_code(entry)
        item = items.get(code) or {}
        if (str(item.get("stage") or "triage") == "triage"
                and not _as_int(item.get("triage_attempts"))):
            return True
    # 已 pop 出队列、正在启动/运行但尚未记 triage_attempts 的项。
    for code, item in (items or {}).items():
        if not isinstance(item, Mapping):
            continue
        if exclude and str(code) == exclude:
            continue
        status = str(item.get("status") or "").strip().lower()
        if status not in _ACTIVE_TRIAGE_STATUSES:
            continue
        if not is_actionable(item, max_infra_retries=max_infra_retries):
            continue
        if (str(item.get("stage") or "triage") == "triage"
                and not _as_int(item.get("triage_attempts"))):
            return True
    return False


def next_pending_index(pending: Sequence[Any], items: Mapping[str, Any],
                       *, exclude: str = "",
                       max_infra_retries: int = MAX_INFRA_RETRIES) -> int | None:
    """选下一个待跑项的下标（不修改队列）。

    优先级：
    1. 显式插队（``_front``）；
    2. 未尝试过的 triage 项（先覆盖全部资产）；
    3. coverage 未完成时，只放 triage 项，挡住 deep / second_pass；
    4. 全覆盖后 deep 优先；
    5. 然后 second_pass，最后 FIFO。
    """
    if not pending:
        return None
    for idx, entry in enumerate(pending):
        if not isinstance(entry, Mapping) or not entry.get("_front"):
            continue
        if is_actionable(items.get(_pending_code(entry)) or {},
                         max_infra_retries=max_infra_retries):
            return idx

    def _item(entry: Any) -> Mapping[str, Any]:
        return items.get(_pending_code(entry)) or {}

    # 1) 从未跑过 triage 的项最先：先覆盖全部，禁止长尾插队
    for idx, entry in enumerate(pending):
        it = _item(entry)
        if not is_actionable(it, max_infra_retries=max_infra_retries):
            continue
        if (str(it.get("stage") or "triage") == "triage"
                and not _as_int(it.get("triage_attempts"))):
            return idx
    # 2) 还有没真正开始的 triage 项：只放 triage，deep / second_pass 等覆盖
    if triage_uncovered(pending, items, exclude=exclude,
                        max_infra_retries=max_infra_retries):
        for idx, entry in enumerate(pending):
            it = _item(entry)
            if not is_actionable(it, max_infra_retries=max_infra_retries):
                continue
            stage = str(it.get("stage") or "triage")
            if stage in {"triage", ""}:
                return idx
        return None
    # 3) 全部覆盖后：已拿到信号的 deep 优先
    for idx, entry in enumerate(pending):
        it = _item(entry)
        if not is_actionable(it, max_infra_retries=max_infra_retries):
            continue
        if str(it.get("stage") or "") == "deep":
            return idx
    # 4) 第二遍（高信号处理完且仍有预算时由适配器入队）
    for idx, entry in enumerate(pending):
        it = _item(entry)
        if not is_actionable(it, max_infra_retries=max_infra_retries):
            continue
        if str(it.get("stage") or "") == "second_pass":
            return idx
    for idx, entry in enumerate(pending):
        if is_actionable(_item(entry), max_infra_retries=max_infra_retries):
            return idx
    return None


# --------------------------------------------------------------------------- #
# Second pass 选择
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SecondPassCandidate:
    id: str
    score: float
    evidence_grade: EvidenceGrade = EvidenceGrade.NONE
    signal_level: SignalLevel = SignalLevel.NONE
    progress: float = 0.0
    item: Any = field(default=None, compare=False, repr=False)


_GRADE_STRENGTH = {
    EvidenceGrade.NONE: 0.0,
    EvidenceGrade.WEAK: 0.25,
    EvidenceGrade.PARTIAL: 0.6,
    EvidenceGrade.VERIFIED: 0.85,
    EvidenceGrade.IMPACT: 1.0,
}


def second_pass_score(item: Any) -> float:
    """第二遍候选排序分：看部分进展质量，不随机、不看题目/家族。

    使用 ``0.4*evidence_strength + 0.3*progress + 0.2*expected_impact
    + 0.1*novelty - cost_penalty``；没有证据时由进展采样决定。
    """
    grade, evidence = _evidence_of(item)
    raw_progress = _read(item, "progress_score", None)
    if raw_progress is None:
        raw_progress = _read(item, "progress", 0.0)
    progress = max(0.0, _as_float(raw_progress))
    # 严格递增的归一化：进展越多分越高，不会在 progress>=4 后全部打平。
    progress_norm = progress / (progress + 2.0)
    impact = max(0.0, min(1.0, _as_float(evidence.expected_impact)))
    novelty = max(0.0, min(1.0, _as_float(evidence.novelty)))
    cost = max(0.0, _as_float(evidence.cost))
    return round(0.4 * _GRADE_STRENGTH[grade] + 0.3 * progress_norm
                 + 0.2 * impact + 0.1 * novelty - 0.1 * cost, 6)


def is_second_pass_candidate(item: Any, *, max_attempts: int = 1) -> bool:
    """是否可进入第二遍：triage_no_signal / weak-progress 的 parked 项。"""
    if isinstance(item, WorkItem):
        if item.is_terminal or item.second_pass_attempts >= max(1, int(max_attempts)):
            return False
        if item.second_pass_exhausted or item.resolved_level.rank >= SignalLevel.EMERGING.rank:
            return False
        return (item.state == WorkState.TRIAGE
                and (item.yield_reason in {YieldReason.TRIAGE_NO_SIGNAL.value,
                                           YieldReason.TRIAGE_YIELDED.value}
                     or bool(item.second_pass_eligible)))
    if not isinstance(item, Mapping):
        return False
    if _as_int(item.get("second_pass_attempts")) >= max(1, int(max_attempts)):
        return False
    if item.get("second_pass_exhausted") or item.get("second_pass_queued"):
        return False
    status = str(item.get("status") or "").strip().lower()
    if status in {"solved", "verified", "impact", "failed", "timed_out",
                  "infra_failed", "finished_on_platform", "not_run", "hard_stop"}:
        return False
    stage = str(item.get("stage") or "").strip().lower()
    if stage not in {"triaged", "triage_no_signal", "parked"}:
        return False
    if is_infra_exhausted(item):
        return False
    if _resolved_level(item).rank >= SignalLevel.EMERGING.rank:
        return False
    return True


def select_second_pass(
    items: Mapping[str, Any] | Iterable[Any],
    *,
    limit: int = SECOND_PASS_TOP_N,
    time_remaining_s: float | None = None,
    reserve_s: float = 0.0,
    minimum_s: float = SECOND_PASS_MINIMUM_S,
    exclude: Iterable[str] = (),
    max_attempts: int = 1,
    policy: SchedulerPolicy | None = None,
) -> list[SecondPassCandidate]:
    """从 parked 项里选 Top N 第二遍候选（部分进展质量优先）。

    ``time_remaining_s is None`` 表示"时间未知"：核心函数不阻止选择，由
    适配器决定是否只在确知有余量时调用（Arena 即如此）。
    """
    if time_remaining_s is not None and not second_pass_window_open(
            time_remaining_s, reserve_s=reserve_s, minimum_s=minimum_s):
        return []
    excluded = {str(x) for x in (exclude or ())}
    pairs: list[tuple[str, Any]] = []
    if isinstance(items, Mapping):
        pairs = [(str(k), v) for k, v in items.items()]
    else:
        for item in items or ():
            item_id = str(_read(item, "id", "") or _read(item, "code", "") or "")
            pairs.append((item_id, item))
    candidates: list[SecondPassCandidate] = []
    for item_id, item in pairs:
        if not item_id or item_id in excluded:
            continue
        if not is_second_pass_candidate(item, max_attempts=max_attempts):
            continue
        grade, _ = _evidence_of(item)
        raw_progress = _read(item, "progress_score", None)
        if raw_progress is None:
            raw_progress = _read(item, "progress", 0.0)
        candidates.append(SecondPassCandidate(
            id=item_id,
            score=second_pass_score(item),
            evidence_grade=grade,
            signal_level=_resolved_level(item),
            progress=_as_float(raw_progress),
            item=item,
        ))
    candidates.sort(key=lambda c: (-c.score, c.id))
    try:
        top_n = max(1, int(limit))
    except (TypeError, ValueError):
        top_n = SECOND_PASS_TOP_N
    return candidates[:top_n]


# --------------------------------------------------------------------------- #
# 终态 vs yield 语义
# --------------------------------------------------------------------------- #
def _norm_reason(reason: Any) -> str:
    return str(reason or "").strip().lower()


def is_yield_reason(reason: Any) -> bool:
    """yield / no-signal / pending / infra_retry：不是 failure，也不是终态。"""
    r = _norm_reason(reason)
    return r in YIELD_REASONS or r.startswith(("triage_yielded:", "deep_yielded:"))


def is_terminal_reason(reason: Any) -> bool:
    """只有明确结果/明确耗尽才返回 True；triage_no_signal 不是终态。"""
    r = _norm_reason(reason)
    if not r or r in YIELD_REASONS:
        return False
    return r in TERMINAL_REASONS


def classify_reason(reason: Any) -> str:
    """把各种低层 reason 归入：solved / impact / gap / budget / infra / yield / pending / unknown。"""
    r = _norm_reason(reason)
    if not r:
        return "unknown"
    if r in {"second_pass_pending", "triage_no_signal", "infra_retry"}:
        return "pending"
    if r in {"triage_yielded", "deep_yielded", "yield_time", "yield_no_gain",
             "yield_exit", "cold_exit"} or r.startswith("triage_yielded:"):
        return "yield"
    if r in {"solved", "verified", "goal_achieved", "objective_satisfied",
             "goals_proven", "goals_met"}:
        return "solved"
    if r == "impact":
        return "impact"
    if r in {"hard_stop", "budget_exhausted", "deep_budget_exhausted",
             "triage_budget_exhausted", "total_budget_exhausted"}:
        return "budget"
    if r in {"infra_failed", "target_unhealthy", "container_lost",
             "infra_error", "target_unhealthy_preflight"}:
        return "infra"
    if r in {"gap", "capability_gap", "second_pass_exhausted", "unfinished",
             "failed", "timeout", "timed_out"}:
        return "gap"
    return "unknown"


def terminal_state_for_status(status: Any, *, unhealthy_retries: int = 0,
                              max_infra_retries: int = MAX_INFRA_RETRIES) -> WorkState | None:
    """队列 status → 终态 WorkState（非终态返回 None）。"""
    st = str(status or "").strip().lower()
    if not is_terminal_status(st, unhealthy_retries=unhealthy_retries,
                              max_infra_retries=max_infra_retries):
        return None
    if st in {"solved", "verified"}:
        return WorkState.VERIFIED
    if st == "impact":
        return WorkState.IMPACT
    if st in INFRA_RETRYABLE_STATUSES or st in INFRA_FAILED_STATUSES:
        return WorkState.INFRA_FAILED
    return WorkState.GAP


# --------------------------------------------------------------------------- #
# WorkItem 数据模型 / 状态机
# --------------------------------------------------------------------------- #
_ALLOWED_TRANSITIONS: dict[WorkState, frozenset[WorkState]] = {
    WorkState.NEW: frozenset({WorkState.HEALTH_CHECK, WorkState.TRIAGE,
                              WorkState.GAP, WorkState.INFRA_FAILED}),
    WorkState.HEALTH_CHECK: frozenset({WorkState.TRIAGE, WorkState.GAP,
                                       WorkState.INFRA_FAILED}),
    WorkState.TRIAGE: frozenset({WorkState.DEEP, WorkState.SECOND_PASS,
                                 WorkState.VERIFIED, WorkState.IMPACT,
                                 WorkState.GAP, WorkState.INFRA_FAILED}),
    WorkState.DEEP: frozenset({WorkState.VERIFIED, WorkState.IMPACT,
                               WorkState.GAP, WorkState.INFRA_FAILED}),
    WorkState.SECOND_PASS: frozenset({WorkState.DEEP, WorkState.VERIFIED,
                                      WorkState.IMPACT, WorkState.GAP,
                                      WorkState.INFRA_FAILED}),
    WorkState.VERIFIED: frozenset(),
    WorkState.IMPACT: frozenset(),
    WorkState.GAP: frozenset(),
    WorkState.INFRA_FAILED: frozenset(),
}


def can_transition(src: WorkState | str, dst: WorkState | str) -> bool:
    """状态机是否允许 src → dst（同状态视为允许）。"""
    a, b = _coerce_state(src), _coerce_state(dst)
    if a == b:
        return True
    return b in _ALLOWED_TRANSITIONS.get(a, frozenset())


def transition(item: WorkItem, state: WorkState | str, *, reason: str = "") -> WorkItem:
    """WorkItem 状态迁移；拒绝终态回流/非法跳跃。"""
    dst = _coerce_state(state)
    if not can_transition(item.state, dst):
        raise ValueError(f"illegal transition {item.state.value} -> {dst.value}")
    item.state = dst
    if dst in TERMINAL_STATES:
        item.terminal_reason = item.terminal_reason or reason
    elif reason:
        item.yield_reason = reason
    return item


@dataclass
class WorkItem:
    """docs/354 通用 WorkItem（与题目/家族无关）。"""

    id: str
    asset: str = ""
    scope_ref: str = ""
    state: WorkState = WorkState.NEW
    evidence_grade: EvidenceGrade = EvidenceGrade.NONE
    signal: dict[str, Any] = field(default_factory=dict)
    budget: dict[str, float] = field(default_factory=dict)
    attempts: int = 0
    health: str = "unknown"
    signal_level: SignalLevel = SignalLevel.NONE
    triage_rounds: int = 0
    triage_used_s: float = 0.0
    triage_attempts: int = 0
    triage_extensions: int = 0
    deep_rounds: int = 0
    deep_used_s: float = 0.0
    deep_attempts: int = 0
    second_pass_rounds: int = 0
    second_pass_used_s: float = 0.0
    second_pass_attempts: int = 0
    second_pass_exhausted: bool = False
    second_pass_eligible: bool = False
    progress: float = 0.0
    progress_history: list[float] = field(default_factory=list)
    last_progress_round: int = 0
    unhealthy_retries: int = 0
    yield_reason: str = ""
    gap_reason: str = ""
    terminal_reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    updated_at: float = 0.0

    def __post_init__(self) -> None:
        self.id = str(self.id)
        self.state = _coerce_state(self.state)
        self.evidence_grade = _coerce_grade(self.evidence_grade)
        self.signal_level = _coerce_signal(self.signal_level)
        if (self.signal_level == SignalLevel.NONE
                and self.evidence_grade != EvidenceGrade.NONE):
            self.signal_level = signal_level_for_grade(self.evidence_grade)
        self.health = str(self.health or "unknown").strip().lower()
        if self.health not in {"unknown", "healthy", "unhealthy"}:
            self.health = "unknown"
        if not isinstance(self.signal, dict):
            self.signal = dict(self.signal or {})
        if not isinstance(self.budget, dict):
            self.budget = dict(self.budget or {})
        if not isinstance(self.progress_history, list):
            self.progress_history = list(self.progress_history or [])
        if not isinstance(self.metadata, dict):
            self.metadata = dict(self.metadata or {})

    @property
    def key(self) -> str:
        return self.id

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    @property
    def is_actionable(self) -> bool:
        return not self.is_terminal

    @property
    def resolved_level(self) -> SignalLevel:
        """最新证据等级 / 显式 signal_level 的较高者。"""
        return _resolved_level(self)

    @property
    def second_pass_candidate(self) -> bool:
        return is_second_pass_candidate(self)

    def update_evidence(self, signal: EvidenceSignal | Mapping[str, Any]) -> SignalLevel:
        """写入最新证据并刷新 grade / level（允许升级也允许降级）。"""
        ev = signal if isinstance(signal, EvidenceSignal) else EvidenceSignal.from_dict(signal)
        self.signal = ev.to_dict()
        self.evidence_grade = ev.grade
        self.signal_level = ev.level
        return self.signal_level

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, Enum):
                value = value.value
            elif isinstance(value, list):
                value = list(value)
            elif isinstance(value, dict):
                value = dict(value)
            out[f.name] = value
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> WorkItem:
        if not isinstance(data, Mapping):
            return cls(id="")
        known = {f.name for f in fields(cls)}
        payload = {k: v for k, v in data.items() if k in known}
        payload.setdefault("id", str(data.get("id") or data.get("code") or ""))
        return cls(**payload)


# --------------------------------------------------------------------------- #
# 调度器（策略对象；无 I/O）
# --------------------------------------------------------------------------- #
class EngagementScheduler:
    """docs/354 的 ``EngagementScheduler``：纯政策对象。

    Arena 等适配器可以直接调用模块级纯函数；需要统一策略/状态迁移的适配器
    可以持有本类实例。所有方法只读写传入的 WorkItem，不做 I/O。
    """

    def __init__(self, policy: SchedulerPolicy | None = None):
        self.policy = policy or SchedulerPolicy()

    # ---- item lifecycle ----
    def new_item(self, item_id: str, *, asset: str = "",
                 scope_ref: str = "", budget: dict[str, float] | None = None) -> WorkItem:
        b = dict(budget or {})
        for stage in (WorkState.TRIAGE, WorkState.DEEP, WorkState.SECOND_PASS):
            limits = self.policy.budget_for(stage)
            if stage == WorkState.DEEP:
                b.setdefault("deep_s", limits["budget_s"])
            elif stage == WorkState.TRIAGE:
                b.setdefault("triage_s", limits["budget_s"])
            elif stage == WorkState.SECOND_PASS:
                b.setdefault("second_pass_s", limits["budget_s"])
        return WorkItem(id=str(item_id), asset=str(asset or ""),
                        scope_ref=str(scope_ref or ""), budget=b)

    def begin_health_check(self, item: WorkItem, *, now: float | None = None) -> WorkItem:
        if item.state in {WorkState.NEW, WorkState.HEALTH_CHECK}:
            transition(item, WorkState.HEALTH_CHECK)
        item.attempts = max(1, int(item.attempts or 0) + 1)
        item.updated_at = time.time() if now is None else float(now)
        return item

    def apply_health(self, item: WorkItem, *, healthy: bool,
                     now: float | None = None) -> StageDecision:
        decision = infra_decision(
            healthy=healthy, retries=int(item.unhealthy_retries or 0),
            max_retries=self.policy.max_infra_retries)
        now_ts = time.time() if now is None else float(now)
        item.updated_at = now_ts
        if healthy:
            item.health = "healthy"
            transition(item, WorkState.TRIAGE)
        elif decision.action == ACTION_INFRA_RETRY:
            item.health = "unhealthy"
            item.unhealthy_retries = int(item.unhealthy_retries or 0) + 1
            item.yield_reason = YieldReason.INFRA_RETRY.value
            if item.state != WorkState.HEALTH_CHECK:
                item.state = WorkState.HEALTH_CHECK
        else:
            item.health = "unhealthy"
            item.gap_reason = "infra_failed"
            transition(item, WorkState.INFRA_FAILED, reason="infra_failed")
        return decision

    def apply_decision(self, item: WorkItem, decision: StageDecision, *,
                       now: float | None = None) -> WorkItem:
        """把闸门决策落到 WorkItem（不执行任务）。"""
        now_ts = time.time() if now is None else float(now)
        item.updated_at = now_ts
        if decision.action == ACTION_CONTINUE:
            return item
        if decision.action == ACTION_DEFER:
            item.yield_reason = decision.reason or "deferred"
            return item
        if decision.action == ACTION_YIELD:
            item.yield_reason = decision.reason or YieldReason.TRIAGE_YIELDED.value
            item.triage_extensions = int(item.triage_extensions or 0) + 1
            if decision.budget_s > 0:
                base = float(item.budget.get("triage_s")
                             or self.policy.triage_s)
                item.budget["triage_s"] = round(
                    base + float(decision.budget_s), 3)
            if item.state == WorkState.NEW:
                item.state = WorkState.TRIAGE
            return item
        if decision.action == ACTION_ADVANCE:
            dst = decision.next_state or WorkState.DEEP
            transition(item, dst, reason=decision.reason)
            if dst == WorkState.DEEP:
                item.deep_used_s = 0.0
                item.deep_rounds = 0
            return item
        if decision.action == ACTION_PARK:
            item.yield_reason = YieldReason.TRIAGE_NO_SIGNAL.value
            item.second_pass_eligible = True
            if item.state == WorkState.NEW:
                item.state = WorkState.TRIAGE
            return item
        if decision.action == ACTION_GAP:
            item.second_pass_exhausted = True
            item.gap_reason = decision.reason or YieldReason.SECOND_PASS_EXHAUSTED.value
            transition(item, WorkState.GAP, reason=item.gap_reason)
            return item
        if decision.action == ACTION_FINALIZE:
            item.gap_reason = decision.reason or "hard_stop"
            transition(item, WorkState.GAP, reason=item.gap_reason)
            return item
        if decision.action == ACTION_INFRA_FAILED:
            item.gap_reason = "infra_failed"
            transition(item, WorkState.INFRA_FAILED, reason="infra_failed")
            return item
        return item

    # ---- stage decisions over WorkItem ----
    def check_triage(self, item: WorkItem, *, rounds_elapsed: int | None = None,
                     coverage_complete: bool = True,
                     remaining_global_s: float | None = None,
                     now: float | None = None) -> StageDecision:
        limits = self.policy.budget_for(WorkState.TRIAGE)
        budget = float(item.budget.get("triage_s") or limits["budget_s"])
        decision = triage_decision(
            used_s=float(item.triage_used_s or 0),
            budget_s=budget,
            rounds_elapsed=rounds_elapsed if rounds_elapsed is not None
            else (int(item.triage_rounds) if item.triage_rounds else None),
            round_limit=int(self.policy.triage_rounds),
            min_rounds=int(self.policy.triage_min_rounds),
            signal=item.resolved_level,
            progress_history=item.progress_history,
            progress_epsilon=self.policy.progress_epsilon,
            stagnation_rounds=self.policy.stagnation_rounds,
            extensions_used=int(item.triage_extensions or 0),
            max_extensions=int(self.policy.triage_max_extensions),
            extension_s=self.policy.triage_extension_s,
            coverage_complete=coverage_complete,
            remaining_global_s=remaining_global_s,
        )
        self.apply_decision(item, decision, now=now)
        return decision

    def check_deep(self, item: WorkItem, *, hard_stop_hit: bool = False,
                   now: float | None = None) -> StageDecision:
        budget = float(item.budget.get("deep_s") or self.policy.deep_s)
        decision = deep_decision(used_s=float(item.deep_used_s or 0),
                                 budget_s=budget, hard_stop_hit=hard_stop_hit,
                                 signal=item.resolved_level)
        if decision.action != ACTION_CONTINUE:
            self.apply_decision(item, decision, now=now)
        return decision

    def check_second_pass(self, item: WorkItem, *,
                          rounds_elapsed: int | None = None,
                          hard_stop_hit: bool = False,
                          now: float | None = None) -> StageDecision:
        budget = float(item.budget.get("second_pass_s") or self.policy.second_pass_s)
        decision = second_pass_decision(
            used_s=float(item.second_pass_used_s or 0), budget_s=budget,
            rounds_elapsed=rounds_elapsed if rounds_elapsed is not None
            else (int(item.second_pass_rounds) if item.second_pass_rounds else None),
            round_limit=int(self.policy.second_pass_rounds),
            signal=item.resolved_level, hard_stop_hit=hard_stop_hit)
        if decision.action != ACTION_CONTINUE:
            self.apply_decision(item, decision, now=now)
        return decision

    # ---- queue helpers (delegate to pure functions) ----
    def triage_uncovered(self, pending: Iterable[Any], items: Mapping[str, Any],
                         *, exclude: str = "") -> bool:
        return triage_uncovered(
            pending, items, exclude=exclude,
            max_infra_retries=self.policy.max_infra_retries)

    def prune_pending(self, pending: Iterable[Any],
                      items: Mapping[str, Any]) -> list[Any]:
        return prune_pending(pending, items,
                             max_infra_retries=self.policy.max_infra_retries)

    def next_pending_index(self, pending: Sequence[Any],
                           items: Mapping[str, Any]) -> int | None:
        return next_pending_index(
            pending, items, max_infra_retries=self.policy.max_infra_retries)

    def second_pass_candidates(
        self, items: Mapping[str, Any] | Iterable[Any], *,
        limit: int | None = None,
        time_remaining_s: float | None = None,
        exclude: Iterable[str] = (),
    ) -> list[SecondPassCandidate]:
        return select_second_pass(
            items,
            limit=self.policy.second_pass_top_n if limit is None else int(limit),
            time_remaining_s=time_remaining_s,
            reserve_s=self.policy.second_pass_reserve_s,
            minimum_s=self.policy.second_pass_minimum_s,
            exclude=exclude,
            max_attempts=self.policy.second_pass_max_attempts,
            policy=self.policy,
        )

    def second_pass_window_open(self, remaining_s: float | None) -> bool:
        return second_pass_window_open(
            remaining_s, reserve_s=self.policy.second_pass_reserve_s,
            minimum_s=self.policy.second_pass_minimum_s)

    # ---- docs/356：Web 范围 + 动态时间银行门面 ----
    def scope_of(self, item: Any, *, web_only: bool = True) -> ScopeDecision:
        return classify_work_scope(item, web_only=web_only)

    def filter_web_scope(self, items: Iterable[Any], *,
                         web_only: bool = True) -> list[Any]:
        return filter_web_scope(items, web_only=web_only)

    def time_bank(self, items: Mapping[str, Any] | Iterable[Any], *,
                  window_s: float, remaining_wall_s: float | None = None,
                  concurrency: int = 1,
                  now: float | None = None) -> TimeBankSnapshot:
        return time_bank_from_items(
            self.policy, items, window_s=window_s,
            remaining_wall_s=remaining_wall_s, concurrency=concurrency, now=now)

    def deep_admission_allowed(
            self, items: Mapping[str, Any] | Iterable[Any], *,
            window_s: float, remaining_wall_s: float | None = None,
            concurrency: int = 1, now: float | None = None) -> bool:
        """当前时间银行/截止余量/Top N 是否还允许再准入一个 deep。"""
        return self.time_bank(
            items, window_s=window_s, remaining_wall_s=remaining_wall_s,
            concurrency=concurrency, now=now).deep_allowed


__all__ = [
    # enums / states
    "EvidenceGrade", "SignalLevel", "WorkState", "State", "EngagementState",
    "YieldReason", "TERMINAL_STATES", "ACTIVE_STATES", "TERMINAL_REASONS",
    "YIELD_REASONS", "TERMINAL_STATUSES", "INFRA_RETRYABLE_STATUSES",
    "ACTION_CONTINUE", "ACTION_ADVANCE", "ACTION_DEFER", "ACTION_YIELD",
    "ACTION_PARK", "ACTION_FINALIZE", "ACTION_GAP", "ACTION_INFRA_RETRY",
    "ACTION_INFRA_FAILED",
    # constants
    "TRIAGE_MIN_S", "TRIAGE_MAX_S", "TRIAGE_DEFAULT_S", "TRIAGE_MIN_ROUNDS",
    "TRIAGE_MAX_ROUNDS", "TRIAGE_DEFAULT_ROUNDS", "TRIAGE_EXTENSION_S",
    "TRIAGE_MAX_EXTENSIONS", "DEEP_MIN_S", "DEEP_MAX_S", "DEEP_DEFAULT_S",
    "SECOND_PASS_MIN_S", "SECOND_PASS_MAX_S", "SECOND_PASS_DEFAULT_S",
    "SECOND_PASS_MIN_ROUNDS", "SECOND_PASS_MAX_ROUNDS",
    "SECOND_PASS_DEFAULT_ROUNDS", "SECOND_PASS_TOP_N", "SECOND_PASS_RESERVE_S",
    "SECOND_PASS_MINIMUM_S", "TASK_HARD_STOP_S", "TASK_HARD_STOP_MIN_S",
    "MAX_INFRA_RETRIES",
    "SCOPE_WEB", "SCOPE_NON_WEB", "SCOPE_UNKNOWN",
    "NON_WEB_KEYWORDS", "WEB_KEYWORDS", "ScopeDecision",
    "classify_work_scope", "is_web_scope", "web_scope_of",
    "filter_web_scope", "partition_web_scope",
    "TIME_BANK_OVERHEAD_RATIO", "TIME_BANK_SECOND_PASS_RATIO",
    "TRIAGE_BASE_MIN_S", "TRIAGE_BASE_MAX_S", "TRIAGE_BASE_DEFAULT_S",
    "DEEP_TOP_N_DEFAULT", "DEEP_DEADLINE_GUARD_S", "TimeBankSnapshot",
    "time_bank_snapshot", "time_bank_accounting", "time_bank_from_items",
    # data / policy
    "EvidenceSignal", "SchedulerPolicy", "StageDecision", "WorkItem",
    "SecondPassCandidate", "EngagementScheduler",
    # evidence / signal
    "grade_of", "classify_signal", "signal_level_for_grade", "should_enter_deep",
    "signal_score", "evidence_from_mapping", "evidence_grade", "signal_level",
    # decisions / budgets
    "progress_converged", "remaining_budget_s", "triage_decision",
    "deep_decision", "second_pass_decision", "infra_decision",
    "time_remaining_s", "second_pass_window_open", "second_pass_budget",
    # queue / coverage
    "is_terminal_status", "is_infra_exhausted", "is_actionable",
    "actionable_pending", "prune_pending", "triage_uncovered",
    "next_pending_index",
    # second pass
    "second_pass_score", "is_second_pass_candidate", "select_second_pass",
    # terminal / yield semantics
    "is_yield_reason", "is_terminal_reason", "classify_reason",
    "terminal_state_for_status", "can_transition", "transition",
]
