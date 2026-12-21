"""Hypothesis Engine：结构化假设排序与生命周期（策略中枢）。

为什么需要
----------
长任务里真正稀缺的不是"再想一个方向"，而是**把方向写成可验证、可排序、会结束的假设**：

* planner 每轮看到一串并列的"方向"，没有「前置是否已满足」「最小验证是什么」
  「什么结果算否证」「现在处于哪种状态」；
* 同一题里已经确认/否证过的方向，下一轮又换个措辞重来；
* 题面线索（``brief_hypotheses``）、事实、负证据、世界状态、能力链、Exploit 主线
  各自维护一份状态，planner 要把它们拼起来只能靠临场发挥。

本模块把这些统一成**每题一组结构化假设**（settings 键 ``task.hypothesis_engine.<task_id>``）：

    {
      "id": "H-1a2b3c4d",              # 稳定 id（class + claim 归一化后哈希）
      "class": "template_ssti",        # 假设类（来自 brief key / 负证据缺口 / 能力链）
      "hypothesis": "...",              # 一句话待验证主张
      "preconditions": [{"token": "session", "text": "有效会话/登录态", "met": false, ...}],
      "minimal_test": "...",            # 一次最小可判定动作
      "fail_criterion": "...",          # 出现什么观察就否证
      "priority": 73,                   # 0..100，给 planner 排序用
      "status": "new",                  # new / probing / confirmed / blocked / falsified / superseded
      ...
    }

排序
----
基础分 ``score``（0..100）由四个因子加权（``WEIGHTS``）：

* **brief 清晰度**（35%）：题面线索给出的优先级 + 线索证据/判据/动作完整度；
  主线/负证据缺口/能力链生成的假设给较低的基线清晰度；
* **前置满足**（30%）：该假设依赖的能力（network / service / credential / session /
  auth / business_access ...）在当前世界状态里已具备的比例（来自 ``attack_chain``
  的能力推断 + ``world_state`` 的有效实体，**stale 项不算**）；
* **负证据覆盖**（20%，取 ``1 - negative_coverage``）：被负证据覆盖得越充分，
  越不该再排前面；``closed`` 且方向/结论命中该假设的**机理专属词**才自动置
  ``falsified``（只共享 related 这类泛词的 closed 仅按部分覆盖降权，避免
  "related-ssrf 未触发 SSRF" 把"关联查询→关系图遍历"整条否证）；显式列为
  "未覆盖假设"的不会被 closed 压制（遵循 negative_evidence 的语义）；
* **攻击链距离**（15%）：假设的目标能力沿 ``attack_chain`` 从当前状态出发的最短步数，
  越近分越高；目标能力**已经满足**时取 0.35（越过前沿，不鼓励重复验证）。

``priority = score × 状态系数 + 主线聚焦``：new/probing 保持原分，confirmed 0.75、
blocked 0.55、falsified 0.25、superseded 0.15；当前 Exploit 主线绑定的假设 +4
（blocked 主线 +2）。guard（占位纪律）不参与下一步，优先级封顶 12。
排序只影响"先看谁"，**不会**因为规则满足就自动升级成事实。

生命周期
--------
``new → probing → confirmed | blocked | falsified``，``superseded`` 是终态；
confirmed 可被 falsified（撤回），falsified 可重新 probing（新范围重测），
blocked 可回到 probing。自动状态只由证据推导，**人工 set_status 后状态锁定**
（``status_origin="manual"``），后续 sync 不会覆盖，直到再次人工迁移。

来源（全部通用，不绑定题号/域名/路径/flag）
------------------------------------------
* ``brief_hypotheses``：题面线索 → 初始假设（高层方向）；
* ``facts``：只取 active 事实做支持/反驳证据（stale/refuted/archived 不参与）；
* ``negative_evidence``：方向级 closed/partial/narrow 覆盖 + 显式未覆盖假设；
* ``world_state``：服务/路由/凭据/会话的有效性 → 前置满足与能力状态；
* ``attack_chain``：能力链最短距离；没有其他假设时给出能力链下一步（兜底）；
* ``exploit_builder``：当前主线假设绑定（聚焦）、当前步骤 → 最小验证/预期证据/
  blocked/closed 状态。

不新增表、不依赖 task.py；只要求 store 有 ``get_setting/set_setting/_fetchall``
（缺失的方法都有降级）。planner 接入见 ``planner_context(store, task_id, ...)``。
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "ACTIVE_STATUSES",
    "CHAIN_SATISFIED_PROXIMITY",
    "CHAIN_UNREACHABLE_BASE",
    "DEFAULT_MAX_CHARS",
    "DEFAULT_RENDER_LIMIT",
    "FOCUS_BONUS",
    "MAX_NEGATIVE_GAPS",
    "SCHEMA_VERSION",
    "SETTING_KEY_PREFIX",
    "STATUSES",
    "STATUS_FACTORS",
    "TERMINAL_STATUSES",
    "TRANSITIONS",
    "WEIGHTS",
    "build_candidates",
    "collect_context",
    "confirm_hypothesis",
    "falsify_hypothesis",
    "block_hypothesis",
    "get_hypothesis",
    "list_hypotheses",
    "hypotheses",
    "load",
    "load_state",
    "next_action",
    "next_action_from_doc",
    "note_probe",
    "planner_context",
    "recovery_candidates",
    "render",
    "render_context",
    "render_planner_context",
    "save",
    "set_status",
    "setting_key",
    "supersede_hypothesis",
    "sync",
]

# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #
SCHEMA_VERSION = 1
SETTING_KEY_PREFIX = "task.hypothesis_engine"

#: 假设生命周期（顺序即展示顺序）。
STATUSES: tuple[str, ...] = ("new", "probing", "confirmed", "blocked", "falsified", "superseded")
ACTIVE_STATUSES: tuple[str, ...] = ("new", "probing")
TERMINAL_STATUSES: tuple[str, ...] = ("confirmed", "falsified", "superseded")

#: 允许的人工迁移；自动推导不走此表（证据可自动从 new↔probing←→… 重新推导）。
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("probing", "confirmed", "blocked", "falsified", "superseded"),
    "probing": ("confirmed", "blocked", "falsified", "superseded"),
    "confirmed": ("falsified", "superseded"),
    "blocked": ("probing", "confirmed", "falsified", "superseded"),
    "falsified": ("probing", "superseded"),
    "superseded": (),
}

#: 四个排序因子的权重（和为 1）。
WEIGHTS: dict[str, float] = {
    "brief": 0.35,
    "preconditions": 0.30,
    "negative": 0.20,
    "chain": 0.15,
}

#: priority = score × 状态系数 + 主线聚焦；数值越大越先看。
STATUS_FACTORS: dict[str, float] = {
    "new": 1.0,
    "probing": 1.0,
    "confirmed": 0.75,
    "blocked": 0.55,
    "falsified": 0.25,
    "superseded": 0.15,
}
FOCUS_BONUS = 4.0
#: 目标能力已在当前状态满足时的链路接近度（越过前沿 → 不鼓励重复验证）。
CHAIN_SATISFIED_PROXIMITY = 0.35
#: 不可达时链距 = 该基数 + 缺失前置数。
CHAIN_UNREACHABLE_BASE = 6

DEFAULT_RENDER_LIMIT = 4
DEFAULT_MAX_CHARS = 1600

MAX_NEGATIVE_GAPS = 6
MAX_FACT_MATCH = 6
MAX_NEGATIVE_MATCH = 4
MAX_EVENTS = 80
MAX_HYPOTHESES = 60

FACT_MATCH_MIN = 3
FACT_DECISIVE_MIN = 4
NEG_MATCH_MIN = 3
MAINLINE_BIND_MIN = 4

_LIFECYCLE_KEYS = ("status", "status_origin", "status_reason", "status_changed_at",
                   "manual_evidence", "created_at")

#: 能力 token 的中文标签（仅提示用）。
_CAP_LABELS: dict[str, str] = {
    "network": "网络可达",
    "service": "已识别服务/真实入口",
    "credential": "可用凭据",
    "session": "有效会话/登录态",
    "auth": "已认证身份",
    "business_access": "可访问业务对象",
    "impact": "可验证影响",
    "pivot": "内网跳板",
    "internal_network": "内网可达",
    "internal_service": "内网服务",
}

#: 假设类 → 判定该方向时通常需要的能力（缺的会降低"前置已满足"）。
_BASE_REQUIRED: dict[str, tuple[str, ...]] = {
    "entry_mapping": ("network",),
    "related_traversal": ("network", "service"),
    "template_ssti": ("network", "service"),
    "source_oracle": ("network", "service"),
    "auth_register": ("network", "service"),
    "auth_invite": ("network", "service"),
    "auth_onboarding": ("network", "service"),
    "placeholder_guard": (),
    "impact_close": (),
}
_AUTH_CLASSES = {"auth_register", "auth_invite", "auth_onboarding"}
_NO_SESSION_INFER = _AUTH_CLASSES | {"entry_mapping", "placeholder_guard", "impact_close"}

#: 假设类 → 该假设被证实/推进时对应的能力（用于攻击链距离）。
_TARGET_BY_CLASS: dict[str, str] = {
    "entry_mapping": "service",
    "auth_register": "session",
    "auth_invite": "session",
    "auth_onboarding": "session",
    "related_traversal": "business_access",
    "template_ssti": "impact",
    "source_oracle": "impact",
    "placeholder_guard": "",
    "impact_close": "impact",
}

#: 题面/事实摘要里的类别关键词（匹配时优先命中；保持通用）。
_CLASS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "entry_mapping": ("entry", "gateway", "prefix", "vhost", "入口", "网关", "前缀",
                      "假接口", "路由"),
    "related_traversal": ("related", "graph", "traversal", "idor", "关联", "关系图",
                          "遍历", "越权"),
    "template_ssti": ("ssti", "template", "theme", "render", "模板", "主题", "渲染"),
    "source_oracle": ("source", "oracle", "audit", "源码", "审计", "不回显", "盲打",
                      "回显"),
    "auth_invite": ("invite", "邀请"),
    "auth_register": ("register", "login", "signin", "auth", "session", "注册", "登录",
                      "认证", "会话"),
    "auth_onboarding": ("register", "login", "invite", "注册", "登录", "邀请"),
    "placeholder_guard": ("placeholder", "decoy", "fake flag", "假 flag", "假flag",
                          "占位", "诱导"),
}

#: 更强、更"机理专属"的类关键词：closed 负证据只有在方向/结论里出现这些词时
#: 才自动 falsified（防止 "related-ssrf 未触发 SSRF" 因为 shared "related" 把
#: "关联查询 → 关系图遍历/IDOR" 假设整条否证）。缺省时退回假设自身 keywords。
_STRONG_KEYWORDS: dict[str, tuple[str, ...]] = {
    "template_ssti": ("ssti", "模板", "主题", "渲染", "template", "theme", "render"),
    "related_traversal": ("关联", "关系图", "关系遍历", "遍历", "idor", "traversal"),
    "entry_mapping": ("入口", "网关", "前缀", "假接口", "gateway", "prefix"),
    "source_oracle": ("源码", "source", "oracle", "不回显", "盲打", "audit"),
    "auth_invite": ("邀请", "invite"),
    "auth_register": ("登录", "注册", "认证", "login", "register", "signin"),
    "auth_onboarding": ("登录", "注册", "邀请", "认证", "login", "register", "invite"),
    "placeholder_guard": ("占位", "假 flag", "假flag", "placeholder", "decoy"),
}

#: 类别兜底否证条件（没有主线预期证据/判据时用）。
_FAIL_BY_CLASS: dict[str, str] = {
    "entry_mapping": "所有候选前缀/入口都不触达后端（响应与网关/假接口无差异）→ 否证本假设",
    "related_traversal": "已沿已知节点展开全部 related 边仍无新对象，且源码/schema 证明不是图查询 → 否证",
    "template_ssti": "同一可控字段在真正被消费的渲染响应中未被求值（仅回显/转义/无差异）→ 否证",
    "source_oracle": "源码中找不到 输入→sink→可观测差异 路径，或 oracle 正反例无法稳定区分 → 否证",
    "auth_invite": "邀请/注册/登录流程走通后仍拿不到有效会话，或受保护接口始终 401/403 → 否证",
    "auth_register": "注册/登录流程走通后仍拿不到有效会话，或受保护接口始终 401/403 → 否证",
    "auth_onboarding": "注册/登录流程走通后仍拿不到有效会话，或受保护接口始终 401/403 → 否证",
    "placeholder_guard": "候选被 detect_placeholder_flag 判为真实值（非占位/诱导）→ 解除占位标记",
    "impact_close": "目标判据仍缺关键证据 → 继续补证（不是否证，只是未收口）",
    "negative_gap": "该未覆盖假设仍被同一负结果覆盖（没有产生与现有负证据不同的观察）→ 否证",
}

#: 从自由文本推断假设类（顺序：先具体后宽泛）。
_INFER_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("template_ssti", ("ssti", "模板", "主题渲染", "template", "theme")),
    ("related_traversal", ("关联查询", "关系图", "关系遍历", "related", "idor",
                           "graph traversal", "越权读取")),
    ("entry_mapping", ("入口", "网关", "前缀", "假接口", "gateway", "prefix", "vhost")),
    ("source_oracle", ("源码", "source", "oracle", "不回显", "盲打")),
    ("auth_invite", ("邀请", "invite")),
    ("auth_register", ("注册", "登录", "login", "register", "signin", "认证")),
    ("placeholder_guard", ("占位", "假 flag", "假flag", "placeholder", "decoy")),
)

#: 事实陈述的极性标记（支持/反驳/混合=neutral；只用于自动状态与排序提示，不是硬门禁）。
_POS_RE = re.compile(
    r"已确认|(?:已)?确认(?!不|未|没)|证实|已验证|已复现|复现成功|"
    r"(?<![未不没])成功|读取到(?:敏感|目标|flag|数据)?|拿到(?:目标物|flag|会话|凭据)?|"
    r"已生效|(?<![未不没])生效|(?<![未不没])存在(?:漏洞|注入|越权|ssti|ssrf|xss|rce)|命中|可复现|"
    r"confirmed|verified|reproduced|succeeded|successfully|bypass(?:ed)?|works|exploited",
    re.I,
)
_NEG_RE = re.compile(
    r"未发现|没有发现|未找到|找不到|不存在|不成立|不生效|未生效|失败|无效|"
    r"被拒绝|被拦截|不可达|无法(?:访问|读取|获取|登录|注册|绕过|触发|执行|复现|连接)|"
    r"无差异|未命中|已排除|证伪|否证|不支持|未复现|不可复现|"
    r"failed|failure|no\s+(?:evidence|difference|effect|route)|not\s+found|"
    r"not\s+work|does\s+not\s+work|doesn'?t\s+work|denied|blocked|unreachable|"
    r"invalid|refuted|falsified",
    re.I,
)

#: 通用停用词（中英），避免"返回/请求/结果"这类词把任意事实匹配到任意假设。
_STOP_TOKENS = {
    "the", "and", "for", "with", "from", "that", "this", "are", "was", "were", "has",
    "have", "not", "can", "will", "into", "over", "under", "about", "after", "before",
    "then", "than", "when", "where", "which", "while", "should", "could", "would",
    "does", "did", "its", "you", "your", "our", "their", "them", "they", "use",
    "used", "using", "via", "all", "any", "one", "two", "new", "old", "out", "off",
    "only", "also", "more", "most", "such", "some", "each", "other", "http", "https",
    "www", "com", "org", "net", "html", "true", "false", "null", "none", "request",
    "response", "status", "code", "text", "test", "check", "body", "data", "result",
    "我们", "可以", "需要", "进行", "使用", "如果", "然后", "这个", "一个", "用于",
    "通过", "以及", "或者", "但是", "因为", "所以", "已经", "没有", "不能", "不是",
    "就是", "还是", "可能", "目前", "默认", "直接", "相关", "内容", "请求", "响应",
    "返回", "结果", "目标", "任务", "题目", "题面", "假设", "验证", "测试", "确认",
    "访问", "系统", "支持", "提供", "存在", "成功", "失败",
}

_RESERVED_ROLES = {"guard", "discipline"}


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _now_iso(now: Any = None) -> str:
    if isinstance(now, str) and now.strip():
        return now.strip()
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _oneline(value: Any) -> str:
    return " ".join(str(value or "").split())


def _clip_plain(value: Any, limit: int) -> str:
    """单行截断（不追加省略标记，字段用）。"""
    s = _oneline(value)
    try:
        n = int(limit)
    except (TypeError, ValueError):
        return s
    if n <= 0:
        return ""
    if len(s) <= n:
        return s
    return s[: max(0, n - 1)].rstrip() + "…"


def _hard_clip(text: Any, limit: int) -> str:
    """有界渲染：超长时末尾补 ``…``，保证 ``len <= limit``。"""
    s = str(text or "")
    try:
        n = int(limit)
    except (TypeError, ValueError):
        return s
    if n <= 0:
        return ""
    if len(s) <= n:
        return s
    if n == 1:
        return "…"
    return s[: n - 1].rstrip() + "…"


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out:                       # NaN
        return default
    return out


def _clamp01(value: Any, default: float = 0.0) -> float:
    return max(0.0, min(1.0, _as_float(value, default)))


def _scope_text(scope: Any) -> str:
    if isinstance(scope, (list, tuple)):
        return " ".join(str(x) for x in scope if str(x).strip())
    if isinstance(scope, str):
        s = scope.strip()
        if s.startswith("["):
            with contextlib.suppress(Exception):
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return " ".join(str(x) for x in parsed)
        return s
    return str(scope or "")


# --------------------------------------------------------------------------- #
# 持久化
# --------------------------------------------------------------------------- #
def setting_key(task_id: str) -> str:
    """本模块在 store settings 里的键（若 state_keys 已登记则走单一来源）。"""
    with contextlib.suppress(Exception):
        from qsight.core import state_keys as _sk

        if "hypothesis_engine" in getattr(_sk, "TASK_KEYS", {}):
            return _sk.task_key("hypothesis_engine", task_id)
    return f"{SETTING_KEY_PREFIX}.{str(task_id or '')}"


def _empty_doc(task_id: str = "") -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "revision": 0,
        "updated_at": "",
        "generated_at": "",
        "brief": {"detected": False, "families": [], "ok": False},
        "capabilities": [],
        "world_evidence": [],
        "chain": None,
        "mainline": None,
        "negative": {"groups": 0, "closed": 0, "partial": 0, "narrow": 0},
        "hypotheses": [],
        "order": [],
        "status_counts": {s: 0 for s in STATUSES},
        "next_action": None,
        "events": [],
    }


async def load(store: Any, task_id: str) -> dict[str, Any]:
    """读取任务假设账本；缺失/损坏/旧形态都降级为空账本，不抛异常。"""
    tid = str(task_id or "")
    raw: Any = None
    with contextlib.suppress(Exception):
        raw = await store.get_setting(setting_key(tid), None)
    data: Any = raw
    for _ in range(4):
        if isinstance(data, str) and data.strip():
            with contextlib.suppress(Exception):
                data = json.loads(data)
                continue
            data = None
        break
    if isinstance(data, Mapping) and isinstance(data.get("hypotheses"), list):
        doc = dict(data)
        doc["schema"] = SCHEMA_VERSION
        doc["task_id"] = str(data.get("task_id") or tid)
        doc["hypotheses"] = [dict(h) for h in data["hypotheses"]
                             if isinstance(h, Mapping) and h.get("id")]
        doc.setdefault("order", [h["id"] for h in doc["hypotheses"]])
        doc.setdefault("events", [])
        doc.setdefault("revision", 0)
        doc.setdefault("status_counts", {s: 0 for s in STATUSES})
        return doc
    return _empty_doc(tid)


#: 与 ``load`` 等价的显式命名（供调用方按习惯选择）。
load_state = load


async def _save_doc(store: Any, task_id: str, doc: dict[str, Any], *, now: Any = None) -> None:
    doc["schema"] = SCHEMA_VERSION
    doc["task_id"] = str(task_id or "")
    doc["updated_at"] = _now_iso(now)
    await store.set_setting(setting_key(task_id), doc)


async def save(store: Any, task_id: str, doc: Mapping[str, Any]) -> None:
    """把一份完整账本写回（调用方通常用 ``sync`` / ``set_status`` 即可）。"""
    await _save_doc(store, task_id, copy.deepcopy(dict(doc or {})))


# --------------------------------------------------------------------------- #
# 文本匹配工具（通用，无题型/目标硬编码）
# --------------------------------------------------------------------------- #
def _token_list(text: Any) -> list[str]:
    """保序去重的内容 token：英文词（len>=3）+ 中文 2/3-gram + 少量短技术词。"""
    low = str(text or "").lower()
    out: list[str] = []
    seen: set[str] = set()

    def add(tok: str) -> None:
        if tok and tok not in _STOP_TOKENS and tok not in seen:
            seen.add(tok)
            out.append(tok)

    for w in re.findall(r"[a-z][a-z0-9_\-]{2,}", low):
        add(w)
    for short in ("id", "url", "api", "rce", "xss", "ssrf", "ssti", "csrf", "jwt", "uid",
                  "sid", "sql", "lfi", "rfi", "xxe"):
        if re.search(rf"(?<![a-z0-9]){re.escape(short)}(?![a-z0-9])", low):
            add(short)
    for seg in re.findall(r"[\u4e00-\u9fff]{2,}", low):
        for i in range(len(seg) - 1):
            add(seg[i:i + 2])
        for i in range(len(seg) - 2):
            add(seg[i:i + 3])
    return out


def _tokens(text: Any) -> set[str]:
    return set(_token_list(text))


def _norm_claim(value: Any) -> str:
    s = str(value or "").lower()
    return re.sub(r"[\s，,。；;、.!！?？:：/\\_\-|]+", "", s)


def _stable_id(cls: Any, claim: Any) -> str:
    raw = f"{str(cls or '').strip().lower()}|{_norm_claim(claim)}".encode("utf-8", "ignore")
    return "H-" + hashlib.sha1(raw).hexdigest()[:8]


def _infer_keywords(text: Any, limit: int = 14) -> list[str]:
    return _token_list(text)[: max(1, int(limit))]


def _class_keywords(cls: Any) -> list[str]:
    return list(_CLASS_KEYWORDS.get(str(cls or ""), ()))


def _keywords_for(cls: Any, claim: Any, title: Any = "") -> list[str]:
    kws = _class_keywords(cls)
    if kws:
        return kws
    return _infer_keywords(f"{claim} {title}")


def _infer_class(text: Any) -> str:
    low = str(text or "").lower()
    for cls, marks in _INFER_RULES:
        if any(str(m).lower() in low for m in marks):
            return cls
    return ""


def _infer_target(text: Any) -> str:
    low = str(text or "").lower()
    if re.search(r"登录|注册|会话|邀请|session|login|register|signin|invite|auth", low):
        return "session"
    if re.search(r"入口|网关|前缀|entry|gateway|prefix|vhost", low):
        return "service"
    if re.search(r"关联|关系图|越权|idor|related|graph", low):
        return "business_access"
    return "impact"


def _target_capability(cls: Any, text: Any) -> str:
    c = str(cls or "")
    if c in _TARGET_BY_CLASS:
        return _TARGET_BY_CLASS[c]
    if c.startswith("capability_"):
        return ""
    return _infer_target(text)


def _relevance(h: Mapping[str, Any], text: Any) -> int:
    """假设 ↔ 自由文本的通用相关度（0..10）。

    类关键词命中（每命中 1 个 +2，最多 3 个）+ 主张 token 重叠（最多 +4）。
    阈值：>=3 记为该假设的相关证据；>=4 且带极性才算"决定性"事实。
    """
    text_l = str(text or "").lower()
    if not text_l:
        return 0
    kws = h.get("keywords")
    if not isinstance(kws, (list, tuple)):
        kws = _class_keywords(h.get("class"))
    kw_hits = sum(1 for kw in kws if kw and str(kw).lower() in text_l)
    claim = f"{h.get('hypothesis') or h.get('claim') or ''} {h.get('title') or ''}"
    overlap = len(_tokens(claim) & _tokens(text_l))
    return 2 * min(3, kw_hits) + min(4, overlap)


def _is_same_claim(h: Mapping[str, Any], entry: Any) -> bool:
    """判断某条负证据的"显式未覆盖假设"是否就是这条假设（而非只是同方向）。"""
    a = _norm_claim(h.get("hypothesis") or h.get("claim") or "")
    b = _norm_claim(entry)
    if not a or not b:
        return False
    if a == b:
        return True
    if len(b) >= 8 and b in a:
        return True
    if len(a) >= 8 and a in b:
        return True
    ta, tb = _tokens(h.get("hypothesis") or h.get("claim")), _tokens(entry)
    if not ta or not tb:
        return False
    inter = len(ta & tb)
    return inter >= 3 and inter / max(1, min(len(ta), len(tb))) >= 0.6


def _polarity(text: Any) -> str:
    """事实陈述的极性：supports / refutes / neutral（混合也按 neutral，避免过度自动判定）。"""
    t = str(text or "")
    pos = bool(_POS_RE.search(t))
    neg = bool(_NEG_RE.search(t))
    if pos and not neg:
        return "supports"
    if neg and not pos:
        return "refutes"
    return "neutral"


# --------------------------------------------------------------------------- #
# 世界状态 / 能力 / 前置 / 链距
# --------------------------------------------------------------------------- #
def _snapshot_values(snapshot: Any, key: str) -> list[dict[str, Any]]:
    if not isinstance(snapshot, Mapping):
        return []
    block = snapshot.get(key)
    if not isinstance(block, Mapping):
        return []
    return [dict(v) for v in block.values() if isinstance(v, Mapping)]


def _world_tokens(snapshot: Any) -> tuple[set[str], list[str]]:
    """从 world_state 快照提取**有效**能力 token 与一行式证据摘要（stale 项不计）。"""
    tokens: set[str] = set()
    evidence: list[str] = []
    services = _snapshot_values(snapshot, "services")
    routes = _snapshot_values(snapshot, "routes")
    credentials = _snapshot_values(snapshot, "credentials")
    sessions = _snapshot_values(snapshot, "sessions")

    live_services = [v for v in services if not v.get("stale")]
    live_routes = [v for v in routes if not v.get("stale")]
    live_credentials = [v for v in credentials
                        if not v.get("stale")
                        and str(v.get("status") or "").lower()
                        not in ("invalid", "expired", "revoked", "stale")]
    live_sessions = [v for v in sessions
                     if not v.get("stale")
                     and str(v.get("status") or "").lower() in ("", "open", "active", "valid")]
    if live_services or live_routes:
        tokens.update(("network", "service"))
    if live_credentials:
        tokens.add("credential")
    if live_sessions:
        tokens.add("session")
    if live_services:
        evidence.append(f"services={len(live_services)}")
    if live_routes:
        evidence.append(f"routes={len(live_routes)}")
    if live_credentials:
        evidence.append(f"valid_credentials={len(live_credentials)}")
    if live_sessions:
        evidence.append(f"open_sessions={len(live_sessions)}")
    stale = sum(1 for coll in (services, routes, credentials, sessions) for v in coll
                if v.get("stale"))
    if stale:
        evidence.append(f"stale={stale}")
    return tokens, evidence


def _required_capabilities(cls: Any, text: Any) -> list[str]:
    """该假设成立/可测所需的通用能力 token（按类别基线 + 文本线索）。"""
    c = str(cls or "")
    if c == "placeholder_guard":
        return []
    req = list(_BASE_REQUIRED.get(c, ("network", "service")))
    if c in _NO_SESSION_INFER:
        return req
    low = str(text or "").lower()
    if "session" not in req and re.search(
            r"登录|注册|会话|登录态|cookie|session|studio|后台|控制台|invite|邀请|认证", low):
        req.append("session")
    if "credential" not in req and re.search(
            r"凭据|账密|账号密码|密码|password|credential|token", low):
        req.append("credential")
    return req


def _build_preconditions(
    tokens: Iterable[str],
    *,
    capabilities: set[str],
    world_tokens: set[str],
) -> tuple[list[dict[str, Any]], float]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for tok in tokens or ():
        t = str(tok or "").strip().lower()
        if not t or t in seen:
            continue
        seen.add(t)
        met = t in capabilities
        if t in world_tokens and met:
            src = "world_state"
        elif met:
            src = "facts/attack_chain"
        else:
            src = ""
        items.append({
            "token": t,
            "kind": "capability",
            "text": _CAP_LABELS.get(t, t),
            "met": bool(met),
            "evidence": src,
        })
    if not items:
        return [], 1.0
    met_n = sum(1 for i in items if i["met"])
    return items, round(met_n / len(items), 3)


def _chain_profile(target: Any, capabilities: Iterable[str]) -> dict[str, Any]:
    """目标能力沿 attack_chain 的最短距离（步数）与接近度（1/(1+d)）。"""
    t = str(target or "").strip().lower()
    caps = {str(x) for x in (capabilities or ()) if str(x).strip()}
    if not t:
        return {"target": "", "distance": 0, "proximity": 0.5, "achieved": True,
                "steps": [], "missing": [], "truncated": False}
    try:
        from qsight.core import attack_chain as _ac

        plan = _ac.plan_chain(t, caps)
    except Exception:
        d = CHAIN_UNREACHABLE_BASE + 1
        return {"target": t, "distance": d, "proximity": round(1.0 / (1.0 + d), 3),
                "achieved": False, "steps": [], "missing": [], "truncated": False}
    steps = [str(n.id) for n in plan.steps]
    if plan.achieved:
        d = len(steps)
        prox = CHAIN_SATISFIED_PROXIMITY if d == 0 else round(1.0 / (1.0 + d), 3)
        return {"target": t, "distance": d, "proximity": prox, "achieved": True,
                "steps": steps, "missing": [], "truncated": bool(plan.truncated)}
    missing = [str(m) for m in plan.missing]
    d = CHAIN_UNREACHABLE_BASE + len(missing)
    return {"target": t, "distance": d, "proximity": round(1.0 / (1.0 + d), 3),
            "achieved": False, "steps": steps, "missing": missing,
            "truncated": bool(plan.truncated)}


def _brief_clarity(bh: Mapping[str, Any]) -> float:
    """题面线索的清晰度（0..1）：brief 优先级为主 + 证据/判据/动作完整度。"""
    prio = max(0.0, min(100.0, _as_float(bh.get("priority"), 50.0))) / 100.0
    ev = min(1.0, len(bh.get("evidence") or []) / 2.0)
    crit = 1.0 if str(bh.get("criterion") or "").strip() else 0.0
    acts = min(1.0, len(bh.get("actions") or []) / 3.0)
    return round(min(1.0, 0.75 * prio + 0.15 * ev + 0.06 * crit + 0.04 * acts), 3)


# --------------------------------------------------------------------------- #
# 来源收集
# --------------------------------------------------------------------------- #
def _facts_from_rows(rows: Iterable[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows or ():
        try:
            d = dict(row)
        except Exception:
            continue
        state = str(d.get("state") or "open")
        summary = str(d.get("summary") or "")
        detail = str(d.get("detail") or "")
        out.append({
            "id": int(d.get("id") or 0),
            "summary": summary,
            "detail": detail,
            "text": f"{summary}\n{detail}"[:6000],
            "state": state,
            "active": state in ("open", ""),
            "created_at": str(d.get("created_at") or ""),
        })
    return out


def _verified_findings(rows: Iterable[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows or ():
        try:
            d = dict(row) if not isinstance(row, Mapping) else dict(row)
        except Exception:
            continue
        verified = str(d.get("verify_state") or "").strip().lower() == "verified"
        impacted = str(d.get("impact_state") or "").strip().lower() == "impact-proven"
        if verified or impacted:
            out.append(d)
    return out


async def _collect_context(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    goal: Any = "",
    scope: Any = "",
    chain_goal: Any = "impact",
    fact_limit: int = 200,
) -> dict[str, Any]:
    from qsight.core import attack_chain as _ac
    from qsight.core import brief_hypotheses as _bh

    tid = str(task_id or "")
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        got = await store.get_task(tid)
        if got:
            task = dict(got)

    title = str(task.get("title") or "")
    task_goal = str(task.get("goal") or task.get("objective") or "")
    task_scope = _scope_text(task.get("scope"))
    use_goal = str(goal or task_goal)
    use_scope = str(scope or task_scope)
    brief_text = (str(brief) if brief is not None
                  else "\n".join(x for x in (title, use_goal, use_scope) if x))[:12000]

    brief_info: dict[str, Any] = {
        "ok": False, "detected": False, "families": [], "hypotheses": [], "guards": [],
        "text": brief_text,
    }
    try:
        res = _bh.analyze_brief(brief_text) if brief_text.strip() else {}
        if isinstance(res, Mapping):
            brief_info.update({
                "ok": True,
                "detected": bool(res.get("detected")),
                "families": list(res.get("families") or []),
                "hypotheses": [dict(h) for h in (res.get("hypotheses") or [])
                               if isinstance(h, Mapping)],
                "guards": [dict(h) for h in (res.get("guards") or [])
                           if isinstance(h, Mapping)],
            })
        else:
            brief_info["ok"] = True
    except Exception:
        pass

    facts: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, summary, detail, state, payload, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT ?",
            (tid, max(1, int(fact_limit))),
        )
        facts = _facts_from_rows(rows or [])

    findings: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        if hasattr(store, "list_findings"):
            findings = _verified_findings(await store.list_findings(tid, limit=80) or [])

    snapshot: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import world_state as _ws

        snap = await _ws.snapshot(store, tid)
        if isinstance(snap, Mapping):
            snapshot = dict(snap)

    world_tokens, world_evidence = _world_tokens(snapshot)

    # 能力状态：只从 active 事实 + 已验证发现 + 有效世界状态推断（stale 事实不再支撑能力）。
    capabilities: set[str] = set(world_tokens)
    active_facts = [f for f in facts if f.get("active")]
    active_objs = [{"summary": f["summary"], "detail": f["detail"]} for f in active_facts]
    live_creds = [v for v in _snapshot_values(snapshot, "credentials")
                  if not v.get("stale")
                  and str(v.get("status") or "").lower()
                  not in ("invalid", "expired", "revoked", "stale")]
    live_sessions = [v for v in _snapshot_values(snapshot, "sessions")
                     if not v.get("stale")
                     and str(v.get("status") or "").lower() in ("", "open", "active", "valid")]
    with contextlib.suppress(Exception):
        capabilities |= set(_ac.infer_state(
            facts=active_objs, findings=findings, credentials=live_creds,
            sessions=live_sessions, task=task or None))

    negatives: list[dict[str, Any]] = []
    negatives_loaded = False
    with contextlib.suppress(Exception):
        from qsight.core import negative_evidence as _ne

        groups = await _ne.direction_closures(store, tid)
        negatives = [dict(g) for g in (groups or []) if isinstance(g, Mapping)]
        negatives_loaded = True

    mainline: dict[str, Any] | None = None
    mainline_next: dict[str, Any] | None = None
    with contextlib.suppress(Exception):
        from qsight.core import exploit_builder as _eb

        ml = await _eb.get_mainline(store, tid)
        if isinstance(ml, Mapping):
            mainline = dict(ml)
            with contextlib.suppress(Exception):
                nxt = await _eb.next_action(store, tid)
                if isinstance(nxt, Mapping):
                    mainline_next = dict(nxt)

    chain: dict[str, Any] | None = None
    with contextlib.suppress(Exception):
        plan = _ac.plan_chain(chain_goal, set(capabilities))
        chain = plan.to_dict()
        chain["goal"] = str(chain_goal or "impact")

    return {
        "task": task,
        "brief": brief_info,
        "brief_text": brief_text,
        "brief_ok": bool(brief_info.get("ok")),
        "facts": facts,
        "findings": findings,
        "snapshot": snapshot,
        "world_tokens": sorted(world_tokens),
        "world_evidence": world_evidence,
        "capabilities": sorted(capabilities),
        "negatives": negatives,
        "negatives_loaded": negatives_loaded,
        "mainline": mainline,
        "mainline_next": mainline_next,
        "chain": chain,
        "chain_goal": str(chain_goal or "impact"),
    }


async def collect_context(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    goal: Any = "",
    scope: Any = "",
    chain_goal: Any = "impact",
    fact_limit: int = 200,
) -> dict[str, Any]:
    """读取并汇总所有来源（只读；供 ``build_candidates`` / 测试 / 调试使用）。"""
    return await _collect_context(store, task_id, brief=brief, goal=goal, scope=scope,
                                  chain_goal=chain_goal, fact_limit=fact_limit)


# --------------------------------------------------------------------------- #
# 候选假设生成
# --------------------------------------------------------------------------- #
def _base_candidate(
    *,
    cls: Any,
    claim: Any,
    title: Any,
    source: str,
    brief_clarity: float,
    role: str = "attack",
    minimal_test: Any = "",
    fail_criterion: Any = "",
    success_criterion: Any = "",
    tags: Sequence[Any] | None = None,
    sources: Sequence[str] | None = None,
) -> dict[str, Any]:
    c = str(cls or "generic")
    text = _oneline(claim)
    return {
        "id": _stable_id(c, text),
        "class": c,
        "family": c,
        "tactic": c,
        "title": _clip_plain(title or text, 160),
        "hypothesis": text,
        "summary": text,
        "role": "guard" if str(role).lower() in _RESERVED_ROLES else "attack",
        "source": str(source or "custom"),
        "sources": list(sources or [source or "custom"]),
        "brief_clarity": round(_clamp01(brief_clarity), 3),
        "keywords": _keywords_for(c, text, title or ""),
        "preconditions": [],
        "preconditions_met": 0.0,
        "minimal_test": _clip_plain(minimal_test, 240),
        "fail_criterion": _clip_plain(fail_criterion or _fail_criterion(c, "", ""), 240),
        "success_criterion": _clip_plain(success_criterion, 200),
        "negative_coverage": 0.0,
        "chain": None,
        "chain_target": None,
        "chain_distance": 0,
        "chain_proximity": 0.0,
        "mainline_bound": False,
        "mainline_id": "",
        "tags": [str(t) for t in (tags or []) if str(t).strip()][:12],
        "evidence": {
            "brief": None,
            "facts": {"supports": [], "refutes": [], "neutral": [], "items": []},
            "negative": [],
            "mainline": None,
        },
        "status": "new",
        "status_origin": "auto",
        "status_reason": "",
        "status_changed_at": "",
        "manual_evidence": [],
        "created_at": "",
        "updated_at": "",
        "score": 0.0,
        "priority": 0,
        "rank": 0,
        "score_components": {},
    }


def _fail_criterion(cls: Any, criterion: Any = "", expected: Any = "") -> str:
    exp = _oneline(expected)
    if exp:
        return _clip_plain(
            f"若最小验证后仍看不到预期证据「{exp}」，或结果不可复现 → 否证", 240)
    tmpl = _FAIL_BY_CLASS.get(str(cls or ""))
    if tmpl:
        return tmpl
    crit = _oneline(criterion)
    if crit:
        return _clip_plain(f"最小验证后仍无法满足判据「{crit}」或出现相反证据 → 否证", 240)
    return "最小验证得不到与假设一致的可复现证据（或出现相反证据）→ 否证"


def _minimal_from_brief(bh: Mapping[str, Any]) -> str:
    for act in bh.get("actions") or ():
        if isinstance(act, Mapping):
            s = act.get("short") or act.get("summary") or act.get("action") or ""
        else:
            s = act
        s = _oneline(s)
        if s:
            return _clip_plain(s, 240)
    fallback = (bh.get("criterion") or bh.get("summary") or bh.get("title")
                or "用一条最小请求验证假设")
    return _clip_plain(fallback, 240)


def _mainline_text(ml: Any) -> str:
    if not isinstance(ml, Mapping):
        return ""
    for key in ("current_hypothesis", "hypothesis", "goal"):
        val = ml.get(key)
        if str(val or "").strip():
            return str(val).strip()
    return ""


def _mainline_step(ml: Any) -> dict[str, Any]:
    if not isinstance(ml, Mapping):
        return {}
    steps = [dict(s) for s in (ml.get("steps") or []) if isinstance(s, Mapping)]
    if not steps:
        return {}
    if str(ml.get("status") or "") == "blocked":
        bid = str(ml.get("blocked_step_id") or "")
        for s in steps:
            if str(s.get("id") or "") == bid:
                return s
    for s in steps:
        if str(s.get("status") or "") == "active":
            return s
    for s in steps:
        if str(s.get("status") or "") == "pending":
            return s
    return {}


def _mainline_fail(ml: Any, step: Mapping[str, Any], cls: Any) -> str:
    exp = _oneline((step or {}).get("expected_evidence") or "")
    if exp:
        return _clip_plain(
            f"若最小验证后仍看不到预期证据「{exp}」，或结果不可复现 → 否证", 240)
    return _fail_criterion(cls, "", "")


def _mainline_matches(candidates: Sequence[Mapping[str, Any]], ml: Mapping[str, Any]
                      ) -> list[dict[str, Any]]:
    ml_text = _mainline_text(ml)
    if not ml_text:
        return []
    best_score = 0
    best: list[dict[str, Any]] = []
    for c in candidates:
        if c.get("role") == "guard":
            continue
        s = _relevance(c, ml_text)
        if s > best_score:
            best_score, best = s, [dict(c)]
        elif s == best_score and s > 0:
            best.append(dict(c))
    if best_score < MAINLINE_BIND_MIN:
        return []
    inferred = _infer_class(ml_text)
    best.sort(key=lambda c: (1 if c.get("class") == inferred else 0,
                             _as_float(c.get("brief_clarity"), 0.0)), reverse=True)
    return best


def _bind_mainline(candidates: list[dict[str, Any]], ml: Any) -> None:
    """把主线当前假设绑定到题面假设；没有对应项时生成一条主线假设。"""
    if not isinstance(ml, Mapping):
        return
    ml_text = _mainline_text(ml)
    if not ml_text:
        return
    status = str(ml.get("status") or "")
    step = _mainline_step(ml)
    matched = _mainline_matches(candidates, ml)
    target: dict[str, Any] | None = None
    if matched:
        mid = matched[0].get("id")
        target = next((c for c in candidates if c.get("id") == mid), None)
    if target is not None:
        target["mainline_bound"] = True
        target["mainline_id"] = str(ml.get("id") or "")
        if "mainline" not in target["sources"]:
            target["sources"].append("mainline")
        if status in ("active", "blocked") and step:
            action = _oneline(step.get("action") or "")
            if action:
                target["minimal_test"] = _clip_plain(action, 240)
                target["fail_criterion"] = _mainline_fail(ml, step, target.get("class"))
                exp = _oneline(step.get("expected_evidence") or "")
                if exp:
                    target["success_criterion"] = _clip_plain(exp, 200)
            target["precondition_text"] = " ".join(x for x in (
                target.get("precondition_text") or "",
                _oneline(step.get("precondition") or ""),
            ) if x)
            target["mainline_step_id"] = str(step.get("id") or "")
        return

    cls = _infer_class(ml_text) or "mainline"
    action = _oneline(step.get("action") or "")
    minimal = (_clip_plain(action, 240) if action
               else _clip_plain(_oneline((ml.get("goal") or ml_text))[:200], 240))
    fail = _mainline_fail(ml, step, cls)
    clarity = 0.55 + (0.05 if (ml.get("steps") or []) else 0.0) + (
        0.05 if (ml.get("evidence") or []) else 0.0)
    cand = _base_candidate(
        cls=cls, claim=ml_text, title=f"主线假设：{cls}", source="mainline",
        brief_clarity=min(0.7, clarity), minimal_test=minimal, fail_criterion=fail,
        success_criterion=_oneline(step.get("expected_evidence") or ""),
        tags=["mainline"],
    )
    cand["mainline_bound"] = True
    cand["mainline_id"] = str(ml.get("id") or "")
    cand["sources"] = ["mainline"]
    cand["precondition_text"] = _oneline(step.get("precondition") or "")
    cand["mainline_step_id"] = str(step.get("id") or "")
    candidates.append(cand)


def _negative_text(group: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in ("direction", "direction_key", "conclusion"):
        val = group.get(key)
        if val:
            parts.append(str(val))
    for key in ("conclusions", "hypotheses", "endpoints", "params"):
        vals = group.get(key)
        if isinstance(vals, (list, tuple)):
            parts.extend(str(v) for v in vals)
        elif vals:
            parts.append(str(vals))
    return " ".join(parts)[:4000]


def _strong_negative_match(h: Mapping[str, Any], group_text: Any) -> bool:
    """closed 负证据是否明确指向该假设的机理（而不只是共享泛词）。"""
    low = str(group_text or "").lower()
    if not low:
        return False
    kws = _STRONG_KEYWORDS.get(str(h.get("class") or ""))
    if not kws:
        kws = tuple(str(k) for k in (h.get("keywords") or ()) if str(k).strip())
    return any(str(kw).lower() in low for kw in kws if str(kw).strip())


def _add_negative_gaps(candidates: list[dict[str, Any]], existing: Sequence[Mapping[str, Any]],
                       ctx: Mapping[str, Any]) -> None:
    groups = [g for g in (ctx.get("negatives") or []) if isinstance(g, Mapping)]
    if not groups:
        return
    # 已有 gap 假设也按 id 重新生成（保持幂等/证据刷新）；只是"新增"数量受 MAX_NEGATIVE_GAPS 限制。
    existing_ids = {str(e.get("id") or "") for e in existing if isinstance(e, Mapping)}
    known: list[Mapping[str, Any]] = list(candidates)
    added = 0
    for g in groups:
        direction = _oneline(g.get("direction") or g.get("direction_key") or "")
        closure = str(g.get("closure") or "narrow")
        for raw in (g.get("hypotheses") or []):
            text = _oneline(raw)
            if not text:
                continue
            probe = {"hypothesis": text, "claim": text}
            if any(_is_same_claim(probe, k.get("hypothesis") or k.get("claim") or "") for k in known):
                continue
            cls = _infer_class(text) or "negative_gap"
            cid = _stable_id(cls, text)
            is_existing = cid in existing_ids
            if not is_existing and added >= MAX_NEGATIVE_GAPS:
                continue
            clarity = 0.42 + (0.05 if closure == "closed" else 0.0) + (
                0.03 if cls != "negative_gap" else 0.0)
            minimal = _clip_plain(f"在同方向未覆盖范围内做一次最小验证：{text}", 240)
            fail = _fail_criterion(cls, text, "")
            cand = _base_candidate(
                cls=cls, claim=text, title="负证据未覆盖假设", source="negative_gap",
                brief_clarity=min(0.55, clarity), minimal_test=minimal,
                fail_criterion=fail, tags=["negative_gap", direction],
            )
            ids: list[int] = []
            for i in (g.get("ids") or []):
                with contextlib.suppress(TypeError, ValueError):
                    ids.append(int(i))
            cand["evidence"]["negative"] = [{
                "ids": ids, "direction": _clip_plain(direction, 80),
                "closure": closure, "uncovered": True, "coverage": 0.0,
            }]
            cand["negative_group_ids"] = ids
            candidates.append(cand)
            known.append(cand)
            if not is_existing:
                added += 1


def _add_chain_fallback(candidates: list[dict[str, Any]], ctx: Mapping[str, Any]) -> None:
    """没有任何题面/主线/负证据假设时，用能力链的下一步兜底（不编造不存在的线索）。"""
    if candidates:
        return
    chain = ctx.get("chain")
    if not isinstance(chain, Mapping):
        return
    steps = [s for s in (chain.get("steps") or []) if isinstance(s, Mapping)]
    if steps:
        node = steps[0]
        title = _oneline(node.get("title") or node.get("id") or "下一步能力")
        acts = [str(a) for a in (node.get("actions") or []) if str(a).strip()]
        act = _oneline(acts[0]) if acts else title
        claim = _clip_plain(f"沿能力链先取得「{title}」：{act}", 260)
        cand = _base_candidate(
            cls=f"capability_{node.get('kind') or 'step'}", claim=claim,
            title=f"能力链下一步：{title}", source="attack_chain", brief_clarity=0.35,
            minimal_test=_clip_plain(act or title, 240),
            fail_criterion=f"最小验证后仍无法取得能力「{title}」→ 否证本步（换前置或换路径）",
            tags=["attack_chain", "capability"],
        )
        cand["required_tokens"] = [str(p) for p in (node.get("preconditions") or [])]
        post = [str(p) for p in (node.get("postconditions") or []) if str(p).strip()]
        cand["chain_target"] = post[0] if post else str(node.get("id") or "")
        cand["sources"] = ["attack_chain"]
        candidates.append(cand)
        return
    if chain.get("achieved"):
        cand = _base_candidate(
            cls="impact_close", claim="已有能力足以达成目标：把证据落成可复现结论并收口",
            title="收口：把已具备能力落成证据", source="attack_chain", brief_clarity=0.35,
            minimal_test="核对目标判据，把已有证据落成 finding/结论（不要重复验证已具备能力）",
            fail_criterion=_FAIL_BY_CLASS["impact_close"], tags=["attack_chain", "close"],
        )
        cand["required_tokens"] = []
        cand["chain_target"] = "impact"
        cand["sources"] = ["attack_chain"]
        candidates.append(cand)
        return
    missing = [str(m) for m in (chain.get("missing") or []) if str(m).strip()]
    if missing:
        first = missing[0]
        cand = _base_candidate(
            cls="attack_chain", claim=f"补齐能力链根前置：{'、'.join(missing[:3])}",
            title="能力链根前置缺失", source="attack_chain", brief_clarity=0.35,
            minimal_test=_clip_plain(f"先补根前置：{first}（从现有入口/证据推进）", 240),
            fail_criterion=f"仍无法满足根前置「{first}」→ 换前置/换路径，不要原样重试",
            tags=["attack_chain", "missing"],
        )
        cand["required_tokens"] = []
        cand["chain_target"] = ""
        cand["sources"] = ["attack_chain"]
        candidates.append(cand)


def _prepare_candidate(h: dict[str, Any], ctx: Mapping[str, Any]) -> None:
    """补齐前置（按当前能力/世界状态）与攻击链距离。"""
    caps = {str(x) for x in (ctx.get("capabilities") or [])}
    wt = {str(x) for x in (ctx.get("world_tokens") or [])}
    extra = str(h.get("precondition_text") or "")
    if h.get("mainline_bound"):
        extra = " ".join(x for x in (extra, _mainline_text(ctx.get("mainline"))) if x)
    pre_text = " ".join(x for x in (str(h.get("hypothesis") or ""), str(h.get("title") or ""),
                                    extra) if x)
    req = h.get("required_tokens")
    if not isinstance(req, (list, tuple)):
        req = _required_capabilities(str(h.get("class") or ""), pre_text)
    items, met_ratio = _build_preconditions(req, capabilities=caps, world_tokens=wt)
    h["preconditions"] = items
    h["preconditions_met"] = met_ratio
    target = h.get("chain_target")
    if target is None:
        target = _target_capability(str(h.get("class") or ""), pre_text)
    prof = _chain_profile(target, caps)
    h["chain_target"] = prof["target"]
    h["chain"] = prof
    h["chain_distance"] = int(prof["distance"])
    h["chain_proximity"] = float(prof["proximity"])
    if not h.get("keywords"):
        h["keywords"] = _keywords_for(str(h.get("class") or ""), str(h.get("hypothesis") or ""),
                                      str(h.get("title") or ""))


def build_candidates(
    ctx: Mapping[str, Any],
    *,
    existing: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """由汇总后的来源生成候选假设（不读写 store；可单独测试）。"""
    cands: list[dict[str, Any]] = []
    existing = existing or []

    # 1) 题面线索 → 假设
    for bh in ((ctx.get("brief") or {}).get("hypotheses") or []):
        if not isinstance(bh, Mapping):
            continue
        cls = str(bh.get("key") or bh.get("tactic") or bh.get("family") or "generic")
        claim = _oneline(bh.get("summary") or bh.get("hypothesis") or bh.get("title") or "")
        if not claim:
            continue
        title = _oneline(bh.get("title") or claim)
        role = str(bh.get("role") or "attack").lower()
        if cls == "placeholder_guard":
            role = "guard"
        criterion = _oneline(bh.get("criterion") or "")
        cand = _base_candidate(
            cls=cls, claim=claim, title=title, source="brief",
            brief_clarity=_brief_clarity(bh), role=role,
            minimal_test=_minimal_from_brief(bh),
            fail_criterion=_fail_criterion(cls, criterion, ""),
            success_criterion=criterion,
            tags=[str(t) for t in (bh.get("tags") or []) if str(t).strip()],
            sources=["brief"],
        )
        cand["family"] = str(bh.get("family") or cls)
        cand["tactic"] = str(bh.get("tactic") or "")
        cand["brief_priority"] = int(_as_float(bh.get("priority"), 50.0))
        # 题面原文也参与前置推断（如"注册登录后"→ session），不只靠摘要句。
        cand["precondition_text"] = str((ctx.get("brief") or {}).get("text") or "")[:2000]
        cand["evidence"]["brief"] = {
            "ids": [str(bh.get("id") or "")],
            "priority": cand["brief_priority"],
            "signals": [str(s)[:80] for s in (bh.get("evidence") or [])][:3],
        }
        cands.append(cand)

    # 2) Exploit 主线：绑定已有假设（聚焦）或生成主线假设
    _bind_mainline(cands, ctx.get("mainline"))

    # 3) 负证据显式未覆盖假设
    _add_negative_gaps(cands, existing, ctx)

    # 4) 能力链兜底（没有其他假设时）
    _add_chain_fallback(cands, ctx)

    # 去重（同 id 合并来源/主线绑定）+ 计算前置与链距
    uniq: dict[str, dict[str, Any]] = {}
    for cand in cands:
        cid = str(cand.get("id") or "")
        if not cid:
            continue
        if cid in uniq:
            cur = uniq[cid]
            for s in cand.get("sources") or []:
                if s not in cur["sources"]:
                    cur["sources"].append(s)
            if cand.get("mainline_bound") and not cur.get("mainline_bound"):
                cur["mainline_bound"] = True
                cur["mainline_id"] = cand.get("mainline_id") or ""
            continue
        uniq[cid] = cand
    for cand in uniq.values():
        _prepare_candidate(cand, ctx)
    return list(uniq.values())


# --------------------------------------------------------------------------- #
# 证据匹配 / 自动状态推导
# --------------------------------------------------------------------------- #
def _match_evidence(h: dict[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    active = [f for f in (ctx.get("facts") or []) if f.get("active")]
    fact_items: list[dict[str, Any]] = []
    for f in active:
        rel = _relevance(h, f.get("text") or "")
        if rel < FACT_MATCH_MIN:
            continue
        pol = _polarity(f.get("text") or "")
        fact_items.append({
            "id": int(f.get("id") or 0),
            "polarity": pol,
            "relevance": rel,
            "decisive": bool(rel >= FACT_DECISIVE_MIN and pol in ("supports", "refutes")),
        })
    fact_items.sort(key=lambda x: (-x["relevance"], -x["id"]))
    fact_items = fact_items[:MAX_FACT_MATCH]
    supports = [x["id"] for x in fact_items if x["polarity"] == "supports"]
    refutes = [x["id"] for x in fact_items if x["polarity"] == "refutes"]
    neutral = [x["id"] for x in fact_items if x["polarity"] == "neutral"]

    neg_items: list[dict[str, Any]] = []
    coverage = 0.0
    for g in (ctx.get("negatives") or []):
        if not isinstance(g, Mapping):
            continue
        unc = any(_is_same_claim(h, u) for u in (g.get("hypotheses") or []))
        gtext = _negative_text(g)
        rel = _relevance(h, gtext) if gtext else 0
        if rel < NEG_MATCH_MIN and not unc:
            continue
        closure = str(g.get("closure") or g.get("closure_level") or "narrow").lower()
        if closure not in ("narrow", "partial", "closed"):
            closure = "narrow"
        conf = _as_float(g.get("confidence"), 0.0)
        strong = _strong_negative_match(h, gtext)
        if unc:
            cov = 0.18 + (0.07 if closure == "closed" else 0.0)
        elif closure == "closed":
            # 方向/结论里没有机理专属词 → 只按"部分覆盖"降权，不自动否证（保守）
            cov = 1.0 if strong else min(0.7, 0.55 + 0.15 * conf)
        elif closure == "partial":
            cov = min(0.95, 0.55 + 0.15 * conf)
        else:
            cov = min(0.6, 0.25 + 0.15 * conf)
        decisive = bool(closure == "closed" and strong and not unc)
        ids: list[int] = []
        for i in (g.get("ids") or []):
            with contextlib.suppress(TypeError, ValueError):
                ids.append(int(i))
        neg_items.append({
            "ids": ids,
            "direction": _clip_plain(g.get("direction") or g.get("direction_key") or "", 80),
            "closure": closure,
            "uncovered": bool(unc),
            "decisive": decisive,
            "coverage": round(cov, 3),
            "relevance": rel,
        })
        coverage = max(coverage, cov)
    neg_items.sort(key=lambda x: (-x["coverage"], -x["relevance"],
                                  -(max(x["ids"]) if x["ids"] else 0)))
    neg_items = neg_items[:MAX_NEGATIVE_MATCH]

    h["negative_coverage"] = round(coverage, 3)
    ev = h.setdefault("evidence", {})
    ev["facts"] = {
        "supports": supports, "refutes": refutes, "neutral": neutral,
        "items": [{"id": x["id"], "polarity": x["polarity"], "relevance": x["relevance"]}
                  for x in fact_items],
    }
    ev["negative"] = neg_items

    ml = ctx.get("mainline")
    if isinstance(ml, Mapping) and h.get("mainline_bound"):
        step = _mainline_step(ml)
        ev["mainline"] = {
            "id": str(ml.get("id") or ""),
            "status": str(ml.get("status") or ""),
            "outcome": str(ml.get("outcome") or ""),
            "bound": True,
            "step_id": str((step or {}).get("id") or ""),
            "step_action": _clip_plain((step or {}).get("action") or "", 160),
        }
    else:
        ev["mainline"] = None
    return {"facts": fact_items, "negatives": neg_items}


def _derive_status(
    h: Mapping[str, Any],
    ctx: Mapping[str, Any],
    match: Mapping[str, Any],
) -> tuple[str, str]:
    """由证据保守推导 auto 状态；返回 (status, reason)。"""
    facts = list(match.get("facts") or [])
    negs = list(match.get("negatives") or [])
    strong_sup = [f for f in facts if f.get("decisive") and f.get("polarity") == "supports"]
    strong_ref = [f for f in facts if f.get("decisive") and f.get("polarity") == "refutes"]
    closed = [n for n in negs if n.get("closure") == "closed" and not n.get("uncovered")
              and n.get("decisive")]

    if closed:
        top = closed[0]
        ids = ",".join(f"#{i}" for i in top.get("ids") or [])
        return "falsified", _clip_plain(
            f"负证据 closed 覆盖方向「{top.get('direction') or '未命名'}」{ids}："
            "在已测范围内否证（新维度可重新 probing）", 200)

    ml = ctx.get("mainline") if isinstance(ctx.get("mainline"), Mapping) else None
    bound = bool(h.get("mainline_bound")) and ml is not None
    if bound:
        status = str(ml.get("status") or "")
        if status == "closed":
            why = _oneline(ml.get("close_reason") or ml.get("outcome") or "closed")
            if str(ml.get("outcome") or "").lower() == "solved" or bool(ml.get("solved")):
                return "confirmed", _clip_plain(f"主线已解决：{why or 'solved'}", 200)
            if _NEG_RE.search(why):
                return "falsified", _clip_plain(f"主线关闭且结论为否证：{why}", 200)
            return "blocked", _clip_plain(f"主线已关闭：{why}", 200)

    if strong_sup:
        ids = ",".join(f"#{f['id']}" for f in strong_sup[:3])
        return "confirmed", _clip_plain(f"事实支持（{ids}）：与假设一致的显式正向证据", 200)
    if strong_ref:
        ids = ",".join(f"#{f['id']}" for f in strong_ref[:3])
        return "falsified", _clip_plain(f"事实反驳（{ids}）：与假设冲突的显式负向证据", 200)
    if h.get("auto_confirmed") and not bound:
        # 曾经由"主线 solved"确认过的结论：不能因为换了主线就静默退回 new。
        return "confirmed", "此前主线已解决并确认：保留结论（新主线不推翻已确认项）"
    if bound:
        status = str(ml.get("status") or "")
        if status == "blocked":
            why = _oneline(ml.get("blocked_reason") or "卡点未说明")
            return "blocked", _clip_plain(f"主线 blocked：{why}", 200)
        if status == "active":
            return "probing", "主线 active：正在验证当前步骤"
    touched = [n for n in negs if not n.get("uncovered")]
    if touched:
        top = touched[0]
        if top.get("closure") == "closed":
            return "probing", _clip_plain(
                f"负证据 closed 仅部分覆盖（方向「{top.get('direction') or '未命名'}」，"
                "未命中机理专属词）：按部分覆盖降权，仍需补测/换机理", 200)
        return "probing", _clip_plain(
            f"负证据未 closed（{top.get('closure')}「{top.get('direction') or '未命名'}」）"
            "：只覆盖已测范围，仍需补测未覆盖维度", 200)
    if facts:
        return "probing", "已有相关事实，待判定（未达到自动确认/否证门槛）"
    return "new", ""


def _set_hyp_status(
    h: dict[str, Any], status: str, reason: Any, origin: str, now: str,
    events: list[dict[str, Any]],
) -> None:
    old = str(h.get("status") or "new")
    reason_s = _clip_plain(reason or "", 240)
    if old != status:
        events.append({
            "at": now, "id": str(h.get("id") or ""), "from": old, "to": status,
            "reason": reason_s, "origin": origin,
        })
        h["status_changed_at"] = now
    h["status"] = status
    h["status_origin"] = origin
    h["status_reason"] = reason_s
    h["updated_at"] = now


def _merge_and_reconcile(
    old_doc: Mapping[str, Any],
    candidates: Sequence[dict[str, Any]],
    ctx: Mapping[str, Any],
    now: str,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    old_hyps: dict[str, dict[str, Any]] = {}
    for raw in old_doc.get("hypotheses") or []:
        if isinstance(raw, Mapping) and raw.get("id"):
            old_hyps[str(raw["id"])] = dict(raw)
    cand_map = {str(c["id"]): c for c in candidates if c.get("id")}
    merged: dict[str, dict[str, Any]] = {}

    for cid, cand in cand_map.items():
        old = old_hyps.get(cid)
        if old is not None:
            h = dict(cand)
            h["created_at"] = old.get("created_at") or now
            for key in _LIFECYCLE_KEYS:
                if key in old:
                    h[key] = old[key]
            if old.get("auto_confirmed"):
                h["auto_confirmed"] = True
            prev_ml = (old.get("evidence") or {}).get("mainline") or {}
            if (str(old.get("status") or "") == "confirmed"
                    and str(old.get("status_origin") or "") == "auto"
                    and str(prev_ml.get("status") or "") == "closed"
                    and str(prev_ml.get("outcome") or "") == "solved"):
                h["auto_confirmed"] = True
            h["updated_at"] = now
            h.setdefault("status", "new")
            h.setdefault("status_origin", "auto")
            h.setdefault("status_reason", "")
            h.setdefault("status_changed_at", "")
            h.setdefault("manual_evidence", [])
        else:
            h = dict(cand)
            h["created_at"] = now
            h["updated_at"] = now
            h["status"] = "new"
            h["status_origin"] = "auto"
            h["status_reason"] = ""
            h["status_changed_at"] = ""
            h["manual_evidence"] = []
        merged[cid] = h

    cur_group_ids: set[int] = set()
    for g in ctx.get("negatives") or []:
        if not isinstance(g, Mapping):
            continue
        for i in g.get("ids") or []:
            with contextlib.suppress(TypeError, ValueError):
                cur_group_ids.add(int(i))
    brief_ok = bool(ctx.get("brief_ok")) and bool(str(ctx.get("brief_text") or "").strip())
    mainline_present = isinstance(ctx.get("mainline"), Mapping)
    negatives_loaded = bool(ctx.get("negatives_loaded"))
    # 主线已换假设的旧绑定项：仍由题面/负证据来源生成，但已不是当前主线。
    # 这类项在自动状态推导后标 superseded（confirmed/falsified 结论保留）。
    switched_from: set[str] = set()
    if mainline_present:
        for cid, h in merged.items():
            old = old_hyps.get(cid)
            if (old is not None and old.get("status_origin") != "manual"
                    and old.get("mainline_bound") and not h.get("mainline_bound")):
                switched_from.add(cid)

    # 不再生成的旧候选：自动 supersede（人工状态保留）
    for oid, old in old_hyps.items():
        if oid in merged:
            continue
        if old.get("status_origin") == "manual":
            merged[oid] = old
            continue
        src = str(old.get("source") or "")
        reason = ""
        if src == "brief":
            if brief_ok:
                reason = "题面线索已变化：原假设不再出现"
            else:
                merged[oid] = old
                continue
        elif src == "mainline":
            if mainline_present:
                reason = "主线当前假设已切换"
            else:
                merged[oid] = old
                continue
        elif src == "negative_gap":
            if negatives_loaded:
                gids: set[int] = set()
                for n in (old.get("evidence") or {}).get("negative") or []:
                    if not isinstance(n, Mapping):
                        continue
                    for i in n.get("ids") or []:
                        with contextlib.suppress(TypeError, ValueError):
                            gids.add(int(i))
                if any(_is_same_claim(old, c.get("hypothesis") or "") for c in candidates):
                    reason = "已有同主张的题面/主线假设"
                elif gids & cur_group_ids:
                    reason = "负证据未覆盖假设已不再列出"
                else:
                    reason = "对应负证据已失效或移除"
            else:
                merged[oid] = old
                continue
        elif src == "attack_chain":
            if cand_map:
                reason = "已有更具体的题面/主线/负证据假设"
            elif not ctx.get("chain"):
                reason = "能力链暂不可用"
            else:
                merged[oid] = old
                continue
        else:
            merged[oid] = old
            continue
        h = dict(old)
        h["updated_at"] = now
        _set_hyp_status(h, "superseded", reason, "auto", now, events)
        h["mainline_bound"] = False
        merged[oid] = h

    # 相关证据 + 自动状态（人工状态锁定）
    for cid in cand_map:
        h = merged[cid]
        match = _match_evidence(h, ctx)
        if h.get("status_origin") == "manual":
            continue
        status, reason = _derive_status(h, ctx, match)
        if cid in switched_from and status not in ("confirmed", "falsified"):
            status, reason = "superseded", "主线当前假设已切换（恢复换假设）"
        _set_hyp_status(h, status, reason, "auto", now, events)
        if status == "superseded":
            h["mainline_bound"] = False

    return list(merged.values())


# --------------------------------------------------------------------------- #
# 排序 / 下一步
# --------------------------------------------------------------------------- #
_STATUS_RANK = {s: i for i, s in enumerate(STATUSES)}


def _score_hyp(h: dict[str, Any]) -> None:
    clarity = _clamp01(h.get("brief_clarity"), 0.0)
    pre = _clamp01(h.get("preconditions_met"), 0.0)
    neg_cov = _clamp01(h.get("negative_coverage"), 0.0)
    neg_clear = 1.0 - neg_cov
    chain = _clamp01(h.get("chain_proximity"), 0.0)
    base = 100.0 * (
        WEIGHTS["brief"] * clarity
        + WEIGHTS["preconditions"] * pre
        + WEIGHTS["negative"] * neg_clear
        + WEIGHTS["chain"] * chain
    )
    status = str(h.get("status") or "new")
    factor = STATUS_FACTORS.get(status, 1.0)
    focus = 0.0
    if str(h.get("role") or "attack") != "guard" and h.get("mainline_bound"):
        ml_ev = (h.get("evidence") or {}).get("mainline") or {}
        ml_status = str(ml_ev.get("status") or "")
        if ml_status == "active":
            focus = FOCUS_BONUS
        elif ml_status == "blocked":
            focus = FOCUS_BONUS * 0.5
    pri = base * factor + focus
    if str(h.get("role") or "attack") == "guard":
        pri = min(pri, 12.0)
    h["score"] = round(base, 2)
    h["priority"] = int(round(max(0.0, min(100.0, pri))))
    h["score_components"] = {
        "brief_clarity": round(clarity, 3),
        "preconditions_met": round(pre, 3),
        "negative_coverage": round(neg_cov, 3),
        "negative_clearance": round(neg_clear, 3),
        "chain_distance": int(h.get("chain_distance") or 0),
        "chain_proximity": round(chain, 3),
        "status_factor": factor,
        "focus": focus,
    }


def _finalize(doc: dict[str, Any]) -> None:
    hyps = [h for h in (doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    for h in hyps:
        _score_hyp(h)
    hyps.sort(key=lambda h: (
        -int(h.get("priority") or 0),
        -float(h.get("score") or 0.0),
        -_as_float(h.get("brief_clarity"), 0.0),
        _STATUS_RANK.get(str(h.get("status") or "new"), 9),
        str(h.get("class") or ""),
        str(h.get("id") or ""),
    ))
    for i, h in enumerate(hyps, 1):
        h["rank"] = i
    doc["hypotheses"] = hyps
    doc["order"] = [str(h.get("id") or "") for h in hyps]
    doc["status_counts"] = {s: sum(1 for h in hyps if h.get("status") == s) for s in STATUSES}
    doc["next_action"] = next_action_from_doc(doc)


def _unmet_preconditions(h: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [dict(p) for p in (h.get("preconditions") or [])
            if isinstance(p, Mapping) and not p.get("met")]


def next_action_from_doc(doc: Mapping[str, Any]) -> dict[str, Any]:
    """从账本算出一条**显式下一步**（优先最靠前的 new/probing 非 guard 假设）。"""
    hyps = [h for h in (doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    attack = [h for h in hyps if str(h.get("role") or "attack") != "guard"]

    # 主线已 solved：先收口（确认交付/落 finding），不要再铺新假设。
    ml = doc.get("mainline") if isinstance(doc.get("mainline"), Mapping) else None
    if ml and str(ml.get("status") or "") == "closed" and str(ml.get("outcome") or "") == "solved":
        bound = next((h for h in attack if h.get("mainline_bound")), None)
        hid = str(bound.get("id") or "") if bound else ""
        return {
            "kind": "followup", "action": (
                f"主线已解决（{_clip_plain(ml.get('hypothesis'), 70)}）：先收口——核对目标/交付并把"
                "证据落成 finding/报告，停止铺新假设；仍有未满足判据再开新主线。"),
            "hypothesis_id": hid, "class": str(bound.get("class") or "") if bound else "",
            "minimal_test": "", "fail_criterion": "", "unmet_preconditions": [],
            "reason": "mainline solved：收口优先",
        }

    # 主线被卡住时，先把主线假设的阻塞解除/修正放在最前（单一主线纪律）：
    # 否则 planner 会绕开 blocked 主线，去并行验证其它假设。
    for h in attack:
        if str(h.get("status") or "") != "blocked" or not h.get("mainline_bound"):
            continue
        ml_ev = (h.get("evidence") or {}).get("mainline") or {}
        if str(ml_ev.get("status") or "") == "blocked":
            hid = str(h.get("id") or "")
            mt = _oneline(h.get("minimal_test") or "")
            why = _oneline(h.get("status_reason") or "卡点未说明")
            action = (f"先解除主线阻塞（{hid}）：{why}；用最小验证补证/证伪：{mt}；"
                      "随后 unblock_mainline 修正假设或 falsify。")
            return {
                "kind": "unblock", "action": _clip_plain(action, 560), "hypothesis_id": hid,
                "class": str(h.get("class") or ""), "minimal_test": mt,
                "fail_criterion": _oneline(h.get("fail_criterion") or ""),
                "unmet_preconditions": [], "reason": why,
            }

    for h in attack:
        if str(h.get("status") or "new") not in ACTIVE_STATUSES:
            continue
        hid = str(h.get("id") or "")
        cls = str(h.get("class") or "")
        mt = _oneline(h.get("minimal_test") or "")
        fc = _oneline(h.get("fail_criterion") or "")
        unmet = _unmet_preconditions(h)
        if unmet:
            labels = "、".join(str(p.get("text") or p.get("token") or "") for p in unmet)
            action = (f"先补前置「{labels}」（{hid} / {cls}），再做最小验证：{mt}；"
                      f"否证：{fc}")
            kind = "precondition"
            reason = f"前置未满足 {len(unmet)}/{len(h.get('preconditions') or [])}"
        else:
            action = f"{mt}（{hid} / {cls}）；否证：{fc}"
            kind = "probe"
            reason = "最靠前的可验证假设，前置已满足"
        return {
            "kind": kind, "action": _clip_plain(action, 560), "hypothesis_id": hid,
            "class": cls, "minimal_test": mt, "fail_criterion": fc,
            "unmet_preconditions": [str(p.get("token") or "") for p in unmet],
            "reason": reason,
        }

    blocked = [h for h in attack if str(h.get("status") or "") == "blocked"]
    if blocked:
        h = blocked[0]
        hid = str(h.get("id") or "")
        mt = _oneline(h.get("minimal_test") or "")
        why = _oneline(h.get("status_reason") or "卡点未说明")
        ml_ev = (h.get("evidence") or {}).get("mainline") or {}
        if ml_ev.get("bound") and str(ml_ev.get("status") or "") == "blocked":
            action = (f"主线 blocked：{why}；先用最小验证补证/证伪：{mt}（{hid}），"
                      "再 unblock_mainline 修正假设或 falsify。")
        else:
            action = (f"先解除阻塞（{hid}）：{why}；用最小验证补证：{mt}；"
                      "仍不成立就 falsify。")
        return {
            "kind": "unblock", "action": _clip_plain(action, 560), "hypothesis_id": hid,
            "class": str(h.get("class") or ""), "minimal_test": mt, "fail_criterion": "",
            "unmet_preconditions": [], "reason": why,
        }

    confirmed = [h for h in attack if str(h.get("status") or "") == "confirmed"]
    if confirmed:
        ids = "、".join(str(h.get("id") or "") for h in confirmed[:3])
        return {
            "kind": "followup", "hypothesis_id": str(confirmed[0].get("id") or ""),
            "class": str(confirmed[0].get("class") or ""), "minimal_test": "",
            "fail_criterion": "", "unmet_preconditions": [],
            "action": (f"已确认 {ids}：先把证据落成 finding/结论并核对目标判据，"
                       "不要重复验证同一假设；目标未达成再按未覆盖方向开新假设。"),
            "reason": "没有待验证假设，已有确认项待收口",
        }

    if attack:
        return {
            "kind": "new_direction", "hypothesis_id": "", "class": "", "minimal_test": "",
            "fail_criterion": "", "unmet_preconditions": [],
            "action": ("现有假设均被否证/取代：停止重试同方向；按负证据未覆盖的维度或换机理"
                       "建立新假设，再 sync。"),
            "reason": "全部假设已终止（falsified/superseded）",
        }
    return {
        "kind": "none", "hypothesis_id": "", "class": "", "minimal_test": "",
        "fail_criterion": "", "unmet_preconditions": [],
        "action": ("暂无可验证假设：补充题面线索、建立主线或先 sync 生成"
                   "（题面/事实/负证据/能力链）。"),
        "reason": "账本为空或仅有 guard 纪律项",
    }


# --------------------------------------------------------------------------- #
# 同步（核心入口）
# --------------------------------------------------------------------------- #
def _mainline_summary(ml: Any, nxt: Any = None) -> dict[str, Any] | None:
    if not isinstance(ml, Mapping):
        return None
    step = _mainline_step(ml)
    out = {
        "id": str(ml.get("id") or ""),
        "status": str(ml.get("status") or ""),
        "outcome": str(ml.get("outcome") or ""),
        "goal": _clip_plain(ml.get("goal") or "", 160),
        "hypothesis": _clip_plain(_mainline_text(ml), 160),
        "current_step": str(step.get("id") or ""),
    }
    nxt_text = _oneline((nxt or {}).get("text") if isinstance(nxt, Mapping) else "")
    if nxt_text:
        out["next"] = _clip_plain(nxt_text, 160)
    return out


async def sync(
    store: Any,
    task_id: str,
    *,
    brief: Any = None,
    goal: Any = "",
    scope: Any = "",
    chain_goal: Any = "impact",
    fact_limit: int = 200,
    now: Any = None,
) -> dict[str, Any]:
    """汇总来源 → 生成/合并假设 → 推导状态 → 排序 → 持久化，返回最新账本。

    幂等：重复调用不会重复建假设；稳定 id 保留生命周期；人工状态不被覆盖。
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")
    ts = _now_iso(now)
    old = await load(store, tid)
    ctx = await _collect_context(store, tid, brief=brief, goal=goal, scope=scope,
                                 chain_goal=chain_goal, fact_limit=fact_limit)
    candidates = build_candidates(ctx, existing=old.get("hypotheses") or [])
    events = [dict(e) for e in (old.get("events") or []) if isinstance(e, Mapping)]
    merged = _merge_and_reconcile(old, candidates, ctx, ts, events)

    negs = [g for g in (ctx.get("negatives") or []) if isinstance(g, Mapping)]
    neg_closure = Counter(str(g.get("closure") or "narrow") for g in negs)
    brief = ctx.get("brief") or {}
    doc: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "revision": int(old.get("revision") or 0) + 1,
        "updated_at": ts,
        "generated_at": ts,
        "brief": {
            "ok": bool(brief.get("ok")),
            "detected": bool(brief.get("detected")),
            "families": list(brief.get("families") or []),
            "clues": list((brief.get("families") or []))[:8],
        },
        "capabilities": list(ctx.get("capabilities") or []),
        "world_evidence": list(ctx.get("world_evidence") or []),
        "chain": ctx.get("chain"),
        "mainline": _mainline_summary(ctx.get("mainline"), ctx.get("mainline_next")),
        "negative": {
            "groups": len(negs),
            "closed": int(neg_closure.get("closed") or 0),
            "partial": int(neg_closure.get("partial") or 0),
            "narrow": int(neg_closure.get("narrow") or 0),
        },
        "hypotheses": merged,
        "events": events[-MAX_EVENTS:],
    }
    _finalize(doc)

    # 上限保护：保留人工状态项 + 最靠前的自动项（避免账本无限增长）
    if len(doc["hypotheses"]) > MAX_HYPOTHESES:
        keep = doc["hypotheses"][:MAX_HYPOTHESES]
        manual_rest = [h for h in doc["hypotheses"][MAX_HYPOTHESES:]
                       if h.get("status_origin") == "manual"]
        doc["hypotheses"] = keep + manual_rest
        _finalize(doc)

    await _save_doc(store, tid, doc, now=ts)
    return copy.deepcopy(doc)


# --------------------------------------------------------------------------- #
# 生命周期 API（人工）
# --------------------------------------------------------------------------- #
def _find_hyp(doc: Mapping[str, Any], hypothesis_id: Any) -> dict[str, Any] | None:
    hid = str(hypothesis_id or "").strip()
    if not hid:
        return None
    hyps = [h for h in (doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    for h in hyps:
        if str(h.get("id") or "") == hid:
            return h
    low = hid.lower()
    exact = [h for h in hyps if str(h.get("id") or "").lower() == low]
    if len(exact) == 1:
        return exact[0]
    pref = [h for h in hyps if str(h.get("id") or "").lower().startswith(low)]
    if len(pref) == 1 and len(hid) >= 3:
        return pref[0]
    return None


async def set_status(
    store: Any,
    task_id: str,
    hypothesis_id: str,
    status: str,
    *,
    reason: Any = "",
    evidence: Any = "",
    actor: Any = "planner",
    now: Any = None,
) -> dict[str, Any]:
    """人工迁移假设状态（锁定后续自动推导）。

    * ``status`` 必须是 ``STATUSES`` 之一；非法迁移抛 ``ValueError``；
    * confirmed / falsified / blocked 必须给出 ``reason`` 或 ``evidence``（避免无依据升级）；
    * pending 状态不再被 sync 覆盖（``status_origin="manual"``），直到再次人工迁移。
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")
    new_status = str(status or "").strip().lower()
    if new_status not in STATUSES:
        raise ValueError(f"未知假设状态：{status!r}（可选：{', '.join(STATUSES)}）")
    why = _oneline(reason or evidence or "")
    if new_status in ("confirmed", "falsified", "blocked") and not why:
        raise ValueError(f"{new_status} 需要给出 reason 或 evidence（避免无依据结论）")

    doc = await load(store, tid)
    h = _find_hyp(doc, hypothesis_id)
    if h is None:
        raise KeyError(f"假设不存在：{hypothesis_id!r}")
    old = str(h.get("status") or "new")
    if old != new_status and new_status not in TRANSITIONS.get(old, ()):
        raise ValueError(
            f"不允许的状态迁移：{old} → {new_status}（允许：{', '.join(TRANSITIONS.get(old, ())) or '无'}）")
    ts = _now_iso(now)
    events = [dict(e) for e in (doc.get("events") or []) if isinstance(e, Mapping)]
    if old != new_status:
        events.append({
            "at": ts, "id": str(h.get("id") or ""), "from": old, "to": new_status,
            "reason": _clip_plain(why, 240), "origin": "manual", "actor": str(actor or ""),
        })
        h["status_changed_at"] = ts
    h["status"] = new_status
    h["status_origin"] = "manual"
    h["status_reason"] = _clip_plain(why, 240)
    h["updated_at"] = ts
    if evidence or reason:
        hist = [dict(x) for x in (h.get("manual_evidence") or []) if isinstance(x, Mapping)]
        hist.append({"at": ts, "from": old, "to": new_status,
                     "reason": _clip_plain(reason or "", 240),
                     "evidence": _clip_plain(evidence or "", 400),
                     "actor": str(actor or "")})
        h["manual_evidence"] = hist[-10:]
    doc["events"] = events[-MAX_EVENTS:]
    doc["revision"] = int(doc.get("revision") or 0) + 1
    _finalize(doc)
    await _save_doc(store, tid, doc, now=ts)
    return copy.deepcopy(h)


async def note_probe(store: Any, task_id: str, hypothesis_id: str, *,
                     reason: Any = "", evidence: Any = "", now: Any = None) -> dict[str, Any]:
    """把假设标记为 probing（开始验证；支持 new/blocked/falsified → probing）。"""
    return await set_status(store, task_id, hypothesis_id, "probing",
                            reason=reason or evidence or "开始最小验证",
                            evidence=evidence, now=now)


async def confirm_hypothesis(store: Any, task_id: str, hypothesis_id: str, *,
                             evidence: Any = "", reason: Any = "", now: Any = None
                             ) -> dict[str, Any]:
    """人工确认某条假设（必须给 evidence 或 reason）。"""
    return await set_status(store, task_id, hypothesis_id, "confirmed",
                            reason=reason or evidence, evidence=evidence, now=now)


async def falsify_hypothesis(store: Any, task_id: str, hypothesis_id: str, *,
                             evidence: Any = "", reason: Any = "", now: Any = None
                             ) -> dict[str, Any]:
    """人工否证某条假设（必须给 evidence 或 reason）。"""
    return await set_status(store, task_id, hypothesis_id, "falsified",
                            reason=reason or evidence, evidence=evidence, now=now)


async def block_hypothesis(store: Any, task_id: str, hypothesis_id: str, *,
                           reason: Any = "", evidence: Any = "", now: Any = None
                           ) -> dict[str, Any]:
    """人工阻塞某条假设（必须给 reason 或 evidence）。"""
    return await set_status(store, task_id, hypothesis_id, "blocked",
                            reason=reason or evidence, evidence=evidence, now=now)


async def supersede_hypothesis(store: Any, task_id: str, hypothesis_id: str, *,
                               reason: Any = "", now: Any = None) -> dict[str, Any]:
    """人工取代某条假设（终态；新假设用新 id）。"""
    return await set_status(store, task_id, hypothesis_id, "superseded",
                            reason=reason or "被新假设取代", now=now)


# --------------------------------------------------------------------------- #
# 读取 API
# --------------------------------------------------------------------------- #
async def get_hypothesis(store: Any, task_id: str, hypothesis_id: str
                         ) -> dict[str, Any] | None:
    doc = await load(store, task_id)
    h = _find_hyp(doc, hypothesis_id)
    return copy.deepcopy(h) if h is not None else None


async def list_hypotheses(
    store: Any, task_id: str, *, status: str = "", limit: int = 0,
) -> list[dict[str, Any]]:
    """按 rank 顺序返回假设；可按状态过滤。"""
    doc = await load(store, task_id)
    out = [dict(h) for h in (doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    if status:
        want = str(status).strip().lower()
        out = [h for h in out if str(h.get("status") or "") == want]
    n = int(limit or 0)
    return copy.deepcopy(out[:n] if n > 0 else out)


#: 便捷别名（读方按习惯选）。
hypotheses = list_hypotheses


async def recovery_candidates(
    store: Any,
    task_id: str,
    *,
    limit: int = 5,
    refresh: bool = True,
    exclude: Any = None,
    goal: Any = "",
    scope: Any = "",
    brief: Any = None,
    chain_goal: Any = "impact",
) -> list[dict[str, Any]]:
    """给 Exploit Builder 停滞恢复用的候选：按 priority 排序的 active 假设。

    只返回 ``new`` / ``probing`` 且非 guard、非当前主线绑定的假设（blocked / falsified /
    superseded / confirmed 不再作为替代候选）。``refresh=True`` 先 ``sync``，让主线
    blocked/换假设后的状态先落账。返回字段与 exploit_builder 候选规范兼容：
    ``hypothesis`` / ``action`` / ``expected_evidence`` / ``precondition`` /
    ``score``（priority/100）/ ``source="hypothesis_engine"``。
    """
    tid = str(task_id or "").strip()
    if not tid:
        return []
    try:
        doc = (await sync(store, tid, brief=brief, goal=goal, scope=scope,
                          chain_goal=chain_goal) if refresh else await load(store, tid))
    except Exception:
        return []
    excluded: set[str] = set()
    ex_items = [exclude] if isinstance(exclude, str) else list(exclude or [])
    for item in ex_items:
        key = _oneline(item).lower()
        if key:
            excluded.add(key)
    out: list[dict[str, Any]] = []
    for h in (doc.get("hypotheses") or []):
        if not isinstance(h, Mapping):
            continue
        if str(h.get("role") or "attack") == "guard":
            continue
        if str(h.get("status") or "") not in ACTIVE_STATUSES:
            continue
        if h.get("mainline_bound"):
            continue
        claim = _oneline(h.get("hypothesis") or "")
        if not claim or claim.lower() in excluded:
            continue
        out.append({
            "id": str(h.get("id") or ""),
            "hypothesis": claim,
            "action": _oneline(h.get("minimal_test") or ""),
            "expected_evidence": _oneline(h.get("success_criterion") or ""),
            "precondition": _precondition_text(h, limit=6),
            "class": str(h.get("class") or ""),
            "title": _oneline(h.get("title") or ""),
            "direction": str(h.get("class") or claim),
            "source": "hypothesis_engine",
            "status": str(h.get("status") or ""),
            "score": round(_clamp01(_as_float(h.get("priority"), 0.0) / 100.0), 4),
            "priority": int(h.get("priority") or 0),
            "rank": int(h.get("rank") or 0),
        })
    out.sort(key=lambda c: (-c["priority"], c["rank"], c["id"]))
    try:
        lim = int(limit)
    except (TypeError, ValueError):
        lim = 5
    return out[:lim] if lim > 0 else out


async def next_action(
    store: Any, task_id: str, *, refresh: bool = False, brief: Any = None,
    goal: Any = "", scope: Any = "", chain_goal: Any = "impact",
) -> dict[str, Any]:
    """返回显式下一步；``refresh=True`` 会先 ``sync``（默认读已持久化的账本）。"""
    doc = (await sync(store, task_id, brief=brief, goal=goal, scope=scope,
                      chain_goal=chain_goal) if refresh else await load(store, task_id))
    return copy.deepcopy(next_action_from_doc(doc))


# --------------------------------------------------------------------------- #
# Planner 上下文渲染
# --------------------------------------------------------------------------- #
def _chain_line(chain: Any, goal: Any = "impact") -> str:
    if not isinstance(chain, Mapping):
        return ""
    target = str(chain.get("goal") or goal or "impact")
    satisfied = [str(x) for x in (chain.get("satisfied") or []) if str(x).strip()]
    steps = [s for s in (chain.get("steps") or []) if isinstance(s, Mapping)]
    step_ids = [str(s.get("id") or s.get("kind") or "") for s in steps]
    head = f"- 能力链→`{target}`：已具备 {'、'.join(satisfied) or '（无）'}"
    if chain.get("achieved"):
        if step_ids:
            head += f"；可达，还需 {len(step_ids)} 步（{'→'.join(step_ids[:8])}）"
        else:
            head += "；目标能力已满足（越过前沿，不重复验证）"
    elif step_ids:
        head += f"；还需 {len(step_ids)} 步（{'→'.join(step_ids[:8])}）"
    else:
        missing = [str(m) for m in (chain.get("missing") or [])]
        if missing:
            head += f"；当前不可达，缺根前置：{'、'.join(missing[:8])}"
        else:
            head += "；当前不可达"
    return head


def _precondition_text(h: Mapping[str, Any], limit: int = 8) -> str:
    items = [p for p in (h.get("preconditions") or []) if isinstance(p, Mapping)]
    if not items:
        return ""
    bits: list[str] = []
    for p in items[: max(1, int(limit))]:
        mark = "✔" if p.get("met") else "✘"
        bits.append(f"{mark}{p.get('text') or p.get('token') or ''}")
    extra = len(items) - len(bits)
    if extra > 0:
        bits.append(f"…另{extra}项")
    return "｜".join(bits)


def _hyp_block(h: Mapping[str, Any]) -> str:
    hid = str(h.get("id") or "")
    cls = str(h.get("class") or "")
    st = str(h.get("status") or "new")
    pri = int(h.get("priority") or 0)
    sc = h.get("score_components") or {}
    neg_cov = _as_float(sc.get("negative_coverage"), _as_float(h.get("negative_coverage"), 0.0))
    dist = int(sc.get("chain_distance", h.get("chain_distance") or 0) or 0)
    chain = h.get("chain") or {}
    achieved = bool(chain.get("achieved")) if isinstance(chain, Mapping) else False
    if achieved and dist == 0 and str(h.get("chain_target") or ""):
        dist_txt = "0步(已满足)"
    elif not achieved and dist >= CHAIN_UNREACHABLE_BASE:
        dist_txt = "不可达"
    else:
        dist_txt = f"{dist}步"
    first = (f"{h.get('rank') or '?'}. {hid} [{st}] P{pri}｜{cls}｜"
             f"清晰 {_as_float(h.get('brief_clarity'), 0.0):.2f}｜"
             f"前置 {_as_float(h.get('preconditions_met'), 0.0):.2f}｜"
             f"负覆盖 {neg_cov:.2f}｜链距 {dist_txt}")
    lines = [first]
    if st not in ("new", "probing") and str(h.get("status_reason") or "").strip():
        lines.append(f"   状态：{_clip_plain(h.get('status_reason'), 110)}")
    lines.append(f"   假设：{_clip_plain(h.get('hypothesis'), 120)}")
    pre = _precondition_text(h)
    if pre:
        lines.append(f"   前置：{pre}")
    lines.append(f"   最小验证：{_clip_plain(h.get('minimal_test'), 150)}")
    lines.append(f"   否证：{_clip_plain(h.get('fail_criterion'), 120)}")
    negs = [n for n in ((h.get("evidence") or {}).get("negative") or [])
            if isinstance(n, Mapping) and float(n.get("coverage") or 0) > 0.25]
    if negs:
        bits = []
        for n in negs[:2]:
            ids = ",".join(f"#{i}" for i in n.get("ids") or [])
            tag = f"未覆盖[{n.get('closure')}]" if n.get("uncovered") else str(n.get("closure"))
            bits.append(f"{tag}「{_clip_plain(n.get('direction'), 40)}」{ids}".rstrip())
        lines.append("   ⚠ 负证据：" + "；".join(bits))
    return "\n".join(lines)


def _assemble_bounded(head: Sequence[str], blocks: Sequence[str], tail: Sequence[str],
                      max_chars: int) -> str:
    cap = int(max_chars) if max_chars is not None else DEFAULT_MAX_CHARS
    if cap <= 0:
        return ""
    head_s = "\n".join(x for x in head if x)
    tail_s = "\n".join(x for x in tail if x)
    if not tail_s:
        tail_s = ""
    if not blocks:
        return _hard_clip((head_s + "\n" + tail_s).strip("\n"), cap)
    full = "\n".join([head_s, *blocks, tail_s]).strip("\n")
    if len(full) <= cap:
        return full
    kept = list(blocks)
    while kept:
        kept.pop()
        text = "\n".join([head_s, *kept, tail_s]).strip("\n")
        if len(text) <= cap:
            return text
    if tail_s and len(tail_s) + 1 <= cap:
        room = max(0, cap - len(tail_s) - 1)
        if room <= 1:
            return tail_s[:cap]
        head_cut = _hard_clip(head_s, room)
        return (head_cut + "\n" + tail_s) if head_cut else tail_s[:cap]
    return _hard_clip(tail_s or full, cap)


def render_context(
    doc: Mapping[str, Any], *, limit: int = DEFAULT_RENDER_LIMIT,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """把账本渲染成有界 planner 上下文（无假设返回空串，避免噪音）。"""
    if not isinstance(doc, Mapping):
        return ""
    hyps = [h for h in (doc.get("hypotheses") or []) if isinstance(h, Mapping)]
    if not hyps:
        return ""
    try:
        lim = max(1, int(limit))
    except (TypeError, ValueError):
        lim = DEFAULT_RENDER_LIMIT
    try:
        cap = int(max_chars)
    except (TypeError, ValueError):
        cap = DEFAULT_MAX_CHARS
    if cap <= 0:
        return ""

    counts = doc.get("status_counts") or {}
    if not isinstance(counts, Mapping):
        counts = {}
    cnt_txt = "｜".join(f"{s} {int(counts.get(s) or 0)}" for s in ("new", "probing", "confirmed",
                                                                 "blocked", "falsified", "superseded"))
    head: list[str] = [
        "## 假设引擎（Hypothesis Engine：结构化假设，按 清晰度/前置/负证据/链距 排序；假设≠事实）",
        f"- 状态：{cnt_txt}｜权重：清晰 .35｜前置 .30｜负证据余量 .20｜链距 .15"
        "（优先级再乘状态系数 + 主线聚焦）",
    ]
    chain_line = _chain_line(doc.get("chain"))
    if chain_line:
        head.append(chain_line)
    ml = doc.get("mainline")
    if isinstance(ml, Mapping):
        ml_line = (
            f"- 主线：{ml.get('id') or '?'} {ml.get('status') or '?'}｜"
            f"当前假设「{_clip_plain(ml.get('hypothesis'), 64)}」"
        )
        bound = [h for h in hyps if h.get("mainline_bound")
                 and str(h.get("status") or "") != "superseded"]
        if bound:
            ml_line += "｜已绑定 " + "、".join(str(h.get("id")) for h in bound[:2])
        if str(ml.get("status") or "") == "blocked":
            ml_line += "｜优先解除主线阻塞（见显式下一步）"
        elif str(ml.get("status") or "") == "closed" and str(ml.get("outcome") or "") == "solved":
            ml_line += "｜已解决 → 收口优先（见显式下一步）"
        head.append(ml_line)
    guards = [h for h in hyps if str(h.get("role") or "attack") == "guard"]
    if guards:
        head.append("- 纪律（guard，不作为下一步）："
                    + "；".join(_clip_plain(h.get("hypothesis"), 70) for h in guards[:2]))

    attack = [h for h in hyps if str(h.get("role") or "attack") != "guard"]
    blocks = [_hyp_block(h) for h in attack[:lim]]
    nxt = doc.get("next_action")
    if not isinstance(nxt, Mapping):
        nxt = next_action_from_doc(doc)
    tail = [f"- **显式下一步**：{_clip_plain(nxt.get('action'), 560)}"]
    return _assemble_bounded(head, blocks, tail, cap)


#: 纯渲染别名（传入账本）。
render = render_context


async def planner_context(
    store: Any, task_id: str, *, brief: Any = None, goal: Any = "", scope: Any = "",
    chain_goal: Any = "impact", limit: int = DEFAULT_RENDER_LIMIT,
    max_chars: int = DEFAULT_MAX_CHARS, refresh: bool = True,
) -> str:
    """planner 可直接注入的一段上下文：同步 → 渲染（top 假设 + 显式下一步）。

    接入方式（task.py 的 ``plan()``，放在 world_state / exploit_builder 块之后）::

        with contextlib.suppress(Exception):
            from qsight.core import hypothesis_engine as _he
            _he_ctx = await _he.planner_context(store, task_id, goal=goal,
                                                scope=scope, max_chars=1600)
            if _he_ctx:
                system += "\\n\\n" + _he_ctx

    任一步失败都返回空串（不拖垮规划器）；本模块不修改 task.py。
    """
    try:
        doc = (await sync(store, task_id, brief=brief, goal=goal, scope=scope,
                          chain_goal=chain_goal) if refresh else await load(store, task_id))
        return render_context(doc, limit=limit, max_chars=max_chars)
    except Exception:
        return ""


#: 别名（与 negative_evidence / source_first 的命名习惯对齐）。
render_planner_context = planner_context
