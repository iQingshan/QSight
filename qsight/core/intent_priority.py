"""Scenario-aware intent priority (stage / scenario conditioned ranking).

Why this module exists
----------------------
``info_value`` ranks candidate actions with **one** fixed additive formula::

    priority = evidence_gain + goal_contribution - cost - risk

That is a good generic baseline, but it treats every moment of an engagement the
same.  Early anonymous recon should reward *information gain*; an RCE / file
primitive should reward *impact*; an open chain should reward *chain unlock*;
verification should reward *closing an evidence gap*; and a wrap-up should reward
the report gap.  Conversely, a repeated low-value enumeration action should lose
priority instead of being re-dispatched because it still looks "novel".

This module adds a second, explainable layer on top of the existing signals::

    scenario_score =
          w_info   * information_gain
        + w_impact * impact
        + w_chain  * chain_unlock
        + w_gap    * evidence_gap
        - w_cost   * cost
        - w_risk   * risk
        - w_repeat * repetition

The weights depend on the detected scenario.  ``repetition`` encodes **low-value
repeated enumeration** pressure: same action key / technique / path family
already attempted (and completed or blocked).  A repeated enumeration intent is
penalised much more than a repeated high-value follow-up.

Scenarios
---------
``anonymous_recon``, ``auth_boundary``, ``rce_file``, ``sqli_data``,
``auth_bypass_idor``, ``ssrf_internal``, ``exploit_chain``,
``verification_proof``, ``report``.

Design constraints
------------------
* **Never raises for missing/odd store state.**  Every store access is guarded;
  callers (planner / solver tick / info_value) can safely call any helper.
* **Legacy behaviour stays intact.**  ``info_value.score_candidate`` keeps the
  documented four-component formula by default.  This module only *adds*
  scenario fields; ``info_value`` opts into re-ranking with
  ``scenario_aware=True``.
* **Churn controls untouched.**  ``intent_churn`` owns dedupe / family / retry
  limits.  This module only reads the same family definition (via
  ``intent_churn.family_of`` when available) and may write additive
  ``payload.priority`` / ``scenario_*`` fields on *open* intents; it never
  changes intent state, blocked reasons, dedupe keys or churn counters.

Public API
----------
``detect_scenario(context=..., goal=..., stage=..., explicit=..., candidates=...)``
    Pure scenario detection.  Returns ``primary`` / ``secondary`` / confidence /
    per-scenario scores / evidence.
``collect_context(store, task_id, signals=None)``
    Bounded, failure-tolerant context from durable state (task, solver stage,
    intents, facts, findings, hypotheses, chains, mainline, report, auth).
``context_from_signals(signals)``
    Adapt an ``info_value.collect_signals`` document to the context shape.
``score_intent(candidate, context=..., scenario=..., weights=...)``
    Score one candidate with the scenario weights; returns components,
    weighted contributions, reasons and dispatch priority.
``rank_intents(candidates, context=..., scenario=..., limit=...)``
    Best-first ranking with deterministic tie-breaks and limit.
``apply_to_open_intents(store, task_id, ...)``
    Persist scenario priority onto the payload of open intents so the backlog
    pull / blackboard claim order (``payload.priority DESC``) uses it.
``apply_plan_priority(store, task_id, plan_items, ...)``
    Same for one planner round's plan items (call after hypothesis ranking).
``snapshot(store, task_id, ...)`` / ``diagnostics(store, task_id, ...)``
    Persist / return the bounded diagnostic document
    (``task.intent_priority.<task_id>``).
``planner_context(store, task_id, ...)`` / ``render_planner_hint``
    Compact bounded planner block (scenario + weights + top intents).
``render_report(source)`` / CLI ``python -m qsight.core.intent_priority``
    Human readable diagnostic report.

The module never calls a model and never mutates its inputs.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import math
import os
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "SETTING_KEY",
    "SCENARIOS",
    "SCENARIO_LABELS",
    "SCENARIO_WEIGHTS",
    "SCENARIO_ALIASES",
    "DEFAULT_SCENARIO",
    "DEFAULT_WEIGHTS",
    "COMPONENTS",
    "PENALTY_COMPONENTS",
    "COMPONENT_ALIASES",
    "FORMULA",
    "normalize_scenario",
    "scenario_label",
    "weights_for",
    "is_low_value_enumeration",
    "detect_scenario",
    "detect_for_task",
    "collect_context",
    "context_from_signals",
    "score_intent",
    "score_candidate",
    "rank_intents",
    "rank_candidates",
    "rank_from_store",
    "apply_to_open_intents",
    "apply_plan_priority",
    "snapshot",
    "diagnostics",
    "planner_context",
    "render_planner_hint",
    "render_report",
    "render_diagnostics",
    "summarize_decision",
    "main",
]

SCHEMA_VERSION = 1
SETTING_KEY = "task.intent_priority.{task_id}"

#: Ordered scenario names.  The order is also the deterministic tie-break for
#: scenario detection (earlier wins on equal score).
SCENARIOS: tuple[str, ...] = (
    "anonymous_recon",
    "auth_boundary",
    "rce_file",
    "sqli_data",
    "auth_bypass_idor",
    "ssrf_internal",
    "exploit_chain",
    "verification_proof",
    "report",
)

SCENARIO_LABELS: dict[str, str] = {
    "anonymous_recon": "匿名侦察",
    "auth_boundary": "认证边界",
    "rce_file": "RCE/文件原语",
    "sqli_data": "SQLi/数据提取",
    "auth_bypass_idor": "认证绕过/IDOR",
    "ssrf_internal": "SSRF/内网",
    "exploit_chain": "利用链推进",
    "verification_proof": "验证/证明",
    "report": "报告收口",
}

SCENARIO_ALIASES: dict[str, str] = {
    "recon": "anonymous_recon",
    "anonymous": "anonymous_recon",
    "anonymous-recon": "anonymous_recon",
    "reconnaissance": "anonymous_recon",
    "auth": "auth_boundary",
    "login": "auth_boundary",
    "auth-boundary": "auth_boundary",
    "rce": "rce_file",
    "file": "rce_file",
    "rce-file": "rce_file",
    "sqli": "sqli_data",
    "sql": "sqli_data",
    "data": "sqli_data",
    "idor": "auth_bypass_idor",
    "authz": "auth_bypass_idor",
    "auth-bypass": "auth_bypass_idor",
    "auth_bypass": "auth_bypass_idor",
    "ssrf": "ssrf_internal",
    "ssrf-internal": "ssrf_internal",
    "chain": "exploit_chain",
    "exploit": "exploit_chain",
    "exploit-chain": "exploit_chain",
    "verify": "verification_proof",
    "verification": "verification_proof",
    "proof": "verification_proof",
    "verification-proof": "verification_proof",
    "reporting": "report",
    "final_report": "report",
    "final-report": "report",
}

DEFAULT_SCENARIO = "anonymous_recon"

#: Components of the score.  Positive terms are value; penalty terms are
#: subtracted.  ``repetition`` is the low-value repeated-enumeration pressure.
COMPONENTS: tuple[str, ...] = (
    "information_gain", "impact", "chain_unlock", "evidence_gap",
    "cost", "risk", "repetition",
)
#: Accepted short aliases for ``weights`` overrides / callers.
COMPONENT_ALIASES: dict[str, str] = {
    "info_gain": "information_gain",
    "ig": "information_gain",
    "chain": "chain_unlock",
    "unlock": "chain_unlock",
    "gap": "evidence_gap",
    "repeat": "repetition",
    "rep": "repetition",
}
PENALTY_COMPONENTS: frozenset[str] = frozenset({"cost", "risk", "repetition"})

#: Fallback weights when a scenario is unknown (never used for valid names).
DEFAULT_WEIGHTS: dict[str, float] = {
    "information_gain": 1.00,
    "impact": 1.00,
    "chain_unlock": 0.90,
    "evidence_gap": 0.90,
    "cost": 0.80,
    "risk": 0.70,
    "repetition": 0.60,
}

#: Per-scenario weights.  Every scenario emphasises a different capability:
#:
#: * anonymous recon      -> information gain, cheap and low risk;
#: * auth boundary        -> balanced, slightly info/evidence oriented;
#: * RCE / file primitive -> impact + chain unlock, tolerates cost / risk;
#: * SQLi / data          -> impact + chain unlock, evidence gap for dumps;
#: * auth bypass / IDOR   -> impact + evidence gap, low risk/cost;
#: * SSRF / internal      -> chain unlock + info gain (pivot enablement);
#: * exploit chain        -> chain unlock dominates, then impact;
#: * verification / proof -> evidence gap dominates, novelty/impact secondary;
#: * report               -> evidence gap + report closure, cost/risk low.
SCENARIO_WEIGHTS: dict[str, dict[str, float]] = {
    "anonymous_recon": {
        "information_gain": 1.30, "impact": 0.35, "chain_unlock": 0.55,
        "evidence_gap": 0.60, "cost": 0.45, "risk": 0.35, "repetition": 0.55,
    },
    "auth_boundary": {
        "information_gain": 1.00, "impact": 0.80, "chain_unlock": 0.80,
        "evidence_gap": 0.80, "cost": 0.50, "risk": 0.45, "repetition": 0.60,
    },
    "rce_file": {
        "information_gain": 0.75, "impact": 1.35, "chain_unlock": 1.15,
        "evidence_gap": 0.75, "cost": 0.70, "risk": 0.85, "repetition": 0.65,
    },
    "sqli_data": {
        "information_gain": 0.85, "impact": 1.25, "chain_unlock": 1.00,
        "evidence_gap": 0.85, "cost": 0.65, "risk": 0.70, "repetition": 0.65,
    },
    "auth_bypass_idor": {
        "information_gain": 0.85, "impact": 1.25, "chain_unlock": 0.95,
        "evidence_gap": 0.90, "cost": 0.55, "risk": 0.55, "repetition": 0.65,
    },
    "ssrf_internal": {
        "information_gain": 1.05, "impact": 1.15, "chain_unlock": 1.25,
        "evidence_gap": 0.80, "cost": 0.60, "risk": 0.65, "repetition": 0.60,
    },
    "exploit_chain": {
        "information_gain": 0.65, "impact": 1.35, "chain_unlock": 1.50,
        "evidence_gap": 0.70, "cost": 0.70, "risk": 0.70, "repetition": 0.70,
    },
    "verification_proof": {
        "information_gain": 0.55, "impact": 1.05, "chain_unlock": 0.60,
        "evidence_gap": 1.45, "cost": 0.60, "risk": 0.35, "repetition": 0.65,
    },
    "report": {
        "information_gain": 0.30, "impact": 0.95, "chain_unlock": 0.35,
        "evidence_gap": 1.35, "cost": 0.55, "risk": 0.20, "repetition": 0.75,
    },
}

FORMULA = ("w_info*information_gain + w_impact*impact + w_chain*chain_unlock"
           " + w_gap*evidence_gap - w_cost*cost - w_risk*risk - w_repeat*repetition")

_SHORT_NAMES: dict[str, str] = {
    "information_gain": "IG", "impact": "IMP", "chain_unlock": "CH",
    "evidence_gap": "GAP", "cost": "cost", "risk": "risk", "repetition": "REP",
}

#: States that mean "do not propose again" (kept local so this module can be
#: imported without info_value; mirrors info_value.CLOSED_STATES).
CLOSED_STATES: frozenset[str] = frozenset({
    "blocked", "done", "completed", "complete", "success", "succeeded",
    "failed", "failure", "error", "expired", "cancelled", "canceled",
    "refuted", "falsified", "superseded", "archived", "closed", "rejected",
    "discarded", "skipped", "invalid", "stale",
})
_ACTIVE_STATES: frozenset[str] = frozenset({"open", "running", "claimed", "pending", "new", ""})
_DONE_STATES: frozenset[str] = frozenset({
    "done", "completed", "complete", "success", "succeeded", "finished"})
_FAILED_STATES: frozenset[str] = frozenset({
    "failed", "failure", "error", "expired", "blocked", "cancelled", "canceled",
    "refuted", "falsified", "timeout"})

#: Max history / candidates read from the store (bounded planner latency).
MAX_INTENTS = 160
MAX_FACTS = 120
MAX_FINDINGS = 120
MAX_HYPOTHESES = 80
MAX_CHAINS = 60
MAX_EXCHANGES = 200
MAX_CONTEXT_ITEMS = 120


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _now_iso() -> str:
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            got = json.loads(value)
            if isinstance(got, Mapping):
                return dict(got)
    return {}


def _seq(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return []


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _clamp(value: Any, lo: float = 0.0, hi: float = 1.0) -> float:
    n = _num(value)
    if n is None:
        n = lo
    return max(lo, min(hi, n))


def _clean(value: Any) -> str:
    return " ".join(str(value or "").split())


def _clip(value: Any, limit: int = 120) -> str:
    text = _clean(value)
    if limit <= 0:
        return ""
    return text if len(text) <= limit else text[: max(0, limit - 1)].rstrip() + "…"


def _norm_key(text: Any) -> str:
    """Same normalisation as ``info_value._norm_key`` so history keys align."""
    low = re.sub(r"[\s\"'`]+", " ", str(text or "").lower()).strip()
    return low[:200]


def _norm_text(text: Any) -> str:
    return _clean(text).lower()


def _unit_opt(cand: Mapping[str, Any], names: Sequence[str]) -> float | None:
    for name in names:
        if name not in cand:
            continue
        got = _num(cand.get(name))
        if got is not None:
            return _clamp(got)
    return None


def _first_num(cand: Mapping[str, Any], names: Sequence[str]) -> float | None:
    for name in names:
        got = _num(cand.get(name))
        if got is not None:
            return got
    return None


def _first_str(cand: Mapping[str, Any], names: Sequence[str]) -> str:
    for name in names:
        value = cand.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _ms_unit(ms: float) -> float:
    try:
        return _clamp(math.log1p(max(0.0, float(ms))) / math.log1p(60_000.0))
    except Exception:                                            # noqa: BLE001
        return 0.5


_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.:/-]*", re.I)
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")
_STOP_WORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "into", "then", "than",
    "via", "use", "using", "try", "check", "test", "make", "get", "set", "run",
    "on", "in", "of", "to", "a", "an", "is", "be", "by", "or", "it", "as", "at",
    "http", "https", "www", "com", "html", "php", "jsp", "asp", "json",
})


def _tokens(text: Any) -> set[str]:
    """ASCII words/URL parts + CJK bigrams (for chain-step / hypothesis overlap)."""
    low = str(text or "").lower()
    out: set[str] = set()
    for match in _WORD_RE.findall(low):
        word = match.strip("._-/:")
        if len(word) >= 2 and word not in _STOP_WORDS:
            out.add(word)
        for part in re.split(r"[._/:]+", word):
            if len(part) >= 2 and part not in _STOP_WORDS:
                out.add(part)
    for run in _CJK_RE.findall(low):
        for i in range(len(run) - 1):
            out.add(run[i:i + 2])
    return out


def _overlap(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if not inter:
        return 0.0
    return _clamp(inter / max(1.0, min(len(a), len(b)) * 0.75))


# --------------------------------------------------------------------------- #
# scenario keywords
# --------------------------------------------------------------------------- #
def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.I) for p in patterns)


_SCENARIO_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "anonymous_recon": _rx(
        r"匿名|未登录|未认证",
        r"信息收集|资产发现|指纹(?:识别|探测)?",
        r"目录扫描|路径扫描|子域(?:名)?",
        r"端点(?:清单|发现|枚举|探测)|入口清单",
        r"爬虫|爬取|侦察|枚举",
        r"discover|harvest|spider|crawl|recon|fingerprint|subdomain|wordlist",
        r"directory\s+(?:scan|listing|brute)|endpoint\s+(?:list|discover|enum)",
        r"robots\.txt|sitemap|asset\s+discovery|surface\s+enum",
    ),
    "auth_boundary": _rx(
        r"登录|登陆|认证|鉴权|会话|登录态",
        r"凭据|凭证|密码|口令|验证码|令牌",
        r"会话固定|csrf|oauth|sso",
        r"\bjwt\b|\bcookie\b|\bsession\b|\blogin\b",
        r"sign[\s-]?in|authenticat|credential|password|passwd|\btoken\b",
        r"2fa|mfa|captcha|weak\s*pass",
        r"\b401\b|\b403\b|登录失败|认证失败|账号",
    ),
    "rce_file": _rx(
        r"\brce\b|命令执行|代码执行|远程执行",
        r"任意文件|文件读取|文件上传|文件写入",
        r"上传(?:点|漏洞|接口|功能)?|下载(?:接口|文件)?",
        r"路径穿越|目录穿越|路径遍历|文件包含",
        r"模板注入|表达式注入|反序列化|命令注入|代码注入",
        r"webshell|\blfi\b|\brfi\b|\bssti\b|shell",
        r"template\s*injection|command\s*injection|code\s*execution",
        r"file\s*(?:upload|read|write|download|include)|path\s*traversal|"
        r"deseriali[sz]|backup\s*file|备份文件",
        r"(?:读取|查看|下载).{0,8}(?:/etc/passwd|/flag|配置文件|源码|任意文件)",
    ),
    "sqli_data": _rx(
        r"\bsql(?:i|注入)?\b|sql\s*注入",
        r"注入(?:点|漏洞|参数)?|联合查询|盲注",
        r"布尔注入|报错注入|时间注入",
        r"数据库|数据表|用户表|拖库",
        r"\bdump\b|union\s+select|information_schema|order\s+by",
        r"select\s+.+\s+from",
        r"mysql|postgres|sqlite|mssql|oracle\s+db|database",
        r"(?:读取|导出|窃取).{0,10}(?:数据库|数据表|用户表|information_schema)",
    ),
    "auth_bypass_idor": _rx(
        r"\bidor\b|越权|水平越权|垂直越权",
        r"权限绕过|未授权访问|访问控制|权限提升|提权",
        r"privilege\s*(?:escalation|bypass)|auth(?:orization)?\s*bypass",
        r"access\s*control|unauthori[sz]ed|broken\s*access|role\s*(?:bypass|check)",
        r"admin\s*(?:panel|access|后台)|对象引用",
        r"篡改.{0,6}(?:id|uid|role|jwt|cookie)",
        r"(?:绕过|突破).{0,10}(?:认证|鉴权|权限|授权)",
    ),
    "ssrf_internal": _rx(
        r"\bssrf\b|服务端请求伪造",
        r"内网|内网探测|内网服务|横向(?:移动)?",
        r"云元数据|元数据|169\.254\.169\.254|127\.0\.0\.1|localhost",
        r"gopher|dict://|file://|metadata",
        r"internal\s+(?:network|service|host)|pivot|回连|反连|带外",
        r"\boast\b|\bdnslog\b|callback",
        r"url\s*(?:参数|fetch|请求)|代理访问|读取本机|本地端口",
    ),
    "exploit_chain": _rx(
        r"攻击链|利用链|链路|组合拳|组合利用|链式",
        r"深入利用|打穿|原语|primitive",
        r"\bchain\b|\bpivot\b|横向移动|getshell|mainline",
        r"升级利用|扩大影响|precondition|后置利用",
        r"前置条件|前置步骤|利用下一步",
    ),
    "verification_proof": _rx(
        r"验证|复现|证明|证据|实证|确认",
        r"独立复现|交叉验证|影响证明|可复现",
        r"verify|verification|reproduce|reproduction",
        r"\bproof\b|evidence|confirm(?:ed)?|observed|impact\s*proven",
        r"观测|观察到",
    ),
    "report": _rx(
        r"报告|汇总|总结|结论输出",
        r"结论落盘|收口|交付|归档|提交报告",
        r"final\s*report|\breport\b|writeup|remediation|修复建议",
    ),
}

#: Bucket weights for detection: goal is the strongest prior, then findings /
#: chains / hypotheses, then facts / recent intents.  Candidates are a weak
#: fallback so detection also works for a bare candidate list.
_DETECT_BUCKET_WEIGHTS: dict[str, float] = {
    "goal": 1.80,
    "findings": 1.50,
    "chains": 1.10,
    "hypotheses": 0.95,
    "facts": 0.85,
    "intents": 0.65,
    "candidates": 0.55,
}

#: Stage priors (solver_controller stage / task phase).
_STAGE_BIAS: dict[str, dict[str, float]] = {
    "recon": {"anonymous_recon": 0.90, "auth_boundary": 0.10},
    "exploit": {"exploit_chain": 0.35, "rce_file": 0.05},
    "verify": {"verification_proof": 1.10},
    "wrapup": {"report": 1.70, "verification_proof": 0.20},
}

#: Low-value repeated enumeration: generic path/param breadth, not a targeted
#: single action (a targeted "probe /admin for IDOR" is not enumeration).
_ENUMERATION_RE = re.compile(
    r"枚举|遍历|批量(?:探测|扫描|请求|枚举)|扫目录|目录扫描|子域(?:名)?(?:枚举|爆破|扫描)|"
    r"路径(?:扫描|爆破|枚举)|爬虫|爬取|字典(?:爆破|扫描)|换参数值|继续换参数|"
    r"更多(?:路径|端点|接口|参数|目录|子域)|其他(?:路径|端点|接口|参数|目录)|"
    r"fuzz\w*|wordlist|dirb|gobuster|ffuf|brute[-\s]?force|"
    r"(?:继续|再|进一步)?(?:找|猜|扫|探测|发现|收集).{0,10}(?:路径|端点|接口|目录|子域|入口)|"
    r"(?:尝试|探测|测试).{0,10}(?:更多|其他|其它|不同|新).{0,6}(?:路径|端点|接口|参数|目录)|"
    r"\b(?:enumerat\w*|directory\s+(?:scan|brute)|subdomain\s+(?:enum|scan|brute)|"
    r"scan\s+(?:more\s+)?(?:paths|directories|endpoints|subdomains)|"
    r"discover\s+(?:more\s+)?(?:endpoints|paths|directories)|"
    r"list\s+(?:more\s+)?(?:endpoints|paths|directories)|"
    r"crawl\w*|spider\w*|harvest\w*|"
    r"(?:try|test|probe)\s+(?:more|other|additional|different)\s+"
    r"(?:paths|endpoints|params|parameters|values|payloads?))\b",
    re.I,
)
_ENUMERATION_TECHNIQUES: frozenset[str] = frozenset({
    "recon", "reconnaissance", "enum", "enumeration", "scan", "scanner",
    "dirscan", "dir_scan", "fuzz", "fuzzing", "crawl", "crawler", "spider",
    "discovery", "subdomain", "subdomains", "wordlist", "bruteforce",
    "brute_force", "path_enum",
})

_HIGH_RISK_RE = re.compile(
    r"rm\s+-[a-z]*r[a-z]*f|drop\s+table|truncate\s+table|shutdown|reboot|poweroff|"
    r"format\s+[a-z]:|dd\s+if=|mkfs|mass\s+delete|brute[-\s]?force|password\s+spray|"
    r"ddos|denial[-\s]?of[-\s]?service|删库|批量删除|格式化|关机|重启|暴力破解|爆破|洪水",
    re.I,
)
_RISK_RE = re.compile(
    r"\b(delete|remove|drop|truncate|reset|overwrite|upload|write|modify|update|create|"
    r"post|put|patch|execute|exec|command|shell|sudo|chmod|chown|kill|fuzz|scan)\b|"
    r"删除|清空|覆盖|上传|写入|修改|重置|批量|模糊测试|扫描",
    re.I,
)
_SAFE_RE = re.compile(
    r"\b(get|head|read|view|list|check|probe|inspect|fetch|download|status|health)\b|"
    r"查看|读取|检查|探测|查询|获取|列出|确认",
    re.I,
)
_IMPACT_RE = re.compile(
    r"flag|目标物|读取|导出|dump|泄露|证明|影响|impact|takeover|getshell|"
    r"任意文件|敏感|数据|管理员|admin|越权|执行|命令|rce|上传|写入|读|获取|访问|"
    r"credential|secret|token|权限|shell|exfil|exfiltrat",
    re.I,
)
_VERIFY_RE = re.compile(
    r"验证|复现|证明|证据|实证|独立复现|观测|观察|verify|reproduce|reproduction|"
    r"proof|evidence|confirm|observed|impact\s*proven|可复现",
    re.I,
)
_CHAIN_TEXT_RE = re.compile(
    r"下一步|随后|然后|利用.{0,12}(?:原语|已确认|发现)|基于.{0,12}(?:原语|发现)|"
    r"升级|扩大|横向|pivot|chain|getshell|拿\s*flag|读取.{0,8}flag|取出|交付|"
    r"用.{0,12}(?:读|取|拿).{0,8}(?:数据|目标|flag)",
    re.I,
)

_GAP_KIND_GAP: dict[str, float] = {
    "candidate_finding": 0.85,
    "verified_impact": 0.85,
    "incomplete_chain": 0.70,
    "negative_alternative": 0.45,
    "matrix_outlier": 0.45,
    "report_gap": 0.90,
}
_SEVERITY_IMPACT: dict[str, float] = {
    "critical": 0.95, "high": 0.82, "medium": 0.58, "low": 0.32, "info": 0.15,
    "informational": 0.15,
}

_FINDING_CLOSED_STATUS: frozenset[str] = frozenset({
    "closed", "discarded", "false_positive", "false-positive", "duplicate",
    "fixed", "resolved", "merged", "not_reproduced", "not-reproduced",
})


# --------------------------------------------------------------------------- #
# public helpers
# --------------------------------------------------------------------------- #
def normalize_scenario(value: Any) -> str:
    """Normalise a scenario name/alias; unknown values return ``""``."""
    raw = str(value or "").strip().lower().replace(" ", "_")
    if raw in SCENARIO_WEIGHTS:
        return raw
    return SCENARIO_ALIASES.get(raw, "")


def scenario_label(value: Any) -> str:
    name = normalize_scenario(value)
    return SCENARIO_LABELS.get(name, str(value or ""))


def weights_for(scenario: Any, overrides: Mapping[str, Any] | None = None) -> dict[str, float]:
    """Return a copy of the scenario weights, optionally overridden per component."""
    name = normalize_scenario(scenario) or DEFAULT_SCENARIO
    out = dict(SCENARIO_WEIGHTS.get(name) or DEFAULT_WEIGHTS)
    if isinstance(overrides, Mapping):
        for alias, target in COMPONENT_ALIASES.items():
            if alias in overrides and target not in overrides:
                got = _num(overrides.get(alias))
                if got is not None and got >= 0:
                    out[target] = got
        for key in out:
            got = _num(overrides.get(key))
            if got is not None and got >= 0:
                out[key] = got
    return out


def is_low_value_enumeration(candidate: Mapping[str, Any] | str | None) -> bool:
    """True when the candidate looks like generic breadth enumeration.

    A targeted single action (e.g. "probe /admin/export as user B") is **not**
    enumeration; only path/param/subdomain breadth or explicit fuzz/brute/crawl
    directions are flagged.  Repetition pressure is applied separately.
    """
    if isinstance(candidate, Mapping):
        text = _candidate_text(candidate)
        tech = str(candidate.get("technique") or candidate.get("family") or "").strip().lower()
    else:
        text = str(candidate or "")
        tech = ""
    if tech in _ENUMERATION_TECHNIQUES:
        return True
    return bool(_ENUMERATION_RE.search(text))


# --------------------------------------------------------------------------- #
# candidate text
# --------------------------------------------------------------------------- #
_TEXT_FIELDS = (
    "summary", "action", "title", "text", "description", "detail", "hypothesis",
    "claim", "name", "objective", "goal", "minimal_test", "technique", "target",
    "url", "path", "endpoint", "command", "gap_reason", "action_hint",
)
_PAYLOAD_TEXT_FIELDS = ("summary", "action", "title", "text", "description",
                        "detail", "hypothesis", "technique", "target", "url", "path")


def _candidate_text(cand: Mapping[str, Any]) -> str:
    parts: list[str] = []
    seen: set[str] = set()
    for name in _TEXT_FIELDS:
        value = cand.get(name)
        if isinstance(value, str) and value.strip():
            text = _clean(value)
            if text not in seen:
                seen.add(text)
                parts.append(text)
    if not parts:
        payload = _mapping(cand.get("payload"))
        for name in _PAYLOAD_TEXT_FIELDS:
            value = payload.get(name)
            if isinstance(value, str) and value.strip():
                text = _clean(value)
                if text not in seen:
                    seen.add(text)
                    parts.append(text)
    if not parts and isinstance(cand.get("id"), (str, int)):
        parts.append(str(cand.get("id")))
    return " ".join(parts)[:4000]


def _candidate_state(cand: Mapping[str, Any]) -> str:
    return str(cand.get("state") or cand.get("status") or "").strip().lower()


def _eligible(cand: Mapping[str, Any], state: str) -> tuple[bool, str]:
    if state in CLOSED_STATES:
        return False, f"state={state}（已结束，不再派发）"
    return True, ""


# --------------------------------------------------------------------------- #
# context
# --------------------------------------------------------------------------- #
def _empty_context(tid: str = "") -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "goal": "",
        "title": "",
        "stage": "",
        "stage_source": "",
        "tick": 0,
        "round": 0,
        "intents": [],
        "facts": [],
        "findings": [],
        "hypotheses": [],
        "chains": [],
        "mainline": {},
        "report": {"present": False, "pending": False, "ready": False,
                   "report_id": 0, "generated_at": "", "last_error": ""},
        "auth": {"exchanges": 0, "denied": 0, "login_paths": 0, "login_ok": 0,
                 "credentials": 0},
        "history": {"keys": {}, "techniques": {}, "families": {},
                    "completed_keys": [], "blocked_keys": [],
                    "failures_by_key": {}, "failures_by_technique": {},
                    "tool_stats": {}, "total_intents": 0},
        "errors": [],
    }


def _family_of_text(text: Any, payload: Mapping[str, Any] | None = None) -> str:
    """Path family with the same semantics as intent_churn (best effort)."""
    with contextlib.suppress(Exception):
        from qsight.core import intent_churn as _ic

        fam = str(_ic.family_of(text, payload) or "").strip().lower()
        if fam:
            return fam
    with contextlib.suppress(Exception):
        paths = re.findall(r"/[A-Za-z0-9_\-./]+", str(text or ""))
        if paths:
            return _norm_key(paths[0])
    return ""


def _build_history(intents: Sequence[Mapping[str, Any]],
                   failures_by_key: Mapping[str, Any] | None = None,
                   failures_by_technique: Mapping[str, Any] | None = None,
                   tool_stats: Mapping[str, Any] | None = None) -> dict[str, Any]:
    keys: Counter[str] = Counter()
    techs: Counter[str] = Counter()
    fams: Counter[str] = Counter()
    completed: set[str] = set()
    blocked: set[str] = set()
    for it in intents:
        if not isinstance(it, Mapping):
            continue
        summary = str(it.get("summary") or "")
        key = _norm_key(summary)
        tech = str(it.get("technique") or "").strip().lower()
        fam = _family_of_text(summary, _mapping(it.get("payload")))
        state = str(it.get("state") or "").strip().lower()
        if key:
            keys[key] += 1
            if state in _DONE_STATES:
                completed.add(key)
            if state == "blocked":
                blocked.add(key)
        if tech:
            techs[tech] += 1
        if fam:
            fams[fam] += 1
    return {
        "keys": dict(keys),
        "techniques": dict(techs),
        "families": dict(fams),
        "completed_keys": sorted(completed),
        "blocked_keys": sorted(blocked),
        "failures_by_key": dict(failures_by_key or {}),
        "failures_by_technique": dict(failures_by_technique or {}),
        "tool_stats": dict(tool_stats or {}),
        "total_intents": len(intents),
    }


def context_from_signals(signals: Mapping[str, Any] | None, *,
                         goal: str = "", stage: str = "") -> dict[str, Any]:
    """Adapt an ``info_value.collect_signals`` document to a scenario context.

    Pure and failure tolerant; never mutates ``signals``.
    """
    sig = signals if isinstance(signals, Mapping) else {}
    tid = str(sig.get("task_id") or "")
    ctx = _empty_context(tid)
    ctx["goal"] = _clean(goal or sig.get("goal") or "")
    ctx["stage"] = str(stage or sig.get("stage") or "").strip().lower()
    ctx["stage_source"] = "arg" if stage else ("signals" if sig.get("stage") else "")

    facts_sec = sig.get("facts") if isinstance(sig.get("facts"), Mapping) else {}
    for bucket in ("active", "stale"):
        for raw in _seq(facts_sec.get(bucket)):
            item = _mapping(raw)
            ctx["facts"].append({
                "id": item.get("id"),
                "state": str(item.get("state") or bucket),
                "summary": str(item.get("summary") or ""),
                "detail": str(item.get("detail") or ""),
            })
    facts_sec_list = sig.get("facts") if isinstance(sig.get("facts"), list) else []
    for raw in _seq(facts_sec_list):
        item = _mapping(raw)
        ctx["facts"].append({"id": item.get("id"), "state": "active",
                             "summary": str(item.get("summary") or ""),
                             "detail": str(item.get("detail") or "")})

    fsec = sig.get("findings") if isinstance(sig.get("findings"), Mapping) else {}
    raw_findings = list(_seq(fsec.get("items")))
    if not raw_findings:
        raw_findings = list(_seq(fsec.get("open"))) + list(_seq(fsec.get("resolved")))
    for raw in raw_findings:
        item = _mapping(raw)
        ctx["findings"].append({
            "id": item.get("id"),
            "title": str(item.get("title") or ""),
            "severity": str(item.get("severity") or ""),
            "status": str(item.get("status") or ""),
            "impact_state": str(item.get("impact_state") or ""),
            "verify_state": str(item.get("verify_state") or ""),
            "evidence": str(item.get("evidence") or ""),
            "vulnclass": str(item.get("vulnclass") or ""),
            "chain_id": item.get("chain_id") or 0,
            "finding_id": item.get("id") or 0,
            "has_report": bool(item.get("has_report")),
        })

    hsec = sig.get("hypotheses")
    hlist: list[Any] = []
    if isinstance(hsec, Mapping):
        hlist = list(_seq(hsec.get("items")))
    else:
        hlist = list(_seq(hsec))
    for raw in hlist:
        item = _mapping(raw)
        ctx["hypotheses"].append({
            "id": str(item.get("id") or ""),
            "hypothesis": str(item.get("hypothesis") or item.get("text") or ""),
            "status": str(item.get("status") or item.get("state") or "new"),
            "priority": _num(item.get("priority")),
            "confidence": _num(item.get("confidence")),
            "class": str(item.get("class") or item.get("technique") or ""),
        })

    actions = sig.get("actions") if isinstance(sig.get("actions"), Mapping) else {}
    intents: list[dict[str, Any]] = []
    for raw in _seq(actions.get("intents")):
        item = _mapping(raw)
        intents.append({
            "id": item.get("id"),
            "state": str(item.get("state") or ""),
            "summary": str(item.get("summary") or ""),
            "detail": str(item.get("detail") or "")[:400],
            "technique": str(item.get("technique") or ""),
            "payload": {},
        })
    ctx["intents"] = intents
    ctx["history"] = _build_history(
        intents,
        failures_by_key=_mapping(actions.get("failures_by_key")),
        failures_by_technique=_mapping(actions.get("failures_by_technique")),
        tool_stats=_mapping(actions.get("tool_stats")),
    )

    ch_sec = sig.get("chains") if isinstance(sig.get("chains"), Mapping) else {}
    for raw in _seq(ch_sec.get("items")):
        item = _mapping(raw)
        nxt = _mapping(item.get("next_step"))
        ctx["chains"].append({
            "id": item.get("id"),
            "state": str(item.get("state") or ""),
            "summary": str(item.get("summary") or ""),
            "remaining": int(_num(item.get("remaining")) or 0),
            "next_step": str(nxt.get("do") or ""),
            "blocked_on": str(item.get("blocked_on") or ""),
            "priority": _num(item.get("priority")),
        })

    rep = sig.get("report") if isinstance(sig.get("report"), Mapping) else {}
    if rep:
        ctx["report"] = {
            "present": bool(rep.get("present")),
            "pending": bool(rep.get("pending")),
            "ready": bool(rep.get("ready")),
            "report_id": int(_num(rep.get("report_id")) or 0),
            "generated_at": str(rep.get("generated_at") or ""),
            "last_error": str(rep.get("last_error") or "")[:200],
        }
    return ctx


def _active_fact_tokens(ctx: Mapping[str, Any]) -> set[str]:
    out: set[str] = set()
    for fact in _seq(ctx.get("facts")):
        if not isinstance(fact, Mapping):
            continue
        state = str(fact.get("state") or "open").strip().lower()
        if state in ("stale", "refuted", "expired", "invalid"):
            continue
        out |= _tokens(f"{fact.get('summary') or ''} {fact.get('detail') or ''}")
    return out


def _open_hypotheses(ctx: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for h in _seq(ctx.get("hypotheses")):
        if not isinstance(h, Mapping):
            continue
        state = str(h.get("status") or "new").strip().lower()
        if state in ("confirmed", "falsified", "refuted", "blocked", "superseded",
                     "closed", "done"):
            continue
        out.append(dict(h))
    return out


def _chain_hints(ctx: Mapping[str, Any]) -> list[str]:
    hints: list[str] = []
    for chain in _seq(ctx.get("chains")):
        if not isinstance(chain, Mapping):
            continue
        state = str(chain.get("state") or "").strip().lower()
        if state in ("done", "closed", "completed", "failed"):
            continue
        if int(_num(chain.get("remaining")) or 0) <= 0:
            continue
        for key in ("next_step", "summary", "blocked_on"):
            if str(chain.get(key) or "").strip():
                hints.append(str(chain.get(key)))
    ml = _mapping(ctx.get("mainline"))
    if ml:
        state = str(ml.get("status") or "").strip().lower()
        if state not in ("closed", "done", "completed"):
            for key in ("current_hypothesis", "goal"):
                if str(ml.get(key) or "").strip():
                    hints.append(str(ml.get(key)))
            for step in _seq(ml.get("steps")):
                if not isinstance(step, Mapping):
                    continue
                s_state = str(step.get("status") or "").strip().lower()
                if s_state in ("pending", "active", "open", "running"):
                    for key in ("action", "expected_evidence", "precondition"):
                        if str(step.get(key) or "").strip():
                            hints.append(str(step.get(key)))
    return [h for h in hints if h.strip()][:24]


def _finding_closed(f: Mapping[str, Any]) -> bool:
    status = str(f.get("status") or "").strip().lower()
    impact = str(f.get("impact_state") or "").strip().lower()
    return status in _FINDING_CLOSED_STATUS or impact in (
        "impact-proven", "impact_proven", "impactproven", "proven")


def _finding_verified(f: Mapping[str, Any]) -> bool:
    verify = str(f.get("verify_state") or "").strip().lower()
    impact = str(f.get("impact_state") or "").strip().lower()
    status = str(f.get("status") or "").strip().lower()
    return (verify in ("verified", "confirmed", "proven")
            or impact in ("impact-proven", "impact_proven", "impactproven", "proven")
            or status in ("verified", "fixed"))


# --------------------------------------------------------------------------- #
# detection
# --------------------------------------------------------------------------- #
def _looks_like_info_signals(raw: Mapping[str, Any]) -> bool:
    if isinstance(raw.get("actions"), Mapping):
        return True
    facts = raw.get("facts")
    if isinstance(facts, Mapping) and "counts" in facts:
        return True
    hyps = raw.get("hypotheses")
    if isinstance(hyps, Mapping) and "items" in hyps:
        return True
    return False


def _bucket_texts(ctx: Mapping[str, Any],
                  candidates: Sequence[Mapping[str, Any]] | None = None) -> list[tuple[str, str]]:
    goal = f"{ctx.get('goal') or ''} {ctx.get('title') or ''}".strip()
    findings = " ".join(
        f"{f.get('title') or ''} {f.get('evidence') or ''} {f.get('vulnclass') or ''} "
        f"{f.get('impact_state') or ''} {f.get('verify_state') or ''}"
        for f in _seq(ctx.get("findings")) if isinstance(f, Mapping))
    facts = " ".join(
        f"{f.get('summary') or ''} {f.get('detail') or ''}"
        for f in _seq(ctx.get("facts")) if isinstance(f, Mapping)
        and str(f.get("state") or "open").lower() not in ("stale", "refuted", "expired", "invalid"))
    hyps = " ".join(
        f"{h.get('hypothesis') or ''} {h.get('class') or ''}"
        for h in _seq(ctx.get("hypotheses")) if isinstance(h, Mapping))
    intents = " ".join(
        f"{i.get('summary') or ''} {i.get('detail') or ''} {i.get('technique') or ''}"
        for i in _seq(ctx.get("intents"))[:24] if isinstance(i, Mapping))
    chains = " ".join(_chain_hints(ctx))
    cand_text = " ".join(_candidate_text(c) for c in (candidates or [])[:24]
                         if isinstance(c, Mapping))
    return [("goal", goal), ("findings", findings), ("chains", chains),
            ("hypotheses", hyps), ("facts", facts), ("intents", intents),
            ("candidates", cand_text)]


def _pattern_hits(patterns: Sequence[re.Pattern[str]], text: str) -> list[str]:
    if not text:
        return []
    hits: list[str] = []
    for pat in patterns:
        with contextlib.suppress(Exception):
            match = pat.search(text)
            if match:
                hit = _clean(match.group(0)).lower()
                if hit and hit not in hits:
                    hits.append(hit)
    return hits


def _state_biases(ctx: Mapping[str, Any]) -> tuple[dict[str, float], list[str]]:
    biases: dict[str, float] = {}
    evidence: list[str] = []

    def add(name: str, value: float, why: str = "") -> None:
        biases[name] = biases.get(name, 0.0) + float(value)
        if why:
            evidence.append(why)

    stage = str(ctx.get("stage") or "").strip().lower()
    for name, value in _STAGE_BIAS.get(stage, {}).items():
        add(name, value, f"stage={stage} → {name} +{value:.2f}")

    findings = [f for f in _seq(ctx.get("findings")) if isinstance(f, Mapping)]
    open_f = [f for f in findings if not _finding_closed(f)]
    verify_f = [f for f in open_f if not _finding_verified(f)]
    verified_f = [f for f in findings if _finding_verified(f)]
    report = _mapping(ctx.get("report"))
    report_ready = bool(report.get("ready"))
    report_pending = bool(report.get("pending"))
    report_present = bool(report.get("present"))

    if verify_f:
        add("verification_proof", 0.42,
            f"{len(verify_f)} 条 finding 尚未验证/证明 → verification_proof +0.42")
    if findings and not open_f and verified_f and not report_ready:
        add("report", 0.45,
            f"{len(verified_f)} 条已验证 finding 尚未形成报告 → report +0.45")
    if verified_f and not report_ready:
        add("report", 0.30, "verified finding 缺报告 → report +0.30")
    if report_pending:
        add("report", 0.90, "report_pending=true → report +0.90")
    if report_present and not report_ready:
        add("report", 0.30, "报告存在但未就绪 → report +0.30")

    chains = [c for c in _seq(ctx.get("chains")) if isinstance(c, Mapping)]
    open_chains = [c for c in chains
                   if str(c.get("state") or "").lower() not in ("done", "closed", "completed", "failed")
                   and int(_num(c.get("remaining")) or 0) > 0]
    if open_chains:
        add("exploit_chain", 0.55,
            f"{len(open_chains)} 条未完成利用链（尚有步骤） → exploit_chain +0.55")
    ml = _mapping(ctx.get("mainline"))
    if ml and str(ml.get("status") or "").lower() not in ("closed", "done", "completed"):
        add("exploit_chain", 0.38, "主线 active → exploit_chain +0.38")
        pending_steps = [s for s in _seq(ml.get("steps")) if isinstance(s, Mapping)
                         and str(s.get("status") or "").lower() in ("pending", "active", "open", "running")]
        if pending_steps:
            add("exploit_chain", 0.15,
                f"主线待执行步骤 {len(pending_steps)} → exploit_chain +0.15")

    auth = _mapping(ctx.get("auth"))
    if (int(_num(auth.get("login_paths")) or 0) > 0
            or int(_num(auth.get("denied")) or 0) > 0
            or int(_num(auth.get("credentials")) or 0) > 0):
        add("auth_boundary", 0.30, "存在登录入口/401-403/凭据 → auth_boundary +0.30")
        if int(_num(auth.get("denied")) or 0) > 0 and not int(_num(auth.get("login_ok")) or 0):
            add("auth_boundary", 0.15, "认证失败且未成功登录 → auth_boundary +0.15")

    total = (len(_seq(ctx.get("facts"))) + len(findings)
             + len(_seq(ctx.get("intents"))))
    if stage in ("", "recon") and not open_f and not open_chains and total <= 4:
        # Small prior only: a single explicit domain keyword hit must be able to
        # outrank the "fresh task" default (e.g. one IDOR intent in a new task).
        add("anonymous_recon", 0.28, f"早期探索（尚无 findings/链，信号 {total} 条） → anonymous_recon +0.28")
    return biases, evidence


def detect_scenario(context: Mapping[str, Any] | None = None, *,
                    goal: str = "", stage: str = "", explicit: str = "",
                    candidates: Iterable[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Detect the current scenario with an explainable, deterministic score.

    ``context`` may be a scenario context or an ``info_value`` signals mapping
    (auto-adapted).  ``explicit`` wins over detection when it names a valid
    scenario / alias.
    """
    raw = context if isinstance(context, Mapping) else {}
    if raw and _looks_like_info_signals(raw):
        ctx = context_from_signals(raw, goal=goal, stage=stage)
    else:
        ctx = dict(raw)
    if goal:
        ctx["goal"] = _clean(goal)
    if stage:
        ctx["stage"] = str(stage).strip().lower()
        ctx["stage_source"] = "arg"
    cand_list = [c for c in (candidates or []) if isinstance(c, Mapping)]

    scores: dict[str, float] = {name: 0.0 for name in SCENARIOS}
    hit_evidence: dict[str, list[str]] = {name: [] for name in SCENARIOS}
    buckets = _bucket_texts(ctx, cand_list)
    for name in SCENARIOS:
        pats = _SCENARIO_PATTERNS[name]
        for bucket, text in buckets:
            weight = _DETECT_BUCKET_WEIGHTS.get(bucket, 0.5)
            hits = _pattern_hits(pats, text)
            if not hits:
                continue
            contribution = weight * min(1.0, 0.45 + 0.20 * len(hits))
            scores[name] += contribution
            hit_evidence[name].append(
                f"{bucket} 命中「{'/'.join(hits[:3])}」 → +{contribution:.2f}")

    biases, bias_evidence = _state_biases(ctx)
    for name, value in biases.items():
        if name in scores:
            scores[name] += value

    forced = normalize_scenario(explicit)
    stage_name = str(ctx.get("stage") or "").strip().lower()
    # Terminal stages are authoritative: once the controller is in verify /
    # wrapup, a domain keyword in the goal must not pull the weights back to
    # recon/exploit.  The domain scenario still appears in ``secondary``.
    stage_forced = ""
    if not forced:
        if stage_name == "wrapup":
            stage_forced = "report"
        elif stage_name == "verify":
            stage_forced = "verification_proof"
    evidence: list[str] = []
    if forced:
        primary = forced
        confidence = 1.0
        evidence = [f"显式指定场景 {forced}"]
        order = [forced] + [s for s in sorted(SCENARIOS, key=lambda n: -scores[n]) if s != forced]
    elif stage_forced:
        primary = stage_forced
        confidence = _clamp(0.62 + 0.18 * min(1.0, scores.get(stage_forced, 0.0) / 2.0))
        evidence = ([f"stage={stage_name} → {stage_forced}"] +
                    hit_evidence.get(stage_forced, [])[:2] +
                    [e for e in bias_evidence if stage_forced in e][:1])
        order = [stage_forced] + [s for s in sorted(SCENARIOS, key=lambda n: -scores[n])
                                  if s != stage_forced]
    else:
        order = sorted(SCENARIOS, key=lambda n: -scores[n])
        primary = order[0]
        top = scores[primary]
        total = sum(max(0.0, v) for v in scores.values())
        if top <= 0.05:
            # No positive signal: stage prior / safe default.
            if str(ctx.get("stage") or "").lower() == "wrapup":
                primary = "report"
            elif str(ctx.get("stage") or "").lower() == "verify":
                primary = "verification_proof"
            elif str(ctx.get("stage") or "").lower() == "exploit":
                primary = "exploit_chain"
            else:
                primary = DEFAULT_SCENARIO
            confidence = 0.10
            evidence = ["无显著场景关键词，按阶段先验/默认场景回退"]
        else:
            confidence = _clamp(top / total if total > 0 else 0.5)
            evidence = (hit_evidence.get(primary, [])[:3]
                        + [e for e in bias_evidence if primary in e][:2])

    secondary = [s for s in order[1:4] if scores.get(s, 0.0) >= 0.25][:3]
    margin = round(scores.get(order[0], 0.0) - scores.get(order[1], 0.0), 4) if len(order) > 1 else 0.0
    return {
        "schema": SCHEMA_VERSION,
        "primary": primary,
        "label": SCENARIO_LABELS.get(primary, primary),
        "secondary": secondary,
        "confidence": round(float(confidence), 4),
        "margin": margin,
        "scores": {k: round(float(v), 4) for k, v in scores.items()},
        "evidence": [_clip(x, 180) for x in evidence[:5]],
        "all_evidence": {k: [_clip(x, 160) for x in v[:3]]
                         for k, v in hit_evidence.items() if v},
        "stage": str(ctx.get("stage") or ""),
        "forced": bool(forced),
        "stage_forced": bool(stage_forced),
        "weights": weights_for(primary),
    }


def summarize_decision(decision: Mapping[str, Any] | None) -> dict[str, Any]:
    """Small JSON-safe digest of a detection decision."""
    if not isinstance(decision, Mapping):
        return {}
    return {
        "primary": str(decision.get("primary") or ""),
        "label": str(decision.get("label") or ""),
        "conf": float(_num(decision.get("confidence")) or 0.0),
        "secondary": list(decision.get("secondary") or [])[:3],
        "stage": str(decision.get("stage") or ""),
        "evidence": list(decision.get("evidence") or [])[:2],
    }


async def _get_setting(store: Any, key: str, default: Any = None) -> Any:
    if store is None:
        return default
    getter = getattr(store, "get_setting", None)
    if not callable(getter):
        return default
    with contextlib.suppress(Exception):
        got = await getter(key, default)
        if got is not None:
            return got
    return default


async def _fetchall(store: Any, sql: str, args: tuple[Any, ...],
                    errors: list[str] | None = None, name: str = "") -> list[dict[str, Any]]:
    if store is None:
        return []
    fetch = getattr(store, "_fetchall", None)
    if not callable(fetch):
        return []
    try:
        rows = await fetch(sql, args) or []
        out: list[dict[str, Any]] = []
        for r in rows:
            # store._fetchall returns sqlite3.Row objects (not Mapping subclasses).
            try:
                out.append(dict(r))
            except Exception:                                    # noqa: BLE001
                continue
        return out
    except Exception:                                            # noqa: BLE001
        if errors is not None:
            errors.append(name or "fetchall")
        return []


async def _fetchone(store: Any, sql: str, args: tuple[Any, ...]) -> dict[str, Any]:
    if store is None:
        return {}
    fetch = getattr(store, "_fetchone", None)
    if not callable(fetch):
        return {}
    with contextlib.suppress(Exception):
        row = await fetch(sql, args) or None
        if row is not None:
            try:
                return dict(row)
            except Exception:                                    # noqa: BLE001
                return {}
    return {}


def _stage_from_state(store_doc: Mapping[str, Any]) -> tuple[str, str]:
    """Extract (stage, source) from solver_controller / phase documents."""
    solver = _mapping(store_doc.get("solver"))
    for candidate in (solver.get("stage"),
                      _mapping(solver.get("last_tick")).get("stage")):
        name = str(candidate or "").strip().lower()
        if name in ("recon", "exploit", "verify", "wrapup"):
            return name, "solver_controller"
    phase = _mapping(store_doc.get("phase")).get("current")
    name = str(phase or "").strip().lower()
    if name in ("recon", "exploit", "verify", "wrapup"):
        return name, "phase"
    if name in ("verification", "verify"):
        return "verify", "phase"
    return "", ""


def _parse_mainline(raw: Any) -> dict[str, Any]:
    doc = _mapping(raw)
    current = _mapping(doc.get("current"))
    if not current:
        return {}
    steps: list[dict[str, Any]] = []
    for step in _seq(current.get("steps")):
        if not isinstance(step, Mapping):
            continue
        steps.append({
            "id": step.get("id") or step.get("step_id") or "",
            "action": str(step.get("action") or ""),
            "status": str(step.get("status") or "").strip().lower(),
            "expected_evidence": str(step.get("expected_evidence") or ""),
            "precondition": str(step.get("precondition") or ""),
        })
    return {
        "id": str(current.get("id") or ""),
        "status": str(current.get("status") or "").strip().lower(),
        "goal": str(current.get("goal") or ""),
        "current_hypothesis": str(current.get("current_hypothesis") or ""),
        "steps": steps[:20],
    }


async def collect_context(store: Any, task_id: Any, *, signals: Mapping[str, Any] | None = None,
                          stage: str = "", goal: str = "", title: str = "") -> dict[str, Any]:
    """Collect a bounded, failure-tolerant scenario context.

    When ``signals`` (an info_value signal document) is provided its facts /
    findings / hypotheses / intents / chains / report are reused; task goal,
    stage, report, auth and mainline metadata are still enriched from the store.
    """
    tid = str(task_id or "").strip()
    ctx = context_from_signals(signals, goal=goal, stage=stage) if signals else _empty_context(tid)
    errors: list[str] = list(ctx.get("errors") or [])
    ctx["task_id"] = tid or ctx.get("task_id") or ""
    if not tid or store is None:
        return ctx

    # ---- task row (goal/title/round) ----
    task_row = await _fetchone(
        store, "SELECT title, goal, scope, category, status, rounds, plan_rounds"
               " FROM tasks WHERE id=?", (tid,))
    if task_row:
        ctx["title"] = _clean(title or task_row.get("title") or ctx.get("title") or "")
        ctx["goal"] = _clean(goal or ctx.get("goal") or task_row.get("goal") or "")
        ctx["round"] = int(_num(task_row.get("rounds")) or 0)
        ctx["category"] = str(task_row.get("category") or "")
        ctx["scope"] = str(task_row.get("scope") or "")
    elif goal:
        ctx["goal"] = _clean(goal)

    # ---- solver state / phase / tick ----
    solver_doc = _mapping(await _get_setting(store, f"task.solver_controller.{tid}", None))
    phase_doc = _mapping(await _get_setting(store, f"task.phase.{tid}", None))
    if solver_doc:
        ctx["tick"] = int(_num(solver_doc.get("ticks")) or _num(
            _mapping(solver_doc.get("last_tick")).get("tick")) or 0)
        ctx["solver_history"] = [
            {"stage": str(h.get("stage") or ""), "action": str(h.get("action") or "")[:200],
             "tick": h.get("tick")}
            for h in _seq(solver_doc.get("history"))[-8:] if isinstance(h, Mapping)]
    if not stage:
        stage_, source = _stage_from_state({"solver": solver_doc, "phase": phase_doc})
        if stage_:
            ctx["stage"] = stage_
            ctx["stage_source"] = source

    # ---- report ----
    if not _mapping(ctx.get("report")).get("present"):
        rep_raw = _mapping(await _get_setting(store, f"task.report.{tid}", None))
        if rep_raw:
            present = bool(rep_raw.get("report_id") or rep_raw.get("generated_at")
                           or rep_raw.get("report_link") or rep_raw.get("report_path")
                           or rep_raw.get("updated_at"))
            pending = bool(rep_raw.get("report_pending"))
            ctx["report"] = {
                "present": present, "pending": pending,
                "ready": bool(present and not pending
                              and (rep_raw.get("report_id") or rep_raw.get("generated_at"))),
                "report_id": int(_num(rep_raw.get("report_id")) or 0),
                "generated_at": str(rep_raw.get("generated_at") or ""),
                "last_error": str(rep_raw.get("last_error") or "")[:200],
            }

    # ---- mainline ----
    ml_raw = await _get_setting(store, f"task.exploit_builder.{tid}", None)
    ml = _parse_mainline(ml_raw)
    if ml:
        ctx["mainline"] = ml

    # ---- auth surface ----
    if store is not None:
        auth = _mapping(ctx.get("auth"))
        try:
            ex_rows = await store._fetchall(
                "SELECT path, status FROM exchanges WHERE task_id=?"
                " ORDER BY id DESC LIMIT ?", (tid, MAX_EXCHANGES)) or []
            login_re = re.compile(
                r"login|signin|sign-in|sign_in|auth|oauth|token|session|sso|"
                r"dologin|passport|account", re.I)
            exchanges = len(ex_rows)
            denied = 0
            login_paths = 0
            login_ok = 0
            for row in ex_rows:
                d = dict(row)
                path = str(d.get("path") or "")
                status = int(_num(d.get("status")) or 0)
                if status in (401, 403):
                    denied += 1
                if login_re.search(path):
                    login_paths += 1
                    if status in (200, 302, 303):
                        login_ok += 1
            credentials = 0
            with contextlib.suppress(Exception):
                crow = await store._fetchone(
                    "SELECT COUNT(*) n FROM credentials WHERE task_id=?", (tid,))
                credentials = int(_num(_mapping(crow).get("n")) or 0)
            auth.update({
                "exchanges": exchanges, "denied": denied,
                "login_paths": login_paths, "login_ok": login_ok,
                "credentials": credentials,
            })
            ctx["auth"] = auth
        except Exception:                                        # noqa: BLE001
            errors.append("auth")

    # ---- If no signals were passed, read the core ledgers ourselves ----
    if signals is None:
        # intents
        intent_rows = await _fetchall(
            store,
            "SELECT id, state, summary, detail, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent' ORDER BY id DESC LIMIT ?",
            (tid, MAX_INTENTS), errors, "intents")
        intents: list[dict[str, Any]] = []
        for row in intent_rows:
            payload = _mapping(row.get("payload"))
            intents.append({
                "id": row.get("id"),
                "state": str(row.get("state") or ""),
                "summary": str(row.get("summary") or ""),
                "detail": str(row.get("detail") or "")[:400],
                "technique": str(payload.get("technique") or payload.get("family") or ""),
                "payload": payload,
            })
        ctx["intents"] = intents
        ctx["history"] = _build_history(intents)

        # facts
        fact_rows = await _fetchall(
            store,
            "SELECT id, state, summary, detail FROM exploration_nodes"
            " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT ?",
            (tid, MAX_FACTS), errors, "facts")
        ctx["facts"] = [{
            "id": r.get("id"), "state": str(r.get("state") or ""),
            "summary": str(r.get("summary") or ""),
            "detail": str(r.get("detail") or "")[:600],
        } for r in fact_rows]

        # findings
        find_rows = await _fetchall(
            store, "SELECT * FROM findings WHERE task_id=? ORDER BY id DESC LIMIT ?",
            (tid, MAX_FINDINGS), errors, "findings")
        ctx["findings"] = [{
            "id": r.get("id"), "title": str(r.get("title") or ""),
            "severity": str(r.get("severity") or ""),
            "status": str(r.get("status") or ""),
            "impact_state": str(r.get("impact_state") or ""),
            "verify_state": str(r.get("verify_state") or ""),
            "evidence": str(r.get("evidence") or "")[:600],
            "vulnclass": str(r.get("vulnclass") or ""),
            "has_report": bool(str(r.get("report") or "").strip()),
            "chain_id": r.get("chain_id") or 0,
            "finding_id": r.get("id") or 0,
        } for r in find_rows]

        # hypotheses (hypothesis engine setting)
        hyp_raw = await _get_setting(store, f"task.hypothesis_engine.{tid}", None)
        hyp_doc = _mapping(hyp_raw)
        hyp_items = hyp_doc.get("hypotheses") if "hypotheses" in hyp_doc else hyp_doc.get("items")
        ctx["hypotheses"] = [{
            "id": str(h.get("id") or ""),
            "hypothesis": str(h.get("hypothesis") or h.get("claim") or h.get("text") or ""),
            "status": str(h.get("status") or "new"),
            "priority": _num(h.get("priority")),
            "confidence": _num(h.get("confidence")),
            "class": str(h.get("class") or h.get("technique") or ""),
        } for h in _seq(hyp_items)[:MAX_HYPOTHESES] if isinstance(h, Mapping)]

        # chains
        chain_rows = await _fetchall(
            store,
            "SELECT id, state, summary, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='chain' ORDER BY id DESC LIMIT ?",
            (tid, MAX_CHAINS), errors, "chains")
        chains: list[dict[str, Any]] = []
        for row in chain_rows:
            payload = _mapping(row.get("payload"))
            steps = [s for s in _seq(payload.get("steps")) if isinstance(s, Mapping)]
            cur = int(_num(payload.get("cursor")) or 0)
            nxt = ""
            if 0 <= cur < len(steps):
                step = steps[cur]
                nxt = str(step.get("do") or step.get("action") or "")
            chains.append({
                "id": row.get("id"),
                "state": str(row.get("state") or ""),
                "summary": str(row.get("summary") or ""),
                "remaining": max(0, len(steps) - cur),
                "next_step": nxt,
                "blocked_on": str(payload.get("blocked_on") or ""),
                "priority": _num(payload.get("priority")),
            })
        ctx["chains"] = chains
    ctx["errors"] = errors[-8:]
    return ctx


async def detect_for_task(store: Any, task_id: Any, *, signals: Mapping[str, Any] | None = None,
                          stage: str = "", goal: str = "", explicit: str = "",
                          context: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Collect context (if needed) and detect the scenario for a task."""
    ctx = context if isinstance(context, Mapping) and context else await collect_context(
        store, task_id, signals=signals, stage=stage, goal=goal)
    return detect_scenario(ctx, goal=goal, stage=stage, explicit=explicit)


# --------------------------------------------------------------------------- #
# scoring
# --------------------------------------------------------------------------- #
def _candidate_key(cand: Mapping[str, Any], text: str = "") -> str:
    """History key: prefer the action-summary fields (history keys use summaries)."""
    summary = _first_str(cand, ("summary", "action", "title", "text", "description",
                                "hypothesis", "claim", "gap_reason"))
    return _norm_key(summary or text)


def _repetition(cand: Mapping[str, Any], text: str, ctx: Mapping[str, Any],
                is_enum: bool) -> tuple[float, dict[str, Any]]:
    history = _mapping(ctx.get("history"))
    keys = _mapping(history.get("keys"))
    techs = _mapping(history.get("techniques"))
    fams = _mapping(history.get("families"))
    key_text = _first_str(cand, ("summary", "action", "title", "text", "description",
                                 "hypothesis", "claim", "gap_reason")) or text
    key = _norm_key(key_text)
    tech = str(cand.get("technique") or cand.get("family") or "").strip().lower()
    fam = _family_of_text(key_text, _mapping(cand.get("payload")))
    key_n = int(_num(keys.get(key)) or 0)
    tech_n = int(_num(techs.get(tech)) or 0) if tech else 0
    fam_n = int(_num(fams.get(fam)) or 0) if fam else 0
    completed = key and key in set(_seq(history.get("completed_keys")))
    blocked = key and key in set(_seq(history.get("blocked_keys")))
    failures_key = int(_num(_mapping(history.get("failures_by_key")).get(key)) or 0)
    failures_tech = int(_num(_mapping(history.get("failures_by_technique")).get(tech)) or 0) if tech else 0

    pressure = (0.30 * min(3, key_n) + 0.08 * min(10, tech_n)
                + 0.06 * min(15, fam_n)
                + (0.25 if completed else 0.0)
                + (0.20 if blocked else 0.0)
                + 0.05 * min(4, failures_key + failures_tech))
    pressure = _clamp(pressure)
    if is_enum:
        # Repeated enumeration is the classic churn source: keep penalising even
        # for one prior attempt, and amplify when the family is already hot.
        repetition = _clamp(pressure * (1.0 + 0.4 * min(1.0, fam_n / 3.0)))
    else:
        # Ordinary follow-ups already lose novelty in information_gain; only a
        # fraction of the pressure becomes an explicit repetition penalty.
        repetition = _clamp(0.35 * pressure)
    detail = {
        "key": key[:120], "technique": tech, "family": fam,
        "key_attempts": key_n, "technique_attempts": tech_n, "family_attempts": fam_n,
        "completed": bool(completed), "blocked": bool(blocked),
        "failures": failures_key + failures_tech, "pressure": round(pressure, 4),
    }
    return round(repetition, 4), detail


def _derive_components(cand: Mapping[str, Any], text: str, ctx: Mapping[str, Any],
                       is_enum: bool) -> tuple[dict[str, float], list[str]]:
    reasons: list[str] = []
    toks = _tokens(text)
    key = _candidate_key(cand, text)
    history = _mapping(ctx.get("history"))
    active = _active_fact_tokens(ctx)

    # -- information_gain --
    ig = _unit_opt(cand, ("information_gain", "info_gain", "evidence_gain"))
    explicit_ig = ig is not None
    if ig is None:
        ig = 0.45
        if toks and active:
            covered = min(1.0, len(toks & active) / max(1, len(toks)))
            ig = 0.25 + 0.35 * (1.0 - covered)
        best_h = 0.0
        for h in _open_hypotheses(ctx):
            best_h = max(best_h, _overlap(toks, _tokens(h.get("hypothesis"))))
        if best_h >= 0.15:
            ig += 0.15 * best_h
        if key and key in set(_seq(history.get("completed_keys"))):
            ig -= 0.15
    ig = _clamp(ig)

    # -- impact --
    imp = _unit_opt(cand, ("impact", "goal_contribution", "goal_value", "goal_gain"))
    explicit_imp = imp is not None
    if imp is None:
        imp = 0.40
        sev = str(cand.get("severity") or "").strip().lower()
        if sev in _SEVERITY_IMPACT:
            imp = max(imp, _SEVERITY_IMPACT[sev])
        gk = str(cand.get("gap_kind") or "").strip().lower()
        if gk in ("candidate_finding", "verified_impact"):
            imp = max(imp, 0.62)
        if cand.get("finding_id"):
            imp = max(imp, 0.58)
        if cand.get("chain_id") or int(_num(cand.get("chain_step")) or 0):
            imp = max(imp, 0.55)
        if _IMPACT_RE.search(text):
            imp += 0.15
    imp = _clamp(imp)

    # -- chain_unlock --
    cu = _unit_opt(cand, ("chain_unlock", "chain_gain", "unlock"))
    explicit_cu = cu is not None
    if cu is None:
        cu = 0.30
        if cand.get("finding_id"):
            cu = max(cu, 0.44)
        if cand.get("chain_id"):
            cu = max(cu, 0.58)
        if int(_num(cand.get("chain_step")) or 0):
            cu = max(cu, 0.65)
        if toks:
            best = 0.0
            for hint in _chain_hints(ctx):
                best = max(best, _overlap(toks, _tokens(hint)))
            if best >= 0.20:
                cu += 0.30 * best
        if _CHAIN_TEXT_RE.search(text):
            cu += 0.16
    cu = _clamp(cu)

    # -- evidence_gap --
    gk = str(cand.get("gap_kind") or "").strip().lower()
    gap = _unit_opt(cand, ("evidence_gap", "gap_value"))
    explicit_gap = gap is not None
    if gap is None:
        gap = _GAP_KIND_GAP.get(gk, 0.35)
        ev_hint = cand.get("evidence_gap")
        if isinstance(ev_hint, str) and ev_hint.strip():
            gap = max(gap, 0.62)
        if cand.get("finding_id"):
            gap = max(gap, 0.52)
        if str(cand.get("gap_reason") or "").strip():
            gap = max(gap, 0.50)
        if _VERIFY_RE.search(text):
            gap = max(gap, 0.62)
    gap = _clamp(gap)

    # -- cost --
    cost = _unit_opt(cand, ("cost", "estimated_cost", "expected_cost"))
    explicit_cost = cost is not None
    if cost is None:
        cost = 0.35
        est_ms = _first_num(cand, ("est_ms", "eta_ms", "estimated_ms", "expected_ms", "latency_ms"))
        if est_ms is not None:
            cost = 0.10 + 0.55 * _ms_unit(est_ms)
        else:
            tool = _first_str(cand, ("tool", "preferred_tool", "tool_hint")).lower()
            stat = _mapping(_mapping(history.get("tool_stats")).get(tool)) if tool else {}
            if stat and int(_num(stat.get("n")) or 0):
                cost = 0.15 + 0.45 * _ms_unit(_num(stat.get("avg_ms")) or 0.0)
        key_n = int(_num(_mapping(history.get("keys")).get(key)) or 0)
        tech = str(cand.get("technique") or "").strip().lower()
        tech_n = int(_num(_mapping(history.get("techniques")).get(tech)) or 0) if tech else 0
        attempts = _first_num(cand, ("attempts", "tries"))
        if key_n:
            cost += min(0.25, 0.06 * key_n)
        if tech_n:
            cost += min(0.10, 0.02 * tech_n)
        if attempts:
            cost += min(0.20, 0.05 * attempts)
        if is_enum:
            cost += 0.08
    cost = _clamp(cost)

    # -- risk --
    risk = _unit_opt(cand, ("risk", "risk_score", "risk_hint", "exposure"))
    explicit_risk = risk is not None
    if risk is None:
        risk = 0.18
        if _HIGH_RISK_RE.search(text):
            risk += 0.45
        elif _RISK_RE.search(text):
            risk += 0.20
        elif _SAFE_RE.search(text):
            risk = max(0.05, risk - 0.06)
        key_n = int(_num(_mapping(history.get("keys")).get(key)) or 0)
        tech = str(cand.get("technique") or "").strip().lower()
        fails = int(_num(_mapping(history.get("failures_by_key")).get(key)) or 0)
        ftech = int(_num(_mapping(history.get("failures_by_technique")).get(tech)) or 0) if tech else 0
        if fails:
            risk += min(0.25, 0.10 * fails)
        if ftech:
            risk += min(0.15, 0.03 * ftech)
        if key and key in set(_seq(history.get("blocked_keys"))):
            risk += 0.20
        if cand.get("requires_approval") or cand.get("needs_approval") or cand.get("risky") is True:
            risk += 0.15
    risk = _clamp(risk)

    rep, rep_detail = _repetition(cand, text, ctx, is_enum)

    # -- reason trail --
    if explicit_ig or explicit_imp or explicit_cu or explicit_gap or explicit_cost or explicit_risk:
        reasons.append("部分分量显式给定（其余由状态/关键词推导）")
    if cu >= 0.60:
        reasons.append(f"chain_unlock {cu:.2f}：命中利用链下一步/原语推进")
    if gap >= 0.60:
        reasons.append(f"evidence_gap {gap:.2f}：验证/证明/报告缺口")
    if is_enum:
        if rep_detail["key_attempts"] or rep_detail["family_attempts"]:
            reasons.append(
                "低价值重复枚举：同动作 {k} 次 / 同族 {f} 次 / 同手法 {t} 次"
                " → repetition {r:.2f}".format(
                    k=rep_detail["key_attempts"], f=rep_detail["family_attempts"],
                    t=rep_detail["technique_attempts"], r=rep))
        else:
            reasons.append("低价值枚举方向：信息增益权重受限，不因“换路径”视为新方向")
    elif rep >= 0.25:
        reasons.append(f"历史重复压力 repetition {rep:.2f}")
    if imp >= 0.70:
        reasons.append(f"impact {imp:.2f}：直接指向影响/目标物/高价值数据")
    if cost >= 0.55:
        reasons.append(f"cost {cost:.2f}：预算/耗时压力")
    if risk >= 0.45:
        reasons.append(f"risk {risk:.2f}：高风险/破坏性动作词或历史失败")
    if not reasons:
        reasons.append(f"常规候选：information_gain {ig:.2f} / impact {imp:.2f}")
    return {
        "information_gain": round(ig, 4),
        "impact": round(imp, 4),
        "chain_unlock": round(cu, 4),
        "evidence_gap": round(gap, 4),
        "cost": round(cost, 4),
        "risk": round(risk, 4),
        "repetition": round(rep, 4),
    }, reasons[:6]


def _dispatch_priority(score: float) -> int:
    """Map an unbounded scenario score into the integer dispatch priority band.

    The band [55, 85] sits above the blackboard default (50) but below the
    hypothesis-ranked P1=100 / P2=90 band, so explicit hypothesis ordering is
    still authoritative.  ``apply_to_open_intents`` caps unmatched intents below
    hypothesis-mapped ones when both coexist.
    """
    try:
        norm = 0.5 + 0.5 * math.tanh(float(score) / 1.6)
    except Exception:                                            # noqa: BLE001
        norm = 0.5
    return int(max(0, min(100, round(55 + 30 * norm))))


def _fit_dispatch(derived: int, cap: int, has_matched: bool) -> int:
    """Fit an unmatched scenario priority below hypothesis-mapped priorities.

    With no hypothesis-mapped intents the [55, 85] band is used as-is.  When
    mapped intents coexist, unmatched intents are linearly mapped into
    ``[cap-20, cap]`` so hypothesis ordering stays authoritative while the
    relative scenario order among unmatched intents is preserved.
    """
    d = int(derived or 55)
    if not has_matched:
        return d
    cap_i = max(0, int(cap or 0))
    if cap_i <= 0:
        return 0
    lo = max(0, cap_i - 20)
    x = _clamp((d - 55) / 30.0)
    return int(round(lo + (cap_i - lo) * x))


def score_intent(candidate: Mapping[str, Any], *, context: Mapping[str, Any] | None = None,
                 scenario: Mapping[str, Any] | str | None = None,
                 weights: Mapping[str, Any] | None = None,
                 goal: str = "", stage: str = "", explicit: str = "") -> dict[str, Any]:
    """Score one candidate under the detected / supplied scenario."""
    cand = dict(candidate) if isinstance(candidate, Mapping) else {}
    ctx = context if isinstance(context, Mapping) else {}
    text = _candidate_text(cand)
    if isinstance(scenario, Mapping) and scenario.get("primary"):
        decision = dict(scenario)
        decision["primary"] = normalize_scenario(decision.get("primary")) or DEFAULT_SCENARIO
        decision["label"] = SCENARIO_LABELS.get(decision["primary"], decision["primary"])
    elif isinstance(scenario, str) and normalize_scenario(scenario):
        decision = detect_scenario(ctx, goal=goal, stage=stage, explicit=scenario,
                                   candidates=[cand])
    else:
        decision = detect_scenario(ctx, goal=goal, stage=stage, explicit=explicit,
                                   candidates=[cand])
    name = normalize_scenario(decision.get("primary")) or DEFAULT_SCENARIO
    w = weights_for(name, weights)
    state = _candidate_state(cand)
    eligible, ineligible_reason = _eligible(cand, state)
    enum = is_low_value_enumeration(cand)
    components, reasons = _derive_components(cand, text, ctx, enum)

    contributions: dict[str, float] = {}
    for comp in COMPONENTS:
        sign = -1.0 if comp in PENALTY_COMPONENTS else 1.0
        contributions[comp] = round(sign * w.get(comp, 0.0) * components[comp], 4)
    total = round(sum(contributions.values()), 4)

    decision_evidence = [str(x) for x in _seq(decision.get("evidence"))][:2]
    scen_reason = (f"场景 {SCENARIO_LABELS.get(name, name)}({name}) 置信 "
                   f"{float(_num(decision.get('confidence')) or 0.0):.2f}")
    if decision_evidence:
        scen_reason += f"：{decision_evidence[0]}"
    reason_list = [scen_reason] + reasons

    cid = str(cand.get("id") or cand.get("intent_id") or cand.get("finding_id")
              or cand.get("chain_id") or _norm_key(text)[:40] or "candidate")
    return {
        "id": cid,
        "kind": str(cand.get("kind") or cand.get("type") or "candidate").lower(),
        "text": text[:600],
        "state": state,
        "eligible": eligible,
        "ineligible_reason": ineligible_reason,
        "scenario": name,
        "scenario_label": SCENARIO_LABELS.get(name, name),
        "confidence": round(float(_num(decision.get("confidence")) or 0.0), 4),
        "score": total,
        "priority": total,
        "normalized_score": round(0.5 + 0.5 * math.tanh(total / 1.6), 4),
        "dispatch_priority": _dispatch_priority(total),
        "components": components,
        "weights": dict(w),
        "contributions": contributions,
        "formula": FORMULA,
        "reasons": reason_list[:7],
        "is_enumeration": bool(enum),
        "repetition_detail": _mapping((_repetition(cand, text, ctx, enum))[1]),
        "gap_kind": str(cand.get("gap_kind") or ""),
        "gap_reason": str(cand.get("gap_reason") or "")[:300],
        "finding_id": cand.get("finding_id") or "",
        "chain_id": cand.get("chain_id") or "",
        "severity": str(cand.get("severity") or ""),
        "technique": str(cand.get("technique") or ""),
        "source": {
            "id": cid,
            "kind": str(cand.get("kind") or cand.get("type") or "candidate").lower(),
            "state": state,
            "intent_id": cand.get("intent_id") or "",
            "gap_kind": str(cand.get("gap_kind") or ""),
            "finding_id": cand.get("finding_id") or "",
            "chain_id": cand.get("chain_id") or "",
            "hypothesis_id": str(cand.get("hypothesis_id") or ""),
        },
    }


#: Convenience alias (scenario-aware counterpart of info_value.score_candidate).
score_candidate = score_intent


def _score_sort_key(item: Mapping[str, Any]) -> tuple:
    return (
        0 if item.get("eligible", True) else 1,
        -float(_num(item.get("score")) or 0.0),
        -float(_num(item.get("components", {}).get("impact")) or 0.0),
        -float(_num(item.get("components", {}).get("chain_unlock")) or 0.0),
        -float(_num(item.get("components", {}).get("evidence_gap")) or 0.0),
        float(_num(item.get("components", {}).get("cost")) or 0.0),
        float(_num(item.get("components", {}).get("risk")) or 0.0),
        str(item.get("id") or ""),
    )


def rank_intents(candidates: Iterable[Mapping[str, Any]] | None, *,
                 context: Mapping[str, Any] | None = None,
                 scenario: Mapping[str, Any] | str | None = None,
                 weights: Mapping[str, Any] | None = None,
                 limit: int | None = None,
                 include_ineligible: bool = False,
                 goal: str = "", stage: str = "", explicit: str = "") -> list[dict[str, Any]]:
    """Rank candidates best-first by scenario score (pure; never mutates inputs)."""
    cands = [c for c in _seq(candidates) if isinstance(c, Mapping)]
    ctx = context if isinstance(context, Mapping) else {}
    if not cands:
        return []
    if isinstance(scenario, Mapping) and scenario.get("primary"):
        decision = dict(scenario)
        decision["primary"] = normalize_scenario(decision.get("primary")) or DEFAULT_SCENARIO
        decision["label"] = SCENARIO_LABELS.get(decision["primary"], decision["primary"])
    elif isinstance(scenario, str) and normalize_scenario(scenario):
        decision = detect_scenario(ctx, goal=goal, stage=stage, explicit=scenario,
                                   candidates=cands)
    else:
        decision = detect_scenario(ctx, goal=goal, stage=stage, explicit=explicit,
                                   candidates=cands)
    scored = [score_intent(c, context=ctx, scenario=decision, weights=weights,
                           goal=goal, stage=stage) for c in cands]
    if not include_ineligible:
        scored = [s for s in scored if s["eligible"]]
    scored.sort(key=_score_sort_key)
    if limit is not None:
        with contextlib.suppress(Exception):
            scored = scored[: max(0, int(limit))]
    for pos, item in enumerate(scored, 1):
        item["rank"] = pos
    return scored


#: Convenience alias (scenario-aware counterpart of info_value.rank_candidates).
rank_candidates = rank_intents


def _fallback_candidates(ctx: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for it in _seq(ctx.get("intents")):
        if not isinstance(it, Mapping):
            continue
        state = str(it.get("state") or "open").strip().lower()
        if state in CLOSED_STATES:
            continue
        out.append({
            "id": f"intent:{it.get('id')}",
            "kind": "intent",
            "intent_id": it.get("id"),
            "state": state or "open",
            "summary": str(it.get("summary") or ""),
            "detail": str(it.get("detail") or "")[:400],
            "technique": str(it.get("technique") or ""),
            "payload": _mapping(it.get("payload")),
        })
    return out


async def _candidates_for(store: Any, tid: str, signals: Mapping[str, Any] | None,
                          include_hypotheses: bool = True,
                          include_gaps: bool = True) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return (candidates, signals); reuse info_value collection when possible."""
    sig: Mapping[str, Any] = signals if isinstance(signals, Mapping) else {}
    try:
        from qsight.core import info_value as _iv

        if not sig:
            sig = await _iv.collect_signals(store, tid)
        cands = await _iv.collect_candidates(
            store, tid, sig, include_hypotheses=include_hypotheses,
            include_gaps=include_gaps)
        return [dict(c) for c in (cands or []) if isinstance(c, Mapping)], dict(sig)
    except Exception:                                            # noqa: BLE001
        pass
    ctx = await collect_context(store, tid, signals=sig or None)
    return _fallback_candidates(ctx), dict(sig)


async def apply_to_open_intents(store: Any, task_id: Any, *,
                                context: Mapping[str, Any] | None = None,
                                signals: Mapping[str, Any] | None = None,
                                scenario: Mapping[str, Any] | str | None = None,
                                weights: Mapping[str, Any] | None = None,
                                limit: int = 30,
                                stage: str = "", goal: str = "") -> dict[str, Any]:
    """Persist scenario priority onto open intents' ``payload.priority``.

    Hypothesis-mapped intents (``payload.hypothesis_id`` / ``hypothesis_rank``)
    keep their hypothesis priority untouched: scenario priority only fills the
    gap for unmatched open intents.  When hypothesis-mapped intents coexist,
    unmatched derived priorities are capped below the lowest hypothesis priority
    so hypothesis ordering stays authoritative.  Only additive payload fields are
    written; ``state`` / churn fields are never modified.
    """
    out: dict[str, Any] = {"ok": False, "open": 0, "updated": 0, "skipped": 0,
                           "ranked": 0, "top": [], "error": ""}
    tid = str(task_id or "").strip()
    if not tid or store is None:
        return out
    try:
        ctx = context if isinstance(context, Mapping) and context else await collect_context(
            store, tid, signals=signals, stage=stage, goal=goal)
        rows = await _fetchall(
            store,
            "SELECT id, state, summary, detail, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent' AND state IN ('open','pending','new')"
            " ORDER BY id DESC LIMIT ?", (tid, max(60, int(limit or 0) * 3)), None, "open_intents")
        if not rows:
            out["ok"] = True
            return out
        cands: list[dict[str, Any]] = []
        by_id: dict[int, dict[str, Any]] = {}
        for row in rows:
            payload = _mapping(row.get("payload"))
            iid = int(_num(row.get("id")) or 0)
            if not iid:
                continue
            by_id[iid] = payload
            cands.append({
                "id": f"intent:{iid}", "kind": "intent", "intent_id": iid,
                "state": str(row.get("state") or "open"),
                "summary": str(row.get("summary") or ""),
                "detail": str(row.get("detail") or "")[:400],
                "technique": str(payload.get("technique") or ""),
                "payload": payload,
                "finding_id": payload.get("finding_id") or 0,
                "chain_id": payload.get("chain_id") or 0,
                "chain_step": payload.get("chain_step") or 0,
                "gap_kind": payload.get("gap_kind") or "",
                "severity": payload.get("severity") or "",
                "hypothesis_id": payload.get("hypothesis_id") or "",
            })
        ranked = rank_intents(cands, context=ctx, scenario=scenario, weights=weights)
        out["open"] = len(cands)
        out["ranked"] = len(ranked)

        matched_priorities: list[int] = []
        for iid, payload in by_id.items():
            if payload.get("hypothesis_id") or payload.get("hypothesis_rank"):
                pr = int(_num(payload.get("priority")) or 0)
                if pr > 0:
                    matched_priorities.append(pr)
        cap = (min(matched_priorities) - 1) if matched_priorities else 100

        applied_n = 0
        max_apply = max(1, int(limit or 30))
        for pos, item in enumerate(ranked, 1):
            iid = int(_num(item.get("source", {}).get("intent_id")) or 0)
            if not iid or iid not in by_id:
                continue
            payload = dict(by_id[iid])
            if payload.get("hypothesis_id") or payload.get("hypothesis_rank"):
                out["skipped"] += 1
                continue
            if applied_n >= max_apply:
                break
            derived = _fit_dispatch(int(item.get("dispatch_priority") or 55),
                                    int(cap), bool(matched_priorities))
            existing = int(_num(payload.get("priority")) or 0)
            source = str(payload.get("priority_source") or "")
            if source == "intent_priority" or existing <= 0:
                new_priority = derived
            else:
                # External priority (dispatcher/blackboard boost): never lower it.
                new_priority = max(existing, derived)
            new_fields = {
                "priority": int(new_priority),
                "priority_source": "intent_priority" if new_priority == derived else (source or "external"),
                "scenario": item.get("scenario") or "",
                "scenario_priority": round(float(item.get("score") or 0.0), 4),
                "scenario_rank": int(pos),
                "scenario_is_enumeration": bool(item.get("is_enumeration")),
                "scenario_reasons": [str(x)[:160] for x in _seq(item.get("reasons"))[:2]],
            }
            changed = any(payload.get(k) != v for k, v in new_fields.items())
            if not changed:
                continue
            payload.update(new_fields)
            # Guard: never overwrite a state change that happened concurrently
            # (we only pass payload; state stays untouched by update_node).
            await store.update_node(iid, payload=payload)
            out["updated"] += 1
            applied_n += 1
            if len(out["top"]) < 5:
                out["top"].append({
                    "id": iid, "priority": int(new_priority),
                    "scenario_priority": new_fields["scenario_priority"],
                    "rank": pos,
                })
        out["ok"] = True
    except Exception as exc:                                     # noqa: BLE001
        out["error"] = f"{type(exc).__name__}:{exc}"
    return out


async def apply_plan_priority(store: Any, task_id: Any,
                              plan_items: Sequence[Mapping[str, Any]] | None,
                              *, context: Mapping[str, Any] | None = None,
                              signals: Mapping[str, Any] | None = None,
                              scenario: Mapping[str, Any] | str | None = None,
                              weights: Mapping[str, Any] | None = None,
                              limit: int | None = None,
                              stage: str = "", goal: str = "") -> list[dict[str, Any]]:
    """Re-order one planner round's plan items by scenario priority and persist it.

    Intended to be called **after** ``prioritize_plan_items_by_hypotheses`` so
    hypothesis-ranked intents keep their priority; unmatched intents receive a
    scenario priority capped below the hypothesis band.  Returns a new ordered
    list (input mappings are not mutated).
    """
    items = [dict(it) for it in _seq(plan_items) if isinstance(it, Mapping)]
    if not items:
        return []
    tid = str(task_id or "").strip()
    ctx = context if isinstance(context, Mapping) and context else {}
    if not ctx and store is not None and tid:
        ctx = await collect_context(store, tid, signals=signals, stage=stage, goal=goal)
    cands: list[dict[str, Any]] = []
    for it in items:
        payload = _mapping(it.get("payload"))
        meta = {**payload, **it}
        cands.append({
            "id": f"intent:{it.get('id') or _norm_key(it.get('summary'))[:30]}",
            "kind": "intent",
            "intent_id": it.get("id") or 0,
            "state": str(payload.get("state") or it.get("state") or "open"),
            "summary": str(it.get("summary") or payload.get("summary") or ""),
            "detail": str(it.get("detail") or payload.get("detail") or "")[:400],
            "technique": str(meta.get("technique") or ""),
            "finding_id": meta.get("finding_id") or 0,
            "chain_id": meta.get("chain_id") or 0,
            "chain_step": meta.get("chain_step") or 0,
            "gap_kind": meta.get("gap_kind") or "",
            "severity": meta.get("severity") or "",
            "hypothesis_id": meta.get("hypothesis_id") or "",
            "payload": payload,
        })
    ranked = rank_intents(cands, context=ctx, scenario=scenario, weights=weights)
    by_cid = {str(c["id"]): c for c in cands}
    matched_priorities: list[int] = []
    for it in items:
        payload = _mapping(it.get("payload"))
        if payload.get("hypothesis_id") or payload.get("hypothesis_rank"):
            pr = int(_num(payload.get("priority")) or _num(it.get("priority")) or 0)
            if pr > 0:
                matched_priorities.append(pr)
    cap = (min(matched_priorities) - 1) if matched_priorities else 100
    order: dict[int, tuple[Any, ...]] = {}
    for pos, item in enumerate(ranked, 1):
        cid = str(item.get("id") or "")
        src = item.get("source") if isinstance(item.get("source"), Mapping) else {}
        iid = int(_num(src.get("intent_id")) or 0)
        idx = None
        for n, it in enumerate(items):
            if iid and int(_num(it.get("id")) or 0) == iid:
                idx = n
                break
            if not iid and f"intent:{it.get('id') or _norm_key(it.get('summary'))[:30]}" == cid:
                idx = n
                break
        if idx is None:
            continue
        order[idx] = (pos, item)
    entries: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for idx, it in enumerate(items):
        payload = _mapping(it.get("payload"))
        new_item = dict(it)
        pnew = dict(payload)
        pos, scored = order.get(idx, (10 ** 6, {}))
        derived = _fit_dispatch(int(scored.get("dispatch_priority") or 55),
                                int(cap), bool(matched_priorities))
        existing = int(_num(payload.get("priority")) or _num(it.get("priority")) or 0)
        matched = bool(payload.get("hypothesis_id") or payload.get("hypothesis_rank"))
        if matched:
            effective = existing
        elif str(payload.get("priority_source") or "") == "intent_priority" or existing <= 0:
            effective = derived
        else:
            effective = max(existing, derived)
        pnew.update({
            "priority": int(effective),
            "priority_source": ("hypothesis" if matched else
                                ("intent_priority" if effective == derived else
                                 (payload.get("priority_source") or "external"))),
            "scenario": scored.get("scenario") or "",
            "scenario_priority": round(float(scored.get("score") or 0.0), 4),
            "scenario_rank": int(pos),
            "scenario_is_enumeration": bool(scored.get("is_enumeration")),
            "scenario_reasons": [str(x)[:160] for x in _seq(scored.get("reasons"))[:2]],
        })
        new_item["payload"] = pnew
        new_item["priority"] = int(effective)
        new_item["scenario_priority"] = pnew["scenario_priority"]
        if int(_num(it.get("id")) or 0) > 0 and store is not None and tid:
            with contextlib.suppress(Exception):
                node = await store.get_node(int(it.get("id"))) or {}
                node_payload = dict(node.get("payload") or {})
                changed = any(node_payload.get(k) != v for k, v in pnew.items())
                if changed:
                    node_payload.update(pnew)
                    await store.update_node(int(it.get("id")), payload=node_payload)
        entries.append(((-effective, pos, idx), new_item))
    entries.sort(key=lambda pair: pair[0])
    out = [it for _key, it in entries]
    if limit is not None:
        with contextlib.suppress(Exception):
            out = out[: max(0, int(limit))]
    return out


# --------------------------------------------------------------------------- #
# snapshot / diagnostics
# --------------------------------------------------------------------------- #
def _enumeration_summary(ranked: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    enum = [r for r in ranked if r.get("is_enumeration")]
    reps = [float(_num(r.get("components", {}).get("repetition")) or 0.0) for r in enum]
    return {
        "count": len(enum),
        "ratio": round(len(enum) / max(1, len(ranked)), 3),
        "avg_repetition": round(sum(reps) / max(1, len(reps)), 4) if reps else 0.0,
        "top": [{
            "id": str(r.get("id") or ""),
            "text": _clip(r.get("text"), 80),
            "repetition": float(_num(r.get("components", {}).get("repetition")) or 0.0),
            "penalty": round(-float(_num(r.get("contributions", {}).get("repetition")) or 0.0), 4),
        } for r in sorted(enum, key=lambda x: -float(
            _num(x.get("components", {}).get("repetition")) or 0.0))[:5]],
    }


async def snapshot(store: Any, task_id: Any, *, limit: int = 8,
                   stage: str = "", goal: str = "", explicit: str = "",
                   signals: Mapping[str, Any] | None = None,
                   context: Mapping[str, Any] | None = None,
                   weights: Mapping[str, Any] | None = None,
                   persist: bool = True, apply_to_open: bool = False,
                   include_hypotheses: bool = True,
                   include_gaps: bool = True) -> dict[str, Any]:
    """Rank current candidates under the detected scenario and return a document.

    The bounded document is persisted to ``task.intent_priority.<task_id>`` when
    ``persist=True``.  ``apply_to_open=True`` additionally writes additive
    scenario priority fields to open intent payloads (see
    :func:`apply_to_open_intents`).
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {}
    try:
        if not isinstance(context, Mapping) or not context:
            cands, sig = await _candidates_for(
                store, tid, signals, include_hypotheses=include_hypotheses,
                include_gaps=include_gaps)
            ctx = await collect_context(store, tid, signals=sig, stage=stage, goal=goal)
            if signals is None:
                signals = sig
        else:
            ctx = dict(context)
            if not signals:
                signals = await _iv_signals_for(store, tid, ctx)
            cands, sig = await _candidates_for(
                store, tid, signals, include_hypotheses=include_hypotheses,
                include_gaps=include_gaps)
            signals = sig
        decision = detect_scenario(ctx, goal=goal, stage=stage, explicit=explicit,
                                   candidates=cands)
        all_ranked = rank_intents(cands, context=ctx, scenario=decision,
                                  weights=weights)
        total_candidates = len(cands)
        eligible_count = len([c for c in cands
                              if str(c.get("state") or c.get("status") or "").lower()
                              not in CLOSED_STATES])
        scored = all_ranked
        if limit is not None:
            with contextlib.suppress(Exception):
                scored = all_ranked[: max(0, int(limit))]
        w = weights_for(decision.get("primary"), weights)
        applied: dict[str, Any] = {}
        if apply_to_open:
            applied = await apply_to_open_intents(
                store, tid, context=ctx, scenario=decision, weights=weights,
                limit=30)
        doc: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "task_id": tid,
            "generated_at": _now_iso(),
            "scenario": {
                **decision,
                "weights": w,
            },
            "scenario_primary": decision.get("primary"),
            "scenario_label": decision.get("label"),
            "scenario_confidence": decision.get("confidence"),
            "weights": w,
            "formula": FORMULA,
            "legacy_formula": "evidence_gain + goal_contribution - cost - risk",
            "candidates": scored,
            "counts": {
                "candidates": total_candidates,
                "eligible": eligible_count,
                "ineligible": max(0, total_candidates - eligible_count),
                "returned": len(scored),
                "enumeration": sum(1 for r in all_ranked if r.get("is_enumeration")),
            },
            "enumeration": _enumeration_summary(all_ranked),
            "limits": {"limit": limit, "max_context_items": MAX_CONTEXT_ITEMS},
            "applied": applied,
            "context_summary": {
                "stage": ctx.get("stage") or "",
                "stage_source": ctx.get("stage_source") or "",
                "intents": len(_seq(ctx.get("intents"))),
                "facts": len(_seq(ctx.get("facts"))),
                "findings": len(_seq(ctx.get("findings"))),
                "hypotheses": len(_seq(ctx.get("hypotheses"))),
                "chains": len(_seq(ctx.get("chains"))),
                "report": _mapping(ctx.get("report")),
                "auth": _mapping(ctx.get("auth")),
                "history_total": int(_num(_mapping(ctx.get("history")).get("total_intents")) or 0),
            },
            "errors": list(_seq(ctx.get("errors")))[:8],
        }
        doc["diagnostics"] = summarize_diagnostics(doc)
        if persist:
            with contextlib.suppress(Exception):
                try:
                    from qsight.core import state_keys as _sk

                    _key = _sk.task_key("intent_priority", tid)
                except Exception:                                # noqa: BLE001
                    _key = SETTING_KEY.format(task_id=tid)
                await store.set_setting(_key, doc)
        return doc
    except Exception as exc:                                     # noqa: BLE001
        return {"schema": SCHEMA_VERSION, "task_id": tid, "generated_at": _now_iso(),
                "error": f"{type(exc).__name__}:{exc}", "candidates": [],
                "scenario": {"primary": "", "label": "", "confidence": 0.0},
                "enumeration": {"count": 0}, "applied": {}}


async def _iv_signals_for(store: Any, tid: str, ctx: Mapping[str, Any]) -> dict[str, Any]:
    """Best-effort info_value signals from an existing context."""
    with contextlib.suppress(Exception):
        from qsight.core import info_value as _iv

        if store is not None and tid:
            return await _iv.collect_signals(store, tid)
    return {}


def summarize_diagnostics(doc: Mapping[str, Any] | None) -> dict[str, Any]:
    """Small diagnostic digest derived from a snapshot document."""
    if not isinstance(doc, Mapping):
        return {}
    scen = _mapping(doc.get("scenario"))
    cands = [c for c in _seq(doc.get("candidates")) if isinstance(c, Mapping)]
    enum = _mapping(doc.get("enumeration"))
    applied = _mapping(doc.get("applied"))
    return {
        "scenario": str(scen.get("primary") or doc.get("scenario_primary") or ""),
        "scenario_label": str(scen.get("label") or doc.get("scenario_label") or ""),
        "confidence": float(_num(scen.get("confidence")) or 0.0),
        "secondary": list(_seq(scen.get("secondary")))[:3],
        "evidence": list(_seq(scen.get("evidence")))[:2],
        "top": [{
            "id": str(c.get("id") or ""),
            "text": _clip(c.get("text"), 72),
            "scenario": str(c.get("scenario") or ""),
            "score": round(float(_num(c.get("score")) or 0.0), 3),
            "dispatch_priority": int(_num(c.get("dispatch_priority")) or 0),
            "is_enumeration": bool(c.get("is_enumeration")),
            "reasons": list(_seq(c.get("reasons")))[:2],
        } for c in cands[:3]],
        "counts": _mapping(doc.get("counts")),
        "enumeration": {
            "count": int(_num(enum.get("count")) or 0),
            "ratio": float(_num(enum.get("ratio")) or 0.0),
            "avg_repetition": float(_num(enum.get("avg_repetition")) or 0.0),
        },
        "applied": {
            "open": int(_num(applied.get("open")) or 0),
            "updated": int(_num(applied.get("updated")) or 0),
            "skipped": int(_num(applied.get("skipped")) or 0),
        },
    }


async def diagnostics(store: Any, task_id: Any, *, limit: int = 8,
                      stage: str = "", goal: str = "",
                      signals: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Live diagnostic snapshot (not persisted; does not touch intent payloads)."""
    return await snapshot(store, task_id, limit=limit, stage=stage, goal=goal,
                          signals=signals, persist=False, apply_to_open=False)


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
def _weight_line(w: Mapping[str, Any]) -> str:
    return (
        f"IG×{float(_num(w.get('information_gain')) or 0.0):.2f} "
        f"IMP×{float(_num(w.get('impact')) or 0.0):.2f} "
        f"CH×{float(_num(w.get('chain_unlock')) or 0.0):.2f} "
        f"GAP×{float(_num(w.get('evidence_gap')) or 0.0):.2f} "
        f"cost×{float(_num(w.get('cost')) or 0.0):.2f} "
        f"risk×{float(_num(w.get('risk')) or 0.0):.2f} "
        f"REP×{float(_num(w.get('repetition')) or 0.0):.2f}"
    )


def _brief_contributions(item: Mapping[str, Any]) -> str:
    c = _mapping(item.get("components"))
    return (
        f"IG {float(_num(c.get('information_gain')) or 0):.2f} "
        f"IMP {float(_num(c.get('impact')) or 0):.2f} "
        f"CH {float(_num(c.get('chain_unlock')) or 0):.2f} "
        f"GAP {float(_num(c.get('evidence_gap')) or 0):.2f} "
        f"cost {float(_num(c.get('cost')) or 0):.2f} "
        f"risk {float(_num(c.get('risk')) or 0):.2f} "
        f"REP {float(_num(c.get('repetition')) or 0):.2f}"
    )


def render_plan_block(doc_or_items: Any, *, limit: int = 3, max_chars: int = 700) -> str:
    """Render a compact planner block from a snapshot doc or ranked list."""
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    doc: Mapping[str, Any] = doc_or_items if isinstance(doc_or_items, Mapping) else {}
    if doc:
        items = [dict(x) for x in _seq(doc.get("candidates")) if isinstance(x, Mapping)]
        decision = _mapping(doc.get("scenario"))
        w = _mapping(doc.get("weights")) or _mapping(decision.get("weights"))
    else:
        items = [dict(x) for x in _seq(doc_or_items) if isinstance(x, Mapping)]
        decision = {}
        w = {}
    rows = [x for x in items if x.get("eligible", True)]
    if not rows:
        return ""
    primary = str(decision.get("primary") or rows[0].get("scenario") or "")
    label = SCENARIO_LABELS.get(primary, primary) or str(decision.get("label") or "")
    conf = float(_num(decision.get("confidence")) or 0.0)
    lines = [f"## 场景化意图优先级（场景：{label or primary or '?'}）"]
    if not w:
        w = weights_for(primary)
    wline = f"- 场景 {primary or '?'}（{label or '?'}，置信 {conf:.2f}）｜权重 {_weight_line(w)}"
    evidence = [str(x) for x in _seq(decision.get("evidence"))][:1]
    if evidence:
        wline += f"｜依据：{_clip(evidence[0], 70)}"
    lines.append(wline)
    try:
        n = max(1, int(limit or 3))
    except Exception:                                            # noqa: BLE001
        n = 3
    for pos, row in enumerate(rows[:n], 1):
        text = _clip(row.get("text") or row.get("summary") or row.get("id"),
                     74 if row.get("is_enumeration") or row.get("gap_kind") else 88)
        score = float(_num(row.get("score")) or 0.0)
        line = (f"- {pos}. {text} ｜ 场景分 {score:+.2f}（{_brief_contributions(row)}）")
        tag = ""
        if row.get("is_enumeration"):
            rep = float(_num(_mapping(row.get("components")).get("repetition")) or 0.0)
            if rep >= 0.15:
                tag = f"低价值枚举重复已降权(REP {rep:.2f})"
            else:
                tag = "低价值枚举方向"
        elif row.get("gap_kind"):
            tag = f"缺口:{row.get('gap_kind')}"
        if tag:
            line += f"｜{tag}"
        lines.append(line)
    lines.append("- 规则：优先派场景分高的方向；同动作/同族重复枚举降权，除非带来新维度或新证据；"
                 "不要用换路径/换参数值冒充新方向。")
    text = "\n".join(lines)
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def planner_context(store: Any, task_id: Any, *, limit: int = 3,
                          max_chars: int = 700,
                          stage: str = "", goal: str = "",
                          signals: Mapping[str, Any] | None = None,
                          persist: bool = False,
                          apply_to_open: bool = False,
                          weights: Mapping[str, Any] | None = None) -> str:
    """Bounded planner prompt block for the detected scenario.

    Returns ``""`` when there is nothing to rank or on any failure.
    """
    try:
        doc = await snapshot(store, task_id, limit=limit, stage=stage, goal=goal,
                             signals=signals, weights=weights, persist=persist,
                             apply_to_open=apply_to_open)
        if not doc or not doc.get("candidates"):
            return ""
        return render_plan_block(doc, limit=limit, max_chars=max_chars)
    except Exception:                                            # noqa: BLE001
        return ""


render_planner_hint = planner_context


def render_diagnostics(doc: Mapping[str, Any] | None, *, max_chars: int = 12000) -> str:
    """Human readable diagnostic report for CLI / logs."""
    if not isinstance(doc, Mapping) or not doc:
        return ""
    diag = _mapping(doc.get("diagnostics")) or summarize_diagnostics(doc)
    scen = _mapping(doc.get("scenario"))
    w = _mapping(doc.get("weights")) or _mapping(scen.get("weights"))
    lines: list[str] = [f"# 场景化意图优先级诊断 · {doc.get('task_id') or '?'}"]
    if doc.get("error"):
        lines.append(f"- error: {doc.get('error')}")
    lines.append(f"- 场景：{scen.get('primary') or diag.get('scenario') or '?'}"
                 f"（{scen.get('label') or diag.get('scenario_label') or '?'}）"
                 f" 置信 {float(_num(scen.get('confidence')) or 0.0):.2f}"
                 f" ｜次选：{', '.join(_seq(scen.get('secondary'))[:3]) or '—'}")
    if w:
        lines.append(f"- 权重：{_weight_line(w)}")
    ev = _seq(scen.get("evidence"))
    if ev:
        lines.append("- 场景依据：")
        lines.extend(f"  - {str(x)[:180]}" for x in ev[:5])
    counts = _mapping(doc.get("counts"))
    enum = _mapping(doc.get("enumeration"))
    applied = _mapping(doc.get("applied"))
    lines.append(f"- 候选 {counts.get('candidates', 0)}｜可派 {counts.get('eligible', 0)}"
                 f"｜低价值枚举 {counts.get('enumeration', 0)}"
                 f"（比例 {float(_num(enum.get('ratio')) or 0.0):.2f}，"
                 f"平均重复 {float(_num(enum.get('avg_repetition')) or 0.0):.2f}）")
    lines.append(f"- 写回 open 意图：open={applied.get('open', 0)}"
                 f" updated={applied.get('updated', 0)} skipped={applied.get('skipped', 0)}")
    rows = [r for r in _seq(doc.get("candidates")) if isinstance(r, Mapping)]
    lines.append("")
    lines.append("## 排序候选")
    if not rows:
        lines.append("- （无候选）")
    for pos, row in enumerate(rows[: max(1, int(_num(doc.get("limits", {}).get("limit")) or 10))], 1):
        lines.append(f"{pos}. [{row.get('scenario')}/{row.get('scenario_label')}] "
                     f"{_clip(row.get('text') or row.get('id'), 120)}")
        lines.append(f"   场景分 {float(_num(row.get('score')) or 0.0):+.3f}"
                     f"｜{_brief_contributions(row)}｜dispatch={row.get('dispatch_priority')}")
        for reason in _seq(row.get("reasons"))[:3]:
            lines.append(f"   原因：{_clip(reason, 160)}")
    text = "\n".join(lines) + "\n"
    cap = int(max_chars or 0)
    if cap and len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


def render_report(source: Any, *, limit: int = 10, max_chars: int = 12000) -> str:
    """Accept a snapshot doc or ranked candidate list → diagnostic text."""
    if isinstance(source, Mapping):
        return render_diagnostics(source, max_chars=max_chars)
    rows = [r for r in _seq(source) if isinstance(r, Mapping)]
    if not rows:
        return ""
    decision = {
        "primary": str(rows[0].get("scenario") or ""),
        "label": str(rows[0].get("scenario_label") or ""),
        "confidence": float(_num(rows[0].get("confidence")) or 0.0),
        "evidence": [],
    }
    doc = {"task_id": "", "scenario": decision, "weights": weights_for(decision["primary"]),
           "candidates": rows[: max(1, int(limit or 10))],
           "counts": {"candidates": len(rows), "eligible": len(rows),
                      "enumeration": sum(1 for r in rows if r.get("is_enumeration"))},
           "enumeration": _enumeration_summary(rows)}
    return render_diagnostics(doc, max_chars=max_chars)


# --------------------------------------------------------------------------- #
# read-only CLI
# --------------------------------------------------------------------------- #
def _default_db() -> Path:
    env = os.environ.get("QSIGHT_DB") or os.environ.get("QS_INTENT_PRIORITY_DB")
    if env:
        return Path(env)
    here = Path(__file__).resolve().parents[2]
    return here / "data" / "qsight.db"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.intent_priority",
        description="Scenario-aware intent priority diagnostics (read-only).")
    parser.add_argument("--task", required=True, help="task id")
    parser.add_argument("--db", default="", help="sqlite db path")
    parser.add_argument("--limit", type=int, default=8)
    parser.add_argument("--json", action="store_true", help="print JSON document")
    parser.add_argument("--max-chars", type=int, default=12000)
    args = parser.parse_args(list(argv) if argv is not None else None)

    async def _run() -> dict[str, Any]:
        try:
            from qsight.core.info_value import _ReadOnlyStore
        except Exception:                                        # noqa: BLE001
            return {"error": "info_value._ReadOnlyStore unavailable"}
        path = Path(args.db) if args.db else _default_db()
        if not path.exists():
            return {"error": f"db not found: {path}"}
        store = _ReadOnlyStore(path)
        try:
            return await diagnostics(store, args.task, limit=args.limit)
        finally:
            with contextlib.suppress(Exception):
                store.con.close()

    doc = asyncio.run(_run())
    if args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    else:
        text = render_report(doc, max_chars=args.max_chars) or (
            f"# 场景化意图优先级诊断\n- error: {doc.get('error')}\n")
        print(text)
    return 0 if not doc.get("error") else 1


if __name__ == "__main__":                                       # pragma: no cover
    raise SystemExit(main())
