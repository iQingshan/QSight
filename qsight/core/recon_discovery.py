"""Directory-discovery decision policy.

Directory brute force is a high-noise, optional tool -- not an opening move.
This module turns observations into an explicit decision for the planner:

* ``scan``  -- passive/JS recon and existing endpoint validation are done, a
  concrete hidden-surface gap/fingerprint exists, and no WAF pressure;
* ``defer`` -- finish JS/passive analysis or verify existing high-value entries
  first;
* ``skip``  -- WAF/429 pressure or scan budget is exhausted.

It does not perform requests or write data.  ``ffuf_scan`` uses the same
assessment to enforce the decision (with an explicit ``override`` escape hatch
when the planner has already justified a scan) and ``planner_context`` renders
it as a compact block.
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

from qsight.core import state_keys as _sk

MAX_DIR_SCANS = 6

_TECH_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("spring", re.compile(r"spring|actuator|whitelabel error|jolokia|shiro", re.I), "spring"),
    ("php", re.compile(r"\bphp\b|laravel|thinkphp|phpmyadmin|composer\.json|\.php\b", re.I), "php"),
    ("jsp", re.compile(r"\bjsp\b|tomcat|jetty|\.jsp\b|struts", re.I), "jsp"),
    ("asp", re.compile(r"\basp\b|\.asp\b|iis|ewebeditor|fckeditor", re.I), "asp"),
    ("aspx", re.compile(r"\.aspx\b|asp\.net|\.ashx\b", re.I), "aspx"),
    ("wordpress", re.compile(r"wordpress|wp-content|wp-json|wp-admin|xmlrpc\.php", re.I), "wordpress"),
    ("editor", re.compile(r"fckeditor|ueditor|ewebeditor|kindeditor|editor", re.I), "editor"),
)
_WAF_RE = re.compile(
    r"cloudflare|cf-ray|attention required|access denied|request blocked|"
    r"waf|web application firewall|rate limit|too many requests|"
    r"验证码|captcha|人机验证|访问频率过高",
    re.I,
)
_API_PATH_RE = re.compile(r"/(?:api|search|query|get|list|user|order|file|upload|admin|internal)(?:/|$)", re.I)


def _norm_basis(s: Any) -> str:
    return re.sub(r"\s+", " ", str(s or "")).strip()


async def collect_signals(store: Any, task_id: str) -> dict[str, Any]:
    """Read-only snapshot of recon progress, risk, and validation backlog."""
    sig: dict[str, Any] = {
        "scans": 0, "discover_runs": 0, "harvest_runs": 0, "browser_runs": 0,
        "endpoints": 0, "api_paths": 0, "pending_findings": 0, "high_pending": 0,
        "waf_risk": False, "waf_reason": "", "tech": "", "profile_hint": "dir",
        "path_tokens": [], "prefixes": [], "budget_left": MAX_DIR_SCANS,
    }
    with contextlib.suppress(Exception):
        ledger = await store.get_setting(f"task.dir_scan_ledger.{task_id}", []) or []
        sig["scans"] = len(ledger) if isinstance(ledger, list) else 0
        sig["budget_left"] = max(0, MAX_DIR_SCANS - sig["scans"])
    with contextlib.suppress(Exception):
        for r in await store._fetchall(
                "SELECT tool, COUNT(*) c FROM tool_runs WHERE task_id=? AND tool IN"
                " ('discover_endpoints','harvest_frontend','browser','browse') GROUP BY tool",
                (task_id,)):
            tool = str(r["tool"] or "")
            if tool == "discover_endpoints":
                sig["discover_runs"] = int(r["c"] or 0)
            elif tool == "harvest_frontend":
                sig["harvest_runs"] = int(r["c"] or 0)
            else:
                sig["browser_runs"] += int(r["c"] or 0)
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) c FROM task_assets WHERE task_id=?", (task_id,))
        sig["endpoints"] = int((r or {"c": 0})["c"] or 0)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT a.value v FROM assets a JOIN task_assets ta ON ta.asset_id=a.id"
            " WHERE ta.task_id=? AND a.type='endpoint' ORDER BY a.id DESC LIMIT 300",
            (task_id,))
        prefixes: list[str] = []
        tokens: list[str] = []
        for r in rows or []:
            val = str(r["v"] or "")
            path = re.sub(r"^https?://[^/]+", "", val).split("?")[0][:160]
            if _API_PATH_RE.search(path):
                sig["api_paths"] += 1
            parts = [p for p in path.split("/") if p and p not in tokens][:8]
            for p in parts[:2]:
                if p and p not in tokens and len(p) <= 40:
                    tokens.append(p)
            seg = path.strip("/").split("/")
            if len(seg) >= 2:
                pref = "/" + "/".join(seg[:2])
                if pref not in prefixes:
                    prefixes.append(pref)
        sig["path_tokens"] = tokens[:12]
        sig["prefixes"] = prefixes[:8]
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT severity, verify_state, impact_state, status FROM findings WHERE task_id=?", (task_id,))
        for f in rows or []:
            if str(f["status"] or "") == "merged":
                continue
            vs = str(f["verify_state"] or "")
            im = str(f["impact_state"] or "")
            if (vs in ("candidate", "unverified", "suspect")
                    or (vs == "verified" and im not in ("impact-proven", "proven", "confirmed"))):
                sig["pending_findings"] += 1
                if str(f["severity"] or "").lower() in ("critical", "high"):
                    sig["high_pending"] += 1
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) c FROM exchanges WHERE task_id=? AND status=429", (task_id,))
        if int((r or {"c": 0})["c"] or 0) > 0:
            sig["waf_risk"] = True
            sig["waf_reason"] = f"已出现 {int(r['c'])} 次 HTTP 429 限流"
        r = await store._fetchone(
            "SELECT COUNT(*) c FROM exchanges WHERE task_id=? AND status=403", (task_id,))
        c403 = int((r or {"c": 0})["c"] or 0)
        if c403 >= 8:
            sig["waf_risk"] = True
            sig["waf_reason"] = sig["waf_reason"] or f"已出现 {c403} 次 403（疑似拦截/限流）"
        r = await store._fetchone(
            "SELECT COUNT(*) c FROM exchanges WHERE task_id=? AND ("
            " lower(COALESCE(resp_body,'')) LIKE '%cloudflare%' OR"
            " lower(COALESCE(resp_body,'')) LIKE '%request blocked%' OR"
            " lower(COALESCE(resp_body,'')) LIKE '%attention required%' OR"
            " lower(COALESCE(resp_body,'')) LIKE '%too many requests%' OR"
            " COALESCE(resp_body,'') LIKE '%验证码%' OR COALESCE(resp_body,'') LIKE '%访问频率%')",
            (task_id,))
        if int((r or {"c": 0})["c"] or 0) > 0 and not sig["waf_risk"]:
            sig["waf_risk"] = True
            sig["waf_reason"] = "响应中出现 WAF/限流/验证码特征"
    with contextlib.suppress(Exception):
        blob_rows = await store._fetchall(
            "SELECT summary, detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " ORDER BY id DESC LIMIT 40", (task_id,))
        blob = " ".join(f"{r['summary']} {r['detail'] or ''}" for r in blob_rows or [])
        for name, rx, prof in _TECH_PATTERNS:
            if rx.search(blob):
                sig["tech"] = name
                sig["profile_hint"] = prof
                break
    return sig


async def assess(store: Any, task_id: str, *, url: str = "", profile: str = "",
                 words: list[str] | None = None, basis: str = "") -> dict[str, Any]:
    """Return {decision, reason, first, profile, max_words, words, signals}."""
    sig = await collect_signals(store, task_id)
    custom = [str(w).strip() for w in (words or []) if str(w).strip()]
    has_js = (sig["discover_runs"] + sig["harvest_runs"] + sig["browser_runs"]) > 0
    tech = sig["tech"]
    rec_profile = profile or sig["profile_hint"]
    recommend_scan = bool(custom or tech or sig["path_tokens"])
    max_words = 800 if recommend_scan else 1200
    reason = ""
    decision = "defer"
    first = ""
    if sig["budget_left"] <= 0:
        decision, reason = "skip", f"本任务目录扫描预算已用尽（{MAX_DIR_SCANS}/{MAX_DIR_SCANS}）"
        first = "先验证已扫出的离群路径 / 已有 finding，不要再开新字典"
    elif sig["waf_risk"]:
        decision, reason = "skip", f"{sig['waf_reason']}：继续扫会加剧封禁风险"
        first = "停止目录扫描；先验证已有入口/JS 路由，必要时只做单请求验证"
    elif not has_js and sig["discover_runs"] == 0:
        decision, reason = "defer", "尚未完成 JS / 被动入口分析，不能开局扫目录"
        first = "先 GET 首页/robots/sitemap + discover_endpoints/harvest_frontend 分析 JS 路由与 API 前缀"
    elif sig["high_pending"] > 0 and sig["scans"] == 0:
        decision, reason = "defer", f"还有 {sig['high_pending']} 条高价值未验证/未证明影响的 finding"
        first = "先完成已有高价值入口/候选的验证与影响证明；目录扫描后置"
    elif sig["pending_findings"] > 0 and sig["scans"] == 0 and not custom and not tech:
        decision, reason = "defer", f"还有 {sig['pending_findings']} 条 pending finding 未完成验证"
        first = "先验证 JS 已暴露的入口与 pending finding，再判断是否需要补盲面"
    elif has_js and (custom or tech or (sig["path_tokens"] and len(sig["path_tokens"]) >= 2)):
        decision = "scan"
        reason = ("已有 JS/被动分析；发现指纹/路径词根" if has_js else "已有观察")
        first = "先做小预算（500-1000 词）定向扫描；有命中立即停扫并验证"
    elif sig["endpoints"] >= 20 and sig["api_paths"] >= 3:
        decision, reason = "defer", f"JS/被动已发现 {sig['endpoints']} 个入口（其中 {sig['api_paths']} 个 API）"
        first = "先验证这些 API/页面；目录扫描只作为后续补盲，不要开局扫"
    else:
        decision, reason = "defer", "暂无明确隐藏面缺口/指纹，先完成低噪声基线"
        first = "继续被动发现、JS 分析、已有入口的参数/身份验证；有线索再扫"
    words_hint = custom[:12] if custom else [f"{t}/admin" for t in sig["path_tokens"][:4]]
    if not words_hint:
        words_hint = ["backup", "config", ".env", "admin", "api/v1"]
    return {
        "decision": decision, "reason": reason, "first": first,
        "profile": rec_profile, "max_words": max_words,
        "suggested_words": words_hint, "signals": sig,
        "budget": f"{sig['scans']}/{MAX_DIR_SCANS}",
    }


async def planner_context(store: Any, task_id: str, *, max_chars: int = 1200) -> str:
    a = await assess(store, task_id)
    s = a["signals"]
    lines = [
        "## 目录扫描决策（自动评估，先读）",
        f"- 决策：**{a['decision']}** ｜ 原因：{a['reason']}",
        f"- 先完成：{a['first']}",
        f"- 观察：JS/被动={s['discover_runs'] + s['harvest_runs'] + s['browser_runs']} 次；"
        f"资产/入口={s['endpoints']}；API 路径≈{s['api_paths']}；pending finding={s['pending_findings']}"
        f"（高价值 {s['high_pending']}）；指纹={s['tech'] or '未知'}；扫描预算={a['budget']}",
        f"- 如决定扫：先用小预算 profile={a['profile']} 或自造 words（≤{a['max_words']} 词）；"
        f"参考 words：{', '.join(a['suggested_words'][:8])}",
        "- 规则：有 WAF/429 或高点待验证 → 不扫；worker 执行时若决策为 skip/defer 必须写清 basis 并 override=true；"
        "有命中立即停止扩大扫描，转入 http_request + 验证/写 finding。",
    ]
    out = "\n".join(lines)
    return out[:max_chars]


__all__ = ["assess", "collect_signals", "planner_context", "MAX_DIR_SCANS"]
