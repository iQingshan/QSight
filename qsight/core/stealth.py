"""Stealth / WAF / blue-team awareness for LLM-led planning.

Not an evasion recipe: it turns observed defensive signals into constraints
the LLM must respect (low request velocity, passive-first, stop-and-reassess
on 403/429/challenge, no broad internal scanning, reuse sessions/credentials).
The deterministic runtime enforces concurrency; the LLM chooses the next move.
"""

from __future__ import annotations

import contextlib
import re
import asyncio
from datetime import datetime, timezone
from typing import Any

_WAF_TEXT = re.compile(
    r"cloudflare|attention required|access denied|request blocked|request rejected|"
    r"web application firewall|\bwaf\b|incapsula|sucuri|akamai|imperva|"
    r"安全狗|知道创宇|雷池|长亭|宝塔|人机验证|验证码|访问被拒绝|请求被拦截|"
    r"请稍后再试|too many requests|rate limit|challenge required|captcha", re.I)
_WAF_HDR = re.compile(r"cf-ray|cf-cache-status|x-sucuri|x-cdn|incap|akamai|x-waf|waf", re.I)


async def analyze(store: Any, task_id: str) -> dict[str, Any]:
    rows = []
    with contextlib.suppress(Exception):
        rows = [dict(r) for r in await store._fetchall(
            "SELECT url,status,resp_headers,resp_body,ts FROM exchanges "
            "WHERE task_id=? ORDER BY id DESC LIMIT 300", (task_id,)) or []]
    blocked = 0
    recent = 0
    vendors: dict[str, int] = {}
    hosts: dict[str, int] = {}
    signals: list[str] = []
    host_state: dict[str, dict[str, Any]] = {}
    now = datetime.now(timezone.utc)
    for r in rows:
        url = str(r.get("url") or "")
        host = url.split("//", 1)[-1].split("/", 1)[0]
        hs = str(r.get("resp_headers") or "")
        body = str(r.get("resp_body") or "")[:12000]
        text = body + "\n" + hs
        st = str(r.get("status") or "")
        hit = bool(_WAF_TEXT.search(text) or _WAF_HDR.search(hs))
        rate = st in ("429", "503")
        plain403 = st == "403"
        if not (hit or rate or (plain403 and (blocked >= 1 or len(rows) > 20))):
            continue
        if st not in ("403", "406", "429", "503") and not hit:
            continue
        blocked += 1
        hosts[host] = hosts.get(host, 0) + 1
        m = _WAF_TEXT.search(text)
        vendor = (m.group(0) if m else ("http-" + st if rate or plain403 else "waf"))
        vendors[vendor.lower()[:40]] = vendors.get(vendor.lower()[:40], 0) + 1
        try:
            ts = str(r.get("ts") or "").replace("Z", "+00:00")
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age = (now - dt).total_seconds()
            if age <= 900:
                recent += 1
        except Exception:
            pass
        if len(signals) < 6:
            signals.append(f"{st} {url[:100]}" + (f" · {vendor[:28]}" if hit else ""))
        hs_state = host_state.setdefault(host, {"blocks": 0, "last_block_age_s": None,
                                              "waf_vendor": ""})
        hs_state["blocks"] = int(hs_state.get("blocks") or 0) + 1
        if hit and not hs_state.get("waf_vendor"):
            hs_state["waf_vendor"] = vendor[:40]
        with contextlib.suppress(Exception):
            ts = str(r.get("ts") or "").replace("Z", "+00:00")
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age = max(0.0, (now - dt).total_seconds())
            old = hs_state.get("last_block_age_s")
            hs_state["last_block_age_s"] = age if old is None else min(float(old), age)
            # Recent 403/429/challenge → short host cooldown (seconds).
            cooldown = 0.0
            if age <= 180:
                cooldown = min(8.0, 2.0 + max(0.0, 180.0 - age) / 30.0)
            hs_state["cooldown_s"] = max(float(hs_state.get("cooldown_s") or 0.0), cooldown)
    risk = "high" if recent >= 1 else ("medium" if blocked >= 2 else ("low" if blocked == 0 else "guarded"))
    rate_ok = any(str(r.get("status") or "") in ("429", "503") for r in rows[:20])
    if rate_ok:
        risk = "high" if risk == "high" else "medium"
    suspicion = min(100, 15 * blocked + (35 if recent else 0) + (20 if rate_ok else 0))
    conc = 1 if risk == "high" else (2 if risk == "medium" else 4)
    delay = 2.0 if risk == "high" else (0.8 if risk == "medium" else 0.0)
    return {
        "schema": 1, "risk": risk, "suspicion": suspicion,
        "blocked_total": blocked, "blocked_recent": recent,
        "waf_vendors": [k for k, _ in sorted(vendors.items(), key=lambda x: -x[1])[:5]],
        "blocked_hosts": [k for k, _ in sorted(hosts.items(), key=lambda x: -x[1])[:5]],
        "recommended_concurrency": conc, "recommended_delay_s": delay,
        "signals": signals,
        "hosts": {h: {"blocks": v.get("blocks", 0),
                       "cooldown_s": round(float(v.get("cooldown_s") or 0.0), 2),
                       "last_block_age_s": (round(float(v["last_block_age_s"]), 1)
                                            if v.get("last_block_age_s") is not None else None),
                       "waf_vendor": v.get("waf_vendor", "")}
                  for h, v in list(host_state.items())[:20]},
        "hint": ("优先被动/源码/已有流量；单请求小步验证；避免字典与高频；"
                 "遇 403/429/挑战页先停、换策略/降速；内网复用凭据/会话，不做全段扫描。"),
    }


def render_planner_block(state: dict[str, Any], *, max_chars: int = 700) -> str:
    if not state:
        return ""
    lines = [
        "## 隐蔽/态势感知约束（LLM 主导，但必须遵守）",
        f"- 当前风险：{state.get('risk')}（suspicion {state.get('suspicion')}）；"
        f"WAF/拦截信号 {state.get('blocked_recent', 0)} 近期 / {state.get('blocked_total', 0)} 总计；"
        f"建议并发 {state.get('recommended_concurrency')}，间隔 {state.get('recommended_delay_s')}s",
    ]
    if state.get("waf_vendors"):
        lines.append("- 疑似防护：" + "、".join(str(x)[:40] for x in state["waf_vendors"][:4]))
    if state.get("signals"):
        lines.append("- 最近信号：" + "；".join(str(x)[:120] for x in state["signals"][:3]))
    lines.append("- LLM 自主决定下一步，但必须：源码/已有流量/被动优先；先 1 个低噪声请求再决定；"
                 "禁止高频大字典/盲目重复；遇到 403/429/挑战页立即停手换策略；"
                 "内网优先复用已有凭据/会话、小步 SSH/WinRM/LDAP 验证，不做全段扫描/高噪声命令。")
    return "\n".join(lines)[:max_chars]


async def before_request(store: Any, task_id: str, url: str = "") -> float:
    """Runtime gate for a single HTTP request: return a delay (seconds) based
    on observed WAF/blue-team signals.  The caller sleeps; the request still
    proceeds, but a suspicious host is slowed down automatically."""
    try:
        st = await analyze(store, task_id)
        delay = float(st.get("recommended_delay_s") or 0.0)
        with contextlib.suppress(Exception):
            from urllib.parse import urlsplit
            host = (urlsplit(url).hostname or "").lower()
            hs = (st.get("hosts") or {}).get(host) or {}
            delay = max(delay, float(hs.get("cooldown_s") or 0.0))
        return delay
    except Exception:
        return 0.0


__all__ = ["analyze", "render_planner_block", "before_request"]
