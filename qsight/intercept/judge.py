"""审批判定器：规则评分 + 可选 LLM 结构化判定。

流程：bash 命中 guard 的 ask 档 → 先问 judge：
  allow → 直接执行；deny → 拒绝；ask/None → 转人工审批。
配置：settings `intercept.judge` = {enabled, mode: "rules"|"llm", provider, model, base_url, threshold}
"""

from __future__ import annotations

import re
from typing import Any

RULES: list[tuple[str, int, str]] = [
    (r"\bsqlmap\b.*--os-(shell|pwn|cmd)", 90, "sqlmap 高危利用"),
    (r"\bnmap\b.*--script", 35, "NSE 脚本"),
    (r"\b(hydra|medusa|patator)\b", 75, "口令爆破"),
    (r"\b(msfconsole|msfvenom)\b", 80, "Metasploit"),
    (r"\bpython[0-9.]*\s+-c\b|\bperl\s+-e\b|\bnode\s+-e\b", 45, "内联解释器"),
    (r"\bbash\s+-c\b|\bsh\s+-c\b", 30, "内联 shell"),
    (r"\bsudo\b", 60, "提权执行"),
    (r"\b(curl|wget)\b.*\|\s*(ba)?sh", 95, "管道执行远程脚本"),
    (r">\s*/etc/", 70, "写系统配置"),
    (r"\b(ffuf|gobuster|dirb|feroxbuster)\b", 55, "目录爆破"),
    (r"\bchmod\b.*\+[sS]\b", 80, "SUID"),
]


def risk_score(command: str) -> tuple[int, list[str]]:
    score, reasons = 0, []
    for pat, weight, why in RULES:
        if re.search(pat, command, re.I):
            score = max(score, weight)
            reasons.append(why)
    return score, reasons


async def judge_command(store: Any, settings: Any, command: str, reason: str = "") -> dict:
    cfg = await store.get_setting("intercept.judge", {"enabled": False, "mode": "rules"}) or {}
    if not cfg.get("enabled"):
        return {"decision": None, "source": "disabled"}
    score, reasons = risk_score(command)
    threshold = int(cfg.get("threshold", 40))
    if not cfg.get("mode") == "llm":
        decision = "deny" if score >= 80 else ("ask" if score >= threshold else "allow")
        return {"decision": decision, "score": score, "reasons": reasons, "source": "rules"}
    try:
        from langchain_core.messages import HumanMessage, SystemMessage

        from qsight.llm.providers import build_chat_model

        model = build_chat_model(
            provider=cfg.get("provider") or getattr(settings, "llm_provider", "mock"),
            model=cfg.get("model") or getattr(settings, "llm_model", ""),
            base_url=cfg.get("base_url", ""), api_key=cfg.get("api_key", ""),
        )
        prompt = ("""你是安全平台的审批判定器。判断命令是否可以在授权测试中直接执行：
只输出 JSON：{"decision":"allow|ask|deny","reason":"一句话"}。""")
        resp = await model.ainvoke([SystemMessage(prompt), HumanMessage(command)])
        import json

        m = re.search(r"\{.*\}", str(resp.content), re.S)
        data = json.loads(m.group(0)) if m else {}
        if data.get("decision") in {"allow", "ask", "deny"}:
            return {"decision": data["decision"], "reason": data.get("reason", ""),
                    "score": score, "source": "llm"}
    except Exception as e:
        pass
    decision = "deny" if score >= 80 else ("ask" if score >= threshold else "allow")
    return {"decision": decision, "score": score, "reasons": reasons, "source": "rules-fallback"}
