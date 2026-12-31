"""Evidence-gated model escalation recommendation (Phase 2).

Cheap models do recon/search; escalate to the configured strong model when
the evidence indicates deep reasoning is needed (stack traces, binary formats,
WAF signatures, multi-step business logic, payload construction)."""

from __future__ import annotations
import re
from typing import Any

_STRONG = [
    (r"stack trace|traceback|exception|deserialize|binaryformatter|serialization|"
     r"二进制|反序列化|类型转换|堆栈", "deep_artifact"),
    (r"\b406\b|waf|firewall|intercept|blocked|拦截|绕过|bypass", "waf_bypass"),
    (r"gadget|payload|serialize|ysoserial|base64|加密|签名|quoted-printable", "exploit_build"),
    (r"订单|支付|余额|优惠券|库存|审批|租单|金额|多步业务|状态机", "business_chain"),
    (r"openapi|graphql|schema|js bundle|前端路由|接口字段|参数签名", "surface_logic"),
]


def recommend(evidence_text: str = "", *, current_tier: str = "cheap",
              verified: int = 0, tokens_spent: int = 0) -> dict[str, Any]:
    t = str(evidence_text or "")
    hits = [name for pat, name in _STRONG if re.search(pat, t, re.I)]
    escalate = bool(hits) and verified == 0
    return {"current_tier": current_tier,
            "recommended_tier": "strong" if escalate else "cheap",
            "escalate": escalate, "signals": hits[:5],
            "reason": ("evidence suggests deep reasoning/payload construction" if escalate
                       else "recon/search/verification is sufficient")}


__all__ = ["recommend"]
