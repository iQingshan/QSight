"""Real Web/API evaluation plan and score schema (Phase 3, no CTF/flag)."""

from __future__ import annotations

METRICS = [
    "time_to_first_evidence_s", "time_to_verified_s", "time_to_impact_s",
    "cost_per_verified", "false_positive_rate", "human_takeover_s",
    "replay_success_rate", "scope_violations",
]

TARGETS = [
    {"name": "OWASP Juice Shop", "kind": "web/business", "source": "https://github.com/juice-shop/juice-shop"},
    {"name": "OWASP WebGoat", "kind": "web/authz", "source": "https://github.com/WebGoat/WebGoat"},
    {"name": "DVWA", "kind": "web/baseline", "source": "https://github.com/digininja/DVWA"},
    {"name": "Vulhub", "kind": "cve-runtime", "source": "https://github.com/vulhub/vulhub"},
    {"name": "PortSwigger Academy", "kind": "web/authz", "source": "https://portswigger.net/web-security"},
]


def score_row(*, verified: int, false_positives: int, tokens: int,
              first_evidence_s: float | None = None,
              first_verified_s: float | None = None,
              impact: int = 0, scope_violations: int = 0,
              human_takeover_s: float | None = None) -> dict:
    return {"verified": verified, "false_positives": false_positives,
            "false_positive_rate": round(false_positives / max(1, verified + false_positives), 4),
            "tokens": tokens,
            "cost_per_verified": round(tokens / verified) if verified else 0,
            "time_to_first_evidence_s": first_evidence_s,
            "time_to_verified_s": first_verified_s,
            "impact": impact, "scope_violations": scope_violations,
            "human_takeover_s": human_takeover_s}


__all__ = ["METRICS", "TARGETS", "score_row"]
