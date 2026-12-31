"""Paired differential verification summary (baseline / candidate / control)."""

from __future__ import annotations

from typing import Any

from qsight.core import oracle_quality as _oq


def evaluate_pair(*, baseline: str, candidate: str, control: str = "",
                  candidate_expect: str = "", control_expect: str = "") -> dict[str, Any]:
    diff = _oq.classify_diff(baseline, candidate)
    noise = diff.get("verdict") in ("login_gate_noise", "random_token_noise")
    cmd = _oq.assess_command_evidence(candidate)
    if cmd.get("noise"):
        noise = True
        diff = {"signal": False, "verdict": cmd.get("verdict"), "reason": cmd.get("reason")}
    control_ok = True
    if control:
        control_ok = not _oq.classify_diff(baseline, control).get("signal") if baseline else True
    return {
        "verdict": "candidate" if (not noise and diff.get("signal") and control_ok) else "unknown",
        "diff": diff, "command": cmd, "control_ok": control_ok,
        "candidate_expect_ok": (candidate_expect in candidate) if candidate_expect else None,
        "control_expect_ok": (control_expect in control) if control_expect else None,
        "requires_independent_sample": True,
    }


__all__ = ["evaluate_pair"]
