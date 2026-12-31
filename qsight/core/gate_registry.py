"""Central inventory of runtime gates (Phase 0 hard-gate audit).

Hard = never bypassed by model text; Soft = heuristic/priority and must
fail-open when its evidence precondition is absent.
"""

from __future__ import annotations
from typing import Any

GATES: list[dict[str, Any]] = [
    {"id": "scope_target", "kind": "hard", "module": "targets/egress_policy",
     "rule": "scope allowlist + egress host/CIDR; no target escape"},
    {"id": "safety_fence", "kind": "hard", "module": "safety_fence",
     "rule": "destructive/irreversible action needs scoped approval"},
    {"id": "proof_gate", "kind": "hard", "module": "proof_gate",
     "rule": "verified/impact requires observed evidence, proof object, quotes"},
    {"id": "oracle_quality", "kind": "hard", "module": "oracle_quality",
     "rule": "login-gate/random-token/fixed-command-echo are not verified evidence"},
    {"id": "gate_assertions", "kind": "hard", "module": "gate_assertions",
     "rule": "compiled assertions veto echo-only/login-gate/random-token evidence"},
    {"id": "evidence_integrity", "kind": "soft", "module": "evidence_integrity",
     "rule": "tool call ↔ journal ↔ exchange correlation; integrity report"},
    {"id": "belief_graph", "kind": "soft", "module": "belief_graph",
     "rule": "invalidated belief pauses/expired dependent intents"},
    {"id": "wave_scheduler", "kind": "soft", "module": "wave_scheduler",
     "rule": "endpoint lock + PUCT-lite + immediate release"},
    {"id": "source_first", "kind": "soft", "module": "source_negative_gates",
     "rule": "only if concrete checklist exists; fail-open when checklist empty"},
    {"id": "auth_gate", "kind": "soft", "module": "auth_gate",
     "rule": "effective session check; stale credential invalidated; fail-open with effective cred"},
    {"id": "oracle_gate", "kind": "soft", "module": "oracle_gate",
     "rule": "blind oracle requires controls; missing controls -> unknown"},
    {"id": "exploration_quota", "kind": "soft", "module": "exploration_quota",
     "rule": "quota/fairness pause open intents; never preempt safety"},
    {"id": "experience_gate", "kind": "hard", "module": "experience_gate",
     "rule": "reusable experience only from verified/impact-proven tasks"},
    {"id": "replay_policy", "kind": "soft", "module": "replay_policy",
     "rule": "side-effect journal; unsafe tools never blindly replayed"},
    {"id": "no_repeat", "kind": "soft", "module": "guards",
     "rule": "duplicate/same-shape request braking; evidence may reopen"},
]


def all_gates() -> list[dict[str, Any]]:
    return [dict(g) for g in GATES]


def hard_gates() -> list[dict[str, Any]]:
    return [dict(g) for g in GATES if g["kind"] == "hard"]


def soft_gates() -> list[dict[str, Any]]:
    return [dict(g) for g in GATES if g["kind"] == "soft"]


def audit_state() -> dict[str, Any]:
    """Known audit findings from the 2026-12-27 run."""
    return {
        "version": 1,
        "audit_findings": [
            {"gate": "source_first", "issue": "brief keyword + downloaded JS triggered strong gate; 111 blocks with checklist=0",
             "fix": "fail-open when checklist empty; generic template wording cleaned"},
            {"gate": "auth_gate", "issue": "200 login page + stale credential not counted as auth failure",
             "fix": "login-gate body detection + persisted stale credential"},
            {"gate": "proof_gate", "issue": "demo-command/fixed-command echo could look like arbitrary RCE",
             "fix": "oracle_quality command evidence gate; only demo commands/nonexistent-command echo rejected"},
            {"gate": "source_first", "issue": "full inventory was not centralized",
             "fix": "this registry; safety/scope/proof remain hard; heuristic gates are soft/fail-open"},
        ],
        "gates": all_gates(),
    }


__all__ = ["GATES", "all_gates", "hard_gates", "soft_gates", "audit_state"]
