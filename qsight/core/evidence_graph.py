"""Third graph: evidence → hypothesis/finding → proof → impact.

Exploration graph answers "who did what"; asset graph answers "what is the
target"; the evidence graph answers "what did we actually prove, against what,
and what remains unproven".  It is a read projection from evidence_events,
findings and findings' verify/impact states.
"""

from __future__ import annotations

import json
from typing import Any


async def build(store: Any, task_id: str) -> dict[str, Any]:
    findings = []
    events = []
    with __import__("contextlib").suppress(Exception):
        findings = [dict(r) for r in await store._fetchall(
            "SELECT id,title,severity,verify_state,impact_state,root_cause,proof_level,evidence_quotes FROM findings "
            "WHERE task_id=? AND status!='merged' ORDER BY id", (task_id,)) or []]
    with __import__("contextlib").suppress(Exception):
        events = [dict(r) for r in await store._fetchall(
            "SELECT seq,kind,actor,ref,payload FROM evidence_events WHERE task_id=? "
            "ORDER BY seq DESC LIMIT 120", (task_id,)) or []]
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def node(nid: str, label: str, kind: str, **meta: Any) -> None:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": str(label or "")[:140], "kind": kind, **meta}

    def edge(a: str, b: str, kind: str) -> None:
        if a and b and a != b and (a, b, kind) not in seen_edges:
            seen_edges.add((a, b, kind))
            edges.append({"source": a, "target": b, "kind": kind})

    f_ids: set[int] = set()
    for f in findings:
        fid = int(f.get("id") or 0)
        f_ids.add(fid)
        fk = f"finding:{fid}"
        node(fk, f"#{fid} {f.get('title') or ''}", "finding",
             severity=f.get("severity"), verify=f.get("verify_state"), impact=f.get("impact_state"))
        from qsight.core.proof_gate import proof_sufficient
        _proof_ok = bool(proof_sufficient(f.get("proof_level"), f.get("evidence_quotes")))
        if str(f.get("verify_state") or "") in ("verified", "impact-proven") and _proof_ok:
            pk = f"proof:{fid}"
            node(pk, f"proof #{fid}", "proof", verify=f.get("verify_state"))
            edge(pk, fk, "proves")
        elif str(f.get("verify_state") or "") in ("verified", "impact-proven") and not _proof_ok:
            gk = f"gap:{fid}"
            node(gk, f"proof gap #{fid}", "proof_gap")
            edge(gk, fk, "needs")
        if str(f.get("impact_state") or "") in ("impact-proven", "proven") and _proof_ok:
            ik = f"impact:{fid}"
            node(ik, f"impact #{fid}", "impact", severity=f.get("severity"))
            edge(fk, ik, "impacts")
    # Hypothesis nodes referenced by claim events; evidence events link by ref/payload.
    for ev in events:
        seq = str(ev.get("seq") or "")
        ref = str(ev.get("ref") or "")
        try:
            p = json.loads(ev.get("payload") or "{}")
        except Exception:
            p = {}
        kind = str(ev.get("kind") or "")
        if kind in ("claim_supported", "claim_contradicted") and ref.startswith("hypothesis:"):
            hid = ref.split(":", 1)[1]
            node(f"hyp:{hid}", str(p.get("claim") or hid)[:110], "hypothesis")
            node(f"ev:{seq}", f"{kind} · {p.get('claim') or ''}"[:150], "evidence")
            edge(f"ev:{seq}", f"hyp:{hid}", "supports" if kind == "claim_supported" else "contradicts")
            continue
        if kind not in ("evidence_added", "finding.reported", "finding.verified",
                        "finding.impact", "finding.discarded", "finding.suspect"):
            continue
        node(f"ev:{seq}", f"{ev.get('actor') or 'ev'} · {p.get('summary') or ev.get('ref') or kind}"[:150],
             "evidence", event_kind=kind)
        # Resolve which finding/idea this evidence touches (explicit ref first,
        # then payload finding_id, then '#id' mention).
        target_fid = 0
        if ref.startswith("finding:"):
            try:
                target_fid = int(ref.split(":", 1)[1])
            except Exception:
                pass
        if not target_fid:
            with __import__("contextlib").suppress(Exception):
                target_fid = int(p.get("finding_id") or 0)
        if not target_fid and kind.startswith("finding"):
            target_fid = int(p.get("id") or 0)
        if target_fid in f_ids:
            edge(f"ev:{seq}", f"finding:{target_fid}", "supports")
        elif ref.startswith("fact:") or ref.startswith("intent:"):
            node(f"ref:{ref}", ref, "context")
            edge(f"ev:{seq}", f"ref:{ref}", "observed_on")
    # Limit graph payload; keep findings + proof/impact + newest evidence/context.
    keep = list(nodes.values())
    # Findings/proof/impact are always kept; trim old evidence/context to 220.
    main = [n for n in keep if n["kind"] in ("finding", "proof", "impact", "proof_gap", "hypothesis")]
    rest = [n for n in keep if n not in main][: max(0, 220 - len(main))]
    node_ids = {n["id"] for n in main + rest}
    edges = [e for e in edges if e["source"] in node_ids and e["target"] in node_ids][:600]
    return {"nodes": main + rest, "edges": edges,
            "stats": {"nodes": len(main) + len(rest), "edges": len(edges),
                      "findings": len(findings), "proofs": sum(1 for n in nodes.values() if n["kind"] == "proof"),
                      "proof_gaps": sum(1 for n in nodes.values() if n["kind"] == "proof_gap"),
                      "impacts": sum(1 for n in nodes.values() if n["kind"] == "impact")}}


__all__ = ["build"]
