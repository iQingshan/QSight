"""Automatic root-cause consolidation.

`world_model._cluster_findings` was advisory only.  This module materialises
the clusters using the existing canonical merge path: representative stays
open, duplicates become `status='merged'`, severity/verify/impact only move
up, and affected endpoints/evidence/traffic refs are accumulated.
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any

from qsight.db.rows import finding_is_auto_candidate


_NEGATIVE_STATES = {"not_reproduced", "discarded"}
_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_CLASS_PATTERNS = {
    # Do NOT classify any SQL statement (`UPDATE users ...`) as SQLi: a
    # password-reset finding echoing its SQL was tagged {reset,sqli} and then
    # absorbed the real SQLi cluster.  Only injection-specific markers count.
    "sqli": re.compile(
        r"sql\s*注入|sqli|sql injection|extractvalue|时间盲注|布尔盲注|union\s+select|"
        r"'\s*or\s*'?\s*1\s*'?\s*=\s*'?\s*1|'\s*and\s*'?\s*1\s*'?\s*=\s*'?\s*2|"
        r"order\s+by\s+\d|sleep\s*\(|benchmark\s*\(", re.I),
    "ssrf": re.compile(r"ssrf|服务端请求伪造|服务端请求|url\s*=\s*http", re.I),
    "rce": re.compile(r"\brce\b|命令执行|命令注入|任意代码|webshell|ping\s+注入", re.I),
    "info": re.compile(r"敏感信息|信息泄露|明文|默认密码|用户枚举|账号枚举|响应泄露.*密码|泄露.*字段", re.I),
    "reset": re.compile(r"密码重置|重置密码|找回密码|forgot|password\s+reset|reset\s+password", re.I),
    # CSRF is a distinct claim (state-changing action lacks anti-CSRF) from
    # "the reset endpoint itself is broken".  Keep it separate so a CSRF
    # finding cannot absorb or inherit an old reset/takeover verdict.
    "csrf": re.compile(
        r"\bcsrf\b|跨站请求伪造|无\s*csrf\s*token|缺少\s*csrf|没有\s*csrf|"
        r"csrf\s*token\s*(?:校验|验证)?\s*(?:缺失|未校验|无)", re.I),
    "upload": re.compile(r"上传|upload", re.I),
}


def _classes(text: str) -> set[str]:
    text = str(text or "")
    return {k for k, rx in _CLASS_PATTERNS.items() if rx.search(text)}


_STRONG_CLASSES = {"sqli", "ssrf", "rce", "upload", "reset", "csrf"}


def _is_negative(row: dict[str, Any]) -> bool:
    return str(row.get("verify_state") or "").strip().lower() in _NEGATIVE_STATES


def _primary_class(row: dict[str, Any]) -> str:
    """Explicit vulnclass first, then strong title/root markers.

    The old `_compatible` merged whenever the two findings shared *any* strong
    class.  A password-reset row whose SQL echo matched `update users` became
    {reset, sqli}, so it shared `sqli` with actual SQLi rows and swallowed them.
    Partition by one primary class instead of allowing cross-class overlap.
    """
    vc = str(row.get("vulnclass") or "").strip().lower()
    text = " ".join(str(row.get(k) or "") for k in ("title", "root_cause"))
    if vc in ("sql_injection", "sqli", "blind_sql_injection"):
        return "sqli"
    if vc in ("ssrf", "server_side_request_forgery"):
        return "ssrf"
    if vc in ("rce", "command_execution", "command_injection", "os_command_injection"):
        return "rce"
    if vc in ("file_upload", "upload", "unrestricted_upload"):
        return "upload"
    if vc in ("csrf", "cross_site_request_forgery"):
        return "csrf"
    # A CSRF claim is distinct even when an upstream reporter used a generic
    # auth/reset vulnclass: the anti-CSRF angle must not be folded into the
    # reset/takeover cluster.
    if _CLASS_PATTERNS["csrf"].search(text):
        return "csrf"
    if vc in ("unauthorized_password_reset", "broken_authentication",
              "broken_access_control", "unauthorized_access"):
        return "reset" if _CLASS_PATTERNS["reset"].search(text) else "other"
    if vc in ("sensitive_field_exposure", "information_disclosure", "info_disclosure",
              "exposure", "username_enumeration"):
        return "info"
    if vc in ("business_logic",):
        return "other"
    for _cls in ("sqli", "csrf", "rce", "ssrf", "upload", "reset", "info"):
        if _CLASS_PATTERNS[_cls].search(text):
            return _cls
    return "other"


def _compatible(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Never collapse different root causes just because they share an endpoint."""
    # Positive and negative conclusions are different claims about the same
    # root cause.  Auto-merge must never let a negative canonical absorb a
    # verified positive finding (or vice versa); only an explicit re-verify
    # path may change a finding's polarity.
    if _is_negative(a) != _is_negative(b):
        return False
    ta = " ".join(str(a.get(k) or "") for k in ("title", "root_cause", "vulnclass"))
    tb = " ".join(str(b.get(k) or "") for k in ("title", "root_cause", "vulnclass"))
    ca, cb = _classes(ta), _classes(tb)
    pa, pb = _primary_class(a), _primary_class(b)
    # Same primary class only.  In particular, SQLi never merges into reset/info
    # just because both mention the password-reset endpoint or its SQL echo.
    if pa != "other" or pb != "other":
        return pa == pb
    if pa == "other" and pb == "other":
        return bool(ca & cb) or (not ca and not cb)
    return False


def _canonical_key(row: dict[str, Any]) -> tuple:
    """Prefer explicit + independently verified findings as canonical.

    Mirrors the canonical ranking already used by the report path: explicit
    findings outrank auto candidates, and among them a proof-backed verified
    row outranks an unverified one.  The old code used the cluster's first id,
    which let an older negative row swallow newer verified findings.
    """
    state = str(row.get("verify_state") or "").strip().lower()
    proof = max(0, min(4, int(row.get("proof_level") or 0)))
    quotes = bool(str(row.get("evidence_quotes") or "").strip())
    verified = 1 if state == "verified" and proof > 0 and quotes else 0
    explicit = 0 if finding_is_auto_candidate(row) else 1
    negative = 1 if _is_negative(row) else 0
    sev = _SEVERITY_ORDER.get(str(row.get("severity") or "").strip().lower(), 0)
    evidence_len = len(str(row.get("evidence") or "").strip())
    return (explicit, verified, negative, proof, sev, evidence_len,
            -int(row.get("id") or 0))


async def _cancel_derived_intents(store: Any, task_id: str, canonical: int,
                                  dup_ids: list[int]) -> int:
    """After merge, stale open/running intents for duplicate findings must not
    keep competing for workers.  Only intents explicitly derived from a merged
    duplicate are touched; the canonical finding's intent remains."""
    if not dup_ids:
        return 0
    rows = await store._fetchall(
        "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=? "
        "AND kind='intent' AND state IN ('open','running','paused','blocked')", (task_id,)) or []
    n = 0
    for r in rows:
        try:
            p = json.loads(r["payload"] or "{}")
        except Exception:
            p = {}
        fid = int(p.get("derived_from_finding") or 0)
        if not fid:
            m = re.search(r"利用\s+#(\d+)", str(r["summary"] or ""))
            fid = int(m.group(1)) if m else 0
        if fid not in dup_ids:
            continue
        p["derived_from_finding"] = fid
        p["merged_into"] = int(canonical)
        p["cancelled_reason"] = f"finding #{fid} merged into #{canonical}"
        await store.update_node(int(r["id"]), state="cancelled", payload=p)
        n += 1
    if n:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "合并后清理重复派生意图",
                f"finding 已并入 #{canonical}；取消 {n} 条针对 merged finding 的旧意图，"
                "避免同一根因重复占用 worker", kind="system")
    return n


async def merge_clusters(store: Any, task_id: str) -> dict[str, Any]:
    from qsight.core.world_model import _cluster_findings

    rows = []
    with contextlib.suppress(Exception):
        rows = [dict(r) for r in await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? "
            "AND COALESCE(status,'')<>'merged' ORDER BY id", (task_id,)) or []]
    if len(rows) < 2:
        return {"merged": 0, "clusters": []}
    clusters = _cluster_findings(rows)
    by_id = {int(r["id"]): r for r in rows}
    done: list[dict[str, Any]] = []
    for c in clusters:
        # A mixed cluster (e.g. reset + info + authz all on /password_reset)
        # must be PARTITIONED, not skipped: the compatible reset subgroup
        # still has to merge.  The old all-or-nothing check blocked that.
        pending = list(dict.fromkeys(int(x) for x in (c.get("finding_ids") or []) if int(x)))
        preferred = int(c.get("representative_id") or 0)

        def _sort_key(fid: int) -> tuple:
            key = _canonical_key(by_id.get(fid) or {})
            # `_canonical_key` ends with -id; insert the cluster's preferred
            # representative as a tie-breaker immediately before it.
            return key[:-1] + (1 if fid == preferred else 0, key[-1])

        pending.sort(key=_sort_key, reverse=True)
        while pending:
            rep = pending[0]
            group = [rep] + [d for d in pending[1:]
                             if _compatible(by_id.get(rep) or {}, by_id.get(d) or {})]
            pending = [d for d in pending if d not in group]
            dups = [int(x) for x in group if int(x) != rep]
            if not rep or not dups:
                continue
            try:
                res = await store.merge_findings(
                    task_id, rep, dups, note="同根因自动合并",
                    intent_id=0)
                done.append({"cluster": c.get("id"), "canonical": rep,
                             "merged": dups, "result": res.get("id")})
                await _cancel_derived_intents(store, task_id, rep, dups)
            except Exception:
                # A failed merge must never fail the finding pipeline.
                continue
    return {"merged": len(done), "clusters": done}


async def reconcile_merged_intents(store: Any, task_id: str) -> int:
    """One-shot repair for existing databases: cancel any intent derived from
    a finding already marked merged."""
    rows = await store._fetchall(
        "SELECT id,status FROM findings WHERE task_id=? AND COALESCE(status,'')='merged'",
        (task_id,)) or []
    merged = {int(r["id"]) for r in rows}
    if not merged:
        return 0
    # group by canonical from activity is not reliable; just cancel every
    # stale intent whose target finding is merged (message records target id).
    intents = await store._fetchall(
        "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=? "
        "AND kind='intent' AND state IN ('open','running','paused','blocked')", (task_id,)) or []
    n = 0
    for r in intents:
        try:
            p = json.loads(r["payload"] or "{}")
        except Exception:
            p = {}
        fid = int(p.get("derived_from_finding") or 0)
        if not fid:
            m = re.search(r"利用\s+#(\d+)", str(r["summary"] or ""))
            fid = int(m.group(1)) if m else 0
        if fid not in merged:
            continue
        p["cancelled_reason"] = f"finding #{fid} is merged"
        await store.update_node(int(r["id"]), state="cancelled", payload=p)
        n += 1
    if n:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "清理 merged finding 的旧派生意图",
                f"取消 {n} 条仍指向 merged finding 的残留意图（避免重复派发）", kind="system")
    return n


__all__ = ["merge_clusters", "reconcile_merged_intents"]
