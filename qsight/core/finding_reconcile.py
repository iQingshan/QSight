"""docs/359 P0-2 / P1-3 + docs/360 P0-1 存量 finding 对账（可重复执行、默认 dry-run）。

解决两类历史数据问题：

1. **既有重复 finding**：早期版本按标题/首个 URL 去重，同一根因会被写成多条
   （docs/359 的 #18/#19/#20、#16/#17、#10/#12、#14 等）。这里用
   ``target + vulnclass/漏洞族 + endpoint + parameter + root_cause`` 重新聚类，
   把重复行并入 canonical：affected_endpoints 取并集、evidence/quotes/traffic_refs
   取并集、severity 只升不降、verification 取最强来源；被并入行 ``status='merged'``，
   不再进入有效指标/报告。
2. **disposition/status 归一（docs/360 修正）**：``fixed`` 只允许 proof-backed
   verified；旧 ``fixed + candidate/unverified/suspect`` → **保留/恢复原
   verify_state** + ``disposition=open`` + ``status=open``。**绝不把
   candidate/unverified 自动写成 not_reproduced**（那等于把"没验证"当"已证伪"）。
   ``not_reproduced`` / ``discarded`` 只来自独立复核/丢弃。旧版迁移曾把
   #10/#11/#13 写成 not_reproduced；对账会按旧迁移 note 中的原始状态修复回
   candidate 并写 ``[状态修复]`` 审计（幂等）。写路径见
   :meth:`qsight.db.repos.findings.FindingsRepo.normalize_finding_dispositions`。
3. **复测优先级**：输出 ``reverification_priority``（candidate/unverified/suspect，
   尤其是被旧迁移误判为 not_reproduced 后恢复的行），按严重度与漏洞族排序，
   附建议的独立复测动作。恢复后的 #10/#11/#13 应优先复测。

安全性：

* 不加 ``--apply`` 时在临时 SQLite 快照上完整模拟，不触碰源库；
* ``apply`` 默认先用 SQLite online backup 做一致性备份（``--no-backup`` 可关）；
* 合并前先做证明门禁/状态归一；合并走 ``Store.merge_findings``，会写 activity
  审计行；幂等，重复运行不会产生新变化。

用法::

    python -m qsight.core.finding_reconcile audit --db data/qsight.db
    python -m qsight.core.finding_reconcile apply --db data/qsight.db
    python -m qsight.core.finding_reconcile --db data/qsight.db --apply --task-id t_xxx
    python -m qsight.core.finding_reconcile apply --db copy/qsight.db --no-backup
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import re
import sqlite3
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

from qsight.core.proof_gate import proof_sufficient
from qsight.db.rows import (
    _finding_identity,
    _finding_root_cause_tokens,
    _finding_same_cause,
    finding_legacy_negative_origin,
    finding_normalize_state,
)

MERGE_NOTE = "docs/359 对账：同根因重复 finding 合并"
_MERGED_INTO_RE = re.compile(r"\[已并入 #(\d+)\]")
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_IMPACT_RANK = {"suspected": 0, "vulnerable": 1, "impact-proven": 2}
_TRACKED_FIELDS = ("status", "disposition", "verify_state", "impact_state")


# --------------------------------------------------------------------------- #
# 纯函数：身份 / canonical / 聚类
# --------------------------------------------------------------------------- #
def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _row_identity(row: dict[str, Any]) -> dict[str, Any]:
    """给既有行重建结构化身份（与 report_finding_ex 写入时同一套函数）。"""
    return _finding_identity(
        str(row.get("title") or ""), str(row.get("evidence") or ""),
        target=str(row.get("target") or ""), endpoint=str(row.get("endpoint") or ""),
        parameter=str(row.get("parameter") or ""),
        vulnclass=str(row.get("vulnclass") or ""),
        root_cause=str(row.get("root_cause") or ""),
    )


def _json_list(value: Any) -> list[str]:
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else []
        except (TypeError, ValueError):
            raw = []
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    for item in raw:
        text = str(item or "").strip().lower()
        if text and text not in out:
            out.append(text)
    return out


def _int_refs(value: Any) -> list[int]:
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else []
        except (TypeError, ValueError):
            raw = []
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[int] = []
    for item in raw:
        try:
            eid = int(item)
        except (TypeError, ValueError):
            continue
        if eid not in out:
            out.append(eid)
    return out


def _canonical_key(row: dict[str, Any]) -> tuple:
    """canonical 选择：最强验证 > severity > 影响级 > fixed-verified > 证据完整度。"""
    verify = _norm(row.get("verify_state"))
    proof_ok = (verify == "verified"
                and proof_sufficient(row.get("proof_level"), row.get("evidence_quotes")))
    return (
        1 if proof_ok else 0,
        1 if verify == "verified" else 0,
        _SEVERITY_RANK.get(_norm(row.get("severity")), -1),
        _IMPACT_RANK.get(_norm(row.get("impact_state")), -1),
        1 if _norm(row.get("disposition")) == "fixed" and proof_ok else 0,
        len(str(row.get("evidence") or "").strip()),
        len(_json_list(row.get("affected_endpoints"))),
        len(_int_refs(row.get("traffic_refs"))),
        -int(row.get("id") or 0),
    )


def _pair_reason(a: dict[str, Any], b: dict[str, Any],
                 ai: dict[str, Any], bi: dict[str, Any]) -> dict[str, Any] | None:
    """两条有效 finding 是否同一根因；返回可审计的原因（不是则 None）。

    判定复用报告写入路径的 ``_finding_same_cause``（同一套根因身份/参数冲突/
    漏洞族规则），保证"新上报会合并的两条"与"存量对账会合并的两条"一致。
    """
    try:
        same = _finding_same_cause(
            str(a.get("title") or ""), str(a.get("evidence") or ""),
            str(b.get("title") or ""), str(b.get("evidence") or ""),
            a_identity=ai, b_identity=bi)
    except Exception:                                       # noqa: BLE001
        same = False
    if not same:
        return None
    af, bf = str(ai.get("family") or ""), str(bi.get("family") or "")
    av, bv = _norm(ai.get("vulnclass")), _norm(bi.get("vulnclass"))
    aeps = set(ai.get("endpoints") or []) | set(_json_list(a.get("affected_endpoints")))
    beps = set(bi.get("endpoints") or []) | set(_json_list(b.get("affected_endpoints")))
    ta = _finding_root_cause_tokens(str(ai.get("root_cause") or ""))
    tb = _finding_root_cause_tokens(str(bi.get("root_cause") or ""))
    overlap = len(ta & tb) / max(1, min(len(ta), len(tb))) if ta and tb else 0.0
    aep, bep = str(ai.get("endpoint") or ""), str(bi.get("endpoint") or "")
    return {
        "family": af or bf or "other",
        "same_vulnclass": bool(av and bv and av == bv),
        "vulnclasses": sorted({x for x in (av, bv) if x}),
        "endpoint_overlap": sorted(
            x for x in (aeps & beps) if x
        ) or ([e for e in (aep, bep) if e][:2]),
        "parameters": [list(ai.get("params") or []), list(bi.get("params") or [])],
        "root_cause_overlap": round(float(overlap), 2),
    }


def find_duplicate_groups(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """按同根因把有效 finding 聚类；返回每组 canonical / duplicates / 判定原因。"""
    active = [dict(r) for r in rows
              if _norm(r.get("status")) != "merged"]
    if len(active) < 2:
        return []
    idents = [_row_identity(r) for r in active]
    parent = list(range(len(active)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[rj] = ri

    pair_reasons: dict[tuple[int, int], dict[str, Any]] = {}
    for i in range(len(active)):
        for j in range(i + 1, len(active)):
            reason = _pair_reason(active[i], active[j], idents[i], idents[j])
            if reason is not None:
                pair_reasons[(i, j)] = reason
                union(i, j)
    comps: dict[int, list[int]] = {}
    for i in range(len(active)):
        comps.setdefault(find(i), []).append(i)
    groups: list[dict[str, Any]] = []
    for members in comps.values():
        if len(members) < 2:
            continue
        member_rows = [active[i] for i in members]
        canonical = max(member_rows, key=_canonical_key)
        canonical_id = int(canonical["id"])
        dup_rows = sorted(
            (r for r in member_rows if int(r["id"]) != canonical_id),
            key=lambda r: int(r["id"]))
        reasons: list[dict[str, Any]] = []
        member_ids = {int(r["id"]) for r in member_rows}
        for (i, j), reason in pair_reasons.items():
            if int(active[i]["id"]) in member_ids and int(active[j]["id"]) in member_ids:
                reasons.append({
                    "a": int(active[i]["id"]), "b": int(active[j]["id"]),
                    **reason,
                })
        groups.append({
            "task_id": str(canonical.get("task_id") or ""),
            "canonical": _brief(canonical),
            "duplicates": [_brief(r) for r in dup_rows],
            "duplicate_ids": [int(r["id"]) for r in dup_rows],
            "family": str(idents[members[0]].get("family") or ""),
            "affected_endpoints_union": sorted({
                ep for r in member_rows
                for ep in (set(_json_list(r.get("affected_endpoints")))
                           | set(_row_identity(r).get("endpoints") or []))
                if ep
            }),
            "pair_reasons": reasons,
        })
    groups.sort(key=lambda g: (g["task_id"], int(g["canonical"]["id"])))
    return groups


def _brief(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row.get("id") or 0),
        "task_id": str(row.get("task_id") or ""),
        "title": str(row.get("title") or "")[:180],
        "severity": _norm(row.get("severity")) or "medium",
        "status": _norm(row.get("status")) or "open",
        "disposition": _norm(row.get("disposition")) or "open",
        "verify_state": _norm(row.get("verify_state")) or "unverified",
        "impact_state": _norm(row.get("impact_state")) or "suspected",
        "proof_level": int(row.get("proof_level") or 0),
        "evidence_quotes_chars": len(str(row.get("evidence_quotes") or "").strip()),
        "traffic_refs": len(_int_refs(row.get("traffic_refs"))),
    }


# --------------------------------------------------------------------------- #
# DB 快照 / 备份
# --------------------------------------------------------------------------- #
def _copy_sqlite(src: Path, dst: Path) -> dict[str, Any]:
    """SQLite online backup：含 WAL 中已提交内容，源库只读不改。"""
    src_path = Path(src).resolve()
    dst_path = Path(dst).resolve()
    if not src_path.is_file():
        raise FileNotFoundError(src_path)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if dst_path.exists():
        dst_path.unlink()
    scon = sqlite3.connect(str(src_path), timeout=30.0)
    dcon = sqlite3.connect(str(dst_path))
    try:
        with dcon:
            scon.backup(dcon, pages=512, sleep=0.05)
        dcon.execute("PRAGMA journal_mode=DELETE")
        integrity = str(dcon.execute("PRAGMA integrity_check").fetchone()[0])
        dcon.commit()
    finally:
        scon.close()
        dcon.close()
    if integrity != "ok":
        raise RuntimeError(f"SQLite 快照 integrity_check 失败：{integrity}")
    return {
        "path": str(dst_path),
        "bytes": dst_path.stat().st_size,
        "sha256": hashlib.sha256(dst_path.read_bytes()).hexdigest(),
        "integrity_check": integrity,
    }


def backup_database(db_path: Path | str, *, backup_root: Path | str | None = None,
                    label: str = "docs359_finding_reconcile") -> dict[str, Any]:
    """apply 前的可还原备份；返回 manifest（目录下另写 backup_manifest.json）。"""
    src_path = Path(db_path).resolve()
    root = Path(backup_root).resolve() if backup_root else src_path.parent
    root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    safe_label = re.sub(r"[^A-Za-z0-9_\-]+", "_", str(label or "finding_reconcile")).strip("_")
    out_dir = root / f"backup_{stamp}_before_{safe_label or 'finding_reconcile'}"
    suffix = 1
    while out_dir.exists():
        suffix += 1
        out_dir = root / f"backup_{stamp}_before_{safe_label or 'finding_reconcile'}_{suffix}"
    out_dir.mkdir(parents=True)
    info = _copy_sqlite(src_path, out_dir / "qsight.db")
    info["dir"] = str(out_dir)
    info["created_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    (out_dir / "backup_manifest.json").write_text(
        json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    return info


# --------------------------------------------------------------------------- #
# 读状态 / 摘要
# --------------------------------------------------------------------------- #
def read_finding_rows(db_path: Path | str, task_id: str = "") -> list[dict[str, Any]]:
    """用原生 sqlite3 读取（不触发 Store.init 的自动迁移）。"""
    path = Path(db_path)
    if not path.is_file():
        return []
    con = sqlite3.connect(str(path), timeout=30.0)
    con.row_factory = sqlite3.Row
    try:
        sql = "SELECT * FROM findings"
        args: tuple[Any, ...] = ()
        if task_id:
            sql += " WHERE task_id=?"
            args = (task_id,)
        sql += " ORDER BY id"
        return [dict(r) for r in con.execute(sql, args).fetchall()]
    except sqlite3.Error:
        return []
    finally:
        con.close()


def summarize_rows(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = [dict(r) for r in rows]
    active = [r for r in rows if _norm(r.get("status")) != "merged"]
    merged = [r for r in rows if _norm(r.get("status")) == "merged"]
    return {
        "total": len(rows),
        "active": len(active),
        "merged": len(merged),
        "active_by_verify_state": dict(Counter(
            _norm(r.get("verify_state")) or "unverified" for r in active)),
        "active_by_disposition": dict(Counter(
            _norm(r.get("disposition")) or "open" for r in active)),
        "active_by_status": dict(Counter(
            _norm(r.get("status")) or "open" for r in active)),
        "active_by_severity": dict(Counter(
            _norm(r.get("severity")) or "medium" for r in active)),
    }


def _existing_merged(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        if _norm(r.get("status")) != "merged":
            continue
        m = _MERGED_INTO_RE.search(str(r.get("verify_note") or ""))
        out.append({
            "id": int(r.get("id") or 0),
            "task_id": str(r.get("task_id") or ""),
            "merged_into": int(m.group(1)) if m else 0,
            "title": str(r.get("title") or "")[:140],
        })
    return out


def _row_changes(before: Sequence[dict[str, Any]],
                 after: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    after_by_id = {int(r.get("id") or 0): r for r in after}
    out: list[dict[str, Any]] = []
    for b in before:
        fid = int(b.get("id") or 0)
        a = after_by_id.get(fid)
        if not a:
            continue
        changes = {
            key: [b.get(key), a.get(key)]
            for key in _TRACKED_FIELDS
            if str(b.get(key) or "") != str(a.get(key) or "")
        }
        if changes:
            out.append({
                "id": fid, "task_id": str(b.get("task_id") or ""),
                "title": str(b.get("title") or "")[:120],
                "changes": changes,
            })
    return out


# --------------------------------------------------------------------------- #
# 复测优先级（docs/360 P0-1：恢复后的 #10/#11/#13 先测哪些）
# --------------------------------------------------------------------------- #
_REVERIFY_SEV = {"critical": 100, "high": 85, "medium": 65, "low": 45, "info": 25}
_REVERIFY_BOOST = {
    "sql_injection": 8, "command_injection": 7, "file_deletion": 6, "ssrf": 5,
    "path_traversal": 4, "file_exposure": 3, "access_control": 4,
    "weak_credential": 3, "thirdparty_key_leak": 2, "exposure": -8,
}
_REVERIFY_FAMILY_ORDER = {
    "sql_injection": 0, "command_injection": 1, "file_deletion": 2, "ssrf": 3,
    "path_traversal": 4, "file_exposure": 5, "access_control": 6,
    "weak_credential": 7, "thirdparty_key_leak": 8, "exposure": 9,
}


def _reverify_action(family: str, endpoint: str, params: str) -> str:
    ep = endpoint or "该入口"
    p = params or "相关参数"
    if family == "sql_injection":
        return (f"独立复测（不同意图）：对 {ep} 的 {p} 做真假条件/时间盲注对照，"
                "确认响应/时序差异；把原始请求+响应写入 evidence_quotes"
                "（proof_level>=3）后 verify_finding(verified)；仍无差异才可判 not_reproduced。")
    if family == "file_deletion":
        return (f"安全复测：先在 {ep} 创建一个自有临时标记文件（如 /files/_qsight_reverify_<ts>.txt），"
                "记录匿名 DELETE 前后 GET 的状态/内容对照；**不要删除业务文件**；"
                "保存请求+响应后 verify_finding。")
    if family == "ssrf":
        return (f"独立复测：对 {ep} 的 {p} 做回环/内网目标 vs 无参数基线对照，"
                "确认服务端回显或时序差异；保存请求+响应后 verify_finding。")
    if family in ("file_exposure", "path_traversal"):
        return (f"独立复测：对 {ep} 读取最小敏感文件（配置/凭据），保存 200 响应原文；"
                "proof_level>=3 且 evidence_quotes 非空后 verify_finding(verified)。")
    if family == "command_injection":
        return (f"独立复测：换一条命令/不同意图对 {ep} 复测命令回显，保存原始响应；"
                "proof_level>=3 后 verify_finding(verified)。")
    if family == "access_control":
        return (f"独立复测：对 {ep} 用匿名/低权/高权身份做同一请求对照，保存两身份响应差异；"
                "proof_level>=3 后 verify_finding(verified)。")
    if family == "exposure":
        return (f"复核 {ep} 的 {p} 是否真的返回敏感值（不是 HTML 字段名/命令回显）；"
                "有真实值则补 proof 升级 verified，否则显式 discard。")
    return (f"用不同意图独立复测 {ep}（{p}），保存可复核的请求+响应后再 verify_finding。")


def reverification_priority(rows: Iterable[dict[str, Any]], *,
                            limit: int = 20) -> list[dict[str, Any]]:
    """candidate/unverified/suspect 的复测优先级队列（尤其旧迁移误否定后恢复的行）。

    只读；排序：严重度 + 漏洞族风险 + "被旧迁移误判恢复"加权，高危先测。
    ``#10 (SQLi critical)``、``#11 (匿名文件删除 critical)``、``#13 (SSRF high)``
    恢复后应位于队列最前。
    """
    out: list[dict[str, Any]] = []
    for raw in rows or []:
        row = dict(raw)
        if _norm(row.get("status")) == "merged":
            continue
        verify = _norm(row.get("verify_state")) or "unverified"
        note = str(row.get("verify_note") or "")
        origin = finding_legacy_negative_origin(note)
        restored = bool(
            "[状态修复]" in note
            or (origin and verify != "not_reproduced")
            or (origin and verify == "not_reproduced"))
        if verify not in ("candidate", "unverified", "suspect") and not (
                restored and verify == "not_reproduced"):
            continue
        ident = _row_identity(row)
        family = str(ident.get("family") or "")
        endpoint = str(row.get("endpoint") or ident.get("endpoint") or "")
        params = str(row.get("parameter") or ident.get("parameter") or "")
        sev = _norm(row.get("severity")) or "medium"
        score = _REVERIFY_SEV.get(sev, 50) + _REVERIFY_BOOST.get(family, 0)
        if restored:
            score += 6
        score = max(0, min(100, score))
        why = (
            "旧迁移曾把该候选自动写成 not_reproduced（未复测≠已否定），现已恢复为 "
            f"{verify}；需独立复测后才能判 negative。"
            if restored else
            f"verify_state={verify}，尚未完成独立复核/证明；按严重度与漏洞族优先复测。"
        )
        out.append({
            "id": int(row.get("id") or 0),
            "task_id": str(row.get("task_id") or ""),
            "title": str(row.get("title") or "")[:160],
            "severity": sev,
            "family": family,
            "endpoint": endpoint,
            "parameter": params,
            "verify_state": verify,
            "disposition": _norm(row.get("disposition")) or "open",
            "restored_from_legacy_negative": restored,
            "priority": int(score),
            "why": why,
            "action": _reverify_action(family, endpoint, params),
        })
    out.sort(key=lambda q: (
        -int(q["priority"]),
        _REVERIFY_SEV.get(q["severity"], 0),
        _REVERIFY_FAMILY_ORDER.get(q["family"], 99),
        int(q["id"]),
    ))
    return out[:max(1, int(limit))]


def semantic_reverification(
    rows: Iterable[dict[str, Any]],
    proofs_by_task: dict[str, dict[int, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Verified findings that need semantic re-verification (read-only queue).

    Unlike :func:`reverification_priority` (candidate/unverified), this covers
    rows already marked ``verified`` whose *verification semantics* are weak:

    * ``verified`` without ``proof_level>=3`` + quotes (the base proof gate);
    * ``proof_basis`` is empty or explicitly non-executed
      (``static-analysis-unexecuted``), or says mechanical/retester replay;
    * a chain-impact claim (e.g. takeover/横向) has no non-empty ProofObject
      ``chain_steps``.

    This is an audit queue, never an automatic downgrade: a human/worker must
    re-run the independent check before changing the finding's state.
    """
    out: list[dict[str, Any]] = []
    proofs_by_task = proofs_by_task or {}
    for raw in rows or []:
        row = dict(raw)
        if _norm(row.get("status")) == "merged":
            continue
        if _norm(row.get("verify_state")) != "verified":
            continue
        fid = int(row.get("id") or 0)
        tid = str(row.get("task_id") or "")
        proof = (proofs_by_task.get(tid) or {}).get(fid)
        basis = _norm(row.get("proof_basis"))
        note = " ".join(str(row.get(k) or "") for k in
                        ("verify_note", "evidence_quotes", "evidence")).lower()
        reasons: list[str] = []
        if not proof_sufficient(row.get("proof_level"), row.get("evidence_quotes")):
            reasons.append("proof_level/quotes 不满足 verified 强门禁")
        if not basis:
            reasons.append("proof_basis 为空（无法判断复现方式）")
        elif basis in ("static-analysis-unexecuted", "static", "unexecuted"):
            reasons.append(f"proof_basis={basis} 属静态分析，非执行复验")
        if any(tok in basis for tok in ("mechanical", "retester", "replay")) or \
                any(tok in note for tok in ("机械复测", "mechanical retest", "chain_steps=0")):
            reasons.append("机械复测/无链式步骤证据强度不足")
        with contextlib.suppress(Exception):
            from qsight.core import impact_evidence as _ie

            if _ie.is_chain_claim(row):
                steps = _ie.proof_chain_steps([proof] if proof is not None else [])
                if not steps:
                    reasons.append("链式影响声明缺非空 chain_steps ProofObject")
        if not reasons:
            continue
        sev = _norm(row.get("severity")) or "medium"
        out.append({
            "id": fid, "task_id": tid,
            "title": str(row.get("title") or "")[:160],
            "severity": sev,
            "verify_state": "verified",
            "proof_basis": basis,
            "proof_level": int(row.get("proof_level") or 0),
            "reasons": list(dict.fromkeys(reasons)),
            "why": "；".join(list(dict.fromkeys(reasons))),
            "action": "独立复验并保存可复核请求/响应；合格后重写 verify_finding，"
                      "否则降级/合并，不能仅凭旧 verified 进入终稿。",
            "priority": 70 + _REVERIFY_SEV.get(sev, 50) // 4,
        })
    out.sort(key=lambda q: (-int(q["priority"]), _REVERIFY_SEV.get(q["severity"], 0),
                            int(q["id"])))
    return out


def render_reverification(queue: Sequence[dict[str, Any]]) -> str:
    """复测优先级的可读文本（CLI/审计用）。"""
    if not queue:
        return "无待复测候选（candidate/unverified/suspect）。"
    lines = ["## 复测优先级（先测最上面；未复测前不要当成已否定）"]
    for i, item in enumerate(queue, 1):
        tag = "（旧迁移误否定已恢复）" if item.get("restored_from_legacy_negative") else ""
        lines.append(
            f"{i}. **#{item['id']}** [{item['severity']}/{item['family']}] "
            f"{item['title']}{tag} — priority {item['priority']}\n"
            f"   - 状态：verify_state={item['verify_state']}；endpoint="
            f"`{item.get('endpoint') or '?'}`；parameter=`{item.get('parameter') or '-'}`\n"
            f"   - 动作：{item['action']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Store 级对账
# --------------------------------------------------------------------------- #
async def reconcile_store(store: Any, task_id: str = "", *,
                          apply: bool = True, note: str = MERGE_NOTE) -> dict[str, Any]:
    """在已 init 的 Store 上找重复并合并 + 诚实状态归一。

    ``apply=False`` 时只报告不写入（含"将会发生的状态归一"计划，尤其旧迁移
    not_reproduced → candidate 的修复）。``not_reproduced`` 不会由本函数自动产生。
    """
    scope = " WHERE task_id=?" if task_id else ""
    args: tuple[Any, ...] = (task_id,) if task_id else ()
    rows = [dict(r) for r in await store._fetchall(
        "SELECT * FROM findings" + scope + " ORDER BY id", args)]
    groups = find_duplicate_groups(rows)
    normalization_planned: list[dict[str, Any]] = []
    for r in rows:
        norm = finding_normalize_state(r)
        if not norm["changed"]:
            continue
        changes: dict[str, list[Any]] = {}
        for key in _TRACKED_FIELDS:
            before_v = str(r.get(key) or "")
            after_v = str(norm.get(key) or "")
            if before_v != after_v:
                changes[key] = [before_v, after_v]
        normalization_planned.append({
            "id": int(r.get("id") or 0),
            "task_id": str(r.get("task_id") or ""),
            "title": str(r.get("title") or "")[:120],
            "changes": changes,
            "restored_from_negative": bool(norm.get("restored_from_negative")),
            "legacy_negative_origin": str(norm.get("legacy_negative_origin") or ""),
        })
    merges: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    canonical_ids: set[int] = set()
    for group in groups:
        canonical_id = int(group["canonical"]["id"])
        dup_ids = [int(x) for x in group["duplicate_ids"]]
        canonical_ids.add(canonical_id)
        entry: dict[str, Any] = {
            "task_id": group["task_id"], "canonical_id": canonical_id,
            "duplicate_ids": dup_ids, "canonical_title": group["canonical"]["title"],
        }
        if not apply:
            entry.update({"applied": False, "planned": True})
            merges.append(entry)
            continue
        try:
            result = await store.merge_findings(
                group["task_id"], canonical_id, dup_ids, note=note)
            entry.update({
                "applied": True,
                "canonical_id": int(result.get("id") or canonical_id),
                "merged_ids": [int(x) for x in result.get("merged_ids") or []],
                "severity": result.get("severity"),
                "verify_state": result.get("verify_state"),
                "impact_state": result.get("impact_state"),
                "proof_level": result.get("proof_level"),
                "affected_endpoints": result.get("affected_endpoints") or [],
                "evidence_added": bool(result.get("evidence_added")),
            })
        except Exception as exc:                            # noqa: BLE001
            entry.update({"applied": False, "error": f"{type(exc).__name__}: {exc}"})
            errors.append({"canonical_id": canonical_id, "duplicate_ids": dup_ids,
                           "error": entry["error"]})
        merges.append(entry)
    # Semantic re-verification audit (docs/369 §6): verified rows whose
    # verification basis is static/mechanical/chain-empty still need a fresh
    # independent check before they can be trusted as final results.
    semantic_queue: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po

        task_ids_for_proofs = sorted({
            str(r.get("task_id") or "") for r in rows if r.get("task_id")})
        proofs_by_task: dict[str, dict[int, Any]] = {}
        for _tid in task_ids_for_proofs:
            chain = await _po.get_proof_chain(store, _tid) or []
            latest: dict[int, Any] = {}
            for _p in chain:
                _fid = int(getattr(_p, "finding_id", 0) or 0)
                if _fid:
                    latest[_fid] = _p
            proofs_by_task[_tid] = latest
        semantic_queue = semantic_reverification(rows, proofs_by_task)
    normalization_changed = 0
    if apply:
        # 归一必须覆盖本次范围内的**所有任务**，不只是有合并组的任务；否则
        # 没有重复组的旧库（或合并完成后）不会修复 fixed+candidate / 旧 not_reproduced。
        task_ids = {str(group["task_id"] or "") for group in groups}
        task_ids |= {str(r.get("task_id") or "") for r in rows}
        if task_id:
            task_ids.add(str(task_id))
        for tid in sorted(t for t in task_ids if t):
            normalization_changed += int(
                await store.normalize_finding_dispositions(tid) or 0)
    return {
        "groups": groups,
        "merges": merges,
        "errors": errors,
        "canonical_ids": sorted(canonical_ids),
        "normalization_planned": normalization_planned,
        "normalization_changed": normalization_changed,
        "semantic_reverification": semantic_queue,
        "changed": bool(
            any(m.get("applied") for m in merges)
            or normalization_changed
            or (not apply and normalization_planned)),
    }


async def _run_on_path(db_path: Path, *, task_id: str = "") -> dict[str, Any]:
    """完整执行：raw before → Store.init（归一并迁移）→ 合并 → raw after。"""
    from qsight.db.store import Store

    before_rows = read_finding_rows(db_path, task_id)
    store = Store(Path(db_path).resolve())
    await store.init()
    try:
        scope = " WHERE task_id=?" if task_id else ""
        args: tuple[Any, ...] = (task_id,) if task_id else ()
        pre_rows = [dict(r) for r in await store._fetchall(
            "SELECT * FROM findings" + scope + " ORDER BY id", args)]
        result = await reconcile_store(store, task_id, apply=True)
    finally:
        await store.close()
    after_rows = read_finding_rows(db_path, task_id)
    normalization_changes = _row_changes(before_rows, pre_rows)
    merge_changes = _row_changes(pre_rows, after_rows)
    merged_row_ids = {
        int(x) for m in result.get("merges") or []
        for x in (m.get("merged_ids") or []) if m.get("applied")
    }
    for item in merge_changes:
        if item["id"] in merged_row_ids:
            item["reason"] = "merged"
        else:
            item["reason"] = "merge_retained_verification"
    reverify = reverification_priority(after_rows)
    return {
        "before": summarize_rows(before_rows),
        "after": summarize_rows(after_rows),
        "existing_merged": _existing_merged(before_rows),
        "groups": result["groups"],
        "merges": result["merges"],
        "errors": result["errors"],
        "normalization_changes": normalization_changes,
        "normalization_planned": result.get("normalization_planned") or [],
        "merge_changes": merge_changes,
        "merged_row_ids": sorted(merged_row_ids),
        "reverification_priority": reverify,
        "reverification_text": render_reverification(reverify),
        "semantic_reverification": result.get("semantic_reverification") or [],
        "changed": bool(result["changed"] or normalization_changes),
    }


async def reconcile_database(
    db_path: Path | str, *, apply: bool = False, backup: bool = True,
    backup_root: Path | str | None = None, task_id: str = "",
    keep_copy: bool = False,
) -> dict[str, Any]:
    """CLI/helper 上层入口。默认 audit：在临时快照上模拟，不写源库。"""
    src = Path(db_path).resolve()
    if not src.is_file():
        return {"ok": False, "error": f"DB 不存在：{src}"}
    task_id = str(task_id or "").strip()
    if apply:
        backup_info = backup_database(src, backup_root=backup_root) if backup else None
        result = await _run_on_path(src, task_id=task_id)
        result.update({
            "ok": True, "db": str(src), "mode": "apply", "applied": True,
            "simulated": False, "backup": backup_info,
        })
        return result
    tmp_ctx: Any = None
    try:
        if keep_copy:
            tmp_ctx = tempfile.mkdtemp(prefix="qsight_finding_reconcile_audit_")
            copy_dir = Path(tmp_ctx)
        else:
            tmp_ctx = tempfile.TemporaryDirectory(
                prefix="qsight_finding_reconcile_audit_")
            copy_dir = Path(tmp_ctx.name)
        copy_info = _copy_sqlite(src, copy_dir / "qsight.db")
        result = await _run_on_path(Path(copy_info["path"]), task_id=task_id)
        result.update({
            "ok": True, "db": str(src), "mode": "audit", "applied": False,
            "simulated": True,
            "copy": {k: copy_info[k] for k in ("bytes", "sha256", "integrity_check")},
        })
        if keep_copy:
            result["copy"]["dir"] = str(copy_dir)
        return result
    finally:
        if tmp_ctx is not None and not keep_copy:
            tmp_ctx.cleanup()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="docs/359 存量 finding 对账：合并同根因重复 + 归一 disposition/status")
    parser.add_argument("action", nargs="?", choices=["audit", "apply"], default="audit",
                        help="audit=在临时快照模拟（默认）；apply=写 --db")
    parser.add_argument("--db", default="data/qsight.db", help="SQLite 库路径")
    parser.add_argument("--apply", action="store_true",
                        help="等同于 action=apply；写入 --db 前默认做一致性备份")
    parser.add_argument("--task-id", default="", help="只处理该任务（默认全部任务）")
    parser.add_argument("--no-backup", action="store_true",
                        help="apply 时不做备份（仅用于已自行备份/副本）")
    parser.add_argument("--backup-root", default="",
                        help="备份目录根（默认与 --db 同目录）")
    parser.add_argument("--summary-out", default="", help="把 JSON 摘要另存到该文件")
    parser.add_argument("--keep-copy", action="store_true",
                        help="audit 时保留临时快照（配合 --summary-out 查看）")
    parser.add_argument("--quiet", action="store_true", help="不打印 JSON 到 stdout")
    args = parser.parse_args(argv)
    apply = bool(args.apply or args.action == "apply")
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        summary: dict[str, Any] = {"ok": False, "error": f"DB 不存在：{db_path}"}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 2
    try:
        summary = asyncio.run(reconcile_database(
            db_path, apply=apply, backup=not args.no_backup,
            backup_root=(args.backup_root or None), task_id=args.task_id,
            keep_copy=bool(args.keep_copy and not apply)))
    except Exception as exc:                               # noqa: BLE001
        summary = {"ok": False, "db": str(db_path), "mode": "apply" if apply else "audit",
                   "error": f"{type(exc).__name__}: {exc}"}
    text = json.dumps(summary, ensure_ascii=False, indent=2)
    if args.summary_out:
        out = Path(args.summary_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if not args.quiet:
        print(text)
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
