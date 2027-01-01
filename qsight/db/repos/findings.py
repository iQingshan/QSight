"""Store 的 findings 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from qsight.core.contracts import Fact, Finding, Goal, Intent, Overview, Trace
from qsight.core.flags import FLAG_RE
from qsight.core.proof_gate import (
    INSUFFICIENT_PROOF_SQL, PROOF_GATE_NOTE, TRANSIENT_AUTH_NOTE,
    credential_login_only, effective_impact_state, effective_verify_state,
    proof_sufficient, transient_auth_failure,
)
from qsight.core.terminal import InvalidRequest, NotFound
from qsight.db.rows import (_curl_from_exchange, _finding_clean_endpoint_list,
                            _finding_endpoint_paths, _finding_entity,
                            _finding_identity, _finding_parse_params,
                            _finding_same_cause, _finding_same_root,
                            ensure_finding_origin_column,
                            finding_is_auto_candidate, finding_normalize_state)
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


# ---------------------------------------------------------------------------
# docs/327 same-root-cause merge helpers
# ---------------------------------------------------------------------------
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_IMPACT_ORDER = {"suspected": 0, "vulnerable": 1, "impact-proven": 2}
_EVIDENCE_LIMIT = 40000
_QUOTES_LIMIT = 12000


def _finding_rank(value: Any, order: dict[str, int]) -> int:
    return order.get(str(value or "").strip().lower(), -1)


def _finding_append_text(old: Any, extra: Any, label: str = "",
                         limit: int = _EVIDENCE_LIMIT) -> str:
    """Append *extra* to *old* once, keeping the canonical evidence head."""
    old_s = str(old or "").strip()
    extra_s = str(extra or "").strip()
    if not extra_s:
        return old_s
    if not old_s:
        return extra_s[:limit]
    if extra_s in old_s:
        return old_s
    prefix = f"\n---\n{label}：" if label else "\n---\n"
    if len(old_s) + len(prefix) + len(extra_s) <= limit:
        return old_s + prefix + extra_s
    # 空间不够时保留 canonical 证据的开头，再追加新证据。
    keep_old = max(1000, limit - len(prefix) - min(len(extra_s), limit // 2))
    old_part = old_s[:keep_old]
    if len(old_part) < len(old_s):
        old_part += "\n...[中间证据已截断]..."
    return (old_part + prefix + extra_s)[:limit]


def _finding_merge_quotes(values: Iterable[Any], limit: int = _QUOTES_LIMIT) -> str:
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        joined = "\n---\n".join(out)
        if text in joined or (joined and joined in text):
            continue
        out.append(text)
    return "\n---\n".join(out)[:limit]


def _finding_int_refs(value: Any) -> list[int]:
    raw = value
    if isinstance(value, str):
        try:
            raw = json.loads(value) if value.strip() else []
        except Exception:
            raw = []
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[int] = []
    for item in raw:
        try:
            eid = int(item)
        except (TypeError, ValueError):
            continue
        if eid > 0 and eid not in out:
            out.append(eid)
    return out


def _finding_endpoint_labels(text: Any) -> list[str]:
    """Affected endpoint labels (method+path/URL) found in evidence text."""
    blob = str(text or "")
    labels: list[str] = []
    request_re = re.compile(
        r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
        r"(https?://[^\s)\]\"'<>，。；、（）`]+|/[^\s)\]\"'<>，。；、（）`]+)", re.I)
    for m in request_re.finditer(blob):
        label = f"{m.group(1).upper()} {m.group(2).rstrip('.,;:')}"
        if label not in labels:
            labels.append(label)
    for m in re.finditer(r"https?://[^\s)\]\"'<>，。；、（）`]+", blob):
        label = m.group(0).rstrip(".,;:")
        if label not in labels:
            labels.append(label)
    return labels


def _finding_json_list(value: Any) -> list[str]:
    """把 affected_endpoints 列（JSON 字符串 / list）归一成去重字符串列表。"""
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else []
        except Exception:
            raw = []
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    for item in raw:
        text = str(item or "").strip().lower()
        if text and text not in out:
            out.append(text)
    return out


def _finding_identity_from_row(row: dict[str, Any]) -> dict[str, Any]:
    """给既有 finding 行重建结构化身份（旧行没有列时退回标题/证据提取）。"""
    return _finding_identity(
        str(row.get("title") or ""), str(row.get("evidence") or ""),
        target=str(row.get("target") or ""), endpoint=str(row.get("endpoint") or ""),
        parameter=str(row.get("parameter") or ""),
        vulnclass=str(row.get("vulnclass") or ""),
        root_cause=str(row.get("root_cause") or ""),
    )


def _finding_identity_fields(identity: dict[str, Any], *,
                             endpoints: Iterable[Any] = ()) -> dict[str, Any]:
    """把身份 dict 变成可直接落库的列值（affected_endpoints 为 JSON）。"""
    # docs/360 P0-2：落库前再清洗一次端点（外部 CDN / HTML 标签 / OS 路径不进库）。
    merged_eps = _finding_clean_endpoint_list(
        list(identity.get("endpoints") or []) + list(endpoints or []),
        host=str(identity.get("target") or ""))
    return {
        "target": str(identity.get("target") or "")[:255],
        "endpoint": str(identity.get("endpoint") or "")[:500],
        "parameter": str(identity.get("parameter") or "")[:500],
        "vulnclass": str(identity.get("vulnclass") or "")[:120],
        "root_cause": str(identity.get("root_cause") or "")[:255],
        "dedupe_key": str(identity.get("dedupe_key") or "")[:500],
        "root_cause_key": str(identity.get("root_cause_key") or "")[:500],
        "affected_endpoints": json.dumps(merged_eps[:40], ensure_ascii=False),
    }


class FindingsRepo(StoreBase):
    """findings 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def verify_finding(self, task_id: str, finding_id: int, *, intent_id: int,
                             result: str, note: str = "", proof_level: int = 0,
                             proof_basis: str = "", evidence_quotes: str = "",
                             counterevidence: str = "") -> dict:
        """独立复核一条发现。

        Gatyusha 硬约束：**复核意图必须不同于原始发现意图** —— 原始记录不能自证。
        result ∈ verified / not_reproduced / suspect。

        Proof gate: verified 需要 proof_level>=3 且非空 evidence_quotes
        （本次传入或 finding 上已有），否则只记为 suspect 并撤销旧的
        vulnerable / impact-proven 影响状态。
        """
        row = await self._fetchone("SELECT * FROM findings WHERE id=? AND task_id=?",
                                   (finding_id, task_id))
        if not row:
            raise ValueError(f"发现 #{finding_id} 不属于本任务")
        if int(row["intent_id"] or 0) == int(intent_id or 0):
            raise ValueError("复核必须来自不同意图：原始发现意图不能给自己作证")
        requested = str(result or "")
        state = {"verified": "verified", "not_reproduced": "not_reproduced",
                 "suspect": "suspect", "reproduced": "verified",
                 "reproducible": "verified"}.get(requested.strip().lower(), "suspect")
        has_proof_update = bool(proof_level or proof_basis or evidence_quotes or counterevidence)
        # 未传 proof 字段时保留 finding 上已有证明；传了则按本次提交的值判定。
        eff_level = (max(0, min(4, int(proof_level or 0))) if has_proof_update
                     else row["proof_level"])
        eff_quotes = (str(evidence_quotes or "") if has_proof_update
                      else row["evidence_quotes"])
        _row_view = dict(row)
        _row_view["proof_level"] = eff_level
        _row_view["evidence_quotes"] = eff_quotes
        _login_only = credential_login_only(_row_view)
        # docs/326: 已 verified 的弱口令登录证明，不能被“旧 token 过期/401”复核成
        # suspect/not_reproduced —— 那只说明当前会话失效，不是“无认证后影响”的反证。
        _preserve_transient = bool(
            state != "verified"
            and str(row["verify_state"] or "").strip().lower() == "verified"
            and proof_sufficient(row["proof_level"], row["evidence_quotes"])
            and credential_login_only(row)
            and transient_auth_failure(f"{note}\n{counterevidence}")
        )
        if _preserve_transient:
            state = "verified"
            # 本次复核没有带来足以替换的 proof：继续使用 finding 上已存的登录证明。
            eff_level = row["proof_level"]
            eff_quotes = row["evidence_quotes"]
            _row_view["proof_level"] = eff_level
            _row_view["evidence_quotes"] = eff_quotes
            _login_only = credential_login_only(_row_view)
        downgraded = (state == "verified"
                      and effective_verify_state(state, eff_level, eff_quotes) != "verified")
        if downgraded:
            state = "suspect"
        _note = (note or "")[:1000]
        if _preserve_transient and not downgraded:
            _note = (_note + "\n" + TRANSIENT_AUTH_NOTE)[:1000]
        elif downgraded:
            _suffix = "\n" + PROOF_GATE_NOTE
            _note = _note[:max(0, 1000 - len(_suffix))] + _suffix
        # Critic self-check (docs/332 P1): review the claim/oracle, evidence and
        # observed outcome at the verification boundary.  Only a fatal,
        # high-confidence issue (explicit contradiction / hollow status-only
        # oracle) can revoke a verified state; ordinary quality warnings are
        # returned for review and never rewrite proof.  This runs before the
        # write lock so state + proof are still committed atomically.
        _critique: dict = {}
        _critic_applied = False
        try:
            from qsight.core import critic as _critic

            _critic_view = dict(row)
            _critic_view.update({
                "verify_state": state, "proof_level": eff_level,
                "evidence_quotes": eff_quotes, "verify_note": _note,
                "counterevidence": (row["counterevidence"] if _preserve_transient
                                    else str(counterevidence or "" if has_proof_update
                                             else row["counterevidence"] or "")),
            })
            _critique = _critic.critique_finding(_critic_view)
            if state == "verified" and _critique.get("auto_downgrade"):
                _codes = ", ".join(str(x) for x in _critique.get("issue_codes", [])[:6])
                _suffix = ("\n[critic] " + str(_critique.get("recommendation") or "downgrade")
                           + (f": {_codes}" if _codes else ""))[:240]
                _note = (_note[:max(0, 1000 - len(_suffix))] + _suffix)
                state = "suspect"
                downgraded = True
                _critic_applied = True
        except Exception as _critic_exc:  # noqa: BLE001 - critic must never break verification
            _critique = {"verdict": "error", "error": str(_critic_exc)[:200]}
        # 同一次写锁/提交内写 proof 与 state：避免并发启动对账看到中间态
        # （state 已 verified、proof 还没落库）而误降级。
        async with self._write_lock:
            if has_proof_update and not _preserve_transient:
                await self.db.execute(
                    "UPDATE findings SET proof_level=?, proof_basis=?, evidence_quotes=?,"
                    " counterevidence=? WHERE task_id=? AND id=?",
                    (max(0, min(4, int(proof_level or 0))), str(proof_basis or "")[:80],
                     str(evidence_quotes or "")[:4000], str(counterevidence or "")[:2000],
                     task_id, int(finding_id or 0)))
            await self.db.execute(
                "UPDATE findings SET verify_state=?, verified_by=?, verify_note=?, updated_at=?"
                " WHERE id=?", (state, int(intent_id or 0), _note, now(), finding_id))
            if state in ("not_reproduced", "discarded"):
                # A report written while the finding was positive is a deliverable
                # for a claim that is now refuted.  Keeping it lets stale "verified"
                # prose outlive the finding state (real task: #1 RCE report remained
                # positive after the fixed-echo refutation).  Suspect/candidate
                # reports are left alone; only explicit negative verdicts invalidate.
                await self.db.execute(
                    "UPDATE findings SET report='' WHERE task_id=? AND id=?",
                    (task_id, int(finding_id or 0)))
            if state == "verified" and _login_only:
                # 弱口令登录成功 = 可复现的 credential finding；影响证明仍需
                # 认证后的业务数据/状态证据，不能只因登录成功标成 impact-proven。
                await self.db.execute(
                    "UPDATE findings SET impact_state='vulnerable'"
                    " WHERE task_id=? AND id=?", (task_id, int(finding_id or 0)))
            # 复核为 suspect/not_reproduced（或 proof 不足被降级）时，旧的
            # vulnerable / impact-proven 不能继续有效；否则 #214 已出现反证却仍以
            # impact-proven 驱动目标链（hfsz 误报）。
            if state != "verified":
                await self.db.execute(
                    "UPDATE findings SET impact_state='suspected'"
                    " WHERE task_id=? AND id=?"
                    " AND impact_state IN ('impact-proven','vulnerable')",
                    (task_id, int(finding_id or 0)))
            await self.db.commit()
        await self.add_activity(task_id, intent_id, 0, "system",
                                f"复核发现 #{finding_id}：{state}", _note[:400], kind="system")
        _critic_review_id = ""
        if _critic_applied:
            # Record the automatic downgrade as an approved review request, so
            # the state change is visible in the same audit trail as manual
            # retractions (the finding already has state='suspect' above).
            try:
                from qsight.core import critic as _critic

                _resolved = await _critic.request_downgrade(
                    self, task_id, int(finding_id),
                    reason="; ".join(str(x.get("message") or "") for x in
                                     _critique.get("fatal_issues", [])[:3])[:600],
                    requested_by="critic:verify_finding", critique=_critique,
                    auto_apply=True)
                _critic_review_id = str((_resolved.get("review") or _resolved).get("id") or "")[:80]
            except Exception:  # noqa: BLE001 - already downgraded atomically above
                _critic_review_id = ""
        _critic_summary = {
            k: _critique.get(k) for k in
            ("verdict", "ok", "recommendation", "auto_downgrade", "issues",
             "issue_codes", "dimensions", "counts")
        } if _critique else {}
        return {"finding_id": finding_id, "verify_state": state,
                "downgraded": bool(downgraded), "requested_result": requested,
                "preserved_transient_auth": bool(_preserve_transient),
                "critique": _critic_summary,
                "critic_downgraded": bool(_critic_applied),
                "critic_review_id": _critic_review_id}
    async def finding_pool(self, task_id: str, *, limit: int = 6) -> dict:
        """发现池：候选 / 已确认 / 未复现 / 已丢弃（候选→复核流水线）。

        语义：
        * candidate     —— 刚上报，还没被独立复核（不可信）
        * verified      —— 独立复核通过（可以进报告/计入目标）
        * not_reproduced —— 自动复核未通过（不进报告，但保留记录供人工复测）
        * discarded      —— 显式/人工丢弃（不进报告）
        * merged         —— 同根因合并，只留痕，不参与候选/确认/否定计数
        """
        rows = await self.list_findings(task_id, limit=400)
        cand = [r for r in rows if str(r.get("verify_state") or "candidate") in
                {"candidate", "unverified", "suspect"}]
        ok = [r for r in rows if str(r.get("verify_state") or "") == "verified"]
        not_repro = [r for r in rows if str(r.get("verify_state") or "") == "not_reproduced"]
        discarded = [r for r in rows if str(r.get("verify_state") or "") == "discarded"]
        merged_row = await self._fetchone(
            "SELECT COUNT(*) AS n FROM findings WHERE task_id=?"
            " AND COALESCE(status,'')='merged'", (task_id,))
        merged_n = int((merged_row["n"] if merged_row else 0) or 0)
        return {
            "candidates": [{"id": int(r["id"]), "title": str(r["title"])[:70],
                            "severity": str(r.get("severity") or "medium")} for r in cand[:limit]],
            "candidate_n": len(cand), "verified_n": len(ok),
            "not_reproduced_n": len(not_repro), "discarded_n": len(discarded),
            "closed_n": len(not_repro) + len(discarded), "merged_n": merged_n,
        }
    async def manual_review_finding(self, task_id: str, finding_id: int, *,
                                    result: str, note: str = "",
                                    proof_level: int | None = None,
                                    proof_basis: str = "",
                                    evidence_quotes: str | None = None,
                                    counterevidence: str = "") -> dict:
        """人工复核（前端按钮）：不受"必须不同意图"约束，verified_by 记 -1。

        人工确认同样要通过证明门禁：只有 finding 已有（或本次随复核提交的）
        proof_level>=3 且非空 evidence_quotes 才能是 verified；否则降为 suspect。
        """
        row = await self._fetchone("SELECT * FROM findings WHERE id=? AND task_id=?",
                                   (finding_id, task_id))
        if not row:
            raise ValueError(f"发现 #{finding_id} 不属于本任务")
        requested = "verified" if result == "verified" else "discarded"
        sets: list[str] = []
        args: list[Any] = []
        if proof_level is not None:
            sets.append("proof_level=?")
            args.append(max(0, min(4, int(proof_level or 0))))
        if proof_basis:
            sets.append("proof_basis=?")
            args.append(str(proof_basis or "")[:80])
        if evidence_quotes is not None:
            sets.append("evidence_quotes=?")
            args.append(str(evidence_quotes or "")[:4000])
        if counterevidence:
            sets.append("counterevidence=?")
            args.append(str(counterevidence or "")[:2000])
        eff_level = (row["proof_level"] if proof_level is None else proof_level)
        eff_quotes = (row["evidence_quotes"] if evidence_quotes is None
                      else evidence_quotes)
        _row_view = dict(row)
        _row_view["proof_level"] = eff_level
        _row_view["evidence_quotes"] = eff_quotes
        _login_only = credential_login_only(_row_view)
        state = (effective_verify_state(requested, eff_level, eff_quotes)
                 if requested == "verified" else "discarded")
        downgraded = requested == "verified" and state != "verified"
        _note = (note or "人工判定")[:500]
        if downgraded:
            _suffix = "\n" + PROOF_GATE_NOTE
            _note = _note[:max(0, 500 - len(_suffix))] + _suffix
        async with self._write_lock:
            if sets:
                await self.db.execute(
                    "UPDATE findings SET " + ", ".join(sets) + " WHERE task_id=? AND id=?",
                    (*args, task_id, finding_id))
            await self.db.execute(
                "UPDATE findings SET verify_state=?, verify_note=?, verified_by=-1, updated_at=?"
                " WHERE id=?", (state, _note, now(), finding_id))
            if state == "discarded":
                # 丢弃时清理旧 proof：discarded 行不得继续携带 proof_level/proof_basis，
                # 否则后续合并/再上报可能把旧 proof 当成有效证明。
                await self.db.execute(
                    "UPDATE findings SET proof_level=0, proof_basis='',"
                    " disposition=CASE WHEN COALESCE(disposition,'')='fixed' THEN 'open'"
                    " ELSE disposition END,"
                    " status=CASE WHEN status='fixed' THEN 'open' ELSE status END"
                    " WHERE task_id=? AND id=?", (task_id, int(finding_id or 0)))
            if state == "verified" and _login_only:
                await self.db.execute(
                    "UPDATE findings SET impact_state='vulnerable'"
                    " WHERE task_id=? AND id=?", (task_id, int(finding_id or 0)))
            if state != "verified":
                await self.db.execute(
                    "UPDATE findings SET impact_state='suspected'"
                    " WHERE task_id=? AND id=?"
                    " AND impact_state IN ('impact-proven','vulnerable')",
                    (task_id, int(finding_id or 0)))
            await self.db.commit()
        return {"id": finding_id, "verify_state": state,
                "downgraded": bool(downgraded), "requested_result": requested}
    async def discard_finding(self, task_id: str, finding_id: int, *, intent_id: int,
                              reason: str = "") -> dict:
        """显式丢弃一条证明不了的候选（shannon 的 DROP）。"""
        row = await self._fetchone("SELECT * FROM findings WHERE id=? AND task_id=?",
                                   (finding_id, task_id))
        if not row:
            raise ValueError(f"发现 #{finding_id} 不属于本任务")
        await self._exec(
            "UPDATE findings SET verify_state='discarded', verify_note=?, verified_by=?,"
            " impact_state='suspected', proof_level=0, proof_basis='',"
            " report='',"
            " disposition=CASE WHEN COALESCE(disposition,'')='fixed' THEN 'open' ELSE disposition END,"
            " status=CASE WHEN status='fixed' THEN 'open' ELSE status END, updated_at=?"
            " WHERE id=?",
            ((reason or "无法证明")[:500], int(intent_id or 0), now(), finding_id))
        return {"id": finding_id, "verify_state": "discarded"}
    async def apply_retest_reproduction(self, task_id: str, finding_id: int, *,
                                        note: str = "自动 LLM 复测复现") -> dict:
        """自动复测（LLM retester）的复现结论也要过证明门禁。

        只有 finding 已带 proof_level>=3 + evidence_quotes 才能置 verified；
        否则只记为 suspect 并撤销旧的 vulnerable / impact-proven 状态。
        """
        row = await self._fetchone("SELECT * FROM findings WHERE id=? AND task_id=?",
                                   (finding_id, task_id))
        if not row:
            raise ValueError(f"发现 #{finding_id} 不属于本任务")
        ts = now()
        if not proof_sufficient(row["proof_level"], row["evidence_quotes"]):
            _note = (str(note or "")[:1000 - len(PROOF_GATE_NOTE) - 1]
                     + "\n" + PROOF_GATE_NOTE)[:1000]
            await self._exec(
                "UPDATE findings SET verify_state='suspect', verify_note=?,"
                " impact_state=CASE WHEN impact_state IN ('impact-proven','vulnerable')"
                " THEN 'suspected' ELSE impact_state END, updated_at=?"
                " WHERE task_id=? AND id=?",
                (_note, ts, task_id, int(finding_id)))
            return {"finding_id": int(finding_id), "verify_state": "suspect",
                    "downgraded": True}
        _login_only = credential_login_only(row)
        if _login_only:
            await self._exec(
                "UPDATE findings SET verify_state='verified',"
                " impact_state='vulnerable', verify_note=?, updated_at=?"
                " WHERE task_id=? AND id=?"
                " AND COALESCE(proof_level,0)>=3 AND TRIM(COALESCE(evidence_quotes,''))<>''",
                (str(note or "")[:1000], ts, task_id, int(finding_id)))
            return {"finding_id": int(finding_id), "verify_state": "verified",
                    "downgraded": False, "impact_state": "vulnerable"}
        await self._exec(
            "UPDATE findings SET verify_state='verified',"
            " impact_state=CASE WHEN impact_state='impact-proven' THEN impact_state"
            " ELSE 'vulnerable' END, verify_note=?, updated_at=?"
            " WHERE task_id=? AND id=?"
            " AND COALESCE(proof_level,0)>=3 AND TRIM(COALESCE(evidence_quotes,''))<>''",
            (str(note or "")[:1000], ts, task_id, int(finding_id)))
        return {"finding_id": int(finding_id), "verify_state": "verified",
                "downgraded": False}
    async def set_finding_disposition(
        self, task_id: str, finding_id: int, disposition: str, *,
        note: str = "", independent_retest: bool = False,
        intent_id: int = 0, source: str = "",
    ) -> dict:
        """设置独立的处置状态 disposition（open / fixed / accepted）。

        docs/359 P0-3/P1-3：``disposition`` 与 ``verify_state`` / ``impact_state``
        分离。``fixed`` 只有在 finding 本身是 proof-backed verified 时才允许设置：
        candidate / unverified / suspect 不得标 fixed（否则就是“处置覆盖验证状态”）。
        这是唯一允许写 fixed 的入口；旧的 ``status`` 同步写入以兼容旧读取方。
        """
        disp = str(disposition or "").strip().lower()
        if disp == "risk_accepted":
            disp = "accepted"
        if disp not in ("open", "fixed", "accepted"):
            raise ValueError(f"非法 disposition：{disposition!r}（只允许 open/fixed/accepted）")
        row = await self._fetchone(
            "SELECT * FROM findings WHERE id=? AND task_id=?", (int(finding_id), task_id))
        if not row:
            raise ValueError(f"发现 #{finding_id} 不属于本任务")
        current = dict(row)
        cur_disp = str(current.get("disposition") or "").strip().lower() or "open"
        old_state = str(current.get("verify_state") or "").strip().lower() or "unverified"
        _note = str(note or "")[:800]
        if disp == "fixed":
            proof_ok = proof_sufficient(current.get("proof_level"), current.get("evidence_quotes"))
            if old_state != "verified" or not proof_ok:
                reason = (
                    f"fixed 需要 proof-backed verified finding；当前 verify_state={old_state}, "
                    f"proof_level={current.get('proof_level')}, "
                    f"evidence_quotes={'有' if str(current.get('evidence_quotes') or '').strip() else '无'}"
                    " → 不标 fixed（candidate/unverified 不得标 fixed）")
                await self.add_activity(
                    task_id, int(intent_id or 0), 0, "system",
                    "处置未生效（fixed 需要已验证+proof）",
                    f"finding #{finding_id} 保持 disposition={cur_disp}：{reason}"
                    + (f"；{_note}" if _note else ""), kind="system")
                return {"ok": False, "finding_id": int(finding_id),
                        "disposition": cur_disp, "verify_state": old_state,
                        "status": str(current.get("status") or ""), "reason": reason}
        ts = now()
        extra_note = _note
        if disp == "fixed":
            extra_note = ((extra_note + "\n") if extra_note else "") + (
                "处置=fixed（独立复测确认修复）" if independent_retest
                else "处置=fixed（调用方确认修复；未标记 independent_retest）")
        async with self._write_lock:
            await self.db.execute(
                "UPDATE findings SET disposition=?, status=?, verify_note=?, updated_at=?"
                " WHERE task_id=? AND id=?",
                (disp, disp, ((str(current.get("verify_note") or "")
                               + ("\n" if extra_note else "") + extra_note)[:1000]),
                 ts, task_id, int(finding_id)))
            await self.db.commit()
        if cur_disp != disp or disp in ("fixed", "accepted"):
            await self.add_activity(
                task_id, int(intent_id or 0), 0, "system",
                f"处置更新：{cur_disp} → {disp}",
                f"finding #{finding_id} disposition={disp}；verify_state 保持 {old_state}"
                + (f"；{_note}" if _note else ""), kind="system")
        return {"ok": True, "finding_id": int(finding_id), "disposition": disp,
                "verify_state": old_state, "status": disp,
                "previous_disposition": cur_disp,
                "independent_retest": bool(independent_retest)}
    async def normalize_finding_dispositions(self, task_id: str = "") -> int:
        """docs/360 P0-1：把 disposition / verify_state / impact_state 诚实归一。

        迁移映射（只用于历史数据 / 直接写 status 的旧路径）：
        * legacy ``status`` → ``disposition``：fixed→fixed；accepted/risk_accepted→accepted；
          其余（open/unknown/空）→open；merged 行保留 status=merged。
        * **fixed 只允许 proof-backed verified**。``disposition=fixed`` 但
          ``verify_state`` 不是 verified、或 verified 但 proof 不充分
          （proof_level<3 / evidence_quotes 空）→ ``disposition=open``、
          ``status=open``；**verify_state 保留原值**（candidate/unverified/suspect
          保持不变；无 proof 的 verified 降为 suspect；缺失补 unverified）。
          即旧 ``fixed + candidate`` → ``candidate + open``，不是 ``not_reproduced``。
        * **不自动产生否定**：``not_reproduced`` / ``discarded`` 只能来自独立复核/丢弃。
          旧版迁移曾把 candidate/unverified 写成 not_reproduced；本函数会按迁移
          note 里的原始状态修复回 candidate 等，并追加 ``[状态修复]``（幂等）。
        * 非 merged 行的 legacy ``status`` 与 disposition 同步（open/fixed/accepted）。

        幂等；返回被改写的行数。
        """
        scope = " AND task_id=?" if task_id else ""
        extra: tuple[Any, ...] = (task_id,) if task_id else ()
        ts = now()
        changed = 0
        async with self._write_lock:
            cur = await self.db.execute(
                "SELECT id, status, disposition, verify_state, impact_state,"
                " proof_level, evidence_quotes, COALESCE(verify_note,'') verify_note"
                " FROM findings WHERE 1=1" + scope + " ORDER BY id", extra)
            rows = [dict(r) for r in (await cur.fetchall() or [])]
            for r in rows:
                norm = finding_normalize_state(r)
                if not norm["changed"]:
                    continue
                await self.db.execute(
                    "UPDATE findings SET status=?, disposition=?, verify_state=?,"
                    " impact_state=?, verify_note=?, updated_at=? WHERE id=?",
                    (norm["status"], norm["disposition"], norm["verify_state"],
                     norm["impact_state"], norm["verify_note"],
                     ts, int(r["id"])))
                changed += 1
            await self.db.commit()
        return changed
    async def reconcile_proof_consistency(self, task_id: str = "") -> int:
        """修复历史上 proof 不足却仍为 verified / vulnerable 的 finding。

        启动时调用（也可单独调用）；幂等：已修复的行不会被重复改写。返回
        被降级的行数（verify_state 或 impact_state 至少一项被修复）。
        """
        scope = " AND task_id=?" if task_id else ""
        extra: tuple[Any, ...] = (task_id,) if task_id else ()
        ts = now()
        suffix = "\n" + PROOF_GATE_NOTE
        async with self._write_lock:
            cur = await self.db.execute(
                "UPDATE findings SET verify_state='suspect',"
                " impact_state=CASE WHEN impact_state IN ('impact-proven','vulnerable')"
                " THEN 'suspected' ELSE impact_state END,"
                " verify_note=substr(COALESCE(verify_note,'') || ?,1,1000),"
                " updated_at=?"
                " WHERE COALESCE(verify_state,'')='verified' AND "
                + INSUFFICIENT_PROOF_SQL + scope,
                (suffix, ts, *extra))
            n_verified = int(cur.rowcount or 0)
            cur = await self.db.execute(
                "UPDATE findings SET impact_state='suspected', updated_at=?"
                " WHERE impact_state IN ('impact-proven','vulnerable')"
                " AND (COALESCE(verify_state,'')<>'verified' OR "
                + INSUFFICIENT_PROOF_SQL + ")" + scope,
                (ts, *extra))
            n_impact = int(cur.rowcount or 0)
            # docs/326: 历史弱口令 finding 已有登录成功 proof 但被标
            # impact-proven 的，封顶为 vulnerable；不降为 suspect。
            cur = await self.db.execute(
                "SELECT * FROM findings WHERE COALESCE(verify_state,'')='verified'"
                " AND impact_state='impact-proven' AND COALESCE(proof_level,0)>=3"
                " AND TRIM(COALESCE(evidence_quotes,''))<>''" + scope, extra)
            _cred_rows = await cur.fetchall()
            n_capped = 0
            for _r in _cred_rows or []:
                if credential_login_only(_r):
                    await self.db.execute(
                        "UPDATE findings SET impact_state='vulnerable', updated_at=?"
                        " WHERE id=?", (ts, int(_r["id"])))
                    n_capped += 1
            await self.db.commit()
        # docs/360 P0-1：proof 裁决之后再归一 disposition/verify_state/impact_state
        #（例如 fixed + 无 proof verified 先被降为 suspect，再回落 open + suspect；
        #  不会自动写成 not_reproduced）。
        n_norm = 0
        try:
            n_norm = int(await self.normalize_finding_dispositions(task_id) or 0)
        except Exception:                                    # noqa: BLE001
            pass
        return max(0, n_verified) + max(0, n_impact) + n_capped + n_norm
    async def unreviewed_findings(self, task_id: str, *, min_severity: str = "high",
                                  limit: int = 8) -> list[dict]:
        """未复核的高危发现（planner 用来决定要不要派复核意图）。"""
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        rows = await self.list_findings(task_id, limit=100)
        need = [r for r in rows
                if order.get(str(r.get("severity")), 9) <= order.get(min_severity, 1)
                and str(r.get("verify_state") or "unverified") == "unverified"]
        return need[:limit]
    async def match_traffic(self, task_id: str, evidence: str, *, limit: int = 5) -> list[int]:
        """从证据文本里提取 URL，匹配本任务最近的真实请求，返回 exchange id 列表。

        用于把漏洞与"复现它的流量"绑定：报告里可以直接贴原始请求/响应。
        """
        if not evidence:
            return []
        urls = re.findall(r"https?://[^\s'\"<>)\]]+", evidence)[:3]
        if not urls:
            return []
        ids: list[int] = []
        for u in urls:
            base = u.split("?", 1)[0]
            rows = await self._fetchall(
                "SELECT id FROM exchanges WHERE task_id=? AND url LIKE ?"
                " ORDER BY id DESC LIMIT ?", (task_id, base + "%", limit))
            for r in rows:
                if int(r["id"]) not in ids:
                    ids.append(int(r["id"]))
        return ids[:limit]
    async def finding_traffic(self, finding_id: int) -> list[dict]:
        """取某漏洞绑定的完整流量（按绑定顺序）。"""
        row = await self._fetchone("SELECT traffic_refs FROM findings WHERE id=?", (finding_id,))
        refs = _loads(row["traffic_refs"] if row else None, []) or []
        out: list[dict] = []
        for eid in refs:
            ex = await self.get_exchange(int(eid))
            if ex:
                out.append(ex)
        return out
    async def _merge_findings_unlocked(
        self, task_id: str, canonical_id: int, duplicate_ids: Iterable[int] = (),
        *, evidence: str = "", title: str = "", severity: str = "", note: str = "同根因合并",
        intent_id: int = 0, traffic_refs: Iterable[int] | None = None,
        repro: str = "", identity: dict[str, Any] | None = None,
    ) -> dict:
        """Merge rows into the canonical finding. Caller must hold ``_write_lock``."""
        # 懒迁移 origin 列（自动候选来源标识；老库没有该列时由本函数补上）。
        await ensure_finding_origin_column(self)
        row = await self._fetchone(
            "SELECT * FROM findings WHERE id=? AND task_id=?", (int(canonical_id), task_id))
        if not row:
            raise ValueError(f"发现 #{canonical_id} 不属于本任务")
        canonical = dict(row)
        dups: list[dict] = []
        for did in duplicate_ids or ():
            try:
                did_i = int(did)
            except (TypeError, ValueError):
                continue
            if did_i == int(canonical_id):
                continue
            drow = await self._fetchone(
                "SELECT * FROM findings WHERE id=? AND task_id=?", (did_i, task_id))
            if not drow or any(int(x["id"]) == did_i for x in dups):
                continue
            if str(drow["status"] or "").strip().lower() == "merged":
                continue
            dups.append(dict(drow))
        rows = [canonical] + dups
        ts = now()

        # docs/359 P0-2：结构化根因身份与 affected endpoints 列表（跨端点同根因合并）。
        canon_identity = _finding_identity_from_row(canonical)
        new_identity = dict(identity or _finding_identity(title, evidence))
        merged_identity = dict(canon_identity)
        for key in ("target", "endpoint", "vulnclass", "root_cause"):
            if not str(merged_identity.get(key) or "").strip():
                merged_identity[key] = new_identity.get(key) or ""
        if (not str(canonical.get("root_cause") or "").strip()
                and new_identity.get("explicit_root_cause")):
            merged_identity["root_cause"] = new_identity.get("root_cause") or ""
        # 参数取并集（同根因合并后参数可能覆盖多个入口）
        merged_params: list[str] = []
        for source in [canonical, *dups]:
            for name in _finding_parse_params(source.get("parameter") or ""):
                if name not in merged_params:
                    merged_params.append(name)
        for name in new_identity.get("params") or []:
            if name not in merged_params:
                merged_params.append(name)
        merged_identity["parameter"] = ",".join(merged_params)
        merged_identity["params"] = merged_params
        merged_identity["dedupe_key"] = "|".join((
            str(merged_identity.get("target") or ""),
            str(merged_identity.get("endpoint") or ""),
            ",".join(merged_params),
            str(merged_identity.get("vulnclass") or ""),
            str(merged_identity.get("root_cause") or ""),
        ))
        merged_identity["root_cause_key"] = "|".join((
            str(merged_identity.get("target") or ""),
            ",".join(merged_params),
            str(merged_identity.get("vulnclass") or ""),
            str(merged_identity.get("root_cause") or ""),
        ))
        # docs/360 P0-2：合并只收集"真的 HTTP 请求目标"——URL/请求行 + 显式 endpoint；
        # 不再从 HTML 标签(`</title>`/`<script>`)/CDN/命令输出抽路径，也不把原始 URL
        # label 兜底塞进 affected_endpoints。不同主机的 URL 直接丢弃。
        target_host = str(merged_identity.get("target") or "")
        raw_eps: list[Any] = [canonical.get("endpoint"),
                              *(merged_identity.get("endpoints") or [])]
        for source in [canonical, *dups]:
            raw_eps.extend(_finding_json_list(source.get("affected_endpoints")))
            raw_eps.extend(_finding_endpoint_paths(
                f"{source.get('title') or ''}\n{source.get('evidence') or ''}",
                host=target_host, bare=False))
        raw_eps.extend(new_identity.get("endpoints") or [])
        raw_eps.extend(_finding_endpoint_paths(
            f"{title}\n{evidence}", host=target_host, bare=False))
        merged_endpoints: list[str] = []
        for ep in _finding_clean_endpoint_list(raw_eps, host=target_host):
            if ep and ep not in merged_endpoints:
                merged_endpoints.append(ep)
        identity_cols = _finding_identity_fields(
            merged_identity, endpoints=merged_endpoints)
        affected_endpoints = _finding_json_list(identity_cols["affected_endpoints"])

        # severity: escalate only, never let a duplicate lower the canonical level.
        # 自动候选（_auto_cand）只是待复测线索：它参与的合并最多贡献 medium，不能把
        # canonical 自动抬成 high/critical；显式 finding 的 severity 不受此限制。
        merged_severity = str(canonical.get("severity") or "medium").strip().lower()
        if merged_severity not in _SEVERITY_ORDER:
            merged_severity = "medium"
        for _src_row in dups:
            cand_l = str(_src_row.get("severity") or "").strip().lower()
            if (finding_is_auto_candidate(_src_row)
                    and _finding_rank(cand_l, _SEVERITY_ORDER)
                    > _finding_rank("medium", _SEVERITY_ORDER)):
                cand_l = "medium"
            if _finding_rank(cand_l, _SEVERITY_ORDER) > _finding_rank(merged_severity, _SEVERITY_ORDER):
                merged_severity = cand_l
        _new_sev = str(severity or "").strip().lower()
        if _finding_rank(_new_sev, _SEVERITY_ORDER) > _finding_rank(merged_severity, _SEVERITY_ORDER):
            merged_severity = _new_sev

        # evidence / affected endpoints: canonical evidence first, unique additions after.
        old_evidence = str(canonical.get("evidence") or "")
        merged_evidence = old_evidence
        additions: list[tuple[str, str]] = [
            (f"finding #{r['id']}", str(r.get("evidence") or "")) for r in dups]
        if str(evidence or "").strip():
            additions.append(("新上报", str(evidence)))
        for label, added in additions:
            merged_evidence = _finding_append_text(
                merged_evidence, added, f"{note}（{label}）")
        affected_endpoints = affected_endpoints[:40]
        # 保留"合并受影响端点"审计段，但只列清洗后的真实端点（不再列 CDN/HTML/
        # 命令输出路径）；旧测试与人工审计都依赖这个标记。
        if additions and affected_endpoints:
            _labels = [f"GET {ep}" for ep in affected_endpoints[:20]]
            merged_evidence = _finding_append_text(
                merged_evidence, "；".join(_labels), "合并受影响端点")
        identity_cols["affected_endpoints"] = json.dumps(
            affected_endpoints, ensure_ascii=False)
        merged_disposition = str(canonical.get("disposition") or "").strip().lower()
        if merged_disposition not in ("open", "fixed", "accepted"):
            old_status = str(canonical.get("status") or "").strip().lower()
            merged_disposition = (
                "fixed" if old_status == "fixed" else
                "accepted" if old_status in ("accepted", "risk_accepted") else "open")

        # proof / verify state: docs/359 P0-2 合并必须保留"最强验证"，不能让后面的
        # 弱重复行把 canonical 的已验证/已复核结论冲掉。按
        # verified(proof-backed) > verified > suspect > not_reproduced > discarded
        # > candidate/unverified 选最强来源；相同等级优先 canonical。severity 只升不降。
        #
        # 反证写入保护：canonical 已被否定（not_reproduced/discarded）时，合并/再上报
        # 只是"再加一条同根因记录"，不是独立 verify。旧 merged 子项或新上报的
        # verified/proof 一律不得灌回已否定的 canonical；proof 清零。唯一恢复路径是
        # 对 canonical 本身执行 verify_finding 并成功（成功后再合并，canonical 已不是
        # 否定状态，走下面的正常"保留最强验证"分支）。
        canon_state = str(canonical.get("verify_state") or "").strip().lower()
        negative_canonical = canon_state in ("not_reproduced", "discarded")
        merged_quotes = _finding_merge_quotes(
            [r.get("evidence_quotes") for r in rows])
        merged_counter = _finding_merge_quotes(
            [r.get("counterevidence") for r in rows], limit=2000)
        max_level = max([0] + [max(0, min(4, int(r.get("proof_level") or 0))) for r in rows])

        def _verify_rank(r: dict) -> int:
            st = str(r.get("verify_state") or "").strip().lower()
            if st == "verified":
                return 6 if proof_sufficient(
                    r.get("proof_level"), r.get("evidence_quotes")) else 5
            return {"suspect": 4, "not_reproduced": 3, "discarded": 2,
                    "candidate": 1, "unverified": 1}.get(st, 0)

        _canon_id = int(canonical_id)
        # When both rows are at the same verification tier, keep the
        # canonical's own verification note/proof binding.  Ranking impact or
        # quote length ahead of this let a merged child overwrite the
        # canonical's proof_id/verify_note (real task: #19's note replaced
        # #13's after a report merged them); the certificate chain then looked
        # like it belonged to the wrong finding even though both were verified.
        source = max(rows, key=lambda r: (
            _verify_rank(r),
            1 if int(r.get("id") or 0) == _canon_id else 0,
            max(0, min(4, int(r.get("proof_level") or 0))),
            _finding_rank(str(r.get("impact_state") or ""), _IMPACT_ORDER),
            len(str(r.get("evidence_quotes") or "").strip()),
        ))
        verify_state = str(source.get("verify_state") or "").strip().lower()
        if verify_state == "verified":
            if _verify_rank(source) < 6:
                verify_state = "suspect"       # legacy verified without proof -> gate it
        elif not verify_state:
            verify_state = "unverified"
        verified_by = int(source.get("verified_by") or 0)
        verify_note = str(source.get("verify_note") or "")
        if (verify_state == "verified"
                and effective_verify_state(verify_state, max_level, merged_quotes) != "verified"):
            verify_state = "suspect"
        proof_basis = ""
        if source is not None:
            proof_basis = str(source.get("proof_basis") or "")
        if not proof_basis:
            proof_basis = str(canonical.get("proof_basis") or "")
        if not proof_basis:
            proof_basis = next((str(r.get("proof_basis") or "") for r in rows
                                if str(r.get("proof_basis") or "")), "")

        if negative_canonical:
            # 锁定否定结论：不采纳任何 duplicate / 新上报的 verify/proof。
            verify_state = canon_state
            verified_by = int(canonical.get("verified_by") or 0)
            verify_note = str(canonical.get("verify_note") or "")
            merged_quotes = str(canonical.get("evidence_quotes") or "")
            max_level = 0
            proof_basis = ""
            impact_state = "suspected"
            _guard_note = (f"[合并保护] canonical 已被否定（{canon_state}）：合并不恢复 "
                           "verified/proof，旧合并子项与新上报的验证等级不参与")
            if _guard_note not in verify_note:
                verify_note = (verify_note[:max(0, 1000 - len(_guard_note) - 1)]
                               + "\n" + _guard_note)[:1000]
        elif verify_state == "verified":
            requested_impact = "suspected"
            for r in rows:
                if str(r.get("verify_state") or "").strip().lower() != "verified":
                    continue
                ist = str(r.get("impact_state") or "suspected").strip().lower()
                if _finding_rank(ist, _IMPACT_ORDER) > _finding_rank(requested_impact, _IMPACT_ORDER):
                    requested_impact = ist
            merged_view = {
                "title": canonical.get("title") or title,
                "evidence": merged_evidence,
                "evidence_quotes": merged_quotes,
                "proof_level": max_level,
                "verify_state": verify_state,
                "impact_state": requested_impact,
            }
            impact_state = effective_impact_state(requested_impact, merged_view)
        else:
            # A non-verified row must not keep vulnerable / impact-proven (same rule as
            # reconcile_proof_consistency); merging never launders verification.
            impact_state = "suspected"

        # traffic refs: canonical order first, then duplicate/new refs (unique).
        merged_refs: list[int] = []
        for r in rows:
            for eid in _finding_int_refs(r.get("traffic_refs")):
                if eid not in merged_refs:
                    merged_refs.append(eid)
        for eid in _finding_int_refs(list(traffic_refs) if traffic_refs is not None else []):
            if eid not in merged_refs:
                merged_refs.append(eid)
        merged_refs = merged_refs[:60]

        merged_repro = str(canonical.get("repro") or "")
        if not merged_repro:
            if str(repro or "").strip():
                merged_repro = str(repro)
            else:
                merged_repro = next((str(r.get("repro") or "") for r in dups
                                     if str(r.get("repro") or "")), "")
        # One canonical report: never concatenate duplicate reports. If the canonical
        # has none yet, adopt the first duplicate report so evidence is not lost.
        merged_report = str(canonical.get("report") or "")
        if not merged_report.strip():
            merged_report = next((str(r.get("report") or "") for r in dups
                                  if str(r.get("report") or "").strip()), "")
        if negative_canonical:
            # A negative canonical cannot keep (or inherit) a positive report.
            merged_report = ""
        merged_title = str(canonical.get("title") or title)

        await self.db.execute(
            "UPDATE findings SET title=?, severity=?, evidence=?, evidence_quotes=?,"
            " counterevidence=?, traffic_refs=?, repro=?, report=?, proof_level=?,"
            " proof_basis=?, verify_state=?, verified_by=?, verify_note=?, impact_state=?,"
            " target=?, endpoint=?, parameter=?, vulnclass=?, root_cause=?,"
            " dedupe_key=?, root_cause_key=?, affected_endpoints=?, disposition=?,"
            " updated_at=? WHERE task_id=? AND id=?",
            (merged_title, merged_severity, merged_evidence[:80000], merged_quotes,
             merged_counter, _dumps(merged_refs), merged_repro, merged_report,
             max_level, proof_basis[:80], verify_state, verified_by, verify_note[:1000],
             impact_state, identity_cols["target"], identity_cols["endpoint"],
             identity_cols["parameter"], identity_cols["vulnclass"],
             identity_cols["root_cause"], identity_cols["dedupe_key"],
             identity_cols["root_cause_key"], identity_cols["affected_endpoints"],
             merged_disposition, ts, task_id, int(canonical_id)))
        # 反向链接标记必须始终保留在 verify_note 末尾：旧实现先拼再截断，长 note
        # 会把 "[已并入 #N]" 截掉，反证传播就找不到 merged 子项。
        merged_note = f"\n[已并入 #{int(canonical_id)}]"[:1000]
        for r in dups:
            _old_note = str(r.get("verify_note") or "")
            note_value = (_old_note[:max(0, 1000 - len(merged_note))] + merged_note)
            if negative_canonical:
                # 子项并入已否定 canonical：旧验证等级/旧 proof 一并作废，不能留在
                # merged 行里被其它读取方当成 verified 证据。
                _child_note = ("\n[反证传播] 并入已否定 canonical #%d（%s）；旧验证等级作废"
                               % (int(canonical_id), canon_state))
                note_value = (_old_note[:max(0, 1000 - len(merged_note) - len(_child_note))]
                              + _child_note + merged_note)
                await self.db.execute(
                    "UPDATE findings SET status='merged', verify_state=?,"
                    " impact_state='suspected', proof_level=0, proof_basis='', report='',"
                    " verify_note=?, updated_at=? WHERE task_id=? AND id=?",
                    (canon_state, note_value[:1000], ts, task_id, int(r["id"])))
            else:
                await self.db.execute(
                    "UPDATE findings SET status='merged', verify_note=?, updated_at=?"
                    " WHERE task_id=? AND id=?",
                    (note_value[:1000], ts, task_id, int(r["id"])))
        await self.db.commit()
        return {
            "id": int(canonical_id),
            "canonical_id": int(canonical_id),
            "merged_ids": [int(r["id"]) for r in dups],
            "severity": merged_severity,
            "verify_state": verify_state,
            "impact_state": impact_state,
            "proof_level": max_level,
            "traffic_refs": merged_refs,
            "affected_endpoints": affected_endpoints,
            "evidence_added": bool(merged_evidence != old_evidence),
        }

    async def merge_findings(
        self, task_id: str, canonical_id: int,
        duplicate_ids: Iterable[int] | int | None = None,
        *, evidence: str = "", title: str = "", severity: str = "", note: str = "同根因合并",
        intent_id: int = 0, traffic_refs: Iterable[int] | None = None,
        repro: str = "", identity: dict[str, Any] | None = None,
    ) -> dict:
        """显式合并同根因发现：把 ``duplicate_ids`` 并入 ``canonical_id``。

        * 追加受影响端点 / 证据 / 引文 / 流量引用（均去重）；
        * severity 只升不降；verify_state 只采纳有证明的 verified，不降级；
          impact_state 仍受 proof_gate / credential 分级约束；
        * canonical.report 不拼接重复报告，只保留一份；
        * duplicate 行标为 ``status='merged'``，``list_findings`` 不再返回；
          不新建 finding / exploration node，所以不会产生新的报告或 goal。

        ``evidence`` / ``title`` / ``severity`` 可选：用于把一条尚未落库的新上报
        直接并入 canonical（``report_finding`` 的路径）。返回合并后的摘要 dict。
        """
        if duplicate_ids is None:
            ids: list[int] = []
        elif isinstance(duplicate_ids, (int, str)):
            ids = [int(duplicate_ids)]
        else:
            ids = [int(x) for x in duplicate_ids]
        async with self._write_lock:
            result = await self._merge_findings_unlocked(
                task_id, canonical_id, ids, evidence=evidence, title=title,
                severity=severity, note=note, intent_id=intent_id,
                traffic_refs=traffic_refs, repro=repro, identity=identity)
        refs = result.get("merged_ids") or []
        detail = (f"#{result['id']} ← " + "、".join(f"#{x}" for x in refs)) if refs else f"#{result['id']}"
        await self.add_activity(
            task_id, intent_id, 0, "system", note,
            f"{detail} {str(title or '').strip()[:120]}".strip(), kind="system")
        return result

    async def _finding_latest_review_event(self, task_id: str,
                                           finding_id: int) -> tuple[str, str]:
        """最近一次复核事件 (state, created_at)：用于判断"独立 verify 是否更新"。

        ``verify_finding`` 会写标题为 ``复核发现 #<id>：<state>`` 的 activity；反证
        审计也写同一格式（state=not_reproduced/discarded）。没有 activity 的旧行/
        人工直接写库返回 ("", "")，调用方退回 ``updated_at``。
        """
        try:
            rows = await self._fetchall(
                "SELECT title, created_at FROM activity WHERE task_id=? AND title LIKE ?"
                " ORDER BY id DESC LIMIT 1",
                (task_id, f"复核发现 #{int(finding_id)}：%"))
        except Exception:
            return "", ""
        if not rows:
            return "", ""
        _title = str(rows[0]["title"] or "")
        m = re.match(r"^复核发现 #(\d+)：(\S+)\s*$", _title)
        if not m:
            return "", ""
        return m.group(2), str(rows[0]["created_at"] or "")

    async def report_finding_ex(self, task_id: str, intent_id: int, title: str,
                               severity: str, evidence: str = "", *,
                               target: str = "", endpoint: str = "",
                               parameter: Any = "", vulnclass: str = "",
                               root_cause: str = "",
                               affected_endpoints: Iterable[Any] | None = None,
                               origin: str = "") -> dict:
        """上报发现并返回 ``{id, merged, ...}``；重复时调用 ``merge_findings`` 路径。

        ``report_finding`` 保留返回 int 的旧签名；工具层用本方法识别 merged，
        避免对已合并的发现重复计数、排复测或派生 exploit intent / chain / goal。

        ``origin="auto_candidate"`` 标记自动候选（_auto_cand）：默认 severity 封顶
        medium、不能成为显式 finding 的 canonical；显式 finding 不传（或传 "explicit"）。
        """
        ts = now()
        title = str(title or "").strip()
        evidence = str(evidence or "")
        origin_s = str(origin or "").strip().lower()
        auto_new = origin_s == "auto_candidate"
        if auto_new and _finding_rank(str(severity or "").strip().lower(),
                                      _SEVERITY_ORDER) > _finding_rank("medium", _SEVERITY_ORDER):
            severity = "medium"          # 自动候选不能自动变 high/critical
        origin_ok = await ensure_finding_origin_column(self)
        identity = _finding_identity(
            title, evidence, target=str(target or ""), endpoint=str(endpoint or ""),
            parameter=parameter, vulnclass=str(vulnclass or ""),
            root_cause=str(root_cause or ""))
        if affected_endpoints:
            eps = list(identity.get("endpoints") or [])
            # docs/360 P0-2：调用方给的 affected_endpoints 也做同一套清洗（URL→路径、
            # 外部 host/HTML/OS 路径丢弃），不把原始字符串兜底写入。
            for ep in _finding_clean_endpoint_list(
                    list(affected_endpoints), host=str(identity.get("target") or "")):
                if ep and ep not in eps:
                    eps.append(ep)
            identity["endpoints"] = eps
        identity_cols = _finding_identity_fields(identity)
        fid = 0
        merged_result: dict | None = None
        absorbed_ids: list[int] = []
        new_refs: list[int] = []
        new_repro = ""
        async with self._write_lock:
            matches: list[dict] = []
            if title:
                rows = await self._fetchall(
                    "SELECT * FROM findings WHERE task_id=?"
                    " AND COALESCE(status,'') <> 'merged' ORDER BY id", (task_id,))
                for row in rows or []:
                    if _finding_same_cause(
                            title, evidence, str(row["title"] or ""),
                            str(row["evidence"] or ""),
                            a_identity=identity,
                            b_identity=_finding_identity_from_row(dict(row))):
                        matches.append(dict(row))
            # 自动候选只是线索：如果 matches 全是自动候选，而本次是显式上报，则
            # 不能把显式 finding 并进自动候选的 canonical —— 以本次显式上报新建
            # canonical，再把自动候选作为 merged 子项吸收（自动候选永远不能成为
            # 显式 finding 的 canonical）。自动上报遇到自动候选仍按原逻辑合并。
            _auto_only = bool(matches) and all(
                finding_is_auto_candidate(r) for r in matches)
            if matches and not (_auto_only and not auto_new):
                # Negative optimization audit: `matches` can contain findings
                # from different root causes when one new report shares tokens
                # with several of them.  The old code merged all matches into
                # matches[0] (lowest id), which let auto-candidate #215 swallow
                # explicit critical #216.  Pick the strongest explicit row as
                # canonical, and only merge rows mutually compatible with it.
                _sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
                _ver_rank = {"verified": 4, "impact-proven": 4, "suspect": 3,
                             "not_reproduced": 2, "candidate": 1, "unverified": 1}
                _neg_states = ("not_reproduced", "discarded")

                def _canon_rank(row: dict[str, Any]) -> tuple:
                    # 显式 finding 永远优先于自动候选（origin 列 + 旧标题前缀兼容）；
                    # 自动候选即使后来被 verify 也不能抢显式 finding 的 canonical 位。
                    explicit = 0 if finding_is_auto_candidate(row) else 1
                    ver = _ver_rank.get(str(row.get("verify_state") or "").lower(), 0)
                    sev = _sev_rank.get(str(row.get("severity") or "").lower(), 0)
                    proof = 1 if proof_sufficient(row.get("proof_level"),
                                                  row.get("evidence_quotes")) else 0
                    return (explicit, ver, proof, sev, -int(row.get("id") or 0))

                # 反证保护：matches 里有已被否定的行，且没有比该否定事件更新的
                # verified 行（= 独立 verify 成功后重新确认）时，canonical 必须是
                # 那条否定行。否则旧 verified 行/自动候选就能借一次"新上报"把否定
                # 结论洗回 verified（report 路径的重新抬升）。
                _neg_matches = [r for r in matches
                                if str(r.get("verify_state") or "").lower() in _neg_states]
                _pos_matches = [r for r in matches
                                if str(r.get("verify_state") or "").lower() == "verified"]
                _use_negative = False
                _neg_ev: dict[int, str] = {}
                if _neg_matches:
                    for _r in _neg_matches:
                        _rid_i = int(_r.get("id") or 0)
                        _st, _tm = await self._finding_latest_review_event(task_id, _rid_i)
                        _neg_ev[_rid_i] = _tm or str(
                            _r.get("updated_at") or _r.get("created_at") or "")
                    _neg_latest = max(_neg_ev.values()) if _neg_ev else ""
                    _pos_latest = ""
                    for _r in _pos_matches:
                        _st, _tm = await self._finding_latest_review_event(
                            task_id, int(_r.get("id") or 0))
                        _tm = _tm or str(_r.get("updated_at") or _r.get("created_at") or "")
                        if _tm > _pos_latest:
                            _pos_latest = _tm
                    # 只有"verified 复核事件比否定事件更新"才算独立 verify 成功。
                    _use_negative = not (_pos_matches and _pos_latest > _neg_latest)
                if _use_negative:
                    canonical_row = max(
                        _neg_matches,
                        key=lambda r: (_neg_ev.get(int(r.get("id") or 0), ""), _canon_rank(r)))
                else:
                    matches.sort(key=_canon_rank, reverse=True)
                    canonical_row = matches[0]
                canonical_id = int(canonical_row["id"])
                dup_ids: list[int] = []
                for _r in matches:
                    if int(_r["id"]) == canonical_id:
                        continue
                    try:
                        if _finding_same_cause(
                                str(canonical_row.get("title") or ""),
                                str(canonical_row.get("evidence") or ""),
                                str(_r.get("title") or ""),
                                str(_r.get("evidence") or ""),
                                a_identity=_finding_identity_from_row(dict(canonical_row)),
                                b_identity=_finding_identity_from_row(dict(_r))):
                            dup_ids.append(int(_r["id"]))
                    except Exception:
                        continue
                new_refs = await self.match_traffic(task_id, evidence)
                with contextlib.suppress(Exception):
                    exs = [await self.get_exchange(int(x)) for x in new_refs[:2]]
                    new_repro = "\n\n".join(_curl_from_exchange(e) for e in exs if e)
                merged_result = await self._merge_findings_unlocked(
                    task_id, canonical_id, dup_ids, evidence=evidence, title=title,
                    severity=severity, note="同根因合并", intent_id=intent_id,
                    traffic_refs=new_refs, repro=new_repro, identity=identity)
                fid = canonical_id
            else:
                # 证据绑定：按 evidence 里的 URL 匹配最近的真实请求（最多 5 条）
                new_refs = await self.match_traffic(task_id, evidence)
                # 可重放命令：拿绑定到的 1~2 条真实请求生成 curl，交付时可粘贴复验
                with contextlib.suppress(Exception):
                    exs = [await self.get_exchange(int(x)) for x in new_refs[:2]]
                    new_repro = "\n\n".join(_curl_from_exchange(e) for e in exs if e)
                _cols = ["task_id", "intent_id", "title", "severity", "evidence",
                         "traffic_refs", "repro", "created_at", "updated_at", "target",
                         "endpoint", "parameter", "vulnclass", "root_cause", "dedupe_key",
                         "root_cause_key", "affected_endpoints", "disposition", "status"]
                _vals: list[Any] = [
                    task_id, intent_id, title, severity, evidence, _dumps(new_refs),
                    new_repro, ts, ts, identity_cols["target"], identity_cols["endpoint"],
                    identity_cols["parameter"], identity_cols["vulnclass"],
                    identity_cols["root_cause"], identity_cols["dedupe_key"],
                    identity_cols["root_cause_key"], identity_cols["affected_endpoints"],
                    "open", "open"]
                if origin_ok:
                    # 新行记录来源（旧库懒迁移失败时退回标题前缀识别，不阻断上报）。
                    _cols.append("origin")
                    _vals.append(origin_s or "explicit")
                cur = await self.db.execute(
                    "INSERT INTO findings(" + ",".join(_cols) + ") VALUES("
                    + ",".join("?" for _ in _cols) + ")", tuple(_vals))
                await self.db.commit()
                fid = int(cur.lastrowid or 0)
                if matches:
                    # 仅匹配到自动候选：新建的显式 finding 是 canonical，自动候选
                    # 作为同根因 merged 子项并入（它们的 evidence 保留在 canonical）。
                    absorbed_ids = [int(r["id"]) for r in matches]
                    await self._merge_findings_unlocked(
                        task_id, fid, absorbed_ids, evidence="", title="",
                        severity="", note="同根因合并", intent_id=intent_id,
                        traffic_refs=[], repro="", identity=None)
        if merged_result is not None:
            await self.add_activity(
                task_id, intent_id, 0, "system", "同根因合并",
                f"#{fid} ← 新上报 {title[:120]}", kind="system")
            merged_result["merged"] = True
            merged_result["merge_of_new_report"] = True
            return merged_result
        if absorbed_ids:
            await self.add_activity(
                task_id, intent_id, 0, "system", "同根因合并",
                f"#{fid} ← 自动候选 " + "、".join(f"#{x}" for x in absorbed_ids)
                + f"（显式 finding 优先为新 canonical）{title[:100]}", kind="system")
        nid = await self.add_node(task_id, "finding", title, detail=evidence,
                                  payload={"severity": severity, "finding_id": fid}, state="open")
        if intent_id:
            await self.add_edge(task_id, intent_id, nid, "proves")
        return {
            "id": fid, "canonical_id": fid, "merged": False, "merged_ids": absorbed_ids,
            "severity": severity, "traffic_refs": new_refs,
            "affected_endpoints": _finding_json_list(identity_cols["affected_endpoints"]),
            "dedupe_key": identity_cols["dedupe_key"],
            "root_cause_key": identity_cols["root_cause_key"],
        }

    async def report_finding(self, task_id: str, intent_id: int, title: str, severity: str,
                             evidence: str = "", **identity_kwargs: Any) -> int:
        """上报漏洞；同根因重复会自动并入既有 canonical finding（不再新建行）。

        判定规则见 ``qsight.db.rows._finding_same_cause``：同标题 / 同实体 /
        同根因类型+同入口+参数 / 同目标+同第三方 key provider / 共享同一账号口令
        均合并；显式不同的入口、参数、凭据或权限保持独立。
        同时把"复现它的流量"绑定到 ``traffic_refs``（按 URL 匹配最近请求）。
        """
        result = await self.report_finding_ex(
            task_id, intent_id, title, severity, evidence, **identity_kwargs)
        return int(result["id"])
    async def finding_groups(self, task_id: str = "") -> list[dict]:
        """按资产维度聚合漏洞：先由 finding.intent → intent.assets 找资产，找不到则归到任务级。"""
        rows = await self.list_findings(task_id or None, limit=1000)
        assets = {a["id"]: a for a in await self.list_assets(task_id or None, limit=1000)}
        link_rows = await self._fetchall("SELECT node_id AS intent_id, asset_id"
                                         " FROM exploration_anchors")
        first_asset: dict[int, int] = {}
        for r in link_rows:
            first_asset.setdefault(int(r["intent_id"]), int(r["asset_id"]))
        groups: dict[tuple, dict] = {}
        for f in rows:
            aid = first_asset.get(int(f.get("intent_id") or 0), 0)
            asset = assets.get(aid) or {}
            key = (aid, f.get("severity") or "medium")
            g = groups.setdefault(key, {
                "asset_id": aid,
                "asset": asset.get("value", "") or (f"task:{f.get('task_id')}"),
                "asset_type": asset.get("type", "") or "task",
                "severity": f.get("severity") or "medium",
                "count": 0, "finding_ids": [], "statuses": {},
            })
            g["count"] += 1
            g["finding_ids"].append(f["id"])
            st = f.get("status") or "open"
            g["statuses"][st] = g["statuses"].get(st, 0) + 1
        return sorted(groups.values(), key=lambda g: (-g["count"], g["severity"]))
    async def successful_episodes(self, task_id: str, *, limit: int = 3) -> list[dict]:
        """情景记忆：把"真的出过货"的意图链整理成可复用的动作序列。

        与 playbook（按题族蒸馏"怎么打"）互补：这里记的是**实际动作序列**
        （意图描述 → 用了哪些工具 → 产出了什么），供同类任务参考。
        """
        yields = await self.intent_yields(task_id, limit=100)
        good = [y for y in yields if (y["facts"] or y["findings"])][:limit]
        out: list[dict] = []
        for y in good:
            tools = await self._fetchall(
                "SELECT tool, COUNT(*) n FROM tool_runs WHERE task_id=? AND intent_id=?"
                " GROUP BY tool ORDER BY n DESC LIMIT 6", (task_id, int(y["intent_id"])))
            seq = "、".join(f"{r['tool']}×{r['n']}" for r in tools)
            out.append({"intent_id": int(y["intent_id"]), "summary": str(y["summary"])[:160],
                        "facts": int(y["facts"] or 0), "findings": int(y["findings"] or 0),
                        "tool_sequence": seq})
        return out
    async def record_retest_start(self, *, finding_id: int, task_id: str = "",
                                  note: str = "") -> int:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO retests(finding_id,task_id,verdict,status,evidence,note,started_at)"
                " VALUES(?,?,'unknown','running','',?,?)",
                (int(finding_id), task_id, note[:500], now()))
            await self.db.commit()
            return int(cur.lastrowid or 0)
    async def record_retest_result(self, *, retest_id: int, finding_id: int, verdict: str,
                                   status: str, evidence: str = "") -> None:
        async with self._write_lock:
            if retest_id:
                await self.db.execute(
                    "UPDATE retests SET verdict=?,status='done',evidence=?,finished_at=?"
                    " WHERE id=?", (verdict, evidence, now(), int(retest_id)))
            else:
                await self.db.execute(
                    "INSERT INTO retests(finding_id,task_id,verdict,status,evidence,note,"
                    "started_at,finished_at) VALUES(?,?,?,'done',?,'',?,?)",
                    (int(finding_id), "", verdict, evidence, now(), now()))
            await self.db.commit()
    async def list_retests(self, *, finding_id: int = 0, status: str = "",
                           limit: int = 100) -> list[dict]:
        sql = "SELECT * FROM retests WHERE 1=1"
        args: list[Any] = []
        if finding_id:
            sql += " AND finding_id=?"
            args.append(int(finding_id))
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(limit, 500)))
        return [dict(r) for r in await self._fetchall(sql, args)]
    async def get_finding(self, task_id: str, finding_id: int) -> dict | None:
        """按任务读取单条 finding（Sidecar/写回用；不触发任何写或证明重算）。"""
        row = await self._fetchone(
            "SELECT * FROM findings WHERE id=? AND task_id=?", (int(finding_id), str(task_id or "")))
        if not row:
            return None
        item = dict(row)
        item["parent_finding_id"] = int(item.get("parent_finding_id") or 0)
        if "affected_endpoints" in item:
            item["affected_endpoints"] = _finding_json_list(item.get("affected_endpoints"))
        return item
    async def _task_exchange_ids(self, task_id: str, ids: Iterable[Any]) -> list[int]:
        out: list[int] = []
        for raw in ids or []:
            try:
                eid = int(raw)
            except (TypeError, ValueError):
                continue
            if eid <= 0 or eid in out:
                continue
            row = await self._fetchone(
                "SELECT id FROM exchanges WHERE id=? AND task_id=?", (eid, str(task_id or "")))
            if row:
                out.append(eid)
        return out
    async def create_sidecar_child_finding(
        self, task_id: str, parent_finding_id: int, title: str, severity: str = "medium",
        evidence: str = "", *, repro: str = "", report: str = "",
        traffic_refs: Iterable[Any] | None = None, vulnclass: str = "",
        root_cause: str = "", endpoint: str = "", parameter: Any = "",
        affected_endpoints: Iterable[Any] | None = None,
    ) -> dict:
        """从 Sidecar 提案新建 child finding。

        只写 findings/exploration node/activity；不改变父 finding，不执行 verify，
        新行固定 verify_state='unverified' / impact_state='suspected' / proof_level=0。
        exchange 只接受本 task 的真实记录；不合法引用整单拒绝。
        """
        ts = now()
        title = str(title or "").strip()[:300]
        if not title:
            raise InvalidRequest("子 finding 需要 title")
        sev = str(severity or "medium").strip().lower()
        if sev not in _SEVERITY_ORDER:
            raise InvalidRequest("severity 只能是 critical/high/medium/low/info")
        task_id = str(task_id or "")
        parent = await self._fetchone(
            "SELECT id, task_id FROM findings WHERE id=?", (int(parent_finding_id or 0),))
        if not parent or str(parent["task_id"]) != task_id:
            raise InvalidRequest("父 finding 不存在或不属于当前任务")
        refs_in = [x for x in (traffic_refs or []) if str(x).strip()]
        refs = await self._task_exchange_ids(task_id, refs_in)
        if len(refs) != len({int(x) for x in refs_in if str(x).isdigit()}):
            raise InvalidRequest("traffic_refs 只能引用当前任务真实存在的 exchange")

        identity = _finding_identity(
            title, evidence, target="", endpoint=str(endpoint or ""), parameter=parameter,
            vulnclass=str(vulnclass or ""), root_cause=str(root_cause or ""))
        if affected_endpoints:
            eps = list(identity.get("endpoints") or [])
            for ep in _finding_clean_endpoint_list(list(affected_endpoints), host=""):
                if ep and ep not in eps:
                    eps.append(ep)
            identity["endpoints"] = eps
        identity_cols = _finding_identity_fields(identity)
        await ensure_finding_origin_column(self)
        cols = [
            "task_id", "intent_id", "parent_finding_id", "title", "severity", "status",
            "evidence", "impact_state", "verify_state", "verify_note", "verified_by",
            "proof_level", "proof_basis", "evidence_quotes", "counterevidence",
            "disposition", "traffic_refs", "repro", "report", "created_at", "updated_at",
            "target", "endpoint", "parameter", "vulnclass", "root_cause",
            "dedupe_key", "root_cause_key", "affected_endpoints", "origin",
        ]
        vals: list[Any] = [
            task_id, 0, int(parent_finding_id), title, sev, "open", str(evidence or "")[:40000],
            "suspected", "unverified", "", 0, 0, "", "", "", "open", _dumps(refs),
            str(repro or "")[:8000], str(report or "")[:20000], ts, ts,
            identity_cols["target"], identity_cols["endpoint"], identity_cols["parameter"],
            identity_cols["vulnclass"], identity_cols["root_cause"], identity_cols["dedupe_key"],
            identity_cols["root_cause_key"], identity_cols["affected_endpoints"], "sidecar",
        ]
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
                + ",".join("?" for _ in cols) + ")", tuple(vals))
            await self.db.commit()
            fid = int(cur.lastrowid or 0)
        # 图节点与 activity 均为旁路可见，不改父 finding 证明状态。
        with contextlib.suppress(Exception):
            await self.add_node(
                task_id, "finding", title, detail=str(evidence or "")[:40000],
                payload={"severity": sev, "finding_id": fid,
                         "parent_finding_id": int(parent_finding_id), "origin": "sidecar"},
                state="open")
        await self.add_activity(
            task_id, 0, 0, "sidecar", f"Sidecar 新增子 finding #{fid}",
            f"parent=#{int(parent_finding_id)} · {title[:160]}", kind="system")
        return await self.get_finding(task_id, fid) or {"id": fid}
    async def append_finding_evidence(
        self, task_id: str, finding_id: int, evidence: str, *,
        traffic_refs: Iterable[Any] | None = None, note: str = "",
    ) -> dict:
        """向 finding 追加证据；绝不触碰 verify/proof/impact/title/severity/status。"""
        task_id = str(task_id or "")
        row = await self._fetchone(
            "SELECT * FROM findings WHERE id=? AND task_id=?", (int(finding_id), task_id))
        if not row:
            raise InvalidRequest("finding 不存在或不属于当前任务")
        text = str(evidence or "").strip()
        if not text:
            raise InvalidRequest("new_evidence 需要非空 evidence")
        refs_in = [x for x in (traffic_refs or []) if str(x).strip()]
        refs = await self._task_exchange_ids(task_id, refs_in)
        if len(refs) != len({int(x) for x in refs_in if str(x).isdigit()}):
            raise InvalidRequest("traffic_refs 只能引用当前任务真实存在的 exchange")
        old_evidence = str(row["evidence"] or "")
        old_refs = _loads(row["traffic_refs"], []) or []
        merged_refs: list[int] = []
        for x in list(old_refs) + refs:
            try:
                eid = int(x)
            except (TypeError, ValueError):
                continue
            if eid > 0 and eid not in merged_refs:
                merged_refs.append(eid)
        ts = now()
        block = (f"\n\n[Sidecar 新增证据 · {ts}]"
                 + (f"（{str(note or '').strip()[:300]}）" if str(note or "").strip() else "")
                 + "\n" + text[:12000])
        new_evidence = (old_evidence[:max(0, 100000 - len(block))] + block)[:100000]
        async with self._write_lock:
            await self.db.execute(
                "UPDATE findings SET evidence=?, traffic_refs=?, updated_at=? "
                "WHERE id=? AND task_id=?",
                (new_evidence, _dumps(merged_refs), ts, int(finding_id), task_id))
            await self.db.commit()
        await self.add_activity(
            task_id, 0, 0, "sidecar", f"Sidecar 追加证据到 finding #{int(finding_id)}",
            (str(note or "")[:200] or "Sidecar 证据已追加"), kind="system")
        return await self.get_finding(task_id, finding_id) or dict(row)
    async def list_findings(self, task_id: str | None = None, *, limit: int = 200,
                            include_merged: bool = False) -> list[dict]:
        merged_sql = "" if include_merged else " AND COALESCE(status,'') <> 'merged'"
        if task_id:
            rows = await self._fetchall(
                "SELECT * FROM findings WHERE task_id=?" + merged_sql
                + " ORDER BY id DESC LIMIT ?", (task_id, limit)
            )
        else:
            rows = await self._fetchall(
                "SELECT * FROM findings WHERE 1=1" + merged_sql
                + " ORDER BY id DESC LIMIT ?", (limit,))
        out: list[dict] = []
        for row in rows:
            item = dict(row)
            if "affected_endpoints" in item:
                # docs/360 P0-2：对外返回受影响端点列表（DB 里是 JSON 字符串）。
                item["affected_endpoints"] = _finding_json_list(
                    item.get("affected_endpoints"))
            # docs/360 P0-1：读路径与写路径同一套诚实归一（不把 fixed+candidate 读成
            # not_reproduced；旧迁移误写的 not_reproduced 在内存中恢复为 candidate）。
            # 写路径由 normalize_finding_dispositions 落库；读路径不写 note。
            merged_raw = str(item.get("status") or "").strip().lower() == "merged"
            norm = finding_normalize_state(item)
            item["disposition"] = norm["disposition"]
            item["verify_state"] = norm["verify_state"]
            item["impact_state"] = norm["impact_state"]
            if not merged_raw:
                item["status"] = norm["status"]
            out.append(item)
        return out
