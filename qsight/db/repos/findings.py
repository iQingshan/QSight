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
from qsight.core.terminal import NotFound
from qsight.db.rows import (_curl_from_exchange, _finding_endpoint_paths,
                            _finding_entity, _finding_identity, _finding_parse_params,
                            _finding_same_cause, _finding_same_root)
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
    merged_eps: list[str] = []
    for item in list(identity.get("endpoints") or []) + list(endpoints or []):
        text = str(item or "").strip().lower()
        if text and text not in merged_eps:
            merged_eps.append(text)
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
        """发现池：候选 / 已确认 / 已丢弃（shannon 的候选→验证→丢弃流水线）。

        语义：
        * candidate     —— 刚上报，还没被独立复核（不可信）
        * verified      —— 独立复核通过（可以进报告/计入目标）
        * not_reproduced / discarded —— 证明不了，**主动丢弃**（不进报告）
        """
        rows = await self.list_findings(task_id, limit=400)
        cand = [r for r in rows if str(r.get("verify_state") or "candidate") in
                {"candidate", "unverified", "suspect"}]
        ok = [r for r in rows if str(r.get("verify_state") or "") == "verified"]
        drop = [r for r in rows if str(r.get("verify_state") or "") in
                {"not_reproduced", "discarded"}]
        return {
            "candidates": [{"id": int(r["id"]), "title": str(r["title"])[:70],
                            "severity": str(r.get("severity") or "medium")} for r in cand[:limit]],
            "candidate_n": len(cand), "verified_n": len(ok), "discarded_n": len(drop),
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
            " impact_state='suspected', updated_at=? WHERE id=?",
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
        """docs/359 P1-3：把 disposition / verify_state / impact_state 归一。

        显式迁移映射（只用于历史数据 / 直接写 status 的旧路径）：
        * legacy ``status`` → ``disposition``：fixed→fixed；accepted/risk_accepted→accepted；
          其余（open/unknown/空）→open；merged 行保留 status=merged。
        * **fixed 只允许 proof-backed verified**。``disposition=fixed`` 但
          ``verify_state`` 不是 verified、或 verified 但 proof 不充分
          （proof_level<3 / evidence_quotes 空）→ ``verify_state=not_reproduced``
          （discarded 保留）、``impact_state=suspected``、``disposition=open``、
          ``status=open``。即旧 ``fixed + candidate/unverified`` 同时回落为
          ``not_reproduced + open``，不能被当成已修复。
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

            def _note_with(existing: Any, suffix: str) -> str:
                note = str(existing or "")
                if suffix in note:
                    return note
                return (note[:max(0, 1000 - len(suffix))] + suffix)[:1000]

            for r in rows:
                orig_status = str(r.get("status") or "")
                orig_disp = str(r.get("disposition") or "")
                orig_verify = str(r.get("verify_state") or "")
                orig_impact = str(r.get("impact_state") or "")
                orig_note = str(r.get("verify_note") or "")
                status = orig_status.strip().lower()
                verify = orig_verify.strip().lower() or "unverified"
                impact = orig_impact.strip().lower() or "suspected"
                merged = status == "merged"
                # 1) disposition 缺失/非法 → 按 legacy status 映射；正常行沿用 disposition。
                disp = orig_disp.strip().lower()
                if disp not in ("open", "fixed", "accepted"):
                    disp = ("fixed" if status == "fixed" else
                            "accepted" if status in ("accepted", "risk_accepted") else "open")
                if not merged:
                    # 2) 旧代码直接写 status=fixed/accepted → 映射到 disposition。
                    if status == "fixed" and disp != "fixed":
                        disp = "fixed"
                    elif status in ("accepted", "risk_accepted") and disp != "accepted":
                        disp = "accepted"

                new_disp, new_verify, new_impact = disp, verify, impact
                new_status = "merged" if merged else disp
                new_note = orig_note
                proof_ok = (verify == "verified"
                            and proof_sufficient(r.get("proof_level"),
                                                 r.get("evidence_quotes")))
                if disp == "fixed" and not proof_ok:
                    # 3) fixed 只允许 proof-backed verified：其余一律回落 open。
                    new_disp = "open"
                    if not merged:
                        new_status = "open"
                        if verify in ("candidate", "unverified", "suspect", "verified", ""):
                            new_verify = "not_reproduced"
                        if impact in ("impact-proven", "vulnerable"):
                            new_impact = "suspected"
                    suffix = (
                        f"\n[状态迁移] legacy fixed + verify_state={verify or 'unverified'} → "
                        f"verify_state={new_verify}, disposition=open"
                        "（fixed 只允许 proof-backed verified）")
                    new_note = _note_with(orig_note, suffix)
                elif not merged:
                    # 4) 正常行 status 必须与 disposition 同步。
                    new_status = disp
                if (new_status == status and new_disp == disp
                        and new_verify == verify and new_impact == impact
                        and new_note == orig_note):
                    continue
                await self.db.execute(
                    "UPDATE findings SET status=?, disposition=?, verify_state=?,"
                    " impact_state=?, verify_note=?, updated_at=? WHERE id=?",
                    (new_status, new_disp, new_verify, new_impact, new_note,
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
        # docs/359 P1-3：proof 裁决之后再归一 disposition/verify_state/impact_state
        #（例如 fixed + 无 proof verified 先被降为 suspect，再映射为 not_reproduced）。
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
        merged_endpoints: list[str] = []
        for source in [canonical, *dups]:
            for ep in _finding_json_list(source.get("affected_endpoints")):
                if ep not in merged_endpoints:
                    merged_endpoints.append(ep)
            for ep in _finding_endpoint_paths(
                    f"{source.get('title') or ''}\n{source.get('evidence') or ''}"):
                if ep not in merged_endpoints:
                    merged_endpoints.append(ep)
        for ep in list(new_identity.get("endpoints") or []) + list(
                _finding_endpoint_paths(f"{title}\n{evidence}")):
            if ep and ep not in merged_endpoints:
                merged_endpoints.append(ep)
        identity_cols = _finding_identity_fields(
            merged_identity, endpoints=merged_endpoints)
        affected_endpoints = _finding_json_list(identity_cols["affected_endpoints"])

        # severity: escalate only, never let a duplicate lower the canonical level.
        merged_severity = str(canonical.get("severity") or "medium").strip().lower()
        if merged_severity not in _SEVERITY_ORDER:
            merged_severity = "medium"
        for candidate in [*(str(r.get("severity") or "") for r in dups),
                          str(severity or "")]:
            cand_l = candidate.strip().lower()
            if _finding_rank(cand_l, _SEVERITY_ORDER) > _finding_rank(merged_severity, _SEVERITY_ORDER):
                merged_severity = cand_l

        # evidence / affected endpoints: canonical evidence first, unique additions after.
        old_evidence = str(canonical.get("evidence") or "")
        merged_evidence = old_evidence
        additions: list[tuple[str, str]] = [
            (f"finding #{r['id']}", str(r.get("evidence") or "")) for r in dups]
        if str(evidence or "").strip():
            additions.append(("新上报", str(evidence)))
        new_labels: list[str] = []
        for label, added in additions:
            merged_evidence = _finding_append_text(
                merged_evidence, added, f"{note}（{label}）")
            if not added.strip():
                continue
            for ep in _finding_endpoint_labels(added):
                if ep not in old_evidence and ep not in new_labels:
                    new_labels.append(ep)
        if new_labels:
            merged_evidence = _finding_append_text(
                merged_evidence, "；".join(new_labels[:20]), "合并受影响端点")
        for label in _finding_endpoint_labels(merged_evidence):
            for ep in (_finding_endpoint_paths(label) or [label.strip().lower()]):
                if ep and ep not in affected_endpoints:
                    affected_endpoints.append(ep)
        affected_endpoints = affected_endpoints[:40]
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
        source = max(rows, key=lambda r: (
            _verify_rank(r),
            max(0, min(4, int(r.get("proof_level") or 0))),
            _finding_rank(str(r.get("impact_state") or ""), _IMPACT_ORDER),
            len(str(r.get("evidence_quotes") or "").strip()),
            1 if int(r.get("id") or 0) == _canon_id else 0,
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

        if verify_state == "verified":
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
        merged_note = f"\n[已并入 #{int(canonical_id)}]"[:1000]
        for r in dups:
            note_value = (str(r.get("verify_note") or "") + merged_note)[:1000]
            await self.db.execute(
                "UPDATE findings SET status='merged', verify_note=?, updated_at=?"
                " WHERE task_id=? AND id=?",
                (note_value, ts, task_id, int(r["id"])))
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

    async def report_finding_ex(self, task_id: str, intent_id: int, title: str,
                               severity: str, evidence: str = "", *,
                               target: str = "", endpoint: str = "",
                               parameter: Any = "", vulnclass: str = "",
                               root_cause: str = "",
                               affected_endpoints: Iterable[Any] | None = None) -> dict:
        """上报发现并返回 ``{id, merged, ...}``；重复时调用 ``merge_findings`` 路径。

        ``report_finding`` 保留返回 int 的旧签名；工具层用本方法识别 merged，
        避免对已合并的发现重复计数、排复测或派生 exploit intent / chain / goal。
        """
        ts = now()
        title = str(title or "").strip()
        evidence = str(evidence or "")
        identity = _finding_identity(
            title, evidence, target=str(target or ""), endpoint=str(endpoint or ""),
            parameter=parameter, vulnclass=str(vulnclass or ""),
            root_cause=str(root_cause or ""))
        if affected_endpoints:
            eps = list(identity.get("endpoints") or [])
            for item in affected_endpoints:
                for ep in (_finding_endpoint_paths(str(item))
                           or [str(item or "").strip().lower()]):
                    if ep and ep not in eps:
                        eps.append(ep)
            identity["endpoints"] = eps
        identity_cols = _finding_identity_fields(identity)
        fid = 0
        merged_result: dict | None = None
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
            if matches:
                canonical_id = int(matches[0]["id"])
                dup_ids = [int(r["id"]) for r in matches[1:]]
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
                cur = await self.db.execute(
                    "INSERT INTO findings(task_id,intent_id,title,severity,evidence,traffic_refs,"
                    "repro,created_at,updated_at,target,endpoint,parameter,vulnclass,"
                    "root_cause,dedupe_key,root_cause_key,affected_endpoints,disposition,status)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (task_id, intent_id, title, severity, evidence, _dumps(new_refs),
                     new_repro, ts, ts, identity_cols["target"], identity_cols["endpoint"],
                     identity_cols["parameter"], identity_cols["vulnclass"],
                     identity_cols["root_cause"], identity_cols["dedupe_key"],
                     identity_cols["root_cause_key"], identity_cols["affected_endpoints"],
                     "open", "open"),
                )
                await self.db.commit()
                fid = int(cur.lastrowid or 0)
        if merged_result is not None:
            await self.add_activity(
                task_id, intent_id, 0, "system", "同根因合并",
                f"#{fid} ← 新上报 {title[:120]}", kind="system")
            merged_result["merged"] = True
            merged_result["merge_of_new_report"] = True
            return merged_result
        nid = await self.add_node(task_id, "finding", title, detail=evidence,
                                  payload={"severity": severity, "finding_id": fid}, state="open")
        if intent_id:
            await self.add_edge(task_id, intent_id, nid, "proves")
        return {
            "id": fid, "canonical_id": fid, "merged": False, "merged_ids": [],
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
                # docs/359 P0-2：对外返回受影响端点列表（DB 里是 JSON 字符串）。
                item["affected_endpoints"] = _finding_json_list(
                    item.get("affected_endpoints"))
            # docs/359 P1-3：读路径也做同一套归一，避免旧行在报告/UI 里继续显示
            # "fixed + candidate/unverified"；写路径由 normalize_finding_dispositions 落库。
            status_raw = str(item.get("status") or "").strip().lower()
            disp = str(item.get("disposition") or "").strip().lower()
            if disp not in ("open", "fixed", "accepted"):
                disp = ("fixed" if status_raw == "fixed" else
                        "accepted" if status_raw in ("accepted", "risk_accepted") else "open")
            verify_raw = str(item.get("verify_state") or "").strip().lower()
            if disp == "fixed" and not (
                    verify_raw == "verified"
                    and proof_sufficient(item.get("proof_level"),
                                         item.get("evidence_quotes"))):
                disp = "open"
                # 与 normalize_finding_dispositions 的写路径一致：旧 fixed+candidate/
                # unverified/suspect 在读取时也视为 not_reproduced，而不是"已修复但未验证"。
                if verify_raw in ("candidate", "unverified", "suspect", "verified", ""):
                    item["verify_state"] = "not_reproduced"
                if str(item.get("impact_state") or "").strip().lower() in (
                        "impact-proven", "vulnerable"):
                    item["impact_state"] = "suspected"
            item["disposition"] = disp
            if status_raw != "merged":
                item["status"] = disp
            out.append(item)
        return out
