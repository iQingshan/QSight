"""目标证明的 observed 证据门禁（docs/320 / docs/322）。

单一强制入口：所有把 exploration goal 标成 proven 的路径都必须经过这里。

* 模型工具 `prove_goal` / `goal_met`：`evidence_supported()` 必须通过；
* 存储层 `store.prove_goal` / `store.prove_all_goals`：默认也走 `evidence_supported()`，
  只有显式 `system=True` + `source` 的系统维护调用才能跳过（平台记分、规则自动证明、
  judge 按证据复核）；
* 规则/自动路径（`auto_prove_goals` / `engagement.evidence_for`）：只认 observed
  fact、verified finding、真实 exchange 或平台进度，并能把依据写回证据串。

未观察事实（`payload.observed != true`，或 `provenance_ref` / `observed_quote`
已无法与真实 exchange/activity 对上）永远不能证明目标。
"""

from __future__ import annotations

import contextlib
import inspect
import json
import re
from typing import Any


def payload_dict(raw: Any) -> dict:
    """payload 可能是已解析 dict（store 行映射），也可能是原始 JSON 字符串。"""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw:
        try:
            got = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        return got if isinstance(got, dict) else {}
    return {}


_PROV_REF_RE = re.compile(
    r"^\s*(?:(exchange|activity)\s*[:\#]\s*)?#?\s*(\d+)\s*$", re.I)


def parse_provenance_ref(ref: Any) -> tuple[str, int] | None:
    """Normalize provenance_ref aliases.

    Accepts canonical ``exchange:12`` / ``activity:12`` as well as the forms
    models commonly emit: ``#12``, ``exchange#12``, ``activity#12``,
    ``exchange:#12``.  A bare ``#12`` returns ``("", 12)`` so callers can
    resolve it against exchanges first and activities second.
    """
    m = _PROV_REF_RE.match(str(ref or ""))
    if not m:
        return None
    return ((m.group(1) or "").lower(), int(m.group(2)))


async def observed_fact_ok(store: Any, task_id: str, node: Any) -> bool:
    """事实节点是否是**可复核的 observed 事实**。

    判据：kind=fact、未失效、payload.observed is True。若带 provenance_ref /
    observed_quote（record_fact 写入时必带），二者必须仍能对上本任务真实
    exchange/activity 的原文——防的是记录后来源失效/被改。只有 observed=true
    的最小手工标记按 observed 接受（写入入口只有 record_fact/capability）。
    """
    if not isinstance(node, dict):
        return False
    if str(node.get("kind") or "fact") != "fact":
        return False
    if str(node.get("state") or "") in {"refuted", "stale"}:
        return False
    payload = payload_dict(node.get("payload"))
    if payload.get("observed") is not True:
        return False
    ref = str(payload.get("provenance_ref") or "").strip()
    quote = str(payload.get("observed_quote") or "").strip()
    if not ref and not quote:
        return True
    if not ref or len(quote) < 4:
        return False
    try:
        parsed = parse_provenance_ref(ref)
        if parsed is None:
            return False
        kind, ident_i = parsed
        row = None
        if kind in ("", "exchange"):
            row = await store._fetchone(
                "SELECT resp_body AS body FROM exchanges WHERE task_id=? AND id=?",
                (task_id, ident_i))
        if row is None and kind in ("", "activity"):
            row = await store._fetchone(
                "SELECT body FROM activity WHERE task_id=? AND id=?",
                (task_id, ident_i))
        if row is None:
            return False
        try:
            body = str(row["body"] or "")
        except (KeyError, TypeError, IndexError):
            body = ""
        return quote in body
    except Exception:
        return False


async def nodes_by_ids(store: Any, task_id: str, ids: list[int]) -> dict[int, dict]:
    out: dict[int, dict] = {}
    if not ids:
        return out
    marks = ",".join("?" for _ in ids)
    rows = await store._fetchall(
        "SELECT id, kind, state, payload FROM exploration_nodes"
        f" WHERE task_id=? AND id IN ({marks})", (task_id, *ids))
    for r in rows or []:
        d = dict(r)
        d["payload"] = payload_dict(d.get("payload"))
        out[int(d["id"])] = d
    return out


async def verified_finding_ids(store: Any, task_id: str, ids: list[int]) -> set[int]:
    if not ids:
        return set()
    marks = ",".join("?" for _ in ids)
    rows = await store._fetchall(
        "SELECT id FROM findings WHERE task_id=? AND verify_state='verified'"
        f" AND COALESCE(status,'')<>'merged' AND id IN ({marks})", (task_id, *ids))
    return {int(r["id"]) for r in (rows or [])}


async def proof_backed_findings(store: Any, task_id: str, *,
                                limit: int = 50) -> list[dict[str, Any]]:
    """本任务当前可用于目标证明的 verified + proof-backed finding。

    docs/359 P0-1：目标自动证明只认这类 finding（或有效 ProofObject / 平台
    flag 进度 / oracle verdict+evidence）；2xx、资产数、finding 计数都不算 proof。
    ``disposition=fixed`` 的 finding 不再是当前可复现证明，排除。
    """
    from qsight.core.proof_gate import proof_sufficient

    rows = await store._fetchall(
        "SELECT id, title, severity, verify_state, impact_state, evidence, evidence_quotes,"
        " proof_level, proof_basis, traffic_refs, verify_note, COALESCE(disposition,'open') disposition"
        " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " AND COALESCE(verify_state,'')='verified'"
        " AND COALESCE(proof_level,0)>=3 AND TRIM(COALESCE(evidence_quotes,''))<>''"
        " AND COALESCE(disposition,'open')<>'fixed'"
        " ORDER BY id DESC LIMIT ?", (task_id, int(limit)))
    out: list[dict[str, Any]] = []
    for r in rows or []:
        item = dict(r)
        if not proof_sufficient(item.get("proof_level"), item.get("evidence_quotes")):
            continue
        raw_refs = item.get("traffic_refs")
        if isinstance(raw_refs, str):
            try:
                raw_refs = json.loads(raw_refs or "[]")
            except Exception:
                raw_refs = []
        refs: list[int] = []
        for value in raw_refs if isinstance(raw_refs, (list, tuple)) else []:
            with contextlib.suppress(TypeError, ValueError):
                eid = int(value)
                if eid > 0 and eid not in refs:
                    refs.append(eid)
        item["traffic_refs"] = refs
        out.append(item)
    return out


async def validated_proof_objects(store: Any, task_id: str, *,
                                  limit: int = 8) -> list[dict[str, Any]]:
    """返回本任务中通过哈希链 + 离线策略 + 库内证据校验的 ProofObject 摘要。"""
    try:
        from qsight.core import proof_object as _po

        chain = await _po.get_proof_chain(store, task_id)
        if not chain:
            return []
        chain_result = await _po.verify_stored_chain(store, task_id, require_verified=False)
        if not chain_result.ok:
            return []
        out: list[dict[str, Any]] = []
        for p in reversed(chain):
            if len(out) >= max(1, int(limit or 8)):
                break
            off = _po.offline_verify(p, require_verified=True)
            if not (off.ok and off.verified):
                continue
            against = await _po.verify_against_store(
                store, task_id, p, require_verified=True)
            if not against.ok:
                continue
            out.append({
                "proof_id": str(p.proof_id or ""),
                "digest": str(p.certificate_digest or ""),
                "claim": str(p.claim or ""),
                "finding_id": int(p.finding_id or 0),
                "proof_level": int(p.proof_level or 0),
                "proof_basis": str(p.proof_basis or ""),
                "evidence_refs": list(p.evidence_refs or []),
            })
        return out
    except Exception:
        return []


async def provenance_facts(store: Any, task_id: str, *, limit: int = 500) -> list[dict]:
    """本任务最近事实：payload 已解析、observed_ok 已复核（供 verify_finding 用）。"""
    rows = await store._fetchall(
        "SELECT id, state, summary, COALESCE(detail,'') detail, payload"
        " FROM exploration_nodes WHERE task_id=? AND kind='fact'"
        " ORDER BY id DESC LIMIT ?", (task_id, int(limit)))
    out: list[dict] = []
    for r in rows or []:
        d = dict(r)
        d["payload"] = payload_dict(d.get("payload"))
        d["observed_ok"] = await observed_fact_ok(store, task_id, d)
        out.append(d)
    return out


async def first_observed_fact(store: Any, task_id: str, *,
                              keywords: tuple[str, ...] = (),
                              limit: int = 500) -> dict | None:
    """第一条可复核的 observed fact（可按关键词优先匹配）。"""
    rows = await provenance_facts(store, task_id, limit=limit)
    kws = tuple(k.lower() for k in keywords if k)
    if kws:
        for r in rows:
            if not r.get("observed_ok"):
                continue
            blob = f"{r.get('summary') or ''} {r.get('detail') or ''}".lower()
            if any(k in blob for k in kws):
                return r
    for r in rows:
        if r.get("observed_ok"):
            return r
    return None


async def observed_fact_count(store: Any, task_id: str, *,
                              any_of: tuple[str, ...] = (),
                              limit: int = 500) -> int:
    """数本任务可复核的 observed fact（可只数摘要/正文/payload 命中任一词的）。

    与 `observed_fact_ok` 同一套判据：payload.observed=true 且 provenance 仍可复核。
    未观察事实（模型自述 / 输入回显）不计入。
    """
    rows = await provenance_facts(store, task_id, limit=limit)
    pats = tuple(str(x).lower() for x in any_of if x)
    n = 0
    for r in rows:
        if not r.get("observed_ok"):
            continue
        if pats:
            blob = f"{r.get('summary') or ''} {r.get('detail') or ''}"
            try:
                blob += " " + json.dumps(r.get("payload") or {}, ensure_ascii=False)
            except Exception:
                pass
            low = blob.lower()
            if not any(p in low for p in pats):
                continue
        n += 1
    return n


async def unobserved_fact_hits(store: Any, task_id: str, text: str, *,
                               limit: int = 500) -> list[int]:
    """证据正文是否逐字复述了某条**未观察**事实（没有 #id 引用时的兜底）。

    用于审计类否定证据：存在真实工具执行记录时，只有不是照抄未观察事实才放行。
    """
    if not text:
        return []
    try:
        rows = await store._fetchall(
            "SELECT id, state, summary, COALESCE(detail,'') detail, payload"
            " FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " ORDER BY id DESC LIMIT ?", (task_id, int(limit)))
    except Exception:
        return []
    hits: list[int] = []
    for r in rows or []:
        d = dict(r)
        d["payload"] = payload_dict(d.get("payload"))
        if await observed_fact_ok(store, task_id, d):
            continue
        if str(d.get("state") or "") in {"refuted", "stale"}:
            continue
        _sum = str(d.get("summary") or "").strip()
        _det = str(d.get("detail") or "").strip()
        if (len(_det) >= 12 and _det in text) or (len(_sum) >= 8 and _sum in text):
            hits.append(int(d["id"]))
    return hits


async def evidence_supported(store: Any, task_id: str, ev: str) -> tuple[bool, str]:
    """证据里是否引用了本任务真实存在且**可核验**的记录。返回 (是否通过, 说明)。

    docs/320：节点 id 只有 observed 事实（payload.observed=true 且 provenance
    可复核）和已复核发现（verify_state=verified）算数；未观察事实（模型自述/
    输入回显）不能单独证明目标。真实 URL/exchange、真实提交记录仍可直接引用。

    `#N` 的事实节点 id 与 findings 表 id 是两套独立序列：如果 `#N` 命中了一个
    事实/目标/意图节点，就不能再拿"同号 finding 恰好 verified"来放行 —— 否则
    未观察事实可以借 id 碰撞证明目标。
    """
    ev = str(ev or "")
    # Proof Object 2.0 certificates: an explicit citation of a stored certificate
    # is accepted only when its hash chain, offline policy and store-backed
    # evidence refs/quotes all verify (qsight.core.proof_object).
    proof_reason = ""
    try:
        from qsight.core import proof_object as _po

        _proof_ok, proof_reason = await _po.verify_goal_evidence(store, task_id, ev)
        if _proof_ok:
            return True, proof_reason
    except Exception as exc:  # noqa: BLE001 - proof check must not break other rules
        proof_reason = f"证明证书校验异常：{exc}"
    ids = list(dict.fromkeys(int(x) for x in re.findall(r"#(\d{1,7})", ev)))[:50]
    unobserved: list[int] = []
    non_evidence_nodes: list[int] = []
    blocked_finding_ids: set[int] = set()
    if ids:
        _nodes = await nodes_by_ids(store, task_id, ids)
        _verified_ids = await verified_finding_ids(store, task_id, ids)
        for _nid in ids:
            _n = _nodes.get(_nid)
            if _n is not None and str(_n.get("kind") or "") == "fact":
                if await observed_fact_ok(store, task_id, _n):
                    _ref = str(_n["payload"].get("provenance_ref") or "")
                    return True, f"引用了已观察事实 #{_nid}（{_ref or 'payload.observed=true'}）"
                unobserved.append(_nid)
                # 未观察事实不能借"同号 finding 恰好 verified"证明目标
                blocked_finding_ids.add(_nid)
            elif _n is not None and str(_n.get("kind") or "") == "finding":
                _fid = int((_n.get("payload") or {}).get("finding_id") or 0)
                if _fid:
                    _fr = await store._fetchone(
                        "SELECT verify_state FROM findings WHERE task_id=? AND id=?",
                        (task_id, _fid))
                    if _fr is not None and str(_fr["verify_state"] or "") == "verified":
                        return True, f"引用了已复核发现 #{_fid}（节点 #{_nid}）"
                non_evidence_nodes.append(_nid)
            elif _n is not None:
                non_evidence_nodes.append(_nid)
        # #N 也可能直接指 findings 表 id（旧接口）。但若 #N 是一个**未观察事实**节点，
        # 同号 verified finding 不能替它背书（否则就是 observed 门禁的 id 碰撞绕过）；
        # 目标/意图节点与 finding 同号时仍按旧语义允许引用 verified finding。
        usable_verified = set(_verified_ids) - blocked_finding_ids
        if usable_verified:
            return True, f"引用了已复核发现 {sorted(usable_verified)[:3]}"

    # 显式引用真实流量：exchange:<id>（同 record_fact 的 provenance_ref）、
    # "exchange #12" / "traffic #12" / "流量 #12"
    for _eid_s in list(dict.fromkeys(re.findall(
            r"(?:\bexchange\b|\btraffic\b|流量)\s*[:#]?\s*(\d{1,9})\b",
            ev, re.I)))[:3]:
        _row = await store._fetchone(
            "SELECT 1 x FROM exchanges WHERE task_id=? AND id=?",
            (task_id, int(_eid_s)))
        if _row is not None:
            return True, f"引用了真实请求 exchange:{int(_eid_s)}"

    # 提到真实请求过的 URL
    for u in re.findall(r"https?://[^\s'\"<>)\]]+", ev)[:3]:
        row = await store._fetchone(
            "SELECT 1 x FROM exchanges WHERE task_id=? AND url LIKE ? LIMIT 1",
            (task_id, u.split("?", 1)[0] + "%"))
        if row:
            return True, f"引用了真实请求 {u[:60]}"

    # 真实提交记录：平台已接受/判对，或有提交活动（不再仅凭关键词放行）
    if re.search(r"flag\{|已提交|score|提交成功|提交记录", ev, re.I):
        sub = cand = None
        try:
            sub = await store._fetchone(
                "SELECT 1 x FROM activity WHERE task_id=?"
                " AND (title LIKE '%提交%' OR body LIKE '%提交%') LIMIT 1",
                (task_id,))
            cand = await store._fetchone(
                "SELECT 1 x FROM flag_candidates WHERE task_id=?"
                " AND status IN ('correct','synced') LIMIT 1", (task_id,))
        except Exception:
            pass
        if sub is not None or cand is not None:
            return True, "引用了本任务真实提交记录"

    # 否定性结论（"未发现/0 命中"）是审计类目标的合法证据：必须有真实工具执行，
    # 且不能只是复述一条未观察事实（docs/320）。
    if not unobserved and re.search(
            r"未发现|未命中|无(?:漏洞|风险|结果|异常)|均已|已覆盖|已扫|0 个|0 处|"
            r"全部|均无|not found|no finding", ev, re.I):
        if not await unobserved_fact_hits(store, task_id, ev):
            n = await store._fetchone(
                "SELECT COUNT(*) c FROM tool_runs WHERE task_id=?", (task_id,))
            if int((n["c"] if n else 0) or 0) >= 3:
                return True, "否定性结论 + 本任务已有工具执行记录"

    if unobserved:
        return False, (f"节点 {sorted(set(unobserved))[:3]} 是未观察事实"
                       "（payload.observed!=true，或 provenance 已不可复核），"
                       "不能单独证明目标")
    if non_evidence_nodes:
        return False, (f"节点 {sorted(set(non_evidence_nodes))[:3]} 不是 observed 事实"
                       "或已复核发现，不能作为目标证据")
    if proof_reason:
        return False, proof_reason
    return False, "没有任何 observed 事实/真实请求/已复核发现/提交记录与之对应"


# --------------------------------------------------------------------------- #
# 统一写入口（模型/自动/内部维护）
# --------------------------------------------------------------------------- #
def _accepts_system(fn: Any) -> bool:
    try:
        return "system" in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


async def _store_prove_goal(store: Any, goal_id: int, evidence: str, *,
                            system: bool, source: str) -> Any:
    fn = getattr(store, "prove_goal", None)
    if fn is None:
        raise AttributeError("store.prove_goal missing")
    if system and _accepts_system(fn):
        return await fn(goal_id, evidence, system=True, source=source or "internal")
    return await fn(goal_id, evidence)


async def _store_prove_all(store: Any, task_id: str, evidence: str, *,
                           system: bool, source: str) -> int:
    fn = getattr(store, "prove_all_goals", None)
    if fn is None:
        raise AttributeError("store.prove_all_goals missing")
    if system and _accepts_system(fn):
        n = await fn(task_id, evidence, system=True, source=source or "internal")
    else:
        n = await fn(task_id, evidence)
    return int(n or 0)


async def prove_goal(store: Any, task_id: str, goal_id: int, evidence: str, *,
                     system: bool = False, source: str = "model") -> tuple[bool, str]:
    """统一目标证明入口。模型/自动调用者必须让 evidence 过 observed 门禁。

    返回 (是否已标记, 说明)。`system=True` 只允许内部维护调用者显式使用，并且
    必须给出 `source`（写进审计/日志，避免静默绕过）。
    """
    ev = str(evidence or "").strip()
    if system:
        if not str(source or "").strip():
            return False, "system proof requires an explicit source"
        why = f"system:{source}"
    else:
        if not ev:
            return False, "证据为空"
        ok, why = await evidence_supported(store, task_id, ev)
        if not ok:
            return False, why
    try:
        done = await _store_prove_goal(store, int(goal_id), ev,
                                       system=system, source=source)
    except Exception as exc:                                   # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"
    if done is False:
        return False, "目标不存在或存储层门禁未通过"
    return True, why


async def prove_all_goals(store: Any, task_id: str, evidence: str, *,
                          system: bool = False,
                          source: str = "model") -> tuple[int, str]:
    """统一"全部目标证明"入口；门禁与 prove_goal 完全一致。返回 (标记数, 说明)。"""
    ev = str(evidence or "").strip()
    if system:
        if not str(source or "").strip():
            return 0, "system proof requires an explicit source"
        why = f"system:{source}"
    else:
        if not ev:
            return 0, "证据为空"
        ok, why = await evidence_supported(store, task_id, ev)
        if not ok:
            return 0, why
    try:
        n = await _store_prove_all(store, task_id, ev, system=system, source=source)
    except Exception as exc:                                   # noqa: BLE001
        return 0, f"{type(exc).__name__}: {exc}"
    return n, why


async def system_prove_goal(store: Any, task_id: str, goal_id: int, evidence: str, *,
                            source: str) -> bool:
    ok, _ = await prove_goal(store, task_id, goal_id, evidence,
                             system=True, source=source)
    return ok


async def system_prove_all_goals(store: Any, task_id: str, evidence: str, *,
                                 source: str) -> int:
    n, _ = await prove_all_goals(store, task_id, evidence,
                                 system=True, source=source)
    return n
