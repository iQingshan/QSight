"""报告生成（reporter 接线）：把已确认的漏洞写成可交付的 Markdown 报告。

与"漏洞详情"的区别：finding 是**一条证据**，报告是**面向人/修复的文档**——
概述、影响与定级、受影响范围、可照做的复现步骤、PoC、根因、修复建议。

数据来源只有真实证据：
- `findings.evidence`（模型写的请求/响应片段）
- `findings.traffic_refs` → 真实流量（请求方法/URL/状态码/响应体），用于贴原始报文
不做二次探测，不臆造请求。
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from qsight.core import proof_object as po
from qsight.core import impact_evidence as ie
from qsight.llm.records import call_model

PROMPT = """你是漏洞报告撰写者。基于给定的漏洞证据（可能附带真实流量），写一份**面向修复**的
Markdown 报告。只写证据支持的内容，缺失就写“未验证/待补充”，不要编造。

结构（按需裁剪，但证据/复现/修复必须有）：
## 概述（一句话：什么漏洞、在哪、能造成什么）
## 影响与危害（最坏后果 + 定级理由）
## 受影响范围（资产/接口/参数）
## 复现步骤（编号步骤：请求/命令 + 预期与实际结果；有真实流量就贴原始报文）
## 证据（关键响应片段、命令输出）
## PoC（可复用的 payload/脚本；没有就写“复现步骤即 PoC”）
## 根因分析
## 修复建议（具体可落地）

**证据分级（必须写清）**：回应差异/疑点 → 可复现漏洞 → **影响已证明**（越权数据/状态变化/命令执行/flag）。
**第一行必须写** `影响级别：疑点` / `影响级别：可复现` / `影响级别：影响已证明`（三选一，按证据定级；拿不准写疑点）。
报告只把"影响已证明"写成既成事实；只有疑点或仅状态码差异时，明确标注"未证明影响"。影响证据缺失就写缺失，
不要用推测填补。
弱口令/默认口令 finding：若证据只有登录成功（200/ok:true + token/会话 + admin 用户/角色对象），
应写 `影响级别：可复现`（verified weak/default credential）；只有拿到认证后的业务数据、敏感数据或状态变化
才写 `影响级别：影响已证明`。旧 token 过期/失效导致的 401 只能说明当前会话失效，不是“无认证后影响”的反证；
不要据此把已验证的登录成功弱口令降为疑点。

全程中文，不要寒暄。
评估类任务：若没有已确认的高/中危漏洞，必须明确写“未发现高/中危漏洞”，并列出覆盖范围
与未覆盖/未验证缺口；若存在 candidate/suspect 的高/中危 finding，只能写成未验证缺口，
不得写成“未发现高/中危”，也不得声称评估已完成。
"""


def _traffic_block(flows: list[dict]) -> str:
    if not flows:
        return "（无绑定流量）"
    out = []
    for f in flows[:5]:
        out.append(f"[{f.get('ts', '')}] {f.get('method')} {f.get('url')} -> {f.get('status')}\n"
                   f"请求体：{str(f.get('req_body') or '')[:300]}\n"
                   f"响应体：{str(f.get('resp_body') or '')[:800]}")
    return "\n---\n".join(out)


def _proof_prompt_block(proofs: list) -> str:
    """Prompt section listing Proof Object certificates for one finding."""
    if not proofs:
        return ""
    return ("## 证明证书（Proof Object 2.0，必须原样保留 certificate_digest 与 proof_id）\n\n"
            + "\n\n".join(po.render_proof_markdown(p, heading="###") for p in proofs))


def _proof_appendix(proofs: list, *, heading: str = "## 证明对象（Proof Object 2.0）") -> str:
    """Deterministic certificate appendix appended to generated Markdown.

    证书摘要不交给模型改写：digest、验证结论、正负对照与 oracle 直接来自
    已存证书，模型只负责正文叙述。
    """
    if not proofs:
        return ""
    return "\n\n" + heading + "\n\n" + "\n\n".join(
        po.render_proof_markdown(p, heading="###") for p in proofs)


def _append_proof_appendix(md: str, proofs: list, *, limit: int = 20000) -> str:
    """Append the certificate appendix while keeping ``md`` within ``limit``."""
    section = _proof_appendix(proofs)
    if not section:
        return md[:limit]
    room = max(0, limit - len(section))
    return md[:room].rstrip() + section


def _proof_summaries(proofs: list) -> list[dict]:
    return [po.proof_summary(p) for p in proofs]


async def _collect_bound_flows(store: Any, row: Any, flows: list[dict],
                               proofs: list, *, limit: int = 160) -> list[dict]:
    """绑定流量 = finding.traffic_refs + ProofObject 引用的 exchange。

    报告阶段不能只看 ``finding.traffic_refs``：proof 的 evidence_refs / chain_steps
    里引用的 exchange 同样是证据。反之，未被任何绑定引用的 exchange（例如真实
    任务里的 130/133）不会被拉进来"补证明"。
    """
    out: list[dict] = list(flows or [])
    try:
        ids = ie.bound_exchange_ids(row=row, flows=out, proofs=proofs)
    except Exception:                                        # noqa: BLE001
        return out
    have = set(ie.bound_exchange_ids(flows=out))
    getter = getattr(store, "get_exchange", None)
    fetchone = getattr(store, "_fetchone", None)
    for eid in ids:
        if eid in have or len(out) >= limit:
            continue
        ex: Any = None
        if callable(getter):
            with contextlib.suppress(Exception):
                ex = await getter(eid)
        if ex is None and callable(fetchone):
            with contextlib.suppress(Exception):
                ex = await fetchone(
                    "SELECT id,method,url,status,req_body,resp_body FROM exchanges"
                    " WHERE id=?", (eid,))
        if ex:
            out.append(dict(ex) if not isinstance(ex, dict) else ex)
            have.add(eid)
    return out


def _chain_impact_notice(ev: dict) -> str:
    """Deterministic notice placed at the top of a capped finding report."""
    ids = ", ".join(str(x) for x in (ev.get("impact_exchange_ids") or [])[:12]) or "无"
    steps = ev.get("chain_steps") or []
    return (
        "> 系统校验（impact 证据绑定）：本 finding 的标题/证据声明了链式影响（chain claim），"
        "但当前绑定的 traffic_refs 与 Proof Object 中没有可验证的真实影响响应"
        "（users 表 / 共 N 行 / uid= / root:x: / flag{ / 订单 / 余额 / 手机号 / 身份证 / 银行卡 / "
        "操作日志 / 管理后台等；登录页、错误页、env 泄露、凭据配置均不算影响证据），"
        f"且不存在带非空 extra.chain_steps 的 Proof Object（chain_steps={len(steps)}；"
        f"命中影响证据的 exchange：{ids}）。系统已将影响级别由 `impact-proven` 封顶为 "
        "`vulnerable`；未修改 verify_state，未修改 Proof Object/证书。")


def _neutralize_no_high_claims(md: str) -> str:
    """存在未验证高/中危候选时，抹掉模型正文里“未发现高/中危”的否定声明。

    报告正文由模型生成，prompt 已禁止这种写法，但这里做确定性兜底：
    候选只能写成缺口，不能被模型的一句“未发现高/中危”洗成“评估完成”。
    """
    from qsight.core import engagement as _eng_san

    replacement = "（系统更正：存在未验证的高/中危疑点，详见系统缺口声明）"
    for name in ("_NO_HIGH_STRUCTURED", "_NO_HIGH_STATEMENT_CN_REV",
                 "_NO_HIGH_STATEMENT_CN", "_NO_HIGH_STATEMENT_EN"):
        pat = getattr(_eng_san, name, None)
        if pat is not None:
            try:
                md = pat.sub(replacement, md)
            except Exception:                                # noqa: BLE001
                continue
    return md


async def generate_task_report(store: Any, model: Any, task_id: str, *,
                               max_findings: int = 8) -> dict:
    """为一个任务生成报告（一次模型调用），写入 workspace/report.md 与知识库。"""
    task = await store.get_task(task_id)
    findings = await store.list_findings(task_id, limit=max_findings)
    from qsight.core import engagement as _eng_rep

    _is_assessment = _eng_rep.is_assessment_task(task)
    # 评估任务即使 0 finding 也要能出报告（完整覆盖的"未发现高/中危"声明），
    # 否则完成门禁会永远等不到报告。普通任务保持原行为。
    if not findings and not _is_assessment:
        return {"ok": False, "reason": "no_findings"}

    blocks: list[str] = []
    all_proofs: list = []
    for f in findings:
        flows = await store.finding_traffic(int(f["id"]))
        repro = str(f.get("repro") or "").strip()
        proofs: list = []
        try:
            proofs = await po.list_proofs(store, task_id, finding_id=int(f["id"]))
        except Exception:  # noqa: BLE001 - report must stay available without proofs
            proofs = []
        all_proofs.extend(proofs)
        proof_text = _proof_prompt_block(proofs)
        blocks.append(
            f"### 漏洞 #{f['id']}：{f['title']}（{f['severity']}，"
            f"处置 {f.get('disposition') or f.get('status') or 'open'}，"
            f"验证 {f.get('verify_state') or 'unverified'}）\n"
            f"证据：\n{str(f.get('evidence'))[:3000]}\n\n真实流量：\n{_traffic_block(flows)}"
            + (f"\n\n可直接重放的命令（用目标环境自己的会话替换占位符）：\n```bash\n{repro}\n```"
               if repro else "")
            + (f"\n\n{proof_text}" if proof_text else ""))
    body = (f"目标：{(task.get('goal') or '')[:600]}\n范围：{', '.join(task.get('scope') or [])}\n\n"
            + "\n\n".join(blocks))

    try:
        resp = await call_model(model, [SystemMessage(PROMPT), HumanMessage(body)], store,
                                task_id=task_id, role="reporter", purpose="report")
        md = str(getattr(resp, "content", "")).strip()
    except Exception as exc:
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}

    if not md:
        return {"ok": False, "reason": "empty_report"}
    if _is_assessment:
        # docs/348：存在未验证高/中危候选时，模型正文不得写成“未发现高/中危”。
        # 先做正文兜底，再拼接系统确定性声明（声明本身来自全量台账，不依赖模型）。
        try:
            from qsight.core import engagement as _eng_cand

            _st_cand = await _eng_cand.assessment_success_status(store, task_id)
            if _st_cand.get("hot_candidate_ids"):
                md = _neutralize_no_high_claims(md)
        except Exception:                                    # noqa: BLE001
            pass
        # 确定性章节放最前面，避免模型改写或 20000 字截断丢失完成门禁所需声明。
        md = (await _assessment_report_section(store, task_id, findings)
              + "\n\n" + md)
    # Proof Object 证书摘要（digest 等）确定性附在报告末尾，不依赖模型改写。
    md = _append_proof_appendix(md, all_proofs)
    # 落盘 + 知识库（kind=report），前端/对话可直接取用
    path = ""
    try:
        from pathlib import Path

        ws = store.settings.workspace_dir if hasattr(store, "settings") else None
        if ws:
            p = Path(ws) / task_id / "report.md"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(md, encoding="utf-8")
            path = str(p)
    except Exception:
        pass
    try:
        await store.add_knowledge(title=f"报告：{(task.get('title') or task_id)[:40]}",
                                  body=md[:20000], kind="report",
                                  tags=["report", "deliverable"], task_id=task_id)
    except Exception:
        pass
    await store.add_activity(task_id, 0, 0, "reporter", "已生成任务报告",
                             f"{len(md)} 字符；{path or '（未落盘）'}", kind="system")
    return {"ok": True, "markdown": md, "path": path, "findings": len(findings),
            "proofs": _proof_summaries(all_proofs), "certificates": len(all_proofs)}

async def generate_finding_report(store: Any, model: Any, finding_id: int) -> dict:
    """单条漏洞的结构化报告（docs/248 P0-3 reporter）：写回 findings.report。

    与 generate_task_report 的区别：面向一个 **finding**，包含根因/影响/复现步骤/证据/PoC/
    修复建议；不改 status/verify_state，只写 report 字段。
    """
    rows = await store.list_findings(None, limit=2000)
    rec = next((r for r in rows if int(r.get("id") or 0) == int(finding_id)), None)
    if not rec:
        return {"ok": False, "reason": "finding not found"}
    task_id = str(rec.get("task_id") or "")
    task = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
    flows: list[dict] = []
    with contextlib.suppress(Exception):
        flows = await store.finding_traffic(int(finding_id))
    proofs: list = []
    with contextlib.suppress(Exception):
        proofs = await po.list_proofs(store, task_id, finding_id=int(finding_id))
    body = (
        f"任务目标：{str(task.get('goal') or '')[:400]}\n"
        f"范围：{', '.join(task.get('scope') or []) if isinstance(task.get('scope'), list) else str(task.get('scope') or '')}\n\n"
        f"漏洞 #{finding_id}：{rec.get('title')}\n等级：{rec.get('severity')}\n"
        f"处置：{rec.get('disposition') or rec.get('status') or 'open'}\n"
        f"验证状态：{rec.get('verify_state') or 'unverified'}\n\n"
        f"证据（上报原文）：\n{str(rec.get('evidence') or '')[:6000]}\n\n"
        f"真实流量：\n{_traffic_block(flows)}\n"
        + (f"\n可直接重放的命令：\n```bash\n{rec.get('repro')}\n```" if rec.get("repro") else "")
        + (f"\n\n{_proof_prompt_block(proofs)}" if proofs else "")
    )
    try:
        resp = await call_model(model, [SystemMessage(PROMPT), HumanMessage(body)], store,
                                task_id=task_id, role="reporter",
                                purpose=f"finding_report:{finding_id}")
        md = str(getattr(resp, "content", "")).strip()
    except Exception as exc:                                # noqa: BLE001
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}
    if not md:
        return {"ok": False, "reason": "empty_report"}
    # 报告不能比验证状态更乐观：candidate/not_reproduced 的报告只能写“疑点”，
    # 防止 #153 这类 not_reproduced 却在报告第一行写“可复现”的状态漂移。
    from qsight.core.proof_gate import credential_login_only, verified_with_proof

    _proof_ok = verified_with_proof(rec)
    if not _proof_ok:
        md = re.sub(r"(影响级别\s*[：:]\s*)(?:可复现|影响已证明)",
                    r"\1疑点", md, count=1)
        # 候选/疑点报告不能只靠第一行降级；加一条确定性声明，明确它不是已确认漏洞。
        md = (f"> 系统校验：本 finding 当前 verify_state=`{str(rec.get('verify_state') or 'candidate')}`，"
              "未达到 verified+proof（proof_level>=3 且 evidence_quotes 非空）；"
              "以下正文仅为未验证候选/疑点记录，不得表述为已验证或已确认漏洞。\n\n" + md)
    # docs/257 P1-5：三级验证（疑点/可复现/影响已证明）落库
    lvl = "vulnerable"
    m = re.search(r"影响级别\s*[：:]\s*(疑点|可复现|影响已证明)", md)
    if m:
        lvl = {"疑点": "suspected", "可复现": "vulnerable",
               "影响已证明": "impact-proven"}[m.group(1)]
    if not _proof_ok:
        # 没有 proof_level>=3 + evidence_quotes 的 finding 不能因为报告文本
        # 或旧的 impact_state 而重新变成 vulnerable / impact-proven。
        lvl = "suspected"
    elif credential_login_only(rec):
        # docs/326: 登录成功（token + admin/用户/角色证据）足以 verified 一条
        # 弱口令 finding，影响级别为可复现；认证后业务数据才是独立的
        # impact-proven，token 过期/401 也不能把已验证的登录成功降成疑点。
        lvl = "vulnerable"
    else:
        rank = {"suspected": 0, "vulnerable": 1, "impact-proven": 2}
        cur = str(rec.get("impact_state") or "vulnerable")
        if rank.get(lvl, 1) < rank.get(cur, 0):
            lvl = cur
    # docs/impact-binding：链式影响声明（如 #8 "凭据复用登录 phpMyAdmin 读取全量用户表"）
    # 必须有绑定的真实影响响应或 chain_steps ProofObject。仅有 env 泄露/未认证登录页
    # 证据时不能写回 impact-proven：封顶为 vulnerable，在报告顶部留确定性说明，
    # 并写 activity。不修改 verify_state / Proof Object。
    _chain_gate: dict[str, Any] = {}
    _chain_capped = False
    if lvl == "impact-proven":
        try:
            flows = await _collect_bound_flows(store, rec, flows, proofs)
            _chain_gate = ie.evaluate_chain_impact(rec, flows, proofs)
        except Exception as exc:                             # noqa: BLE001
            try:
                _claim = ie.is_chain_claim(rec)
            except Exception:                                # noqa: BLE001
                _claim = False
            _chain_gate = {"chain_claim": bool(_claim), "bound": False,
                           "chain_steps": [], "impact_exchange_ids": [],
                           "reason": f"impact 证据绑定判定异常（保守按未绑定处理）："
                                     f"{type(exc).__name__}: {exc}"}
        if _chain_gate.get("chain_claim") and not _chain_gate.get("bound"):
            _chain_capped = True
            lvl = "vulnerable"
            md = _chain_impact_notice(_chain_gate) + "\n\n" + md
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "reporter",
                    "impact 证据绑定缺口（chain impact not bound）",
                    f"finding #{finding_id}：链式影响声明未绑定真实影响响应或 chain_steps 证明；"
                    f"影响级别由 impact-proven 封顶为 vulnerable；未修改 verify_state、"
                    f"未修改 Proof Object/证书。原因：{_chain_gate.get('reason', '')}",
                    kind="system")
    # 末尾附确定性证书摘要（digest / 验证状态 / 正负对照 / oracle），并控制总长 ≤ 20000。
    md = _append_proof_appendix(md, proofs)
    _downgrade_sql = (
        "" if _proof_ok else
        ", verify_state=CASE WHEN verify_state='verified' THEN 'suspect'"
        " ELSE verify_state END")
    with contextlib.suppress(Exception):
        await store._exec(
            "UPDATE findings SET report=?, impact_state=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
            + _downgrade_sql + " WHERE id=?", (md[:20000], lvl, int(finding_id)))
        await store.add_activity(task_id, 0, 0, "reporter", "已生成漏洞报告",
                                 f"finding #{finding_id}：{len(md)} 字符 · 影响级别 {lvl}",
                                 kind="system")
        from qsight.core import event_log as _elog

        await _elog.append(store, task_id, "finding.impact",
                           {"finding_id": int(finding_id), "impact_state": lvl,
                            "report_chars": len(md),
                            "proof_ids": [p.proof_id for p in proofs]},
                           actor="reporter", ref=f"finding:{finding_id}")
    return {"ok": True, "finding_id": int(finding_id), "markdown": md,
            "impact_state": lvl, "proofs": _proof_summaries(proofs),
            "certificates": len(proofs), "chain_capped": _chain_capped,
            "impact_binding": _chain_gate}


# 终稿兜底报告（停止/超时/收尾自动生成）与评估覆盖/缺口声明在独立模块实现，
# 这里 re-export 方便调用方/测试沿用 `qsight.reports.generator` 的导入路径。
from qsight.reports.final_report import (  # noqa: E402,F401
    _assessment_report_section,
    finalize_assessment_report,
)
