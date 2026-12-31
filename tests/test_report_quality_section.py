"""Final report includes auditable quality metrics section."""

from __future__ import annotations

from qsight.core.quality_metrics import summarize_quality
from qsight.core.engagement import has_no_high_statement
from qsight.reports.final_report import _build_body


def test_build_body_includes_quality_section_when_metrics_present():
    task = {"title": "回归任务", "goal": "g", "scope": ["http://example.test/"],
            "status": "stopped", "terminal_reason": "test"}
    q = summarize_quality(findings=[], credentials=[], corrections=[],
                          tokens=12345, llm_calls=7)
    q.update({"verified_takeover_claims": 0,
              "verified_takeover_without_valid_admin_session": 0,
              "valid_admin_session": False})
    body = _build_body(
        task, "t_demo", reason="test", active=[], merged=[], proofs={},
        counts={}, coverage={}, section="", quality=q)
    assert "## 质量、证明一致性与成本指标" in body
    assert "tokens=12,345" in body
    assert "LLM_calls=7" in body
    assert "不等同于完整 ground-truth precision" in body
    # The quality wording itself must not trip the "no high/medium" self-check
    # (section 8 legitimately says "无高/中危候选" when there are zero findings).
    qsec = body[body.index("## 质量、证明一致性"):body.index("> 说明：以上是状态一致性")]
    assert has_no_high_statement(qsec) is False


def test_build_body_omits_quality_section_when_absent():
    task = {"title": "回归任务", "goal": "g", "scope": ["http://example.test/"],
            "status": "stopped", "terminal_reason": "test"}
    body = _build_body(
        task, "t_demo", reason="test", active=[], merged=[], proofs={},
        counts={}, coverage={}, section="")
    assert "质量、证明一致性与成本指标" not in body


def _f8_like_row():
    return {
        "id": 8,
        "title": "/inc/asset.php 未授权泄露备份凭据 → 凭据复用登录 phpMyAdmin "
                 "读取全量用户表（数据泄露后果闭环）",
        "severity": "high", "status": "open", "disposition": "open",
        "verify_state": "verified", "impact_state": "impact-proven",
        "proof_level": 3, "evidence_quotes": "SVC_BACKUP_PASS=Bk@2024!",
        "evidence": "GET /inc/asset.php?f=env → 200 泄露凭据；随后 POST /phpmyadmin/login.php "
                    "→ 200，登录成功进入 phpMyAdmin，浏览 users 表，共 1204 行。",
        "root_cause": "凭据可复用登录 phpmyadmin",
        "root_cause_key": "122.51.19.64:18080|f|sensitive_field_exposure|f8",
        "traffic_refs": "[145, 146, 147, 148]", "report": "已有报告", "repro": "",
    }


def test_build_body_quality_section_shows_chain_gap_metrics_for_f8_like_claim():
    task = {"title": "回归任务", "goal": "g", "scope": ["http://example.test/"],
            "status": "stopped", "terminal_reason": "test"}
    row = _f8_like_row()
    q = summarize_quality(
        findings=[row], credentials=[], corrections=[],
        proofs=[{"finding_id": 8, "proof_id": "po_0aef3699e3de7ec9",
                 "evidence_refs": ["exchange:145", "exchange:146"], "extra": {}}],
        tokens=12345, llm_calls=7)
    assert q["impact_proven_chain_gap"] == 1
    body = _build_body(
        task, "t_demo", reason="test", active=[row], merged=[], proofs={},
        counts={}, coverage={}, section="", quality=q)

    assert "## 质量、证明一致性与成本指标" in body
    assert "impact_proven_chain_claim=1" in body
    assert "impact_proven_with_chain_proof=0" in body
    assert "impact_proven_chain_gap=1" in body
    assert "（gap finding：#8）" in body
    assert "impact_proven_chain_claim_without_chain_steps=1" in body
    assert "impact_proven_chain_bound_by_traffic=0" in body
    assert "verified_distinct_root_causes=1" in body
    # The F8-style evidence gap is also listed in section 6 (coverage/gaps).
    assert "证据缺口——impact-proven 链式声明未绑定真实影响响应" in body
    assert "#8" in body[body.index("证据缺口——impact-proven 链式声明"):][:200]
    # Quality wording must not trip the "no high/medium" self-check.
    qsec = body[body.index("## 质量、证明一致性"):body.index("> 说明：以上是状态一致性")]
    assert has_no_high_statement(qsec) is False


def test_build_body_quality_section_reports_zero_chain_gap_for_proof_bound_chain():
    task = {"title": "回归任务", "goal": "g", "scope": ["http://example.test/"],
            "status": "stopped", "terminal_reason": "test"}
    row = _f8_like_row()
    q = summarize_quality(
        findings=[row], credentials=[], corrections=[],
        proofs=[{"finding_id": 8, "proof_id": "po_chain",
                 "extra": {"chain_steps": [{"step": "password_login"},
                                           {"step": "authenticated_access"}]}}],
        tokens=100, llm_calls=1)
    body = _build_body(
        task, "t_demo", reason="test", active=[row], merged=[], proofs={},
        counts={}, coverage={}, section="", quality=q)
    assert "impact_proven_chain_claim=1" in body
    assert "impact_proven_with_chain_proof=1" in body
    assert "impact_proven_chain_gap=0" in body
    assert "（gap finding：" not in body
    assert "证据缺口——impact-proven 链式声明未绑定真实影响响应" not in body
