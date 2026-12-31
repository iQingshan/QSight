"""Role inference: report/conclusion intents must not be misclassified as verifier.

Regression for intent #116: its summary ("形成结论：汇总已确认漏洞（等级/影响/复现步骤/
修复建议）…") contained the substring "复现" (as part of "复现步骤"), so the old
``_TRIGGERS["verifier"]`` matched and the runner assigned the verifier role.  That
forced verifier handoff artifacts (manifest/verdict) and inflated min_steps.
"""

from __future__ import annotations

import pytest

from qsight.core.roles import infer_role, is_report_intent

#: The exact shape of intent #116's summary that used to infer "verifier".
REPORT_SUMMARY = (
    "形成结论：汇总已确认漏洞（等级/影响/复现步骤/修复建议），"
    "每条结论都标注对应 finding id、危害与对应证据"
)
REPORT_PAYLOAD = {"technique": "report", "steps": 12, "mode": "engagement"}


def test_intent_116_report_summary_is_not_verifier():
    assert infer_role(REPORT_SUMMARY, REPORT_PAYLOAD) == "worker"
    # Even without the technique tag, explicit report wording must win over the
    # incidental "复现" trigger word.
    assert infer_role(REPORT_SUMMARY, {"steps": 12, "mode": "engagement"}) == "worker"


@pytest.mark.parametrize("technique", ["report", "conclusion", "final_report",
                                       "final-report", "Report"])
def test_report_and_conclusion_techniques_are_not_verifier(technique: str):
    role = infer_role("汇总已确认漏洞并输出结论", {"technique": technique})
    assert role != "verifier"
    assert role == "worker"


@pytest.mark.parametrize("summary", [
    "形成结论：汇总已确认漏洞（等级/影响/复现步骤/修复建议）",
    "汇总结论：已确认漏洞 3 条，逐条给出等级与修复建议",
    "生成报告：汇总已确认漏洞与剩余风险",
    "生成最终报告：汇总已确认漏洞与复核结果",
    "最终报告：漏洞等级、影响、复现步骤与修复建议",
    "Final report: summarize confirmed findings with reproduction steps",
])
def test_report_wording_without_technique_is_not_verifier(summary: str):
    assert is_report_intent(summary, {}) is True
    assert infer_role(summary, {}) != "verifier"
    assert infer_role(summary, {}) == "worker"


@pytest.mark.parametrize("summary,payload", [
    ("复核 finding #1 的 not_reproduced 结论", {"technique": "verify", "steps": 8}),
    ("独立验证 finding #2 的复现链路与影响", {}),
    ("复现该 SQL 注入并验证影响", {"technique": "sqli"}),
    ("verify finding #3 with independent replay", {}),
    ("独立复验 finding #1，确认是否误报", {}),
])
def test_true_verification_intents_still_infer_verifier(summary: str, payload: dict):
    assert infer_role(summary, payload) == "verifier"


def test_report_wording_does_not_steal_plain_verify_intent_without_report_phrase():
    # "验证报告中的复现步骤是否有效" mentions a report but asks to verify it;
    # it is not itself a report-generation task, so it must still go to verifier.
    assert infer_role("验证报告中的复现步骤是否有效", {}) == "verifier"
