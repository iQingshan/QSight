"""已被否定/丢弃的 finding 不得继续触发自动利用升级。"""

from __future__ import annotations

from qsight.core.goal_engine import finding_actionable


def test_actionable_excludes_negative_and_merged_findings():
    assert finding_actionable({"severity": "critical", "verify_state": "verified"}) is True
    assert finding_actionable({"severity": "high", "verify_state": "candidate"}) is True
    assert finding_actionable({"severity": "critical", "verify_state": "not_reproduced"}) is False
    assert finding_actionable({"severity": "high", "verify_state": "discarded"}) is False
    assert finding_actionable({
        "severity": "critical", "verify_state": "verified", "status": "merged",
    }) is False
