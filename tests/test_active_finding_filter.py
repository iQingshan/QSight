"""活跃 finding 过滤：否定/丢弃/合并项不能继续作为规划与能力前提。"""

from __future__ import annotations

from qsight.core.world_model import is_active_finding


def test_active_finding_excludes_negative_and_merged_states():
    assert is_active_finding({"status": "open", "verify_state": "candidate"}) is True
    assert is_active_finding({"status": "open", "verify_state": "verified"}) is True
    assert is_active_finding({"status": "open", "verify_state": None}) is True
    assert is_active_finding({"status": "open", "verify_state": "not_reproduced"}) is False
    assert is_active_finding({"status": "open", "verify_state": "discarded"}) is False
    assert is_active_finding({"status": "merged", "verify_state": "verified"}) is False
