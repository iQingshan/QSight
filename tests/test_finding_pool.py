"""发现池计数：自动未复现与人工丢弃必须分开，合并项不参与统计。"""

from __future__ import annotations

import pytest

from qsight.db.repos.findings import FindingsRepo


class _PoolStore:
    def __init__(self, rows: list[dict], merged_n: int) -> None:
        self._rows = rows
        self._merged_n = merged_n

    async def list_findings(self, task_id: str, *, limit: int = 400) -> list[dict]:
        return self._rows

    async def _fetchone(self, sql: str, params: tuple) -> dict:
        assert "status" in sql and "merged" in sql
        return {"n": self._merged_n}


@pytest.mark.asyncio
async def test_finding_pool_separates_not_reproduced_from_discarded():
    rows = [
        {"id": 1, "title": "candidate", "severity": "high", "verify_state": "candidate"},
        {"id": 2, "title": "verified", "severity": "high", "verify_state": "verified"},
        {"id": 3, "title": "auto negative", "severity": "critical", "verify_state": "not_reproduced"},
        {"id": 4, "title": "manual drop", "severity": "low", "verify_state": "discarded"},
    ]
    out = await FindingsRepo.finding_pool(_PoolStore(rows, 3), "t_test", limit=50)  # type: ignore[arg-type]
    assert out["candidate_n"] == 1
    assert out["verified_n"] == 1
    assert out["not_reproduced_n"] == 1
    assert out["discarded_n"] == 1
    assert out["closed_n"] == 2
    assert out["merged_n"] == 3
    assert [f["id"] for f in out["candidates"]] == [1]
