"""P1 自动派单/参数发散收敛回归（task-35）。

验证：
* converge（自适应/预算收口）或所有目标 proven 时，确定性自动派单停；
* 已确认 404 的假路由/族不再触发参数发散（真入口与未知路径不误杀）；
* 覆盖派单 _dispatch_coverage 在自动派单被抑制时直接返回 0。
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.graphs.task import (
    _CLOSURE_INTENT_RE,
    _auto_dispatch_blocked,
    _dispatch_coverage,
    _filter_param_sweep_paths,
    _goals_all_proven,
    _path_family_key,
)


def _ov(states: list[str]):
    return SimpleNamespace(goals=[SimpleNamespace(state=s) for s in states])


def test_all_proven_planner_filter_keeps_closure_only() -> None:
    for summary in ("生成最终评估报告：结论与覆盖缺口", "收口：汇总证据并交付",
                    "final report with coverage gaps"):
        assert _CLOSURE_INTENT_RE.search(summary)
    for summary in ("参数发散：/admin.php 用通用参数词表做对照",
                    "对 /alimail/error/browserLog 做注入类型探测",
                    "同模式横向：finding #22 套到同类入口"):
        assert not _CLOSURE_INTENT_RE.search(summary)


class _FakeStore:
    def __init__(self, *, ov=None, rows=None, overview_raises: bool = False):
        self._ov = ov if ov is not None else _ov([])
        self._rows = list(rows or [])
        self._overview_raises = overview_raises
        self.overview_calls = 0
        self.fetchalls = 0

    async def overview(self, task_id, focus: bool = False):
        self.overview_calls += 1
        if self._overview_raises:
            raise RuntimeError("db down")
        return self._ov

    async def _fetchall(self, sql, params=()):
        self.fetchalls += 1
        return list(self._rows)


def test_goals_all_proven_distinguishes_empty_from_all_proven() -> None:
    assert _goals_all_proven(_ov(["proven", "proven"])) is True
    assert _goals_all_proven(_ov(["proven", "open"])) is False
    assert _goals_all_proven(_ov([])) is False          # 空 goals 是“缺目标”，不是完成
    assert _goals_all_proven(None) is False


@pytest.mark.asyncio
async def test_dispatch_blocked_on_converge_memo_without_querying_overview() -> None:
    store = _FakeStore(ov=_ov(["open"]))
    ctx = SimpleNamespace(extra={"task_memo": {"converge": True}})
    assert await _auto_dispatch_blocked(ctx, store, "t") is True
    assert store.overview_calls == 0


@pytest.mark.asyncio
async def test_dispatch_blocked_when_all_goals_proven() -> None:
    store = _FakeStore(ov=_ov(["proven", "proven"]))
    ctx = SimpleNamespace(extra={"task_memo": {}})
    assert await _auto_dispatch_blocked(ctx, store, "t") is True


@pytest.mark.asyncio
async def test_dispatch_allowed_when_goals_partial_or_absent() -> None:
    for states in (["proven", "open"], []):
        store = _FakeStore(ov=_ov(states))
        ctx = SimpleNamespace(extra={"task_memo": {}})
        assert await _auto_dispatch_blocked(ctx, store, "t") is False


@pytest.mark.asyncio
async def test_dispatch_fail_open_when_overview_errors() -> None:
    store = _FakeStore(overview_raises=True)
    ctx = SimpleNamespace(extra={"task_memo": {}})
    assert await _auto_dispatch_blocked(ctx, store, "t") is False


def test_path_family_key_directory_and_stem() -> None:
    assert _path_family_key("/ops/report.php") == "dir:/ops/"
    assert _path_family_key("/api/v1/item") == "dir:/api/v1/"
    assert _path_family_key("/change_password.php") == _path_family_key("/changePassword")
    assert _path_family_key("http://122.51.19.64:18080/ops/import.php") == "dir:/ops/"
    assert _path_family_key("/") == "root"


@pytest.mark.asyncio
async def test_param_sweep_filters_closed_404_paths_and_families() -> None:
    rows = [
        {"path": "/ops/report", "status": 404, "n": 22},
        {"path": "/ops/import", "status": 404, "n": 15},
        {"path": "/forgot", "status": 200, "n": 4},
        {"path": "/forgot.php", "status": 404, "n": 8},
        {"path": "/forgot_password.php", "status": 404, "n": 22},
        {"path": "/change_password.php", "status": 404, "n": 9},
        {"path": "/password_reset", "status": 200, "n": 28},
        {"path": "/password_reset", "status": 404, "n": 1},   # 真入口偶发 404 仍保留
    ]
    store = _FakeStore(rows=rows)
    candidates = [
        "/ops/export_data.php",      # 未观测，但 /ops/* 族已全 404 → 跳过
        "/ops/import_data.php",      # 同上
        "/forgot.php",               # 自身 404 → 跳过
        "/forgot_password.php",      # 自身 404 → 跳过
        "/changePassword",           # 归一化词干与 change_password.php 同族 → 跳过
        "/password_reset",           # 有 2xx → 保留
        "/brand_new.php",            # 无观测 → 保守保留
    ]
    got = await _filter_param_sweep_paths(store, "t", candidates)
    assert got == ["/password_reset", "/brand_new.php"]
    assert store.fetchalls == 1


@pytest.mark.asyncio
async def test_param_sweep_keeps_all_when_no_exchange_data() -> None:
    store = _FakeStore(rows=[])
    candidates = ["/ops/report", "/forgot.php", "/password_reset"]
    assert await _filter_param_sweep_paths(store, "t", candidates) == candidates


@pytest.mark.asyncio
async def test_dispatch_coverage_returns_zero_when_all_goals_proven() -> None:
    store = _FakeStore(ov=_ov(["proven", "proven"]))
    ctx = SimpleNamespace(extra={"task_memo": {}})
    # 如果未在入口拦截，_cov.gaps 会继续访问 store 的其它方法并大概率报错；
    # 这里要求直接返回 0，且不进入覆盖差距计算。
    assert await _dispatch_coverage(ctx, store, "t") == 0
    assert store.overview_calls == 1


@pytest.mark.asyncio
async def test_dispatch_coverage_returns_zero_on_converge() -> None:
    store = _FakeStore(ov=_ov(["proven", "open"]))
    ctx = SimpleNamespace(extra={"task_memo": {"converge": True}})
    assert await _dispatch_coverage(ctx, store, "t") == 0
    assert store.overview_calls == 0
