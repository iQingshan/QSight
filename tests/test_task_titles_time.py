"""Task title uniqueness and UTC timestamp regressions."""

from __future__ import annotations

import asyncio

from qsight.core.task_titles import normalize_title, unique_title
from qsight.db.store import Store


def test_unique_title_helper_appends_stable_suffix():
    assert normalize_title("  Web   渗透  ") == "Web 渗透"
    assert normalize_title("", goal="  对目标做完整评估  ") == "对目标做完整评估"
    assert unique_title("Web 渗透 · a.test", []) == "Web 渗透 · a.test"
    assert unique_title("Web 渗透 · a.test", ["Web 渗透 · a.test"]) == "Web 渗透 · a.test · 2"
    assert unique_title(
        "Web 渗透 · a.test",
        ["Web 渗透 · a.test", "Web 渗透 · a.test · 2"],
    ) == "Web 渗透 · a.test · 3"
    # Suffix never pushes a title past the storage limit.
    long = "长" * 200
    got = unique_title(long, [long])
    assert len(got) <= 200 and got.endswith(" · 2")


def test_store_create_and_rename_keep_titles_unique(tmp_path):
    async def run():
        st = Store(tmp_path / "titles.db")
        await st.init()
        try:
            a = await st.create_task(title="报告", goal="目标 A", scope=["a.test"])
            b = await st.create_task(title="报告", goal="目标 B", scope=["b.test"])
            c = await st.create_task(title="报告", goal="目标 C", scope=["c.test"])
            d = await st.create_task(title="   ", goal="对 d.test 做完整评估", scope=["d.test"])
            assert [a["title"], b["title"], c["title"]] == ["报告", "报告 · 2", "报告 · 3"]
            assert d["title"] == "对 d.test 做完整评估"

            # PATCH-style rename also goes through the unique rule (and UTC ISO time).
            renamed = await st.rename_task(b["id"], "报告")
            assert renamed["title"] == "报告 · 2"
            assert str(renamed["updated_at"]).endswith("+00:00")
            renamed_c = await st.rename_task(b["id"], "报告 · 3")
            assert renamed_c["title"] not in {a["title"], c["title"]}
            # Empty rename falls back to the task goal instead of creating a blank label.
            from_goal = await st.rename_task(d["id"], "  ")
            assert from_goal["title"] == "对 d.test 做完整评估"
            # Sequential creates in one process never collide.
            many = [await st.create_task(title="同名模板", goal="g", scope=[f"x{i}.test"])
                    for i in range(6)]
            assert len({m["title"] for m in many}) == 6
        finally:
            await st.close()

    asyncio.run(run())


def test_bench_tasks_can_opt_out_of_title_suffix(tmp_path):
    async def run():
        st = Store(tmp_path / "bench_titles.db")
        await st.init()
        try:
            a = await st.create_task(title="[TSecBench] b-01", goal="g", scope=["a.test"],
                                     unique_title=False)
            b = await st.create_task(title="[TSecBench] b-01", goal="g", scope=["b.test"],
                                     unique_title=False)
            assert a["title"] == b["title"] == "[TSecBench] b-01"
        finally:
            await st.close()

    asyncio.run(run())


def test_effort_roi_accepts_legacy_naive_sqlite_timestamp():
    import datetime as dt

    from qsight.graphs.planner_context import effort_roi

    class _Store:
        async def _fetchone(self, sql, params=()):
            return {"s": "2026-12-31 09:00:00", "f": 1, "fc": 1, "fa": 3}

    out = asyncio.run(effort_roi(_Store(), "t"))
    assert "投入产出" in out and "漏洞 1" in out and "已跑" in out


def test_legacy_timestamp_migration_is_one_shot(tmp_path):
    from qsight.db.time_migration import MARKER, normalize_legacy_timestamps

    async def run():
        st = Store(tmp_path / "timestamps.db")
        await st.init()
        try:
            t = await st.create_task(title="time", goal="g", scope=["a.test"])
            # init() 已跑过一次迁移；删除台账模拟老库首次升级，再插入一条旧格式。
            await st._exec("DELETE FROM schema_migrations WHERE name=?", (MARKER,))
            await st._exec("UPDATE tasks SET updated_at=? WHERE id=?",
                           ("2026-12-31 10:00:00", t["id"]))
            n = await normalize_legacy_timestamps(st)
            assert n >= 1
            got = await st.get_task(t["id"])
            assert got["updated_at"] == "2026-12-31T10:00:00+00:00"
            assert await normalize_legacy_timestamps(st) == 0
        finally:
            await st.close()

    asyncio.run(run())
