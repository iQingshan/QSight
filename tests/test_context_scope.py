"""task-32: planner 上下文作用域回归。

1. ``context_capsule`` 的 assets 只能来自本任务 ``task_assets`` 且落在任务 scope 内；
   ``assets_total`` 也必须是任务口径，不能是全库 assets 数。真实任务 t2 的 planner
   曾因全库 SELECT 看到 t1 的 http://122.51.19.64:18080/* 资产并据此派单。
2. ``hypotheses`` 的“题面关键词 × 响应”off-task 启发式只在 flag/bench 任务启用；
   assessment/general 真实多子域评估不得因响应不含题面词把 scope 内主机判死。

不跑 LLM、不读生产库，全部用临时 SQLite。
"""

from __future__ import annotations

import json

import pytest

from qsight.core import context_capsule as cap
from qsight.core import hypotheses as hyp
from qsight.db.store import Store

GOAL = (
    "对授权范围做完整的自主漏洞评估：确认登录、注册、上传、数据库、备份、权限、角色、"
    "日志、审计、邮件、回调等入口，验证越权与注入，输出修复建议与覆盖缺口。"
)
# 含大量题面关键词，会被 relevance() 判为命中
HIT_BODY = (
    "<html><body>登录 注册 上传 数据库 备份 权限 角色 日志 审计 邮件 回调 "
    "越权 注入 修复建议 缺口 授权 范围 漏洞 评估 登录 注册 上传 </body></html>"
) * 6
# 400/404 风格响应：长度 >200，但不含题面关键词
MISS_BODY = (
    "<html><head><title>Not Found</title></head><body>" + ("nginx error page " * 30) + "</body></html>"
)


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "scope.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _new_task(store, *, title: str, scope: list[str], mode: str = "assessment",
                    category: str = "general") -> str:
    task = await store.create_task(
        title=title, goal=GOAL, scope=scope, category=category, mode=mode, unique_title=False)
    return str(task["id"])


async def test_capsule_assets_are_task_and_scope_scoped(store):
    """t2 的 capsule 不得出现 t1 资产，也不得出现挂在 t2 但越界的资产。"""
    old_tid = await _new_task(store, title="旧任务 A", scope=["*.old.test"])
    new_tid = await _new_task(store, title="漏洞评估 · 新任务 B", scope=["*.shufuyi.com.cn"])

    await store.insert_assets(old_tid, [
        {"type": "root_domain", "value": "*.old.test"},
        {"type": "endpoint", "value": "http://122.51.19.64:18080/login"},
        {"type": "endpoint", "value": "http://www.old.test/admin"},
    ])
    await store.insert_assets(new_tid, [
        {"type": "root_domain", "value": "*.shufuyi.com.cn"},
        {"type": "endpoint", "value": "http://www.shufuyi.com.cn/"},
        {"type": "endpoint", "value": "https://mail.shufuyi.com.cn/alimail/"},
        {"type": "endpoint", "value": "/a"},                     # 相对端点：保留
        {"type": "endpoint", "value": "http://122.51.19.64:18080/login"},  # 越界：应过滤
    ])

    cp = await cap.build(store, new_tid)
    values = {str(x.get("value") or "") for x in cp["assets"]}

    assert "http://www.shufuyi.com.cn/" in values
    assert "https://mail.shufuyi.com.cn/alimail/" in values
    assert "*.shufuyi.com.cn" in values
    assert "/a" in values
    # 跨任务旧资产 & 越界 IP 都不得进入 planner 上下文
    assert not any("old.test" in v for v in values)
    assert not any("122.51.19.64" in v for v in values)
    # assets_total 是任务口径（4 条在 scope 内的关联资产），不是全库 8 条
    assert cp["archived"]["assets_total"] == 4

    rendered = cap.render(cp)
    assert "122.51.19.64" not in rendered
    assert "old.test" not in rendered
    assert "assets 4 /" in rendered


async def test_capsule_assets_total_excludes_other_tasks_even_when_cap_truncates(store):
    """只保留 1 条 cap 时，assets_total 仍按本任务口径，而不是全局/截断后条数。"""
    old_tid = await _new_task(store, title="旧任务 C", scope=["*.old.test"])
    new_tid = await _new_task(store, title="漏洞评估 · 新任务 D", scope=["*.shufuyi.com.cn"])
    await store.insert_assets(old_tid, [
        {"type": "endpoint", "value": f"http://www.old.test/p{i}"} for i in range(3)
    ])
    await store.insert_assets(new_tid, [
        {"type": "endpoint", "value": f"http://www.shufuyi.com.cn/p{i}"} for i in range(3)
    ])

    cp = await cap.build(store, new_tid, caps={"assets": 1})
    assert len(cp["assets"]) == 1
    assert cp["archived"]["assets_total"] == 3


@pytest.mark.parametrize(
    ("title", "mode"),
    [("漏洞评估 · 多子域 · 01-01", "assessment"),
     ("真实企业多子域评估", "general")],
)
async def test_assessment_never_marks_in_scope_host_off_task(store, title, mode):
    """真实评估任务：crm 连续“不含题面词”两次也不得判死，也不写活动。"""
    tid = await _new_task(store, title=title, scope=["*.shufuyi.com.cn"], mode=mode)

    assert await hyp.off_task_enabled(store, tid) is False
    # 历史残留（旧版本把 crm 误标）不得再被渲染给 planner
    await store.set_setting(f"{tid}:off_task_hosts", json.dumps({
        "www.shufuyi.com.cn": {"miss": 0, "hit": 2, "score": 2},
        "crm.shufuyi.com.cn": {"miss": 14, "hit": 0, "score": 0},
    }))
    assert await hyp.off_task_hosts(store, tid) == set()
    assert await hyp.render_off_task(store, tid) == ""

    # www 命中关键词后，crm 连续两次落空：旧逻辑会错标 crm，现在必须不标
    assert await hyp.note_response(store, tid, "www.shufuyi.com.cn", HIT_BODY, GOAL) is False
    assert await hyp.note_response(store, tid, "crm.shufuyi.com.cn", MISS_BODY, GOAL) is False
    assert await hyp.note_response(store, tid, "crm.shufuyi.com.cn", MISS_BODY, GOAL) is False
    assert await hyp.off_task_hosts(store, tid) == set()
    assert await hyp.render_off_task(store, tid) == ""

    rows = await store._fetchall(
        "SELECT COUNT(*) c FROM activity WHERE task_id=? AND title='地址与题面无关'", (tid,))
    assert int((rows or [{"c": 0}])[0]["c"] or 0) == 0


async def test_bench_task_keeps_off_task_heuristic(store):
    """flag/bench 任务保留原行为：命中 host 存在时，连续落空的其它 host 仍可标 off-task。"""
    tid = await _new_task(
        store, title="[TSecBench] web-25", scope=["http://app.test", "http://other.test"],
        mode="general", category="tsecbench")

    assert await hyp.off_task_enabled(store, tid) is True
    assert await hyp.note_response(store, tid, "app.test", HIT_BODY, GOAL) is False
    assert await hyp.note_response(store, tid, "other.test", MISS_BODY, GOAL) is False
    assert await hyp.note_response(store, tid, "other.test", MISS_BODY, GOAL) is True

    hosts = await hyp.off_task_hosts(store, tid)
    assert hosts == {"other.test"}
    text = await hyp.render_off_task(store, tid)
    assert "other.test" in text and "app.test" not in text
