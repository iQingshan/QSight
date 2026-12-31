"""Task budget / live token contract.

Regression (real task ``t_1a2cadd17c7``):
* ``POST /api/tasks`` returned ``token_budget=1,500,000`` while the DB row (after
  ``set_task_budget``) was already ``6,000,000``;
* at 07:15 the task had really spent ~6.1M tokens from ``llm_records`` but
  ``tasks.token_used`` (only refreshed at planning boundaries) still showed
  ~4.37M.  Running tasks must show the live SUM; stopped tasks are no different
  because the SUM is authoritative; tasks with no ``llm_records`` keep their
  stored value.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.api.routes.tasks import (
    _apply_live_token_used,
    _live_token_used,
    create_task as create_task_route,
    get_task as get_task_route,
    list_tasks as list_tasks_route,
)
from qsight.api.schemas import CreateTaskRequest
from qsight.db.store import Store
from qsight.engine.manager import Manager
from qsight.llm import records as llm_records


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "task_budget_contract.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def _settings(tmp_path, *, budget: int = 6_000_000, timeout: int = 3600) -> SimpleNamespace:
    return SimpleNamespace(
        allow_private_targets=True,
        worker_count=2,
        task_timeout_s=timeout,
        task_token_budget=budget,
        workspace_dir=tmp_path / "ws",
        max_active_tasks=0,
    )


def _manager(store, settings) -> Manager:
    return Manager(store=store, settings=settings, bus=SimpleNamespace())


async def _new_task(store, title: str = "budget contract") -> dict:
    return await store.create_task(
        title=title, goal="verify task budget and live token contract",
        scope=["http://target.test"])


async def _set_stored_token_used(store, task_id: str, value: int) -> None:
    await store._exec("UPDATE tasks SET token_used=? WHERE id=?", (int(value), task_id))


async def _add_usage(store, task_id: str, prompt: int, completion: int) -> None:
    rid = await llm_records.record(
        store, task_id=task_id, role="worker", purpose="budget-test",
        prompt_tokens=int(prompt), completion_tokens=int(completion))
    assert rid > 0


def _request(store, manager=None) -> SimpleNamespace:
    return SimpleNamespace(app=SimpleNamespace(
        state=SimpleNamespace(store=store, manager=manager, arena=None)))


# --------------------------------------------------------------------------- #
# create_task / POST /api/tasks return the effective DB budget
# --------------------------------------------------------------------------- #
async def test_create_task_returns_effective_budget_matching_db(store, tmp_path):
    settings = _settings(tmp_path, budget=6_000_000, timeout=3600)
    mgr = _manager(store, settings)
    task = await mgr.create_task(
        title="budget contract", goal="verify create response budget",
        scope=["http://target.test"], autostart=False)
    db = await store.get_task(task["id"])

    # The DB column default is 1,500,000; settings wrote 6,000,000.  The
    # returned task used to keep the pre-update 1,500,000 value.
    assert task["token_budget"] == db["token_budget"] == 6_000_000
    assert task["deadline_at"] == db["deadline_at"]
    assert task["deadline_at"]
    assert task["workspace"] == db["workspace"] == str(tmp_path / "ws" / task["id"])


async def test_post_tasks_route_response_matches_db(store, tmp_path):
    settings = _settings(tmp_path, budget=6_000_000, timeout=3600)
    mgr = _manager(store, settings)

    async def _noop_start(task_id: str) -> None:
        return None

    mgr.start = _noop_start  # route uses create_task's default autostart=True
    req = _request(store, mgr)
    body = CreateTaskRequest(
        title="route budget", goal="verify POST /api/tasks budget contract",
        scope=["http://target.test"])
    task = await create_task_route(body, req)
    db = await store.get_task(task["id"])

    assert task["token_budget"] == db["token_budget"] == 6_000_000
    assert task["deadline_at"] == db["deadline_at"]
    assert task["workspace"] == db["workspace"]


async def test_create_task_deadline_none_when_unlimited(store, tmp_path):
    settings = _settings(tmp_path, budget=1_500_000, timeout=0)
    mgr = _manager(store, settings)
    task = await mgr.create_task(
        title="no deadline", goal="verify unlimited task deadline",
        scope=["http://target.test"], autostart=False)
    db = await store.get_task(task["id"])

    assert task["deadline_at"] is None and db["deadline_at"] is None
    assert task["token_budget"] == db["token_budget"] == 1_500_000
    assert task["workspace"] == db["workspace"]


# --------------------------------------------------------------------------- #
# Live token_used helper
# --------------------------------------------------------------------------- #
async def test_live_token_totals_and_overlay(store):
    t1 = await _new_task(store, "live sum")
    t2 = await _new_task(store, "zero-token records")
    t3 = await _new_task(store, "no records")
    await _add_usage(store, t1["id"], 4_000_000, 2_100_000)
    await _add_usage(store, t1["id"], 50_000, 50_000)
    await _add_usage(store, t2["id"], 0, 0)

    totals = await _live_token_used(
        store, [t1["id"], t2["id"], t3["id"], ""])
    assert totals == {t1["id"]: 6_200_000, t2["id"]: 0}

    items = [
        {"id": t1["id"], "token_used": 4_370_000},
        {"id": t2["id"], "token_used": 7},
        {"id": t3["id"], "token_used": 9},
    ]
    _apply_live_token_used(items, totals)
    assert items[0]["token_used"] == 6_200_000   # real SUM wins over stale column
    assert items[1]["token_used"] == 0           # records exist (even 0 tokens)
    assert items[2]["token_used"] == 9           # no records -> keep stored value

    assert await _live_token_used(store, []) == {}


async def test_list_and_get_task_override_token_used_with_live_sum(store, tmp_path):
    mgr = _manager(store, _settings(tmp_path))
    req = _request(store, mgr)
    t1 = await _new_task(store, "running live usage")
    t2 = await _new_task(store, "no llm records")

    # Running task: DB column lags (4.37M) while llm_records already says 6.1M.
    await store.set_task_status(t1["id"], "running")
    await _set_stored_token_used(store, t1["id"], 4_370_000)
    await _set_stored_token_used(store, t2["id"], 12_345)
    await _add_usage(store, t1["id"], 4_000_000, 2_100_000)

    listing = await list_tasks_route(req, limit=10, offset=0, status=None, brief=0)
    got = {t["id"]: t for t in listing["items"]}
    assert got[t1["id"]]["token_used"] == 6_100_000
    assert got[t2["id"]]["token_used"] == 12_345
    detail = await get_task_route(t1["id"], req)
    assert detail["token_used"] == 6_100_000

    # Stopped task: the authoritative SUM still wins over the stale column.
    await store.set_task_status(t1["id"], "stopped")
    await _set_stored_token_used(store, t1["id"], 4_370_000)
    await _add_usage(store, t1["id"], 150_000, 100_000)

    listing = await list_tasks_route(req, limit=10, offset=0, status=None, brief=1)
    got = {t["id"]: t for t in listing["items"]}
    assert got[t1["id"]]["token_used"] == 6_350_000
    assert got[t2["id"]]["token_used"] == 12_345
    detail = await get_task_route(t1["id"], req)
    assert detail["token_used"] == 6_350_000

    # No llm_records for t2 -> its stored tasks.token_used is retained.
    detail2 = await get_task_route(t2["id"], req)
    assert detail2["token_used"] == 12_345
