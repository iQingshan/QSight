"""Bounded task-graph API: default filter, explicit limit, full mode and anchors.

These tests build a throw-away SQLite store; they never touch ``data/qsight.db``.
Run with: ``python -m pytest tests/test_graph_bounded.py -q``.
"""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from qsight.api.routes import tasks as tasks_route
from qsight.core.terminal import QSightError
from qsight.db.repos.graph import (
    GRAPH_DEFAULT_ANCHOR_LIMIT,
    GRAPH_DEFAULT_LIMIT,
    _select_graph_node_ids,
)
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "graph.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
async def seeded(store):
    """A task with 303 nodes: core nodes are old, active work is mid-age, fillers are newest.

    Layout (insertion order == increasing id):
      * 3 goals, 2 findings, 2 digests (old core)
      * 6 active intents (1 running, 2 open, 2 paused, 1 blocked) + 1 old running intent
      * 12 active facts (open/confirmed) + 8 active hypotheses (open/confirmed)
      * 150 terminal intents (done/cancelled) + 30 archived/stale facts
      * 10 newest nodes (recent slice; includes an archived fact and a cancelled intent)
    """
    task = await store.create_task(title="bounded graph", goal="test", scope=["http://example.test"])
    tid = task["id"]

    core_ids: list[int] = []
    for i in range(3):
        core_ids.append(await store.add_node(tid, "goal", f"goal {i}", state="open"))
    for i in range(2):
        core_ids.append(await store.add_node(tid, "finding", f"finding {i}", state="open",
                                             detail="x" * 400))
    for i in range(2):
        core_ids.append(await store.add_node(tid, "digest", f"digest {i}", state="open",
                                             detail="d" * 800))

    active_ids: list[int] = []
    for state in ("running", "open", "open", "paused", "paused", "blocked"):
        active_ids.append(await store.add_node(tid, "intent", f"active {state}", state=state,
                                               detail="i" * 300))
    for i in range(12):
        active_ids.append(await store.add_node(
            tid, "fact", f"live fact {i}",
            state="confirmed" if i < 3 else "open", detail="f" * 500))
    for i in range(8):
        active_ids.append(await store.add_node(
            tid, "hypothesis", f"live hyp {i}",
            state="confirmed" if i < 3 else "open", detail="h" * 300))

    filler_ids: list[int] = []
    for i in range(150):
        filler_ids.append(await store.add_node(
            tid, "intent", f"filler {i}", state="cancelled" if i % 3 else "done"))
    for i in range(30):
        filler_ids.append(await store.add_node(
            tid, "fact", f"old fact {i}", state="archived" if i % 2 else "stale"))

    newest_ids: list[int] = []
    for i in range(10):
        kind, state = ("fact", "archived") if i % 2 else ("intent", "cancelled")
        newest_ids.append(await store.add_node(tid, kind, f"newest {i}", state=state))

    # Edges: goal -> active intent (spawns), active intent -> live fact (yields),
    # plus an edge between two excluded filler nodes that must never leak out.
    goal_ids = core_ids[:3]
    active_intents = active_ids[:6]
    live_facts = active_ids[6:18]
    for i, iid in enumerate(active_intents):
        await store.add_edge(tid, goal_ids[i % len(goal_ids)], iid, "spawns")
        await store.add_edge(tid, iid, live_facts[i % len(live_facts)], "yields")
    await store.add_edge(tid, filler_ids[0], filler_ids[1], "spawns")
    await store.add_edge(tid, active_intents[0], newest_ids[0], "yields")

    # Anchors: 5 per active intent (plenty to hit the default cap) + anchors on filler nodes.
    anchor_node_ids: list[int] = []
    for a, iid in enumerate(active_intents):
        for j in range(5):
            anchor_node_ids.append(iid)
            await store._exec(
                "INSERT OR IGNORE INTO exploration_anchors(task_id,node_id,asset_id) VALUES(?,?,?)",
                (tid, iid, 1000 + a * 5 + j))
    for iid in filler_ids[:100]:
        for j in range(3):
            anchor_node_ids.append(iid)
            await store._exec(
                "INSERT OR IGNORE INTO exploration_anchors(task_id,node_id,asset_id) VALUES(?,?,?)",
                (tid, iid, 5000 + iid * 3 + j))

    return {
        "tid": tid, "task": task, "core_ids": core_ids, "active_ids": active_ids,
        "filler_ids": filler_ids, "newest_ids": newest_ids,
        "active_intents": active_intents, "live_facts": live_facts,
        "anchor_node_ids": anchor_node_ids,
    }


def _make_app(store) -> FastAPI:
    """Only the tasks router: no lifespan, no manager / background tasks."""
    app = FastAPI()
    app.include_router(tasks_route.router)
    app.state.store = store

    @app.exception_handler(QSightError)
    async def _qsight_error(_: Request, exc: QSightError):
        return JSONResponse({"error": exc.message}, status_code=exc.status)

    return app


async def _get(store, path: str):
    app = _make_app(store)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


async def test_default_graph_is_bounded_and_keeps_core_active_and_recent(store, seeded):
    tid = seeded["tid"]
    resp = await _get(store, f"/api/tasks/{tid}/graph")
    assert resp.status_code == 200
    data = resp.json()

    # metadata fields
    assert data["total_nodes"] == 223
    assert data["limit"] == GRAPH_DEFAULT_LIMIT == 160
    assert data["anchor_limit"] == GRAPH_DEFAULT_ANCHOR_LIMIT == 200
    assert data["full"] is False
    assert data["truncated"] is True
    assert data["fields"] == "full"
    assert data["total_edges"] > len(data["edges"])
    assert data["total_anchors"] > len(data["anchors"]) > 0
    assert "nodes" in data and "edges" in data and "anchors" in data

    nodes = data["nodes"]
    ids = [n["id"] for n in nodes]
    assert len(nodes) == 160 == len(set(ids))
    assert ids == sorted(ids, reverse=True), "nodes must stay id DESC for the UI"
    by_id = {n["id"]: n for n in nodes}

    # 1) all core nodes survive even though they are the oldest rows
    for nid in seeded["core_ids"]:
        assert nid in by_id, f"core node {nid} was dropped"
    # 2) active mainline survives even though it is older than the newest slice
    for nid in seeded["active_ids"]:
        assert nid in by_id, f"active node {nid} was dropped"
    # 3) the newest nodes are present (recent activity is visible)
    for nid in seeded["newest_ids"]:
        assert nid in by_id, f"newest node {nid} was dropped"
    cancelled_newest = [n for n in nodes if n["id"] in seeded["newest_ids"]]
    assert {n["state"] for n in cancelled_newest} == {"archived", "cancelled"}

    # edges/anchors are induced subgraphs (no dangling references)
    assert data["edges"], "expected at least the goal→active-intent edges"
    for e in data["edges"]:
        assert e["from_id"] in by_id and e["to_id"] in by_id
    assert all(a["node_id"] in by_id for a in data["anchors"])
    assert len(data["anchors"]) <= data["anchor_limit"] == 200
    # the edge between two excluded filler nodes must not leak in
    active_intents = set(seeded["active_intents"])
    assert any(e["from_id"] in active_intents for e in data["edges"])
    # full node fields are kept by default for API compatibility
    assert all("detail" in n and "summary" in n for n in nodes)


async def test_limit_query_is_honoured_and_core_still_wins(store, seeded):
    tid = seeded["tid"]
    resp = await _get(store, f"/api/tasks/{tid}/graph?limit=40")
    assert resp.status_code == 200
    data = resp.json()
    assert data["limit"] == 40
    assert data["full"] is False
    assert data["truncated"] is True
    assert len(data["nodes"]) == 40
    ids = {n["id"] for n in data["nodes"]}
    assert set(seeded["core_ids"]) <= ids
    assert ids & set(seeded["newest_ids"]), "newest nodes should still be represented"
    # a small limit never returns more anchors than nodes selected, nor more than the cap
    assert len(data["anchors"]) <= 200
    assert all(a["node_id"] in ids for a in data["anchors"])
    # limit=1 must not crash / must not exceed the limit
    tiny = (await _get(store, f"/api/tasks/{tid}/graph?limit=1")).json()
    assert len(tiny["nodes"]) == 1 and tiny["limit"] == 1


async def test_lite_fields_strip_long_columns(store, seeded):
    tid = seeded["tid"]
    full = (await _get(store, f"/api/tasks/{tid}/graph")).json()
    lite_resp = await _get(store, f"/api/tasks/{tid}/graph?fields=lite")
    assert lite_resp.status_code == 200
    lite = lite_resp.json()
    assert lite["fields"] == "lite"
    assert [n["id"] for n in lite["nodes"]] == [n["id"] for n in full["nodes"]]
    for n in lite["nodes"]:
        assert set(n) == {"id", "kind", "state", "summary", "worker", "created_at", "updated_at"}
        assert "detail" not in n and "payload" not in n
    assert lite["edges"] == full["edges"] and lite["anchors"] == full["anchors"]
    assert len(lite_resp.content) < len((await _get(store, f"/api/tasks/{tid}/graph")).content)


async def test_full_flag_returns_everything(store, seeded):
    tid = seeded["tid"]
    resp = await _get(store, f"/api/tasks/{tid}/graph?full=1")
    assert resp.status_code == 200
    data = resp.json()
    assert data["full"] is True
    assert data["truncated"] is False
    assert data["limit"] == data["total_nodes"] == 223
    assert data["anchor_limit"] == data["total_anchors"]
    assert len(data["nodes"]) == 223
    assert len(data["edges"]) == data["total_edges"]
    assert len(data["anchors"]) == data["total_anchors"] == len(seeded["anchor_node_ids"])
    assert all("detail" in n for n in data["nodes"])


async def test_explicit_large_limit_also_restores_full_graph(store, seeded):
    tid = seeded["tid"]
    data = (await _get(store, f"/api/tasks/{tid}/graph?limit=10000")).json()
    assert data["full"] is True
    assert data["truncated"] is False
    assert len(data["nodes"]) == data["total_nodes"] == 223
    assert len(data["edges"]) == data["total_edges"]
    assert len(data["anchors"]) == data["total_anchors"]
    assert data["limit"] == 223, "effective limit should be the applied cap, not the raw request"


async def test_full_with_lite_fields_keeps_all_nodes_but_drops_long_columns(store, seeded):
    """What the task page's "加载完整图" button requests (`?full=1&fields=lite`)."""
    tid = seeded["tid"]
    data = (await _get(store, f"/api/tasks/{tid}/graph?full=1&fields=lite")).json()
    assert data["full"] is True
    assert data["truncated"] is False
    assert data["fields"] == "lite"
    assert len(data["nodes"]) == data["total_nodes"] == 223
    assert all("detail" not in n and "payload" not in n for n in data["nodes"])
    assert len(data["edges"]) == data["total_edges"]
    assert len(data["anchors"]) == data["total_anchors"]


async def test_full_flag_still_respects_explicit_anchor_limit(store, seeded):
    tid = seeded["tid"]
    data = (await _get(store, f"/api/tasks/{tid}/graph?full=1&anchor_limit=7")).json()
    assert len(data["nodes"]) == 223
    assert len(data["anchors"]) == 7
    assert data["anchor_limit"] == 7
    assert data["truncated"] is True
    assert all(a["node_id"] in {n["id"] for n in data["nodes"]} for a in data["anchors"])

    none = (await _get(store, f"/api/tasks/{tid}/graph?anchor_limit=0")).json()
    assert none["anchors"] == []
    assert none["truncated"] is True
    assert none["anchor_limit"] == 0


async def test_limit_zero_and_negative_fall_back_to_default(store, seeded):
    tid = seeded["tid"]
    for q in ("limit=0", "limit=-5"):
        data = (await _get(store, f"/api/tasks/{tid}/graph?{q}")).json()
        assert data["limit"] == GRAPH_DEFAULT_LIMIT
        assert len(data["nodes"]) == GRAPH_DEFAULT_LIMIT


async def test_selection_helper_is_deterministic_and_bounded():
    # 100 terminal intents newest-first, 5 old goals, 1 old running intent, 1 old open fact
    meta = [{"id": i, "kind": "intent", "state": "cancelled"} for i in range(100, 0, -1)]
    meta += [{"id": 500 + i, "kind": "goal", "state": "open"} for i in range(5)]
    meta += [{"id": 600, "kind": "intent", "state": "running"},
             {"id": 601, "kind": "fact", "state": "open"}]
    meta.sort(key=lambda r: r["id"], reverse=True)

    picked = _select_graph_node_ids(meta, 30)
    assert len(picked) == 30 == len(set(picked))
    assert picked == sorted(picked, reverse=True)
    assert {500, 501, 502, 503, 504, 600, 601} <= set(picked)
    assert picked == _select_graph_node_ids(meta, 30), "selection must be stable"
    # every id comes from the input and respects the limit even when tiny
    for limit in (0, 1, 2, 5, 30, 200):
        got = _select_graph_node_ids(meta, limit)
        assert len(got) <= max(0, limit)
        assert set(got) <= {r["id"] for r in meta}
    # all rows fit -> everything, unchanged order
    assert _select_graph_node_ids(meta, 500) == [r["id"] for r in meta]


async def test_unknown_task_is_404(store):
    resp = await _get(store, "/api/tasks/t_missing/graph")
    assert resp.status_code == 404


async def test_summary_graph_version_tracks_state_updates(store, seeded):
    """The task page only refetches the graph when graph_version changes."""
    tid = seeded["tid"]
    first = (await _get(store, f"/api/tasks/{tid}/summary")).json()
    assert first["graph_version"]
    iid = seeded["active_intents"][0]
    await store.update_node(iid, state="done")
    second = (await _get(store, f"/api/tasks/{tid}/summary")).json()
    assert second["graph_version"] != first["graph_version"], (
        "in-place state change must bump graph_version or the topology never refreshes")
