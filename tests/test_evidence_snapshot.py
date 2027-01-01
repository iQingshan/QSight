"""Immutable evidence snapshots: capture, dedupe, immutability, fail-closed verify."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qsight.core import evidence_snapshot as es
from qsight.db.store import Store


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "snap.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


def _settings(**kw):
    base = {"evidence_snapshot_enabled": True, "evidence_snapshot_required": False}
    base.update(kw)
    return SimpleNamespace(**base)


async def test_add_exchange_captures_full_payload_and_survives_delete(store):
    store.settings = _settings()
    big_resp = "R" * 250_000
    eid = await store.add_exchange(
        task_id="t1", method="POST", url="http://target.test/login?x=1", status=200,
        req_body="user=admin&password=secret123", resp_body=big_resp,
        req_headers="Cookie: sid=cookie-value", resp_headers="Set-Cookie: sid=new-value",
        intent_id=7)
    assert eid > 0
    # The live row is truncated by the legacy write path...
    row = await store._fetchone("SELECT * FROM exchanges WHERE id=?", (eid,))
    assert len(row["resp_body"]) == 200_000 and row["resp_len"] == 250_000
    # ...but the snapshot froze the full pre-truncation payload.
    snap = await es.get_snapshot(store, exchange_id=eid, task_id="t1", include_bodies=True)
    assert snap is not None and snap["complete"] is True
    assert len(snap["resp_body"]) == 250_000
    assert snap["req_body"] == "user=admin&password=secret123"
    assert snap["req_headers"] == "Cookie: sid=cookie-value"
    assert snap["resp_headers"] == "Set-Cookie: sid=new-value"

    # Deleting live exchanges does not remove the evidence snapshot.
    n = await store.delete_exchanges(task_id="t1")
    assert n == 1
    assert await es.get_snapshot(store, exchange_id=eid, task_id="t1") is not None
    res = await es.verify_refs(
        store, "t1", [eid], require_snapshot=True, require_complete=True,
        quotes="Set-Cookie: sid=new-value", require_quotes=True)
    assert res["ok"] is True, res
    assert res["digests"] == [snap["digest"]]


async def test_content_addressed_dedupe_and_stats(store):
    store.settings = _settings()
    e1 = await store.add_exchange(task_id="t1", method="GET", url="http://target.test/a",
                                  status=200, resp_body="same-body")
    e2 = await store.add_exchange(task_id="t1", method="GET", url="http://target.test/a",
                                  status=200, resp_body="same-body")
    s1 = await es.get_snapshot(store, exchange_id=e1, task_id="t1")
    s2 = await es.get_snapshot(store, exchange_id=e2, task_id="t1")
    assert s1["digest"] == s2["digest"]
    st = await es.stats(store, "t1")
    assert st["mappings"] == 2 and st["digests"] == 1 and st["complete"] == 2
    assert st["incomplete"] == 0 and st["missing_blobs"] == 0
    # Same content under another task reuses the blob (still one digest).
    e3 = await store.add_exchange(task_id="t2", method="GET", url="http://target.test/a",
                                  status=200, resp_body="same-body")
    assert (await es.get_snapshot(store, exchange_id=e3, task_id="t2"))["digest"] == s1["digest"]
    st_all = await es.stats(store)
    assert st_all["blobs"] == 1 and st_all["mappings"] == 3


async def test_immutable_triggers_block_update_and_delete(store):
    store.settings = _settings()
    eid = await store.add_exchange(task_id="t1", method="GET", url="http://target.test/a",
                                  status=200, resp_body="body")
    snap = await es.get_snapshot(store, exchange_id=eid, task_id="t1")
    dg = snap["digest"]
    with pytest.raises(Exception):
        await store._exec("UPDATE evidence_snapshot_blobs SET resp_body='tampered' WHERE digest=?", (dg,))
    with pytest.raises(Exception):
        await store._exec("DELETE FROM evidence_snapshot_blobs WHERE digest=?", (dg,))
    with pytest.raises(Exception):
        await store._exec("DELETE FROM evidence_snapshots WHERE task_id=?", ("t1",))
    with pytest.raises(Exception):
        await store._exec("UPDATE evidence_snapshots SET digest='x' WHERE task_id=?", ("t1",))


async def test_verify_snapshot_detects_bad_digest_content(store):
    store.settings = _settings()
    eid = await store.add_exchange(task_id="t1", method="GET", url="http://target.test/a",
                                  status=200, resp_body="real-body")
    # Simulate a corrupted content-addressed row whose stored digest is not the
    # hash of its payload (the immutability trigger prevents in-place tamper,
    # but a manual/buggy insert must still be caught by verification).
    fake = "f" * 64
    await store._exec(
        "INSERT INTO evidence_snapshot_blobs(digest,schema,method,url,status,req_headers,"
        "resp_headers,req_body,resp_body,req_len,resp_len,complete,created_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (fake, es.SCHEMA, "GET", "http://target.test/x", 200, "", "", "", "corrupt",
         0, 7, 1, "2026-01-01T00:00:00+00:00"))
    bad = await es.verify_snapshot(store, digest=fake)
    assert bad["ok"] is False and any("digest mismatch" in e for e in bad["errors"])
    good = await es.verify_snapshot(store, exchange_id=eid, task_id="t1")
    assert good["ok"] is True


async def test_verify_refs_fail_closed_missing_truncated_quotes(store):
    store.settings = _settings()
    # Legacy exchange inserted directly (no snapshot capture).
    await store._exec(
        "INSERT INTO exchanges(task_id,ts,method,host,path,url,status,req_body,resp_body,resp_len)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        ("t1", "2026-01-01T00:00:00+00:00", "GET", "target.test", "/legacy",
         "http://target.test/legacy", 200, "", "legacy-body", 11))
    legacy_id = int((await store._fetchone(
        "SELECT id FROM exchanges WHERE task_id='t1' ORDER BY id DESC LIMIT 1"))["id"])
    res = await es.verify_refs(store, "t1", [legacy_id], require_snapshot=True)
    assert res["ok"] is False and legacy_id in res["missing"]

    # A truncated row is skipped by backfill (never frozen as complete evidence).
    await store._exec(
        "INSERT INTO exchanges(task_id,ts,method,host,path,url,status,req_body,resp_body,resp_len)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        ("t1", "2026-01-01T00:00:00+00:00", "GET", "target.test", "/trunc",
         "http://target.test/trunc", 200, "", "short", 999))
    trunc_id = int((await store._fetchone(
        "SELECT id FROM exchanges WHERE task_id='t1' ORDER BY id DESC LIMIT 1"))["id"])
    bf = await es.backfill(store, "t1")
    assert bf["ok"] is False and trunc_id in bf["skipped_truncated"]
    assert await es.get_snapshot(store, exchange_id=trunc_id, task_id="t1") is None
    assert int(bf["captured"]) == 1  # the complete legacy row was frozen
    assert (await es.get_snapshot(store, exchange_id=legacy_id, task_id="t1")) is not None

    # Quotes must appear in the frozen request/response.
    eid = await store.add_exchange(task_id="t1", method="GET", url="http://target.test/q",
                                  status=200, resp_body="line-uid=0(root)-line")
    ok = await es.verify_refs(store, "t1", [eid], quotes="uid=0(root)", require_quotes=True)
    assert ok["ok"] is True
    miss = await es.verify_refs(store, "t1", [eid], quotes="not-in-body", require_quotes=True)
    assert miss["ok"] is False and miss["quotes_missing"] == ["not-in-body"]

    # Explicit incomplete capture is stored but never accepted as proof.
    inc = await es.capture_exchange(
        store, "t1", 9999, method="GET", url="http://target.test/i", status=200,
        resp_body="partial", allow_incomplete=True, truncation_reason="truncated-by-test")
    assert inc["ok"] is True and inc["complete"] is False
    bad = await es.verify_refs(store, "t1", [9999], require_snapshot=True, require_complete=True)
    assert bad["ok"] is False and any("incomplete" in e for e in bad["errors"])


async def test_setting_disabled_keeps_legacy_behaviour(store):
    store.settings = _settings(evidence_snapshot_enabled=False)
    eid = await store.add_exchange(task_id="t1", method="GET", url="http://target.test/off",
                                  status=200, resp_body="no-snapshot")
    assert await es.get_snapshot(store, exchange_id=eid, task_id="t1") is None
    assert (await es.stats(store, "t1"))["mappings"] == 0
    # Re-enabling + backfill captures it later.
    store.settings = _settings()
    bf = await es.backfill(store, "t1")
    assert bf["ok"] is True and bf["captured"] == 1
    assert await es.get_snapshot(store, exchange_id=eid, task_id="t1") is not None
    # Idempotent backfill.
    bf2 = await es.backfill(store, "t1")
    assert bf2["captured"] == 0 and bf2["candidates"] == 0
