"""Unified run artifact: export, public redaction, offline verify, CLI/list."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from qsight.core import acceptance as acc
from qsight.core import evidence_snapshot as es
from qsight.core import proof_object as po
from qsight.core import run_artifact as ra
from qsight.db.store import Store
from qsight.engine.manager import Manager


def _settings(tmp_path, **kw):
    base = {
        "evidence_snapshot_enabled": True, "evidence_snapshot_required": False,
        "require_proof_cert": False, "strict_goal_evidence": False,
        "run_artifact_auto": False, "data_dir": tmp_path / "data",
        "workspace_dir": tmp_path / "workspace",
    }
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "artifact.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _seed(store, tmp_path):
    settings = _settings(tmp_path)
    store.settings = settings
    task = await store.create_task(
        title="artifact test", goal="confirm findings in scope",
        scope=["http://target.test"], mode="assessment",
        success_criteria="high/medium findings have evidence")
    tid = task["id"]
    eid = await store.add_exchange(
        task_id=tid, method="POST", url="http://target.test/api/login", status=200,
        req_body="user=admin&password=secret123", resp_body="uid=0(root) token=abc123",
        req_headers="Cookie: sid=secretcookie", resp_headers="Set-Cookie: sid=newcookie")
    await store.audit("llm.resolve", {
        "task_id": tid, "source": "agent", "provider": "prov", "model": "planner-m",
        "worker": {"provider": "prov", "model": "worker-m"},
        "strong": {"provider": "prov", "model": "strong-m"},
        "reviewer": {"provider": "prov", "model": "reviewer-m"}})
    await store._exec(
        "INSERT INTO findings(task_id,id,title,severity,status,evidence,impact_state,"
        "created_at,updated_at,verify_state,proof_level,evidence_quotes,traffic_refs,report)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, 1, "RCE via login", "high", "open", "password=findingsecret uid=0(root)",
         "impact-proven", "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00",
         "verified", 3, "uid=0(root)", json.dumps([eid]), "report body"))
    await store.add_activity(tid, 0, 0, "worker", "test activity",
                             "password=activitysecret done", kind="system")
    await store.add_knowledge(title="final report", kind="report", task_id=tid,
                              body="# Final report\n\nuid=0(root); password=reportsecret\n")
    proof = po.build_proof_object(
        claim="RCE via login", scope_asset="http://target.test/api/login",
        minimal_request="POST /api/login user=admin&password=secret123",
        positive_control="admin/admin -> 200 uid=0(root)", negative_control="wrong -> 401",
        oracle="uid=0(root) only with valid credentials", proof_level=3,
        proof_basis="executed-live", evidence_refs=[f"exchange:{eid}", "finding:1"],
        quotes=["uid=0(root)"], verifier="test:independent", task_id=tid, finding_id=1,
        created_at="2026-01-01T00:02:00+00:00",
        extra={"nested": {"api_key": "proofsecret"}})
    await po.store_proof(store, tid, proof, require_verified=True, record_activity=False)
    await acc.record_acceptance(store, tid, reviewer="alice", decision="accepted",
                                notes="report reviewed; password=acceptsecret")
    return tid, eid


async def test_export_manifest_and_offline_verify(store, tmp_path):
    tid, eid = await _seed(store, tmp_path)
    out = tmp_path / "artifacts" / tid
    res = await ra.export_run_artifact(store, tid, out_dir=out, settings=store.settings)
    assert res["ok"] is True and res["public"] is False
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == ra.ARTIFACT_SCHEMA and manifest["kind"] == ra.KIND
    assert manifest["task_id"] == tid
    assert manifest["scope"] == ["http://target.test"]
    assert manifest["task"]["goal"] == "confirm findings in scope"
    assert manifest["harness"]["qsight_version"] and "prompts" in manifest["harness"]
    assert manifest["models"]["resolved"]["planner"]["model"] == "planner-m"
    assert manifest["models"]["resolved"]["worker"]["model"] == "worker-m"
    assert manifest["budget"]["task"]["token_budget"] is not None
    assert manifest["budget"]["settings"]["evidence_snapshot_enabled"] is True
    assert manifest["evidence"]["snapshot_count"] == 1
    assert manifest["evidence"]["snapshot_digests"] == await es.snapshot_digests(store, tid)
    assert manifest["evidence"]["raw_evidence_included"] is True
    assert len(manifest["evidence"]["snapshot_files"]) == 1
    assert manifest["findings"]["count"] == 1 and manifest["proofs"]["count"] == 1
    assert manifest["report"]["exists"] is True
    assert manifest["report"]["source_sha256"] == manifest["report"]["sha256"]
    assert manifest["acceptance"]["summary"]["state"] == "accepted"
    assert manifest["cost"]["tokens"] == 0
    assert "safety_events" in manifest["safety"]
    assert manifest["manifest_digest"]
    for name in ("report.md", "findings.json", "proofs.json", "scorecard.json",
                 "trace.json", "evidence_events.json", "evidence_snapshots.json",
                 "acceptance.json", "manifest.sha256"):
        assert (out / name).is_file(), name
    assert (out / "evidence" / "snapshots" / f"{manifest['evidence']['snapshot_digests'][0]}.json").is_file()
    # Full artifact still contains raw evidence (audit copy)...
    text = "\n".join(p.read_text(encoding="utf-8") for p in out.rglob("*")
                     if p.is_file() and p.suffix in (".json", ".md", ".sha256"))
    assert "secretcookie" in text and "findingsecret" in text

    v = ra.verify_run_artifact(out)
    assert v["ok"] is True, v
    assert v["proof_chain_ok"] is True and v["evidence_events_ok"] is True
    assert v["evidence_digest_ok"] is True and v["snapshots_checked"] == 1
    assert v["files_checked"] == len(manifest["files"])
    assert (await ra.evidence_digest_for_task(store, tid)) == manifest["evidence"]["digest"]

    # CLI verify/list paths (offline).
    assert ra.main(["verify", str(out), "--format", "json"]) == 0
    items = ra.list_artifacts(out.parent)
    assert len(items) == 1 and items[0]["task_id"] == tid
    assert items[0]["manifest_digest"] == manifest["manifest_digest"]


async def test_public_export_redacts_secrets_and_is_verifiable(store, tmp_path):
    tid, _eid = await _seed(store, tmp_path)
    out = tmp_path / "artifacts"
    full = out / "full"
    await ra.export_run_artifact(store, tid, out_dir=full, settings=store.settings)
    assert (full / "evidence" / "snapshots").is_dir()
    pub = out / "public"
    res = await ra.export_run_artifact(store, tid, out_dir=pub, public=True,
                                       settings=store.settings)
    assert res["public"] is True and res["raw_evidence_included"] is False
    manifest = json.loads((pub / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["public"] is True and manifest["raw_evidence_included"] is False
    assert manifest["evidence"]["snapshot_files"] == []
    assert not (pub / "evidence").exists()
    assert "secretcookie" not in json.dumps(manifest)
    text = "\n".join(p.read_text(encoding="utf-8") for p in pub.rglob("*")
                     if p.is_file() and p.suffix in (".json", ".md", ".sha256"))
    for secret in ("secret123", "secretcookie", "newcookie", "findingsecret",
                   "activitysecret", "reportsecret", "proofsecret", "acceptsecret"):
        assert secret not in text, secret
    assert "req_headers" not in text and "resp_headers" not in text
    evidence_index = json.loads((pub / "evidence_snapshots.json").read_text(encoding="utf-8"))
    assert evidence_index and "url" not in evidence_index[0]
    assert "req_body" not in evidence_index[0] and "resp_body" not in evidence_index[0]
    # Digest of the original evidence identity is retained for traceability.
    assert manifest["evidence"]["digest"] == res["evidence_digest"]
    assert manifest["evidence"]["snapshot_digests"]
    v = ra.verify_run_artifact(pub)
    assert v["ok"] is True, v
    assert v["public"] is True and v["proof_chain_ok"] is None
    assert any("raw evidence" in w for w in v["warnings"])

    # Re-exporting public into an existing full directory removes stale raw files.
    res2 = await ra.export_run_artifact(store, tid, out_dir=full, public=True,
                                        settings=store.settings)
    assert res2["public"] is True
    assert not (full / "evidence").exists()
    v2 = ra.verify_run_artifact(full)
    assert v2["ok"] is True, v2
    assert "secretcookie" not in "\n".join(
        p.read_text(encoding="utf-8") for p in full.rglob("*") if p.is_file())


async def test_verify_detects_tampering(store, tmp_path):
    tid, _eid = await _seed(store, tmp_path)
    out = tmp_path / "tamper"
    await ra.export_run_artifact(store, tid, out_dir=out, settings=store.settings)
    assert ra.verify_run_artifact(out)["ok"] is True
    # 1) Data file tamper.
    p = out / "findings.json"
    p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
    v = ra.verify_run_artifact(out)
    assert v["ok"] is False and any("file sha256 mismatch: findings.json" in e for e in v["errors"])
    # 2) Manifest tamper.
    out2 = tmp_path / "tamper2"
    await ra.export_run_artifact(store, tid, out_dir=out2, settings=store.settings)
    mp = out2 / "manifest.json"
    m = json.loads(mp.read_text(encoding="utf-8"))
    m["task_id"] = "t_other"
    mp.write_text(json.dumps(m, ensure_ascii=False, indent=2), encoding="utf-8")
    v2 = ra.verify_run_artifact(out2)
    assert v2["ok"] is False and any("manifest digest mismatch" in e for e in v2["errors"])


async def test_artifact_verifies_after_database_is_deleted(tmp_path):
    db_path = tmp_path / "gone.db"
    store = Store(db_path)
    await store.init()
    out = tmp_path / "offline"
    try:
        tid, _eid = await _seed(store, tmp_path)
        res = await ra.export_run_artifact(store, tid, out_dir=out, settings=store.settings)
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        assert res["ok"] is True
    finally:
        await store.close()
    for p in (db_path, db_path.with_name(db_path.name + "-wal"),
              db_path.with_name(db_path.name + "-shm")):
        if p.exists():
            p.unlink()
    assert not db_path.exists()
    v = ra.verify_run_artifact(out)
    assert v["ok"] is True, v
    assert v["task_id"] == manifest["task_id"]
    assert v["manifest_digest"] == manifest["manifest_digest"]


async def test_build_manifest_only_and_public_manifest(store, tmp_path):
    tid, _eid = await _seed(store, tmp_path)
    full = await ra.build_run_manifest(store, tid, public=False, settings=store.settings)
    assert full["schema"] == ra.ARTIFACT_SCHEMA
    assert full["evidence"]["snapshot_digests"] == (
        await es.snapshot_digests(store, tid))
    assert full["report"]["exists"] is True
    pub = await ra.build_run_manifest(store, tid, public=True, settings=store.settings)
    assert pub["public"] is True
    assert "secret" not in json.dumps(pub["task"]).lower()
    assert "secret" not in json.dumps(pub["acceptance"]).lower()
    # default dir helper
    assert ra.default_artifact_dir("t_abc", root=tmp_path).name == "t_abc"


async def test_artifact_without_proofs_still_verifies(tmp_path):
    st = Store(tmp_path / "noproof.db")
    await st.init()
    try:
        st.settings = _settings(tmp_path)
        tid = (await st.create_task(title="no proofs", goal="g",
                                    scope=["http://target.test"]))["id"]
        await st.add_exchange(task_id=tid, method="GET", url="http://target.test/x",
                              status=200, resp_body="ok-body")
        await st.add_knowledge(title="r", body="report body", kind="report", task_id=tid)
        out = tmp_path / "noproof-art"
        res = await ra.export_run_artifact(st, tid, out_dir=out, settings=st.settings)
        assert res["ok"] is True
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["proofs"]["count"] == 0
        assert manifest["evidence"]["proof_chain"]["ok"] is True
        v = ra.verify_run_artifact(out)
        assert v["ok"] is True, v
        assert v["proof_chain_ok"] is True
    finally:
        await st.close()


async def test_manager_delete_exports_run_artifact(tmp_path):
    st = Store(tmp_path / "mgr.db")
    await st.init()
    try:
        tid, _eid = await _seed(st, tmp_path)
        settings = _settings(tmp_path)
        manager = Manager(store=st, settings=settings, bus=SimpleNamespace())
        await manager.delete(tid)
        runs = tmp_path / "data" / "bench" / "runs"
        # Existing compact delete snapshot is still written.
        assert (runs / f"{tid}.json").is_file()
        # New unified artifact is written next to it and verifies offline.
        art = runs / f"{tid}.artifact"
        assert (art / "manifest.json").is_file()
        manifest = json.loads((art / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["task_id"] == tid and manifest["reason"] == "delete"
        assert (art / "evidence" / "snapshots").is_dir()
        v = ra.verify_run_artifact(art)
        assert v["ok"] is True, v
        assert "findingsecret" in (art / "findings.json").read_text(encoding="utf-8")
        snap_text = "\n".join(p.read_text(encoding="utf-8")
                              for p in (art / "evidence" / "snapshots").glob("*.json"))
        assert "secretcookie" in snap_text
        # The task row is gone, but the artifact is self-contained.
        assert (await st._fetchone("SELECT COUNT(*) n FROM tasks WHERE id=?", (tid,)))["n"] == 0
    finally:
        await st.close()


async def test_metadata_only_export_verifies(store, tmp_path):
    tid, _eid = await _seed(store, tmp_path)
    out = tmp_path / "metadata-only"
    res = await ra.export_run_artifact(
        store, tid, out_dir=out, settings=store.settings,
        include_evidence=False, include_events=False)
    assert res["ok"] is True and res["raw_evidence_included"] is False
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["raw_evidence_included"] is False
    assert manifest["evidence"]["events_included"] is False
    assert not (out / "evidence").exists()
    v = ra.verify_run_artifact(out)
    assert v["ok"] is True, v
    assert any("raw evidence was not included" in w for w in v["warnings"])
