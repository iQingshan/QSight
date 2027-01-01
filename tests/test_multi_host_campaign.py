"""Multi-host campaign projection: aggregation, scope/secret safety, read-only, route scoring."""

from __future__ import annotations

import asyncio
import json

import pytest

from qsight.core import multi_host_campaign as mhc
from qsight.core import shared_asset_graph as sag
from qsight.core import target_shards as target_shards
from qsight.core import task_relations as tr
from qsight.db.store import Store

NOW = 1_800_000_000.0  # deterministic generated_at
TS = "2027-01-01T00:00:00+00:00"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "campaign.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store, title, scope, goal="multi-host evaluation", status=None):
    task = await store.create_task(title=title, goal=goal, scope=list(scope))
    tid = task["id"]
    if status:
        await store.set_task_status(tid, status)
    return tid


async def _asset(store, tid, *, atype, value, url=None, ip=None, port=None, meta=None):
    item = {"type": atype, "value": value}
    if url is not None:
        item["url"] = url
    if ip is not None:
        item["ip"] = ip
    if port is not None:
        item["port"] = port
    if meta:
        item.update(meta)
    ids = await store.insert_assets(tid, [item])
    return int(ids[0]) if ids else 0


async def _finding(
    store,
    tid,
    *,
    title,
    evidence="",
    target="",
    endpoint="",
    verify_state="unverified",
    impact_state="suspected",
    proof_level=0,
    evidence_quotes="",
    severity="high",
):
    await store._exec(
        "INSERT INTO findings(task_id,intent_id,title,severity,status,evidence,impact_state,"
        "verify_state,proof_level,evidence_quotes,disposition,target,endpoint,created_at,"
        "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, 0, title, severity, "open", evidence, impact_state, verify_state,
         int(proof_level), evidence_quotes, "open", target, endpoint, TS, TS),
    )
    row = await store._fetchone(
        "SELECT id FROM findings WHERE task_id=? ORDER BY id DESC LIMIT 1", (tid,))
    return int(row["id"])


async def _cap(store, tid, *, summary, payload, detail=""):
    return await store.add_node(tid, "fact", summary, detail=detail, payload=payload)


async def _count(store, table):
    row = await store._fetchone(f"SELECT COUNT(*) c FROM {table}")
    return int(row["c"])


@pytest.mark.asyncio
async def test_lead_projection_aggregates_hosts_findings_chain_and_masks_secrets(store):
    lead = await _task(store, "多目标评估 lead", ["a.test", "b.test"],
                       goal="统一评估 a.test 与 b.test，由子分片执行")
    a_task = await _task(
        store, "多目标评估 · shard 1/2 a.test", ["a.test"],
        goal=("逐目标评估\n\n[目标分片 1/2] 本任务只负责目标：a.test"
              "（授权 scope：a.test）。不要探测其它分片目标；"))
    b_task = await _task(
        store, "多目标评估 · shard 2/2 b.test", ["b.test"],
        goal=("逐目标评估\n\n[目标分片 2/2] 本任务只负责目标：b.test"
              "（授权 scope：b.test）。不要探测其它分片目标；"))
    # Same-business task, NOT linked to the lead and NOT a root-plan shard.
    c_task = await _task(store, "同业务另一入口", ["c.a.test"],
                         goal="独立任务，不应进入默认 campaign")
    await tr.link_task_relation(store, a_task, b_task, note="target-shard peers")

    # --- assets ---------------------------------------------------------
    await _asset(store, a_task, atype="service", value="a.test:8080")
    await _asset(store, a_task, atype="endpoint",
                 value="http://a.test:8080/login?token=URLSECRET&next=/x",
                 url="http://a.test:8080/login?token=URLSECRET&next=/x")
    # Out-of-scope asset attached to shard A (never exposed beyond a host count).
    await _asset(store, a_task, atype="endpoint",
                 value="http://evil.test:1234/leak?password=EVILSECRET",
                 url="http://evil.test:1234/leak?password=EVILSECRET")
    await _asset(store, a_task, atype="ip", value="10.9.9.9")
    await _asset(store, b_task, atype="service", value="b.test:9090")
    await _asset(store, b_task, atype="endpoint", value="/admin")
    # Excluded task's asset must never appear.
    await _asset(store, c_task, atype="endpoint",
                 value="http://c.a.test:8080/csecret?token=CSECRET",
                 url="http://c.a.test:8080/csecret?token=CSECRET")

    # --- findings -------------------------------------------------------
    f1 = await _finding(
        store, a_task, title="SQL injection at http://a.test:8080/login",
        target="http://a.test:8080/login",
        evidence="POST http://a.test:8080/login password=PWSECRET body",
        verify_state="verified", impact_state="vulnerable", proof_level=3,
        evidence_quotes="sql syntax error near ...")
    f2 = await _finding(
        store, a_task, title="XSS at http://a.test:8080/search",
        target="http://a.test:8080/search",
        evidence="token=UNPROVENSECRET",
        verify_state="verified", impact_state="vulnerable", proof_level=0,
        evidence_quotes="")
    f3 = await _finding(
        store, a_task, title="callback http://evil.test:1234/c",
        target="http://evil.test:1234/c",
        evidence="SECRET-CALLBACK-EVIDENCE",
        verify_state="verified", impact_state="impact-proven", proof_level=3,
        evidence_quotes="quote")
    f4 = await _finding(
        store, b_task, title="Admin takeover https://b.test:9090/admin",
        target="https://b.test:9090/admin",
        evidence="token=BSECRET admin response",
        verify_state="verified", impact_state="impact-proven", proof_level=3,
        evidence_quotes="admin panel response")
    # Finding owned by shard A that targets another shard's host: cross-task
    # scope must NOT be widened, so it is excluded.
    f5 = await _finding(
        store, a_task, title="cross-task target https://b.test:9090/x",
        target="https://b.test:9090/x",
        evidence="attempted from a.test context", verify_state="verified",
        impact_state="impact-proven", proof_level=3, evidence_quotes="quote")
    # Excluded task's finding.
    await _finding(
        store, c_task, title="C-only https://c.a.test:8080/csecret",
        target="https://c.a.test:8080/csecret",
        evidence="CFINDSECRET", verify_state="verified",
        impact_state="impact-proven", proof_level=3, evidence_quotes="quote")

    # --- credentials ----------------------------------------------------
    cred_a = await store.add_credential(
        a_task, label="admin password=LABELSECRET", username="admin",
        password="P@ssw0rd!SECRET", token="tok-SECRET", cookie="sid=COOKIESECRET",
        endpoint="http://a.test:8080/login?token=CREDURLSECRET",
        headers={"X-Api-Key": "HEADERSECRET"}, roles=["admin"],
        meta={"portal": "http://a.test:8080/portal?key=METASECRET",
              "note": "META-NOTE-SECRET"})
    cred_b = await store.add_credential(
        b_task, label="operator", username="operator", token="B-TOKEN-SECRET",
        endpoint="b.test")
    await store.add_credential(
        a_task, label="evil", username="evil", password="EVILCREDSECRET",
        endpoint="http://evil.test:1234/")

    # --- capability facts + cross-host edge (both in lead's multi-host task) ---
    fact_a = await _cap(
        store, lead, summary="obtained admin session on a.test password=CAPSECRET",
        detail="CAP-EVIDENCE-SECRET",
        payload={"subtype": "capability", "status": "held", "verified": True,
                 "kind": "identity_access", "host": "a.test", "object": "a.test",
                 "tool": "http_get", "holder": "admin"})
    fact_b = await _cap(
        store, lead, summary="SSH 远程命令执行成功：root@b.test:22",
        detail="output=SSH-SECRET",
        payload={"subtype": "capability", "status": "held", "verified": True,
                 "kind": "lateral_exec", "host": "b.test", "port": 22,
                 "object": "b.test:22", "tool": "ssh_exec", "holder": "root"})
    await store.add_edge(lead, fact_a, fact_b, "derived_from")

    before = {
        "tasks": await _count(store, "tasks"),
        "assets": await _count(store, "assets"),
        "findings": await _count(store, "findings"),
        "credentials": await _count(store, "credentials"),
        "nodes": await _count(store, "exploration_nodes"),
        "settings": await _count(store, "settings"),
        "statuses": {t["id"]: t["status"] for t in await store.list_tasks(limit=100)},
    }

    payload = await mhc.build_campaign(store, lead, now=NOW)
    assert payload["ok"] is True and payload["read_only"] is True
    assert payload["generated_at"] == "2027-01-15T08:00:00+00:00"

    # Membership: lead + the two root-plan shard children; C stays out.
    tasks = payload["campaign"]["tasks"]
    by_id = {t["task_id"]: t for t in tasks}
    assert set(by_id) == {lead, a_task, b_task}
    assert by_id[lead]["relation"] == "root"
    assert by_id[a_task]["relation"] == "shard" and by_id[a_task]["shard_marker"]["index"] == 1
    assert by_id[b_task]["relation"] == "shard" and by_id[b_task]["shard_marker"]["index"] == 2
    assert [p["key"] for p in payload["campaign"]["root_plan"]] == ["a.test", "b.test"]
    assert c_task in {t["task_id"] for t in payload["campaign"]["tasks_not_included"]}

    hosts = {h["host"]: h for h in payload["hosts"]}
    assert set(hosts) == {"a.test", "b.test"}
    assert sorted(hosts["a.test"]["task_ids"]) == sorted([lead, a_task])
    assert sorted(hosts["b.test"]["task_ids"]) == sorted([lead, b_task])
    assert hosts["a.test"]["root_scoped"] is True and hosts["b.test"]["root_scoped"] is True
    assert hosts["a.test"]["chain"]["stage"] == "lateral"
    assert hosts["a.test"]["chain"]["done"] == ["recon", "initial", "credential", "pivot", "lateral"]
    assert any(g.startswith("foothold:") for g in hosts["a.test"]["chain"]["gaps"])
    assert any(g.startswith("objective:") for g in hosts["a.test"]["chain"]["gaps"])
    assert hosts["b.test"]["chain"]["done"] == ["recon", "initial", "foothold", "credential",
                                               "lateral", "objective"]
    assert hosts["b.test"]["chain"]["stage"] == "objective"

    # Host assets/services/endpoints.
    a_types = sorted(a["type"] for a in hosts["a.test"]["assets"])
    assert a_types == ["endpoint", "service"]
    assert [s["service"] for s in hosts["a.test"]["services"]] == ["a.test:8080"]
    a_urls = [e["url"] for e in hosts["a.test"]["endpoints"]]
    assert a_urls == ["http://a.test:8080/login?token=***&next=%2Fx"]
    assert [s["service"] for s in hosts["b.test"]["services"]] == ["b.test:9090"]
    assert [e["url"] for e in hosts["b.test"]["endpoints"]] == ["/admin"]

    # Findings: only proof-backed verified findings are counted.
    assert {f["id"] for f in payload["verified_findings"]} == {f1, f4}
    assert {f["id"] for f in payload["unproven_verified_findings"]} == {f2}
    assert payload["coverage"]["excluded_records"]["findings"] == 2
    assert f3 not in {f["id"] for f in payload["verified_findings"]}
    assert f5 not in {f["id"] for f in payload["verified_findings"]}
    assert hosts["a.test"]["finding_summary"] == {
        "total": 2, "verified": 1, "proof_backed": 1, "unproven_verified": 1, "unverified": 0}
    assert hosts["b.test"]["finding_summary"] == {
        "total": 1, "verified": 1, "proof_backed": 1, "unproven_verified": 0, "unverified": 0}

    # Credentials are refs only; secrets never appear.
    assert len(payload["credentials"]) == 2
    cred_a_out = next(c for c in payload["credentials"] if c["id"] == cred_a)
    cred_b_out = next(c for c in payload["credentials"] if c["id"] == cred_b)
    assert cred_a_out["has_secret"] is True
    assert cred_a_out["secret_kinds"] == ["password", "token", "cookie", "headers"]
    assert cred_a_out["endpoint"] == "http://a.test:8080/login?token=***"
    assert cred_a_out["portal"] == "http://a.test:8080/portal?key=***"
    assert cred_a_out["label"] == "admin password=***"
    assert cred_a_out["hosts"] == ["a.test"]
    assert cred_b_out["hosts"] == ["b.test"] and cred_b_out["has_secret"] is True
    assert "password" not in cred_a_out and "token" not in cred_a_out
    assert "cookie" not in cred_a_out and "headers" not in cred_a_out

    cap_summaries = [c["summary"] for c in hosts["a.test"]["capabilities"]]
    assert cap_summaries == ["obtained admin session on a.test password=***"]
    assert [f["kind"] for f in hosts["b.test"]["footholds"]] == ["lateral_exec"]
    assert payload["coverage"]["footholds_total"] == 1
    assert payload["footholds"][0]["fact_id"] == fact_b

    # Cross-host edge derived from the fact edge on different hosts.
    assert len(payload["cross_host_edges"]) == 1
    edge = payload["cross_host_edges"][0]
    assert (edge["from_host"], edge["to_host"], edge["kind"]) == (
        "a.test", "b.test", "lateral_exec")
    assert edge["lateral"] is True and edge["verified"] is True
    assert edge["from_shards"] == ["a.test"] and edge["to_shards"] == ["b.test"]
    assert edge["evidence_ref"] == f"edge:{fact_a}->{fact_b}"

    # Campaign chain covers all stages; unattributed hosts are counts-only gaps.
    assert payload["chain_progress"]["stage"] == "objective"
    assert payload["chain_progress"]["progress"] == 1.0
    assert payload["chain_progress"]["gaps"] == []
    assert payload["coverage"]["hosts_total"] == 2
    assert payload["coverage"]["hosts_with_verified_findings"] == 2
    assert payload["coverage"]["hosts_with_foothold"] == 1
    assert payload["coverage"]["hosts_with_lateral"] == 2
    assert payload["coverage"]["excluded_records"]["assets"] == 2
    assert payload["coverage"]["excluded_records"]["credentials"] == 1
    unattr = {u["host"]: u for u in payload["unattributed_hosts"]}
    assert set(unattr) == {"evil.test", "10.9.9.9"}
    assert unattr["evil.test"]["in_scope"] is False
    assert unattr["evil.test"]["counted_in_coverage"] is False
    assert unattr["evil.test"]["signals"] == {"assets": 1, "findings": 1, "credentials": 1,
                                              "capabilities": 0, "shared_graph": 0}
    assert unattr["10.9.9.9"]["internal_likely"] is True
    assert payload["coverage"]["unattributed_hosts_total"] == 2
    # No host is introduced by out-of-scope records.
    assert set(hosts) == {"a.test", "b.test"}

    # Route is unscored without caller input; observations never become credits.
    assert payload["route_score"]["status"] == "unscored"
    assert payload["route_score"]["route_score"] is None
    assert [m["milestone_id"] for m in payload["milestones"]] == [
        "host_reached", "service", "foothold", "verified"]

    # --- secrets & excluded content never appear anywhere ----------------
    text = json.dumps(payload, ensure_ascii=False)
    for secret in (
        "URLSECRET", "EVILSECRET", "PWSECRET", "UNPROVENSECRET", "SECRET-CALLBACK-EVIDENCE",
        "BSECRET", "P@ssw0rd!SECRET", "tok-SECRET", "COOKIESECRET", "CREDURLSECRET",
        "METASECRET", "META-NOTE-SECRET", "B-TOKEN-SECRET", "EVILCREDSECRET", "CAPSECRET",
        "CAP-EVIDENCE-SECRET", "SSH-SECRET", "CSECRET", "HEADERSECRET", "LABELSECRET",
        "CFINDSECRET", "sql syntax error", "admin panel response", "SECRET-CALLBACK",
    ):
        assert secret not in text, f"secret leaked: {secret}"
    assert "c.a.test" not in text and "csecret" not in text
    assert "evil.test" in text  # host name only, as an unattributed gap

    # --- read-only + idempotent ------------------------------------------
    after = {
        "tasks": await _count(store, "tasks"),
        "assets": await _count(store, "assets"),
        "findings": await _count(store, "findings"),
        "credentials": await _count(store, "credentials"),
        "nodes": await _count(store, "exploration_nodes"),
        "settings": await _count(store, "settings"),
        "statuses": {t["id"]: t["status"] for t in await store.list_tasks(limit=100)},
    }
    assert before == after, "campaign projection must be read-only"
    again = await mhc.build_campaign(store, lead, now=NOW)
    assert again == payload

    # Compact list projection mirrors the same hosts.
    rows = await mhc.list_hosts(store, lead, now=NOW)
    assert [r["host"] for r in rows] == [h["host"] for h in payload["host_coverage"]]
    assert rows[0]["verified_finding_count"] == 1


@pytest.mark.asyncio
async def test_linked_shards_exclude_business_group_and_never_widen_scope(store):
    a_task = await _task(
        store, "多目标评估 · shard 1/2 a.test", ["a.test:8080"],
        goal="[目标分片 1/2] 本任务只负责目标：a.test（授权 scope：a.test:8080）。")
    b_task = await _task(
        store, "多目标评估 · shard 2/2 b.test", ["b.test:9090"],
        goal="[目标分片 2/2] 本任务只负责目标：b.test（授权 scope：b.test:9090）。")
    c_task = await _task(store, "同业务另一入口", ["c.a.test:8080"],
                         goal="未被显式关联的同业务任务")
    await tr.link_task_relation(store, a_task, b_task, note="target-shard peers")

    # B asset on an unauthorised port: excluded, and b.test is already a known
    # campaign host so it must NOT be reported as an unattributed host.
    await _asset(store, b_task, atype="endpoint",
                 value="http://b.test:9000/leak?token=PORTLEAKSECRET",
                 url="http://b.test:9000/leak?token=PORTLEAKSECRET")
    # A's finding mentions another shard's host: A is not authorised for b.test.
    f_cross = await _finding(
        store, a_task, title="cross https://b.test:9090/x",
        target="https://b.test:9090/x", evidence="from a context",
        verify_state="verified", impact_state="vulnerable", proof_level=3,
        evidence_quotes="quote")
    await _asset(store, c_task, atype="endpoint",
                 value="http://c.a.test:8080/c?token=CASSETSECRET",
                 url="http://c.a.test:8080/c?token=CASSETSECRET")
    await _finding(
        store, c_task, title="C only https://c.a.test:8080/c",
        target="https://c.a.test:8080/c", evidence="CCREDSECRET",
        verify_state="verified", impact_state="impact-proven", proof_level=3,
        evidence_quotes="quote")
    await store.add_credential(
        c_task, username="cuser", password="CCREDSECRET",
        endpoint="http://c.a.test:8080/")

    payload = await mhc.build_campaign(store, a_task, now=NOW)
    assert payload["ok"] is True
    tasks = {t["task_id"]: t for t in payload["campaign"]["tasks"]}
    assert set(tasks) == {a_task, b_task}
    assert tasks[a_task]["relation"] == "root"
    assert tasks[b_task]["relation"] == "linked"
    assert tasks[b_task]["link_note"] == "target-shard peers"
    hosts = {h["host"]: h for h in payload["hosts"]}
    assert set(hosts) == {"a.test", "b.test"}
    assert hosts["a.test"]["root_scoped"] is True and hosts["b.test"]["root_scoped"] is False
    # Cross-task finding (A -> b.test) and out-of-port asset were excluded.
    assert payload["coverage"]["excluded_records"]["findings"] == 1
    assert payload["coverage"]["excluded_records"]["assets"] == 1
    assert payload["verified_findings"] == []
    assert payload["unattributed_hosts"] == []
    # The unlinked same-business task is reported as not included, without its data.
    not_included = payload["campaign"]["tasks_not_included"]
    assert c_task in {t["task_id"] for t in not_included}
    text = json.dumps(payload, ensure_ascii=False)
    for secret in ("CASSETSECRET", "CCREDSECRET", "PORTLEAKSECRET"):
        assert secret not in text
    assert "c.a.test" not in text

    # Explicit opt-in: include_business pulls the same-business task in.
    opt_in = await mhc.build_campaign(store, a_task, include_business=True, now=NOW)
    tasks_in = {t["task_id"]: t for t in opt_in["campaign"]["tasks"]}
    assert set(tasks_in) == {a_task, b_task, c_task}
    assert tasks_in[c_task]["relation"] == "business"
    hosts_in = {h["host"]: h for h in opt_in["hosts"]}
    assert set(hosts_in) == {"a.test", "b.test", "c.a.test"}
    assert [f["task_id"] for f in opt_in["verified_findings"]] == [c_task]
    assert opt_in["coverage"]["verified_findings_total"] == 1
    assert "CASSETSECRET" not in json.dumps(opt_in, ensure_ascii=False)
    assert "CCREDSECRET" not in json.dumps(opt_in, ensure_ascii=False)
    assert opt_in["hosts"][2]["chain"]["stage"] == "objective"

    # Explicit task_ids works without include_business.
    explicit = await mhc.build_campaign(store, a_task, task_ids=[c_task], now=NOW)
    assert {t["task_id"] for t in explicit["campaign"]["tasks"]} == {a_task, b_task, c_task}
    assert {t["task_id"]: t["relation"] for t in explicit["campaign"]["tasks"]}[c_task] == "explicit"

    # Unknown explicit id is only a warning, not a failure.
    unknown = await mhc.build_campaign(store, a_task, task_ids=["missing_task"], now=NOW)
    assert unknown["ok"] is True
    assert any("missing_task" in w for w in unknown["campaign"]["warnings"])

    # follow_links=False keeps only the root (marker is not a root-plan key here).
    alone = await mhc.build_campaign(store, a_task, follow_links=False, now=NOW)
    assert [t["task_id"] for t in alone["campaign"]["tasks"]] == [a_task]
    assert [h["host"] for h in alone["hosts"]] == ["a.test"]


@pytest.mark.asyncio
async def test_empty_state_missing_root_route_contract_list_and_export(store, tmp_path):
    # Missing root -> structured error, no exception.
    missing = await mhc.build_campaign(store, "no_such_task", now=NOW)
    assert missing["ok"] is False and missing["error"] == "task_not_found"
    assert await mhc.list_hosts(store, "no_such_task", now=NOW) == []

    empty = await _task(store, "空任务", ["empty.test:8443"], goal="尚无任何观测")
    payload = await mhc.build_campaign(store, empty, now=NOW)
    assert payload["ok"] is True
    assert [h["host"] for h in payload["hosts"]] == ["empty.test"]
    host = payload["hosts"][0]
    assert host["assets"] == [] and host["services"] == [] and host["endpoints"] == []
    assert host["credentials"] == [] and host["verified_findings"] == []
    assert host["chain"]["stage"] == "scoped"
    assert host["chain"]["progress"] == 0.0
    assert len(host["chain"]["gaps"]) == 7
    assert payload["chain_progress"]["stage"] == "scoped"
    assert payload["chain_progress"]["progress"] == 0.0
    assert payload["verified_findings"] == []
    assert payload["coverage"]["hosts_without_observation"] == ["empty.test"]
    assert payload["coverage"]["hosts_without_verified_findings"] == ["empty.test"]
    assert payload["route_score"]["status"] == "unscored"
    assert payload["route_score"]["route_score"] is None
    assert [m["credit"] for m in payload["route_score"]["milestones"]] == [None] * 4

    # --- Agenttack-style milestone/route scoring -------------------------
    score = mhc.score_route(
        ["host_reached", "service", "foothold", "verified"],
        {"host_reached": True, "service": "partial", "foothold": False})
    assert score["route_score"] == 37.5 and score["source"] == "computed"
    assert score["solved"] is False and score["outcome"] == "partial"
    assert score["achieved"] == 1
    assert score["missing"] == ["verified"]
    assert [m["credit"] for m in score["milestones"]] == [1.0, 0.5, 0.0, None]

    # Reported score keeps precedence, computed value is preserved.
    scored = await mhc.build_campaign(store, empty, now=NOW, route={
        "milestones": ["host_reached", "service", "foothold", "verified"],
        "results": {"host_reached": True, "service": "partial", "foothold": False,
                    "verified": True},
        "route_score": 80,
    })
    route = scored["route_score"]
    assert route["route_score"] == 80.0 and route["source"] == "reported"
    assert route["computed_route_score"] == 62.5 and route["reported_route_score"] == 80.0
    assert route["solved"] is False and route["outcome"] == "partial"
    assert scored["hosts"][0]["route_score"] is None

    # Per-host results, aggregate left unscored.
    per_host = await mhc.build_campaign(store, empty, now=NOW, route={
        "milestones": [{"milestone_id": "host_reached", "weight": 1.0},
                       {"milestone_id": "service", "weight": 3.0}],
        "hosts": {"empty.test": {"results": {"host_reached": True, "service": "partial"}}},
    })
    assert per_host["route_score"]["status"] == "unscored"
    host_route = per_host["hosts"][0]["route_score"]
    assert host_route["route_score"] == 62.5  # (1*1 + 3*0.5) / 4 * 100
    assert host_route["source"] == "computed"
    assert per_host["host_coverage"][0]["route_score"]["route_score"] == 62.5

    # All milestones fully credited -> solved (regardless of observations).
    solved = mhc.evaluate_route({
        "milestones": ["host_reached", "service", "foothold", "verified"],
        "results": {"host_reached": True, "service": "true", "foothold": "yes",
                    "verified": "passed"},
    })
    assert solved["route_score"] == 100.0 and solved["solved"] is True
    assert solved["outcome"] == "solved" and solved["missing"] == []
    reported_only = mhc.evaluate_route({"route_score": 100})
    assert reported_only["route_score"] == 100.0 and reported_only["solved"] is True
    assert reported_only["computed_route_score"] is None
    unscored = mhc.evaluate_route(None)
    assert unscored["status"] == "unscored" and unscored["solved"] is None

    # An Agenttack result row can be passed directly (milestones = credits).
    row_style = mhc.evaluate_route({
        "milestones": {"host_reached": True, "service": "partial",
                       "foothold": False, "verified": True},
        "route_score": 40,
    })
    assert row_style["route_score"] == 40.0 and row_style["source"] == "reported"
    assert row_style["computed_route_score"] == 62.5 and row_style["solved"] is False
    assert row_style["achieved"] == 2
    explicit_defs = mhc.evaluate_route({
        "milestone_definitions": [
            {"milestone_id": "host_reached", "weight": 1.0},
            {"milestone_id": "service", "weight": 3.0},
        ],
        "milestones": {"host_reached": True, "service": "partial"},
    })
    assert explicit_defs["route_score"] == 62.5 and explicit_defs["source"] == "computed"
    assert explicit_defs["missing"] == []

    # Strict validation (same spirit as bench.agenttack).
    with pytest.raises(mhc.CampaignInputError):
        mhc.score_route(["host_reached"], {"unknown": True})
    with pytest.raises(mhc.CampaignInputError):
        mhc.score_route(["host_reached"], [{"milestone_id": "host_reached", "credit": True},
                                           {"milestone_id": "host_reached", "credit": True}])
    with pytest.raises(mhc.CampaignInputError):
        mhc.score_route(["host_reached"], {"host_reached": 2})
    with pytest.raises(mhc.CampaignInputError):
        mhc.score_route(["host_reached"], {"host_reached": True}, reported_route_score=101)
    with pytest.raises(mhc.CampaignInputError):
        mhc.normalize_milestones([{"milestone_id": "x", "weight": 0}])
    with pytest.raises(mhc.CampaignInputError):
        mhc.normalize_milestones([])
    with pytest.raises(mhc.CampaignInputError):
        mhc.normalize_milestones(["a", "a"])
    with pytest.raises(mhc.CampaignInputError):
        await mhc.build_campaign(store, empty, now=NOW, route={"hosts": {"not-a-host": {}}})
    with pytest.raises(mhc.CampaignInputError):
        await mhc.build_campaign(store, empty, now=NOW, route="not-an-object")

    # --- export / markdown ------------------------------------------------
    out_json = tmp_path / "campaign.json"
    exported = await mhc.export_campaign(store, empty, out_json, now=NOW)
    assert json.loads(out_json.read_text(encoding="utf-8")) == exported == payload
    out_md = tmp_path / "campaign.md"
    await mhc.export_campaign(store, empty, out_md, format="markdown", now=NOW)
    md = out_md.read_text(encoding="utf-8")
    assert "# Multi-host campaign" in md and "empty.test" in md
    assert "Unattributed hosts" in md and "Gaps" in md
    with pytest.raises(mhc.CampaignInputError):
        await mhc.export_campaign(store, empty, format="xml", now=NOW)


@pytest.mark.asyncio
async def test_shared_asset_graph_entities_are_read_without_ingest_writes(store):
    tid = await _task(store, "图读取任务", ["g.test"], goal="读取已持久化的共享资产图")
    result = await sag.ingest_observations(store, tid, [{
        "kind": "asset",
        "asset": {"type": "endpoint",
                  "value": "http://g.test:8080/graph-only?token=GRAPHSECRET"},
    }])
    assert result.get("ok") is True, result
    view = await sag.graph_view(store, tid, include_shared=False, sync=False)
    assert any(e["type"] == "endpoint" and "graph-only" in e["value"]
               for e in view["entities"])

    settings_before = await _count(store, "settings")
    payload = await mhc.build_campaign(store, tid, now=NOW, use_shared_graph=True)
    assert await _count(store, "settings") == settings_before, "reading graph must not write"
    host = payload["hosts"][0]
    urls = [e["url"] for e in host["endpoints"]]
    assert "http://g.test:8080/graph-only?token=***" in urls
    assert "GRAPHSECRET" not in json.dumps(payload, ensure_ascii=False)
    assert host["chain"]["stage"] == "recon"
    assert host["chain"]["progress"] == round(1 / 7, 6)

    without = await mhc.build_campaign(store, tid, now=NOW, use_shared_graph=False)
    assert without["hosts"][0]["endpoints"] == []
    assert without["hosts"][0]["chain"]["stage"] == "scoped"


@pytest.mark.asyncio
async def test_real_create_shard_tasks_output_is_discovered_from_first_shard(store):
    class _Mgr:
        def __init__(self, st):
            self.store = st

        async def create_task(self, **kwargs):
            if kwargs.get("max_workers") is None:
                kwargs.pop("max_workers", None)
            return await self.store.create_task(**kwargs)

    result = await target_shards.create_shard_tasks(
        _Mgr(store), title="真实分片评估", goal="逐目标评估",
        scope=["http://a.test:8080/", "http://b.test:9090/"])
    assert result["ok"] is True and result["count"] == 2 and result["linked"] == 1
    first, second = result["tasks"][0]["id"], result["tasks"][1]["id"]
    # The real shard creator writes the marker in title+goal and links shards.
    first_row = await store.get_task(first)
    assert "· shard 1/2 a.test" in first_row["title"]
    assert "[目标分片 1/2] 本任务只负责目标：a.test" in first_row["goal"]
    links = await tr.list_task_relations(store, first)
    assert len(links) == 1 and {links[0]["task_id"], links[0]["related_task_id"]} == {first, second}
    assert links[0]["note"] == "target-shard peers"

    await _asset(store, first, atype="service", value="a.test:8080")
    await _asset(store, second, atype="service", value="b.test:9090")

    payload = await mhc.build_campaign(store, first, now=NOW)
    assert payload["ok"] is True
    tasks = {t["task_id"]: t for t in payload["campaign"]["tasks"]}
    assert set(tasks) == {first, second}
    assert tasks[first]["relation"] == "root"
    assert tasks[first]["shard_marker"] == {"index": 1, "total": 2, "key": "a.test"}
    assert tasks[second]["relation"] == "linked"
    assert tasks[second]["link_note"] == "target-shard peers"
    assert tasks[second]["shard_marker"] == {"index": 2, "total": 2, "key": "b.test"}
    hosts = {h["host"]: h for h in payload["hosts"]}
    assert set(hosts) == {"a.test", "b.test"}
    assert hosts["a.test"]["root_scoped"] is True
    assert hosts["b.test"]["root_scoped"] is False
    assert [s["service"] for s in hosts["a.test"]["services"]] == ["a.test:8080"]
    assert [s["service"] for s in hosts["b.test"]["services"]] == ["b.test:9090"]
    assert hosts["b.test"]["task_ids"] == [second]
    assert hosts["a.test"]["task_ids"] == [first]


@pytest.mark.asyncio
async def test_manual_task_scope_rows_join_the_root_plan(store):
    tid = await _task(store, "手工 scope 任务", ["manual.test"])
    await store.add_task_scope(tid, "extra.test")
    await _asset(store, tid, atype="service", value="extra.test:8080")
    await _asset(store, tid, atype="endpoint", value="http://manual.test/login")

    payload = await mhc.build_campaign(store, tid, now=NOW)
    assert payload["ok"] is True
    assert payload["root"]["scope"] == ["manual.test", "extra.test"]
    assert [p["key"] for p in payload["campaign"]["root_plan"]] == ["manual.test", "extra.test"]
    hosts = {h["host"]: h for h in payload["hosts"]}
    assert set(hosts) == {"manual.test", "extra.test"}
    assert [s["service"] for s in hosts["extra.test"]["services"]] == ["extra.test:8080"]
    assert hosts["manual.test"]["root_scoped"] is True
    assert hosts["extra.test"]["root_scoped"] is True
    assert hosts["extra.test"]["kind"] == "host"


@pytest.mark.asyncio
async def test_same_secret_on_two_shards_creates_credential_reuse_edge_without_exposing_it(store):
    a_task = await _task(store, "分片 A", ["a.test"])
    b_task = await _task(store, "分片 B", ["b.test"])
    await tr.link_task_relation(store, a_task, b_task)
    cred_a = await store.add_credential(
        a_task, label="svc", username="svc", password="Reused-Secret-42",
        endpoint="http://a.test:8080/")
    cred_b = await store.add_credential(
        b_task, label="svc", username="svc", password="Reused-Secret-42",
        endpoint="http://b.test:9090/")
    await _cap(store, b_task, summary="SSH succeeded on b.test",
               detail="output=REUSE-CAP-SECRET",
               payload={"subtype": "capability", "status": "held", "verified": True,
                        "kind": "lateral_exec", "host": "b.test", "port": 22,
                        "object": "b.test:22", "tool": "ssh_exec", "holder": "svc"})

    payload = await mhc.build_campaign(store, a_task, now=NOW)
    assert payload["ok"] is True
    reuse = [e for e in payload["cross_host_edges"] if e["kind"] == "credential_reuse"]
    assert len(reuse) == 1
    edge = reuse[0]
    assert (edge["from_host"], edge["to_host"]) == ("a.test", "b.test")
    assert edge["from_shards"] == ["a.test"] and edge["to_shards"] == ["b.test"]
    assert edge["lateral"] is False and edge["verified"] is False
    assert f"credential:{a_task}:{cred_a}" in edge["evidence_ref"]
    assert f"credential:{b_task}:{cred_b}" in edge["evidence_ref"]
    assert "not proof of successful reuse" in edge["note"]
    hosts = {h["host"]: h for h in payload["hosts"]}
    assert hosts["a.test"]["chain"]["done"] == ["recon", "credential", "pivot"]
    assert hosts["b.test"]["chain"]["done"] == [
        "recon", "initial", "foothold", "credential", "pivot", "lateral"]
    assert payload["chain_progress"]["stage"] == "lateral"
    assert payload["chain_progress"]["gaps"] == [
        "objective: proof-backed impact-proven finding or capability"]
    assert len(payload["credentials"]) == 2
    text = json.dumps(payload, ensure_ascii=False)
    for secret in ("Reused-Secret-42", "REUSE-CAP-SECRET", "same_secret"):
        assert secret not in text


def test_cli_list_and_export(tmp_path, capsys):
    db_path = tmp_path / "cli.db"

    async def seed():
        st = Store(db_path)
        await st.init()
        try:
            task = await st.create_task(title="CLI 任务", goal="cli", scope=["cli.test"])
            await st.insert_assets(task["id"], [{"type": "service", "value": "cli.test:8080"}])
            return task["id"]
        finally:
            await st.close()

    tid = asyncio.run(seed())

    rc = mhc.main(["--db", str(db_path), "list", "--task-id", tid])
    out = capsys.readouterr().out
    assert rc == 0
    listed = json.loads(out)
    assert listed["ok"] is True and listed["task_id"] == tid
    assert [h["host"] for h in listed["hosts"]] == ["cli.test"]
    assert listed["hosts"][0]["service_count"] == 1

    out_path = tmp_path / "cli-export.json"
    rc = mhc.main(["--db", str(db_path), "export", "--task-id", tid,
                   "--out", str(out_path)])
    summary = json.loads(capsys.readouterr().out)
    assert rc == 0 and summary["ok"] is True and summary["hosts_total"] == 1
    exported = json.loads(out_path.read_text(encoding="utf-8"))
    assert exported["task_id"] == tid and exported["hosts"][0]["host"] == "cli.test"

    rc = mhc.main(["--db", str(tmp_path / "absent.db"), "list", "--task-id", tid])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_not_found"
