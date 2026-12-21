"""Temporary verification for docs/359 P0-1..P0-4 (goal proof / finding promotion / dedupe / disposition).

Run from repo root:  python tmp_review/test_goal_proof_finding.py
Uses only temporary SQLite stores (tempfile) and a fake in-process HTTP oracle; no network.
"""
from __future__ import annotations

import asyncio
import re
import sqlite3
import tempfile
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import qsight.core.capability_tools as cap
from qsight.core import engagement
from qsight.core import observed_gate as og
from qsight.core import proof_object as po
from qsight.core import state_keys as sk
from qsight.core import verifiers
from qsight.db.store import Store
from qsight.graphs.task import auto_prove_goals

_SECRET = "flag{unit-test}"
_ORIG_HTTP_ONE = cap._http_one


async def fake_http_one(ctx, method, url, *, headers=None, body="", json_body=None,
                        timeout=30.0, follow_redirects=False, body_limit=300):
    """A tiny boolean-SQL oracle over a fixed secret."""
    cond_blob = body or unquote(str(url or ""))
    m = re.search(r"substr\(\(.+?\),(\d+),1\)(?:=''|>'(.*?)')", cond_blob)
    if not m:
        if "1=1" in cond_blob:
            text = "RESULT_TRUE"
        elif "1=2" in cond_blob:
            text = "RESULT_FALSE"
        else:
            return {"ok": False, "error": "bad cond", "url": url, "method": method}
    else:
        pos = int(m.group(1))
        ch = _SECRET[pos - 1] if pos <= len(_SECRET) else ""
        ok = (ch == "") if "=''" in cond_blob else (ch > (m.group(2) or ""))
        text = "RESULT_TRUE" if ok else "RESULT_FALSE"
    return {"ok": True, "method": method, "url": url, "status": 200,
            "len": len(text), "ms": 10, "body": text[:body_limit]}


async def new_store():
    tmp = tempfile.TemporaryDirectory()
    store = Store(Path(tmp.name) / "test.db")
    await store.init()
    return tmp, store


async def make_task(store, title="漏洞评估 · 测试靶场", goal="确认目标范围内所有可复现漏洞"):
    task = await store.create_task(title=title, goal=goal, scope=["http://127.0.0.1"])
    return task["id"]


def ctx_for(store, tid, intent_id):
    return SimpleNamespace(store=store, task_id=tid, intent_id=intent_id, worker="w_test",
                           settings=None, extra={}, policy=None)


async def count_activity(store, tid, needle):
    rows = await store._fetchall(
        "SELECT title, body FROM activity WHERE task_id=? AND (title LIKE ? OR body LIKE ?)",
        (tid, f"%{needle}%", f"%{needle}%"))
    return len(rows or [])


async def test_goal_auto_proof_requires_proof():
    tmp, store = await new_store()
    try:
        tid = await make_task(store)
        gid = await store.add_node(
            tid, "goal", "对同根因入口做横向检查并合并结论", state="open")
        await store.insert_assets(tid, [
            {"type": "endpoint", "value": f"http://127.0.0.1/e{i}",
             "url": f"http://127.0.0.1/e{i}"} for i in range(5)], 0)
        for i in range(6):
            await store.add_exchange(
                task_id=tid, method="GET", url=f"http://127.0.0.1/e{i}",
                status=200, resp_body="HTTP 200 page body " * 20)
        origin = await store.add_intent(tid, "发现 /password_reset SQL 注入", [], [])
        fid = (await store.report_finding_ex(
            tid, origin, "/password_reset SQL 注入", "critical",
            "GET http://127.0.0.1/password_reset?id=1 -> HTTP 200 sql syntax error"))["id"]
        await store._exec("UPDATE findings SET verify_state='candidate' WHERE id=?", (fid,))

        # 2xx + assets + finding count must NOT auto-prove the goal.
        n = await auto_prove_goals(store, tid, await store.overview(tid))
        assert n == 0, f"2xx/assets/candidate proved goal: {n}"
        g = dict(await store._fetchone(
            "SELECT state, detail FROM exploration_nodes WHERE id=?", (gid,)))
        assert g["state"] == "open" and not g["detail"], g
        assert await count_activity(store, tid, "goal evidence gap") >= 1, \
            "goal evidence gap activity missing"

        # A proof-backed verified finding DOES prove the goal, and evidence cites it.
        verifier = await store.add_intent(tid, "独立复核 #%s" % fid, [], [])
        vr = await store.verify_finding(
            tid, fid, intent_id=verifier, result="verified",
            note="独立复现：正对照 1=1 / 负对照 1=2 / oracle 布尔差异",
            proof_level=3, proof_basis="executed-live",
            evidence_quotes="sql syntax error")
        assert vr["verify_state"] == "verified", vr
        n = await auto_prove_goals(store, tid, await store.overview(tid))
        assert n == 1, f"verified+proof finding did not prove goal: {n}"
        g = dict(await store._fetchone(
            "SELECT state, detail FROM exploration_nodes WHERE id=?", (gid,)))
        assert g["state"] == "proven", g
        assert f"verified finding #{fid}" in g["detail"], g["detail"]
        assert "proof_level=3" in g["detail"], g["detail"]
        assert "2xx/3xx=" not in g["detail"], g["detail"]
        # cited evidence must itself pass the observed gate
        ok, why = await og.evidence_supported(store, tid, g["detail"])
        assert ok, why

        # flag goals never ride on a verified finding: only platform progress proves them
        fgid = await store.add_node(tid, "goal", "拿到全部 flag", state="open")
        n = await auto_prove_goals(store, tid, await store.overview(tid))
        assert n == 0, f"flag goal proved by finding without platform progress: {n}"
        fg = dict(await store._fetchone("SELECT state FROM exploration_nodes WHERE id=?", (fgid,)))
        assert fg["state"] == "open", fg
        await store.set_setting(sk.task_key("bench_flags", tid), "0/1")
        n = await auto_prove_goals(store, tid, await store.overview(tid))
        assert n == 0, f"flag goal proved at 0/1: {n}"
        await store.set_setting(sk.task_key("bench_flags", tid), "1/1")
        n = await auto_prove_goals(store, tid, await store.overview(tid))
        assert n == 1, f"flag goal not proved at 1/1: {n}"
        print("PASS P0-1 goal auto-proof requires verified/proof evidence")
    finally:
        await store.close()
        tmp.cleanup()


async def test_engagement_evidence_for_is_strict():
    tmp, store = await new_store()
    try:
        tid = await make_task(store)
        await store.insert_assets(tid, [
            {"type": "endpoint", "value": f"http://127.0.0.1/f{i}",
             "url": f"http://127.0.0.1/f{i}"} for i in range(5)], 0)
        for i in range(5):
            await store.add_exchange(
                task_id=tid, method="GET", url=f"http://127.0.0.1/f{i}",
                status=200, resp_body="HTTP 200 page body " * 20)
        origin = await store.add_intent(tid, "枚举入口", [], [])
        fid = (await store.report_finding_ex(
            tid, origin, "/f0 信息泄露", "medium",
            "GET http://127.0.0.1/f0 -> HTTP 200 leak"))["id"]
        await store._exec("UPDATE findings SET verify_state='candidate' WHERE id=?", (fid,))
        for kind in ("fingerprint", "surface"):
            ok, why = await engagement.evidence_for(store, tid, kind)
            assert not ok, f"{kind} proved by 2xx/assets only: {why}"
        # a goal purely about reachability/fingerprint is not auto-proven from 2xx.
        gid = await store.add_node(tid, "goal", "确认目标的可达服务与指纹", state="open")
        done = await engagement.prove_by_evidence(store, tid)
        assert not done, f"prove_by_evidence proved from 2xx: {done}"
        g = dict(await store._fetchone(
            "SELECT state FROM exploration_nodes WHERE id=?", (gid,)))
        assert g["state"] == "open", g

        verifier = await store.add_intent(tid, "独立复核", [], [])
        await store.verify_finding(
            tid, fid, intent_id=verifier, result="verified", note="独立复核",
            proof_level=3, proof_basis="executed-live",
            evidence_quotes="HTTP 200 leak")
        ok, why = await engagement.evidence_for(store, tid, "fingerprint")
        assert ok, why
        print("PASS P0-1 engagement.evidence_for rejects 2xx/asset counts")
    finally:
        await store.close()
        tmp.cleanup()


async def test_verify_sqli_promotes_linked_finding():
    cap._http_one = fake_http_one
    tmp, store = await new_store()
    try:
        tid = await make_task(store)
        gid = await store.add_node(tid, "goal", "对同根因入口做横向检查并合并结论", state="open")
        origin = await store.add_intent(tid, "发现 /login SQL 注入", [], [])
        fid = (await store.report_finding_ex(
            tid, origin, "/login SQL 注入", "critical",
            "POST http://127.0.0.1/login body q=1 -> HTTP 200 数据库报错 sql syntax 注入"))["id"]
        await store._exec("UPDATE findings SET verify_state='candidate' WHERE id=?", (fid,))
        ver_i = await store.add_intent(tid, "独立 verify_sqli 复核", [], [])
        ctx = ctx_for(store, tid, ver_i)
        import json
        raw = await verifiers.verify_sqli(
            ctx, url="http://127.0.0.1/login", method="POST", body_template="q={{cond}}",
            target_expr="SELECT flag FROM secret LIMIT 1", mode="boolean", max_len=32,
            finding_id=fid)
        data = json.loads(raw)
        assert data["verdict"] == "reproduced" and data["extracted"] == _SECRET, data
        wb = data.get("writeback") or {}
        assert wb.get("gate") == "verified" and wb.get("promoted"), wb
        row = dict(await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,)))
        assert row["verify_state"] == "verified", row
        assert row["proof_level"] == 3 and row["evidence_quotes"], row
        assert _SECRET in row["evidence"] and "verify_sqli" in row["evidence"], row["evidence"][-400:]
        assert row["disposition"] == "open" and row["status"] == "open"
        chain = await po.get_proof_chain(store, tid)
        assert chain and chain[-1].finding_id == fid and chain[-1].proof_level == 3, chain
        okp, why = await po.verify_goal_evidence(store, tid, f"proof:{chain[-1].proof_id}")
        assert okp, why
        ok, why = await og.evidence_supported(store, tid, f"proof:{chain[-1].proof_id}")
        assert ok, why
        n = await auto_prove_goals(store, tid, await store.overview(tid))
        assert n == 1, f"goal not proven after SQLi promotion: {n}"
        g = dict(await store._fetchone("SELECT state, detail FROM exploration_nodes WHERE id=?", (gid,)))
        assert g["state"] == "proven" and f"finding #{fid}" in g["detail"], g
        assert await count_activity(store, tid, "验证回写缺口") == 0
        print("PASS P0-2 verify_sqli reproduced -> proof gate -> verified + proof object + goal")
    finally:
        cap._http_one = _ORIG_HTTP_ONE
        await store.close()
        tmp.cleanup()


async def test_verify_sqli_records_gap_when_not_promotable():
    cap._http_one = fake_http_one
    tmp, store = await new_store()
    try:
        # (a) same intent cannot independently verify -> gap, stays candidate
        tid = await make_task(store)
        origin = await store.add_intent(tid, "发现 /login SQL 注入", [], [])
        fid = (await store.report_finding_ex(
            tid, origin, "/login SQL 注入", "critical",
            "POST http://127.0.0.1/login body q=1 -> HTTP 200 sql syntax"))["id"]
        await store._exec("UPDATE findings SET verify_state='candidate' WHERE id=?", (fid,))
        ctx = ctx_for(store, tid, origin)
        import json
        data = json.loads(await verifiers.verify_sqli(
            ctx, url="http://127.0.0.1/login", method="POST", body_template="q={{cond}}",
            target_expr="SELECT flag FROM secret LIMIT 1", mode="boolean", max_len=16,
            finding_id=fid))
        assert data["verdict"] == "reproduced", data
        assert (data.get("writeback") or {}).get("gate") == "gap", data.get("writeback")
        row = dict(await store._fetchone("SELECT verify_state, proof_level FROM findings WHERE id=?", (fid,)))
        assert row["verify_state"] == "candidate" and int(row["proof_level"] or 0) == 0, row
        assert await count_activity(store, tid, "验证回写缺口") >= 1
        assert not await po.get_proof_chain(store, tid)

        # (b) no linked finding at all -> gap with no candidate, no proof
        tid2 = await make_task(store)
        ver = await store.add_intent(tid2, "verify_sqli 复核", [], [])
        data2 = json.loads(await verifiers.verify_sqli(
            ctx_for(store, tid2, ver), url="http://127.0.0.1/unknown?q={{cond}}",
            method="GET", target_expr="SELECT flag FROM secret LIMIT 1",
            mode="boolean", max_len=8))
        assert data2["verdict"] == "reproduced", data2
        assert (data2.get("writeback") or {}).get("gate") == "gap", data2.get("writeback")
        assert await count_activity(store, tid2, "验证回写缺口") >= 1
        assert not await po.get_proof_chain(store, tid2)
        print("PASS P0-2 verify_sqli proof-gate failure records gap (no silent candidate)")
    finally:
        cap._http_one = _ORIG_HTTP_ONE
        await store.close()
        tmp.cleanup()


async def test_verify_sqli_auto_links_unique_finding():
    cap._http_one = fake_http_one
    tmp, store = await new_store()
    try:
        tid = await make_task(store)
        origin = await store.add_intent(tid, "发现 /login SQL 注入", [], [])
        fid = (await store.report_finding_ex(
            tid, origin, "/login SQL 注入", "critical",
            "POST http://127.0.0.1/login body q=1 -> HTTP 200 sql syntax 注入"))["id"]
        await store._exec("UPDATE findings SET verify_state='candidate' WHERE id=?", (fid,))
        ver = await store.add_intent(tid, "独立 verify_sqli 复核", [], [])
        import json
        data = json.loads(await verifiers.verify_sqli(
            ctx_for(store, tid, ver), url="http://127.0.0.1/login", method="POST",
            body_template="q={{cond}}", target_expr="SELECT flag FROM secret LIMIT 1",
            mode="boolean", max_len=12))
        wb = data.get("writeback") or {}
        assert wb.get("finding_id") == fid and wb.get("gate") == "verified", wb
        row = dict(await store._fetchone("SELECT verify_state FROM findings WHERE id=?", (fid,)))
        assert row["verify_state"] == "verified", row
        print("PASS P0-2 verify_sqli auto-resolves unique linked finding")
    finally:
        cap._http_one = _ORIG_HTTP_ONE
        await store.close()
        tmp.cleanup()


async def test_root_cause_dedupe_affected_endpoints():
    tmp, store = await new_store()
    try:
        tid = await make_task(store)
        i1 = await store.add_intent(tid, "敏感字段返回", [], [])
        i2 = await store.add_intent(tid, "横向同根因入口", [], [])
        base = "http://10.0.0.5"
        # docs/359 #9/#8/#6: same sensitive-field root cause across 3 endpoints -> one finding
        ids = []
        for iid, path in ((i1, "/login"), (i2, "/dev/diag.php"), (i2, "/api/files.php")):
            r = await store.report_finding_ex(
                tid, iid, f"{path} 敏感字段疑似暴露", "high",
                f"GET {base}{path} HTTP/1.1 -> HTTP 200 response contains password field")
            ids.append(int(r["id"]))
        assert len(set(ids)) == 1, ids
        rows = await store.list_findings(tid)
        assert len(rows) == 1, rows
        row = rows[0]
        assert row["vulnclass"] == "sensitive_field_exposure", row
        assert row["affected_endpoints"] == ["/login", "/dev/diag.php", "/api/files.php"], row
        assert row["root_cause_key"].count("sensitive_field_exposure") == 1, row

        # same endpoint + same parameter -> merged
        s1 = (await store.report_finding_ex(
            tid, i1, "/password_reset SQL 注入", "critical",
            f"GET {base}/password_reset?id=1 -> HTTP 200 sql syntax error"))["id"]
        s2 = (await store.report_finding_ex(
            tid, i2, "/password_reset SQL 注入", "critical",
            f"GET {base}/password_reset?id=2 -> HTTP 200 sql syntax error"))["id"]
        assert s1 == s2, (s1, s2)

        # explicit root_cause lets truly same-root-cause findings merge across endpoints
        e1 = (await store.report_finding_ex(
            tid, i1, "/orders 越权读取", "high",
            f"GET {base}/orders?order_id=1 -> HTTP 200 other user order",
            vulnclass="idor", root_cause="订单越权", parameter="order_id"))["id"]
        e2 = (await store.report_finding_ex(
            tid, i2, "/refunds 越权读取", "high",
            f"GET {base}/refunds?order_id=2 -> HTTP 200 other user order",
            vulnclass="idor", root_cause="订单越权", parameter="order_id"))["id"]
        assert e1 == e2, (e1, e2)
        erow = dict(await store._fetchone("SELECT * FROM findings WHERE id=?", (e1,)))
        import json
        assert json.loads(erow["affected_endpoints"]) == ["/orders", "/refunds"], erow["affected_endpoints"]
        assert erow["dedupe_key"].startswith("10.0.0.5|"), erow["dedupe_key"]
        # a different parameter on the same explicit root cause must NOT merge
        e3 = (await store.report_finding_ex(
            tid, i2, "/orders 越权读取", "high",
            f"GET {base}/orders?user_id=9 -> HTTP 200 other user order",
            vulnclass="idor", root_cause="订单越权", parameter="user_id"))["id"]
        assert e3 != e1, (e3, e1)
        print("PASS P0-3 root-cause dedupe + affected_endpoints list")
    finally:
        await store.close()
        tmp.cleanup()


async def test_disposition_is_separate_and_fixed_gated():
    tmp, store = await new_store()
    try:
        tid = await make_task(store)
        i1 = await store.add_intent(tid, "发现上传", [], [])
        i2 = await store.add_intent(tid, "独立复测", [], [])
        fid = (await store.report_finding_ex(
            tid, i1, "/upload 任意文件上传", "high",
            "POST http://127.0.0.1/upload -> HTTP 200 upload success"))["id"]
        # candidate is never allowed to become fixed
        res = await store.set_finding_disposition(tid, fid, "fixed", independent_retest=True)
        assert res["ok"] is False and res["disposition"] == "open", res
        row = dict(await store._fetchone(
            "SELECT status, disposition, verify_state FROM findings WHERE id=?", (fid,)))
        assert row["status"] == "open" and row["disposition"] == "open", row

        # proof-backed verified finding can be fixed, keeping verify_state separate
        await store.verify_finding(
            tid, fid, intent_id=i2, result="verified", note="独立复核",
            proof_level=3, proof_basis="executed-live",
            evidence_quotes="upload success")
        res = await store.set_finding_disposition(
            tid, fid, "fixed", independent_retest=True, note="复测确认修复")
        assert res["ok"] is True and res["disposition"] == "fixed", res
        row = dict(await store._fetchone(
            "SELECT status, disposition, verify_state, impact_state FROM findings WHERE id=?", (fid,)))
        assert row["status"] == "fixed" and row["disposition"] == "fixed", row
        assert row["verify_state"] == "verified", row

        # legacy inconsistent row (status=fixed + verify_state=candidate) normalized explicitly:
        # fixed survives as disposition, verify_state becomes not_reproduced (no forbidden pair).
        bad = (await store.report_finding_ex(
            tid, i1, "/legacy 硬编码口令", "high",
            "GET http://127.0.0.1/legacy -> HTTP 200 weak password"))["id"]
        await store._exec(
            "UPDATE findings SET status='fixed', disposition='fixed', verify_state='candidate',"
            " impact_state='suspected' WHERE id=?", (bad,))
        changed = await store.reconcile_proof_consistency(tid)
        assert changed >= 1, changed
        row = dict(await store._fetchone(
            "SELECT status, disposition, verify_state, impact_state, verify_note FROM findings WHERE id=?",
            (bad,)))
        assert row["disposition"] == "fixed" and row["status"] == "fixed", row
        assert row["verify_state"] == "not_reproduced", row
        assert row["impact_state"] == "suspected", row
        assert "状态迁移" in str(row["verify_note"]), row
        assert not (row["disposition"] == "fixed" and row["verify_state"] in ("candidate", "unverified")), row
        # idempotent
        await store.reconcile_proof_consistency(tid)
        row2 = dict(await store._fetchone("SELECT verify_state, verify_note FROM findings WHERE id=?", (bad,)))
        assert row2["verify_state"] == row["verify_state"], (row2, row)
        print("PASS P0-4 disposition / verify_state / impact_state separated; fixed gated & normalized")
    finally:
        await store.close()
        tmp.cleanup()


async def test_legacy_db_migration_maps_fixed_candidate():
    tmp = tempfile.TemporaryDirectory()
    path = Path(tmp.name) / "legacy.db"
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,"
        " intent_id INTEGER NOT NULL DEFAULT 0, title TEXT NOT NULL,"
        " severity TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'open',"
        " evidence TEXT NOT NULL DEFAULT '', impact_state TEXT NOT NULL DEFAULT 'suspected',"
        " created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
        "INSERT INTO findings(task_id,intent_id,title,severity,status,evidence,created_at,updated_at)"
        " VALUES('t_old',1,'legacy fixed','high','fixed','evidence','2026-01-01','2026-01-01');")
    con.commit()
    con.close()
    store = Store(path)
    await store.init()
    try:
        row = dict(await store._fetchone(
            "SELECT status, disposition, verify_state, impact_state, verify_note"
            " FROM findings WHERE id=1"))
        assert row["disposition"] == "fixed" and row["status"] == "fixed", row
        assert row["verify_state"] == "not_reproduced", row
        assert row["impact_state"] == "suspected", row
        assert "状态迁移" in row["verify_note"], row
        print("PASS P0-4 legacy migration explicitly maps fixed+unverified -> not_reproduced")
    finally:
        await store.close()
        tmp.cleanup()


async def main():
    tests = [
        test_goal_auto_proof_requires_proof,
        test_engagement_evidence_for_is_strict,
        test_verify_sqli_promotes_linked_finding,
        test_verify_sqli_records_gap_when_not_promotable,
        test_verify_sqli_auto_links_unique_finding,
        test_root_cause_dedupe_affected_endpoints,
        test_disposition_is_separate_and_fixed_gated,
        test_legacy_db_migration_maps_fixed_candidate,
    ]
    failed = 0
    for fn in tests:
        try:
            await fn()
        except Exception as exc:  # noqa: BLE001
            failed += 1
            import traceback
            print(f"FAIL {fn.__name__}: {type(exc).__name__}: {exc}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} temporary checks passed")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
