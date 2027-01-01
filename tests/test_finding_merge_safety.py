"""Safety tests for automatic root-cause consolidation.

Regression background (task t_1a2d0c77ba7):

* an old negative reset finding was chosen as the canonical of a cluster that
  also contained newer verified reset findings; merging them cleared the
  verified proof;
* a CSRF finding was merged into the reset cluster, inheriting the stale
  negative verdict, which the contradiction audit then propagated to
  unrelated verified SQLi/takeover findings.

The merge path must keep (a) positive and negative conclusions apart, (b)
CSRF separate from reset/takeover, and (c) explicit/verified rows as canonical.
"""

from __future__ import annotations

import pytest

from qsight.core import finding_merge
from qsight.db.rows import ensure_finding_origin_column
from qsight.db.store import Store

T0 = "2027-01-01T10:00:00+00:00"
T1 = "2027-01-01T11:00:00+00:00"
T2 = "2027-01-01T12:00:00+00:00"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "merge.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
async def task(store):
    t = await store.create_task(title="merge safety", goal="merge safety",
                                scope=["http://example.test"])
    return t["id"]


async def _add(store, tid: str, title: str, **kw) -> int:
    await ensure_finding_origin_column(store)
    data = {
        "task_id": tid, "intent_id": 0, "title": title, "severity": "high",
        "status": "open", "evidence": "", "impact_state": "suspected",
        "created_at": T0, "updated_at": T1, "verify_state": "candidate",
        "proof_level": 0, "proof_basis": "", "evidence_quotes": "", "verify_note": "",
        "endpoint": "", "vulnclass": "", "root_cause": "", "parameter": "",
        "origin": "explicit", "affected_endpoints": "[]", "counterevidence": "",
        "disposition": "open", "dedupe_key": "", "root_cause_key": "", "target": "",
        "repro": "", "traffic_refs": "[]",
    }
    data.update(kw)
    cols = list(data)
    cur = await store.db.execute(
        "INSERT INTO findings(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(data[c] for c in cols))
    await store.db.commit()
    return int(cur.lastrowid or 0)


def _findings(store, tid):
    async def _go():
        rows = await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? ORDER BY id", (tid,))
        return {int(r["id"]): dict(r) for r in rows}
    return _go()


def _cluster(monkeypatch, ids, preferred=0):
    called = {}

    def fake(rows):
        called["rows"] = rows
        return [{"id": "c1", "finding_ids": list(ids),
                 "representative_id": preferred or ids[0]}]

    monkeypatch.setattr("qsight.core.world_model._cluster_findings", fake)
    return called


async def test_negative_reset_canonical_does_not_swallow_verified_reset(store, task, monkeypatch):
    neg = await _add(
        store, task,
        "/password_reset 未授权任意账号密码重置（无认证/无旧密码校验）——可接管任意用户",
        verify_state="not_reproduced", vulnclass="broken_access_control",
        root_cause="password reset 缺少身份认证 旧密码 校验 直接按 username 更新密码",
        endpoint="/password_reset",
        evidence="POST /password_reset -> 响应含“密码重置成功，命中 1 个账号，变更 1 行”",
        updated_at=T1)
    verified_a = await _add(
        store, task,
        "/forgot GET 端点 username 参数直接执行密码重置 UPDATE 并回显 SQL 语句（未授权重置新入口）",
        verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes="UPDATE users SET password='Tide@2026' WHERE username='admin'",
        vulnclass="unauthorized_password_reset",
        root_cause="找回密码端点未授权执行密码重置 UPDATE 并回显 SQL",
        endpoint="/forgot",
        evidence="GET /forgot?username=admin -> 200，回显 UPDATE users SET password=...；"
                 "对照 username=test -> 变更 0 行。",
        created_at=T1, updated_at=T1)
    verified_b = await _add(
        store, task,
        "/forgot GET 端点未授权任意账号密码重置（UPDATE 执行并回显 SQL）——可接管任意用户",
        verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes="密码重置成功，命中 1 个账号",
        vulnclass="broken_access_control",
        root_cause="密码重置 未授权 GET 直接 UPDATE",
        endpoint="/forgot",
        evidence="GET /forgot?username=admin -> 200 回显 UPDATE。",
        created_at=T2, updated_at=T2)
    _cluster(monkeypatch, [neg, verified_a, verified_b], preferred=neg)
    res = await finding_merge.merge_clusters(store, task)
    rows = await _findings(store, task)

    assert res["merged"] == 1
    assert rows[neg]["status"] == "open", "negative row must not absorb verified findings"
    assert rows[neg]["verify_state"] == "not_reproduced"
    assert rows[verified_a]["status"] == "open"
    assert rows[verified_a]["verify_state"] == "verified"
    assert int(rows[verified_a]["proof_level"]) == 3
    assert rows[verified_b]["status"] == "merged"
    assert "[已并入 #%d]" % verified_a in rows[verified_b]["verify_note"]
    assert rows[verified_a]["evidence"].count("UPDATE users") >= 1


async def test_csrf_stays_out_of_reset_cluster(store, task, monkeypatch):
    reset_neg = await _add(
        store, task, "/password_reset 未授权任意账号密码重置（无认证/无旧密码校验）",
        verify_state="not_reproduced", vulnclass="broken_access_control",
        root_cause="password reset 缺少身份认证 旧密码 校验",
        endpoint="/password_reset", evidence="POST /password_reset 变更 0 行",
        updated_at=T1)
    csrf_a = await _add(
        store, task,
        "/password_reset 密码重置为 GET 提交且无 CSRF Token 校验（CSRF 可触发任意用户改密）",
        verify_state="not_reproduced", vulnclass="csrf",
        root_cause="密码重置状态变更走 GET 无 CSRF Token",
        endpoint="/password_reset", evidence="GET /password_reset 无 CSRF Token",
        updated_at=T1)
    csrf_b = await _add(
        store, task, "/password_reset 改密表单无 CSRF Token（跨站请求伪造）",
        verify_state="not_reproduced", vulnclass="csrf",
        root_cause="改密无 CSRF Token 防护",
        endpoint="/password_reset", evidence="表单缺少 csrf token 字段",
        updated_at=T2)
    _cluster(monkeypatch, [reset_neg, csrf_a, csrf_b], preferred=reset_neg)
    res = await finding_merge.merge_clusters(store, task)
    rows = await _findings(store, task)

    assert res["merged"] == 1
    assert rows[reset_neg]["status"] == "open", "CSRF must not merge into reset root cause"
    assert rows[reset_neg]["verify_state"] == "not_reproduced"
    assert rows[csrf_a]["status"] == "open"
    assert rows[csrf_b]["status"] == "merged"
    assert finding_merge._primary_class(
        {"title": "密码重置 GET 无 CSRF Token 校验", "vulnclass": "csrf"}) == "csrf"


async def test_explicit_canonical_beats_verified_auto_candidate(store, task, monkeypatch):
    auto = await _add(
        store, task, "疑似敏感信息暴露：GET /api/profile 返回 password 等字段",
        verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes='{"password":"Tide@2026"}', severity="medium",
        origin="auto_candidate", endpoint="/api/profile",
        vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 返回 password",
        evidence="GET /api/profile 响应 password=Tide@2026",
        created_at=T1, updated_at=T1)
    explicit = await _add(
        store, task, "敏感信息暴露：/api/profile 返回真实 password 值",
        verify_state="candidate", severity="high", origin="explicit",
        endpoint="/api/profile", vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 返回 password",
        evidence="GET /api/profile", created_at=T2, updated_at=T2)
    _cluster(monkeypatch, [auto, explicit], preferred=auto)
    res = await finding_merge.merge_clusters(store, task)
    rows = await _findings(store, task)

    assert res["merged"] == 1
    assert rows[explicit]["status"] == "open", "explicit row keeps the canonical slot"
    assert rows[auto]["status"] == "merged"
    assert "[已并入 #%d]" % explicit in rows[auto]["verify_note"]


def test_primary_class_separates_csrf_and_sqli():
    assert finding_merge._primary_class(
        {"title": "/password_reset CSRF", "vulnclass": "csrf"}) == "csrf"
    assert finding_merge._primary_class(
        {"title": "extractvalue 报错 SQL 注入", "vulnclass": "sql_injection"}) == "sqli"
    assert finding_merge._primary_class(
        {"title": "密码重置 GET 无 CSRF Token", "vulnclass": "csrf"}) == "csrf"


async def test_merge_keeps_canonical_verification_binding(store, task):
    """A verified child must not replace the canonical's verify_note/proof
    binding just because it has a higher impact_state or longer quotes."""
    canonical = await _add(
        store, task, "未授权密码重置→登录→认证会话建立完整链",
        verify_state="verified", impact_state="vulnerable",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes="canonical proof quote",
        verify_note="canonical verify note\nproof_id=po_canonical",
        endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="密码重置后明文登录接管",
        evidence="GET /password_reset -> 200；POST /login -> 302；GET /dashboard 200",
        created_at=T1, updated_at=T1)
    child = await _add(
        store, task, "CSRF 密码重置 → 任意用户账号接管",
        verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes="child proof quote which is much longer than canonical quote",
        verify_note="child verify note\nproof_id=po_child",
        endpoint="/password_reset", vulnclass="csrf",
        root_cause="GET 改密无 CSRF Token",
        evidence="GET /password_reset 无 CSRF Token",
        created_at=T2, updated_at=T2)
    res = await store.merge_findings(task, canonical, [child], note="同根因合并")
    rows = await _findings(store, task)
    row = rows[canonical]

    assert res["id"] == canonical
    assert row["verify_state"] == "verified"
    assert "canonical verify note" in row["verify_note"]
    assert "child verify note" not in row["verify_note"]
    assert "proof_id=po_canonical" in row["verify_note"]
    assert "proof_id=po_child" not in row["verify_note"]
    assert rows[child]["status"] == "merged"
