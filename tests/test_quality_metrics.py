"""Quality/proof consistency metrics tests."""

from __future__ import annotations

import asyncio
import json

from qsight.core.quality_metrics import summarize_quality, task_quality


def _findings():
    return [
        {"title": "未授权上传 webshell RCE", "verify_state": "verified",
         "severity": "critical", "proof_level": 3, "evidence_quotes": "UPLOAD_OK 7.4.33",
         "status": "open", "evidence": "", "root_cause": ""},
        {"title": "密码重置接管 admin", "verify_state": "verified",
         "severity": "critical", "proof_level": 3, "evidence_quotes": "命中 1 个账号",
         "status": "open", "evidence": "", "root_cause": ""},
        {"title": "SQLi 候选", "verify_state": "candidate",
         "severity": "critical", "proof_level": 0, "evidence_quotes": "",
         "status": "open", "evidence": "", "root_cause": ""},
        {"title": "旧假 RCE", "verify_state": "not_reproduced",
         "severity": "critical", "proof_level": 0, "evidence_quotes": "",
         "status": "open", "evidence": "", "root_cause": ""},
        {"title": "merged 子项", "verify_state": "verified",
         "severity": "critical", "proof_level": 3, "evidence_quotes": "x",
         "status": "merged", "evidence": "", "root_cause": ""},
    ]


def test_quality_metrics_counts_proof_coverage_and_unbacked_takeover():
    res = summarize_quality(
        findings=_findings(),
        credentials=[{"id": 605, "username": "admin",
                      "meta": json.dumps({"session_status": "candidate",
                                          "session_valid": False})}],
        corrections=[{"old_status": "verified", "new_status": "refuted"}],
        tokens=1000, llm_calls=10)
    assert res["findings_total"] == 4          # merged excluded
    assert res["verified"] == 2
    assert res["proof_verified"] == 2
    assert res["proof_coverage"] == 1.0
    assert res["refuted"] == 1
    assert res["high_critical_total"] == 4
    assert res["refuted_high_critical"] == 1
    assert res["assessable_high_critical"] == 3
    assert res["high_critical_verified_proof"] == 2
    assert res["high_critical_verified_proof_rate"] == 0.5
    assert res["high_critical_verified_proof_rate_assessable"] == round(2 / 3, 4)
    assert res["unverified_high_critical"] == 1
    assert res["verified_takeover_claims"] == 1
    assert res["verified_takeover_without_valid_admin_session"] == 1
    assert res["valid_admin_session"] is False
    assert res["verified_claim_downgrades"] == 1
    assert res["tokens_per_verified"] == 500
    assert res["tokens_per_proof_verified"] == 500
    # Merged verified rows are not independent findings, but their verification
    # work must remain visible under a separate total-scope metric.
    assert res["verified_merged_proof_backed"] == 1
    assert res["verified_total_proof_backed"] == 3
    assert res["tokens_per_verified_total"] == round(1000 / 3)


def test_quality_metrics_accepts_verified_admin_and_detects_missing_quotes():
    rows = _findings() + [
        {"title": "无引用的 verified", "verify_state": "verified",
         "severity": "medium", "proof_level": 2, "evidence_quotes": "",
         "status": "open", "evidence": "", "root_cause": ""}]
    res = summarize_quality(
        findings=rows,
        credentials=[{"id": 7, "username": "admin",
                      "meta": json.dumps({"session_status": "verified",
                                          "session_valid": True})}],
        corrections=[], tokens=600)
    assert res["verified"] == 3
    assert res["proof_verified"] == 2
    assert res["proof_coverage"] == round(2 / 3, 4)
    assert res["verified_takeover_without_valid_admin_session"] == 0
    assert res["valid_admin_session"] is True
    assert res["tokens_per_proof_verified"] == 300


def test_task_quality_fetches_rows_and_llm_totals():
    class _Store:
        async def _fetchall(self, sql, params=()):
            if "FROM findings" in sql:
                return _findings()
            if "FROM credentials" in sql:
                return [{"id": 605, "username": "admin",
                         "meta": json.dumps({"session_status": "candidate"})}]
            if "FROM claim_corrections" in sql:
                return []
            return []

        async def _fetchone(self, sql, params=()):
            return {"n": 10, "t": 2000}

    res = asyncio.run(task_quality(_Store(), "t_demo"))
    assert res["tokens"] == 2000 and res["llm_calls"] == 10
    assert res["verified"] == 2
    assert res["verified_takeover_without_valid_admin_session"] == 1


def test_takeover_metric_ignores_mere_credential_mention_and_negatives():
    rows = [
        {"title": "SSRF /admin?url=", "verify_state": "verified",
         "severity": "high", "proof_level": 3, "evidence_quotes": "x",
         "status": "open", "root_cause": "",
         "evidence": "GET /admin（credential#605 admin 会话）→ HTTP 200，"
                     "证明无需认证即可使用，未成功登录 admin"},
        {"title": "登录失败对照", "verify_state": "verified",
         "severity": "medium", "proof_level": 3, "evidence_quotes": "y",
         "status": "open", "root_cause": "无法成功登录 admin"},
        {"title": "真实接管", "verify_state": "verified",
         "severity": "critical", "proof_level": 3, "evidence_quotes": "z",
         "status": "open", "root_cause": "匿名重置后成功登录并接管管理员账号"},
    ]
    res = summarize_quality(findings=rows, credentials=[], corrections=[], tokens=10)
    assert res["verified_takeover_claims"] == 1
    assert res["verified_takeover_without_valid_admin_session"] == 1


def test_phpmyadmin_login_is_not_counted_as_application_admin_takeover():
    rows = [
        {"title": "/inc/asset.php 未授权泄露备份凭据 → 凭据复用登录 phpMyAdmin "
                  "读取全量用户表（数据泄露后果闭环）",
         "verify_state": "verified", "impact_state": "impact-proven",
         "severity": "high", "proof_level": 3, "evidence_quotes": "TideSec",
         "status": "open", "root_cause": "凭据可复用登录 phpmyadmin",
         "evidence": "POST /phpmyadmin/login.php → HTTP 200，登录成功进入 "
                     "phpMyAdmin 4.8.1；浏览 users 表，admin 密码被掩码为 ******。"},
        {"title": "后台管理员账号登录成功，已接管应用后台",
         "verify_state": "verified", "impact_state": "impact-proven",
         "severity": "critical", "proof_level": 3, "evidence_quotes": "操作日志",
         "status": "open", "root_cause": "默认口令登录成功",
         "evidence": "POST /login → HTTP 302，登录成功；/dashboard 返回管理后台。"},
    ]
    res = summarize_quality(findings=rows, credentials=[], corrections=[], tokens=10)
    assert res["verified_takeover_claims"] == 1
    assert res["verified_takeover_without_valid_admin_session"] == 1


def test_impact_proven_metrics():
    rows = [
        {"id": 1, "title": "RCE", "verify_state": "verified",
         "impact_state": "impact-proven", "severity": "critical",
         "proof_level": 3, "evidence_quotes": "uid=33", "status": "open"},
        {"id": 2, "title": "文件读取", "verify_state": "verified",
         "impact_state": "suspected", "severity": "high",
         "proof_level": 3, "evidence_quotes": "root:x", "status": "open"},
    ]
    proofs = [{"chain_steps": [{"step": "a"}, {"step": "b"}]}, {"proof_id": "p2"}]
    res = summarize_quality(findings=rows, credentials=[], corrections=[],
                            proofs=proofs, tokens=2000)
    assert res["verified"] == 2 and res["proof_verified"] == 2
    assert res["impact_proven"] == 1
    assert res["impact_proven_with_proof"] == 1
    assert res["impact_proven_rate"] == 0.5
    assert res["tokens_per_impact"] == 2000
    assert res["proof_objects"] == 2
    assert res["proofs_with_chain_steps"] == 1
    assert res["chain_steps_total"] == 2
    assert res["chain_proof_coverage"] == 0.5


# --------------------------------------------------------------------------- #
# Chain impact evidence binding metrics (finding #8 regression)
# --------------------------------------------------------------------------- #

_F8_TITLE = ("/inc/asset.php 未授权泄露备份凭据 → 凭据复用登录 phpMyAdmin "
             "读取全量用户表（数据泄露后果闭环）")
_F7_TITLE = ("/inc/asset.php 敏感资源代理未授权直接可达（无需 readsrc.php LFI），"
             "匿名可读全部 5 个敏感资产（env/sql/git/db/zip）")


def _f8_metric_row(**over):
    base = {
        "id": 8, "title": _F8_TITLE, "verify_state": "verified",
        "impact_state": "impact-proven", "severity": "high",
        "proof_level": 3, "evidence_quotes": "SVC_BACKUP_PASS=Bk@2024!",
        "status": "open", "root_cause": "凭据可复用登录 phpmyadmin",
        "evidence": "GET /inc/asset.php?f=env → 200 泄露凭据；随后 POST /phpmyadmin/login.php "
                    "→ 200，登录成功进入 phpMyAdmin，浏览 users 表，共 1204 行。",
        "root_cause_key": "122.51.19.64:18080|f|sensitive_field_exposure|f8",
        "traffic_refs": "[145, 146, 147, 148]",
    }
    base.update(over)
    return base


def _f7_metric_row(**over):
    base = {
        "id": 7, "title": _F7_TITLE, "verify_state": "verified",
        "impact_state": "impact-proven", "severity": "high",
        "proof_level": 3, "evidence_quotes": "SVC_BACKUP_PASS=Bk@2024!",
        "status": "open", "root_cause": "敏感资源代理 asset php 直接泄露于 f 映射到 5 个敏感资产且无鉴权",
        "evidence": "GET /inc/asset.php?f=env → 200；同端点 f=sql→200 等。",
        "root_cause_key": "122.51.19.64:18080|f|unauthorized_access|f7",
        "traffic_refs": "[132, 134, 135, 136, 137, 138]",
    }
    base.update(over)
    return base


def test_impact_proven_chain_gap_counts_f8_like_claim_without_chain_proof():
    proofs = [
        {"finding_id": 8, "proof_id": "p8",
         "evidence_refs": ["finding:8", "exchange:145", "exchange:146"], "extra": {}},
        {"finding_id": 7, "proof_id": "p7", "extra": {}},
    ]
    res = summarize_quality(findings=[_f8_metric_row(), _f7_metric_row()],
                            credentials=[], corrections=[], proofs=proofs, tokens=300)
    assert res["impact_proven"] == 2
    assert res["impact_proven_chain_claim"] == 1
    assert res["impact_proven_with_chain_proof"] == 0
    assert res["impact_proven_chain_gap"] == 1
    assert res["impact_proven_chain_gap_ids"] == [8]
    assert res["impact_proven_chain_claim_ids"] == [8]
    assert res["impact_proven_chain_claim_without_chain_steps"] == 1
    assert res["impact_proven_chain_bound_by_traffic"] == 0
    # Existing verified/impact expectations are unchanged by the new metrics.
    assert res["verified"] == 2 and res["proof_verified"] == 2
    assert res["impact_proven_with_proof"] == 2
    assert res["impact_proven_rate"] == 1.0


def test_chain_steps_proof_closes_the_gap():
    proofs = [
        {"finding_id": 8, "proof_id": "p8",
         "extra": {"chain_steps": [{"step": "password_login"},
                                   {"step": "authenticated_access"}]}},
        {"finding_id": 7, "proof_id": "p7", "extra": {}},
    ]
    res = summarize_quality(findings=[_f8_metric_row(), _f7_metric_row()],
                            credentials=[], corrections=[], proofs=proofs, tokens=300)
    assert res["impact_proven_chain_claim"] == 1
    assert res["impact_proven_with_chain_proof"] == 1
    assert res["impact_proven_chain_gap"] == 0
    assert res["impact_proven_chain_gap_ids"] == []
    assert res["impact_proven_chain_claim_without_chain_steps"] == 0
    assert res["impact_proven_chain_bound_by_traffic"] == 0
    assert res["chain_steps_total"] == 2


def test_chain_bound_by_real_impact_traffic_is_not_a_gap_but_lacks_chain_steps():
    flows = {8: [{"id": 130, "method": "POST",
                  "url": "http://t/phpmyadmin/login.php", "status": 200,
                  "resp_body": "<h2>浏览表 users</h2><table><tr><th>username</th></tr>"
                               "<tr><td>admin</td></tr></table><p>共 1204 行</p>"}]}
    res = summarize_quality(findings=[_f8_metric_row()], credentials=[],
                            corrections=[],
                            proofs=[{"finding_id": 8, "proof_id": "p8", "extra": {}}],
                            tokens=100, traffic=flows)
    assert res["impact_proven_chain_claim"] == 1
    assert res["impact_proven_with_chain_proof"] == 0
    assert res["impact_proven_chain_gap"] == 0
    assert res["impact_proven_chain_bound_by_traffic"] == 1
    # 仍缺正式 chain_steps 证明，单独计数保持透明。
    assert res["impact_proven_chain_claim_without_chain_steps"] == 1


def test_login_and_error_pages_do_not_close_chain_gap():
    login = ("<html><body><h1>欢迎使用 phpMyAdmin</h1>"
             "<form action=\"/phpmyadmin/login.php\"><input name=\"pma_password\"></form>"
             "<p>users 表 共 1204 行</p></body></html>")
    flows = {8: [
        {"id": 146, "method": "GET", "url": "http://t/phpmyadmin/", "status": 200,
         "resp_body": login},
        {"id": 131, "method": "GET", "url": "http://t/inc/asset.php?f=x", "status": 404,
         "resp_body": "Not Found\n共 1204 行"},
        {"id": 145, "method": "GET", "url": "http://t/inc/asset.php?f=env", "status": 200,
         "resp_body": "APP_ENV=production\nSVC_BACKUP_PASS=Bk@2024!\n"},
    ]}
    res = summarize_quality(findings=[_f8_metric_row()], credentials=[],
                            corrections=[],
                            proofs=[{"finding_id": 8, "proof_id": "p8", "extra": {}}],
                            tokens=100, traffic=flows)
    assert res["impact_proven_chain_gap"] == 1
    assert res["impact_proven_chain_gap_ids"] == [8]
    assert res["impact_proven_chain_bound_by_traffic"] == 0


def test_verified_distinct_root_causes_dedupes_by_root_cause_key():
    rows = [
        {"id": 1, "title": "t1", "verify_state": "verified", "impact_state": "vulnerable",
         "severity": "high", "proof_level": 3, "evidence_quotes": "q1", "status": "open",
         "root_cause_key": "host|a|x|same", "root_cause": "same",
         "evidence": "", "traffic_refs": "[]"},
        {"id": 2, "title": "t2", "verify_state": "verified", "impact_state": "vulnerable",
         "severity": "high", "proof_level": 3, "evidence_quotes": "q2", "status": "open",
         "root_cause_key": "host|a|x|same", "root_cause": "same",
         "evidence": "", "traffic_refs": "[]"},
        {"id": 3, "title": "t3", "verify_state": "verified", "impact_state": "vulnerable",
         "severity": "high", "proof_level": 3, "evidence_quotes": "q3", "status": "open",
         "root_cause_key": "host|b|y|other", "root_cause": "other",
         "evidence": "", "traffic_refs": "[]"},
        {"id": 4, "title": "t4", "verify_state": "candidate", "impact_state": "suspected",
         "severity": "high", "proof_level": 0, "evidence_quotes": "", "status": "open",
         "root_cause_key": "host|c|z|cand", "root_cause": "cand",
         "evidence": "", "traffic_refs": "[]"},
    ]
    res = summarize_quality(findings=rows, credentials=[], corrections=[], tokens=10)
    assert res["verified"] == 3
    assert res["verified_distinct_root_causes"] == 2
    assert res["verified_distinct_root_causes_rate"] == round(2 / 3, 4)


def test_verified_distinct_root_causes_falls_back_when_key_missing():
    rows = [
        {"id": 11, "title": "a", "verify_state": "verified", "severity": "low",
         "proof_level": 3, "evidence_quotes": "q", "status": "open",
         "root_cause": "同一根因", "evidence": ""},
        {"id": 12, "title": "b", "verify_state": "verified", "severity": "low",
         "proof_level": 3, "evidence_quotes": "q", "status": "open",
         "root_cause": "同一根因", "evidence": ""},
        {"id": 13, "title": "c", "verify_state": "verified", "severity": "low",
         "proof_level": 3, "evidence_quotes": "q", "status": "open",
         "root_cause": "另一根因", "evidence": ""},
    ]
    res = summarize_quality(findings=rows, credentials=[], corrections=[], tokens=10)
    assert res["verified_distinct_root_causes"] == 2


class _ChainStore:
    def __init__(self, findings, proofs, exchanges):
        self.findings = findings
        self.proofs = proofs
        self.exchanges = exchanges
        self.sqls = []
        self.requested_exchange_ids = []

    async def _fetchall(self, sql, params=()):
        self.sqls.append(sql)
        if "FROM findings" in sql:
            return self.findings
        if "FROM credentials" in sql:
            return []
        if "FROM claim_corrections" in sql:
            return []
        if "FROM exchanges" in sql:
            ids = [int(x) for x in params[1:]]
            self.requested_exchange_ids = ids
            return [self.exchanges[i] for i in ids if i in self.exchanges]
        return []

    async def _fetchone(self, sql, params=()):
        return {"n": 1, "t": 100}


def _users_table_exchange(eid=130):
    return {"id": eid, "method": "POST", "url": "http://t/phpmyadmin/login.php",
            "status": 200, "req_body": "", "resp_body":
            "<h2>浏览表 users</h2><table><tr><th>username</th></tr>"
            "<tr><td>admin</td></tr></table><p>共 1204 行</p>"}


def test_task_quality_fetches_bound_traffic_and_flags_unbound_chain(monkeypatch):
    from qsight.core import proof_object as po

    async def _proof_chain(store, tid):
        return list(store.proofs)

    monkeypatch.setattr(po, "get_proof_chain", _proof_chain)
    # F8 binds only login/env exchanges (no 130); exchange 130 exists in the task
    # but is not bound, so it must not be fetched to "rescue" the claim.
    row = _f8_metric_row(traffic_refs="[145, 146]")
    store = _ChainStore(
        [row],
        {"finding_id": 8, "proof_id": "p8", "evidence_refs": ["exchange:145", "exchange:146"],
         "extra": {}},
        {130: _users_table_exchange(130),
         145: {"id": 145, "method": "GET", "url": "http://t/inc/asset.php?f=env",
               "status": 200, "req_body": "", "resp_body": "APP_ENV=production\n"},
         146: {"id": 146, "method": "GET", "url": "http://t/phpmyadmin/", "status": 200,
               "req_body": "", "resp_body": "<form action=\"/phpmyadmin/login.php\"></form>"}},
    )
    res = asyncio.run(task_quality(store, "t_demo"))
    assert res["impact_proven_chain_claim"] == 1
    assert res["impact_proven_chain_gap"] == 1
    assert res["impact_proven_chain_gap_ids"] == [8]
    assert res["impact_proven_with_chain_proof"] == 0
    assert 130 not in store.requested_exchange_ids
    assert any("root_cause_key" in sql for sql in store.sqls)
    assert any("traffic_refs" in sql for sql in store.sqls)


def test_task_quality_closes_gap_when_users_table_exchange_is_bound(monkeypatch):
    from qsight.core import proof_object as po

    async def _proof_chain(store, tid):
        return list(store.proofs)

    monkeypatch.setattr(po, "get_proof_chain", _proof_chain)
    row = _f8_metric_row(traffic_refs="[130, 145, 146]")
    store = _ChainStore(
        [row],
        {"finding_id": 8, "proof_id": "p8", "evidence_refs": ["exchange:130"], "extra": {}},
        {130: _users_table_exchange(130),
         145: {"id": 145, "status": 200, "resp_body": "APP_ENV=production\n"},
         146: {"id": 146, "status": 200, "resp_body": "<form action=\"/login\"></form>"}},
    )
    res = asyncio.run(task_quality(store, "t_demo"))
    assert res["impact_proven_chain_claim"] == 1
    assert res["impact_proven_chain_gap"] == 0
    assert res["impact_proven_chain_gap_ids"] == []
    assert res["impact_proven_chain_bound_by_traffic"] == 1
    assert res["impact_proven_with_chain_proof"] == 0
    assert res["impact_proven_chain_claim_without_chain_steps"] == 1
    assert 130 in store.requested_exchange_ids


def test_task_quality_counts_chain_steps_proof_as_bound(monkeypatch):
    from qsight.core import proof_object as po

    async def _proof_chain(store, tid):
        return list(store.proofs)

    monkeypatch.setattr(po, "get_proof_chain", _proof_chain)
    row = _f8_metric_row(traffic_refs="[145]")
    proof = po.build_proof_object(
        claim=_F8_TITLE, proof_level=3, proof_basis="executed-live",
        evidence_refs=["finding:8", "exchange:130"], quotes=["SVC_BACKUP_PASS=Bk@2024!"],
        task_id="t_demo", finding_id=8,
        extra={"chain_steps": [{"step": "password_login", "exchange_ref": "exchange:130"},
                               {"step": "authenticated_access", "exchange_ref": "exchange:133"}]})
    store = _ChainStore(
        [row], [proof],
        {130: _users_table_exchange(130),
         133: _users_table_exchange(133),
         145: {"id": 145, "status": 200, "resp_body": "APP_ENV=production\n"}},
    )
    res = asyncio.run(task_quality(store, "t_demo"))
    assert res["impact_proven_chain_claim"] == 1
    assert res["impact_proven_with_chain_proof"] == 1
    assert res["impact_proven_chain_gap"] == 0
    assert res["impact_proven_chain_claim_without_chain_steps"] == 0
    # chain_steps 的 exchange_ref 也是绑定流量（130/133 会被拉取审计）。
    assert 130 in store.requested_exchange_ids
    assert 133 in store.requested_exchange_ids
