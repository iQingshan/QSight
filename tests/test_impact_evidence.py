"""Impact evidence binding tests (real-task finding #8 regression).

F8 situation: the title claims "凭据复用登录 phpMyAdmin 读取全量用户表（数据泄露
后果闭环）" but the ProofObject only binds env leaks + unauthenticated phpMyAdmin
login pages; the exchanges that actually return the users table (130/133) are in
neither ``finding.traffic_refs`` nor the proof. The report must be capped to
``vulnerable``; single-step leak findings (#2/#4/#7) must not be touched.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from qsight.core import impact_evidence as ie
from qsight.core import proof_object as po
from qsight.reports import generator as gen


# --------------------------------------------------------------------------- #
# Fixtures: rows / flows / proofs (shapes mirror real task t_1a2cadd17c7)
# --------------------------------------------------------------------------- #

F8_TITLE = ("/inc/asset.php 未授权泄露备份凭据 → 凭据复用登录 phpMyAdmin "
            "读取全量用户表（数据泄露后果闭环）")
F7_TITLE = ("/inc/asset.php 敏感资源代理未授权直接可达（无需 readsrc.php LFI），"
            "匿名可读全部 5 个敏感资产（env/sql/git/db/zip）")
F4_TITLE = "敏感备份/配置文件匿名可读（.git/config、DB dump、DB 配置、site-config.zip）"
F2_TITLE = "/files/readsrc.php 未授权泄露 PHP 源码（asset.php），暴露敏感资源代理与 token"

F8_EVIDENCE = (
    "GET http://122.51.19.64:18080/inc/asset.php?f=env (anonymous) → 200，泄露 "
    "SVC_BACKUP_USER=svc_backup / SVC_BACKUP_PASS=Bk@2024! 及 DB 凭据。\n"
    "随后 POST http://122.51.19.64:18080/phpmyadmin/login.php → HTTP 200，登录成功进入 "
    "phpMyAdmin 4.8.1，浏览 users 表返回：id=1 admin / id=2 zhangwei，共 1204 行。")
F7_EVIDENCE = (
    "GET http://122.51.19.64:18080/inc/asset.php?f=env → 200 433B（匿名）\n"
    "同端点 f=sql→200 208B、f=git→200 195B、f=db→200 155B、f=zip→200 62B；"
    "f=nonexistent→404（参数映射校验，非 LFI）。本端点是 asset.php 代理本身直接可达，"
    "无需先经 readsrc.php 读源码。")
F4_EVIDENCE = (
    "GET http://122.51.19.64:18080/.git/config → 200\n"
    "GET http://122.51.19.64:18080/backup/db_20260101.sql → 200\n"
    "GET http://122.51.19.64:18080/config/database.php.bak → 200, 'pass' => 'DbBak'")
F2_EVIDENCE = (
    "GET http://122.51.19.64:18080/files/readsrc.php?file=/var/www/html/inc/config.inc.php "
    "-> HTTP 200 (3537B, text/plain)\n响应返回 /var/www/html/inc/asset.php 完整 PHP 源码，"
    "内含 DB_PASSWORD=EnvBak-DoNotUse-2026、SVC_BACKUP_PASS=Bk@2024!")

LOGIN_PAGE = (
    "<html><head><title>phpMyAdmin 4.8.1</title></head><body>"
    "<h1>欢迎使用 phpMyAdmin</h1>"
    "<form method=\"POST\" action=\"/phpmyadmin/login.php\">"
    "<input type=\"text\" name=\"pma_username\"><input type=\"password\" name=\"pma_password\">"
    "<button>执行</button></form></body></html>")
LOGIN_PAGE_WITH_USERS_TEXT = LOGIN_PAGE.replace(
    "</body>", "<p>users 表 共 1204 行</p></body>")
USERS_TABLE_PAGE = (
    "<html><head><title>phpMyAdmin - tidesec</title></head><body>"
    "<div>phpMyAdmin 4.8.1 · 服务器 127.0.0.1:3306 · <span>svc_backup</span></div>"
    "<div>数据库：tidesec | 表：users, assets, announcements, audit_logs</div>"
    "<h2>浏览表 users</h2><table><tr><th>id</th><th>username</th><th>password</th><th>role</th></tr>"
    "<tr><td>1</td><td>admin</td><td>******</td><td>administrator</td></tr>"
    "<tr><td>2</td><td>zhangwei</td><td>123456</td><td>user</td></tr></table>"
    "<p>显示第 1 - 3 行（共 1204 行，结果集已忽略额外数据）</p></body></html>")
ENV_RESP = ("APP_ENV=production\nDB_DATABASE=tidesec\nDB_USERNAME=tidesec_bak\n"
            "SVC_BACKUP_USER=svc_backup\nSVC_BACKUP_PASS=Bk@2024!\n")
DB_CONFIG_RESP = ("<?php\nreturn array(\n  'host' => '127.0.0.1',\n  'user' => 'tidesec',\n"
                  "  'pass' => 'DbBak-DoNotUse-2026',\n  'name' => 'tidesec',\n);")


def _flow(eid, *, url="", status=200, body="", method="GET"):
    return {"id": eid, "method": method, "url": url, "status": status,
            "req_body": "", "resp_body": body}


def _f8_flows(include_users_exchange=False):
    flows = [
        _flow(136, url="http://t/inc/asset.php?f=db", body=DB_CONFIG_RESP),
        _flow(135, url="http://t/inc/asset.php?f=zip", body="PK\x03\x04TideSec site-config"),
        _flow(134, url="http://t/inc/asset.php?f=git", body="[core]\nurl = http://git.tidesec.internal/"),
        _flow(132, url="http://t/inc/asset.php?f=env", body=ENV_RESP),
        _flow(131, url="http://t/inc/asset.php?f=nonexistent", status=404, body="Not Found"),
        _flow(145, url="http://t/inc/asset.php?f=env", body=ENV_RESP),
        _flow(146, url="http://t/phpmyadmin/", body=LOGIN_PAGE),
        _flow(147, url="http://t/phpmyadmin/index.php", body=LOGIN_PAGE),
        _flow(148, url="http://t/phpmyadmin/index.php", body=LOGIN_PAGE),
    ]
    if include_users_exchange:
        # 130 是真正返回 users 表的认证后响应，但默认不在 #8 的解绑流量里。
        flows.append(_flow(130, url="http://t/phpmyadmin/login.php", method="POST",
                           body=USERS_TABLE_PAGE))
    return flows


def _f8_row(**over):
    base = {
        "id": 8, "title": F8_TITLE, "severity": "high", "status": "open",
        "disposition": "open", "verify_state": "verified",
        "impact_state": "impact-proven", "proof_level": 3,
        "evidence_quotes": ("APP_ENV=production\nDB_DATABASE=tidesec\nDB_USERNAME=tidesec_bak\n"
                            "SVC_BACKUP_USER=svc_backup\nSVC_BACKUP_PASS=Bk@2024!"),
        "evidence": F8_EVIDENCE, "root_cause": "凭据可复用登录 phpmyadmin",
        "traffic_refs": [136, 135, 134, 132, 131, 145, 146, 147, 148],
        "report": "", "repro": "",
    }
    base.update(over)
    return base


def _f7_row(**over):
    base = {
        "id": 7, "title": F7_TITLE, "severity": "high", "status": "open",
        "disposition": "open", "verify_state": "verified",
        "impact_state": "impact-proven", "proof_level": 3,
        "evidence_quotes": "SVC_BACKUP_PASS=Bk@2024!",
        "evidence": F7_EVIDENCE,
        "root_cause": "敏感资源代理 asset php 直接泄露于 f 映射到 5 个敏感资产且无鉴权",
        "traffic_refs": [132, 134, 135, 136, 137, 138],
        "report": "", "repro": "",
    }
    base.update(over)
    return base


def _proof(finding_id=8, *, chain_steps=None, evidence_refs=(), quotes=None):
    extra = {"source": "retester.reproduced"}
    if chain_steps is not None:
        extra["chain_steps"] = chain_steps
    return po.build_proof_object(
        claim=(F8_TITLE if finding_id == 8 else "test claim"),
        scope_asset="http://122.51.19.64:18080/",
        minimal_request="GET /inc/asset.php?f=env",
        positive_control="positive control passed",
        negative_control="negative control passed",
        oracle="users table oracle",
        proof_level=3, proof_basis="executed-live",
        evidence_refs=["finding:%d" % finding_id, *evidence_refs],
        quotes=list(quotes or ["APP_ENV=production", "SVC_BACKUP_USER=svc_backup"]),
        retests=["retester: reproduced"],
        verifier="retester:independent", created_by="test",
        task_id="t_demo", finding_id=finding_id, proof_id="",
        extra=extra)


CHAIN_STEPS = [
    {"step": "password_login", "request": "POST /phpmyadmin/login.php",
     "status": 200, "exchange_ref": "exchange:130"},
    {"step": "anonymous_baseline", "request": "GET /phpmyadmin/", "status": 200,
     "exchange_ref": "exchange:146"},
    {"step": "authenticated_access", "request": "GET /phpmyadmin/index.php",
     "status": 200, "exchange_ref": "exchange:133"},
]


# --------------------------------------------------------------------------- #
# is_chain_claim
# --------------------------------------------------------------------------- #

def test_f8_is_chain_claim_but_single_step_leaks_are_not():
    assert ie.is_chain_claim(_f8_row()) is True
    assert ie.is_chain_claim(_f7_row()) is False
    assert ie.is_chain_claim({"title": F4_TITLE, "evidence": F4_EVIDENCE}) is False
    assert ie.is_chain_claim({"title": F2_TITLE, "evidence": F2_EVIDENCE}) is False


def test_negated_login_single_step_access_is_not_a_chain_claim():
    row = {"title": "未授权访问管理后台", "root_cause": "鉴权缺失",
           "evidence": "GET /admin → 200，无需登录即可访问管理后台，显示用户列表。",
           "evidence_quotes": "管理后台"}
    assert ie.is_chain_claim(row) is False


def test_evidence_only_chain_narrative_without_arrow_is_still_chain_claim():
    row = {"title": "凭据泄露", "root_cause": "硬编码口令",
           "evidence": "泄露管理员口令。随后 POST /login 登录成功，浏览 users 表共 1204 行。"}
    assert ie.is_chain_claim(row) is True


# --------------------------------------------------------------------------- #
# evaluate_chain_impact
# --------------------------------------------------------------------------- #

def test_f8_with_only_env_and_login_pages_is_unbound():
    proofs = [_proof(8, evidence_refs=["exchange:132", "exchange:145", "exchange:146",
                                       "exchange:147", "exchange:148"])]
    ev = ie.evaluate_chain_impact(_f8_row(), _f8_flows(), proofs)
    assert ev["chain_claim"] is True
    assert ev["bound"] is False
    assert ev["chain_steps"] == []
    assert ev["impact_exchange_ids"] == []
    assert "未绑定" in ev["reason"]


def test_login_page_and_error_page_never_count_as_impact():
    flows = [
        _flow(146, url="http://t/phpmyadmin/", body=LOGIN_PAGE_WITH_USERS_TEXT),
        _flow(131, url="http://t/inc/asset.php?f=nonexistent", status=404,
              body="Not Found\n共 1204 行"),
        _flow(145, url="http://t/inc/asset.php?f=env", body=ENV_RESP),
        _flow(136, url="http://t/inc/asset.php?f=db", body=DB_CONFIG_RESP),
    ]
    ev = ie.evaluate_chain_impact(_f8_row(traffic_refs=[146, 131, 145, 136]),
                                  flows, [_proof(8)])
    assert ev["bound"] is False
    assert ev["impact_exchange_ids"] == []
    # Direct helper checks too.
    assert ie.flow_has_impact_evidence(flows[0]) is False
    assert ie.flow_has_impact_evidence(flows[1]) is False
    assert ie.flow_has_impact_evidence(flows[2]) is False


def test_impact_response_in_bound_traffic_makes_chain_bound():
    flows = _f8_flows(include_users_exchange=True)
    row = _f8_row(traffic_refs=[130, 145, 146, 147, 148])
    ev = ie.evaluate_chain_impact(row, flows, [_proof(8)])
    assert ev["chain_claim"] is True
    assert ev["bound"] is True
    assert ev["impact_exchange_ids"] == [130]
    assert ev["bound_by"] == "impact_response"


def test_unbound_exchange_not_in_traffic_refs_or_proof_is_not_used():
    # Pool contains 130/133, but the finding binds neither; evaluate only sees flows.
    ev = ie.evaluate_chain_impact(_f8_row(), _f8_flows(), [_proof(8)])
    assert ev["bound"] is False
    assert 130 not in ev["impact_exchange_ids"]
    assert 133 not in ev["impact_exchange_ids"]


def test_non_empty_chain_steps_proof_makes_chain_bound():
    ev = ie.evaluate_chain_impact(_f8_row(), _f8_flows(),
                                  [_proof(8, chain_steps=CHAIN_STEPS)])
    assert ev["chain_claim"] is True
    assert ev["bound"] is True
    assert ev["chain_steps"] == CHAIN_STEPS
    assert ev["bound_by"] == "chain_steps"


def test_empty_chain_steps_is_not_a_chain_proof():
    ev = ie.evaluate_chain_impact(_f8_row(), _f8_flows(),
                                  [_proof(8, chain_steps=[])])
    assert ev["bound"] is False
    assert ev["chain_steps"] == []


def test_single_step_leak_is_not_required_to_bind_extra_chain_evidence():
    ev = ie.evaluate_chain_impact(_f7_row(), _f8_flows(), [_proof(7)])
    assert ev["chain_claim"] is False
    assert "非链式声明" in ev["reason"]


@pytest.mark.parametrize("body,expected", [
    ("<h2>浏览表 users</h2><p>共 1204 行</p>", True),
    ("uid=33(www-data) gid=33(www-data)", True),
    ("root:x:0:0:root:/root:/bin/bash", True),
    ("flag{test_flag_value}", True),
    ("<tr><td>订单号</td><td>SO-20260101-001</td></tr>", True),
    ("余额：9999.00", True),
    ("手机号：13800138000", True),
    ("操作日志 <table><tr><td>2026-01-01</td><td>admin</td></tr></table>", True),
    ("<h1>管理后台</h1><p>用户管理</p>", True),
    ("<form action=\"/login\"><input name=\"pma_password\"></form>", False),
    ("Not Found", False),
])
def test_flow_impact_content_matrix(body, expected):
    flow = _flow(1, url="http://t/x", status=200 if expected else 404, body=body)
    assert ie.flow_has_impact_evidence(flow) is expected


# --------------------------------------------------------------------------- #
# generator: F8 -> vulnerable + deterministic notice + activity
# --------------------------------------------------------------------------- #

class _FakeStore:
    def __init__(self, rows, flows, exchange_pool=None):
        self.rows = {int(r["id"]): dict(r) for r in rows}
        self.flows = {int(k): list(v) for k, v in flows.items()}
        self.exchange_pool = dict(exchange_pool or {})
        self.updates = []
        self.activities = []
        self.fetched_exchange_ids = []

    async def list_findings(self, task_id=None, limit=2000):
        return [dict(r) for r in self.rows.values()]

    async def get_task(self, task_id):
        return {"id": task_id, "title": "demo", "goal": "g", "scope": ["http://t/"]}

    async def finding_traffic(self, finding_id):
        return [dict(x) for x in self.flows.get(int(finding_id), [])]

    async def get_exchange(self, eid):
        self.fetched_exchange_ids.append(int(eid))
        ex = self.exchange_pool.get(int(eid))
        return dict(ex) if ex else None

    async def _exec(self, sql, args=()):
        if "UPDATE findings" in sql:
            self.updates.append((sql, args))

    async def add_activity(self, *args, **kwargs):
        self.activities.append((args, kwargs))


def _install_model(monkeypatch, content="影响级别：影响已证明\n\n## 概述\n..."
                                      "## 影响与危害\n凭据复用登录 phpMyAdmin 读取全量用户表。\n"):
    async def _call_model(*args, **kwargs):
        return SimpleNamespace(content=content)

    monkeypatch.setattr(gen, "call_model", _call_model)


def _install_proofs(monkeypatch, proofs):
    async def _list_proofs(store, task_id, *, claim="", finding_id=None,
                           verified_only=False, newest_first=False, limit=None):
        return list(proofs)

    monkeypatch.setattr(gen.po, "list_proofs", _list_proofs)


def _run_report(monkeypatch, row, flows, proofs):
    _install_model(monkeypatch)
    _install_proofs(monkeypatch, proofs)
    store = _FakeStore([row], {int(row["id"]): flows})
    res = asyncio.run(gen.generate_finding_report(store, object(), int(row["id"])))
    return res, store


def test_generator_caps_f8_to_vulnerable_and_records_binding_gap(monkeypatch):
    row = _f8_row()
    proofs = [_proof(8, evidence_refs=["exchange:132", "exchange:145", "exchange:146",
                                       "exchange:147", "exchange:148"])]
    res, store = _run_report(monkeypatch, row, _f8_flows(), proofs)

    assert res["ok"] is True
    assert res["impact_state"] == "vulnerable"
    assert res["chain_capped"] is True
    md = res["markdown"]
    # 确定性说明在报告最顶部。
    assert md.startswith("> 系统校验（impact 证据绑定）")
    assert "封顶为 `vulnerable`" in md[:600]
    assert "未修改 verify_state" in md[:600]
    assert "未修改 Proof Object/证书" in md[:600]
    assert "F8" not in md[:200]  # no hard-coded finding id, generic deterministic text

    # 写回：impact_state=vulnerable；不改 verify_state / proof。
    findings_updates = [(sql, args) for sql, args in store.updates
                        if "UPDATE findings SET report=?" in sql]
    assert len(findings_updates) == 1
    sql, args = findings_updates[0]
    assert "verify_state" not in sql
    assert "proof_level" not in sql
    assert args[1] == "vulnerable"
    assert args[2] == 8

    # activity 说明证据未绑定、未改 verify_state/proof。
    binding_acts = [(a, kw) for a, kw in store.activities
                    if "impact 证据绑定" in str(a[4] if len(a) > 4 else "")]
    assert binding_acts
    a, kw = binding_acts[0]
    body = str(a[5] if len(a) > 5 else "")
    assert "未绑定" in body
    assert "未修改 verify_state" in body
    assert "Proof Object" in body
    assert "封顶为 vulnerable" in body
    # 130/133 没有被偷偷拉进来补证明：它们不在 traffic_refs / proof 中。
    assert 130 not in store.fetched_exchange_ids
    assert 133 not in store.fetched_exchange_ids


def test_generator_keeps_chain_proof_bound_finding_impact_proven(monkeypatch):
    row = _f8_row(title="/inc/asset.php 泄露凭据 → 凭据复用登录 phpMyAdmin 读取全量用户表",
                  traffic_refs=[130, 145, 146])
    flows = _f8_flows(include_users_exchange=True)
    proofs = [_proof(8, chain_steps=CHAIN_STEPS,
                     evidence_refs=["exchange:130", "exchange:146", "exchange:133"])]
    res, store = _run_report(monkeypatch, row, flows, proofs)

    assert res["impact_state"] == "impact-proven"
    assert res["chain_capped"] is False
    assert "系统校验（impact 证据绑定）" not in res["markdown"]
    assert not [a for a, _ in store.activities
                if "impact 证据绑定" in str(a[4] if len(a) > 4 else "")]
    sql, args = [(s, a) for s, a in store.updates if "UPDATE findings SET report=?" in s][0]
    assert args[1] == "impact-proven"


def test_generator_keeps_chain_claim_with_real_impact_response_in_traffic(monkeypatch):
    row = _f8_row(title="凭据复用登录 phpMyAdmin 读取全量用户表",
                  traffic_refs=[130, 145, 146])
    flows = _f8_flows(include_users_exchange=True)
    res, store = _run_report(monkeypatch, row, flows, [_proof(8)])

    assert res["impact_state"] == "impact-proven"
    assert res["chain_capped"] is False
    assert res["impact_binding"]["bound"] is True
    assert res["impact_binding"]["impact_exchange_ids"] == [130]


def test_generator_does_not_cap_single_step_leak(monkeypatch):
    row = _f7_row()
    flows = [_flow(132, url="http://t/inc/asset.php?f=env", body=ENV_RESP),
             _flow(134, url="http://t/inc/asset.php?f=git", body="[core]\nurl = http://git/"),
             _flow(135, url="http://t/inc/asset.php?f=zip", body="PK\x03\x04TideSec"),
             _flow(136, url="http://t/inc/asset.php?f=db", body=DB_CONFIG_RESP),
             _flow(137, url="http://t/signup", status=404, body="Not Found"),
             _flow(138, url="http://t/api/users", status=404, body="Not Found")]
    res, store = _run_report(monkeypatch, row, flows, [_proof(7)])

    assert res["impact_state"] == "impact-proven"
    assert res["chain_capped"] is False
    assert "系统校验（impact 证据绑定）" not in res["markdown"]
    sql, args = [(s, a) for s, a in store.updates if "UPDATE findings SET report=?" in s][0]
    assert args[1] == "impact-proven"
    assert not [a for a, _ in store.activities
                if "impact 证据绑定" in str(a[4] if len(a) > 4 else "")]
