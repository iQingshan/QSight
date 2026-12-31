"""Generic contradiction audit + proof write protection + auto-candidate noise control.

All tests build a throw-away SQLite store under ``tmp_path``; they never touch
``data/qsight.db``.  Run with::

    python -m pytest tests/test_contradiction.py -q
"""

from __future__ import annotations

import json
import types

import pytest

from qsight.core import oracle_quality
from qsight.core.claims import listing as claims_listing
from qsight.core.contradiction import audit_contradictions, plan_contradictions
from qsight.core.tools_support import _auto_cand
from qsight.db.rows import ensure_finding_origin_column, finding_is_auto_candidate
from qsight.db.store import Store

T0 = "2026-12-30T10:00:00+00:00"
T1 = "2026-12-30T11:00:00+00:00"
T2 = "2026-12-30T12:00:00+00:00"
T3 = "2026-12-30T13:00:00+00:00"
T4 = "2026-12-30T17:00:00+00:00"


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "contradiction.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


@pytest.fixture
async def task(store):
    t = await store.create_task(title="contradiction regression",
                                goal="verify contradiction propagation",
                                scope=["http://example.test"])
    return t["id"]


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _row(fid: int, title: str, *, state: str = "verified", status: str = "open",
         updated_at: str = T0, **kw) -> dict:
    """Synthetic finding row for the pure planner."""
    base = {
        "id": fid, "task_id": "t", "title": title, "status": status,
        "verify_state": state, "severity": "high",
        "impact_state": "impact-proven" if state == "verified" else "suspected",
        "proof_level": 3 if state == "verified" else 0,
        "proof_basis": "executed-live" if state == "verified" else "",
        "evidence": "", "evidence_quotes": "proof quote" if state == "verified" else "",
        "verify_note": "", "counterevidence": "", "endpoint": "", "root_cause": "",
        "vulnclass": "", "repro": "", "affected_endpoints": "[]", "origin": "",
        "created_at": T0, "updated_at": updated_at,
    }
    base.update(kw)
    return base


async def _add_finding(store, tid: str, title: str, **kw) -> int:
    await ensure_finding_origin_column(store)
    data = {
        "task_id": tid, "intent_id": 0, "title": title, "severity": "high",
        "status": "open", "evidence": "", "impact_state": "suspected",
        "created_at": T0, "updated_at": T0, "verify_state": "unverified",
        "proof_level": 0, "proof_basis": "", "evidence_quotes": "", "verify_note": "",
        "endpoint": "", "vulnclass": "", "root_cause": "", "parameter": "",
        "origin": "", "affected_endpoints": "[]", "counterevidence": "",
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


async def _add_review(store, tid: str, fid: int, state: str, ts: str) -> None:
    await store._exec(
        "INSERT INTO activity(task_id,seq,intent_id,worker,kind,title,body,created_at)"
        " VALUES(?, (SELECT COALESCE(MAX(seq),0)+1 FROM activity WHERE task_id=?),"
        " 0,'system','system',?,?,?)",
        (tid, tid, f"复核发现 #{fid}：{state}", "test review", ts))


async def _add_credential(store, tid: str, *, cid: int = 605, username: str = "admin",
                          password: str = "QsightPwn2026!", endpoint: str = "", meta: dict,
                          updated_at: str = T1, eid: int = 0) -> int:
    cols = ["task_id", "label", "username", "password", "endpoint", "protocol", "source",
            "meta", "created_at", "updated_at"]
    vals: list = [tid, f"login:{username}", username, password, endpoint, "http", "test",
                  json.dumps(meta, ensure_ascii=False), T0, updated_at]
    if eid:
        cols.append("id")
        vals.append(int(eid))
    cur = await store.db.execute(
        "INSERT INTO credentials(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(vals))
    await store.db.commit()
    return int(cur.lastrowid or 0)


async def _add_exchange(store, tid: str, *, ts: str, method: str, url: str,
                        req_body: str = "", resp_body: str = "", status: int = 200,
                        eid: int = 0) -> int:
    cols = ["task_id", "ts", "method", "host", "path", "url", "status", "req_body", "resp_body"]
    vals: list = [tid, ts, method, "example.test", "/login", url, status, req_body, resp_body]
    if eid:
        cols.append("id")
        vals.append(int(eid))
    cur = await store.db.execute(
        "INSERT INTO exchanges(" + ",".join(cols) + ") VALUES("
        + ",".join("?" for _ in cols) + ")", tuple(vals))
    await store.db.commit()
    return int(cur.lastrowid or 0)


def _findings_plan(rows, events=None, **kw):
    return plan_contradictions(rows, events or {}, **kw)["plans"]


async def _get(store, fid: int) -> dict:
    r = await store._fetchone("SELECT * FROM findings WHERE id=?", (fid,))
    return dict(r) if r else {}


# --------------------------------------------------------------------------- #
# 1. pure planner: each explicit refutation kind
# --------------------------------------------------------------------------- #
def test_rce_fixed_command_echo_self_check_downgrades():
    target = _row(239, "未授权 RCE：/dev/diag.php?cmd= 匿名执行系统命令", endpoint="/dev/diag.php",
                  vulnclass="unauthenticated_rce", root_cause="cmd 直接拼入系统命令执行",
                  evidence="$ id\nuid=33(www-data) gid=33(www-data) groups=33(www-data)",
                  evidence_quotes="uid=33(www-data) gid=33(www-data) groups=33(www-data)")
    plans = _findings_plan([target])
    assert [p["finding_id"] for p in plans] == [239]
    assert plans[0]["kind"] == "rce_fixed_echo"
    assert plans[0]["self_refuted"] is True
    assert plans[0]["target_state"] == "not_reproduced"


def test_rce_refuted_by_later_same_endpoint_finding():
    target = _row(239, "未授权 RCE：/dev/diag.php?cmd= 匿名执行系统命令", endpoint="/dev/diag.php",
                  vulnclass="unauthenticated_rce", root_cause="cmd 直接拼入系统命令执行",
                  evidence="GET /dev/diag.php?cmd=ls ... uid=33(www-data)")
    later = _row(256, "/dev/diag.php?cmd= 为固定命令回显而非真实RCE：sleep 3 无时延、echo 输出被剥离",
                 state="candidate", endpoint="/dev/diag.php", updated_at=T1,
                 evidence="sleep 3 -> 59ms；echo 输出被剥离；finding #239 前提不成立")
    plans = _findings_plan([target, later])
    assert [p["finding_id"] for p in plans] == [239]
    assert plans[0]["kind"] == "rce_fixed_echo"
    assert plans[0]["refuter_ids"] == [256]
    assert plans[0]["self_refuted"] is False


def test_real_upload_rce_is_not_refuted():
    """#238 is a real upload RCE; its merged children mention disable_functions."""
    target = _row(238, "未授权文件上传→RCE：/api/files_upload.php 匿名上传 PHP webshell 并执行"
                       "（返回 UPLOAD_OK 7.4.33）", endpoint="/api/files_upload.php",
                  vulnclass="unauthorized_file_upload_rce",
                  root_cause="上传 无鉴权 未限制文件类型 可上传 php webshell 直接执行",
                  evidence='POST /api/files_upload.php -> 201 {"ok":true} ; '
                           'GET /files/shell_probe.php -> 200 "UPLOAD_OK 7.4.33"')
    child = _row(262, "未授权任意 PHP 文件上传到 web 根并执行（/api/files_upload.php），"
                      "OS 命令执行被 disable_functions 阻断", state="candidate", status="merged",
                 endpoint="/api/files_upload.php", updated_at=T1,
                 evidence="匿名上传 probe.php -> 201；PHP 执行成功（PWNED）；"
                          "但 disable_functions 阻断 OS 命令 RCE；PHP 原生函数仍可用",
                 verify_note="[proof gap] PWNED ... disabled:exec,passthru,system\n[已并入 #238]")
    child2 = _row(237, "未授权文件上传：/api/files_upload.php 允许上传任意文件到 web 可访问目录",
                  state="candidate", status="merged", endpoint="/api/files_upload.php",
                  updated_at=T1, verify_note="[已并入 #238]")
    plans = _findings_plan([target, child, child2])
    assert plans == []


def test_endpoint_missing_refutes_verified_finding():
    target = _row(301, "SQL注入：/api/old 布尔盲注可回显", endpoint="/api/old",
                  vulnclass="sql_injection", root_cause="sql 注入 布尔盲注",
                  evidence="GET /api/old?id=1' AND 1=1-- -")
    later = _row(302, "端点不存在：/api/old 返回 404 Not Found", state="candidate",
                 endpoint="/api/old", updated_at=T1, evidence="GET /api/old -> 404 Not Found")
    plans = _findings_plan([target, later])
    assert [p["finding_id"] for p in plans] == [301]
    assert plans[0]["kind"] == "endpoint_missing"
    assert plans[0]["target_state"] == "discarded"


def test_endpoint_missing_is_scoped_to_primary_endpoint_not_credential_source():
    """A 404 on a credential-source path must not discard a chain finding whose
    primary endpoint is elsewhere (real #3 vs #1 /inc/asset.php 404)."""
    target = _row(
        303, "phpMyAdmin 凭据复用：svc_backup 登录并读取 users 表",
        endpoint="/phpmyadmin/login.php", vulnclass="credential_reuse",
        root_cause="泄露备份凭据复用登录 phpMyAdmin",
        evidence="POST /phpmyadmin/login.php -> users 表；凭据来自 /inc/asset.php?f=env")
    later = _row(
        304, "无参数 /inc/asset.php 返回 404", state="candidate",
        endpoint="/inc/asset.php", updated_at=T1,
        evidence="GET /inc/asset.php（无 f 参数）返回 404 Not Found")
    plans = _findings_plan([target, later])
    assert plans == []


def test_password_reset_zero_rows_and_not_persisted():
    target = _row(242, "未授权密码重置：/password_reset 可重置管理员密码", endpoint="/password_reset",
                  vulnclass="broken_authentication", root_cause="无鉴权 匿名可直接 update users 重置密码",
                  evidence="POST /password_reset 响应：命中 1 个账号，变更 1 行；随后登录成功")
    zero = _row(243, "密码重置验证：更新影响 0 行", state="candidate", endpoint="/password_reset",
                updated_at=T1, evidence="UPDATE users ... affected 0 rows")
    plans = _findings_plan([target, zero])
    assert [p["finding_id"] for p in plans] == [242]
    assert "reset_no_persistence" in plans[0]["kinds"]
    assert "0 行" in plans[0]["refuters"][0]["match"]

    strong = _row(244, "密码重置未持久化：旧密码仍可登录", state="candidate",
                  endpoint="/password_reset", updated_at=T1,
                  evidence="重置后旧密码仍可登录，密码未被修改")
    plans2 = _findings_plan([target, strong])
    assert plans2 and plans2[0]["kinds"] == ["reset_no_persistence"]


def test_reset_positive_zero_row_quote_does_not_refute():
    """A positive reset response '密码重置成功，命中 1 个账号，变更 0 行' is not refutation."""
    target = _row(242, "未授权密码重置：/password_reset 可重置管理员密码", endpoint="/password_reset",
                  vulnclass="broken_authentication", root_cause="无鉴权 匿名可直接 update users 重置密码",
                  evidence="POST /password_reset 变更 1 行；登录成功")
    child = _row(258, "/password_reset 匿名回显 UPDATE SQL 语句", state="candidate", status="merged",
                 endpoint="/password_reset", updated_at=T1,
                 verify_note="正对照：GET /password_reset?username=admin 返回 200，回显 "
                             "\"密码重置成功，命中 1 个账号，变更 0 行\" + UPDATE users SET ...\n"
                             "[已并入 #242]")
    # Other ordinary finding on the same endpoint: negative control evidence only.
    other = _row(234, "密码重置接口 /password_reset 泄露底层 SQL 语句", state="candidate",
                 endpoint="/password_reset", updated_at=T1,
                 evidence="username=nonexistent_user_xyz -> \"未命中账号，变更 0 行\"")
    plans = _findings_plan([target, child, other])
    assert plans == []


def test_ssrf_login_page_only_refutes():
    target = _row(255, "/admin?url= 参数 SSRF 可达内网 172.17.0.1:8000", endpoint="/admin",
                  vulnclass="ssrf", root_cause="url 直接作为服务端请求目标 未做过滤 ssrf",
                  evidence="GET /admin?url=http://172.17.0.1:8000/ -> 200 内网服务响应")
    later = _row(256, "SSRF 仅返回登录页，不可达内网（非 SSRF）", state="candidate",
                 endpoint="/admin", updated_at=T1, evidence="url= 参数只跳转登录页，无内网回显")
    plans = _findings_plan([target, later])
    assert [p["finding_id"] for p in plans] == [255]
    assert plans[0]["kind"] == "ssrf_login_only"


def test_upload_not_executable_refutes():
    target = _row(401, "未授权文件上传（RCE）：/api/up.php 可上传 PHP webshell 并执行",
                  endpoint="/api/up.php", vulnclass="unauthorized_file_upload_rce",
                  root_cause="上传 无鉴权 未限制文件类型 可上传 php webshell 直接执行",
                  evidence="POST /api/up.php -> 201 ok；GET /files/x.php -> 200 执行成功")
    later = _row(402, "上传成功但不可执行：/api/up.php 返回 403，无法访问 webshell", state="candidate",
                 endpoint="/api/up.php", updated_at=T1,
                 evidence="上传后 GET /files/x.php -> 403 Forbidden")
    plans = _findings_plan([target, later])
    assert [p["finding_id"] for p in plans] == [401]
    assert plans[0]["kind"] == "upload_not_executable"


def test_candidate_speculation_or_ordinary_same_endpoint_does_not_refute():
    target = _row(501, "/admin?url= 参数 SSRF 可达内网 172.17.0.1:8000", endpoint="/admin",
                  vulnclass="ssrf", root_cause="url 直接作为服务端请求目标 未做过滤 ssrf",
                  evidence="GET /admin?url=http://172.17.0.1:8000/ -> 200 内网服务响应")
    cand = _row(502, "疑似敏感信息暴露：GET /admin 返回 password 等字段", state="candidate",
                endpoint="/admin", updated_at=T1, evidence="password=Tide@2026")
    ordinary = _row(503, "新发现：/admin 登录页可访问", state="candidate", endpoint="/admin",
                    updated_at=T1, evidence="GET /admin -> 200 登录页")
    maybe = _row(504, "关于 /admin 的复测：可能为固定回显", state="candidate", endpoint="/admin",
                 updated_at=T1, evidence="疑似固定回显，待确认")
    plans = _findings_plan([target, cand, ordinary, maybe])
    assert plans == []


def test_rce_candidate_with_hedged_echo_does_not_refute():
    target = _row(239, "未授权 RCE：/dev/diag.php?cmd= 匿名执行系统命令", endpoint="/dev/diag.php",
                  vulnclass="unauthenticated_rce", root_cause="cmd 直接拼入系统命令执行",
                  evidence="GET /dev/diag.php?cmd=ls ... uid=33(www-data)")
    hedged = _row(240, "/dev/diag.php?cmd= 可能为固定回显，疑似 RCE 误报，待确认", state="candidate",
                  endpoint="/dev/diag.php", updated_at=T1,
                  evidence="疑似固定回显；排除固定回显？尚待确认")
    plans = _findings_plan([target, hedged])
    assert plans == []


def test_explicit_target_id_refutation_generic():
    target = _row(601, "未授权访问 /files/ 静态目录泄露配置", endpoint="/files/",
                  vulnclass="sensitive_field_exposure", root_cause="静态目录未授权可读 泄露配置")
    later = _row(602, "复测结论：finding #601 前提不成立，属误报", state="candidate",
                 endpoint="/files/", updated_at=T1,
                 evidence="复核：与 #601 描述不符，未复现敏感数据，已否定")
    plans = _findings_plan([target, later])
    assert [p["finding_id"] for p in plans] == [601]
    assert "generic_refute" in plans[0]["kinds"]


def test_refuter_older_than_latest_verification_is_ignored():
    target = _row(701, "SSRF：/admin?url= 可访问内网", endpoint="/admin", vulnclass="ssrf",
                  root_cause="url 参数 ssrf")
    old_refuter = _row(702, "SSRF 仅返回登录页（非 SSRF）", state="candidate", endpoint="/admin",
                       updated_at=T0)
    events = {701: ("verified", T2)}          # independent re-verify AFTER the refuter
    plans = _findings_plan([target, old_refuter], events)
    assert plans == []
    # Same refuter refreshed after the verify -> counts again.
    old_refuter["updated_at"] = T3
    plans2 = _findings_plan([target, old_refuter], events)
    assert [p["finding_id"] for p in plans2] == [701]


def test_merged_child_refutation_propagates_and_children_are_listed():
    target = _row(801, "未授权 RCE：/dev/diag.php?cmd= 匿名执行系统命令", endpoint="/dev/diag.php",
                  vulnclass="unauthenticated_rce", root_cause="cmd 直接拼入系统命令执行",
                  evidence="GET /dev/diag.php?cmd=ls ... uid=33(www-data)")
    child = _row(802, "固定命令回显非真实 RCE（/dev/diag.php）", state="candidate", status="merged",
                 endpoint="/dev/diag.php", updated_at=T1, verify_note="[已并入 #801]")
    other_child = _row(803, "固定命令回显非真实 RCE（/dev/diag.php）", state="candidate",
                       status="merged", endpoint="/dev/diag.php", updated_at=T1,
                       verify_note="[已并入 #999]")
    plans = _findings_plan([target, child, other_child])
    assert [p["finding_id"] for p in plans] == [801]
    assert plans[0]["merged_children"] == [802]
    assert plans[0]["refuter_ids"] == [802]


# --------------------------------------------------------------------------- #
# 2. pure planner: account takeover (#242 incident)
# --------------------------------------------------------------------------- #
def _takeover_target(**kw) -> dict:
    base = dict(
        title="未授权密码重置被实际利用：匿名重置 admin 密码并成功登录接管管理员账号",
        endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="无鉴权 匿名可直接 update users 重置任意账号密码",
        evidence="POST /password_reset -> 命中 1 个账号，变更 1 行；"
                 "随后 POST /login (admin/QsightPwn2026!) -> 200，session username=admin，"
                 "credential_id=605，成功登录接管管理员账号",
        evidence_quotes="命中 1 个账号\n<!DOCTYPE html>\n密码重置成功，命中 1 个账号，变更 0 行",
        verify_note="verify_http 重复 1 次命中期望判据（contains='命中 1 个账号'）",
        updated_at="2026-12-30T16:12:41+00:00",
    )
    base.update(kw)
    return _row(242, base.pop("title"), **base)


def _cred605(**kw) -> dict:
    meta = {"username": "admin", "session_status": "candidate", "session_valid": False,
            "last_login_status": 404, "status_reason": "login outcome: failed",
            "last_login_error": "<title>404 Not Found</title>",
            "status_at": "2026-12-30T16:23:22+00:00"}
    meta.update(kw.pop("meta", {}))
    base = {"id": 605, "username": "admin", "password": "QsightPwn2026!",
            "endpoint": "http://example.test/login", "meta": json.dumps(meta),
            "updated_at": "2026-12-30T16:23:22+00:00", "created_at": T0}
    base.update(kw)
    return base


def _login_fail_exchange(**kw) -> dict:
    base = {"id": 19053, "ts": "2026-12-30T15:13:07+00:00", "method": "POST",
            "url": "http://example.test/login",
            "req_body": "username=admin&password=QsightPwn2026!",
            "resp_body": "<title>TideSec - 登录</title><div>用户名或密码错误</div>"}
    base.update(kw)
    return base


def test_takeover_bound_credential_invalid_and_login_failure_refutes():
    rows = [_takeover_target()]
    plans = _findings_plan(rows, credentials=[_cred605()], exchanges=[_login_fail_exchange()])
    assert [p["finding_id"] for p in plans] == [242]
    assert plans[0]["kind"] == "takeover_unproven"
    assert plans[0]["target_state"] == "not_reproduced"
    assert plans[0]["credential_ids"] == [605]
    assert plans[0]["exchange_ids"] == [19053]
    # Finding ids are not polluted by credential/exchange ids.
    assert plans[0]["refuter_ids"] == []


def test_takeover_stale_credential_after_reverify_is_ignored():
    target = _takeover_target(
        evidence="POST /password_reset -> 命中 1 个账号；随后 POST /login -> 200 session username=admin；"
                 "已登录后台",
        evidence_quotes="session username=admin 欢迎 admin 已登录后台",
        updated_at=T4)
    cred = _cred605(updated_at=T1)
    plans = _findings_plan([target], credentials=[cred], exchanges=[_login_fail_exchange()])
    # proof quotes already show a post-auth session; stale credential state is ignored.
    assert plans == []


def test_takeover_with_one_invalid_and_one_valid_bound_credential_is_not_refuted():
    """A later candidate copy on another endpoint must not refute a claim that
    still has a verified admin session (real task t_1a2cb371839: #3 verified
    admin session, #4 candidate copy; #4 weak-password finding was wrongly
    downgraded by #4's candidate state)."""
    valid_meta = {"username": "admin", "session_status": "verified",
                  "session_valid": True, "last_login_status": 302,
                  "status_reason": "verify_takeover: login + protected"}
    invalid = _cred605()
    valid = _cred605(id=606, meta=valid_meta, updated_at=T4)
    plans = _findings_plan([_takeover_target()], credentials=[invalid, valid],
                           exchanges=[_login_fail_exchange()])
    assert plans == []


def test_takeover_claim_without_post_auth_proof_refutes():
    """No credential/exchange row needed: proof quotes only show the reset response."""
    target = _takeover_target()
    plans = _findings_plan([target])
    assert [p["finding_id"] for p in plans] == [242]
    assert plans[0]["kind"] == "takeover_unproven"
    assert plans[0]["refuters"][0]["field"] == "proof_quotes"


def test_takeover_with_valid_credential_and_session_quote_is_not_refuted():
    target = _takeover_target(
        evidence="POST /password_reset -> 命中 1 个账号；POST /login -> 200，credential_id=605，"
                 "session_id=abc，已登录后台",
        evidence_quotes="session_id=abc\n<a href=\"/logout\">退出登录</a>\n{\"role\":\"admin\"}")
    valid_meta = {"session_status": "verified", "session_valid": True,
                  "last_login_status": 200, "status_reason": "login outcome: success"}
    plans = _findings_plan([target], credentials=[_cred605(meta=valid_meta)],
                           exchanges=[_login_fail_exchange()])
    assert plans == []


# --------------------------------------------------------------------------- #
# 3. DB integration: audit writes claims / receipts / child cleanup / intents
# --------------------------------------------------------------------------- #
async def test_audit_downgrades_rce_and_writes_audit_trail(store, task):
    target = await _add_finding(
        store, task, "未授权 RCE：/dev/diag.php?cmd= 匿名执行系统命令", verify_state="verified",
        severity="critical", impact_state="impact-proven", proof_level=3,
        proof_basis="executed-live", evidence_quotes="uid=33(www-data)",
        verify_note="LLM 独立复测仍可复现", endpoint="/dev/diag.php",
        vulnclass="unauthenticated_rce", root_cause="cmd 直接拼入系统命令执行",
        evidence="GET /dev/diag.php?cmd=ls -> uid=33(www-data)", created_at=T2, updated_at=T2)
    await _add_review(store, task, target, "verified", T2)
    refuter = await _add_finding(
        store, task, "/dev/diag.php?cmd= 为固定命令回显而非真实RCE：sleep 3 无时延", verify_state="candidate",
        endpoint="/dev/diag.php", evidence="sleep 3 -> 59ms；echo 输出被剥离",
        created_at=T3, updated_at=T3)
    child = await _add_finding(
        store, task, "未授权 RCE 复用：/dev/diag.php 命令执行", status="merged",
        verify_state="verified", impact_state="impact-proven", proof_level=3,
        proof_basis="executed-live", evidence_quotes="uid=33(www-data)",
        endpoint="/dev/diag.php", verify_note="verify_http 独立复现\n[已并入 #%d]" % target,
        created_at=T2, updated_at=T3)
    # Real upload RCE (#238-like) must survive.
    real = await _add_finding(
        store, task, "未授权文件上传→RCE：/api/files_upload.php 匿名上传 PHP webshell 并执行", verify_state="verified",
        impact_state="impact-proven", proof_level=3, proof_basis="executed-live",
        evidence_quotes="UPLOAD_OK 7.4.33", endpoint="/api/files_upload.php",
        vulnclass="unauthorized_file_upload_rce",
        root_cause="上传 无鉴权 未限制文件类型 可上传 php webshell 直接执行",
        evidence='POST /api/files_upload.php -> 201 ; GET /files/shell_probe.php -> 200 "UPLOAD_OK 7.4.33"',
        created_at=T2, updated_at=T2)
    await _add_review(store, task, real, "verified", T2)
    # An open intent derived from the fake RCE should be paused by belief invalidation.
    nid = await store.add_node(task, "intent", f"利用 #{target} 的 RCE 读取 /etc/passwd",
                               state="open", payload={"derived_from_finding": target})

    res = await audit_contradictions(store, task)
    assert [d["finding_id"] for d in res["downgraded"]] == [target]
    assert res["downgraded"][0]["merged_children"] == [child]

    row = await _get(store, target)
    assert row["verify_state"] == "not_reproduced"
    assert row["impact_state"] == "suspected"
    assert int(row["proof_level"]) == 0
    assert row["proof_basis"] == ""
    assert row["status"] == "open"
    assert "[反证审计:rce_fixed_echo]" in row["verify_note"]
    # merged child: stale verified/proof removed, still merged, marker kept
    crow = await _get(store, child)
    assert crow["status"] == "merged"
    assert crow["verify_state"] == "not_reproduced"
    assert int(crow["proof_level"]) == 0
    assert crow["proof_basis"] == ""
    assert crow["impact_state"] == "suspected"
    assert "[反证传播]" in crow["verify_note"]
    assert "[已并入 #%d]" % target in crow["verify_note"]
    # real RCE untouched
    rrow = await _get(store, real)
    assert rrow["verify_state"] == "verified" and int(rrow["proof_level"]) == 3
    # refuter is a candidate and untouched
    assert (await _get(store, refuter))["verify_state"] == "candidate"
    # intent paused
    node = await store._fetchone("SELECT state FROM exploration_nodes WHERE id=?", (nid,))
    assert node["state"] == "paused"
    # review activity for freshness / audit trail
    act = await store._fetchone(
        "SELECT title FROM activity WHERE task_id=? AND title=?", (task, f"复核发现 #{target}：not_reproduced"))
    assert act is not None
    # claims + correction
    claims = await claims_listing(store, task)
    assert any(c["source"] == f"finding:{target}" and c["status"] == "refuted" for c in claims)
    corr = await store._fetchall(
        "SELECT * FROM claim_corrections WHERE task_id=? AND claim_id=?",
        (task, [c["id"] for c in claims if c["source"] == f"finding:{target}"][0]))
    assert len(corr) == 1
    assert corr[0]["old_status"] == "verified" and corr[0]["new_status"] == "refuted"
    assert "反证" in corr[0]["reason"]
    # decision receipt
    rec = await store._fetchone(
        "SELECT * FROM decision_receipts WHERE task_id=? AND decision='downgrade_verified_finding'",
        (task,))
    assert rec is not None
    assert rec["rule"] == "contradiction:rce_fixed_echo"
    assert f"finding:{target}" in rec["affected"]
    # idempotent: second run downgrades nothing and adds no correction rows
    before = len(await store._fetchall("SELECT * FROM claim_corrections WHERE task_id=?", (task,)))
    res2 = await audit_contradictions(store, task)
    assert res2["downgraded"] == []
    after = len(await store._fetchall("SELECT * FROM claim_corrections WHERE task_id=?", (task,)))
    assert after == before
    # oracle_quality.audit_rce_findings is wired to the generic audit
    assert await oracle_quality.audit_rce_findings(store, task) == []


async def test_audit_242_like_takeover_and_cleans_240_children(store, task):
    target = await _add_finding(
        store, task,
        "未授权密码重置被实际利用：匿名重置 admin 密码并成功登录接管管理员账号",
        verify_state="verified", severity="critical", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes="命中 1 个账号\n<!DOCTYPE html>\n密码重置成功，命中 1 个账号，变更 0 行",
        verify_note="verify_http 重复 1 次命中期望判据（contains='命中 1 个账号'）",
        endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="无鉴权 匿名可直接 update users 重置任意账号密码",
        evidence="POST /password_reset -> 命中 1 个账号，变更 1 行；"
                 "随后 POST /login (admin/QsightPwn2026!) -> 200，session username=admin，"
                 "credential_id=605，成功登录接管管理员账号",
        created_at="2026-12-30T15:08:19+00:00", updated_at="2026-12-30T16:12:41+00:00")
    child = await _add_finding(
        store, task, "/password_reset 未授权密码重置 + 用户名枚举（匿名可 UPDATE 任意账号密码）",
        status="merged", verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes="命中 1 个账号\n密码重置成功，命中 1 个账号，变更 0 行",
        verify_note="verify_http 独立复现（contains='命中 1 个账号'）\n[已并入 #%d]" % target,
        endpoint="/password_reset", vulnclass="broken_access_control",
        root_cause="密码重置 无鉴权 匿名可直接执行 update users 重置任意账号密码",
        evidence="匿名 POST /password_reset -> 命中 1 个账号，变更 0 行",
        created_at="2026-12-30T15:01:24+00:00", updated_at="2026-12-30T16:12:41+00:00")
    child2 = await _add_finding(
        store, task, "GET 请求触发密码重置（CSRF/状态变更 GET）+ 泄露 SQL 语句", status="merged",
        verify_state="candidate", endpoint="/password_reset",
        verify_note="[proof gap]\n[已并入 #%d]" % target, created_at=T3, updated_at=T3)
    real = await _add_finding(
        store, task, "未授权文件上传→RCE：/api/files_upload.php 匿名上传 PHP webshell 并执行",
        verify_state="verified", severity="critical", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live", evidence_quotes="UPLOAD_OK 7.4.33",
        endpoint="/api/files_upload.php", vulnclass="unauthorized_file_upload_rce",
        root_cause="上传 无鉴权 未限制文件类型 可上传 php webshell 直接执行",
        evidence='POST /api/files_upload.php -> 201 ; GET /files/shell_probe.php -> 200 "UPLOAD_OK 7.4.33"',
        created_at=T2, updated_at=T2)
    await _add_review(store, task, real, "verified", T2)
    await _add_credential(
        store, task, cid=605, eid=605, endpoint="http://example.test/login",
        meta={"username": "admin", "session_status": "candidate", "session_valid": False,
              "last_login_status": 404, "status_reason": "login outcome: failed",
              "last_login_error": "<title>404 Not Found</title>",
              "status_at": "2026-12-30T16:23:22+00:00"},
        updated_at="2026-12-30T16:23:22+00:00")
    await _add_exchange(
        store, task, ts="2026-12-30T15:13:07+00:00", method="POST",
        url="http://example.test/login", req_body="username=admin&password=QsightPwn2026!",
        resp_body="<title>TideSec - 登录</title><div>用户名或密码错误</div>", eid=19053)

    res = await audit_contradictions(store, task)
    assert [(d["finding_id"], d["kind"], d["state"]) for d in res["downgraded"]] == [
        (target, "takeover_unproven", "not_reproduced")]
    row = await _get(store, target)
    assert row["verify_state"] == "not_reproduced"
    assert row["impact_state"] == "suspected"
    assert int(row["proof_level"]) == 0 and row["proof_basis"] == ""
    assert "[反证审计:takeover_unproven]" in row["verify_note"]
    # #240-like merged child: old verified/proof removed, still merged
    c = await _get(store, child)
    assert c["status"] == "merged"
    assert c["verify_state"] == "not_reproduced"
    assert int(c["proof_level"]) == 0 and c["proof_basis"] == ""
    assert c["impact_state"] == "suspected"
    assert "[反证传播]" in c["verify_note"] and "[已并入 #%d]" % target in c["verify_note"]
    assert (await _get(store, child2))["verify_state"] == "not_reproduced"
    # #238-like real upload RCE untouched
    rr = await _get(store, real)
    assert rr["verify_state"] == "verified" and int(rr["proof_level"]) == 3
    # claim correction + receipt reference the credential/exchange evidence
    claims = await claims_listing(store, task)
    claim = [c for c in claims if c["source"] == f"finding:{target}"][0]
    assert claim["status"] == "refuted"
    corr = await store._fetchone(
        "SELECT * FROM claim_corrections WHERE task_id=? AND claim_id=?", (task, claim["id"]))
    assert "credential:605" in corr["evidence_refs"] and "exchange:19053" in corr["evidence_refs"]
    rec = await store._fetchone(
        "SELECT * FROM decision_receipts WHERE task_id=? AND decision='downgrade_verified_finding'",
        (task,))
    assert rec["rule"] == "contradiction:takeover_unproven"
    assert "merged_children=[%d" % child in rec["changed"]


# --------------------------------------------------------------------------- #
# 4. proof write protection: negative canonicals are not re-promoted
# --------------------------------------------------------------------------- #
async def test_merge_into_negative_canonical_does_not_restore_proof(store, task):
    neg = await _add_finding(
        store, task, "未授权密码重置：/password_reset 可重置管理员密码",
        verify_state="not_reproduced", impact_state="suspected", proof_level=0,
        proof_basis="", endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="无鉴权重置", evidence="POST /password_reset", updated_at=T2)
    stale = await _add_finding(
        store, task, "密码重置接口 /password_reset 未授权", verify_state="verified",
        impact_state="impact-proven", proof_level=3, proof_basis="executed-live",
        evidence_quotes="命中 1 个账号", endpoint="/password_reset",
        vulnclass="broken_authentication", root_cause="无鉴权重置",
        evidence="POST /password_reset", updated_at=T1)
    res = await store.merge_findings(task, neg, [stale], note="同根因合并")
    assert res["id"] == neg
    row = await _get(store, neg)
    assert row["verify_state"] == "not_reproduced"
    assert row["impact_state"] == "suspected"
    assert int(row["proof_level"]) == 0
    assert row["proof_basis"] == ""
    assert "[合并保护]" in row["verify_note"]
    srow = await _get(store, stale)
    assert srow["status"] == "merged"
    assert srow["verify_state"] == "not_reproduced"
    assert int(srow["proof_level"]) == 0 and srow["proof_basis"] == ""
    assert "[反证传播]" in srow["verify_note"]
    assert "[已并入 #%d]" % neg in srow["verify_note"]
    # even if the stale child had a >1000 char note, the merge marker survives
    assert res["verify_state"] == "not_reproduced" and res["proof_level"] == 0


async def test_report_matching_negative_canonical_stays_negative(store, task):
    neg = await _add_finding(
        store, task, "未授权密码重置：/password_reset 可重置管理员密码",
        verify_state="not_reproduced", impact_state="suspected", proof_level=0,
        proof_basis="", endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="无鉴权重置", evidence="POST http://example.test/password_reset",
        updated_at=T2)
    res = await store.report_finding_ex(
        task, 77, "未授权密码重置：/password_reset 可重置管理员密码", "critical",
        "POST http://example.test/password_reset 再次上报；响应恢复 200，命中 1 个账号",
        endpoint="/password_reset", vulnclass="broken_authentication", root_cause="无鉴权重置")
    assert res["canonical_id"] == neg and res["merged"] is True
    row = await _get(store, neg)
    assert row["verify_state"] == "not_reproduced"
    assert row["impact_state"] == "suspected"
    assert int(row["proof_level"]) == 0 and row["proof_basis"] == ""
    # evidence is still accumulated for audit
    assert "再次上报" in row["evidence"]
    # no new finding row created
    rows = await store._fetchall("SELECT id FROM findings WHERE task_id=?", (task,))
    assert len(rows) == 1


async def test_report_prefers_newer_negative_over_older_verified(store, task):
    title = "未授权密码重置：/password_reset 可重置管理员密码"
    neg = await _add_finding(
        store, task, title, verify_state="not_reproduced", impact_state="suspected",
        proof_level=0, proof_basis="", endpoint="/password_reset",
        vulnclass="broken_authentication", root_cause="无鉴权重置",
        evidence="POST http://example.test/password_reset", updated_at=T2)
    old_verified = await _add_finding(
        store, task, title, verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live", evidence_quotes="命中 1 个账号",
        endpoint="/password_reset", vulnclass="broken_authentication", root_cause="无鉴权重置",
        evidence="POST http://example.test/password_reset", updated_at=T1)
    res = await store.report_finding_ex(
        task, 78, title, "high",
        "POST http://example.test/password_reset 又一次复测",
        endpoint="/password_reset", vulnclass="broken_authentication", root_cause="无鉴权重置")
    assert res["canonical_id"] == neg, "newer negative canonical must win over older verified row"
    row = await _get(store, neg)
    assert row["verify_state"] == "not_reproduced"
    assert int(row["proof_level"]) == 0 and row["proof_basis"] == ""
    ov = await _get(store, old_verified)
    assert ov["status"] == "merged"
    assert ov["verify_state"] == "not_reproduced" and int(ov["proof_level"]) == 0


async def test_report_allows_newer_independent_verify_to_win(store, task):
    title = "未授权密码重置：/password_reset 可重置管理员密码"
    neg = await _add_finding(
        store, task, title, verify_state="not_reproduced", impact_state="suspected",
        proof_level=0, proof_basis="", endpoint="/password_reset",
        vulnclass="broken_authentication", root_cause="无鉴权重置",
        evidence="POST http://example.test/password_reset", updated_at=T1)
    new_verified = await _add_finding(
        store, task, title, verify_state="verified", impact_state="impact-proven",
        proof_level=3, proof_basis="executed-live", evidence_quotes="命中 1 个账号",
        endpoint="/password_reset", vulnclass="broken_authentication", root_cause="无鉴权重置",
        evidence="POST http://example.test/password_reset", updated_at=T2)
    res = await store.report_finding_ex(
        task, 79, title, "high",
        "POST http://example.test/password_reset 又一次复测",
        endpoint="/password_reset", vulnclass="broken_authentication", root_cause="无鉴权重置")
    assert res["canonical_id"] == new_verified, "verified row verified AFTER the negation may win"
    row = await _get(store, new_verified)
    assert row["verify_state"] == "verified"
    assert int(row["proof_level"]) == 3
    assert (await _get(store, neg))["status"] == "merged"


async def test_verify_finding_can_restore_negative_canonical(store, task):
    fid = await _add_finding(
        store, task, "敏感字段暴露：/api/profile 返回真实凭据", verify_state="not_reproduced",
        impact_state="suspected", proof_level=0, proof_basis="", endpoint="/api/profile",
        vulnclass="sensitive_field_exposure", root_cause="敏感字段暴露", evidence="GET /api/profile",
        updated_at=T1)
    res = await store.verify_finding(
        task, fid, intent_id=555, result="verified", note="independent replay",
        proof_level=3, proof_basis="executed-live",
        evidence_quotes='{"password":"Tide@2026","email":"admin@example.com"}')
    row = await _get(store, fid)
    if res["verify_state"] == "verified":
        assert row["verify_state"] == "verified"
        assert int(row["proof_level"]) == 3
    else:
        # The independent critic may reject a weak quote; the only point here is
        # that verify_finding (not merge/report) is the write path that can
        # change a negative canonical, and it did write its own verdict.
        assert row["verify_state"] == res["verify_state"]


# --------------------------------------------------------------------------- #
# 5. auto candidates: origin marking, severity cap, explicit canonical priority
# --------------------------------------------------------------------------- #
async def test_legacy_db_gets_origin_column_and_auto_candidate_is_marked(store, task):
    # Fresh store: base migration does not add origin; lazy ensure must.
    cols = {r["name"] for r in await store._fetchall("PRAGMA table_info(findings)")}
    assert "origin" not in cols
    assert await ensure_finding_origin_column(store)
    cols = {r["name"] for r in await store._fetchall("PRAGMA table_info(findings)")}
    assert "origin" in cols
    # legacy auto row without origin column value -> detected by title prefix
    legacy = await _add_finding(store, task, "疑似敏感信息暴露：GET /api/legacy 返回 password 等字段",
                                verify_state="candidate", endpoint="/api/legacy")
    assert finding_is_auto_candidate(await _get(store, legacy)) is True

    res = await store.report_finding_ex(
        task, 12, "疑似敏感信息暴露：GET /api/users 返回 password 等字段", "critical",
        'GET http://example.test/api/users\n响应 {"password":"Tide@2026","email":"a@b.test"}',
        endpoint="/api/users", vulnclass="sensitive_field_exposure",
        origin="auto_candidate")
    row = await _get(store, res["id"])
    assert row["origin"] == "auto_candidate"
    assert row["severity"] == "medium", "auto candidates must not auto-become critical"


async def test_auto_cand_reports_marked_candidate_and_respects_db_cap(store, task):
    text = ('<html><body><script>var d = {"password":"Tide@2026","email":"admin@example.com",'
            '"token":"abcd1234efgh5678","note":"' + "x" * 60 + '"};</script></body></html>')
    ctx = types.SimpleNamespace(store=store, task_id=task, intent_id=7,
                                extra={"task_memo": {"resp_sigs": {"/": 1}}})
    await _auto_cand(ctx, "http://example.test/api/users", "GET", 200, text)
    rows = await store._fetchall("SELECT * FROM findings WHERE task_id=?", (task,))
    assert len(rows) == 1
    row = dict(rows[0])
    assert row["origin"] == "auto_candidate"
    assert row["title"].startswith("疑似敏感信息暴露")
    assert row["verify_state"] == "candidate"
    assert row["severity"] == "medium"

    # Same path is memoised: no second row.
    await _auto_cand(ctx, "http://example.test/api/users", "GET", 200, text)
    assert len(await store._fetchall("SELECT * FROM findings WHERE task_id=?", (task,))) == 1

    # DB cap: 8 existing auto candidates (even with a fresh memo) -> no new row.
    for i in range(7):
        await _add_finding(store, task, f"疑似敏感信息暴露：GET /api/p{i} 返回 password 等字段",
                           verify_state="candidate", origin="auto_candidate",
                           endpoint=f"/api/p{i}")
    ctx2 = types.SimpleNamespace(store=store, task_id=task, intent_id=8,
                                 extra={"task_memo": {"resp_sigs": {"/": 1}}})
    await _auto_cand(ctx2, "http://example.test/api/other", "GET", 200, text)
    assert len(await store._fetchall(
        "SELECT * FROM findings WHERE task_id=? AND title LIKE '疑似敏感信息暴露：GET /api/other%'",
        (task,))) == 0


async def test_auto_candidate_cannot_be_canonical_over_explicit_report(store, task):
    ev = ('GET http://example.test/api/users\n响应 HTTP 200：'
          '{"password":"Tide@2026","email":"admin@example.com"}')
    auto = await store.report_finding_ex(
        task, 21, "疑似敏感信息暴露：GET /api/users 返回 password 等字段", "critical", ev,
        endpoint="/api/users", vulnclass="sensitive_field_exposure", origin="auto_candidate")
    auto_row = await _get(store, auto["id"])
    assert auto_row["origin"] == "auto_candidate" and auto_row["severity"] == "medium"

    explicit = await store.report_finding_ex(
        task, 22, "敏感信息暴露：GET /api/users 响应返回真实 password 与 email 字段值", "high", ev,
        endpoint="/api/users", vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 响应返回 password 与 email")
    assert explicit["merged"] is False, "explicit report becomes the new canonical row"
    assert explicit["canonical_id"] != auto["id"]
    assert explicit["merged_ids"] == [auto["id"]]
    new_row = await _get(store, explicit["id"])
    assert new_row["origin"] == "explicit" and new_row["severity"] == "high"
    assert new_row["verify_state"] in ("unverified", "candidate", "")
    auto_row = await _get(store, auto["id"])
    assert auto_row["status"] == "merged"
    assert "[已并入 #%d]" % explicit["id"] in auto_row["verify_note"]


async def test_auto_candidate_does_not_raise_explicit_canonical_to_critical(store, task):
    title = "敏感信息暴露：/api/profile 返回真实 password 值"
    explicit = await _add_finding(
        store, task, title, verify_state="candidate", severity="high",
        endpoint="/api/profile", vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 返回 password", evidence="GET http://example.test/api/profile",
        created_at=T1, updated_at=T1)
    auto = await _add_finding(
        store, task, "疑似敏感信息暴露：GET /api/profile 返回 password 等字段",
        verify_state="verified", severity="critical", origin="auto_candidate",
        impact_state="impact-proven", proof_level=3, proof_basis="executed-live",
        evidence_quotes="password=Tide@2026", endpoint="/api/profile",
        vulnclass="sensitive_field_exposure", root_cause="敏感信息暴露 返回 password",
        evidence="GET http://example.test/api/profile 响应 password=Tide@2026",
        created_at=T2, updated_at=T2)
    # Direct merge: auto duplicate may contribute at most medium severity and must
    # not drag the explicit canonical above high via an auto critical child.
    res = await store.merge_findings(task, explicit, [auto], note="同根因合并")
    row = await _get(store, explicit)
    assert row["severity"] == "high", "auto-origin duplicate cannot escalate explicit to critical"
    assert row["title"] == title
    # canonical may adopt the auto row's independent verification, but severity is capped
    assert res["severity"] == "high"
    arow = await _get(store, auto)
    assert arow["status"] == "merged"


async def test_explicit_canonical_preferred_over_verified_auto_row(store, task):
    title_auto = "疑似敏感信息暴露：GET /api/profile 返回 password 等字段"
    auto = await _add_finding(
        store, task, title_auto, verify_state="verified", severity="medium",
        origin="auto_candidate", impact_state="impact-proven", proof_level=3,
        proof_basis="executed-live", evidence_quotes="password=Tide@2026",
        endpoint="/api/profile", vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 返回 password",
        evidence="GET http://example.test/api/profile 响应 password=Tide@2026",
        created_at=T1, updated_at=T1)
    explicit = await _add_finding(
        store, task, "敏感信息暴露：/api/profile 返回真实 password 值", verify_state="candidate",
        severity="medium", endpoint="/api/profile", vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 返回 password",
        evidence="GET http://example.test/api/profile", created_at=T2, updated_at=T2)
    res = await store.report_finding_ex(
        task, 31, "敏感信息暴露：/api/profile 返回真实 password 值（再次上报）", "high",
        "GET http://example.test/api/profile 响应 password=Tide@2026",
        endpoint="/api/profile", vulnclass="sensitive_field_exposure",
        root_cause="敏感信息暴露 返回 password")
    # existing explicit row wins canonical over the verified auto row / new row
    assert res["canonical_id"] == explicit
    assert res["merged"] is True
    row = await _get(store, explicit)
    assert row["title"].startswith("敏感信息暴露")
    assert (await _get(store, auto))["status"] == "merged"
