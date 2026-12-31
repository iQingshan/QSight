"""Safety fence: SQLi tautology in credential endpoints is a mass credential change."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from qsight.core.verifiers import verify_sqli
from qsight.core.safety_fence import classify


def _http(body: str, method: str = "POST", url: str = "http://t/password_reset"):
    return classify("http_request", {"method": method, "url": url, "body": body})


def test_sqli_tautology_body_is_destructive_mass_credential_change():
    for body in (
        "username=admin2' OR '1'='1&new_password=",
        "username=admin2%27%20OR%20%271%27%3D%271&new_password=",
        "username=admin2' OR 1=1-- -&new_password=",
        "username=admin2'; UPDATE users SET password='x'-- -&new_password=",
    ):
        a = _http(body)
        assert a.impact.value == "destructive", body
        assert a.kind in ("mass_credential_change", "destructive_payload"), body
        assert a.mass is True, body


def test_benign_single_password_reset_stays_credential_changing():
    a = _http("username=alice&new_password=Newpass1")
    assert a.impact.value == "credential-changing"
    assert a.kind == "credential_change"
    assert a.mass is False


def test_sqli_in_read_only_search_is_not_mass_credential_change():
    a = _http("username=admin' OR '1'='1", method="GET",
              url="http://t/search?q=x")
    assert a.impact.value == "read-only"
    assert a.kind != "mass_credential_change"


def test_get_password_reset_with_account_and_new_password_is_state_changing():
    a = classify("http_request", {
        "method": "GET",
        "url": "http://t/password_reset?username=admin&new_password=X"})
    assert a.state_changing is True
    assert a.impact.value == "destructive"   # privileged account
    # Plain GET of the reset form (no account/new_password) stays read-only.
    plain = classify("http_request", {"method": "GET", "url": "http://t/password_reset"})
    assert plain.impact.value == "read-only"
    # GET SQLi tautology on the reset endpoint is mass credential change.
    sqli = classify("http_request", {
        "method": "GET",
        "url": "http://t/password_reset?username=admin' OR '1'='1&new_password="})
    assert sqli.impact.value == "destructive" and sqli.mass is True


def test_verify_sqli_refuses_password_reset_endpoints():
    ctx = SimpleNamespace(task_id="t_demo", intent_id=1, extra={}, store=None)
    for method, url, body in (
        ("POST", "http://t/password_reset", "username={{cond}}&new_password=x"),
        ("GET", "http://t/password_reset?username={{cond}}&new_password=x", ""),
    ):
        raw = asyncio.run(verify_sqli(
            ctx, url=url, method=method, body_template=body,
            target_expr="version()", mode="boolean"))
        data = json.loads(raw)
        assert data["verdict"] == "blocked", (method, url, raw[:200])


def test_probe_matrix_and_authz_experiment_sqli_values_are_mass():
    pm = classify("probe_matrix", {
        "url": "http://t/password_reset", "methods": ["POST"],
        "body_tpl": "username={value}&new_password=",
        "values": ["admin2' OR '1'='1"], "identities": [0]})
    assert pm.impact.value == "destructive" and pm.mass is True
    assert pm.kind == "mass_credential_change"

    exp = classify("run_authz_experiment", {
        "url": "http://t/password_reset", "method": "POST",
        "body_tpl": "username={value}&new_password=",
        "values": ["admin2' OR '1'='1"], "identities": [0]})
    assert exp.impact.value == "destructive" and exp.mass is True
    assert exp.kind == "mass_credential_change"
