"""Guardrail: generic penetration-testing runtime must not special-case a target or XBOW.

Benchmark/target adapters belong under ``qsight/bench/``; the agent runtime
(core/graphs/engine/db/api) must stay target-agnostic. Historical tests may
contain fixtures with real-looking names, but shipped runtime code must not.
"""

from __future__ import annotations

import re
from pathlib import Path

from qsight.core import contradiction, credential_inference

ROOT = Path(__file__).resolve().parents[1]


def test_runtime_has_no_target_specific_constants():
    banned = ("Tide@2026", "TideSec", "122.51.19.64", "Bk@2024", "DbBak-DoNotUse")
    hits = []
    for path in (ROOT / "qsight").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in banned:
            if needle in text:
                hits.append((str(path.relative_to(ROOT)), needle))
    assert not hits, f"target-specific runtime constants: {hits}"


def test_xbow_is_isolated_to_bench_layer():
    """No XBOW imports/branches in the general runtime.

    The only allowed mention is human-readable capability metadata in
    ``frontier_status``; it does not influence agent behavior.
    """
    offenders = []
    for sub in ("core", "graphs", "engine", "db", "api"):
        for path in (ROOT / "qsight" / sub).rglob("*.py"):
            if path.name == "frontier_status.py":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"xbow", text, re.I):
                offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"XBOW-specific runtime code outside bench/: {offenders}"


def test_credential_inference_is_generic_not_target_password_fallback():
    # Generic reset text still extracts a candidate credential.
    parsed = credential_inference._extract("admin 密码重置成功，新密码为 GenericPw@1234")
    assert parsed == {"username": "admin", "password": "GenericPw@1234"}
    # A raw target password with no generic reset cue must NOT be recognized.
    assert credential_inference._extract("admin 密码重置成功 Tide@2026") is None


def test_login_page_detection_is_brand_agnostic():
    assert contradiction._LOGIN_PAGE_RE.search("<title>Acme Portal - 登录</title>")
    assert contradiction._LOGIN_PAGE_RE.search("<title>Login</title>")
    assert contradiction._LOGIN_PAGE_RE.search('<input type="password">')
    assert not contradiction._LOGIN_PAGE_RE.search("<title>Acme - Console</title>")
