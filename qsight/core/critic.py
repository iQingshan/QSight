"""Deterministic critic / self-check for findings and a persisted review queue.

The critic is deliberately *offline*: it never sends requests and its verdict
depends only on the finding record (plus optional claim/oracle/observation
fields supplied by a caller).  It challenges four things:

* claim/oracle quality -- did the finding state a discriminating oracle, or did
  it merely treat a status code / a response difference as proof?
* protocol/parameter plausibility -- impossible HTTP status codes, missing
  parameters, timing claims without a baseline, reflection mistaken for XSS;
* evidence sufficiency -- the unified proof gate, proof basis and quote size;
* contradictions -- a negative observation (401/403/404, access denied, a
  failed login, explicit refutation) paired with an affirmative finding claim.

A *fatal* issue (a direct contradiction, an explicitly hollow status-only
oracle, or a claimed verified state without proof) blocks automatic promotion.
Ordinary quality warnings are returned for inspection but do not rewrite proof.

Retraction workflow
-------------------
``request_retraction`` / ``request_downgrade`` never rewrite a finding by
themselves: they append an idempotent pending request to the per-task review
queue (stored as a JSON document in ``settings``; no schema migration).  A
reviewer approves or rejects it with :func:`resolve_review`.  Approval changes
only ``verify_state`` / ``impact_state`` / ``verify_note`` -- the stored
``proof_level``, ``proof_basis``, ``evidence_quotes`` and ``counterevidence``
are kept intact as the audit trail.  The write is guarded by the store's
normal write lock.

``FindingsRepo.verify_finding`` calls :func:`critique_finding`.  Only fatal
issues can turn a requested ``verified`` into ``suspect``; the automatic
downgrade is recorded as an already-decided review so no silent state change
is lost.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from qsight.core import proof_gate

QUEUE_KEY_PREFIX = "critic.reviews.v1."
CRITIC_NOTE_PREFIX = "[critic]"
_RETRACTION_STATES = frozenset({"not_reproduced", "suspect", "discarded"})
_ACTIONS = frozenset({"retraction", "downgrade"})

# --------------------------------------------------------------------------- #
# Text / field helpers
# --------------------------------------------------------------------------- #

_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "claim": ("claim", "title"),
    "title": ("title", "claim"),
    "evidence": ("evidence",),
    "evidence_quotes": ("evidence_quotes", "quotes"),
    "oracle": ("oracle",),
    "positive": ("positive", "positive_control"),
    "negative": ("negative", "negative_control"),
    "counterevidence": ("counterevidence",),
    "verify_note": ("verify_note",),
    "verify_state": ("verify_state",),
    "impact_state": ("impact_state",),
    "proof_level": ("proof_level",),
    "proof_basis": ("proof_basis",),
    "protocol": ("protocol",),
    "parameters": ("parameters", "params"),
    "observed": ("observed",),
    "expected": ("expected",),
}

_LABEL_RE = {
    "oracle": re.compile(r"(?:^|\n)\s*oracle\s*[:：]\s*(.+)", re.I),
    "positive": re.compile(r"(?:^|\n)\s*(?:正对照|positive(?:_control)?)\s*[:：]\s*(.+)", re.I),
    "negative": re.compile(r"(?:^|\n)\s*(?:负对照|negative(?:_control)?)\s*[:：]\s*(.+)", re.I),
}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple, set)):
        return "\n".join(_text(x) for x in value)
    if isinstance(value, Mapping):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def _field(finding: Any, key: str) -> Any:
    names = _FIELD_ALIASES.get(key, (key,))
    for name in names:
        value: Any = None
        if isinstance(finding, Mapping):
            if name in finding:
                value = finding.get(name)
        else:
            value = getattr(finding, name, None)
        if value not in (None, ""):
            return value
    return ""


def _level(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _labeled(text: str, kind: str) -> str:
    match = _LABEL_RE[kind].search(text or "")
    return match.group(1).strip() if match else ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _issue(code: str, category: str, severity: str, message: str, *,
           fatal: bool = False, **extra: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "code": code,
        "category": category,
        "severity": "critical" if fatal else severity,
        "fatal": bool(fatal),
        "message": message,
    }
    item.update(extra)
    return item


def _normalise(finding: Any, overrides: Mapping[str, Any]) -> dict[str, Any]:
    """Build a plain dict view, with keyword overrides taking precedence."""
    def get(key: str) -> Any:
        if key in overrides and overrides[key] is not None:
            return overrides[key]
        return _field(finding, key)

    title = _text(get("title") or get("claim"))
    evidence = _text(get("evidence"))
    quotes = _text(get("evidence_quotes"))
    note = _text(get("verify_note"))
    oracle = _text(get("oracle")) or _labeled(note, "oracle")
    positive = _text(get("positive")) or _labeled(note, "positive")
    negative = _text(get("negative")) or _labeled(note, "negative")
    finding_id = overrides.get("finding_id")
    if finding_id in (None, ""):
        finding_id = _field(finding, "id") or _field(finding, "finding_id")
    return {
        "id": finding_id or None,
        "title": title,
        "evidence": evidence,
        "evidence_quotes": quotes,
        "oracle": oracle,
        "positive": positive,
        "negative": negative,
        "counterevidence": _text(get("counterevidence")),
        "verify_note": note,
        "verify_state": _text(get("verify_state")).strip().lower(),
        "impact_state": _text(get("impact_state")).strip().lower(),
        "proof_level": _level(get("proof_level")),
        "proof_basis": _text(get("proof_basis")).strip().lower(),
        "protocol": _text(get("protocol")),
        "parameters": get("parameters"),
        "observed": _text(get("observed")),
        "expected": _text(get("expected")),
    }


# --------------------------------------------------------------------------- #
# Pattern library
# --------------------------------------------------------------------------- #

# Contextual HTTP status extraction.  Bare numbers such as "port 8080" or
# "200 bytes" are intentionally not treated as statuses.
_STATUS_RE = re.compile(
    r"(?:HTTP(?:/\d(?:\.\d+)?)?\s+|\bstatus(?:\s*code)?\s*[:=]\s*|"
    r"状态(?:码)?\s*[:：]?\s*|(?:返回|响应|->|=>|→)\s*[:：]?\s*)(\d{3})\b",
    re.I,
)
_HTTP_VERSION_RE = re.compile(r"\bHTTP/(\d+)(?:\.(\d+))?\b", re.I)
_NEGATIVE_STATUS_RE = re.compile(r"(?<![\d.])(?:401|403|404|405|429)(?![\d.])")
_SUCCESS_STATUS_RE = re.compile(r"(?<![\d.])(?:2\d\d|30[12378])(?![\d.])")
_NEGATIVE_TEXT_RE = re.compile(
    r"(?:unauthori[sz]ed|forbidden|access\s+denied|permission\s+denied|"
    r"not\s+found|login\s+fail(?:ed|ure)?|authentication\s+fail(?:ed|ure)?|"
    r"invalid\s+(?:credentials?|password)|wrong\s+password|"
    r"unsuccessful|not\s+successful|"
    r"密码错误|账号(?:或密码)?错误|登录失败|认证失败|未授权|无权限|拒绝访问|"
    r"请求被拒绝|操作失败|没有权限)",
    re.I,
)
_SUCCESS_TEXT_RE = re.compile(
    r"(?:登录成功|认证成功|\bsuccess(?:ful|fully)?\b|flag\{|command\s+executed|"
    r"uid=0\(root\)|root:x:0:0|set-cookie\s*:|HTTP/\d(?:\.\d)?\s+2\d\d|"
    r"HTTP/\d(?:\.\d)?\s+30[12378])",
    re.I,
)
_REFUTATION_RE = re.compile(
    r"(?:未复现|无法复现|不可复现|未能复现|误报|证伪|不是漏洞|否定|"
    r"not\s+reproduced|not[_\s-]?reproducible|false\s+positive|refuted|"
    r"contradict(?:ed|s|ion)?|could\s+not\s+reproduce)",
    re.I,
)
_STATUS_ONLY_ORACLE_RE = re.compile(
    r"(?:(?:单凭|仅凭|仅靠|仅以|只看|仅仅因为|只凭)"
    r"[^\n。；;，,]{0,16}?(?:200|状态码|响应码|响应不同|响应差异|返回不同)"
    r"[^\n。；;]{0,20}?(?:就|便|即|足以|说明|证明|判定|认定)|"
    r"(?:(?:status(?:\s*code)?\s*(?:of\s*)?)?200|HTTP\s*200|状态码\s*200)"
    r"\s*(?:alone|by\s+itself|itself|only)\b[^\n.;]{0,30}?"
    r"(?:proves?|indicates?|means?|sufficient|enough)|"
    r"(?:\b(?:status\s*code|HTTP\s*status|response\s*code)\b[^\n.;]{0,20}?"
    r"\b(?:alone|by\s+itself|only)\b[^\n.;]{0,20}?"
    r"\b(?:proves?|indicates?|means?|sufficient|enough))|"
    r"(?:(?<!\d)200(?!\d)|状态码\s*200|status(?:\s*code)?\s*200)\s*"
    r"(?:means|proves|indicates|就说明|就证明|即可说明|即可证明|即说明|即证明|"
    r"足以证明|足以说明|说明|证明|意味着)"
    r"[^\n。；;，,]{0,20}?(?:漏洞|成功|未授权|越权|管理员|RCE|注入|存在|"
    r"vulnerab\w*|admin|auth\w*|success|injection)|"
    r"(?:(?:only|merely)\s+(?:a\s+)?(?:200|http\s+200|status\s*(?:code)?(?:\s*200)?)"
    r"\b[^\n.;]{0,25}?\b(?:proves?|indicates?|means?|sufficient|enough))|"
    r"(?:(?:只要|仅|仅凭|单凭)\s*(?:返回|看到|出现)?\s*(?:200|状态码)"
    r"[^\n。；;，,]{0,16}?(?:就|即|便|足以|直接)(?:说明|证明|判定|认定|算|是)))",
    re.I,
)
_NON_DISCRIMINATING_ORACLE_RE = re.compile(
    r"(?:响应不同|响应有差异|存在差异|返回不同|response\s+differs?|"
    r"different\s+responses?|same\s+response\s+repeated|重复请求响应相同)"
    r"[^\n。；;]{0,24}?(?:所以|即|就是|说明|证明|足以|means|proves|indicates)",
    re.I,
)
_REFLECTION_ONLY_RE = re.compile(
    r"(?:(?:payload|载荷|输入|参数)[^\n。；;]{0,20}?(?:被)?(?:反射|回显|reflected)"
    r"|(?:反射|回显|reflected)[^\n。；;]{0,20}?(?:payload|载荷|输入|脚本|script|HTML))",
    re.I,
)
_EXECUTION_RE = re.compile(
    r"(?:<script[^>]*>|alert\s*\(|dialog\s*\(|prompt\s*\(|onerror\s*=|"
    r"执行(?:了)?(?:脚本|JS|JavaScript)|executed\s+(?:script|js)|"
    r"浏览器(?:执行|弹窗|触发)|javascript\s+executed)",
    re.I,
)
_TIMING_RE = re.compile(r"(?:time[\s-]*based|时间盲|盲注.*(?:时间|sleep)|SLEEP\s*\(|pg_sleep|WAITFOR\s+DELAY)", re.I)
_BASELINE_RE = re.compile(r"(?:基线|baseline|对照|control|delta|差值|中位|median|重复|repeat|samples?|Δ)", re.I)


# --------------------------------------------------------------------------- #
# Individual checks
# --------------------------------------------------------------------------- #

def _check_proof_quality(row: dict[str, Any], claimed: bool) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    quotes = row["evidence_quotes"]
    level = int(row["proof_level"] or 0)
    if claimed and not proof_gate.proof_sufficient(level, quotes):
        issues.append(_issue(
            "insufficient_proof", "evidence_sufficiency", "high",
            "A verified/impact claim requires proof_level>=3 and non-empty evidence_quotes.",
            fatal=True, proof_level=level, has_quotes=bool(str(quotes).strip()),
        ))
    if claimed and row["proof_basis"] == "static-analysis-unexecuted":
        issues.append(_issue(
            "non_executed_proof_basis", "evidence_sufficiency", "high",
            "Static analysis without execution cannot support a verified finding.",
            fatal=True, proof_basis=row["proof_basis"],
        ))
    if claimed and level >= 3 and str(quotes).strip():
        stripped = str(quotes).strip()
        # Multi-line quote bundles: require at least one non-trivial line.
        lines = [line.strip() for line in stripped.splitlines() if line.strip()]
        if not any(len(line) >= 4 for line in lines):
            issues.append(_issue(
                "proof_quote_too_short", "evidence_sufficiency", "medium",
                "Evidence quotes are too short to be independently meaningful.",
                quote_chars=len(stripped),
            ))
        if row["evidence"] and not any(
            line and (line in row["evidence"] or row["evidence"] in line)
            for line in lines
        ):
            issues.append(_issue(
                "quote_not_in_finding_evidence", "evidence_sufficiency", "low",
                "Stored quotes do not appear in the finding evidence text; ensure they "
                "are bound to a real exchange/fact.",
            ))
    if claimed and row["impact_state"] == "impact-proven":
        try:
            login_only = proof_gate.credential_login_only(row)
        except Exception:  # noqa: BLE001 - critic must never fail the verifier
            login_only = False
        if login_only:
            issues.append(_issue(
                "credential_impact_overclaim", "evidence_sufficiency", "high",
                "Login success proves the weak credential (vulnerable), not "
                "authenticated business impact (impact-proven).",
            ))
    return issues


def _check_claim_oracle(row: dict[str, Any], claimed: bool) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    oracle = row["oracle"].strip()
    note = row["verify_note"]
    if claimed and not oracle:
        if re.search(r"(?:oracle|判据|因果)", note, re.I):
            oracle = note  # free-form oracle embedded in the review note
        else:
            issues.append(_issue(
                "missing_independent_oracle", "claim_oracle", "high",
                "No oracle explains why the observed difference is caused by this "
                "vulnerability rather than a benign/alternative explanation.",
            ))
    if oracle:
        if _STATUS_ONLY_ORACLE_RE.search(oracle):
            issues.append(_issue(
                "status_code_only_oracle", "claim_oracle", "high",
                "A status code or bare response difference is not a vulnerability "
                "oracle; provide a positive/negative control tied to the claimed cause.",
                fatal=True,
            ))
        elif _NON_DISCRIMINATING_ORACLE_RE.search(oracle):
            issues.append(_issue(
                "non_discriminating_oracle", "claim_oracle", "high",
                "The oracle only says responses differ; it does not exclude benign "
                "causes or establish the claimed vulnerability.",
            ))
    if claimed and not row["positive"]:
        issues.append(_issue(
            "missing_positive_control", "claim_oracle", "medium",
            "No positive control is recorded for the claimed behaviour.",
        ))
    if claimed and not row["negative"]:
        issues.append(_issue(
            "missing_negative_control", "claim_oracle", "medium",
            "No same-shape negative control is recorded to rule out a generic error/"
            "login-page/response-shape difference.",
        ))
    return issues


def _negative_observation(text: str) -> bool:
    return bool(_NEGATIVE_STATUS_RE.search(text) or _NEGATIVE_TEXT_RE.search(text))


def _positive_observation(text: str) -> bool:
    return bool(_SUCCESS_STATUS_RE.search(text) or _SUCCESS_TEXT_RE.search(text))


def _check_contradictions(row: dict[str, Any], claimed: bool) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    primary = "\n".join(x for x in (row["evidence"], row["evidence_quotes"]) if x)
    counter = row["counterevidence"]
    try:
        login_success = proof_gate.has_login_success_evidence(
            "\n".join((row["title"], row["evidence"], row["evidence_quotes"]))
        )
    except Exception:  # noqa: BLE001
        login_success = False

    def transient(text: str) -> bool:
        if not login_success:
            return False
        try:
            return bool(proof_gate.transient_auth_failure(text))
        except Exception:  # noqa: BLE001
            return False

    if claimed and primary and _negative_observation(primary) and not _positive_observation(primary):
        if not transient(primary):
            issue = _issue(
                "negative_observation_contradicts_claim", "contradiction", "high",
                "The observed evidence reports an authentication/permission/not-found "
                "failure without any successful observation, contradicting the "
                "affirmative finding claim.",
                fatal=True,
            )
            issue["retract"] = True
            issues.append(issue)
    if claimed and counter.strip() and not transient(counter):
        if _NEGATIVE_TEXT_RE.search(counter) or _REFUTATION_RE.search(counter):
            issue = _issue(
                "counterevidence_refutes_claim", "contradiction", "high",
                "Recorded counterevidence directly refutes or failed to reproduce the "
                "claim; it cannot remain verified without addressing that refutation.",
                fatal=True,
            )
            issue["retract"] = True
            issues.append(issue)
    # A recorded negative control must not itself be presented as the positive
    # observation.  Keep this check strict (explicit denial only) so a normal
    # "negative control = 401/403" note is never mistaken for a refutation.
    if claimed and row["observed"] and not _positive_observation(row["observed"]):
        if _negative_observation(row["observed"]) and not transient(row["observed"]):
            issue = _issue(
                "observed_result_mismatch", "contradiction", "high",
                "The supplied observed result is a denial/error, not the affirmative "
                "observation the claim depends on.",
                fatal=True,
            )
            issue["retract"] = True
            issues.append(issue)
    return issues


def _check_protocol_parameters(row: dict[str, Any], claimed: bool) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    combined = "\n".join(x for x in (
        row["evidence"], row["evidence_quotes"], row["observed"], row["oracle"],
    ) if x)
    statuses = [int(x) for x in _STATUS_RE.findall(combined)]
    invalid = sorted({s for s in statuses if s < 100 or s > 599})
    if invalid:
        issues.append(_issue(
            "implausible_http_status", "protocol_parameters", "high",
            f"Impossible HTTP status value(s) in the evidence: {invalid}.",
            statuses=invalid,
        ))
    for major, minor in _HTTP_VERSION_RE.findall(combined):
        major_i = int(major)
        minor_i = int(minor or 0)
        if major_i not in (0, 1, 2, 3) or (major_i == 1 and minor_i > 1) or (
                major_i == 3 and minor_i not in (0, 1)):
            issues.append(_issue(
                "implausible_http_version", "protocol_parameters", "medium",
                f"Unrecognised HTTP version HTTP/{major}.{minor or 0}.",
            ))

    params = row["parameters"]
    parameter_items: list[tuple[str, str]] = []
    if isinstance(params, Mapping):
        parameter_items = [(str(k), _text(v)) for k, v in params.items()]
    elif isinstance(params, (list, tuple, set)):
        for item in params:
            text = _text(item).strip()
            if not text:
                continue
            if "=" in text:
                name, value = text.split("=", 1)
                parameter_items.append((name.strip(), value.strip()))
            else:
                parameter_items.append((text, ""))
    elif isinstance(params, str) and params.strip():
        for part in re.split(r"[\s,&]+", params.strip()):
            if not part:
                continue
            if "=" in part:
                name, value = part.split("=", 1)
                parameter_items.append((name.strip(), value.strip()))
            else:
                parameter_items.append((part, ""))
    corpus = "\n".join((row["evidence"], row["evidence_quotes"], row["observed"], row["oracle"]))
    for name, value in parameter_items:
        if name and name not in corpus:
            issues.append(_issue(
                "parameter_absent_from_evidence", "protocol_parameters", "high",
                f"The claimed parameter '{name}' never appears in the evidence; the "
                "request under test may not have carried it.",
                parameter=name,
            ))
        elif value and len(value) >= 2 and value not in corpus:
            issues.append(_issue(
                "parameter_value_mismatch", "protocol_parameters", "medium",
                f"The observed evidence does not contain the claimed value for "
                f"parameter '{name}'.",
                parameter=name,
            ))

    # Vulnerability-class plausibility warnings.  These are non-fatal: they ask
    # for a stronger observation, never rewrite a proof by themselves.
    claim_text = "\n".join((row["title"], row["oracle"], row["expected"]))
    primary_text = "\n".join((row["evidence"], row["observed"], row["evidence_quotes"]))
    if _TIMING_RE.search(claim_text) and not _BASELINE_RE.search(primary_text):
        issues.append(_issue(
            "timing_oracle_needs_baseline", "protocol_parameters", "medium",
            "A timing-based claim needs a baseline/control, repeated samples and a "
            "measured delta; none is present in the evidence.",
        ))
    if _REFLECTION_ONLY_RE.search(primary_text) and not _EXECUTION_RE.search(primary_text):
        if re.search(r"(?:xss|跨站脚本|cross[\s-]*site\s+scripting)", claim_text, re.I):
            issues.append(_issue(
                "reflection_is_not_execution", "protocol_parameters", "high",
                "Reflected input alone does not prove XSS; show browser/JS execution "
                "or an executable HTML context.",
            ))
    if re.search(r"(?:sql\s*inject|sqli|sql注入|SQL\s*注入)", claim_text, re.I):
        discriminating = re.search(
            r"(?:sql\s*syntax|syntax\s+error|mysql|sqlite|postgres|ora-\d+|"
            r"database\s+error|UNION\s+SELECT|information_schema|"
            r"boolean|时间盲|time[\s-]*based|响应差异|基线|baseline|"
            r"数据|database|dump|extract|表名|列名|flag\{)",
            primary_text, re.I,
        )
        if not discriminating:
            issues.append(_issue(
                "sqli_oracle_not_discriminating", "protocol_parameters", "medium",
                "An SQL-injection claim needs a database-derived oracle (data, SQL "
                "error tied to the parameter, boolean/timing control), not just a "
                "generic HTTP response.",
            ))
    return issues


# --------------------------------------------------------------------------- #
# Public pure critic API
# --------------------------------------------------------------------------- #

def critique_finding(finding: Any = None, **overrides: Any) -> dict[str, Any]:
    """Review one finding/claim without network or database access.

    ``finding`` may be a mapping (a store row) or any object with attributes.
    Keyword overrides (``title``/``claim``, ``evidence``, ``oracle``,
    ``positive``, ``negative``, ``counterevidence``, ``verify_state``,
    ``proof_level``, ``parameters``, ``observed`` ...) are supported so the
    same function can review a candidate claim before it is stored.

    The return value is JSON-serialisable.  ``issues`` contains every finding;
    ``contradictions`` only contradictions; ``verdict`` is one of
    ``supported`` / ``needs_review`` / ``contradicted``.  ``auto_downgrade`` is
    true only for a fatal issue on an affirmative verifier/impact claim.
    """
    if not isinstance(overrides, dict):
        overrides = {}
    row = _normalise(finding, overrides)
    state = row["verify_state"]
    impact = row["impact_state"]
    claimed = state == "verified" or impact in ("vulnerable", "impact-proven")

    issues: list[dict[str, Any]] = []
    issues.extend(_check_proof_quality(row, claimed))
    issues.extend(_check_claim_oracle(row, claimed))
    # A candidate finding still makes an affirmative claim in its title; a
    # denial in its evidence contradicts that claim even before verification.
    # (auto_downgrade below remains limited to verifier/impact assertions.)
    issues.extend(_check_contradictions(row, claimed or bool(row["title"].strip())))
    issues.extend(_check_protocol_parameters(row, claimed))

    # Stable de-duplication by (code, message) while preserving order.
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    for item in issues:
        key = (str(item.get("code")), str(item.get("message")))
        if key not in seen:
            seen.add(key)
            unique.append(item)
    issues = unique

    fatal = [x for x in issues if x.get("fatal")]
    material = [x for x in issues if x.get("severity") in ("critical", "high", "medium")]
    contradictions = [x for x in issues if x.get("category") == "contradiction"]
    if fatal:
        verdict = "contradicted"
    elif material:
        verdict = "needs_review"
    else:
        verdict = "supported"

    auto_downgrade = bool(fatal and claimed)
    if not auto_downgrade:
        recommendation = "keep" if verdict == "supported" else "review"
    elif any(x.get("retract") for x in fatal):
        recommendation = "retract"
    else:
        recommendation = "downgrade"

    if auto_downgrade:
        suggested_verify = "not_reproduced" if recommendation == "retract" else "suspect"
        suggested_impact = "suspected"
    elif verdict == "supported":
        suggested_verify, suggested_impact = state or "candidate", impact or "suspected"
    else:
        suggested_verify = "suspect" if state == "verified" else (state or "candidate")
        suggested_impact = (
            "vulnerable"
            if any(x.get("code") == "credential_impact_overclaim" for x in issues)
            else (impact or "suspected")
        )

    categories = ("claim_oracle", "evidence_sufficiency", "contradiction",
                  "protocol_parameters")
    dimensions: dict[str, dict[str, Any]] = {}
    for category in categories:
        codes = [x["code"] for x in issues if x.get("category") == category]
        dimensions[category] = {"ok": not codes, "issues": codes}

    counts: dict[str, int] = {}
    for item in issues:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1

    return {
        "finding_id": row["id"],
        "verdict": verdict,
        "ok": verdict == "supported",
        "recommendation": recommendation,
        "auto_downgrade": auto_downgrade,
        "suggested_verify_state": suggested_verify,
        "suggested_impact_state": suggested_impact,
        "issues": issues,
        "contradictions": contradictions,
        "fatal_issues": fatal,
        "issue_codes": [x["code"] for x in issues],
        "counts": counts,
        "dimensions": dimensions,
        "checked": {
            "verify_state": state or "candidate",
            "impact_state": impact or "suspected",
            "proof_level": row["proof_level"],
            "has_oracle": bool(row["oracle"].strip()),
            "has_positive_control": bool(row["positive"].strip()),
            "has_negative_control": bool(row["negative"].strip()),
        },
    }


def find_contradictions(finding: Any = None, **overrides: Any) -> list[dict[str, Any]]:
    """Return only the contradiction issues for a finding/claim.

    A contradiction is a negative observation (401/403/404/denial, failed
    credential, not-reproduced counterevidence) that directly conflicts with an
    affirmative finding claim.  A stale-session 401 on a credential finding is
    intentionally not reported when the login proof itself succeeded.
    """
    return list(critique_finding(finding, **overrides).get("contradictions") or [])


async def critique_stored_finding(store: Any, task_id: str, finding_id: int) -> dict[str, Any]:
    """Load a finding from ``store`` and run :func:`critique_finding` on it."""
    row = await store._fetchone(
        "SELECT * FROM findings WHERE task_id=? AND id=?", (str(task_id), int(finding_id)))
    if not row:
        raise ValueError(f"finding #{finding_id} not found in task {task_id}")
    return critique_finding(dict(row))


# --------------------------------------------------------------------------- #
# Persisted review queue
# --------------------------------------------------------------------------- #

def _queue_key(task_id: str) -> str:
    return QUEUE_KEY_PREFIX + str(task_id)


async def _load_queue(store: Any, task_id: str) -> list[dict[str, Any]]:
    row = await store._fetchone(
        "SELECT value FROM settings WHERE key=?", (_queue_key(task_id),))
    if not row:
        return []
    try:
        data = json.loads(row["value"] or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    return [dict(x) for x in data if isinstance(x, Mapping)] if isinstance(data, list) else []


async def _save_queue_locked(store: Any, task_id: str, reviews: list[dict[str, Any]]) -> None:
    await store.db.execute(
        "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (_queue_key(task_id), json.dumps(reviews, ensure_ascii=False, default=str), _now()))
    await store.db.commit()


def _review_summary(review: Mapping[str, Any]) -> dict[str, Any]:
    return dict(review)


def _clean_ids(task_id: Any, finding_id: Any) -> tuple[str, int]:
    # Tolerate request_retraction(store, finding_id, reason=...) as a shortcut.
    if isinstance(task_id, Mapping):
        row = dict(task_id)
        return str(row.get("task_id") or ""), int(row.get("id") or finding_id or 0)
    if isinstance(task_id, (int,)) and not finding_id:
        return "", int(task_id)
    if isinstance(task_id, str) and task_id.isdigit() and not finding_id:
        return "", int(task_id)
    try:
        return str(task_id or ""), int(finding_id or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("finding_id must be an integer") from exc


async def _request_review(store: Any, task_id: Any, finding_id: Any, *, action: str,
                          reason: str, evidence: str, requested_by: str,
                          critique: Mapping[str, Any] | None,
                          auto_apply: bool, target_state: str) -> dict[str, Any]:
    task_id, finding_id = _clean_ids(task_id, finding_id)
    if action not in _ACTIONS:
        raise ValueError(f"unknown critic action: {action}")
    if finding_id <= 0:
        raise ValueError("finding_id is required")
    if action == "retraction":
        if target_state not in _RETRACTION_STATES:
            raise ValueError(f"unsupported retraction target state: {target_state}")
    else:
        target_state = "suspect"
        action = "downgrade"

    row = await store._fetchone(
        "SELECT * FROM findings WHERE id=? AND task_id=?" if task_id
        else "SELECT * FROM findings WHERE id=?", (finding_id, task_id) if task_id else (finding_id,))
    if not row:
        raise ValueError(f"finding #{finding_id} not found in task {task_id or '(unspecified)'}")
    row_dict = dict(row)
    task_id = str(row_dict["task_id"])
    if critique is None:
        critique = critique_finding(row_dict)
    if not str(reason or "").strip():
        codes = ", ".join((critique or {}).get("issue_codes") or []) if isinstance(critique, Mapping) else ""
        reason = f"critic requested {action}" + (f" ({codes})" if codes else "")
    if not str(evidence or "").strip():
        evidence = str(row_dict.get("counterevidence") or "")

    async with store._write_lock:
        reviews = await _load_queue(store, task_id)
        existing = next(
            (r for r in reviews
             if int(r.get("finding_id") or 0) == finding_id and r.get("action") == action
             and r.get("status") == "pending"),
            None,
        )
        if existing is not None:
            existing["created"] = False
            result = _review_summary(existing)
            result["created"] = False
            pending_id = str(existing.get("id") or "")
        else:
            pending_id = "cr_" + uuid.uuid4().hex[:16]
            review = {
                "id": pending_id,
                "task_id": task_id,
                "finding_id": finding_id,
                "action": action,
                "status": "pending",
                "reason": str(reason)[:1000],
                "evidence": str(evidence)[:2000],
                "requested_by": str(requested_by or "critic")[:80],
                "created_at": _now(),
                "requested_state": target_state,
                "before": {
                    "verify_state": row_dict.get("verify_state"),
                    "impact_state": row_dict.get("impact_state"),
                    "proof_level": row_dict.get("proof_level"),
                    "evidence_quotes": str(row_dict.get("evidence_quotes") or "")[:2000],
                    "proof_basis": row_dict.get("proof_basis"),
                },
                "critique": dict(critique) if isinstance(critique, Mapping) else critique,
                "decided_at": None,
                "decided_by": "",
                "decision_note": "",
                "applied": False,
                "after": None,
            }
            reviews.append(review)
            await _save_queue_locked(store, task_id, reviews)
            result = _review_summary(review)
            result["created"] = True

    if auto_apply and pending_id:
        resolved = await resolve_review(
            store, pending_id, approve=True, decided_by="critic:auto",
            note="automatic guard for fatal critic issue", task_id=task_id)
        resolved["created"] = bool(result.get("created"))
        return resolved
    result.setdefault("ok", True)
    return result


async def request_retraction(store: Any, task_id: Any = "", finding_id: Any = 0, *,
                             reason: str = "", evidence: str = "",
                             requested_by: str = "critic",
                             critique: Mapping[str, Any] | None = None,
                             auto_apply: bool = False,
                             target_state: str = "not_reproduced") -> dict[str, Any]:
    """Queue an idempotent retraction request for a finding.

    The finding is not changed until :func:`resolve_review` approves the
    request.  ``target_state`` may be ``not_reproduced`` (default),
    ``suspect`` or ``discarded``.  Proof fields are never deleted.
    """
    return await _request_review(
        store, task_id, finding_id, action="retraction", reason=reason,
        evidence=evidence, requested_by=requested_by, critique=critique,
        auto_apply=auto_apply, target_state=target_state)


async def request_downgrade(store: Any, task_id: Any = "", finding_id: Any = 0, *,
                            reason: str = "", evidence: str = "",
                            requested_by: str = "critic",
                            critique: Mapping[str, Any] | None = None,
                            auto_apply: bool = False) -> dict[str, Any]:
    """Queue an idempotent downgrade request (verified -> suspect / impact withdrawn)."""
    return await _request_review(
        store, task_id, finding_id, action="downgrade", reason=reason,
        evidence=evidence, requested_by=requested_by, critique=critique,
        auto_apply=auto_apply, target_state="suspect")


async def pending_reviews(store: Any, task_id: str = "", *, finding_id: Any = 0,
                          action: str = "", status: str = "pending") -> list[dict[str, Any]]:
    """Return persisted critic review requests, oldest first.

    By default only ``pending`` requests are returned (pass ``status=""`` for
    all decisions).  ``task_id`` / ``finding_id`` / ``action`` are optional
    filters; omitting ``task_id`` reads the queues of every task.
    """
    rows = await store._fetchall(
        "SELECT key,value FROM settings WHERE key LIKE ?", (QUEUE_KEY_PREFIX + "%",))
    out: list[dict[str, Any]] = []
    for row in rows or []:
        key = str(row["key"] or "")
        row_task = key[len(QUEUE_KEY_PREFIX):] if key.startswith(QUEUE_KEY_PREFIX) else ""
        if task_id and row_task != str(task_id):
            continue
        try:
            data = json.loads(row["value"] or "[]")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(data, list):
            continue
        for raw in data:
            if not isinstance(raw, Mapping):
                continue
            review = dict(raw)
            if status and str(review.get("status") or "") != status:
                continue
            if finding_id and int(review.get("finding_id") or 0) != int(finding_id):
                continue
            if action and str(review.get("action") or "") != action:
                continue
            out.append(review)
    out.sort(key=lambda r: (str(r.get("created_at") or ""), str(r.get("id") or "")))
    return out


def _find_review_in(queues: Mapping[str, list[dict[str, Any]]], review_id: str) -> tuple[str, int]:
    for task_id, reviews in queues.items():
        for index, review in enumerate(reviews):
            if str(review.get("id") or "") == str(review_id):
                return task_id, index
    raise KeyError(f"critic review {review_id} not found")


async def resolve_review(store: Any, review_id: str, approve: bool = True, *,
                         decided_by: str = "operator", note: str = "",
                         task_id: str = "") -> dict[str, Any]:
    """Approve or reject a pending critic request.

    Approval applies the state change atomically and keeps all proof fields.
    Repeated decisions are idempotent and return ``already_decided: True``.
    """
    rows = await store._fetchall(
        "SELECT key,value FROM settings WHERE key LIKE ?", (QUEUE_KEY_PREFIX + "%",))
    queues: dict[str, list[dict[str, Any]]] = {}
    for row in rows or []:
        key = str(row["key"] or "")
        row_task = key[len(QUEUE_KEY_PREFIX):] if key.startswith(QUEUE_KEY_PREFIX) else ""
        if task_id and row_task != str(task_id):
            continue
        try:
            data = json.loads(row["value"] or "[]")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(data, list):
            queues[row_task] = [dict(x) for x in data if isinstance(x, Mapping)]
    owner, index = _find_review_in(queues, str(review_id))
    activity: tuple[str, str, str] | None = None
    async with store._write_lock:
        # Reload under the lock: another reviewer may have resolved it or the
        # finding may have been re-verified since the unlocked scan.
        reviews = await _load_queue(store, owner)
        index = next((i for i, r in enumerate(reviews)
                      if str(r.get("id") or "") == str(review_id)), -1)
        if index < 0:
            raise KeyError(f"critic review {review_id} not found")
        review = reviews[index]
        if review.get("status") != "pending":
            duplicate = _review_summary(review)
            duplicate.update({"ok": True, "already_decided": True, "changed": False,
                              "review_id": review.get("id")})
            return duplicate
        review["decided_by"] = str(decided_by or "operator")[:80]
        review["decided_at"] = _now()
        review["decision_note"] = str(note or "")[:1000]
        changed = False
        after: dict[str, Any] | None = None
        if approve:
            finding_id = int(review.get("finding_id") or 0)
            row = await store._fetchone(
                "SELECT * FROM findings WHERE task_id=? AND id=?", (owner, finding_id))
            if row is None:
                raise ValueError(f"finding #{finding_id} not found in task {owner}")
            current = dict(row)
            action = str(review.get("action") or "downgrade")
            target = str(review.get("requested_state") or
                         ("not_reproduced" if action == "retraction" else "suspect"))
            if action == "downgrade":
                target = "suspect"
            if action == "retraction" and target not in _RETRACTION_STATES:
                target = "not_reproduced"
            old_state = str(current.get("verify_state") or "")
            old_impact = str(current.get("impact_state") or "")
            # A queued downgrade must never soften an already stronger negative
            # decision (e.g. a retraction approved while it was still pending).
            if target == "suspect" and old_state in ("not_reproduced", "discarded"):
                target = old_state
            changed = old_state != target or old_impact == "vulnerable" or old_impact == "impact-proven"
            if changed:
                marker = (
                    f"{CRITIC_NOTE_PREFIX} {action} approved: "
                    f"{str(review.get('reason') or '')[:300]}"
                )
                if note:
                    marker += f" ({str(note)[:200]})"
                existing_note = str(current.get("verify_note") or "")
                new_note = (existing_note + ("\n" if existing_note else "") + marker)[-1000:]
                await store.db.execute(
                    "UPDATE findings SET verify_state=?, impact_state='suspected',"
                    " verify_note=?, updated_at=? WHERE task_id=? AND id=?",
                    (target, new_note, _now(), owner, finding_id))
                await store.db.commit()
                after_row = await store._fetchone(
                    "SELECT verify_state, impact_state, proof_level, evidence_quotes,"
                    " proof_basis, verify_note, updated_at FROM findings WHERE id=?",
                    (finding_id,))
                after = dict(after_row) if after_row else None
                activity = (owner, str(review_id),
                            f"critic {action} approved: #{finding_id} -> {target}")
            else:
                after = {k: current.get(k) for k in (
                    "verify_state", "impact_state", "proof_level", "evidence_quotes",
                    "proof_basis", "verify_note", "updated_at")}
            review["status"] = "approved"
            review["applied"] = bool(changed)
        else:
            review["status"] = "rejected"
            review["applied"] = False
            after_row = await store._fetchone(
                "SELECT verify_state, impact_state FROM findings WHERE task_id=? AND id=?",
                (owner, int(review.get("finding_id") or 0)))
            after = dict(after_row) if after_row else None
            activity = (owner, str(review_id),
                        f"critic {review.get('action')} rejected: #{review.get('finding_id')}")
        review["after"] = after
        await _save_queue_locked(store, owner, reviews)

    if activity is not None:
        try:
            await store.add_activity(activity[0], 0, 0, "system", activity[2], "", kind="system")
        except Exception:  # noqa: BLE001 - audit feed must not break the decision
            pass
    result = _review_summary(review)
    result.update({
        "ok": True, "already_decided": False, "changed": bool(changed) if approve else False,
        "review_id": review.get("id"),
        "status": review.get("status"),
        "verify_state": (after or {}).get("verify_state"),
        "impact_state": (after or {}).get("impact_state"),
    })
    return result


#: Common alternative name for the decision operation.
decide_review = resolve_review


__all__ = [
    "QUEUE_KEY_PREFIX",
    "CRITIC_NOTE_PREFIX",
    "critique_finding",
    "find_contradictions",
    "critique_stored_finding",
    "request_retraction",
    "request_downgrade",
    "pending_reviews",
    "resolve_review",
    "decide_review",
]
