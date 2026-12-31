"""Oracle quality helpers: reject random-token / login-page noise before it
becomes a finding (Phase 2).  This does not replace verify_*; it gates what
counts as a meaningful differential."""

from __future__ import annotations

import re
from typing import Any

_NOISE = re.compile(
    r"csrf|__hash__|__token|_token\b|nonce|timestamp|request[_-]?id|trace[_-]?id|"
    r"session[_-]?id|rand(?:om)?|captcha|__VIEWSTATE|__EVENTVALIDATION", re.I)
_LOGIN_GATE = re.compile(r"请先登录|您还未登录|请登录|未登录|please\s+(?:log\s*in|sign\s*in)", re.I)
_BUSINESS = re.compile(r"userId|orderId|amount|balance|phone|email|token|role|tenant|"
                       r"account|username|password|admin|invoice|address", re.I)
_CMD_LINE = re.compile(r"^\$\s*([^\n]{1,180})", re.M)
_DEMO_CMDS = re.compile(
    r"^(id|whoami|uname\b.*|cat\s+/etc/passwd(?:\s*;.*)?|ls\b.*|find\b.*|"
    r"which\b.*|grep\b.*|ping\b.*)$", re.I)
_UID_ONLY_LINE = re.compile(r"^(uid=\d+\(|gid=\d+\(|groups=\d+\()")
_NONEXISTENT_PATH = re.compile(
    r"(?:nonexistent|notexist|no[_-]?such|nosuch|random|xyz|12345|fake|dummy|doesnotexist)",
    re.I)
#: A later finding/evidence explicitly proves a "RCE" was only a fixed echo.
#: Examples: "sleep 3 无时延", "echo 输出被剥离", "非真实RCE", "固定命令回显".
_RCE_REFUTE = re.compile(
    r"非真实\s*RCE|固定命令回显|固定回显|固定映射|前提不成立|"
    r"不是真实.{0,8}(?:RCE|命令执行)|未真实执行|"
    r"sleep\s*\d+.{0,20}(?:无|没有|未).{0,6}(?:时延|延迟)|"
    r"echo.{0,20}(?:输出)?被剥离|(?:固定|无条件).{0,8}追加.*uid|"
    r"RCE.{0,12}误报|误报.{0,12}RCE",
    re.I)


def classify_diff(left: str, right: str) -> dict[str, Any]:
    a, b = str(left or ""), str(right or "")
    if a == b:
        return {"signal": False, "verdict": "identical"}
    if _LOGIN_GATE.search(a) or _LOGIN_GATE.search(b):
        return {"signal": False, "verdict": "login_gate_noise",
                "reason": "响应是登录门禁页，不等于越权/数据泄露"}
    noise = sorted(set(m.group(0).lower() for m in _NOISE.finditer(a + "\n" + b)))
    if noise and not _BUSINESS.search(a + "\n" + b):
        return {"signal": False, "verdict": "random_token_noise", "reason": f"仅随机字段差异: {noise[:5]}"}
    return {"signal": True, "verdict": "candidate_requires_control",
            "reason": "存在差异；必须做 baseline/对照/重复后才可写 finding"}


def requires_controls() -> dict[str, Any]:
    return {"baseline": True, "repeat": 2, "control_identity": True,
            "randomized_token_check": True, "time_delta_repeat": 2}


def assess_command_evidence(text: str) -> dict[str, Any]:
    """Detect the fixed-command-map trap: unknown commands still return uid,
    and only the demo commands printed on the page are available."""
    t = str(text or "")
    # Split "$ <cmd>" blocks regardless of whether the response contains uid=.
    # The old early-return ignored a whole class of fakes: `$ ls <nonexistent>`
    # returning a fixed directory listing has no uid=, so the command-quality
    # gate was skipped and verify_http upgraded it to verified+proof.
    parsed: list[tuple[str, list[str]]] = []
    for _b in re.split(r"(?m)^\$\s*", t)[1:]:
        _lines = _b.splitlines()
        if _lines:
            parsed.append((_lines[0].strip(),
                           [x.strip() for x in _lines[1:] if x.strip()]))
    _has_uid = "uid=" in t
    if not parsed and not _has_uid and "cmd=" not in t:
        return {"noise": False, "verdict": "not_command_evidence"}

    def _only_uid(lines: list[str]) -> bool:
        return bool(lines) and all(_UID_ONLY_LINE.match(x) for x in lines)

    # Every command's output is just uid/gid -> only the echoed command plus a
    # fixed identity fallback (no independent command output).
    if parsed and all(_only_uid(out) or not out for _, out in parsed):
        return {"noise": True, "verdict": "fixed_command_echo",
                "reason": "响应只有命令回显 + uid/gid，没有命令独立输出（echo RCE_VERIFIED 也被原样回显）"}
    for _cmd, _out in parsed:
        _base = (_cmd.split() or [""])[0].lower()
        _joined = "\n".join(_out)
        if _only_uid(_out) and _base not in ("id", "whoami", "groups"):
            return {"noise": True, "verdict": "fixed_command_echo",
                    "reason": f"命令 {_base or '?'} 只返回 uid/gid 固定回退输出，不是真实执行"}
        if _base == "uname" and "uid=" in _joined and not re.search(
                r"linux|gnu|darwin|bsd|windows", _joined, re.I):
            return {"noise": True, "verdict": "fixed_command_echo",
                    "reason": "uname 返回 uid= 而非内核信息；是固定命令映射"}
        if _base == "ls" and _NONEXISTENT_PATH.search(_cmd) and _out:
            return {"noise": True, "verdict": "fixed_command_echo",
                    "reason": "对不存在的路径 ls 仍返回固定目录列表；是固定命令映射"}
    if re.search(r"(?:nonexistent|unknowncmd|nosuchcmd|invalidcmd|notfoundcmd)",
                 t, re.I):
        return {"noise": True, "verdict": "fixed_command_echo",
                "reason": "不存在的命令仍返回 uid=33；这是固定命令映射/回显，不是真实执行"}
    cmds = [c for c, _ in parsed] or [m.group(1).strip() for m in _CMD_LINE.finditer(t)]
    if cmds and all(_DEMO_CMDS.match(c) for c in cmds):
        return {"noise": True, "verdict": "only_demo_commands",
                "reason": "只有页面示例命令 id/cat /etc/passwd，缺少任意选择命令（随机 echo/不存在的命令）对照"}
    return {"noise": False, "verdict": "has_arbitrary_command_or_control"}


async def audit_rce_findings(store: Any, task_id: str) -> list[int]:
    """Backward-compatible pre-goal-proof audit entry point.

    Historically this only re-checked verified command-execution findings
    against the fixed-command-map rules (observed fake RCE #212/#214/#239).
    It now delegates to :func:`qsight.core.contradiction.audit_contradictions`,
    which keeps the RCE self-check *and* propagates other explicit refutations
    (fixed echo, endpoint missing, password-reset 0 rows / not persisted, SSRF
    login-page only, upload not executable, later finding explicitly refuting
    the same finding).  Returns the downgraded finding ids.
    """
    try:
        from qsight.core import contradiction as _contra

        res = await _contra.audit_contradictions(store, task_id)
    except Exception:
        return []
    out: list[int] = []
    for item in res.get("downgraded") or []:
        try:
            fid = int(item.get("finding_id") or 0)
        except (TypeError, ValueError, AttributeError):
            continue
        if fid:
            out.append(fid)
    return out


async def audit_contradictions(store: Any, task_id: str, **kwargs: Any) -> dict[str, Any]:
    """Generic contradiction audit (thin re-export of ``contradiction``)."""
    from qsight.core import contradiction as _contra

    return await _contra.audit_contradictions(store, task_id, **kwargs)


__all__ = ["classify_diff", "requires_controls", "assess_command_evidence",
           "audit_rce_findings", "audit_contradictions"]
