"""Generic contradiction audit for verified findings.

A "verified" finding can be invalidated by later evidence recorded on the same
endpoint (or on the same finding): a fixed command echo, an endpoint that does
not exist, a password reset that changed 0 rows / did not persist, an SSRF that
only reaches the login page, an upload that cannot be executed, or a later
finding that explicitly refutes the original finding.

This module is an audit / correction layer on top of the finding tables and the
claims ledger.  It is **not** a new source of truth: the finding row is always
the primary state; ``claims`` / ``claim_corrections`` and
``decision_receipts`` only record why a verified row was downgraded.

Safety rules (avoid false downgrades):

* only **explicit refutation evidence** counts -- a candidate, a guess, or an
  ordinary finding on the same endpoint never refutes anything;
* RCE keeps the existing fixed-command-map rules (``oracle_quality``);
* a refutation finding must be **newer** than the target's latest successful
  verification (``verify_finding`` / manual review activity), so an independent
  re-verification is not overridden by stale refuters;
* for non-RCE kinds, bare "0 rows"/"fixed echo" mentions in a normal positive
  finding's evidence are ignored (e.g. a password-reset row whose response text
  says "变更 0 行" while the reset actually worked); zero-row evidence only
  counts in explicit verdict fields.

Entry points: ``audit_contradictions(store, task_id)`` and
``plan_contradictions(rows, review_events)`` (pure, for dry-run/audit).
``oracle_quality.audit_rce_findings`` delegates here so the existing
pre-goal-proof hook propagates every evidence-backed refutation.
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from qsight.core import oracle_quality as _oq
from qsight.db.rows import _finding_class_family, _finding_endpoint_paths

NEGATIVE_STATES = ("not_reproduced", "discarded")

#: The refutation finding explicitly refers to this finding (``#239`` /
#: ``finding #239`` / ``finding_id=239``).
_MENTION_RE = re.compile(
    r"(?:#|finding\s*#?|finding_id\s*[=:]\s*|发现\s*#?|编号\s*#?){rid}(?!\d)", re.I)

_HEDGE_RE = re.compile(
    r"疑似|可能|大概|推测|或许|怀疑|似乎|maybe|possibly|probably|likely|"
    r"suspect(?:ed)?\b|appears?\s+to", re.I)
_NEG_PREFIX_RE = re.compile(
    r"(?:非|不是|并非|排除|否认|没有|尚未|未|not\b|never\b|no\b)\s*"
    r"[^，。,;；\n]{0,8}$", re.I)

_RCE_META_RE = re.compile(
    r"\bRCE\b|命令执行|命令注入|command\s+execution|command\s+injection|cmd=", re.I)
_RESET_TEXT_RE = re.compile(
    r"密码重置|重置密码|找回密码|修改密码|改密|重置.{0,4}密码|password\s*reset|"
    r"reset\s+password|new_password|新密码", re.I)
_UPLOAD_TEXT_RE = re.compile(r"上传|upload", re.I)

#: Explicit "fixed echo / not really executed" verdict.  Kept close to
#: ``oracle_quality._RCE_REFUTE`` but usable for non-RCE injection classes too.
_FIXED_ECHO_RE = re.compile(
    r"固定(?:命令)?回显|固定映射|固定命令映射|仅(?:为|是)?回显|只是回显|只有回显|"
    r"fixed\s+(?:command\s+)?echo|"
    r"(?:echo|输出)[^。\n]{0,14}(?:被)?(?:剥离|过滤|丢弃|忽略)|"
    r"(?:stripped|filtered|discarded)[^.\n]{0,12}echo|"
    r"sleep\s*\d+[^。\n]{0,20}(?:无|没有|未|不)[^。\n]{0,6}(?:时延|延迟|耗时)|"
    r"(?:no|without)\s+(?:delay|latency)[^.\n]{0,12}sleep|"
    r"非真实[^。\n]{0,8}(?:RCE|命令执行|命令注入|执行)|"
    r"不是真实[^。\n]{0,8}(?:RCE|命令执行|命令注入|执行)|"
    r"未真实执行|"
    r"(?:固定|无条件)[^。\n]{0,8}追加[^。\n]{0,12}uid|"
    r"RCE[^。\n]{0,12}误报|误报[^。\n]{0,12}RCE|"
    r"only\s+(?:demo|sample|example)\s+commands?", re.I)

_ENDPOINT_MISSING_RE = re.compile(
    r"(?:端点|接口|页面|路由|路径|endpoint|route|path|url)\s*(?:已)?"
    r"(?:不存在|未找到|未部署|已下线|已删除|已移除|无法访问|打不开|"
    r"not\s+found|does\s+not\s+exist|doesn'?t\s+exist|no\s+longer\s+exists?|is\s+gone)"
    r"|(?:不存在|未找到|未部署|已下线|已删除|已移除|not\s+found|does\s+not\s+exist|"
    r"no\s+longer\s+exists?)\s*(?:的)?\s*(?:端点|接口|页面|路由|路径|endpoint|route|path)"
    r"|(?:端点|接口|页面|路由|路径|endpoint|route|path)[^。\n]{0,20}(?:404|not\s+found)"
    r"|\b404\s+not\s+found\b", re.I)
#: Bare "返回 404" only counts in a finding's own title (deliberate verdict);
#: ``verify_note`` quotes from verify_http routinely contain HTTP 404 strings.
_ENDPOINT_MISSING_TITLE_RE = re.compile(
    r"(?:返回|响应|HTTP|status|状态码|→|->)\s*(?:HTTP\s*)?404\b|"
    r"\b404\s*(?:not\s+found|不存在)", re.I)

_SSRF_LOGIN_RE = re.compile(
    r"(?:仅|只|只是|只有|only)\s*"
    r"(?:返回|回显|显示|看到|得到|跳转(?:到|至)?|进入|reach(?:es)?|returns?|shows?|gets?)?"
    r"\s*(?:一个|的是)?\s*(?:登录页|登录页面|登录界面|登录门禁页|login\s*(?:page|form|screen))"
    r"|(?:登录页|登录页面|登录界面|login\s*(?:page|form|screen))[^。\n]{0,20}"
    r"(?:非|不构成|不是|不能|无法|没有|无)[^。\n]{0,10}(?:SSRF|服务端请求|内网|回显)"
    r"|(?:SSRF|服务端请求(?:伪造)?)[^。\n]{0,16}"
    r"(?:不成立|误报|失败|无效|仅[^。\n]{0,8}登录|只[^。\n]{0,8}登录)"
    r"|(?:仅|只)[^。\n]{0,10}登录(?:页)?[^。\n]{0,10}"
    r"(?:无|没有|不能|无法)[^。\n]{0,8}(?:SSRF|服务端|内网|回显|读取)"
    r"|SSRF[^。\n]{0,12}(?:only|just)[^。\n]{0,10}login", re.I)

_UPLOAD_NO_EXEC_RE = re.compile(
    r"(?:上传|上傳|upload(?:ed)?)[^。\n]{0,30}"
    r"(?:不可执行|无法执行|不能执行|不能运行|无法运行|未执行|未被执行|不执行|"
    r"不解析|未被解析|无法解析|不可访问|无法访问|不可直接访问|"
    r"not\s+executable|cannot\s+be\s+executed|not\s+executed|not\s+accessible|not\s+parsed)"
    r"|(?:webshell|web\s*shell|shell|木马|上传的(?:文件|php|脚本)|uploaded\s+file)"
    r"[^。\n]{0,24}"
    r"(?:不可执行|无法执行|不能执行|未执行|未被执行|不解析|未被解析|无法访问|不可访问|"
    r"not\s+executable|not\s+executed|not\s+accessible)"
    r"|(?:上传|upload)[^。\n]{0,20}(?:返回|响应|response|HTTP|status)\s*(?:HTTP\s*)?(?:403|404|405)\b"
    r"[^。\n]{0,16}(?:无法|不可|不能|未)[^。\n]{0,8}(?:执行|访问|解析)"
    r"|(?:上传|upload)[^。\n]{0,20}(?:未|没有|并未)(?:执行|解析|运行)", re.I)

#: Password reset that demonstrably did not persist (old password still works,
#: password unchanged, "not persisted", explicit zero rows affected).
_RESET_STRONG_RE = re.compile(
    r"(?:未|没有|并未|未能)(?:持久化|落库|写入数据库|写入成功|写入生效|保存成功)"
    r"|(?:密码|口令)[^。\n]{0,8}(?:未|没有|并没有|并未)(?:被)?(?:修改|更改|重置|更新|变更|改变|保存)"
    r"|(?:旧|原)(?:密码|口令)[^。\n]{0,10}(?:仍|依然|还是|仍可|依然可以|可以|能)"
    r"[^。\n]{0,8}(?:登录|使用|生效|正常登录|正常使用)"
    r"|(?:密码重置|重置密码|找回密码|修改密码|改密|重置操作)[^。\n]{0,10}"
    r"(?:失败|无效|未生效|不生效|没有生效)"
    r"|not\s+persisted|(?:password|reset)[^.\n]{0,16}"
    r"(?:not|wasn'?t|was\s+not|has\s+not\s+been)\s+(?:changed|updated|reset|persisted)"
    r"|(?:0|zero)\s+rows?\s+(?:were\s+)?(?:affected|updated|changed|modified)"
    r"|(?:affected|updated|changed|modified)[^.\n]{0,12}\b0\s+rows?\b", re.I)
#: Chinese "变更 0 行" -- only an explicit verdict field, never evidence (a
#: positive reset report's response text can legitimately contain "变更 0 行").
_RESET_ZERO_RE = re.compile(
    r"(?:更新|修改|变更|影响|改变)[^。\n]{0,6}(?:0|零)\s*(?:行|条)"
    r"|(?:0|零)\s*(?:行|条)[^。\n]{0,8}(?:被)?(?:更新|修改|变更|影响|生效)"
    r"|(?:更新|修改|变更|影响)[^。\n]{0,10}(?:0|零)\s*(?:个)?(?:账号|用户|记录|rows?)", re.I)

_REFUTE_WORD_RE = re.compile(
    r"误报|false\s+positive|不成立|不能成立|not\s+reproduced|not\s+reproducible|"
    r"无法复现|未复现|不可复现|已否定|已被否定|否定|证伪|推翻|反证|"
    r"refut(?:e|ed|es|ation)|does\s+not\s+hold|premise\s+(?:is\s+)?false|"
    r"不是真实|非真实|前提不成立", re.I)

#: Password-reset / account-takeover claim: the finding says anonymous reset led
#: to a successful login / account takeover (or cites a bound credential).
_TAKEOVER_CLAIM_RE = re.compile(
    r"接管|成功登录|登录成功|登录.{0,6}(?:admin|管理员|后台)|"
    r"session\s+(?:username|valid)|已登录|登录后|认证后|logged\s+in|"
    r"login\s+success|login\s+succeeded|account\s+takeover|session_valid|"
    r"credential_id\s*[=:]\s*\d+", re.I)
#: Weak credential / reset context the takeover claim must sit in.
_CRED_RESET_TEXT_RE = re.compile(
    r"密码重置|重置密码|找回密码|修改密码|改密|password\s*reset|reset\s+password|"
    r"new_password|新密码|弱口令|弱密码|默认口令|默认密码|weak\s+(?:password|credential)|"
    r"default\s+(?:password|credential)|credential_id|账号接管|account\s+takeover", re.I)
_LOGIN_FAIL_RE = re.compile(
    r"密码错误|用户名或密码错误|用户名或密码不正确|登录失败|认证失败|"
    r"invalid\s+(?:password|credentials?)|incorrect\s+(?:password|credentials?)|"
    r"wrong\s+password|login\s+failed|authentication\s+failed|用户名不存在", re.I)
_LOGIN_PAGE_RE = re.compile(
    r"<title>[^<]{0,40}(?:登录|login)|"
    r"type=[\"']?password|name=[\"']?password", re.I)
_LOGIN_SUCCESS_RE = re.compile(
    r"退出登录|logout|dashboard|管理后台|欢迎[，, ]?\s*admin|"
    r"用户管理|系统设置|admin\s*(?:panel|console)", re.I)
#: Evidence that a finding actually demonstrated an authenticated session/page
#: (the proof quotes, not mere prose asserting "登录成功").
_POST_AUTH_QUOTE_RE = re.compile(
    r"session\s*(?:=|:|username|id)|credential_id|登录成功|已登录|logged\s+in|"
    r"login\s+success|dashboard|管理后台|后台管理|admin\s*(?:panel|page|console|dashboard)|"
    r"退出登录|logout|Set-Cookie|token\s*[=:]|欢迎[，, ]?\s*admin|用户管理|系统设置|"
    r"\"(?:role|roles|is_admin|admin)\"\s*:", re.I)
#: Stronger marker for a *verifier summary* (`verify_note`): the summary must
#: cite an authenticated page/feature, not merely assert "登录成功".  This
#: catches verified retests whose proof quotes happened to select the reset
#: page while the verifier's own conclusion names the post-auth page.
_POST_AUTH_PAGE_RE = re.compile(
    r"dashboard|管理后台|后台管理|admin\s*(?:panel|page|console|dashboard)|"
    r"退出登录|logout|用户管理|系统设置|欢迎[，, ]?\s*admin|已登录后台|"
    r"(?:logged[ -]?in|authenticated)\s+(?:page|dashboard|console)", re.I)

_PARENT_RE = re.compile(r"\[已并入 #(\d+)\]")
_APPEND_SPLIT_RE = re.compile(
    r"\n---\n同根因(?:自动)?合并（(?:finding #\d+|新上报)）[：:]")

_KIND_ORDER = (
    "rce_fixed_echo", "fixed_echo", "endpoint_missing", "reset_no_persistence",
    "ssrf_login_only", "upload_not_executable", "takeover_unproven", "generic_refute",
)
_VERDICT_FIELDS = ("title", "root_cause", "verify_note", "counterevidence")
#: Per kind: (regex, fields scanned).
_KIND_FIELDS: dict[str, tuple[re.Pattern[str], tuple[str, ...]]] = {
    "rce_fixed_echo": (_oq._RCE_REFUTE, _VERDICT_FIELDS + ("evidence",)),
    "fixed_echo": (_FIXED_ECHO_RE, _VERDICT_FIELDS + ("evidence",)),
    "endpoint_missing": (_ENDPOINT_MISSING_RE, _VERDICT_FIELDS + ("evidence",)),
    "reset_no_persistence": (_RESET_STRONG_RE, _VERDICT_FIELDS + ("evidence",)),
    "ssrf_login_only": (_SSRF_LOGIN_RE, _VERDICT_FIELDS + ("evidence",)),
    "upload_not_executable": (_UPLOAD_NO_EXEC_RE, _VERDICT_FIELDS + ("evidence",)),
    "generic_refute": (_REFUTE_WORD_RE, _VERDICT_FIELDS),
}


# --------------------------------------------------------------------------- #
# Pure helpers (no DB access; reused by dry-run tools/tests)
# --------------------------------------------------------------------------- #
def _context_ok(text: str, start: int) -> bool:
    """Reject hedged / negated mentions ("疑似固定回显", "排除固定回显")."""
    prefix = text[max(0, start - 14):start]
    if _HEDGE_RE.search(prefix):
        return False
    if _NEG_PREFIX_RE.search(prefix):
        return False
    return True


def _norm_ep(value: Any) -> str:
    s = str(value or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        try:
            s = urlsplit(s).path or ""
        except Exception:
            return ""
    s = s.split("?", 1)[0].split("#", 1)[0].strip()
    if not s.startswith("/"):
        return ""
    s = s.rstrip("/")
    return s


def _endpoint_in_text(key: str, low: str) -> bool:
    """Token-aware endpoint match.

    A plain substring check made ``/password_reset`` match
    ``/password_reset.php`` and let a 404 on a *different* route refute the
    target.  Require a path boundary after the normalized endpoint (``/`` is
    allowed so ``/files`` matches ``/files/``).
    """
    if not key:
        return False
    return bool(re.search(re.escape(key) + r"(?![A-Za-z0-9_.-])", low))


def _endpoint_keys(row: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    for raw in (row.get("endpoint"),):
        k = _norm_ep(raw)
        if k:
            keys.add(k)
    eps = row.get("affected_endpoints")
    if isinstance(eps, str):
        try:
            eps = json.loads(eps) if eps.strip() else []
        except Exception:
            eps = []
    if isinstance(eps, (list, tuple, set)):
        for x in eps:
            k = _norm_ep(x)
            if k:
                keys.add(k)
    blob = f"{row.get('title') or ''}\n{row.get('evidence') or ''}"
    host = str(row.get("target") or "")
    with contextlib.suppress(Exception):
        for x in _finding_endpoint_paths(blob, host=host, bare=True):
            k = _norm_ep(x)
            if k:
                keys.add(k)
    return keys


def _mention_re(rid: int) -> re.Pattern[str]:
    return re.compile(_MENTION_RE.pattern.format(rid=int(rid)), re.I)


def _mentions_id(text: str, rid: int) -> bool:
    return bool(_mention_re(rid).search(str(text or "")))


_REPAIR_LINE_RE = re.compile(r"\n?\[修复\][^\n]*")
_PARENT_MARK_RE = re.compile(r"\[已并入 #\d+\]")


def _without_audit_noise(text: str) -> str:
    """Remove repair/parent markers before looking for a refuting mention.

    A merged child's ``[已并入 #N]`` marker and the repair trail's
    ``[修复] ...`` line are bookkeeping, not an explicit "finding #N is
    wrong" statement.  Counting them made a *verified* child refute its own
    canonical through the word "反证" in the repair line.
    """
    text = _REPAIR_LINE_RE.sub("", str(text or ""))
    return _PARENT_MARK_RE.sub("", text)


def _mention_refutes(text: str, rid: int) -> bool:
    """Explicit ``#rid`` mention plus a negative verdict near it (any field)."""
    blob = _without_audit_noise(text)
    if not blob or not rid:
        return False
    for m in _mention_re(rid).finditer(blob):
        lo = max(0, m.start() - 140)
        hi = min(len(blob), m.end() + 140)
        window = blob[lo:hi]
        for w in _REFUTE_WORD_RE.finditer(window):
            if _context_ok(blob, lo + w.start()):
                return True
    return False


def _near_scope(text: str, match: re.Match[str], tkeys: set[str], rid: int) -> bool:
    """The matched refutation is tied to the target endpoint / finding id."""
    lo = max(0, match.start() - 120)
    hi = min(len(text), match.end() + 120)
    window = text[lo:hi]
    if rid and _mentions_id(window, rid):
        return True
    low = window.lower()
    for key in tkeys:
        if _endpoint_in_text(str(key or ""), low):
            return True
    return False


_URL_TOKEN_RE = re.compile(r"https?://[^\s\"'<>()]+", re.I)
_PATH_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)")


def _path_mentions(text: str) -> list[tuple[int, int, str]]:
    """(start, end, normalized path) for URLs and bare request paths."""
    out: list[tuple[int, int, str]] = []
    covered: list[tuple[int, int]] = []
    for m in _URL_TOKEN_RE.finditer(text):
        covered.append((m.start(), m.end()))
        with contextlib.suppress(Exception):
            path = _norm_ep(urlsplit(m.group(0)).path or "/")
            if path:
                out.append((m.start(), m.end(), path))
    for m in _PATH_TOKEN_RE.finditer(text):
        if any(a <= m.start() < b for a, b in covered):
            continue
        path = _norm_ep(m.group(1))
        if path:
            out.append((m.start(), m.end(), path))
    out.sort()
    return out


def _endpoint_scope(text: str, match: re.Match[str], ep_keys: set[str], rid: int) -> bool:
    """Tie a 404 verdict to the *request path it actually reports*.

    Earlier `_near_scope` accepted any target endpoint appearing anywhere in a
    +/-120 char window.  In real task evidence a negative control read
    ``GET /reset_password?username=admin -> 404 Not Found ... oracle:
    /password_reset.php 与 /forgot 同 handler``; the nearby positive comparison
    made `/forgot` look like the 404 target, so unrelated `/forgot` SQLi
    findings were discarded.  Use the closest path mention before the 404 (or
    immediately after it when the sentence is "404 on /path").
    """
    keys = {_norm_ep(k) for k in ep_keys if _norm_ep(k)}
    if not keys:
        return False
    mentions = _path_mentions(text)
    before = [x for x in mentions if x[1] <= match.start()]
    after = [x for x in mentions if x[0] >= match.end()]
    if before and match.start() - before[-1][1] <= 120:
        # A nearby path exists: it is the subject of this 404, even if another
        # target path appears later in the same window as a positive comparison.
        return before[-1][2] in keys
    if after and after[0][0] - match.end() <= 80:
        return after[0][2] in keys
    # No path is tied to the 404: accept only an explicit target id right next
    # to the verdict ("finding #13 -> 404").
    lo = max(0, match.start() - 60)
    hi = min(len(text), match.end() + 60)
    return bool(rid and _mentions_id(_without_audit_noise(text[lo:hi]), rid))


def _family_of(row: dict[str, Any]) -> str:
    """Stable vulnerability family used to avoid cross-class refutation."""
    try:
        return str(_finding_class_family(
            str(row.get("vulnclass") or ""), str(row.get("title") or ""),
            str(row.get("root_cause") or "")) or "other").lower()
    except Exception:  # noqa: BLE001
        return "other"


def _families_conflict(target_family: str, refuter_family: str) -> bool:
    """Known different families must not refute each other.

    ``other`` is allowed as a wildcard because a human/verifier negative probe
    often has no vulnclass (e.g. "endpoint returns 404").  Known classes such
    as csrf vs sql_injection / sensitive_field_exposure are incompatible.
    """
    return bool(target_family and refuter_family
                and target_family != "other" and refuter_family != "other"
                and target_family != refuter_family)


def _fields_of(row: dict[str, Any]) -> dict[str, str]:
    evidence = "\n".join(str(row.get(k) or "") for k in
                         ("evidence", "evidence_quotes", "repro"))
    return {
        "title": str(row.get("title") or ""),
        "root_cause": str(row.get("root_cause") or ""),
        "verify_note": str(row.get("verify_note") or ""),
        "counterevidence": str(row.get("counterevidence") or ""),
        "evidence": evidence,
    }


def target_kinds_for(row: dict[str, Any]) -> set[str]:
    """Which refutation kinds can refute this finding's class at all."""
    title = str(row.get("title") or "")
    rc = str(row.get("root_cause") or "")
    vc = str(row.get("vulnclass") or "")
    # Claim metadata only: `repro` is an HTTP sample and routinely contains
    # `new_password=...` even for a pure SQLi finding.  Letting it decide the
    # claim class made "SQLi on /forgot" eligible for reset-not-persisted
    # refutation by a positive reset finding's own negative control.
    meta = f"{title}\n{rc}\n{vc}"
    fam = _finding_class_family(vc, title, rc)
    kinds = {"endpoint_missing", "generic_refute"}
    if _RCE_META_RE.search(meta) or fam == "command_injection":
        kinds |= {"rce_fixed_echo", "fixed_echo"}
    if fam in ("sql_injection", "path_traversal"):
        kinds.add("fixed_echo")
    if fam == "ssrf":
        kinds.add("ssrf_login_only")
    if fam == "file_upload" or _UPLOAD_TEXT_RE.search(meta):
        kinds.add("upload_not_executable")
    if _RESET_TEXT_RE.search(meta):
        kinds.add("reset_no_persistence")
    # 密码重置 / 账号接管类：只有 finding 明确声称"登录成功/接管"时才检查
    # 绑定凭据与后续登录证据（纯"重置接口回显"不能算接管）。
    if _TAKEOVER_CLAIM_RE.search(meta) and _CRED_RESET_TEXT_RE.search(meta):
        kinds.add("takeover_unproven")
    return kinds


def _collect_hits(
    target: dict[str, Any], fields: dict[str, str], *, kinds: set[str],
    oid: int, is_child: bool, row_scope: bool, mentioned: bool,
    primary_keys: set[str] | None = None,
) -> list[dict[str, Any]]:
    rid = int(target.get("id") or 0)
    tkeys = target.get("_keys") or set()
    # endpoint_missing must be scoped to the finding's primary endpoint, not
    # every path that happens to appear in its evidence.  Real task
    # t_1a2cb4e1413: #3 (/phpmyadmin/login.php) mentioned /inc/asset.php as the
    # credential source, so #1's "GET /inc/asset.php without f -> 404" negative
    # control was misread as proof that #3's endpoint was missing.
    ep_keys = set(primary_keys) if primary_keys else set(tkeys)
    all_text = "\n".join(fields.values())
    hits: list[dict[str, Any]] = []

    def _add(kind: str, field: str, match: str) -> None:
        hits.append({"id": int(oid or 0), "kind": kind, "field": field,
                     "match": str(match or "")[:120]})

    for kind in _KIND_ORDER:
        if kind not in kinds:
            continue
        if kind not in _KIND_FIELDS:
            continue
        rgx, scan_fields = _KIND_FIELDS[kind]
        seen_kind = False
        for field in scan_fields:
            text = fields.get(field) or ""
            if not text:
                continue
            for m in rgx.finditer(text):
                if not _context_ok(text, m.start()):
                    continue
                if kind == "generic_refute":
                    # "误报/不成立" alone is not enough: must name the target
                    # finding next to the verdict.  A merged child's bare
                    # "反证/误报" (or a repair marker) is not enough; the
                    # explicit `#id` check below handles real target mentions.
                    ok = False
                elif kind == "endpoint_missing":
                    # A 404 only proves the endpoint is missing when it is
                    # near the target's *primary* endpoint (or names the
                    # target finding next to the 404).  A passing mention of
                    # "finding #13" in a different finding's evidence must not
                    # let an unrelated `/reset_password -> 404` refute it.
                    # This holds for merged children too: a child materialized
                    # from a different claim (e.g. CSRF) can carry its own
                    # negative controls for other routes.
                    ok = _endpoint_scope(text, m, ep_keys, rid)
                elif field == "evidence":
                    ok = is_child or mentioned or _near_scope(text, m, tkeys, rid)
                else:
                    ok = (row_scope or _near_scope(text, m, tkeys, rid))
                if not ok:
                    continue
                _add(kind, field, m.group(0))
                seen_kind = True
                break
            if seen_kind:
                break
        if kind == "endpoint_missing" and not seen_kind:
            # Bare "返回 404" in a title is a deliberate verdict; verify_note
            # quotes are not (verify_http routinely embeds "HTTP 404").
            title = fields.get("title") or ""
            for m in _ENDPOINT_MISSING_TITLE_RE.finditer(title):
                if not _context_ok(title, m.start()):
                    continue
                if _endpoint_scope(title, m, ep_keys, rid):
                    _add(kind, "title", m.group(0))
                    break
        if kind == "reset_no_persistence" and not seen_kind:
            for field in _VERDICT_FIELDS:
                text = fields.get(field) or ""
                if not text:
                    continue
                for m in _RESET_ZERO_RE.finditer(text):
                    if not _context_ok(text, m.start()):
                        continue
                    # "变更 0 行" is ambiguous: a positive reset response can say
                    # "密码重置成功，命中 1 个账号，变更 0 行" (merged child #258's
                    # verify_note quotes exactly that).  Only count zero rows when
                    # the surrounding verdict is negative, not a success quote.
                    _win = text[max(0, m.start() - 40):m.end() + 40]
                    if (re.search(r"成功|命中\s*\d+\s*个账号|重置成功", _win)
                            and not re.search(r"未|失败|仍可|无效|没有|并未|但|not\s", _win, re.I)):
                        continue
                    if row_scope or _near_scope(text, m, tkeys, rid):
                        _add(kind, field, m.group(0))
                        break
                if any(h["kind"] == kind for h in hits):
                    break
        if kind == "generic_refute" and not seen_kind and _mention_refutes(all_text, rid):
            _add(kind, "mention", f"#{rid}")
    return hits


def _review_events_from_rows(rows: list[Any]) -> dict[int, tuple[str, str]]:
    """Map finding id -> (last verdict state, created_at) from activity rows."""
    out: dict[int, tuple[str, str]] = {}
    for r in rows or []:
        try:
            title = str(r["title"] if not isinstance(r, dict) else r.get("title") or "")
            ts = str(r["created_at"] if not isinstance(r, dict) else r.get("created_at") or "")
        except Exception:
            continue
        m = re.match(r"^复核发现 #(\d+)：(\S+)\s*$", title)
        if m:
            out[int(m.group(1))] = (m.group(2), ts)
    return out


def _cred_meta(c: dict[str, Any]) -> dict[str, Any]:
    raw = c.get("meta")
    if isinstance(raw, dict):
        return raw
    try:
        out = json.loads(str(raw or "{}"))
        return out if isinstance(out, dict) else {}
    except Exception:
        return {}


def _cred_is_valid(c: dict[str, Any]) -> bool:
    meta = _cred_meta(c)
    return bool(meta.get("session_valid") is True or
                str(meta.get("session_status") or "").strip().lower() in
                ("verified", "valid", "active"))


def _cred_is_invalid(c: dict[str, Any]) -> bool:
    meta = _cred_meta(c)
    if _cred_is_valid(c):
        return False
    if meta.get("session_valid") is False:
        return True
    return str(meta.get("session_status") or "").strip().lower() in (
        "candidate", "invalid", "failed", "expired", "stale", "unverified")


def _cred_failure_detail(c: dict[str, Any]) -> str:
    meta = _cred_meta(c)
    reason = str(meta.get("status_reason") or "")
    err = str(meta.get("last_login_error") or "")
    last = meta.get("last_login_status")
    if _LOGIN_FAIL_RE.search(f"{reason}\n{err}"):
        return f"last_login_status={last}; {reason[:80]}"
    if str(last) in ("400", "401", "403", "404", "405", "422", "500", "502", "503"):
        return f"last_login_status={last}; {reason[:80]}"
    low = reason.lower()
    if "fail" in low or "invalid" in low or "error" in low:
        return f"status_reason={reason[:80]}"
    return ""


def _login_attempts(exchanges: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """POST login attempts that failed (wrong-password text or login page only)."""
    out: list[dict[str, Any]] = []
    for ex in exchanges or []:
        if str(ex.get("method") or "").upper() != "POST":
            continue
        url = str(ex.get("url") or "")
        if not re.search(r"login|signin|sign-in|auth", url, re.I):
            continue
        req = str(ex.get("req_body") or "")
        body = str(ex.get("resp_body") or "")
        user, pw = "", ""
        with contextlib.suppress(Exception):
            from urllib.parse import parse_qs

            q = parse_qs(req, keep_blank_values=True)
            for k in ("username", "user", "email", "loginName", "login_name", "account"):
                if q.get(k):
                    user = str(q[k][0] or "")
                    break
            for k in ("password", "passwd", "pwd", "pass"):
                if q.get(k):
                    pw = str(q[k][0] or "")
                    break
        if not user:
            with contextlib.suppress(Exception):
                obj = json.loads(req)
                if isinstance(obj, dict):
                    for k in ("username", "user", "email", "loginName", "login_name"):
                        if obj.get(k):
                            user = str(obj[k])
                            break
                    for k in ("password", "passwd", "pwd", "pass"):
                        if obj.get(k):
                            pw = str(obj[k])
                            break
        if not user:
            continue
        m = _LOGIN_FAIL_RE.search(body)
        page_only = bool(_LOGIN_PAGE_RE.search(body)) and not bool(_LOGIN_SUCCESS_RE.search(body))
        if not (m or page_only):
            continue
        out.append({
            "id": int(ex.get("id") or 0),
            "ts": str(ex.get("ts") or ""),
            "username": user,
            "password": pw,
            "match": (m.group(0) if m else "login page only")[:40],
        })
    return out


def _associated_credential_ids(row: dict[str, Any],
                               credentials: list[dict[str, Any]] | None) -> list[int]:
    """Credentials bound to a takeover claim (id mention / literal creds / claimed user)."""
    blob = _credential_blob(row)
    explicit = _explicit_credential_ids(row)
    claimed_users: set[str] = set()
    for m in re.finditer(r"username\s*[=:]\s*([A-Za-z0-9_.@\-]{1,64})", blob, re.I):
        claimed_users.add(m.group(1).lower())
    # "(admin/QsightPwn2026!)" style account/password pair in evidence.
    for m in re.finditer(r"\(([A-Za-z0-9_.@\-]{2,40})\s*/\s*([^\s)]{4,80})\)", blob):
        claimed_users.add(m.group(1).lower())
    out: list[int] = []
    for c in credentials or []:
        cid = int(c.get("id") or 0)
        if not cid:
            continue
        cu = str(c.get("username") or "")
        cp = str(c.get("password") or "")
        hit = cid in explicit
        if not hit and cu and cp and len(cp) >= 4 and cu in blob and cp in blob:
            hit = True
        if not hit and not explicit and cu and cu.lower() in claimed_users:
            # No explicit id in the finding: bind by claimed username + login-ish
            # credential endpoint only (avoids grabbing unrelated fixture creds).
            ep = str(c.get("endpoint") or "")
            with contextlib.suppress(Exception):
                ep = urlsplit(ep).path or ep
            if re.search(r"login|signin|sign-in|auth", ep, re.I):
                hit = True
        if hit and cid not in out:
            out.append(cid)
    return out


def _credential_blob(row: dict[str, Any]) -> str:
    return "\n".join(str(row.get(k) or "") for k in (
        "title", "root_cause", "evidence", "evidence_quotes", "verify_note", "repro",
        "counterevidence"))


def _explicit_credential_ids(row: dict[str, Any]) -> set[int]:
    blob = _credential_blob(row)
    out: set[int] = set()
    for pat in (r"credential_id\s*[=:]\s*(\d+)", r"credential\s*#\s*(\d+)",
                r"credentials?\s*#\s*(\d+)", r"凭据\s*#\s*(\d+)"):
        out |= {int(x) for x in re.findall(pat, blob, re.I)}
    return out


def _claimed_reset_pairs(row: dict[str, Any]) -> set[tuple[str, str]]:
    """(username, password) pairs the finding itself says were used for reset.

    Only the primary evidence (before auto-merge appendices) counts: appended
    old findings may mention other accounts/passwords and must not widen which
    failed logins can refute this claim.  ``verify_note`` is included because
    the independent retester often records the replay request there.
    """
    primary = _APPEND_SPLIT_RE.split(str(row.get("evidence") or ""))[0]
    blob = "\n".join((
        str(row.get("title") or ""), str(row.get("root_cause") or ""),
        primary, str(row.get("verify_note") or ""),
    ))
    pairs: set[tuple[str, str]] = set()

    def _add(u: str, p: str) -> None:
        u = str(u or "").strip().lower()
        p = str(p or "").strip()
        if u and p:
            pairs.add((u, p))

    # username=...&new_password=... / JSON-ish username:... password:...
    for m in re.finditer(
            r"(?:username|user|account|email)\s*[=:]\s*([A-Za-z0-9_.@%\-]+)"
            r"[^\n&]{0,160}?(?:new_password|password|passwd|pwd)\s*[=:]\s*"
            r"([^\s&,，;；\"'<>]+)", blob, re.I):
        _add(unquote(m.group(1)), unquote(m.group(2)))
    # new_password=...&username=...
    for m in re.finditer(
            r"(?:new_password|password|passwd|pwd)\s*[=:]\s*"
            r"([^\s&,，;；\"'<>]+)[^\n&]{0,160}?"
            r"(?:username|user|account|email)\s*[=:]\s*([A-Za-z0-9_.@%\-]+)",
            blob, re.I):
        _add(unquote(m.group(2)), unquote(m.group(1)))
    # "(admin/QsightPwn2026!)" style pair.
    for m in re.finditer(r"\(([A-Za-z0-9_.@\-]{2,40})\s*/\s*([^\s)]{4,80})\)", blob):
        _add(m.group(1), m.group(2))
    return pairs


def _takeover_hits(row: dict[str, Any], credentials: list[dict[str, Any]] | None,
                   exchanges: list[dict[str, Any]] | None,
                   verified_ts: str) -> list[dict[str, Any]]:
    """Refute "reset response == account takeover" when the claimed session fails.

    Two explicit patterns (lead-provided #242 incident):

    * credential-bound: the bound credential currently has
      ``session_valid=false`` / ``session_status=candidate`` and a login failure
      (credential meta or a POST /login exchange answering 密码错误 / login page);
    * claim-without-auth-evidence: the finding claims login/takeover success but
      its proof quotes contain only the reset response (no session/authenticated
      page marker) and no bound credential is currently valid.
    """
    blob = "\n".join(str(row.get(k) or "") for k in (
        "title", "root_cause", "vulnclass", "evidence", "evidence_quotes",
        "verify_note", "repro"))
    if not (_TAKEOVER_CLAIM_RE.search(blob) and _CRED_RESET_TEXT_RE.search(blob)):
        return []
    cred_list = [c for c in (credentials or []) if isinstance(c, dict)]
    cred_by_id = {int(c.get("id") or 0): c for c in cred_list}
    explicit_ids = _explicit_credential_ids(row)
    claimed_pairs = _claimed_reset_pairs(row)
    assoc_ids = _associated_credential_ids(row, cred_list)
    if claimed_pairs:
        # A failed login with a *different* password must not refute "reset
        # changed the password to P and login as P succeeded".  Bind only the
        # credential(s) for the claimed account+password, or explicitly named
        # credential ids.  (Real task: old-password creds for zhangwei were
        # treated as refutation of a verified reset to Test88888.)
        _claimed_users = {u for u, _ in claimed_pairs}
        _claimed_pwds = {p for _, p in claimed_pairs}
        assoc_ids = [
            i for i in assoc_ids
            if i in explicit_ids or (
                str((cred_by_id.get(i) or {}).get("username") or "").lower()
                in _claimed_users
                and str((cred_by_id.get(i) or {}).get("password") or "")
                in _claimed_pwds
            )
        ]
    assoc = [cred_by_id[i] for i in assoc_ids if i in cred_by_id]
    # A claim can legitimately be backed by more than one credential row (e.g.
    # one verified main-app admin session plus a later candidate copy against
    # another endpoint).  If ANY associated credential is currently valid, the
    # claim is not "takeover unproven"; do not let a stale/cross-endpoint
    # candidate row refute a finding backed by a valid verified session.
    if any(_cred_is_valid(c) for c in assoc):
        return []
    attempts = _login_attempts(exchanges)
    hits: list[dict[str, Any]] = []

    for c in assoc:
        cid = int(c.get("id") or 0)
        if not _cred_is_invalid(c):
            continue
        cu = str(c.get("username") or "")
        cp = str(c.get("password") or "")
        detail = _cred_failure_detail(c)
        matching_ex: list[dict[str, Any]] = []
        for a in attempts:
            if cu and a["username"] and a["username"].lower() != cu.lower():
                continue
            if cp and a["password"] and a["password"] != cp:
                continue
            matching_ex.append(a)
        if not (detail or matching_ex):
            continue
        # Respect a newer independent re-verification: the current credential /
        # meta state must not predate the target's latest successful verification.
        ev_ts = str(c.get("updated_at") or c.get("created_at") or "")
        with contextlib.suppress(Exception):
            st_at = str(_cred_meta(c).get("status_at") or "")
            if st_at > ev_ts:
                ev_ts = st_at
        ex_ts = max([str(a.get("ts") or "") for a in matching_ex] or [""])
        if ex_ts > ev_ts:
            ev_ts = ex_ts
        if verified_ts and ev_ts and ev_ts < verified_ts:
            continue
        meta = _cred_meta(c)
        ex_txt = "、".join(f"exchange#{a['id']}({a['match']})" for a in matching_ex[:4])
        detail_txt = (f"credential #{cid} {cu}: session_valid={meta.get('session_valid')},"
                      f" session_status={meta.get('session_status')},"
                      f" {detail or 'login failed'}"
                      + (f"; 登录响应={ex_txt}" if ex_txt else ""))
        hits.append({"id": cid, "kind": "takeover_unproven", "field": "credential",
                     "match": detail_txt[:120], "source": "credential",
                     "exchanges": [a["id"] for a in matching_ex[:6]]})

    if not hits:
        quotes = str(row.get("evidence_quotes") or "")
        note = str(row.get("verify_note") or "")
        valid_linked = any(_cred_is_valid(c) for c in assoc)
        has_post_auth = bool(_POST_AUTH_QUOTE_RE.search(quotes) or
                             _POST_AUTH_PAGE_RE.search(note))
        if not valid_linked and not has_post_auth:
            hits.append({
                "id": 0, "kind": "takeover_unproven", "field": "proof_quotes",
                "match": ("声称登录/接管成功，但 proof quotes 只有重置响应，"
                          "没有 session/认证后页面证据"),
                "source": "proof_quotes"})
    return hits


def plan_contradictions(
    rows: list[dict[str, Any]] | list[Any],
    review_events: dict[int, tuple[str, str]] | None = None,
    *, kinds: set[str] | None = None,
    credentials: list[dict[str, Any]] | None = None,
    exchanges: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Pure planning step: which verified findings should be downgraded, and why.

    ``review_events`` maps finding id -> latest review activity (state, ts);
    when absent, ``updated_at`` is used as the verification timestamp.
    """
    review_events = review_events or {}
    all_rows = [dict(r) for r in rows or []]
    child_map: dict[int, list[dict[str, Any]]] = {}
    for r in all_rows:
        for pid in _PARENT_RE.findall(str(r.get("verify_note") or "")):
            child_map.setdefault(int(pid), []).append(r)
    plans: list[dict[str, Any]] = []
    checked = 0
    for r in all_rows:
        rid = int(r.get("id") or 0)
        if not rid or str(r.get("status") or "").strip().lower() == "merged":
            continue
        if str(r.get("verify_state") or "").strip().lower() != "verified":
            continue
        checked += 1
        tkeys = _endpoint_keys(r)
        target = dict(r)
        target["_keys"] = tkeys
        tk = target_kinds_for(r)
        if kinds:
            tk = tk & set(kinds)
        if not tk:
            continue
        target_family = _family_of(r)
        _primary = _norm_ep(r.get("endpoint"))
        primary_keys = {_primary} if _primary else set(tkeys)
        ev = review_events.get(rid)
        has_verify_activity = bool(ev and str(ev[0] or "").lower() == "verified")
        verified_ts = (str(ev[1] or "") if has_verify_activity
                       else str(r.get("updated_at") or r.get("created_at") or ""))
        children = child_map.get(rid, [])
        child_ids = {int(c["id"]) for c in children}
        hits: list[dict[str, Any]] = []

        # 1) RCE fixed-command-map self-check (existing oracle_quality rule).
        if "rce_fixed_echo" in tk:
            blob = "\n".join(str(r.get(k) or "") for k in
                             ("evidence", "evidence_quotes", "verify_note"))
            with contextlib.suppress(Exception):
                res = _oq.assess_command_evidence(blob)
                if str(res.get("verdict") or "") == "fixed_command_echo":
                    hits.append({"id": rid, "kind": "rce_fixed_echo", "field": "self",
                                 "match": str(res.get("reason") or "fixed_command_echo")[:120]})

        # 1b) "reset response == account takeover" check against the bound
        #     credential's current session state and POST /login exchanges.
        if "takeover_unproven" in tk:
            with contextlib.suppress(Exception):
                for h in _takeover_hits(r, credentials, exchanges, verified_ts):
                    h["source"] = h.get("source") or "credential"
                    hits.append(h)

        # 2) Later / same-finding findings that explicitly refute this one.
        for o in all_rows:
            oid = int(o.get("id") or 0)
            if not oid or oid == rid:
                continue
            ost = str(o.get("status") or "").strip().lower()
            is_child = oid in child_ids
            if ost == "merged" and not is_child:
                continue
            ostate = str(o.get("verify_state") or "").strip().lower()
            # A discarded row is not reliable refutation evidence.
            if ostate == "discarded":
                continue
            # A negative verdict counts only when the refuter reached that
            # verdict on its own review.  Rows that merely inherited a
            # negative state/notes from a merge (e.g. a CSRF finding that
            # absorbed an old failed reset finding) are not independent
            # refutation evidence.  For such reviewed negatives the freshness
            # clock is the review time, not `updated_at` (which a later merge
            # may bump even though the negative evidence is old).
            o_ev = review_events.get(oid)
            o_ev_state = str(o_ev[0] or "").strip().lower() if o_ev else ""
            o_ev_ts = str(o_ev[1] or "") if o_ev else ""
            if ostate in NEGATIVE_STATES:
                if o_ev_state not in NEGATIVE_STATES:
                    continue
                o_ts = o_ev_ts or str(o.get("updated_at") or o.get("created_at") or "")
            else:
                o_ts = str(o.get("updated_at") or o.get("created_at") or "")
            # Only evidence newer than the target's latest successful
            # verification may refute it (independent re-verify wins).
            if verified_ts and o_ts and o_ts < verified_ts:
                continue
            fields = _fields_of(o)
            all_text = "\n".join(fields.values())
            mentioned = _mentions_id(all_text, rid)
            row_scope = bool(is_child or mentioned or (tkeys & _endpoint_keys(o)))
            cross_family = _families_conflict(target_family, _family_of(o))
            for h in _collect_hits(target, fields, kinds=tk, oid=oid,
                                   is_child=is_child, row_scope=row_scope,
                                   mentioned=mentioned, primary_keys=primary_keys):
                # A CSRF/CSRF-ish negative finding must not negate an SQLi or
                # takeover chain just because both live on the same page.
                # endpoint_missing is already scoped to the primary endpoint
                # and generic_refute requires an explicit refuting mention.
                if cross_family and str(h.get("kind") or "") not in (
                        "endpoint_missing", "generic_refute"):
                    continue
                h["source"] = "merged_child" if is_child else "finding"
                hits.append(h)

        # 3) New reports merged directly into the canonical: the report's
        #    evidence is appended under "同根因合并（新上报）".  Only fresh
        #    appended evidence (an update AFTER the last verification) counts.
        appended = _APPEND_SPLIT_RE.split(str(r.get("evidence") or ""))[1:]
        if appended and (not has_verify_activity or
                         str(r.get("updated_at") or "") > verified_ts):
            for seg in appended:
                if not str(seg or "").strip():
                    continue
                seg_fields = {"title": "", "root_cause": "", "verify_note": "",
                              "counterevidence": "", "evidence": str(seg)}
                seg_text = str(seg)
                for h in _collect_hits(target, seg_fields, kinds=tk, oid=0,
                                       is_child=False, row_scope=False,
                                       mentioned=_mentions_id(seg_text, rid),
                                       primary_keys=primary_keys):
                    h["source"] = "appended_report"
                    h["match"] = (h.get("match") or seg_text[:120]).strip()
                    hits.append(h)

        if not hits:
            continue
        hit_kinds = {str(h.get("kind") or "") for h in hits}
        primary = next((k for k in _KIND_ORDER if k in hit_kinds), "generic_refute")
        target_state = "discarded" if "endpoint_missing" in hit_kinds else "not_reproduced"
        refuter_ids: list[int] = []
        credential_ids: list[int] = []
        exchange_ids: list[int] = []
        for h in hits:
            if str(h.get("source") or "") == "credential":
                _cid = int(h.get("id") or 0)
                if _cid and _cid not in credential_ids:
                    credential_ids.append(_cid)
            for _ex in h.get("exchanges") or []:
                _exi = int(_ex or 0)
                if _exi and _exi not in exchange_ids:
                    exchange_ids.append(_exi)
            hid = int(h.get("id") or 0)
            if (str(h.get("source") or "") in ("finding", "merged_child", "appended_report")
                    and hid and hid != rid and hid not in refuter_ids):
                refuter_ids.append(hid)
        plans.append({
            "finding_id": rid,
            "title": str(r.get("title") or ""),
            "endpoint": str(r.get("endpoint") or ""),
            "kind": primary,
            "kinds": [k for k in _KIND_ORDER if k in hit_kinds],
            "target_state": target_state,
            "refuters": hits,
            "refuter_ids": refuter_ids,
            "credential_ids": credential_ids,
            "exchange_ids": exchange_ids,
            "self_refuted": any(h.get("id") == rid and h.get("field") == "self" for h in hits),
            "merged_children": sorted(child_ids),
        })
    return {"checked": checked, "plans": plans}


# --------------------------------------------------------------------------- #
# DB side: read activities, apply downgrade + audit trail
# --------------------------------------------------------------------------- #
async def _load_review_events(store: Any, task_id: str) -> dict[int, tuple[str, str]]:
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT title, created_at FROM activity WHERE task_id=?"
            " AND title LIKE '复核发现 #%' ORDER BY id", (task_id,))
        return _review_events_from_rows([dict(r) for r in (rows or [])])
    return {}


async def _load_credentials(store: Any, task_id: str) -> list[dict[str, Any]]:
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, task_id, label, username, password, token, cookie, endpoint,"
            " protocol, source, meta, created_at, updated_at"
            " FROM credentials WHERE task_id=?", (task_id,))
        return [dict(r) for r in (rows or [])]
    return []


async def _load_login_exchanges(store: Any, task_id: str) -> list[dict[str, Any]]:
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, ts, method, url, status, req_body, resp_body FROM exchanges"
            " WHERE task_id=? AND (LOWER(url) LIKE '%login%' OR LOWER(url) LIKE '%signin%'"
            " OR LOWER(url) LIKE '%sign-in%' OR LOWER(url) LIKE '%auth%')"
            " ORDER BY id", (task_id,))
        return [dict(r) for r in (rows or [])]
    return []


def _reason_text(plan: dict[str, Any]) -> str:
    rid = int(plan["finding_id"])
    rids = plan.get("refuter_ids") or []
    kinds = ", ".join(plan.get("kinds") or [plan.get("kind") or "?"])
    if plan.get("self_refuted"):
        who = "自证固定回显"
    elif rids:
        who = "反证 finding " + "、".join(f"#{x}" for x in rids)
    elif "takeover_unproven" in (plan.get("kinds") or []):
        who = "绑定凭据 session_valid=false / 登录失败响应 / 缺少认证后页面证据"
    else:
        who = "新反证证据"
    ep = str(plan.get("endpoint") or "")
    return (f"finding #{rid}{(' ' + ep) if ep else ''} 的 verified 结论被"
            f"{'同端点/同 finding 的' if rids else ''}新反证证据否定"
            f"（{kinds}；来源：{who}）")


async def _apply_plan(store: Any, task_id: str, plan: dict[str, Any]) -> dict[str, Any]:
    from qsight.db.base import now as _now

    rid = int(plan["finding_id"])
    state = str(plan.get("target_state") or "not_reproduced")
    kind = str(plan.get("kind") or "generic_refute")
    reason = _reason_text(plan)
    ts = _now()
    note = (f"\n[反证审计:{kind}] {reason}；verify_state→{state}、impact_state→suspected、"
            "proof_level→0、proof_basis 清空；旧 merged 子项验证等级作废")[:500]
    refs = [f"finding:{rid}"] + [f"finding:{x}" for x in (plan.get("refuter_ids") or [])]
    for h in plan.get("refuters") or []:
        if str(h.get("source") or "") == "credential" and int(h.get("id") or 0):
            _cref = f"credential:{int(h['id'])}"
            if _cref not in refs:
                refs.append(_cref)
        for _ex in h.get("exchanges") or []:
            _eref = f"exchange:{int(_ex)}"
            if _eref not in refs:
                refs.append(_eref)

    # 1) canonical: clear proof + impact, keep a trace in verify_note.
    await store._exec(
        "UPDATE findings SET verify_state=?, impact_state='suspected', proof_level=0,"
        " proof_basis='', report='',"
        " disposition=CASE WHEN COALESCE(disposition,'')='fixed' THEN 'open' ELSE disposition END,"
        " status=CASE WHEN COALESCE(status,'')='fixed' THEN 'open' ELSE status END,"
        " verify_note=substr(COALESCE(verify_note,'') || ?,1,1000), updated_at=?"
        " WHERE task_id=? AND id=? AND COALESCE(status,'')<>'merged'",
        (state, note, ts, task_id, rid))
    with contextlib.suppress(Exception):
        from qsight.core import belief_graph as _bg
        await _bg.invalidate_finding(store, task_id, rid, f"反证审计[{kind}]：{reason}")
    if state != "not_reproduced":
        # belief_graph.invalidate_finding always writes not_reproduced; restore
        # the stronger "discarded" verdict when the evidence is an endpoint
        # that does not exist.
        await store._exec(
            "UPDATE findings SET verify_state=?, updated_at=? WHERE task_id=? AND id=?",
            (state, ts, task_id, rid))

    # 2) merged children: stale verification/proof must not survive or be
    #    referenced after the canonical was refuted.
    cleaned_children: list[int] = []
    for cid in plan.get("merged_children") or []:
        cid_i = int(cid or 0)
        if not cid_i:
            continue
        child_state = "discarded" if state == "discarded" else "not_reproduced"
        c_note = (f"\n[反证传播] 并入的 canonical #{rid} 已被反证（{kind}）："
                  "旧验证等级作废，不再作为 verified 证据被引用")[:400]
        try:
            await store._exec(
                "UPDATE findings SET verify_state=?, impact_state='suspected', proof_level=0,"
                " proof_basis='', report='', verify_note=substr(COALESCE(verify_note,'') || ?,1,1000),"
                " updated_at=? WHERE task_id=? AND id=? AND COALESCE(status,'')='merged'",
                (child_state, c_note, ts, task_id, cid_i))
            with contextlib.suppress(Exception):
                from qsight.core import belief_graph as _bg
                await _bg.invalidate_finding(
                    store, task_id, cid_i,
                    f"反证传播：canonical #{rid} 已被反证（{kind}）；merged 子项旧验证等级作废")
            if child_state != "not_reproduced":
                await store._exec(
                    "UPDATE findings SET verify_state=? WHERE task_id=? AND id=?",
                    (child_state, task_id, cid_i))
            cleaned_children.append(cid_i)
        except Exception:
            continue

    # 3) Review activity (also the timestamp freshness uses on re-verification).
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", f"复核发现 #{rid}：{state}",
            f"{reason}；proof_level=0；merged 子项清理={cleaned_children or '无'}", kind="system")

    # 4) claims correction (audit/correction layer, never a second truth source).
    claim_id = 0
    with contextlib.suppress(Exception):
        from qsight.core import claims as _claims
        claim_id = await _claims.record_finding_refutation(
            store, task_id, rid, title=str(plan.get("title") or ""),
            old_status="verified", new_status="refuted",
            reason=f"{reason}；kinds={plan.get('kinds')}；refuters={plan.get('refuter_ids')}；"
                   f"merged_children={cleaned_children}",
            evidence_refs=refs, affected=f"finding:{rid}")

    # 5) decision receipt (if the module/table is available).
    with contextlib.suppress(Exception):
        from qsight.core import decision_receipts as _dr
        await _dr.record(
            store, task_id, decision="downgrade_verified_finding",
            rule=f"contradiction:{kind}", evidence_refs=refs,
            affected=f"finding:{rid}",
            changed=(f"verify_state=verified->{state}; impact_state->suspected; "
                     f"proof_level->0; proof_basis cleared; merged_children={cleaned_children}"))

    return {
        "finding_id": rid,
        "kind": kind,
        "kinds": list(plan.get("kinds") or []),
        "state": state,
        "refuters": list(plan.get("refuter_ids") or []),
        "merged_children": cleaned_children,
        "claim_id": claim_id,
    }


async def audit_contradictions(
    store: Any, task_id: str, *, apply: bool = True,
    kinds: set[str] | None = None,
) -> dict[str, Any]:
    """Scan a task's verified findings for explicit refutation and downgrade.

    Returns ``{"checked": N, "downgraded": [...], "applied": bool}``.  With
    ``apply=False`` this is a pure dry run (no DB writes).
    """
    try:
        raw = await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? ORDER BY id", (task_id,)) or []
        rows = [dict(r) for r in raw]
    except Exception:
        return {"checked": 0, "downgraded": [], "applied": False}
    events = await _load_review_events(store, task_id)
    credentials = await _load_credentials(store, task_id)
    exchanges = await _load_login_exchanges(store, task_id)
    planned = plan_contradictions(rows, events, kinds=kinds,
                                  credentials=credentials, exchanges=exchanges)
    plans = planned.get("plans") or []
    if not apply:
        return {"checked": int(planned.get("checked") or 0), "downgraded": plans,
                "applied": False}
    done: list[dict[str, Any]] = []
    for plan in plans:
        try:
            done.append(await _apply_plan(store, task_id, plan))
        except Exception:
            continue
    return {"checked": int(planned.get("checked") or 0), "downgraded": done,
            "applied": True}


__all__ = [
    "NEGATIVE_STATES", "plan_contradictions", "target_kinds_for",
    "audit_contradictions",
]
