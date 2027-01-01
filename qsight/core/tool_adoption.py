"""Generic signal → preferred capability-tool adoption hints (docs/350 §6.2).

Why this module exists
----------------------
The capability adapters (``graph_walk`` / ``template_probe`` / ``race_experiment`` /
``blind_extract`` / ``run_oracle``) were implemented and unit-tested, but the
63-task evaluation showed **zero real adoptions**: the planner/worker kept
hand-writing bash/http scripts.  The missing link was a deterministic,
typed recommendation on the NextAction:

    preferred_tool / fallback_tool  ← generic signals in the current action,
                                       hypothesis, oracle and task brief

This module is intentionally tiny and pure (no store / IO / network):

* :func:`recommend_tools` ranks the next tool from **generic** signals only
  (oracle instability, leaked key + auth, ref/related, race, blind, template,
  source).  It never names a target, path, product or challenge.
* :func:`resolve_for_available` degrades a recommendation when the preferred
  tool is **not actually bound** in the worker's tool list: it promotes the
  fallback, or drops the hint entirely.  A missing tool is never forced.
* :func:`resolve_worker_recommendation` merges explicit payload hints, the
  controller's last NextAction and the intent's own signals.
* :func:`render_worker_hint` renders a compact, bounded prompt block for the
  worker; :func:`render_controller_hint` renders the controller line.

Generic Web capability hints
----------------------------
``core/web_capability_pack.py`` supplies narrow mechanism-signal rules (browser
capture/replay, IDOR/BOLA, SSRF callback, NoSQL operators, JWT/session, auth
lifecycle, command-execution oracle, AI workflow/model API).  They are consulted
only after the generic rules above (except browser/command hints, which run
before the template rule so "SPA 渲染" is not misread as SSTI).  Plain web
vocabulary does not trigger them: e.g. a bare "SQL injection on login form"
still returns no hint.  Every candidate is filtered against the bound tools, so
an unavailable tool is never forced.

Specialist families
-------------------
The three specialist adapters (``ai-app-assessment`` / ``firmware-binary`` /
``raw-line-protocol``) are recommended from **semantic** signals too: AI / LLM /
RAG / prompt-injection wording, firmware / binary / ELF / reverse-engineering
wording, and raw TCP line-protocol wording.  The patterns are generic domain
terms only - no benchmark family codes, target names or paths.  A specialist
recommendation follows the same contract as any other: it is a hint, never a
forced tool; :func:`_resolve` promotes the conventional fallback (or drops the
hint) when the specialist adapter is not actually bound.

All functions accept/return plain Python values and are safe to call from
``solver_controller``, ``agents`` and ``graphs/worker`` without importing them.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterable, Mapping
from typing import Any

#: Tools this module may recommend.  The core names are real worker tools
#: (``T_WORKER``); specialist entries are capability adapter names.  The
#: worker-side resolver filters every candidate against the tools actually
#: bound, so an unbound specialist is never forced.
CAPABILITY_TOOLS: tuple[str, ...] = (
    "run_oracle", "blind_extract", "graph_walk", "template_probe",
    "race_experiment", "source_audit",
    # Specialist adapters (wired into capability_adapters by default).
    "ai-app-assessment", "firmware-binary", "raw-line-protocol",
    # Generic Web capability pack routes (core/web_capability_pack.py).
    "browser", "oast_new", "oast_check", "probe_matrix", "jwt_tool",
    "identity_action",
)
#: Specialist adapter names this module may recommend from domain signals.
SPECIALIST_TOOLS: tuple[str, ...] = (
    "ai-app-assessment", "firmware-binary", "raw-line-protocol",
)
#: Conventional fallbacks (non-capability tools already in the lean worker core).
FALLBACK_TOOLS: tuple[str, ...] = ("http_request", "read_file")

_TEXT_FIELDS: tuple[str, ...] = (
    "action", "summary", "hypothesis", "technique", "reason", "goal",
    "current_hypothesis", "done_when", "expected_evidence", "predicate",
)

# --------------------------------------------------------------------------- #
# generic signal patterns (lower-cased text; no target/challenge vocabulary)
# --------------------------------------------------------------------------- #
_ORACLE_UNSTABLE = (
    r"oracle[\s_\-]*(?:auto[\s_\-]*)?(?:不稳定|不稳定|unstable|不收敛|无法分离|无法区分|对照失败|对照不稳定)",
    r"(?:不稳定|unstable|对照失败|对照组失败|对照不稳定)[\s_\-]*oracle",
    r"oracle[\s_\-]*fallback",
    r"oracle[\s_\-]*auto.{0,16}(?:失败|不稳定|unstable|exhausted|无法分离)",
    r"正负对照.{0,8}(?:不稳定|失败|无法分离)",
    r"对照组.{0,8}(?:不稳定|失败|无法分离)",
    r"无法稳定分离|no\s+stable\s+separation|did\s+not\s+separate",
)
_BLIND = (
    r"盲注|盲打|盲提取|盲命令|盲信号|盲\s*oracle|盲(?!目|测|扫|猜|区)",
    r"\bblind\b|blind[\s_\-]?(?:extract|extraction|oracle|injection|sql|command|ssrf|rce)",
    r"不回显|无回显|没有回显|无输出|没有输出|no[\s_\-]?output|no\s+echo",
    r"逐字符|逐位|按字符|按位|字符集|character[\s_\-]?by[\s_\-]?character",
    r"时间盲|时延盲|布尔盲|boolean[\s_\-]?blind|timing[\s_\-]?blind",
    r"oracle.{0,24}(?:提取|extract|逐字符|字符集|chunk)|(?:提取|extract).{0,24}oracle",
)
_RACE = (
    r"竞态|并发|超卖|幂等|重复提交|重复核销|重复领取|重复支付|双花|限购|库存|余额|优惠券",
    r"\brace\b|race[\s_\-]?(?:condition|window|experiment|probe)|concurren|idempoten|"
    r"double[\s_\-]?spend|oversell|coupon|replay[\s_\-]?attack|throttle|rate[\s_\-]?limit|atomicity",
)
_KEY_LEAK = (
    r"key[\s_\-]?leak|leak(?:ed|ing)?[\s_\-]?(?:key|secret|token|credential)|secret[\s_\-]?leak|"
    r"source[\s_\-]?leak|leaked[\s_\-]?source",
    r"api[\s_\-]?key|signing[\s_\-]?key|private[\s_\-]?key|jwt[\s_\-]?secret|secret[\s_\-]?key|"
    r"app[\s_\-]?secret|client[\s_\-]?secret|access[\s_\-]?key",
    r"密钥(?:泄露|泄漏|暴露|外泄)|(?:泄露|泄漏|暴露|外泄).{0,10}(?:密钥|key|secret)|"
    r"源码(?:泄露|泄漏)|凭据(?:泄露|泄漏)|私钥",
)
_AUTH = (
    r"\bauth(?:entication|orization|enticate|orize|d)?\b|\bjwt\b|\bbearer\b|\boauth2?\b|"
    r"\bsession\b|\bcookie\b|\btoken\b|\blogin\b|\bsignin\b|\bsignature\b|"
    r"\b(?:access|refresh)[\s_\-]?token\b|\bapi[\s_\-]?key\b",
    r"认证|鉴权|授权|登录|会话|令牌|签名|权限|身份",
)
_REF_RELATED = (
    r"\bref(?:s|erence|erences)?\b|ref=|/ref|\{ref\}|related|relation|relationship|"
    r"travers|bfs|\bgraph\b|\bnode\b|\bedge\b|tenant|workspace|associations?",
    r"关系图|关系边|关系查询|关系遍历|关联查询|关联接口|关联关系|关联对象|遍历|"
    r"引用链|对象图|图遍历|节点|关系",
)
_TEMPLATE = (
    r"template|ssti|render|preview|expression|layout|compile|jinja|twig|freemarker|"
    r"thymeleaf|velocity|handlebars|mustache|\bejs\b|\bpug\b|nunjucks|\{\{",
    r"模板|渲染|表达式|预览|主题|皮肤",
)
_SOURCE = (
    r"source[\s_\-]?(?:code|audit|leak|review)|src/|\.py\b|\.js\b|\.go\b|\.java\b|\.php\b|"
    r"data[\s_\-]?flow|sink|grep|源码|源码审计|审计|数据流|过滤点|文件:行|file:line",
)

#: URL / 绝对路径目标（含无 scheme 的 host/path）。它们里面的 `.php`/`.js` 是
#: 目标端点后缀，不是"源码/数据流"信号；参数发散意图曾因此被误推 source_audit。
_URL_OR_PATH_RE = re.compile(
    r"(?i)\b(?:https?|wss?|ftp)://[A-Za-z0-9._~%:/?#\[\]@!$&'()*+,;=-]+"
    # 无 scheme 的 host/path：必须带路径斜杠，避免把 `src/app.py` 之类的
    # 工作区文件名误当域名剥掉。
    r"|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/[A-Za-z0-9._~%:/?#\[\]@!$&'()*+,;=-]*"
    r"|(?<![\w.-])/[A-Za-z0-9._~%:/?#\[\]@!$&'()*+,;=-]+"
)


def _strip_url_targets(text: str) -> str:
    """Strip URL/path targets before matching source-code signals."""
    return _URL_OR_PATH_RE.sub(" ", str(text or ""))

# --------------------------------------------------------------------------- #
# specialist domain signals (semantic only; no benchmark family codes)
# --------------------------------------------------------------------------- #
_AI_APP = (
    r"(?<![a-z0-9])ai(?![a-z0-9])",
    r"(?<![a-z0-9])llm(?![a-z0-9])",
    r"(?<![a-z0-9])rag(?![a-z0-9])",
    r"(?<![a-z0-9])(?:chatbot|jailbreak|prompt-injection)(?![a-z0-9])",
    r"prompt[\s_\-]*(?:injection|leak|attack|override)",
    r"(?:system|developer)[\s_\-]+prompt",
    r"knowledge[\s_\-]?base|retrieval[\s_\-]?augmented|"
    r"vector[\s_\-]?(?:db|database|store|index|search)",
    r"embedding(?:s)?\b|model[\s_\-]?service|inference[\s_\-]?(?:api|endpoint|service)",
    r"tool[\s_\-]?calling|function[\s_\-]?calling",
    r"提示词?注入|提示词?泄露|系统提示词|大模型|大语言模型|知识库|"
    r"向量(?:库|检索|数据库)|模型服务|聊天机器人|越狱",
)
_FIRMWARE_BINARY = (
    r"firmware|固件",
    r"(?<![a-z0-9])(?:binary|binaries|executable|elf|mach[\s_\-]?o|ghidra|radare2|"
    r"binwalk|readelf|objdump|disassembl(?:e|y)|decompil(?:e|er|ation)|reversing|"
    r"reverse[\s_\-]?engineer(?:ing)?)(?![a-z0-9])",
    r"(?<![a-z0-9])pe(?:[\s_\-]?(?:file|binary|executable|format|header|section|sample))?"
    r"(?![a-z0-9])",
    r"二进制|逆向工程|逆向分析|反汇编|反编译|可执行文件|固件分析|样本分析",
)
_RAW_LINE = (
    r"line[\s_\-]?protocol|line[\s_\-]?based[\s_\-]?(?:protocol|service|server|daemon)",
    r"tcp[\s_\-]?(?:line|stream|socket)|raw[\s_\-]?(?:tcp|line|socket)|raw[\s_\-]?line",
    r"(?:newline|line)[\s_\-]?delimited[\s_\-]?(?:protocol|framing|messages|tcp)",
    r"行协议|按行协议|行式协议|换行分隔|裸\s*tcp|原始\s*tcp|tcp\s*行协议|tcp\s*行",
)

#: Ordered specialist rules: (preferred, fallback, signal, reason, patterns).
#: The fallbacks are ordinary worker tools so an unbound specialist still
#: degrades to something the worker can actually call.
_SPECIALIST_RULES: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    (
        "ai-app-assessment", "http_request", "ai_app",
        "AI/LLM/RAG 信号：先用 ai-app-assessment 生成提示注入 / RAG 越权 / 工具 SSRF / "
        "模型服务面的评估计划并按 canary/差分 oracle 分类；回退 http_request",
        _AI_APP,
    ),
    (
        "firmware-binary", "read_file", "firmware_binary",
        "固件/二进制/ELF 信号：先用 firmware-binary 做结构化检查（file/readelf/strings）与"
        "提取计划，不执行样本；回退 read_file 读取产物",
        _FIRMWARE_BINARY,
    ),
    (
        "raw-line-protocol", "tcp_probe", "raw_line_protocol",
        "原始 TCP 行协议信号：先用 raw-line-protocol 做长度差分与健康/崩溃 oracle 探测，"
        "崩溃必须由 health 确认；回退 tcp_probe",
        _RAW_LINE,
    ),
)


def _text(value: Any) -> str:
    """Flatten a string / iterable / mapping into lower-cased searchable text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, Mapping):
        parts: list[str] = []
        for key, item in value.items():
            parts.append(str(key))
            parts.append(_text(item))
        return " ".join(parts).lower()
    if isinstance(value, Iterable):
        return " ".join(_text(item) for item in value).lower()
    return str(value).lower()


def _has(text: str, patterns: tuple[str, ...]) -> bool:
    return any(re.search(p, text, re.I) for p in patterns)


def _clean_tool(value: Any) -> str:
    return str(value or "").strip()


def _blank(reason: str = "") -> dict[str, Any]:
    return {
        "preferred_tool": "",
        "fallback_tool": "",
        "signal": "",
        "reason": reason,
    }


def _make(preferred: str, fallback: str, signal: str, reason: str) -> dict[str, Any]:
    return {
        "preferred_tool": _clean_tool(preferred),
        "fallback_tool": _clean_tool(fallback),
        "signal": signal,
        "reason": reason,
    }


def _resolve(rec: Mapping[str, Any], available: Iterable[str] | None) -> dict[str, Any]:
    """Filter a recommendation against the tools actually bound.

    ``available=None`` means "unknown, keep the recommendation as-is" (used by
    the controller, which has no per-worker tool list).  When a set/list is
    given, an unavailable preferred tool is never emitted: the fallback is
    promoted if it is available, otherwise the hint is dropped.
    """
    pref = _clean_tool(rec.get("preferred_tool"))
    fb = _clean_tool(rec.get("fallback_tool"))
    signal = str(rec.get("signal") or "")
    reason = str(rec.get("reason") or "")
    if available is not None:
        avail = {str(x) for x in available if str(x)}
        if pref and pref not in avail:
            if fb and fb in avail:
                pref, fb = fb, ""
            else:
                return _blank(reason)
        if fb and fb not in avail:
            fb = ""
    return _make(pref, fb, signal, reason)


def recommend_tools(
    signals: Any = None,
    *,
    oracle_unstable: bool = False,
    available: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Return ``{preferred_tool, fallback_tool, signal, reason}`` for generic signals.

    ``signals`` may be a string or an iterable of strings/mappings.  Rules are
    ordered so the most specific failure mode wins:

    1. ``oracle_unstable`` → ``run_oracle`` fallback (never keep hand-writing bash);
    2. specialist domains (semantic signals): AI/LLM/RAG → ``ai-app-assessment``
       (fallback ``http_request``); firmware/binary/ELF →
       ``firmware-binary`` (fallback ``read_file``); raw TCP line protocol →
       ``raw-line-protocol`` (fallback ``tcp_probe``);
    3. key leak + auth → ``template_probe`` (fallback ``source_audit``);
    4. ref/related → ``graph_walk`` (fallback ``http_request``);
    5. race / idempotency → ``race_experiment`` (fallback ``http_request``);
    6. blind / no-output → ``blind_extract`` (fallback ``run_oracle``);
    7. template / render → ``template_probe`` (fallback ``http_request``);
    8. source / key leak alone → ``source_audit`` (fallback ``read_file``).

    With no matching signal both tools are empty strings.  ``available`` is
    optional; when given, unavailable tools are removed instead of forced.
    """
    text = _text(signals)
    if oracle_unstable or _has(text, _ORACLE_UNSTABLE):
        return _resolve(_make(
            "run_oracle", "run_oracle", "oracle_unstable",
            "oracle 不稳定：用 run_oracle 重新做正/负重复对照或换 oracle 类型；"
            "不要继续手写 bash/http 盲试"), available)
    # Specialist domain signals come before the cross-cutting generic rules:
    # e.g. "AI prompt injection on a RAG tenant" also contains the generic
    # "tenant" token, and "firmware ELF binary" is not a blind-extraction task.
    for preferred, fallback, signal, reason, patterns in _SPECIALIST_RULES:
        if _has(text, patterns):
            return _resolve(_make(preferred, fallback, signal, reason), available)
    key_leak = _has(text, _KEY_LEAK)
    auth = _has(text, _AUTH)
    if key_leak and auth:
        return _resolve(_make(
            "template_probe", "source_audit", "key_leak_auth",
            "密钥泄露 + 认证信号：先用 template_probe 验证模板/表达式求值，"
            "回退 source_audit 查泄露 key 的鉴权数据流"), available)
    if _has(text, _REF_RELATED):
        return _resolve(_make(
            "graph_walk", "http_request", "ref_related",
            "ref/related 关系信号：用 graph_walk 从已知 ref 做有界 BFS，"
            "不猜 id；工具不可用时回退单次 http_request"), available)
    if _has(text, _RACE):
        return _resolve(_make(
            "race_experiment", "http_request", "race",
            "竞态/并发/幂等信号：用 race_experiment 做受控并发实验（需显式确认）；"
            "工具不可用/失败时回退单次 http_request，轻量重放可配合 business_race"), available)
    if _has(text, _BLIND):
        return _resolve(_make(
            "blind_extract", "run_oracle", "blind",
            "盲/不回显信号：先用 run_oracle 做正负对照，再用 blind_extract 分块提取；"
            "不要手写逐字符 bash 循环"), available)
    # docs/356：通用 Web 能力包的「机制信号」路由（浏览器捕获/重放、命令执行等）。
    # 放在通用 template/key_leak 规则之前：SPA 的「渲染」不应被误判成模板注入；
    # 放在 ref/race/blind 之后：已有组合信号仍优先。只在明确机制信号上生效，
    # 普通 Web 词汇（如只有 "SQL injection / login form"）不硬推工具。
    with contextlib.suppress(Exception):
        from qsight.core import web_capability_pack as _wcp

        _web = _wcp.recommend_tool(text, available=available, phase="early")
        if _web.get("preferred_tool") or _web.get("fallback_tool"):
            return _web
    if key_leak:
        return _resolve(_make(
            "source_audit", "read_file", "key_leak",
            "密钥/源码泄露信号：用 source_audit 定位泄露点与鉴权数据流，"
            "回退 read_file 读上下文"), available)
    if _has(text, _TEMPLATE):
        return _resolve(_make(
            "template_probe", "http_request", "template_render",
            "模板/渲染信号：用 template_probe 发算术指纹探针确认求值 vs 反射，"
            "不要手写模板猜测"), available)
    # `.php` / `.js` 等出现在 URL/路径目标里时不是源码信号；先剔除目标再判 _SOURCE。
    if _has(_strip_url_targets(text), _SOURCE):
        return _resolve(_make(
            "source_audit", "read_file", "source_audit",
            "源码/数据流信号：用 source_audit 定位输入到 sink 的候选，"
            "回退 read_file 核对上下文"), available)
    # docs/356：通用 Web 能力包的补充路由（IDOR/越权、SSRF/回连、NoSQL、JWT/会话、
    # 认证生命周期、模型 API、AI 工作流面）。只作为既有规则都没命中后的兜底。
    with contextlib.suppress(Exception):
        from qsight.core import web_capability_pack as _wcp

        _web = _wcp.recommend_tool(text, available=available, phase="late")
        if _web.get("preferred_tool") or _web.get("fallback_tool"):
            return _web
    return _blank()


def signals_from_action(action: Mapping[str, Any] | None) -> str:
    """Collect generic-signal text from a NextAction (or a plain mapping)."""
    if not isinstance(action, Mapping):
        return ""
    parts: list[str] = []
    for key in _TEXT_FIELDS:
        value = action.get(key)
        if value:
            parts.append(str(value))
    oracle = action.get("oracle")
    if isinstance(oracle, Mapping):
        parts.append(_text(oracle))
    intent = action.get("intent")
    if isinstance(intent, Mapping):
        parts.append(_text(intent))
    fb = action.get("oracle_fallback")
    if isinstance(fb, Mapping):
        parts.append(_text(fb))
    return " ".join(parts)


def resolve_controller_recommendation(
    action: Mapping[str, Any] | None,
    *,
    fallback_signals: Any = None,
    oracle_unstable: bool = False,
    available: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Recommendation for a controller NextAction.

    The current action/hypothesis/oracle is consulted first; the task brief
    (``fallback_signals``) only fills in when the action itself has no signal.
    An unstable-oracle flag always wins.
    """
    rec = recommend_tools(
        signals_from_action(action), oracle_unstable=oracle_unstable, available=available)
    if rec.get("preferred_tool") or oracle_unstable:
        return rec
    fallback = recommend_tools(fallback_signals, available=available)
    if fallback.get("preferred_tool"):
        fallback["reason"] = ("任务/主线信号：" + str(fallback.get("reason") or "")).strip()
        return fallback
    return rec


def resolve_worker_recommendation(
    summary: Any = "",
    *,
    payload: Mapping[str, Any] | None = None,
    controller_action: Mapping[str, Any] | None = None,
    available: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Pick the recommendation the worker should surface and bind.

    Preference order: explicit ``payload.preferred_tool`` → the intent's own
    generic signals → the controller's last NextAction → the fallback tool.
    All candidates are filtered against ``available`` so an absent tool is
    never forced; if every candidate is unavailable the result is empty.
    """
    payload = payload if isinstance(payload, Mapping) else {}
    ctrl = controller_action if isinstance(controller_action, Mapping) else {}
    p_pref = _clean_tool(payload.get("preferred_tool"))
    p_fb = _clean_tool(payload.get("fallback_tool"))
    p_sig = str(payload.get("tool_signal") or "")
    c_pref = _clean_tool(ctrl.get("preferred_tool"))
    c_fb = _clean_tool(ctrl.get("fallback_tool"))
    c_sig = str(ctrl.get("tool_signal") or "")
    c_reason = str(ctrl.get("tool_reason") or "")

    candidates: list[dict[str, Any]] = []
    if p_pref or p_fb:
        candidates.append(_make(
            p_pref, p_fb, p_sig or c_sig or "payload",
            "payload 显式指定的首选/回退工具"))

    srec = recommend_tools(summary or "")
    ctrl_rec = _make(c_pref, c_fb, c_sig, c_reason) if (c_pref or c_fb) else {}
    if srec.get("preferred_tool"):
        # If both agree, keep the controller's richer fallback/reason.
        if ctrl_rec and c_pref == srec.get("preferred_tool"):
            candidates.append(_make(
                c_pref, c_fb or srec.get("fallback_tool", ""), c_sig or srec.get("signal", ""),
                c_reason or srec.get("reason", "")))
        candidates.append(srec)
        if ctrl_rec:
            candidates.append(ctrl_rec)
    elif ctrl_rec:
        candidates.append(ctrl_rec)

    for cand in candidates:
        got = _resolve(cand, available)
        if got.get("preferred_tool") or got.get("fallback_tool"):
            return got
    return _blank()


def render_worker_hint(
    rec: Mapping[str, Any] | None,
    *,
    available: Iterable[str] | None = None,
    max_chars: int = 420,
) -> str:
    """Render a compact worker prompt block; empty when no available tool."""
    got = _resolve(rec if isinstance(rec, Mapping) else {}, available)
    pref = got.get("preferred_tool") or ""
    fb = got.get("fallback_tool") or ""
    sig = got.get("signal") or ""
    if not pref and not fb:
        return ""
    shown = pref or fb
    bits: list[str] = []
    if pref:
        bits.append(f"首选（preferred_tool）`{pref}`")
    if fb:
        bits.append(f"回退（fallback_tool）`{fb}`")
    if sig:
        bits.append(f"信号：{sig}")
    lines = [
        "## 首选工具（控制器基于通用信号的采用建议）",
        "- " + " ｜ ".join(bits),
        f"- 本轮**先实际调用** `{shown}` 完成当前意图；工具报错/不适用时"
        + (f"再用回退 `{fb}`" if fb and fb != shown else "按回退处理")
        + "，不要只用手写 bash/http 替代已绑定的能力工具。",
        "- 这是工具采用建议，不是漏洞结论；若首选不在你的工具列表里就忽略本条，不得臆造工具名。",
    ]
    text = "\n".join(lines)
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


def render_controller_hint(
    rec: Mapping[str, Any] | None,
    *,
    available: Iterable[str] | None = None,
    max_chars: int = 360,
) -> str:
    """Render the controller's single-line tool adoption contract."""
    got = _resolve(rec if isinstance(rec, Mapping) else {}, available)
    pref = got.get("preferred_tool") or ""
    fb = got.get("fallback_tool") or ""
    sig = got.get("signal") or ""
    reason = got.get("reason") or ""
    if not pref and not fb:
        return ""
    bits: list[str] = []
    if pref:
        bits.append(f"首选（preferred_tool）`{pref}`")
    if fb:
        bits.append(f"回退（fallback_tool）`{fb}`")
    if sig:
        bits.append(f"信号：{sig}")
    line = ("- 工具采用：" + " ｜ ".join(bits)
            + "；worker 本轮优先实际调用上述能力工具；不可用/失败时走回退，"
              "不得臆造工具名或只用手写脚本替代。")
    if reason:
        line += f"（{reason}）"
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    if len(line) > cap:
        line = line[: max(0, cap - 1)].rstrip() + "…"
    return line


__all__ = [
    "CAPABILITY_TOOLS",
    "SPECIALIST_TOOLS",
    "FALLBACK_TOOLS",
    "recommend_tools",
    "signals_from_action",
    "resolve_controller_recommendation",
    "resolve_worker_recommendation",
    "render_worker_hint",
    "render_controller_hint",
]
