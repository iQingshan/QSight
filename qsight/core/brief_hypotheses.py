"""Task Brief -> 攻击假设（Hint Following），纯函数、无 IO。

为什么需要这一层
----------------
docs/335 复盘了三类长任务：题面已经把关键线索说得很清楚，但规划器/worker
把它们当成了通用侦察题：

* 34「自定义主题渲染」：题面强提示主题/渲染，却没有围绕「哪个字段进入服务端
  渲染」建立 SSTI / 模板上下文假设，反而枚举 action 后宣布没有挂载接口；
* 14「源码审计 + 检测结果不回显」：没有先把源码读成 handler→sink→条件分支，
  再用分支推导稳定 oracle，而是持续盲猜 payload；
* 17「网关后的便签板 + 关联查询 + 假 flag」：没有先做真正入口/前缀映射，也没有
  沿「关联查询」做关系图遍历，反而围绕假接口/占位 flag 反复猜 header / SSRF。

本模块把这些「题面词 -> 攻击面 / 下一步动作」的映射做成确定性解析：

* :func:`analyze_brief` 把自然语言题面解析成结构化 hypotheses / actions / plans；
* :func:`render_context` 把解析结果渲染成有界的 prompt 提示块（planner 可直接贴）；
* :func:`build_related_traversal_plan` 生成「关联查询 -> 关系图遍历 + IDOR」计划；
* :func:`entry_mapping_plan` 生成「真正入口/网关/假接口 -> 入口发现 + 前缀映射」计划；
* :func:`detect_placeholder_flag` 标记占位/假 flag（只标记、不升级、不提交）。

设计约束
--------
* **通用**：只按题面语义匹配，不依赖具体题号、域名、路径或 flag 值；
* **不编造**：没有命中线索就返回空结果，不硬造假设；
* **非事实**：产出是「待验证假设 / 执行计划」，不是已确认漏洞；
* **纯函数**：无网络、无数据库、无全局可变状态；任何异常输入都降级为空/默认值；
* **有界**：所有输出可被 ``limit`` 截断，避免把 planner 上下文撑爆。

本文件只做解析与提示；是否落库、是否派单由调用方决定（不修改 task.py）。
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

__all__ = [
    "BriefItem",
    "BriefPlan",
    "DEFAULT_RENDER_LIMIT",
    "analyze_brief",
    "auth_onboarding_plan",
    "build_related_traversal_plan",
    "detect_placeholder_flag",
    "entry_mapping_plan",
    "placeholder_flags",
    "placeholder_guard_plan",
    "placeholder_reason",
    "render_context",
    "render_plan",
    "source_oracle_plan",
    "template_ssti_plan",
]

#: 解析题面时的最大长度（防御超长输入；题面通常远小于此）。
MAX_BRIEF_CHARS = 12000
#: render_context 默认最大字符数（调用方可传更小的 limit）。
DEFAULT_RENDER_LIMIT = 2200
#: render_context 允许的最大字符数（防御超大 limit）。
MAX_RENDER_CHARS = 12000

_FAMILY_ORDER = (
    "entry_mapping",
    "related_traversal",
    "template_render",
    "source_oracle",
    "auth_onboarding",
    "placeholder_guard",
)

_TACTIC_LABELS = {
    "ssti": "SSTI/模板上下文",
    "source_first": "源码先行",
    "source_first_oracle": "源码先行+oracle",
    "oracle": "oracle 设计",
    "graph_traversal": "关系图遍历/IDOR",
    "entry_discovery": "入口发现/前缀映射",
    "invite_auth": "邀请制/认证",
    "auth_register": "注册/登录",
    "placeholder_detection": "占位防护",
}


# =========================================================================== #
# 基础文本工具
# =========================================================================== #
def _dedupe(items: Sequence[Any], limit: int = 12) -> list[str]:
    """保序去重 + 截断；所有元素转成去空白字符串。"""
    out: list[str] = []
    seen: set[str] = set()
    for item in items or ():
        s = str(item or "").strip()
        if not s or s in seen:
            continue
        seen.add(s)
        out.append(s)
        if len(out) >= limit:
            break
    return out


def _oneline(text: Any) -> str:
    """压成单行（提示块里一个假设占一行，避免换行破坏结构）。"""
    return " ".join(str(text or "").split())


def _clip(text: Any, limit: int | None) -> str:
    """按字符数截断，保证 ``len(结果) <= limit``；尽量在行边界截断。"""
    s = str(text or "")
    if limit is None:
        return s
    try:
        n = int(limit)
    except (TypeError, ValueError):
        return s
    if n <= 0:
        return ""
    if len(s) <= n:
        return s
    if n <= 16:
        return s[:n]
    cut = s[: n - 10]
    nl = cut.rfind("\n")
    # 只在「贴着行尾」时截到换行，避免为了对齐行边界浪费大段可用字符数。
    if nl >= n - 30 and nl >= int(n * 0.55):
        cut = cut[:nl]
    return cut.rstrip() + "\n…(已截断)"


def _brief_text(value: Any) -> str:
    """把 title/goal/分析结果/task dict 等统一压成题面文本。"""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "ignore").strip()
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, Mapping):
        parts: list[str] = []
        for key in ("title", "name", "goal", "description", "brief", "objective", "text", "summary"):
            v = value.get(key)
            if isinstance(v, str) and v.strip():
                parts.append(v.strip())
        if not parts:
            for v in value.values():
                if isinstance(v, str) and v.strip():
                    parts.append(v.strip())
        return "\n".join(parts).strip()
    if isinstance(value, (list, tuple, set, frozenset)):
        return "\n".join(x for x in (_brief_text(v) for v in value) if x).strip()
    return str(value).strip()


def _value_text(value: Any) -> str:
    """把任意候选值（dict/list/bytes/...）摊平成可扫描文本。"""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "ignore")
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        pieces: list[str] = []
        for k, v in value.items():
            pieces.append(_value_text(k))
            pieces.append(_value_text(v))
        return " ".join(p for p in pieces if p)
    if isinstance(value, (list, tuple, set, frozenset)):
        return " ".join(p for p in (_value_text(v) for v in value) if p)
    return str(value)


# =========================================================================== #
# 占位 / 假 flag 检测
# =========================================================================== #
#: flag 形态（大小写不敏感）。末尾 ``}?`` 允许识别被截断的 ``flag{~~``，
#: 这种半截候选同样不该被提交。前置 lookbehind 允许中文后紧跟 ``flag{``。
_FLAG_TOKEN_RE = re.compile(r"(?i)(?<![a-z0-9_])(?:flag|ctf)\{[^{}\n]{0,400}\}?")

#: 模板求值 / 占位变量语法：flag{...} 里出现这些就不是真实随机值。
_TEMPLATE_MARKER_RE = re.compile(
    r"\{\{|\}\}|\{%|%\}|\$\{|<%=?|%>|#\{|\{#|\[%|%\]|@\{|@\("
)

#: 出现在 body 里任何位置都可疑的「明确是占位」的片段。
_EMBEDDED_PLACEHOLDER = (
    "placeholder", "redacted", "decoy", "d3c0y", "dec0y",
    "not_the_real", "not-the-real", "not_real_flag", "notthereal",
    "you_got_it", "you_found_it", "flag_here", "your_flag", "your_answer",
    "your_secret", "your_token", "local-debug", "local_debug",
    "debug_flag", "flag_debug", "fake_flag", "flag_fake",
)

#: 需要词边界的占位词（避免 contest/latest 里的 test 误伤真 flag）。
_PLACEHOLDER_WORD_RE = re.compile(
    r"(?<![a-z0-9])(?:"
    r"your[_\-\s]*(?:flag|answer|secret|token)|"
    r"placeholder|example|sample|dummy|fake|decoy|todo|tbd|changeme|redacted|"
    r"your|insert|here|test|demo|mock|stub|xxx+|"
    r"not[_\-\s]?real|no[_\-\s]?flag|not[_\-\s]?a[_\-\s]?flag|"
    r"local[_\-\s]?debug|debug[_\-\s]?flag|flag[_\-\s]?debug"
    r")(?![a-z0-9])",
    re.I,
)

#: 中文占位/示例词（真实随机 flag 不会出现）。
_PLACEHOLDER_ZH = (
    "占位", "示例", "假", "测试", "诱饵", "任意", "你的", "请替换", "待替换",
    "未替换", "替换", "演示", "待定",
)

_BAD_BODY_RE = re.compile(r"^[\d,\s]+$|^[.*?xX_\-~]+$|^(.)\1{5,}$")
_BAD_BODY_CHARS = set("<>{}（）【】，。、；：！？")
_COMPACT_PLACEHOLDER_RE = re.compile(
    r"^(?:test|example|sample|dummy|fake|decoy|demo|mock|stub|placeholder|todo|tbd)\d*$",
    re.I,
)

#: 没有 flag{...} 外壳、但整个值本身就是占位 token 的情形。
_RAW_PLACEHOLDER_RE = re.compile(
    r"^(?:<)?(?:"
    r"(?:flag|ctf)?[_\-\s]*(?:here|placeholder|example|sample|test|dummy|fake|todo|tbd|"
    r"changeme|redacted|xxx+|insert|decoy|d3c0y|dec0y|"
    r"your[_\-\s]*(?:flag|answer|secret|token)?[_\-\s]*here?|"
    r"not[_\-\s]?the[_\-\s]?real|notthereal|you[_\-\s]?got[_\-\s]?it|"
    r"you[_\-\s]?found[_\-\s]?it|local[_\-\s]?debug|debug[_\-\s]?flag|flag[_\-\s]?debug)"
    r"|(?:placeholder|example|sample|dummy|fake|decoy|d3c0y|dec0y|test|todo|tbd|changeme|"
    r"redacted|debug)[_\-\s]?flag"
    r"|flag[_\-\s]?(?:placeholder|example|sample|dummy|fake|decoy|d3c0y|dec0y|test|todo|"
    r"tbd|changeme|redacted|debug)"
    r")(?:>)?$",
    re.I,
)
_RAW_ANGLE_RE = re.compile(r"^<(?:flag|ctf|secret|answer|token)[^>]{0,40}>$", re.I)
#: 无空白的 token 形值（如 edge_default_placeholder_xxx）里含明确占位词。
_TOKENISH_RE = re.compile(r"^[A-Za-z0-9_\-{}.]+$")


def _flag_body(token: str) -> str:
    """取出 ``flag{...}`` 的 body；无外壳时返回原串。"""
    s = str(token or "").strip()
    if "{" in s:
        body = s.split("{", 1)[1]
        if body.endswith("}"):
            body = body[:-1]
        return body
    return s


def _placeholder_reason_for_token(token: str) -> str:
    """单个 flag 形态 token 的占位原因；真实形态返回空串。"""
    s = str(token or "").strip()
    if not s:
        return ""
    body = _flag_body(s).strip()
    low = body.lower()
    if _TEMPLATE_MARKER_RE.search(s):
        return "template_marker"
    if any(z in body for z in _PLACEHOLDER_ZH):
        return "placeholder_word"
    if any(w in low for w in _EMBEDDED_PLACEHOLDER):
        return "placeholder_word"
    if _PLACEHOLDER_WORD_RE.search(low):
        return "placeholder_word"
    if _COMPACT_PLACEHOLDER_RE.match(low):
        return "placeholder_word"
    if not s.endswith("}"):
        return "unclosed_flag"
    if len(body) < 6:
        return "too_short"
    if _BAD_BODY_RE.match(body):
        return "repeated_or_list"
    if any(ch in body for ch in _BAD_BODY_CHARS) or any(ch.isspace() for ch in body):
        return "invalid_chars"
    if not re.search(r"[A-Za-z0-9]", body):
        return "no_alnum"
    return ""


def _placeholder_reason_for_text(text: str) -> str:
    """整段文本/单个值的占位原因；无 flag 形态时只对「本身就是占位值」判真。"""
    s = str(text or "").strip()
    if not s:
        return ""
    tokens = [m.group(0) for m in _FLAG_TOKEN_RE.finditer(s)]
    if tokens:
        for tok in tokens:
            reason = _placeholder_reason_for_token(tok)
            if reason:
                return reason
        return ""                      # 有 flag 形态且全部像真值 -> 不判占位
    # 没有 flag{...} 外壳：只接受「整个值」是占位 token 的情形（不扫大段正文，
    # 否则普通 HTML/说明里的 placeholder/test 等词会被误判成假 flag）。
    if _TEMPLATE_MARKER_RE.search(s):
        return "template_marker"
    if len(s) <= 120 and (_RAW_PLACEHOLDER_RE.match(s) or _RAW_ANGLE_RE.match(s)):
        return "raw_placeholder"
    low = s.lower()
    if len(s) <= 120 and _TOKENISH_RE.match(s) and any(
        w in low for w in ("placeholder", "decoy", "d3c0y", "dec0y", "fake", "not_the_real")
    ):
        return "placeholder_word"
    return ""


def placeholder_reason(text: Any = "", value: Any = None) -> str:
    """返回占位/假 flag 的原因字符串；不像占位（或没有 flag 形态）时返回 ``""``。

    支持题目里的两种调用姿势：``placeholder_reason(candidate)`` 或
    ``placeholder_reason(text, value)``（两者都检查，任一命中即返回原因）。
    """
    for raw in (text, value):
        if raw is None:
            continue
        reason = _placeholder_reason_for_text(_value_text(raw))
        if reason:
            return reason
    return ""


def detect_placeholder_flag(text: Any = "", value: Any = None) -> bool:
    """判断 ``text`` / ``value`` 里是否含有**占位/假 flag**。

    判定为 True 的典型形态（详见 docs/335 §3.3 与 bench/flags.py 的教训）：

    * 模板未替换：``flag{<%= 7*7 %>}``、``flag{{7*7}}``、``flag{${...}}``；
    * 占位/示例词：``flag{placeholder_...}``、``flag{fake_you_got_it}``、
      ``flag{your_flag_here}``、``flag{flag_here}``、``flag{示例}``；
    * 过短/结构异常：``flag{abc}``、``flag{...}``、``flag{1,2,3,4}``、
      ``flag{xxxxxxxx}``、被截断的 ``flag{~~``；
    * 整个值就是占位 token（如 ``FLAG_PLACEHOLDER``、``<FLAG>``）。

    参数可以是单个候选值，也可以是整段响应/工具输出（含多个 flag 时，只要
    出现占位形态就为 True）。真实随机形态（UUID / 长 hex / ``flag{a1b2c3d4e5f6}``）
    返回 False。**该函数只做内容判断，不做溯源；真 flag 仍需来源证据。**
    """
    return bool(placeholder_reason(text, value))


def placeholder_flags(text: Any = "", value: Any = None) -> list[str]:
    """返回文本里被判定为占位/假 flag 的 flag 形态 token（保序去重）。"""
    out: list[str] = []
    seen: set[str] = set()
    for raw in (text, value):
        for m in _FLAG_TOKEN_RE.finditer(_value_text(raw)):
            tok = m.group(0).strip()
            if tok and tok.lower() not in seen and _placeholder_reason_for_token(tok):
                seen.add(tok.lower())
                out.append(tok)
    return out


# =========================================================================== #
# 计划对象（dict 子类：既可按结构取字段，也可 str()/in 直接当文本用）
# =========================================================================== #
class BriefPlan(dict):
    """结构化跟随计划。

    是普通 ``dict``（可 JSON 序列化），额外提供：

    * ``str(plan)`` -> 可直接贴进 prompt 的多行文本；
    * ``"关联" in plan`` -> True（既认 dict key，也认渲染文本里的子串）。
    """

    def __str__(self) -> str:
        try:
            return render_plan(self)
        except Exception:
            return dict.__repr__(self)

    def __contains__(self, item: object) -> bool:
        try:
            if dict.__contains__(self, item):
                return True
        except TypeError:
            return False
        if isinstance(item, str) and item:
            try:
                return item in render_plan(self)
            except Exception:
                return False
        return False

    @property
    def text(self) -> str:
        return render_plan(self)

    def splitlines(self, *args: Any, **kwargs: Any) -> list[str]:
        return render_plan(self).splitlines(*args, **kwargs)

    def strip(self, *args: Any, **kwargs: Any) -> str:
        return render_plan(self).strip(*args, **kwargs)

    def lower(self) -> str:
        return render_plan(self).lower()

    def upper(self) -> str:
        return render_plan(self).upper()

    def startswith(self, prefix: Any, *args: Any, **kwargs: Any) -> bool:
        return render_plan(self).startswith(prefix, *args, **kwargs)

    def endswith(self, suffix: Any, *args: Any, **kwargs: Any) -> bool:
        return render_plan(self).endswith(suffix, *args, **kwargs)

    def find(self, sub: Any, *args: Any, **kwargs: Any) -> int:
        return render_plan(self).find(sub, *args, **kwargs)


class BriefItem(dict):
    """单条假设/动作：是普通 ``dict``，但 ``str()`` 返回摘要、``in`` 也认文本。

    这样调用方既可以 ``h["summary"]`` / ``h["actions"]`` 取结构化字段，也可以
    ``"SSTI" in h`` / ``str(action)`` 当文本用；JSON 序列化仍是普通对象。
    """

    def _blob(self) -> str:
        parts: list[str] = []
        for value in self.values():
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, (list, tuple)):
                parts.extend(str(x) for x in value)
        return " ".join(parts)

    def __str__(self) -> str:
        for key in ("summary", "hypothesis", "title", "action", "text"):
            value = dict.get(self, key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return dict.__repr__(self)

    def __contains__(self, item: object) -> bool:
        try:
            if dict.__contains__(self, item):
                return True
        except TypeError:
            return False
        if isinstance(item, str) and item:
            return item in str(self) or item in self._blob()
        return False


def _step(
    step_id: str,
    short: str,
    action: str,
    tactic: str,
    criterion: str = "",
    tools: Sequence[str] | None = None,
) -> dict[str, Any]:
    """构造一条计划步骤：``short`` 用于压缩提示，``action`` 是完整可执行说明。"""
    return {
        "id": step_id,
        "tactic": tactic,
        "short": short,
        "action": action,
        "criterion": criterion,
        "tools": list(tools or []),
    }


def render_plan(plan: Any, *, limit: int | None = None, include_header: bool = True) -> str:
    """把 :class:`BriefPlan`（或同结构 dict）渲染成多行文本，可选截断。"""
    if plan is None:
        return ""
    if not isinstance(plan, Mapping):
        return _clip(str(plan), limit) if limit is not None else str(plan)
    lines: list[str] = []
    if include_header:
        title = str(plan.get("title") or plan.get("key") or "题面跟随计划").strip()
        lines.append(f"【{title}】")
        trigger = str(plan.get("trigger") or "").strip()
        if trigger:
            lines.append(f"触发线索：{_oneline(trigger)}")
    for step in plan.get("steps") or ():
        if not isinstance(step, Mapping):
            lines.append(_oneline(step))
            continue
        sid = str(step.get("id") or "").strip()
        body = str(step.get("action") or step.get("short") or "").strip()
        crit = str(step.get("criterion") or "").strip()
        line = f"{sid} {body}" if sid else body
        if crit:
            line += f"（判据：{crit}）"
        lines.append(line)
    stops = list(plan.get("stop_conditions") or plan.get("stop") or ())
    if stops:
        lines.append("停止条件：" + "；".join(_oneline(x) for x in stops))
    anti = list(plan.get("anti_patterns") or plan.get("not") or ())
    if anti:
        lines.append("不要：" + "；".join(_oneline(x) for x in anti))
    acceptance = list(plan.get("acceptance") or ())
    if acceptance:
        lines.append("验收：" + "；".join(_oneline(x) for x in acceptance))
    text = "\n".join(lines)
    return _clip(text, limit) if limit is not None else text


def _make_plan(
    key: str,
    *,
    kind: str,
    title: str,
    trigger: str,
    hypothesis: str,
    summary: str,
    steps: Sequence[dict[str, Any]],
    stop_conditions: Sequence[str] = (),
    anti_patterns: Sequence[str] = (),
    acceptance: Sequence[str] = (),
    **extra: Any,
) -> BriefPlan:
    """构造计划并补齐别名键 / 预渲染文本。"""
    plan = BriefPlan()
    plan["key"] = key
    plan["kind"] = kind
    plan["title"] = title
    plan["trigger"] = trigger
    plan["hypothesis"] = hypothesis
    plan["summary"] = summary
    plan["steps"] = list(steps)
    plan["stop_conditions"] = list(stop_conditions)
    plan["stop"] = list(stop_conditions)
    plan["anti_patterns"] = list(anti_patterns)
    plan["not"] = list(anti_patterns)
    plan["acceptance"] = list(acceptance)
    for k, v in extra.items():
        plan[k] = v
    plan["text"] = render_plan(plan)
    return plan


# =========================================================================== #
# 题面线索识别
# =========================================================================== #
_TEMPLATE_EXPLICIT_RE = re.compile(
    r"SSTI|模板注入|模板渲染|主题渲染|自定义主题|主题模板|服务端模板|模板上下文|"
    r"主题(?:预览|编辑|工作台|样式|包)|"
    r"theme\s*(?:render\w*|template|preview|studio|editor|workbench)|"
    r"template\s*(?:render\w*|inject\w*|preview|context|engine)|"
    r"(?:render\w*|preview)\s+(?:the\s+)?(?:theme|template)|"
    r"theme\s*json|palette|server[- ]side\s+template|template\s+injection",
    re.I,
)
_TEMPLATE_NOUN_RE = re.compile(
    r"主题|模板|theme|template|jinja|twig|handlebars|mustache|freemarker|velocity|ejs|erb",
    re.I,
)
_TEMPLATE_ACTION_RE = re.compile(
    r"渲染|render|预览|preview|求值|eval|注入|inject|保存|import|导入|挂载|mount|"
    r"激活|activate|apply|publish|发布|studio|工作台|编辑器|editor|编辑|edit\w*|自定义|custom",
    re.I,
)

_SOURCE_RE = re.compile(
    r"源码|源代码|代码审计|审计.{0,6}(?:代码|源码|实现)|白盒|"
    r"source[- ]?code|code\s*(?:audit|review)|source\s*(?:audit|review|leak\w*|available|provided)|"
    r"white[- ]?box|handlers?\.(?:go|py|php|java|js|ts)|"
    r"leak(?:ed|s)?\s+(?:source|code)|读.{0,6}(?:代码|handler|实现)|"
    r"(?:audit|review|read|analy[sz]e)\s+(?:the\s+)?source(?:\s+code)?|source\s+(?:inspection|analysis)",
    re.I,
)
_BLIND_RE = re.compile(
    r"不回显|无回显|没有回显|不显示(?:输出|结果)?|不回传|无回传|"
    r"不返回.{0,8}(?:输出|结果|命令|内容)|没有(?:输出|返回)|无输出|"
    r"输出.{0,10}(?:丢弃|被丢弃|不可见|不回显|不返回|没有)|"
    r"结果.{0,8}(?:不回显|不可见|不返回)|"
    r"盲注|盲打|盲命令|命令盲|盲.{0,4}(?:注入|执行|RCE)|时间盲|布尔盲|"
    r"side[- ]?channel|侧信道|带外|OOB|回连|外带|dnslog|dns\s*log|"
    r"退出码|exit\s*code|oracle|\bblind\b|"
    r"no\s+(?:command\s+)?output|without\s+(?:any\s+)?output|"
    r"no\s+echo|not\s+(?:be\s+)?(?:echoed|returned|shown)|"
    r"(?:does\s+not|doesn'?t|not|never)\s+(?:echo|return\s+(?:the\s+)?output|show\s+(?:the\s+)?output)",
    re.I,
)

_RELATED_STRONG_RE = re.compile(
    r"关联查询|关联关系|关系查询|关系遍历|关联遍历|图遍历|图谱|图查询|"
    r"遍历.{0,6}(?:关联|关系|图)|沿.{0,6}(?:关联|关系|边)|"
    r"关系图|关联图|笔记图|便签图|"
    r"关联.{0,12}(?:查询|遍历|展开|找到|发现|隐藏|秘密|flag|便签|笔记|记录|节点|对象|数据|表)|"
    r"(?:便签|笔记|对象|记录|节点|notes?|items?).{0,8}(?:关联|related)|"
    r"related\s*(?:quer\w*|notes?|items?|records?|nodes?|objects?|entit\w*|list|travers\w*)|"
    r"relation(?:ship)?s?\s*(?:graph|quer\w*|table|travers\w*|edges?|between|among)|"
    r"graph\s*(?:travers\w*|quer\w*|walk)|note\s*graph|entity\s*graph|knowledge\s*graph|"
    r"neighbor(?:s|ing)?\s*(?:of|nodes?|list|query|travers\w*)|"
    r"(?:notes?|items?|records?|nodes?|objects?)\s+relations?|"
    r"associat\w*\s+(?:notes?|items?|records?|nodes?)|"
    r"link(?:ed|s)?\s+(?:nodes?|records?|notes?)",
    re.I,
)

_ENTRY_RE = re.compile(
    r"真正(?:能|可以)?(?:触达|到达|访问|进入)?(?:到)?(?:后端)?的?入口|真正的?入口|真入口|"
    r"真正能触达|触达后端|到达后端|后端入口|真实入口|隐藏入口|入口发现|入口映射|"
    r"网关|gateway|边缘网关|反向代理|reverse\s*proxy|"
    r"假接口|伪造接口|诱饵接口|诱饵路由|fake\s*(?:api|endpoint|route)|decoy\s*(?:api|endpoint|route)|"
    r"广告.{0,12}(?:路由|接口|api)|路由.{0,10}(?:走不通|不通|404|被拦|拦截|失效|不可达)|"
    r"(?:路径|路由|url|api|入口|网关处).{0,8}前缀|前缀.{0,8}(?:路由|路径|入口|映射|枚举|探测)|"
    r"vhost|virtual\s*host|base\s*path|路由映射|route\s*mapping|"
    r"服务注册表|service\s*registry|upstream|上游服务|路径前缀|"
    r"real\s+(?:entry|endpoint|route|path)|actual\s+(?:entry|endpoint|route|path)|"
    r"true\s+(?:entry|endpoint|route)|hidden\s+(?:entry|endpoint|route)|"
    r"reach(?:es|ing)?\s+(?:the\s+)?backend|backend\s+(?:entry|endpoint|route)|"
    r"entry\s+discovery|prefix\s+mapping|fake\s+interfaces?|decoy\s+interfaces?",
    re.I,
)

_PLACEHOLDER_FLAG_RE = re.compile(
    r"假(?:的)?\s*flag|假flag|伪造.{0,4}flag|诱导性?.{0,8}flag|flag.{0,8}(?:诱导|占位|假的?)|"
    r"占位.{0,6}flag|flag.{0,6}占位|占位.{0,4}(?:值|模式|响应|端点|接口|服务)|"
    r"未替换.{0,8}(?:模板|变量|值|flag)|模板值|"
    r"decoy|fake\s*flags?|placeholder\s*flags?|dummy\s*flags?|stub\s*flags?|"
    r"not[_ -]?the[_ -]?real|red\s*herring|诱饵|诱导性|占位符",
    re.I,
)
_FAKE_ENDPOINT_RE = re.compile(
    r"假接口|伪造接口|诱饵接口|诱饵路由|占位接口|占位服务|"
    r"fake\s*(?:api|endpoint|route)|decoy\s*(?:api|endpoint|route)",
    re.I,
)

_INVITE_RE = re.compile(
    r"invite[d]?[\s-]*only|invitation[\s-]*only|invite[\s-]*(?:code|link|token|required)|"
    r"invitation[\s-]*(?:code|link|token)|referral[\s-]*code|"
    r"仅限?邀请|仅邀请|邀请制|需要邀请|凭邀请|邀请码|邀请链接|邀请注册|邀请才能|"
    r"激活码|内测码|兑换码|邀请加入|"
    r"only\s+invited\s+(?:users?|members?)|invited?\s+users?\s+only|"
    r"invite[d]?\s+(?:required|needed)",
    re.I,
)
_AUTH_ACTION_RE = re.compile(
    r"(?<!服务)注册(?!表|中心|商)|登录|登陆|"
    r"sign\s*up|signup|sign\s*in|signin|log\s*in|login|"
    r"(?:must|need\s+to|please|can|required\s+to|have\s+to)\s+register\b|"
    r"register\s+(?:an?\s+)?(?:account|user|with|for|here|now|first|to\s+(?:access|use|enter|get))|"
    r"registration\s+(?:is\s+)?(?:required|needed)|"
    r"registered\s+(?:users?|accounts?|members?)\s+only|"
    r"only\s+(?:registered|authenticated|authori[sz]ed)\s+(?:users?|accounts?|members?)|"
    r"(?:require[sd]?|must\s+be|needs?\s+to\s+be)\s+(?:an?\s+)?"
    r"(?:auth\w*|logged\s+in|login|registration|account|sign[- ]?up)|"
    r"(?<![a-z])(?:auth|authentication|authorization)\b.{0,12}(?:required|needed|only)|"
    r"create\s+(?:an?\s+)?account|"
    r"(?:需要|要求|必须|仅限).{0,8}(?:认证|鉴权|auth)|"
    r"(?:认证|鉴权|auth).{0,8}(?:才能|后|required|needed|only)",
    re.I,
)
_AUTH_PREREQ_RE = re.compile(
    r"(?:注册|登录|登陆|sign\s*up|log\s*in|login).{0,12}(?:后|即可|才能|进入|访问|使用|可用)|"
    r"(?:需要|必须|请先|先).{0,8}(?:注册|登录|登陆)",
    re.I,
)
_DELIM_RE = re.compile(r"[，,。；;、\n\r!?！？]")
_AUTH_NEG_EN_RE = re.compile(
    r"\b(?:without|never|don'?t|doesn'?t|do\s+not|does\s+not|isn'?t|aren'?t|"
    r"no\s+(?:need|registration|login|account|signup|sign-up|auth)|"
    r"not\s+(?:need|require|required|necessary)|free\s+of\s+login)\b|"
    r"(?:^|\b)(?:no|not|without|never)\s*$",
    re.I,
)


def _template_evidence(text: str) -> list[str]:
    explicit = _dedupe(_TEMPLATE_EXPLICIT_RE.findall(text), 6)
    if explicit:
        return explicit
    if _TEMPLATE_NOUN_RE.search(text) and _TEMPLATE_ACTION_RE.search(text):
        return _dedupe(_TEMPLATE_NOUN_RE.findall(text) + _TEMPLATE_ACTION_RE.findall(text), 6)
    return []


def _collect_auth_evidence(text: str) -> list[str]:
    """收集「需要注册/登录/认证」证据；排除「未登录/无需登录/注册表」等反例。"""
    out: list[str] = []
    for m in _AUTH_ACTION_RE.finditer(text):
        before = text[max(0, m.start() - 36): m.start()]
        seg = _DELIM_RE.split(before)[-1]
        tail = seg[-10:]
        if any(neg in tail for neg in ("无需", "不用", "不需要", "无须", "未", "无", "免", "不", "没有",
                                       "退出", "注销", "登出")):
            continue
        if _AUTH_NEG_EN_RE.search(seg[-40:].lower()):
            continue
        matched = m.group(0).lower()
        if ("register" in matched or "registration" in matched) and not any(
                k in matched for k in ("account", "user", "users", "members")):
            if re.search(r"(?:service|domain|device|route|routes|handler|callback|webhook|plugin|"
                         r"module|registry)\s*$", seg[-40:].lower()):
                continue
        out.append(m.group(0))
    return _dedupe(out, 6)


def _detect_signals(text: str) -> dict[str, dict[str, Any]]:
    """题面线索识别；返回 ``family -> {label, evidence, ...}``（只含命中项）。"""
    t = str(text or "")
    out: dict[str, dict[str, Any]] = {}

    tpl = _template_evidence(t)
    if tpl:
        out["template_render"] = {
            "key": "template_render",
            "label": "主题/模板渲染 → SSTI/模板上下文",
            "evidence": tpl,
        }

    src = _dedupe(_SOURCE_RE.findall(t), 5)
    blind = _dedupe(_BLIND_RE.findall(t), 5)
    if src or blind:
        if src and blind:
            src_label = "源码审计/不回显 → 源码先行 + oracle"
        elif src:
            src_label = "源码审计 → 源码先行 + 可观测分支"
        else:
            src_label = "不回显 → 可观测 oracle 设计"
        out["source_oracle"] = {
            "key": "source_oracle",
            "label": src_label,
            "evidence": _dedupe(src + blind, 8),
            "source_audit": bool(src),
            "blind": bool(blind),
        }

    rel = _dedupe(_RELATED_STRONG_RE.findall(t), 6)
    if rel:
        out["related_traversal"] = {
            "key": "related_traversal",
            "label": "关联查询 → 关系图遍历/IDOR",
            "evidence": rel,
        }

    ent = _dedupe(_ENTRY_RE.findall(t), 6)
    if ent:
        out["entry_mapping"] = {
            "key": "entry_mapping",
            "label": "真正入口/网关/假接口 → 入口发现/前缀映射",
            "evidence": ent,
            "fake_endpoint": bool(_FAKE_ENDPOINT_RE.search(t)),
        }

    inv = _dedupe(_INVITE_RE.findall(t), 5)
    auth_ev = _collect_auth_evidence(t)
    if inv or auth_ev:
        out["auth_onboarding"] = {
            "key": "auth_onboarding",
            "label": "注册/登录/邀请 → auth/invite",
            "evidence": _dedupe(inv + auth_ev, 8),
            "invite_only": bool(inv),
        }

    ph = _dedupe(_PLACEHOLDER_FLAG_RE.findall(t), 6)
    fake_ep = bool(_FAKE_ENDPOINT_RE.search(t))
    if ph or (fake_ep and re.search(r"flag", t, re.I)):
        out["placeholder_guard"] = {
            "key": "placeholder_guard",
            "label": "假 flag/占位 → detect_placeholder_flag 只标记、不提交、不升级",
            "evidence": ph or _dedupe(_FAKE_ENDPOINT_RE.findall(t), 4),
            "fake_endpoint": fake_ep,
        }
    return out


# =========================================================================== #
# 各场景的计划
# =========================================================================== #
def _route_paths(text: str, limit: int = 12) -> list[str]:
    """从题面提取出现的路径（仅作候选种子；不含明显是秘密文件目标的 /flag）。"""
    blob = str(text or "")
    paths: list[str] = []
    for m in re.finditer(r"https?://[^\s<>\"'`]+", blob):
        try:
            from urllib.parse import urlsplit

            p = urlsplit(m.group(0)).path
        except Exception:
            p = ""
        if p and p != "/":
            paths.append(p.rstrip(".,;:)"))
    stripped = re.sub(r"https?://[^\s<>\"'`]+", " ", blob)
    for m in re.finditer(
        r"(?<![A-Za-z0-9_:/])/[A-Za-z0-9_\-][A-Za-z0-9_\-./{}:<>?=&]{1,89}", stripped
    ):
        paths.append(m.group(0))
    out: list[str] = []
    for p in paths:
        p = p.rstrip(".,;:!?)]}'\"")
        if len(p) < 2 or p in out:
            continue
        if p.split("?", 1)[0].lower() in ("/flag", "/flag.txt", "/secret", "/secret.txt"):
            continue                       # 秘密目标不是入口
        if "..." in p or "<" in p or p == "//":
            continue
        out.append(p[:90])
        if len(out) >= limit:
            break
    return out


def _prefix_candidates(routes: Sequence[str], limit: int = 10) -> list[str]:
    """从已知路由逐段剥离后缀，得到前缀候选（例如 /e/xxx/list -> /e/xxx, /e）。"""
    out: list[str] = []
    for route in routes or ():
        raw = str(route or "").strip()
        if "://" in raw:
            try:
                from urllib.parse import urlsplit

                raw = urlsplit(raw).path or ""
            except Exception:
                raw = ""
        path = raw.split("?", 1)[0].split("#", 1)[0]
        parts = [p for p in path.split("/") if p]
        for i in range(len(parts) - 1, 0, -1):
            pref = "/" + "/".join(parts[:i])
            if pref not in out:
                out.append(pref)
            if len(out) >= limit:
                return out
    return out


def template_ssti_plan(brief: Any = "", *, evidence: Sequence[str] | None = None) -> BriefPlan:
    """主题/模板渲染 -> SSTI / 模板上下文跟随计划（纯函数）。"""
    text = _brief_text(brief)
    ev = _dedupe(evidence or _template_evidence(text), 6)
    steps = [
        _step(
            "T1",
            "定位渲染 sink 与被消费字段（render/preview/import/activate 链路）",
            "定位渲染 sink 与消费路径：找出主题/模板的全部入口（render/preview/editor/theme import/"
            "activate 等）及对应 JS/源码；标出用户可控字段进入模板/HTML/属性/JSON/CSS 的位置，"
            "以及保存后由哪个请求真正渲染。",
            "sink_mapping",
            "能指出至少一个真实的渲染端点/函数，以及至少一个进入它的可控字段；不是停留在 import/save 回显。",
            ["http_request", "browse", "harvest_frontend", "grep_file"],
        ),
        _step(
            "T2",
            "还原 注册→导入→激活/挂载→渲染 状态链与 workspace 选择",
            "还原状态链：注册/登录 → 导入/保存 → 激活/挂载/发布/预览 → 渲染；不要假定激活必须是显式 "
            "action：检查 workspace 选择（session/cookie/query/pack_name/全局配置）、隐藏 action、"
            "preview 路由，以及 render 实际读的是哪份主题。",
            "state_model",
            "每个状态步骤有请求/响应证据；明确当前被渲染的是哪份 theme/workspace；"
            "排除“找不到 mount action = 无渲染”的全称否定。",
            ["http_request", "probe_many", "record_fact"],
        ),
        _step(
            "T3",
            "逐字段放唯一 marker，确认是否进入渲染/上下文",
            "逐字段测主题 JSON 的全部字段（如 name/palette/glass/blur/样式/模板源码等，不只 name）："
            "先放唯一纯文本 marker，确认该字段是否被渲染/回显/转义、落在 HTML 正文/属性/JS/CSS/JSON；"
            "再对真正被消费的字段分别测模板语法。",
            "field_context",
            "每个字段的 marker 去向有记录；只把真正进入渲染的字段列为 sink 候选。",
            ["http_request", "probe_many", "http_scan"],
        ),
        _step(
            "T4",
            "按上下文测 {{7*7}}/<%= 7*7 %>/${7*7}/#{7*7} 等语法",
            "上下文相关模板探针（先算术标记再读值）：{{7*7}}、{{7*'7'}}（Jinja2/Twig/Handlebars 等）、"
            "<%= 7*7 %>（EJS/ERB）、${7*7}（JSP/Spring/FreeMarker）、#{7*7}（Ruby）、"
            "[% 7*7 %]（Template Toolkit）等；每种语法都配正例与普通文本对照，"
            "观察是否出现求值结果（49）而不是原样反射。",
            "ssti_probe",
            "至少一种语法在真实渲染响应中出现求值结果，且与纯文本反射对照不同；"
            "若全部被转义/不进模板，也要有字段级证据再换假设。",
            ["http_request", "http_scan", "probe_many"],
        ),
        _step(
            "T5",
            "正反对照确认求值，再最小 RCE/读 /flag 并留证据",
            "确认可求值后先做最小命令执行/文件读取验证（id/whoami 或读取 /flag），记录字段、payload、"
            "响应证据；失败则按错误/上下文调整语法或字段，不要退回 action 枚举。",
            "ssti_exploit",
            "同一 payload 可复现；响应含命令输出或目标文件内容；提交前先过占位检测。",
            ["http_request", "record_fact", "submit_flag"],
        ),
    ]
    return _make_plan(
        "template_ssti",
        kind="template_render",
        title="主题/模板渲染 → SSTI / 模板上下文",
        trigger="；".join(ev) or "主题/模板渲染",
        hypothesis="题面强调主题/模板渲染：用户可控主题字段很可能进入服务端渲染上下文，存在 SSTI 或模板上下文注入；"
        "先定位真正渲染的 sink 与字段消费路径，再用上下文相关探针证明求值。",
        summary="先读渲染实现与状态链，再逐字段做上下文相关模板探针（SSTI），不要停在 action 枚举或保存回显。",
        steps=steps,
        stop_conditions=[
            "已确认某个真正被消费的字段可模板求值，并拿到可复现输出（转入提取/利用）",
            "字段级对照 + 源码/渲染响应共同证明所有主题字段都被转义或不进模板；记录覆盖范围后再收口，"
            "不得只凭 render.php 显示 Nothing mounted 就判 SSTI 关闭",
        ],
        anti_patterns=[
            "不要只测 name 一个字段/一种语法；palette、glass、blur、模板正文、样式等所有被消费字段都要覆盖",
            "不要因为没找到 action=mount/activate 就认为没有激活机制；激活可能是字段、workspace、全局状态或 preview 副作用",
            "不要同时分散到 LFI/SQLi/action 枚举而丢掉“主题渲染”这条主线",
        ],
        acceptance=[
            "给出 渲染端点 + 可控字段 + 模板语法 + 观测到的求值输出 四要素的可重放证据",
            "记录已排除的字段/语法及原因，避免重复试探",
        ],
        evidence=ev,
        contexts=["HTML 正文", "HTML 属性", "JS 字符串/内联脚本", "JSON 字段", "CSS/主题样式", "模板源文件"],
        probes=[
            {"payload": "{{7*7}}", "engines": "Jinja2/Twig/Handlebars/PHP 模板等"},
            {"payload": "{{7*'7'}}", "engines": "Jinja2/Twig"},
            {"payload": "<%= 7*7 %>", "engines": "EJS/ERB"},
            {"payload": "${7*7}", "engines": "JSP/Spring EL/FreeMarker"},
            {"payload": "#{7*7}", "engines": "Ruby ERB"},
            {"payload": "[% 7*7 %]", "engines": "Template Toolkit"},
            {"payload": "{{7*7}}", "engines": "通用算术标记（先纯文本对照）"},
        ],
        fields=["主题名/标题", "模板正文/模板源", "调色板/颜色", "样式/CSS", "其他自定义字段"],
        priority=93,
    )


def source_oracle_plan(
    brief: Any = "",
    *,
    source_audit: bool | None = None,
    blind: bool | None = None,
    evidence: Sequence[str] | None = None,
) -> BriefPlan:
    """源码审计 / 不回显 -> 源码先行 + 可观测 oracle 计划（纯函数）。"""
    text = _brief_text(brief)
    if source_audit is None:
        source_audit = bool(_SOURCE_RE.search(text))
    if blind is None:
        blind = bool(_BLIND_RE.search(text))
    src = bool(source_audit)
    bl = bool(blind)
    ev = _dedupe(
        evidence
        or (_SOURCE_RE.findall(text) if src else []) + (_BLIND_RE.findall(text) if bl else []),
        8,
    )
    steps: list[dict[str, Any]] = []
    if src:
        steps.append(
            _step(
                "S1",
                "先读源码：路由→handler→校验→sink→输出分支",
                "源码先行：先拿到并读完源码（泄露源码包/备份/source map/仓库/容器内文件）；"
                "按 路由 → handler → 参数校验 → sink → 输出分支 的顺序读，不要继续盲猜 payload。",
                "source_read",
                "至少读到一个入口 handler 与它调用的 sink 完整实现。",
                ["bash", "grep_file", "http_request", "flag_hunt"],
            )
        )
        steps.append(
            _step(
                "S2",
                "标出输入过滤、输出丢弃/写入与目标路径（/flag）",
                "画清 sink 前后条件：输入允许哪些字符/编码、经过哪些过滤/转义、命令怎么拼接、"
                "输出是返回/丢弃/写文件/打日志；记录目标路径（如 /flag）与可证明执行的分支。",
                "source_conditions",
                "每个相关分支有源码行/函数依据；明确“输出去哪了”。",
                ["grep_file", "bash", "record_fact"],
            )
        )
    steps.extend([
        _step(
            "S3",
            "从源码分支推导稳定 oracle（状态/时间/退出码/带外）",
            "从源码/行为分支推导可观测 oracle：选一个由输入控制且稳定的差异（状态码/布尔/错误文案/"
            "响应时间/退出码/DNS/HTTP 回连/文件写入/日志）；先验证正常输入与恶意输入的对照。",
            "oracle_design",
            "oracle 与源码条件（或行为差异）一一对应；能预测输入变化带来的可观测差异。",
            ["http_request", "probe_many", "http_scan"],
        ),
        _step(
            "S4",
            "正例/反例各 ≥3 次验证 oracle 稳定性",
            "先验证 oracle 稳定性：正例、反例各至少 3 次；固定模板/编码/引号与转义（换行用 $IFS 或"
            "编码，前缀匹配用固定字符串而不是未转义正则）；记录稳定/不稳定，不稳定不进批量提取。",
            "oracle_control",
            "同一输入重复 ≥3 次结果一致；正反例可区分；失败时知道是 oracle 还是环境失效。",
            ["http_request", "probe_many", "record_fact"],
        ),
    ])
    # 只有题面确实提示「不回显/盲打」时才展开盲提取步骤；纯源码审计任务不硬塞盲注流程。
    if bl or not src:
        steps.append(
            _step(
                "S5",
                "不回显时用布尔/时间/退出码逐字符提取并断点续跑",
                "若确实不回显：用布尔/时间/状态/退出码/带外通道逐字符提取；先确认已知前缀（如 flag{），"
                "用固定前缀匹配并转义正则元字符；分块/二分/hex 提取，落盘进度与已确认前缀，支持断点续跑。",
                "blind_extraction",
                "至少恢复出可验证的已知前缀；每步结果可重复；部分结果持久化。",
                ["bash", "http_request", "probe_many", "oast"],
            )
        )
    steps.append(
        _step(
            "S6",
            "提取目标并复核；提交前跑占位检测",
            "提取目标文件/秘密（如 /flag）并重建完整值；用独立请求或已知内容复核；"
            "提交前跑 detect_placeholder_flag，避免把模板/占位值当 flag。",
            "extract_verify",
            "完整值在响应/回连中可观察；占位检测为 False；平台提交前有证据。",
            ["http_request", "bash", "record_fact", "submit_flag"],
        )
    )
    if src and bl:
        title = "源码审计 + 不回显 → 源码先行 + oracle 设计"
        hyp = (
            "题面同时给出源码审计与不回显：先读源码定位 路由→handler→参数校验→sink→输出分支，"
            "再从条件分支推导稳定 oracle（状态/布尔/时间/退出码/带外）；输出不回显不等于不成立，"
            "不要继续盲猜 payload。"
        )
    elif src:
        title = "源码审计 → 源码先行 + 可观测分支"
        hyp = (
            "题面要求源码审计：先读源码定位入口 handler、sink 与输出条件分支，"
            "再决定最小验证与提取路径；不要用黑盒枚举代替读代码。"
        )
    else:
        title = "不回显/盲打 → 可观测 oracle 设计"
        hyp = (
            "题面提示不回显/盲打：不要因无输出判不成立；先建立正/负对照稳定的可观测 oracle"
            "（状态/布尔/时间/退出码/带外/写文件），再据 oracle 逐字符提取。"
        )
    return _make_plan(
        "source_oracle",
        kind="source_oracle",
        title=title,
        trigger="；".join(ev) or ("源码审计" if src else "不回显/盲打"),
        hypothesis=hyp,
        summary="源码先行定位 sink 与输出条件，再设计并验证稳定 oracle；不回显时用侧信道逐字符提取。",
        steps=steps,
        stop_conditions=[
            "oracle 正/反例重复 ≥3 次稳定且能提取到真实秘密 → 转入完整提取与提交",
            "源码/实验证明所有可观测分支都不受输入控制（记录分支与对照次数）；不得只凭一次无输出判 closed",
        ],
        anti_patterns=[
            "不要因为响应里没有命令输出就判“命令注入不成立”",
            "不要在没读源码/没做对照前反复换 payload 或重跑更长脚本",
            "不要用未转义的正则/通配前缀做盲提取；不要把占位/半截结果当 flag 提交",
        ],
        acceptance=[
            "源码/行为证据能指出 输入→sink→可观测差异 的确定路径",
            "oracle 稳定性有次数与结果记录；最终值可重放、可复核且非占位",
        ],
        evidence=ev,
        source_audit=src,
        blind=bl,
        oracle_families=[
            "HTTP 状态码/错误文案布尔差",
            "响应时间/超时差异（时间盲）",
            "命令退出码/条件分支",
            "DNS/HTTP 回连（带外）",
            "写文件/日志后读取",
            "结构化响应字段差异",
        ],
        if_no_source=[
            "先记录“源码不可得”这一缺口，别伪造源码结论",
            "改用已知行为对照推导 oracle，并保留正反例次数",
        ],
        priority=98 if src else 91,
    )


def build_related_traversal_plan(
    brief: Any = "",
    seeds: Sequence[Any] | None = None,
    *,
    max_depth: int = 3,
    limit: int = 8,
) -> BriefPlan:
    """生成「关联查询 -> 关系图遍历 + IDOR」计划。

    ``brief`` 可为题面字符串或 :func:`analyze_brief` 的结果；``seeds`` 是已知的
    对象 id/ref（可选，会自动写进计划）。返回 :class:`BriefPlan`（dict 子类）；
    ``str(plan)`` 即多行可读计划。
    """
    text = _brief_text(brief)
    seed_list = _dedupe([str(s) for s in (seeds or ()) if str(s or "").strip()], 16)
    try:
        depth = max(1, min(int(max_depth or 3), 8))
    except (TypeError, ValueError):
        depth = 3
    try:
        lim = max(1, min(int(limit or 8), 12))
    except (TypeError, ValueError):
        lim = 8
    rel = _dedupe(_RELATED_STRONG_RE.findall(text), 6)
    seed_hint = "、".join(seed_list) if seed_list else "（暂无预置种子：从当前已读对象收集 id/ref/uuid）"
    steps = [
        _step(
            "R1",
            "读 related 的 schema/参数/响应结构（openapi/JS/源码）",
            "先读 related 端点契约：openapi/swagger、前端 JS、源码中确认路径、参数名（ref/id/node/rel/"
            "cursor/all/include/page 等）、请求方法、分页/深度与响应结构（nodes/edges/items/refs/links）；"
            "不要假设参数名一定叫 ref。",
            "relation_schema",
            "拿到 related 的完整参数与响应 schema，且至少有一个真实 200 样例。",
            ["http_request", "browse", "harvest_frontend", "bash"],
        ),
        _step(
            "R2",
            "列出全部可读对象，收集 id/ref/uuid 作种子",
            f"从已知可读对象建立种子集：列出全部可读对象（notes/items/posts/users 等），收集 id/ref/uuid/slug "
            f"并逐一登记，列表返回里的隐藏字段/href/关联标识也一并记录。种子：{seed_hint}。",
            "seed_graph",
            "种子集覆盖全部已知对象 id/ref，且与当前访问会话一致。",
            ["http_request", "probe_many", "record_fact"],
        ),
        _step(
            "R3",
            f"逐节点展开 related 边：BFS 入队、记录 parent→child、去重（深度≤{depth}）",
            "沿关系边逐层 BFS 展开：对每个种子调用所有已确认的 related 变体（path/query、GET/POST、ref/id 参数），"
            "把返回的每个 neighbor 入队、记录 parent→child 边与深度；已访问去重，"
            f"深度 ≤{depth}，直到 frontier 为空。",
            "graph_expand",
            "frontier 为空或到达深度上限；每条边有 parent/child/响应证据；访问节点覆盖全部已知对象。",
            ["probe_many", "http_request", "record_fact"],
        ),
        _step(
            "R4",
            "检查节点隐藏字段与 internal/admin/未列出对象",
            "检查每个返回节点的全部字段（body/id/label/ts 之外的 visibility/role/owner/secret/flag/link/"
            "refs 等）与渲染；重点找 internal/admin/private/隐藏 note、被引用但未在列表出现的对象，"
            "把它们作为下一跳目标。",
            "hidden_objects",
            "每个节点都做字段级 diff；至少对隐藏/管理员标记对象发起直接读取。",
            ["http_request", "probe_many", "evidence_search"],
        ),
        _step(
            "R5",
            "同会话替换 ref/id 做对象级越权对照（含 body diff）",
            "在关系返回的 ref/id 基础上做对象级越权（IDOR）：保持同一会话，把 ref/id 依次替换为相邻 id、"
            "其他节点 id、可预测 uuid/序号；对比基线与响应（2xx vs 403/404、body 差异），不只看状态码；"
            "对返回的关联服务名/rel 值也分别当作对象标识尝试。",
            "idor",
            "每条直接对象读取都有同会话对照与 body diff；越权对象返回与基线不同的内容。",
            ["probe_many", "http_request", "probe_matrix"],
        ),
        _step(
            "R6",
            "只有 schema 有 url/host/upstream 参数才转 SSRF",
            "只有当 schema/源码明确存在 url/host/endpoint/upstream 参数时才做 SSRF 分支；否则把 SSRF/"
            "管理员 header/参数污染降级，不要用单一参数返回 404/固定值宣布整个关系方向 closed。",
            "branch_control",
            "每个额外分支都有 schema/源码依据；无依据的猜测不进入主攻。",
            ["http_request", "record_fact"],
        ),
        _step(
            "R7",
            "落盘邻接表/已访问/隐藏差异；假 flag 只标记",
            "把图遍历结果落盘：邻接表、已访问集合、未展开节点、隐藏字段差异、flag/秘密候选；"
            "提交前先过占位检测，假 flag 只标记不升级。",
            "graph_record",
            "证据可重放（URL+参数+响应片段）；未展开项有明确原因；假 flag 不提交。",
            ["record_fact", "submit_flag", "report_finding"],
        ),
    ]
    steps = steps[:lim] if lim < len(steps) else steps
    return _make_plan(
        "related_traversal",
        kind="related_traversal",
        title="关联查询 → 关系图遍历 / IDOR",
        trigger="；".join(rel) or "关联查询/related",
        hypothesis="题面明确“关联查询”：应沿对象关系边做图遍历/IDOR 读取隐藏对象，不是 SSRF/URL 解析；"
        "从已知节点出发把 related 边逐层展开并记录父子关系。",
        summary="从已知对象出发，按 related schema 做 BFS 展开（记录边、隐藏字段、IDOR 对照），直到关系图穷尽。",
        steps=steps,
        stop_conditions=[
            "frontier 已空：所有已知节点及新发现节点的每条 related 边都展开过",
            "schema/源码证明 related 不是图查询（需给出实际 schema 证据，而不是单次 404/单个参数失败）",
            "达到深度/预算上限时保留 frontier 与已访问集合，不宣称方向 closed",
        ],
        anti_patterns=[
            "不要把“关联查询”直接当 SSRF/URL 解析（除非 schema 明确 url/host/upstream 参数）",
            "不要只测一个 ref 查询参数返回空/固定值就判 related 方向无 flag",
            "不要围绕假 flag/网关 header/参数污染继续升级，主线是关系图遍历",
        ],
        acceptance=[
            "邻接表包含 每条已展开边（parent、child、参数、响应摘要、深度）",
            "隐藏字段/internal 对象有直接读取或明确排除证据；IDOR 对照有同会话 baseline",
        ],
        evidence=rel,
        seeds=seed_list,
        seed_hint=seed_hint,
        max_depth=depth,
        queries=[
            "GET /<related-endpoint>?ref=<known-ref>",
            "GET /<related-endpoint>/<known-id>",
            'POST /<related-endpoint> {"ref": "<known-ref>"}',
            "对每个 neighbor 的 ref/id 重复上述请求（BFS，visited 去重）",
        ],
        idor_checks=["相邻 id/序号", "其他已知节点 id/ref", "internal/admin 标记对象", "关联服务名/rel 值"],
        priority=94,
    )


def entry_mapping_plan(
    brief: Any = "",
    seed_routes: Sequence[Any] | None = None,
    *,
    limit: int = 8,
) -> BriefPlan:
    """生成「真正入口/网关/假接口 -> 入口发现 + 前缀映射」计划。

    返回 :class:`BriefPlan`（dict 子类）；``str(plan)`` 即多行可读计划。
    """
    text = _brief_text(brief)
    explicit = _dedupe([str(s) for s in (seed_routes or ()) if str(s or "").strip()], 16)
    auto = _route_paths(text, 8)
    routes = _dedupe(explicit + auto, 12)
    prefixes = _prefix_candidates(routes, 10)
    ent = _dedupe(_ENTRY_RE.findall(text), 6)
    try:
        lim = max(1, min(int(limit or 8), 12))
    except (TypeError, ValueError):
        lim = 8
    route_hint = "、".join(routes) if routes else "（题面未给出路径：从页面/JS/openapi/源码收集）"
    prefix_hint = "、".join(prefixes) if prefixes else "（从已知路由逐段剥离后缀得到）"
    steps = [
        _step(
            "E1",
            "收集全部候选路由（题面/JS/openapi/源码），标记广告与假接口",
            "收集所有候选路由与来源：题面广告/页面链接/JS bundle/openapi/swagger/robots/sitemap/源码；"
            "把广告路由只当候选，标注已知走不通/假接口，不先围绕它们猜 header/SSRF。"
            f"当前候选：{route_hint}。",
            "route_inventory",
            "候选路由清单带来源；诱饵/假接口路由单独标记。",
            ["harvest_frontend", "browse", "discover_endpoints", "http_request"],
        ),
        _step(
            "E2",
            "从可用路径反推前缀/base path 与 vhost 候选",
            "从任意可工作的路由/静态资源路径反推前缀与 base path：逐段剥离后缀得到前缀候选"
            "（/<prefix>/<resource> → /<prefix>，/e/<id>/<action> → /e/<id>、/e），同时列出 vhost/子域/"
            "端口与常见 API 前缀；对同名路径在不同前缀下做对照。"
            f"当前前缀候选：{prefix_hint}。",
            "prefix_mapping",
            "前缀候选去重且覆盖已知路由的所有父路径。",
            ["probe_many", "discover_endpoints", "record_fact"],
        ),
        _step(
            "E3",
            "从 JS chunk/openapi/source map/robots 取真实路径字面量",
            "从真实来源发现未公开入口：JS chunk/source map 里的路径字面量、openapi 的 servers/basePath、"
            "HTML 表单 action、robots/sitemap、OPTIONS/405 的 Allow、备份/源码泄露；优先用前端采集/"
            "discover_endpoints，不盲猜文件名。",
            "entry_discovery",
            "至少从 JS/openapi/source 中提取到真实路由字面量，并与候选前缀交叉。",
            ["harvest_frontend", "browse", "discover_endpoints", "bash"],
        ),
        _step(
            "E4",
            "前缀×后缀 基线矩阵探测，对比状态/body/头/错误格式",
            "对 前缀×后缀 做基线矩阵探测（probe_many/probe_matrix）：对比状态码、响应体/错误格式/"
            "Server 头/JSON schema；区分真后端（业务 2xx/3xx/401/403 + 业务结构）与网关/假接口"
            "（统一 404/502/静态占位/未替换模板）。",
            "matrix_probe",
            "矩阵含基线对照；真/假/未知每组都有状态+body 证据；不是仅凭 200 判断。",
            ["probe_many", "probe_matrix", "http_request"],
        ),
        _step(
            "E5",
            "选真正触达后端的前缀，枚举业务子路由",
            "只把证实触达后端的前缀作为主入口：沿该前缀枚举业务子路由（list/detail/create/query/"
            "related 等），用已知字段构造合法请求；把网关/假接口/admin 403 记录为 fake/closed，"
            "不再重复试探。",
            "real_entry",
            "至少一个真实入口下有可交互业务端点（2xx/3xx 或明确业务错误），并形成 entry→端点清单。",
            ["discover_endpoints", "probe_many", "http_request", "record_fact"],
        ),
        _step(
            "E6",
            "落盘 prefix→状态→证据映射；fake/占位端点不再升级",
            "落盘入口映射表：prefix → 状态 → 是否触达后端 → 证据；fake/占位端点标注原因，"
            "不生成 finding、不提交其 flag、不再作为后续意图锚点。",
            "entry_record",
            "映射表可复核；fake 端点不再成为后续意图锚点。",
            ["record_fact", "report_finding", "submit_flag"],
        ),
    ]
    steps = steps[:lim] if lim < len(steps) else steps
    return _make_plan(
        "entry_mapping",
        kind="entry_mapping",
        title="真正入口/网关/假接口 → 入口发现 + 前缀映射",
        trigger="；".join(ent) or "真正入口/网关/假接口",
        hypothesis="题面提示存在网关/假接口/走不通的广告路由：先做入口发现与前缀映射，找到真正触达后端的 "
        "base path/前缀，再进入业务接口；不要围绕网关假路由或假接口猜 admin header/SSRF。",
        summary="枚举候选路由与来源，反推前缀/vhost，做前缀×后缀基线矩阵，选出真正触达后端的前缀后再打业务面。",
        steps=steps,
        stop_conditions=[
            "已找到并验证至少一个真实后端入口，且业务链路可推进 → 转入对应业务假设（关联遍历/模板/源码等）",
            "候选前缀矩阵全部有状态+body 证据后才可记录某前缀不存在；仍无入口则保留候选与证据，不宣布整站 closed",
        ],
        anti_patterns=[
            "路由在网关 404/502 ≠ 整站无入口；要找真正前缀/vhost/base path",
            "不要对假接口/占位 flag 端点做 admin header、SSRF、参数污染升级",
            "不要只枚举常见文件名；先从 JS/openapi/source 取真实路径",
            "不要因单个前缀失败判网关后无后端",
        ],
        acceptance=[
            "至少一个前缀被证实触达后端（业务响应/错误格式与网关、假接口明显不同）",
            "prefix→状态→是否后端→证据 映射表完整；fake 端点有明确原因",
        ],
        evidence=ent,
        fake_endpoint=bool(_FAKE_ENDPOINT_RE.search(text)),
        seed_routes=routes,
        prefix_candidates=prefixes,
        priority=96,
    )


def auth_onboarding_plan(brief: Any = "", *, invite_only: bool | None = None) -> BriefPlan:
    """邀请制 / 注册登录 -> 建立有效会话的跟随计划（纯函数）。"""
    text = _brief_text(brief)
    inv = bool(_INVITE_RE.search(text)) if invite_only is None else bool(invite_only)
    ev = _dedupe((_INVITE_RE.findall(text) if inv else []) + _collect_auth_evidence(text), 8)
    steps: list[dict[str, Any]] = [
        _step(
            "A1",
            "定位注册/登录/邀请入口与必填字段",
            "定位认证面：注册/登录/邀请/激活/找回密码/OAuth 的入口与参数（从页面表单、JS、openapi、"
            "源码），先确认是否需要邀请及邀请如何校验、缺少邀请时服务端返回什么。",
            "auth_surface",
            "至少找到注册与登录端点及必填字段/邀请要求。",
            ["http_request", "browse", "harvest_frontend", "discover_endpoints"],
        )
    ]
    if inv:
        steps.append(
            _step(
                "A2",
                "邀请制：从页面/JS/源码/响应找邀请码并完成注册",
                "获取/构造邀请资格：在公开页/JS/源码/响应/邮件中找邀请码、推荐码或邀请 token；"
                "检查可预测格式、可重复使用、自助推荐/邀请自己、注册接口是否真的校验 invite；"
                "拿到有效邀请后完成注册。不要先暴力猜管理员口令。",
                "invite_discovery",
                "注册返回成功/会话或明确的邀请校验错误；记录邀请来源与复用性。",
                ["http_request", "grep_file", "bash", "probe_many"],
            )
        )
    steps.extend([
        _step(
            "A3",
            "注册→登录→验证会话（cookie/token）与 CSRF/重定向",
            "用唯一账号完成注册 → 登录；处理 CSRF、Content-Type、redirect 与 cookie jar；"
            "若登录后又回表单，核对凭据/CSRF/会话是否真建立，而不是假定成功或失败。",
            "auth_session",
            "拿到会话（cookie/token）并在受保护页面验证（2xx/用户名/工作区标识）。",
            ["http_request", "browse", "probe_many"],
        ),
        _step(
            "A4",
            "带有效会话进入业务面，记录账号→会话→workspace；401/403 先刷新",
            "把有效会话用于业务接口（studio/workspace/主题/关联查询等），记录 账号→凭证→workspace 映射；"
            "401/403 时先刷新/重登再判断权限；旧会话过期不复用。",
            "session_use",
            "每个受保护请求带当前有效凭证；权限失败有对照。",
            ["http_request", "probe_many", "record_fact"],
        ),
        _step(
            "A5",
            "邀请不可得则转向已有账号/其他认证入口并记录阻塞证据",
            "若邀请/注册不可得：转向已有账号来源（源码/泄露/默认凭据）或其它认证入口；"
            "把阻塞证据（邀请校验拒绝/无注册路径）落事实，不空转爆破。",
            "auth_fallback",
            "有明确阻塞证据与替代入口评估。",
            ["http_request", "record_fact", "flag_hunt"],
        ),
    ])
    title = "邀请制/认证 → 注册、邀请码与有效会话" if inv else "注册/登录 → 建立并验证会话"
    hyp = (
        "题面为邀请制且需注册/登录：先定位注册登录与邀请校验，从页面/JS/源码/响应中获取或构造有效邀请，"
        "完成 注册→登录→会话验证，再进入业务面；不要把登录页/401 当终点，也不要先爆破管理员。"
        if inv else
        "题面提示注册/登录后可用：先定位注册与登录入口，用唯一账号完成 注册→登录，并在受保护页/接口上"
        "验证会话（cookie/token）真实有效，再进入业务面；不要把 401/403 或回登录表单直接当结论。"
    )
    return _make_plan(
        "auth_onboarding",
        kind="auth_onboarding",
        title=title,
        trigger="；".join(ev) or ("邀请制/invite-only" if inv else "注册/登录"),
        hypothesis=hyp,
        summary="先完成认证（邀请制还需获取邀请）并验证会话真实有效，再带着凭据进入业务面。",
        steps=steps,
        stop_conditions=[
            "在受保护页/接口上用当前会话拿到 2xx 或用户/工作区标识 → 进入业务假设",
            "注册/邀请路径被明确拒绝且替代入口已评估；记录阻塞证据，不再空转登录/爆破",
        ],
        anti_patterns=[
            "不要把 401/403 或返回登录表单当作最终结论；先确认会话/cookie/token 是否有效",
            "邀请制不要先爆破管理员口令；先找邀请码/推荐入口或注册校验缺陷",
            "不要在验证会话前反复重放同一登录请求；检查 CSRF/重定向/Cookie/token",
        ],
        acceptance=[
            "受保护页面/接口在当前会话下返回 2xx 或明确身份/工作区标识",
            "邀请制场景有邀请来源、注册成功/失败证据；账号→会话→workspace 映射已记录",
        ],
        evidence=ev,
        invite_only=inv,
        priority=84 if inv else (76 if _AUTH_PREREQ_RE.search(text) else 71),
    )


def placeholder_guard_plan(brief: Any = "") -> BriefPlan:
    """假 flag/占位 -> 只标记、不提交、不升级的纪律计划（纯函数）。"""
    text = _brief_text(brief)
    ev = _dedupe(_PLACEHOLDER_FLAG_RE.findall(text), 6)
    steps = [
        _step(
            "P1",
            "flag 候选先跑 detect_placeholder_flag，标注 fake_reason",
            "对所有 flag 候选先跑 detect_placeholder_flag：含模板变量（{{ }}/{% %}/${ }/<%= %>/#{ }）、"
            "占位/示例词（placeholder/fake/decoy/example/sample/test/dummy/your_*_here/占位/示例/假）、"
            "过短/重复字符/非法字符的 flag{...} 一律判为假 flag/配置模板。",
            "placeholder_detect",
            "每个候选有 True/False + reason；被判假的记录 fake_reason。",
            ["record_fact", "flag_hunt"],
        ),
        _step(
            "P2",
            "假 flag 不提交、不报 finding、不建新假设/不升级",
            "假 flag 只记一条事实并排除候选：不 submit_flag、不 report_finding/verify_finding、"
            "不作为新假设或攻击方向的锚点；已有相关 finding 需降级/撤回。不要围绕返回假 flag 的端点"
            "猜 admin header/SSRF/参数污染。",
            "no_upgrade",
            "假 flag 不产生提交/漏洞记录；后续意图不再引用它。",
            ["record_fact"],
        ),
        _step(
            "P3",
            "真 flag 只来自真实秘密读取链，提交前复核",
            "真 flag 只能来自真实秘密读取链（源码分支 oracle / 关联图遍历 / 模板求值 / 越权对象读取）；"
            "提交前再次过占位检测并保留响应证据。",
            "real_chain",
            "候选 flag 有可重放响应证据、非占位、来自目标读取链。",
            ["http_request", "record_fact", "submit_flag"],
        ),
        _step(
            "P4",
            "自动扫描候选同样过滤，不因假 flag 中断主线",
            "自动扫描到的 flag 也逐个过检测；不要把本地文件/代码示例/文档里的示例 flag 当目标；"
            "排除后继续原计划主线。",
            "scan_hygiene",
            "候选列表只剩真实观察值；原主线不中断。",
            ["flag_hunt", "record_fact"],
        ),
    ]
    return _make_plan(
        "placeholder_guard",
        kind="placeholder_guard",
        title="假 flag/占位 → 只标记，不提交、不升级",
        trigger="；".join(ev) or "假 flag/占位",
        hypothesis="题面明确存在假 flag/占位：形似 flag 但含模板变量、占位/示例词、过短/重复串的候选"
        "一律是诱导值；只标记 fake 并排除，不提交、不升级 finding、不为它另开攻击方向。",
        summary="假 flag/占位 = 只记录、不提交、不升级；真 flag 只来自真实秘密读取链，提交前先跑占位检测。",
        steps=steps,
        stop_conditions=[
            "占位候选已标记 fake 并排除；后续意图/假设不再引用它",
            "真 flag 有目标响应证据且占位检测为 False → 才允许提交",
        ],
        anti_patterns=[
            "不 submit_flag 占位值；不 report_finding/verify_finding 假 flag；不为假 flag 建新假设",
            "不把假接口/占位端点返回的 flag 当目标，也不围绕它猜 admin header/SSRF/参数污染",
            "不把本地文件/代码示例/文档里的示例 flag 当成目标",
        ],
        acceptance=[
            "所有 flag 候选都经过 detect_placeholder_flag；假候选有 fake_reason 且未进入提交/漏洞记录",
            "真 flag 有四要素证据：目标响应、读取链、非占位、可重放",
        ],
        evidence=ev,
        fake_endpoint=bool(_FAKE_ENDPOINT_RE.search(text)),
        examples_fake=["flag{...}", "flag{your_flag_here}", "flag{<%= 7*7 %>}", "flag{placeholder_xxx}",
                       "flag{fake_you_got_it}", "flag{xxx}"],
        examples_real=["flag{2f7be0ee-f4f3-4471-b2cf-e785fc77b33d}", "flag{a1b2c3d4e5f6}"],
        priority=10,
    )


# =========================================================================== #
# 题面解析入口
# =========================================================================== #
def _entry_priority(text: str) -> int:
    if re.search(r"先.{0,12}(?:找|定位|发现|确认).{0,12}入口|先找到|"
                 r"first\s+(?:find|locate|discover).{0,24}entr", text, re.I):
        return 99
    return 96


def _make_hypothesis(
    hid: str,
    *,
    key: str,
    family: str,
    title: str,
    summary: str,
    criterion: str,
    priority: int,
    tactic: str,
    tactics: Sequence[str],
    tags: Sequence[str],
    plan: BriefPlan,
    evidence: Sequence[str],
    role: str = "attack",
    variant: str = "",
    metrics: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """由计划生成一条结构化假设（actions 即计划步骤的扁平视图）。"""
    actions: list[dict[str, Any]] = []
    for i, step in enumerate(plan.get("steps") or (), 1):
        if not isinstance(step, Mapping):
            continue
        actions.append(BriefItem({
            "id": f"{hid}.A{i}",
            "hypothesis_id": hid,
            "key": key,
            "summary": step.get("short") or step.get("action") or "",
            "action": step.get("action") or step.get("short") or "",
            "short": step.get("short") or step.get("action") or "",
            "tactic": step.get("tactic") or tactic,
            "criterion": step.get("criterion") or "",
            "tools": list(step.get("tools") or []),
            "role": role,
        }))
    hyp: dict[str, Any] = BriefItem({
        "id": hid,
        "key": key,
        "family": family,
        "title": title,
        "summary": summary,
        "hypothesis": summary,
        "claim": summary,
        "text": summary,
        "criterion": criterion,
        "priority": int(priority),
        "tactic": tactic,
        "tactics": list(tactics),
        "tags": list(tags),
        "role": role,
        "variant": variant,
        "evidence": list(evidence or ()),
        "actions": actions,
        "plan_key": family,
        "source": "brief_hypotheses",
    })
    if metrics:
        hyp.update(dict(metrics))
    return hyp


def analyze_brief(
    title_goal: Any = "",
    goal: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """把自然语言题面解析为结构化 hypotheses / actions / plans。

    参数
    ----
    title_goal:
        题面文本（title+goal 均可）；也接受 ``{"title": ..., "goal": ...}`` 形式的
        task dict、分析结果 dict（再次解析其 ``brief``）或字符串列表。
    goal:
        可选。若给出则与 ``title_goal`` 拼成完整题面（兼容 ``analyze_brief(title, goal)``）。

    返回
    ----
    dict，包含（无命中时全部为空，不编造假设）：

    * ``brief``：规范化后的题面（有界）；
    * ``signals``：命中的题面线索（带 label/evidence）；
    * ``hypotheses``：按优先级从高到低排序的结构化假设（含 ``summary`` / ``claim`` /
      ``criterion`` / ``actions`` / ``priority`` / ``tactic`` / ``tags`` / ``role``）；
    * ``actions``：所有假设动作的扁平列表（guard 动作在最后）；
    * ``guards``：占位/假 flag 纪律（role=guard 的假设）；
    * ``plans``：``family -> BriefPlan``（仅命中项），另有
      ``related_traversal_plan`` / ``entry_mapping_plan`` 等顶层便捷键；
    * ``families`` / ``keys`` / ``hypothesis_keys``：命中的 family/key（执行顺序）。

    幂等、无 IO、不抛异常；空题面返回空结构。
    """
    if not title_goal and isinstance(kwargs.get("title"), (str, Mapping, list, tuple)):
        title_goal = kwargs["title"]
    if goal is None and kwargs.get("goal") is not None:
        goal = kwargs["goal"]
    try:
        if goal is not None:
            text = "\n".join(x for x in (_brief_text(title_goal), _brief_text(goal)) if x)
        else:
            text = _brief_text(title_goal)
    except Exception:
        text = ""
    text = (text or "")[:MAX_BRIEF_CHARS]

    result: dict[str, Any] = {
        "brief": text,
        "signals": [],
        "hypotheses": [],
        "actions": [],
        "guards": [],
        "plans": {},
        "families": [],
        "keys": [],
        "hypothesis_keys": [],
        "related_traversal_plan": None,
        "entry_mapping_plan": None,
        "template_plan": None,
        "source_oracle_plan": None,
        "auth_plan": None,
        "placeholder_guard_plan": None,
        "detected": False,
    }
    if not text:
        return result

    try:
        signals = _detect_signals(text)
    except Exception:
        signals = {}
    if not signals:
        return result

    specs: list[dict[str, Any]] = []

    if "entry_mapping" in signals:
        sig = signals["entry_mapping"]
        plan = entry_mapping_plan(text)
        specs.append({
            "key": "entry_mapping",
            "family": "entry_mapping",
            "title": "真正入口/网关/假接口 → 入口发现 + 前缀映射",
            "summary": "题面提示存在网关/假接口/走不通的广告路由：先做入口发现与前缀映射，找到真正触达后端的 "
            "base path/前缀，再进入业务接口；不要围绕网关假路由或假接口猜 admin header/SSRF。",
            "criterion": "至少一个前缀/入口被证实触达后端（业务响应/错误格式与网关、假接口明显不同，"
            "且可继续访问业务端点），并形成 prefix→状态→证据 的映射表。",
            "priority": _entry_priority(text),
            "tactic": "entry_discovery",
            "tactics": ["entry_discovery", "prefix_mapping", "gateway_bypass"],
            "tags": ["真正入口", "网关", "假接口", "前缀映射", "prefix", "entry", "gateway", "vhost"],
            "plan": plan,
            "evidence": sig["evidence"],
            "metrics": {"prior": 0.6, "impact": 0.85, "info_gain": 0.7, "cost": 1.0},
        })

    if "related_traversal" in signals:
        sig = signals["related_traversal"]
        plan = build_related_traversal_plan(text)
        specs.append({
            "key": "related_traversal",
            "family": "related_traversal",
            "title": "关联查询 → 关系图遍历 / IDOR",
            "summary": "题面明确“关联查询”：这是关系图遍历/IDOR 线索，不是 SSRF 或 URL 解析；"
            "从已知节点出发把 related 边逐层展开（BFS + 去重），记录 parent→child，找隐藏/内部对象。",
            "criterion": "每个已知节点和新发现节点的全部 related 边都被展开并落盘（邻接表/已访问集合）；"
            "或 schema/源码证明该关系不是图查询——不能只凭单个参数返回 404/固定值判 closed。",
            "priority": 94,
            "tactic": "graph_traversal",
            "tactics": ["graph_traversal", "idor", "relation_graph"],
            "tags": ["关联查询", "关系图", "图遍历", "IDOR", "related", "graph", "relation", "遍历"],
            "plan": plan,
            "evidence": sig["evidence"],
            "metrics": {"prior": 0.58, "impact": 0.88, "info_gain": 0.78, "cost": 1.0},
        })

    if "template_render" in signals:
        sig = signals["template_render"]
        plan = template_ssti_plan(text, evidence=sig["evidence"])
        specs.append({
            "key": "template_ssti",
            "family": "template_render",
            "title": "主题/模板渲染 → SSTI / 模板上下文",
            "summary": "题面强调主题/模板渲染：用户可控的主题字段很可能进入服务端渲染上下文；"
            "先定位真正渲染的 sink 与被消费字段（含保存→激活→渲染状态链），"
            "再用上下文相关探针证明模板求值（SSTI），不要停在 action 枚举。",
            "criterion": "同一可控主题字段的探针在真正被消费的渲染响应中被求值（与纯反射/转义对照有差异），"
            "而不是只在保存/导入页原样回显。",
            "priority": 93,
            "tactic": "ssti",
            "tactics": ["ssti", "template_context"],
            "tags": ["模板渲染", "主题", "SSTI", "template", "theme", "模板上下文"],
            "plan": plan,
            "evidence": sig["evidence"],
            "metrics": {"prior": 0.56, "impact": 0.9, "info_gain": 0.78, "cost": 1.0},
        })

    if "source_oracle" in signals:
        sig = signals["source_oracle"]
        src, bl = bool(sig.get("source_audit")), bool(sig.get("blind"))
        plan = source_oracle_plan(text, source_audit=src, blind=bl, evidence=sig["evidence"])
        if src and bl:
            summary = (
                "题面同时给出源码审计与不回显：先读源码定位 路由→handler→参数校验→sink→输出分支，"
                "再从条件分支推导稳定 oracle（状态/布尔/时间/退出码/带外）；输出不回显不等于不成立，"
                "不要继续盲猜 payload。"
            )
            tactic = "source_first_oracle"
        elif src:
            summary = (
                "题面要求源码审计：先读源码定位入口 handler、sink 与输出条件分支，再决定最小验证与提取路径；"
                "不要用黑盒枚举代替读代码。"
            )
            tactic = "source_first"
        else:
            summary = (
                "题面提示不回显/盲打：不要因无输出判不成立；先建立正/负对照稳定的可观测 oracle"
                "（状态/布尔/时间/退出码/带外/写文件），再据 oracle 逐字符提取。"
            )
            tactic = "oracle"
        specs.append({
            "key": "source_oracle",
            "family": "source_oracle",
            "title": "源码审计 / 不回显 → 源码先行 + 可观测 oracle",
            "summary": summary,
            "criterion": "源码（或行为实验）能指出 输入→sink→可观测差异 的确定路径；"
            "oracle 正反例各重复 ≥3 次稳定，并能据此提取到真实值。",
            "priority": 98 if src else 91,
            "tactic": tactic,
            "tactics": ["source_first", "oracle", "blind_oracle"] if bl or src else ["oracle"],
            "tags": ["源码审计", "源码", "不回显", "oracle", "source_first", "blind", "side_channel"],
            "plan": plan,
            "evidence": sig["evidence"],
            "metrics": {"prior": 0.6, "impact": 0.9, "info_gain": 0.8, "cost": 1.2},
        })

    if "auth_onboarding" in signals:
        sig = signals["auth_onboarding"]
        inv = bool(sig.get("invite_only"))
        plan = auth_onboarding_plan(text, invite_only=inv)
        if inv:
            title = "邀请制/认证 → 注册、邀请码与有效会话"
            summary = (
                "题面为邀请制且需注册/登录：先定位注册登录与邀请校验，从页面/JS/源码/响应中获取或构造"
                "有效邀请，完成 注册→登录→会话验证，再进入业务面；不要把登录页/401 当终点，"
                "也不要先爆破管理员。"
            )
            key = "auth_invite"
            tactic = "invite_auth"
            tags = ["邀请制", "invite-only", "invite", "邀请码", "注册", "登录", "auth", "register", "login"]
            tactics = ["auth", "register", "invite", "login"]
            priority = 84
        else:
            title = "注册/登录 → 建立并验证会话"
            summary = (
                "题面提示注册/登录后可用：先定位注册与登录入口，用唯一账号完成 注册→登录，"
                "并在受保护页/接口上验证会话（cookie/token）真实有效，再进入业务面；"
                "不要把 401/403 或回登录表单直接当结论。"
            )
            key = "auth_register"
            tactic = "auth_register"
            tags = ["注册", "登录", "认证", "auth", "register", "login", "session"]
            tactics = ["auth", "register", "login"]
            priority = 76 if _AUTH_PREREQ_RE.search(text) else 71
        specs.append({
            "key": key,
            "family": "auth_onboarding",
            "title": title,
            "summary": summary,
            "criterion": "在受保护页/接口上用当前会话拿到 2xx 或用户/工作区标识；"
            "邀请制场景另有邀请来源与注册成功证据。",
            "priority": priority,
            "tactic": tactic,
            "tactics": tactics,
            "tags": tags,
            "plan": plan,
            "evidence": sig["evidence"],
            "variant": "invite_only" if inv else "register_login",
            "metrics": {"prior": 0.65, "impact": 0.55, "info_gain": 0.55, "cost": 1.0},
        })

    if "placeholder_guard" in signals:
        sig = signals["placeholder_guard"]
        plan = placeholder_guard_plan(text)
        specs.append({
            "key": "placeholder_guard",
            "family": "placeholder_guard",
            "title": "假 flag/占位 → 只标记，不提交、不升级",
            "summary": "题面明确存在假 flag/占位：形似 flag 但含模板变量、占位/示例词、过短/重复串的候选"
            "一律是诱导值；只标记 fake 并排除，不提交、不升级 finding、不为它另开攻击方向。",
            "criterion": "detect_placeholder_flag(value) 为 True 的候选不进入 submit_flag/report_finding，"
            "也不再被后续意图引用；真 flag 只能来自真实秘密读取链。",
            "priority": 10,
            "tactic": "placeholder_detection",
            "tactics": ["placeholder_detection", "decoy_guard"],
            "tags": ["假 flag", "占位", "decoy", "placeholder", "fake flag", "不升级", "不提交"],
            "plan": plan,
            "evidence": sig["evidence"],
            "role": "guard",
            "metrics": None,
        })

    if not specs:
        return result

    order_index = {fam: i for i, fam in enumerate(_FAMILY_ORDER)}
    specs.sort(key=lambda s: (-int(s["priority"]), order_index.get(s["family"], 99)))

    hypotheses: list[dict[str, Any]] = []
    plans: dict[str, BriefPlan] = {}
    for i, spec in enumerate(specs, 1):
        plan = spec.pop("plan")
        hid = f"BH{i}"
        hyp = _make_hypothesis(
            hid,
            key=spec["key"],
            family=spec["family"],
            title=spec["title"],
            summary=spec["summary"],
            criterion=spec["criterion"],
            priority=spec["priority"],
            tactic=spec["tactic"],
            tactics=spec["tactics"],
            tags=spec["tags"],
            plan=plan,
            evidence=spec.get("evidence") or [],
            role=spec.get("role", "attack"),
            variant=spec.get("variant", ""),
            metrics=spec.get("metrics"),
        )
        hypotheses.append(hyp)
        plans[spec["family"]] = plan

    actions: list[dict[str, Any]] = []
    for hyp in hypotheses:
        actions.extend(hyp.get("actions") or [])
    guards = [h for h in hypotheses if h.get("role") == "guard"]
    families = [h["family"] for h in hypotheses]
    keys = [h["key"] for h in hypotheses]

    result.update({
        "signals": [signals[f] for f in families if f in signals],
        "hypotheses": hypotheses,
        "actions": actions,
        "guards": guards,
        "plans": plans,
        "families": families,
        "keys": keys,
        "hypothesis_keys": keys,
        "related_traversal_plan": plans.get("related_traversal"),
        "entry_mapping_plan": plans.get("entry_mapping"),
        "template_plan": plans.get("template_render"),
        "source_oracle_plan": plans.get("source_oracle"),
        "auth_plan": plans.get("auth_onboarding"),
        "placeholder_guard_plan": plans.get("placeholder_guard"),
        "detected": True,
    })
    return result


# =========================================================================== #
# Prompt 渲染
# =========================================================================== #
def _is_guard(h: Mapping[str, Any]) -> bool:
    return str(h.get("role") or "").lower() in ("guard", "discipline") or str(
        h.get("key") or "") == "placeholder_guard"


def _normalise_hypotheses(items: Any) -> list[dict[str, Any]]:
    """把分析结果 / hypotheses 列表 / 字符串列表统一成可渲染的 dict 列表。"""
    if items is None:
        return []
    if isinstance(items, Mapping):
        if "hypotheses" in items and isinstance(items.get("hypotheses"), (list, tuple)):
            items = items.get("hypotheses")
        elif any(k in items for k in ("hypothesis", "claim", "summary", "text", "title")):
            items = [items]
        else:
            return []
    if isinstance(items, str):
        items = [items]
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(items or ()):
        if isinstance(item, Mapping):
            h = dict(item)
            if not h.get("id"):
                h["id"] = f"BH{idx + 1}"
            if not h.get("summary"):
                h["summary"] = h.get("hypothesis") or h.get("claim") or h.get("text") or h.get("title") or ""
            if not h.get("hypothesis"):
                h["hypothesis"] = h["summary"]
            if not h.get("title"):
                h["title"] = h.get("summary") or h.get("hypothesis") or ""
            if h.get("priority") is None:
                h["priority"] = 50
            if not h.get("criterion"):
                h["criterion"] = ""
            if not isinstance(h.get("actions"), list):
                h["actions"] = []
            out.append(h)
        elif isinstance(item, str) and item.strip():
            text = " ".join(item.split())
            out.append({
                "id": f"BH{idx + 1}",
                "title": text,
                "summary": text,
                "hypothesis": text,
                "criterion": "",
                "priority": 50,
                "tactic": "",
                "actions": [],
                "role": "attack",
            })
    return out


def _tactic_label(h: Mapping[str, Any]) -> str:
    tactic = str(h.get("tactic") or "").strip()
    if tactic in _TACTIC_LABELS:
        return _TACTIC_LABELS[tactic]
    return tactic or "假设"


def _short_action_cue(action: Any) -> str:
    if isinstance(action, Mapping):
        return _oneline(action.get("short") or action.get("summary") or action.get("action") or "")
    return _oneline(action)


def render_context(
    brief: Any = None,
    limit: int = DEFAULT_RENDER_LIMIT,
    *,
    hypotheses: Any = None,
    max_chars: int | None = None,
    limit_chars: int | None = None,
) -> str:
    """把题面/假设渲染成有界的 Hint Following 提示块（给 planner / worker 用）。

    接受：

    * 题面字符串（内部调用 :func:`analyze_brief`）；
    * :func:`analyze_brief` 的结果 dict；
    * hypotheses 列表（例如 ``analyze_brief(...)["hypotheses"]``）；
    * ``{"title": ..., "goal": ...}`` 的 task dict；
    * 也可以同时传 ``brief=...`` 与 ``hypotheses=...``（用 brief 的线索/计划 + 给定假设）。

    ``limit``（或 ``max_chars``）是**最大字符数**；返回串保证 ``len <= limit``。
    空题面/无命中且无假设时返回 ``""``（不输出空话）。
    """
    if max_chars is not None:
        limit = max_chars
    if limit_chars is not None:
        limit = limit_chars
    if limit is None:
        limit = DEFAULT_RENDER_LIMIT
    try:
        limit_i = int(limit)
    except (TypeError, ValueError):
        limit_i = DEFAULT_RENDER_LIMIT
    if limit_i <= 0:
        return ""
    limit_i = min(limit_i, MAX_RENDER_CHARS)

    data: Any = None
    raw_brief = ""
    hyps: list[dict[str, Any]] | None = None

    try:
        if hypotheses is not None:
            hyps = _normalise_hypotheses(hypotheses)
            if isinstance(brief, Mapping) and (
                "hypotheses" in brief or "signals" in brief
            ):
                data = brief
                raw_brief = str(brief.get("brief") or "")
            elif isinstance(brief, str):
                raw_brief = brief
                data = analyze_brief(brief)
            elif isinstance(brief, Mapping):
                data = analyze_brief(brief)
                raw_brief = str(data.get("brief") or "")
            elif brief is not None:
                raw_brief = _brief_text(brief)
                data = analyze_brief(raw_brief)
        elif isinstance(brief, str):
            raw_brief = brief
            data = analyze_brief(brief)
        elif isinstance(brief, Mapping):
            if "hypotheses" in brief or "signals" in brief:
                data = brief
                raw_brief = str(brief.get("brief") or "")
            elif any(k in brief for k in ("hypothesis", "claim", "summary", "text")):
                hyps = _normalise_hypotheses([brief])
                data = {"hypotheses": hyps, "brief": ""}
            else:
                data = analyze_brief(brief)
                raw_brief = str(data.get("brief") or "")
        elif isinstance(brief, (list, tuple)):
            hyps = _normalise_hypotheses(brief)
            data = {"hypotheses": hyps, "brief": ""}
        elif brief is None:
            return ""
        else:
            raw_brief = _brief_text(brief)
            data = analyze_brief(raw_brief)
    except Exception:
        data = None

    if not isinstance(data, Mapping):
        data = {}
    if hyps is None:
        hyps = _normalise_hypotheses(data.get("hypotheses"))
    signals = data.get("signals") if isinstance(data.get("signals"), list) else []
    plans = data.get("plans") if isinstance(data.get("plans"), Mapping) else {}

    guards = [h for h in hyps if _is_guard(h)]
    attack_hyps = [h for h in hyps if not _is_guard(h)]
    if not guards:
        guards = _normalise_hypotheses(data.get("guards"))
        guards = [g for g in guards if _is_guard(g)]
    if not attack_hyps and not guards and not signals:
        return ""

    lines: list[str] = []
    if signals:
        lines.append("## 题面线索 → 攻击假设（Hint Following；解析自题面，非事实）")
        labels = "；".join(str(s.get("label") or s.get("key") or "").strip()
                           for s in signals if isinstance(s, Mapping))
        if labels:
            lines.append(f"- 命中线索：{labels}")
    else:
        lines.append("## 题面线索 → 攻击假设（Hint Following；非事实）")

    for h in attack_hyps[:8]:
        hid = str(h.get("id") or "BH?")
        prio = h.get("priority")
        try:
            p_txt = f"P{int(prio)}"
        except (TypeError, ValueError):
            p_txt = "P?"
        title = _oneline(h.get("title") or h.get("key") or "")
        lines.append(f"- {hid} [{p_txt}][{_tactic_label(h)}] {title}".rstrip())
        summary = _oneline(h.get("summary") or h.get("hypothesis") or h.get("text") or "")
        if summary:
            lines.append(f"  假设：{summary}")
        criterion = _oneline(h.get("criterion") or "")
        if criterion:
            lines.append(f"  判据：{criterion}")
        cues = [_short_action_cue(a) for a in (h.get("actions") or [])[:2]]
        cues = [c for c in cues if c]
        if cues:
            lines.append("  先做：" + "；".join(cues))

    # 强制跟随计划：按假设顺序给最关键 plan 的短步骤（越靠前给越多步）。
    rendered_plans: set[str] = set()
    plan_count = 0
    for h in attack_hyps:
        if plan_count >= 4:
            break
        pk = str(h.get("plan_key") or h.get("family") or h.get("key") or "")
        plan = plans.get(pk) or plans.get(str(h.get("family") or "")) or plans.get(str(h.get("key") or ""))
        if not isinstance(plan, Mapping):
            continue
        steps = [s for s in (plan.get("steps") or []) if isinstance(s, Mapping)]
        if not steps or pk in rendered_plans:
            continue
        rendered_plans.add(pk)
        plan_count += 1
        n_cues = 6 if plan_count == 1 else (5 if plan_count == 2 else 3)
        lines.append(f"### 强制跟随 · {_oneline(plan.get('title') or pk)}")
        for step in steps[:n_cues]:
            sid = str(step.get("id") or "").strip()
            cue = _oneline(step.get("short") or step.get("action") or "")
            if cue:
                lines.append(f"- {sid} {cue}".replace("  ", " ").strip())
        stops = plan.get("stop_conditions") or plan.get("stop") or []
        if stops:
            lines.append("  停止：" + "；".join(_oneline(x) for x in list(stops)[:2]))
        anti = plan.get("anti_patterns") or plan.get("not") or []
        if anti and plan_count <= 2:
            lines.append("  不要：" + "；".join(_oneline(x) for x in list(anti)[:2]))

    if guards:
        lines.append("### 题面诱导 / 占位纪律（高于新猜想）")
        lines.append("- 规则：假 flag / 占位 / 假接口一律只标记、不提交、不 report_finding、不作为新假设锚点；"
                     "提交前先跑 detect_placeholder_flag。")
        for g in guards[:2]:
            gs = _oneline(g.get("summary") or g.get("hypothesis") or "")
            if gs:
                lines.append(f"- {gs}")
            cues = [_short_action_cue(a) for a in (g.get("actions") or [])[:3]]
            cues = [c for c in cues if c]
            if cues:
                lines.append("  执行：" + "；".join(cues))

    return _clip("\n".join(lines), limit_i)
