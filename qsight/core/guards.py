"""零信息量动作的画像（docs/122 P1-5）。

`core/hints.py` 已经承载了独白短路、变体熔断、通道健康度；这里的两个守卫**不拦可用性**，
只是把"这个动作换不回新信息"这条客观事实摆到模型面前，让它自己换个维度。

- `discovery_note`：多个端点各自被 4xx 熔断 → 路径是猜的，先取真实端点清单；
- `blind_loop_note`：bash 里的 `seq`/`{a..b}` 数字枚举 → id 是随机串时命中率极低。

两者**都与题型无关**：任何目标上"猜路径/猜 id"都是同一个信息学问题。
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import time
from typing import Any

from qsight.core.conclusions import is_tls_layer_error as _is_tls_layer_error

#: 被 4xx 熔断的**不同端点**累计到几个，就说明在盲猜路径
ENUM_NUDGE_AFTER = 3

#: 数字区间：`seq 1 1000` / `seq -w 1 200` / `{1..500}`
_RANGE = re.compile(r"seq\s+(?:-[fw]+\s+)?(\d+)\s+(\d+)|{\s*(\d+)\.\.(\d+)\s*}", re.I)
#: 跨度超过这个数才算"枚举"。`seq 1 3` 只是生成几行，不提醒（否则全是噪音）。
ENUM_SPAN_MIN = 50


def discovery_note(ctx: Any, book: dict) -> str | None:
    """`book` 是 hints 的变体台账（`_variants(ctx)`），由调用方传进来避免循环导入。"""
    fused = [k for k, v in (book or {}).items()
             if float((v or {}).get("until") or 0) > time.time()]
    if len(fused) < ENUM_NUDGE_AFTER:
        return None
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        if memo.get("_enum_nudged"):          # 一个任务只提醒一次
            return None
        memo["_enum_nudged"] = True
    return (f"[提示] 已有 {len(fused)} 个不同端点各自被 4xx 熔断 —— 这些路径是**猜**出来的，"
            "不是从目标拿到的。\n"
            "先 `discover_endpoints(url=<入口页>)`（会顺带读同源 JS）或 `harvest_frontend`，"
            "把真实路径清单拿到再决定测什么；也可以回头看已抓到的响应/流量里出现过的路径。\n"
            "盲猜路径是实测里最烧步数的模式：各题 4xx 占 82%–97%，其中绝大多数毫无产出。")


def is_numeric_sweep(cmd: str) -> bool:
    """命令里是否有**大跨度**的数字区间（枚举画像的判据）。

    用跨度而不是关键字：`seq 1 3` 只是生成三行，`seq 1 1000` 才是猜 id。
    """
    for m in _RANGE.finditer(cmd or ""):
        a, b = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        try:
            if abs(int(b) - int(a)) >= ENUM_SPAN_MIN:
                return True
        except (TypeError, ValueError):
            continue
    return False


# --------------------------------------------------------------------- #
# "这个接口要文件"的强制改道（docs/126）
# --------------------------------------------------------------------- #
#: 响应体里出现这些词，说明服务端在说"给我文件"，而不是"路径不对"
_UPLOAD_HINTS = ("upload", "multipart", "form-data", "no file", "请上传", "上传源文件",
                 "缺少文件", "未找到文件", "文件不能为空", "boundary", "filename",
                 "did not find cr", "missing file")
#: 只有这几种状态码才值得改道（404/500 是别的问题）
_UPLOAD_CODES = (400, 413, 415, 422)


def upload_redirect(tool: str, args: dict, text: str) -> str | None:
    """接口反复 400/415 且提到文件 → 明确告诉模型改用 `upload_file`。

    为什么要在这一层做：模型对"400"的默认反应是"改参数/改路径"，
    而这两个题的服务端每次都明说"要文件"，它却继续发 JSON 或手搓 multipart
    （`QSightBoundary1234` 这种自己编的边界名，服务端直接解析失败）。
    只加前缀、不阻断 —— 工具照常返回，模型看到的是一句可执行的新指令。
    """
    if tool not in {"http_request", "probe_many", "http_scan"}:
        return None
    body = str(text or "")
    low = body.lower()
    if not any(h in low for h in _UPLOAD_HINTS):
        return None
    import re as _re

    m = _re.search(r"\b(4\d{2})\b", body)
    code = int(m.group(1)) if m else 0
    if code and code not in _UPLOAD_CODES:
        return None
    url = str((args or {}).get("url") or "")
    if not url:
        return None
    return ("[改道] 服务端说的是**要文件**（响应里出现 file/upload/boundary 之类的词），"
            "不是路径或参数不对。用 `upload_file(url=…, file='工作区里的文件', field='file', "
            "form={其它必填项})` —— 它会发真正的 multipart（带 filename 与 content-type），"
            "并在 400/415 时自动换字段名重试。\n"
            "别用 `http_request` 手拼 multipart：边界串写错一个字节，服务端就报 "
            "`Did not find CR at end of boundary`。\n")


# --------------------------------------------------------------------- #
# 版本号占位符猜测熔断（docs/129 P1-4）
# --------------------------------------------------------------------- #
#: `/v1.0/`、`/v2/` 这类占位符：连续 404 就是纯猜，不该烧预算
_VERSION_PLACEHOLDER = re.compile(r"/(v\d+(?:\.\d+)?)(?=/|$)", re.I)
VERSION_GUESS_AFTER = 2


# --------------------------------------------------------------------- #
# 内容形态校验（docs/130 P0-1）：`/api/*` 返回 HTML = 前端兜底页，不是数据
# --------------------------------------------------------------------- #
_HTML_SIGNS = ("<!doctype html", "<html", "<head", "<title", "<div", "<script")
#: 期望 JSON 的路径前缀
_API_HINTS = ("/api/", "/v1/", "/v2/", "/graphql", "/rest/")


def looks_html(text: str) -> bool:
    low = str(text or "")[:400].lower()
    return any(s in low for s in _HTML_SIGNS)


def spa_fallback_note(tool: str, method: str, url: str, text: str) -> str:
    """要的是数据、拿到的是网页 → 明确说"这是前端兜底页"。

    实测 21 题把 `/api/admin`、`/api/users` 的 **200 + HTML** 当成"admin 可访问"，
    其实那是 Vue 单页应用的 fallback 路由，真实接口要从 JS 里找。
    """
    if tool not in {"http_request", "probe_many", "http_scan"}:
        return ""
    u = str(url or "")
    if not any(h in u for h in _API_HINTS):
        return ""
    if not looks_html(text):
        return ""
    return ("\n\n[不是数据] 这个 `/api` 路径返回的是 **HTML 页面**（前端 SPA 的兜底路由），"
            "不是接口数据 —— 200 只说明「路由没匹配到、回退到首页」，**不代表接口存在**。\n"
            "要拿真实接口：用 `harvest_frontend` / `discover_endpoints` 从页面与同源 JS 里"
            "提取路径和参数，再逐个单点验证。\n")


def version_guess_block(ctx: Any, method: str, url: str) -> str | None:
    """同一应用下对 `/vN` 占位符反复 404 → 拦一次，提示换"真实清单"。

    实测 28 题：`/api/v2/export` 404×16、`/api/v1.0/download` 404×15、
    `/api/v1.0/login` 404×6 —— 版本号是最没有信息量的猜测维度。
    """
    m = _VERSION_PLACEHOLDER.search(str(url or ""))
    if not m:
        return None
    key = f"ver {method}".strip()
    book = getattr(ctx, "task_memo", None)
    if not isinstance(book, dict):
        return None
    ent = book.setdefault("version_guess", {})
    n = int(ent.get(key) or 0)
    if n < VERSION_GUESS_AFTER:
        return None
    if float(ent.get(key + "|until") or 0) > time.time():
        return None
    ent[key + "|until"] = time.time() + 600
    ent[key] = 0
    return ("[熔断] 版本号（/v1.0、/v2 …）已经被当成占位符猜过多次，全是 404。\n"
            "版本号是最低信息量的维度：先用 `discover_endpoints` 从页面/JS 拿**真实**路径，"
            "或者直接测已知有效的那个端点（换参数名/类型/操作符），别继续换版本号。")


def note_version_result(ctx: Any, method: str, url: str, text: str) -> None:
    """记账：带版本号的请求 404 累加；成功则清零。"""
    if not _VERSION_PLACEHOLDER.search(str(url or "")):
        return
    book = getattr(ctx, "task_memo", None)
    if not isinstance(book, dict):
        return
    ent = book.setdefault("version_guess", {})
    key = f"ver {method}".strip()
    low = str(text or "")
    if re.search(r"\b404\b", low) or "Not Found" in low:
        ent[key] = int(ent.get(key) or 0) + 1
    else:
        ent[key] = 0


# --------------------------------------------------------------------- #
# flag 前置检测（docs/133 C）
# --------------------------------------------------------------------- #
_FLAG_RE = re.compile(r"flag\{[^}\s]{4,200}\}", re.I)


def flag_seen(text: str) -> list[str]:
    """从工具输出里直接找 flag 形态（不依赖模型主动登记）。"""
    out: list[str] = []
    for m in _FLAG_RE.finditer(str(text or "")):
        v = m.group(0)
        if v.lower() not in {x.lower() for x in out}:
            out.append(v)
    return out[:3]


def blind_loop_note(ctx: Any, cmd: str) -> str | None:
    """bash 里的数字区间枚举。http_request 侧已有 blind_enumeration，换 bash 循环也要看见。"""
    if not is_numeric_sweep(cmd):
        return None
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        if memo.get("_loop_nudged"):
            return None
        memo["_loop_nudged"] = True
    return ("[提示] 这是**数字区间枚举**（seq / {a..b} 循环）。"
            "目标 id 通常是随机串或 UUID，按顺序猜命中率极低。\n"
            "更高信息量的做法：从页面/JS 取真实 id（`discover_endpoints`、`harvest_frontend`）、"
            "从已抓到的响应/流量里找出现过的 id，或先确认端点本身存不存在"
            "（404 与 401/403 的差别说明问题在路径还是在权限）。\n"
            "要继续枚举也可以 —— 但先把「猜」换成「读」，通常步数少得多。")


# --------------------------------------------------------------------- #
# 同一条命令重复执行（docs/126）：bctf2026-04 把同一条 python 命令跑了 89 次，
# 每次都 exit=0 且**输出全空** —— HTTP 端点有变体熔断，bash 却没有任何等价物，
# 于是"零信息量"的动作可以无限重复。
# --------------------------------------------------------------------- #
#: 同命令 + 同输出的第几次开始拦（第 3 次就是纯浪费了）
REPEAT_AFTER = 3
#: 拦下后的冷却（秒）：期间换了做法自然不会再撞；真想重跑，等冷却或改命令
REPEAT_TTL = 600
#: 记账表的最大条数（任务级，防撑爆 memo）
REPEAT_BOOK_MAX = 200


def _norm_cmd(cmd: str) -> str:
    """命令归一：折叠空白、去掉末尾分号。`cd x && ...` 原样保留（路径本身就是信息）。"""
    c = re.sub(r"\s+", " ", str(cmd or "")).strip().rstrip(";").strip()
    return c[:300]


def _fingerprint(text: str) -> str:
    """输出指纹：抹掉耗时/时间戳这类每次都变的东西，再取哈希。

    必须抹 —— 工具输出带 `[exit=0 216ms]`，216 每次都不同，
    否则"相同输出"永远判不出来（第一版差点这么错）。
    """
    t = str(text or "")
    t = re.sub(r"\[\s*exit=[^\]]*\]", "[exit]", t)
    t = re.sub(r"\b\d+(?:\.\d+)?\s*(?:ms|s)\b", "<t>", t)
    t = re.sub(r"\b\d{2}:\d{2}:\d{2}\b", "<ts>", t)
    t = re.sub(r"\s+", " ", t).strip()
    return hashlib.sha1(t.encode("utf-8", "replace")).hexdigest()[:12] if t else "EMPTY"


def _repeat_book(ctx: Any) -> dict:
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("repeats", {})
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("_repeats", {})
    return {}


def bash_repeat_block(ctx: Any, cmd: str) -> str | None:
    """执行**前**：这条命令（+ 同输出）是不是已经重复到没有信息量了。"""
    key = _norm_cmd(cmd)
    if not key:
        return None
    ent = _repeat_book(ctx).get(key) or {}
    if float(ent.get("until") or 0) <= time.time():
        return None
    n = int(ent.get("n") or 0)
    return (f"[熔断] 这条命令已经执行 {n + REPEAT_AFTER} 次，**输出完全相同** —— "
            "重复它不会再产生任何新信息。\n"
            "先回答一个具体问题再动手：脚本真的在打印吗（有没有 print/输出重定向）？"
            "路径对吗（`ls -la` 看文件在不在）？依赖导入成功了吗（先单独跑 import 看报错）？\n"
            "或者换手段：本地文件能读就别解析、有专用工具（`apk_inspect`/`grep_file`）就用它。"
            f"\n冷却约 {REPEAT_TTL // 60} 分钟；换一种做法或改命令不受影响。")


def bash_repeat_note(ctx: Any, cmd: str, text: str) -> None:
    """执行**后**记账：同命令 + 同输出计数，到阈值就进冷却。"""
    key = _norm_cmd(cmd)
    if not key:
        return
    fp = _fingerprint(text)
    book = _repeat_book(ctx)
    ent = book.get(key) or {"n": 0, "fp": "", "until": 0.0}
    if fp == ent.get("fp"):
        ent["n"] = int(ent.get("n") or 0) + 1
    else:                                   # 输出变了 = 有新信息，重新计数
        ent["n"] = 1
        ent["fp"] = fp
    if int(ent["n"]) >= REPEAT_AFTER:
        ent["until"] = time.time() + REPEAT_TTL
        ent["n"] = 0                        # 冷却期过后允许重来
    book[key] = ent
    if len(book) > REPEAT_BOOK_MAX:
        for k in list(book)[: REPEAT_BOOK_MAX // 2]:
            book.pop(k, None)


# --------------------------------------------------------------------- #
# "成功但什么都没说"（docs/126 第 ① 项）
# --------------------------------------------------------------------- #
#: 同一个任务里最多提醒几次（再多就是噪音，模型已经烦了）
_EMPTY_NUDGE_MAX = 3
#: 空输出判据：`<untrusted_data …>` 包内只有空白
_WRAPPER = re.compile(r"<untrusted_data[^>]*>(.*?)</untrusted_data>", re.S | re.I)
_EXIT_OK = re.compile(r"\[\s*exit=0\b", re.I)


def looks_empty_ok(text: str) -> bool:
    """命令成功退出（exit=0）但**没有任何输出**。"""
    t = str(text or "")
    if not _EXIT_OK.search(t):
        return False
    body = _WRAPPER.search(t)
    if body:
        return not body.group(1).strip()
    # 没有 wrapper 时把整个 `[exit=0 12ms]` 头去掉再判（只去 `[exit=0` 会剩 `12ms]`）
    return not re.sub(r"\[\s*exit=[^\]]*\]", "", t).strip()


def empty_output_note(ctx: Any, cmd: str, text: str) -> str:
    """成功但空输出 → 提醒它先查"脚本到底在打印什么"，而不是原样重跑。

    实测 bctf2026-04 把同一条解析命令跑了 89 次，每次 `exit=0` 且 stdout 为空；
    仅靠"重复熔断"只能拦住第 4 次之后的，真正的缺口是**没人告诉它这次什么都没得到**。
    """
    if not looks_empty_ok(text):
        return ""
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        n = int(memo.get("_empty_nudged") or 0)
        if n >= _EMPTY_NUDGE_MAX:
            return ""
        memo["_empty_nudged"] = n + 1
    return ("\n\n[空输出] 这条命令**成功退出但没有任何输出**。别重跑，先确认它在说什么：\n"
            "1) 脚本里有 print/日志吗（分段 print 出中间变量）；\n"
            "2) 分支进得去吗（打印 len(数据)/循环次数）；\n"
            "3) 输出是不是被重定向进文件了（`> x.txt` 后面用 `cat` 看）；\n"
            "4) 依赖导入成功吗（单独 `python -c 'import 模块'` 看报错）。\n"
            "空输出本身是信息：它说明当前这条路径没有产生任何可读结果。")


# --------------------------------------------------------------------------- #
# 拦截 ≠ 不存在（docs/135 ③）
# --------------------------------------------------------------------------- #
#: "被拦"的印记：WAF / 网关 / 请求过滤，而不是"这个端点不存在"
_INTERCEPT_MARKS = ("charblock", "waf", "blocked", "forbidden", "not acceptable",
                    "security policy", "request rejected", "access denied",
                    "sql injection", "not allowed", "405 method not allowed",
                    "invalid method", "unsupported media")
#: 被拦时该换的维度（与题型无关的通用手法清单）
_INTERCEPT_NEXT = (
    "换**参数位**（同一个值放到别的参数/JSON body/header 里，别只试 query）",
    "换**编码层**（`%27`→`%2527`、`\\'`→`%bf%27`；`/**/`、大小写、`+`/`%09` 混用）",
    "换**方法/内容类型**（POST form、JSON、multipart、PUT，同一端点）",
    "换**入口**（网关绕过的其它写法：路径归一化、双写、`;`、`..;/`、反斜杠）",
    "换**身份**（带上已到手的会话/低权账号，看拦截是否只在匿名态）",
)


def intercept_note(tool: str, method: str, url: str, text: str) -> str | None:
    """403/405/406/WAF 印记 → 明确告它不是"不存在/没漏洞"，并给出换维度的路。

    实测 28 题：`/api/search?q=` 上试了 138 种注入载荷，133 次被 WAF `charblock`
    挡回 403；它把 403 读成"参数化查询、无注入"（写成 info 级发现关掉这条路），
    剩下 3 小时在找"vault 入口"。**拦截只说明这个载荷被拦，不说明参数不能注入。**
    """
    if tool not in {"http_request", "probe_many", "http_scan", "probe_variants", "bash"}:
        return None
    t = str(text or "")
    low = t.lower()
    code = 0
    m = re.search(r"(?:->\s*|HTTP/[\d.]+\s+|status[=:]\s*)(\d{3})", t)
    if m:
        code = int(m.group(1))
    hit = any(k in low for k in _INTERCEPT_MARKS)
    if not hit and code not in (403, 405, 406, 409, 418, 429):
        return None
    if code == 404 or "not found" in low:
        return None                                  # 真不存在，别混淆
    if 200 <= code < 300:
        return None                                  # 成功响应里出现这些词只是文本
    lines = "\n".join(f"   {i}) {s}" for i, s in enumerate(_INTERCEPT_NEXT, 1))
    return (f"\n\n[被拦 ≠ 不存在] `{str(method).upper()} {str(url)[:100]}` 返回 "
            f"{code or '拦截响应'}（{t[:60].strip()}…）。\n"
            "这是**过滤/网关拒绝**，不是「这个端点没有漏洞」，也不是「参数不能注入」。\n"
            f"换维度再打一次，不要把它写成结论：\n{lines}\n"
            "只有当**至少三种不同维度**都被同样的方式挡回，才可以把它记成"
            "「已用 N 种维度验证，均被拦截」——事实里要带上挡回的原文。")


# --------------------------------------------------------------------------- #
# 否定结论的门槛（docs/137 P0-2）
# --------------------------------------------------------------------------- #
#: "把方向判死"的措辞（worker 写事实/发现时最容易出现的那几句）
_NEGATION = re.compile(
    r"(不存在|无注入|不可利用|无解|无法达成|彻底关闭|彻底排除|已穷尽|已探透|纯静态|"
    r"没有\s*入口|无法(读取|利用|绕过|提权)|not\s+vulnerable|no\s+injection)", re.I)
#: "维度"印记：一次结论必须在**三个不同类别**上都有证据（不限于 Web）
_DIMS = (
    ("编码", re.compile(r"%25|%2f|%2527|%bf|\\'|双重|double|unicode|base64|hex|rot13", re.I)),
    ("方法", re.compile(r"\b(POST|PUT|PATCH|DELETE|HEAD|OPTIONS|AUTH|LOGIN|EXEC)\b|multipart|json|smb|ldap|rpc", re.I)),
    ("参数位", re.compile(r"(参数|param|body|header|cookie|query|json\b|字段|argument)", re.I)),
    ("身份", re.compile(r"(会话|session|token|jwt|cookie|admin|越权|身份|凭据|credential)", re.I)),
    ("入口", re.compile(r"(路径|path|\.git|备份|backup|源码|source|网关|gateway|代理|proxy|路由|vhost)", re.I)),
    ("协议", re.compile(r"(tcp|udp|port|端口|协议|postgres|mysql|redis|smb|ldap|smb|winrm|ws|graphql|snmp)", re.I)),
    ("版本/配置", re.compile(r"(版本|version|CVE|配置|config|补丁|patch|策略|policy|acl|权限位)", re.I)),
)


def negation_dims(text: str) -> list[str]:
    """这段证据里出现了哪几个"维度"（去重后的名字）。"""
    t = str(text or "")
    return [name for name, pat in _DIMS if pat.search(t)]


def negation_note(summary: str, evidence: str, *, escaped: bool = False) -> str:
    """写"这条路不存在/不可利用"类结论时的门槛（返回空串 = 通过）。

    通用性约束（docs/139）：
    * 维度不限于 Web（编码/方法/参数位/身份/入口/协议/版本配置），内网、AD、数据库
      的结论同样能凑齐三维；凑不齐就说明"还没探够"。
    * 不是禁止下结论：只要把结论显式标成「待证伪 / inferred」就直接放行 —— 实战里
      分析师的判断要能落字，但**不能被当成已封死的方向**。
    """
    if escaped or str(summary or "").strip().startswith(("待证伪", "[待证伪]")):
        return ""
    if "待证伪" in str(evidence or "") or "inferred" in str(evidence or "").lower():
        return ""
    if not _NEGATION.search(str(summary or "")):
        return ""
    dims = negation_dims(f"{summary} {evidence}")
    if len(dims) >= 3:
        return ""
    need = [n for n, _ in _DIMS if n not in dims][:3]
    return ("[结论缺维度] 这条结论属于「把方向判死」，但证据只覆盖 "
            f"{len(dims)} 个维度（{('、'.join(dims) or '无')}）。\n"
            "两条路选一条：①再补到 **3 个不同维度**（建议：" + "、".join(need) + "）；"
            "②把这条写成「待证伪」的 inferred 结论（summary 以「待证伪」开头即可），"
            "交给规划者复核 —— 不要把它当成已封死的方向。")


# --------------------------------------------------------------------------- #
# 模板占位符（docs/137 P1-2）
# --------------------------------------------------------------------------- #
_PLACEHOLDER = re.compile(r"(__[A-Z][A-Z0-9_]{2,}__|\{\{[a-zA-Z_]{2,}\}\}|<PAYLOAD>|<INJECT>)")


def placeholder_gate(args: dict, *, allow: bool = False) -> str | None:
    """请求参数里还留着模板占位符 → 直接拒绝（实测 40 条 `__PAYLOAD__` 原样发出）。

    通用性：真实项目里也可能是"故意发一条字面量去做模板注入测试"，所以留 `allow=True`
    的显式出口（工具参数 `allow_placeholders=True`）。
    """
    if allow:
        return None
    blob = repr(args or {})
    m = _PLACEHOLDER.search(blob)
    if not m:
        return None
    return (f"[占位符未渲染] 参数里还有 `{m.group(1)}` 这种模板占位符，发出去只会拿到 400/409。\n"
            "先把它替换成真实值（怎么算出来的写进 fact），再发请求；"
            "如果就是要测模板注入，把 allow_placeholders=true 显式打开。")


# --------------------------------------------------------------------------- #
# 单端点隧道（docs/137 P1-1）
# --------------------------------------------------------------------------- #
#: 同一个 (method, path) 打到多少次就开始强制换维度
TUNNEL_AFTER = 25


def _tunnel_book(ctx: Any) -> dict:
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("task_memo", {}).setdefault("tunnel", {})
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("tunnel", {})
    return {}


def tunnel_note(ctx: Any, key: str) -> str | None:
    """同一个端点被打太多次 → 给"换维度"的硬提示（第 N 次才提示，不重复刷）。"""
    if not key:
        return None
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return None
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n != TUNNEL_AFTER and n != TUNNEL_AFTER * 2:
        return None
    return (f"[端点打穿了] `{key[:90]}` 这是第 {n} 次请求，信息增量已经很低。\n"
            "换维度，别再打同一个位置：①同端点换**方法/内容类型**（POST/JSON/multipart）；"
            "②换**参数位**（同名值放 body/header/路径段）；③换**入口**（网关绕过/编码/兄弟路径）；"
            "④用已抓到的东西（源码、JS、备份、错误栈）找下一个入口。")


# --------------------------------------------------------------------------- #
# 大输出回读（docs/137 T1）
# --------------------------------------------------------------------------- #
def spill_hint(text: str, traffic_id: int = 0) -> str:
    """输出被截断/落盘时，直接给出"回读"的可复制调用（实测回读工具全轮 0 次）。"""
    t = str(text or "")
    if "已落盘" not in t and "全文 " not in t:
        return ""
    tail = (f"\n   traffic_get(#{traffic_id})" if traffic_id
            else "\n   traffic_search(q=\"<响应里的关键串>\")")
    return ("\n\n[输出被截断] 原文已落盘，别重发请求 —— 直接读回来："
            f"{tail}\n   fetch_output(<上面提示里的文件名>)")


_FORGE = re.compile(r"(python[0-9.]*\s+\S+\.py)|(>\s*\S+\.(?:py|js|sh|pl)\b)|(tee\s+\S+\.(?:py|js|sh))|(python[0-9.]*\s+-c)", re.I)


def script_forge_gate(ctx: Any, cmd: str, *, after: int = 3) -> str | None:
    """"造轮子"熔断（docs/152 / docs/168）：拦完必须**给出能直接跑的命令**。

    实测 f2-04：造轮子熔断 79 次，模型仍在写"读 .rodata 输出到文件再 read_file"的脚本
    —— 因为旧提示只说"先试现成工具"，没给它一条可粘贴的命令。这里按文件类型内联命令，
    第 N 次给建议，第 N+1 次起改成硬拦（返回错误而不是提示）。
    """
    text = str(cmd or "")
    if not _FORGE.search(text):
        return None
    # docs/326：工具层已经证实 http_request 对该 host 超时 → 原始 HTTP fallback
    # （Python socket / http.client 等）是正当的换传输层，不是"手搓脚本"。
    if _fallback_evidenced(ctx, "bash", {"command": text}):
        return None
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return None
    key = f"forge:{int(getattr(ctx, 'intent_id', 0) or 0)}"
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n not in (after, after + 1, after + 2):
        return None

    # 从命令里推断目标文件，给出**可以直接粘贴**的命令
    files = re.findall(r"([\w./\\-]+\.(?:bin|elf|so|dex|apk|zip|tar|gz|jar|class|pyc))", text, re.I)
    f0 = files[0] if files else "<file>"
    ext = (f0.rsplit(".", 1)[-1] if "." in f0 else "").lower()
    preset = {
        "bin": f"`strings -a {f0} | grep -iE 'flag|pass|cmd|backdoor|secret'`\n"
               f"  `objdump -d {f0} | grep -A3 -E 'strcmp|strncmp'`",
        "elf": f"`strings -a {f0} | grep -iE 'flag|pass|cmd|backdoor'`\n"
               f"  `objdump -d {f0} | grep -A3 strcmp`",
        "so": f"`strings -a {f0} | head -200`；`objdump -T {f0} | head`",
        "dex": f"`tools/bin/jadx.bat -d out {f0}`（自带 JRE），或 `apk_inspect {f0}`",
        "apk": f"`apk_inspect {f0}` → 不够再 `tools/bin/jadx.bat -d out {f0}`",
        "zip": f"`archive_crack {f0}`",
        "jar": f"`unzip -l {f0}`；`bin_inspect {f0}`",
        "pyc": f"`decode_blob {f0}`；`strings -a {f0} | head -50`",
    }.get(ext, "`bin_inspect <file>`（未知二进制先看结构）；`strings -a <file> | head -100`")

    hard = n > after
    head = ("[造轮子·硬拦] " if hard else "[造轮子熔断] ")
    tail = ("\n**本次不再执行**：这条脚本已经拦过 " + str(n) + " 次。先跑上面任意一条命令，"
            "把输出写成事实，再决定要不要自己写解析器。"
            if hard else
            "\n手写解析器只允许在**工具全部失效**之后，且限时 10 分钟。")
    return (head + "这是本意图第 " + str(n) + " 次自己写/改脚本再跑（目标：`" + f0[:60] + "`）。\n"
            "**直接用下面这些，别自己解析**：\n  " + preset
            + "\n  · 编码/混淆产物 → `decode_blob`；前端产物 → `harvest_frontend`" + tail)


_CD = re.compile(r"^\s*cd\s+\S", re.I)


def cd_fail_note(ctx: Any, cmd: str, text: str, *, after: int = 2) -> str:
    """路径/切目录反复失败（docs/152）：实测 03 号最后 6 轮全在 `cd` 失败上耗掉。"""
    if not _CD.search(str(cmd or "")) or "[exit=1" not in str(text or ""):
        return ""
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return ""
    key = f"cd:{int(getattr(ctx, 'intent_id', 0) or 0)}"
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n != after:
        return ""
    return ("\n\n[路径止血] 你已经连续 " + str(n) + " 次切换目录失败。工作目录**已经固定为 cwd**，"
            "直接用相对路径或只写文件名即可（例如 `python x.py`、`ls spill/`），"
            "不要再 `cd` 到绝对路径。把这条写进 fact，继续原来的活。")


_SEMANTIC_HINTS = ("密钥", "key", "token", "端点", "endpoint", "路径", "path", "字段", "field",
                   "校验", "check", "签名", "sign", "协议", "proto", "账号", "credential",
                   "口令", "password", "租户", "tenant", "权限", "role")
_ARTIFACT = re.compile(r"(反汇编|disasm|解码|decompil|strings|解包|提取|dump|hex|字节码)", re.I)


def semantics_note(summary: str, detail: str) -> str:
    """逆向/解包产物必须落成"语义"（docs/152）：03 号 32 条事实全是"解析器修好了"，
    没有一条说"这个常量意味着什么"，于是 0 发现、0 候选。
    """
    blob = f"{summary} {detail}"
    if not _ARTIFACT.search(str(summary or "")):
        return ""
    if any(k in blob.lower() for k in _SEMANTIC_HINTS):
        return ""
    return ("[产物缺语义] 这条事实只说了「我提取/反汇编出什么」，没说「它意味着什么」。\n"
            "补一句结论再写：这是**密钥/凭据/端点/字段名/校验规则/协议格式**中的哪一种？"
            "它对拿目标物有什么用？补不齐就先记 inferred，别当成果。")


def bash_repeat_gate(ctx: Any, cmd: str, *, after: int = 4) -> str | None:
    """同一条 bash 命令第 N 次出现 → 拦住（docs/137 T7：4201 次 bash 里大量重复）。"""
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return None
    key = "bash:" + _norm_cmd(cmd)[:120]
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n != after:
        return None
    return ("[同命令重复] 这条命令已经跑过几次，结果不会变。要么换参数，要么把结论写成事实，"
            "要么换个手段（脚本化/别的入口）。")


# --------------------------------------------------------------------------- #
# 统一前置守卫（docs/137–142 的全部"执行前"判据，hints 只负责接线）
# --------------------------------------------------------------------------- #
_HTTP_TOOLS = frozenset({"http_request", "probe_many", "http_scan", "probe_variants"})


#: 只有"继续打"的工具受步数预算约束；写回/交付/读取/收口一律放行
_ATTACK_TOOLS = frozenset({
    "http_request", "probe_many", "http_scan", "probe_variants", "bash", "upload_file",
    "sqlmap_scan", "jwt_tool", "port_scan", "tcp_probe", "ws_probe", "dns_recon",
    "smb_enum", "ldap_search", "telnet_probe", "browse", "browser", "apk_inspect", "bin_inspect",
    "ssh_exec", "winrm_exec", "ad_enum",
})

# --------------------------------------------------------------------------- #
# 工具层 HTTP 超时 → 停止盲重试，换原始 HTTP 传输层（docs/326）
# --------------------------------------------------------------------------- #
#: 同一个 host 连续多少次工具层超时后，停发 http_request/probe_many 等 HTTP 工具
HTTP_TIMEOUT_AFTER = 2
#: 超时证据的有效期（秒）。到点自动解除，避免一次抖动把 host 永久封掉；
#: 期间任何一次拿到真实 HTTP 响应也会清零。
HTTP_TIMEOUT_TTL = 1800

_HTTP_TIMEOUT_RE = re.compile(
    r"(ReadTimeout|ConnectTimeout|WriteTimeout|PoolTimeout|TimeoutException|"
    r"\bTimeout(?:Error)?\b|timed out|超时)", re.I)
_HTTP_RESPONSE_RE = re.compile(
    r"(?:->\s*HTTP\s+\d{3}\b|\"status\"\s*:\s*\d{3}\b|HTTP/\d(?:\.\d)?\s+\d{3}\b)", re.I)
_HTTP_STATUS_LINE_RE = re.compile(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b")
#: 原始 HTTP 发送的特征：Python socket / http.client / urllib / requests / curl / 原始报文
_RAW_HTTP_RE = re.compile(
    r"(socket|http\.client|HTTPConnection|HTTPSConnection|urllib|requests\.|httpx|aiohttp|"
    r"curl\b|wget\b|https?://|HTTP/1\.[01]|RAW[_ -]?HTTP|raw_http|sendall)", re.I)
#: curl 的"不校验证书"开关（docs/326 扩展）：只在有 TLS 传输层证据的 host 上放行。
_CURL_INSECURE_RE = re.compile(r"(?:^|\s)(?:-[A-Za-z]*k[A-Za-z]*|--insecure)(?=\s|$)", re.I)


def _http_timeouts(ctx: Any) -> dict:
    """``task_memo['http_timeouts']``：host -> {n, why, last}（只记工具层超时）。"""
    book = _tm(ctx).setdefault("http_timeouts", {})
    return book if isinstance(book, dict) else {}


def _host_key(url: str) -> str:
    try:
        from qsight.core.surface import host_of as _ho

        return str(_ho(url) or "")[:120]
    except Exception:                                          # noqa: BLE001
        return str(url or "")[:120]


def _active_http_timeouts(ctx: Any, minimum: int = HTTP_TIMEOUT_AFTER) -> list[str]:
    """当前仍有效的"工具层超时" host 清单。"""
    book = _tm(ctx).get("http_timeouts")
    if not isinstance(book, dict):
        return []
    now = time.time()
    out: list[str] = []
    for host, ent in book.items():
        if not isinstance(ent, dict) or int(ent.get("n") or 0) < minimum:
            continue
        last = float(ent.get("last") or 0)
        if last and now - last > HTTP_TIMEOUT_TTL:
            continue
        out.append(str(host))
    return out


def _tls_evidence_hosts(ctx: Any) -> list[str]:
    """当前仍有效的"工具层 TLS 失败" host 清单（docs/326 扩展）。"""
    book = _tm(ctx).get("http_timeouts")
    if not isinstance(book, dict):
        return []
    return [h for h in _active_http_timeouts(ctx)
            if str((book.get(h) or {}).get("kind") or "") == "tls"]


def _mentions_host(blob: str, host: str) -> bool:
    """文本里是否提到了这个 host（允许省略端口 / 带端口两种写法）。"""
    h = str(host or "").strip().lower()
    b = str(blob or "").lower()
    if not h or not b:
        return False
    name = h.rsplit(":", 1)[0] if h.count(":") == 1 else h
    if not name:
        return False
    return re.search(r"(?<![a-z0-9_.-])" + re.escape(name) + r"(?![a-z0-9_-])", b) is not None


def _fallback_scope_ok(ctx: Any, urls: list[str]) -> bool:
    """fallback 动作里的目标是否仍在当前授权 scope 内（docs/326：egress/scope 不豁免）。"""
    pol = getattr(ctx, "policy", None)
    if pol is None:
        return True
    for url in urls:
        if not url:
            continue
        try:
            pol.check_url(url)
        except Exception:                                      # noqa: BLE001
            return False
    return True


def _fallback_evidenced(ctx: Any, tool: str, args: dict | None = None) -> bool:
    """当前动作是不是**有工具层证据支持的原始 HTTP fallback**（docs/326）。

    只有同时满足才算：① 同一 host 已有 ≥HTTP_TIMEOUT_AFTER 次工具层超时/TLS 失败证据；
    ② 当前动作是 bash 里的原始 HTTP 发送（socket/http.client/curl…）且确实提到该 host，
    或 session_open(kind="tcp") 指向该 host。
    curl -k/--insecure 只在**该 host 有 TLS 传输层证据**时放行（普通超时不行）。
    一个普通的解析/枚举脚本、或针对其它 host 的脚本一律不算，所以熔断/绑定照常生效。
    """
    hosts = _active_http_timeouts(ctx)
    if not hosts:
        return False
    a = args or {}
    if tool == "bash":
        cmd = str(a.get("command") or "")
        if not cmd or not _RAW_HTTP_RE.search(cmd):
            return False
        use_tls_only = bool(re.search(r"\bcurl(?:\.exe)?\b", cmd, re.I)
                             and _CURL_INSECURE_RE.search(cmd))
        pool = _tls_evidence_hosts(ctx) if use_tls_only else hosts
        hit = [h for h in pool if _mentions_host(cmd, h)]
        if not hit:
            return False
        urls = re.findall(r"https?://[^\s'\"<>]+", cmd, re.I)
        return _fallback_scope_ok(ctx, urls + [f"https://{h}/" for h in hit])
    if tool == "session_open":
        if str(a.get("kind") or a.get("protocol") or "http").lower() != "tcp":
            return False
        target = str(a.get("target") or "")
        if not target and a.get("host"):
            target = str(a.get("host")) + (
                (":" + str(a.get("port"))) if a.get("port") else "")
        if not any(_mentions_host(target, h) for h in hosts):
            return False
        return _fallback_scope_ok(ctx, [f"http://{target}/"])
    return False


def note_http_timeout(ctx: Any, url: str, text: str) -> str:
    """记账一次 http_request 结果；工具层超时/TLS 失败返回提示，真实 HTTP 响应则清零。

    只认工具层超时与 TLS 握手失败（docs/326 扩展：UNSAFE_LEGACY_RENEGOTIATION_DISABLED /
    legacy renegotiation / ConnectError TLS）——连接被拒/无法解析/DNS 失败是另一类证据，
    不写进账本，避免"工具层失败"被混成"目标不可达"的结论（docs/326 根因 3）。
    """
    host = _host_key(url)
    if not host:
        return ""
    raw = str(text or "")
    head = raw[:800]
    book = _http_timeouts(ctx)
    if _HTTP_RESPONSE_RE.search(raw[:400]):
        if host in book:
            book.pop(host, None)
        return ""
    is_tls = False
    with contextlib.suppress(Exception):
        is_tls = bool(_is_tls_layer_error(head))
    if not is_tls and not _HTTP_TIMEOUT_RE.search(head):
        return ""
    prev = book.get(host) if isinstance(book.get(host), dict) else {}
    n = int(prev.get("n") or 0) + 1
    why = re.sub(r"\s+", " ", head).strip()[:120]
    kind = "tls" if is_tls else "timeout"
    book[host] = {"n": n, "why": why, "last": time.time(), "kind": kind}
    name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if is_tls:
        if n < HTTP_TIMEOUT_AFTER:
            return ("\n\n[工具层 TLS 失败 ×" + str(n) + "] `http_request` 对 `" + host
                    + "` 的 TLS 握手没有完成（" + why + "）。\n"
                    "这只说明**工具层/传输层的 TLS 协商失败**（如本机 OpenSSL 3 拒绝 "
                    "UNSAFE_LEGACY_RENEGOTIATION_DISABLED / legacy renegotiation），"
                    "**不等于目标不可达**，也不等于端口没有服务或不是 TLS（原始 TCP/其他客户端可能仍正常）。\n"
                    "不要连续用 http_request 盲重试同一个 host；再失败 1 次就会停发 HTTP 工具并允许换原始 HTTP 传输层："
                    "`bash` 里 `curl -k`（仅限已授权范围内的 TLS 传输层问题）或 Python `ssl`/`socket`/`http.client`，"
                    "或 `session_open(kind=\"tcp\", target=\"" + host + "\")`；仍受 scope/egress 校验。")
        return ("\n\n[工具层 TLS 失败 ×" + str(n) + "] `http_request` 对 `" + host + "` 已连续 " + str(n)
                + " 次 TLS 握手失败（" + why + "）—— **停止用 HTTP 工具盲重试**。\n"
                "这是**工具层/传输层 TLS 失败**的证据，**不等于目标不可达**，也不是「没有服务/不是 TLS」的结论。\n"
                "现在换原始 HTTP 传输层（正常 fallback，不会触发造轮子熔断/专用工具优先/步数预算；仍走 scope/egress/授权校验）：\n"
                "  ① `bash`：`curl -k 'https://" + host + "/...'`（-k 只用于已授权范围内的 TLS 传输层问题）；\n"
                "  ② `bash`：Python `ssl`/`socket`/`http.client` 直发原始 HTTP，可带刚拿到的 token；\n"
                "  ③ `session_open(kind=\"tcp\", target=\"" + host + "\")` → `session_send(...)`（明文 HTTP）。\n"
                "拿到任何真实 HTTP 响应后计数清零，才可再用 http_request。")
    if n < HTTP_TIMEOUT_AFTER:
        return ("\n\n[工具层超时 ×" + str(n) + "] `http_request` 对 `" + host + "` 在时限内没拿到响应。"
                "这只说明**工具层/传输层这次超时**，**不等于目标不可达**（原始 TCP/其他客户端可能仍然正常）。\n"
                "不要连续用 http_request 盲重试同一个 host；再超时 1 次就会停发 HTTP 工具并允许换传输层："
                "`session_open(kind=\"tcp\", target=\"" + host + "\")` + `session_send(...)`，"
                "或 `bash` 里的 Python `socket`/`http.client` 原始 HTTP（仍受 scope/egress 约束）。")
    return ("\n\n[工具层超时 ×" + str(n) + "] `http_request` 对 `" + host + "` 已连续 " + str(n)
            + " 次在工具层超时 —— **停止用 HTTP 工具盲重试**（同一 host 后续 http_request/probe_many 等会被停发）。\n"
            "这是**工具层/传输层失败**的证据，不是「目标不可达/没有服务」的结论：同一 host 的原始 TCP/其他客户端往往仍正常。\n"
            "现在换传输层（正常 fallback，不会触发造轮子熔断/专用工具优先/步数预算；仍走 scope/egress/授权校验）：\n"
            "  ① `session_open(kind=\"tcp\", target=\"" + host + "\")` → "
            "`session_send(session_id=N, data=\"GET / HTTP/1.1\\r\\nHost: " + name
            + "\\r\\nConnection: close\\r\\n\\r\\n\")`（认证请求带上 Authorization/Cookie）；\n"
            "  ② `bash`：用 Python `socket` / `http.client` 直发原始 HTTP，可带刚拿到的 token；\n"
            "拿到任何真实 HTTP 响应后计数清零，才可再用 http_request。")


def http_timeout_fallback_gate(ctx: Any, tool: str, url: str) -> str | None:
    """同一 host 已连续工具层超时/TLS 失败 → 停发 HTTP 工具，改走原始 HTTP fallback。"""
    if tool not in _HTTP_TOOLS:
        return None
    host = _host_key(url)
    if not host or host not in _active_http_timeouts(ctx):
        return None
    ent = _http_timeouts(ctx).get(host) or {}
    n = int(ent.get("n") or 0)
    why = str(ent.get("why") or "").replace("\n", " ")[:80]
    name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if str(ent.get("kind") or "") == "tls":
        return ("[工具层 TLS 失败·停止盲重试] `" + tool + "` 对 `" + host + "` 已连续 " + str(n)
                + " 次在工具层 TLS 握手失败" + (("（最近：" + why + "）") if why else "") + "。\n"
                "这是**工具层/传输层 TLS 失败**，**不等于目标不可达**，也不是「没有服务/不是 TLS」的结论 —— "
                "直接 TCP/其他 TLS 客户端往往仍能成功。\n"
                "停止对这个 host 继续发 " + tool + " 等 HTTP 工具；换原始 HTTP 传输层（仍受 scope/egress 校验）：\n"
                "  ① `bash`：`curl -k 'https://" + host + "/...'`（-k 只用于已授权范围内的 TLS 传输层问题）；\n"
                "  ② `bash`：Python `ssl`/`socket`/`http.client` 发原始 HTTP，可带认证头；\n"
                "  ③ `session_open(kind=\"tcp\", target=\"" + host + "\")` → `session_send(...)`（明文 HTTP）。\n"
                "这些是工具层已验证需要换传输层后的正常 fallback，不会被造轮子熔断/专用工具优先/步数预算拦住。\n"
                "真拿到一次 HTTP 响应后计数清零，或冷却 " + str(HTTP_TIMEOUT_TTL // 60) + " 分钟后再试。")
    return ("[工具层超时·停止盲重试] `http_request` 对 `" + host + "` 已连续 " + str(n)
            + " 次在工具层超时" + (("（最近：" + why + "）") if why else "") + "。\n"
            "这是**工具层/传输层失败**，不是「目标不可达/没有服务」的结论 —— 直接 TCP/Python 客户端往往仍能成功。\n"
            "停止对这个 host 继续发 " + tool + " 等 HTTP 工具；换原始 HTTP 传输层（仍受 scope/egress 校验）：\n"
            "  ① `session_open(kind=\"tcp\", target=\"" + host + "\")` → "
            "`session_send(session_id=N, data=\"GET / HTTP/1.1\\r\\nHost: " + name
            + "\\r\\nConnection: close\\r\\n\\r\\n\")`（认证请求带上 Authorization/Cookie）；\n"
            "  ② `bash`：Python `socket` / `http.client` 发原始 HTTP，可带认证头。\n"
            "这两条是工具层已验证需要换传输层后的正常 fallback，不会被造轮子熔断/专用工具优先/步数预算拦住。\n"
            "真拿到一次 HTTP 响应后计数清零，或冷却 " + str(HTTP_TIMEOUT_TTL // 60) + " 分钟后再试。")


def note_fallback_response(ctx: Any, blob: str, text: str) -> list[str]:
    """原始 HTTP fallback 拿到真实 HTTP 状态行 → 被提及 host 的超时证据清零。

    返回被清零的 host 列表。没有状态行（超时/连接失败）时什么都不动。
    """
    m = _HTTP_STATUS_LINE_RE.search(str(text or ""))
    if not m:
        return []
    book = _tm(ctx).get("http_timeouts")
    if not isinstance(book, dict) or not book:
        return []
    reset: list[str] = []
    for host in list(book):
        if _mentions_host(str(blob or ""), str(host)):
            book.pop(host, None)
            reset.append(str(host))
    return reset


# --------------------------------------------------------------------------- #
# 框架默认路径族（docs/155）
# --------------------------------------------------------------------------- #
#: 这些前缀是"框架默认路径"，同类里换名字不算换方向（people.aspx→userdisp.aspx）
_FRAMEWORK_FAMILY = (
    ("/_layouts/", "SharePoint _layouts"),
    ("/_vti_bin/", "SharePoint _vti_bin"),
    ("/_catalogs/", "SharePoint _catalogs"),
    ("/_forms/", "SharePoint _forms"),
    ("/owa/", "Exchange OWA"),
    ("/ecp/", "Exchange ECP"),
    ("/autodiscover/", "Exchange autodiscover"),
    ("/wp-admin/", "WordPress admin"),
    ("/administrator/", "Joomla admin"),
    ("/api/v2/", "generic v2 API"),
)
#: 同族累计多少次就熔断（族内换名字也算）
FAMILY_AFTER = 5


def family_of_path(path: str) -> str:
    p = str(path or "").lower()
    for pref, name in _FRAMEWORK_FAMILY:
        if p.startswith(pref) or pref.strip("/") in p:
            return name
    return ""


def family_gate(ctx: Any, method: str, url: str) -> str | None:
    """框架默认路径族熔断（docs/155 P1）：换名字不算换方向。

    实测 24 号：`/_layouts/15/people.aspx` 28 次、`userdisp.aspx` 9 次、
    `viewlsts.aspx` 9 次 —— 每个单独都不触发阈值，合起来 46 次全 404。
    """
    fam = family_of_path(str(url or ""))
    if not fam:
        return None
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return None
    key = f"fam:{fam}"
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n != FAMILY_AFTER and n != FAMILY_AFTER * 3:
        return None
    return (f"[同族路径熔断] `{fam}` 这一类默认路径你已经打了 {n} 次（换文件名不算换方向）。\n"
            "回到**入口页**做资源提取：`harvest_frontend`（抓 JS/表单/注释）→ "
            "`discover_endpoints`（真实接口清单），再决定打哪里。\n"
            "如果这族都是 404，说明目标**不是那个框架**，把这条假设关掉，别再猜它的默认路径。"
            + alt_actions(ctx))


#: "穷尽"类结论需要的最低覆盖度（不同 endpoints 数）
COVERAGE_MIN = 8


def _endpoint_book(ctx: Any) -> dict:
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        memo = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    book = memo.setdefault("endpoints", {})
    return book if isinstance(book, dict) else {}


def _coverage(ctx: Any) -> int:
    """已建模的"非框架默认路径"端点数（框架 404 不算覆盖度）。"""
    n = 0
    for key in _endpoint_book(ctx):
        url = str(key or "").split(" ", 1)[-1]
        if family_of_path(url):
            continue
        n += 1
    return n


def coverage_claim_note(ctx: Any, text: str) -> str:
    """说「已穷尽」必须有覆盖度（docs/155 P2）。

    实测 24 号连续 3 轮规划写「授权范围内已穷尽，唯一线索在范围外」，
    实际只覆盖了几个框架默认路径 —— 这是把「没找到」写成了「不存在」。
    """
    t = str(text or "")
    if not any(k in t for k in ("已穷尽", "范围内已穷尽", "已探透", "穷尽无")):
        return ""
    cov = _coverage(ctx)
    if cov >= COVERAGE_MIN:
        return ""
    return (f"[穷尽缺覆盖度] 结论写了「已穷尽」，但非框架端点只覆盖了 **{cov}** 个"
            f"（门槛 {COVERAGE_MIN}）。\n"
            "先把入口页的资源提干净：`harvest_frontend`（JS/表单/注释里的真实路径）+ "
            "`discover_endpoints`，再回来说穷尽。\n"
            "覆盖度不够时只能记成 inferred 事实：「目前没找到入口」，不能当终局。")


def mockup_note(ctx: Any, url: str, status: int, text: str) -> str:
    """目标可能是自研 mockup 而不是真框架（docs/155 P3）。

    判据只看客观事实：同一框架族的默认路径连续 404、且响应里没有任何该框架指纹。
    """
    blob = str(text or "")
    st = int(status or 0)
    if not st:
        head = blob[:400]
        if "404" not in head:
            return ""
        st = 404
    if st != 404:
        return ""
    fam = family_of_path(str(url or ""))
    if not fam:
        return ""
    low = blob.lower()
    if any(k in low for k in ("microsoftsharepointteamservices", "x-sharepointhealthscore",
                              "_layouts/15/init.js", "x-owa-version")):
        return ""                       # 有框架指纹 → 是真框架，别误判
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return ""
    key = f"mock:{fam}"
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n != 3:
        return ""
    return (f"\n\n[可能是自研 mockup] `{fam}` 这一族已经连续 {n} 次 404，且响应里没有任何"
            "框架指纹（无 SharePoint/OWA 头、无 init.js）。\n"
            "把「这是真框架」的假设关掉：改用入口页（如 `/signin.html`）里的表单/JS/注释"
            "去推真实接口，不要再猜默认路径。")


#: 撞墙时"还能打哪里"的清单最多几条（docs/164/166）
ALT_LIMIT = 3
#: 动态扩展名 = 大概率是真接口（静态页没有信息量，排后面）
_DYN_EXT = (".php", ".jsp", ".jspx", ".asp", ".aspx", ".do", ".action", ".cgi", ".json", ".ashx")


def alt_actions(ctx: Any, limit: int = ALT_LIMIT) -> str:
    """把**手上已有**的入口/身份/死路摆出来（docs/164，docs/166 起常驻）。

    为什么不写"这种情况用那个工具"：熔断发生时模型缺的不是方法论，而是**记忆**——
    它忘了自己刚打通过 `download.php`、手里有三条凭据、`auth.php` 已经撞了 6 次。
    所以这里只陈列客观事实（来自 memo 与库），一句打法都不规定。
    纯函数、无 IO：只读 `ctx.task_memo` / `ctx.extra`。
    """
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        memo = extra.get("task_memo") if isinstance(extra, dict) else None
    if not isinstance(memo, dict):
        memo = {}
    n = max(1, int(limit or ALT_LIMIT))
    lines: list[str] = []

    # ① 已确认存活的入口：带参数/动态扩展名的排前面（静态页里没有可打的东西）
    live = [str(u) for u in (memo.get("live_urls") or []) if str(u or "").strip()]
    live.sort(key=lambda u: (0 if ("?" in u or u.lower().split("?")[0].endswith(_DYN_EXT)) else 1,
                             len(u)))
    picked: list[str] = []
    for u in live:
        if u not in picked:
            picked.append(u)
        if len(picked) >= n:
            break
    if picked:
        lines.append("**已确认存活的入口**（返回过 <400，从这里派单比猜路径有依据）："
                     + "、".join(f"`{u[:80]}`" for u in picked))

    # ② 已经打过的位置：次数越多越是死路，别再回去
    eps = memo.get("ep_counts")
    if isinstance(eps, dict) and eps:
        rows = sorted(eps.items(), key=lambda kv: -int(kv[1] or 0))
        tried: list[str] = []
        for k, v in rows:
            tail = str(k or "").split(" ", 1)[-1]
            name = tail.rsplit("/", 1)[-1] or tail
            if name and name not in tried:
                tried.append(f"{name[:40]}×{int(v or 0)}")
            if len(tried) >= n:
                break
        if tried:
            lines.append("**已经打过的位置**（次数多=死路，别再重复）："
                         + "、".join(f"`{t}`" for t in tried))

    # ③ 手上的身份：未授权 401/403 往往只是"没带身份"，不是"没漏洞"
    creds = 0
    with contextlib.suppress(Exception):
        creds = int((getattr(ctx, "extra", None) or {}).get("_cred_count") or 0)
    if creds:
        lines.append(f"**手上的凭据** {creds} 条：`http_request(..., credential_id=N)` "
                     "带身份重放刚才被拒的请求，401/403 多数是缺身份而不是没入口。")

    if not lines:
        return ("\n\n**替代动作**：`harvest_frontend`（从入口页的 JS/表单/注释里拿真实路径）"
                "→ `discover_endpoints`（列出实际接口）→ 再挑一个打。")
    return "\n\n**替代动作**：\n" + "\n".join(f"- {x}" for x in lines)


#: 变形爆破：同一路径骨架被打几次就熔断（docs/163）
VARIANT_BURST_AFTER = 4


def path_skeleton(url: str) -> str:
    """路径骨架（docs/168 起统一实现在 `core/normalize.py`）。"""
    from qsight.core import normalize as _nz

    return _nz.path_skeleton(url)


def variant_burst_gate(ctx: Any, url: str) -> str | None:
    """同一路径骨架第 4 次**变形**就熔断：换编码不算换入口。

    只数"变形"：与上一次该骨架的 URL **逐字节相同**的重复请求不计数（那是重复请求/
    台账层的事）。否则一个正常路径被连续打 8 次就会误触"变形爆破"，把可用性拦掉。
    """
    sk = path_skeleton(url)
    if not sk:
        return None
    book = _tunnel_book(ctx)
    if not isinstance(book, dict):
        return None
    raw = str(url or "")
    lkey = f"vlast:{sk}"
    if str(book.get(lkey) or "") == raw:
        return None                     # 同 URL 重复 ≠ 变形
    book[lkey] = raw
    key = f"vburst:{sk}"
    n = int(book.get(key) or 0) + 1
    book[key] = n
    if n != VARIANT_BURST_AFTER and n != VARIANT_BURST_AFTER * 3:
        return None
    return (f"[变形爆破熔断] `{sk[:90]}` 这个路径的**编码变体**已经打了 {n} 次"
            "（%2e/%23/::$DATA/尾点/尾斜杠/大小写都算同一个入口）。\n"
            "换编码不等于换入口：要么**换目录/换端点**，要么从入口页/JS 里拿真实路径"
            "（`harvest_frontend`），要么把「这条路径不存在」写成事实并关掉这个假设。"
            + alt_actions(ctx))


#: 同一端点的**参数变体**打多少次就锁死（docs/173 P0-2）
PARAM_BUDGET = 12
#: 死工具闸：同工具同目标失败几次就拦（docs/173 P1-3）
TOOL_DEAD_AFTER = 3


def is_negative_conclusion(text: str) -> bool:
    """这条结论是不是"确认没有"型（docs/173 P0-1，转发 `core/yieldbook`）。"""
    from qsight.core import yieldbook as _yb

    return _yb.is_negative(text)


#: 观测形态 → 该用的专用工具（docs/173 P1-1）。**按事实形态，不按题型**。
_BINDINGS: tuple[tuple[re.Pattern[str], tuple[str, ...], str], ...] = (
    (re.compile(r"(\.apk|\.dex\b|dalvik|smali)", re.I), ("apk_inspect", "apk"),
     "apk_inspect（APK/DEX 解包与清单）→ 需要 Java 源码用 `tools/bin/jadx.bat`"),
    (re.compile(r"(\bELF\b|PE32|Mach-O|\.so\b|\.dll\b|\.exe\b|\x7fELF|MZ)", re.I),
     ("bin_inspect", "rev_template"),
     "bin_inspect（架构/符号/字符串）→ `rev_template('elf'|'pe')` 拿可跑脚本"),
    (re.compile(r"(\b445\b|SMB|netbios)", re.I), ("smb_enum",),
     "smb_enum（共享/用户/签名）→ 拿到 hash 再 `hash_crack`"),
    (re.compile(r"(\b389\b|\b636\b|LDAP)", re.I), ("ldap_search",),
     "ldap_search（匿名/绑定枚举）"),
    (re.compile(r"(eyJ[A-Za-z0-9_-]{8,}|\bjwt\b|Bearer\s+\w)", re.I), ("jwt_tool",),
     "jwt_tool（弱密钥/alg=none/角色伪造）"),
    (re.compile(r"(\bgraphql\b|__schema)", re.I), ("graphql_introspect",),
     "graphql_introspect（先拿 schema 再挑敏感字段）"),
    (re.compile(r"(multipart|form-data|upload)", re.I), ("upload_file",),
     "upload_file（先落地，再找访问路径）"),
)


def binding_gate(ctx: Any, tool: str, args: dict) -> str | None:
    """感知 → 工具的**硬绑定**（docs/173 P1-1）。

    实测 72 个工具里只有 8 个被真正使用：`http_request` 2940 次 + `bash` 2264 次
    = 78%，而 `smb_enum` 3 次、`jwt_tool` 0 次、`graphql_introspect` 0 次。
    不是没能力，是**专用能力进不了执行带宽**。所以：一旦观测到对应形态，
    通用工具先让路一次（每个形态只强制一次，不锁死）。
    """
    if tool not in ("bash", "http_request", "probe_many", "browser", "browse", "http_scan"):
        return None
    # docs/326：有工具层超时证据时，bash 里的原始 HTTP fallback 优先于"专用工具优先"。
    if tool == "bash" and _fallback_evidenced(ctx, tool, args):
        return None
    blob = " ".join(str(args.get(k) or "") for k in
                    ("url", "command", "path", "body", "headers", "data", "query"))
    if not blob.strip():
        return None
    tm = _tm(ctx)
    used = tm.get("used_tools") if isinstance(tm.get("used_tools"), dict) else {}
    forced = tm.setdefault("bind_forced", {})
    for pat, tools, why in _BINDINGS:
        if not pat.search(blob):
            continue
        if any(int(used.get(t) or 0) > 0 for t in tools):
            continue
        key = tools[0]
        if forced.get(key):
            continue
        forced[key] = 1
        return (f"[专用工具优先] 这次要处理的形态，本任务还没用对应工具试过一次。\n"
                f"先用 **{why}**；通用工具（bash/http_request）在拿到一次它的结论之后再继续。\n"
                "理由：同一件事用专用工具只要 1–2 个回合，手搓要 10+ 个回合，"
                "而且手搓的失败率是 46%（实测 bash 2264 次里 1039 次失败）。")
    return None


#: 标识位枚举参数（docs/216 P0-C）：`id=1/2/3` 换的是**对象**，不是"参数形状"。
#: 越权/IDOR 全靠这一类枚举，按普通参数变体去掐会把唯一的中高危路堵死 → 单独记账。
_ID_PARAMS = {"id", "uid", "userid", "user_id", "order", "orderno", "order_id", "no",
              "num", "idx", "index", "pid", "cid", "aid", "gid", "account", "accountid",
              "user", "customerno", "customercode", "memberid", "itemid", "rowid"}
ENUM_BUDGET = 20


def _tm(ctx: Any) -> dict:
    """统一的 task_memo 取用口（同步、零 IO）。"""
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        tm = extra.setdefault("task_memo", {})
        return tm if isinstance(tm, dict) else {}
    return {}


_LOC_NAMES = ("query", "body", "header", "cookie")
_DEF_HEADERS = {"user-agent", "host", "content-type", "content-length", "accept",
                "accept-encoding", "accept-language", "connection", "content-length",
                "referer", "origin"}


def _body_sig(body: Any) -> str:
    """body 的"形状"指纹：优先记键名（值都会变，记了没法去重），退化时才记前 40 字。"""
    if body in (None, "", b"", {}, []):
        return ""
    if isinstance(body, dict):
        return "{" + ",".join(sorted(str(k) for k in body)) + "}"
    if isinstance(body, (list, tuple)):
        return f"[{len(body)}]"
    txt = str(body).strip()
    if not txt:
        return ""
    # JSON 字符串：按键名记形状（比记整段值更能看出"换了哪个参数位"）
    if txt[0] in "{[":
        try:
            import json as _json

            parsed = _json.loads(txt)
            if isinstance(parsed, dict):
                return "{" + ",".join(sorted(str(k) for k in parsed)) + "}"
            if isinstance(parsed, list):
                return f"[{len(parsed)}]"
        except Exception:                                  # noqa: BLE001
            pass
    # 表单 / 其他：a=1&b=2 → a,b
    if "=" in txt and "&" in txt and "\n" not in txt:
        _ks = sorted({p.split("=", 1)[0] for p in txt.split("&") if p})
        if _ks and all(len(k) <= 40 for k in _ks):
            return "form:" + ",".join(_ks)
    # multipart：边界串没有信息量，只记字段名
    if txt.startswith("--"):
        _fs = sorted(set(re.findall(r'name="([^"]{1,40})"', txt)))
        if _fs:
            return "multipart:" + ",".join(_fs)
        return "multipart"
    return txt.replace("\r", " ").replace("\n", " ")[:40]



def _locs_used(url: str, body: Any, headers: Any) -> list[str]:
    locs: list[str] = []
    if "?" in str(url or ""):
        locs.append("query")
    if _body_sig(body):
        locs.append("body")
    names = {str(k).lower() for k in (headers or {}) if k}
    if "cookie" in names:
        locs.append("cookie")
    if names - _DEF_HEADERS - {"cookie"}:
        locs.append("header")
    return locs


FOCUS_CAP = 12          # 单端点请求数软上限（docs/220 P0-3）


def focus_gate(ctx: Any, tool: str, url: str) -> str | None:
    """单个端点被打穿时，强制把预算分给**没打过的入口**（docs/220 P0-3）。

    实测：smartlink 106 次请求里 64 次打 `checkOnlyUser`（60%），而 62 个已知入口一次没碰。
    这里按 (method, path) 计数，超过 FOCUS_CAP 且本意图最近没有新信息 → 拦一发，
    并把"未打入口"清单直接列出来。
    """
    if tool not in ("http_request",):
        return None
    from qsight.core.normalize import endpoint_key as _ek

    p = str(url or "").split("?")[0]
    if not p:
        return None
    try:
        key = _ek("GET", url)
    except Exception:                                        # noqa: BLE001
        key = p[:120]
    book = _tm(ctx).setdefault("focus_counts", {})
    if not isinstance(book, dict):
        return None
    book[key] = int(book.get(key) or 0) + 1
    n = int(book[key])
    if n <= FOCUS_CAP:
        return None
    if _tm(ctx).get(f"focus_warned:{key}"):
        return None
    _tm(ctx)[f"focus_warned:{key}"] = 1
    pend = list(_tm(ctx).get("pending_endpoints") or [])[:6]
    tip = ("\n**换到这些还没打过的入口**：" + "、".join(f"`{x[:50]}`" for x in pend)) if pend else (
        "\n**换到没打过的入口**：看规划者给的「覆盖台账 / 未打入口」清单。")
    return (f"[专注度上限] `{str(key)[:70]}` 本任务已经打了 **{n}** 次 —— "
            "一个端点打到这个数还不出洞，通常说明问题不在它身上。" + tip +
            "\n同一手法也可以**横向**套到同类入口（同前缀/同参数名）上再验一遍；"
            "同一个端点要换维度时用 `probe_matrix` 一次跑完，别再一发一发试。")


def force_matrix_gate(ctx: Any, tool: str, url: str, args: dict | None = None) -> str | None:
    """`force_matrix` 意图的第一发 http_request → **改写成 probe_matrix 调用**（docs/222 P0-4）。

    实测：参数发散/对照意图的剧本里写着 `probe_matrix(...)`，worker 照样用 http_request
    打两发就收口（probe_matrix 全场 0 次）。提示不管用就硬替换 —— 和 `recon_replace` 同一套。
    """
    if tool != "http_request":
        return None
    if not getattr(ctx, "extra", None) or not ctx.extra.get("force_matrix"):
        return None
    if _tm(ctx).get("force_matrix_used"):
        return None
    _tm(ctx)["force_matrix_used"] = 1
    a = args or {}
    _base = str(url or "").split("?")[0][:160]
    _method = str(a.get("method") or "GET").upper()
    _q = str(url or "").split("?", 1)
    _param = ""
    if len(_q) > 1 and "=" in _q[1]:
        _param = _q[1].split("&")[0].split("=")[0]
    _param = _param or "id"
    return ("[改用对照矩阵] 这一条本来就是「参数发散 / 对照」，**这一发不要手打** —— "
            "用一次 `probe_matrix` 跑完 4–8 个变体（它会输出差异表并标出离群行）：\n"
            f"`probe_matrix(url=\"{_base}\", param=\"{_param}\", "
            f"values=[\"1\",\"2\",\"0\"], identities=[0], methods=[\"{_method}\"])`\n"
            "换参数名再跑一次，直到词表里的参数位都试过；出现差异就把最小请求 + 响应写进 "
            "`report_finding`。矩阵跑完把结论写一条 fact 再收口。")


def param_budget(ctx: Any, url: str, method: str = "", body: Any = None,
                 headers: Any = None) -> str | None:
    """单端点**参数变体**预算（docs/173 P0-2，docs/212 P1 加"已试清单"）。

    实测 a-05：`GET /download.php` 打了 132 次，其中 105 次 4xx —— 同一个端点换
    `id=` 的值反复试。族级熔断（`family_gate`）按路径族计数，参数变化不触发，等于没上限。

    这里按 `(路径骨架, 参数名集合)` 计数：同一端点的**不同参数组合**超过 12 次就锁死，
    并把已试参数摊开，逼模型换维度（身份 / 方法 / 参数名 / 编码）或换端点。

    docs/212 P1：旧文案只写"参数组合 无"，模型看不懂被拦的理由，继续换 body 重试
    （25 号 `POST /api/build` 打了 11 次 + 19 次被拦）。现在摊开**去重后的已试组合**
    和**还没试过的参数位置**（query / body / header / cookie）。
    """
    sk = path_skeleton(url)
    if not sk:
        return None
    qs = str(url or "").split("?", 1)
    keys = ""
    if len(qs) > 1:
        keys = ",".join(sorted({p.split("=", 1)[0] for p in qs[1].split("&") if p}))
    book = _tm(ctx).setdefault("param_budget", {})
    if not isinstance(book, dict):
        return None
    ent = book.setdefault(sk, {"n": 0, "keys": [], "combos": [], "locs": []})
    if not isinstance(ent, dict):
        return None
    ent["n"] = int(ent.get("n") or 0) + 1
    klist = ent.get("keys") if isinstance(ent.get("keys"), list) else []
    if keys and keys not in klist:
        klist.append(keys)
    ent["keys"] = klist[-10:]
    # 标识位枚举单独记账（docs/216 P0-C）：这类请求是**越权矩阵**，不是"换参数硬试"。
    _knames = {k.strip().lower() for k in keys.split(",") if k.strip()}
    _enum = bool(_knames) and _knames <= _ID_PARAMS
    combos = ent.get("combos") if isinstance(ent.get("combos"), list) else []
    m = (str(method or "").strip().upper() or "GET")
    _sig = f"{m} ?{keys}" if keys else m
    _bs = _body_sig(body)
    if _bs:
        _sig += f" body={_bs}"
    if _sig not in combos:
        combos.append(_sig)
    ent["combos"] = combos[-12:]
    locs = ent.get("locs") if isinstance(ent.get("locs"), list) else []
    for _l in _locs_used(url, body, headers):
        if _l not in locs:
            locs.append(_l)
    ent["locs"] = locs[-4:]
    n = int(ent["n"])
    if _enum:
        # 标识位枚举有自己的一本账：上限 ENUM_BUDGET（默认 20），到点才提示换维度。
        # 这一路是越权/IDOR 的唯一走法，按普通参数去掐等于把中高危全堵死（docs/216 P0-C）。
        _eb = ent.get("enum_n")
        _eb = int(_eb or 0) + 1
        ent["enum_n"] = _eb
        # docs/218 P0-3：同一个 (入口, 标识位) 在本意图里第 3 次手打 → 把这一发换成
        # `probe_matrix` 一次跑完（对照矩阵是越权的标准打法，模型自己不会选它）。
        if _eb == 3 and not _tm(ctx).get("matrix_nudged"):
            _tm(ctx)["matrix_nudged"] = 1
            _k0 = next(iter(_knames), "id")
            _vals = sorted({p.split("=", 1)[1] for p in (qs[1].split("&") if len(qs) > 1 else [])
                            if p.startswith(_k0 + "=")})[:4]
            _more = "、".join(f'"{v}"' for v in (_vals or ["1", "2", "3"]))
            return (f"[改用对照矩阵] `{sk[:70]}` 的 `{_k0}` 已经手打了 3 个值 —— "
                    f"继续一个一个试只会烧回合。**这一发换成一次跑完**：\n"
                    f"`probe_matrix(url=\"{str(url).split('?')[0][:120]}\", param=\"{_k0}\", "
                    f"values=[{_more}, \"3\"], identities=[0], methods=[\"{m}\"])`\n"
                    "它会输出差异表并直接标出离群行（越权/IDOR 就是看离群）；"
                    "如果全一致，再换 `identities=[0, <credential_id>]` 做身份对照。")
        if _eb <= ENUM_BUDGET or (_eb - ENUM_BUDGET - 1) % 10:
            return None
        return (f"[枚举预算] `{sk[:70]}` 的标识位枚举已经 **{_eb}** 次（上限 {ENUM_BUDGET}）。\n"
                "换对象类型（换成别的资源 id）、换身份（`credential_id` / 去掉凭据）、"
                "或改用 `probe_matrix` 一次跑完对照表；"
                "如果每次都是 404/403，说明标识位不是这个参数名 —— 回入口清单重挑。")
    if n <= PARAM_BUDGET or (n - PARAM_BUDGET - 1) % 6:
        return None
    tried = "、".join(f"`{c[:56]}`" for c in (ent["combos"] or [])[-8:]) or "无"
    fresh = [x for x in _LOC_NAMES if x not in locs] or ["（四个位置都试过了）"]
    return (f"[单端点预算] `{sk[:70]}` 已经打了 **{n}** 次。\n"
            f"- 已试组合（去重后 {len(ent['combos'])} 条）：{tried}\n"
            f"- 参数位置已用过：{'、'.join(locs) or '无'}；**还没试过**：{'、'.join(fresh)}\n"
            "参数值不是答案：换维度才有信息量 —— 改位置（query→body→header→cookie）、"
            "换身份（`credential_id` 重放）、换方法（POST/PUT/PATCH）、"
            "换参数名/类型（数组、`$ne`、投影、`sort`）、换编码/路径语义（`..%2f`、后缀、大小写），"
            "或换端点（`list_untested_assets` 里还有未测入口）。\n"
            "再打同一个组合只会拿到同样的响应。")



def recon_replace(ctx: Any, tool: str, url: str) -> str | None:
    """4xx 占多数却从没做过入口发现 → **把这一发换成入口发现**（docs/173 P0-3）。

    实测：4xx 占比 a-03 94% / c-09 91% / c-03 84% / a-05 81%，而 `harvest_frontend`
    全局只用过 20 次、`discover_endpoints` 35 次。代价是每道题多烧几小时在猜路径上。
    提示不管用（模型看不见比率），所以这里直接**替换动作**。
    """
    if tool not in ("http_request", "probe_variants"):
        return None
    tm = _tm(ctx)
    eps = tm.get("endpoints")
    if not isinstance(eps, dict) or len(eps) < 2:
        return None
    n = f4 = 0
    for ent in eps.values():
        if not isinstance(ent, dict):
            continue
        n += int(ent.get("n") or 0)
        f4 += int(ent.get("f4") or 0)
    if n < 12 or f4 / max(1, n) < 0.35:            # 0.5 → 0.35（docs/214 P1-1）
        return None
    recon = tm.get("recon_calls")
    used = int(recon.get("n") or 0) if isinstance(recon, dict) else 0
    if used >= 3:                                   # 实测入口发现只被用过 1–15 次，别太早放弃
        return None
    if tm.get("recon_forced"):
        return None                      # 每任务只强制一次，避免锁死
    tm["recon_forced"] = 1
    host = str(url or "").split("//")[-1].split("/")[0] or "目标入口"
    return ("[先做入口发现] 本任务已发 " + str(n) + " 次请求，其中 4xx 占 "
            f"{f4 / max(1, n):.0%}，而入口发现只做过 {used} 次 —— 路径基本都是猜的。\n"
            "**这一发不要发**，改成下面之一（它们会把真实路径清单拿回来）：\n"
            f"  ① `harvest_frontend(url=\"http://{host}/\")` —— 抓页面/JS/表单/注释里的真实路径；\n"
            "  ② `discover_endpoints()` —— 汇总已有请求里出现过的接口；\n"
            "  ③ 有了清单再用 `probe_many(urls=[...])` 批量判活。\n"
            "猜路径的命中率是 5%（实测 2940 次请求里 4xx 占大头），入口发现是唯一出路。")


def dead_tool_gate(ctx: Any, tool: str, target: str = "") -> str | None:
    """**这个工具对这一个目标**已经连续证明打不通 → 别再盲目重试（docs/173 / 194 P0-A）。

    实测：`bash` 2264 次失败 1039 次（46%）、`exploit_search` 25 次失败 22 次（88%）、
    `port_scan` 40% 失败。但**失败是"目标/形状"属性，不是"工具"属性**：

    * 旧实现除 `工具:目标` 还维护一份 `dead_tools[工具]` 总账，`dead.get(key) or dead.get(tool)`
      一回落，某条路径被拒 3 次就直接把整个工具判死 —— 35/38 两题各有 41/38 次
      `跳过 http_request`，最后 20 分钟一个请求都发不出去，而那个工具在同一题里
      成功过 227/88 次。
    * 旧文案还把 `http_request` 列为 `http_request` 的替代品。

    现在只看 `工具:方法:目标`，且替代清单里排除工具自身。
    """
    dead = _tm(ctx).get("dead_tools")
    if not isinstance(dead, dict) or not dead:
        return None
    raw = str(target or "").split("?")[0][:60]
    ent = None
    key = ""
    for k, v in dead.items():
        if not isinstance(v, dict):
            continue
        if not str(k).startswith(f"{tool}:"):
            continue
        tgt = str(v.get("target") or "")
        if not tgt:
            # 兼容旧格式 `工具:目标`（没有 target 字段）
            tgt = str(k).split(":", 1)[-1]
            if tgt.startswith(("GET:", "POST:", "PUT:", "PATCH:", "DELETE:", "HEAD:")):
                tgt = tgt.split(":", 1)[-1]
        if tgt and raw and (tgt == raw or raw.startswith(tgt) or tgt.startswith(raw)):
            ent, key = v, str(k)
            break
    if not isinstance(ent, dict):
        return None
    if int(ent.get("n") or 0) < TOOL_DEAD_AFTER:
        return None
    _alts = [x for x in ("http_request", "tcp_probe", "probe_many", "bash",
                         "read_file", "web_search", "bin_inspect") if x != tool]
    return (f"[这条路径打不通] `{tool}` 对 `{raw or '该目标'}` 连续失败 "
            f"{int(ent.get('n') or 0)} 次（{str(ent.get('why') or '')[:80]}）。\n"
            "**只说这一个形状**：换 method / 换 body / 换参数名 / 换 credential_id / 换编码，"
            "都会重新计数，不算重复。\n"
            "要换手段也行：" + "、".join(f"`{x}`" for x in _alts[:4])
            + "；或把结论写成 fact 后换方向。")


def big_file_debt(ctx: Any, *, min_kb: int = 100, cap: int = 6) -> str:
    """工作区里有**大文件但没读过** → 收口前先读（docs/183 P1-2）。

    实测 bctf2026-09：抓到 598KB 的前端包（index.js），而
    `read_file` / `grep_file` / `evidence_search` **全 0 次** ——
    接口契约就在这个文件里，任务却靠猜。
    """
    import os as _os

    wd = str(getattr(ctx, "workdir", "") or "")
    if not wd or not _os.path.isdir(wd):
        return ""
    used = _tm(ctx).get("used_tools") if isinstance(_tm(ctx).get("used_tools"), dict) else {}
    if int(used.get("read_file") or 0) + int(used.get("grep_file") or 0) > 0:
        return ""
    if _tm(ctx).get("big_debt_asked"):
        return ""
    big: list[tuple[str, int]] = []
    try:
        for name in _os.listdir(wd):
            fp = _os.path.join(wd, name)
            if _os.path.isfile(fp):
                sz = _os.path.getsize(fp)
                if sz >= min_kb * 1024:
                    big.append((name, sz))
    except Exception:                                          # noqa: BLE001
        return ""
    if not big:
        return ""
    _tm(ctx)["big_debt_asked"] = 1
    big.sort(key=lambda x: -x[1])
    return ("[先读已有产物] 工作区里有 " + str(len(big)) + " 个大文件还没读过："
            + "、".join(f"`{n}`（{sz // 1024}KB）" for n, sz in big[:cap])
            + "。\n这些东西是**零成本**的情报（接口契约/参数名/路径/密钥常在里面）："
            "`grep_file('<文件名>', '<关键字>')` 或 `read_file('<文件名>')` 挑一段读，"
            "比继续猜路径有信息量得多。读完再收口。")


def format_gate(ctx: Any, tool: str, args: dict) -> str | None:
    """同端点格式层失败 ≥2 → 必须先用 `probe_format` 试格式（docs/190 P0-2）。

    400/405/415/422 的正确回应是"改请求形状"（JSON / form / multipart / raw / 无 body），
    而不是换个路径继续猜。实测 22 号在 415 上打了 16 次，`probe_format` 一次没用。
    """
    if tool != "http_request":
        return None
    url = str(args.get("url") or "")
    if not url:
        return None
    book = _tm(ctx).get("fmt_fail")
    if not isinstance(book, dict) or not book:
        return None
    from qsight.core.normalize import endpoint_key as _ek0

    key = _ek0(args.get("method"), url)
    n = int(book.get(key) or 0)
    if n < 2:
        return None
    if _tm(ctx).get(f"fmt_forced:{key}"):
        return None
    _tm(ctx)[f"fmt_forced:{key}"] = 1
    return (f"[格式层失败 ×{n}] `{key}` 连续返回 400/405/415/422 —— 这说明"
            "**请求形状不对**（不是接口不存在，也不是没权限）。\n"
            "别再换路径猜了，先用 `probe_format` 把格式试开：\n"
            "  ① JSON（`Content-Type: application/json` + 对象 body）\n"
            "  ② form（`application/x-www-form-urlencoded`）\n"
            "  ③ multipart（`upload_file`，带 filename 字段）\n"
            "  ④ raw（原样 body，指定 content-type 或不带）\n"
            "  ⑤ 无 body（很多接口对 GET/空 POST 返回 405 只是因为方法不对）\n"
            "它会把每种形状的状态码/长度并排给你，一眼就能看出该用哪种。")


#: 这些是"我们这边/请求形状"的问题，**不能**作为"方向不存在"的依据（docs/190 P0-3）
_NOT_CLOSURE = re.compile(r"(403|429|415|405|418|超时|timeout|连接被拒|refused|"
                          r"egress|出网|代理|proxy|限流|rate.?limit|WAF|被拦截)", re.I)
#: 路径级证据（只说明"这条路径不存在"，**不足以**判"这个能力不存在"）
_REAL_CLOSURE = re.compile(r"(404|not found|不存在|no such)", re.I)
#: 能力级封闭需要"入口面已穷尽"的正向证据（docs/194 P0-C）
_ENTRY_EXHAUST = re.compile(r"(harvest_frontend|discover_endpoints|probe_many|入口清单|路由表|"
                            r"全站|爬完|穷尽|所有入口|清单里没有|扫描完成)", re.I)


def closure_layering(text: str) -> str:
    """写"方向已封闭"时检查证据层级（docs/190 P0-3 / docs/194 P0-C）。

    三层证据，不能跨层：
    * **形状层**（403/405/415/超时/egress）→ 只说明"这次请求形状不对"；
    * **入口层**（404 / 入口找不到 / 路由未暴露）→ 只说明"**这条路径**不存在"；
    * **能力层**（"这个功能/面不存在"）→ 需要**入口面已穷尽**的正向证据
      （harvest_frontend / discover_endpoints 拿到完整入口清单仍然没有）。

    实测 bctf2026-35：题面 hint 是"签名在每条发帖下渲染"，模型探
    `/new /post /thread/new /reply` 全 404、且"发帖入口路由未在页面暴露"，
    就写下「方向已封闭：签名 SSTI 不成立」，之后 20+ 条意图全在 /admin 与
    /settings 打转，真正的入口再没找过。
    """
    t = str(text or "")
    if not re.search(r"(方向已封闭|已封闭|死路|不可利用|封闭)", t):
        return ""
    # 入口层证据（404 / 入口找不到）不能直接判"能力不存在"
    _entry_gap = (re.search(r"(404|not found)", t, re.I)
                  or re.search(r"(入口|路由|发帖|按钮|表单|endpoint|route|path)"
                               r".{0,20}(未找到|找不到|未暴露|没有暴露|均 ?404|都没有)", t, re.I))
    if _entry_gap and not _ENTRY_EXHAUST.search(t):
        return ("[封闭依据只到入口层] 404 /「入口没找到」只能证明**这一条路径**没有，"
                "不能证明**这个能力**不存在。二选一：\n"
                "  ① 把结论改写成路径级（「路径 X 不存在」），不要写「方向已封闭」；\n"
                "  ② 先做入口发现再判：`harvest_frontend(url=<入口页>)` 抓页面/JS/表单，"
                "`discover_endpoints` 判活 —— 拿到完整入口清单里确实没有，才算能力级封闭。")
    if not _NOT_CLOSURE.search(t):
        return ""
    return ("[封闭依据不成立] 这条结论的判死依据是「请求被拒/格式不对/本机出网受限」这类"
            "**方法层**证据，不是「这个方向不存在」。请改成下面之一再落库：\n"
            "  · 415/400 → 「格式不对」，下一步用 `probe_format` 试 JSON/form/multipart/raw；\n"
            "  · 405 → 「方法不对」，换 GET/POST/PUT 再试；\n"
            "  · 403/429/WAF → 「被策略拦」，换通道（已授权入口 / 带身份 / OAST 带外）；\n"
            "  · 超时/egress 被拒 → 「本机出网受限」，换通道或换目标侧触发，不要判死目标。\n"
            "只有拿到**完整入口清单**里确实没有，才可以写「方向已封闭」。")


#: 同一端点**同一形状**打多少次就强制换维度（docs/191 P1-1）
SAME_SHAPE_MAX = 8


def repeat_dimension_gate(ctx: Any, tool: str, args: dict) -> str | None:
    """同端点 + 同参数集合 + 同 body 长度 打到 8 次 → 换维度（docs/191 P1-1）。

    实测 bctf2026-38：`GET /api/user/info` 打了 **30 次**（全 200），产出早已归零。
    台账能挡住"重复出网"，但拦住之后没告诉模型"你试过哪些维度、还差哪几个"。
    """
    if tool != "http_request":
        return None
    url = str(args.get("url") or "")
    if not url:
        return None
    from qsight.core.normalize import endpoint_key as _ek

    method = str(args.get("method") or "GET").upper()
    body = str(args.get("body") or "")
    qs = url.split("?", 1)
    params = sorted({p.split("=", 1)[0] for p in qs[1].split("&") if p}) if len(qs) > 1 else []
    shape = f"{_ek(method, url)}|{','.join(params)}|{len(body)}"
    book = _tm(ctx).setdefault("shape_counts", {})
    if not isinstance(book, dict):
        return None
    book[shape] = int(book.get(shape) or 0) + 1
    n = int(book[shape])
    if n < SAME_SHAPE_MAX or _tm(ctx).get(f"shape_forced:{shape}"):
        return None
    _tm(ctx)[f"shape_forced:{shape}"] = 1

    # 列"已试维度"：同端点用过的参数名 / 方法 / 身份
    sk = _ek(method, url).split(" ", 1)[-1]
    pb = _tm(ctx).get("param_budget") if isinstance(_tm(ctx).get("param_budget"), dict) else {}
    tried_keys = []
    with contextlib.suppress(Exception):
        ent = pb.get(sk) or {}
        tried_keys = list(ent.get("keys") or [])[:4]
    eps = _tm(ctx).get("endpoints") if isinstance(_tm(ctx).get("endpoints"), dict) else {}
    tried_params: list[str] = []
    for k, v in eps.items():
        if isinstance(v, dict) and str(k).endswith(sk):
            tried_params = list(v.get("params") or [])[:6]
    used = _tm(ctx).get("used_tools") if isinstance(_tm(ctx).get("used_tools"), dict) else {}
    return ("[同一形状 ×" + str(n) + "] `" + shape[:70] + "` 已经用**完全相同的形状**打了 "
            + str(n) + " 次 —— 再打一次不会有新信息。\n"
            "已试过：方法 "
            + (", ".join(sorted({"GET", "POST"} & {"GET", "POST"})) or "GET")
            + (("；参数 " + "、".join(f"`{x}`" for x in tried_params)) if tried_params else "")
            + (("；参数组合 " + "、".join(f"`{x}`" for x in tried_keys)) if tried_keys else "")
            + "\n换**维度**（选一个没试过的）：\n"
            "  ① 身份：`http_request(..., credential_id=N)`（`list_credentials` 里挑）；\n"
            "  ② 参数名/类型：加未出现的键、改数组/`$ne`/投影/`sort`、去掉可选参数；\n"
            "  ③ 方法：GET↔POST/PUT/PATCH（405 说明就是方法问题）；\n"
            "  ④ 编码/路径语义：`%2e`、后缀、大小写、`..;/`；\n"
            "  ⑤ 换端点：`list_untested_assets` / `discover_endpoints` 里挑没测过的。\n"
            "  ⑥ 若已试遍 → 把它写成结论并 `finish_intent`，别再打第 " + str(n + 1) + " 次。")


def js_debt(ctx: Any, *, need: int = 2) -> str:
    """拿到 ≥2 个 HTML/JS 200 却没用过 harvest_frontend → 收口前先提取（docs/191 P1-2）。

    实测 bctf2026-22：`/assets/app.js` 200 出现 5 次，`harvest_frontend` 只用 1 次，
    真实接口清单就在 JS 里，模型却在猜 `/api/secrets` 这种名字。
    """
    tm = _tm(ctx)
    hits = int((tm.get("html_ok") or {}).get("n") or 0)
    if hits < need:
        return ""
    used = tm.get("used_tools") if isinstance(tm.get("used_tools"), dict) else {}
    if int(used.get("harvest_frontend") or 0) > 0 or int(used.get("discover_endpoints") or 0) > 0:
        return ""
    if tm.get("js_debt_asked"):
        return ""
    tm["js_debt_asked"] = 1
    return ("[入口页/JS 还没提取] 本任务已经拿到 " + str(hits) + " 个 HTML/JS 的 200 响应，"
            "但 `harvest_frontend` / `discover_endpoints` 一次没用过。\n"
            "真实接口路径、参数名、隐藏功能通常就写在这些文件里（比猜 `/api/xxx` 靠谱得多）：\n"
            "  · `harvest_frontend(url=\"<入口页>\")` —— 抓页面/JS/表单/注释里的真实路径；\n"
            "  · `discover_endpoints()` —— 汇总所有已抓到响应里出现过的接口。\n"
            "做完再收口。")


def block_cap_reached(ctx: Any, cap: int = 3) -> bool:
    """本意图是否已达拦截上限（只读，docs/153 P5）。"""
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        return False
    tm = memo.get("task_memo") if memo is getattr(ctx, "extra", None) else memo
    if not isinstance(tm, dict):
        return False
    book = tm.setdefault("block_count", {})
    return int(book.get(str(int(getattr(ctx, "intent_id", 0) or 0)) or 0) or 0) >= cap


def note_block(ctx: Any) -> None:
    """记一次真正的拦截（只有真的返回了拦截文本才算）。"""
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        return
    tm = memo.get("task_memo") if memo is getattr(ctx, "extra", None) else memo
    if not isinstance(tm, dict):
        return
    book = tm.setdefault("block_count", {})
    key = str(int(getattr(ctx, "intent_id", 0) or 0))
    book[key] = int(book.get(key) or 0) + 1


def pre_gate(ctx: Any, tool: str, args: dict) -> str | None:
    """工具执行前的统一判据：占位符 / 重复命令 / 否定门槛 / 收口 / 步数 / 越界。

    全部只看客观事实（参数里有没有模板值、同一命令第几次、结论有没有维度、
    本轮打了几次却没写回、走了几步、目标在不在授权范围），不看题型。

    ⚠ 关键约束（docs/143 热修）：**写回类工具永不被拦**。实测一次死锁事故：
    步数到点后 `record_fact`/`finish_intent` 也被拦 → 工具不执行 → 步数不增长 →
    下一次仍然"到点" → 该意图永久卡死（record_fact 38 次、finish_intent 35 次全被拦）。
    """
    import contextlib as _ctx

    args = args or {}
    # 工具层连续超时 → 停发 HTTP 工具（docs/326）。这条不受"每意图 3 次拦截配额"
    # 限制：超时是盲重试，放行只会把同一 host 再次烧满；换传输层 fallback 另走他路。
    if tool in _HTTP_TOOLS:
        _tg = http_timeout_fallback_gate(ctx, tool, str(args.get("url") or args.get("path") or ""))
        if _tg:
            note_block(ctx)
            return _tg
    # 拦截配额（docs/153 P5）：每意图最多 3 次，超了只放行，不让闸门吃满动作
    if block_cap_reached(ctx):
        return None
    if tool in _HTTP_TOOLS or tool == "upload_file":
        _ph = placeholder_gate(dict(args), allow=bool(args.get("allow_placeholders")))
        if _ph:
            note_block(ctx)
            return _ph
    if tool == "bash":
        _bp = bash_repeat_gate(ctx, str(args.get("command") or ""))
        if _bp:
            note_block(ctx)
            return _bp
        _sf = script_forge_gate(ctx, str(args.get("command") or ""))
        if _sf:
            note_block(ctx)
            return _sf
    if tool in ("record_fact", "report_finding"):
        with _ctx.suppress(Exception):
            from qsight.core import recall as _r4

            if not _r4._flag(ctx, "closure_layered"):
                _cl = closure_layering(str(args.get("summary") or args.get("title") or "")
                                       + " " + str(args.get("detail") or args.get("evidence") or ""))
                if _cl:
                    note_block(ctx)
                    return _cl
    if tool == "record_fact":
        # 逆向/解包产物要有语义（docs/152）：一次意图只提示一次，避免变成硬拦
        import contextlib as _c2

        with _c2.suppress(Exception):
            from qsight.core import recall as _rec2

            if not _rec2._flag(ctx, "semantics_warned"):
                _sn = semantics_note(str(args.get("summary") or ""), str(args.get("detail") or ""))
                if _sn:
                    note_block(ctx)
                    return _sn
    # 「已穷尽」这类终局结论必须有覆盖度（docs/155 P2）：每任务只提示一次，不硬拦。
    if tool in ("record_fact", "report_finding"):
        with _ctx.suppress(Exception):
            from qsight.core import recall as _rec3

            if not _rec3._flag(ctx, "coverage_warned"):
                _cv = coverage_claim_note(ctx, " ".join(str(args.get(k) or "") for k in
                                                        ("summary", "detail", "title", "evidence")))
                if _cv:
                    note_block(ctx)
                    return _cv
    # 否定门槛只约束**发现**（结论），不拦**事实**（观察）。docs/146：
    # WAF 型目标上"被封/不存在"就是事实本身，拦着不让写只会让模型反复重试；
    # 记成事实（标待证伪）+ reopen 复核，比直接拒收有效得多。
    if tool == "report_finding":
        _ng = negation_note(str(args.get("title") or args.get("summary") or ""),
                            str(args.get("evidence") or args.get("detail") or ""))
        if _ng:
            return _ng
    with _ctx.suppress(Exception):
        from qsight.core import recall as _recall

        if tool == "finish_intent":
            # 0 步收口（docs/147 P1-5）：领了意图一次工具都没调就想结束 → 拦一次。
            # 实测 129 个意图（28%）是 0 步空转；除非明确标了 blocked/缺什么。
            _blob = str(args.get("summary") or args.get("reason") or args.get("next_hint") or "")
            if (_recall.steps_of(ctx) == 0
                    and not any(k in _blob.lower() for k in ("blocked", "缺", "无法", "放弃"))
                    and not _recall._flag(ctx, "empty_finish_warned")):
                return ("[0 步收口] 这个意图一次工具调用都没有，直接结束等于空转。\n"
                        "要么先做**一个**能产出证据的动作（读已有响应也算），"
                        "要么在 `finish_intent` 的说明里写清 blocked 与「缺什么」。")
            _fg = _recall.finish_gate_cached(ctx)
            if _fg:
                note_block(ctx)
                return _fg
            _bf = big_file_debt(ctx)
            if _bf:
                note_block(ctx)
                return _bf
            _jsd = js_debt(ctx)
            if _jsd:
                note_block(ctx)
                return _jsd
        if tool in _ATTACK_TOOLS:          # ← 只有"继续打"才受预算约束
            # 默认 8 步（docs/153 P2）：意图越短越好并行，长链交给规划者分片。
            # **规划者给的 steps 必须生效**（docs/193 P0-3）：旧实现读的是
            # `ctx.intent_step_budget`，而这个属性**从来没人设置** —— planner 明明给了
            # 12/20 两档（547 条 12、117 条 20），守卫却一律用 8，于是 623 次
            # "已用 8 步（已写 0 条事实）"的硬拦把意图在产出前就掐死。
            _want = int((getattr(ctx, "extra", {}) or {}).get("intent_steps") or 0)
            if _want <= 0:
                _want = int(getattr(ctx, "intent_step_budget", 12) or 12)
            _fb_ok = _fallback_evidenced(ctx, tool, dict(args))
            _sb = _recall.step_budget_note(
                ctx, _want, int((getattr(ctx, "extra", {}) or {}).get("script_len") or 0),
                fallback_ok=_fb_ok)
            if _sb:
                return _sb
    if tool in _HTTP_TOOLS and tool != "http_scan":
        _url0 = str(args.get("url") or args.get("path") or "")
        # 工具本身不可用（docs/173 P1-3）：先拦，别让它继续烧回合
        _dt = dead_tool_gate(ctx, tool, _url0)
        if _dt:
            note_block(ctx)
            return _dt
        # 同一形状打太多次 → 强制换维度（docs/191 P1-1）
        _rd = repeat_dimension_gate(ctx, tool, dict(args))
        if _rd:
            note_block(ctx)
            return _rd
        # 格式层失败 → 逼 probe_format（docs/190 P0-2）
        _fmt = format_gate(ctx, tool, dict(args))
        if _fmt:
            note_block(ctx)
            return _fmt
        # 4xx 高且没做过入口发现 → 直接把这一发换成入口发现（docs/173 P0-3）
        _rp = recon_replace(ctx, tool, _url0)
        if _rp:
            note_block(ctx)
            return _rp
        # 对照矩阵意图：第一发 http_request 改写为 probe_matrix（docs/222 P0-4）
        _fm = force_matrix_gate(ctx, tool, _url0, dict(args))
        if _fm:
            note_block(ctx)
            return _fm
        # 单端点参数变体预算（docs/173 P0-2 / 212 P1：附已试组合与未试位置）
        _pb = param_budget(ctx, _url0,
                           str(args.get("method") or ""),
                           args.get("body") if args.get("body") is not None else args.get("json"),
                           args.get("headers"))
        if _pb:
            note_block(ctx)
            return _pb
        # 专注度上限（docs/220 P0-3）：单端点打太多次 → 把预算分给没打过的入口
        _fg = focus_gate(ctx, tool, _url0)
        if _fg:
            note_block(ctx)
            return _fg
        # 框架默认路径族熔断（docs/155 P1）：换文件名不算换方向
        _fam = family_gate(ctx, str(args.get("method") or "GET"), _url0)
        if _fam:
            note_block(ctx)
            return _fam
        # 变形爆破熔断（docs/163）：换编码不算换入口
        _vb = variant_burst_gate(ctx, _url0)
        if _vb:
            note_block(ctx)
            return _vb
    if tool in ("bash", "exploit_search", "port_scan", "bin_inspect", "web_search"):
        _dt = dead_tool_gate(ctx, tool, str(args.get("command") or args.get("query")
                                           or args.get("host") or args.get("path") or ""))
        if _dt:
            note_block(ctx)
            return _dt
    # 专用工具硬绑定（docs/173 P1-1）：观测到形态就先用专用工具一次
    _bg = binding_gate(ctx, tool, dict(args))
    if _bg:
        note_block(ctx)
        return _bg
    # For a real task context, ``http_request`` / ``probe_many`` enforce the legacy
    # ScopePolicy themselves, per request, AFTER the task egress gate.  Pre-blocking
    # them here would bypass the persistent egress-approval flow (a public out-of-
    # scope target must reach the tool so it can open/consult the operator handoff
    # and deny until approved).  Contexts without a store keep the old advisory.
    _owns_scope_gate = (
        tool in ("http_request", "probe_many")
        and getattr(ctx, "store", None) is not None
        and bool(str(getattr(ctx, "task_id", "") or "").strip())
    )
    if tool in _HTTP_TOOLS and not _owns_scope_gate:
        with _ctx.suppress(Exception):
            _url = str(args.get("url") or "")
            _pol = getattr(ctx, "policy", None)
            if _url and _pol is not None:
                try:
                    _pol.check_url(_url)
                except Exception as _exc:                        # noqa: BLE001
                    if tool == "http_scan":
                        raise            # 扫描器要靠异常生成结构化结果，别改成散文
                    # 越界不硬拒，改成"裁决 + 出路"（docs/148 P4）：实测 38 号
                    # 明明拿到了 BOS token，却因为"不在授权范围"原地不动。
                    return (f"[越界·需裁决] `{_url[:90]}` 不在当前授权范围（{str(_exc)[:80]}）。\n"
                            "三条可选处置（选一条并写进 fact）：\n"
                            "  1) 用**已在范围内的入口/凭据**达成同样效果（换 host、换已授权路径）；\n"
                            "  2) 这条线索确实有价值 → 记一条 fact 说明「需要扩权到 X」，交规划者/人工裁决；\n"
                            "  3) 放弃这个方向，回到范围内继续。\n"
                            "不要什么都不做：越界线索要么换等价手段，要么显式上报。")
    return None


# --------------------------------------------------------------------------- #
# 前置守卫：独白短路（docs/114 B3，从 hints.py 搬来以守住 hints 行数棘轮）
# --------------------------------------------------------------------------- #
#: 单独一条 echo/printf、不含管道/重定向/变量 —— 就是"把话打在屏幕上"。
#: 实测 38 题有 65/211 步（31%）是这种，每次白烧一个 10–16 秒的 LLM 轮次。
#: 判据必须收窄：`echo x > f`、`echo a | grep b`、`echo $PATH` 全部照常执行。
_NOISE_CHARS = "|><&;$`()"


def is_monologue(command: str) -> bool:
    """这条命令是不是纯自言自语（无副作用、无信息产出）。"""
    c = str(command or "").strip()
    if not c or "\n" in c:
        return False
    if not re.match(r"^(echo|printf)\b", c):
        return False
    return not any(ch in c for ch in _NOISE_CHARS)


def monologue_block() -> str:
    return ("[跳过] 这条命令只是把想法打在屏幕上，没有信息产出，白花一步。\n"
            "直接去做：读大输出用 fetch_output；查流量用 traffic_search / traffic_get；"
            "跑真命令就带上管道或重定向；都不需要就结束本轮。")


# --------------------------------------------------------------------------- #
# 盲枚举熔断（docs/114 B3）：从 hints.py 迁来，hints 只做转出口守住行数棘轮
# --------------------------------------------------------------------------- #
def family_of(url: str) -> str:
    """取 URL 的"路径族"（第 1~3 段），用于判断是不是在换方向。"""
    parts = [p for p in str(url or "").split("?")[0].split("/")[3:6] if p]
    return "/".join(parts)[:60] or "/"


def _host_of_url(url: str) -> str:
    u = str(url or "")
    if "//" in u:
        u = u.split("//", 1)[1]
    return u.split("/", 1)[0][:120]


def blind_gate(url: str, blind: dict[str, Any], fams: dict[str, Any]) -> bool:
    """误枚举熔断的**放行决策**：返回 True 表示拦。

    死锁陷阱：拦截发生在请求发出之前，被拦的请求既不加计数也不重置，
    而计数只有拿到 <400 才归零 —— 于是连着 5 次 404 就永久锁死，
    想拿个 200 恢复都不行。实测某两题因此各被拦 188 / 211 次，整轮在撞同一堵墙。

    规则分两层：
    * **按族**：同一族猜满 3 次就拦，换一族重新给 3 次机会（"换方向"永远有出路）；
    * **总闸**：同一主机换族放行的总次数封顶（默认 30）。否则模型只要不停换族名
      就能绕过熔断继续盲猜 —— 实测 30 个不同族被 100% 放行，等于没有熔断。
      到顶之后该换主机/换协议/换方法，而不是继续猜路径。

    注意这里**不修改 `blind`**：那是请求结果的计数器（404 +1 / 200 归零），
    由 http_request 自己维护；在这里动它会互相打架。
    """
    host = _host_of_url(url)
    if int(blind.get(host, 0)) < 5:
        return False                     # 还没到阈值，随便打
    seen = fams.setdefault(host, {})
    fam = family_of(url)
    if seen.get(fam, 0) >= 3:
        return True                      # 同一族猜够了
    if sum(seen.values()) >= 30:
        return True                      # 换族也试够了：该换层面了
    seen[fam] = seen.get(fam, 0) + 1
    return False
