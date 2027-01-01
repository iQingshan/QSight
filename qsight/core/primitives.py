"""已确认原语的推进器（docs/135 ④）。

实测两种停滞形态：

* 09 题确认了「上传的 main.py 在服务端执行 + base_url 可控」，但服务端 job 返回空
  output，于是它反复上传同一份 zip 等 300 秒超时 —— **原语确认了，却没人要求"用它取数据"**；
* 28 题把 `/api/search` 打到透（530 次），`.git`、`/api/download` 全是幻觉 404，
  真正到手的只有「一个接受任意查询串的搜索接口」，也没被推向"用它读库/读文件"。

这里把"已经到手的原语"变成**高优先级、只投一次**的意图：原语不是成果，
**用原语取到数据才是**。判定只看响应里客观出现的签名（不判题型、不写死 payload）。
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

#: 原语签名 → (名字, 应该拿它做什么)
PRIMITIVES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("file_read",
     re.compile(r"(root:.*:0:0:)|(DOCUMENT_ROOT|server\.root|wsgi\.file)|"
                r"(BEGIN CERTIFICATE)|(daemon:x:\d+)|(base64[ -]?encoded)", re.I),
     "任意文件读：读 `/flag`、`/flag.txt`、`/app/app.py`、`/app/config*`、`.env`、"
     "进程环境（`/proc/self/environ`）——**先把 flag 与源码读出来**，不是只证明能读"),
    ("exec",
     re.compile(r"(?m)^\s*(?:uid=\d+\([^)]+\)\s+gid=\d+\([^)]+\)|"
                r"command not found)|"
                r"(?m)^\s*[A-Za-z_][\w-]*:\s*\d+:[A-Za-z_]+:", re.I),
     "命令/代码执行：读取敏感文件、环境变量、目录与目标数据 —— 有回显就不要绕，"
     "没有回显就把结果写到可读位置再读回来"),
    ("upload_ok",
     re.compile(r"(upload[^\n]{0,60}\"(url|path|filename|stored|saved)\"\s*:)|"
                r"(\"(url|path|filename)\"\s*:[^\n]{0,60}upload)|"
                r"(upload(ed)? successfully)|(文件已保存)|(上传成功)", re.I),
     "文件已落地：找它的**访问路径**（返回的 url/path 字段、静态目录），"
     "能解析就等于代码执行；不能解析就试双扩展名/内容类型/`.htaccess`"),
    ("ssrf",
     re.compile(r"(dial tcp|ECONNREFUSED|no route to host|i/o timeout).{0,80}"
                r"(127\.0\.0\.1|169\.254\.169\.254|10\.\d+\.\d+\.\d+|localhost)", re.I | re.S),
     "服务端代发请求：用它打内网/本机端口（`127.0.0.1:*`、`169.254.169.254`、"
     "内网段的 6379/5432/8080），并能用回连确认——**先把可达面画出来**"),
    ("auth_bypass",
     re.compile(r"(\"role\"\s*:\s*\"(admin|administrator|root)\")|(is_admin\"?\s*:\s*true)|"
                r"(authorization.{0,20}bypass)", re.I),
     "身份越权：拿这个身份去读**别人的**对象（改 id/uid/tenant），"
     "并直接交付那个响应里出现的目标物值"),
)

#: 同一原语最多推几次（publish 侧还有去重，这是第二道闸）
MAX_PUSH = 1
#: 只有真实执行类工具的输出可以自动发布 primitive intent；
#: 普通 HTTP/HTML/JS 响应中的 $( / whoami / uid 字样不是执行证据。
EXEC_SOURCES = frozenset({"bash", "ssh_exec", "winrm_exec", "exec", "shell", "command"})


def _book(ctx: Any) -> dict:
    """原语账本同样挂在 `extra["task_memo"]["primitives"]`（worker/planner 共享层）。"""
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("task_memo", {}).setdefault("primitives", {})
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("primitives", {})
    return {}


def detect(text: str, *, source: str = "") -> list[tuple[str, str]]:
    """响应文本里出现了哪些原语签名 → [(name, 该怎么用它)]。"""
    t = str(text or "")
    if not t:
        return []
    src = str(source or "").lower()
    if src not in EXEC_SOURCES:
        # Never auto-seed exec/read primitives from HTTP pages, browser DOM,
        # JS bundles or scan responses.  Those are hypotheses, not primitives.
        return []
    out: list[tuple[str, str]] = []
    for name, pat, use in PRIMITIVES:
        if pat.search(t):
            out.append((name, use))
    return out


def _entry(book: dict, name: str) -> dict:
    """账本条目统一成 {n, data}；老数据（int）自动升级。"""
    cur = book.get(name)
    if isinstance(cur, dict):
        cur.setdefault("n", 0)
        cur.setdefault("data", False)
        book[name] = cur
        return cur
    ent = {"n": int(cur or 0), "data": False}
    book[name] = ent
    return ent


def note(ctx: Any, text: str, *, source: str = "") -> str:
    """后置钩子：识别原语 → 投一条"用它取数据"的高优意图（同步返回提示文本）。"""
    src = str(source or "").lower()
    if src not in EXEC_SOURCES:
        return ""
    hits = detect(text, source=src)
    if not hits:
        return ""
    book = _book(ctx)
    fresh: list[tuple[str, str]] = []
    for name, use in hits:
        ent = _entry(book, name)
        if int(ent["n"]) < MAX_PUSH:
            ent["n"] = int(ent["n"]) + 1
            fresh.append((name, use))
    if not fresh:
        return ""
    with contextlib.suppress(Exception):
        from qsight.core import blackboard as _bb
        from qsight.core.perception import _spawn

        for name, use in fresh:
            _spawn(_bb.publish(
                ctx.store, ctx.task_id,
                f"用已确认的原语 `{name}` 取数据：{use[:120]}",
                priority=88, detail=f"primitive={name}", managed=True))
    name, use = fresh[0]
    return (f"\n\n[原语已确认：{name}] 这不是成果，**用它取到数据才是**。\n"
            f"下一步就做这一件事：{use}\n"
            "拿到目标物（凭据/密钥/敏感数据/检材值）立刻交付（`submit_flag` 或登记凭据）；"
            "拿不到就换下一个读法，别重复同一个请求。")


#: "取到数据"的通用判据（不是只有 flag：凭据/密钥/敏感字段/私有数据都算）
_DATA_SEEN = re.compile(
    r"(flag\{[^}\s]{4,200}\}|"
    r"BEGIN [A-Z ]*PRIVATE KEY|"
    r"\"?(password|passwd|secret|api[_-]?key|access[_-]?token|jwt|session[_-]?id)\"?\s*[:=]\s*\"?[^\s\",}]{6,}|"
    r"\b(uid=\d+\(|root:x:0:0)|"
    r"\bAKIA[0-9A-Z]{12,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.)", re.I)


def data_seen(text: str) -> bool:
    """这段响应里有没有"拿到东西"的客观痕迹（凭据/密钥/私有数据/目标物）。"""
    return bool(_DATA_SEEN.search(str(text or "")))


def mark_data(ctx: Any) -> None:
    """原语真的被用来取到东西了（响应里出现 flag/敏感数据）→ 解除"未取数据"状态。"""
    book = _book(ctx)
    if isinstance(book, dict):
        for name in list(book):
            _entry(book, name)["data"] = True


def unresolved(ctx: Any) -> list[str]:
    """已确认但**还没拿来取数据**的原语（planner 的硬规则依据，docs/137 P0-3）。"""
    book = _book(ctx)
    if not isinstance(book, dict) or not book:
        return []
    out = []
    for name in list(book):
        ent = _entry(book, name)
        if not ent["data"]:
            out.append(name)
    return out


def facts(ctx: Any) -> list[str]:
    """给规划层的客观清单：已经确认过哪些原语、各推过几次、有没有取到数据。"""
    book = _book(ctx)
    if not isinstance(book, dict) or not book:
        return []
    out = []
    for k in list(book):
        ent = _entry(book, k)
        flag = "已取到数据" if ent["data"] else "**尚未取到数据**"
        out.append(f"{k}（推进 {ent['n']} 次，{flag}）")
    return out
