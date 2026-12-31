"""事实的实体索引（docs/119 P2-A）。

问题
----
678 条事实现在都是**纯文本**，planner 只能"读最近 N 条"。想找"关于这台主机的结论"
只能靠关键词猜 —— 于是反复探索同一片区域。

做法
----
1. 写事实时顺手抽出**客观实体**（主机/端口/路径/参数名），存进 `payload.entities`；
2. 查询时用 SQLite 的 `json_each` 按实体反查，而不是 `LIKE` 扫全文。

为什么用模块函数而不是 Store 方法
--------------------------------
`Store` 已经正好 150 个方法（结构棘轮上限），不能再加。这里用 `store._fetchall`
即可，接口稳定。

约定
----
实体统一带类型前缀：`host:10.0.172.16`、`path:/api/run`、`param:userId`。
这样"查这个主机的结论"和"查这个路径的结论"不会互相污染。
"""

from __future__ import annotations

import re
from typing import Any

#: URL 里的 path 要单独抽：`http://h:5000/api/run` 的 `/api/run` 前面是端口数字，
#: 通用 path 规则（负向断言 `(?<![\w:/])`）抽不到 —— review 发现。
_URL = re.compile(r"https?://[^\s'\"<>|;)\]]{6,200}")

#: 实体抽取规则。顺序敏感：先长后短（hostport 要在 ip 之前）。
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hostport", re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b")),
    ("host", re.compile(r"\b((?:[a-zA-Z0-9_\-]+\.)+[a-zA-Z]{2,12})\b")),
    ("ip", re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")),
    ("path", re.compile(r"(?<![\w:/])/((?:[A-Za-z0-9_\-.]+/)*[A-Za-z0-9_\-.]+)")),
    ("param", re.compile(r"[?&]([A-Za-z_][\w]{0,24})=")),
    ("file", re.compile(r"\b([\w\-]{2,40}\.(?:apk|dex|jar|db|sql|zip|tar|gz|json|yml|yaml"
                        r"|conf|ini|env|pem|key|crt|bak|log|py|js|php|java|go))\b")),
)

#: 每个事实最多存几个实体（多了没意义，还占 payload）
MAX_ENTITIES = 8
#: 单个实体最长多少字符
MAX_LEN = 80
#: 这些扩展名看起来像域名，其实是文件名（`InterviewAI.apk` 不是 host —— review 发现）
_FILE_EXTS = {"apk", "dex", "jar", "db", "sql", "zip", "tar", "gz", "json", "yml", "yaml",
              "conf", "ini", "env", "pem", "key", "crt", "bak", "log", "py", "js", "php",
              "java", "go", "txt", "html", "htm", "xml", "sh", "so", "dll", "exe"}


def extract(text: str, *, limit: int = MAX_ENTITIES) -> list[str]:
    """从一段文本里抽客观实体。返回带类型前缀的字符串列表（去重、限量）。"""
    blob = str(text or "")
    if not blob:
        return []
    out: list[str] = []
    seen: set[str] = set()
    # ① 先从 URL 里抽 path（URL 内的路径换用 urlsplit，避免和端口数字打架）
    for m in _URL.finditer(blob):
        try:
            from urllib.parse import urlsplit

            _p = urlsplit(m.group(0)).path
        except Exception:
            continue
        if not _p or _p == "/" or len(_p) > MAX_LEN:
            continue
        key = f"path:{_p}"
        if key not in seen:
            seen.add(key)
            out.append(key)
        if len(out) >= limit:
            return out
    # ② 再走通用规则
    for kind, pat in _RULES:
        for m in pat.finditer(blob):
            val = m.group(0) if kind in {"hostport"} else m.group(1)
            val = str(val).strip().rstrip(".,;:")
            if kind == "path":
                val = "/" + val
            if not val or len(val) > MAX_LEN:
                continue
            # `InterviewAI.apk` / `classes.dex` 会被域名规则误吞，按扩展名排掉
            if kind == "host" and val.rsplit(".", 1)[-1].lower() in _FILE_EXTS:
                continue
            # 明显不是实体的（版本号 1.2.3、纯数字）跳过
            if kind in {"host", "ip"} and val.count(".") and not re.search(r"[a-zA-Z]", val):
                _parts = val.split(".")
                if all(p.isdigit() and int(p) < 256 for p in _parts) and len(_parts) == 4:
                    pass                      # 这是合法 IP，保留
                else:
                    continue
            key = f"{kind}:{val}"
            if key in seen:
                continue
            seen.add(key)
            out.append(key)
            if len(out) >= limit:
                return out
    return out


async def facts_by_entity(store: Any, task_id: str, entity: str, *,
                          limit: int = 12) -> list[dict]:
    """按实体反查事实（用 json_each，不扫全文）。"""
    if not str(entity or "").strip():
        return []
    try:
        return await store._fetchall(
            "SELECT n.id, n.summary, n.created_at FROM exploration_nodes n,"
            " json_each(n.payload, '$.entities') AS e"
            " WHERE n.task_id=? AND n.kind='fact' AND e.value=?"
            " ORDER BY n.id DESC LIMIT ?", (task_id, str(entity), int(limit)))
    except Exception:
        return []


async def top_entities(store: Any, task_id: str, *, limit: int = 10) -> list[tuple[str, int]]:
    """这个任务里出现最多的实体 —— 用来判断"重心在哪"。"""
    try:
        rows = await store._fetchall(
            "SELECT e.value AS v, COUNT(*) AS c FROM exploration_nodes n,"
            " json_each(n.payload, '$.entities') AS e"
            " WHERE n.task_id=? AND n.kind='fact'"
            " GROUP BY e.value ORDER BY c DESC LIMIT ?", (task_id, int(limit)))
    except Exception:
        return []
    return [(str(r["v"]), int(r["c"])) for r in rows]


# --------------------------------------------------------------------------- #
# 事实类型（docs/119 P2-B）
# --------------------------------------------------------------------------- #
#: 事实的粗分类。**自动推断，不让模型填** —— 多一个必填参数就多一次出错机会，
#: 而且模型对"这算哪一类"的判断往往比关键词规则更不稳定。
#: 顺序敏感：先匹配具体的（排除/凭据），再落到宽泛的（接口/配置）。
_FACT_KINDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("exclusion", ("排除", "不可行", "无效", "不存在", "被拒", "走不通", "not found",
                   "不解析", "无法利用", "已否证")),
    ("credential", ("凭据", "密码", "口令", "token", "api_key", "密钥", "session",
                    "登录成功", "认证通过", "jwt")),
    ("endpoint", ("接口", "端点", "endpoint", "/api", "路径", "上传点", "返回 200",
                  "返回200", "路由")),
    ("config", ("配置", "config", "环境变量", "泄露", "备份", "源码", ".env", "硬编码")),
    ("version", ("版本", "version", "build", "型号")),
)


def classify(summary: str, detail: str = "") -> str:
    """给事实粗分类。匹配不到就返回 `observation`（默认类，不做强判定）。"""
    blob = f"{summary or ''} {detail or ''}".lower()
    if not blob.strip():
        return "observation"
    for kind, keys in _FACT_KINDS:
        if any(k.lower() in blob for k in keys):
            return kind
    return "observation"
