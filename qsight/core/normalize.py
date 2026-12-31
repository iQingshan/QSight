"""归一化的**单一来源**（docs/168）：路径骨架 / 意图指纹 / 路径族。

三处原来各写一份（`guards.path_skeleton`、`blackboard.fingerprint`、
`planner_context._family_of`），演化不同步会让"同一件事"在两个闸门里有两种判定。
这里只做纯字符串处理，不依赖任何 store。
"""

from __future__ import annotations

import re
import urllib.parse

#: cp936/UTF-8 混发时常见的噪音字符（历史遗留，保留兼容）
_NOISE = re.compile(r"[\s，。、；：！？,.;:!?（）()\[\]{}'\"`·—\-]+")
_DIGITS = re.compile(r"\d+")
_HOST_PORT = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_PATH = re.compile(r"((?:/[A-Za-z0-9_\-.$~%]+)+)")
_URL_PATH = re.compile(r"https?://[^/\s]+((?:/[A-Za-z0-9_\-.$~%]+)+)")


def path_skeleton(url: str) -> str:
    """把同一路径的编码变体折成同一骨架（`%2e`/`::$DATA`/尾点/尾斜杠/大小写）。"""
    s = str(url or "").strip()
    if not s:
        return ""
    try:
        s = urllib.parse.unquote(urllib.parse.unquote(s))
    except Exception:
        pass
    s = s.split("#", 1)[0].split("?", 1)[0].lower()
    s = s.replace("::$data", "").replace(":$data", "")
    s = re.sub(r"%[0-9a-f]{2}", "", s)
    s = re.sub(r"/{2,}", "/", s)
    s = re.sub(r"/\.(?=/|$)", "", s)
    s = re.sub(r"[/. ]+$", "", s)
    return s


def intent_fingerprint(summary: str) -> str:
    """意图指纹：抹掉措辞差异，只留"动作 + 路径/payload 骨架"。"""
    s = str(summary or "").lower()
    s = re.sub(r"#\d+", "#", s)
    s = _HOST_PORT.sub("<host>", s)
    s = _DIGITS.sub("#", s)
    s = _NOISE.sub("", s)
    return s[:160]


def fingerprint_lite(text: str) -> str:
    """轻量指纹：只抹标点/空白，**保留数字**。

    与 `intent_fingerprint` 的分工：那个是"同一条意图"的强指纹（数字也抹掉，
    免得 `id=1`/`id=2` 被当成两条）；这个是"两段结论在说同一件事吗"的弱指纹，
    数字（端口/数量/版本）恰恰是区分结论的关键，不能抹。
    """
    s = str(text or "").lower()
    return _NOISE.sub("", s)


def hosts_in(text: str) -> list[str]:
    """文本里出现的 host[:port]（IP 形态），用于授权范围校验。"""
    out: list[str] = []
    for m in _HOST_PORT.finditer(str(text or "")):
        h = m.group(0)
        if h not in out:
            out.append(h)
    return out


def family_of(text: str) -> str:
    """路径族：URL 取 path 的前两节（丢掉 host 与具体文件名）。"""
    s = str(text or "")
    m = _URL_PATH.search(s) or _PATH.search(s)
    if not m:
        return ""
    seg = [x for x in m.group(1).split("/") if x][:2]
    return "/" + "/".join(seg) if seg else ""


def skeleton_of_text(text: str) -> str:
    """从一段话里抽出路径骨架（意图文本用）。"""
    m = _PATH.search(str(text or ""))
    return path_skeleton(m.group(1))[:120] if m else ""

#: URL 本体（用于"只从 URL 抽路径"）
_URL = re.compile(r"https?://[^\s'\"<>)]+")
#: 判死清单只接受**像端点**的路径：≥2 段，或带扩展名，或**不像英文词的单词段**
_ENDPOINTISH = re.compile(r"^/(?:[A-Za-z0-9_.$~%-]+/)+[A-Za-z0-9_.$~%-]*$|"
                          r"^/[A-Za-z0-9_.$~%-]+\.[A-Za-z0-9]{1,6}$|"
                          r"^/[A-Za-z0-9_.$~%-]{3,}$")
#: 这些"单词段"是代码/语义词，不是端点（`/abi`、`/false`、`/revert`…）
_NOT_ENDPOINT_WORDS = {
    "abi", "bytecode", "false", "true", "null", "none", "revert", "require", "assert",
    "value", "nonce", "commit", "reveal", "withdraw", "mapping", "struct", "event",
    "ether", "wei", "gwei", "balance", "sender", "caller", "player", "guest", "hash",
    "keccak", "sha256", "signature", "selector", "dispatch", "storage", "slot", "depth",
    "connection", "challenge", "info", "menu", "comment", "note", "initial",
}


def url_skeleton(text: str) -> str:
    """只从 **URL** 里抽路径骨架（docs/186 P1-1）。

    自然语言里的 `源码/ABI`、`true/false`、`challenge/connection` 都是斜杠词，
    不是入口 —— 它们进判死清单后，真实的 `/fund` 端点会被当成"死路"拦掉。
    """
    m = _URL.search(str(text or ""))
    if not m:
        return ""
    tail = m.group(0).split("//", 1)[-1]
    path = "/" + tail.split("/", 1)[1] if "/" in tail else "/"
    return path_skeleton(path)[:120]


def looks_like_endpoint(path: str) -> bool:
    """这条路径像不像真实端点（用于判死清单的准入，docs/186 P1-1）。

    规则：`/a/b`（多段）、`/x.php`（带扩展名）直接算；单段要求 ≥3 字符且
    **不在代码/语义词表**里（`/abi`、`/false`、`/revert` 这类不是端点）。
    """
    p = str(path or "").strip()
    if not p.startswith("/") or len(p) < 2:
        return False
    if not _ENDPOINTISH.match(p):
        return False
    seg = p.strip("/").split("/")[-1].lower()
    if "/" not in p.strip("/") and "." not in seg and seg in _NOT_ENDPOINT_WORDS:
        return False
    return True

#: 可执行/数据文件名（派生去重只看"动哪个文件"）
_FILE = re.compile(r"[\w\-]+\.(?:py|js|ts|sol|sh|ps1|go|rb|php|java|txt|json|ya?ml|"
                   r"html?|zip|tar|apk|jar|bin|elf|so|dll|pcap|log)\b", re.I)
#: 动作词（语义键只取**第一个**命中的动作类）
_ACTION = re.compile(r"(修改|改成|改为|修正|重写|编写|写一个|执行|运行|跑一下|重发|发送|提交|"
                     r"读取|读取并|解析|反汇编|提取|构造|部署|上传|下载|提交|验证|复现|"
                     r"patch|fix|run|exec|deploy|send|read|parse)")
#: 关键参数（值/选择器/调用约定）
_PARAMS = re.compile(r"(value\s*=\s*[\w.]+|callvalue\s*[=!<>]+\s*\w+|0x[0-9a-fA-F]{6,40}|"
                     r"guest\s*=\s*\S+|nonce\s*=\s*\S+|commit\s*=\s*\S+)", re.I)


def semantic_key(text: str) -> str:
    """派生去重的**语义键**：`目标文件/资产 | 动作 | 关键参数`（docs/186 P0-1）。

    文本相似度不可靠（同一动作换个说法就到 0.14），但"动哪个文件 + 做什么 + 关键参数"
    高度稳定 —— 用它挡住"3 条同义意图同时改一个脚本"。
    """
    t = str(text or "")
    target = ""
    m = _FILE.search(t)
    if m:
        target = m.group(0).lower()
    else:
        m2 = _HOST_PORT.search(t) or _URL.search(t)
        if m2:
            target = m2.group(0).lower()
    act = ""
    m3 = _ACTION.search(t)
    if m3:
        act = _ACTION_CLASS.get(m3.group(1), m3.group(1))
    params = "|".join(sorted({x.lower().replace(" ", "") for x in _PARAMS.findall(t)})[:3])
    if not (target or act or params):
        return ""
    return f"{target}|{act}|{params}"[:160]


#: 动作归一（同义动词算一类）
_ACTION_CLASS = {
    "修改": "edit", "改成": "edit", "改为": "edit", "修正": "edit", "重写": "edit",
    "编写": "edit", "写一个": "edit", "patch": "edit", "fix": "edit",
    "执行": "run", "运行": "run", "跑一下": "run", "run": "run", "exec": "run",
    "重发": "send", "发送": "send", "提交": "send", "send": "send", "deploy": "send",
    "部署": "send", "上传": "send", "下载": "send",
    "读取": "read", "读取并": "read", "read": "read", "提取": "read",
    "解析": "parse", "反汇编": "parse", "parse": "parse",
    "构造": "build", "验证": "verify", "复现": "verify",
}


def endpoint_key(method: str, url: str) -> str:
    """统一端点键：`METHOD /path`（**不含 host**，去掉 query/编码变体）。

    格式层失败计数、同族熔断、台账都用同一个键，避免"同一端点两套 key"。
    """
    import urllib.parse

    try:
        sp = urllib.parse.urlsplit(str(url or ""))
        path = sp.path or "/"
        netloc = sp.netloc or ""
    except Exception:                                          # noqa: BLE001
        path, netloc = str(url or ""), ""
    _sk = path_skeleton(path)
    if not str(_sk or "").strip("/"):
        # 裸主机 URL（`https://host` / `https://host/`）没有路径段 —— 之前会被拼成
        # `GET `（空路径），于是**所有主机的裸请求共用同一个形状桶**，8 次后互相拦（docs/218）。
        _sk = f"@{netloc or 'host'}/"
    return f"{str(method or 'GET').upper()} {_sk}"
