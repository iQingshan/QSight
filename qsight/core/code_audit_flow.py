"""通用轻量代码审计：函数/方法索引 → 调用图 → 跨函数污点（request → sink）。

定位（docs/346 §2.6/§3.6）：``source_first`` 能定位 handler/sink/条件分支，但缺
跨函数/跨文件 dataflow/taint、返回值传播、多行上下文、auth/tenant/owner 语义与
可交接的 ``source_map`` 产物。本模块补这一层**轻量静态辅助**，覆盖
Python / Go / Java / JavaScript(TS) / PHP：

1. ``build_index`` / ``analyze``：函数/方法索引（含参数、行范围、路由、装饰器）；
2. 调用图：按名称 + 同文件/同 owner/参数个数启发式解析，记录歧义与未解析；
3. 跨函数污点：request 输入（含 entry 参数）→ 赋值/别名/字符串拼接/格式化 →
   函数参数 → 返回值 → sink（exec / template / sql / file / ssrf / deser）；
4. 清洗/校验条件：``sanitize``/``escape``/regex allowlist/denylist/数值转换等，
   并与 sink 类别关联（例如 ``html.escape`` 不能阻止命令注入）；
5. 访问控制：auth / tenant / owner / permission 的装饰器、注解、条件与 guard 调用；
6. 多行上下文：sink 调用、条件表达式与代码片段均给出 ``file:start-end`` + 上下文行；
7. 返回流：函数 return 的值沿调用点回流调用者，再进入 sink（``via_return``）；
8. ``source_map`` 产物：``to_source_map`` / ``write_source_map`` 输出可交给
   ``source_auditor`` 角色/``source_first`` 使用的结构，兼容 ``entrypoints`` /
   ``sinks`` / ``files`` / ``dataflow`` / ``candidates`` / ``evidence_refs``。

诚实性约束（重要）：
- 全部是**启发式静态候选**，不执行源码、不联网、不引入第三方依赖；
- 输出恒带 ``heuristic=True``、``proof_claimed=False``、
  ``requires_runtime_verification=True``，并且**绝不**宣称已证明漏洞；
- 动态分发、反射、框架魔法、中间件链、运行时拼接、反编译缺失等都会导致漏报/误报；
  候选必须回到源码上下文核对，并用真实请求/运行时证据确认；
- 单文件/少量文件的轻量实现，不建完整 AST/CFG；解析失败一律保守降级为空；
- 不修改 ``task.py`` / ``tools.py``；与 ``source_first`` 的集成是可选的辅助块。

典型用法::

    from qsight.core import code_audit_flow as caf
    res = caf.analyze(workdir="C:/ws/task", brief="源码审计")
    for f in res["candidates"]:
        print(f["sink_category"], f["source"]["ref"], "->", f["sink"]["ref"],
              f["confidence"], f["why"])
    text = caf.render(res, max_chars=1400)            # 给 planner 的紧凑块
    artifact = caf.write_source_map(res, "C:/ws/task/source_map.json")
"""

from __future__ import annotations

import ast
import bisect
import contextlib
import copy
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

__all__ = [
    "VERSION",
    "SCHEMA",
    "SINK_CATEGORIES",
    "LANGUAGES",
    "collect_files",
    "build_index",
    "analyze",
    "analyze_source",
    "to_source_map",
    "write_source_map",
    "render",
    "render_flow",
    "planner_block",
    "format_ref",
]

VERSION = "1.0"
SCHEMA = "qsight.code_audit.source_map.v1"
PLANNER_SCHEMA = "qsight.code_audit.planner_block.v1"

SINK_CATEGORIES = ("exec", "template", "sql", "file", "ssrf", "deser")
LANGUAGES = ("python", "go", "java", "javascript", "php")

_LANG_BY_EXT = {
    ".py": "python",
    ".go": "go",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".php": "php",
}
_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".vscode",
    ".pytest_cache", ".mypy_cache", ".tox", "dist", "build", "coverage", "vendor",
    "target", "bin", "obj", ".next", ".nuxt", "site-packages", "logs", "tmp",
}
_TEST_DIR_HINTS = {"test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures"}

DEFAULT_MAX_FILES = 40
DEFAULT_MAX_BYTES = 200_000
DEFAULT_MAX_FUNCTIONS = 300
DEFAULT_MAX_FLOWS = 80
DEFAULT_MAX_ITERS = 8
MAX_TRAIL = 10

_LIMITATIONS = [
    "启发式静态分析：不是形式化证明，也不是完整 AST/CFG；未执行源码、未联网。",
    "函数/调用解析按名称 + 同文件/同 owner/参数个数近似；反射、动态分发、"
    "回调注册、依赖注入、框架隐式绑定可能漏报或误报。",
    "污点按 may-taint（可能污染）传播，分支/循环/异常路径未做路径敏感；"
    "清洗函数只按名称识别，可能被绕过或误判。",
    "未建模网关/全局中间件/ORM 隐式参数化；auth/tenant/owner 仅报告“在索引代码中"
    "是否观察到”，不代表系统实际缺失。",
    "静态候选 ≠ 漏洞；必须核对源码上下文并用运行时证据确认后才能作为 proof。",
]


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def _iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha1(text: str) -> str:
    return hashlib.sha1(str(text).encode("utf-8", "ignore")).hexdigest()


def _norm_path(p: Any) -> str:
    s = str(p or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _language(path: Any) -> str:
    suffix = Path(str(path or "")).suffix.lower()
    return _LANG_BY_EXT.get(suffix, "")


def format_ref(path: Any, start: int = 0, end: int = 0) -> str:
    """``path:line`` 或 ``path:start-end``。"""
    p = _norm_path(path) or "?"
    s = max(1, int(start or 1))
    e = int(end or 0)
    if e > s:
        return f"{p}:{s}-{e}"
    return f"{p}:{s}"


def _clip(text: Any, limit: int = 200) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s if len(s) <= limit else s[: max(1, limit - 1)] + "…"


def _dedupe(items: Iterable[Any], key: Any = None) -> list[Any]:
    out: list[Any] = []
    seen: set[str] = set()
    for it in items:
        k = key(it) if callable(key) else str(it)
        if k in seen:
            continue
        seen.add(k)
        out.append(it)
    return out


def _first(seq: Any, default: Any = None) -> Any:
    for x in seq or []:
        return x
    return default


def _line_index(text: str) -> list[int]:
    """每行起始字符偏移（0-based 第 0 行从 0 开始）。"""
    starts = [0]
    for m in re.finditer(r"\n", text):
        starts.append(m.end())
    return starts


def _line_of(starts: list[int], offset: int) -> int:
    return bisect.bisect_right(starts, max(0, int(offset)))


def _slice_lines(text: str, line: int, end_line: int | None = None) -> str:
    lines = text.splitlines()
    lo = max(1, int(line or 1))
    hi = min(len(lines), int(end_line or lo))
    return "\n".join(lines[lo - 1:hi])


# --------------------------------------------------------------------------- #
# 文件收集
# --------------------------------------------------------------------------- #
def _coerce_file_entries(files: Any) -> list[dict[str, Any]] | None:
    """把多种 files 形态归一化成 entry 列表；None 表示走 workdir 扫描。"""
    if files is None:
        return None
    if isinstance(files, dict):
        for k in ("files", "entries", "items", "sources", "listing"):
            if k in files and isinstance(files[k], (list, tuple, dict)):
                return _coerce_file_entries(files[k])
        if any(k in files for k in ("path", "name", "filename", "rel_path", "text", "content")):
            return [dict(files)]
        # 映射 {path: text}
        return [{"path": str(k), "text": v} for k, v in files.items() if isinstance(v, str)]
    if isinstance(files, (str, Path)):
        return [{"path": str(files)}]
    if isinstance(files, (list, tuple, set)):
        out: list[dict[str, Any]] = []
        for x in files:
            if isinstance(x, (str, Path)):
                out.append({"path": str(x)})
            elif isinstance(x, dict):
                out.append(dict(x))
        return out
    return []


def collect_files(workdir: Any = None, files: Any = None, *,
                  max_files: int = DEFAULT_MAX_FILES,
                  max_bytes: int = DEFAULT_MAX_BYTES,
                  max_total_bytes: int = 3_000_000) -> list[dict[str, Any]]:
    """读取源码文本（显式 files 优先；否则按扩展名扫描 workdir，跳过依赖/构建目录）。"""
    wd: Path | None = None
    if workdir not in (None, ""):
        with contextlib.suppress(Exception):
            wd = Path(str(workdir)).expanduser().resolve()
            if not wd.is_dir():
                wd = None
    max_files = max(1, int(max_files or DEFAULT_MAX_FILES))
    max_bytes = max(2_000, int(max_bytes or DEFAULT_MAX_BYTES))
    entries = _coerce_file_entries(files)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = 0

    def _add(path: str, text: str, *, explicit: bool = True) -> None:
        nonlocal total
        if len(out) >= max_files or total >= max_total_bytes:
            return
        p = _norm_path(path)
        lang = _language(p)
        if not lang or p in seen:
            return
        if not explicit and len(text) > max_bytes:
            return
        text = text[: max_bytes + 1]
        if len(text) > max_total_bytes - total:
            text = text[: max(0, max_total_bytes - total)]
        if not text.strip():
            return
        seen.add(p)
        total += len(text)
        out.append({"path": p, "text": text, "language": lang, "size": len(text)})

    if entries is not None:
        for e in entries:
            if len(out) >= max_files or total >= max_total_bytes:
                break
            rawp = str(e.get("path") or e.get("rel_path") or e.get("relative_path")
                       or e.get("filename") or e.get("name") or "")
            txt = e.get("text") if isinstance(e.get("text"), str) else e.get("content")
            abs_path: Path | None = None
            if rawp and wd is not None:
                with contextlib.suppress(Exception):
                    cand = Path(rawp.replace("/", os.sep))
                    abs_path = cand if cand.is_absolute() else (wd / cand)
            if not isinstance(txt, str) and abs_path is not None:
                with contextlib.suppress(Exception):
                    if abs_path.is_file() and abs_path.stat().st_size <= max_bytes * 2:
                        txt = abs_path.read_text(encoding="utf-8", errors="ignore")
            if not isinstance(txt, str):
                continue
            p = rawp or (abs_path.name if abs_path is not None else "")
            if wd is not None and abs_path is not None:
                with contextlib.suppress(Exception):
                    p = abs_path.resolve().relative_to(wd).as_posix()
            _add(p, txt, explicit=True)
        return out

    if wd is None:
        return out
    walked = 0
    for root, dirs, names in os.walk(wd):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(names):
            if walked >= max_files * 4 or len(out) >= max_files or total >= max_total_bytes:
                break
            ap = Path(root) / fn
            if _language(fn) == "":
                continue
            try:
                if ap.stat().st_size > max_bytes:
                    continue
                txt = ap.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            walked += 1
            _add(ap.relative_to(wd).as_posix(), txt, explicit=False)
        if walked >= max_files * 4 or len(out) >= max_files or total >= max_total_bytes:
            break
    # 测试/fixture 目录排在后面（同数量级时优先真实业务代码）
    def _rank(item: dict[str, Any]) -> tuple[int, int, str]:
        parts = {p.lower() for p in item["path"].split("/")[:-1]}
        return (1 if parts & _TEST_DIR_HINTS else 0, item["path"].count("/"), item["path"])

    out.sort(key=_rank)
    return out


# --------------------------------------------------------------------------- #
# 词法遮罩（等长：注释/字符串内容 → 空格；保留引号与换行，便于括号匹配）
# --------------------------------------------------------------------------- #
_TRIPLE_QUOTES = ('"""', "'''")


def mask_code(text: str, lang: str) -> str:
    """把注释与字符串内容替换为空格（等长），只留代码结构供括号/关键字扫描。"""
    n = len(text)
    out = list(text)

    def blank(a: int, b: int, *, keep_newlines: bool = True) -> None:
        for k in range(a, min(b, n)):
            if keep_newlines and text[k] in "\r\n":
                continue
            out[k] = " "

    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # 行注释
        if (ch == "/" and nxt == "/") or (ch == "#" and lang in ("python", "php")):
            j = text.find("\n", i)
            if j < 0:
                j = n
            blank(i, j)
            i = j
            continue
        # 块注释
        if ch == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        # 字符串
        if ch in ("'", '"', "`"):
            # 三引号（Python docstring / Java text block）
            triple = text[i:i + 3]
            if triple in _TRIPLE_QUOTES:
                j = text.find(triple, i + 3)
                j = n if j < 0 else j + 3
                blank(i + 3, max(i + 3, j - 3))
                out[i] = ch
                out[min(j - 1, n - 1)] = ch
                i = j
                continue
            # 单行/普通字符串（反引号可能跨行：JS 模板 / Go raw string）
            quote = ch
            j = i + 1
            closed = False
            while j < n:
                c = text[j]
                if c == "\\" and quote != "`":
                    j += 2
                    continue
                if c == "\\" and quote == "`":
                    j += 2
                    continue
                if c == quote:
                    closed = True
                    break
                if c == "\n" and quote != "`":
                    break
                j += 1
            if closed:
                blank(i + 1, j)
                out[i] = quote
                out[j] = quote
                i = j + 1
            else:
                blank(i + 1, j)
                i = j + 1
            continue
        i += 1
    return "".join(out)


def _match_pair(masked: str, open_idx: int, opener: str = "(", closer: str = ")") -> int:
    """在已遮罩文本里匹配成对括号；找不到返回 -1。"""
    if open_idx < 0 or open_idx >= len(masked) or masked[open_idx] != opener:
        return -1
    depth = 0
    for i in range(open_idx, len(masked)):
        c = masked[i]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level(raw: str, masked: str, sep: str = ",") -> list[str]:
    """按顶层分隔符切分（括号/方括号/花括号内的分隔符不切），保留原文。"""
    out: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(masked[: len(raw)]):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        elif c == sep and depth == 0:
            out.append(raw[start:i].strip())
            start = i + 1
    tail = raw[start:].strip()
    if tail or out:
        out.append(tail)
    return [x for x in out if x.strip()]


# --------------------------------------------------------------------------- #
# 调用扫描（非 Python 语言用；Python 调用由 AST 精确给出）
# --------------------------------------------------------------------------- #
_IDENT = r"[A-Za-z_$][\w$]*"
_CHAIN = rf"{_IDENT}(?:\s*(?:\.|->|::|\?\.)\s*{_IDENT})*"
_CALL_RE = re.compile(rf"(?<![\w$])({_CHAIN})\s*\(")
_SEP_RE = re.compile(r"\s*(?:->|::|\?\.)\s*|\s*\.\s*")
_NEW_RE = re.compile(r"\bnew\s+$")

_CONTROL_CALLS = {
    "if", "elif", "else", "elseif", "for", "foreach", "while", "switch", "case",
    "catch", "try", "finally", "return", "throw", "throws", "function", "func",
    "fn", "def", "class", "interface", "enum", "struct", "namespace", "package",
    "import", "using", "with", "do", "typeof", "sizeof", "instanceof", "delete",
    "await", "yield", "new", "super", "this", "self", "synchronized", "assert",
    "when", "match", "loop", "repeat", "select", "go", "defer", "chan", "map",
    "range", "and", "or", "not", "in", "is", "as", "echo", "print", "println",
    "printf", "var", "let", "const", "public", "private", "protected", "static",
    "final", "abstract", "readonly", "export", "default", "async", "template",
}


def _norm_chain(chain: str) -> str:
    c = _SEP_RE.sub(".", str(chain or "").strip())
    c = re.sub(r"\s+", "", c)
    c = re.sub(r"\.{2,}", ".", c)
    return c.strip(".")


def _allowed_keyword_call(low: str, pre_masked: str) -> bool:
    """少数被当作调用保留的关键字形态：new Function(...)、import(...)、assert(...)。"""
    if low == "function" and re.search(r"\bnew\s+$", pre_masked or ""):
        return True
    return low in {"import", "assert"}


def _is_member_chain(chain_raw: str) -> bool:
    c = str(chain_raw or "")
    return "." in c or "->" in c or "::" in c


def _chain_name(chain: str) -> str:
    c = _norm_chain(chain)
    last = c.rsplit(".", 1)[-1]
    last = last.replace("()", "").replace("[]", "")
    return last


def _scan_calls(raw: str, masked: str, lang: str, start: int, end: int,
                line_starts: list[int]) -> list[dict[str, Any]]:
    """扫描 [start, end) 内的函数调用（含嵌套调用），带完整多行参数与行号。"""
    out: list[dict[str, Any]] = []
    for m in _CALL_RE.finditer(masked, start, end):
        chain_raw = m.group(1)
        name = _chain_name(chain_raw)
        low = name.lower()
        pre_m = masked[max(start, m.start(1) - 40):m.start(1)]
        pre_r = raw[max(start, m.start(1) - 100):m.start(1)]
        if (low in _CONTROL_CALLS and not _allowed_keyword_call(low, pre_m)
                and not _is_member_chain(chain_raw)):
            continue
        if re.search(r"\b(?:function|func|fn|def|class|interface|enum|struct|new)\s+$",
                     pre_m):
            # `function foo(` / `func foo(` 是声明；`new Foo(` 保留为调用（构造）
            if not re.search(r"\bnew\s+$", pre_m):
                continue
        open_idx = m.end() - 1
        close_idx = _match_pair(masked, open_idx, "(", ")")
        if close_idx < 0 or close_idx > len(raw):
            continue
        args_raw = raw[open_idx + 1:close_idx]
        args = _split_top_level(args_raw, masked[open_idx + 1:close_idx])
        chain = _norm_chain(chain_raw)
        st = m.start(1)
        line = _line_of(line_starts, st)
        end_line = _line_of(line_starts, close_idx)
        out.append({
            "name": name,
            "chain": chain,
            "chain_raw": chain_raw.strip(),
            "lang": lang,
            "line": line,
            "end_line": end_line,
            "start": st,
            "end": close_idx + 1,
            "open_paren": open_idx,
            "args": args,
            "arg_text": args_raw.strip(),
            "text": raw[st:close_idx + 1],
            "prev_raw": pre_r,
            "prev_masked": pre_m,
            "receiver": _chain_receiver(chain),
            "receiver_raw": pre_r.strip()[-80:],
            "is_new": bool(_NEW_RE.search(pre_m)),
            "file": "",
        })
    return out


def _chain_receiver(chain: str) -> str:
    c = _norm_chain(chain)
    if "." not in c:
        return ""
    return c.rsplit(".", 1)[0]


def _calls_in_expr(expr: str, lang: str) -> list[dict[str, Any]]:
    """在单个表达式里找最外层调用（供污点表达式求值递归用；不含行号语义）。"""
    raw = str(expr or "")
    masked = mask_code(raw, lang)
    calls = []
    for m in _CALL_RE.finditer(masked):
        chain_raw = m.group(1)
        name = _chain_name(chain_raw)
        pre_m = masked[max(0, m.start(1) - 24):m.start(1)]
        if (name.lower() in _CONTROL_CALLS and not _allowed_keyword_call(name.lower(), pre_m)
                and not _is_member_chain(chain_raw)):
            continue
        if re.search(r"\b(?:function|func|fn|def|class|interface|enum|struct)\s+$", pre_m):
            continue
        open_idx = m.end() - 1
        close_idx = _match_pair(masked, open_idx, "(", ")")
        if close_idx < 0:
            continue
        args_raw = raw[open_idx + 1:close_idx]
        args = _split_top_level(args_raw, masked[open_idx + 1:close_idx])
        calls.append({
            "name": name,
            "chain": _norm_chain(chain_raw),
            "chain_raw": chain_raw.strip(),
            "start": m.start(1),
            "end": close_idx + 1,
            "open_paren": open_idx,
            "args": args,
            "arg_text": args_raw.strip(),
            "text": raw[m.start(1):close_idx + 1],
            "prev_raw": raw[max(0, m.start(1) - 80):m.start(1)],
            "is_new": bool(_NEW_RE.search(pre_m)),
            "lang": lang,
            "file": "",
        })
    return calls


def _outermost_calls(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    picked: list[dict[str, Any]] = []
    for c in sorted(calls, key=lambda x: (x["start"], -x["end"])):
        if picked and c["start"] < picked[-1]["end"]:
            continue
        picked.append(c)
    return picked


# --------------------------------------------------------------------------- #
# request 输入模式（source）
# --------------------------------------------------------------------------- #
_SOURCE_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "python": [
        re.compile(
            r"\b(?:flask\.request|request|req)\s*\.\s*(?:args|form|json|values|headers|"
            r"cookies|files|data|query_params|body|GET|POST|COOKIES|META|path_params|"
            r"stream|get_json|get_data|files)\b"
        ),
        re.compile(r"\b(?:request|req)\s*\.\s*(?:args|form|values)\s*\.\s*"
                   r"(?:get|getlist|pop|items|keys|values|to_dict)\b"),
    ],
    "go": [
        re.compile(r"\b(?:r|req|request)\s*\.\s*(?:FormValue|PostFormValue|Form|PostForm|"
                   r"URL|Header|Body|Cookie|MultipartForm|PathValue|RawQuery)\b"),
        re.compile(r"\b(?:r|req|request)\s*\.\s*URL\s*\.\s*(?:Query|Path|RawQuery|Fragment)\b"),
        re.compile(r"\b(?:c|ctx|e|context)\s*\.\s*(?:Query|DefaultQuery|QueryParam|"
                   r"QueryParams|QueryArray|Param|Params|PostForm|DefaultPostForm|"
                   r"GetHeader|GetRawData|ShouldBind\w*|Bind\w*|FormValue|FormFile|"
                   r"Body|Request|Get)\b"),
        re.compile(r"\b(?:mux\.Vars|chi\.URLParam|gin\.Param)\s*\("),
        re.compile(r"\.\s*URL\s*\.\s*Query\s*\(\s*\)\s*\.\s*(?:Get|Has|Encode)\b"),
    ],
    "java": [
        re.compile(
            r"\b\w+\s*\.\s*(?:getParameter|getParameterValues|getParameterMap|"
            r"getQueryString|getInputStream|getReader|getParts|getPart|"
            r"getRequestURI|getRequestURL|getPathInfo|getServletPath|getCookies)\s*\("
        ),
        re.compile(r"\b\w+\s*\.\s*getHeader(?:s)?\s*\("),
        re.compile(r"\b(?:exchange|serverWebExchange)\s*\.\s*getRequest\s*\(\s*\)\s*\.\s*"
                   r"(?:getQueryParams|getHeaders|getBody|getPath)\b"),
        re.compile(r"\bgetQueryParams\s*\("),
        re.compile(r"\b(?:request|req|httpRequest|servletRequest|httpServletRequest)\s*\.\s*"
                   r"(?:getContentType|getLocale|getRequestedSessionId|getSession)\b"),
    ],
    "javascript": [
        re.compile(
            r"\b(?:req|request)\s*\.\s*(?:query|body|params|headers|cookies|"
            r"signedCookies|files?|rawBody|nextUrl|param|get|header)\b"
        ),
        re.compile(r"\b(?:ctx|context)\s*\.\s*(?:query|params|request\s*\.\s*body|"
                   r"request\s*\.\s*headers|request\s*\.\s*query|request\s*\.\s*params|"
                   r"cookies|headers|body)\b"),
        re.compile(r"\bevent\s*\.\s*(?:queryStringParameters|pathParameters|body|headers|"
                   r"multiValueQueryStringParameters)\b"),
        re.compile(r"\bsearchParams\s*\.\s*(?:get|getAll|entries|keys|values)\s*\("),
        re.compile(r"\.\s*nextUrl\s*\.\s*searchParams\b"),
    ],
    "php": [
        re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"),
        re.compile(r"\$_SERVER\s*\[\s*['\"](?:HTTP_[A-Z_]+|REQUEST_URI|QUERY_STRING|"
                   r"PATH_INFO|PHP_SELF|SCRIPT_NAME|REQUEST_METHOD|CONTENT_TYPE)['\"]\s*\]"),
        re.compile(r"\bphp://input\b"),
        re.compile(r"\bfilter_input(?:_array)?\s*\(\s*INPUT_(?:GET|POST|COOKIE|SERVER)\b"),
        re.compile(r"\$\w*request\w*\s*->\s*(?:input|get|query|post|all|only|except|header|"
                   r"cookie|file|route|json|string|integer|boolean|float|date|enum|filled|"
                   r"has|missing|validate|getContent|getInputSource|getQueryString)\b"),
        re.compile(r"\brequest\s*\(\s*\)\s*->\s*(?:input|get|query|post|all|header|cookie|"
                   r"file|route|json|string|integer)\b"),
        re.compile(r"\bRequest::\s*(?:input|get|query|post|all|header|cookie|file|route)\s*\("),
    ],
}


def _find_sources(expr: str, lang: str) -> list[str]:
    """返回表达式里命中的 request 输入片段（去重保序）；字符串/注释字面量内的不算。"""
    raw = str(expr or "")
    masked = mask_code(raw, lang)
    out: list[str] = []
    for pat in _SOURCE_PATTERNS.get(lang, ()):
        for m in pat.finditer(raw):
            st = m.start()
            if st < len(masked) and masked[st] != raw[st]:
                continue  # 位于字符串内容/注释中（遮罩为空格）
            s = m.group(0)
            if s not in out:
                out.append(s)
    return out


def _looks_like_source(expr: str, lang: str) -> bool:
    return bool(_find_sources(expr, lang))


# --------------------------------------------------------------------------- #
# 清洗函数（sanitizer）注册：按 sink 类别生效；只按名称/上下文识别，属启发式
# --------------------------------------------------------------------------- #
def _sanitizer_effect(call: dict[str, Any]) -> list[dict[str, Any]]:
    """识别清洗/转义调用。返回 [{name, strength: weak|strong, for: [sink 类别]}...]。"""
    chain = str(call.get("chain") or "").lower()
    name = str(call.get("name") or "").lower()
    args = str(call.get("arg_text") or "").lower()
    hints = chain + " " + str(call.get("prev_raw") or "").lower()
    out: list[dict[str, Any]] = []

    def add(display: str, strength: str, applies: Iterable[str], reason: str = "") -> None:
        item = {
            "name": display,
            "strength": strength,
            "for": list(applies),
            "reason": reason,
            "ref": "",
        }
        if not any(x["name"] == display and x["for"] == item["for"] for x in out):
            out.append(item)

    # 数值/布尔转换（各类 sink 都阻止任意语法载荷）
    if (name in {"intval", "floatval", "doubleval", "boolval", "parseint", "parsefloat",
                 "number", "atoi", "atol", "atoll", "int", "float", "bool"}
            or chain in {"strconv.atoi", "strconv.parseint", "strconv.parseuint",
                         "strconv.parsefloat", "strconv.parsebool",
                         "integer.parseint", "long.parselong", "double.parsedouble",
                         "float.parsefloat", "boolean.parseboolean",
                         "integer.valueof", "long.valueof", "double.valueof",
                         "decimal.parse", "int.parse", "long.parse", "double.parse"}):
        add("numeric-conversion", "strong", ["*"],
            "数值/布尔转换后无法携带任意命令/SQL/模板语法")
    # 路径 basename / secure_filename
    if (name in {"basename", "secure_filename", "securefilename", "getfilename"}
            or "os.path.basename" in chain or "filepath.base" in chain
            or "path.basename" in chain or "filenameutils.getname" in chain
            or "filenameutils.getbasename" in chain):
        add("basename", "strong", ["file"], "只取文件名，丢弃目录成分（仅对 file sink 有效）")
    # 路径归一化（弱）
    if (name in {"realpath", "normpath", "normalize"} and any(
            k in hints for k in ("path", "realpath", "file", "fs", "pathlib"))
            or "os.path.realpath" in chain or "filepath.clean" in chain
            or "path.normalize" in chain or chain.endswith(".resolve") and "path" in hints):
        add("path-normalization", "weak", ["file"],
            "路径归一化/realpath 可能阻止 ../，但需确认是否在拼接后调用、是否限制根目录")
    # shell 转义
    if (name in {"escapeshellarg", "escapeshellcmd", "shellescape"}
            or "shlex.quote" in chain or "pipes.quote" in chain
            or (name == "quote" and any(k in hints for k in ("shlex", "pipes", "shell")))):
        add("shell-quote", "strong", ["exec"], "shell 参数转义只对命令拼接有效（其他 sink 仍需看）")
    # HTML 转义 / 模板净化
    if ("htmlspecialchars" in chain or "htmlentities" in chain or "html.escape" in chain
            or "htmlutils.htmlescape" in chain or "escapehtml" in chain
            or "escape_html" in chain or "escapeforhtml" in chain or "encodeforhtml" in chain
            or "dompurify" in chain or "bleach.clean" in chain or "markupsafe" in chain
            or name in {"htmlspecialchars", "htmlentities", "htmlescape", "encodeforhtml",
                        "escapehtml", "xss_clean", "xssclean", "sanitizehtml"}):
        add("html-escape", "strong", ["template"], "HTML 转义/净化只对模板/HTML 上下文有效")
    if name in {"strip_tags", "striptags"}:
        add("strip_tags", "weak", ["template"], "strip_tags 在属性/JS 上下文中可绕过")
    # SQL 转义
    if name in {"mysqli_real_escape_string", "mysql_real_escape_string", "mysql_escape_string",
                "pg_escape_string", "pg_escape_literal", "pg_escape_identifier",
                "sqlite_escape_string", "sqlite3_escape_string", "real_escape_string"}:
        add("sql-escape", "strong", ["sql"], "数据库驱动转义（仍建议参数化）")
    if name in {"addslashes", "stripslashes"}:
        add("addslashes", "weak", ["sql"], "addslashes 对宽字节/非 MySQL 场景不可靠")
    if name in {"quote", "escape"} and any(
            k in hints for k in ("pdo", "mysql", "pg", "sql", "db", "connection", "conn")):
        add("sql-quote", "strong", ["sql"], "数据库 quote/escape（需确认 charset/上下文）")
    if name in {"replace", "replaceall", "str_replace", "str_ireplace", "preg_replace"}:
        add("replace-blacklist", "weak", ["exec", "template", "sql", "file"],
            "replace 只删除/替换列举的字面量，黑名单通常可绕过")
    # filter_var：按 FILTER_* 参数粗略判断
    if name == "filter_var":
        if any(k in args for k in ("filter_validate_int", "filter_validate_float",
                                   "filter_validate_bool")):
            add("filter_var", "strong", ["*"], "FILTER_VALIDATE_INT/FLOAT/BOOL 数值化")
        elif "filter_sanitize_number" in args:
            add("filter_var", "strong", ["*"], "FILTER_SANITIZE_NUMBER_* 数值化")
        elif any(k in args for k in ("filter_sanitize_special_chars",
                                     "filter_sanitize_full_special_chars")):
            add("filter_var", "strong", ["template"], "FILTER_SANITIZE_SPECIAL_CHARS 做 HTML 转义")
        elif "filter_validate" in args or "filter_sanitize" in args:
            add("filter_var", "weak", ["*"], "filter_var 视具体 filter 而定，需逐个确认")
        else:
            add("filter_var", "weak", ["*"], "filter_var 视具体 filter 而定，需逐个确认")
    # 通用 sanitize / escape（弱）
    if (name in {"sanitize", "sanitizeinput", "sanitize_input", "sanitizevalue", "clean",
                 "filterinput", "filter_input", "escape", "escapevalue"}
            and not any(x["name"] in {"html-escape", "shell-quote", "sql-quote",
                                      "path-normalization"} for x in out)):
        add("generic-sanitize", "weak", ["*"], "仅按名称识别为通用清洗/转义，需读实现确认强度")
    # 模板/JS 字符串转义
    if name in {"escape_javascript", "escapejavascript", "js_escape", "json_escape"}:
        add("js-escape", "weak", ["template"], "JS/JSON 转义，仅对特定上下文有效")
    return out


def _is_scalar_call(chain: str, name: str) -> bool:
    """返回布尔/计数/比较类结果的调用：不把参数污点当作返回值污点（降低误报）。"""
    c = str(chain or "").lower()
    n = str(name or "").lower()
    if n in {"len", "strlen", "sizeof", "count", "is_numeric", "is_int", "is_integer",
             "is_string", "is_array", "is_bool", "is_null", "is_object", "isinstance",
             "isset", "empty", "array_key_exists", "in_array", "strpos", "str_contains",
             "str_starts_with", "str_ends_with", "hasownproperty", "isnan", "isfinite",
             "array_search", "isvalid", "is_valid", "exists", "contains", "equal",
             "equals", "equalsignorecase", "compareto"}:
        return True
    if c in {"re.match", "re.search", "re.fullmatch", "re.findall", "re.finditer",
             "re.compile", "preg_match", "preg_match_all", "preg_replace",
             "strings.contains", "strings.containsany", "strings.hasprefix",
             "strings.hassuffix", "strings.index", "strings.indexany", "strings.count",
             "strings.equalfold", "regexp.matchstring", "regex.match",
             "number.isinteger", "number.isfinite", "number.isnan", "math.isnan"}:
        return True
    if n in {"test", "match", "matches", "fullmatch", "search", "find"} and any(
            k in c for k in ("regex", "pattern", "matcher", "re.", "regexp", "dp", "reg")):
        return True
    if n in {"startswith", "endswith", "includes", "has", "some", "every", "indexof",
             "test", "matches"} and "." in c:
        return True
    if n in {"startswith", "endswith", "includes"}:
        return True
    return False


# --------------------------------------------------------------------------- #
# sink 识别：exec / template / sql / file / ssrf / deser
# --------------------------------------------------------------------------- #
_DB_HINT_RE = re.compile(
    r"(db|sql|conn|connection|cursor|cur|stmt|statement|pool|client|session|engine|dao|"
    r"repo|repository|orm|model|table|knex|sequelize|prisma|jdbc|template|entitymanager|"
    r"em|tx|wpdb|pdo|mysqli|mysql|postgres|pg|sqlite|querybuilder|qb|clickhouse|store|"
    r"manager|adapter|datasource|datasource|query|hibernate|mapper|mybatis|gorm|bun|"
    r"drizzle|typeorm|mikro|kysely|database|link)"
)
_NON_DB_RECV_RE = re.compile(
    r"^(?:req|request|res|response|reply|ctx|context|event|url|window|document|regex|"
    r"pattern|re|args|params|query|search|router|app|element|form|json|cache|map|set|"
    r"list|array|collection|promise|task|worker|queue|logger|log|console)$"
)


def _args_text(call: dict[str, Any]) -> str:
    return str(call.get("arg_text") or "")


def _arg_at(call: dict[str, Any], idx: int) -> str:
    args = call.get("args") or []
    return args[idx] if 0 <= idx < len(args) else ""


def _sink_matches(call: dict[str, Any]) -> list[dict[str, Any]]:
    """识别一个调用命中的 sink 类别；返回按优先级排列的规则列表。"""
    lang = str(call.get("lang") or "javascript")
    chain = str(call.get("chain") or "").lower()
    raw_chain = str(call.get("chain_raw") or "").lower()
    name = str(call.get("name") or "").lower()
    prev = str(call.get("prev_raw") or "").lower()
    hints = chain + " " + prev
    recv = _chain_receiver(chain)
    argtext = _args_text(call).lower()
    is_new = bool(call.get("is_new"))
    out: list[dict[str, Any]] = []

    def add(cat: str, reason: str, *, indices: Iterable[int] | None = None,
            all_args: bool = False, weak: bool = False) -> None:
        if any(x["category"] == cat for x in out):
            return
        out.append({
            "category": cat,
            "reason": reason,
            "indices": list(indices) if indices is not None else ([0] if not all_args else []),
            "all_args": bool(all_args),
            "weak": bool(weak),
        })

    # ---------------------------- deser ---------------------------- #
    if lang == "python":
        if (re.search(r"(?:^|\.)(?:pickle|cPickle|_pickle|dill|marshal|jsonpickle)\.(?:loads?|decode)\b", chain)
                or re.search(r"(?:^|\.)yaml\.(?:load|unsafe_load|load_all|unsafe_load_all)$", chain)
                or re.search(r"(?:^|\.)(?:joblib|torch|shelve|numpy)\.(?:load|open)$", chain)):
            add("deser", "不安全反序列化（pickle/yaml/marshal/torch 等）", indices=[0])
    elif lang == "go":
        if (("gob" in hints and name in {"decode", "newdecoder"})
                or (name == "decode" and "gob" in prev)
                or re.search(r"(?:^|\.)yaml\.(?:unmarshal|unmarshalstrict)$", chain)):
            add("deser", "gob/yaml 反序列化", indices=[0])
    elif lang == "java":
        if name in {"readobject", "fromxml", "fromxmlstring"}:
            add("deser", "ObjectInputStream/XMLDecoder/XStream 反序列化", indices=[0])
        elif name == "deserialize" and any(k in hints for k in ("xstream", "serial", "yaml", "object")):
            add("deser", "反序列化（XStream/Yaml/SerializationUtils）", indices=[0])
        elif name == "deserializer" or (name == "readvalue" and any(
                k in hints for k in ("objectmapper", "jackson", "yaml", "xmlmapper"))):
            add("deser", "Jackson/YAML readValue（默认类型/多态可能触发 gadget）", indices=[0],
                weak=True)
    elif lang == "javascript":
        if (name in {"unserialize", "unserializejs", "deserialize"}
                or "node-serialize" in hints
                or re.search(r"(?:^|\.)(?:js-yaml|yaml|serialize|cryo|node-serialize)\.(?:load|loadall|parse|unserialize|deserialize)$", chain)
                or (name in {"load", "loadall", "parse"} and any(
                    k in chain for k in ("yaml", "serialize", "cryo")))):
            add("deser", "不安全反序列化（node-serialize/yaml 等）", indices=[0])
    elif lang == "php":
        if name in {"unserialize", "igbinary_unserialize", "yaml_parse", "yaml_parse_file",
                    "wddx_deserialize"}:
            add("deser", "PHP unserialize/YAML 反序列化", indices=[0])

    # ---------------------------- exec ---------------------------- #
    if lang == "python":
        if ((name in {"eval", "exec", "execfile"}
             and chain in {name, "builtins." + name, "__builtin__." + name})
                or (name == "compile" and chain in {"compile", "builtins.compile"})
                or chain in {
                    "os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
                    "os.spawnl", "os.spawnv", "os.execl", "os.execv", "os.execve",
                    "os.execvp", "os.execvpe", "commands.getoutput",
                    "commands.getstatusoutput", "pty.spawn",
                    "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
                }
                or re.match(r"^(?:os|subprocess|asyncio)\.(?:system|popen\d?|spawn\w*|"
                            r"exec\w*|run|call|check_call|check_output|getoutput|"
                            r"getstatusoutput|create_subprocess_\w+)$", chain)
                or (name in {"popen", "check_output", "check_call", "getoutput",
                             "getstatusoutput", "run", "call"} and "subprocess" in hints)):
            add("exec", "命令/代码执行（Python os/subprocess/eval）", all_args=True)
    elif lang == "go":
        if (chain in {"exec.command", "exec.commandcontext", "syscall.exec",
                      "syscall.forkexec", "os.startprocess"}
                or re.search(r"(?:^|\.)exec\.command(?:context)?$", chain)):
            add("exec", "命令执行（os/exec）", all_args=True)
    elif lang == "java":
        if ((name == "exec" and any(k in hints for k in ("runtime", "getruntime")))
                or name == "processbuilder"
                or (name == "start" and "processbuilder" in hints)
                or (name == "evaluate" and any(k in hints for k in ("groovy", "shell", "script")))
                or (name == "eval" and any(k in hints for k in ("scriptengine", "engine",
                                                                 "javascript", "shell")))):
            add("exec", "命令/脚本执行（Runtime.exec/ProcessBuilder/ScriptEngine）", all_args=True)
    elif lang == "javascript":
        if (name in {"execsync", "spawnsync", "execfilesync"}
                or (name in {"spawn", "execfile", "fork"} and (
                    "child_process" in hints or "childprocess" in hints
                    or name in {"spawnsync", "execfilesync"}))
                or (name == "exec" and ("child_process" in hints or "childprocess" in hints
                                        or chain == "exec"))
                or name == "eval"
                or (name == "function" and (is_new or chain == "function"))
                or "vm.runin" in chain):
            add("exec", "命令/代码执行（child_process/eval/new Function/vm）", all_args=True)
    elif lang == "php":
        if name in {"system", "exec", "shell_exec", "passthru", "popen", "proc_open",
                    "pcntl_exec", "assert", "eval", "create_function"}:
            add("exec", "命令/代码执行（PHP system/exec/eval/assert）", all_args=True)
        elif name == "preg_replace" and "/e" in argtext:
            add("exec", "preg_replace /e 代码执行", all_args=True)

    # ---------------------------- sql ---------------------------- #
    if lang == "python":
        if name in {"executemany", "executescript", "executemany", "rawquery", "raw_query"}:
            add("sql", "SQL 执行（cursor/raw query）", indices=[0])
        elif name in {"execute", "executemany"}:
            add("sql", "SQL 执行（execute）", indices=[0])
        elif name in {"query", "raw", "prepare"} and (
                recv == "" or recv in {"this", "self"} or _DB_HINT_RE.search(recv)
                or not _NON_DB_RECV_RE.match(recv)):
            add("sql", "SQL 查询（query/raw/prepare）", indices=[0])
    elif lang == "go":
        if name in {"newraw", "newselect", "newinsert", "newupdate", "newdelete"} and (
                _DB_HINT_RE.search(recv) or recv == ""):
            add("sql", "ORM raw SQL 构建（bun/db.NewRaw 等）", indices=[0])
        elif name in {"query", "queryrow", "querycontext", "queryrowcontext", "exec",
                      "execcontext", "raw", "rawquery", "namedexec", "where"} and (
                _DB_HINT_RE.search(recv) and not _NON_DB_RECV_RE.match(recv)):
            add("sql", "SQL 执行/查询（db.Query/db.Exec/Raw/Where）", indices=[0])
    elif lang == "java":
        if name in {"executequery", "executeupdate", "executelargeupdate",
                    "executestatement", "rawquery", "execsql"}:
            add("sql", "SQL 执行（JDBC/Android）", indices=[0])
        elif name in {"preparestatement", "preparecall", "createnativequery",
                      "createquery", "createsqlquery"}:
            add("sql", "SQL 语句构建（prepare/native query）", indices=[0])
        elif name in {"query", "queryforobject", "queryforlist", "update", "batchupdate",
                      "execute", "selectlist", "selectone", "selectmap"} and (
                _DB_HINT_RE.search(hints) or recv == ""):
            add("sql", "SQL 执行（JdbcTemplate/JPA/MyBatis）", indices=[0])
    elif lang == "javascript":
        if name in {"$queryrawunsafe", "$executerawunsafe"} or "$queryrawunsafe" in chain \
                or "$executerawunsafe" in chain:
            add("sql", "Prisma unsafe raw SQL", indices=[0])
        elif name in {"whereraw", "selectraw", "orderbyraw", "havingraw", "fromraw",
                      "orwhereraw", "andwhereraw", "raw"}:
            if name == "raw" and not (_DB_HINT_RE.search(hints) or recv in {"", "this", "db"}):
                pass
            else:
                add("sql", "SQL 原始片段（Raw/WhereRaw）", indices=[0])
        elif name in {"literal"} and any(k in hints for k in ("sequelize", "typeorm", "knex")):
            add("sql", "SQL 原始字面量（sequelize.literal 等）", indices=[0])
        elif name in {"query", "execute", "prepare"} and (
                recv == "" or recv in {"this", "that", "db"}
                or (_DB_HINT_RE.search(recv) and not _NON_DB_RECV_RE.match(recv))
                or raw_chain.startswith("this.")):
            add("sql", "SQL 执行（query/execute）", indices=[0])
        elif name == "exec" and _DB_HINT_RE.search(recv) and not _NON_DB_RECV_RE.match(recv):
            add("sql", "SQL 执行（db.exec）", indices=[0])
    elif lang == "php":
        if name in {"mysqli_query", "mysql_query", "mysql_db_query", "pg_query",
                    "pg_query_params", "pg_send_query", "sqlite_query", "sqlite_exec",
                    "sqlite3_exec", "mssql_query", "db2_exec", "oci_parse"}:
            add("sql", "SQL 执行（mysqli/pg/sqlite）", indices=[0])
        elif name in {"whereraw", "selectraw", "orderbyraw", "havingraw", "fromraw",
                      "orwhereraw"}:
            add("sql", "SQL 原始片段（Laravel Query Builder）", indices=[0])
        elif name in {"get_results", "get_row", "get_var", "get_col"} and "wpdb" in recv:
            add("sql", "WordPress wpdb 查询", indices=[0])
        elif name in {"query", "exec", "prepare", "unprepared", "statement", "raw",
                      "select", "insert", "update", "delete"} and (
                _DB_HINT_RE.search(hints) or recv in {"", "this"}
                or raw_chain.startswith("this.") or "::" in raw_chain):
            add("sql", "SQL 执行/查询（PDO/DB/Query Builder）", indices=[0])
    if not out and re.search(
            r"\b(?:select\b[\s\S]{1,400}?\bfrom|insert\s+into|update\s+[`\"\w.]+\s+set|"
            r"delete\s+from|drop\s+table|alter\s+table|union\s+select)\b", argtext
    ) and re.search(r"(db|sql|query|execute|exec|raw|statement|select|insert|update|"
                    r"delete|prepare|where|find|fetch)", chain):
        add("sql", "参数文本包含 SQL 语句", indices=[0])

    # ---------------------------- template ---------------------------- #
    if lang == "python":
        if (chain in {"render_template_string", "flask.render_template_string",
                      "render_template", "flask.render_template",
                      "django.template.loader.render_to_string", "mark_safe",
                      "django.utils.safestring.mark_safe", "markupsafe.markup"}
                or name in {"render_template_string", "render_template", "mark_safe"}):
            add("template", "服务端模板渲染/标记安全（SSTI/XSS）", all_args=True)
        elif (name in {"template", "from_string"} and any(
                k in hints for k in ("jinja", "mako", "django", "template", "env"))) \
                or chain.startswith(("jinja2.template", "mako.template", "django.template")) \
                or chain in {"template", "jinja2.template", "mako.template", "django.template"}:
            add("template", "模板构造（jinja2/mako/django Template）", all_args=True)
        elif name == "render" and (any(k in recv for k in ("template", "tmpl", "tpl", "env"))
                                   or "template" in hints):
            add("template", "模板渲染（.render）", all_args=True)
    elif lang == "go":
        if chain.startswith("template.") and name in {"html", "js", "url", "css", "htmlattr",
                                                      "jse", "srcset"}:
            add("template", "Go template.HTML/JS/URL 等绕过自动转义（XSS）", all_args=True)
        elif name in {"parse", "parsefiles", "parseglob", "must", "new"} and "template" in hints:
            add("template", "Go 模板解析（text/template/html/template）", all_args=True)
        elif name in {"execute", "executetemplate"} and any(
                k in hints for k in ("template", "tmpl", "tpl", "template.new")):
            add("template", "Go 模板执行（模板数据/模板名可控时 XSS/SSTI）", all_args=True)
    elif lang == "java":
        if (name in {"parseexpression", "processtemplate", "mergetemplate", "createtemplate",
                     "process", "render", "evaluate", "getvalue", "compile"}
                and any(k in hints for k in ("template", "thymeleaf", "freemarker", "velocity",
                                             "spel", "expression", "mvel", "ognl", "mustache",
                                             "handlebars", "engine", "view", "parser"))):
            add("template", "表达式/模板求值（SpEL/Freemarker/Velocity/Thymeleaf）", all_args=True)
        elif name in {"parseexpression", "evaluate", "process"} and "expression" in hints:
            add("template", "表达式/模板求值", all_args=True)
    elif lang == "javascript":
        if name in {"renderstring", "renderfile"}:
            add("template", "模板渲染（renderString/renderFile）", all_args=True)
        elif name in {"compile", "template"} and any(
                k in hints for k in ("ejs", "pug", "handlebars", "hbs", "nunjucks", "mustache",
                                     "twig", "lodash", "underscore", "engine")):
            add("template", "模板编译（ejs/pug/handlebars/nunjucks/lodash.template）", all_args=True)
        elif name == "render" and (recv in {"res", "response", "reply", "ctx", "app", "router"}
                                   or any(k in hints for k in ("ejs", "pug", "handlebars",
                                                                "nunjucks", "mustache", "twig"))):
            add("template", "服务端模板渲染（res.render 等）", all_args=True)
    elif lang == "php":
        if name == "createtemplate":
            add("template", "Twig createTemplate（SSTI）", all_args=True)
        elif name in {"render", "display", "fetch", "compile"} and any(
                k in hints for k in ("twig", "template", "smarty", "blade", "mustache",
                                     "handlebars", "view", "engine")):
            add("template", "模板渲染（Twig/Smarty/Blade）", all_args=True)

    # ---------------------------- ssrf ---------------------------- #
    if lang == "python":
        if (re.match(r"^(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|"
                     r"request|stream)$", chain)
                or chain in {"urllib.request.urlopen", "urllib.request.urlretrieve",
                             "urllib.urlopen", "urllib2.urlopen", "urllib3.request",
                             "socket.create_connection", "http.client.httpconnection",
                             "http.client.httpsconnection", "aiohttp.clientrequest"}
                or name in {"urlopen", "urlretrieve"}
                or re.search(r"(?:requests|httpx)\.(?:Session|Client)\(\)\.(?:get|post|"
                             r"put|patch|delete|head|request)$", chain)
                or (name in {"get", "post", "request"} and "aiohttp" in hints)):
            add("ssrf", "服务端 HTTP 请求（requests/httpx/urllib/socket）", indices=[0])
    elif lang == "go":
        if (chain in {"http.get", "http.post", "http.head", "http.postform",
                      "http.newrequest", "http.newrequestwithcontext",
                      "fasthttp.get", "fasthttp.post", "http.defaultclient.get",
                      "http.defaultclient.post", "http.defaultclient.do"}
                or (name in {"get", "post", "head", "do", "request"} and any(
                    k in recv for k in ("http", "client", "resty", "fasthttp")))
                or (name == "do" and "http" in hints)):
            idx = 1 if name == "newrequest" else (2 if name == "newrequestwithcontext" else 0)
            add("ssrf", "服务端 HTTP 请求（net/http/client）", indices=[idx])
    elif lang == "java":
        if (name in {"openconnection", "openstream"}
                or (name == "connect" and any(k in hints for k in ("url", "http", "jsoup",
                                                                    "okhttp")))
                or (name in {"send", "sendasync"} and any(
                    k in hints for k in ("httpclient", "httprequest", "okhttp", "client")))
                or (name in {"getforobject", "getforentity", "postforobject", "postforentity",
                             "exchange", "headforheaders", "patchforobject", "delete"}
                    and any(k in hints for k in ("resttemplate", "restclient", "webclient")))
                or (name in {"uri", "retrieve"} and "webclient" in hints)
                or (name == "newcall" and "okhttp" in hints)
                or (name == "connect" and "jsoup" in hints)
                or (name in {"get", "post"} and "webclient" in hints)):
            add("ssrf", "服务端 HTTP 请求（URL/RestTemplate/HttpClient/OkHttp）", indices=[0])
    elif lang == "javascript":
        if (name == "fetch"
                or name in {"axios", "got", "needle", "superagent", "undici"}
                or (name in {"get", "post", "put", "patch", "delete", "head", "options",
                             "request", "stream"} and re.match(
                    r"^(?:axios|got|superagent|needle|undici|node-fetch|request|http|https)"
                    r"(?:\.|$)", chain))
                or (name == "open" and "xmlhttprequest" in hints)):
            add("ssrf", "服务端 HTTP 请求（fetch/axios/http.request）", indices=[0])
    elif lang == "php":
        if name == "curl_init":
            add("ssrf", "cURL 请求（curl_init URL）", indices=[0])
        elif name == "curl_setopt" and "curlopt_url" in argtext:
            add("ssrf", "cURL 请求（curl_setopt CURLOPT_URL）", indices=[2])
        elif name in {"fsockopen", "pfsockopen", "stream_socket_client"}:
            add("ssrf", "原始 socket 连接（fsockopen/stream_socket_client）", indices=[0])
        elif name in {"wp_remote_get", "wp_remote_post", "wp_remote_request"}:
            add("ssrf", "WordPress HTTP API（wp_remote_*）", indices=[0])

    # ---------------------------- file ---------------------------- #
    if lang == "python":
        if ((name == "open" and (chain in {"open", "io.open", "codecs.open", "builtins.open"}
                                 or "path" in hints or "file" in hints))
                or chain in {"os.open", "os.remove", "os.unlink", "os.rename", "os.replace",
                             "os.rmdir", "os.mkdir", "os.makedirs", "shutil.copy",
                             "shutil.copyfile", "shutil.copy2", "shutil.copytree",
                             "shutil.move", "shutil.rmtree", "flask.send_file",
                             "flask.send_from_directory", "starlette.responses.fileresponse",
                             "fastapi.responses.fileresponse", "django.http.fileresponse"}
                or name in {"send_file", "send_from_directory", "filresponse", "fileresponse",
                            "read_text", "read_bytes", "write_text", "write_bytes"}):
            if name in {"send_from_directory", "shutil.copy", "shutil.copyfile",
                        "shutil.copy2", "shutil.move", "shutil.copytree", "os.rename",
                        "os.replace"}:
                add("file", "文件读取/写入/移动（两端路径均可能可控）", all_args=True)
            else:
                add("file", "文件读取/写入（open/send_file/Path.read_text 等）", indices=[0])
    elif lang == "go":
        if chain in {"os.open", "os.openfile", "os.readfile", "os.writefile", "os.create",
                     "os.remove", "os.removeall", "os.rename", "os.mkdir", "os.mkdirall",
                     "os.readdir", "ioutil.readfile", "ioutil.writefile", "ioutil.readdir",
                     "ioutil.tempfile", "syscall.open", "filepath.walk", "filepath.walkdir"}:
            if name in {"rename"}:
                add("file", "文件移动/重命名（os.Rename）", all_args=True)
            else:
                add("file", "文件读取/写入（os.ReadFile/Open 等）", indices=[0])
        elif chain == "http.servefile":
            add("file", "http.ServeFile 文件服务（路径可控时任意文件读取）", indices=[2])
        elif name in {"file", "fileattachment", "saveuploadedfile", "servefile"} and any(
                k in recv for k in ("c", "ctx", "gin", "echo", "fiber", "context")):
            add("file", "Web 框架文件响应/保存（c.File 等）", all_args=True)
    elif lang == "java":
        if name in {"fileinputstream", "fileoutputstream", "filereader", "filewriter",
                    "randomaccessfile"}:
            add("file", "文件流读取/写入（FileInputStream/FileReader 等）", indices=[0])
        elif name in {"readallbytes", "readstring", "readalllines", "write", "writestring",
                      "newinputstream", "newoutputstream", "newbufferedreader",
                      "newbufferedwriter", "lines", "copy", "delete", "deleteifexists",
                      "move", "list", "walk", "readattributes"} and "files" in hints:
            if name in {"copy", "move"}:
                add("file", "文件复制/移动（Files.copy/move）", all_args=True)
            else:
                add("file", "文件读写（java.nio.file.Files）", indices=[0])
        elif name in {"readfiletostring", "readfiletobytearray", "copyfile", "writebytearraytofile",
                      "write", "writestringtofile"} and "fileutils" in hints:
            add("file", "Apache Commons FileUtils 文件读写", all_args=True)
        elif name in {"getresourceasstream", "getresource", "getfile"} and any(
                k in hints for k in ("classloader", "classpath", "servletcontext", "resource",
                                     "resourceutils", "classpathresource")):
            add("file", "classpath/servlet 资源读取（路径可控时任意文件读取）", indices=[0])
        elif name in {"classpathresource", "filesystemresource", "urlresource"}:
            add("file", "Spring Resource 构造（路径可控时任意文件读取）", indices=[0])
    elif lang == "javascript":
        if re.match(r"^(?:node:)?(?:fs|fs/promises|promises)(?:\.|$)", chain) and name in {
                "readfile", "readfilesync", "writefile", "writefilesync", "createreadstream",
                "createwritestream", "open", "opensync", "unlink", "unlinksync", "rm",
                "rmsync", "readdir", "readdirsync", "copyfile", "copyfilesync", "rename",
                "renamesync", "stat", "lstat", "access", "appendfile", "appendfilesync",
                "mkdtemp"}:
            if name in {"copyfile", "copyfilesync", "rename", "renamesync"}:
                add("file", "文件复制/重命名（fs 两段路径均可能可控）", all_args=True)
            else:
                add("file", "文件读写（fs.*）", indices=[0])
        elif name in {"readfile", "readfilesync", "writefile", "writefilesync",
                      "createreadstream", "createwritestream", "readdir", "readdirsync"}:
            add("file", "文件读写（fs.* 解构调用）", indices=[0])
        elif name in {"sendfile", "download"} and (recv in {"res", "reply", "response", "ctx",
                                                            "app"} or "sendfile" in chain):
            add("file", "文件响应（res.sendFile/download）", indices=[0])
        elif name in {"require", "import"}:
            add("file", "动态加载（require/import 路径可控时 LFI）", indices=[0])
    elif lang == "php":
        if name in {"file_get_contents", "file_put_contents", "fopen", "readfile", "file",
                    "include", "require", "include_once", "require_once", "unlink", "copy",
                    "rename", "move_uploaded_file", "glob", "scandir", "opendir",
                    "parse_ini_file", "simplexml_load_file", "zip_open", "gzopen",
                    "readgzfile", "show_source", "highlight_file", "splfileobject"}:
            if name in {"copy", "rename", "move_uploaded_file"}:
                add("file", "文件复制/移动（PHP copy/rename）", all_args=True)
            else:
                add("file", "文件读写/包含（PHP file_get_contents/fopen/include 等）",
                    indices=[0])
            # URL 形式的路径 → 同时视为 SSRF；让 ssrf 规则优先
            if name in {"file_get_contents", "fopen", "readfile", "file", "gzopen",
                        "simplexml_load_file"} and re.search(
                    r"(?:https?://|ftp://|php://filter|(?:\b|[\$'\"])(?:url|uri|endpoint|"
                    r"host|remote|link|target)\b)", argtext):
                add("ssrf", "file_get_contents/fopen 等接受 URL（SSRF/任意文件读取）", indices=[0])

    # 去重 & 排序：ssrf 在 file 之前（仅对 file_* 这种两义函数）；其余按上面的添加顺序
    order = {c: i for i, c in enumerate(("deser", "exec", "sql", "template", "ssrf", "file"))}
    out.sort(key=lambda x: order.get(x["category"], 99))
    return out


def _is_html_dom_sink(chain: str, name: str) -> bool:
    n = str(name or "").lower()
    return n in {"innerhtml", "outerhtml", "insertadjacenthtml", "document.write",
                 "dangerouslysetinnerhtml"}


# --------------------------------------------------------------------------- #
# 参数 / 路由 / 注解 小工具
# --------------------------------------------------------------------------- #
_NON_PARAM_NAMES = {"self", "cls", "this", "$this", "super"}
_CONTEXT_PARAM_NAMES = {
    "self", "cls", "request", "req", "res", "response", "reply", "ctx",
    "context", "next", "db", "session", "conn", "cursor", "logger", "log", "app",
    "router", "event", "args", "kwargs", "principal", "authentication", "model",
    "requestcontext", "servletrequest", "httpservletrequest", "httpservletresponse",
    "responsewriter", "writer", "reader",
    "$request", "$req", "$response", "$requestcontext", "$ctx", "$this",
}
_NUMERIC_TYPE_RE = re.compile(
    r"\b(?:int|integer|long|short|byte|float|double|bool|boolean|number|bigint|"
    r"decimal|uint|uint32|uint64|int32|int64|float32|float64|size_t|date|"
    r"datetime|timestamp|uuid|request|response|httprequest|httpservletrequest|"
    r"httpservletresponse|responsewriter|context|gincontext|echocontext|fiberctx|"
    r"model|principal|authentication|bindingresult|errors?)\b",
    re.I,
)


def _strip_annotations(seg: str) -> str:
    return re.sub(r"@\w+(?:\([^)]*\))?", " ", str(seg or ""))


def _split_top_level_pos(raw: str, masked: str, sep: str = ",",
                         angle: bool = False) -> list[tuple[str, int, int]]:
    """按顶层分隔符切分，返回 (text, start, end)（相对 raw 的下标）。"""
    out: list[tuple[str, int, int]] = []
    depth = 0
    angle_depth = 0
    start = 0
    n = min(len(raw), len(masked))
    for i in range(n):
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        elif angle and c == "<" and depth == 0:
            angle_depth += 1
        elif angle and c == ">" and depth == 0 and angle_depth > 0:
            angle_depth -= 1
        elif c == sep and depth == 0 and angle_depth == 0:
            out.append((raw[start:i].strip(), start, i))
            start = i + 1
    out.append((raw[start:].strip(), start, len(raw)))
    return out


def _split_params_raw(params_raw: str, lang: str) -> list[tuple[str, int, int]]:
    raw = str(params_raw or "")
    if not raw.strip():
        return []
    masked = mask_code(raw, lang)
    parts = _split_top_level_pos(raw, masked, ",", angle=(lang == "java"))
    return [p for p in parts if p[0].strip()]


def _param_type_default(seg: str, lang: str, name: str) -> tuple[str, str]:
    """粗略提取参数类型与默认值（仅用于展示/entry 参数判定）。"""
    typ = ""
    default = ""
    s = _strip_annotations(seg).strip()
    if lang == "php":
        m = re.match(r"^(?P<typ>[?\\A-Za-z_][\w\\|]*)?\s*(?P<rest>.*)", s)
        return (m.group("typ") or "", default)
    if lang == "python":
        # name: type = default
        m = re.match(r"^[A-Za-z_]\w*\s*:\s*(?P<typ>[^=]+?)(?:\s*=\s*(?P<def>.+))?$", s)
        if m:
            typ = m.group("typ").strip()
            default = (m.group("def") or "").strip()
        else:
            m = re.match(r"^[A-Za-z_]\w*\s*=\s*(?P<def>.+)$", s)
            if m:
                default = m.group("def").strip()
        return typ, default
    # 顶层 = 默认值（排除 == / => / 比较）
    eq = re.search(r"(?<![=!<>+\-*/%&|^])=(?![=>])", mask_code(s, lang))
    if eq:
        default = s[eq.end():].strip()
        s = s[:eq.start()].strip()
    if lang == "javascript":
        m = re.match(r"^(?:\.\.\.)?[A-Za-z_$][\w$]*\s*:\s*(?P<typ>.+)$", s)
        if m:
            typ = m.group("typ").strip()
        return typ, default
    if lang == "java":
        clean = s
        m = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", clean)
        name2 = m.group(1) if m else name
        before = clean[:m.start()].strip() if m else ""
        typ = re.sub(r"\bfinal\b", "", before).strip()
        return typ, default
    if lang == "go":
        toks = s.split()
        if len(toks) >= 2:
            typ = " ".join(toks[1:])
        return typ, default
    return typ, default


def _parse_param_records(params_raw: str, lang: str) -> list[dict[str, Any]]:
    """非 Python 参数解析：返回 [{name, raw, type, default}]。"""
    out: list[dict[str, Any]] = []
    for seg, _a, _b in _split_params_raw(params_raw, lang):
        raw = seg.strip()
        if not raw:
            continue
        name = ""
        if lang == "php":
            m = re.search(r"\$([A-Za-z_]\w*)", raw)
            name = "$" + m.group(1) if m else ""
        elif lang == "go":
            clean = raw.strip()
            toks = clean.split()
            if len(toks) == 1:
                # 只有类型（未命名参数）
                if re.match(r"^(?:\*|\[\]|map\[|func\(|chan\s|interface\{|\.\.\.)", toks[0]) or \
                        toks[0] in {"string", "int", "int64", "int32", "bool", "error", "byte",
                                    "rune", "float64", "float32", "uint", "uint64", "any",
                                    "interface{}"}:
                    continue
                name = toks[0]
            else:
                name = toks[0].lstrip("*")
                if name == "..." or name.startswith("..."):
                    name = name[3:]
                # 形如 `a, b string` 被拆开后段 "b string"：首 token 即名字
        elif lang == "java":
            clean = _strip_annotations(raw).strip()
            clean = re.sub(r"\bfinal\b", " ", clean)
            clean = re.sub(r"\.\.\.", " ", clean)
            m = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", clean)
            name = m.group(1) if m else ""
        elif lang == "javascript":
            clean = raw.strip()
            if clean.startswith("..."):
                clean = clean[3:].strip()
            if clean.startswith("{") or clean.startswith("["):
                inner = clean[1:clean.rfind("}") if clean.startswith("{") else clean.rfind("]")]
                for piece in [x.strip() for x in inner.split(",") if x.strip()]:
                    piece = piece.split("=")[0].split(":")[-1].strip()
                    if re.match(r"^[A-Za-z_$][\w$]*$", piece):
                        out.append({"name": piece, "raw": raw, "type": "", "default": ""})
                continue
            m = re.match(r"^([A-Za-z_$][\w$]*)", clean)
            name = m.group(1) if m else ""
        else:
            m = re.match(r"^([A-Za-z_$][\w$]*)", raw)
            name = m.group(1) if m else ""
        if not name or name in {"_", "var", "let", "const"}:
            continue
        if any(x["name"] == name for x in out):
            continue
        typ, default = _param_type_default(raw, lang, name)
        out.append({"name": name, "raw": raw, "type": typ, "default": default})
    return out


def _param_names(params: list[dict[str, Any]], *, lang: str = "") -> list[str]:
    names: list[str] = []
    for p in params:
        n = str(p.get("name") or "")
        if not n or n in _NON_PARAM_NAMES:
            continue
        names.append(n)
    return names


def _entry_param_skip(param: dict[str, Any], lang: str) -> bool:
    """entry 参数是否不应被当作 request 输入（上下文/数值/框架对象）。"""
    name = str(param.get("name") or "").lower()
    typ = str(param.get("type") or "").lower()
    if name in _CONTEXT_PARAM_NAMES:
        return True
    if typ and _NUMERIC_TYPE_RE.search(typ):
        return True
    if lang == "python" and typ in {"request", "response", "dbsession", "session", "asyncsession"}:
        return True
    return False


def _parse_annotations(text: str) -> list[str]:
    return [m.group(0) for m in re.finditer(r"@\w+(?:\([^)]*\))?", str(text or ""))]


def _extract_path_string(text: str) -> str:
    m = re.search(r"['\"]([^'\"]+)['\"]", str(text or ""))
    return m.group(1) if m else ""


def _route_from_python_decorators(decorators: list[str], path: str, starts: list[int],
                                  line: int) -> dict[str, Any] | None:
    for dec in decorators:
        d = str(dec or "").strip()
        m = re.search(r"(?:^|\.)(route|get|post|put|patch|delete|websocket|api_route)\s*\((.*)\)\s*$",
                      d, re.S)
        if not m:
            continue
        verb = m.group(1).lower()
        args = m.group(2)
        rpath = _extract_path_string(args)
        if not rpath:
            continue
        if verb in {"route", "api_route"}:
            methods = [x.upper() for x in re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                                                      args, re.I)]
            if not methods:
                methods = ["GET"]
        else:
            methods = [verb.upper()]
        rpath = rpath if rpath.startswith("/") else "/" + rpath
        return {"method": methods[0], "methods": methods, "path": rpath,
                "ref": format_ref(path, line), "line": line, "source": "decorator"}
    return None


def _route_from_java_annotations(annotations: list[str], class_prefix: str,
                                 path: str, line: int) -> dict[str, Any] | None:
    for ann in annotations:
        m = re.search(r"@(\w+)(?:\((.*?)\))?\s*$", str(ann or "").strip(), re.S)
        if not m:
            continue
        aname = m.group(1).lower()
        args = m.group(2) or ""
        methods: list[str] = []
        if aname in {"getmapping", "get"}:
            methods = ["GET"]
        elif aname in {"postmapping", "post"}:
            methods = ["POST"]
        elif aname in {"putmapping", "put"}:
            methods = ["PUT"]
        elif aname in {"deletemapping", "delete"}:
            methods = ["DELETE"]
        elif aname in {"patchmapping", "patch"}:
            methods = ["PATCH"]
        elif aname in {"requestmapping", "path"}:
            methods = [x.upper() for x in re.findall(r"RequestMethod\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)", args)]
            if not methods:
                methods = ["GET"]
        else:
            continue
        rpath = _extract_path_string(args)
        if not rpath:
            rpath = ""
        if class_prefix and rpath:
            rpath = class_prefix.rstrip("/") + "/" + rpath.lstrip("/")
        rpath = rpath if rpath.startswith("/") else "/" + rpath
        return {"method": methods[0], "methods": methods, "path": rpath,
                "ref": format_ref(path, line), "line": line, "source": "annotation"}
    return None


def _fn_id(path: str, line: int, qualname: str, taken: set[str]) -> str:
    base = f"{path}:{line}:{qualname}"
    fid = base
    i = 2
    while fid in taken:
        fid = f"{base}#{i}"
        i += 1
    taken.add(fid)
    return fid


def _new_fn(path: str, lang: str, *, name: str, qualname: str, owner: str,
            kind: str, line: int, end_line: int, params: list[dict[str, Any]],
            params_raw: str, decorators: list[dict[str, Any]] | None = None,
            route: dict[str, Any] | None = None, is_entry: bool = False,
            body_start: int = 0, body_end: int = 0,
            body_start_line: int = 0, is_method: bool = False) -> dict[str, Any]:
    return {
        "id": "",  # 稍后统一分配
        "name": name,
        "qualname": qualname or name,
        "owner": owner or "",
        "file": path,
        "lang": lang,
        "kind": kind,
        "line": int(line),
        "start_line": int(line),
        "end_line": int(max(line, end_line)),
        "params": params,
        "param_names": _param_names(params),
        "params_raw": params_raw,
        "decorators": decorators or [],
        "route": route,
        "is_entry": bool(is_entry or route),
        "is_method": bool(is_method),
        "body_start": int(body_start),
        "body_end": int(body_end),
        "body_start_line": int(body_start_line or line),
        "calls": [],
        "returns": [],
        "assignments": [],
        "conditions": [],
        "access_checks": [],
        "source_hints": [],
        "callees": [],
        "callers": [],
        "return_tainted": False,
        "_route_guards": [],
        "_form": "text",
    }


# --------------------------------------------------------------------------- #
# Python AST 提取
# --------------------------------------------------------------------------- #
_PY_POSITIONAL = (ast.PosOnlyArg if hasattr(ast, "PosOnlyArg") else ast.arg, ast.arg)


def _seg(text: str, node: Any) -> str:
    try:
        s = ast.get_source_segment(text, node)
        if s:
            return s
    except Exception:
        pass
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _ast_chain(node: Any) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _ast_chain(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        base = _ast_chain(node.func)
        return f"{base}()" if base else ""
    if isinstance(node, ast.Subscript):
        base = _ast_chain(node.value)
        return f"{base}[]" if base else ""
    if isinstance(node, ast.Await):
        return _ast_chain(node.value)
    if isinstance(node, ast.Constant):
        return ""
    return ""


def _py_call_chain_name(node: Any) -> tuple[str, str]:
    if isinstance(node, ast.Attribute):
        return _ast_chain(node.value), node.attr
    if isinstance(node, ast.Name):
        return "", node.id
    return _ast_chain(node), ""


def _py_target_keys(node: Any) -> list[str]:
    """赋值目标的变量键（dot 路径 + 末段属性；数组下标取基变量）。"""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: list[str] = []
        for e in node.elts:
            out.extend(_py_target_keys(e))
        return out
    if isinstance(node, ast.Starred):
        return _py_target_keys(node.value)
    if isinstance(node, ast.Attribute):
        keys = [f"{_ast_chain(node.value)}.{node.attr}".strip(".")]
        if node.attr not in keys:
            keys.append(node.attr)
        return [k for k in keys if k]
    if isinstance(node, ast.Subscript):
        base = _ast_chain(node.value)
        return [base] if base else []
    return []


def _py_has_reject(nodes: Iterable[Any]) -> bool:
    for n in nodes or []:
        for x in ast.walk(n):
            if isinstance(x, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                return True
            if isinstance(x, ast.Call):
                nm = (x.func.attr if isinstance(x.func, ast.Attribute)
                      else (x.func.id if isinstance(x.func, ast.Name) else ""))
                if nm.lower() in {"abort", "exit", "die", "panic", "forbidden", "unauthorized",
                                  "redirect", "send_error", "httpexception"}:
                    return True
    return False


class _PyBodyVisitor(ast.NodeVisitor):
    """收集单个 Python 函数体内（不进入嵌套函数/类）的调用、赋值、return、条件。"""

    def __init__(self, text: str, lang: str, line_starts: list[int], path: str):
        self.text = text
        self.lang = lang
        self.starts = line_starts
        self.path = path
        self.calls: list[dict[str, Any]] = []
        self.assignments: list[dict[str, Any]] = []
        self.returns: list[dict[str, Any]] = []
        self.conditions: list[dict[str, Any]] = []

    # -- 调用 --
    def visit_Call(self, node: ast.Call) -> None:
        recv, name = _py_call_chain_name(node.func)
        chain = _ast_chain(node.func)
        if name and name.lower() not in _CONTROL_CALLS:
            args = [_seg(self.text, a) for a in node.args]
            for kw in node.keywords:
                val = _seg(self.text, kw.value)
                args.append(f"{kw.arg}={val}" if kw.arg else f"**{val}")
            total = _seg(self.text, node) or ""
            body_text = ""
            # 参数原文（不含 callee 前缀）
            if "(" in total and total.rstrip().endswith(")"):
                body_text = total[total.find("(") + 1: total.rfind(")")]
            prev = ""
            with contextlib.suppress(Exception):
                abs_off = self.starts[node.lineno - 1] + node.col_offset
                prev = self.text[max(0, abs_off - 100):abs_off]
            call = {
                "name": name,
                "chain": _norm_chain(chain),
                "chain_raw": chain,
                "lang": self.lang,
                "line": node.lineno,
                "end_line": getattr(node, "end_lineno", None) or node.lineno,
                "args": args,
                "arg_text": body_text.strip(),
                "text": total,
                "prev_raw": prev,
                "prev_masked": prev,
                "receiver": _chain_receiver(_norm_chain(chain)),
                "is_new": False,
                "file": self.path,
            }
            self.calls.append(call)
        self.generic_visit(node)

    # -- 赋值 / 循环变量 --
    def _add_assign(self, targets: list[str], expr: str, line: int, end_line: int,
                    op: str = "=") -> None:
        keys = [t for t in _dedupe(targets) if t]
        if keys and expr.strip():
            self.assignments.append({
                "targets": keys, "expr": expr.strip(), "line": line,
                "end_line": max(line, end_line), "op": op,
            })

    def visit_Assign(self, node: ast.Assign) -> None:
        tgt: list[str] = []
        for t in node.targets:
            tgt.extend(_py_target_keys(t))
        self._add_assign(tgt, _seg(self.text, node.value) or "", node.lineno,
                         getattr(node.value, "end_lineno", None) or node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._add_assign(_py_target_keys(node.target), _seg(self.text, node.value) or "",
                             node.lineno, getattr(node.value, "end_lineno", None) or node.lineno)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        op = type(node.op).__name__.lower()
        op_s = {"add": "+=", "sub": "-=", "mult": "*=", "div": "/=", "mod": "%=",
                "bitor": "|=", "bitand": "&="}.get(op, "+=")
        self._add_assign(_py_target_keys(node.target), _seg(self.text, node.value) or "",
                         node.lineno, getattr(node.value, "end_lineno", None) or node.lineno, op_s)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._add_assign(_py_target_keys(node.target), _seg(self.text, node.value) or "",
                         node.lineno, getattr(node.value, "end_lineno", None) or node.lineno)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._add_assign(_py_target_keys(node.target), _seg(self.text, node.iter) or "",
                         node.lineno, getattr(node.iter, "end_lineno", None) or node.lineno, "for")
        self.generic_visit(node)

    visit_AsyncFor = visit_For

    def visit_comprehension(self, node: ast.comprehension) -> None:
        self._add_assign(_py_target_keys(node.target), _seg(self.text, node.iter) or "",
                         getattr(node.target, "lineno", 0) or 1,
                         getattr(node.iter, "end_lineno", None) or 1, "for")
        self.generic_visit(node)

    # -- return --
    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            expr = _seg(self.text, node.value) or ""
            if expr.strip():
                self.returns.append({
                    "line": node.lineno,
                    "end_line": getattr(node.value, "end_lineno", None) or node.lineno,
                    "expr": expr.strip(),
                })
        self.generic_visit(node)

    # -- 条件分支 --
    def _add_cond(self, test: str, line: int, end_line: int, body_lines: list[str],
                  rejects: bool, else_rejects: bool, block_text: str) -> None:
        code = re.sub(r"\s+", " ", str(test or "")).strip()
        if not code:
            return
        ref = format_ref(self.path, line, end_line)
        rec = {
            "file": self.path,
            "line": int(line),
            "end_line": int(max(line, end_line)),
            "ref": ref,
            "code": code[:500],
            "test": str(test or "").strip()[:600],
            "block": block_text[:800],
            "rejects": bool(rejects),
            "else_rejects": bool(else_rejects),
            "lang": self.lang,
            "function": "",  # 稍后回填
        }
        self.conditions.append(rec)
        return

    def visit_If(self, node: ast.If) -> None:
        test = _seg(self.text, node.test) or ""
        body_text = "\n".join(_seg(self.text, n) or "" for n in node.body)
        try:
            block_text = _slice_lines(self.text, node.lineno,
                                      max([getattr(n, "end_lineno", node.lineno) or node.lineno
                                           for n in node.body] or [node.lineno]))
        except Exception:
            block_text = body_text
        self._add_cond(
            test, node.test.lineno, getattr(node.test, "end_lineno", None) or node.test.lineno,
            [], _py_has_reject(node.body), _py_has_reject(node.orelse), block_text,
        )
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        test = _seg(self.text, node.test) or ""
        self._add_cond(test, node.test.lineno,
                       getattr(node.test, "end_lineno", None) or node.test.lineno,
                       [], True, False, "")
        self.generic_visit(node)

    # 不进入嵌套定义（它们有自己的函数记录）
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return


def _py_param_records(node: Any, text: str) -> tuple[list[dict[str, Any]], str]:
    args = node.args
    pos_args = list(args.posonlyargs) + list(args.args)
    defaults: dict[str, str] = {}
    if args.defaults:
        for a, d in zip(pos_args[-len(args.defaults):], args.defaults):
            defaults[a.arg] = _seg(text, d) or ""
    for a, d in zip(args.kwonlyargs, args.kw_defaults):
        if d is not None:
            defaults[a.arg] = _seg(text, d) or ""
    out: list[dict[str, Any]] = []
    for a in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
        raw = a.arg
        ann = _seg(text, a.annotation) if a.annotation is not None else ""
        if ann:
            raw += f": {ann}"
        if a.arg in defaults and defaults[a.arg]:
            raw += f" = {defaults[a.arg]}"
        out.append({"name": a.arg, "raw": raw, "type": ann or "",
                    "default": defaults.get(a.arg, "")})
    if args.vararg is not None:
        out.append({"name": "*" + args.vararg.arg, "raw": "*" + args.vararg.arg,
                    "type": _seg(text, args.vararg.annotation) if args.vararg.annotation else "",
                    "default": ""})
    if args.kwarg is not None:
        out.append({"name": "**" + args.kwarg.arg, "raw": "**" + args.kwarg.arg,
                    "type": _seg(text, args.kwarg.annotation) if args.kwarg.annotation else "",
                    "default": ""})
    try:
        params_raw = _seg(text, args) or ""
    except Exception:
        params_raw = ", ".join(p["raw"] for p in out)
    return out, params_raw


def _extract_python_functions(path: str, text: str, masked: str,
                              starts: list[int]) -> list[dict[str, Any]]:
    """Python AST 提取函数/方法（含嵌套），并收集函数体事实；解析失败返回 []。"""
    try:
        tree = ast.parse(text)
    except Exception:
        return []
    fns: list[dict[str, Any]] = []
    stack: list[tuple[str, str]] = []  # ("class"|"func", name)

    class _Visitor(ast.NodeVisitor):
        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            stack.append(("class", node.name))
            self.generic_visit(node)
            stack.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._add(node)
            stack.append(("func", node.name))
            self.generic_visit(node)
            stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def _add(self, node: Any) -> None:
            is_method = bool(stack and stack[-1][0] == "class")
            owner = stack[-1][1] if is_method else ""
            names = [n for _, n in stack] + [node.name]
            qualname = ".".join(names)
            params, params_raw = _py_param_records(node, text)
            decs: list[dict[str, Any]] = []
            for d in node.decorator_list:
                dt = _seg(text, d) or ""
                decs.append({"text": dt, "line": getattr(d, "lineno", node.lineno)})
            route = _route_from_python_decorators(
                [d["text"] for d in decs], path, starts, node.lineno)
            end_line = getattr(node, "end_lineno", None) or node.lineno
            fn = _new_fn(
                path, "python", name=node.name, qualname=qualname, owner=owner,
                kind="method" if is_method else "function", line=node.lineno,
                end_line=end_line, params=params, params_raw=params_raw,
                decorators=decs, route=route, body_start_line=node.lineno,
                is_method=is_method,
            )
            fn["_is_async"] = isinstance(node, ast.AsyncFunctionDef)
            fn["_form"] = "ast"
            v = _PyBodyVisitor(text, "python", starts, path)
            for stmt in node.body:
                v.visit(stmt)
            fn["calls"] = v.calls
            fn["assignments"] = v.assignments
            fn["returns"] = v.returns
            fn["conditions"] = v.conditions
            for c in fn["conditions"]:
                c["function"] = fn["id"]
            for c in fn["calls"]:
                c["function"] = fn["id"]
            fns.append(fn)

    v = _Visitor()
    for stmt in tree.body:
        v.visit(stmt)
    return fns


def _python_fallback_functions(path: str, text: str, masked: str,
                               starts: list[int]) -> list[dict[str, Any]]:
    """AST 解析失败时的保守降级：按缩进切出 def 块，交给通用文本分析。"""
    lines = text.splitlines()
    mlines = masked.splitlines()
    out: list[dict[str, Any]] = []
    pat = re.compile(r"^(?P<indent>[ \t]*)(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\(")
    for i, ln in enumerate(mlines):
        m = pat.match(ln)
        if not m:
            continue
        indent = len(m.group("indent").expandtabs(4))
        open_idx = starts[i] + ln.find("(")
        close_idx = _match_pair(masked, open_idx, "(", ")")
        if close_idx < 0:
            continue
        params_raw = text[open_idx + 1:close_idx]
        j = i + 1
        while j < len(lines):
            s = mlines[j].strip()
            if s and not s.startswith("#"):
                cur = len(lines[j]) - len(lines[j].lstrip(" \t"))
                if len(lines[j][:cur].expandtabs(4)) <= indent:
                    break
            j += 1
        end_i = max(i, j - 1)
        body_s = starts[i]
        body_e = starts[end_i] + len(lines[end_i]) if end_i < len(lines) else len(text)
        fn = _new_fn(
            path, "python", name=m.group("name"), qualname=m.group("name"), owner="",
            kind="function", line=i + 1, end_line=end_i + 1,
            params=_parse_param_records(params_raw, "python"), params_raw=params_raw,
            body_start=body_s, body_end=body_e, body_start_line=i + 1,
        )
        fn["_form"] = "text"
        out.append(fn)
    return out


# --------------------------------------------------------------------------- #
# 花括号语言公共：class 范围 / 方法体定位 / 前置注解
# --------------------------------------------------------------------------- #
_CLASS_RE = re.compile(r"\b(?:class|interface|enum|record|trait)\s+([A-Za-z_$][\w$]*)")


def _class_ranges(masked: str, starts: list[int]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in _CLASS_RE.finditer(masked):
        ob = masked.find("{", m.end())
        if ob < 0:
            continue
        cb = _match_pair(masked, ob, "{", "}")
        if cb < 0:
            continue
        out.append({
            "name": m.group(1), "start": m.start(), "end": cb,
            "open": ob, "close": cb, "line": _line_of(starts, m.start()),
        })
    return out


def _owner_of(ranges: list[dict[str, Any]], offset: int) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    for r in ranges:
        if r["start"] <= offset <= r["end"]:
            if best is None or (r["end"] - r["start"]) < (best["end"] - best["start"]):
                best = r
    return best


def _find_body_open(masked: str, pos: int, *, limit: int = 500) -> int:
    """从 pos 起找方法体的 `{`（跳过括号/泛型；遇顶层 `;` 视为无体声明）。"""
    i = pos
    end = min(len(masked), pos + limit)
    paren = 0
    bracket = 0
    while i < end:
        c = masked[i]
        if c == "(":
            paren += 1
        elif c == ")":
            paren = max(0, paren - 1)
        elif c == "[":
            bracket += 1
        elif c == "]":
            bracket = max(0, bracket - 1)
        elif c == "{" and paren == 0 and bracket == 0:
            return i
        elif c == ";" and paren == 0 and bracket == 0:
            return -1
        i += 1
    return -1


def _preceding_java_annotations(raw: str, starts: list[int], decl_offset: int) -> list[dict[str, Any]]:
    """取声明前紧邻的 Java 注解块（支持跨行注解）。"""
    window = raw[max(0, decl_offset - 900):decl_offset]
    m = re.search(r"((?:@\w+(?:\((?:[^()]|\([^()]*\))*\))?\s*)+)$", window, re.S)
    if not m:
        return []
    block = m.group(1)
    base = max(0, decl_offset - 900) + m.start(1)
    out: list[dict[str, Any]] = []
    for am in re.finditer(r"@\w+(?:\((?:[^()]|\([^()]*\))*\))?", block, re.S):
        out.append({"text": am.group(0).strip(),
                    "line": _line_of(starts, base + am.start())})
    return out


def _java_class_prefixes(raw: str, masked: str, starts: list[int],
                         ranges: list[dict[str, Any]]) -> dict[int, str]:
    """class 级 @RequestMapping 前缀 → {class start offset: prefix}。"""
    out: dict[int, str] = {}
    for r in ranges:
        # class 关键字位置：从 range.start 向后找 "class/interface..." 的起点
        keyword_pos = r["start"]
        pre = raw[max(0, keyword_pos - 600):keyword_pos]
        m = re.search(
            r"@RequestMapping\s*\(([^)]*)\)\s*(?:(?:public|private|protected|final|abstract|"
            r"static|strictfp)\s*)*$", pre, re.S)
        if m:
            p = _extract_path_string(m.group(1))
            if p:
                out[r["start"]] = p
    return out


# --------------------------------------------------------------------------- #
# Go 提取
# --------------------------------------------------------------------------- #
def _go_body_open(masked: str, pos: int) -> int:
    i = pos
    end = min(len(masked), pos + 420)
    while i < end:
        c = masked[i]
        if c == "{":
            pre = masked[max(pos, i - 14):i]
            if re.search(r"(?:interface|struct)\s*$", pre):
                j = _match_pair(masked, i, "{", "}")
                if j > 0:
                    i = j + 1
                    continue
            return i
        if c == ";":
            return -1
        i += 1
    return -1


_GO_FUNC_RE = re.compile(r"(?m)^[ \t]*func\s+")


def _extract_go_functions(path: str, text: str, masked: str,
                          starts: list[int]) -> list[dict[str, Any]]:
    fns: list[dict[str, Any]] = []
    for m in _GO_FUNC_RE.finditer(masked):
        i = m.end()
        while i < len(masked) and masked[i] in " \t":
            i += 1
        owner = ""
        if i < len(masked) and masked[i] == "(":
            close = _match_pair(masked, i, "(", ")")
            if close < 0:
                continue
            recv = text[i + 1:close].strip()
            rm = re.search(r"\*?\s*([A-Za-z_]\w*)\s*$", recv)
            owner = rm.group(1) if rm else ""
            i = close + 1
            while i < len(masked) and masked[i] in " \t":
                i += 1
        nm = re.match(r"([A-Za-z_]\w*)", masked[i:])
        if not nm:
            continue  # 匿名 func(...)（路由闭包等）不建函数
        name = nm.group(1)
        i += nm.end()
        while i < len(masked) and masked[i] in " \t\r\n":
            i += 1
        if i >= len(masked) or masked[i] != "(":
            continue
        cp = _match_pair(masked, i, "(", ")")
        if cp < 0:
            continue
        params_raw = text[i + 1:cp]
        ob = _go_body_open(masked, cp + 1)
        if ob < 0:
            continue
        cb = _match_pair(masked, ob, "{", "}")
        if cb < 0:
            continue
        line = _line_of(starts, m.start())
        end_line = _line_of(starts, cb)
        fn = _new_fn(
            path, "go", name=name, qualname=(f"{owner}.{name}" if owner else name),
            owner=owner, kind="method" if owner else "function", line=line,
            end_line=end_line, params=_parse_param_records(params_raw, "go"),
            params_raw=params_raw, body_start=ob + 1, body_end=cb,
            body_start_line=_line_of(starts, ob + 1), is_method=bool(owner),
        )
        fns.append(fn)
    return fns


# --------------------------------------------------------------------------- #
# Java 提取
# --------------------------------------------------------------------------- #
_JAVA_MODS = (r"(?:(?:public|private|protected|static|final|abstract|synchronized|native|"
              r"default|strictfp|transient|volatile)\s+)*")
_JAVA_DECL_RE = re.compile(
    rf"(?m)^[ \t]*{_JAVA_MODS}(?:<[^>\n]+>\s*)?"
    rf"(?P<ret>[A-Za-z_$][\w$]*(?:\s*<[^>\n]*>)?(?:\s*\[\s*\])*)\s+"
    rf"(?P<name>[A-Za-z_$][\w$]*)\s*\("
)
_JAVA_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "new", "throw", "else", "try",
    "do", "case", "default", "assert", "class", "interface", "enum", "record", "package",
    "import", "extends", "implements", "synchronized", "super", "this", "instanceof",
}


def _split_annotation_text(text: str) -> list[str]:
    return [m.group(0) for m in re.finditer(r"@\w+(?:\((?:[^()]|\([^()]*\))*\))?", str(text or ""), re.S)]


def _extract_java_functions(path: str, text: str, masked: str,
                            starts: list[int]) -> list[dict[str, Any]]:
    fns: list[dict[str, Any]] = []
    ranges = _class_ranges(masked, starts)
    prefixes = _java_class_prefixes(text, masked, starts, ranges)
    for m in _JAVA_DECL_RE.finditer(masked):
        name = m.group("name")
        ret = m.group("ret").strip()
        if name.lower() in _JAVA_KEYWORDS or ret.split()[0].lower() in {
                "return", "new", "throw", "else", "case", "package", "import", "class",
                "interface", "enum", "record", "extends", "implements"}:
            continue
        line = _line_of(starts, m.start())
        op = m.end() - 1
        cp = _match_pair(masked, op, "(", ")")
        if cp < 0:
            continue
        params_raw = text[op + 1:cp]
        ob = _find_body_open(masked, cp + 1)
        if ob < 0:
            continue
        cb = _match_pair(masked, ob, "{", "}")
        if cb < 0:
            continue
        # 排除控制流（极少见，双保险）
        if ret.lower() in _JAVA_KEYWORDS or name.lower() in {"if", "for", "while", "switch",
                                                              "catch", "synchronized"}:
            continue
        owner_range = _owner_of(ranges, m.start())
        owner = owner_range["name"] if owner_range else ""
        annotations = _preceding_java_annotations(text, starts, m.start())
        ann_texts = [a["text"] for a in annotations]
        ann_line = annotations[0]["line"] if annotations else line
        prefix = ""
        if owner_range is not None:
            prefix = prefixes.get(owner_range["start"], "")
        route = None
        if annotations:
            route = _route_from_java_annotations(ann_texts, prefix, path, ann_line)
        fn = _new_fn(
            path, "java", name=name, qualname=(f"{owner}.{name}" if owner else name),
            owner=owner, kind="method" if owner else "function", line=line,
            end_line=_line_of(starts, cb), params=_parse_param_records(params_raw, "java"),
            params_raw=params_raw, decorators=annotations, route=route,
            body_start=ob + 1, body_end=cb, body_start_line=_line_of(starts, ob + 1),
            is_method=bool(owner),
        )
        fns.append(fn)
    return fns


# --------------------------------------------------------------------------- #
# JavaScript / TypeScript 提取
# --------------------------------------------------------------------------- #
_JS_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "new", "throw", "else", "try",
    "do", "case", "default", "typeof", "instanceof", "delete", "void", "await", "yield",
    "function", "class", "constructor", "super", "this", "import", "export", "with",
    "synchronized", "extends", "implements", "interface", "enum", "package",
}
_JS_FN_DECL_RE = re.compile(
    r"(?m)(?<![\w$.])(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*"
    r"([A-Za-z_$][\w$]*)\s*\("
)
_JS_ASSIGN_RE = re.compile(
    r"(?m)^[ \t]*(?:export\s+)?(?:(?:const|let|var)\s+)?"
    r"(?P<target>[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*=\s*"
    r"(?=(?:async\s+)?(?:function\b|\()|[A-Za-z_$][\w$]*\s*=>)"
)
_JS_CLASS_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|private|protected|static|async|get|set|readonly|override|"
    r"abstract)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>\n]*>)?\s*\("
)
_JS_OBJ_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:async\s+)?([A-Za-z_$][\w$]*)\s*:\s*"
    r"(?:async\s+)?(?:function\b\s*\*?\s*[A-Za-z_$][\w$]*\s*)?\("
)
_JS_ROUTE_RECV_OK = {
    "app", "router", "server", "api", "routes", "route", "fastify", "hono", "koa",
    "express", "micro", "nest", "gateway", "admin", "public", "protected", "private",
    "group", "v1", "v2", "web", "http", "https", "handler", "proxy",
}


def _js_skip_ws(masked: str, i: int) -> int:
    while i < len(masked) and masked[i] in " \t\r\n":
        i += 1
    return i


def _js_match_word(masked: str, i: int, word: str) -> int:
    """若 i 处是完整单词 word，返回其后的位置；否则返回 -1。"""
    if masked.startswith(word, i):
        j = i + len(word)
        if j >= len(masked) or not (masked[j].isalnum() or masked[j] in "_$"):
            return j
    return -1


def _parse_js_callable(masked: str, raw: str, starts: list[int],
                       pos: int) -> dict[str, Any] | None:
    """解析 pos 处的 function/箭头函数（含 TS 返回类型/表达式体）；失败返回 None。"""
    i = _js_skip_ws(masked, pos)
    is_async = False
    j = _js_match_word(masked, i, "async")
    if j >= 0:
        is_async = True
        i = _js_skip_ws(masked, j)
    mode = ""
    params_raw = ""
    if masked.startswith("function", i) and (i + 8 >= len(masked)
                                              or not (masked[i + 8].isalnum()
                                                      or masked[i + 8] in "_$")):
        i = _js_skip_ws(masked, i + 8)
        if i < len(masked) and masked[i] == "*":
            i = _js_skip_ws(masked, i + 1)
        m = re.match(r"[A-Za-z_$][\w$]*", masked[i:])
        if m:
            i = _js_skip_ws(masked, i + m.end())
        if i >= len(masked) or masked[i] != "(":
            return None
        mode = "function"
    else:
        mode = "arrow"
        if i < len(masked) and masked[i] == "(":
            pass
        else:
            m = re.match(r"[A-Za-z_$][\w$]*", masked[i:])
            if not m:
                return None
            params_raw = m.group(0)
            j = _js_skip_ws(masked, i + m.end())
            if not masked.startswith("=>", j):
                return None
            # 单参数箭头
            arrow = j + 2
            body = _js_skip_ws(masked, arrow)
            if body < len(masked) and masked[body] == "{":
                cb = _match_pair(masked, body, "{", "}")
                if cb < 0:
                    return None
                return {
                    "params_raw": params_raw, "body_start": body + 1, "body_end": cb,
                    "end": cb + 1, "start_line": _line_of(starts, pos),
                    "end_line": _line_of(starts, cb), "expr_body": False,
                    "is_async": is_async,
                }
            # 表达式体
            k = body
            depth = 0
            while k < len(masked):
                c = masked[k]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif c in ",;\n" and depth == 0:
                    break
                k += 1
            return {
                "params_raw": params_raw, "body_start": body, "body_end": k,
                "end": k, "start_line": _line_of(starts, pos),
                "end_line": _line_of(starts, max(body, k - 1)), "expr_body": True,
                "is_async": is_async,
            }
    if i >= len(masked) or masked[i] != "(":
        return None
    op = i
    cp = _match_pair(masked, op, "(", ")")
    if cp < 0:
        return None
    params_raw = raw[op + 1:cp]
    j = _js_skip_ws(masked, cp + 1)
    if mode == "arrow":
        arrow = masked.find("=>", j, min(len(masked), j + 160))
        if arrow < 0:
            return None
        body = _js_skip_ws(masked, arrow + 2)
        if body < len(masked) and masked[body] == "{":
            cb = _match_pair(masked, body, "{", "}")
            if cb < 0:
                return None
            return {
                "params_raw": params_raw, "body_start": body + 1, "body_end": cb,
                "end": cb + 1, "start_line": _line_of(starts, pos),
                "end_line": _line_of(starts, cb), "expr_body": False,
                "is_async": is_async,
            }
        k = body
        depth = 0
        while k < len(masked):
            c = masked[k]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c in ",;\n" and depth == 0:
                break
            k += 1
        return {
            "params_raw": params_raw, "body_start": body, "body_end": k,
            "end": k, "start_line": _line_of(starts, pos),
            "end_line": _line_of(starts, max(body, k - 1)), "expr_body": True,
            "is_async": is_async,
        }
    # function 模式：跳过 TS 返回类型标注直到 `{`
    ob = _find_body_open(masked, j, limit=260)
    if ob < 0:
        return None
    cb = _match_pair(masked, ob, "{", "}")
    if cb < 0:
        return None
    return {
        "params_raw": params_raw, "body_start": ob + 1, "body_end": cb,
        "end": cb + 1, "start_line": _line_of(starts, pos),
        "end_line": _line_of(starts, cb), "expr_body": False, "is_async": is_async,
    }


def _extract_js_functions(path: str, text: str, masked: str,
                          starts: list[int]) -> list[dict[str, Any]]:
    fns: list[dict[str, Any]] = []
    taken_offsets: set[int] = set()
    ranges = _class_ranges(masked, starts)

    def _add(pos: int, name: str, cb: dict[str, Any], *, owner: str = "",
             kind: str = "function", route: dict[str, Any] | None = None,
             decorators: list[dict[str, Any]] | None = None,
             is_method: bool = False, start_line: int | None = None) -> None:
        key = int(pos)
        if key in taken_offsets:
            return
        taken_offsets.add(key)
        line = int(start_line or cb["start_line"])
        fn = _new_fn(
            path, "javascript", name=name,
            qualname=(f"{owner}.{name}" if owner else name), owner=owner,
            kind=("handler" if route else ("method" if (is_method or owner) else kind)),
            line=line, end_line=cb["end_line"],
            params=_parse_param_records(cb["params_raw"], "javascript"),
            params_raw=cb["params_raw"], decorators=decorators or [], route=route,
            body_start=cb["body_start"], body_end=cb["body_end"],
            body_start_line=cb["start_line"], is_method=bool(is_method or owner),
        )
        fn["_expr_body"] = bool(cb.get("expr_body"))
        fns.append(fn)

    # 1) function 声明
    for m in _JS_FN_DECL_RE.finditer(masked):
        cb = _parse_js_callable(masked, raw=text, starts=starts, pos=m.start())
        if cb:
            _add(m.start(), m.group(1), cb)

    # 2) 赋值给变量/属性的 function/箭头函数（含 class field 箭头）
    for m in _JS_ASSIGN_RE.finditer(masked):
        pos = m.end()
        cb = _parse_js_callable(masked, raw=text, starts=starts, pos=pos)
        if not cb:
            continue
        target = re.sub(r"\s+", "", m.group("target"))
        name = target.rsplit(".", 1)[-1]
        if not name or name.lower() in _JS_KEYWORDS:
            continue
        rng = _owner_of(ranges, m.start())
        owner = rng["name"] if rng else ""
        _add(m.start(), name, cb, owner=owner, is_method=bool(owner))

    # 3) class 方法
    for m in _JS_CLASS_METHOD_RE.finditer(masked):
        rng = _owner_of(ranges, m.start())
        if rng is None or m.start() <= rng["open"] or m.start() >= rng["close"]:
            continue
        name = m.group(1)
        if name.lower() in _JS_KEYWORDS:
            continue
        op = m.end() - 1
        cp = _match_pair(masked, op, "(", ")")
        if cp < 0:
            continue
        # 跳过 TS 返回类型 / 找 `{` 或 `=>`
        j = _js_skip_ws(masked, cp + 1)
        if masked.startswith("=>", j):
            cb = _parse_js_callable(masked, text, starts, j + 2)
            if not cb:
                continue
            # 用签名位置重算 params/body
            cb = dict(cb)
            cb["params_raw"] = text[op + 1:cp]
            cb["start_line"] = _line_of(starts, m.start())
        else:
            arrow = masked.find("=>", j, min(len(masked), j + 120))
            if 0 <= arrow and "{" not in masked[j:arrow] and ";" not in masked[j:arrow]:
                cb = _parse_js_callable(masked, text, starts, arrow + 2)
                if not cb:
                    continue
                cb = dict(cb)
                cb["params_raw"] = text[op + 1:cp]
                cb["start_line"] = _line_of(starts, m.start())
            else:
                ob = _find_body_open(masked, j, limit=220)
                if ob < 0:
                    continue
                cbr = _match_pair(masked, ob, "{", "}")
                if cbr < 0:
                    continue
                cb = {
                    "params_raw": text[op + 1:cp], "body_start": ob + 1,
                    "body_end": cbr, "start_line": _line_of(starts, m.start()),
                    "end_line": _line_of(starts, cbr), "expr_body": False,
                }
        _add(m.start(), name, cb, owner=rng["name"], is_method=True)

    # 4) 对象字面量方法： name: function(...) {...} / name: (...) => {...}
    for m in _JS_OBJ_METHOD_RE.finditer(masked):
        if m.start() in taken_offsets:
            continue
        name = m.group(1)
        if name.lower() in _JS_KEYWORDS:
            continue
        op = m.end() - 1
        cp = _match_pair(masked, op, "(", ")")
        if cp < 0:
            continue
        j = _js_skip_ws(masked, cp + 1)
        arrow = masked.find("=>", j, min(len(masked), j + 120))
        if 0 <= arrow and "{" not in masked[j:arrow] and ";" not in masked[j:arrow]:
            cb = _parse_js_callable(masked, text, starts, arrow + 2)
            if not cb:
                continue
            cb = dict(cb)
            cb["params_raw"] = text[op + 1:cp]
            cb["start_line"] = _line_of(starts, m.start())
        else:
            ob = _find_body_open(masked, j, limit=220)
            if ob < 0:
                continue
            cbr = _match_pair(masked, ob, "{", "}")
            if cbr < 0:
                continue
            cb = {
                "params_raw": text[op + 1:cp], "body_start": ob + 1, "body_end": cbr,
                "start_line": _line_of(starts, m.start()),
                "end_line": _line_of(starts, cbr), "expr_body": False,
            }
        rng = _owner_of(ranges, m.start())
        _add(m.start(), name, cb, owner=(rng["name"] if rng else ""),
             is_method=bool(rng))
    return fns


def _auth_guard_kinds(name: str) -> dict[str, str]:
    """按名称判断 guard 调用/中间件属于 auth / tenant / owner / permission 哪类。"""
    n = re.sub(r"[\s_\-]", "", str(name or "").lower())
    if not n:
        return {}
    out: dict[str, str] = {}
    if re.search(r"(tenant|orgid|organization|companyid|workspaceid|accountid|customerid|"
                 r"siteid|tenantid|tenantscope|scopetenant)", n):
        out["tenant"] = "middleware"
    if re.search(r"(owner|ownership|isowner|checkowner|ensureowner|authorizeowner|canedit|"
                 r"canaccess|canmanage|hasaccess|belongsto|acl)", n):
        out["owner"] = "middleware"
    if re.search(r"(auth|login|loggedin|isauthenticated|verifytoken|verifyjwt|checktoken|"
                 r"jwt|session|passport|currentuser|getcurrentuser|getuser|principal|"
                 r"securitycontext|requireuser|ensureauth|authentication)", n):
        out["auth"] = "middleware"
    if re.search(r"(permission|haspermission|hasrole|hasrole|hasauthority|requirepermission|"
                 r"requirerole|requireadmin|adminonly|isadmin|can\(|authorize|authorise|"
                 r"gate|policy|rbac|rolecheck|checkrole)", n):
        out["permission"] = "middleware"
    return out


def _extract_js_routes(path: str, text: str, masked: str, starts: list[int],
                       existing: list[dict[str, Any]]) -> tuple[list[dict[str, Any]],
                                                                  list[dict[str, Any]],
                                                                  list[dict[str, Any]]]:
    """JS/Express 路由：回调 → 合成 handler 函数；命名 handler → 注册表；.use(auth) → 文件中间件。"""
    handlers: list[dict[str, Any]] = []
    regs: list[dict[str, Any]] = []
    middleware: list[dict[str, Any]] = []
    taken = {int(f.get("body_start", -1)) for f in existing}
    route_re = re.compile(
        r"(?P<recv>[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*"
        r"(?P<method>get|post|put|patch|delete|all|options|head|use)\s*\("
    )
    for m in route_re.finditer(masked):
        recv = re.sub(r"\s+", "", m.group("recv"))
        last = recv.rsplit(".", 1)[-1]
        method = m.group("method").lower()
        if last not in _JS_ROUTE_RECV_OK:
            continue
        op = m.end() - 1
        cp = _match_pair(masked, op, "(", ")")
        if cp < 0:
            continue
        args_raw = text[op + 1:cp]
        args_masked = masked[op + 1:cp]
        spans = _split_top_level_pos(args_raw, args_masked, ",")
        if not spans:
            continue
        line = _line_of(starts, m.start())
        # 文件级中间件：app.use(authMiddleware) / app.use('/api', requireAuth)
        if method == "use":
            for sp, _a, _b in spans:
                s = sp.strip()
                if s.startswith(("'", '"', "`")):
                    continue  # 路径字符串本身不算 guard（避免 '/auth/...' 误报）
                for ident in re.findall(r"[A-Za-z_$][\w$]*", s):
                    kinds = _auth_guard_kinds(ident)
                    if kinds:
                        middleware.append({"name": ident, "kinds": kinds, "line": line,
                                           "ref": format_ref(path, line)})
            continue
        first = spans[0][0].strip()
        if not (first.startswith(("'", '"', "`")) and first.endswith(first[0])):
            continue
        path_s = first[1:-1]
        if not path_s.startswith("/"):
            continue
        rest = spans[1:]
        if not rest:
            continue
        h_text, h_a, h_b = rest[-1]
        h_abs = op + 1 + h_a
        guard_args = rest[:-1]
        guards: list[dict[str, Any]] = []
        for gt, _a, _b in guard_args:
            for ident in re.findall(r"[A-Za-z_$][\w$]*", gt):
                kinds = _auth_guard_kinds(ident)
                for k in kinds:
                    guards.append({"kind": k, "name": ident,
                                   "ref": format_ref(path, line), "via": "route"})
        is_callable = bool(re.match(r"^(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)",
                                    h_text.strip()))
        if is_callable:
            cb = _parse_js_callable(masked, text, starts, h_abs)
            if not cb:
                continue
            key = int(abs(h_a) + op + 1)
            if key in taken:
                continue
            taken.add(key)
            meth = method.upper()
            methods = ["ANY"] if meth == "ALL" else [meth]
            route = {"method": methods[0], "methods": methods, "path": path_s,
                     "ref": format_ref(path, line), "line": line, "source": "registration"}
            name = f"{methods[0]} {path_s}"
            fn = _new_fn(
                path, "javascript", name=name, qualname=name, owner="", kind="handler",
                line=line, end_line=cb["end_line"],
                params=_parse_param_records(cb["params_raw"], "javascript"),
                params_raw=cb["params_raw"], route=route,
                body_start=cb["body_start"], body_end=cb["body_end"],
                body_start_line=cb["start_line"],
            )
            fn["_expr_body"] = bool(cb.get("expr_body"))
            fn["_route_guards"] = guards
            handlers.append(fn)
        else:
            # 命名 handler：取最后一个标识符（支持 asyncHandler(ping) 包装）
            idents = re.findall(r"[A-Za-z_$][\w$]*", h_text)
            if not idents:
                continue
            handler_name = idents[-1]
            if handler_name.lower() in _JS_KEYWORDS:
                continue
            regs.append({
                "file": path, "line": line, "handler_name": handler_name,
                "method": "ANY" if method == "all" else method.upper(),
                "path": path_s, "guards": guards, "ref": format_ref(path, line),
            })
    return handlers, regs, middleware


# --------------------------------------------------------------------------- #
# PHP 提取
# --------------------------------------------------------------------------- #
_PHP_KEYWORDS = {
    "if", "else", "elseif", "for", "foreach", "while", "switch", "case", "catch",
    "return", "new", "throw", "try", "do", "echo", "print", "isset", "empty", "unset",
    "array", "function", "fn", "class", "interface", "trait", "namespace", "use",
    "require", "require_once", "include", "include_once", "eval", "exit", "die",
}
_PHP_FN_RE = re.compile(r"(?m)(?<![\w$])function\s+&?\s*([A-Za-z_]\w*)\s*\(")
_PHP_ROUTE_RE = re.compile(
    r"(?P<recv>Route|\\?Illuminate\\Support\\Facades\\Route|\$[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)*)"
    r"\s*(?:::|->)\s*(?P<method>get|post|put|patch|delete|any|options|match)\s*\("
)


def _parse_php_closure(masked: str, raw: str, starts: list[int],
                       pos: int) -> dict[str, Any] | None:
    """解析 pos 处 PHP 闭包 function(...) use (...) {...} 或 fn(...) => expr。"""
    i = _js_skip_ws(masked, pos)
    is_fn = False
    if masked.startswith("function", i) and (i + 8 >= len(masked)
                                              or not (masked[i + 8].isalnum()
                                                      or masked[i + 8] == "_")):
        i = _js_skip_ws(masked, i + 8)
        if i < len(masked) and masked[i] == "&":
            i = _js_skip_ws(masked, i + 1)
    elif masked.startswith("fn", i) and (i + 2 >= len(masked)
                                          or not (masked[i + 2].isalnum()
                                                  or masked[i + 2] == "_")):
        i = _js_skip_ws(masked, i + 2)
        is_fn = True
    else:
        return None
    if i >= len(masked) or masked[i] != "(":
        return None
    cp = _match_pair(masked, i, "(", ")")
    if cp < 0:
        return None
    params_raw = raw[i + 1:cp]
    j = _js_skip_ws(masked, cp + 1)
    # PHP closure 的 use (...) 子句
    if masked.startswith("use", j):
        u = _js_skip_ws(masked, j + 3)
        if u < len(masked) and masked[u] == "(":
            ue = _match_pair(masked, u, "(", ")")
            if ue > 0:
                j = _js_skip_ws(masked, ue + 1)
    # 返回类型标注 `: void`
    if j < len(masked) and masked[j] == ":":
        k = j + 1
        while k < len(masked) and masked[k] not in "{;=>":
            k += 1
        j = _js_skip_ws(masked, k)
    if is_fn or masked.startswith("=>", j):
        arrow = masked.find("=>", j, min(len(masked), j + 60))
        if arrow < 0:
            return None
        body = _js_skip_ws(masked, arrow + 2)
        if body < len(masked) and masked[body] == "{":
            cb = _match_pair(masked, body, "{", "}")
            if cb < 0:
                return None
            return {"params_raw": params_raw, "body_start": body + 1, "body_end": cb,
                    "end": cb + 1, "start_line": _line_of(starts, pos),
                    "end_line": _line_of(starts, cb), "expr_body": False}
        k = body
        depth = 0
        while k < len(masked):
            c = masked[k]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c in ",;\n" and depth == 0:
                break
            k += 1
        return {"params_raw": params_raw, "body_start": body, "body_end": k,
                "end": k, "start_line": _line_of(starts, pos),
                "end_line": _line_of(starts, max(body, k - 1)), "expr_body": True}
    if j >= len(masked) or masked[j] != "{":
        return None
    cb = _match_pair(masked, j, "{", "}")
    if cb < 0:
        return None
    return {"params_raw": params_raw, "body_start": j + 1, "body_end": cb,
            "end": cb + 1, "start_line": _line_of(starts, pos),
            "end_line": _line_of(starts, cb), "expr_body": False}


def _extract_php_functions(path: str, text: str, masked: str,
                           starts: list[int]) -> list[dict[str, Any]]:
    fns: list[dict[str, Any]] = []
    ranges = _class_ranges(masked, starts)
    for m in _PHP_FN_RE.finditer(masked):
        name = m.group(1)
        if name.lower() in _PHP_KEYWORDS:
            continue
        op = m.end() - 1
        cp = _match_pair(masked, op, "(", ")")
        if cp < 0:
            continue
        params_raw = text[op + 1:cp]
        j = _js_skip_ws(masked, cp + 1)
        # 返回类型 `: type`
        if j < len(masked) and masked[j] == ":":
            k = j + 1
            while k < len(masked) and masked[k] not in "{;":
                k += 1
            j = k
        ob = _find_body_open(masked, j, limit=200)
        if ob < 0:
            continue
        cb = _match_pair(masked, ob, "{", "}")
        if cb < 0:
            continue
        rng = _owner_of(ranges, m.start())
        owner = rng["name"] if rng else ""
        fn = _new_fn(
            path, "php", name=name, qualname=(f"{owner}.{name}" if owner else name),
            owner=owner, kind="method" if owner else "function",
            line=_line_of(starts, m.start()), end_line=_line_of(starts, cb),
            params=_parse_param_records(params_raw, "php"), params_raw=params_raw,
            body_start=ob + 1, body_end=cb,
            body_start_line=_line_of(starts, ob + 1), is_method=bool(owner),
        )
        fns.append(fn)
    return fns


def _extract_php_routes(path: str, text: str, masked: str, starts: list[int],
                        existing: list[dict[str, Any]]) -> tuple[list[dict[str, Any]],
                                                                  list[dict[str, Any]]]:
    handlers: list[dict[str, Any]] = []
    regs: list[dict[str, Any]] = []
    taken = {int(f.get("body_start", -1)) for f in existing}
    for m in _PHP_ROUTE_RE.finditer(masked):
        method = m.group("method").lower()
        op = m.end() - 1
        cp = _match_pair(masked, op, "(", ")")
        if cp < 0:
            continue
        args_raw = text[op + 1:cp]
        args_masked = masked[op + 1:cp]
        spans = _split_top_level_pos(args_raw, args_masked, ",")
        if len(spans) < 2:
            continue
        first = spans[0][0].strip()
        if not (first.startswith(("'", '"')) and first.endswith(first[0])):
            continue
        path_s = first[1:-1]
        if not path_s.startswith("/"):
            continue
        line = _line_of(starts, m.start())
        h_text, h_a, h_b = spans[1]
        h_abs = op + 1 + h_a
        # 路由级 middleware：后续 `->middleware('auth')` / `->middleware(['auth','can:...'])`
        tail = text[cp + 1: min(len(text), cp + 220)]
        guards: list[dict[str, Any]] = []
        mw = re.search(r"->\s*middleware\s*\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", tail)
        if mw:
            for ident in re.findall(r"[A-Za-z_][\w\s:-]*", mw.group(1).replace("'", " ").replace('"', " ")):
                for k in _auth_guard_kinds(ident):
                    guards.append({"kind": k, "name": ident.strip(),
                                   "ref": format_ref(path, line), "via": "route"})
        if re.match(r"^(?:static\s+)?(?:function\b|fn\s*\()", h_text.strip()):
            cb = _parse_php_closure(masked, text, starts, h_abs)
            if not cb:
                continue
            key = int(h_abs)
            if key in taken:
                continue
            taken.add(key)
            meth = "ANY" if method == "any" else method.upper()
            route = {"method": meth, "methods": [meth], "path": path_s,
                     "ref": format_ref(path, line), "line": line, "source": "registration"}
            name = f"{meth} {path_s}"
            fn = _new_fn(
                path, "php", name=name, qualname=name, owner="", kind="handler",
                line=line, end_line=cb["end_line"],
                params=_parse_param_records(cb["params_raw"], "php"),
                params_raw=cb["params_raw"], route=route,
                body_start=cb["body_start"], body_end=cb["body_end"],
                body_start_line=cb["start_line"],
            )
            fn["_expr_body"] = bool(cb.get("expr_body"))
            fn["_route_guards"] = guards
            handlers.append(fn)
        else:
            # [Controller::class, 'method'] 或 'Controller@method'
            ids = re.findall(r"[A-Za-z_]\w*", h_text.replace("::class", ""))
            if not ids:
                continue
            handler_name = ids[-1]
            regs.append({"file": path, "line": line, "handler_name": handler_name,
                         "method": "ANY" if method == "any" else method.upper(),
                         "path": path_s, "guards": guards, "ref": format_ref(path, line)})
    return handlers, regs


# --------------------------------------------------------------------------- #
# Go 路由注册
# --------------------------------------------------------------------------- #
_GO_METHOD_RE = re.compile(
    r"\.\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|ANY|Get|Post|Put|Patch|Delete|Any|"
    r"HandleFunc|Handle)\s*\("
)
_GO_HTTP_HANDLE_RE = re.compile(r"\b(?:http\.HandleFunc|http\.Handle)\s*\(")


def _extract_go_routes(path: str, text: str, masked: str,
                       starts: list[int]) -> list[dict[str, Any]]:
    regs: list[dict[str, Any]] = []
    seen: set[int] = set()

    def _handle_call(open_idx: int, method: str, *, http_handle: bool = False) -> None:
        if open_idx in seen:
            return
        seen.add(open_idx)
        cp = _match_pair(masked, open_idx, "(", ")")
        if cp < 0:
            return
        args_raw = text[open_idx + 1:cp]
        args_masked = masked[open_idx + 1:cp]
        spans = _split_top_level_pos(args_raw, args_masked, ",")
        if len(spans) < 2:
            return
        first = spans[0][0].strip()
        if not (first.startswith(('"', "`")) and first.endswith(first[0])):
            return
        path_s = first[1:-1]
        line = _line_of(starts, open_idx)
        rest = spans[1:]
        h_text = rest[-1][0].strip()
        idents = re.findall(r"[A-Za-z_]\w*", h_text)
        if not idents:
            return
        handler_name = idents[-1]
        method_s = method.upper()
        if method_s in {"HANDLEFUNC", "HANDLE", "ANY"}:
            method_s = "ANY"
        # Go 1.22: HandleFunc("GET /x", h)
        m2 = re.match(r"^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(/.*)$", path_s)
        if m2 and method_s == "ANY":
            method_s = m2.group(1)
            path_s = m2.group(2)
        guards: list[dict[str, Any]] = []
        for gt, _a, _b in rest[:-1]:
            for ident in re.findall(r"[A-Za-z_]\w*", gt):
                for k in _auth_guard_kinds(ident):
                    guards.append({"kind": k, "name": ident,
                                   "ref": format_ref(path, line), "via": "route"})
        regs.append({
            "file": path, "line": line, "handler_name": handler_name,
            "method": method_s, "path": path_s if path_s.startswith("/") else "/" + path_s,
            "guards": guards, "ref": format_ref(path, line),
        })

    # .GET("/x", h) / r.HandleFunc("/x", h) / e.POST(...)
    for m in _GO_METHOD_RE.finditer(masked):
        _handle_call(m.end() - 1, m.group(1))
    for m in _GO_HTTP_HANDLE_RE.finditer(masked):
        _handle_call(m.end() - 1, "ANY", http_handle=True)
    return regs


# --------------------------------------------------------------------------- #
# 非 Python 的文本级提取：赋值 / return / 条件
# --------------------------------------------------------------------------- #
_ASSIGN_OP_RE = re.compile(r"(?<![=!<>+\-*/%&|^])(:=|\+=|-=|\*=|/=|\.=|=)(?![=>])")
_ASSIGN_SKIP_RE = re.compile(
    r"^(?:if|for|while|switch|case|catch|return|throw|else|do|try|fn|function|func|def|"
    r"class|interface|enum|struct|import|using|package|defer|go|select|match|when|"
    r"assert|echo|print|synchronized|lock|with|foreach|unless|until)\b"
)
_STMT_END_RE = re.compile(r"\breturn\b")


def _depth_delta(s: str) -> int:
    return sum(1 for c in s if c in "([{") - sum(1 for c in s if c in ")]}")


def _stmt_needs_more(raw: str, masked: str) -> bool:
    """语句是否跨行（括号未闭合 / 行尾连接符）。"""
    depth = _depth_delta(masked)
    if depth > 0:
        return True
    if depth < 0:
        return False
    s = masked.rstrip()
    if not s:
        return False
    if s.endswith(("&&", "||", "??", "\\", "+", "-", "*", "/", "%", "=", ",", ".", "?", ":")):
        if s.endswith("++") or s.endswith("--"):
            return False
        return True
    return False


def _join_stmt(raw_lines: list[str], masked_lines: list[str], i: int,
               max_lines: int = 8) -> tuple[str, str, int]:
    r = raw_lines[i]
    m = masked_lines[i] if i < len(masked_lines) else ""
    j = i
    while j + 1 < len(raw_lines) and j - i + 1 < max_lines:
        if not _stmt_needs_more(r, m):
            break
        j += 1
        r = r + " " + raw_lines[j]
        m = m + " " + (masked_lines[j] if j < len(masked_lines) else "")
    return r, m, j


def _assign_targets(left: str, lang: str) -> list[str]:
    """把赋值左侧解析成变量键列表（支持解构/成员/下标/类型声明）。"""
    s = _strip_annotations(left).strip()
    s = re.sub(r"^(?:export\s+default|export|default)\s+", "", s)
    for _ in range(4):
        s2 = re.sub(r"^(?:const|let|var|final|static|public|private|protected|readonly|"
                    r"local|my|global|volatile|transient)\s+", "", s)
        if s2 == s:
            break
        s = s2
    if not s:
        return []

    def _destructure(body: str) -> list[str]:
        out: list[str] = []
        for piece in [x.strip() for x in body.split(",") if x.strip()]:
            piece = piece.strip()
            if piece.startswith("..."):
                piece = piece[3:].strip()
            piece = piece.split("=")[0].strip()
            if ":" in piece:
                # { id: orderId } → orderId；{ id: { nested } } 取最后标识符
                alt = piece.rsplit(":", 1)[-1].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alt):
                    piece = alt
                else:
                    ids = re.findall(r"[A-Za-z_$][\w$]*", alt)
                    if ids:
                        out.append(ids[-1])
                    continue
            if re.match(r"^[A-Za-z_$][\w$]*$", piece):
                out.append(piece)
            else:
                ids = re.findall(r"[A-Za-z_$][\w$]*", piece)
                if ids:
                    out.append(ids[0])
        return out

    if s.startswith("{") and "}" in s:
        return _dedupe(_destructure(s[1:s.rfind("}")]))
    if s.startswith("[") and "]" in s:
        return _dedupe(re.findall(r"[A-Za-z_$][\w$]*", s[1:s.rfind("]")]))

    keys: list[str] = []
    parts = _split_top_level_pos(s, mask_code(s, lang), ",", angle=(lang == "java"))
    for piece, _a, _b in parts:
        p = piece.strip()
        if not p:
            continue
        # TS 类型标注 `x: string`
        if ":" in p and not p.startswith("$"):
            p = p.split(":", 1)[0].strip()
        # PHP 成员/数组
        if p.startswith("$"):
            m = re.match(r"^(\$[A-Za-z_]\w*)((?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\[[^\]]*\])*)$", p)
            if m:
                base = m.group(1)
                rest = m.group(2) or ""
                full = base + re.sub(r"\s+", "", rest.replace("->", "."))
                full = re.sub(r"\[[^\]]*\]", "", full)
                keys.extend([k for k in (full, full.rsplit(".", 1)[-1]) if k])
                continue
        # 成员/下标：obj.x / this.db / arr[0]
        m = re.match(r"^([A-Za-z_$][\w$]*)((?:\s*(?:\.|->)\s*[A-Za-z_$][\w$]*|\[[^\]]*\])*)$", p)
        if m and (m.group(2) or "").strip():
            base = m.group(1)
            rest = m.group(2) or ""
            full = base + re.sub(r"\s+", "", rest.replace("->", "."))
            full = re.sub(r"\[[^\]]*\]", "", full)
            if not full:
                continue
            keys.append(full)
            last = full.rsplit(".", 1)[-1]
            if last and last != full:
                keys.append(last)
            continue
        # 普通变量（可能带类型）
        if lang == "go":
            p = re.sub(r"^var\s+", "", p)
            toks = p.split()
            name = toks[0] if toks else ""
            if name.startswith("..."):
                name = name[3:]
            if re.match(r"^[A-Za-z_]\w*$", name) and name not in {"_", "var", "func", "map",
                                                                    "chan", "struct"}:
                keys.append(name)
            continue
        toks = re.findall(r"[A-Za-z_$][\w$]*", p)
        if not toks:
            continue
        # 取最后一个标识符（`String x` / `final Foo x`）
        name = toks[-1]
        if name and name not in _JS_KEYWORDS:
            keys.append(name)
    bad = {"true", "false", "null", "nil", "none", "undefined", "this", "self", "const",
           "let", "var", "final", "static", "public", "private", "protected"}
    return _dedupe([k for k in keys if k and k not in bad and not k[0].isdigit()])


def _extract_text_assignments(body_raw: str, body_masked: str, base_line: int,
                              lang: str) -> list[dict[str, Any]]:
    raw_lines = body_raw.split("\n")
    masked_lines = body_masked.split("\n")
    out: list[dict[str, Any]] = []
    i = 0
    guard = 0
    while i < len(raw_lines) and guard < 4000:
        guard += 1
        line_m = masked_lines[i] if i < len(masked_lines) else ""
        if not line_m.strip():
            i += 1
            continue
        stripped = line_m.strip()
        if stripped.startswith(("//", "/*", "*", "#", "@", "}", "{", ")", ";", "]", ",")):
            i += 1
            continue
        if _ASSIGN_SKIP_RE.match(stripped):
            i += 1
            continue
        r_full, m_full, j = _join_stmt(raw_lines, masked_lines, i)
        m = _ASSIGN_OP_RE.search(m_full)
        if not m:
            i += 1
            continue
        left = m_full[:m.start()].strip()
        if not left or "(" in left or ")" in left or "?" in left:
            i += 1
            continue
        if re.match(r"^(?:if|while|for|switch|return|throw|assert|delete|typeof|void)\b", left):
            i += 1
            continue
        rhs = r_full[m.end():].strip()
        rhs = rhs.rstrip()
        if rhs.endswith(";"):
            rhs = rhs[:-1].rstrip()
        # 去掉结尾行注释（仅当明显存在 // 且不在引号内时；保守：仅当 raw 含 // 且无引号）
        if "//" in rhs and "'" not in rhs and '"' not in rhs and "`" not in rhs:
            rhs = rhs.split("//", 1)[0].rstrip()
        if not rhs:
            i += 1
            continue
        targets = _assign_targets(left, lang)
        if not targets:
            i += 1
            continue
        op = m.group(1)
        out.append({
            "targets": targets,
            "expr": rhs,
            "line": base_line + i,
            "end_line": base_line + j,
            "op": op,
        })
        i = j + 1
    return out


def _extract_text_returns(body_raw: str, body_masked: str, base_line: int,
                          lang: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in re.finditer(r"(?<![\w$])return\b", body_masked):
        start = m.end()
        i = start
        depth = 0
        end = min(len(body_raw), start + 600)
        while i < end:
            c = body_masked[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ";\n":
                break
            i += 1
        expr = body_raw[start:i].strip().strip(";").strip()
        if not expr:
            continue
        line = base_line + body_raw[:m.start()].count("\n")
        out.append({"line": line, "end_line": line + expr.count("\n"), "expr": expr})
        if len(out) >= 60:
            break
    return out


def _text_rejects(text: str) -> bool:
    s = str(text or "")
    if re.search(r"\b(?:return|throw|continue|break|exit|die|abort|panic|goto|deny|forbidden|"
                 r"unauthorized|redirect)\b", s):
        return True
    if re.search(r"(?:status|sendStatus|writeHead)\s*\(\s*[45]\d\d", s):
        return True
    if re.search(r"\bHttp(?:Response|Status)\b|sendError\s*\(", s):
        return True
    return False


def _extract_text_conditions(body_raw: str, body_masked: str, base_line: int,
                             lang: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def _add(cond_start: int, cond_end: int, block_raw: str, else_raw: str) -> None:
        test = body_raw[cond_start:cond_end].strip()
        test = re.sub(r"^\((.*)\)$", r"\1", test, flags=re.S).strip()
        if not test or len(test) > 600:
            return
        line = base_line + body_raw[:cond_start].count("\n")
        end_line = base_line + body_raw[:cond_end].count("\n")
        code = re.sub(r"\s+", " ", test)[:500]
        out.append({
            "file": "", "line": int(line), "end_line": int(max(line, end_line)),
            "ref": "", "code": code, "test": test[:600], "block": block_raw[:800],
            "rejects": _text_rejects(block_raw), "else_rejects": _text_rejects(else_raw),
            "lang": lang, "function": "",
        })

    if lang == "go":
        for m in re.finditer(r"(?<![\w$.])if\s+", body_masked):
            i = m.end()
            depth_p = depth_b = 0
            limit = min(len(body_masked), i + 500)
            ob = -1
            while i < limit:
                c = body_masked[i]
                if c == "(":
                    depth_p += 1
                elif c == ")":
                    depth_p = max(0, depth_p - 1)
                elif c == "[":
                    depth_b += 1
                elif c == "]":
                    depth_b = max(0, depth_b - 1)
                elif c == "{" and depth_p == 0 and depth_b == 0:
                    ob = i
                    break
                i += 1
            if ob < 0:
                continue
            cb = _match_pair(body_masked, ob, "{", "}")
            if cb < 0:
                continue
            block = body_raw[ob + 1:cb]
            _add(m.end(), ob, block, "")
            if len(out) >= 40:
                break
        return out

    for m in re.finditer(r"(?<![\w$])(?:else\s+)?(?:if|elseif)\s*\(", body_masked):
        op = m.end() - 1
        cp = _match_pair(body_masked, op, "(", ")")
        if cp < 0:
            continue
        j = cp + 1
        while j < len(body_masked) and body_masked[j] in " \t\r\n":
            j += 1
        block = ""
        else_raw = ""
        if j < len(body_masked) and body_masked[j] == "{":
            cb = _match_pair(body_masked, j, "{", "}")
            if cb < 0:
                continue
            block = body_raw[j + 1:cb]
            k = cb + 1
            while k < len(body_masked) and body_masked[k] in " \t\r\n":
                k += 1
            if body_masked.startswith("else", k) and not body_masked.startswith("else if", k):
                e = k + 4
                while e < len(body_masked) and body_masked[e] in " \t\r\n":
                    e += 1
                if e < len(body_masked) and body_masked[e] == "{":
                    ecb = _match_pair(body_masked, e, "{", "}")
                    if ecb > 0:
                        else_raw = body_raw[e + 1:ecb]
                elif e < len(body_masked):
                    es = e
                    while e < len(body_masked) and body_masked[e] not in ";\n":
                        e += 1
                    else_raw = body_raw[es:e]
        else:
            # 单语句 guard：`if (!ok) return;`
            k = j
            depth = 0
            while k < len(body_masked):
                c = body_masked[k]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and c in ";\n":
                    break
                k += 1
            block = body_raw[j:k]
        _add(m.end(), cp, block, else_raw)
        if len(out) >= 40:
            break
    return out


def _scan_source_hints(body_raw: str, base_line: int, lang: str, path: str,
                       fn_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for pat in _SOURCE_PATTERNS.get(lang, ()):
        for m in pat.finditer(body_raw):
            code = m.group(0)
            line = base_line + body_raw[:m.start()].count("\n")
            key = (line, code)
            if key in seen:
                continue
            seen.add(key)
            out.append({"file": path, "line": line, "ref": format_ref(path, line),
                        "function": fn_id, "code": code, "kind": "request"})
            if len(out) >= 24:
                return out
    return out


# --------------------------------------------------------------------------- #
# 条件分类：sanitizer / validation / auth / tenant / owner / permission
# --------------------------------------------------------------------------- #
_CURRENT_USER_RE = re.compile(
    r"(?:current_?user|currentuser|req\.user|request\.user|request\.user\(|this\.user|"
    r"\$this->user|session\s*\[|session\.get|session->|req\.session|request\.session|"
    r"ctx\.state\.user|context\.user|securitycontextholder|getauthentication|getprincipal|"
    r"auth\(\)->user|auth::user|auth::check|\$request->user|getcurrentuser|claims|"
    r"\bprincipal\b|\$user\b|current_user_id|auth_user|req\.auth|request\.auth|"
    r"ctx\.user|this\.req\.user|me\.id|session\.user|sessionuser|logged_?in_?user|"
    r"securitycontext|getcontext\(\)\.getauthentication|authentication\.getprincipal|"
    r"user\(\)->|user\(\)\.|\bcurrentuser\b)",
    re.I,
)
_TENANT_RE = re.compile(
    r"\b(?:tenant|tenant_?id|tenantid|org_?id|orgid|organization_?id|organizationid|"
    r"company_?id|companyid|workspace_?id|workspaceid|account_?id|accountid|"
    r"customer_?id|customerid|site_?id|siteid|tenantscope|tenant_?scope)\b",
    re.I,
)
_OWNER_RE = re.compile(
    r"\b(?:owner|owner_?id|ownerid|owned_?by|ownedby|user_?id|userid|created_?by|"
    r"createdby|author_?id|authorid|belongs_?to|belongsto|isowner|is_owner|checkowner|"
    r"check_owner|ensureowner|ensure_owner|canedit|can_edit|canaccess|can_access|"
    r"canmanage|can_manage|hasaccess|has_access|ownership|acl|member_?id|memberid|"
    r"post_?user|postuser|accountowner|resourceowner|docowner|orderuser)\b",
    re.I,
)
_PERMISSION_RE = re.compile(
    r"(?:permission|permissions|has_?permission|haspermission|has_?role|hasrole|"
    r"has_?authority|hasauthority|require_?role|requirerole|require_?permission|"
    r"requirepermission|isadmin|is_admin|admin_?only|adminonly|role_?check|checkrole|"
    r"check_?permission|rbac|authoriz\w*|authoris\w*|gate::|policy|roles_allowed|"
    r"rolesallowed|preauthorize|secured|requiresroles|requirespermissions|"
    r"hasanyrole|hasanyauthority|\.can\(|can\()",
    re.I,
)
_AUTH_RE = re.compile(
    r"(?:auth|login|logged_?in|loggedin|isauthenticated|is_authenticated|verify_?token|"
    r"verifytoken|verify_?jwt|verifyjwt|check_?token|checktoken|jwt|passport|require_?auth|"
    r"requireauth|require_?login|requirelogin|require_?user|requireuser|ensure_?auth|"
    r"ensureauth|ensure_?login|ensurelogin|check_?auth|checkauth|getcurrentuser|"
    r"current_?user|currentuser|session|principal|securitycontext|authenticate|"
    r"is_?logged_?in|login_?required|loginrequired|auth_?required|authrequired)",
    re.I,
)
_VALIDATION_CALL_RE = re.compile(
    r"(?:validate|validation|isvalid|is_valid|valid_?target|check_?[a-z]|checktarget|"
    r"verify_?[a-z]|verify[a-z]|preg_?match|filter_?var|is_?numeric|is_?int|is_?string|"
    r"is_?array|is_?bool|is_?null|isinstance|ctype_|in_?array|array_?key_?exists|isset|"
    r"empty|hasownproperty|number\.isinteger|isfinite|isnan|is_?integer|"
    r"strings\.contains|strings\.hasprefix|strings\.hassuffix|strings\.containsany|"
    r"startswith|endswith|startswith|endswith|\.includes\(|\.test\(|\.match\(|"
    r"safe_?load|safe_?parse|parse_?int|parseint|parsefloat|atoi|atol|"
    r"len\(|strlen\(|\.length\b|\.size\b|count\(|between|range_?check|whitelist|"
    r"allowlist|allow_?list)",
    re.I,
)
_BLACKLIST_RE = re.compile(
    r"(?:banned|blacklist|blocklist|blocked|forbidden|illegal|danger(?:ous)?|disallow|"
    r"deny|denied|bad_?chars|badchars|invalid_?chars|str_replace|replaceall|replace\()",
    re.I,
)


def _strict_guard_kind(name: str) -> str:
    """调用/条件里的显式 guard 函数名 → 类别（严格，避免把 getUser 当鉴权）。"""
    n = re.sub(r"[\s_\-]", "", str(name or "").lower())
    if not n:
        return ""
    if re.search(r"(tenant|scopetenant|asserttenant|requiretenant)", n):
        return "tenant"
    if re.search(r"(isowner|checkowner|ensureowner|assertowner|authorizeowner|canaccess|"
                 r"canedit|canmanage|hasaccess|owns|ownership|belongsto|acl|"
                 r"userowns|isresourceowner)", n):
        return "owner"
    if re.search(r"(haspermission|hasrole|hasauthority|requirepermission|requirerole|"
                 r"isadmin|adminonly|authorize|authorise|checkpermission|checkrole|"
                 r"assertpermission|requireadmin|hasanyrole|hasanyauthority)", n):
        return "permission"
    if re.search(r"(requireauth|requirelogin|requireuser|requiretoken|ensureauth|"
                 r"ensurelogin|checkauth|checklogin|isauthenticated|isloggedin|"
                 r"verifytoken|verifyjwt|verifyauth|authmiddleware|authguard|"
                 r"requireauthenticated|denyanonymous|getcurrentuser|currentuser|"
                 r"authenticate|authrequired|loginrequired|ensureauthenticated)", n):
        return "auth"
    if n in {"auth", "authcheck", "ensureauthorized"}:
        return "auth"
    return ""


def _regex_literals(text: str) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r"(?<![A-Za-z0-9_])[rRbBfF]{0,2}(['\"])((?:\\.|(?!\1).){2,160}?)\1",
                         text, re.S):
        lit = m.group(2)
        if re.search(r"[\^$\\\[\]\(\)\{\}\|\*\+\?]", lit):
            out.append(lit)
    for m in re.finditer(r"/((?:\\.|[^/\n]){2,160})/[gimsuy]*", text):
        lit = m.group(1)
        if re.search(r"[\^$\\\[\]\(\)\{\}\|\*\+\?]", lit):
            out.append(lit)
    return out


def _regex_strength(test: str) -> tuple[str, list[str]]:
    lits = _regex_literals(test)
    if not lits:
        return "", []
    checks = ["regex"]
    if re.search(r"(?:\.\.|[/\\]|[\"'<>;|&$`]|\\s|\\r|\\n|\\t)\s*[\]\)]", " ".join(lits)):
        return "denylist", checks
    for lit in lits:
        if lit.startswith("^") and (lit.endswith("$") or lit.endswith("\\z")):
            if not re.search(r"\.\*|\.\+|\|", lit) and len(lit) <= 96:
                if not re.search(r"\[[^\]]*(?:<|>|;|'|\"|\||&|\$|`)", lit):
                    checks.append("allowlist")
                    return "allowlist", checks
    return "regex", checks


def _identifiers(text: str) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r"[A-Za-z_$][\w$]*", str(text or "")):
        tok = m.group(0)
        if tok.lower() in _JS_KEYWORDS or tok in {"String", "Object", "Array", "Integer",
                                                  "Long", "Boolean", "Float", "Double",
                                                  "Map", "List", "Set", "Request", "Response",
                                                  "HttpServletRequest", "HttpServletResponse"}:
            continue
        if tok not in out:
            out.append(tok)
        if len(out) >= 36:
            break
    return out


def _resolve_helper_fns(name: str, caller: dict[str, Any],
                        index: dict[str, Any]) -> list[dict[str, Any]]:
    cands = list(index.get("by_name", {}).get(str(name).lower(), []))
    if not cands:
        return []
    same_file = [f for f in cands if f.get("file") == caller.get("file")]
    if same_file:
        cands = same_file
    cands.sort(key=lambda f: (f.get("file") != caller.get("file"), f.get("line", 0)))
    return cands[:2]


def _classify_condition(rec: dict[str, Any], index: dict[str, Any]) -> dict[str, Any]:
    """给一条条件记录补 kind/strength/checks/guard/variables/helpers。"""
    lang = str(rec.get("lang") or "javascript")
    test = str(rec.get("test") or rec.get("code") or "")
    block = str(rec.get("block") or "")
    tc = test.lower()
    bc = block.lower()
    guard = bool(rec.get("rejects") or rec.get("else_rejects"))
    checks: list[str] = []
    kind = ""
    strength = ""
    calls = _calls_in_expr(test, lang)
    call_names = [str(c.get("name") or "") for c in calls]
    # ---- 访问控制 ----
    helper_kinds: list[str] = []
    for n in call_names:
        k = _strict_guard_kind(n)
        if k and k not in helper_kinds:
            helper_kinds.append(k)
    cur_hit = bool(_CURRENT_USER_RE.search(test))
    tenant_hit = bool(_TENANT_RE.search(test))
    owner_hit = bool(_OWNER_RE.search(test))
    perm_hit = bool(_PERMISSION_RE.search(test))
    auth_hit = bool(_AUTH_RE.search(test))
    access_kind = ""
    if helper_kinds:
        for k in ("tenant", "owner", "permission", "auth"):
            if k in helper_kinds:
                access_kind = k
                break
        strength = "helper"
    elif guard and tenant_hit and cur_hit:
        access_kind = "tenant"
        strength = "bound"
    elif guard and owner_hit and cur_hit:
        access_kind = "owner"
        strength = "bound"
    elif guard and perm_hit and cur_hit:
        access_kind = "permission"
        strength = "role"
    elif guard and auth_hit and cur_hit:
        access_kind = "auth"
        strength = "session"
    elif guard and auth_hit and re.search(r"(?:req\.user|request\.user|currentuser|"
                                          r"getcurrentuser|^req$|auth\(\)->check|auth::check|"
                                          r"securitycontext|isauthenticated)", tc):
        access_kind = "auth"
        strength = "session"
    if access_kind:
        kind = access_kind
        strength = strength or "access"
        checks = ["access"]
        guard = True
    else:
        # ---- sanitizer / validation ----
        san_names: list[str] = []
        san_strengths: list[str] = []
        for c in calls:
            for e in _sanitizer_effect(c):
                san_names.append(e["name"])
                san_strengths.append(e["strength"])
        if san_strengths:
            kind = "sanitizer"
            strength = "strong" if "strong" in san_strengths else "weak"
            checks = ["sanitizer"]
            guard = True
            rec["sanitizers"] = [n for n in _dedupe(san_names) if n]
        else:
            if re.search(r"intval|parseint|number\s*\(|is_?numeric|is_?int|isinstance\s*\([^)]*"
                         r"(?:int|float|bool|str)|number\.isinteger|isfinite|isnan|"
                         r"integer\.parseint|long\.parselong|strconv\.(?:atoi|parse)|"
                         r"\bint\s*\(|\bfloat\s*\(|parsefloat", tc):
                checks.append("numeric")
            if re.search(r"len\s*\(|\.length\b|strlen\s*\(|\.size\b|count\s*\(|"
                         r"\.length\s*[<>=]|length_?check", tc):
                checks.append("length")
            lit_strength, lit_checks = _regex_strength(test)
            if lit_checks:
                checks.extend(lit_checks)
            if re.search(r"\.test\s*\(|\.match\s*\(|re\.(?:match|search|fullmatch|findall)\s*\(|"
                         r"preg_match(?:_all)?\s*\(|strings\.(?:contains|containsany|hasprefix|"
                         r"hassuffix)\s*\(|\.includes\s*\(|\.startswith\s*\(|\.endswith\s*\(|"
                         r"startswith\s*\(|endswith\s*\(|startsWith\s*\(|endsWith\s*\(|"
                         r"strpos\s*\(|in_array\s*\(|\.indexof\s*\(|indexOf\s*\(|"
                         r"\bin\s*[\(\[\{'\"A-Za-z_$]|\bnot\s+in\b", tc):
                checks.append("contains")
            if re.search(r"(?:==|===|!=|!==|\.equals\s*\(|equalsignorecase\s*\(|"
                         r"\bin\s*[\[\(]|in_array\s*\(|in\s+\{|not\s+in\b)", tc):
                checks.append("equality")
            if re.search(r"validate|isvalid|is_valid|check_?[a-z]|verify_?[a-z]|"
                         r"filter_?var|safe_?load|ctype_|array_key_exists|hasownproperty|"
                         r"is_?array|is_?string|is_?bool|is_?null|isset|empty\s*\(", tc):
                checks.append("helper")
            checks = _dedupe(checks)
            # `if err != nil { return }` 是错误处理，不是输入校验
            if checks == ["equality"] and re.search(
                    r"\b(?:err|error|ex|e)\b\s*(?:!=|==)\s*(?:nil|null|undefined)", tc):
                checks = []
            if checks:
                kind = "validation"
                if lit_strength:
                    strength = lit_strength
                elif "numeric" in checks:
                    strength = "numeric"
                elif "length" in checks:
                    strength = "length"
                elif "helper" in checks:
                    strength = "helper"
                elif "contains" in checks and "equality" in checks:
                    strength = "allowlist"
                elif "contains" in checks:
                    strength = "contains"
                elif "equality" in checks:
                    if re.search(
                            r"(?:==|===|!=|!==)\s*(?:[\"']{2}|null|none|nil|undefined|false|0)"
                            r"(?![A-Za-z0-9_])|"
                            r"(?:[\"']{2}|null|none|nil|undefined)\s*(?:==|===|!=|!==)", tc):
                        strength = "presence"
                    else:
                        strength = "allowlist"
                else:
                    strength = "unknown"
                if _BLACKLIST_RE.search(test) or re.search(
                        r"[\"'`][^\"'`]*(?:\.\.|;|\||\$\(|`|\$\{|<script|'\s*or\s*'|--)[^\"'`]*[\"'`]",
                        tc):
                    strength = "denylist"
                guard = True
            else:
                kind = "branch"
                strength = "unknown"
                guard = bool(guard and checks)
    rec["kind"] = kind
    rec["strength"] = strength or "unknown"
    rec["checks"] = checks
    rec["guard"] = bool(guard)
    rec["variables"] = _identifiers(test)
    rec["via"] = _dedupe([n for n in call_names if _strict_guard_kind(n)
                          or _VALIDATION_CALL_RE.search(n)])
    # ---- 展开本地 helper 函数的条件（仅一层；供审计读 helper 实现） ----
    helpers: list[dict[str, Any]] = []
    caller = {"file": rec.get("file"), "line": rec.get("line", 0), "lang": lang}
    for n in rec["via"][:3]:
        for hf in _resolve_helper_fns(n, caller, index):
            hconds = [c for c in (hf.get("conditions") or [])
                      if c.get("guard") or c.get("rejects") or c.get("kind") in {
                          "validation", "sanitizer", "auth", "tenant", "owner", "permission"}]
            if hconds:
                helpers.append({
                    "name": hf.get("name"), "ref": format_ref(hf.get("file"), hf.get("line"),
                                                             hf.get("end_line")),
                    "kind": (hconds[0].get("kind") or "validation"),
                    "strength": hconds[0].get("strength") or "unknown",
                    "conditions": [
                        {"file": c.get("file"), "line": c.get("line"),
                         "end_line": c.get("end_line"), "ref": c.get("ref"),
                         "kind": c.get("kind"), "strength": c.get("strength"),
                         "code": c.get("code"), "via": n,
                         "variables": c.get("variables") or []}
                        for c in hconds[:4]
                    ],
                })
    rec["helpers"] = helpers
    return rec


def _build_access_checks(fn: dict[str, Any], index: dict[str, Any],
                         file_middleware: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """收集函数上的 auth/tenant/owner/permission 证据（装饰器/注解/条件/guard 调用/中间件）。"""
    out: list[dict[str, Any]] = []

    def add(kind: str, via: str, ref: str, *, source: str, code: str = "",
            strength: str = "") -> None:
        if not kind:
            return
        key = (kind, via, ref)
        if any((x.get("kind"), x.get("via"), x.get("ref")) == key for x in out):
            return
        out.append({"kind": kind, "via": str(via)[:80], "ref": ref, "source": source,
                    "code": _clip(code, 140), "strength": strength})

    # 1) 装饰器 / 注解
    for d in fn.get("decorators") or []:
        text = str(d.get("text") or "")
        if not text.strip().startswith("@"):
            if fn.get("lang") != "python":
                continue
            # Python AST 的 decorator 源码片段不含前导 `@`（如 `login_required` / `app.route(...)`）
            text = "@" + text
        for ann in _split_annotation_text(text):
            names = re.findall(r"@(\w+)", ann)
            for nm in names:
                kinds = _auth_guard_kinds(nm)
                if not kinds and _PERMISSION_RE.search(ann):
                    kinds = {"permission": "annotation"}
                for k in kinds:
                    add(k, "@" + nm, format_ref(fn["file"], d.get("line") or fn["line"]),
                        source="decorator", code=ann)

    # 2) 条件
    for c in fn.get("conditions") or []:
        if c.get("kind") in {"auth", "tenant", "owner", "permission"} and c.get("guard", True):
            add(c["kind"], "condition", c.get("ref") or format_ref(fn["file"], c.get("line", 1)),
                source="condition", code=c.get("code") or "", strength=c.get("strength") or "")

    # 3) 函数体里的显式 guard 调用（requireAuth / isOwner / hasPermission ...）
    for call in fn.get("calls") or []:
        k = _strict_guard_kind(call.get("name") or "")
        if not k:
            continue
        add(k, call.get("name") or "", format_ref(fn["file"], call.get("line", fn["line"])),
            source="call", code=call.get("text") or "")

    # 4) 路由注册时的 middleware / guard 参数
    for g in fn.get("_route_guards") or []:
        add(g.get("kind") or "", g.get("name") or "route-guard",
            g.get("ref") or format_ref(fn["file"], fn["line"]), source="route",
            code=g.get("name") or "")

    # 5) 文件级 `.use(auth)` 中间件（仅 JS 路由 handler）
    if fn.get("is_entry") and file_middleware:
        for mw in file_middleware:
            for k in (mw.get("kinds") or {}):
                add(k, mw.get("name") or "middleware",
                    mw.get("ref") or format_ref(fn["file"], fn["line"]), source="middleware",
                    code=mw.get("name") or "")
    return out


# --------------------------------------------------------------------------- #
# 调用解析（名称 + 同文件 + owner + 参数个数；歧义时保守不解析）
# --------------------------------------------------------------------------- #
_SOURCE_RECEIVERS = {
    "request", "req", "r", "c", "ctx", "context", "res", "response", "reply", "event",
    "url", "searchparams", "session", "$request", "$_get", "$_post", "$_request",
    "$_server", "$_session", "$_cookie", "flask.request", "request.args", "request.form",
    "request.json", "request.values", "request.headers", "req.query", "req.body",
    "req.params", "req.headers", "cookies",
}
_MODULE_RECEIVERS = {
    "os", "subprocess", "re", "json", "time", "sys", "math", "random", "shutil", "pathlib",
    "requests", "httpx", "urllib", "socket", "threading", "asyncio", "logging", "fs",
    "child_process", "http", "https", "axios", "console", "document", "window", "process",
    "app", "router", "server", "express", "gin", "echo", "fiber", "mux", "sql", "db",
    "template", "strings", "strconv", "fmt", "filepath", "io", "ioutil", "pickle", "yaml",
    "jinja2", "flask", "django", "pd", "pdo", "mysqli",
}


def _owner_pref(caller: dict[str, Any], cands: list[dict[str, Any]],
                receiver: str) -> list[dict[str, Any]]:
    owner = str(caller.get("owner") or "")
    recv_last = (receiver or "").rsplit(".", 1)[-1] if receiver else ""
    if not owner and recv_last.lower() not in {"self", "this", "$this"}:
        owner = ""
    if owner:
        hit = [f for f in cands if f.get("owner") == owner]
        if hit:
            return hit
    if recv_last and recv_last.lower() not in {"self", "this", "$this"}:
        hit = [f for f in cands if f.get("owner") == recv_last]
        if hit:
            return hit
    return cands


def _resolve_callee(call: dict[str, Any], caller: dict[str, Any],
                    index: dict[str, Any]) -> list[str]:
    name = str(call.get("name") or "")
    if not name:
        return []
    cands = list(index["by_name"].get(name.lower(), []))
    if not cands:
        return []
    chain = str(call.get("chain") or "")
    receiver = str(call.get("receiver") or "")
    first_recv = (receiver or "").split(".", 1)[0].lower()
    if first_recv in _SOURCE_RECEIVERS:
        return []
    if first_recv in _MODULE_RECEIVERS and first_recv != str(caller.get("owner") or "").lower():
        # 仍允许同文件明确同名函数（例如项目自定义的 module 对象），但优先不解析
        same_file = [f for f in cands if f.get("file") == caller.get("file")]
        if not same_file:
            return []
    # 同文件
    same = [f for f in cands if f.get("file") == caller.get("file")]
    if same:
        cands = same
        cands = _owner_pref(caller, cands, receiver)
        if len(cands) == 1:
            return [cands[0]["id"]]
        # 参数个数（仅用于同文件重载/同名消歧）
        args = call.get("args") or []
        n_pos = sum(1 for a in args if not re.match(r"^[A-Za-z_]\w*\s*=", str(a)))
        fit = [f for f in cands if len(f.get("param_names") or []) >= n_pos]
        if fit:
            best = min(len(f.get("param_names") or []) for f in fit)
            fit = [f for f in fit if len(f.get("param_names") or []) == best]
            if len(fit) == 1:
                return [fit[0]["id"]]
        return []  # 同文件多候选：保守不解析
    # 跨文件：owner/module 暗示
    if receiver:
        recv_last = receiver.rsplit(".", 1)[-1]
        hit = [f for f in cands if f.get("owner") == recv_last]
        if len(hit) == 1:
            return [hit[0]["id"]]
    if len(cands) == 1:
        return [cands[0]["id"]]
    # 参数个数可唯一消歧
    args = call.get("args") or []
    n_pos = sum(1 for a in args if not re.match(r"^[A-Za-z_]\w*\s*=", str(a)))
    fit = [f for f in cands if len(f.get("param_names") or []) >= n_pos]
    if len(fit) == 1:
        return [fit[0]["id"]]
    return []


def _apply_route_registrations(all_fns: list[dict[str, Any]],
                               regs: list[dict[str, Any]]) -> None:
    """把路由注册（JS/PHP/Go）挂到命名 handler 函数上。"""
    by_file_name: dict[tuple[str, str], list[dict[str, Any]]] = {}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for fn in all_fns:
        by_file_name.setdefault((fn["file"], fn["name"].lower()), []).append(fn)
        by_name.setdefault(fn["name"].lower(), []).append(fn)
    for reg in regs or []:
        hn = str(reg.get("handler_name") or "").lower()
        if not hn:
            continue
        cands = list(by_file_name.get((reg.get("file") or "", hn), []))
        if not cands:
            glob = by_name.get(hn, [])
            if len(glob) == 1:
                cands = list(glob)
        for fn in cands[:3]:
            if not fn.get("route"):
                fn["route"] = {
                    "method": reg.get("method") or "ANY",
                    "methods": [reg.get("method") or "ANY"],
                    "path": reg.get("path") or "",
                    "ref": reg.get("ref") or format_ref(reg.get("file"), reg.get("line", 1)),
                    "line": reg.get("line") or fn["line"],
                    "source": "registration",
                }
            fn["is_entry"] = True
            fn.setdefault("_route_guards", [])
            fn["_route_guards"].extend(reg.get("guards") or [])
            fn["_route_guards"] = _dedupe(
                fn["_route_guards"],
                key=lambda g: (g.get("kind"), g.get("name"), g.get("ref")),
            )


def _fn_body_text(fn: dict[str, Any], text: str, starts: list[int]) -> tuple[str, int]:
    """返回 (函数体原文, 函数体起始行)。Python 用整段函数行；花括号语言用 body 偏移。"""
    if fn.get("lang") == "python":
        lines = text.splitlines()
        lo = max(1, int(fn.get("line") or 1))
        hi = min(len(lines), int(fn.get("end_line") or lo))
        return "\n".join(lines[lo - 1:hi]), lo
    bs, be = int(fn.get("body_start") or 0), int(fn.get("body_end") or 0)
    if 0 <= bs <= be <= len(text) and be > bs:
        return text[bs:be], _line_of(starts, bs)
    lines = text.splitlines()
    lo = max(1, int(fn.get("line") or 1))
    hi = min(len(lines), int(fn.get("end_line") or lo))
    return "\n".join(lines[lo - 1:hi]), lo


def _top_level_pseudofns(path: str, lang: str, text: str, starts: list[int],
                         fns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """文件顶层（函数外）且含 request 输入的代码段 → 伪函数（PHP 过程式脚本/顶层脚本）。

    只在未被任何函数覆盖的行里、且确实出现 request 输入模式时创建，避免把
    ``require('child_process')`` 之类的模块初始化代码当成候选流。
    """
    lines = text.splitlines()
    n = len(lines)
    if not n:
        return []
    covered = [False] * (n + 1)
    for f in fns:
        lo = max(1, int(f.get("line") or 1))
        hi = min(n, int(f.get("end_line") or lo))
        for k in range(lo, hi + 1):
            covered[k] = True
    out: list[dict[str, Any]] = []
    i = 1
    while i <= n:
        if covered[i]:
            i += 1
            continue
        j = i
        while j + 1 <= n and not covered[j + 1]:
            j += 1
        seg = "\n".join(lines[i - 1:j])
        if seg.strip() and _find_sources(seg, lang):
            bs = starts[i - 1]
            be = starts[j] if j < len(starts) else len(text)
            fn = _new_fn(
                path, lang, name="__module__", qualname="__module__", owner="",
                kind="module", line=i, end_line=j, params=[], params_raw="",
                body_start=bs, body_end=min(len(text), be), body_start_line=i,
            )
            fn["_form"] = "text"
            fn["is_entry"] = False
            out.append(fn)
        i = j + 1
    return out


def _build_index(files: list[dict[str, Any]], *,
                 max_functions: int = DEFAULT_MAX_FUNCTIONS) -> dict[str, Any]:
    """从文件文本提取函数并建立 name/route/调用关系（尚不含污点）。"""
    all_fns: list[dict[str, Any]] = []
    metas: list[dict[str, Any]] = []
    regs: list[dict[str, Any]] = []
    file_middleware: dict[str, list[dict[str, Any]]] = {}
    warnings: list[str] = []
    file_text: dict[str, str] = {}
    file_starts: dict[str, list[int]] = {}
    for f in files:
        path, text, lang = f["path"], f["text"], f["language"]
        file_text[path] = text
        starts = _line_index(text)
        file_starts[path] = starts
        masked = mask_code(text, lang)
        try:
            if lang == "python":
                fns = _extract_python_functions(path, text, masked, starts)
                if not fns:
                    fns = _python_fallback_functions(path, text, masked, starts)
                for fn in fns:
                    if fn.get("_form") == "text" or fn.get("lang") == "python" and not fn.get("calls") and fn.get("_form") != "ast":
                        fn["_form"] = "text"
            elif lang == "go":
                fns = _extract_go_functions(path, text, masked, starts)
                regs.extend(_extract_go_routes(path, text, masked, starts))
            elif lang == "java":
                fns = _extract_java_functions(path, text, masked, starts)
            elif lang == "javascript":
                fns = _extract_js_functions(path, text, masked, starts)
                handlers, jregs, mw = _extract_js_routes(path, text, masked, starts, fns)
                fns.extend(handlers)
                regs.extend(jregs)
                if mw:
                    file_middleware[path] = mw
            elif lang == "php":
                fns = _extract_php_functions(path, text, masked, starts)
                handlers, preg = _extract_php_routes(path, text, masked, starts, fns)
                fns.extend(handlers)
                regs.extend(preg)
            else:
                fns = []
        except Exception as exc:  # 解析异常保守降级：跳过该文件，不阻断整体
            warnings.append(f"{path}: parse skipped ({type(exc).__name__})")
            fns = []
        try:
            fns = list(fns) + _top_level_pseudofns(path, lang, text, starts, fns)
        except Exception:
            pass
        all_fns.extend(fns)
        metas.append({"path": path, "language": lang, "lines": len(text.splitlines()),
                      "function_count": len(fns), "sink_count": 0, "source_count": 0,
                      "functions": []})

    if max_functions and len(all_fns) > max_functions:
        # 保留入口/路由相关函数优先，其余按文件/行号截断（容量上限，避免超大仓库拖慢 planner）
        all_fns.sort(key=lambda f: (0 if (f.get("route") or f.get("is_entry")) else 1,
                                    f["file"], f["line"]))
        all_fns = all_fns[:max_functions]

    # 分配稳定 id
    taken: set[str] = set()
    for fn in all_fns:
        fn["id"] = _fn_id(fn["file"], fn["line"], fn["qualname"], taken)

    _apply_route_registrations(all_fns, regs)

    by_name: dict[str, list[dict[str, Any]]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    for fn in all_fns:
        by_name.setdefault(fn["name"].lower(), []).append(fn)
        by_id[fn["id"]] = fn

    index: dict[str, Any] = {
        "functions": all_fns, "by_id": by_id, "by_name": by_name,
        "files": metas, "warnings": warnings,
        "file_text": file_text, "file_starts": file_starts,
        "call_graph": {"nodes": [], "edges": []},
        "regs": regs, "file_middleware": file_middleware,
    }

    # 补齐 calls/returns/assignments/conditions/source_hints（Python AST 成功者已有事实）
    for fn in all_fns:
        text = file_text.get(fn["file"], "")
        starts = file_starts.get(fn["file"], [0])
        body, base_line = _fn_body_text(fn, text, starts)
        if fn.get("lang") == "python" and fn.get("_form") == "ast":
            pass
        else:
            bm = mask_code(body, fn["lang"])
            if fn.get("lang") == "python":
                # 回退：按函数行范围做文本级提取（行号以整个文件绝对行号为准）
                lo = max(1, int(fn.get("line") or 1))
                hi = min(len(starts), int(fn.get("end_line") or lo))
                bs = starts[lo - 1] if lo - 1 < len(starts) else 0
                be = starts[hi] if hi < len(starts) else len(text)
                fn["calls"] = _scan_calls(text, mask_code(text, fn["lang"]), fn["lang"],
                                          bs, min(len(text), be), starts)
            elif fn.get("body_start", 0) > 0 and fn.get("body_end", 0) > fn.get("body_start", 0):
                fn["calls"] = _scan_calls(text, mask_code(text, fn["lang"]), fn["lang"],
                                          int(fn["body_start"]), int(fn["body_end"]), starts)
            else:
                fn["calls"] = _scan_calls(body, bm, fn["lang"], 0, len(body), starts)
            fn["returns"] = _extract_text_returns(body, bm, base_line, fn["lang"])
            fn["assignments"] = _extract_text_assignments(body, bm, base_line, fn["lang"])
            fn["conditions"] = _extract_text_conditions(body, bm, base_line, fn["lang"])
        # 回填 function 字段 / ref / source_hints
        for c in fn.get("calls") or []:
            c["function"] = fn["id"]
            c["file"] = fn["file"]
        for c in fn.get("conditions") or []:
            c["function"] = fn["id"]
            c["file"] = fn["file"]
            c["ref"] = format_ref(fn["file"], c.get("line", 1), c.get("end_line", 0))
        fn["source_hints"] = _scan_source_hints(body, base_line, fn["lang"], fn["file"], fn["id"])
        # 调用解析
        for c in fn.get("calls") or []:
            ids = _resolve_callee(c, fn, index)
            c["callee_ids"] = ids
            c["ambiguous"] = bool(not ids and len(by_name.get(str(c.get("name") or "").lower(), [])) > 1)

    # 条件分类（依赖 by_name 做 helper 展开）
    for fn in all_fns:
        for c in fn.get("conditions") or []:
            _classify_condition(c, index)
    # 访问控制
    for fn in all_fns:
        fn["access_checks"] = _build_access_checks(
            fn, index, file_middleware.get(fn["file"]))

    # 调用图边
    nodes = []
    edges: list[dict[str, Any]] = []
    for fn in all_fns:
        nodes.append({
            "id": fn["id"], "name": fn["name"], "qualname": fn["qualname"],
            "file": fn["file"], "language": fn["lang"], "line": fn["line"],
            "end_line": fn["end_line"],
            "route": (fn.get("route") or {}).get("ref") and
                     f"{fn['route'].get('method', 'ANY')} {fn['route'].get('path', '')}" or "",
            "entry": bool(fn.get("is_entry") or fn.get("route")),
            "kind": fn.get("kind") or "function",
        })
        for c in fn.get("calls") or []:
            for cid in c.get("callee_ids") or []:
                edges.append({
                    "caller": fn["id"], "callee": cid,
                    "caller_name": fn["name"],
                    "callee_name": by_id[cid]["name"],
                    "name": c["name"], "line": c["line"],
                    "file": fn["file"],
                    "ref": format_ref(fn["file"], c["line"]),
                    "kind": "recursive" if cid == fn["id"] else (
                        "ambiguous" if c.get("ambiguous") else "direct"),
                })
    seen_e: set[tuple[str, str, str, int]] = set()
    deduped_edges: list[dict[str, Any]] = []
    for e in edges:
        k = (e["caller"], e["callee"], e["name"], e["line"])
        if k in seen_e:
            continue
        seen_e.add(k)
        deduped_edges.append(e)
    for fn in all_fns:
        callees = _dedupe([e["callee"] for e in deduped_edges if e["caller"] == fn["id"]])
        callers = _dedupe([e["caller"] for e in deduped_edges if e["callee"] == fn["id"]])
        fn["callees"] = callees
        fn["callers"] = callers
    index["call_graph"] = {"nodes": nodes, "edges": deduped_edges}
    for meta in metas:
        fns_here = [f for f in all_fns if f["file"] == meta["path"]]
        meta["functions"] = [f["id"] for f in fns_here]
        meta["function_count"] = len(fns_here)
        meta["source_count"] = len([s for f in fns_here for s in (f.get("source_hints") or [])])
    return index


# --------------------------------------------------------------------------- #
# 污点状态：{tainted, sanitizers, sources, trail, vars, via_return}
# --------------------------------------------------------------------------- #
def _empty_taint() -> dict[str, Any]:
    return {"tainted": False, "sanitized": "none", "sanitizers": [], "sources": [],
            "trail": [], "vars": [], "via_return": False}


def _copy_taint(t: dict[str, Any] | None) -> dict[str, Any]:
    t = t or {}
    return {
        "tainted": bool(t.get("tainted")),
        "sanitized": str(t.get("sanitized") or "none"),
        "sanitizers": [dict(x) for x in (t.get("sanitizers") or [])],
        "sources": [dict(x) for x in (t.get("sources") or [])],
        "trail": list(t.get("trail") or []),
        "vars": list(t.get("vars") or []),
        "via_return": bool(t.get("via_return")),
    }


def _san_key(s: dict[str, Any]) -> tuple[str, str, tuple[str, ...]]:
    return (str(s.get("name") or ""), str(s.get("strength") or ""),
            tuple(sorted(str(x) for x in (s.get("for") or []))))


def _src_key(s: dict[str, Any]) -> tuple[str, str, str, str]:
    return (str(s.get("ref") or ""), str(s.get("kind") or ""),
            str(s.get("code") or ""), str(s.get("param") or ""))


def _trail_append(trail: Iterable[str], fid: str) -> list[str]:
    tr = [x for x in (trail or [])]
    if not fid:
        return tr
    if tr and tr[-1] == fid:
        return tr
    if fid in tr:
        if tr.count(fid) >= 2:
            return tr
        return (tr + [fid])[-MAX_TRAIL:]
    if len(tr) >= MAX_TRAIL:
        return tr
    return tr + [fid]


def _merge_taint(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """合并两个污点状态（may 分析）：taint/source/sanitizer/vars 并集，路径优先取已污染的。"""
    if a is None:
        return _copy_taint(b)
    if b is None:
        return _copy_taint(a)
    out = _copy_taint(a)
    out["tainted"] = bool(a.get("tainted") or b.get("tainted"))
    for s in b.get("sanitizers") or []:
        if not any(_san_key(s) == _san_key(x) for x in out["sanitizers"]):
            out["sanitizers"].append(dict(s))
    for s in b.get("sources") or []:
        if not any(_src_key(s) == _src_key(x) for x in out["sources"]):
            out["sources"].append(dict(s))
    out["vars"] = _dedupe([str(x) for x in (out["vars"] + list(b.get("vars") or []))])
    ta, tb = list(a.get("trail") or []), list(b.get("trail") or [])
    if not ta:
        out["trail"] = tb
    elif tb and len(tb) > len(ta) and tb[:len(ta)] == ta:
        out["trail"] = tb
    out["via_return"] = bool(a.get("via_return") or b.get("via_return"))
    strengths = {"none": 0, "weak": 1, "strong": 2}
    sa = max([strengths.get(s.get("strength") or "none", 0) for s in out["sanitizers"]] or [0])
    out["sanitized"] = "strong" if sa >= 2 else ("weak" if sa == 1 else "none")
    return out


def _taint_key(t: dict[str, Any]) -> tuple[Any, ...]:
    return (
        bool(t.get("tainted")),
        tuple(sorted(_san_key(s) for s in (t.get("sanitizers") or []))),
        tuple(sorted(_src_key(s) for s in (t.get("sources") or []))),
        tuple(t.get("trail") or []),
        tuple(sorted(str(x) for x in (t.get("vars") or []))),
        bool(t.get("via_return")),
    )


def _source_record(kind: str, code: str, expr: str, file: str, line: int,
                   fn_id: str, **extra: Any) -> dict[str, Any]:
    rec = {
        "kind": kind, "code": _clip(code, 120), "expr": _clip(expr, 180),
        "file": file, "line": int(line), "ref": format_ref(file, line),
        "function": fn_id,
    }
    rec.update(extra)
    return rec


_CAST_RE = re.compile(
    r"\(\s*(?:int|long|short|byte|float|double|bool(?:ean)?|uint\w*|int\d+|size_t|"
    r"char|void\s*\*)\s*\)\s*(?=[\w$*&])"
)


def _interp_fragments(raw: str, lang: str) -> list[str]:
    """提取字符串插值里的表达式片段：Python f-string / JS 模板字符串 / PHP 双引号变量。"""
    out: list[str] = []
    s = str(raw or "")
    if lang == "python":
        for m in re.finditer(
                r"(?is)\b(?:rf|fr|f|F)\s*(?P<q>'''|\"\"\"|'|\")(?P<body>.*?)(?P=q)", s):
            body = m.group("body")
            for im in re.finditer(r"(?<!\\)\{([^{}]+)\}", body):
                expr = im.group(1).strip()
                if expr and expr not in out:
                    out.append(expr)
    elif lang == "javascript":
        for m in re.finditer(r"`([^`]*)`", s, re.S):
            body = m.group(1)
            for im in re.finditer(r"\$\{([^{}]+)\}", body):
                expr = im.group(1).strip()
                if expr and expr not in out:
                    out.append(expr)
    elif lang == "php":
        for m in re.finditer(r'"((?:\\.|[^"\\])*)"', s, re.S):
            body = m.group(1)
            for im in re.finditer(
                    r"(?<!\\)(\$[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?)", body):
                expr = im.group(1).strip()
                if expr and expr not in out:
                    out.append(expr)
    return out[:12]


def _append_sanitizers(st: dict[str, Any], effects: list[dict[str, Any]],
                       ref: str) -> dict[str, Any]:
    for e in effects or []:
        e2 = {"name": e.get("name") or "sanitizer",
              "strength": e.get("strength") or "weak",
              "for": list(e.get("for") or ["*"]),
              "reason": e.get("reason") or "", "ref": ref}
        if not any(_san_key(e2) == _san_key(x) for x in st["sanitizers"]):
            st["sanitizers"].append(e2)
    strengths = {"none": 0, "weak": 1, "strong": 2}
    mx = max([strengths.get(s.get("strength") or "none", 0) for s in st["sanitizers"]] or [0])
    st["sanitized"] = "strong" if mx >= 2 else ("weak" if mx == 1 else "none")
    return st


def _eval_atoms(text: str, env: dict[str, dict[str, Any]],
                ctx: dict[str, Any]) -> dict[str, Any]:
    """表达式片段（无顶层调用）：识别直接 source、已污染变量、强制类型转换。"""
    raw = str(text or "")
    out = _empty_taint()
    if not raw.strip():
        return out
    lang = ctx["lang"]
    fn = ctx["fn"]
    line = int(ctx.get("line") or fn.get("line") or 1)
    masked = mask_code(raw, lang)
    # 只在代码区取标识符：字符串/SQL 字面量里的同名词（如 WHERE id = ? 的 id）不算变量引用
    tokens = re.findall(r"[A-Za-z_$][\w$]*", masked)
    # f-string / 模板字符串 / PHP 双引号插值：把插值表达式单独求值
    for frag in _interp_fragments(raw, lang):
        sub = _eval_atoms(frag, env, ctx)
        out = _merge_taint(out, sub)
    # 直接 source
    for src in _find_sources(raw, lang):
        out["tainted"] = True
        rec = _source_record("request", src, raw, fn["file"], line, fn["id"])
        if not any(_src_key(rec) == _src_key(x) for x in out["sources"]):
            out["sources"].append(rec)
    # 已污染变量（token 命中 env）
    for tok in tokens:
        st = env.get(tok)
        if st and st.get("tainted"):
            out = _merge_taint(out, st)
            if tok not in out["vars"]:
                out["vars"].append(tok)
    if out["tainted"]:
        out["vars"] = _dedupe(out["vars"] + tokens)
        out["trail"] = _trail_append(out["trail"], fn["id"])
        if _CAST_RE.search(raw):
            out = _append_sanitizers(
                out,
                [{"name": "numeric-cast", "strength": "strong", "for": ["*"],
                  "reason": "C 风格数值强转"}],
                format_ref(fn["file"], line),
            )
    return out


def _eval_call(call: dict[str, Any], env: dict[str, dict[str, Any]],
               ctx: dict[str, Any]) -> dict[str, Any]:
    """求值一次调用：返回 {args: [Taint], state: Taint}。"""
    lang = ctx["lang"]
    fn = ctx["fn"]
    line = int(call.get("line") or ctx.get("line") or fn.get("line") or 1)
    ctx = dict(ctx)
    ctx["line"] = line
    args_raw = call.get("args") or []
    arg_states = [_eval_expr(a, env, ctx) for a in args_raw]
    chain = str(call.get("chain") or "")
    name = str(call.get("name") or "")
    cl = chain.lower()
    nl = name.lower()
    ref = format_ref(fn["file"], line)

    # 1) 清洗/转换调用
    effects = _sanitizer_effect(call)
    if effects:
        res = _empty_taint()
        for a in arg_states:
            res = _merge_taint(res, a)
        if res["tainted"]:
            res = _append_sanitizers(res, effects, ref)
            res["trail"] = _trail_append(res["trail"], fn["id"])
            res["vars"] = _dedupe(res["vars"] + re.findall(r"[A-Za-z_$][\w$]*", chain))
        return {"args": arg_states, "state": res, "kind": "sanitizer"}

    # 2) 项目内函数调用 → 用返回摘要（固定点里迭代）
    callee_ids = call.get("callee_ids")
    if callee_ids is None:
        callee_ids = _resolve_callee(
            {**call, "receiver": _chain_receiver(chain)}, fn, ctx["index"])
    if callee_ids:
        res = _empty_taint()
        for cid in callee_ids:
            summ = (ctx.get("summaries") or {}).get(cid) or {}
            ret = summ.get("ret") or {}
            if ret.get("tainted"):
                st = _copy_taint(ret)
                st["trail"] = _trail_append(st["trail"], fn["id"])
                st["via_return"] = True
                res = _merge_taint(res, st)
        for a in arg_states:
            if a.get("tainted"):
                res["vars"] = _dedupe(res["vars"] + list(a.get("vars") or []))
        return {"args": arg_states, "state": res, "kind": "call"}

    # 3) 标量/比较类 builtin：不把参数污点当返回值污点
    if _is_scalar_call(chain, name):
        return {"args": arg_states, "state": _empty_taint(), "kind": "scalar"}

    # 4) 未知调用：参数污点 + 调用链/接收者里的 source/变量（构造器、格式化、字符串变换等）
    res = _empty_taint()
    for a in arg_states:
        res = _merge_taint(res, a)
    # 追加 "("：部分 source 模式要求调用括号（如 Java request.getInputStream()），
    # 而 chain_raw 不含参数列表。
    chain_text = str(call.get("chain_raw") or chain)
    chain_atoms = _eval_atoms(chain_text + "(", env, ctx)
    if chain_atoms.get("sources") and call.get("text"):
        for s in chain_atoms["sources"]:
            if s.get("kind") == "request":
                s["expr"] = _clip(str(call.get("text") or ""), 180)
    res = _merge_taint(res, chain_atoms)
    if res["tainted"]:
        res["trail"] = _trail_append(res["trail"], fn["id"])
    return {"args": arg_states, "state": res, "kind": "unknown"}


def _eval_expr(expr: Any, env: dict[str, dict[str, Any]],
               ctx: dict[str, Any]) -> dict[str, Any]:
    """递归求值表达式：顶层调用分别处理，调用之间/之外按 atoms 处理。"""
    raw = str(expr or "").strip()
    if not raw:
        return _empty_taint()
    lang = ctx["lang"]
    calls = _outermost_calls(_calls_in_expr(raw, lang))
    if not calls:
        return _eval_atoms(raw, env, ctx)
    out = _empty_taint()
    pos = 0
    for c in calls:
        c = dict(c)
        c["function"] = ctx["fn"]["id"]
        c["file"] = ctx["fn"]["file"]
        c["line"] = int(ctx.get("line") or ctx["fn"].get("line") or 1)
        if c["start"] > pos:
            out = _merge_taint(out, _eval_atoms(raw[pos:c["start"]], env, ctx))
        out = _merge_taint(out, _eval_call(c, env, ctx)["state"])
        pos = c["end"]
    if pos < len(raw):
        out = _merge_taint(out, _eval_atoms(raw[pos:], env, ctx))
    return out


# --------------------------------------------------------------------------- #
# flow 构造
# --------------------------------------------------------------------------- #
def _call_context(text: str, line: int, end_line: int = 0, pad: int = 2) -> list[dict[str, Any]]:
    lines = text.splitlines()
    if not lines:
        return []
    lo = max(1, int(line) - pad)
    hi = min(len(lines), max(int(line), int(end_line or line)) + pad)
    return [{"line": i, "text": lines[i - 1][:240]} for i in range(lo, hi + 1)]


def _sink_arg_taint(match: dict[str, Any], args: list[dict[str, Any]],
                    receiver: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """按 sink 规则选取相关参数；返回 (effective_taint, parameterized)。"""
    cat = match.get("category") or ""
    empty = _empty_taint()

    def merge_list(xs: list[dict[str, Any]]) -> dict[str, Any]:
        out = _empty_taint()
        for x in xs:
            out = _merge_taint(out, x)
        return out

    if cat == "sql":
        a0 = args[0] if args else empty
        rest = merge_list(args[1:])
        if a0.get("tainted"):
            return _copy_taint(a0), False
        if rest.get("tainted"):
            return rest, True  # 首参常量/未污染 + 后续绑定参数被污染 → 疑似参数化
        if not args and receiver.get("tainted"):
            return receiver, False
        return empty, False
    if match.get("all_args"):
        eff = merge_list(args)
        if not eff.get("tainted"):
            eff = _merge_taint(eff, receiver)
        return eff, False
    indices = [i for i in (match.get("indices") or [0]) if isinstance(i, int)]
    selected = [args[i] for i in indices if 0 <= i < len(args)]
    eff = merge_list(selected)
    if not eff.get("tainted"):
        eff = _merge_taint(eff, receiver)
    return eff, False


def _applicable_sanitizers(taint: dict[str, Any], category: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for s in taint.get("sanitizers") or []:
        applies = s.get("for") or []
        if "*" in applies or category in applies:
            out.append(dict(s))
    return out


def _make_flow(fn: dict[str, Any], call: dict[str, Any],
               matches: list[dict[str, Any]], effective: dict[str, Any],
               parameterized: bool, index: dict[str, Any]) -> dict[str, Any]:
    by_id = index["by_id"]
    match = matches[0]
    cat = match["category"]
    trail = [fid for fid in (effective.get("trail") or []) if fid in by_id]
    deduped: list[str] = []
    for fid in trail:
        if not deduped or deduped[-1] != fid:
            deduped.append(fid)
    if not deduped:
        deduped = [fn["id"]]
    if deduped[-1] != fn["id"]:
        deduped.append(fn["id"])
    frames = [by_id[fid] for fid in deduped if fid in by_id]
    if not frames:
        frames = [fn]
    text = index["file_text"].get(fn["file"], "")
    sink_ref = format_ref(fn["file"], call.get("line", fn["line"]), call.get("end_line", 0))
    source_list = [dict(s) for s in (effective.get("sources") or [])]
    if not source_list:
        source_list = [{"kind": "unknown", "code": "", "expr": "", "file": fn["file"],
                        "line": fn["line"], "ref": format_ref(fn["file"], fn["line"]),
                        "function": fn["id"]}]
    source_list.sort(key=lambda s: 0 if s.get("kind") == "request" else (
        1 if s.get("kind") == "request_param" else 2))
    source = source_list[0]
    tvars = set(str(x) for x in (effective.get("vars") or []))
    for s in source_list:
        tvars.update(re.findall(r"[A-Za-z_$][\w$]*", f"{s.get('code', '')} {s.get('expr', '')}"))

    access_kinds = {"auth", "tenant", "owner", "permission"}
    flow_conds: list[dict[str, Any]] = []
    seen_cond: set[tuple[str, str, str]] = set()

    def add_cond(c: dict[str, Any], *, via: str = "", frame_name: str = "") -> None:
        key = (str(c.get("ref") or ""), str(c.get("code") or ""), via)
        if key in seen_cond:
            return
        seen_cond.add(key)
        flow_conds.append({
            "ref": c.get("ref") or "",
            "line": c.get("line") or 0,
            "end_line": c.get("end_line") or c.get("line") or 0,
            "kind": c.get("kind") or "branch",
            "strength": c.get("strength") or "unknown",
            "checks": list(c.get("checks") or []),
            "code": _clip(c.get("code") or "", 220),
            "function": frame_name,
            "via": via,
            "rejects": bool(c.get("rejects") or c.get("else_rejects")),
        })

    for frame in frames:
        for c in frame.get("conditions") or []:
            is_access = c.get("kind") in access_kinds
            intersects = bool(set(c.get("variables") or []) & tvars)
            if not (is_access or (c.get("guard") and intersects)
                    or (c.get("checks") and c.get("rejects") and intersects)):
                continue
            add_cond(c, frame_name=frame.get("qualname") or frame.get("name") or "")
            for h in c.get("helpers") or []:
                for hc in h.get("conditions") or []:
                    add_cond(hc, via=str(h.get("name") or ""), frame_name=frame.get("name") or "")

    # 访问控制聚合
    access: dict[str, list[dict[str, Any]]] = {k: [] for k in
                                               ("auth", "tenant", "owner", "permission")}

    def add_access(kind: str, via: str, ref: str, *, source_name: str = "condition",
                   code: str = "") -> None:
        if kind not in access:
            return
        if any(x.get("via") == via and x.get("ref") == ref for x in access[kind]):
            return
        access[kind].append({"kind": kind, "via": via, "ref": ref, "source": source_name,
                             "code": _clip(code, 140)})

    for frame in frames:
        for a in frame.get("access_checks") or []:
            add_access(str(a.get("kind") or ""), str(a.get("via") or ""),
                       str(a.get("ref") or ""), source_name=str(a.get("source") or ""),
                       code=str(a.get("code") or ""))
    for c in flow_conds:
        if c["kind"] in access_kinds and c.get("via"):
            add_access(c["kind"], c["via"], c["ref"], source_name="helper", code=c["code"])

    access_summary = {
        "auth_observed": bool(access["auth"] or access["permission"]),
        "tenant_observed": bool(access["tenant"]),
        "owner_observed": bool(access["owner"]),
        "permission_observed": bool(access["permission"]),
    }
    access_notes: list[str] = []
    if not access_summary["auth_observed"]:
        access_notes.append("未在索引代码中观察到鉴权/权限检查（可能在上层中间件/网关/路由分组，需运行时确认）")
    if not access_summary["tenant_observed"]:
        access_notes.append("未观察到 tenant 约束；多租户接口需确认是否存在越权")
    if not access_summary["owner_observed"]:
        access_notes.append("未观察到 owner/归属校验；对象级越权（IDOR）需运行时确认")
    if access["auth"] or access["permission"]:
        access_notes.append("观察到鉴权/权限检查；仍需确认是否覆盖当前 sink 与对象级归属")

    sanitizers = _applicable_sanitizers(effective, cat)
    eff_strength = "none"
    if any(s.get("strength") == "strong" for s in sanitizers):
        eff_strength = "strong"
    elif sanitizers:
        eff_strength = "weak"
    validation_conds = [c for c in flow_conds
                        if c["kind"] in {"validation", "sanitizer"}
                        and c.get("strength") not in {"presence", "unknown"}]
    access_any = bool(access["auth"] or access["permission"] or access["tenant"]
                      or access["owner"])
    frames_len = len(frames)
    via_return = bool(effective.get("via_return"))
    if parameterized or eff_strength == "strong":
        confidence = "low"
    elif eff_strength == "weak" or validation_conds or frames_len > 2 or via_return:
        confidence = "medium"
    else:
        confidence = "high"
    candidate = not (parameterized or eff_strength == "strong")

    caveats: list[str] = [
        "静态启发式候选（未执行/未联网），不是 proof；必须核对源码上下文并做运行时验证。",
    ]
    if eff_strength == "strong":
        names = "、".join(_dedupe(s.get("name") for s in sanitizers if s.get("strength") == "strong"))
        caveats.append(f"观察到对 {cat} 有效的强清洗/转义（{names}）；仍可能被上下文/绕过/误判，需人工确认。")
    elif eff_strength == "weak":
        names = "、".join(_dedupe(s.get("name") for s in sanitizers))
        caveats.append(f"仅观察到弱清洗/黑名单（{names}），通常可绕过或仅覆盖部分上下文。")
    if validation_conds:
        caveats.append("观察到校验/过滤条件（见 conditions）；需确认 allowlist 是否完整、能否参数污染/绕过。")
    if parameterized:
        caveats.append("SQL 首参为常量/未污染、污染值在绑定参数中：按参数化查询降级；仍检查 ORM raw 片段。")
    if via_return:
        caveats.append("污点经函数返回值回流调用者；依赖名称解析与返回摘要，需核对被调函数实现。")
    if frames_len > 2:
        caveats.append("跨多层调用，依赖名称/同文件启发式解析；动态分发/依赖注入可能改变实际目标。")
    if not validation_conds and eff_strength == "none":
        caveats.append("未识别到校验/清洗条件；不代表不存在（可能在上层、helper 或框架内）。")
    caveats.extend(access_notes[:2])

    # sink 上下文（多行）
    ctx_lines = _call_context(text, int(call.get("line") or 1),
                              int(call.get("end_line") or 0), pad=2)
    call_text = str(call.get("text") or call.get("chain") or "").strip()
    entry_frame = next((f for f in frames if f.get("route")), None) or \
        next((f for f in frames if f.get("is_entry")), None) or frames[0]
    route_map = entry_frame.get("route") or {}
    route_s = ""
    if route_map:
        route_s = f"{route_map.get('method') or 'ANY'} {route_map.get('path') or ''}".strip()
    entry = {
        "id": entry_frame.get("id"), "name": entry_frame.get("name"),
        "file": entry_frame.get("file"), "line": entry_frame.get("line"),
        "route": route_s,
    }
    sink = {
        "file": fn["file"], "line": int(call.get("line") or fn["line"]),
        "end_line": int(call.get("end_line") or call.get("line") or fn["line"]),
        "ref": sink_ref, "name": str(call.get("name") or ""),
        "chain": str(call.get("chain") or ""), "category": cat,
        "categories": _dedupe([m["category"] for m in matches]),
        "reason": match.get("reason") or "",
        "code": call_text[:600], "args": [str(a)[:250] for a in (call.get("args") or [])],
        "function": fn["id"], "function_name": fn.get("qualname") or fn.get("name") or "",
        "context": ctx_lines,
    }
    src_code = str(source.get("code") or source.get("expr") or "")
    chain_names = " → ".join(str(f.get("name") or "") for f in frames)
    why = (f"{source.get('ref')} `{_clip(src_code, 48)}` → {chain_names} → "
           f"{cat} `{_clip(call.get('name'), 28)}` @ {sink_ref}；conf={confidence}"
           + ("；校验/清洗=" + "、".join(_dedupe([c['kind'] + ':' + c['strength']
                                                 for c in validation_conds])) if validation_conds else "")
           + ("；auth 未观察到" if not access_summary["auth_observed"] else "；auth=" +
              "、".join([x['via'] for x in (access['auth'] + access['permission'])][:2])))
    evidence_refs = _dedupe([sink_ref] + [s.get("ref") for s in source_list if s.get("ref")]
                            + [c["ref"] for c in flow_conds if c.get("ref")])[:16]
    path = [{"id": f.get("id"), "name": f.get("name"), "file": f.get("file"),
             "line": f.get("line"),
             "route": (f"{f['route'].get('method', 'ANY')} {f['route'].get('path', '')}".strip()
                       if f.get("route") else "")}
            for f in frames]
    fid_src = "|".join([sink_ref, cat, str(source.get("ref") or ""),
                        ",".join(str(x) for x in (source.get("code") or ""))])
    flow = {
        "id": "flow-" + _sha1(fid_src)[:10],
        "schema": "qsight.code_audit.flow.v1",
        "heuristic": True,
        "proof_claimed": False,
        "requires_runtime_verification": True,
        "sink_category": cat,
        "category": cat,
        "source": source,
        "sources": source_list,
        "sink": sink,
        "entry": entry,
        "route": route_s,
        "path": path,
        "call_chain": [f.get("name") for f in frames],
        "via_return": via_return,
        "conditions": flow_conds,
        "validation": validation_conds,
        "sanitizers": sanitizers,
        "sanitized": eff_strength,
        "sanitized_effective": eff_strength,
        "parameterized": bool(parameterized),
        "guarded": bool(validation_conds or access_any),
        "access": access,
        "access_summary": access_summary,
        "access_notes": access_notes,
        "confidence": confidence,
        "candidate": bool(candidate),
        "why": why,
        "caveats": caveats,
        "evidence_refs": evidence_refs,
        "taint_vars": sorted(tvars)[:30],
    }
    return flow


def _analyze_function(fn: dict[str, Any], param_in: dict[str, dict[str, Any]],
                      summaries: dict[str, dict[str, Any]],
                      index: dict[str, Any]) -> dict[str, Any]:
    """按行序执行函数内事件：赋值/return/调用求值（may-taint 近似）。"""
    lang = fn["lang"]
    env: dict[str, dict[str, Any]] = {}
    for pname in fn.get("param_names") or []:
        st = _copy_taint(param_in.get(pname))
        if st["tainted"]:
            st["vars"] = _dedupe(st["vars"] + [pname])
            st["trail"] = _trail_append(st["trail"], fn["id"])
        env[pname] = st
    ctx = {"fn": fn, "summaries": summaries, "index": index, "lang": lang,
           "file": fn["file"], "line": fn["line"]}
    events: list[tuple[int, int, str, Any]] = []
    for a in fn.get("assignments") or []:
        events.append((int(a.get("line") or 1), 0, "assign", a))
    for r in fn.get("returns") or []:
        events.append((int(r.get("line") or 1), 1, "return", r))
    for i, c in enumerate(fn.get("calls") or []):
        events.append((int(c.get("line") or 1), 2, "call", (i, c)))
    events.sort(key=lambda x: (x[0], x[1], x[2]))

    returns: list[dict[str, Any]] = []
    call_results: list[dict[str, Any]] = []
    sink_hits: list[dict[str, Any]] = []
    for line, _ord, kind, obj in events:
        ctx["line"] = line
        if kind == "assign":
            st = _eval_expr(obj.get("expr"), env, ctx)
            for tname in obj.get("targets") or []:
                st2 = _copy_taint(st)
                if st2["tainted"]:
                    st2["vars"] = _dedupe(st2["vars"] + [tname])
                    st2["trail"] = _trail_append(st2["trail"], fn["id"])
                if obj.get("op") in {"+=", "-=", "*=", "/=", ".=", "|=", "&="}:
                    prev = env.get(tname)
                    if prev and prev.get("tainted"):
                        st2 = _merge_taint(prev, st2)
                env[tname] = st2
        elif kind == "return":
            st = _eval_expr(obj.get("expr"), env, ctx)
            returns.append({"line": obj.get("line") or line,
                            "end_line": obj.get("end_line") or line,
                            "expr": obj.get("expr") or "", "taint": st})
        else:
            _i, c = obj
            cres = _eval_call(c, env, ctx)
            call_results.append({"call": c, "args": cres["args"], "state": cres["state"]})
            # 已解析到项目内函数（如本地 execute() / query()）的调用不是 sink，
            # 继续跟踪其函数体即可（避免把本地函数名误判为 DB/命令 sink）。
            matches = [] if c.get("callee_ids") else _sink_matches(c)
            if matches:
                # receiver 变量污点（如 Path.read_text() / ois.readObject() / curl_exec($ch)）
                recv_text = str(c.get("receiver") or "")
                recv_state = _eval_atoms(recv_text, env, ctx) if recv_text else _empty_taint()
                eff, parameterized = _sink_arg_taint(matches[0], cres["args"], recv_state)
                if eff.get("tainted"):
                    flow = _make_flow(fn, c, matches, eff, parameterized, index)
                    sink_hits.append({"call": c, "flow": flow})
    return {"env": env, "returns": returns, "call_results": call_results,
            "sink_hits": sink_hits}


def _fallback_conditions(index: dict[str, Any]) -> None:
    """占位：保留函数以便未来扩展（当前条件分类在 _build_index 已完成）。"""
    return


def _state_key(param_in: dict[str, dict[str, dict[str, Any]]],
               summaries: dict[str, dict[str, Any]]) -> tuple[Any, ...]:
    parts: list[Any] = []
    for fid in sorted(param_in):
        for p in sorted(param_in[fid]):
            parts.append((fid, p, _taint_key(param_in[fid][p])))
    for fid in sorted(summaries):
        parts.append(("ret", fid, _taint_key(summaries[fid].get("ret") or _empty_taint())))
    return tuple(parts)


def _taint_analysis(index: dict[str, Any], *,
                    max_iters: int = DEFAULT_MAX_ITERS) -> dict[str, Any]:
    """跨函数污点固定点：entry 参数 → 调用参数 → 返回摘要 → sink 流。"""
    fns = index["functions"]
    by_id = index["by_id"]
    seed: dict[str, dict[str, dict[str, Any]]] = {}
    for fn in fns:
        seed[fn["id"]] = {p: _empty_taint() for p in (fn.get("param_names") or [])}
        if not (fn.get("is_entry") or fn.get("route")):
            continue
        for p in fn.get("params") or []:
            pname = str(p.get("name") or "")
            if pname not in (fn.get("param_names") or []):
                continue
            if _entry_param_skip(p, fn["lang"]):
                continue
            st = _empty_taint()
            st["tainted"] = True
            st["sources"] = [_source_record(
                "request_param", pname, str(p.get("raw") or pname), fn["file"],
                fn["line"], fn["id"], param=pname)]
            st["trail"] = [fn["id"]]
            st["vars"] = [pname]
            seed[fn["id"]][pname] = st
    param_in = seed
    summaries: dict[str, dict[str, Any]] = {
        fn["id"]: {"ret": _empty_taint(), "returns": []} for fn in fns
    }
    states: dict[str, dict[str, Any]] = {}
    converged = False
    iters = 0
    for it in range(max(1, int(max_iters))):
        iters = it + 1
        states = {fn["id"]: _analyze_function(fn, param_in[fn["id"]], summaries, index)
                  for fn in fns}
        new_summaries: dict[str, dict[str, Any]] = {}
        for fn in fns:
            st = states[fn["id"]]
            ret = _empty_taint()
            rets: list[dict[str, Any]] = []
            for r in st.get("returns") or []:
                ret = _merge_taint(ret, r["taint"])
                rets.append({"line": r["line"], "end_line": r["end_line"],
                             "expr": r["expr"], "taint": r["taint"]})
            new_summaries[fn["id"]] = {"ret": ret, "returns": rets}
        new_param: dict[str, dict[str, dict[str, Any]]] = {
            fid: {p: _copy_taint(v) for p, v in d.items()} for fid, d in seed.items()
        }
        for caller in fns:
            st = states[caller["id"]]
            for cr in st.get("call_results") or []:
                call = cr["call"]
                cids = call.get("callee_ids") or []
                if not cids:
                    continue
                for cid in cids:
                    callee = by_id.get(cid)
                    if not callee:
                        continue
                    pnames = callee.get("param_names") or []
                    pos_i = 0
                    for raw_arg, astate in zip(call.get("args") or [], cr.get("args") or []):
                        kw = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)", str(raw_arg))
                        if kw and kw.group(1) in pnames:
                            pname = kw.group(1)
                        else:
                            if pos_i >= len(pnames):
                                pos_i += 1
                                continue
                            pname = pnames[pos_i]
                            pos_i += 1
                        if not astate.get("tainted"):
                            continue
                        old = new_param[cid].get(pname) or _empty_taint()
                        merged = _merge_taint(old, astate)
                        merged["trail"] = _trail_append(merged["trail"], cid)
                        merged["vars"] = _dedupe(merged["vars"] + [pname])
                        new_param[cid][pname] = merged
        old_key = _state_key(param_in, summaries)
        new_key = _state_key(new_param, new_summaries)
        param_in, summaries = new_param, new_summaries
        if new_key == old_key:
            converged = True
            break
    # 用收敛后的摘要/参数状态做最终一遍，收集 flows
    final_states = {fn["id"]: _analyze_function(fn, param_in[fn["id"]], summaries, index)
                    for fn in fns}
    flows: list[dict[str, Any]] = []
    for fn in fns:
        for hit in final_states[fn["id"]].get("sink_hits") or []:
            flows.append(hit["flow"])
    # 去重
    dedup: dict[str, dict[str, Any]] = {}
    for f in flows:
        k = f["id"] + "|" + f.get("sink_category", "")
        if k not in dedup:
            dedup[k] = f
    flows = list(dedup.values())
    return {"flows": flows, "states": final_states, "summaries": summaries,
            "param_in": param_in, "converged": converged, "iterations": iters,
            "by_id": by_id}


# --------------------------------------------------------------------------- #
# 输出整理：source_map 产物 / 渲染 / planner
# --------------------------------------------------------------------------- #
_CONF_ORDER = {"high": 0, "medium": 1, "low": 2}
_CAT_ORDER = {"exec": 0, "deser": 1, "sql": 2, "template": 3, "ssrf": 4, "file": 5}
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CACHE_TTL = 45.0
_CACHE_MAX = 12


def _compact_condition(c: dict[str, Any]) -> dict[str, Any]:
    out = {
        "file": c.get("file"), "line": c.get("line"), "end_line": c.get("end_line"),
        "ref": c.get("ref"), "kind": c.get("kind") or "branch",
        "strength": c.get("strength") or "unknown",
        "checks": list(c.get("checks") or []),
        "code": c.get("code") or "",
        "guard": bool(c.get("guard")),
        "rejects": bool(c.get("rejects")),
        "else_rejects": bool(c.get("else_rejects")),
        "variables": list(c.get("variables") or [])[:20],
        "via": list(c.get("via") or []),
    }
    hs = c.get("helpers") or []
    if hs:
        out["helpers"] = [{"name": h.get("name"), "ref": h.get("ref"),
                           "kind": h.get("kind"), "strength": h.get("strength"),
                           "conditions": [dict(x) for x in (h.get("conditions") or [])]}
                          for h in hs]
    return out


def _public_sink(fn: dict[str, Any], call: dict[str, Any],
                 matches: list[dict[str, Any]], index: dict[str, Any]) -> dict[str, Any]:
    text = index["file_text"].get(fn["file"], "")
    primary = matches[0]
    return {
        "file": fn["file"], "line": int(call.get("line") or fn["line"]),
        "end_line": int(call.get("end_line") or call.get("line") or fn["line"]),
        "ref": format_ref(fn["file"], call.get("line") or fn["line"],
                          call.get("end_line") or 0),
        "category": primary["category"],
        "categories": _dedupe([m["category"] for m in matches]),
        "name": str(call.get("name") or ""),
        "chain": str(call.get("chain") or ""),
        "reason": primary.get("reason") or "",
        "code": str(call.get("text") or "").strip()[:600],
        "args": [str(a)[:250] for a in (call.get("args") or [])],
        "function": fn["id"],
        "function_name": fn.get("qualname") or fn.get("name") or "",
        "context": _call_context(text, int(call.get("line") or 1),
                                 int(call.get("end_line") or 0), pad=2),
        "heuristic": True,
    }


def _public_function(fn: dict[str, Any], index: dict[str, Any]) -> dict[str, Any]:
    route = fn.get("route")
    return {
        "id": fn["id"], "name": fn["name"], "qualname": fn["qualname"],
        "owner": fn.get("owner") or "", "file": fn["file"],
        "language": fn["lang"], "kind": fn.get("kind") or "function",
        "line": fn["line"], "start_line": fn.get("start_line") or fn["line"],
        "end_line": fn["end_line"],
        "params": [{"name": p.get("name"), "type": p.get("type") or "",
                    "default": p.get("default") or "", "raw": str(p.get("raw") or "")[:160]}
                   for p in (fn.get("params") or [])],
        "params_raw": str(fn.get("params_raw") or "")[:400],
        "decorators": [str(d.get("text") or "")[:240] for d in (fn.get("decorators") or [])][:12],
        "route": route,
        "is_entry": bool(fn.get("is_entry") or route),
        "is_method": bool(fn.get("is_method")),
        "calls": [{"name": c.get("name"), "chain": c.get("chain"),
                   "line": c.get("line"),
                   "ref": format_ref(fn["file"], c.get("line") or fn["line"]),
                   "callee_ids": list(c.get("callee_ids") or [])}
                  for c in (fn.get("calls") or [])[:80]],
        "callees": list(fn.get("callees") or []),
        "callers": list(fn.get("callers") or []),
        "returns": len(fn.get("returns") or []),
        "return_tainted": bool(fn.get("_return_tainted")),
        "condition_count": len(fn.get("conditions") or []),
        "access_checks": [dict(a) for a in (fn.get("access_checks") or [])][:20],
        "source_hints": [{"ref": s.get("ref"), "line": s.get("line"),
                          "code": _clip(s.get("code"), 120),
                          "kind": s.get("kind") or "request"}
                         for s in (fn.get("source_hints") or [])[:20]],
    }


def _empty_result(workdir: Any = None, brief: Any = None) -> dict[str, Any]:
    root = ""
    if workdir not in (None, ""):
        with contextlib.suppress(Exception):
            root = str(Path(str(workdir)).expanduser().resolve())
    res: dict[str, Any] = {
        "schema": SCHEMA, "tool": "code_audit_flow", "version": VERSION,
        "generated_at": _iso(), "root": root,
        "brief": _clip(brief, 400) if brief else "",
        "heuristic": True, "proof_claimed": False,
        "requires_runtime_verification": True,
        "limitations": list(_LIMITATIONS),
        "languages": [],
        "files": [], "functions": [], "entrypoints": [],
        "call_graph": {"nodes": [], "edges": [],
                       "stats": {"nodes": 0, "edges": 0, "unresolved_calls": 0}},
        "sources": [], "sinks": [], "conditions": [],
        "access_checks": {"auth": [], "tenant": [], "owner": [], "permission": []},
        "flows": [], "candidates": [], "dismissed": [],
        "unresolved_calls": [],
        "summary": {"files": 0, "functions": 0, "entrypoints": 0, "call_edges": 0,
                    "sinks": 0, "sinks_by_category": {}, "sources": 0,
                    "conditions": 0, "flows": 0, "candidates": 0, "dismissed": 0,
                    "confidence": {"high": 0, "medium": 0, "low": 0},
                    "high_confidence": 0, "iterations": 0, "converged": True,
                    "truncated": False, "languages": []},
        "warnings": [],
        "source_map": {},
    }
    res["source_map"] = to_source_map(res)
    return res


def _collect_sources(index: dict[str, Any], taint: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(rec: dict[str, Any]) -> None:
        key = (str(rec.get("ref") or ""), str(rec.get("code") or ""),
               str(rec.get("kind") or ""))
        if not key[0] or key in seen:
            return
        seen.add(key)
        out.append(rec)

    for fn in index["functions"]:
        for s in fn.get("source_hints") or []:
            add({"file": s.get("file"), "line": s.get("line"), "ref": s.get("ref"),
                 "function": s.get("function"), "function_name":
                     fn.get("qualname") or fn.get("name"),
                 "code": _clip(s.get("code"), 120), "kind": "request"})
    for fid, params in (taint.get("param_in") or {}).items():
        fn = index["by_id"].get(fid) or {}
        for _p, st in params.items():
            for s in st.get("sources") or []:
                add({"file": s.get("file"), "line": s.get("line"), "ref": s.get("ref"),
                     "function": s.get("function"), "function_name":
                         fn.get("qualname") or fn.get("name"),
                     "code": _clip(s.get("code"), 120),
                     "kind": s.get("kind") or "request_param",
                     "param": s.get("param") or ""})
    for f in taint.get("flows") or []:
        for s in f.get("sources") or []:
            add({"file": s.get("file"), "line": s.get("line"), "ref": s.get("ref"),
                 "function": s.get("function"),
                 "function_name": next((p.get("name") for p in f.get("path") or []
                                        if p.get("id") == s.get("function")), ""),
                 "code": _clip(s.get("code"), 120), "kind": s.get("kind") or "request",
                 "param": s.get("param") or ""})
    out.sort(key=lambda x: (str(x.get("file") or ""), int(x.get("line") or 0),
                            str(x.get("code") or "")))
    return out[:160]


def analyze(workdir: Any = None, *, files: Any = None, brief: Any = None,
            max_files: int = DEFAULT_MAX_FILES, max_bytes: int = DEFAULT_MAX_BYTES,
            max_functions: int = DEFAULT_MAX_FUNCTIONS,
            max_flows: int = DEFAULT_MAX_FLOWS,
            max_iters: int = DEFAULT_MAX_ITERS,
            use_cache: bool = True) -> dict[str, Any]:
    """分析工作区/文件文本：函数索引 → 调用图 → 跨函数污点 → sink 候选流。

    ``workdir`` 可为工作区目录；``files`` 可为 ``[{path,text}]`` / ``{path: text}`` /
    路径列表（配合 workdir 读取）。返回 ``source_map`` 产物字段（``result["source_map"]``）
    以及详细 ``flows`` / ``candidates``。任何解析异常都降级，不抛出（除非调用参数极端非法）；
    无源码时返回空结构（``flows=[]``）。**结果是静态启发式候选，不是漏洞证明。**
    """
    try:
        loaded = collect_files(workdir, files, max_files=max_files, max_bytes=max_bytes)
    except Exception:
        loaded = []
    root = ""
    if workdir not in (None, ""):
        with contextlib.suppress(Exception):
            root = str(Path(str(workdir)).expanduser().resolve())
    if not loaded:
        return _empty_result(workdir, brief)
    key = _sha1("|".join(f"{f['path']}:{_sha1(f['text'])}" for f in loaded)
                + f"|{int(max_flows)}|{int(max_iters)}|{int(max_functions)}|root={root}")
    now = time.time()
    if use_cache:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < _CACHE_TTL:
            out = copy.deepcopy(hit[1])
            out["cached"] = True
            return out
    started = time.time()
    warnings: list[str] = []
    index = _build_index(loaded, max_functions=max_functions)
    warnings.extend(index.get("warnings") or [])
    all_fns = index["functions"]
    taint: dict[str, Any] = {"flows": [], "param_in": {}, "converged": True,
                             "iterations": 0, "states": {}, "summaries": {}}
    if int(max_flows) > 0 and all_fns:
        try:
            taint = _taint_analysis(index, max_iters=max_iters)
        except Exception as exc:  # 污点引擎异常不阻断索引产物
            warnings.append(f"taint engine degraded: {type(exc).__name__}")
            taint = {"flows": [], "param_in": {}, "converged": False,
                     "iterations": 0, "states": {}, "summaries": {}}
    # 返回摘要（用于 return_tainted）
    for fid, summ in (taint.get("summaries") or {}).items():
        fn = index["by_id"].get(fid)
        if fn is not None:
            fn["_return_tainted"] = bool((summ.get("ret") or {}).get("tainted"))
    all_flows: list[dict[str, Any]] = list(taint.get("flows") or [])
    all_flows.sort(key=lambda f: (
        0 if f.get("candidate") else 1,
        _CONF_ORDER.get(f.get("confidence"), 9),
        _CAT_ORDER.get(f.get("sink_category"), 9),
        str((f.get("sink") or {}).get("file") or ""),
        int((f.get("sink") or {}).get("line") or 0),
    ))
    flows_cap = int(max_flows) if int(max_flows) > 0 else 0
    flows = all_flows[:flows_cap]
    candidates = [f for f in flows if f.get("candidate")]
    dismissed = [f for f in flows if not f.get("candidate")]

    # sinks / conditions 汇总
    sinks_out: list[dict[str, Any]] = []
    sinks_by_cat: dict[str, int] = {}
    conditions_out: list[dict[str, Any]] = []
    access_all: dict[str, list[dict[str, Any]]] = {
        "auth": [], "tenant": [], "owner": [], "permission": []}
    unresolved: list[dict[str, Any]] = []
    unresolved_total = 0
    for fn in all_fns:
        for c in fn.get("calls") or []:
            matches = [] if c.get("callee_ids") else _sink_matches(c)
            if matches:
                sinks_out.append(_public_sink(fn, c, matches, index))
                for m in matches:
                    sinks_by_cat[m["category"]] = sinks_by_cat.get(m["category"], 0) + 1
            if not c.get("callee_ids"):
                nm = str(c.get("name") or "").lower()
                if nm not in index["by_name"]:
                    unresolved_total += 1
                    if len(unresolved) < 40:
                        unresolved.append({"function": fn["id"], "function_name": fn["name"],
                                           "name": c.get("name"), "chain": c.get("chain"),
                                           "line": c.get("line"),
                                           "ref": format_ref(fn["file"], c.get("line") or fn["line"])})
        for c in fn.get("conditions") or []:
            cc = _compact_condition(c)
            cc["function"] = fn["id"]
            cc["function_name"] = fn.get("qualname") or fn.get("name")
            conditions_out.append(cc)
        for a in fn.get("access_checks") or []:
            k = a.get("kind")
            if k in access_all:
                rec = {"function": fn["id"], "function_name": fn.get("qualname") or fn["name"],
                       "ref": a.get("ref"), "via": a.get("via"), "source": a.get("source"),
                       "code": a.get("code") or "", "strength": a.get("strength") or ""}
                if not any(x.get("ref") == rec["ref"] and x.get("via") == rec["via"]
                           for x in access_all[k]):
                    access_all[k].append(rec)
    sinks_out.sort(key=lambda s: (str(s.get("file") or ""), int(s.get("line") or 0)))
    sinks_out = sinks_out[:240]
    conditions_out = conditions_out[:320]
    for k in access_all:
        access_all[k] = access_all[k][:80]
    for meta in index.get("files") or []:
        meta["sink_count"] = len([s for s in sinks_out if s.get("file") == meta["path"]])
    sources_out = _collect_sources(index, taint)

    # entrypoints / functions
    entrypoints = []
    for fn in all_fns:
        if fn.get("route") or fn.get("is_entry"):
            r = fn.get("route") or {}
            entrypoints.append({
                "id": fn["id"], "name": fn["name"],
                "qualname": fn.get("qualname") or fn["name"],
                "file": fn["file"], "line": fn["line"],
                "route": f"{r.get('method') or 'ANY'} {r.get('path') or ''}".strip() if r else "",
                "route_info": dict(r) if r else None,
                "params": [p.get("name") for p in (fn.get("params") or [])],
                "heuristic": True,
            })
    functions_out = [_public_function(fn, index) for fn in all_fns]
    edges = list((index.get("call_graph") or {}).get("edges") or [])
    nodes = list((index.get("call_graph") or {}).get("nodes") or [])
    conf_counts = {"high": 0, "medium": 0, "low": 0}
    for f in all_flows:
        c = f.get("confidence") or "low"
        conf_counts[c] = conf_counts.get(c, 0) + 1
    result: dict[str, Any] = {
        "schema": SCHEMA, "tool": "code_audit_flow", "version": VERSION,
        "generated_at": _iso(), "root": root,
        "brief": _clip(brief, 400) if brief else "",
        "heuristic": True, "proof_claimed": False,
        "requires_runtime_verification": True,
        "limitations": list(_LIMITATIONS),
        "languages": sorted({f["language"] for f in loaded}),
        "files": [{"path": m["path"], "language": m["language"], "lines": m["lines"],
                   "function_count": m["function_count"], "sink_count": m["sink_count"],
                   "source_count": m["source_count"],
                   "functions": list(m.get("functions") or [])}
                  for m in (index.get("files") or [])],
        "functions": functions_out,
        "entrypoints": entrypoints,
        "call_graph": {
            "nodes": nodes,
            "edges": edges[:600],
            "stats": {"nodes": len(nodes), "edges": len(edges),
                      "unresolved_calls": unresolved_total},
        },
        "sources": sources_out,
        "sinks": sinks_out,
        "conditions": conditions_out,
        "access_checks": access_all,
        "flows": flows,
        "candidates": candidates,
        "dismissed": dismissed,
        "unresolved_calls": unresolved,
        "summary": {
            "files": len(loaded), "functions": len(all_fns),
            "entrypoints": len(entrypoints), "call_edges": len(edges),
            "sinks": len(sinks_out), "sinks_by_category": sinks_by_cat,
            "sources": len(sources_out), "conditions": len(conditions_out),
            "access_checks": {k: len(v) for k, v in access_all.items()},
            "flows": len(all_flows), "candidates": sum(1 for f in all_flows if f.get("candidate")),
            "dismissed": sum(1 for f in all_flows if not f.get("candidate")),
            "confidence": conf_counts, "high_confidence": conf_counts.get("high", 0),
            "iterations": int(taint.get("iterations") or 0),
            "converged": bool(taint.get("converged", True)),
            "truncated": len(all_flows) > len(flows),
            "languages": sorted({f["language"] for f in loaded}),
        },
        "warnings": warnings,
    }
    result["source_map"] = to_source_map(result)
    with contextlib.suppress(Exception):
        result["elapsed_ms"] = int((time.time() - started) * 1000)
    if use_cache:
        _CACHE[key] = (now, copy.deepcopy(result))
        if len(_CACHE) > _CACHE_MAX:
            for k in sorted(_CACHE, key=lambda x: _CACHE[x][0])[: max(0, len(_CACHE) - _CACHE_MAX)]:
                _CACHE.pop(k, None)
    return result


def build_index(workdir: Any = None, *, files: Any = None, brief: Any = None,
                max_files: int = DEFAULT_MAX_FILES, max_bytes: int = DEFAULT_MAX_BYTES,
                max_functions: int = DEFAULT_MAX_FUNCTIONS,
                use_cache: bool = True) -> dict[str, Any]:
    """只建函数/调用图/条件索引（不跑污点流引擎；``max_flows=0``）。"""
    return analyze(workdir, files=files, brief=brief, max_files=max_files,
                   max_bytes=max_bytes, max_functions=max_functions, max_flows=0,
                   use_cache=use_cache)


def analyze_source(text: str, path: str = "sample.py", **kwargs: Any) -> dict[str, Any]:
    """便捷入口：分析单个源码片段（测试/快速自检）。"""
    return analyze(files=[{"path": path, "text": str(text or "")}], **kwargs)


def to_source_map(result: dict[str, Any]) -> dict[str, Any]:
    """把分析结果转成可交接的 ``source_map`` 产物（兼容 role_handoff 的 source_auditor 字段）。"""
    res = result if isinstance(result, dict) else {}
    flows = [f for f in (res.get("flows") or []) if isinstance(f, dict)]
    cands = [f for f in (res.get("candidates") or []) if isinstance(f, dict)]
    files = [str(m.get("path")) for m in (res.get("files") or []) if isinstance(m, dict)]
    entrypoints: list[str] = []
    for e in res.get("entrypoints") or []:
        if not isinstance(e, dict):
            continue
        nm = e.get("route") or e.get("name") or ""
        entrypoints.append(f"{nm} @ {format_ref(e.get('file'), e.get('line') or 1)}")
    sinks: list[str] = []
    for s in res.get("sinks") or []:
        if not isinstance(s, dict):
            continue
        sinks.append(f"{s.get('category')}: {s.get('ref')} `{_clip(s.get('chain') or s.get('name'), 60)}`")
    dataflow: list[str] = []
    for f in flows:
        src = f.get("source") or {}
        chain = " → ".join(str(x) for x in (f.get("call_chain") or []))
        sink = f.get("sink") or {}
        dataflow.append(
            f"{src.get('ref')} `{_clip(src.get('expr') or src.get('code'), 50)}` → {chain} → "
            f"{f.get('sink_category')} `{_clip(sink.get('name'), 30)}` @ {sink.get('ref')} "
            f"[{f.get('confidence')}; heuristic]"
        )
    cand_out: list[dict[str, Any]] = []
    for f in cands:
        src = f.get("source") or {}
        sink = f.get("sink") or {}
        val = "; ".join(
            f"{c.get('kind')}:{c.get('strength')} @ {c.get('ref')}"
            + (f" via {c.get('via')}" if c.get("via") else "")
            for c in (f.get("validation") or [])[:3]
        ) or "未识别到显式校验/清洗条件（不代表不存在）"
        acc = f.get("access_summary") or {}
        acc_s = (f"auth={'observed' if acc.get('auth_observed') else 'not_observed'}, "
                 f"tenant={'observed' if acc.get('tenant_observed') else 'not_observed'}, "
                 f"owner={'observed' if acc.get('owner_observed') else 'not_observed'}")
        cand_out.append({
            "source": src.get("ref") or "",
            "filter": val,
            "sink": f"{f.get('sink_category')} @ {sink.get('ref')}",
            "file_line": sink.get("ref") or "",
            "preconditions": (f"{sink.get('reason') or ''}; {acc_s}; "
                              f"sanitized={f.get('sanitized') or 'none'}; "
                              f"parameterized={bool(f.get('parameterized'))}"),
            "confidence": f.get("confidence") or "low",
            "candidate": True,
            "heuristic": True,
            "proof_claimed": False,
            "requires_runtime_verification": True,
            "why": f.get("why") or "",
            "caveats": list(f.get("caveats") or []),
            "evidence_refs": list(f.get("evidence_refs") or []),
            "call_chain": list(f.get("call_chain") or []),
            "route": f.get("route") or "",
            "via_return": bool(f.get("via_return")),
        })
    evidence_refs: list[str] = []
    for f in flows:
        evidence_refs.extend(str(x) for x in (f.get("evidence_refs") or []))
    for c in cand_out:
        evidence_refs.extend(str(x) for x in (c.get("evidence_refs") or []))
    for s in res.get("sinks") or []:
        if isinstance(s, dict) and s.get("ref"):
            evidence_refs.append(str(s.get("ref")))
    evidence_refs = _dedupe(evidence_refs)[:240]
    cg = res.get("call_graph") or {}
    return {
        "schema": SCHEMA, "kind": "source_map", "tool": "code_audit_flow",
        "version": VERSION, "generated_at": _iso(),
        "root": res.get("root") or "",
        "files": files,
        "entrypoints": entrypoints,
        "sinks": sinks,
        "dataflow": dataflow,
        "candidates": cand_out,
        "evidence_refs": evidence_refs,
        "call_graph": {
            "nodes": [n for n in (cg.get("nodes") or [])][:160],
            "edges": [e for e in (cg.get("edges") or [])][:300],
            "stats": dict(cg.get("stats") or {}),
        },
        "access_checks": {
            k: [{"function": x.get("function_name"), "via": x.get("via"),
                 "ref": x.get("ref"), "source": x.get("source")}
                for x in (v or [])[:40]]
            for k, v in (res.get("access_checks") or {}).items()
        },
        "summary": {k: v for k, v in (res.get("summary") or {}).items()
                    if k in {"files", "functions", "entrypoints", "call_edges", "sinks",
                             "sinks_by_category", "sources", "conditions", "flows",
                             "candidates", "confidence", "iterations", "converged"}},
        "heuristic": True,
        "proof_claimed": False,
        "requires_runtime_verification": True,
        "notes": [
            "静态启发式候选，不是漏洞证明；不得在无运行时证据时作为 proof。",
            "auth/tenant/owner 仅表示“在已索引代码中是否观察到”，不代表系统实际缺失。",
            "source/dataflow/candidates 均带 file:line，可回读上下文；先读 handler→中间层→sink→条件。",
        ],
    }


def write_source_map(result: dict[str, Any], path: Any) -> str:
    """把 ``source_map`` 产物写成 JSON 文件；``path`` 是目录时写 ``source_map.json``。"""
    p = Path(str(path))
    if p.exists() and p.is_dir():
        p = p / "source_map.json"
    elif str(path).endswith(("/", "\\")):
        p = p / "source_map.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any]
    if isinstance(result, dict) and isinstance(result.get("source_map"), dict) \
            and result["source_map"].get("schema"):
        payload = result["source_map"]
    elif isinstance(result, dict) and result.get("kind") == "source_map":
        payload = result
    elif isinstance(result, dict) and "dataflow" in result and "candidates" in result:
        payload = result
    else:
        payload = to_source_map(result if isinstance(result, dict) else {})
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    return str(p.resolve())


def _flow_brief_line(f: dict[str, Any], idx: int) -> str:
    sink = f.get("sink") or {}
    src = f.get("source") or {}
    route = f.get("route") or ""
    chain = " → ".join(f"`{x}`" for x in (f.get("call_chain") or []))
    head = f"  {idx}. [{f.get('confidence')}][{f.get('sink_category')}] "
    if route:
        head += f"`{route}` → "
    head += f"{chain} → `{sink.get('name')}` @ `{sink.get('ref')}`"
    lines = [head]
    detail = (f"     - 输入 `{src.get('ref')}` `{_clip(src.get('expr') or src.get('code'), 64)}`；"
              f"校验/清洗：")
    val = f.get("validation") or []
    if val:
        parts = []
        for c in val[:2]:
            s = f"[{c.get('kind')}/{c.get('strength')}] `{_clip(c.get('code'), 80)}` @ `{c.get('ref')}`"
            if c.get("via"):
                s += f" via `{c.get('via')}`"
            parts.append(s)
        detail += "；".join(parts)
        if len(val) > 2:
            detail += f"；另 {len(val) - 2} 条"
    else:
        detail += "未识别到显式校验/清洗条件"
    san = f.get("sanitized") or "none"
    detail += f"；sanitizer：{san}"
    acc = f.get("access_summary") or {}
    access_txt = []
    for k in ("auth", "permission", "tenant", "owner"):
        checks = (f.get("access") or {}).get(k) or []
        if checks:
            access_txt.append(f"{k}:" + "、".join(
                f"{_clip(x.get('via'), 24)}@{x.get('ref')}" for x in checks[:2]))
    detail += "；访问控制：" + ("；".join(access_txt) if access_txt else "未观察到")
    lines.append(detail)
    if f.get("conditions"):
        conds = [c for c in f["conditions"] if c.get("kind") not in {"auth", "tenant", "owner",
                                                                      "permission"}]
        if conds:
            shown = []
            for c in conds[:2]:
                s = f"`{c.get('ref')}` `{_clip(c.get('code'), 70)}`"
                if c.get("via"):
                    s += f"（via `{c.get('via')}`）"
                shown.append(s)
            lines.append("     - 分支上下文：" + "；".join(shown)
                         + (f"；另 {len(conds) - 2} 条" if len(conds) > 2 else ""))
    ctx = sink.get("context") or []
    ctx_s = " / ".join(_clip(x.get("text"), 80) for x in ctx
                       if x.get("line") in range(max(1, int(sink.get("line") or 1)),
                                                 int(sink.get("end_line") or sink.get("line") or 1) + 1))
    if not ctx_s:
        ctx_s = _clip(sink.get("code"), 130)
    lines.append(f"     - 多行上下文 `{format_ref(sink.get('file'), sink.get('line') or 1, sink.get('end_line') or 0)}`：`{ctx_s[:200]}`")
    if f.get("caveats"):
        lines.append("     - 注意：" + _clip(f["caveats"][-1] if len(f["caveats"]) > 1 else f["caveats"][0], 160))
    return "\n".join(lines)


def render_flow(flow: dict[str, Any], *, idx: int = 1) -> str:
    """单条 flow 的紧凑 Markdown/纯文本（供日志/手工作业/测试）。"""
    try:
        return _flow_brief_line(flow, idx)
    except Exception:
        return f"  {idx}. [flow render failed]"


def render(result: dict[str, Any], *, max_chars: int = 1400,
           max_flows: int = 6) -> str:
    """把 analyze() 结果渲染成 planner 用的紧凑块（无 flow 且无 sink → ""）。"""
    res = result if isinstance(result, dict) else {}
    flows = [f for f in (res.get("flows") or []) if isinstance(f, dict)]
    sinks = [s for s in (res.get("sinks") or []) if isinstance(s, dict)]
    if not flows and not sinks:
        return ""
    limit = max(400, int(max_chars or 1400))
    sm = res.get("summary") or {}
    cats = sm.get("sinks_by_category") or {}
    cat_s = "、".join(f"{k} {v}" for k, v in sorted(cats.items(), key=lambda kv: -kv[1]))
    conf = sm.get("confidence") or {}
    cand_flows = [f for f in flows if f.get("candidate")]
    out: list[str] = [
        "## 深度代码数据流（自动；静态启发式候选，**非结论**，必须运行时验证）",
        f"- 覆盖：{'/'.join(res.get('languages') or []) or '—'}；文件 {sm.get('files', 0)} / "
        f"函数 {sm.get('functions', 0)} / 调用边 {sm.get('call_edges', 0)}；"
        f"sink {sm.get('sinks', 0)}（{cat_s or '无'}）；候选流 {len(cand_flows)} / 全部流 {sm.get('flows', len(flows))}"
        f"（high {conf.get('high', 0)} / medium {conf.get('medium', 0)} / low {conf.get('low', 0)}）；"
        f"固定点 {sm.get('iterations', 0)} 轮{'收敛' if sm.get('converged', True) else '未完全收敛'}。",
        "- 诚实边界：以下为**静态候选**（跨函数/返回值按名称+同文件启发式），不是 proof；"
        "先回读 source→中间层→sink→多行条件，再用真实请求做对照验证；静态阶段不得 report_finding。",
    ]
    if cand_flows:
        out.append("- 候选流（优先读 high/medium；按 source→路径→sink→条件）：")
        _cap = max(1, int(max_flows or 6))
        for i, f in enumerate(cand_flows[:_cap], 1):
            out.append(_flow_brief_line(f, i))
        if len(cand_flows) > _cap:
            out.append(f"  …另有 {len(cand_flows) - _cap} 条候选（见 source_map.candidates）")
    elif flows:
        out.append(
            f"- 未识别出未降级的候选流（已识别 {len(flows)} 条但均被强清洗/参数化降级）；"
            "**不代表安全**：见下方降级项并人工确认是否可绕过。"
        )
    else:
        out.append(
            f"- 未识别出完整 request→sink 污点流（sink {len(sinks)} 个 / source "
            f"{sm.get('sources', 0)} 个）。**不代表安全**：请人工核对 sink 调用与条件分支、"
            "helper 与动态分发（反射/中间件/依赖注入可能未被跟踪）。"
        )
    dismissed = [f for f in (res.get("dismissed") or []) if isinstance(f, dict)]
    if not dismissed:
        dismissed = [f for f in flows if not f.get("candidate")]
    if dismissed:
        parts = []
        for f in dismissed[:3]:
            why = "strong sanitizer" if (f.get("sanitized") == "strong") else (
                "parameterized SQL" if f.get("parameterized") else "low")
            if f.get("sanitizers"):
                why += "(" + "、".join(_dedupe(s.get("name") for s in f["sanitizers"])[:2]) + ")"
            parts.append(f"[{f.get('sink_category')}] @ {((f.get('sink') or {}).get('ref'))}（{why}）")
        out.append("- 已识别但降级（不作候选，**不得**据此直接报漏洞，需人工确认绕过）："
                   + "；".join(parts) + (f"；另 {len(dismissed) - 3} 条" if len(dismissed) > 3 else ""))
    # 观察到的访问控制（跨候选聚合）
    acc_parts: list[str] = []
    for k in ("auth", "permission", "tenant", "owner"):
        vals: list[str] = []
        for f in cand_flows:
            for x in ((f.get("access") or {}).get(k) or []):
                v = f"{_clip(x.get('via'), 30)}@{x.get('ref')}"
                if v not in vals:
                    vals.append(v)
        if vals:
            acc_parts.append(f"{k}：" + "、".join(vals[:3]) + (f" 等 {len(vals)} 处" if len(vals) > 3 else ""))
    out.append("- 观察到的访问控制：" + ("；".join(acc_parts) if acc_parts else
                                    "**未观察到** auth/tenant/owner 检查（可能在上层中间件/网关，需运行时确认）"))
    if any(f.get("via_return") for f in cand_flows):
        out.append("- 含返回值回流（via_return）：污点经被调函数 return 回到调用者再入 sink；"
                   "务必核对该函数所有 return 路径。")
    out.append("- 下一步：逐条回读多行 sink/条件上下文；对 high/medium 候选构造最小运行时对照"
               "（true/false 各 ≥3 次）；只有运行时证据才能 report_finding/作为 proof；"
               "无 runtime 证据的静态候选只能记 observation/fact 并注明未验证。")
    text = "\n".join(out)
    if len(text) > limit:
        cut = text.rfind("\n", 0, limit - 60)
        if cut < 0:
            cut = limit - 60
        text = text[:cut] + "\n…（深度数据流块过长已截断；完整候选见 source_map.json / state）"
    return text


def planner_block(workdir: Any = None, *, files: Any = None, brief: Any = None,
                  max_chars: int = 1400, max_flows: int = 6,
                  max_files: int = 24, max_bytes: int = DEFAULT_MAX_BYTES,
                  use_cache: bool = True) -> str:
    """给 planner 的即用入口：analyze → render；任何异常/无信号返回 ""（不阻断 planner）。"""
    try:
        if workdir in (None, "") and files is None:
            return ""
        res = analyze(workdir, files=files, brief=brief, max_files=max_files,
                      max_bytes=max_bytes, max_flows=max(24, int(max_flows) * 4),
                      use_cache=use_cache)
        return render(res, max_chars=max_chars, max_flows=max_flows)
    except Exception:
        return ""
