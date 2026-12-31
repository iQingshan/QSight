"""源码扫描候选（docs/257 P1-2；纯 Python，不依赖外部工具）。

任务常带源码/压缩包/APK 解包目录。以前 worker 主要靠 bash 瞎翻。
这里做**轻量静态扫描**：从工作区文件里抽出路由、危险 sink、过滤/清洗点，
作为"候选线索"注入 worker（注意：不是结论，必须核对上下文/数据流后用运行时验证）。

不联网、不执行源码、不引入依赖；结果缓存 90 秒避免每个意图重扫。
"""

from __future__ import annotations

import contextlib
import os
import re
import time
from pathlib import Path

_EXTS = {".py", ".go", ".js", ".jsx", ".ts", ".tsx", ".java", ".php", ".rb", ".rs",
         ".cs", ".kt", ".swift", ".lua", ".pl", ".sh", ".c", ".cc", ".cpp", ".h", ".hpp"}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".vscode"}
_ROUTE = re.compile(
    r"(@\w+\.(?:get|post|put|patch|delete|route)\s*\(|"
    r"\b(?:app|router|api|mux|r)\.(?:get|post|put|patch|delete|route|Handle|HandleFunc)\s*\(|"
    r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping|Route::(?:get|post|put|delete)\s*\(|"
    r"\b(?:HandleFunc|http\.Handle)\s*\()", re.I)
_SINK = re.compile(
    r"(os\.system|subprocess|popen|child_process|execSync|exec\s*\(|eval\s*\(|"
    r"os\.popen|Runtime\.getRuntime|ProcessBuilder|Command::new|shell_exec|passthru|"
    r"system\s*\(|template\.|render_template|render\s*\(|readFile|fs\.read|open\s*\(|"
    r"rawQuery|\.query\s*\(|execute\s*\(|innerHTML|dangerouslySetInnerHTML|"
    r"requests\.(?:get|post)|urllib\.(?:request|urlopen)|http\.(?:Get|Post)|curl_exec|"
    r"include\s*\(|require\s*\(|redirect\s*\(|sendFile|send_file)", re.I)
_FILTER = re.compile(
    r"(sanitize|escape|validate|basename|whitelist|allowlist|preg_match|"
    r"filepath\.Clean|path\.normalize|realpath|htmlspecialchars|html\.escape|"
    r"replace\s*\(|regex|re\.(?:match|sub|fullmatch)|startswith|endswith|"
    r"filter_var|strip_tags|json_escape|os\.path\.basename)", re.I)

_CACHE: dict[str, tuple[float, str]] = {}
_ROUTE_CACHE: dict[str, tuple[float, list[str]]] = {}
_SPEC_EXTS = _EXTS | {".json", ".xml", ".yaml", ".yml", ".graphql", ".gql", ".smali"}
_QUOTED_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}:]{2,120})["'`]""")
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff",
               ".woff2", ".ttf", ".map", ".webp")


def route_paths(workdir: object, *, limit: int = 200) -> list[str]:
    """从工作区源码/规格/前端产物提取候选路由（**候选**，coverage 还要清洗）。

    覆盖 JS/TS 字符串、OpenAPI/Swagger 的 paths、装饰器/框架路由行、Android/配置文本。
    与 render() 分开：coverage 需要的是路径，不是整段扫描文本。
    """
    if not workdir:
        return []
    try:
        wd = Path(str(workdir))
    except Exception:
        return []
    if not wd.is_dir():
        return []
    key = str(wd.resolve())
    now = time.time()
    hit = _ROUTE_CACHE.get(key)
    if hit and now - hit[0] < 90:
        return list(hit[1])
    out: set[str] = set()
    seen = 0
    for root, dirs, files in os.walk(wd):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in files:
            if seen >= 400 or len(out) >= max(1, int(limit or 200)):
                break
            p = Path(root) / fn
            if p.suffix.lower() not in _SPEC_EXTS:
                continue
            try:
                if p.stat().st_size > 500_000:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            seen += 1
            for m in _QUOTED_PATH.finditer(text):
                pth = m.group(1)
                if pth.lower().endswith(_STATIC_EXT):
                    continue
                segs = [x for x in pth.split("/") if x]
                if len(segs) < 2 and pth not in ("/graphql", "/api", "/health"):
                    continue
                out.add(pth[:160])
                if len(out) >= max(1, int(limit or 200)):
                    break
    res = sorted(out)[:limit]
    _ROUTE_CACHE[key] = (now, res)
    return list(res)


def _py_flows(rel: str, text: str, limit: int = 6) -> list[str]:
    """Python AST 近似数据流：request 输入 → 危险 sink（有过滤调用时标注）。"""
    import ast

    try:
        tree = ast.parse(text)
    except Exception:
        return []
    src_words = {"args", "form", "json", "files", "data", "get_json", "get", "post",
                 "params", "query", "body", "headers", "cookies", "request"}
    sink_words = {"system", "popen", "run", "call", "check_output", "check_call", "popen",
                  "eval", "exec", "execfile", "open", "readfile", "sendfile", "execute",
                  "raw", "query", "launch", "render_template", "render_template_string"}
    filter_words = {"sanitize", "escape", "validate", "basename", "normalize", "realpath",
                    "replace", "strip", "filter", "match", "fullmatch", "startswith",
                    "endswith", "quote", "isalnum", "isdigit"}
    out: list[str] = []
    seen: set[str] = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        has_src = has_sink = has_filter = False
        sink_name = ""
        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                nm = (n.func.attr if isinstance(n.func, ast.Attribute)
                      else (n.func.id if isinstance(n.func, ast.Name) else ""))
                low = nm.lower()
                if low in src_words:
                    has_src = True
                if low in sink_words:
                    has_sink, sink_name = True, nm
                if low in filter_words:
                    has_filter = True
            if isinstance(n, ast.Attribute) and n.attr.lower() in src_words:
                has_src = True
        if has_src and has_sink:
            key = f"{rel}:{fn.lineno}:{fn.name}"
            if key in seen:
                continue
            seen.add(key)
            out.append(f"{rel}:{fn.lineno} {fn.name}: 输入→{sink_name}"
                       + ("（有过滤调用）" if has_filter else ""))
            if len(out) >= max(1, limit):
                break
    return out


def _scan(workdir: Path, *, max_files: int = 100, max_bytes: int = 200_000,
          limit: int = 12) -> str:
    routes: list[str] = []
    sinks: list[str] = []
    filters: list[str] = []
    flows: list[str] = []
    seen = 0
    for root, dirs, files in os.walk(workdir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in files:
            if seen >= max_files:
                break
            p = Path(root) / fn
            if p.suffix.lower() not in _EXTS:
                continue
            try:
                if p.stat().st_size > max_bytes:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            seen += 1
            rel = str(p.relative_to(workdir)).replace("\\", "/")
            if p.suffix.lower() == ".py" and len(flows) < limit:
                flows.extend(_py_flows(rel, text, limit=limit - len(flows)))
            for n, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if not s or len(s) > 400:
                    continue
                if len(routes) < limit and _ROUTE.search(s):
                    routes.append(f"{rel}:{n}: {s[:170]}")
                if len(sinks) < limit and _SINK.search(s):
                    sinks.append(f"{rel}:{n}: {s[:190]}")
                if len(filters) < limit and _FILTER.search(s):
                    filters.append(f"{rel}:{n}: {s[:170]}")
            if len(routes) >= limit and len(sinks) >= limit and len(filters) >= limit:
                break
        if len(routes) >= limit and len(sinks) >= limit and len(filters) >= limit:
            break
    if not routes and not sinks:
        return ""
    lines = ["## 源码扫描候选（自动；**非结论**，核对上下文与数据流后再运行验证）"]
    if routes:
        lines.append("- 路由/入口候选：\n  " + "\n  ".join(routes[:limit]))
    if sinks:
        lines.append("- 危险 sink 候选（exec/template/sql/file/ssrf…）：\n  "
                     + "\n  ".join(sinks[:limit]))
    if filters:
        lines.append("- 过滤/清洗点（判断能否绕过）：\n  " + "\n  ".join(filters[:limit]))
    if flows:
        lines.append("- Python 数据流候选（近似）：\n  " + "\n  ".join(flows[:limit]))
    return "\n".join(lines)


def render(workdir: object, *, force: bool = False) -> str:
    """扫描工作区源码（缓存 90s）；无源码/无命中返回空串。"""
    if not workdir:
        return ""
    try:
        wd = Path(str(workdir))
    except Exception:
        return ""
    if not wd.is_dir():
        return ""
    key = str(wd.resolve())
    now = time.time()
    hit = _CACHE.get(key)
    if hit and not force and now - hit[0] < 90:
        return hit[1]
    try:
        text = _scan(wd)
    except Exception:
        text = ""
    _CACHE[key] = (now, text)
    return text
