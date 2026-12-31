"""Source-first mode（docs/335 §5.5）：有源码线索时，先读 handler→sink→条件分支，再谈 payload。

为什么需要：bctf2026-14 里 agent 明明找到了 ``diag.go``、看到 ``validateTarget`` 与
``exec.Command(...).Run()``，却继续盲猜 payload —— 没有把「源码 → 条件分支 → 可观测
oracle → 提取」串起来。这里做一个**通用（不绑定题目/语言/文件名）**的轻量静态辅助：

1. ``detect_need``：从题面（brief）/ artifacts / 工作区列表判断是否应该进入 source-first；
2. ``find_source_files``：经 store 的 workspace/listing 或调用方给的 files 定位候选源码/源码包；
3. ``build_checklist``：正则 + 行号级的粗粒度分析，产出 **handler → sink → condition branch**
   审计清单（含 helper 校验函数、可观测 oracle 提示、必读行号）；
4. ``record_observation`` / ``record_proof_ref``：把读源码得到的事实与 ``file:line`` 证据落盘；
5. ``planner_context``：生成给 planner 的 Markdown 块，**强制先读 handler/sink/条件分支**。

设计约束：
- 不执行源码、不联网、不引入第三方依赖；只读工作区文本，结果一律是**候选/线索**，不是结论；
- 与现有 core 模块一致：状态存 ``settings`` 表（key：``task.source_first.<task_id>``），
  用 ``get_setting`` / ``set_setting`` 读写，记录上限裁剪，重复写幂等；
- 分析容量有上限（文件数/字节数/条数），任何解析异常都保守降级，不阻断 planner；
- 本模块不修改 ``task.py`` / ``state_keys.py``，由集成方按需调用。

典型用法（planner 里）::

    from qsight.core import source_first as _sf
    block = await _sf.planner_context(
        store, task_id, workdir=getattr(ctx, "workdir", None), brief=goal,
    )
    if block:
        system += "\n\n" + block

worker 观察到源码事实后::

    await _sf.record_observation(store, task_id, ref="src/diag.go:80",
                                 note="validateTarget 只禁空格/tab/CR，允许 \\n")
    await _sf.record_proof_ref(store, task_id, ref="src/diag.go:104",
                               note="exec.Command(...).Run() 输出被丢弃")
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = [
    "SOURCE_FIRST_VERSION",
    "state_key",
    "detect_need",
    "detect",
    "detect_source_audit_need",
    "detect_source_first",
    "needs_source_first",
    "source_first_needed",
    "source_audit_needed",
    "find_source_files",
    "locate_source_files",
    "build_checklist",
    "build_audit_checklist",
    "prepare",
    "planner_context",
    "code_audit_context",
    "deep_audit_context",
    "render_planner_block",
    "load_state",
    "get_state",
    "save_state",
    "checklist",
    "record_observation",
    "record_proof_ref",
    "add_proof_ref",
    "format_ref",
]


SOURCE_FIRST_VERSION = 1
_STATE_KEY_TEMPLATE = "task.source_first.{task_id}"

DEFAULT_MAX_FILES = 30
DEFAULT_MAX_BYTES = 200_000
DEFAULT_MAX_ITEMS = 24
DEFAULT_MAX_ARCHIVE_MEMBERS = 20
DEFAULT_MAX_TOTAL_BYTES = 3_000_000
DEFAULT_MAX_CANDIDATES = 40
DEFAULT_MAX_CHARS = 7200


# --------------------------------------------------------------------------- #
# 基础常量
# --------------------------------------------------------------------------- #
_STRONG_CODE_EXTS = {
    ".go", ".php", ".java", ".rb", ".rs", ".cs", ".kt", ".kts", ".swift", ".lua",
    ".pl", ".pm", ".c", ".h", ".cc", ".cpp", ".hpp", ".smali", ".jsp", ".asp",
    ".aspx", ".cshtml",
}
_WEAK_CODE_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sh", ".bash", ".vue",
    ".svelte", ".twig", ".tpl", ".erb",
}
_SOURCE_EXTS = _STRONG_CODE_EXTS | _WEAK_CODE_EXTS
_ARCHIVE_SUFFIXES = (
    ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
    ".gz", ".7z", ".rar", ".jar", ".war", ".apk", ".whl",
)
_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".vscode",
    ".pytest_cache", ".mypy_cache", "vendor", "dist", "build", ".next", "coverage",
    "target",
}
_SOURCE_DIRS = {
    "src", "source", "sources", "src_extract", "src_extracted", "sourcecode", "code",
    "app", "apps", "server", "servers", "backend", "api", "www", "web", "website",
    "site", "html", "handlers", "handler", "routes", "router", "controllers",
    "controller", "internal", "cmd", "pkg", "lib", "services", "service", "uploads",
    "upload", "extract", "unpacked", "extracted",
}
_AGENT_SCRIPT_STEMS = {
    "poc", "exploit", "exp", "scan", "probe", "solve", "payload", "brute", "fuzz",
    "bruteforce", "brute_force", "extract_flag", "get_flag", "client", "request",
    "run", "tmp", "test", "tests", "check", "script", "hack", "leak", "flag",
    "verify", "runner", "extract", "dump", "download", "upload", "shell",
    "webshell", "req", "http", "recon", "api_test",
}
_AGENT_SCRIPT_PREFIXES = ("tmp_", "test_", "poc_", "exploit_", "probe_", "scan_", "exp_")

_AUDIT_RE = re.compile(
    r"(源码审计|审计源码|源代码审计|源码审查|源代码审查|源码分析|代码审计|白盒审计|白盒|"
    r"source[\s_-]*code[\s_-]*(?:audit|review|analysis)|source[\s_-]*audit|"
    r"audit(?:ing)?\s+(?:the\s+)?source|review(?:ing)?\s+(?:the\s+)?source|"
    r"white[\s_-]*box)",
    re.I,
)
_SOURCE_RE = re.compile(
    r"(源码|源代码|source\s*code|source\s*files?|source\s*leak|leaked\s*source|源码泄露)",
    re.I,
)
_ARCHIVE_RE = re.compile(
    r"(源码包|压缩包|源码压缩|打包的源码|"
    r"[\w.-]+\.(?:tar\.gz|tar\.bz2|tar\.xz|tgz|tbz2|zip|tar|7z|rar|jar|war|apk)\b|"
    r"\b(?:zip|archive)\b)",
    re.I,
)
_CODE_MENTION_RE = re.compile(
    r"(?<![\w/])([\w./\\-]+\.(?:go|php|py|java|rb|rs|cs|kt|kts|swift|lua|pl|pm|c|cc|cpp|h|hpp|"
    r"js|jsx|ts|tsx|mjs|cjs|sh|smali|jsp|asp|aspx|vue|svelte|twig|tpl|erb))",
    re.I,
)
_HANDLER_NAME_RE = re.compile(
    r"(handle|handler|view|route|controller|endpoint|api|ping|diag|check|import|export|"
    r"render|upload|download|query|exec|run|search|login|logout|admin|serve|index|get|post|"
    r"put|delete|update|create|read|write|process|action|submit|webhook|callback)",
    re.I,
)
_REF_RE = re.compile(r"^(.+?):(\d+)(?:-(\d+))?$")


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm_path(value: Any) -> str:
    s = str(value or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def format_ref(file: Any, line: Any = 0, end_line: Any = 0) -> str:
    """``("src/diag.go", 91, 93)`` → ``"src/diag.go:91-93"``（无行号时只回路径）。"""
    f = _norm_path(file)
    try:
        ln = int(line or 0)
        en = int(end_line or 0)
    except (TypeError, ValueError):
        ln = en = 0
    if not f:
        return ""
    if ln <= 0:
        return f
    if en and en > ln:
        return f"{f}:{ln}-{en}"
    return f"{f}:{ln}"


def _split_ref(ref: Any) -> tuple[str, int, int]:
    """``"src/diag.go:91-93"`` → ``("src/diag.go", 91, 93)``；非 ref 返回 ``(text, 0, 0)``。"""
    raw = str(ref or "").strip()
    m = _REF_RE.match(raw)
    if not m:
        return _norm_path(raw), 0, 0
    try:
        return _norm_path(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    except (TypeError, ValueError):
        return _norm_path(raw), 0, 0


def _coerce_location(*, ref: Any = "", file: Any = "", line: Any = 0,
                     end_line: Any = 0) -> tuple[str, str, int, int]:
    """统一 ``ref="path:line[-end]"`` 与 ``file + line`` 两种写法；缺行号抛 ValueError。"""
    ref_s = str(ref or "").strip()
    f = _norm_path(file)
    try:
        ln = int(line or 0)
        en = int(end_line or 0)
    except (TypeError, ValueError):
        ln = en = 0
    if ref_s:
        rf, rl, re_ = _split_ref(ref_s)
        if not f:
            f = rf
        if not ln:
            ln = rl
        if not en:
            en = re_
    if not f or ln <= 0:
        raise ValueError("需要源码位置：ref='path:line' 或 file=... + line=...")
    if en and en < ln:
        en = ln
    return format_ref(f, ln, en), f, ln, en


def _sha1(text: Any) -> str:
    return hashlib.sha1(str(text or "").encode("utf-8", "ignore")).hexdigest()


def _is_archive(name: Any) -> bool:
    low = str(name or "").strip().lower()
    return bool(low) and low.endswith(_ARCHIVE_SUFFIXES)


def _is_code(name: Any) -> bool:
    low = str(name or "").strip().lower()
    if not low or _is_archive(low):
        return False
    return Path(low).suffix in _SOURCE_EXTS


def _has_skipped_segment(path: Any) -> bool:
    p = _norm_path(path)
    for part in p.split("/")[:-1]:
        if not part:
            continue
        low = part.lower()
        if low in _SKIP_DIRS or low.startswith("."):
            return True
    return False


def _in_source_dir(path: Any) -> bool:
    p = _norm_path(path)
    for part in p.split("/")[:-1]:
        low = part.lower()
        if low in _SOURCE_DIRS or low.startswith(("src_", "source_", "app_")):
            return True
    return False


def _looks_like_agent_script(path: Any) -> bool:
    """判断是否是 agent 自己写的 PoC/扫描脚本（不应误当目标源码）。"""
    p = _norm_path(path)
    parts = p.split("/")
    name = parts[-1]
    suffix = Path(name).suffix.lower()
    if suffix not in {".py", ".sh", ".js", ".ts", ".mjs", ".cjs", ".pl", ".rb"}:
        return False
    if _in_source_dir(p):
        return False
    stem = Path(name).stem.lower()
    if stem in _AGENT_SCRIPT_STEMS or stem.startswith(_AGENT_SCRIPT_PREFIXES):
        return True
    # 根目录下的短小扫描脚本：run_*, get_*, brute_*
    if len(parts) <= 2 and re.match(r"^(?:run|get|brute|extract|scan|probe|check|try)_", stem):
        return True
    return False


def _basename_mentioned(name: Any, text: Any) -> bool:
    n = str(name or "").strip()
    t = str(text or "")
    if not n or not t:
        return False
    return re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w])", t, re.I) is not None


def _unique_matches(rx: re.Pattern[str], text: str, limit: int = 8) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    try:
        for m in rx.finditer(str(text or "")):
            s = str(m.group(0) or "").strip()
            k = s.lower()
            if not s or k in seen:
                continue
            seen.add(k)
            out.append(s[:120])
            if len(out) >= limit:
                break
    except Exception:
        return out
    return out


# --------------------------------------------------------------------------- #
# 输入归一化：brief / artifacts / files
# --------------------------------------------------------------------------- #
def _brief_text(brief: Any) -> str:
    if brief is None:
        return ""
    if isinstance(brief, str):
        return brief
    if isinstance(brief, dict):
        parts: list[str] = []
        for k in ("title", "goal", "success_criteria", "description", "brief", "prompt",
                  "question", "summary", "task", "scope"):
            v = brief.get(k)
            if isinstance(v, (list, tuple, set)):
                parts.extend(str(x) for x in v if x)
            elif v not in (None, ""):
                parts.append(str(v))
        if not parts:
            with contextlib.suppress(Exception):
                return json.dumps(brief, ensure_ascii=False)
        return "\n".join(parts)
    if isinstance(brief, (list, tuple, set)):
        return "\n".join(_brief_text(x) for x in brief if x)
    return str(brief)


def _task_brief_text(row: Any) -> str:
    if not isinstance(row, dict):
        return ""
    parts: list[str] = []
    for k in ("title", "goal", "success_criteria", "description", "brief", "prompt", "question"):
        v = row.get(k)
        if isinstance(v, (list, tuple, set)):
            parts.extend(str(x) for x in v if x)
        elif v not in (None, ""):
            parts.append(str(v))
    return "\n".join(parts)


def _row_artifacts(row: Any) -> Any:
    if not isinstance(row, dict):
        return None
    for k in ("artifacts", "attachments", "files", "uploads"):
        v = row.get(k)
        if v:
            return v
    return None


def _artifact_entries(artifacts: Any) -> list[dict]:
    if artifacts is None:
        return []
    if isinstance(artifacts, (str, Path)):
        artifacts = [str(artifacts)]
    if isinstance(artifacts, dict):
        for k in ("artifacts", "files", "entries", "items", "listing", "attachments"):
            if k in artifacts and isinstance(artifacts[k], (list, tuple, dict)):
                return _artifact_entries(artifacts[k])
        artifacts = [artifacts]
    out: list[dict] = []
    for x in artifacts or []:
        if isinstance(x, (str, Path)):
            p = _norm_path(x)
            out.append({"path": p, "name": Path(p).name, "text": "", "type": ""})
        elif isinstance(x, dict):
            p = x.get("path") or x.get("name") or x.get("filename") or x.get("file") or x.get("url") or ""
            p = _norm_path(p)
            txt = x.get("text") or x.get("content") or x.get("snippet") or x.get("description") or ""
            out.append({
                "path": p,
                "name": Path(p).name if p else str(x.get("name") or ""),
                "text": str(txt)[:4000] if txt else "",
                "type": str(x.get("type") or x.get("kind") or x.get("artifact_type") or "")[:80],
            })
    return out


def _normalize_files(files: Any, workdir: Any = None) -> list[dict]:
    """把多种 listing 形态（路径字符串 / workspace.list_files 的 dict / 嵌套 wrapper）归一化。"""
    if files is None:
        return []
    if isinstance(files, dict):
        for k in ("files", "entries", "items", "listing", "children", "data"):
            if k in files and isinstance(files[k], (list, tuple, dict)):
                return _normalize_files(files[k], workdir)
        if any(k in files for k in ("path", "name", "filename", "rel_path")):
            files = [files]
        else:
            return []
    if isinstance(files, (str, Path)):
        files = [str(files)]
    wd: Path | None = None
    if workdir not in (None, ""):
        with contextlib.suppress(Exception):
            wd = Path(str(workdir)).resolve()
    out: list[dict] = []
    for x in files or []:
        if isinstance(x, str):
            raw: dict = {"path": x}
        elif isinstance(x, dict):
            raw = dict(x)
        else:
            continue
        p = raw.get("path") or raw.get("rel_path") or raw.get("relative_path") \
            or raw.get("filename") or raw.get("name") or ""
        p = _norm_path(p)
        if not p:
            continue
        if wd is not None:
            with contextlib.suppress(Exception):
                cand = Path(p.replace("/", os.sep))
                if cand.is_absolute():
                    p = _norm_path(cand.resolve().relative_to(wd))
        name = Path(p).name
        entry: dict[str, Any] = {
            "path": p,
            "name": name,
            "is_dir": bool(raw.get("is_dir") or raw.get("isDir") or raw.get("dir")),
            "size": int(raw.get("size") or 0),
            "mtime": float(raw.get("mtime") or raw.get("modified") or 0),
        }
        txt = raw.get("text") if isinstance(raw.get("text"), str) else raw.get("content")
        if isinstance(txt, str):
            entry["text"] = txt
        out.append(entry)
    return out


# --------------------------------------------------------------------------- #
# 工作区列举：优先复用 qsight.workspace 的 listing helper，失败退回 os.walk
# --------------------------------------------------------------------------- #
def _collect_workspace_entries(workdir: Any) -> list[dict]:
    if workdir in (None, ""):
        return []
    try:
        wd = Path(str(workdir)).expanduser().resolve()
    except Exception:
        return []
    if not wd.is_dir():
        return []
    entries: list[dict] = []
    # 1) reuse workspace.list_files（按目录 BFS；有上限）
    try:
        from qsight import workspace as _ws

        root, tid = wd.parent, wd.name
        if tid and root != wd:
            queue: list[str] = [""]
            dirs_done = 0
            while queue and len(entries) < 1500 and dirs_done < 80:
                sub = queue.pop(0)
                dirs_done += 1
                try:
                    items = _ws.list_files(root, tid, sub)
                except Exception:
                    break
                for it in items or []:
                    rel = _norm_path(it.get("path") or "")
                    if not rel:
                        continue
                    if it.get("is_dir"):
                        name = Path(rel).name
                        if name.lower() in _SKIP_DIRS or name.startswith(".") or rel.count("/") >= 6:
                            continue
                        queue.append(rel)
                    else:
                        entries.append({
                            "path": rel,
                            "name": Path(rel).name,
                            "is_dir": False,
                            "size": int(it.get("size") or 0),
                            "mtime": float(it.get("mtime") or 0),
                        })
            if entries:
                return entries
    except Exception:
        pass
    # 2) fallback：os.walk
    try:
        for root_dir, dirs, fnames in os.walk(wd):
            dirs[:] = sorted(d for d in dirs
                             if d.lower() not in _SKIP_DIRS and not d.startswith("."))
            for fn in sorted(fnames):
                p = Path(root_dir) / fn
                try:
                    st = p.stat()
                except Exception:
                    continue
                with contextlib.suppress(Exception):
                    entries.append({
                        "path": p.relative_to(wd).as_posix(),
                        "name": fn,
                        "is_dir": False,
                        "size": int(st.st_size),
                        "mtime": float(st.st_mtime),
                    })
                if len(entries) >= 1500:
                    break
            if len(entries) >= 1500:
                break
    except Exception:
        pass
    return entries


# --------------------------------------------------------------------------- #
# 检测：题面/artifacts/文件列表 → 是否 source-first
# --------------------------------------------------------------------------- #
def _code_profile(path: Any, brief_text: str = "") -> tuple[str, int, list[str]]:
    """返回 ``(kind, rank, reasons)``；kind ∈ {"code","archive",""}。"""
    p = _norm_path(path)
    if not p or _has_skipped_segment(p):
        return "", 0, []
    name = Path(p).name
    low = name.lower()
    if _is_archive(low):
        return "archive", 2, ["archive"]
    if not _is_code(low):
        return "", 0, []
    strong = Path(low).suffix in _STRONG_CODE_EXTS
    mentioned = _basename_mentioned(name, brief_text)
    if not strong and _looks_like_agent_script(p) and not mentioned:
        return "", 0, []
    why: list[str] = ["strong_code" if strong else "weak_code"]
    score = 4 if strong else 2
    if mentioned:
        score += 6
        why.append("mentioned_in_brief")
    if _HANDLER_NAME_RE.search(Path(name).stem):
        score += 2
        why.append("handlerish_name")
    if _in_source_dir(p):
        score += 1
        why.append("source_dir")
    return "code", score, why


class _Detection(dict):
    """dict 结果，但可直接当 bool 用：``if detect_need(brief):`` 等价于 ``["needed"]``。"""

    def __bool__(self) -> bool:
        return bool(self.get("needed"))


def detect_need(brief: Any = "", artifacts: Any = None, *, files: Any = None) -> dict[str, Any]:
    """判断是否需要 source-first；返回 ``{"needed", "score", "strong", "reasons"}``。

    信号（任一命中即 needed；权重只用于展示优先级）：
    - 题面：源码审计/审计源码/白盒/source code audit…（5）；源码/源代码/source code（2）；
      源码包/压缩包/zip/archive（2）；点名的源码文件如 ``diag.go``（3）；
    - artifacts：压缩包（2）、源码文件（3）、artifact 文本提到源码审计（4）、命中题面点名文件（4）；
    - files/工作区列表：真实源码文件（强类型 3，弱类型 2）/压缩包（2）。
      agent 自己写的根目录 ``poc.py``/``scan.py`` 等不算（除非题面点名）。
    """
    text = _brief_text(brief)
    reasons: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    score = 0
    per_kind: dict[str, int] = {}

    def add(kind: str, weight: int, detail: Any) -> None:
        nonlocal score
        d = str(detail or "").strip()[:160]
        key = (kind, d.lower())
        if key in seen:
            return
        seen.add(key)
        score += int(weight)
        per_kind[kind] = per_kind.get(kind, 0) + 1
        cap = 14 if kind == "workspace_code" else (6 if kind == "workspace_archive" else 10)
        if per_kind[kind] <= cap:
            reasons.append({"kind": kind, "weight": int(weight), "detail": d})

    for m in _unique_matches(_AUDIT_RE, text):
        add("brief_audit", 5, m)
    for m in _unique_matches(_SOURCE_RE, text):
        add("brief_source", 2, m)
    for m in _unique_matches(_ARCHIVE_RE, text):
        add("brief_archive", 2, m)
    for m in _unique_matches(_CODE_MENTION_RE, text):
        add("brief_code_name", 3, m)

    for a in _artifact_entries(artifacts):
        p = a.get("path") or ""
        name = a.get("name") or Path(p).name
        typ = str(a.get("type") or "").lower()
        if _is_archive(name) or any(w in typ for w in ("archive", "zip", "source_package")):
            add("artifact_archive", 2, p or name)
        if _is_code(name) or any(w in typ for w in ("source", "code")):
            add("artifact_code", 3, p or name)
        if p and _basename_mentioned(name, text):
            add("artifact_named", 4, p)
        txt = a.get("text") or ""
        if txt:
            for m in _unique_matches(_AUDIT_RE, txt):
                add("artifact_audit", 4, f"{name}: {m}")
            for m in _unique_matches(_SOURCE_RE, txt):
                add("artifact_source", 2, f"{name}: {m}")

    for e in _normalize_files(files, None):
        if e.get("is_dir"):
            continue
        p = e.get("path") or ""
        kind, _rank, why = _code_profile(p, text)
        if kind == "archive":
            add("workspace_archive", 2, p)
        elif kind == "code":
            w = 4 if "mentioned_in_brief" in why else (3 if "strong_code" in why else 2)
            add("workspace_code", w, p)

    needed = bool(reasons) and score >= 2
    return _Detection(needed=needed, score=int(score), strong=score >= 4, reasons=reasons)


def needs_source_first(brief: Any = "", artifacts: Any = None, *, files: Any = None) -> bool:
    return bool(detect_need(brief, artifacts, files=files).get("needed"))


# 别名：给不同集成方留兼容入口
detect = detect_need
detect_source_audit_need = detect_need
detect_source_first = detect_need
source_first_needed = needs_source_first
source_audit_needed = needs_source_first


# --------------------------------------------------------------------------- #
# 文本工具：去字符串/注释、括号匹配、分支 span
# --------------------------------------------------------------------------- #
def _code_only(line: Any) -> str:
    """移除字符串字面量与行注释，只留结构（用于括号计数与 sink 匹配，避免注释/模板误报）。"""
    s = str(line or "")
    s = re.sub(r'"(?:\\.|[^"\\])*"', '""', s)
    s = re.sub(r"'(?:\\.|[^'\\])*'", "''", s)
    s = re.sub(r"`(?:\\.|[^`\\])*`", "``", s)
    s = re.sub(r"/\*.*?\*/", "", s)
    s = re.sub(r"//.*$", "", s)
    s = re.sub(r"#.*$", "", s)
    return s


def _brace_end(lines: list[str], start: int) -> int:
    depth = 0
    seen = False
    for j in range(max(0, start), len(lines)):
        s = _code_only(lines[j])
        opens = s.count("{")
        closes = s.count("}")
        if opens:
            seen = True
        depth += opens - closes
        if seen and depth <= 0:
            return j
        if not seen and j - start >= 3:
            return start
    return len(lines) - 1


def _indent_end(lines: list[str], start: int) -> int:
    raw0 = lines[start]
    indent = len(raw0) - len(raw0.lstrip(" \t"))
    last = start
    for j in range(start + 1, len(lines)):
        raw = lines[j]
        if not raw.strip():
            continue
        cur = len(raw) - len(raw.lstrip(" \t"))
        if cur <= indent:
            break
        last = j
    return last


def _statement_end(lines: list[str], start: int, limit: int = 20) -> int:
    depth = 0
    for j in range(max(0, start), min(len(lines), start + limit)):
        s = _code_only(lines[j])
        depth += s.count("(") - s.count(")")
        if j > start and depth <= 0:
            return j
        if j > start and ";" in s and depth <= 0:
            return j
    return min(len(lines) - 1, start + limit - 1)


def _params_at(lines: list[str], i: int) -> str:
    text = ""
    for j in range(i, min(len(lines), i + 4)):
        seg = lines[j]
        if j == i:
            k = seg.find("(")
            seg = seg[k:] if k >= 0 else seg
        text += " " + seg
    k = text.find("(")
    if k < 0:
        return ""
    depth = 0
    for idx in range(k, len(text)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[k + 1:idx].strip()
    return text[k + 1:k + 200].strip()


_BRANCH_HEAD_RE = re.compile(
    r"^\s*(?:\}\s*)?(else\s+if|elif|elsif|if|else|switch|select|case|default|catch|unless|guard)\b",
    re.I,
)


def _branch_span(lines: list[str], idx: int, limit: int) -> int:
    raw = lines[idx]
    code = _code_only(raw)
    if re.match(r"^\s*(?:case\b|default\b)", code):
        last = idx
        for j in range(idx + 1, min(len(lines), limit + 1, idx + 13)):
            s = _code_only(lines[j]).strip()
            if not s:
                continue
            if re.match(r"^(?:case\b|default\b)", s) or s.startswith("}"):
                break
            last = j
        return last
    try:
        base_indent = len(raw) - len(raw.lstrip(" \t"))
    except Exception:
        base_indent = 0
    code_for_brace = re.sub(r"^\s*\}+", "", code)
    if "{" in code_for_brace:
        depth = 0
        seen = False
        last = idx
        for j in range(idx, min(len(lines), limit + 1)):
            s = _code_only(lines[j])
            if j == idx:
                s = re.sub(r"^\s*\}+", "", s)
            opens = s.count("{")
            closes = s.count("}")
            if opens:
                seen = True
            depth += opens - closes
            last = j
            if seen and depth <= 0:
                break
        return last
    # Python/Ruby 缩进块
    last = idx
    for j in range(idx + 1, min(len(lines), limit + 1, idx + 25)):
        s = lines[j]
        if not s.strip():
            continue
        cur = len(s) - len(s.lstrip(" \t"))
        if cur <= base_indent:
            break
        last = j
    return last


_KIND_FILTER_RE = re.compile(
    r"(validat|sanitiz|escap|filter|allowlist|whitelist|blacklist|denylist|forbid|reject|"
    r"block|banned|invalid|clean|normalize|preg_match|regexp|regex|match\(|containsany|contains|"
    r"hasprefix|hassuffix|startswith|endswith|trimspace|trim\(|replace\(|isalnum|isdigit|"
    r"len\(|in_array|strpos|==\s*['\"]\s*['\"]|!=\s*['\"]\s*['\"]|\.\.|basename|"
    r"filepath\.|path\.)",
    re.I,
)
_KIND_AUTH_RE = re.compile(
    r"(auth|login|session|token|permission|role|admin|currentuser|is_admin|isadmin|"
    r"unauthori|forbidden|status.*(?:401|403)|\b401\b|\b403\b|csrf|nonce|signature)",
    re.I,
)
_KIND_ERROR_RE = re.compile(
    r"(err\s*[!=]=\s*nil|error|statusbadrequest|statusinternalservererror|statusnotfound|"
    r"badrequest|notfound|panic|exception|raise\b|catch\b|return\s+false|"
    r"return\s+nil\s*,\s*err|return\s+-1)",
    re.I,
)


def _branch_kind(code: str, body: str) -> str:
    text = f"{code}\n{body}"
    kw = str(code or "").lstrip().split(None, 1)
    head = kw[0].lower().lstrip("}") if kw else ""
    if _KIND_FILTER_RE.search(text):
        return "filter"
    if _KIND_AUTH_RE.search(text):
        return "auth"
    if head in {"else", "default"}:
        return "alternative"
    if _KIND_ERROR_RE.search(text):
        return "error"
    return "condition"


def _extract_branches(lines: list[str], start: int, end: int, *,
                      max_branches: int = 16) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    start = max(0, start)
    end = min(len(lines) - 1, end)
    for i in range(start, end + 1):
        raw = lines[i]
        low = _code_only(raw).strip()
        if not low:
            continue
        m = _BRANCH_HEAD_RE.match(low)
        if not m:
            continue
        kw = re.sub(r"\s+", " ", m.group(1).lower())
        if kw in {"case", "default"} and not re.match(r"^(?:case\b|default\b)", low):
            continue
        span_end = _branch_span(lines, i, end)
        body = "\n".join(x.strip() for x in lines[i:span_end + 1]).strip()[:500]
        code = raw.strip()[:200]
        out.append({
            "line": i + 1,
            "end_line": span_end + 1,
            "code": code,
            "body": body,
            "kind": _branch_kind(code, body),
        })
        if len(out) >= max_branches:
            break
    return out


# --------------------------------------------------------------------------- #
# 函数 / 路由 / sink 解析
# --------------------------------------------------------------------------- #
def _language(path: Any) -> str:
    ext = Path(str(path or "")).suffix.lower()
    if ext == ".go":
        return "go"
    if ext == ".py":
        return "python"
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}:
        return "js"
    if ext == ".php":
        return "php"
    if ext in {".java", ".cs"}:
        return "java"
    if ext == ".kt":
        return "kotlin"
    if ext == ".rb":
        return "ruby"
    if ext == ".rs":
        return "rust"
    if ext in {".c", ".h", ".cc", ".cpp", ".hpp"}:
        return "c"
    if ext in {".sh", ".bash"}:
        return "shell"
    return "other"


def _parse_functions(path: str, lines: list[str]) -> list[dict[str, Any]]:
    lang = _language(path)
    out: list[dict[str, Any]] = []

    def add(name: str, i: int, end: int) -> None:
        out.append({
            "name": name,
            "file": path,
            "line": i + 1,
            "end": end + 1,
            "params": _params_at(lines, i),
            "lang": lang,
        })

    if lang == "go":
        pat = re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m:
                add(m.group(1), i, _brace_end(lines, i))
    elif lang == "python":
        pat = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m:
                add(m.group(2), i, _indent_end(lines, i))
    elif lang == "js":
        pats = [
            re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\("),
            re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                       r"(?:async\s*)?(?:function\s*)?\([^)]*\)\s*=>\s*"),
        ]
        method_pat = re.compile(r"^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{")
        skip = {"if", "for", "while", "switch", "catch", "function", "return", "else",
                "do", "try", "with"}
        for i, raw in enumerate(lines):
            m = None
            for p in pats:
                m = p.match(raw)
                if m:
                    break
            if not m:
                mm = method_pat.match(raw)
                if mm and mm.group(1) not in skip and _HANDLER_NAME_RE.search(mm.group(1)):
                    m = mm
            if not m:
                continue
            end = _brace_end(lines, i)
            if end <= i:
                end = _statement_end(lines, i)
            add(m.group(1), i, end)
    elif lang == "php":
        pat = re.compile(
            r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*"
            r"function\s+&?\s*([A-Za-z_]\w*)\s*\("
        )
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m:
                add(m.group(1), i, _brace_end(lines, i))
    elif lang in {"java", "kotlin"}:
        pats = []
        if lang == "kotlin":
            pats.append(re.compile(
                r"^\s*(?:(?:private|public|internal|protected|override|suspend|inline)\s+)*"
                r"fun\s+([A-Za-z_]\w*)\s*\("
            ))
        pats.append(re.compile(
            r"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|native|"
            r"default|internal|open|override)\s+)+(?:[\w<>\[\],.?]+\s+)+"
            r"([A-Za-z_]\w*)\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{"
        ))
        for i, raw in enumerate(lines):
            for p in pats:
                m = p.match(raw)
                if m:
                    add(m.group(1), i, _brace_end(lines, i))
                    break
    elif lang == "ruby":
        pat = re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)")
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m:
                add(m.group(1), i, _indent_end(lines, i))
    elif lang == "rust":
        pat = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*\(")
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m:
                add(m.group(1), i, _brace_end(lines, i))
    elif lang == "c":
        pat = re.compile(r"^\s*(?:[A-Za-z_][\w\s\*]*?)\b([A-Za-z_]\w*)\s*\([^;]*\)\s*\{")
        skip = {"if", "for", "while", "switch", "catch", "else", "do", "return", "sizeof"}
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m and m.group(1) not in skip:
                add(m.group(1), i, _brace_end(lines, i))
    elif lang == "shell":
        pat = re.compile(r"^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\)\s*\{?")
        for i, raw in enumerate(lines):
            m = pat.match(raw)
            if m and m.group(1) not in {"if", "for", "while", "until", "case"}:
                end = _brace_end(lines, i) if "{" in raw else _statement_end(lines, i)
                add(m.group(1), i, end)
    return out


def _add_fn_route(fn: dict[str, Any], method: Any, path: Any, line: Any) -> None:
    m = str(method or "ANY").upper()
    p = str(path or "").strip()
    if not p:
        return
    routes = fn.setdefault("routes", [])
    if any((r.get("method"), r.get("path")) == (m, p) for r in routes):
        return
    with contextlib.suppress(Exception):
        routes.append({"method": m, "path": p, "line": int(line or fn.get("line") or 0)})


def _fn_routes(fn: dict[str, Any]) -> list[dict[str, Any]]:
    return list(fn.get("routes") or [])


_PY_DECO_RE = re.compile(
    r"^@(\w+(?:\.\w+)*)\.(get|post|put|patch|delete|route|api_route|websocket)\(\s*"
    r"[\"']([^\"']+)[\"'](.*)$",
    re.I,
)
_JAVA_MAP_RE = re.compile(
    r"^@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?\{?\s*"
    r"[\"']([^\"']+)[\"']",
    re.I,
)


def _attach_decorator_routes(fns: list[dict[str, Any]], lines: list[str]) -> None:
    for fn in fns:
        j = fn["line"] - 2
        steps = 0
        while j >= 0 and steps < 8:
            steps += 1
            raw = lines[j].strip()
            if not raw:
                j -= 1
                continue
            if not raw.startswith("@"):
                break
            m = _PY_DECO_RE.match(raw)
            if m:
                verb = m.group(2).lower()
                path = m.group(3)
                rest = m.group(4) or ""
                if verb in {"route", "api_route"}:
                    methods = re.findall(r"[\"'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']",
                                         rest, re.I)
                    if not methods:
                        methods = ["GET"]
                    for x in methods:
                        _add_fn_route(fn, x, path, j + 1)
                elif verb == "websocket":
                    _add_fn_route(fn, "WS", path, j + 1)
                else:
                    _add_fn_route(fn, verb, path, j + 1)
            mj = _JAVA_MAP_RE.match(raw)
            if mj:
                verb = mj.group(1).upper()
                if verb == "REQUEST":
                    verb = "ANY"
                _add_fn_route(fn, verb, mj.group(2), j + 1)
            j -= 1


_GO_HANDLE_RE = re.compile(
    r"(?:HandleFunc|Handle)\(\s*[\"'`](?P<path>/[^\"'`]*)[\"'`]\s*,\s*(?P<name>.+)$"
)
_GO_VERB_RE = re.compile(
    r"\.(?P<verb>GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Any|Get|Post|Put|Patch|Delete|"
    r"Options|Head)\(\s*[\"'`](?P<path>/[^\"'`]*)[\"'`]\s*,\s*(?P<name>.+)$"
)
_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router|server|api|routes|route|srv|mux|group)\.(get|post|put|patch|delete|all|options)"
    r"\(\s*[\"'`](?P<path>/[^\"'`]*)[\"'`]\s*,\s*(?P<arg>.+)$",
    re.I,
)
_PHP_ROUTE_RE = re.compile(
    r"Route::(get|post|put|patch|delete|any)\(\s*['\"](?P<path>/[^'\"]*)['\"]\s*,\s*"
    r"(?P<arg>[^;]+)",
    re.I,
)


def _strip_line_comment(raw: str) -> str:
    s = str(raw or "").strip()
    if s.startswith(("//", "#", "/*", "*", "<!--", "--")):
        return ""
    return raw


def _last_ident(text: Any) -> str:
    s = str(text or "")
    ids = re.findall(r"[A-Za-z_$][\w$]*", s)
    skip = {"func", "function", "async", "await", "return", "http", "HandlerFunc", "nil",
            "true", "false", "this", "new", "const", "let", "var", "req", "res", "request",
            "response", "w", "r", "c"}
    for x in reversed(ids):
        if x not in skip:
            return x
    return ""


def _php_handler_name(arg: str) -> str:
    s = str(arg or "")
    m = re.search(r"[\"']([^\"']+)@([^\"']+)[\"']", s)
    if m:
        return m.group(2).split("\\")[-1]
    m = re.search(r"::class\s*,\s*[\"']([^\"']+)[\"']", s)
    if m:
        return m.group(1)
    m = re.search(r"[\"']([A-Za-z_]\w*)[\"']\s*$", s.strip().rstrip(")"))
    if m:
        return m.group(1)
    return ""


def _parse_routes(path: str, lines: list[str]) -> list[dict[str, Any]]:
    lang = _language(path)
    routes: list[dict[str, Any]] = []
    if lang == "go":
        for i, raw in enumerate(lines):
            line = _strip_line_comment(raw)
            if not line:
                continue
            for rx, method_kind in ((_GO_HANDLE_RE, "handle"), (_GO_VERB_RE, "verb")):
                m = rx.search(line)
                if not m:
                    continue
                path_s = m.group("path")
                arg = m.group("name")
                inline = bool(re.search(r"\bfunc\s*\(", arg))
                name = "" if inline else _last_ident(arg.split("{")[0])
                if not name and not inline:
                    continue
                if method_kind == "handle":
                    method = "ANY"
                else:
                    method = str(m.groupdict().get("verb") or "ANY").upper()
                    method = "ANY" if method in {"ANY", "ALL"} else method
                routes.append({"file": path, "line": i + 1, "method": method,
                               "path": path_s, "name": name, "inline": inline,
                               "arg": arg[:160]})
                break
    elif lang == "js":
        for i, raw in enumerate(lines):
            line = _strip_line_comment(raw)
            if not line:
                continue
            m = _JS_ROUTE_RE.search(line)
            if not m:
                continue
            arg = m.group("arg")
            inline = bool(re.search(r"=>|\bfunction\s*\(|\basync\s*\(", arg)) or \
                arg.lstrip().startswith("(")
            name = "" if inline else _last_ident(arg.split("{")[0])
            if not name and not inline:
                continue
            routes.append({"file": path, "line": i + 1, "method": m.group(1).upper(),
                           "path": m.group("path"), "name": name, "inline": inline,
                           "arg": arg[:160]})
    elif lang == "php":
        for i, raw in enumerate(lines):
            line = _strip_line_comment(raw)
            if not line:
                continue
            m = _PHP_ROUTE_RE.search(line)
            if not m:
                continue
            arg = m.group("arg")
            inline = bool(re.search(r"\bfunction\s*\(|\bfn\s*\(", arg))
            name = "" if inline else _php_handler_name(arg)
            if not name and not inline:
                continue
            routes.append({"file": path, "line": i + 1, "method": m.group(1).upper(),
                           "path": m.group("path"), "name": name, "inline": inline,
                           "arg": arg[:160]})
    return routes


_SINK_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("command", re.compile(
        r"(?:exec\.Command(?:Context)?|os/exec|subprocess\.(?:run|Popen|call|check_output|"
        r"check_call|getoutput|getstatusoutput)|os\.(?:system|popen)|shell_exec|passthru|"
        r"proc_open|\bpopen\s*\(|\bsystem\s*\(|\bexec\s*\(|child_process|execSync|"
        r"execFileSync|spawnSync|\bspawn\s*\(|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|"
        r"Command::new)"
    )),
    ("template", re.compile(
        r"(?:render_template(?:_string)?|template\.(?:HTML|JS|URL|CSS)|innerHTML|"
        r"dangerouslySetInnerHTML|\beval\s*\(|new\s+Function\s*\()"
    )),
    ("sql", re.compile(
        r"(?:rawQuery|rawQueryContext|\.Raw\s*\(|db\.Query(?:Row|RowContext|Context)?\s*\(|"
        r"db\.Exec(?:Context)?\s*\(|\.query\s*\(|\.execute\s*\(|\.executemany\s*\(|"
        r"cursor\.execute|createQuery|createNativeQuery|Statement\.execute|mysqli_query|"
        r"mysql_query|pg_query)"
    )),
    ("file", re.compile(
        r"(?:os\.ReadFile|ioutil\.ReadFile|os\.Open(?:File)?\s*\(|os\.Create\s*\(|"
        r"os\.Remove\s*\(|\bopen\s*\(|readFile(?:Sync)?|file_get_contents|file_put_contents|"
        r"fs\.(?:readFile|writeFile|createReadStream|createWriteStream)|sendFile|send_file|"
        r"include(?:_once)?\s*\(|require(?:_once)?\s*\(|fopen\s*\(|readfile\s*\(|"
        r"new\s+FileInputStream|file\s*\()"
    )),
    ("ssrf", re.compile(
        r"(?:http\.(?:Get|Post|Head|Do|NewRequest(?:WithContext)?)\s*\(|http\.DefaultClient|"
        r"requests\.(?:get|post|put|delete|request|head)\s*\(|urllib\.request|urlopen\s*\(|"
        r"curl_exec\s*\(|curl_init\s*\(|\bfetch\s*\(|axios\.(?:get|post|request)|httpx\.|"
        r"RestTemplate|WebClient|HttpClient)"
    )),
    ("deser", re.compile(
        r"(?:pickle\.loads?\(|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|"
        r"Marshal\.loads?\(|readObject\s*\()"
    )),
]


def _extract_sinks(lines: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i, raw in enumerate(lines):
        code = _code_only(raw)
        if not code.strip():
            continue
        for cat, rx in _SINK_RULES:
            m = rx.search(code)
            if not m:
                continue
            out.append({
                "category": cat,
                "name": str(m.group(0) or "").strip()[:60],
                "line": i + 1,
                "code": raw.strip()[:200],
            })
            break
    return out


_ORACLE_BASE: dict[str, list[str]] = {
    "command": [
        "查命令输出是否进入响应/结构化字段（w.Write / echo / res.json / JSON Encode）；"
        "若输出被丢弃（如 `_, err := cmd.Output()` 或 `cmd.Run()` 未取 stdout），只能走盲 oracle。",
        "盲 oracle 候选：响应文案/状态码/时间差/退出码、写文件后回读、DNS/HTTP 回连；"
        "同实例、同会话、同 method/headers 下 true/false 各做 ≥3 次对照再进入批量提取。",
        "先本地验证 shell 语法：`%0a` 换行、`$IFS`、引号/反斜杠转义；grep 用 `-qF` 固定串，"
        "避免 `-E` 正则元字符（{ } $ ? *）误匹配。",
    ],
    "template": [
        "确认输入是进入模板表达式（求值）还是仅作为转义后的数据：找反射点/求值结果，"
        "先正例、反例各 ≥3 次；不要只凭一次响应判断。",
        "检查模板引擎的沙箱/转义上下文（HTML/JS/属性），从源码的 render 调用倒推可控变量。",
    ],
    "sql": [
        "确认 SQL 是字符串拼接还是参数化；从源码确定 DB 类型/注释符/函数差异。",
        "oracle 设计：布尔差异、时间延迟（sleep/pg_sleep）、报错回显三者选一，"
        "先在已知真/假条件上各验证 ≥3 次。",
    ],
    "file": [
        "确认读取/写入路径是否由输入拼接、是否有 basename/realpath/白名单校验；"
        "用存在 vs 不存在的路径、不同内容长度/错误码做对照。",
        "区分回显（内容进入响应）与盲读（错误/状态码/时间/写文件回读）；"
        "路径遍历注意 URL 编码与重复解码。",
    ],
    "ssrf": [
        "确认请求目标是否由输入控制、是否只校验前缀/黑名单；用可达 vs 不可达、"
        "回连/DNS/响应差异做 oracle，同条件 ≥3 次对照。",
        "先验证内网/回连服务确实能收到请求，再尝试协议/重定向/解析差异绕过。",
    ],
    "deser": [
        "确认反序列化的输入点与可用的 gadget；用可观测副作用（sleep/回连/写文件）做 oracle。",
    ],
    "other": [
        "先读完整返回路径确认 sink 输出流向；用响应/状态码/时间/回连差异做 oracle，"
        "正反例各 ≥3 次对照后再放大利用。",
    ],
}


def _oracle_hints(category: str, output_mode: str) -> list[str]:
    cat = category if category in _ORACLE_BASE else "other"
    hints: list[str] = []
    if output_mode == "blind":
        hints.append("源码显示 sink 输出被丢弃/未回显 → 采用盲 oracle（状态/时间/退出码/回连），"
                     "不要指望响应正文回显命令输出。")
    elif output_mode == "possible":
        hints.append("源码中疑似有回显/写回路径 → 用响应差异做 oracle，并先做正反例对照。")
    else:
        hints.append("输出流向未确定 → 先读完 sink 所在函数的所有返回/写回路径，确认是否回显。")
    for h in _ORACLE_BASE.get(cat, _ORACLE_BASE["other"]):
        if h not in hints:
            hints.append(h)
    return hints[:4]


def _output_mode(sink_an: dict[str, Any], sink_fn: dict[str, Any]) -> str:
    lines = sink_an.get("lines") or []
    start = max(0, int(sink_fn.get("line") or 1) - 1)
    end = min(len(lines), int(sink_fn.get("end") or len(lines)))
    body = "\n".join(lines[start:end])
    if re.search(r"_\s*,?\s*[A-Za-z_]\w*\s*:?=\s*[^\n]*(?:\.(?:Output|CombinedOutput)\s*\(|\.Run\s*\()",
                 body) \
            or re.search(r"\.Run\s*\(\s*\)", body) \
            or re.search(r"_\s*=\s*[^\n]*\.Run\s*\(", body):
        return "blind"
    if re.search(r"(w\.Write\s*\(|fmt\.Fprint|http\.Error\s*\(|render_template|echo\b|print\s*\(|"
                 r"res\.(?:send|json|write)\s*\(|c\.(?:String|JSON|Data|HTML|XML)\s*\(|"
                 r"json\.NewEncoder\s*\([^)]*\)\.Encode\s*\(|"
                 r"return\s+[A-Za-z_]\w*\s*;?\s*$)", body, re.M):
        return "possible"
    return "unknown"


def _analyze_source(path: str, text: str) -> dict[str, Any]:
    lines = text.splitlines()
    fns = _parse_functions(path, lines)
    _attach_decorator_routes(fns, lines)
    routes = _parse_routes(path, lines)
    for r in routes:
        if not r.get("inline"):
            continue
        i = max(0, int(r["line"]) - 1)
        end = _brace_end(lines, i)
        if end <= i:
            end = _statement_end(lines, i)
        name = str(r.get("name") or "")
        if not name:
            name = f"{str(r.get('method') or 'ANY').upper()} {r.get('path') or ''}".strip()
        fn = {
            "name": name,
            "file": path,
            "line": i + 1,
            "end": end + 1,
            "params": "",
            "lang": _language(path),
            "synthetic": True,
        }
        _add_fn_route(fn, r.get("method") or "ANY", r.get("path") or "", r.get("line") or i + 1)
        fns.append(fn)
    return {
        "path": path,
        "lang": _language(path),
        "lines": lines,
        "functions": fns,
        "routes": routes,
        "sinks": _extract_sinks(lines),
    }


def _is_handlerish(fn: dict[str, Any]) -> bool:
    if _fn_routes(fn):
        return True
    params = str(fn.get("params") or "")
    if re.search(
        r"(ResponseWriter|http\.Request|gin\.Context|\brequest\b|\breq\b|\bres\b|\bctx\b|"
        r"HttpServletRequest|\bRequest\b|\bResponse\b)",
        params, re.I,
    ):
        return True
    return bool(_HANDLER_NAME_RE.search(str(fn.get("name") or "")))


# --------------------------------------------------------------------------- #
# handler → sink → condition branch 审计清单
# --------------------------------------------------------------------------- #
_CALL_NAME_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_BUILTIN_CALLS = {
    "if", "for", "switch", "return", "len", "make", "new", "append", "cap", "copy",
    "delete", "panic", "recover", "print", "println", "error", "string", "int", "bool",
    "byte", "range", "select", "defer", "go", "func", "map", "struct", "chan", "interface",
    "var", "const", "type", "package", "import", "true", "false", "nil", "none", "self",
    "this", "super", "sizeof", "typeof", "contains", "hasprefix", "hassuffix", "tolower",
    "toupper", "trimspace", "trim", "split", "join", "replace", "replaceall", "containsany",
    "indexof", "startswith", "endswith", "parseint", "parsefloat", "format", "printf",
    "sprintf", "errorf", "readfile", "open", "write", "close", "execute", "query", "run",
    "output", "combinedoutput", "bytes", "buffer", "get", "post", "put", "patch", "delete",
    "echo", "isset", "empty", "count", "array", "array_map", "array_filter", "in_array",
    "strpos", "strlen", "substr", "preg_match", "preg_replace", "htmlspecialchars",
    "json_decode", "json_encode", "file_get_contents", "fopen", "fwrite", "exec", "system",
    "shell_exec", "passthru", "require", "include", "is_array", "is_string", "is_numeric",
    "is_null", "intval", "floatval", "strval", "ltrim", "rtrim", "strtolower", "strtoupper",
    "each", "map", "filter", "reduce", "find", "foreach", "includes", "parseint", "number",
    "string", "boolean", "object", "json", "math", "promise", "settimeout", "fetch",
    "console", "module", "exports", "process", "buffer", "then", "catch", "finally",
    "stacktrace", "getstacktrace", "to", "from",
}


def _user_calls(code: str, fn_ix: dict[str, list[tuple[dict, dict]]]) -> list[str]:
    names: list[str] = []
    for m in _CALL_NAME_RE.finditer(_code_only(code)):
        nm = m.group(1)
        if nm.lower() in _BUILTIN_CALLS or nm not in fn_ix:
            continue
        if nm not in names:
            names.append(nm)
    return names


def _pick_def(defs: list[tuple[dict, dict]], parent_path: str) -> tuple[dict, dict]:
    return sorted(defs, key=lambda pair: (
        pair[0]["path"] != parent_path,
        pair[0]["path"].count("/"),
        pair[0]["path"],
        int(pair[1].get("line") or 0),
    ))[0]


def _append_branch(parent_path: str, branch: dict[str, Any],
                   fn_ix: dict[str, list[tuple[dict, dict]]],
                   conditions: list[dict[str, Any]], seen_refs: set[str], *,
                   via: str = "", via_ref: str = "", depth: int = 0,
                   helper_names: tuple[str, ...] = ()) -> None:
    ref = format_ref(parent_path, branch["line"], branch["end_line"])
    entry: dict[str, Any] = {
        "file": parent_path,
        "line": branch["line"],
        "end_line": branch["end_line"],
        "ref": ref,
        "kind": branch["kind"],
        "code": branch["code"],
    }
    if via:
        entry["via"] = via
        entry["via_ref"] = via_ref
    helpers: list[dict[str, Any]] = []
    if depth == 0:
        for nm in _user_calls(branch["code"], fn_ix)[:3]:
            if nm in helper_names:
                continue
            an2, fn2 = _pick_def(fn_ix[nm], parent_path)
            helpers.append({
                "name": nm,
                "file": an2["path"],
                "ref": format_ref(an2["path"], fn2["line"], fn2["end"]),
                "line": fn2["line"],
                "end_line": fn2["end"],
            })
    if helpers:
        entry["helpers"] = helpers
    if ref not in seen_refs:
        seen_refs.add(ref)
        conditions.append(entry)
    if depth == 0 and helpers:
        for h in helpers:
            defs = fn_ix.get(h["name"]) or []
            if not defs:
                continue
            an2, fn2 = _pick_def(defs, parent_path)
            try:
                hb = _extract_branches(
                    an2["lines"], int(fn2["line"]) - 1,
                    min(len(an2["lines"]) - 1, int(fn2["end"]) - 1), max_branches=4,
                )
            except Exception:
                hb = []
            for x in hb:
                _append_branch(
                    an2["path"], x, fn_ix, conditions, seen_refs,
                    via=h["name"], via_ref=h["ref"], depth=1,
                    helper_names=tuple(helper_names) + (h["name"],),
                )


def _append_conditions(an: dict[str, Any], fn: dict[str, Any],
                       fn_ix: dict[str, list[tuple[dict, dict]]],
                       conditions: list[dict[str, Any]], seen_refs: set[str]) -> None:
    try:
        branches = _extract_branches(
            an["lines"], int(fn["line"]) - 1,
            min(len(an["lines"]) - 1, int(fn["end"]) - 1),
        )
    except Exception:
        branches = []
    for b in branches:
        _append_branch(an["path"], b, fn_ix, conditions, seen_refs)


def _callees(an: dict[str, Any], fn: dict[str, Any],
             fn_ix: dict[str, list[tuple[dict, dict]]]) -> list[tuple[dict, dict]]:
    lines = an.get("lines") or []
    start = max(0, int(fn["line"]) - 1)
    end = min(len(lines), int(fn["end"]))
    body = "\n".join(lines[start:end])
    out: list[tuple[dict, dict]] = []
    seen: set[tuple[str, int]] = set()
    for nm in _user_calls(body, fn_ix):
        if nm == fn.get("name"):
            continue
        an2, fn2 = _pick_def(fn_ix[nm], an["path"])
        key = (an2["path"], int(fn2["line"]))
        if key in seen:
            continue
        seen.add(key)
        out.append((an2, fn2))
    return out


def _sink_chains(an: dict[str, Any], fn: dict[str, Any],
                 fn_ix: dict[str, list[tuple[dict, dict]]], *,
                 max_depth: int = 2, visited: frozenset[tuple[str, int, str]] | None = None
                 ) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    visited = visited or frozenset()
    key = (an["path"], int(fn["line"]), str(fn.get("name") or ""))
    if key in visited:
        return chains
    visited = visited | {key}
    for s in an.get("sinks") or []:
        if int(fn["line"]) <= int(s["line"]) <= int(fn["end"]):
            chains.append({"funcs": [(an, fn)], "sink": s, "sink_an": an, "sink_fn": fn})
    if max_depth <= 0:
        return chains
    for an2, fn2 in _callees(an, fn, fn_ix):
        for ch in _sink_chains(an2, fn2, fn_ix, max_depth=max_depth - 1, visited=visited):
            c = dict(ch)
            c["funcs"] = [(an, fn)] + list(ch["funcs"])
            chains.append(c)
    return chains


def _audit_steps(route_s: str, chain: list[tuple[dict, dict]], sink: dict[str, Any],
                 conditions: list[dict[str, Any]], helpers: list[dict[str, Any]],
                 output_mode: str) -> list[str]:
    an0, fn0 = chain[0]
    h_ref = format_ref(an0["path"], fn0["line"], fn0["end"])
    sink_ref = format_ref(chain[-1][0]["path"] if chain else an0["path"],
                          sink["line"])
    steps = [
        f"先读 handler `{fn0['name']}` 全文（{h_ref}）：入口路由/参数来源、认证与过滤、"
        "所有 return/响应路径。",
    ]
    for anc, fnc in chain[1:]:
        steps.append(
            f"再读中间函数 `{fnc['name']}`（{format_ref(anc['path'], fnc['line'], fnc['end'])}）："
            "确认它如何把可控参数传给 sink、是否在内部做了过滤。"
        )
    steps.append(
        f"读 sink `{sink.get('name') or sink.get('category')}` 上下文（{sink_ref}）："
        f"确认输入如何拼进 {sink.get('category')} 调用、哪些参数可控。"
    )
    if conditions:
        refs = "、".join(c["ref"] for c in conditions[:8])
        steps.append(
            f"逐个读条件分支（{refs}{'…' if len(conditions) > 8 else ''}）：判断哪些输入被拒/放行、"
            "校验 helper 的实现与可绕过性，标出通往 sink 的目标分支。"
        )
    else:
        steps.append("该链未见条件分支：仍要读调用的 helper 与上游入口，确认没有隐式过滤。")
    if output_mode == "blind":
        steps.append("源码显示输出被丢弃/不回显 → 从退出码、状态摘要、时间差、回连/写文件导出盲 oracle；"
                     "同实例同会话 true/false 各 ≥3 次对照后再批量提取。")
    else:
        steps.append("从源码导出可观测 oracle（响应/状态码/时间/回连），不要猜 payload；"
                     "先正例、反例各 ≥3 次对照验证稳定性。")
    steps.append("构造最小 PoC 并验证；把源码依据写成 `file:line` 观察/proof ref "
                 "（record_observation / record_proof_ref）。")
    return steps


def _item_id(*parts: Any) -> str:
    return "sf-" + _sha1("|".join(str(p) for p in parts))[:8]


def _make_item(chain: dict[str, Any], route: dict[str, Any] | None,
               fn_ix: dict[str, list[tuple[dict, dict]]]) -> dict[str, Any]:
    funcs: list[tuple[dict, dict]] = chain["funcs"]
    an0, fn0 = funcs[0]
    sink = chain["sink"]
    sink_an = chain["sink_an"]
    sink_fn = chain["sink_fn"]
    route_s = ""
    if route:
        m = str(route.get("method") or "ANY").upper()
        route_s = ("" if m in {"ANY", "ALL", ""} else m + " ") + str(route.get("path") or "")
        route_s = route_s.strip()
    sink_ref = format_ref(sink_an["path"], sink["line"])
    cat = str(sink.get("category") or "other")

    conditions: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    for anc, fnc in funcs:
        _append_conditions(anc, fnc, fn_ix, conditions, seen_refs)

    helpers: list[dict[str, Any]] = []
    for c in conditions:
        for h in c.get("helpers") or []:
            if h["ref"] not in {x["ref"] for x in helpers}:
                helpers.append({"name": h["name"], "ref": h["ref"]})

    output_mode = _output_mode(sink_an, sink_fn)
    hints = _oracle_hints(cat, output_mode)

    handler_ref = format_ref(an0["path"], fn0["line"], fn0["end"])
    needed: list[str] = [handler_ref]
    chain_refs = [{"name": fn0["name"], "ref": handler_ref}]
    for anc, fnc in funcs[1:]:
        ref = format_ref(anc["path"], fnc["line"], fnc["end"])
        chain_refs.append({"name": fnc["name"], "ref": ref})
        if ref not in needed:
            needed.append(ref)
    if sink_ref not in needed:
        needed.append(sink_ref)
    for c in conditions:
        if c["ref"] not in needed:
            needed.append(c["ref"])
    for h in helpers:
        if h["ref"] not in needed:
            needed.append(h["ref"])

    names = " → ".join(fn.get("name") or "?" for _, fn in funcs)
    if fn0.get("synthetic") and route_s and names == route_s:
        # 内联 handler（如 app.post('/x', (req,res)=>{...})）名字就是路由，避免标题重复
        title = f"{route_s} → {cat} sink @ {sink_ref}"
    else:
        head = f"{route_s} → " if route_s else ""
        title = f"{head}{names} → {cat} sink @ {sink_ref}"
    iid = _item_id(an0["path"], fn0["line"], fn0["name"], sink_an["path"], sink["line"], cat)
    steps = _audit_steps(route_s, funcs, sink, conditions, helpers, output_mode)
    return {
        "id": iid,
        "title": title,
        "route": route_s,
        "handler": {
            "name": fn0["name"], "ref": handler_ref, "file": an0["path"],
            "line": fn0["line"], "end_line": fn0["end"],
        },
        "chain": chain_refs,
        "sink": {
            "category": cat,
            "name": sink.get("name") or "",
            "ref": sink_ref,
            "file": sink_an["path"],
            "line": sink["line"],
            "code": sink.get("code") or "",
            "output": output_mode,
        },
        "conditions": conditions,
        "helpers": helpers,
        "oracle": {"output": output_mode, "hints": hints},
        "steps": steps,
        "needed_reads": needed,
        "status": "open",
        "observations": [],
        "proof_refs": [],
    }


def _build_items(analyses: list[dict[str, Any]], *,
                 max_items: int = DEFAULT_MAX_ITEMS) -> list[dict[str, Any]]:
    fn_ix: dict[str, list[tuple[dict, dict]]] = {}
    for an in analyses:
        for fn in an["functions"]:
            fn_ix.setdefault(fn["name"], []).append((an, fn))

    # 先做跨文件的路由名 → handler 绑定（如 main.go 的 mux.HandleFunc("/api/ping", pingAPI)）
    for an in analyses:
        for r in an.get("routes") or []:
            if r.get("inline"):
                continue
            nm = r.get("name") or ""
            defs = fn_ix.get(nm) or []
            if not defs:
                continue
            an2, fn2 = sorted(defs, key=lambda pair: (
                pair[0]["path"] != an["path"],
                bool(pair[1].get("routes")),
                pair[0]["path"].count("/"),
                pair[0]["path"],
                int(pair[1].get("line") or 0),
            ))[0]
            _add_fn_route(fn2, r.get("method") or "ANY", r.get("path") or "", r.get("line") or 0)

    route_handlers: list[tuple[dict, dict]] = []
    for an in analyses:
        for fn in an["functions"]:
            if _fn_routes(fn):
                route_handlers.append((an, fn))
    route_handlers.sort(key=lambda pair: (pair[0]["path"], int(pair[1]["line"])))

    items: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()
    used_callees: set[tuple[str, int, str]] = set()

    def emit(an: dict, fn: dict, chains: list[dict[str, Any]]) -> None:
        for ch in chains:
            key = (str(ch["sink_an"]["path"]), int(ch["sink"]["line"]), str(ch["sink"].get("category")))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            for anc, fnc in ch["funcs"][1:]:
                used_callees.add((anc["path"], int(fnc["line"]), str(fnc.get("name"))))
            rs = _fn_routes(fn)
            route = rs[0] if rs else None
            items.append(_make_item(ch, route, fn_ix))
            if len(items) >= max_items:
                return

    for an, fn in route_handlers:
        if len(items) >= max_items:
            break
        emit(an, fn, _sink_chains(an, fn, fn_ix, max_depth=2))

    # 路由未覆盖到的入口 / 独立脚本：handler-ish 且有 sink；被上游 handler 调用的 helper 不重复列。
    for an in analyses:
        if len(items) >= max_items:
            break
        for fn in an["functions"]:
            if len(items) >= max_items:
                break
            if _fn_routes(fn):
                continue
            fkey = (an["path"], int(fn["line"]), str(fn.get("name")))
            if fkey in used_callees:
                continue
            if not _is_handlerish(fn):
                continue
            emit(an, fn, _sink_chains(an, fn, fn_ix, max_depth=2))
    return items[:max_items]


# --------------------------------------------------------------------------- #
# 候选定位 + 读取 + 分析（含 zip/tar 只读检视）
# --------------------------------------------------------------------------- #
def _read_entry_text(entry: dict[str, Any], workdir: Any, max_bytes: int) -> str | None:
    text = entry.get("text")
    if isinstance(text, str):
        if len(text.encode("utf-8", "ignore")) > max_bytes:
            return None
        return text
    raw = str(entry.get("path") or "")
    if not raw:
        return None
    p = Path(raw.replace("/", os.sep))
    if not p.is_absolute() and workdir:
        p = Path(str(workdir)) / raw
    try:
        if not p.is_file():
            return None
        if p.stat().st_size > max_bytes:
            return None
        return p.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None


def _read_archive_members(path: Path, brief_text: str, *, max_members: int,
                          max_bytes: int) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    try:
        if not path.is_file():
            return out
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                infos = [
                    i for i in zf.infolist()
                    if (not i.is_dir()) and i.file_size <= max_bytes
                    and _is_code(i.filename) and not _has_skipped_segment(i.filename)
                ]
                infos.sort(key=lambda i: (-_code_profile(i.filename, brief_text)[1], i.filename))
                for info in infos[:max_members]:
                    try:
                        data = zf.read(info)
                    except Exception:
                        continue
                    if len(data) > max_bytes:
                        continue
                    out.append({"name": _norm_path(info.filename),
                                "text": data.decode("utf-8", "ignore")})
            return out
        low = path.name.lower()
        if low.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz")):
            with tarfile.open(path, "r:*") as tf:
                members = [
                    m for m in tf.getmembers()
                    if m.isfile() and m.size <= max_bytes
                    and _is_code(m.name) and not _has_skipped_segment(m.name)
                ]
                members.sort(key=lambda m: (-_code_profile(m.name, brief_text)[1], m.name))
                for m in members[:max_members]:
                    try:
                        f = tf.extractfile(m)
                        if f is None:
                            continue
                        data = f.read(max_bytes + 1)
                    except Exception:
                        continue
                    if len(data) > max_bytes:
                        continue
                    out.append({"name": _norm_path(m.name),
                                "text": data.decode("utf-8", "ignore")})
    except Exception:
        return out
    return out


def _analyze(workdir: Any, entries: list[dict[str, Any]], brief_text: str, *,
             max_files: int = DEFAULT_MAX_FILES, max_bytes: int = DEFAULT_MAX_BYTES,
             max_items: int = DEFAULT_MAX_ITEMS,
             max_archive_members: int = DEFAULT_MAX_ARCHIVE_MEMBERS,
             max_candidates: int = DEFAULT_MAX_CANDIDATES
             ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    raw_cands: list[dict[str, Any]] = []
    for e in entries:
        p = e.get("path") or ""
        if not p or e.get("is_dir"):
            continue
        kind, rank, why = _code_profile(p, brief_text)
        if not kind:
            continue
        raw_cands.append({
            "path": p,
            "kind": "archive" if kind == "archive" else "code",
            "score": rank,
            "reasons": why,
            "size": int(e.get("size") or 0),
            "_entry": e,
        })
    # 真实源码优先于压缩包；高分/浅层/短路径优先
    raw_cands.sort(key=lambda c: (
        c["kind"] == "archive", -int(c["score"]), c["path"].count("/"),
        len(c["path"]), c["path"],
    ))

    analyses: list[dict[str, Any]] = []
    digest_canonical: dict[str, str] = {}
    dup_map: dict[str, list[str]] = {}
    total_bytes = 0
    for c in raw_cands:
        if c["kind"] == "archive":
            continue
        if len(analyses) >= max_files or total_bytes >= DEFAULT_MAX_TOTAL_BYTES:
            break
        text = _read_entry_text(c["_entry"], workdir, max_bytes)
        if text is None:
            c["unreadable"] = True
            continue
        digest = _sha1(text)
        if digest in digest_canonical:
            dup_map.setdefault(digest_canonical[digest], []).append(c["path"])
            c["duplicate_of"] = digest_canonical[digest]
            continue
        digest_canonical[digest] = c["path"]
        try:
            an = _analyze_source(c["path"], text)
        except Exception:
            an = {"path": c["path"], "lang": _language(c["path"]), "lines": text.splitlines(),
                  "functions": [], "routes": [], "sinks": []}
        analyses.append(an)
        c["has_sink"] = bool(an["sinks"])
        c["has_handler"] = any(_is_handlerish(f) for f in an["functions"])
        c["sinks"] = len(an["sinks"])
        c["functions"] = len(an["functions"])
        total_bytes += len(text.encode("utf-8", "ignore"))

    archive_cands = [c for c in raw_cands if c["kind"] == "archive"]
    for c in archive_cands:
        if not workdir:
            continue
        try:
            p = Path(str(workdir)) / str(c["path"]).replace("/", os.sep)
        except Exception:
            continue
        members = _read_archive_members(p, brief_text, max_members=max_archive_members,
                                        max_bytes=max_bytes)
        c["member_count"] = len(members)
        for mem in members:
            show = f"{c['path']}!{mem['name']}"
            kind, rank, why = _code_profile(mem["name"], brief_text)
            if not kind or kind != "code":
                continue
            text = mem["text"]
            digest = _sha1(text)
            if digest in digest_canonical:
                c.setdefault("duplicates", []).append(show)
                continue
            digest_canonical[digest] = show
            try:
                an = _analyze_source(show, text)
            except Exception:
                an = {"path": show, "lang": _language(show), "lines": text.splitlines(),
                      "functions": [], "routes": [], "sinks": []}
            analyses.append(an)
            raw_cands.append({
                "path": show,
                "kind": "archive_member",
                "score": rank + 2,
                "reasons": why + ["archive_member"],
                "size": len(text.encode("utf-8", "ignore")),
                "archive": c["path"],
                "member": mem["name"],
                "has_sink": bool(an["sinks"]),
                "has_handler": any(_is_handlerish(f) for f in an["functions"]),
                "sinks": len(an["sinks"]),
                "functions": len(an["functions"]),
            })

    finals: list[dict[str, Any]] = []
    for c in raw_cands:
        if c.get("duplicate_of"):
            continue
        out = {k: v for k, v in c.items() if not k.startswith("_") and k != "duplicate_of"}
        dups = dup_map.get(c["path"]) or []
        existing = list(out.get("duplicates") or [])
        for d in dups:
            if d not in existing:
                existing.append(d)
        if existing:
            out["duplicates"] = existing[:6]
        finals.append(out)
    order = {"code": 0, "archive_member": 1, "archive": 2}
    finals.sort(key=lambda c: (
        order.get(str(c.get("kind")), 3), -int(c.get("score") or 0),
        str(c.get("path") or ""),
    ))
    candidates = finals[:max(1, int(max_candidates))]

    items: list[dict[str, Any]] = []
    if max_items > 0 and analyses:
        try:
            items = _build_items(analyses, max_items=max_items)
        except Exception:
            items = []
    stats = {
        "files_scanned": len(analyses),
        "functions": sum(len(a.get("functions") or []) for a in analyses),
        "sinks": sum(len(a.get("sinks") or []) for a in analyses),
        "routes": sum(len(a.get("routes") or []) for a in analyses),
        "checklist_items": len(items),
        "candidates": len(candidates),
    }
    return candidates, items, stats


def _resolve_workdir(workdir: Any = None, workspace_root: Any = None,
                     task_id: str = "", row: dict[str, Any] | None = None) -> Path | None:
    if workdir not in (None, ""):
        with contextlib.suppress(Exception):
            p = Path(str(workdir)).expanduser()
            if p.is_dir():
                return p.resolve()
        return None
    if workspace_root not in (None, "") and task_id:
        with contextlib.suppress(Exception):
            p = Path(str(workspace_root)).expanduser() / str(task_id)
            if p.is_dir():
                return p.resolve()
    if isinstance(row, dict):
        for k in ("workspace", "workdir", "workspace_dir"):
            v = row.get(k)
            if v:
                with contextlib.suppress(Exception):
                    p = Path(str(v)).expanduser()
                    if p.is_dir():
                        return p.resolve()
    return None


def find_source_files(workdir: Any = None, *, files: Any = None, brief: Any = "",
                      artifacts: Any = None, limit: int = DEFAULT_MAX_CANDIDATES,
                      max_files: int = DEFAULT_MAX_FILES,
                      max_bytes: int = DEFAULT_MAX_BYTES) -> list[dict[str, Any]]:
    """定位候选源码/源码包（按优先级排序；``!`` 表示压缩包内成员）。

    输入二选一：``workdir``（优先经 ``qsight.workspace`` 列举，失败 os.walk）或
    ``files``（workspace listing / 路径列表 / ``{"path","text"}`` 内存输入）。
    """
    wd = _resolve_workdir(workdir)
    brief_text = _brief_text(brief)
    entries = _normalize_files(files, wd) if files is not None else _collect_workspace_entries(wd)
    candidates, _items, _stats = _analyze(
        wd, entries, brief_text, max_files=max_files, max_bytes=max_bytes,
        max_items=0, max_candidates=max(1, int(limit or DEFAULT_MAX_CANDIDATES)),
    )
    return candidates


locate_source_files = find_source_files


def build_checklist(workdir: Any = None, *, files: Any = None, brief: Any = "",
                    artifacts: Any = None, limit: int = DEFAULT_MAX_ITEMS,
                    max_files: int = DEFAULT_MAX_FILES,
                    max_bytes: int = DEFAULT_MAX_BYTES) -> list[dict[str, Any]]:
    """构建 handler → sink → 条件分支 审计清单（纯函数；不读写 store）。"""
    wd = _resolve_workdir(workdir)
    brief_text = _brief_text(brief)
    entries = _normalize_files(files, wd) if files is not None else _collect_workspace_entries(wd)
    _candidates, items, _stats = _analyze(
        wd, entries, brief_text, max_files=max_files, max_bytes=max_bytes,
        max_items=max(1, int(limit or DEFAULT_MAX_ITEMS)),
    )
    return items


build_audit_checklist = build_checklist


# --------------------------------------------------------------------------- #
# settings 持久化（沿用 core 模块的 get_setting/set_setting 约定）
# --------------------------------------------------------------------------- #
def state_key(task_id: Any) -> str:
    """``task.source_first.<task_id>``；若集成方把键注册进 ``state_keys.TASK_KEYS`` 则走单一来源。"""
    tid = str(task_id or "")
    with contextlib.suppress(Exception):
        from qsight.core import state_keys as _sk

        return _sk.task_key("source_first", tid)
    return _STATE_KEY_TEMPLATE.format(task_id=tid)


def _empty_state() -> dict[str, Any]:
    return {
        "version": SOURCE_FIRST_VERSION,
        "built": False,
        "fingerprint": "",
        "task_id": "",
        "brief": "",
        "workdir": "",
        "detected": {"needed": False, "score": 0, "strong": False, "reasons": []},
        "candidates": [],
        "checklist": [],
        "observations": [],
        "proof_refs": [],
        "stats": {},
        "updated_at": "",
    }


async def load_state(store: Any, task_id: Any) -> dict[str, Any]:
    """读取 source-first 状态；无记录/异常时返回空状态（不抛异常）。"""
    state = _empty_state()
    if store is None or not str(task_id or ""):
        return state
    raw: Any = None
    with contextlib.suppress(Exception):
        raw = await store.get_setting(state_key(task_id), None)
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if not isinstance(raw, dict):
        return state
    state.update(raw)
    for k in ("candidates", "checklist", "observations", "proof_refs"):
        if not isinstance(state.get(k), list):
            state[k] = []
    if not isinstance(state.get("detected"), dict):
        state["detected"] = {"needed": False, "score": 0, "strong": False, "reasons": []}
    if not isinstance(state.get("stats"), dict):
        state["stats"] = {}
    return state


get_state = load_state


async def save_state(store: Any, task_id: Any, state: dict[str, Any]) -> None:
    if store is None or not str(task_id or ""):
        return
    await store.set_setting(state_key(task_id), state)


async def checklist(store: Any, task_id: Any) -> list[dict[str, Any]]:
    return list((await load_state(store, task_id)).get("checklist") or [])


async def _task_row(store: Any, task_id: Any) -> dict[str, Any]:
    if store is None or not str(task_id or ""):
        return {}
    row: Any = None
    with contextlib.suppress(Exception):
        if hasattr(store, "get_task"):
            row = await store.get_task(task_id)
    if row is None:
        with contextlib.suppress(Exception):
            row = await store._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
    if isinstance(row, str):
        with contextlib.suppress(Exception):
            row = json.loads(row)
    return row if isinstance(row, dict) else {}


# --------------------------------------------------------------------------- #
# prepare / planner_context
# --------------------------------------------------------------------------- #
def _fingerprint(brief_text: str, artifacts: Any, entries: list[dict[str, Any]]) -> str:
    h = hashlib.sha1()
    h.update(str(brief_text or "").encode("utf-8", "ignore"))
    h.update(b"\x00")
    for a in _artifact_entries(artifacts):
        h.update(str(a.get("path") or a.get("name") or "").encode("utf-8", "ignore"))
        h.update(b"|")
        h.update(_sha1(a.get("text") or "").encode("ascii"))
        h.update(b"|")
        h.update(str(a.get("type") or "").encode("utf-8", "ignore"))
        h.update(b"\x00")
    for e in sorted(entries, key=lambda x: str(x.get("path") or "")):
        h.update(str(e.get("path") or "").encode("utf-8", "ignore"))
        h.update(f"|{e.get('size', 0)}|{e.get('mtime', 0)}".encode("utf-8", "ignore"))
        if isinstance(e.get("text"), str):
            h.update(b"|")
            h.update(_sha1(e["text"]).encode("ascii"))
        h.update(b"\x00")
    return h.hexdigest()


def _ref_matches_item(ref: str, item: dict[str, Any]) -> bool:
    rf, rl, re_ = _split_ref(ref)
    if not rf or rl <= 0:
        return False
    for read in item.get("needed_reads") or []:
        f2, l2, e2 = _split_ref(read)
        if f2 != rf or l2 <= 0:
            continue
        hi = e2 if e2 >= l2 else l2
        if l2 <= rl <= hi:
            return True
    return False


def _match_item(state: dict[str, Any], item_id: Any = "", ref: Any = "") -> dict[str, Any] | None:
    items = state.get("checklist") or []
    iid = str(item_id or "")
    if iid:
        for it in items:
            if it.get("id") == iid:
                return it
    r = str(ref or "")
    if r:
        for it in items:
            if it.get("id") == r or _ref_matches_item(r, it):
                return it
    return None


def _attach_record(state: dict[str, Any], rec: dict[str, Any], kind: str) -> None:
    item = _match_item(state, rec.get("item_id") or "", rec.get("ref") or "")
    if not item:
        return
    key = "observations" if kind == "observation" else "proof_refs"
    bucket = item.setdefault(key, [])
    if isinstance(bucket, list) and rec not in bucket:
        bucket.append(rec)
    if kind == "proof_ref":
        item["status"] = "proven"
    elif item.get("status") != "proven":
        item["status"] = "observed"
    if not rec.get("item_id"):
        rec["item_id"] = item.get("id") or ""


def _reapply_records(state: dict[str, Any]) -> None:
    for item in state.get("checklist") or []:
        item["observations"] = []
        item["proof_refs"] = []
        item["status"] = "open"
    for rec in state.get("observations") or []:
        if isinstance(rec, dict):
            _attach_record(state, rec, "observation")
    for rec in state.get("proof_refs") or []:
        if isinstance(rec, dict):
            _attach_record(state, rec, "proof_ref")


async def prepare(store: Any = None, task_id: Any = "", workdir: Any = None, *,
                  workspace_root: Any = None, brief: Any = None, artifacts: Any = None,
                  files: Any = None, force: bool = False,
                  limit: int = DEFAULT_MAX_ITEMS) -> dict[str, Any]:
    """检测 + 定位 + 分析 + 落库；源码/文件未变时复用缓存（保留 observations/proof_refs）。"""
    tid = str(task_id or "")
    row = await _task_row(store, tid)
    if brief is not None:
        brief_text = _brief_text(brief)
        if artifacts is None and isinstance(brief, dict):
            artifacts = _row_artifacts(brief)
    else:
        brief_text = _task_brief_text(row)
    if artifacts is None:
        artifacts = _row_artifacts(row)
    wd = _resolve_workdir(workdir, workspace_root, tid, row)
    entries = _normalize_files(files, wd) if files is not None else _collect_workspace_entries(wd)
    fp = _fingerprint(brief_text, artifacts, entries)

    existing = await load_state(store, tid)
    if (not force and existing.get("built")
            and existing.get("version") == SOURCE_FIRST_VERSION
            and existing.get("fingerprint") == fp):
        return existing

    detected = detect_need(brief_text, artifacts, files=entries)
    candidates, items, stats = _analyze(wd, entries, brief_text, max_items=limit)
    state = {
        "version": SOURCE_FIRST_VERSION,
        "built": True,
        "fingerprint": fp,
        "task_id": tid,
        "brief": brief_text[:4000],
        "workdir": str(wd) if wd else "",
        "detected": detected,
        "candidates": candidates,
        "checklist": items,
        "observations": list(existing.get("observations") or [])[-200:],
        "proof_refs": list(existing.get("proof_refs") or [])[-200:],
        "stats": stats,
        "updated_at": _iso(),
    }
    _reapply_records(state)
    if store is not None and tid:
        with contextlib.suppress(Exception):
            await save_state(store, tid, state)
    return state


def _record_observation_sync(store: Any, task_id: Any, state: dict[str, Any],
                             *, item_id: str = "", file: Any = "", line: Any = 0,
                             end_line: Any = 0, ref: Any = "", note: Any = "",
                             kind: str = "observation", source: str = "") -> dict[str, Any]:
    """（内部）构造 observation 记录并合并进 state；返回记录。"""
    ref_s, f, ln, en = _coerce_location(ref=ref, file=file, line=line, end_line=end_line)
    note_s = str(note or "").strip()
    if not note_s:
        raise ValueError("源码观察需要 note（读到了什么）")
    item = _match_item(state, item_id, ref_s)
    iid = str(item["id"]) if item else str(item_id or "")
    for old in state.get("observations") or []:
        if (isinstance(old, dict) and old.get("ref") == ref_s
                and old.get("note") == note_s[:800]):
            if iid and not old.get("item_id"):
                old["item_id"] = iid
            _attach_record(state, old, "observation")
            return old
    rec = {
        "id": "obs-" + _sha1(f"{ref_s}|{note_s[:200]}|{iid}")[:8],
        "item_id": iid,
        "file": f,
        "line": ln,
        "end_line": en,
        "ref": ref_s,
        "note": note_s[:800],
        "kind": str(kind or "observation")[:40],
        "source": str(source or "")[:120],
        "ts": _iso(),
    }
    state.setdefault("observations", []).append(rec)
    state["observations"] = state["observations"][-200:]
    _attach_record(state, rec, "observation")
    return rec


async def record_observation(store: Any, task_id: Any, ref: Any = "", note: Any = "", *,
                             item_id: Any = "", file: Any = "", line: Any = 0,
                             end_line: Any = 0, kind: str = "observation",
                             source: str = "", as_fact: bool = False,
                             intent_id: Any = 0, writeback: bool = True) -> dict[str, Any]:
    """记录一条「读源码得到的事实」（必须带位置 ``ref="path:line"`` 或 ``file+line``）。

    重复 (ref, note) 幂等；若位置落在某清单条目的 handler/sink/条件分支/helper 范围内，
    自动挂到该条并把状态从 open → observed。``as_fact=True`` 时额外写一条任务事实。
    ``writeback=True``（默认）时把观察 best-effort 写回 exploit_builder 主线证据 /
    world_state 笔记 / hypothesis_engine（见 ``core/source_writeback.py``）；
    自动批量观察可传 ``writeback=False`` 后由调用方一次性写回。
    """
    if store is None or not str(task_id or ""):
        raise ValueError("record_observation 需要 store 与 task_id")
    state = await load_state(store, task_id)
    rec = _record_observation_sync(
        store, task_id, state, item_id=str(item_id or ""), file=file, line=line,
        end_line=end_line, ref=ref, note=note, kind=kind, source=source,
    )
    await save_state(store, task_id, state)
    if as_fact:
        with contextlib.suppress(Exception):
            await store.record_fact(
                task_id, 0, "源码观察：" + str(note)[:120],
                f"{rec.get('ref')}；{str(note)[:700]}",
            )
    if writeback:
        with contextlib.suppress(Exception):
            from qsight.core import source_writeback as _swb

            await _swb.write_observation(store, task_id, rec, intent_id=intent_id)
    return rec


async def record_proof_ref(store: Any, task_id: Any, ref: Any = "", note: Any = "", *,
                           file: Any = "", line: Any = 0, end_line: Any = 0,
                           item_id: Any = "", evidence: Any = "",
                           source: str = "", intent_id: Any = 0,
                           writeback: bool = True) -> dict[str, Any]:
    """记录一条源码 proof ref（``path:line`` 或 ``path:start-end``），并把对应清单条标 proven。

    例：``await record_proof_ref(store, tid, "src/diag.go:104", item_id="sf-...",
    note="exec.Command(...).Run() 输出被丢弃")``。
    ``writeback=True``（默认）时同样写回主线证据 / world_state / hypothesis_engine。
    """
    if store is None or not str(task_id or ""):
        raise ValueError("record_proof_ref 需要 store 与 task_id")
    ref_s, f, ln, en = _coerce_location(
        ref=ref, file=file, line=line, end_line=end_line,
    )
    note_s = str(note or evidence or "").strip()[:800]
    state = await load_state(store, task_id)
    item = _match_item(state, item_id, ref_s)
    iid = str(item["id"]) if item else str(item_id or "")
    for old in state.get("proof_refs") or []:
        if (isinstance(old, dict) and old.get("ref") == ref_s
                and old.get("note") == note_s and old.get("item_id", "") in (iid, "")):
            if iid and not old.get("item_id"):
                old["item_id"] = iid
            _attach_record(state, old, "proof_ref")
            await save_state(store, task_id, state)
            if writeback:
                with contextlib.suppress(Exception):
                    from qsight.core import source_writeback as _swb

                    await _swb.write_observation(store, task_id, old, intent_id=intent_id)
            return old
    rec = {
        "id": "prf-" + _sha1(f"{ref_s}|{note_s[:200]}|{iid}")[:8],
        "item_id": iid,
        "file": f,
        "line": ln,
        "end_line": en,
        "ref": ref_s,
        "note": note_s,
        "evidence": str(evidence or "")[:800],
        "source": str(source or "")[:120],
        "ts": _iso(),
    }
    state.setdefault("proof_refs", []).append(rec)
    state["proof_refs"] = state["proof_refs"][-200:]
    _attach_record(state, rec, "proof_ref")
    await save_state(store, task_id, state)
    if writeback:
        with contextlib.suppress(Exception):
            from qsight.core import source_writeback as _swb

            await _swb.write_observation(store, task_id, rec, intent_id=intent_id)
    return rec


add_proof_ref = record_proof_ref


# --------------------------------------------------------------------------- #
# Planner 上下文渲染
# --------------------------------------------------------------------------- #
_DETECT_LABELS = {
    "brief_audit": "题面要求源码审计",
    "brief_source": "题面提到源码",
    "brief_archive": "题面提到源码包/压缩包",
    "brief_code_name": "题面点名源码文件",
    "artifact_audit": "artifact 提到源码审计",
    "artifact_source": "artifact 提到源码",
    "artifact_code": "artifact 为源码文件",
    "artifact_archive": "artifact 为压缩包",
    "artifact_named": "artifact 命中题面点名文件",
    "workspace_code": "工作区源码文件",
    "workspace_archive": "工作区压缩包",
}
_DETECT_ORDER = list(_DETECT_LABELS)


def _detection_summary(detected: dict[str, Any]) -> str:
    groups: dict[str, list[str]] = {}
    for r in detected.get("reasons") or []:
        if not isinstance(r, dict):
            continue
        groups.setdefault(str(r.get("kind") or ""), []).append(str(r.get("detail") or ""))
    parts: list[str] = []
    for kind in _DETECT_ORDER:
        vals = [v for v in groups.get(kind, []) if v]
        if not vals:
            continue
        show = "、".join(f"`{v}`" for v in vals[:4])
        if len(vals) > 4:
            show += f" 等 {len(vals)} 项"
        parts.append(f"{_DETECT_LABELS[kind]}（{show}）")
    if not parts:
        return ""
    return "；".join(parts[:6])


def _short_text(text: Any, limit: int = 150) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _render_item(item: dict[str, Any], out: list[str]) -> None:
    status = str(item.get("status") or "open")
    out.append(f"  - **[{item.get('id')}]** {item.get('title')}（{status}）")
    handler = item.get("handler") or {}
    chain = item.get("chain") or []
    out.append(f"    - 读 handler：`{handler.get('ref')}`（`{handler.get('name')}` 全文）")
    for c in chain[1:]:
        out.append(f"    - 读中间函数：`{c.get('ref')}`（`{c.get('name')}`）")
    sink = item.get("sink") or {}
    if sink:
        out.append(f"    - 读 sink：`{sink.get('ref')}` `{_short_text(sink.get('code'), 140)}`")
        out.append("    - 条件分支（逐个读：放行/拒绝条件、校验 helper、可否绕过）：")
        conds = item.get("conditions") or []
        if not conds:
            out.append("      - （未识别到显式分支；仍需读 helper 与上游入口，确认隐式过滤）")
        for c in conds[:10]:
            line = f"      - `{c.get('ref')}` [{c.get('kind')}] `{_short_text(c.get('code'), 130)}`"
            if c.get("via"):
                line += f"（经 `{c.get('via')}`）"
            hs = c.get("helpers") or []
            if hs:
                line += "；helper " + "、".join(
                    f"`{h.get('name')}` `{h.get('ref')}`" for h in hs[:2]
                )
            out.append(line)
        if len(conds) > 10:
            out.append(f"      - …另有 {len(conds) - 10} 条分支（见 state.checklist）")
        oracle = item.get("oracle") or {}
        hints = oracle.get("hints") or []
        if hints:
            out.append("    - oracle（从源码导出，不要猜）：" + _short_text(hints[0], 210))
            for h in hints[1:2]:
                out.append("      - " + _short_text(h, 210))
        steps = item.get("steps") or []
        if steps:
            out.append("    - 检查步骤：" + _short_text(" ".join(
                f"{i + 1}) {s}" for i, s in enumerate(steps[:4])
            ), 330))
        obs_n = len(item.get("observations") or [])
        prf_n = len(item.get("proof_refs") or [])
        if obs_n or prf_n:
            out.append(f"    - 已记录：观测 {obs_n} 条 / proof ref {prf_n} 条")


def render_planner_block(state: dict[str, Any], *,
                         max_chars: int = DEFAULT_MAX_CHARS) -> str:
    """把 prepare()/load_state() 的状态渲染成 planner 的 Markdown 上下文块（无信号返回 ""）。"""
    st = state if isinstance(state, dict) else {}
    detected = st.get("detected") if isinstance(st.get("detected"), dict) else {}
    candidates = [c for c in (st.get("candidates") or []) if isinstance(c, dict)]
    items = [i for i in (st.get("checklist") or []) if isinstance(i, dict)]
    obs = [o for o in (st.get("observations") or []) if isinstance(o, dict)]
    proofs = [p for p in (st.get("proof_refs") or []) if isinstance(p, dict)]
    if not (detected.get("needed") or candidates or items):
        return ""

    out: list[str] = [
        "## Source-first 模式（源码优先；先读 handler→sink→条件分支，再构造 payload）",
    ]
    ds = _detection_summary(detected)
    if ds:
        out.append(f"- 检测依据：{ds}")
    out.append(
        "- 硬规则：**先读源码，定位 handler → sink → 条件分支，从源码导出可观测 oracle；"
        "读完 handler/sink/条件分支前不要发利用 payload，不要凭响应猜漏洞。**"
    )

    if candidates:
        out.append("- 源码候选（自动定位；`!` 表示压缩包内成员，先解压再读）：")
        shown = 14
        for c in candidates[:shown]:
            bits = [f"`{c.get('path')}`", str(c.get("kind") or "code")]
            flags: list[str] = []
            if c.get("sinks"):
                flags.append(f"sink×{c.get('sinks')}")
            if c.get("has_handler"):
                flags.append("handler")
            if c.get("member_count"):
                flags.append(f"包内源码×{c.get('member_count')}")
            if c.get("duplicates"):
                flags.append(f"重复 {len(c.get('duplicates') or [])} 份")
            if flags:
                bits.append("（" + "，".join(flags) + "）")
            out.append("  - " + " ".join(bits))
        if len(candidates) > shown:
            out.append(f"  - …另有 {len(candidates) - shown} 个候选（见 state.candidates）")
    else:
        out.append(
            "- 尚未在工作区定位到源码文件：先用 list_workspace / bash 找源码包并解压"
            "（如 `unzip -o source.zip -d source`），再按 handler→sink→条件分支读源码。"
        )

    if items:
        out.append("- 审计清单（handler → sink → 条件分支；逐条读源码并用观察/proof ref 记录）：")
        for it in items[:8]:
            _render_item(it, out)
        if len(items) > 8:
            out.append(f"- …另有 {len(items) - 8} 条清单（state.checklist）；先做能到达 sink 的主链。")
    elif candidates:
        out.append(
            "- 自动扫描尚未识别出完整 handler→sink 链：先完整读上述候选文件"
            "（从路由/入口函数开始），人工补出 handler→sink→条件分支，再发 payload。"
        )

    if obs or proofs:
        out.append("- 已记录的源码观测/proof refs（跨轮保留；直接引用，不要重新猜）：")
        for r in obs[-8:]:
            tail = f"（{r.get('item_id')}）" if r.get("item_id") else ""
            out.append(f"  - 观测 `{r.get('ref')}`{tail}：{_short_text(r.get('note'), 200)}")
        for r in proofs[-8:]:
            tail = f"（{r.get('item_id')}）" if r.get("item_id") else ""
            out.append(f"  - proof `{r.get('ref')}`{tail}：{_short_text(r.get('note') or r.get('evidence'), 200)}")

    out.append("- 行动纪律：")
    out.append("  1. 对清单每条：先读 handler 全文、sink 上下文、所有条件分支（含 helper 校验函数），再写/跑 payload。")
    out.append("  2. 源码里没出现的输入/参数不要凭空猜；从 handler 的取值方式反推可控输入。")
    out.append("  3. 从源码导出 oracle：哪个分支/返回路径产生可观测差异（响应/状态码/时间/退出码/回连/写文件）；"
               "同实例同会话 true/false 各 ≥3 次稳定后才批量提取。")
    out.append("  4. 读完/验证后记录：`record_observation(store, task_id, ref=\"path:line\", note=\"...\")` / "
               "`record_proof_ref(store, task_id, ref=\"path:start-end\", note=\"...\")`；未验证的猜测只算观察。")

    text = "\n".join(out)
    limit = max(600, int(max_chars or DEFAULT_MAX_CHARS))
    if len(text) > limit:
        cut = text.rfind("\n", 0, limit - 80)
        if cut < 0:
            cut = limit - 80
        text = text[:cut] + "\n…（Source-first 块过长已截断；完整清单见 state.checklist）"
    return text


async def code_audit_context(store: Any = None, task_id: Any = "", workdir: Any = None, *,
                             workspace_root: Any = None, brief: Any = None,
                             artifacts: Any = None, files: Any = None,
                             max_chars: int = 1400, max_flows: int = 6,
                             max_files: int = 24, force: bool = False) -> str:
    """（可选）深度数据流辅助块：函数索引 → 调用图 → 跨函数污点 → sink 候选。

    委托 ``qsight.core.code_audit_flow.planner_block``（Python/Go/Java/JS/PHP 轻量启发式）。
    纯静态候选：**不是漏洞结论**，必须回读条件/上下文并做运行时验证；输出自带
    ``heuristic/proof_claimed=False`` 说明。任何异常、无源码或未识别出 sink 时返回 ""
    （不阻断 planner）。``force=True`` 绕过内容哈希缓存重新分析。
    """
    try:
        from qsight.core import code_audit_flow as _caf
    except Exception:
        return ""
    try:
        tid = str(task_id or "")
        row: dict[str, Any] = {}
        if store is not None and tid and (workdir in (None, "") or brief is None):
            row = await _task_row(store, tid)
        brief_text = _brief_text(brief) if brief is not None else _task_brief_text(row)
        wd = _resolve_workdir(workdir, workspace_root, tid, row or None)
        if wd is None and files is None:
            return ""
        return _caf.planner_block(
            wd if wd is not None else None, files=files, brief=brief_text,
            max_chars=max(int(max_chars or 1400), 300), max_flows=max_flows,
            max_files=max(int(max_files or 24), 2), use_cache=not force,
        )
    except Exception:
        return ""


deep_audit_context = code_audit_context


async def planner_context(store: Any = None, task_id: Any = "", workdir: Any = None, *,
                          workspace_root: Any = None, brief: Any = None, artifacts: Any = None,
                          files: Any = None, force: bool = False,
                          max_chars: int = DEFAULT_MAX_CHARS,
                          deep_audit: bool = True,
                          deep_audit_max_chars: int = 1200) -> str:
    """Planner 主入口：检测/定位/建清单/落库 → 返回 Markdown 块。

    source-first 不适用时仍会尝试追加 ``domain_playbooks`` 的领域打法块（命中才注入，
    未命中返回 ""）；因此本函数可能只返回领域块。``brief`` 不传时自动从
    ``store.get_task(task_id)`` 的 title/goal/success_criteria 拼；
    ``workdir`` 不传时可给 ``workspace_root``（自动拼 ``workspace_root/task_id``）或任务行的
    ``workspace`` 字段。任何内部异常保守返回 ""（不阻断 planner）。

    ``deep_audit=True``（默认）时，若 source-first 有信号，会追加 ``code_audit_flow`` 的
    紧凑深度数据流块（跨函数 taint / 返回值 / auth·tenant·owner / 多行上下文）；它是
    **可选静态辅助，非结论**，并会为 source-first 主块预留预算（``deep_audit_max_chars``
    上限，且约为 ``max_chars`` 的 45%）。``deep_audit=False`` 可完全关闭。
    """
    block = ""
    state: dict[str, Any] = {}
    deep = ""
    _deep_cap = min(max(int(deep_audit_max_chars or 0), 0),
                    max(400, int(int(max_chars) * 0.45)))
    try:
        state = await prepare(
            store, task_id, workdir=workdir, workspace_root=workspace_root,
            brief=brief, artifacts=artifacts, files=files, force=force,
        )
        # 可选深度数据流块：仅 source-first 有信号时尝试；先算深块 → 给主块预留预算。
        if deep_audit:
            try:
                _needed = bool((state.get("detected") or {}).get("needed")
                               or state.get("candidates") or state.get("checklist"))
                _deep_budget = _deep_cap
                if _needed and _deep_budget > 0 and (state.get("workdir") or files is not None):
                    deep = await code_audit_context(
                        store, task_id, state.get("workdir") or workdir,
                        brief=brief if brief is not None else (state.get("brief") or ""),
                        artifacts=artifacts, files=files,
                        max_chars=_deep_budget, force=force,
                    )
            except Exception:
                deep = ""
        base_budget = int(max_chars)
        if deep:
            base_budget = max(600, int(max_chars) - _deep_cap)
        block = render_planner_block(state, max_chars=base_budget)
        if deep and block:
            block = f"{block}\n\n{deep}"
    except Exception:
        block = ""
    # 领域打法（通用高价值 checklist 的技能指针）：与 source-first 独立，命中才注入。
    try:
        from qsight.core import domain_playbooks as _dp

        _dtext = brief
        if not str(_dtext or "").strip():
            _dtext = await _dp.brief_text(store, task_id)
        _dblock = _dp.render(_dtext, limit=2, max_chars=800)
        if _dblock:
            block = f"{block}\n\n{_dblock}" if block else _dblock
    except Exception:
        pass
    return block
