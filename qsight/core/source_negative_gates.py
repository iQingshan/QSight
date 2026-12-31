"""Source-first 硬门禁 + Negative Evidence 自动记录（docs/337 P0）。

为什么需要
----------
docs/337 复盘：``source_first`` 与 ``negative_evidence`` 两个模块虽然写好了，但
worker 工具层没有任何接线 ——

* Source-first 只是 planner 上下文里的“强提示”，worker 不读源码照样可以一上来就
  ``probe_matrix`` / ``probe_many`` 批量打 payload；
* worker 的 404/401 / 对照无差异 / 变形无离群等**负结果**不会自动进负证据台账，
  planner 只能看到零散事实，于是换个写法继续重复探测。

本模块只做**通用接线**（不绑定题目/语言/文件名），核心逻辑仍由
``source_first.record_observation`` 与 ``negative_evidence.record_negative`` 承载：

1. ``pre_tool_gate``：题面带源码审计线索时，批量利用工具（probe_matrix / probe_many /
   http_scan / probe_variants / sqlmap_scan / waf_mutate / http_request(urls=...)）
   在**有至少 1 条 handler/sink/条件分支源码观察落盘**之前一律拦截；单条基线
   ``http_request``、``read_file`` / ``grep_file`` / ``source_audit`` 不受影响。
2. ``observe_tool_result``：
   * 读源码类工具（read_file / grep_file / source_audit）命中审计清单的
     handler/sink/条件分支时，自动调用 ``source_first.record_observation``
     落一条带 ``path:line`` 的观察（note 记录实际看到的行/片段）；
   * 工具结果里的 404 / 401 / 对照无差异 / 变形无离群 / http_scan 无信号等负结果，
     自动调用 ``negative_evidence.record_negative`` 落一条带 scope/dimensions 的
     负证据（closure 由台账派生：narrow / partial / closed）。
3. ``closed_intent_gate``：planner 派单前的硬规则 —— 候选意图落在已 [CLOSED] 的
   负证据方向（且没有请求新维度）时拒绝重派，并给出未覆盖假设/新的维度建议。

集成点（最小 hooks）：
- ``qsight/core/tools.py::_instrument``：工具执行前调用 ``pre_tool_gate``；
  工具返回后调用 ``observe_tool_result``。
- ``qsight/graphs/planner_context.py::_intent_gate_impl``：派单前调用
  ``closed_intent_gate``（planner context 里的负证据区块已由
  ``negative_evidence.planner_context`` 提供 closure 标签）。

状态存储完全复用两个既有模块（``task.source_first.<id>`` /
``task.negative_evidence.<id>``），不新增表、不改 task.py / runner.py。
"""

from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from qsight.core import negative_evidence as _nev
from qsight.core import source_first as _sf

__all__ = [
    "BATCH_PAYLOAD_TOOLS",
    "SOURCE_READ_TOOLS",
    "brief_has_source_clue",
    "closed_intent_gate",
    "observe_tool_result",
    "pre_tool_gate",
    "source_gate_ready",
    "valid_source_observations",
]

#: “批量利用 payload”类工具：在源码观察落盘前拦截。
BATCH_PAYLOAD_TOOLS: frozenset[str] = frozenset({
    "probe_matrix", "probe_many", "http_scan", "probe_variants",
    "sqlmap_scan", "waf_mutate", "identity_matrix",
})

#: 读源码类工具：命中审计清单位置时自动落 source observation。
SOURCE_READ_TOOLS: frozenset[str] = frozenset({"read_file", "grep_file", "source_audit"})

_MIN_SOURCE_OBSERVATIONS = 1
_CLUE_PREFIXES = ("brief_", "artifact_")
_VALID_SOURCE_KINDS = frozenset({"handler", "sink", "condition", "helper", "branch"})
_NEG_STATUSES = frozenset({401, 404})
_HIT_RE = re.compile(r"^(.+?):(\d+):\s?(.*)$")
_PATH_RE = re.compile(r"(?<![\w/])((?:/[A-Za-z0-9_\-.\$~%]+)+)")
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.I)
_PARAM_RE = re.compile(
    r"(?:[?&]([A-Za-z_][\w-]{0,40})=|\bparam(?:eter)?\s*[=:]\s*([A-Za-z_][\w-]{0,40})"
    r"|参数\s*[=:：]?\s*([A-Za-z_][\w-]{0,40}))", re.I)
_DIM_HINT_RE = re.compile(
    r"(换维度|换方法|换身份|换参数|换编码|换位置|新维度|新参数|新入口|新方法|新身份|"
    r"未测|未覆盖|另一种方法|不同身份|改方法|改身份)", re.I)
_IDENTITY_HINT_RE = re.compile(
    r"(credential_id|身份|会话|登录|token|cookie|管理员|admin|越权|未授权|匿名|session)", re.I)


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
async def _task_row(store: Any, task_id: str) -> dict[str, Any]:
    if store is None or not task_id:
        return {}
    row: Any = None
    with contextlib.suppress(Exception):
        if hasattr(store, "get_task"):
            row = await store.get_task(task_id)
    if row is None:
        with contextlib.suppress(Exception):
            row = await store._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
    return row if isinstance(row, dict) else {}


def _brief_has_clue(row: Any) -> bool:
    """题面/附件是否有 source-audit 线索（只看 brief/artifact，不因工作区源码误触发）。"""
    if not isinstance(row, dict) or not row:
        return False
    try:
        brief = _sf._task_brief_text(row)
        det = _sf.detect_need(brief, _sf._row_artifacts(row))
    except Exception:
        return False
    if not det.get("needed"):
        return False
    kinds = {str(r.get("kind") or "") for r in det.get("reasons") or [] if isinstance(r, dict)}
    return any(k.startswith(_CLUE_PREFIXES) for k in kinds)


async def brief_has_source_clue(store: Any, task_id: str) -> bool:
    return _brief_has_clue(await _task_row(store, task_id))


async def _brief_clue_cached(ctx: Any, store: Any, task_id: str) -> bool:
    extra = getattr(ctx, "extra", None)
    key = "_source_first_brief_clue"
    if isinstance(extra, dict) and key in extra:
        return bool(extra.get(key))
    val = await brief_has_source_clue(store, task_id)
    if isinstance(extra, dict):
        extra[key] = val
    return val


async def _ensure_state(store: Any, task_id: str, workdir: Any = "") -> dict[str, Any]:
    state = await _sf.load_state(store, task_id)
    if not state.get("built"):
        with contextlib.suppress(Exception):
            state = await _sf.prepare(store, task_id, workdir=workdir)
    return state


def _short(text: Any, limit: int = 120) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip().replace("`", "'")
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _ref_pos(ref: Any, *, kind: str, code: Any = "") -> dict[str, Any] | None:
    try:
        f, ln, en = _sf._split_ref(str(ref or ""))
    except Exception:
        return None
    if not f or ln <= 0:
        return None
    if en < ln:
        en = ln
    return {"kind": kind, "file": f, "line": ln, "end_line": en,
            "ref": str(ref), "code": str(code or "")}


def _iter_item_positions(item: Any) -> list[dict[str, Any]]:
    """把一个清单条目展开成 handler / chain / sink / condition / helper 位置。"""
    if not isinstance(item, dict):
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def add(pos: dict[str, Any] | None) -> None:
        if not pos:
            return
        key = (pos["file"], int(pos["line"]), pos["kind"])
        if key in seen:
            return
        seen.add(key)
        out.append(pos)

    h = item.get("handler") or {}
    if h.get("ref"):
        add(_ref_pos(h["ref"], kind="handler", code=h.get("name") or ""))
    for c in item.get("chain") or []:
        if isinstance(c, dict) and c.get("ref"):
            add(_ref_pos(c["ref"], kind="handler", code=c.get("name") or ""))
    s = item.get("sink") or {}
    if s.get("ref"):
        add(_ref_pos(s["ref"], kind="sink", code=s.get("code") or s.get("name") or ""))
    for c in item.get("conditions") or []:
        if isinstance(c, dict) and c.get("ref"):
            add(_ref_pos(c["ref"], kind="condition",
                         code=c.get("code") or c.get("via") or c.get("kind") or ""))
    for h2 in item.get("helpers") or []:
        if isinstance(h2, dict) and h2.get("ref"):
            add(_ref_pos(h2["ref"], kind="condition", code=h2.get("name") or "helper"))
    return out


def _all_positions(state: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    out: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for item in state.get("checklist") or []:
        for pos in _iter_item_positions(item):
            out.append((item, pos))
    return out


def _same_file(path: Any, target: Any) -> bool:
    a = str(path or "").strip().replace("\\", "/")
    b = str(target or "").strip().replace("\\", "/")
    if not a or not b:
        return False
    while a.startswith("./"):
        a = a[2:]
    while b.startswith("./"):
        b = b[2:]
    if a == b:
        return True
    return a.endswith("/" + b) or b.endswith("/" + a)


def _position_for_hit(file: Any, line: int, positions: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    hits = [pos for pos in positions
            if _same_file(file, pos["file"])
            and int(pos["line"]) <= line <= int(pos["end_line"])]
    if not hits:
        return None
    # 同一行同时落在 handler 函数范围与 sink/条件分支上时，取更精确的位置：
    # 行号命中的 sink > 条件分支 > handler 函数范围（越窄越具体）。
    rank = {"sink": 0, "condition": 1, "helper": 1, "handler": 2}
    hits.sort(key=lambda p: (rank.get(str(p.get("kind")), 3),
                             int(p.get("end_line") or p.get("line") or 0) - int(p.get("line") or 0)))
    return hits[0]


# --------------------------------------------------------------------------- #
# Source-first 硬门禁
# --------------------------------------------------------------------------- #
def valid_source_observations(state: dict[str, Any]) -> list[dict[str, Any]]:
    """已落盘、且确实是 handler/sink/条件分支的源码观察。"""
    items = {str(it.get("id") or "") for it in (state.get("checklist") or []) if isinstance(it, dict)}
    out: list[dict[str, Any]] = []
    for rec in state.get("observations") or []:
        if not isinstance(rec, dict):
            continue
        if not str(rec.get("ref") or "").strip() or not str(rec.get("note") or "").strip():
            continue
        kind = str(rec.get("kind") or "").strip().lower()
        iid = str(rec.get("item_id") or "").strip()
        if (iid and iid in items) or kind in _VALID_SOURCE_KINDS:
            out.append(rec)
    return out


def source_gate_ready(state: dict[str, Any]) -> bool:
    """是否已满足 source-first 硬门禁（>=1 条有效源码观察）。"""
    # No checklist means no concrete handler/sink position was located (for
    # example a generic Web assessment with only downloaded frontend JS).  A
    # hard gate here can never be satisfied: source_audit reports no candidate,
    # and there are no positions to auto-record.  Fail open when there is
    # nothing concrete to audit; keep the gate when checklist exists.
    if not (state.get("checklist") or []):
        return True
    if len(valid_source_observations(state)) >= _MIN_SOURCE_OBSERVATIONS:
        return True
    return False


def _gate_message(state: dict[str, Any], tool: str, args: dict[str, Any]) -> str:
    lines: list[str] = [
        "[Source-first 硬门禁] 本题题面含源码审计线索；在批量发送利用 payload 前，"
        "必须先读源码并落盘至少 1 条 handler/sink/条件分支观察"
        "（`source_first.record_observation`；当前有效观察 0 条）。",
        f"已拦下批量工具 `{tool}`。单条基线 `http_request`、`read_file`、`grep_file`、"
        "`source_audit` 仍可用。",
        "请按顺序：",
        "1) 先读源码：`read_file(path=\"...\")` / `grep_file(path=..., pattern=...)` / "
        "`source_audit()`；读到 handler/sink/条件分支时系统会自动写入源码观察；",
        "2) 上述工具命中的清单位置会自动调用 `source_first.record_observation` 落盘；"
        "若之前已读过源码，重新 read_file 命中下面的必读位置即可；",
        f"3) 观察落盘后再重试 `{tool}`。",
    ]
    checklist = [it for it in (state.get("checklist") or []) if isinstance(it, dict)]
    candidates = [c for c in (state.get("candidates") or []) if isinstance(c, dict)]
    if checklist:
        lines.append("必读位置（handler → sink → 条件分支）：")
        shown = 0
        for it in checklist:
            h = it.get("handler") or {}
            s = it.get("sink") or {}
            conds = [c for c in (it.get("conditions") or []) if isinstance(c, dict)]
            if not (h.get("ref") or s.get("ref")):
                continue
            lines.append(f"- 清单 [{it.get('id')}] {str(it.get('title') or '')[:90]}")
            if h.get("ref"):
                lines.append(f"  · handler `{h.get('ref')}`（{h.get('name') or '?'}）")
            if s.get("ref"):
                lines.append(f"  · sink `{s.get('ref')}` `{_short(s.get('code'), 100)}`")
            for c in conds[:2]:
                lines.append(f"  · condition `{c.get('ref')}` [{c.get('kind') or 'branch'}] "
                             f"`{_short(c.get('code'), 90)}`")
            shown += 1
            if shown >= 2:
                break
        if len(checklist) > shown:
            lines.append(f"- …另有 {len(checklist) - shown} 条清单（见 tasks.source_first 状态）")
    elif candidates:
        lines.append("源码候选（先读这些文件，定位 handler → sink → 条件分支）：")
        for c in candidates[:6]:
            lines.append(f"- `{c.get('path')}`（{c.get('kind') or 'code'}）")
    else:
        lines.append("尚未定位到源码文件：先用 `source_audit()` / `read_file` / `list_workspace` / "
                     "`bash` 找源码包并解压（如 `unzip -o source.zip -d source`），再读 handler→sink→条件分支。")
    if any("!" in str((it.get("sink") or {}).get("ref") or (it.get("handler") or {}).get("ref") or "")
           for it in checklist):
        lines.append("注意：源码在压缩包里（`*.zip!成员`）。先解压（如 `unzip -o source.zip -d source`），"
                     "再 `read_file` 读解压后的文件；解压后会自动重建清单并记录观察。")
    lines.append("这不是禁止探测：只拦批量利用 payload；读源码、单条基线请求、写回类工具照常执行。")
    return "\n".join(lines)


def is_batch_payload_tool(tool: str, args: dict[str, Any] | None = None) -> bool:
    args = args or {}
    if tool in BATCH_PAYLOAD_TOOLS:
        return True
    # http_request 只有在一次打一批（urls=[...]）时才算“批量 payload”。
    return tool == "http_request" and bool(args.get("urls"))


async def pre_tool_gate(ctx: Any, tool: str, args: dict[str, Any] | None = None,
                        *, role: str = "worker") -> str | None:
    """工具执行前：source-audit 任务未落源码观察 → 拦批量利用 payload。

    返回 None = 放行；返回字符串 = 把这段说明当工具结果返回（不执行工具）。
    任何内部异常都保守放行，避免把正常任务卡死。
    """
    try:
        if role not in ("worker", ""):
            return None
        args = dict(args or {})
        if not is_batch_payload_tool(tool, args):
            return None
        store = getattr(ctx, "store", None)
        task_id = str(getattr(ctx, "task_id", "") or "")
        if store is None or not task_id:
            return None
        if not await _brief_clue_cached(ctx, store, task_id):
            return None
        state = await _ensure_state(store, task_id, getattr(ctx, "workdir", None))
        if source_gate_ready(state):
            return None
        return _gate_message(state, tool, args)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# 自动源码观察（read_file / grep_file / source_audit 命中清单位置）
# --------------------------------------------------------------------------- #
def _read_span(ctx: Any, raw_path: str, args: dict[str, Any], result: str) -> tuple[int, int]:
    """read_file 实际可见的行范围（落盘提示之后的内容 worker 还没看到）。"""
    visible = str(result or "")
    if "[已落盘 #" in visible:
        visible = visible.split("[已落盘 #", 1)[0]
    with contextlib.suppress(Exception):
        offset = max(0, int(args.get("offset") or 0))
        limit = max(1, int(args.get("limit") or 20000))
        base = Path(str(getattr(ctx, "workdir", "") or "."))
        p = Path(raw_path)
        if not p.is_absolute():
            p = base / p
        text = p.read_text(encoding="utf-8", errors="replace")
        show = max(1, min(len(visible.rstrip("\n")), limit, max(1, len(text) - offset)))
        start_line = text.count("\n", 0, min(offset, len(text))) + 1
        end_line = text.count("\n", 0, min(len(text), offset + show)) + 1
        if end_line < start_line:
            end_line = start_line
        return start_line, end_line
    return 1, max(1, visible.count("\n") + 1)


async def _record_source_obs(ctx: Any, state: dict[str, Any], pos: dict[str, Any],
                             note: str, source: str) -> dict[str, Any] | None:
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    if store is None or not task_id:
        return None
    rec = await _sf.record_observation(
        store, task_id, ref=pos.get("ref") or pos.get("file"), note=note,
        kind=pos.get("kind") or "observation", source=source,
        intent_id=int(getattr(ctx, "intent_id", 0) or 0), writeback=False,
    )
    state.setdefault("observations", []).append(rec)
    return rec


async def _writeback_observations(ctx: Any, recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把一批自动源码观察写回主线证据 / world_state / hypothesis（失败静默）。"""
    if not recs:
        return []
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    if store is None or not task_id:
        return []
    with contextlib.suppress(Exception):
        from qsight.core import source_writeback as _swb

        await _swb.write_observations(
            store, task_id, recs, intent_id=int(getattr(ctx, "intent_id", 0) or 0))
    return recs


async def _observe_read_file(ctx: Any, args: dict[str, Any], result: str,
                             state: dict[str, Any]) -> list[dict[str, Any]]:
    raw_path = str(args.get("path") or "")
    if not raw_path:
        return []
    positions = _all_positions(state)
    matches = [p for _, p in positions if _same_file(raw_path, p["file"])]
    if not matches and not state.get("observations"):
        # 典型场景：清单是在未解压的 source.zip 上建的（archive_member 路径）；worker 解压后
        # 用 read_file 读新文件 → 刷新清单（源码变了 prepare 会重建并保留已有记录）。
        with contextlib.suppress(Exception):
            fresh = await _sf.prepare(ctx.store, ctx.task_id, workdir=getattr(ctx, "workdir", None))
            if fresh:
                state = fresh
                positions = _all_positions(state)
                matches = [p for _, p in positions if _same_file(raw_path, p["file"])]
    if not matches:
        return []
    start, end = _read_span(ctx, raw_path, args, result)
    picked = [p for p in matches if int(p["line"]) <= end and int(p["end_line"]) >= start]
    picked.sort(key=lambda p: (0 if p["kind"] == "sink" else 1, int(p["line"])))
    out: list[dict[str, Any]] = []
    for pos in picked[:8]:
        note = (f"read_file 读取 `{pos['file']}` 第 {start}-{end} 行，看到 {pos['kind']} "
                f"`{_short(pos['code'], 100)}`（{pos['ref']}）")
        with contextlib.suppress(Exception):
            rec = await _record_source_obs(ctx, state, pos, note, "auto:read_file")
            if rec:
                out.append(rec)
    await _writeback_observations(ctx, out)
    return out


async def _observe_hits(ctx: Any, tool: str, result: str,
                        state: dict[str, Any]) -> list[dict[str, Any]]:
    positions = [p for _, p in _all_positions(state)]
    if positions and not state.get("observations"):
        # 同上：解压后 grep/source_audit 命中新路径时先刷新一次清单。
        hit_lines: list[tuple[str, int, str]] = []
        for line in str(result or "").splitlines():
            m = _HIT_RE.match(line.strip())
            if m and not m.group(1).startswith(("http://", "https://")):
                hit_lines.append((m.group(1).strip(), int(m.group(2) or 0), m.group(3).strip()))
        if hit_lines and not any(_position_for_hit(f, ln, positions) for f, ln, _c in hit_lines):
            with contextlib.suppress(Exception):
                fresh = await _sf.prepare(ctx.store, ctx.task_id,
                                          workdir=getattr(ctx, "workdir", None))
                if fresh:
                    state = fresh
                    positions = [p for _, p in _all_positions(state)]
    if not positions:
        return []
    seen: set[tuple[str, int, str]] = set()
    out: list[dict[str, Any]] = []
    for line in str(result or "").splitlines():
        m = _HIT_RE.match(line.strip())
        if not m:
            continue
        f, ln, code = m.group(1).strip(), int(m.group(2) or 0), m.group(3).strip()
        if f.startswith(("http://", "https://")) or ln <= 0:
            continue
        pos = _position_for_hit(f, ln, positions)
        if not pos:
            continue
        key = (pos["file"], int(pos["line"]), pos["kind"])
        if key in seen:
            continue
        seen.add(key)
        note = (f"{tool} 命中 `{f}:{ln}`，看到 {pos['kind']}：`{_short(code, 140)}`"
                f"（清单位置 {pos['ref']}）")
        with contextlib.suppress(Exception):
            rec = await _record_source_obs(ctx, state, pos, note, f"auto:{tool}")
            if rec:
                out.append(rec)
        if len(out) >= 12:
            break
    await _writeback_observations(ctx, out)
    return out


# --------------------------------------------------------------------------- #
# 自动 Negative Evidence：把工具结果里的负结果转成带 scope 的负证据
# --------------------------------------------------------------------------- #
def _url_scope(url: Any) -> tuple[str, int, str, list[str]]:
    s = str(url or "").strip()
    if not s:
        return "", 0, "/", []
    with contextlib.suppress(Exception):
        u = urlsplit(s if "://" in s else "http://" + s)
        host = (u.hostname or "").lower()
        port = int(u.port or (443 if u.scheme == "https" else 80))
        path = u.path or "/"
        params = list(parse_qs(u.query, keep_blank_values=True).keys())
        return host, port, path, params
    return "", 0, "/", []


def _body_params(body: Any) -> list[str]:
    s = str(body or "").strip()
    if not s:
        return []
    with contextlib.suppress(Exception):
        obj = json.loads(s)
        if isinstance(obj, dict):
            return [str(k) for k in obj.keys()][:20]
    with contextlib.suppress(Exception):
        return list(parse_qs(s, keep_blank_values=True).keys())[:20]
    return []


def _identity_from_args(args: dict[str, Any]) -> tuple[str, bool]:
    cid = args.get("credential_id")
    if cid not in (None, "", 0, "0"):
        return f"credential:{cid}", True
    sid = args.get("session_id")
    if sid not in (None, "", 0, "0"):
        return f"session:{sid}", True
    headers = args.get("headers")
    if isinstance(headers, dict):
        for k in headers:
            if str(k).lower() in ("authorization", "cookie"):
                return "header-auth", True
    return "anonymous", False


def _scope_dimensions(*, method: str = "GET", query_params: Any = None,
                      body_params: Any = None, has_body: bool = False,
                      has_identity: bool = False, extra: Iterable[str] = ()) -> list[str]:
    dims: list[str] = ["baseline"]
    if query_params:
        dims.append("params")
    if has_body or body_params:
        dims.append("body")
    if str(method or "GET").upper() != "GET":
        dims.append("method")
    if has_identity:
        dims.append("identity")
    for x in extra:
        if x and x not in dims:
            dims.append(x)
    return dims


def _negative_kwargs(*, host: str, port: int, endpoints: list[str], params: Any = None,
                     methods: Any = None, identities: Any = None,
                     dimensions: list[str], attempts: int = 1, repetitions: int = 1,
                     confidence: float = 0.75, conclusion: str, source: str,
                     metadata: dict[str, Any] | None = None,
                     hypotheses: Any = None) -> dict[str, Any]:
    """组装 record_negative 参数：单维负结果保持 narrow，多维可聚合为 closed。"""
    dims = list(dict.fromkeys([str(d).lower() for d in (dimensions or ["baseline"])]))
    kw: dict[str, Any] = {
        "host": host, "port": int(port or 0), "endpoints": list(dict.fromkeys(endpoints or ["/"])),
        "params": list(params or []), "methods": list(methods or []),
        "identities": list(identities or []),
        "dimensions": dims,
        "attempts": max(1, int(attempts or 1)),
        "repetitions": max(1, int(repetitions or 1)),
        "confidence": float(confidence),
        "conclusion": str(conclusion or "")[:3800],
        "source": source,
        "metadata": metadata or {},
    }
    # 多维记录声明“本次只对已测维度负责”，这样重复同形状证据可聚合到 closed；
    # 单维记录不缩小 required（默认 9 维），保持 narrow，避免单次 404 被当成封闭。
    if len(dims) >= 2:
        kw["required_dimensions"] = dims
    if hypotheses:
        kw["hypotheses"] = hypotheses
    return kw


def _classify_http_request(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    if text.lstrip().startswith(("[台账", "[拒绝]", "[只读", "[越界", "[Source-first", "ERROR")):
        return None
    url = str(args.get("url") or "").strip()
    if not url:
        return None
    # compare_with 完全一致（主响应 200/404 都可）→ 负证据。
    compare_same = ("[对比]" in text and "完全一致" in text and "有差异" not in text)
    m = re.search(r"-> HTTP (\d{3})", text[:500])
    status = int(m.group(1)) if m else 0
    if status not in _NEG_STATUSES and not compare_same:
        return None
    if status == 401 and ("不能当作权限拒绝" in text or "自动重登未完成" in text) \
            and "重登后仍 401" not in text:
        return None  # token 可能过期（自动重登未完成）→ 不能当权限拒绝
    method = str(args.get("method") or "GET").upper()
    body = args.get("body") or args.get("json") or ""
    host, port, path, qparams = _url_scope(url)
    if not host or not port:
        return None
    bparams = _body_params(body)
    ident, has_id = _identity_from_args(args)
    dims = _scope_dimensions(method=method, query_params=qparams, body_params=bparams,
                             has_body=bool(str(body or "").strip()), has_identity=has_id)
    endpoints = [path]
    params = list(dict.fromkeys([*qparams, *bparams]))
    attempts, reps = 1, 1
    hypotheses: list[str] = []
    source = "auto:http_request"
    target_tool = "http_request"
    if compare_same:
        mb = re.search(r"\[对比\]\s+(\S+)\s+->", text)
        b_url = mb.group(1) if mb else str(args.get("compare_with") or "")
        _h2, _p2, path2, q2 = _url_scope(b_url)
        if path2 and path2 not in endpoints:
            endpoints.append(path2)
        params = list(dict.fromkeys([*params, *q2]))
        if q2 and "params" not in dims:
            dims.append("params")
        conclusion = (f"对照无差异：{method} {path} 与 {path2} 响应完全一致"
                      f"（compare_with；无差异）")
        confidence = 0.75
        attempts = 2
        target_tool = "http_request"
    elif status == 404:
        conclusion = (f"HTTP 404：{method} {path}"
                      + (f" params={','.join(params[:8])}" if params else "")
                      + "（路径/入口不存在或未匹配，属负结果；换入口/换方法再测）")
        confidence = 0.8
    else:  # 401
        conclusion = (f"HTTP 401：{method} {path}（身份 {ident} 未授权/权限不足；"
                      "同身份重复相同请求无意义，换身份或凭据再测）")
        confidence = 0.75
        if has_id:
            hypotheses.append("token 过期/重登后重试（先刷新凭据，排除过期）")
    dims = list(dict.fromkeys(dims))
    return _negative_kwargs(
        host=host, port=port,
        endpoints=endpoints, params=params,
        methods=[method], identities=[ident], dimensions=dims,
        attempts=attempts, repetitions=reps, confidence=confidence,
        conclusion=conclusion, source=source,
        metadata={"tool": target_tool, "auto": True, "status": status,
                  "intent_id": int(getattr_args_intent(args))},
        hypotheses=hypotheses,
    )


def getattr_args_intent(args: dict[str, Any]) -> int:
    with contextlib.suppress(Exception):
        return int(args.get("_intent_id") or 0)
    return 0


def _classify_probe_matrix(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    if "全部变体响应一致" not in text and "没有离群" not in text:
        return None
    if "离群行" in text or "离群变体" in text:
        return None
    url = str(args.get("url") or "").strip()
    if not url:
        return None
    host, port, path, qparams = _url_scope(url)
    if not host or not port:
        return None
    param = str(args.get("param") or "").strip()
    raw_values = args.get("values") or []
    values = [str(v) for v in raw_values] if isinstance(raw_values, (list, tuple)) else []
    raw_methods = args.get("methods") or []
    methods = [str(x).strip().upper() for x in (raw_methods if isinstance(raw_methods, (list, tuple))
                                                else [raw_methods]) if str(x).strip()]
    if not methods:
        methods = ["GET"]
    raw_ids = args.get("identities") or []
    id_list = list(raw_ids) if isinstance(raw_ids, (list, tuple)) else [raw_ids]
    num_id = [int(x) for x in id_list if str(x).isdigit()] or [0]
    identities = ["anonymous" if int(i) == 0 else f"credential:{int(i)}" for i in num_id]
    params = [param] if param else list(qparams)
    dims = ["baseline"]
    if param or qparams:
        dims.append("params")
    if len(methods) > 1 or any(m != "GET" for m in methods):
        dims.append("method")
    if len(set(identities)) > 1 or identities != ["anonymous"]:
        dims.append("identity")
    # 行数优先从表格解析，兜底用参数组合数。
    rows = len(re.findall(r"^\|\s*\d+\s*\|", text, re.M))
    attempts = rows or max(1, len(values or [""]) * len(methods) * len(identities))
    mbase = re.search(r"基线\s*([^）)\n]+)", text)
    base_sig = _short(mbase.group(1), 60) if mbase else ""
    conclusion = (f"probe_matrix 全部变体响应一致（{attempts} 个变体，基线 {base_sig or '相同'}）"
                  f"：{path}" + (f" param={param}" if param else "")
                  + f" methods={','.join(methods)} identities={','.join(identities)}"
                  + " → 该参数/方法/身份位无差异（负结果）")
    return _negative_kwargs(
        host=host, port=port, endpoints=[path], params=params, methods=methods,
        identities=identities, dimensions=dims, attempts=attempts, repetitions=1,
        confidence=0.75, conclusion=conclusion, source="auto:probe_matrix",
        metadata={"tool": "probe_matrix", "auto": True, "values": len(values or [""]),
                  "intent_id": int(getattr_args_intent(args))},
    )


def _classify_batch(args: dict[str, Any], text: str, *, tool: str) -> dict[str, Any] | None:
    if not text.lstrip().startswith("批量"):
        return None
    rows: list[tuple[str, int, int]] = []
    for line in text.splitlines():
        m = re.match(r"^\s*-\s+(\S+)\s+→\s+(\d{3})\s+·\s+(\d+)B", line)
        if m:
            rows.append((m.group(1), int(m.group(2)), int(m.group(3))))
    if not rows:
        return None
    statuses = {s for _, s, _ in rows}
    if not statuses or not statuses <= _NEG_STATUSES:
        return None
    method = str(args.get("method") or "GET").upper()
    endpoints: list[str] = []
    params: list[str] = []
    host, port = "", 0
    for u, _s, _l in rows:
        h, p, path, qs = _url_scope(u)
        host = host or h
        port = port or p
        if path and path not in endpoints:
            endpoints.append(path)
        for q in qs:
            if q not in params:
                params.append(q)
    if not host or not port or not endpoints:
        return None
    dims = ["baseline"] + (["params"] if params else []) + (["method"] if method != "GET" else [])
    conclusion = (f"{tool} 批量 {len(rows)} 个地址全部返回 "
                  + "/".join(str(s) for s in sorted(statuses))
                  + "（无存活/无权限；属负结果，不要原样重试）")
    return _negative_kwargs(
        host=host, port=port, endpoints=endpoints, params=params, methods=[method],
        identities=["anonymous"], dimensions=dims, attempts=len(rows), repetitions=1,
        confidence=0.7, conclusion=conclusion, source=f"auto:{tool}",
        metadata={"tool": tool, "auto": True, "statuses": sorted(statuses),
                  "intent_id": int(getattr_args_intent(args))},
    )


def _classify_probe_variants(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    if "没有离群变体" not in text and "没有差异" not in text:
        return None
    url = str(args.get("url") or "").strip()
    if not url:
        return None
    host, port, path, qparams = _url_scope(url)
    if not host or not port:
        return None
    method = str(args.get("method") or "GET").upper()
    param = str(args.get("param") or "").strip()
    payloads = args.get("payloads") or []
    locations = args.get("locations") or ["query"]
    encodings = args.get("encodings") or ["raw"]
    dims = ["baseline", "inject"]
    if param or qparams:
        dims.append("params")
    if method != "GET":
        dims.append("method")
    if isinstance(encodings, (list, tuple)) and any(str(e).lower() != "raw" for e in encodings):
        dims.append("encoding")
    if isinstance(locations, (list, tuple)) and any(str(x).lower() == "body" for x in locations):
        dims.append("body")
    dims = list(dict.fromkeys(dims))
    m = re.search(r"变体\s*(\d+)\s*个", text)
    attempts = int(m.group(1)) if m else max(1, len(payloads) if isinstance(payloads, (list, tuple)) else 1)
    bm = re.search(r"→\s*(\d{3})", text)
    base_status = bm.group(1) if bm else ""
    conclusion = (f"probe_variants 无离群变体（{attempts} 个变体，基线状态 {base_status or '?'}）："
                  f"{method} {path}" + (f" param={param}" if param else "")
                  + f" locations={','.join(str(x) for x in (locations or []))}"
                  + " → 该组载荷在这些位置无差异/无效果（负结果）")
    return _negative_kwargs(
        host=host, port=port, endpoints=[path], params=([param] if param else qparams),
        methods=[method], identities=["anonymous"], dimensions=dims,
        attempts=attempts, repetitions=1, confidence=0.7, conclusion=conclusion,
        source="auto:probe_variants",
        metadata={"tool": "probe_variants", "auto": True,
                  "intent_id": int(getattr_args_intent(args))},
    )


def _classify_http_scan(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    s = text.lstrip()
    if not s.startswith("{"):
        return None
    with contextlib.suppress(Exception):
        data = json.loads(s)
        if not isinstance(data, dict):
            return None
        if data.get("signals"):
            return None  # 有信号 = 正向线索，不记负证据
        probes = data.get("probes") or []
        if not probes:
            return None
        url = str(data.get("url") or args.get("url") or "").strip()
        host, port, path, qparams = _url_scope(url)
        if not host or not port:
            return None
        param = str(data.get("param") or args.get("param") or "").strip()
        method = str(args.get("method") or "GET").upper()
        kind = str(data.get("kind") or args.get("kind") or "auto")
        body = str(args.get("body") or "")
        dims = _scope_dimensions(method=method, query_params=(qparams if not param else []),
                                 has_body=bool(body), extra=["inject"])
        if param and "params" not in dims:
            dims.append("params")
        if not param and qparams and "params" not in dims:
            dims.append("params")
        if body and "body" not in dims:
            dims.append("body")
        base = data.get("baseline") if isinstance(data.get("baseline"), dict) else {}
        st = int(base.get("status") or 0)
        conclusion = (f"http_scan(kind={kind}) 对 {path}"
                      + (f" param={param}" if param else "")
                      + f" 扫 {len(probes)} 个 payload：signals 为空、与基线 "
                      + (f"HTTP {st}" if st else "无") + " 无差异（负结果）")
        hypotheses = [f"换注入类型/编码/参数位（kind={kind} 之外）"] if kind else []
        return _negative_kwargs(
            host=host, port=port, endpoints=[path],
            params=([param] if param else qparams), methods=[method],
            identities=["anonymous"], dimensions=dims, attempts=len(probes) + 1,
            repetitions=1, confidence=0.7, conclusion=conclusion,
            source="auto:http_scan",
            metadata={"tool": "http_scan", "auto": True, "kind": kind, "status": st,
                      "intent_id": int(getattr_args_intent(args))},
            hypotheses=hypotheses,
        )
    return None


def _classify_diff_responses(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    if not text.lstrip().startswith(("A ", "B ")):
        return None
    if any(x in text for x in ("状态不同", "首个差异行", "关键词出现次数变化")):
        return None
    same = ("（结构与取值一致）" in text or "文本相似度：1.000" in text)
    if not same:
        return None
    ua = str(args.get("url_a") or "").strip()
    ub = str(args.get("url_b") or "").strip()
    host, port, path, qparams = _url_scope(ua)
    if not host or not port or not path:
        return None
    _h2, _p2, path2, q2 = _url_scope(ub)
    endpoints = [path] + ([path2] if path2 and path2 != path else [])
    method = str(args.get("method") or "GET").upper()
    body = str(args.get("body") or "")
    params = list(dict.fromkeys([*qparams, *q2]))
    dims = _scope_dimensions(method=method, query_params=params, has_body=bool(body))
    conclusion = (f"diff_responses 两个响应完全一致（无差异）：{method} {path} ↔ {path2 or ub} "
                  f"（状态/长度/JSON 字段/文本相似度均一致）")
    return _negative_kwargs(
        host=host, port=port, endpoints=endpoints, params=params, methods=[method],
        identities=["anonymous"], dimensions=dims, attempts=2, repetitions=1,
        confidence=0.75, conclusion=conclusion, source="auto:diff_responses",
        metadata={"tool": "diff_responses", "auto": True,
                  "intent_id": int(getattr_args_intent(args))},
    )


def _classify_probe_format(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    """probe_format：query/form/json 三种形态响应完全一致（或全 404/401）→ 负结果。"""
    if not text.lstrip().startswith("请求格式探测"):
        return None
    rows = re.findall(r"^-\s+([A-Za-z]+):\s+(\d{3})\s+·\s+(\d+)B", text, re.M)
    if len(rows) < 2:
        return None
    sigs = {(int(s), int(n)) for _lbl, s, n in rows}
    if len(sigs) != 1:
        return None
    url = str(args.get("url") or "").strip()
    host, port, path, qparams = _url_scope(url)
    if not host or not port:
        return None
    status = int(rows[0][1])
    param = str(args.get("param") or "").strip()
    body = str(args.get("body") or "").strip()
    dims = ["baseline", "method", "body"]
    if param or qparams:
        dims.append("params")
    conclusion = (f"probe_format 三种请求形态（query/form/json）响应一致：{path} "
                  f"param={param or '—'} → HTTP {status}（无格式差异；负结果）")
    hypotheses = ["换参数位（header/path/cookie）或编码/Content-Type 变体",
                  "若为 400/415：换字段名/类型或嵌套结构"]
    return _negative_kwargs(
        host=host, port=port, endpoints=[path], params=([param] if param else qparams),
        methods=["GET", "POST"], identities=["anonymous"], dimensions=dims,
        attempts=len(rows), repetitions=1, confidence=0.7,
        conclusion=conclusion, source="auto:probe_format",
        metadata={"tool": "probe_format", "auto": True, "status": status,
                  "intent_id": int(getattr_args_intent(args))},
        hypotheses=hypotheses,
    )


def _classify_identity_matrix(args: dict[str, Any], text: str) -> dict[str, Any] | None:
    """identity_matrix：所有（端点×身份）对照 diff=False → 身份/越权方向无差异。"""
    s = text.lstrip()
    if not s.startswith("{"):
        return None
    with contextlib.suppress(Exception):
        data = json.loads(s)
        if not isinstance(data, dict):
            return None
        rows = data.get("rows") or []
        if not isinstance(rows, list) or not rows:
            return None
        if any(bool(r.get("diff")) for r in rows if isinstance(r, dict)):
            return None  # 有差异 = 正向线索，不记负证据
        base = str(args.get("base_url") or "").strip()
        host, port, _bp, _bq = _url_scope(base)
        endpoints: list[str] = []
        methods: list[str] = []
        attempts = 0
        for r in rows:
            if not isinstance(r, dict):
                continue
            ep = str(r.get("endpoint") or "").strip()
            _h, _p, path, _q = _url_scope(ep)
            if path and path not in endpoints:
                endpoints.append(path)
            m = str(r.get("method") or "GET").upper()
            if m not in methods:
                methods.append(m)
            attempts += len(r.get("identities") or [])
            if not host:
                host, port = _h, _p
        names = [str(x) for x in (data.get("identities") or []) if str(x).strip()]
        if not host or not port or not endpoints:
            return None
        dims = ["baseline", "identity"]
        if any(m != "GET" for m in methods):
            dims.append("method")
        conclusion = (f"identity_matrix 身份对照无差异：{','.join(endpoints[:4])} × "
                      f"身份 {','.join(names[:4]) or '—'} 状态/长度一致（无越权差异；负结果）")
        hypotheses = ["换对象 id/参数（同一身份不同对象）", "换请求方法或未测端点"]
        return _negative_kwargs(
            host=host, port=port, endpoints=endpoints, params=[],
            methods=methods or ["GET"], identities=names or ["anonymous"],
            dimensions=dims, attempts=max(1, attempts), repetitions=1, confidence=0.75,
            conclusion=conclusion, source="auto:identity_matrix",
            metadata={"tool": "identity_matrix", "auto": True,
                      "intent_id": int(getattr_args_intent(args))},
            hypotheses=hypotheses,
        )
    return None


def classify_negative_result(tool: str, args: dict[str, Any] | None,
                             result: Any) -> dict[str, Any] | None:
    """把一次工具结果解析成 record_negative 参数（纯函数；无负结果返回 None）。"""
    if result is None:
        return None
    text = result if isinstance(result, str) else str(result)
    if not text.strip():
        return None
    args = dict(args or {})
    args.setdefault("_intent_id", args.get("_intent_id") or 0)
    try:
        if tool == "http_request":
            if text.lstrip().startswith("批量"):
                return _classify_batch(args, text, tool="http_request")
            return _classify_http_request(args, text)
        if tool == "probe_matrix":
            return _classify_probe_matrix(args, text)
        if tool == "probe_many":
            return _classify_batch(args, text, tool="probe_many")
        if tool == "probe_variants":
            return _classify_probe_variants(args, text)
        if tool == "http_scan":
            return _classify_http_scan(args, text)
        if tool == "diff_responses":
            return _classify_diff_responses(args, text)
        if tool == "probe_format":
            return _classify_probe_format(args, text)
        if tool == "identity_matrix":
            return _classify_identity_matrix(args, text)
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------- #
# 工具结果总入口（tools._instrument 的 post hook）
# --------------------------------------------------------------------------- #
async def observe_tool_result(ctx: Any, tool: str, args: dict[str, Any] | None,
                              result: Any, *, role: str = "worker") -> list[dict[str, Any]]:
    """工具返回后的通用钩子：自动源码观察 + 自动负证据（任何异常不外溢）。"""
    out: list[dict[str, Any]] = []
    if ctx is None or result is None:
        return out
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    if store is None or not task_id:
        return out
    text = result if isinstance(result, str) else str(result)

    # 1) 读源码类工具 → 命中清单位置时自动落 source observation（须先满足题面线索，
    #    避免每个普通任务的 read_file 都去扫一遍源码清单）。
    if tool in SOURCE_READ_TOOLS:
        with contextlib.suppress(Exception):
            if await _brief_clue_cached(ctx, store, task_id):
                state = await _ensure_state(store, task_id, getattr(ctx, "workdir", None))
                if tool == "read_file":
                    out.extend(await _observe_read_file(ctx, dict(args or {}), text, state))
                else:
                    out.extend(await _observe_hits(ctx, tool, text, state))

    # 2) 负结果 → negative evidence。
    with contextlib.suppress(Exception):
        _a = dict(args or {})
        _a["_intent_id"] = int(getattr(ctx, "intent_id", 0) or 0)
        kw = classify_negative_result(tool, _a, text)
        if kw:
            kw.setdefault("metadata", {})
            if isinstance(kw["metadata"], dict):
                kw["metadata"]["intent_id"] = int(getattr(ctx, "intent_id", 0) or 0)
                kw["metadata"].setdefault("role", role)
            rec = await _nev.record_negative(store, task_id, **kw)
            out.append(rec)
    return out


# --------------------------------------------------------------------------- #
# Planner 派单闸门：已 [CLOSED] 的负证据方向不得原样重复
# --------------------------------------------------------------------------- #
def _candidate_from_intent(text: str, scope: Any) -> dict[str, Any] | None:
    raw = str(text or "")
    if not raw.strip():
        return None
    if _DIM_HINT_RE.search(raw):
        return None  # 明确在请求“换维度/换方法/换身份/补未覆盖”：放行
    endpoints: list[str] = []
    for m in _PATH_RE.finditer(raw):
        p = m.group(1).strip()
        if not p or p == "/":
            continue
        if p.lower().endswith((".js", ".css", ".png", ".ico", ".html", ".jpg", ".svg", ".gif",
                               ".woff", ".woff2", ".map")):
            continue
        if p not in endpoints:
            endpoints.append(p)
    if not endpoints:
        return None
    methods = sorted({m.group(1).upper() for m in _METHOD_RE.finditer(raw)})
    params: list[str] = []
    for m in _PARAM_RE.finditer(raw):
        p = next((g for g in m.groups() if g), "")
        if p and p not in params:
            params.append(p)
    # URL query 参数（http://host/path?x=1）
    with contextlib.suppress(Exception):
        for u in re.findall(r"https?://[^\s'\"<>)]+", raw):
            for k in parse_qs(urlsplit(u).query, keep_blank_values=True).keys():
                if k not in params:
                    params.append(k)

    host, port = "", 0
    with contextlib.suppress(Exception):
        u = re.search(r"https?://[^\s'\"<>)]+", raw)
        if u:
            host, port, _p, _q = _url_scope(u.group(0))
    if not host or not port:
        entries = scope if isinstance(scope, (list, tuple)) else [scope]
        for e in entries:
            h, p = _nev._parse_target(str(e or ""))
            if h:
                host, port = h, p
                break
    if not host or not port:
        return None
    identities = ["__intent_identity__"] if _IDENTITY_HINT_RE.search(raw) else []
    return {"host": host, "port": port, "endpoints": endpoints, "params": params,
            "methods": methods, "identities": identities, "dimensions": []}


async def closed_intent_gate(store: Any, task_id: str, text: str) -> tuple[bool, str]:
    """planner 派单前：候选是否落在 closed 负证据方向内。返回 (allowed, why)。"""
    try:
        if store is None or not str(task_id or ""):
            return True, ""
        scope: Any = []
        with contextlib.suppress(Exception):
            row = await store._fetchone("SELECT scope FROM tasks WHERE id=?", (task_id,))
            if row is not None:
                raw = row["scope"] if not isinstance(row, dict) else row.get("scope")
                scope = json.loads(raw or "[]") if isinstance(raw, str) else (raw or [])
        cand = _candidate_from_intent(str(text or ""), scope)
        if not cand:
            return True, ""
        res = await _nev.evaluate_candidate(store, task_id, cand)
        if not res.get("blocked"):
            return True, ""
        g = res.get("group") or {}
        unc = list(res.get("uncovered_hypotheses") or [])[:4]
        why = ("负证据台账显示这条方向已是 [CLOSED]："
               f"`{str(g.get('direction') or g.get('direction_key') or cand['endpoints'])[:100]}`"
               f"（端点 {','.join(cand['endpoints'][:3])}；已测维度 "
               f"{','.join(g.get('dimensions') or []) or '—'}）。\n"
               "同一方向、同一已测范围的重复请求不会再产生新信息，**不要原样重派**。\n"
               "要继续必须写明**新的未覆盖维度**（换方法/换身份/换参数/换编码/换入口之一），"
               "或直接换方向。")
        if unc:
            why += "\n未覆盖假设（可换这些点继续，不算重复）：" + "；".join(str(x) for x in unc)
        return False, why
    except Exception:
        return True, ""
