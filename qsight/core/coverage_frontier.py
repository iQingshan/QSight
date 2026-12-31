"""覆盖前沿（coverage frontier）：把覆盖台账收敛成 planner 能直接消费的优先队列。

docs/316 §5.1 / docs/322 §1.6 要求 planner 不再吃全量历史入口，而是看到：
  * untested frontier（未打入口）；
  * 已打入口仍缺的维度；
  * capability gap（workflow 门禁缺的证据 / 能力账本里 required 的能力）；
  * blocked 原因（已判死的意图、卡住的链/目标、待审批、closed 能力）。

本模块只做**只读投影**：复用 ``coverage.gaps()``（内部即 known_endpoints + matrix +
soft404），不写库、不改台账。所有条目都从 store 的动态数据派生，不写死任何题目、
产品、路径或漏洞类型；优先级只是通用的覆盖启发式。

对外 API::

    build_frontier(store, task_id, limit=20) -> list[dict]   # 有界优先列表
    render(frontier, *, limit=12, max_chars=1800) -> str      # 给 planner 的有界文本
    summarize(frontier) -> dict                               # 计数（可观测/日志）

条目字段（所有 kind 共有）::

    {"kind": "untested_endpoint" | "missing_dim" | "capability_gap" | "blocked",
     "priority": int,          # 0-100，越大越该先做
     "label": str, "reason": str, "action": str,
     "endpoint": str | None, "dim": str | None, "capability": str | None,
     "source": str, ...}       # blocked 还带 intent_id / chain_id / goal_id 等

选择规则：按 priority 降序取前 ``limit`` 条；当 ``limit >= 4`` 且 ``reserve=True`` 时，
若某一大类（untested_endpoint / capability_gap / missing_dim / blocked）存在却全被
高分项挤出，则用该类最高分项替换当前最低分的非唯一项，保证 planner 至少能看到
每一类一眼。返回结果仍按 priority 降序；``render`` 再把 blocked 单独成段，避免
“别重派”的理由被截掉。
"""

from __future__ import annotations

import contextlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from qsight.core import coverage

KINDS = ("untested_endpoint", "missing_dim", "capability_gap", "blocked")

#: 单个 frontier 的硬上限（防止调用方传入巨大 limit 把 planner 上下文撑爆）。
MAX_LIMIT = 100

_KIND_RANK = {"capability_gap": 0, "missing_dim": 1, "untested_endpoint": 2, "blocked": 3}

#: 维度缺口的通用基础分。顺序只表达“通用维度优先级”，不绑定任何题目/漏洞类型。
_DIM_WEIGHT = {
    "identity": 60, "params": 58, "business": 56, "inject": 54,
    "method": 52, "file": 50, "body": 48, "encoding": 46,
}

#: 维度缺口的通用下一步（与 coverage.DIM_LABEL 对齐；全部是通用 HTTP 对照动作）。
_DIM_ACTION = {
    "params": "给该入口加一个普通参数重放（如 id=1），与基线响应做对照。",
    "body": "带请求体重放（form/JSON 均可），与无 body 基线做对照。",
    "identity": "换一个身份（匿名/另一账号/另一角色）重放同一请求，与基线做对照。",
    "method": "换一个 HTTP 方法（GET/POST/PUT…）重放同一请求，与基线做对照。",
    "encoding": "对参数/路径做一个编码变体重放（如 %2e、%2f、%27），与明文做对照。",
    "inject": "对一个参数做输入扰动（引号/布尔/模板/命令分隔符等），观察响应差异。",
    "file": "围绕文件类参数/上传下载入口重放，与基线做对照。",
    "business": "按业务流程执行一次动作序列（前置→动作→结果），不要只发只读请求。",
}

#: workflow 门禁里非维度类 capability 的标签/下一步（key 是 coverage.SEM_TOOLS 的族名）。
_GAP_LABEL = {
    "source": "源码证据", "contract": "合约/链上证据", "agent": "Agent 目标证据",
    "android": "Android 信任面证据", "verify": "独立验证",
}
_GAP_ACTION = {
    "identity": "换一个身份（匿名/另一账号/另一角色）对同一请求做一次对照并留下证据。",
    "params": "对已选入口做一次带参数的对照请求（普通取值/边界取值），把参数面补上。",
    "business": "走一次真实业务流程（前置→动作→结果）并留下可复核的证据。",
    "inject": "对已选输入点做一次有对照的注入验证（换机理，不是换措辞）。",
    "source": "用源码定位一条数据流（文件:行 + 输入源 + sink）并做运行时核对。",
    "contract": "对合约/链上调用做一次可复核的状态或返回值取证。",
    "agent": "让目标 Agent 实际消费一次可控输入，并记录请求/行为变化。",
    "android": "对 APK/设备信任面做一次取证（静态 + 运行时证据）。",
    "verify": "用独立验证器复核当前最强结论；不要重复原证据。",
}


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _val(row: Any, key: str, default: Any = "") -> Any:
    """兼容 sqlite3.Row / dict / 测试假 store 的取列。"""
    try:
        v = row[key]
    except Exception:
        return default
    return default if v is None else v


def _payload_of(row: Any) -> dict[str, Any]:
    raw = _val(row, "payload", {})
    if isinstance(raw, dict):
        return dict(raw)
    try:
        got = json.loads(str(raw or "{}"))
        return got if isinstance(got, dict) else {}
    except Exception:
        return {}


async def _rows(store: Any, sql: str, args: tuple[Any, ...]) -> list[Any]:
    try:
        rows = await store._fetchall(sql, args)
    except Exception:
        return []
    return list(rows or [])


async def _coverage_view(store: Any, task_id: str) -> dict[str, Any]:
    """覆盖台账视图：优先 ``coverage.gaps()``；它整体失败时退回 known/matrix 最小投影。"""
    with contextlib.suppress(Exception):
        g = await coverage.gaps(store, task_id)
        if isinstance(g, dict) and g:
            return g
    out: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        known = await coverage.known_endpoints(store, task_id)
        mat = await coverage.matrix(store, task_id)
        dims = {d: sum(1 for m in mat.values() if isinstance(m, Mapping) and m.get(d))
                for d in coverage.DIMS}
        out = {
            "known": known, "matrix": mat, "tested": set(mat),
            "untested": [p for p in known if p not in mat],
            "dims": dims, "missing": [], "workflow": "",
        }
    return out


def _clip(text: Any, n: int) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: max(0, n - 1)] + "…"


def _is_frontier_path(p: str) -> bool:
    """是否值得作为本地入口进 frontier。

    协议相对 URL（``//host/path``，常从 JS/HTML 的外链/embed 里抠出来）不是本地入口；
    known_endpoints 会保留它们，但 frontier 不该把“未测基线”派到外站去。
    """
    if not p or not p.startswith("/"):
        return False
    if p.startswith("//") or "://" in p:
        return False
    return True


def _coerce_items(frontier: Any) -> list[dict[str, Any]]:
    """接受 list[dict] 或 {"items": [...]}；忽略非 mapping 项。"""
    if frontier is None:
        return []
    if isinstance(frontier, Mapping):
        raw = frontier.get("items")
        if raw is None:
            raw = frontier.get("frontier")
        frontier = raw or []
    if isinstance(frontier, (str, bytes)):
        return []
    try:
        iterator: Iterable[Any] = frontier
        return [dict(x) for x in iterator if isinstance(x, Mapping)]
    except TypeError:
        return []


def _priority(item: Mapping[str, Any]) -> int:
    try:
        return int(item.get("priority") or 0)
    except (TypeError, ValueError):
        return 0


# --------------------------------------------------------------------------- #
# 候选构造：覆盖台账（coverage.gaps 的只读投影）
# --------------------------------------------------------------------------- #
def _untested_items(g: Mapping[str, Any]) -> list[dict[str, Any]]:
    """known 但 matrix 里没有请求记录的入口 → 先补基线。"""
    mat = g.get("matrix") or {}
    untested = list(dict.fromkeys(
        str(p) for p in (g.get("untested") or []) if str(p or "").strip()))
    # 防止 gaps 版本差异：known 里不在 matrix 的也算未测（与 gaps.untested 语义一致）。
    for raw in g.get("known") or []:
        p = str(raw or "")
        if p and p not in mat and p not in untested:
            untested.append(p)
    out: list[dict[str, Any]] = []
    for p in untested:
        if p in mat:
            continue
        if not _is_frontier_path(p):
            continue
        segs = [s for s in p.split("/") if s]
        prio = 80
        if len(segs) >= 2:
            prio += 2
        if len(segs) >= 3:
            prio += 1
        if "{" in p or ":" in p:          # 带路径参数的模板路由，优先确认可达
            prio += 1
        out.append({
            "kind": "untested_endpoint", "priority": prio, "label": p,
            "endpoint": p, "dim": None, "capability": None,
            "source": "known_endpoints",
            "reason": "已知入口，但 exchanges 里还没有任何请求记录（未测基线）",
            "action": "先补一条基线请求确认可达/鉴权要求，再按维度展开。",
        })
    return out


def _missing_dim_items(g: Mapping[str, Any]) -> list[dict[str, Any]]:
    """已测的**已知入口**上仍为 False 的维度 → 每条给出一个通用对照动作。

    只对 known 入口展开（404 猜测路径不进 frontier）；workflow 门禁缺的维度会被
    提到 untested 入口之前，其余维度排在未测入口之后。
    """
    mat = g.get("matrix") or {}
    known = {str(p) for p in (g.get("known") or []) if str(p or "")}
    dims = g.get("dims") or {}
    required_missing = {str(x) for x in (g.get("missing") or [])}
    wf = str(g.get("workflow") or "?")
    out: list[dict[str, Any]] = []
    for p in sorted(known):
        if not _is_frontier_path(p):
            continue
        m = mat.get(p)
        if not isinstance(m, Mapping):
            continue
        missing_here = [d for d in coverage.DIMS if d != "baseline" and not m.get(d)]
        if not missing_here:
            continue
        n_missing = sum(1 for d in coverage.DIMS if not m.get(d))
        boost = 3 + min(4, n_missing // 2)
        for d in missing_here:
            label = coverage.DIM_LABEL.get(d, d)
            global_zero = int(dims.get(d) or 0) == 0
            prio = _DIM_WEIGHT.get(d, 50) + (6 if global_zero else 0) + boost
            required = d in required_missing
            if required:
                prio = min(91, prio + 24)
            else:
                prio = min(78, prio)
            reason = f"入口 `{p}` 已有请求，但 {d}（{label}）维度未覆盖"
            if global_zero:
                reason += "；全局该维度仍为 0"
            if required:
                reason += f"；workflow={wf} 的门禁要求该维度"
            out.append({
                "kind": "missing_dim", "priority": int(prio), "label": label,
                "endpoint": p, "dim": d, "capability": None, "source": "matrix",
                "reason": reason[:300],
                "action": _DIM_ACTION.get(d, f"在 `{p}` 上补一次 {label} 维度的对照请求。"),
                "required": required,
            })
    return out


def _workflow_gap_items(g: Mapping[str, Any]) -> list[dict[str, Any]]:
    """workflow 覆盖门禁 missing 的项 → capability gap（语义工具族/维度均为 0）。"""
    wf = str(g.get("workflow") or "?")
    out: list[dict[str, Any]] = []
    for idx, raw in enumerate(g.get("missing") or []):
        need = str(raw or "").strip()
        if not need:
            continue
        is_dim = need in coverage.DIMS
        label = coverage.DIM_LABEL.get(need) or _GAP_LABEL.get(need) or need
        out.append({
            "kind": "capability_gap", "priority": 95 - min(idx, 4),
            "label": label, "capability": need,
            "endpoint": None, "dim": need if is_dim else None,
            "source": "workflow_required", "workflow": wf,
            "reason": (f"workflow={wf} 的覆盖门禁未过：缺 {need} 的客观证据"
                       "（该维度与对应语义工具族均为 0）"),
            "action": _GAP_ACTION.get(need, "用对应能力族补一条客观证据；拿到后再收口。"),
        })
    return out


# --------------------------------------------------------------------------- #
# 候选构造：能力账本（required / closed）
# --------------------------------------------------------------------------- #
async def _ledger_candidates(store: Any, task_id: str) -> list[dict[str, Any]]:
    """能力账本：required → capability_gap；closed → blocked（不得再消费）。"""
    rows = await _rows(
        store,
        "SELECT id, summary, detail, payload FROM exploration_nodes"
        " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT ?",
        (task_id, 300),
    )
    gaps: list[dict[str, Any]] = []
    closed: list[dict[str, Any]] = []
    for r in rows:
        p = _payload_of(r)
        if str(p.get("subtype") or "") != "capability":
            continue
        status = str(p.get("status") or "held").strip().lower()
        holder = str(p.get("holder") or "agent").strip()
        verb = str(p.get("verb") or "").strip()
        obj = str(p.get("object") or "").strip()
        cap_text = " ".join(x for x in (holder, verb, obj) if x).strip()
        if not cap_text:
            cap_text = str(_val(r, "summary", "")).strip()
        cap_label = " ".join(x for x in (verb, obj) if x).strip() or cap_text
        evidence = str(p.get("evidence") or _val(r, "detail", "") or "").strip()
        precondition = str(p.get("precondition") or "").strip()
        cid = int(_val(r, "id", 0) or 0)
        if status == "required" and len(gaps) < 8:
            reason = "能力账本 required：" + (evidence or "尚未取得该能力")
            if precondition:
                reason += f"（前置：{precondition}）"
            gaps.append({
                "kind": "capability_gap", "priority": 91 - min(len(gaps), 4),
                "label": cap_label or f"capability#{cid}",
                "capability": cap_text or f"capability#{cid}",
                "endpoint": None, "dim": None, "source": "capability_ledger",
                "capability_id": cid, "holder": holder, "verb": verb, "object": obj,
                "precondition": precondition,
                "reason": reason[:300],
                "action": "补齐前置条件并取得该能力；取得后以 held + 真实 provenance 记账。",
            })
        elif status == "closed" and len(closed) < 4:
            closed.append({
                "kind": "blocked", "priority": 30, "source": "capability_closed",
                "label": cap_label or f"capability#{cid}",
                "capability": cap_text or f"capability#{cid}",
                "endpoint": None, "dim": None, "capability_id": cid,
                "reason": "能力已证明不可达（closed），不得再消费：" + (evidence or "无更多说明"),
                "action": "换能力或换路径；不要再把 closed 能力当前提。",
            })
    return gaps + closed


# --------------------------------------------------------------------------- #
# 候选构造：blocked 原因
# --------------------------------------------------------------------------- #
def _intent_block_reason(p: Mapping[str, Any], detail: str) -> tuple[str, str, str, str]:
    se = p.get("self_eval") if isinstance(p.get("self_eval"), Mapping) else {}
    reason = str(
        p.get("blocked_reason") or p.get("blocked_by") or se.get("blocked_by")
        or p.get("release_reason") or detail or "意图被判定 blocked"
    ).strip()
    next_hint = str(p.get("next_hint") or se.get("next_hint") or "").strip()
    failure_kind = str(p.get("failure_kind") or se.get("failure_kind") or "").strip()
    blocked_kind = str(p.get("blocked_kind") or "blocked").strip()
    return reason, next_hint, failure_kind, blocked_kind


async def _blocked_intent_items(store: Any, task_id: str) -> list[dict[str, Any]]:
    rows = await _rows(
        store,
        "SELECT id, summary, detail, payload FROM exploration_nodes"
        " WHERE task_id=? AND kind='intent' AND state='blocked' ORDER BY id DESC LIMIT ?",
        (task_id, 60),
    )
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for r in rows:
        if len(out) >= 8:
            break
        p = _payload_of(r)
        summary = str(_val(r, "summary", "")).strip()
        reason, next_hint, failure_kind, blocked_kind = _intent_block_reason(
            p, str(_val(r, "detail", "") or "").strip())
        # 同一类卡点（如不同措辞的“缺有效凭据”）只留最新一条，避免 8 条配额被重复
        # 理由塞满；更早的卡点仍留在 blocked_ledger / 事实里可查。
        sig = (blocked_kind.lower(), reason[:100].lower())
        if sig in seen:
            continue
        seen.add(sig)
        iid = int(_val(r, "id", 0) or 0)
        item: dict[str, Any] = {
            "kind": "blocked", "priority": 46 - min(len(out), 5),
            "label": summary[:100] or f"intent#{iid}",
            "endpoint": None, "dim": None, "capability": None,
            "source": "intent", "intent_id": iid, "blocked_kind": blocked_kind,
            "reason": reason[:280],
            "action": "按卡点调整（补前提/换机理/换入口）；不要原样重派同一动作。",
        }
        if next_hint:
            item["next_hint"] = next_hint[:280]
        if failure_kind:
            item["failure_kind"] = failure_kind
        out.append(item)
    return out


async def _blocked_chain_items(store: Any, task_id: str) -> list[dict[str, Any]]:
    rows = await _rows(
        store,
        "SELECT id, summary, detail, payload FROM exploration_nodes"
        " WHERE task_id=? AND kind='chain' AND state='blocked' ORDER BY id DESC LIMIT ?",
        (task_id, 8),
    )
    out: list[dict[str, Any]] = []
    for r in rows[:4]:
        p = _payload_of(r)
        cid = int(_val(r, "id", 0) or 0)
        reason = str(p.get("blocked_on") or _val(r, "detail", "") or "链已 blocked").strip()
        out.append({
            "kind": "blocked", "priority": 52 - min(len(out), 2),
            "label": str(_val(r, "summary", "") or f"chain#{cid}")[:100],
            "endpoint": None, "dim": None, "capability": None,
            "source": "chain", "chain_id": cid, "blocked_on": reason[:200],
            "reason": reason[:280],
            "action": "先解决 blocked_on 的前置条件，或换一条链；不要重复同一步。",
        })
    return out


async def _blocked_goal_items(store: Any, task_id: str) -> list[dict[str, Any]]:
    """持久 Goal 里 state=blocked 的项（goal_engine 失败累计 2 次后的卡点）。"""
    try:
        from qsight.core import goal_engine

        gs = await goal_engine.goals(store, task_id)
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for g in gs or []:
        if str(g.get("state") or "") != "blocked":
            continue
        if len(out) >= 4:
            break
        gid = str(g.get("id") or "")
        title = str(g.get("title") or gid or "goal")
        note = str(g.get("note") or g.get("blocked_by") or "").strip()
        # reconcile_goals 在任务终态时把 open Goal 标 blocked（note="task ...（自动收口）"）；
        # 那是任务收口，不是能力卡点，任务恢复时会自动 reactivate，别当 frontier 的 blocked。
        if note.startswith("task ") and "自动收口" in note:
            continue
        item: dict[str, Any] = {
            "kind": "blocked", "priority": 50 - min(len(out), 2),
            "label": title[:100],
            "endpoint": None, "dim": None, "capability": None,
            "source": "goal", "goal_id": gid,
            "reason": (note or "Goal 已 blocked（连续失败，先换前提/策略）")[:280],
            "action": "换前置条件或换策略后重开；不要原样重试同一 Goal 步骤。",
        }
        nxt = str(g.get("next_hint") or "").strip()
        if nxt:
            item["next_hint"] = nxt[:280]
        out.append(item)
    return out


async def _pending_approval_items(store: Any, task_id: str) -> list[dict[str, Any]]:
    rows = await _rows(
        store,
        "SELECT id, tool, command, reason FROM approvals"
        " WHERE task_id=? AND status='pending' ORDER BY id DESC LIMIT ?",
        (task_id, 5),
    )
    out: list[dict[str, Any]] = []
    for r in rows[:4]:
        aid = int(_val(r, "id", 0) or 0)
        tool = str(_val(r, "tool", "") or "").strip()
        cmd = str(_val(r, "command", "") or "").strip()
        why = str(_val(r, "reason", "") or "").strip()
        out.append({
            "kind": "blocked", "priority": 54 - min(len(out), 2),
            "label": f"待审批：{tool or 'tool'}".strip(),
            "endpoint": None, "dim": None, "capability": None,
            "source": "approval", "approval_id": aid, "tool": tool,
            "reason": (why or cmd or "等待审批")[:280],
            "action": "先处理审批（等待用户决定/调整命令）；获批前不要重复派同一动作。",
        })
    return out


# --------------------------------------------------------------------------- #
# 对外：build / summarize / render
# --------------------------------------------------------------------------- #
async def build_frontier(store: Any, task_id: str, limit: int = 20, *,
                         reserve: bool = True) -> list[dict[str, Any]]:
    """返回有界的、按优先级降序的覆盖前沿（只含未完成项）。

    limit 会被夹在 [0, MAX_LIMIT]；limit<=0 返回 []。候选来源：
      * coverage.gaps() → untested_endpoint / missing_dim / workflow capability gap；
      * 能力账本 required/closed；
      * blocked 意图 / 阻塞链 / blocked Goal / 待审批；
      * 能力账本 closed。
    某个数据源查询失败时静默跳过（其余来源仍可用）。
    """
    try:
        n = int(limit)
    except (TypeError, ValueError):
        n = 20
    n = max(0, min(n, MAX_LIMIT))
    if n == 0:
        return []

    g = await _coverage_view(store, task_id)
    candidates: list[dict[str, Any]] = []
    if g:
        candidates.extend(_untested_items(g))
        candidates.extend(_missing_dim_items(g))
        candidates.extend(_workflow_gap_items(g))

    for fn in (_ledger_candidates, _blocked_intent_items, _blocked_chain_items,
               _blocked_goal_items, _pending_approval_items):
        with contextlib.suppress(Exception):
            candidates.extend(await fn(store, task_id))

    if not candidates:
        return []

    def _sort_key(pair: tuple[int, dict[str, Any]]) -> tuple[int, int, int]:
        idx, c = pair
        return (-_priority(c), _KIND_RANK.get(str(c.get("kind") or ""), 9), idx)

    ordered = [c for _, c in sorted(enumerate(candidates), key=_sort_key)]
    if len(ordered) <= n:
        return [dict(c) for c in ordered]

    chosen = ordered[:n]
    if reserve and n >= 4:
        have = {str(c.get("kind") or "") for c in chosen}
        for kind in ("capability_gap", "missing_dim", "untested_endpoint", "blocked"):
            if kind in have:
                continue
            cand = next((c for c in ordered if str(c.get("kind") or "") == kind), None)
            if cand is None:
                continue
            counts = Counter(str(c.get("kind") or "") for c in chosen)
            victim = next(
                (i for i in range(len(chosen) - 1, -1, -1)
                 if counts[str(chosen[i].get("kind") or "")] > 1),
                None,
            )
            if victim is None:
                continue
            chosen[victim] = cand
            have.add(kind)
    chosen.sort(key=lambda c: (-_priority(c), _KIND_RANK.get(str(c.get("kind") or ""), 9)))
    return [dict(c) for c in chosen[:n]]


def summarize(frontier: Any) -> dict[str, Any]:
    """前沿计数（给日志/可观测）：总数、按 kind/source 分布、可行动 vs 阻塞。"""
    items = _coerce_items(frontier)
    by_kind: dict[str, int] = {k: 0 for k in KINDS}
    by_source: dict[str, int] = {}
    for it in items:
        k = str(it.get("kind") or "unknown")
        by_kind[k] = by_kind.get(k, 0) + 1
        s = str(it.get("source") or "unknown")
        by_source[s] = by_source.get(s, 0) + 1
    blocked = int(by_kind.get("blocked", 0))
    return {
        "total": len(items),
        "by_kind": by_kind,
        "by_source": by_source,
        "actionable": len(items) - blocked,
        "blocked": blocked,
        "top_priority": max((_priority(it) for it in items), default=0),
    }


def _blocked_ref(it: Mapping[str, Any]) -> str:
    for key, prefix in (("intent_id", "intent#"), ("chain_id", "chain#"),
                        ("goal_id", "goal:"), ("approval_id", "approval#"),
                        ("capability_id", "capability#")):
        v = it.get(key)
        if v not in (None, "", 0):
            return f"{prefix}{v}"
    return ""


def _actionable_line(it: Mapping[str, Any]) -> str:
    kind = str(it.get("kind") or "")
    prio = _priority(it)
    if kind == "untested_endpoint":
        p = _clip(it.get("endpoint") or it.get("label") or "?", 64)
        return (f"- [P{prio}] 未测入口 `{p}`：{_clip(it.get('reason') or '', 56)}"
                f" → {_clip(it.get('action') or '', 72)}")
    if kind == "missing_dim":
        p = _clip(it.get("endpoint") or "?", 48)
        label = str(it.get("label") or it.get("dim") or "?")
        if it.get("required"):
            label += "（门禁）"
        return (f"- [P{prio}] 维度缺口 `{p}` · {_clip(label, 20)}："
                f"{_clip(it.get('action') or '', 96)}")
    if kind == "capability_gap":
        label = _clip(it.get("label") or it.get("capability") or "?", 32)
        return (f"- [P{prio}] 能力缺口 {label}：{_clip(it.get('reason') or '', 72)}"
                f" → {_clip(it.get('action') or '', 72)}")
    return f"- [P{prio}] {_clip(it.get('label') or kind or '?', 100)}"


def _blocked_line(it: Mapping[str, Any]) -> str:
    ref = _blocked_ref(it)
    src = str(it.get("source") or "blocked")
    tag = ref or src
    head = f"  - [{tag}] {_clip(it.get('label') or '?', 64)}：" \
           f"{_clip(it.get('reason') or '', 110)}"
    nxt = str(it.get("next_hint") or "").strip()
    if nxt:
        head += f"；下一步：{_clip(nxt, 60)}"
    return head


def render(frontier: Any, limit: int = 12, *, max_chars: int = 1800) -> str:
    """给 planner 的有界覆盖前沿文本（空 frontier 返回 ""，方便条件拼接）。

    双重有界：最多展示 ``limit`` 条（其中 blocked 单独成段、不超过约 1/5，避免
    “别再重派”的卡点被挤掉），且总字符数硬性 <= ``max_chars``（超长行会截断）。
    """
    items = _coerce_items(frontier)
    if not items:
        return ""
    try:
        lim = max(0, int(limit))
    except (TypeError, ValueError):
        lim = 12
    try:
        cap = max(0, int(max_chars))
    except (TypeError, ValueError):
        cap = 1800
    if lim <= 0 or cap <= 0:
        return ""

    ordered = [c for _, c in sorted(
        enumerate(items), key=lambda pair: (-_priority(pair[1]), pair[0]))]
    blocked = [c for c in ordered if str(c.get("kind") or "") == "blocked"]
    actionable = [c for c in ordered if str(c.get("kind") or "") != "blocked"]
    reserve_blocked = min(len(blocked), max(1, lim // 5)) if (blocked and lim >= 4) else 0
    show_actionable = actionable[: max(0, lim - reserve_blocked)]
    remaining = lim - len(show_actionable)
    show_blocked = blocked[: max(remaining, reserve_blocked)] if blocked else []

    counts = summarize(items)
    by_kind = counts["by_kind"]
    shown = len(show_actionable) + len(show_blocked)
    lines: list[str] = [
        "## 覆盖前沿（只列未完成项；按优先级，完成过的历史不再列）",
        f"- 前沿 {counts['total']} 项（本次展示 {shown} 项）："
        f"未测入口 {by_kind.get('untested_endpoint', 0)} · "
        f"维度缺口 {by_kind.get('missing_dim', 0)} · "
        f"能力缺口 {by_kind.get('capability_gap', 0)} · "
        f"阻塞 {by_kind.get('blocked', 0)}（最高 P{counts['top_priority']}）",
    ]
    lines.extend(_actionable_line(it) for it in show_actionable)
    if show_blocked:
        lines.append("- 阻塞 / 别再原样重派（先解决卡点，或换机理不同的方向）：")
        lines.extend(_blocked_line(it) for it in show_blocked)

    out: list[str] = []
    used = 0
    for ln in lines:
        sep = "\n" if out else ""
        if used + len(sep) + len(ln) <= cap:
            out.append(ln)
            used += len(sep) + len(ln)
            continue
        room = cap - used - len(sep)
        if room > 8:
            out.append(ln[: room - 1] + "…")
        break
    return "\n".join(out)
