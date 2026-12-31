"""通用能力链规划器（P1 长程规划：precondition / effect 图）。

背景见 docs/332 §4.1：已有 hypotheses / coverage / goal 生命周期都只看
"下一步做什么"，缺一层 **多阶段能力链**：当前已具备哪些能力，要达成目标
还需要依次取得哪些能力，以及缺的根前置是什么。这里给出一个与具体漏洞、
具体工具无关的轻量规划器：

* 节点是**能力**（credential / session / auth / business_access / impact，
  以及 network / service / pivot / internal_service 等），不是 payload；
* 每个节点有 ``preconditions``（需要哪些已取得的能力 token）与
  ``postconditions``（取得后新增的能力 token）；
* ``plan_chain(goal, state)`` 用最短路搜索给出从当前状态到目标的最短能力路径；
* ``next_actions`` 只暴露路径上第一个未满足能力的建议动作；
* ``missing_preconditions`` 给出当前状态下**推不出**的根前置（用来触发换路，
  而不是在同一动作上重试）；
* ``render`` 把上述结果压成 planner 的一段上下文。

注意：状态 token 只代表**已经拿到**的能力，规划器不会因为规则满足就
"免费"获得下游能力——每一步都必须真的执行并取得后置能力。证据到 token 的
推断（``infer_state``）是保守的关键词启发式，只用于 planner 提示，不是门禁。
"""

from __future__ import annotations

import contextlib
import heapq
import itertools
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "CAPABILITY_KINDS",
    "CapabilityNode",
    "CapabilityGraph",
    "ChainPlan",
    "DEFAULT_GRAPH",
    "default_graph",
    "plan_chain",
    "next_actions",
    "missing_preconditions",
    "enabled_capabilities",
    "render_plan",
    "render",
    "infer_state",
    "state_from_store",
]

#: 规划图上常见的通用能力类别；kind 不做封闭枚举，调用方可以自定义。
CAPABILITY_KINDS: tuple[str, ...] = (
    "network", "service", "pivot", "credential", "session", "auth",
    "business_access", "impact",
)


def _atom(value: Any) -> str:
    """规范化状态/能力 token：去空白、小写。"""
    return str(value or "").strip().lower()


def _token_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        raw: Iterable[Any] = (value,)
    elif isinstance(value, Mapping):
        raw = tuple(value.keys())
    else:
        raw = value
    out: list[str] = []
    for item in raw:
        tok = _atom(item)
        if tok and tok not in out:
            out.append(tok)
    return tuple(out)


def _text_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        raw: Iterable[Any] = (value,)
    else:
        raw = value
    out: list[str] = []
    for item in raw:
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return tuple(out)


@dataclass(frozen=True)
class CapabilityNode:
    """一个能力节点：先满足 ``preconditions``，执行其动作后取得 ``postconditions``。"""

    id: str
    kind: str
    title: str
    preconditions: tuple[str, ...] = ()
    postconditions: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    cost: float = 1.0

    def __post_init__(self) -> None:
        nid = _atom(self.id)
        kind = _atom(self.kind)
        if not nid:
            raise ValueError("capability id 不能为空")
        if not kind:
            raise ValueError(f"capability {nid!r} 的 kind 不能为空")
        object.__setattr__(self, "id", nid)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "title", str(self.title or "").strip() or nid)
        object.__setattr__(self, "preconditions", _token_tuple(self.preconditions))
        object.__setattr__(self, "postconditions",
                           _token_tuple(self.postconditions) or (nid,))
        object.__setattr__(self, "actions", _text_tuple(self.actions))
        try:
            cost = float(self.cost)
        except (TypeError, ValueError):
            cost = 1.0
        if not cost > 0 or cost != cost:      # 非正/NaN 成本一律回退，避免 0 成本环
            cost = 1.0
        object.__setattr__(self, "cost", cost)


@dataclass(frozen=True)
class CapabilityGraph:
    """能力节点集合；边由 ``postconditions ∩ preconditions`` 隐式导出。"""

    nodes: tuple[CapabilityNode, ...]

    def __post_init__(self) -> None:
        raw = self.nodes
        if isinstance(raw, Mapping):
            raw = tuple(raw.values())
        nodes = tuple(raw or ())
        seen: set[str] = set()
        for n in nodes:
            if not isinstance(n, CapabilityNode):
                raise TypeError("CapabilityGraph.nodes 只能包含 CapabilityNode")
            if n.id in seen:
                raise ValueError(f"重复的 capability id: {n.id!r}")
            seen.add(n.id)
        object.__setattr__(self, "nodes", nodes)

    def by_id(self, node_id: str) -> CapabilityNode | None:
        key = _atom(node_id)
        for n in self.nodes:
            if n.id == key:
                return n
        return None

    def providers(self, token: str) -> tuple[CapabilityNode, ...]:
        key = _atom(token)
        return tuple(n for n in self.nodes if key in n.postconditions)

    @property
    def tokens(self) -> frozenset[str]:
        out: set[str] = set()
        for n in self.nodes:
            out.update(n.postconditions)
        return frozenset(out)


#: 默认通用能力链：网络可达 → 服务识别 → 凭据 → 会话 → 认证 → 业务访问 → 影响；
#: 另含 pivot → internal_service 的内网横向分支。它不是漏洞清单，只是规划骨架。
DEFAULT_NODES: tuple[CapabilityNode, ...] = (
    CapabilityNode(
        id="network", kind="network", title="确认目标网络可达",
        postconditions=("network",),
        actions=(
            "确认目标主机与端口可达，记录可达的入口（真实请求/端口探测）",
            "把可达的目标地址与协议加入可用入口清单",
        ),
    ),
    CapabilityNode(
        id="service", kind="service", title="识别可达服务与入口",
        preconditions=("network",), postconditions=("service",),
        actions=(
            "识别服务指纹/版本与真实路由（端点清单、页面/JS、响应头）",
            "枚举带参入口并验证哪些接口真实存在",
        ),
    ),
    CapabilityNode(
        id="credential", kind="credential", title="取得可用凭据",
        preconditions=("service",), postconditions=("credential",),
        actions=(
            "验证可用凭据：真实登录请求/已有 token 或 cookie 重放，确认凭据有效",
            "从配置、源码或响应中提取候选凭据并实际验证",
        ),
    ),
    CapabilityNode(
        id="session", kind="session", title="建立并保持会话",
        preconditions=("credential",), postconditions=("session",),
        actions=(
            "用已验证凭据登录并保存会话 Cookie/Token",
            "用该会话重放一个需认证请求，确认会话生效且未过期",
        ),
    ),
    CapabilityNode(
        id="auth", kind="auth", title="确认已认证/授权身份",
        preconditions=("session",), postconditions=("auth",),
        actions=(
            "携带会话访问需认证接口，确认当前身份与权限上下文",
            "记录角色与可访问范围，区分普通用户与管理员",
        ),
    ),
    CapabilityNode(
        id="business_access", kind="business_access", title="访问业务对象/接口",
        preconditions=("auth",), postconditions=("business_access",),
        actions=(
            "以当前身份调用业务接口/页面，读取真实业务对象",
            "对照另一个身份或相邻对象 ID，确认能否越权读/写业务数据",
        ),
    ),
    CapabilityNode(
        id="impact", kind="impact", title="验证实际业务影响",
        preconditions=("business_access",), postconditions=("impact",),
        actions=(
            "把业务访问推进到可复现的实际影响（敏感数据/越权/写入/执行），保留请求+响应",
            "将证据落成 finding/结论，核对是否满足任务目标",
        ),
    ),
    CapabilityNode(
        id="pivot", kind="pivot", title="建立内网跳板/隧道",
        preconditions=("service", "credential"),
        postconditions=("pivot", "internal_network"),
        actions=(
            "在已控主机/凭据上建立代理或隧道，枚举内网可达资产",
            "记录内网入口与访问路径，供后续能力链复用",
        ),
    ),
    CapabilityNode(
        id="internal_service", kind="service", title="识别内网可达服务",
        preconditions=("internal_network",), postconditions=("internal_service",),
        actions=(
            "识别内网可达服务/协议与凭据入口",
            "把新入口并入能力链状态，评估是否接近目标",
        ),
    ),
)

DEFAULT_GRAPH = CapabilityGraph(DEFAULT_NODES)


def default_graph() -> CapabilityGraph:
    """返回默认的通用能力链图（不可变，可安全共享）。"""
    return DEFAULT_GRAPH


def _coerce_graph(graph: Any) -> CapabilityGraph:
    if graph is None:
        return DEFAULT_GRAPH
    if isinstance(graph, CapabilityGraph):
        return graph
    return CapabilityGraph(graph)


# ---------------------------------------------------------------------------
# state / goal 归一化
# ---------------------------------------------------------------------------

_STATE_CONTAINER_KEYS = frozenset({
    "satisfied", "facts", "capabilities", "atoms", "held", "achieved", "has",
})


def _tokens_from_value(value: Any) -> set[str]:
    if value is None or isinstance(value, bool):
        return set()
    if isinstance(value, str):
        tok = _atom(value)
        return {tok} if tok else set()
    if isinstance(value, Mapping):
        return set(normalize_state(value))
    if isinstance(value, Iterable):
        out: set[str] = set()
        for item in value:
            if isinstance(item, str):
                tok = _atom(item)
                if tok:
                    out.add(tok)
            elif item:
                tok = _atom(item)
                if tok:
                    out.add(tok)
        return out
    tok = _atom(value)
    return {tok} if tok else set()


def normalize_state(state: Any) -> frozenset[str]:
    """把多种 state 表达统一成“已取得能力 token”的集合。

    支持 ``["network", "service"]``、``{"credential": True}``、
    ``{"satisfied": [...], ...}`` 以及纯字符串；映射中 falsy 的键视为不满足。
    """
    if state is None:
        return frozenset()
    if isinstance(state, str):
        tok = _atom(state)
        return frozenset((tok,)) if tok else frozenset()
    if isinstance(state, Mapping):
        out: set[str] = set()
        for key in _STATE_CONTAINER_KEYS:
            if key in state:
                out.update(_tokens_from_value(state.get(key)))
        for key, value in state.items():
            if key in _STATE_CONTAINER_KEYS:
                continue
            if value:
                tok = _atom(key)
                if tok:
                    out.add(tok)
        return frozenset(out)
    if isinstance(state, Iterable):
        return frozenset(_tokens_from_value(state))
    tok = _atom(state)
    return frozenset((tok,)) if tok else frozenset()


@dataclass(frozen=True)
class _GoalSpec:
    text: str
    #: 每个 group 是若干“同时满足的 token 集合”的可选方案（OR of ANDs）；
    #: 所有 group 都必须满足（AND）。
    groups: tuple[tuple[frozenset[str], ...], ...]

    def satisfied(self, known: frozenset[str]) -> bool:
        for group in self.groups:
            if not any(alt <= known for alt in group):
                return False
        return True


def _goal_alternatives(token: str, graph: CapabilityGraph) -> tuple[frozenset[str], ...]:
    key = _atom(token)
    if not key:
        raise ValueError("goal 不能为空")
    # 1) 直接是某个后置能力 token → 只要求该 token
    if graph.providers(key):
        return (frozenset((key,)),)
    # 2) 节点 id（例如 alternate_provider 的 id 与后置 token 不同）
    by_id = tuple(n for n in graph.nodes if n.id == key)
    if by_id:
        return tuple(frozenset(n.postconditions) for n in by_id)
    # 3) 节点 kind（同 kind 的多个节点互为可选路径）
    by_kind = tuple(n for n in graph.nodes if n.kind == key)
    if by_kind:
        return tuple(frozenset(n.postconditions) for n in by_kind)
    # 4) 图中没有生产者：作为字面 token 处理
    return (frozenset((key,)),)


def _compile_goal(goal: Any, graph: CapabilityGraph) -> _GoalSpec:
    if isinstance(goal, str):
        items = [goal]
        text = goal.strip()
    elif isinstance(goal, Mapping):
        raise TypeError("goal 需为 str 或 str 序列")
    elif isinstance(goal, Iterable):
        items = list(goal)
        text = " + ".join(str(g).strip() for g in items if str(g or "").strip())
    else:
        raise TypeError("goal 需为 str 或 str 序列")
    if not items or not text:
        raise ValueError("goal 不能为空")
    groups: list[tuple[frozenset[str], ...]] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("goal 的每个元素都必须是非空字符串")
        groups.append(_goal_alternatives(item, graph))
    return _GoalSpec(text=text, groups=tuple(groups))


# ---------------------------------------------------------------------------
# 规划
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ChainPlan:
    """从当前 state 到 goal 的能力链规划结果（不可变、可序列化）。"""

    goal: str
    achieved: bool
    steps: tuple[CapabilityNode, ...] = ()
    #: 当前状态推不出、也没有生产者的根前置（换路/补证据的触发点）
    missing: tuple[str, ...] = ()
    #: 规划开始时已经具备的 token
    satisfied: tuple[str, ...] = ()
    #: 沿最短路径还需要依次取得的能力 token（不含已具备的）
    remaining: tuple[str, ...] = ()
    #: 搜索达到上限而未判定（不等同于不可达）
    truncated: bool = False

    @property
    def next_node(self) -> CapabilityNode | None:
        if not self.steps:
            return None
        return self.steps[0]

    @property
    def next_actions(self) -> tuple[str, ...]:
        """只暴露路径上第一个未取得能力的建议动作。"""
        node = self.next_node
        if node is None:
            return ()
        return node.actions or (node.title,)

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "achieved": self.achieved,
            "steps": [
                {
                    "id": n.id,
                    "kind": n.kind,
                    "title": n.title,
                    "preconditions": list(n.preconditions),
                    "postconditions": list(n.postconditions),
                    "actions": list(n.actions),
                    "cost": n.cost,
                }
                for n in self.steps
            ],
            "next_actions": list(self.next_actions),
            "missing": list(self.missing),
            "satisfied": list(self.satisfied),
            "remaining": list(self.remaining),
            "truncated": self.truncated,
        }


def _reachable(start: frozenset[str], graph: CapabilityGraph) -> frozenset[str]:
    """只用于不可达诊断：从 start 出发最多能取得哪些 token（不用于规划步数）。"""
    known = set(start)
    changed = True
    while changed:
        changed = False
        for node in graph.nodes:
            if all(p in known for p in node.preconditions):
                before = len(known)
                known.update(node.postconditions)
                if len(known) != before:
                    changed = True
    return frozenset(known)


def _root_missing(token: str, graph: CapabilityGraph, reachable: frozenset[str],
                  seen: frozenset[str] = frozenset()) -> set[str]:
    """沿生产者回溯，找出当前 reachable 集合里无法推出的根前置。"""
    if token in reachable:
        return set()
    if token in seen:
        return {token}              # 循环依赖：报告为缺失
    providers = graph.providers(token)
    if not providers:
        return {token}
    out: set[str] = set()
    next_seen = seen | {token}
    for node in providers:
        for pre in node.preconditions:
            if pre not in reachable:
                out |= _root_missing(pre, graph, reachable, next_seen)
    return out or {token}


def _missing_for(spec: _GoalSpec, graph: CapabilityGraph,
                 reachable: frozenset[str]) -> tuple[str, ...]:
    missing: set[str] = set()
    for group in spec.groups:
        for alt in group:
            if alt <= reachable:     # 该方案可达，目标整体不应判为不可达
                continue
            for tok in alt:
                if tok not in reachable:
                    missing |= _root_missing(tok, graph, reachable)
    return tuple(sorted(missing))


def _target_tokens(spec: _GoalSpec) -> set[str]:
    return {tok for group in spec.groups for alt in group for tok in alt}


def plan_chain(goal: Any, state: Any = None, graph: Any = None, *,
               max_steps: int | None = None,
               max_expansions: int = 20000) -> ChainPlan:
    """从 ``state`` 出发规划到 ``goal`` 的最短能力链。

    * ``goal``：能力 token、能力节点 id 或 kind，或它们的序列（AND）。
    * ``state``：已取得能力 token 的集合 / 映射 / 字符串，见 ``normalize_state``。
    * ``graph``：``CapabilityGraph`` 或 CapabilityNode 序列；默认 ``DEFAULT_GRAPH``。
    * 返回 ``ChainPlan``；不可达时 ``steps`` 为空、``missing`` 给出根前置，
      ``truncated`` 区分“搜索上限截断”与“确实推不出”。
    """
    g = _coerce_graph(graph)
    spec = _compile_goal(goal, g)
    start = normalize_state(state)

    if spec.satisfied(start):
        return ChainPlan(goal=spec.text, achieved=True, satisfied=tuple(sorted(start)))

    step_limit = max(1, len(g.nodes)) if max_steps is None else max(1, int(max_steps))
    heap: list[tuple[float, int, int, frozenset[str], tuple[CapabilityNode, ...]]] = []
    seq = itertools.count()
    heapq.heappush(heap, (0.0, 0, next(seq), start, ()))
    best: dict[frozenset[str], float] = {start: 0.0}
    expansions = 0
    truncated = False

    while heap:
        cost, _, _, known, path = heapq.heappop(heap)
        if cost > best.get(known, float("inf")) + 1e-9:
            continue
        if spec.satisfied(known):
            known_tokens = set(start)
            remaining: list[str] = []
            for node in path:
                for tok in node.postconditions:
                    if tok not in known_tokens and tok not in remaining:
                        remaining.append(tok)
                known_tokens.update(node.postconditions)
            return ChainPlan(
                goal=spec.text, achieved=True, steps=path,
                satisfied=tuple(sorted(start)), remaining=tuple(remaining),
            )
        if len(path) >= step_limit:
            continue
        expansions += 1
        if expansions > max(1, int(max_expansions)):
            truncated = True
            break
        for node in g.nodes:
            if not all(p in known for p in node.preconditions):
                continue
            added = frozenset(node.postconditions) - known
            if not added:
                continue            # 该能力已经具备，取得它不推进状态
            nxt = known | added
            ncost = cost + node.cost
            if ncost < best.get(nxt, float("inf")) - 1e-9:
                best[nxt] = ncost
                heapq.heappush(heap, (ncost, len(path) + 1, next(seq), nxt,
                                      path + (node,)))

    reachable = _reachable(start, g)
    if spec.satisfied(reachable):
        # 可达但被 max_steps / max_expansions 截断
        remaining = tuple(sorted(_target_tokens(spec) - start))
        return ChainPlan(
            goal=spec.text, achieved=False, satisfied=tuple(sorted(start)),
            remaining=remaining, truncated=True,
        )
    missing = _missing_for(spec, g, reachable)
    remaining = tuple(sorted(t for t in _target_tokens(spec) if t not in reachable))
    return ChainPlan(
        goal=spec.text, achieved=False, missing=missing,
        satisfied=tuple(sorted(start)), remaining=remaining, truncated=truncated,
    )


def next_actions(goal: Any, state: Any = None, graph: Any = None, *,
                 limit: int = 6) -> tuple[str, ...]:
    """便捷函数：只返回下一个能力的建议动作（目标已达成/不可达时为空）。"""
    acts = plan_chain(goal, state, graph).next_actions
    return acts[: max(0, int(limit))]


def missing_preconditions(goal: Any, state: Any = None, graph: Any = None) -> tuple[str, ...]:
    """便捷函数：返回当前状态下推不出的根前置 token。"""
    return plan_chain(goal, state, graph).missing


def enabled_capabilities(state: Any = None, graph: Any = None) -> tuple[CapabilityNode, ...]:
    """当前前置已满足、且还能带来新 token 的能力（可用于探索备选分支）。"""
    g = _coerce_graph(graph)
    known = normalize_state(state)
    out: list[CapabilityNode] = []
    for node in g.nodes:
        if all(p in known for p in node.preconditions) and not set(node.postconditions) <= known:
            out.append(node)
    return tuple(out)


# ---------------------------------------------------------------------------
# 规划上下文渲染
# ---------------------------------------------------------------------------

def render_plan(plan: ChainPlan, *, max_chars: int = 1400, max_steps: int = 8) -> str:
    """把 ``ChainPlan`` 渲染成 planner 可读的紧凑文本（确定、无外部 I/O）。"""
    limit_steps = max(1, int(max_steps))
    lines = ["## 能力链规划（P1 长程：precondition → effect；通用能力，不绑定具体漏洞）"]
    known = "、".join(f"`{x}`" for x in plan.satisfied[:10]) if plan.satisfied else "（尚未取得）"
    if plan.achieved and not plan.steps:
        lines.append(f"- 目标能力 `{plan.goal}` 已由当前状态满足；已具备：{known}。")
        lines.append("- 下一步：把已有能力转成可复现的证据/结论，确认目标是否真的达成；"
                     "新派意图前先判断它是否仍推进这个目标。")
    else:
        lines.append(f"- 目标：`{plan.goal}`；已具备：{known}。")
        if plan.steps:
            shown = plan.steps[:limit_steps]
            chain = " → ".join(f"{n.id}[{n.kind}]" for n in shown)
            if len(plan.steps) > len(shown):
                chain += " → …"
            lines.append(f"- 最短能力路径（从当前状态出发，共 {len(plan.steps)} 步）：{chain}")
            nxt = plan.steps[0]
            lines.append(f"- 下一步能力：`{nxt.id}`（{nxt.title}）")
            for act in (nxt.actions or (nxt.title,))[:3]:
                lines.append(f"  - {act}")
            if len(plan.steps) > 1:
                lines.append("- 之后依次：" + " → ".join(
                    f"{n.id}（{n.title}）" for n in plan.steps[1:limit_steps]))
            if plan.remaining:
                lines.append("- 待取得能力：" + "、".join(plan.remaining[:12]))
        else:
            lines.append("- 当前无法从已有状态推出达成目标的动作路径。")
        if plan.missing:
            lines.append("- 缺失前置（从当前状态推不出，先补证据或换一条前置已满足的分支）："
                         + "、".join(f"`{m}`" for m in plan.missing[:12]))
        if plan.truncated:
            lines.append("- 规划搜索达到步数/状态上限，结果可能不完整；"
                         "可先执行任一“前置已满足”的能力再重新规划。")
    lines.append("- 用法：每轮只推进路径上的第一个未取得能力；某步失败就把该能力视为未取得并重新规划，"
                 "避免在同族动作上重复重试。")
    text = "\n".join(lines)
    if max_chars and len(text) > max_chars:
        if max_chars > 1:
            return text[:max_chars - 1].rstrip() + "…"
        return text[:max_chars]
    return text


# ---------------------------------------------------------------------------
# 证据 → 能力状态（保守启发式，仅供 planner 上下文）
# ---------------------------------------------------------------------------

def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    # re.ASCII 让英文关键词紧贴中文时也有 \b 边界（如“拿到 cookie 后”）
    return tuple(re.compile(p, re.IGNORECASE | re.ASCII) for p in patterns)


_EVIDENCE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "network": _rx(
        r"网络可达|主机可达|目标可达|network\s+reachable|host\s+reachable",
        r"open\s+port|端口开放|tcp\s+connect\s+(?:ok|success)",
    ),
    "service": _rx(
        r"服务指纹|服务识别|服务版本|真实路由|开放端口|接口清单|真实接口|端点清单",
        r"\b(?:banner|fingerprint|endpoint|open\s+port|service\s+version|server\s*:)\b",
        r"端口\s*\d+|port\s+\d+",
    ),
    "credential": _rx(
        r"凭据|口令|密码|弱口令|默认口令|账号密码|用户名",
        r"\b(?:credential|password|passwd|weak\s+password|default\s+password|api[_\s-]?key)\b",
    ),
    "session": _rx(
        r"会话|登录成功|已登录|登录态|cookie|set-cookie|令牌",
        r"\b(?:session|jwt|access[_\s-]?token|refresh[_\s-]?token|bearer\s+token)\b",
    ),
    "auth": _rx(
        r"认证通过|认证成功|已认证|鉴权通过|鉴权成功|授权通过|已授权|登录态有效|身份上下文",
        r"\b(?:authenticated|authorized|admin\s+(?:session|privilege|role)|"
        r"auth(?:entication)?\s+(?:ok|success|passed))\b",
    ),
    "business_access": _rx(
        r"业务数据|敏感数据|用户数据|越权访问|越权读取|读取到业务|进入后台|访问后台|"
        r"业务接口成功|管理员权限",
        r"\b(?:business[_\s-]?access|idor|sensitive\s+data|user\s+data|business\s+data|"
        r"admin\s+panel\s+access|accessed\s+admin)\b",
    ),
    "impact": _rx(
        r"影响已证明|影响确认|已证明影响|命令执行成功|代码执行成功|读取到敏感数据|"
        r"已读取敏感数据|拿到(?:目标物|flag)|flag\{[^}\s]+\}",
        r"\b(?:impact[_\s-]?(?:proven|confirmed|achieved)|rce\s+(?:success|confirmed|achieved)|"
        r"command\s+execution\s+(?:succeeded|confirmed)|impact-proven)\b",
    ),
    "pivot": _rx(
        r"跳板|隧道|代理通道|内网可达|已控主机",
        r"\b(?:pivot|tunnel|socks5?|reverse\s+proxy|foothold|internal\s+network\s+reachable)\b",
    ),
    "internal_service": _rx(
        r"内网服务|内网接口|内部服务|intranet\s+service|\binternal\s+service\b",
    ),
}

#: 证据推断出的高阶段能力隐含其默认链上的低阶段前置（仅用于推断状态，不用于规划）。
_IMPLIED_PREREQUISITES: dict[str, tuple[str, ...]] = {
    "service": ("network",),
    "credential": ("service", "network"),
    "session": ("credential", "service", "network"),
    "auth": ("session", "credential", "service", "network"),
    "business_access": ("auth", "session", "credential", "service", "network"),
    "impact": ("business_access", "auth", "session", "credential", "service", "network"),
    "pivot": ("credential", "service", "network"),
    "internal_network": ("pivot", "credential", "service", "network"),
    "internal_service": ("internal_network", "pivot", "credential", "service", "network"),
}

_EVIDENCE_FIELDS = (
    "summary", "title", "detail", "evidence", "repro", "verify_note", "text",
    "body", "note", "description", "payload",
)


def _item_text(item: Any) -> str:
    parts: list[str] = []
    if isinstance(item, str):
        parts.append(item)
    elif isinstance(item, Mapping):
        for key in _EVIDENCE_FIELDS:
            value = item.get(key)
            if value is not None and value != "":
                parts.append(str(value)[:800])
    else:
        for key in _EVIDENCE_FIELDS:
            value = getattr(item, key, None)
            if value is not None and value != "":
                parts.append(str(value)[:800])
    return " ".join(parts)[:6000]


def infer_state(*, facts: Iterable[Any] = (), findings: Iterable[Any] = (),
                credentials: Iterable[Any] = (), sessions: Iterable[Any] = (),
                task: Mapping[str, Any] | None = None) -> set[str]:
    """从现有记录里保守推断已取得的能力 token（供 planner 上下文）。

    * ``credentials`` 非空 → ``credential``；``sessions`` 中仍为 open 的记录 → ``session``。
    * ``facts`` / 已核实的 ``findings`` 的文本命中正向证据词时加入对应 token。
    * 传入 ``task`` 说明已进入对目标的授权测试 → 基线 ``network``。
    * 推断出的高阶段能力会补齐默认链上的低阶段前置，便于展示完整路径。
    """
    state: set[str] = set()
    texts = [_item_text(item) for item in (facts or ())]
    texts.extend(_item_text(item) for item in (findings or ()))
    blob = "\n".join(t for t in texts if t).lower()
    if task is not None:
        state.add("network")
    for token, patterns in _EVIDENCE_PATTERNS.items():
        if blob and any(p.search(blob) for p in patterns):
            state.add(token)
    for _ in (credentials or ()):
        state.add("credential")
        break
    for sess in (sessions or ()):
        st = ""
        if isinstance(sess, Mapping):
            st = str(sess.get("state") or "").strip().lower()
        else:
            st = str(getattr(sess, "state", "") or "").strip().lower()
        if st in ("", "open", "active", "valid"):
            state.add("session")
            break
    for token in list(state):
        state.update(_IMPLIED_PREREQUISITES.get(token, ()))
    return state


async def state_from_store(store: Any, task_id: str) -> set[str]:
    """读取 store 中已有证据并推断能力状态；任一读取失败都按缺失处理。"""
    task: dict[str, Any] | None = None
    facts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    credentials: list[dict[str, Any]] = []
    sessions: list[dict[str, Any]] = []

    with contextlib.suppress(Exception):
        task = await store.get_task(task_id)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT summary, detail, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 160", (task_id,))
        facts = [dict(r) if not isinstance(r, dict) else r for r in (rows or [])]
    with contextlib.suppress(Exception):
        rows = await store.list_findings(task_id, limit=80)
        for row in rows or ():
            d = row if isinstance(row, dict) else dict(row)
            verified = str(d.get("verify_state") or "").strip().lower() == "verified"
            impacted = str(d.get("impact_state") or "").strip().lower() == "impact-proven"
            if verified or impacted:
                findings.append(d)
    with contextlib.suppress(Exception):
        credentials = list(await store.list_credentials(task_id, limit=20) or [])
    with contextlib.suppress(Exception):
        sessions = list(await store.list_sessions(task_id, state="open", limit=20) or [])
    return infer_state(facts=facts, findings=findings, credentials=credentials,
                       sessions=sessions, task=task)


async def render(store: Any, task_id: str, *, goal: Any = "impact",
                 state: Any = None, graph: Any = None,
                 max_chars: int = 1400) -> str:
    """读取任务证据、规划能力链，并渲染成 planner 上下文文本。"""
    if state is None:
        state = await state_from_store(store, task_id)
    plan = plan_chain(goal, state, graph)
    return render_plan(plan, max_chars=max_chars)
