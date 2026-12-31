"""领域契约：双图（资产图 + 探索图）的读写端口。

Go 版把这些能力直接绑在 `*db.ExplorationStore` / `*db.AssetStore` 上，
工具层通过结构体字段调用。Python 版改成 Protocol 端口 —— 这样：

* LangGraph 节点、工具、引擎只依赖端口，不依赖具体数据库；
* 单元测试可以用 `InMemoryGraphStore`（见 artex/memory.py）零依赖跑通整图；
* 生产实现是 `artex/db/graph_store.py`（asyncpg），后续换存储不动图。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

IntentState = Literal["open", "running", "done", "blocked", "killed"]
NodeKind = Literal["goal", "intent", "fact", "finding", "hint"]


@dataclass(slots=True)
class Goal:
    id: int
    text: str
    state: Literal["open", "proven", "dropped"] = "open"
    evidence: str = ""


@dataclass(slots=True)
class Intent:
    """探索图的一条“意图”：一个可被 worker 领取并执行的攻击/验证动作。"""

    id: int
    summary: str
    asset_ids: list[int] = field(default_factory=list)
    parents: list[int] = field(default_factory=list)  # derived_from
    state: IntentState = "open"
    worker: str = ""
    result: str = ""


@dataclass(slots=True)
class Fact:
    id: int
    intent_id: int
    summary: str
    detail: str = ""
    asset_ids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    id: int
    intent_id: int
    title: str
    severity: str
    evidence: str = ""
    asset_ids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class Trace:
    """activity 表的一步执行记录：worker 间“过程级信息交换”的最小单元。"""

    id: int
    intent_id: int
    step: int
    worker: str
    title: str
    body: str


@dataclass(slots=True)
class Overview:
    """planner 每轮看到的态势快照（graph_overview 的结构化部分）。"""

    goals: list[Goal] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    open_intents: list[Intent] = field(default_factory=list)
    running_intents: list[Intent] = field(default_factory=list)
    recent_facts: list[Fact] = field(default_factory=list)
    recent_findings: list[Finding] = field(default_factory=list)
    #: 历史事实的折叠摘要（冷数据），需要细节时 expand_digest 展开
    digests: list[dict[str, Any]] = field(default_factory=list)
    #: 意图产出（血缘）：哪些方向真在出货，供 planner 排序
    intent_yields: list[dict[str, Any]] = field(default_factory=list)
    node_stats: dict[str, int] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)

    def render(self) -> str:
        """渲染成给 LLM 的紧凑文本（真实实现还要走 token 预算裁剪）。"""
        lines: list[str] = []
        if self.goals:
            lines.append("## 目标")
            for g in self.goals:
                lines.append(f"- [{g.state}] #{g.id} {g.text}")
        if self.assets:
            lines.append("## 资产")
            for a in self.assets:
                lines.append(f"- #{a.get('id')} {a.get('type')}:{a.get('value')} url={a.get('url') or '-'}")
        if self.open_intents:
            lines.append("## 待领取意图（frontier）")
            for i in self.open_intents:
                anc = f" assets={i.asset_ids}" if i.asset_ids else ""
                lines.append(f"- #{i.id} {i.summary}{anc}")
        if self.running_intents:
            lines.append("## 运行中意图")
            for i in self.running_intents:
                lines.append(f"- #{i.id} {i.summary} worker={i.worker}")
        if self.recent_facts:
            lines.append("## 近期事实")
            for f in self.recent_facts:
                lines.append(f"- #{f.id} (intent #{f.intent_id}) {f.summary}")
        if self.digests:
            lines.append("## 历史事实（已折叠，需要细节用 expand_digest 展开）")
            for d in self.digests:
                lines.append(f"- #{d.get('id')} {str(d.get('summary') or '')[:160]}")
        if self.intent_yields:
            lines.append("## 高产意图（按产出排序，新方向优先沿这些派生）")
            for y in self.intent_yields[:6]:
                lines.append(f"- #{y['intent_id']} [{y['state']}] 事实 {y['facts']} / "
                             f"漏洞 {y['findings']}｜{y['summary']}")
        if self.recent_findings:
            lines.append("## 近期漏洞")
            for f in self.recent_findings:
                lines.append(f"- #{f.id} [{f.severity}] {f.title}")
        if self.node_stats:
            lines.append(f"## 计数节点 {self.node_stats}")
        if self.coverage:
            lines.append(f"## 覆盖度 {self.coverage}")
        return "\n".join(lines) if lines else "（空态势：尚无目标/意图/事实）"


@runtime_checkable
class GraphStore(Protocol):
    """探索图 + 资产图的写入端口（写回 = 图变更 = 唤醒 planner 的信号）。"""

    # --- 读 ---
    async def overview(self, task_id: int, *, limit: int = 20) -> Overview: ...
    async def get_intent(self, intent_id: int) -> Intent | None: ...
    async def intent_assets(self, intent_id: int) -> list[dict[str, Any]]: ...

    # --- 写 ---
    async def add_intent(
        self, task_id: int, summary: str, asset_ids: list[int], parents: list[int] | None = None
    ) -> int: ...
    async def set_intent_state(self, intent_id: int, state: IntentState, result: str = "") -> None: ...
    async def record_fact(
        self, task_id: int, intent_id: int, summary: str, detail: str = "", asset_ids: list[int] | None = None
    ) -> int: ...
    async def insert_assets(self, task_id: int, assets: list[dict[str, Any]], owner_node: int) -> list[int]: ...
    async def report_finding(
        self, task_id: int, intent_id: int, title: str, severity: str, evidence: str = ""
    ) -> int: ...
    async def prove_goal(self, goal_id: int, evidence: str, *, system: bool = False,
                         source: str = "") -> bool: ...
    async def add_activity(
        self, task_id: int, intent_id: int, step: int, worker: str, title: str, body: str
    ) -> int: ...
    async def search_traces(self, task_id: int, query: str, *, exclude_intent: int = 0, limit: int = 10) -> list[Trace]: ...


@runtime_checkable
class WakeSink(Protocol):
    """图变更 → 唤醒 planner。Go 版是 ToolSet.notify（debounce 后触发）。"""

    def wake(self, reason: str = "graph_change") -> None: ...


@runtime_checkable
class ApprovalBroker(Protocol):
    """人在环路审批端口：intercept 待办落库 + 决策回传。"""

    async def create(self, *, task_id: int, thread_id: str, payload: dict[str, Any]) -> int: ...
    async def resolve(self, pending_id: int, decision: dict[str, Any]) -> None: ...
