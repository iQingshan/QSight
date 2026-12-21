"""对外响应契约（pydantic 模型）。

为什么单独一份：FastAPI 的 `-> dict` 端点无法被 openapi 描述，
于是前端只能手写 TS + `any`，后端少一个字段时两边都"编译通过"（docs/81 B2）。
这里只登记**前端真的会按结构消费**的响应；其余端点保持 dict（渐进收紧）。
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class TimelineIntent(BaseModel):
    id: int
    state: str = ""
    summary: str = ""
    facts: int = 0
    findings: int = 0
    # 链式派生（docs/83 P1-1）：前端据此画"↳ 派生自 #x"
    parent_intent: int = 0
    derived_from: int = 0
    chain_depth: int = 0
    goal_id: int = 0
    # 结构化自评（docs/83 P0-2）
    next_hint: str = ""
    blocked_by: str = ""


class TimelineRound(BaseModel):
    round: int
    at: str = ""
    note: str = ""
    intents: list[TimelineIntent] = Field(default_factory=list)


class TimelineTask(BaseModel):
    title: str = ""
    goal: str = ""
    scope: list[str] = Field(default_factory=list)
    status: str = ""
    rounds: int = 0
    token_used: int = 0


class TimelineGoal(BaseModel):
    id: int
    text: str = ""
    state: str = "open"
    evidence: str = ""
    intents: int = 0
    running: int = 0
    # Proof Object 2.0：目标证据里引用的证书摘要（proof_id / digest / verified）
    proof_id: str = ""
    proof_digest: str = ""
    proofs: list[dict[str, Any]] = Field(default_factory=list)


class TimelineProgress(BaseModel):
    proven: int = 0
    total: int = 0
    ratio: float = 0.0


class TimelineResponse(BaseModel):
    task_id: str
    rounds: list[TimelineRound] = Field(default_factory=list)
    total_rounds: int = 0
    task: TimelineTask
    goals: list[TimelineGoal] = Field(default_factory=list)
    progress: TimelineProgress


class TrafficSummary(BaseModel):
    requests: int = 0
    unique: int = 0
    duplicated: int = 0
    dup_rate: float = 0.0
    avg_len: int = 0
    hosts: int = 0


class TrafficRow(BaseModel):
    id: int
    ts: str = ""
    method: str = ""
    path: str = ""
    host: str = ""
    status: int = 0
    len: int = 0
    dup: int = 0
    url: str = ""


class TrafficResponse(BaseModel):
    task_id: str
    summary: TrafficSummary
    timeline: list[TrafficRow] = Field(default_factory=list)
    by_status: dict[str, int] = Field(default_factory=dict)
    by_host: dict[str, int] = Field(default_factory=dict)
    fail_clusters: list[dict[str, Any]] = Field(default_factory=list)
    dup_clusters: list[dict[str, Any]] = Field(default_factory=list)
    tools: list[dict[str, Any]] = Field(default_factory=list)
    llm: list[dict[str, Any]] = Field(default_factory=list)
    t0: str = ""
    #: 分页：一次任务可能有几千条请求，全量时间线会把 1MB+ 的 JSON 塞给前端
    total: int = 0
    offset: int = 0
    limit: int = 0


class ToolIoItem(BaseModel):
    tool: str
    calls: int = 0
    chars: int = 0
    avg_chars: int = 0
    median_chars: int = 0
    max_chars: int = 0
    avg_lines: int = 0
    avg_ms: int = 0
    spills: int = 0
    share: float = 0.0
    token_est: int = 0
    avg_token_est: int = 0


class ToolHealthResponse(BaseModel):
    tasks: list[str] = Field(default_factory=list)
    usage: list[dict[str, Any]] = Field(default_factory=list)
    unused: list[str] = Field(default_factory=list)
    total_calls: int = 0
    knowledge: list[dict[str, Any]] = Field(default_factory=list)
    tool_io: dict[str, Any] = Field(default_factory=dict)


class SessionItem(BaseModel):
    """会话条目：前端"会话"面板与 planner 的能力感知都用它。"""

    id: int
    kind: str = "http"
    label: str = ""
    target: str = ""
    state: str = "open"
    last_used_at: str = ""
    created_at: str = ""
    alive: bool = False
    detail: dict[str, Any] = Field(default_factory=dict)


class SessionsResponse(BaseModel):
    task_id: str
    items: list[SessionItem] = Field(default_factory=list)
    open_count: int = 0
