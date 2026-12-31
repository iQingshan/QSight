"""请求/响应模型。字段名与上游 QSight Go 版保持兼容（见 docs/10）。"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class CreateTaskRequest(BaseModel):
    title: str = Field(default="", max_length=200)
    goal: str = Field(min_length=4, max_length=8000)
    scope: list[str] = Field(default_factory=list, max_length=200)  # 带 bench_code 时可为空，容器地址自动补
    category: str = "general"
    mode: Literal["general", "assessment", "flag"] = "general"
    success_criteria: str = Field(default="", max_length=4000)
    max_workers: int | None = Field(default=None, ge=1, le=16)
    bench_code: str = ""    # 填了就自动启动对应题目容器
    # 初始凭据/身份（docs/248 P0-2）：用于授权矩阵的对照身份（低权 key/cookie/token/账号）。
    credentials: list[dict[str, Any]] = Field(default_factory=list, max_length=20)


class CreateShardTasksRequest(CreateTaskRequest):
    """Multi-target request: create one task per target host (target shard)."""
    link: bool = True


class ControlRequest(BaseModel):
    action: Literal["pause", "resume", "stop"]
    reason: str = ""      # 停止原因：user_stop / reconcile_stop / container_closed …


class SteerRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class DecisionRequest(BaseModel):
    decision: Literal["allow", "deny"]
    note: str = ""
    decided_by: str = "human"


class ProfileRequest(BaseModel):
    name: str
    provider: Literal["mock", "openai", "anthropic", "gemini", "deepseek", "openai-compatible"]
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    role: str = "main"
    enabled: bool = True


class SettingsUpdate(BaseModel):
    """设置补丁：``values`` 与 ``reset`` 均可选，至少一项由路由校验。"""

    model_config = ConfigDict(extra="forbid")

    values: dict[str, Any] = Field(default_factory=dict)
    reset: list[str] = Field(default_factory=list)


class LoginRequest(BaseModel):
    password: str
