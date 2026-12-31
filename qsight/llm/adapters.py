"""兼容层：把 SystemMessage 合并进第一条 HumanMessage。

为什么必须做
-----------
实测第三方网关 `ai.000550.xyz`：
* `messages=[{role:system,...},{role:user,...}]` → 200 但 content **为空**
* 把同样的 system 文本塞进 user          → 正常返回且完全遵守格式

也就是说该网关**丢弃 system 消息**。后果是灾难性的：
planner 不知道自己是"规划者"、不知道 JSON 契约 → 输出"项目管理式规划"
（round/objective/steps/tasks/owner/estimate），68 次规划里 68 次 intents 为空，
整轮任务全靠程序兜底的模板句在跑。worker 同理，等于所有角色都在裸奔。

这类网关不少（各家 OpenAI 兼容代理都有实现差异），所以做成开关：
`QS_MERGE_SYSTEM_INTO_USER=true` 时自动降级。
"""

from __future__ import annotations

from typing import Any

try:
    from langchain_core.messages import HumanMessage, SystemMessage
except Exception:                                 # noqa: BLE001
    HumanMessage = SystemMessage = None           # type: ignore


def _merge(messages: Any) -> Any:
    """把开头的 SystemMessage 文本拼到第一条 HumanMessage 前面。"""
    if not isinstance(messages, (list, tuple)) or not messages:
        return messages
    sys_texts: list[str] = []
    rest: list[Any] = []
    for m in messages:
        if SystemMessage is not None and isinstance(m, SystemMessage):
            sys_texts.append(str(getattr(m, "content", "") or ""))
        else:
            rest.append(m)
    if not sys_texts:
        return messages
    prefix = "\n\n".join(t for t in sys_texts if t)
    for i, m in enumerate(rest):
        if HumanMessage is not None and isinstance(m, HumanMessage):
            rest[i] = HumanMessage(content=f"{prefix}\n\n{getattr(m, 'content', '')}")
            return rest
    rest.insert(0, HumanMessage(content=prefix))
    return rest


class SystemMergeModel:
    """把 messages 里的 system 合并进 user 后再调用底层模型。"""

    def __init__(self, inner: Any) -> None:
        object.__setattr__(self, "_inner", inner)

    def __getattr__(self, item: str) -> Any:
        return getattr(object.__getattribute__(self, "_inner"), item)

    async def ainvoke(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        return await object.__getattribute__(self, "_inner").ainvoke(
            _merge(messages), *args, **kwargs)

    async def astream(self, messages: Any, *args: Any, **kwargs: Any):
        """必须显式实现：否则 __getattr__ 会绕过 system→user 合并。"""
        inner = object.__getattribute__(self, "_inner")
        async for chunk in inner.astream(_merge(messages), *args, **kwargs):
            yield chunk

    async def invoke(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        return object.__getattribute__(self, "_inner").invoke(
            _merge(messages), *args, **kwargs)

    def bind(self, **kwargs: Any) -> "SystemMergeModel":
        inner = object.__getattribute__(self, "_inner")
        bound = inner.bind(**kwargs) if hasattr(inner, "bind") else inner
        return SystemMergeModel(bound)

    def bind_tools(self, tools: Any, **kwargs: Any) -> "SystemMergeModel":
        inner = object.__getattribute__(self, "_inner")
        bound = inner.bind_tools(tools, **kwargs) if hasattr(inner, "bind_tools") else inner
        return SystemMergeModel(bound)


def wrap(model: Any, enabled: bool) -> Any:
    return SystemMergeModel(model) if enabled and model is not None else model
