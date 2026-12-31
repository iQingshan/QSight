"""模型故障转移（P1-5）。

问题：单 provider 的 key 被封/额度用尽/持续 5xx 时，整轮任务直接停 ——
ARTEX 的做法是"密钥被封自动故障转移"，我们之前完全没有。

做法保持最小侵入：给 `call_model` 传一个**候选链**，它对外表现和单个模型一样
（`ainvoke` / `bind_tools` / `bind`），内部按顺序尝试：
1. 可重试错误（超时 / 5xx / 429）先在当前候选上退避重试；
2. 仍失败或遇到不可重试错误（401 / 额度用尽 / 400 参数错）→ 切换下一个候选；
3. 全部失败才抛最后一个异常，并写 audit，便于事后看"是不是全挂了"。

不改变任何调用点的写法：router 返回的 model 可能就是 FailoverModel。
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

_RETRYABLE = {"TimeoutError", "ReadTimeout", "ConnectError", "APIConnectionError",
              "APITimeoutError", "RemoteProtocolError", "InternalServerError",
              "ServiceUnavailableError", "RateLimitError", "APIStatusError",
              "OverloadedError"}
_HARD = ("invalid api key", "unauthorized", "401", "quota", "billing",
         "insufficient balance", "api_user_token_limit_exceeded", "额度已用尽")


def _classify(exc: BaseException) -> tuple[bool, bool]:
    """(可重试, 该换模型)。"""
    name = type(exc).__name__
    msg = str(exc).lower()
    hard = any(k in msg for k in _HARD)
    if hard:
        return False, True
    retryable = name in _RETRYABLE or any(
        k in msg for k in ("429", "rate limit", "overloaded", "timeout", "timed out",
                           "502", "503", "504", "temporarily unavailable", "connection reset"))
    return retryable, retryable


class FailoverModel:
    """把一串候选模型包成一个"看起来是单个模型"的对象。"""

    def __init__(self, candidates: list[tuple[Any, dict]], *, store: Any = None,
                 task_id: str = "", label: str = "") -> None:
        self.candidates = [(m, dict(meta or {})) for m, meta in candidates if m is not None]
        self.store = store
        self.task_id = task_id
        self.label = label
        self.active = 0
        self.used: list[str] = []

    # ---- 与 BaseChatModel 对齐的最小面 ---- #
    def __getattr__(self, item: str) -> Any:
        if not self.candidates:
            raise AttributeError(item)
        return getattr(self.candidates[self.active][0], item)

    @property
    def meta(self) -> dict:
        return self.candidates[self.active][1] if self.candidates else {}

    def _name(self, idx: int) -> str:
        with contextlib.suppress(Exception):
            m = self.candidates[idx][1]
            return f"{m.get('provider', '?')}/{m.get('name') or m.get('model', '?')}"
        return f"#{idx}"

    async def ainvoke(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        if not self.candidates:
            raise RuntimeError("FailoverModel 没有候选模型")
        last: BaseException | None = None
        for idx in range(len(self.candidates)):
            model = self.candidates[idx][0]
            self.active = idx
            for attempt in (1, 2):
                try:
                    resp = await model.ainvoke(messages, *args, **kwargs)
                    if idx:
                        self.used.append(self._name(idx))
                        with contextlib.suppress(Exception):
                            await self.store.audit("llm.failover_used", {
                                "task_id": self.task_id, "label": self.label,
                                "used": self._name(idx), "primary": self._name(0)})
                    return resp
                except Exception as exc:                       # noqa: BLE001
                    last = exc
                    retryable, switch = _classify(exc)
                    with contextlib.suppress(Exception):
                        await self.store.audit("llm.failover_error", {
                            "task_id": self.task_id, "label": self.label,
                            "candidate": self._name(idx), "attempt": attempt,
                            "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                            "action": "retry" if (retryable and attempt == 1) else "switch"})
                    if retryable and attempt == 1:
                        await asyncio.sleep(1.5)
                        continue
                    break                                      # 换下一个候选
        assert last is not None
        raise last

    async def astream(self, messages: Any, *args: Any, **kwargs: Any):
        """流式故障转移：首 token 前可重试/切换；已输出 delta 后绝不重放，避免重复文本。"""
        if not self.candidates:
            raise RuntimeError("FailoverModel 没有候选模型")
        last: BaseException | None = None
        for idx in range(len(self.candidates)):
            model = self.candidates[idx][0]
            self.active = idx
            for attempt in (1, 2):
                emitted = False
                try:
                    if callable(getattr(model, "astream", None)):
                        async for chunk in model.astream(messages, *args, **kwargs):
                            emitted = True
                            yield chunk
                    else:
                        emitted = True
                        yield await model.ainvoke(messages, *args, **kwargs)
                    if idx:
                        self.used.append(self._name(idx))
                        with contextlib.suppress(Exception):
                            await self.store.audit("llm.failover_used", {
                                "task_id": self.task_id, "label": self.label,
                                "used": self._name(idx), "primary": self._name(0)})
                    return
                except Exception as exc:                       # noqa: BLE001
                    last = exc
                    retryable, _switch = _classify(exc)
                    with contextlib.suppress(Exception):
                        await self.store.audit("llm.failover_error", {
                            "task_id": self.task_id, "label": self.label,
                            "candidate": self._name(idx), "attempt": attempt,
                            "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                            "action": ("abort_after_delta" if emitted else
                                       ("retry" if (retryable and attempt == 1) else "switch"))})
                    # 已吐出的文本无法撤回；重试/换模型会拼出重复内容，直接抛给上层保留部分输出。
                    if emitted:
                        raise
                    if retryable and attempt == 1:
                        await asyncio.sleep(1.5)
                        continue
                    break
        assert last is not None
        raise last

    def bind(self, **kwargs: Any) -> "FailoverModel":
        bound = [(m.bind(**kwargs), meta) for m, meta in self.candidates
                 if hasattr(m, "bind")]
        return FailoverModel(bound or self.candidates, store=self.store,
                             task_id=self.task_id, label=self.label)

    def bind_tools(self, tools: Any, **kwargs: Any) -> "FailoverModel":
        bound: list[tuple[Any, dict]] = []
        for m, meta in self.candidates:
            if hasattr(m, "bind_tools"):
                bound.append((m.bind_tools(tools, **kwargs), meta))
            else:
                bound.append((m, meta))
        return FailoverModel(bound, store=self.store, task_id=self.task_id, label=self.label)


def wrap(candidates: list[tuple[Any, dict]], *, store: Any = None, task_id: str = "",
         label: str = "") -> Any:
    """候选只有 1 个时直接返回原模型（不引入一层无意义包装）。"""
    real = [(m, meta) for m, meta in candidates if m is not None]
    if not real:
        raise RuntimeError("没有可用模型")
    if len(real) == 1:
        return real[0][0]
    return FailoverModel(real, store=store, task_id=task_id, label=label)
