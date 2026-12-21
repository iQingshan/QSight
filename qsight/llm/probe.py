"""自动探测：这个模型/网关到底认不认 system 消息。

为什么要自动
-----------
`ai.000550.xyz` 丢弃 system（带 system 返回空、塞进 user 才正常），而 OpenAI 官方、
Anthropic、teleai 的 xing 都正常认。写死一个全局开关，换 API 时必然踩坑：
* 对丢 system 的网关：必须合并，否则所有角色裸跑；
* 对认 system 的：合并虽然还能用，但会失去 system 的优先地位（Anthropic 的
  prompt caching 就依赖 system 段），属于无谓的劣化。

所以做成探测 + 缓存：`QS_MERGE_SYSTEM_INTO_USER=auto`（默认）时，首次解析模型后
发一条极短请求判断，结果按 (provider, base_url, model) 缓存，之后直接复用。

探测方法（一句话就能分辨）：
  system: "你只输出一个词：SYS-OK，不要输出别的。"
  user:   "输出 USER-OK。"
  → 含 SYS-OK  = 认 system
  → 含 USER-OK / 空 = 不认（system 被丢或降级）
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

import httpx

_PROBE_CACHE: dict[str, bool] = {}
_SYS = "你只输出一个词：SYS-OK。不要输出任何其他内容，不要解释。"
_USR = "输出 USER-OK。"


def _key(provider: str, base_url: str, model: str) -> str:
    return f"{provider}|{base_url}|{model}".lower()


async def respects_system(settings: Any, *, timeout_s: float = 20.0) -> bool:
    """探测当前配置的模型是否尊重 system 角色（结果缓存）。"""
    provider = str(getattr(settings, "llm_provider", "") or "")
    base = str(getattr(settings, "llm_base_url", "") or "")
    model = str(getattr(settings, "llm_model", "") or "")
    key = _key(provider, base, model)
    if key in _PROBE_CACHE:
        return _PROBE_CACHE[key]

    verdict = True
    if provider in {"mock", ""}:
        _PROBE_CACHE[key] = True
        return True
    url = base.rstrip("/") + "/chat/completions"
    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": 12,
        "messages": [{"role": "system", "content": _SYS},
                     {"role": "user", "content": _USR}],
    }
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as c:
            r = await c.post(url, headers={
                "Authorization": f"Bearer {getattr(settings, 'llm_api_key', '')}",
                "Content-Type": "application/json"}, json=payload)
            data = r.json()
            txt = str(((data.get("choices") or [{}])[0].get("message") or {})
                      .get("content") or "")
        if not txt.strip():
            verdict = False            # 空响应 = system 被丢，模型无话可说
        elif re.search(r"(?i)sys[-_ ]?ok", txt):
            verdict = True
        elif re.search(r"(?i)user[-_ ]?ok", txt) or "USER" in txt.upper():
            verdict = False
    except Exception:                  # noqa: BLE001
        verdict = True                 # 探测失败不改变行为（保守：不合并）
    _PROBE_CACHE[key] = verdict
    return verdict


async def should_merge(settings: Any) -> bool:
    """按配置决定是否合并 system：always / never / auto（探测）。"""
    mode = str(getattr(settings, "merge_system_into_user", "auto")).strip().lower()
    if mode in {"1", "true", "always", "yes", "on"}:
        return True
    if mode in {"0", "false", "never", "no", "off"}:
        return False
    ok = await respects_system(settings)
    return not ok


def cached_verdict() -> dict[str, bool]:
    return dict(_PROBE_CACHE)
