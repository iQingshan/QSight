"""local provider：沿用主服务内存存储与 `/oast/{token}`，保持旧 token 兼容。

这是默认 provider，语义与改造前一致：token 为 12-hex，命中存在 `core.oast.HITS`，
服务重启即清空（不做持久化/迁移）。relay 才是跨重启保留命中的路径。
"""

from __future__ import annotations

from typing import Any

from qsight.core import callback as _cb
from qsight.core import oast as _store

from .base import (
    OastAvailability,
    OastCheckResult,
    OastProvider,
    OastTestResult,
    OastToken,
    OastUnavailable,
    clean_base,
    setting,
)


class LocalOastProvider(OastProvider):
    name = "local"

    def __init__(self, settings: Any = None) -> None:
        self.settings = settings

    @property
    def base(self) -> str:
        return clean_base(setting(self.settings, "oast_base_url", ""))

    def availability(self) -> OastAvailability:
        base = self.base
        if not base:
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base="",
                reason="QS_OAST_BASE_URL 未配置",
                hint="本机直连需把 QS_OAST_BASE_URL 设为目标可访问的本机地址；"
                     "推荐改用独立 gateway（oast_provider=relay）",
                protocols=("http",),
            )
        if _cb.is_loopback(base):
            return OastAvailability(
                usable=False, configured=False, provider=self.name, base=base,
                reason="配置的是回环地址，目标机器连不到",
                hint="把 QS_OAST_BASE_URL 改成目标可达地址；或改用独立 gateway 避免暴露本服务",
                protocols=("http",),
            )
        return OastAvailability(
            usable=True, configured=True, provider=self.name, base=base,
            protocols=("http",),
        )

    async def create(self, *, task_id: str = "", intent_id: int = 0,
                     label: str = "", ttl_s: int | None = None) -> OastToken:
        av = self.availability()
        if not av.usable:
            raise OastUnavailable(av.reason, hint=av.hint, code="local_unavailable")
        token = _store.new_token()
        url = f"{av.base}/oast/{token}"
        return OastToken(token=token, url=url, provider=self.name, expires_at=None,
                         label=str(label or ""))

    async def check(self, token: str) -> OastCheckResult:
        hits = [dict(h) for h in _store.hits_of(token)]
        return OastCheckResult(hits=hits, complete=True)

    async def delete(self, token: str) -> bool:
        existed = token in _store.HITS
        _store.clear(token)
        return bool(existed)

    async def test_connection(self) -> OastTestResult:
        base = self.base
        if not base:
            detail = "QS_OAST_BASE_URL 未配置"
            return OastTestResult(
                ok=False, provider=self.name,
                checks=[{"name": "preflight", "ok": False, "detail": detail}],
                error=detail,
            )
        res = await _cb.selfcheck(base, timeout=4.0)
        ok = bool(res.get("ok"))
        detail = f"HTTP {int(res.get('status') or 0)} · {int(res.get('ms') or 0)}ms"
        if not ok:
            detail += "；" + str(res.get("error") or "标记不匹配（/oast/preflight 未返回 qsight-oast）")[:160]
        return OastTestResult(
            ok=ok, provider=self.name,
            checks=[{"name": "preflight", "ok": ok, "detail": detail}],
            error="" if ok else ("本机 OAST preflight 失败：" + detail),
        )
