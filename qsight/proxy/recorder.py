"""流量采集核心：与 mitmproxy 解耦，便于单测与替换代理实现。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class Capture:
    method: str
    url: str
    status: int = 0
    req_body: str = ""
    resp_body: str = ""


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in headers.items():
        if k.lower() in {"authorization", "cookie", "set-cookie", "proxy-authorization"}:
            out[k] = "***"
        else:
            out[k] = v
    return out


async def persist(store: Any, *, task_id: str, cap: Capture) -> int:
    """把一条抓包写入 exchanges（与工具内留痕共用同一张表）。"""
    return await store.add_exchange(task_id=task_id, method=cap.method, url=cap.url,
                                    status=cap.status, req_body=cap.req_body[:100_000],
                                    resp_body=cap.resp_body[:200_000])


def build_addon(store: Any, task_id: str = ""):
    """返回 mitmproxy addon 实例；未安装 mitmproxy 时返回 None（调用方降级）。"""
    try:
        from mitmproxy import http  # noqa: F401
    except Exception:
        return None

    from mitmproxy import http as mhttp

    class _Recorder:
        def response(self, flow: "mhttp.HTTPFlow") -> None:
            import asyncio

            cap = Capture(method=flow.request.method, url=flow.request.pretty_url,
                          status=flow.response.status_code if flow.response else 0,
                          req_body=(flow.request.raw_content or b"")[:100_000].decode("utf-8", "replace"),
                          resp_body=(flow.response.raw_content or b"")[:200_000].decode("utf-8", "replace")
                          if flow.response else "")
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(persist(store, task_id=task_id, cap=cap))
            except RuntimeError:
                pass

    return _Recorder()
