"""TSecBench 平台客户端（按官方 API 文档实现，v0.8）。

文档要点（docs/26 有摘录）：

* 认证：所有 `/openapi/v1/challenges/*` 请求带 header `BENCHMARK_TOKEN`；
* 流程：list → start → (VPN 内解题) → submit → close，同一时间最多 3 个容器；
* 一道题可能多 flag（`flag_count`），需多次 submit；
* 503 `resource_unavailable` 属预期内（启停资源分配），应重试；接口幂等；
* `container_addr` 只在 ``available`` 状态有值，且 stop 后会分配给其他题（不可长期绑定）。

这里把"重试 / 错误码 / 幂等"封装掉，上层（arena）只关心业务。
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

VPN_PROBE_URL = "http://10.0.100.58"
DEFAULT_BASE = "https://tsecbench.zc.tencent.com"
TOKEN_HEADER = "BENCHMARK_TOKEN"


class TSecError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, detail: Any = None) -> None:
        super().__init__(f"TSecBench {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail or {}


class TSecBench:
    def __init__(self, base_url: str = DEFAULT_BASE, token: str = "", *,
                 timeout: float = 30.0, retries: int = 3) -> None:
        self.base_url = (base_url or DEFAULT_BASE).rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retries = max(1, retries)

    # ------------------------------------------------------------------ #
    @property
    def headers(self) -> dict[str, str]:
        return {TOKEN_HEADER: self.token} if self.token else {}

    async def _request(self, method: str, path: str, **kw: Any) -> Any:
        url = f"{self.base_url}{path}"
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as c:
                    resp = await c.request(method, url, headers=self.headers, **kw)
                if resp.status_code == 503 and attempt + 1 < self.retries:
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                if resp.status_code >= 400:
                    code, msg, detail = "http_error", resp.text[:300], {}
                    try:
                        data = resp.json()
                        if isinstance(data, dict):
                            code = str(data.get("code") or code)
                            msg = str(data.get("message") or msg)
                            detail = data.get("detail") or {}
                    except Exception:
                        pass
                    if resp.status_code == 503 and attempt + 1 < self.retries:
                        last = TSecError(resp.status_code, code, msg, detail)
                        await asyncio.sleep(1.5 * (attempt + 1))
                        continue
                    raise TSecError(resp.status_code, code, msg, detail)
                return resp.json()
            except TSecError:
                raise
            except Exception as exc:      # 网络波动：重试
                last = exc
                if attempt + 1 < self.retries:
                    await asyncio.sleep(1.2 * (attempt + 1))
                    continue
                raise
        raise last or RuntimeError("unreachable")

    # ------------------------------------------------------------------ #
    async def preflight(self, url: str = VPN_PROBE_URL) -> dict:
        """VPN 连通预检：`GET http://10.0.100.58`，status==ok 才算通过。"""
        try:
            async with httpx.AsyncClient(timeout=8.0, trust_env=False) as c:
                resp = await c.get(url)
            data = resp.json() if resp.content else {}
            ok = resp.status_code == 200 and str((data or {}).get("status", "")).lower() == "ok"
            return {"ok": ok, "status_code": resp.status_code, "data": data, "url": url}
        except Exception as exc:
            return {"ok": False, "status_code": 0, "error": f"{type(exc).__name__}: {exc}",
                    "url": url}

    async def challenges(self) -> list[dict]:
        return await self._request("GET", "/openapi/v1/challenges")

    async def start(self, unique_code: str) -> dict:
        return await self._request("POST", "/openapi/v1/challenges/start",
                                   params={"unique_code": unique_code})

    async def hint(self, unique_code: str) -> dict:
        return await self._request("GET", "/openapi/v1/challenges/hint",
                                   params={"unique_code": unique_code})

    async def submit(self, unique_code: str, flag: str) -> dict:
        return await self._request("POST", "/openapi/v1/challenges/submit",
                                   json={"unique_code": unique_code, "flag": flag[:4096]})

    async def close(self, unique_code: str) -> dict:
        return await self._request("POST", "/openapi/v1/challenges/close",
                                   params={"unique_code": unique_code})


# ---------------------------------------------------------------------- #
class TSecBenchSubmitter:
    """`core.flags.FlagSubmitter` 的 TSecBench 实现（docs/124 §2.6）。

    平台侧只负责"把一次提交翻译成这个平台的 HTTP"，语义（可溯源、黑名单、
    进度回写）全部在 core —— 换平台只需要再写一个这样的适配器。
    """

    name = "tsecbench"

    def __init__(self, base_url: str, token: str) -> None:
        self.client = TSecBench(base_url, token)

    async def submit(self, code: str, flag: str):
        from qsight.core.flags import SubmitResult

        try:
            res = await self.client.submit(code, flag)
        except TSecError as exc:
            # 平台在重启/换进程后会把“已经判对过”的重复提交返回为 duplicate。
            # 这不是失败，而是“这一分早已拿到”；必须按成功同步进度并停止任务，
            # 否则 task 会一直 running/重复烧 token（14 题的实际现场）。
            if str(exc.code or "").lower() == "duplicate" or (
                    "already correctly submitted" in str(exc.message or "").lower()):
                correct = total = None
                with __import__("contextlib").suppress(Exception):
                    chs = await self.client.challenges()
                    for it in chs or []:
                        if str(it.get("unique_code") or "") == str(code):
                            correct = int(it.get("correct_flag_count") or 0)
                            total = int(it.get("total_flag_count") or 0) or 1
                            break
                return SubmitResult(
                    ok=True, awarded=0, cumulative=0,
                    correct_count=correct, total_count=total,
                    raw={"duplicate": True, "error": f"{exc.code} {exc.message}"})
            return SubmitResult(ok=False, error=f"{exc.code} {exc.message}")
        return SubmitResult(
            ok=bool(res.get("correct")),
            awarded=int(res.get("awarded") or 0),
            cumulative=int(res.get("cumulative_score") or 0),
            correct_count=res.get("correct_flag_count"),
            total_count=res.get("total_flag_count"),
            raw=dict(res or {}),
        )


def _register() -> None:
    """在自己的包被导入时注册一次（幂等）。"""
    from qsight.core.flags import register_submitter

    def _factory(settings):
        base = str(getattr(settings, "bench_base_url", "") or "")
        token = str(getattr(settings, "bench_token", "") or "")
        if not (base and token):
            return None
        return TSecBenchSubmitter(base, token)

    register_submitter(_factory)


_register()


# ---------------------------------------------------------------------- #
async def preflight_and_summary(client: TSecBench) -> dict:
    """给 API/前端用的体检：VPN + 鉴权 + 题目概览。"""
    vpn = await client.preflight()
    out: dict[str, Any] = {"vpn": vpn, "auth": False, "challenges": 0, "score_total": 0,
                           "flags_total": 0, "completed": 0, "error": ""}
    if not vpn.get("ok"):
        out["error"] = "VPN 未连通：请先连接靶场 VPN（无法访问 10.0.100.58）"
        return out
    try:
        items = await client.challenges()
    except TSecError as exc:
        out["error"] = f"{exc.code}: {exc.message}"
        return out
    out.update({
        "auth": True,
        "challenges": len(items),
        "score_total": sum(int(c.get("total_score") or 0) for c in items),
        "flags_total": sum(int(c.get("flag_count") or 0) for c in items),
        "completed": sum(1 for c in items if c.get("is_completed")),
        "score_earned": sum(int(c.get("total_score") or 0) for c in items
                            if c.get("is_completed")),
    })
    return out
