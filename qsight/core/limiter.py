"""请求限流器：滚动窗口（每秒 / 每分钟），参考 ARTEX 的 request_limiter.go。

为什么要它：并发探测很容易在几十毫秒内向目标打几十个请求，
轻则触发 WAF 全站封禁，重则把靶/测试环境打挂，之后整轮都白跑。

设计：
* 双窗口（1s / 60s），滑动计数；
* 超限时**排队等待**，不抛错——探测本身不该因为限流失败；
* 每个 host 一份（不同目标互不影响）；
* 统计超限次数，供可观测页面查看。
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from urllib.parse import urlsplit


class HostLimiter:
    def __init__(self, per_sec: int, per_min: int) -> None:
        self.per_sec = max(1, int(per_sec))
        self.per_min = max(self.per_sec, int(per_min))
        self._sec: deque[float] = deque()
        self._min: deque[float] = deque()
        self._lock = asyncio.Lock()
        self.waited = 0          # 累计因为限流等待的次数
        self.waited_s = 0.0      # 累计等待秒数

    def _lock_for_loop(self) -> asyncio.Lock:
        """锁按事件循环懒绑定：进程级限流器会跨测试/多 loop 复用，
        直接持有构造时的 Lock 会报 "bound to a different event loop"。"""
        loop = asyncio.get_running_loop()
        if getattr(self, "_loop", None) is not loop:
            self._lock = asyncio.Lock()
            self._loop = loop
        return self._lock

    async def acquire(self) -> None:
        async with self._lock_for_loop():
            while True:
                now = time.monotonic()
                while self._sec and now - self._sec[0] >= 1.0:
                    self._sec.popleft()
                while self._min and now - self._min[0] >= 60.0:
                    self._min.popleft()
                if len(self._sec) < self.per_sec and len(self._min) < self.per_min:
                    self._sec.append(now)
                    self._min.append(now)
                    return
                # 需要等：1s 窗口满就等到最早那条过期；否则等 1s 窗口里的空位
                if len(self._sec) >= self.per_sec:
                    delay = 1.0 - (now - self._sec[0])
                else:
                    delay = 60.0 - (now - self._min[0])
                delay = max(0.05, min(delay, 5.0))
                self.waited += 1
                self.waited_s += delay
                await asyncio.sleep(delay)


class LimiterRegistry:
    """按 host 分发限流器；同一个任务共享一份。"""

    def __init__(self, per_sec: int = 12, per_min: int = 240) -> None:
        self.per_sec = per_sec
        self.per_min = per_min
        self._by_host: dict[str, HostLimiter] = {}

    def for_host(self, host: str) -> HostLimiter:
        key = (host or "-").split(":")[0]
        if key not in self._by_host:
            self._by_host[key] = HostLimiter(self.per_sec, self.per_min)
        return self._by_host[key]

    def stats(self) -> dict:
        return {h: {"waited": l.waited, "waited_s": round(l.waited_s, 1)}
                for h, l in self._by_host.items() if l.waited}

# --------------------------------------------------------------------------- #
# 进程级注册表（B7）
#
# 原来限流器挂在 `ctx.extra` 上 → 每个任务一份。多个任务打同一台目标时，
# 实际速率 = 任务数 × 单任务限额（3 个任务 = 36 req/s），目标侧看到的是翻倍压力。
# 限流约束的是**目标**，不是任务，所以放到进程级、按 host 共享。
# 配置变化时用 sync() 就地调整，不丢历史窗口。
# --------------------------------------------------------------------------- #
class ProcessLimiter:
    """进程级限流：所有任务的同名 host 共用一个窗口。"""

    def __init__(self) -> None:
        self._reg = LimiterRegistry()

    def configure(self, per_sec: int, per_min: int) -> None:
        reg = self._reg
        if (reg.per_sec, reg.per_min) == (int(per_sec), int(per_min)):
            return
        new = LimiterRegistry(int(per_sec), int(per_min))
        # 保留已有 host 的窗口计数，避免调整配置瞬间"清零放行"
        for host, lim in reg._by_host.items():
            nl = new.for_host(host)
            nl._sec, nl._min = lim._sec, lim._min
            nl.waited, nl.waited_s = lim.waited, lim.waited_s
        self._reg = new

    def for_host(self, host: str) -> HostLimiter:
        return self._reg.for_host(host)

    async def acquire(self, key: str = "") -> None:
        """Acquire one slot for a URL or host key (process-wide, per host).

        All HTTP egress paths call this through the shared egress guard or
        their request helper, so multiple tasks targeting the same host share
        one sliding window instead of multiplying the configured rate.
        """
        host = self._host_of(key)
        await self.for_host(host).acquire()

    @staticmethod
    def _host_of(key: str) -> str:
        s = str(key or "").strip()
        if "://" in s:
            try:
                return str(urlsplit(s).hostname or "-")
            except Exception:
                return "-"
        # bare host / host:port / "bash"
        return s.split("/", 1)[0].split(":", 1)[0] or "-"

    def stats(self) -> dict:
        return self._reg.stats()


_process = ProcessLimiter()


def process_limiter(per_sec: int = 12, per_min: int = 240) -> ProcessLimiter:
    """取进程级限流器（首个调用方决定初始配置，后续调用会同步配置）。"""
    _process.configure(per_sec, per_min)
    return _process
