"""任务级请求台账（跨 worker 共享的"这个请求打过没有"）。

**为什么需要它**：worker 子图是 `Send` 扇出的，一条意图一个实例，各自在
`ctx.extra` 里记自己的请求计数。同一个任务里 A worker 打过的 URL，B worker
完全不知道 —— 实测三题里 35%~51% 的出网请求是完全重复的。

**设计底线（不限制模型）**：

* 台账只提供**事实**（这请求什么时候打过、结果长什么样）和**复用**（省一次出网）；
* `force=True` 永远放行，非幂等方法（POST/PUT/DELETE）默认不复用；
* 命中台账时把"上次结果摘要 + 怎么取全文 + 怎么强制重发"一起给出来，
  决策权仍在模型手里。

台账同时落库到 `exchanges.request_sig`（冷启动后第一次访问该签名时回填），
所以"跨进程重启"也有效。
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

#: 幂等方法才做"直接复用"，因为它们的响应与请求次数无关。
IDEMPOTENT = frozenset({"GET", "HEAD", "OPTIONS"})

_DEFAULT_TTL = 120.0
_MAX_ENTRIES = 4000
_MAX_TASKS = 64


def make_sig(method: str, url: str, body: str = "", *, session: str = "") -> str:
    """请求签名：方法 + 完整 URL + body + 会话指纹。

    `session` 带 Cookie 状态：登录前后是不同签名，所以登录成功后不会误命中旧响应。
    """
    raw = f"{(method or 'GET').upper()}|{url}|{(body or '')[:400]}|{session[:200]}"
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def session_fp(cookies: dict[str, str] | None, extra: str = "") -> str:
    """把 cookie jar（+ 凭据标记）压成一个短指纹。"""
    jar = "&".join(f"{k}={v}" for k, v in sorted((cookies or {}).items()))
    return hashlib.sha1((jar + "|" + extra).encode("utf-8", "replace")).hexdigest()[:12]


@dataclass(slots=True)
class Entry:
    sig: str
    exchange_id: int
    status: int
    summary: str
    size: int
    ms: int
    at: float
    hits: int = 0

    def age(self) -> int:
        return max(0, int(time.time() - self.at))


class RequestLedger:
    """单任务的台账：有界 LRU + TTL。进程内共享，线程安全。"""

    def __init__(self, task_id: str, *, ttl_s: float = _DEFAULT_TTL,
                 max_entries: int = _MAX_ENTRIES) -> None:
        self.task_id = task_id
        self.ttl_s = float(ttl_s)
        self.max_entries = int(max_entries)
        self._d: OrderedDict[str, Entry] = OrderedDict()
        self._lock = threading.Lock()
        self.saved_requests = 0        # 命中且未出网的次数（省下来的请求）
        self.real_requests = 0

    def get(self, sig: str) -> Entry | None:
        with self._lock:
            e = self._d.get(sig)
            if not e:
                return None
            if self.ttl_s > 0 and (time.time() - e.at) > self.ttl_s:
                self._d.pop(sig, None)
                return None
            self._d.move_to_end(sig)
            e.hits += 1
            return e

    def put(self, sig: str, *, exchange_id: int, status: int, summary: str,
            size: int = 0, ms: int = 0) -> None:
        with self._lock:
            self._d[sig] = Entry(sig=sig, exchange_id=int(exchange_id or 0),
                                 status=int(status or 0), summary=summary[:400],
                                 size=int(size or 0), ms=int(ms or 0), at=time.time())
            self._d.move_to_end(sig)
            while len(self._d) > self.max_entries:
                self._d.popitem(last=False)

    def note_saved(self) -> None:
        with self._lock:
            self.saved_requests += 1

    def note_real(self) -> None:
        with self._lock:
            self.real_requests += 1

    def stats(self) -> dict:
        with self._lock:
            return {"entries": len(self._d), "saved": self.saved_requests,
                    "real": self.real_requests, "ttl_s": self.ttl_s}


_registry: OrderedDict[str, RequestLedger] = OrderedDict()
_reg_lock = threading.Lock()


def for_task(task_id: str, *, ttl_s: float | None = None) -> RequestLedger:
    """取（或建）某任务的台账。超过 64 个任务时淘汰最久未用的一个。"""
    key = str(task_id or "-")
    with _reg_lock:
        led = _registry.get(key)
        if led is None:
            led = RequestLedger(key, ttl_s=_DEFAULT_TTL if ttl_s is None else ttl_s)
            _registry[key] = led
        _registry.move_to_end(key)
        while len(_registry) > _MAX_TASKS:
            _registry.popitem(last=False)
        return led


def reset(task_id: str | None = None) -> None:
    """测试用：清掉某个（或全部）任务台账。"""
    with _reg_lock:
        if task_id is None:
            _registry.clear()
        else:
            _registry.pop(str(task_id), None)
