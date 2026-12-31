"""带外回连的**状态**（docs/124 §2.6）。

命中记录原来住在 `api/routes/oast.py` 里 —— 于是 `core/tools.py`（工具层）
必须 `from qsight.api.routes.oast import HITS` 才能读回连，形成"低层依赖路由层"。
状态跟着**能力**走，路由层只负责把 HTTP 请求翻译成一次 `record()`。

进程内存储：重启即清空。评测/单轮测试里够用；要跨重启保留的话，
挂到 store 上反而会让"回连"变成需要维护的持久状态，得不偿失。
"""

from __future__ import annotations

import time
import uuid
from collections import defaultdict
from typing import Any

#: 自检端点返回的固定标记串（`core/callback.selfcheck` 用它确认对端是本服务）
PREFLIGHT_MARK = "qsight-oast"

#: token -> [ {ts, method, path, ua, body} ]
HITS: dict[str, list[dict[str, Any]]] = defaultdict(list)

#: 单个 token 保留的最大命中条数（防被打爆内存）
MAX_HITS = 200


def new_token() -> str:
    """分配一个回连令牌并清空它的历史。"""
    token = uuid.uuid4().hex[:12]
    HITS[token] = []
    return token


def record(token: str, *, method: str, url: str, ua: str = "", body: str = "") -> None:
    """记一次命中。路由层与自检端点共用这一条写入口。"""
    key = str(token or "")[:64] or "-"
    bucket = HITS[key]
    bucket.append({
        "ts": time.strftime("%H:%M:%S"),
        "method": str(method or "")[:10],
        "path": str(url or "")[:400],
        "ua": str(ua or "")[:200],
        "body": str(body or "")[:2000],
    })
    if len(bucket) > MAX_HITS:
        del bucket[:-MAX_HITS]


def hits_of(token: str) -> list[dict[str, Any]]:
    return HITS.get(str(token or "")[:64], [])


def clear(token: str) -> None:
    HITS.pop(str(token or "")[:64], None)
