"""执行层：**手段分层与失败换轨**（docs/127 L4）。

实证：28 题用 `probe_many` 打了 56 次、748 个请求里 481 个 4xx —— 它把"批量"当默认手段，
而不是"读已有证据 → 定向验证 → 最后才批量"。工具没有代价标签，选择就只剩个人偏好。
"""

from __future__ import annotations

from typing import Any

#: 手段分层：0 = 读已有（几乎零成本），3 = 大批量（最容易白打）
TIERS: dict[str, int] = {
    "read_file": 0, "traffic_get": 0, "traffic_search": 0, "evidence_search": 0,
    "search_experience": 0, "list_assets": 0, "list_facts": 0, "fetch_output": 0,
    "grep_file": 0, "html_extract": 1, "discover_endpoints": 1, "harvest_frontend": 1,
    "decode_blob": 1, "tcp_probe": 2, "http_request": 2, "upload_file": 2,
    "probe_format": 2, "probe_variants": 3, "probe_many": 3, "http_scan": 3,
    "sqlmap_scan": 3, "port_scan": 3, "bash": 2,
}

#: 批量类工具（它们的"全 4xx"最值得换轨）
BULK = ("probe_many", "http_scan", "probe_variants")


def tiers_hint() -> str:
    """给模型看的一行"手段代价"（客观事实，不规定打法）。"""
    return ("- 手段有代价梯度：读已有证据（traffic_get/evidence_search/read_file）≈ 0；"
            "静态发现（discover_endpoints/harvest_frontend/html_extract）≈ 1；"
            "单点请求（http_request/upload_file/tcp_probe）≈ 2；"
            "批量（probe_many/http_scan/port_scan/sqlmap）≈ 3。"
            "先用够用的最省手段：批量只用来验证已经知道存在的面，不用来发现面。")


def _book(ctx: Any) -> dict:
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("bulk", {})
    return {}


def bulk_escalation(ctx: Any, tool: str, text: str) -> str:
    """批量工具连续打空 → 明确要求先取真实清单（换轨，而不是继续批量）。"""
    if tool not in BULK:
        return ""
    import re

    body = str(text or "")
    codes = [int(x) for x in re.findall(r"\b([1-5]\d{2})\b", body)]
    if not codes:
        return ""
    dead = [c for c in codes if 400 <= c < 500]
    book = _book(ctx)
    key = tool
    if len(dead) >= max(3, int(len(codes) * 0.8)):
        book[key] = int(book.get(key) or 0) + 1
    else:
        book[key] = 0
        return ""
    if int(book[key]) < 2:
        return ""
    book[key] = 0
    return ("\n\n[换轨] 连续两轮批量请求几乎全是 4xx —— 这不是在测试，是在猜。"
            "下一步先用 `discover_endpoints(url=入口页)` / `harvest_frontend` 拿到**真实路径清单**，"
            "再对清单里的每一条做单点验证（http_request）。")
