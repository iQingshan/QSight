"""重复请求的"重放"答复（docs/158）。

以前这里给的是 `deny/duplicate_request`：模型拿到的只有一句"别再发"，于是它要么换个
说法再发一遍，要么把这条当"工具坏了"另起一条意图 —— 两种都白烧一个回合（全库 88 次）。
现在直接把上次的实测响应递回去，让它能基于内容做下一步判断。
"""

from __future__ import annotations

import contextlib
from typing import Any


async def replay(store: Any, led: Any, sig: str, counts: dict, remembered: str) -> str:
    """返回"上次结果"答复；台账里查不到正文时只给摘要，绝不编造。"""
    prev = None
    with contextlib.suppress(Exception):
        prev = led.get(sig)
    if prev is None:
        with contextlib.suppress(Exception):
            from qsight.core import tools as _t

            prev = await _t._ledger_from_db(led, sig)
    body = ""
    with contextlib.suppress(Exception):
        if prev is not None:
            row = await store._fetchone(
                "SELECT status, substr(body,1,600) b FROM exchanges WHERE id=?",
                (int(prev.exchange_id),))
            if row:
                body = f"status {row['status']}；正文开头：\n{str(row['b'])[:600]}\n"
    return (f"[同一请求已执行 {int(counts.get(sig, 1)) - 1} 次 → 直接给上次结果，本次未出网]\n"
            + (f"上次结果：{remembered}\n" if remembered else "")
            + body
            + "同样的输入不会有不同的输出：\n"
              "  · 换**维度**才算出新东西：标识位（id/uid 相邻值）、身份（`credential_id`）、"
              "形状（JSON↔表单 / 类型）、方法（GET↔POST）；\n"
              "  · 同一入口要试 ≥2 个值时，用 `probe_matrix(url=..., param=\"id\", "
              "values=[\"1\",\"2\",\"3\"], identities=[0])` 一次跑完并直接给差异表；\n"
              "  · 确实要原样重发（看时序/状态变化）才带 `force=True`。")
