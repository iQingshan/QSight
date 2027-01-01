"""异步 job 的跟踪（docs/135 ②）。

实测 09 题：`POST /api/run` 上传后服务端要跑一次 300 秒的审计，模型的反应是
**原地轮询同一个 job**（单题 13–28 次），期间不干别的；17 次「上传 → 等 5 分钟 → 超时」
吃掉了 4 小时。根因不是慢，而是**"等待"没有当成状态来处理**。

这里做三件事，都不新增工具、不改平台协议：

1. `track()`：响应里出现 job id（`job_id` / `task_id` / `run_id` / `status: pending|running`）
   就登记成"在等服务端"，挂在 `task_memo["jobs"]`；
2. `clear()`：看到终态（success/done/failed/error）就从名单里去掉；
3. `advice()`：给规划层一段话 —— **这些 job 在等，先做别的**，并给出"回来取结果"的具体地址。
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from typing import Any

#: job id 的常见键名
_ID_KEYS = ("job_id", "jobid", "job", "task_id", "taskid", "run_id", "runid", "id")
#: 终态
_TERMINAL = ("success", "succeeded", "done", "finished", "complete", "completed",
             "failed", "error", "timeout", "cancelled", "canceled")
#: 非终态（在跑）
_RUNNING = ("pending", "running", "queued", "processing", "in_progress", "started",
            "accepted", "202")
#: 最多同时跟几个（防止内存/提示膨胀）
MAX_TRACK = 8
#: 同一个 job 被轮询超过这么多次就开始提醒"别干等"
POLL_NAG = 3


def _book(ctx: Any) -> dict:
    """job 账本统一挂在 `extra["task_memo"]["jobs"]` —— worker 与 planner 的 ctx
    是两类对象，只有 `extra` 这一层是共享的（`task_memo` 在 `_SHARED_KEYS` 里）。"""
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("task_memo", {}).setdefault("jobs", {})
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("jobs", {})
    return {}


def _json(text: str) -> dict:
    t = str(text or "").strip()
    start = t.find("{")
    if start < 0:
        return {}
    with contextlib.suppress(Exception):
        got = json.loads(t[start:t.rfind("}") + 1])
        return got if isinstance(got, dict) else {}
    return {}


def parse(text: str) -> tuple[str, str]:
    """从响应里取 (job_id, status)。取不到就是 ("", "")。

    只认**结构化证据**（JSON 里的句柄/状态、或 `"job_id": "…"` 这种显式字段），
    不在自由文本里猜词 —— 否则一个普通页面里的 "done" 就会被当成异步任务。
    """
    obj = _json(text)
    if obj:
        jid = ""
        for k in _ID_KEYS:
            v = obj.get(k)
            if isinstance(v, (str, int)) and str(v).strip():
                jid = str(v).strip()
                break
        st = str(obj.get("status") or obj.get("state") or "").strip().lower()
        if jid or st in _TERMINAL or st in _RUNNING:
            return jid, st
        return "", ""
    m = re.search(r'"(job_id|task_id|run_id)"\s*:\s*"([^"]{4,64})"', str(text or ""), re.I)
    if m:
        return m.group(2), ""
    return "", ""


def track(ctx: Any, url: str, text: str) -> str:
    """后置钩子：登记/更新 job 状态，返回要提醒模型的话（可能是空串）。"""
    jid, status = parse(text)
    if not jid and not status:
        return ""
    book = _book(ctx)
    if not isinstance(book, dict):
        return ""
    now = time.time()
    if jid:
        ent = book.setdefault(jid, {"url": str(url)[:200], "polls": 0, "first": now,
                                    "status": status, "done": False})
        ent["polls"] = int(ent.get("polls") or 0) + 1
        ent["status"] = status or ent.get("status") or ""
        ent["last"] = now
        if status in _TERMINAL:
            ent["done"] = True
            with contextlib.suppress(Exception):
                from qsight.core import blackboard as _bb
                from qsight.core.perception import _spawn

                _spawn(_bb.publish(
                    ctx.store, ctx.task_id,
                    f"读取 job {jid} 的终态结果（status={status}）并提取 flag",
                    priority=90, detail=f"job={jid}", managed=True,
                    payload_hint={"technique": "job_result",
                                  "object_ids": [f"job:{jid}"]}))
            book.pop(jid, None)
            return (f"\n\n[job 结束] `{jid}` 已是终态 `{status}` —— 结果就在返回里，"
                    "现在就该把 flag/数据取出来并 `submit_flag`，不要再上传同一份载荷。")
        if int(ent["polls"]) == POLL_NAG:
            return (f"\n\n[别干等 job] `{jid}` 还在 `{ent.get('status') or '运行中'}`，"
                    f"你已经轮询 {ent['polls']} 次。等待不是动作：\n"
                    "1) 先去做**不依赖它**的事（其它端点/其它入口/已有响应的深挖）；\n"
                    "2) 顺便自检你给它的回调地址（它真的能访问到、返回的 schema 对吗）；\n"
                    "3) 回来再取一次结果，别连续轮询同一个 id。")
        if len(book) > MAX_TRACK:
            for k in list(book)[:len(book) - MAX_TRACK]:
                book.pop(k, None)
        return ""
    # 只有 status 没有 id：多半是"服务端在跑但没有句柄"，提醒它去找句柄
    if status in _RUNNING:
        return ("\n\n[异步任务] 这个响应说明服务端**正在后台处理**，但你没拿到 job 句柄。"
                "先找句柄（响应头、返回体里的 id/url、列表接口），再谈轮询；"
                "没有句柄的等待是纯烧时间。")
    return ""


def advice(ctx: Any) -> str:
    """给规划层：还在等的 job 清单（客观事实 + 该做什么）。"""
    book = _book(ctx)
    if not isinstance(book, dict) or not book:
        return ""
    live = [(k, v) for k, v in book.items() if not v.get("done")]
    if not live:
        return ""
    items = []
    for jid, v in live[:MAX_TRACK]:
        items.append(f"  - `{jid}` status={v.get('status') or '?'} 轮询 {v.get('polls')} 次 "
                     f"url={str(v.get('url'))[:80]}")
    return ("## 在等服务端的异步 job（不要干等）\n" + "\n".join(items) +
            "\n**等待不是动作**：先推进不依赖它们的线索；只有拿到结果的那一刻才回来提取。"
            "轮询次数已经很多的 job，先检查你自己给它的回调地址/schema 是否正确。")
