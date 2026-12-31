"""LLM 调用记录（v0.7）。

每次真正调用模型都写一行 `llm_records`：谁调的（role/role_detail/purpose）、用哪个模型、
耗时、token、成败、请求/响应摘录。`/api/llm/records*` 与可观测页面都读这张表，
因此"模型到底做了什么"是可审计的，而不是只留在日志里。

`role` 保持粗粒度调用方（worker/planner/retester/...）不变，兼容历史 KPI；
`role_detail` 记录 worker 内的真实子角色（verifier/chain_owner/source_auditor/
exploit_builder/browser_client 等），用于更细粒度的成本归因。旧数据的
`role_detail` 为空字符串，仍按 `role` 正常参与统计。

设计约束：
- 记录失败绝不影响主流程（best effort，写库异常吞掉并记 audit）。
- 请求/响应只存摘录（默认 4000 字符），避免把整份流量塞进库。
- 不记录 API Key：只存 provider/model 名。
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import time
import asyncio
from typing import Any

log = logging.getLogger("qsight.llm")

EXCERPT = 24000   # 8000 会把 planner 的后半段上下文截掉（"块到底进没进去"就看不出来）

_LLM_SEMS: dict[tuple[int, int], asyncio.Semaphore] = {}


def _llm_semaphore() -> asyncio.Semaphore:
    """进程内 LLM 并发闸：避免 3 个任务 × 多 worker/planner/judge 同时把网关打 500。"""
    limit = max(1, int(os.environ.get("QS_LLM_MAX_CONCURRENCY", "8") or 8))
    key = (id(asyncio.get_running_loop()), limit)
    sem = _LLM_SEMS.get(key)
    if sem is None:
        sem = asyncio.Semaphore(limit)
        _LLM_SEMS[key] = sem
    return sem


# --------------------------------------------------------------------------- #
# 元数据提取
# --------------------------------------------------------------------------- #
def model_meta(model: Any, meta: dict | None = None) -> tuple[str, str]:
    """返回 (provider, model)。优先用调用方传入的 meta，其次读模型对象属性。"""
    m = dict(meta or {})
    provider = str(m.get("provider") or "")
    name = str(m.get("model") or m.get("name") or "")
    if not provider:
        provider = str(getattr(model, "_llm_type", "") or getattr(model, "provider", "") or "")
        # OpenAI 兼容网关统一报 openai-chat，按 base_url 还原成真实厂商，便于 /ops 归因
        if provider in {"openai-chat", "openai"}:
            base = str(getattr(model, "openai_api_base", "") or "").lower()
            for key in ("deepseek", "siliconflow", "moonshot", "dashscope", "openrouter",
                        "groq", "together"):
                if key in base:
                    provider = key
                    break
    for attr in ("model_name", "model", "model_id"):
        if name:
            break
        v = getattr(model, attr, "")
        if isinstance(v, str) and v:
            name = v
    return provider[:64], name[:128]


def _usage(resp: Any) -> tuple[int, int]:
    """从 AIMessage 上取 (prompt_tokens, completion_tokens)。"""
    um = getattr(resp, "usage_metadata", None) or {}
    if isinstance(um, dict) and um:
        return (int(um.get("input_tokens") or 0), int(um.get("output_tokens") or 0))
    rm = getattr(resp, "response_metadata", None) or {}
    tok = (rm or {}).get("token_usage") or (rm or {}).get("usage") or {}
    if isinstance(tok, dict):
        return (int(tok.get("prompt_tokens") or 0), int(tok.get("completion_tokens") or 0))
    return (0, 0)


def _text_of(messages: Any) -> str:
    """把 messages 压成一段可读文本（只取最后两条，够定位）。"""
    if isinstance(messages, str):
        return messages
    parts: list[str] = []
    for msg in list(messages or [])[-2:]:
        role = getattr(msg, "type", None) or msg.__class__.__name__
        content = getattr(msg, "content", "")
        if isinstance(content, list):
            content = " ".join(str(c.get("text", c)) if isinstance(c, dict) else str(c)
                               for c in content)
        parts.append(f"[{role}] {content}")
    return "\n".join(parts)


# --------------------------------------------------------------------------- #
# 写
# --------------------------------------------------------------------------- #
async def record(store: Any, *, task_id: str = "", role: str = "", purpose: str = "",
                 provider: str = "", model: str = "", prompt_chars: int = 0,
                 reply_chars: int = 0, prompt_tokens: int = 0, completion_tokens: int = 0,
                 latency_ms: int = 0, ok: bool = True, error: str = "",
                 request: str = "", response: str = "", intent_id: int = 0,
                 finish_reason: str = "", max_tokens: int = 0,
                 role_detail: str = "") -> int:
    if store is None:
        return 0
    try:
        cur = await store.db.execute(
            "INSERT INTO llm_records(ts,task_id,intent_id,role,role_detail,purpose,provider,model,"
            "prompt_chars,reply_chars,prompt_tokens,completion_tokens,latency_ms,ok,error,"
            "request,response,finish_reason,max_tokens) "
            "VALUES(strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (task_id, int(intent_id or 0), role, str(role_detail or "")[:64], purpose,
             provider, model, int(prompt_chars),
             int(reply_chars), int(prompt_tokens), int(completion_tokens), int(latency_ms),
             1 if ok else 0, (error or "")[:500], request[:EXCERPT], response[:EXCERPT],
             (finish_reason or "")[:32], int(max_tokens or 0)),
        )
        await store.db.commit()
        return int(cur.lastrowid or 0)
    except Exception:  # 记录永远不能拖垮调用
        return 0


def cap_tokens(model: Any, max_tokens: int) -> Any:
    """给模型绑一个**单次输出**上限（不改温度/其它参数）。

    实测（5062 次调用）：worker 平均输出 349 tokens、p50 延迟 2.25s（≈155 tok/s，
    模型本身不慢）；planner 平均输出 **6631 tokens**、p50 延迟 **55s**、最坏 17568
    tokens / 199s。也就是说"平均 8.3s/次"这个数字是被 planner 拉出来的，
    而 planner 慢的唯一原因是我们让它一次写 6000+ token 的 JSON —— 不是模型限速。
    """
    try:
        n = int(max_tokens)
    except Exception:
        return model
    if n <= 0:
        return model
    with contextlib.suppress(Exception):
        return model.bind(max_tokens=n)
    return model


def is_upstream_error(exc: BaseException) -> bool:
    """判断异常是否更像 LLM 上游/网络错误，而不是任务逻辑或 schema 错误。"""
    name = type(exc).__name__
    msg = str(exc).lower()
    if name in {"TimeoutError", "ReadTimeout", "ConnectError", "APIConnectionError",
                "APITimeoutError", "RemoteProtocolError", "InternalServerError",
                "ServiceUnavailableError", "RateLimitError", "OverloadedError"}:
        return True
    return any(k in msg for k in (
        "upstream error", "do_request_failed", "api timeout", "request timed out",
        "rate limit", "overloaded", "temporarily unavailable", "connection reset",
        "server error", "502", "503", "504", "429"))


async def call_model(model: Any, messages: Any, store: Any = None, *, task_id: str = "",
                     role: str = "", role_detail: str = "", purpose: str = "",
                     meta: dict | None = None,
                     timeout_s: float | None = None, intent_id: int = 0) -> Any:
    """调用模型并落记录。返回值与 `model.ainvoke` 一致；异常原样抛出（但先记录）。

    对**超时/网络抖动**自动重试一次：长上下文下 DeepSeek 偶尔 120s 不返回，
    直接让整个任务 failed 不划算。
    """
    provider, name = model_meta(model, meta)
    req = _text_of(messages)
    attempt = 0
    # 单次调用的**总时长**上限（docs/122 P2-8）：超时类错误只重试一次，
    # 且总耗时不超过 1.6×timeout。旧行为是"240s × 最多 3 次 = 12 分钟做完一个决策"，
    # 而这条决策的产出通常只是"再试同一个请求"—— 长尾直接吃掉整轮的墙钟。
    deadline = (time.perf_counter() + float(timeout_s) * 1.6) if timeout_s else None
    while True:
        attempt += 1
        t0 = time.perf_counter()
        try:
            async with _llm_semaphore():
                if timeout_s:
                    resp = await asyncio.wait_for(model.ainvoke(messages), timeout=timeout_s)
                else:
                    resp = await model.ainvoke(messages)
            break
        except Exception as exc:
            err_name = type(exc).__name__
            msg = str(exc).lower()
            # 分类重试：网络类、限流(429)、5xx、上游忙，都值得退避重试；
            # 参数错误/鉴权失败/余额不足重试没用，直接抛。
            retryable = err_name in {"TimeoutError", "ReadTimeout", "ConnectError",
                                     "APIConnectionError", "APITimeoutError",
                                     "RemoteProtocolError", "InternalServerError",
                                     "ServiceUnavailableError", "RateLimitError",
                                     "APIStatusError", "OverloadedError"}
            if not retryable:
                retryable = any(k in msg for k in (
                    "429", "rate limit", "overloaded", "timeout", "timed out",
                    "502", "503", "504", "temporarily unavailable", "connection reset",
                    "upstream", "server error"))
            # 额度/鉴权类错误重试没有意义，立刻抛（并让上层停整轮，别继续烧）
            quota_dead = any(k in msg for k in (
                "quota_exhausted", "api_user_token_limit_exceeded", "额度已用尽",
                "insufficient balance", "quota", "billing"))
            non_retry = quota_dead or any(k in msg for k in (
                "invalid api key", "unauthorized", "401",
                "400", "invalid_request", "context length"))
            if non_retry:
                retryable = False
            await record(store, task_id=task_id, intent_id=intent_id, role=role,
                         role_detail=role_detail, purpose=purpose, provider=provider,
                         model=name, prompt_chars=len(req),
                         latency_ms=int((time.perf_counter() - t0) * 1000), ok=False,
                         error=f"{err_name}: {exc}", request=req)
            # 超时最多 2 次、上游 5xx/限流最多 4 次（指数退避），
            # 但总耗时不超出 deadline，避免单次决策拖垮整个时间片。
            _timeout_err = err_name in {"TimeoutError", "APITimeoutError", "ReadTimeout"} \
                or "timed out" in msg or "timeout" in msg
            _attempts = 2 if _timeout_err else 4
            _left = (deadline - time.perf_counter()) if deadline else 1e9
            if retryable and attempt < _attempts and _left > 5:
                backoff = min(2.0 * (2 ** (attempt - 1)), max(1.0, _left - 1))
                log.warning("LLM %s 第 %d 次失败（%s），%.0fs 后重试",
                            role or "call", attempt, err_name, backoff)
                await asyncio.sleep(backoff)
                continue
            raise
    pt, ct = _usage(resp)
    reply = str(getattr(resp, "content", "") or "")
    rm = getattr(resp, "response_metadata", None) or {}
    await record(store, task_id=task_id, intent_id=intent_id, role=role,
                 role_detail=role_detail, purpose=purpose,
                 provider=provider,
                 model=name, prompt_chars=len(req), reply_chars=len(reply),
                 prompt_tokens=pt, completion_tokens=ct,
                 latency_ms=int((time.perf_counter() - t0) * 1000), ok=True,
                 request=req, response=reply,
                 finish_reason=str(rm.get("finish_reason") or ""),
                 max_tokens=int((rm.get("token_usage") or {}).get("max_tokens")
                                or getattr(model, "max_tokens", 0) or 0))
    return resp


def _chunk_text(chunk: Any) -> str:
    """取流式 chunk 中的可见文本（兼容 string / content blocks）。"""
    content = getattr(chunk, "content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out: list[str] = []
        for block in content:
            if isinstance(block, str):
                out.append(block)
            elif isinstance(block, dict) and block.get("type") in {"text", "text_delta"}:
                out.append(str(block.get("text") or block.get("content") or ""))
        return "".join(out)
    return str(content or "")


def _tool_calls_of(chunk: Any) -> list[dict]:
    """从聚合后的 AIMessageChunk 恢复完整 tool_calls（某些 provider 只填 tool_call_chunks）。"""
    raw = list(getattr(chunk, "tool_calls", None) or [])
    if raw:
        out: list[dict] = []
        for i, tc in enumerate(raw):
            if not isinstance(tc, dict):
                continue
            args = tc.get("args")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:                    # noqa: BLE001
                    args = {"_raw": args}
            out.append({"name": str(tc.get("name") or ""), "args": args if isinstance(args, dict) else {},
                        "id": str(tc.get("id") or f"call_{i}")})
        return out
    parts = list(getattr(chunk, "tool_call_chunks", None) or [])
    if not parts:
        return []
    by_idx: dict[int, dict[str, Any]] = {}
    for i, part in enumerate(parts):
        if not isinstance(part, dict):
            continue
        idx = part.get("index")
        try:
            idx = int(idx) if idx is not None else i
        except (TypeError, ValueError):
            idx = i
        slot = by_idx.setdefault(idx, {"name": "", "args": "", "id": ""})
        if part.get("name"):
            slot["name"] = str(part["name"])
        if part.get("args"):
            slot["args"] += str(part["args"])
        if part.get("id"):
            slot["id"] = str(part["id"])
    out = []
    for idx in sorted(by_idx):
        slot = by_idx[idx]
        args_text = slot.get("args") or ""
        if isinstance(args_text, dict):
            args = args_text
        else:
            try:
                args = json.loads(args_text) if args_text else {}
            except Exception:                        # noqa: BLE001
                args = {"_raw": args_text}
        if slot.get("name"):
            out.append({"name": slot["name"], "args": args if isinstance(args, dict) else {},
                        "id": slot.get("id") or f"call_{idx}"})
    return out


async def stream_model(model: Any, messages: Any, store: Any = None, *, task_id: str = "",
                       role: str = "", role_detail: str = "", purpose: str = "",
                       meta: dict | None = None,
                       timeout_s: float | None = None, intent_id: int = 0,
                       on_delta: Any = None) -> Any:
    """流式调用模型并落一条 llm_records；返回聚合后的 AIMessageChunk。

    - 与 ``call_model`` 共用进程级 LLM semaphore；
    - 只在首 token 前使用 provider 自带重试/故障转移，发出 delta 后不再重试，
      避免同一段文本被重复输出；
    - 取消（用户停止）向上抛 ``CancelledError``，不记成错误；其他异常记 ok=0；
    - 不改变模型的温度/max_tokens 等绑定参数（调用方传 bind_tools 后的 model）。
    """
    provider, name = model_meta(model, meta)
    req = _text_of(messages)
    t0 = time.perf_counter()
    parts: list[str] = []
    agg: Any = None
    emitted = False

    async def _emit(text: str) -> None:
        nonlocal emitted
        if not text:
            return
        parts.append(text)
        emitted = True
        if on_delta is not None:
            res = on_delta(text)
            if hasattr(res, "__await__"):
                await res

    # 没有 astream 的测试桩/旧模型：回落到 call_model，一次性吐全文。
    if not callable(getattr(model, "astream", None)):
        resp = await call_model(model, messages, store, task_id=task_id, role=role,
                                role_detail=role_detail,
                                purpose=purpose, meta=meta, timeout_s=timeout_s,
                                intent_id=intent_id)
        txt = _chunk_text(resp)
        await _emit(txt)
        return resp

    try:
        cm = _llm_semaphore()
        async with cm:
            if timeout_s:
                # Python 3.11+；超时向上抛 TimeoutError，由调用方/记录分支处理。
                async with asyncio.timeout(float(timeout_s)):
                    async for chunk in model.astream(messages):
                        try:
                            agg = chunk if agg is None else agg + chunk
                        except TypeError:
                            # 非 AIMessageChunk 的极简测试桩：至少保留文本
                            agg = chunk if agg is None else agg
                        await _emit(_chunk_text(chunk))
            else:
                async for chunk in model.astream(messages):
                    try:
                        agg = chunk if agg is None else agg + chunk
                    except TypeError:
                        agg = chunk if agg is None else agg
                    await _emit(_chunk_text(chunk))
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        await record(store, task_id=task_id, intent_id=int(intent_id or 0), role=role,
                     role_detail=role_detail,
                     purpose=purpose, provider=provider, model=name,
                     prompt_chars=len(req), reply_chars=len("".join(parts)),
                     latency_ms=int((time.perf_counter() - t0) * 1000), ok=False,
                     error=f"{type(exc).__name__}: {exc}", request=req,
                     response="".join(parts))
        raise

    if agg is None:
        # 空流不是“成功回答”；给调用方一个可识别的错误。
        raise RuntimeError("model.astream 未返回任何 chunk")
    if not emitted:
        # 某些桩只返回完整 AIMessageChunk 而不逐块给正文；补发整段，保证前端不空。
        txt = _chunk_text(agg)
        if txt:
            await _emit(txt)
    reply = "".join(parts)
    pt, ct = _usage(agg)
    rm = getattr(agg, "response_metadata", None) or {}
    finish_reason = str(rm.get("finish_reason") or "")
    await record(store, task_id=task_id, intent_id=int(intent_id or 0), role=role,
                 role_detail=role_detail,
                 purpose=purpose, provider=provider, model=name,
                 prompt_chars=len(req), reply_chars=len(reply),
                 prompt_tokens=pt, completion_tokens=ct,
                 latency_ms=int((time.perf_counter() - t0) * 1000), ok=True,
                 request=req, response=reply, finish_reason=finish_reason)
    return agg


# --------------------------------------------------------------------------- #
# 读
# --------------------------------------------------------------------------- #
async def list_records(store: Any, *, task_id: str = "", role: str = "",
                       role_detail: str = "", model: str = "",
                       ok: int | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
    sql = "SELECT * FROM llm_records WHERE 1=1"
    args: list[Any] = []
    if task_id:
        sql += " AND task_id=?"
        args.append(task_id)
    if role:
        sql += " AND role=?"
        args.append(role)
    if role_detail:
        sql += " AND COALESCE(role_detail,'')=?"
        args.append(role_detail)
    if model:
        sql += " AND model=?"
        args.append(model)
    if ok is not None:
        sql += " AND ok=?"
        args.append(1 if ok else 0)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [max(1, min(limit, 500)), max(0, offset)]
    rows = await store._fetchall(sql, args)
    return [dict(r) for r in rows]


async def get_record(store: Any, rid: int) -> dict:
    row = await store._fetchone("SELECT * FROM llm_records WHERE id=?", (rid,))
    return dict(row) if row else {}


async def by_model(store: Any, *, task_id: str = "") -> list[dict]:
    sql = ("SELECT provider, model, COUNT(*) AS calls, SUM(ok=0) AS failures, "
           "SUM(prompt_tokens+completion_tokens) AS tokens, "
           "SUM(prompt_chars+reply_chars) AS chars, "
           "CAST(AVG(latency_ms) AS INTEGER) AS avg_ms, MAX(latency_ms) AS max_ms, "
           "MAX(ts) AS last_ts FROM llm_records")
    args: list[Any] = []
    if task_id:
        sql += " WHERE task_id=?"
        args.append(task_id)
    sql += " GROUP BY provider, model ORDER BY calls DESC"
    return [dict(r) for r in await store._fetchall(sql, args)]


async def by_task(store: Any, *, limit: int = 100) -> list[dict]:
    rows = await store._fetchall(
        "SELECT task_id, COUNT(*) AS calls, SUM(ok=0) AS failures, "
        "SUM(prompt_tokens+completion_tokens) AS tokens, "
        "CAST(AVG(latency_ms) AS INTEGER) AS avg_ms, MAX(ts) AS last_ts "
        "FROM llm_records GROUP BY task_id ORDER BY calls DESC LIMIT ?", (max(1, limit),))
    return [dict(r) for r in rows]


async def by_role(store: Any, *, task_id: str = "") -> list[dict]:
    sql = ("SELECT role, COUNT(*) AS calls, SUM(ok=0) AS failures, "
           "SUM(prompt_tokens+completion_tokens) AS tokens, "
           "CAST(AVG(latency_ms) AS INTEGER) AS avg_ms FROM llm_records")
    args: list[Any] = []
    if task_id:
        sql += " WHERE task_id=?"
        args.append(task_id)
    sql += " GROUP BY role ORDER BY calls DESC"
    return [dict(r) for r in await store._fetchall(sql, args)]


async def role_cost_breakdown(store: Any, task_id: str = "", *, role: str = "") -> list[dict]:
    """只读成本分组：按 ``role, role_detail`` 汇总 calls/tokens/平均 prompt/延迟。

    - 旧数据的 ``role_detail`` 为空（NULL 或 ''），归为 ``role_detail=''`` 分组，
      仍能被统计；不改变 ``role`` 字段原有含义。
    - ``task_id`` 可位置或关键字传入；留空统计全部任务。
    - ``role`` 可选，只统计某个粗粒度调用方（如 ``worker``）。
    """
    sql = ("SELECT COALESCE(role,'') AS role, COALESCE(role_detail,'') AS role_detail, "
           "COUNT(*) AS calls, SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END) AS failures, "
           "COALESCE(SUM(COALESCE(prompt_tokens,0)),0) AS prompt_tokens, "
           "COALESCE(SUM(COALESCE(completion_tokens,0)),0) AS completion_tokens, "
           "COALESCE(SUM(COALESCE(prompt_tokens,0)+COALESCE(completion_tokens,0)),0) AS tokens, "
           "COALESCE(CAST(AVG(COALESCE(prompt_tokens,0)) AS INTEGER),0) AS avg_prompt_tokens, "
           "COALESCE(CAST(AVG(COALESCE(prompt_chars,0)) AS INTEGER),0) AS avg_prompt_chars, "
           "COALESCE(CAST(AVG(COALESCE(latency_ms,0)) AS INTEGER),0) AS avg_ms, "
           "COALESCE(MAX(latency_ms),0) AS max_ms FROM llm_records WHERE 1=1")
    args: list[Any] = []
    if task_id:
        sql += " AND task_id=?"
        args.append(task_id)
    if role:
        sql += " AND role=?"
        args.append(role)
    sql += (" GROUP BY COALESCE(role,''), COALESCE(role_detail,'')"
            " ORDER BY calls DESC, role, role_detail")
    return [dict(r) for r in await store._fetchall(sql, args)]


async def summary(store: Any, *, task_id: str = "") -> dict:
    where = " WHERE task_id=?" if task_id else ""
    args = (task_id,) if task_id else ()
    row = await store._fetchone(
        "SELECT COUNT(*) AS calls, SUM(ok=0) AS failures, "
        "SUM(prompt_tokens) AS prompt_tokens, SUM(completion_tokens) AS completion_tokens, "
        "CAST(AVG(latency_ms) AS INTEGER) AS avg_ms" + " FROM llm_records" + where, args)
    d = dict(row) if row else {}
    calls = int(d.get("calls") or 0)
    return {"calls": calls, "failures": int(d.get("failures") or 0),
            "prompt_tokens": int(d.get("prompt_tokens") or 0),
            "completion_tokens": int(d.get("completion_tokens") or 0),
            "total_tokens": int(d.get("prompt_tokens") or 0) + int(d.get("completion_tokens") or 0),
            "avg_ms": int(d.get("avg_ms") or 0),
            "success_rate": round((calls - int(d.get("failures") or 0)) / calls, 4) if calls else 1.0}


async def prune(store: Any, keep: int = 20000) -> int:
    row = await store._fetchone("SELECT COUNT(*) AS n FROM llm_records")
    total = int((row or {})["n"]) if row else 0
    if total <= keep:
        return 0
    await store._exec(
        "DELETE FROM llm_records WHERE id IN (SELECT id FROM llm_records "
        "ORDER BY id ASC LIMIT ?)", (total - keep,))
    return total - keep


def dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False)
