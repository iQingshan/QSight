"""自动复测（P0-3）：finding 落库后立刻重放一次，把"结论"变成"可复现"。

问题：ARTEX 的复测器会对每个发现重新运行验证；我们的 `verify_finding` 存在但
**靠模型自愿调用** —— 342 个意图只留下 2 条 finding，最后一环是空的。

做法：不新建意图（意图权威归 planner），而是一条独立的协程：
1. 从 finding 的 evidence 里抽出可重放的请求（URL / 方法 / body / payload）；
2. **独立会话**：每次复测新建 ToolContext + 全新 HTTP 客户端（空 cookie jar）重打一次，
   不复用 worker 的共享连接池 / Cookie / 凭据 / 记忆 / 推理；
3. 比对「状态码 / 长度 / 关键串是否还在」，给出 verdict：reproduced / not_reproduced / unknown；
4. 写 retests 表 + 活动流，全程不打扰正在跑的 worker。

判定保守：只认"客观量一致"，不确定就写 unknown，不替模型下结论。

隔离契约（docs/319 / docs/320 续）：
- 复测只允许重放 `extract_request` 从 finding 证据里抽出的最小请求（method/url/body）；
  不带 worker 的 headers / Cookie / credential_id，也不读取 worker 的对话与推理；
- `ctx` 只作为任务级安全字段的来源（store/task_id/policy/settings/workdir，另加 TLS
  校验开关这个目标属性）；新上下文 intent_id=0、worker="retester"、extra 全新；
- 复测只记录 verdict，**不**自动把 finding 改写为 verified：机械重放证明不了正/负对照，
  verified 只能走 `verify_finding` 的 controls 门禁（docs/319）。verdict 语义不变。
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from typing import Any

from qsight.core import tls_native as _tls_native

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(https?://\S+)", re.I)
_PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_\-\[\]]{1,40})=")

#: 同一任务里并发复测的上限，避免把目标打爆
_SEM = asyncio.Semaphore(2)
_TASKS: set[asyncio.Task] = set()
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class _RetestSeed:
    """对 worker ctx 的安全快照：只保留任务级、非身份字段。

    `enqueue` 时立即拍快照，后台复测不再持有 worker 的 ToolContext/extra
    （共享 `_client`、task_memo/cookie_jar、凭据、推理都不在其中）。
    """

    __slots__ = ("store", "task_id", "policy", "settings", "workdir", "insecure")

    def __init__(self, store: Any, ctx: Any) -> None:
        self.store = store
        self.task_id = str(getattr(ctx, "task_id", "") or "")
        self.policy = getattr(ctx, "policy", None)
        self.settings = getattr(ctx, "settings", None)
        self.workdir = getattr(ctx, "workdir", ".")
        self.insecure = _is_insecure(ctx)


def _is_insecure(ctx: Any) -> bool:
    """只取 TLS 校验证书开关（目标属性），不取任何会话/身份状态。"""
    if ctx is None:
        return False
    if hasattr(ctx, "insecure"):
        return bool(getattr(ctx, "insecure"))
    extra = getattr(ctx, "extra", None)
    return isinstance(extra, dict) and bool(extra.get("_insecure"))


def _mutating_method(method: Any) -> bool:
    return str(method or "GET").upper() not in _SAFE_METHODS


def isolated_context(store: Any, ctx: Any, *, task_id: str = "",
                     timeout_s: float = 20.0) -> Any:
    """为**一次**复测构造全新的 ToolContext（独立会话，不复用 worker 的连接池/记忆）。

    只复制任务级安全字段：store / task_id / policy / settings / workdir；
    `intent_id=0`、`worker="retester"`、`extra` 是全新空 dict ——
    没有 `_client` / `_insecure_client`，没有 task_memo（cookie jar / 台账 / 计数），
    没有会话/凭据/推理。用该上下文 `client()` 懒创建的 httpx.AsyncClient 自带空 cookie jar。
    """
    from qsight.core.tools import ToolContext

    iso = ToolContext(
        store=getattr(ctx, "store", None) or store,
        task_id=str(task_id or getattr(ctx, "task_id", "") or ""),
        policy=getattr(ctx, "policy", None),
        settings=getattr(ctx, "settings", None),
        workdir=getattr(ctx, "workdir", "."),
        worker="retester",
        intent_id=0,
        tool_timeout_s=float(timeout_s or 20.0),
    )
    # TLS 不校验证书是"这个目标"的属性，不是会话身份；只继承这个布尔值。
    if _is_insecure(ctx):
        iso.extra["_insecure"] = True
    return iso


async def _policy_for_retest(store: Any, ctx: Any, task_id: str) -> Any:
    """取本次复测的 scope policy；ctx 没带就按任务 scope 重建。拿不到返回 None。

    失败关闭（fail-closed）：调用方拿不到 policy 时不得重放。
    """
    policy = getattr(ctx, "policy", None)
    if policy is not None and hasattr(policy, "check_url"):
        return policy
    try:
        from qsight.core import targets as _targets
        from qsight.security.policy import ScopePolicy

        task = await store.get_task(task_id) if task_id else None
        if not task:
            return None
        settings = getattr(ctx, "settings", None)
        policy = ScopePolicy.parse(
            list(task.get("scope") or []),
            allow_private=bool(getattr(settings, "allow_private_targets", False)))
        with contextlib.suppress(Exception):
            policy.learn_hosts_from_text(
                f"{task.get('goal') or ''}\n{task.get('description') or ''}",
                source="retest")
        with contextlib.suppress(Exception):
            for grant in await _targets.load_artifact_grants(store, task_id):
                policy.add_artifact_grant(grant)
        return policy
    except Exception:                                        # noqa: BLE001
        return None


async def _skip(store: Any, finding_id: int, task_id: str, evidence: str, *,
                activity: str = "", reason: str = "") -> dict:
    """记录一次 skipped（未真正重放）的复测结论。"""
    with contextlib.suppress(Exception):
        await store.record_retest_result(
            retest_id=0, finding_id=int(finding_id), verdict="unknown",
            status="skipped", evidence=evidence)
    if activity:
        with contextlib.suppress(Exception):
            await store.add_activity(task_id, 0, 0, "system", "自动复测跳过",
                                     activity, kind="system")
    return {"verdict": "unknown", "reason": reason}


def extract_request(evidence: str, detail: str = "") -> dict | None:
    """从证据文本里抽出可重放的最小请求。抽不到就返回 None（不猜）。"""
    blob = f"{evidence or ''}\n{detail or ''}"
    m = _METHOD_RE.search(blob)
    method, url = ("GET", "")
    if m:
        method, url = m.group(1).upper(), m.group(2).rstrip(".,;)")
    else:
        u = _URL_RE.search(blob)
        if u:
            url = u.group(0).rstrip(".,;)")
    if not url or "://" not in url:
        return None
    body = ""
    bm = re.search(r"(?im)^\s*(?:body|请求体|payload)\s*[:：]\s*(.+)$", blob)
    if bm:
        body = bm.group(1).strip()[:2000]
    return {"method": method, "url": url, "body": body}


def _fingerprint(status: int, text: str, needle: str = "") -> dict:
    return {"status": int(status or 0), "len": len(text or ""),
            "needle": bool(needle and needle in (text or ""))}


async def retest_finding(store: Any, ctx: Any, finding_id: int, *,
                         timeout_s: float = 20.0, client: Any = None) -> dict:
    """重放一条 finding 并写 retests。`ctx` 只作为任务级安全字段的来源。

    独立会话：每次调用都会从 `ctx` 的安全字段新建一个 ToolContext 和全新 HTTP
    客户端（空 cookie jar），**不复用** worker 的 `ctx.extra["_client"]`、Cookie、
    凭据或记忆；只重放证据里抽出的最小请求。`client` 仅用于调用方显式注入一个
    已隔离的客户端（测试/高级用法）；默认 None 时本次新建并在结束后关闭。

    复测只记录 verdict（reproduced / not_reproduced / unknown）与 retests 行；
    不会自动把 finding 置为 verified —— verified 需要 verify_finding 的正/负对照。
    """
    row = None
    if hasattr(store, "get_finding"):
        with contextlib.suppress(Exception):
            row = await store.get_finding(int(finding_id))
    if not row:
        # 有些 store 版本没有 get_finding：按主键查一次即可，避免全表 LIMIT 漏掉。
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT * FROM findings WHERE id=?", (int(finding_id),))
    if row is not None and not isinstance(row, dict):
        with contextlib.suppress(Exception):
            row = dict(row)                                  # sqlite3.Row -> dict
        if not isinstance(row, dict):
            row = None
    if not row:
        rows = await store.list_findings("", limit=1000)
        row = next((r for r in rows if int(r.get("id") or 0) == int(finding_id)), None)
    if not row:
        return {"verdict": "unknown", "reason": "finding 不存在"}

    # 立即拍安全快照：后续只读快照字段，不再触碰 worker 的 ctx/extra（无推理、无会话）。
    seed = ctx if isinstance(ctx, _RetestSeed) else _RetestSeed(store, ctx)
    task_id = str(row.get("task_id") or getattr(seed, "task_id", "") or "")

    req = extract_request(str(row.get("evidence") or ""))
    if not req:
        return await _skip(
            store, finding_id, task_id,
            "证据里没有可重放的请求（缺 URL）", reason="证据里没有 URL")
    # 自动复测也不得绕过只读安全模式：以前这里直接拿 ctx.client 重放 POST，
    # 只读任务仍在 05:17 对 /customer/trial 发了请求，绕过了工具层门禁。
    # 记录跳过失败也不能让流程继续落到重放（旧实现把 record/add_activity 也包在
    # suppress 里，记录一抛错就会绕过 return 继续打）。
    _mutating = _mutating_method(req.get("method", "GET"))
    try:
        from qsight.core import safety as _safety

        _read_only = bool(await _safety.is_read_only(
            store, str(row.get("task_id") or "")))
        _mutating = bool(_safety.mutating_http_method(req.get("method", "GET")))
    except Exception:                                         # noqa: BLE001
        # 判断不了安全模式时对非只读方法 fail-closed（GET/HEAD/OPTIONS 仍可重放）。
        _read_only = _mutating
    if _read_only and _mutating:
        return await _skip(
            store, finding_id, task_id,
            "只读安全模式：不重放非 GET/HEAD/OPTIONS 请求",
            activity=f"只读安全模式禁止 {req.get('method', 'GET')} "
                     f"{str(req.get('url') or '')[:100]}",
            reason="read_only_safety")

    # 范围校验 fail-closed：拿不到 policy 或校验抛错一律不重放（不再 suppress 后照打）。
    policy = await _policy_for_retest(store, seed, task_id)
    if policy is None:
        return await _skip(
            store, finding_id, task_id,
            "无法确认授权范围（缺少 scope policy），不重放",
            activity=f"缺少 scope policy，拒绝重放 {req['method']} {req['url'][:100]}",
            reason="scope_unavailable")
    try:
        policy.check_url(req["url"])
    except Exception as exc:                                 # noqa: BLE001
        return await _skip(
            store, finding_id, task_id,
            f"范围校验未通过：{type(exc).__name__}: {exc}"[:400],
            activity=f"范围校验未通过，拒绝重放 {req['method']} {req['url'][:100]}",
            reason=f"out_of_scope: {exc}")

    params = _PARAM_RE.findall(req["url"])
    # 原始证据里的状态码/长度（docs/246 P0-3）：复测时多信号比对，
    # 避免"token 抽不到 → 一律 unknown"（实测 87 次复测 59 次 unknown）。
    _orig_m = re.search(r"HTTP\s+(\d{3})\s*\((\d+)\s*B", str(row.get("evidence") or ""))
    orig_status = int(_orig_m.group(1)) if _orig_m else 0
    orig_len = int(_orig_m.group(2)) if _orig_m else 0
    # 关键串：从证据里的"特异性 token"（key/路径/字段值）抽，而不是拿标题去比
    # （标题是中文描述，永远不在响应里 → "关键串不在" 恒成立，判据形同虚设，docs/230）。
    _ev = str(row.get("evidence") or "")
    _STOP = {"https", "http", "true", "false", "null", "result", "success", "message",
             "content", "length", "status", "request", "response", "error", "detail"}
    _toks = [t for t in re.findall(r"[A-Za-z0-9_\-]{6,}", _ev) if t.lower() not in _STOP]
    needle = _toks[:1][0] if _toks else ""
    rid = await store.record_retest_start(finding_id=int(finding_id),
                                          task_id=str(row.get("task_id") or ""),
                                          note=f"自动复测 {req['method']} {req['url'][:100]}")
    iso_ctx: Any = None
    try:
        async with _SEM:
            if client is None:
                # 独立上下文 + 独立客户端：空 cookie jar，无共享 _client / 凭据 / 记忆。
                iso_ctx = isolated_context(store, seed, task_id=task_id,
                                           timeout_s=timeout_s)
                # 与 http_request 共用原生 legacy renegotiation 兼容（按 host 重试一次）；
                # 隔离边界仍是新上下文（_insecure 目标属性照旧继承）。
                r, _ = await _tls_native.request_with_fallback(
                    iso_ctx, req["method"], req["url"],
                    content=req["body"].encode() if req["body"] else None,
                    timeout=float(timeout_s or 20))
            else:
                # 显式注入（测试/调用方保证已隔离）；不关闭调用方的客户端。
                _client = client
                r = await _client.request(
                    req["method"], req["url"],
                    content=req["body"].encode() if req["body"] else None)
        if hasattr(r, "content"):
            text = str(getattr(r, "text", "") or "") if r.content else ""
        else:
            text = str(getattr(r, "text", "") or "")
        fp = _fingerprint(int(getattr(r, "status_code", 0) or 0), text, needle)
        # 保守判定：只有"重放拿到可用的正常响应"才算可复现；5xx/连不上算不确定。
        # 注意这里**不能**读 findings.status —— 那是生命周期状态（open/closed），
        # 早期版本 `int(row["status"])` 于是每次都抛 ValueError → 全部变成 unknown，
        # 自动复测从来没有真正生效过（findings 永远停在 candidate 的根因之一）。
        prev = 0
        with contextlib.suppress(Exception):
            _p = await store._fetchone(
                "SELECT status FROM exchanges WHERE task_id=? AND url=? AND status>0"
                " ORDER BY id DESC LIMIT 1", (str(row.get("task_id") or ""), req["url"]))
            prev = int((_p["status"] if _p else 0) or 0)
        # 关键串校验（docs/230）：有特异性 token 而响应里没有 → 不算复现（unknown），
        # 不能只看 200 —— 否则"截个 200 页面"就能把 finding 标成 verified。
        _need_ok = (not needle) or bool(fp["needle"])
        _close_len = bool(orig_len > 0 and abs(int(fp["len"]) - orig_len)
                          <= max(32, int(orig_len * 0.10)))
        _status_ok = bool(not orig_status or int(fp["status"]) == orig_status)
        if 0 < fp["status"] < 400 and _need_ok:
            verdict = "reproduced"                       # 重放照样通且关键串在 → 复现
        elif 0 < fp["status"] < 400 and _close_len and _status_ok:
            verdict = "reproduced"                       # 状态码一致且长度在 ±10% → 复现
        elif fp["status"] in (401, 403, 404) and 200 <= prev < 400:
            verdict = "not_reproduced"                   # 原来通、现在被挡 → 已修
        else:
            verdict = "unknown"                          # 其余：5xx / 连不上 / 无法比对
        evidence = (f"{req['method']} {req['url']} -> {fp['status']} "
                    f"({fp['len']}B, 关键串{'在' if fp['needle'] else '不在'})"
                    f"{'；参数 ' + ','.join(params[:3]) if params else ''}"
                    f"\n响应片段：{text[:400]}")
        await store.record_retest_result(retest_id=rid, finding_id=int(finding_id),
                                         verdict=verdict, status="done", evidence=evidence)
        # docs/319：**不再**把 reproduced 自动改写为 verified。
        # 机械重放只证明"同一请求还能拿到相似响应"，没有正/负对照、没有 oracle，
        # 证明不了漏洞/影响；verified 只能由 verify_finding 的 controls 门禁写入。
        # 因此这里只记录 retest verdict（reproduced / not_reproduced / unknown 不变），
        # findings.verify_state / verified_by / impact_state 一概不动。
        _activity = evidence[:600]
        if verdict == "reproduced":
            _activity += "\n（机械重放仅证明响应一致，未证明正/负对照；不自动置 verified）"
            # docs/359 P0-2：候选 finding 的复测 verdict=reproduced 不能静默留在
            # candidate —— 机械重放无法满足 ProofObject 的 controls 要求，因此显式
            # 记录 proof gap，指向 verify_* / verify_finding 补证路径。
            try:
                from qsight.core.proof_gate import proof_sufficient, record_proof_gap

                _vs = str(row.get("verify_state") or "candidate")
                if not (_vs == "verified" and proof_sufficient(
                        row.get("proof_level"), row.get("evidence_quotes"))):
                    await record_proof_gap(
                        store, task_id, finding_id,
                        source="retester.mechanical.reproduced",
                        detail=f"机械重放仍可复现（HTTP {fp['status']}, {fp['len']}B），"
                               "但只证明响应一致，缺少正/负对照、oracle、proof_level、"
                               f"逐字 quotes；finding 保持 {_vs}。请用 verify_http/"
                               "verify_ssrf/verify_finding 补全结构化证据。",
                        intent_id=0)
            except Exception:                                  # noqa: BLE001
                pass
        with contextlib.suppress(Exception):
            await store.add_activity(
                str(row.get("task_id") or ""), 0, 0, "system",
                f"自动复测：{verdict}", _activity[:700], kind="system")
        return {"verdict": verdict, "status": fp["status"], "len": fp["len"]}
    except Exception as exc:                                # noqa: BLE001
        with contextlib.suppress(Exception):
            await store.record_retest_result(
                retest_id=rid, finding_id=int(finding_id), verdict="unknown",
                status="error", evidence=f"{type(exc).__name__}: {exc}"[:400])
        return {"verdict": "unknown", "reason": f"{type(exc).__name__}: {exc}"}
    finally:
        if iso_ctx is not None:
            with contextlib.suppress(Exception):
                await iso_ctx.close_client()


def enqueue(store: Any, ctx: Any, finding_id: int) -> None:
    """把复测丢到后台跑（不阻塞 report_finding 的返回）。

    入队时即对 ctx 做安全快照（store/task_id/policy/settings/workdir + TLS 布尔），
    后台任务只持有快照、不持有 worker 的 ToolContext/extra（共享客户端、cookie jar、
    凭据、记忆、推理都不会被复测会话用到）。
    """
    seed = _RetestSeed(store, ctx)

    async def _run() -> None:
        with contextlib.suppress(Exception):
            await retest_finding(store, seed, finding_id)

    try:
        task = asyncio.get_running_loop().create_task(_run())
    except RuntimeError:                     # 没有事件循环（同步上下文）：跳过
        return
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)


async def drain(timeout_s: float = 5.0) -> None:
    """测试/收尾用：等待在跑的复测结束。"""
    if not _TASKS:
        return
    with contextlib.suppress(Exception):
        await asyncio.wait(set(_TASKS), timeout=timeout_s)
