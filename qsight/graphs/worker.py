"""worker 子图（v0.2）：由父图 `Send` 扇出，一条意图一个子图实例。

    START -> prepare -> agent -> (tools -> agent)* -> settle -> END

父图通过 `Send("work", {"intent": item})` 并发派单；子图把执行结果写进
`results` 通道（父图用 `merge_results` 合并），真实事实/资产/漏洞仍落库。
"""

from __future__ import annotations

import contextlib
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import (HumanMessage, RemoveMessage, SystemMessage,
                                     ToolMessage)
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode

from qsight.core import output_store
from qsight.core.messaging import (compact_for_model, ensure_tool_pairs,
                                   shrink_tool_messages)
from qsight.core.state import WorkerOutput, WorkerState
from qsight.core.tools import ToolContext, _instrument, build_worker_tools
from qsight.core.worker_context import (consecutive_blocked_steps,
                                        terminal_tool_accepted)
from qsight.llm.records import call_model
from qsight.prompts.renderer import render_system


#: 收尾阶段允许的工具：**只写不探**。探测类工具全被摘掉，
#: 所以模型没法用"再试一次"把最后的步数花掉（ARTEX 在 settlement 阶段也是这么做的：
#: Bash 被禁用，只剩写回类工具）。
WRAP_TOOLS: frozenset[str] = frozenset({
    "record_fact", "insert_assets", "report_finding", "finish_intent",
    "record_hypothesis", "record_intelligence", "record_credential",
    "list_findings", "list_assets", "list_credentials", "node_detail",
    "traffic_search", "traffic_get", "fetch_output", "read_file", "write_file",
})

#: 收尾指令：把上下文里的结论落库，再总结。
SETTLE_PROMPT = (
    "你这次运行的**预算已经用尽**，不会再有新的探测机会。现在只做一件事：把已经拿到的结论落库。\n\n"
    "不要再运行任何命令/探测。按顺序：\n"
    "1. 把已识别但还没写回的内容逐条写回：新资产用 `insert_assets`、"
    "探索结论（含否定结论）用 `record_fact`、真实触发并有可复现证据的漏洞用 `report_finding`；\n"
    "2. 只写**真实看到过的**，写之前想清楚它是哪个响应/哪条命令的输出；想不起出处就不要写成事实；\n"
    "3. 一条结论一条，别把十件事挤成一段，也别重记已有内容；\n"
    "4. **写一条交接**（超时被切、下一轮接手时先读这一段）：用 `record_fact` 写成\n"
    "   `[交接] 已确认：<可复现的结论 + 响应/编号> ／ 已排除：<试过什么、什么结果> ／ "
    "下一步候选：<最多 3 条，具体到命令或端点>`；\n"
    "5. 写完后**单独用一句纯文本**总结：这条意图做到哪一步、拿到什么、还差什么。\n\n"
    "6. **不做破坏性/写入动作**：不要重试被 `[已拦·安全围栏]` 拦截的动作（重复会被累计阻断）；"
    "只写回已观察到的证据，把被拦原因与未验证缺口写进 gap，留给下一轮用只读/布尔/时间 oracle 或单对象 canary 验证。\n\n"
    "现在开始写回，不要再探测。"
)


def _settle_prompt() -> str:
    """收尾指令优先读可编辑文件（prompts/runtime/worker__settleWrapUpPrompt.md）。"""
    try:
        from pathlib import Path

        path = (Path(__file__).resolve().parents[2] / "prompts" / "runtime"
                / "worker__settleWrapUpPrompt.md")
        text = path.read_text(encoding="utf-8").strip()
        return text or SETTLE_PROMPT
    except Exception:
        return SETTLE_PROMPT



_STATUS_RE = re.compile(r'"status":\s*(\d{3})')


def _run_stats(blob: str) -> str:
    """把一次意图的工具输出压成**客观统计**，不替模型下结论。

    为什么不下结论：什么算"此路不通"、要不要换手法，是模型的判断。
    程序只保证事实不丢——状态码分布、连接失败次数、响应体量。
    """
    text = blob or ""
    statuses = Counter(_STATUS_RE.findall(text))
    parts: list[str] = []
    if statuses:
        parts.append("HTTP " + ", ".join(f"{k}×{v}" for k, v in statuses.most_common(6)))
    low = text.lower()
    conn = sum(low.count(k) for k in ("connection attempts failed", "拒绝", "refused",
                                      "timed out", "timeout", "unreachable"))
    if conn:
        parts.append(f"连接失败/超时 {conn} 次")
    tcp = text.count("TCP ")
    if tcp:
        parts.append(f"TCP 交互 {tcp} 次")
    if len(text) > 200:
        parts.append(f"输出 {len(text) // 1000 or 1}KB")
    return "；".join(parts) or f"输出 {len(text)} 字符"


def _summarize_tool_run(blob: str, intent_summary: str) -> str:
    """模型没写回时的兜底事实：**只陈述观测到的事实**，不做"命中/失败"的评判。"""
    blob = blob or ""
    parts: list[str] = []
    if intent_summary:
        parts.append(f"意图「{intent_summary[:60]}」执行记录")
    stats = _run_stats(blob)
    if stats:
        parts.append(stats)
    # 响应里出现的强特征字符串属于客观观测，原样列出（不解释含义）
    seen = [w for w in ("flag{", "root:x:0:", "<?php", "uid=", "Exception", "Traceback")
            if w.lower() in blob.lower()]
    if seen:
        parts.append("响应中出现：" + "、".join(seen[:4]))
    return "｜".join(parts)[:200] or "（无输出）"


# --------------------------------------------------------------------------- #
# 控制面（control plane）接入：步级世界状态增量 + 收尾判定
# --------------------------------------------------------------------------- #
#: 注入消息的稳定标记。模型看到的增量块都以它开头；清理旧增量时只认这个前缀，
#: 避免误删 plan/steer/自检等其它 HumanMessage。
WORLD_DELTA_MARKER = "## 世界状态更新"
_WORLD_DELTA_KW = "control_plane_delta"
_SUPERSEDED_NEXT_HINT = "同一问题已有结果/本尝试已被取代，不再重复探测"


def _is_world_delta_message(msg: Any) -> bool:
    """判断一条消息是否是控制面注入的世界状态增量。"""
    kw = getattr(msg, "additional_kwargs", None)
    if isinstance(kw, dict) and kw.get(_WORLD_DELTA_KW):
        return True
    return (isinstance(msg, HumanMessage)
            and str(getattr(msg, "content", "") or "").lstrip().startswith(WORLD_DELTA_MARKER))


def _strip_world_delta_messages(messages: Sequence[Any]) -> tuple[list[Any], list[str]]:
    """移除之前注入的增量消息；返回 ``(保留消息, 被移除消息的 id)``。

    被移除消息的 id 用于返回 ``RemoveMessage``，让 checkpoint 里的历史也不会随
    步数累积（模型上下文只保留最新一条增量）。
    """
    kept: list[Any] = []
    removed_ids: list[str] = []
    for msg in messages or []:
        if _is_world_delta_message(msg):
            mid = str(getattr(msg, "id", "") or "")
            if mid:
                removed_ids.append(mid)
        else:
            kept.append(msg)
    return kept, removed_ids


def _inject_world_delta(messages: Sequence[Any], delta_text: Any) -> tuple[list[Any], Any | None]:
    """先清理旧增量，再在末尾追加本次增量（空文本不注入，省 token）。

    追加的是普通 HumanMessage 且位于最后，不会修改 AIMessage(tool_calls) 与
    ToolMessage 的相邻配对关系。
    """
    kept, _ = _strip_world_delta_messages(messages)
    text = str(delta_text or "").strip()
    if not text:
        return kept, None
    if not text.startswith(WORLD_DELTA_MARKER):
        text = f"{WORLD_DELTA_MARKER}\n{text}"
    msg = HumanMessage(content=text, additional_kwargs={_WORLD_DELTA_KW: True})
    return [*kept, msg], msg


async def _init_world_seen_seq(ctx: Any) -> int:
    """prepare 阶段：记录本意图起始的 evidence 水位（失败回退 0）。"""
    extra = getattr(ctx, "extra", None)
    if not isinstance(extra, dict):
        return 0
    seq = 0
    try:
        from qsight.core import control_plane as _cp

        store = getattr(ctx, "store", None)
        task_id = str(getattr(ctx, "task_id", "") or "")
        if store is not None and task_id:
            seq = int(await _cp.current_seq(store, task_id) or 0)
    except Exception:  # noqa: BLE001 - 控制面不可用不能拖垮 worker
        seq = 0
    extra["world_seen_seq"] = seq
    return seq


async def _compute_world_delta(ctx: Any, intent_id: int) -> str:
    """拉取自 ``world_seen_seq`` 之后的世界状态/问题状态增量，并推进水位。"""
    extra = getattr(ctx, "extra", None)
    try:
        seen = int((extra or {}).get("world_seen_seq", 0) or 0) if isinstance(extra, dict) else 0
    except (TypeError, ValueError):
        seen = 0
    try:
        from qsight.core import control_plane as _cp

        store = getattr(ctx, "store", None)
        task_id = str(getattr(ctx, "task_id", "") or "")
        if store is None or not task_id:
            return ""
        text, new_seq = await _cp.world_delta(
            store, task_id, seen_seq=seen, intent_id=int(intent_id or 0))
        if isinstance(extra, dict):
            extra["world_seen_seq"] = int(new_seq if new_seq is not None else seen)
        return str(text or "")
    except Exception:  # noqa: BLE001 - 增量失败只跳过本次注入，不阻塞模型调用
        return ""


async def _finish_attempt_safe(ctx: Any, iid: int, se: Mapping[str, Any] | None,
                               reason: str) -> dict[str, Any]:
    """调用 ``control_plane.finish_attempt`` 释放 claim 并判定是否被取代。

    失败时退回 ``release_attempt`` 释放 claim（租约过期仍是最后兜底），并写活动；
    绝不因控制面异常阻断 settle。
    """
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    initial = dict(se or {})
    out: dict[str, Any] = {"cancelled": False, "claim_lost": False, "self_eval": initial}
    if store is None or not task_id or not iid:
        return out
    try:
        from qsight.core import control_plane as _cp

        res = await _cp.finish_attempt(
            store, task_id, int(iid), self_eval=initial, terminal=str(reason or ""))
        if isinstance(res, Mapping):
            out.update(dict(res))
        else:
            # 旧/异常返回值：至少按传入 self_eval 继续走正常收尾。
            out["self_eval"] = initial
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp2

            await _cp2.release_attempt(
                store, task_id, int(iid), reason="finish_attempt_error")
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, int(iid), 0, "system", "control plane finish_attempt 失败",
                f"{type(exc).__name__}: {exc}"[:400], kind="system")
    if not isinstance(out.get("self_eval"), Mapping):
        out["self_eval"] = initial
    # claim_lost 时 finish_attempt 只能确认 attempt claim 已不在，不会再清理同
    # token 残留的 action/object claim；settle 侧再按 token 围栏释放一次。
    if out.get("claim_lost"):
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp3

            await _cp3.release_attempt(
                store, task_id, int(iid), reason="claim_lost_settle")
    return out


def _resolve_settle_outcome(reason: str, se: Mapping[str, Any] | None,
                            attempt: Mapping[str, Any] | None) -> tuple[str, dict[str, Any], bool]:
    """根据 finish_attempt 的结果决定终态 reason 与 self_eval。

    返回 ``(terminal_reason, self_eval, superseded)``。被取代/claim 丢失的尝试：
    reason 固定 ``superseded``，self_eval ``done=False``、``blocked_by`` 固定
    ``superseded_by_fact``，并保留/补齐 ``next_hint``。
    """
    out_se = dict(se or {})
    res = dict(attempt or {})
    res_se = res.get("self_eval")
    if isinstance(res_se, Mapping):
        out_se.update(dict(res_se))
    superseded = bool(
        res.get("cancelled")
        or res.get("claim_lost")
        or str(out_se.get("blocked_by") or "") == "superseded_by_fact"
    )
    if not superseded:
        return str(reason or ""), out_se, False
    out_se["done"] = False
    out_se["blocked_by"] = "superseded_by_fact"
    if not str(out_se.get("next_hint") or "").strip():
        out_se["next_hint"] = _SUPERSEDED_NEXT_HINT
    return "superseded", out_se, True


async def _finalize_intent_settle(ctx: Any, iid: int, reason: str,
                                  se: Mapping[str, Any] | None,
                                  writes: Mapping[str, Any] | None, *,
                                  why: str = "", steps: int = 0) -> dict[str, Any]:
    """settle 的收尾落库：先 finish_attempt，再终态/自评/主线。

    * 被取代/claim 丢失：意图状态写 ``cancelled``，保留 writes/stats，**不推进**
      ``exploit_builder.on_intent_finished``；
    * 正常尝试：状态写 ``done`` 并沿用既有主线闭环。
    """
    se_in = dict(se or {})
    w = dict(writes or {})
    if not iid:
        return {"terminal_reason": str(reason or ""), "self_eval": se_in,
                "superseded": False, "intent_state": "", "attempt": {}}
    attempt = await _finish_attempt_safe(ctx, int(iid), se_in, str(reason or ""))
    final_reason, final_se, superseded = _resolve_settle_outcome(reason, se_in, attempt)
    store = ctx.store
    task_id = ctx.task_id
    detail = f"{final_reason}｜{why}" if why else final_reason
    if final_se.get("next_hint"):
        detail += f"｜下一步：{str(final_se['next_hint'])[:120]}"
    if final_se.get("blocked_by"):
        detail += f"｜卡点：{str(final_se['blocked_by'])[:120]}"
    state_name = "cancelled" if superseded else "done"
    await store.set_intent_state(int(iid), state_name, detail)
    # 自评落库（docs/200 P1-2）：failure_kind 只有进 payload，链对账与复盘才看得见。
    # 被取代时 payload 里 finish_attempt 写的 attempt_status/claim_released 一并保留。
    with contextlib.suppress(Exception):
        _n = await store.get_node(int(iid)) or {}
        _pl = dict(_n.get("payload") or {})
        _pl.update({"self_eval": final_se,
                    "failure_kind": str(final_se.get("failure_kind") or "")})
        await store.update_node(int(iid), payload=_pl)
    await store.add_activity(
        task_id, int(iid), 0, "worker", "意图结束",
        f"{final_reason}：事实 {w.get('facts', 0)} 资产 {w.get('assets', 0)} "
        f"漏洞 {w.get('findings', 0)}，步数 {int(steps or 0)}"
        + (f"（{final_se.get('blocked_by')}，不推进主线）" if superseded else ""),
        kind="intent",
    )
    if not superseded:
        # 单一主线自动闭环（docs/337 P0-1）：意图完成 → 自动 advance/fail 绑定步骤
        # 并把结论记入主线证据账本；被取代的尝试绝不能推进/失败主线步骤。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_wsettle

            await _eb_wsettle.on_intent_finished(
                store, task_id, int(iid),
                self_eval=final_se, writes=w, terminal=final_reason)
    return {"terminal_reason": final_reason, "self_eval": final_se,
            "superseded": superseded, "intent_state": state_name, "attempt": attempt}


#: 端口 → 最可能的协议（客观常识，写进约束避免"用 http 打 TLS 端口"）
PORT_HINTS: dict[int, str] = {
    443: "https", 8443: "https", 9443: "https", 4443: "https",
    23: "telnet（用 tcp_probe 的 telnet=true）",
    22: "ssh（tcp_probe 读 banner）",
    6379: "redis（未授权可直接 INFO/KEYS）",
    3306: "mysql", 5432: "postgres", 27017: "mongodb",
    8080: "http", 8000: "http", 3000: "http", 5000: "http", 7860: "http",
    9000: "http", 9090: "http", 80: "http",
}


def _port_hints(addrs: list[str]) -> str:
    seen: dict[str, int] = {}
    for a in addrs:
        host, _, port = str(a).partition(":")
        if port.isdigit() and int(port) in PORT_HINTS:
            seen.setdefault(PORT_HINTS[int(port)], 0)
            seen[PORT_HINTS[int(port)]] += 1
    if not seen:
        return ""
    items = [f"{proto}（{n} 个端口）" if n > 1 else proto for proto, n in seen.items()]
    return "## 目标端口推测（常见约定，先用它决定协议）\n- " + "；".join(items)


def _scope_brief(ctx: ToolContext) -> str:
    """把授权边界写成模型能直接用的句子（端口白名单/主机集合）。"""
    try:
        d = ctx.policy.describe()
    except Exception:
        return ""
    lines: list[str] = []
    ports = d.get("ports")
    if isinstance(ports, list):
        allowed = [int(p) for p in ports]
    else:
        # scope 写成完整 URL 时 ports 是 any，模型仍需要知道"真实可打的端口是哪几个"
        from urllib.parse import urlsplit

        allowed = sorted({urlsplit(u).port for u in (d.get("urls") or [])
                          if urlsplit(u).port})
    if allowed:
        lines.append(f"- 允许端口：{', '.join(str(p) for p in allowed)}"
                     "（其它端口会被策略直接拒绝）")
    hosts = list(d.get("domains") or []) + [str(c) for c in (d.get("cidrs") or [])]
    if hosts:
        lines.append(f"- 授权主机：{', '.join(hosts[:8])}（范围外主机一律拒绝）")
    urls = d.get("urls") or []
    if urls:
        lines.append(f"- 允许 URL 前缀：{', '.join(list(urls)[:4])}")
    if not lines:
        return ""
    hints = _port_hints([str(u) for u in (d.get("urls") or [])]
                        + [str(h) for h in (d.get("domains") or [])])
    tail = ("\n\n" + hints) if hints else ""
    return "## 授权边界（先看这个再决定打哪）\n" + "\n".join(lines) + tail


def _env_block(ctx: Any, mem_block: str = "") -> str:
    """执行环境事实块（docs/114 B1）。

    实测 bctf2026-03/38/31 反复写 `cd /root 2>/dev/null`、`cd /tmp`、`find /`：
    模型的默认心智是 Linux 容器，而我们跑在 Windows Git Bash 上 ——
    `/` 是工具链根（单次 `find /` 25.8 秒，user CPU 只有 0.015s，
    全是 Defender 逐文件扫描的 IO 等待），`/tmp` 是宿主用户临时目录（跨任务共用），
    `/root` 根本不存在。

    **这不是限制它做什么，是把环境事实告诉它** —— 它自己想出来的搜法就对了，
    也就不用我们加白名单/chroot。
    """
    import contextlib as _cx
    from pathlib import Path as _P

    def _sh_path(p: str) -> str:
        """`C:\\a\\b` → `/c/a/b`。

        **不要给模型看 Windows 绝对路径**：它一旦看到就会学成
        `cd /c/Users/.../data/workspaces/t_xxx`（bctf2026-03 里出现过多次），
        每次多烧一步，而且换机器就错。给 bash 能直接用的形式，并说明等价于 `.`。
        """
        s = str(p).replace("\\", "/")
        if len(s) > 1 and s[1] == ":":
            s = "/" + s[0].lower() + s[2:]
        return s

    wd = ""
    with _cx.suppress(Exception):
        if getattr(ctx, "workdir", None):
            wd = _sh_path(str(_P(ctx.workdir).resolve()))
    from qsight.core import shellenv as _sh

    rows = _sh.env_lines(str(wd or ""))
    rows.append("- 发 HTTP 请求优先用 `http_request`（结构化输出、自动记流量、可复现），"
                "而不是 bash 里拼 curl —— 后者的输出是一段文本，你还得自己读一遍才能提炼。")
    # 能力清单（docs/121）：**必须显式列出**，否则继承来的旧结论会把新能力挡住。
    # 实测 bctf2026-09 继承了上一轮的 H#335「放弃本地 mock 服务」，那条结论成立于
    # "当时没有起服务的能力"，而现在有了 —— 它不会自己回头重估。
    rows.append("- 你现在**具备**这些能力（任何「做不到」的旧结论都值得按当前能力重估）："
                "起后台服务/监听端口（`service`）、结构化 HTTP 请求、**真·multipart 文件上传**"
                "（`upload_file`）、长跑命令、本机文件读写、Python 全栈。")
    # 解释器与工具链**实测**事实（docs/126）：这台机器上 `python3` 是 Store 占位符、
    # `zip` 没装、`z3` 没装。写死的清单会骗模型（原来那句"cryptography/jwt/z3 已在环境里"
    # 就害它反复 `import z3`），所以这里每次从 envprobe 取实测结果。
    with _cx.suppress(Exception):
        from qsight.core import envprobe as _ep

        rows.extend(_ep.facts())
    with _cx.suppress(Exception):
        from qsight.core import libmap as _lm

        _lmf = _lm.facts()
        if _lmf:
            rows.extend(_lmf.strip().splitlines()[1:])
    # 手段分层（docs/127 L4）：工具没有代价标签时，"选最省的手段"只能靠猜。
    with _cx.suppress(Exception):
        from qsight.core import doctrine as _doc

        rows.append(_doc.tiers_hint())
    # 意图预算（docs/131 第 2 项）：实测单意图 15–18 步会锁死一个 worker 十几分钟。
    with _cx.suppress(Exception):
        from qsight.core import envprobe as _ep0  # noqa: F401  (确保模块已导入)
        _budget = int(getattr(getattr(ctx, "settings", None), "max_steps", 0) or 0)
        if _budget > 0:
            rows.append(f"- 本意图预算约 **{_budget} 步**（另有收尾步）：第 {max(1, _budget - 1)} 步就该"
                        "把结论落库并 `finish_intent`。意图要**短**：跑完立刻交回，让下一批接上；"
                        "不要在一个意图里把整道题走完。")
    rows.append("- bash 返回头里的 `cwd=` 就是当前位置；`exit=0` 才代表命令成功。")
    # 带外能力（docs/122 P0-1）：这是**环境事实**，不是限制。
    # 不写这一行的代价：22 题 91 次 SSRF 全打空（7 次 502），模型一直以为是自己载荷的问题。
    with _cx.suppress(Exception):
        from qsight.core import callback as _cbm

        _adv = _cbm.advice(getattr(ctx, "settings", None))
        if _adv.get("usable"):
            _provider = str(_adv.get("provider") or "local")
            _base = str(_adv.get("base") or "").strip()
            _protocols = [str(p).lower() for p in (_adv.get("protocols") or ["http"])]
            _payloads = ("XXE/SSRF/JNDI/盲打/自带模型端点" if "dns" in _protocols
                         else "XXE/SSRF/盲打/自带模型端点")
            if _base:
                rows.append(f"- 带外回连可用（{_provider}）：目标机器可访问 `{_base}` —— "
                            f"`oast_new()` 生成令牌 URL 放进载荷（{_payloads}），"
                            "`oast_check(token)` 看命中。若目标始终不回来，先怀疑载荷没被真正执行。")
            else:
                rows.append(f"- 带外回连可用（{_provider}）：`oast_new()` 每次生成唯一的回连 URL，"
                            f"放进载荷（{_payloads}），`oast_check(token)` 看命中。"
                            "若目标始终不回来，先怀疑载荷没被真正执行。")
            if _protocols and "dns" not in _protocols:
                rows.append("- 当前回调通道只捕获 HTTP(S) 回连；LDAP/JNDI、DNS、SMTP 等非 HTTP 回连"
                            "不会计入 `oast_check`，需要时改用兼容的 provider 或带内证据。")
            # 「目标眼中的你」（docs/126 第 ② 项）：09 题要伪造模型 API，却在打目标自己的
            # /v1/messages（405）—— 因为它不知道本机对目标可见的地址，也不知道自己起的
            # 服务该怎么被访问。这条事实必须显式给，且要说清"监听 0.0.0.0 才会被外部连到"。
            _host = _cbm.advertise_host(getattr(ctx, "settings", None))
            if _host:
                rows.append(f"- 目标机器看到的**你** = `{_host}`：用 `service(action='spawn', "
                            f"command='python -m http.server PORT --bind 0.0.0.0')` 之类的服务，"
                            f"目标就在 `http://{_host}:PORT` 访问到它。"
                            "要让目标回调你（伪造模型 API/SSRF 回连/上传后回读），"
                            "把 `http://%s:PORT` 填进它的 URL 或回调参数。" % _host)
        else:
            rows.append("- 带外回连**不可用**（" + _adv["reason"] + "）：XXE/SSRF/JNDI/盲打/"
                        "「让目标回调我」这类链条拿不到回连证据，别在上面反复换载荷。"
                        "改用带内证据：响应差异、报错回显、时间差、二次请求的副作用"
                        "（例如先写后读、先建后查）。")
    rows.append("- 每条 bash 都是**独立**的：`cmd &` 起的后台进程会随这条命令结束而终止。"
                "需要长期运行的服务（监听端口、起 HTTP 服务、跑很久的扫描）用 "
                "`service(action='spawn', command=...)`，它返回 id 和日志路径；"
                "用 `service(action='output', id=...)` 看输出、`service(action='stop', id=...)` 停止。")
    # 时间感知（docs/114 E2）：不知道还剩多久，就会把前 50 分钟花在扩散上。
    with _cx.suppress(Exception):
        from datetime import datetime as _dt, timezone as _tz

        _memo = getattr(ctx, "extra", {}).get("task_memo") if isinstance(
            getattr(ctx, "extra", None), dict) else None
        _dl = (_memo or {}).get("deadline_at")
        if _dl:
            _left = (_dt.fromisoformat(str(_dl)) - _dt.now(_tz.utc)).total_seconds()
            if _left > 0:
                rows.append(f"- 本任务剩余约 **{int(_left // 60)} 分钟**。"
                            "剩余不多时优先收敛：用已有事实做最后一步、把候选 flag 交上去，"
                            "不要再开新方向。")
        # 预算收敛（docs/122 P2-9）：planner 侧超过 2× token 软预算时置位，
        # worker 是真正花钱的一方，必须同样知道"这轮只收果、不开枝"。
        if (_memo or {}).get("converge"):
            rows.append("- 本任务 token 已超过软预算 2 倍：这一轮只做"
                        "「把已确认的证据变成结论 / flag」，不要再开新侦察面"
                        "（新端点、新主机、新协议先放下）。")
    # 当前后台服务（跨意图共享）：并发意图很容易"各自去起同一个服务"，撞同一个端口。
    # 把已有服务直接摆在 system 里，比让它们自己撞了再看 exit=1 强得多（docs/118 实战验证）。
    with _cx.suppress(Exception):
        from qsight.core.services import get_manager as _gm

        _rows = [r for r in _gm(ctx).brief_list() if r["state"] == "running"]
        if _rows:
            rows.append("- 当前后台服务（**跨意图共享**，别重复起同一个端口）：")
            for _r in _rows[:5]:
                rows.append(f"  · `{_r['id']}` pid={_r['pid']} {_r['age_s']}s "
                            f"`{str(_r['cmd'])[:50]}`")
    # 记忆回流（docs/140 R1/R3）：把"手上已有的证据/未读落盘/可用凭据/该用的工具"
    # 直接摆进 env block。实测这些工具全轮 0 次调用，于是每轮都从零开始。
    if mem_block:
        rows.append("")
        rows.append(mem_block)
    return "\n".join(rows)


def build_worker_subgraph(*, model: BaseChatModel, ctx: ToolContext, max_steps: int = 20,
                          constraints: str = "（无额外约束）",
                          checkpointer: Any | None = None,
                          prompt: str = "", allowed_tools: set[str] | None = None):
    tools = build_worker_tools(ctx)
    if allowed_tools:
        tools = [t for t in tools if t.name in allowed_tools]
    # task-25：subagent_run / fetch_output 以前在 allowed_tools 过滤与
    # ``_instrument`` 之后直接追加 —— 等于绕过配置白名单、统一 guard 与台账。
    # 现在先收集，再统一过 ``_instrument``；subagent_run 只在白名单允许时挂载
    # （fetch_output 是 @out 句柄的基础设施，始终挂载但同样进 guard/台账）。
    _extra_tools: list[Any] = []
    # docs/266：真正的独立上下文子 Agent（depth 1；子 Agent 不再挂 subagent_run）
    if (bool((getattr(ctx, "extra", None) or {}).get("allow_subagent", True))
            and int((getattr(ctx, "extra", None) or {}).get("subagent_depth") or 0) < 1):
        with contextlib.suppress(Exception):
            from qsight.graphs.subagents import make_subagent_tool

            if ((not allowed_tools) or ("subagent_run" in allowed_tools)) and not any(
                    getattr(t, "name", "") == "subagent_run" for t in tools):
                _extra_tools.append(make_subagent_tool(
                    model=model, parent_ctx=ctx, allowed_tools=allowed_tools))
    # 输出句柄：任何超长工具输出落成 @out:<id>，压缩后仍能取回原文。
    # 这是"证据不丢"的底座 —— 没有它，压缩就等于删除。
    if not any(getattr(t, "name", "") == "fetch_output" for t in tools):
        _extra_tools.append(output_store.make_fetch_tool(ctx))
    if _extra_tools:
        # 与主工具同一套 guard/计量/台账；失败不降级为"裸工具"。
        _extra_tools = _instrument(
            ctx, _extra_tools,
            role=str((getattr(ctx, "extra", None) or {}).get("role") or "worker"))
        tools = [*tools, *_extra_tools]
    _inline_chars = int(getattr(ctx.settings, "output_handle_chars", 4_000) or 4_000)
    _history_budget = int(getattr(ctx.settings, "history_budget_chars", 48_000) or 48_000)
    _keep_tail = int(getattr(ctx.settings, "history_keep_tail", 12) or 12)
    _settle_turns = int(getattr(ctx.settings, "settle_turns", 3) or 0)
    # 工具集按意图裁剪：schema 是 worker 上下文的大头（29 个工具 ≈ 3–4k tokens/轮）
    _bound_cache: dict[str, Any] = {}

    def _model_for(intent_summary: str) -> Any:
        _extra = getattr(ctx, "extra", None) or {}
        _pref = str(_extra.get("preferred_tool") or "")
        _fb = str(_extra.get("fallback_tool") or "")
        _hint_text = str(_extra.get("tool_hint_text") or "")
        key = "|".join([(intent_summary or "")[:160], _pref, _fb,
                        "gate" if (getattr(ctx, "extra", None) or {}).get(
                            "oracle_gate_blocked") else ""])
        if key in _bound_cache:
            return _bound_cache[key]
        try:
            from qsight.core.agents import worker_tools_for

            _r = str((getattr(ctx, "extra", None) or {}).get("role") or "")
            allow = set(worker_tools_for(
                intent_summary, role=_r, hints=_hint_text,
                preferred_tool=_pref, fallback_tool=_fb,
                routing=str(getattr(ctx.settings, "worker_tool_routing", "hints") or "hints")))
            # Oracle Lab 硬门禁的合规入口：不再**无条件**常驻（run_oracle 单个 schema 6.3K 字符，
            # 实测该任务 181 条意图里 0 次调用）。意图/控制器 hints 命中（含"盲/oracle/回显/
            # 逐字符/注入/读取/编码/payload…"）或 preferred/fallback 推荐时 worker_tools_for
            # 已经会放行；另加一道兜底：本轮若真的收到过 `[Oracle Lab] 已拦截`，
            # agent() 会置 oracle_gate_blocked，下一次绑定强制补上 run_oracle（缓存键含该位）。
            if (any(getattr(t, "name", "") == "run_oracle" for t in tools)
                    and (bool((getattr(ctx, "extra", None) or {}).get("oracle_gate_blocked"))
                         or _pref == "run_oracle" or _fb == "run_oracle")):
                allow.add("run_oracle")
            picked = [t for t in tools if t.name in allow]
            picked = picked or tools
        except Exception:
            picked = tools
        _bound_cache[key] = model.bind_tools(picked) if picked else model
        return _bound_cache[key]

    _wrap_bound: list[Any] = []

    def _wrap_model() -> Any:
        """收尾阶段的模型：只绑定写回类工具（探测类完全不出现）。"""
        if not _wrap_bound:
            picked = [t for t in tools if getattr(t, "name", "") in WRAP_TOOLS]
            _wrap_bound.append(model.bind_tools(picked) if picked else model)
        return _wrap_bound[0]

    async def prepare(state: WorkerState) -> dict[str, Any]:
        intent = state.get("intent") or {}
        iid = int(intent.get("id") or state.get("intent_id") or 0)
        # payload 三来源合并（docs/224 P0-1）：state → intent → 节点（dict，**不要 json.loads**）。
        # 旧实现只看 intent.payload；refill 路径的 item 没有 payload 字段 → _payload 恒为 {}，
        # 于是 script / done_when / force_matrix / endpoints 全部丢失（实测 force_matrix 0 生效）。
        _payload: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            for _src in (state.get("payload"), intent.get("payload")):
                if isinstance(_src, dict):
                    _payload.update({k: v for k, v in _src.items() if v not in (None, "", [], {})})
        with contextlib.suppress(Exception):
            if iid:
                _pn = await ctx.store.get_node(iid) or {}
                _np = _pn.get("payload") if isinstance(_pn, dict) else None
                if isinstance(_np, dict):
                    _payload.update({k: v for k, v in _np.items()
                                     if v not in (None, "", [], {})})
        # task-40：意图 payload 是否显式给出角色选择（role/specialist/
        # role_specialist）。toolkit.finish_intent 只对**推断**出来的 api_tester
        # 跳过 required-tool 门禁；显式 api_tester 以及缺省该字段的旧 fixture
        # 仍走原门禁。每次 prepare 都重算，避免复用 ctx 时残留上一意图的值。
        _explicit_role = ""
        for _rk in ("role", "specialist", "role_specialist"):
            _rv = _payload.get(_rk)
            if isinstance(_rv, str) and _rv.strip():
                _explicit_role = _rv.strip()
                break
        ctx.extra["role_explicit"] = bool(_explicit_role)
        _done_when = str(_payload.get("done_when") or "").strip()
        _criterion = (f"\n\n## 本意图的判据（写清楚了才算完成）\n{_done_when}"
                      "\n达不到就如实写 blocked_by，不要用 done=true 表达\"我试过了\"。"
                      if _done_when else
                      "\n\n## 本意图没有写判据\n先自己定一个可观测的成功条件再动手；"
                      "结束时在 finish_intent 里写清这条判据与结果。")
        ctx.intent_id = iid
        ctx.extra["writes"] = {"facts": 0, "assets": 0, "findings": 0}
        # 控制面：记录本意图起始的 evidence 水位；agent 每步只拉取此后的增量。
        # 放在 payload 加载之后、worker 真正开始之前；控制面异常回退 0，不影响启动。
        await _init_world_seen_seq(ctx)
        # 每条意图都是新的子图实例；清理上一意图/复用 ctx 可能残留的收尾与早停标志，
        # 否则 "self_eval 已落" 会让新意图误判为已在终态。
        for _k in ("self_eval", "oracle_gate_blocked", "stall_stopped",
                   "stall_wrapup", "noact_early_stop"):
            ctx.extra.pop(_k, None)
        ctx.extra["done_when"] = _done_when          # 供中途自检使用
        # 对照矩阵意图（docs/222 P0-4 / 224 P0-1）：把这一发 http_request 改写成 probe_matrix
        ctx.extra["force_matrix"] = bool(_payload.get("force_matrix"))
        # 端点清单补齐的入口列表（docs/224 P0-1）
        if _payload.get("endpoints"):
            ctx.extra["sweep_endpoints"] = list(_payload.get("endpoints") or [])[:12]
        # 工具路由（docs/214 P1-2）：按意图形态给一套相关工具，其余留核心兜底。
        # 实测 46 个本地工具时 bash/http 占 88%、专用工具 12% —— 工具太多=选择失效。
        with contextlib.suppress(Exception):
            from qsight.core import tools as _tools_mod

            _sum = str(intent.get("summary") or "")
            ctx.extra["tool_profile"] = _tools_mod.tool_profile_for(_sum)
        # docs/350 §6.2：把 controller 的 preferred_tool/fallback_tool 与通用信号
        # 落到本轮 worker —— 既写进 prompt（采用提示），也让 _model_for 把对应工具
        # 真正绑进 schema。只按实际可用工具过滤，缺工具时不会强行推荐不存在的名字。
        _tool_hint_rec: dict[str, Any] = {}
        _tool_hint_block = ""
        _tool_hint_text = ""
        with contextlib.suppress(Exception):
            from qsight.core import solver_controller as _sc_w
            from qsight.core import tool_adoption as _ta_w

            _state_w = await _sc_w.load_state(ctx.store, ctx.task_id) or {}
            _last_w = _state_w.get("last_action") if isinstance(
                _state_w.get("last_action"), dict) else {}
            _avail_w = [getattr(t, "name", "") for t in tools]
            _tool_hint_text = " ".join([
                str(intent.get("summary") or ""),
                str(_payload.get("done_when") or ""),
                str(_last_w.get("action") or ""),
                str(_last_w.get("hypothesis") or ""),
            ])
            _tool_hint_rec = _ta_w.resolve_worker_recommendation(
                str(intent.get("summary") or ""), payload=_payload,
                controller_action=_last_w, available=_avail_w)
            ctx.extra["preferred_tool"] = str(_tool_hint_rec.get("preferred_tool") or "")
            ctx.extra["fallback_tool"] = str(_tool_hint_rec.get("fallback_tool") or "")
            ctx.extra["tool_signal"] = str(_tool_hint_rec.get("signal") or "")
            ctx.extra["tool_hint_text"] = _tool_hint_text
            _tool_hint_block = _ta_w.render_worker_hint(
                _tool_hint_rec, available=_avail_w)
        assets = await ctx.store.intent_assets(iid) if iid else []
        # 读规划者给的步数预算（没有就沿用全局）
        with contextlib.suppress(Exception):
            node = await ctx.store.get_node(iid) if iid else None
            if node:
                import json as _json
                steps_want = int((_json.loads(node.get("payload") or "{}") or {}).get("steps") or 0)
                if steps_want:
                    ctx.extra["intent_steps"] = steps_want
        # 跨意图记忆：把本任务已确认的事实 + 最近意图（含结论）注入 worker，
        # 让每个意图站在全任务肩膀上，而不是从零重试别人试过的路
        ov = await ctx.store.overview(ctx.task_id)
        with contextlib.suppress(Exception):
            _v = await ctx.store.facts_by_validity(ctx.task_id, limit=200)
            if _v["stale"] or _v["refuted"]:
                _bad = _v["refuted"][-3:] + _v["stale"][-3:]
                stale_lines = "\n".join(f"- #{f['id']} [{f.get('state')}] {str(f['summary'])[:70]}"
                                        for f in _bad)
            else:
                stale_lines = ""
        # 相关性裁剪：与当前意图词面重叠的事实优先，其余压成一行计数。
        # 实测上下文是最大成本项（worker 平均 10k tokens/次），而固定"最近 N 条"
        # 经常塞进一堆与当前意图无关的旧结论。
        _iw = {x for x in re.findall(r"[a-z0-9]{3,}|[\u4e00-\u9fff]{2,}",
                                     str(intent.get("summary") or "").lower())}

        def _rel(f) -> int:
            low = str(f.summary or "").lower()
            return sum(1 for x in _iw if x in low)

        _picked = sorted(ov.recent_facts, key=lambda f: (-_rel(f), -f.id))[:6]
        _rest = len(ov.recent_facts) - len(_picked)
        fact_lines = "\n".join(f"- #{f.id} {str(f.summary)[:120]}" for f in _picked)
        if _rest > 0:
            fact_lines += f"\n- （另有 {_rest} 条与本次意图关系不大的事实，需要时用 list_facts 查）"
        if stale_lines:
            fact_lines += ("\n\n## 已失效的结论（别当依据，需要就重新取证）\n" + stale_lines)
        recent_intents = await ctx.store.list_nodes(ctx.task_id, kind="intent", limit=12)
        intent_lines = "\n".join(
            f"- #{n['id']} [{n['state']}] {str(n['summary'])[:70]}"
            for n in recent_intents[-5:] if int(n["id"]) != iid)
        prior = (fact_lines or "（暂无）")
        # 通用模式：旧事实里的 "flag" 一律改写成"目标物"（docs/218 P0-2），
        # 否则模型会把"没有 flag"当"方向封闭"。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng_s

            await _eng_s.ensure_mode(ctx)
            if not _eng_s.is_bench(ctx):
                prior = _eng_s.scrub_flag(prior)
        with contextlib.suppress(Exception):
            creds = await ctx.store.list_credentials(ctx.task_id, limit=5)
            if creds:
                lines = []
                for c_ in creds:
                    bits = [f"#{c_['id']}"]
                    if c_.get("label"):
                        bits.append(c_["label"])
                    if c_.get("username"):
                        bits.append(f"账号={c_['username']}")
                    if c_.get("password"):
                        bits.append(f"密码={c_['password']}")
                    if c_.get("token"):
                        bits.append("token=有")
                    if c_.get("cookie"):
                        bits.append("cookie=有")
                    lines.append("- " + " ".join(bits))
                prior += ("\n\n## 本任务已登记的凭据（http_request 传 credential_id 可直接带）\n"
                          + "\n".join(lines))
        if intent_lines:
            prior += ("\n\n## 本任务其他意图（已做过/在做，别重复同一条路）\n" + intent_lines)
        # 流程自检（执行者视角）：这条意图进来时，本任务的工具配比是不是太单一
        with contextlib.suppress(Exception):
            tr = await ctx.store.tool_ratio(ctx.task_id)
            if tr["total"] >= 80 and tr["http_share"] >= 0.9 and tr["deterministic"] == 0:
                prior += (f"\n\n## 流程提示\n本任务已调用工具 {tr['total']} 次，"
                          f"其中 http_request 占 {round(tr['http_share'] * 100)}%，"
                          "确定性工具（http_scan / sqlmap_scan / probe_format）一次都没用。"
                          "如果继续用同样方式试探，结果大概率不变。")

        # 经验召回：**只在需要时、只给够格的**，不做"每条意图都塞一段"。
        # 之前的问题是盲目召回：弱相关也注入、同一任务反复注入同样内容，
        # 结果是上下文里全是"别的题怎么打的"，反而干扰判断。
        playbook_text = ""
        with contextlib.suppress(Exception):
            from qsight.rag import search as _rag_search
            from qsight.rag.playbook import playbook_for, render as _render_playbook

            task = await ctx.store.get_task(ctx.task_id)
            _closed_book = str(task.get("category") or "") in {"tsecbench", "benchmark", "eval"}
            goal = str(task.get("goal") or "")
            scope = " ".join(task.get("scope") or [])
            desc = goal
            if "题目描述：" in goal:
                desc = goal.split("题目描述：", 1)[1].split("目标地址", 1)[0]
            # 同一任务只在**首条意图**召回：后面 worker 需要时自己 search_experience
            first_intent = not await ctx.store.has_activity(ctx.task_id, "召回历史经验")
            if first_intent and not _closed_book:
                probe = f"{desc.strip()[:400]}\n{intent.get('summary', '')}"
                blocks: list[str] = []
                seen_ids: set[int] = set()
                rel = [r for r in await _rag_search(ctx.store, probe, k=4)
                       if float(r.get("score") or 0) >= 0.35][:2]      # 相关度门槛 + 最多 2 条
                if rel:
                    lines = ["## 历史经验（相关度已达门槛；不适用就忽略，别照搬）"]
                    for r in rel:
                        seen_ids.add(int(r.get("id") or 0))
                        tag = "本题上次" if str(r.get("task_id") or "") == ctx.task_id else str(r.get("kind"))
                        lines.append(f"### [{tag}] {str(r.get('title') or '')[:60]}\n"
                                     f"{str(r.get('body') or '')[:500]}")
                    blocks.append("\n\n".join(lines))
                picked = [x for x in await playbook_for(ctx.store, goal=goal, scope=scope, k=2)
                          if int(x.get("id") or 0) not in seen_ids][:1]
                if picked:
                    blocks.append(_render_playbook(picked))
                playbook_text = "\n\n".join(blocks)
                if rel or picked:
                    # docs/253 C3：把"真的注入了哪些知识"记成曝光，供采纳率/回流统计
                    with contextlib.suppress(Exception):
                        await ctx.store.record_exposures(
                            knowledge_ids=[int(r.get("id") or 0) for r in rel]
                            + [int(x.get("id") or 0) for x in picked],
                            task_id=ctx.task_id, intent_id=iid, query=probe[:200])
                    with contextlib.suppress(Exception):
                        titles = [f"#{r.get('id')} [{r.get('kind')}] {str(r.get('title') or '')[:30]}"
                                  for r in rel] + [f"#{x.get('id')} [playbook] {str(x.get('title') or '')[:30]}"
                                                   for x in picked]
                        await ctx.store.add_activity(
                            ctx.task_id, iid, 0, "system",
                            f"召回历史经验 {len(rel)} 条（首条意图一次性注入）",
                            "\n".join(titles)[:800], kind="system")
        if iid:
            await ctx.store.set_intent_state(iid, "running")
        # 把授权边界讲清楚：模型不知道端口白名单就会反复撞"端口不在授权范围"
        work_constraints = constraints
        scope_lines = _scope_brief(ctx)
        if scope_lines:
            base = "" if (not constraints or constraints.startswith("（无")) else constraints + "\n\n"
            work_constraints = base + scope_lines
        # 这里**不放任何"工具路由"**。
        # 走过两轮弯路，值得写下来：
        # ① 最初是手写的"情景 → 用哪个工具"清单（22 个工具只提到 6 个，新加的
        #    probe_variants / evidence_search / telnet_probe 三轮实战调用 0 次）；
        # ② 改成从注册表自动生成"名字：描述首句"的索引——但这与工具 schema 里的
        #    description **完全重复**，而且每步都要重付一次（34 条 ≈ 1.7k 字符 ≈ 800 tokens，
        #    worker 一轮 3800 次调用）。
        # 工具知识只有一个来源：`build_worker_tools()` 交给模型的每个工具的 name/description/schema。
        # 提示词只讲判断方式，不讲"这种情况用那个"。
        # 作战态势（docs/86）：假设 / 已排除 / 应用模型 / 进度 —— 固定注入，省掉
        # "在 9k 事实里重新猜我做到哪了"。这段是**客观汇总**，不含打法规定。
        battle_lines = ""
        with contextlib.suppress(Exception):
            hyps = await ctx.store.open_hypotheses(ctx.task_id, limit=2)
            app = await ctx.store.app_model(ctx.task_id)
            dead = await ctx.store.dead_ends(ctx.task_id)
            parts: list[str] = []
            if hyps:
                h = hyps[0]
                parts.append(f"当前假设 H#{h['id']}：{h['text'][:160]}"
                             + (f"\n  判据：{h['criterion'][:120]}" if h["criterion"] else "")
                             + (f"\n  下一步：{h['next_action'][:120]}" if h["next_action"] else ""))
            if dead.get("idle"):
                # 措辞很重要：写成"已排除"就是把结论钉死，后续意图会直接跳过这条线索。
                # 第二篇文章（腾讯云攻防赛复盘）专门讲过这个坑：某个 worker 记下
                # "此处不存在 SQL 注入"，后续 worker 读到的只是结论而非验证过程，
                # 即使环境变了也照样跳过 —— 一条误判能堵死整条路。
                _hard = dead.get("hard") or []
                _shown = _hard or dead["idle"]
                parts.append(("曾尝试但被反复拦住（" if _hard else "曾尝试但当时无产出（")
                             + "不是'此路不通'，条件变了值得重验）："
                             + "；".join(d[:60] for d in _shown[:3]))
            # 当前目标地址（权威）：容器每次重开都会换 IP，历史事实里会残留一堆旧地址。
            # 实测 b-01：平台给的是 10.0.181.137（200），agent 却在打 10.0.181.138（302）
            # 和 10.0.181.136（连接被拒）—— 白跑几十次请求。这里把 scope 明确摆出来。
            with contextlib.suppress(Exception):
                _row = await ctx.store.get_task(ctx.task_id)
                _scope = [str(x) for x in ((_row or {}).get("scope") or [])]
                # 只写"像地址"的 scope：通用任务的范围可能是一句路径名/业务词
                # （如 "docs"），把那种东西写成"当前目标地址（权威）"既没用又误导。
                _addr = [x for x in _scope
                         if "://" in x or re.search(r"\d+\.\d+\.\d+\.\d+", x)
                         or re.search(r"[a-z0-9-]+\.[a-z]{2,}", x, re.I) and "/" not in x]
                if _addr:
                    parts.append("当前目标地址（**权威**，只用这些）：" + "、".join(_addr[:3])
                                 + "\n  历史事实/活动里出现过的其它 IP 都已失效（容器换过），"
                                   "不要再打；要确认就直接 GET 这些地址")
            if app["endpoints"]:
                st = "/".join(f"{k}×{v}" for k, v in sorted(app["by_status"].items())[:5])
                parts.append(f"应用模型：端点 {len(app['endpoints'])} 个"
                             + (f"（状态分布 {st}）" if st else "")
                             + (f"｜凭据 {len(app['credentials'])} 条"
                                + "（" + "、".join(str(c["username"] or c["label"])[:20]
                                                  for c in app["credentials"][:3]) + "）"
                                if app["credentials"] else ""))
            # 已抽取的可交互面（表单字段/带参入口）——侦察花掉的请求换来的攻击面，
            # 不写进态势里就等于白打：模型会以为"只看到一堆 200"。
            if app.get("forms"):
                parts.append("已抽取表单：" + "；".join(app["forms"][:4]))
            if app.get("params"):
                parts.append("已抽取带参入口：" + "、".join(app["params"][:6]))
            # 进度段只写**客观已有**的事实，不写一串 ✗ ——
            # 通用任务里"已见 flag 文本 ✗"这类措辞毫无意义且误导（实测会被注入）。
            prog = []
            if app["credentials"]:
                prog.append(f"已登记凭据 {len(app['credentials'])} 条")
            if app["admin_200"]:
                prog.append(f"后台/管理页有 {app['admin_200']} 次 200 响应")
            if app["flag_seen"]:
                prog.append(f"见过 {app['flag_seen']} 处 flag 形态文本（未提交）")
            if prog:
                parts.append("已有进展：" + "｜".join(prog))
            if parts:
                battle_lines = ("## 作战态势（系统汇总，不是你上次的结论）\n"
                                + "\n".join(f"- {x}" for x in parts)
                                + "\n先看这段再行动，不要用请求去重确认已排除的方向；"
                                  "换路线时用 record_hypothesis 写清「假设 + 判据 + 下一步」。")
        # 死路共享（docs/83 P1-3）：planner 一直能看到"零产出方向"，但 worker 看不到，
        # 于是新意图会把别人刚失败的路重走一遍（实测 29 次 blind_enumeration）。
        # 这里给 worker 一小段客观记录（≤4 条，约 200 字符），怎么处理由它判断。
        dead_lines = ""
        with contextlib.suppress(Exception):
            dead = await ctx.store.dead_ends(ctx.task_id)
            if dead.get("idle"):
                dead_lines = ("## 同类方向**当时**没打出结果（这是观察，不是结论）\n"
                              + "\n".join(f"- {d[:120]}" for d in dead["idle"][:4])
                              + "\n这些是在**当时的目标状态下**试的。目标重启、换 IP、改了凭据、"
                                "或者你手上有不同的手法/工具时，值得重新验一次 —— "
                                "别因为别人试过就跳过。")
        # 技能索引：让执行者知道有哪些方法论可用（按需 load_skill，不塞正文）
        skill_lines = ""
        if ctx.settings is not None:
            with contextlib.suppress(Exception):
                from qsight import skills as _skills
                # 技能索引只给名字；描述留给「相关 top3」和 always 技能，
                # 否则 8 段描述每条意图都要付一次钱
                all_sk = _skills.list_skills(ctx.settings.data_dir)
                names = ["可用技能（load_skill 取正文）：" + "、".join(x["name"] for x in all_sk)]
                # 指纹命中就把对应技能标出来：不是替模型 load，而是告诉它该看哪个
                blob = " ".join(str(f.summary) for f in ov.recent_facts[-12:]).lower()
                tips = []
                if any(k in blob for k in ("/_next/", "next.js", "__next_data__", "hugegraph",
                                           "actuator", "nacos", "laravel", "thinkphp", "dify")):
                    tips.append("`tech-stack-playbooks`（已识别技术栈，先看对应打法）")
                if any(k in blob for k in ("waf", "被过滤", "blocked", "拦截", "防火墙",
                                            "风控", "403", "406", "429")):
                    tips.append("`waf-bypass`（先分层再按编码/语法/参数/协议/语义五维绕过）；"
                                "`web-exploit-patterns`（编码/绕过/逻辑缺陷模式）")
                if any(k in blob for k in ("api", "swagger", "openapi", "/v1/", "/api/")):
                    tips.append("`api-recon`（接口侦察与鉴权面梳理）")
                # 前端资源信号（docs/226 P0-2）：看到 .js/chunk/入口页构建产物 → 先 load
                # `frontend-recon`（它写的就是"把 SPA 全部 JS chunk 拉下来抽接口/权限码"）。
                if any(k in blob for k in (".js", "chunk", "_app.config", "modulepreload",
                                           "vite_glob", "import(", "webpack", "index-")) or any(
                        k in str(intent.get("summary") or "").lower()
                        for k in (".js", "chunk", "前端", "js 文件", "index-")):
                    tips.insert(0, "`frontend-recon`（拉全部 JS chunk 抽接口/路由/权限码）；"
                                   "若已下到主 bundle 但接口不在里面 → chunk 里找")
                # 按「与当前意图/最近事实的词面重叠」排个序，把最相关的顶上来
                # （不做语义判断，也不规定"这类题该用哪个"）
                import re as _re

                probe = (str(intent.get("summary") or "") + " " +
                         " ".join(str(f.summary) for f in ov.recent_facts[-8:])).lower()
                words = {w for w in _re.findall(r"[a-z0-9]{3,}|[\u4e00-\u9fff]{2,}", probe)}
                scored = []
                for s_ in _skills.list_skills(ctx.settings.data_dir):
                    desc = f"{s_['name']} {s_['description'] or ''}".lower()
                    hit = sum(1 for w in words if w and w in desc)
                    scored.append((hit, s_["name"], s_["description"] or ""))
                # 前端资源信号加权（docs/226 P0-2）：词面重叠算不出 ".js"/"chunk" 这类短词，
                # 这里显式给 frontend-recon 加一分，避免每次都被 api-recon 抢走。
                if (".js" in probe or "chunk" in probe or "_app.config" in probe
                        or "modulepreload" in probe):
                    scored = [(h + 1 if n == "frontend-recon" else h, n, d)
                              for h, n, d in scored]
                scored.sort(key=lambda x: -x[0])
                hot = [x for x in scored if x[0] > 0][:3]
                if hot and not tips:
                    tips.append("；".join(f"`{n}`（{d[:40]}）" for _, n, d in hot))
                if tips:
                    names.append("- ★ 与当前意图最相关的技能：" + "；".join(tips))
                skill_lines = "\n".join(names)

                # 纪律型技能（front matter 标了 always:true）直接注入正文，不等模型 load
                for a in _skills.always_skills(ctx.settings.data_dir):
                    body = str(a.get("body") or "")[:4000]
                    if body:
                        skill_lines += (f"\n\n## 常驻纪律：{a['name']}\n"
                                        f"（该技能标记 always，以下内容每个意图都生效）\n{body}")
                        with contextlib.suppress(Exception):
                            await ctx.store.record_skill_usage(name=a["name"], task_id=ctx.task_id,
                                                  actor="worker")
        if dead_lines:
            skill_lines = dead_lines + "\n\n" + skill_lines if skill_lines else dead_lines
        # 通道健康度：已判死的通道不用再试（同一服务反复超时 = 它被阻塞/打挂了）
        with contextlib.suppress(Exception):
            from qsight.core import hints as _hints

            _ch = _hints.dead_block(ctx)
            if _ch:
                skill_lines = _ch + "\n\n" + skill_lines if skill_lines else _ch
        # 回调面可用性：没配 QS_OAST_BASE_URL 时，带外验证（SSRF 回连/XXE/JNDI）结构上做不了。
        # 实测某题在 45 分钟里反复用 base_url=127.0.0.1 打自己（服务端不可能回连），
        # 每次都是连接失败 —— 与其让它试十几次，不如直接把环境边界说清楚。
        with contextlib.suppress(Exception):
            from qsight.core import callback as _cbm_gate

            _adv_gate = _cbm_gate.advice(getattr(ctx, "settings", None))
            if not _adv_gate.get("usable"):
                _why = str(_adv_gate.get("reason") or "未配置回调面")
                _o = (f"## 环境边界（客观）\n本环境**带外回调不可用**（{_why}）："
                      "带外验证（SSRF 回连 / XXE / JNDI）不可用，任何指向 127.0.0.1、内网地址"
                      "或你不拥有的域名的回连都不会回来。\n"
                      "改用带内信号：响应差异、错误信息、时间差、二次请求的副作用；"
                      "或直接读目标侧源码/配置来确认行为。")
                skill_lines = _o + "\n\n" + skill_lines if skill_lines else _o
        # 未闭环的发现：让执行者知道"这些还没做实"，别当结论用
        with contextlib.suppress(Exception):
            from qsight.core import capabilities as _caps

            _done, _gaps = await _caps.panel(ctx.store, ctx.task_id, limit=5)
            if _done or _gaps:
                _rows = [f"- #{c['id']} [{c['severity']}] {c['title']}（已闭环）" for c in _done]
                _rows += [f"- #{c['id']} [{c['severity']}] {c['title']}（**未闭环**：未复现/无后果证据）"
                          for c in _gaps]
                _blk = ("## 本任务的发现（标注了有没有闭环）\n" + "\n".join(_rows)
                        + "\n未闭环的那些优先做实：它们通常已经离后果只差一步。")
                skill_lines = _blk + "\n\n" + skill_lines if skill_lines else _blk
        if battle_lines:
            skill_lines = battle_lines + "\n\n" + skill_lines if skill_lines else battle_lines
        # 链视图（docs/197 P0-1）：这条意图若属于某条链，把链的前提/约束/当前步摆进来，
        # 让 worker 只做"链的下一步"，而不是重新推理整条路。
        # chain_id 有三级来源（docs/199 P0-1）：意图 payload → Send 传下来的 payload →
        # 节点 payload（worker 早先只读第一处，而 Send 不传 payload 时永远为空）。
        _chain_block = ""
        with contextlib.suppress(Exception):
            from qsight.core import chains as _chains

            _cid = int((intent.get("payload") or {}).get("chain_id") or 0)
            if not _cid:
                _cid = int((state.get("payload") or {}).get("chain_id") or 0)
            if not _cid and iid:
                _node0 = await ctx.store.get_node(int(iid)) or {}
                _cid = int(_chains._payload(_node0).get("chain_id") or 0)
            if _cid:
                _node = await _chains.get(ctx.store, _cid)
                _bench_w = True
                with contextlib.suppress(Exception):
                    from qsight.core import engagement as _eng_ch

                    await _eng_ch.ensure_mode(ctx)
                    _bench_w = _eng_ch.is_bench(ctx)
                _chain_block = _chains.render_block(_node, bench=_bench_w)
                ctx.extra["chain_id"] = _cid
                ctx.extra["chain_step"] = int(
                    (_node and _chains._payload(_node).get("cursor")) or 0)
        # 剧本（docs/214 P0-2）：意图自带步骤清单时按剧本走，不因单步失败就收口。
        # 来源优先级：意图 payload.script → Send 传下来的 payload.script。
        _script_block = ""
        with contextlib.suppress(Exception):
            from qsight.core import chains as _chains

            _script = _payload.get("script")
            _script_block = _chains.render_script(_script)
            _n = len(_script) if isinstance(_script, (list, tuple)) else 0
            if _n:
                ctx.extra["script_len"] = _n
        # 最近入口 + 会话状态（docs/214 P1-3）：worker 看不见上一步，就会重复打。
        _recent_block = ""
        with contextlib.suppress(Exception):
            from qsight.core import recall as _rc_recent
            from qsight.core import sessions as _sess

            _recent_block = await _rc_recent.recent_block(ctx.store, ctx.task_id)
            _mb = await _rc_recent.matrix_block(ctx.store, ctx.task_id)
            if _mb:
                _recent_block = (_recent_block + "\n\n" + _mb) if _recent_block else _mb
            _js = _sess.jar_state(ctx)
            if _js:
                _recent_block = ((_recent_block + "\n" if _recent_block else "")
                                 + f"- 已有会话 Cookie 的 host：{_js}（同 host 请求会自动带上）")
            # 覆盖台账（docs/224 P0-4）：worker 也要看得到"还有哪些入口没打、
            # 本入口缺哪几个维度"——以前只有 planner 有，于是 worker 反复打同一个死入口。
            with contextlib.suppress(Exception):
                from qsight.core import coverage as _cov_w

                _gw = await _cov_w.gaps(ctx.store, ctx.task_id)
                _tb = _cov_w.render(_gw, limit=8)
                _recent_block = ((_recent_block + "\n\n" + _tb) if _recent_block else _tb)
        system = render_system("worker", {
            "intent": f"#{iid} {intent.get('summary', '')}",
            "assets": ", ".join(f"{a.get('type')}:{a.get('value')}" for a in assets) or "（无）",
            "constraints": work_constraints,
            "max_steps": max_steps,
            "prior": prior,
            "skills": skill_lines or "（无）",
            "playbook": playbook_text,
            "chain": _chain_block,
            "script": _script_block,
            "recent": _recent_block,
            "mode": str((getattr(ctx, "extra", None) or {}).get("task_mode") or "general"),
            "success_criteria": str((getattr(ctx, "extra", None) or {}).get("success_criteria") or ""),
            "tool_hint": _tool_hint_block,
        }, override=prompt or None)
        # 自定义 prompt（角色/override）不会走模板里的 tool_hint 块；仍然补上采用提示。
        if _tool_hint_block and "## 首选工具" not in system:
            system += "\n\n" + _tool_hint_block
        # 环境事实放在**最后**：离模型最近的位置对行为影响最大，
        # 而且它必须对自定义 prompt（override）同样生效 —— 这是环境事实，不是角色设定。
        # 记忆回流（docs/140 R1/R3）：把已有证据/未读落盘/可用凭据/该用的工具摆进来
        _mem_block = ""
        with contextlib.suppress(Exception):
            from qsight.core import recall as _recall_ctx

            _mem_block = await _recall_ctx.context_block(
                ctx.store, ctx.task_id, intent=str(intent.get("summary") or ""),
                mode=str(getattr(ctx.settings, "recall_mode", "relevance") or "relevance"))
        # docs/263：专业角色附加提示（不替换 worker 基础提示；只增不减）
        _role = str((getattr(ctx, "extra", None) or {}).get("role") or "")
        if _role and _role != "worker":
            with contextlib.suppress(Exception):
                from qsight.core import roles as _roles

                _variant = str((getattr(ctx, "extra", None) or {}).get("role_variant") or "")
                _rp = _roles.render(_role, variant=_variant)
                if _rp:
                    system += "\n\n" + _rp
            # 角色交接产物契约（docs/343 P1-2）：缺产物时 done=true 会被 settle 退回；
            # 用 safe_hook 包住，提示块失败也可见（活动 + fallback 计数），不拖垮 worker。
            from qsight.core import hooks as _hooks_w

            _rhb = await _hooks_w.safe_hook(
                ctx.store, ctx.task_id, "role_handoff.prompt_block",
                module="qsight.core.role_handoff", attr="prompt_block", args=(_role,),
                default="", source="qsight.core.role_handoff", intent_id=iid)
            if isinstance(_rhb.value, str) and _rhb.value:
                system += "\n\n" + _rhb.value
        # task-6：角色门禁要求结束前至少调用一次本角色专用工具（否则 finish_intent 会被
        # 退回）。这里把同一份 required_tools 提前写进 system prompt（每意图最多一次），
        # 减少第一次收口被整轮退回；门禁本身仍是每意图最多提醒一次。
        # 推断出的 api_tester 已跳过 finish 门禁，不再用「必须调用」提示倒逼
        # probe_api；显式 api_tester 与其它角色仍保留该提前提示。
        _role_gate_applies = not (
            _role == "api_tester"
            and not bool((getattr(ctx, "extra", None) or {}).get("role_explicit", True)))
        if _role and _role != "worker" and _role_gate_applies:
            with contextlib.suppress(Exception):
                from qsight.core import roles as _roles_need

                _need_tools = tuple(_roles_need.required_tools(_role) or ())
                if _need_tools:
                    system += ("\n\n## 结束前必须至少调用一次本角色专用工具\n"
                               "- " + " / ".join(f"`{_t}`" for _t in _need_tools[:6]) + "\n"
                               "- 结束本意图前至少调用其中一次，并在 evidence 里写明观察；"
                               "否则 `finish_intent` 会被角色门禁退回（每意图最多提醒一次）。\n"
                               "- 确实无方向可走时改用阻塞出口："
                               "`finish_intent(done=false, blocked_by=\"具体原因\", "
                               "next_hint=\"下一步地址+动作\")`。")
        # docs/268 P0-2：持久 Goal 使用独立 p_goal_id，避免和 planner 的
        # 旧整数 goal_id（阶段目标节点 id）冲突；旧库里的 g_* 仍兼容回退。
        _goal_id = str(_payload.get("p_goal_id") or "")
        if not _goal_id:
            _legacy_g = str(_payload.get("goal_id") or "")
            if _legacy_g.startswith("g_"):
                _goal_id = _legacy_g
        _auto_wf = str(_payload.get("workflow") or "")
        if _goal_id:
            ctx.extra["p_goal_id"] = _goal_id
            ctx.extra["goal_id"] = str(_payload.get("goal_id") or "")
            with contextlib.suppress(Exception):
                from qsight.core import goal_engine as _ge
                from qsight.core import workflows as _wf

                _gs = await _ge.goals(ctx.store, ctx.task_id)
                _g = next((x for x in _gs if str(x.get("id")) == _goal_id), None)
                if _g:
                    _auto_wf = str(_g.get("workflow") or _auto_wf or "")
                    system += "\n\n" + _ge.render_goals([_g], limit=1)
                    _wtxt = _wf.render(str(_g.get("workflow") or _payload.get("workflow") or "last_mile"),
                                       limit=8)
                    if _wtxt:
                        system += "\n\n" + _wtxt
        # docs/268 P1-6：角色/Workflow → skill 自动绑定（不再等模型想起 load_skill）
        with contextlib.suppress(Exception):
            from qsight.core import skill_router as _skr

            _skblk = await _skr.render_for(ctx.settings, ctx.store, ctx.task_id,
                                           role=_role, workflow=_auto_wf)
            if _skblk:
                system += "\n\n" + _skblk
        system = f"{system}\n\n{_env_block(ctx, _mem_block)}"
        # 单一 Exploit 主线（docs/337 P0-1）：把「本条意图对应哪个主线步骤 / 是否只是
        # 证据补充」放在离模型最近的位置；步骤判据写清了才允许推进。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_wctx

            _mainline_ctx = await _eb_wctx.worker_context(
                ctx.store, ctx.task_id, iid, payload=_payload)
            if _mainline_ctx:
                system += "\n\n" + _mainline_ctx
        # 通用真实场景的边界（docs/216 P0-A）：这里没有 flag，命中即取证。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engw

            await _engw.ensure_mode(ctx)
            if not _engw.is_bench(ctx):
                system += ("\n\n## 本次是真实授权测试（不是比赛）\n"
                           "- **没有 flag**：不要去找 `flag{...}`，也不要为「答案」跑偏。\n"
                           "- 产出 = 可复现的漏洞 + 影响证据：请求 + 响应原文进 `report_finding`，"
                           "敏感数据原文进 `record_fact`。\n"
                           "- 同一入口**换维度**才算新信息：标识位（id/uid 相邻值）、"
                           "身份（匿名/另一账号）、形状（JSON↔表单/类型/方法）；"
                           "≥4 个对照一次 `probe_matrix` 跑完。\n"
                           "- 拿到会话（token/Set-Cookie）后立刻用它重放已收集的接口，"
                           "并用匿名对照判定越权。")
        ctx.extra["intent_summary"] = str(intent.get("summary") or "")
        # docs/253 C2：通用手法卡（按特征最多 N 张，不写工具路由；不适用就让模型忽略）
        with contextlib.suppress(Exception):
            from qsight.core import tactic_cards as _tc

            _cards = _tc.render(str(intent.get("summary") or ""),
                                limit=int(getattr(ctx.settings, "tactic_cards_limit", 2) or 2))
            if _cards:
                system += "\n\n" + _cards
        # docs/257 P1-2：源码审计候选（纯 Python 扫描工作区；有源码才有）
        with contextlib.suppress(Exception):
            from qsight.core import source_map as _sm

            _src = _sm.render(getattr(ctx, "workdir", None))
            if _src:
                system += "\n\n" + _src
        # docs/257 P1-3：可运行 Python 场景模板（并发/业务/SSRF/Agent/盲打）
        with contextlib.suppress(Exception):
            from qsight.core import scenario_templates as _st

            _tmpl = _st.render(str(intent.get("summary") or ""), limit=1)
            if _tmpl:
                system += "\n\n" + _tmpl
        # docs/253 C1：利用模式 —— 跨意图利用账本 + 独立渗透视角
        if (getattr(ctx, "extra", None) or {}).get("exploit_mode"):
            with contextlib.suppress(Exception):
                from qsight.core import exploit_ledger as _el

                _lb = await _el.render(ctx.store, ctx.task_id, limit=8)
                if _lb:
                    system += "\n\n" + _lb
            with contextlib.suppress(Exception):
                from qsight.core import attack_tree as _at

                _tree = await _at.render(ctx.store, ctx.task_id, limit=6)
                if _tree:
                    system += "\n\n" + _tree
            _ep = str((ctx.extra or {}).get("exploit_prompt") or "")
            if _ep:
                system += "\n\n## 利用阶段：独立渗透视角（只在本条意图内）\n" + _ep
        await ctx.store.add_activity(ctx.task_id, iid, 0, "worker", f"领取意图 #{iid}",
                                     intent.get("summary", ""), kind="intent")
        with contextlib.suppress(Exception):
            from qsight.core import event_log as _elog

            if _role and _role != "worker":
                await _elog.append(ctx.store, ctx.task_id, "role.assigned",
                                   {"role": _role, "intent_id": iid}, actor="system",
                                   ref=f"intent:{iid}")
            await _elog.append(
                ctx.store, ctx.task_id, "action.started",
                {"intent_id": iid, "summary": str(intent.get("summary") or "")[:300],
                 "role": str((getattr(ctx, "extra", None) or {}).get("role") or "worker"),
                 "payload": {k: _payload.get(k) for k in ("p_goal_id", "goal_id", "workflow",
                                                          "finding_id", "role", "exploit_mode")
                             if _payload.get(k) is not None}},
                actor=str((getattr(ctx, "extra", None) or {}).get("role") or "worker"),
                ref=f"intent:{iid}")
        # Do not let legacy history/flag wording re-enter a generic worker
        # prompt.  Assessment/general tasks have no flag to submit.
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng_fin_w

            await _eng_fin_w.ensure_mode(ctx)
            if not _eng_fin_w.is_bench(ctx):
                system = _eng_fin_w.scrub_flag(system)
        # task-25：可选 worker 上下文 compact profile（默认 off，行为完全不变）。
        # 只裁动态块，安全/契约/当前意图/@out 证据句柄/凭据等 pinned 段保留；
        # 纯函数、失败回退原文，不改变工具能力与 ToolNode。
        with contextlib.suppress(Exception):
            from qsight.core import context_budget as _ctxb

            if _ctxb.profile(getattr(ctx, "settings", None)) == "compact":
                _wc_max = _ctxb.worker_context_max_chars(getattr(ctx, "settings", None))
                _before_chars = len(system)
                _compact_system, _compact_rep = _ctxb.compact_worker_system(
                    system, max_chars=_wc_max)
                if isinstance(_compact_rep, dict):
                    ctx.extra["context_budget"] = dict(_compact_rep)
                if _compact_system:
                    system = _compact_system
                if isinstance(_compact_rep, dict) and _compact_rep.get("changed"):
                    await ctx.store.add_activity(
                        ctx.task_id, iid, 0, "system", "Worker 上下文 compact profile",
                        f"system {_before_chars}→{len(system)} 字符（cap {_wc_max}）；"
                        f"压缩 {len(_compact_rep.get('compressed') or [])} 段、"
                        f"省略 {len(_compact_rep.get('dropped') or [])} 段；"
                        f"保留固定段：{'、'.join((_compact_rep.get('pinned_kept') or [])[:6])[:260]}",
                        kind="system")
        return {"intent_id": iid, "assets": assets, "steps": 0,
                "messages": [SystemMessage(system), HumanMessage("开始执行。先决定第一个动作。")]}

    async def agent(state: WorkerState) -> dict[str, Any]:
        # 任务级预算：跨意图累计 LLM 调用，到顶就收（防止整题烧掉几百万 token 还空转）
        budget = int(getattr(ctx.settings, "task_max_llm_calls", 0) or 0)
        used = int(ctx.extra.get("llm_calls", 0))
        if budget > 0 and used >= budget:
            from langchain_core.messages import AIMessage as _AI
            await ctx.store.add_activity(
                ctx.task_id, int(state.get("intent_id") or 0), 0, "system", "任务预算耗尽",
                f"本任务已调用模型 {used} 次（上限 {budget}），收尾让规划者换题/换路",
                kind="system")
            return {"messages": [_AI(content="（任务预算耗尽，结束本意图）")],
                    "steps": int(state.get("steps", 0)) + 1,
                    "writes": dict(ctx.extra.get("writes") or {})}
        # Token 硬预算（task-6）：与 plan 边界同一个 hard_token_budget_stop 判定，读
        # llm_records 权威用量。已经发出的单次模型调用不打断；到硬上限后不再发起新调用，
        # 写一次 activity 并以结束语收口本意图（steps+1 / writes 保留），由规划边界落终态。
        try:
            from qsight.core.adaptive_budget import hard_token_budget_stop as _hard_tok

            _tok_stop, _tok_used, _tok_budget = await _hard_tok(
                ctx.store, ctx.task_id, ctx.settings)
        except Exception:
            _tok_stop, _tok_used, _tok_budget = False, 0, 0
        if _tok_stop:
            from langchain_core.messages import AIMessage as _AI

            _iid_tok = int(state.get("intent_id") or 0)
            _tok_key = f"tok_budget_stop_{_iid_tok}"
            if not ctx.extra.get(_tok_key):
                ctx.extra[_tok_key] = True
                with contextlib.suppress(Exception):
                    await ctx.store.add_activity(
                        ctx.task_id, _iid_tok, 0, "system", "token 预算耗尽，停止本意图",
                        f"本任务已消耗 {_tok_used:,} tokens（硬上限 {_tok_budget:,}），"
                        "不再发起新的模型调用；由规划边界收尾", kind="system")
            return {"messages": [_AI(content="（token 预算已达硬上限，结束本意图）")],
                    "steps": int(state.get("steps", 0)) + 1,
                    "writes": dict(ctx.extra.get("writes") or {})}
        ctx.extra["llm_calls"] = used + 1
        messages = list(state.get("messages", []))
        # Oracle 门禁回执兜底：一旦某个工具结果明确写着 `[Oracle Lab] 已拦截`，
        # 下一次绑定就必须把 run_oracle 补进 schema（见 _model_for 的缓存键）。
        for _m in messages[-6:]:
            if (getattr(_m, "type", "") == "tool"
                    and "[Oracle Lab] 已拦截" in str(getattr(_m, "content", "") or "")):
                ctx.extra["oracle_gate_blocked"] = True
                break
        # 中途自检：每 6 步问一次"判据满足了吗"。
        # 实测 117 条意图**全部跑满 20 步探索预算**（再 +3 步收尾 = 23），
        # 说明它们在"做完了"之后还在继续消耗步数 —— 只有模型自己有机会停下来才行。
        _steps_now = int(state.get("steps", 0))
        _check_every = int(getattr(ctx.settings, "worker_self_check_every", 6) or 0)
        if (_check_every > 0 and _steps_now and _steps_now % _check_every == 0
                and not state.get("wrapup")):
            _crit = str((ctx.extra or {}).get("done_when") or "").strip()
            messages.append(HumanMessage(
                "【中途自检】停一下，回答三个问题再继续：\n"
                "1) 这条意图要的判据满足了吗？" + (f"判据：{_crit[:160]}" if _crit else "（本意图没写判据，用你自己的成功条件）") + "\n"
                "2) 手上的证据够写一条事实/发现了吗？够就先落库。\n"
                "3) 后面的动作和已经做过的是**新的维度**吗？不是就停。\n"
                "已经做完就立刻 `finish_intent(done=true, evidence=...)` 结束，不要为了用满步数继续操作。\n"
                "若已连续多次收到 `[已拦·安全围栏]` / `[Oracle Lab] 已拦截` / `[同一形状 ×]` / "
                "`暂不记为完成` 且没有任何新信息：说明当前打法走不通，换机理或直接写清卡点收口，"
                "不要原样重试。"))
        # "想了没动手"（docs/131 第 3 项）：上一轮模型只产出文字、没调任何工具 →
        # 这一步必须动手。实测 01 的一半 LLM 调用是"想了但没执行"（每意图 9.9 次 LLM / 6.2 次工具）。
        _noact_key = f"noact_{state.get('intent_id') or 0}"
        if (messages and not getattr(messages[-1], "tool_calls", None)
                and getattr(messages[-1], "type", "") == "ai"
                and not state.get("wrapup")):
            _cnt = int((ctx.extra.get(_noact_key) or 0)) + 1
            ctx.extra[_noact_key] = _cnt
            if _cnt <= 2:
                messages.append(HumanMessage(
                    "【必须动手】上一步你只给了判断、没有调用任何工具 —— 这一步必须做一件具体的事："
                    "调一个工具（读证据/发请求/跑命令），或者用 `finish_intent` 结束并写清楚结论与卡点。"))
        for msg in state.get("steer", []) or []:
            messages.append(HumanMessage(f"[规划者中途纠偏] {msg}"))
        # 最少步数（docs/114 C1）：模型想立刻收尾，但本意图还没做够动作。
        # 实测 bctf2026-16 = 164 个意图 / 207 次工具调用（1.26 步/意图），
        # 每回收一次就是一次完整 planner（10–16 秒）→ 177 次规划占掉 54 分钟的 65%；
        # 成功题的"工具/意图"是 3.2–7.2。这里只**提醒一次**，不阻止它结束。
        _min_steps = int(getattr(ctx.settings, "intent_min_steps", 3) or 0)
        _nkey = f"nudged_{state.get('intent_id') or 0}"
        if (_min_steps > 0 and not ctx.extra.get(_nkey) and not state.get("wrapup")
                and 0 < _steps_now < _min_steps
                and messages and not getattr(messages[-1], "tool_calls", None)):
            ctx.extra[_nkey] = True
            messages.append(HumanMessage(
                f"【最少步数】本意图到目前为止只执行了 {_steps_now} 步（建议 ≥ {_min_steps}）。\n"
                "判据还没满足就继续推进（直接调工具），别急着收尾；"
                "确实已经做完、或者确认这条路过不去，再结束本意图。"))
        # 枚举脚本化（docs/120 P1-3 / docs/121）：实测 bctf2026-04 连续十几条 bash，
        # 每条都是一个 python heredoc 试"解密参数"的一种组合（异或顺序/长度前缀/字节序），
        # 每条间隔 3–20 秒。正确做法是**一个脚本把所有组合一次跑完**（1 次调用、2 秒），
        # 把结果一次打印出来再判断。这里在该意图已经试到第 6 步后提醒一次。
        _enum_key = f"enum_hint_{state.get('intent_id') or 0}"
        if (not ctx.extra.get(_enum_key) and not state.get("wrapup")
                and _steps_now >= 5):
            ctx.extra[_enum_key] = True
            messages.append(HumanMessage(
                "【枚举方式】如果你正在「一次试一个参数组合」（偏移/长度/异或顺序/编码变体…），"
                "别一条命令试一个 —— 把**剩余所有组合写进一个脚本一次跑完**，"
                "把每组的结果一起打出来再判断。单条命令试一个组合，会把预算耗在往返上。"))
        # 世界状态增量只保留最新一条：先把上一步注入的增量摘掉（并记住 id，稍后用
        # RemoveMessage 从 checkpoint 历史里删掉），避免它们被折叠进历史台账或随步数累积。
        messages, _prior_delta_ids = _strip_world_delta_messages(messages)
        # 上下文预算：**折叠成台账**，不删除。
        # 旧实现（trim_for_model + shrink 到 1200 字符）会让模型只剩最近 3–4 次调用，
        # 于是它重发同样的请求、或去文件系统找一个其实从未落盘的文件（heapdump 那一题）。
        # 折叠后的台账保留每一步的工具名/入参/结果首行/@out 句柄，正文随时可取回。
        messages = compact_for_model(messages, budget_chars=_history_budget,
                                     keep_head=2, keep_tail=_keep_tail)
        # 幸存者仍然可能很长：压到 6000 字符（正文已在 @out 句柄里，可 fetch_output 取回）
        messages = shrink_tool_messages(messages, keep_full=3, cap=6_000)
        # 最后一道保险：任何裁剪/中断导致的 tool_calls 缺口都补齐，避免 provider 400
        messages = ensure_tool_pairs(messages)
        # 控制面：模型调用前拉取世界状态/问题状态增量（步级）。空增量不注入；注入在
        # ensure_tool_pairs 之后、作为末尾 HumanMessage，不破坏工具调用/结果配对。
        _delta_text = await _compute_world_delta(ctx, int(state.get("intent_id") or 0))
        messages, _delta_msg = _inject_world_delta(messages, _delta_text)
        # 成本归因：role 仍固定为 "worker"（兼容历史 KPI），真实子角色记入 role_detail；
        # 没有专业角色时记 "worker"，避免新旧数据混成同一空串分组。
        _role_detail = str((getattr(ctx, "extra", None) or {}).get("role") or "").strip() or "worker"
        try:
            bound = (_wrap_model() if state.get("wrapup")
                     else _model_for(str((state.get("intent") or {}).get("summary") or "")))
            resp = await call_model(bound,
                                    messages, ctx.store, task_id=ctx.task_id,
                                    role="worker",
                                    role_detail=_role_detail,
                                    purpose=f"intent#{state.get('intent_id') or 0}",
                                    intent_id=int(state.get("intent_id") or 0))
        except Exception as exc:
            # 模型超时/网络抖动不该让整个任务挂掉：结束本意图，让规划者换路
            await ctx.store.add_activity(
                ctx.task_id, int(state.get("intent_id") or 0), 0, "worker", "模型调用失败",
                f"{type(exc).__name__}: {exc}"[:400], kind="system")
            from langchain_core.messages import AIMessage as _AI
            return {"messages": [_AI(content="（模型调用失败，结束本意图）")],
                    "steps": int(state.get("steps", 0)) + 1,
                    "writes": dict(ctx.extra.get("writes") or {})}
        _delta_out: list[Any] = []
        if _prior_delta_ids:
            # 旧增量从状态中移除，模型上下文/checkpoint 都只保留最新一条。
            _delta_out.extend(RemoveMessage(id=mid) for mid in _prior_delta_ids)
        if _delta_msg is not None:
            _delta_out.append(_delta_msg)
        out: dict[str, Any] = {
            "messages": [*_delta_out, resp],
            "steps": int(state.get("steps", 0)) + 1,
            "writes": dict(ctx.extra.get("writes") or {}),
        }
        if state.get("wrapup"):
            out["wrap_steps"] = int(state.get("wrap_steps", 0)) + 1
        if state.get("steer"):
            out["steer"] = []
        return out

    def after_agent(state: WorkerState) -> Literal["tools", "wrapup", "settle"]:
        msgs = state.get("messages") or []
        last = msgs[-1] if msgs else None
        has_calls = bool(getattr(last, "tool_calls", None))
        # 收尾阶段：只写不探，写够了（或模型自己想停）就结算
        if state.get("wrapup"):
            if int(state.get("wrap_steps", 0)) >= _settle_turns or not has_calls:
                return "settle"
            return "tools"
        # 意图级预算：planner 可以给 steps（侦察 8 / 常规 20 / 利用 40），程序夹在全局上限内
        budget = int((ctx.extra or {}).get("intent_steps") or max_steps)
        _hard_min = int((ctx.extra or {}).get("hard_min_steps") or 0)
        if _hard_min:
            budget = max(budget, _hard_min)
        budget = max(4, min(max_steps * 2, budget))
        if int(state.get("steps", 0)) >= budget:
            # 预算用尽 ≠ 直接结束：先给几轮"只写不探"的机会把上下文里的结论落库。
            # 没有这一步，模型探测到的东西会随上下文一起消失（实测：heapdump 拿到了、
            # 预签名 URL 拿到了、端点列表拿到了，图里一条都没有）。
            return "wrapup" if _settle_turns > 0 else "settle"
        # 空转早停（docs/36x）：连续 N 个工具步全是拦截/重复/空手收口，且本意图已经跑了
        # 足够步数 → 不再让模型原地重试，进入"只写不探"的收尾（不直接 settle，避免丢掉
        # 已经拿到但还没写回的上下文）。只要出现过任意一个有效工具结果，计数自动清零。
        _stall_n = int(getattr(ctx.settings, "worker_stall_blocked_steps", 4) or 0)
        _stall_min = int(getattr(ctx.settings, "worker_stall_min_steps", 8) or 0)
        if (_stall_n > 0 and not ctx.extra.get("stall_stopped")
                and int(state.get("steps", 0)) >= _stall_min
                and consecutive_blocked_steps(msgs, limit=_stall_n + 1) >= _stall_n):
            ctx.extra["stall_stopped"] = True
            return "wrapup" if _settle_turns > 0 else "settle"
        return "tools" if has_calls else "settle"

    def after_tools(state: WorkerState) -> Literal["agent", "settle"]:
        """工具执行后的路由：终态工具被系统接受 → 立即结算，不再多跑一轮 LLM。

        实测同一任务 238 次 accepted finish_intent / 130 条 done 意图：模型在
        finish_intent 已被接受后还会再调一次（多一次 LLM + 多一次工具）。这里
        self_eval 已落且最后一步含 finish_intent/kill_work 就直接 settle。
        被门禁拒绝（"暂不记为完成"）或判据降级（downgraded）时 self_eval 不会让
        早停成立，模型仍可继续补证。收尾阶段同样适用（写完即可结束）。
        """
        if bool(getattr(ctx.settings, "worker_terminal_early_stop", True)):
            try:
                hit = terminal_tool_accepted(
                    state.get("messages") or [], (ctx.extra or {}).get("self_eval"))
            except Exception:
                hit = ""
            if hit:
                return "settle"
        return "agent"

    async def wrapup(state: WorkerState) -> dict[str, Any]:
        iid = int(state.get("intent_id") or 0)
        _why = ("空转早停：连续多个工具步全是拦截/重复/空手收口 → 只写不探，把已有结论落库"
                if (ctx.extra or {}).get("stall_stopped")
                else f"意图预算已用尽，给 {_settle_turns} 轮**只写不探**，把已识别的结论落库")
        await ctx.store.add_activity(
            ctx.task_id, iid, 0, "system", "进入收尾写回阶段",
            _why,
            kind="system")
        return {"messages": [HumanMessage(_settle_prompt())],
                "wrapup": True, "wrap_steps": 0}

    async def settle(state: WorkerState) -> dict[str, Any]:
        writes = state.get("writes") or {}
        iid = int(state.get("intent_id") or 0)
        # 平台兜底：模型常常"做了但没写回"。过去这里会补一条 synthetic 事实，
        # 结果是**每条意图都"有产出"**（实测 105/111、113/117、115/123，≈95%），
        # 而那些"事实"其实是执行日志（"HTTP 404×14, 200×3"），不是知识：
        #   · 稀释了 reviewer 的判断（它看到 110 条事实、0 发现）；
        #   · 虚高了产出统计与手工矩阵；
        #   · 最糟的是把一堆 URL 灌进了 fact_text，喂给"跳过重复侦察"的判据，
        #     让后半程几乎派不出意图（见 docs/94）。
        # 现在只写 activity（可检索、可回看），**不进事实图、不计入产出**。
        if iid and int(writes.get("facts", 0)) == 0 and int(writes.get("findings", 0)) == 0:
            tools_msgs = [m for m in (state.get("messages") or [])
                          if m.__class__.__name__ == "ToolMessage"]
            if tools_msgs:
                blob = "\n".join(str(getattr(m, "content", "")) for m in tools_msgs)
                summary = _summarize_tool_run(blob, (state.get("intent") or {}).get("summary", ""))
                with contextlib.suppress(Exception):
                    await ctx.store.add_activity(
                        ctx.task_id, iid, 0, "system",
                        "执行摘要（系统记录，不计入事实）",
                        summary[:800], kind="tool")
        # 客观统计写进意图节点（detail = 状态｜统计）：planner 拿到的是事实，
        # "这说明什么、下一步怎么办"由它自己判断
        why = ""
        if iid and int(writes.get("findings", 0)) == 0:
            blob2 = "\n".join(str(getattr(m, "content", ""))
                              for m in (state.get("messages") or [])
                              if m.__class__.__name__ == "ToolMessage")
            if blob2:
                why = _run_stats(blob2)
                with contextlib.suppress(Exception):
                    await ctx.store.add_activity(ctx.task_id, iid, 0, "system", "意图统计",
                                                 why, kind="system")
        total = sum(int(v) for v in writes.values())
        # `no_result` 的语义是"**没做事**"，不是"没写知识"。
        # 执行日志移出事实图之后（docs/94 #3），意图跑几十次工具、拿到大量响应、
        # 但没提炼成事实是常态 —— 旧判据 sum(writes)==0 会把它们全标成 no_result，
        # 于是 planner 看到"200 条意图里 40 多条没结果"，误以为整批方向都废了。
        # 实测 bctf2026-04：48 条 blocked 里 42 条都是这个假信号。
        # `no_result` 的语义是"**没产出**"。判据改成**图上有没有边**：
        # 旧判据看"有没有 ToolMessage"，于是 704 个结束意图里 0 个 no_result，
        # 而实际有 585 条（48%）与任何事实/资产都没有边 —— 零产出信号完全瞎了。
        _edges = 0
        if iid:
            with contextlib.suppress(Exception):
                _r = await ctx.store._fetchone(
                    "SELECT COUNT(*) c FROM exploration_edges WHERE from_id=?", (iid,))
                _edges = int((_r["c"] if _r else 0) or 0)
        reason = "completed" if (total > 0 or _edges > 0) else "no_result"
        # 结构化自评（docs/83 P0-2）：模型调过 finish_intent 就用它的；
        # 没调就按客观统计兜底（done 取决于有没有产出），并把"有没有写自评"记录下来。
        se = dict(ctx.extra.get("self_eval") or {})
        if not se:
            # done 仍要求"真有产出"（写了事实/资产/发现），不因为跑过工具就算完成；
            # reason 只表达"有没有做事"，两者不是一回事。
            se = {"done": total > 0, "blocked_by": "", "next_hint": "",
                  "confidence": 0.4, "self_reported": False}
        else:
            se["self_reported"] = True
        # 角色产物交接门禁（docs/343 P1-2）：done=true 必须交付本角色最小产物；
        # 缺产物 → done 降级 false + blocked_by/next_hint（退回本角色补齐），并落活动/账本。
        # 门禁自身/写入失败也可见（hooks fallback），不拖垮 worker。
        _role_gate = str((getattr(ctx, "extra", None) or {}).get("role") or "")
        if _role_gate and _role_gate != "worker":
            from qsight.core import hooks as _hooks_s

            _gate_res = await _hooks_s.safe_hook(
                ctx.store, ctx.task_id, "role_handoff.enforce_worker_handoff",
                module="qsight.core.role_handoff", attr="enforce_worker_handoff",
                args=(ctx.store, ctx.task_id, _role_gate, se),
                kwargs={"intent_id": iid, "writes": writes},
                default=None, source="qsight.core.role_handoff", intent_id=iid)
            if (isinstance(_gate_res.value, dict)
                    and isinstance(_gate_res.value.get("self_eval"), dict)):
                se = _gate_res.value["self_eval"]
                if se.get("handoff_failure"):
                    # 让 solver_controller._ingest_results 不把被拒的 done=true 当作
                    # completed 证据回写（它按 done or terminal in (completed, done) 判断）。
                    reason = "handoff_back"
        # 控制面收尾：先 finish_attempt（释放 claim + 判定是否被取代），再落终态。
        # 被取代/claim 丢失 → 状态 cancelled、不调 on_intent_finished；正常 → done。
        # settle 无提前 return；即使后续落库步骤失败，claim 也已在此释放。
        _outcome: dict[str, Any] = {}
        if iid:
            _outcome = await _finalize_intent_settle(
                ctx, iid, reason, se, writes,
                why=why, steps=int(state.get("steps", 0) or 0))
            reason = str(_outcome.get("terminal_reason") or reason)
            se = dict(_outcome.get("self_eval") or se)
        return {
            "terminal_reason": reason,
            "results": [{
                "intent_id": iid,
                "terminal": reason,
                "steps": int(state.get("steps", 0)),
                "facts": int(writes.get("facts", 0)),
                "assets": int(writes.get("assets", 0)),
                "findings": int(writes.get("findings", 0)),
                "self_eval": se,
                "superseded": bool(_outcome.get("superseded")),
            }],
        }

    _tool_node = ToolNode(tools, handle_tool_errors=True)

    async def tools_node(state: WorkerState) -> dict[str, Any]:
        """执行工具，并给超长输出建句柄。

        为什么放在这一层：模型看到的成本 = 工具返回的字符串长度，而"证据不能丢"。
        在工具节点统一改写成「头部 + @out:<id>」，任何工具都自动获得可回读能力，
        且不必改 50 多个工具的实现。
        """
        out = await _tool_node.ainvoke(state)
        msgs: list[Any] = []
        for m in (out or {}).get("messages", []) or []:
            raw = m.content if isinstance(m.content, str) else str(m.content)
            shown = output_store.clip(ctx, raw, tag=str(getattr(m, "name", "") or "tool"),
                                      inline=_inline_chars)
            if shown is not raw and shown != raw:
                m = ToolMessage(content=shown, tool_call_id=getattr(m, "tool_call_id", ""),
                                name=getattr(m, "name", None))
            msgs.append(m)
        return {**(out or {}), "messages": msgs}

    g = StateGraph(WorkerState, output_schema=WorkerOutput)
    g.add_node("prepare", prepare)
    g.add_node("agent", agent)
    g.add_node("tools", tools_node)
    g.add_node("wrapup", wrapup)
    g.add_node("settle", settle)
    g.add_edge(START, "prepare")
    g.add_edge("prepare", "agent")
    g.add_conditional_edges("agent", after_agent,
                            {"tools": "tools", "wrapup": "wrapup", "settle": "settle"})
    g.add_conditional_edges("tools", after_tools, {"agent": "agent", "settle": "settle"})
    g.add_edge("wrapup", "agent")
    g.add_edge("settle", END)
    return g.compile(name="worker", checkpointer=checkpointer)
