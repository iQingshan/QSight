"""执行期的**出路建议**：在熔断/拦截发生时，给出"基于当前已有能力"的具体下一步。

为什么要独立成模块：这类文本会让 `core/tools.py` 继续膨胀（那个文件有行数护栏，
且它已经承担了工具实现）。更重要的是——建议应当基于**客观事实**（已经有哪些入口、
哪些返回了 200）生成，而不是写死"这种情况用那个工具"。纯函数、无 IO，容易测。

设计原则：
* 只陈述"你手上已经有什么、可以用它做什么"，**不规定打法**；
* 没东西可说时返回空列表，由调用方兜底，绝不编造能力。
"""

from __future__ import annotations

import contextlib
from typing import Any

from qsight.core import guards as _guards
from qsight.core.guards import _host_of_url, blind_gate, family_of  # noqa: F401
from qsight.core.debts import untested_tips  # 库内欠账的同步视图（IO 在 core/debts.py）
from qsight.core.variants import (  # 变体熔断的实现主体（docs/134 从本文件拆出）
    VARIANT_AFTER, VARIANT_TTL, norm_path, variant_block, variant_key, variant_note)
from qsight.core.variants import _variants
from qsight.core.variants import status_of as _status_of


# --------------------------------------------------------------------------- #
# 通道健康度：某个 (method, host, 路径首段) 反复超时/5xx 之后，别再用它
# --------------------------------------------------------------------------- #
#: 连续失败到多少算"这条通道死了"（超时/连接失败 vs 5xx 分开计）
DEAD_AFTER = {"conn": 2, "server": 3}
#: 死亡状态保持多久（秒）。到点自动复活，避免一次抖动把整条路永久封掉。
DEAD_TTL = 1800


def channel_key(method: str, url: str) -> str:
    """通道键：方法 + 主机 + 路径首段。

    为什么不是整条 URL：同一条链路上不同路径往往一起挂（服务被阻塞、
    单 worker 卡死、进程退出），按整条 URL 记账会把"同一个死服务"记成十几个健康通道。
    """
    host = _host_of_url(url)
    parts = [p for p in str(url or "").split("?")[0].split("/")[3:4] if p]
    return f"{str(method or 'GET').upper()} {host}/{parts[0] if parts else ''}".strip()


def _book(ctx: Any) -> dict[str, Any]:
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("channels", {})
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("_channel_book", {})
    return {}


def _classify(text: str, ms: int) -> str:
    """把一次调用的结果归成 conn / server / ok。只看客观痕迹。"""
    low = str(text or "").lower()
    if any(k in low for k in ("timed out", "timeout", "超时", "连接失败", "refused",
                              "unreachable", "connection attempts failed", "无法连接",
                              "failed to connect", "could not resolve", "no route to host")):
        return "conn"
    if ms > 60_000 and "exit=0" not in low:
        return "conn"
    import re as _re

    m = _re.findall(r'"status":\s*(\d{3})', str(text or ""))
    if m:
        worst = max(int(x) for x in m)
        if worst >= 500:
            return "server"
        if worst < 400:
            return "ok"
    return "ok" if "exit=0" in low or "200" in low else ""


def note_call(ctx: Any, tool: str, args: dict[str, Any], text: str, ms: int) -> str:
    """记录一次通道调用，返回给模型看的提示（可空）。

    * `http_request` 等 HTTP 工具：按 URL 记账；
    * **`bash` 里的 curl/wget 也要记** —— 实测 6h 评测里 curl 走了 bash，
      于是流量记录、通道健康度、重复检测全被绕过，重复率 50% 都没人拦。
    """
    import re as _re
    import time as _time

    try:
        ms = int(ms or 0)
    except (TypeError, ValueError):
        ms = 0
    # 候选事实（docs/119 P0-A）：把可直接读出的线索提到最前面，模型只需勾选/改写。
    # 放在这里而不是 _instrument，是为了不给已顶到上限的 tools.py 再加接线。
    # **结构化输出（JSON）不加前缀**：`http_scan` 这类工具返回纯 JSON，
    # 前面插一段文本会让调用方（含测试与下游解析）直接崩掉。
    _cand = ""
    with contextlib.suppress(Exception):
        from qsight.core.extract import harvest as _harvest

        _t = str(text or "").lstrip()
        if not (_t.startswith("{") or _t.startswith("[")):
            _cand = _harvest(tool, args or {}, text)
    # 外网通道健康度（P1-B）：失败累计，达阈值后 pre_check 会短路它。
    if tool == "exploit_search" and isinstance(getattr(ctx, "extra", None), dict):
        _low = str(text or "").lower()
        if any(k in _low for k in ("查询失败", "failed", "timeout", "timed out",
                                   "无法访问", "connection")):
            ctx.extra["_net_dead"] = int(ctx.extra.get("_net_dead") or 0) + 1
        elif "nvd" in _low or "github" in _low:
            ctx.extra["_net_dead"] = 0
    now = _time.time()
    book = _book(ctx)
    # 意图级 IO 计数（docs/140 R1）：收口检查只看内存，不查库
    with contextlib.suppress(Exception):
        from qsight.core import recall as _recall

        _recall.count_io(ctx, tool)
    if tool == "bash":
        cmd = str((args or {}).get("command") or "")
        # 重复记账必须在**早退之前**：纯 python 命令没有 URL，原来在这里就 return 了，
        # 于是"同命令同输出重复 89 次"根本没人记（docs/126）。
        with contextlib.suppress(Exception):
            _guards.bash_repeat_note(ctx, cmd, text)
        # "成功但什么都没说"（docs/126 ①）：空输出是信息，必须回到模型眼前。
        _empty = _guards.empty_output_note(ctx, cmd, text)
        # 路径止血（docs/152）：`cd` 连续失败就换相对路径，别继续烧轮次
        with contextlib.suppress(Exception):
            _empty += _guards.cd_fail_note(ctx, cmd, text)
        # docs/326：用原始 HTTP fallback 拿到了真实状态行 → 解除该 host 的超时证据。
        with contextlib.suppress(Exception):
            _guards.note_fallback_response(ctx, cmd, text)
        pairs = _bash_targets(cmd)
        if not pairs:
            return _empty + _cand
        kind = _classify(text, ms)
        prefix = ""
        seen = book.setdefault("seen", {})
        for method, url in pairs[:5]:
            variant_note(ctx, method, url, text)      # 变体熔断：curl 也不能绕
            key = channel_key(method, url)
            ent = book.setdefault(key, {"fails": 0, "until": 0.0, "reason": "", "last": 0.0})
            ent["last"] = now
            if kind == "ok":
                ent["fails"] = 0
                ent["until"] = 0.0
                ent["reason"] = ""
            elif kind:
                ent["fails"] = int(ent.get("fails") or 0) + 1
                if ent["fails"] >= DEAD_AFTER.get(kind, 3):
                    ent["until"] = now + DEAD_TTL
                    ent["reason"] = "连续超时/连接失败" if kind == "conn" else "连续 5xx"
            skey = f"{method} {url}"
            if now - float(seen.get(skey) or 0) < 60 and not prefix:
                prefix = (f"[系统提示] 这条命令打的 {url[:90]} 在 60 秒内已经请求过；"
                          "结果大概率不变，先看已抓到的响应（traffic_search），别重复打。\n")
            seen[skey] = now
        if len(seen) > 400:                      # 只留最近的一批，别把 memo 撑爆
            for k in list(seen)[:200]:
                seen.pop(k, None)
        return prefix + _empty + _cand

    if tool == "session_send":
        # tcp 会话里拿到真实 HTTP 状态行 → 对应 host 的超时可解除（目标其实可达）。
        with contextlib.suppress(Exception):
            from qsight.core import sessions as _sess_live

            live = _sess_live.get(int((args or {}).get("session_id") or 0))
            _guards.note_fallback_response(
                ctx, str(getattr(live, "target", "") or ""), text)
        return _cand
    if tool not in {"http_request", "probe_many", "http_scan", "probe_variants"}:
        return _cand
    url = str((args or {}).get("url") or "")
    method = str((args or {}).get("method") or "GET")
    if not url:
        return _cand
    # 内容形态（docs/130 P0-1）：/api 却返回 HTML → 那是前端兜底页，不是数据
    _spa = _guards.spa_fallback_note(tool, method, url, text)
    if _spa:
        return _spa + _cand
    # 版本号占位符猜测（docs/129 P1-4）：/v1.0、/v2 连续 404 就拦一次
    _ver = _guards.version_guess_block(ctx, method, url)
    if _ver:
        return _ver + _cand
    # 批量工具连续打空 → 换轨（docs/127 L4）
    _bulk = ""
    with contextlib.suppress(Exception):
        from qsight.core import doctrine as _doc

        _bulk = _doc.bulk_escalation(ctx, tool, text)
    if _bulk:
        return _bulk + _cand
    key = channel_key(method, url)
    variant_note(ctx, method, url, text)             # 变体熔断
    # docs/326：工具层超时单独记账（按 host），并提示换原始 HTTP 传输层；
    # 真实 HTTP 响应会清零。必须在通道计数之前记，原文案返回路径都带上它。
    _to = ""
    if tool == "http_request":
        with contextlib.suppress(Exception):
            _to = _guards.note_http_timeout(ctx, url, text)
    # 感知层（docs/127 L1）：同端点同响应 → 产出事实 + 告知"信息增益为 0"。
    # 实测 16 题对同一个 200 端点打了 44 次；没有这一条，它永远不会自己发现。
    _same = _to
    with contextlib.suppress(Exception):
        from qsight.core import endpoints as _eps
        from qsight.core import perception as _pc

        _pc.novelty(ctx, text)
        _same += _pc.note_response(ctx, method, url, text)
        # flag 前置检测（docs/133 C）：响应里一出现 flag 形态就立刻登记 + 抢占，
        # 不等模型自己想起来提交（12 的候选 +3 分钟就有，系统 26 分钟没交）。
        # note_call 是同步函数，所以这里只**排一个任务**，登记与 boost 在事件循环里做。
        with contextlib.suppress(Exception):
            _flags = _guards.flag_seen(text)
            if _flags:
                from qsight.core import flags as _fl
                from qsight.core.perception import _spawn as _spawn2

                _spawn2(_fl.frontload(ctx, _flags))
                with contextlib.suppress(Exception):
                    from qsight.core import primitives as _pr2

                    _pr2.mark_data(ctx)      # 原语确实取到东西了（docs/137 P0-3）
                _same += (f"\n\n[检测到 flag] 响应里出现 `{_flags[0][:60]}`，已交给提交链（登记候选 + 最高优先级）"
                          " —— 下一步直接 `submit_flag`，不要再开新面。\n")
        _eps.note(ctx, method, url, _status_of(text), req_body=str((args or {}).get("body") or ""),
                  resp_text=text)
        with contextlib.suppress(Exception):
            from qsight.core import registration as _reg
            _same += _reg.note(ctx, url, text)
        # 异步 job（docs/135 ②）：服务端在跑、句柄到手 → 记成"在等"，别原地轮询。
        with contextlib.suppress(Exception):
            from qsight.core import jobs as _jobs

            _same += _jobs.track(ctx, url, text)
        # 原语确认（docs/135 ④）：任意文件读/执行/上传落地/SSRF/越权 → 推一条"用它取数据"。
        with contextlib.suppress(Exception):
            from qsight.core import primitives as _prim

            _same += _prim.note(ctx, text, source=tool)
            # 取到东西了（凭据/密钥/私有数据/目标物都算）→ 解除"未取数据"
            if _prim.data_seen(text):
                _prim.mark_data(ctx)
                with contextlib.suppress(Exception):
                    from qsight.core import findings_flow as _ff
                    from qsight.core.perception import _spawn as _spawn_mem

                    _spawn_mem(_ff.note_used(ctx))     # 高危发现"已被使用"（docs/140 R2）
            # 翻案（docs/142 Q3）：新证据与被否方向重叠 → 投复核意图 + 给互补手段
            with contextlib.suppress(Exception):
                from qsight.core import reopen as _ro
                from qsight.core.perception import _spawn as _spawn_ro

                _spawn_ro(_ro.reconsider(ctx, text))
        # 拦截 ≠ 不存在（docs/135 ③）：403/405/WAF 不是"没漏洞"，是"这个载荷被挡"。
        with contextlib.suppress(Exception):
            _icpt = _guards.intercept_note(tool, method, url, text)
            if _icpt:
                _same += _icpt
        # 单端点隧道（docs/137 P1-1）：同一 (method,path) 到 25 次就强制换维度
        with contextlib.suppress(Exception):
            _tun = _guards.tunnel_note(ctx, f"{method.upper()} {norm_path(url)}")
            if _tun:
                _same += _tun
        # 可能是自研 mockup（docs/155 P3）：框架默认路径连吃 404 且无框架指纹 → 关掉该假设
        with contextlib.suppress(Exception):
            _same += _guards.mockup_note(ctx, url, 0, text)
        # 大输出回读（docs/137 T1 / 140 R1）：落盘了就直接把原文开头附上，别重发请求
        with contextlib.suppress(Exception):
            from qsight.core import recall as _recall

            _same += _guards.spill_hint(text)
            _same += _recall.spill_excerpt(text, ctx.store, task_id=ctx.task_id)
        # 身份捕获（docs/137 P0-4）：拿到 cookie/token 立刻登记并告诉模型怎么复用。
        # note_call 是同步的，登记在事件循环里做，这里只排任务 + 给一句同步提示。
        with contextlib.suppress(Exception):
            from qsight.core import sessions as _sess2
            from qsight.core.perception import _spawn as _spawn3

            if _sess2.looks_new_identity(text):
                _spawn3(_sess2.capture(ctx, url, text))
                _same += ("\n\n[身份已捕获] 响应里出现了新的 cookie/token，正在登记为凭据。"
                          "下一步用 `http_request(..., credential_id=N)` 带着它去读需要身份的数据；"
                          "**不要再用同一个账号重复登录**。")
        # HTML/JS 200 计数（docs/191 P1-2）：用于"收口前先提取入口页"的欠账
        with contextlib.suppress(Exception):
            if tool in ("http_request", "harvest_frontend", "browse") and int(_status_of(text) or 0) < 400:
                _low = str(text or "")[:4000].lower()
                if any(k in _low for k in ("<html", "<!doctype", "<script", "function(", "webpack")):
                    _ho = _memo(ctx, "html_ok")
                    _ho["n"] = int(_ho.get("n") or 0) + 1

        # 格式层失败计数（docs/190 P0-2）：400/405/415/422 说明"发的东西不对"，
        # 不是"接口不存在"。同端点累计到 2 次就强制转向 probe_format。
        with contextlib.suppress(Exception):
            _code = _status_of(text)
            if tool == "http_request" and int(_code or 0) in (400, 405, 415, 422):
                _fmt_book = _memo_fmt(ctx)
                from qsight.core.normalize import endpoint_key as _ek

                _key = _ek(method, url)
                _fmt_book[_key] = int(_fmt_book.get(_key) or 0) + 1

        # 撞墙时的"手上还有什么"（docs/164 / 166 / 168）：
        # ① 替代动作——存活入口 / 已打过的死路 / 手上的凭据（全部来自 memo，零 IO）；
        # ② 库内欠账——已发现但没有任何意图锚定的资产（异步刷新 → 同步缓存）。
        # 只在**这次没打出东西**时追加：成功响应里塞清单会把 prompt 撑爆、且没有信息量。
        with contextlib.suppress(Exception):
            _head = str(text or "")[:200]
            _bad = ("ERROR" in str(text or "")[:120]) or ("HTTP 4" in _head) or ("HTTP 5" in _head)
            if _bad and tool in ("http_request", "probe_many", "http_scan", "probe_variants"):
                _same += _guards.alt_actions(ctx, limit=2)
                _tips = untested_tips(ctx)
                if _tips:
                    _same += ("\n\n**库里还有未测资产**：" + "、".join(f"`{t}`" for t in _tips)
                              + "\n这些是已发现但没有任何意图锚定的入口 —— 从它们派单"
                                "比继续猜路径有依据得多。")
    # 通道健康度计数**必须在"提前返回"之前**：如果 `_same` 非空就直接 return，
    # 一个"既回了点东西又连不上"的通道永远攒不满失败次数 → 判不死（实测回归）。
    kind = _classify(text, ms)
    if kind:
        ent = book.setdefault(key, {"fails": 0, "until": 0.0, "reason": "", "last": 0.0})
        ent["last"] = now
        if kind == "ok":
            ent["fails"] = 0
            ent["until"] = 0.0
            ent["reason"] = ""
        else:
            ent["fails"] = int(ent.get("fails") or 0) + 1
            if ent["fails"] >= DEAD_AFTER.get(kind, 3):
                ent["until"] = now + DEAD_TTL
                ent["reason"] = ("连续超时/连接失败" if kind == "conn" else "连续 5xx")
    if _same:
        return _same + _cand
    # 「这个接口要文件」的强制改道（docs/126）：09/38 在 400/415 上耗掉几十步，
    # 因为服务端说的是"要 multipart 文件"，而模型一直在发 JSON 或手搓 body。
    _up = _guards.upload_redirect(tool, dict(args or {}), text)
    if _up:
        return _up + _cand
    return _cand


_BASH_URL = __import__("re").compile(r"https?://[^\s'\"<>|;()]+")


def _bash_targets(command: str) -> list[tuple[str, str]]:
    """从 bash 命令里认出 curl/wget 打的目标（method, url）。"""
    cmd = str(command or "")
    if not any(k in cmd for k in ("curl", "wget", "http://", "https://")):
        return []
    method = "GET"
    if __import__("re").search(r"-X\s*(POST|PUT|PATCH|DELETE)", cmd, __import__("re").I):
        method = __import__("re").search(r"-X\s*(POST|PUT|PATCH|DELETE)", cmd,
                                         __import__("re").I).group(1).upper()
    elif any(k in cmd for k in ("-d ", "--data", "-F ", "--form", "--upload-file")):
        method = "POST"
    out: list[tuple[str, str]] = []
    for m in _BASH_URL.finditer(cmd):
        u = m.group(0).rstrip(".,")
        if sum(1 for x in out if x[1] == u) == 0:
            out.append((method, u))
    return out


def is_dead(ctx: Any, method: str, url: str) -> str:
    """该通道是否已判死。返回原因（空串=健康）。"""
    import time as _time

    ent = _book(ctx).get(channel_key(method, url)) or {}
    if float(ent.get("until") or 0) > _time.time():
        left = int((float(ent["until"]) - _time.time()) // 60)
        return f"{ent.get('reason') or '连续失败'}（约 {left} 分钟后可重试）"
    return ""


def dead_channels(ctx: Any, limit: int = 6) -> list[dict[str, Any]]:
    """当前判死的通道列表（最近的在前）。"""
    import time as _time

    now = _time.time()
    rows = [dict(k=k, **v) for k, v in _book(ctx).items()
            if float(v.get("until") or 0) > now]
    rows.sort(key=lambda r: -float(r.get("last") or 0))
    return rows[:limit]


def dead_block(ctx: Any) -> str:
    """给 worker/planner 态势用的一段客观说明（没有死通道时返回空串）。"""
    rows = dead_channels(ctx)
    if not rows:
        return ""
    lines = [f"- `{r['k']}`：{r.get('reason') or '连续失败'}"
             f"（连续失败 {int(r.get('fails') or 0)} 次）" for r in rows]
    return ("## 已判死的通道（客观记录，别再用它们；换等价通道或换层）\n"
            + "\n".join(lines)
            + "\n注意：**工具层/通道层反复超时 ≠ 目标不可达**（原始 TCP/Python 客户端可能仍正常）。"
              "优先换传输层（`session_open(kind=\"tcp\", …)` + `session_send`，或 bash 里的 Python socket 原始 HTTP），"
              "仍受 scope/egress 校验；不要在同一通道上继续加并发或盲重试。")



def blind_stop(host: str, rows: list[dict[str, Any]]) -> str:
    """某主机连续路径猜测无结果时的回复：给定已验证能力的替代出路。

    实测动机：bctf2026-36 被这条熔断拦了 **109 次**。它知道该换，但不知道能换成什么，
    于是一次次猜下一个路径名 —— 拦住了动作，没拦住浪费。
    """
    outs: list[str] = []
    rd = [r for r in rows if any(k in str(r.get("url") or "").lower()
                                 for k in ("/pwn", "file=", "path=", "raw", "download"))]
    ok = [r for r in rows if 200 <= int(r.get("status") or 0) < 300]
    if rd:
        outs.append(f"你已有读文件/传路径的入口（{str(rd[-1].get('url'))[:70]}…）："
                    "用它读 /proc/self/cmdline、/proc/self/maps、启动脚本、应用配置 —— "
                    "真实路径写在那里，比猜目录名准得多。")
    if ok:
        outs.append(f"本主机有 {len(ok)} 条 200，最新一条 {str(ok[-1].get('url'))[:70]} —— "
                    "在有响应的入口上做参数/方法/身份维度验证，命中率远高于扩展新路径。")
    if any(str(r.get("url") or "").endswith(".js") or "/static/" in str(r.get("url") or "")
           for r in rows):
        outs.append("已抓过 JS/静态资源：真实接口路由通常就写在里面，先在已有响应里搜。")
    if not outs:
        outs.append("换一类输入：从已知页面/报错/JS 提取真实路由，或对已 200 的入口做参数级探测。")
    return ("[系统事实] 对 " + host + " 已连续多次路径猜测无结果（404/400），"
            "这条路径不再放行。\n" + "\n".join(f"- {x}" for x in outs)
            + "\n具体走哪条由你判断；但上面任何一条成立时，继续猜目录名都是最差的选项。")


#: 别的工作区路径（docs/121：跨任务窥探）
_WS_PATH = __import__("re").compile(r"workspaces[/\\](t_[0-9a-f]{8,})")


# --------------------------------------------------------------------------- #
# 前置守卫二：变体熔断（docs/114 D1）—— 逻辑主体在 core/variants.py（docs/134 拆出）
# --------------------------------------------------------------------------- #
def _memo_fmt(ctx: Any) -> dict:
    """格式层失败计数（按 `METHOD path`）。"""
    tm = getattr(ctx, "task_memo", None)
    if not isinstance(tm, dict):
        extra = getattr(ctx, "extra", None)
        tm = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    book = tm.setdefault("fmt_fail", {})
    return book if isinstance(book, dict) else {}


def pre_check(ctx: Any, tool: str, args: dict[str, Any]) -> str | None:
    """工具执行**前**的守卫。返回 None = 放行；返回字符串 = 直接把这段话当工具结果返回。

    只拦"零信息量的重复"，不改工具可用性：独白（单条 echo）/ 变体熔断 / 外网不可达。
    """
    args = args or {}
    # 统一前置守卫（docs/137–142）：占位符 / bash 重复 / 否定门槛 / 收口检查 /
    # 步数预算 / 越界目标。逻辑都在 core/guards.py 与 core/recall.py，这里只接线。
    _pre = _guards.pre_gate(ctx, tool, dict(args))
    if _pre:
        return _pre
    # 外网依赖工具短路（docs/119 P1-B）：实测 exploit_search 13 次调用 11 次失败，
    # 因为评测环境只有内网，而它要连 NVD/GitHub（每次白等最多 25 秒）。连续失败 2 次即认定不可用。
    if tool == "exploit_search":
        _memo = getattr(ctx, "extra", None)
        _n = int((_memo or {}).get("_net_dead") or 0) if isinstance(_memo, dict) else 0
        if _n >= 2:
            return (f"[跳过] 公开情报源（NVD/GitHub）在本环境不可达 —— 已连续失败 {_n} 次。\n"
                    "改用：`search_experience`（本地经验库）、已抓到的响应/JS，或直接分析目标行为。")
    if tool == "bash":
        cmd = str(args.get("command") or "")
        # 跨任务 workspace（docs/121）：所有任务的工作区都在 data/workspaces/ 下，
        # 用绝对路径就能翻到别人的目录。实测 bctf2026-04 用
        # `for d in .../workspaces/t_1a25bfe21e2 .../t_1a25bfe549a` 去读别的题的产物。
        # 拦掉：别的任务的文件既拿不到有用结论，还会污染判断（不同题的 flag 不通用）。
        _m = _WS_PATH.search(cmd)
        if _m and _m.group(1) != str(getattr(ctx, "task_id", "")):
            return (f"[拦截] 这条命令要访问**别的任务**的工作区（{_m.group(1)}）。\n"
                    f"你自己的工作区是 cwd（{getattr(ctx, 'workdir', '?')}）。"
                    "每个任务的产物互相独立 —— 跨任务翻目录拿不到有效结论。")
        if _guards.is_monologue(cmd):
            return _guards.monologue_block()
        # 同命令重复熔断（docs/126）：04 把同一条 python 命令跑了 89 次、每次输出都空。
        _rep = _guards.bash_repeat_block(ctx, cmd)
        if _rep:
            return _rep
        _loop = _guards.blind_loop_note(ctx, cmd)
        if _loop:
            return _loop
        for method, url in _bash_targets(cmd)[:3]:
            msg = variant_block(ctx, method, url)
            if msg:
                return msg
        return None
    if tool in {"http_request", "probe_many", "http_scan", "probe_variants"}:
        url = str(args.get("url") or "")
        if url and tool == "http_request":
            # 只对**单请求**工具做前置熔断：probe_many/http_scan/probe_variants 本身就是
            # "一次打一批变体"的工具，把它们挡住等于禁用合法的批量验证。
            _dn = _guards.discovery_note(ctx, _variants(ctx))
            if _dn:
                return _dn
            return variant_block(ctx, str(args.get("method") or "GET"), url)
    return None
