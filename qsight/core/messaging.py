"""消息序列工具：给"要发给模型的消息"做安全裁剪 / 校验。

为什么需要这个
--------------
工具调用会把对话变成「AIMessage(tool_calls) → ToolMessage(同 id)」的严格配对。
长任务里为了省 token 会截断历史，若从中间一刀切，很容易切出：

    ToolMessage(孤儿)                       → 模型 API 直接 400
    AIMessage(tool_calls=[a,b]) + 只有 a 的 ToolMessage → 同样 400

OpenAI / DeepSeek 对这两点都严格（报 `messages with role 'tool' must be a response to a
preceding message with 'tool_calls'`）。所以裁剪必须**成对保留**。
"""

from __future__ import annotations

from typing import Any, Sequence

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage


def _tool_call_ids(msg: BaseMessage) -> list[str]:
    ids: list[str] = []
    for c in (getattr(msg, "tool_calls", None) or []):
        cid = c.get("id") if isinstance(c, dict) else None
        if cid:
            ids.append(str(cid))
    return ids


def trim_for_model(messages: Sequence[BaseMessage], *, keep_head: int = 2,
                   keep_tail: int = 20) -> list[Any]:
    """保留头部（system + 首个 human）与尾部窗口，且不破坏 tool 配对。"""
    msgs = list(messages or [])
    if len(msgs) <= keep_head + keep_tail:
        return _drop_orphan_tools(msgs)

    head = msgs[:keep_head]
    start = len(msgs) - keep_tail
    # 尾部窗口的起点不能是 ToolMessage：向前扩到它的 AIMessage(tool_calls)
    while start > keep_head and isinstance(msgs[start], ToolMessage):
        start -= 1
    tail = msgs[start:]
    # 头部不能以 tool 消息结尾（否则一样是孤儿）
    while head and isinstance(head[-1], ToolMessage):
        head.pop()
    return _drop_orphan_tools(head + tail)


def _drop_orphan_tools(msgs: list[Any]) -> list[Any]:
    """丢掉没有对应 AIMessage(tool_calls) 的 ToolMessage，以及无响应的 tool_calls。

    两件事都做：
    1. ToolMessage 找不到前置 tool_calls → 删；
    2. AIMessage 的 tool_calls 里有的 id 后面没有 ToolMessage → 从 tool_calls 里摘掉；
       若全被摘掉，就把它降级成普通 AIMessage（content 保留）。
    """
    out: list[Any] = []
    pending: dict[str, str] = {}          # tool_call_id -> message index
    for msg in msgs:
        if isinstance(msg, ToolMessage):
            cid = str(getattr(msg, "tool_call_id", "") or "")
            if cid and cid in pending:
                pending.pop(cid, None)
                out.append(msg)
            continue                      # 孤儿 tool 消息：丢弃
        if pending:
            # 上一批 tool_calls 没等到结果就被打断：清掉未响应的 tool_calls
            _strip_unanswered(out, pending)
            pending.clear()
        out.append(msg)
        for cid in _tool_call_ids(msg):
            pending[cid] = str(len(out) - 1)
    if pending:
        _strip_unanswered(out, pending)
    return out


def _strip_unanswered(out: list[Any], pending: dict[str, str]) -> None:
    for cid, idx in pending.items():
        try:
            msg = out[int(idx)]
        except (IndexError, ValueError):
            continue
        if not isinstance(msg, AIMessage):
            continue
        calls = [c for c in (msg.tool_calls or [])
                 if str((c or {}).get("id") or "") != cid]
        if calls:
            msg.tool_calls = calls
        else:
            # 没有可用的 tool_calls 了：保留文本内容，避免整条消息消失
            msg.tool_calls = []
            if not msg.content:
                out[int(idx)] = AIMessage(content="（工具调用被裁剪）")


def _brief(value: Any, limit: int) -> str:
    """把任意值压成一行短描述（不解释含义，只保证原样可辨）。"""
    if isinstance(value, dict):
        import json

        try:
            text = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            text = str(value)
    else:
        text = str(value or "")
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "…"


def _first_line(text: str, limit: int) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line and not line.startswith("<untrusted_data"):
            return line[:limit]
    return (text or "").strip()[:limit]


def compact_for_model(messages: Sequence[BaseMessage], *, budget_chars: int = 48_000,
                      keep_head: int = 2, keep_tail: int = 12) -> list[Any]:
    """按**字符预算**压缩历史：中间段折叠成一条「工具台账」，而不是删掉。

    与 `trim_for_model` 的区别（这是关键，不是风格差异）
    ---------------------------------------------------
    `trim_for_model` 把中间的消息整段丢弃。后果是模型对"我十分钟前做了什么、拿到了
    什么"完全没有记忆，于是重发同样的请求、或者去找一个它以为存在的文件 —— 实测
    就是 worker 在同一个 URL 上打十几轮、以及拿到 heapdump 后反复 `cd` 找文件。

    这里改成折叠：被移出窗口的每一步都留一行台账（工具名、入参摘要、结果首行、
    正文长度、以及 `@out:<id>` 句柄）。台账是**从真实调用算出来的**，不生成新结论，
    所以它不会给模型塞进任何它没做过的事；而句柄让正文随时可用 `fetch_output` 取回。

    头部（system + 首条人话）永不折叠 —— 意图与授权边界必须一直在线。
    """
    msgs = list(messages or [])
    if keep_tail <= 0 or keep_head < 0:
        return _drop_orphan_tools(msgs)
    total = 0
    for m in msgs:
        total += len(str(getattr(m, "content", "") or ""))
    if total <= int(budget_chars):
        return _drop_orphan_tools(msgs)

    head = msgs[:keep_head]
    while head and isinstance(head[-1], ToolMessage):
        head.pop()
    start = max(len(head), len(msgs) - int(keep_tail))
    while start > len(head) and isinstance(msgs[start], ToolMessage):
        start -= 1
    middle = msgs[len(head):start]
    tail = msgs[start:]
    if not middle:                                # 尾部本身就超预算：交给 shrink 处理
        return _drop_orphan_tools(head + tail)

    ledger = _ledger_lines(middle)
    if not ledger:
        return _drop_orphan_tools(head + tail)
    block = HumanMessage(content=(
        f"## 已折叠的历史（共 {len(middle)} 条消息，{total} 字符里移出了这一段的正文）\n"
        "下面是**你这一次运行里真实做过的动作**，逐条记录调用与结果首行；"
        "正文没丢——带 `@out:` 的用 `fetch_output(id=...)` 分段读回原文。\n"
        "需要复用某次响应时先查这里，不要重发同一个请求。\n\n"
        + "\n".join(ledger)
        + "\n\n（以上是历史台账，接着做当前这一步。）"))
    return _drop_orphan_tools(head + [block] + tail)


def _ledger_lines(msgs: Sequence[BaseMessage]) -> list[str]:
    """把一段消息渲染成台账行：`- tool(args) → 结果首行 · 字数 · @out:id`。"""
    import re as _re

    lines: list[str] = []
    head_of: dict[str, str] = {}
    pos: dict[str, int] = {}
    for msg in msgs:
        if isinstance(msg, AIMessage):
            calls = list(getattr(msg, "tool_calls", None) or [])
            text = str(getattr(msg, "content", "") or "").strip()
            if text and not calls:
                lines.append(f"- 思考：{_brief(text, 200)}")
                continue
            for call in calls:
                call = call or {}
                cid = str(call.get("id") or "")
                head_of[cid] = f"- `{call.get('name') or '?'}({_brief(call.get('args') or {}, 150)})`"
                lines.append(head_of[cid] + " →（无返回）")
                pos[cid] = len(lines) - 1
            continue
        if isinstance(msg, ToolMessage):
            cid = str(getattr(msg, "tool_call_id", "") or "")
            body = str(getattr(msg, "content", "") or "")
            note = f" → {_first_line(body, 160)}" if body.strip() else " →（空）"
            stat = f" · {len(body)}字"
            m = _re.search(r"@out:[0-9a-f]{8,32}", body)
            handle = f" · 全文 {m.group(0)}" if m else ""
            line = head_of.get(cid, "- 工具结果") + note + stat + handle
            if cid in pos and lines[pos[cid]].endswith("（无返回）"):
                lines[pos[cid]] = line
            else:
                lines.append(line)
    return [x for x in lines if x.strip()]


def shrink_tool_messages(messages: Sequence[BaseMessage], *, keep_full: int = 2,
                         cap: int = 1200) -> list[Any]:
    """把早期的工具输出压短：只保留最近 `keep_full` 条完整，其余截到 `cap` 字符。

    为什么必要：工具输出单条可达 16KB，尾部窗口 12 条就是 190KB 上下文，
    每步都要重新计费，而早期输出的价值远低于最近 2 条。
    """
    msgs = list(messages or [])
    idx = [i for i, m in enumerate(msgs) if isinstance(m, ToolMessage)]
    shrink = set(idx[:-keep_full]) if keep_full > 0 else set(idx)
    out: list[Any] = []
    for i, m in enumerate(msgs):
        if i not in shrink:
            out.append(m)
            continue
        text = str(getattr(m, "content", "") or "")
        if len(text) <= cap:
            out.append(m)
            continue
        # 带 @out 句柄的输出**必须保住结尾** —— 句柄在尾部，砍掉就等于把取回路线也砍了。
        if "@out:" in text:
            tail_n = min(600, cap // 3)
            cut = (text[:cap - tail_n]
                   + f"\n…[前 {cap - tail_n} 字符保留，正文见句柄]…\n"
                   + text[-tail_n:])
        else:
            cut = text[:cap] + f"\n…[已压缩：原 {len(text)} 字符，前 {cap} 字符保留]"
        out.append(ToolMessage(content=cut, tool_call_id=getattr(m, "tool_call_id", ""),
                               name=getattr(m, "name", None)))
    return out


def sanitize_for_model(messages: Sequence[BaseMessage]) -> list[Any]:
    """把任意来源的消息序列修成"API 可接受"：删孤儿 tool、摘掉没结果的 tool_calls。

    与 `trim_for_model` 的区别：不动长度，只保证配对合法。真实模型（OpenAI/DeepSeek）
    对配对极其严格，因此**每轮调用前都过一遍**最稳。
    """
    return _drop_orphan_tools(list(messages or []))


def ensure_tool_pairs(messages: Sequence[BaseMessage]) -> list[Any]:
    """补齐缺失的 tool 响应：让任何历史裁剪都不会造成 400。

    真实 provider 的硬约束：`AIMessage(tool_calls=[a,b])` 之后必须有 a、b 两条
    ToolMessage。裁剪/中断常常只留下其中一条，于是整个任务 400 失败
    （`insufficient tool messages following tool_calls message`）。
    这里对缺失的 id 补一条占位 ToolMessage，比删除 tool_calls 更保语义。
    """
    msgs = list(messages or [])
    out: list[Any] = []
    i = 0
    while i < len(msgs):
        msg = msgs[i]
        out.append(msg)
        ids = _tool_call_ids(msg) if isinstance(msg, AIMessage) else []
        if not ids:
            i += 1
            continue
        # 收集紧随其后的 tool 消息，找出缺哪些
        j = i + 1
        answered: set[str] = set()
        while j < len(msgs) and isinstance(msgs[j], ToolMessage):
            answered.add(str(getattr(msgs[j], "tool_call_id", "") or ""))
            out.append(msgs[j])
            j += 1
        for cid in ids:
            if cid not in answered:
                out.append(ToolMessage(content="（工具结果缺失/被裁剪）", tool_call_id=cid))
        i = j
    return out


def assert_tool_pairs(messages: Sequence[BaseMessage]) -> None:
    """调试/测试用：校验 tool 配对完整。"""
    open_ids: set[str] = set()
    for msg in messages:
        if isinstance(msg, AIMessage):
            open_ids = set(_tool_call_ids(msg))
        elif isinstance(msg, ToolMessage):
            cid = str(getattr(msg, "tool_call_id", "") or "")
            if cid not in open_ids:
                raise AssertionError(f"孤儿 ToolMessage: {cid}")
            open_ids.discard(cid)
