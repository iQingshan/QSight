"""工具输出句柄：让"已经拿到的证据"随时能被重新读取，而不是被上下文预算删掉。

为什么必须有这一层
-----------------
worker 的历史窗口是有预算的（每轮都要重付 token），所以任何"超预算就删"的实现
都会造成同一个后果：**模型十分钟前看到的响应，现在不存在了**。它不会说"我忘了"，
而是会重发同一个请求，或者去文件系统里找一个它以为存在、其实从未落盘的文件
（实测：拿到 35MB heapdump 后，模型反复 `cd` 到项目目录找那个 dump）。

上游 ARTEX 的做法是三层：工具输出落 `cmd-output/`、大正文换成
`@blob sha256:<hash>` 句柄、再用 `traffic_search / traffic_get / traffic_blob`
取回。这里做一个**与工具无关**的通用版：

* 任何工具的完整输出都能落成句柄（内容寻址，同一份正文只落一次）；
* 上下文里只保留头部 + 一句"全文 @out:<id>，共 N 字符"；
* 模型随时用 ``fetch_output(id, offset, limit)`` 分段读回原文。

这层与"上下文压缩"是配套的：压缩只允许丢掉**可重新取回**的东西。
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

#: 句柄在正文里的写法。压缩台账会原样保留它，模型据此找回原文。
HANDLE_PREFIX = "@out:"
HANDLE_RE = re.compile(r"@out:([0-9a-f]{8,32})")
_ID_RE = re.compile(r"^[0-9a-f]{8,32}$")

#: 单次 fetch_output 最多返回多少字符（避免"取回"又变成一个超大输出）。
MAX_FETCH = 40_000


def _root(ctx: Any) -> Path | None:
    try:
        base = Path(getattr(getattr(ctx, "settings", None), "data_dir", "data") or "data")
    except Exception:
        return None
    return base / "outputs" / str(getattr(ctx, "task_id", "0") or "0")


def put(ctx: Any, text: str, *, tag: str = "out") -> str:
    """把正文落成句柄，返回 id（12 位十六进制）。

    内容寻址：同一 tag + 同一正文永远得到同一个 id，重复落盘不会膨胀。
    """
    body = text or ""
    oid = hashlib.sha256((str(tag) + "\x00" + body).encode("utf-8", "replace")).hexdigest()[:12]
    root = _root(ctx)
    if root is None or not body:
        return oid
    try:
        root.mkdir(parents=True, exist_ok=True)
        path = root / f"{oid}.txt"
        if not path.exists():
            path.write_text(body, encoding="utf-8", errors="replace")
            (root / f"{oid}.meta").write_text(f"{tag}\t{len(body)}", encoding="utf-8")
    except Exception:
        return oid
    return oid


def _resolve(oid: str) -> str:
    raw = str(oid or "").strip()
    m = HANDLE_RE.search(raw)
    key = m.group(1) if m else raw.replace(HANDLE_PREFIX, "").strip()
    return key


def read(ctx: Any, oid: str, *, offset: int = 0, limit: int = 8_000) -> str:
    """按句柄读回原文的一段。``offset`` 越界时给出明确的边界提示。"""
    key = _resolve(oid)
    if not _ID_RE.match(key):
        return f"ERROR: 句柄格式不对：{oid!r}（应形如 @out:1a2b3c4d5e6f）"
    root = _root(ctx)
    if root is None:
        return "ERROR: 没有可用的输出目录（settings.data_dir 未配置）"
    path = root / f"{key}.txt"
    if not path.exists():
        return (f"ERROR: 本任务没有句柄 {key}（句柄只在产生它的任务内有效；"
                f"换任务后要重新取一次）")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:                      # pragma: no cover - IO 异常
        return f"ERROR: 读取失败 {type(exc).__name__}: {exc}"
    total = len(text)
    off = max(0, min(int(offset or 0), total))
    lim = max(1, min(MAX_FETCH, int(limit or 8_000)))
    chunk = text[off:off + lim]
    end = off + len(chunk)
    note = f"[@out:{key} 共 {total} 字符，本次返回 {off}–{end}]"
    if end < total:
        note += f"\n（还有 {total - end} 字符，把 offset 设为 {end} 继续读）"
    if off == 0 and total > len(chunk):
        note += "\n（也可以直接用 bash 在同目录 read_file 读全文）"
    return f"{note}\n{chunk}"


def read_all(ctx: Any, oid: str) -> str | None:
    """整份读回（内部用，比如给压缩台账取摘要）。"""
    key = _resolve(oid)
    root = _root(ctx)
    if root is None or not _ID_RE.match(key):
        return None
    path = root / f"{key}.txt"
    if not path.exists():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except Exception:                             # pragma: no cover
        return None


def clip(ctx: Any, text: str, *, tag: str = "out", inline: int = 4_000) -> str:
    """超过 ``inline`` 的正文：头部留在上下文，全文落句柄。

    小于阈值的输出**原样返回**，不制造噪音 —— 句柄只在真的会丢信息时才值得付。
    """
    body = text or ""
    if len(body) <= int(inline):
        return body
    oid = put(ctx, body, tag=tag)
    return (body[:inline]
            + f"\n…[全文 {len(body)} 字符已存档 @out:{oid}；"
              f"用 fetch_output(id=\"{oid}\", offset={inline}) 继续读，"
              f"或 fetch_output(id=\"{oid}\", offset=0, limit=40000) 重看开头]")


class FetchOutputArgs(BaseModel):
    id: str = Field(description="句柄 id，例如 1a2b3c4d5e6f 或 @out:1a2b3c4d5e6f")
    offset: int = Field(default=0, description="从第几个字符开始（上次返回的 end 就是下次的 offset）")
    limit: int = Field(default=8_000, description="本次最多返回多少字符（上限 40000）")


def make_fetch_tool(ctx: Any) -> StructuredTool:
    """``fetch_output`` 工具：模型用来读回任何被压缩/存档的工具输出。"""

    async def _fetch(id: str = "", offset: int = 0, limit: int = 8_000) -> str:
        return read(ctx, id, offset=offset, limit=limit)

    t = StructuredTool.from_function(
        coroutine=_fetch, name="fetch_output",
        description=("读回之前某次工具输出的原文（上下文压缩后仍然可取）。"
                     "工具输出过长时会在结尾给出 @out:<id> 句柄；用它分段读完，"
                     "不要为了重看同一份响应再发一次请求。"),
        args_schema=FetchOutputArgs)
    # task-25：明确来源，供统一 guard/台账识别（worker 会把它纳入 _instrument）。
    t.metadata = {**(t.metadata or {}), "read_only": True, "source": "custom"}
    return t
