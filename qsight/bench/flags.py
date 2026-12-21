"""从任务产物里提取 flag（CTF / TSecBench）。

为什么不靠模型"主动交卷"
-----------------------
模型经常把 flag 写在事实、漏洞证据、脚本输出或工作区文件里，却忘了格式化上报。
所以由平台**统一扫描**：事实 / 漏洞证据 / 活动流 / 工作区文本 → 正则提取 → 去重。

格式：`flag{...}`（大小写不敏感，1~400 字符，不含空白）。TSecBench 的 flag 都是这个形态。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

FLAG_RE = re.compile(r"(?i)\bflag\{[^}\s]{1,400}\}")
_MAX_TEXT = 200_000


def extract_flags(*texts: Any) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for t in texts:
        if not t:
            continue
        blob = str(t)[:_MAX_TEXT]
        for m in FLAG_RE.finditer(blob):
            f = m.group(0)
            key = f.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
    return out


async def flags_from_task(store: Any, task_id: str, *, workdir: Path | None = None,
                          limit: int = 200, require_provenance: bool = True) -> list[str]:
    """扫一个任务的全部产物。

    `require_provenance=True`（默认）：候选值必须能在**原始响应/工具活动/证据**里
    找到出现过，否则是模型自己拼的（实测 37/38 被拒 flag 属于此类）。
    这道过滤只挡"凭空生成的"，不挡"有来源但答错"—— 后者由平台裁决。
    """
    texts: list[Any] = []
    for f in await store.list_findings(task_id, limit=limit):
        texts += [f.get("title"), f.get("evidence")]
    for n in await store.list_nodes(task_id, kind="fact", limit=limit):
        texts += [n.get("summary"), n.get("detail")]
    for a in await store.list_activity(task_id, limit=limit):
        texts.append(a.get("body"))
    if workdir and Path(workdir).is_dir():
        for p in sorted(Path(workdir).rglob("*"))[:200]:
            if not p.is_file() or p.stat().st_size > 2_000_000:
                continue
            try:
                texts.append(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
    out = [f for f in extract_flags(*texts) if is_plausible(f)]
    if require_provenance and out:
        kept: list[str] = []
        for f in out:
            if await has_provenance(store, task_id, f):
                kept.append(f)
            else:
                with __import__("contextlib").suppress(Exception):
                    await store.audit("bench.flag.unproven", {"task_id": task_id,
                                                              "flag": f[:200]})
        out = kept
    return out


def dedupe(candidates: Iterable[str], already: Iterable[str] = ()) -> list[str]:
    seen = {f.lower() for f in already}
    out: list[str] = []
    for f in candidates:
        if f.lower() in seen:
            continue
        seen.add(f.lower())
        out.append(f)
    return out


# 溯源与黑名单已下沉到 core/flags.py（docs/124 §2.6）：core 不该反向依赖 bench。
# 这里 re-export，保持 arena / 测试里的老调用点不变。
from qsight.core.flags import has_provenance, rejected_flags  # noqa: F401,E402

# --------------------------------------------------------------------- #
# 占位符过滤（平台侧"答题失败"的主要来源）
#
# 实测 118 次提交被拒里 78 次是 `flag{...}` —— 我们自己的自动扫描把
# 页面/描述里的**示例**当成了真 flag 反复提交，平台每次记一次"答题失败"。
# 真 flag 是 UUID/随机串形态；占位符有明确特征，这里做硬过滤。
# --------------------------------------------------------------------- #
PLACEHOLDER_HINTS = (
    "...", "…", "xxx", "your", "placeholder", "example", "sample", "test",
    "todo", "redacted", "changeme", "dummy", "fake", "insert", "here",
    "flag_here", "some", "任意", "示例", "占位",
)
#: 纯结构性内容（逗号列表、通配、连续同字符）也不是真 flag
_BAD_CONTENT_RE = re.compile(r"^[\d,\s]+$|^[.*?xX_\-]+$|^(.)\1{5,}$")


def is_plausible(flag: str) -> bool:
    """这个字符串像不像**真** flag（用于提交前把关，不做业务判断）。"""
    if not flag or not flag.lower().startswith("flag{"):
        return False
    body = flag[5:-1] if flag.endswith("}") else flag[5:]
    body = body.strip()
    if len(body) < 6:                       # flag{abc} 这种短串基本是示例
        return False
    low = body.lower()
    # 精确匹配占位（不能用 `hint in body`：真 flag 里可能正好含 test/example 子串）
    if low in {"test", "example", "sample", "todo", "placeholder", "your_flag",
               "flag", "xxx", "dummy", "fake", "redacted", "changeme"}:
        return False
    if "d3c0y" in low or "dec0y" in low:
        return False
    if re.search(r"(?:test|example|sample|dummy|fake)[_-]?flag|flag[_-]?(?:test|example|sample|dummy|fake)",
                 low):
        return False
    if any(h in low for h in ("...", "…", "your_flag", "placeholder", "redacted",
                              "flag_here", "示例", "占位", "任意")):
        return False
    if _BAD_CONTENT_RE.match(body):
        return False
    if any(ch in body for ch in "<>{}（）【】，。、；：！？"):
        return False
    if not re.search(r"[a-zA-Z0-9]", body):
        return False
    return True
