"""外部安全工具的接入层（v0.9）。

为什么单独一层：agent 会写 payload，但**成熟的扫描器不该让模型手搓**。
sqlmap 的注入探测（布尔/时间/报错/UNION）比模型逐个试 payload 稳定得多，
一次调用就能给出「参数可注入 + 注入类型 + DBMS + 库表」。

约束（真实执行，不是占位）：
* 只允许白名单参数，不让模型拼 shell；
* 有超时、有输出上限，结果落工作区；
* 未安装时明确返回“不可用”，不静默成功。
"""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path
from typing import Any

#: 常见安装位置（用户机器上 sqlmap 常是解压目录）
CANDIDATES = (
    Path.home() / "Desktop" / "Tool" / "sqlmap-1.9" / "sqlmap.py",
    Path.home() / "Desktop" / "Tool" / "sqlmap" / "sqlmap.py",
    Path.home() / "sqlmap" / "sqlmap.py",
    Path("C:/Tools/sqlmap/sqlmap.py"),
)


def find_sqlmap(explicit: str = "") -> str:
    if explicit:
        p = Path(explicit)
        return str(p) if p.is_file() else ""
    for c in CANDIDATES:
        if c.is_file():
            return str(c)
    return ""


_INJECT_RE = re.compile(r"parameter '([^']+)' is '([^']+)' injectable", re.I)
_DBMS_RE = re.compile(r"back-end DBMS(?: is|:)\s*([^\n]+)", re.I)
_TYPE_RE = re.compile(r"Type:\s*([^\n]+)", re.I)
_PAYLOAD_RE = re.compile(r"Payload:\s*([^\n]+)", re.I)
_DBS_RE = re.compile(r"available databases \[\d+\]:\n((?:\s*\*\s*\S+\n)+)", re.I)


def parse_output(text: str) -> dict:
    """从 sqlmap stdout 里提取关键结论（不解析全量，只取有用行）。"""
    blob = text or ""
    injectable = bool(_INJECT_RE.search(blob)) or "is vulnerable" in blob.lower()
    params = [{"param": m.group(1), "kind": m.group(2)} for m in _INJECT_RE.finditer(blob)]
    dbms = (_DBMS_RE.search(blob).group(1).strip() if _DBMS_RE.search(blob) else "")
    types = sorted({m.group(1).strip() for m in _TYPE_RE.finditer(blob)})[:6]
    payloads = [m.group(1).strip() for m in _PAYLOAD_RE.finditer(blob)][:5]
    dbs: list[str] = []
    m = _DBS_RE.search(blob)
    if m:
        dbs = [ln.strip(" *\t") for ln in m.group(1).splitlines() if ln.strip(" *\t")]
    return {"injectable": injectable, "params": params, "dbms": dbms,
            "types": types, "payloads": payloads, "databases": dbs[:10]}


async def run_sqlmap(url: str, *, sqlmap_py: str, data: str = "", method: str = "",
                     level: int = 2, risk: int = 1, technique: str = "BEUSTQ",
                     dbms: str = "", extra_dbs: bool = False, cookie: str = "",
                     timeout_s: int = 180, out_dir: Path | None = None) -> dict:
    """跑一次 sqlmap（--batch），返回解析后的结论 + 原始输出尾部。"""
    if not sqlmap_py:
        return {"ok": False, "error": "sqlmap 未安装（可用 QS_SQLMAP_PATH 指定 sqlmap.py 路径）"}
    args = [sys.executable, sqlmap_py, "-u", url, "--batch", "--flush-session",
            f"--level={max(1, min(3, level))}", f"--risk={max(1, min(2, risk))}",
            f"--technique={technique or 'BEUSTQ'}", "--timeout=20", "--retries=1",
            "--output-dir", str(out_dir or ".")]
    if data:
        args += ["--data", data]
        if method:
            args += ["--method", method.upper()]
    if dbms:
        args += ["--dbms", dbms]
    if cookie:
        args += ["--cookie", cookie]
    if extra_dbs:
        args += ["--dbs"]
    try:
        from qsight.core.winflags import NO_WINDOW
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            creationflags=NO_WINDOW)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except asyncio.TimeoutError:
            proc.kill()
            return {"ok": False, "error": f"sqlmap 超时（{timeout_s}s）"}
    except FileNotFoundError:
        return {"ok": False, "error": "无法启动 sqlmap（python 或路径不对）"}
    text = (out or b"").decode("utf-8", "replace")
    parsed = parse_output(text)
    return {"ok": True, **parsed, "raw_tail": text[-3000:]}


def describe(sqlmap_py: str) -> str:
    """给提示词用的一句话能力说明。"""
    if sqlmap_py:
        return (f"sqlmap 可用（{sqlmap_py}）：注入点验证用 `sqlmap_scan` 工具，"
                "不要手搓 payload 逐个试；拿到库名后再枚举表/字段。")
    return "sqlmap 未安装：注入验证只能手工（布尔/时间差/报错回显）。"
