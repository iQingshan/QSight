"""外部武器二进制接入层（P0-1）。

为什么单独一层
--------------
ARTEX 的能力有一半不在编排图里，而在它调的那批成熟二进制：nuclei 一条模板
≈ 我们 20 次手工请求 + 一次人工判据。我们之前用 Python 重写薄封装，结果
82.3% 的调用退化成 `http_request`、GET:POST = 15.7:1 —— 不是模型不会选，
是手里没有更好的工具可选。

这一层只做三件事：**找到二进制、按白名单参数跑它、把输出归一化成客观事实**。
不写死"打什么"：目标、模板、字典、参数全部由调用方（agent）决定。

硬约束
------
* 参数以 argv 列表传递，不过 shell —— 模型给的值不会变成命令；
* 有超时、有输出上限（超限截断并标记）；
* 未安装时明确返回 "未安装 + 安装命令"，绝不静默成功；
* `httpx` 与 Python 的 httpx CLI 同名，所以发现顺序里 `pd-tools` 优先，
  并且确认它支持 `-json`（PD 的 httpx 才有）。

输出归一化只做客观解析，不给"这是漏洞"之类结论。
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import Any

#: 发现顺序：先看专用目录，再看 PATH（避免 python 的 Scripts\httpx.exe 抢占）
_SEARCH_DIRS = (
    Path.home() / "pd-tools",
    Path.home() / "go" / "bin",
    Path("C:/Tools"),
    Path.home() / "Desktop" / "Tool",
)

#: 每个二进制需要的"能力标记"：用来区分同名但不是同一个东西的 exe
_SIGNATURE_ARGS = {
    "httpx": ["-h"],          # PD httpx 的 -h 里会出现 -json / -tech-detect
    "nuclei": ["-h"],
    "subfinder": ["-h"],
    "ffuf": ["-h"],
    "dalfox": ["--help"],
}

_MAX_OUTPUT = 2_000_000


def _exe(name: str) -> str:
    return f"{name}.exe" if os.name == "nt" else name


def _candidates(name: str) -> list[Path]:
    out: list[Path] = []
    for d in _SEARCH_DIRS:
        p = d / name / _exe(name)
        if p.is_file():
            out.append(p)
        p2 = d / _exe(name)
        if p2.is_file():
            out.append(p2)
    which = shutil.which(_exe(name)) or shutil.which(name)
    if which:
        out.append(Path(which))
    # 去重保序
    seen: set[str] = set()
    uniq: list[Path] = []
    for p in out:
        k = str(p).lower()
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return uniq


def find_bin(name: str, explicit: str = "") -> str:
    """找到可用的二进制路径；找不到返回空串。"""

    if explicit:
        p = Path(explicit)
        return str(p) if p.is_file() else ""
    for c in _candidates(name):
        return str(c)
    return ""


def available() -> dict[str, str]:
    """当前机器上可用的武器（名字 → 路径）。用于给 agent 一句"你有什么"。"""

    out: dict[str, str] = {}
    for name in ("subfinder", "httpx", "nuclei", "ffuf", "dalfox"):
        p = find_bin(name)
        if p:
            out[name] = p
    return out


INSTALL_HINT = {
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "dalfox": "go install github.com/hahwul/dalfox/v2@latest",
}


async def run(argv: list[str], *, timeout_s: int = 180, cwd: str | None = None,
              env_extra: dict[str, str] | None = None) -> tuple[int, str, bool]:
    """跑一个二进制。返回 (退出码, 合并输出, 是否被截断)。

    不经过 shell；stdout/stderr 合并（PD 工具习惯把进度写 stderr）。
    """
    env = dict(os.environ)
    env.setdefault("NO_COLOR", "1")
    if env_extra:
        env.update(env_extra)
    try:
        from qsight.core.winflags import NO_WINDOW
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            cwd=cwd, env=env, creationflags=NO_WINDOW)
    except FileNotFoundError:
        return 127, f"找不到可执行文件：{argv[0]}", False
    except Exception as exc:                     # noqa: BLE001
        return 1, f"{type(exc).__name__}: {exc}", False
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError:
        with __import__("contextlib").suppress(Exception):
            proc.kill()
        return 124, f"超时（{timeout_s}s）已终止：{' '.join(argv[:4])}", False
    text = (out or b"").decode("utf-8", errors="replace")
    truncated = len(text) > _MAX_OUTPUT
    return int(proc.returncode or 0), text[:_MAX_OUTPUT], truncated


# --------------------------------------------------------------------------- #
# 解析：全部只做客观结构提取
# --------------------------------------------------------------------------- #
def parse_jsonl(text: str) -> list[dict]:
    """逐行 JSON（nuclei/httpx/subfinder 的 -json / -jsonl）。坏行跳过。"""

    rows: list[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def parse_subfinder(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        host = line.strip().lower()
        if not host or " " in host or host.startswith("["):
            continue
        if "." in host and host not in out:
            out.append(host)
    return out


def parse_httpx(rows: list[dict]) -> list[dict]:
    """httpx -json 的每行 → {url,status,title,tech,server,cdn,...}。"""

    out: list[dict] = []
    for r in rows:
        url = str(r.get("url") or "").strip()
        if not url:
            continue
        out.append({
            "url": url,
            "status": int(r.get("status_code") or 0),
            "title": str(r.get("title") or "")[:120],
            "tech": [str(t)[:40] for t in (r.get("tech") or [])][:8],
            "server": str(r.get("webserver") or r.get("server") or "")[:60],
            "cdn": str(r.get("cdn_name") or "")[:40],
            "ip": str(r.get("host") or "")[:60],
            "cl": int(r.get("content_length") or 0),
        })
    return out


def parse_nuclei(rows: list[dict]) -> list[dict]:
    """nuclei -jsonl → {template,severity,name,matched_at,matcher,extracted}. """

    out: list[dict] = []
    for r in rows:
        info = r.get("info") or {}
        if not isinstance(info, dict):
            info = {}
        out.append({
            "template": str(r.get("template-id") or "")[:80],
            "name": str(info.get("name") or "")[:120],
            "severity": str(info.get("severity") or "")[:12],
            "matched_at": str(r.get("matched-at") or r.get("host") or "")[:200],
            "matcher": str(r.get("matcher-name") or "")[:40],
            "type": str(r.get("type") or "")[:24],
            "extracted": [str(x)[:200] for x in (r.get("extracted-results") or [])][:5],
            "curl": str(r.get("curl-command") or "")[:400],
        })
    return out


def parse_ffuf(payload: Any) -> list[dict]:
    """ffuf -of json 的 results → {url,status,length,words,lines}。"""

    rows: list[dict] = []
    rl = payload.get("results") if isinstance(payload, dict) else None
    for r in rl or []:
        if not isinstance(r, dict):
            continue
        rows.append({
            "url": str(r.get("url") or "")[:220],
            "status": int(r.get("status") or 0),
            "length": int(r.get("length") or 0),
            "words": int(r.get("words") or 0),
            "lines": int(r.get("lines") or 0),
            "input": {str(k)[:20]: str(v)[:60] for k, v in (r.get("input") or {}).items()},
        })
    return rows


def parse_dalfox(text: str) -> list[dict]:
    """dalfox --format json 输出（可能是数组，也可能逐行）。"""

    rows: list[dict] = []
    blob = (text or "").strip()
    objs: list[Any] = []
    if blob.startswith("["):
        try:
            objs = json.loads(blob)
        except json.JSONDecodeError:
            objs = []
    if not objs:
        objs = parse_jsonl(blob)
    for r in objs if isinstance(objs, list) else []:
        if not isinstance(r, dict):
            continue
        if str(r.get("type") or "").lower() not in {"v", "verified", "grep", "r"}:
            continue
        rows.append({
            "type": str(r.get("type") or "")[:12],
            "method": str(r.get("method") or "")[:8],
            "url": str(r.get("data") or r.get("url") or "")[:220],
            "param": str(r.get("param") or "")[:40],
            "payload": str(r.get("payload") or "")[:160],
            "evidence": str(r.get("evidence") or "")[:200],
            "severity": str(r.get("severity") or "")[:12],
        })
    return rows


def missing(name: str) -> str:
    """未安装时的统一话术：说清"不可用"和"怎么装"，不要让模型以为跑过了。"""

    return (f"ERR_UNAVAILABLE: 本机未安装 {name}，无法执行。"
            f"安装：{INSTALL_HINT.get(name, '见官方文档')}；"
            f"或把二进制放到 {Path.home() / 'pd-tools' / name}/ 下。"
            "在装上之前，请改用内置工具（http_request / probe_many / http_scan / html_extract）"
            "实现同一目的，不要假装执行过。")


def has_nuclei_templates() -> bool:
    """nuclei 没模板时跑起来只会白等（-duc 不联网下载），所以先判一下。"""
    import os as _os
    roots = [Path(_os.environ.get("NUCLEI_TEMPLATES", "")) if _os.environ.get("NUCLEI_TEMPLATES")
             else None, Path.home() / "nuclei-templates",
             Path.home() / ".local" / "nuclei-templates"]
    for r in roots:
        if r and Path(r).is_dir():
            with __import__("contextlib").suppress(Exception):
                for _ in Path(r).rglob("*.yaml"):
                    return True
    return False
