"""任务工作区：每个任务一个目录，文件都在这里落地。

用途：下载的目标文件、写出的脚本、截图、导出的报告。
所有 API 都做路径越界校验（`..` 与绝对路径一律拒绝）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from qsight.core.terminal import InvalidRequest

TEXT_EXT = {".txt", ".md", ".json", ".yaml", ".yml", ".toml", ".ini", ".log", ".csv", ".py",
            ".js", ".ts", ".sh", ".ps1", ".html", ".htm", ".xml", ".sql", ".conf"}
MAX_READ = 512 * 1024


def task_dir(root: Path, task_id: str) -> Path:
    p = (root / task_id).resolve()
    root_r = root.resolve()
    if not str(p).startswith(str(root_r)):
        raise InvalidRequest("任务工作区路径非法")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _safe(base: Path, rel: str) -> Path:
    rel = (rel or "").strip().lstrip("/\\")
    p = (base / rel).resolve()
    if not str(p).startswith(str(base.resolve())):
        raise InvalidRequest("路径越界")
    return p


def list_files(root: Path, task_id: str, sub: str = "") -> list[dict[str, Any]]:
    base = task_dir(root, task_id)
    d = _safe(base, sub)
    if not d.is_dir():
        raise InvalidRequest(f"目录不存在：{sub}")
    out = []
    for p in sorted(d.iterdir(), key=lambda x: (x.is_file(), x.name))[:500]:
        rel = str(p.relative_to(base)).replace("\\", "/")
        out.append({
            "name": p.name,
            "path": rel,
            "is_dir": p.is_dir(),
            "size": 0 if p.is_dir() else p.stat().st_size,
            "mtime": p.stat().st_mtime,
        })
    return out


def read_file(root: Path, task_id: str, rel: str) -> dict[str, Any]:
    base = task_dir(root, task_id)
    p = _safe(base, rel)
    if not p.is_file():
        raise InvalidRequest(f"文件不存在：{rel}")
    size = p.stat().st_size
    if size > MAX_READ:
        raise InvalidRequest(f"文件过大（>{MAX_READ // 1024}KB），请下载后查看")
    if p.suffix.lower() in TEXT_EXT or size < 64 * 1024:
        return {"path": rel, "size": size, "text": p.read_text(encoding="utf-8", errors="replace")}
    return {"path": rel, "size": size, "text": "", "binary": True}


def write_file(root: Path, task_id: str, rel: str, content: str) -> dict[str, Any]:
    base = task_dir(root, task_id)
    p = _safe(base, rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return {"path": rel, "size": p.stat().st_size}


def resolve_download(root: Path, task_id: str, rel: str) -> Path:
    base = task_dir(root, task_id)
    p = _safe(base, rel)
    if not p.is_file():
        raise InvalidRequest(f"文件不存在：{rel}")
    return p
