"""技能（skill）包管理（v0.7）。

一个技能 = `skills/<name>/` 目录，其中 `SKILL.md` 是技能本体（YAML front matter +
说明/步骤），其余文件是附件。这里负责：

- 安全安装：只接受 zip/tar.gz，防目录穿越、限总量/条数；
- 枚举与读取：给对话 Agent 提供"可用技能"清单；
- 使用计数：`load_skill` 工具加载时写 `skill_usage`，`/api/skills/{name}/usage` 读。

技能不是"提示词片段"，是**可复用方法论**：模型按需加载，加载即计一次使用，
这样"哪套打法真被用上"是可度量的。
"""

from __future__ import annotations

import io
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any

MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024
MAX_FILES = 400
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def root(data_dir: Path) -> Path:
    """技能根目录：默认与 data 目录同级（与 ARTEX 一致），可用 QS_SKILLS_DIR 覆盖。"""
    override = os.environ.get("QS_SKILLS_DIR", "").strip()
    if override:
        return Path(override)
    return Path(data_dir).parent / "skills"


def normalize_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise ValueError(f"非法技能名：{name!r}（只允许字母/数字/-/_）")
    return name


def _safe_join(base: Path, rel: str) -> Path:
    target = (base / rel).resolve()
    base_r = base.resolve()
    if not str(target).startswith(str(base_r)):
        raise ValueError(f"路径越界：{rel}")
    return target


def safe_file(data_dir: Path, name: str, rel: str) -> Path:
    """把「技能名 + 相对路径」解析成绝对路径，并保证不逃出该技能目录。

    * 技能名只允许字母/数字/-/_（normalize_name）；
    * 相对路径拒绝 `..`、绝对路径、以及任何 resolve 后越界的写法；
    * 调用方只应在通过本函数拿到的路径上做读/写/删。
    """
    name = normalize_name(name)
    base = root(data_dir) / name
    if not base.is_dir():
        raise ValueError(f"技能不存在：{name}")
    rel = (rel or "").strip().lstrip("/\\")
    if not rel:
        raise ValueError("缺少文件路径")
    target = (base / rel).resolve()
    base_r = base.resolve()
    if target != base_r and base_r not in target.parents:
        raise ValueError(f"路径越界：{rel}")
    return target


def list_skills(data_dir: Path) -> list[dict]:
    r = root(data_dir)
    if not r.exists():
        return []
    out: list[dict] = []
    for p in sorted(r.iterdir()):
        if not p.is_dir():
            continue
        sk = p / "SKILL.md"
        files = [f for f in p.rglob("*") if f.is_file()]
        desc = ""
        if sk.is_file():
            head = sk.read_text(encoding="utf-8", errors="replace")
            desc = _front_matter_desc(head) or head.strip().splitlines()[0][:120] if head.strip() else ""
        out.append({"name": p.name, "path": str(p), "files": len(files),
                    "size": sum(f.stat().st_size for f in files),
                    "has_manifest": sk.is_file(), "description": desc})
    return out


def front_matter(text: str) -> dict:
    """解析 SKILL.md 的 front matter（key: value，值统一当字符串）。"""
    m = re.match(r"^---\n(.*?)\n---", text, re.S)
    if not m:
        return {}
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip().strip("'\"")
    return out


def always_skills(data_dir: Path) -> list[dict]:
    """标记了 `always: true` 的技能：纪律/流程类，任务开始就该生效，不该等模型想起来。"""
    out = []
    for it in list_skills(data_dir):
        try:
            text = read_skill(data_dir, it["name"])
            meta = front_matter(text)
            if str(meta.get("always", "")).lower() in {"true", "yes", "1"}:
                out.append({**it, "body": text})
        except Exception:
            continue
    return out


def _front_matter_desc(text: str) -> str:
    m = re.match(r"^---\n(.*?)\n---", text, re.S)
    if not m:
        return ""
    for line in m.group(1).splitlines():
        if line.lower().startswith("description:"):
            return line.split(":", 1)[1].strip().strip("'\"")
    return ""


def read_skill(data_dir: Path, name: str, file: str = "SKILL.md") -> str:
    base = root(data_dir) / normalize_name(name)
    if not base.is_dir():
        raise ValueError(f"技能不存在：{name}")
    target = _safe_join(base, file)
    if not target.is_file():
        raise ValueError(f"文件不存在：{file}")
    if target.stat().st_size > MAX_FILE:
        raise ValueError("文件过大")
    return target.read_text(encoding="utf-8", errors="replace")


def install_archive(data_dir: Path, payload: bytes, *, filename: str = "",
                    name: str = "") -> dict:
    """安装 zip / tar.gz 包。返回 {ok, name, files, bytes}。"""
    r = root(data_dir)
    r.mkdir(parents=True, exist_ok=True)
    members: list[tuple[str, bytes]] = []
    lower = (filename or "").lower()
    if payload[:2] == b"PK" or lower.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.file_size > MAX_FILE:
                    raise ValueError(f"单文件过大：{info.filename}")
                members.append((info.filename, zf.read(info)))
    elif payload[:2] == b"\x1f\x8b" or lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                if m.size > MAX_FILE:
                    raise ValueError(f"单文件过大：{m.name}")
                fh = tf.extractfile(m)
                members.append((m.name, fh.read() if fh else b""))
    else:
        raise ValueError("unsupported archive: 需要 zip 或 tar.gz")

    if not members:
        raise ValueError("压缩包为空")
    if len(members) > MAX_FILES:
        raise ValueError(f"文件数超过上限 {MAX_FILES}")
    total = sum(len(b) for _, b in members)
    if total > MAX_TOTAL:
        raise ValueError("压缩包解压后超过 20MB 上限")

    # 判断是否所有成员共享同一个顶层目录（常见打包方式）
    tops = {m.split("/", 1)[0] for m in (n for n, _ in members) if "/" in m}
    single_top = len(tops) == 1 and all("/" in n for n, _ in members)
    pkg_name = name or (tops.pop() if single_top else f"skill-{len(members)}")
    pkg_name = normalize_name(pkg_name)
    has_manifest = any(
        (n.split("/", 1)[1] if single_top and "/" in n else n).lstrip("./") == "SKILL.md"
        for n, _ in members)

    base = r / pkg_name
    base.mkdir(parents=True, exist_ok=True)
    written = 0
    for n, data in members:
        rel = n.split("/", 1)[1] if single_top and "/" in n else n
        rel = rel.lstrip("/").replace("\\", "/")
        if not rel:
            continue
        if rel.startswith("..") or ":" in rel.split("/")[0]:
            raise ValueError(f"压缩包路径越界：{n}")
        target = _safe_join(base, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written += 1
    return {"ok": True, "name": pkg_name, "files": written, "bytes": total,
            "has_manifest": has_manifest, "path": str(base)}


def render_index(data_dir: Path, limit: int = 30) -> str:
    """给系统提示用的技能清单（不塞全文，只给名字+一句话说明）。"""
    items = list_skills(data_dir)[:limit]
    if not items:
        return ""
    lines = ["## 可用技能（需要时用 load_skill 读取完整步骤）"]
    for it in items:
        lines.append(f"- {it['name']}: {it['description'] or '（无说明）'}")
    return "\n".join(lines)


async def record_usage(store: Any, name: str, *, task_id: str = "", session_id: str = "",
                       actor: str = "") -> None:
    if store is None:
        return
    try:
        await store.record_skill_usage(name=name, task_id=task_id, session_id=session_id,
                                       actor=actor)
    except Exception:
        pass
