"""技能（skill）包管理（v0.7）。

一个技能 = `skills/<name>/` 目录，其中 `SKILL.md` 是技能本体（YAML front matter +
说明/步骤），其余文件是附件。这里负责：

- 安全安装：只接受 zip/tar.gz，防目录穿越、限总量/条数；
- 枚举与读取：给对话 Agent 提供"可用技能"清单；
- 使用计数：`load_skill` 工具加载时写 `skill_usage`，`/api/skills/{name}/usage` 读。

技能不是"提示词片段"，是**可复用方法论**：模型按需加载，加载即计一次使用，
这样"哪套打法真被用上"是可度量的。

Provenance（docs/365）：技能目录可带 ``.qsight-skill.json`` sidecar。运行时模式
``off / advisory / enforce`` 由 ``core.skill_provenance`` 解析：advisory 只标注和
记录，enforce 在 ``read_skill`` 时拒绝缺失/被篡改的技能；默认 advisory 保证没有
sidecar 的存量技能照常加载。``install_archive`` 安装完成后会自动 seal。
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


def _list_provenance(skill_dir: Path, mode_override: Any = None) -> dict | None:
    """Best-effort provenance annotation for ``list_skills`` (never raises)."""
    try:
        from qsight.core import skill_provenance as _sp

        mode = _sp.resolve_mode(mode=mode_override)
        if mode == "off":
            return None
        return _sp._public_result(_sp.verify_skill_dir(skill_dir, name=skill_dir.name, mode=mode))
    except Exception as exc:
        return {"ok": False, "status": "error", "name": skill_dir.name,
                "message": f"{type(exc).__name__}: {exc}"}


def _read_provenance(data_dir: Path, name: str, base: Path, mode_override: Any = None) -> str:
    """Verify before reading.  advisory records only; enforce raises ValueError."""
    try:
        from qsight.core import skill_provenance as _sp

        mode = _sp.resolve_mode(mode=mode_override)
    except ValueError:
        raise
    except Exception:
        return "off"
    if mode == "off":
        return mode
    try:
        verdict = _sp.verify_skill_dir(base, name=name, mode=mode)
    except Exception as exc:
        if mode == "enforce":
            raise ValueError(
                f"技能来源校验失败（enforce）：{name}: {type(exc).__name__}: {exc}") from exc
        return mode
    _sp.record_check(verdict, action="read_skill", data_dir=data_dir)
    if mode == "enforce" and not verdict.get("ok"):
        raise ValueError(
            f"技能来源校验失败（enforce）：{name}: {verdict.get('status')}；"
            f"{verdict.get('message')}")
    return mode


def list_skills(data_dir: Path, provenance_mode: Any = None) -> list[dict]:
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
        item = {"name": p.name, "path": str(p), "files": len(files),
                "size": sum(f.stat().st_size for f in files),
                "has_manifest": sk.is_file(), "description": desc}
        provenance = _list_provenance(p, provenance_mode)
        if provenance is not None:
            item["provenance"] = provenance
        out.append(item)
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


def read_skill(data_dir: Path, name: str, file: str = "SKILL.md", *,
               provenance_mode: Any = None) -> str:
    """Read a skill file, enforcing provenance according to the runtime mode."""
    base = root(data_dir) / normalize_name(name)
    if not base.is_dir():
        raise ValueError(f"技能不存在：{name}")
    _read_provenance(data_dir, normalize_name(name), base, provenance_mode)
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
    # Provenance: sealing is part of installing.  The sidecar excludes itself
    # from the tree hash, so writing it after the payload keeps the digest stable.
    provenance: dict = {"ok": False, "status": "not_sealed"}
    try:
        from qsight.core import skill_provenance as _sp

        sealed = _sp.seal_skill_dir(
            base, name=pkg_name, source=f"archive:{filename or 'upload'}",
            installed_at=_sp.utc_now())
        _sp.record_check(sealed, action="install_archive", data_dir=data_dir)
        provenance = {
            "ok": True, "status": "sealed", "sha256": sealed["sha256"],
            "file_count": sealed["file_count"], "source": sealed["source"],
            "version": sealed["version"], "installed_at": sealed["installed_at"],
            "sidecar": _sp.SIDECAR_NAME,
        }
    except Exception as exc:  # surface the failure without hiding the installed files
        provenance = {"ok": False, "status": "seal_failed",
                      "error": f"{type(exc).__name__}: {exc}",
                      "sidecar": ".qsight-skill.json"}
    return {"ok": True, "name": pkg_name, "files": written, "bytes": total,
            "has_manifest": has_manifest, "path": str(base),
            "provenance": provenance}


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
