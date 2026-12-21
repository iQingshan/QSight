"""自更新（v0.7）：基于 git 的 apply / rollback。

约束（都是真实执行，不是占位）：

* 只操作**当前仓库**，且默认只做 `git pull --ff-only`：不产生合并提交，冲突即失败；
* 本地有未提交改动时默认拒绝（`force=True` 才继续），避免覆盖现场；
* 每次 apply 前把当前 commit 记到 settings `update.last_commit`，rollback 用 `git reset --hard`
  回到那个 commit —— 这是唯一可回滚的形式，因为我们是代码更新而不是包更新；
* 所有 git 调用都有超时，输出截断，失败返回结构化 error。
"""

from __future__ import annotations

import asyncio
import shutil
import sys
from pathlib import Path
from typing import Any

TIMEOUT = 120


def repo_root(start: Path | None = None) -> Path:
    """向上找 .git（没有就返回传入目录，让 git 命令自己报错）。"""
    cur = Path(start or Path.cwd()).resolve()
    for p in [cur, *cur.parents]:
        if (p / ".git").exists():
            return p
    return cur


#: Windows 上不加这个标志，子进程会新开一个控制台窗口（用户看到"cmd 弹窗"）
_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


async def _git(*args: str, cwd: Path) -> tuple[int, str]:
    if shutil.which("git") is None:
        return 127, "git 未安装"
    proc = await asyncio.create_subprocess_exec(
        "git", *args, cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        creationflags=_NO_WINDOW)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=TIMEOUT)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, f"git {' '.join(args)} 超时"
    return proc.returncode or 0, (out or b"").decode("utf-8", "replace")[-4000:]


async def status(cwd: Path | None = None) -> dict:
    root = repo_root(cwd)
    code, head = await _git("rev-parse", "HEAD", cwd=root)
    if code != 0:
        return {"ok": False, "error": head.strip()[:300], "repo": str(root)}
    _, branch = await _git("rev-parse", "--abbrev-ref", "HEAD", cwd=root)
    _, dirty = await _git("status", "--porcelain", cwd=root)
    _, log = await _git("log", "-3", "--oneline", cwd=root)
    changes = [ln for ln in dirty.splitlines() if ln.strip()]
    return {"ok": True, "repo": str(root), "commit": head.strip()[:40],
            "branch": branch.strip(), "dirty": bool(changes), "changes": changes[:50],
            "log": log.strip().splitlines()}


async def apply(store: Any, *, remote: str = "origin", branch: str = "",
                force: bool = False, cwd: Path | None = None) -> dict:
    root = repo_root(cwd)
    st = await status(root)
    if not st.get("ok"):
        return {"ok": False, "stage": "status", "error": st.get("error", ""), "repo": str(root)}
    if st["dirty"] and not force:
        return {"ok": False, "stage": "precheck",
                "error": f"工作区有 {len(st['changes'])} 处未提交改动（确认后可用 force=true）",
                "changes": st["changes"], "repo": str(root)}
    before = st["commit"]
    if store is not None:
        await store.set_setting("update.last_commit", {"commit": before, "repo": str(root)})
    code, out = await _git("fetch", remote, "--prune", cwd=root)
    if code != 0:
        return {"ok": False, "stage": "fetch", "error": out.strip()[:500], "before": before}
    ref = f"{remote}/{branch}" if branch else "@{u}"
    code, out = await _git("pull", "--ff-only", remote, branch, cwd=root) if branch \
        else await _git("pull", "--ff-only", cwd=root)
    if code != 0:
        return {"ok": False, "stage": "pull", "error": out.strip()[:500], "before": before}
    after = (await _git("rev-parse", "HEAD", cwd=root))[1].strip()[:40]
    changed = before != after
    if store is not None:
        await store.audit("update.apply", {"before": before, "after": after, "ref": ref,
                                           "changed": changed})
    return {"ok": True, "before": before, "after": after, "changed": changed,
            "ref": ref, "output": out.strip()[-1500:],
            "restart_required": changed}


async def rollback(store: Any, *, to: str = "", cwd: Path | None = None) -> dict:
    root = repo_root(cwd)
    target = to
    if not target and store is not None:
        saved = await store.get_setting("update.last_commit", {}) or {}
        target = str(saved.get("commit") or "")
    if not target:
        code, out = await _git("rev-parse", "HEAD~1", cwd=root)
        if code != 0:
            return {"ok": False, "stage": "resolve", "error": out.strip()[:300]}
        target = out.strip()[:40]
    code, out = await _git("reset", "--hard", target, cwd=root)
    if code != 0:
        return {"ok": False, "stage": "reset", "error": out.strip()[:500], "target": target}
    now = (await _git("rev-parse", "HEAD", cwd=root))[1].strip()[:40]
    if store is not None:
        await store.audit("update.rollback", {"target": target, "now": now})
    return {"ok": True, "target": target, "commit": now, "restart_required": True,
            "output": out.strip()[-800:]}
