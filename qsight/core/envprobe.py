"""执行环境的**实测量**（docs/126）。

为什么要有这个模块：提示词里一直写"Python 全栈（cryptography/jwt/z3 等库已在环境里）"，
但实测这台机器上 **`z3` 根本没装**，而 `python3` 是 Windows 应用商店的占位符
（一跑就失败/弹商店）。结果是模型反复用 `python3`、反复 `import z3`、反复 `pip install`，
每一步都是纯损耗 —— 用户看到的"总是不知道 python 环境"就是这件事。

所以：**环境事实必须测出来，而不是写死**。
- `probe()`：一次性探测解释器路径/版本、外部工具、常用库，结果缓存；
- `ensure_bashenv()`：落一个 `bashenv.sh`，用 shell **函数**补上缺失的兼容命令
  （`python3` → `python`、`zip` → `python -m zipfile`），由沙箱的 `BASH_ENV` 注入。

用函数而不是放一个 `python3` 可执行文件：Windows 上没有 exec 位，
无扩展名脚本能不能执行取决于 msys 的挂载选项；而 `BASH_ENV` 里的函数对
**每个非交互 bash** 都生效（包括 `bash build.sh`），实测可靠。
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

#: 需要探测的外部命令（缺了就别让模型去试）
TOOLS = ("python", "python3", "pip", "zip", "unzip", "tar", "7z", "jadx", "apktool",
         "aapt", "aapt2", "adb", "frida", "node", "npm", "curl", "wget", "openssl")

#: 环境里"声称有"的库：实测 import 一遍，缺的就不许再写进提示词
LIBS = ("requests", "httpx", "cryptography", "jwt", "bs4", "lxml", "z3", "PIL", "OpenSSL")

#: `python3` 在 Windows 上常见于 Store 占位符（跑起来只会弹商店）
_STUB_HINTS = ("WindowsApps", "WindowsApps\\python3.exe")


def _which(cmd: str) -> str:
    return shutil.which(cmd) or ""


def _which_bash(names: tuple[str, ...]) -> dict[str, str]:
    """在 **bash 语义**下找命令。

    为什么不能用 `shutil.which`：它查的是 Windows PATH，而模型跑的是 Git Bash ——
    `unzip`/`openssl`/`grep` 这些在 `/usr/bin` 里、Windows PATH 上没有。
    第一版就是这么错的，于是把"其实有 unzip"写成了缺失，反而误导模型。
    """
    exe = shutil.which("bash") or (r"C:\Program Files\Git\bin\bash.exe"
                                   if Path(r"C:\Program Files\Git\bin\bash.exe").is_file() else "")
    if not exe:
        return {n: _which(n) for n in names}
    script = "; ".join(
        f'printf "{n}=%s\\n" "$(command -v {n} 2>/dev/null || true)"' for n in names)
    with contextlib.suppress(Exception):
        from qsight.core.winflags import NO_WINDOW
        out = subprocess.run([exe, "-c", script], capture_output=True, text=True, timeout=25,
                             creationflags=NO_WINDOW)
        got: dict[str, str] = {}
        for line in (out.stdout or "").splitlines():
            k, _, v = line.partition("=")
            got[k.strip()] = v.strip()
        return {n: got.get(n, "") or _which(n) for n in names}
    return {n: _which(n) for n in names}


def _py_version(exe: str) -> str:
    with contextlib.suppress(Exception):
        from qsight.core.winflags import NO_WINDOW
        out = subprocess.run([exe, "-V"], capture_output=True, text=True, timeout=15,
                             creationflags=NO_WINDOW)
        return (out.stdout or out.stderr or "").strip().splitlines()[0]
    return ""


@lru_cache(maxsize=1)
def probe() -> dict:
    """探测并缓存。进程内只跑一次（约 300ms，含若干次 import）。"""
    py = sys.executable or _which("python")
    # 外部工具一律按 bash 语义探测（模型实际用的就是它）
    tools = _which_bash(TOOLS)
    py3 = tools.get("python3") or ""
    stub = bool(py3) and any(h.lower() in py3.lower() for h in _STUB_HINTS)
    # 解释器版本：优先用当前进程（就是沙箱里用的那个）
    version = ""
    with contextlib.suppress(Exception):
        version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    libs: dict[str, bool] = {}
    for m in LIBS:
        try:
            __import__(m)
            libs[m] = True
        except Exception:
            libs[m] = False
    return {"python": py, "python3": py3, "python3_stub": stub, "python_version": version,
            "tools": tools, "libs": libs}


def ensure_bashenv(root: str | Path) -> str:
    """在 `root/.bin/bashenv.sh` 落一份兼容垫片，返回其路径（供 `BASH_ENV` 用）。

    只补**确定缺失**的东西，并且每个函数都在注释里写清"这是垫片，不是真命令"：
    - `python3`：指向真正的解释器（Windows 上是 Store 占位符）；
    - `zip`：用 `python -m zipfile -c` 模拟最常见的 `zip [-r] out.zip 路径…`。
    """
    info = probe()
    bin_dir = Path(root) / ".bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / "bashenv.sh"

    py = str(info.get("python") or "python").replace("\\", "/")
    lines = ["# 由 qsight.core.envprobe 自动生成：补齐环境里缺失/损坏的命令（函数垫片）"]
    if info.get("python3_stub") or not info.get("python3"):
        lines += [
            "python3() { python \"$@\"; }        # 真 python3 缺失或被 Store 占位符顶掉",
        ]
    if not info["tools"].get("zip"):
        lines += [
            "zip() {",
            "  # 垫片：zip 未安装，用 python -m zipfile -c 代替（只支持 out.zip 路径…）",
            "  local out=\"\" items=()",
            "  for a in \"$@\"; do",
            "    case \"$a\" in -*) ;; *) if [ -z \"$out\" ]; then out=\"$a\"; else items+=(\"$a\"); fi;; esac",
            "  done",
            "  if [ -z \"$out\" ]; then echo 'zip: 用法 zip [-r] out.zip 路径…' >&2; return 2; fi",
            "  python -m zipfile -c \"$out\" \"${items[@]}\"",
            "}",
        ]
    lines.append(f"# python = {py} ({info.get('python_version')})")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path).replace("\\", "/")


def facts() -> list[str]:
    """给模型看的环境事实（一行一条，只讲客观差异与替代做法）。"""
    info = probe()
    out: list[str] = []
    py = str(info.get("python") or "python")
    out.append(f"- Python：用 `python`（{info.get('python_version')}，`{py}`）。"
               + ("`python3` 在本机是 Windows 应用商店的**占位符**，直接跑会失败；"
                  "若非写不可，本环境已用 shell 函数把它转发到 `python`，但脚本里写 `python` 更稳。"
                  if info.get("python3_stub") else ""))
    missing = [c for c, p in info["tools"].items() if not p and c not in {"python3"}]
    if missing:
        out.append("- 本机**没有**这些命令（不要尝试，换等价做法）：" + "、".join(f"`{m}`" for m in missing)
                   + "。打压缩包用 `python -m zipfile -c out.zip 目录/`；"
                     "解密/编码处理全部有标准库或 `cryptography`；安卓逆向没有 jadx/apktool/aapt/adb，"
                     "用 `apk_inspect` 或自己解 zip+dex。")
    have = [m for m, ok in info["libs"].items() if ok]
    miss = [m for m, ok in info["libs"].items() if not ok]
    if have:
        out.append("- 已安装的第三方库（可直接 import）：" + "、".join(have))
    if miss:
        out.append("- **没有**安装：" + "、".join(miss)
                   + "（`pip install` 会被出网策略拒绝，别试；用已有库或纯标准库实现等价逻辑）")
    return out
