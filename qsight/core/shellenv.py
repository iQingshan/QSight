"""执行环境探测与 **bash → 当前 shell** 的适配（docs/177 A1/A2/A3）。

背景（实测）：这台机器上**没有 bash**，而 `bash_run` 用
`asyncio.create_subprocess_shell` → Windows 落到 `cmd.exe`；提示词却告诉模型
"shell 是 Git Bash"。于是模型写的 `ls -la .` / `cd /c/...` / `strings | head`
全部 exit=1/255 —— 全库 bash 2,526 次调用，失败 1,000+，其中 965 次 exit=1。

这里做三件事，保证"提示词说的"和"真正执行的"一致：
1. `probe()`：探测 bash / pwsh / cmd 与常用命令是否可用（结果缓存 + 落到 fact）；
2. `to_pwsh()`：没有 bash 时，把常见 bash 命令**翻译**成 PowerShell 再执行；
3. `env_lines()`：给 worker 的执行环境块按**探测结果**如实生成（含命令映射表）。
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
from functools import lru_cache
from typing import Any

#: 探测的常用命令（决定"执行环境"提示里写什么）
PROBE_CMDS = ("ls", "cat", "head", "tail", "grep", "wc", "find", "sed", "awk", "xxd",
              "strings", "file", "curl", "wget", "python", "python3", "openssl",
              "nc", "bash", "r2", "jadx")

#: bash → PowerShell 的逐命令映射（只覆盖最常用的、语义可对齐的）
_MAP: dict[str, str] = {
    "ls": "Get-ChildItem",
    "ll": "Get-ChildItem",
    "cat": "Get-Content",
    "head": "Get-Content",
    "tail": "Get-Content",
    "pwd": "Get-Location",
    "cd": "Set-Location",
    "mkdir": "New-Item -ItemType Directory -Force",
    "rm": "Remove-Item -Recurse -Force",
    "cp": "Copy-Item",
    "mv": "Move-Item",
    "grep": "Select-String",
    "find": "Get-ChildItem",
    "wc": "",                 # 特殊处理
    "xxd": "",                # 特殊处理（用 python）
    "strings": "",            # 特殊处理（用 python）
    "file": "",               # 特殊处理（用 python）
    "which": "Get-Command",
    "env": "Get-ChildItem Env:",
    "ps": "Get-Process",
    "kill": "Stop-Process -Id",
    "python3": "python",
    "pip3": "pip",
}

#: 参数级转换（bash 旗标 → PowerShell 参数）
_FLAGS = {
    "Get-ChildItem": {"-la": "-Force", "-l": "", "-a": "-Force", "-R": "-Recurse"},
    "Get-Content": {"-n": "-TotalCount"},
    "Select-String": {"-i": "", "-n": "-LineNumber"},
}

STATE: dict[str, Any] = {"shell": "", "exe": "", "cmds": {}, "probed": False}


#: 项目自带工具目录（不进系统 PATH，但**必须**对模型可用）
_HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXTRA_BIN = (
    os.path.join(_HERE, "tools", "bin"),
    os.path.join(_HERE, "tools", "bin", "jre", "bin"),
)


def env_path_prefix() -> str:
    """要前置进 PATH 的目录（项目自带工具 + 自带 JRE）。"""
    exists = [p for p in EXTRA_BIN if os.path.isdir(p)]
    return os.pathsep.join(exists)


def _with_extra_path() -> dict[str, str]:
    """带项目工具目录的 PATH 环境（探测与执行都用它）。"""
    env = {**os.environ}
    prefix = env_path_prefix()
    if prefix:
        env["PATH"] = prefix + os.pathsep + env.get("PATH", "")
    return env


def _run(argv: list[str], timeout: float = 8.0) -> tuple[bool, str]:
    try:
        from qsight.core.winflags import NO_WINDOW
        p = subprocess.run(argv, capture_output=True, timeout=timeout,
                           env={**_with_extra_path(), "PYTHONIOENCODING": "utf-8"},
                           creationflags=NO_WINDOW)
        return p.returncode == 0, (p.stdout or b"").decode("utf-8", "replace")
    except Exception:                                          # noqa: BLE001
        return False, ""


def _find(name: str) -> str:
    """在 PATH（含项目自带 tools/bin）里找可执行文件。"""
    prefix = env_path_prefix()
    saved = os.environ.get("PATH", "")
    if prefix:
        os.environ["PATH"] = prefix + os.pathsep + saved
    try:
        exe = shutil.which(name)
        if exe:
            return exe
        for ext in (".exe", ".cmd", ".bat"):
            exe = shutil.which(name + ext)
            if exe:
                return exe
        return ""
    finally:
        if prefix:
            os.environ["PATH"] = saved


#: 常见安装位置（不进 PATH 但确实存在）——Git Bash 是 Windows 上最靠谱的 bash 来源
_KNOWN = {
    "bash": (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Git\bin\bash.exe"),
        os.path.expandvars(r"%USERPROFILE%\scoop\apps\git\current\bin\bash.exe"),
        os.path.expandvars(r"%ProgramData%\chocolatey\bin\bash.exe"),
    ),
    "busybox": (
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "tools", "bin", "busybox.exe"),
        r"C:\Program Files\busybox\busybox.exe",
    ),
}


def _find_bash() -> str:
    """找一个**真的能跑**的 bash：PATH → 常见安装位置 → busybox。"""
    cands = [p for p in (_find("bash"),) if p]
    cands += [p for p in _KNOWN["bash"] if p and os.path.isfile(p)]
    for p in cands:
        ok, _ = _run([p, "-lc", "echo ok"])
        if ok:
            return p
    bb = next((p for p in _KNOWN["busybox"] if p and os.path.isfile(p)), "")
    if bb:
        ok, _ = _run([bb, "sh", "-c", "echo ok"])
        if ok:
            return bb + "|sh"           # 用 `busybox sh -c` 语义
    return ""


def _bash_cmds(exe: str) -> dict[str, bool]:
    """在 bash 里实测哪些命令存在（Git Bash 自带 ls/grep/sed/awk/xxd/curl/openssl…）。"""
    if exe.endswith("|sh"):
        bb = exe.split("|")[0]
        argv = lambda c: [bb, "sh", "-c", c]                      # noqa: E731
    else:
        argv = lambda c: [exe, "-lc", c]                          # noqa: E731
    probe = "; ".join(f"printf '%s:' {c}; command -v {c} >/dev/null && "
                      f"printf '1\\n' || printf '0\\n'" for c in PROBE_CMDS)
    ok, out = _run(argv(probe), timeout=20.0)
    got: dict[str, bool] = {}
    if ok:
        for line in out.splitlines():
            if ":" in line:
                k, v = line.rsplit(":", 1)
                if k.strip() in PROBE_CMDS:
                    got[k.strip()] = v.strip() == "1"
    return got


@lru_cache(maxsize=1)
def probe() -> dict[str, Any]:
    """探测一次（缓存）：用哪个 shell 执行 bash 语义的命令、有哪些命令可用。"""
    shell, exe = "cmd", os.environ.get("COMSPEC", "cmd.exe")
    bash = _find_bash()
    if bash:
        shell, exe = "bash", bash
    if shell != "bash":
        pw = _find("pwsh") or _find("powershell")
        if pw:
            ok, _ = _run([pw, "-NoProfile", "-NonInteractive", "-Command", "echo ok"])
            if ok:
                shell, exe = "pwsh", pw
    if shell == "bash":
        cmds = _bash_cmds(exe)
        # Git Bash 里没有的 Windows 侧命令，补测一次（python/jadx 等）
        for c in PROBE_CMDS:
            if c not in cmds:
                cmds[c] = bool(_find(c))
        cmds.setdefault("bash", not exe.endswith("|sh"))
    else:
        cmds = {}
        for c in PROBE_CMDS:
            cmds[c] = bool(_find(c))
        if shell == "pwsh":
            for c in ("ls", "cat", "grep", "head", "tail", "wc", "find"):
                cmds[c] = True
    STATE.update({"shell": shell, "exe": exe, "cmds": cmds, "probed": True})
    return {"shell": shell, "exe": exe, "cmds": cmds}


def shell_name() -> str:
    return str(probe()["shell"])


def available(name: str) -> bool:
    return bool(probe()["cmds"].get(name))


def _py(script: str) -> str:
    """用 python 兜底实现（strings/xxd/file 这类命令）。"""
    py = sys.executable or "python"
    return f'& "{py}" -c "{script}"'


def _fix_paths(seg: str) -> str:
    """bash 风格路径 → Windows 路径（`/c/Users/x` → `C:\\Users\\x`，`/tmp` → `$env:TEMP`）。"""
    import re as _re

    s = _re.sub(r"(?<![\w.])/([a-zA-Z])(/|$)", lambda m: f"{m.group(1).upper()}:\\", seg)
    s = s.replace("/tmp", "$env:TEMP").replace("/proc/self", "$env:TEMP")
    return s


def _first_arg(rest: str) -> str:
    """取第一个**非旗标**参数（用于 strings/xxd/file 这类）。"""
    for w in str(rest or "").split():
        if not w.startswith("-"):
            return w.strip("'\"")
    return "."


def _translate_segment(seg: str) -> str:
    """翻译一段（不含管道符）bash 命令。"""
    seg = seg.strip()
    if not seg:
        return seg
    # 去掉 bash 专有前缀
    seg = seg.replace("2>/dev/null", "2>$null").replace(">/dev/null", ">$null")
    if seg.startswith("sudo "):
        seg = seg[5:]
    parts = seg.split(None, 1)
    head = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    mapped = _MAP.get(head)

    # ---- 特殊处理：语义差距大，用参数重写 ----
    if head == "wc":
        target = rest.replace("-l", "").strip()
        return (f"(Get-Content {_fix_paths(target)} | Measure-Object -Line).Lines"
                if target else "Measure-Object -Line")
    if head == "ls":
        import re as _re
        rest2 = _re.sub(r"(?:^|\s)-(?:la|al|a|l|1)(?=\s|$)", " -Force", " " + rest).strip()
        return f"Get-ChildItem {_fix_paths(rest2)}".replace("  ", " ").strip()
    if head == "find":
        # find . -name "*.apk" → Get-ChildItem -Recurse -Filter *.apk
        import re as _re
        m = _re.search(r"-name\s+[\"']?([^\"'\s]+)", rest)
        base = "." if rest.strip().startswith(".") else (rest.split()[0] if rest else ".")
        return (f"Get-ChildItem -Path {base} -Recurse -Filter {m.group(1)}"
                if m else f"Get-ChildItem -Path {base} -Recurse")
    if head == "grep":
        import re as _re
        body = rest
        insensitive = False
        if body.startswith("-i "):
            insensitive, body = True, body[3:]
        if body.startswith(("-rn ", "-r ")):
            body = body.split(None, 1)[1] if " " in body else body
            return f"Get-ChildItem -Recurse | Select-String -Pattern {body}"
        m = _re.match(r"([\"']?)([^\"'\s]+)\1\s*(.*)", body)
        if m:
            pat, target = m.group(2), m.group(3).strip()
            ins = " -CaseSensitive:$false" if insensitive else ""
            if target:                                  # 指定了文件 → Select-String -Path
                return f"Select-String -Path {_fix_paths(target)} -Pattern {pat}{ins}"
            return f"Get-ChildItem -Recurse | Select-String -Pattern {pat}{ins}"
        return "Select-String " + rest
    if head == "head":
        import re as _re
        m = _re.match(r"-n?\s*(\d+)\s*(.*)", rest)
        n, target = (m.group(1), m.group(2)) if m else ("10", rest)
        target = _fix_paths(target.strip())
        return (f"Get-Content {target} -TotalCount {n}".strip() if target
                else f"Select-Object -First {n}")
    if head == "tail":
        import re as _re
        m = _re.match(r"-n?\s*(\d+)\s*(.*)", rest)
        n, target = (m.group(1), m.group(2)) if m else ("10", rest)
        target = _fix_paths(target.strip())
        return (f"Get-Content {target} -Tail {n}".strip() if target
                else f"Select-Object -Last {n}")
    if head in ("strings", "xxd", "file"):
        target = _fix_paths(_first_arg(rest))
        py = sys.executable or "python"
        if head == "file":
            return (f'& "{py}" -c "d=open(r\'{target}\',\'rb\').read(16);'
                    "print('ELF' if d[:4]==b'\\x7fELF' else 'PE' if d[:2]==b'MZ' else d[:8])\"")
        if head == "xxd":
            return (f'& "{py}" -c "d=open(r\'{target}\',\'rb\').read(512);'
                    "[print(f'{i:08x} {d[i:i+16].hex(\" \")}') for i in range(0,len(d),16)]\"")
        return (f'& "{py}" -c "import re;d=open(r\'{target}\',\'rb\').read();'
                "[print(m.group(0).decode()) for m in re.finditer(rb\'[ -~]{6,}\', d)]\"")
    if head == "curl":
        rest = rest.replace(" -s", "").replace(" -k", "").strip()
        url = rest.split()[-1] if rest else ""
        return (f"Invoke-WebRequest -UseBasicParsing -Uri {url}"
                " | Select-Object -ExpandProperty Content")
    if mapped:
        if head == "cd":
            return "Set-Location " + _fix_paths(rest)
        return f"{mapped} {_fix_paths(rest)}".strip()
    return _fix_paths(seg)


def to_pwsh(cmd: str) -> str:
    """把一条 bash 命令翻译成 PowerShell（逐段 + 管道）。"""
    out: list[str] = []
    buf = ""
    i = 0
    s = str(cmd or "")
    while i < len(s):
        ch = s[i]
        if ch == "&" and i + 1 < len(s) and s[i + 1] == "&":
            out.append(_translate_segment(buf))
            out.append(";")
            buf, i = "", i + 2
            continue
        if ch in "|;\n":
            out.append(_translate_segment(buf))
            out.append("|" if ch == "|" else ";")
            buf = ""
            i += 1
            continue
        buf += ch
        i += 1
    out.append(_translate_segment(buf))
    text = " ".join(x for x in out if x.strip())
    return text.replace("&&", ";").replace("||", ";")


_BASHRC_BODY = """# QSight 注入的 bash 启动垫片（docs/177/179）：补 Git Bash 里缺的命令 + 项目自带工具
python3() { python "$@"; }
pip3() { pip "$@"; }
python2() { python "$@"; }
command -v xxd >/dev/null 2>&1 || xxd() { python -c "import sys;d=open(sys.argv[1],'rb').read(512);[print('%08x %s'%(i,d[i:i+16].hex(' '))) for i in range(0,len(d),16)]" "$@"; }
command -v strings >/dev/null 2>&1 || strings() { python -c "import re,sys;d=open(sys.argv[1],'rb').read();[print(m.group(0).decode()) for m in re.finditer(rb'[ -~]{6,}', d)]" "$@"; }
"""


def _bashrc_path() -> str:
    base = os.environ.get("QS_DATA_DIR") or "data"
    return os.path.join(os.getcwd(), base, ".qsight_bashrc")


def _bashrc_body() -> str:
    """bashrc 内容：垫片 + **项目自带工具目录进 PATH**（jadx 这类不在系统 PATH 里）。"""
    prefix = env_path_prefix()
    extra = ""
    if prefix:
        posix = ":".join(p.replace("\\", "/").replace("C:", "/c", 1)
                         for p in prefix.split(os.pathsep) if p)
        extra = f'export PATH="{posix}:$PATH"\n'
    return _BASHRC_BODY + extra


def bash_env_file() -> str:
    """生成并返回 bash 启动垫片文件（含 PATH 注入）；没有 bash 时返回空串。"""
    if shell_name() != "bash":
        return ""
    path = _bashrc_path()
    body = _bashrc_body()
    posix = ""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        need = True
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                need = fh.read() != body
        if need:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
        p = path.replace("\\", "/")
        if len(p) > 1 and p[1] == ":":
            p = "/" + p[0].lower() + p[2:]
        posix = p
    except Exception:                                          # noqa: BLE001
        return ""
    return posix


def wrap(cmd: str) -> tuple[list[str], str]:
    """按当前 shell 生成 (argv, 实际执行的命令文本)。

    bash 模式用 `. <rc>; <cmd>` 显式 source 垫片 —— `BASH_ENV` 只在**非登录** shell
    生效，而 `bash -lc` 是登录 shell，靠它注入不靠谱（实测 `python3` 仍 127/49）。
    """
    p = probe()
    shell, exe = p["shell"], p["exe"]
    if shell == "bash":
        rc = bash_env_file()
        body = f'. "{rc}"; {cmd}' if rc else cmd
        if exe.endswith("|sh"):
            return [exe.split("|")[0], "sh", "-c", body], cmd
        return [exe, "-lc", body], cmd
    translated = to_pwsh(cmd) if shell == "pwsh" else cmd
    if shell == "pwsh":
        return [exe, "-NoProfile", "-NonInteractive", "-Command", translated], translated
    return [os.environ.get("COMSPEC", "cmd.exe"), "/c", translated], translated


def env_lines(cwd_sh: str = "") -> list[str]:
    """给 worker 的执行环境块（**按探测结果如实写**，docs/177 A1c）。"""
    p = probe()
    shell = p["shell"]
    cmds = p["cmds"]
    rows = ["## 执行环境（客观事实，按实测探测生成）"]
    if cwd_sh:
        rows.append(f"- cwd = `{cwd_sh}` = `.`（本任务唯一工作区；相对路径/下载/解包都落在这里，"
                    "**不要 `cd` 出去**）")
    if shell == "bash":
        rows.append("- shell = **bash**：`ls` / `cat` / `grep` / `head` / `find` / `sed` 都是原生命令。")
    elif shell == "pwsh":
        rows.append("- shell = **PowerShell**（本机**没有 bash**）。你写 bash 命令会被自动翻译，"
                    "但**优先直接写 PowerShell** 更快："
                    "`ls→Get-ChildItem`、`cat→Get-Content`、`grep→Select-String`、"
                    "`head→Get-Content -TotalCount N`、`find . -name x→Get-ChildItem -Recurse -Filter x`、"
                    "`cd→Set-Location`、`rm→Remove-Item -Recurse -Force`。")
        rows.append("- 路径写法：`C:\\Users\\...` 或 `./相对路径`；**不要用** `/c/Users/...` 这类 bash 路径。")
    else:
        rows.append("- shell = **cmd.exe**：只有 dir/type/findstr/copy 等内建命令；"
                    "`ls`/`cat`/`grep` 都不存在，请优先用 `http_request` / `read_file` 等结构化工具。")
    have = [c for c in ("strings", "xxd", "file", "curl", "python", "openssl", "r2", "jadx")
            if cmds.get(c)]
    miss = [c for c in ("strings", "xxd", "file", "curl", "openssl", "r2", "jadx")
            if not cmds.get(c)]
    if have:
        rows.append("- 可用命令行工具：" + "、".join(f"`{c}`" for c in have))
    if miss:
        rows.append("- **不可用**（别调，调了必然失败）："
                    + "、".join(f"`{c}`" for c in miss)
                    + "；需要它们的等价能力时用 `read_file` / `decode_blob` / `bin_inspect` / "
                      "`http_request`，或用 `python -c` 现写三行。")
    return rows


def capability_fact() -> str:
    """一行"环境能力"事实（intake 时写进事实库，planner/worker 都能看到）。"""
    p = probe()
    cmds = p["cmds"]
    have = [c for c, ok in cmds.items() if ok]
    miss = [c for c, ok in cmds.items() if not ok]
    return (f"执行环境：shell={p['shell']}；可用 {len(have)} 个命令"
            f"（{'、'.join(have[:14])}）；不可用 {'、'.join(miss[:10]) or '无'}")
