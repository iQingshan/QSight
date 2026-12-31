"""孤儿进程回收（docs/114 A5）。

Job Object（`winjob.py`）上线后，**新产生的**沙箱进程不可能再变孤儿。
但仍需要这一层兜底，原因有两个：

1. 服务刚重启时，上一次进程留下的 `find.exe` / `bash.exe` 还在跑（无 job 归属）；
2. Job Object 创建失败（回落到 `taskkill` 路径）时的残留。

判据刻意保守：**父进程已不在快照里** 且 **存活超过 `min_age` 秒**。
运行中的任务，其 bash 父进程是 server 本身（活着），不会被误伤。

为什么用 Toolhelp 而不是 PowerShell CIM：
    CIM 查一次 300 ms–1 s，60 秒一次尚可，但它会 spawn 一个 powershell.exe，
    在机器已经被 `find /` 打满 IO 的时候正好火上浇油。Toolhelp 是纯 ctypes，
    一次快照几毫秒。
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import time
from typing import Any

log = logging.getLogger("qsight.sandbox.reaper")

#: 只碰**沙箱独有**的进程名。
#:
#: ⚠️ 事故记录 1（docs/115 review #4）：第一版把 `python.exe` / `java.exe` 也放进名单，
#: 结果把 **server 自己**（python.exe，父 shell 已退出 → 判为孤儿）连同外部看门狗一起杀了。
#: 教训：名单里绝不能出现"本机正常软件也会用"的进程名。
#:
#: ⚠️ 事故记录 2（docs/116）：漏了 `grep.exe` —— agent 跑 `grep -rl CONFIG_SEED .`
#: 递归搜整棵工作区，两个进程各吃 847 MB 内存 + 3579 秒 CPU，**磁盘队列打到 233**，
#: 整台电脑卡到无法使用。凡是"会递归扫描文件树"的 msys 工具都必须在这张名单里。
DEFAULT_NAMES = (
    # 递归扫描类（真正打满磁盘 IO 的那批）
    "find.exe", "grep.exe", "rg.exe", "sort.exe", "awk.exe", "sed.exe",
    "tar.exe", "unzip.exe", "xargs.exe", "diff.exe", "strings.exe",
    # shell 本体
    "bash.exe", "sh.exe",
)

#: 永远不碰的名字（双保险，即使有人往名单里加了也不生效）
NEVER = {"python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe",
         "explorer.exe", "svchost.exe", "csrss.exe", "winlogon.exe", "services.exe",
         "lsass.exe", "cmd.exe", "powershell.exe", "pwsh.exe"}

_ENABLED = sys.platform == "win32"

if _ENABLED:  # pragma: no cover - 平台相关
    import ctypes
    from ctypes import wintypes as _wt

    _TH32CS_SNAPPROCESS = 0x00000002
    _MAX_PATH = 260
    _PROCESS_QUERY_LIMITED = 0x1000
    _PROCESS_TERMINATE = 0x0001

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", _wt.DWORD),
            ("cntUsage", _wt.DWORD),
            ("th32ProcessID", _wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", _wt.DWORD),
            ("cntThreads", _wt.DWORD),
            ("th32ParentProcessID", _wt.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", _wt.DWORD),
            ("szExeFile", ctypes.c_wchar * _MAX_PATH),
        ]

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", _wt.DWORD), ("dwHighDateTime", _wt.DWORD)]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateToolhelp32Snapshot.argtypes = [_wt.DWORD, _wt.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = _wt.HANDLE
    _k32.Process32FirstW.argtypes = [_wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32FirstW.restype = _wt.BOOL
    _k32.Process32NextW.argtypes = [_wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.restype = _wt.BOOL
    _k32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _k32.OpenProcess.restype = _wt.HANDLE
    _k32.GetProcessTimes.argtypes = [_wt.HANDLE, ctypes.POINTER(_FILETIME),
                                     ctypes.POINTER(_FILETIME),
                                     ctypes.POINTER(_FILETIME),
                                     ctypes.POINTER(_FILETIME)]
    _k32.GetProcessTimes.restype = _wt.BOOL
    _k32.TerminateProcess.argtypes = [_wt.HANDLE, _wt.UINT]
    _k32.TerminateProcess.restype = _wt.BOOL
    _k32.CloseHandle.argtypes = [_wt.HANDLE]
    _k32.CloseHandle.restype = _wt.BOOL

    _EPOCH_DIFF = 116444736000000000      # 1601-01-01 → 1970-01-01（100ns 单位）


def _ft_to_epoch(ft: Any) -> float:
    n = (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
    return (n - _EPOCH_DIFF) / 1e7


def snapshot() -> list[dict[str, Any]]:
    """一次全量进程快照：`[{pid, ppid, name, age}]`。非 Windows 返回空表。"""
    if not _ENABLED:
        return []
    import ctypes

    out: list[dict[str, Any]] = []
    snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    try:
        ent = _PROCESSENTRY32W()
        ent.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(snap, ctypes.byref(ent))
        now = time.time()
        while ok:
            age = -1.0
            h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED, False, ent.th32ProcessID)
            if h:
                try:
                    c, e, k, u = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                    if _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e),
                                            ctypes.byref(k), ctypes.byref(u)):
                        age = now - _ft_to_epoch(c)
                finally:
                    _k32.CloseHandle(h)
            out.append({"pid": int(ent.th32ProcessID),
                        "ppid": int(ent.th32ParentProcessID),
                        "name": str(ent.szExeFile).lower(),
                        "age": age})
            ok = _k32.Process32NextW(snap, ctypes.byref(ent))
    finally:
        _k32.CloseHandle(snap)
    return out


def _terminate(pid: int) -> bool:
    if not _ENABLED:
        return False
    h = _k32.OpenProcess(_PROCESS_TERMINATE, False, int(pid))
    if not h:
        return False
    try:
        return bool(_k32.TerminateProcess(h, 1))
    finally:
        _k32.CloseHandle(h)


def _self_and_ancestors() -> set[int]:
    """自己 + 全部祖先 pid —— 无论如何都不能动。"""
    procs = {p["pid"]: p["ppid"] for p in snapshot()}
    out: set[int] = set()
    pid = os.getpid()
    for _ in range(32):
        if not pid or pid in out:
            break
        out.add(pid)
        pid = procs.get(pid, 0)
    return out


def reap_once(*, names: tuple[str, ...] = DEFAULT_NAMES, min_age: float = 120.0,
              exclude: set[int] | None = None) -> list[int]:
    """杀一轮孤儿，返回被杀掉的 pid 列表。

    `exclude` 里放绝对不该动的 pid（例如正在跟踪的沙箱命令）。
    """
    safe_names = tuple(n for n in names if n not in NEVER)
    procs = snapshot()
    if not procs:
        return []
    alive = {p["pid"] for p in procs}
    skip = set(exclude or ()) | _self_and_ancestors() | {0}
    killed: list[int] = []
    for p in procs:
        if p["name"] not in safe_names or p["pid"] in skip or p["name"] in NEVER:
            continue
        if p["ppid"] in alive:
            continue                       # 父进程还在：不动
        if 0 <= p["age"] < min_age:
            continue                       # 太新，可能正在正常收尾
        if _terminate(p["pid"]):
            killed.append(p["pid"])
    if killed:
        log.warning("孤儿回收：清理 %d 个进程 %s", len(killed), killed[:10])
    return killed


async def reaper_loop(*, interval: float = 60.0, min_age: float = 120.0,
                      stop: Any = None) -> None:
    """后台任务：每 `interval` 秒回收一轮。`stop` 是 `asyncio.Event`（可空）。"""
    if not _ENABLED:
        return
    while True:
        try:
            if stop is not None and stop.is_set():
                return
            await asyncio.to_thread(reap_once, min_age=min_age)
        except asyncio.CancelledError:
            raise
        except Exception as exc:                       # 清理失败不能自杀
            log.debug("reaper 轮询失败：%s: %s", type(exc).__name__, exc)
        try:
            if stop is None:
                await asyncio.sleep(interval)
            else:
                await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
        except asyncio.CancelledError:
            raise
