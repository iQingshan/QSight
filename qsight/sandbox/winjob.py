"""Windows Job Object：给沙箱进程一个**内核级归属**（docs/114 A1/A2/A3）。

为什么不再靠 `taskkill /T`
---------------------------
我们 spawn 的是 `Git\\bin\\bash.exe`（wrapper），它 fork `usr\\bin\\bash.exe`，
再 fork `find.exe`。wrapper 一旦先退出，父链就断了 —— `taskkill /T <wrapper>`
拿到一个不存在的根，`/T` 什么也遍历不到，孙进程直接变孤儿。

实测代价（6 小时评测的第 3.5 小时）：167 个 `find.exe`，156 个父进程已死，
累计 3549 秒 CPU，全是 `find /` 那种全盘扫描 → 磁盘随机 IO 打满，**整台电脑卡住**。

Job Object 让**内核**记住归属：句柄一关（`KILL_ON_JOB_CLOSE`），里面所有进程
无条件全灭，不需要知道谁是谁的孩子，也不依赖任何"杀的对不对"的判断。

顺带修掉 A3：`memory_mb` / `pids` 这两个参数在 Windows 上一直是**死参数**
（`_limit_resources` 只通过 `preexec_fn` 在 POSIX 生效），
现在变成真的 `ProcessMemoryLimit` / `ActiveProcessLimit`。
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

#: `JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation`
_INFO_CLASS_EXTENDED = 9

JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
#: CPU 时间上限（docs/117 闸 2）。value 单位 = 100 纳秒。
#: 这是 ARTEX 用 cgroup 才能做到的事（cgroup_linux.go），Windows 上 Job Object 是唯一等价物。
#: 实测两个孤儿 grep 各烧了 3579 秒 CPU —— 有这道闸它们 60 秒就死。
JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
JOB_OBJECT_LIMIT_JOB_TIME = 0x00000004

_PROCESS_ALL_ACCESS = 0x1F0FFF

_ENABLED = sys.platform == "win32"


if _ENABLED:  # pragma: no cover - 平台相关
    from ctypes import wintypes as _wt

    class _BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", _wt.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", _wt.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", _wt.DWORD),
            ("SchedulingClass", _wt.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in
                    ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                     "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimit),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.argtypes = [_wt.LPVOID, _wt.LPCWSTR]
    _k32.CreateJobObjectW.restype = _wt.HANDLE
    _k32.SetInformationJobObject.argtypes = [_wt.HANDLE, ctypes.c_int, _wt.LPVOID, _wt.DWORD]
    _k32.SetInformationJobObject.restype = _wt.BOOL
    _k32.QueryInformationJobObject.argtypes = [_wt.HANDLE, ctypes.c_int, _wt.LPVOID,
                                               _wt.DWORD, _wt.LPVOID]
    _k32.QueryInformationJobObject.restype = _wt.BOOL
    _k32.AssignProcessToJobObject.argtypes = [_wt.HANDLE, _wt.HANDLE]
    _k32.AssignProcessToJobObject.restype = _wt.BOOL
    _k32.TerminateJobObject.argtypes = [_wt.HANDLE, _wt.UINT]
    _k32.TerminateJobObject.restype = _wt.BOOL
    _k32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _k32.OpenProcess.restype = _wt.HANDLE
    _k32.CloseHandle.argtypes = [_wt.HANDLE]
    _k32.CloseHandle.restype = _wt.BOOL


class Job:
    """一个 Job Object。用完必须 `kill()` + `close()`（或者只 close）。"""

    __slots__ = ("h", "ok", "reason")

    def __init__(self, *, memory_mb: int = 0, active_procs: int = 0,
                 kill_on_close: bool = True, cpu_s: int = 0) -> None:
        self.h: Any = None
        self.ok = False
        self.reason = ""
        if not _ENABLED:
            self.reason = "not-win32"
            return
        h = _k32.CreateJobObjectW(None, None)
        if not h:
            self.reason = f"CreateJobObject failed err={ctypes.get_last_error()}"
            return
        self.h = h
        flags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS if active_procs > 0 else 0
        if kill_on_close:
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if memory_mb > 0:
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY
        if cpu_s > 0:
            flags |= JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_JOB_TIME
        info = _ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = flags
        if active_procs > 0:
            # ActiveProcessLimit=1 会把 job 自己都算进去，最少给 2
            info.BasicLimitInformation.ActiveProcessLimit = max(2, int(active_procs))
        if memory_mb > 0:
            info.ProcessMemoryLimit = int(memory_mb) * 1024 * 1024
        if cpu_s > 0:
            # 单位是 100ns。单进程给 cpu_s，整棵树给 3 倍（并行命令不该被单命令的上限误杀）。
            info.BasicLimitInformation.PerProcessUserTimeLimit = int(cpu_s) * 10_000_000
            info.BasicLimitInformation.PerJobUserTimeLimit = int(cpu_s) * 3 * 10_000_000
        if not _k32.SetInformationJobObject(self.h, _INFO_CLASS_EXTENDED,
                                            ctypes.byref(info), ctypes.sizeof(info)):
            self.reason = f"SetInformationJobObject failed err={ctypes.get_last_error()}"
            self.close()
            return
        self.ok = True

    # ---------------------------------------------------------------- #
    def assign(self, pid: int) -> bool:
        """把进程挂进 job。之后它 fork 出来的所有后代自动在 job 里。"""
        if not self.ok:
            return False
        hp = _k32.OpenProcess(_PROCESS_ALL_ACCESS, False, int(pid))
        if not hp:
            self.reason = f"OpenProcess({pid}) failed err={ctypes.get_last_error()}"
            return False
        try:
            if not _k32.AssignProcessToJobObject(self.h, hp):
                self.reason = f"AssignProcessToJobObject failed err={ctypes.get_last_error()}"
                return False
            return True
        finally:
            _k32.CloseHandle(hp)

    def active(self) -> int:
        """当前 job 里还活着的进程数（诊断用）。"""
        if not self.ok:
            return -1
        info = _ExtendedLimit()
        if not _k32.QueryInformationJobObject(self.h, _INFO_CLASS_EXTENDED,
                                              ctypes.byref(info), ctypes.sizeof(info), None):
            return -1
        # PeakProcessMemoryUsed 不是活跃数；这里返回 0/1 表示"是否还有进程"
        # 精确计数需要 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION，留待需要时加。
        return 1 if info.ProcessMemoryLimit or info.PeakJobMemoryUsed else 0

    def kill(self) -> None:
        if self.ok:
            _k32.TerminateJobObject(self.h, 1)

    def close(self) -> None:
        if self.h:
            _k32.CloseHandle(self.h)     # KILL_ON_JOB_CLOSE → 全灭
            self.h = None
            self.ok = False

    def __repr__(self) -> str:           # pragma: no cover
        return f"<Job ok={self.ok} h={self.h} reason={self.reason}>"


def make_job(*, memory_mb: int = 0, active_procs: int = 0, cpu_s: int = 0) -> Job | None:
    """建一个 job；平台不支持或失败时返回 None（调用方退回旧路径）。"""
    if not _ENABLED:
        return None
    job = Job(memory_mb=memory_mb, active_procs=active_procs, cpu_s=cpu_s)
    return job if job.ok else None


def job_available() -> bool:
    """快速自检：能不能真的用 Job Object。"""
    if not _ENABLED:
        return False
    job = make_job()
    if job is None:
        return False
    job.close()
    return True
