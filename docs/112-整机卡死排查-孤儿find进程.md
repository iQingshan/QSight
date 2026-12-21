# 112 - 整机卡死排查：孤儿 find.exe 风暴

> 状态：**只排查，未改代码**（评测在跑，按指令"跑完再修"）。
> 唯一已落地的是进程外临时止血脚本 `tools/orphan_reaper.py`，随时可停。
> 排查时间：2026-12-09 18:40–19:25（评测第 3 轮进行中）

---

## 1. 现象

用户描述：**跑评测时整台电脑偶尔卡住**（鼠标顿、切窗口白屏、输入法延迟），
同时 Web 界面接口从 74 ms 尖峰到 2–4 s。

之前 `docs/110` 把接口尖峰归因于"事件循环阻塞"，`docs/111` 修了 `apk_inspect`
/ `fence` / `bs4` / `taskkill` 之后 p99 从 1.5–6 s 降到 **74 ms**。
但**整机卡顿没有消失** —— 说明接口慢与整机卡不是同一个原因。

## 2. 取证

### 2.1 第一枪：进程快照

```powershell
Get-CimInstance Win32_Process -Filter "Name='find.exe'" |
  Select-Object ProcessId,ParentProcessId,CreationDate,CommandLine
```

19:05 的快照（已累积 3.5 小时）：

| 指标 | 数值 |
|---|---|
| `find.exe` 进程数 | **167** |
| 累计 CPU 时间 | **3549 s**（≈ 59 分钟纯 CPU） |
| 最早启动 | 15:37:50 |
| 最新启动 | 19:12:55 |
| **父进程已死的孤儿** | **156 / 167（93%）** |
| 同期存活 `bash.exe` | 26 |

命令形如：

```
bash.exe -c "cd /root 2>/dev/null; ls -la; find / -name \"InterviewAI.apk\" 2>/dev/null | head"
```

`cd /root` 在 Windows 上不存在 → `cd` 失败但 `;` 继续执行 → `find /` 就是
**从盘符根开始扫全盘**（`C:\` → `Windows`、`Users`、`node_modules`、`data\archive`…）。
单个 `find /` 在这台机器上是 2–10 分钟量级、且是**随机小 IO**，
十几个并发就把磁盘队列打满 —— 这才是整机卡的直接原因（不是 CPU，是 IO）。

### 2.2 父子链

```
python.exe (29560, server)
  └─ bash.exe            C:\Program Files\Git\bin\bash.exe   -c "..."
       └─ bash.exe       C:\Program Files\Git\bin\..\usr\bin\bash.exe -c "..."
            └─ find.exe
```

两层 bash 是 Git for Windows 的结构：`Git\bin\bash.exe` 是个 wrapper，
它 **fork**（不是 exec）`usr\bin\bash.exe`，然后等子进程。

### 2.3 孤儿是怎么活下来的

`qsight/qsight/sandbox/base.py`：

```python
try:
    (stdout, truncated), (stderr, _) = await asyncio.wait_for(
        asyncio.gather(_drain(proc.stdout, ...), _drain(proc.stderr, ...)),
        timeout=timeout_s)
    await asyncio.wait_for(proc.wait(), timeout=5)
except asyncio.TimeoutError:
    killed = True
    await self._kill_tree(proc)
```

```python
async def _kill_tree(self, proc):
    if proc.returncode is not None:      # ← 缺陷 ②
        return
    if sys.platform == "win32":
        with contextlib.suppress(Exception):   # ← 缺陷 ③
            await asyncio.to_thread(functools.partial(
                subprocess.run, ["taskkill", "/F", "/T", "/PID", str(proc.pid)], ...))
    ...
    with contextlib.suppress(Exception):
        proc.kill()
```

四个缺陷叠在一起：

**① 只按"我们 spawn 的那个 PID"杀。**
`taskkill /T` 是按父进程链遍历的。我们拿到的是 **wrapper bash.exe** 的 pid。
当 wrapper 因为任何原因先退出（`bash -c` 的优化路径、命令被管道 `head` 提前
关闭 stdout 触发 SIGPIPE 等），父链就断了 —— `taskkill /T` 找到的是一个
不存在的根，`/T` 什么也遍历不到，返回 `ERROR: The process not found`。

**② `if proc.returncode is not None: return` 直接放弃。**
这条本意是"进程已经退了就不用杀"。但进程退出的含义是**我们跟踪的那个 PID**
退了，恰恰是"孙进程变孤儿"的时刻。于是最有必要清理的场景反而被跳过。

**③ 失败被 `contextlib.suppress(Exception)` 吞掉。**
`taskkill` 的 `CalledProcessError` / timeout / access denied 全部静默。
我们从来没有一条关于"杀树失败"的日志 —— 这就是为什么这个 bug 活了 3.5 小时
没人发现：**它不出错，它只是不出声**。

**④ Windows 上没有内核级归属。**
POSIX 分支用 `start_new_session=True` + `os.killpg(...)`，进程组天然覆盖所有
后代；`preexec_fn=_limit_resources()` 还挂了 `RLIMIT_AS` / `RLIMIT_NPROC`。
**Windows 分支这两个都没有**：没有进程组、没有 Job Object、没有内存/进程数限制
（`sandbox.py` 的 `memory_mb` / `pids` 参数在 Windows 上是死参数）。
于是"进程树"只存在于我们的想象里，内核不知道这些进程是一伙的。

结果是必然的：

```
agent 写 find /  →  timeout 120s  →  杀 wrapper  →  孙 find 存活
                                                   ↓
                          下一轮 agent 又写一个 find /（它不知道上一个还在跑）
                                                   ↓
                                        进程数单调递增，永不回收
```

`docs/98` 里"6 小时 8 题"的低吞吐也部分来自这里：
4 个 worker 里常年有 1–2 个卡在 `find /` 上等 120 s 超时。

## 3. 临时止血（已执行，进程外，不动代码）

`tools/orphan_reaper.py`：每 30 s 扫一次进程快照，只杀**父进程已消失**
且**存活 > 120 s** 的 `find/bash/sh/java/strings`。

```powershell
python tools/orphan_reaper.py --interval 30 --hours 6
```

实测效果（同一台机、同一轮评测）：

| 时刻 | find.exe |
|---|---|
| 19:05（未清理） | 167 |
| 19:17（手工 kill 151 个） | 25 |
| 19:19:06（reaper 首轮，清 38） | 12 |
| 19:19:40（清 7） | **2** |

判据严格（父死 + 老于 120 s），在跑的任务的 bash 父进程是 server，
不会被误杀；实测 4 个在跑任务的容器地址、`facts` 计数、SSE 均无变化。

**这只是止疼片。** 它不能阻止 `find /` 继续产生，只是让残留不过夜。

## 4. 真正的修复（跑完评测后实施，按收益排序）

### P0：Windows Job Object（根治，且不限制 agent 意图）

核心思路：不再依赖"杀哪棵树"，而是**让内核记住归属** ——
一个 task 的所有沙箱进程放进一个 Job，`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
一开，job handle 一关（含进程崩溃、被 taskkill、断电重启后的句柄回收）
内核自动收尸，孤儿在原理上不可能存在。

```python
# qsight/sandbox/winjob.py
import ctypes, ctypes.wintypes as wt

JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wt.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wt.DWORD),
                ("SchedulingClass", wt.DWORD)]

class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in
                ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                 "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class Job:
    def __init__(self, memory_mb: int = 4096, active_procs: int = 64):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32 = k32
        self.h = k32.CreateJobObjectW(None, None)
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | 0x100   # JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | 0x8     # JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        )
        info.ProcessMemoryLimit = memory_mb * 1024 * 1024
        info.BasicLimitInformation.ActiveProcessLimit = active_procs
        k32.SetInformationJobObject(self.h, JobObjectExtendedLimitInformation,
                                    ctypes.byref(info), ctypes.sizeof(info))

    def assign(self, pid: int) -> bool:
        hproc = self._k32.OpenProcess(0x1F0FFF, False, pid)
        if not hproc:
            return False
        try:
            return bool(self._k32.AssignProcessToJobObject(self.h, hproc))
        finally:
            self._k32.CloseHandle(hproc)

    def kill(self) -> None:
        self._k32.TerminateJobObject(self.h, 1)

    def close(self) -> None:
        if self.h:
            self._k32.CloseHandle(self.h)   # KILL_ON_JOB_CLOSE → 全灭
            self.h = None
```

`LocalSandbox.run()` 里接：

```python
job = Job(memory_mb=memory_mb, active_procs=pids) if sys.platform == "win32" else None
proc = await asyncio.create_subprocess_exec(..., **kwargs)
if job:
    job.assign(proc.pid)          # 立刻挂进 job；之后 fork 出来的都在 job 里
...
finally:
    if job:
        job.kill(); job.close()   # 无论成功/超时/异常/取消，一个都跑不掉
```

收益不止"不漏孤儿"：
* `ProcessMemoryLimit` / `ActiveProcessLimit` 把 `memory_mb` / `pids` 两个
  **Windows 上的死参数**变成真的限制 —— 一个 agent 再也不能 fork 出 200 个 find；
* job 是**按 task 派生**的，天然对应 `ToolContext.derive()` 的隔离边界；
* 不用改 agent 侧任何提示词，不限制它写 `find /`（符合"不限制意图"）。

### P0：`_kill_tree` 的三个坑一起补

即使用 Job Object，`_kill_tree` 也该改成"尽力而为 + 一定出声"：

```python
async def _kill_tree(self, proc, *, job=None, reason=""):
    if job:
        job.kill()                                  # 内核级，先做
    if proc.returncode is None:                     # ② 只在进程还活着时补刀
        with contextlib.suppress(Exception):
            await asyncio.to_thread(functools.partial(
                subprocess.run, ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                creationflags=0x08000000, capture_output=True, timeout=10))
    with contextlib.suppress(Exception):
        proc.kill()
    # ③ 杀完立刻核验，说清楚还剩谁 —— 不再静默
    survivors = await _descendants_of(proc.pid)
    if survivors:
        log.warning("kill_tree 残留 %d 个 pid=%s reason=%s",
                    len(survivors), survivors[:8], reason)
```

注意 ② 的语义要**收窄**而不是简单删掉：当 `returncode is not None` 时
仍然要跑一次"按 job 杀 + 按 pid 名杀"，因为此时恰恰是孤儿刚诞生的时刻。
若没有 Job Object（回退路径），按 **commandline 指纹**收尸：
`Get-CimInstance Win32_Process | ? { $_.CommandLine -like "*$stamp*" }`，
其中 `$stamp` 是 spawn 时注入到命令里的唯一串（如 `QS_RUN=<uuid>` 环境变量 +
命令前缀 `: QS_RUN=uuid;`），这样与"树"无关，认的是"我们的活儿"。

### P1：全局面包屑 —— 沙箱 cwd 与 `/` 的语义差

`cd /root` 在 local 后端是"不存在的目录"，`find /` 是"整个 C 盘"。
agent 写的是 Linux 心智模型，沙箱是 Windows 路径，两者从未对齐。
P0 做完后再加一层**语义修正**（不是限制）：local 后端把 `find /` 里的根
映射到**该 task 的 workspace + 已挂载工具目录**，具体做法是在 bash 里注入
一个 `find` 包装（`PATH` 最前面放一个 shim，`/` 参数替换为 `$QS_ROOT`），
并按 `docs/19` 的沙箱约定把"全盘搜索"降级为"workspace 搜索 + 明确提示"。
注意这是**路径语义**修正，不是拒绝执行 —— agent 的搜索意图被完整保留。

优先级低于 Job Object：Job 解决"跑完不收"，shim 解决"不该跑那么远"。

### P2：进程级熔断（防同类事故）

在 `sandbox/base.py` 加一个模块级计数器：同一进程 60 s 内 spawn 的
**重型子进程**（命令里出现 `find /`、`jadx`、`unzip`、`strings` 且目标 > N MB）
超过阈值就排队（`asyncio.Semaphore`），不是拒绝。配合 Job 的
`ActiveProcessLimit`，双保险。

## 5. 验证标准（修完怎么算成功）

1. 连续跑 6 h 评测，`find.exe` 峰值 **< 8**，且**孤儿数恒为 0**
   （`Get-CimInstance | ? { $_.ParentProcessId -notin $live }` 应为空集）。
2. 磁盘队列长度（`Get-Counter '\PhysicalDisk(_Total)\Current Disk Queue Length'`）
   p95 < 4；对比现在峰值 30+。
3. 接口 p99 保持 < 100 ms 且**整机不再需要重启**。
4. 单题吞吐不下降：`docs/98` 的"步/分钟"指标不低于当前值
   （Job 的内存上限要足够大，避免把 jadx 误杀，建议 4 GB / 64 进程）。
5. 新增回归测试 `tests/test_sandbox_job.py`：spawn 一个 `bash -c "sh -c 'sleep 300 &'"`，
   超时后断言**所有**后代 pid 已消失（含孙进程），且 `_kill_tree` 返回的残留列表为空。

## 6. 与之前结论的关系

| 文档 | 结论 | 现在看 |
|---|---|---|
| `docs/110` | 接口慢 = 异步函数里跑同步调用 | ✅ 成立，已修（p99 74 ms） |
| `docs/111` | `apk_inspect`/`fence`/`bs4`/`taskkill` 是尖峰源 | ✅ 成立但**不完整** |
| `docs/108` | 页面卡死主要是前端渲染 | ✅ 前端侧成立 |
| 本文 | **整机卡 = 孤儿 `find.exe` 打满磁盘 IO** | 新增，独立于上面三条 |

一句话：接口慢和整机卡是**两个不同故障**，104–111 修的是前者，
后者今天才定位到根（`_kill_tree` + Windows 无 Job Object）。
