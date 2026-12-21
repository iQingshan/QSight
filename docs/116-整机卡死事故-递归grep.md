# 116 - 整机卡死事故复盘：递归 grep 孤儿

> 发生时间：2026-12-09 23:05–23:20（评测第 3 轮收尾阶段）
> 现象：**整台电脑卡到无法使用**（鼠标顿、切窗口无响应）
> 处置：已关闭评测、杀掉元凶、更新回收名单。**磁盘队列 233 → 0，内存恢复 20 GB 可用**

---

## 1. 真凶不是 find，是 grep

```
ProcessId  ParentProcessId  mem_MB  CommandLine
28904      24544(已死)       847    C:\Program Files\Git\usr\bin\grep.exe -rl CONFIG_SEED .
26636      9260 (已死)       847    C:\Program Files\Git\usr\bin\grep.exe -rl nk4ujwc .
```

| 指标 | 数值 | 正常值 |
|---|---|---|
| 单进程内存 | **847 MB** | < 50 MB |
| 累计 CPU | **3579 秒 / 个（≈1 小时）** | — |
| 父进程 | 已死（孤儿） | — |
| **磁盘队列** | **233** | < 4 |

两个 `grep -rl` 从 workspace 起递归扫整棵树（`.dex` 解包产物、`apk_extract`、
`jadx` 输出、加上 cwd 万一落在项目根就是整个 `node_modules`），
一边吃内存一边狂读小文件 → 磁盘队列 233，**所有程序都在等 IO**。

这是 bctf2026-03（APK 逆向，400 分）在找 `CONFIG_SEED` 和 `nk4ujwc` 两个字符串。
它选的工具没错 —— 错的是这个 grep 变成了没人管的后台进程。

## 2. 为什么前两轮排查没抓到它

| 层次 | 覆盖情况 |
|---|---|
| `docs/112` 孤儿 find 风暴 | 只看 `find.exe`，没检查 grep |
| `docs/114 A1` Job Object | **只对 14:22 重启之后新起的命令生效**；这两个 grep 是重启前的遗留孤儿 |
| `docs/114 A5` reaper（进程内） | 14:22 才写，且名单只有 `{find, bash, sh, strings}` —— **grep 不在里面** |
| `tools/orphan_reaper.py`（外部） | 名单同样只有 find/bash/sh/strings |
| 手动清理 | 23:0x 我播 `Stop-Process -Name bash,find,sh,ping` —— **没带 grep** |

也就是说：**同一种病（递归扫描 + 杀父留子 + 名单不全），换了进程名就复发了一次。**

## 3. 处置（已执行）

```powershell
# 1. 停评测（server 进程已终止，arena job 随之消失，无 python 进程残留）
# 2. 杀孤儿
Get-Process grep | Stop-Process -Force
# 3. 平台侧容器已全部 stopped（0 个 available）
```

效果：

| 指标 | 处置前 | 处置后 |
|---|---|---|
| grep 进程 | 2（847 MB × 2） | **0** |
| 磁盘队列 | **233** | **0** |
| 可用内存 | — | **20 073 MB / 32 579 MB** |
| msys 系进程（find/grep/bash/sh/…） | 多个 | **0** |
| python / qsight 进程 | 1（server） | **0** |

## 4. 加固（已改代码）

两个回收器的名单统一扩成「所有会递归扫描文件树的 msys 工具」：

```python
DEFAULT_NAMES = (
    # 递归扫描类（真正打满磁盘 IO 的那批）
    "find.exe", "grep.exe", "rg.exe", "sort.exe", "awk.exe", "sed.exe",
    "tar.exe", "unzip.exe", "xargs.exe", "diff.exe", "strings.exe",
    # shell 本体
    "bash.exe", "sh.exe",
)

#: 永远不碰（review #4 的事故：曾把 server 自己杀掉）
NEVER = {"python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe",
         "explorer.exe", "svchost.exe", "csrss.exe", "winlogon.exe", "services.exe",
         "lsass.exe", "cmd.exe", "powershell.exe", "pwsh.exe"}
```

同步改了 `tools/orphan_reaper.py`（外部脚本，名单必须一致，否则手动跑一次就重演事故）。

## 5. 教训（三条，都不是"再仔细一点"能解决的）

### 5.1 名单式回收永远追不上

从 `find` 到 `grep`，同一个模式换了三个马甲。**名单是被动的**：
agent 下一次用 `rg`、`ack`、`python -c "os.walk"`、`for f in $(ls); do ...`，
名单又漏了。真正可靠的是 **Job Object（内核归属）**：它不认进程名，
只认"这个句柄属于谁"，关句柄即全灭。

→ 所以 `docs/114 A1` 已经是正确的方向，但**它有生效边界**：
只保护 Job Object 上线之后 spawn 的进程。存量孤儿必须有一轮全量清扫。

### 5.2 重启不是"清零"

我 14:22 重启 server 时以为把上一轮的子进程都带走了。事实是：
**子进程不随父进程退出**。重启只是换了一个新的 server，旧孤儿继续跑，
而且新 server 的 reaper 不认识它们（当时还没接进 lifespan）。

→ 正确的重启流程应该是：**先全量清扫 `bash/find/grep/sh/...` 再启动**。
已写进 `docs/114` 的运维步骤，本轮没执行是我的失误。

### 5.3 卡死的度量是"磁盘队列"，不是 CPU

两个 grep 加起来只占 2 核（3579 秒 / 3.5 小时 ≈ 28% 单核），
CPU 图表上看不出异常；但磁盘队列 233 意味着平均每个 IO 要排队 233 个 —— 
**所有程序都在等磁盘**，所以表现为"鼠标都卡"。

→ 监控指标应该盯 `\PhysicalDisk(_Total)\Current Disk Queue Length`，阈值 4。
`docs/112` 已经写了这一条，但没有落地成自动化检查。

## 6. 待办（按优先级）

| # | 事项 | 说明 |
|---|---|---|
| 1 | **重启前先全量清清扫** | 启动脚本里加一步：杀 `bash/find/grep/sh/rg/sort/tar/unzip/strings` 的孤儿（父进程已死的） |
| 2 | **磁盘队列监控** | 每 10 秒采一次 `Current Disk Queue Length`，> 10 时写一条 activity 并触发 reaper |
| 3 | **Job Object 已就位** | 下一轮评测所有新命令都在 job 里，关句柄即全灭 —— 这是根治 |
| 4 | **agent 侧不做限制** | 不禁止 `grep -r`（那是正确的方法），只保证它不会失控占满机器 |

## 7. 本次评测的最终状态

- 评测已停止（server 进程终止，arena job 消失）
- 平台侧容器：**0 个开着**（全部 stopped，不占名额）
- 已有得分保留在平台侧（`bctf2026-07` / `05` / `40` 此前已 solved）
- 本机：**无 qsight 进程、无 msys 子进程、磁盘队列 0、可用内存 20 GB**
