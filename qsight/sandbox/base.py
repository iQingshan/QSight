"""沙箱抽象与两种后端（local / docker）。"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from qsight.config import Settings
from qsight.security.guard import SAFE_ENV_KEYS, sanitize_env

log = logging.getLogger("qsight.sandbox")

#: "没有 Job Object 可用"只警告一次，别把日志刷爆
_NO_JOB_WARNED = False


@dataclass(slots=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    backend: str
    killed: bool = False
    truncated: bool = False
    #: 这条命令实际跑在哪个目录。必须回给模型 —— 实测它不知道 cwd 时会连续
    #: `cd /c/Users/...` 到处找自己以为存在的产物，白烧好几步。
    cwd: str = ""
    #: 这次实际生效的超时（分级后的值）。0 表示没设。
    #: `exit_code == 124` 时就是被 `timeout` 命令掐掉的（GNU 约定）。
    timeout_s: int = 0

    def header(self) -> str:
        """一行元信息：状态 + 目录。放在输出最前面，模型一眼知道自己在哪。"""
        tag = f"[{self.backend} exit={self.exit_code} {self.duration_ms}ms"
        if self.killed:
            tag += " KILLED"
        if self.cwd:
            tag += f" cwd={self.cwd}"
        return tag + "]"

    def render(self, limit: int) -> str:
        text = self.stdout
        if self.stderr:
            text += "\n[stderr]\n" + self.stderr
        if len(text) > limit:
            self.truncated = True
            text = text[: limit // 2] + "\n…[truncated]…\n" + text[-limit // 2:]
        return text


class Sandbox(Protocol):
    name: str

    async def run(self, command: str, *, cwd: Path, env: dict[str, str] | None = None,
                  timeout_s: int = 60, memory_mb: int = 2048, pids: int = 256,
                  network: str = "egress") -> SandboxResult: ...

    async def close(self) -> None: ...


async def _drain(stream: asyncio.StreamReader, cap: int) -> tuple[str, bool]:
    """边读边截断，避免大输出打满内存。"""
    chunks: list[bytes] = []
    size = 0
    truncated = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        if size < cap:
            keep = chunk[: cap - size]
            chunks.append(keep)
            size += len(keep)
            if len(keep) < len(chunk):
                truncated = True
        else:
            truncated = True
    return b"".join(chunks).decode("utf-8", errors="replace"), truncated


async def _drain_into(stream: asyncio.StreamReader, cap: int,
                      bag: list[Any]) -> None:
    """和 `_drain` 一样，但**边读边写进可变容器** —— 被取消也不丢已读部分。

    为什么需要：后台子进程（`python -m http.server &`、`nc -l &`）会继承父进程的
    stdout/stderr 管道 fd。于是我们 spawn 的那个 bash 早就退出了，`_drain` 却永远
    等不到 EOF —— 整条命令一路卡到 `timeout_s`，然后 `killed=True` 且**输出全丢**。
    实测 `sh -c 'ping &'; echo done` 在 20 秒超时后拿到空 stdout。
    """
    chunks: list[bytes] = []
    size = 0
    truncated = False
    try:
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            if size < cap:
                keep = chunk[: cap - size]
                chunks.append(keep)
                size += len(keep)
                if len(keep) < len(chunk):
                    truncated = True
            else:
                truncated = True
    finally:
        # 只在这里 decode 一次：每读一块就 join+decode 全部 chunks 是 O(n²)，
        # 而且中途状态没人看（包括被 cancel 的情况，finally 一定会写最终值）。
        bag[0] = b"".join(chunks).decode("utf-8", errors="replace")
        bag[1] = truncated


def _limit_resources(memory_mb: int, pids: int):
    """POSIX：地址空间/进程数/CPU 上限（尽力而为，不是硬边界）。"""
    def _apply() -> None:
        try:
            import resource  # noqa: PLC0415

            if memory_mb > 0:
                n = memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (n, n))
            if pids > 0:
                resource.setrlimit(resource.RLIMIT_NPROC, (pids, pids))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except Exception:
            pass
    return _apply


def _find_timeout() -> str | None:
    """找 GNU `timeout`（coreutils）。

    为什么用它而不是只靠 Python 侧超时：`timeout` 到点向**整个进程组**发信号，
    不依赖"父链完整"，也不需要我们自己判断杀得对不对 —— 实测它能杀掉
    msys 孙进程（bash→sleep）、Windows 原生进程（python）、以及 `cmd &` 的后台进程。
    见 docs/117 的实测表。
    """
    if sys.platform == "win32":
        cands = (r"C:\Program Files\Git\usr\bin\timeout.exe",
                 r"C:\msys64\usr\bin\timeout.exe",
                 r"C:\cygwin64\bin\timeout.exe")
    else:
        cands = ("/usr/bin/timeout", "/bin/timeout")
    for p in cands:
        with contextlib.suppress(Exception):
            if Path(p).is_file():
                return p
    return None


def _find_bash() -> str:
    """找 Git for Windows / msys2 自带的 bash（找不到就退回 cmd.exe）。"""
    for p in (r"C:\Program Files\Git\bin\bash.exe",
              r"C:\Program Files\Git\usr\bin\bash.exe",
              r"C:\msys64\usr\bin\bash.exe",
              r"C:\cygwin64\bin\bash.exe"):
        if Path(p).is_file():
            return p
    return ""


class LocalSandbox:
    """开发机后端：**不是安全边界**，只做资源、超时、输出与环境约束。"""

    name = "local"

    def __init__(self, *, output_kb: int = 64) -> None:
        self.output_kb = output_kb

    async def run(self, command: str, *, cwd: Path, env: dict[str, str] | None = None,
                  timeout_s: int = 60, memory_mb: int = 2048, pids: int = 256,
                  network: str = "egress") -> SandboxResult:
        started = time.monotonic()
        base_env = sanitize_env(dict(os.environ))
        # 调用方传入的变量同样过白名单：防止把模型密钥“显式”带进沙箱
        base_env.update({k: v for k, v in (env or {}).items() if k in SAFE_ENV_KEYS})
        # 把随仓库分发的工具目录 + 系统里现成的 Unix 工具链挂到 PATH 前面。
        #
        # 两件事都是踩过坑的：
        # 1) `tools/bin` 里放着 jadx（含自带 JRE）。不挂 PATH 的话，模型明明写对了
        #    "用 jadx 反编译这个 apk"，执行时却 command not found，只能退化去手搓 zip；
        # 2) 模型天然写 Linux 管道（`strings x | grep flag | head`），而 local 沙箱是
        #    **Windows** —— head/grep/sort/awk/sed/uniq 全都没有，命令直接 255。
        #    实测因此让"下载 heapdump 再 strings 搜 flag"这条最直接的路径整轮失败。
        #    Git for Windows / msys2 自带这些 GNU 工具，挂上即可，不必让模型改写法。
        _bins: list[str] = []
        _repo_bin = Path(__file__).resolve().parents[2] / "tools" / "bin"
        if _repo_bin.is_dir():
            _bins.append(str(_repo_bin))
        if sys.platform == "win32":
            for _cand in (r"C:\Program Files\Git\usr\bin", r"C:\Program Files\Git\bin",
                          r"C:\msys64\usr\bin", r"C:\cygwin64\bin"):
                if Path(_cand).is_dir():
                    _bins.append(_cand)
        else:
            _bins += ["/usr/local/bin", "/usr/bin", "/bin"]
        if _bins:
            _p = base_env.get("PATH") or ""
            base_env["PATH"] = os.pathsep.join(_bins + ([_p] if _p else []))
        # 临时目录 / 家目录重定向（docs/121）：默认 `HOME` 指向**宿主用户目录**、
        # `TEMP` 指向宿主 Temp —— 多个任务的中间产物会互相覆盖。
        #
        # ❗两个坑（实测，见 PITFALLS）：
        # 1) **绝不能设 `TMPDIR`** —— msys 的 bash 会把它当成 `/tmp` 的替代，
        #    而 Windows 路径（`C:\...`）在 msys 里解析不了，结果 `/tmp` **整个消失**：
        #    `bash.exe: warning: could not find /tmp`，所有写 /tmp 的命令全部失败。
        # 2) `HOME` 必须是**解析后的绝对路径** —— 传相对路径会与子进程 cwd 叠加，
        #    变成 `.../workspaces/t_x/data/workspaces/t_x`。
        with contextlib.suppress(Exception):
            _root = Path(cwd).resolve()
            _tmpdir = _root / ".tmp"
            _tmpdir.mkdir(parents=True, exist_ok=True)
            base_env.update({"HOME": str(_root), "USERPROFILE": str(_root),
                             "TEMP": str(_tmpdir), "TMP": str(_tmpdir)})
            # 兼容垫片（docs/126）：Windows 上 `python3` 是 Store 占位符、`zip` 没装，
            # 模型每次踩都要重试一遍（实测 4 次 `zip: command not found`、大量 `python3` 空跑）。
            # 用 `BASH_ENV` 注入 shell 函数补上，对每个非交互 bash 都生效（含 `bash x.sh`）。
            from qsight.core import envprobe as _ep

            base_env["BASH_ENV"] = _ep.ensure_bashenv(_root)
        cwd.mkdir(parents=True, exist_ok=True)
        kwargs: dict = {}
        if sys.platform != "win32":
            kwargs["start_new_session"] = True
            kwargs["preexec_fn"] = _limit_resources(memory_mb, pids)
        # Windows 上用 Git 自带的 bash 执行，而不是 cmd.exe。
        # 模型天然写 bash（`cmd | grep ... | head`、`&&`、`$VAR`、herestring），
        # cmd.exe 对这些只报"<< was unexpected at this time"或直接 255 ——
        # 实测"下载 heapdump 再 strings|grep|head 搜 flag"这条最短路径整轮跑不通。
        # 换成 bash -c 之后同一句命令原样可用，不必要求模型迁就 Windows。
        _shell = _find_bash() if sys.platform == "win32" else None
        # ---- 闸 1：`timeout` 命令包裹（docs/117）----
        # 到点向整个进程组发信号，不依赖我们的 _kill_tree，也不依赖 Job Object。
        # 分级超时：递归扫描 45s / 解包 180s / 下载 300s / 长驻服务 60s / 默认 120s，
        # 但**只允许比调用方给的上限更小**（测试里传 timeout_s=3 就还是 3）。
        from qsight.core.timeouts import timeout_for as _timeout_for

        _sec = min(int(timeout_s), _timeout_for(command, default=int(timeout_s))) \
            if timeout_s and timeout_s > 0 else 0
        _tbin = _find_timeout()
        if _shell:
            _argv = [_shell, "-c", command]
        else:
            _argv = None
        if _tbin and _sec > 0 and _argv:
            _argv = [_tbin, "-k", "5", str(_sec), *_argv]
        # Windows：把 agent 的子进程降到 BELOW_NORMAL 优先级。
        # 实测 4 个 bash 同时跑 find/jadx（各 75s）时，Python 主进程抢不到 CPU，
        # web 接口就出现 2–4 秒的尖峰 —— 这不是事件循环阻塞，是机器级争用。
        if sys.platform == "win32":
            # docs/264：后台服务不能弹 cmd 窗；BELOW_NORMAL + CREATE_NO_WINDOW
            from qsight.core.winflags import NO_WINDOW_BELOW_NORMAL

            kwargs["creationflags"] = NO_WINDOW_BELOW_NORMAL
        if _argv:
            proc = await asyncio.create_subprocess_exec(
                *_argv, cwd=str(cwd), env=base_env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                limit=1 << 20, **kwargs,
            )
        else:
            proc = await asyncio.create_subprocess_shell(
                command, cwd=str(cwd), env=base_env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                limit=1 << 20, **kwargs,
            )
        killed = False
        stdout, stderr, truncated = "", "", False
        # Windows：给这次命令一个 Job Object（内核级归属，见 docs/114 A1）。
        # 有了它，超时/异常/取消都不需要"判断杀得对不对" —— 关句柄即全灭，
        # 孙进程（wrapper bash → bash → find）在原理上不可能变孤儿。
        _job = None
        if sys.platform == "win32":
            from qsight.sandbox import winjob as _wj

            _job = _wj.make_job(memory_mb=memory_mb, active_procs=pids,
                                cpu_s=int(_sec) * 2 if _sec else 0)
            if _job is not None and not _job.assign(proc.pid):
                _job.close()
                _job = None
        try:
            # **以进程退出为主信号，管道读取为辅助**（docs/114 review #3）：
            # 后台子进程会继承管道 fd，读不到 EOF —— 不能让它决定这次调用何时结束。
            out_bag: list[Any] = ["", False]
            err_bag: list[Any] = ["", False]
            drains = [asyncio.create_task(_drain_into(proc.stdout, self.output_kb * 1024, out_bag)),
                      asyncio.create_task(_drain_into(proc.stderr, 16 * 1024, err_bag))]
            try:
                # **不能用 `await proc.wait()`**：Windows（Proactor）下它要等两个管道
                # 都 EOF，而后台子进程（`cmd &`）会一直持有管道 → wait() 永不返回，
                # 整条命令卡到 timeout 且输出丢失。实测 `sh -c 'ping &'; echo done`
                # 有管道时 6 秒未退出、无管道时 0.05 秒退出（docs/114 review #3）。
                # `proc.returncode` 走 WaitForSingleObject，不依赖管道，轮询即可。
                # Python 侧的兜底期限**比 timeout 命令晚 7 秒**（-k 5 的 grace + 余量），
                # 让优雅路径（timeout 发信号）先走完，我们再补刀。
                # `timeout_s <= 0` 表示调用方不限时 —— 用 24 小时兜底，
                # 不能让 `+ 0` 变成"立即超时"（那会让命令永远跑不了）。
                _limit = (int(_sec) + 7) if _sec else (
                    int(timeout_s) if timeout_s and timeout_s > 0 else 86_400)
                _deadline = time.monotonic() + _limit
                while proc.returncode is None and time.monotonic() < _deadline:
                    await asyncio.sleep(0.05)
                if proc.returncode is None:
                    killed = True
                    await self._kill_tree(proc, job=_job)
                # 两条路径都等一会儿：进程已经死了（自然退出或被杀），管道会 EOF，
                # drain 自然结束并正常关闭 pipe transport。直接 cancel 会让
                # ProactorSubprocessTransport.__del__ 抛 "I/O operation on closed pipe"
                # （pytest 会当成 unraisable exception，让 CI 误报失败）。
                await asyncio.wait(drains, timeout=2.0)
            finally:
                for _t in drains:
                    _t.cancel()
                await asyncio.gather(*drains, return_exceptions=True)
            stdout, truncated = out_bag[0], bool(out_bag[1])
            stderr = err_bag[0]
        except Exception as e:  # pragma: no cover - 平台差异
            stderr = f"{type(e).__name__}: {e}"
        finally:
            # 每条 bash 都是独立的：后台进程随命令结束而终止（与 docker 后端语义一致）。
            # 需要长期运行的服务，请在**同一条命令**里起并打 —— 环境块里写明了这一点。
            if _job is not None:
                with contextlib.suppress(Exception):
                    _job.kill()
                with contextlib.suppress(Exception):
                    _job.close()
            with contextlib.suppress(Exception):
                # **不能无条件 `await proc.wait()`**：Windows 上它要等两个管道都 EOF，
                # 而 job 建失败时（或非 Windows 路径）后台子进程仍持有管道 → 永久挂起。
                # 给 5 秒，等不到就走人（进程已经被 job/taskkill 处理过）。
                await asyncio.wait_for(proc.wait(), timeout=5)
        _rc = proc.returncode if proc.returncode is not None else -9
        return SandboxResult(
            exit_code=_rc,
            stdout=stdout, stderr=stderr, duration_ms=int((time.monotonic() - started) * 1000),
            backend=self.name,
            # `killed` 的语义是"命令被超时终止"，不管是谁执行的终止：
            # 现在主路径是 `timeout` 命令（exit=124），Python 侧只是兜底。
            killed=killed or _rc == 124,
            truncated=truncated, cwd=str(cwd),
            timeout_s=int(_sec),
        )

    async def _kill_tree(self, proc: asyncio.subprocess.Process, *,
                         job: Any = None) -> None:
        """杀掉这次命令派生的一切。

        docs/114 修掉的两个坑：
        1) 原来开头 `if proc.returncode is not None: return` —— 进程退出恰恰是
           "孙进程刚变孤儿"的时刻，最有必要清理的场景被跳过。现在只收窄为
           "还活着才补 taskkill 一刀"，job 的终止不受影响；
        2) 原来 `contextlib.suppress(Exception)` 把失败全吞了，3.5 小时零日志。
           现在没有 job 时会记一次警告（有 job 则由内核保证，不必刷屏）。
        """
        if job is not None:                       # 内核级：一次就够，且不怕父链断裂
            with contextlib.suppress(Exception):
                job.kill()
        if proc.returncode is None:
            if sys.platform == "win32":
                # taskkill 是**同步**调用，杀一棵带 java/python 子进程的树可能要几秒
                # （timeout=10）。直接 subprocess.run 会把事件循环停住 —— 必须丢到线程里。
                import functools

                with contextlib.suppress(Exception):
                    await asyncio.to_thread(functools.partial(
                        subprocess.run, ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        creationflags=0x08000000, capture_output=True, timeout=10))
            else:
                with contextlib.suppress(Exception):
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.kill()
        if job is None and sys.platform == "win32":
            # 没有 Job Object 就只剩"杀得对不对"这一条路 —— 至少让这件事可见
            global _NO_JOB_WARNED
            if not _NO_JOB_WARNED:
                _NO_JOB_WARNED = True
                log.warning("kill_tree 无 Job Object 可用：超时的孙进程可能残留（docs/114 A1）")

    async def close(self) -> None:
        return None


class DockerSandbox:
    """容器后端（推荐）：真正的隔离边界。

    固定安全参数：``--rm --read-only --cap-drop ALL --security-opt no-new-privileges
    --pids-limit --memory --cpus``；工作区是唯一可写挂载，``/tmp`` 为 tmpfs。
    网络默认 ``bridge``（配合 egress 代理）；``network="none"`` 完全断网。
    """

    name = "docker"

    def __init__(self, *, image: str, output_kb: int = 64, cpus: float = 2.0,
                 network: str = "bridge", egress_host: str = "host.docker.internal") -> None:
        self.image = image
        self.output_kb = output_kb
        self.cpus = cpus
        self.network = network
        self.egress_host = egress_host

    def build_args(self, command: str, cwd: Path, env: dict[str, str], memory_mb: int,
                   pids: int, network: str, name: str) -> list[str]:
        net = "none" if network == "none" else self.network
        env = {k: v for k, v in env.items() if k in SAFE_ENV_KEYS}
        args = [
            "docker", "run", "--rm", "-i", "--name", name,
            "--network", net,
            "--memory", f"{memory_mb}m", "--memory-swap", f"{memory_mb}m",
            "--cpus", str(self.cpus), "--pids-limit", str(pids),
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "-v", f"{cwd}:/work:rw", "-w", "/work", "--user", "1000:1000",
        ]
        if net != "none":
            args += ["--add-host", f"{self.egress_host}:host-gateway"]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        args += [self.image, "sh", "-lc", command]
        return args

    async def run(self, command: str, *, cwd: Path, env: dict[str, str] | None = None,
                  timeout_s: int = 60, memory_mb: int = 2048, pids: int = 256,
                  network: str = "egress") -> SandboxResult:
        started = time.monotonic()
        cwd.mkdir(parents=True, exist_ok=True)
        name = f"qsight-{uuid.uuid4().hex[:8]}"
        args = self.build_args(command, cwd, env or {}, memory_mb, pids, network, name)
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        killed = False
        stdout, stderr, truncated = "", "", False
        try:
            (stdout, truncated), (stderr, _) = await asyncio.wait_for(
                asyncio.gather(_drain(proc.stdout, self.output_kb * 1024),
                               _drain(proc.stderr, 16 * 1024)),
                timeout=timeout_s,
            )
            await asyncio.wait_for(proc.wait(), timeout=10)
        except asyncio.TimeoutError:
            killed = True
            with contextlib.suppress(Exception):
                subprocess.run(["docker", "kill", name], capture_output=True, timeout=10,
                       creationflags=(0x08000000 if sys.platform == "win32" else 0))
            with contextlib.suppress(Exception):
                proc.kill()
        finally:
            with contextlib.suppress(Exception):
                await proc.wait()
        return SandboxResult(
            exit_code=proc.returncode if proc.returncode is not None else -9,
            stdout=stdout, stderr=stderr, duration_ms=int((time.monotonic() - started) * 1000),
            backend=self.name, killed=killed, truncated=truncated, cwd=str(cwd),
        )

    async def close(self) -> None:
        return None


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=8,
                       creationflags=(0x08000000 if sys.platform == "win32" else 0)).returncode == 0
    except Exception:
        return False


def build_sandbox(settings: Settings) -> Sandbox:
    backend = (settings.sandbox_backend or "auto").lower()
    if backend == "auto":
        backend = "docker" if docker_available() else "local"
        if backend == "local":
            log.warning("docker 不可用，回落到 local 沙箱（仅适用于开发环境）")
    if backend == "docker":
        return DockerSandbox(image=settings.sandbox_image, output_kb=settings.tool_output_kb,
                             cpus=settings.sandbox_cpus, network=settings.sandbox_network)
    return LocalSandbox(output_kb=settings.tool_output_kb)
