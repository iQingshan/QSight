"""后台长驻任务（PITFALLS A4 / docs/118 P1-2）。

为什么需要它
------------
沙箱语义是"每条命令独立"，`cmd &` 起的进程随命令终止。但有一整类场景需要
"起一个服务、让外部访问、再看日志"：

* 回连监听（等目标连过来，看有没有人访问）
* 本地 HTTP 服务（作为回调落地页 / 诱饵 / 自测目标）
* 长跑扫描（全端口、大字典 —— 一次命令跑不完，但也不需要一直占着一步）

这是**通用能力**，不是某个题型专用。成熟做法把它做成一等公民：
`run_in_background` → 返回任务句柄 + 输出文件 → `output/stop` 配套 + 完成通知。

与"靠孤儿意外存活"的区别
------------------------
旧实现里后台进程靠"逃逸成孤儿"活着 —— 一旦补上进程回收就断了，而且不可观测。
这里每个服务都有：**独立 Job Object（内核级归属）+ 输出文件 + 状态 + 退出码**。
任务结束时统一回收，不会泄漏。

为什么不用 `timeout` 命令包裹
--------------------------
后台服务本来就要长驻。它的上限由 `timeout_s`（0 = 不限）和任务生命周期共同决定。
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from qsight.core.winflags import NO_WINDOW_BELOW_NORMAL

log = logging.getLogger("qsight.services")


@dataclass
class Service:
    sid: str
    command: str
    log_path: Path
    started_at: float
    timeout_s: int = 0
    state: str = "running"          # running | exited | stopped | failed
    exit_code: int | None = None
    proc: Any = None
    job: Any = None
    watcher: asyncio.Task | None = None
    bytes_out: int = 0
    notes: list[str] = field(default_factory=list)

    def brief(self) -> dict[str, Any]:
        return {"id": self.sid, "state": self.state, "pid": getattr(
                    self.proc, "pid", None), "exit": self.exit_code,
                "age_s": int(time.time() - self.started_at),
                "timeout_s": self.timeout_s, "log": str(self.log_path),
                "cmd": self.command[:80], "bytes": self.bytes_out}


#: 从命令里猜它要占的端口（`-m http.server 8080`、`-p 8080`、`--port 8080`、`:8080`）
_PORT_PATTERNS = (
    r"(?:http\.server|httpserver|serve)\s+(?:--port[= ])?(\d{2,5})",
    r"-p\s*(\d{2,5})",
    r"--port[= ](\d{2,5})",
    r"listen\s*\(?[^)]*?(\d{2,5})",
    # nc/ncat/socat：端口通常写在最后（`nc -lvnp 4444`，`-p` 和数字被 `-lvnp` 拆开了）
    r"\b(?:nc|ncat|socat)\b[^\n|;&]*?\b(\d{4,5})\b",
    r":(\d{4,5})\b",
)


def guess_port(command: str) -> int:
    """从命令里猜端口（猜不到返回 0）。只用于"别重复占同一个端口"的冲突提示。"""
    import re as _re

    cmd = str(command or "")
    for pat in _PORT_PATTERNS:
        m = _re.search(pat, cmd, _re.I)
        if m:
            with contextlib.suppress(Exception):
                p = int(m.group(1))
                if 0 < p < 65536:
                    return p
    return 0


class ServiceManager:
    """一个任务内共享的服务表（挂在 `ctx.task_memo["services"]` 上，跨意图可见）。"""

    def __init__(self, *, workdir: Path, store: Any, task_id: str,
                 shell: str | None = None, env: dict[str, str] | None = None,
                 memory_mb: int = 1024, pids: int = 64, settings: Any = None) -> None:
        self.workdir = Path(workdir)
        self.store = store
        self.settings = settings
        self.task_id = task_id
        self.shell = shell
        self.env = env or {}
        self.memory_mb = memory_mb
        self.pids = pids
        self.svc: dict[str, Service] = {}
        self._dir = self.workdir / "services"
        with contextlib.suppress(Exception):
            self._dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    async def spawn(self, command: str, *, timeout_s: int = 0, name: str = "") -> str:
        """起一个后台服务。返回给模型看的回执（含 id 与日志路径）。"""
        cmd = str(command or "").strip()
        if not cmd:
            return "ERROR: command 不能为空"
        live = [s for s in self.svc.values() if s.state == "running"]
        if len(live) >= 6:
            return ("ERROR: 同时最多 6 个后台服务（当前 "
                    + ", ".join(f"{s.sid}" for s in live) + "）。先 stop 掉不用的。")
        # 端口冲突检测（docs/118 实战验证发现）：多个并发意图很容易各自去"起同一个服务"，
        # 结果只有一个绑得上端口，其余 exit=1 且日志空白，模型看着像"服务起不来"。
        # 这里直接告诉它**已经有服务在用这个端口**，并给出已有服务的 id —— 让它复用而不是重起。
        _port = guess_port(cmd)
        if _port:
            for s in live:
                if guess_port(s.command) == _port:
                    return (f"已经有服务在用端口 {_port}：`{s.sid}`（{s.command[:70]}）\n"
                            f"直接 service(action='output', id='{s.sid}') 看它的日志；"
                            f"确认要换掉就先 service(action='stop', id='{s.sid}')。")
        sid = (name.strip()[:16] or "svc") + "-" + uuid.uuid4().hex[:6]
        log_path = self._dir / f"{sid}.log"
        args = ["-c", cmd]
        shell = self.shell or ("bash" if __import__("sys").platform != "win32" else None)
        if shell is None:
            from qsight.sandbox.base import _find_bash
            shell = _find_bash()
        try:
            fh = open(log_path, "wb")
        except Exception as exc:
            return f"ERROR: 无法创建日志文件：{type(exc).__name__}: {exc}"
        try:
            proc = await asyncio.create_subprocess_exec(
                shell, *args, cwd=str(self.workdir), env={**self.env} or None,
                # stdout 和 stderr **都要指向日志文件**。
                # 踩过的坑（docs/118 P2 review）：写成 `stderr=asyncio.subprocess.STDOUT`
                # 在 stdout 是**文件对象**时并不生效 —— 而大量服务（http.server、nmap、
                # 各种脚本）把有用输出写到 stderr，结果日志文件是空的，`service output`
                # 读不到任何东西。两个都传同一个文件句柄才可靠。
                stdout=fh, stderr=fh,
                creationflags=NO_WINDOW_BELOW_NORMAL,
            )
        except Exception as exc:
            fh.close()
            return f"ERROR: 启动失败：{type(exc).__name__}: {exc}"
        finally:
            with contextlib.suppress(Exception):
                fh.close()
        # 独立 Job：**不随命令关闭**，只在 stop/任务结束时回收。
        # CPU 上限给 600 秒（不是无限）：长驻监听本来就是空闲的（不耗 CPU），
        # 这条闸只防"起了个死循环服务把机器 CPU 吃满"。
        job = None
        with contextlib.suppress(Exception):
            from qsight.sandbox import winjob
            job = winjob.make_job(memory_mb=self.memory_mb, active_procs=self.pids,
                                  cpu_s=600)
            if job is not None and not job.assign(proc.pid):
                job.close()
                job = None
        s = Service(sid=sid, command=cmd, log_path=log_path,
                    started_at=time.time(), timeout_s=int(timeout_s or 0),
                    proc=proc, job=job)
        self.svc[sid] = s
        s.watcher = asyncio.create_task(self._watch(s))
        with contextlib.suppress(Exception):
            await self.store.add_activity(
                self.task_id, 0, 0, "worker", f"后台服务已启动 {sid}",
                f"$ {cmd[:160]}\n日志：{log_path}\npid={getattr(proc, 'pid', None)}",
                kind="tool")
        return (f"后台服务已启动：{sid}（pid={getattr(proc, 'pid', None)}）\n"
                f"日志：{log_path}\n"
                + self._reach_hint(_port)
                + f"用 service_output(id) 读输出，service_stop(id) 停止，"
                f"service_list() 看全部；进程退出会自动记一条通知。"
                + (f"\n到达 {timeout_s}s 会自动停止。" if timeout_s else ""))

    def _reach_hint(self, port: int | None) -> str:
        """把"我起了个服务"翻译成**目标能访问的 URL**（docs/126 第 ② 项）。

        09 题的失败就卡在这：它要伪造模型 API，却去请求目标自己的 `/v1/messages`（405）——
        因为没人告诉它"目标眼中的你"是哪个地址、自己起的服务该怎么被访问。
        拿不到可达地址时**明说不知道**，而不是给个 127.0.0.1 让它空等。
        """
        if not port:
            return ""
        with contextlib.suppress(Exception):
            from qsight.core import callback as _cb

            url = _cb.advertise_url(self.settings, port)
            if url:
                return (f"目标可访问地址：{url}（本机监听 0.0.0.0:{port}）\n"
                        f"→ 如果你要让目标回调你，就把 `{url}` 填进它的 URL/回调/模型地址参数。\n")
            host = _cb.advertise_host(self.settings)
            if not host:
                return ("注意：本环境没有配置「目标能访问到你的地址」（QS_OAST_BASE_URL），"
                        "所以这个服务**只能自己访问**（127.0.0.1），目标回调不到。\n")
        return ""

    async def _watch(self, s: Service) -> None:
        """等进程退出（或超时），把结果写回状态 + activity。"""
        try:
            timeout = s.timeout_s if s.timeout_s > 0 else None
            rc = await asyncio.wait_for(s.proc.wait(), timeout=timeout)
            if s.state == "stopped":
                # 是我们主动 stop 的：退出码在 Windows 上是 1（TerminateProcess），
                # 这不代表"服务自己崩了"。保留 stopped，别覆盖成 failed。
                with contextlib.suppress(Exception):
                    s.bytes_out = s.log_path.stat().st_size
                return
            s.exit_code = rc
            s.state = "exited" if rc == 0 else "failed"
            s.notes.append(f"exit={rc}")
        except asyncio.TimeoutError:
            s.notes.append(f"超时 {s.timeout_s}s，已停止")
            await self._terminate(s, state="stopped")
            return
        except asyncio.CancelledError:
            return
        except Exception as exc:
            s.notes.append(f"{type(exc).__name__}: {exc}")
            s.state = "failed"
        with contextlib.suppress(Exception):
            s.bytes_out = s.log_path.stat().st_size
        with contextlib.suppress(Exception):
            await self.store.add_activity(
                self.task_id, 0, 0, "system", f"后台服务 {s.sid} 已退出",
                f"exit={s.exit_code}；日志 {s.log_path}（{s.bytes_out} 字节）\n"
                f"用 service_output('{s.sid}') 看输出" if s.bytes_out else
                f"exit={s.exit_code}；没有输出", kind="system")

    async def _terminate(self, s: Service, *, state: str = "stopped") -> None:
        if s.job is not None:
            with contextlib.suppress(Exception):
                s.job.kill()
            with contextlib.suppress(Exception):
                s.job.close()
            s.job = None
        with contextlib.suppress(Exception):
            if s.proc is not None and s.proc.returncode is None:
                s.proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(s.proc.wait(), timeout=5)
        s.state = state

    # ------------------------------------------------------------------ #
    async def output(self, sid: str, *, tail: int = 200, max_bytes: int = 60_000) -> str:
        s = self.svc.get(str(sid))
        if s is None:
            return f"ERROR: 没有这个服务 {sid}。用 service_list() 看有哪些。"
        text = ""
        with contextlib.suppress(Exception):
            size = s.log_path.stat().st_size
            s.bytes_out = size
            with open(s.log_path, "rb") as fh:
                if size > max_bytes:
                    fh.seek(size - max_bytes)
                text = fh.read().decode("utf-8", errors="replace")
        lines = text.splitlines()
        if tail and len(lines) > tail:
            lines = lines[-tail:]
            text = f"（只显示最后 {tail} 行，共 {len(text.splitlines())} 行）\n" + "\n".join(lines)
        head = (f"[{s.sid}] state={s.state} pid={getattr(s.proc, 'pid', None)} "
                f"exit={s.exit_code} age={int(time.time() - s.started_at)}s "
                f"日志={s.log_path}")
        return head + "\n" + (text or "（还没有输出）")

    async def stop(self, sid: str) -> str:
        s = self.svc.get(str(sid))
        if s is None:
            return f"ERROR: 没有这个服务 {sid}。"
        if s.state != "running":
            return f"{s.sid} 已经不在跑了（state={s.state}）。"
        await self._terminate(s, state="stopped")
        with contextlib.suppress(Exception):
            await self.store.add_activity(
                self.task_id, 0, 0, "worker", f"后台服务已停止 {s.sid}",
                f"$ {s.command[:120]}", kind="tool")
        return f"{s.sid} 已停止。"

    def brief_list(self) -> list[dict[str, Any]]:
        return [s.brief() for s in self.svc.values()]

    async def close_all(self) -> None:
        """任务结束时统一回收（在 runner 的 finally 里调用）。"""
        for s in list(self.svc.values()):
            if s.state == "running":
                await self._terminate(s, state="stopped")
            if s.watcher is not None:
                with contextlib.suppress(Exception):
                    s.watcher.cancel()


def get_manager(ctx: Any) -> ServiceManager:
    """取（或建）这个任务的服务表。挂在 task_memo 上，所以跨意图共享。

    ⚠️ 踩过的坑（docs/118 P2 review）：第一版写成
        memo = extra.get("task_memo") or {}
        memo["services"] = mgr
    当 `extra` 里还没有 `task_memo` 时，`memo` 是一个**临时空 dict** ——
    写进去的服务表**没有挂回 ctx.extra**，于是下一次调用又新建一个空的：
    `list` 看不到刚起的服务、`stop` 报"没有这个服务"、进程一直活着（泄漏）。
    必须**先确保 memo 挂到 extra 上**，再往里放东西。
    """
    extra = getattr(ctx, "extra", None)
    if not isinstance(extra, dict):
        extra = {}
        with contextlib.suppress(Exception):
            ctx.extra = extra
    memo = extra.get("task_memo")
    if not isinstance(memo, dict):
        memo = {}
        extra["task_memo"] = memo            # ← 关键：挂回去，不是用临时 dict
    mgr = memo.get("services")
    if not isinstance(mgr, ServiceManager):
        workdir = getattr(ctx, "workdir", None) or Path(".")
        mgr = ServiceManager(workdir=Path(workdir), store=getattr(ctx, "store", None),
                             task_id=str(getattr(ctx, "task_id", "")),
                             settings=getattr(ctx, "settings", None))
        memo["services"] = mgr
    return mgr
