"""Task sandbox routing and shared small runtime helpers for core.tools.

Extracted verbatim from core/tools.py to keep that module under its size guard.
This module is a leaf: it must not import qsight.core.tools (import-cycle guard).
"""
from __future__ import annotations

import contextlib
import json
import os
import time
from pathlib import Path
from typing import Any

from qsight.core import output_store as _out_store


# --------------------------------------------------------------------------- #
# 记忆与小工具
# --------------------------------------------------------------------------- #
#: 跨意图共享层：`ctx.extra["task_memo"]` 随 derive() 保留，其余 extra 键会被清空
_MEMO_SHARED = "task_memo"


def _memo(ctx: Any, name: str) -> dict:
    """任务级记忆（跨意图累计）：只放"认知"，不放身份。"""
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault(_MEMO_SHARED, {}).setdefault(name, {})
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault(name, {})
    return {}


# --------------------------------------------------------------------------- #
# task sandbox 路由（QS_TASK_SANDBOX）：通用任务 bash 的受控执行层
# --------------------------------------------------------------------------- #
#: ``QS_TASK_SANDBOX`` 的真值/假值。路由默认开启（未设置/空 = on）：
#: 只有显式 off/disabled/0/false/no/none 才走旧执行路径（逃生开关）；
#: ``docker`` 走 TaskSandbox 的 Docker 后端（真实容器，``--network none`` 或显式
#: egress 代理；docker 不可用时 fail-closed，不回退宿主机执行）；
#: 无法识别的值既不静默走旧路径也不静默放行 —— 直接 fail-closed。
_TASK_SANDBOX_ON = frozenset({"on", "host", "1", "true", "yes"})
_TASK_SANDBOX_DOCKER = frozenset({"docker"})
_TASK_SANDBOX_OFF = frozenset({"off", "disabled", "0", "false", "no", "none"})
_TASK_SANDBOX_DEFAULT = "on"


def _task_sandbox_raw(ctx: Any) -> Any:
    """未归一化的生效取值：非空环境变量 > 非空 ``settings.task_sandbox`` > 默认 on。

    空/未设置不再等于旧路径：未配置时走默认 on；要回退旧路径必须显式写 off
    （或 off 的同义词），这就是逃生开关。
    """
    raw_env = os.environ.get("QS_TASK_SANDBOX")
    if raw_env is not None and raw_env.strip():
        return raw_env
    settings = getattr(ctx, "settings", None)
    raw = getattr(settings, "task_sandbox", None) if settings is not None else None
    if raw is None or not str(raw).strip():
        return _TASK_SANDBOX_DEFAULT
    return raw


def _task_sandbox_mode(ctx: Any) -> str:
    """``QS_TASK_SANDBOX`` 的生效值：``"on"`` / ``"docker"`` / ``"off"`` / ``"invalid"``。

    取值优先级：进程环境变量 ``QS_TASK_SANDBOX``（非空时） > ``settings.task_sandbox``。
    环境变量优先，因此运行中 export 也能立即生效（settings 是启动时/缓存加载的）。
    空/未设置 = 默认 on（走 TaskSandbox）；on/host/1/true/yes = 走 TaskSandbox；
    docker = 走 TaskSandbox(backend="docker")（真实容器执行）；
    显式 off/disabled/0/false/no/none = 旧执行路径（逃生开关）；
    其它值 = invalid（调用方必须 fail-closed，不得回退旧路径）。
    """
    raw = _task_sandbox_raw(ctx)
    text = str(raw or "").strip().lower()
    if text in _TASK_SANDBOX_ON:
        return "on"
    if text in _TASK_SANDBOX_DOCKER:
        return "docker"
    if text in _TASK_SANDBOX_OFF:
        return "off"
    return "invalid"


def _task_sandbox_root(ctx: Any) -> Path:
    """TaskSandbox 的 base root（只决定 per-task 临时目录 ``<root>/tmp/<task_id>``）。

    workspace 由 :func:`_build_task_sandbox` 固定到 ``ctx.workdir``，不跟 root 走。
    默认 root = ``data_dir``（``ctx.workspace_root`` 的父目录），于是临时目录落在
    ``<data_dir>/tmp/<task_id>``；显式 ``QS_TASK_SANDBOX_ROOT`` 或
    ``ctx.extra["task_sandbox_root"]`` 可覆盖，测试/特殊布局用。
    """
    extra = getattr(ctx, "extra", None)
    override = extra.get("task_sandbox_root") if isinstance(extra, dict) else None
    if override:
        return Path(str(override)).expanduser()
    env_root = (os.environ.get("QS_TASK_SANDBOX_ROOT") or "").strip()
    if env_root:
        return Path(env_root).expanduser()
    workspace_root = getattr(ctx, "workspace_root", None)
    if workspace_root:
        return Path(str(workspace_root)).expanduser().resolve().parent
    workdir = Path(str(getattr(ctx, "workdir", "") or ".")).expanduser()
    with contextlib.suppress(OSError):
        workdir = workdir.resolve()
    return workdir.parent


async def _task_sandbox_scope(ctx: Any) -> list[str]:
    """任务授权 scope（task.scope + 手工 task_scope 行），用于 ``TaskSandbox(scope=…)``。

    优先用 ``ctx.extra["task_scope"]``（runner/测试可显式下发实时 scope）；否则读库
    （与 operator 的 egress-policy 预览同源：``tasks.scope`` + ``task_scope``）；读不到
    再退回进程内 ``ScopePolicy``。空 scope 合法（TaskSandbox 会构造成 deny-all 策略）。
    """
    entries: list[str] = []

    def push(raw: Any) -> None:
        value = raw.get("value") if isinstance(raw, dict) else raw
        text = str(value or "").strip()
        if text and text not in entries:
            entries.append(text)

    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        for raw in list(extra.get("task_scope") or []):
            push(raw)
    if entries:
        return entries
    with contextlib.suppress(Exception):
        store = getattr(ctx, "store", None)
        if store is not None:
            task = await store.get_task(ctx.task_id) or {}
            raw_scope = task.get("scope") or []
            if isinstance(raw_scope, str):
                with contextlib.suppress(Exception):
                    raw_scope = json.loads(raw_scope)
            if isinstance(raw_scope, (list, tuple)):
                for raw in raw_scope:
                    push(raw)
            lister = getattr(store, "list_task_scope", None)
            if callable(lister):
                for raw in list(await lister(ctx.task_id) or []):
                    push(raw)
    if entries:
        return entries
    policy = getattr(ctx, "policy", None)
    if policy is not None:
        for raw in sorted(getattr(policy, "urls", ()) or ()):
            push(raw)
        for raw in sorted(getattr(policy, "domains", ()) or ()):
            push(raw)
        for raw in list(getattr(policy, "cidrs", ()) or ()):
            push(raw)
    return entries


def _task_sandbox_proxy(ctx: Any) -> str:
    """任务级 egress 代理（与旧 bash 路径一致：extra.proxy 优先，其次 ctx.egress_url）。"""
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict) and extra.get("proxy"):
        return str(extra["proxy"])
    with contextlib.suppress(Exception):
        return str(getattr(ctx, "egress_url", "") or "")
    return ""


def _build_task_sandbox(ts: Any, *, workspace: Path, **kwargs: Any) -> Any:
    """Build a ``TaskSandbox`` whose task workspace is exactly ``workspace``.

    ``TaskSandbox.task_dirs`` derives the workspace as ``<root>/workspaces/<task_id>``.
    The runner's ``ctx.workdir`` follows that layout, but tests/custom runners may not;
    the wire pins ``task_dirs().workspace`` to ``ctx.workdir`` so bash and the file
    tools (read_file/write_file) always operate on the same directory, while the
    per-task ``tmp`` dir keeps the stock ``<root>/tmp/<task_id>`` layout. Everything
    else — validation, fresh env, timeout, process-tree cleanup, egress policy — is
    the stock :meth:`TaskSandbox.run_command`.
    """
    pinned = Path(workspace).expanduser()
    with contextlib.suppress(OSError):
        pinned = pinned.resolve()

    class _WorkspacePinnedSandbox(ts.TaskSandbox):
        """TaskSandbox variant that runs commands in the harness task workspace."""

        def __init__(self, *, pinned_workspace: Path, **kw: Any) -> None:
            super().__init__(**kw)
            self._pinned_workspace = pinned_workspace

        def task_dirs(self, task_id: str) -> Any:
            tid = ts._validate_task_id(task_id)
            root = self.root
            assert isinstance(root, Path)
            try:
                root.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError as exc:
                raise ts.SandboxError(
                    "workspace_unavailable", f"cannot create sandbox root: {exc}") from None
            if not root.is_dir():
                raise ts.SandboxError(
                    "workspace_unavailable", f"sandbox root is not a directory: {root}")
            temp = self._safe_dir(root, "tmp", tid)
            if not self._pinned_workspace.is_dir():
                raise ts.SandboxError(
                    "workspace_unavailable",
                    f"task workspace is not a directory: {self._pinned_workspace}")
            return ts.TaskDirs(task_id=tid, workspace=self._pinned_workspace, temp=temp)

    return _WorkspacePinnedSandbox(pinned_workspace=pinned, **kwargs)


def _bash_fail_closed(reason: str) -> str:
    """task sandbox 启用但不可用/被拒时的统一口径：明确、且绝不回退旧路径。"""
    return (f"ERROR: task sandbox 无法执行命令：{reason}。"
            "已 fail-closed，未执行命令，也未回退旧执行路径。")


async def _bash_via_task_sandbox(ctx: Any, cmd: str, *, timeout_s: Any, cwd: str,
                                started: float, mode: str) -> str:
    """``QS_TASK_SANDBOX`` 开启时经 ``core.task_sandbox.run_command`` 执行 bash_run。

    守卫/审批/只读检查已在 ``bash_run`` 里完成；输出格式、工具台账、产物文件扫描与
    失败提示在这里对齐旧路径。任何不可用/拒绝都 fail-closed（返回 ERROR 文本，
    不启动任何原始子进程，也不回退旧执行路径）。
    """
    if mode == "invalid":
        raw = _task_sandbox_raw(ctx)
        return _bash_fail_closed(
            f"无法识别的 QS_TASK_SANDBOX 取值 {raw!r}（应为 on/off/docker）")
    timeout = float(timeout_s or 120)
    try:
        from qsight.core import task_sandbox as _ts
    except Exception as exc:
        return _bash_fail_closed(
            f"无法导入 qsight.core.task_sandbox（{type(exc).__name__}: {exc}）")
    try:
        scope = await _task_sandbox_scope(ctx)
        proxy = _task_sandbox_proxy(ctx)
        # scope 走 TaskSandbox(scope=…) → EgressPolicy.from_scope；workspace 固定到 ctx.workdir。
        sb_kwargs: dict[str, Any] = {
            "root": _task_sandbox_root(ctx), "scope": scope, "enabled": True,
            "egress_proxy_url": proxy or None,
        }
        if mode == "docker":
            sb_kwargs["backend"] = "docker"
            settings = getattr(ctx, "settings", None)
            if settings is not None:
                image = getattr(settings, "sandbox_image", None)
                if image:
                    sb_kwargs["container_image"] = str(image)
                for attr, key, cast in (
                    ("sandbox_cpus", "container_cpus", float),
                    ("sandbox_memory_mb", "container_memory_mb", int),
                    ("sandbox_pids", "container_pids", int),
                ):
                    value = getattr(settings, attr, None)
                    if value is not None:
                        sb_kwargs[key] = cast(value)
        sandbox = _build_task_sandbox(
            _ts,
            workspace=Path(str(getattr(ctx, "workdir", "") or ".")),
            **sb_kwargs,
        )
        # 保留旧路径的 bash 启动垫片（python3→python 等；Git Bash 里没有 python3）。
        # docker 后端容器里没有宿主机的 BASH_ENV 文件，不能把这个宿主机路径传进去。
        extra_env: dict[str, str] = {}
        if mode != "docker":
            with contextlib.suppress(Exception):
                from qsight.core import shellenv as _sh

                _rc = _sh.bash_env_file()
                if _rc:
                    extra_env["BASH_ENV"] = _rc
        result = await _ts.run_command(
            ctx.task_id, cmd, timeout_s=timeout, sandbox=sandbox,
            cwd=(str(cwd) if cwd else None),
            env=(extra_env or None),
        )
    except Exception as exc:
        _code = getattr(exc, "code", "")
        return _bash_fail_closed(
            f"{type(exc).__name__}{f'[{_code}]' if _code else ''}: {exc}")
    if result.blocked:
        return _bash_fail_closed(
            f"命令被拒绝（{result.error or 'blocked'}：{result.detail or '未执行'}）")
    if getattr(result, "error", "") and not result.timed_out:
        return _bash_fail_closed(
            f"执行失败（{result.error}：{result.detail or '未知错误'}）")
    out_text = result.stdout or ""
    err_text = result.stderr or ""
    rc = result.exit_code if isinstance(result.exit_code, int) else -9
    ms = int(result.duration_ms or int((time.monotonic() - started) * 1000))
    workdir = Path(result.cwd or result.workspace or getattr(ctx, "workdir", ".") or ".")
    if result.timed_out:
        with contextlib.suppress(Exception):
            await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "bash", False, ms,
                                            "allow", "timeout", target=cmd[:180])
        return f"ERROR: 命令超时（{timeout_s}s）。缩短范围或加 timeout_s。"
    await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "bash", rc == 0, ms,
                                    "allow", "" if rc == 0 else f"exit={rc}",
                                    target=cmd[:180])
    # 产物文件进台账（与旧路径一致）：bash 下载/生成的 >=512B 文件记 fact + asset。
    with contextlib.suppress(Exception):
        if workdir.exists():
            _new_files = []
            for _f in workdir.rglob("*"):
                if not _f.is_file():
                    continue
                try:
                    _st = _f.stat()
                except Exception:                                  # noqa: BLE001
                    continue
                if _st.st_mtime >= started - 2 and _st.st_size >= 512:
                    _new_files.append((_f, _st.st_size))
            for _f, _sz in _new_files[:4]:
                _rel = str(_f.relative_to(workdir)).replace("\\", "/")[:160]
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    f"bash 产出文件 {_rel}（{_sz}B）",
                    f"来源命令：{cmd[:120]}", synthetic=True)
                await ctx.store.insert_assets(
                    ctx.task_id, [{"type": "file", "value": _rel}], ctx.intent_id)
    if rc != 0:
        _hint = ""
        low = (err_text + "\n" + out_text).lower()
        if "command not found" in low or "不是内部或外部命令" in err_text:
            _hint = "命令不存在：确认拼写/是否在当前 PATH（`where <cmd>` 查）。"
        elif "no such file or directory" in low or "系统找不到指定的路径" in err_text:
            _hint = "路径不存在：用工作区相对路径（cwd 已经是工作区），先 `ls` 确认文件在不在。"
        elif "syntaxerror" in low or "invalid syntax" in low:
            _hint = "脚本语法错误：把报错行号周围贴出来重看，别整段重写。"
        elif "permission denied" in low or "拒绝访问" in err_text:
            _hint = "权限不足：换输出目录（写 spill/），或改用手写的 HTTP 工具而非本地文件操作。"
        elif rc == 255:
            _hint = "exit=255 多见于 ssh/工具自身参数错误：把命令拆成两步先验证前半段。"
        _err_tail = err_text.strip()[-1500:] or "（stderr 为空：说明命令成功解析但自身返回非 0）"
        _body = await _spill_output(ctx, out_text[:4000], tag="bash")
        _seen = _memo(ctx, "bash_fail")
        _sig = f"{rc}:{cmd[:60]}"
        _recur = int(_seen.get(_sig, 0)) + 1
        _seen[_sig] = _recur
        _extra = ""
        if _recur >= 2:
            with contextlib.suppress(Exception):
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    f"同一条命令失败 {_recur} 次：`{cmd[:60]}`（exit={rc}）",
                    (_err_tail[:300] or "stderr 为空"),
                    synthetic=True)
            _extra = ("\n**别再原样重跑**：这条命令已经失败 ≥2 次。"
                      "要么按上面的原因改，要么换手段（http_request / python 一行脚本 / 手动构造）。")
        return (f"[exit={rc} {ms}ms]\n"
                f"--- stdout ---\n{_body if _body.strip() else '（空）'}\n"
                f"--- stderr ---\n{_err_tail}\n"
                + (f"**原因提示**：{_hint}\n" if _hint else "") + _extra)
    body = await _spill_output(ctx, out_text[:8000], tag="bash")
    return (f"[exit=0 {ms}ms]\n{body}" if body.strip()
            else f"[exit=0 {ms}ms]（无输出）")


_SPILL_AT = 12000          # 超过这个长度的响应落盘，只把开头给模型


async def _spill_output(ctx: Any, text: str, *, tag: str = "out") -> str:
    """大输出落盘：返回"落盘提示 + 开头"，让模型按需回读而不是吞全文。"""
    if len(text) <= _SPILL_AT:
        return text
    with contextlib.suppress(Exception):
        oid = await _out_store.put(ctx, text, tag=tag)
        head = text[:1500]
        return (f"{head}\n\n[已落盘 #{oid}：全文 {len(text)} 字节]\n"
                f"   fetch_output(\"{oid}\")     # 分段读全文\n"
                f"   grep_output(\"{oid}\", \"关键字\")  # 只取命中行\n")
    return text
