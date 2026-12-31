"""Task-scoped execution isolation for general (non-vulnerability) tasks.

This module is deliberately separate from the vulnerability-testing sandbox in
:mod:`qsight.sandbox`: it is a small, general-purpose layer that gives every
task its own workspace and temp directory and runs shell commands through a
host-safe subprocess wrapper.

What host mode does
-------------------
* fresh environment: built from an allowlist; host secrets, credentials and
  proxy variables are not passed through (``PATH`` and the few OS essentials
  needed to start a process are the only values taken from the host);
* cwd: the initial subprocess cwd is resolved and must stay inside the task
  workspace (no ``..`` / absolute path / symlink escape).  This bounds where the
  command *starts*; it does not sandbox paths the command chooses afterwards;
* ``HOME`` and ``TMP``/``TEMP`` (and ``TMPDIR`` on POSIX) point at the task's
  own directories, so concurrent tasks do not share scratch space;
* a positive timeout; timed-out or cancelled commands have their process tree
  killed, and lingering background children are cleaned up when the command
  ends;
* stdout/stderr are captured separately, bounded and UTF-8 decoded; the return
  value is a structured :class:`TaskCommandResult` (including when the call is
  refused);
* ``enabled=False`` fails closed: no subprocess is ever started as a fallback.

What host mode does NOT do (important)
--------------------------------------
Host mode is a *process wrapper*, not a security boundary.  The command runs as
the same OS user with the same filesystem/network permissions as the QSight
process.  It can read or write files outside the workspace by absolute path, it
can ``cd ..`` out of the workspace, invoke absolute interpreter paths, and make
arbitrary network connections.

* ``egress_policy`` is enforced for operations that call :meth:`check_egress`
  or :meth:`require_egress` before doing network I/O, and it decides the
  container network mode in :meth:`container_plan`.  Setting
  ``egress_proxy_url`` adds ``HTTP(S)_PROXY`` to the fresh env (advisory: a
  non-proxy-aware client can ignore it).  It does **not** firewall raw sockets
  opened by a host-mode command.
* Use the opt-in Docker backend (``TaskSandbox(backend="docker")`` or
  ``QS_TASK_SANDBOX=docker``) when filesystem/network isolation must be
  enforced.  :meth:`TaskSandbox.run_command` then executes the argv from
  :meth:`TaskSandbox.container_plan`: ``--network none`` by default, or an
  explicit ``allowlist`` plan routed through an egress proxy on the Docker
  bridge network.  The task workspace is bind-mounted at ``/work`` and the
  per-task temp dir at ``/task-tmp``.  Timeouts/cancellation remove the
  container (``docker rm -f <name>``) and kill the CLI process tree.  If the
  ``docker`` executable is missing the call fails closed (blocked=True,
  error='docker_unavailable'); it never falls back to host execution.
* :meth:`TaskSandbox.container_plan` and
  :meth:`TaskSandbox.build_container_command` remain pure argv builders and
  never start Docker themselves.
* Host mode is therefore for trusted general-purpose commands (local scripts,
  file processing, builds).  Do not use it as the only boundary around
  untrusted code.

``core/tools.py`` routes ``ToolContext`` bash through :func:`run_command`
according to ``QS_TASK_SANDBOX`` (host mode by default; ``docker`` selects the
Docker backend; explicit ``off`` keeps the legacy execution path).  An
enabled-but-unavailable sandbox always fails closed without falling back.  It
does not modify or wrap :mod:`qsight.sandbox` or any vulnerability tool.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import InitVar, asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from qsight.core.egress_policy import EgressDecision, EgressDenied, EgressPolicy, target_gate
from qsight.core.winflags import NO_WINDOW_BELOW_NORMAL

__all__ = [
    "DEFAULT_TIMEOUT_S",
    "HOST_MODE_LIMITS",
    "MAX_TIMEOUT_S",
    "ContainerPlan",
    "SandboxError",
    "TaskCommandResult",
    "TaskDirs",
    "TaskSandbox",
    "clear_default_sandbox",
    "default_root",
    "default_sandbox",
    "run_command",
]

log = logging.getLogger("qsight.task_sandbox")

DEFAULT_TIMEOUT_S = 60.0
MAX_TIMEOUT_S = 86_400.0
_DEFAULT_OUTPUT_BYTES = 64 * 1024
_MAX_COMMAND_CHARS = 100_000
_DEFAULT_ROOT_NAME = "qsight-task-sandbox"

#: One-line reminder for callers/logs; see the module docstring for details.
HOST_MODE_LIMITS = (
    "Host mode is a process wrapper, not a security boundary: the command runs as the "
    "QSight OS user; only its initial cwd is validated, so it can cd/read/write outside "
    "the workspace and open raw network connections. egress_policy gates API-level checks "
    "and container planning; only network='none' (or an allowlisting proxy with direct "
    "egress blocked) enforces egress."
)

_TASK_ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,95}\Z")
_WIN_RESERVED_RE = re.compile(r"(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?\Z", re.IGNORECASE)
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}\Z")
_CONTAINER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}\Z")
_PROTECTED_ENV = frozenset({"HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR"})
_CREATE_NO_WINDOW = 0x08000000
_CREATE_SUSPENDED = 0x00000004


class SandboxError(ValueError):
    """A sandbox request that is refused (fail closed) instead of executed."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class TaskDirs:
    """Resolved per-task directories created by :meth:`TaskSandbox.task_dirs`."""

    task_id: str
    workspace: Path
    temp: Path


@dataclass(frozen=True, slots=True)
class ContainerPlan:
    """The Docker argv and the egress reasoning behind it.

    ``argv`` is ready for ``subprocess`` (pass it to ``docker``).  ``notes`` is
    intentionally explicit about allowlist enforcement: Docker's bridge network
    does not filter by host, so an ``allowlist`` plan is only as strong as the
    proxy it points at.
    """

    argv: tuple[str, ...]
    network: str
    image: str
    notes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["argv"] = list(self.argv)
        data["notes"] = list(self.notes)
        return data


@dataclass(slots=True)
class TaskCommandResult:
    """Structured result of one :meth:`TaskSandbox.run_command` call.

    A command that ran and exited normally has ``error == ""`` and ``exit_code``
    set to the process exit code.  A refused call has ``blocked=True``,
    ``exit_code=None`` and a machine-readable ``error`` code.  A timeout has
    ``timed_out=True``, ``killed=True`` and ``error == "timeout"``.
    """

    task_id: str
    command: str
    backend: str = "host"
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    timed_out: bool = False
    killed: bool = False
    truncated: bool = False
    blocked: bool = False
    error: str = ""
    detail: str = ""
    timeout_s: float = 0.0
    cwd: str = ""
    workspace: str = ""
    temp_dir: str = ""
    container_name: str = ""

    @property
    def ok(self) -> bool:
        """True only when a command actually ran and exited 0 cleanly."""
        return (
            not self.blocked
            and not self.error
            and not self.timed_out
            and self.exit_code == 0
        )

    #: Convenience alias used by some callers.
    @property
    def success(self) -> bool:
        return self.ok

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly view (adds the computed ``ok`` flag)."""
        data = asdict(self)
        data["ok"] = self.ok
        return data


# --------------------------------------------------------------------------- #
# Validation helpers (fail closed: every refusal is a SandboxError)
# --------------------------------------------------------------------------- #
def _is_within(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def _validate_task_id(task_id: Any) -> str:
    if not isinstance(task_id, str):
        raise SandboxError("invalid_task_id", "task_id must be a string")
    if not _TASK_ID_RE.fullmatch(task_id) or task_id.endswith("."):
        raise SandboxError(
            "invalid_task_id",
            "task_id must match [A-Za-z0-9_][A-Za-z0-9._-]{0,95} and not end with '.'",
        )
    if _WIN_RESERVED_RE.fullmatch(task_id):
        raise SandboxError("invalid_task_id", f"task_id {task_id!r} is a reserved filename")
    return task_id


def _validate_command(command: Any) -> str:
    if not isinstance(command, str):
        raise SandboxError("invalid_command", "command must be a string")
    if not command.strip():
        raise SandboxError("invalid_command", "command must not be empty")
    if "\x00" in command:
        raise SandboxError("invalid_command", "command must not contain NUL bytes")
    if len(command) > _MAX_COMMAND_CHARS:
        raise SandboxError(
            "invalid_command", f"command is too long (>{_MAX_COMMAND_CHARS} characters)"
        )
    return command


def _coerce_timeout(value: Any, default: float) -> float:
    raw = default if value is None else value
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise SandboxError("invalid_timeout", "timeout_s must be a positive number")
    seconds = float(raw)
    if not math.isfinite(seconds) or seconds <= 0:
        raise SandboxError("invalid_timeout", "timeout_s must be a positive finite number")
    if seconds > MAX_TIMEOUT_S:
        raise SandboxError("invalid_timeout", f"timeout_s must be <= {MAX_TIMEOUT_S:g}")
    return seconds


def _clean_proxy_url(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SandboxError("invalid_proxy_url", "proxy_url must be a string")
    raw = value.strip()
    if not raw:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise SandboxError("invalid_proxy_url", "proxy_url must not contain whitespace or control characters")
    try:
        parts = urlsplit(raw)
        _ = parts.port
    except ValueError as exc:
        raise SandboxError("invalid_proxy_url", f"invalid proxy_url: {exc}") from None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise SandboxError("invalid_proxy_url", "proxy_url must be an http(s) URL with a host")
    return raw


def _validate_extra_env(env: Any) -> dict[str, str]:
    if env is None:
        return {}
    if not isinstance(env, Mapping):
        raise SandboxError("invalid_env", "env must be a mapping of names to strings")
    clean: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not _ENV_NAME_RE.fullmatch(key):
            raise SandboxError("invalid_env", f"invalid environment variable name: {key!r}")
        if key.upper() in _PROTECTED_ENV:
            raise SandboxError(
                "invalid_env",
                f"env cannot override sandbox-managed variable {key!r}",
            )
        if not isinstance(value, str) or "\x00" in value:
            raise SandboxError("invalid_env", f"env[{key!r}] must be a string without NUL bytes")
        clean[key] = value
    return clean


def _validate_image(image: Any) -> str:
    if not isinstance(image, str) or not image.strip():
        raise SandboxError("invalid_image", "container image must be a non-empty string")
    raw = image.strip()
    if raw.startswith("-") or not _IMAGE_RE.fullmatch(raw):
        raise SandboxError("invalid_image", f"unsupported container image reference: {image!r}")
    return raw


def _validate_container_name(name: Any) -> str:
    if not isinstance(name, str) or not _CONTAINER_NAME_RE.fullmatch(name):
        raise SandboxError(
            "invalid_container_name",
            "container name must match [A-Za-z0-9][A-Za-z0-9_.-]{0,127}",
        )
    return name


def _validate_container_user(user: Any) -> str:
    if not isinstance(user, str) or not _USER_RE.fullmatch(user):
        raise SandboxError(
            "invalid_container_user",
            "container_user must be uid[:gid] or a user[:group] name",
        )
    return user


# --------------------------------------------------------------------------- #
# Environment / shell construction
# --------------------------------------------------------------------------- #
def _fresh_path() -> str:
    """Build a PATH for the fresh env.

    ``PATH`` is the only general host value we keep: it is needed to find
    ordinary tools and carries no secrets.  Repo ``tools/bin``, the running
    interpreter and the usual system/Git directories are prepended.
    """
    parts: list[str] = []

    def add(value: Any) -> None:
        text = str(value)
        if text and text not in parts:
            parts.append(text)

    repo_bin = Path(__file__).resolve().parents[2] / "tools" / "bin"
    if repo_bin.is_dir():
        add(repo_bin)
    with contextlib.suppress(Exception):
        add(Path(sys.executable).resolve().parent)
    if sys.platform == "win32":
        sysroot = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
        add(Path(sysroot) / "System32")
        add(sysroot)
        add(Path(sysroot) / "System32" / "Wbem")
        for candidate in (
            r"C:\Program Files\Git\usr\bin",
            r"C:\Program Files\Git\bin",
            r"C:\Program Files\Git\cmd",
            r"C:\msys64\usr\bin",
            r"C:\cygwin64\bin",
        ):
            if Path(candidate).is_dir():
                add(candidate)
    else:
        for candidate in (
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ):
            add(candidate)
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry:
            add(entry)
    return os.pathsep.join(parts)


def _windows_os_env() -> dict[str, str]:
    sysroot = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    comspec = os.environ.get("COMSPEC") or str(Path(sysroot) / "System32" / "cmd.exe")
    return {
        "SYSTEMROOT": sysroot,
        "WINDIR": sysroot,
        "COMSPEC": comspec,
        "PATHEXT": os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD",
    }


def _proxy_env(proxy_url: str) -> dict[str, str]:
    return {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "",
        "no_proxy": "",
    }


def _find_bash() -> str:
    """Return an absolute bash path when available (Git Bash on Windows)."""
    if sys.platform == "win32":
        candidates = [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
            r"C:\msys64\usr\bin\bash.exe",
            r"C:\cygwin64\bin\bash.exe",
        ]
    else:
        candidates = ["/bin/bash", "/usr/bin/bash"]
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    found = shutil.which("bash")
    if found:
        return found
    if sys.platform != "win32":
        for candidate in ("/bin/sh", "/usr/bin/sh"):
            if Path(candidate).is_file():
                return candidate
    return ""


def _shell_argv(command: str) -> list[str]:
    bash = _find_bash()
    if bash:
        return [bash, "-c", command]
    if sys.platform == "win32":
        comspec = os.environ.get("COMSPEC") or str(
            Path(os.environ.get("SYSTEMROOT") or r"C:\Windows") / "System32" / "cmd.exe"
        )
        return [comspec, "/d", "/s", "/c", command]
    return ["/bin/sh", "-c", command]


def _docker_cli_env() -> dict[str, str]:
    """Minimal host env for the Docker *client* process only.

    The container environment is set explicitly with ``-e`` by
    :meth:`TaskSandbox.container_plan` and never comes from this mapping.  The
    client needs its own connection settings (``DOCKER_HOST``/context/config)
    and a home directory to find ``~/.docker``; API keys and other host
    secrets are not copied.
    """
    env: dict[str, str] = {"PATH": _fresh_path()}
    for key in (
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "XDG_RUNTIME_DIR",
        "SSH_AUTH_SOCK",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramData",
    ):
        value = os.environ.get(key)
        if value:
            env[key] = value
    if sys.platform == "win32":
        env.update(_windows_os_env())
    return env


async def _drain(stream: asyncio.StreamReader, cap: int, bag: list[Any]) -> None:
    """Read a stream, keeping at most ``cap`` bytes; always record partial text."""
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
        # Decode once in ``finally`` so partial output survives cancellation/kill.
        bag[0] = b"".join(chunks).decode("utf-8", errors="replace")
        bag[1] = truncated


async def _terminate_tree(proc: asyncio.subprocess.Process, job: Any = None) -> None:
    """Kill the command's whole process tree (best effort, idempotent)."""
    if job is not None:
        with contextlib.suppress(Exception):
            job.kill()
    if sys.platform == "win32":
        # Even with a Job Object, run taskkill while the leader is alive: it
        # catches descendants created before the job was attached (fallback
        # path) and costs nothing on the normal cleanup-after-exit path.
        if proc.returncode is None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(
                    subprocess.run,
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=10,
                    creationflags=_CREATE_NO_WINDOW,
                )
        if proc.returncode is None:
            with contextlib.suppress(Exception):
                proc.kill()
        return
    # start_new_session=True makes the child its own session/process-group leader.
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(proc.pid, signal.SIGKILL)
    if proc.returncode is None:
        with contextlib.suppress(Exception):
            proc.kill()


def _resume_windows_process(pid: int) -> bool:
    """Resume a process created with ``CREATE_SUSPENDED`` (Windows only).

    Used to close the Job Object race: the process is created suspended, added
    to our job, and only then allowed to run, so *every* descendant inherits
    the job from its first instruction.  Returns False if the helper could not
    find/open/resume the primary thread (caller then kills and fails closed).
    """
    if sys.platform != "win32":  # pragma: no cover - platform specific
        return False
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    class _ThreadEntry32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ThreadEntry32)]
        k32.Thread32First.restype = wintypes.BOOL
        k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ThreadEntry32)]
        k32.Thread32Next.restype = wintypes.BOOL
        k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenThread.restype = wintypes.HANDLE
        k32.ResumeThread.argtypes = [wintypes.HANDLE]
        k32.ResumeThread.restype = wintypes.DWORD
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snapshot = k32.CreateToolhelp32Snapshot(0x00000004, 0)  # TH32CS_SNAPTHREAD
        invalid = ctypes.c_void_p(-1).value
        if not snapshot or snapshot == invalid:
            return False
        thread_id: int | None = None
        try:
            entry = _ThreadEntry32()
            entry.dwSize = ctypes.sizeof(_ThreadEntry32)
            more = bool(k32.Thread32First(snapshot, ctypes.byref(entry)))
            for _ in range(100_000):
                if not more:
                    break
                if int(entry.th32OwnerProcessID) == int(pid):
                    thread_id = int(entry.th32ThreadID)
                    break
                more = bool(k32.Thread32Next(snapshot, ctypes.byref(entry)))
        finally:
            k32.CloseHandle(snapshot)
        if thread_id is None:
            return False
        handle = k32.OpenThread(0x0002, False, thread_id)  # THREAD_SUSPEND_RESUME
        if not handle:
            return False
        try:
            previous = k32.ResumeThread(handle)
            return int(previous) != 0xFFFFFFFF
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Sandbox
# --------------------------------------------------------------------------- #
@dataclass
class TaskSandbox:
    """Per-task directories + host-safe command runner + egress gate.

    Parameters
    ----------
    root:
        Base directory; per-task dirs live at ``root/workspaces/<task_id>`` and
        ``root/tmp/<task_id>``.  Defaults to :func:`default_root` (a private
        per-user directory under the OS temp dir).
    egress_policy:
        Task egress allowlist.  Defaults to deny-all (``EgressPolicy()``).
        Host-mode commands are not firewalled; see :data:`HOST_MODE_LIMITS`.
    scope:
        Convenience init-only argument: build the policy from task scope
        entries via ``EgressPolicy.from_scope``.  Do not combine with a
        non-default ``egress_policy``.
    enabled:
        ``False`` fails closed: :meth:`run_command` returns a blocked result
        and :meth:`container_plan` raises; nothing is executed/built.
    default_timeout_s:
        Timeout used when ``run_command(..., timeout_s=None)``.
    max_output_bytes:
        Per-stream cap (stdout and stderr each) before truncation.
    egress_proxy_url:
        Optional HTTP(S) proxy for outbound traffic.  Host mode adds it to the
        fresh env (advisory only); container planning may use it for the
        ``allowlist`` network mode.
    backend:
        ``"host"`` (default) runs the host-safe subprocess wrapper described
        above.  ``"docker"`` runs the argv from :meth:`container_plan` through
        the Docker CLI and interprets exit code 125 as a container-start
        failure.  Unknown values are rejected with ``SandboxError``.
    container_*:
        Defaults for :meth:`container_plan`.

    ``scope`` is an ``InitVar``; after construction ``sandbox.egress_policy`` is
    always a real :class:`EgressPolicy`.
    """

    root: Path | str | None = None
    egress_policy: EgressPolicy = field(default_factory=EgressPolicy)
    enabled: bool = True
    default_timeout_s: float = DEFAULT_TIMEOUT_S
    max_output_bytes: int = _DEFAULT_OUTPUT_BYTES
    egress_proxy_url: str | None = None
    backend: str = "host"
    container_image: str = "qsight-sandbox:latest"
    container_cpus: float = 2.0
    container_memory_mb: int = 2048
    container_pids: int = 256
    container_user: str = "1000:1000"
    scope: InitVar[Iterable[str] | None] = None

    def __post_init__(self, scope: Iterable[str] | None) -> None:
        if self.root is None:
            root_path = default_root()
        else:
            raw_root = os.fspath(self.root)
            if not isinstance(raw_root, str) or not raw_root.strip():
                raise SandboxError("invalid_config", "root must be a non-empty path")
            root_path = Path(raw_root).expanduser()
        try:
            self.root = root_path.resolve()
        except OSError as exc:
            raise SandboxError("invalid_config", f"cannot resolve sandbox root: {exc}") from None

        if not isinstance(self.egress_policy, EgressPolicy):
            raise SandboxError("invalid_egress_policy", "egress_policy must be an EgressPolicy")
        if scope is not None:
            policy = self.egress_policy
            if (
                policy.hosts
                or policy.cidrs
                or policy.allow_loopback
                or policy.allow_private
                or policy.allow_metadata
            ):
                raise SandboxError(
                    "invalid_egress_policy",
                    "pass either egress_policy or scope, not both",
                )
            try:
                self.egress_policy = EgressPolicy.from_scope(scope)
            except (TypeError, ValueError) as exc:
                raise SandboxError("invalid_egress_policy", f"invalid scope: {exc}") from None

        if not isinstance(self.enabled, bool):
            raise SandboxError("invalid_config", "enabled must be a bool")
        self.default_timeout_s = _coerce_timeout(self.default_timeout_s, DEFAULT_TIMEOUT_S)
        if isinstance(self.max_output_bytes, bool) or not isinstance(self.max_output_bytes, int) \
                or self.max_output_bytes <= 0:
            raise SandboxError("invalid_config", "max_output_bytes must be a positive integer")
        self.egress_proxy_url = _clean_proxy_url(self.egress_proxy_url)
        backend = self.backend.strip().lower() if isinstance(self.backend, str) else ""
        if backend not in {"host", "docker"}:
            raise SandboxError("invalid_config", "backend must be 'host' or 'docker'")
        self.backend = backend

        self.container_image = _validate_image(self.container_image)
        if isinstance(self.container_cpus, bool) or not isinstance(self.container_cpus, (int, float)) \
                or not math.isfinite(float(self.container_cpus)) or float(self.container_cpus) <= 0:
            raise SandboxError("invalid_config", "container_cpus must be a positive number")
        self.container_cpus = float(self.container_cpus)
        for name, value in (
            ("container_memory_mb", self.container_memory_mb),
            ("container_pids", self.container_pids),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise SandboxError("invalid_config", f"{name} must be a positive integer")
        self.container_user = _validate_container_user(self.container_user)

    # ------------------------------------------------------------------ #
    # Egress gate
    # ------------------------------------------------------------------ #
    def check_egress(
        self,
        target: Any,
        *,
        port: Any = None,
        scheme: str | None = None,
        resolve: Any = None,
    ) -> EgressDecision:
        """Evaluate one outbound target against the task's egress policy.

        Never raises for a policy denial; returns an ``EgressDecision``.
        Callers performing network I/O should call this (or ``require_egress``)
        before acting.  Host-mode shell commands are not inspected.
        """
        return target_gate(self.egress_policy, target, port=port, scheme=scheme, resolve=resolve)

    def require_egress(
        self,
        target: Any,
        *,
        port: Any = None,
        scheme: str | None = None,
        resolve: Any = None,
    ) -> EgressDecision:
        """Like :meth:`check_egress`, but raise :class:`EgressDenied` on denial."""
        decision = self.check_egress(target, port=port, scheme=scheme, resolve=resolve)
        if not decision.allowed:
            raise EgressDenied(decision)
        return decision

    # ------------------------------------------------------------------ #
    # Per-task directories
    # ------------------------------------------------------------------ #
    def _safe_dir(self, root: Path, *parts: str) -> Path:
        base = root
        for part in parts:
            base = base / part
            if base.is_symlink():
                raise SandboxError(
                    "workspace_unavailable",
                    f"refusing symlinked sandbox path: {base}",
                )
            try:
                base.mkdir(mode=0o700, exist_ok=True)
                resolved = base.resolve(strict=True)
            except OSError as exc:
                raise SandboxError(
                    "workspace_unavailable", f"cannot create sandbox directory: {exc}"
                ) from None
            if not _is_within(resolved, root) or resolved == root:
                raise SandboxError("workspace_unavailable", "task directory escapes the sandbox root")
            if not resolved.is_dir():
                raise SandboxError("workspace_unavailable", f"not a directory: {resolved}")
            base = resolved
        return base

    def task_dirs(self, task_id: str) -> TaskDirs:
        """Create (idempotently) and return the task's workspace and temp dirs.

        Raises :class:`SandboxError` for an invalid id, a symlinked task dir or
        any path that resolves outside the sandbox root.
        """
        tid = _validate_task_id(task_id)
        root = self.root
        assert isinstance(root, Path)
        try:
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise SandboxError("workspace_unavailable", f"cannot create sandbox root: {exc}") from None
        if not root.is_dir():
            raise SandboxError("workspace_unavailable", f"sandbox root is not a directory: {root}")
        workspace = self._safe_dir(root, "workspaces", tid)
        temp = self._safe_dir(root, "tmp", tid)
        return TaskDirs(task_id=tid, workspace=workspace, temp=temp)

    def cleanup_task(self, task_id: str) -> None:
        """Remove one task's workspace and temp directories (artifacts are lost)."""
        tid = _validate_task_id(task_id)
        root = self.root
        assert isinstance(root, Path)
        for parent in ("workspaces", "tmp"):
            target = root / parent / tid
            if target.is_symlink() or target.is_file():
                with contextlib.suppress(FileNotFoundError):
                    target.unlink()
                continue
            try:
                resolved = target.resolve(strict=True)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise SandboxError("workspace_unavailable", f"cannot resolve task dir: {exc}") from None
            if not _is_within(resolved, root) or resolved == root:
                raise SandboxError(
                    "workspace_unavailable",
                    "refusing to remove a path outside the sandbox root",
                )
            try:
                shutil.rmtree(resolved)
            except OSError as exc:
                raise SandboxError("workspace_unavailable", f"cannot remove task dir: {exc}") from None

    # ------------------------------------------------------------------ #
    # Host environment / cwd
    # ------------------------------------------------------------------ #
    def _host_env(self, dirs: TaskDirs, extra: Mapping[str, str]) -> dict[str, str]:
        env: dict[str, str] = {
            "PATH": _fresh_path(),
            "HOME": str(dirs.workspace),
            "TMP": str(dirs.temp),
            "TEMP": str(dirs.temp),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
            "PYTHONUNBUFFERED": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        if sys.platform == "win32":
            # NOTE: do not set TMPDIR on Windows. msys/Git bash treats it as
            # /tmp and a Windows path breaks `/tmp` entirely (docs/121);
            # native tools use TEMP/TMP, which point at the per-task dir.
            env["USERPROFILE"] = str(dirs.workspace)
            env.update(_windows_os_env())
        else:
            env["TMPDIR"] = str(dirs.temp)
        if self.egress_proxy_url:
            env.update(_proxy_env(self.egress_proxy_url))
        env.update(extra)
        return env

    def _resolve_cwd(self, workspace: Path, cwd: str | os.PathLike[str] | None) -> Path:
        if cwd is None:
            return workspace
        try:
            raw = os.fspath(cwd)
        except TypeError:
            raise SandboxError("invalid_cwd", "cwd must be a path") from None
        if not isinstance(raw, str) or "\x00" in raw:
            raise SandboxError("invalid_cwd", "cwd must be a string path without NUL bytes")
        if not raw.strip():
            return workspace
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = workspace / candidate
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            raise SandboxError("invalid_cwd", f"cannot resolve cwd: {exc}") from None
        if not _is_within(resolved, workspace):
            raise SandboxError(
                "cwd_outside_workspace",
                f"cwd must stay inside the task workspace ({workspace})",
            )
        if resolved.exists():
            if not resolved.is_dir():
                raise SandboxError("invalid_cwd", f"cwd is not a directory: {resolved}")
        else:
            try:
                resolved.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError as exc:
                raise SandboxError("invalid_cwd", f"cannot create cwd: {exc}") from None
            resolved = resolved.resolve(strict=True)
            if not _is_within(resolved, workspace):
                raise SandboxError(
                    "cwd_outside_workspace",
                    f"cwd must stay inside the task workspace ({workspace})",
                )
        return resolved

    # ------------------------------------------------------------------ #
    # Host command runner
    # ------------------------------------------------------------------ #
    async def run_command(
        self,
        task_id: str,
        command: str,
        timeout_s: float | None = None,
        *,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> TaskCommandResult:
        """Run one shell command for ``task_id`` in the host-safe wrapper.

        The subprocess starts in the task workspace (or a validated subdirectory
        via ``cwd``), with a fresh allowlisted env, HOME/TMP redirected to the
        task dirs, and a hard timeout.  Never raises for refused input: policy
        and validation failures come back as ``blocked=True`` with an ``error``
        code.  Cancellation kills the process tree and re-raises.

        With ``backend="docker"`` the call is delegated to the Docker CLI
        (see :meth:`_run_container_command`).  See the module docstring for
        what host mode cannot enforce.
        """
        if self.backend == "docker":
            return await self._run_container_command(
                task_id, command, timeout_s, cwd=cwd, env=env
            )
        started = time.monotonic()
        label = task_id if isinstance(task_id, str) else repr(task_id)
        label = label[:200]
        command_text = command if isinstance(command, str) else ""
        timeout = 0.0
        dirs: TaskDirs | None = None

        def refused(code: str, detail: str) -> TaskCommandResult:
            return TaskCommandResult(
                task_id=label,
                command=command_text,
                backend="host",
                exit_code=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                blocked=True,
                error=code,
                detail=detail,
                timeout_s=timeout,
                cwd=str(dirs.workspace) if dirs else "",
                workspace=str(dirs.workspace) if dirs else "",
                temp_dir=str(dirs.temp) if dirs else "",
            )

        if not self.enabled:
            return refused(
                "sandbox_disabled",
                "sandbox is disabled; refusing to execute the command on the host",
            )
        try:
            timeout = _coerce_timeout(timeout_s, self.default_timeout_s)
            command = _validate_command(command)
            command_text = command
            tid = _validate_task_id(task_id)
            extra_env = _validate_extra_env(env)
            dirs = self.task_dirs(tid)
            workdir = self._resolve_cwd(dirs.workspace, cwd)
            child_env = self._host_env(dirs, extra_env)
            argv = _shell_argv(command)
        except SandboxError as exc:
            return refused(exc.code, str(exc))

        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = NO_WINDOW_BELOW_NORMAL
        else:
            kwargs["start_new_session"] = True

        proc: asyncio.subprocess.Process | None = None
        job: Any = None
        drains: list[asyncio.Task[None]] = []
        out_bag: list[Any] = ["", False]
        err_bag: list[Any] = ["", False]
        timed_out = False
        spawn_error = ""
        try:
            if sys.platform == "win32":
                # Create the job first, start the process suspended, attach it,
                # then resume: no descendant can escape the job by being forked
                # between create and assign (the race that leaks background
                # children).  If jobs are unavailable, fall back to taskkill.
                with contextlib.suppress(Exception):
                    from qsight.sandbox import winjob

                    job = winjob.make_job()
                if job is not None:
                    kwargs["creationflags"] = NO_WINDOW_BELOW_NORMAL | _CREATE_SUSPENDED
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=str(workdir),
                    env=child_env,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    limit=1 << 20,
                    **kwargs,
                )
            except (OSError, ValueError) as exc:
                spawn_error = f"{type(exc).__name__}: {exc}"

            if proc is not None:
                if sys.platform == "win32" and job is not None:
                    try:
                        assigned = job.assign(proc.pid)
                    except Exception:
                        assigned = False
                    if not assigned:
                        job.close()
                        job = None
                    if not _resume_windows_process(proc.pid):
                        spawn_error = "failed to resume the suspended command process"
                        await _terminate_tree(proc, job)
                if not spawn_error and proc.stdout is not None and proc.stderr is not None:
                    drains = [
                        asyncio.create_task(_drain(proc.stdout, self.max_output_bytes, out_bag)),
                        asyncio.create_task(_drain(proc.stderr, self.max_output_bytes, err_bag)),
                    ]
                elif not spawn_error:  # pragma: no cover - PIPE guarantees streams
                    spawn_error = "subprocess streams are unavailable"

                if not spawn_error:
                    deadline = time.monotonic() + timeout
                    while proc.returncode is None and time.monotonic() < deadline:
                        await asyncio.sleep(0.05)
                    if proc.returncode is None:
                        timed_out = True
                        await _terminate_tree(proc, job)
                        with contextlib.suppress(asyncio.TimeoutError):
                            await asyncio.wait_for(proc.wait(), timeout=5.0)

                    # Let pipes flush.  Background children can hold them open;
                    # in that case clean the whole tree, then give drains a
                    # last chance.
                    if drains:
                        _, pending = await asyncio.wait(drains, timeout=1.0)
                        if pending:
                            await _terminate_tree(proc, job)
                            await asyncio.wait(drains, timeout=1.5)

                    # One command == one clean slate: kill anything still
                    # lingering in this command's process group/job.
                    await _terminate_tree(proc, job)
        except asyncio.CancelledError:
            if proc is not None:
                with contextlib.suppress(Exception):
                    await asyncio.shield(_terminate_tree(proc, job))
            raise
        finally:
            if proc is not None:
                with contextlib.suppress(Exception):
                    await _terminate_tree(proc, job)
            for task in drains:
                task.cancel()
            if drains:
                await asyncio.gather(*drains, return_exceptions=True)
            if job is not None:
                with contextlib.suppress(Exception):
                    job.close()
            if proc is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(proc.wait(), timeout=5.0)

        elapsed_ms = int((time.monotonic() - started) * 1000)
        if spawn_error or proc is None:
            return TaskCommandResult(
                task_id=tid,
                command=command,
                backend="host",
                exit_code=None,
                duration_ms=elapsed_ms,
                error="spawn_failed",
                detail=spawn_error or "failed to start command",
                timeout_s=timeout,
                cwd=str(workdir),
                workspace=str(dirs.workspace),
                temp_dir=str(dirs.temp),
            )
        exit_code = proc.returncode if proc.returncode is not None else -9
        return TaskCommandResult(
            task_id=tid,
            command=command,
            backend="host",
            exit_code=exit_code,
            stdout=str(out_bag[0] or ""),
            stderr=str(err_bag[0] or ""),
            duration_ms=elapsed_ms,
            timed_out=timed_out,
            killed=timed_out,
            truncated=bool(out_bag[1] or err_bag[1]),
            blocked=False,
            error="timeout" if timed_out else "",
            timeout_s=timeout,
            cwd=str(workdir),
            workspace=str(dirs.workspace),
            temp_dir=str(dirs.temp),
        )

    # ------------------------------------------------------------------ #
    # Docker backend (opt-in: backend="docker" / QS_TASK_SANDBOX=docker)
    # ------------------------------------------------------------------ #
    async def _cleanup_container(self, docker: str, name: str) -> None:
        """Best-effort ``docker rm -f <name>``: SIGKILLs and removes the container.

        Safe (and cheap) to call when the container is already gone: ``docker
        rm -f`` of a missing container just exits non-zero.  Failures are
        swallowed so cleanup never masks the command result.
        """
        kwargs: dict[str, Any] = {"capture_output": True, "timeout": 15}
        if sys.platform == "win32":
            kwargs["creationflags"] = NO_WINDOW_BELOW_NORMAL
        try:
            await asyncio.to_thread(
                subprocess.run, [docker, "rm", "-f", name], **kwargs
            )
        except Exception as exc:  # noqa: BLE001 - cleanup is best effort
            log.debug("docker cleanup for %s failed: %s", name, exc)

    async def _run_container_command(
        self,
        task_id: str,
        command: str,
        timeout_s: float | None = None,
        *,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> TaskCommandResult:
        """Execute one command in a fresh Docker container for ``task_id``.

        The argv comes from :meth:`container_plan` (``--network none`` unless an
        explicit allowlist egress proxy is configured, hardened flags,
        workspace bind-mounted at ``/work``).  The ``docker`` CLI is spawned in
        the task workspace on the host, with a minimal client-only env.

        * missing ``docker`` executable -> ``blocked=True`` /
          ``error='docker_unavailable'`` (no host fallback);
        * timeout/cancellation -> ``docker rm -f <name>`` (kills the container),
          kill the CLI process tree, and on timeout ``timed_out=True``,
          ``killed=True``, ``error='timeout'``;
        * ``docker run`` exit code 125 -> ``error='container_start_failed'``
          with the last stderr line as ``detail`` (daemon missing, image not
          present, invalid daemon-side args, ...).  Docker does not distinguish
          this from a container command that itself exits 125; both are
          reported the same way (non-zero, not ok);
        * every exit path does a final best-effort ``docker rm -f <name>``.
        """
        started = time.monotonic()
        label = task_id if isinstance(task_id, str) else repr(task_id)
        label = label[:200]
        command_text = command if isinstance(command, str) else ""
        timeout = 0.0
        dirs: TaskDirs | None = None
        workdir: Path | None = None
        container_name = ""
        docker = ""

        def refused(code: str, detail: str) -> TaskCommandResult:
            return TaskCommandResult(
                task_id=label,
                command=command_text,
                backend="docker",
                exit_code=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                blocked=True,
                error=code,
                detail=detail,
                timeout_s=timeout,
                cwd=str(workdir or (dirs.workspace if dirs else "")),
                workspace=str(dirs.workspace) if dirs else "",
                temp_dir=str(dirs.temp) if dirs else "",
                container_name=container_name,
            )

        if not self.enabled:
            return refused(
                "sandbox_disabled",
                "sandbox is disabled; refusing to execute the command in Docker",
            )
        try:
            timeout = _coerce_timeout(timeout_s, self.default_timeout_s)
            command = _validate_command(command)
            command_text = command
            tid = _validate_task_id(task_id)
            extra_env = _validate_extra_env(env)
            found = shutil.which("docker")
            if not found:
                raise SandboxError(
                    "docker_unavailable",
                    "docker executable not found on PATH; install Docker or set "
                    "QS_TASK_SANDBOX=host",
                )
            docker = found
            dirs = self.task_dirs(tid)
            workdir = self._resolve_cwd(dirs.workspace, cwd)
            container_name = f"qsight-task-{tid[:48]}-{uuid.uuid4().hex[:8]}"
            plan = self.container_plan(
                tid, command, name=container_name, cwd=str(workdir), env=extra_env
            )
            argv = [docker, *plan.argv[1:]]
        except SandboxError as exc:
            return refused(exc.code, str(exc))
        assert dirs is not None and workdir is not None

        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = NO_WINDOW_BELOW_NORMAL
        else:
            kwargs["start_new_session"] = True

        proc: asyncio.subprocess.Process | None = None
        drains: list[asyncio.Task[None]] = []
        out_bag: list[Any] = ["", False]
        err_bag: list[Any] = ["", False]
        timed_out = False
        spawn_error = ""
        try:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=str(dirs.workspace),
                    env=_docker_cli_env(),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    limit=1 << 20,
                    **kwargs,
                )
            except (OSError, ValueError) as exc:
                spawn_error = f"{type(exc).__name__}: {exc}"

            if proc is not None:
                if proc.stdout is not None and proc.stderr is not None:
                    drains = [
                        asyncio.create_task(_drain(proc.stdout, self.max_output_bytes, out_bag)),
                        asyncio.create_task(_drain(proc.stderr, self.max_output_bytes, err_bag)),
                    ]
                elif not spawn_error:  # pragma: no cover - PIPE guarantees streams
                    spawn_error = "subprocess streams are unavailable"

                if not spawn_error:
                    deadline = time.monotonic() + timeout
                    while proc.returncode is None and time.monotonic() < deadline:
                        await asyncio.sleep(0.05)
                    if proc.returncode is None:
                        timed_out = True
                        # Remove (and thereby SIGKILL) the container first: killing
                        # only the CLI process can leave the container running.
                        await self._cleanup_container(docker, container_name)
                        await _terminate_tree(proc)
                        with contextlib.suppress(asyncio.TimeoutError):
                            await asyncio.wait_for(proc.wait(), timeout=5.0)

                    # Background processes in the container can hold the CLI's
                    # pipes open; clean the container, then give drains a last chance.
                    if drains:
                        _, pending = await asyncio.wait(drains, timeout=1.0)
                        if pending:
                            await self._cleanup_container(docker, container_name)
                            await _terminate_tree(proc)
                            await asyncio.wait(drains, timeout=1.5)
        except asyncio.CancelledError:
            if proc is not None:
                with contextlib.suppress(Exception):
                    await asyncio.shield(self._cleanup_container(docker, container_name))
                with contextlib.suppress(Exception):
                    await asyncio.shield(_terminate_tree(proc))
            raise
        finally:
            if proc is not None:
                with contextlib.suppress(Exception):
                    await self._cleanup_container(docker, container_name)
                with contextlib.suppress(Exception):
                    await _terminate_tree(proc)
            for task in drains:
                task.cancel()
            if drains:
                await asyncio.gather(*drains, return_exceptions=True)
            if proc is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(proc.wait(), timeout=5.0)

        elapsed_ms = int((time.monotonic() - started) * 1000)
        common: dict[str, Any] = {
            "task_id": tid,
            "command": command,
            "backend": "docker",
            "timeout_s": timeout,
            "cwd": str(workdir),
            "workspace": str(dirs.workspace),
            "temp_dir": str(dirs.temp),
            "container_name": container_name,
        }
        if spawn_error or proc is None:
            return TaskCommandResult(
                **common,
                exit_code=None,
                duration_ms=elapsed_ms,
                error="spawn_failed",
                detail=spawn_error or "failed to start command",
            )
        exit_code = proc.returncode if proc.returncode is not None else -9
        stderr = str(err_bag[0] or "")
        error = ""
        detail = ""
        if timed_out:
            error = "timeout"
        elif exit_code == 125:
            # docker run's documented "the container could not be started" status
            # (daemon unavailable, image missing, ...).  Surface it as a launch
            # failure rather than as the command's own exit code.
            error = "container_start_failed"
            lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
            detail = (
                lines[-1] if lines else "docker run exited with status 125"
            )[:1000]
        return TaskCommandResult(
            **common,
            exit_code=exit_code,
            stdout=str(out_bag[0] or ""),
            stderr=stderr,
            duration_ms=elapsed_ms,
            timed_out=timed_out,
            killed=timed_out,
            truncated=bool(out_bag[1] or err_bag[1]),
            blocked=False,
            error=error,
            detail=detail,
        )

    # ------------------------------------------------------------------ #
    # Container command builder (pure argv; executed by the docker backend)
    # ------------------------------------------------------------------ #
    def _container_network(
        self, network: str | None, proxy_url: str | None
    ) -> tuple[str, str | None, list[str]]:
        policy = self.egress_policy
        has_scope = bool(policy.hosts or policy.cidrs)
        notes: list[str] = []
        if network is None:
            if has_scope and proxy_url:
                chosen = "allowlist"
            else:
                chosen = "none"
                if has_scope:
                    notes.append(
                        "egress_policy allows some targets but no egress proxy is configured; "
                        "failing closed with --network none"
                    )
                else:
                    notes.append("egress_policy allows no targets; container runs with --network none")
        elif network in {"none", "allowlist"}:
            chosen = network
        else:
            raise SandboxError("invalid_network", "network must be None, 'none' or 'allowlist'")

        if chosen == "allowlist":
            if not has_scope:
                raise SandboxError(
                    "invalid_network",
                    "network='allowlist' requires a non-empty egress_policy allowlist",
                )
            if not proxy_url:
                raise SandboxError(
                    "invalid_network",
                    "network='allowlist' requires proxy_url or egress_proxy_url",
                )
            notes.append(
                "network='allowlist' uses Docker bridge networking plus an HTTP(S) proxy. "
                "Docker itself does not filter egress by host: the EgressPolicy allowlist is "
                "enforced only if the proxy applies the same policy AND direct egress is "
                "blocked at the network layer."
            )
            notes.append(
                "HTTP(S)_PROXY/ALL_PROXY are advisory; non-proxy-aware or raw-socket clients "
                "can bypass them. Use network='none' when egress must be impossible."
            )
            notes.append(
                "The proxy must listen on an address the container can reach; "
                "--add-host host.docker.internal:host-gateway is included for a host-local proxy."
            )
        else:
            if proxy_url:
                notes.append("proxy_url/egress_proxy_url is ignored because network='none'")
            notes.append("container runs with --network none; no network egress is possible")
            proxy_url = None
        return chosen, proxy_url, notes

    def _container_env(self, proxy_url: str | None, extra: Mapping[str, str]) -> dict[str, str]:
        env: dict[str, str] = {
            "HOME": "/work",
            "TMPDIR": "/task-tmp",
            "TEMP": "/task-tmp",
            "TMP": "/task-tmp",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
            "PYTHONUNBUFFERED": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        if proxy_url:
            env.update(_proxy_env(proxy_url))
        env.update(extra)
        return env

    def container_plan(
        self,
        task_id: str,
        command: str,
        *,
        image: str | None = None,
        network: str | None = None,
        proxy_url: str | None = None,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        name: str | None = None,
    ) -> ContainerPlan:
        """Build a hardened ``docker run`` argv for one task command.

        The task workspace is mounted at ``/work`` (writable, the only such
        bind mount) and the per-task temp dir at ``/task-tmp``; the container
        root is read-only, capabilities are dropped, and the default network
        mode is ``none``.  ``allowlist`` mode requires a non-empty egress
        policy plus a proxy URL: Docker cannot enforce a host allowlist by
        itself, so read ``ContainerPlan.notes`` before relying on it.

        The image is never pulled implicitly (``--pull=never``): pre-pull it
        before selecting the Docker backend.  Raises :class:`SandboxError`
        when disabled or when the requested network/cwd/env is not safe.
        Does not invoke Docker; :meth:`_run_container_command` executes it.
        """
        if not self.enabled:
            raise SandboxError(
                "sandbox_disabled", "sandbox is disabled; refusing to build a container command"
            )
        command = _validate_command(command)
        tid = _validate_task_id(task_id)
        extra = _validate_extra_env(env)
        dirs = self.task_dirs(tid)
        workdir = self._resolve_cwd(dirs.workspace, cwd)
        rel = workdir.relative_to(dirs.workspace)
        work_in_container = "/work" if str(rel) in ("", ".") else f"/work/{rel.as_posix()}"

        img = _validate_image(self.container_image if image is None else image)
        if name is None:
            cname = f"qsight-task-{tid[:48]}-{uuid.uuid4().hex[:8]}"
        else:
            cname = _validate_container_name(name)

        effective_proxy = self.egress_proxy_url if proxy_url is None else _clean_proxy_url(proxy_url)
        chosen_network, effective_proxy, notes = self._container_network(network, effective_proxy)
        child_env = self._container_env(effective_proxy, extra)

        argv: list[str] = [
            "docker", "run", "--rm", "--pull=never",
            "--name", cname,
            "--network", "none" if chosen_network == "none" else "bridge",
            "--memory", f"{self.container_memory_mb}m",
            "--memory-swap", f"{self.container_memory_mb}m",
            "--cpus", f"{self.container_cpus:g}",
            "--pids-limit", str(self.container_pids),
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "-v", f"{dirs.workspace}:/work:rw",
            "-v", f"{dirs.temp}:/task-tmp:rw",
            "-w", work_in_container,
            "--user", self.container_user,
        ]
        if chosen_network == "allowlist":
            argv += ["--add-host", "host.docker.internal:host-gateway"]
        for key, value in child_env.items():
            argv += ["-e", f"{key}={value}"]
        argv += [img, "sh", "-lc", command]
        return ContainerPlan(
            argv=tuple(argv), network=chosen_network, image=img, notes=tuple(notes)
        )

    def build_container_command(self, task_id: str, command: str, **kwargs: Any) -> list[str]:
        """Return only the Docker argv from :meth:`container_plan`."""
        return list(self.container_plan(task_id, command, **kwargs).argv)

    #: Alias for callers that look for a ``container_command`` builder.
    container_command = build_container_command


# --------------------------------------------------------------------------- #
# Module-level convenience API
# --------------------------------------------------------------------------- #
_DEFAULT_SANDBOX: TaskSandbox | None = None
_ENV_ENABLED = {"", "host", "on", "1", "true", "yes"}
_ENV_DOCKER = {"docker"}
_ENV_DISABLED = {"off", "disabled", "0", "false", "no", "none"}


def default_root() -> Path:
    """Default base directory: ``QS_TASK_SANDBOX_ROOT`` or a per-user temp dir."""
    configured = (os.environ.get("QS_TASK_SANDBOX_ROOT") or "").strip()
    if configured:
        return Path(configured).expanduser()
    base = Path(tempfile.gettempdir())
    name = _DEFAULT_ROOT_NAME
    getuid = getattr(os, "getuid", None)
    if callable(getuid):
        with contextlib.suppress(Exception):
            name = f"{name}-{getuid()}"
    return base / name


def _default_from_env() -> tuple[bool, str]:
    """Parse ``QS_TASK_SANDBOX`` into ``(enabled, backend)``.

    Enabled host values (and unset/empty, the default) select host mode;
    ``docker`` enables the Docker backend; disabled/unrecognised values leave
    the default sandbox disabled (fail closed).
    """
    raw = (os.environ.get("QS_TASK_SANDBOX") or "").strip().lower()
    if raw in _ENV_ENABLED:
        return True, "host"
    if raw in _ENV_DOCKER:
        return True, "docker"
    if raw not in _ENV_DISABLED:
        log.warning(
            "unrecognised QS_TASK_SANDBOX=%r; default task sandbox disabled (fail closed)", raw
        )
    return False, "host"


def _default_enabled_from_env() -> bool:
    return _default_from_env()[0]


def default_sandbox() -> TaskSandbox:
    """Return the lazily-created module-level sandbox (host mode, deny-all egress).

    Supply ``sandbox=...`` to :func:`run_command` when a task needs its own
    egress policy or root.  Use :func:`clear_default_sandbox` after changing
    ``QS_TASK_SANDBOX_ROOT`` or ``QS_TASK_SANDBOX`` (mainly for tests).

    ``QS_TASK_SANDBOX`` applies to this default sandbox only: unset/``host``
    enables the host wrapper; ``docker`` enables the Docker backend;
    ``off``/``disabled``/``0``/``false``/``none`` disables it (fail closed),
    as does any unrecognised value.
    """
    global _DEFAULT_SANDBOX
    if _DEFAULT_SANDBOX is None:
        enabled, backend = _default_from_env()
        _DEFAULT_SANDBOX = TaskSandbox(
            root=default_root(), enabled=enabled, backend=backend
        )
    return _DEFAULT_SANDBOX


def clear_default_sandbox() -> None:
    """Drop the cached module-level sandbox (it will be rebuilt on next use)."""
    global _DEFAULT_SANDBOX
    _DEFAULT_SANDBOX = None


async def run_command(
    task_id: str,
    command: str,
    timeout_s: float | None = None,
    *,
    sandbox: TaskSandbox | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> TaskCommandResult:
    """Run a command through a :class:`TaskSandbox` (default: module sandbox).

    Fails closed: if the chosen sandbox has ``enabled=False`` the result is a
    ``blocked=True`` / ``error='sandbox_disabled'`` record and no subprocess is
    started.  There is no raw-execution fallback.
    """
    chosen = sandbox if sandbox is not None else default_sandbox()
    return await chosen.run_command(task_id, command, timeout_s=timeout_s, cwd=cwd, env=env)
