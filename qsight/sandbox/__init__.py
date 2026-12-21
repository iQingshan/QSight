"""沙箱执行层：agent 的每条命令都在受控环境里跑。

三种后端
--------
* ``local``  —— 开发机直接跑（超时 + 进程树击杀 + 输出上限 + 环境清洗）。**不安全**，仅本地。
* ``docker`` —— 容器隔离（推荐）：只读根文件系统、drop ALL caps、no-new-privileges、
               内存/CPU/PID 限额、工作区挂载、网络模式可配。
* ``auto``   —— 有 docker 用 docker，否则回落 local 并告警。

生产建议：rootless Docker / Podman + gVisor（runsc）或 Firecracker；``local`` 只用于开发。
"""

from __future__ import annotations

from .base import DockerSandbox, LocalSandbox, Sandbox, SandboxResult, build_sandbox

#: `LocalSandbox` / `DockerSandbox` 必须一起导出：
#: `core/tools.py` 的 bash 工具写的是 `from qsight.sandbox import LocalSandbox`。
#: 缺了它 → ImportError → **bash 工具整条不可用**，而 heapdump 提取、jadx 反编译、
#: 离线 strings 全都走 bash。实测因此让一整轮 Android 题与 Spring Boot 题空转。
__all__ = ["Sandbox", "SandboxResult", "LocalSandbox", "DockerSandbox", "build_sandbox"]

