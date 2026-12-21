"""命令超时分级（docs/114 闸 3 / docs/117）。

一刀切 120 秒对两类命令都不合适：

* `grep -rl` / `find` 这类**递归扫描**：45 秒还没结果，说明范围就是错的
  （扫到 node_modules、或该加 `--include`/`-maxdepth`/`-m 1`），
  让它跑 20 分钟只会把磁盘 IO 打满（实测两个 grep 各烧 3579 秒 CPU、磁盘队列 233）。
* `curl` 下载 / `jadx` 反编译 / `nmap` 扫描：这些本来就慢，给 120 秒是误杀。

所以按命令特征给值，最后再被 `tool_timeout_s` 夹住（模型也可以显式传更小的值）。
"""

from __future__ import annotations

import re

#: 命令特征 → 超时秒数。顺序敏感：先匹配先返回。
RULES: tuple[tuple[str, int], ...] = (
    # 递归扫描：超时就是范围错
    (r"\b(grep\s+-[A-Za-z]*[rR]|\brg\b|\bfind\b|\bdu\s+-|\bls\s+-[A-Za-z]*R)",
     45),
    # 解包 / 反编译：正常就慢
    (r"\b(unzip|7z|unrar|jadx|apktool|baksmali|smali|dex2jar|tar\b)",
     180),
    # 下载
    (r"\b(curl|wget|aria2c|scp|sftp|rsync)\b",
     300),
    # 扫描器
    (r"\b(nmap|masscan|sqlmap|ffuf|gobuster|dirb|dirsearch|nikto|hydra|nuclei)\b",
     180),
    # 不该长驻的服务（`nc -lvnp` 的 `-l` 后面还跟 `vnp`，不能写死 `-[lv]`）
    (r"\b(nc\s+-[A-Za-z]*|ncat|socat|http\.server|httpd|flask\s+run)",
     60),
)

#: 默认（= 原来的 tool_timeout_s）
DEFAULT = 120

_COMPILED = tuple((re.compile(p, re.I), s) for p, s in RULES)


def timeout_for(command: str, *, default: int = DEFAULT, cap: int = 0) -> int:
    """按命令特征给出超时秒数。

    * `default <= 0` → 返回 0，表示"调用方明确不限时"（原样表达，不擅自改成 1 秒）；
    * `cap > 0` → 只能把值**压小**，不能抬高（调用方传 3 秒就是 3 秒）。
    """
    if default <= 0:
        return 0
    cmd = str(command or "")
    sec = int(default)
    if cmd:
        for pat, val in _COMPILED:
            if pat.search(cmd):
                sec = val
                break
    if cap and cap > 0:
        sec = min(sec, int(cap))
    return max(1, sec)


def is_recursive_scan(command: str) -> bool:
    """是不是"递归扫描文件树"那一类（用于给更具体的超时提示）。"""
    return bool(_COMPILED[0][0].search(str(command or "")))


def killed_hint(command: str, sec: int) -> str:
    """超时被杀后给模型看的事实 + 出路（不是指责，是给方法）。"""
    base = f"[command killed: 超过 {sec}s 未完成]"
    if is_recursive_scan(command):
        return (base + " 递归扫描类命令超时，几乎总是因为范围太大。\n"
                "换法：① 缩小根目录（你已经知道目标在哪儿就直奔它）"
                "② `grep --include='*.java' -m 1` / `find . -maxdepth 3` "
                "③ 已抓到的大文件用 `traffic_search` / `fetch_output` 里的原文，而不是再扫一遍磁盘。")
    return (base + " 这条命令没在预算内完成。\n"
            "换法：缩小输入、加 `-q`/`--no-progress` 之类的静默参数、分批跑，"
            "或改用更直接的入口（已抓到的响应 / 已下载的文件）。")
