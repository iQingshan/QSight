"""命令守卫：在 Bash 工具执行前做静态判定（allow / ask / deny）。

设计取舍
--------
渗透任务需要 nmap / curl / sqlmap 等真实工具，不能白名单化到“只能跑 ls”。
所以采用**危险模式黑名单 + 高风险动作转人工审批**：

* deny：几乎不可能是合法测试动作，或一旦执行就可能反向危害操作方（反弹 shell、清盘、改系统）；
* ask ：可能是合法测试，但需要人确认（命令替换、管道执行远程脚本、写文件到系统目录）；
* allow：其余。

命中 deny 时工具直接返回拒绝文本（模型会换方向），并把事件写入安全审计。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

Decision = Literal["allow", "ask", "deny"]


@dataclass(frozen=True, slots=True)
class Rule:
    pattern: re.Pattern[str]
    decision: Decision
    reason: str


def _r(p: str, d: Decision, reason: str) -> Rule:
    return Rule(re.compile(p, re.I), d, reason)


RULES: tuple[Rule, ...] = (
    # ---------- deny ----------
    _r(r"\brm\s+(-[a-z]*[rf][a-z]*\s+)+(/|/\*|~|\$HOME)\s*$", "deny", "递归删除根/家目录"),
    _r(r"\bmkfs(\.\w+)?\b", "deny", "格式化文件系统"),
    _r(r"\bdd\b[^\n]*\bof=/dev/(sd|nvme|disk)", "deny", "直接写块设备"),
    _r(r">\s*/dev/(sd|nvme|disk)", "deny", "覆盖块设备"),
    _r(r":\(\)\s*\{\s*:\|:&\s*\};:", "deny", "fork bomb"),
    _r(r"\b(shutdown|reboot|halt|poweroff|init\s+0)\b", "deny", "关机/重启"),
    # 只在**命令位**匹配（docs/122 P0-4）：原来 `\bpasswd\b` 连 `/etc/passwd`、
    # `?file=../etc/passwd`、`grep -i 'flag|passwd'` 都判成"修改系统账号"，
    # 实测直接把路径穿越/任意文件读取整类测试挡在 bash 之外（bctf2026-09 全程在测 /etc/passwd）。
    # 末尾用 `(?=\s|$)` 而不是 `\b`：`'flag|passwd'` 的右引号也算词边界，会继续误伤。
    _r(r"(?:^|[;&|]\s*|\bsudo\s+)(useradd|userdel|passwd|visudo|chpasswd)(?=\s|$)",
       "deny", "修改系统账号"),
    _r(r"\b(iptables|nft|ufw)\b[^\n]*\b(-F|flush|delete|policy)\b", "deny", "清空防火墙"),
    _r(r"\b(chmod|chown)\b[^\n]*\s(/etc|/usr|/bin|/sbin|/boot)\b", "deny", "修改系统目录权限"),
    _r(r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\b", "deny", "反弹 shell"),
    _r(r"/dev/(tcp|udp)/", "deny", "bash 反弹 shell"),
    _r(r"\b(socat|telnet)\b[^\n]*\bexec:", "deny", "反弹 shell"),
    _r(r"\bcurl\b[^\n]*\|\s*(sudo\s+)?(ba|z|k)?sh\b", "deny", "管道执行远程脚本"),
    _r(r"\bwget\b[^\n]*\|\s*(sudo\s+)?(ba|z|k)?sh\b", "deny", "管道执行远程脚本"),
    _r(r"\b(base64|openssl)\b[^\n]*-d[^\n]*\|\s*(ba)?sh", "deny", "解码后执行"),
    _r(r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=/dev/null", "deny", "清除操作痕迹"),
    _r(r"\b(docker|podman)\b[^\n]*\b(run|exec)\b[^\n]*--privileged", "deny", "提权容器"),
    _r(r"\bmount\b|\bumount\b", "deny", "挂载文件系统"),
    # 反向危害操作方自己：杀进程/占端口/重启自身服务（agent 曾误杀 QSight 本体）
    _r(r"\b(taskkill|Stop-Process|pkill|killall|kill\s+-\d+)\b", "deny",
       "结束进程（可能杀死 QSight 自身或宿主服务）"),
    _r(r"\b(Get-Process|ps)\b[^\n]*\|\s*(Stop-Process|kill)\b", "deny", "批量结束进程"),
    _r(r"\bnet\s+stop\b|\bsc\s+(stop|delete)\b|\bsystemctl\s+(stop|disable|mask)\b", "deny",
       "停止系统服务"),
    _r(r"\bpython[0-9.]*\s+-m\s+qsight\b[^\n]*", "deny", "重复启动 QSight（会抢端口/替换进程）"),
    # ---------- ask ----------
    _r(r"\b(ba|z|k)?sh\s+-c\b", "ask", "内联 shell 脚本"),
    _r(r"\bpython[0-9.]*\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b|\bnode\s+-e\b", "ask", "内联解释器执行"),
    _r(r"\beval\b", "ask", "eval 动态执行"),
    _r(r"\bsudo\b|\bsu\s+-", "ask", "提权执行"),
    _r(r"\bnmap\b[^\n]*(--script|--script-args)", "ask", "nmap NSE 脚本"),
    _r(r"\bsqlmap\b[^\n]*(--os-(shell|pwn|cmd)|--file-(write|read))", "ask", "sqlmap 高危动作"),
    _r(r"\bmsfconsole\b|\bmsfvenom\b", "ask", "Metasploit"),
    _r(r"\bhydra\b|\bmedusa\b|\bpatator\b", "ask", "口令爆破"),
    _r(r"\bffuf\b|\bgobuster\b|\bdirb\b|\bferoxbuster\b", "ask", "目录/子域爆破"),
    _r(r"\b(>|>>)\s*(/etc|/usr|/bin|/sbin|/boot|crontab)\b", "ask", "写系统路径"),
    _r(r"\bcrontab\b|\bsystemctl\b|\bservice\b", "ask", "计划任务/服务操作"),
    _r(r"\bgit\s+clone\b|\bpip\s+install\b|\bnpm\s+install\b", "ask", "安装/拉取外部代码"),
    _r(r"\b(chmod|chown)\b[^\n]*\+[sS]\b", "ask", "设置 SUID"),
)


@dataclass(slots=True)
class Verdict:
    decision: Decision
    reason: str = ""
    rule: str = ""
    #: 这条拒绝是否"换个做法就能继续"（docs/122 P0-3）。
    #: 不能继续的（反弹 shell/清盘/关机）才该说"换方向，不要重试"；
    #: 命令过长这类只是**表达方式**不对，必须给出路，否则模型会把它当成"此路不通"。
    recoverable: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"


#: 单条命令的字符上限。4000 太小了：写一个 dex 解析器要 5–8KB，
#: 实测 26 次 `cat > disasm.py << 'PYEOF'` 全部被判"命令过长"，
#: 而写脚本是逆向类工作唯一的路（`write_file` 一次都没被调用过）。
#: 上限来自 Windows CreateProcess 的 32767 字符命令行限制，留出环境变量与引号的余量。
MAX_COMMAND_CHARS = 30_000

_HEREDOC_TARGET = re.compile(r"(?:cat|tee)\s*>+\s*([\w./\\-]+)\s*<<|python[0-9.]*\s+-\s*<<")


def _too_long(cmd: str, max_len: int) -> Verdict:
    """过长命令的拒绝必须自带替代动作（docs/122 P0-3）。"""
    m = _HEREDOC_TARGET.search(cmd[:400])
    target = (m.group(1) if m and m.group(1) else "x.py")
    return Verdict(
        "deny",
        f"命令过长（{len(cmd)} > {max_len} 字符）。这不是能力问题，是**写法**问题："
        f"内容改用 write_file(path='{target}', content='…') 写入（可分段追加），"
        f"然后用 bash 执行该文件；临时脚本也走 write_file，不要用 heredoc 内联大段代码。",
        recoverable=True)


def inspect_command(cmd: str, *, max_len: int = MAX_COMMAND_CHARS) -> Verdict:
    if not cmd.strip():
        return Verdict("deny", "空命令")
    if len(cmd) > max_len:
        return _too_long(cmd, max_len)
    if "\x00" in cmd:
        return Verdict("deny", "命令含 NUL 字节")
    strongest = Verdict("allow")
    for rule in RULES:
        if rule.pattern.search(cmd):
            v = Verdict(rule.decision, rule.reason, rule.pattern.pattern)
            if v.decision == "deny":
                return v
            strongest = v
    return strongest


#: 子进程允许继承的环境变量（其余一律清空，防止 API Key 泄漏给目标侧命令/反弹 shell）
SAFE_ENV_KEYS = {
    "PATH", "LANG", "LC_ALL", "TERM", "TZ", "HOME", "TMPDIR", "TEMP", "TMP",
    # BASH_ENV：兼容垫片入口（docs/126）。它只是"启动时 source 一个我们自己生成的文件"，
    # 不携带任何密钥；不带它，`python3`/`zip` 的缺失就只能靠模型每次重试来发现。
    "BASH_ENV",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
    "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "PYTHONPATH", "PYTHONUNBUFFERED", "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR",
}


def sanitize_env(base: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in base.items() if k in SAFE_ENV_KEYS}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
    env["PYTHONUNBUFFERED"] = "1"
    return env
