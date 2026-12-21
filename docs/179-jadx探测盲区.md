# 179 · jadx 为什么被报"不可用"——探测盲区，不是工具缺失

## 一、真相

```
tools/bin/jadx.bat --version   → 1.5.7         ✅ 可执行
tools/bin/jre/bin/java.exe -version → Java 25  ✅ 自带 JRE
```

**jadx 一直是好的**。上一轮 `capability_probe` 报「不可用 wget、nc、r2、jadx」，
原因只有一个：**探测器只查系统 PATH**，而 `tools/bin` 从来没进过 PATH。

链路：

```
shellenv._find("jadx") → shutil.which("jadx") → 系统 PATH 里没有 → "" → 判"不可用"
bash_run 的 env → sanitize_env(os.environ) → PATH 里同样没有 tools/bin
                 → 即使模型写 `jadx ...` 也会 exit=127
```

所以这是**双重盲区**：探测说没有、执行也确实调不到。工具在盘上躺着。

## 二、修法（通用，不是给 jadx 打补丁）

1. `shellenv.EXTRA_BIN`：把**项目自带工具目录**（`tools/bin`、`tools/bin/jre/bin`）列为
   额外搜索根；`_find()` 与探测子进程的 PATH 都带上它们。
2. `env_path_prefix()`：暴露给执行层；`bash_run` 把这段前置进 `base_env["PATH"]`
   （所以 pwsh / cmd / bash 三种模式都能找到）。
3. bash 启动垫片里也注入 PATH：
   ```sh
   export PATH="/c/.../tools/bin:/c/.../tools/bin/jre/bin:$PATH"
   ```
   这样 `which jadx` / `which java` 在 bash 里直接可见。
4. 新增 `tools/bin/jadx`（POSIX 包装脚本，`exec jre/bin/java.exe -cp ... jadx.cli.JadxCLI "$@"`）
   —— Git Bash 里可以直接 `jadx -d out app.apk`，不用记 `java -cp` 那一串。

## 三、实测

```
$ jadx --version            → exit=0 · 1.5.7
$ which jadx java           → .../tools/bin/jadx 、 .../tools/bin/jre/bin/java
$ java -version 2>&1|head-2 → exit=0 · Java 25
$ jadx -d /tmp/jadx_out tools/bin/lib/jadx-gui-1.5.7-all.jar
                            → exit=0（76s，真解析了一个 80MB 的 jar）
```

探测结果也随之改变：

```
shell = bash
可用 17 个命令：ls cat head tail grep wc find sed awk xxd strings file curl python jadx …
不可用：wget、nc、r2
```

## 四、为什么这条值得单独记一笔

`tools/bin` 里放着的东西（jadx + JRE）是**唯一能处理 APK/DEX 的工具链**，
而移动/逆向类题（f2 系列、c 系列）全都需要它。探测漏掉它，等于：

* worker 拿到 `apk_inspect` 之外就没有反编译能力；
* 模型在 prompt 里被告知"jadx 不可用"，于是**再也不会尝试**；
* 实际能力在盘上，行为上却等于没有 —— 与 docs/176 结论一（契约不一致）同源。

同类风险清单（值得下次一起查）：
* `tools/bin` 里以后新增任何二进制 → 自动被 `EXTRA_BIN` 覆盖 ✅（已通用）
* `QS_SANDBOX_*` 容器模式下的 PATH 是否同样注入（本轮只覆盖本机 local 后端）
* `r2` / `nc` 确实不存在 → 探测如实报"不可用"，模型应改用 `tcp_probe` / `session_*`

## 五、验证

```
tests/test_tools_path_179.py   5 passed
  · EXTRA_BIN 含 tools/bin 与 jre/bin
  · jadx 被探测为 True，且 capability_fact 不再把它列进"不可用"
  · jadx --version 通过 wrap() 真的跑出 1.5.x
  · bashrc 注入 PATH 且保留 python3 垫片
```
