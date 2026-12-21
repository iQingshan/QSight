# 178 · 外网可用后：真 bash + 真检索（两个被网络掩盖的缺陷已修）

## 一、探测结果（本机，curl 实测）

| 目标 | 结果 |
|---|---|
| `www.baidu.com` | **200**（0.3s） |
| `api.github.com/rate_limit` | **200**（1.8s） |
| `services.nvd.nist.gov`（NVD API） | **200**（4.1s） |
| `www.bing.com/search` | **302**（0.2s，跟随跳转可用） |
| `www.sogou.com/web` | **302** |
| `html.duckduckgo.com` | **000**（不可达） |
| `raw.githubusercontent.com` / `objects.githubusercontent.com` | 000 |
| 靶场 `10.0.100.58` / 目标网 `10.0.186.x` | **仍 Timeout**（VPN 未连） |

结论：**外网通、DDG 不通、靶场 VPN 仍不通**。

## 二、A1 补完：找到真 bash，翻译层退为兜底

之前假设"本机没有 bash"是错的 —— `where bash` 空是因为 **Git Bash 不在 PATH**，
但 `C:\Program Files\Git\bin\bash.exe` 一直在，实测 `bash -lc "ls -la /"` 正常。

落地：

1. `shellenv._find_bash()`：PATH → 常见安装位置（Git / scoop / choco）→ busybox，
   逐个 `bash -lc "echo ok"` **验证可用**才采用。
2. bash 模式下**逐命令实测**可用性（`command -v`）：`sed/awk/xxd/curl/openssl/grep` 全部可用
   （这些在 pwsh 模式下都不存在）。
3. **`python3` 垫片**：Git Bash 里没有 `python3`（实测 exit=49）。`wrap()` 现在把命令包成
   `. "<bashrc>"; <cmd>`，bashrc 里定义 `python3() { python "$@" }` 等
   （用 `BASH_ENV` 不行：`bash -lc` 是登录 shell，不读它）。
4. 顺手修掉一个副作用：早先测试在仓库根创建了一个名为 `%SystemDrive%` 的空目录，已删除。

实测（真 bash）：
```
$ ls -la . | head -3     → exit=0（真 bash 输出）
$ python3 -c "print(6*7)" → exit=0 → 42   （之前 exit=49）
$ pwd                     → /c/Users/...  ✓
```

## 三、P2-3 补完：web_search 换成可达源

原实现只用 DuckDuckGo（本机 000 不可达）→ 全库 `exploit_search` 25 次 22 次失败。
现在按**实测可达性**排序，逐个降级：

```
NVD（services.nvd.nist.gov，结构化 CVE）→ Bing（HTML，跟随 302）→ GitHub API（PoC 仓库）→ DDG（兜底）
```

实测：
```
web_search("CVE-2021-41773 apache path traversal")
  → [NVD] CVE-2021-41773（path traversal in 2.4.49）+ CVE-2021-42013   ✓ 真实命中
web_search("smb signing disabled exploit")
  → Bing 3 条结果（跟随了 302）                                        ✓
web_fetch("https://example.com") → 200 · 171 字符 + 正文               ✓
```
失败时仍按 docs/173 的规则：写「web_search 不可用」事实 + 计死工具，防盲目重试。

## 四、靶场仍未通（唯一剩下的阻塞）

```
10.0.100.58:80 / 10.0.186.80:80 / 10.0.186.81:80 → TimeoutError
```

所以题目还跑不了。VPN 一连上，`python tmp/reattach16.py` 一条命令就能接管继续跑
（不关闭任何题；之前的 token 409 也需要换新 token 才能刷掉）。

## 五、验证

```
tests/test_log_audit_177.py   14 passed（bash 模式断言已按"注入垫片"更新）
tests/test_toolkit.py / test_structure.py  全绿
tmp/verify_bash_177.py   三条命令全 exit=0（含 python3 垫片）
tmp/verify_web_178.py    NVD/Bing/web_fetch 全部真实命中
```

全量结果见本轮最后一次全量（其余失败项仍是既有的夹具/文案差）。
