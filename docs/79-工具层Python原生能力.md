# 79 - 工具层：发挥 Python 优势的 12 个原生能力 + 注册表收口

> 出发点：QSight 是 Python 实现，但工具层一直按"HTTP 请求 + 启子进程"的思路长，
> **Python 生态里那些不需要外部二进制的独门能力一直没用上**（DNS、TLS、JWT、hash、
> 压缩包、HTML 结构、SMB/LDAP、PE/ELF）。这一轮补上，并且把"注册三处手工同步"这个坑收掉。

## 1. 工具层盘点（改之前）

- 40 个 worker 工具，其中 **功能主体是 `http_request`**（实测 92%~97% 的调用）；
- 其余是"编排类"（事实/资产/漏洞/凭据/技能/审批）与"四件套"（`http_scan`/`sqlmap_scan`/`tcp_probe`/`browse`）；
- 协议层只有 HTTP / 裸 TCP / WebSocket / GraphQL；**没有 DNS、TLS、SMB、LDAP**；
- 凭据与编码层几乎没有：拿到一串 base64 / 一个 JWT / 一个 hash / 一个加密压缩包，
  只能靠 `bash` 手搓 python 一行（模型得先写对代码，再解释，再等结果）；
- 工程上：工具实现（`build_worker_tools`）、worker 白名单（`T_WORKER`）、
  意图触发词（`TOOL_HINTS`）**三处手工同步**——历史上漏过 6 个（实现了但 worker 拿不到）。

## 2. 新工具箱（`qsight/core/toolkit.py`）

12 个工具，全部在进程内跑，全部走范围校验 + 留痕：

| 工具 | 依赖（已装） | 解决什么 | 为什么是 Python 的优势 |
| --- | --- | --- | --- |
| `port_scan` | `asyncio` | 端口 + banner，几百端口秒级 | 原生协程，不用起 nmap；`asyncio.open_connection` 直接拿 banner |
| `dns_recon` | `dnspython` | A/AAAA/MX/NS/TXT/AXFR + 子域并发 | 纯 Python DNS 客户端，AXFR 也是一次函数调用 |
| `tls_inspect` | `ssl` + `cryptography` | 证书主体/SAN/有效期/算法 + 逐版本试探 | 标准库 `ssl` 能拿到 DER，`cryptography` 解析证书 |
| `jwt_tool` | `PyJWT` | 解析/`alg=none` 变体/HMAC 字典爆破/重签 | 一次 `decode` 就是一次密钥校验，爆破循环在进程内 |
| `hash_crack` | `hashlib` + `pycryptodome` | 识别长度→候选算法→字典/数字暴力 | 纯 hashlib，无需 hashcat；NTLM 走 `Crypto.Hash.MD4` |
| `archive_crack` | `zipfile`/`tarfile` | 列内容 + 字典/数字试口令 | 标准库直接读带密码 zip |
| `html_extract` | `beautifulsoup4`/`lxml` | 表单/隐藏字段/注释/内联脚本/meta/邮箱/路径 | bs4 一把梭，比正则稳 |
| `decode_blob` | `base64`/`zlib`/`gzip`/`bz2`/`codecs` | 多层解码：base64/32/85、hex、url、实体、`\x`、gzip | 标准库全齐，链式套娃 |
| `grep_file` | `re` | 在工作区里搜正则，只回命中行 | 替代"读 64KB 全文塞上下文" |
| `smb_enum` | `impacket` | 空会话/共享/系统信息 | impacket 是纯 Python SMB 协议栈（Kali 上也是它） |
| `ldap_search` | `ldap3` | 匿名绑定 + RootDSE + 目录枚举 | 纯 Python LDAP 客户端，AD 信息收集入口 |
| `bin_inspect` | `pefile` + 手工 ELF | 架构/入口/节区/敏感导入 API/字符串 | pefile 解析 PE；ELF 用 `struct` 手搓，零依赖 |

**为什么都不进 core**：它们不是每一步都用得上的东西。靠 `TOOL_HINTS` 词面触发，
意图里出现"端口/DNS/JWT/hash/压缩包/表单/共享/二进制/解码/grep"才带上。
实测：52 个工具的实现，但**单条意图只带 21~24 个**，常驻成本和改之前基本持平。

## 3. 注册表收口：三处同步 → 一处声明

`toolkit.SPECS` 是唯一来源：

```python
Spec("jwt_tool", "JWT：解析结构/过期时间、造 alg=none 变体、HMAC 弱密钥字典爆破…",
     JwtArgs, jwt_tool, read_only=True,
     hints=("jwt", "token", "令牌", "alg", "签名", "bearer"))
```

- `core/tools.py` 遍历 `SPECS` 注册（`_bind` 注入 ctx）；
- `core/agents.py` 用 `*toolkit.names()` 拼白名单、`TOOL_HINTS.update(toolkit.hints())`；
- 新增工具只需要写一个函数 + 一行 `Spec`，三处自动一致。

**自检脚本立刻抓到一个真 bug**：`record_experience`（写经验库）从来没进过 `TOOL_HINTS`，
也就是说 **worker 永远拿不到它** —— 经验只读不写，"沉淀"这条闭环一直是断的。
这类问题肉眼看不出来，`tools/tool_surface_check.py` 一跑就现形：

```
[WARN] 没有意图触发词（永远带不上）：['record_experience']
```

## 4. 成本账（同一张表算的，不是估的）

```
实现 52 个 / 白名单 52 个 / 核心必留 20 个
全量 schema：28,164 字符 ≈ 9,388 token
  意图「对目标做信息收集」→ 22 个工具 / 9,538 字符 ≈ 3,179 token
  意图「sql 注入 报错」   → 23 个工具 / 11,884 字符 ≈ 3,961 token
  意图「扫端口 banner」    → 23 个工具 / 11,488 字符 ≈ 3,829 token
  意图「jwt 破解」        → 21 个工具 / 9,563 字符 ≈ 3,187 token
  意图「看二进制样本」     → 21 个工具 / 9,151 字符 ≈ 3,050 token
```

新增 12 个工具后，单意图 schema 只涨了约 0.1~0.3k token（因为裁剪在起作用），
同时把 `http_request` 的参数描述压掉了 ~100 字符、`sqlmap_scan` 那类长描述保持原样。

## 5. 用它们能省掉的"手搓步骤"

| 场景 | 改之前 | 改之后 |
| --- | --- | --- |
| 拿到 `ZmxhZ3thYmN9` | `bash` 里写 `python -c "import base64..."` 再读输出 | `decode_blob(data=...)` 一行，还能自动套多层 |
| 扫 1000 个端口 | `tcp_probe` × N（每步一次模型调用） | `port_scan(ports="1-1000")` 一次调用，带 banner |
| 读 64KB 源码找关键字 | `read_file` 全量进上下文 | `grep_file(pattern=...)` 只回命中行 |
| 一个 JWT | 手工 base64 拆、猜弱密钥 | `jwt_tool(mode=analyze/crack)` |
| 6 位数字压缩包 | `bash` + zipfile 脚本 | `archive_crack(digits=6)` |
| 内网 445 端口 | 只能 `tcp_probe` 看 banner | `smb_enum` 列共享、看主机名/域 |

## 6. 验证

```
python -m pytest -q                     226 passed（新增 28 条 tests/test_toolkit.py）
python tools/capability_regression.py   17/17 通过（新增 6 项工具箱能力）
python tools/tool_surface_check.py      三处对账通过（52/52/52）
python tools/security_audit.py          13/13 无高危
```

测试覆盖的边界：

- **范围外必须被拦**：`dns_recon` 对未授权域名返回 `ERROR`（这条本身就是策略生效的证据）；
- **失败不炸**：SMB/LDAP 打不通的端口、TLS 打到明文端口、非法正则、不存在的路径，
  全部返回可读结论而不是抛异常；
- **成功路径**：本地 TLS 自签服务（`cryptography` 现生成证书）验证证书解析；
  本地 HTTP 服务验证 `html_extract`/`port_scan`；PyJWT 往返验证 `sign` 模式；
  带密码 zip 用 `zipfile` 现造。

## 7. 输出体量计量（`tool_io`）：上下文成本第一次可测

这一项是上面所有"省 token"讨论的前提：**不测就不知道谁在吃上下文**。

**两层成本模型**（现在两层都有硬数据）：

| 层 | 什么时候付 | 数据来源 | 报表 |
| --- | --- | --- | --- |
| **schema**（工具名+描述+参数） | 每一步都付 | `tools/tool_surface_check.py` 序列化算 | 全量 9,388 token；裁剪后 3.0~4.0k |
| **输出**（工具返回的字符串） | 只在调用时付 | `tool_io` 表（每次调用记一行） | `tools/tool_health.py` |

**怎么采的**：`build_worker_tools` / `build_planner_tools` 返回前统一套一层
`_instrument()`——它在 `await` 原协程后拿返回值，把 `len(text)` 写进 `tool_io`。
对 52 个工具**零侵入**、并发安全（独立表，不抢 tool_runs），且写失败不影响工具返回。
字段：`out_chars / out_lines / ms / spill / role / intent_id`。

**真机实测**（一次真实任务，服务在跑，模型自己选了新工具 `html_extract`）：

```
合计 6 次调用 / 799 字符 ≈ 266 token
| 工具 | 调用 | 总字符 | 占比 | 平均 | 中位 | 最大 | 平均行数 |
| http_request  | 1 | 613 | 77% | 613 | 613 | 613 | 19 |
| html_extract  | 1 | 101 | 13% | 101 | 101 | 101 |  5 |
| submit_flag   | 1 |  37 |  5% |  37 |  37 |  37 |  1 |
| insert_assets | 1 |  24 |  3% |  24 |  24 |  24 |  1 |
| record_fact   | 2 |  24 |  3% |  12 |  12 |  12 |  1 |
```

**报表直接给判断依据**（schema 与输出对照，两种动作完全不冲突）：

```
| 工具 | schema 字符 | 调用 | 平均输出 | 判断依据 |
| http_request | 1,459 | 1 | 613 | — |
| html_extract |   492 | 1 | 101 | schema 偏重 → 削描述 |
| probe_many   |   984 | 1 | 348 | — |
```

规则很简单也很客观：

- **输出 ≫ schema**（比如 http_request 平均 3.5k 字符）→ 改返回格式（摘要优先、spill 到文件），
  削描述没用；
- **schema ≫ 输出**（比如某些从未产生大量输出的工具）→ 削描述或合并进别的工具，
  因为它的成本是"每步都付"的；
- 两者都小 → 不动。

**API**：`GET /api/tool-health` 的 `tool_io` 字段直接给出上面两张表的数据
（`items[].chars / avg_chars / median_chars / max_chars / share / token_est / spills`），
前端与自建看板都能直接用。

## 8. 工具层还差什么（下一步候选）

| 方向 | 依赖 | 说明 |
| --- | --- | --- |
| 7z/rar | `py7zr`/`rarfile` | 现在只支持 zip/tar，其它格式让模型走外部工具 |
| Kerberos / AS-REP roasting | `impacket` | impacket 已装，`GetNPUsers`/`GetUserSPNs` 都是几十行封装 |
| 宏/文档样本 | `oletools` | 未装；装上就能做 Office 宏与 OLE 结构分析 |
| 流量包分析 | `scapy` | 未装；pcap 类任务目前只能靠 bash + tshark |
| HTTP/2 与走私探测 | `h2` | 未装；CL/TE 冲突检测需要手写帧 |

## 9. 改动文件

- 新增：`qsight/core/toolkit.py`（12 个工具 + SPECS 注册表）、
  `tests/test_toolkit.py`（28 条）、`tests/test_tool_io.py`（4 条）、
  `tools/tool_surface_check.py`
- 修改：`qsight/core/tools.py`（`_instrument()` 输出计量、遍历 SPECS 注册、
  `http_request` 描述瘦身）、`qsight/db/store.py`（`tool_io` 表 +
  `record_tool_io`/`tool_io_stats`）、`qsight/core/agents.py`（白名单并入工具箱、
  `record_experience` 补触发词）、`qsight/api/routes/observability.py`
  （`/api/tool-health` 带 `tool_io`）、`qsight/api/routes/tools_api.py`（目录含工具箱）、
  `tools/capability_regression.py`（+6 项）、`tools/tool_health.py`（输出体量 + 成本对照）
