# docs/158 — round5 复盘：回合都在哪里烧掉的

数据来源：`data/qsight.db`（8082 次 LLM 调用、5810 次工具调用、833 条意图、16 道题）
+ `data/checkpoints.db` + arena state。**全部是客观计数，不含题型猜测。**

## 0. 总账

| 指标 | 数值 |
| --- | --- |
| LLM 调用 | 8082 次，p50 8.6s / p75 13.3s / p95 24.9s / p99 36.7s / max 120s |
| prompt tokens | **9950 万**（单次平均 12.3k），completion 197 万 |
| 纯模型时间 | **1425 分钟（23.7 h）**，平均并发 9.9 → 墙钟 ≈ 2.4 h |
| 工具调用 | 5810 次：`http_request` 2956 / `bash` 2315 / `probe_many` 166 / `discover_endpoints` 64 / `harvest_frontend` 18 |
| 解出 | 6 道：4 / 7 / 10 / 13 / 21 / 26 分钟 —— **单题平均达标，问题在没解出的那些在烧什么** |

## 1. 最大的黑洞：同族回访（换文件名被当成换方向）

意图数 / 路径族（`exploration_nodes.kind='intent'` 的 summary 统计）：

| 题 | 一族意图数 | 时间跨度 |
| --- | --- | --- |
| 24 | `/_layouts/15` **28 条** | 15:41 → 18:02（2h20m） |
| 34 | `/studio.php` **26 条** | — |
| 31 | `/api/code` **29 条** | — |
| 38 | `/proxyApi/console` **19 条** | — |
| 24 | `/表单action指向的未测端点` 9 条、`/api/records` 8 条 | — |

`blackboard.REPEAT_MAX=3` 只对**摘要完全一致**去重，换一种说法就绕过去了 ——
于是"同一个假设换 20 种措辞"被当成 20 条独立方向，每条 5–10 步、8–25 次 LLM。
24 号单题 **1593 次 LLM = 235 分钟模型时间（占全局 16.5%），0 flag、0 候选。**

→ 修：`planner_context.family_visits()`（只给事实与替代动作，不拦意图）：
一族 ≥3 条意图时列出计数/状态分布/已实测地址，并写明"换文件名不是换方向"。

## 2. 第二黑洞：自己的闸门吃回合

| decision | 次数 |
| --- | --- |
| allow | 5545 |
| **pre_block** | **540** |
| ask | 183 |
| deny | 197（`duplicate_request` 88 / `blind_enumeration` 63 / `force_loop` 45 / 越界 1） |

540 次 pre_block 意味着 **540 个回合只拿到一句提示**（工具没执行），
按 p50 8.6s 算 ≈ 77 分钟模型时间；而且以前连"哪个闸门响的"都没记（decision 全是 `pre_block`）。

→ 修：
* `pre_block:<闸门名>` 写进 `tool_runs.decision`（下一轮就能出闸门排行）；
* `duplicate_request` 不再 deny，改成**重放上次实测响应**（`core/replay.py`，
  含 status + 正文开头），记 `allow/duplicate_replay`。

## 3. 步数预算卡在"正要出结果"的地方

意图步数分布：`>=8 步` 占 **43%**（344/801），正好等于预算 8；`<=2 步` 只有 11%。
每卡一次就多花一整个回合收口 → 833 条意图 ≈ 833 个额外回合。

→ 修：预算按**产出**伸缩 —— `budget = 8 + 2×本意图写回的事实数`（上限 16）。
零产出的照旧 8 步收口，正在持续产出事实的不用被打断。

## 4. 客观结果被记成"工具坏了"

| 工具 | 调用 | 失败 | 失败样本 |
| --- | --- | --- | --- |
| `tcp_probe` | 7 | 6 | `[WinError 1225] 远程计算机拒绝网络连接`（**这是结论，不是错误**） |
| `tls_inspect` | 2 | 2 | `SSL: WRONG_VERSION_NUMBER`（**同样是非 TLS 的结论**） |
| `exploit_search` | 14 | 9 | 空 error（内网不可达，已有 2 次熔断） |
| `http_scan` | 19 | 4 | `All connection attempts failed`（容器没了） |
| `apk_inspect` | 24 | 1 | avg **0 ms** —— 返回得可疑地快 |

`ConnectError 99` + `ReadTimeout 96` 全部来自**已失效的容器地址**（见 docs/157 的容器对账）。

→ 下一步（未做）：把"连接被拒/协议不符/端口关闭"归为 `ok=True` 的**结论**，
避免模型把它当工具故障重试；并对 0ms 返回的工具做一次自检。

## 5. 解题路径与报告断链

本轮 6 道解出题里 **4 道 `findings=0`**（03/05/07 都是 0），全库 `report_finding` 只被调用 **2 次**。
`03` 用 16 条事实拿到 flag，却没有任何"怎么拿到的"结论 —— 报告与复测两头都是空的。

→ 修：`flags._ensure_finding()` —— 平台确认 flag 后，若本任务没有任何含该 flag 的漏洞，
就用 provenance 命中的真实请求补一条 finding（找不到出处就不写，绝不编）。

## 6. 上下文与延迟

单题 prompt 体量：首轮 ~6.1k tokens → 中段 ~12.9k → 末段 ~10k（24 号）。
p95 24.9s 的回合基本都发生在中段。事实去重率 ~10%（24 号 240 条里 24 条重复前缀）。

→ 下一步（未做）：事实入库时按归一化摘要合并、`recall` 上下文按"本轮相关"再收一档。

## 结论：下一轮该盯的三个数

1. **同族意图数**（目标：任一族 ≤ 5）—— 决定有没有"换个文件名继续撞墙"；
2. **`pre_block` 占比**（目标 < 5%，且能看到闸门排行）—— 决定多少回合被自己吃掉；
3. **解出题的 `findings` 数**（目标 ≥ 1）—— 决定报告/复测有没有东西。

## 本轮改动清单

| 文件 | 改动 |
| --- | --- |
| `core/tools.py` | `pre_block:<tag>` 记录拦截原因；重复请求改走 replay |
| `core/replay.py` | 新增：重复请求重放上次实测响应（不 deny、不编造） |
| `core/recall.py` | 步数预算按写回事实数伸缩（8 → 最多 16） |
| `graphs/planner_context.py` | 新增 `family_visits()` + `_family_of()` |
| `graphs/task.py` | planner 上下文接入同族回访表 |
| `core/flags.py` | 新增 `_ensure_finding()`：flag 确认后补可复现的漏洞结论 |
| `tests/test_efficiency_158.py` | 7 条回归 |

全量：**837 passed, 1 skipped**（ratchet 未放宽：`tools.py` 2960 行 / `build_worker_tools` ≤ 2108）。
