# 96 · 与 ARTEX / sapper 逐层对读：为什么"模型不差"却打不出分

结论先放前面，因为它和直觉相反：

**模型没有输在推理上，输在"档案管理"上。** QSight 原来的 worker 只有 **3–4 次工具调用的工作记忆**
（`trim_for_model(keep_tail=8)` + `shrink_tool_messages(cap=1200)`），预算一用完就直接结算，
上下文里的东西**既不落库、也不可回读**。一个推理能力足够的模型被放进了这个环境里，
表现必然像一个失忆的人：重发同一个请求、去文件系统找一个它以为存在、其实从未落盘的文件。

这不是"模型不够强"能解释的现象。同一套模型，在 ARTEX 的 harness 里表现不同，
差别全在下面这些机制上。本文逐条对读，标注**证据行号**，并列出哪些已经改掉。

---

## 0. 两个 harness 的结构差异（一句话版）

| | ARTEX | QSight（改前） |
|---|---|---|
| 引擎 | 自研 `norma/agentcore` + `harness`（Settlement / Compaction / DeferredTools / ToolOutputDir 都是 SDK 能力） | LangGraph 手写状态机 + 自写消息裁剪 |
| 工作记忆 | compaction + 大输出落盘 + blob 句柄 + traffic 全文检索 | **滑窗删除** + 截到 1200 字符 |
| 预算耗尽 | 进入 settlement 阶段：禁 Bash、给 10 轮、只写不探 | `settle` 节点记账，循环结束 |
| 终止语义 | 11 种 `TerminalReason`，planner 按 `done/exhausted/blocked` 分别处置 | 单一 `done` + 一段 detail 文本 |
| 工具面 | worker 只有 `Read/Write/Edit/LS/Bash/Sleep` + 图写回工具，**刻意不给 Glob/Grep/MultiEdit**；其余工具分阶段揭示 | 45+ 工具全部 bind（靠关键词过滤挑子集） |

---

## 1. 工作记忆：折叠 vs 删除（这是本次的主因）

### ARTEX 怎么做的

- `agent/worker.go:459` `ToolOutputDir: cmdOutDir(runDir)` —— 大输出落进本次意图专属目录；
- `agent/worker.go:460` `Compaction: compactionConfig(w.compactionWindow())` —— 按窗口做**压缩**；
- `agent/worker.go:243` `workerTrafficBlock()`：`traffic_search / traffic_get / traffic_blob`——
  超大正文显示为 `@blob sha256:<hash>`，用 `traffic_blob(hash)` 分段取全文；
  `body_contains` 支持在请求/响应正文里**全文搜索**（找密码、密钥、报错、内网地址）；
- `agent/worker.go:398` `sysBody += renderIntentTask(intent)`：**意图写进 system prompt**，
  注释写得很直白——「system 每次 run 都重新拼一遍、绝不会被 compaction 压掉，
  长 run 里意图永远在场」。代价是失去跨意图缓存复用，这是**刻意的取舍**。

### QSight 原来的做法

- `core/messaging.py:31` `trim_for_model(keep_head=2, keep_tail=8)`：超长就**整段丢弃**中间；
- `core/messaging.py:98` `shrink_tool_messages(keep_full=2, cap=1200)`：幸存的工具输出截到 1200 字符；
- `core/tools.py:672` `SPILL_THRESHOLD=20_000` 落盘，但**只有路径**留在上下文里，
  而路径所在的那条消息会在下一步被丢掉；
- 结论：有效工作记忆 ≈ 最近 2–4 次工具输出，每次 ≤1200 字符。

**实测症状**（bctf2026-36）：35.7 MB heapdump 已经下载完成，模型却在
`cd /c/Users/123/Desktop/project/QSight` 反复找它以为存在的文件——
因为"我下载到了哪里、下载命令返回了什么"这条信息已经被丢掉了。

### 已改

| 改动 | 位置 |
|---|---|
| 超预算时**折叠成台账**（工具名 + 入参 + 结果首行 + 字数 + `@out` 句柄），不删除 | `core/messaging.py` `compact_for_model()` |
| 任何工具输出超 `output_handle_chars`(默认 4000) 自动落句柄，尾部给出 `@out:<id>` | `core/output_store.py` + `graphs/worker.py` `tools_node()` |
| 新工具 `fetch_output(id, offset, limit)`：分段读回任何历史输出原文 | `core/output_store.py` `make_fetch_tool()` |
| 句柄**内容寻址**（sha256 前 12 位），重复落盘不膨胀 | 同上 |
| 压缩后必须保住句柄（句柄在正文尾部，砍尾等于砍掉取回路线） | `core/messaging.py` `shrink_tool_messages()` |

配套开关：`history_budget_chars=48_000`、`history_keep_tail=12`、`output_handle_chars=4_000`。
`fetch_output` 已进 `T_WORKER_CORE`——否则会被意图关键词过滤掉，"可回读"就只是个说法。

---

## 2. 收工纪律：settlement 阶段 vs 记账节点

### ARTEX

- `agent/worker.go:422` `settle := wrapupSettlement("worker", []string{"Bash"})`
  —— 预算耗尽时**禁用 Bash**，并注入收尾提示；
- `agent/wrapup.go` 给 10 轮预算（`wrapupTurnDefaults`），分**两套**收尾词：
  per-run（"你这次 run 的预算用完了"）与**任务级超时**（"整场探索到点了"），语义常相反；
- 收尾词要求"把已识别但还没写回的内容逐条写回，再单独用一句话总结"。

### QSight 原来

`graphs/worker.py` 的 `settle` 只在**事后**写一条 activity + 自评。模型没有再开口的机会。
于是"探测到了但没写回"等于永久丢失。

### 已改

`graphs/worker.py` 新增 `wrapup` 节点（`_settle_turns=3`）：

- 预算耗尽 → `after_agent` 返回 `"wrapup"` → 注入收尾指令（`prompts/artex/worker__settleWrapUpPrompt.md`，可编辑）；
- 收尾阶段模型只绑定 `WRAP_TOOLS`：`record_fact / insert_assets / report_finding / finish_intent /
  record_hypothesis / record_intelligence / record_credential / list_* / fetch_output / read_file`
  —— **探测类工具完全不出现**，所以没法用"再试一次"把最后几步花掉；
- 写够 3 轮（或模型自己停）才进 `settle`。

---

## 3. 终止语义：为什么 planner 需要知道"怎么停的"

### ARTEX

`agent/terminalreason.go` 定义 11 种终态，每种都带一句给 planner 的处置建议
（`ReasonMaxTurns` → "已收尾写回事实，意图标记 exhausted，供规划者换方向"）。

`agent/planner.go:329` 明确按状态分支：

> **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ blocked（模型或网络失败、基本没探成）**：
> 都是中途没善终、信息不全 —— 先用 `get_worker_trace / get_worker_output` 看它实际做到哪、卡在哪，
> 再决定是"接上次进度继续"还是"直接重派"。

### QSight

`set_intent_state(iid, "done", detail)` —— 一切都叫 `done`，区别只在一段自由文本里。
planner 拿不到"这条是打到一半被掐断"这个**结构信号**，只能读文本猜。

### 未改（下一步）

把 `terminal_reason` 升级成 `done | exhausted | blocked | no_hit` 四态，并在
`graphs/task.py` 的 planner 提示里给出与 ARTEX 同构的分支规则。
**这条比再加十个工具更值钱**：它是"接着打"和"换方向"的唯一判据。

---

## 4. 目标判定与"不许停摆"

### ARTEX `agent/planner.go:305`

> **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】
> （frontier_open=0 且 running_intents 为空），本轮就【必须】产出至少一个向目标推进的意图 ——
> 没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图 = 任务停摆。

`planner.go:317`：收尾只由**逐个 `prove_goal`** 驱动，没有"一键完成"。

QSight 有 `prove_goal`、有周期证据核验、有 fallback 意图，方向一致；
但措辞强度与"0 意图 = 停摆"的判定没有对齐到同一句硬约束上。
`graphs/task.py` 里 `fallback_intent_cap=20` + `_stop_fb` 说明**我们允许停**，
而 ARTEX 的立场是**只要目标没达成就不许停**。这和既定原则
「不要限制轮数，按目标达成来完成」是同一条，值得对齐。

---

## 5. 工具面：少即是多

ARTEX `agent/worker.go:372`：

```go
// worker 刻意不给 MultiEdit/Glob/Grep：文件精改用 Edit、检索走 Bash(grep/find)，
// 收敛工具面、减少低价值调用。其余 SDK 默认工具(Read/Write/Edit/LS/Bash/Sleep)照常。
base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
```

再加上 `agent/deferred.go` 的 `deferredSystem()` / `DeferredTools` / `UnlockSet`——
工具**分阶段揭示**，一开始只给一小组，按需解锁。

QSight 是 45+ 工具全量 bind，再靠 `worker_tools_for()` 的关键词过滤挑子集。
方向对，但"按意图关键词放行"对**没被词面命中**的工具是致命的：
`probe_variants / evidence_search / telnet_probe` 在实战里调用 0 次就是这个原因，
所以后来又加了 `T_WORKER_ALWAYS` 打补丁。

---

## 6. 单 agent 保险（ARTEX 有，QSight 没挂上）

`agent/promptcatalog.go` 里的 `pentestDefaultTmpl` 是一份完整的**单人渗透**提示词：
先广后聚、一条路要走透、封锁路线不无理由重试、对抗式自检、
「把'版本号/CVE 命中'当漏洞」「把'参数看起来可注入'当已利用」这两种自欺模式被点名禁止。

这是多 agent 编排的**保险丝**：编排一旦退化成"派单-空转-派单"，独立单 agent 还能把一条链打穿。

QSight 有 `pentest` 这个角色（`core/agents.py` 已加载同一份提示词），
但**没有挂进任务图**，等于没有保险。

---

## 7. 战役层（sapper，另一条路线）

`sapper_commander_SKILL.md`（24 KB）不是提示词，是**作战条令**：
实例/panes 上限、4.6 升级阶梯（0-10 分钟 msg → 10-20 分钟 w2 换角度 → 20-30 分钟 general →
30-45 分钟 park 并记录原因）、intel transfer（一个确认的绕过在 30 秒内广播到所有同族题目）、
halftime 审计、endgame 重开。

单任务 harness 用不上它的全部，但两条可以直接搬：

1. **family transfer**：同前缀题目是同一应用的变体，新题目开打前先读兄弟题的图；
2. **tempo 校准**：熟悉的题 10–20 分钟、有 brief 的家族变体 4–7 分钟、
   真正难的 25–40 分钟带 general。时间远超就该改**流程**，而不是责怪 worker。

---

## 8. 排序：还差什么（按收益/成本）

| # | 事项 | 为什么值 | 成本 |
|---|---|---|---|
| 1 | 终止四态 `done/exhausted/blocked/no_hit` + planner 分支规则 | 决定"接着打"还是"换路"的唯一结构判据 | 小 |
| 2 | 目标未达成 ⇒ 不许 0 意图（硬底线对齐 ARTEX 措辞） | 直接对应「按目标达成来完成」 | 小 |
| 3 | 单 agent 保险丝：编排连续 N 轮零产出时起一个 `pentest` 单跑 | 编排退化时唯一兜底 | 中 |
| 4 | 工具分阶段揭示（deferred），替代关键词放行 | 减少"看得到调不到"和 schema 税 | 中 |
| 5 | family transfer：同前缀任务的图作为 brief 注入 | 家族变体省 2/3 时间 | 中 |

---

## 9. 一句话总结

ARTEX 的强，不在模型，也不在提示词措辞，而在于它**从不允许信息凭空消失**：
输出落盘、正文有句柄、历史做压缩、意图钉在 system、预算用尽还要再给十轮把话说清楚。
QSight 之前把这条链断在最关键的一环上——**压缩 = 删除**。
模型再强，也只能在残骸上重新推理。
