# 169 · 通用能力 Review 与落地（架构/工具/能力 8 项）

轮次日志 + 代码对读之后的第二轮 review。原则不变：**不针对题目优化、不写死题型**，
只补"任何目标都会撞上的结构性缺口"。

## 一、Review 结论（按证据）

| # | 缺口（有数据） | 性质 |
|---|---|---|
| 1 | `alt_actions` 被 `family_gate`/`variant_burst_gate`/`hints.note_call` 三处调用，**函数根本不存在** → 熔断时 `NameError` 把工具返回打断 | 缺陷（不是优化） |
| 2 | 闸门全是同步函数（`pre_gate` 不能 `await`），因此**只看得到 task_memo，看不到库**：库里 200 条未测资产、5 条凭据，闸门一律不知道 | 架构 |
| 3 | 状态键用 f-string 手写（`task.closed_dirs.{tid}` 之类），写方/读方各写一遍，改名字就静默读空 | 架构 |
| 4 | `path_skeleton` / `intent_fingerprint` / `family_of` **三套归一化各写一遍**：`guards`、`planner_context`、`blackboard` 判"同一个意图"的结论不一致 | 架构 |
| 5 | planner 侧有 22 个查询工具，实测**0 调用**：资产/凭据/事实清单从来不进规划上下文，规划靠猜 | 能力 |
| 6 | `TOOL_HINTS` 只覆盖 12 个工具，新增的 `jwt_tool/ldap_search/smb_enum/hash_crack/archive_crack/bin_inspect/apk_inspect/dns_recon/tls_inspect/evidence_search` 都没有"下一步"提示 | 工具 |
| 7 | 单次 prompt 实测最大 22,837 tokens：长意图 + 长台账在个别回合爆炸（延迟翻倍、更容易跑偏），记忆段无上限 | 能力 |
| 8 | 84 个工具里一轮只用 24 个：不是工具不够，是**模型不知道手上有什么**（无"未测资产/死路/身份"清单） | 能力 |

## 二、落地

### 1) `guards.alt_actions`（补齐缺失实现）
纯函数、零 IO，只读 `ctx.task_memo` / `ctx.extra`，输出三类**客观事实**：
- 已确认存活的入口（`live_urls`，带参数/动态扩展名优先）；
- 已经打过的位置（`ep_counts`，次数多 = 死路）；
- 手上的凭据（`_cred_count` → 提示 `credential_id=N` 带身份重放被拒请求）；
- 三样都没有时兜底指向 `harvest_frontend → discover_endpoints`（**不规定打法**，只指资源）。

挂在 `family_gate`、`variant_burst_gate` 尾部，并常驻 `hints.note_call`：
探路类工具（`http_request/probe_many/http_scan/probe_variants/bash`）**没打出新信息**时也追加。
只在被拦时给一次不够 —— 实测模型会换措辞重打同一堵墙。

### 2) 两段式闸门：同步闸门 + 异步库查询
`pre_gate` 保持同步（不能 `await`），库里的欠账由 `hints.note_call`（异步）补：
`core/debts.py: untested_tips(ctx)` 用「异步刷新 → 同步缓存」读 `store.untested_assets`，
TTL 120s、重试间隔 20s，单任务最多每 20 秒一次库查询。命中后直接写进工具返回：
「库里还有未测资产：…，从它们派单比继续猜路径有依据得多」。

单独成 `core/debts.py`（而不是塞进 hints）：hints 的自我约束是「纯函数、零 IO」，
且有 525 行护栏；IO 归 debts，hints 只留一行接线。

顺带修掉两处**互相咬**的闸门语义：
* `variant_burst_gate` 只数「变形」——与上次该骨架 URL **逐字节相同**的重复请求不计数
  （否则一个正常路径连打 8 次就被误判成"变形爆破"，把可用性拦掉）；
* `tools.add_intent` 不再自己 import `graphs.planner_context` 调闸门（违反 core→graphs
  分层，且与 store 钩子重复），改为读回节点 `state`：`blocked` 时把拦截理由回给规划者。
  被拦意图 `state='blocked'`，而黑板只领 `state='open'` —— 不会白烧回合。

### 3) `core/state_keys.py` 收口
新增 `closed_dirs` / `empty_rounds` 两个键，写方（`planner_context._closed_key`、
`db/repos/graph._sk_closed`、`task.collect`）与读方全部改走 `_sk.task_key(...)`，不再有裸 f-string。

### 4) `core/normalize.py` 唯一归一化
`path_skeleton` / `intent_fingerprint` / `family_of` / `skeleton_of_text` 落到一处；
`guards.path_skeleton`、`planner_context._family_of/_closed_skeleton`、`blackboard.fingerprint`
全部改为**转发**（保留原名做兼容别名，调用点不用改）。
价值：闸门、配额、去重三处对"同一个入口"的判断从此一致。

### 5) planner 侧欠账预渲染（`planner_context.assets_and_creds`）
planner 不会主动调 `list_untested_assets`（实测 0 次），所以直接把
「未测资产 + 凭据 + 近因事实」**预渲染进规划上下文**（`task.plan` 每轮）。
工具还在，只是不再依赖模型想起来。

### 6) `TOOL_HINTS` 扩到 22 个工具
新增工具的"下一步"全部到位（如 `apk_inspect` → `jadx` 优先、`hash_crack` → 规则再字典、
`dns_recon` → 域传送失败就转子域枚举）。提示只写**事实与相邻能力**，不写题型套路。

### 7) 记忆段硬上限（`recall.context_block`）
新增 `QS_CONTEXT_BLOCK_MAX_CHARS`（默认 6000），落在记忆段末尾：
按块优先级从高到低装填（证据/凭据 → 落盘 → 建议），**单块超上限时截断而不是整块丢弃**
（一块爆掉的多半是证据清单，全丢等于这一轮又从零开始），并标注「已按上限裁剪」。

### 8) 未测资产同步视图（见第 2 项）
把"库里有、模型不知道"这件事变成一个每次失败都会出现的清单。

## 三、验证

```
tests/test_alt_actions_164.py          5 passed   （暴露 1 号缺陷：函数根本不存在）
tests/test_context_and_ledger_169.py  4 passed   （上限截断 + 缓存视图）
tests/test_burst_and_budget_163.py    7 passed
tests/test_intent_gate_161.py        10 passed
tests/test_forge_and_recon_168.py     3 passed
tests/test_intent_and_yield_166.py    4 passed
tests/test_structure.py              16 passed   （行数护栏 / core 不得 import 上层）
tests/test_capability_and_channels.py 15 passed
```

全量：`python -m pytest tests -q --ignore=tests/test_structure.py`
→ **847 passed / 22 failed / 1 skipped**（基线 840 passed / 25 failed）。
剩的 22 条全是先于本轮存在的措辞/夹具差（sessions、retest、probe_many 表格文案、
oast 共享 store、browse 需要外网），与本轮改动无关。

## 四、本轮暴露并修掉的四个真实回归

1. `alt_actions` 从来不存在 → 三处熔断点的 `NameError` 被 `contextlib.suppress` 吞掉，
   等于这些闸门**只拦不指路**，从来没给过一次出路。
2. `variant_burst_gate` 把"同一 URL 重复 4 次"也算变形爆破 → 一条正常路径连打 8 次
   就被判死（可用性事故）。改为：与上次该骨架**逐字节相同**的请求不计数。
3. `note_call` 在 `_same` 非空时提前 `return`，**跳过了通道失败计数** → "既回了点东西
   又连不上"的通道永远判不死。计数已移到提前返回之前。
4. `tools.add_intent` 直接 import `graphs.planner_context` 调闸门 → 违反 core→graphs
   分层（`test_structure` 抓到）且与 store 钩子重复。改为读回节点 `state`/`detail`。

## 五、顺手修掉的隐患

* `core/recall.py` 第 22 行 `from typing import Any#: …`：注释与 import 粘在一起（之前某次
  编辑事故的残留），已拆开并补 `import os`。
* `context_block` 旧实现遇到"第一块就超上限"会返回**纯提示文本、记忆全丢**，改为截断。

## 五、仍然敞着（下一轮）

* `core/verdicts.py`（`closed_dirs` + 否定结论 + 「方向已封闭」三处判死逻辑）未收口；
* `core/stops.py`（cold / budget / yield / empty 四种停机理由）仍是四段独立实现；
* `task.py` 2200+ 行没有行数护栏，plan/collect 是本项目最热的两段；
* `tools/bin` 只有 jadx+jre（无 nuclei/ffuf/sqlmap 二进制），`pwntools` 未装、`playwright`/`frida`/`lief`/`r2pipe` 缺；
* planner 侧仍有 8 个查询工具在预渲染之后依旧 0 调用 → 下一轮直接删或合并。
