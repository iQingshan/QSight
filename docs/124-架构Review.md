# QSight 全量架构 Review

数据来自对 `qsight/` 的 AST 扫描（126 个模块、31,449 行），以及 `tests/`（79 文件、8,404 行、580 个用例）。
不是读代码的印象，是算出来的。

---

## 1. 总体判断

**架构骨架是健康的，风险全部集中在"几个超大单元"和"几条越层引用"上，而不是设计方向错了。**

做得好的地方（都经得起量化核对）：

| 维度 | 现状 | 判定 |
|---|---|---|
| 依赖方向 | `db ← core/security/sandbox ← graphs ← engine ← api`，越层引用仅 **6 条**（全部集中在 `core/tools.py` 与 `core/chat_tools.py`） | 良好 |
| 循环依赖 | 文件级强连通分量 **1 个**：`core.tools ↔ graphs.task` | 一处，需修 |
| 数据访问 | 所有持久化都过 `Store`，没有 ORM 泄漏到业务层 | 良好 |
| 工具注册 | 单一注册表 `core/toolkit.py:SPECS`，`agents.T_WORKER` 用 `*toolkit.names()` 自动同步 | 良好 |
| 依赖体积 | 核心依赖 10 个，postgres/proxy/llm/auth 全在 optional extras | 克制 |
| 结构守卫 | 行数/函数名/方法数棘轮 + "实现了却不可达"的断言测试 | 少见且有效 |
| 测试密度 | 31.4k 源码 vs 8.4k 测试，580 用例 | 合理 |

所以这份 review 的重点不是"要不要重构架构"，而是**哪几个单元必须先拆，否则下一次改动就会出事**。

---

## 2. 结构热点（按风险排序）

### 2.1 `core/tools.py`：一个 2102 行的函数

```
3176 行  core/tools.py        ← 模块级棘轮上限 3200（今天刚抬过）
2102 行  build_worker_tools() ← 单个函数，内部 ~100 个嵌套闭包
 262 行  _one()               149 行 http_request   184 行 probe_many
 167 行  tcp_probe()          238 行 build_planner_tools
```

这是整个仓库最大的单点风险：

- **改一个工具要在 2102 行的闭包里动刀**，diff 的上下文就是噪声；
- 工具之间靠闭包捕获（`_throttle`、`_tool`、`_instrument`）隐式共享状态，没有显式依赖；
- 棘轮每到顶就只能"抬数字"，而抬数字的理由会一次比一次弱（今天已经从 3170 抬到 3200）。

**它自己也留了出路**（测试注释原话）："http 系应拆到 `core/tools_http.py`"。

### 2.2 `db/store.py`：Store 恰好 150 个方法 = 卡在上限

```
2700 行 / Store 150 方法 / _WriteLock 5 方法 / _migrate 200 行
```

上限就是 150，**下一个数据库功能必然撞墙**。而且这 150 个方法同时覆盖：任务、意图、资产、发现、流量、LLM 记录、设置、审批、凭据、RAG、归档……

### 2.3 `graphs/task.py`：agent 行为写在 1303 行的 `plan()` 里

```
1973 行  task.py
1626 行  build_task_graph()
1303 行  plan()            ← 里面 40 处 `system +=`、23 处「」引导语
```

这其实是**整个系统质量最主要的杠杆**：模型看到什么事实、被提示什么，全在这 40 个拼接块里。
但它现在是不可拆、不可测、不可 diff 的——想验证"加这条提示有没有用"只能跑完整评测。

### 2.4 `graphs/worker.py` / `bench/arena.py`

```
 608 行  build_worker_subgraph()   324 行 prepare()   100 行 _env_block()
1072 行  arena.py                 213 行 _solve()     215 行 _watch()
```

worker 的子图结构本身是合理的（prepare → agent ⇄ tools → wrapup → settle），问题是 `prepare` 324 行把"上下文装配"混成了一个巨型节点；`_env_block` 100 行硬编码环境事实（每一行都该是一个可测函数）。

### 2.5 API 层：34 个模块 / 403 个端点，其中 6 个是杂物间

```
 44 端点  misc.py      35 端点  final_aliases.py   34 端点  misc4.py
 34 端点  misc2.py     33 端点  misc3.py           23 端点  tasks_extra.py
```

**发现一个真 bug**：`POST /api/agents` 注册了两次（`misc3.py` 与 `misc5.py`）——
FastAPI 按注册顺序匹配，后一个是**死端点**，永远收不到请求。

### 2.6 越层引用：6 条，全部在 core

```
core/tools.py:888   → graphs.task.add_runtime_hint      （工具层反过来依赖任务图）
core/tools.py:1863  → bench.flags                        （通用工具认识评测平台的 flag 台账）
core/tools.py:1915  → bench.tsecbench.TSecBench          （submit_flag 直接打平台 HTTP）
core/tools.py:1938  → bench.progress                     （同上）
core/tools.py:2730  → api.routes.oast.HITS               （内存状态住在路由层）
core/tools.py:2753  → api.routes.oast.hits_of
core/chat_tools.py  → graphs.task
```

`core.tools ↔ graphs.task` 构成**唯一的一处循环**：`tools` 要 `add_runtime_hint`，`task` 要建工具。
两个最热的模块互相依赖，任何一方改动都可能触发 import 期问题。

最该修的是 `submit_flag`：**通用工具层知道 TSecBench 的存在**，等于把这个系统钉死在一个评测平台上。
正确的形状是 `FlagSubmitter` 协议（`submit(code, flag) -> result`）由 settings/ctx 注入，
`bench` 侧实现，`core` 只调用抽象。

### 2.7 隐式契约：用 settings 表当消息总线

```
task.bench_flags.<task_id>   arena 写 → graphs/task 读  （跨模块状态机）
task.memo.<task_id>          runner 写 → runner 读
task.phase.<task_id>         planner 写 → planner 读
task.assetmap./task.topology./task.rules./task.llm.
mcp.servers / mcp.tokens / mcp.tools.
```

至少 6 组跨模块字符串键，没有集中定义、没有类型、没有测试守。
今天已经踩过一次同类坑（`_settle_hypothesis` 把 `target` 弄丢，导致 78 条否证假设零目标回退）。

### 2.8 测试覆盖偏斜

| 层 | 被测试直接 import 的模块 / 总数 |
|---|---|
| api | **2 / 34** |
| db | **1 / 6** |
| graphs | 4 / 7 |
| security | 4 / 4 |
| core | 11 / 27 |

`api` 几乎裸奔（靠 3 个 TestClient 端到端用例撑着），而 403 个端点是用户/前端唯一入口。
`insights`、`reports`、`secmon` 三个模块 0 覆盖。

---

## 3. 建议的改造顺序（按"收益/风险"排，不是按严重度）

| 序 | 动作 | 风险 | 预计工时 | 为什么现在做 |
|---|---|---|---|---|
| 1 | 删掉重复的 `POST /api/agents`，加一条"端点唯一性"测试 | 极低 | 0.5h | 已经在漏请求，且这类 bug 无声无息 |
| 2 | 把 `HITS` 从 `api/routes/oast.py` 提到 `core/oast.py` | 低 | 1h | 干掉 2 条越层引用，纯搬移 |
| 3 | `FlagSubmitter` 协议 + bench 侧实现 | 低 | 2–3h | 干掉 `core→bench` 3 条越层，解开"钉死平台" |
| 4 | `Store` 按域拆 mixin（`db/repos/*.py`），Store 组合 | 低（机械） | 4–6h | 卡在上限，不拆下一步 DB 功能无从下手 |
| 5 | `graphs/planner_context.py`：40 个 `system +=` 变成块函数 | 中 | 6–10h | **质量杠杆**；每块可单测、可 A/B，plan() 回到 ~150 行 |
| 6 | `core/tools_<domain>.py` 家族拆分（先 http 系） | 中高 | 1–2 天 | 2102 行函数是所有工具改动的税；先搬 http 再搬逆向工具 |
| 7 | `core/contracts_state.py`：settings 键的集中定义与类型化读写 | 低 | 2h | 防止再出现"字段名改了、另一边静默失效" |
| 8 | api 杂物间按域归位（misc1-5 → 领域路由） | 中低 | 4h | 配合第 1 项一起做 |

**#5 和 #6 必须在有 characterization 测试之后动**：
- #5：先把"当前 plan 会输出什么"冻结成快照（给定 store 状态 → system 文本），再一块块搬；
- #6：先给 `build_worker_tools` 产出的每个工具做 name/description/args-schema 快照，
  搬完对齐，才能保证模型看到的东西一个字没变。

---

## 4. 明确**不要**动的地方

1. **不要重画 LangGraph 拓扑**。`plan →(Send) work → collect → plan → finalize` 与
   `prepare → agent ⇄ tools → wrapup → settle` 是经过真实日志打磨的，重画等于把
   `handover`/`memo`/`settle` 这些语义全部重来一遍。
2. **不要现在就把提示词搬进 `prompts/`**。现在只有 3 个模板文件，而行为文本活在 Python 里——
   它是被日志调出来的，整体搬迁会一次性引入几十处不可见差异。跟着 #5 分块搬。
3. **不要再抬棘轮**。今天 `tools.py` 3170→3200 是"接线"级别的正当理由；
   下一次如果还需要抬，那说明该拆了，而不是该抬了。

---

## 5. 一句话结论

> 这是一个**分层清晰、循环极少、有结构守卫**的系统，真正的债不在设计，在**三个超大单元**
> （`build_worker_tools` 2102 行、`plan` 1303 行、`Store` 150 方法封顶）
> 和**六条把通用层钉在评测平台上的越层引用**。
> 下一步应该做的是"把行为装配从代码里剥出来"，而不是加新功能——因为现在改一条提示、
> 加一个工具的成本，全部压在那三个单元上。
