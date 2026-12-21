# QSight 架构说明（v0.4.0 / docs/196）

> 目的：给**架构分析**用。这里不写"怎么用"，只写"东西是怎么连起来的、边界在哪、哪些地方会漏"。
> 想复盘的坑见 `docs/193`–`docs/195`、`PITFALLS.md`；想改代码看第 15 节"扩展点"。

---

## 0. 一句话定位

QSight 是一台**自主渗透 agent**：给它一个目标（和一段题面/客户描述），它自己侦察、建模、
提假设、验证、利用、取证、交付，并在"看起来没路了"的时候自己换维度。
它没有题型分支：所有行为都由**工具 + 闸门 + 记忆**推出来，而不是"如果是 SSTI 就走 A 分支"。

三条贯穿全仓的设计原则：

1. **不写死打法**：代码里不出现"XX 类漏洞怎么打"，只有"什么样的证据不成立""什么样的动作重复了"。
2. **不限制意图**：任何方向都允许派单；限制只作用在"重复/无收益/形状不对"上。
3. **目标达成即停**：拿到 flag 并提交后立刻收口停任务，不继续烧预算。

---

## 1. 进程与部署形态

```
┌──────────────────────────────────────────────────────────────────────┐
│ 浏览器  http://127.0.0.1:8787                                        │
│  ├─ /            Next.js 静态导出（web/out，FastAPI StaticFiles 挂载）│
│  └─ /api/*       FastAPI（qsight/api）                                │
└───────────────────────────┬──────────────────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────────────────┐
│ FastAPI (uvicorn, qsight/__main__.py → api/app.py)                    │
│  ├─ store      SQLite（data/qsight.db，42 表，WAL）                   │
│  ├─ manager    任务生命周期（engine/manager.py）：起/停/暂停/恢复/审批 │
│  ├─ arena      评测调度（bench/arena.py）：并发/截止/续期/容器/提交     │
│  ├─ tsec       TSecBench HTTP 客户端（bench/tsec_client.py）           │
│  └─ runners    每个 running 任务一个 asyncio Task，跑 LangGraph        │
└───────────────────────────┬──────────────────────────────────────────┘
                            │
        ┌───────────────────┼────────────────────┐
        ▼                   ▼                    ▼
 ┌────────────┐      ┌────────────┐       ┌────────────┐
 │ LangGraph  │      │ ToolContext│       │ LLM 网关    │
 │ 任务图      │      │ 工具/会话  │       │ OpenAI 兼容 │
 │ 工作子图    │      │ 策略/沙箱  │       │ (MiniMax…) │
 └────────────┘      └────────────┘       └────────────┘
```

* **一套进程**：API、调度、图执行都在同一个 uvicorn 进程里；重启 = 全部 agent 死一次，
  所以 `manager` 启动时会扫 `status=running` 的任务做续跑，`arena._sync_state` 会做容器对账。
* **SQLite 单文件**：`data/qsight.db`；图状态另存 `data/checkpoints.db`（LangGraph checkpointer）。
  两者都不在 git 里。
* **静态前端**：`web/` 是 Next.js `output:"export"`，构建产物 `web/out` 由 FastAPI 以 `/` 挂载。
  改前端必须 `next build`，否则服务端还在发旧 JS。

---

## 2. 代码分层

| 目录 | 职责 | 规模 |
|---|---|---|
| `qsight/api/` | FastAPI 路由（35 个文件，按域拆） | 35 |
| `qsight/graphs/` | LangGraph 图：`task`（主图）/`worker`（子图）/`supervisor`/`critic`/`retester`/`planner_context` | 9 |
| `qsight/core/` | 引擎内核：工具、闸门、记忆、召回、账本、输出存储、报文重建… | 59 |
| `qsight/db/` | 存储层：`StoreBase` + 按域拆的 repo mixin | 18 |
| `qsight/engine/` | `runner`（图执行器）/`manager`（生命周期）/`handover` | 5 |
| `qsight/bench/` | TSecBench 评测：`arena`/`tsec`/`tsec_client` | 6 |
| `qsight/llm/` | 多 provider 路由、配额、token 统计 | 7 |
| `qsight/security/` | `policy`（范围）/`guard`（命令）/`egress`（代理） | 3 |
| `qsight/sandbox/` | 沙箱后端（本地/容器） | 4 |
| `qsight/proxy/` | 出站代理与拦截（intercept） | 3 |
| `qsight/prompts/` | Jinja2 提示词模板（`templates/*.j2`） | 2 |
| `qsight/rag/` | 特征哈希向量 + knowledge FTS 检索 | 4 |
| `qsight/reports/` | 报告渲染 | 1 |

---

## 3. 任务主图（`graphs/task.py`，约 2200 行）

```
START → intake → plan ─Send(每条意图一个 worker)→ work → collect → refill → plan … → finalize → END
```

* **intake**：把题面解析成 goals（可被证据证明），写环境能力事实（shell/命令/工具可用性），
  学隐式授权域（题面里出现的域名）。
* **plan**：调用规划者 LLM（默认 3 路并行视角 `plan#N-L0/L1/L2`，合并去重），把意图写进**黑板**；
  再过一遍 `intent_gate`（派单前硬规则）与配额/去重。
* **work**：`Send` 并行派出 worker 子图；并发上限 `worker_count`（默认 6–10），受黑板租约与配额约束。
* **collect**：回收本轮产出（事实/资产/漏洞/flag），更新目标状态与统计，写 `blackboard_depth`。
* **refill**：用"未测资产"补满空位（避免并发空转），只补从没被锚定过的资产。
* **finalize**：收尾写回（交接文档、复盘入库、报告），标 `goals_proven` / `goals_unmet`。

关键横切：

* **objective**：`core/objective.py` 记住"flag 已提交"，一旦达成 →
  `objective_met` 拦截所有"往前打"的工具、`stop_soon` 异步停任务（0.4s 后 `manager.stop`）。
* **supervisor**：每若干轮用 `supervise` 角色检查"当前方向对不对"，`aligned=false` 时由系统代派纠偏意图。
* **critic / review_progress**：全局进展审查（"在打转吗"），结论写进 `activity` 与 memo。

---

## 4. Worker 子图（`graphs/worker.py`，约 940 行）

```
prepare → agent ⇄ tools → wrapup → settle → END
```

* **prepare**：领意图（租约）、读判据 `done_when`、装载跨意图记忆（相关事实 + 最近意图结论 +
  凭据 + 已打穿端点 + 未读落盘产物）、设定步数预算（planner 给 12/20，否则默认 8）。
* **agent**：一次 LLM 调用；产出 tool_calls 还是文本由模型决定。
* **tools**：执行工具，**全部经过 `_instrument` 包装**（计量 + 通道健康度 + 目标达成短路）。
* **wrapup**：收口三件事（写事实 / 交付 / finish_intent），预算到点或模型主动结束都走这里。
* **settle**：结算意图状态、写自评（`confidence` / `next_hint`）、派生下一步。

---

## 5. 黑板与派单（`core/blackboard.py`）

* 意图是**节点**（`exploration_nodes.kind='intent'`），状态机：
  `open → running → done | blocked | killed`（`expired` 用于超时未执行）。
* **pull 模型**：worker 从黑板领，不看 planner 的返回顺序；`priority` + `requires`（依赖满足）
  + `lease`（租约，防两个 worker 领同一条）。
* **配额**：`INTENT_QUOTA`（默认 120）只在"在途"上做软闸：撞上限就每轮只留 1 条深度意图，
  **不停派单**（历史上"撞上限就 done=True"导致题在半路自停）。
* **派生**：`derive_exploit`（critical/high 发现 → 自动派"用它"的意图）、
  `reopen.reconsider`（被否方向在**有新证据**时允许翻案）。

---

## 6. 闸门体系（这是全仓最容易出事的一层）

两层钩子：

1. **同步 `guards.pre_gate(ctx, tool, args)`**：不能 await，只做纯函数判断；
2. **异步 `hints.note_call(ctx, tool, args)`**：可以查库、可以追加"事实型提示"。

主要闸门（`core/guards.py`，约 1450 行）：

| 闸门 | 触发 | 目的 |
|---|---|---|
| `param_budget` | 同一意图第 13 次起 | 防参数空间穷举 |
| `recon_replace` | 4xx 占比 ≥50% 且侦察用过 0 次 | 逼先做入口发现（`harvest_frontend`/`discover_endpoints`） |
| `binding_gate` | 形态绑定（ELF→`bin_inspect`、JWT→`jwt_tool`、SMB→`smb_enum`） | 专用工具优先 |
| `dead_tool_gate` | `工具:方法:目标` 连续失败 ≥3 | 只封"这条形状"，**不封工具** |
| `format_gate` | 同端点 400/405/415/422 ≥2 | 逼 `probe_format` 试形状 |
| `repeat_dimension_gate` | 同端点同形状 ≥8 | 换维度（方法/参数位/身份/编码） |
| `variant_burst_gate` | 同 URL 编码变体反复 | 防"变体爆破" |
| `closure_layering` | 写"方向已封闭"时 | 三层证据不可跨层：形状层 / 入口层 / 能力层 |
| `big_file_debt` / `js_debt` | 有 ≥100KB 未读产物 / 有 HTML 未提取 | 收口前先读产物 |
| `step_budget_note` | 意图步数到点 / 连续无产出 | 强制收口（只提示一次，避免死锁） |
| `script_forge_gate` | 反复手写脚本 | 给可直接跑的现成命令，第 N 次硬拦 |
| `semantics_note` | 逆向产出的"事实"只有过程没有结论 | 要求落语义（密钥/端点/校验规则…） |

**判据原则**：闸门只表达"这次动作没收益/形状不对"，不表达"这个方向不行"。
跨层的判死（用 404 判"能力不存在"）会被 `closure_layering` 拦回。

---

## 7. 记忆与知识

```
                 ┌──────────────── 任务内（探索图）────────────────┐
 task goal ──►   │ goal ──spawns──► intent ──derived_from──► intent │
                 │   │                 │                            │
                 │   └── fact ◄────────┘   finding ◄── verify       │
                 └───────────────┬──────────────────────────────────┘
                                 │
                 ┌───────────────▼───────────────┐
                 │ 跨任务：knowledge + FTS（RAG） │
                 └───────────────────────────────┘
```

* **事实分层**：`fact_kind` = `observation`（真观察）/`endpoint`（接口清单）/`credential`/
  `exclusion`（排除）…；写入时做**同义去重**与**冲突检测**（同一 host 说反话、数值矛盾）。
* **yieldbook**：只有"有信息增益"的结论算产出，否定型结论不计入 yield。
* **recall**：按相关性挑事实（不是"最近 N 条"），被推翻/否定的结论永远带进来；
  另外注入"已打穿端点""未读落盘产物""已登记凭据"。
* **output_store**：任何大输出落 `data/outputs/<task>/<sha1>.txt`，上下文里只留头部 + 句柄
  `@out:<id>`，模型用 `fetch_output` 分段读回（压缩只允许丢"可重新取回"的东西）。
* **packets**（docs/196）：把一条 exchange 还原成**可粘进 Burp** 的原始请求/响应 + curl。

---

## 8. 工具层

* **注册**：`core/toolkit.py::SPECS`（`Spec` 描述）+ `core/tools.py` 里的闭包实现；
  武器层（arsenal）另有一批 `exploit_search`/`oast_*` 等。
* **执行包装**：`_instrument` 给每个工具统一做：用量统计、失败事实、通道健康度、
  "目标已达成"短路、`pre_check` 短路。
* **Shell**：`core/shellenv.py` 探测真实 shell（Git Bash / cmd / busybox），把 POSIX 命令翻译成
  可用形式，并把 `tools/bin`（jadx 等）加进 PATH。
* **会话**：`core/sessions.py` 三类会话（http cookie jar / tcp / shell），跨意图复用；
  登录响应会被 `capture()` 自动登记成 credential（docs/195 接线）。
* **范围**：`security/policy.py::ScopePolicy` 逐跳校验（含重定向/DNS rebinding）；
  另有**隐式授权域**（题面/前端产物里出现的主机自动纳入，带审计）。

---

## 9. 观测与账本

| 表 | 内容 | 用途 |
|---|---|---|
| `llm_records` | 每次 LLM 调用：purpose/role/tokens/latency/finish_reason/请求响应全文 | 成本、体积、复读分析 |
| `tool_runs` | 每次工具调用：ok/ms/error/target | 工具健康度、死路判定 |
| `tool_io` | 输出体量/行数/落盘标记 | 上下文压力 |
| `exchanges` | 出网请求：method/host/path/url/status/req_body/resp_body/**req_headers/resp_headers** | 台账去重、报文重建、证据 |
| `activity` | 人读事件流（意图/发现/系统/闸门） | 前端时间线、复盘 |
| `audit` | 安全审计（越界、审批、停止失败…） | 合规与事故定位 |

`observability/insights.py` 会把上述数据聚合成"体检结论"（预算吃紧、空转、死路…）。

---

## 10. 评测层（`bench/arena.py`，约 1800 行）

```
/api/tsec/run?codes=…&max_concurrent=3&per_task_timeout_s=…
      │
      ▼
   Arena._run_all ──► _pick（按 order=given/shuffle 取题）
      │                    │
      │                    ├─ _platform_done?  → solved
      │                    ├─ _find_running_task? → 接管（继承 deadline_at）
      │                    └─ 申请容器（平台上限 3，拿不到回队）
      ▼
   _solve(attempt) ──► manager.start(task) ──► _watch(code, item, task_id, deadline)
                                                 │  每 6s 一轮：
                                                 │  · 进度 → 续期 10min（≤2 次）
                                                 │  · 扫 flag 候选 → submit
                                                 │  · 无进展 → 冷则早退
                                                 ▼
                                           _release（关容器/释放槽位）
```

要点：

* **容器是并发单位**：`max_concurrent=3` 是平台侧的硬上限；本地按任务限额，必须靠
  `_release` / `_free_orphan_containers` 对账，否则"本地没在跑、容器还占着"。
* **dealine 继承**：重启/接管时传原 `deadline_at`，不再"重启一次续命一段"。
  过期且续期用尽 → 判 `failed(budget_exhausted)` 并**释放容器**。
* **重启对账**：`_sync_state` 先用 `_addr_alive` 探容器，活着就 `adopted`（不重开题），
  死了才 `stale`；`_stop_containerless_tasks` 停掉"对着空气打"的任务。
* **409 = 平台窗口结束**：任务判 `not_run`，整个 arena `_stop`，不再空转。

---

## 11. API 与前端

* 路由按域拆：`tasks`/`intents`/`exploration`/`assets`/`traffic`/`bench`/`tsec`/`settings`/
  `agents`/`knowledge`/`findings_extra`/`observability`…
* 前端页面：`tasks`/`task`（详情：活动流·探索图·发现·资产·请求画像·审批·工作区·轨迹）/
  `traffic`/`agents`/`settings`/`llm`/`rag`/`skills`/`mcp`/`scheduler`/`logs`/`ops`。
* **漏洞展示**（docs/196）：`components/Findings.tsx`
  * 结论区：等级/复核状态/证据/复现步骤/修复建议；
  * 数据包区：请求/响应/cURL 三视图，语法高亮，一键复制（Burp Repeater 直接粘）；
  * 后端 `/api/exploration/findings/{id}/detail` 负责选包（traffic_refs → 证据里的 exchange#N →
    按 URL 回找 → 同意图最近请求），并标注每份包是"原样"还是"补全"。

---

## 12. 数据模型（关键表）

```
tasks ──┬── exploration_nodes（goal/intent/fact/finding/…）── exploration_edges
        ├── task_scope / task_constraints / task_assets
        ├── exchanges（出网流量，含报文头）
        ├── findings（含 evidence/repro/report/traffic_refs/verify_state）
        ├── credentials / sessions / retests / flag_candidates
        ├── activity（事件流）/ audit（审计）
        ├── llm_records / tool_runs / tool_io
        └── assets（跨任务复用的资产图：first_task/last_task/verified_by）

knowledge（跨任务经验）+ knowledge_fts（FTS5）+ knowledge_exposure
agents（12 个角色提示词配置）/ settings（KV）/ schema_migrations
```

---

## 13. 配置（`.env` 里真正影响行为的）

| 键 | 作用 |
|---|---|
| `QS_BENCH_BASE_URL` / `QS_BENCH_TOKEN` | TSecBench 地址与令牌 |
| `QS_WORKER_COUNT` | 单任务并发 worker 数 |
| `QS_TASK_TOKEN_BUDGET` | 单任务 token 软上限（≥2× 收窄派单） |
| `QS_HISTORY_BUDGET_CHARS` / `QS_HISTORY_KEEP_TAIL` | worker 历史预算与保留尾部 |
| `QS_RECALL_MODE` | 事实召回策略（relevance/latest/off） |
| `QS_MAX_INTENTS_HISTORY` | 意图历史上限 |
| `QS_BASH_REQUIRES_APPROVAL` | bash 是否需要人工审批 |
| `QS_OAST_BASE_URL` | 带外回连自检地址 |

`config.py::Settings` 是唯一来源；前端 `settings` 页只是它的读写界面。

---

## 14. 三条关键时序

**A. 一次任务（评测场景）**

```
POST /api/tsec/run
  → Arena._run_all → _pick → 申请容器 → manager.start(task)
      → TaskRunner 建图 → intake（解析题面/goals/能力事实/隐式域）
      → plan → Send(意图) → work(worker 子图 ×N) → collect
      → refill → plan …（直到 goals_proven / 预算 / 平台窗口）
      → finalize（交接文档、复盘入库）
  → _watch 每 6s 扫 flag → submit_flag → objective_met → stop_soon → 释放容器
```

**B. 一条意图**

```
prepare（领租约、装记忆、定步数）
  → agent（LLM）
     → tools（过 pre_gate/hints → 执行 → 记账 → 失败落事实）
     → agent …
  → wrapup（预算/自评/收口三件事）
  → settle（状态机 + 派生下一步）
```

**C. 一个漏洞从发现到展示**

```
worker: report_finding(title, severity, evidence)
  → findings 表落库（verify_state=candidate）
  → retester 入队复测；critical/high → derive_exploit 派生"用它"的意图
  → 人工/独立意图 verify_finding → verified
前端: /api/exploration/findings/{id}/detail
  → 选包（traffic_refs / exchange#N / URL 回找 / 同意图）
  → packets.build_request|build_response|build_curl → 高亮 + 一键复制
```

---

## 15. 已知结构性弱点（分析架构时优先看这些）

1. **闸门的作用域容易越界**：历史上"某条路径失败 3 次"被升级成"这个工具不可用"，
   导致整题后半段发不出请求（docs/194 P0-A）。现在的约束是：**判据必须带目标 + 方法**。
2. **授权策略与题面脱节**：题目自带的第三方域（云存储/外部 API）会被 scope 判越界，
   扩权工具必须**在执行侧可用**且**改动即生效**（docs/194 P0-B）。
3. **封闭判据跨层**：404/入口没找到 只能封"这条路径"，封"能力"需要入口面穷尽证据（docs/194 P0-C）。
4. **预算与产出脱节**：单题 wall-clock 由 `per_task_timeout_s + 续期` 决定，
   而题量÷并发才是真正的容量约束；调度要按容量反推，否则会出现"题目没轮到容器、窗口已结束"。
5. **上下文与成本**：worker 平均 prompt 1.2–1.5 万 tokens，峰值 2.8 万；历史裁剪按"块"而不是
   "总 token"，长任务容易爆（docs/193 P1-7）。
6. **事实通胀**：`endpoint`/`exclusion` 类事实会挤掉真正的 `observation`，recall 需要按 kind 加权。
7. **会话/凭据复用**：登录成功不等于"后面能带上"，`session_open` 与 credential 必须双向绑定。
8. **可观测性不等于可归因**：blocked 意图必须落 `blocked_kind`，否则复盘只能靠猜（docs/193 P0-2）。

---

## 16. 扩展点（改哪里）

| 想做的事 | 改哪里 |
|---|---|
| 加一个工具 | `core/toolkit.py::SPECS` 或 `core/tools.py` 里的闭包 + `_tool(...)` 注册；自动获得计量/闸门/落盘 |
| 加一条闸门 | `core/guards.py` 写纯函数 + 在 `pre_gate` 里挂；需要查库就用 `hints.note_call` |
| 改派单规则 | `graphs/planner_context.py::_intent_gate_impl`（rule0…rule7） |
| 改提示词 | `prompts/templates/*.j2` + `agents` 表（12 个角色，可在线改） |
| 加一种图节点 | `graphs/task.py`（主图）或 `graphs/worker.py`（子图），记得接 `add_conditional_edges` |
| 加一个存储域 | `db/repos/<域>.py` 写 mixin，`db/store.py` 继承 |
| 加一个 API | `api/routes/<域>.py` + `api/app.py` 里 `include_router` |
| 改前端展示 | `web/components/...`，改完必须 `next build`（静态导出到 `web/out`） |
| 改评测调度 | `bench/arena.py`（`_run_all`/`_solve`/`_watch`/`_sync_state`） |

---

## 17. 术语

| 词 | 含义 |
|---|---|
| goal | 可被证据证明的终极目标（来自题面/客户描述） |
| intent | 一条可判定动作（有 `done_when`），worker 的执行单位 |
| fact | 一条结论/观察（带 `fact_kind`、`intent_id`），可被推翻 |
| finding | 漏洞候选（evidence/repro/report + 复核状态） |
| packet | 一条 exchange 还原出的原始 HTTP 请求/响应 |
| 闸门（gate） | 拦截/改写一次动作的规则，分同步/异步两层 |
| 黑板（blackboard） | 意图的发布/领取/租约机制 |
| 冻结（closure） | 判定"这个方向不成立"，分形状/入口/能力三层 |
| debt | "已经拿到但还没读/没处理"的欠账（大文件、JS、未测入口） |
| arena | 评测调度器：容器、并发、截止、续期、提交 |
