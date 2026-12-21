# 101 · agent 调用模式 + SQLite 瓶颈：还能优化什么

数据源：`data/qsight.db`（6h 评测 28 题）、`data/checkpoints.db`。
脚本：`tools/_sqlite_health.py`。

---

## 一、结论先说

**SQLite 不是"查询慢"，是"写得贵 + 文件虚胖 + 一条连接全串行"。**
查询本身全部 <3ms（见下表），把库换成 Postgres 也解决不了真正的问题。

**agent 侧最大的浪费不是工具调用次数，是"每次调用都要重付一遍工具定义"。**
worker 一次调用平均输入 13 646 tokens，而记录下来的提示正文只有 1 702 字符 ——
差额几乎全是 **29–64 个工具的 JSON schema**。

---

## 二、SQLite 实测

### 2.1 查询不慢

| 查询 | 耗时 |
|---|---|
| 任务列表（带计数子查询） | 0.7 ms |
| activity 按任务倒序 100 条 | 2.7 ms |
| activity 标题 LIKE 扫描 | 0.1 ms |
| exchanges 全文 LIKE（找 flag） | 0.6 ms |
| tool_io 统计 | 0.4 ms |
| llm_records 统计 | 1.2 ms |
| graph_overview 取 200 条事实 | 0.4 ms |

72MB 的库对 SQLite 来说很小（它稳跑 GB 级）。索引也确实够用：
`activity(task_id,seq)`、`exploration_nodes(task_id,kind)`、`exchanges(task_id)`、
`tool_io`、`llm_records(task_id)` 都有。

### 2.2 写很贵（已修）

```
当前（WAL + synchronous=2 + cache 2MB）: 2.98 ms/次提交
synchronous=NORMAL + cache 64MB      : 0.07 ms/次提交   ← 42×
```

一次任务有上万次小写（activity / tool_io / tool_runs / llm_records 各一条），
`FULL` 每次 commit 都 fsync → 单项白白多花 ~30 秒；而且所有写排在同一条
aiosqlite 连接 + `_write_lock` 上，**UI 的读请求就排在后面**——这就是"web 变慢"的体感来源。

**已改**：`Store.init()` 里加了 `synchronous=NORMAL / cache_size=-65536 /
mmap_size=256MB / busy_timeout=5000 / wal_autocheckpoint=1000`。

### 2.3 文件虚胖（已回收）

| 文件 | 改前 | 改后 | 说明 |
|---|---|---|---|
| `checkpoints.db` | 127.3 MB | **14.1 MB** | 空闲页 89%（跑了 6h、大量 checkpoint 重写） |
| `qsight.db` | 72.7 MB | 71.2 MB | 空闲页只有 1%，空间是真数据 |

`qsight.db` 里 28.5MB 是正文字段：`llm_records.request/response` 23.3MB、
`exchanges` 5.2MB。其余是索引与行开销。

---

## 三、agent 侧：工具定义税是最大的一块

### 3.1 实测

| 项 | 数值 |
|---|---|
| worker 全量工具 | **64 个**，schema+描述 ≈ 33.6k 字符 ≈ **11.2k tokens** |
| 按意图过滤后实际绑定 | **29–35 个** ≈ 5–6k tokens |
| planner 工具 | 22 个 ≈ 1.6k tokens |
| worker 调用次数（6h） | 9 529 次 |
| 平均输入 tokens / 调用 | **13 646** |
| 平均记录的提示正文字符 | 1 702 |

也就是说：**每次 worker 调用里，约 5k tokens 是"工具说明书"，内容是重复的。**
9 529 次 × 5k ≈ **4 800 万 tokens** 花在重复说明上——既贵又慢（首 token 延迟随 prompt 线性涨），
还会稀释模型的注意力（64 个工具摆在一个 20 步的意图面前）。

### 3.2 建议（按收益）

| # | 做法 | 预期 |
|---|---|---|
| 1 | **工具分组 + 按需加载**：核心 12 个常驻（http_request / bash / record_fact / report_finding / submit_flag / insert_assets / list_facts / list_assets / fetch_output / finish_intent / node_detail / read_file），其余分组成 `graph / asset / web / recon / skill / oast`，用一个 `load_tools(group)` 加载 | 每次调用少 3–4k tokens（-60%），且工具面前后一致 |
| 2 | **压缩 schema**：`Field(description=...)` 写长句的地方压成短句；同一工具的枚举值不必逐项解释 | schema 再降 20–30% |
| 3 | **planner 提示瘦身**：planner 平均 13 920 字符/次（最大 27 523）。里面很多段落是恒定解释（"阶段""粒度"），只在**有信号时**注入 | 345 次调用减半 |
| 4 | **重复请求回放**：4260 次请求 / 2348 个不同 URL（45% 重复）。同 URL+同参数 60 秒内默认回放缓存 | 请求数 -30%，工具时间 -25% |
| 5 | **意图 frontier 容量**：1205 条意图里 424 条 open 从未被调度。`add_intent` 限到并发×3，超出的按分数/新近度裁掉 | 减少"生成了却跑不到"的浪费 |

第 1、2 条要改 `core/tools.py`（当前顶在 3160 行护栏），需要先把 `http_request` /
`oast_*` 拆到 `tools_http.py` / `tools_oast.py`——这也是第 6 条的前提。

---

## 四、SQLite 方案（分层，不需要立刻换库）

### P0 立刻（已完成一半）
- ✅ 写入 pragma（40×）
- ✅ `VACUUM`（checkpoints 127MB → 14MB）
- 建议加一个启动自检：`freelist/page_count > 25%` 就提示 `VACUUM`，并在空闲时自动执行

### P1 结构性（1–2 天，改代码不改库）
1. **读写分离**：写连接 1 条（保留 `_write_lock`），另开一个只读连接池
   （`file:...?mode=ro`、`PRAGMA query_only=1`）。UI 的列表/详情走只读池，
   不再和 agent 的写抢锁——这是"web 卡"的直接解法。
2. **`arena._save()` 节流**：现在有 34 处调用，每次写 18KB 的 `bench.tsec.state`。
   改成"状态真的变了且距上次 ≥5 秒"才写；`status()` 不写库。
3. **大正文归档**：`llm_records.request/response`、`exchanges.req_body/resp_body`
   超过 7 天的正文搬到 `data/archive/<task>/...txt`，表里留 `sha1 + 路径 + 长度`。
   这一步把 28.5MB 正文压到几百 KB 索引，`VACUUM` 后才真正见效。
4. **checkpoint 裁剪**：每个线程只保留最近 N 步（例如 50），其余删除；
   `checkpoints.db` 定期 `VACUUM`。现在 127MB 里有 89% 是废弃页。

### P2 迁移（可选，按规模决定）
| 方案 | 适用 | 代价 |
|---|---|---|
| **按任务分库**（每任务一个 SQLite 文件） | 单机、任务数增长快；删除任务=删文件，天然隔离 | 跨任务查询要聚合，改动中等 |
| **Postgres** | 多用户 / 需要并发写 / 已有 pgvector 需求 | 换驱动 + 迁移 + 运维，最大 |
| **SQLite + DuckDB 导出** | 只读分析（复盘、报表） | 最小：分析查询不碰主库 |

**建议顺序：P0 → P1.1（读写分离）+ P1.2（节流）→ P1.3/1.4（归档+裁剪）→ 视规模再谈 P2。**
6h 评测这个数据量（7 万行、72MB）离 SQLite 的天花板还很远，真正的问题是单连接和 fsync。

---

## 五、优先级总表

| 优先 | 事项 | 收益 | 成本 |
|---|---|---|---|
| P0 | 写入 pragma + VACUUM | 写 42×、磁盘 -113MB | ✅ 已完成 |
| P1 | 只读连接池 | UI 不再被写阻塞 | 半天 |
| P1 | `arena._save` 节流 | 减少 90% 的无谓写 | 1 小时 |
| P1 | 工具分组 + 按需加载 | 每次调用 -3~4k tokens（≈ -60%） | 1–2 天（需先拆 tools.py） |
| P1 | planner 提示瘦身 | planner 调用成本减半 | 半天 |
| P2 | 大正文归档 | 库体积 -40%，备份变快 | 1 天 |
| P2 | checkpoint 裁剪 | checkpoints.db 长期可控 | 半天 |
| P2 | 重复请求回放 / frontier 容量 | 请求 -30%、减少空转 | 1 天（需先拆 tools.py） |

---

## 六、实施记录（本轮已落地）

### 6.1 写入默认参数
`Store.init()` 加 `synchronous=NORMAL / cache_size=-65536 / mmap_size=256MB /
busy_timeout=5000 / wal_autocheckpoint=1000`。
实测一次小提交 **2.98ms → 0.07ms（42×）**。

### 6.2 文件回收
```
data/checkpoints.db  127.3 MB → 14.1 MB   （空闲页 89%）
data/qsight.db        72.7 MB → 71.2 MB   （空闲页 1%，主要是正文）
```

### 6.3 读写分离（这是"跑任务就卡"的根因修复）
**改动**：`_db` 只做写；另开 **4 条只读连接**（`PRAGMA query_only=1`）。
`_fetchone/_fetchall` 按"当前是否在写事务里"选连接：
写事务内 → 写连接（保证读到自己刚写的）；其余 → 只读池轮询。

**为什么必须这样**：之前所有读写共用一条 aiosqlite 连接 + 一把写锁。
agent 每步写几条（activity / tool_io / tool_runs / llm_records），
UI 的列表与详情就排在后面——这就是"任务一跑，页面转圈"。
SQLite 是单写多读，WAL 下读写本来互不阻塞，前提是**别共用同一条连接**。

**A/B 实测**（并发写 300 条 activity + 每 10 条一次 50KB 的 llm_record，同时读 40 次任务列表）：

| 模式 | 中位 | p90 | 最大 |
|---|---|---|---|
| 改造前（单连接） | 1.6 ms | 2.3 ms | **224.1 ms** |
| 改造后（只读池） | 1.6 ms | 1.9 ms | **2.9 ms** |

中位数一样（正常时都快），**决定性的是尾部：224ms → 2.9ms**。
体感上的"卡一下"就是这些尾部。

### 6.4 `arena._save()` 去重
`bench.tsec.state` 是 18KB JSON，34 处调用点、进度 tick 每 6 秒一次/每任务。
现在"内容没变且 5 秒内刚写过"直接跳过，减少无谓写。

### 6.5 接口实测（暖态，24 题库）
| 接口 | 改造前（冷/热） | 现在 |
|---|---|---|
| `/api/tasks` | 366 ms / — | 8–37 ms（首次 542ms 是冷启动） |
| `/api/tasks/{id}/activity` | 25 ms | 7–8 ms |
| `/api/tasks/{id}/graph` | 48 ms | 未测 |

### 6.6 仍未做
- 大正文归档（`llm_records.request/response` 23.3MB、`exchanges` 5.2MB）
- checkpoint 按线程裁剪（现在只做了一次性 VACUUM）
- 工具分组/按需加载（要先拆 `core/tools.py`）

---

## 七、第二期实施：归档 / checkpoint 裁剪 / 按任务分库

### 7.1 大正文归档（`qsight/db/archive.py` + `tools/gc_now.py`）
- 超过 N 天、长度 ≥2KB 的正文写入 `data/archive/<digest[:2]>/<sha1>.txt`，
  库里原位置换成 `sha1:<digest>:<长度>`；行不删、列不删，只是正文外置；
- 内容寻址：同一份正文只存一个文件；
- `resolve()` 还原：先按分桶直连，再查 `_index.json`（归档时生成），
  **0.3ms**；旧实现用 `rglob` 扫 3186 个文件要 **1.7 秒**；
- 读接口透明还原：`/api/traffic/blob`、`/api/traffic/exchange`、`/api/llm/records`。

**实跑（6h 评测那套库）**：
```
归档 3760 个字段 / 21.69 MB
qsight.db  70.8 MB → 40.5 MB
archive/   3186 个文件 / 20.7 MB（可随时还原）
```

### 7.2 checkpoint 按线程裁剪
`db/retention.py` 本来就有 `prune()`，问题在于**没开 vacuum**（空闲页占到 89%）。
现在周期 GC 在"没有 running/queued 任务"时才 `vacuum=True`（VACUUM 要独占锁，
跑任务时做会挡住写入）。

**实跑**：删 217 条 checkpoint / 694 条 writes，`checkpoints.db 14.1 MB → 9.3 MB`。

### 7.3 按任务分库（`qsight/db/shard.py` + CLI）
`export_task()` 把某任务在 22 张表里的行 `CREATE TABLE AS SELECT` 到
`data/tasks/<task_id>.db`（附 `.json` 元数据），`delete_task_rows()` 按依赖顺序清主库。
**删任务 = 移一个文件**，不再逐表 DELETE + VACUUM。

**实跑**：bctf2026-40 → 335 行 / 0.24MB，shard 文件可直接用 sqlite3 打开。
**边界**：`assets` 跨任务共享、`knowledge/settings/agents` 全局，都不搬。

### 7.4 修完之后还剩什么慢

`/api/tasks` 在进程内是 **1–3 ms**，但 HTTP 层实测中位 19ms、偶发 120ms；
而 `/api/health`（几乎零逻辑）的偶发峰值也有 121ms —— 说明**剩下的是 HTTP/事件循环层的抖动**，
不是 SQLite。真正还值得做的是**减载荷**：
`/api/traffic?limit=50` 一次返回 1.4MB、`activity` 一次 318KB，这两个才是"页面转圈"的主因。

### 7.5 运维用法
```
python tools/gc_now.py --bodies --days 7 --vacuum     # 归档超期正文
python tools/gc_now.py --checkpoints --vacuum         # 裁 checkpoint
python tools/gc_now.py --shard bctf2026-36 --delete   # 分库并从主库删除
python tools/gc_now.py --bodies --dry-run             # 只看会动什么
```

