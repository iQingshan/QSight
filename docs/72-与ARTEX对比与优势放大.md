# 72 · 与 ARTEX 对比，放大重构优势

> ARTEX（Go，479 文件 / 134,291 行）是上游；QSight 是 LangGraph 重构（179 文件 Python）。
> 这轮结论：**不要照搬它的 36 个组件，要把我们独有的三件事做深**。

---

## 一、同能力下的代码量对比

| ARTEX 模块 | 行数 | QSight 对应 |
| --- | --- | --- |
| server（HTTP + 前端集成） | 58,293 | `api/routes/*` |
| db（SQLite 访问层） | 36,733 | `db/store.py`（1 个文件） |
| agent（核心循环，36 组件） | 13,923 | `graphs/` 8 文件 + `core/` 8 文件 |
| intercept / notify / traffic | 15,330 | 合并进 `core/tools.py` + `routes/` |
| llmpool / llmrec / llmhttp | 1,758 | `llm/router.py` + `records.py` |
| 其余（evidence/mcp/selfupdate/…） | 7,754 | 分散在 routes 与 tools |

ARTEX 的 `agent/` 目录有 **36 个组件**：
`assembly, auto_title, cancelcause, capture, chat, coldgraph, compaction, constraints,
credentials, deepseek_search, deferred, finding_cases, finding_recorder, finding_workflow,
gemini, goals, intelligence, mainagent, noa, planner, prompt, promptcatalog, provider,
request_limiter, retester, runinfo, side_questions, taskclock, terminalreason, toolcatalog,
tools, tools_digest, tools_insert, webfetch, worker, wrapup`

我们是**图 + 少量节点**：`plan → Send → worker → collect → plan … → finalize`，
状态、断点、并发由 LangGraph 负责，不用自己写调度。

### 能力覆盖检查（关键词扫描）

| ARTEX 机制 | QSight | 说明 |
| --- | --- | --- |
| taskclock（时间预算） | ✅ | `deadline_at` + 进展续期 |
| compaction（上下文压缩） | ✅ | `compact_facts` + digest 节点 |
| coldgraph（冷数据） | ✅ | digest / expand_digest |
| wrapup（收尾） | ✅ | `finalize` + 目标核验 |
| side_questions | ✅ | `side_questions` 表 |
| tools_digest | ✅ | `_summarize_tool_run` |
| intelligence（情报） | ✅ | `intelligence` 表 |
| **deferred（MCP 工具延后暴露）** | ❌ | 我们 MCP 只做管理，没注入 agent 工具面 |
| **request_limiter（HTTP 限流）** | ❌ | 缺，对目标站点可能打太快 |
| **finding_cases（漏洞案例库）** | ⚠️ | 有 findings 表，没有"案例复用" |
| **blackboard（黑板）** | ⚠️ | planner/worker 通过 DB 交换，没有显式黑板 |

---

## 二、我们真正的优势（重构带来的）

### 1. 上下文可任意裁剪

ARTEX 靠外部库（`norma`）做模型驱动压缩；我们的状态是显式 SQLite 行 + 图 state，
**可以按任何维度裁剪**：相关性、时效、血缘、成本。

### 2. 可观测性内建

每次 LLM 调用（`llm_records`）、每次工具调用（`tool_runs`）、每条活动（`activity`）落库。
ARTEX 有 `llmrec`，但没有"按轮次/意图聚合的成本视图"，我们能直接算出：
`worker 平均 10k tokens/次`、`每意图 31–45 次工具调用`、`空转 234 次`。

### 3. 经验闭环

`playbook`（按题族蒸馏打法）+ `episode`（成功动作序列）+ 失败记录。
ARTEX 只有 `intelligence` 表，没有蒸馏。

### 4. 评测编排（ARTEX 完全没有）

`guard / arena`：容器生命周期、并发槽位、flag 扫描、断点续跑、状态自愈。

---

## 三、这轮落地的两项（放大优势而不是补组件）

### A. worker 事实按相关性裁剪

之前固定"最近 6 条"，经常塞进一堆与当前意图无关的旧结论。
现在按**与意图的词面重叠**排序取 6 条，其余压成一行计数：

```
- #10151 目标端口 80 返回 200
- #10165 flag{9c2a8cd4…} 已提交
- （另有 12 条与本次意图关系不大的事实，需要时用 list_facts 查）
```

### B. supervisor 改成信号触发

原来每 3 轮才检查一次。现在**空转累计 ≥6 次**时，每两轮就查一次：

```sql
SELECT SUM(ok=0) FROM tool_runs
WHERE task_id=? AND error IN ('duplicate_request','blind_enumeration','duplicate_tcp')
```

没有信号时仍按周期兜底——两条路径取"或"。

---

## 四、下一步该补的（按 ROI）

| 优先 | 项 | 理由 |
| --- | --- | --- |
| P0 | **request_limiter** | 缺了它，高并发探测可能把靶打挂（ARTEX 有，说明踩过） |
| P1 | **deferred / MCP 工具注入** | 我们的 MCP 只拿来管理，没进 agent 工具面，等于白配 |
| P2 | **finding_cases 案例复用** | 同一类漏洞跨任务复用证据链，减少重复验证 |

---

## 五、验证

```
python -m pytest -q     181 passed
```
