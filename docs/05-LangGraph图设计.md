# 05 · LangGraph 图设计（v0.2 · 任务级单图）

> **这是一次真正的框架级重构**：v0.1 是“LangGraph 跑单次会话 + 自研调度器”，v0.2 把**整个任务**
> 收敛成一张 `StateGraph`——目标分解、规划、并发执行、回收、收尾都是图里的节点/边，
> 暂停/恢复/审批全部交给 checkpointer 与 `interrupt`。代码：`qsight/graphs/task.py`、`worker.py`。

---

## 1. 图结构

```
                    ┌──────────────────────────────┐
                    │                              │
START → intake → plan ──(Send × N)──► work × N ──► collect ──┐
                    │                                        │
                    └──(done / 无意图)──► finalize → END ◄───┘
```

```python
g = StateGraph(TaskState)
g.add_node("intake", intake)         # 目标分解（LLM → goals 落库）
g.add_node("plan", plan)             # LLM 输出 JSON 计划 → 意图落库
g.add_node("work", worker_subgraph)  # Send 扇出的执行子图
g.add_node("collect", collect)       # 回收本轮结果、写活动流
g.add_node("finalize", finalize)     # 判定收尾原因、落任务终态

g.add_edge(START, "intake")
g.add_edge("intake", "plan")
g.add_conditional_edges("plan", fanout, ["work", "finalize"])
g.add_edge("work", "collect")
g.add_conditional_edges("collect", after_collect, {"plan": "plan", "finalize": "finalize"})
g.add_edge("finalize", END)
```

| 节点 | 输入 | 产出 | 说明 |
| --- | --- | --- | --- |
| `intake` | task_id / goal | `goals[]` | 已有目标则跳过；否则 LLM 分解后写 `exploration_nodes(kind=goal)` |
| `plan` | 态势 + 轮次 | `plan[]`、`done` | LLM 只输出 JSON（`{"done":…,"intents":[…]}`），程序侧去重、落库、补 `spawns` 边 |
| `fanout` | `plan[]` | `Send` 列表 / `finalize` | **并发在这里发生**：每条意图一个 `work` 分支 |
| `work` | `{intent}` | `results[]` | ReAct 子图：agent ⇄ tools，写回事实/资产/漏洞 |
| `collect` | `results[]` | — | 汇总本轮产出写活动流 |
| `after_collect` | done / round / max_rounds | `plan` / `finalize` | 循环还是收尾 |
| `finalize` | 目标状态 | `terminal` | `completed` / `max_rounds` / `no_new_direction` |

---

## 2. 状态与 reducer

```python
class TaskState(TypedDict, total=False):
    task_id: str
    goal: str
    scope: str
    round: Annotated[int, max_int]                       # 轮次只增
    goals: Annotated[list[dict], merge_by_id]
    plan: Annotated[list[dict], replace]                 # 本轮计划（覆盖，防重复派单）
    intents: Annotated[list[dict], merge_by_id]          # 历史（观测）
    results: Annotated[list[dict], merge_results]        # Send 并发写 → 按 intent_id 合并
    done: bool
    terminal: str
```

三个通道语义必须分清，这是并发图最容易错的地方：

| 通道 | reducer | 原因 |
| --- | --- | --- |
| `plan` | `replace`（覆盖） | 每轮只派本轮意图；若用 merge，历史意图会被反复扇出 |
| `results` | `merge_results`（按 intent_id） | N 个 `work` 在同一超步写同一个通道 |
| `goals`/`intents` | `merge_by_id` | 多次写入不丢 |

> `work` 子图通过 `output_schema=WorkerOutput` 只暴露 `results`，父图不会被子图的内部字段污染。

---

## 3. `Send` 扇出：这次真的用了框架原语

```python
def fanout(state):
    if state.get("done") or not state.get("plan"):
        return "finalize"
    return [Send("work", {"intent": item}) for item in state["plan"]]
```

- 同一超步内并行执行 N 个 worker 分支，`collect` 在**全部完成后**执行一次；
- 并发上限由 `plan` 节点的意图数控制（`QS_PLANNER_MAX_INTENTS`），不再需要自建信号量；
- 每个分支的 `interrupt`（审批）会让**整个超步**挂起——这是 LangGraph 的语义，也是我们选择
  “审批单点化”的原因（见 §5）。

---

## 4. worker 子图

```
START → prepare → agent → (tools → agent)* → settle → END
```

| 节点 | 职责 |
| --- | --- |
| `prepare` | 取意图 + 锚定资产，渲染 worker prompt，意图置 `running` |
| `agent` | LLM 决策；注入 steer；裁剪上下文；步数 +1 |
| `tools` | `ToolNode`：`http_request` / `bash` / `record_fact` / `insert_assets` / `report_finding` / `request_tool_approval` … |
| `settle` | 有写入 → `completed`，无写入 → `no_result`；写回意图终态与 `results` |

**工具仍然是唯一执行入口**：范围策略、命令守卫、环境清洗、内容围栏、审计全部在工具层，
与图结构无关——这是安全边界不随编排方式变化的关键。

---

## 5. `interrupt` 与审批（语义与坑）

审批工具内部：

```python
decision = interrupt({"kind": "tool_approval", "approval_id": aid, "tool": tool,
                      "command": command, "reason": reason})
```

恢复：

```python
await graph.astream(Command(resume={"decision": "allow", "note": "ok"}), config,
                    stream_mode="updates", durability="async")
```

四个必须遵守的约束：

1. **`interrupt()` 是工具第一行业务逻辑**：恢复时节点重放，之前的副作用必须幂等
   （审批记录按 `(thread_id, tool, command)` 先查后建）；
2. **必须有 checkpointer**：`AsyncSqliteSaver`（v0.1/0.2）/ `AsyncPostgresSaver`（v0.3）；
3. **`durability="async"`**：否则中断点没有中间存档，重启后无法恢复；
4. **一次超步只允许一个审批**：`Send` 扇出多个分支时，多个 `interrupt` 需要按 id 映射恢复
   （`Command(resume={interrupt_id: value})` 支持，但人类体验差）。默认 `planner_max_intents=1`
   时天然只有一个；提高并发时建议把审批类工具限制在“串行意图”里。

---

## 6. 暂停 / 恢复（不再自研调度）

| 操作 | 实现 |
| --- | --- |
| 暂停 | `asyncio.Task.cancel()`；checkpointer 保留最后一个超步 |
| 恢复 | `graph.astream(None, config)` —— 从 checkpoint 继续，不是重跑 |
| 停止 | 取消 + `tasks.status=stopped` |
| 审批 | `graph.astream(Command(resume=…), config)` |
| 进程重启 | v0.2：任务需重新触发；v0.3：启动时扫描 `running` 任务并 `astream(None)` 续跑 |

这就是“把调度交给框架”的收益：**同一份状态机既支持实时运行，也支持断点续跑**，不需要维护
`paused/deleting/settling/deadline` 之类的旁路状态表。

---

## 7. 与 v0.1 的对照（为什么改）

| 维度 | v0.1（混合） | v0.2（图原生） |
| --- | --- | --- |
| 任务编排 | `TaskRuntime` 自建唤醒/去抖/派单/回收 | 一张 `TaskState` 图，`Send` 并发，边即控制流 |
| planner | 独立图 + 工具写库 | `plan` 节点输出 JSON，程序落库 |
| 恢复 | 自建 pending 通道 + per-intent thread | checkpointer + `Command(resume)` |
| 暂停 | 取消 task + 标记 | 取消 task，`astream(None)` 续跑 |
| 代码量 | runtime 400+ 行 | manager 200 行 + runner 180 行 |
| 可观测 | 自建 activity 汇总 | 节点更新流（`stream_mode="updates"`）直接映射活动流 |

> 保留的东西：**双图真值库、工具层安全边界、审批语义、prompt 与协议**。改掉的是**编排方式**。

---

## 8. 图测试清单（已实现）

| 测试 | 断言 |
| --- | --- |
| `test_task_graph_full_loop` | 目标→规划→扇出→写回→第二轮判定→`completed`；有 `spawns`/`yields` 边 |
| `test_plan_json_is_parsed_and_deduped` | JSON 解析、重复方向去重（只留一条意图） |
| `test_worker_approval_interrupt_and_resume` | 挂起、pending 落库、`Command(resume)` 后完成 |
| `test_worker_scope_violation_is_blocked` | 越界请求拿不到数据且留痕 |
| `test_task_closed_loop`（API） | 端到端：创建→完成，活动流/图/资产可查 |

跑法：`python -m pytest tests/test_graphs.py tests/test_api.py -q`。
