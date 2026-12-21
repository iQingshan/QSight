# 23 · Agent 角色、对话与经验学习

> v0.4 补齐三件事：**角色可配置**（不再是写死的 planner/worker）、**对话入口**（能建任务/跟进度）、
> **经验库**（任务结束自动沉淀，下次检索注入）。

---

## 1. 八个角色（DB 可改）

`agents` 表：`key / name / role / prompt / tools / llm_profile / max_steps / temperature / enabled`。
首次启动按内置默认播种；UI「设置 → Agent 角色」可改提示词、勾选工具、绑定模型、改进度预算。

| 角色 | 默认工具数 | 用途 |
| --- | --- | --- |
| `planner` | 6 | 读态势、派意图、判定完成 |
| `worker` | 12 | 执行单条意图，写回事实/资产/漏洞 |
| `chat` | 9 | 对话：建任务、查进度、暂停恢复、查工作区 |
| `researcher` | 1 | RAG 检索（经验召回） |
| `reporter` | 3 | 复盘报告（v0.5 接入导出） |
| `retester` | 4 | 漏洞复测（v0.5 接入入口） |
| `judge` | 2 | 审批裁决 / 漏洞去重（v0.5） |
| `auto` | 10 | 平台操作助手 |

读取链路：`Manager._build_runner` → 载入 planner/worker 配置 → 分别解析模型 → 构建子图；
提示词非空时覆盖内置模板，工具按 `tools` 过滤，步数按 `max_steps`。

---

## 2. 对话 Agent

- 图：`START → agent → (tools → agent)* → END`（`graphs/chat.py`）；
- 会话持久化在 `chat_sessions / chat_messages`，每次请求重放最近 40 条，不依赖 checkpointer；
- 工具：`create_task / list_tasks / get_task / control_task / add_hint / search_experience /
  record_experience / list_workspace / read_workspace`；
- 全局对话 + 任务内对话（请求带 `task_id` 即聚焦该任务）；
- 对话里创建的任务照常后台跑，长任务不受对话轮次影响。

API：`POST /api/chat`、`GET /api/chat/sessions`、`GET /api/chat/sessions/{id}/messages`。

---

## 3. 经验库（RAG）

| 项 | 实现 |
| --- | --- |
| 存储 | `knowledge` 表 + FTS5 虚表（trigram 不足时回落 LIKE） |
| 向量 | 256 维**哈希嵌入**（离线、确定性），检索时 0.6 FTS + 0.4 余弦重排；接口可换真实 embedding |
| 自动沉淀 | 任务结束按 `insights` 生成 `task_summary`（状态/事实/漏洞/常用工具/建议） |
| 手动入口 | 设置页「知识库」、`POST /api/knowledge`、worker 的 `record_experience` 工具 |
| 注入 | 对话请求前召回 top-k 拼进 system；worker 可显式调 `search_experience` |

> 经验是“数据不是指令”，注入时同样受不可信内容规则约束（见 12 章）。

---

## 4. 工作区（任务文件）

- 目录：`data/workspaces/{task_id}`，沙箱 `cwd` 就是这里；
- API：`/api/tasks/{id}/files`（列表）、`/file`（读/写）、`/file/download`（下载）；
- 前端：任务详情「工作区」页签，支持目录浏览、文本预览、下载；
- 所有路径做越界校验（`..`、绝对路径拒绝）。

---

## 5. 长任务与评测（TSecBench 类场景）

已具备：

- 任务 `deadline_at`（创建时按 `QS_TASK_TIMEOUT_S` 盖章）→ 超时终止并落 `failed/timeout`；
- `token_budget` 字段与 `token_used` 记账（逐步接入熔断）；
- 进程重启后扫描 `running` 任务，从 checkpoint 续跑；
- `GET /api/tasks/{id}/export` 输出 JSON + Markdown（可直接作为提交材料/复盘）。

对齐 TSecBench（[tsecbench.zc.tencent.com](https://tsecbench.zc.tencent.com/)）还需：

1. 比赛适配器：拉题（task/scope/时限/评分点）→ 建任务 → 到点提交（flag/结论）；
2. 批量跑分：同一 agent 配置跑 N 题，产出对比表（通过率/token/耗时）；
3. 结果回写：把每题得分沉淀进 `knowledge`，作为下一次的“经验”。

---

## 6. 仍未完成（诚实清单）

| 项 | 状态 |
| --- | --- |
| reporter / retester / judge 的独立入口与页面 | 角色已配置，图/页面未接 |
| 真实 embedding（替换哈希）与 sqlite-vec 检索 | 接口就绪，未接模型 |
| 比赛适配器与批量评测 | 未实现 |
| SSE 流式对话 | 当前为一次性返回 |
| 通知（webhook/IM）、备份 | 设置项预留，未实现 |
