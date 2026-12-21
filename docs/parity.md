# ARTEX 对齐进度（自动生成）

> 由 `python tools/parity_audit.py` 生成。每完成一批功能重跑，覆盖率变化即进度。

## 总览

| 维度 | 对齐 |
| --- | --- |
| API 路由（暴露） | 315/315 (100%) |
| 其中真实实现 | 315/315 (100%) |
| 领域工具 | 27/27 (100%) |
| Agent 角色 | 9/9 (100%) |
| 前端页面（规划覆盖） | 21/21 (100%) |
| 前端路由（实际构建） | 8 条：/, /approvals, /chat, /logs, /ops, /settings, /task, /tasks |

## 已对齐的路由

- `DELETE /api/agents/{}`
- `DELETE /api/asset-intercept/rules/{}`
- `DELETE /api/assets`
- `DELETE /api/companies/{}`
- `DELETE /api/conversations/{}`
- `DELETE /api/exploration/finding-cases/{}/members/{}`
- `DELETE /api/exploration/findings`
- `DELETE /api/exploration/findings/{}`
- `DELETE /api/intercept/rules/{}`
- `DELETE /api/llm/profiles/{}`
- `DELETE /api/llm/records`
- `DELETE /api/mcp-server/tokens/{}`
- `DELETE /api/mcp/{}`
- `DELETE /api/notify/channels/{}`
- `DELETE /api/schedules/{}`
- `DELETE /api/settings/proxy-pool/{}`
- `DELETE /api/skills/{}`
- `DELETE /api/skills/{}/files/{}`
- `DELETE /api/task-archives/{}`
- `DELETE /api/task-categories/{}`
- `DELETE /api/task-templates/{}`
- `DELETE /api/tasks/{}`
- `DELETE /api/tasks/{}/assets/{}`
- `DELETE /api/tasks/{}/constraints/{}`
- `DELETE /api/tasks/{}/goals/{}`
- `DELETE /api/tasks/{}/intercept-rules/{}`
- `DELETE /api/tasks/{}/scope/{}`
- `DELETE /api/tools/custom/{}`
- `DELETE /api/traffic`
- `DELETE /api/traffic/all`
- `DELETE /api/traffic/hosts`
- `DELETE /api/triggers/{}`
- `DELETE /api/workspace/delete`
- `GET /api/agents`
- `GET /api/agents/{}`
- `GET /api/agents/{}/prompts`
- `GET /api/agents/{}/triggers`
- `GET /api/agents/{}/variables`
- `GET /api/agents/{}/visibility`
- `GET /api/asset-intercept/rules`
- `GET /api/assets`
- `GET /api/assets/counts`
- `GET /api/assets/{}/intelligence`
- `GET /api/assets/{}/intelligence/{}`
- `GET /api/assets/{}/intelligence/{}/traffic/{}`
- `GET /api/audit`
- `GET /api/auth/status`
- `GET /api/basic-auth/check`
- `GET /api/chat/mentions`
- `GET /api/commands`
- `GET /api/commands/stats`
- `GET /api/companies`
- `GET /api/companies/{}`
- `GET /api/conversations`
- `GET /api/conversations/{}/messages`
- `GET /api/conversations/{}/messages/{}`
- `GET /api/exploration/activity`
- `GET /api/exploration/activity/history`
- `GET /api/exploration/activity/stream`
- `GET /api/exploration/activity/{}`
- `GET /api/exploration/finding-case-review`
- `GET /api/exploration/finding-case-suggestions`
- `GET /api/exploration/finding-cases`
- `GET /api/exploration/finding-cases/{}`
- `GET /api/exploration/finding-cases/{}/members`
- `GET /api/exploration/findings`
- `GET /api/exploration/findings/asset-tree`
- `GET /api/exploration/findings/export`
- `GET /api/exploration/findings/groups`
- `GET /api/exploration/findings/retests/active`
- `GET /api/exploration/findings/stats`
- `GET /api/exploration/findings/{}`
- `GET /api/exploration/findings/{}/lineage`
- `GET /api/exploration/findings/{}/retests`
- `GET /api/exploration/frontier`
- `GET /api/exploration/graph`
- `GET /api/exploration/intents`
- `GET /api/exploration/main-sessions`
- `GET /api/exploration/nodes`
- `GET /api/exploration/tokens`
- `GET /api/health`
- `GET /api/intercept/history`
- `GET /api/intercept/history/{}`
- `GET /api/intercept/history/{}/execution`
- `GET /api/intercept/judge`
- `GET /api/intercept/judge/usage`
- `GET /api/intercept/pending`
- `GET /api/intercept/pending/summary`
- `GET /api/intercept/pending/{}`
- `GET /api/intercept/rules`
- `GET /api/intercept/task/{}`
- `GET /api/intercept/tool-config`
- `GET /api/llm`
- `GET /api/llm/pool`
- `GET /api/llm/profiles`
- `GET /api/llm/records`
- `GET /api/llm/records/by-model`
- `GET /api/llm/records/tasks`
- `GET /api/llm/records/{}`
- `GET /api/llm/retry-policy`
- `GET /api/logs`
- `GET /api/logs/history`
- `GET /api/logs/stream`
- `GET /api/mcp`
- `GET /api/mcp-server/audit`
- `GET /api/mcp-server/settings`
- `GET /api/mcp-server/tokens`
- `GET /api/mcp/{}/tools`
- `GET /api/notify/channels`
- `GET /api/notify/deliveries`
- `GET /api/notify/meta`
- `GET /api/report`
- `GET /api/schedules`
- `GET /api/schedules/{}`
- `GET /api/settings`
- `GET /api/settings/basic-auth`
- `GET /api/settings/proxy-pool`
- `GET /api/side-questions/{}/events`
- `GET /api/skills`
- `GET /api/skills/missing`
- `GET /api/skills/{}/files`
- `GET /api/skills/{}/files/{}`
- `GET /api/skills/{}/usage`
- `GET /api/stats`
- `GET /api/sync/scopesentry/projects`
- `GET /api/sync/scopesentry/status`
- `GET /api/sync/scopesentry/tasks`
- `GET /api/system/backup/export`
- `GET /api/system/backup/status`
- `GET /api/system/metrics`
- `GET /api/task-archives`
- `GET /api/task-archives/{}`
- `GET /api/task-categories`
- `GET /api/task-templates`
- `GET /api/tasks`
- `GET /api/tasks/{}`
- `GET /api/tasks/{}/asset-mapping/status`
- `GET /api/tasks/{}/asset-refs`
- `GET /api/tasks/{}/chat/status`
- `GET /api/tasks/{}/constraints`
- `GET /api/tasks/{}/coverage`
- `GET /api/tasks/{}/coverage-graph`
- `GET /api/tasks/{}/files`
- `GET /api/tasks/{}/files/all`
- `GET /api/tasks/{}/files/archive`
- `GET /api/tasks/{}/files/download`
- `GET /api/tasks/{}/files/preview`
- `GET /api/tasks/{}/files/read`
- `GET /api/tasks/{}/goals`
- `GET /api/tasks/{}/intelligence`
- `GET /api/tasks/{}/intelligence/{}`
- `GET /api/tasks/{}/intelligence/{}/traffic/{}`
- `GET /api/tasks/{}/intent-assets`
- `GET /api/tasks/{}/intercept-rules`
- `GET /api/tasks/{}/llm/resolution`
- `GET /api/tasks/{}/scope`
- `GET /api/tasks/{}/topology-mapping/status`
- `GET /api/tokens/conversations`
- `GET /api/tokens/daily`
- `GET /api/tokens/usage`
- `GET /api/tools`
- `GET /api/traffic`
- `GET /api/traffic/blob`
- `GET /api/traffic/exchange`
- `GET /api/traffic/hosts`
- `GET /api/update/check`
- `GET /api/update/settings`
- `GET /api/update/stream`
- `GET /api/version`
- `GET /api/visibility/skill/{}`
- `GET /api/visibility/{}/{}`
- `GET /api/workspace/download`
- `GET /api/workspace/list`
- `GET /api/workspace/preview`
- `GET /api/workspace/read`
- `PATCH /api/agents/{}`
- `PATCH /api/conversations/{}`
- `PATCH /api/conversations/{}/profile`
- `PATCH /api/exploration/findings/{}`
- `PATCH /api/notify/channels/{}`
- `PATCH /api/schedules/{}`
- `PATCH /api/schedules/{}/metadata`
- `PATCH /api/schedules/{}/remark`
- `PATCH /api/task-categories/{}`
- `PATCH /api/task-templates/{}`
- `PATCH /api/tasks/{}`
- `PATCH /api/tasks/{}/category`
- `PATCH /api/tasks/{}/constraints/{}`
- `PATCH /api/tasks/{}/goals/{}`
- `PATCH /api/tasks/{}/intelligence/{}`
- `PATCH /api/triggers/{}`
- `POST /api/active`
- `POST /api/agents`
- `POST /api/agents/{}/prompt/preview`
- `POST /api/agents/{}/prompt/reset`
- `POST /api/agents/{}/triggers`
- `POST /api/agents/{}/wrapup/reset`
- `POST /api/agents/{}/wrapup/task-timeout/reset`
- `POST /api/asset-intercept/rules`
- `POST /api/asset-intercept/rules/{}/toggle`
- `POST /api/assets`
- `POST /api/auth/change-password`
- `POST /api/auth/init`
- `POST /api/auth/login`
- `POST /api/chat`
- `POST /api/chat/upload`
- `POST /api/companies`
- `POST /api/companies/reattribute`
- `POST /api/companies/{}/scope`
- `POST /api/conversations`
- `POST /api/conversations/delete/batch`
- `POST /api/conversations/{}/messages`
- `POST /api/conversations/{}/stop`
- `POST /api/exploration/finding-case-review`
- `POST /api/exploration/finding-case-suggestions/{}`
- `POST /api/exploration/finding-cases`
- `POST /api/exploration/findings/{}/deepen`
- `POST /api/exploration/findings/{}/generate-report`
- `POST /api/exploration/findings/{}/retests`
- `POST /api/exploration/main-session/new`
- `POST /api/gc`
- `POST /api/intercept/pending/{}/decide`
- `POST /api/intercept/rules`
- `POST /api/intercept/rules/{}/toggle`
- `POST /api/llm`
- `POST /api/llm/models`
- `POST /api/llm/pool/reset`
- `POST /api/llm/profiles`
- `POST /api/llm/profiles/active`
- `POST /api/llm/retry-policy`
- `POST /api/llm/test`
- `POST /api/mcp`
- `POST /api/mcp-server/tokens`
- `POST /api/mcp-server/tokens/{}/revoke`
- `POST /api/mcp/{}/refresh`
- `POST /api/notify/channels`
- `POST /api/notify/channels/{}/test`
- `POST /api/notify/deliveries/{}/retry`
- `POST /api/repeater/send`
- `POST /api/schedules`
- `POST /api/schedules/{}/pause`
- `POST /api/schedules/{}/resume`
- `POST /api/schedules/{}/run-now`
- `POST /api/settings/proxy-pool/import`
- `POST /api/settings/proxy-pool/test-all`
- `POST /api/settings/proxy-pool/{}/activate`
- `POST /api/settings/proxy-pool/{}/test`
- `POST /api/settings/proxy/test`
- `POST /api/settings/python/detect`
- `POST /api/settings/web-search/test`
- `POST /api/side-questions/{}/cancel`
- `POST /api/skills`
- `POST /api/skills/upload`
- `POST /api/skills/{}/dirs`
- `POST /api/sync/scopesentry/datasource`
- `POST /api/sync/scopesentry/sync`
- `POST /api/system/backup/restore`
- `POST /api/task-archives/delete/batch`
- `POST /api/task-archives/restore/batch`
- `POST /api/task-archives/{}/restore`
- `POST /api/task-categories`
- `POST /api/task-templates`
- `POST /api/tasks`
- `POST /api/tasks/archive/batch`
- `POST /api/tasks/category/batch`
- `POST /api/tasks/control/batch`
- `POST /api/tasks/{}/archive`
- `POST /api/tasks/{}/asset-mapping`
- `POST /api/tasks/{}/assets`
- `POST /api/tasks/{}/chat/stop`
- `POST /api/tasks/{}/constraints`
- `POST /api/tasks/{}/control`
- `POST /api/tasks/{}/goals`
- `POST /api/tasks/{}/intelligence/{}/credentials/retry`
- `POST /api/tasks/{}/intents/rerun-blocked`
- `POST /api/tasks/{}/intents/{}/control`
- `POST /api/tasks/{}/intents/{}/messages`
- `POST /api/tasks/{}/intents/{}/rerun`
- `POST /api/tasks/{}/intercept-rules`
- `POST /api/tasks/{}/intercept-rules/{}/toggle`
- `POST /api/tasks/{}/proxy/test`
- `POST /api/tasks/{}/resume`
- `POST /api/tasks/{}/scope`
- `POST /api/tasks/{}/topology-mapping`
- `POST /api/tools/custom`
- `POST /api/tools/custom/test`
- `POST /api/tools/{}/reset`
- `POST /api/update/apply`
- `POST /api/update/rollback`
- `POST /api/visibility/skill/toggle`
- `POST /api/visibility/toggle`
- `POST /api/workspace/mkdir`
- `POST /api/workspace/upload`
- `POST /api/workspace/write`
- `PUT /api/agents/{}/config`
- `PUT /api/agents/{}/prompt`
- `PUT /api/agents/{}/visibility`
- `PUT /api/agents/{}/wrapup`
- `PUT /api/agents/{}/wrapup/task-timeout`
- `PUT /api/asset-intercept/rules/{}`
- `PUT /api/exploration/finding-cases/{}/report`
- `PUT /api/intercept/judge`
- `PUT /api/intercept/rules/{}`
- `PUT /api/intercept/tool-config`
- `PUT /api/mcp-server/settings`
- `PUT /api/settings`
- `PUT /api/settings/basic-auth`
- `PUT /api/settings/proxy-pool/{}`
- `PUT /api/skills/{}/files/{}`
- `PUT /api/skills/{}/meta`
- `PUT /api/tasks/{}/intercept-rules/{}`
- `PUT /api/tasks/{}/llm`
- `PUT /api/tools/custom/{}`
- `PUT /api/tools/{}`
- `PUT /api/update/settings`

## 缺口路由（按分组）

## 工具缺口

- 无

## 角色缺口

- 无

## 子系统完成度

| 子系统 | 状态 | 证据 |
| --- | --- | --- |
| 任务图（intake/plan/Send/collect/finalize） | ✅ | graphs/task.py + test_task_graph_full_loop |
| worker 子图 / 工具写回 | ✅ | graphs/worker.py + tools 27/27 |
| 沙箱（local/docker） | ✅ | sandbox/base.py + tests/test_sandbox.py |
| 范围策略 / egress / 命令守卫 | ✅ | security/* + tests/test_security.py |
| 人工审批 interrupt | ✅ | core/tools.py:_ask + test_worker_approval_interrupt_and_resume |
| judge 判定链（规则+可选 LLM） | ✅ | intercept/judge.py + judge/evaluate 端点 |
| RAG（闸门+相似度去重+自动沉淀） | ✅ | rag/__init__.py + runner._learn |
| 复测执行图 | ✅ | graphs/retester.py + test_retester_graph_writes_verdict |
| 归并执行图 | ✅ | graphs/finding_merge.py + test_merge_graph_creates_case |
| 比赛适配（拉题/提交/对比） | ✅ 本地假平台校准 | bench/client.py + tests/test_v07_bench.py |
| mitmproxy 端到端 | 🟡 内核+生命周期已就绪，未安装未联调 | proxy/recorder.py, proxy/runner.py |
| LLM 调用记录（可审计） | ✅ | llm/records.py + /api/llm/records* |
| 复测历史落库 | ✅ | retests 表 + /api/exploration/findings/{}/retests |
| 任务归档 / 恢复成新任务 | ✅ | store.archive_task/restore_archive + /api/task-archives/* |
| 技能包安装（zip 防穿越）/ 使用计数 | ✅ | skills.py + /api/skills/upload, /usage |
| MCP 客户端（initialize→tools/list） | ✅ | mcp_client.py + /api/mcp/{}/tools |
| 自更新（git pull --ff-only / reset） | ✅ | selfupdate.py + /api/update/apply,rollback |
| ScopeSentry 同步 | ✅ | scopesentry.py + /api/sync/scopesentry/* |
| 对话停止（回合边界） | ✅ | manager.stop_chat + /api/conversations/{}/stop |
| 参数级扫描器（xss/sqli/遍历/IDOR/暴露/口令） | ✅ | core/tools.py:http_scan + tests/test_scan_tool.py |
| 评测靶场 + 确定性判分器 | ✅ 7/7（repeat=2 共 14/14） | demo/lab/lab_server.py + tools/agent_eval.py |
| 占位端点 | ✅ 无 | tools/parity_audit.py STUBS 台账 |

## 前端页面规划

- dashboard → /
- tasks → /tasks
- task-detail → /task（含 activity/graph/findings/assets/approvals/files 六个分区）
- assets → /task · assets 分区
- findings → /task · findings 分区
- traffic → /ops · 流量（exchanges 检索/清空）
- workspace → /task · files 分区
- llm-records → /ops · 模型调用（真实 llm_records）
- interviews → /chat
- schedules → /ops · 调度（/api/schedules）
- repeater → /ops · 重放器（/api/repeater/send）
- system:agents → /settings · agents 分组
- system:llm → /settings · models 分组
- system:intercept → /settings · security 分组
- system:mcp → /ops · MCP（initialize→tools/list）
- system:skills → /ops · 技能包（上传/文件/使用计数）
- system:tools → /settings · agents 分组的工具清单
- system:logs → /logs
- system:settings → /settings（6 个分组）
- system:notify → /settings · 系统分组（通知渠道 API 已就绪）
- system:summary → /（概览统计）+/logs（全局态势）

## 我们的额外端点（上游没有）

- `DELETE /api/knowledge/{}`
- `GET /api/agents/{}/wrapup`
- `GET /api/agents/{}/wrapup/task-timeout`
- `GET /api/approvals`
- `GET /api/approvals/{}`
- `GET /api/assets/{}`
- `GET /api/bench/compare`
- `GET /api/bench/results`
- `GET /api/chat/sessions`
- `GET /api/chat/sessions/{}/messages`
- `GET /api/companies/{}/scope`
- `GET /api/conversations/{}/status`
- `GET /api/exploration/facts`
- `GET /api/exploration/stats`
- `GET /api/findings`
- `GET /api/insights`
- `GET /api/knowledge`
- `GET /api/knowledge/search`
- `GET /api/llm/effective`
- `GET /api/llm/profiles/active`
- `GET /api/me`
- `GET /api/security/audit`
- `GET /api/security/policy/{}`
- `GET /api/tasks/{}/activity`
- `GET /api/tasks/{}/approvals`
- `GET /api/tasks/{}/assets`
- `GET /api/tasks/{}/events`
- `GET /api/tasks/{}/export`
- `GET /api/tasks/{}/file`
- `GET /api/tasks/{}/file/download`
- `GET /api/tasks/{}/findings`
- `GET /api/tasks/{}/graph`
- `GET /api/tasks/{}/insights`
- `GET /api/tasks/{}/intents`
- `GET /api/tasks/{}/logs`
- `GET /api/tasks/{}/model`
- `GET /api/tasks/{}/tools`
- `GET /api/triggers`
- `PATCH /api/assets/{}`
- `PATCH /api/companies/{}`
- `POST /api/agents/{}/reset`
- `POST /api/approvals/{}/decide`
- `POST /api/bench/import`
- `POST /api/bench/pull`
- `POST /api/bench/submit/{}`
- `POST /api/intercept/judge/evaluate`
- `POST /api/knowledge`
- `POST /api/settings/proxy-pool`
- `POST /api/tasks/{}/continue`
- `POST /api/tasks/{}/file`
- `POST /api/tasks/{}/intelligence`
- `POST /api/tasks/{}/intents/{}/kill`
- `POST /api/tasks/{}/intents/{}/steer`
- `POST /api/triggers`
- `PUT /api/agents/{}`