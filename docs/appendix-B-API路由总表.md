# 附录 B · API 路由总表

> 来源：上游 `server/*.go` 的路由注册（自动生成）。
> 上游共 **315** 条；QSight v0.1 已实现 **15** 条（`✅` = 已实现，`⬜` = 路线图）。

| 分组 | 路由数 | 已实现 |
| --- | --- | --- |
| `tasks` | 58 | 4 |
| `exploration` | 36 | 0 |
| `agents` | 19 | 0 |
| `intercept` | 18 | 0 |
| `llm` | 17 | 2 |
| `settings` | 14 | 2 |
| `skills` | 12 | 0 |
| `conversations` | 10 | 0 |
| `schedules` | 10 | 0 |
| `notify` | 8 | 0 |
| `workspace` | 8 | 0 |
| `assets` | 7 | 1 |
| `mcp-server` | 7 | 0 |
| `tools` | 7 | 0 |
| `traffic` | 7 | 0 |
| `companies` | 6 | 0 |
| `task-archives` | 6 | 0 |
| `update` | 6 | 0 |
| `asset-intercept` | 5 | 0 |
| `mcp` | 5 | 0 |
| `sync` | 5 | 0 |
| `auth` | 4 | 2 |
| `system` | 4 | 0 |
| `task-categories` | 4 | 0 |
| `task-templates` | 4 | 0 |
| `visibility` | 4 | 0 |
| `chat` | 3 | 0 |
| `logs` | 3 | 0 |
| `tokens` | 3 | 0 |
| `commands` | 2 | 0 |
| `side-questions` | 2 | 0 |
| `triggers` | 2 | 0 |
| `active` | 1 | 0 |
| `audit` | 1 | 1 |
| `basic-auth` | 1 | 0 |
| `gc` | 1 | 0 |
| `health` | 1 | 1 |
| `repeater` | 1 | 0 |
| `report` | 1 | 0 |
| `stats` | 1 | 1 |
| `version` | 1 | 1 |

## `tasks`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ✅ | GET | `/api/tasks` | `server/server.go` |
| ✅ | POST | `/api/tasks` | `server/server.go` |
| ⬜ | POST | `/api/tasks/archive/batch` | `server/server.go` |
| ⬜ | POST | `/api/tasks/category/batch` | `server/server.go` |
| ⬜ | POST | `/api/tasks/control/batch` | `server/server.go` |
| ⬜ | DELETE | `/api/tasks/{id}` | `server/server.go` |
| ✅ | GET | `/api/tasks/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/tasks/{id}` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/archive` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/asset-mapping` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/asset-mapping/status` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/asset-refs` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/assets` | `server/server.go` |
| ⬜ | DELETE | `/api/tasks/{id}/assets/{assetID}` | `server/server.go` |
| ⬜ | PATCH | `/api/tasks/{id}/category` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/chat/status` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/chat/stop` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/constraints` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/constraints` | `server/server.go` |
| ⬜ | DELETE | `/api/tasks/{id}/constraints/{cid}` | `server/server.go` |
| ⬜ | PATCH | `/api/tasks/{id}/constraints/{cid}` | `server/server.go` |
| ✅ | POST | `/api/tasks/{id}/control` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/coverage` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/coverage-graph` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/files` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/files/all` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/files/archive` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/files/download` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/files/preview` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/files/read` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/goals` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/goals` | `server/server.go` |
| ⬜ | DELETE | `/api/tasks/{id}/goals/{gid}` | `server/server.go` |
| ⬜ | PATCH | `/api/tasks/{id}/goals/{gid}` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/intelligence` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/intelligence/{intelID}` | `server/server.go` |
| ⬜ | PATCH | `/api/tasks/{id}/intelligence/{intelID}` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intelligence/{intelID}/credentials/retry` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/intelligence/{intelID}/traffic/{trafficID}` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/intent-assets` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intents/rerun-blocked` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intents/{iid}/control` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intents/{iid}/messages` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intents/{iid}/rerun` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/intercept-rules` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intercept-rules` | `server/server.go` |
| ⬜ | DELETE | `/api/tasks/{id}/intercept-rules/{rid}` | `server/server.go` |
| ⬜ | PUT | `/api/tasks/{id}/intercept-rules/{rid}` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/intercept-rules/{rid}/toggle` | `server/server.go` |
| ⬜ | PUT | `/api/tasks/{id}/llm` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/llm/resolution` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/proxy/test` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/resume` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/scope` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/scope` | `server/server.go` |
| ⬜ | DELETE | `/api/tasks/{id}/scope/{sid}` | `server/server.go` |
| ⬜ | POST | `/api/tasks/{id}/topology-mapping` | `server/server.go` |
| ⬜ | GET | `/api/tasks/{id}/topology-mapping/status` | `server/server.go` |

## `exploration`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/exploration/activity` | `server/server.go` |
| ⬜ | GET | `/api/exploration/activity/history` | `server/server.go` |
| ⬜ | GET | `/api/exploration/activity/stream` | `server/server.go` |
| ⬜ | GET | `/api/exploration/activity/{seq}` | `server/server.go` |
| ⬜ | GET | `/api/exploration/finding-case-review` | `server/server.go` |
| ⬜ | POST | `/api/exploration/finding-case-review` | `server/server.go` |
| ⬜ | GET | `/api/exploration/finding-case-suggestions` | `server/server.go` |
| ⬜ | POST | `/api/exploration/finding-case-suggestions/{id}` | `server/server.go` |
| ⬜ | GET | `/api/exploration/finding-cases` | `server/server.go` |
| ⬜ | POST | `/api/exploration/finding-cases` | `server/server.go` |
| ⬜ | GET | `/api/exploration/finding-cases/{id}` | `server/server.go` |
| ⬜ | GET | `/api/exploration/finding-cases/{id}/members` | `server/server.go` |
| ⬜ | DELETE | `/api/exploration/finding-cases/{id}/members/{fid}` | `server/server.go` |
| ⬜ | PUT | `/api/exploration/finding-cases/{id}/report` | `server/server.go` |
| ⬜ | DELETE | `/api/exploration/findings` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/asset-tree` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/export` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/groups` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/retests/active` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/stats` | `server/server.go` |
| ⬜ | DELETE | `/api/exploration/findings/{id}` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/exploration/findings/{id}` | `server/server.go` |
| ⬜ | POST | `/api/exploration/findings/{id}/deepen` | `server/server.go` |
| ⬜ | POST | `/api/exploration/findings/{id}/generate-report` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/{id}/lineage` | `server/server.go` |
| ⬜ | GET | `/api/exploration/findings/{id}/retests` | `server/server.go` |
| ⬜ | POST | `/api/exploration/findings/{id}/retests` | `server/server.go` |
| ⬜ | GET | `/api/exploration/frontier` | `server/server.go` |
| ⬜ | GET | `/api/exploration/graph` | `server/server.go` |
| ⬜ | GET | `/api/exploration/intents` | `server/server.go` |
| ⬜ | POST | `/api/exploration/main-session/new` | `server/server.go` |
| ⬜ | GET | `/api/exploration/main-sessions` | `server/server.go` |
| ⬜ | GET | `/api/exploration/nodes` | `server/server.go` |
| ⬜ | GET | `/api/exploration/tokens` | `server/server.go` |

## `agents`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/agents` | `server/server.go` |
| ⬜ | POST | `/api/agents` | `server/server.go` |
| ⬜ | DELETE | `/api/agents/{key}` | `server/server.go` |
| ⬜ | GET | `/api/agents/{key}` | `server/server.go` |
| ⬜ | PATCH | `/api/agents/{key}` | `server/server.go` |
| ⬜ | PUT | `/api/agents/{key}/config` | `server/server.go` |
| ⬜ | PUT | `/api/agents/{key}/prompt` | `server/server.go` |
| ⬜ | POST | `/api/agents/{key}/prompt/preview` | `server/server.go` |
| ⬜ | POST | `/api/agents/{key}/prompt/reset` | `server/server.go` |
| ⬜ | GET | `/api/agents/{key}/prompts` | `server/server.go` |
| ⬜ | GET | `/api/agents/{key}/triggers` | `server/server.go` |
| ⬜ | POST | `/api/agents/{key}/triggers` | `server/server.go` |
| ⬜ | GET | `/api/agents/{key}/variables` | `server/server.go` |
| ⬜ | GET | `/api/agents/{key}/visibility` | `server/server.go` |
| ⬜ | PUT | `/api/agents/{key}/visibility` | `server/server.go` |
| ⬜ | PUT | `/api/agents/{key}/wrapup` | `server/server.go` |
| ⬜ | POST | `/api/agents/{key}/wrapup/reset` | `server/server.go` |
| ⬜ | PUT | `/api/agents/{key}/wrapup/task-timeout` | `server/server.go` |
| ⬜ | POST | `/api/agents/{key}/wrapup/task-timeout/reset` | `server/server.go` |

## `intercept`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/intercept/history` | `server/server.go` |
| ⬜ | GET | `/api/intercept/history/{id}` | `server/server.go` |
| ⬜ | GET | `/api/intercept/history/{id}/execution` | `server/server.go` |
| ⬜ | GET | `/api/intercept/judge` | `server/server.go` |
| ⬜ | PUT | `/api/intercept/judge` | `server/server.go` |
| ⬜ | GET | `/api/intercept/judge/usage` | `server/server.go` |
| ⬜ | GET | `/api/intercept/pending` | `server/server.go` |
| ⬜ | GET | `/api/intercept/pending/summary` | `server/server.go` |
| ⬜ | GET | `/api/intercept/pending/{id}` | `server/server.go` |
| ⬜ | POST | `/api/intercept/pending/{id}/decide` | `server/server.go` |
| ⬜ | GET | `/api/intercept/rules` | `server/server.go` |
| ⬜ | POST | `/api/intercept/rules` | `server/server.go` |
| ⬜ | DELETE | `/api/intercept/rules/{id}` | `server/server.go` |
| ⬜ | PUT | `/api/intercept/rules/{id}` | `server/server.go` |
| ⬜ | POST | `/api/intercept/rules/{id}/toggle` | `server/server.go` |
| ⬜ | GET | `/api/intercept/task/{taskID}` | `server/server.go` |
| ⬜ | GET | `/api/intercept/tool-config` | `server/server.go` |
| ⬜ | PUT | `/api/intercept/tool-config` | `server/server.go` |

## `llm`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/llm` | `server/server.go` |
| ⬜ | POST | `/api/llm` | `server/server.go` |
| ⬜ | POST | `/api/llm/models` | `server/server.go` |
| ⬜ | GET | `/api/llm/pool` | `server/server.go` |
| ⬜ | POST | `/api/llm/pool/reset` | `server/server.go` |
| ✅ | GET | `/api/llm/profiles` | `server/server.go` |
| ✅ | POST | `/api/llm/profiles` | `server/server.go` |
| ⬜ | POST | `/api/llm/profiles/active` | `server/server.go` |
| ⬜ | DELETE | `/api/llm/profiles/{id}` | `server/server.go` |
| ⬜ | DELETE | `/api/llm/records` | `server/server.go` |
| ⬜ | GET | `/api/llm/records` | `server/server.go` |
| ⬜ | GET | `/api/llm/records/by-model` | `server/server.go` |
| ⬜ | GET | `/api/llm/records/tasks` | `server/server.go` |
| ⬜ | GET | `/api/llm/records/{id}` | `server/server.go` |
| ⬜ | GET | `/api/llm/retry-policy` | `server/server.go` |
| ⬜ | POST | `/api/llm/retry-policy` | `server/server.go` |
| ⬜ | POST | `/api/llm/test` | `server/server.go` |

## `settings`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ✅ | GET | `/api/settings` | `server/server.go` |
| ✅ | PUT | `/api/settings` | `server/server.go` |
| ⬜ | GET | `/api/settings/basic-auth` | `server/server.go` |
| ⬜ | PUT | `/api/settings/basic-auth` | `server/server.go` |
| ⬜ | GET | `/api/settings/proxy-pool` | `server/server.go` |
| ⬜ | POST | `/api/settings/proxy-pool/import` | `server/server.go` |
| ⬜ | POST | `/api/settings/proxy-pool/test-all` | `server/server.go` |
| ⬜ | DELETE | `/api/settings/proxy-pool/{id}` | `server/server.go` |
| ⬜ | PUT | `/api/settings/proxy-pool/{id}` | `server/server.go` |
| ⬜ | POST | `/api/settings/proxy-pool/{id}/activate` | `server/server.go` |
| ⬜ | POST | `/api/settings/proxy-pool/{id}/test` | `server/server.go` |
| ⬜ | POST | `/api/settings/proxy/test` | `server/server.go` |
| ⬜ | POST | `/api/settings/python/detect` | `server/server.go` |
| ⬜ | POST | `/api/settings/web-search/test` | `server/server.go` |

## `skills`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/skills` | `server/server.go` |
| ⬜ | POST | `/api/skills` | `server/server.go` |
| ⬜ | GET | `/api/skills/missing` | `server/server.go` |
| ⬜ | POST | `/api/skills/upload` | `server/server.go` |
| ⬜ | DELETE | `/api/skills/{name}` | `server/server.go` |
| ⬜ | POST | `/api/skills/{name}/dirs` | `server/server.go` |
| ⬜ | GET | `/api/skills/{name}/files` | `server/server.go` |
| ⬜ | DELETE | `/api/skills/{name}/files/{file...}` | `server/server.go` |
| ⬜ | GET | `/api/skills/{name}/files/{file...}` | `server/server.go` |
| ⬜ | PUT | `/api/skills/{name}/files/{file...}` | `server/server.go` |
| ⬜ | PUT | `/api/skills/{name}/meta` | `server/server.go` |
| ⬜ | GET | `/api/skills/{name}/usage` | `server/server.go` |

## `conversations`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/conversations` | `server/server.go` |
| ⬜ | POST | `/api/conversations` | `server/server.go` |
| ⬜ | POST | `/api/conversations/delete/batch` | `server/server.go` |
| ⬜ | DELETE | `/api/conversations/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/conversations/{id}` | `server/server.go` |
| ⬜ | GET | `/api/conversations/{id}/messages` | `server/server.go` |
| ⬜ | POST | `/api/conversations/{id}/messages` | `server/server.go` |
| ⬜ | GET | `/api/conversations/{id}/messages/{seq}` | `server/server.go` |
| ⬜ | PATCH | `/api/conversations/{id}/profile` | `server/server.go` |
| ⬜ | POST | `/api/conversations/{id}/stop` | `server/server.go` |

## `schedules`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/schedules` | `server/server.go` |
| ⬜ | POST | `/api/schedules` | `server/server.go` |
| ⬜ | DELETE | `/api/schedules/{id}` | `server/server.go` |
| ⬜ | GET | `/api/schedules/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/schedules/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/schedules/{id}/metadata` | `server/server.go` |
| ⬜ | POST | `/api/schedules/{id}/pause` | `server/server.go` |
| ⬜ | PATCH | `/api/schedules/{id}/remark` | `server/server.go` |
| ⬜ | POST | `/api/schedules/{id}/resume` | `server/server.go` |
| ⬜ | POST | `/api/schedules/{id}/run-now` | `server/server.go` |

## `notify`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/notify/channels` | `server/server.go` |
| ⬜ | POST | `/api/notify/channels` | `server/server.go` |
| ⬜ | DELETE | `/api/notify/channels/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/notify/channels/{id}` | `server/server.go` |
| ⬜ | POST | `/api/notify/channels/{id}/test` | `server/server.go` |
| ⬜ | GET | `/api/notify/deliveries` | `server/server.go` |
| ⬜ | POST | `/api/notify/deliveries/{id}/retry` | `server/server.go` |
| ⬜ | GET | `/api/notify/meta` | `server/server.go` |

## `workspace`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | DELETE | `/api/workspace/delete` | `server/server.go` |
| ⬜ | GET | `/api/workspace/download` | `server/server.go` |
| ⬜ | GET | `/api/workspace/list` | `server/server.go` |
| ⬜ | POST | `/api/workspace/mkdir` | `server/server.go` |
| ⬜ | GET | `/api/workspace/preview` | `server/server.go` |
| ⬜ | GET | `/api/workspace/read` | `server/server.go` |
| ⬜ | POST | `/api/workspace/upload` | `server/server.go` |
| ⬜ | POST | `/api/workspace/write` | `server/server.go` |

## `assets`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | DELETE | `/api/assets` | `server/server.go` |
| ✅ | GET | `/api/assets` | `server/server.go` |
| ⬜ | POST | `/api/assets` | `server/server.go` |
| ⬜ | GET | `/api/assets/counts` | `server/server.go` |
| ⬜ | GET | `/api/assets/{id}/intelligence` | `server/server.go` |
| ⬜ | GET | `/api/assets/{id}/intelligence/{intelID}` | `server/server.go` |
| ⬜ | GET | `/api/assets/{id}/intelligence/{intelID}/traffic/{trafficID}` | `server/server.go` |

## `mcp-server`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/mcp-server/audit` | `server/server.go` |
| ⬜ | GET | `/api/mcp-server/settings` | `server/server.go` |
| ⬜ | PUT | `/api/mcp-server/settings` | `server/server.go` |
| ⬜ | GET | `/api/mcp-server/tokens` | `server/server.go` |
| ⬜ | POST | `/api/mcp-server/tokens` | `server/server.go` |
| ⬜ | DELETE | `/api/mcp-server/tokens/{id}` | `server/server.go` |
| ⬜ | POST | `/api/mcp-server/tokens/{id}/revoke` | `server/server.go` |

## `tools`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/tools` | `server/server.go` |
| ⬜ | POST | `/api/tools/custom` | `server/server.go` |
| ⬜ | POST | `/api/tools/custom/test` | `server/server.go` |
| ⬜ | DELETE | `/api/tools/custom/{key}` | `server/server.go` |
| ⬜ | PUT | `/api/tools/custom/{key}` | `server/server.go` |
| ⬜ | PUT | `/api/tools/{key}` | `server/server.go` |
| ⬜ | POST | `/api/tools/{key}/reset` | `server/server.go` |

## `traffic`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | DELETE | `/api/traffic` | `server/server.go` |
| ⬜ | GET | `/api/traffic` | `server/server.go` |
| ⬜ | DELETE | `/api/traffic/all` | `server/server.go` |
| ⬜ | GET | `/api/traffic/blob` | `server/server.go` |
| ⬜ | GET | `/api/traffic/exchange` | `server/server.go` |
| ⬜ | DELETE | `/api/traffic/hosts` | `server/server.go` |
| ⬜ | GET | `/api/traffic/hosts` | `server/server.go` |

## `companies`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/companies` | `server/server.go` |
| ⬜ | POST | `/api/companies` | `server/server.go` |
| ⬜ | POST | `/api/companies/reattribute` | `server/server.go` |
| ⬜ | DELETE | `/api/companies/{id}` | `server/server.go` |
| ⬜ | GET | `/api/companies/{id}` | `server/server.go` |
| ⬜ | POST | `/api/companies/{id}/scope` | `server/server.go` |

## `task-archives`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/task-archives` | `server/server.go` |
| ⬜ | POST | `/api/task-archives/delete/batch` | `server/server.go` |
| ⬜ | POST | `/api/task-archives/restore/batch` | `server/server.go` |
| ⬜ | DELETE | `/api/task-archives/{id}` | `server/server.go` |
| ⬜ | GET | `/api/task-archives/{id}` | `server/server.go` |
| ⬜ | POST | `/api/task-archives/{id}/restore` | `server/server.go` |

## `update`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/update/apply` | `server/server.go` |
| ⬜ | GET | `/api/update/check` | `server/server.go` |
| ⬜ | POST | `/api/update/rollback` | `server/server.go` |
| ⬜ | GET | `/api/update/settings` | `server/server.go` |
| ⬜ | PUT | `/api/update/settings` | `server/server.go` |
| ⬜ | GET | `/api/update/stream` | `server/server.go` |

## `asset-intercept`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/asset-intercept/rules` | `server/server.go` |
| ⬜ | POST | `/api/asset-intercept/rules` | `server/server.go` |
| ⬜ | DELETE | `/api/asset-intercept/rules/{id}` | `server/server.go` |
| ⬜ | PUT | `/api/asset-intercept/rules/{id}` | `server/server.go` |
| ⬜ | POST | `/api/asset-intercept/rules/{id}/toggle` | `server/server.go` |

## `mcp`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/mcp` | `server/server.go` |
| ⬜ | POST | `/api/mcp` | `server/server.go` |
| ⬜ | DELETE | `/api/mcp/{id}` | `server/server.go` |
| ⬜ | POST | `/api/mcp/{id}/refresh` | `server/server.go` |
| ⬜ | GET | `/api/mcp/{id}/tools` | `server/server.go` |

## `sync`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/sync/scopesentry/datasource` | `server/server.go` |
| ⬜ | GET | `/api/sync/scopesentry/projects` | `server/server.go` |
| ⬜ | GET | `/api/sync/scopesentry/status` | `server/server.go` |
| ⬜ | POST | `/api/sync/scopesentry/sync` | `server/server.go` |
| ⬜ | GET | `/api/sync/scopesentry/tasks` | `server/server.go` |

## `auth`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/auth/change-password` | `server/server.go` |
| ⬜ | POST | `/api/auth/init` | `server/server.go` |
| ✅ | POST | `/api/auth/login` | `server/server.go` |
| ✅ | GET | `/api/auth/status` | `server/server.go` |

## `system`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/system/backup/export` | `server/server.go` |
| ⬜ | POST | `/api/system/backup/restore` | `server/server.go` |
| ⬜ | GET | `/api/system/backup/status` | `server/server.go` |
| ⬜ | GET | `/api/system/metrics` | `server/server.go` |

## `task-categories`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/task-categories` | `server/server.go` |
| ⬜ | POST | `/api/task-categories` | `server/server.go` |
| ⬜ | DELETE | `/api/task-categories/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/task-categories/{id}` | `server/server.go` |

## `task-templates`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/task-templates` | `server/server.go` |
| ⬜ | POST | `/api/task-templates` | `server/server.go` |
| ⬜ | DELETE | `/api/task-templates/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/task-templates/{id}` | `server/server.go` |

## `visibility`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/visibility/skill/toggle` | `server/server.go` |
| ⬜ | GET | `/api/visibility/skill/{name}` | `server/server.go` |
| ⬜ | POST | `/api/visibility/toggle` | `server/server.go` |
| ⬜ | GET | `/api/visibility/{kind}/{id}` | `server/server.go` |

## `chat`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/chat` | `server/server.go` |
| ⬜ | GET | `/api/chat/mentions` | `server/server.go` |
| ⬜ | POST | `/api/chat/upload` | `server/server.go` |

## `logs`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/logs` | `server/server.go` |
| ⬜ | GET | `/api/logs/history` | `server/server.go` |
| ⬜ | GET | `/api/logs/stream` | `server/server.go` |

## `tokens`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/tokens/conversations` | `server/server.go` |
| ⬜ | GET | `/api/tokens/daily` | `server/server.go` |
| ⬜ | GET | `/api/tokens/usage` | `server/server.go` |

## `commands`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/commands` | `server/server.go` |
| ⬜ | GET | `/api/commands/stats` | `server/server.go` |

## `side-questions`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/side-questions/{requestID}/cancel` | `server/side_questions.go` |
| ⬜ | GET | `/api/side-questions/{requestID}/events` | `server/side_questions.go` |

## `triggers`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | DELETE | `/api/triggers/{id}` | `server/server.go` |
| ⬜ | PATCH | `/api/triggers/{id}` | `server/server.go` |

## `active`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/active` | `server/server.go` |

## `audit`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ✅ | GET | `/api/audit` | `server/server.go` |

## `basic-auth`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/basic-auth/check` | `server/server.go` |

## `gc`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/gc` | `server/server.go` |

## `health`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ✅ | GET | `/api/health` | `server/server.go` |

## `repeater`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | POST | `/api/repeater/send` | `server/repeater.go` |

## `report`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ⬜ | GET | `/api/report` | `server/server.go` |

## `stats`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ✅ | GET | `/api/stats` | `server/server.go` |

## `version`

| 状态 | 方法 | 路径 | 上游文件 |
| --- | --- | --- | --- |
| ✅ | GET | `/api/version` | `server/server.go` |
