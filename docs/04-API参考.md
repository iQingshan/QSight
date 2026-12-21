# 04 · API 参考（QSight v0.1）

> 上游 315 条路由的完整清单见 [附录 B](appendix-B-API路由总表.md)；本文只列 **QSight 已实现**的端点、契约与错误语义。
> 约定：JSON、UTF-8、时间为 RFC3339；错误体 `{"error": "...", "hint": "..."}`。

---

## 1. 概览

| 分组 | 前缀 | 端点 |
| --- | --- | --- |
| 系统 | `/api` | health / version / stats / auth |
| 任务 | `/api/tasks` | 创建、列表、详情、控制、图、活动、SSE、子资源 |
| 意图 | `/api/tasks/{id}/intents/{iid}` | steer / kill |
| 审批 | `/api/approvals` | 列表、详情、决策 |
| 资产/漏洞 | `/api` | assets / findings / security |
| 设置 | `/api` | settings / llm profiles / audit |

全部端点默认不鉴权（`QS_REQUIRE_LOGIN=false`）；开启后除 `/api/health`、`/api/version`、`/api/auth/*` 外都需要
`Authorization: Bearer <token>`。

---

## 2. 系统

### `GET /api/health`
```json
{"ok": true}
```

### `GET /api/version`
```json
{"version": "0.1.0", "edition": "qsight"}
```

### `GET /api/stats`
```json
{"tasks": 3, "running": 1, "done": 2, "tokens": 1024, "findings": 0,
 "assets": 12, "paused": 0, "subscribers": 1}
```

### `GET /api/auth/status` → `{"require_login": false, "provider": "hmac"}`
### `POST /api/auth/login` `{"password": "..."}` → `{"token": "...", "expires_in": 86400}`
> 服务端需配置 `QS_ADMIN_PASSWORD`；密码错误返回 400。

---

## 3. 任务

### `POST /api/tasks`

```json
{
  "title": "可选标题",
  "goal": "对 staging.example.com 做基础评估，确认真实暴露面与高危入口",
  "scope": ["staging.example.com", "10.0.0.0/24", "https://app.example.com"],
  "category": "general",
  "max_workers": 3
}
```

| 字段 | 约束 |
| --- | --- |
| `goal` | 4–8000 字 |
| `scope` | 至少 1 条；域名 / IP / CIDR / URL；**空范围直接 400** |
| `max_workers` | 1–16，缺省取全局配置 |

响应：任务对象（`status=queued`，随后后台启动）。
副作用：写入初始资产（scope → 资产种子）、写审计、解析模型、注册 runtime。

任务对象：
```json
{
  "id": "t_1a23b27535c", "title": "...", "goal": "...", "scope": ["..."],
  "status": "running", "category": "general", "coverage_enabled": true,
  "max_workers": 3, "rounds": 2, "token_used": 993, "terminal_reason": null,
  "error": null, "created_at": "...", "updated_at": "...",
  "started_at": "...", "finished_at": null,
  "counts": {"goals": 1, "intents": 2, "facts": 3, "findings": 0, "assets": 4},
  "coverage": {"assets_total": 4, "assets_tested": 2}
}
```

### `GET /api/tasks?limit=50&status=running`
```json
{"items": [任务对象...], "total": 1}
```

### `GET /api/tasks/{id}` → 任务对象（含 `counts`/`coverage`）

### `POST /api/tasks/{id}/control`
```json
{"action": "pause" | "resume" | "stop"}
```
- `pause`：取消在跑的 worker 任务（不是“跑完再停”），状态 `paused`；
- `resume`：重建唤醒信号，状态 `running`；
- `stop`：取消并置 `stopped`。

### `GET /api/tasks/{id}/graph`
```json
{"nodes": [{"id": 1, "kind": "goal", "state": "open", "summary": "...", "payload": {}}],
 "edges": [{"from_id": 1, "to_id": 2, "kind": "derived_from"}],
 "anchors": [{"node_id": 2, "asset_id": 1}]}
```

### `GET /api/tasks/{id}/activity?after_seq=0&limit=200`
```json
{"items": [{"seq": 1, "kind": "planner", "title": "规划第 1 轮", "body": "派出 1 条意图",
            "intent_id": 0, "worker": "planner", "created_at": "..."}], "last_seq": 1}
```

### `GET /api/tasks/{id}/events`（SSE）

```
event: activity
id: 12
data: {"seq":12,"kind":"tool","title":"$ nmap -sV ...","body":"..."}
```

- 先回放 `after_seq` 之后的历史，再推实时事件；
- 15s 心跳 `: ping`；
- 响应头：`Cache-Control: no-cache`、`X-Accel-Buffering: no`；
- 反代需关闭缓冲（见 [14-部署](14-部署与运维.md)）。

### 子资源

| 端点 | 说明 |
| --- | --- |
| `GET /api/tasks/{id}/findings` | 本任务漏洞 |
| `GET /api/tasks/{id}/assets` | 本任务资产 |
| `GET /api/tasks/{id}/approvals` | 本任务审批（含历史） |
| `GET /api/tasks/{id}/tools` | 工具调用统计（次数/成功率/耗时） |
| `GET /api/tasks/{id}/model` | 运行时信息（rounds/status/scope 策略） |

---

## 4. 意图级控制

### `POST /api/tasks/{tid}/intents/{iid}/steer`
```json
{"message": "别测 XSS 了，去看 /admin 的越权"}
```
写入该意图线程的 `state.steer`，worker 下次 `agent` 调用前注入为 HumanMessage。

### `POST /api/tasks/{tid}/intents/{iid}/kill` → `{"ok": true, "intent_id": 2}`
取消该意图的 asyncio task，意图置 `blocked`。

---

## 5. 审批

### `GET /api/approvals?status=pending&task_id=t_x&limit=100`
```json
{"items": [{"id": 7, "task_id": "t_x", "intent_id": 2, "thread_id": "task:t_x:intent:2",
            "tool": "bash", "command": "nmap --script http-title x", "reason": "nmap NSE 脚本",
            "status": "pending", "created_at": "..."}], "total": 1}
```

### `POST /api/approvals/{id}/decide`
```json
{"decision": "allow", "note": "只在测试窗口执行", "decided_by": "alice"}
```
- 落库决策 → 用 `Command(resume={...})` 恢复对应 worker 线程；
- 已处理的审批再次决策返回 400；
- 任务不在运行（进程重启后未恢复）时：决策仍落库，返回 404 提示无法恢复执行。

---

## 6. 资产 / 漏洞 / 安全

| 端点 | 说明 |
| --- | --- |
| `GET /api/assets?task_id=&limit=` | 资产列表（全局或任务内） |
| `GET /api/findings?task_id=&limit=` | 漏洞列表 |
| `GET /api/security/policy/{task_id}` | 该任务解析后的范围策略（domains/cidrs/ports/allow_private） |
| `GET /api/security/audit?limit=` | 安全审计（越界拦截、审批、steer/kill） |

---

## 7. 设置 / LLM

### `GET /api/settings`
只暴露白名单键：`worker_count, max_rounds, max_steps, planner_max_intents, wake_debounce_ms,
tool_timeout_s, bash_enabled, bash_requires_approval, allow_private_targets, task_timeout_s, task_token_budget`。

### `PUT /api/settings`
```json
{"values": {"max_steps": 30, "bash_requires_approval": true}}
```
非白名单键被静默丢弃（响应 `applied` 里能看出实际生效项）。

### `GET /api/llm/profiles` / `POST /api/llm/profiles`
```json
{"name": "claude", "provider": "anthropic", "model": "claude-sonnet-4-5",
 "base_url": "", "api_key": "sk-ant-...", "role": "main", "enabled": true}
```
响应**永不回显 api_key**，只给 `api_key_set: true`。

### `GET /api/audit?limit=100` → 审计流水

---

## 8. 错误语义

| 状态码 | 场景 | 体 |
| --- | --- | --- |
| 400 | 参数非法（空 scope、密码错误、重复决策） | `{"error": "..."}` |
| 401 | 未登录 / 令牌无效（开启鉴权时） | `{"error": "未登录", "hint": "..."}` |
| 403 | 越界访问（工具层）/ 守卫拒绝 | `{"error": "..."}` |
| 404 | 任务/审批/节点不存在 | `{"error": "..."}` |
| 422 | pydantic 校验失败（FastAPI 默认） | `{"detail": [...]}` |
| 429 | 预算/限流 | `{"error": "..."}` |
| 500 | 未捕获异常 | `{"error": "..."}`（栈写日志） |

---

## 9. 契约测试

`tests/test_api.py` 覆盖：健康检查、空范围拒绝、任务闭环（含 counts/edges/活动 seq）、
暂停/恢复/停止、审批 404、设置白名单、profile 不回显密钥、审计落库、开启鉴权后的 401/200。
上游契约回放（cassette）在 v0.2 引入，见 [13-测试](13-测试与质量.md)。
