# 10 · Web 层：API / SSE / 鉴权

> **实现状态**：FastAPI 路由、SSE、HMAC 令牌鉴权已实现；MCP 服务端与 RBAC 为 v0.3 目标。

> 硬目标：**前端 72,387 行 TS 不改一行**。这要求路径、方法、DTO 字段名、SSE 事件、错误格式、分页参数全部与 Go 版一致。

---

## 1. 分层

```
api/
├── app.py            # create_app(): 中间件、异常处理、路由挂载、StaticFiles
├── deps.py           # Depends: db pool, manager, current_user, settings
├── auth.py           # JWT 签发/校验、Basic Auth、/setup 首次初始化
├── sse.py            # EventBus（进程内）+ PG NOTIFY 扇出 + EventSourceResponse
├── errors.py         # 统一错误体 + 异常映射
└── routers/
    ├── tasks.py exploration.py agents.py intercept.py llm.py settings.py
    ├── skills.py assets.py companies.py conversations.py schedules.py
    ├── traffic.py notify.py workspace.py system.py mcp.py
    ├── auth.py tokens.py archives.py templates.py categories.py
    └── misc.py       # health/version/stats/gc/active/report/repeater/commands/triggers/visibility/audit
```

| 层职责 | 规则 |
| --- | --- |
| Router | 只做 HTTP 语义：参数校验（pydantic）、鉴权、调用 service、序列化 |
| Service | 业务编排（调 repo + engine），无 HTTP 概念 |
| Repo | 纯 SQL，返回 pydantic 模型 |
| Engine | 任务运行时，**不 import fastapi** |

---

## 2. 路由映射（316 个，按分组落地）

| Router | 路由数 | 关键端点（示例） |
| --- | --- | --- |
| `tasks` | 59 | `POST /api/tasks`、`POST /api/tasks/{id}/control`、`GET /api/tasks/{id}/coverage-graph`、`POST /api/tasks/{id}/intents/{iid}/messages`（steer） |
| `exploration` | 36 | `GET /api/exploration/graph`、`GET /api/exploration/activity/stream`、`POST /api/exploration/findings/{id}/retests`、`PUT /api/exploration/finding-cases/{id}/report` |
| `agents` | 19 | `GET/PUT /api/agents/{key}/prompt`、`POST /api/agents/{key}/prompt/preview`、`PUT /api/agents/{key}/config` |
| `intercept` | 18 | `GET /api/intercept/pending`、`POST /api/intercept/pending/{id}/decide`、`PUT /api/intercept/judge` |
| `llm` | 17 | `GET/POST /api/llm/profiles`、`POST /api/llm/profiles/active`、`GET /api/llm/records` |
| 其余 | 167 | 见 `01 章 §6` |

**实现方式**：按 Go 的 `server/server.go` 里的注册顺序逐条搬，一条路由一个 handler，handler 名可与 Go 函数同名（便于 review 时对照）。

```python
# qsight/api/routers/tasks.py
router = APIRouter(prefix="/api/tasks", tags=["tasks"])

@router.post("", response_model=TaskDTO)
async def create_task(body: CreateTaskRequest, svc: TaskService = Depends(get_task_service)):
    return await svc.create(body)          # 字段名与 Go dto.CreateTaskRequest 一致

@router.post("/{task_id}/control", response_model=OkResponse)
async def control_task(task_id: str, body: ControlRequest, ...):
    ...
```

---

## 3. 鉴权

| 机制 | 细节 |
| --- | --- |
| JWT | `Authorization: Bearer <jwt>`；HS256；密钥来自 `data/jwt.key`（首次生成，权限 600）；有效期与 Go 版一致 |
| 首次初始化 | `GET /api/auth/status` → `{initialized: bool}`；`POST /api/auth/init` 设管理员密码 |
| Basic Auth（可选） | 独立于 JWT 的第二层；启用后网页/静态/API 全保护，**`/mcp` 例外**（只认 Bearer 访问令牌） |
| 密码存储 | `bcrypt`（`passlib`），与 Go 版 `bcrypt` 哈希**兼容**（可复用旧库密码） |
| MCP 令牌 | `api_tokens`（`QS_mcp_...`），权限范围 `read / task:create / task:control`，来源白名单 + 可信代理 + 审计 |

```python
async def current_user(cred = Depends(bearer_scheme)) -> User:
    if cred is None: raise Unauthorized()
    payload = jwt.decode(cred.credentials, key=JWT_KEY, algorithms=["HS256"])
    ...
```

> **密码哈希兼容**是切换期的隐形刚需：切到 Python 后老用户必须能用原密码登录。bcrypt 哈希格式通用，直接复用 `users`/settings 里的 hash 即可（不要改成 argon2，除非做迁移+懒升级）。

---

## 4. SSE（活动流 / 日志流 / 更新进度）

| 端点 | 事件 | 载荷 |
| --- | --- | --- |
| `GET /api/exploration/activity/stream` | `activity` | 与 `GET /api/exploration/activity` 单条同结构 |
| `GET /api/logs/stream` | `log` | `{ts, level, msg, task_id}` |
| `GET /api/update/stream` | `progress` | `{stage, percent, msg}` |
| `GET /api/side-questions/{id}/events` | `side_question` | 侧问题增量 |

```python
from sse_starlette.sse import EventSourceResponse

@router.get("/api/exploration/activity/stream")
async def activity_stream(request: Request, task_id: str, last_event_id: str | None = Header(None)):
    async def gen():
        async for ev in bus.subscribe(f"task:{task_id}", last_id=last_event_id):
            yield {"event": "activity", "id": str(ev.seq), "data": orjson.dumps(ev.payload).decode()}
    return EventSourceResponse(gen(), ping=15)
```

**必须做到**：

1. `Last-Event-ID` 续传（前端断线重连靠它）；
2. 关闭代理缓冲（Nginx 配置照抄 README）；
3. 事件 `id` 单调递增（`activity.seq`）；
4. 客户端断开时正确取消订阅（否则协程泄漏）；
5. 跨进程：PG `LISTEN art_activity` → 本进程 EventBus 扇出。

---

## 5. 错误与分页约定

| 项 | 约定 |
| --- | --- |
| 错误体 | `{"error": "human readable"}`，状态码 400/401/403/404/409/422/500 |
| 校验错误 | 422 + `{"error": "...", "fields": {...}}`（与前端 i18n 映射表对齐） |
| 分页 | `?page=1&page_size=20`；响应 `{"items": [...], "total": n, "page": 1, "page_size": 20}` |
| 时间 | RFC3339（`2026-12-01T13:25:01+08:00`）；DB `timestamptz` |
| 大整数 id | 字符串或数字均可（前端 `Number()` 处理），**沿用 Go 版**（多数为字符串） |
| 空值 | `null`，不用 `""` 代替（前端有 `?? ` 逻辑） |

---

## 6. 后台任务与请求解耦

| 端点 | 行为 |
| --- | --- |
| `POST /api/tasks` | 只写库 + 注册 runtime，**立即返回** `task_id`（status=queued），执行在后台 |
| `POST /api/tasks/{id}/control` | pause/resume/stop，返回 `{ok: true}`，不等待实际停止 |
| `POST /api/chat` | 返回 SSE 流（mainagent），或 `conversation_id` + 流式端点 |
| `POST /api/system/backup/restore` | 落盘 + 返回 202，重启由守护进程完成 |

```python
async def create_task(...):
    task = await repo.tasks.create(...)
    asyncio.create_task(manager.start(task.id))   # 不 await
    return task
```

> 注意 `asyncio.create_task` 的强引用问题：`Manager` 必须持有 task 引用集合，否则可能被 GC。

---

## 7. MCP 服务端（对外编排）

| 项 | 实现 |
| --- | --- |
| 传输 | Streamable HTTP（**无状态**，只回 `application/json`，不提供 SSE/stdio） |
| 鉴权 | `Authorization: Bearer QS_mcp_...`，**不走 Basic Auth** |
| 工具 | `list_tasks`/`get_task`/`get_task_graph`/`list_task_findings`/`list_companies`/`list_task_categories`/`list_llm_profiles`（read）；`spawn_task`（task:create）；`pause_task`/`resume_task`/`add_task_hint`（task:control） |
| 限制 | 企业范围、未结束任务上限、每小时建任务上限、有效期、吊销 |
| 审计 | 每次调用写 `mcp_audit_log`（含被拒） |
| 白名单 | IP/CIDR 前置校验，可信代理才认 `X-Forwarded-For` |

用官方 `mcp` Python SDK：

```python
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("QSight")

@mcp.tool()
async def list_tasks(company_id: str | None = None, status: str | None = None) -> list[dict]:
    ...
```

---

## 8. 契约测试（防止前端被打断）

1. **录制**：Go 版实例上跑一组脚本（建任务、查图、查漏洞、审批、对话），用 `respx`/`httpx` 录制到 `tests/cassettes/go/*.json`（请求 + 响应体 + 状态码 + 关键头）。
2. **回放**：Python 测试逐条重放请求，断言响应结构一致（字段集合、类型、枚举值；数值/时间除外）。
3. **Schema diff**：`openapi.json`（Python 生成）与 Go 版手写路由清单做 diff，缺一个路由就 fail。
4. **前端冒烟**：CI 里跑 `cd web && NEXT_PUBLIC_API_BASE=http://localhost:8787 npm run build` + 少量 Playwright 用例（登录、建任务、看活动流、审批）。
5. **SSE 断言**：用 `httpx-sse` 连真实服务，断言事件名与字段。

---

## 9. 静态前端与部署

| 方式 | 说明 |
| --- | --- |
| FastAPI `StaticFiles` | `web/out`（静态导出）挂到 `/`，SPA fallback 到 `index.html` |
| Nginx | 生产推荐：静态由 Nginx 直出，`/api` 与 `/mcp` 反代；SSE 关缓冲、长超时 |
| 端口 | `-addr :8787`（前端+API），`-proxy :8788`（记录代理），参数与 Go 版一致 |
| Docker | 官方镜像沿用 `ruoji6/QSight` 的挂载约定（`./data`、`./skills`）；Python 镜像需预装 nmap/curl/ripgrep/playwright 依赖 |

---

## 10. API 实现的“体力活”拆分建议

316 个路由里，真正需要思考的只有 ~40 个（任务控制、图查询、审批、对话流、备份恢复）。其余是 CRUD。建议：

- 用 **OpenAPI 生成 + 手工补齐**：先从 Go 的 handler 里抠出 DTO（`server/dto.go` 661 行），生成 pydantic 模型；
- 路由骨架用脚本批量生成（一个 handler 一个函数，`raise NotImplementedError`），再逐个填；
- 每填完一个 router，就跑一次对应的 cassette 回放测试。