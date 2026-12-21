# 22 · Next.js 前端

> 前端用 **Next.js 14（App Router）+ TypeScript**，构建为**静态导出**（`output: "export"`），
> 由 FastAPI 同源托管 `web/out`；开发用 `next dev` 并代理 `/api` 到后端。

---

## 1. 为什么 Next.js + 静态导出

| 选择 | 理由 |
| --- | --- |
| App Router | 路由/布局/元数据内置，页面边界清晰；后续要加 SSR/Server Actions 不用换框架 |
| 静态导出 | 交付仍是“一个后端 + 一份静态文件”，不需要 Node 运行时；SSE/fetch 全在客户端 |
| 同源 | 前端与 `/api` 同域，无 CORS、无第二套鉴权 |
| 可迁移 | 若将来需要 SSR（多租户/服务端渲染），去掉 `output: export` 即可，页面代码不变 |

---

## 2. 目录

```
web/
├── app/
│   ├── layout.tsx          # 根布局 + 设计系统 CSS + Shell
│   ├── globals.css         # 设计令牌与组件样式（深色控制台）
│   ├── page.tsx            # /            概览
│   ├── tasks/page.tsx      # /tasks       任务列表 + 创建
│   ├── task/page.tsx       # /task?id=    任务详情（Suspense + useSearchParams）
│   ├── logs/page.tsx       # /logs        日志、指标、能力建议
│   ├── approvals/page.tsx  # /approvals   审批
│   └── settings/page.tsx   # /settings    设置与审计
├── components/
│   ├── Shell.tsx           # 侧边栏 / 引擎状态 / 待审批徽标
│   ├── ui.tsx              # Icon / StatusPill / Card / Empty / Toast / Sparkline
│   └── pages/*.tsx         # 页面主体（客户端组件）
├── lib/
│   ├── api.ts              # fetch 封装 + SSE + insights 类型
│   └── types.ts            # Task / Activity / Graph / Approval …
├── next.config.mjs
├── package.json
└── tsconfig.json           # paths: @/* → ./*
```

> 动态路由用 **查询参数**（`/task?id=…`）而不是 `[id]`：静态导出时无需 `generateStaticParams`
> 预生成所有任务页。

---

## 3. 开发与构建

```bash
# 开发（前后端分离，热更新）
cd web && npm install && npm run dev        # http://127.0.0.1:5173
# next.config 在 NODE_ENV=development 时把 /api 代理到 127.0.0.1:8787

# 生产（静态导出，后端托管）
cd web && npm run build                     # 产物 web/out/
python -m qsight                            # 打开 http://127.0.0.1:8787
```

`qsight/api/app.py` 的静态托管顺序：`web/out`（Next）→ `web/dist`（旧 Vite 兼容）。

---

## 4. 数据与实时

| 能力 | 实现 |
| --- | --- |
| REST | `lib/api.ts` 统一封装，错误抛 `Error(message)`，页面用 Toast 展示 |
| SSE | `openActivityStream(taskId)` → `EventSource('/api/tasks/{id}/events')` |
| 轮询 | `useInterval`（任务状态 5s、日志页 4s、概览 6s） |
| 审批 | 决策后立即刷新，列表页 5s 轮询 |
| 鉴权 | token 存 `localStorage`，请求自动带 `Authorization`（开启登录时） |

---

## 5. 设计系统

- 令牌：颜色/圆角/阴影/字体/间距集中在 `globals.css` 的 `:root`；
- 主题：深色安全控制台，分层径向光晕 + 玻璃卡片（`backdrop-filter`）+ 青紫渐变；
- 组件：`Card / StatusPill / Empty / Toast / Sparkline / Icon`（内联 SVG，无图标库依赖）；
- 状态动画：running 呼吸点、日志淡入、hover 抬升；
- 响应式：≤1080px 收窄列，≤860px 隐藏侧边栏（后续做抽屉）。

---

## 6. 页面职责

| 页面 | 关键交互 |
| --- | --- |
| `/` | 指标、最近任务、安全态势、快捷入口 |
| `/tasks` | 创建（目标 + 授权范围）、列表（状态/轮次/产出） |
| `/task?id=` | 暂停/恢复/停止、时间线、四列探索图、发现/资产、内联审批、steer |
| `/logs` | 任务选择、指标卡、能力建议、工具画像、可筛选日志、全局态势 |
| `/approvals` | 待审批卡片（命令预览 + 放行/拒绝）、历史 |
| `/settings` | 运行参数（白名单）、模型 profile、安全边界、审计 |
| `/ops` | 八个分区：模型调用（真实 `llm_records`）、流量（`exchanges` 检索/清空）、重放器（`/api/repeater/send`）、技能包（上传/文件/使用计数）、MCP（列工具）、归档（恢复成新任务）、调度（立即执行）、系统更新（git 检查/拉取/回滚 + 外部同步状态） |

> `/ops` 的设计原则：**只展示真正落库的数据**。模型调用、技能使用、归档条目、流量记录
> 都来自 SQLite 表，不做前端假数据；未配置/未连通时展示后端返回的结构化错误原因。

---

## 7. 构建校验

```bash
cd web && npm run build      # 必须通过：类型检查 + 静态生成
```

当前构建结果（v0.3）：

```
Route (app)                    Size      First Load JS
/                              5.16 kB   92.5 kB
/tasks                         4.75 kB   92.1 kB
/task                          6.41 kB   93.8 kB
/logs                          5.41 kB   92.8 kB
/approvals                     4.18 kB   91.6 kB
/settings                      5.01 kB   92.4 kB
```

首屏共享 JS ≈ 87KB（gzip 后更小），无 UI 框架依赖。

---

## 8. 与旧 Vite 版的差异

| 项 | Vite 版（v0.2） | Next 版（v0.3） |
| --- | --- | --- |
| 路由 | `location.hash` 手写 | App Router 文件路由 |
| 入口 | `main.tsx` | `app/layout.tsx` |
| 构建 | `vite build` → `dist/` | `next build` → `out/` |
| 代理 | vite server.proxy | next.config rewrites（仅 dev） |
| 页面代码 | 复用 | 复用（仅改导入与导航） |
