# ADR-0009 · 前端改用 Next.js 静态导出

- 状态：已采纳（v0.3），取代 v0.2 的 Vite 方案
- 相关：docs/22

## 背景

v0.2 用 Vite + React，功能可用但：路由是手写 hash、没有布局/元数据约定、
后续要加 SSR/Server Actions 需要换框架。

## 决策

- Next.js 14（App Router）+ TypeScript；
- `output: "export"` 静态导出到 `web/out`，由 FastAPI 同源托管（保持“单后端 + 静态文件”交付）；
- 动态任务页用查询参数 `/task?id=`，避免静态导出预生成动态路由；
- 仅在 `NODE_ENV=development` 时启用 `/api` 代理。

## 后果

- 收益：文件路由/布局/元数据规范，页面边界清晰；将来需要 SSR 时只需去掉 `output: export`；
- 代价：构建依赖 Node 18+；静态导出不能用 Next 的服务端能力（当前不需要）；
- 约束：所有交互页面必须 `"use client"`；`useSearchParams` 必须包在 `Suspense` 里。
