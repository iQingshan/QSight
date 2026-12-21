---
name: coverage-matrix
description: 覆盖闭环：入口来源统一、身份矩阵、8 维覆盖与重复率控制；优先补高价值缺口，避免只围着已有洞打转。
---

# 覆盖矩阵：端点 × 身份 × 维度

适用：任何 Web/API 任务，尤其“看得到接口但打不出洞”或“反复打同一入口”时。

## 步骤

1. **入口**：`discover_endpoints`/`harvest_frontend`/`graphql_introspect`/`source_audit` + 已观测流量，把真实路由写入覆盖（不要只靠资产词表）。
2. **身份**：匿名/普通/低权/高权；`session_list` 看已有会话，缺身份先补注册/登录/邀请/重置。
3. **维度**：baseline/params/identity/method/encoding/inject/file/business；用 `probe_matrix`/`probe_variants`/`business_flow`，每组对照留结果。
4. **优先级**：未测端点/缺身份/缺业务维度优先；重复率高/被拦多的方向停止，别继续同组合。
5. **闭环**：差异写 finding 并验证影响；覆盖缺口写 record_fact，供 planner/覆盖派单继续补。

## 注意

- 单段词表猜测不是入口；优先有观测/源码/JS/规格依据的路径。
- 200 的软 404 要剔除；401/403 是真实入口（需要身份/方法），不要当不存在。
- 不要只跑扫描不验证；覆盖的目的是发现+证明，不是把请求数堆大。
