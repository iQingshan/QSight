# ADR-0003 · 人工审批用 `interrupt()` 而不是自建阻塞

- 状态：已采纳
- 相关：docs/05、docs/06、docs/12

## 背景

高危动作需要人工放行。上游用 `intercept_pending` 表 + 工具内阻塞轮询。

## 决策

用 LangGraph 的 `interrupt()` + checkpointer + `Command(resume=...)`。

## 关键约束

1. `interrupt()` 必须是工具内第一行业务逻辑（恢复时节点重放）；
2. 审批记录按 `(thread_id, tool, command)` 幂等创建，避免重放产生重复行；
3. worker 线程必须 `durability="async"`（否则中断点无存档，重启后无法恢复）；
4. 决策 payload 用 pydantic 校验（`decision/note/decided_by`）。

## 后果

- 好处：进程重启不丢待审批；无需自建轮询与超时；
- 代价：必须理解“节点重放”语义；测试需覆盖 allow/deny 两条路径（已覆盖）；
- 已知缺口：v0.1 无自动过期，v0.2 加 `approval_ttl` 到期 deny。
