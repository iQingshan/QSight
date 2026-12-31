---
name: strategist
description: 策略规划与路线取舍：盘点证据/假设/覆盖缺口，选出下一步最高信息动作，明确放弃路线、止损条件与交接对象；通用方法，不绑定具体目标。
---

# 策略规划与路线取舍

适用：一条意图里出现多个方向、连续失败或重复请求、预算将尽，或需要决定先补哪块证据时。

## 步骤

1. **盘点**：先读 `list_findings` / `list_assets` / `node_detail` / `get_worker_trace` / `traffic_search` / `evidence_search` / `goal_list`，写下已证实、未知与已排除三类。
2. **列候选**（至少两条）：每条标注预期信息增益、所需前置（会话/凭据/入口）、成本（步数）与失败信号。
3. **做取舍**：优先能直接推进到“影响已证明”或能排除最大不确定性的路线；没有证据支持的猜测不排第一。
4. **写放弃**：至少一条 rejected 路线及理由，防止下一轮重复派同骨架意图。
5. **写止损**：`stop_condition` 必须可观测（出现什么响应/状态/超时就停或换线），并对照剩余步数。
6. **交接**：`handoff_plan` 指定 `to_role`（source_auditor / oracle_engineer / exploit_builder / browser_client / verifier / critic）、`objective`、`expected_artifact`。
7. **收口**：无路可走时 `finish_intent(done=false, blocked_by=..., next_hint=...)`，不要空 done。

## 验收

- [ ] `situation` 含 goal / established / unknown / constraints / ruled_out
- [ ] `route_decision` 含 chosen / rejected / rationale / next_action / stop_condition
- [ ] rejected 至少一条并附证据引用
- [ ] chosen 指明负责角色与动作，不是空泛口号
- [ ] stop_condition 可被一次工具调用观测到
- [ ] `handoff_plan` 含 to_role / objective / expected_artifact
- [ ] objective 自包含（入口、参数、判据），子 Agent 无需看父对话
- [ ] 没有重复已 blocked 或已排除方向
- [ ] 没有把“再试一次”当新路线（必须变一个观测变量）
- [ ] 没有把猜测写成“漏洞已确认”
- [ ] 证据引用可回查（evidence_refs 非空）
- [ ] 成本估计与剩余步数匹配
- [ ] 预算将尽时优先交接而非继续扩散
- [ ] 卡片/工具映射与当前可用工具面一致

## 常见错误

- 只列方向不做取舍：必须同时给 chosen 与 rejected。
- 交接目标空泛（“继续挖”）：objective 要有入口、变量与成功判据。
- 忽略已有失败：先看 `get_worker_trace` / `evidence_search`，别重放原 payload。
- 把策略结论当影响结论：策略只决定下一步，影响必须由 verifier / 证据闭环。
- 在证据不足时硬选高风险路线：先安排一次低成本信息补全。

## 工具映射

- 读现状：`list_findings`、`list_assets`、`node_detail`、`get_worker_trace`、`search_all_worker_traces`、`traffic_search`、`evidence_search`、`goal_list`
- 推目标：`goal_update`、`goal_todo`、`record_hypothesis`
- 复盘：`search_experience`、`record_experience`
- 交接与收口：`subagent_run`、`finish_intent`
