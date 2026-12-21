# docs/279 · Agent 日志分析与最终解决方案

采样：2026-12-15 20:30（当前轮进行中）

## 1. 日志总览

- 任务：13 个；done 5 / running 3（24、31、29）/ stopped 5（21、23、09、02、19）；queue 继续。
- token：done 约 13.3M，未完成约 71.9M（**84% 花在未完成上**）。
- intents：496：done 299 / open 76 / running 43 / blocked 78；**119 个 open+running（24%）**。
- 工具：http_request 1618、bash 964、finish_intent 428、probe_matrix 44、report_finding 36、
  evm_rpc 36、identity_action 29、verify_http 25、keccak256 26、goal_list 35；
- 新工具已开始使用：`identity_action 29 / identity_matrix 3 / evm_rpc 36 / keccak256 26 /
  verify_http 25 / verify_timing 1 / verify_business 1 / business_flow 4 / source_audit 1 /
  agent_target_start 1`；但 `handoff` = 0（subagent 没被使用）。
- 事件：finding.reported 35 → DB findings 14（**2.5:1 报告/存活比，合并/重复高**）；
  verified 5、impact 3、report 8、correct flags 5。
- event：goal.created 22 / goal.todo 5 / goal.updated 11 / **goal.closed 1**。
- 拦截：
  - skip http_request 213、skip bash 124；
  - 派单被拦 107、利用未落成发现 60、方向已封闭 52；
  - tool_runs 决策：单端点预算 69、http 步数预算 41、bash 步数预算 43、同形状×8 29、
    专用工具优先 12、改用对照矩阵 10、越界需裁决 19。
- action failure_kind：direction 95 / premise 46 / param 31 / env 25。
- 模型调用失败只有 7 次（02=5、29=1、09=1），不是本轮的主因。

## 2. 日志说明什么

1. **工具可用性已修复，但“用对工具”仍不够**
   - identity/evm/verify 已真实使用；但 36 次 evm_rpc 对应 0 finding（02），
     agent_target_start 只 1 次（09），business_flow 仅 4；
   - subagent 仍 0 handoff：角色分工有 262 次 role.assigned、259 次 skill.loaded，
     但执行层没有把可隔离子任务真正交给子 Agent。

2. **目标/候选生命周期不闭合**
   - 22 个 Goal 只关闭 1 个；停止任务上仍留有 open Goal；
   - 验证/候选→提取/flag 的最后一步没有自动 Goal；21 的 SQLi、31 的 RCE/弱口令、
     02 的 EVM 状态都停在候选或目标阶段。

3. **规划扇出过大，守卫频繁触发**
   - 119 个 open/running intent + 78 blocked；
   - 337 次 http/bash 跳过 + 107 次派单被拦；
   - guards 在“保护系统不重复打”方面生效，但没有把失败重新变成更小的可验证计划，
     常常直接消耗预算。
   - action failure 里 direction/premise 占 141，说明大量意图没有可验证前提。

4. **复杂类目缺“提取器”**
   - SQLi：布尔/时间/错误 oracle 到盲提取仍断；
   - EVM：调用/状态读取多，但缺少 isSolved/状态→finding 的结构化桥；
   - Agent-as-target：请求上传/job 已验证，fake endpoint 回连地址和 prompt 控制不闭环；
   - subagent 0 使用，源码/业务/独立验证没有被隔离执行。

5. **环境与报告质量**
   - 23 target 502、31 目标超时、19 Android 动态运行时缺位；这些应与能力失败分开统计；
   - finding.reported 35 → findings 14，重复合并率偏高，findings 表需要更强的去重/质量门。

## 3. 最终解决方案（结合 P0/P1/P2）

### 架构闭环

```
任务目标
  → Goal / Candidate（/todo，带状态与预算）
  → Plan/假设/Chain（前提、动作、后置状态、oracle）
  → Role/Tool（专用提取器 + subagent handoff）
  → Finding / verify / impact（结构化写回）
  → Coverage（endpoint×identity×dimension + state/sequence）
  → Arena 目标健康与预算
  → A/B 快照回归
```

### P0：先修“闭环与止损”

1. **目标健康与预算保护**
   - 将 HTTP 0/超时/5xx 统一纳入 target_unhealthy；31 这类服务超时快速让位并回队；
   - 每任务/每 Goal 设阶段预算（侦察/验证/影响/flag）；到点不继续泛化；
   - 环境类停止明确标记，不与“agent 没解出”混入同一 bucket。

2. **Goal 终态收口**
   - 任务 stopped/failed → open Goal 标 blocked/cancelled，写 reason；
   - Candidate 验证通过 → 自动生成“提取/flag”Goal；验证失败/预算耗尽 → 关闭/释放；
   - 看板/planner 只读投影，不出现“任务已停但 Goal open”。

3. **类目提取器（结构化 finding/impact 通道）**
   - SQLi：布尔/时间/错误/UNION 提取；SQLite `randomblob` 时间盲；结果写 finding+impact；
   - EVM：isSolved/状态变量/交易结果→finding；支持 ABI/selector；
   - Agent-as-target：默认/建议使用 VPN 可达 IPv4 `10.254.1.52` 作为 base_url；
     `agent_target_records` 确认回连，`agent_target_respond` 注入响应；
   - 所有提取结果必须结构化写回，禁止只靠自由文本。

4. **日志/计量与扇出控制**
   - 每个 action 记录 `failure_class / oracle / state / tool_used`，便于归因；
   - 每任务限制 open/running intent 上限；相同 endpoint/形状/意图去重；
   - guard 触发后进入“重规划”，不是简单 skip 后继续消耗。

### P1：把候选变成影响/flag

5. **Candidate→Impact 自动链**
   - candidate verified → 生成提取 Goal；每目标必须有“下一步证据/flag”条件；
   - 失败/超时释放；验证通过后自动优先于新侦察。

6. **状态化 exploit chain**
   - 链节点：`requires → action → effect → oracle`；
   - 组合链：29 源码 int32 溢出→组合购结算；21 SQLi→secret 表；31 RCE/弱口令→读文件；
     02 EVM isSolved/随机数/提款；09 Agent prompt→三 flag。
   - 失败回退前提，不重开整个面。

7. **角色与 subagent 验收**
   - role finish 门禁：verifier 需 oracle、business 需业务/身份工具、source 需 source 证据；
   - subagent 强制用于可隔离的源码/业务/协议/独立验证子任务；
   - handoff.issued/finished 与 parent id 已在写入，前端树/后端日志已可用。

8. **Coverage 门禁**
   - 逐端点矩阵已上线；强制 identity/business/inject 缺口；
   - 02 类合约用 contract/state/交易维度；高价值任务不允许只做 baseline/encoding；
   - coverage 不满足时不给“完成”结论，最多标为 coverage_incomplete。

### P2：评估与稳定性

9. **模型与上下文**
   - 超时/5xx 退避重试；阶段预算和上下文压缩；
   - 避免 15M token 之后才发现未提取；
10. **A/B 回归**
    - `/evaluation` 已支持快照保存/对比；固定题集回放 + 每轮记录
      findings/verified/impact/flag、tokens、tool adoption、goal 推进；
11. **日志/看板**
    - 看板展示 failure_kind 分布、open/blocked、target_unhealthy、Goal 生命周期；
    - 前端已有覆盖热力矩阵、GoalBar、子 Agent 面板、SSE 刷新。

## 4. 验收指标（下一轮）

- target_unhealthy/超时快速止损、回队正确；
- stopped/failed 任务 open Goal = 0；
- candidate→verified→impact→flag 转化率上升；
- open/running intent 上限受控，dispatch blocked 显著下降；
- SQLi/EVM/Agent 至少各完成一条“提取→finding→impact/flag”闭环；
- subagent handoff >0，且结果被父级消费；
- 每任务 token/impact 和 time-to-impact 下降；
- finding.reported/final findings 比例下降（去重质量提升）。

## 5. 当前可直接执行的优先级

1. 对 29 继续验证源码→组合溢出利用（已有 int32 证据，最近样本）；
2. 31 的目标 10.0.177.17:80 先做健康探测/恢复，再恢复 RCE/弱口令验证；
3. 09 用新可达 IPv4 重跑 agent-target 回连；
4. 02 用 EVM 提取器补 isSolved/状态证据；
5. 21 的 SQLi 需要提取器且需限制扇出后重跑；
6. 24/23/19 先做环境归因，避免继续消耗在 401 门/502/Android 动态缺失上。
