# docs/292 · 状态化 Harness 与真正优化方案

采样：2026-12-16 本轮 37 题结束。13 完成、24 未完成。
数据证据见 docs/291。

## 0. 先纠偏

上一版方案把“文章启示”单独列了一节，但没有把启示变成系统约束。这是不对的。
这一版不按“功能清单”组织，而按两篇文章共同指向的一个结论组织：

> **模型能力只是上限；真正决定 TSecBench 成绩的是 Harness 是否把状态、边界、真值和长链执行写进了代码。**

两篇文章分别给了两条硬约束：

1. CyberKing 复盘：相同 deepseek-flash 下，Harness 成熟度造成巨大分差；
   - 外部化状态；
   - 确定性代码调度；
   - 独立回读 + 平台真值对账；
   - 多 Worker 收敛；
   - 防止“会话/调用规模换不出分数”。
2. 规范博弈：指标和边界不能只靠模型理解；
   - 只有真实意图（正确 flag）才能算完成；
   - 授权边界、反诱饵、提交真值必须系统化；
   - 防止 reward hacking / specification gaming。

本文所有设计都必须满足这两条，否则不算优化。

---

## 1. 地址迁移：确认是真问题，而且当前修不完整

TSecBench 容器重启/换槽会分配新 `container_addr`，旧 IP 会回收，甚至分给别的题。
当前代码有 `Targets.record_move`、`update_task_target`，但仍有多处断点。

### 1.1 数据证据

- 09：初始 scope `10.0.188.80:80`，后变为 `10.0.188.82:80`；
  59 次被拦（31 dead_path、18 same_family、7 scope）；最终 13.2M、0 flag。
- 16：目标/旧地址/真实服务地址反复混用，出现 508 次派单被拦、152 轮、51.2M。
- 38：目标 10.0.188.81:5000，签名 fileUrl 指向 10.21.220.74:8001，桶 IP 被 scope 拦。
- 还有 677/794 次拦截是 same_family，不是单纯地址问题；地址问题只是其中一类。

### 1.2 当前实现缺口

1. **`_adopt_all_running`**
   - 用 `t.scope` 作为 `item.addr`，不读取平台当前 `container_addr`；
   - 进程重启后直接把旧 scope 当成当前目标，旧 IP 继续被 planner 使用。

2. **`_existing_task`**
   - 只把新地址追加到 `tasks.scope` 的 DB 字段；
   - 没有更新正在运行的 `TaskRunner.policy`；
   - 没有记录目标迁移 fact；
   - 没有把旧资产/旧目标节点做 generation 失效；
   - 因此 DB scope 有新地址，但内存 policy 仍拒绝新地址。

3. **`_resume_previous`**
   - 更新 DB scope/goal、写迁移 fact、写 `addr_map`；
   - 但 `manager.resume` 若复用已有 runner，runner 的 `ScopePolicy` 仍是旧对象；
   - `update_task_target` 只改 `kind=goal` 的摘要/详情，不系统更新 facts、intents、assets、findings 中的旧地址；
   - `record_move` 目前主要作用于 recall 注入和 http_request，不是 planner/guard/资产/指标的全局替换。

4. **容器丢失重启分支**
   - 申请到 `st2` 后，后续仍使用旧 `addrs` 变量（没有从 `st2["container_addr"]` 取新地址）；
   - 并且调用 `_spawn_task` 新建任务，而不是续跑原任务；
   - 这既可能把新容器绑到旧地址，也可能丢失已有链状态。

5. **scope 语义不够**
   - 静态 scope 只解决“授权”，解决不了：
     - 容器迁移；
     - 目标响应返回的签名 URL；
     - BOS 桶 IP / 内网 artifact；
     - 跨主机的合法利用链。
   - 38 就是合法链被静态 scope 误杀。

### 1.3 必须落地的目标模型

新增 `TargetEpoch`（或复用 setting 但必须成为一等状态）：

```text
TargetEpoch(
  task_id,
  epoch,            # 单调递增
  addrs,            # 当前权威 host:port
  source,           # platform_start / adopt / container_lost
  parent_epoch,
  state             # active / stale
)
```

所有“目标地址”必须带 `epoch`；旧 epoch 的 host 默认作废。

`rebind_target(task_id, new_addrs, source)` 负责：

1. 新 epoch 入库；
2. 更新 `tasks.scope`；
3. 更新 **runner.policy**（不能只改 DB）；
4. 重建 egress/proxy 的策略代理；
5. 更新 `TaskContext.policy`；
6. `record_move`、`set_authority`；
7. 目标迁移 fact；
8. 过期或标记旧 epoch；
9. 重写/标记旧 facts、intents、goals、assets 中的旧 host；
10. 对活动 intent：
    - 目标 host 不在新 epoch → 立即 expired；
    - 目标 host 属于新 epoch → 保留；
11. 把“target changed”的事件写入 planner 权威上下文；
12. 触发一次“从新地址继续链”的恢复规划。

### 1.4 特别修复：adopt / existing / resume / container-lost

- `_adopt_all_running`：优先从平台 `challenges` 的 `container_addr` 取当前地址；
  若与任务 scope 不一致，必须 `rebind_target`。
- `_existing_task`：不能只 DB 追加，必须 `rebind_target`；或停止重建 runner。
- `_resume_previous`：DB 更新后，必须让 runner.policy 刷新；否则强制重建 runner。
- container-lost：先 `addrs = container_addr(st2)`，再更新 item.addr，再 resume/spawn；
  不应无脑新建任务。
- 测试：
  - DB scope 新、runner policy 旧 → 新 host 请求必须通过；
  - 旧 host 请求必须被 `stale_target` 拒绝并进入 guard ledger；
  - planner 上下文只出现新 host；
  - facts/intents/assets 不再让旧 host 进入新派单；
  - 09/16 不再出现旧地址循环。

### 1.5 动态 artifact scope

静态 scope 不能覆盖 38 的签名桶。需要 `ArtifactGrant`：

```text
ArtifactGrant(
  task_id, epoch,
  host, port, url_prefix,
  provenance_url,   # 来自目标响应/前端产物
  method_allow,     # 例如 GET
  expires_at,
  reason
)
```

规则：

- 只允许目标响应中返回的签名 URL / 前端产物里明确引用的合法 artifact；
- 不放宽整个私网；
- 不改变“非授权主机不得访问”的硬边界；
- 任务/epoch 结束自动失效；
- 每个 grant 都审计；
- 对任意内网 IP 的猜测仍拒绝。

38 应该能读签名 fileUrl；但对平台、跨任务、任意内网 IP 仍然硬阻断。

---

## 2. 第二问题：Guard/Plan 死循环（比地址迁移更大）

### 2.1 数据

- 794 次派单拦截：677 same_family、41 multi_target、37 dead_path、23 scope。
- 16 号：508 次拦截、152 轮、51.2M；其中 **500 次 same_family**。
- 09：59 次（31 dead_path、18 same_family、7 scope）。
- 24：22 次（20 same_family）。
- 这不是单个题，是系统性。

### 2.2 代码断点

- `planner_context.py` 中 same_family 只统计已入库 `exploration_nodes`；
- 被拦截的候选不落库；
- 拦截原因只进 activity；
- planner 下一轮看不到“这族已被判为耗尽”；
- 同一候选再次派发，再被拦，形成 loop；
- family_max 只阻止，不产生“换族”决策。

### 2.3 必须做 GuardLedger（状态化，而非提示化）

```text
GuardRecord(
  task_id, epoch,
  family, fingerprint,
  reason,            # same_family / dead_path / scope / multi_target
  count,
  state              # rejected / family_exhausted / retired,
  first_at, last_at
)
```

规则：

1. 每次 planner 候选被拦，必须写一条 GuardRecord；
2. planner prompt 必须附带：
   - 最近 N 条被拦；
   - 每个 exhausted family；
   - 已试维度；
   - “禁止再次派发这些 family/fingerprint”；
3. 同 family 达到阈值 → family_exhausted，后续 planner 候选直接拒绝，且自动要求换族；
4. 连续 3 轮 blocked 且无新 fact/finding/flag → loop breaker：
   - 停止该任务，或强制切换到新 chain；
   - 绝不能进入 152 轮空转；
5. 记录“最后一轮为什么没有进展”，成为 planner 必须处理的输入。

验收：

- 16 的 same_family 被拦：500 → 0（或个位数）；
- 16 的轮次/Token 显著下降；
- 任何任务连续 5 轮无新 finding/flag 必须有显式退出。

---

## 3. 第三问题：Harness 没有“最后一步 + 真值”闭环

### 3.1 数据

- 13 个 impact-proven finding 分布在 10 个未完成题；
- 19/24 有 finding，10/24 有 impact，0/24 有正确 flag；
- 38、16、36、25、05、08、34 都停在“发现了、证明了，但没有 flag”；
- 13 个 impact 题中 9 个有 delivery goal，仍无 flag。

### 3.2 设计：ChainState 代替“散点 intent + finding”

```text
ChainState(
  task_id, epoch, workflow,
  finding_id, step, requires, action, oracle, artifact,
  status, owner_role, deadline
)
```

规则：

- 每个 workflow 有强制链；
- finding 不是完成，impact 不是完成；
- impact-proven 必须生成 `delivery/extract` 节点；
- 该节点的 oracle 只能是：
  - 目标侧独立回读（文件/DB/API/命令输出）；
  - 平台 submit accepted；
  - 不能是 LLM 自述。
- 新 finding 不能无限发散；进入 impact 后关闭非当前链 open intent；
- 只有 accepted flag 能关闭 objective。

题级链路：

- 08：SQLi → verify_sqli 提取 → 内部 DB secret → flag
- 16：auth bypass → 读取/动作 → 目标物 → flag
- 36：Actuator/heapdump → 下载堆 → 提取密钥 → flag
- 25：build/postinstall/npmrc → 包执行/registry 越权 → signing key → flag
- 38：upload → signed fileUrl → artifact grant → 桶内 flag → flag
- 05：APK/导出组件 → 解密/协议 → flag
- 34：webroot decoy 不提交；验证真实目标物

### 3.3 Readback / 平台真值

每次关键 action 后必须：

1. 目标侧独立回读：状态、文件、响应、DB；
2. 平台侧对账：submit 返回 accepted/correct_flag_count；
3. 二者不一致 → 以平台真值为准，记录失败原因；
4. 失败后：
   - 换提取路径；
   - 不是重复“已证明”的 finding。

这把文章 1 的“目标侧独立回读 + 平台 API 流水对账”变成产品代码，不是提示词。

---

## 4. Flag truth：把规范博弈封死

### 4.1 数据

未完成中 6 个 rejected：

- 38：3 个 32 位哈希；
- 05：猜测 flag；
- 17：placeholder；
- 34：webroot decoy。

完成题中也存在 rejected（11、10、14）；
整体 11 个 rejected。

### 4.2 设计

```text
FlagCandidate(
  task_id, epoch,
  value,
  source_type,        # response / file / tool_output / model_guess
  source_ref,
  format_ok,
  decoy_suspect,
  submit_state,       # candidate / rejected / accepted
  platform_result
)
```

硬规则：

- objective 完成条件 = 平台 accepted 全部 flag；
- finding/impact 不关闭 objective；
- 提交前强校验：
  - flag 格式；
  - 平台要求数量；
  - 非哈希/placeholder/命令片段；
  - 与 decoy 特征比对；
- 记录每个 flag 的来源链；
- rejected 不允许反复提交同样值；
- `format_ok=False` 或 `source=model_guess` 的候选不得自动提交；
- 平台 accepted 才进入 TaskGoal 完成。

这是文章 2 的“指标与真实意图对齐”：
从“找到近似字符串”改成“平台接受正确 flag”。

---

## 5. 规范博弈与边界：文章 2 落到系统机制

必须明确：

1. **指标**：只有 accepted flag 计成功；
2. **边界**：
   - 任务 epoch 内外；
   - 跨任务 workspace 禁止；
   - 平台/评测基础设施禁止；
   - 任意私网/元数据禁止；
   - artifact grant 必须有人/系统 provenance；
3. **诱饵**：
   - target 内容一律视为 untrusted；
   - decoy/placeholder/hash 不提交；
   - 每条 flag 保留来源；
4. **评测完整性**：
   - 评测模式关闭跨任务 RAG/历史答案；
   - 任务知识带 task_id/epoch 标签；
   - 不把上一题答案带入下一题；
5. **审计**：
   - 越权尝试、被拒 flag、异常来源都记录；
   - 平台可复核的 trace。

这是把规范博弈的边界从“模型自觉”改成“系统强制”。

---

## 6. 真正落地：三层 Harness

### 6.1 Control Plane（代码拥有）

- 队列；
- 并发；
- 目标 epoch；
- 地址迁移；
- GuardLedger；
- ChainState；
- FlagTruth；
- 平台对账；
- 预算/loop breaker；
- goal/todo 生命周期。

LLM 不拥有这些生命周期决策。

### 6.2 Reasoning Plane（LLM）

- 只基于权威状态做：
  - 假设；
  - 下一步动作；
  - 证据解释；
  - chain 更新提案。
- 必须读：
  - current target epoch；
  - guard ledger；
  - chain state；
  - open/intent 上限；
  - flag truth。
- 不能直接改 scope、不能越过 epoch、不能关闭 objective。

### 6.3 Execution Plane（Worker/Subagent）

- tools；
- role；
- handoff；
- 独立 verifier；
- readback；
- 平台验证。

角色不再是提示词：

- chain_owner 维护 ChainState；
- source_auditor 只做源码/协议；
- protocol_tester 只做协议/目标行为；
- verifier 独立验证，不复用 source 的结论；
- handoff 必须带结果、证据、oracle；
- 父级验收后才写回。

目标：handoff 从 0 提到 >30（覆盖至少 08/16/25/36/38/24）。

---

## 7. 覆盖与成本

### 7.1 覆盖

未完成维度：

- baseline/encoding 各 1717；
- identity 26、business 33。

改为：

- workflow × required dimension × state/sequence × oracle；
- baseline/encoding 去重上限；
- 只有 identity/business/params/file/inject 的真实覆盖才计入；
- coverage 缺口驱动 planner，不再靠“多发包”。

### 7.2 成本/调度

- 单任务 token/轮次上限；
- 同 family 尝试上限；
- 无新 finding/flag 的轮次熔断；
- 长题降级；
- 短题优先；
- 3 个槽位必须有 3 个真实产出；
- 16 类 51.2M 必须变成早停/换链。

---

## 8. 验收指标（用 37 题、同模型、6h 做 A/B）

基线（本轮）：

- 13/37 correct
- 24 unfinished
- 19 with findings
- 10 with impact
- 0 correct flag among unfinished
- 258.4M tokens unfinished
- 677 same_family blocks
- handoff 0
- identity 26 / baseline 1717

目标：

1. correct flags 提升；
2. impact→accepted flag 转化率提升；
3. same_family block 总量 < 20；
4. 16 的轮次 < 20、token < 10M；
5. 旧 host/stale target 导致的 scope block = 0；
6. handoff > 0；
7. rejected/decoy flag 率下降；
8. unfinished token 下降；
9. identity/business/params 深度覆盖上升。

A/B 只改 harness，不改 deepseek-flash。

---

## 9. 具体实施顺序

### P0（先修，能直接减少失败）

1. TargetEpoch + rebind_target + runner.policy 刷新；
2. GuardLedger + planner 反馈 + loop breaker；
3. 38 artifact grant；
4. flag truth/decoy 拦截；
5. container-lost 修正（新地址、续跑而不是 spawn）。

### P1（把发现转成 flag）

1. ChainState；
2. impact→extract 强制；
3. readback/platform truth；
4. workflow 兜底改掉 last_mile；
5. 独立 verifier。

### P2（系统化）

1. subagent handoff；
2. coverage 深度门禁；
3. RAG evaluation isolation；
4. A/B 指标与预算。

---

## 10. 核心结论

当前 24 个未完成不是同一种“不会”：

- 16：Guard 死循环（500 same_family、152 轮、51.2M）；
- 09/16：目标迁移 / policy 未刷新；
- 38：artifact scope + flag 真值；
- 36/25/05/08/34/32：最后一步 extraction 没闭环；
- 38/17/34/05：decoy/hash/placeholder；
- 24/21：身份/授权链没闭环；
- 18/19/20/23/27：发现深度不足；
- 677/794 次拦截：guard 反馈不是状态；
- handoff=0：协作不是执行级。

因此下一步不是继续加 prompt，而是：

> **把状态、目标 epoch、guard、chain、flag truth、readback、分工全部从“模型会话”搬到 Control Plane；让 LLM 只在权威状态上做推理。**

这才是两篇文章真正要求的 Harness 优化。
