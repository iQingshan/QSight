# docs/313 · ARTEX 与 DSH 能力强化落地

本轮按 `docs/312` 的方向，把可在 QSight 现有架构直接落地的控制面改造落地。
不新增漏洞专用工具、不新增 planner、不复制 Artex Go/Postgres 代码。

## 1. 只在途意图去重

`qsight/graphs/task.py`

- `existing` / `existing_keys` 现在只来自 `state in (open, running)` 的意图；
- done / blocked / expired 的历史方向不再永久封死；
- 同方向是否重开由 planner 看 recent_done 与新证据决定；
- 原先“同手法同目标”误杀 #21505 Cookie/deleteMe 续作的历史行为被移除。

对应 Artex `agent/duplicate_intent.go`：in-flight only。

## 2. 假设生命周期

`qsight/core/toolkit.py` `HypothesisArgs` / `record_hypothesis`

新增可选字段：

- `hypothesis_id`
- `status`（open / closed）
- `close_reason`（closed 必填）
- `direction`
- `new_evidence`
- `reopen_reason`

行为：

- close 假设必须提供 close_reason；
- 重开 closed 假设必须同时给 new_evidence + reopen_reason；
- 假设节点保留 payload 字段；
- 不新增 `upsert_hypothesis` 工具，只扩展现有 `record_hypothesis`。

对应 Artex `agent/hypothesis.go` 生命周期，但落到 QSight `exploration_nodes(kind=hypothesis)`。

## 3. proof / evidence 强度字段

`qsight/db/base.py` 迁移新增 findings 列：

- `proof_level`（PoE 0-4）
- `proof_basis`（executed-live / executed-lab / static-analysis-unexecuted）
- `evidence_quotes`
- `counterevidence`

`VerifyFindingArgs` / `verify_finding` 新增：

- evidence_quotes
- proof_level
- proof_basis
- counterevidence

行为：

- static-analysis-unexecuted 不允许 result=verified；
- 继续要求 positive / negative / oracle；
- suspect/not_reproduced 时旧 impact-proven 降级 suspected。

对应 Artex finding verification / POE 方向。

## 4. 已有控制面保持

本轮前已落地：

- done=true + blocked_by 不允许；
- assessment/general 不生成 flag delivery；
- assessment 不进入“交付优先”；
- verify_finding 必须正/负对照 + oracle；
- suspect 复核自动降级旧 impact。

## 5. 测试

本轮回归 65 项：

- 64 passed
- 1 pre-existing failure：`test_worker_tools_include_new_capabilities`（worker tool catalog snapshot 与当前环境不一致，和历史失败同类）

新增/相关验证：

- inference/dedup/hypothesis/proof columns 迁移可启动；
- service health 200；
- proof columns 存在。

## 6. 运行状态

- 服务 PID：31064
- health：200
- 无 eval keeper / sched_guard
- 实战任务：
  - hfyz 等：done
  - hfsz：已停止，7 轮（旧数据不再继续跑）
- DB findings 新列已迁移。

## 7. 仍需后续（本轮未硬塞）

- capability ledger 的完整写入/消费 UI（本轮没有新增漏洞工具）；
- 逐字 quote 与 traffic_refs 的严格自动校验；
- coverage frontier 与独立 retester 的端到端改造；
- fact input-echo 的完整 provenance 检查。

这些是 docs/312 的 P1/P2，需要独立实现与测试，不应当用增加漏洞专用工具的方式堆出来。
