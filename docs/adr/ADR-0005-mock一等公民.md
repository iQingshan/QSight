# ADR-0005 · mock 模型是一等公民

- 状态：已采纳
- 相关：docs/09、docs/13

## 背景

agent 系统的开发/验收强依赖模型，但：

- CI 没有 API Key，也不能为每次提交付费；
- 前端联调需要稳定、可重复的任务流；
- 交付验收时需要“无密钥也能看到完整闭环”。

## 决策

提供 `MockChatModel`（`QS_LLM_PROVIDER=mock` 默认）：

- 不是“假 agent”：它按真实工具序列驱动 planner/worker（`add_intent` → `http_request` →
  `record_fact` → `insert_assets` → settle）；
- 决策确定性：同一输入产出同一序列，便于断言；
- 仍需真实执行：HTTP 请求真的发出（受范围约束），事实真的落库。

测试另用 `ScriptedChatModel`（精确控制 tool_calls，用于审批/拒绝分支）。

## 后果

- CI 与前端联调零成本、零外网；
- 风险：mock 的规划质量不代表真实模型（文档明确标注）；
- 真实模型通过 `QS_LLM_PROVIDER` 或 DB profile 切换，路径完全一致。
