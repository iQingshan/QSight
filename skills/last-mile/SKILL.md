---
name: last-mile
description: 最后一步：verified/impact finding 不是终点，必须按 Goal/Workflow 推进到目标数据/管理员会话/flag；每步状态与 oracle 可检查。
---

# 最后一步（Goal 驱动）

适用：已经有 verified 或 impact-proven finding、有目标数据/flag/管理员秘密可拿但还没拿到。

## 步骤

1. `goal_list` 看持久目标与待办；确认当前 state_before（身份/会话/数据/权限）与还缺的前提。
2. 选最接近目标的一条链，不重开新面；`goal_todo` 推进步骤，`goal_update` 记 blocked/done。
3. 每步用 `finish_intent(state_before=..., state_after=..., oracle=...)` 留转移证据；使用现有会话/凭据/漏洞。
4. 目标物到手立即 `submit_flag`/写 `record_fact`/`report_finding`；验证目标数据确实是目标物。
5. 失败写清楚卡在哪（缺 admin 会话/reset token/内网可达性/协议字段），不要以“试过了”结束。

## 注意

- finding 报告不等于拿分；必须证明影响或拿到目标物。
- 避免把“已验证漏洞”重说成“已拿到 flag”。
- 不重复已 blocked/已封闭的同族动作；用 `goal_update(note=...)` 沉淀。
