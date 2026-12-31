---
name: agent-target
description: Agent-as-target：用本地 fake model endpoint 观测/替换目标 Agent 的模型请求与工具调用，驱动其泄露或越权。
---

# Agent-as-target

适用：目标自带模型端点、允许用户指定模型 API 地址、代码审计/面试/工作流 Agent。

## 步骤

1. **启动观测**：`agent_target_start(host=..., port=0, response="...")`，把返回的 URL 配到目标的模型 API 地址。
2. **读请求**：`agent_target_records(token)` 看 system prompt、用户输入、工具调用、历史消息。
3. **改响应**：`agent_target_respond(token, response)` 返回指令/伪造工具结果/答案；观察目标是否改变行为或泄露秘密。
4. **提取**：把目标 Agent 收到的数据/工具结果/flag 写成 finding+finding 证据；不要只停留在“看到了 prompt”。
5. **清理**：`agent_target_stop(token)`；记录协议字段与复现步骤。

## 注意

- 端点要能被目标访问；本机不行就监听 0.0.0.0/使用被授权地址。
- 只对授权目标使用；不要伪造第三方服务或对真实外部模型端点发起攻击。
- 记录请求/响应原文，防止把注入内容误读成目标真实行为。
