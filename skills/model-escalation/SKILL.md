---
name: model-escalation
description: 发现堆栈/二进制/反序列化/WAF/多步业务链或 payload 构建困难时读取。
---

# Model Escalation（分层模型）

便宜模型做搜索、侦察、基线、模式匹配；证据触发升级强模型。

```python
from qsight.core.model_escalation import recommend
recommend(evidence_text, verified=0)
```

升级信号：

- 完整 stack trace / 反序列化 / 二进制格式 / 类型转换
- WAF 406/拦截规则、gadget 链、payload 构造
- 多步业务逻辑 / 状态机 / 加密签名
- 源码到 sink 的复杂数据流

升级后复用现有事件/证据/检查点，不从零交接；记录升级成本与是否新增 verified。
