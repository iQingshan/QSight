---
name: payload-artifacts
description: 需要生成 Base64/二进制/序列化/WAF 载荷时读取；用 Python 构造而不是让模型硬吐长串。
---

# Payload Artifacts（利用产物）

模型选 gadget / 编码 / 参数 / 绕过策略；**字节由 Python 生成并本地校验**。

```python
from qsight.core.payload_artifacts import build, validate, materialize
blob = build("base64", b"raw-payload")       # 或 json/form/hex/gzip/multipart
print(validate("base64", blob))
```

规则：

1. 大 Base64 / 二进制不要由模型直接输出，避免 token 截断。
2. 先本地构造/解码/校验，再发送；发送后保留最小请求/响应证据。
3. WAF 绕过用字节级差异（二分长度、gadget 变体）验证，不靠猜。
4. 时间盲注必须做 baseline + 多次不同 sleep，排除网络抖动。
5. 只在授权 scope 内验证；成功必须走 verify_finding/影响证明。
