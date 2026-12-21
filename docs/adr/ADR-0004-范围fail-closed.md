# ADR-0004 · 范围策略 fail-closed + 任务级 egress 代理

- 状态：已采纳
- 相关：docs/12、docs/06

## 背景

“agent 能力很强”意味着被目标内容诱导（提示注入）后可能去攻击非授权主机、访问内网/云元数据、
把平台当跳板。仅靠 prompt 约束不可靠。

## 决策

1. **空 scope = 拒绝一切**（fail-closed），创建任务必须显式声明范围；
2. 范围判定在**两处**强制执行：
   - `http_request` 工具逐跳校验（含重定向）；
   - bash 子进程 `HTTP(S)_PROXY` 指向任务级 egress 代理，CONNECT 也校验；
3. 云元数据地址永久拒绝（即使在 scope 中）；
4. 私网默认拒绝，仅显式 CIDR 或 `QS_ALLOW_PRIVATE_TARGETS` 放行；
5. DNS 解析校验，防 rebinding；
6. 越界一律写 `audit` + `tool_runs(decision=deny)`。

## 后果

- 好处：即使模型被完全劫持，也拿不到范围外网络；审计可复盘；
- 代价：合法但范围外的请求也会失败（需要用户显式扩 scope）；egress 代理多一跳；
- 已知缺口：子进程可用原始 socket 绕过 HTTP 代理——因此 v0.2 增加容器/namespace 级网络隔离
  （默认 deny 出站，只放行代理）。
