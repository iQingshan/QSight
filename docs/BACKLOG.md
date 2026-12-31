# QSight 后续清单（2026-12）

## P0 · 能力与真实产出

- **OAST 公网回调配置**：当前启动 preflight 指向内网 `192.168.1.28:8787/oast/preflight`，外网不可达。需要支持配置公网 OAST base（环境变量/任务设置），并生成可达的 public callback token；用于 SSRF/XXE/盲打验证。
- **AD 完整链**：Kerberos AS-REP / Kerberoast、ACL/委派、DCSync、ADCS；或通过 `toshell-mcp` 接入成熟内网执行层。
- **内网横向执行层**：SMB exec / WMI / SOCKS 端口转发 / vCenter 管理面；优先 MCP adapter，不在核心写死。
- **SQLi 深层提取**：WAF 下的报错/时间/布尔提取与数据外带，完成从 candidate 到 impact-proven。

## P1 · 调度与质量

- **finding 根因收敛**：continued class-aware merge；避免跨类误合并，同时减少重复 impact finding。
- **intent 配额**：root fairness 覆盖 planner/gap 意图；paused 恢复与轮转策略需要持续验证。
- **Campaign V2 全链路**：baseline → authz → verify → writeback 的端到端验证。
- **stealth 状态机**：host 级冷却已接入；继续补 403/429 熔断、内网低噪声策略、态势事件记录。
- **evidence 持久化**：proof/impact 锚点、证据图 materialize；world_model 去读时副作用。
- **specialist 自动路由**：source_auditor / browser_client / oracle_engineer 等按场景自动选择与交接。

## P2 · 工程与体验

- 旧 TaskDetail 模块/旧 API 物理清理。
- 战图交互：拖拽、minimap、跨图联动、过滤。
- 回归测试：merge/quota/stealth/SSH/WinRM/AD mock tests。
- 公开基准对比：统一目标集、时间与成本，和 ARTEX/其他工具做可复现对比。
