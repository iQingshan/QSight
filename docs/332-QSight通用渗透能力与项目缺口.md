# docs/332 · QSight 通用项目缺口与全谱渗透能力评估

时间：2026-12-17 19:43
视角：**不针对某个任务/某个目标**；从产品架构、Agent 认知、工具体系、知识体系和评测体系看 QSight 的整体能力。

## 0. 先纠正视角

之前的 docs/327–331 主要是“最近 5 个 Web 评估任务的过程复盘”，那只能说明 **当前这批样本中的表现**，不能代表 QSight 的通用渗透能力。

本文把问题分成两层：

1. **项目层**：QSight 作为通用自主渗透平台还缺什么基础能力；
2. **渗透能力层**：QSight 现在到底能打哪些仗，离全谱渗透还差什么。

---

# 1. 总体结论

## 1.1 QSight 当前的真实定位

QSight 目前是一个：

> **以 Web/HTTP 评估为核心的自主安全评估 Agent 平台**

它已经有：

- 单 planner + worker + verifier + retester；
- 目标 scope / egress / approval；
- findings / facts / hypotheses / intents / goal；
- capability ledger / capability transfer；
- proof object / evidence gate；
- retry / lease / recovery；
- browser bridge / operator handoff；
- sandbox / bash / HTTP / identity / verify 工具；
- report / knowledge / experience / metrics。

但它还不是：

> **全谱渗透测试平台（full-spectrum pentest / red team platform）**

它目前明显偏 Web，其他领域更多是“有接口/有原型”，不是端到端闭环。

## 1.2 两种分数必须分开

| 分数 | 当前估计 | 含义 |
|---|---:|---|
| 平台工程/架构成熟度 | **约 90–92 / 100** | 产品功能、状态机、证据、恢复、审计、UI、扩展性 |
| Web 评估 Agent 能力 | **约 70 / 100** | 侦察、源码、参数、验证、报告、认证业务链仍有短板 |
| 全谱渗透能力 | **约 45–55 / 100** | Web 以外大量领域未闭环；后渗透尤其弱 |
| 同批盲测/TSecBench 分 | **未知** | 必须真实评测；不能由工程分直接推出 |

> **工程成熟度 90 不等于渗透能力 90。**
> QSight 的工程底座很强，但攻击面覆盖和能力纵深还偏窄。

---

# 2. 渗透能力全景：QSight 当前覆盖到哪

按通用的授权渗透生命周期拆：

| 阶段 | 典型能力 | QSight 现状 | 成熟度 |
|---|---|---|---:|
| 1. 委托/范围 | scope、授权、时间窗、黑名单、ROE、紧急停止 | scope/egress/approval 较强；缺少时间窗/业务影响限制/应急联系人/客户环境标签 | 65 |
| 2. 情报/OSINT | 企业资产、子域、ASN、证书透明、云资产、泄露情报 | 主要靠当前 URL/JS；OSINT 弱或基本没有闭环 | 30 |
| 3. 资产/服务发现 | 域名/IP/端口/服务/指纹/IPv6/UDP/TLS | 有 HTTP/TCP/端口/TLS 基础；缺完整资产图、服务识别、UDP/IPv6/深度指纹 | 45 |
| 4. Web 侦察 | 爬虫、JS、API、路由、参数、前端 | 较强；源码/bundle/JS/参数矩阵是强项 | 80 |
| 5. Web 漏洞发现 | 认证、注入、文件、SSRF、上传、业务 | 有多类工具/验证；覆盖不均，深度不足 | 60 |
| 6. API 测试 | REST/JSON/GraphQL/WebSocket/gRPC/schema | REST/JSON 较熟；GraphQL/WebSocket/gRPC/OpenAPI 业务流不完整 | 50 |
| 7. 认证与会话 | 登录、token、Cookie、OAuth、SAML、MFA、验证码 | 有 identity/token/browser；真实认证后业务影响弱 | 50 |
| 8. 业务逻辑 | 多步骤流程、状态机、越权、并发、竞态、支付 | 基本靠 prompt/手工工具，缺通用状态机/事务/并发验证模型 | 35 |
| 9. 利用与影响证明 | PoC、数据读取、权限证明、影响范围 | 有 proof/verifier；真实 impact-proven 少；错误推断仍存在 | 55 |
| 10. 权限提升 | Linux/Windows/数据库/容器/云 IAM | 基本缺失端到端能力 | 15 |
| 11. 横向/后渗透 | 凭据复用、会话、AD/域、网络 pivot、内网 | 近空白；无 AD/域/隧道/横向图谱 | 10 |
| 12. 云/容器 | 云资产、元数据、K8s、Serverless、IAM | 元数据出网被安全策略禁止；云/容器链基本没有 | 15 |
| 13. 移动/客户端 | APK/IPA、证书固定、Hook、桌面客户端 | 有 apk_inspect 等工具线索；不是主流闭环能力 | 20 |
| 14. 网络协议/非 HTTP | SMB、LDAP、Kerberos、RPC、数据库、邮件协议 | 基本没有协议级 agent/tool 编排 | 15 |
| 15. 浏览器/真实用户流 | JS 壳、SPA、MFA、Captcha、文件下载 | Playwright bridge/E2E 已有；worker 默认真实使用待证 | 60 |
| 16. 证据与报告 | evidence quote、traffic、proof、复测、修复建议 | 强项；dedup/completion/proof/report 工程完整 | 78 |
| 17. 知识与复用 | 漏洞知识、协议、CVE、版本、打法、失败经验 | 缺外部知识库、协议库、指纹/版本知识、经验消化 | 30 |
| 18. 评测与回归 | blind benchmark、覆盖率、误报、稳定性 | 内测强；真实盲测/同批复测不足 | 35 |

## 2.1 一句话能力画像

```text
Web 侦察/源码/参数/证据平台：较强
认证/业务/协议/后渗透/内网/云：明显偏弱
工程底座/证据/恢复/审批：较强
真实盲测证明：不足
```

---

# 3. 项目层还缺什么

## 3.1 能力域不均衡，缺“全谱攻击面模型”

当前架构是：单个 planner + 多工具。

问题不是“没有 planner”，而是：

- 资产模型偏 Web（URL/host/port/endpoint/parameter）；
- 没有完整的：
  - 主机资产；
  - 服务；
  - 账户/身份；
  - 域/AD；
  - 云资源；
  - 网络段/隧道；
  - 移动端/客户端；
  - 会话/令牌关系；
  - 业务实体关系；
- 攻击面图谱缺少跨域节点/边。

导致：

- 网络/云/AD 方向没有正式 planner 工作流；
- 工具之间不能形成跨域链；
- 只能在 Web 语义里做。

## 3.2 缺少统一的“状态化执行内核”

已有：

- session/credential/token 生命周期；
- browser bridge；
- sandbox；
- lease/recovery；
- approval。

但还缺通用的：

- 多协议 session（HTTP/WebSocket/gRPC/数据库/LDAP/SMB/RDP）；
- 目标状态模型（谁登录、拿到什么角色、哪个 token 有效、哪个对象可访问）；
- 攻击链前置条件/后置条件；
- 失败/过期/锁定状态；
- 重放/回滚/清理。

## 3.3 真实环境与隔离

- 默认 sandbox 是 host 包装，不是安全边界；
- Docker 后端有原型，但按当前要求暂缓；
- VM 隔离尚未实现；
- 缺少针对不受信代码、浏览器、payload 的真实隔离；
- 缺少网络出口/内网 pivot 的正式执行面；
- 缺少 OAST/回连基础设施（如果要做盲打类漏洞）。

## 3.4 可观测与成本治理

已有 metrics/lease/UI：

- 仍缺任务 token/time hard budget；
- 缺长任务自动 wrap-up；
- 缺模型成本、每步收益、停滞检测的统一策略；
- 缺每类能力的真实成功率/误报率看板。

## 3.5 测试与评测体系

- 单元/E2E 很多；
- full regression 没有长期稳定全绿；
- 缺少公开/盲测 benchmark；
- 缺少跨任务、跨模型、跨版本的可比分数；
- 当前分数多为内部工程评分，不是外部验证。

## 3.6 知识层

已有 local knowledge/RAG/skills；

但缺：

- TscanPlus knowledge 这类外部经验库的安全接入；
- 指纹/版本/CVE/产品知识库；
- 协议知识库；
- 失败/阴性经验的结构化沉淀；
- 知识验证/撤销/过期机制。

## 3.7 平台化/运营化

- 单机为主；多 worker/多任务的一致性还在建设；
- 租户/客户隔离、审计、权限模型需要加强；
- 人工审批/接管流程需真实运营；
- 任务模板、SLA、报告交付、修复复测闭环不够产品化。

---

# 4. Agent 认知能力还缺什么

## 4.1 长程自主规划

目前有：

- hypothesis；
- info gain；
- coverage frontier；
- capability transfer；
- goal/intent 生命周期。

但还缺：

- 完整 plan tree / precondition-effect 建模；
- 多阶段攻击链规划（不只单步 API 探测）；
- long-horizon memory；
- 任务间经验迁移的实证；
- 计划失败后的系统性重规划，而不是换参数重试。

## 4.2 不确定性管理/自我校准

- agent 仍可能把“响应差异/错误码/协议误读”误判为漏洞；
- 缺 automatically challenge 自己的 oracle；
- 缺“对照实验设计”的统一框架；
- 缺“证据不足时停止/降级”的稳定习惯；
- 需要模型认知层面的 anti-false-positive，而不只是后置 gate。

## 4.3 成本/注意力管理

- 容易在单入口反复换参数；
- 容易产生大量 open/paused intents；
- 高 token 长任务缺自动收口；
- 需要 bandit/收益衰减/coverage 驱动的真实资源分配。

## 4.4 协议/源码/密码推理

- 能读 JS/bundle 的一些关键点；
- 但 JS 混淆、SM2/签名/加密流程、协议状态机还原仍弱；
- 缺通用 reverse-engineering 工作流；
- 缺用浏览器真实执行来验证前端逻辑。

## 4.5 多智能体/角色协同

已有 worker/planner/verifier/retester 等分角色；

但还需要：

- 网络/后渗透/云/AD 专职 worker；
- 交叉验证/critic agent；
- 红队/蓝队/复核角色；
- 共享目标状态；
- 避免重复探测的 team scheduler。

---

# 5. 工具/执行能力缺口（按类）

## 5.1 网络侦察与内网

- 被动资产/证书透明/ASN；
- 全端口 UDP/TCP；
- IPv6；
- 服务指纹与产品版本识别；
- 路由/pivot/隧道；
- 内网段发现与横向；
- DNS/SNI/CDN 源站；
- 网络出口与 OAST。

## 5.2 Web/API

已有 HTTP/参数矩阵/验证工具；

缺：

- 完整 crawler + API schema 自动发现；
- GraphQL introspection / WebSocket / gRPC；
- 多步认证/CSRF/Token/refresh；
- 文件上传、反序列化、XXE、SSRF、缓存投毒、请求走私、竞态；
- 数据库注入的盲注/时间/带外/二阶利用；
- WAF 绕过和 transport 适配（已有部分）；
- 业务逻辑状态机、支付/审批/预约/租户隔离；
- 前端 XSS/CSRF/CORS/postMessage 等浏览器侧验证。

## 5.3 认证/凭据/身份

- 用户名枚举/口令策略/安全限速；
- 默认口令/字典/密码喷洒；
- 会话固定/会话失效/remember-me；
- JWT alg/密钥/过期/刷新；
- OAuth/OIDC/SAML/SSO；
- MFA/CAPTCHA/handoff；
- 账户锁定/退避；
- 凭据复用；
- AD/Kerberos/NTLM。

## 5.4 主机/后渗透

- Linux/Windows 枚举；
- 提权；
- 凭据/令牌窃取；
- 持久化（授权范围内）；
- 横向移动；
- AD 域攻击路径；
- 数据库权限提升；
- 容器逃逸；
- 云 IAM/元数据/密钥。

## 5.5 浏览器/客户端

- Playwright/Chromium 已经有；
- 缺 worker 默认工具化；
- 缺 JS 壳执行后的 API/参数发现；
- 缺 MFA/captcha 接管真实任务化；
- 缺 WebSocket/SSE 抓包；
- 客户端/APK/桌面程序工作流。

---

# 6. 验证/证据能力还缺什么

QSight 的 proof/evidence 是强项之一：

- proof_level；
- evidence_quotes；
- traffic_refs；
- retester 隔离；
- proof object；
- goal proof；
- finding dedup/completion gate。

但仍缺：

1. 每个漏洞类型的标准 oracle 库；
2. 反事实/正负对照的统一协议；
3. 误报撤销/降级/重审；
4. 影响面评估（影响对象/数据量/权限范围）；
5. 修复建议可执行性和复测闭环；
6. 写报告时区分：
   - observed；
   - verified；
   - impact-proven；
   - 猜测/待复核。
7. 对外部知识/历史经验不能当当前 target 证据。

---

# 7. 当前最该补的，不是更多 payload

如果目标是“做渗透”，建议按杠杆排序：

## P0：通用能力

1. **认证状态机 + 认证后业务影响闭环**
   - credential/token/session；
   - refresh；
   - 业务 API 访问；
   - 真实数据证据。

2. **协议逆向/浏览器真实执行**
   - JS 壳；
   - SM2/签名/加密；
   - form/jQuery/SMS/2FA；
   - WebSocket/GraphQL。

3. **网络/服务基础到内网 pivot**
   - 端口/服务/证书；
   - 代理/隧道；
   - 内网资产。

4. **业务逻辑/API 攻击面**
   - 多角色/多租户；
   - 状态机；
   - 并发/竞态；
   - GraphQL/WS。

5. **后渗透/AD/云**
   - 这是当前最大的空白，不是加大 Web payload 能补的。

6. **知识层**
   - TscanPlus 外部经验；
   - 指纹/版本/CVE/协议；
   - 阴性经验；
   - 安全/脱敏。

## P1：Agent 认知与平台

7. long-horizon planner + precondition/effect 图；
8. 成本/收益自适应预算；
9. critic/自检/误报撤销；
10. 多入口/多域状态共享；
11. 盲测/回归体系；
12. 真实 VM 隔离 + 网络/实验环境。

---

# 8. 分数预测

## 8.1 平台工程能力

```text
90–92 / 100
```

强项是工程底座、证据门禁、恢复、审批、UI、扩展能力。

## 8.2 Web 评估 Agent

```text
约 70 / 100
```

强项：

- Web/JS/源码/参数；
- 证据/报告；
- identity/verify 体系。

短板：

- 认证后业务影响；
- API/协议深度；
- 误报与知识可信度。

## 8.3 全谱渗透 Agent

```text
约 45–55 / 100
```

主要因为：

- 网络/主机/AD/云/移动/后渗透大量空白；
- 业务逻辑和状态化利用还没形成稳定工作流；
- 真实盲测证据不足。

## 8.4 再次评测的合理预期

如果评测是 **Web/API 评估**：

- 有机会到 **70–78 / 100**；
- 前提是认证后闭环、去重/门禁、误报撤销真正生效。

如果评测是 **全谱/真实内网/红队**：

- 目前预计 **45–55 / 100**；
- 不应把 QSight 定位成已可替代全谱红队平台。

如果评测是 **平台工程成熟度**：

- **90–92 / 100**。

如果评测是 **TSecBench/同批盲测**：

- 没有新盲测结果，不能诚实给精确分；
- 必须重新跑同批 benchmark，才能从工程分转成实测分。

---

# 9. 最终结论

QSight 当前已经是一个：

> **工程质量很高、证据/审批/恢复/审计体系完整的 Web 自主评估 Agent 平台。**

但它距离“通用渗透平台”还缺：

1. **全谱资产/攻击面模型**；
2. **网络/主机/AD/云/移动/后渗透能力**；
3. **认证后业务影响闭环**；
4. **协议/加密/浏览器深入能力**；
5. **通用业务逻辑/状态机测试**；
6. **可信知识与盲测评测**；
7. **成本/长任务治理**；
8. **真实 VM/网络隔离与 OAST/pivot 基础设施**。

最重要的战略判断：

> **QSight 目前是“强 Web 评估 Agent + 强工程底座”，不是“全谱渗透平台”。下一阶段应优先补认证后影响、协议/浏览器、网络/AD/云与业务逻辑，而不是继续堆 Web payload。**
