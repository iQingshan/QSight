# docs/321 · 落地后 QSight 与 ARTEX 再对比

评估时间：2026-12-17 01:20 左右
对象：当前 QSight 工作区（含最近 Agent Teams 落地） vs 本地 ARTEX-main 0.7.2 + Unreleased。
性质：工程能力成熟度估分，不是同一靶场的正式 A/B 结果。

## 1. 总分变化

| 阶段 | QSight |
|---|---:|
| 上一轮 | 58 |
| 落地后 | **69 / 100** |

ARTEX 仍为 **88 / 100**。

结论：

> QSight 从“控制面/推理原型”提升到“有硬证据门禁的漏洞评估平台原型”。
> 但离 ARTEX 的端到端生产化实战平台仍有约 19 分差距。

---

## 2. 分项对比

| 维度 | 权重 | 上次 QSight | 现在 QSight | ARTEX |
|---|---:|---:|---:|---:|
| 假设/规划/意图生命周期 | 20 | 14 | 16 | 18 |
| 证据/验证/误报控制 | 20 | 10 | 15 | 18 |
| 工具/执行/利用链 | 15 | 10 | 11 | 14 |
| 资产/覆盖/脉络 | 10 | 6 | 6 | 9 |
| 身份/会话/浏览器/操作员接管 | 10 | 4 | 5 | 9 |
| 安全/隔离/scope/审批 | 10 | 5 | 6 | 9 |
| 可靠/观测/恢复/规模 | 10 | 5 | 6 | 8 |
| 扩展/知识/部署易用 | 5 | 3.5 | 3.5 | 3 |
| **总分** | **100** | **57.5≈58** | **68.5≈69** | **88** |

---

## 3. 这一轮 QSight 实际补了什么

### 3.1 证据与验证

- `prove_goal` 强制 observed fact / verified finding / 真实 URL/exchange；
- `verified` 的 quote 必须来自 exchange 或 observed fact；
- verify_finding 必须有：
  - positive
  - negative
  - oracle
  - proof_level >=3
  - evidence_quotes
- `verify_*` 自动写回缺反事实字段时只能写 suspect；
- observed fact 的 `provenance_ref`、`observed_quote` 进入 payload；
- capability held 必须带 observed provenance。

**这是本轮最大提升：证据链从“模型自评”迈向“可追溯观察”。**

### 3.2 独立 retester

- retest 每次新建独立 ToolContext；
- 新建空 cookie/header 的 httpx client；
- 不继承原 worker session/credentials/reasoning；
- scope 失败 fail-closed；
- retest reproduced 不再自动升级 verified。

**解决了原 worker 自证/复读问题。**

### 3.3 worker trace / evidence handle

新增 `trace_handles.py`：

- `@trace:a/t/x/f/e` 句柄；
- 搜索 activity + tool_runs；
- 有界预览，不返回大正文；
- offset/limit 分段读；
- 跨任务隔离；
- 已接入 worker trace 搜索。

### 3.4 capability hard gate

- held/required/closed；
- intent consumes 引用 closed capability 会被 planner 拒绝；
- 能力账本展示给 planner；
- held 必须 observed provenance。

### 3.5 operator handoff / egress policy

- operator handoff 状态机（captcha/SMS/2FA/browser takeover）；
- pending → approved → handed_back / denied；
- audit 记录；
- egress policy（host/port/CIDR allowlist、default deny、敏感地址保护、DNS rebinding 检查）；
- target gate 决策函数。

**但这一层还是控制模块，没有端到端接入现有 HTTP/bash 执行路径和前端。**

---

## 4. 为什么还只有 69 分

### 4.1 浏览器/操作员接管未接通

- 有 operator_handoff.py；
- 没有 Playwright/真实浏览器 UI；
- 没有前端接管按钮；
- 没有把人工接管结果回注 session/worker 的完整链路。

所以只能给 5/10，不是 ARTEX 的 9/10。

### 4.2 egress/target gate 未强制挂到所有执行

- 有 egress_policy.py；
- 但没有让所有 http_request/bash 调用都经过它；
- 没有 task 容器/runner 隔离；
- 没有审批前端；
- 没有完整 sandbox egress。

所以只有 6/10。

### 4.3 coverage frontier 没有完整切换

- 现有 coverage.gaps/untested 可用；
- 还没有完整的 frontier 调度/截止/可观测体系；
- 没达到 ARTEX 的 frontier 成熟度。

### 4.4 仍缺生产化可靠性与规模

- SQLite/单进程；
- 无 ARTEX 的 runner/lease/恢复/多 worker 运维；
- 观测指标不全；
- 大任务上下文/成本控制仍弱。

### 4.5 ARTEX 仍有更成熟的地方

- 真实浏览器 + 浏览器扩展 + operator takeover；
- Docker/Kubernetes runner 隔离；
- target gate/egress proxy；
- 证据 hash、离线证据验证、报告/retest 完整闭环；
- Postgres/多实例/多 provider/多 agent；
- MCP/自定义工具/大量真实集成。

---

## 5. 当前 QSight 已经能打的地方

- 证据要求严格：observed fact、quote、proof level、positive/negative/oracle；
- retester 不继承原 worker session；
- capability ledger 与 closed capability gate；
- in-flight dedup、hypothesis close/reopen；
- 通用工具 + skills，不加漏洞专用工具；
- 部署简单（Python + SQLite）；
- 中文工作流、APK/源码/业务/WAF/API 工具已有；
- 适合本地/受控授权环境的通用漏洞评估。

---

## 6. 下一次要超过 80 的最低动作

1. 强制所有 http_request/bash 过 egress_policy/target gate；
2. operator handoff 接入前端 + browser/session handoff；
3. coverage frontier 完整调度；
4. proof/observed fact 全量应用到 goal_met/auto_prove；
5. worker trace 句柄作为默认回传格式；
6. 独立 evaluator/retester 指标。

做到这些，QSight 约可到 **80–84**。

---

## 结论

| 系统 | 现在 |
|---|---:|
| QSight | **69 / 100** |
| ARTEX | **88 / 100** |

QSight 已经比上一轮实质进步约 11 分，主要来自：

- observed provenance；
- verify proof gate；
- independent retester；
- trace/evidence handles；
- capability hard gate；
- operator/egress 控制模块。

但仍未超过 ARTEX，不能宣称全部落地完成。当前缺口集中在：

> **端到端接入（browser/operator、egress/target gate、sandbox）、covereage frontier、可靠恢复与规模观测。**

下一步是把已有控制模块接入真实执行路径，而不是继续增加漏洞工具。
