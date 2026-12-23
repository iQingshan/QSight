<div align="center">

![QSight — Evidence-first autonomous security assessment](./assets/banner.svg)

<br/>

<img src="./assets/icon.svg" width="92" height="92" alt="QSight icon" />

<br/>

<a href="./README.md">English</a> · <b>简体中文</b>

<br/>

[![Version](https://img.shields.io/badge/version-0.4.0--beta.1-0ea5a8?style=flat-square)](#status)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Agent_Runtime-132b2b?style=flat-square)](https://langchain-ai.github.io/langgraph/)
[![Next.js](https://img.shields.io/badge/Next.js-14-000000?style=flat-square&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![License](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

<br/>

**面向真实目标、以证据为核心的自主安全评估运行时。**

[快速开始](#快速开始) · [架构](#架构) · [能力地图](#能力地图) · [安全模型](#安全模型) · [部署](#部署)

</div>

---

## 核心命题

大多数自主安全 Agent，本质上只是“模型套了一层工具循环”。

**QSight 要做的，是把不完整的安全推理，持续推进为可验证的结果。**

它把一次安全评估建模为一个长程、部分可观测的系统：目标要在上下文丢失后继续存在，假设要竞争注意力，证据会过期，工具会失败，目标会重启，而每一个结论都必须可辩护。

```text
Goal  →  State  →  Gap  →  Intent  →  Evidence  →  Proof  →  Impact  →  Report
  ↑                                                                          │
  └──────────────────── replan / retry / switch / stop ────────────────────┘
```

> **Observe. Orient. Decide. Act. Verify. Report.**

---

## 为什么是 QSight

<table>
<tr>
<td width="33%" valign="top">

### 证据，而不是断言

每一条 finding 都携带来源。执行、推断、验证是不同的状态：

```text
observed   ≠ inferred
inferred   ≠ verified
verified   ≠ impact-proven
candidate  ≠ confirmed
```

证据会被重放与复核，而不是由执行者自己宣布完成。

</td>
<td width="33%" valign="top">

### 状态机，而不是聊天日志

任务被外部化为一个唯一状态：

```text
goal · acceptance · plan · attempts
feedback · replan count · anomalies
deadline · report state
```

上下文只是每一步的切片；数据库才是事实源。任何进程都可以恢复。

</td>
<td width="33%" valign="top">

### 自主，但有边界

长程自主需要的是系统保证：

```text
scope fail-closed
egress per hop
approval for high impact
sandbox isolation
single-flight inspect
explicit terminal reasons
```

不是更多提示词。

</td>
</tr>
</table>

---

## 架构

```mermaid
flowchart LR
    subgraph EDGE["操作面"]
        UI["Next.js 14 静态 UI"]
        API["FastAPI · REST · SSE · MCP"]
    end

    subgraph RUNTIME["自主运行时"]
        MGR["Manager · TaskRunner · LeaseGuard"]
        DIR["TaskDirector"]
        H["Hypothesis Engine"]
        ML["Mainline · Exploit Builder"]
        EV["Evidence · Proof · Oracle"]
        NEG["Negative Evidence · Closed Directions"]
        VOL["World State · Asset Graph"]
    end

    subgraph EXEC["执行层"]
        RR["Role Router"]
        WK["Worker · LangGraph"]
        TA["Tool Adapters"]
        SB["Sandbox · Scope · Egress"]
    end

    subgraph OUTCOME["可验证产出"]
        COL["Collector"]
        REP["Report · Web KPI · Gaps"]
    end

    UI --> API --> MGR --> DIR
    DIR --> H & ML & EV & NEG & VOL
    DIR --> RR --> WK --> TA --> SB
    SB -->|Observation| COL
    COL --> EV & VOL & ML & H
    EV --> REP
    MGR --> REP
```

**一个 Director，一条 active mainline，一个 typed NextAction。**

Planner 不再面对一堆互相竞争的建议。每一轮只产生一份契约：

```json
{
  "type": "mainline_step | evidence_probe | oracle_experiment | browser_capture | wrapup",
  "objective": "verify the authentication boundary",
  "why": "only unmet precondition on the current mainline",
  "expected_evidence": "authenticated response differs from anonymous baseline",
  "fail_criterion": "same response for both identities",
  "role": "oracle_engineer",
  "preferred_tool": "identity_action",
  "fallback_tool": "http_request",
  "budget_s": 120
}
```

### 五层同步状态

| 层 | 回答的问题 | 实现 |
|---|---|---|
| **世界** | 目标当前真正是什么状态？ | `world_state`、`world_reasoner`、`shared_asset_graph` |
| **假设** | 我们相信什么，有多强，依据是什么？ | `hypothesis_engine`、证据适用性 |
| **主线** | 通往目标的唯一最优路径是什么？ | `exploit_builder`、`solver_controller` |
| **证据** | 我们到底证明了什么？ | Oracle Lab、Proof Object、验证门禁 |
| **产出** | 可以交付什么，还剩哪些未知？ | `engagement_ledger`、报告、Web KPI |

---

## 证据阶梯

QSight 围绕“观测”到“可辩护结果”之间的距离设计。

| 阶段 | 含义 | 升级依据 |
|---|---|---|
| `observed` | 工具返回了某个结果 | 带来源、时间、目标、上下文记录 |
| `candidate` | 值得验证 | 可达、绑定假设、不与已有重复 |
| `verified` | 被独立检查复现 | 确定性 oracle / replay / proof object |
| `impact-proven` | 产生真实安全后果 | 受保护数据、权限、控制或状态变化 |
| `outcome` | 被平台/评估接受的结果 | accepted flag 或独立验收的交付物 |

当证明不足以升级时，QSight **不会**夸大结果，而是记录缺口。

---

## 能力地图

<table>
<tr>
<th align="left">领域</th>
<th align="left">QSight 能做什么</th>
</tr>
<tr>
<td><b>Web 与 API</b></td>
<td>认证与会话生命周期 · IDOR / BOLA / 租户隔离 · SQLi / NoSQLi · 命令注入 · SSTI · 文件上传/LFI · SSRF/OAST · 竞态与业务状态 · GraphQL/WebSocket · 浏览器 capture → replay</td>
</tr>
<tr>
<td><b>源码审计</b></td>
<td>函数/调用图 · 跨函数污点与数据流 · handler → sink → condition → sanitizer 映射 · 认证/租户/owner 检查 · source_map artifact 与 planner 回写</td>
</tr>
<tr>
<td><b>AI 应用</b></td>
<td>Prompt Injection · 系统提示泄露 · RAG 与租户隔离 · tool-calling / SSRF · 未认证模型 API · Agent 工作流 · AI Web 攻击面 playbook</td>
</tr>
<tr>
<td><b>云与基础设施</b></td>
<td>对象存储 / S3 · 云凭据与元数据 · 服务枚举 · 网络与协议探测 · Windows/Linux 主机工作流</td>
</tr>
<tr>
<td><b>固件与协议</b></td>
<td>ELF / PE / 固件识别 · 字符串与符号分析 · binwalk/Ghidra/radare 编排 · 原始 TCP 行协议二分 · 崩溃/重启 oracle</td>
</tr>
<tr>
<td><b>运行时</b></td>
<td>假设 EV · 主线门禁 · oracle 稳定性 · 时间银行调度 · triage → deep → second pass · 恢复与对账 · proof-first 报告</td>
</tr>
</table>

### 工具路由由信号驱动

```mermaid
flowchart LR
    S["Signal"] --> R{"Capability Router"}
    R -->|auth / captcha / SPA| B["browser"]
    R -->|blind / non-reflective| BE["blind_extract"]
    R -->|template / render| TP["template_probe"]
    R -->|relations / refs| GW["graph_walk"]
    R -->|race / idempotency| RX["race_experiment"]
    R -->|AI / RAG / model API| AI["ai-app-assessment"]
    R -->|firmware / ELF| FW["firmware-binary"]
    R -->|TCP lines / crash| TCP["raw-line-protocol"]
    B & BE & TP & GW & RX & AI & FW & TCP -->|structured observation| O["Collector"]
```

首选的工具没有被绑定时会降级到 fallback，而不会被模型“想象”出来。Worker 通过 adapter 执行，而不是临时拼 shell。

---

## 运行时保证

<table>
<tr>
<th align="left">关注点</th>
<th align="left">保证</th>
</tr>
<tr>
<td><b>Single writer / single flight</b></td>
<td>TaskState 有 owner lease，每次 inspect 只做一个逻辑转移。定时器、回调、keeper 和 API 触发都收敛到同一条转移路径。</td>
</tr>
<tr>
<td><b>可恢复</b></td>
<td>TaskState、计划、进度、计数、报告状态和 dispatch key 都能跨重启保留。lease 恢复会接管活任务，终态任务不会被静默重启。</td>
</tr>
<tr>
<td><b>重规划</b></td>
<td>已成功步骤保留；replan 只追加；retry feedback 会随下一次 dispatch 传递。</td>
</tr>
<tr>
<td><b>预算</b></td>
<td>步骤、单步尝试、连续重规划、连续异常、任务时长都有独立上限。“unlimited”是显式模式，不是漏掉了检查。</td>
</tr>
<tr>
<td><b>终态语义</b></td>
<td><code>yield</code>、<code>no-signal</code>、<code>infra failed</code>、<code>budget exhausted</code>、<code>capability gap</code>、<code>solved</code> 是不同结果。</td>
</tr>
<tr>
<td><b>幂等</b></td>
<td>dispatch key 绑定 task + step + attempt + intent hash；并发 claim 只产生一个动作。</td>
</tr>
</table>

### 编排循环

```text
┌──────────────────────────────────────────────────────────────────────┐
│  intake → model → triage → deep dive → verify → impact → report     │
│     ▲        │        │        │        │        │          │        │
│     └────────┴────────┴────────┴────────┴────────┴──────────┘        │
│        replan · retry · switch hypothesis · stop                    │
└──────────────────────────────────────────────────────────────────────┘
```

暂停的任务不是失败；让位的任务不是丢失；工具失败不等于目标不可用。QSight 会持久化*为什么*。

---

## 安全模型

| 控制 | 设计 |
|---|---|
| **范围** | 空范围 fail-closed；私网和云 metadata 默认拒绝，除非明确授权。 |
| **出网** | HTTP 按跳、按重定向检查 scope；Bash 出网经过任务策略门禁。 |
| **审批** | 高影响动作与受保护出网需要显式审批或人工接管。 |
| **沙箱** | Docker 与 local 后端；Docker 只读根、能力降权、PID/内存/CPU 限制、唯一可写工作区。 |
| **密钥** | 凭据以引用和脱敏方式传递；`.env` 不进发行包；模型密钥不进入沙箱环境。 |
| **审计** | activity、tool runs、approvals、证据事件与策略决策全部持久化可查。 |
| **报告** | findings、proof、gaps、infra 失败分开；报告失败可退化到确定性模板。 |

> QSight 面向授权测试，不是越权或无人值守的攻击工具。

---

## 快速开始

### 一条命令

**Windows**

```bat
start_windows.bat
```

**Linux**

```bash
bash start_linux.sh
```

启动脚本会创建 `.venv`、安装依赖、在缺失时从 `.env.example` 复制 `.env`，然后启动：

```text
http://127.0.0.1:8787
```

需要实验网访问时：

```bat
set QS_HOST_BIND=0.0.0.0
start_windows.bat
```

```bash
QS_HOST_BIND=0.0.0.0 bash start_linux.sh
```

验证：

```bash
curl http://127.0.0.1:8787/api/health
# {"ok":true}
```

### 模型配置

```env
QS_LLM_PROVIDER=openai-compatible
QS_LLM_BASE_URL=https://your-gateway.example/v1
QS_LLM_API_KEY=...
QS_LLM_MODEL=...

# 可选：按角色分层
QS_STRONG_MODEL=...
QS_WEAK_MODEL=...

QS_ADMIN_PASSWORD=...
QS_JWT_SECRET=...
```

暂时没有模型时，可以使用内置 `mock` provider 做离线演示。

### 前端

生产静态构建已内置于 `web/out/`，**部署不需要 Node.js**。

只有修改 UI 时才需要：

```bash
cd web
npm ci
npm run build
```

---

## 部署

| 方式 | 命令 | 说明 |
|---|---|---|
| Windows | `start_windows.bat` | `.venv` 初始化 + 本地数据目录 |
| Linux | `bash start_linux.sh` | `.venv` 初始化；对外使用反向代理做 TLS/认证 |
| Docker | `docker compose up -d --build` | 挂载 `./data:/data`；通过 `.env` 配置 |
| systemd / 进程管理 | `.venv/bin/python -m qsight` | 默认仅监听 loopback；只通过代理暴露 |

发行包有意排除了 `.env`、测试、备份、临时产物与 `node_modules`。

更多说明：[DEPLOY.md](DEPLOY.md)。

---

## 目录结构

```text
qsight/
├── qsight/                 # Python 运行时
│   ├── api/                # FastAPI 接口
│   ├── core/               # director、状态、证据、oracle、adapter
│   ├── graphs/             # LangGraph 任务图与 worker
│   ├── engine/             # 生命周期、lease、恢复
│   ├── bench/              # 评测运行与对账
│   ├── sandbox/            # 受控执行后端
│   ├── security/           # 守卫、策略、脱敏
│   └── reports/            # 报告生成
├── skills/                 # 领域 skill cards
├── wordlists/               # curated web directory dictionaries (DirDict profiles)
├── prompts/                # 可编辑提示模板
├── web/                    # Next.js 源码 + 静态 out/
├── dist/                   # Beta 发行包
├── start_windows.bat
├── start_linux.sh
├── DEPLOY.md
├── .env.example
├── pyproject.toml
└── VERSION
```

---

## 文档

- [部署说明](DEPLOY.md) — 启动脚本、配置、Docker 与运维。
- 架构、安全模型、证据阶梯与运行时保证已总结在本 README 中。
- 内部评测复盘与工作笔记不随公开仓库分发。

---

## Beta 运行时强化机制

0.4.0-beta 在原有 Evidence-first 运行时之上新增了一组协同机制：

- **深入利用与组合链** —— `chain_templates.py` + `credential_reuse.py` 从已验证原语、泄露凭据、登录/管理面与内网目标构建凭据复用图。五类通用链模板覆盖 `lfi_creds_login`、`file_read_secret_auth`、`rce_config_db`、`sqli_password_reset_login`、`ssrf_internal`；每条链包含前置条件、逐步证明、预期证据、影响、canary 与 stop-at-proof 纪律。已验证原语解锁未使用凭据或影响路径时，深挖链优先于开启新面。
- **场景化意图优先级** —— 9 个场景（`anonymous_recon`、`auth_boundary`、`rce_file`、`sqli_data`、`auth_bypass_idor`、`ssrf_internal`、`exploit_chain`、`verification_proof`、`report`）按信息增益、影响、链解锁、证据缺口、成本、风险与重复惩罚使用不同权重。低价值重复枚举会被降到验证与链 follow-up 之后；决策持久化为 `task.intent_priority.<task_id>` 并向 planner 解释原因。
- **高自主安全围栏** —— 工具调用分为只读、可逆、凭据变更、破坏性四档。默认 `high` 自主档允许单对象、非批量的破坏性动作在有限配额内自主执行，保证 Agent 能完成端到端验证；批量/多对象写、批量改密与高爆炸半径动作仍需通过 `/api/tasks/{id}/safety/approve` 获取精确 scoped 授权。重复与任务级超额会被阻断；`QS_SAFETY_AUTONOMY=balanced|strict` 可收紧策略。
- **覆盖矩阵** —— 覆盖按 `endpoint × auth_state × parameter × method × technique` 跟踪，状态为 `untested / negative / candidate / verified / not_applicable`。匿名、已认证、双身份对照覆盖率分别计算，避免高 URL 覆盖率掩盖认证后攻击面的空白。
- **验证桥与 Finding 治理** —— `verify_http`、`verify_sqli`、`verify_ssrf`、`verify_finding` 与复测结果统一经过 proof gate：要么升级为 `verified`/`impact-proven`，要么写明确 proof gap。同根因 finding 自动合并并保留 `affected_endpoints`；`disposition`、`verify_state`、`impact_state` 独立维护。
- **意图经济与证据存储** —— 六段意图去重键、family/retry 上限与 blocked/closed 抑制降低 churn；证据事件迁移到 append-only SQLite 表并支持冷热轮转，不再把大块事件 JSON 塞在 settings 中。

---

## 提示词来源说明
`prompts/runtime/` 中的部分角色提示词借鉴并改编自 ARTEX 默认提示词（AGPL-3.0），随后针对 QSight 的工具、运行时、范围模型和 Evidence-first 工作流进行了修改；每个改编文件顶部都有来源说明。ARTEX 作为设计思路与基础措辞的参考来源被致谢，不是运行时依赖。


---

## 状态

**0.4.0-beta.1** —— 架构与核心运行时已经可用，但仍是 Beta。

- 长程 `TaskState` / `inspectTask` 核心与独立 step verifier 已实现；旧 watcher 向统一 inspect 路径的迁移仍在进行；
- 能力效果依赖模型网关、目标环境、scope 配置、沙箱后端与可选 adapter 安装情况；
- OAST/SSRF 回调需要可达的 callback 地址；
- local 沙箱适合开发；生产应启用 Docker/VM 隔离与带认证的反向代理。

Roadmap 与已知边界在文档与发行说明中持续更新。

---

<div align="center">

**QSight** —— 让自主性可被验证。

`Observe → Orient → Decide → Act → Verify → Report`

<br/>

[![AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

</div>

