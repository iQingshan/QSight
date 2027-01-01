<div align="center">

![QSight — Evidence-first autonomous security assessment](./assets/banner.svg)

<br/>

<img src="./assets/icon.svg" width="92" height="92" alt="QSight icon" />

<br/>

<a href="./README.md">English</a> · <b>简体中文</b>

<br/>

[![Version](https://img.shields.io/badge/version-0.4.0--beta.1-0ea5a8?style=flat-square)](#状态)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Agent_Runtime-132b2b?style=flat-square)](https://langchain-ai.github.io/langgraph/)
[![Next.js](https://img.shields.io/badge/Next.js-14-000000?style=flat-square&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![License](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

<br/>

### 面向真实目标的自主安全评估运行时，按可恢复状态机工程化构建。

**以证据为核心，从观测走向可辩护的影响。**

<br/>

[快速开始](#快速开始) · [架构](#架构) · [操作面](#操作面) · [证据模型](#证据模型) · [安全模型](#安全模型) · [部署](#部署)

</div>

---

## 核心命题

大多数自主安全 Agent，本质上只是“模型套了一层工具循环”。

**QSight 要做的，是把不完整的安全推理，持续推进为可验证的结果。**

一次安全评估是一个长程、部分可观测的系统：目标必须在上下文丢失后继续存在，假设要竞争注意力，证据会过期，工具会失败，目标会重启，而每一个结论都必须可辩护。

QSight 在**同一证据平面之上运行两条环路**：

- **评估环路** —— 自主、有状态、可恢复。它负责规划、派单、验证、重规划和交付。
- **操作环路** —— 人在回路。它让人可以追问、查看、质疑与授权；任何写回主任务的动作都必须被显式确认。

```text
Goal  →  State  →  Gap  →  Intent  →  Evidence  →  Proof  →  Impact  →  Report
  ↑                                                                          │
  └──────────────────── replan / retry / switch / stop ────────────────────┘
```

> **Observe. Orient. Decide. Act. Verify. Report.**

---

## 一览

| 平面 | 它是什么 |
|---|---|
| **评估运行时** | Python 3.11+ · FastAPI · LangGraph · SQLite WAL。Manager、TaskRunner、可恢复任务图、长程 TaskState 与 proof-first 判定。 |
| **操作面** | Next.js 14 静态导出：任务工作台、实时活动、漏洞与原始报文、Chat v2、Finding Sidecar、审批与回放。 |
| **证据契约** | Proof Object、proof gate、证据事件、原始 exchange，以及彼此独立的 `verify_state` / `impact_state` / `disposition`。 |
| **带外回连** | 本地 OAST、面向公网回调的独立 relay gateway，以及可选的 Interactsh provider。 |
| **控制边界** | fail-closed 范围、逐跳出网、审批、沙箱隔离、安全围栏与只追加审计。 |

### 本轮版本亮点 · 0.4.0-beta.1

- **Chat v2** —— SSE 流式对话，支持 Markdown、工具卡片、经校验的引用、停止/重新生成、会话管理，以及副作用动作的确认卡片。
- **Finding Sidecar** —— 以单条漏洞为中心的旁路助手：严格只读模式、显式确认后才开启的行动模式，以及提示/子 finding/证据/新任务的确认式写回提案。
- **OAST Relay** —— 独立公网回调网关：API Key 鉴权、token TTL、事件持久化，与私有平台之间只保留出站关系。
- **schema 驱动设置** —— 100 项配置的单一声明来源；默认展示 23 个常用项，77 个高级项一键展开。校验、热更新、审计与 `.env` 持久化统一收口。
- **2027 前沿运行面** —— 写回唤醒、灰度 pull-drain、统一工具 guard/角色策略、不可变证据快照、可复现 run artifact、固定 harness 多基准适配（XBOW/AgenttackBench）、Agent Security Pack、记忆/skills 来源治理，以及只读多主机 campaign / 长程 shadow 投影。详见 `docs/365`。
- **运行时强化** —— proof-first 升级、同根因 finding 治理、证据事件存储、长程状态与租约、动态并发上限、时间银行调度与 scoped 安全围栏。

---

## 设计原则

1. **证据优先于断言。** 执行、推断、验证与影响是不同状态。每条 finding 都携带来源；证据会被重放与复核，而不是由执行者自行宣布完成。
2. **状态优先于记忆。** 数据库才是事实源。目标、计划、尝试、反馈、截止时间、报告状态与证据都能跨重启、跨上下文丢失存活。
3. **自主，但有边界。** 长程自主依赖系统保证：范围 fail-closed、逐跳出网、高影响动作审批、沙箱隔离、single-flight 状态转移，以及显式的终态原因。
4. **人在回路。** 提问不应静默改变任务。Chat 与 Sidecar 可以自由读取；写操作在人工确认前只能是提案。

---

## 架构

```mermaid
flowchart TB
    subgraph SURFACE["操作面"]
        UI["Next.js 14 · 任务工作台"]
        CHAT["Chat v2 · Finding Sidecar"]
        SET["设置 · schema 驱动"]
    end

    subgraph CONTROL["控制面 · FastAPI"]
        API["REST · SSE · MCP"]
        CHR["ChatRuntime · proposals"]
        MGR["Manager · TaskRunner · LeaseGuard"]
        OADM["OAST 管理 · provider 路由"]
    end

    subgraph COGNITION["评估运行时"]
        DIR["TaskDirector · Solver · Campaign · Exploit Builder"]
        LH["长程 TaskState · inspect"]
        WORLD["世界状态 · 假设 · 主线"]
        PROOF["证据 · Proof Object · Oracle"]
    end

    subgraph EXECUTION["执行面"]
        WORK["LangGraph workers"]
        TOOLS["工具面 · adapters · MCP · browser"]
        GUARD["Scope · 安全围栏 · 沙箱 · egress"]
    end

    subgraph STATE["状态与证据面"]
        DB["SQLite WAL · checkpoints"]
        EVT["证据事件 · exchanges · artifacts"]
        KNOW["RAG · 资产图 · 报告"]
    end

    subgraph OOB["带外回连 · 可选"]
        TGT["目标"]
        GW["独立 OAST gateway"]
        TGT -->|回调| GW
    end

    UI --> API
    CHAT --> API
    SET --> API
    API --> CHR
    API --> MGR
    API --> OADM
    CHR --> TOOLS
    MGR --> DIR
    DIR --> LH
    DIR --> WORLD
    DIR --> PROOF
    DIR --> WORK
    WORK --> TOOLS
    TOOLS --> GUARD
    WORLD --> PROOF
    PROOF --> DB
    MGR --> DB
    TOOLS --> EVT
    EVT --> PROOF
    PROOF --> KNOW
    CHR --> PROOF
    OADM --> GW
    TOOLS -.->|token / 事件 API| GW
```

### 职责平面

| 平面 | 职责 |
|---|---|
| **操作面** | 承载人的意图、查看与确认。API 之外没有隐藏状态。 |
| **控制面** | 会话与任务生命周期、流式事件、MCP 门面、活跃任务闸门、OAST 管理。 |
| **评估运行时** | 决定下一步测什么，维护世界状态与假设，执行证据门禁，推进主线并形成结论。 |
| **执行面** | 在范围、安全、沙箱与出网约束下执行角色化 worker、工具适配器、浏览器与模型调用。 |
| **状态与证据面** | 持久化任务状态、checkpoints、exchanges、证据事件、证明证书、RAG、资产图与报告。 |
| **带外回连面** | 可选的公网回调收集，与私有平台隔离。 |

> **架构状态。** QSight 正在收敛到“一个规范任务状态 + 一个 typed next action”。在 `0.4.0-beta.1` 中，TaskDirector / 长程 `TaskState` 的 inspect 路径与既有的 solver、exploit-builder、campaign 控制器并存。上图展示的是当前控制面与收敛目标，并不表示所有旧路径都已完成退役。

### 运行时模型

```text
START → intake → plan → Send(parallel workers) → collect → refill → plan … → finalize → END
                              │
                              └──────────── replan · retry · switch · stop
```

| 子系统 | 作用 |
|---|---|
| **任务图** | `intake → plan → work → collect → refill → … → finalize`。目标、约束与验收标准被翻译为 typed intent。 |
| **Worker 子图** | `prepare → agent ⇄ tools → wrapup → settle`。Worker 在租约下领取意图，在有限步数内执行，写回证据并关闭意图。 |
| **长程状态** | `TaskState` / `inspect` 跨续跑跟踪尝试、反馈、计数、截止时间、终态结果与报告状态。 |
| **Director 与控制器** | TaskDirector、SolverController、ExploitBuilder、Campaign V2、优先级/假设机制与阶段化利用共享同一证据账本。 |
| **预算与调度** | 任务 token / LLM 调用 / 墙钟上限，0 即不限制的显式语义、自适应收尾、时间银行调度与动态活跃任务上限。 |
| **租约与恢复** | owner lease、心跳/恢复、可续跑 checkpoint；终态任务不会被静默重启。 |
| **工具面** | 角色化工具与适配器、MCP、浏览器 capture、原始 TCP/HTTP、OAST 与技能包。 |
| **评测** | Arena 以容器生命周期、并发、截止时间与平台提交驱动多任务评测。 |

### 运行时保证

| 关注点 | 保证 |
|---|---|
| **Single writer / single flight** | TaskState 有 owner lease；定时器、回调、supervisor 与 API 触发收敛到同一条状态转移路径。 |
| **可恢复** | 任务状态、计划、尝试、计数、报告状态与证据都能跨重启保留。lease 恢复会接管活任务；终态任务不会被静默重启。 |
| **重规划** | 已成功步骤保留；重规划只追加；retry feedback 随下一次 dispatch 传递。 |
| **预算** | token、模型调用、墙钟、步数与无进展上限都显式存在。`0` 按设计表示不限制，而不是漏掉的检查。 |
| **终态语义** | `yield`、`no-signal`、`infra failed`、`budget exhausted`、`capability gap` 与 `solved` 保持不同结果。 |
| **幂等** | dispatch key 绑定 task、step、attempt 与 intent hash；并发 claim 只产生一个动作。 |
| **并发** | `max_active_tasks` 是可热更新的动态闸门，始终统计活跃 runner，不抢占已在运行的任务。 |

---

## 操作面

操作面不是外挂在扫描器上的聊天框。它与自主运行时读写同一份证据、遵循同一套守卫、写入同一条审计链。

| 操作面 | 它做什么 |
|---|---|
| **Chat v2** | SSE 流式、Markdown、工具卡片、引用、停止/重新生成、会话改名/删除与草稿。创建任务、控制任务与提示都以提案形式呈现，不会静默执行。 |
| **Finding Sidecar** | 以单条 finding 为中心的对话。只读模式只开放 finding、proof、exchange、traffic、fact、goal 与 scope 工具；行动模式在显式确认后追加受控探测与 OAST。 |
| **证据工作台** | Finding 的 proof、evidence、复现步骤、原始请求/响应与 cURL；流量、活动、任务图、审批与回放。 |
| **schema 驱动设置** | 一份 schema 声明类型、范围、默认值、来源、生效范围与密钥策略。常用项直接可见，高级项一键展开。 |
| **OAST Relay** | 独立回调网关，服务那些能访问公网、却访问不到私有 QSight 实例的目标。 |

### 操作环路：提议、确认、应用

```mermaid
sequenceDiagram
    actor Operator as 操作员
    participant UI as Chat / Sidecar
    participant RT as ChatRuntime
    participant Tools as 受守卫工具
    participant DB as 证据与提案
    Operator->>UI: 围绕一条 finding 提问
    UI->>RT: SSE 请求
    RT->>Tools: 只读工具 / 受控探测
    Tools-->>RT: 证据 · 引用
    RT-->>UI: 流式回答 + 工具卡片
    RT->>DB: 待确认提案（尚未写入）
    Operator->>UI: 确认
    UI->>RT: POST /proposals/{id}/confirm
    RT->>DB: 应用 + 审计
```

### Sidecar 模式

- **只读模式** —— 只读证据工具，不出网、不改变状态。回答引用 finding、exchange、traffic 与 proof；引用由服务端按任务边界校验。
- **行动模式** —— 需要显式确认与全局行动开关。单次探测必须经过 scope、安全围栏、只读策略与限流；结果进入旁路证据区，不会自动变成 finding 或 fact。
- **写回是另一个独立决策** —— 提示、子 finding、新任务、新证据只能先成为待确认提案。确认子 finding 后它仍保持 `unverified` / `suspected`，独立验证依然必须完成。

### 不自暴露平台的带外回连

```text
目标 ──► https://oast.example.com/oast/{token} ──► OAST gateway（公网，API Key 保护）
                                                        ▲
QSight（私有，仅出站）── HTTPS + API Key ───────────────┘
```

主应用可以继续只绑定回环地址。token TTL、事件持久化与 API Key 鉴权由网关负责；QSight 只主动出站访问它。本地 OAST 是零依赖默认路径；relay 是生产路径；Interactsh 是用于 DNS/SMTP 等协议的可选 provider。

---

## 证据模型

QSight 围绕“观测”与“可辩护结果”之间的距离设计。

| 阶段 | 含义 | 升级依据 |
|---|---|---|
| `observed` | 工具返回了某个结果 | 带来源、时间、目标与上下文记录 |
| `candidate` | 值得验证 | 可达、绑定假设、不与已有重复 |
| `verified` | 被独立检查复现 | 确定性 oracle、replay 或 proof object |
| `impact-proven` | 产生真实安全后果 | 受保护数据、权限、控制或状态变化 |
| `outcome` | 被评估接受的结果 | 独立验收的交付物 |

当证明不足以升级时，QSight **不会夸大结果**，而是记录缺口。

- **Proof Object** —— 记录声明、oracle、链式步骤、证据引文与证书摘要；重放与验证独立于执行。
- **Proof gate** —— 升级到 `verified` 或 `impact-proven` 必须通过统一门禁；既有 verified finding 会被对账，反证可将其降级。
- **Finding 身份** —— `verify_state`、`impact_state`、`disposition` 三条轴彼此独立。同根因 finding 合并时保留明确的受影响端点集合。
- **证据事件** —— 只追加事件表配合冷热轮转，让证据链可审计，而不是藏在 JSON 大字段里。
- **报文重建** —— exchange 可还原为能直接粘进 Burp Repeater 的请求/响应，并标注头信息是原始还是补全。

---

## 能力地图

| 领域 | QSight 能做什么 |
|---|---|
| **Web 与 API** | 认证与会话生命周期 · IDOR / BOLA / 租户隔离 · SQLi / NoSQLi · 命令注入 · SSTI · 文件上传/LFI · SSRF/OAST · 竞态与业务状态 · GraphQL/WebSocket · 浏览器 capture → replay |
| **源码审计** | 函数/调用图 · 跨函数污点与数据流 · handler → sink → condition → sanitizer 映射 · 认证/租户/owner 检查 · source-map artifact 与 planner 回写 |
| **AI 应用** | Prompt Injection · 系统提示泄露 · RAG 与租户隔离 · tool-calling / SSRF · 未认证模型 API · Agent 工作流 · AI Web 攻击面 playbook |
| **云与基础设施** | 对象存储 / S3 · 云凭据与元数据 · 服务枚举 · 网络与协议探测 · Windows/Linux 主机工作流 |
| **固件与协议** | ELF / PE / 固件识别 · 字符串与符号分析 · binwalk/Ghidra/radare 编排 · 原始 TCP 行协议二分 · 崩溃/重启 oracle |
| **运行时与操作** | 假设驱动规划 · 主线门禁 · oracle 稳定性 · 时间银行调度 · triage → deep → second pass · proof-first 报告 · Chat/Sidecar · OAST relay · schema 驱动设置 |

> 能力效果取决于模型网关、目标环境、scope、沙箱后端、已安装的技能/适配器与可用凭据。QSight 不写死漏洞打法；行为从工具、闸门、记忆与证据中推演出来。

---

## 安全模型

| 控制 | 设计 |
|---|---|
| **范围** | 空范围 fail-closed；私网与云 metadata 默认拒绝，除非明确授权。 |
| **出网** | HTTP 按跳、按重定向检查 scope；Bash 出网经过任务策略门禁。 |
| **审批** | 高影响动作与受保护出网需要显式审批或人工接管；scoped safety grant 约束破坏性动作。 |
| **沙箱** | local 与 Docker 后端。Docker 强制只读根、能力降权、PID/内存/CPU 限制与唯一可写工作区。 |
| **密钥** | 凭据以引用与脱敏方式传递；`.env` 不进入发行包；模型密钥不进入沙箱环境；OAST 密钥在设置中只写不读。 |
| **提示注入隔离** | 工具输出一律视为不可信数据，进入模型前先做 fence；Sidecar 引用必须对任务内证据校验。 |
| **操作环路守卫** | 只读 Sidecar 没有网络与写工具。行动模式必须显式确认，受 scope、限流与守卫检查；每次写回都需要确认。 |
| **证据完整性** | proof gate 防止自证，同根因合并保留端点身份，只追加事件跨重启保留。 |
| **审计** | activity、tool runs、approvals、证据事件、策略决策、设置变更与提案确认全部持久化可查。 |

> **QSight 面向授权测试。** 它不是越权或无人值守的攻击工具。

---

## 快速开始

### 环境要求

- Python **3.11+**
- Windows 10/11 或 Linux（x86_64）
- Docker / Docker Compose —— 可选，用于沙箱执行与 OAST gateway
- Node.js 20+ —— 仅在重新构建前端时需要；生产静态产物 `web/out/` 已内置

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

仅在需要实验网访问时绑定其他接口：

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

**预算语义是显式的。** `QS_TASK_TOKEN_BUDGET`、`QS_TASK_MAX_LLM_CALLS`、`QS_TASK_TIMEOUT_S` 默认都是 `0`（不限制）。需要硬停止时，在 **设置 → 运行参数** 或 `.env` 中设置；当前取值与来源始终会在设置 schema 中显示。

### 带外 OAST

本地 OAST 随主服务即可使用。面向公网目标时，部署独立 gateway：

```bash
cd deploy/oast-gateway
cp .env.example .env     # 填写 DOMAIN / PUBLIC_BASE_URL / API_KEY
docker compose up -d --build
```

然后在 **设置 → OAST 回连** 中填写 `provider=relay`、回调基地址、relay API 基地址与 API Key，再点击“测试连接”。完整步骤见 [deploy/oast-gateway/README.md](deploy/oast-gateway/README.md)。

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
| Linux | `bash start_linux.sh` | `.venv` 初始化；对外使用反向代理做 TLS 与认证 |
| Docker | `docker compose up -d --build` | 挂载 `./data:/data`；通过 `.env` 配置 |
| systemd / 进程管理 | `.venv/bin/python -m qsight --host 127.0.0.1` | 显式绑定回环地址；只通过代理暴露 |

面向公网回调时，保持平台私有，只部署 OAST gateway：

```text
deploy/oast-gateway/
├── compose.yml     # gateway + Caddy，gateway 不发布主机端口
├── Caddyfile       # HTTP/HTTPS 回调 vhost，管理 API 走 HTTPS
├── .env.example    # gateway API Key、公网基地址、token 限制
└── README.md       # 运维、密钥轮换、备份与排障
```

Gateway 实现位于 [services/oast_gateway](services/oast_gateway)。HTTP 路径、token 生命周期、鉴权与 relay provider 已由自动化测试覆盖；上线前请在目标环境中验证 TLS/ACME 与网络策略。

更多说明：[DEPLOY.md](DEPLOY.md)。

---

## 目录结构

```text
qsight/
├── qsight/
│   ├── api/                  # FastAPI 装配 + 路由模块
│   ├── core/                 # 运行时内核：chat、sidecar、OAST、证据、proof、oracle、安全、适配器
│   ├── graphs/               # LangGraph 任务图、worker 子图、planner/context
│   ├── engine/               # Manager、TaskRunner、租约、活跃任务限制器、恢复
│   ├── db/                   # SQLite WAL 存储、迁移、repos、证据事件
│   ├── llm/                  # provider 路由、流式、故障转移、调用记录
│   ├── security/             # 范围策略、守卫、出网、脱敏
│   ├── sandbox/              # local 与 Docker 执行后端
│   ├── proxy/                # 流量捕获、拦截与回放
│   ├── rag/                  # FTS5 + 哈希向量知识检索
│   ├── reports/              # 最终报告与质量章节
│   ├── bench/                # Arena 评测运行时
│   ├── config_schema.py      # 声明式设置 schema + 校验
│   └── config.py             # Settings（运行时配置单一来源）
├── services/oast_gateway/    # 独立公网 OAST gateway
├── deploy/oast-gateway/      # compose、Caddyfile、env 与运维手册
├── web/                      # Next.js 14 源码、components/chat、components/settings、静态 out/
├── skills/                   # 领域技能包
├── wordlists/                # 精选 Web 目录字典
├── prompts/                  # 角色提示模板与运行时提示
├── tests/                    # pytest 测试套件
├── docs/                     # 架构说明与交付记录
├── assets/                   # banner、图标与品牌资产
├── start_windows.bat
├── start_linux.sh
├── DEPLOY.md
├── .env.example
├── pyproject.toml
└── VERSION
```

---

## 状态

**0.4.0-beta.1** —— 活跃开发中。

当前重点：**证据化验证、人工辅助调查、源码/JS/云配置驱动的真实影响、身份感知差分与批量战役调度**。源码泄露、云存储 token 暴露、未授权上传签名、命令执行等路径已能产出 `verified` / `impact-proven` 结果；业务逻辑、内网横向与完全自主仍在强化，暂不作为人类操作员的完整替代品宣传。

- 长程 `TaskState` / `inspectTask` 核心与独立 step verifier 已实现；旧 watcher 向统一 inspect 路径的迁移仍在进行。
- 能力效果取决于模型网关、目标环境、scope 配置、沙箱后端与可选适配器安装情况。
- OAST/SSRF 回调需要可达的回调地址。本地 OAST 为内存态；relay gateway 持久化事件；DNS/SMTP 需要可选 Interactsh provider 及其依赖。
- Chat v2 与 Sidecar 运行器当前为单进程 active runs；完成/停止后的回答与工具事件会落库，断线后的实时 delta 重放尚未开放；hint 为运行期作用域。
- local 沙箱适合开发；生产应启用 Docker/VM 隔离与带认证的反向代理。
- OAST gateway 的 Docker/Caddy 资产已提供；上线前请在目标环境中验证 TLS/ACME、防火墙规则与密钥存储。

更详细的验证记录、能力边界与路线图见 `docs/` 与 release notes。

---

## 文档

- [部署说明](DEPLOY.md) —— 启动脚本、配置、Docker 与运维。
- [OAST gateway 运维手册](deploy/oast-gateway/README.md) —— 公网回调网关、TLS、密钥轮换与排障。
- [设置、Chat v2、Sidecar 与 OAST 交付记录](docs/361-设置对话与OAST全量落地.md) —— 架构决策、API/SSE 契约、写回语义与验证证据。
- [环境变量参考](.env.example) —— 关键 `QS_*` 开关，包括预算、Sidecar 与 OAST。
- [English README](./README.md)

---

## 提示词来源说明

`prompts/runtime/` 中的部分角色提示词借鉴并改编自 ARTEX 默认提示词（AGPL-3.0），随后针对 QSight 的工具、运行时、范围模型与 Evidence-first 工作流进行了修改；每个改编文件顶部都有来源说明。ARTEX 作为设计思路与基础措辞的参考来源被致谢，不是运行时依赖。

---

<div align="center">

**QSight** —— 让自主性可被验证。

`Observe → Orient → Decide → Act → Verify → Report`

<br/>

[![AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

</div>
