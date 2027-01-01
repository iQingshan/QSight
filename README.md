<div align="center">

![QSight — Evidence-first autonomous security assessment](./assets/banner.svg)

<br/>

<img src="./assets/icon.svg" width="92" height="92" alt="QSight icon" />

<br/>

<b>English</b> · <a href="./README.zh-CN.md">简体中文</a>

<br/>

[![Version](https://img.shields.io/badge/version-0.4.0--beta.1-0ea5a8?style=flat-square)](#status)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Agent_Runtime-132b2b?style=flat-square)](https://langchain-ai.github.io/langgraph/)
[![Next.js](https://img.shields.io/badge/Next.js-14-000000?style=flat-square&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![License](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

<br/>

### Autonomous security assessment, engineered as a recoverable state machine.

**Evidence-first autonomy for real targets — from observation to defensible impact.**

<br/>

[Quick Start](#quick-start) · [Architecture](#architecture) · [Operator Surfaces](#operator-surfaces) · [Evidence Model](#evidence-model) · [Security](#security-by-construction) · [Deploy](#deployment)

</div>

---

## The premise

Most autonomous security agents are a model wrapped around a tool loop.

**QSight is a runtime for turning incomplete security reasoning into verifiable outcomes.**

An assessment is a long-running, partially observable system: goals must survive context loss, hypotheses compete for attention, evidence expires, tools fail, targets restart, and every conclusion must be defensible.

QSight runs **two loops over one evidence plane**:

- **Assessment loop** — autonomous, stateful and recoverable. It plans, dispatches, verifies, re-plans and reports.
- **Operator loop** — human-in-command. It asks, inspects, challenges and authorises; every action that writes back to a task is explicit.

```text
Goal  →  State  →  Gap  →  Intent  →  Evidence  →  Proof  →  Impact  →  Report
  ↑                                                                          │
  └──────────────────── replan / retry / switch / stop ────────────────────┘
```

> **Observe. Orient. Decide. Act. Verify. Report.**

---

## At a glance

| Plane | What it is |
|---|---|
| **Assessment runtime** | Python 3.11+ · FastAPI · LangGraph · SQLite WAL. Manager, TaskRunner, resumable task graph, long-horizon TaskState and proof-first verdicts. |
| **Operator surface** | Next.js 14 static export: task workspace, live activity, findings and packets, Chat v2, Finding Sidecar, approvals and replay. |
| **Evidence contract** | Proof Object, proof gates, evidence events, raw exchanges, and independent `verify_state` / `impact_state` / `disposition`. |
| **Out-of-band** | Local OAST, an independent relay gateway for public callbacks, and an optional Interactsh provider. |
| **Control boundary** | Fail-closed scope, per-hop egress, approvals, sandbox isolation, safety fence and append-only audit. |

### In this release · 0.4.0-beta.1

- **Chat v2** — streaming SSE conversations with Markdown, tool cards, validated citations, stop/regenerate, session management and confirmation cards for side effects.
- **Finding Sidecar** — a finding-scoped assistant with a strictly read-only mode, an explicitly confirmed action mode, and confirm-before-write proposals for hints, child findings, evidence and new tasks.
- **OAST Relay** — a standalone public callback gateway with API-key authentication, token TTLs, persistent events and an outbound-only relationship to the private platform.
- **Schema-driven settings** — one declared source for 100 settings; 23 common controls are shown by default, 77 advanced controls collapse behind one toggle. Changes are validated, hot-reloaded, audited and persisted to `.env`.
- **2027 frontier runtime** — wake bus, opt-in pull-drain, unified tool guard/role policy, immutable evidence snapshots, hashed run artifacts, fixed-harness benchmark adapters (XBOW/AgenttackBench), Agent Security Pack, memory/skill provenance, and read-only multi-host campaign / long-horizon shadow projections. See `docs/365`.
- **Hardening** — proof-first promotion, same-root-cause finding hygiene, evidence-event storage, long-horizon state and leases, dynamic task concurrency limits, time-bank scheduling and a scoped safety fence.

---

## Design axioms

1. **Evidence over assertion.** Execution, inference, verification and impact are different states. Every finding carries provenance; proof is replayed and rechecked, never self-declared by the executor.
2. **State over memory.** The database is the source of truth. Goals, plans, attempts, feedback, deadlines, report state and evidence survive restarts and context loss.
3. **Autonomy with boundaries.** Long-running autonomy needs guarantees: scope fail-closed, per-hop egress, approvals for high impact, sandbox isolation, single-flight state transitions, explicit terminal reasons.
4. **Operator in command.** Asking a question must not silently mutate a task. Chat and Sidecar can inspect freely; writes become proposals until a human confirms them.

---

## Architecture

```mermaid
flowchart TB
    subgraph SURFACE["Operator surface"]
        UI["Next.js 14 · task workspace"]
        CHAT["Chat v2 · Finding Sidecar"]
        SET["Settings · schema-driven"]
    end

    subgraph CONTROL["Control plane · FastAPI"]
        API["REST · SSE · MCP"]
        CHR["ChatRuntime · proposals"]
        MGR["Manager · TaskRunner · LeaseGuard"]
        OADM["OAST admin · provider routing"]
    end

    subgraph COGNITION["Assessment runtime"]
        DIR["TaskDirector · Solver · Campaign · Exploit Builder"]
        LH["Long-horizon TaskState · inspect"]
        WORLD["World state · hypotheses · mainline"]
        PROOF["Evidence · Proof Object · Oracle"]
    end

    subgraph EXECUTION["Execution plane"]
        WORK["LangGraph workers"]
        TOOLS["Tool plane · adapters · MCP · browser"]
        GUARD["Scope · safety fence · sandbox · egress"]
    end

    subgraph STATE["State & evidence plane"]
        DB["SQLite WAL · checkpoints"]
        EVT["Evidence events · exchanges · artifacts"]
        KNOW["RAG · asset graph · reports"]
    end

    subgraph OOB["Out-of-band · optional"]
        TGT["Target"]
        GW["Independent OAST gateway"]
        TGT -->|callback| GW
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
    TOOLS -.->|token / event API| GW
```

### Planes of responsibility

| Plane | Responsibility |
|---|---|
| **Operator surface** | Human intent, inspection and confirmation. No hidden state outside the API. |
| **Control plane** | Session and task lifecycle, streaming events, MCP facade, active-task gating, OAST administration. |
| **Assessment runtime** | Decide what to test next, maintain world state and hypotheses, enforce evidence gates, own the mainline and produce outcomes. |
| **Execution plane** | Run role-scoped workers, tool adapters, browser and model calls under scope, safety, sandbox and egress controls. |
| **State & evidence plane** | Durable task state, checkpoints, exchanges, evidence events, proof certificates, RAG, asset graph and reports. |
| **Out-of-band plane** | Optional public callback collection isolated from the private platform. |

> **Architecture status.** QSight is consolidating around one canonical task state and one typed next action. The TaskDirector / long-horizon `TaskState` inspect path and the existing solver, exploit-builder and campaign controllers coexist in `0.4.0-beta.1`. The diagram shows the current control surface and the convergence target — not a claim that every legacy path has already been retired.

### Runtime model

```text
START → intake → plan → Send(parallel workers) → collect → refill → plan … → finalize → END
                              │
                              └──────────── replan · retry · switch · stop
```

| Subsystem | Role |
|---|---|
| **Task graph** | `intake → plan → work → collect → refill → … → finalize`. Goals, constraints and acceptance criteria become typed intents. |
| **Worker graph** | `prepare → agent ⇄ tools → wrapup → settle`. Workers claim an intent under lease, execute with bounded steps, write evidence back and close the intent. |
| **Long-horizon state** | `TaskState` / `inspect` track attempts, feedback, counters, deadline, terminal outcome and report state across resumes. |
| **Directors & controllers** | TaskDirector, SolverController, ExploitBuilder, Campaign V2, priority/hypothesis machinery and phase-aware exploit stages share a common evidence ledger. |
| **Budgets & scheduling** | Task token / LLM-call / wall-clock caps, zero-means-unlimited semantics, adaptive wrap-up, time-bank scheduling and dynamic active-task limits. |
| **Leases & recovery** | Owner leases, heartbeat/recovery, resumable checkpoints; terminal tasks are never silently restarted. |
| **Tool plane** | Role-scoped tools and adapters, MCP, browser capture, raw TCP/HTTP, OAST and skill packs. |
| **Evaluation** | The Arena drives multi-task evaluation with container lifecycle, concurrency, deadlines and platform submission. |

### Runtime guarantees

| Concern | Guarantee |
|---|---|
| **Single writer / single flight** | Task state has an owner lease; timers, callbacks, supervisor and API triggers converge on the same transition path. |
| **Recoverability** | Task state, plans, attempts, counters, report state and evidence survive restarts. Lease recovery adopts live tasks; terminal tasks are not silently restarted. |
| **Replanning** | Successful steps are preserved. Replanning is append-only; retry feedback travels with the next dispatch. |
| **Budgets** | Token, model-call, wall-clock, step and no-progress limits are explicit. `0` means unlimited by design, never an omitted check. |
| **Terminal semantics** | `yield`, `no-signal`, `infra failed`, `budget exhausted`, `capability gap` and `solved` remain distinct outcomes. |
| **Idempotency** | Dispatch keys bind task, step, attempt and intent hash; concurrent claims collapse to one action. |
| **Concurrency** | `max_active_tasks` is a dynamic, hot-reloadable gate. It counts active runners and never evicts an already-running task. |

---

## Operator surfaces

The operator surface is not a chat overlay bolted onto a scanner. It reads and writes through the same evidence, guards and audit trail as the autonomous runtime.

| Surface | What it does |
|---|---|
| **Chat v2** | Streaming SSE, Markdown, tool cards, citations, stop/regenerate, session rename/delete and drafts. Task creation, control and hints are presented as proposals — never executed silently. |
| **Finding Sidecar** | A per-finding conversation. Read mode exposes only finding, proof, exchange, traffic, fact, goal and scope tools. Action mode adds guarded probing and OAST under explicit confirmation. |
| **Evidence workspace** | Findings with proof, evidence, reproduction, raw request/response and cURL; traffic, activity, task graph, approvals and replay. |
| **Schema-driven settings** | One schema declares type, range, default, source, effect scope and secret policy. Common controls stay visible; advanced controls are one click away. |
| **OAST Relay** | A standalone callback gateway for targets that can reach the internet but not the private QSight instance. |

### Operator loop: propose, confirm, apply

```mermaid
sequenceDiagram
    actor Operator
    participant UI as Chat / Sidecar
    participant RT as ChatRuntime
    participant Tools as Guarded tools
    participant DB as Evidence & proposals
    Operator->>UI: Ask about a finding
    UI->>RT: SSE request
    RT->>Tools: Read-only tools / guarded probes
    Tools-->>RT: Evidence · citations
    RT-->>UI: Streamed answer + tool cards
    RT->>DB: Pending proposal (no write yet)
    Operator->>UI: Confirm
    UI->>RT: POST /proposals/{id}/confirm
    RT->>DB: Apply + audit
```

### Sidecar modes

- **Read mode** — read-only evidence tools, no network and no state mutation. Answers cite findings, exchanges, traffic and proof certificates; citations are validated against the task.
- **Action mode** — requires an explicit confirmation and the global action switch. A single-request probe passes through scope, safety fence, read-only policy and rate limits; results enter the sidecar evidence area and never become findings or facts automatically.
- **Write-back is a separate decision** — hints, child findings, new tasks and new evidence are created only as pending proposals. Confirming a child finding leaves it `unverified` / `suspected`; independent verification remains mandatory.

### Out-of-band without exposing the platform

```text
target ──► https://oast.example.com/oast/{token} ──► OAST gateway (public, API-key protected)
                                                        ▲
QSight (private, outbound-only) ── HTTPS + API key ─────┘
```

The main application can stay bound to loopback. The gateway owns token TTLs, persistent events and API-key authentication; QSight reaches it outbound. Local OAST remains the zero-dependency default; relay is the production path; Interactsh is an optional provider for DNS/SMTP and other protocols.

---

## Evidence model

QSight is designed around the distance between an observation and a defensible result.

| Stage | Meaning | Upgrade criterion |
|---|---|---|
| `observed` | A tool returned something | Recorded with source, time, target and context |
| `candidate` | Worth testing | Reachable, hypothesis-linked and not a duplicate |
| `verified` | Reproduced by an independent check | Deterministic oracle, replay or proof object |
| `impact-proven` | Real security consequence | Protected data, privilege, control or state change |
| `outcome` | Accepted engagement result | Independently accepted deliverable |

When proof prevents an upgrade, QSight **does not inflate the result**. It records the gap.

- **Proof Object** — captures the claim, oracle, chain steps, evidence quotes and certificate digest; replay and verification are separate from execution.
- **Proof gate** — promotions to `verified` or `impact-proven` pass a shared gate. Existing verified findings are reconciled; contradictions can demote them.
- **Finding identity** — `verify_state`, `impact_state` and `disposition` are independent axes. Same-root-cause findings merge with an explicit affected-endpoint set.
- **Evidence events** — append-only event tables with hot/archive rotation keep the evidence chain auditable instead of hiding it in a JSON blob.
- **Packets** — exchanges can be reconstructed into copies that paste directly into Burp Repeater, with provenance marking synthesized headers.

---

## Capability map

| Domain | What QSight does |
|---|---|
| **Web & API** | Authentication and session lifecycles · IDOR / BOLA / tenancy · SQLi & NoSQLi · command injection · SSTI · upload/LFI · SSRF/OAST · race and business state · GraphQL/WebSocket · browser capture → replay |
| **Source audit** | Function/call graph · interprocedural taint and dataflow · handler → sink → condition → sanitizer mapping · auth / tenant / owner checks · source-map artifacts and planner write-back |
| **AI applications** | Prompt injection · system-prompt leakage · RAG and tenant isolation · tool-calling / SSRF · unauthenticated model APIs · agent workflows · AI-web surface playbooks |
| **Cloud & infrastructure** | Object storage / S3 · cloud credentials and metadata · service enumeration · network and protocol probing · Windows/Linux host workflows |
| **Firmware & protocols** | ELF / PE / firmware identification · string and symbol triage · binwalk/Ghidra/radare orchestration · raw TCP line-protocol bisection · crash/restart oracles |
| **Runtime & operations** | Hypothesis-driven planning · mainline gating · oracle stability · time-bank scheduling · triage → deep → second pass · proof-first reporting · Chat/Sidecar · OAST relay · schema-driven settings |

> Capability quality depends on the configured model gateway, target environment, scope, sandbox backend, installed skills/adapters and available credentials. QSight does not hard-code vulnerability playbooks; behaviour emerges from tools, gates, memory and evidence.

---

## Security by construction

| Control | Design |
|---|---|
| **Scope** | Empty scope fails closed. Private ranges and cloud metadata are denied unless explicitly authorised. |
| **Egress** | HTTP scope is checked per hop and per redirect. Bash egress is gated through the task policy. |
| **Approval** | High-impact actions and protected egress require explicit approval or operator takeover; scoped safety grants bound destructive work. |
| **Sandbox** | Local and Docker backends. Docker enforces a read-only root, dropped capabilities, PID/memory/CPU limits and a single writable workspace. |
| **Secrets** | Credentials are referenced and redacted; `.env` is excluded from distributions; model keys never enter the sandbox environment; OAST keys are write-only in settings. |
| **Prompt-injection fencing** | Tool output is untrusted data, fenced before it reaches the model; Sidecar citations are validated against task-scoped evidence. |
| **Operator-loop guard** | Read-only Sidecar has no network or write tools. Action mode is explicit, scoped, rate-limited and guard-checked; every write-back requires confirmation. |
| **Evidence integrity** | Proof gates prevent self-certification, root-cause merges preserve endpoint identity, and append-only events survive restart. |
| **Audit** | Activity, tool runs, approvals, evidence events, policy decisions, settings changes and proposal confirmations are persisted and queryable. |

> **QSight is designed for authorised testing.** It is not an out-of-scope or unattended offensive tool.

---

## Quick Start

### Prerequisites

- Python **3.11+**
- Windows 10/11 or Linux (x86_64)
- Docker / Docker Compose — optional, for sandbox execution and the OAST gateway
- Node.js 20+ — only when rebuilding the frontend; the production `web/out/` build is bundled

### One command

**Windows**

```bat
start_windows.bat
```

**Linux**

```bash
bash start_linux.sh
```

The launcher creates `.venv`, installs the package, copies `.env.example` to `.env` when missing, and starts on:

```text
http://127.0.0.1:8787
```

Expose on a lab interface only when intended:

```bat
set QS_HOST_BIND=0.0.0.0
start_windows.bat
```

```bash
QS_HOST_BIND=0.0.0.0 bash start_linux.sh
```

Verify:

```bash
curl http://127.0.0.1:8787/api/health
# {"ok":true}
```

### Model configuration

```env
QS_LLM_PROVIDER=openai-compatible
QS_LLM_BASE_URL=https://your-gateway.example/v1
QS_LLM_API_KEY=...
QS_LLM_MODEL=...

# Optional role-tier routing
QS_STRONG_MODEL=...
QS_WEAK_MODEL=...

QS_ADMIN_PASSWORD=...
QS_JWT_SECRET=...
```

No model available? Use the built-in `mock` provider for an offline walkthrough.

**Budgets are explicit.** `QS_TASK_TOKEN_BUDGET`, `QS_TASK_MAX_LLM_CALLS`, `QS_TASK_TIMEOUT_S` default to `0` (unlimited). Set them from **Settings → Runtime** or `.env` when you want a hard stop; the current limits and their source are always visible in the settings schema.

### Out-of-band OAST

Local OAST works immediately with the main service. For public targets, deploy the standalone gateway:

```bash
cd deploy/oast-gateway
cp .env.example .env     # set DOMAIN / PUBLIC_BASE_URL / API_KEY
docker compose up -d --build
```

Then configure **Settings → OAST Relay** with `provider=relay`, the callback base URL, relay API base and API key, and use **Test connection**. Full steps: [deploy/oast-gateway/README.md](deploy/oast-gateway/README.md).

### Frontend

The production static build is bundled in `web/out/`; **Node.js is not required for deployment**.

Rebuild only when changing UI:

```bash
cd web
npm ci
npm run build
```

---

## Deployment

| Mode | Command | Notes |
|---|---|---|
| Windows | `start_windows.bat` | `.venv` bootstrap + local data directory |
| Linux | `bash start_linux.sh` | `.venv` bootstrap; use a reverse proxy for TLS and authentication |
| Docker | `docker compose up -d --build` | mounts `./data:/data`; configure `.env` |
| Systemd / process manager | `.venv/bin/python -m qsight --host 127.0.0.1` | pass loopback explicitly; expose only behind a proxy |

For public callbacks, keep the platform private and deploy only the OAST gateway:

```text
deploy/oast-gateway/
├── compose.yml     # gateway + Caddy, gateway not published on host ports
├── Caddyfile       # HTTP/HTTPS callback vhosts, management API over HTTPS
├── .env.example    # gateway API key, public base URL, token limits
└── README.md       # operations, key rotation, backup, troubleshooting
```

The gateway is implemented in [services/oast_gateway](services/oast_gateway). Its HTTP path, token lifecycle, authentication and relay provider are covered by automated tests; validate TLS/ACME and network policy in your target environment before exposing it.

More detail: [DEPLOY.md](DEPLOY.md).

---

## Repository map

```text
qsight/
├── qsight/
│   ├── api/                  # FastAPI assembly + route modules
│   ├── core/                 # runtime core: chat, sidecar, OAST, evidence, proof, oracle, safety, adapters
│   ├── graphs/               # LangGraph task graph, worker graph, planner/context
│   ├── engine/               # Manager, TaskRunner, leases, active-task limiter, recovery
│   ├── db/                   # SQLite WAL store, migrations, repos, evidence events
│   ├── llm/                  # provider routing, streaming, failover, records
│   ├── security/             # scope policy, guards, egress, redaction
│   ├── sandbox/              # local and Docker execution backends
│   ├── proxy/                # traffic capture, intercept and replay
│   ├── rag/                  # FTS5 + hash-vector knowledge retrieval
│   ├── reports/              # final report and quality sections
│   ├── bench/                # Arena evaluation runtime
│   ├── config_schema.py      # declared settings schema + validation
│   └── config.py             # Settings (single source of runtime configuration)
├── services/oast_gateway/    # standalone public OAST gateway
├── deploy/oast-gateway/      # compose, Caddyfile, env and operations runbook
├── web/                      # Next.js 14 source, components/chat, components/settings, static out/
├── skills/                   # domain skill packs
├── wordlists/                # curated web directory dictionaries
├── prompts/                  # role prompt templates and runtime prompts
├── tests/                    # pytest suites
├── docs/                     # architecture notes and delivery records
├── assets/                   # banner, icons, brand assets
├── start_windows.bat
├── start_linux.sh
├── DEPLOY.md
├── .env.example
├── pyproject.toml
└── VERSION
```

---

## Status

**0.4.0-beta.1** — actively developed.

Current focus: **evidence-first verification, operator-assisted investigation, source/JS/cloud-driven impact, identity-aware differential testing and batch campaign orchestration**. Source leaks, cloud storage token exposure, unauthorised upload signing and command execution have produced `verified` / `impact-proven` results; business logic, lateral movement and full autonomy are still being strengthened and are not marketed as a complete replacement for a human operator.

- The long-horizon `TaskState` / `inspectTask` core and independent step verifier are implemented; migration of legacy watchers to the single inspect path is in progress.
- Capability quality depends on model gateway, target environment, scope configuration, sandbox backend and installed optional adapters.
- OAST/SSRF callbacks require a reachable callback endpoint. Local OAST is in-memory; the relay gateway persists events; DNS/SMTP require the optional Interactsh provider and its dependency.
- Chat v2 and Sidecar runs are single-process active runs; completed/stopped answers and tool events are persisted, while live-delta replay after disconnect is not yet exposed. Hints are runtime-scoped.
- Local sandbox is for development; production use should enable Docker/VM isolation and an authenticated reverse proxy.
- The OAST gateway's Docker/Caddy assets are provided for deployment; validate TLS/ACME, firewall rules and key storage in your target environment.

Detailed validation records, capability boundaries and roadmap live in `docs/` and release notes.

---

## Documentation

- [Deployment guide](DEPLOY.md) — launch scripts, configuration, Docker and operations.
- [OAST gateway runbook](deploy/oast-gateway/README.md) — public callback gateway, TLS, key rotation and troubleshooting.
- [Settings, Chat v2, Sidecar and OAST delivery note](docs/361-设置对话与OAST全量落地.md) — architecture decisions, API/SSE contracts, write-back semantics and verification evidence.
- [Environment reference](.env.example) — key `QS_*` switches, including budgets, Sidecar and OAST.
- [简体中文 README](./README.zh-CN.md)

---

## Prompt attribution

Some role prompts under `prompts/runtime/` are adapted from the ARTEX default prompt set (AGPL-3.0), then modified for QSight's tools, runtime, scope model and evidence-first workflow. Each adapted prompt carries an attribution header. ARTEX is credited as a design and wording reference, not as a runtime dependency.

---

<div align="center">

**QSight** — make autonomy accountable.

`Observe → Orient → Decide → Act → Verify → Report`

<br/>

[![AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

</div>
