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

**Autonomous security assessment, built as a recoverable state machine.**

[Quick Start](#quick-start) · [Architecture](#architecture) · [Capabilities](#capabilities) · [Security](#security-by-construction) · [Deploy](#deployment)

</div>

---

## The premise

Most autonomous security agents are a model wrapped around a tool loop.

**QSight is a runtime for turning incomplete security reasoning into verifiable outcomes.**

It treats an assessment as a long-running, partially observable system: goals survive context loss, hypotheses compete for attention, evidence expires, tools fail, targets restart, and every conclusion must be defensible.

```text
Goal  →  State  →  Gap  →  Intent  →  Evidence  →  Proof  →  Impact  →  Report
  ↑                                                                          │
  └──────────────────── replan / retry / switch / stop ────────────────────┘
```

> **Observe. Orient. Decide. Act. Verify. Report.**

---

## Why QSight

<table>
<tr>
<td width="33%" valign="top">

### Evidence, not assertion

Every finding carries provenance. Execution, inference and proof are distinct states:

```text
observed   ≠ inferred
inferred   ≠ verified
verified   ≠ impact-proven
candidate  ≠ confirmed
```

Proof is replayed and rechecked, never self-declared by the executor.

</td>
<td width="33%" valign="top">

### A state machine, not a chat log

The task is externalized into one canonical state:

```text
goal · acceptance · plan · attempts
feedback · replan count · anomalies
deadline · report state
```

Context is a per-step slice. The database is the source of truth. Any process can resume.

</td>
<td width="33%" valign="top">

### Autonomy with a boundary

Long-running autonomy needs guarantees:

```text
scope fail-closed
egress per hop
approval for high impact
sandbox isolation
single-flight inspect
explicit terminal reasons
```

Not more prompts.

</td>
</tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    subgraph EDGE["Operator surface"]
        UI["Next.js 14 static UI"]
        API["FastAPI · REST · SSE · MCP"]
    end

    subgraph RUNTIME["Autonomous runtime"]
        MGR["Manager · TaskRunner · LeaseGuard"]
        DIR["TaskDirector"]
        H["Hypothesis Engine"]
        ML["Mainline · Exploit Builder"]
        EV["Evidence · Proof · Oracle"]
        NEG["Negative Evidence · Closed Directions"]
        VOL["World State · Asset Graph"]
    end

    subgraph EXEC["Execution"]
        RR["Role Router"]
        WK["Worker · LangGraph"]
        TA["Tool Adapters"]
        SB["Sandbox · Scope · Egress"]
    end

    subgraph OUTCOME["Verifiable outcome"]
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

**One director. One active mainline. One typed NextAction.**

The planner does not receive a pile of competing suggestions. Each tick produces a single contract:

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

### Five synchronized layers

| Layer | Question it answers | Implementation |
|---|---|---|
| **World** | What is true about the target right now? | `world_state`, `world_reasoner`, `shared_asset_graph` |
| **Hypotheses** | What do we believe, how strongly, and why? | `hypothesis_engine`, evidence applicability |
| **Mainline** | What is the single best path to the objective? | `exploit_builder`, `solver_controller` |
| **Evidence** | What have we actually proven? | oracle lab, proof objects, verification gates |
| **Outcome** | What can we deliver and what remains unknown? | `engagement_ledger`, reports, Web KPI |

---

## The evidence ladder

QSight is designed around the distance between an observation and a defensible result.

| Stage | Meaning | Upgrade criterion |
|---|---|---|
| `observed` | A tool returned something | recorded with source, time, target, context |
| `candidate` | Worth testing | reachable, hypothesis-linked, not a duplicate |
| `verified` | Reproduced by an independent check | deterministic oracle / replay / proof object |
| `impact-proven` | Real security consequence | protected data, privilege, control or state change |
| `outcome` | Accepted platform/engagement result | accepted flag or independently accepted deliverable |

When proof prevents an upgrade, QSight does **not** inflate the result. It records a gap.

---

## Capabilities

<table>
<tr>
<th align="left">Domain</th>
<th align="left">What QSight does</th>
</tr>
<tr>
<td><b>Web & API</b></td>
<td>Authentication and session lifecycles · IDOR / BOLA / tenancy · SQLi & NoSQLi · command injection · SSTI · upload/LFI · SSRF/OAST · race and business state · GraphQL/WebSocket · browser capture → replay</td>
</tr>
<tr>
<td><b>Source audit</b></td>
<td>Function/call graph · interprocedural taint and dataflow · handler → sink → condition → sanitizer mapping · auth / tenant / owner checks · source_map artifacts and planner write-back</td>
</tr>
<tr>
<td><b>AI applications</b></td>
<td>Prompt injection · system-prompt leakage · RAG and tenant isolation · tool-calling / SSRF · unauthenticated model APIs · agent workflows · AI-web surface playbooks</td>
</tr>
<tr>
<td><b>Cloud & infrastructure</b></td>
<td>Object storage / S3 · cloud credentials and metadata · service enumeration · network and protocol probing · Windows/Linux host workflows</td>
</tr>
<tr>
<td><b>Firmware & protocols</b></td>
<td>ELF / PE / firmware identification · string and symbol triage · binwalk/Ghidra/radare orchestration · raw TCP line-protocol bisection · crash / restart oracle</td>
</tr>
<tr>
<td><b>Runtime</b></td>
<td>Hypothesis EV · mainline gating · oracle stability · time-bank scheduling · triage → deep → second pass · recovery / reconciliation · proof-first reporting</td>
</tr>
</table>

### Tool routing is signal-driven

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

A preferred tool that is not bound degrades to a fallback; it is never hallucinated. Worker execution flows through adapters, not ad-hoc shell.

---

## Runtime guarantees

<table>
<tr>
<th align="left">Concern</th>
<th align="left">Guarantee</th>
</tr>
<tr>
<td><b>Single writer / single flight</b></td>
<td>TaskState has an owner lease and one logical transition per inspect. Timers, callbacks, keeper and API triggers all converge on the same transition path.</td>
</tr>
<tr>
<td><b>Recoverability</b></td>
<td>Task state, plan, progress, counters, report state and dispatch keys survive restarts. Lease recovery adopts live tasks; terminal tasks are never silently restarted.</td>
</tr>
<tr>
<td><b>Replanning</b></td>
<td>Successful steps are preserved. Replan is append-only. Retry feedback is carried into the next dispatch.</td>
</tr>
<tr>
<td><b>Budgeting</b></td>
<td>Separate caps for steps, step attempts, consecutive replans, consecutive anomalies and task time. “Unlimited” is explicit, never an implicit missing check.</td>
</tr>
<tr>
<td><b>Terminal semantics</b></td>
<td><code>yield</code>, <code>no-signal</code>, <code>infra failed</code>, <code>budget exhausted</code>, <code>capability gap</code> and <code>solved</code> are distinct outcomes.</td>
</tr>
<tr>
<td><b>Idempotency</b></td>
<td>Dispatch keys bind task + step + attempt + intent hash. Concurrent claims collapse to one action.</td>
</tr>
</table>

### Orchestration loop

```text
┌──────────────────────────────────────────────────────────────────────┐
│  intake → model → triage → deep dive → verify → impact → report     │
│     ▲        │        │        │        │        │          │        │
│     └────────┴────────┴────────┴────────┴────────┴──────────┘        │
│        replan · retry · switch hypothesis · stop                    │
└──────────────────────────────────────────────────────────────────────┘
```

A paused task is not a failed task. A yielded task is not a lost task. A failed tool is not an unavailable target. QSight persists *why*.

---

## Security by construction

| Control | Design |
|---|---|
| **Scope** | Empty scope fails closed. Private ranges and cloud metadata are denied unless explicitly authorized. |
| **Egress** | HTTP scope is checked per hop and per redirect. Bash egress is gated through the task policy. |
| **Approval** | High-impact actions and protected egress require explicit approval or operator takeover. |
| **Sandbox** | Docker and local backends. Docker enforces read-only root, capability drop, PID/memory/CPU limits and a single writable workspace. |
| **Secrets** | Credentials are referenced and redacted; `.env` is excluded from distributions; model keys never enter the sandbox environment. |
| **Audit** | Activity, tool runs, approvals, evidence events and policy decisions are persisted and queryable. |
| **Reporting** | Findings, proof, gaps and infrastructure failures are separate; reports can fall back to a deterministic template. |

> QSight is designed for authorized testing. It is not an out-of-scope or unattended offensive tool.

---

## Quick Start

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

Expose on a lab interface when intended:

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

No model? Use the built-in `mock` provider for an offline walkthrough.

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
| Linux | `bash start_linux.sh` | `.venv` bootstrap; use a reverse proxy for TLS/auth |
| Docker | `docker compose up -d --build` | mounts `./data:/data`; configure `.env` |
| Systemd / process manager | run `.venv/bin/python -m qsight` | default bind is loopback; expose only behind a proxy |

The release intentionally excludes `.env`, tests, backups, temporary artifacts and `node_modules`.

More detail: [DEPLOY.md](DEPLOY.md).

---

## Repository map

```text
qsight/
├── qsight/                 # Python runtime
│   ├── api/                # FastAPI surface
│   ├── core/               # director, state, evidence, oracle, adapters
│   ├── graphs/             # LangGraph task graph and workers
│   ├── engine/             # lifecycle, leases, recovery
│   ├── bench/              # evaluation runtime and reconciliation
│   ├── sandbox/            # controlled execution backends
│   ├── security/           # guards, policy, redaction
│   └── reports/            # report generation
├── skills/                 # domain skill cards
├── wordlists/               # curated web directory dictionaries (DirDict profiles)
├── prompts/                # editable prompt templates
├── web/                    # Next.js source + static out/
├── dist/                   # signed beta release archives
├── start_windows.bat
├── start_linux.sh
├── DEPLOY.md
├── .env.example
├── pyproject.toml
└── VERSION
```

---

## Documentation

- [Deployment guide](DEPLOY.md) — launch scripts, configuration, Docker and operations.
- Architecture, security model, evidence ladder and runtime guarantees are summarized in this README.
- Internal evaluation retrospectives and working notes are intentionally kept outside the public repository.

---

## Beta runtime hardening

The 0.4.0-beta line adds a set of cooperating mechanisms around the existing evidence-first runtime:

- **Deep exploitation and composition chains** — `chain_templates.py` + `credential_reuse.py` build a reuse graph from verified primitives, leaked secrets, login/admin surfaces and internal targets. Five generic chain templates cover `lfi_creds_login`, `file_read_secret_auth`, `rce_config_db`, `sqli_password_reset_login` and `ssrf_internal`, each with preconditions, step proof, expected proof, impact, canary and stop-at-proof rules. When a verified primitive unlocks an unused credential or impact path, chain intents take priority over opening new surface.
- **Scenario-aware intent priority** — nine scenarios (`anonymous_recon`, `auth_boundary`, `rce_file`, `sqli_data`, `auth_bypass_idor`, `ssrf_internal`, `exploit_chain`, `verification_proof`, `report`) score intents with different weights for information gain, impact, chain unlock, evidence gap, cost, risk and repetition penalty. Low-value repeated enumeration is pushed below verification and chain follow-ups; the decision is persisted as `task.intent_priority.<task_id>` and explained to the planner.
- **Safety fence with high autonomy** — tool calls are classified as read-only, reversible, credential-changing or destructive. The default `high` autonomy mode allows single-object, non-mass destructive actions within bounded quotas so the Agent can complete end-to-end verification; mass/batch mutation, bulk credential changes and high-blast-radius actions still require an explicit scoped operator grant via `/api/tasks/{id}/safety/approve`. Repeated or task-wide excess is blocked; `QS_SAFETY_AUTONOMY=balanced|strict` tightens the policy.
- **Coverage matrix** — coverage is tracked as `endpoint × auth_state × parameter × method × technique` with `untested / negative / candidate / verified / not_applicable` states. Anonymous, authenticated and dual-identity contrast coverage are computed separately, so a high URL percentage cannot hide missing authenticated surface.
- **Verification bridge and finding hygiene** — reproduced results from `verify_http`, `verify_sqli`, `verify_ssrf`, `verify_finding` and retests flow through one proof gate into `verified`/`impact-proven` or an explicit proof gap. Same-root-cause duplicate findings are merged with `affected_endpoints`; `disposition`, `verify_state` and `impact_state` remain separate.
- **Intent economy and evidence storage** — six-field intent dedupe, family/retry caps and blocked/closed suppression reduce churn; evidence events live in append-only SQLite tables with archive rotation instead of large settings JSON blobs.

---

## Prompt attribution
Some role prompts under `prompts/runtime/` are adapted from the ARTEX default prompt set (AGPL-3.0), then modified for QSight's tools, runtime, scope model and evidence-first workflow. Each adapted prompt carries an attribution header. The upstream project is credited as a design and wording reference, not as a runtime dependency.


---

## Status

**0.4.0-beta.1** — architecture and core runtime are available; this is still a beta.

- The long-horizon `TaskState` / `inspectTask` core and the independent step verifier are implemented; migration of every legacy watcher to the single inspect path is in progress.
- Capability quality depends on the model gateway, target environment, scope configuration, sandbox backend and installed optional adapters.
- OAST/SSRF callbacks require a reachable callback endpoint.
- Local sandbox is for development; production use should enable Docker/VM isolation and authenticated reverse proxy.

Roadmap and known boundaries are tracked in the docs and release notes.

---

<div align="center">

**QSight** — make autonomy accountable.

`Observe → Orient → Decide → Act → Verify → Report`

<br/>

[![AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-4f46e5?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)

</div>

