-- QSight v0.1 开发/单机 schema（SQLite）
-- 生产 PostgreSQL 版本沿用上游 63 张表的完整结构，见 docs/03 与 docs/appendix-A。
-- 本文件只建 v0.1 竖切所需的表，字段名与 PG schema 保持一致，便于后续平滑迁移。

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tasks (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL,
    goal              TEXT NOT NULL,
    scope             TEXT NOT NULL DEFAULT '[]',
    status            TEXT NOT NULL DEFAULT 'queued',
    category          TEXT NOT NULL DEFAULT 'general',
    coverage_enabled  INTEGER NOT NULL DEFAULT 1,
    max_workers       INTEGER NOT NULL DEFAULT 3,
    rounds            INTEGER NOT NULL DEFAULT 0,
    plan_rounds       INTEGER NOT NULL DEFAULT 0,
    refill_rounds     INTEGER NOT NULL DEFAULT 0,
    token_used        INTEGER NOT NULL DEFAULT 0,
    terminal_reason   TEXT,
    error             TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    started_at        TEXT,
    finished_at       TEXT
);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status, created_at DESC);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL,
    kind        TEXT NOT NULL,              -- goal / intent / fact / finding / hint / digest
    state       TEXT NOT NULL DEFAULT 'open',
    summary     TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    payload     TEXT NOT NULL DEFAULT '{}', -- JSON
    worker      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_task_kind ON exploration_nodes(task_id, kind, state);

CREATE TABLE IF NOT EXISTS exploration_edges (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id  TEXT NOT NULL,
    from_id  INTEGER NOT NULL,
    to_id    INTEGER NOT NULL,
    kind     TEXT NOT NULL,                 -- spawns / derived_from / yields / proves
    UNIQUE (from_id, to_id, kind)
);
CREATE INDEX IF NOT EXISTS idx_edges_from ON exploration_edges(from_id);
CREATE INDEX IF NOT EXISTS idx_edges_to ON exploration_edges(to_id);

CREATE TABLE IF NOT EXISTS exploration_anchors (
    task_id  TEXT NOT NULL,
    node_id  INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    PRIMARY KEY (task_id, node_id, asset_id)
);

CREATE TABLE IF NOT EXISTS assets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    type        TEXT NOT NULL,              -- root_domain / subdomain / ip / service / app / endpoint
    value       TEXT NOT NULL,
    url         TEXT,
    ip          TEXT,
    port        INTEGER,
    meta        TEXT NOT NULL DEFAULT '{}',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    UNIQUE (type, value)
);
CREATE INDEX IF NOT EXISTS idx_assets_value ON assets(value);

CREATE TABLE IF NOT EXISTS task_assets (
    task_id  TEXT NOT NULL,
    asset_id INTEGER NOT NULL,
    PRIMARY KEY (task_id, asset_id)
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL,
    intent_id   INTEGER NOT NULL DEFAULT 0,
    parent_finding_id INTEGER NOT NULL DEFAULT 0,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'medium',
    status      TEXT NOT NULL DEFAULT 'open',
    evidence    TEXT NOT NULL DEFAULT '',
    impact_state TEXT NOT NULL DEFAULT 'suspected',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS activity (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL,
    seq         INTEGER NOT NULL,
    intent_id   INTEGER NOT NULL DEFAULT 0,
    worker      TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,              -- planner / tool / fact / finding / approval / system
    title       TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_activity_seq ON activity(task_id, seq);

CREATE TABLE IF NOT EXISTS approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL,
    intent_id   INTEGER NOT NULL DEFAULT 0,
    thread_id   TEXT NOT NULL,
    tool        TEXT NOT NULL DEFAULT '',
    command     TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    payload     TEXT NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'pending',  -- pending / allow / deny / expired
    decision    TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL,
    decided_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, created_at DESC);

CREATE TABLE IF NOT EXISTS llm_profiles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    provider    TEXT NOT NULL,
    model       TEXT NOT NULL,
    base_url    TEXT NOT NULL DEFAULT '',
    api_key     TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL DEFAULT 'main',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    intent_id  INTEGER NOT NULL DEFAULT 0,
    tool       TEXT NOT NULL,
    ok         INTEGER NOT NULL,
    ms         INTEGER NOT NULL,
    decision   TEXT NOT NULL DEFAULT 'allow',
    error      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_runs_task ON tool_runs(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT 'system',
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts DESC);

-- =====================================================================
-- v0.4：Agent 角色配置 / RAG 知识库 / 对话 / 长任务
-- =====================================================================

CREATE TABLE IF NOT EXISTS agents (
    key         TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    role        TEXT NOT NULL,
    prompt      TEXT NOT NULL DEFAULT '',
    tools       TEXT NOT NULL DEFAULT '[]',
    llm_profile TEXT NOT NULL DEFAULT '',
    max_steps   INTEGER NOT NULL DEFAULT 20,
    temperature REAL NOT NULL DEFAULT 0.2,
    enabled     INTEGER NOT NULL DEFAULT 1,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL DEFAULT 'experience',
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    tags       TEXT NOT NULL DEFAULT '[]',
    task_id    TEXT NOT NULL DEFAULT '',
    embedding  BLOB,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_knowledge_kind ON knowledge(kind, created_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
    title, body, tags, content='knowledge', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS knowledge_ai AFTER INSERT ON knowledge BEGIN
    INSERT INTO knowledge_fts(rowid, title, body, tags) VALUES (new.id, new.title, new.body, new.tags);
END;
CREATE TRIGGER IF NOT EXISTS knowledge_ad AFTER DELETE ON knowledge BEGIN
    INSERT INTO knowledge_fts(knowledge_fts, rowid, title, body, tags) VALUES ('delete', old.id, old.title, old.body, old.tags);
END;
CREATE TRIGGER IF NOT EXISTS knowledge_au AFTER UPDATE ON knowledge BEGIN
    INSERT INTO knowledge_fts(knowledge_fts, rowid, title, body, tags) VALUES ('delete', old.id, old.title, old.body, old.tags);
    INSERT INTO knowledge_fts(rowid, title, body, tags) VALUES (new.id, new.title, new.body, new.tags);
END;

CREATE TABLE IF NOT EXISTS chat_sessions (
    id               TEXT PRIMARY KEY,
    task_id          TEXT NOT NULL DEFAULT '',
    finding_id       INTEGER NOT NULL DEFAULT 0,
    mode             TEXT NOT NULL DEFAULT 'chat',
    policy           TEXT NOT NULL DEFAULT '{}',
    parent_session_id TEXT NOT NULL DEFAULT '',
    metadata         TEXT NOT NULL DEFAULT '{}',
    title            TEXT NOT NULL DEFAULT '新对话',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        TEXT NOT NULL,
    role              TEXT NOT NULL,
    content           TEXT NOT NULL,
    tool_calls        TEXT NOT NULL DEFAULT '[]',
    run_id            TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'done',
    citations         TEXT NOT NULL DEFAULT '[]',
    tool_events       TEXT NOT NULL DEFAULT '[]',
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    error             TEXT NOT NULL DEFAULT '',
    meta              TEXT NOT NULL DEFAULT '{}',
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_msg ON chat_messages(session_id, id);

-- v1.0：Chat v2 / Finding Sidecar 的确认式写回与旁路证据。
CREATE TABLE IF NOT EXISTS chat_proposals (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    run_id          TEXT NOT NULL DEFAULT '',
    task_id         TEXT NOT NULL DEFAULT '',
    finding_id      INTEGER NOT NULL DEFAULT 0,
    kind            TEXT NOT NULL,
    payload         TEXT NOT NULL DEFAULT '{}',
    evidence_ids    TEXT NOT NULL DEFAULT '[]',
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TEXT NOT NULL,
    decided_at      TEXT NOT NULL DEFAULT '',
    applied_ref     TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    error           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_chat_prop_session ON chat_proposals(session_id, id);
CREATE INDEX IF NOT EXISTS idx_chat_prop_status ON chat_proposals(status, id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_chat_prop_idem
    ON chat_proposals(session_id, idempotency_key)
    WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS sidecar_evidence (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL,
    run_id           TEXT NOT NULL DEFAULT '',
    task_id          TEXT NOT NULL DEFAULT '',
    finding_id       INTEGER NOT NULL DEFAULT 0,
    call_id          TEXT NOT NULL DEFAULT '',
    tool             TEXT NOT NULL DEFAULT '',
    request_payload  TEXT NOT NULL DEFAULT '{}',
    response_payload TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sidecar_ev_session ON sidecar_evidence(session_id, id);

-- =====================================================================
-- v0.5：公司/范围/约束/情报（补齐 ARTEX 领域工具所需）
-- =====================================================================
CREATE TABLE IF NOT EXISTS companies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    nkey TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS company_scope (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id INTEGER NOT NULL,
    value TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'domain',
    created_at TEXT NOT NULL,
    UNIQUE (company_id, value)
);
CREATE TABLE IF NOT EXISTS task_scope (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    value TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'domain',
    source TEXT NOT NULL DEFAULT 'manual',
    created_at TEXT NOT NULL,
    UNIQUE (task_id, value)
);
CREATE TABLE IF NOT EXISTS task_constraints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'deny',
    pattern TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
-- v0.9：结构化凭据池（借鉴 ARTEX credentials：字段必须可在原文中溯源）
CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    token TEXT NOT NULL DEFAULT '',
    cookie TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    token_expires_at REAL NOT NULL DEFAULT 0,
    token_issued_at REAL NOT NULL DEFAULT 0,
    portal TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    roles TEXT NOT NULL DEFAULT '[]',
    meta TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cred_task ON credentials(task_id, id DESC);

CREATE TABLE IF NOT EXISTS intelligence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    intent_id INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'lead',
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intel_task ON intelligence(task_id, id DESC);

-- v0.6：拦截规则
CREATE TABLE IF NOT EXISTS intercept_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'deny',
    scope TEXT NOT NULL DEFAULT 'global',
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

-- v0.6：流量记录（轻量，供 traffic_* 工具与查询页；mitmproxy 接入后沿用同表）
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL DEFAULT '',
    ts TEXT NOT NULL,
    method TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '/',
    url TEXT NOT NULL,
    status INTEGER NOT NULL DEFAULT 0,
    req_body TEXT NOT NULL DEFAULT '',
    resp_body TEXT NOT NULL DEFAULT '',
    resp_len INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ex_task ON exchanges(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);


-- v0.7: LLM 调用记录（每次模型调用一行，供 /api/llm/records* 与可观测页查询）
CREATE TABLE IF NOT EXISTS llm_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_chars INTEGER NOT NULL DEFAULT 0,
    reply_chars INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    error TEXT NOT NULL DEFAULT '',
    request TEXT NOT NULL DEFAULT '',
    response TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_llmrec_task ON llm_records(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_llmrec_model ON llm_records(model, id DESC);

-- v0.7: 漏洞复测历史
CREATE TABLE IF NOT EXISTS retests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL DEFAULT 'unknown',
    status TEXT NOT NULL DEFAULT 'running',
    evidence TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_retest_finding ON retests(finding_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_retest_status ON retests(status);

-- v0.7: 技能使用计数（load_skill 工具写入）
CREATE TABLE IF NOT EXISTS skill_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_skillusage_name ON skill_usage(name, id DESC);

-- v0.7: 侧问题（side question）事件流
CREATE TABLE IF NOT EXISTS side_questions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    event TEXT NOT NULL DEFAULT 'status',
    payload TEXT NOT NULL DEFAULT '',
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sideq ON side_questions(request_id, id);


-- v0.7: 任务归档（整任务快照，可恢复成新任务）
CREATE TABLE IF NOT EXISTS task_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    items INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_arch_task ON task_archives(task_id, id DESC);


-- docs/263：Engagement Session Log（事件日志，所有投影/目标/工作流的唯一事实源）
CREATE TABLE IF NOT EXISTS engagement_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT 'system',
    payload     TEXT NOT NULL DEFAULT '{}',
    ref         TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engagement_events_task ON engagement_events(task_id, id);


-- docs/359 storage fix：证据事件流 / 投影 / 头部从 settings 大 JSON 拆到独立表。
-- 事件行只追加不原地改写；旧事件轮转到 *_archive（审计链保持完整）；热表有界。
CREATE TABLE IF NOT EXISTS evidence_events (
    task_id    TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    id         TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL,
    ts         TEXT NOT NULL DEFAULT '',
    actor      TEXT NOT NULL DEFAULT 'system',
    ref        TEXT NOT NULL DEFAULT '',
    payload    TEXT NOT NULL DEFAULT '{}',
    dedupe_key TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT NOT NULL DEFAULT '',
    hash       TEXT NOT NULL DEFAULT '',
    body       TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_evidence_events_task_seq ON evidence_events(task_id, seq);
CREATE INDEX IF NOT EXISTS idx_evidence_events_task_kind_seq ON evidence_events(task_id, kind, seq);
CREATE INDEX IF NOT EXISTS idx_evidence_events_task_dedupe ON evidence_events(task_id, dedupe_key);

CREATE TABLE IF NOT EXISTS evidence_event_archive (
    task_id        TEXT NOT NULL,
    seq            INTEGER NOT NULL,
    id             TEXT NOT NULL DEFAULT '',
    kind           TEXT NOT NULL,
    ts             TEXT NOT NULL DEFAULT '',
    actor          TEXT NOT NULL DEFAULT 'system',
    ref            TEXT NOT NULL DEFAULT '',
    payload        TEXT NOT NULL DEFAULT '{}',
    dedupe_key     TEXT NOT NULL DEFAULT '',
    prev_hash      TEXT NOT NULL DEFAULT '',
    hash           TEXT NOT NULL DEFAULT '',
    body           TEXT NOT NULL DEFAULT '',
    archived_at    TEXT NOT NULL DEFAULT '',
    archive_reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_evidence_event_archive_task_seq
    ON evidence_event_archive(task_id, seq);
CREATE INDEX IF NOT EXISTS idx_evidence_event_archive_task_kind_seq
    ON evidence_event_archive(task_id, kind, seq);
CREATE INDEX IF NOT EXISTS idx_evidence_event_archive_task_dedupe
    ON evidence_event_archive(task_id, dedupe_key);

CREATE TABLE IF NOT EXISTS evidence_event_heads (
    task_id                 TEXT PRIMARY KEY,
    schema                  INTEGER NOT NULL DEFAULT 1,
    seq                     INTEGER NOT NULL DEFAULT 0,
    event_count             INTEGER NOT NULL DEFAULT 0,
    first_seq               INTEGER NOT NULL DEFAULT 0,
    last_seq                INTEGER NOT NULL DEFAULT 0,
    updated_at              TEXT NOT NULL DEFAULT '',
    head_hash               TEXT NOT NULL DEFAULT '',
    archived_count          INTEGER NOT NULL DEFAULT 0,
    archived_through_seq    INTEGER NOT NULL DEFAULT 0,
    storage                 TEXT NOT NULL DEFAULT 'sqlite',
    migrated_from_settings  INTEGER NOT NULL DEFAULT 0,
    migrated_at             TEXT NOT NULL DEFAULT '',
    compacted_at            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS evidence_event_projections (
    task_id      TEXT NOT NULL,
    view         TEXT NOT NULL,
    source_seq   INTEGER NOT NULL DEFAULT 0,
    generated_at TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL DEFAULT '{}',
    updated_at   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (task_id, view)
);
CREATE INDEX IF NOT EXISTS idx_evidence_event_projections_view
    ON evidence_event_projections(view, task_id);

CREATE TABLE IF NOT EXISTS evidence_event_planner_buffers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id      TEXT NOT NULL,
    source_seq   INTEGER NOT NULL DEFAULT 0,
    generated_at TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_evidence_event_planner_buffers_task
    ON evidence_event_planner_buffers(task_id, id DESC);
