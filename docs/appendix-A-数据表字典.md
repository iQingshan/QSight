# 附录 A · 数据表字典

> 来源：上游 `db/schema.sql`（自动生成，勿手工编辑）。QSight v0.1 的 SQLite 子集见 `qsight/db/schema.sql`，
> 字段命名与本文保持一致，便于后续平滑迁移到 PostgreSQL。

共 **63** 张表。

| # | 表 | 字段数 | 索引数 |
| --- | --- | --- | --- |
| 1 | `activity` | 16 | 7 |
| 2 | `agent_prompt_vars` | 6 | 0 |
| 3 | `agent_prompts` | 7 | 0 |
| 4 | `agent_skill_visibility` | 4 | 1 |
| 5 | `agent_triggers` | 19 | 1 |
| 6 | `agent_visibility` | 6 | 1 |
| 7 | `agents` | 22 | 1 |
| 8 | `api_token_tasks` | 3 | 1 |
| 9 | `api_tokens` | 12 | 0 |
| 10 | `asset_intercept_rules` | 10 | 1 |
| 11 | `assets` | 35 | 20 |
| 12 | `companies` | 6 | 1 |
| 13 | `company_scope` | 12 | 5 |
| 14 | `conversation_activities` | 14 | 2 |
| 15 | `conversations` | 7 | 2 |
| 16 | `exploration_anchors` | 2 | 1 |
| 17 | `exploration_edges` | 5 | 2 |
| 18 | `exploration_nodes` | 20 | 2 |
| 19 | `explorations` | 6 | 0 |
| 20 | `finding_case_blocks` | 3 | 0 |
| 21 | `finding_case_events` | 7 | 0 |
| 22 | `finding_case_members` | 3 | 1 |
| 23 | `finding_case_review_runs` | 4 | 1 |
| 24 | `finding_case_suggestion_members` | 2 | 1 |
| 25 | `finding_case_suggestions` | 8 | 0 |
| 26 | `finding_cases` | 12 | 0 |
| 27 | `finding_retests` | 13 | 2 |
| 28 | `finding_traffic_bindings` | 7 | 2 |
| 29 | `findings` | 15 | 4 |
| 30 | `intercept_pending` | 11 | 4 |
| 31 | `intercept_rules` | 14 | 0 |
| 32 | `llm_profile_health` | 6 | 0 |
| 33 | `llm_profiles` | 28 | 1 |
| 34 | `main_sessions` | 3 | 0 |
| 35 | `mcp_audit_log` | 10 | 0 |
| 36 | `mcp_servers` | 11 | 0 |
| 37 | `mcp_tools_cache` | 6 | 0 |
| 38 | `notification_channels` | 10 | 0 |
| 39 | `notification_deliveries` | 10 | 4 |
| 40 | `notification_events` | 6 | 1 |
| 41 | `scheduler_state` | 2 | 0 |
| 42 | `server_logs` | 5 | 1 |
| 43 | `settings` | 3 | 0 |
| 44 | `side_question_requests` | 14 | 2 |
| 45 | `side_question_sessions` | 12 | 5 |
| 46 | `skill_usage` | 10 | 2 |
| 47 | `task_archives` | 26 | 3 |
| 48 | `task_asset_links` | 7 | 2 |
| 49 | `task_categories` | 5 | 1 |
| 50 | `task_constraints` | 7 | 1 |
| 51 | `task_intelligence` | 14 | 2 |
| 52 | `task_intercept_rules` | 11 | 1 |
| 53 | `task_llm_profiles` | 8 | 2 |
| 54 | `task_relations` | 3 | 1 |
| 55 | `task_schedule_history` | 7 | 1 |
| 56 | `task_schedule_tasks` | 4 | 1 |
| 57 | `task_schedules` | 18 | 1 |
| 58 | `task_scope` | 10 | 4 |
| 59 | `task_templates` | 11 | 1 |
| 60 | `tasks` | 38 | 7 |
| 61 | `tool_usage` | 8 | 2 |
| 62 | `tools` | 10 | 0 |
| 63 | `traffic_evidence_snapshots` | 15 | 0 |

## `activity`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `exploration_id` | `BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE` |
| `node_id` | `BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL` |
| `worker` | `TEXT` |
| `kind` | `TEXT` |
| `tool` | `TEXT` |
| `tool_use_id` | `TEXT` |
| `is_error` | `BOOLEAN NOT NULL DEFAULT false` |
| `summary` | `TEXT` |
| `detail` | `TEXT` |
| `metadata` | `JSONB NOT NULL DEFAULT '{}'` |
| `input_tokens` | `INTEGER` |
| `output_tokens` | `INTEGER` |
| `cache_read_tokens` | `INTEGER` |
| `cache_write_tokens` | `INTEGER` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_act_node ON activity(exploration_id, node_id, id);`
- `CREATE INDEX IF NOT EXISTS idx_act_since ON activity(exploration_id, id);`
- `CREATE INDEX IF NOT EXISTS idx_act_tool_call ON activity(exploration_id, tool_use_id, id) WHERE kind IN ('tool_use', 'tool_result');`
- `CREATE INDEX IF NOT EXISTS idx_act_worker ON activity(exploration_id, worker, id);`
- `CREATE INDEX IF NOT EXISTS idx_act_main_seg ON activity(exploration_id, main_seg, id) WHERE worker='mainagent';`
- `CREATE INDEX IF NOT EXISTS idx_act_result_usage ON activity(exploration_id) INCLUDE (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens) WHERE kind='result';`
- `CREATE INDEX IF NOT EXISTS idx_act_latest ON activity(exploration_id, created_at DESC);`

## `agent_prompt_vars`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `agent_id` | `BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE` |
| `var_name` | `TEXT NOT NULL` |
| `description` | `TEXT` |
| `example` | `TEXT` |
| `source` | `TEXT NOT NULL CHECK (source IN ('exploration','runtime','distilled'))` |
| — | `UNIQUE (agent_id, var_name)` |

## `agent_prompts`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `agent_id` | `BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE` |
| `version` | `INT NOT NULL` |
| `template_text` | `TEXT NOT NULL` |
| `note` | `TEXT` |
| `updated_by` | `TEXT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `UNIQUE (agent_id, version)` |

## `agent_skill_visibility`

| 字段 | 类型 / 约束 |
| --- | --- |
| `agent_id` | `BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE` |
| `skill_name` | `TEXT   NOT NULL` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (agent_id, skill_name)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_askv_skill ON agent_skill_visibility(skill_name);`

## `agent_triggers`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `agent_key` | `TEXT NOT NULL` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `interval_sec` | `INTEGER NOT NULL DEFAULT 0` |
| `on_finding` | `BOOLEAN NOT NULL DEFAULT false` |
| `on_goal_met` | `BOOLEAN NOT NULL DEFAULT false` |
| `on_task_timeout` | `BOOLEAN NOT NULL DEFAULT false` |
| `on_tool_call` | `BOOLEAN NOT NULL DEFAULT false` |
| `on_task_create` | `BOOLEAN NOT NULL DEFAULT false` |
| `interval_message` | `TEXT NOT NULL DEFAULT ''` |
| `finding_message` | `TEXT NOT NULL DEFAULT ''` |
| `goal_message` | `TEXT NOT NULL DEFAULT ''` |
| `task_timeout_message` | `TEXT NOT NULL DEFAULT ''` |
| `tool_call_message` | `TEXT NOT NULL DEFAULT ''` |
| `task_create_message` | `TEXT NOT NULL DEFAULT ''` |
| `tool_names` | `TEXT NOT NULL DEFAULT ''` |
| `last_fire` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_agent_triggers_agent ON agent_triggers(agent_key);`

## `agent_visibility`

| 字段 | 类型 / 约束 |
| --- | --- |
| `agent_id` | `BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE` |
| `resource_kind` | `TEXT   NOT NULL CHECK (resource_kind IN ('mcp'))` |
| `resource_id` | `BIGINT NOT NULL` |
| `mcp_tool_name` | `TEXT   NOT NULL DEFAULT ''` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (agent_id, resource_kind, resource_id, mcp_tool_name)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_vis_resource ON agent_visibility(resource_kind, resource_id);`

## `agents`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `key` | `TEXT NOT NULL UNIQUE CHECK (key ~ '^[a-z][a-z0-9_]*$')` |
| `name` | `TEXT NOT NULL` |
| `description` | `TEXT` |
| `role` | `TEXT NOT NULL` |
| `builtin` | `BOOLEAN NOT NULL DEFAULT true` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `llm_profile_id` | `BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL` |
| `current_prompt_id` | `BIGINT` |
| `max_turns` | `INTEGER NOT NULL DEFAULT 0` |
| `run_seconds` | `INTEGER NOT NULL DEFAULT 1200` |
| `web_search` | `BOOLEAN NOT NULL DEFAULT false` |
| `interactive_shell` | `BOOLEAN NOT NULL DEFAULT false` |
| `wrapup_prompt` | `TEXT NOT NULL DEFAULT ''` |
| `wrapup_max_turns` | `INTEGER NOT NULL DEFAULT 0` |
| `task_timeout_wrapup_prompt` | `TEXT NOT NULL DEFAULT ''` |
| `task_timeout_wrapup_max_turns` | `INTEGER NOT NULL DEFAULT 0` |
| `trigger_run_mode` | `TEXT    NOT NULL DEFAULT 'serial'  CHECK (trigger_run_mode IN ('serial','parallel'))` |
| `trigger_merge_mode` | `TEXT    NOT NULL DEFAULT 'all' CHECK (trigger_merge_mode IN ('by_task','all','none'))` |
| `trigger_max_parallel` | `INTEGER NOT NULL DEFAULT 5` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `CONSTRAINT agents_role_ck CHECK (role IN ('goals','main','planner','worker','assistant'))` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_agents_llm_profile ON agents(llm_profile_id) WHERE llm_profile_id IS NOT NULL;`

## `api_token_tasks`

| 字段 | 类型 / 约束 |
| --- | --- |
| `token_id` | `BIGINT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE` |
| `task_id` | `BIGINT NOT NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (token_id, task_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_api_token_tasks_recent ON api_token_tasks(token_id, created_at DESC);`

## `api_tokens`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `token_hash` | `TEXT NOT NULL UNIQUE` |
| `token_prefix` | `TEXT NOT NULL` |
| `scopes` | `JSONB NOT NULL DEFAULT '[]'` |
| `company_ids` | `JSONB NOT NULL DEFAULT '[]'` |
| `max_active_tasks` | `INTEGER NOT NULL DEFAULT 0` |
| `max_tasks_per_hour` | `INTEGER NOT NULL DEFAULT 0` |
| `expires_at` | `TIMESTAMPTZ` |
| `last_used_at` | `TIMESTAMPTZ` |
| `revoked_at` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `asset_intercept_rules`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `kind` | `TEXT NOT NULL CHECK (kind IN (` |
| `'exact_domain',` | `'exact_ip', 'exact_url'` |
| `'fuzzy_domain',` | `'fuzzy_ip', 'fuzzy_url'` |
| `pattern` | `TEXT NOT NULL` |
| `note` | `TEXT NOT NULL DEFAULT ''` |
| `builtin` | `BOOLEAN NOT NULL DEFAULT false` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_asset_intercept_enabled ON asset_intercept_rules(enabled);`

## `assets`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `type` | `TEXT NOT NULL CHECK (type IN (` |
| `company_id` | `BIGINT REFERENCES companies(id) ON DELETE SET NULL` |
| `company_source` | `TEXT NOT NULL DEFAULT 'explicit'` |
| — | `CHECK (company_source IN ('explicit','scope'))` |
| `task_ids` | `BIGINT[] NOT NULL DEFAULT '{}'` |
| `domain` | `TEXT` |
| `root_domain` | `TEXT` |
| `ip` | `TEXT` |
| `c_segment` | `CIDR` |
| `port` | `INTEGER CHECK (port BETWEEN 1 AND 65535)` |
| `icp` | `TEXT` |
| `bound_domains` | `TEXT[]  NOT NULL DEFAULT '{}'` |
| `open_ports` | `JSONB[] NOT NULL DEFAULT '{}'` |
| `record_type` | `TEXT` |
| `record_value` | `TEXT[]` |
| `bundle_id` | `TEXT` |
| `app_name` | `TEXT` |
| `category` | `TEXT` |
| `app_description` | `TEXT` |
| `app_icp` | `TEXT` |
| `url` | `TEXT` |
| `service_type` | `TEXT CHECK (service_type IN ('http','other'))` |
| `service_name` | `TEXT` |
| `favicon_mmh3` | `TEXT` |
| `status_code` | `INTEGER` |
| `content_length` | `BIGINT` |
| `page_title` | `TEXT` |
| `technologies` | `TEXT[]  NOT NULL DEFAULT '{}'` |
| `auth` | `JSONB[] NOT NULL DEFAULT '{}'` |
| `method` | `TEXT` |
| `params` | `JSONB[] NOT NULL DEFAULT '{}'` |
| `extra` | `JSONB   NOT NULL DEFAULT '{}'` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `last_seen` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_root_domain ON assets(domain) WHERE type = 'root_domain';`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_ip ON assets(ip) WHERE type = 'ip';`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_subdomain ON assets(domain, COALESCE(record_type,'')) WHERE type = 'subdomain';`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_bundle ON assets(bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL;`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_name ON assets(app_name) WHERE type = 'app' AND bundle_id IS NULL;`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_http ON assets(url) WHERE type = 'service' AND service_type = 'http';`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_other ON assets(COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other';`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_endpoint ON assets(url, method) WHERE type = 'endpoint';`
- `CREATE INDEX IF NOT EXISTS idx_av2_company ON assets(company_id) WHERE company_id IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_av2_company_type ON assets(company_id, type) WHERE company_id IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_av2_task_ids ON assets USING GIN(task_ids);`
- `CREATE INDEX IF NOT EXISTS idx_av2_domain ON assets(domain) WHERE domain IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_av2_root_domain ON assets(root_domain) WHERE root_domain IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_av2_ip ON assets(ip) WHERE ip IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_av2_c_segment ON assets USING GIST(c_segment inet_ops) WHERE c_segment IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_av2_technologies ON assets USING GIN(technologies) WHERE type = 'service';`
- `CREATE INDEX IF NOT EXISTS idx_av2_bound_domains ON assets USING GIN(bound_domains) WHERE type = 'ip';`
- `CREATE INDEX IF NOT EXISTS idx_av2_open_ports ON assets USING GIN(open_ports) WHERE type = 'ip';`
- `CREATE INDEX IF NOT EXISTS idx_av2_last_seen ON assets(last_seen DESC);`
- `CREATE INDEX IF NOT EXISTS idx_av2_type_seen ON assets(type, last_seen DESC);`

## `companies`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `nkey` | `TEXT NOT NULL UNIQUE` |
| `logo` | `TEXT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_companies_nkey ON companies(nkey);`

## `company_scope`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `company_id` | `BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE` |
| `kind` | `TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr','icp','keyword'))` |
| `domain` | `TEXT` |
| `net` | `CIDR` |
| `value` | `TEXT` |
| `raw` | `TEXT NOT NULL` |
| `reason` | `TEXT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `CONSTRAINT uq_sv2_domain UNIQUE (company_id, domain)` |
| — | `CONSTRAINT uq_sv2_net    UNIQUE (company_id, net)` |
| — | `CONSTRAINT ck_company_scope_payload CHECK (` |
| `(kind` | `= 'domain' AND domain IS NOT NULL AND net IS NULL AND value IS NULL)` |
| `OR` | `(kind IN ('ip','cidr') AND domain IS NULL AND net IS NOT NULL AND value IS NULL)` |
| `OR` | `(kind IN ('icp','keyword') AND domain IS NULL AND net IS NULL AND value IS NOT NULL)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_sv2_domain ON company_scope(domain) WHERE kind = 'domain';`
- `CREATE INDEX IF NOT EXISTS idx_sv2_net ON company_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');`
- `CREATE UNIQUE INDEX IF NOT EXISTS uq_sv2_value ON company_scope(company_id, kind, value) WHERE kind IN ('icp','keyword');`
- `CREATE INDEX IF NOT EXISTS idx_sv2_icp ON company_scope(value) WHERE kind = 'icp';`
- `CREATE INDEX IF NOT EXISTS idx_sv2_company ON company_scope(company_id);`

## `conversation_activities`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `conversation_id` | `BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE` |
| `worker` | `TEXT` |
| `kind` | `TEXT` |
| `tool` | `TEXT` |
| `tool_use_id` | `TEXT` |
| `is_error` | `BOOLEAN NOT NULL DEFAULT false` |
| `summary` | `TEXT` |
| `detail` | `TEXT` |
| `input_tokens` | `INTEGER` |
| `output_tokens` | `INTEGER` |
| `cache_read_tokens` | `INTEGER` |
| `cache_write_tokens` | `INTEGER` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_conv_act ON conversation_activities(conversation_id, id);`
- `CREATE INDEX IF NOT EXISTS idx_conv_act_tool_call ON conversation_activities(conversation_id, tool_use_id, id) WHERE kind IN ('tool_use', 'tool_result');`

## `conversations`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `agent_key` | `TEXT NOT NULL` |
| `title` | `TEXT NOT NULL DEFAULT ''` |
| `llm_profile_id` | `BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL` |
| `pinned_at` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_conversations_llm_profile ON conversations(llm_profile_id) WHERE llm_profile_id IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_conversations_pinned ON conversations(pinned_at DESC) WHERE pinned_at IS NOT NULL;`

## `exploration_anchors`

| 字段 | 类型 / 约束 |
| --- | --- |
| `node_id` | `BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE` |
| `asset_id` | `BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE` |
| — | `PRIMARY KEY (node_id, asset_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_anchor_asset ON exploration_anchors(asset_id);`

## `exploration_edges`

| 字段 | 类型 / 约束 |
| --- | --- |
| `exploration_id` | `BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE` |
| `src_id` | `BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE` |
| `dst_id` | `BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE` |
| `rel` | `TEXT NOT NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (exploration_id, src_id, rel, dst_id)` |
| — | `CONSTRAINT ck_edge_noself CHECK (src_id <> dst_id)` |
| — | `CONSTRAINT ck_edge_rel CHECK (rel IN ('spawns','derived_from','yields','proves','covers'))` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_expedges_src ON exploration_edges(src_id, rel);`
- `CREATE INDEX IF NOT EXISTS idx_expedges_dst ON exploration_edges(dst_id, rel);`

## `exploration_nodes`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `exploration_id` | `BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE` |
| `kind` | `TEXT NOT NULL` |
| `payload` | `JSONB NOT NULL DEFAULT '{}'` |
| `priority` | `INT  NOT NULL DEFAULT 0` |
| `state` | `TEXT NOT NULL DEFAULT 'open'` |
| `origin` | `TEXT` |
| `owner` | `TEXT` |
| `blocked_reason` | `TEXT` |
| `delete_reason` | `TEXT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `completed_at` | `TIMESTAMPTZ` |
| — | `CONSTRAINT ck_node_kind CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest'))` |
| — | `CONSTRAINT ck_node_state CHECK (` |
| `(kind='begin'` | `AND state IN ('open')) OR` |
| `(kind='intent'` | `AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR` |
| `(kind='goal'` | `AND state IN ('open','met','abandoned')) OR` |
| `(kind='fact'` | `AND state IN ('confirmed','dismissed','origin')) OR` |
| `(kind='finding'` | `AND state IN ('confirmed','dismissed')) OR` |
| `(kind='hint'` | `AND state IN ('active','consumed')) OR` |
| `(kind='digest'` | `AND state IN ('active','superseded'))` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_expnodes_part ON exploration_nodes(exploration_id, kind);`
- `CREATE INDEX IF NOT EXISTS idx_expnodes_frontier ON exploration_nodes(exploration_id, priority DESC) WHERE kind='intent' AND state='open';`

## `explorations`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `description` | `TEXT` |
| `goal` | `TEXT NOT NULL` |
| `status` | `TEXT NOT NULL DEFAULT 'open'` |
| — | `CHECK (status IN ('open','achieved','failed'))` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `finding_case_blocks`

| 字段 | 类型 / 约束 |
| --- | --- |
| `left_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| `right_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| `reason` | `TEXT NOT NULL` |
| — | `PRIMARY KEY(left_id,right_id), CHECK(left_id < right_id)` |

## `finding_case_events`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `case_id` | `BIGINT NOT NULL REFERENCES finding_cases(id)` |
| `action` | `TEXT NOT NULL` |
| `actor` | `TEXT NOT NULL` |
| `reason` | `TEXT NOT NULL` |
| `finding_ids` | `JSONB NOT NULL DEFAULT '[]'` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `finding_case_members`

| 字段 | 类型 / 约束 |
| --- | --- |
| `finding_id` | `BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE` |
| `case_id` | `BIGINT NOT NULL REFERENCES finding_cases(id)` |
| `joined_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_finding_case_members_case ON finding_case_members(case_id);`

## `finding_case_review_runs`

| 字段 | 类型 / 约束 |
| --- | --- |
| `conversation_id` | `BIGINT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE` |
| `task_id` | `BIGINT REFERENCES tasks(id) ON DELETE SET NULL` |
| `state` | `TEXT NOT NULL DEFAULT 'queued'` |
| `error` | `TEXT NOT NULL DEFAULT ''` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_finding_case_reviews_active_task ON finding_case_review_runs(task_id) WHERE state IN ('queued','running');`

## `finding_case_suggestion_members`

| 字段 | 类型 / 约束 |
| --- | --- |
| `suggestion_id` | `BIGINT NOT NULL REFERENCES finding_case_suggestions(id) ON DELETE CASCADE` |
| `finding_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| — | `PRIMARY KEY (suggestion_id, finding_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_finding_case_suggestion_members_finding ON finding_case_suggestion_members(finding_id);`

## `finding_case_suggestions`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `left_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| `right_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| `title` | `TEXT NOT NULL` |
| `reason` | `TEXT NOT NULL` |
| `state` | `TEXT NOT NULL DEFAULT 'pending'` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `UNIQUE(left_id,right_id)` |
| — | `CHECK(left_id < right_id)` |

## `finding_cases`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT REFERENCES tasks(id) ON DELETE SET NULL` |
| `origin_task_id` | `BIGINT NOT NULL` |
| `title` | `TEXT NOT NULL` |
| `reason` | `TEXT NOT NULL` |
| `severity` | `TEXT NOT NULL DEFAULT ''` |
| `severity_reason` | `TEXT NOT NULL DEFAULT ''` |
| `report` | `TEXT NOT NULL DEFAULT ''` |
| `version` | `BIGINT NOT NULL DEFAULT 1` |
| `report_version` | `BIGINT NOT NULL DEFAULT 0` |
| `active` | `BOOLEAN NOT NULL DEFAULT true` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `finding_retests`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `finding_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| `conversation_id` | `BIGINT UNIQUE REFERENCES conversations(id) ON DELETE SET NULL` |
| `status` | `TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','stopped'))` |
| `verdict` | `TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','reproduced','fixed','inconclusive'))` |
| `notes` | `TEXT NOT NULL DEFAULT ''` |
| `snapshot` | `JSONB NOT NULL` |
| `summary` | `TEXT NOT NULL DEFAULT ''` |
| `evidence` | `TEXT NOT NULL DEFAULT ''` |
| `error` | `TEXT NOT NULL DEFAULT ''` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `started_at` | `TIMESTAMPTZ` |
| `finished_at` | `TIMESTAMPTZ` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_finding_retests_history ON finding_retests(finding_id, id DESC);`
- `CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_retests_active ON finding_retests(finding_id) WHERE status IN ('pending','running');`

## `finding_traffic_bindings`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `finding_id` | `BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE` |
| `snapshot_id` | `TEXT NOT NULL REFERENCES traffic_evidence_snapshots(id)` |
| `role` | `TEXT NOT NULL DEFAULT 'supporting'` |
| `note` | `TEXT NOT NULL DEFAULT ''` |
| `position` | `INTEGER NOT NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `UNIQUE(finding_id, snapshot_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_finding_traffic_order ON finding_traffic_bindings(finding_id, position, id);`
- `CREATE INDEX IF NOT EXISTS idx_finding_traffic_snapshot ON finding_traffic_bindings(snapshot_id);`

## `findings`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT REFERENCES tasks(id) ON DELETE SET NULL` |
| `node_id` | `BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL` |
| `vulnclass` | `TEXT NOT NULL DEFAULT ''` |
| `name` | `TEXT NOT NULL DEFAULT ''` |
| `severity` | `TEXT NOT NULL DEFAULT ''` |
| `summary` | `TEXT NOT NULL DEFAULT ''` |
| `evidence` | `TEXT NOT NULL DEFAULT ''` |
| `worker` | `TEXT NOT NULL DEFAULT ''` |
| `asset_ids` | `JSONB NOT NULL DEFAULT '[]'` |
| `status` | `TEXT NOT NULL DEFAULT 'pending'` |
| `report` | `TEXT NOT NULL DEFAULT ''` |
| `report_conversation_id` | `BIGINT REFERENCES conversations(id) ON DELETE SET NULL` |
| `remark` | `TEXT NOT NULL DEFAULT ''` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id, created_at DESC);`
- `CREATE INDEX IF NOT EXISTS idx_findings_time ON findings(created_at DESC);`
- `CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status, created_at DESC);`
- `CREATE INDEX IF NOT EXISTS idx_findings_asset_ids ON findings USING GIN(asset_ids jsonb_path_ops);`

## `intercept_pending`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `rule_id` | `BIGINT REFERENCES intercept_rules(id) ON DELETE SET NULL` |
| `conversation_id` | `BIGINT REFERENCES conversations(id) ON DELETE CASCADE` |
| `task_id` | `TEXT` |
| `agent_name` | `TEXT NOT NULL DEFAULT ''` |
| `tool_name` | `TEXT NOT NULL` |
| `tool_input` | `JSONB NOT NULL DEFAULT '{}'` |
| `status` | `TEXT NOT NULL DEFAULT 'pending'` |
| — | `CHECK (status IN ('pending', 'allowed', 'denied', 'timeout'))` |
| `reason` | `TEXT NOT NULL DEFAULT ''` |
| `decided_at` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_intercept_pending_status ON intercept_pending(status, created_at DESC);`
- `CREATE INDEX IF NOT EXISTS idx_intercept_pending_task ON intercept_pending(task_id, created_at DESC);`
- `CREATE INDEX IF NOT EXISTS idx_intercept_pending_created ON intercept_pending(created_at DESC);`
- `CREATE INDEX IF NOT EXISTS idx_intercept_pending_pending_task ON intercept_pending(task_id, created_at DESC) INCLUDE (agent_name) WHERE status = 'pending';`

## `intercept_rules`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `priority` | `INTEGER NOT NULL DEFAULT 0` |
| `match_target` | `TEXT NOT NULL CHECK (match_target IN ('tool_name', 'tool_input'))` |
| `match_type` | `TEXT NOT NULL CHECK (match_type IN ('string', 'regex'))` |
| `pattern` | `TEXT NOT NULL` |
| `action` | `TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'ask'))` |
| `message` | `TEXT NOT NULL DEFAULT ''` |
| `timeout_enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `timeout_seconds` | `INTEGER NOT NULL DEFAULT 60` |
| `timeout_action` | `TEXT    NOT NULL DEFAULT 'deny'` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |

## `llm_profile_health`

| 字段 | 类型 / 约束 |
| --- | --- |
| `profile_id` | `BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE` |
| `fails` | `INTEGER NOT NULL DEFAULT 0` |
| `trips` | `INTEGER NOT NULL DEFAULT 0` |
| `open_until` | `TIMESTAMPTZ` |
| `last_error` | `TEXT NOT NULL DEFAULT ''` |
| `last_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `llm_profiles`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL UNIQUE` |
| `format` | `TEXT NOT NULL CHECK (format IN ('openai','anthropic','openai-responses','gemini','jev'))` |
| `base_url` | `TEXT` |
| `proxy` | `TEXT` |
| `model` | `TEXT NOT NULL` |
| `api_key` | `TEXT` |
| `api_key_hint` | `TEXT` |
| `rate_per_second` | `DOUBLE PRECISION NOT NULL DEFAULT 0` |
| `rate_per_minute` | `DOUBLE PRECISION NOT NULL DEFAULT 0` |
| `context_window_k` | `INTEGER NOT NULL DEFAULT 0` |
| `reasoning_effort` | `TEXT NOT NULL DEFAULT ''` |
| `thinking_type` | `TEXT NOT NULL DEFAULT ''` |
| `is_default` | `BOOLEAN NOT NULL DEFAULT false` |
| `priority` | `INTEGER NOT NULL DEFAULT 0` |
| `pool_exclude` | `BOOLEAN NOT NULL DEFAULT false` |
| `streaming` | `BOOLEAN NOT NULL DEFAULT true` |
| `max_tokens` | `INTEGER NOT NULL DEFAULT 0` |
| `max_tokens_field` | `TEXT NOT NULL DEFAULT ''` |
| `session_header_key` | `TEXT NOT NULL DEFAULT ''` |
| `retry_connect_attempts` | `INTEGER NOT NULL DEFAULT 0` |
| `retry_connect_interval_ms` | `INTEGER NOT NULL DEFAULT 0` |
| `retry_empty_attempts` | `INTEGER NOT NULL DEFAULT 0` |
| `retry_empty_interval_ms` | `INTEGER NOT NULL DEFAULT 0` |
| `retry_stream_attempts` | `INTEGER NOT NULL DEFAULT 0` |
| `retry_stream_interval_ms` | `INTEGER NOT NULL DEFAULT 0` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_one_default ON llm_profiles(is_default) WHERE is_default;`

## `main_sessions`

| 字段 | 类型 / 约束 |
| --- | --- |
| `exploration_id` | `BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE` |
| `seq` | `INTEGER NOT NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (exploration_id, seq)` |

## `mcp_audit_log`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `token_id` | `BIGINT NOT NULL` |
| `token_name` | `TEXT NOT NULL DEFAULT ''` |
| `tool` | `TEXT NOT NULL` |
| `args` | `TEXT NOT NULL DEFAULT ''` |
| `ok` | `BOOLEAN NOT NULL` |
| `result` | `TEXT NOT NULL DEFAULT ''` |
| `remote_addr` | `TEXT NOT NULL DEFAULT ''` |
| `duration_ms` | `BIGINT NOT NULL DEFAULT 0` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `mcp_servers`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL UNIQUE` |
| `transport` | `TEXT NOT NULL CHECK (transport IN ('stdio','http','sse'))` |
| `command` | `TEXT` |
| `args` | `JSONB NOT NULL DEFAULT '[]'` |
| `env` | `JSONB NOT NULL DEFAULT '{}'` |
| `url` | `TEXT` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `insecure` | `BOOLEAN NOT NULL DEFAULT false` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `mcp_tools_cache`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `server_id` | `BIGINT NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE` |
| `tool_name` | `TEXT NOT NULL` |
| `description` | `TEXT` |
| `schema` | `JSONB` |
| `discovered_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `UNIQUE (server_id, tool_name)` |

## `notification_channels`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `kind` | `TEXT NOT NULL` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `config` | `JSONB NOT NULL DEFAULT '{}'` |
| `mode` | `TEXT NOT NULL DEFAULT 'realtime'` |
| `filter` | `JSONB NOT NULL DEFAULT '{}'` |
| `rate_per_min` | `INTEGER NOT NULL DEFAULT 20` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `notification_deliveries`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `event_id` | `BIGINT NOT NULL REFERENCES notification_events(id) ON DELETE CASCADE` |
| `channel_id` | `BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE` |
| `state` | `TEXT NOT NULL DEFAULT 'pending'` |
| `attempts` | `INTEGER NOT NULL DEFAULT 0` |
| `next_attempt_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `last_error` | `TEXT NOT NULL DEFAULT ''` |
| `batch_id` | `BIGINT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `sent_at` | `TIMESTAMPTZ` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due ON notification_deliveries(next_attempt_at) WHERE state='pending';`
- `CREATE INDEX IF NOT EXISTS idx_notification_deliveries_history ON notification_deliveries(id DESC);`
- `CREATE INDEX IF NOT EXISTS idx_notification_deliveries_batch ON notification_deliveries(batch_id) WHERE batch_id IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel ON notification_deliveries(channel_id, id DESC);`

## `notification_events`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `kind` | `TEXT NOT NULL` |
| `finding_id` | `BIGINT NOT NULL` |
| `snapshot` | `JSONB NOT NULL` |
| `fanned_out` | `BOOLEAN NOT NULL DEFAULT false` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_notification_events_pending ON notification_events(id) WHERE NOT fanned_out;`

## `scheduler_state`

| 字段 | 类型 / 约束 |
| --- | --- |
| `key` | `TEXT PRIMARY KEY` |
| `value` | `TEXT NOT NULL DEFAULT ''` |

## `server_logs`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `level` | `TEXT NOT NULL DEFAULT 'info'` |
| `tag` | `TEXT NOT NULL DEFAULT ''` |
| `text` | `TEXT NOT NULL DEFAULT ''` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_server_logs_id ON server_logs(id DESC);`

## `settings`

| 字段 | 类型 / 约束 |
| --- | --- |
| `key` | `TEXT PRIMARY KEY` |
| `value` | `TEXT NOT NULL` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `side_question_requests`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `ordinal` | `BIGSERIAL UNIQUE` |
| `session_key` | `TEXT NOT NULL REFERENCES side_question_sessions(session_key) ON DELETE CASCADE` |
| `generation` | `BIGINT NOT NULL` |
| `client_id` | `TEXT NOT NULL` |
| `question` | `TEXT NOT NULL` |
| `answer` | `TEXT NOT NULL DEFAULT ''` |
| `status` | `TEXT NOT NULL CHECK(status IN ('running','completed','failed','cancelled','interrupted'))` |
| `error` | `TEXT NOT NULL DEFAULT ''` |
| `model` | `JSONB NOT NULL` |
| `snapshot_at` | `TIMESTAMPTZ NOT NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `sequence` | `BIGINT NOT NULL DEFAULT 0` |
| `usage` | `JSONB NOT NULL DEFAULT '{}'` |
| — | `UNIQUE(session_key,generation,client_id)` |

**索引**

- `CREATE UNIQUE INDEX IF NOT EXISTS idx_side_request_running ON side_question_requests(session_key) WHERE status='running';`
- `CREATE INDEX IF NOT EXISTS idx_side_requests_history ON side_question_requests(session_key,ordinal DESC);`

## `side_question_sessions`

| 字段 | 类型 / 约束 |
| --- | --- |
| `session_key` | `TEXT PRIMARY KEY` |
| `conversation_id` | `BIGINT REFERENCES conversations(id) ON DELETE CASCADE` |
| `task_id` | `BIGINT REFERENCES tasks(id) ON DELETE CASCADE` |
| `exploration_id` | `BIGINT REFERENCES explorations(id) ON DELETE CASCADE` |
| `intent_id` | `BIGINT REFERENCES exploration_nodes(id) ON DELETE CASCADE` |
| `approval_id` | `BIGINT REFERENCES intercept_pending(id) ON DELETE CASCADE` |
| `run_id` | `BIGINT NOT NULL` |
| `version` | `BIGINT NOT NULL` |
| `snapshot` | `JSONB NOT NULL` |
| `generation` | `BIGINT NOT NULL DEFAULT 0` |
| — | `CHECK (approval_id IS NOT NULL OR` |
| `(conversation_id` | `IS NOT NULL AND task_id IS NULL AND exploration_id IS NULL AND intent_id IS NULL)` |
| `OR` | `(conversation_id IS NULL AND task_id IS NOT NULL AND exploration_id IS NOT NULL))` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_side_sessions_conv ON side_question_sessions(conversation_id);`
- `CREATE INDEX IF NOT EXISTS idx_side_sessions_task ON side_question_sessions(task_id);`
- `CREATE INDEX IF NOT EXISTS idx_side_sessions_exp ON side_question_sessions(exploration_id);`
- `CREATE INDEX IF NOT EXISTS idx_side_sessions_intent ON side_question_sessions(intent_id);`
- `CREATE INDEX IF NOT EXISTS idx_side_sessions_approval ON side_question_sessions(approval_id);`

## `skill_usage`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `ts` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `skill` | `TEXT NOT NULL` |
| `agent_key` | `TEXT` |
| `task_id` | `BIGINT` |
| `exploration_id` | `BIGINT` |
| `intent_id` | `BIGINT` |
| `session_id` | `TEXT` |
| `args_len` | `INTEGER NOT NULL DEFAULT 0` |
| `found` | `BOOLEAN NOT NULL DEFAULT true` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_skill_usage_skill ON skill_usage(skill, ts DESC);`
- `CREATE INDEX IF NOT EXISTS idx_skill_usage_task ON skill_usage(task_id);`

## `task_archives`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE` |
| `state` | `TEXT NOT NULL DEFAULT 'archive_queued' CHECK (state IN (` |
| `phase` | `TEXT NOT NULL DEFAULT 'queued'` |
| `progress` | `INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100)` |
| `error` | `TEXT NOT NULL DEFAULT ''` |
| `warnings` | `JSONB NOT NULL DEFAULT '[]'` |
| `format_version` | `INTEGER NOT NULL DEFAULT 2` |
| `archive_path` | `TEXT NOT NULL DEFAULT ''` |
| `sha256` | `TEXT NOT NULL DEFAULT ''` |
| `original_size` | `BIGINT NOT NULL DEFAULT 0` |
| `compressed_size` | `BIGINT NOT NULL DEFAULT 0` |
| `task_name` | `TEXT NOT NULL DEFAULT ''` |
| `task_description` | `TEXT NOT NULL DEFAULT ''` |
| `task_goal` | `TEXT NOT NULL DEFAULT ''` |
| `original_status` | `TEXT NOT NULL DEFAULT ''` |
| `category_id_snapshot` | `BIGINT` |
| `category_name_snapshot` | `TEXT NOT NULL DEFAULT ''` |
| `source_task_ids` | `BIGINT[] NOT NULL DEFAULT '{}'` |
| `remaining_timeout_seconds` | `BIGINT NOT NULL DEFAULT 0` |
| `data_counts` | `JSONB NOT NULL DEFAULT '{}'` |
| `aggregate_stats` | `JSONB NOT NULL DEFAULT '{}'` |
| `archived_at` | `TIMESTAMPTZ` |
| `requested_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_archives_state ON task_archives(state, requested_at, id);`
- `CREATE INDEX IF NOT EXISTS idx_task_archives_archived ON task_archives(archived_at DESC, id DESC);`
- `CREATE INDEX IF NOT EXISTS idx_task_archives_sources ON task_archives USING GIN(source_task_ids);`

## `task_asset_links`

| 字段 | 类型 / 约束 |
| --- | --- |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `asset_id` | `BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE` |
| `source` | `TEXT NOT NULL DEFAULT 'system'` |
| `source_summary` | `TEXT NOT NULL DEFAULT ''` |
| `source_node_id` | `BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (task_id, asset_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_asset_links_asset ON task_asset_links(asset_id, task_id);`
- `CREATE INDEX IF NOT EXISTS idx_task_asset_links_node ON task_asset_links(source_node_id) WHERE source_node_id IS NOT NULL;`

## `task_categories`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `nkey` | `TEXT NOT NULL UNIQUE` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_categories_name ON task_categories(name, id);`

## `task_constraints`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `exploration_id` | `BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE` |
| `kind` | `TEXT NOT NULL CHECK (kind IN ('allow','deny'))` |
| `text` | `TEXT NOT NULL` |
| `origin` | `TEXT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_constraints_exp ON task_constraints(exploration_id);`

## `task_intelligence`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `node_id` | `BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL` |
| `kind` | `TEXT NOT NULL CHECK (kind IN ('credential','lead','sensitive_data'))` |
| `title` | `TEXT NOT NULL` |
| `content` | `TEXT NOT NULL` |
| `evidence` | `TEXT NOT NULL DEFAULT ''` |
| `confidence` | `TEXT NOT NULL CHECK (confidence IN ('observed','inferred'))` |
| `status` | `TEXT NOT NULL` |
| `asset_ids` | `JSONB NOT NULL DEFAULT '[]'` |
| `worker` | `TEXT NOT NULL DEFAULT ''` |
| `fingerprint` | `TEXT NOT NULL` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `UNIQUE(task_id,kind,fingerprint)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_intelligence_task ON task_intelligence(task_id,id DESC);`
- `CREATE INDEX IF NOT EXISTS idx_task_intelligence_assets ON task_intelligence USING gin(asset_ids);`

## `task_intercept_rules`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `action` | `TEXT NOT NULL DEFAULT 'block' CHECK (action IN ('block','allow'))` |
| `kind` | `TEXT NOT NULL CHECK (kind IN (` |
| `'exact_domain',` | `'exact_ip', 'exact_url'` |
| `'fuzzy_domain',` | `'fuzzy_ip', 'fuzzy_url'` |
| `pattern` | `TEXT NOT NULL` |
| `note` | `TEXT NOT NULL DEFAULT ''` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_intercept_task ON task_intercept_rules(task_id);`

## `task_llm_profiles`

| 字段 | 类型 / 约束 |
| --- | --- |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `profile_id` | `BIGINT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE` |
| `position` | `INTEGER NOT NULL CHECK (position >= 0)` |
| `status` | `TEXT NOT NULL DEFAULT 'ready'` |
| — | `CHECK (status IN ('ready','quota_exhausted'))` |
| `last_error` | `TEXT` |
| `exhausted_at` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (task_id, profile_id)` |
| — | `UNIQUE (task_id, position)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_order ON task_llm_profiles(task_id, position);`
- `CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_profile ON task_llm_profiles(profile_id, task_id);`

## `task_relations`

| 字段 | 类型 / 约束 |
| --- | --- |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `source_task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (task_id, source_task_id)` |
| — | `CONSTRAINT ck_task_relation_not_self CHECK (task_id <> source_task_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_relations_source ON task_relations(source_task_id);`

## `task_schedule_history`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `schedule_id` | `BIGINT NOT NULL REFERENCES task_schedules(id) ON DELETE CASCADE` |
| `task_id` | `BIGINT` |
| `action` | `TEXT NOT NULL` |
| `success` | `BOOLEAN NOT NULL` |
| `message` | `TEXT NOT NULL DEFAULT ''` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_schedule_history ON task_schedule_history(schedule_id,id DESC);`

## `task_schedule_tasks`

| 字段 | 类型 / 约束 |
| --- | --- |
| `schedule_id` | `BIGINT NOT NULL REFERENCES task_schedules(id) ON DELETE CASCADE` |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `paused_by_schedule` | `BOOLEAN NOT NULL DEFAULT false` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `PRIMARY KEY (schedule_id, task_id)` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_schedule_tasks_task ON task_schedule_tasks(task_id);`

## `task_schedules`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `timezone_mode` | `TEXT NOT NULL DEFAULT 'beijing'` |
| — | `CHECK (timezone_mode IN ('beijing','system'))` |
| `schedule_type` | `TEXT NOT NULL DEFAULT 'weekly'` |
| — | `CHECK (schedule_type IN ('once','weekly'))` |
| `run_date` | `DATE` |
| `end_date` | `DATE` |
| `weekdays` | `TEXT NOT NULL DEFAULT ''` |
| `start_time` | `TIME NOT NULL` |
| `end_time` | `TIME` |
| `start_immediately` | `BOOLEAN NOT NULL DEFAULT false` |
| `status` | `TEXT NOT NULL DEFAULT 'waiting'` |
| — | `CHECK (status IN ('waiting','running','outside','completed','error','paused'))` |
| `last_window_key` | `TEXT NOT NULL DEFAULT ''` |
| `last_transition_at` | `TIMESTAMPTZ` |
| `last_error` | `TEXT NOT NULL DEFAULT ''` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| — | `CHECK ((schedule_type = 'once' AND run_date IS NOT NULL) OR` |
| `(schedule_type` | `= 'weekly' AND run_date IS NULL))` |
| — | `CHECK ((schedule_type = 'once') OR weekdays <> '')` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_schedules_enabled ON task_schedules(enabled, id);`

## `task_scope`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `task_id` | `BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE` |
| `kind` | `TEXT NOT NULL CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword'))` |
| `company_id` | `BIGINT REFERENCES companies(id) ON DELETE CASCADE` |
| `domain` | `TEXT` |
| `net` | `CIDR` |
| `value` | `TEXT` |
| `source` | `TEXT NOT NULL DEFAULT 'auto' CHECK (source IN ('auto','agent','manual'))` |
| `reason` | `TEXT` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_v2 ON task_scope( task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''));`
- `CREATE INDEX IF NOT EXISTS idx_ts_domain ON task_scope(domain) WHERE kind IN ('root_domain','subdomain');`
- `CREATE INDEX IF NOT EXISTS idx_ts_net ON task_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');`
- `CREATE INDEX IF NOT EXISTS idx_ts_company ON task_scope(company_id) WHERE kind = 'company';`

## `task_templates`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL` |
| `nkey` | `TEXT NOT NULL UNIQUE` |
| `description` | `TEXT NOT NULL` |
| `goal` | `TEXT NOT NULL` |
| `remark` | `TEXT NOT NULL DEFAULT ''` |
| `category_id` | `BIGINT REFERENCES task_categories(id) ON DELETE SET NULL` |
| `intercept_rules` | `JSONB NOT NULL DEFAULT '[]'` |
| `worker_count` | `INTEGER NOT NULL DEFAULT 0` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_task_templates_updated ON task_templates(updated_at DESC, id DESC);`

## `tasks`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `name` | `TEXT NOT NULL DEFAULT ''` |
| `category_id` | `BIGINT REFERENCES task_categories(id) ON DELETE SET NULL` |
| `description` | `TEXT NOT NULL` |
| `goal` | `TEXT NOT NULL` |
| `exploration_id` | `BIGINT NOT NULL UNIQUE` |
| `REFERENCES` | `explorations(id) ON DELETE RESTRICT` |
| `status` | `TEXT NOT NULL DEFAULT 'created'` |
| — | `CHECK (status IN ('created','running','paused','done','failed','timeout'))` |
| `paused` | `BOOLEAN NOT NULL DEFAULT false` |
| `pause_reason` | `TEXT NOT NULL DEFAULT ''` |
| `queued` | `BOOLEAN NOT NULL DEFAULT false` |
| `queued_at` | `TIMESTAMPTZ` |
| `queue_mode` | `TEXT NOT NULL DEFAULT ''` |
| `llm_profile_id` | `BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL` |
| `active_llm_profile_id` | `BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL` |
| `llm_chain_revision` | `BIGINT NOT NULL DEFAULT 0` |
| `company_id` | `BIGINT REFERENCES companies(id) ON DELETE SET NULL` |
| `parent_ref` | `TEXT` |
| `timeout_seconds` | `INTEGER NOT NULL DEFAULT 0` |
| `no_result_seconds` | `INTEGER NOT NULL DEFAULT 0` |
| `no_result_min_findings` | `INTEGER NOT NULL DEFAULT 1` |
| `no_result_min_severity` | `TEXT NOT NULL DEFAULT ''` |
| `no_result_base_seconds` | `BIGINT NOT NULL DEFAULT 0` |
| `no_result_checked_at` | `TIMESTAMPTZ` |
| `stop_reason` | `TEXT NOT NULL DEFAULT ''` |
| `plan_heartbeat_seconds` | `INTEGER NOT NULL DEFAULT 300` |
| `coverage_enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `worker_count` | `INTEGER NOT NULL DEFAULT 0` |
| `pinned_at` | `TIMESTAMPTZ` |
| `first_run_at` | `TIMESTAMPTZ` |
| `deadline_at` | `TIMESTAMPTZ` |
| `active_run_seconds` | `BIGINT NOT NULL DEFAULT 0` |
| `run_segment_started_at` | `TIMESTAMPTZ` |
| `archived_at` | `TIMESTAMPTZ` |
| `deleted_at` | `TIMESTAMPTZ` |
| `completed_at` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_tasks_alive ON tasks(created_at DESC) WHERE deleted_at IS NULL;`
- `CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status) WHERE deleted_at IS NULL;`
- `CREATE INDEX IF NOT EXISTS idx_tasks_category ON tasks(category_id, created_at DESC) WHERE deleted_at IS NULL AND category_id IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_tasks_pinned ON tasks(pinned_at DESC) WHERE deleted_at IS NULL AND pinned_at IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_tasks_archived ON tasks(archived_at DESC) WHERE archived_at IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_tasks_llm_profile ON tasks(llm_profile_id) WHERE llm_profile_id IS NOT NULL;`
- `CREATE INDEX IF NOT EXISTS idx_tasks_active_llm_profile ON tasks(active_llm_profile_id) WHERE active_llm_profile_id IS NOT NULL;`

## `tool_usage`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `BIGSERIAL PRIMARY KEY` |
| `ts` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
| `tool_key` | `TEXT NOT NULL` |
| `agent_key` | `TEXT` |
| `task_id` | `BIGINT` |
| `exploration_id` | `BIGINT` |
| `intent_id` | `BIGINT` |
| `session_id` | `TEXT` |

**索引**

- `CREATE INDEX IF NOT EXISTS idx_tool_usage_tool ON tool_usage(tool_key, ts DESC);`
- `CREATE INDEX IF NOT EXISTS idx_tool_usage_task ON tool_usage(task_id);`

## `tools`

| 字段 | 类型 / 约束 |
| --- | --- |
| `key` | `TEXT PRIMARY KEY` |
| `system` | `BOOLEAN NOT NULL DEFAULT true` |
| `description` | `TEXT    NOT NULL DEFAULT ''` |
| `schema` | `JSONB   NOT NULL DEFAULT '{}'` |
| `agents` | `JSONB   NOT NULL DEFAULT '[]'` |
| `enabled` | `BOOLEAN NOT NULL DEFAULT true` |
| `kind` | `TEXT    NOT NULL DEFAULT 'builtin'` |
| `exec` | `JSONB   NOT NULL DEFAULT '{}'` |
| `deferred` | `BOOLEAN NOT NULL DEFAULT false` |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |

## `traffic_evidence_snapshots`

| 字段 | 类型 / 约束 |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `source_traffic_id` | `TEXT NOT NULL` |
| `captured_at` | `BIGINT NOT NULL` |
| `url` | `TEXT NOT NULL` |
| `method` | `TEXT NOT NULL` |
| `status` | `INTEGER NOT NULL` |
| `content_type` | `TEXT NOT NULL DEFAULT ''` |
| `req_head` | `TEXT NOT NULL` |
| `resp_head` | `TEXT NOT NULL` |
| `req_hash` | `TEXT NOT NULL` |
| `resp_hash` | `TEXT NOT NULL` |
| `req_len` | `BIGINT NOT NULL` |
| `resp_len` | `BIGINT NOT NULL` |
| `unreferenced_at` | `TIMESTAMPTZ` |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` |
