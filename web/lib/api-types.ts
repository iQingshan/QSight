/* 自动生成 —— 请勿手改。生成命令：python tools/gen_api_types.py
 * 来源：FastAPI openapi.json（后端 schema → TS 类型，避免契约漂移）
 */

export interface AgentNew { key: string; name?: string; role?: string; prompt?: string; tools?: string[] }

export interface AgentUpdate { name?: string | null; role?: string | null; prompt?: string | null; tools?: string[] | null; llm_profile?: string | null; max_steps?: number | null; temperature?: number | null; enabled?: boolean | null }

export interface AssetIn { task_id?: string; type?: string; value: string; url?: string }

export interface AssetRef { asset_id: number }

export interface BatchBody { ids?: string[]; action?: string }

export interface BatchIds { ids?: string[] }

export interface BenchImport { tasks: BenchTask[]; autostart?: boolean }

export interface BenchTask { title?: string; goal: string; scope: string[]; deadline_minutes?: number }

export interface CaseIn { title?: string; finding_ids?: number[] }

export interface ChatRequest { message: string; session_id?: string; task_id?: string }

export interface CompanyIn { name: string }

export interface ConstraintIn { kind?: string; pattern: string; note?: string }

export interface ControlRequest { action: "pause" | "resume" | "stop"; reason?: string }

export interface ConvIn { title?: string; task_id?: string }

export interface CreateTaskRequest { title?: string; goal: string; scope?: string[]; category?: string; max_workers?: number | null; bench_code?: string }

export interface CustomToolIn { key: string; description?: string; url?: string; method?: string }

export interface DecisionRequest { decision: "allow" | "deny"; note?: string; decided_by?: string }

export interface FileWrite { path: string; content: string }

export interface GoalsIn { goals?: string[] }

export interface HTTPValidationError { detail?: ValidationError[] }

export interface IntelIn { kind?: string; title: string; body?: string; intent_id?: number }

export interface JudgeEvalIn { command: string; reason?: string }

export interface JudgeIn { enabled?: boolean; model?: string; prompt?: string }

export interface KnowledgeAdd { title: string; body: string; tags?: string[]; kind?: string }

export interface LLMTestRequest { provider?: string; model?: string; base_url?: string; api_key?: string; name?: string }

export interface LlmIn { chain?: string[] }

export interface LoginRequest { password: string }

export interface McpIn { name: string; url?: string; transport?: string; token?: string }

export interface MkdirIn { task_id?: string; path: string }

export interface MsgIn { content: string }

export interface NameBody { name?: string }

export interface PatchTask { title?: string | null }

export interface PreviewBody { prompt?: string; vars?: Record<string, unknown> }

export interface ProfileRequest { name: string; provider: "mock" | "openai" | "anthropic" | "gemini" | "deepseek" | "openai-compatible"; model?: string; base_url?: string; api_key?: string; role?: string; enabled?: boolean }

export interface PromptBody { prompt?: string }

export interface RepeaterIn { method?: string; url: string; headers?: Record<string, string>; body?: string }

export interface ReportIn { markdown?: string }

export interface RetestIn { note?: string; fix_version?: string }

export interface RulePatch { pattern?: string | null; action?: string | null; scope?: string | null; enabled?: boolean | null; note?: string | null }

export interface ScheduleIn { name: string; cron?: string; goal?: string; scope?: string[]; enabled?: boolean }

export interface ScopeIn { value: string; kind?: string }

export interface SessionItem { id: number; kind?: string; label?: string; target?: string; state?: string; last_used_at?: string; created_at?: string; alive?: boolean; detail?: Record<string, unknown> }

export interface SessionsResponse { task_id: string; items?: SessionItem[]; open_count?: number }

export interface SettingsUpdate { values: Record<string, unknown> }

export interface SkillFileIn { content?: string }

export interface SteerRequest { message: string }

export interface SubmitIn { code: string; flag: string }

export interface TemplateBody { name: string; goal?: string; scope?: string[] }

export interface TimelineGoal { id: number; text?: string; state?: string; evidence?: string; intents?: number; running?: number; proof_id?: string; proof_digest?: string; proofs?: { proof_id?: string; certificate_digest?: string; digest_short?: string; proof_level?: number; verified?: boolean; chain_ok?: boolean }[] }

export interface TimelineIntent { id: number; state?: string; summary?: string; facts?: number; findings?: number; parent_intent?: number; derived_from?: number; chain_depth?: number; goal_id?: number; next_hint?: string; blocked_by?: string }

export interface TimelineProgress { proven?: number; total?: number; ratio?: number }

export interface TimelineResponse { task_id: string; rounds?: TimelineRound[]; total_rounds?: number; task: TimelineTask; goals?: TimelineGoal[]; progress: TimelineProgress }

export interface TimelineRound { round: number; at?: string; note?: string; intents?: TimelineIntent[] }

export interface TimelineTask { title?: string; goal?: string; scope?: string[]; status?: string; rounds?: number; token_used?: number }

export interface TokenIn { name?: string; scopes?: string[] }

export interface ToolCfgIn { require_approval?: string[]; auto_allow?: string[] }

export interface ToolHealthResponse { tasks?: string[]; usage?: Record<string, unknown>[]; unused?: string[]; total_calls?: number; knowledge?: Record<string, unknown>[]; tool_io?: Record<string, unknown> }

export interface ToolPatch { description?: string | null; enabled?: boolean | null }

export interface TrafficResponse { task_id: string; summary: TrafficSummary; timeline?: TrafficRow[]; by_status?: Record<string, number>; by_host?: Record<string, number>; fail_clusters?: Record<string, unknown>[]; dup_clusters?: Record<string, unknown>[]; tools?: Record<string, unknown>[]; llm?: Record<string, unknown>[]; t0?: string }

export interface TrafficRow { id: number; ts?: string; method?: string; path?: string; host?: string; status?: number; len?: number; dup?: number; url?: string }

export interface TrafficSummary { requests?: number; unique?: number; duplicated?: number; dup_rate?: number; avg_len?: number; hosts?: number }

export interface ValidationError { loc: string | number[]; msg: string; type: string; input?: unknown; ctx?: Record<string, unknown> }

export interface WriteIn { task_id?: string; path: string; content?: string }

export interface QsightApiRoutesInterceptRuleIn { pattern: string; action?: string; scope?: string; note?: string }

export interface QsightApiRoutesMisc3RuleIn { pattern: string; action?: string }

export interface QsightApiRoutesMiscCategoryBody { name: string; color?: string; description?: string }

export interface QsightApiRoutesTasksExtraCategoryBody { category: string }

export interface ApiRoutes {
  "POST /api/active": Record<string, unknown>;
  "GET /api/agents": Record<string, unknown>;
  "POST /api/agents": Record<string, unknown>;
  "GET /api/agents/{key}": Record<string, unknown>;
  "PUT /api/agents/{key}": Record<string, unknown>;
  "DELETE /api/agents/{key}": Record<string, unknown>;
  "PATCH /api/agents/{key}": Record<string, unknown>;
  "PUT /api/agents/{key}/config": Record<string, unknown>;
  "PUT /api/agents/{key}/prompt": Record<string, unknown>;
  "POST /api/agents/{key}/prompt/preview": Record<string, unknown>;
  "POST /api/agents/{key}/prompt/reset": Record<string, unknown>;
  "GET /api/agents/{key}/prompts": Record<string, unknown>;
  "POST /api/agents/{key}/reset": Record<string, unknown>;
  "GET /api/agents/{key}/triggers": Record<string, unknown>;
  "POST /api/agents/{key}/triggers": Record<string, unknown>;
  "GET /api/agents/{key}/variables": Record<string, unknown>;
  "GET /api/agents/{key}/visibility": Record<string, unknown>;
  "PUT /api/agents/{key}/visibility": Record<string, unknown>;
  "GET /api/agents/{key}/wrapup": Record<string, unknown>;
  "PUT /api/agents/{key}/wrapup": Record<string, unknown>;
  "POST /api/agents/{key}/wrapup/reset": Record<string, unknown>;
  "GET /api/agents/{key}/wrapup/task-timeout": Record<string, unknown>;
  "PUT /api/agents/{key}/wrapup/task-timeout": Record<string, unknown>;
  "POST /api/agents/{key}/wrapup/task-timeout/reset": Record<string, unknown>;
  "GET /api/approvals": Record<string, unknown>;
  "GET /api/approvals/{approval_id}": Record<string, unknown>;
  "POST /api/approvals/{approval_id}/decide": Record<string, unknown>;
  "GET /api/asset-intercept/rules": Record<string, unknown>;
  "POST /api/asset-intercept/rules": Record<string, unknown>;
  "PUT /api/asset-intercept/rules/{rid}": Record<string, unknown>;
  "DELETE /api/asset-intercept/rules/{rid}": Record<string, unknown>;
  "POST /api/asset-intercept/rules/{rid}/toggle": Record<string, unknown>;
  "GET /api/assets": Record<string, unknown>;
  "POST /api/assets": Record<string, unknown>;
  "DELETE /api/assets": Record<string, unknown>;
  "GET /api/assets/counts": Record<string, unknown>;
  "GET /api/assets/{aid}/intelligence": Record<string, unknown>;
  "GET /api/assets/{aid}/intelligence/{iid}": Record<string, unknown>;
  "GET /api/assets/{aid}/intelligence/{iid}/traffic/{tid}": Record<string, unknown>;
  "GET /api/assets/{asset_id}": Record<string, unknown>;
  "PATCH /api/assets/{asset_id}": Record<string, unknown>;
  "GET /api/audit": Record<string, unknown>;
  "POST /api/auth/change-password": Record<string, unknown>;
  "POST /api/auth/init": Record<string, unknown>;
  "POST /api/auth/login": Record<string, unknown>;
  "GET /api/auth/status": Record<string, unknown>;
  "GET /api/basic-auth/check": Record<string, unknown>;
  "GET /api/bench/compare": Record<string, unknown>;
  "POST /api/bench/import": Record<string, unknown>;
  "POST /api/bench/pull": Record<string, unknown>;
  "GET /api/bench/results": Record<string, unknown>;
  "POST /api/bench/submit/{task_id}": Record<string, unknown>;
  "POST /api/chat": Record<string, unknown>;
  "GET /api/chat/mentions": Record<string, unknown>;
  "GET /api/chat/sessions": Record<string, unknown>;
  "GET /api/chat/sessions/{session_id}/messages": Record<string, unknown>;
  "POST /api/chat/upload": Record<string, unknown>;
  "GET /api/commands": Record<string, unknown>;
  "GET /api/commands/stats": Record<string, unknown>;
  "GET /api/companies": Record<string, unknown>;
  "POST /api/companies": Record<string, unknown>;
  "POST /api/companies/reattribute": Record<string, unknown>;
  "GET /api/companies/{company_id}": Record<string, unknown>;
  "DELETE /api/companies/{company_id}": Record<string, unknown>;
  "PATCH /api/companies/{company_id}": Record<string, unknown>;
  "GET /api/companies/{company_id}/scope": Record<string, unknown>;
  "POST /api/companies/{company_id}/scope": Record<string, unknown>;
  "GET /api/conversations": Record<string, unknown>;
  "POST /api/conversations": Record<string, unknown>;
  "POST /api/conversations/delete/batch": Record<string, unknown>;
  "PATCH /api/conversations/{cid}": Record<string, unknown>;
  "DELETE /api/conversations/{cid}": Record<string, unknown>;
  "GET /api/conversations/{cid}/messages": Record<string, unknown>;
  "POST /api/conversations/{cid}/messages": Record<string, unknown>;
  "GET /api/conversations/{cid}/messages/{mid}": Record<string, unknown>;
  "PATCH /api/conversations/{cid}/profile": Record<string, unknown>;
  "GET /api/conversations/{cid}/status": Record<string, unknown>;
  "POST /api/conversations/{cid}/stop": Record<string, unknown>;
  "GET /api/exploration/activity": Record<string, unknown>;
  "GET /api/exploration/activity/history": Record<string, unknown>;
  "GET /api/exploration/activity/stream": Record<string, unknown>;
  "GET /api/exploration/activity/{seq}": Record<string, unknown>;
  "GET /api/exploration/facts": Record<string, unknown>;
  "GET /api/exploration/finding-case-review": Record<string, unknown>;
  "POST /api/exploration/finding-case-review": Record<string, unknown>;
  "GET /api/exploration/finding-case-suggestions": Record<string, unknown>;
  "POST /api/exploration/finding-case-suggestions/{sid}": Record<string, unknown>;
  "GET /api/exploration/finding-cases": Record<string, unknown>;
  "POST /api/exploration/finding-cases": Record<string, unknown>;
  "GET /api/exploration/finding-cases/{cid}": Record<string, unknown>;
  "GET /api/exploration/finding-cases/{cid}/members": Record<string, unknown>;
  "DELETE /api/exploration/finding-cases/{cid}/members/{fid}": Record<string, unknown>;
  "PUT /api/exploration/finding-cases/{cid}/report": Record<string, unknown>;
  "GET /api/exploration/findings": Record<string, unknown>;
  "DELETE /api/exploration/findings": Record<string, unknown>;
  "GET /api/exploration/findings/asset-tree": Record<string, unknown>;
  "GET /api/exploration/findings/export": Record<string, unknown>;
  "GET /api/exploration/findings/groups": Record<string, unknown>;
  "GET /api/exploration/findings/retests/active": Record<string, unknown>;
  "GET /api/exploration/findings/stats": Record<string, unknown>;
  "GET /api/exploration/findings/{fid}": Record<string, unknown>;
  "DELETE /api/exploration/findings/{fid}": Record<string, unknown>;
  "PATCH /api/exploration/findings/{fid}": Record<string, unknown>;
  "POST /api/exploration/findings/{fid}/deepen": Record<string, unknown>;
  "POST /api/exploration/findings/{fid}/generate-report": Record<string, unknown>;
  "GET /api/exploration/findings/{fid}/lineage": Record<string, unknown>;
  "GET /api/exploration/findings/{fid}/retests": Record<string, unknown>;
  "POST /api/exploration/findings/{fid}/retests": Record<string, unknown>;
  "GET /api/exploration/frontier": Record<string, unknown>;
  "GET /api/exploration/graph": Record<string, unknown>;
  "GET /api/exploration/intents": Record<string, unknown>;
  "POST /api/exploration/main-session/new": Record<string, unknown>;
  "GET /api/exploration/main-sessions": Record<string, unknown>;
  "GET /api/exploration/nodes": Record<string, unknown>;
  "GET /api/exploration/stats": Record<string, unknown>;
  "GET /api/exploration/tokens": Record<string, unknown>;
  "GET /api/findings": Record<string, unknown>;
  "POST /api/gc": Record<string, unknown>;
  "GET /api/health": Record<string, unknown>;
  "GET /api/insights": Record<string, unknown>;
  "GET /api/intercept/history": Record<string, unknown>;
  "GET /api/intercept/history/{pid}": Record<string, unknown>;
  "GET /api/intercept/history/{pid}/execution": Record<string, unknown>;
  "GET /api/intercept/judge": Record<string, unknown>;
  "PUT /api/intercept/judge": Record<string, unknown>;
  "POST /api/intercept/judge/evaluate": Record<string, unknown>;
  "GET /api/intercept/judge/usage": Record<string, unknown>;
  "GET /api/intercept/pending": Record<string, unknown>;
  "GET /api/intercept/pending/summary": Record<string, unknown>;
  "GET /api/intercept/pending/{pid}": Record<string, unknown>;
  "POST /api/intercept/pending/{pid}/decide": Record<string, unknown>;
  "GET /api/intercept/rules": Record<string, unknown>;
  "POST /api/intercept/rules": Record<string, unknown>;
  "PUT /api/intercept/rules/{rid}": Record<string, unknown>;
  "DELETE /api/intercept/rules/{rid}": Record<string, unknown>;
  "POST /api/intercept/rules/{rid}/toggle": Record<string, unknown>;
  "GET /api/intercept/task/{task_id}": Record<string, unknown>;
  "GET /api/intercept/tool-config": Record<string, unknown>;
  "PUT /api/intercept/tool-config": Record<string, unknown>;
  "GET /api/knowledge": Record<string, unknown>;
  "POST /api/knowledge": Record<string, unknown>;
  "POST /api/knowledge/distill": Record<string, unknown>;
  "GET /api/knowledge/playbooks": Record<string, unknown>;
  "POST /api/knowledge/reindex": Record<string, unknown>;
  "GET /api/knowledge/search": Record<string, unknown>;
  "DELETE /api/knowledge/{kid}": Record<string, unknown>;
  "GET /api/llm": Record<string, unknown>;
  "POST /api/llm": Record<string, unknown>;
  "GET /api/llm/effective": Record<string, unknown>;
  "GET /api/llm/models": Record<string, unknown>;
  "POST /api/llm/models": Record<string, unknown>;
  "GET /api/llm/pool": Record<string, unknown>;
  "POST /api/llm/pool/reset": Record<string, unknown>;
  "GET /api/llm/profiles": Record<string, unknown>;
  "POST /api/llm/profiles": Record<string, unknown>;
  "GET /api/llm/profiles/active": Record<string, unknown>;
  "POST /api/llm/profiles/active": Record<string, unknown>;
  "DELETE /api/llm/profiles/{pid}": Record<string, unknown>;
  "GET /api/llm/records": Record<string, unknown>;
  "DELETE /api/llm/records": Record<string, unknown>;
  "GET /api/llm/records/by-model": Record<string, unknown>;
  "GET /api/llm/records/tasks": Record<string, unknown>;
  "GET /api/llm/records/{rid}": Record<string, unknown>;
  "GET /api/llm/retry-policy": Record<string, unknown>;
  "POST /api/llm/retry-policy": Record<string, unknown>;
  "POST /api/llm/test": Record<string, unknown>;
  "GET /api/logs": Record<string, unknown>;
  "GET /api/logs/history": Record<string, unknown>;
  "GET /api/logs/stream": Record<string, unknown>;
  "GET /api/mcp": Record<string, unknown>;
  "POST /api/mcp": Record<string, unknown>;
  "GET /api/mcp-server/audit": Record<string, unknown>;
  "GET /api/mcp-server/settings": Record<string, unknown>;
  "PUT /api/mcp-server/settings": Record<string, unknown>;
  "GET /api/mcp-server/tokens": Record<string, unknown>;
  "POST /api/mcp-server/tokens": Record<string, unknown>;
  "DELETE /api/mcp-server/tokens/{tid}": Record<string, unknown>;
  "POST /api/mcp-server/tokens/{tid}/revoke": Record<string, unknown>;
  "PUT /api/mcp/{mid}": Record<string, unknown>;
  "DELETE /api/mcp/{mid}": Record<string, unknown>;
  "POST /api/mcp/{mid}/refresh": Record<string, unknown>;
  "GET /api/mcp/{mid}/tools": Record<string, unknown>;
  "GET /api/me": Record<string, unknown>;
  "GET /api/notify/channels": Record<string, unknown>;
  "POST /api/notify/channels": Record<string, unknown>;
  "PATCH /api/notify/channels/{cid}": Record<string, unknown>;
  "DELETE /api/notify/channels/{cid}": Record<string, unknown>;
  "POST /api/notify/channels/{cid}/test": Record<string, unknown>;
  "GET /api/notify/deliveries": Record<string, unknown>;
  "POST /api/notify/deliveries/{did}/retry": Record<string, unknown>;
  "GET /api/notify/meta": Record<string, unknown>;
  "GET /api/reflections": Record<string, unknown>;
  "POST /api/repeater/send": Record<string, unknown>;
  "GET /api/report": Record<string, unknown>;
  "GET /api/reports": Record<string, unknown>;
  "GET /api/schedules": Record<string, unknown>;
  "POST /api/schedules": Record<string, unknown>;
  "GET /api/schedules/{sid}": Record<string, unknown>;
  "PATCH /api/schedules/{sid}": Record<string, unknown>;
  "DELETE /api/schedules/{sid}": Record<string, unknown>;
  "PATCH /api/schedules/{sid}/metadata": Record<string, unknown>;
  "POST /api/schedules/{sid}/pause": Record<string, unknown>;
  "PATCH /api/schedules/{sid}/remark": Record<string, unknown>;
  "POST /api/schedules/{sid}/resume": Record<string, unknown>;
  "POST /api/schedules/{sid}/run-now": Record<string, unknown>;
  "GET /api/security/audit": Record<string, unknown>;
  "GET /api/security/policy/{task_id}": Record<string, unknown>;
  "GET /api/settings": Record<string, unknown>;
  "PUT /api/settings": Record<string, unknown>;
  "GET /api/settings/basic-auth": Record<string, unknown>;
  "PUT /api/settings/basic-auth": Record<string, unknown>;
  "GET /api/settings/effective": Record<string, unknown>;
  "GET /api/settings/proxy-pool": Record<string, unknown>;
  "POST /api/settings/proxy-pool": Record<string, unknown>;
  "POST /api/settings/proxy-pool/import": Record<string, unknown>;
  "POST /api/settings/proxy-pool/test-all": Record<string, unknown>;
  "DELETE /api/settings/proxy-pool/{pid}": Record<string, unknown>;
  "PUT /api/settings/proxy-pool/{pid}": Record<string, unknown>;
  "POST /api/settings/proxy-pool/{pid}/activate": Record<string, unknown>;
  "POST /api/settings/proxy-pool/{pid}/test": Record<string, unknown>;
  "POST /api/settings/proxy/test": Record<string, unknown>;
  "POST /api/settings/python/detect": Record<string, unknown>;
  "POST /api/settings/web-search/test": Record<string, unknown>;
  "POST /api/side-questions/{request_id}/cancel": Record<string, unknown>;
  "GET /api/side-questions/{request_id}/events": Record<string, unknown>;
  "GET /api/skills": Record<string, unknown>;
  "POST /api/skills": Record<string, unknown>;
  "GET /api/skills/missing": Record<string, unknown>;
  "POST /api/skills/upload": Record<string, unknown>;
  "DELETE /api/skills/{name}": Record<string, unknown>;
  "GET /api/skills/{name}/content": Record<string, unknown>;
  "POST /api/skills/{name}/dirs": Record<string, unknown>;
  "GET /api/skills/{name}/files": Record<string, unknown>;
  "GET /api/skills/{name}/files/{file}": Record<string, unknown>;
  "PUT /api/skills/{name}/files/{file}": Record<string, unknown>;
  "DELETE /api/skills/{name}/files/{file}": Record<string, unknown>;
  "PUT /api/skills/{name}/meta": Record<string, unknown>;
  "GET /api/skills/{name}/usage": Record<string, unknown>;
  "GET /api/stats": Record<string, unknown>;
  "GET /api/stats/throughput": Record<string, unknown>;
  "POST /api/sync/scopesentry/datasource": Record<string, unknown>;
  "GET /api/sync/scopesentry/projects": Record<string, unknown>;
  "GET /api/sync/scopesentry/status": Record<string, unknown>;
  "POST /api/sync/scopesentry/sync": Record<string, unknown>;
  "GET /api/sync/scopesentry/tasks": Record<string, unknown>;
  "GET /api/system/backup/export": Record<string, unknown>;
  "POST /api/system/backup/restore": Record<string, unknown>;
  "GET /api/system/backup/status": Record<string, unknown>;
  "GET /api/system/metrics": Record<string, unknown>;
  "GET /api/task-archives": Record<string, unknown>;
  "POST /api/task-archives/delete/batch": Record<string, unknown>;
  "POST /api/task-archives/restore/batch": Record<string, unknown>;
  "GET /api/task-archives/{aid}": Record<string, unknown>;
  "DELETE /api/task-archives/{aid}": Record<string, unknown>;
  "POST /api/task-archives/{aid}/restore": Record<string, unknown>;
  "GET /api/task-categories": Record<string, unknown>;
  "POST /api/task-categories": Record<string, unknown>;
  "PATCH /api/task-categories/{cid}": Record<string, unknown>;
  "DELETE /api/task-categories/{cid}": Record<string, unknown>;
  "GET /api/task-templates": Record<string, unknown>;
  "POST /api/task-templates": Record<string, unknown>;
  "DELETE /api/task-templates/{tid}": Record<string, unknown>;
  "PATCH /api/task-templates/{tid}": Record<string, unknown>;
  "POST /api/tasks": Record<string, unknown>;
  "GET /api/tasks": Record<string, unknown>;
  "POST /api/tasks/archive/batch": Record<string, unknown>;
  "POST /api/tasks/category/batch": Record<string, unknown>;
  "POST /api/tasks/control/batch": Record<string, unknown>;
  "GET /api/tasks/{task_id}": Record<string, unknown>;
  "DELETE /api/tasks/{task_id}": Record<string, unknown>;
  "PATCH /api/tasks/{task_id}": Record<string, unknown>;
  "GET /api/tasks/{task_id}/activity": Record<string, unknown>;
  "GET /api/tasks/{task_id}/approvals": Record<string, unknown>;
  "POST /api/tasks/{task_id}/archive": Record<string, unknown>;
  "POST /api/tasks/{task_id}/asset-mapping": Record<string, unknown>;
  "GET /api/tasks/{task_id}/asset-mapping/status": Record<string, unknown>;
  "GET /api/tasks/{task_id}/asset-refs": Record<string, unknown>;
  "GET /api/tasks/{task_id}/assets": Record<string, unknown>;
  "POST /api/tasks/{task_id}/assets": Record<string, unknown>;
  "DELETE /api/tasks/{task_id}/assets/{asset_id}": Record<string, unknown>;
  "PATCH /api/tasks/{task_id}/category": Record<string, unknown>;
  "GET /api/tasks/{task_id}/chat/status": Record<string, unknown>;
  "POST /api/tasks/{task_id}/chat/stop": Record<string, unknown>;
  "GET /api/tasks/{task_id}/constraints": Record<string, unknown>;
  "POST /api/tasks/{task_id}/constraints": Record<string, unknown>;
  "DELETE /api/tasks/{task_id}/constraints/{cid}": Record<string, unknown>;
  "PATCH /api/tasks/{task_id}/constraints/{cid}": Record<string, unknown>;
  "POST /api/tasks/{task_id}/continue": Record<string, unknown>;
  "POST /api/tasks/{task_id}/control": Record<string, unknown>;
  "GET /api/tasks/{task_id}/coverage": Record<string, unknown>;
  "GET /api/tasks/{task_id}/coverage-graph": Record<string, unknown>;
  "GET /api/tasks/{task_id}/events": unknown;
  "GET /api/tasks/{task_id}/export": Record<string, unknown>;
  "GET /api/tasks/{task_id}/file": Record<string, unknown>;
  "POST /api/tasks/{task_id}/file": Record<string, unknown>;
  "GET /api/tasks/{task_id}/file/download": unknown;
  "GET /api/tasks/{task_id}/files": Record<string, unknown>;
  "GET /api/tasks/{task_id}/files/all": Record<string, unknown>;
  "GET /api/tasks/{task_id}/files/archive": unknown;
  "GET /api/tasks/{task_id}/files/download": unknown;
  "GET /api/tasks/{task_id}/files/preview": Record<string, unknown>;
  "GET /api/tasks/{task_id}/files/read": Record<string, unknown>;
  "GET /api/tasks/{task_id}/finding-pool": Record<string, unknown>;
  "GET /api/tasks/{task_id}/findings": Record<string, unknown>;
  "POST /api/tasks/{task_id}/findings/{finding_id}/review": Record<string, unknown>;
  "GET /api/tasks/{task_id}/goals": Record<string, unknown>;
  "POST /api/tasks/{task_id}/goals": Record<string, unknown>;
  "DELETE /api/tasks/{task_id}/goals/{gid}": Record<string, unknown>;
  "PATCH /api/tasks/{task_id}/goals/{gid}": Record<string, unknown>;
  "GET /api/tasks/{task_id}/graph": Record<string, unknown>;
  "GET /api/tasks/{task_id}/insights": Record<string, unknown>;
  "GET /api/tasks/{task_id}/intelligence": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intelligence": Record<string, unknown>;
  "GET /api/tasks/{task_id}/intelligence/{iid}": Record<string, unknown>;
  "PATCH /api/tasks/{task_id}/intelligence/{iid}": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intelligence/{intel_id}/credentials/retry": Record<string, unknown>;
  "GET /api/tasks/{task_id}/intelligence/{intel_id}/traffic/{traffic_id}": Record<string, unknown>;
  "GET /api/tasks/{task_id}/intent-assets": Record<string, unknown>;
  "GET /api/tasks/{task_id}/intents": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intents/rerun-blocked": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intents/{iid}/control": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intents/{intent_id}/kill": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intents/{intent_id}/messages": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intents/{intent_id}/rerun": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intents/{intent_id}/steer": Record<string, unknown>;
  "GET /api/tasks/{task_id}/intercept-rules": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intercept-rules": Record<string, unknown>;
  "PUT /api/tasks/{task_id}/intercept-rules/{rid}": Record<string, unknown>;
  "DELETE /api/tasks/{task_id}/intercept-rules/{rid}": Record<string, unknown>;
  "POST /api/tasks/{task_id}/intercept-rules/{rid}/toggle": Record<string, unknown>;
  "PUT /api/tasks/{task_id}/llm": Record<string, unknown>;
  "GET /api/tasks/{task_id}/llm/resolution": Record<string, unknown>;
  "GET /api/tasks/{task_id}/logs": Record<string, unknown>;
  "GET /api/tasks/{task_id}/model": Record<string, unknown>;
  "POST /api/tasks/{task_id}/proxy/test": Record<string, unknown>;
  "POST /api/tasks/{task_id}/reflect": Record<string, unknown>;
  "POST /api/tasks/{task_id}/report": Record<string, unknown>;
  "POST /api/tasks/{task_id}/resume": Record<string, unknown>;
  "GET /api/tasks/{task_id}/scope": Record<string, unknown>;
  "POST /api/tasks/{task_id}/scope": Record<string, unknown>;
  "DELETE /api/tasks/{task_id}/scope/{sid}": Record<string, unknown>;
  "GET /api/tasks/{task_id}/sessions": SessionsResponse;
  "GET /api/tasks/{task_id}/timeline": TimelineResponse;
  "GET /api/tasks/{task_id}/tools": Record<string, unknown>;
  "POST /api/tasks/{task_id}/topology-mapping": Record<string, unknown>;
  "GET /api/tasks/{task_id}/topology-mapping/status": Record<string, unknown>;
  "GET /api/tasks/{task_id}/traces": Record<string, unknown>;
  "GET /api/tasks/{task_id}/traces/{intent_id}": Record<string, unknown>;
  "GET /api/tasks/{task_id}/traces/{intent_id}/tools": Record<string, unknown>;
  "GET /api/tasks/{task_id}/traffic": TrafficResponse;
  "GET /api/tokens/conversations": Record<string, unknown>;
  "GET /api/tokens/daily": Record<string, unknown>;
  "GET /api/tokens/usage": Record<string, unknown>;
  "GET /api/tool-health": ToolHealthResponse;
  "GET /api/tools": Record<string, unknown>;
  "POST /api/tools/custom": Record<string, unknown>;
  "POST /api/tools/custom/test": Record<string, unknown>;
  "PUT /api/tools/custom/{key}": Record<string, unknown>;
  "DELETE /api/tools/custom/{key}": Record<string, unknown>;
  "PUT /api/tools/{key}": Record<string, unknown>;
  "POST /api/tools/{key}/reset": Record<string, unknown>;
  "GET /api/traffic": Record<string, unknown>;
  "DELETE /api/traffic": Record<string, unknown>;
  "DELETE /api/traffic/all": Record<string, unknown>;
  "GET /api/traffic/blob": Record<string, unknown>;
  "GET /api/traffic/exchange": Record<string, unknown>;
  "GET /api/traffic/hosts": Record<string, unknown>;
  "DELETE /api/traffic/hosts": Record<string, unknown>;
  "GET /api/triggers": Record<string, unknown>;
  "POST /api/triggers": Record<string, unknown>;
  "PATCH /api/triggers/{tid}": Record<string, unknown>;
  "DELETE /api/triggers/{tid}": Record<string, unknown>;
  "GET /api/tsec/challenges": Record<string, unknown>;
  "POST /api/tsec/close": Record<string, unknown>;
  "GET /api/tsec/hint": Record<string, unknown>;
  "POST /api/tsec/preflight": Record<string, unknown>;
  "POST /api/tsec/run": Record<string, unknown>;
  "POST /api/tsec/start": Record<string, unknown>;
  "GET /api/tsec/status": Record<string, unknown>;
  "POST /api/tsec/stop": Record<string, unknown>;
  "POST /api/tsec/submit": Record<string, unknown>;
  "POST /api/update/apply": Record<string, unknown>;
  "GET /api/update/check": Record<string, unknown>;
  "POST /api/update/rollback": Record<string, unknown>;
  "GET /api/update/settings": Record<string, unknown>;
  "PUT /api/update/settings": Record<string, unknown>;
  "GET /api/update/stream": Record<string, unknown>;
  "GET /api/version": Record<string, unknown>;
  "POST /api/visibility/skill/toggle": Record<string, unknown>;
  "GET /api/visibility/skill/{name}": Record<string, unknown>;
  "POST /api/visibility/toggle": Record<string, unknown>;
  "GET /api/visibility/{kind}/{vid}": Record<string, unknown>;
  "DELETE /api/workspace/delete": Record<string, unknown>;
  "GET /api/workspace/download": unknown;
  "GET /api/workspace/list": Record<string, unknown>;
  "POST /api/workspace/mkdir": Record<string, unknown>;
  "GET /api/workspace/preview": Record<string, unknown>;
  "GET /api/workspace/read": Record<string, unknown>;
  "POST /api/workspace/upload": Record<string, unknown>;
  "POST /api/workspace/write": Record<string, unknown>;
  "GET /oast/{token}": unknown;
  "POST /oast/{token}": unknown;
  "PUT /oast/{token}": unknown;
}
