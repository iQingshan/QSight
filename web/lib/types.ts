export type TaskStatus = "queued" | "running" | "paused" | "done" | "failed" | "stopped";

export interface Task {
  id: string;
  title: string;
  goal: string;
  scope: string[];
  status: TaskStatus;
  category: string;
  mode?: string;
  success_criteria?: string;
  rounds: number;
  token_used: number;
  terminal_reason?: string | null;
  created_at: string;
  updated_at?: string;
  counts?: Record<string, number>;
  coverage?: Record<string, number>;
}

export interface Activity {
  id: number;
  task_id: string;
  seq: number;
  intent_id: number;
  worker: string;
  kind: string;
  title: string;
  body: string;
  created_at: string;
}

/** Proof Object 2.0 证书摘要（列表接口随 finding 附带；无证书时 proof 为 null/缺省）。 */
export interface FindingProofSummary {
  proof_id?: string;
  proof_level?: number;
  proof_basis?: string;
  /** 离线校验 + 哈希链校验均通过才为 true */
  verified?: boolean;
  certificate_digest?: string;
  [key: string]: unknown;
}

export interface Finding {
  id: number;
  title: string;
  severity: string;
  status: string;
  evidence: string;
  created_at: string;
  intent_id?: number;
  updated_at?: string;
  /** 所属任务（全库列表按它 join 任务标题 / 状态） */
  task_id?: string;
  /** 候选 / verified / not_reproduced / discarded（shannon 式候选池） */
  verify_state?: string;
  verify_note?: string;
  verified_by?: number;
  /** 处置状态：open / fixed / accepted（独立于 verify_state；fixed 仅限 proof-backed verified） */
  disposition?: string;
  impact_state?: string;
  affected_endpoints?: string[];
  /** 最新一张 Proof Object 证书摘要（GET /api/findings 附带；无证书为 null） */
  proof?: FindingProofSummary | null;
  /** 该 finding 的全部证书摘要（链顺序） */
  proofs?: FindingProofSummary[];
  /** 最新证书是否通过校验 */
  proof_verified?: boolean;
}

export interface Asset {
  id: number;
  type: string;
  value: string;
  url?: string | null;
  port?: number | null;
  last_seen: string;
}

export interface Approval {
  id: number;
  task_id: string;
  intent_id: number;
  tool: string;
  command: string;
  reason: string;
  status: "pending" | "allow" | "deny" | "expired";
  created_at: string;
}

export interface GraphNode {
  id: number;
  kind: string;
  state: string;
  summary: string;
  /** 有界图默认带完整字段；`?fields=lite` 时只回 id/kind/state/summary/worker/时间。 */
  detail?: string;
  payload?: Record<string, unknown>;
  worker?: string;
  created_at: string;
  updated_at?: string;
}

export interface Graph {
  nodes: GraphNode[];
  edges: { from_id: number; to_id: number; kind: string }[];
  anchors: { node_id: number; asset_id: number }[];
  /** 全量规模（本次可能只返回有界子集） */
  total_nodes: number;
  total_edges: number;
  total_anchors: number;
  /** 生效的节点上限（`full` 时等于 total_nodes） */
  limit: number;
  /** 生效的锚点上限（`full` 且未显式指定时等于 total_anchors） */
  anchor_limit: number;
  /** 是否以完整图模式返回（`?full=1` 或显式 limit ≥ 总量） */
  full: boolean;
  /** 是否有节点/边/锚点被裁掉 */
  truncated: boolean;
  fields?: "full" | "lite";
}

export interface Stats {
  tasks: number;
  running: number;
  done: number;
  tokens: number;
  findings: number;
  assets: number;
  subscribers?: number;
  paused?: number;
  awaiting_approval?: number;
}

/* ------------------------------------------------------------------ */
/* 问题 / 尝试控制面（GET /api/tasks/{id}/questions）                    */
/* ------------------------------------------------------------------ */

/** 一个信息问题（control_plane.list_questions 行 + 规范化字段）。 */
export interface TaskQuestion {
  task_id: string;
  question_key: string;
  question_text: string;
  /** open / resolved（其他值原样展示） */
  status: string;
  /** observed = 观察到证据即可解决；verified = 需要独立验证 */
  resolution_policy: string;
  lane: string;
  max_parallel: number;
  action_key: string;
  expected_assertions: string[];
  priority: number;
  resolved_by: string;
  resolved_by_ref: string;
  resolved_event_seq: number;
  resolved_at: string;
  created_at: string;
  updated_at: string;
}

export type QuestionAttemptState =
  | "active"
  | "resolving"
  | "lease_expired"
  | "superseded"
  | "queued"
  | "finished"
  | "failed"
  | "cancelled"
  | "no_lease"
  | "inactive";

/** 一行 attempt_claims：当前持有（或曾持有）尝试租约的意图，join 了意图摘要/状态/worker。 */
export interface QuestionAttemptClaim {
  task_id: string;
  question_key: string;
  question_status: string;
  intent_id: number;
  slot: number;
  /** claim 的 owner（attempt_claims.worker） */
  worker: string;
  /** 仅 6 位前缀；完整 claim_token 不会由 API 返回 */
  claim_token_prefix: string;
  lease_until: number;
  lease_remaining_s: number;
  lease_alive: boolean;
  created_at: string;
  updated_at: string;
  intent_summary: string;
  intent_state: string;
  intent_worker: string;
  attempt_state: QuestionAttemptState;
  cancel_requested: boolean;
  superseded: boolean;
  attempt_status: string;
  cancel_reason: string;
  superseded_by: string;
  resolved_self: boolean;
}

/** 尚未持有 attempt claim 的关联意图：排队中 / 已完成 / 失败 / 已取消或被取代。 */
export interface QuestionAttemptIntent {
  task_id: string;
  question_key: string;
  intent_id: number;
  intent_summary: string;
  intent_state: string;
  intent_worker: string;
  attempt_state: QuestionAttemptState;
  cancel_requested: boolean;
  superseded: boolean;
  attempt_status: string;
  cancel_reason: string;
  superseded_by: string;
  resolved_self: boolean;
  claim_released: boolean;
  created_at: string;
  updated_at: string;
}

/** action_claims：一个共享动作当前由哪个意图独占。 */
export interface QuestionActionClaim {
  task_id: string;
  action_key: string;
  intent_id: number;
  worker: string;
  claim_token_prefix: string;
  lease_until: number;
  lease_remaining_s: number;
  lease_alive: boolean;
  created_at: string;
  updated_at: string;
  intent_summary: string;
  intent_state: string;
  intent_worker: string;
  question_key: string;
  question_status: string;
  cancel_requested: boolean;
  superseded: boolean;
}

/** object_locks：状态变更动作对某个对象的写锁。 */
export interface QuestionObjectLock {
  task_id: string;
  object_key: string;
  intent_id: number;
  worker: string;
  claim_token_prefix: string;
  lease_until: number;
  lease_remaining_s: number;
  lease_alive: boolean;
  created_at: string;
  updated_at: string;
  intent_summary: string;
  intent_state: string;
  intent_worker: string;
  action_key: string;
  question_key: string;
}

/** action_waiters：因共享动作被占用而排队等待的问题/意图。 */
export interface QuestionActionWaiter {
  task_id: string;
  action_key: string;
  question_key: string;
  intent_id: number;
  created_at: string;
  intent_summary: string;
  intent_state: string;
  intent_worker: string;
  question_status: string;
  question_text: string;
}

export interface TaskQuestionCounts {
  questions: number;
  open: number;
  resolved: number;
  other: number;
  attempts: number;
  active_attempts: number;
  queued_attempts: number;
  attempt_intents: number;
  attempt_intents_total: number;
  action_claims: number;
  action_waiters: number;
  object_locks: number;
}

export interface TaskQuestionsResponse {
  task_id: string;
  task_status: string;
  /** false = 控制面表缺失或读取不完整；数组仍返回（可能为空） */
  available: boolean;
  generated_at: string;
  /** 服务端时钟（epoch 秒），用于租约倒计时/过期判断 */
  server_time: number;
  questions: TaskQuestion[];
  attempt_claims: QuestionAttemptClaim[];
  /** 无 claim 的关联意图（排队/历史/取消/取代），每问题最多返回最近 12 条 */
  attempt_intents: QuestionAttemptIntent[];
  action_claims: QuestionActionClaim[];
  action_waiters: QuestionActionWaiter[];
  object_locks: QuestionObjectLock[];
  counts: TaskQuestionCounts;
}

/* ------------------------------------------------------------------ */
/* 资产测绘（FOFA / Hunter / Quake，docs/370）                          */
/* ------------------------------------------------------------------ */

/** 内置三家测绘引擎；后端若新增 adapter，kind 仍按字符串原样传递。 */
export type AssetSearchProviderKind = "fofa" | "hunter" | "quake";
export type AssetSearchProviderId = AssetSearchProviderKind | string;

/** 单家测绘引擎的配置状态（GET /api/asset-search/providers 归一化后）。
 *  密钥只写不读：这里只有 configured 标记，**绝不含明文 api_key**。 */
export interface AssetSearchProvider {
  kind: AssetSearchProviderId;
  /** 展示名（FOFA / Hunter / Quake；缺省时前端按 kind 映射）。 */
  label: string;
  /** 是否启用（只有「已启用且已配置密钥」的引擎才会出现在任务检索里）。 */
  enabled: boolean;
  /** 是否已配置密钥（后端只返回标记，不回显密钥）。 */
  configured: boolean;
  /** 后端判定：enabled && configured（可用）。 */
  usable: boolean;
  base_url: string;
  /** 后端拼接好的实际 API 端点（只读展示用；base_url 为其源站）。 */
  endpoint?: string;
  /** 邮箱同样只写不回显：这里恒为空字符串；是否已配置见 email_configured。 */
  email: string;
  email_configured: boolean;
  query_template: string;
  max_results?: number;
  page_size?: number;
  max_pages?: number;
  timeout_s?: number;
  rate_limit_s?: number;
  max_retries?: number;
  retry_backoff_s?: number;
  /** 可提供密钥的环境变量名（仅提示用）。 */
  env_key?: string;
  /** 后端默认值（重置/占位提示用）。 */
  defaults: AssetSearchProviderConfig;
  /** 后端允许的 base_url 白名单（防 SSRF，仅用于提示）。 */
  base_url_allowed?: string[];
  /** 后端补充说明 / 最近一次错误。 */
  note?: string;
  error?: string;
  [key: string]: unknown;
}

/** 单家测绘引擎的可写字段（PUT /api/asset-search/providers/{kind} 请求体）。
 *  api_key 只写：留空/不传表示保持已保存的密钥不变。 */
export interface AssetSearchProviderConfig {
  enabled?: boolean;
  base_url?: string;
  email?: string;
  api_key?: string;
  query_template?: string;
  max_results?: number;
  page_size?: number;
  max_pages?: number;
  timeout_s?: number;
  rate_limit_s?: number;
}

/** 归一化后的单家引擎配置（数值字段已解析为 number | undefined）。 */
export interface AssetSearchProviderResolved extends AssetSearchProvider {
  defaults: AssetSearchProviderConfig;
}

/** 预览请求（POST /api/tasks/{task_id}/asset-search/preview）。 */
export interface AssetSearchPreviewRequest {
  providers?: string[];
  raw_query?: string;
  query_template?: string;
  max_results?: number;
}

/** 单条归一化测绘结果（后端可能带更多原始字段，统一收在索引签名里）。 */
export interface AssetSearchItem {
  provider: string;
  query?: string;
  host?: string;
  ip?: string;
  port?: number | null;
  url?: string;
  title?: string;
  product?: string;
  service?: string;
  root_domain?: string;
  /** 是否在任务授权范围内（仅 in_scope && !duplicate && !dropped 才允许勾选导入）。 */
  in_scope?: boolean;
  /** 范围外（被 ScopePolicy 丢弃）。 */
  dropped?: boolean;
  /** 与已有资产或同批结果重复。 */
  duplicate?: boolean;
  /** 后端给出的可导入判定（等价于 in_scope && !duplicate && !dropped）。 */
  importable?: boolean;
  /** 后端预览条目的稳定 key（导入时随条目回传）。 */
  key?: string;
  /** 后端预览行的唯一 id（形如 asr_...#<index>）；key 在重复行上可能相同，列表 key 优先用它。 */
  uid?: string;
  /** 规范化资产类型 / 值（非 Web 服务如 ssh 可能没有 url，asset_value=host:port）。 */
  asset_type?: string;
  asset_value?: string;
  /** 后端判定原因代码：in_scope / out_of_scope / url_out_of_scope / host_url_mismatch / invalid_host / unsupported_scheme / duplicate。 */
  reason_code?: string;
  /** 丢弃/重复原因（后端可选）。 */
  reason?: string;
  drop_reason?: string;
  duplicate_of?: string | number | null;
  [key: string]: unknown;
}

/** 预览计数（后端 counts 可能只给一部分，缺省由前端按 items 兜底）。 */
export interface AssetSearchCounts {
  total: number;
  in_scope: number;
  dropped: number;
  duplicate: number;
  importable: number;
  [key: string]: number | undefined;
}

/** provider 级错误/警告（字符串或 {provider, error} 归一化后）。 */
export interface AssetSearchIssue {
  provider?: string;
  kind?: string;
  target?: string;
  query?: string;
  code?: string;
  error: string;
  message?: string;
  detail?: string;
  [key: string]: unknown;
}

/** 预览实际执行的单条查询（多根域 / 多目标时可能一个引擎多条）。 */
export interface AssetSearchQuery {
  provider: string;
  query: string;
  target?: string;
}

/** 预览响应（api 层归一化后；items/counts/errors 一定存在）。 */
export interface AssetSearchPreview {
  ok: boolean;
  task_id?: string;
  preview_id?: string;
  fetched_at?: string;
  scope: string[];
  root_domains: string[];
  providers: string[];
  items: AssetSearchItem[];
  counts: AssetSearchCounts;
  errors: AssetSearchIssue[];
  warnings: string[];
  /** 本次预览实际使用的查询（provider → query），后端给出时回显。 */
  queries: Record<string, string>;
  /** 完整查询列表（provider + query + target），用于多根域时完整回显。 */
  queryList: AssetSearchQuery[];
  raw?: Record<string, unknown>;
}

/** 导入响应（POST /api/tasks/{task_id}/asset-search/import，归一化后）。 */
export interface AssetSearchImportResult {
  ok: boolean;
  imported: number;
  skipped: number;
  dropped: number;
  duplicates: number;
  asset_ids: (number | string)[];
  message: string;
  errors: AssetSearchIssue[];
  /** 被后端判定为无效（非范围外/非重复）的条数，属于 skipped 的一部分。 */
  invalid: number;
  runs_refreshed?: boolean;
  raw?: Record<string, unknown>;
}

/** 运行历史条目（GET /api/tasks/{task_id}/asset-search/runs，归一化后）。 */
export interface AssetSearchRun {
  id: string;
  created_at: string;
  providers: string[];
  query: string;
  max_results?: number;
  total: number;
  in_scope: number;
  dropped: number;
  duplicate: number;
  imported: number;
  skipped: number;
  status: string;
  error: string;
  errors: AssetSearchIssue[];
  [key: string]: unknown;
}

/** 单引擎连通性/查询测试响应（POST /api/asset-search/test，归一化后）。 */
export interface AssetSearchTestResult {
  ok: boolean;
  kind: string;
  message: string;
  error: string;
  latency_ms?: number;
  query?: string;
  result_count?: number;
  raw?: Record<string, unknown>;
}

/** 保存单家引擎配置的结果（PUT /api/asset-search/providers/{kind}）。 */
export interface AssetSearchSaveResult {
  ok: boolean;
  provider?: AssetSearchProvider;
  message?: string;
  raw?: Record<string, unknown>;
}

/* ------------------------------------------------------------------ */
/* 安全围栏与显式授权（GET/POST /api/tasks/{id}/safety*）               */
/* 响应结构对应 qsight/core/safety_fence.py 的 status / grant_approval  */
/* ------------------------------------------------------------------ */

/** 一条由操作员显式授予的 scoped 授权（status.active_grants / approve 返回的 grant）。 */
export interface SafetyGrant {
  id: string;
  task_id?: string;
  tool?: string;
  action?: string;
  target?: string;
  method?: string;
  object_ids?: string[];
  allow_mass?: boolean;
  max_actions?: number;
  used?: number;
  created_at?: string;
  expires_at?: string;
  granted_by?: string;
  note?: string;
  last_used_at?: string;
  [key: string]: unknown;
}

/** 拦截事件里自带的审批建议（safety_fence._approval_payload；可一键填入授权表单）。 */
export interface SafetyApprovalSuggestion {
  tool?: string;
  action?: string;
  target?: string;
  method?: string;
  object_ids?: string[];
  max_actions?: number;
  ttl_s?: number;
  allow_mass?: boolean;
  note?: string;
  [key: string]: unknown;
}

/** 一条安全围栏事件（status.events；服务端只返回最近 10 条）。 */
export interface SafetyEvent {
  id?: string;
  ts?: string;
  effect?: string;
  impact?: string;
  kind?: string;
  tool?: string;
  method?: string;
  target?: string;
  object_ids?: string[];
  objects?: number;
  mass?: boolean;
  summary?: string;
  message?: string;
  fingerprint?: string;
  grant_id?: string;
  approval?: SafetyApprovalSuggestion;
  [key: string]: unknown;
}

/** 写入预算/窗口计数（status.writes）。 */
export interface SafetyWrites {
  window_s?: number;
  recent?: number;
  burst_limit?: number;
  same_target_limit?: number;
  total?: number;
  [key: string]: unknown;
}

/** 重复动作指纹计数（status.top_fingerprints）。 */
export interface SafetyFingerprint {
  fingerprint?: string;
  tool?: string;
  kind?: string;
  target?: string;
  executed?: number;
  denied?: number;
  canary?: number;
  [key: string]: unknown;
}

/** GET /api/tasks/{id}/safety 的只读状态（stats / active grants / recent events / write budget）。 */
export interface SafetyStatus {
  schema?: string | number;
  task_id?: string;
  generated_at?: string;
  enabled?: boolean;
  policy?: {
    mode?: string;
    destructive?: string;
    mass_mutation?: string;
    credential_changing?: string;
    minimal_proof_first?: boolean;
    repeat?: Record<string, number | undefined>;
    write_budget?: { window_s?: number; write_burst?: number; same_target_writes?: number };
    [key: string]: unknown;
  };
  counts?: Record<string, number>;
  decisions?: Record<string, number>;
  blocked_total?: number;
  approved_total?: number;
  canary_total?: number;
  destructive_total?: number;
  destructive_executed?: number;
  credential_changing_total?: number;
  event_count?: number;
  events?: SafetyEvent[];
  last_event?: SafetyEvent | null;
  active_grants?: SafetyGrant[];
  grants_total?: number;
  canaries?: SafetyCanary[];
  canary_registry_mode?: string;
  grant_requests?: SafetyGrantRequestItem[];
  grant_requests_pending?: number;
  writes?: SafetyWrites;
  top_fingerprints?: SafetyFingerprint[];
  has_blocks?: boolean;
  needs_attention?: boolean;
  [key: string]: unknown;
}

/** 显式登记的自建 canary（任务级；用于单对象凭据变更归属判定）。 */
export interface SafetyCanary {
  name: string;
  credential_id?: number;
  note?: string;
  added_by?: string;
  added_at?: string;
}

/** agent 提交的 scoped 授权申请；只有操作员批准后才会生成 grant。 */
export interface SafetyGrantRequestItem {
  id: string;
  task_id?: string;
  status: "pending" | "approved" | "denied" | string;
  tool?: string;
  action?: string;
  target?: string;
  method?: string;
  object_ids?: string[];
  allow_mass?: boolean;
  max_actions?: number;
  ttl_s?: number;
  note?: string;
  reason?: string;
  requested_by?: string;
  created_at?: string;
  resolved_at?: string;
  resolved_by?: string;
  grant_id?: string;
  resolution_note?: string;
}

/** POST /api/tasks/{id}/safety/approve 请求体（字段名与后端 SafetyGrantRequest 完全一致）。 */
export interface SafetyGrantRequest {
  tool: string;
  action: string;
  target: string;
  method: string;
  object_ids: string[];
  max_actions: number;
  ttl_s: number;
  allow_mass: boolean;
  granted_by: string;
  note: string;
}

/** POST /api/tasks/{id}/safety/approve 响应：新授权 + 刷新后的状态。 */
export interface SafetyApproveResponse {
  ok: boolean;
  grant: SafetyGrant;
  status: SafetyStatus;
}

/** POST /api/tasks/{id}/safety/revoke 响应：被撤销的授权 id + 刷新后的状态。 */
export interface SafetyRevokeResponse {
  ok: boolean;
  revoked: string;
  status: SafetyStatus;
}

/** 任务级自治配置：observe / guarded / bounded / delegated。 */
export interface AutonomyStandingGrant {
  tool: string;
  action: string;
  target: string;
  method?: string;
  object_ids?: string[];
  max_actions?: number;
  ttl_s?: number;
  allow_mass?: boolean;
  note?: string;
}

export interface AutonomyProfile {
  task_id?: string;
  mode: "observe" | "guarded" | "bounded" | "delegated" | string;
  standing_grants?: AutonomyStandingGrant[];
  grant_ids?: string[];
  updated_at?: string;
  updated_by?: string;
  note?: string;
}

export interface AutonomyScorecard {
  mode?: string;
  autonomy_ratio?: number | null;
  auto_decisions?: number;
  human_interventions?: number;
  active_grants?: number;
  standing_grants?: number;
  safety?: { approved?: number; canary?: number; blocked?: number; destructive_executed?: number };
  chain_followups?: number;
  strategy_memories?: number;
  strategy_positive?: number;
  strategy_negative?: number;
  verified_proof?: number;
  impact_proven?: number;
}

export interface AutonomyStatusResponse {
  ok?: boolean;
  profile: AutonomyProfile;
  scorecard: AutonomyScorecard;
  brief?: string;
}
