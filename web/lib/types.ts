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
