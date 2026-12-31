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

export interface Finding {
  id: number;
  title: string;
  severity: string;
  status: string;
  evidence: string;
  created_at: string;
  intent_id?: number;
  updated_at?: string;
  /** 候选 / verified / not_reproduced / discarded（shannon 式候选池） */
  verify_state?: string;
  verify_note?: string;
  verified_by?: number;
  /** 处置状态：open / fixed / accepted（独立于 verify_state；fixed 仅限 proof-backed verified） */
  disposition?: string;
  impact_state?: string;
  affected_endpoints?: string[];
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
