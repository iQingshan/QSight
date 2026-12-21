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
  detail: string;
  created_at: string;
}

export interface Graph {
  nodes: GraphNode[];
  edges: { from_id: number; to_id: number; kind: string }[];
  anchors: { node_id: number; asset_id: number }[];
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
