/**
 * Chat v2 / Finding Sidecar 前端类型与防御性归一化。
 *
 * 后端契约允许附加字段、旧消息可能只有 tool_calls；这里所有 normalize* 都接受 unknown，
 * 缺字段时给出安全默认值，绝不因脏数据抛错。
 */

export type ChatRole = "user" | "assistant";

/** chat: 普通对话；read: Sidecar 只读；action: Sidecar 行动。 */
export type ChatMode = "chat" | "read" | "action" | string;

export interface ChatCitation {
  kind: string;
  ref: string;
  target_id?: string | number | null;
  label?: string;
  href?: string;
}

/** running 是前端在 tool.start 与 tool.result 之间使用的过渡态。 */
export type ChatToolStatus =
  | "ok"
  | "error"
  | "denied"
  | "pending_confirmation"
  | "timeout"
  | "running"
  | string;

export interface ChatToolEvent {
  call_id: string;
  tool: string;
  args?: unknown;
  status: ChatToolStatus;
  result_excerpt?: string;
  ms?: number;
  refs?: ChatCitation[];
}

/** 旧版消息里的工具调用（只有 tool / args）。 */
export interface LegacyToolCall {
  tool: string;
  args?: Record<string, unknown>;
}

export type ChatMessageStatus = "done" | "stopped" | "error" | "streaming" | string;

export interface ChatMessage {
  id: string | number;
  session_id: string;
  role: ChatRole;
  content: string;
  tool_calls?: LegacyToolCall[];
  citations?: ChatCitation[];
  tool_events?: ChatToolEvent[];
  tokens?: number;
  prompt_tokens?: number;
  completion_tokens?: number;
  status?: ChatMessageStatus;
  error?: string;
  created_at?: string;
  run_id?: string;
  /** 停止原因（由 stopped 事件 / 本地停止写入，可选）。 */
  stop_reason?: string;
  /** 后端附加元信息（如 model）。 */
  meta?: Record<string, unknown>;
  /** 前端乐观占位消息标记（服务端不会返回）。 */
  local?: boolean;
}

export interface ChatSession {
  id: string;
  task_id?: string;
  title?: string;
  finding_id?: string | number | null;
  mode?: ChatMode;
  created_at?: string;
  updated_at?: string;
  /** 消息数（列表接口可选返回）。 */
  messages?: number;
  parent_session_id?: string;
  policy?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export type ChatProposalStatus = "pending" | "applied" | "rejected" | "confirmed" | "cancelled" | string;

export interface ChatProposal {
  id: string | number;
  session_id?: string;
  task_id?: string;
  finding_id?: string | number | null;
  kind: string;
  payload: Record<string, unknown>;
  status: ChatProposalStatus;
  created_at?: string;
  decided_at?: string;
  applied_ref?: string;
  title?: string;
  summary?: string;
  run_id?: string;
  idempotency_key?: string;
  evidence_ids?: unknown[];
}

export interface ChatUsage {
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  [k: string]: unknown;
}

export interface ChatStreamRequest {
  message: string;
  session_id?: string;
  task_id?: string;
  finding_id?: string | number;
  mode?: ChatMode;
  regenerate_message_id?: string | number;
}

/* ------------------------------------------------------------------ */
/* SSE 事件（已归一化；raw 保留原始 data 以便取额外字段）                */
/* ------------------------------------------------------------------ */

type RawObj = Record<string, unknown>;

export type ChatStreamEvent =
  | {
      type: "session";
      session: ChatSession | null;
      run_id: string;
      user_message_id?: string | number;
      assistant_message_id?: string | number;
      user_message?: ChatMessage | null;
      assistant_message?: ChatMessage | null;
      raw: RawObj;
    }
  | {
      type: "status";
      phase?: string;
      message?: string;
      status?: string;
      run_id?: string;
      raw: RawObj;
    }
  | {
      type: "assistant.delta";
      run_id?: string;
      message_id?: string | number;
      delta: string;
      raw: RawObj;
    }
  | {
      type: "tool.start";
      run_id?: string;
      message_id?: string | number;
      call_id: string;
      tool: string;
      args?: unknown;
      raw: RawObj;
    }
  | {
      type: "tool.result";
      run_id?: string;
      message_id?: string | number;
      call_id: string;
      tool?: string;
      status: string;
      result_excerpt?: string;
      ms?: number;
      refs?: unknown[];
      raw: RawObj;
    }
  | {
      type: "citation";
      run_id?: string;
      message_id?: string | number;
      citation: ChatCitation;
      raw: RawObj;
    }
  | {
      type: "action.proposed";
      run_id?: string;
      message_id?: string | number;
      proposal: ChatProposal;
      raw: RawObj;
    }
  | {
      type: "done";
      run_id?: string;
      message_id?: string | number;
      message: ChatMessage | null;
      usage?: ChatUsage;
      model?: string;
      raw: RawObj;
    }
  | {
      type: "stopped";
      run_id?: string;
      message_id?: string | number;
      message: ChatMessage | null;
      reason?: string;
      raw: RawObj;
    }
  | {
      type: "error";
      run_id?: string;
      message_id?: string | number;
      error: string;
      retryable?: boolean;
      raw: RawObj;
    }
  | { type: "ping"; raw: RawObj }
  | { type: "unknown"; event: string; raw: unknown; data?: string };

export type ChatStreamEventType = ChatStreamEvent["type"];

export interface ChatSyncReply {
  session_id: string;
  reply: string;
  tool_calls: { tool: string; args?: Record<string, unknown> }[];
  model?: string;
  /** 兼容后续后端可能新增的字段（message / session 等）。 */
  message?: ChatMessage | null;
  session?: ChatSession | null;
}

/* ------------------------------------------------------------------ */
/* 基础工具                                                            */
/* ------------------------------------------------------------------ */

export function idKey(id: unknown): string {
  if (id === null || id === undefined) return "";
  return String(id);
}

export function sameId(a: unknown, b: unknown): boolean {
  return idKey(a) === idKey(b) && idKey(a) !== "";
}

function isObj(v: unknown): v is RawObj {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function asStr(v: unknown, fallback = ""): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return fallback;
}

function asNum(v: unknown): number | undefined {
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v);
    return Number.isFinite(n) ? n : undefined;
  }
  return undefined;
}

function asStrOrNum(v: unknown): string | number | null | undefined {
  if (typeof v === "string" || typeof v === "number") return v;
  return undefined;
}

function textOf(v: unknown): string {
  if (typeof v === "string") return v;
  if (v === null || v === undefined) return "";
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return "";
  }
}

/** 从 target_id 或 ref（finding#12 / finding:12 / finding/12）取数字 id。 */
export function numericTargetOf(c: { target_id?: unknown; ref?: unknown; kind?: unknown } | null | undefined): number | null {
  if (!c) return null;
  const direct = asNum(c.target_id);
  if (direct !== null && direct !== undefined) return direct;
  const ref = asStr(c.ref);
  const m = /(\d+)\s*$/.exec(ref);
  if (m) {
    const n = Number(m[1]);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* 归一化                                                              */
/* ------------------------------------------------------------------ */

export function normalizeSession(raw: unknown): ChatSession {
  const r = isObj(raw) ? raw : {};
  const s: ChatSession = {
    id: asStr(r.id ?? r.session_id),
    task_id: asStr(r.task_id) || undefined,
    title: asStr(r.title) || undefined,
    finding_id: asStrOrNum(r.finding_id) ?? null,
    mode: asStr(r.mode, "chat") || "chat",
    created_at: asStr(r.created_at) || undefined,
    updated_at: asStr(r.updated_at) || undefined,
    messages: asNum(r.messages ?? r.message_count),
    parent_session_id: asStr(r.parent_session_id) || undefined,
  };
  if (isObj(r.policy)) s.policy = r.policy;
  if (isObj(r.metadata)) s.metadata = r.metadata;
  return s;
}

/** 合并会话信息：只覆盖 incoming 中明确给出的字段，避免把消息数等本地展示字段抹掉。 */
export function mergeSession(base: ChatSession, incoming: ChatSession): ChatSession {
  const out: ChatSession = { ...base };
  if (incoming.id) out.id = incoming.id;
  if (incoming.task_id) out.task_id = incoming.task_id;
  if (incoming.title) out.title = incoming.title;
  if (incoming.mode && incoming.mode !== "chat") out.mode = incoming.mode;
  else if (incoming.mode === "chat" && base.mode !== "read" && base.mode !== "action") out.mode = "chat";
  if (incoming.finding_id !== undefined && incoming.finding_id !== null) out.finding_id = incoming.finding_id;
  if (incoming.created_at) out.created_at = incoming.created_at;
  if (incoming.updated_at) out.updated_at = incoming.updated_at;
  if (typeof incoming.messages === "number") out.messages = incoming.messages;
  if (incoming.parent_session_id) out.parent_session_id = incoming.parent_session_id;
  if (incoming.policy) out.policy = incoming.policy;
  if (incoming.metadata) out.metadata = incoming.metadata;
  return out;
}

export function normalizeCitation(raw: unknown): ChatCitation {
  if (typeof raw === "string") {
    let kind = "";
    let ref = raw;
    let target: string | number | undefined;
    const m = /^([A-Za-z_][\w-]*)[#:/](.+)$/.exec(raw.trim());
    if (m) {
      kind = m[1];
      const tail = m[2];
      if (/^\d+$/.test(tail)) target = Number(tail);
    }
    if (!kind) kind = "ref";
    return { kind, ref, target_id: target };
  }
  const r = isObj(raw) ? raw : {};
  let kind = asStr(r.kind);
  let ref = asStr(r.ref ?? r.reference);
  let target = asStrOrNum(r.target_id ?? r.target);
  let label = asStr(r.label ?? r.title ?? r.text) || undefined;
  let href = asStr(r.href ?? r.url) || undefined;
  if (target === undefined || target === null || target === "") {
    const m = /^([A-Za-z_][\w-]*)[#:/](.+)$/.exec(ref.trim());
    if (m) {
      if (!kind) kind = m[1];
      const tail = m[2];
      if (/^\d+$/.test(tail)) target = Number(tail);
    }
  }
  if (!kind) kind = "ref";
  if (!ref) ref = target !== undefined && target !== null && target !== "" ? `${kind}#${target}` : "";
  if (!label && ref) label = undefined;
  // 只接受 http(s) 或站内绝对路径（拒绝 //host 这类协议相对外链与 javascript:/data:）。
  if (href && !/^(https?:\/\/|\/(?!\/))/i.test(href)) href = undefined;
  const c: ChatCitation = { kind, ref };
  if (target !== undefined && target !== null && target !== "") c.target_id = target;
  if (label) c.label = label;
  if (href) c.href = href;
  return c;
}

export function normalizeToolEvent(raw: unknown): ChatToolEvent {
  const r = isObj(raw) ? raw : {};
  const refsRaw = r.refs;
  const refs = Array.isArray(refsRaw) ? refsRaw.map(normalizeCitation).filter((c) => !!c.ref || !!c.kind) : undefined;
  const ev: ChatToolEvent = {
    call_id: asStr(r.call_id ?? r.callId ?? r.id),
    tool: asStr(r.tool ?? r.name, "tool") || "tool",
    args: r.args ?? r.arguments ?? r.input,
    status: asStr(r.status, "ok") || "ok",
    result_excerpt: textOf(r.result_excerpt ?? r.excerpt ?? r.result ?? r.output) || undefined,
    ms: asNum(r.ms ?? r.duration_ms ?? r.elapsed_ms),
  };
  if (refs && refs.length) ev.refs = refs;
  return ev;
}

function normalizeLegacyToolCalls(raw: unknown): LegacyToolCall[] {
  if (!Array.isArray(raw)) return [];
  const out: LegacyToolCall[] = [];
  for (const item of raw) {
    if (typeof item === "string") {
      if (item) out.push({ tool: item });
      continue;
    }
    if (isObj(item)) {
      const tool = asStr(item.tool ?? item.name);
      if (!tool) continue;
      const args = isObj(item.args) ? (item.args as Record<string, unknown>) : undefined;
      out.push(args ? { tool, args } : { tool });
    }
  }
  return out;
}

export function normalizeMessage(raw: unknown): ChatMessage {
  const r = isObj(raw) ? raw : {};
  const role: ChatRole = asStr(r.role) === "user" ? "user" : "assistant";
  const legacy = normalizeLegacyToolCalls(r.tool_calls);
  let events: ChatToolEvent[] = Array.isArray(r.tool_events) ? r.tool_events.map(normalizeToolEvent) : [];
  if (!events.length && legacy.length) {
    // 旧消息只有 tool_calls：转成等价工具事件展示（状态未知，按已执行处理）。
    events = legacy.map((c, i) => ({
      call_id: `legacy-${i}`,
      tool: c.tool,
      args: c.args,
      status: "ok",
    }));
  }
  const citations = Array.isArray(r.citations)
    ? r.citations
        .map(normalizeCitation)
        .filter((c) => !!c.ref || !!c.kind)
    : [];
  const promptTokens = asNum(r.prompt_tokens);
  const completionTokens = asNum(r.completion_tokens);
  const tokens = asNum(r.tokens ?? r.total_tokens) ?? (promptTokens !== undefined || completionTokens !== undefined ? (promptTokens ?? 0) + (completionTokens ?? 0) : undefined);
  const msg: ChatMessage = {
    id: (asStrOrNum(r.id) ?? "") as string | number,
    session_id: asStr(r.session_id),
    role,
    content: textOf(r.content),
    status: asStr(r.status, "done") || "done",
    created_at: asStr(r.created_at) || undefined,
    run_id: asStr(r.run_id) || undefined,
    tokens,
    prompt_tokens: promptTokens,
    completion_tokens: completionTokens,
    citations,
    tool_events: events,
  };
  const err = asStr(r.error);
  if (err) msg.error = err;
  const stopReason = asStr(r.stop_reason ?? r.reason);
  if (stopReason && msg.status === "stopped") msg.stop_reason = stopReason;
  if (legacy.length) msg.tool_calls = legacy;
  if (isObj(r.meta)) msg.meta = r.meta;
  return msg;
}

export function normalizeProposal(raw: unknown): ChatProposal {
  const r = isObj(raw) ? raw : {};
  let payload: RawObj = {};
  const rawPayload = r.payload ?? r.args ?? r.data;
  if (isObj(rawPayload)) payload = rawPayload;
  else if (typeof rawPayload === "string" && rawPayload.trim()) {
    try {
      const parsed: unknown = JSON.parse(rawPayload);
      payload = isObj(parsed) ? parsed : { raw: rawPayload };
    } catch {
      payload = { raw: rawPayload };
    }
  }
  const p: ChatProposal = {
    id: (asStrOrNum(r.id ?? r.proposal_id) ?? "") as string | number,
    session_id: asStr(r.session_id) || undefined,
    task_id: asStr(r.task_id) || undefined,
    finding_id: asStrOrNum(r.finding_id) ?? null,
    kind: asStr(r.kind ?? r.type),
    payload,
    status: asStr(r.status, "pending") || "pending",
    created_at: asStr(r.created_at) || undefined,
    decided_at: asStr(r.decided_at) || undefined,
    applied_ref: asStr(r.applied_ref) || undefined,
    title: asStr(r.title) || undefined,
    summary: asStr(r.summary) || undefined,
    run_id: asStr(r.run_id) || undefined,
    idempotency_key: asStr(r.idempotency_key) || undefined,
  };
  if (Array.isArray(r.evidence_ids)) p.evidence_ids = r.evidence_ids;
  return p;
}

/** usage → 总 tokens（后端可能只给 total_tokens 或分项）。 */
export function usageTotal(usage: unknown): number | undefined {
  if (!isObj(usage)) return undefined;
  const total = asNum(usage.total_tokens ?? usage.tokens);
  if (total !== undefined) return total;
  const p = asNum(usage.prompt_tokens);
  const c = asNum(usage.completion_tokens);
  if (p !== undefined || c !== undefined) return (p ?? 0) + (c ?? 0);
  return undefined;
}

/** 从任意对象里安全取 Record（用于 SSE data）。 */
export function asRecord(v: unknown): RawObj {
  return isObj(v) ? v : {};
}
