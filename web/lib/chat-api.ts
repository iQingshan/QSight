/**
 * Chat v2 / Finding Sidecar 的 REST + SSE 客户端。
 *
 * 所有非 2xx（以及 200 但 {ok:false}）都抛 ApiError（status/detail/retryable）。
 * 请求/响应都做防御性归一化，后端附加字段不会导致崩溃。
 */
import {
  ApiError,
  abortError,
  apiErrorFromBody,
  errorText,
  isAbortError,
  type ApiErrorOptions,
} from "./chat-errors";
import {
  normalizeMessage,
  normalizeProposal,
  normalizeSession,
  type ChatMessage,
  type ChatProposal,
  type ChatSession,
  type ChatStreamEvent,
  type ChatStreamRequest,
  type ChatSyncReply,
} from "./chat-types";
import { postChatStream, readChatToken, type PostChatStreamOptions } from "./chat-sse";

export { ApiError, errorText, isAbortError } from "./chat-errors";
export {
  normalizeMessage,
  normalizeProposal,
  normalizeSession,
  normalizeCitation,
  normalizeToolEvent,
  idKey,
  numericTargetOf,
  usageTotal,
} from "./chat-types";
export type {
  ChatCitation,
  ChatMessage,
  ChatMode,
  ChatProposal,
  ChatSession,
  ChatStreamEvent,
  ChatStreamRequest,
  ChatSyncReply,
  ChatToolEvent,
  ChatUsage,
} from "./chat-types";

const DEFAULT_BASE = "/api/chat";

export interface ChatApiOptions {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  /** 覆盖 Authorization token；默认读 localStorage qsight.token。 */
  token?: string;
  /** 默认 /api/chat（测试可注入绝对地址）。 */
  baseUrl?: string;
}

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function str(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return "";
}

function enc(v: string | number): string {
  return encodeURIComponent(String(v));
}

function baseOf(opts?: ChatApiOptions): string {
  return (opts?.baseUrl || DEFAULT_BASE).replace(/\/+$/, "");
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

async function request<T>(path: string, init: RequestInit = {}, opts: ChatApiOptions = {}): Promise<T> {
  const fetchFn: typeof fetch | undefined = opts.fetchImpl ?? (typeof fetch !== "undefined" ? fetch : undefined);
  if (!fetchFn) throw new ApiError(0, "当前环境不支持 fetch", { retryable: false });
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
  if (init.headers && typeof init.headers === "object" && !Array.isArray(init.headers)) {
    for (const [k, v] of Object.entries(init.headers as Record<string, string>)) headers[k] = v;
  }
  const token = opts.token !== undefined ? opts.token : readChatToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetchFn(path, { ...init, headers, signal: opts.signal, cache: "no-store" });
  } catch (e) {
    if (isAbortError(e) || opts.signal?.aborted) {
      throw isAbortError(e) ? e : abortError();
    }
    throw new ApiError(0, `无法连接后端：${e instanceof Error ? e.message : String(e)}`, {
      retryable: true,
      cause: e,
    });
  }
  let text = "";
  try {
    text = await res.text();
  } catch (e) {
    if (isAbortError(e) || opts.signal?.aborted) throw isAbortError(e) ? e : abortError();
    text = "";
  }
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    throw apiErrorFromBody(res.status, data, res.statusText || `HTTP ${res.status}`, text);
  }
  if (isObj(data) && data.ok === false) {
    const status = typeof data.status === "number" && data.status >= 400 ? data.status : 400;
    throw apiErrorFromBody(status, data, `请求失败（HTTP ${res.status}）`, text);
  }
  return data as T;
}

function unwrapSession(data: unknown): ChatSession {
  if (isObj(data)) {
    if (isObj(data.session)) return normalizeSession(data.session);
    if (data.id || data.session_id) return normalizeSession(data);
  }
  return normalizeSession(data);
}

/* ------------------------------------------------------------------ */
/* 会话                                                                */
/* ------------------------------------------------------------------ */

export interface ListSessionsParams {
  task_id?: string;
  finding_id?: string | number;
  limit?: number;
}

export async function listSessions(params: ListSessionsParams = {}, opts?: ChatApiOptions): Promise<ChatSession[]> {
  const q = buildQuery({
    task_id: params.task_id,
    finding_id: params.finding_id === undefined || params.finding_id === null ? undefined : String(params.finding_id),
    limit: params.limit,
  });
  const data = await request<unknown>(`${baseOf(opts)}/sessions${q}`, { method: "GET" }, opts);
  const rawItems = Array.isArray(data) ? data : isObj(data) && Array.isArray(data.items) ? data.items : [];
  return rawItems
    .map(normalizeSession)
    .filter((s) => !!s.id)
    .sort((a, b) => timeOf(b.updated_at ?? b.created_at) - timeOf(a.updated_at ?? a.created_at));
}

function timeOf(v: string | undefined): number {
  if (!v) return 0;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : 0;
}

export interface CreateSessionBody {
  task_id?: string;
  finding_id?: string | number;
  mode?: string;
  title?: string;
}

export async function createSession(body: CreateSessionBody = {}, opts?: ChatApiOptions): Promise<ChatSession> {
  const payload: Record<string, unknown> = {};
  if (body.task_id) payload.task_id = body.task_id;
  if (body.finding_id !== undefined && body.finding_id !== null && body.finding_id !== "") payload.finding_id = body.finding_id;
  if (body.mode) payload.mode = body.mode;
  if (body.title) payload.title = body.title;
  const data = await request<unknown>(`${baseOf(opts)}/sessions`, { method: "POST", body: JSON.stringify(payload) }, opts);
  return unwrapSession(data);
}

export async function getSession(sid: string, opts?: ChatApiOptions): Promise<ChatSession> {
  const data = await request<unknown>(`${baseOf(opts)}/sessions/${enc(sid)}`, { method: "GET" }, opts);
  return unwrapSession(data);
}

export interface MessagesResponse {
  session: ChatSession | null;
  items: ChatMessage[];
  proposals: ChatProposal[];
}

export interface RawMessagesResponse {
  session?: ChatSession | null;
  items: ChatMessage[];
  proposals: ChatProposal[];
}

export async function getMessages(sid: string, opts?: ChatApiOptions): Promise<MessagesResponse> {
  const data = await request<unknown>(`${baseOf(opts)}/sessions/${enc(sid)}/messages`, { method: "GET" }, opts);
  const rec = isObj(data) ? data : {};
  const rawItems = Array.isArray(rec.items) ? rec.items : Array.isArray(rec.messages) ? rec.messages : Array.isArray(data) ? data : [];
  const rawProposals = Array.isArray(rec.proposals) ? rec.proposals : [];
  const items = rawItems.map(normalizeMessage);
  const proposals = rawProposals
    .map(normalizeProposal)
    .filter((p) => p.id !== "" || !!p.kind);
  const session = isObj(rec.session) ? normalizeSession(rec.session) : null;
  return { session, items, proposals };
}

export interface UpdateSessionPatch {
  title?: string;
  mode?: string;
  confirm?: boolean;
}

export async function updateSession(sid: string, patch: UpdateSessionPatch, opts?: ChatApiOptions): Promise<ChatSession> {
  const payload: Record<string, unknown> = {};
  if (patch.title !== undefined) payload.title = patch.title;
  if (patch.mode !== undefined) payload.mode = patch.mode;
  if (patch.confirm !== undefined) payload.confirm = patch.confirm;
  const data = await request<unknown>(`${baseOf(opts)}/sessions/${enc(sid)}`, { method: "PATCH", body: JSON.stringify(payload) }, opts);
  return unwrapSession(data);
}

export async function renameSession(sid: string, title: string, opts?: ChatApiOptions): Promise<ChatSession> {
  return updateSession(sid, { title }, opts);
}

/**
 * 切换模式。切到 'action' 必须带 confirm:true（由用户点击“允许旁路探测”后调用）；
 * 切回 'read' 不需要 confirm。
 */
export async function setSessionMode(
  sid: string,
  mode: "read" | "action" | string,
  confirm?: boolean,
  opts?: ChatApiOptions,
): Promise<ChatSession> {
  const patch: UpdateSessionPatch = { mode };
  if (confirm !== undefined) patch.confirm = confirm;
  return updateSession(sid, patch, opts);
}

export async function deleteSession(sid: string, opts?: ChatApiOptions): Promise<{ ok: boolean }> {
  const data = await request<unknown>(`${baseOf(opts)}/sessions/${enc(sid)}`, { method: "DELETE" }, opts);
  return { ok: !(isObj(data) && data.ok === false) };
}

export async function stopSession(sid: string, opts?: ChatApiOptions): Promise<{ ok: boolean; active?: boolean }> {
  const data = await request<unknown>(`${baseOf(opts)}/sessions/${enc(sid)}/stop`, { method: "POST", body: "{}" }, opts);
  const rec = isObj(data) ? data : {};
  return { ok: rec.ok !== false, active: typeof rec.active === "boolean" ? rec.active : undefined };
}

export async function getSessionStatus(sid: string, opts?: ChatApiOptions): Promise<Record<string, unknown>> {
  const data = await request<unknown>(`${baseOf(opts)}/sessions/${enc(sid)}/status`, { method: "GET" }, opts);
  return isObj(data) ? (isObj(data.status) ? data.status : data) : {};
}

/* ------------------------------------------------------------------ */
/* 流式对话                                                            */
/* ------------------------------------------------------------------ */

export interface ChatStreamOptions extends Omit<PostChatStreamOptions, "url"> {
  baseUrl?: string;
}

/** POST /api/chat/stream，消费 SSE，把归一化事件交给 onEvent。 */
export async function streamChat(body: ChatStreamRequest, options: ChatStreamOptions): Promise<void> {
  const { baseUrl, ...rest } = options;
  return postChatStream(body, { ...rest, url: `${baseOf({ baseUrl })}/stream` });
}

/* ------------------------------------------------------------------ */
/* 旧同步接口（兼容）                                                   */
/* ------------------------------------------------------------------ */

export interface ChatSyncBody {
  message: string;
  session_id?: string;
  task_id?: string;
}

/** POST /api/chat（非流式旧接口）。无会话时服务端会创建；返回 reply/tool_calls。 */
export async function chatSync(body: ChatSyncBody, opts?: ChatApiOptions): Promise<ChatSyncReply> {
  const payload: Record<string, unknown> = { message: body.message };
  if (body.session_id) payload.session_id = body.session_id;
  if (body.task_id) payload.task_id = body.task_id;
  const data = await request<unknown>(`${baseOf(opts)}`, { method: "POST", body: JSON.stringify(payload) }, opts);
  const rec = isObj(data) ? data : {};
  const msg = isObj(rec.message) ? normalizeMessage(rec.message) : null;
  const session = isObj(rec.session) ? normalizeSession(rec.session) : null;
  const reply = typeof rec.reply === "string" ? rec.reply : (msg?.content ?? "");
  const toolCalls: { tool: string; args?: Record<string, unknown> }[] = [];
  const rawCalls = Array.isArray(rec.tool_calls) ? rec.tool_calls : msg?.tool_calls ?? [];
  for (const c of rawCalls) {
    if (isObj(c)) {
      const tool = str(c.tool ?? c.name);
      if (!tool) continue;
      const args = isObj(c.args) ? (c.args as Record<string, unknown>) : undefined;
      toolCalls.push(args ? { tool, args } : { tool });
    }
  }
  return {
    session_id: str(rec.session_id) || session?.id || msg?.session_id || "",
    reply,
    tool_calls: toolCalls,
    model: str(rec.model) || undefined,
    message: msg,
    session,
  };
}

/* ------------------------------------------------------------------ */
/* 提案                                                                */
/* ------------------------------------------------------------------ */

export interface ListProposalsParams {
  session_id?: string;
  status?: string;
}

export async function listProposals(params: ListProposalsParams = {}, opts?: ChatApiOptions): Promise<ChatProposal[]> {
  const q = buildQuery({ session_id: params.session_id, status: params.status });
  const data = await request<unknown>(`${baseOf(opts)}/proposals${q}`, { method: "GET" }, opts);
  const rawItems = Array.isArray(data) ? data : isObj(data) && Array.isArray(data.items) ? data.items : [];
  return rawItems
    .map(normalizeProposal)
    .filter((p) => p.id !== "" || !!p.kind)
    .sort((a, b) => timeOf(a.created_at) - timeOf(b.created_at));
}

export interface ProposalDecision {
  ok: boolean;
  proposal: ChatProposal | null;
  applied_ref?: string;
}

function normalizeDecision(data: unknown, fallbackStatus: string, verb: string): ProposalDecision {
  const rec = isObj(data) ? data : {};
  if (rec.ok === false) {
    throw apiErrorFromBody(400, rec, `${verb}失败`, "");
  }
  const rawP = rec.proposal;
  let proposal: ChatProposal | null = null;
  if (isObj(rawP)) proposal = normalizeProposal(rawP);
  else if (isObj(rec.item)) proposal = normalizeProposal(rec.item);
  const appliedRef = str(rec.applied_ref) || proposal?.applied_ref || undefined;
  // 兼容只返回 {ok:true} 的旧实现：调用方会用本地 proposal 补全。
  if (!proposal && rec.status) {
    proposal = normalizeProposal({ id: rec.id, status: rec.status, applied_ref: appliedRef, ...(isObj(rec.proposal) ? rec.proposal : {}) });
  }
  if (proposal && !proposal.status) proposal = { ...proposal, status: fallbackStatus };
  return { ok: true, proposal, applied_ref: appliedRef };
}

/** POST /api/chat/proposals/{id}/confirm {confirm:true}。 */
export async function confirmProposal(id: string | number, confirm = true, opts?: ChatApiOptions): Promise<ProposalDecision> {
  const data = await request<unknown>(
    `${baseOf(opts)}/proposals/${enc(id)}/confirm`,
    { method: "POST", body: JSON.stringify({ confirm }) },
    opts,
  );
  return normalizeDecision(data, "applied", "确认提案");
}

/** POST /api/chat/proposals/{id}/reject。 */
export async function rejectProposal(id: string | number, opts?: ChatApiOptions): Promise<ProposalDecision> {
  const data = await request<unknown>(
    `${baseOf(opts)}/proposals/${enc(id)}/reject`,
    { method: "POST", body: JSON.stringify({}) },
    opts,
  );
  return normalizeDecision(data, "rejected", "拒绝提案");
}

/* ------------------------------------------------------------------ */
/* 便捷聚合对象                                                        */
/* ------------------------------------------------------------------ */

export const chatApi = {
  listSessions,
  createSession,
  getSession,
  getMessages,
  updateSession,
  renameSession,
  setSessionMode,
  deleteSession,
  stopSession,
  getSessionStatus,
  streamChat,
  chatSync,
  listProposals,
  confirmProposal,
  rejectProposal,
};

export type { ApiErrorOptions };
