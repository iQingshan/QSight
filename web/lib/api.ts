import type {
  Activity, Approval, Asset, Finding, Graph, Stats, Task, TaskQuestionsResponse,
} from "./types";
import type { SessionsResponse, TimelineResponse, TrafficResponse, ToolHealthResponse } from "./api-types";
import type {
  AutonomyStatusResponse, SafetyApproveResponse, SafetyCanary, SafetyGrantRequest,
  SafetyRevokeResponse, SafetyStatus,
} from "./types";

const TOKEN_KEY = "qsight.token";

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) || "";
}
export function setToken(t: string) {
  localStorage.setItem(TOKEN_KEY, t);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, { ...init, headers: { ...headers, ...(init?.headers || {}) } });
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const msg = (data && (data.error || data.detail)) || res.statusText;
    throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return data as T;
}

export const api = {
  stats: () => request<Stats>("/api/stats"),
  tasks: (p?: { limit?: number; offset?: number; brief?: number; status?: string }) => {
    const q = new URLSearchParams();
    if (p?.limit) q.set("limit", String(p.limit));
    if (p?.offset) q.set("offset", String(p.offset));
    if (p?.brief) q.set("brief", "1");
    if (p?.status) q.set("status", p.status);
    const qs = q.toString();
    return request<{ items: Task[]; total: number; has_more: boolean }>(
      `/api/tasks${qs ? `?${qs}` : ""}`);
  },
  task: (id: string) =>
    request<Task & { counts?: Record<string, number>; coverage?: any }>(`/api/tasks/${id}`),
  /** 问题 / 尝试控制面只读快照（问题、尝试租约、排队/历史尝试、动作租约、对象锁、等待者）。 */
  questions: (id: string) =>
    request<TaskQuestionsResponse>(`/api/tasks/${encodeURIComponent(id)}/questions`),
  createTask: (body: { goal: string; scope: string[]; title?: string;
                       mode?: string; success_criteria?: string }) =>
    request<Task>("/api/tasks", { method: "POST", body: JSON.stringify(body) }),
  renameTask: (id: string, title: string) =>
    request<Task>(`/api/tasks/${encodeURIComponent(id)}`, {
      method: "PATCH", body: JSON.stringify({ title }),
    }),
  taskWorld: (id: string) => request<any>(`/api/tasks/${id}/world`),
  taskOps: (id: string) => request<any>(`/api/tasks/${id}/ops`),
  taskGraphs: (id: string) => request<any>(`/api/tasks/${id}/graphs`),
  setCampaignFocus: (id: string, body: { focus?: string; note?: string }) =>
    request<any>(`/api/tasks/${id}/campaign`, { method: "POST", body: JSON.stringify(body) }),
  recordExperimentResult: (id: string, experimentId: string,
    body: { verdict: string; note?: string; finding_id?: number; evidence_ref?: string }) =>
    request<any>(`/api/tasks/${id}/experiments/${experimentId}/result`,
      { method: "POST", body: JSON.stringify(body) }),
  deleteTask: (id: string) =>
    request<{ ok: boolean }>(`/api/tasks/${id}`, { method: "DELETE" }),
  control: (id: string, action: "pause" | "resume" | "stop") =>
    request<{ ok: boolean }>(`/api/tasks/${id}/control`, { method: "POST", body: JSON.stringify({ action }) }),
  activity: (id: string, after = 0) =>
    request<{ items: Activity[]; last_seq: number }>(`/api/tasks/${id}/activity?after_seq=${after}`),
  /** 任务页合并快照：一次拿到 task/findings/assets/approvals/graph_version/last_seq。
   *  原来是 6 个请求（其中 graph 48KB），现在 1 个。 */
  summary: (id: string, since = 0) =>
    request<{
      task: Task; findings: any[]; assets: any[]; approvals: any[];
      graph_version: string; last_seq: number; since: number;
    }>(`/api/tasks/${id}/summary?since=${since}`),
  /** 任务探索图。默认有界（最近节点 + 活跃主线，约 160 节点），UI 传 `lite` 只取拓扑需要的字段；
   *  `full: true` 才取完整图（长任务 1MB+，仅用户主动点"加载完整图"时用）。 */
  graph: (id: string, opts: { limit?: number; full?: boolean; anchorLimit?: number; lite?: boolean } = {}) => {
    const q = new URLSearchParams();
    if (opts.full) q.set("full", "1");
    else if (opts.limit) q.set("limit", String(opts.limit));
    if (opts.anchorLimit !== undefined) q.set("anchor_limit", String(opts.anchorLimit));
    if (opts.lite) q.set("fields", "lite");
    const qs = q.toString();
    return request<Graph>(`/api/tasks/${id}/graph${qs ? `?${qs}` : ""}`);
  },
  findings: (id?: string) =>
    request<{ items: Finding[] }>(`/api/findings${id ? `?task_id=${id}` : ""}`),
  /** 全库漏洞（全局「漏洞」页）：服务端按 id 倒序返回最近 limit 条，已排除 merged 合并项。
   *  与 `findings(id)` 不同，这里不带 task_id，一次聚合所有任务的漏洞。 */
  allFindings: (limit = 1000) =>
    request<{ items: Finding[]; total?: number }>(
      `/api/findings?limit=${encodeURIComponent(String(limit))}`),
  assets: (id?: string, limit = 200) => {
    const q = new URLSearchParams();
    if (id) q.set("task_id", id);
    q.set("limit", String(limit));
    return request<{ items: Asset[] }>(`/api/assets?${q.toString()}`);
  },
  approvals: (status = "pending") => request<{ items: Approval[] }>(`/api/approvals?status=${status}`),
  decide: (id: number, decision: "allow" | "deny", note = "") =>
    request<unknown>(`/api/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),
  // ---- 安全围栏（仅操作员显式 scoped 授权；永不自动放行）----
  /** GET /api/tasks/{taskId}/safety — 阻断统计、最近事件、有效授权、写入预算。 */
  safety: (taskId: string) =>
    request<SafetyStatus>(`/api/tasks/${encodeURIComponent(taskId)}/safety`),
  /** POST /api/tasks/{taskId}/safety/approve — 显式授权（按范围精确匹配、限额、限时）。 */
  approveSafetyGrant: (taskId: string, body: SafetyGrantRequest) =>
    request<SafetyApproveResponse>(`/api/tasks/${encodeURIComponent(taskId)}/safety/approve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** POST /api/tasks/{taskId}/safety/revoke — 撤销一条授权（已消费额度不回滚）。 */
  revokeSafetyGrant: (taskId: string, grantId: string) =>
    request<SafetyRevokeResponse>(`/api/tasks/${encodeURIComponent(taskId)}/safety/revoke`, {
      method: "POST",
      body: JSON.stringify({ grant_id: grantId }),
    }),
  /** 操作员批准 agent 提交的 scoped 授权申请。 */
  approveSafetyRequest: (taskId: string, requestId: string, body: { ttl_s?: number; max_actions?: number; allow_mass?: boolean; note?: string } = {}) =>
    request<{ ok: boolean; status: SafetyStatus }>(
      `/api/tasks/${encodeURIComponent(taskId)}/safety/requests/${encodeURIComponent(requestId)}/approve`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  /** 操作员拒绝 agent 提交的 scoped 授权申请。 */
  denySafetyRequest: (taskId: string, requestId: string, note = "") =>
    request<{ ok: boolean; status: SafetyStatus }>(
      `/api/tasks/${encodeURIComponent(taskId)}/safety/requests/${encodeURIComponent(requestId)}/deny`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),
  /** 显式登记自建 canary（任务级）。 */
  addSafetyCanary: (taskId: string, body: { name: string; credential_id?: number; note?: string }) =>
    request<{ ok: boolean; canary: SafetyCanary; status: SafetyStatus }>(
      `/api/tasks/${encodeURIComponent(taskId)}/safety/canaries`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  /** 移除显式 canary 登记。 */
  removeSafetyCanary: (taskId: string, name: string) =>
    request<{ ok: boolean; status: SafetyStatus }>(
      `/api/tasks/${encodeURIComponent(taskId)}/safety/canaries/${encodeURIComponent(name)}`,
      { method: "DELETE" },
    ),
  /** 任务级自治配置/计分卡/planner 决策简报。 */
  taskAutonomy: (taskId: string) =>
    request<AutonomyStatusResponse>(`/api/tasks/${encodeURIComponent(taskId)}/autonomy`),
  /** 设置任务自治级别（standing grants 由操作员显式配置；不会自动授予破坏性动作）。 */
  setTaskAutonomy: (taskId: string, body: { mode: string; standing_grants?: unknown[]; note?: string }) =>
    request<AutonomyStatusResponse>(`/api/tasks/${encodeURIComponent(taskId)}/autonomy`, {
      method: "POST", body: JSON.stringify(body),
    }),
  // ---- Operator handoff（验证码 / 短信 / 2FA / 浏览器人工接管）----
  handoffs: (p: { task_id?: string; intent_id?: string | number; status?: HandoffStatus; limit?: number } = {}) => {
    const q = new URLSearchParams();
    if (p.task_id) q.set("task_id", p.task_id);
    if (p.intent_id !== undefined && p.intent_id !== "") q.set("intent_id", String(p.intent_id));
    if (p.status) q.set("status", p.status);
    if (p.limit) q.set("limit", String(p.limit));
    return request<{ items: Handoff[]; total: number }>(`/api/handoffs${toQuery(Object.fromEntries(q))}`);
  },
  pendingHandoffs: (p: { task_id?: string; intent_id?: string | number } = {}) => {
    const q = new URLSearchParams();
    if (p.task_id) q.set("task_id", p.task_id);
    if (p.intent_id !== undefined && p.intent_id !== "") q.set("intent_id", String(p.intent_id));
    return request<{ items: Handoff[]; total: number }>(`/api/handoffs/pending${toQuery(Object.fromEntries(q))}`);
  },
  requestHandoff: (taskId: string, body: { phase: HandoffPhase | string; intent_id?: string | number; reason?: string; requested_by?: string; target?: HandoffTarget }) =>
    request<Handoff>(`/api/tasks/${encodeURIComponent(taskId)}/handoffs`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  approveHandoff: (id: string, body: { actor?: string; note?: string } = {}) =>
    request<Handoff>(`/api/handoffs/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  denyHandoff: (id: string, body: { actor?: string; note?: string } = {}) =>
    request<Handoff>(`/api/handoffs/${encodeURIComponent(id)}/deny`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  handbackHandoff: (id: string, body: { actor?: string; note?: string } = {}) =>
    request<Handoff>(`/api/handoffs/${encodeURIComponent(id)}/handback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** 接管实时状态：handoff 记录 + 门禁 + 是否有运行中的浏览器上下文（无 Playwright 也返回 200）。 */
  takeoverStatus: (taskId: string) =>
    request<TakeoverStatus>(`/api/tasks/${encodeURIComponent(taskId)}/takeover`),
  /** 浏览器实时截图（base64 JSON 信封，<img> 无需自带 Authorization）。
   *  as_operator 由服务端按“已批准”推导，调用方不能指定。 */
  takeoverScreenshot: (taskId: string, fullPage = false) =>
    request<TakeoverScreenshot>(
      `/api/tasks/${encodeURIComponent(taskId)}/browser/screenshot?format=base64${fullPage ? "&full_page=true" : ""}`,
    ),
  steer: (tid: string, iid: number, message: string) =>
    request<unknown>(`/api/tasks/${tid}/intents/${iid}/steer`, {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  settings: () => request<Record<string, unknown>>("/api/settings"),
  saveSettings: (values: Record<string, unknown>) =>
    request<unknown>("/api/settings", { method: "PUT", body: JSON.stringify({ values }) }),
  profiles: () => request<{ items: Record<string, unknown>[] }>("/api/llm/profiles"),
  llmEffective: () => request<{ source: string; provider: string; model: string }>("/api/llm/effective"),
  testLlm: (body: Record<string, unknown>) =>
    request<{ ok: boolean; latency_ms: number; reply?: string; error?: string }>("/api/llm/test", {
      method: "POST", body: JSON.stringify(body),
    }),
  addProfile: (body: Record<string, unknown>) =>
    request<Record<string, unknown>>("/api/llm/profiles", { method: "POST", body: JSON.stringify(body) }),
  audit: () => request<{ items: { id: number; ts: string; action: string; detail: string }[] }>("/api/audit"),
  taskLogs: (id: string, after = 0) =>
    request<{ activity: Activity[]; tools: { tool: string; n: number; ok: number; avg_ms: number }[]; last_seq: number }>(
      `/api/tasks/${id}/logs?after_seq=${after}`,
    ),
  taskInsights: (id: string) => request<TaskInsights>(`/api/tasks/${id}/insights`),
  globalInsights: () => request<GlobalInsights>("/api/insights"),
  // ---- v0.4 ----
  agents: () => request<{ items: Agent[] }>("/api/agents"),
  updateAgent: (key: string, patch: Partial<Agent>) =>
    request<Agent>(`/api/agents/${key}`, { method: "PUT", body: JSON.stringify(patch) }),
  resetAgent: (key: string) => request<Agent>(`/api/agents/${key}/reset`, { method: "POST" }),
  knowledge: (limit = 50) => request<{ items: Knowledge[] }>(`/api/knowledge?limit=${limit}`),
  addKnowledge: (body: { title: string; body: string; tags?: string[]; kind?: string }) =>
    request<{ id: number }>("/api/knowledge", { method: "POST", body: JSON.stringify(body) }),
  deleteKnowledge: (id: number) => request<{ ok: boolean }>(`/api/knowledge/${id}`, { method: "DELETE" }),
  searchKnowledge: (q: string) =>
    request<{ items: Knowledge[] }>(`/api/knowledge/search?q=${encodeURIComponent(q)}`),
  chat: (message: string, sessionId = "", taskId = "") =>
    request<ChatReply>("/api/chat", {
      method: "POST", body: JSON.stringify({ message, session_id: sessionId, task_id: taskId }),
    }),
  chatSessions: () => request<{ items: ChatSession[] }>("/api/chat/sessions"),
  chatMessages: (sid: string) =>
    request<{ session: ChatSession; items: ChatMessage[] }>(`/api/chat/sessions/${sid}/messages`),
  taskFiles: (id: string, path = "") =>
    request<{ items: TaskFile[]; path: string }>(`/api/tasks/${id}/files?path=${encodeURIComponent(path)}`),
  findingPool: (id: string) => request<any>(`/api/tasks/${id}/finding-pool`),
  /** 漏洞详情 + 可复制到 Burp 的原始数据包（docs/196）。 */
  findingDetail: (fid: number) => request<any>(`/api/exploration/findings/${fid}/detail`),
  /** Proof Object 2.0 证书：某条 finding 的证书 + 校验结果。 */
  findingProof: (taskId: string, fid: number) =>
    request<any>(`/api/tasks/${encodeURIComponent(taskId)}/findings/${fid}/proof`),
  /** 任务证明证书列表 / 单张证书。 */
  taskProofs: (taskId: string) => request<any>(`/api/tasks/${encodeURIComponent(taskId)}/proofs`),
  taskProof: (taskId: string, proofId: string) =>
    request<any>(`/api/tasks/${encodeURIComponent(taskId)}/proofs/${encodeURIComponent(proofId)}`),
  // 事实（可监控/可增删改，docs/246）
  facts: (taskId: string, state?: string) =>
    request<{ items: any[] }>(`/api/exploration/facts?task_id=${taskId}${state ? `&state=${state}` : ""}`),
  addFact: (taskId: string, summary: string, detail = "") =>
    request<{ ok: boolean; id: number; item: any }>(`/api/exploration/facts`, {
      method: "POST", body: JSON.stringify({ task_id: taskId, summary, detail }),
    }),
  updateFact: (fid: number, taskId: string, patch: { summary?: string; detail?: string; state?: string }) =>
    request<{ ok: boolean; item: any }>(`/api/exploration/facts/${fid}`, {
      method: "PATCH", body: JSON.stringify({ task_id: taskId, ...patch }),
    }),
  deleteFact: (fid: number, taskId: string) =>
    request<{ ok: boolean }>(`/api/exploration/facts/${fid}?task_id=${taskId}`, { method: "DELETE" }),
  reviewFinding: (id: string, fid: number, result: "verified" | "discarded", note = "") =>
    request<any>(`/api/tasks/${id}/findings/${fid}/review`, {
      method: "POST", body: JSON.stringify({ result, note }),
    }),
  traces: (id: string) => request<{ items: any[] }>(`/api/tasks/${id}/traces`),
  // 以下三个用**生成的后端契约**（web/lib/api-types.ts），后端改字段时 tsc 会报错
  timeline: (id: string) => request<TimelineResponse>(`/api/tasks/${id}/timeline`),
  taskProjection: (id: string) => request<any>(`/api/tasks/${id}/projection`),
  taskEventLog: (id: string, limit = 80) => request<any>(`/api/tasks/${id}/event-log?limit=${limit}`),
  taskGoals: (id: string) => request<any>(`/api/tasks/${id}/goals`),
  taskTraffic: (id: string, limit = 400, offset = 0) =>
    request<TrafficResponse>(`/api/tasks/${id}/traffic?limit=${limit}&offset=${offset}`),
  taskSessions: (id: string) => request<SessionsResponse>(`/api/tasks/${id}/sessions`),
  toolHealth: (tasks = 6) =>
    request<ToolHealthResponse>(`/api/tool-health?tasks=${tasks}`),
  traceDetail: (id: string, intentId: number) =>
    request<{ items: any[] }>(`/api/tasks/${id}/traces/${intentId}`),
  readTaskFile: (id: string, path: string) =>
    request<{ path: string; size: number; text: string; binary?: boolean }>(
      `/api/tasks/${id}/file?path=${encodeURIComponent(path)}`,
    ),
  continueTask: (id: string, message = "") =>
    request<{ ok: boolean }>(`/api/tasks/${id}/continue`, { method: "POST", body: JSON.stringify({ message }) }),
  writeTaskFile: (id: string, path: string, content: string) =>
    request<{ path: string; size: number }>(`/api/tasks/${id}/file`, {
      method: "POST", body: JSON.stringify({ path, content }),
    }),
  // ---- v0.7 运维面（全部真实读写） ----
  llmRecords: (params: { task_id?: string; role?: string; limit?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.task_id) q.set("task_id", params.task_id);
    if (params.role) q.set("role", params.role);
    q.set("limit", String(params.limit ?? 60));
    return request<{ items: LlmRecord[]; summary: LlmSummary; by_role: LlmByRole[] }>(
      `/api/llm/records?${q.toString()}`,
    );
  },
  llmByModel: () => request<{ items: LlmByModel[]; summary: LlmSummary }>("/api/llm/records/by-model"),
  llmByTask: () => request<{ items: LlmByTask[]; summary: LlmSummary }>("/api/llm/records/tasks"),
  llmRecord: (id: number) => request<LlmRecord>(`/api/llm/records/${id}`),
  skills: () => request<{ items: SkillPackage[] }>("/api/skills"),
  skillUsage: (name: string) =>
    request<{ name: string; used: number; last_ts: string; recent: { task_id: string; ts: string }[] }>(
      `/api/skills/${encodeURIComponent(name)}/usage`,
    ),
  deleteSkill: (name: string) =>
    request<{ ok: boolean }>(`/api/skills/${encodeURIComponent(name)}`, { method: "DELETE" }),
  skillFiles: (name: string) =>
    request<{ items: { path: string; size: number }[] }>(`/api/skills/${encodeURIComponent(name)}/files`),
  mcpServers: () => request<{ items: McpServer[] }>("/api/mcp"),
  mcpTools: (id: number, refresh = false) =>
    request<{ ok: boolean; items: McpTool[]; error?: string; cached?: boolean }>(
      `/api/mcp/${id}/tools${refresh ? "?refresh=true" : ""}`,
    ),
  mcpAdd: (body: { name: string; url: string; token?: string }) =>
    request<McpServer>("/api/mcp", { method: "POST", body: JSON.stringify(body) }),
  mcpDelete: (id: number) => request<{ ok: boolean }>(`/api/mcp/${id}`, { method: "DELETE" }),
  archives: () => request<{ items: TaskArchive[] }>("/api/task-archives"),
  archiveTask: (id: string) =>
    request<{ id: number; items: number }>(`/api/tasks/${id}/archive`, { method: "POST" }),
  restoreArchive: (aid: number) =>
    request<{ ok: boolean; task_id: string; nodes: number; assets: number }>(
      `/api/task-archives/${aid}/restore`, { method: "POST" },
    ),
  deleteArchive: (aid: number) =>
    request<{ ok: boolean }>(`/api/task-archives/${aid}`, { method: "DELETE" }),
  schedules: () => request<{ items: Schedule[] }>("/api/schedules"),
  runSchedule: (id: number) =>
    request<{ ok: boolean; task_id?: string }>(`/api/schedules/${id}/run-now`, { method: "POST" }),
  updateCheck: () =>
    request<{ current: string; repo: { ok: boolean; commit?: string; branch?: string; dirty?: boolean; error?: string };
      last_applied: string }>("/api/update/check"),
  updateApply: () =>
    request<{ ok: boolean; stage?: string; error?: string; before?: string; after?: string }>(
      "/api/update/apply", { method: "POST" },
    ),
  updateRollback: () =>
    request<{ ok: boolean; stage?: string; error?: string; commit?: string }>(
      "/api/update/rollback", { method: "POST" },
    ),
  syncStatus: () =>
    request<{ connected: boolean; base_url: string; error: string; projects: number; imported: number }>(
      "/api/sync/scopesentry/status",
    ),
  traffic: (params: { task_id?: string; host?: string; q?: string; limit?: number; offset?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.task_id) q.set("task_id", params.task_id);
    if (params.host) q.set("host", params.host);
    if (params.q) q.set("q", params.q);
    q.set("limit", String(params.limit ?? 100));
    if (params.offset) q.set("offset", String(params.offset));
    return request<TrafficListResponse>(`/api/traffic?${q.toString()}`);
  },
  /** 单条流量完整记录（含请求/响应头与正文）。列表行不含正文，详情按需拉取。 */
  trafficExchange: (id: number) =>
    request<TrafficExchangeDetail>(`/api/traffic/exchange?id=${encodeURIComponent(String(id))}`),
  trafficHosts: (taskId = "") =>
    request<{ items: { host: string; n: number }[] }>(`/api/traffic/hosts?task_id=${taskId}`),
  clearTraffic: (taskId = "") =>
    request<{ ok: boolean; deleted: number }>(`/api/traffic?task_id=${taskId}`, { method: "DELETE" }),
  repeaterSend: (body: { method: string; url: string; headers: Record<string, string>; body: string }) =>
    request<{ status: number; headers: Record<string, string>; body: string }>("/api/repeater/send", {
      method: "POST", body: JSON.stringify(body),
    }),
  mcpList: () => request<{ items: any[] }>("/api/mcp"),
  taskTemplates: () => request<{ items: any[] }>("/api/task-templates"),
  llmModels: () => request<any>("/api/llm/models"),
  upsertProfile: (body: any) =>
    request<any>("/api/llm/profiles", { method: "POST", body: JSON.stringify(body) }),
  llmProfiles: () => request<{ items: any[] }>("/api/llm/profiles"),
  llmTest: () => request<any>("/api/llm/test", { method: "POST", body: "{}" }),
  knowledgeSearch: (q: string) =>
    request<{ items: any[] }>("/api/knowledge/search" + toQuery({ q })),
  knowledgeReindex: () => request<any>("/api/knowledge/reindex", { method: "POST", body: "{}" }),
  updateSettings: () => request<any>("/api/update/settings"),
  agentDetail: (key: string) => request<any>(`/api/agents/${key}`),
  agentPrompts: (key: string) => request<any>(`/api/agents/${key}/prompts`),
  saveAgentPrompt: (key: string, prompt: string) =>
    request<any>(`/api/agents/${key}/prompt`, { method: "PUT", body: JSON.stringify({ prompt }) }),
  previewPrompt: (key: string, prompt: string) =>
    request<any>(`/api/agents/${key}/prompt/preview`, { method: "POST", body: JSON.stringify({ prompt }) }),
  skillContent: (name: string) => request<any>(`/api/skills/${name}/content`),
  saveSkillFile: (name: string, file: string, content: string) =>
    request<any>(`/api/skills/${name}/files/${file}`, { method: "PUT", body: JSON.stringify({ content }) }),
  createSkill: (body: any) =>
    request<any>("/api/skills", { method: "POST", body: JSON.stringify(body) }),
  createAgent: (body: any) =>
    request<any>("/api/agents", { method: "POST", body: JSON.stringify(body) }),
  readSkillFile: (name: string, file: string) =>
    request<any>(`/api/skills/${name}/files/${encodeURIComponent(file)}`),
  deleteAgent: (key: string) => request<any>(`/api/agents/${key}`, { method: "DELETE" }),
  mcpUpdate: (mid: number, body: any) =>
    request<any>(`/api/mcp/${mid}`, { method: "PUT", body: JSON.stringify(body) }),
  mcpRefresh: (mid: number) =>
    request<any>(`/api/mcp/${mid}/refresh`, { method: "POST", body: "{}" }),
  me: () => request<any>("/api/me"),
  authStatus: () => request<any>("/api/auth/status"),
  saveSkillMeta: (name: string, body: any) =>
    request<any>(`/api/skills/${name}/meta`, { method: "PUT", body: JSON.stringify(body) }),
  throughput: (days = 7) => request<any>(`/api/stats/throughput?days=${days}`),
  capabilityMetrics: () => request<any>("/api/capability/metrics"),
  capabilitySnapshots: () => request<{ items: any[] }>("/api/capability/snapshots"),
  saveCapabilitySnapshot: (label = "") =>
    request<any>(`/api/capability/snapshot?label=${encodeURIComponent(label)}`, { method: "POST", body: "{}" }),
  capabilityCompare: (before = "", after = "") => {
    const q = new URLSearchParams();
    if (before) q.set("before", before);
    if (after) q.set("after", after);
    return request<any>(`/api/capability/compare${q.toString() ? `?${q}` : ""}`);
  },
};

export type HandoffPhase = "captcha" | "sms" | "2fa" | "browser" | "egress";
export type HandoffStatus = "pending" | "approved" | "denied" | "handed_back";

/** 出网审批（phase=egress）绑定的单个出站目标；只含 host/port/scheme，不含 URL/query。 */
export interface HandoffTarget {
  host: string;
  port?: number | null;
  scheme?: string;
}

/** 一条人工接管记录（`qsight/core/operator_handoff.py` 的 record）。 */
export interface Handoff {
  id: string;
  task_id: string;
  intent_id?: string | number | null;
  phase: HandoffPhase | string;
  status: HandoffStatus | string;
  reason: string;
  requested_by: string;
  target?: HandoffTarget | null;
  created_at: string;
  updated_at?: string;
  approved_by?: string | null;
  approved_at?: string | null;
  denied_by?: string | null;
  denied_at?: string | null;
  handed_back_by?: string | null;
  handed_back_at?: string | null;
  approval_note?: string;
  denial_note?: string;
  handback_note?: string;
}

/** GET /api/tasks/{id}/takeover — 人工接管时的实时状态（handoff + 门禁 + 浏览器）。 */
export interface TakeoverStatus {
  task_id: string;
  browser: boolean;
  playwright?: boolean;
  url: string;
  handoff: Handoff | null;
  handoff_id: string;
  handoff_status: HandoffStatus | string;
  operator_active: boolean;
  agent_blocked: boolean;
  captures: number;
  /** 是否可截图：有浏览器上下文，且当前不处于“仅 pending 的 agent 门禁”中。 */
  screenshot_available?: boolean;
  /** 截图端点将使用的身份（仅 approved 为 true）。 */
  screenshot_as_operator?: boolean;
  /** 仅桥接异常时有值；此时接口仍返回 200 与 handoff 状态。 */
  bridge_error?: string;
}

/** GET /api/tasks/{id}/browser/screenshot?format=base64 的 JSON 信封。 */
export interface TakeoverScreenshot {
  ok: boolean;
  task_id: string;
  mime: string;
  base64: string;
  data_url: string;
  bytes: number;
  as_operator: boolean;
  operator_active?: boolean;
  handoff_id?: string;
  handoff_status?: string;
  url?: string;
  full_page?: boolean;
  captured_at?: string;
}

export interface Agent {
  key: string;
  name: string;
  role: string;
  prompt: string;
  tools: string[];
  llm_profile: string;
  max_steps: number;
  temperature: number;
  enabled: boolean;
  builtin_prompt?: string;
}

export interface Knowledge {
  id: number;
  kind: string;
  title: string;
  body: string;
  tags: string[];
  task_id: string;
  created_at: string;
}

export interface ChatReply {
  session_id: string;
  reply: string;
  tool_calls: { tool: string; args: Record<string, unknown> }[];
  model?: string;
}

export interface ChatSession {
  id: string;
  title: string;
  task_id: string;
  updated_at: string;
  messages?: number;
}

export interface ChatMessage {
  id: number;
  session_id: string;
  role: "user" | "assistant";
  content: string;
  tool_calls: { tool: string; args: Record<string, unknown> }[];
  created_at: string;
}

export interface TaskFile {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  mtime: number;
}

export interface LlmRecord {
  id: number;
  ts: string;
  task_id: string;
  role: string;
  purpose: string;
  provider: string;
  model: string;
  prompt_chars: number;
  reply_chars: number;
  prompt_tokens: number;
  completion_tokens: number;
  latency_ms: number;
  ok: number;
  error: string;
  request: string;
  response: string;
}

export interface LlmSummary {
  calls: number;
  failures: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  avg_ms: number;
  success_rate: number;
}

export interface LlmByRole { role: string; calls: number; failures: number; tokens: number; avg_ms: number }
export interface LlmByModel {
  provider: string; model: string; calls: number; failures: number;
  tokens: number; chars: number; avg_ms: number; max_ms: number; last_ts: string;
}
export interface LlmByTask {
  task_id: string; title: string; calls: number; failures: number;
  tokens: number; avg_ms: number; last_ts: string;
}

export interface SkillPackage {
  name: string; path: string; files: number; size: number;
  has_manifest: boolean; description: string; used: number;
}

export interface McpServer { id: number; name: string; url: string; transport: string; token_set?: boolean }
export interface McpTool { name: string; description: string; input_schema: Record<string, unknown> }

export interface TaskArchive {
  id: number; task_id: string; title: string; items: number; created_at: string;
}

export interface Schedule {
  id: number; name: string; cron: string; goal: string; scope: string[]; paused: boolean;
}

/** /api/traffic 列表行（lite：不含 headers/bodies；has_body 只提示是否存在响应正文）。 */
export interface Exchange {
  id: number; task_id: string; ts: string; method: string; host: string;
  path: string; url: string; status: number; resp_len: number;
  intent_id?: number; has_body?: boolean;
}

/** GET /api/traffic 响应：total 为同过滤条件下的总条数，has_more/count/offset 供服务端分页。 */
export interface TrafficListResponse {
  items: Exchange[]; limit: number; offset: number; count: number;
  total: number; has_more: boolean;
}

/** GET /api/traffic/exchange 的完整记录；正文在库里可能为空串，归档的大正文由后端还原。 */
export interface TrafficExchangeDetail extends Exchange {
  req_body?: string | null; resp_body?: string | null;
  req_headers?: string | null; resp_headers?: string | null;
  request_sig?: string;
}

export interface Suggestion {
  code: string;
  level: "info" | "low" | "medium" | "high";
  title: string;
  detail: string;
}

export interface TaskInsights {
  task_id: string;
  metrics: {
    status: string;
    rounds: number;
    tokens: number;
    activity: Record<string, number>;
    intents: { total: number; no_result: number; avg_steps: number; max_steps: number };
    tools: { tool: string; calls: number; ok: number; avg_ms: number }[];
    tool_success_rate: number | null;
    tool_avg_ms: number;
    approvals: { pending: number; allow: number; deny: number };
    failures: Record<string, number>;
    outputs: { facts: number; assets: number; findings: number };
  };
  suggestions: Suggestion[];
}

export interface GlobalInsights {
  tasks: { total: number; tokens: number } & Record<string, number>;
  tools: { tool: string; calls: number; ok: number; avg_ms: number }[];
  audit: { action: string; count: number }[];
  hint: string;
}

export function openActivityStream(taskId: string, onEvent: (a: Activity) => void,
                                    afterSeq = 0): EventSource {
  // 带 after_seq：只推"我还没有的"。不带的话服务端会把最多 500 条历史一次全推过来，
  // 前端每个事件又触发一轮刷新 —— 打开页面就是几千个请求（实测卡死的主因）。
  const url = `/api/tasks/${taskId}/events?after_seq=${Math.max(0, afterSeq)}`;
  const es = new EventSource(url);
  es.addEventListener("activity", (ev) => {
    try {
      onEvent(JSON.parse((ev as MessageEvent).data));
    } catch {
      /* ignore */
    }
  });
  return es;
}

function toQuery(params: Record<string, string>): string {
  const q = new URLSearchParams(params).toString();
  return q ? `?${q}` : "";
}
