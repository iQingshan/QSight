/**
 * Schema 驱动的设置 API（只给 Settings 页的新面板用）。
 *
 * 与旧 `lib/api.ts` 的 `api.settings()` / `api.saveSettings()` 并存：
 *  - 旧接口保留给其它组件 / 系统与审计只读信息；
 *  - 新面板只走 GET /api/settings/schema、PUT /api/settings、POST /api/oast/test。
 *
 * 安全约定：
 *  - secret 字段的值永不进入前端状态（normalize 时强制清空 value/default），
 *    这里也不做任何 console 输出 —— 请求体里可能带着用户刚输入的密钥。
 *  - 错误抛 `SettingsApiError`，422 的 detail 支持 `{errors:[{key,message}]}`、
 *    字符串、FastAPI 默认校验数组三种形态，统一整理为 `errors`。
 */

const TOKEN_KEY = "qsight.token";

export type SettingsTab = "runtime" | "security" | "oast";
export type SettingsFieldType = "int" | "float" | "bool" | "string" | "enum" | "url";
export type SettingsEffect = "hot" | "new_task" | "restart";
export type SettingsSource = "default" | "env" | "db" | "runtime";

export interface SettingsOption {
  value: string;
  label: string;
}

export interface SettingsField {
  key: string;
  label: string;
  type: SettingsFieldType;
  description: string;
  /** 默认值（secret 字段恒为 ""）。 */
  default: unknown;
  min?: number;
  max?: number;
  step?: number;
  unit?: string;
  options: SettingsOption[];
  effect: SettingsEffect;
  effect_note: string;
  secret: boolean;
  confirm: boolean;
  advanced: boolean;
  order: number;
  /** 服务端当前值（secret 字段恒为 ""）。 */
  value: unknown;
  source: SettingsSource;
  configured: boolean;
}

export interface SettingsGroup {
  id: string;
  label: string;
  tab: SettingsTab;
  description: string;
  order: number;
  fields: SettingsField[];
}

export interface SettingsSchema {
  version: number | string;
  groups: SettingsGroup[];
}

export interface SettingsSavePayload {
  values?: Record<string, unknown>;
  reset?: string[];
}

export interface SettingsSaveResult {
  ok: boolean;
  /** 服务端实际应用的值（契约：dict；数组/缺失时做空 dict 容错）。 */
  applied: Record<string, unknown>;
  hot: string[];
  new_task: string[];
  restart_required: string[];
  persisted: string[];
  /** 契约只写了 changed，未规定具体形状；原样保留，展示层自行判断。 */
  changed: unknown;
  skipped: string[];
}

export interface OastCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface OastTestResult {
  ok: boolean;
  provider: string;
  checks: OastCheck[];
  error: string;
}

export interface SettingsFieldError {
  key: string;
  message: string;
}

/* ------------------------------------------------------------------ */
/* 结构化错误                                                          */
/* ------------------------------------------------------------------ */

export class SettingsApiError extends Error {
  /** HTTP 状态码；网络层失败为 0。 */
  readonly status: number;
  /** 解析后的字段级错误；可能为空（网络错误 / 非字段错误）。 */
  readonly errors: SettingsFieldError[];
  /** 原始响应体或 detail，便于排查。 */
  readonly detail: unknown;

  constructor(message: string, status = 0, errors: SettingsFieldError[] = [], detail?: unknown) {
    super(message);
    Object.setPrototypeOf(this, SettingsApiError.prototype);
    this.name = "SettingsApiError";
    this.status = status;
    this.errors = errors;
    this.detail = detail;
  }
}

/** 把任意 catch 到的错误整理成 SettingsApiError（保留已有的结构化信息）。 */
export function toSettingsApiError(err: unknown): SettingsApiError {
  if (err instanceof SettingsApiError) return err;
  if (err instanceof Error) return new SettingsApiError(err.message || "请求失败", 0, [], undefined);
  return new SettingsApiError(typeof err === "string" && err ? err : "请求失败", 0, [], undefined);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asRecord(v: unknown): Record<string, unknown> {
  return isRecord(v) ? v : {};
}

function str(v: unknown, fallback = ""): string {
  if (typeof v === "string") return v;
  if (v === null || v === undefined) return fallback;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return fallback;
}

function num(v: unknown): number | undefined {
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v);
    return Number.isFinite(n) ? n : undefined;
  }
  return undefined;
}

function flag(v: unknown): boolean {
  return v === true || v === 1 || v === "1" || v === "true" || v === "True";
}

const FIELD_TYPES: SettingsFieldType[] = ["int", "float", "bool", "string", "enum", "url"];
const TAB_IDS: SettingsTab[] = ["runtime", "security", "oast"];
const SOURCES: SettingsSource[] = ["default", "env", "db", "runtime"];
const EFFECTS: SettingsEffect[] = ["hot", "new_task", "restart"];

function pick<T extends string>(allowed: readonly T[], value: unknown, fallback: T): T {
  const s = typeof value === "string" ? value : "";
  return (allowed as readonly string[]).includes(s) ? (s as T) : fallback;
}

function trimSlashes(v: string): string {
  return v.replace(/\/+$/, "");
}

/* ------------------------------------------------------------------ */
/* schema 归一化（容错）                                               */
/* ------------------------------------------------------------------ */

function normalizeOptions(raw: unknown): SettingsOption[] {
  if (!Array.isArray(raw)) return [];
  const out: SettingsOption[] = [];
  for (const item of raw) {
    if (isRecord(item)) {
      const v = str(item.value);
      const label = str(item.label) || v || "（未设置）";
      out.push({ value: v, label });
    } else if (item !== null && item !== undefined) {
      const v = String(item);
      out.push({ value: v, label: v });
    }
  }
  return out;
}

function normalizeField(raw: unknown, index: number): SettingsField | null {
  const r = asRecord(raw);
  const key = str(r.key).trim();
  if (!key) return null;

  const type = pick(FIELD_TYPES, r.type, "string");
  const secret = flag(r.secret);

  // 服务端当前值：字段缺失时回落到 default（比 undefined 更友好）。
  const hasValue = Object.prototype.hasOwnProperty.call(r, "value");
  let value: unknown = hasValue ? r.value : r.default;
  let configured = flag(r.configured);
  if (secret) {
    // 防御：即便后端误回显了密钥，也绝不留在前端状态里。
    configured = configured || (value !== null && value !== undefined && value !== "");
    value = "";
  }

  return {
    key,
    label: str(r.label).trim() || key,
    type,
    description: str(r.description),
    default: secret ? "" : r.default,
    min: num(r.min),
    max: num(r.max),
    step: num(r.step),
    unit: str(r.unit).trim(),
    options: normalizeOptions(r.options),
    effect: pick(EFFECTS, r.effect, "hot"),
    effect_note: str(r.effect_note),
    secret,
    confirm: flag(r.confirm),
    advanced: flag(r.advanced),
    order: num(r.order) ?? index,
    value,
    source: pick(SOURCES, r.source, "default"),
    configured,
  };
}

function normalizeGroup(raw: unknown, index: number): SettingsGroup | null {
  const r = asRecord(raw);
  const tabRaw = str(r.tab);
  // 未知 tab（例如后端新增了本前端版本尚未支持的页签）直接忽略，避免误放到其它页。
  if (!(TAB_IDS as string[]).includes(tabRaw)) return null;
  const tab = tabRaw as SettingsTab;
  const id = str(r.id).trim() || `group-${index}`;
  const fieldsRaw = Array.isArray(r.fields) ? r.fields : [];
  const fields = fieldsRaw
    .map((f, i) => normalizeField(f, i))
    .filter((f): f is SettingsField => f !== null)
    .sort((a, b) => a.order - b.order);
  return {
    id,
    label: str(r.label).trim() || id,
    tab,
    description: str(r.description),
    order: num(r.order) ?? index,
    fields,
  };
}

/**
 * 把 GET /api/settings/schema 的响应整理成稳定结构：
 *  - 兼容响应是数组（只给 groups）或 `{version, groups}`；
 *  - 未知 tab 的 group、缺少 key 的 field、重复 key 都会被安全丢弃；
 *  - groups / fields 按 order 升序（order 缺失时用数组下标）。
 */
export function normalizeSettingsSchema(raw: unknown): SettingsSchema {
  const root = isRecord(raw) ? raw : {};
  const groupsRaw: unknown[] = Array.isArray(raw) ? raw : Array.isArray(root.groups) ? root.groups : [];
  const groups = groupsRaw
    .map((g, i) => normalizeGroup(g, i))
    .filter((g): g is SettingsGroup => g !== null)
    .sort((a, b) => a.order - b.order);
  // key 必须全局唯一：重复 key 只保留第一次出现，避免草稿 / 错误映射错位。
  const seen = new Set<string>();
  for (const g of groups) {
    g.fields = g.fields.filter((f) => {
      if (seen.has(f.key)) return false;
      seen.add(f.key);
      return true;
    });
  }
  return { version: str(root.version) || "1", groups };
}

/* ------------------------------------------------------------------ */
/* 保存结果 / OAST 测试结果归一化                                      */
/* ------------------------------------------------------------------ */

/** 把字符串数组 / `{key|name|field}` 对象数组统一成 key 列表。 */
function toKeyList(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const item of v) {
    if (typeof item === "string") {
      if (item) out.push(item);
    } else if (typeof item === "number") {
      out.push(String(item));
    } else if (isRecord(item)) {
      const k = item.key ?? item.name ?? item.field;
      if (typeof k === "string" && k) out.push(k);
    }
  }
  return Array.from(new Set(out));
}

export function normalizeSaveResult(raw: unknown): SettingsSaveResult {
  const r = asRecord(raw);
  let applied: Record<string, unknown> = {};
  if (isRecord(r.applied)) {
    applied = r.applied;
  } else if (Array.isArray(r.applied)) {
    for (const k of toKeyList(r.applied)) applied[k] = undefined;
  }
  return {
    ok: r.ok !== false,
    applied,
    hot: toKeyList(r.hot),
    new_task: toKeyList(r.new_task),
    restart_required: toKeyList(r.restart_required),
    persisted: toKeyList(r.persisted),
    changed: r.changed,
    skipped: toKeyList(r.skipped),
  };
}

export function normalizeOastTestResult(raw: unknown): OastTestResult {
  const r = asRecord(raw);
  const checksRaw = Array.isArray(r.checks) ? r.checks : [];
  const checks: OastCheck[] = checksRaw.map((c) => {
    const rec = asRecord(c);
    return {
      name: str(rec.name).trim() || "check",
      ok: flag(rec.ok),
      detail: str(rec.detail),
    };
  });
  const error = str(r.error);
  // 优先信任服务端的 ok；缺失时由 checks + error 推导。
  const ok = r.ok === undefined
    ? checks.length > 0 && checks.every((c) => c.ok) && !error
    : flag(r.ok);
  return { ok, provider: str(r.provider), checks, error };
}

/* ------------------------------------------------------------------ */
/* 错误解析                                                            */
/* ------------------------------------------------------------------ */

function parseDetail(detail: unknown): SettingsFieldError[] {
  if (detail === null || detail === undefined) return [];
  if (typeof detail === "string") {
    const msg = detail.trim();
    return msg ? [{ key: "", message: msg }] : [];
  }
  if (Array.isArray(detail)) {
    // FastAPI 默认 422：detail = [{ loc: ["body", "values", "key"], msg: "..." }]
    const out: SettingsFieldError[] = [];
    for (const item of detail) {
      if (typeof item === "string") {
        if (item.trim()) out.push({ key: "", message: item.trim() });
        continue;
      }
      const rec = asRecord(item);
      const loc = Array.isArray(rec.loc) ? rec.loc.filter((p): p is string => typeof p === "string") : [];
      const meaningful = loc.filter((p) => !["body", "query", "path", "values", "reset"].includes(p));
      const key = meaningful[meaningful.length - 1] ?? "";
      const message = str(rec.msg) || str(rec.message) || str(rec.detail) || "参数无效";
      out.push({ key, message });
    }
    return out;
  }
  const rec = asRecord(detail);
  if (Array.isArray(rec.errors)) {
    const out: SettingsFieldError[] = [];
    for (const item of rec.errors) {
      if (typeof item === "string") {
        if (item.trim()) out.push({ key: "", message: item.trim() });
        continue;
      }
      const r = asRecord(item);
      const key = str(r.key).trim() || str(r.field).trim() || str(r.name).trim();
      const message = str(r.message) || str(r.msg) || str(r.error) || str(r.detail) || "无效的值";
      out.push({ key, message });
    }
    if (out.length) return out;
  }
  // 嵌套 detail 或单字段对象 {key, message} / {error: "..."}
  if (rec.detail !== undefined && rec.detail !== detail) {
    const nested = parseDetail(rec.detail);
    if (nested.length) return nested;
  }
  const key = str(rec.key).trim() || str(rec.field).trim();
  const message = str(rec.message) || str(rec.msg) || str(rec.error);
  if (message) return [{ key, message }];
  return [];
}

function parseErrorBody(data: unknown, res: Response): SettingsFieldError[] {
  const root = asRecord(data);
  const candidates: unknown[] = [root.detail, root.errors, data];
  for (const candidate of candidates) {
    if (candidate === undefined || candidate === null) continue;
    const parsed = parseDetail(candidate);
    if (parsed.length) return parsed;
  }
  // 兜底：非 JSON（网关 HTML / 纯文本）或 {error: "..."} 都被 parseDetail 处理过；这里再兜一层。
  const rawText = typeof data === "string" ? data.trim() : "";
  const fallback = str(root.error) || str(root.message) || rawText.slice(0, 300)
    || res.statusText || `HTTP ${res.status}`;
  return [{ key: "", message: fallback }];
}

/* ------------------------------------------------------------------ */
/* 请求封装                                                            */
/* ------------------------------------------------------------------ */

function authHeaders(): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  try {
    // 与 lib/api.ts 共用同一个登录 token 键（不引入 api.ts，避免循环依赖 / 扩大改动面）。
    const token = typeof window !== "undefined" ? window.localStorage.getItem(TOKEN_KEY) || "" : "";
    if (token) headers.Authorization = `Bearer ${token}`;
  } catch {
    // localStorage 不可用（隐私模式等）时按未登录处理。
  }
  return headers;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers: { ...authHeaders(), ...(init?.headers as Record<string, string> | undefined) },
      cache: "no-store",
    });
  } catch (e) {
    throw new SettingsApiError(`无法连接后端：${e instanceof Error ? e.message : String(e)}`, 0, [], undefined);
  }

  let text = "";
  try {
    text = await res.text();
  } catch {
    // 读取响应体失败时按空响应处理。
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
    const errors = parseErrorBody(data, res);
    const message = errors.map((e) => (e.key ? `${e.key}: ${e.message}` : e.message)).join("；")
      || `HTTP ${res.status}`;
    throw new SettingsApiError(message, res.status, errors, data);
  }
  return data as T;
}

/* ------------------------------------------------------------------ */
/* 对外 API                                                            */
/* ------------------------------------------------------------------ */

/** GET /api/settings/schema —— 返回归一化后的 schema。 */
export async function getSettingsSchema(): Promise<SettingsSchema> {
  const raw = await request<unknown>("/api/settings/schema", { method: "GET" });
  return normalizeSettingsSchema(raw);
}

/**
 * PUT /api/settings —— 只提交脏字段 + reset 列表。
 * 成功返回归一化后的保存结果；422 抛 SettingsApiError（errors 已解析）。
 */
export async function saveSettingsPatch(patch: SettingsSavePayload): Promise<SettingsSaveResult> {
  const values = patch.values ?? {};
  const reset = patch.reset ?? [];
  const body: Record<string, unknown> = {};
  if (Object.keys(values).length > 0) body.values = values;
  if (reset.length > 0) body.reset = Array.from(new Set(reset));
  if (body.values === undefined && body.reset === undefined) {
    throw new SettingsApiError("没有需要保存的修改", 0, [], undefined);
  }
  const raw = await request<unknown>("/api/settings", {
    method: "PUT",
    body: JSON.stringify(body),
  });
  return normalizeSaveResult(raw);
}

/** POST /api/oast/test —— 分项检查当前已保存的 OAST 配置。 */
export async function testOast(): Promise<OastTestResult> {
  const raw = await request<unknown>("/api/oast/test", {
    method: "POST",
    body: JSON.stringify({}),
  });
  return normalizeOastTestResult(raw);
}

/** 展示 / 调试用：后端可能返回的 .env 键名（QS_FOO）转成设置 key，便于映射 label。 */
export function settingKeyFromEnvName(name: string): string {
  if (!name.startsWith("QS_")) return name;
  return name.slice(3).toLowerCase();
}

/** 供 UI 展示：去掉多余尾斜杠（只用于纯展示，不改提交值）。 */
export function displayUrl(value: string): string {
  return trimSlashes(value);
}

export { FIELD_TYPES, TAB_IDS, SOURCES, EFFECTS };
