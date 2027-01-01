import type {
  Activity, Approval, Asset, Finding, Graph, Stats, Task, TaskQuestionsResponse,
} from "./types";
import type { SessionsResponse, TimelineResponse, TrafficResponse, ToolHealthResponse } from "./api-types";
import type {
  AssetSearchCounts, AssetSearchImportResult, AssetSearchIssue, AssetSearchItem, AssetSearchPreview,
  AssetSearchPreviewRequest, AssetSearchProvider, AssetSearchProviderConfig, AssetSearchProviderKind,
  AssetSearchQuery, AssetSearchRun, AssetSearchSaveResult, AssetSearchTestResult,
} from "./types";
import type {
  SafetyApproveResponse, SafetyGrantRequest, SafetyRevokeResponse, SafetyStatus,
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

/* ------------------------------------------------------------------ */
/* 资产测绘（FOFA / Hunter / Quake，docs/370）响应归一化                  */
/* ------------------------------------------------------------------ */

const ASSET_PROVIDER_KINDS: AssetSearchProviderKind[] = ["fofa", "hunter", "quake"];
const ASSET_PROVIDER_LABELS: Record<string, string> = { fofa: "FOFA", hunter: "Hunter", quake: "Quake" };

function asObj(v: unknown): Record<string, any> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, any>) : {};
}
function asList(v: unknown): any[] {
  return Array.isArray(v) ? v : [];
}
function toNum(v: unknown): number | undefined {
  if (v === null || v === undefined || v === "" || typeof v === "boolean") return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}
function toBool(v: unknown): boolean | undefined {
  if (typeof v === "boolean") return v;
  if (v === 1 || v === "1" || v === "true" || v === "True") return true;
  if (v === 0 || v === "0" || v === "false" || v === "False") return false;
  return undefined;
}
function firstText(...vals: unknown[]): string {
  for (const v of vals) {
    if (typeof v === "string" && v.trim()) return v.trim();
    if (typeof v === "number" && Number.isFinite(v)) return String(v);
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const o = v as Record<string, unknown>;
      const nested = firstText(o.message, o.error, o.detail, o.msg, o.reason, o.note);
      if (nested) return nested;
    }
  }
  return "";
}
function pickBool(src: Record<string, any>, keys: string[]): boolean | undefined {
  for (const k of keys) {
    const b = toBool(src[k]);
    if (b !== undefined) return b;
  }
  return undefined;
}
/** 字符串或逗号/空白分隔的列表 → 去重后的字符串数组。 */
function asStringList(v: unknown): string[] {
  const raw = Array.isArray(v) ? v : (typeof v === "string" ? v.split(/[\s,，;；]+/) : []);
  const out: string[] = [];
  for (const it of raw) {
    const s = firstText(it);
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}
function normalizeIssues(v: unknown): AssetSearchIssue[] {
  if (!v) return [];
  if (typeof v === "string") return v.trim() ? [{ error: v.trim() }] : [];
  if (Array.isArray(v)) {
    return v.flatMap((it) => normalizeIssues(it));
  }
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    const provider = firstText(o.provider, o.kind, o.engine);
    const err = firstText(o.error, o.message, o.detail, o.msg, o.reason, o.note);
    if (err || provider) {
      return [{ ...o, provider: provider || undefined, error: err || "未知错误" } as AssetSearchIssue];
    }
    // { fofa: "timeout", hunter: { error: "..." } } → 按 provider 展开
    const out: AssetSearchIssue[] = [];
    for (const [k, val] of Object.entries(o)) {
      for (const issue of normalizeIssues(val)) out.push({ provider: k, ...issue });
    }
    return out;
  }
  return [];
}
function scopeItemsList(items: AssetSearchItem[]): { inScope: number; dropped: number; duplicate: number; importable: number } {
  let inScope = 0, dropped = 0, duplicate = 0, importable = 0;
  for (const it of items) {
    if (it.dropped === true || it.in_scope === false) dropped += 1;
    if (it.in_scope === true) inScope += 1;
    if (it.duplicate === true) duplicate += 1;
    if (isAssetSearchImportable(it)) importable += 1;
  }
  return { inScope, dropped, duplicate, importable };
}

/** 只有「在任务 scope 内」且「非重复、未被丢弃」的结果才允许勾选导入。 */
export function isAssetSearchImportable(it: AssetSearchItem): boolean {
  if (it.importable === false) return false;
  return it.in_scope === true && it.duplicate !== true && it.dropped !== true;
}

/** 资产结果在本次预览里的稳定身份（用于合并后端分列的 dropped/duplicate、前端选择）。 */
export function assetSearchItemKey(it: AssetSearchItem, index = 0): string {
  const base = [it.provider || "", it.host || "", it.url || "", it.ip || "", String(it.port ?? "")].join("|");
  return base.replace(/\|+$/, "") || `item-${index}`;
}

function normalizeAssetProvider(kind: string, raw: unknown, topDefaults?: Record<string, unknown>): AssetSearchProvider {
  const r = asObj(raw);
  // 兼容平铺字段与 { config / settings: {...} } 嵌套两种响应形态。
  const nested = { ...asObj(r.config), ...asObj(r.settings) };
  const src: Record<string, any> = { ...r, ...nested };
  const d = { ...asObj(topDefaults), ...asObj(r.defaults) };
  const pick = (key: string): unknown => (src[key] !== undefined ? src[key] : d[key]);
  const num = (key: string): number | undefined => toNum(pick(key));
  const configured = pickBool(src, [
    "configured", "api_key_configured", "has_api_key", "has_key", "key_configured",
    "api_key_set", "key_set", "secret_configured", "credential_configured",
  ]) ?? (
    // 后端若返回掩码/布尔型 api_key 字段，只据此判断“已配置”，绝不读取明文。
    firstText(src.api_key_masked, src.key_masked, src.masked_key) !== ""
      ? true
      : (src.api_key !== undefined && src.api_key !== null && src.api_key !== false
        && String(src.api_key) !== "" && String(src.api_key) !== "0" ? true : undefined)
  ) ?? false;
  const enabled = toBool(pick("enabled")) ?? false;
  const baseUrlAllowed = asList(src.base_url_allowed ?? src.baseUrlAllowed ?? src.allowed_base_urls
    ?? src.allowed_urls ?? src.base_urls ?? src.allowlist).map((x) => firstText(x)).filter(Boolean);
  return {
    kind,
    label: firstText(r.label, r.name, r.title, ASSET_PROVIDER_LABELS[kind]) || kind.toUpperCase(),
    enabled,
    configured,
    usable: toBool(src.usable) ?? (enabled && configured),
    base_url: firstText(pick("base_url"), pick("api_base"), pick("endpoint")),
    // 后端端点由源站 + 固定路径拼接；仅用于展示，不参与 PUT。
    endpoint: firstText(src.endpoint, src.api_endpoint, src.search_url, src.url) || undefined,
    // 邮箱同密钥一样只写不读：永远不接受响应里的邮箱值，只保留“是否已配置”标记。
    email: "",
    email_configured: pickBool(src, ["email_configured", "has_email", "email_set"]) ?? false,
    query_template: firstText(pick("query_template"), pick("template"), pick("query")),
    max_results: num("max_results"),
    page_size: num("page_size"),
    max_pages: num("max_pages"),
    timeout_s: num("timeout_s"),
    rate_limit_s: num("rate_limit_s"),
    max_retries: num("max_retries"),
    retry_backoff_s: num("retry_backoff_s"),
    env_key: firstText(src.env_key, src.env_var) || undefined,
    defaults: {
      base_url: firstText(d.base_url, d.api_base, d.endpoint) || undefined,
      email: firstText(d.email, d.account) || undefined,
      query_template: firstText(d.query_template, d.template, d.query) || undefined,
      max_results: toNum(d.max_results),
      page_size: toNum(d.page_size),
      max_pages: toNum(d.max_pages),
      timeout_s: toNum(d.timeout_s),
      rate_limit_s: toNum(d.rate_limit_s),
    },
    base_url_allowed: baseUrlAllowed.length ? baseUrlAllowed : undefined,
    note: firstText(r.note, r.hint, r.description) || undefined,
    error: firstText(r.error, r.last_error, r.test_error) || undefined,
  };
}

function normalizeAssetProvidersResponse(payload: unknown): AssetSearchProvider[] {
  const root = asObj(payload);
  const topDefaults = asObj(root.defaults);
  const entries: { kind: string; raw: unknown }[] = [];
  const pushList = (arr: unknown, fallbackKind = "") => {
    for (const it of asList(arr)) {
      if (it && typeof it === "object" && !Array.isArray(it)) {
        const o = asObj(it);
        const kind = (firstText(o.kind, o.provider, o.engine, o.id, o.name) || fallbackKind).toLowerCase();
        if (kind) entries.push({ kind, raw: it });
      } else if (typeof it === "string" && fallbackKind) {
        entries.push({ kind: fallbackKind, raw: { kind: fallbackKind } });
      }
    }
  };
  if (Array.isArray(payload)) pushList(payload);
  else {
    pushList(root.items);
    pushList(root.providers);
    pushList(root.configs);
    if (!entries.length) {
      // providers 以 kind 为 key 的对象：{ fofa: {...}, hunter: {...} } 或 { providers: { fofa: {...} } }
      const maps = [root.providers, root.configs, root.items, root];
      for (const m of maps) {
        const o = asObj(m);
        for (const [k, val] of Object.entries(o)) {
          if (["defaults", "warnings", "errors", "items", "providers", "configs", "kinds", "order"].includes(k)) continue;
          const v = asObj(val);
          if (Array.isArray(val) || typeof val !== "object" || val === null) continue;
          if (ASSET_PROVIDER_KINDS.includes(k as AssetSearchProviderKind)
            || ["enabled", "configured", "api_key_configured", "has_api_key", "has_key", "base_url", "query_template"].some((f) => v[f] !== undefined)) {
            entries.push({ kind: k.toLowerCase(), raw: val });
          }
        }
        if (entries.length) break;
      }
    }
  }
  const byKind = new Map<string, unknown>();
  for (const e of entries) byKind.set(e.kind, e.raw);
  const kinds = [
    ...ASSET_PROVIDER_KINDS,
    ...Array.from(byKind.keys()).filter((k) => !ASSET_PROVIDER_KINDS.includes(k as AssetSearchProviderKind)),
  ];
  return kinds.map((k) => normalizeAssetProvider(k, byKind.get(k), asObj(topDefaults[k])));
}

function looksLikeAssetItem(o: Record<string, any>): boolean {
  return ["host", "hostname", "domain", "url", "ip", "ip_address", "port"].some((k) => {
    const v = o[k];
    return v !== undefined && v !== null && v !== "";
  });
}
/** 把 items / results 数组（或按 provider 分组、单条对象）展平成原始条目列表。 */
function collectAssetRawItems(v: unknown, fallbackProvider = ""): any[] {
  if (Array.isArray(v)) {
    return v.flatMap((it) => collectAssetRawItems(it, fallbackProvider));
  }
  if (v && typeof v === "object") {
    const o = v as Record<string, any>;
    if (looksLikeAssetItem(o)) {
      const hasProvider = firstText(o.provider, o.engine, o.source, o.provider_kind) !== "";
      return [fallbackProvider && !hasProvider ? { ...o, provider: fallbackProvider } : o];
    }
    const out: any[] = [];
    for (const [k, val] of Object.entries(o)) out.push(...collectAssetRawItems(val, k));
    return out;
  }
  return [];
}

function normalizeAssetSearchItem(raw: unknown, index: number): AssetSearchItem {
  const r = asObj(raw);
  const provider = firstText(r.provider, r.engine, r.source, r.provider_kind) || "unknown";
  const host = firstText(r.host, r.hostname, r.domain, r.host_name);
  const ip = firstText(r.ip, r.ip_address, r.addr, r.address);
  const port = toNum(r.port ?? r.port_number);
  const url = firstText(r.url, r.link, r.endpoint);
  const statusText = firstText(r.status, r.scope_status, r.verdict, r.decision, r.bucket, r.classification).toLowerCase();
  const droppedB = toBool(r.dropped) ?? toBool(r.is_dropped) ?? toBool(r.out_of_scope) ?? toBool(r.outOfScope);
  const importableB = toBool(r.importable) ?? toBool(r.is_importable);
  let inScopeB = toBool(r.in_scope) ?? toBool(r.inScope) ?? toBool(r.scope_ok) ?? toBool(r.allowed);
  if (inScopeB === undefined && droppedB !== undefined) inScopeB = !droppedB;
  if (inScopeB === undefined && importableB !== undefined) inScopeB = importableB;
  if (inScopeB === undefined) {
    if (["in_scope", "in-scope", "inscope", "importable", "allowed", "kept", "keep", "accepted", "valid"].includes(statusText)) inScopeB = true;
    else if (["dropped", "drop", "out_of_scope", "out-of-scope", "outscope", "blocked", "rejected", "filtered", "excluded"].includes(statusText)) inScopeB = false;
  }
  let duplicateB = toBool(r.duplicate) ?? toBool(r.is_duplicate) ?? toBool(r.duplicate_flag)
    ?? toBool(r.dup) ?? toBool(r.is_duplicate_asset);
  if (duplicateB === undefined && (statusText.includes("duplicate") || statusText === "dup")) duplicateB = true;
  const dupOf = r.duplicate_of ?? r.dup_of ?? r.duplicate_of_id ?? r.existing_id;
  if (duplicateB === undefined && dupOf !== undefined && dupOf !== null && dupOf !== "" && dupOf !== false) duplicateB = true;
  const inScope = inScopeB ?? false;
  const dropped = droppedB ?? !inScope;
  const duplicate = duplicateB ?? false;
  return {
    ...r,
    provider,
    query: firstText(r.query, r.q) || undefined,
    host: host || undefined,
    ip: ip || undefined,
    port: port ?? null,
    url: url || undefined,
    title: firstText(r.title, r.page_title, r.name) || undefined,
    product: firstText(r.product, r.app, r.fingerprint, r.component) || undefined,
    service: firstText(r.service, r.protocol, r.scheme) || undefined,
    root_domain: firstText(r.root_domain, r.rootDomain) || undefined,
    key: firstText(r.key, r.item_key, r.uid) || undefined,
    asset_type: firstText(r.asset_type, r.type) || undefined,
    asset_value: firstText(r.asset_value, r.value) || undefined,
    importable: importableB,
    reason_code: firstText(r.reason_code, r.reason, r.code) || undefined,
    in_scope: inScope,
    dropped,
    duplicate,
    reason: firstText(r.reason, r.note, r.explanation, r.message) || undefined,
    drop_reason: firstText(r.drop_reason, r.dropped_reason, r.scope_reason, r.out_of_scope_reason) || undefined,
    duplicate_of: (dupOf ?? null) as string | number | null,
  };
}

function normalizePreview(payload: unknown): AssetSearchPreview {
  const r = asObj(payload);
  const primaryRaw = [r.items, r.results, r.assets, r.candidates, r.rows, r.matches].find((v) => v !== undefined);
  const items = collectAssetRawItems(primaryRaw).map((it, i) => normalizeAssetSearchItem(it, i));
  const seen = new Set(items.map((it, i) => assetSearchItemKey(it, i)));
  // 兼容后端把 dropped / duplicates 单独列出的形态；已出现在 items 里的不重复追加。
  for (const raw of collectAssetRawItems(r.dropped)) {
    const it = normalizeAssetSearchItem(raw, items.length);
    const key = assetSearchItemKey(it, items.length);
    if (seen.has(key)) continue;
    seen.add(key);
    items.push({ ...it, in_scope: false, dropped: true });
  }
  for (const raw of collectAssetRawItems(r.duplicates ?? r.duplicate_items)) {
    const it = normalizeAssetSearchItem(raw, items.length);
    const key = assetSearchItemKey(it, items.length);
    if (seen.has(key)) continue;
    seen.add(key);
    items.push({ ...it, duplicate: true });
  }
  const c = asObj(r.counts ?? r.summary ?? r.stats);
  const derived = scopeItemsList(items);
  const counts: AssetSearchCounts = {
    total: toNum(c.total ?? c.fetched ?? c.count ?? c.total_count ?? c.result_count ?? r.total) ?? items.length,
    in_scope: toNum(c.in_scope ?? c.inScope ?? c.in_scope_count ?? c.scope_ok ?? c.allowed) ?? derived.inScope,
    dropped: toNum(c.dropped ?? c.dropped_count ?? c.out_of_scope ?? c.outOfScope) ?? derived.dropped,
    duplicate: toNum(c.duplicate ?? c.duplicates ?? c.duplicate_count ?? c.dup) ?? derived.duplicate,
    importable: toNum(c.importable ?? c.importable_count ?? c.selectable ?? c.available) ?? derived.importable,
  };
  const errors = [
    ...normalizeIssues(r.errors ?? r.provider_errors ?? r.failures),
    ...(firstText(r.error) ? [{ error: firstText(r.error), provider: firstText(r.error_provider, r.provider) || undefined }] : []),
  ];
  const warnings = asList(r.warnings ?? r.warning).map((w) => firstText(w)).filter(Boolean);
  const queries: Record<string, string> = {};
  const queryList: AssetSearchQuery[] = [];
  const pushQuery = (provider: string, q: string, target = "") => {
    if (!q) return;
    queryList.push({ provider: provider || "query", query: q, target: target || undefined });
    queries[provider || "query"] = q;
  };
  if (r.queries && typeof r.queries === "object" && !Array.isArray(r.queries)) {
    for (const [k, v] of Object.entries(r.queries as Record<string, unknown>)) {
      const o = asObj(v);
      pushQuery(k, firstText(v, o.query, o.q), firstText(o.target));
    }
  } else if (Array.isArray(r.queries)) {
    for (const qv of r.queries) {
      const o = asObj(qv);
      const k = firstText(o.provider, o.kind);
      const q = firstText(o.query, o.q);
      pushQuery(k, q, firstText(o.target));
    }
  }
  if (!queryList.length) {
    const topQuery = firstText(r.query, r.raw_query);
    if (topQuery) pushQuery("", topQuery);
  }
  const providers = asStringList(r.providers ?? r.provider_kinds ?? r.used_providers ?? r.enabled_providers);
  if (!providers.length) {
    for (const it of items) if (it.provider && !providers.includes(it.provider)) providers.push(it.provider);
  }
  return {
    ok: toBool(r.ok) ?? toBool(r.success) ?? !firstText(r.error, r.error_message),
    task_id: firstText(r.task_id, r.taskId) || undefined,
    preview_id: firstText(r.preview_id, r.previewId, r.run_id) || undefined,
    fetched_at: firstText(r.fetched_at, r.fetchedAt, r.generated_at) || undefined,
    scope: asStringList(r.scope ?? r.task_scope ?? r.scopes),
    root_domains: asStringList(r.root_domains ?? r.rootDomains ?? r.roots ?? r.root_domain),
    providers,
    items,
    counts,
    errors,
    warnings,
    queries,
    queryList,
    raw: r,
  };
}

function normalizeImportResult(payload: unknown, fallbackCount: number): AssetSearchImportResult {
  const root = asObj(payload);
  const src: Record<string, any> = {
    ...asObj(root.counts), ...asObj(root.summary), ...asObj(root.result), ...root,
  };
  const idsRaw = src.asset_ids ?? src.assetIds ?? src.ids ?? src.assets ?? src.items;
  const assetIds = asList(idsRaw)
    .map((x) => (x && typeof x === "object" ? ((x as any).id ?? (x as any).asset_id ?? (x as any).value ?? "") : x))
    .filter((x) => x !== "" && x !== null && x !== undefined) as (number | string)[];
  const imported = toNum(src.imported ?? src.imported_count ?? src.import_count ?? src.added ?? src.created ?? src.count ?? src.imported_total);
  const ok = toBool(root.ok) ?? toBool(root.success) ?? (firstText(root.error, root.error_message) ? false : true);
  const errors = normalizeIssues(root.errors ?? src.errors);
  const rawMessage = firstText(root.message, root.msg, root.detail, root.note, root.error, root.error_message);
  const message = rawMessage || (ok ? "" : (errors[0]?.error || "导入失败"));
  return {
    ok,
    imported: imported ?? assetIds.length ?? fallbackCount,
    skipped: toNum(src.skipped ?? src.skipped_count ?? src.skip ?? src.ignored) ?? 0,
    dropped: toNum(src.dropped ?? src.dropped_count ?? src.out_of_scope ?? src.skipped_out_of_scope) ?? 0,
    duplicates: toNum(src.duplicate ?? src.duplicates ?? src.duplicate_count ?? src.skipped_duplicate) ?? 0,
    asset_ids: assetIds,
    message,
    errors,
    invalid: toNum(src.invalid ?? src.invalid_count ?? src.invalid_items) ?? 0,
    raw: root,
  };
}

function normalizeRun(raw: unknown, index: number): AssetSearchRun {
  const r = asObj(raw);
  const c: Record<string, any> = { ...asObj(r.counts), ...asObj(r.summary), ...asObj(r.stats), ...asObj(r.result) };
  const pick = (...keys: string[]): unknown => {
    for (const k of keys) {
      if (r[k] !== undefined && r[k] !== null) return r[k];
      if (c[k] !== undefined && c[k] !== null) return c[k];
    }
    return undefined;
  };
  const providers = asStringList(r.providers ?? r.provider ?? r.engines ?? r.kinds ?? c.providers ?? c.provider);
  let query = firstText(pick("query", "raw_query", "q", "search", "query_text", "query_string"));
  const queriesRaw = r.queries ?? c.queries;
  if (!query && queriesRaw !== undefined) {
    if (typeof queriesRaw === "string") query = queriesRaw.trim();
    else if (Array.isArray(queriesRaw)) {
      query = queriesRaw.map((x) => {
        const o = asObj(x);
        const k = firstText(o.provider, o.kind);
        const q = firstText(o.query, o.q);
        return k && q ? `${ASSET_PROVIDER_LABELS[k] || k}: ${q}` : (q || k);
      }).filter(Boolean).join("；");
    } else if (queriesRaw && typeof queriesRaw === "object") {
      query = Object.entries(queriesRaw as Record<string, unknown>).map(([k, v]) => {
        const q = firstText(v, asObj(v).query, asObj(v).q);
        return q ? `${k}: ${q}` : "";
      }).filter(Boolean).join("；");
    }
  }
  const errors = normalizeIssues(pick("errors", "provider_errors", "failures"));
  const error = firstText(pick("error", "error_message"))
    || errors.map((e) => (e.provider ? `${ASSET_PROVIDER_LABELS[e.provider] || e.provider}: ${e.error}` : e.error)).join("；");
  const imported = toNum(pick("imported", "imported_count", "import_count", "added")) ?? 0;
  const skipped = toNum(pick("skipped", "skipped_count", "skip")) ?? 0;
  // 运行历史里 counts 是预览阶段汇总（可导入/范围外/重复）；顶层的 duplicates 是导入阶段重复数。
  // 结果列统一展示 counts，导入列用顶层 imported / skipped。
  const countPick = (...keys: string[]): unknown => {
    for (const k of keys) {
      if (c[k] !== undefined && c[k] !== null) return c[k];
      if (r[k] !== undefined && r[k] !== null) return r[k];
    }
    return undefined;
  };
  const status = firstText(pick("status", "state")) || (error ? "failed" : imported > 0 ? "imported" : "ok");
  return {
    ...r,
    id: firstText(r.id, r.run_id, r.uid, r.batch_id) || String(index + 1),
    created_at: firstText(r.created_at, r.created, r.ts, r.time, r.started_at, r.at, r.timestamp),
    providers,
    query,
    max_results: toNum(pick("max_results", "limit", "max")),
    total: toNum(countPick("total", "fetched", "result_count", "found", "count", "items_count", "results_count")) ?? 0,
    in_scope: toNum(countPick("in_scope", "inScope", "scope_ok", "kept")) ?? 0,
    dropped: toNum(countPick("dropped", "dropped_count", "out_of_scope")) ?? 0,
    duplicate: toNum(countPick("duplicate", "duplicates", "duplicate_count", "dup")) ?? 0,
    imported,
    skipped,
    status,
    error,
    errors,
  };
}

function normalizeRunsResponse(payload: unknown): AssetSearchRun[] {
  if (Array.isArray(payload)) return payload.map((r, i) => normalizeRun(r, i));
  const root = asObj(payload);
  const list = asList(root.items ?? root.runs ?? root.history ?? root.batches);
  return list.map((r, i) => normalizeRun(r, i));
}

function normalizeTestResult(payload: unknown, kind: string): AssetSearchTestResult {
  const r = asObj(payload);
  const errors = normalizeIssues(r.errors ?? r.provider_errors);
  const okB = toBool(r.ok) ?? toBool(r.success) ?? toBool(r.connected)
    ?? (firstText(r.error, r.error_message) ? false : true);
  const errText = firstText(r.error, r.error_message, r.detail, r.reason, r.msg)
    || errors.map((e) => e.error).join("；")
    || (okB === false ? firstText(r.message, r.msg, r.note) || "测试失败" : "");
  const message = firstText(r.message, r.msg, r.note, r.description) || (okB ? "连接成功" : "");
  const countRaw = r.result_count ?? r.count ?? r.total ?? r.sample_count ?? r.samples
    ?? (Array.isArray(r.results) ? r.results.length : undefined)
    ?? (Array.isArray(r.items) ? r.items.length : undefined)
    ?? asObj(r.result).count ?? asObj(r.data).count;
  return {
    ok: okB,
    kind: firstText(r.kind, r.provider, r.provider_kind, r.engine, r.name) || kind,
    message,
    error: errText || (okB ? "" : message || "测试失败"),
    latency_ms: toNum(r.latency_ms ?? r.latency ?? r.elapsed_ms ?? r.duration_ms ?? asObj(r.result).latency_ms),
    query: firstText(r.query, r.q, asObj(r.result).query, asObj(r.data).query) || undefined,
    result_count: toNum(countRaw),
    raw: r,
  };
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
  // ---- 资产测绘（FOFA / Hunter / Quake，docs/370）----
  /** 已配置的测绘引擎列表；密钥只返回 configured 标记，不回显明文。 */
  assetSearchProviders: async (): Promise<AssetSearchProvider[]> => {
    const r = await request<unknown>("/api/asset-search/providers");
    return normalizeAssetProvidersResponse(r);
  },
  /** 保存单家引擎配置；api_key 只写（留空/不传表示保持已保存密钥不变）。 */
  saveAssetSearchProvider: async (
    kind: string, config: AssetSearchProviderConfig,
  ): Promise<AssetSearchSaveResult> => {
    const r = await request<unknown>(`/api/asset-search/providers/${encodeURIComponent(kind)}`, {
      method: "PUT", body: JSON.stringify(config),
    });
    const root = asObj(r);
    const p = root.provider ?? root.item;
    return {
      ok: toBool(root.ok) ?? toBool(root.success) ?? true,
      provider: p && typeof p === "object" && !Array.isArray(p) ? normalizeAssetProvider(kind, p) : undefined,
      message: firstText(root.message, root.msg, root.detail),
      raw: root,
    };
  },
  /** 单引擎连通性/查询测试（使用已保存配置；query 可选）。 */
  testAssetSearch: async (body: { kind: string; query?: string }): Promise<AssetSearchTestResult> => {
    const r = await request<unknown>("/api/asset-search/test", {
      method: "POST", body: JSON.stringify(body),
    });
    return normalizeTestResult(r, body.kind);
  },
  /** 按任务 scope 检索预览（不导入）；返回范围内/范围外/重复判定。 */
  assetSearchPreview: async (
    taskId: string, body: AssetSearchPreviewRequest,
  ): Promise<AssetSearchPreview> => {
    const r = await request<unknown>(`/api/tasks/${encodeURIComponent(taskId)}/asset-search/preview`, {
      method: "POST", body: JSON.stringify(body),
    });
    return normalizePreview(r);
  },
  /** 仅导入用户勾选的结果（后端会再次做 scope/去重校验）。
   *  传入 preview_id 时后端可把本次导入归并到对应预览批次，并解析条目 key。 */
  assetSearchImport: async (
    taskId: string, items: AssetSearchItem[], previewId = "",
  ): Promise<AssetSearchImportResult> => {
    const body: { items: AssetSearchItem[]; preview_id?: string } = { items };
    if (previewId) body.preview_id = previewId;
    const r = await request<unknown>(`/api/tasks/${encodeURIComponent(taskId)}/asset-search/import`, {
      method: "POST", body: JSON.stringify(body),
    });
    return normalizeImportResult(r, items.length);
  },
  /** 某任务的测绘运行历史（批次、来源、导入数量、错误）。 */
  assetSearchRuns: async (taskId: string): Promise<AssetSearchRun[]> => {
    const r = await request<unknown>(`/api/tasks/${encodeURIComponent(taskId)}/asset-search/runs`);
    return normalizeRunsResponse(r);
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
