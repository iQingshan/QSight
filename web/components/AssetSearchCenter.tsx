"use client";
/**
 * AssetSearchCenter：/asset-search「测绘」页。
 *
 * 上半区：FOFA / Hunter / Quake 三家测绘引擎的配置卡片
 *   - GET  /api/asset-search/providers        读取状态（密钥只返回 configured 标记，永不回显）
 *   - PUT  /api/asset-search/providers/{kind} 保存（api_key 只写；留空表示不修改）
 *   - POST /api/asset-search/test             测试已保存配置（不改动/不保存草稿）
 * 下半区：选择任务（GET /api/tasks?limit=200）+ 复用 AssetSearchPanel 做检索预览 / 勾选导入 / 运行历史。
 *
 * 安全约定：
 *   - API Key 输入框 type=password + autoComplete=new-password，保存成功后立即清空内存草稿；
 *     界面任何位置都不读取、不回显 provider 密钥；基线草稿来自归一化后的 provider（不含 api_key）。
 *   - 不自动打开结果 URL；不默认全选结果；不自动扩大任务 scope。
 */
import Link from "next/link";
import type { CSSProperties } from "react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import type {
  AssetSearchProvider, AssetSearchProviderConfig, AssetSearchTestResult, Task,
} from "@/lib/types";
import { Card, Empty, Icon, StatusPill, TASK_STATUS_LABEL, Toggle, useToast } from "@/components/ui";
import AssetSearchPanel, { AssetNotice, assetProviderHint } from "@/components/AssetSearchPanel";

/* ------------------------------ 类型 / 常量 ------------------------------ */

type NumericKey = "max_results" | "page_size" | "max_pages" | "timeout_s" | "rate_limit_s";

interface NumericField {
  key: NumericKey;
  label: string;
  integer: boolean;
  placeholder: string;
  min: number;
  max: number;
}

/** 与后端校验范围一致：max_results 1..500、page_size 1..100、max_pages 1..10、timeout_s 0.5..60、rate_limit_s 0..30。 */
const NUMERIC_FIELDS: NumericField[] = [
  { key: "max_results", label: "最大结果", integer: true, placeholder: "100", min: 1, max: 500 },
  { key: "page_size", label: "每页条数", integer: true, placeholder: "50", min: 1, max: 100 },
  { key: "max_pages", label: "最多页数", integer: true, placeholder: "3", min: 1, max: 10 },
  { key: "timeout_s", label: "超时（秒）", integer: false, placeholder: "15", min: 0.5, max: 60 },
  { key: "rate_limit_s", label: "限速（秒）", integer: false, placeholder: "1", min: 0, max: 30 },
];

/** 配置卡片草稿：数值用字符串以便受控输入；api_key 只存在于内存草稿，保存后清空。 */
interface ProviderDraft {
  enabled: boolean;
  base_url: string;
  email: string;
  api_key: string;
  query_template: string;
  max_results: string;
  page_size: string;
  max_pages: string;
  timeout_s: string;
  rate_limit_s: string;
}

interface SaveState { busy: boolean; err: string; ok: string }
interface TestState { busy: boolean; result?: AssetSearchTestResult; err?: string }

const NUMERIC_GRID_STYLE: CSSProperties = {
  display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(104px, 1fr))", gap: 8, marginTop: 8,
};

const NUM_INPUT_STYLE: CSSProperties = { minHeight: 34, padding: "6px 8px", fontSize: 12 };

function errorText(e: unknown): string {
  let s = e instanceof Error ? e.message : String(e ?? "");
  s = s.trim();
  if (!s) return "未知错误";
  // FastAPI 422 的 detail 可能是对象；request() 会 JSON.stringify 后抛出，这里还原成可读文案。
  if (s.startsWith("{")) {
    try {
      const o = JSON.parse(s) as Record<string, any>;
      const detail = o.detail;
      const msg = o.error || o.message
        || (typeof detail === "string" ? detail : "")
        || (detail && typeof detail === "object" ? (detail.error || detail.message || detail.msg) : "");
      if (msg) return String(msg);
    } catch { /* not JSON */ }
  }
  return s;
}

function strOf(v: unknown): string {
  return v === null || v === undefined ? "" : String(v);
}

function emptyDraft(): ProviderDraft {
  return {
    enabled: false, base_url: "", email: "", api_key: "", query_template: "",
    max_results: "", page_size: "", max_pages: "", timeout_s: "", rate_limit_s: "",
  };
}

/** 由服务端归一化 provider 构建草稿（不含密钥；api_key 恒为空字符串）。 */
function draftFromProvider(p: AssetSearchProvider): ProviderDraft {
  const d = p.defaults ?? {};
  const pick = (server: unknown, fallback: unknown): string => {
    const s = strOf(server);
    return s !== "" ? s : strOf(fallback);
  };
  return {
    enabled: !!p.enabled,
    base_url: pick(p.base_url, d.base_url),
    email: pick(p.email, d.email),
    api_key: "",
    query_template: pick(p.query_template, d.query_template),
    max_results: pick(p.max_results, d.max_results),
    page_size: pick(p.page_size, d.page_size),
    max_pages: pick(p.max_pages, d.max_pages),
    timeout_s: pick(p.timeout_s, d.timeout_s),
    rate_limit_s: pick(p.rate_limit_s, d.rate_limit_s),
  };
}

/** 草稿是否相对已保存基线有修改；只要 api_key 输入框非空就算（密钥不可回读比较）。 */
function draftDirty(d: ProviderDraft, b: ProviderDraft | undefined): boolean {
  if (!b) return true;
  return d.enabled !== b.enabled
    || d.base_url !== b.base_url
    || d.email !== b.email
    || d.query_template !== b.query_template
    || d.max_results !== b.max_results
    || d.page_size !== b.page_size
    || d.max_pages !== b.max_pages
    || d.timeout_s !== b.timeout_s
    || d.rate_limit_s !== b.rate_limit_s
    || d.api_key.trim() !== "";
}

/* ------------------------------ 主组件 ------------------------------ */

export default function AssetSearchCenter() {
  const { push } = useToast();

  /* ---- provider 配置 ---- */
  const [providers, setProviders] = useState<AssetSearchProvider[]>([]);
  const [providersLoading, setProvidersLoading] = useState(true);
  const [providersErr, setProvidersErr] = useState("");
  const [drafts, setDrafts] = useState<Record<string, ProviderDraft>>({});
  const [baselines, setBaselines] = useState<Record<string, ProviderDraft>>({});
  const [saveState, setSaveState] = useState<Record<string, SaveState>>({});
  const [testState, setTestState] = useState<Record<string, TestState>>({});
  /** 保存/刷新 provider 后递增，通知下方 AssetSearchPanel 重新读取可用引擎。 */
  const [refreshKey, setRefreshKey] = useState(0);

  /* ---- 任务选择 ---- */
  const [tasks, setTasks] = useState<Task[]>([]);
  const [tasksTotal, setTasksTotal] = useState(0);
  const [tasksLoading, setTasksLoading] = useState(true);
  const [tasksErr, setTasksErr] = useState("");
  const [taskId, setTaskId] = useState("");
  const [tasksNonce, setTasksNonce] = useState(0);
  const configRef = useRef<HTMLDivElement | null>(null);

  const scrollToConfig = () => {
    if (configRef.current) configRef.current.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  /* ---- 读取 provider 状态；reset="all" 重建全部草稿，reset=kind 只重建该家（保留其他卡片的未保存编辑） ---- */
  const loadProviders = useCallback(async (reset: "all" | string = "all") => {
    setProvidersLoading(true);
    setProvidersErr("");
    try {
      const list = await api.assetSearchProviders();
      setProviders(list);
      const resetAll = reset === "all";
      const applyTo = (prev: Record<string, ProviderDraft>): Record<string, ProviderDraft> => {
        const next: Record<string, ProviderDraft> = { ...prev };
        for (const p of list) {
          if (resetAll || p.kind === reset || !next[p.kind]) next[p.kind] = draftFromProvider(p);
        }
        return next;
      };
      setDrafts(applyTo);
      setBaselines(applyTo);
    } catch (e) {
      setProvidersErr(errorText(e));
      if (reset === "all") {
        setProviders([]);
      }
    } finally {
      setProvidersLoading(false);
    }
  }, []);

  useEffect(() => { void loadProviders("all"); }, [loadProviders]);

  /* ---- 读取任务列表（最近 200 个，满足选择需求） ---- */
  useEffect(() => {
    let alive = true;
    setTasksLoading(true);
    setTasksErr("");
    api.tasks({ limit: 200 })
      .then((r) => {
        if (!alive) return;
        const items = Array.isArray(r.items) ? r.items : [];
        setTasks(items);
        setTasksTotal(typeof r.total === "number" ? r.total : items.length);
      })
      .catch((e) => { if (alive) { setTasksErr(errorText(e)); } })
      .finally(() => { if (alive) setTasksLoading(false); });
    return () => { alive = false; };
  }, [tasksNonce]);

  /* ---- 深链：/asset-search?task_id=xxx（或 ?task= / ?taskId=） ---- */
  useEffect(() => {
    try {
      const p = new URLSearchParams(window.location.search);
      const initial = (p.get("task_id") || p.get("task") || p.get("taskId") || "").trim();
      if (initial) setTaskId(initial);
    } catch { /* ignore */ }
  }, []);

  /* ---- 深链任务不在最近 200 条里时，单独取回并补进选项 ---- */
  useEffect(() => {
    if (!taskId || tasksLoading) return;
    if (tasks.some((t) => t.id === taskId)) return;
    let alive = true;
    api.task(taskId)
      .then((t) => {
        if (!alive || !t || !t.id) return;
        setTasks((prev) => (prev.some((x) => x.id === t.id) ? prev : [t, ...prev]));
      })
      .catch(() => { /* 任务不存在/无权限时保留当前输入，由下方面板给出提示 */ });
    return () => { alive = false; };
  }, [taskId, tasksLoading, tasks]);

  const selectedTask = useMemo(() => tasks.find((t) => t.id === taskId) || null, [tasks, taskId]);

  const selectTask = (id: string) => {
    setTaskId(id);
    try {
      const p = new URLSearchParams(window.location.search);
      if (id) p.set("task_id", id); else p.delete("task_id");
      p.delete("task");
      p.delete("taskId");
      const qs = p.toString();
      window.history.replaceState({}, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
    } catch { /* ignore */ }
  };

  /* ---- provider 草稿编辑 ---- */
  const patchDraft = (kind: string, patch: Partial<ProviderDraft>) => {
    setDrafts((prev) => ({ ...prev, [kind]: { ...(prev[kind] ?? emptyDraft()), ...patch } }));
    setSaveState((prev) => {
      const cur = prev[kind];
      if (!cur || (!cur.err && !cur.ok)) return prev;
      return { ...prev, [kind]: { ...cur, err: "", ok: "" } };
    });
  };

  const saveProvider = async (kind: string) => {
    const label = assetProviderHint(kind).label;
    const draft = drafts[kind] ?? emptyDraft();
    // 只提交用户实际填写的字段：base_url / email / api_key 留空表示保持已保存值；
    // base_url 空串 = 后端恢复默认源站（后端约定 allow_empty）；query_template 空串 = 回退默认模板；
    // email / api_key 为只写字段，留空绝不提交（否则会把已保存值清空）；数值留空 = 保持已保存值。
    const body: AssetSearchProviderConfig = {
      enabled: draft.enabled,
      base_url: draft.base_url.trim(),
      query_template: draft.query_template.trim(),
    };
    if (draft.email.trim()) body.email = draft.email.trim();
    for (const f of NUMERIC_FIELDS) {
      const raw = String(draft[f.key] ?? "").trim();
      if (!raw) continue;
      const n = Number(raw);
      if (!Number.isFinite(n) || n < f.min || n > f.max || (f.integer && !Number.isInteger(n))) {
        const msg = `${f.label}需为 ${f.min}–${f.max} 之间的${f.integer ? "整数" : "数字"}`;
        setSaveState((s) => ({ ...s, [kind]: { busy: false, err: msg, ok: "" } }));
        push("err", `${label}：${msg}`);
        return;
      }
      body[f.key] = n;
    }
    // 只有用户输入了新密钥才提交；留空绝不覆盖服务端已保存密钥。
    if (draft.api_key.trim()) body.api_key = draft.api_key.trim();

    setSaveState((s) => ({ ...s, [kind]: { busy: true, err: "", ok: "" } }));
    try {
      const res = await api.saveAssetSearchProvider(kind, body);
      if (!res.ok) {
        const msg = res.message || "保存失败";
        setSaveState((s) => ({ ...s, [kind]: { busy: false, err: msg, ok: "" } }));
        push("err", `${label} 保存失败：${msg}`);
        return;
      }
      // 保存成功后立即清空内存中的明文密钥草稿，随后以服务端状态重建基线。
      setDrafts((prev) => ({ ...prev, [kind]: { ...(prev[kind] ?? draft), api_key: "" } }));
      await loadProviders(kind);
      setRefreshKey((k) => k + 1);
      setSaveState((s) => ({ ...s, [kind]: { busy: false, err: "", ok: "已保存。API Key 只写：输入框已清空，仅显示「密钥已配置」。" } }));
      push("ok", `${label} 配置已保存`);
    } catch (e) {
      const msg = errorText(e);
      setSaveState((s) => ({ ...s, [kind]: { busy: false, err: msg, ok: "" } }));
      push("err", `${label} 保存失败：${msg}`);
    }
  };

  const testProvider = async (kind: string) => {
    const label = assetProviderHint(kind).label;
    setTestState((s) => ({ ...s, [kind]: { busy: true } }));
    try {
      const res = await api.testAssetSearch({ kind });
      setTestState((s) => ({ ...s, [kind]: { busy: false, result: res } }));
      push(res.ok ? "ok" : "err", res.ok ? `${label} 连接测试通过` : `${label} 连接测试失败`);
    } catch (e) {
      setTestState((s) => ({ ...s, [kind]: { busy: false, err: errorText(e) } }));
      push("err", `${label} 连接测试失败：${errorText(e)}`);
    }
  };

  /** 邮箱只写不回显：留空保存 = 保持；仅通过显式按钮发送 email:"" 清除已保存邮箱。 */
  const clearEmail = async (kind: string) => {
    const label = assetProviderHint(kind).label;
    setSaveState((s) => ({ ...s, [kind]: { busy: true, err: "", ok: "" } }));
    try {
      const res = await api.saveAssetSearchProvider(kind, { email: "" });
      if (!res.ok) {
        const msg = res.message || "清除失败";
        setSaveState((s) => ({ ...s, [kind]: { busy: false, err: msg, ok: "" } }));
        push("err", `${label} 清除邮箱失败：${msg}`);
        return;
      }
      await loadProviders(kind);
      setRefreshKey((k) => k + 1);
      setSaveState((s) => ({ ...s, [kind]: { busy: false, err: "", ok: "已清除已保存邮箱。" } }));
      push("ok", `${label} 已保存邮箱已清除`);
    } catch (e) {
      const msg = errorText(e);
      setSaveState((s) => ({ ...s, [kind]: { busy: false, err: msg, ok: "" } }));
      push("err", `${label} 清除邮箱失败：${msg}`);
    }
  };

  const refreshing = providersLoading || tasksLoading;
  const refreshAll = async () => {
    await loadProviders("all");
    setRefreshKey((k) => k + 1);
    setTasksNonce((n) => n + 1);
  };

  /* ---- 渲染 ---- */
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>测绘</h1>
          <div className="sub">
            用 FOFA / Hunter / Quake 对任务根域做被动测绘：先预览范围判定，再勾选导入资产。密钥只写不回显，导入前逐个过 scope。
          </div>
        </div>
        <div className="spacer" />
        <button type="button" className="ghost" onClick={refreshAll} disabled={refreshing}
                title="重新加载引擎配置、任务列表与测绘面板（会放弃未保存的配置草稿）">
          <Icon name="refresh" size={15} /> {refreshing ? "刷新中…" : "刷新"}
        </button>
      </div>

      <div style={{ marginBottom: 14 }}>
        <AssetNotice tone="info" icon="lock">
          API Key 只写不读：保存后服务端只返回「已配置」标记，界面不会回显完整密钥，也不会把密钥写入任务元数据或活动日志。
          检索会把目标根域 / 查询发送到所选第三方引擎，请确认已获得授权并遵守各平台配额；测绘结果只是候选资产，不会自动扩 scope。
        </AssetNotice>
      </div>

      {/* ============ 1. 测绘引擎配置 ============ */}
      <div ref={configRef} style={{ scrollMarginTop: 16 }}>
        <div className="form-section">测绘引擎配置</div>

        {providersErr && (
          <div style={{ marginBottom: 12 }}>
            <AssetNotice tone="bad">
              引擎配置加载失败：{providersErr}
              <button type="button" className="ghost" style={{ padding: "3px 9px", marginLeft: 8 }}
                      onClick={() => void loadProviders("all")}>
                <Icon name="refresh" size={13} /> 重试
              </button>
            </AssetNotice>
          </div>
        )}

        {providersLoading && providers.length === 0 ? (
          <Card><span className="muted" style={{ fontSize: 12 }}>正在加载测绘引擎配置…</span></Card>
        ) : providers.length === 0 ? (
          <Card>
            <Empty
              icon="server"
              title="没有可配置的测绘引擎"
              hint="后端 /api/asset-search/providers 未返回配置。请确认测绘后端已接入后重试。"
              action={<button type="button" className="primary" onClick={() => void loadProviders("all")}><Icon name="refresh" size={14} /> 重试</button>}
            />
          </Card>
        ) : (
          <div style={{ display: "grid", gap: 14, gridTemplateColumns: "repeat(auto-fit, minmax(min(320px, 100%), 1fr))", alignItems: "start" }}>
            {providers.map((p) => {
              const kind = p.kind;
              const hint = assetProviderHint(kind);
              const label = p.label || hint.label;
              const draft = drafts[kind] ?? emptyDraft();
              const baseline = baselines[kind];
              const dirty = draftDirty(draft, baseline);
              const saving = !!saveState[kind]?.busy;
              const testing = !!testState[kind]?.busy;
              const ts = testState[kind];
              const ss = saveState[kind];
              const testResult = ts?.result;
              const testPrimary = testResult
                ? (testResult.ok ? (testResult.message || "连接成功") : (testResult.error || testResult.message || "测试失败"))
                : "";
              return (
                <Card
                  key={kind}
                  title={(
                    <span className="row wrap" style={{ gap: 6 }}>
                      <span style={{ fontWeight: 650, fontSize: 13 }}>{label}</span>
                      <span className={`chip ${p.enabled ? "ok" : "chip-muted"}`} style={{ fontSize: 10.5 }}
                            title="服务端已保存的启用状态">{p.enabled ? "已启用" : "未启用"}</span>
                      <span className={`chip ${p.configured ? "ok" : "chip-warn"}`} style={{ fontSize: 10.5 }}
                            title="服务端是否已保存 API Key（不显示密钥本身）">{p.configured ? "密钥已配置" : "密钥未配置"}</span>
                      {p.enabled && p.configured && p.usable === false ? (
                        <span className="chip chip-warn" style={{ fontSize: 10.5 }} title="全局测绘开关（asset_search_enabled）已关闭，任务检索暂不可用">
                          全局测绘已关闭
                        </span>
                      ) : null}
                    </span>
                  )}
                  extra={(
                    <Toggle
                      on={draft.enabled}
                      onChange={(v) => patchDraft(kind, { enabled: v })}
                      label={draft.enabled ? "启用" : "停用"}
                    />
                  )}
                >
                  <div style={{ display: "grid", gap: 0 }}>
                    <div className="field">
                      <label className="field-label" htmlFor={`as-base-${kind}`}>基础地址</label>
                      <div className="field-control">
                        <input
                          id={`as-base-${kind}`}
                          value={draft.base_url}
                          onChange={(e) => patchDraft(kind, { base_url: e.target.value })}
                          placeholder={hint.baseUrl || "https://…"}
                          spellCheck={false}
                          autoComplete="off"
                          style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                        />
                      </div>
                      <div className="field-hint">
                        填写引擎源站（仅允许后端白名单内的官方 HTTPS 源站，实际请求端点由后端拼接
                        {p.endpoint || hint.endpoint ? `：${p.endpoint || hint.endpoint}` : ""}）；留空保存 = 恢复默认地址。
                        {p.base_url_allowed && p.base_url_allowed.length ? ` 允许：${p.base_url_allowed.join("、")}` : ""}
                      </div>
                    </div>

                    <div className="field">
                      <label className="field-label" htmlFor={`as-email-${kind}`}>邮箱</label>
                      <div className="field-control">
                        <input
                          id={`as-email-${kind}`}
                          value={draft.email}
                          onChange={(e) => patchDraft(kind, { email: e.target.value })}
                          placeholder={p.email_configured ? "已配置（留空保持不变）" : hint.email}
                          spellCheck={false}
                          autoComplete="off"
                        />
                      </div>
                      <div className="field-hint">
                        邮箱同样只写不回显：{p.email_configured ? "已配置" : "未配置"}，留空保持已保存值，输入并保存后界面不再显示。{hint.email}。
                        {p.email_configured ? (
                          <button type="button" className="link" style={{ marginLeft: 6, fontSize: 11 }}
                                  onClick={() => void clearEmail(kind)} disabled={saving || testing}
                                  title="发送 email 空值以清除已保存邮箱（不会影响 API Key）">
                            清除已保存邮箱
                          </button>
                        ) : null}
                      </div>
                    </div>

                    <div className="field">
                      <label className="field-label" htmlFor={`as-key-${kind}`}>API Key</label>
                      <div className="field-control">
                        <input
                          id={`as-key-${kind}`}
                          type="password"
                          value={draft.api_key}
                          onChange={(e) => patchDraft(kind, { api_key: e.target.value })}
                          placeholder={p.configured ? "已配置（留空保持不变）" : "未配置，请输入 API Key"}
                          autoComplete="new-password"
                          spellCheck={false}
                          aria-describedby={`as-key-hint-${kind}`}
                        />
                      </div>
                      <div className="field-hint" id={`as-key-hint-${kind}`}>
                        只写字段：保存后不再回显，仅显示「密钥已配置」；留空表示保持已保存的密钥不变。
                        {p.env_key ? ` 也可通过环境变量 ${p.env_key} 提供。` : ""}
                      </div>
                    </div>

                    <div className="field">
                      <label className="field-label" htmlFor={`as-tpl-${kind}`}>查询模板</label>
                      <div className="field-control">
                        <input
                          id={`as-tpl-${kind}`}
                          value={draft.query_template}
                          onChange={(e) => patchDraft(kind, { query_template: e.target.value })}
                          placeholder={hint.template}
                          spellCheck={false}
                          autoComplete="off"
                          style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                        />
                      </div>
                      <div className="field-hint">可用 {"{domain}"} / {"{root_domain}"} / {"{target}"} 等占位符；留空使用后端默认模板。</div>
                    </div>
                  </div>

                  <div className="muted" style={{ fontSize: 11.5, marginTop: 8 }}>限额与超时（留空保持已保存值；范围与后端校验一致）</div>
                  <div style={NUMERIC_GRID_STYLE}>
                    {NUMERIC_FIELDS.map((f) => {
                      const def = (p.defaults ?? {})[f.key];
                      return (
                        <label key={f.key} style={{ display: "grid", gap: 4, minWidth: 0 }}>
                          <span style={{ fontSize: 11, color: "var(--muted)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{f.label}</span>
                          <input
                            type="number"
                            min={f.min}
                            max={f.max}
                            step={f.integer ? 1 : "any"}
                            value={draft[f.key]}
                            onChange={(e) => patchDraft(kind, { [f.key]: e.target.value } as Partial<ProviderDraft>)}
                            placeholder={def !== undefined && def !== null ? String(def) : f.placeholder}
                            aria-label={`${label} ${f.label}`}
                            style={NUM_INPUT_STYLE}
                          />
                        </label>
                      );
                    })}
                  </div>

                  <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
                    <button type="button" className="primary" onClick={() => void saveProvider(kind)}
                            disabled={saving || testing}>
                      <Icon name={saving ? "clock" : "check"} size={14} /> {saving ? "保存中…" : "保存配置"}
                    </button>
                    <button type="button" className="ghost" onClick={() => void testProvider(kind)}
                            disabled={saving || testing || !p.configured}
                            title={p.configured
                              ? (dirty ? "测试使用已保存配置（当前草稿有未保存修改，不会提交）" : "测试已保存配置的连通性（不会保存草稿）")
                              : "请先保存 API Key 后再测试"}>
                      <Icon name={testing ? "refresh" : "bolt"} size={14} /> {testing ? "测试中…" : "测试连接"}
                    </button>
                    {dirty ? <span className="chip chip-warn" style={{ fontSize: 10.5 }}>有未保存修改</span> : null}
                    {dirty && p.configured ? <span className="muted" style={{ fontSize: 11 }}>测试使用已保存配置</span> : null}
                  </div>

                  {ss?.err ? (
                    <div style={{ marginTop: 9 }}><AssetNotice tone="bad">保存失败：{ss.err}</AssetNotice></div>
                  ) : null}
                  {ss?.ok && !ss.err ? (
                    <div style={{ marginTop: 9 }}><AssetNotice tone="ok" icon="check">{ss.ok}</AssetNotice></div>
                  ) : null}
                  {ts?.err ? (
                    <div style={{ marginTop: 9 }}><AssetNotice tone="bad">测试请求失败：{ts.err}</AssetNotice></div>
                  ) : null}
                  {testResult ? (
                    <div style={{ marginTop: 9 }}>
                      <AssetNotice tone={testResult.ok ? "ok" : "bad"} icon={testResult.ok ? "check" : "x"}>
                        <strong>{testResult.ok ? "测试通过" : "测试失败"}</strong>
                        {testPrimary ? `：${testPrimary}` : ""}
                        {testResult.latency_ms !== undefined ? ` · 延迟 ${Math.round(testResult.latency_ms)} ms` : ""}
                        {testResult.ok && testResult.result_count !== undefined ? ` · 返回 ${testResult.result_count} 条` : ""}
                        {testResult.query ? (
                          <span> · 查询 <span className="mono" style={{ fontSize: 11 }}>{testResult.query}</span></span>
                        ) : null}
                      </AssetNotice>
                    </div>
                  ) : null}
                  {p.error ? (
                    <div style={{ marginTop: 9 }}><AssetNotice tone="warn">后端提示：{p.error}</AssetNotice></div>
                  ) : null}
                </Card>
              );
            })}
          </div>
        )}
      </div>

      {/* ============ 2. 任务测绘 ============ */}
      <div style={{ marginTop: 24 }}>
        <div className="form-section">任务测绘</div>

        <div style={{ display: "grid", gap: 14 }}>
          <Card
            title={<span className="row" style={{ gap: 8 }}><Icon name="tasks" size={15} /> 选择任务</span>}
            extra={(
              <button type="button" className="ghost" onClick={() => setTasksNonce((n) => n + 1)} disabled={tasksLoading}
                      title="重新加载最近任务">
                <Icon name="refresh" size={14} /> 刷新任务
              </button>
            )}
          >
            {tasksErr && (
              <div style={{ marginBottom: 10 }}>
                <AssetNotice tone="bad">
                  任务列表加载失败：{tasksErr}
                  <button type="button" className="ghost" style={{ padding: "3px 9px", marginLeft: 8 }}
                          onClick={() => setTasksNonce((n) => n + 1)}>
                    <Icon name="refresh" size={13} /> 重试
                  </button>
                </AssetNotice>
              </div>
            )}
            <div className="row wrap" style={{ gap: 8 }}>
              <select
                value={taskId}
                onChange={(e) => selectTask(e.target.value)}
                aria-label="选择任务"
                style={{ flex: "1 1 320px", maxWidth: 680 }}
              >
                <option value="">{tasksLoading && tasks.length === 0 ? "正在加载任务…" : "选择一个任务以开始测绘…"}</option>
                {tasks.map((t) => (
                  <option key={t.id} value={t.id}>
                    {(t.title || t.id).slice(0, 64)} · {TASK_STATUS_LABEL[t.status] || t.status}
                  </option>
                ))}
              </select>
              {selectedTask ? (
                <>
                  <StatusPill status={selectedTask.status} />
                  <Link href={`/task?id=${encodeURIComponent(selectedTask.id)}`} className="btn">
                    打开任务 <Icon name="arrow" size={14} />
                  </Link>
                </>
              ) : null}
            </div>
            <div className="muted" style={{ fontSize: 11.5, marginTop: 8, lineHeight: 1.55 }}>
              已加载最近 {tasks.length} 个任务
              {tasksTotal > tasks.length ? `（共 ${tasksTotal} 个；更早的任务可用链接 ?task_id=任务ID 带入）` : ""}。
              切换任务会清空当前预览、勾选与导入结果；资产导入只会作用于所选任务。
            </div>
          </Card>

          {taskId ? (
            <AssetSearchPanel
              key={taskId}
              taskId={taskId}
              refreshKey={refreshKey}
              onOpenConfig={scrollToConfig}
            />
          ) : (
            <Card>
              <Empty
                icon="target"
                title="选择一个任务开始测绘"
                hint="在上面选择任务后，这里会显示任务授权范围 / 检索根域、引擎选择、检索预览、勾选导入与运行历史。"
              />
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
