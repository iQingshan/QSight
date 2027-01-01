"use client";
/**
 * AssetSearchPanel：可复用的「检索预览 → 勾选导入」面板（不含任务选择器）。
 *
 * 任务详情「资产」页（后续接入）与 /asset-search 测绘中心共用：
 *   - 只依赖 prop `taskId`；任务范围通过 GET /api/tasks/{id} 读取；
 *   - 引擎可用性通过 GET /api/asset-search/providers 读取（启用 + 已配置密钥才可选）；
 *   - 预览 POST /api/tasks/{id}/asset-search/preview（不写资产）；
 *   - 导入 POST /api/tasks/{id}/asset-search/import，只发送用户勾选且 in_scope && !duplicate && !dropped 的条目；
 *   - 运行历史 GET /api/tasks/{id}/asset-search/runs。
 *
 * 安全：
 *   - 不读取/不展示任何 provider 密钥；provider 勾选区只显示引擎名与可用状态；
 *   - 结果 URL 仅以文本展示，不自动打开；
 *   - 默认不勾选任何结果（不默认全量入库，docs/370 §7）；
 *   - 表格只列后端返回的规范化字段，raw 不入 UI。
 */
import type { CSSProperties, ReactNode } from "react";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, assetSearchItemKey, isAssetSearchImportable } from "@/lib/api";
import type {
  AssetSearchImportResult, AssetSearchItem, AssetSearchPreview, AssetSearchPreviewRequest,
  AssetSearchProvider, AssetSearchRun, Task,
} from "@/lib/types";
import { Card, Empty, Icon, StatusPill, absTime, relTime, useToast } from "@/components/ui";

/* ------------------------------ 共享常量 / 文案 ------------------------------ */

export interface AssetProviderHint {
  label: string;
  /** 引擎源站（后端 PUT base_url 只接受 https + 白名单源站）。 */
  baseUrl: string;
  /** 实际 API 端点（由后端按源站拼接，只读展示）。 */
  endpoint: string;
  template: string;
  email: string;
}

/** 三家内置引擎的展示名、默认地址与查询模板提示（仅用于 placeholder；真实默认值以后端返回为准）。 */
export const ASSET_PROVIDER_HINTS: Record<string, AssetProviderHint> = {
  fofa: {
    label: "FOFA",
    baseUrl: "https://fofa.info",
    endpoint: "https://fofa.info/api/v1/search/all",
    template: 'domain="{domain}"',
    email: "FOFA 账号邮箱（套餐需要时填写）",
  },
  hunter: {
    label: "Hunter",
    baseUrl: "https://hunter.qianxin.com",
    endpoint: "https://hunter.qianxin.com/openApi/search",
    template: 'domain="{domain}"',
    email: "Hunter 不需要邮箱（填写可能被忽略）",
  },
  quake: {
    label: "Quake",
    baseUrl: "https://quake.360.net",
    endpoint: "https://quake.360.net/api/v3/search/quake_service",
    template: 'domain:"{domain}"',
    email: "Quake 不需要邮箱（填写可能被忽略）",
  },
};

export function assetProviderHint(kind: string): AssetProviderHint {
  return ASSET_PROVIDER_HINTS[kind] ?? {
    label: kind ? kind.toUpperCase() : "未知引擎",
    baseUrl: "",
    endpoint: "",
    template: 'domain="{domain}"',
    email: "",
  };
}

/* ------------------------------ 纯函数工具 ------------------------------ */

function errorText(e: unknown): string {
  let s = e instanceof Error ? e.message : String(e ?? "");
  s = s.trim();
  if (!s) return "未知错误";
  // FastAPI 422 的 detail 可能是对象；request() 会 JSON.stringify 后抛出，这里还原成可读文案。
  if (s.startsWith("{")) {
    try {
      const o = JSON.parse(s) as Record<string, any>;
      const detail = o.detail;
      const msg = firstString(o.error, o.message, typeof detail === "string" ? detail : "", detail && typeof detail === "object" ? (detail.error || detail.message || detail.msg) : "");
      if (msg) return String(msg);
    } catch { /* not JSON */ }
  }
  return s;
}

function firstString(...vals: unknown[]): string {
  for (const v of vals) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

const CHECKBOX_STYLE: CSSProperties = {
  width: 15, height: 15, minWidth: 15, padding: 0, margin: 0,
  accentColor: "var(--accent)", cursor: "pointer", flex: "0 0 auto",
};

/** 由任务 scope 推导检索根域（仅前端展示；预览后以后端 root_domains 为准）。
 *  支持 *.xx.com / xx.com / URL / IP / CIDR；IP/CIDR 不当作根域。 */
export function deriveRootDomains(scope: string[]): string[] {
  const out: string[] = [];
  for (const raw of scope || []) {
    let s = String(raw || "").trim().toLowerCase();
    if (!s) continue;
    if (/^https?:\/\//i.test(s)) {
      try { s = new URL(s).hostname; } catch { continue; }
    } else {
      s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
      s = s.split(/[/?#]/)[0].replace(/^[^@]*@/, "").replace(/:\d+$/, "");
    }
    s = s.replace(/^\*\./, "").replace(/^\*/, "").replace(/\.$/, "");
    if (!s) continue;
    if (/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(s)) continue; // IP / CIDR
    if (s.includes(":")) continue; // IPv6
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(s) && s !== "localhost") continue;
    // 没有公共后缀表时不做 eTLD+1 猜测：*.<host> 去掉 *. 后原样作为检索根域，避免把 com.cn 截错。
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

function rootDomainsFromTask(task: Task | null): string[] {
  if (!task) return [];
  const raw = (task as any).root_domains ?? (task as any).rootDomains ?? (task as any).roots;
  const direct = Array.isArray(raw) ? raw.map((x) => String(x || "").trim()).filter(Boolean) : [];
  return direct.length ? direct : deriveRootDomains(Array.isArray(task.scope) ? task.scope : []);
}

const RUN_STATUS_LABEL: Record<string, string> = {
  preview: "预览", imported: "已导入", import: "已导入", ok: "成功", success: "成功",
  done: "完成", completed: "完成", failed: "失败", error: "失败", partial: "部分成功",
  running: "进行中", pending: "排队中", skipped: "未导入",
};

/** 后端 run 状态：preview / imported / skipped / failed；有 errors 时仍可能成功（部分引擎失败）。 */
function runStatusMeta(run: AssetSearchRun): { label: string; cls: string; title: string } {
  const s = String(run.status || "").toLowerCase();
  const raw = s ? `（后端状态：${run.status}）` : "";
  const hasErrors = run.errors.length > 0 || !!run.error;
  if (s === "failed" || s === "error" || (!s && run.error)) {
    return { label: RUN_STATUS_LABEL[s] || "失败", cls: "chip bad", title: run.error || raw };
  }
  if (s === "running" || s === "pending") {
    return { label: RUN_STATUS_LABEL[s] || run.status, cls: "chip", title: raw };
  }
  if (s === "imported" || s === "import" || run.imported > 0) {
    return {
      label: hasErrors ? "已导入（有错误）" : "已导入",
      cls: hasErrors ? "chip chip-warn" : "chip ok",
      title: run.error || raw,
    };
  }
  if (s === "skipped") {
    return { label: hasErrors ? "未导入（有错误）" : "未导入", cls: hasErrors ? "chip chip-warn" : "chip", title: run.error || raw };
  }
  if (s === "preview" || run.total > 0 || run.in_scope > 0) {
    return { label: hasErrors ? "预览（有错误）" : "预览", cls: hasErrors ? "chip chip-warn" : "chip", title: run.error || raw };
  }
  if (hasErrors) return { label: RUN_STATUS_LABEL[s] || "有错误", cls: "chip bad", title: run.error || raw };
  return { label: RUN_STATUS_LABEL[s] || "完成", cls: s === "ok" || s === "success" ? "chip ok" : "chip", title: raw };
}

/** 后端条目 reason 代码 → 中文说明（in_scope 不显示；未知代码原样展示）。 */
const REASON_LABEL: Record<string, string> = {
  in_scope: "",
  out_of_scope: "超出任务授权范围",
  url_out_of_scope: "URL 主机超出任务授权范围",
  host_url_mismatch: "主机与 URL 不一致",
  no_host: "缺少可用的主机",
  invalid_url: "URL 无效",
  invalid_host: "主机无效",
  unsupported_scheme: "不支持的协议",
  duplicate: "与已有资产或同批结果重复",
  invalid: "条目无效",
};

/* ------------------------------ 小组件 ------------------------------ */

export function AssetNotice({ tone = "info", icon, children }: {
  tone?: "info" | "ok" | "warn" | "bad";
  icon?: string;
  children: ReactNode;
}) {
  const palette = tone === "bad"
    ? { border: "var(--bad)", background: "var(--bad-soft)", color: "var(--bad)" }
    : tone === "ok"
      ? { border: "var(--ok)", background: "var(--ok-soft)", color: "var(--ok)" }
      : tone === "warn"
        ? { border: "var(--line)", background: "var(--warn-soft)", color: "var(--text-2)" }
        : { border: "var(--line-strong)", background: "var(--accent-soft)", color: "var(--text-2)" };
  return (
    <div style={{
      display: "flex", alignItems: "flex-start", gap: 8, padding: "9px 11px", borderRadius: 9,
      border: `1px solid ${palette.border}`, background: palette.background, color: palette.color,
      fontSize: 12, lineHeight: 1.6,
    }}>
      <span style={{ display: "inline-flex", marginTop: 2, flex: "0 0 auto" }}>
        <Icon name={icon ?? (tone === "bad" ? "x" : tone === "ok" ? "check" : tone === "warn" ? "bolt" : "shield")} size={14} />
      </span>
      <div style={{ minWidth: 0, wordBreak: "break-word" }}>{children}</div>
    </div>
  );
}

/* ------------------------------ 主组件 ------------------------------ */

export interface AssetSearchPanelProps {
  /** 目标任务 id（必填）。 */
  taskId: string;
  /** 导入成功（后端返回 ok）时回调；任务详情可用它刷新资产 / 唤醒状态。 */
  onImported?: (result: AssetSearchImportResult) => void;
  /** 没有可用引擎时，可选的「去配置」入口（测绘中心传入并滚动到配置区）。 */
  onOpenConfig?: () => void;
  /** 外部保存 provider 配置后递增，触发重新读取引擎可用性。 */
  refreshKey?: number;
}

export function AssetSearchPanel({
  taskId, onImported, onOpenConfig, refreshKey = 0,
}: AssetSearchPanelProps) {
  const { push } = useToast();
  const taskIdRef = useRef(taskId);
  taskIdRef.current = taskId;

  /* ---- 任务范围 ---- */
  const [task, setTask] = useState<Task | null>(null);
  const [taskLoading, setTaskLoading] = useState(true);
  const [taskErr, setTaskErr] = useState("");
  const [taskNonce, setTaskNonce] = useState(0);

  /* ---- 引擎可用性 ---- */
  const [providers, setProviders] = useState<AssetSearchProvider[]>([]);
  const [providersLoading, setProvidersLoading] = useState(true);
  const [providersErr, setProvidersErr] = useState("");
  const [providersNonce, setProvidersNonce] = useState(0);
  const [chosenProviders, setChosenProviders] = useState<string[]>([]);

  /* ---- 检索条件 ---- */
  const [queryTemplate, setQueryTemplate] = useState("");
  const [rawQuery, setRawQuery] = useState("");
  const [maxResults, setMaxResults] = useState("");

  /* ---- 预览 / 选择 / 导入 ---- */
  const [preview, setPreview] = useState<AssetSearchPreview | null>(null);
  const [previewedAt, setPreviewedAt] = useState("");
  const [previewing, setPreviewing] = useState(false);
  const [previewErr, setPreviewErr] = useState("");
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [importing, setImporting] = useState(false);
  const [importErr, setImportErr] = useState("");
  const [importResult, setImportResult] = useState<AssetSearchImportResult | null>(null);

  /* ---- 运行历史 ---- */
  const [runs, setRuns] = useState<AssetSearchRun[]>([]);
  const [runsLoading, setRunsLoading] = useState(true);
  const [runsErr, setRunsErr] = useState("");
  const [runsNonce, setRunsNonce] = useState(0);

  /* ---- 拉取任务信息（scope） ---- */
  useEffect(() => {
    let alive = true;
    setTaskLoading(true);
    setTaskErr("");
    api.task(taskId)
      .then((t) => { if (alive) setTask(t); })
      .catch((e) => { if (alive) { setTask(null); setTaskErr(errorText(e)); } })
      .finally(() => { if (alive) setTaskLoading(false); });
    return () => { alive = false; };
  }, [taskId, taskNonce]);

  /* ---- 拉取引擎配置（只看启用/已配置，不涉及密钥） ---- */
  useEffect(() => {
    let alive = true;
    setProvidersLoading(true);
    setProvidersErr("");
    api.assetSearchProviders()
      .then((list) => { if (alive) setProviders(list); })
      .catch((e) => { if (alive) { setProviders([]); setProvidersErr(errorText(e)); } })
      .finally(() => { if (alive) setProvidersLoading(false); });
    return () => { alive = false; };
  }, [refreshKey, providersNonce]);

  /* ---- 拉取运行历史 ---- */
  useEffect(() => {
    let alive = true;
    setRunsLoading(true);
    setRunsErr("");
    api.assetSearchRuns(taskId)
      .then((list) => { if (alive) setRuns(list); })
      .catch((e) => { if (alive) { setRuns([]); setRunsErr(errorText(e)); } })
      .finally(() => { if (alive) setRunsLoading(false); });
    return () => { alive = false; };
  }, [taskId, runsNonce]);

  /* ---- 切换任务：清空上次预览/导入结果与查询草稿，避免把旧任务条件带过去 ---- */
  useEffect(() => {
    setPreview(null);
    setPreviewedAt("");
    setPreviewErr("");
    setSelected(new Set());
    setImportErr("");
    setImportResult(null);
    setQueryTemplate("");
    setRawQuery("");
    setMaxResults("");
  }, [taskId]);

  /* ---- 可用引擎 = 后端 usable（启用 + 已配置密钥 + 全局测绘开关打开）；默认全选 ---- */
  const availableProviders = useMemo(
    () => providers.filter((p) => p.usable === true || (p.usable === undefined && p.enabled && p.configured)),
    [providers],
  );
  // 任何 usable / enabled / configured 变化都重新同步默认勾选，避免保留已不可用的引擎。
  const providerSig = providers.map((p) => `${p.kind}:${p.usable ? 1 : 0}:${p.enabled ? 1 : 0}:${p.configured ? 1 : 0}`).join("|");
  useEffect(() => {
    setChosenProviders(availableProviders.map((p) => p.kind));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [providerSig, taskId, refreshKey]);

  /** 实际生效的选择（防御：如果状态尚未同步，只认当前可用引擎）。 */
  const effectiveChosen = useMemo(
    () => chosenProviders.filter((k) => availableProviders.some((p) => p.kind === k)),
    [chosenProviders, availableProviders],
  );

  const scope = useMemo(() => {
    if (preview && preview.scope.length) return preview.scope;
    return Array.isArray(task?.scope) ? task!.scope : [];
  }, [preview, task]);

  const rootDomains = useMemo(() => {
    if (preview && preview.root_domains.length) return preview.root_domains;
    return rootDomainsFromTask(task);
  }, [preview, task]);

  /* ---- 预览结果派生 ---- */
  const items: AssetSearchItem[] = preview?.items ?? [];
  const importableIdx = useMemo(
    () => items.map((it, i) => (isAssetSearchImportable(it) ? i : -1)).filter((i) => i >= 0),
    [items],
  );
  const selectedImportable = useMemo(
    () => importableIdx.filter((i) => selected.has(i)),
    [importableIdx, selected],
  );
  const allSelected = importableIdx.length > 0 && selectedImportable.length === importableIdx.length;
  const someSelected = selectedImportable.length > 0 && !allSelected;
  const counts = preview?.counts;

  const perProvider = useMemo(() => {
    const m = new Map<string, number>();
    for (const it of items) m.set(it.provider || "unknown", (m.get(it.provider || "unknown") ?? 0) + 1);
    return Array.from(m.entries());
  }, [items]);

  const querySummary = useMemo(() => {
    if (!preview) return [] as { label: string; query: string; target: string }[];
    const out: { label: string; query: string; target: string }[] = [];
    const seen = new Set<string>();
    const add = (kind: string, query: string, target = "") => {
      if (!query) return;
      const dedupeKey = `${kind}|${query}|${target}`;
      if (seen.has(dedupeKey)) return;
      seen.add(dedupeKey);
      out.push({
        label: kind && kind !== "query" ? assetProviderHint(kind).label : "",
        query,
        target,
      });
    };
    for (const q of preview.queryList) add(q.provider, q.query, q.target || "");
    if (!out.length) {
      for (const [k, q] of Object.entries(preview.queries)) add(k, q);
    }
    if (!out.length) {
      const seenByProvider = new Map<string, string>();
      for (const it of items) {
        if (it.query && !seenByProvider.has(it.provider || "")) seenByProvider.set(it.provider || "", it.query);
      }
      for (const [k, q] of seenByProvider.entries()) add(k, q);
    }
    return out;
  }, [preview, items]);

  const canPreview = !!taskId && effectiveChosen.length > 0 && !previewing;
  const refreshing = taskLoading && providersLoading && runsLoading;

  /* ---- 操作 ---- */
  const refreshAll = () => {
    setTaskNonce((n) => n + 1);
    setProvidersNonce((n) => n + 1);
    setRunsNonce((n) => n + 1);
  };

  const toggleProvider = (kind: string) => {
    setChosenProviders((prev) => (prev.includes(kind) ? prev.filter((k) => k !== kind) : [...prev, kind]));
  };

  const clearPreview = () => {
    setPreview(null);
    setPreviewedAt("");
    setPreviewErr("");
    setSelected(new Set());
    setImportErr("");
    setImportResult(null);
  };

  const runPreview = async () => {
    if (previewing) return;
    if (!effectiveChosen.length) { setPreviewErr("请至少选择一个已启用且已配置密钥的测绘引擎"); return; }
    const tid = taskId;
    setPreviewing(true);
    setPreviewErr("");
    setImportErr("");
    setImportResult(null);
    try {
      const body: AssetSearchPreviewRequest = { providers: effectiveChosen };
      if (rawQuery.trim()) body.raw_query = rawQuery.trim();
      if (queryTemplate.trim()) body.query_template = queryTemplate.trim();
      if (maxResults.trim()) {
        const n = Number(maxResults);
        if (!Number.isFinite(n) || n < 1) { setPreviewErr("最大条数需为大于 0 的整数"); return; }
        body.max_results = Math.trunc(n);
      }
      const r = await api.assetSearchPreview(tid, body);
      if (taskIdRef.current !== tid) return;
      setPreview(r);
      setSelected(new Set());
      setPreviewedAt(new Date().toLocaleTimeString("zh-CN", { hour12: false }));
      setRunsNonce((n) => n + 1);
      if (r.errors.length && r.items.length === 0) push("err", "检索未返回结果，请查看错误信息");
    } catch (e) {
      if (taskIdRef.current !== tid) return;
      const msg = errorText(e);
      setPreview(null);
      setPreviewedAt("");
      setSelected(new Set());
      setPreviewErr(msg);
      push("err", `检索失败：${msg}`);
    } finally {
      if (taskIdRef.current === tid) setPreviewing(false);
    }
  };

  const toggleOne = (idx: number) => {
    if (!isAssetSearchImportable(items[idx])) return;
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx); else next.add(idx);
      return next;
    });
  };

  const toggleAll = () => {
    if (allSelected) { setSelected(new Set()); return; }
    setSelected(new Set(importableIdx));
  };

  const runImport = async () => {
    if (importing || !preview) return;
    const valid = items.filter((it, i) => selected.has(i) && isAssetSearchImportable(it));
    if (!valid.length) { setImportErr("请先勾选范围内且不重复的结果"); return; }
    const tid = taskId;
    const previewId = preview.preview_id || "";
    setImporting(true);
    setImportErr("");
    setImportResult(null);
    try {
      const res = await api.assetSearchImport(tid, valid, previewId);
      if (taskIdRef.current !== tid) return;
      if (!res.ok) {
        const msg = res.message || "导入失败";
        setImportErr(msg);
        push("err", msg);
        return;
      }
      setImportResult(res);
      setSelected(new Set());
      push("ok", `已导入 ${res.imported} 个资产`);
      onImported?.(res);
      setRunsNonce((n) => n + 1);
    } catch (e) {
      if (taskIdRef.current !== tid) return;
      const msg = errorText(e);
      setImportErr(msg);
      push("err", `导入失败：${msg}`);
    } finally {
      if (taskIdRef.current === tid) setImporting(false);
    }
  };

  /* ---- 渲染 ---- */
  return (
    <div style={{ display: "grid", gap: 14 }}>
      {/* 1. 任务与范围 */}
      <Card
        title={<span className="row" style={{ gap: 8 }}><Icon name="target" size={15} /> 任务与范围</span>}
        extra={(
          <button type="button" className="ghost" onClick={refreshAll} disabled={refreshing}
                  title="重新加载任务范围、引擎可用性与运行历史">
            <Icon name="refresh" size={14} /> 刷新
          </button>
        )}
      >
        {taskErr && (
          <div style={{ marginBottom: 10 }}>
            <AssetNotice tone="warn">
              任务信息加载失败：{taskErr}（仍可尝试检索，后端会按任务 scope 校验结果）
            </AssetNotice>
          </div>
        )}

        <div className="row wrap" style={{ gap: "6px 10px" }}>
          <span className="muted" style={{ fontSize: 11.5 }}>任务</span>
          {taskLoading && !task ? <span className="muted" style={{ fontSize: 12 }}>加载中…</span> : null}
          {task ? (
            <>
              <span style={{ fontWeight: 650, fontSize: 13 }}>{task.title || task.id}</span>
              <span className="mono muted" style={{ fontSize: 11 }}>{task.id}</span>
              {task.status ? <StatusPill status={task.status} /> : null}
            </>
          ) : (!taskLoading && !taskErr ? <span className="muted" style={{ fontSize: 12 }}>—</span> : null)}
        </div>

        <div style={{ marginTop: 12 }}>
          <div className="muted" style={{ fontSize: 11.5, marginBottom: 6 }}>
            授权范围（scope）{preview?.scope?.length ? <span> · 预览返回</span> : null}
          </div>
          {scope.length ? (
            <div className="row wrap" style={{ gap: 6 }}>
              {scope.map((s) => (
                <span key={s} className="chip mono" style={{ fontSize: 11 }} title="任务授权范围">{s}</span>
              ))}
            </div>
          ) : (
            <span className="muted" style={{ fontSize: 12 }}>
              {taskLoading ? "加载中…" : "未获取到任务范围（可刷新重试；检索与导入仍由后端 scope 校验兜底）"}
            </span>
          )}
        </div>

        <div style={{ marginTop: 12 }}>
          <div className="muted" style={{ fontSize: 11.5, marginBottom: 6 }}>
            检索根域
            <span style={{ marginLeft: 6 }}>
              {preview?.root_domains?.length ? "· 后端按 scope 推导" : "· 由 scope 推导；预览后以后端结果为准"}
            </span>
          </div>
          {rootDomains.length ? (
            <div className="row wrap" style={{ gap: 6 }}>
              {rootDomains.map((d) => (
                <span key={d} className="chip mono" style={{ fontSize: 11, color: "var(--accent)", borderColor: "var(--accent)" }} title="用于向测绘引擎查询的根域">{d}</span>
              ))}
            </div>
          ) : (
            <span className="muted" style={{ fontSize: 12 }}>
              {taskLoading ? "加载中…" : "未推导出根域（范围可能是 IP / CIDR，或需要在下方填写原始查询）"}
            </span>
          )}
        </div>

        <div style={{ marginTop: 12 }}>
          <AssetNotice tone="info" icon="shield">
            检索会把该任务的根域 / 查询发送到所选第三方测绘引擎；只有通过任务 scope 校验的结果才可作为候选资产导入，不会自动扩大范围。
          </AssetNotice>
        </div>
      </Card>

      {/* 2. 检索条件 */}
      <Card
        title={<span className="row" style={{ gap: 8 }}><Icon name="search" size={15} /> 检索条件</span>}
        extra={<span className="muted" style={{ fontSize: 11.5 }}>先预览，再勾选导入</span>}
      >
        <div className="muted" style={{ fontSize: 11.5, marginBottom: 7 }}>测绘引擎（仅启用且已配置密钥的可选）</div>
        {providersErr ? (
          <AssetNotice tone="bad">
            引擎配置加载失败：{providersErr}
            <button type="button" className="ghost" style={{ padding: "3px 9px", marginLeft: 8 }}
                    onClick={() => setProvidersNonce((n) => n + 1)}>
              <Icon name="refresh" size={13} /> 重试
            </button>
          </AssetNotice>
        ) : providersLoading && providers.length === 0 ? (
          <span className="muted" style={{ fontSize: 12 }}>正在加载引擎配置…</span>
        ) : availableProviders.length === 0 ? (
          <AssetNotice tone="warn">
            没有可用的测绘引擎：需要先启用并配置至少一家的 API Key（密钥只写，保存在服务端），并确认全局测绘开关已打开。
            {onOpenConfig ? (
              <button type="button" className="ghost" style={{ padding: "3px 9px", marginLeft: 8 }} onClick={onOpenConfig}>
                <Icon name="settings" size={13} /> 去配置
              </button>
            ) : null}
          </AssetNotice>
        ) : (
          <div className="row wrap" style={{ gap: 8 }}>
            {providers.map((p) => {
              const hint = assetProviderHint(p.kind);
              const label = p.label || hint.label;
              const usable = p.usable === true || (p.usable === undefined && p.enabled && p.configured);
              const reason = !p.enabled ? "未启用" : !p.configured ? "未配置密钥" : !usable ? "全局测绘已关闭" : "";
              const on = chosenProviders.includes(p.kind);
              return (
                <label
                  key={p.kind}
                  className="chip"
                  title={usable ? `选择 ${label} 参与本次检索` : `${label} ${reason}，请先到测绘中心配置`}
                  style={{
                    display: "inline-flex", alignItems: "center", gap: 6, padding: "6px 10px",
                    cursor: usable ? "pointer" : "not-allowed", opacity: usable ? 1 : 0.62,
                    background: usable && on ? "var(--accent-soft)" : undefined,
                    borderColor: usable && on ? "var(--accent)" : undefined,
                  }}
                >
                  <input
                    type="checkbox"
                    aria-label={`选择 ${label}`}
                    checked={usable && on}
                    disabled={!usable}
                    onChange={() => toggleProvider(p.kind)}
                    style={CHECKBOX_STYLE}
                  />
                  <span style={{ fontWeight: 600 }}>{label}</span>
                  {!usable ? <span style={{ fontSize: 10.5, color: "var(--muted)" }}>{reason}</span> : null}
                </label>
              );
            })}
          </div>
        )}
        {providers.some((p) => p.error) ? (
          <div style={{ marginTop: 8 }}>
            {providers.filter((p) => p.error).map((p) => (
              <div key={p.kind} className="muted" style={{ fontSize: 11, color: "var(--bad)", lineHeight: 1.5 }}>
                {p.label || assetProviderHint(p.kind).label}：{p.error}
              </div>
            ))}
          </div>
        ) : null}

        <div style={{ display: "grid", gap: 2, marginTop: 10 }}>
          <div className="field">
            <label className="field-label" htmlFor="as-query-template">查询模板</label>
            <div className="field-control">
              <input
                id="as-query-template"
                value={queryTemplate}
                onChange={(e) => setQueryTemplate(e.target.value)}
                placeholder={'可选，例如 domain="{domain}"'}
                spellCheck={false}
                autoComplete="off"
                style={{ fontFamily: "var(--mono)", fontSize: 12 }}
              />
            </div>
            <div className="field-hint">可用 {"{domain}"} / {"{root_domain}"} / {"{target}"} 等占位符；留空使用各引擎已保存的默认模板。</div>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="as-raw-query">原始查询</label>
            <div className="field-control">
              <textarea
                id="as-raw-query"
                value={rawQuery}
                onChange={(e) => setRawQuery(e.target.value)}
                placeholder={'可选，例如 domain="{domain}"（按各引擎语法；无占位符时按原文发送）'}
                spellCheck={false}
                autoComplete="off"
                style={{ minHeight: 66, fontFamily: "var(--mono)", fontSize: 12 }}
              />
            </div>
            <div className="field-hint">填写后覆盖查询模板；支持 {"{domain}"} / {"{root_domain}"} / {"{target}"} 等占位符，无占位符则原文发给所选引擎。FOFA / Hunter / Quake 语法不同，请按引擎语法填写。</div>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="as-max-results">最大条数</label>
            <div className="field-control">
              <input
                id="as-max-results"
                type="number"
                min={1}
                step={1}
                value={maxResults}
                onChange={(e) => setMaxResults(e.target.value)}
                placeholder="留空使用默认上限"
                style={{ maxWidth: 190 }}
              />
            </div>
            <div className="field-hint">可选；留空使用后端 / 引擎配置的上限。</div>
          </div>
        </div>

        {previewErr && (
          <div style={{ marginTop: 10 }}>
            <AssetNotice tone="bad">检索失败：{previewErr}</AssetNotice>
          </div>
        )}

        <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
          <button type="button" className="primary" onClick={runPreview} disabled={!canPreview}
                  title={effectiveChosen.length ? "调用各引擎检索并做 scope / 去重判定，不写入资产" : "请先选择至少一个可用引擎"}>
            <Icon name={previewing ? "clock" : "search"} size={15} /> {previewing ? "检索中…" : "检索预览"}
          </button>
          <span className="muted" style={{ fontSize: 11.5 }}>
            已选 {effectiveChosen.length} 家引擎 · 仅预览，不写入资产
          </span>
          {preview ? (
            <button type="button" className="ghost" onClick={clearPreview} disabled={previewing || importing}>
              <Icon name="x" size={14} /> 清空结果
            </button>
          ) : null}
        </div>
      </Card>

      {/* 3. 检索结果 */}
      {preview ? (
        <Card
          title={<span className="row" style={{ gap: 8 }}><Icon name="graph" size={15} /> 检索结果</span>}
          extra={previewedAt ? <span className="muted" style={{ fontSize: 11.5 }}>预览于 {previewedAt}</span> : undefined}
        >
          {/* 计数 */}
          <div className="row wrap" style={{ gap: 6, marginBottom: 9 }}>
            <span className="chip">共 {(counts?.total ?? items.length).toLocaleString("zh-CN")} 条</span>
            <span className={`chip ${(counts?.importable ?? 0) > 0 ? "ok" : "chip-muted"}`}>
              可导入 {counts?.importable ?? 0}
            </span>
            <span className={`chip ${(counts?.dropped ?? 0) > 0 ? "bad" : "chip-muted"}`}>
              范围外 {counts?.dropped ?? 0}
            </span>
            <span className={`chip ${(counts?.duplicate ?? 0) > 0 ? "chip-warn" : "chip-muted"}`}>
              重复 {counts?.duplicate ?? 0}
            </span>
            {perProvider.map(([kind, n]) => (
              <span key={kind} className="chip chip-muted" style={{ fontSize: 11 }}>
                {assetProviderHint(kind).label} {n}
              </span>
            ))}
          </div>

          {querySummary.length > 0 ? (
            <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.6, marginBottom: 9, wordBreak: "break-word" }}>
              本次查询：{querySummary.map((q, i) => (
                <span key={`${q.label}-${i}`}>
                  {i > 0 ? "；" : ""}
                  {q.label ? <strong style={{ color: "var(--text-2)" }}>{q.label}：</strong> : null}
                  {q.target ? <span className="muted">（{q.target}）</span> : null}
                  <span className="mono" style={{ fontSize: 11 }}>{q.query}</span>
                </span>
              ))}
            </div>
          ) : null}

          {preview.warnings.length > 0 && (
            <div style={{ display: "grid", gap: 6, marginBottom: 9 }}>
              {preview.warnings.map((w, i) => <AssetNotice key={i} tone="warn">{w}</AssetNotice>)}
            </div>
          )}
          {preview.errors.length > 0 && (
            <div style={{ display: "grid", gap: 6, marginBottom: 9 }}>
              {preview.errors.map((e, i) => (
                <AssetNotice key={i} tone="bad">
                  {e.provider ? `${assetProviderHint(e.provider).label}${e.target ? `（${e.target}）` : ""}：` : ""}{e.error}
                </AssetNotice>
              ))}
            </div>
          )}
          {preview.ok === false && preview.errors.length === 0 && (
            <div style={{ marginBottom: 9 }}>
              <AssetNotice tone="bad">本次检索未完成：请确认已启用至少一个测绘引擎并配置了 API Key。</AssetNotice>
            </div>
          )}

          {/* 选择 + 导入操作 */}
          {items.length > 0 ? (
            <div className="row wrap" style={{ gap: 8, marginBottom: 9 }}>
              <button type="button" className="ghost" onClick={toggleAll}
                      disabled={!importableIdx.length || importing}
                      title={importableIdx.length ? "全选/取消全选可导入结果" : "没有可导入的结果"}>
                <Icon name={allSelected ? "x" : "check"} size={14} /> {allSelected ? "取消全选" : "全选可导入"}
              </button>
              <span className="muted" style={{ fontSize: 11.5 }}>
                {importableIdx.length
                  ? `已选 ${selectedImportable.length} / 可导入 ${importableIdx.length}（仅范围内且不重复的结果可勾选）`
                  : "本次没有可导入的结果（范围外或重复项不可勾选）"}
              </span>
              <button type="button" className="primary" onClick={runImport}
                      disabled={!selectedImportable.length || importing}
                      style={{ marginLeft: "auto" }}
                      title="只把勾选的、通过 scope 校验且不重复的结果导入任务资产">
                <Icon name={importing ? "clock" : "download"} size={15} />
                {importing ? "导入中…" : `导入选中（${selectedImportable.length}）`}
              </button>
            </div>
          ) : null}

          {importErr && (
            <div style={{ marginBottom: 9 }}>
              <AssetNotice tone="bad">导入失败：{importErr}</AssetNotice>
            </div>
          )}
          {importResult && (
            <div style={{ marginBottom: 9, display: "grid", gap: 6 }}>
              <AssetNotice tone="ok" icon="check">
                已导入 <strong>{importResult.imported}</strong> 个资产
                {importResult.skipped ? `，跳过 ${importResult.skipped} 条` : ""}
                {importResult.dropped ? `（范围外 ${importResult.dropped} 条）` : ""}
                {importResult.duplicates ? `（重复 ${importResult.duplicates} 条，来源已合并到已有资产）` : ""}
                {importResult.message ? `。${importResult.message}` : "。"}
                {importResult.imported > 0 ? " 新资产会在后续轮次或唤醒时被任务使用。" : ""}
              </AssetNotice>
              {importResult.errors.length > 0 ? importResult.errors.map((e, i) => (
                <AssetNotice key={i} tone="warn">
                  {e.provider ? `${assetProviderHint(e.provider).label}：` : ""}{e.error}
                </AssetNotice>
              )) : null}
            </div>
          )}

          {items.length === 0 ? (
            <Empty
              icon="search"
              title="没有检索到结果"
              hint={preview.errors.length
                ? "本次有引擎报错（见上方错误）；也可能是查询过窄或引擎未返回数据。可调整查询 / 模板后重试。"
                : "所选引擎未返回结果；可调整查询模板、原始查询或最大条数后重试。"}
            />
          ) : (
            <div style={{ overflowX: "auto", border: "1px solid var(--line)", borderRadius: 10 }}>
              <table className="table" style={{ minWidth: 1040, margin: 0 }}>
                <thead>
                  <tr>
                    <th style={{ width: 36 }}>
                      <input
                        ref={(el) => { if (el) el.indeterminate = someSelected; }}
                        type="checkbox"
                        checked={allSelected}
                        disabled={!importableIdx.length || importing}
                        onChange={toggleAll}
                        title="全选/取消全选可导入结果"
                        aria-label="全选可导入结果"
                        style={CHECKBOX_STYLE}
                      />
                    </th>
                    <th>引擎</th>
                    <th>主机</th>
                    <th>IP</th>
                    <th>端口</th>
                    <th>URL</th>
                    <th>标题</th>
                    <th>产品</th>
                    <th>判定</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((it, idx) => {
                    const importable = isAssetSearchImportable(it);
                    const checked = selected.has(idx);
                    const providerLabel = it.provider === "unknown" ? "未知" : assetProviderHint(it.provider).label;
                    const dupOf = it.duplicate_of === null || it.duplicate_of === undefined || it.duplicate_of === ""
                      ? "" : String(it.duplicate_of);
                    const reasonCode = it.reason_code || it.reason || it.drop_reason || "";
                    const mappedReason = REASON_LABEL[reasonCode] !== undefined ? REASON_LABEL[reasonCode] : reasonCode;
                    const reasonText = importable
                      ? ""
                      : (mappedReason
                        || (it.duplicate ? (dupOf ? `与已有资产 #${dupOf} 重复` : "与已有资产或同批结果重复") : ""));
                    const scopeVisible = it.in_scope === true && it.dropped !== true;
                    const urlText = it.url || it.asset_value || "";
                    return (
                      <tr key={`${it.uid || it.key || assetSearchItemKey(it, idx)}-${idx}`}
                          style={{ background: checked ? "var(--accent-soft)" : undefined, opacity: importable ? 1 : 0.74 }}>
                        <td>
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={!importable || importing}
                            onChange={() => toggleOne(idx)}
                            aria-label={importable ? `选择导入 ${it.host || it.url || it.ip || "结果"}` : "该结果不可导入"}
                            title={importable ? "选择导入" : (it.duplicate ? "重复结果不可导入" : "范围外结果不可导入")}
                            style={CHECKBOX_STYLE}
                          />
                        </td>
                        <td><span className="chip chip-muted" style={{ fontSize: 11 }}>{providerLabel}</span></td>
                        <td>
                          <div className="mono" style={{ fontSize: 12, wordBreak: "break-all", maxWidth: 200 }}>
                            {it.host || "—"}
                          </div>
                        </td>
                        <td><span className="mono" style={{ fontSize: 11.5 }}>{it.ip || "—"}</span></td>
                        <td><span className="mono" style={{ fontSize: 11.5 }}>{it.port ?? "—"}</span></td>
                        <td>
                          {urlText ? (
                            <span className={`mono${it.url ? "" : " muted"}`} style={{ fontSize: 11, wordBreak: "break-all", display: "inline-block", maxWidth: 240 }}
                                  title={urlText}>{urlText}</span>
                          ) : <span className="muted">—</span>}
                        </td>
                        <td>
                          {it.title ? (
                            <span style={{ display: "inline-block", maxWidth: 160, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "bottom" }}
                                  title={it.title}>{it.title}</span>
                          ) : <span className="muted">—</span>}
                        </td>
                        <td>
                          {it.product ? (
                            <span style={{ display: "inline-block", maxWidth: 110, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "bottom" }}
                                  title={it.product}>{it.product}</span>
                          ) : <span className="muted">—</span>}
                        </td>
                        <td>
                          <div className="row wrap" style={{ gap: 4 }}>
                            {scopeVisible
                              ? <span className="chip ok" style={{ fontSize: 11 }}>范围内</span>
                              : <span className="chip bad" style={{ fontSize: 11 }}>范围外</span>}
                            {it.duplicate ? <span className="chip chip-warn" style={{ fontSize: 11 }}>重复</span> : null}
                          </div>
                          {reasonText ? (
                            <div className="muted" style={{ fontSize: 10.5, marginTop: 3, lineHeight: 1.4, maxWidth: 180, wordBreak: "break-word" }}
                                 title={reasonText}>{reasonText}</div>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {items.length > 0 ? (
            <div className="muted" style={{ fontSize: 11, marginTop: 8, lineHeight: 1.55 }}>
              共展示 {items.length} 条。范围外 / 重复项仅用于预览说明，不会被导入；导入由后端再次校验 scope 与去重。
            </div>
          ) : null}
        </Card>
      ) : null}

      {/* 4. 运行历史 */}
      <Card
        title={(
          <span className="row" style={{ gap: 8 }}>
            <Icon name="clock" size={15} /> 运行历史
            {runs.length ? <span className="muted" style={{ fontWeight: 400, fontSize: 12 }}>（{runs.length}）</span> : null}
          </span>
        )}
        extra={(
          <button type="button" className="ghost" onClick={() => setRunsNonce((n) => n + 1)} disabled={runsLoading}
                  title="刷新运行历史">
            <Icon name="refresh" size={14} /> 刷新
          </button>
        )}
      >
        {runsErr ? (
          <AssetNotice tone="bad">
            运行历史加载失败：{runsErr}
            <button type="button" className="ghost" style={{ padding: "3px 9px", marginLeft: 8 }}
                    onClick={() => setRunsNonce((n) => n + 1)}>
              <Icon name="refresh" size={13} /> 重试
            </button>
          </AssetNotice>
        ) : runsLoading && runs.length === 0 ? (
          <span className="muted" style={{ fontSize: 12 }}>加载中…</span>
        ) : runs.length === 0 ? (
          <Empty icon="clock" title="还没有测绘记录"
                 hint="执行一次「检索预览」或导入后，批次、来源、查询、数量与错误会记录在这里。" />
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="table" style={{ minWidth: 940, margin: 0 }}>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>引擎</th>
                  <th>查询</th>
                  <th>结果</th>
                  <th>导入</th>
                  <th>状态 / 错误</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run, i) => {
                  const st = runStatusMeta(run);
                  const runProviders = run.providers.length
                    ? run.providers
                    : Array.from(new Set(run.errors.map((e) => e.provider).filter(Boolean) as string[]));
                  return (
                    <tr key={`${run.id}-${i}`}>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <div style={{ fontSize: 12 }} title={run.created_at ? absTime(run.created_at) : undefined}>
                          {run.created_at ? relTime(run.created_at) : "—"}
                        </div>
                        {run.id ? <div className="mono muted" style={{ fontSize: 10.5 }}>#{run.id}</div> : null}
                      </td>
                      <td>
                        {runProviders.length ? (
                          <div className="row wrap" style={{ gap: 4 }}>
                            {runProviders.map((k) => (
                              <span key={k} className="chip chip-muted" style={{ fontSize: 11 }}>
                                {assetProviderHint(k).label}
                              </span>
                            ))}
                          </div>
                        ) : <span className="muted">—</span>}
                      </td>
                      <td>
                        {run.query ? (
                          <span className="mono" style={{ fontSize: 11, display: "inline-block", maxWidth: 250, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "bottom" }}
                                title={run.query}>{run.query}</span>
                        ) : <span className="muted">—</span>}
                      </td>
                      <td>
                          <div className="row wrap" style={{ gap: 4 }}>
                            <span className="chip" style={{ fontSize: 11 }}>共 {run.total}</span>
                            <span className="chip chip-ok" style={{ fontSize: 11 }}>可导入 {run.in_scope}</span>
                            {run.dropped > 0 ? <span className="chip chip-muted" style={{ fontSize: 11 }}>范围外 {run.dropped}</span> : null}
                            {run.duplicate > 0 ? <span className="chip chip-muted" style={{ fontSize: 11 }}>重复 {run.duplicate}</span> : null}
                          </div>
                        </td>
                        <td>
                          {run.imported > 0
                            ? <span className="chip chip-ok" style={{ fontSize: 11 }}>{run.imported}</span>
                            : (run.skipped > 0
                              ? <span className="chip chip-muted" style={{ fontSize: 11 }}>跳过 {run.skipped}</span>
                              : <span className="muted">—</span>)}
                        </td>
                      <td>
                        <span className={st.cls} title={st.title} style={{ fontSize: 11 }}>{st.label}</span>
                        {run.error ? (
                          <div style={{ fontSize: 10.5, color: "var(--bad)", marginTop: 3, lineHeight: 1.45, maxWidth: 230, wordBreak: "break-word" }}
                               title={run.error}>{run.error}</div>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

export default AssetSearchPanel;
