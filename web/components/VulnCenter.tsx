"use client";
/**
 * VulnCenter：全局「漏洞」页（观测 → 漏洞）。
 *
 * 聚合全部任务的漏洞：
 *   - GET /api/findings?limit=1000（服务端按 id 倒序，默认已排除 status=merged 的合并项；
 *     前端再做一次防御性过滤，兼容旧后端 / 异常数据）；
 *   - GET /api/tasks?limit=200&brief=1（分页拉全，最多 5 页 / 1000 个任务）用于 join
 *     任务标题、状态与产出计数。
 *
 * 排序：严重级 严重 → 高危 → 中危 → 低危 → 信息，同级别创建时间最新优先。
 * 交互：行点击打开抽屉的「证据详情」（复用 FindingDetail）；行内「追问」按钮直接打开
 * 同一抽屉的「追问 / 后续利用」tab（复用 SidecarChat，按 finding_id 隔离会话、带 taskId，
 * 不是通用 chat 链接）。
 *
 * 数据量：漏洞列表接口没有 offset，所以这里一次性取最近 1000 条做客户端搜索 / 筛选 /
 * 分页（每页 10 条）；达到上限时在列表上方给出提示，不假装覆盖全库历史。
 */
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { Finding, Task } from "@/lib/types";
import { Card, Empty, Icon, StatusPill, absTime, parseTime, relTime } from "@/components/ui";
import { FindingDetail } from "@/components/Findings";
import SidecarChat from "@/components/chat/SidecarChat";
import {
  findingVerifyChipClass,
  findingVerifyLabel,
  findingVerifyState,
} from "@/lib/findingStatus";

/* ------------------------------ 常量 / 文案映射 ------------------------------ */

const FINDINGS_LIMIT = 1000;
const TASKS_PAGE = 200;
const TASKS_MAX_PAGES = 5;
const PAGE_SIZE = 10;
const AUTO_REFRESH_MS = 15000;
/** 没有 task_id 的漏洞在任务筛选里的归组 key。 */
const UNKNOWN_TASK = "__unknown__";

const SEV_LABEL: Record<string, string> = {
  critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息",
};
const SEV_ORDER: Record<string, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
};
const IMPACT_LABEL: Record<string, string> = {
  suspected: "疑点", vulnerable: "可复现", "impact-proven": "影响已证明",
};
const IMPACT_CHIP: Record<string, string> = {
  suspected: "chip-warn", vulnerable: "chip-ok", "impact-proven": "chip-ok",
};
const DISP_LABEL: Record<string, string> = {
  open: "待处置", fixed: "已修复", accepted: "已接受",
};
const DISP_CHIP: Record<string, string> = {
  open: "chip-warn", fixed: "chip-ok", accepted: "chip-muted",
};

type DrawerTab = "detail" | "sidecar";
type LoadKind = "initial" | "manual" | "auto";
type TaskOption = { id: string; count: number; task?: Task };

/* ------------------------------ 纯函数工具 ------------------------------ */

/** 严重级归一：未知值按中危处理（与 FindingList 的默认值一致）。 */
function severityOf(f: Finding): string {
  const s = String(f.severity || "medium").toLowerCase();
  return SEV_LABEL[s] ? s : "medium";
}

/** 处置状态独立于 verify_state / impact_state；旧数据只有 status 时回退读取。 */
function dispOf(f: Finding): string {
  const d = String(f.disposition || f.status || "open").toLowerCase();
  return DISP_LABEL[d] ? d : "open";
}

function taskKeyOf(f: Finding): string {
  return String(f.task_id || "").trim() || UNKNOWN_TASK;
}

/** 同根因合并项只留痕，不进入全局漏洞视图。 */
function isVisibleFinding(f: Finding): boolean {
  if (!f || f.id === null || f.id === undefined) return false;
  return String(f.status || "").trim().toLowerCase() !== "merged";
}

function compareFindings(a: Finding, b: Finding): number {
  const rankDiff = (SEV_ORDER[severityOf(a)] ?? 5) - (SEV_ORDER[severityOf(b)] ?? 5);
  if (rankDiff !== 0) return rankDiff;
  const ta = parseTime(a.created_at);
  const tb = parseTime(b.created_at);
  const na = Number.isNaN(ta) ? 0 : ta;
  const nb = Number.isNaN(tb) ? 0 : tb;
  if (nb !== na) return nb - na;
  return Number(b.id) - Number(a.id);
}

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, Math.max(0, max - 1))}…` : text;
}

/** 行内端点：优先 affected_endpoints，其次从证据里找第一个 URL。 */
function endpointOf(f: Finding): string {
  const eps = Array.isArray(f.affected_endpoints) ? f.affected_endpoints : [];
  const first = eps.find((e) => typeof e === "string" && e.trim());
  if (first) return String(first).trim();
  const m = String(f.evidence || "").match(/https?:\/\/[^\s"'<>)\]]+/i);
  return m ? m[0] : "";
}

/** 证据单行摘要（列表行只做预览，完整证据在抽屉的 FindingDetail 里）。 */
function evidenceSnippet(f: Finding): string {
  const raw = String(f.evidence || "").replace(/\s+/g, " ").trim();
  return raw ? clip(raw, 170) : "";
}

function evidenceTitle(f: Finding): string | undefined {
  const raw = String(f.evidence || "").replace(/\s+/g, " ").trim();
  return raw ? clip(raw, 500) : undefined;
}

function errorMessage(e: unknown): string {
  if (e instanceof Error) return e.message || "未知错误";
  const s = String(e ?? "").trim();
  return s || "未知错误";
}

function taskOptionBase(o: TaskOption): string {
  if (o.task) return o.task.title || o.id;
  return o.id === UNKNOWN_TASK ? "未知任务" : o.id;
}

function taskOptionLabel(o: TaskOption): string {
  return `${taskOptionBase(o)}（${o.count} 条）`;
}

function taskOptionTitle(o: TaskOption): string {
  return `${taskOptionBase(o)} · 任务 ${o.id} · ${o.count} 条漏洞`;
}

/** 任务列表分页拉全（brief=1 只取标题 / 状态 / 计数等轻量字段）。 */
async function fetchAllTasks(): Promise<Task[]> {
  const out: Task[] = [];
  const seen = new Set<string>();
  let offset = 0;
  for (let i = 0; i < TASKS_MAX_PAGES; i++) {
    const r = await api.tasks({ limit: TASKS_PAGE, offset, brief: 1 });
    const items: Task[] = Array.isArray(r?.items) ? r.items : [];
    for (const t of items) {
      if (t && t.id && !seen.has(t.id)) {
        seen.add(t.id);
        out.push(t);
      }
    }
    offset += items.length;
    if (items.length < TASKS_PAGE || !r?.has_more) break;
  }
  return out;
}

/* ------------------------------ 组件 ------------------------------ */

export default function VulnCenter() {
  /* ---- 数据 ---- */
  const [allFindings, setAllFindings] = useState<Finding[]>([]);
  const [taskList, setTaskList] = useState<Task[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [err, setErr] = useState("");
  const [taskErr, setTaskErr] = useState("");
  const [lastLoaded, setLastLoaded] = useState(0);
  const [findingsTruncated, setFindingsTruncated] = useState(false);

  /* ---- 搜索 / 筛选 / 分页 ---- */
  const [q, setQ] = useState("");
  const [sevFilter, setSevFilter] = useState("all");
  const [verifyFilter, setVerifyFilter] = useState("all");
  const [dispFilter, setDispFilter] = useState("all");
  const [taskFilter, setTaskFilter] = useState("all");
  const [page, setPage] = useState(0);

  /* ---- 抽屉（证据详情 / 追问）---- */
  const [openId, setOpenId] = useState<number | null>(null);
  const [tab, setTab] = useState<DrawerTab>("detail");
  /** Sidecar 提案写回后递增：切回「证据详情」时强制重新拉取漏洞详情。 */
  const [detailVersion, setDetailVersion] = useState(0);

  /* ---- refs ---- */
  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);
  const busySeqRef = useRef(0);
  const lastLoadedRef = useRef(0);
  const listTopRef = useRef<HTMLDivElement | null>(null);

  /**
   * 拉取漏洞 + 任务并 join。finding 是主数据，任务信息是 best-effort：
   * 任务接口失败时仍展示漏洞列表（按任务 ID），并给出可重试的提示。
   * 自动刷新失败时保留上次成功的数据，不把列表清空。
   */
  const load = useCallback(async (kind: LoadKind) => {
    const seq = ++loadSeqRef.current;
    busySeqRef.current = seq;
    if (kind === "initial") setLoading(true);
    if (kind === "manual") setRefreshing(true);
    if (kind !== "auto") setErr("");
    try {
      const tasksPromise: Promise<{ items: Task[] | null; error: string }> = fetchAllTasks().then(
        (items) => ({ items, error: "" }),
        (e: unknown) => ({ items: null, error: errorMessage(e) }),
      );
      const [res, taskRes] = await Promise.all([api.allFindings(FINDINGS_LIMIT), tasksPromise]);
      if (seq !== loadSeqRef.current || !mountedRef.current) return;
      const rawItems: Finding[] = Array.isArray(res?.items) ? res.items : [];
      setAllFindings(rawItems.filter(isVisibleFinding));
      setFindingsTruncated(rawItems.length >= FINDINGS_LIMIT);
      if (taskRes.items) {
        setTaskList(taskRes.items);
        setTaskErr("");
      } else if (taskRes.error) {
        setTaskErr(taskRes.error);
      }
      const now = Date.now();
      lastLoadedRef.current = now;
      setLastLoaded(now);
      setLoadedOnce(true);
      setErr("");
    } catch (e) {
      if (seq !== loadSeqRef.current || !mountedRef.current) return;
      setErr(errorMessage(e));
    } finally {
      if (seq === loadSeqRef.current) {
        if (busySeqRef.current === seq) busySeqRef.current = 0;
        if (mountedRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    }
  }, []);

  /* ---- 派生数据 ---- */

  const taskMap = useMemo(() => {
    const m = new Map<string, Task>();
    for (const t of taskList) {
      if (t && t.id) m.set(String(t.id), t);
    }
    return m;
  }, [taskList]);

  const sorted = useMemo(() => allFindings.slice().sort(compareFindings), [allFindings]);

  /** 任务筛选选项：只列当前有漏洞的任务（带条数），按标题排序。 */
  const taskOptions = useMemo<TaskOption[]>(() => {
    const counts = new Map<string, number>();
    for (const f of allFindings) {
      const key = taskKeyOf(f);
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([id, count]) => ({ id, count, task: taskMap.get(id) }))
      .sort((a, b) => taskOptionBase(a).localeCompare(taskOptionBase(b), "zh-CN"));
  }, [allFindings, taskMap]);

  /** 预计算搜索索引（evidence 可能很长，避免每次按键都重新 lower-case）。 */
  const searchIndex = useMemo(() => {
    const m = new Map<number, string>();
    for (const f of sorted) {
      const task = taskMap.get(taskKeyOf(f));
      const impact = String(f.impact_state || "");
      const parts: (string | undefined)[] = [
        f.title, f.evidence, String(f.id), f.task_id, task?.title, task?.id,
        ...(f.affected_endpoints || []),
        SEV_LABEL[severityOf(f)], findingVerifyLabel(f),
        impact ? IMPACT_LABEL[impact] || impact : "",
        DISP_LABEL[dispOf(f)] || "",
      ];
      m.set(f.id, parts.filter(Boolean).join(" ").toLowerCase());
    }
    return m;
  }, [sorted, taskMap]);

  const filtered = useMemo(() => {
    const tokens = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return sorted.filter((f) => {
      if (sevFilter !== "all" && severityOf(f) !== sevFilter) return false;
      if (verifyFilter !== "all" && findingVerifyState(f) !== verifyFilter) return false;
      if (dispFilter !== "all" && dispOf(f) !== dispFilter) return false;
      if (taskFilter !== "all" && taskKeyOf(f) !== taskFilter) return false;
      if (tokens.length) {
        const hay = searchIndex.get(f.id) || "";
        if (!tokens.every((t) => hay.includes(t))) return false;
      }
      return true;
    });
  }, [sorted, q, sevFilter, verifyFilter, dispFilter, taskFilter, searchIndex]);

  /** 概览统计始终按全部已加载漏洞计算（不受当前筛选影响）；列表标题另行展示筛选后数量。 */
  const stats = useMemo(() => {
    let criticalHigh = 0;
    let verified = 0;
    const tasks = new Set<string>();
    for (const f of allFindings) {
      const sev = severityOf(f);
      if (sev === "critical" || sev === "high") criticalHigh += 1;
      if (findingVerifyState(f) === "verified") verified += 1;
      const tid = String(f.task_id || "").trim();
      if (tid) tasks.add(tid);
    }
    return { total: allFindings.length, criticalHigh, verified, tasks: tasks.size };
  }, [allFindings]);

  /** 所属任务不在已加载任务列表中的漏洞数（任务数超过上限或任务接口失败时不提示）。 */
  const unjoinedCount = useMemo(() => {
    if (taskErr) return 0;
    let n = 0;
    for (const f of allFindings) {
      const tid = String(f.task_id || "").trim();
      if (tid && !taskMap.has(tid)) n += 1;
    }
    return n;
  }, [allFindings, taskMap, taskErr]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(Math.max(0, page), pageCount - 1);
  const pageFindings = filtered.slice(safePage * PAGE_SIZE, safePage * PAGE_SIZE + PAGE_SIZE);

  const filtersActive = q.trim() !== ""
    || sevFilter !== "all" || verifyFilter !== "all"
    || dispFilter !== "all" || taskFilter !== "all";

  const openFinding = openId === null ? undefined : allFindings.find((f) => f.id === openId);
  const openTaskId = openFinding ? String(openFinding.task_id || "").trim() : "";
  const activeTask = openTaskId ? taskMap.get(openTaskId) : undefined;

  const showSkeleton = loading && !loadedOnce;
  const showError = !showSkeleton && !loadedOnce && !!err;

  /* ---- 生命周期 ---- */

  // 首屏加载（StrictMode 下重复触发时用 seq 丢弃旧响应）。
  useEffect(() => {
    mountedRef.current = true;
    void load("initial");
    return () => { mountedRef.current = false; };
  }, [load]);

  // 轻量自动刷新：页面可见时每 15s 一次；切回标签页且距上次刷新超过 15s 时补一次。
  useEffect(() => {
    const tick = () => {
      if (document.visibilityState !== "visible" || busySeqRef.current !== 0) return;
      void load("auto");
    };
    const timer = window.setInterval(tick, AUTO_REFRESH_MS);
    const onVisibility = () => {
      if (document.visibilityState !== "visible" || busySeqRef.current !== 0) return;
      if (Date.now() - lastLoadedRef.current < AUTO_REFRESH_MS) return;
      void load("auto");
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [load]);

  // 筛选条件变化 → 回到第一页。
  useEffect(() => { setPage(0); }, [q, sevFilter, verifyFilter, dispFilter, taskFilter]);

  // 数据收缩（自动刷新 / 筛选变化）时把页码夹回有效范围。
  useEffect(() => {
    if (page > pageCount - 1) setPage(Math.max(0, pageCount - 1));
  }, [page, pageCount]);

  // 选中的任务已不在当前数据里（被合并 / 任务被删）→ 取消任务筛选。
  useEffect(() => {
    if (taskFilter === "all") return;
    if (!taskOptions.some((o) => o.id === taskFilter)) setTaskFilter("all");
  }, [taskFilter, taskOptions]);

  // 抽屉里的漏洞已不在列表中 → 关闭抽屉，避免留下空壳。
  useEffect(() => {
    if (openId === null) return;
    if (!allFindings.some((f) => f.id === openId)) setOpenId(null);
  }, [openId, allFindings]);

  // Esc 关闭抽屉（输入框里的 Esc 也按对话框惯例关闭；Sidecar 草稿已存 localStorage）。
  useEffect(() => {
    if (openId === null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpenId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openId]);

  /* ---- 事件处理 ---- */

  const closeDrawer = () => setOpenId(null);

  const openDetail = (id: number) => {
    // 与任务页 FindingList 一致：已在该漏洞的「证据详情」tab 上再点行 → 收起。
    if (openId === id && tab === "detail") {
      setOpenId(null);
      return;
    }
    setOpenId(id);
    setTab("detail");
  };

  /** 行内「追问」：直接打开抽屉并切到 SidecarChat 的追问 tab。 */
  const openSidecar = (id: number) => {
    setOpenId(id);
    setTab("sidecar");
  };

  const resetFilters = () => {
    setQ("");
    setSevFilter("all");
    setVerifyFilter("all");
    setDispFilter("all");
    setTaskFilter("all");
  };

  const retry = () => { void load(loadedOnce ? "manual" : "initial"); };
  const manualRefresh = () => { void load("manual"); };

  const goToPage = (next: number) => {
    const clamped = Math.min(Math.max(0, next), pageCount - 1);
    if (clamped === page) return;
    setPage(clamped);
    listTopRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  /** Sidecar 提案写回主任务后：刷新列表，并让「证据详情」下次挂载时重新拉取。 */
  const onProposalApplied = () => {
    setDetailVersion((v) => v + 1);
    void load("auto");
  };

  /* ---- 渲染 ---- */

  const listTitle = showError || showSkeleton
    ? "漏洞列表"
    : `漏洞列表（${filtered.length}${filtered.length !== stats.total ? ` / ${stats.total}` : ""}）`;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>漏洞</h1>
          <div className="sub">
            跨全部任务聚合漏洞：按严重级从高到低、同级最新优先。点开任意一行查看证据、复现步骤与原始数据包；
            点「追问」直接进入该漏洞的旁路会话。
          </div>
        </div>
        <div className="spacer" />
        <span
          className="chip chip-muted vc-auto-chip"
          title={`页面可见时每 ${AUTO_REFRESH_MS / 1000} 秒自动刷新；切回标签页时也会补一次`}
        >
          <Icon name="activity" size={12} /> 自动刷新
        </span>
        <span className="muted vc-updated">
          {lastLoaded ? `更新于 ${new Date(lastLoaded).toLocaleTimeString("zh-CN", { hour12: false })}` : ""}
        </span>
        <button
          type="button"
          className="ghost vc-refresh"
          onClick={manualRefresh}
          disabled={loading || refreshing}
          aria-label="刷新漏洞列表"
          title="立即刷新漏洞列表"
        >
          <Icon name="refresh" size={14} className={refreshing ? "vc-spin" : ""} />
          {refreshing ? "刷新中…" : "刷新"}
        </button>
      </div>

      {err && loadedOnce ? (
        <div className="banner" role="alert" style={{ alignItems: "center", flexWrap: "wrap" }}>
          <Icon name="x" size={15} />
          <span style={{ flex: 1, minWidth: 180 }}>刷新失败，当前显示上次加载的结果：{err}</span>
          <button
            type="button"
            className="ghost"
            onClick={retry}
            disabled={loading || refreshing}
            style={{ flexShrink: 0 }}
          >
            <Icon name="refresh" size={13} /> 重试
          </button>
        </div>
      ) : null}

      {taskErr ? (
        <div className="banner info" role="status" style={{ alignItems: "center", flexWrap: "wrap" }}>
          <Icon name="tasks" size={15} />
          <span style={{ flex: 1, minWidth: 180 }}>
            任务标题 / 状态暂时读取失败，当前仅按任务 ID 展示：{taskErr}
          </span>
          <button
            type="button"
            className="ghost"
            onClick={retry}
            disabled={loading || refreshing}
            style={{ flexShrink: 0 }}
          >
            <Icon name="refresh" size={13} /> 重试
          </button>
        </div>
      ) : null}

      {!showError ? (
        showSkeleton ? (
          <div className="cards vc-cards" aria-hidden="true">
            {[0, 1, 2, 3].map((i) => (
              <Card key={i} className="stat">
                <div className="skeleton" style={{ height: 12, width: "42%" }} />
                <div className="skeleton" style={{ height: 26, width: "32%", marginTop: 12 }} />
                <div className="skeleton" style={{ height: 10, width: "58%", marginTop: 10 }} />
              </Card>
            ))}
          </div>
        ) : (
          <div className="cards vc-cards" role="group" aria-label="漏洞统计">
            <Card className="stat">
              <div className="k"><Icon name="bug" size={15} /> 全部漏洞</div>
              <div className="v num">{stats.total}</div>
              <div className="d">已排除同根因合并项 · 跨 {stats.tasks} 个任务</div>
            </Card>
            <Card className="stat vc-stat-risk">
              <div className="k"><Icon name="bolt" size={15} /> 严重 / 高危</div>
              <div className="v num">{stats.criticalHigh}</div>
              <div className="d">优先处置的高风险漏洞</div>
            </Card>
            <Card className="stat vc-stat-ok">
              <div className="k"><Icon name="shield" size={15} /> 已确认</div>
              <div className="v num">{stats.verified}</div>
              <div className="d">独立复核通过</div>
            </Card>
            <Card className="stat">
              <div className="k"><Icon name="tasks" size={15} /> 涉及任务</div>
              <div className="v num">{stats.tasks}</div>
              <div className="d">至少产出 1 条漏洞的任务</div>
            </Card>
          </div>
        )
      ) : null}

      <Card
        title={listTitle}
        extra={showError || showSkeleton ? undefined : (
          <span className="vc-card-extra" title="排序规则：严重 → 高危 → 中危 → 低危 → 信息；同级别按创建时间最新优先">
            <Icon name="activity" size={12} /> 严重级优先 · 最新在前
          </span>
        )}
      >
        {showSkeleton ? (
          <div className="vc-skel-list" role="status" aria-live="polite">
            <span className="vc-sr">正在加载漏洞列表…</span>
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <div key={i} className="skeleton vc-skel-row" />
            ))}
          </div>
        ) : showError ? (
          <Empty
            icon="bug"
            title="漏洞列表加载失败"
            hint={err || "读取漏洞列表失败，请稍后重试。"}
            action={
              <button type="button" className="primary" onClick={retry} disabled={loading || refreshing}>
                <Icon name="refresh" size={13} /> 重新加载
              </button>
            }
          />
        ) : (
          <>
            <div className="fd-toolbar vc-toolbar">
              <div className="task-search vc-search">
                <Icon name="search" size={14} />
                <input
                  type="search"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  placeholder="搜索标题 / 证据 / 端点 / 任务 / CVE…"
                  aria-label="搜索漏洞"
                />
              </div>
              <div className="fd-filters vc-filters">
                <select
                  value={sevFilter}
                  onChange={(e) => setSevFilter(e.target.value)}
                  aria-label="按严重级筛选"
                  title="按严重级筛选"
                >
                  <option value="all">全部等级</option>
                  <option value="critical">严重</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                  <option value="info">信息</option>
                </select>
                <select
                  value={verifyFilter}
                  onChange={(e) => setVerifyFilter(e.target.value)}
                  aria-label="按确认状态筛选"
                  title="按确认状态筛选"
                >
                  <option value="all">全部确认状态</option>
                  <option value="verified">已确认</option>
                  <option value="candidate">候选</option>
                  <option value="not_reproduced">未复现</option>
                  <option value="discarded">已丢弃</option>
                </select>
                <select
                  value={dispFilter}
                  onChange={(e) => setDispFilter(e.target.value)}
                  aria-label="按处置状态筛选"
                  title="按处置状态筛选"
                >
                  <option value="all">全部处置状态</option>
                  <option value="open">待处置</option>
                  <option value="fixed">已修复</option>
                  <option value="accepted">已接受</option>
                </select>
                <select
                  value={taskFilter}
                  onChange={(e) => setTaskFilter(e.target.value)}
                  aria-label="按任务筛选"
                  title="按所属任务筛选"
                  className="vc-task-select"
                >
                  <option value="all">全部任务</option>
                  {taskOptions.map((o) => (
                    <option key={o.id} value={o.id} title={taskOptionTitle(o)}>
                      {taskOptionLabel(o)}
                    </option>
                  ))}
                </select>
                {filtersActive ? (
                  <button
                    type="button"
                    className="ghost vc-clear"
                    onClick={resetFilters}
                    title="清除全部搜索与筛选条件"
                  >
                    <Icon name="x" size={12} /> 清除筛选
                  </button>
                ) : null}
              </div>
            </div>

            {findingsTruncated || unjoinedCount > 0 ? (
              <div className="vc-notes" role="note">
                {findingsTruncated ? (
                  <span>
                    <Icon name="clock" size={12} />
                    当前仅加载最近 {FINDINGS_LIMIT} 条漏洞；更早的记录未纳入本页统计与排序。
                  </span>
                ) : null}
                {unjoinedCount > 0 ? (
                  <span>
                    <Icon name="tasks" size={12} />
                    {unjoinedCount} 条漏洞所属任务不在已加载的任务列表中，仅显示任务 ID。
                  </span>
                ) : null}
              </div>
            ) : null}

            {allFindings.length === 0 ? (
              <Empty
                icon="bug"
                title="暂无漏洞记录"
                hint="worker 确证漏洞后会写入这里（含证据与数据包）；任务运行后刷新即可看到。"
                action={
                  <Link href="/tasks" className="btn">
                    <Icon name="tasks" size={13} /> 查看任务
                  </Link>
                }
              />
            ) : filtered.length === 0 ? (
              <Empty
                icon="search"
                title="没有匹配的漏洞"
                hint="换个关键词，或放宽严重级 / 确认状态 / 处置状态 / 任务筛选。"
                action={<button type="button" onClick={resetFilters}>清除全部筛选</button>}
              />
            ) : (
              <div className="vc-list-top" ref={listTopRef} aria-busy={refreshing || loading}>
                <div className="fd-list">
                  {pageFindings.map((f) => {
                    const sev = severityOf(f);
                    const vstate = findingVerifyState(f);
                    const disp = dispOf(f);
                    const impact = String(f.impact_state || "");
                    const task = taskMap.get(taskKeyOf(f));
                    const taskId = String(f.task_id || "").trim();
                    const isOpen = openId === f.id;
                    const isChat = isOpen && tab === "sidecar";
                    const endpoint = endpointOf(f);
                    const snippet = evidenceSnippet(f);
                    return (
                      <div key={f.id} className={`fd-item ${isOpen ? "on" : ""}`}>
                        <div className="vc-row">
                          <button
                            type="button"
                            className="vc-row-main"
                            onClick={() => openDetail(f.id)}
                            aria-expanded={isOpen}
                            aria-controls={isOpen ? "vuln-drawer" : undefined}
                            aria-haspopup="dialog"
                          >
                            <span className={`sev sev-${sev}`}>{SEV_LABEL[sev] || sev}</span>
                            <span className="vc-row-body">
                              <span className="vc-row-head">
                                <span className="fd-row-title" title={f.title}>{f.title || "（未命名漏洞）"}</span>
                                <span
                                  className={`chip ${findingVerifyChipClass(f)}`}
                                  title={f.verify_state === "not_reproduced" ? "自动复核未通过（记录保留，可人工复测）" : undefined}
                                >
                                  {findingVerifyLabel(f)}
                                </span>
                                {impact ? (
                                  <span
                                    className={`chip ${IMPACT_CHIP[impact] || "chip-warn"}`}
                                    title="三级验证：疑点 / 可复现 / 影响已证明"
                                  >
                                    影响：{IMPACT_LABEL[impact] || impact}
                                  </span>
                                ) : null}
                                <span
                                  className={`chip ${DISP_CHIP[disp] || "chip-warn"}`}
                                  title="处置状态，独立于验证状态（fixed 只允许 proof-backed verified）"
                                >
                                  处置：{DISP_LABEL[disp] || disp}
                                </span>
                                {f.proof ? (
                                  <span
                                    className={`chip ${vstate === "verified" && f.proof.verified ? "chip-ok" : "chip-warn"}`}
                                    title={vstate === "verified"
                                      ? `Proof Object ${f.proof.proof_id || ""} · certificate_digest ${f.proof.certificate_digest || ""}`
                                      : `历史证书 ${f.proof.proof_id || ""}；当前复核状态为“${findingVerifyLabel(f)}”，不作为有效证明`}
                                  >
                                    {vstate === "verified"
                                      ? `证书 PoE ${f.proof.proof_level ?? "?"}${f.proof.verified ? " ✓" : " ?"}`
                                      : `历史证书 PoE ${f.proof.proof_level ?? "?"}（已失效）`}
                                  </span>
                                ) : null}
                              </span>
                              <span className="vc-row-sub">
                                {endpoint ? (
                                  <span className="vc-endpoint mono" title={endpoint}>
                                    <Icon name="target" size={11} /> {endpoint}
                                  </span>
                                ) : null}
                                <span className="vc-evidence" title={evidenceTitle(f)}>
                                  {snippet || "（没有记录证据）"}
                                </span>
                              </span>
                              <span className="vc-row-meta">
                                <span>#{f.id}</span>
                                <span title={`创建 ${absTime(f.created_at)}${f.updated_at ? ` · 更新 ${absTime(f.updated_at)}` : ""}`}>
                                  创建 {relTime(f.created_at)}
                                </span>
                                {f.intent_id ? <span>意图 #{f.intent_id}</span> : null}
                              </span>
                            </span>
                          </button>

                          <div className="vc-row-side">
                            {taskId ? (
                              <Link
                                href={`/task?id=${encodeURIComponent(taskId)}`}
                                className="vc-task-link"
                                title={task
                                  ? `打开任务：${task.title || taskId}（${taskId}）${task.counts && typeof task.counts.findings === "number" ? ` · 任务产出 ${task.counts.findings} 条漏洞` : ""}`
                                  : `打开任务 ${taskId}`}
                              >
                                <Icon name="tasks" size={12} />
                                <span className="vc-task-title">{task?.title || taskId}</span>
                                {task?.title ? <span className="mono vc-task-id">{taskId}</span> : null}
                              </Link>
                            ) : (
                              <span className="muted vc-task-title">未归属任务</span>
                            )}
                            <div className="vc-side-actions">
                              {task ? <StatusPill status={task.status} /> : null}
                              <button
                                type="button"
                                className={`ghost vc-ask ${isChat ? "is-on" : ""}`}
                                onClick={() => openSidecar(f.id)}
                                title="就这条漏洞追问 / 后续利用（旁路助手：只读分析，行动需二次确认）"
                                aria-label={`追问漏洞 ${f.title || f.id}`}
                              >
                                <Icon name="chat" size={12} /> 追问
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <nav className="vc-pager" aria-label="漏洞列表分页">
                  <span className="vc-page-info" aria-live="polite">
                    第 {safePage + 1} / {pageCount} 页 · 共 {filtered.length} 条 · 每页 {PAGE_SIZE} 条
                  </span>
                  <div className="vc-pager-controls">
                    <button
                      type="button"
                      className="ghost vc-pager-btn"
                      onClick={() => goToPage(safePage - 1)}
                      disabled={safePage <= 0}
                      aria-label="漏洞列表：上一页"
                      title={safePage <= 0 ? "已经是第一页" : "上一页"}
                    >
                      <Icon name="chevronLeft" size={13} /> 上一页
                    </button>
                    <button
                      type="button"
                      className="ghost vc-pager-btn"
                      onClick={() => goToPage(safePage + 1)}
                      disabled={safePage >= pageCount - 1}
                      aria-label="漏洞列表：下一页"
                      title={safePage >= pageCount - 1 ? "已经是最后一页" : "下一页"}
                    >
                      下一页 <Icon name="chevronRight" size={13} />
                    </button>
                  </div>
                </nav>
              </div>
            )}
          </>
        )}
      </Card>

      {openFinding ? (
        <>
          <div className="drawer-mask" onClick={closeDrawer} />
          <aside
            id="vuln-drawer"
            className="drawer finding-drawer"
            role="dialog"
            aria-modal="true"
            aria-label={tab === "sidecar" ? "漏洞追问与后续利用" : "漏洞证据详情"}
          >
            <div className="drawer-head">
              <div style={{ minWidth: 0 }}>
                <div className="drawer-title" style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span>{tab === "sidecar" ? "追问 / 后续利用" : "证据详情"}</span>
                  <div className="tabs" role="tablist" aria-label="漏洞详情视图">
                    {(["detail", "sidecar"] as const).map((t) => (
                      <button
                        key={t}
                        type="button"
                        role="tab"
                        aria-selected={tab === t}
                        className={`tab ${tab === t ? "active" : ""}`}
                        onClick={() => setTab(t)}
                        style={{
                          border: "none",
                          boxShadow: "none",
                          background: tab === t ? "var(--surface)" : "transparent",
                          height: "auto",
                          cursor: "pointer",
                        }}
                      >
                        {t === "detail" ? "证据详情" : "追问 / 后续利用"}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="drawer-sub">
                  {tab === "sidecar"
                    ? `旁路助手：围绕漏洞 #${openFinding.id} 追问证据、继续利用；只读模式不写回，行动模式需二次确认`
                    : "请求 / 响应 / 复现步骤 / 复核说明"}
                  {openTaskId ? (
                    <>
                      {" · "}
                      <Link
                        href={`/task?id=${encodeURIComponent(openTaskId)}`}
                        className="vc-drawer-link"
                        title={`打开任务 ${openTaskId}`}
                      >
                        打开所属任务{activeTask?.title ? `「${activeTask.title}」` : ""}
                      </Link>
                      {activeTask?.counts && typeof activeTask.counts.findings === "number"
                        ? `（任务共 ${activeTask.counts.findings} 条漏洞）`
                        : ""}
                    </>
                  ) : null}
                </div>
              </div>
              <button
                type="button"
                className="ghost icon"
                onClick={closeDrawer}
                title="关闭"
                aria-label="关闭漏洞抽屉"
              >
                <Icon name="x" size={16} />
              </button>
            </div>
            <div
              className="drawer-body"
              style={tab === "sidecar"
                ? { display: "flex", flexDirection: "column", overflow: "hidden", paddingBottom: 12 }
                : undefined}
            >
              {tab === "sidecar" ? (
                <SidecarChat
                  key={`sidecar-${openFinding.id}`}
                  findingId={openFinding.id}
                  taskId={openTaskId}
                  findingTitle={openFinding.title || ""}
                  onApplied={onProposalApplied}
                />
              ) : (
                <FindingDetail key={`detail-${openFinding.id}-${detailVersion}`} id={openFinding.id} />
              )}
            </div>
          </aside>
        </>
      ) : null}
    </div>
  );
}
