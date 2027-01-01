"use client";
import { Fragment, memo, useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent, PointerEvent as ReactPointerEvent } from "react";
import { api, openActivityStream } from "@/lib/api";
import type { Activity, Approval, Asset, Finding, Graph, Task } from "@/lib/types";
import { Card, Copyable, Empty, Icon, Mark, StatusPill, relTime, useToast } from "@/components/ui";
import ForceGraph from "@/components/ForceGraph";
import { FindingList } from "@/components/Findings";
import FactsPanel from "@/components/FactsPanel";
import TaskGoalBar from "@/components/TaskGoalBar";
import CoveragePanel from "@/components/CoveragePanel";
import SubagentPanel from "@/components/SubagentPanel";
import WorldModelPanel from "@/components/WorldModelPanel";
import SightOverview from "@/components/SightOverview";
import ThreeGraphWorkspace from "@/components/ThreeGraphWorkspace";
import QuestionBoard from "@/components/QuestionBoard";
import AssetSearchPanel from "@/components/AssetSearchPanel";

type Tab = "graphs" | "overview" | "world" | "activity" | "questions" | "graph" | "findings" | "coverage" | "agents" | "facts" | "assets" | "traffic" | "approvals" | "files" | "traces";

const TAB_LABEL: Record<Tab, string> = {
  graphs: "战图",
  overview: "进展",
  world: "战役 / 世界模型", activity: "探索流", questions: "调度", graph: "探索图", findings: "发现", coverage: "覆盖", agents: "子 Agent", facts: "事实", assets: "资产", traffic: "请求画像",
  approvals: "审批", files: "工作区", traces: "轨迹回放",
};

// 有界图默认上限（后端默认也是 160）；完整图只在用户主动点击时拉。
const GRAPH_LIMIT = 160;
// 任务图刷新下限：SSE 可能一秒来很多条，拓扑最多 10s 重建一次。
const GRAPH_REFRESH_MS = 10000;
// “完整图”是用户主动选择的重视图；自动刷新放慢到 30s，且同样只取 lite 字段。
const GRAPH_FULL_REFRESH_MS = 30000;
// 侧栏 summary 刷新节流（保留原行为）。
const SUMMARY_THROTTLE_MS = 3000;
// 活动流兜底轮询：从 5s 放宽到 15s，SSE 健康时基本不轮询。
const ACTIVITY_POLL_MS = 15000;
const SSE_RECONNECT_MS = 5000;

// 工作区文件列表宽度：默认占容器 38%，可拖动分隔手柄调整；限制在 260px ~ min(70%, 容器 - 320px)。
const WS_LIST_MIN = 260;
const WS_PREVIEW_MIN = 320;
const WS_LIST_MAX_RATIO = 0.7;
const WS_LIST_DEFAULT_RATIO = 0.38;
const WS_LIST_STORAGE_KEY = "qsight.workspace.listWidth";
const WS_KEY_STEP = 16;
const WS_KEY_STEP_BIG = 40;

/** 文件列表宽度上限：不超过容器 70%，且给预览卡至少留 320px；容器过窄时退回最小宽度。 */
function wsMaxWidth(container: number): number {
  return Math.max(WS_LIST_MIN, Math.min(container * WS_LIST_MAX_RATIO, container - WS_PREVIEW_MIN));
}

/** 把期望宽度限幅到合法区间并取整；container 为 0（尚未测量）时按最小宽度处理。 */
function wsClampWidth(preferred: number, container: number): number {
  const max = wsMaxWidth(container);
  return Math.round(Math.min(Math.max(preferred, WS_LIST_MIN), max));
}

/** 读取本地保存的宽度：只接受有限正数；缺省、NaN、负数、损坏数据等一律忽略。 */
function wsReadStoredWidth(): number | null {
  try {
    const raw = window.localStorage.getItem(WS_LIST_STORAGE_KEY);
    if (!raw) return null;
    const n = Number(raw);
    return Number.isFinite(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

function wsStoreWidth(width: number) {
  try {
    window.localStorage.setItem(WS_LIST_STORAGE_KEY, String(Math.round(width)));
  } catch {
    /* 隐私模式 / 配额不足时忽略：仅本次会话生效。 */
  }
}

function wsClearStoredWidth() {
  try {
    window.localStorage.removeItem(WS_LIST_STORAGE_KEY);
  } catch {
    /* ignore */
  }
}

/** 有界图内容签名：只有节点/边/状态真的变了才 setGraph，避免每次刷新都重建布局 + 重画整张 SVG。 */
function graphSignature(g: Graph): string {
  const nodes = g.nodes || [];
  const edges = g.edges || [];
  return [
    g.full ? "F" : "B",
    nodes.map((n) => `${n.id}:${n.kind}:${n.state}:${(n.summary || "").length}`).join(","),
    edges.map((e) => `${e.from_id}>${e.to_id}:${e.kind}`).join(","),
  ].join("|");
}

/** 单条活动 memo：feed 追加新事件时，未变化的旧行不再重复渲染（行高不定，不用固定行高 VirtualList）。 */
const ActivityRow = memo(function ActivityRow({ a }: { a: Activity }) {
  return (
    <div className={`ev ${a.kind}`}>
      <div className="t">
        <span className="kind">{a.kind}</span>
        {a.title}
      </div>
      {a.body && <div className="b">{a.body.slice(0, 1400)}</div>}
      <div className="meta">
        <span>#{a.seq}</span>
        {a.intent_id ? <span>intent {a.intent_id}</span> : null}
        <span>{relTime(a.created_at)}</span>
      </div>
    </div>
  );
});

export default function TaskDetail({ id }: { id: string }) {
  const [task, setTask] = useState<Task | null>(null);
  const [activity, setActivity] = useState<Activity[]>([]);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [tab, setTab] = useState<Tab>("overview");
  const [files, setFiles] = useState<{ name: string; path: string; is_dir: boolean; size: number }[]>([]);
  const [dir, setDir] = useState("");
  const [preview, setPreview] = useState<{ path: string; text: string } | null>(null);
  const [assetSearchOpen, setAssetSearchOpen] = useState(false);
  const [err, setErr] = useState("");
  const [traces, setTraces] = useState<any[]>([]);
  const [traffic, setTraffic] = useState<any>(null);
  const [sessions, setSessions] = useState<any[]>([]);
  const [pool, setPool] = useState<any>(null);
  const [traceDetail, setTraceDetail] = useState<any[]>([]);
  const [traceOn, setTraceOn] = useState(0);
  const [steer, setSteer] = useState("");
  const [cont, setCont] = useState("");
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphIsFull, setGraphIsFull] = useState(false);
  // 工作区文件列表宽度（px）：null 表示用 CSS 默认 38%；wsShellW 用来限幅和计算 aria 数值。
  const [wsWidth, setWsWidth] = useState<number | null>(null);
  const [wsShellW, setWsShellW] = useState(0);
  const [wsDragging, setWsDragging] = useState(false);
  const feedRef = useRef<HTMLDivElement | null>(null);
  const wsShellRef = useRef<HTMLDivElement | null>(null);
  const wsWidthRef = useRef<number | null>(null);
  const wsDragRef = useRef<{ pointerId: number; startX: number; startW: number; container: number } | null>(null);
  const lastSeqRef = useRef(0);        // SSE 从这里之后开始推，避免重放历史
  const graphVerRef = useRef("");      // 已经成功应用到图的 graph_version
  const summaryVerRef = useRef("");    // summary 最近一次返回的 graph_version
  const graphAtRef = useRef(0);        // 上次拉图的时间（ms），用于 10s 节流
  const graphBusyRef = useRef(false);
  const graphTimerRef = useRef<number | undefined>(undefined);
  const graphSigRef = useRef("");      // 当前图的签名，内容没变就不 setGraph
  const graphFullRef = useRef(false);  // 当前是否“完整图”模式
  const graphReqRef = useRef(0);       // 请求序号：丢弃过期的响应
  const sseHealthyRef = useRef(false);
  const lastEventAtRef = useRef(0);
  const lastRefreshRef = useRef(0);    // 侧栏刷新节流
  const tabRef = useRef("activity");   // 当前 tab（给 interval/回调用，避免闭包过期）
  tabRef.current = tab;
  const bufRef = useRef<any[]>([]);    // SSE 缓冲：批量合并，避免每条事件都重渲染 200 行
  const { push } = useToast();

  const loadTask = () =>
    api.summary(id).then((s) => {
      setTask(s.task);
      setFindings((s.findings || []) as any);
      setAssets((s.assets || []) as any);
      setApprovals((s.approvals || []) as any);
      // counts（意图/事实/资产/漏洞）在 summary 里没有（后端为瘦身没带），
      // 从详情接口补一次；只在缺失时请求，避免每 3 秒多打一个包。
      if (!(s.task as any)?.counts) {
        api.task(id).then((full: any) => {
          if (full?.counts) {
            setTask((prev: any) => ({ ...(prev || {}), counts: full.counts,
                                      coverage: full.coverage ?? prev?.coverage }));
          }
        }).catch(() => {});
      }
      if (s.graph_version) {
        summaryVerRef.current = s.graph_version;
        // 只有正在看"探索图"且版本变了才拉；loadGraph 自己做 >=10s 节流（或预约到点再拉）。
        if (tabRef.current === "graph" && s.graph_version !== graphVerRef.current) {
          loadGraph();
        }
      }
      // 注意：不要用 summary.last_seq 推进 lastSeqRef。SSE/轮询的游标只能由真正收到的
      // activity 推进，否则中间事件会被跳过（重连后 feed 出现空档）。
    }).catch((e) => setErr(String(e)));

  // 3 秒节流：一次事件风暴最多刷一次侧栏（原来每条事件都刷 6 个请求）
  const refresh = (force = false) => {
    // 后台标签页不刷侧栏（也不触发下面的图刷新）；回到前台时由 visibility 回调补一次。
    if (document.visibilityState !== "visible") return;
    const now = Date.now();
    if (!force && now - lastRefreshRef.current < SUMMARY_THROTTLE_MS) return;
    lastRefreshRef.current = now;
    loadTask();
    api.findingPool(id).then(setPool).catch(() => {});
  };
  const loadSide = () => refresh(true);

  /** 把图刷新预约到 (上次拉图 + 10s)，合并事件风暴；已过期则立即 loadGraph。 */
  const scheduleGraphRefresh = (delayMs: number) => {
    if (tabRef.current !== "graph" || document.visibilityState !== "visible") return;
    if (graphTimerRef.current !== undefined) return;
    graphTimerRef.current = window.setTimeout(() => {
      graphTimerRef.current = undefined;
      loadGraph();
    }, Math.max(0, delayMs));
  };

  /**
   * 有界图刷新：
   *  - 默认 `?limit=160&fields=lite`（几 KB 级，只含拓扑用的 id/kind/state/summary）；
   *  - `full=true` 才拉完整图（长任务 1MB+），只在用户点"加载完整图"时触发；
   *  - 同一时间只有一个请求、最短间隔 10s、后台页不拉；
   *  - 响应签名没变就不 setGraph → ExplorationTopology 的 useMemo/布局不重建、SVG 不重画。
   */
  const loadGraph = (opts: { force?: boolean; full?: boolean } = {}) => {
    if (tabRef.current !== "graph" || document.visibilityState !== "visible") return;
    if (graphBusyRef.current) return;
    const full = opts.full ?? graphFullRef.current;
    const now = Date.now();
    const minGap = full ? GRAPH_FULL_REFRESH_MS : GRAPH_REFRESH_MS;
    if (!opts.force && now - graphAtRef.current < minGap) {
      scheduleGraphRefresh(minGap - (now - graphAtRef.current));
      return;
    }
    const versionAtStart = summaryVerRef.current;
    const token = ++graphReqRef.current;
    graphFullRef.current = full;
    graphAtRef.current = now;
    graphBusyRef.current = true;
    setGraphLoading(true);
    let ok = false;
    // 即便 full=1 也只取 lite 字段：完整图需要的是“全部节点”，不是每个节点几 KB 的 detail。
    api.graph(id, full ? { full: true, lite: true } : { limit: GRAPH_LIMIT, lite: true })
      .then((g) => {
        if (token !== graphReqRef.current) return;
        ok = true;
        graphVerRef.current = versionAtStart;
        setGraphIsFull(!!g.full);
        const sig = graphSignature(g);
        if (sig !== graphSigRef.current) {
          graphSigRef.current = sig;
          setGraph(g);
        }
      })
      .catch(() => {
        // 失败不推进版本/时间，下一次事件或回到前台会重试。
        if (token === graphReqRef.current) graphAtRef.current = 0;
      })
      .finally(() => {
        if (token !== graphReqRef.current) return;
        graphBusyRef.current = false;
        setGraphLoading(false);
        // 请求期间 summary 又前进了：预约 10s 后的下一次刷新（成功才排，失败交给事件/回前台重试）。
        if (ok && tabRef.current === "graph" && document.visibilityState === "visible"
            && summaryVerRef.current && summaryVerRef.current !== graphVerRef.current) {
          loadGraph();
        }
      });
  };

  const toggleGraphFull = () => {
    if (graphBusyRef.current) return;
    graphAtRef.current = 0;             // 用户主动切换，不受 10s 节流限制
    loadGraph({ force: true, full: !graphIsFull });
  };

  useEffect(() => () => {
    // 卸载时清理图刷新定时器并作废在途响应。
    graphReqRef.current += 1;
    if (graphTimerRef.current !== undefined) {
      window.clearTimeout(graphTimerRef.current);
      graphTimerRef.current = undefined;
    }
  }, []);

  // 回到前台时若图版本落后，补一次（仍受 10s 节流）。
  useEffect(() => {
    const onVis = () => {
      if (document.visibilityState !== "visible" || tabRef.current !== "graph") return;
      if (summaryVerRef.current && summaryVerRef.current !== graphVerRef.current) loadGraph();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadFiles = (p = "") => {
    api.taskFiles(id, p).then((r) => {
      setFiles(r.items.map((f) => ({ name: f.name, path: f.path, is_dir: f.is_dir, size: f.size })));
      setDir(p);
    }).catch(() => {});
  };

  useEffect(() => { if (tab === "files") loadFiles(dir); }, [tab]);
  // 资产 tab 使用 /api/assets 全量视图（summary 为了瘦身只带前 200 条且不含 last_seen/ip/meta）。
  useEffect(() => {
    if (tab !== "assets") return;
    api.assets(id, 1000).then((r) => setAssets((r.items || []) as any)).catch(() => {});
  }, [tab, id]);
  // 工作区宽度：挂载后恢复本地保存值（首屏保持默认，避免服务端/客户端水合不一致）。
  useEffect(() => {
    const stored = wsReadStoredWidth();
    if (stored != null) {
      wsWidthRef.current = stored;
      setWsWidth(stored);
    }
  }, []);
  // 进入工作区 tab 后测量容器宽度并跟随尺寸变化；限幅和 aria-valuenow/max 都用它。
  useEffect(() => {
    if (tab !== "files") return;
    const el = wsShellRef.current;
    if (!el) return;
    const measure = () => setWsShellW(el.getBoundingClientRect().width || 0);
    measure();
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    ro?.observe(el);
    window.addEventListener("resize", measure);
    return () => {
      ro?.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [tab]);
  // 切到"探索图"时才拉图：首次进入或 graph_version 变了才拉，且最多 10s 一次。
  useEffect(() => {
    if (tab !== "graph") {
      if (graphTimerRef.current !== undefined) {
        window.clearTimeout(graphTimerRef.current);
        graphTimerRef.current = undefined;
      }
      return;
    }
    if (!graph || summaryVerRef.current !== graphVerRef.current) loadGraph();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, id]);
  useEffect(() => {
    if (tab !== "traffic") return;
    api.taskTraffic(id).then(setTraffic).catch(() => {});
    api.taskSessions(id).then((d: any) => setSessions(d?.items || [])).catch(() => {});
  }, [tab, id]);
  useEffect(() => {
    if (tab !== "traces") return;
    api.traces(id).then((r) => setTraces(r.items || [])).catch(() => {});
  }, [tab, id]);
  const openTrace = (intentId: number) => {
    setTraceOn(intentId);
    api.traceDetail(id, intentId).then((r) => setTraceDetail(r.items || [])).catch(() => {});
  };

  useEffect(() => {
    let alive = true;
    let es: EventSource | null = null;
    let reconnectTimer: number | undefined;
    const onEvent = (a: any) => {
      if (!alive) return;
      // 先入缓冲，不直接 setState：实测一个任务每分钟 ~60 条事件，
      // 每条都重渲染 200 行（每行最多 1.4KB 文本）→ 主线程被占满，点击就"卡断"。
      bufRef.current.push(a);
      if (bufRef.current.length > 300) bufRef.current.splice(0, bufRef.current.length - 300);
      lastEventAtRef.current = Date.now();
      // activity 一并放进 detail：问题 / 尝试面板只在相关事件（问题解决/重开/尝试取消等）
      // 时节流刷新，其他监听者仍只读 detail.id。
      window.dispatchEvent(new CustomEvent("qsight:task-activity", { detail: { id, activity: a } }));
      const k = String(a?.kind || "");
      if (k === "intent" || k === "finding" || k === "approval" || k === "safety" || k === "system") refresh();
    };
    const closeStream = () => {
      if (es) {
        // 先摘掉回调再 close，避免主动关闭触发 onerror → 无谓重连。
        es.onopen = null;
        es.onerror = null;
        es.close();
        es = null;
      }
      sseHealthyRef.current = false;
    };
    const connect = () => {
      if (!alive || document.visibilityState !== "visible") return;
      closeStream();
      const stream = openActivityStream(id, onEvent, lastSeqRef.current);
      es = stream;
      stream.onopen = () => { if (es === stream) sseHealthyRef.current = true; };
      stream.onerror = () => {
        // 浏览器自带重连会复用最初的 after_seq，可能重复回放旧事件；
        // 手动 close 后带最新 seq 退避重连（5s），隐藏时暂停。
        if (es === stream) closeStream();
        if (!alive || reconnectTimer !== undefined) return;
        reconnectTimer = window.setTimeout(() => {
          reconnectTimer = undefined;
          if (alive && document.visibilityState === "visible") connect();
        }, SSE_RECONNECT_MS);
      };
    };
    // 批量刷新 feed：400ms 一次，最多 120 条；这样连续事件只触发一次渲染
    const flush = window.setInterval(() => {
      if (!alive || !bufRef.current.length || document.visibilityState !== "visible") return;
      const batch = bufRef.current.splice(0, bufRef.current.length);
      setActivity((prev) => {
        const seen = new Set(prev.map((x) => x.seq));
        const add = batch.filter((a) => !seen.has(a.seq));
        return add.length ? [...prev, ...add].slice(-120) : prev;
      });
    }, 400);
    const catchUp = () => {
      // 隐藏期间 SSE 已断开：回到前台先从 lastSeq 补拉，再带最新 seq 重连（不漏、不重放）。
      api.activity(id, lastSeqRef.current).then((r) => {
        if (!alive || document.visibilityState !== "visible") return;
        for (const item of (r.items || []) as any[]) {
          if (item?.seq) lastSeqRef.current = Math.max(lastSeqRef.current, item.seq);
          onEvent(item);
        }
        connect();
      }).catch(() => {
        if (alive && document.visibilityState === "visible") connect();
      });
    };
    const onVisibility = () => {
      if (!alive) return;
      if (document.visibilityState === "visible") {
        refresh();
        if (!sseHealthyRef.current) catchUp();
      } else {
        closeStream();
        if (reconnectTimer !== undefined) {
          window.clearTimeout(reconnectTimer);
          reconnectTimer = undefined;
        }
      }
    };
    const onPageHide = () => { closeStream(); };
    const onPageShow = (e: PageTransitionEvent) => {
      // 只处理 bfcache 恢复（初始 pageshow 会与首屏 activity 请求重复）。
      if (e.persisted && alive && document.visibilityState === "visible"
          && !sseHealthyRef.current) catchUp();
    };

    setActivity([]);
    lastSeqRef.current = 0;
    graphVerRef.current = "";
    summaryVerRef.current = "";
    graphSigRef.current = "";
    graphAtRef.current = 0;
    graphBusyRef.current = false;
    graphFullRef.current = false;
    graphReqRef.current += 1;
    if (graphTimerRef.current !== undefined) {
      window.clearTimeout(graphTimerRef.current);
      graphTimerRef.current = undefined;
    }
    setGraphIsFull(false);
    bufRef.current = [];          // 切任务时清空缓冲，别把上一个任务的事件灌进来
    sseHealthyRef.current = false;
    lastEventAtRef.current = 0;

    // 先拿历史 + 最新 seq，再从该 seq 之后开 SSE —— 否则服务端会把 500 条历史全推过来
    api.activity(id).then((r) => {
      if (!alive) return;
      setActivity(r.items);
      lastSeqRef.current = Math.max(lastSeqRef.current, r.last_seq || 0);
      if (document.visibilityState === "visible") connect();
    }).catch(() => {
      if (alive && document.visibilityState === "visible") connect();
    });
    refresh(true);
    // SSE 兜底轮询：旧版固定 5s（不管 SSE 是否健康都打 activity）；现在 15s，
    // 只在页面可见且（SSE 断开 / 超过 30s 没收到事件）时补拉。
    const poll = window.setInterval(() => {
      if (!alive || document.visibilityState !== "visible") return;
      if (sseHealthyRef.current && Date.now() - lastEventAtRef.current < 30000) return;
      api.activity(id, lastSeqRef.current).then((r) => {
        if (!alive || document.visibilityState !== "visible") return;
        for (const item of (r.items || []) as any[]) {
          if (item?.seq) lastSeqRef.current = Math.max(lastSeqRef.current, item.seq);
          onEvent(item);
        }
        if (!sseHealthyRef.current) connect();   // 轮询成功说明服务端可达；只给掉线的 SSE 重连
      }).catch(() => { /* SSE remains primary; next poll retries */ });
    }, ACTIVITY_POLL_MS);
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
    return () => {
      alive = false;
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
      closeStream();
      window.clearInterval(flush);
      window.clearInterval(poll);
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      bufRef.current = [];
    };
  }, [id]);

  useEffect(() => {
    if (feedRef.current) feedRef.current.scrollTop = feedRef.current.scrollHeight;
  }, [activity.length, activity[activity.length - 1]?.seq]);

  const control = async (action: "pause" | "resume" | "stop") => {
    try {
      await api.control(id, action);
      push("ok", action === "pause" ? "已暂停" : action === "resume" ? "已恢复" : "已停止");
      await loadTask();
    } catch (e) { push("err", String(e)); }
  };

  const doContinue = async () => {
    try {
      await api.continueTask(id, cont.trim());
      setCont("");
      push("ok", "已继续任务");
      await loadTask();
    } catch (e) { push("err", String(e)); }
  };

  const decide = async (aid: number, d: "allow" | "deny") => {
    try {
      await api.decide(aid, d, d === "deny" ? "人工拒绝" : "人工放行");
      push("ok", d === "allow" ? "已放行" : "已拒绝");
      loadSide();
    } catch (e) { push("err", String(e)); }
  };

  const lastIntent = useMemo(
    () => [...(graph?.nodes ?? [])].reverse().find((n) => n.kind === "intent"),
    [graph],
  );

  const doSteer = async () => {
    if (!steer.trim()) return;
    try {
      // 0 = 任务级纠偏：后端会暂停全部旧意图并让 planner 按纠偏重新规划，
      // 不要求用户先打开“探索图”或选中某条意图。
      await api.steer(id, lastIntent?.id ?? 0, steer.trim());
      setSteer("");
      push("ok", "已暂停旧意图并按纠偏重新规划");
    } catch (e) { push("err", String(e)); }
  };

  // ------------------------------ 工作区拖拽调整宽度 ------------------------------
  const wsContainer = () => wsShellRef.current?.getBoundingClientRect().width || 0;

  /** 当前生效宽度：优先用户设定值，否则用 CSS 默认的 38%，再按当前容器限幅。 */
  const wsEffectiveWidth = (container: number) =>
    wsClampWidth(wsWidthRef.current ?? container * WS_LIST_DEFAULT_RATIO, container);

  /** 应用新宽度：按容器限幅并立即生效，返回实际值。 */
  const wsApplyWidth = (preferred: number, container = wsContainer()) => {
    const w = wsClampWidth(preferred, container);
    wsWidthRef.current = w;
    setWsWidth(w);
    return w;
  };

  const onWsPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    if (wsDragRef.current) return; // 已有指针在拖动（多指触摸时忽略第二根手指）
    const container = wsContainer();
    if (!container) return;
    // 以实际渲染宽度为起点：即使保存值超出当前容器被 CSS 限幅，拖拽也不会跳变。
    const startW = wsEffectiveWidth(container);
    wsDragRef.current = { pointerId: e.pointerId, startX: e.clientX, startW, container };
    setWsDragging(true);
    // 不调用 preventDefault：保留原生双击事件与点击聚焦；拖动时的防选中由 user-select / touch-action 负责。
    try {
      e.currentTarget.focus({ preventScroll: true });
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch { /* 某些环境不支持指针捕获 */ }
  };

  const onWsPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = wsDragRef.current;
    if (!drag || drag.pointerId !== e.pointerId) return;
    // 拖动过程中窗口可能缩放：用最新容器宽度重新限幅。
    const container = wsContainer() || drag.container;
    wsApplyWidth(drag.startW + (e.clientX - drag.startX), container);
  };

  /** 结束拖拽（pointerup / pointercancel 共用）：落盘最终宽度。 */
  const endWsDrag = (e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = wsDragRef.current;
    if (!drag || drag.pointerId !== e.pointerId) return;
    wsDragRef.current = null;
    setWsDragging(false);
    try {
      if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
    } catch { /* ignore */ }
    if (wsWidthRef.current != null) wsStoreWidth(wsWidthRef.current);
  };

  /** 捕获被浏览器意外收回时兜底复位，避免一直停留在拖拽态。 */
  const onWsLostCapture = (e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = wsDragRef.current;
    if (!drag || drag.pointerId !== e.pointerId) return;
    wsDragRef.current = null;
    setWsDragging(false);
    if (wsWidthRef.current != null) wsStoreWidth(wsWidthRef.current);
  };

  /** 双击 / Enter：清掉本地保存值并回到 CSS 默认宽度。 */
  const resetWsWidth = () => {
    wsDragRef.current = null;
    wsWidthRef.current = null;
    setWsWidth(null);
    setWsDragging(false);
    wsClearStoredWidth();
  };

  const onWsKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const container = wsContainer();
    if (!container) return;
    const step = e.shiftKey ? WS_KEY_STEP_BIG : WS_KEY_STEP;
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      const w = wsApplyWidth(wsEffectiveWidth(container) + (e.key === "ArrowLeft" ? -step : step), container);
      wsStoreWidth(w);
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      const w = wsApplyWidth(e.key === "Home" ? WS_LIST_MIN : wsMaxWidth(container), container);
      wsStoreWidth(w);
    } else if (e.key === "Enter") {
      e.preventDefault();
      resetWsWidth();
    }
  };

  if (!task) {
    return <div className="stack"><div className="skeleton" style={{ height: 40, width: "40%" }} /><div className="skeleton" style={{ height: 120 }} /></div>;
  }

  const nodes = graph?.nodes ?? [];
  const byKind = (k: string) => nodes.filter((n) => n.kind === k).slice(0, 12);
  const counts = task.counts ?? {};
  // 手柄 aria 数值：与 CSS 的限幅规则保持一致（默认 38%，260px ~ min(70%, 容器 - 320px)）。
  const wsMax = Math.round(wsMaxWidth(wsShellW));
  const wsNow = wsClampWidth(wsWidth ?? wsShellW * WS_LIST_DEFAULT_RATIO, wsShellW);
  const wsStyle = wsWidth != null ? ({ "--ws-list-w": `${wsWidth}px` } as CSSProperties) : undefined;

  return (
    <div>
      <div className="page-head">
        <div>
          <div className="row" style={{ gap: 10 }}>
            <h1>{task.title || "任务"}</h1>
            <StatusPill status={task.status} />
            {task.terminal_reason && <span className="chip">{task.terminal_reason}</span>}
          </div>
          <div className="row" style={{ gap: 12, marginTop: 8 }}>
            <Copyable text={task.id} />
            <span className="muted">·</span>
            <span className="muted" style={{ fontSize: 12.5 }}>{relTime(task.created_at)} 创建</span>
            <span className="muted">·</span>
            <span className="muted" style={{ fontSize: 12.5 }}>轮次 {task.rounds}</span>
          </div>
        </div>
        <div className="spacer" />
        <div className="row" style={{ gap: 8 }}>
          <button onClick={() => control("pause")} disabled={task.status !== "running"}><Icon name="pause" size={14} /> 暂停</button>
          <button onClick={() => control("resume")} disabled={!["paused", "stopped", "awaiting_approval"].includes(task.status)}>
            <Icon name="play" size={14} /> 恢复
          </button>
          <button className="danger" onClick={() => control("stop")} disabled={["done", "stopped"].includes(task.status)}>
            <Icon name="stop" size={14} /> 停止
          </button>
        </div>
      </div>

      {err && <div className="banner"><Icon name="x" size={15} /> {err}</div>}

      <TaskGoalBar id={id} />

      {["done", "failed", "stopped"].includes(task.status) && (
        <Card title="继续这个任务" extra={<a className="btn ghost" href={`/chat?task=${id}`}>去对话里继续</a>}>
          <div className="row" style={{ gap: 10 }}>
            <input value={cont} placeholder="补充方向或新目标；留空则按现有事实继续探索"
              onChange={(e) => setCont(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && doContinue()} />
            <button className="primary" onClick={doContinue}><Icon name="play" size={14} /> 继续</button>
          </div>
        </Card>
      )}

      <div className="row wrap" style={{ gap: 8, marginBottom: 16 }}>
        {task.scope.map((s) => <span key={s} className="chip mono">{s}</span>)}
        <span className="chip"><Icon name="target" size={13} /> 覆盖 {task.coverage?.assets_tested ?? 0}/{task.coverage?.assets_total ?? 0}</span>
        <span className="chip"><Icon name="bolt" size={13} /> token≈{task.token_used}</span>
      </div>

      <div className="cards">
        {[
          ["意图", counts.intents ?? 0, "server"],
          ["事实", counts.facts ?? 0, "activity"],
          ["资产", counts.assets ?? 0, "server"],
          ["漏洞", counts.findings ?? 0, "bug"],
        ].map(([k, v, icon]) => (
          <Card className="stat" key={String(k)}>
            <div className="k"><Icon name={String(icon)} size={15} /> {k}</div>
            <div className="v num">{v as number}</div>
          </Card>
        ))}
      </div>

      {approvals.length > 0 && (
        <Card className="card hover" title={`待审批（${approvals.length}）`} extra={<span className="chip bad">阻塞中</span>}>
          <div className="stack">
            {approvals.map((a) => (
              <div key={a.id} className="row" style={{ justifyContent: "space-between", gap: 12 }}>
                <div style={{ minWidth: 0 }}>
                  <div className="mono" style={{ color: "#ffc2cc", whiteSpace: "pre-wrap" }}>{a.command}</div>
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>{a.tool} · {a.reason || "需要人工确认"}</div>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <button className="primary" onClick={() => decide(a.id, "allow")}><Icon name="check" size={14} /> 放行</button>
                  <button className="danger" onClick={() => decide(a.id, "deny")}><Icon name="x" size={14} /> 拒绝</button>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="row" style={{ margin: "20px 0 12px", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
        <div className="tabs">
          {(["overview", "activity", "questions", "findings", "assets", "coverage", "graphs", "files"] as Tab[]).map((t) => (
            <div key={t} className={`tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {t === "files" ? "工作区" : TAB_LABEL[t]}
            </div>
          ))}
        </div>
        <div className="row" style={{ gap: 8 }}>
          <input value={steer} placeholder="输入纠偏：暂停全部旧意图，按纠偏重新规划…" onChange={(e) => setSteer(e.target.value)}
            style={{ width: 360, maxWidth: "100%" }} onKeyDown={(e) => e.key === "Enter" && doSteer()} />
          <button onClick={doSteer} disabled={!steer.trim()}><Icon name="arrow" size={14} /> 纠偏</button>
        </div>
      </div>

      {tab === "graphs" && <ThreeGraphWorkspace taskId={id} onOpenTab={(t) => setTab(t as Tab)} />}

      {tab === "overview" && <SightOverview taskId={id} onOpenTab={(t) => setTab(t as Tab)} />}

      {tab === "world" && <WorldModelPanel taskId={id} />}

      {tab === "activity" && (
        <Card title={`探索流 · 实时（${activity.length} 条）`} extra={<span className="chip chip-ok"><Icon name="activity" size={13} /> SSE 实时</span>}>
          {activity.length === 0 ? (
            <Empty icon="activity" title="等待事件…" hint="任务启动后，规划、执行、写回每一步都会出现在这里。" />
          ) : (
            <div className="timeline scroll-y" ref={feedRef}>
              {activity.map((a) => (
                <ActivityRow key={a.seq} a={a} />
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "questions" && (
        <QuestionBoard taskId={id} taskUpdatedAt={task.updated_at || ""} />
      )}

      {tab === "graph" && (
        graph ? (
          <Card
            title={`探索视图（${graph.nodes.length}${graph.total_nodes > graph.nodes.length ? ` / ${graph.total_nodes}` : ""} 节点 / ${graph.edges.length} 边）`}
            extra={
              <div className="row" style={{ gap: 6, alignItems: "center" }}>
                {graph.total_nodes > graph.nodes.length ? (
                  <span className="chip chip-muted"
                        title={`全量 ${graph.total_nodes} 节点 / ${graph.total_edges} 边 / ${graph.total_anchors} 锚点；默认只画最近节点 + 活跃主线`}>
                    已裁剪 {graph.nodes.length}/{graph.total_nodes}
                  </span>
                ) : null}
                {graph.total_nodes > graph.nodes.length || graph.full ? (
                  <button type="button" className="ghost" disabled={graphLoading}
                          title="完整图在长任务上可达 1MB+，只建议需要查看全部节点时加载"
                          onClick={toggleGraphFull}>
                    {graphLoading ? "加载中…" : graph.full ? "回到精简图" : "加载完整图"}
                  </button>
                ) : null}
                <span className="chip"><Icon name="graph" size={13} /> 拓扑 / 时间线 / 事件</span>
              </div>
            }>
            <ForceGraph nodes={(graph.nodes || []) as any} edges={(graph.edges || []) as any} height={560} />
          </Card>
        ) : graphLoading ? (
          <div className="skeleton" style={{ height: 420 }} />
        ) : <Empty icon="graph" title="还没有探索图" hint="任务跑起来后节点会逐步出现" />
      )}

      {tab === "findings" && (
        <FindingList taskId={id} findings={findings as any} pool={pool} />
      )}

      {tab === "coverage" && (
        <CoveragePanel id={id} />
      )}

      {tab === "agents" && (
        <SubagentPanel id={id} />
      )}

      {tab === "facts" && (
        <FactsPanel taskId={id} />
      )}

      {tab === "traffic" && (
        !traffic ? <Empty title="正在读取请求画像…" /> : (
          <div className="stack">
            <Card title="请求画像" extra={
              <span className="chip">
                {traffic.summary.requests} 次请求 · 去重后 {traffic.summary.unique}
              </span>}>
              <div className="wf-stats">
                <div className="wf-stat"><b>{traffic.summary.requests}</b><span>出网请求</span></div>
                <div className="wf-stat"><b>{traffic.summary.unique}</b><span>去重后</span></div>
                <div className={`wf-stat ${traffic.summary.dup_rate > 0.3 ? "warn" : ""}`}>
                  <b>{(traffic.summary.dup_rate * 100).toFixed(0)}%</b><span>重复率</span>
                </div>
                <div className="wf-stat"><b>{(traffic.summary.avg_len / 1024).toFixed(1)}KB</b><span>平均响应</span></div>
                <div className="wf-stat"><b>{traffic.summary.hosts}</b><span>主机数</span></div>
              </div>
              <div className="wf-legend muted">
                横条长度 = 响应体量；<span className="wf-mark dup">×N</span> 表示同请求第 N 次重发。
              </div>
              <div className="wf-waterfall">
                {(traffic.timeline || []).slice(-160).map((r: any) => {
                  const maxLen = Math.max(1, ...(traffic.timeline || []).map((x: any) => x.len || 0));
                  const pct = Math.max(2, (r.len / maxLen) * 100);
                  const bad = r.status >= 400 || r.status === 0;
                  return (
                    <div className="wf-row" key={r.id}>
                      <span className="wf-status" data-bad={bad}>{r.status || "ERR"}</span>
                      <span className="wf-path mono" title={r.url}>
                        <i className="muted">{r.method}</i> {r.path}
                      </span>
                      <span className="wf-bar">
                        <i style={{ width: `${pct}%`, opacity: bad ? 0.45 : 1 }} />
                      </span>
                      <span className="wf-len muted">{r.len >= 1024 ? `${(r.len / 1024).toFixed(1)}K` : r.len}</span>
                      {r.dup > 0 && <span className="wf-mark dup">×{r.dup + 1}</span>}
                    </div>
                  );
                })}
              </div>
            </Card>

            <div className="grid-2">
              <Card title={`失败聚类（${traffic.fail_clusters.length}）`}>
                {traffic.fail_clusters.length === 0 ? <div className="muted">没有 4xx/5xx</div> : (
                  <div className="list">
                    {traffic.fail_clusters.map((f: any) => (
                      <div className="row" key={f.key}>
                        <span className="mono">{f.key}</span>
                        <span className="chip bad">×{f.count}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
              <Card title={`重复请求（${traffic.dup_clusters.length}）`}>
                {traffic.dup_clusters.length === 0 ? <div className="muted">没有重复请求</div> : (
                  <div className="list">
                    {traffic.dup_clusters.map((d: any) => (
                      <div className="row" key={`${d.method} ${d.url}`}>
                        <span className="mono" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis" }}>
                          <i className="muted">{d.method}</i> {d.url}
                        </span>
                        <span className="chip">×{d.times}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            </div>

            <Card title={`会话（${sessions.length}）`} extra={
              <span className="chip">{sessions.filter((x) => x.state === "open").length} 个开放</span>}>
              {sessions.length === 0 ? (
                <div className="muted">本任务还没建会话。需要保持登录态/长连接时用 `session_open`。</div>
              ) : (
                <table className="table">
                  <thead><tr><th>#</th><th>类型</th><th>目标</th><th>状态</th><th>存活</th><th>最近使用</th></tr></thead>
                  <tbody>
                    {sessions.map((x) => (
                      <tr key={x.id}>
                        <td className="mono">{x.id}</td>
                        <td><span className="chip">{x.kind}</span></td>
                        <td className="mono" style={{ maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis" }}>
                          {x.label || x.target}
                        </td>
                        <td className="muted">{x.state}</td>
                        <td>{x.alive ? <span className="chip chip-ok">存活</span> : <span className="chip bad">失效</span>}</td>
                        <td className="muted">{x.last_used_at ? relTime(x.last_used_at) : "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Card>

            <Card title="LLM 成本">
              <table className="table">
                <thead><tr><th>角色</th><th>调用</th><th>平均 prompt</th><th>平均输出</th><th>输出占比</th></tr></thead>
                <tbody>
                  {traffic.llm.map((l: any) => (
                    <tr key={l.role}>
                      <td><span className="chip">{l.role}</span></td>
                      <td>{l.calls}</td>
                      <td className="mono">{l.avg_prompt.toLocaleString()}</td>
                      <td className="mono">{l.avg_out.toLocaleString()}</td>
                      <td className="muted">{l.avg_prompt ? `${((l.avg_out / l.avg_prompt) * 100).toFixed(1)}%` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </div>
        )
      )}

      {tab === "assets" && (
        <div className="stack">
          <Card
            title={`资产（${assets.length}）`}
            extra={
              <button
                type="button"
                className={assetSearchOpen ? "primary" : "ghost"}
                onClick={() => setAssetSearchOpen((v) => !v)}
                title="通过 FOFA / Hunter / Quake 检索 *.scope 资产，预览 scope 过滤后导入本任务"
              >
                <Icon name="search" size={13} /> {assetSearchOpen ? "收起外部测绘" : "外部测绘"}
              </button>
            }
          >
            {assets.length === 0 ? (
              <Empty icon="server" title="暂无资产" hint="scope 种子资产与 worker 发现的资产都会出现在这里；也可以点右上角“外部测绘”从 FOFA / Hunter / Quake 导入。" />
            ) : (
              <table className="table">
                <thead><tr><th>类型</th><th>值</th><th>URL</th><th>最近出现</th></tr></thead>
                <tbody>
                  {assets.map((a) => (
                    <tr key={a.id}>
                      <td><span className="chip">{a.type}</span></td>
                      <td className="mono">{a.value}</td>
                      <td className="mono muted">{a.url || "-"}</td>
                      <td className="muted">{relTime(a.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          {assetSearchOpen ? (
            <AssetSearchPanel
              taskId={id}
              onImported={() => {
                loadTask();
                api.assets(id, 1000).then((r) => setAssets((r.items || []) as any)).catch(() => {});
                push("ok", "外部测绘资产已导入，正在刷新资产表");
              }}
            />
          ) : null}
        </div>
      )}

      {tab === "traces" && (
        <Card title="轨迹回放（按意图）">
          {traces.length === 0 ? <Empty title="还没有可回放的意图轨迹" /> : (
            <div className="list">
              {traces.map((t) => (
                <div key={t.intent_id} className="row" style={{ cursor: "pointer" }}
                     onClick={() => openTrace(t.intent_id)}>
                  <div style={{ flex: 1 }}>
                    <b>#{t.intent_id}</b> 步数 {t.steps} · 工具 {t.tools}
                    {t.ended_at ? ` · 结束 ${relTime(t.ended_at)}` : ""}
                  </div>
                  <span className="muted">{traceOn === t.intent_id ? "收起" : "展开"}</span>
                </div>
              ))}
            </div>
          )}
          {traceOn > 0 && (
            <div className="list" style={{ marginTop: 12 }}>
              {traceDetail.map((s2, i) => (
                <div key={i} className="row">
                  <div style={{ flex: 1 }}>
                    <div><b>{s2.worker || "system"}</b> · {s2.title}</div>
                    <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: 0 }}>
                      {String(s2.body || "").slice(0, 600)}
                    </pre>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "approvals" && (
        approvals.length === 0 ? <Empty icon="approvals" title="没有待审批动作" hint="高危命令会被 graph 的 interrupt 挂起，等待你在这里放行。" /> :
        <div className="stack">
          {approvals.map((a) => (
            <Card key={a.id} title={`审批 #${a.id} · ${a.tool}`} extra={<span className="chip bad">pending</span>}>
              <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", color: "#ffd7de" }}>{a.command}</pre>
              <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{a.reason}</div>
              <div className="row" style={{ marginTop: 12 }}>
                <button className="primary" onClick={() => decide(a.id, "allow")}><Icon name="check" size={14} /> 放行</button>
                <button className="danger" onClick={() => decide(a.id, "deny")}><Icon name="x" size={14} /> 拒绝</button>
              </div>
            </Card>
          ))}
        </div>
      )}

      {tab === "files" && (
        <div
          ref={wsShellRef}
          className={`workspace-shell${wsDragging ? " is-resizing" : ""}`}
          style={wsStyle}
        >
          <Card
            title={`工作区${dir ? ` / ${dir}` : ""}`}
            extra={<div className="row" style={{ gap: 6 }}>
              {dir && <button className="ghost" onClick={() => loadFiles("")}>返回根目录</button>}
              <button className="ghost icon" onClick={() => loadFiles(dir)} title="刷新"><Icon name="refresh" size={14} /></button>
            </div>}
          >
            <div className="hint" style={{ marginBottom: 8 }}>下载的文件、写出的脚本、导出报告都在这里。</div>
            {files.length === 0 ? <Empty icon="folder" title="目录为空" hint="worker 下载或写文件后会出现在这里。" /> : (
              <div className="stack" style={{ gap: 2 }}>
                {files.map((f) => (
                  <div key={f.path} className="file-row">
                    <div className="row" style={{ gap: 8, minWidth: 0 }}>
                      <Icon name={f.is_dir ? "folder" : "file"} size={15} />
                      <span
                        className="mono"
                        style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", cursor: "pointer" }}
                        onClick={() => {
                          if (f.is_dir) loadFiles(f.path);
                          else api.readTaskFile(id, f.path).then((r) => setPreview({ path: f.path, text: r.text || "[binary]" })).catch(() => {});
                        }}
                      >
                        {f.name}
                      </span>
                    </div>
                    <span className="muted" style={{ fontSize: 11 }}>{f.is_dir ? "目录" : `${(f.size / 1024).toFixed(1)} KB`}</span>
                    <div style={{ textAlign: "right" }}>
                      {!f.is_dir && (
                        <a className="btn ghost" style={{ padding: "4px 8px" }}
                          href={`/api/tasks/${id}/file/download?path=${encodeURIComponent(f.path)}`}>
                          <Icon name="download" size={13} />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
          <div
            className="workspace-resizer"
            role="separator"
            aria-orientation="vertical"
            aria-label="调整文件列表宽度"
            aria-valuenow={wsNow}
            aria-valuemin={WS_LIST_MIN}
            aria-valuemax={wsMax}
            aria-valuetext={`文件列表宽度 ${wsNow} 像素`}
            tabIndex={0}
            title="拖动调整文件列表宽度；双击或按 Enter 恢复默认"
            onPointerDown={onWsPointerDown}
            onPointerMove={onWsPointerMove}
            onPointerUp={endWsDrag}
            onPointerCancel={endWsDrag}
            onLostPointerCapture={onWsLostCapture}
            onDoubleClick={resetWsWidth}
            onKeyDown={onWsKeyDown}
          >
            <span className="workspace-resizer-grip" aria-hidden="true" />
          </div>
          <Card title={preview ? preview.path : "预览"}
            extra={preview && <button className="ghost" onClick={() => setPreview(null)}>关闭</button>}>
            {!preview ? <Empty icon="file" title="点左侧文件预览" /> : (
              <pre className="mono" style={{ maxHeight: 460, overflow: "auto", whiteSpace: "pre-wrap", margin: 0 }}>
                {preview.text.slice(0, 20000)}
              </pre>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
