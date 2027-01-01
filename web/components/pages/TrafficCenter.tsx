"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { Card, Empty, Icon, KV, absTime, relTime, useToast } from "@/components/ui";
import { api } from "@/lib/api";
import type { Exchange, TrafficExchangeDetail } from "@/lib/api";
import type { Task } from "@/lib/types";

/**
 * 流量中心。
 *
 * 列表走服务端分页（/api/traffic?limit=50&offset=...，响应带 total/has_more），
 * 因此记录数不再被旧的 200 条上限截断；列表行是 lite 行（不含正文），
 * 点击某行后才按 id 拉 /api/traffic/exchange?id= 的完整记录（含请求/响应头与正文）。
 * 自动刷新只刷新当前页，不会把页码重置回第一页。
 */

const PAGE_SIZE = 50;
const REFRESH_MS = 15_000;
const TASKS_PAGE = 200;
const TASK_PAGES_MAX = 5;
/** 正文超过该字符数时先渲染预览（明确提示、可展开全部），避免超大正文卡住页面。 */
const BODY_PREVIEW_CHARS = 20_000;

const smallBtn: CSSProperties = {
  padding: "3px 9px",
  fontSize: 11.5,
  height: "auto",
  gap: 4,
  borderRadius: 8,
  flexShrink: 0,
};

const preStyle: CSSProperties = {
  margin: 0,
  maxHeight: 420,
  overflow: "auto",
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
  wordBreak: "break-word",
  fontSize: 12,
  lineHeight: 1.55,
  padding: "10px 12px",
  borderRadius: 10,
  border: "1px solid var(--line)",
  background: "var(--surface-2)",
  fontFamily: "var(--mono)",
};

/* ------------------------------------------------------------------ */
/* 纯函数辅助                                                           */
/* ------------------------------------------------------------------ */

/** 把后端可能返回的 string / null / undefined / object 正文安全转成可渲染文本。 */
function bodyText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  try {
    const text = JSON.stringify(value, null, 2);
    return typeof text === "string" ? text : String(value);
  } catch {
    return String(value);
  }
}

function headersText(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  return bodyText(value);
}

type HeaderRow = { name: string; value: string };
type ParsedHeaders = { rows: HeaderRow[]; preamble: string[] };

/**
 * 解析请求/响应头。库里常见格式是每行 `Name: value`（`\n` 或 `\r\n` 分隔），
 * 这里同时兼容 JSON 对象/数组、折行续行以及原始 HTTP 起始行（放入 preamble）。
 * 解析不了的内容不会丢：作为原始文本展示。
 */
function parseHeaders(raw: unknown): ParsedHeaders {
  const text = headersText(raw);
  const trimmed = text.trim();
  if (!trimmed) return { rows: [], preamble: [] };

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const rows = Object.entries(parsed as Record<string, unknown>).map(([name, value]) => ({
          name,
          value: typeof value === "string" ? value : bodyText(value),
        }));
        return { rows, preamble: [] };
      }
      if (Array.isArray(parsed)) {
        const rows: HeaderRow[] = [];
        for (const item of parsed) {
          if (Array.isArray(item) && item.length >= 2) {
            rows.push({ name: String(item[0]), value: String(item[1]) });
          } else if (item && typeof item === "object") {
            const obj = item as Record<string, unknown>;
            const name = obj.name ?? obj.key;
            if (typeof name === "string" && name) {
              const value = obj.value ?? obj.values ?? "";
              rows.push({
                name,
                value: Array.isArray(value) ? value.map(String).join(", ") : bodyText(value),
              });
            }
          }
        }
        if (rows.length > 0) return { rows, preamble: [] };
      }
    } catch {
      /* 不是 JSON：继续按行解析 */
    }
  }

  const rows: HeaderRow[] = [];
  const preamble: string[] = [];
  let last: HeaderRow | null = null;
  for (const line of text.replace(/\r\n?/g, "\n").split("\n")) {
    if (!line.trim()) {
      last = null;
      continue;
    }
    if (/^[ \t]/.test(line) && last) {
      last.value = `${last.value} ${line.trim()}`.trim();
      continue;
    }
    const colon = line.indexOf(":");
    if (colon > 0) {
      last = { name: line.slice(0, colon).trim(), value: line.slice(colon + 1).trim() };
      rows.push(last);
    } else {
      last = null;
      preamble.push(line);
    }
  }
  return { rows, preamble };
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** 按当前记录生成可复制的 cURL（只生成文本，不会发请求）。 */
function buildCurl(detail: TrafficExchangeDetail): string {
  const method = (detail.method || "GET").toUpperCase();
  const headers = parseHeaders(detail.req_headers).rows.filter(
    (h) => h.name && !h.name.startsWith(":"),
  );
  const body = bodyText(detail.req_body);
  const parts = ["curl", "-sS", "-i", "-X", shellQuote(method)];
  for (const h of headers) parts.push("-H", shellQuote(`${h.name}: ${h.value}`));
  if (body) parts.push("--data-raw", shellQuote(body));
  parts.push(shellQuote(detail.url || ""));
  return parts.join(" ");
}

async function writeClipboard(text: string): Promise<boolean> {
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard?.writeText &&
      window.isSecureContext
    ) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* 落到 execCommand 兜底（例如局域网 http 页面） */
  }
  const area = document.createElement("textarea");
  try {
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-1000px";
    area.style.left = "-1000px";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.focus();
    area.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    if (area.parentNode) area.parentNode.removeChild(area);
  }
}

function fmtBytes(n: number): string {
  const value = Number.isFinite(n) ? Math.max(0, n) : 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(value < 10 * 1024 ? 1 : 0)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function statusText(status: number): string {
  const value = Number(status);
  if (!Number.isFinite(value) || value <= 0) return "ERR";
  return String(Math.round(value));
}

function statusClass(status: number): string {
  const value = Number(status);
  if (!Number.isFinite(value) || value <= 0) return "bad";
  if (value >= 400) return "bad";
  if (value >= 200 && value < 300) return "ok";
  return "";
}

function truncateText(text: string, max: number): string {
  const chars = Array.from(text);
  return chars.length > max ? `${chars.slice(0, max).join("")}…` : text;
}

/* ------------------------------------------------------------------ */
/* 展示子组件                                                           */
/* ------------------------------------------------------------------ */

function CopyBtn({
  label,
  text,
  onCopy,
  title,
}: {
  label: string;
  text: string;
  onCopy: (text: string, label: string) => void;
  title?: string;
}) {
  return (
    <button
      type="button"
      className="ghost"
      style={smallBtn}
      onClick={() => onCopy(text, label)}
      disabled={!text}
      title={title || `复制${label}`}
      aria-label={`复制${label}`}
    >
      <Icon name="file" size={12} /> 复制
    </button>
  );
}

function SectionHead({
  title,
  note,
  children,
}: {
  title: string;
  note?: string;
  children?: ReactNode;
}) {
  return (
    <div className="form-section" style={{ marginBottom: 8, flexWrap: "wrap" }}>
      <span>{title}</span>
      {note ? (
        <span className="muted" style={{ fontWeight: 400, fontSize: 11.5 }}>
          {note}
        </span>
      ) : null}
      {children ? (
        <span
          style={{
            marginLeft: "auto",
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
            flexWrap: "wrap",
          }}
        >
          {children}
        </span>
      ) : null}
    </div>
  );
}

function HeadersBlock({
  label,
  raw,
  onCopy,
}: {
  label: string;
  raw: unknown;
  onCopy: (text: string, label: string) => void;
}) {
  const text = headersText(raw);
  const hasText = text.trim().length > 0;
  const parsed = useMemo(() => parseHeaders(raw), [raw]);

  return (
    <section style={{ marginTop: 18 }}>
      <SectionHead
        title={label}
        note={!hasText ? "无" : parsed.rows.length > 0 ? `${parsed.rows.length} 个字段` : "原始文本"}
      >
        <CopyBtn label={label} text={text} onCopy={onCopy} />
      </SectionHead>
      {!hasText ? (
        <div className="muted" style={{ fontSize: 12 }}>
          （未记录{label}）
        </div>
      ) : (
        <>
          {parsed.preamble.length > 0 ? (
            <pre
              className="scroll-y"
              style={{ ...preStyle, marginBottom: parsed.rows.length > 0 ? 8 : 0 }}
            >
              {parsed.preamble.join("\n")}
            </pre>
          ) : null}
          {parsed.rows.length > 0 ? (
            <div style={{ border: "1px solid var(--line)", borderRadius: 10, overflow: "hidden" }}>
              <table className="table" style={{ margin: 0 }}>
                <tbody>
                  {parsed.rows.map((h, i) => (
                    <tr key={`${h.name}-${i}`}>
                      <td
                        className="mono"
                        style={{
                          width: "30%",
                          verticalAlign: "top",
                          fontWeight: 600,
                          fontSize: 11.5,
                          color: "var(--text-2)",
                          background: "var(--surface-2)",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {h.name}
                      </td>
                      <td
                        className="mono"
                        style={{
                          verticalAlign: "top",
                          fontSize: 12,
                          whiteSpace: "pre-wrap",
                          overflowWrap: "anywhere",
                          wordBreak: "break-word",
                        }}
                      >
                        {h.value || <span className="muted">（空）</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
          {parsed.rows.length === 0 && parsed.preamble.length === 0 ? (
            <pre className="scroll-y" style={preStyle}>
              {text}
            </pre>
          ) : null}
        </>
      )}
    </section>
  );
}

function BodyBlock({
  label,
  raw,
  onCopy,
}: {
  label: string;
  raw: unknown;
  onCopy: (text: string, label: string) => void;
}) {
  const text = bodyText(raw);
  const [showAll, setShowAll] = useState(false);
  useEffect(() => {
    setShowAll(false);
  }, [text]);
  const large = text.length > BODY_PREVIEW_CHARS;
  const visible = large && !showAll ? text.slice(0, BODY_PREVIEW_CHARS) : text;

  return (
    <section style={{ marginTop: 18 }}>
      <SectionHead
        title={label}
        note={text ? `${text.length.toLocaleString("zh-CN")} 字符` : "空"}
      >
        <CopyBtn label={label} text={text} onCopy={onCopy} />
      </SectionHead>
      {!text ? (
        <div className="muted" style={{ fontSize: 12 }}>
          （{label}为空，没有可显示的内容）
        </div>
      ) : (
        <>
          {large ? (
            <div
              className="banner info"
              role="note"
              style={{ marginBottom: 8, alignItems: "center", flexWrap: "wrap", gap: 8 }}
            >
              <span style={{ flex: "1 1 280px", minWidth: 0 }}>
                正文较大（{text.length.toLocaleString("zh-CN")} 字符），默认只渲染前{" "}
                {BODY_PREVIEW_CHARS.toLocaleString("zh-CN")} 字符以避免页面卡顿；内容没有丢失，可展开查看全部。
              </span>
              <button
                type="button"
                className="ghost"
                style={smallBtn}
                onClick={() => setShowAll((v) => !v)}
                aria-expanded={showAll}
              >
                <Icon name={showAll ? "chevronLeft" : "chevron"} size={12} />
                {showAll
                  ? `收起至前 ${BODY_PREVIEW_CHARS.toLocaleString("zh-CN")} 字符`
                  : `显示全部 ${text.length.toLocaleString("zh-CN")} 字符`}
              </button>
            </div>
          ) : null}
          <pre className="scroll-y" style={preStyle}>
            {visible}
          </pre>
          {large && !showAll ? (
            <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>
              当前显示 {BODY_PREVIEW_CHARS.toLocaleString("zh-CN")} /{" "}
              {text.length.toLocaleString("zh-CN")} 字符；「复制」按钮始终复制完整正文。
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}

function TrafficDetail({
  detail,
  taskTitles,
  onCopy,
}: {
  detail: TrafficExchangeDetail;
  taskTitles: Map<string, string>;
  onCopy: (text: string, label: string) => void;
}) {
  const status = Number(detail.status || 0);
  const respLenRaw = Number(detail.resp_len);
  const respLen = Number.isFinite(respLenRaw) ? Math.max(0, respLenRaw) : 0;
  const reqBody = bodyText(detail.req_body);
  const respBody = bodyText(detail.resp_body);
  const taskId = typeof detail.task_id === "string" ? detail.task_id : "";
  const taskTitle = taskId ? taskTitles.get(taskId) || "" : "";
  const intentId = Number(detail.intent_id || 0);
  const requestHeaderCount = parseHeaders(detail.req_headers).rows.filter(
    (h) => h.name && !h.name.startsWith(":"),
  ).length;
  const curl = buildCurl(detail);

  return (
    <div>
      <KV
        items={[
          { k: "方法", v: <span className="chip">{detail.method || "-"}</span> },
          {
            k: "URL",
            v: (
              <div style={{ display: "flex", alignItems: "flex-start", gap: 8, flexWrap: "wrap" }}>
                <span
                  className="mono"
                  style={{
                    flex: "1 1 260px",
                    minWidth: 0,
                    fontSize: 12,
                    whiteSpace: "pre-wrap",
                    overflowWrap: "anywhere",
                    wordBreak: "break-word",
                  }}
                >
                  {detail.url || "（空）"}
                </span>
                <CopyBtn label="URL" text={detail.url || ""} onCopy={onCopy} />
              </div>
            ),
          },
          {
            k: "状态",
            v: <span className={`chip ${statusClass(status)}`}>{statusText(status)}</span>,
          },
          {
            k: "任务",
            v: taskId ? (
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <a
                  href={`/task?id=${encodeURIComponent(taskId)}`}
                  className="vc-drawer-link"
                  title={`打开任务 ${taskId}`}
                >
                  {taskTitle || taskId}
                </a>
                {taskTitle ? (
                  <span className="mono muted" style={{ fontSize: 11 }}>
                    {taskId}
                  </span>
                ) : null}
                <CopyBtn label="任务 ID" text={taskId} onCopy={onCopy} />
              </span>
            ) : (
              <span className="muted">—</span>
            ),
          },
          {
            k: "意图",
            v: intentId > 0 ? <span className="mono">#{intentId}</span> : <span className="muted">—</span>,
          },
          {
            k: "时间",
            v: detail.ts ? (
              <span title={String(detail.ts)}>
                {absTime(detail.ts)} <span className="muted">（{relTime(detail.ts)}）</span>
              </span>
            ) : (
              <span className="muted">—</span>
            ),
          },
          {
            k: "响应长度",
            v: (
              <span className="mono" style={{ fontSize: 12 }}>
                {fmtBytes(respLen)}（{respLen.toLocaleString("zh-CN")} 字节）
              </span>
            ),
          },
          {
            k: "正文长度",
            v: (
              <span className="mono" style={{ fontSize: 12 }}>
                请求 {reqBody.length.toLocaleString("zh-CN")} 字符 / 响应{" "}
                {respBody.length.toLocaleString("zh-CN")} 字符
              </span>
            ),
          },
          { k: "记录 ID", v: <span className="mono">#{detail.id ?? "?"}</span> },
        ]}
      />

      <HeadersBlock label="请求头" raw={detail.req_headers} onCopy={onCopy} />
      <BodyBlock label="请求正文" raw={detail.req_body} onCopy={onCopy} />
      <HeadersBlock label="响应头" raw={detail.resp_headers} onCopy={onCopy} />
      <BodyBlock label="响应正文" raw={detail.resp_body} onCopy={onCopy} />

      <section style={{ marginTop: 18, paddingBottom: 8 }}>
        <SectionHead title="复现（cURL）" note="只生成命令，不会自动发送">
          <CopyBtn label="cURL 命令" text={curl} onCopy={onCopy} />
        </SectionHead>
        <div className="muted" style={{ fontSize: 12, lineHeight: 1.6 }}>
          按此记录的请求方法、{requestHeaderCount} 个请求头与 {reqBody.length.toLocaleString("zh-CN")}{" "}
          字符请求体生成；复制后可在终端或重放工具中使用。请求/响应头与正文均按数据库中的完整内容展示。
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 页面                                                                 */
/* ------------------------------------------------------------------ */

export default function TrafficCenter() {
  const { push } = useToast();

  // 筛选条件
  const [tasks, setTasks] = useState<Task[]>([]);
  const [tasksTotal, setTasksTotal] = useState(0);
  const [tasksErr, setTasksErr] = useState("");
  const [taskId, setTaskId] = useState("");
  const [host, setHost] = useState("");
  const [hosts, setHosts] = useState<{ host: string; n: number }[]>([]);
  const [hostsLoading, setHostsLoading] = useState(false);
  const [hostsErr, setHostsErr] = useState("");
  const [qInput, setQInput] = useState("");
  const [appliedQ, setAppliedQ] = useState("");

  // 列表（服务端分页）
  const [rows, setRows] = useState<Exchange[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [err, setErr] = useState("");
  const [updatedAt, setUpdatedAt] = useState(0);

  // 详情抽屉
  const [openId, setOpenId] = useState<number | null>(null);
  const [detail, setDetail] = useState<TrafficExchangeDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailErr, setDetailErr] = useState("");
  const [detailReload, setDetailReload] = useState(0);

  const seqRef = useRef(0);
  const busyRef = useRef(false);
  const lastLoadedRef = useRef(0);
  const detailSeqRef = useRef(0);

  // 任务下拉：/api/tasks 每页最多 200；最多翻 5 页（最近 1000 个），避免旧任务缺失。
  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const collected: Task[] = [];
        const seen = new Set<string>();
        let offset = 0;
        let more = true;
        let serverTotal = 0;
        for (let i = 0; i < TASK_PAGES_MAX && more; i += 1) {
          const res = await api.tasks({ limit: TASKS_PAGE, offset, brief: 1 });
          const items = Array.isArray(res.items) ? res.items : [];
          if (i === 0 && typeof res.total === "number") serverTotal = res.total;
          for (const t of items) {
            if (t && typeof t.id === "string" && !seen.has(t.id)) {
              seen.add(t.id);
              collected.push(t);
            }
          }
          offset += items.length;
          more = Boolean(res.has_more) && items.length > 0;
        }
        if (!alive) return;
        setTasks(collected);
        setTasksTotal(serverTotal || collected.length);
        setTasksErr("");
      } catch (e) {
        if (!alive) return;
        setTasksErr(e instanceof Error ? e.message : String(e));
      }
    })();
    return () => {
      alive = false;
    };
  }, []);

  // 主机下拉：跟随任务过滤，切换任务后主机选项只属于该任务。
  useEffect(() => {
    let alive = true;
    setHostsLoading(true);
    setHosts([]);
    setHostsErr("");
    api
      .trafficHosts(taskId)
      .then((res) => {
        if (!alive) return;
        const items = (Array.isArray(res.items) ? res.items : []).filter(
          (h) => h && typeof h.host === "string",
        );
        setHosts(items);
        setHostsLoading(false);
      })
      .catch((e) => {
        if (!alive) return;
        setHosts([]);
        setHostsLoading(false);
        setHostsErr(e instanceof Error ? e.message : String(e));
      });
    return () => {
      alive = false;
    };
  }, [taskId]);

  // 已选主机在最新主机列表里不存在（数据变化/任务切换）→ 清掉主机过滤并回第一页。
  useEffect(() => {
    if (hostsLoading) return;
    if (host && !hosts.some((h) => h.host === host)) {
      setHost("");
      setPage(0);
    }
  }, [hosts, hostsLoading, host]);

  // 搜索输入 350ms 防抖后作为服务端 q；q 变化回到第一页。
  useEffect(() => {
    const next = qInput.trim();
    if (next === appliedQ) return;
    const timer = window.setTimeout(() => {
      setAppliedQ(next);
      setPage(0);
    }, 350);
    return () => window.clearTimeout(timer);
  }, [qInput, appliedQ]);

  const load = useCallback(
    async (mode: "initial" | "manual" | "auto" = "initial") => {
      if (mode === "auto" && busyRef.current) return;
      const seq = seqRef.current + 1;
      seqRef.current = seq;
      busyRef.current = true;
      setErr("");
      if (mode === "auto") {
        setRefreshing(true);
      } else {
        setLoading(true);
        if (mode === "initial") {
          // 筛选/翻页开始时清掉旧数据，避免把上一个筛选条件的行短暂当成当前结果。
          setRows([]);
          setTotal(0);
        }
      }
      try {
        const res = await api.traffic({
          task_id: taskId || undefined,
          host: host || undefined,
          q: appliedQ || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        });
        if (seq !== seqRef.current) return;
        const items = Array.isArray(res.items) ? res.items : [];
        const reportedTotal = Number(res.total);
        const nextTotal = Number.isFinite(reportedTotal) ? Math.max(0, reportedTotal) : items.length;
        setRows(items);
        setTotal(nextTotal);
        setUpdatedAt(Date.now());
        lastLoadedRef.current = Date.now();
        // 数据收缩（例如自动刷新时有记录被清理）→ 夹回最后一个有效页。
        const maxPage = Math.max(0, Math.ceil(nextTotal / PAGE_SIZE) - 1);
        if (page > maxPage) setPage(maxPage);
      } catch (e) {
        if (seq !== seqRef.current) return;
        setErr(e instanceof Error ? e.message : String(e));
        if (mode === "initial") {
          setRows([]);
          setTotal(0);
        }
      } finally {
        if (seq === seqRef.current) {
          busyRef.current = false;
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [taskId, host, appliedQ, page],
  );

  // 筛选条件 / 页码变化 → 重新拉当前页（effect 依赖 load）。
  useEffect(() => {
    void load("initial");
  }, [load]);

  // 自动刷新当前页：每 15s 一次；只看可见标签页；不重置 page。
  useEffect(() => {
    const tick = () => {
      if (document.visibilityState !== "visible" || busyRef.current) return;
      void load("auto");
    };
    const timer = window.setInterval(tick, REFRESH_MS);
    const onVisibility = () => {
      if (document.visibilityState !== "visible" || busyRef.current) return;
      if (Date.now() - lastLoadedRef.current < REFRESH_MS) return;
      void load("auto");
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [load]);

  // 打开抽屉 / 重试时按 id 拉完整记录。
  useEffect(() => {
    if (openId === null) {
      detailSeqRef.current += 1;
      setDetail(null);
      setDetailErr("");
      setDetailLoading(false);
      return;
    }
    let alive = true;
    const seq = detailSeqRef.current + 1;
    detailSeqRef.current = seq;
    setDetailLoading(true);
    setDetailErr("");
    setDetail(null);
    api
      .trafficExchange(openId)
      .then((res) => {
        if (!alive || seq !== detailSeqRef.current) return;
        // 不存在的 id 目前返回 {}：视为“没找到”，避免渲染一个全是 undefined 的空壳。
        if (res && typeof res === "object" && Object.keys(res).length > 0) setDetail(res);
        else setDetail(null);
      })
      .catch((e) => {
        if (!alive || seq !== detailSeqRef.current) return;
        setDetailErr(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (alive && seq === detailSeqRef.current) setDetailLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [openId, detailReload]);

  // Esc 关闭抽屉
  useEffect(() => {
    if (openId === null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpenId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openId]);

  const handleCopy = useCallback(
    async (text: string, label: string) => {
      if (!text) {
        push("info", `没有可复制的${label}`);
        return;
      }
      const ok = await writeClipboard(text);
      push(ok ? "ok" : "err", ok ? `已复制${label}` : `复制${label}失败，请手动选择文本复制`);
    },
    [push],
  );

  const taskTitleById = useMemo(() => {
    const map = new Map<string, string>();
    for (const t of tasks) map.set(t.id, t.title || "");
    return map;
  }, [tasks]);

  const taskOptionLabel = (t: Task): string => {
    const title = (t.title || "").trim();
    const shortId = t.id.length > 10 ? `…${t.id.slice(-8)}` : t.id;
    return title ? `${truncateText(title, 48)} · ${shortId}` : shortId;
  };

  const taskShort = (id: string): string => {
    if (!id) return "-";
    const title = (taskTitleById.get(id) || "").trim();
    if (title) return truncateText(title, 22);
    return id.length > 16 ? `…${id.slice(-10)}` : id;
  };

  const handleTaskChange = (value: string) => {
    if (value === taskId) return;
    setTaskId(value);
    setHost("");
    setPage(0);
  };

  const handleHostChange = (value: string) => {
    if (value === host) return;
    setHost(value);
    setPage(0);
  };

  const clearFilters = () => {
    setTaskId("");
    setHost("");
    setQInput("");
    setAppliedQ("");
    setPage(0);
  };

  const filtersActive = Boolean(taskId || host || qInput.trim() || appliedQ);
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const shownPage = Math.min(page, pageCount - 1);
  const busy = loading || refreshing;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1 className="page-title">流量</h1>
          <div className="page-sub">
            所有出站请求与响应。分页浏览全部记录，按任务 / 主机 / 关键字筛选；点击任意行查看完整请求与响应（请求头、请求正文、响应头、响应正文与 cURL）。
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginLeft: "auto" }}>
          <button
            type="button"
            className="btn ghost"
            onClick={() => void load("manual")}
            disabled={busy}
            title="刷新当前页（不会重置页码）"
          >
            <Icon name="refresh" size={14} /> 刷新
          </button>
        </div>
      </div>

      {err ? (
        <div
          className="banner err"
          role="alert"
          style={{ alignItems: "center", flexWrap: "wrap" }}
        >
          <Icon name="x" size={15} />
          <span style={{ flex: "1 1 240px", minWidth: 0 }}>读取流量失败：{err}</span>
          <button
            type="button"
            className="ghost"
            style={{ marginLeft: "auto" }}
            onClick={() => void load(rows.length > 0 ? "manual" : "initial")}
            disabled={busy}
          >
            <Icon name="refresh" size={13} /> 重试
          </button>
        </div>
      ) : null}

      <Card
        title={`请求记录（${total.toLocaleString("zh-CN")}）`}
        extra={
          <span
            className="muted"
            style={{
              fontSize: 11.5,
              display: "inline-flex",
              alignItems: "center",
              gap: 5,
              whiteSpace: "nowrap",
            }}
          >
            {busy ? (
              <>
                <Icon name="refresh" size={12} /> 刷新中…
              </>
            ) : updatedAt > 0 ? (
              <>更新于 {absTime(updatedAt)} · 每 15 秒自动刷新</>
            ) : null}
          </span>
        }
      >
        <div className="fd-toolbar" style={{ marginBottom: 12 }}>
          <div className="task-search" style={{ flex: "1 1 220px", minWidth: 180 }}>
            <Icon name="search" size={14} />
            <input
              type="search"
              value={qInput}
              onChange={(e) => setQInput(e.target.value)}
              placeholder="搜索 URL / 状态码 / 请求头 / 响应体…"
              aria-label="搜索流量"
              title="服务端搜索：URL、路径、主机、方法、状态码、请求/响应头与正文"
            />
          </div>
          <div className="fd-filters">
            <select
              value={taskId}
              onChange={(e) => handleTaskChange(e.target.value)}
              aria-label="按任务筛选"
              title={
                tasksTotal > tasks.length
                  ? `共 ${tasksTotal} 个任务，仅加载最近 ${tasks.length} 个`
                  : "按任务筛选"
              }
              style={{ maxWidth: 260 }}
            >
              <option value="">全部任务</option>
              {tasks.map((t) => (
                <option key={t.id} value={t.id} title={`${t.title || ""} (${t.id})`}>
                  {taskOptionLabel(t)}
                </option>
              ))}
            </select>
            <select
              value={host}
              onChange={(e) => handleHostChange(e.target.value)}
              aria-label="按主机筛选"
              title={hostsErr ? `主机列表加载失败：${hostsErr}` : "按主机筛选（随任务联动）"}
              disabled={hostsLoading}
              style={{ maxWidth: 230 }}
            >
              <option value="">{hostsLoading ? "主机加载中…" : "全部主机"}</option>
              {hosts.map((h) => (
                <option key={h.host} value={h.host}>
                  {truncateText(h.host, 40)}（{h.n}）
                </option>
              ))}
            </select>
            {filtersActive ? (
              <button
                type="button"
                className="ghost"
                onClick={clearFilters}
                title="清除全部筛选条件"
                style={{ ...smallBtn, padding: "6px 9px" }}
              >
                <Icon name="x" size={12} /> 清除筛选
              </button>
            ) : null}
          </div>
        </div>

        {tasksErr || hostsErr || (tasksTotal > tasks.length && tasks.length > 0) ? (
          <div
            className="muted"
            style={{
              fontSize: 11.5,
              marginBottom: 10,
              display: "flex",
              gap: "4px 14px",
              flexWrap: "wrap",
            }}
          >
            {tasksErr ? (
              <span title={tasksErr}>任务选项加载失败，仍可按主机 / 关键字筛选。</span>
            ) : null}
            {hostsErr ? (
              <span title={hostsErr}>主机选项加载失败，可按关键字搜索。</span>
            ) : null}
            {tasksTotal > tasks.length && tasks.length > 0 ? (
              <span>
                任务下拉仅加载最近 {tasks.length} / {tasksTotal} 个任务。
              </span>
            ) : null}
          </div>
        ) : null}

        {loading && rows.length === 0 ? (
          <div aria-busy="true" aria-label="流量加载中" style={{ display: "grid", gap: 8 }}>
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="skeleton" style={{ height: 42 }} />
            ))}
          </div>
        ) : rows.length === 0 ? (
          err ? (
            <Empty
              icon="search"
              title="流量加载失败"
              hint={err}
              action={
                <button
                  type="button"
                  className="primary"
                  onClick={() => void load("initial")}
                  disabled={busy}
                >
                  <Icon name="refresh" size={13} /> 重新加载
                </button>
              }
            />
          ) : (
            <Empty
              icon="activity"
              title={filtersActive ? "没有匹配的流量" : "暂无流量记录"}
              hint={
                filtersActive
                  ? "换个关键字，或清除任务 / 主机 / 搜索条件后重试。"
                  : "还没有记录到出站请求；新的请求会自动出现在这里。"
              }
              action={
                filtersActive ? (
                  <button type="button" className="primary" onClick={clearFilters}>
                    <Icon name="x" size={13} /> 清除筛选
                  </button>
                ) : undefined
              }
            />
          )
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 112 }}>时间</th>
                  <th style={{ width: 62 }}>方法</th>
                  <th style={{ width: 170 }}>主机</th>
                  <th>路径</th>
                  <th style={{ width: 74 }}>状态</th>
                  <th style={{ width: 86 }}>大小</th>
                  <th style={{ width: 176 }}>任务</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  const st = Number(r.status || 0);
                  const len = Number(r.resp_len || 0);
                  return (
                    <tr
                      key={r.id}
                      className={`clickable ${openId === r.id ? "row-active" : ""}`}
                      tabIndex={0}
                      onClick={() => setOpenId(r.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setOpenId(r.id);
                        }
                      }}
                      aria-label={`查看请求 #${r.id} 详情`}
                      style={{ cursor: "pointer" }}
                    >
                      <td style={{ whiteSpace: "nowrap" }}>
                        <span title={absTime(r.ts)}>{relTime(r.ts)}</span>
                        <div className="muted mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                          #{r.id}
                        </div>
                      </td>
                      <td>
                        <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                          {r.method || "-"}
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: 12, maxWidth: 180 }}>
                        <div
                          title={r.host || ""}
                          style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                        >
                          {r.host || "-"}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: 12, maxWidth: 360 }}>
                        <div
                          title={r.url || r.path || ""}
                          style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                        >
                          {r.path || "/"}
                        </div>
                      </td>
                      <td>
                        <span className={`chip ${statusClass(st)}`}>{statusText(st)}</span>
                      </td>
                      <td
                        className="mono"
                        style={{ fontSize: 12, whiteSpace: "nowrap" }}
                        title={`响应记录长度 ${Number.isFinite(len) ? len : 0} 字节`}
                      >
                        {fmtBytes(len)}
                      </td>
                      <td style={{ maxWidth: 190 }}>
                        {r.task_id ? (
                          <span
                            className="mono"
                            style={{
                              fontSize: 11.5,
                              display: "block",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                            title={`${taskTitleById.get(r.task_id) || ""} ${r.task_id}`.trim()}
                          >
                            {taskShort(r.task_id)}
                          </span>
                        ) : (
                          <span className="muted">-</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px 10px",
            flexWrap: "wrap",
            marginTop: 12,
          }}
        >
          <span className="muted" style={{ fontSize: 12 }}>
            共 {total.toLocaleString("zh-CN")} 条 · 每页 {PAGE_SIZE} 条 · 第{" "}
            {total > 0 ? shownPage + 1 : 0} / {pageCount} 页
            {rows.length > 0
              ? ` · 当前显示第 ${page * PAGE_SIZE + 1}–${page * PAGE_SIZE + rows.length} 条`
              : ""}
          </span>
          <div
            style={{
              marginLeft: "auto",
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
              flexWrap: "wrap",
            }}
          >
            <button
              type="button"
              className="btn ghost"
              onClick={() => setPage(0)}
              disabled={loading || page <= 0}
              title="第一页"
            >
              首页
            </button>
            <button
              type="button"
              className="btn ghost"
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              disabled={loading || page <= 0}
              title="上一页"
            >
              <Icon name="chevronLeft" size={14} /> 上一页
            </button>
            <span
              className="mono"
              style={{ fontSize: 12, opacity: 0.75, padding: "0 4px" }}
              aria-live="polite"
            >
              {shownPage + 1} / {pageCount}
            </span>
            <button
              type="button"
              className="btn ghost"
              onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
              disabled={loading || page >= pageCount - 1}
              title="下一页"
            >
              下一页 <Icon name="chevronRight" size={14} />
            </button>
            <button
              type="button"
              className="btn ghost"
              onClick={() => setPage(pageCount - 1)}
              disabled={loading || page >= pageCount - 1}
              title="最后一页"
            >
              末页
            </button>
          </div>
        </div>
      </Card>

      {openId !== null ? (
        <>
          <div className="drawer-mask" onClick={() => setOpenId(null)} />
          <aside
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label={`流量详情 #${openId}`}
            style={{ width: "min(880px, 96vw)" }}
          >
            <div className="drawer-head">
              <div style={{ minWidth: 0 }}>
                <div
                  className="drawer-title"
                  style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}
                >
                  <span>请求详情</span>
                  <span className="chip">#{openId}</span>
                  {detail ? (
                    <span className={`chip ${statusClass(Number(detail.status || 0))}`}>
                      {statusText(Number(detail.status || 0))}
                    </span>
                  ) : null}
                </div>
                <div
                  className="drawer-sub"
                  style={{ overflowWrap: "anywhere", wordBreak: "break-word" }}
                >
                  {detail
                    ? `${detail.method || "?"} ${detail.host || ""}${detail.path || ""} · 按 Esc 或点击右侧关闭`
                    : detailLoading
                      ? "正在读取完整请求与响应（含请求头 / 响应头与正文）…"
                      : "按 Esc 或点击右侧关闭"}
                </div>
              </div>
              <button
                type="button"
                className="ghost icon"
                onClick={() => setOpenId(null)}
                title="关闭 (Esc)"
                aria-label="关闭流量详情"
              >
                <Icon name="x" size={16} />
              </button>
            </div>

            <div className="drawer-body">
              {detailLoading ? (
                <div style={{ display: "grid", gap: 10 }} aria-busy="true">
                  <div className="skeleton" style={{ height: 34 }} />
                  <div className="skeleton" style={{ height: 104 }} />
                  <div className="skeleton" style={{ height: 34 }} />
                  <div className="skeleton" style={{ height: 190 }} />
                  <div className="muted" style={{ fontSize: 12 }}>
                    正在读取请求 / 响应头与完整正文…
                  </div>
                </div>
              ) : detailErr ? (
                <div
                  className="banner err"
                  role="alert"
                  style={{ alignItems: "center", flexWrap: "wrap" }}
                >
                  <Icon name="x" size={15} />
                  <span style={{ flex: "1 1 220px", minWidth: 0 }}>
                    读取请求详情失败：{detailErr}
                  </span>
                  <button
                    type="button"
                    className="ghost"
                    style={{ marginLeft: "auto" }}
                    onClick={() => setDetailReload((n) => n + 1)}
                  >
                    <Icon name="refresh" size={13} /> 重试
                  </button>
                </div>
              ) : detail ? (
                <TrafficDetail
                  key={detail.id ?? openId}
                  detail={detail}
                  taskTitles={taskTitleById}
                  onCopy={handleCopy}
                />
              ) : (
                <Empty
                  icon="search"
                  title="没有找到这条请求"
                  hint="它可能已被清理；关闭抽屉后刷新列表再试。"
                />
              )}
            </div>

            <div className="drawer-foot">
              <button type="button" className="btn ghost" onClick={() => setOpenId(null)}>
                关闭
              </button>
            </div>
          </aside>
        </>
      ) : null}
    </div>
  );
}
