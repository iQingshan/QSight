"use client";
/**
 * 漏洞详情 + 原始数据包（docs/196）。
 *
 * 设计目标只有一个：**看到就能复现**。
 *  - 结论区：等级/复核状态/证据/复现步骤/修复建议，全部可读；
 *  - 数据包区：请求行 + 头 + 正文、响应状态行 + 头 + 正文，语法高亮；
 *  - 一键复制即可粘进 Burp Repeater（或用同屏的 curl）。
 *
 * 不引第三方高亮库：全部自己 tokenizer + 转义后插 <span>，离线可用。
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { Card, Empty, Icon, Mark, absTime, relTime, useToast } from "@/components/ui";
import SidecarChat from "@/components/chat/SidecarChat";
import { findingVerifyChipClass, findingVerifyLabel, findingVerifyState } from "@/lib/findingStatus";

type Packet = {
  exchange_id: number; method: string; url: string; status: number; ts: string;
  intent_id: number; request_raw: string; request_synthesized: boolean;
  response_raw: string; response_synthesized: boolean; curl: string; how?: string;
};

const SEV_LABEL: Record<string, string> = {
  critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息",
};
const SEV_COLOR: Record<string, string> = {
  critical: "#d92d20", high: "#e8590c", medium: "#b7791f", low: "#2b6cb0", info: "#4a5568",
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
/** 处置状态独立于 verify_state / impact_state；旧数据只有 status 时回退读取。 */
function dispOf(f: any): string {
  const d = String(f?.disposition || f?.status || "open").toLowerCase();
  return DISP_LABEL[d] ? d : "open";
}

/** 把 HTML 文本切成可安全插入 spans 的片段（先转义，再按 token 着色）。 */
function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const SPAN = (cls: string, text: string) => `<span class="${cls}">${text}</span>`;

/** HTTP 报文高亮：首行、头部、空行后正文分别着色。 */
function highlightHttp(src: string): string {
  const lines = String(src || "").split("\n");
  let inBody = false;
  const out: string[] = [];
  for (const line of lines) {
    if (inBody) { out.push(line); continue; }
    if (line.trim() === "") { inBody = true; out.push(""); continue; }
    const req = line.match(/^([A-Z]{3,7})\s+(\S+)\s+(HTTP\/[\d.]+)$/);
    if (req) {
      out.push(SPAN("hl-method", esc(req[1])) + " " + SPAN("hl-path", esc(req[2]))
        + " " + SPAN("hl-proto", esc(req[3])));
      continue;
    }
    const st = line.match(/^(HTTP\/[\d.]+)\s+(\d{3})(.*)$/);
    if (st) {
      const code = Number(st[2]);
      const cls = code >= 500 ? "hl-s5" : code >= 400 ? "hl-s4" : code >= 300 ? "hl-s3" : "hl-s2";
      out.push(SPAN("hl-proto", esc(st[1])) + " " + SPAN(cls, esc(st[2]))
        + SPAN("hl-why", esc(st[3])));
      continue;
    }
    const hd = line.match(/^([\w-]+):\s?(.*)$/);
    if (hd) {
      const name = hd[1];
      const isSecret = /^(cookie|authorization|set-cookie|x-[\w-]*token|token)$/i.test(name);
      out.push(SPAN(isSecret ? "hl-hd-secret" : "hl-hd", esc(name)) + ": "
        + SPAN("hl-hv", esc(hd[2])));
      continue;
    }
    out.push(esc(line));
  }
  const text = out.join("\n");
  const idx = text.indexOf("\n\n");
  if (idx < 0) return text;
  const head = text.slice(0, idx);
  let body = text.slice(idx + 2);
  const trimmed = body.trim();
  if (/^[\[{]/.test(trimmed)) {
    try {
      body = esc(JSON.stringify(JSON.parse(trimmed), null, 2));
    } catch { /* 非严格 JSON，保持原样 */ }
    body = body
      .replace(/(&quot;|")([^"&]+?)(&quot;|")(\s*:)/g,
        (_m, q1, k, q2, colon) => SPAN("hl-key", `${q1}${k}${q2}`) + colon)
      .replace(/:\s*(&quot;.*?&quot;)/g, (_m, v) => ": " + SPAN("hl-str", v))
      .replace(/:\s*(-?\d+(?:\.\d+)?)/g, (_m, v) => ": " + SPAN("hl-num", v))
      .replace(/:\s*(true|false|null)/g, (_m, v) => ": " + SPAN("hl-num", v));
  } else if (/^\s*</.test(trimmed)) {
    body = esc(trimmed)
      .replace(/(&lt;\/?)([\w:-]+)/g, (_m, a, b) => SPAN("hl-punct", a) + SPAN("hl-tag", b))
      .replace(/([\w-]+)=(&quot;.*?&quot;)/g,
        (_m, a, b) => SPAN("hl-attr", a) + "=" + SPAN("hl-str", b));
  }
  return head + "\n\n" + body;
}

function CodeBlock({ text, html, maxHeight = 380 }: { text: string; html?: string; maxHeight?: number }) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      toast.push("ok", "已复制（Burp Repeater 里直接粘贴）");
      setTimeout(() => setCopied(false), 1400);
    } catch {
      toast.push("err", "复制失败：浏览器拒绝访问剪贴板");
    }
  }, [text, toast]);
  return (
    <div className="code-wrap">
      <button className="code-copy" onClick={copy} title="复制（Burp: Repeater → 粘贴）">
        <Icon name={copied ? "check" : "file"} size={13} /> {copied ? "已复制" : "复制"}
      </button>
      <pre className="code-block scroll-y" style={{ maxHeight }}
        dangerouslySetInnerHTML={{ __html: html ?? esc(text) }} />
    </div>
  );
}

/** Proof Object 2.0 证书区：digest / 验证结论 / 正负对照 / oracle / 证据引用。 */
function ProofCertificates({ data, valid = true, stateLabel = "" }: {
  data: any; valid?: boolean; stateLabel?: string;
}) {
  const items: any[] = data?.items || [];
  if (!items.length) {
    return (
      <div className="fd-sec">
        <div className="fd-sec-title">Proof Object 证书</div>
        <div className="muted" style={{ fontSize: 12 }}>
          这条漏洞还没有证明证书（verify_finding 通过且证据达到 proof_level≥3、
          executed 基准、正负对照与 oracle 后自动生成）。
        </div>
      </div>
    );
  }
  return (
    <div className="fd-sec">
      {!valid ? (
        <div className="chip chip-warn" style={{ marginBottom: 8, whiteSpace: "normal", lineHeight: 1.5 }}
          title="finding 被复核否定后，旧证明不再作为有效结论">
          历史证书：当前复核状态为“{stateLabel}”，以下仅保留审计，不能作为有效证明
        </div>
      ) : null}
      <div className="fd-sec-title">
        Proof Object 证书{items.length > 1 ? `（${items.length}）` : ""}
        <span className="muted" style={{ fontWeight: 400, marginLeft: 8, fontSize: 12 }}>
          哈希链 {data?.chain?.ok ? "已校验" : "校验异常"} · 共 {data?.chain?.length ?? items.length} 张
        </span>
      </div>
      {items.slice().reverse().map((it: any) => {
        const p = it.proof || {};
        const v = it.verification || {};
        const sv = it.store_verification;
        const offlineOk = !!(v.ok && v.verified);
        return (
          <div key={p.proof_id || p.certificate_digest}
            style={{ marginBottom: 14, paddingBottom: 10, borderBottom: "1px solid var(--line, #263041)" }}>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
              <span className={`chip ${offlineOk ? "chip-ok" : "chip-warn"}`}
                title={(v.errors || []).join("; ") || "offline_verify(require_verified=True) 通过"}>
                {offlineOk ? "离线校验通过" : "离线校验未通过"}
              </span>
              {sv ? (
                <span className={`chip ${sv.ok ? "chip-ok" : "chip-warn"}`}
                  title={(sv.errors || []).join("; ") || `refs ${sv.resolved_refs}/${sv.total_refs} · quotes ${sv.quotes_matched}/${sv.quotes_checked}`}>
                  库内证据{sv.ok ? "已核对" : "未通过"}
                </span>
              ) : null}
              <span className="mono" style={{ fontSize: 12 }}>{p.proof_id}</span>
              <span className="muted" style={{ fontSize: 12 }}>
                PoE {p.proof_level} · {p.proof_basis} · seq {p.sequence}
              </span>
            </div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>claim：{p.claim}</div>
            <div className="mono" style={{ fontSize: 11.5, marginTop: 4, wordBreak: "break-all" }}
              title="SHA-256 证书摘要（certificate_digest）">
              certificate_digest: {p.certificate_digest}
            </div>
            <details style={{ marginTop: 6 }}>
              <summary className="muted" style={{ fontSize: 12, cursor: "pointer" }}>
                展开证书详情（正负对照 / oracle / 证据引用 / 引文）
              </summary>
              <pre className="code-block scroll-y" style={{ maxHeight: 280, marginTop: 6 }}>
                {JSON.stringify({
                  scope_asset: p.scope_asset, verifier: p.verifier,
                  created_at: p.created_at, created_by: p.created_by,
                  positive_control: p.positive_control,
                  negative_control: p.negative_control,
                  counterevidence: p.counterevidence, oracle: p.oracle,
                  evidence_refs: p.evidence_refs, quotes: p.quotes,
                  retests: p.retests, assumptions: p.assumptions,
                  expires_if: p.expires_if, capabilities_used: p.capabilities_used,
                  capabilities_gained: p.capabilities_gained,
                  prev_digest: p.prev_digest,
                }, null, 2)}
              </pre>
            </details>
          </div>
        );
      })}
    </div>
  );
}

export function FindingDetail({ id }: { id: number }) {
  const [data, setData] = useState<any>(null);
  const [proofData, setProofData] = useState<any>(undefined);
  const [err, setErr] = useState("");
  const [idx, setIdx] = useState(0);
  const [view, setView] = useState<"request" | "response" | "curl">("request");

  useEffect(() => {
    let alive = true;
    setData(null); setErr(""); setIdx(0); setView("request");
    api.findingDetail(id)
      .then((d) => { if (alive) setData(d); })
      .catch((e) => { if (alive) setErr(String(e?.message || e)); });
    return () => { alive = false; };
  }, [id]);

  useEffect(() => {
    let alive = true;
    setProofData(undefined);
    const tid = data?.task?.id;
    if (!tid) return () => { alive = false; };
    api.findingProof(String(tid), id)
      .then((d) => { if (alive) setProofData(d); })
      .catch(() => { if (alive) setProofData(null); });
    return () => { alive = false; };
  }, [data?.task?.id, id]);

  const packets: Packet[] = data?.packets || [];
  const pk = packets[idx];
  const reqHtml = useMemo(() => (pk ? highlightHttp(pk.request_raw) : ""), [pk]);
  const respHtml = useMemo(() => (pk ? highlightHttp(pk.response_raw) : ""), [pk]);

  if (err) return <div className="muted" style={{ padding: 12 }}>读取漏洞详情失败：{err}</div>;
  if (!data) return <div className="muted" style={{ padding: 12 }}>加载中…</div>;
  if (data.ok === false) return <div className="muted" style={{ padding: 12 }}>{data.error || "没有这条漏洞"}</div>;

  const f = data.finding || {};
  const sev = String(f.severity || "medium").toLowerCase();
  const disp = dispOf(f);

  return (
    <div className="finding-detail">
      {/* ---------- 结论 ---------- */}
      <div className="fd-head">
        <span className="sev" style={{ background: `${SEV_COLOR[sev] || "#666"}18`, color: SEV_COLOR[sev] || "#666" }}>
          {SEV_LABEL[sev] || sev}
        </span>
        <span className="fd-title">{f.title}</span>
        <span className={`chip ${findingVerifyChipClass(f)}`}
          title={f.verify_state === "not_reproduced" ? "自动复核未通过（记录保留，可人工复测）" : undefined}>
          {findingVerifyLabel(f)}
        </span>
        {f.impact_state ? (
          <span className={`chip ${IMPACT_CHIP[f.impact_state] || "chip-warn"}`} title="三级验证：疑点 / 可复现 / 影响已证明">
            影响：{IMPACT_LABEL[f.impact_state] || f.impact_state}
          </span>
        ) : null}
        <span className={`chip ${DISP_CHIP[disp] || "chip-warn"}`} title="处置状态，独立于验证状态（fixed 只允许 proof-backed verified）">
          处置：{DISP_LABEL[disp] || disp}
        </span>
      </div>
      <div className="fd-meta">
        <span>#{f.id}</span>
        <span>任务 {data.task?.title || "-"}</span>
        <span>意图 {data.intent?.id || "-"}</span>
        <span title={absTime(f.created_at)}>创建 {relTime(f.created_at)}</span>
        {f.updated_at && f.updated_at !== f.created_at ? (
          <span title={absTime(f.updated_at)}>更新 {relTime(f.updated_at)}</span>
        ) : null}
        <span>处置 {disp}</span>
        {f.status && f.status !== disp ? <span>状态 {f.status}</span> : null}
      </div>
      {data.intent?.summary ? (
        <div className="fd-intent"><Icon name="target" size={13} /> {data.intent.summary}</div>
      ) : null}

      <div className="fd-grid">
        <div className="fd-sec">
          <div className="fd-sec-title">证据</div>
          <pre className="code-block scroll-y" style={{ maxHeight: 260 }}>
            {f.evidence ? <Mark text={f.evidence} /> : "（没有记录证据）"}
          </pre>
        </div>
        {f.repro ? (
          <div className="fd-sec">
            <div className="fd-sec-title">复现步骤</div>
            <pre className="code-block scroll-y" style={{ maxHeight: 260 }}>{f.repro}</pre>
          </div>
        ) : null}
        {f.report ? (
          <div className="fd-sec">
            <div className="fd-sec-title">漏洞说明 / 修复建议</div>
            <pre className="code-block scroll-y" style={{ maxHeight: 260 }}>{f.report}</pre>
          </div>
        ) : null}
        {f.verify_note ? (
          <div className="fd-sec">
            <div className="fd-sec-title">复核说明</div>
            <pre className="code-block scroll-y" style={{ maxHeight: 180 }}>{f.verify_note}</pre>
          </div>
        ) : null}
      </div>

      {proofData === undefined ? (
        <div className="fd-sec"><div className="fd-sec-title">Proof Object 证书</div>
          <div className="muted" style={{ fontSize: 12 }}>读取证明证书…</div></div>
      ) : proofData ? (
        <ProofCertificates data={proofData}
          valid={findingVerifyState(f) === "verified"} stateLabel={findingVerifyLabel(f)} />
      ) : null}

      {/* ---------- 数据包 ---------- */}
      <div className="fd-sec">
        <div className="fd-sec-title">
          原始数据包 {packets.length ? `（${packets.length}）` : ""}
          <span className="muted" style={{ fontWeight: 400, marginLeft: 8, fontSize: 12 }}>
            点「复制」直接粘进 Burp Repeater
          </span>
        </div>
        {packets.length === 0 ? (
          <div className="muted" style={{ fontSize: 12 }}>
            这条漏洞没有绑定任何流量（worker 上报时既没写 traffic_refs，证据里也没有 URL）。
          </div>
        ) : (
          <>
            <div className="fd-pk-tabs">
              {packets.map((p, i) => (
                <button key={p.exchange_id} className={`fd-pk-tab ${i === idx ? "on" : ""}`}
                  onClick={() => setIdx(i)}>
                  <span className={`mono pk-m pk-${p.method.toLowerCase()}`}>{p.method}</span>
                  <span className="pk-st" data-s={p.status}>{p.status}</span>
                  <span className="pk-url mono">{p.url.replace(/^https?:\/\//, "").slice(0, 46)}</span>
                </button>
              ))}
            </div>
            {pk ? (
              <>
                <div className="fd-view-tabs">
                  {(["request", "response", "curl"] as const).map((v) => (
                    <button key={v} className={`fd-view ${view === v ? "on" : ""}`}
                      onClick={() => setView(v)}>
                      {v === "request" ? "请求" : v === "response" ? "响应" : "cURL"}
                    </button>
                  ))}
                  <span className="muted" style={{ marginLeft: "auto", fontSize: 12 }}>
                    exchange#{pk.exchange_id} · {relTime(pk.ts)}
                    {pk.how === "by_url" ? " · 按 URL 回找" : pk.how === "same_intent" ? " · 同意图最近请求" : ""}
                    {view !== "curl" && ((view === "request" && pk.request_synthesized)
                      || (view === "response" && pk.response_synthesized))
                      ? " · 头为补全（历史数据未存原始头）" : ""}
                  </span>
                </div>
                {view === "request" && <CodeBlock text={pk.request_raw} html={reqHtml} maxHeight={420} />}
                {view === "response" && <CodeBlock text={pk.response_raw} html={respHtml} maxHeight={420} />}
                {view === "curl" && <CodeBlock text={pk.curl} maxHeight={240} />}
              </>
            ) : null}
          </>
        )}
      </div>
    </div>
  );
}

export function FindingList({ taskId, findings, pool }: {
  taskId: string; findings: any[]; pool?: any;
}) {
  const [open, setOpen] = useState(0);
  /** 抽屉视图：证据详情（原有）或追问 / 后续利用（Sidecar）。 */
  const [tab, setTab] = useState<"detail" | "sidecar">("detail");
  const [sev, setSev] = useState("all");
  const [vst, setVst] = useState("all");
  const [imp, setImp] = useState("all");
  /** Sidecar 提案写回后递增：切回证据详情 tab 时强制重新拉取漏洞详情。 */
  const [detailVersion, setDetailVersion] = useState(0);
  const closeDrawer = () => setOpen(0);
  const openSidecar = (id: number) => {
    setOpen(id);
    setTab("sidecar");
  };
  const openDetail = (id: number) => {
    // 点击已打开且正处证据详情 tab 的行 → 收起（保持原有行为）；否则切到证据详情。
    if (open === id && tab === "detail") {
      setOpen(0);
      return;
    }
    setOpen(id);
    setTab("detail");
  };
  if (!findings.length) {
    return <Empty icon="bug" title="暂无漏洞记录" hint="worker 确证漏洞后会写入这里（含证据与数据包）。" />;
  }
  const shown = findings.filter((f) => {
    const sv = String(f.severity || "medium").toLowerCase();
    if (sev !== "all" && sv !== sev) return false;
    const vs = findingVerifyState(f);
    if (vst === "verified" && vs !== "verified") return false;
    if (vst === "candidate" && vs !== "candidate") return false;
    if (vst === "not_reproduced" && vs !== "not_reproduced") return false;
    if (vst === "discarded" && vs !== "discarded") return false;
    const is = String(f.impact_state || "suspected");
    if (imp !== "all" && is !== imp) return false;
    return true;
  });
  const activeFinding = open ? findings.find((f) => f.id === open) : undefined;
  const nCandidate = findings.filter((f) => findingVerifyState(f) === "candidate").length;
  const nVerified = findings.filter((f) => findingVerifyState(f) === "verified").length;
  const nNotReproduced = findings.filter((f) => findingVerifyState(f) === "not_reproduced").length;
  const nDiscarded = findings.filter((f) => findingVerifyState(f) === "discarded").length;
  const nMerged = typeof pool?.merged_n === "number" ? Number(pool.merged_n) : null;
  return (
    <>
    <Card title={`发现（${findings.length}）`}>
      <div className="fd-toolbar">
        <div className="fd-stats">
          <span className="fd-stat fd-stat-cand" title="待复核/候选"><b>{nCandidate}</b> 候选</span>
          <span className="fd-stat fd-stat-ok" title="已独立确认"><b>{nVerified}</b> 已确认</span>
          <span className="fd-stat fd-stat-muted" title="自动复核未通过，记录保留"><b>{nNotReproduced}</b> 未复现</span>
          <span className="fd-stat fd-stat-muted" title="人工显式丢弃"><b>{nDiscarded}</b> 已丢弃</span>
          <span className="fd-stat-sep" />
          <span className="muted" style={{ fontSize: 11.5 }}>显示 {shown.length}/{findings.length}</span>
          {nMerged !== null && nMerged > 0 ? (
            <span className="muted" style={{ fontSize: 11.5 }} title="同根因已合并，仅保留审计记录，不重复计数">
              已合并 {nMerged} 仅留痕
            </span>
          ) : null}
        </div>
        <div className="fd-filters">
          <select value={sev} onChange={(e) => setSev(e.target.value)} title="按严重级筛选">
            <option value="all">全部等级</option>
            <option value="critical">严重</option><option value="high">高危</option>
            <option value="medium">中危</option><option value="low">低危</option><option value="info">信息</option>
          </select>
          <select value={vst} onChange={(e) => setVst(e.target.value)} title="按确认状态筛选">
            <option value="all">全部状态</option>
            <option value="verified">已确认</option>
            <option value="candidate">候选</option>
            <option value="not_reproduced">未复现</option>
            <option value="discarded">已丢弃</option>
          </select>
          <select value={imp} onChange={(e) => setImp(e.target.value)} title="按影响级别筛选">
            <option value="all">全部影响级</option>
            <option value="suspected">疑点</option>
            <option value="vulnerable">可复现</option>
            <option value="impact-proven">影响已证明</option>
          </select>
        </div>
      </div>

      <div className="fd-list">
        {shown.map((f) => {
          const on = open === f.id;
          const sev = String(f.severity || "medium").toLowerCase();
          const disp = dispOf(f);
          const vstate = findingVerifyState(f);
          return (
            <div key={f.id} className={`fd-item ${on ? "on" : ""}`}>
              <div style={{ display: "flex", alignItems: "center", gap: 2, paddingRight: 8, minWidth: 0 }}>
              <button className="fd-row" style={{ flex: 1, minWidth: 0, width: "auto" }} onClick={() => openDetail(f.id)}>
                <Icon name="chevron" size={12} className={on ? "fd-chev-open" : ""} />
                <span className="sev" style={{ background: `${SEV_COLOR[sev] || "#666"}18`, color: SEV_COLOR[sev] || "#666" }}>
                  {SEV_LABEL[sev] || sev}
                </span>
                <span className="fd-row-title">{f.title}</span>
                <span className={`chip ${findingVerifyChipClass(f)}`}
                  title={f.verify_state === "not_reproduced" ? "自动复核未通过（记录保留，可人工复测）" : undefined}>
                  {findingVerifyLabel(f)}
                </span>
                {f.impact_state ? (
                  <span className={`chip ${IMPACT_CHIP[f.impact_state] || "chip-warn"}`}
                    title="疑点 / 可复现 / 影响已证明">
                    {IMPACT_LABEL[f.impact_state] || f.impact_state}
                  </span>
                ) : null}
                <span className={`chip ${DISP_CHIP[disp] || "chip-warn"}`}
                  title="处置状态（独立于验证状态）">
                  {DISP_LABEL[disp] || disp}
                </span>
                {f.proof ? (
                  <span className={`chip ${vstate === "verified" && f.proof.verified ? "chip-ok" : "chip-warn"}`}
                    title={vstate === "verified"
                      ? `Proof Object ${f.proof.proof_id} · certificate_digest ${f.proof.certificate_digest}`
                      : `历史证书 ${f.proof.proof_id}；当前复核状态为“${findingVerifyLabel(f)}”，不作为有效证明`}>
                    {vstate === "verified"
                      ? `证书 PoE ${f.proof.proof_level}${f.proof.verified ? " ✓" : " ?"}`
                      : `历史证书 PoE ${f.proof.proof_level}（已失效）`}
                  </span>
                ) : null}
                <span className="muted mono fd-row-time"
                  title={`创建 ${absTime(f.created_at)}${f.updated_at ? ` · 更新 ${absTime(f.updated_at)}` : ""}`}>
                  创建 {relTime(f.created_at)}
                </span>
              </button>
              <button
                type="button"
                className="ghost"
                onClick={(e) => { e.stopPropagation(); openSidecar(f.id); }}
                title="就这条漏洞追问 / 后续利用（旁路助手：只读分析，行动需二次确认）"
                aria-label={`追问漏洞 ${f.title || f.id}`}
                style={{
                  padding: "4px 8px", fontSize: 11.5, height: "auto", flexShrink: 0, gap: 4, borderRadius: 8,
                  color: on && tab === "sidecar" ? "var(--accent)" : undefined,
                  borderColor: on && tab === "sidecar" ? "var(--accent)" : undefined,
                  background: on && tab === "sidecar" ? "var(--accent-soft)" : undefined,
                }}
              >
                <Icon name="chat" size={12} /> 追问
              </button>
              </div>
            </div>
          );
        })}
      </div>
    </Card>
    {open ? (
      <>
        <div className="drawer-mask" onClick={closeDrawer} />
        <aside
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
                  ? `旁路助手：围绕漏洞 #${open} 追问证据、继续利用；只读模式不写回，行动模式需二次确认`
                  : "请求 / 响应 / 复现步骤 / 复核说明"}
              </div>
            </div>
            <button type="button" className="ghost icon" onClick={closeDrawer} title="关闭" aria-label="关闭漏洞抽屉">
              <Icon name="x" size={16} />
            </button>
          </div>
          <div
            className="drawer-body"
            style={
              tab === "sidecar"
                ? { display: "flex", flexDirection: "column", overflow: "hidden", paddingBottom: 12 }
                : undefined
            }
          >
            {tab === "sidecar" ? (
              <SidecarChat
                key={open}
                findingId={open}
                taskId={taskId}
                findingTitle={activeFinding?.title || ""}
                onApplied={() => setDetailVersion((v) => v + 1)}
              />
            ) : (
              <FindingDetail key={`${open}-${detailVersion}`} id={open} />
            )}
          </div>
        </aside>
      </>
    ) : null}
    </>
  );
}
