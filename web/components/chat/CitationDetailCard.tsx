"use client";
/**
 * 引用详情：主对话页用于证据抽屉；Sidecar 内联展示（不叠加抽屉）。
 * finding 类型引用会调用现有 api.findingDetail 拉取漏洞摘要；失败时仍显示引用本身。
 */
import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { api } from "@/lib/api";
import { findingVerifyChipClass, findingVerifyLabel } from "@/lib/findingStatus";
import { errorText, numericTargetOf } from "@/lib/chat-api";
import type { ChatCitation } from "@/lib/chat-types";
import { Icon } from "@/components/ui";
import { citationKindIcon, citationKindLabel } from "./CitationChip";

export interface CitationDetailCardProps {
  citation: ChatCitation;
  onClose?: () => void;
  compact?: boolean;
}

const ROW_STYLE: CSSProperties = {
  display: "grid",
  gridTemplateColumns: "82px minmax(0, 1fr)",
  gap: 10,
  alignItems: "start",
  fontSize: 12,
  lineHeight: 1.55,
};

const KEY_STYLE: CSSProperties = { color: "var(--muted)", fontSize: 11.5 };

const PRE_STYLE: CSSProperties = {
  margin: 0,
  padding: "9px 10px",
  borderRadius: 8,
  border: "1px solid var(--line)",
  background: "var(--surface-2)",
  fontFamily: "var(--mono)",
  fontSize: 11.5,
  lineHeight: 1.55,
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
  maxHeight: 200,
  overflowY: "auto",
};

function isSafeHref(href: string | undefined): href is string {
  // 仅 http(s) 或站内绝对路径；拒绝 //host、javascript:、data: 等。
  return !!href && /^(https?:\/\/|\/(?!\/))/i.test(href);
}

const SEV_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

export default function CitationDetailCard({ citation, onClose, compact = false }: CitationDetailCardProps) {
  const target = useMemo(() => numericTargetOf(citation), [citation]);
  const kind = String(citation.kind || "").toLowerCase();
  const isFinding = kind === "finding" || kind === "vuln" || kind === "sub_finding" || /^finding[#:/]/i.test(citation.ref || "");
  const [detail, setDetail] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!isFinding || target === null) {
      setDetail(null);
      setErr("");
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    setErr("");
    setDetail(null);
    api
      .findingDetail(target)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch((e) => {
        if (alive) setErr(errorText(e, "读取漏洞详情失败"));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [isFinding, target]);

  const f = detail?.finding || null;
  const taskId = detail?.task?.id || detail?.finding?.task_id || "";
  const sev = String(f?.severity || "").toLowerCase();
  const href = isSafeHref(citation.href) ? citation.href : "";
  const internalHref = href && href.startsWith("/") ? href : taskId ? `/task/?id=${encodeURIComponent(String(taskId))}` : kind === "task" && target !== null ? `/task/?id=${encodeURIComponent(String(target))}` : "";

  return (
    <div style={{ display: "grid", gap: 12, minWidth: 0 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <span className="chip" style={{ fontSize: 11.5 }}>
          <Icon name={citationKindIcon(citation.kind)} size={12} /> {citationKindLabel(citation.kind)}
        </span>
        <span className="mono" style={{ fontSize: 12, overflowWrap: "anywhere" }}>
          {citation.ref || "（无 ref）"}
        </span>
        {onClose ? (
          <button
            type="button"
            className="ghost"
            onClick={onClose}
            style={{ marginLeft: "auto", padding: "4px 9px", fontSize: 11.5 }}
            title="关闭引用详情"
          >
            <Icon name="x" size={12} /> 关闭
          </button>
        ) : null}
      </div>

      <div style={{ display: "grid", gap: 6 }}>
        <div style={ROW_STYLE}>
          <div style={KEY_STYLE}>kind</div>
          <div className="mono" style={{ overflowWrap: "anywhere" }}>
            {citation.kind || "—"}
          </div>
        </div>
        <div style={ROW_STYLE}>
          <div style={KEY_STYLE}>ref</div>
          <div className="mono" style={{ overflowWrap: "anywhere" }}>
            {citation.ref || "—"}
          </div>
        </div>
        <div style={ROW_STYLE}>
          <div style={KEY_STYLE}>target_id</div>
          <div className="mono" style={{ overflowWrap: "anywhere" }}>
            {citation.target_id !== undefined && citation.target_id !== null && citation.target_id !== "" ? String(citation.target_id) : "—"}
          </div>
        </div>
        {citation.label ? (
          <div style={ROW_STYLE}>
            <div style={KEY_STYLE}>label</div>
            <div style={{ overflowWrap: "anywhere" }}>{citation.label}</div>
          </div>
        ) : null}
        {href ? (
          <div style={ROW_STYLE}>
            <div style={KEY_STYLE}>链接</div>
            <div style={{ overflowWrap: "anywhere" }}>
              <a href={href} target={href.startsWith("/") ? undefined : "_blank"} rel="noopener noreferrer" style={{ color: "var(--accent)", textDecoration: "underline" }}>
                {href}
              </a>
            </div>
          </div>
        ) : null}
      </div>

      {isFinding ? (
        <div style={{ borderTop: "1px dashed var(--line)", paddingTop: 11, display: "grid", gap: 9, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ fontWeight: 650, fontSize: 12.5 }}>漏洞 #{target ?? "?"}</span>
            {f?.severity ? (
              <span className="chip" style={{ fontSize: 11 }}>
                {SEV_LABEL[sev] || sev || "等级未知"}
              </span>
            ) : null}
            {f?.verify_state ? (
              <span className={`chip ${findingVerifyChipClass(f)}`} style={{ fontSize: 11 }}>
                {findingVerifyLabel(f)}
              </span>
            ) : null}
            {loading ? (
              <span className="muted" style={{ fontSize: 11.5 }}>
                读取漏洞详情…
              </span>
            ) : null}
          </div>
          {err ? (
            <div className="muted" style={{ fontSize: 11.5 }}>
              读取漏洞摘要失败：{err}（引用本身仍可查看）
            </div>
          ) : null}
          {f ? (
            <>
              <div style={{ fontWeight: 600, fontSize: 13, lineHeight: 1.5, overflowWrap: "anywhere" }}>{f.title || "（无标题）"}</div>
              {f.evidence ? (
                <div style={{ display: "grid", gap: 4 }}>
                  <div style={KEY_STYLE}>证据</div>
                  <pre style={PRE_STYLE}>{String(f.evidence)}</pre>
                </div>
              ) : null}
              {f.repro ? (
                <div style={{ display: "grid", gap: 4 }}>
                  <div style={KEY_STYLE}>复现步骤</div>
                  <pre style={PRE_STYLE}>{String(f.repro)}</pre>
                </div>
              ) : null}
              {!compact && f.report ? (
                <div style={{ display: "grid", gap: 4 }}>
                  <div style={KEY_STYLE}>说明 / 修复建议</div>
                  <pre style={PRE_STYLE}>{String(f.report)}</pre>
                </div>
              ) : null}
            </>
          ) : null}
          {internalHref ? (
            <div>
              <a href={internalHref} style={{ fontSize: 12, color: "var(--accent)", textDecoration: "underline" }} title="在任务详情里查看该漏洞（发现 tab）">
                打开任务详情查看证据与原始数据包 →
              </a>
            </div>
          ) : null}
        </div>
      ) : internalHref ? (
        <div>
          <a href={internalHref} style={{ fontSize: 12, color: "var(--accent)", textDecoration: "underline" }}>
            打开任务详情 →
          </a>
        </div>
      ) : null}
    </div>
  );
}
