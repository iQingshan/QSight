"use client";

import { Icon } from "@/components/ui";
import type { SettingsSaveResult } from "@/lib/settings-api";
import { changedInfo } from "./settings-draft";

export interface SaveOutcome {
  kind: "save" | "reset";
  result: SettingsSaveResult;
  /** 本次实际提交的 key（values 的 key + reset 的 key）。 */
  sent: string[];
  /** 保存已生效但重新读取 schema 失败：页面值可能滞后。 */
  stale?: boolean;
  at: number;
}

/** 去掉 skipped 里“没变化”的噪音：只关心本次真正提交却未被应用的 key。 */
export function relevantSkipped(result: SettingsSaveResult, sent: string[]): string[] {
  const sentSet = new Set(sent);
  if (sentSet.size === 0) return result.skipped;
  // 后端可能把未变化 / 空 secret 也列进 skipped；只提示本次真正提交过的 key。
  return result.skipped.filter((k) => sentSet.has(k));
}

/** toast 用的一句话摘要。 */
export function summarizeSaveResult(result: SettingsSaveResult, sent: string[] = []): string {
  const parts: string[] = [];
  if (result.hot.length) parts.push(`立即生效 ${result.hot.length} 项`);
  if (result.new_task.length) parts.push(`新任务生效 ${result.new_task.length} 项`);
  if (result.restart_required.length) parts.push(`需重启 ${result.restart_required.length} 项`);
  if (result.persisted.length) parts.push(`写入 .env ${result.persisted.length} 项`);
  const skipped = relevantSkipped(result, sent);
  if (skipped.length) parts.push(`未应用 ${skipped.length} 项`);
  return parts.length ? `已保存：${parts.join(" · ")}` : "已保存";
}

/**
 * 保存结果：显式拆分“立即生效 / 新任务生效 / 需重启 / 写入 .env”，
 * 并把本次提交但被 skipped 的 key 标出来（这些字段的草稿会保留）。
 */
export function SaveOutcomeView({ outcome, labelFor }: {
  outcome: SaveOutcome;
  labelFor: (key: string) => string;
}) {
  const r = outcome.result;
  const skipped = relevantSkipped(r, outcome.sent);
  const appliedSet = new Set<string>([...r.hot, ...r.new_task, ...r.restart_required]);
  const appliedCount = appliedSet.size;
  const ch = changedInfo(r.changed);
  const time = new Date(outcome.at).toLocaleTimeString("zh-CN", { hour12: false });

  const buckets: { key: string; label: string; cls: string; keys: string[]; hint: string }[] = [
    { key: "hot", label: "立即生效", cls: "chip chip-ok", keys: r.hot, hint: "" },
    { key: "new_task", label: "新任务生效", cls: "chip chip-warn", keys: r.new_task, hint: "仅对之后新建的任务生效" },
    { key: "restart", label: "需重启", cls: "chip chip-bad", keys: r.restart_required, hint: "重启后端进程后生效" },
    { key: "persisted", label: "写入 .env", cls: "chip chip-muted", keys: r.persisted, hint: "" },
  ].filter((b) => b.keys.length > 0);

  const title = outcome.kind === "reset" ? "已恢复默认" : "保存成功";
  const warning = skipped.length > 0 || Boolean(outcome.stale);

  return (
    <div style={{
      border: `1px solid ${warning ? "var(--warn)" : "var(--line)"}`,
      borderRadius: 10, padding: "10px 12px", background: "var(--surface-2)", marginBottom: 10,
    }}>
      <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
        <div className="row wrap" style={{ gap: 6 }}>
          <span style={{ color: "var(--ok)", display: "inline-flex" }}><Icon name="check" size={15} /></span>
          <strong style={{ fontSize: 13 }}>{title}</strong>
          {appliedCount > 0 ? (
            <span className="muted" style={{ fontSize: 12 }}>· 生效 {appliedCount} 项</span>
          ) : (
            <span className="muted" style={{ fontSize: 12 }}>· 已提交 {outcome.sent.length} 项</span>
          )}
        </div>
        <span className="muted" style={{ fontSize: 11 }}>完成时间 {time}</span>
      </div>

      {buckets.length > 0 ? (
        <div style={{ display: "grid", gap: 6, marginTop: 8 }}>
          {buckets.map((b) => (
            <div key={b.key} className="row" style={{ alignItems: "flex-start", gap: 8 }}>
              <span className={b.cls} style={{ flex: "0 0 auto" }}>{b.label} · {b.keys.length}</span>
              <span style={{ fontSize: 12, color: "var(--text-2)", lineHeight: 1.75, minWidth: 0, wordBreak: "break-word" }}>
                {b.keys.map((k) => (
                  <span key={k} title={k} style={{ marginRight: 8, display: "inline-block" }}>{labelFor(k)}</span>
                ))}
                {b.hint ? <span className="muted" style={{ fontSize: 11 }}>（{b.hint}）</span> : null}
              </span>
            </div>
          ))}
        </div>
      ) : (
        <div className="muted" style={{ fontSize: 12, marginTop: 6, lineHeight: 1.65 }}>
          {ch.flag === false
            ? "服务端未检测到配置变化（值可能本来就是默认值）。"
            : ch.keys.length > 0
              ? `已变更：${ch.keys.map(labelFor).join("、")}（服务端未返回生效范围明细）。`
              : "已提交（服务端未返回生效范围明细）。"}
        </div>
      )}

      {skipped.length > 0 ? (
        <div style={{
          marginTop: 8, padding: "7px 9px", borderRadius: 8,
          background: "var(--warn-soft)", border: "1px solid var(--line)",
          fontSize: 11.5, lineHeight: 1.65, color: "var(--text-2)",
        }}>
          <strong style={{ color: "var(--text)" }}>未应用（{skipped.length} 项）：</strong>
          {skipped.map((k) => (
            <span key={k} title={k} style={{ marginRight: 8 }}>{labelFor(k)}</span>
          ))}
          <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
            这些字段的草稿已保留，可修正后重新保存。
          </div>
        </div>
      ) : null}

      {outcome.stale ? (
        <div style={{
          marginTop: 8, padding: "7px 9px", borderRadius: 8,
          background: "var(--warn-soft)", border: "1px solid var(--line)",
          fontSize: 11.5, lineHeight: 1.65, color: "var(--text-2)",
        }}>
          保存已生效，但重新读取配置失败，页面显示可能不是最新值；请刷新页面确认。
        </div>
      ) : null}
    </div>
  );
}
