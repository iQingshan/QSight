"use client";

import type { CSSProperties, ReactNode } from "react";
import { Toggle } from "@/components/ui";
import type { SettingsEffect, SettingsField, SettingsSource } from "@/lib/settings-api";
import {
  formatDefault,
  rangeText,
  type DraftValue,
} from "./settings-draft";

const SOURCE_META: Record<SettingsSource, { label: string; cls: string; title: string; style?: CSSProperties }> = {
  default: { label: "默认", cls: "chip chip-muted", title: "当前值来自 schema 默认值" },
  env: { label: "环境变量", cls: "chip chip-warn", title: "当前值来自环境变量 / .env（reset 会删除 .env 中对应的 QS_* 行）" },
  db: { label: "数据库", cls: "chip chip-ok", title: "当前值来自数据库中的持久化设置（reset 不会清除数据库覆盖）" },
  runtime: {
    label: "本进程", cls: "chip",
    title: "当前值来自本进程内的热更新（reset 会清除本进程覆盖）",
    style: { borderColor: "var(--accent)", color: "var(--accent)" },
  },
};

const EFFECT_META: Record<SettingsEffect, { label: string; cls: string; title: string }> = {
  hot: { label: "立即生效", cls: "chip chip-ok", title: "保存后热加载，无需重启" },
  new_task: { label: "新任务生效", cls: "chip chip-warn", title: "只对保存后新建的任务生效，已有任务不回溯" },
  restart: { label: "需重启", cls: "chip chip-bad", title: "保存后需要重启后端进程才生效" },
};

export interface SettingsFieldRowProps {
  field: SettingsField;
  /** 草稿值：数字/文本为字符串，bool 为 boolean；secret 初始恒为 ""。 */
  value: DraftValue;
  dirty: boolean;
  error?: string;
  saving?: boolean;
  /** 简洁模式：只保留 label、单行说明、控件和已修改/错误；来源/范围/生效说明留给完整模式。 */
  compact?: boolean;
  onChange: (key: string, value: DraftValue) => void;
  /** 仅密钥字段：已配置时可“恢复默认”（提交 reset 清除已配置的密钥）。 */
  onReset?: (field: SettingsField) => void;
}

/**
 * 单个 schema 字段行：左边 label / 徽标 / description / key / 默认值，
 * 右边按 type 渲染 number / select / toggle / text / url / password。
 * 密钥字段永远不接收服务端真实值，placeholder 只提示“已配置/未配置”。
 */
export function SettingsFieldRow({
  field, value, dirty, error, saving = false, compact = false, onChange, onReset,
}: SettingsFieldRowProps) {
  const src = SOURCE_META[field.source] ?? SOURCE_META.default;
  const eff = EFFECT_META[field.effect] ?? EFFECT_META.hot;
  const range = rangeText(field);
  const errorId = `settings-field-error-${field.key}`;
  const commonAria = {
    "aria-label": field.label,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": error ? errorId : undefined,
  } as const;

  let control: ReactNode;
  if (field.type === "bool") {
    const on = typeof value === "boolean" ? value : Boolean(value);
    control = (
      <div className="u-align-self-flex-start"
        style={{ pointerEvents: saving ? "none" : undefined, opacity: saving ? 0.65 : 1 }}
        aria-disabled={saving || undefined}
      >
        <Toggle on={on} onChange={(v) => onChange(field.key, v)} label={on ? "已开启" : "已关闭"} />
      </div>
    );
  } else if (field.secret) {
    // secret：type=password；已配置时留空表示“不修改”，空值绝不提交。
    const text = typeof value === "string" ? value : "";
    control = (
      <>
        <input
          {...commonAria}
          type="password"
          value={text}
          placeholder={field.configured ? "已配置，留空不修改" : "未配置"}
          autoComplete="new-password"
          autoCapitalize="off"
          spellCheck={false}
          disabled={saving}
          onChange={(e) => onChange(field.key, e.target.value)}
          data-setting-control={field.key}
        />
        {field.configured && onReset ? (
          <button
            type="button"
            className="button ghost u-align-self-flex-start text-sm u-padding-4px-8px"
            disabled={saving}
            onClick={() => onReset(field)}
            title="恢复默认：提交 reset 清除已配置的密钥（删除 .env 中对应项；若进程环境变量仍提供该值则继续生效）"

          >
            恢复默认
          </button>
        ) : null}
      </>
    );
  } else if (field.type === "int" || field.type === "float") {
    const text = typeof value === "string" ? value : "";
    control = (
      <div className="row u-gap-6px items-center u-width-100" >
        <input className="u-flex-1-1-auto u-min-width-0px u-width-auto"
          {...commonAria}
          type="number"
          value={text}
          inputMode={field.type === "int" ? "numeric" : "decimal"}
          min={field.min}
          max={field.max}
          step={field.step ?? (field.type === "int" ? 1 : "any")}
          placeholder={field.type === "int" ? "整数" : "数值"}
          disabled={saving}
          onChange={(e) => onChange(field.key, e.target.value)}

          data-setting-control={field.key}
        />
        {field.unit ? (
          <span className="muted text-sm nowrap u-flex-0-0-auto" >{field.unit}</span>
        ) : null}
      </div>
    );
  } else if (field.type === "enum" && field.options.length > 0) {
    const text = typeof value === "string" ? value : "";
    const known = field.options.some((o) => o.value === text);
    control = (
      <select
        {...commonAria}
        value={text}
        disabled={saving}
        onChange={(e) => onChange(field.key, e.target.value)}
        data-setting-control={field.key}
      >
        {!known ? <option value={text}>{text === "" ? "（未设置）" : text}</option> : null}
        {field.options.map((o) => (
          <option key={o.value} value={o.value}>{o.label}</option>
        ))}
      </select>
    );
  } else {
    // string / url / 没有 options 的 enum 都落到文本框
    const text = typeof value === "string" ? value : "";
    const isUrl = field.type === "url";
    control = (
      <input
        {...commonAria}
        type={isUrl ? "url" : "text"}
        value={text}
        inputMode={isUrl ? "url" : undefined}
        autoComplete="off"
        spellCheck={isUrl ? false : undefined}
        disabled={saving}
        onChange={(e) => onChange(field.key, e.target.value)}
        style={isUrl ? { fontFamily: "var(--mono)", fontSize: "var(--fs-base)" } : undefined}
        data-setting-control={field.key}
      />
    );
  }

  return (
    <div
      className="row-line items-start flex-wrap"
      id={`settings-field-${field.key}`}
      data-setting-key={field.key}
      style={{ gap: compact ? "6px 14px" : "10px 16px", padding: compact ? "7px 0" : undefined, ...(error ? {
          background: "var(--bad-soft)",
          borderBottomColor: "transparent",
          borderRadius: 10,
          padding: "10px 10px",
        } : null) }}
    >
      <div className="u-flex-1-1-300px u-min-width-0px" >
        <div className="row wrap u-gap-5px items-center" >
          <span className="text-base u-font-weight-550" >{field.label}</span>
          {!compact ? (
            <>
              <span className={src.cls} style={src.style} title={src.title}>{src.label}</span>
              <span className={eff.cls} title={field.effect_note || eff.title}>{eff.label}</span>
              {field.secret ? (
                <span className={`chip ${field.configured ? "chip-ok" : "chip-muted"}`}>
                  {field.configured ? "已配置" : "未配置"}
                </span>
              ) : null}
              {field.confirm ? (
                <span className="chip chip-warn" title="变更保存前会二次确认，并列出 old → new">变更需确认</span>
              ) : null}
            </>
          ) : null}
          {dirty ? <span className="chip chip-warn">已修改</span> : null}
        </div>

        {field.description ? (
          <div
            className="muted"
            title={compact ? field.description : undefined}
            style={compact ? {
              fontSize: "var(--fs-sm)", marginTop: 3, lineHeight: 1.55,
              whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
            } : {
              fontSize: "var(--fs-sm)", marginTop: 4, lineHeight: 1.65,
              whiteSpace: "pre-wrap", wordBreak: "break-word",
            }}
          >
            {field.description}
          </div>
        ) : null}

        {!compact ? (
          <>
            <div className="muted text-xs u-margin-top-4px flex flex-wrap u-gap-2px-10px items-center u-line-height-1-6" >
              <span className="mono text-xs" >{field.key}</span>
              <span>当前默认值：{formatDefault(field)}</span>
              {range ? <span>允许范围：{range}</span> : null}
              {field.unit ? <span>单位：{field.unit}</span> : null}
            </div>

            {field.effect_note ? (
              <div className="muted text-xs u-margin-top-3px u-line-height-1-6 text-dim" >
                生效说明：{field.effect_note}
              </div>
            ) : null}
          </>
        ) : null}

        {error ? (
          <div className="text-bad text-sm u-margin-top-5px u-font-weight-550 u-line-height-1-55 u-word-break-break-word"
            id={errorId}
            role="alert"

          >
            {error}
          </div>
        ) : null}
      </div>

      <div className="u-flex-0-1-260px u-min-width-190px u-max-width-100 flex flex-col u-gap-6px" >
        {control}
      </div>
    </div>
  );
}
