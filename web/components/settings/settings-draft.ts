/**
 * 设置草稿的纯函数层（不碰 React / DOM，方便单独推理与复用）。
 *
 * 约定：
 *  - 数字字段在 draft 里始终是字符串（"0" / "1.5" / ""），保存时才转 number；
 *    空字符串是“无效输入”，绝不悄悄转成 0。
 *  - bool 在 draft 里是 boolean；其它类型是 string。
 *  - secret 字段的 draft 恒从 "" 开始；baseline 对 secret 也只占位 ""，
 *    真实密钥从不进入前端状态（只需要 configured 标记）。
 */
import type { SettingsField } from "@/lib/settings-api";

export type DraftValue = string | boolean;
export type DraftMap = Record<string, DraftValue>;

export interface ChangeItem {
  key: string;
  label: string;
  oldText: string;
  newText: string;
}

export interface CoerceResult {
  ok: boolean;
  value?: unknown;
  error?: string;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function rawToString(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

export function asBool(v: unknown): boolean {
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  if (typeof v === "string") {
    const s = v.trim().toLowerCase();
    return s === "1" || s === "true" || s === "yes" || s === "on";
  }
  return Boolean(v);
}

export function isNumericField(field: Pick<SettingsField, "type">): boolean {
  return field.type === "int" || field.type === "float";
}

/** 把任意服务端值转成 draft 值（secret 恒为 ""）。 */
export function draftFromValue(field: SettingsField, value: unknown): DraftValue {
  if (field.secret) return "";
  if (field.type === "bool") return asBool(value);
  return rawToString(value);
}

/** 基于服务端当前值（schema field.value）生成初始 draft。 */
export function draftFromField(field: SettingsField): DraftValue {
  return draftFromValue(field, field.value);
}

export function draftFromFields(fields: SettingsField[]): DraftMap {
  const out: DraftMap = {};
  for (const f of fields) out[f.key] = draftFromField(f);
  return out;
}

/** 基于 baseline（服务端当前值）生成 draft —— “放弃修改”用。 */
export function draftFromBaseline(fields: SettingsField[], baseline: Record<string, unknown>): DraftMap {
  const out: DraftMap = {};
  for (const f of fields) out[f.key] = draftFromValue(f, baseline[f.key]);
  return out;
}

export function getDraftValue(field: SettingsField, draft: DraftMap): DraftValue {
  const cur = draft[field.key];
  if (cur !== undefined) return cur;
  return field.type === "bool" ? false : "";
}

/** 字段是否存在未保存修改（与 baseline 比较；数字按数值比较，避免 "1" vs "1.0" 误报）。 */
export function isFieldDirty(field: SettingsField, baselineValue: unknown, draftValue: DraftValue): boolean {
  if (field.secret) {
    // secret 无法与已配置的真实值比较：只要用户输入了非空内容就视为待写入。
    return typeof draftValue === "string" ? draftValue.length > 0 : false;
  }
  if (field.type === "bool") {
    return asBool(draftValue) !== asBool(baselineValue);
  }
  const baseStr = rawToString(baselineValue);
  const draftStr = typeof draftValue === "string" ? draftValue : String(draftValue);
  if (field.type === "int" || field.type === "float") {
    const draftTrim = draftStr.trim();
    if (draftTrim === "") return baseStr.trim() !== "";
    if (baseStr.trim() === "") return true;
    const b = Number(baseStr);
    const d = Number(draftTrim);
    if (!Number.isFinite(b) || !Number.isFinite(d)) return true;
    return d !== b;
  }
  if (field.type === "url") {
    // URL 会 trim 后再提交，比较时也忽略首尾空白（只敲了空格不算修改）。
    return draftStr.trim() !== baseStr.trim();
  }
  return draftStr !== baseStr;
}

/**
 * 把 draft 转成提交值并做客户端校验。
 *  - 数字：空串 / 非数字 / 非整数(int) / 越界都在这里拦下，避免把空值当 0 发给后端；
 *  - 枚举：有 options 时必须是其一；
 *  - URL：trim 后提交（空串允许，交给后端决定是否合法；不改其它字符串的空白）。
 */
export function coerceDraft(field: SettingsField, draftValue: DraftValue): CoerceResult {
  if (field.type === "bool") return { ok: true, value: asBool(draftValue) };
  const s = typeof draftValue === "string" ? draftValue : String(draftValue);

  if (field.type === "int" || field.type === "float") {
    const t = s.trim();
    if (t === "") {
      return { ok: false, error: "不能为空：请输入数字（留空不会按 0 保存）" };
    }
    if (!/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(t)) {
      return { ok: false, error: "请输入有效数字" };
    }
    const n = Number(t);
    if (!Number.isFinite(n)) return { ok: false, error: "请输入有效数字" };
    if (field.type === "int" && !Number.isInteger(n)) {
      return { ok: false, error: "请输入整数" };
    }
    const unit = field.unit ? ` ${field.unit}` : "";
    if (typeof field.min === "number" && n < field.min) {
      return { ok: false, error: `不能小于 ${field.min}${unit}` };
    }
    if (typeof field.max === "number" && n > field.max) {
      return { ok: false, error: `不能大于 ${field.max}${unit}` };
    }
    return { ok: true, value: n };
  }

  if (field.secret) {
    // 密钥不做 trim / 格式推断，用户输入什么就提交什么。
    return { ok: true, value: s };
  }

  if (field.type === "enum" && field.options.length > 0) {
    if (!field.options.some((o) => o.value === s)) {
      return { ok: false, error: "请选择有效选项" };
    }
    return { ok: true, value: s };
  }

  if (field.type === "url") {
    return { ok: true, value: s.trim() };
  }

  return { ok: true, value: s };
}

/** 默认值展示文案（secret 永不展示真实默认值）。 */
export function formatDefault(field: SettingsField): string {
  if (field.secret) return "（密钥不展示）";
  if (field.type === "bool") return asBool(field.default) ? "开启" : "关闭";
  const s = rawToString(field.default);
  if (field.type === "enum") {
    const opt = field.options.find((o) => o.value === s);
    return (opt ? opt.label : s) || "（空）";
  }
  if (s === "") return "（空）";
  return field.unit ? `${s} ${field.unit}` : s;
}

/** 值展示文案（用于 old → new 确认 / 保存结果；secret 请用 describeChange）。 */
export function formatValue(field: SettingsField, value: unknown): string {
  if (field.secret) return "（隐藏）";
  if (field.type === "bool") return asBool(value) ? "开启" : "关闭";
  const s = rawToString(value);
  if (field.type === "enum") {
    const opt = field.options.find((o) => o.value === s);
    return (opt ? opt.label : s) || "（空）";
  }
  if (s === "") return "（空）";
  return field.unit ? `${s} ${field.unit}` : s;
}

/** 数值范围提示（无 min/max 时返回空串）。 */
export function rangeText(field: SettingsField): string {
  if (field.type !== "int" && field.type !== "float") return "";
  if (typeof field.min !== "number" && typeof field.max !== "number") return "";
  const min = typeof field.min === "number" ? String(field.min) : "不限";
  const max = typeof field.max === "number" ? String(field.max) : "不限";
  return `${min} ~ ${max}`;
}

/** 危险字段二次确认：old → new（secret 只显示是否已配置，不显示真值）。 */
export function describeChange(field: SettingsField, oldValue: unknown, newValue: unknown): ChangeItem {
  const oldText = field.secret
    ? (field.configured ? "已配置（隐藏）" : "未配置")
    : formatValue(field, oldValue);
  const newText = field.secret ? "写入新值（隐藏，不回显）" : formatValue(field, newValue);
  return { key: field.key, label: field.label, oldText, newText };
}

/** 恢复默认确认：当前服务端值 → 默认值。 */
export function describeReset(field: SettingsField, oldValue: unknown): ChangeItem {
  const oldText = field.secret
    ? (field.configured ? "已配置（隐藏）" : "未配置")
    : formatValue(field, oldValue);
  const newText = field.secret ? "恢复默认（隐藏）" : `默认值：${formatDefault(field)}`;
  return { key: field.key, label: field.label, oldText, newText };
}

/**
 * 解析保存响应里的 changed（后端 task-9 实现为 dict{key:{old,new}}；
 * 也兼容 bool / 数字 / key 数组），仅用于展示兜底。
 */
export function changedInfo(changed: unknown): { keys: string[]; flag: boolean | null } {
  if (typeof changed === "boolean") return { keys: [], flag: changed };
  if (typeof changed === "number") return { keys: [], flag: changed > 0 };
  if (Array.isArray(changed)) {
    const keys: string[] = [];
    for (const item of changed) {
      if (typeof item === "string" && item) keys.push(item);
      else if (isRecord(item)) {
        const k = item.key ?? item.name ?? item.field;
        if (typeof k === "string" && k) keys.push(k);
      }
    }
    return { keys, flag: keys.length > 0 };
  }
  if (isRecord(changed)) {
    const keys = Object.keys(changed);
    return { keys, flag: keys.length > 0 };
  }
  return { keys: [], flag: null };
}
