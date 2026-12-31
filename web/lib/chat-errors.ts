/**
 * Chat v2 的错误模型：REST / SSE 统一抛 ApiError（含 status 与 detail）。
 * 零依赖、可在 Node 下单独测试。
 */

export interface ApiErrorOptions {
  code?: string;
  retryable?: boolean;
  body?: unknown;
  cause?: unknown;
}

export class ApiError extends Error {
  /** HTTP 状态码；0 表示网络层/连接失败。 */
  readonly status: number;
  /** 面向用户的错误说明（后端 error/detail 或兜底文本）。 */
  readonly detail: string;
  readonly code?: string;
  readonly retryable: boolean;
  readonly body?: unknown;

  constructor(status: number, detail: string, opts: ApiErrorOptions = {}) {
    super(detail || "请求失败");
    this.name = "ApiError";
    // 兼容 ES5 目标下的 instanceof（本项目 target 为 ES2022，保留无害）。
    Object.setPrototypeOf(this, ApiError.prototype);
    this.status = Number.isFinite(status) ? status : 0;
    this.detail = detail || "请求失败";
    this.code = opts.code;
    this.retryable = opts.retryable ?? false;
    this.body = opts.body;
    if (opts.cause !== undefined) (this as { cause?: unknown }).cause = opts.cause;
  }
}

/** 跨 realm / 序列化后仍能识别的 ApiError 判定。 */
export function isApiError(e: unknown): e is ApiError {
  if (!e || typeof e !== "object") return false;
  if (e instanceof ApiError) return true;
  const o = e as { name?: unknown; status?: unknown; detail?: unknown };
  return o.name === "ApiError" && typeof o.status === "number" && typeof o.detail === "string";
}

export function isAbortError(e: unknown): boolean {
  if (!e) return false;
  if (typeof DOMException !== "undefined" && e instanceof DOMException && e.name === "AbortError") return true;
  return (e as { name?: string }).name === "AbortError";
}

export function abortError(message = "请求已取消"): Error {
  try {
    if (typeof DOMException !== "undefined") return new DOMException(message, "AbortError");
  } catch {
    /* ignore */
  }
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

/** 从后端常见的错误信封里提取可读 detail（FastAPI / 自研 API 都兼容）。 */
export function extractErrorDetail(data: unknown, fallback = ""): string {
  if (typeof data === "string") {
    const s = data.trim();
    if (s) return s.slice(0, 600);
  }
  if (data && typeof data === "object") {
    const d = data as Record<string, unknown>;
    for (const key of ["detail", "error", "message", "msg"]) {
      const v = d[key];
      if (typeof v === "string" && v.trim()) return v.trim().slice(0, 600);
      if (Array.isArray(v)) {
        // FastAPI 422: [{loc:[...], msg:"...", type:"..."}]
        const parts = v
          .map((item) => {
            if (item && typeof item === "object") {
              const o = item as Record<string, unknown>;
              const loc = Array.isArray(o.loc) ? o.loc.join(".") : "";
              const msg = o.msg ?? o.message;
              if (typeof msg === "string") return loc ? `${loc}: ${msg}` : msg;
              try {
                return JSON.stringify(item);
              } catch {
                return "";
              }
            }
            return String(item ?? "");
          })
          .filter(Boolean);
        if (parts.length) return parts.join("; ").slice(0, 600);
      }
      if (v && typeof v === "object") {
        try {
          return JSON.stringify(v).slice(0, 600);
        } catch {
          /* ignore */
        }
      }
    }
  }
  return (fallback || "请求失败").slice(0, 600);
}

/** 由 HTTP 状态 + 响应体构造 ApiError；自动识别 retryable / code。 */
export function apiErrorFromBody(
  status: number,
  data: unknown,
  fallback = "",
  rawText = "",
): ApiError {
  const cleanRaw = typeof rawText === "string" ? rawText.trim().slice(0, 300) : "";
  const detail = extractErrorDetail(data, fallback || cleanRaw || `请求失败（HTTP ${status}）`);
  let retryable: boolean | undefined;
  let code: string | undefined;
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const d = data as Record<string, unknown>;
    if (typeof d.retryable === "boolean") retryable = d.retryable;
    if (typeof d.code === "string") code = d.code;
  }
  return new ApiError(status, detail, {
    code,
    retryable: retryable ?? (status === 0 || status === 408 || status === 425 || status === 429 || status >= 500),
    body: data,
  });
}

/** 任意错误 → 可展示文本（优先 ApiError.detail）。 */
export function errorText(e: unknown, fallback = "请求失败"): string {
  if (e instanceof ApiError) return e.detail || e.message || fallback;
  if (isApiError(e)) return e.detail || fallback;
  if (e && typeof e === "object") {
    const o = e as Record<string, unknown>;
    if (typeof o.detail === "string" && o.detail) return o.detail;
    if (typeof o.message === "string" && o.message) return o.message;
  }
  if (typeof e === "string" && e.trim()) return e;
  return fallback;
}
