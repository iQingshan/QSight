"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { api } from "@/lib/api";
import type {
  Approval, AutonomyStandingGrant, AutonomyStatusResponse, SafetyEvent, SafetyGrantRequest, SafetyStatus, Task,
} from "@/lib/types";
import {
  Card, Empty, Field, Icon, KV, StatusPill, TASK_STATUS_LABEL,
  absTime, parseTime, relTime, useToast,
} from "@/components/ui";
import { useGlobalActivity } from "@/lib/useGlobalActivity";

type Tab = "pending" | "history" | "safety";

type GrantForm = {
  tool: string;
  action: string;
  target: string;
  method: string;
  object_ids: string;
  max_actions: string;
  ttl_s: string;
  allow_mass: boolean;
  note: string;
};

type ConfirmGrant = { body: SafetyGrantRequest; warnings: string[] };

const EMPTY_GRANT_FORM: GrantForm = {
  tool: "", action: "", target: "", method: "", object_ids: "",
  max_actions: "1", ttl_s: "600", allow_mass: false, note: "",
};

/** standing grant 表单（与单次授权表单同字段，但作用于自治预授权清单）。 */
function standingToForm(g: AutonomyStandingGrant): GrantForm {
  return {
    tool: g.tool || "",
    action: g.action || "",
    target: g.target || "",
    method: g.method || "",
    object_ids: (g.object_ids || []).join(", "),
    max_actions: String(g.max_actions ?? 1),
    ttl_s: String(g.ttl_s ?? 600),
    allow_mass: !!g.allow_mass,
    note: g.note || "",
  };
}

/** 只把 API 接受的字段回传（profile 里的 id 等字段不透传）。 */
function grantForApi(g: AutonomyStandingGrant): AutonomyStandingGrant {
  return {
    tool: g.tool,
    action: g.action,
    target: g.target,
    method: g.method || "",
    object_ids: g.object_ids || [],
    max_actions: Number(g.max_actions ?? 1),
    ttl_s: Number(g.ttl_s ?? 600),
    allow_mass: !!g.allow_mass,
    note: g.note || "",
  };
}

/** 前端与核心层 _clean_grant 对齐的校验；最终仍由服务端强制校验。 */
function formToStandingGrant(form: GrantForm, mode: string): { grant?: AutonomyStandingGrant; error?: string } {
  const tool = form.tool.trim();
  const action = form.action.trim();
  const target = form.target.trim();
  if (!tool || tool === "*") return { error: "工具必填，且不能用 * 通配（必须指定明确工具名）" };
  if (!action || action === "*") return { error: "动作必填，且不能用 * 通配（必须指定明确 action）" };
  if (!target || target === "*") return { error: "目标必填，且不能用 * 通配（必须指定明确 target）" };
  const objectIds = parseObjectIds(form.object_ids);
  if (objectIds.length > 60) return { error: "对象 ID 最多 60 个" };
  const maxActions = Number(form.max_actions);
  const ttlS = Number(form.ttl_s);
  if (!Number.isInteger(maxActions) || maxActions < 1 || maxActions > 200) {
    return { error: "最大动作数必须是 1–200 的整数" };
  }
  if (!Number.isInteger(ttlS) || ttlS < 1 || ttlS > 86400) {
    return { error: "有效期必须是 1–86400 的整数秒" };
  }
  if (mode === "bounded" && maxActions > 20) {
    return { error: "bounded 模式单条 standing grant 最多 20 个动作；需要更大额度请用 delegated" };
  }
  if (mode === "bounded" && ttlS > 3600) {
    return { error: "bounded 模式单条 TTL 最多 3600 秒；需要更长有效期请用 delegated" };
  }
  if (form.allow_mass && objectIds.length === 0) {
    return { error: "勾选批量 allow_mass 时必须列 object_ids（禁止无限批量）" };
  }
  return {
    grant: {
      tool,
      action,
      target,
      method: form.method.trim().toUpperCase(),
      object_ids: objectIds,
      max_actions: maxActions,
      ttl_s: ttlS,
      allow_mass: form.allow_mass,
      note: form.note.trim().slice(0, 200),
    },
  };
}

const AUTONOMY_MODES: { key: string; label: string; hint: string }[] = [
  { key: "observe", label: "只读观察", hint: "拒绝一切状态变更，只允许侦察与取证" },
  { key: "guarded", label: "默认受护", hint: "只读/可逆自动；破坏性/批量需显式 grant" },
  { key: "bounded", label: "预授权", hint: "在 standing grants 范围内自主推进，超范围需申请" },
  { key: "delegated", label: "委托推进", hint: "standing grants 内自主走利用链；越界仍受围栏" },
];

const CHECKBOX_STYLE: CSSProperties = {
  width: 15, height: 15, minWidth: 15, padding: 0, margin: 0,
  accentColor: "var(--accent)", cursor: "pointer", flex: "0 0 auto",
};

/** 安全围栏事件 effect → 中文标签（对应 safety_fence._EFFECT_LABEL）。 */
const SAFETY_EFFECT_LABEL: Record<string, string> = {
  allow: "允许",
  disabled: "围栏关闭",
  approved: "已按授权放行",
  canary: "单对象 canary 放行",
  approval_required: "需要显式范围审批",
  repeat_blocked: "重复破坏性动作已阻断",
  write_burst: "写入过密已阻断",
  write_loop: "同一目标写入循环已阻断",
  deny: "拒绝",
  grant: "操作员显式授权",
  revoke: "授权已撤销",
};

/** 与 safety_fence._BLOCK_EFFECTS 一致：这些 effect 计入 blocked_total。 */
const BLOCK_EFFECTS = ["approval_required", "deny", "repeat_blocked", "write_burst", "write_loop"];

/** 拦截消息里的审批 JSON 示例（仅结构示例；实际请照抄拦截消息，或用事件行的「填入授权表单」）。 */
const GRANT_EXAMPLES: { label: string; form: GrantForm }[] = [
  {
    label: "单对象 HTTP 删除",
    form: {
      tool: "http_request", action: "http_delete",
      target: "DELETE http://target.example/api/users/123", method: "DELETE",
      object_ids: "123", max_actions: "1", ttl_s: "600", allow_mass: false,
      note: "single canary (scoped)",
    },
  },
  {
    label: "批量 allow_mass",
    form: {
      tool: "http_request", action: "mass_write",
      target: "DELETE http://target.example/api/users", method: "DELETE",
      object_ids: "", max_actions: "10", ttl_s: "300", allow_mass: true,
      note: "scoped batch approval",
    },
  },
  {
    label: "bash 单动作",
    form: {
      tool: "bash", action: "bash_destructive",
      target: "bash:<hash>", method: "bash",
      object_ids: "", max_actions: "1", ttl_s: "600", allow_mass: false,
      note: "single canary (scoped)",
    },
  },
];

function errorText(e: unknown): string {
  if (e instanceof Error) return e.message || "请求失败";
  return String(e || "请求失败");
}

function toNum(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

/** 对象 ID：逗号 / 空格 / 中文逗号 / 分号分隔 → 去重后的字符串数组。 */
function parseObjectIds(raw: string): string[] {
  const out: string[] = [];
  for (const part of String(raw || "").split(/[\s,，;；]+/)) {
    const v = part.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

/** 授权到期剩余时间（仅展示；是否仍有效以服务端 active_grants 为准）。 */
function remainingText(iso?: string): string {
  const t = parseTime(iso);
  if (Number.isNaN(t)) return "";
  const left = Math.round((t - Date.now()) / 1000);
  if (left <= 0) return "即将到期";
  if (left < 60) return `剩余 ${left} 秒`;
  if (left < 3600) return `剩余 ${Math.floor(left / 60)} 分 ${left % 60} 秒`;
  return `剩余 ${Math.floor(left / 3600)} 小时 ${Math.floor((left % 3600) / 60)} 分`;
}

/** 事件 chip 色调。 */
function effectTone(effect?: string): string {
  if (!effect) return "";
  if (BLOCK_EFFECTS.includes(effect)) return "bad";
  if (["allow", "approved", "canary", "grant"].includes(effect)) return "ok";
  if (effect === "revoke") return "chip-warn";
  return "";
}

/** 客户端校验 + 组装 POST /api/tasks/{id}/safety/approve 的请求体（字段与后端 SafetyGrantRequest 一致）。 */
function buildGrant(form: GrantForm): { body: SafetyGrantRequest | null; error: string; warnings: string[] } {
  const tool = form.tool.trim();
  const action = form.action.trim();
  const target = form.target.trim();
  const method = form.method.trim();
  const note = form.note.trim();
  const missing: string[] = [];
  if (!tool) missing.push("工具（tool）");
  if (!action) missing.push("动作（action）");
  if (!target) missing.push("目标（target）");
  if (missing.length) return { body: null, error: `请填写必填项：${missing.join("、")}。`, warnings: [] };

  const maxRaw = form.max_actions.trim();
  const maxActions = Number(maxRaw);
  if (!maxRaw || !Number.isInteger(maxActions) || maxActions < 1 || maxActions > 200) {
    return { body: null, error: "最大动作数 max_actions 必须是 1–200 的整数。", warnings: [] };
  }
  const ttlRaw = form.ttl_s.trim();
  const ttl = Number(ttlRaw);
  if (!ttlRaw || !Number.isInteger(ttl) || ttl < 1 || ttl > 86400) {
    return { body: null, error: "有效期 ttl_s 必须是 1–86400 的整数（秒）。", warnings: [] };
  }
  if (note.length > 300) return { body: null, error: "备注最多 300 个字符。", warnings: [] };

  const objectIds = parseObjectIds(form.object_ids);
  if (objectIds.length > 60) {
    return { body: null, error: `对象 ID 最多 60 个（当前 ${objectIds.length} 个）。`, warnings: [] };
  }

  // 以下不是硬校验，而是范围/命中风险提醒：在确认面板里再次突出显示（由操作员最终确认）。
  const warnings: string[] = [];
  if (tool === "*" || action === "*" || target === "*") {
    const wild = [tool === "*" ? "tool" : "", action === "*" ? "action" : "", target === "*" ? "target" : ""].filter(Boolean);
    warnings.push(`${wild.join(" / ")} 使用了通配 *：授权范围会明显扩大；优先给出精确的 tool / action / target。`);
  }
  if (form.allow_mass) {
    warnings.push("已勾选 allow_mass：授权可覆盖批量/大规模动作；务必确认 max_actions ≥ 影响对象数，且 target 已收窄到授权范围。");
    if (maxActions < 2) {
      warnings.push("allow_mass 已勾选但 max_actions 仅为 1：批量动作通常影响多个对象（部分场景按默认 10 个估算），额度很可能不足；请按拦截消息中的审批建议设置。");
    }
    if (objectIds.length > 0) {
      warnings.push("同时填写了对象 ID：该批量授权只覆盖列出的对象（受影响对象必须是其子集）。");
    }
  } else if (objectIds.length === 0) {
    warnings.push("未填写对象 ID：单对象 canary 授权要求点名对象；仅无对象 ID 的动作（如部分 bash:<hash>）可留空。HTTP 写/删动作通常需照抄拦截消息 JSON 里的 object_ids，否则不会命中。");
  }

  return {
    body: {
      tool,
      action,
      target,
      method,
      object_ids: objectIds,
      max_actions: maxActions,
      ttl_s: ttl,
      allow_mass: form.allow_mass,
      granted_by: "operator",
      note,
    },
    error: "",
    warnings,
  };
}

export default function Approvals() {
  const [tab, setTab] = useState<Tab>("pending");
  const [pending, setPending] = useState<Approval[]>([]);
  const [history, setHistory] = useState<Approval[]>([]);
  const [err, setErr] = useState("");
  const { push } = useToast();

  /* ---- 任务选择（/api/tasks?limit=200&brief=1） ---- */
  const [tasks, setTasks] = useState<Task[]>([]);
  const [tasksTotal, setTasksTotal] = useState(0);
  const [tasksLoading, setTasksLoading] = useState(false);
  const [tasksErr, setTasksErr] = useState("");
  const [taskId, setTaskId] = useState("");
  const autoPickedRef = useRef(false);

  /* ---- 安全围栏状态（GET /api/tasks/{id}/safety） ---- */
  const [safety, setSafety] = useState<SafetyStatus | null>(null);
  const [safetyLoading, setSafetyLoading] = useState(false);
  const [safetyErr, setSafetyErr] = useState("");
  const safetyReqRef = useRef(0);

  /* ---- 新建授权表单 ---- */
  const [grantForm, setGrantForm] = useState<GrantForm>(EMPTY_GRANT_FORM);
  const [confirm, setConfirm] = useState<ConfirmGrant | null>(null);
  const [grantBusy, setGrantBusy] = useState(false);
  const [grantErr, setGrantErr] = useState("");
  const [grantResult, setGrantResult] = useState<{ id: string; summary: string } | null>(null);
  const formRef = useRef<HTMLDivElement | null>(null);

  /* ---- 撤销授权 ---- */
  const [revokeTarget, setRevokeTarget] = useState("");
  const [revokeBusy, setRevokeBusy] = useState("");
  const [revokeErr, setRevokeErr] = useState("");

  /* ---- agent 授权申请 / 显式 canary 登记 ---- */
  const [requestBusy, setRequestBusy] = useState("");
  const [requestErr, setRequestErr] = useState("");
  const [canaryName, setCanaryName] = useState("");
  const [canaryNote, setCanaryNote] = useState("");
  const [canaryBusy, setCanaryBusy] = useState(false);
  const [canaryErr, setCanaryErr] = useState("");

  /* ---- 任务自治级别（AI 主导 / 系统约束） ---- */
  const [autonomy, setAutonomy] = useState<AutonomyStatusResponse | null>(null);
  const [autonomyBusy, setAutonomyBusy] = useState("");
  const [autonomyErr, setAutonomyErr] = useState("");
  const [standingForm, setStandingForm] = useState<GrantForm>(EMPTY_GRANT_FORM);
  const [standingEdit, setStandingEdit] = useState<number | null>(null);
  const [standingBusy, setStandingBusy] = useState(false);
  const [standingErr, setStandingErr] = useState("");
  const [standingSaved, setStandingSaved] = useState("");

  const taskIdRef = useRef(taskId);
  taskIdRef.current = taskId;
  const tabRef = useRef(tab);
  tabRef.current = tab;

  /** 只展示属于当前任务的状态（切换任务后的首帧不闪现旧任务数据）。 */
  const currentSafety = safety && (!safety.task_id || safety.task_id === taskId) ? safety : null;

  const loadApprovals = useCallback(() => {
    api.approvals("pending")
      .then((r) => { setPending(Array.isArray(r.items) ? r.items : []); setErr(""); })
      .catch((e) => setErr(errorText(e)));
    api.approvals("allow")
      .then((r) => setHistory(Array.isArray(r.items) ? r.items : []))
      .catch(() => {});
  }, []);

  const loadTasks = useCallback(async () => {
    setTasksLoading(true);
    setTasksErr("");
    try {
      const r = await api.tasks({ limit: 200, brief: 1 });
      const items = Array.isArray(r.items) ? r.items : [];
      setTasks(items);
      setTasksTotal(typeof r.total === "number" ? r.total : items.length);
      // 已选任务不在最近列表里（已删除/被清理）→ 清空选择，避免对旧任务继续授权
      setTaskId((cur) => (cur && !items.some((t) => t.id === cur) ? "" : cur));
    } catch (e) {
      setTasksErr(errorText(e));
    } finally {
      setTasksLoading(false);
    }
  }, []);

  const loadSafety = useCallback(async (tid: string, silent = false) => {
    if (!tid) return;
    const seq = ++safetyReqRef.current;
    if (!silent) setSafetyLoading(true);
    setSafetyErr("");
    try {
      const [st, aut] = await Promise.all([
        api.safety(tid),
        api.taskAutonomy(tid).catch(() => null),
      ]);
      if (seq !== safetyReqRef.current) return;
      setSafety(st);
      if (aut) setAutonomy(aut);
      else setAutonomy(null);
    } catch (e) {
      if (seq !== safetyReqRef.current) return;
      setSafetyErr(errorText(e));
    } finally {
      // 以最后一次请求为准：无论静默与否，只要仍是最新请求就结束 loading
      if (seq === safetyReqRef.current) setSafetyLoading(false);
    }
  }, []);

  useEffect(() => { loadApprovals(); }, [loadApprovals]);
  useEffect(() => { void loadTasks(); }, [loadTasks]);

  // 首次拿到任务列表时自动选中最新的任务；用户手动清空后不再自动选
  useEffect(() => {
    if (autoPickedRef.current || taskId || tasks.length === 0) return;
    autoPickedRef.current = true;
    setTaskId(tasks[0].id);
  }, [tasks, taskId]);

  // 切换任务：清空上一任务的未提交表单/确认/结果/撤销状态与安全状态，避免把旧任务 scope 错授给新任务
  useEffect(() => {
    setGrantForm(EMPTY_GRANT_FORM);
    setConfirm(null);
    setGrantErr("");
    setGrantResult(null);
    setRevokeTarget("");
    setRevokeErr("");
    setRevokeBusy("");
    setRequestBusy("");
    setRequestErr("");
    setCanaryName("");
    setCanaryNote("");
    setCanaryErr("");
    setAutonomy(null);
    setAutonomyErr("");
    setAutonomyBusy("");
    setStandingForm(EMPTY_GRANT_FORM);
    setStandingEdit(null);
    setStandingBusy(false);
    setStandingErr("");
    setStandingSaved("");
    setSafety(null);
    setSafetyErr("");
    setSafetyLoading(false);
    safetyReqRef.current += 1; // 使旧任务仍在途的状态响应失效
  }, [taskId]);

  // 进入「安全授权」页签 / 切换任务时读取状态
  useEffect(() => {
    if (tab !== "safety" || !taskId) return;
    void loadSafety(taskId);
  }, [tab, taskId, loadSafety]);

  const load = () => {
    loadApprovals();
    // 只在正在查看安全授权页签时跟随全局活动静默刷新安全状态
    if (tabRef.current === "safety" && taskIdRef.current) {
      void loadSafety(taskIdRef.current, true);
    }
  };
  useGlobalActivity(load, 1200);

  const decide = async (id: number, d: "allow" | "deny") => {
    try {
      await api.decide(id, d, d === "deny" ? "人工拒绝" : "人工放行");
      push("ok", d === "allow" ? "已放行，worker 继续执行" : "已拒绝，worker 会换方向");
      loadApprovals();
    } catch (e) { push("err", errorText(e)); }
  };

  const selectTask = (id: string) => {
    autoPickedRef.current = true;
    setTaskId(id);
  };

  /* ---- 授权表单操作 ---- */
  const patchGrant = (patch: Partial<GrantForm>) => {
    setGrantForm((prev) => ({ ...prev, ...patch }));
    setGrantResult(null);
    if (grantErr) setGrantErr("");
  };

  const resetGrantForm = () => {
    setGrantForm(EMPTY_GRANT_FORM);
    setConfirm(null);
    setGrantErr("");
    setGrantResult(null);
  };

  const applyExample = (form: GrantForm) => {
    setGrantForm({ ...form });
    setConfirm(null);
    setGrantErr("");
    setGrantResult(null);
    push("info", "已填入示例结构，请按实际拦截消息修改范围后再提交（不会自动授权）");
    try { formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }); } catch { /* ignore */ }
  };

  const prepareGrant = () => {
    const built = buildGrant(grantForm);
    if (!built.body) {
      setConfirm(null);
      setGrantErr(built.error);
      setGrantResult(null);
      push("err", built.error);
      try { formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }); } catch { /* ignore */ }
      return;
    }
    setGrantErr("");
    setGrantResult(null);
    setConfirm({ body: built.body, warnings: built.warnings });
  };

  /** 把拦截事件里的审批 JSON 填入表单（只填不提交；操作员核对后再走确认流程）。 */
  const fillFromApproval = (ev: SafetyEvent) => {
    const ap = ev.approval;
    if (!ap) return;
    setGrantForm({
      tool: typeof ap.tool === "string" ? ap.tool : "*",
      action: typeof ap.action === "string" ? ap.action : "*",
      target: typeof ap.target === "string" ? ap.target : "*",
      method: typeof ap.method === "string" ? ap.method : "",
      object_ids: Array.isArray(ap.object_ids) ? ap.object_ids.map(String).join(", ") : "",
      max_actions: String(ap.max_actions ?? 1),
      ttl_s: String(ap.ttl_s ?? 600),
      allow_mass: Boolean(ap.allow_mass),
      note: typeof ap.note === "string" ? ap.note : "",
    });
    setConfirm(null);
    setGrantErr("");
    setGrantResult(null);
    push("info", "已从拦截事件填入授权表单，请核对范围后手动提交（不会自动授权）");
    try { formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }); } catch { /* ignore */ }
  };

  const submitGrant = async () => {
    if (!confirm || !taskId || grantBusy) return;
    const tid = taskId;
    const body = confirm.body;
    const summary = `${body.tool} / ${body.action} → ${body.target}，额度 ${body.max_actions} 次，有效期 ${body.ttl_s} 秒${body.allow_mass ? "，allow_mass" : ""}`;
    setGrantBusy(true);
    setGrantErr("");
    try {
      const res = await api.approveSafetyGrant(tid, body);
      push("ok", `已授予显式授权 ${res.grant?.id || ""}`.trim());
      if (taskIdRef.current !== tid) {
        // 请求期间已切到别的任务：授权对原任务已生效，但不要用旧响应覆盖新任务状态
        return;
      }
      if (res.status) setSafety(res.status);
      setConfirm(null);
      setGrantForm(EMPTY_GRANT_FORM);
      setGrantResult({ id: res.grant?.id || "（未知 id）", summary });
      try { formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }); } catch { /* ignore */ }
      void loadSafety(tid, true); // 以服务端最新状态为准再刷新一次
    } catch (e) {
      const msg = errorText(e);
      setGrantErr(msg);
      setConfirm(null); // 回到可编辑表单，保留已填范围以便修正
      push("err", `授权失败：${msg}`);
      try { formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }); } catch { /* ignore */ }
    } finally {
      setGrantBusy(false);
    }
  };

  /* ---- 撤销授权 ---- */
  const revokeGrant = async (grantId: string) => {
    if (!taskId || revokeBusy) return;
    const tid = taskId;
    setRevokeBusy(grantId);
    setRevokeErr("");
    try {
      const res = await api.revokeSafetyGrant(tid, grantId);
      push("ok", `已撤销授权 ${res.revoked || grantId}，后续动作需重新获得操作员授权`);
      if (taskIdRef.current !== tid) return;
      if (res.status) setSafety(res.status);
      setRevokeTarget("");
      void loadSafety(tid, true);
    } catch (e) {
      const msg = errorText(e);
      push("err", `撤销失败：${msg}`);
      if (taskIdRef.current !== tid) return;
      setRevokeErr(`撤销授权 ${grantId} 失败：${msg}`);
      // 授权可能已失效/已被撤销：刷新一次状态，让列表与服务端一致
      void loadSafety(tid, true);
    } finally {
      // 只清自己这一次撤销的 busy 标记（切任务后可能已有新的撤销在进行）
      setRevokeBusy((cur) => (cur === grantId ? "" : cur));
    }
  };

  /* ---- agent 提交的待审批授权申请：只有操作员点击才会批准 ---- */
  const decideRequest = async (requestId: string, approve: boolean) => {
    if (!taskId || requestBusy) return;
    const tid = taskId;
    setRequestBusy(requestId);
    setRequestErr("");
    try {
      const res = approve
        ? await api.approveSafetyRequest(tid, requestId)
        : await api.denySafetyRequest(tid, requestId, "operator denied");
      push("ok", approve ? `已批准授权申请 ${requestId}` : `已拒绝授权申请 ${requestId}`);
      if (taskIdRef.current !== tid) return;
      if (res.status) setSafety(res.status);
      void loadSafety(tid, true);
    } catch (e) {
      const msg = errorText(e);
      setRequestErr(`${approve ? "批准" : "拒绝"} ${requestId} 失败：${msg}`);
      push("err", msg);
    } finally {
      setRequestBusy((cur) => (cur === requestId ? "" : cur));
    }
  };

  /* ---- 自建 canary 显式登记 ---- */
  const addCanary = async () => {
    const name = canaryName.trim();
    if (!taskId || !name || canaryBusy) return;
    const tid = taskId;
    setCanaryBusy(true);
    setCanaryErr("");
    try {
      const res = await api.addSafetyCanary(tid, { name, note: canaryNote.trim() });
      push("ok", `已登记自建 canary：${name}`);
      if (taskIdRef.current !== tid) return;
      if (res.status) setSafety(res.status);
      setCanaryName("");
      setCanaryNote("");
      void loadSafety(tid, true);
    } catch (e) {
      const msg = errorText(e);
      setCanaryErr(msg);
      push("err", `canary 登记失败：${msg}`);
    } finally {
      setCanaryBusy(false);
    }
  };

  const removeCanary = async (name: string) => {
    if (!taskId || canaryBusy) return;
    const tid = taskId;
    setCanaryBusy(true);
    setCanaryErr("");
    try {
      const res = await api.removeSafetyCanary(tid, name);
      push("ok", `已移除 canary 登记：${name}`);
      if (taskIdRef.current !== tid) return;
      if (res.status) setSafety(res.status);
      void loadSafety(tid, true);
    } catch (e) {
      const msg = errorText(e);
      setCanaryErr(msg);
      push("err", `移除 canary 失败：${msg}`);
    } finally {
      setCanaryBusy(false);
    }
  };

  /* ---- 任务自治级别切换（操作员显式动作；不自动授予破坏性动作） ---- */
  const saveAutonomy = async (mode: string) => {
    if (!taskId || autonomyBusy) return;
    const tid = taskId;
    setAutonomyBusy(mode);
    setAutonomyErr("");
    try {
      // 切到 guarded/observe 必须清空 standing grants（服务端会拒绝带 grant 的配置，
      // 并撤销此前由自治配置创建、note 以 autonomy: 开头的 scoped grant）；
      // 在 bounded/delegated 之间切换时保留现有清单，由服务端按新模式重新校验/创建。
      const keepGrants = mode === "bounded" || mode === "delegated";
      const grants = keepGrants
        ? (autonomy?.profile?.standing_grants || []).map(grantForApi)
        : [];
      const res = await api.setTaskAutonomy(tid, { mode, standing_grants: grants, note: "operator ui: mode" });
      push("ok", `任务自治级别已切换为：${mode}`);
      if (taskIdRef.current !== tid) return;
      setAutonomy(res);
      setStandingEdit(null);
      setStandingSaved("");
      setStandingErr("");
      setStandingForm(EMPTY_GRANT_FORM);
      void loadSafety(tid, true);
    } catch (e) {
      const msg = errorText(e);
      setAutonomyErr(msg);
      push("err", `自治级别切换失败：${msg}`);
    } finally {
      setAutonomyBusy((cur) => (cur === mode ? "" : cur));
    }
  };

  /* ---- 派生展示数据 ---- */
  const pendingCount = pending.length;
  const selectedTask = tasks.find((t) => t.id === taskId) || null;
  const activeGrants = currentSafety?.active_grants ?? [];
  const grantRequests = currentSafety?.grant_requests ?? [];
  const canaries = currentSafety?.canaries ?? [];
  const currentAutonomy = autonomy && (
    !autonomy.profile?.task_id || autonomy.profile.task_id === taskId
  ) ? autonomy : null;
  const autonomyMode = currentAutonomy?.profile?.mode || "guarded";
  const autonomyScore = currentAutonomy?.scorecard || {};
  const savedGrants = currentAutonomy?.profile?.standing_grants || [];
  const grantModeEditable = autonomyMode === "bounded" || autonomyMode === "delegated";
  const safetyEvents = currentSafety?.events ?? [];
  const decisions = currentSafety?.decisions ?? {};
  const blockedTotal = toNum(currentSafety?.blocked_total);
  const writes = currentSafety?.writes ?? {};
  const recentWrites = toNum(writes.recent);
  const burstLimit = writes.burst_limit ?? currentSafety?.policy?.write_budget?.write_burst;
  const windowS = writes.window_s ?? currentSafety?.policy?.write_budget?.window_s;
  const sameTargetLimit = writes.same_target_limit ?? currentSafety?.policy?.write_budget?.same_target_writes;
  const writePct = burstLimit && burstLimit > 0 ? Math.round((recentWrites / burstLimit) * 100) : 0;
  const eventCount = currentSafety?.event_count ?? safetyEvents.length;

  /* ---- standing grants 编辑（保存即调用自治 API；服务端重建 scoped grant） ---- */
  const patchStanding = (patch: Partial<GrantForm>) => {
    setStandingForm((cur) => ({ ...cur, ...patch }));
    setStandingSaved("");
  };

  const resetStandingDraft = () => {
    setStandingForm(EMPTY_GRANT_FORM);
    setStandingEdit(null);
    setStandingErr("");
  };

  const persistStanding = async (next: AutonomyStandingGrant[], okText: string) => {
    if (!taskId || standingBusy) return false;
    const tid = taskId;
    setStandingBusy(true);
    setStandingErr("");
    setStandingSaved("");
    try {
      const res = await api.setTaskAutonomy(tid, {
        mode: autonomyMode,
        standing_grants: next.map(grantForApi),
        note: "operator ui: standing grants",
      });
      if (taskIdRef.current !== tid) return false;
      setAutonomy(res);
      setStandingSaved(okText);
      push("ok", okText);
      void loadSafety(tid, true);
      return true;
    } catch (e) {
      const msg = errorText(e);
      setStandingErr(msg);
      push("err", `standing grants 保存失败：${msg}`);
      return false;
    } finally {
      setStandingBusy(false);
    }
  };

  const submitStandingGrant = async () => {
    if (!taskId || standingBusy) return;
    if (!grantModeEditable) {
      setStandingErr("当前模式不允许 standing grants：请先切到 bounded 或 delegated");
      return;
    }
    if (savedGrants.length >= 10 && standingEdit === null) {
      setStandingErr("standing grants 最多 10 条；请先移除不用的条目");
      return;
    }
    const built = formToStandingGrant(standingForm, autonomyMode);
    if (!built.grant) {
      setStandingErr(built.error || "standing grant 校验失败");
      return;
    }
    const next = savedGrants.map(grantForApi);
    let okText = "standing grant 已添加并保存";
    if (standingEdit !== null) {
      if (standingEdit < 0 || standingEdit >= next.length) {
        setStandingErr("待编辑的 standing grant 已不存在（可能刚被移除）；请重置后重新添加");
        return;
      }
      next[standingEdit] = built.grant;
      okText = `standing grant #${standingEdit + 1} 已更新并保存`;
    } else {
      next.push(built.grant);
    }
    const ok = await persistStanding(next, okText);
    if (ok) resetStandingDraft();
  };

  const removeStandingGrant = async (idx: number) => {
    if (!taskId || standingBusy) return;
    const next = savedGrants.map(grantForApi);
    if (idx < 0 || idx >= next.length) return;
    next.splice(idx, 1);
    const ok = await persistStanding(next, `standing grant #${idx + 1} 已移除并保存`);
    if (ok) {
      // 编辑中的行被移除/前移时重置草稿，避免把旧内容写回错误条目
      if (standingEdit !== null && (standingEdit === idx || standingEdit > idx)) resetStandingDraft();
    }
  };

  const beginEditStanding = (idx: number) => {
    const g = savedGrants[idx];
    if (!g) return;
    setStandingForm(standingToForm(g));
    setStandingEdit(idx);
    setStandingErr("");
    setStandingSaved("");
  };

  const badgeStyle: CSSProperties = { fontSize: 10.5, padding: "0 7px", lineHeight: "17px" };
  const safetyBadge: ReactNode = currentSafety
    ? activeGrants.length > 0
      ? <span className="chip ok" style={badgeStyle}>{activeGrants.length}</span>
      : currentSafety.has_blocks
        ? <span className="chip bad" style={badgeStyle}>阻断</span>
        : null
    : null;
  const tabs: { key: Tab; label: string; badge: ReactNode }[] = [
    { key: "pending", label: "待审批", badge: <span className={`chip ${pendingCount ? "bad" : ""}`} style={badgeStyle}>{pendingCount}</span> },
    { key: "history", label: "最近放行", badge: <span className="chip" style={badgeStyle}>{history.length}</span> },
    { key: "safety", label: "安全授权", badge: safetyBadge },
  ];

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>审批</h1>
          <div className="sub">
            高危动作（爆破、写入、解释器执行等）在 graph 内被 interrupt 挂起，人工决策后从断点恢复；安全授权只由操作员按任务显式授予，按范围 / 额度 / 有效期生效，永不自动放行。
          </div>
        </div>
        <div className="spacer" />
        <span className="chip bad"><Icon name="clock" size={13} /> 待处理 {pendingCount}</span>
      </div>

      {err && <div className="banner" role="alert"><Icon name="x" size={15} /> <span>{err}</span></div>}

      <div className="row wrap" style={{ gap: 10, marginBottom: 16 }}>
        <div className="tabs" role="tablist" aria-label="审批视图">
          {tabs.map((t) => (
            <button
              key={t.key}
              type="button"
              role="tab"
              id={`approvals-tab-${t.key}`}
              aria-selected={tab === t.key}
              aria-controls={`approvals-panel-${t.key}`}
              className={`tab ${tab === t.key ? "active" : ""}`}
              onClick={() => setTab(t.key)}
              style={{
                border: "none", height: "auto", boxShadow: "none",
                background: tab === t.key ? "var(--surface)" : "transparent",
                display: "inline-flex", alignItems: "center", gap: 7,
              }}
            >
              {t.label}{t.badge}
            </button>
          ))}
        </div>
      </div>

      {/* ============================ 待审批 ============================ */}
      {tab === "pending" && (
        <div role="tabpanel" id="approvals-panel-pending" aria-labelledby="approvals-tab-pending">
          {pending.length === 0 ? (
            <Card>
              <Empty
                icon="check"
                title="没有待审批动作"
                hint="当 worker 请求执行高风险命令时，这里会出现卡片；被安全围栏拦截的破坏性动作不会自动出现在这里，需在「安全授权」中由操作员显式授权。"
                action={(
                  <button type="button" className="ghost" onClick={() => setTab("safety")}>
                    <Icon name="shield" size={14} /> 前往安全授权
                  </button>
                )}
              />
            </Card>
          ) : (
            <div className="stack">
              {pending.map((a) => (
                <Card key={a.id} className="card hover">
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                    <div className="row" style={{ gap: 10 }}>
                      <span className="pill awaiting_approval"><i className="dot" /> 待审批</span>
                      <span className="chip">{a.tool}</span>
                      <span className="mono muted">task {a.task_id}</span>
                    </div>
                    <span className="muted" style={{ fontSize: 11.5 }}>{relTime(a.created_at)}</span>
                  </div>
                  <pre className="mono" style={{ margin: 0, padding: 12, borderRadius: 10, background: "rgba(4,8,14,0.6)",
                    border: "1px solid var(--line)", whiteSpace: "pre-wrap", color: "#ffd7de" }}>{a.command}</pre>
                  <div className="row" style={{ justifyContent: "space-between", marginTop: 12 }}>
                    <span className="muted" style={{ fontSize: 12 }}>{a.reason || "需要人工确认风险"}</span>
                    <div className="row" style={{ gap: 8 }}>
                      <button className="primary" onClick={() => decide(a.id, "allow")}><Icon name="check" size={14} /> 放行</button>
                      <button className="danger" onClick={() => decide(a.id, "deny")}><Icon name="x" size={14} /> 拒绝</button>
                    </div>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ============================ 最近放行 ============================ */}
      {tab === "history" && (
        <div role="tabpanel" id="approvals-panel-history" aria-labelledby="approvals-tab-history">
          <Card title={`最近放行（${history.length}）`}>
            {history.length === 0 ? <Empty icon="clock" title="暂无历史记录" /> : (
              <table className="table">
                <thead><tr><th>任务</th><th>命令</th><th>状态</th></tr></thead>
                <tbody>
                  {history.slice(0, 15).map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.task_id}</td>
                      <td className="mono muted">{(a.command || "").slice(0, 80)}</td>
                      <td><span className="chip ok">{a.status}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </div>
      )}

      {/* ============================ 安全授权 ============================ */}
      {tab === "safety" && (
        <div role="tabpanel" id="approvals-panel-safety" aria-labelledby="approvals-tab-safety">
          <div className="banner info" style={{ marginBottom: 14 }}>
            <Icon name="shield" size={16} />
            <div style={{ lineHeight: 1.65 }}>
              <strong>仅操作员可授予，永不自动放行：</strong>安全授权只能由你在此页提交（POST{" "}
              <span className="mono">/api/tasks/{"{task_id}"}/safety/approve</span>），worker / 工具无法自动创建。
              每条授权按 <span className="mono">tool + action + target + method + object_ids</span> 精确匹配，有最大动作次数与有效期（1–86400 秒），过期或用尽即失效；
              批量动作必须勾选 <span className="mono">allow_mass</span> 且 <span className="mono">max_actions ≥ 影响对象数</span>。
              撤销立即生效，但已消费的额度不会回滚。优先使用只读/布尔/时间 oracle 或单个自建 canary 对象。
            </div>
          </div>

          <Card
            title={<span className="row" style={{ gap: 8 }}><Icon name="target" size={15} /> 选择任务</span>}
            extra={(
              <button type="button" className="ghost" onClick={() => void loadTasks()} disabled={tasksLoading} title="重新加载最近 200 个任务">
                <Icon name="refresh" size={14} /> {tasksLoading ? "加载中…" : "刷新任务"}
              </button>
            )}
          >
            {tasksErr && (
              <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                <Icon name="x" size={15} />
                <span>任务列表加载失败：{tasksErr}{tasks.length > 0 ? "（仍可选择已加载的任务）" : ""}</span>
              </div>
            )}
            <div className="row wrap" style={{ gap: 8 }}>
              <label htmlFor="approvals-safety-task" className="muted" style={{ fontSize: 12, fontWeight: 600 }}>任务</label>
              <select
                id="approvals-safety-task"
                value={taskId}
                onChange={(e) => selectTask(e.target.value)}
                aria-label="选择要管理安全授权的任务"
                style={{ flex: "1 1 320px", maxWidth: 720 }}
              >
                <option value="">{tasksLoading && tasks.length === 0 ? "正在加载任务…" : "选择一个任务…"}</option>
                {tasks.map((t) => (
                  <option key={t.id} value={t.id}>
                    {(t.title || t.id).slice(0, 64)} · {TASK_STATUS_LABEL[t.status] || t.status} · {t.id}
                  </option>
                ))}
              </select>
              {selectedTask ? <StatusPill status={selectedTask.status} /> : null}
              {currentSafety ? (
                currentSafety.enabled === false
                  ? <span className="chip bad"><Icon name="x" size={12} /> 围栏关闭</span>
                  : <span className="chip ok"><Icon name="shield" size={12} /> 围栏开启</span>
              ) : null}
            </div>
            <div className="muted" style={{ fontSize: 11.5, marginTop: 8, lineHeight: 1.55 }}>
              {selectedTask
                ? <>当前任务：<span className="mono">{selectedTask.id}</span> · {selectedTask.title || "（未命名）"}。切换任务会重新读取安全状态，并清空未提交的授权表单与确认。</>
                : tasks.length > 0
                  ? "请选择一个任务；安全授权按任务隔离，不会跨任务生效。"
                  : (tasksLoading ? "正在加载最近任务…" : (tasksErr ? "任务列表加载失败，可点击右上角「刷新任务」重试。" : "暂无可选任务。"))}
              {" "}已加载最近 {tasks.length} 个任务{tasksTotal > tasks.length ? `（共 ${tasksTotal} 个）` : ""}。
            </div>
          </Card>

          <div style={{ marginTop: 14 }}>
            {currentSafety ? (
              <>
                <div className="row wrap" style={{ justifyContent: "space-between", gap: 8, marginBottom: 10 }}>
                  <div className="muted" style={{ fontSize: 11.5 }}>
                    任务 <span className="mono">{taskId}</span>
                    {currentSafety.generated_at ? <> · 状态生成于 {absTime(currentSafety.generated_at)}（{relTime(currentSafety.generated_at)}）</> : null}
                  </div>
                  <button type="button" className="ghost" onClick={() => void loadSafety(taskId)} disabled={safetyLoading} title="重新读取安全围栏状态">
                    <Icon name="refresh" size={14} /> {safetyLoading ? "刷新中…" : "刷新状态"}
                  </button>
                </div>
                {safetyErr && (
                  <div className="banner" role="alert" style={{ marginBottom: 12 }}>
                    <Icon name="x" size={15} /> <span>安全状态刷新失败：{safetyErr}（下方为上次成功读取的数据）</span>
                  </div>
                )}
                {currentSafety.enabled === false && (
                  <div className="banner info" style={{ marginBottom: 12 }}>
                    <Icon name="bolt" size={15} /> <span>安全围栏当前处于关闭状态（enabled=false）：下方为历史统计与授权登记；关闭期间围栏不会拦截动作。</span>
                  </div>
                )}

                <div className="stack" style={{ gap: 14 }}>
                  {/* ---- 汇总计数器：阻断 / 有效授权 / 写入预算 / 事件 ---- */}
                  <div className="cards">
                    <Card className="stat">
                      <div className="k"><Icon name="shield" size={15} /> 已阻断</div>
                      <div className="v num" style={blockedTotal > 0 ? { color: "var(--bad)" } : undefined}>{blockedTotal}</div>
                      <div className="d">需审批 {decisions.approval_required ?? 0} · 拒绝 {decisions.deny ?? 0} · 重复/写入 {(decisions.repeat_blocked ?? 0) + (decisions.write_burst ?? 0) + (decisions.write_loop ?? 0)}</div>
                    </Card>
                    <Card className="stat">
                      <div className="k"><Icon name="lock" size={15} /> 有效授权</div>
                      <div className="v num" style={activeGrants.length > 0 ? { color: "var(--ok)" } : undefined}>{activeGrants.length}</div>
                      <div className="d">授权总数 {currentSafety.grants_total ?? activeGrants.length} · 到期/用尽自动失效</div>
                    </Card>
                    <Card className="stat">
                      <div className="k"><Icon name="bolt" size={15} /> 写入窗口</div>
                      <div className="v num" style={writePct >= 80 ? { color: writePct >= 100 ? "var(--bad)" : "var(--warn)" } : undefined}>{recentWrites} / {burstLimit ?? "—"}</div>
                      <div className="d">窗口 {windowS ?? "—"} 秒 · 同目标上限 {sameTargetLimit ?? "—"} · 累计写入 {writes.total ?? 0}</div>
                    </Card>
                    <Card className="stat">
                      <div className="k"><Icon name="activity" size={15} /> 最近事件</div>
                      <div className="v num">{eventCount}</div>
                      <div className="d">已放行 {currentSafety.approved_total ?? 0} · canary {currentSafety.canary_total ?? 0}{safetyEvents.length ? ` · 最近 ${relTime(safetyEvents[safetyEvents.length - 1]?.ts)}` : ""}</div>
                    </Card>
                  </div>

                  {/* ---- 任务自治级别（AI 主导 / 系统负责约束） ---- */}
                  <Card
                    title={<span className="row" style={{ gap: 8 }}><Icon name="bolt" size={15} /> 自治级别（AI 主导 / 系统约束）</span>}
                    extra={<span className={`chip ${autonomyMode === "observe" ? "ok" : autonomyMode === "guarded" ? "" : "bad"}`}>{autonomyMode}</span>}
                  >
                    <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.65, marginBottom: 9 }}>
                      模型负责“打哪里、为什么、怎么打”；系统负责权限、预算、证据与回放。
                      <span className="mono"> observe</span> 只读、<span className="mono">guarded</span> 默认受护；
                      <span className="mono">bounded</span>/<span className="mono">delegated</span> 需操作员通过
                      <span className="mono"> /api/tasks/{"{task_id}"}/autonomy </span>预置 standing grants（明确 tool/action/target/object_ids），
                      不会自动授予破坏性动作；切回 guarded/observe 会撤销自治 grant。
                    </div>
                    {autonomyErr && (
                      <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                        <Icon name="x" size={15} /> <span>{autonomyErr}</span>
                      </div>
                    )}
                    <div className="row wrap" style={{ gap: 8 }}>
                      {AUTONOMY_MODES.map((m) => (
                        <button
                          key={m.key}
                          type="button"
                          className={autonomyMode === m.key ? "primary" : "ghost"}
                          onClick={() => void saveAutonomy(m.key)}
                          disabled={autonomyBusy !== "" || standingBusy || autonomyMode === m.key}
                          title={m.hint}
                        >
                          {autonomyBusy === m.key ? "切换中…" : m.label}
                        </button>
                      ))}
                    </div>
                    {currentAutonomy && (
                      <div className="row wrap" style={{ gap: "6px 14px", marginTop: 10, fontSize: 11.5, color: "var(--muted)" }}>
                        <span>standing grants <b className="mono">{toNum(autonomyScore.standing_grants)}</b></span>
                        <span>有效 grant <b className="mono">{toNum(autonomyScore.active_grants)}</b></span>
                        <span>人工介入 <b className="mono">{toNum(autonomyScore.human_interventions)}</b></span>
                        <span>自动决策 <b className="mono">{toNum(autonomyScore.auto_decisions)}</b></span>
                        <span>已证明 finding <b className="mono">{toNum(autonomyScore.verified_proof)}</b></span>
                        <span>策略记忆 <b className="mono">{toNum(autonomyScore.strategy_memories)}</b>{autonomyScore.strategy_memories ? <>（成功 {toNum(autonomyScore.strategy_positive)} / 失败 {toNum(autonomyScore.strategy_negative)}）</> : null}</span>
                        <span>自治后续链 <b className="mono">{toNum(autonomyScore.chain_followups)}</b></span>
                      </div>
                    )}
                    <div className="muted" style={{ fontSize: 11, marginTop: 7 }}>
                      当前提示：{AUTONOMY_MODES.find((m) => m.key === autonomyMode)?.hint || "默认受护"}。
                      planner 会收到同一份自治边界与“行动前/行动后自检”协议；观察/审计记录仍进入行动日志与 safety 事件。
                    </div>

                    {/* ---- standing grants 细粒度预授权清单（操作员显式配置） ---- */}
                    <div style={{ marginTop: 12, paddingTop: 11, borderTop: "1px solid var(--line)" }}>
                      <div className="row wrap" style={{ justifyContent: "space-between", gap: 8, marginBottom: 8 }}>
                        <div className="row" style={{ gap: 8 }}>
                          <Icon name="lock" size={14} />
                          <b style={{ fontSize: 13 }}>Standing grants（预授权清单，{savedGrants.length}/10）</b>
                        </div>
                        <span className="muted" style={{ fontSize: 11.5 }}>
                          仅 bounded / delegated 可配置 · 明确 tool/action/target/object_ids，禁用 * 通配
                        </span>
                      </div>
                      {savedGrants.length === 0 ? (
                        <div className="muted" style={{ fontSize: 12, padding: "8px 10px", border: "1px dashed var(--line)", borderRadius: 10, marginBottom: 10 }}>
                          当前没有 standing grants。
                          {grantModeEditable
                            ? "在下方填写并添加；保存后立即生效，额度/有效期按当前模式校验。"
                            : "先切到「预授权」或「委托推进」，再添加。"}
                        </div>
                      ) : (
                        <div className="stack" style={{ gap: 8, marginBottom: 10 }}>
                          {savedGrants.map((g, idx) => (
                            <div key={`${g.tool}-${g.action}-${g.target}-${idx}`} style={{ border: "1px solid var(--line)", borderRadius: 10, padding: "9px 11px", background: "var(--surface)" }}>
                              <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
                                <div className="row wrap" style={{ gap: 6 }}>
                                  <span className="chip mono">{g.tool} / {g.action}</span>
                                  {g.method ? <span className="chip mono">{g.method}</span> : null}
                                  {g.allow_mass ? <span className="chip bad">allow_mass</span> : <span className="chip">单对象</span>}
                                  <span className="chip">额度 {toNum(g.max_actions, 1)}</span>
                                  <span className="chip">TTL {toNum(g.ttl_s, 600)}s</span>
                                </div>
                                <div className="row wrap" style={{ gap: 6 }}>
                                  <button type="button" className="ghost" style={{ padding: "4px 9px", height: "auto", fontSize: 11.5 }} onClick={() => beginEditStanding(idx)} disabled={standingBusy}>
                                    编辑
                                  </button>
                                  <button type="button" className="danger" style={{ padding: "4px 9px", height: "auto", fontSize: 11.5 }} onClick={() => void removeStandingGrant(idx)} disabled={standingBusy}>
                                    {standingBusy ? "保存中…" : "移除"}
                                  </button>
                                </div>
                              </div>
                              <div className="mono" style={{ marginTop: 6, fontSize: 12, wordBreak: "break-word" }}>{g.target}</div>
                              {(g.object_ids || []).length > 0 && (
                                <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>
                                  <span className="muted" style={{ fontSize: 11.5 }}>对象 ID</span>
                                  {(g.object_ids || []).map((oid) => <span key={oid} className="chip mono" style={{ fontSize: 10.5 }}>{oid}</span>)}
                                </div>
                              )}
                              {g.note ? <div className="muted" style={{ marginTop: 6, fontSize: 11.5 }}>备注：{g.note}</div> : null}
                            </div>
                          ))}
                        </div>
                      )}

                      {standingErr && (
                        <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                          <Icon name="x" size={15} /> <span>{standingErr}</span>
                        </div>
                      )}
                      {standingSaved && (
                        <div className="muted" style={{ fontSize: 11.5, marginBottom: 8 }}>
                          <Icon name="check" size={13} /> {standingSaved}
                        </div>
                      )}

                      {!grantModeEditable ? (
                        <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.6 }}>
                          当前为 <span className="mono">{autonomyMode}</span>，不能配置 standing grants；切到「预授权」或「委托推进」后可添加。
                          切回「默认受护」/「只读观察」会自动撤销 autonomy 创建的 grant（手动创建的单次授权不受影响）。
                        </div>
                      ) : (
                        <form onSubmit={(e) => { e.preventDefault(); void submitStandingGrant(); }} noValidate>
                          <div className="muted" style={{ fontSize: 11.5, marginBottom: 8, lineHeight: 1.55 }}>
                            {standingEdit !== null ? `正在编辑 standing grant #${standingEdit + 1}；` : "新增 standing grant："}
                            每条都必须点名 tool / action / target，不允许通配；保存后立即生效，可随时编辑或移除。
                          </div>

                          <Field
                            label="工具（必填）"
                            hint="明确工具名，如 http_request / bash / run_oracle；不能是 *。"
                          >
                            <input
                              id="autonomy-grant-tool"
                              value={standingForm.tool}
                              onChange={(e) => patchStanding({ tool: e.target.value })}
                              placeholder="例如 http_request"
                              spellCheck={false}
                              autoComplete="off"
                              required
                              aria-required="true"
                              aria-label="standing grant tool"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="动作（必填）"
                            hint="安全动作分类，如 http_delete / mass_write / credential_change / bash_destructive；不能是 *。"
                          >
                            <input
                              id="autonomy-grant-action"
                              value={standingForm.action}
                              onChange={(e) => patchStanding({ action: e.target.value })}
                              placeholder="例如 http_delete"
                              spellCheck={false}
                              autoComplete="off"
                              required
                              aria-required="true"
                              aria-label="standing grant action"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="目标（必填）"
                            hint="明确目标：METHOD URL（如 DELETE http://host/path）、http://host/path 或 bash:<hash>；不能是 *。"
                          >
                            <input
                              id="autonomy-grant-target"
                              value={standingForm.target}
                              onChange={(e) => patchStanding({ target: e.target.value })}
                              placeholder="DELETE http://host/api/items/1"
                              spellCheck={false}
                              autoComplete="off"
                              required
                              aria-required="true"
                              aria-label="standing grant target"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="方法（可选）"
                            hint="可选方法（DELETE / POST / PATCH / bash 等）；填写时须与动作匹配，留空不限制方法。"
                          >
                            <input
                              id="autonomy-grant-method"
                              value={standingForm.method}
                              onChange={(e) => patchStanding({ method: e.target.value })}
                              placeholder="例如 DELETE（可留空）"
                              spellCheck={false}
                              autoComplete="off"
                              aria-label="standing grant method"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="对象 ID"
                            hint="逗号/空格/中文逗号分隔，自动去重，最多 60 个。单对象动作必须点名对象；勾选 allow_mass 时必填。"
                          >
                            <input
                              id="autonomy-grant-objects"
                              value={standingForm.object_ids}
                              onChange={(e) => patchStanding({ object_ids: e.target.value })}
                              placeholder="例如 1, 2（允许批量时必须列出）"
                              spellCheck={false}
                              autoComplete="off"
                              aria-label="standing grant object_ids"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="最大动作数"
                            hint={`本 grant 最多可消耗的动作/对象次数（1–200）。bounded 单条 ≤20；delegated 单条 ≤200；当前模式 ${autonomyMode}。`}
                          >
                            <input
                              id="autonomy-grant-max"
                              type="number"
                              min={1}
                              max={autonomyMode === "bounded" ? 20 : 200}
                              step={1}
                              value={standingForm.max_actions}
                              onChange={(e) => patchStanding({ max_actions: e.target.value })}
                              inputMode="numeric"
                              aria-label="standing grant max_actions"
                              style={{ maxWidth: 220 }}
                            />
                          </Field>

                          <Field
                            label="有效期(秒)"
                            hint={`过期自动失效（1–86400 秒）。bounded 单条 ≤3600；delegated 单条 ≤86400；当前模式 ${autonomyMode}。`}
                          >
                            <input
                              id="autonomy-grant-ttl"
                              type="number"
                              min={1}
                              max={autonomyMode === "bounded" ? 3600 : 86400}
                              step={1}
                              value={standingForm.ttl_s}
                              onChange={(e) => patchStanding({ ttl_s: e.target.value })}
                              inputMode="numeric"
                              aria-label="standing grant ttl_s"
                              style={{ maxWidth: 220 }}
                            />
                          </Field>

                          <Field
                            label="批量授权"
                            hint="默认关闭。仅当确需批量动作时勾选，且必须列 object_ids；批量仍受安全围栏绝对上限约束。"
                          >
                            <label htmlFor="autonomy-grant-mass" className="row" style={{ gap: 8, cursor: "pointer", padding: "2px 0", userSelect: "none", width: "fit-content" }}>
                              <input
                                id="autonomy-grant-mass"
                                type="checkbox"
                                checked={standingForm.allow_mass}
                                onChange={(e) => patchStanding({ allow_mass: e.target.checked })}
                                style={CHECKBOX_STYLE}
                                aria-label="standing grant allow_mass"
                              />
                              <span style={{ fontSize: 12.5 }}>允许批量/大规模动作（<span className="mono">allow_mass</span>）</span>
                            </label>
                          </Field>

                          <Field
                            label="备注"
                            hint="给审计/排查看的说明（最多 200 个字符）；建议写明授权原因与验证计划。"
                          >
                            <input
                              id="autonomy-grant-note"
                              value={standingForm.note}
                              onChange={(e) => patchStanding({ note: e.target.value })}
                              placeholder="例如：仅自建 canary 对象，验证后立即移除"
                              spellCheck={false}
                              autoComplete="off"
                              aria-label="standing grant note"
                            />
                          </Field>

                          <div className="form-actions" style={{ gap: 8 }}>
                            {standingEdit !== null && (
                              <button type="button" className="ghost" onClick={resetStandingDraft} disabled={standingBusy}>
                                <Icon name="x" size={14} /> 取消编辑
                              </button>
                            )}
                            <button
                              type="button"
                              className="ghost"
                              onClick={() => { setStandingForm(EMPTY_GRANT_FORM); setStandingEdit(null); setStandingErr(""); setStandingSaved(""); }}
                              disabled={standingBusy}
                            >
                              <Icon name="refresh" size={14} /> 清空表单
                            </button>
                            <button type="submit" className="primary" disabled={standingBusy || (standingEdit === null && savedGrants.length >= 10)}>
                              <Icon name={standingBusy ? "clock" : "check"} size={14} /> {standingBusy ? "保存中…" : standingEdit !== null ? "保存修改" : "添加并保存"}
                            </button>
                          </div>
                          <div className="muted" style={{ fontSize: 11, marginTop: 6, lineHeight: 1.55 }}>
                            保存会重建本任务所有 autonomy grant（已有额度/计时重置），手动单次授权不受影响；
                            切回 guarded/observe 会撤销这些 grant。grant 仍来自你的显式配置，系统不会自动授予破坏性动作。
                          </div>
                        </form>
                      )}
                    </div>
                  </Card>

                  {/* ---- agent 提交的授权申请（待操作员决定） ---- */}
                  <Card
                    title={<span className="row" style={{ gap: 8 }}><Icon name="shield" size={15} /> 待审批授权申请（{grantRequests.length}）</span>}
                    extra={<span className="muted" style={{ fontSize: 11.5 }}>worker 通过 request_safety_grant 提交 · 绝不自动授予</span>}
                  >
                    {requestErr && (
                      <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                        <Icon name="x" size={15} /> <span>{requestErr}</span>
                      </div>
                    )}
                    {grantRequests.length === 0 ? (
                      <Empty
                        icon="shield"
                        title="当前没有待审批的授权申请"
                        hint="worker 被安全围栏拦截后可调用 request_safety_grant 提交精确范围；申请只会出现在这里，仍需你核对后批准。"
                      />
                    ) : (
                      <div className="stack" style={{ gap: 10 }}>
                        {grantRequests.map((r) => (
                          <div key={r.id} style={{ border: "1px solid var(--line)", borderRadius: 12, padding: "11px 12px", background: "var(--surface)" }}>
                            <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
                              <div className="row wrap" style={{ gap: 6 }}>
                                <span className="chip bad mono"><Icon name="clock" size={12} /> {r.id}</span>
                                <span className="chip mono">{r.tool || "*"} / {r.action || "*"}</span>
                                {r.allow_mass ? <span className="chip bad">批量 allow_mass</span> : <span className="chip">单对象</span>}
                                <span className="chip">额度 {toNum(r.max_actions, 1)}</span>
                                <span className="chip">有效期 {toNum(r.ttl_s, 600)}s</span>
                              </div>
                              <div className="row wrap" style={{ gap: 6 }}>
                                <button type="button" className="primary" onClick={() => void decideRequest(r.id, true)} disabled={requestBusy !== ""}>
                                  <Icon name="check" size={14} /> {requestBusy === r.id ? "处理中…" : "批准"}
                                </button>
                                <button type="button" className="danger" onClick={() => void decideRequest(r.id, false)} disabled={requestBusy !== ""}>
                                  <Icon name="x" size={14} /> 拒绝
                                </button>
                              </div>
                            </div>
                            <div className="mono" style={{ marginTop: 8, fontSize: 12, wordBreak: "break-word" }}>
                              <span className="muted">目标 </span>{r.target || "*"}
                              {r.method ? <span className="muted"> · 方法 {r.method}</span> : null}
                            </div>
                            {(r.object_ids || []).length > 0 && (
                              <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>
                                <span className="muted" style={{ fontSize: 11.5 }}>对象 ID</span>
                                {(r.object_ids || []).map((oid) => <span key={oid} className="chip mono" style={{ fontSize: 10.5 }}>{oid}</span>)}
                              </div>
                            )}
                            <div className="muted" style={{ marginTop: 7, fontSize: 11.5, lineHeight: 1.55 }}>
                              {r.reason ? <>理由：{r.reason} · </> : null}
                              {r.note ? <>备注：{r.note} · </> : null}
                              提交人 <span className="mono">{r.requested_by || "worker"}</span>
                              {r.created_at ? <> · {relTime(r.created_at)}</> : null}
                            </div>
                            <div className="muted" style={{ marginTop: 5, fontSize: 11 }}>
                              批准会按以上范围创建一条有额度/有效期的 scoped 授权；拒绝则申请关闭，worker 需改用只读或最小证明路径。
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>

                  {/* ---- 自建 canary 显式登记 ---- */}
                  <Card
                    title={<span className="row" style={{ gap: 8 }}><Icon name="target" size={15} /> 自建 canary 显式登记（{canaries.length}）</span>}
                    extra={<span className="muted" style={{ fontSize: 11.5 }}>当前模式：<span className="mono">{currentSafety.canary_registry_mode || "prefer"}</span></span>}
                  >
                    {canaryErr && (
                      <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                        <Icon name="x" size={15} /> <span>{canaryErr}</span>
                      </div>
                    )}
                    <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.6, marginBottom: 9 }}>
                      只有明确登记的自建账号才会被认作 canary（<span className="mono">prefer</span> 仍兼容旧命名/注册来源启发式；<span className="mono">strict</span> 只认此表）。
                      真实/未知账号不会因名字含 canary 被自动放行；移除登记后该账号的凭据变更需显式授权。
                    </div>
                    <div className="row wrap" style={{ gap: 8, alignItems: "flex-end" }}>
                      <label style={{ flex: "1 1 220px", fontSize: 12 }}>
                        <span className="muted">canary 用户名</span>
                        <input value={canaryName} onChange={(e) => setCanaryName(e.target.value)} placeholder="例如 qa-canary-01" aria-label="canary 用户名" style={{ width: "100%", marginTop: 4 }} />
                      </label>
                      <label style={{ flex: "1 1 260px", fontSize: 12 }}>
                        <span className="muted">备注（为何确认是自建对象）</span>
                        <input value={canaryNote} onChange={(e) => setCanaryNote(e.target.value)} placeholder="例如 由注册接口自行创建并持有" aria-label="canary 备注" style={{ width: "100%", marginTop: 4 }} />
                      </label>
                      <button type="button" className="primary" onClick={() => void addCanary()} disabled={canaryBusy || !canaryName.trim()}>
                        <Icon name="check" size={14} /> {canaryBusy ? "保存中…" : "登记 canary"}
                      </button>
                    </div>
                    {canaries.length > 0 && (
                      <div className="stack" style={{ gap: 8, marginTop: 11 }}>
                        {canaries.map((c) => (
                          <div key={c.name} className="row wrap" style={{ gap: 8, justifyContent: "space-between", border: "1px solid var(--line)", borderRadius: 10, padding: "8px 10px", background: "var(--surface)" }}>
                            <div className="row wrap" style={{ gap: 6 }}>
                              <span className="chip ok mono"><Icon name="shield" size={12} /> {c.name}</span>
                              {c.note ? <span className="muted" style={{ fontSize: 11.5 }}>{c.note}</span> : null}
                              {c.added_at ? <span className="muted" style={{ fontSize: 11 }}>{relTime(c.added_at)} 登记</span> : null}
                            </div>
                            <button type="button" className="ghost" onClick={() => void removeCanary(c.name)} disabled={canaryBusy} title="移除后该账号的凭据变更需显式授权">
                              <Icon name="x" size={13} /> 移除登记
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>

                  {/* ---- 有效授权 + 撤销 ---- */}
                  <Card
                    title={<span className="row" style={{ gap: 8 }}><Icon name="lock" size={15} /> 有效授权（{activeGrants.length}）</span>}
                    extra={<span className="muted" style={{ fontSize: 11.5 }}>按范围精确匹配 · 到期/用尽自动失效</span>}
                  >
                    {revokeErr && (
                      <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                        <Icon name="x" size={15} /> <span>{revokeErr}</span>
                      </div>
                    )}
                    {activeGrants.length === 0 ? (
                      <Empty
                        icon="lock"
                        title="当前任务没有有效授权"
                        hint="worker 遇到破坏性/批量动作时仍会被安全围栏拦截；只有匹配的显式授权才会放行。可在下方新建一条 scoped 授权。"
                      />
                    ) : (
                      <div className="stack" style={{ gap: 10 }}>
                        {activeGrants.map((g) => {
                          const used = toNum(g.used);
                          const max = Math.max(1, toNum(g.max_actions, 1));
                          const pct = Math.min(100, Math.round((used / max) * 100));
                          const confirming = revokeTarget === g.id;
                          const busy = revokeBusy === g.id;
                          const ids = Array.isArray(g.object_ids) ? g.object_ids : [];
                          const remain = remainingText(g.expires_at);
                          return (
                            <div key={g.id} style={{ border: "1px solid var(--line)", borderRadius: 12, padding: "11px 12px", background: "var(--surface)" }}>
                              <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
                                <div className="row wrap" style={{ gap: 6 }}>
                                  <span className="chip ok mono" title="授权 ID"><Icon name="lock" size={12} /> {g.id}</span>
                                  <span className="chip mono" title="工具 / 动作">{g.tool || "*"} / {g.action || "*"}</span>
                                  {g.allow_mass ? <span className="chip bad">批量 allow_mass</span> : <span className="chip">单对象 canary</span>}
                                  <span className="chip" title="已用 / 最大动作数">额度 {used}/{max}</span>
                                  <span className="bar" aria-hidden="true" style={{ width: 70 }}><i style={{ width: `${pct}%`, background: pct >= 80 ? "var(--bad)" : undefined }} /></span>
                                </div>
                                {confirming ? (
                                  <div className="row wrap" style={{ gap: 6 }}>
                                    <span style={{ fontSize: 11.5, color: "var(--bad)" }}>撤销后需重新授权？</span>
                                    <button type="button" className="danger" onClick={() => void revokeGrant(g.id)} disabled={revokeBusy !== ""}>
                                      <Icon name={busy ? "clock" : "x"} size={14} /> {busy ? "撤销中…" : "确认撤销"}
                                    </button>
                                    <button type="button" className="ghost" onClick={() => setRevokeTarget("")} disabled={revokeBusy !== ""}>取消</button>
                                  </div>
                                ) : (
                                  <button type="button" className="danger" onClick={() => { setRevokeTarget(g.id); setRevokeErr(""); }} disabled={revokeBusy !== ""}>
                                    <Icon name="x" size={14} /> 撤销
                                  </button>
                                )}
                              </div>
                              <div className="mono" style={{ marginTop: 8, fontSize: 12, wordBreak: "break-word" }}>
                                <span className="muted">目标 </span>{g.target || "*"}
                                {g.method ? <span className="muted"> · 方法 {g.method}</span> : null}
                              </div>
                              <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>
                                <span className="muted" style={{ fontSize: 11.5 }}>对象 ID</span>
                                {ids.length > 0
                                  ? ids.map((oid) => <span key={oid} className="chip mono" style={{ fontSize: 10.5 }}>{oid}</span>)
                                  : <span className="muted" style={{ fontSize: 11.5 }}>未限定（批量授权 / 无对象 ID 动作）</span>}
                              </div>
                              <div className="row wrap" style={{ gap: "4px 14px", marginTop: 7, fontSize: 11.5, color: "var(--muted)" }}>
                                <span>授予人 <span className="mono">{g.granted_by || "operator"}</span></span>
                                <span title={absTime(g.created_at)}>创建 {relTime(g.created_at)}</span>
                                <span title={absTime(g.expires_at)}>到期 {absTime(g.expires_at)}{remain ? `（${remain}）` : ""}</span>
                                {g.last_used_at
                                  ? <span title={absTime(g.last_used_at)}>最近使用 {relTime(g.last_used_at)}</span>
                                  : <span>尚未使用</span>}
                                {g.note ? <span>备注：{g.note}</span> : null}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </Card>

                  {/* ---- 新建显式授权（仅操作员） ---- */}
                  <div ref={formRef} style={{ scrollMarginTop: 16 }}>
                    <Card
                      title={<span className="row" style={{ gap: 8 }}><Icon name="shield" size={15} /> 新建显式授权（仅操作员）</span>}
                      extra={<span className="chip bad"><Icon name="shield" size={12} /> 永不自动放行</span>}
                    >
                      {grantResult && (
                        <div className="banner" role="status" style={{ marginBottom: 12, alignItems: "center", borderColor: "var(--ok)", background: "var(--ok-soft, var(--surface-2))", color: "var(--ok)" }}>
                          <Icon name="check" size={15} />
                          <span style={{ flex: 1, lineHeight: 1.55 }}>
                            已授予显式授权 <span className="mono">{grantResult.id}</span>：{grantResult.summary}。状态已刷新，可在上方「有效授权」查看或撤销。
                          </span>
                          <button type="button" className="ghost icon" aria-label="关闭授权结果提示" onClick={() => setGrantResult(null)} style={{ border: "none", background: "transparent", color: "inherit", boxShadow: "none" }}>
                            <Icon name="x" size={14} />
                          </button>
                        </div>
                      )}
                      {grantErr && (
                        <div className="banner" role="alert" style={{ marginBottom: 12 }}>
                          <Icon name="x" size={15} /> <span>授权失败：{grantErr}</span>
                        </div>
                      )}

                      {confirm ? (
                        <div role="alertdialog" aria-modal="false" aria-label="确认授予安全授权" style={{ border: "1px solid var(--line-strong)", borderRadius: 12, padding: 14, background: "var(--surface-2)" }}>
                          <div className="row wrap" style={{ gap: 8, marginBottom: 10, justifyContent: "space-between" }}>
                            <div className="row" style={{ gap: 8 }}>
                              <Icon name="shield" size={16} />
                              <strong style={{ fontSize: 13.5 }}>确认授予显式授权？</strong>
                            </div>
                            <span className="chip bad">仅操作员 · 立即生效</span>
                          </div>
                          <KV items={[
                            { k: "任务", v: <span className="mono">{taskId}</span> },
                            { k: "工具 / 动作", v: <span className="mono">{confirm.body.tool} / {confirm.body.action}</span> },
                            { k: "目标", v: <span className="mono" style={{ wordBreak: "break-all" }}>{confirm.body.target}</span> },
                            { k: "方法", v: confirm.body.method ? <span className="mono">{confirm.body.method}</span> : "（未指定）" },
                            { k: "对象 ID", v: confirm.body.object_ids.length ? <span className="mono">{confirm.body.object_ids.join(", ")}</span> : "（未限定）" },
                            { k: "额度 / 有效期", v: `${confirm.body.max_actions} 次 / ${confirm.body.ttl_s} 秒` },
                            { k: "批量 allow_mass", v: confirm.body.allow_mass ? <span style={{ color: "var(--bad)", fontWeight: 600 }}>是（允许批量/大规模动作）</span> : "否" },
                            { k: "授予人", v: <span className="mono">{confirm.body.granted_by}</span> },
                            { k: "备注", v: confirm.body.note || "（无）" },
                          ]} />
                          {confirm.warnings.length > 0 && (
                            <div style={{ marginTop: 10, padding: "9px 11px", borderRadius: 10, border: "1px solid var(--warn)", background: "var(--surface)", color: "var(--warn)", fontSize: 12, lineHeight: 1.6 }}>
                              <div className="row" style={{ gap: 6, fontWeight: 650 }}><Icon name="bolt" size={14} /> 高范围/高风险提醒</div>
                              <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                                {confirm.warnings.map((w, i) => <li key={i}>{w}</li>)}
                              </ul>
                            </div>
                          )}
                          <details style={{ marginTop: 10 }}>
                            <summary className="muted" style={{ cursor: "pointer", fontSize: 12 }}>查看将提交的请求体（SafetyGrantRequest）</summary>
                            <pre className="mono" style={{ margin: "8px 0 0", padding: 10, borderRadius: 10, background: "var(--surface)", border: "1px solid var(--line)", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "var(--text-2)", fontSize: 11.5 }}>{JSON.stringify(confirm.body, null, 2)}</pre>
                          </details>
                          <div className="muted" style={{ fontSize: 11.5, marginTop: 10, lineHeight: 1.55 }}>
                            确认后授权立即写入任务 <span className="mono">{taskId}</span> 并生效；过期或用尽自动失效。提交后可随时在「有效授权」撤销，但已消费额度不回滚。
                          </div>
                          <div className="row wrap" style={{ justifyContent: "flex-end", gap: 8, marginTop: 12 }}>
                            <button type="button" className="ghost" onClick={() => setConfirm(null)} disabled={grantBusy}>
                              <Icon name="chevronLeft" size={14} /> 返回修改
                            </button>
                            <button type="button" className={confirm.warnings.length > 0 ? "danger" : "primary"} onClick={() => void submitGrant()} disabled={grantBusy}>
                              <Icon name={grantBusy ? "clock" : "check"} size={14} /> {grantBusy ? "提交中…" : "确认授予"}
                            </button>
                          </div>
                        </div>
                      ) : (
                        <form onSubmit={(e) => { e.preventDefault(); prepareGrant(); }} noValidate>
                          <div className="row wrap" style={{ gap: 6, marginBottom: 4 }}>
                            <span className="muted" style={{ fontSize: 11.5 }}>从围栏拦截消息的审批 JSON 快速填入示例（需按实际目标修改）：</span>
                            {GRANT_EXAMPLES.map((ex) => (
                              <button key={ex.label} type="button" className="ghost" style={{ padding: "4px 9px", height: "auto", fontSize: 11.5 }} onClick={() => applyExample(ex.form)} disabled={grantBusy}>
                                {ex.label}
                              </button>
                            ))}
                          </div>

                          <Field
                            label="工具（必填）"
                            hint="工具名，如 http_request / bash / run_oracle；* 表示任意工具（范围最大，不推荐）。建议直接照抄拦截消息 JSON 里的 tool。"
                          >
                            <input
                              id="safety-grant-tool"
                              value={grantForm.tool}
                              onChange={(e) => patchGrant({ tool: e.target.value })}
                              placeholder="例如 http_request / bash"
                              spellCheck={false}
                              autoComplete="off"
                              required
                              aria-required="true"
                              aria-label="工具 tool"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="动作（必填）"
                            hint="动作类型（assessment kind），如 http_delete / mass_write / credential_change / bash_destructive；* 表示任意动作（不推荐）。必须与拦截消息里的 action 完全一致。"
                          >
                            <input
                              id="safety-grant-action"
                              value={grantForm.action}
                              onChange={(e) => patchGrant({ action: e.target.value })}
                              placeholder="例如 http_delete / mass_write"
                              spellCheck={false}
                              autoComplete="off"
                              required
                              aria-required="true"
                              aria-label="动作 action"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="目标（必填）"
                            hint="支持 METHOD URL（如 DELETE http://host/path）、http://host/path、bash:<hash> 或 *（任意目标，不推荐）；直接照抄拦截消息里的 target 最稳妥。"
                          >
                            <input
                              id="safety-grant-target"
                              value={grantForm.target}
                              onChange={(e) => patchGrant({ target: e.target.value })}
                              placeholder="DELETE http://host/path 或 bash:<hash>"
                              spellCheck={false}
                              autoComplete="off"
                              required
                              aria-required="true"
                              aria-label="目标 target"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="方法（可选）"
                            hint="可选 HTTP/动作方法（DELETE / POST / PATCH / bash 等）；填写时须与动作的 method 一致，留空不限制方法。"
                          >
                            <input
                              id="safety-grant-method"
                              value={grantForm.method}
                              onChange={(e) => patchGrant({ method: e.target.value })}
                              placeholder="例如 DELETE（可留空）"
                              spellCheck={false}
                              autoComplete="off"
                              aria-label="方法 method"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="对象 ID"
                            hint="逗号/空格/中文逗号分隔，自动去重，最多 60 个。单对象 canary 必须点名对象；请以拦截消息 JSON 的 object_ids 为准（批量或 bash:<hash> 动作可能为空）。"
                          >
                            <input
                              id="safety-grant-objects"
                              value={grantForm.object_ids}
                              onChange={(e) => patchGrant({ object_ids: e.target.value })}
                              placeholder="例如 123, 456（逗号或空格分隔）"
                              spellCheck={false}
                              autoComplete="off"
                              aria-label="对象 ID object_ids"
                              style={{ fontFamily: "var(--mono)", fontSize: 12 }}
                            />
                          </Field>

                          <Field
                            label="最大动作数"
                            hint="本授权最多可消耗的对象/动作次数（1–200）。批量动作必须 allow_mass 且 max_actions ≥ 影响对象数；默认 1。"
                          >
                            <input
                              id="safety-grant-max"
                              type="number"
                              min={1}
                              max={200}
                              step={1}
                              value={grantForm.max_actions}
                              onChange={(e) => patchGrant({ max_actions: e.target.value })}
                              inputMode="numeric"
                              aria-label="最大动作数 max_actions"
                              style={{ maxWidth: 220 }}
                            />
                          </Field>

                          <Field
                            label="有效期(秒)"
                            hint="授权有效期 ttl_s（1–86400 秒），过期自动失效；默认 600 秒（10 分钟）。越短越安全。"
                          >
                            <input
                              id="safety-grant-ttl"
                              type="number"
                              min={1}
                              max={86400}
                              step={1}
                              value={grantForm.ttl_s}
                              onChange={(e) => patchGrant({ ttl_s: e.target.value })}
                              inputMode="numeric"
                              aria-label="有效期 ttl_s（秒）"
                              style={{ maxWidth: 220 }}
                            />
                          </Field>

                          <Field
                            label="批量授权"
                            hint="默认关闭。仅当确需批量/大规模动作时勾选；必须保证 max_actions ≥ 影响对象数，且 target 已收窄到授权范围。"
                          >
                            <label htmlFor="safety-grant-mass" className="row" style={{ gap: 8, cursor: "pointer", padding: "2px 0", userSelect: "none", width: "fit-content" }}>
                              <input
                                id="safety-grant-mass"
                                type="checkbox"
                                checked={grantForm.allow_mass}
                                onChange={(e) => patchGrant({ allow_mass: e.target.checked })}
                                style={CHECKBOX_STYLE}
                                aria-label="允许批量/大规模动作 allow_mass"
                              />
                              <span style={{ fontSize: 12.5 }}>允许批量/大规模动作（<span className="mono">allow_mass</span>）</span>
                            </label>
                          </Field>

                          <Field
                            label="备注"
                            hint="给审计/后续排查看的说明（最多 300 个字符）；建议写明哪个自建 canary 对象、授权原因与验证计划。"
                          >
                            <input
                              id="safety-grant-note"
                              value={grantForm.note}
                              onChange={(e) => patchGrant({ note: e.target.value })}
                              placeholder="例如：仅自建 canary 对象 id=123，验证后立即撤销"
                              spellCheck={false}
                              autoComplete="off"
                              aria-label="备注 note"
                            />
                          </Field>

                          <div className="form-actions" style={{ gap: 8 }}>
                            <button type="button" className="ghost" onClick={resetGrantForm} disabled={grantBusy}>
                              <Icon name="refresh" size={14} /> 重置表单
                            </button>
                            <button type="submit" className="primary" disabled={grantBusy}>
                              <Icon name="shield" size={14} /> 提交授权并确认范围
                            </button>
                          </div>
                        </form>
                      )}
                    </Card>
                  </div>

                  {/* ---- 最近安全事件（含拦截消息里的审批 JSON）---- */}
                  <Card
                    title={<span className="row" style={{ gap: 8 }}><Icon name="activity" size={15} /> 最近安全事件（{safetyEvents.length}）</span>}
                    extra={<span className="muted" style={{ fontSize: 11.5 }}>服务端返回最近 {Math.min(10, safetyEvents.length)} 条 · 拦截消息的审批 JSON 可一键填入上方表单</span>}
                  >
                    {safetyEvents.length === 0 ? (
                      <Empty icon="activity" title="暂无安全事件" hint="安全围栏的放行、阻断、授权与撤销都会记录在这里；worker 触碰破坏性动作后即可看到。" />
                    ) : (
                      <div className="stack" style={{ gap: 8 }}>
                        {[...safetyEvents].reverse().map((ev, i) => {
                          const approval = ev.approval;
                          return (
                            <div key={`${ev.id || "ev"}-${i}`} style={{ border: "1px solid var(--line)", borderRadius: 10, padding: "9px 11px", background: "var(--surface)" }}>
                              <div className="row wrap" style={{ gap: 6, justifyContent: "space-between" }}>
                                <div className="row wrap" style={{ gap: 6 }}>
                                  <span className={`chip ${effectTone(ev.effect)}`}>{SAFETY_EFFECT_LABEL[ev.effect || ""] || ev.effect || "安全事件"}</span>
                                  <span className="muted" style={{ fontSize: 11.5 }} title={absTime(ev.ts)}>{relTime(ev.ts)}</span>
                                  {ev.tool ? <span className="chip mono" style={{ fontSize: 10.5 }}>{ev.tool}</span> : null}
                                  {ev.kind ? <span className="chip mono" style={{ fontSize: 10.5 }}>{ev.kind}</span> : null}
                                  {ev.impact ? <span className="chip" style={{ fontSize: 10.5 }}>{ev.impact}</span> : null}
                                  {ev.mass ? <span className="chip bad">批量</span> : null}
                                </div>
                                {approval ? (
                                  <button type="button" className="ghost" style={{ padding: "4px 9px", fontSize: 11.5, height: "auto" }} onClick={() => fillFromApproval(ev)} title="把该拦截消息里的审批 JSON 填入上方授权表单（不会自动提交）">
                                    <Icon name="arrow" size={13} /> 填入授权表单
                                  </button>
                                ) : null}
                              </div>
                              <div className="mono" style={{ marginTop: 5, fontSize: 11.5, wordBreak: "break-word", color: "var(--text-2)" }}>
                                {[ev.method, ev.target].filter(Boolean).join(" ") || ev.summary || "—"}
                              </div>
                              {ev.message ? (
                                <div className="muted" style={{ marginTop: 3, fontSize: 11.5, lineHeight: 1.55, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{ev.message}</div>
                              ) : null}
                              {Array.isArray(ev.object_ids) && ev.object_ids.length > 0 ? (
                                <div className="row wrap" style={{ gap: 4, marginTop: 5 }}>
                                  <span className="muted" style={{ fontSize: 11 }}>对象 ID</span>
                                  {ev.object_ids.map((oid) => <span key={oid} className="chip mono" style={{ fontSize: 10.5 }}>{oid}</span>)}
                                  {ev.objects && ev.objects > 1 ? <span className="muted" style={{ fontSize: 11 }}>≈ {ev.objects} 个对象</span> : null}
                                </div>
                              ) : null}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </Card>

                  {/* ---- 高频动作指纹（重复阻断参考）---- */}
                  {Array.isArray(currentSafety.top_fingerprints) && currentSafety.top_fingerprints.length > 0 && (
                    <Card
                      title={<span className="row" style={{ gap: 8 }}><Icon name="target" size={15} /> 高频动作指纹（Top {currentSafety.top_fingerprints.length}）</span>}
                      extra={<span className="muted" style={{ fontSize: 11.5 }}>按执行 + 拒绝次数排序；重复触碰会触发 repeat_blocked</span>}
                    >
                      <table className="table">
                        <thead><tr><th>动作</th><th>工具</th><th>目标</th><th>执行</th><th>拒绝</th><th>canary</th></tr></thead>
                        <tbody>
                          {currentSafety.top_fingerprints.map((fp, i) => (
                            <tr key={`${fp.fingerprint || "fp"}-${i}`}>
                              <td className="mono">{fp.kind || "—"}</td>
                              <td className="mono">{fp.tool || "—"}</td>
                              <td className="mono muted" title={fp.target || ""} style={{ maxWidth: 360, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{fp.target || "—"}</td>
                              <td className="num">{fp.executed ?? 0}</td>
                              <td className="num">{fp.denied ?? 0}</td>
                              <td className="num">{fp.canary ?? 0}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </Card>
                  )}
                </div>
              </>
            ) : safetyLoading || (!!taskId && !safetyErr) ? (
              <Card>
                <Empty icon="clock" title="正在读取安全围栏状态…" hint="读取阻断统计、有效授权、写入预算与最近事件；仅操作员可授予授权，永不自动放行。" />
              </Card>
            ) : safetyErr ? (
              <Card>
                <div className="banner" role="alert" style={{ marginBottom: 10 }}>
                  <Icon name="x" size={15} /> <span>安全状态加载失败：{safetyErr}</span>
                </div>
                <div className="row wrap" style={{ gap: 8 }}>
                  <button type="button" className="ghost" onClick={() => void loadSafety(taskId)} disabled={safetyLoading}>
                    <Icon name="refresh" size={14} /> 重试
                  </button>
                  <span className="muted" style={{ fontSize: 11.5 }}>
                    任务 <span className="mono">{taskId}</span> 可能已删除，或当前登录态无权读取；可切换/刷新任务后重试。
                  </span>
                </div>
              </Card>
            ) : (
              <Card>
                <Empty
                  icon="shield"
                  title="选择任务以管理安全授权"
                  hint="安全授权按任务隔离；请在上方任务下拉框选择一个任务，随后会显示该任务的阻断统计、写入预算、有效授权、新建授权表单与最近安全事件。"
                />
              </Card>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
