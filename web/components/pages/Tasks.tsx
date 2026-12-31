"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Stats, Task } from "@/lib/types";
import { Card, Empty, Icon, StatusPill, relTime, useToast } from "@/components/ui";
import { useGlobalActivity } from "@/lib/useGlobalActivity";
import OperatorHandoffPanel from "@/components/OperatorHandoffPanel";

function firstScopeTarget(scopeText: string): string {
  const first = String(scopeText || "").split(/[\n,，]/).map((s) => s.trim()).find(Boolean) || "";
  if (!first) return "";
  try {
    if (/^https?:\/\//i.test(first)) return new URL(first).host;
  } catch { /* ignore malformed URL */ }
  return first.replace(/^https?:\/\//i, "").split("/")[0].slice(0, 48);
}

function suggestedTitle(tpl: any, scopeText: string): string {
  const base = String(tpl?.title || tpl?.name || "任务").replace(/\s*[·\-]\s*$/, "").trim() || "任务";
  const host = firstScopeTarget(scopeText);
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return [base, host, stamp].filter(Boolean).join(" · ").slice(0, 200);
}

export default function Tasks({ onOpen }: { onOpen: (id: string) => void }) {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [total, setTotal] = useState(0);
  // 统计卡的三个数字必须是**全库**口径，不是当前页（之前用 tasks.length 算，
  // 第 2 页显示的"全部"就变成 20 了）。后端 /api/stats 已经是全量聚合，直接用它。
  const [stats, setStats] = useState<Stats | null>(null);
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState(false);
  const [goal, setGoal] = useState("");
  const [scope, setScope] = useState("");
  const [title, setTitle] = useState("");
  const [titleTouched, setTitleTouched] = useState(false);
  const [selectedTemplate, setSelectedTemplate] = useState("");
  const [renamingId, setRenamingId] = useState("");
  const [renameText, setRenameText] = useState("");
  const [renamingBusy, setRenamingBusy] = useState(false);
  const [mode, setMode] = useState("assessment");
  const [successCriteria, setSuccessCriteria] = useState("");
  const [templates, setTemplates] = useState<any[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [allTasks, setAllTasks] = useState<Task[]>([]);
  const [searching, setSearching] = useState(false);
  const [takeoverEnabled, setTakeoverEnabled] = useState(false);
  const { push } = useToast();

  const openCreate = () => {
    setGoal(""); setScope(""); setTitle(""); setTitleTouched(false);
    setSelectedTemplate(""); setMode("assessment"); setSuccessCriteria("");
    setErr(""); setOpen(true);
  };

  // 分页 + 精简字段：列表页每 5 秒轮询一次，一次拉全部会让 payload 和重渲染都变重
  const PAGE = 20;
  const load = () => {
    api
      .tasks({ limit: PAGE, offset: page * PAGE, brief: 1,
               status: statusFilter === "all" ? undefined : statusFilter })
      .then((r) => { setTasks(r.items); setTotal(r.total || r.items.length); })
      .catch((e) => setErr(String(e)));
    // 统计与分页分开取：列表只有 20 条，卡片要的是全库
    api.stats().then(setStats).catch(() => {});
  };
  useEffect(() => { load(); }, [page, statusFilter]);
  useEffect(() => {
    api.settings()
      .then((s) => setTakeoverEnabled(Boolean(s.operator_takeover_enabled)))
      .catch(() => setTakeoverEnabled(false));
  }, []);
  useGlobalActivity(() => {
    if (document.visibilityState === "visible") load();
  });

  useEffect(() => {
    api.taskTemplates().then((r) => setTemplates(r.items || [])).catch(() => {});
  }, []);

  // 总览的“新建任务”通过 ?new=1 打开抽屉，然后清掉 query，避免刷新继续弹。
  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    if (p.get("new") === "1") {
      openCreate();
      p.delete("new");
      window.history.replaceState({}, "", window.location.pathname + (p.toString() ? `?${p}` : ""));
    }
  }, []);

  // 全库搜索（不改后端）：搜索时才分页拉全量（brief=0 保留 goal/scope），最多 2000 条。
  const searchingMode = query.trim().length > 0;
  useEffect(() => {
    if (!searchingMode) { setAllTasks([]); setSearching(false); return; }
    let alive = true;
    const timer = window.setTimeout(async () => {
      setSearching(true);
      try {
        const out: Task[] = [];
        let offset = 0;
        for (let i = 0; i < 10; i++) {
          const r = await api.tasks({ limit: 200, offset, brief: 0,
                                      status: statusFilter === "all" ? undefined : statusFilter });
          out.push(...r.items);
          offset += r.items.length;
          if (!r.items.length || r.items.length < 200 || !r.has_more) break;
        }
        if (alive) setAllTasks(out);
      } catch (e) {
        if (alive) setErr(String(e));
      } finally {
        if (alive) setSearching(false);
      }
    }, 260);
    return () => { alive = false; window.clearTimeout(timer); };
  }, [searchingMode, statusFilter]);

  const applyTemplate = (tpl: any) => {
    const nextScope = tpl.scope || "";
    setSelectedTemplate(String(tpl.id ?? tpl.name ?? ""));
    setGoal(tpl.goal || "");
    setScope(nextScope);
    setMode(tpl.mode || "general");
    setSuccessCriteria(tpl.success_criteria || "");
    // 模板只提供建议标题；用户手动改过标题后，切换模板不再覆盖。
    if (!titleTouched || !title.trim()) {
      setTitle(suggestedTitle(tpl, nextScope));
      setTitleTouched(false);
    }
  };

  const create = async () => {
    const scopes = scope.split(/[\n,，]/).map((s) => s.trim()).filter(Boolean);
    if (goal.trim().length < 4) { setErr("目标至少 4 个字"); return; }
    if (!scopes.length) { setErr("至少填一条授权范围"); return; }
    setBusy(true); setErr("");
    try {
      const t = await api.createTask({
        goal: goal.trim(), scope: scopes, title: title.trim() || undefined,
        mode, success_criteria: successCriteria.trim(),
      });
      push("ok", `任务已创建：${t.title || t.id}`);
      setOpen(false); setGoal(""); setScope(""); setTitle(""); setTitleTouched(false);
      setSelectedTemplate(""); setMode("assessment"); setSuccessCriteria("");
      await load();
      onOpen(t.id);
    } catch (e) { setErr(String(e)); push("err", String(e)); }
    finally { setBusy(false); }
  };

  const commitRename = async (t: Task) => {
    const next = renameText.trim();
    if (!next) { setErr("标题不能为空"); return; }
    if (next === (t.title || "")) { setRenamingId(""); return; }
    setRenamingBusy(true);
    try {
      const updated = await api.renameTask(t.id, next);
      push("ok", `已重命名为：${updated.title || next}`);
      setRenamingId(""); setRenameText("");
      await load();
    } catch (e) { push("err", String(e)); }
    finally { setRenamingBusy(false); }
  };

  // 全库口径：优先 /api/stats；拿不到时退回"当前页 + 服务端 total"的保守估计
  const allCount = stats?.tasks ?? total;
  const running = stats?.running ?? tasks.filter((t) => t.status === "running").length;
  const done = stats?.done ?? tasks.filter((t) => t.status === "done").length;
  const searchSource = searchingMode ? allTasks : tasks;
  const shown = searchSource.filter((t) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return [t.title, t.goal, t.id, ...(t.scope || [])]
      .some((x) => String(x || "").toLowerCase().includes(q));
  });

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>任务</h1>
          <div className="sub">在跑什么、卡在哪、产出了什么 —— 一眼看完。新建收在右侧抽屉里。</div>
        </div>
        <div className="spacer" />
        <button className="primary" onClick={openCreate}>
          <Icon name="plus" size={15} /> 新建任务
        </button>
      </div>

      {err && <div className="banner"><Icon name="x" size={15} /> {err}</div>}

      <div className="cards" style={{ marginBottom: 16 }}>
        <Card className="stat"><div className="k"><Icon name="tasks" size={15} /> 全部</div><div className="v num">{allCount}</div></Card>
        <Card className="stat accent"><div className="k"><Icon name="activity" size={15} /> 运行中</div><div className="v num">{running}</div></Card>
        <Card className="stat"><div className="k"><Icon name="check" size={15} /> 已完成</div><div className="v num">{done}</div></Card>
      </div>

      {takeoverEnabled && (
        <div style={{ marginBottom: 16 }}>
          <OperatorHandoffPanel tasks={tasks} onOpen={onOpen} />
        </div>
      )}

      <Card title={`任务列表（${total}）`}>
        <div className="task-toolbar">
          <div className="task-search">
            <Icon name="search" size={14} />
            <input value={query} onChange={(e) => setQuery(e.target.value)}
                   placeholder="搜索标题 / 目标 / ID / 范围…" />
          </div>
          <div className="seg">
            {[
              ["all", "全部"], ["running", "运行中"], ["done", "已完成"],
              ["stopped", "已停止"], ["queued", "排队中"],
            ].map(([v, label]) => (
              <button key={v} type="button" className={statusFilter === v ? "on" : ""}
                      onClick={() => { setStatusFilter(v); setPage(0); }}>
                {label}
              </button>
            ))}
          </div>
          <span className="muted task-count">显示 {shown.length} / {tasks.length}</span>
          {searchingMode ? (
            <span className="chip"><Icon name="search" size={12} /> {searching ? "全库搜索中…" : `全库命中 ${shown.length} 条`}</span>
          ) : (
            <div className="task-pager">
              <button className="ghost icon" disabled={page === 0} onClick={() => setPage((p) => Math.max(0, p - 1))} title="上一页">
                <Icon name="chevronLeft" size={15} />
              </button>
              <span className="mono" style={{ fontSize: 12, opacity: 0.75 }}>
                {page + 1}/{Math.max(1, Math.ceil(total / PAGE))}
              </span>
              <button className="ghost icon" disabled={(page + 1) * PAGE >= total} onClick={() => setPage((p) => p + 1)} title="下一页">
                <Icon name="chevronRight" size={15} />
              </button>
              <button className="ghost icon" onClick={load} title="刷新"><Icon name="refresh" size={15} /></button>
            </div>
          )}
        </div>
        {tasks.length === 0 ? (
          <Empty icon="tasks" title="还没有任务" hint="点右上角「新建任务」，或者去「对话」直接说需求。"
            action={<button className="primary" onClick={() => setOpen(true)}><Icon name="plus" size={14} /> 新建任务</button>} />
        ) : shown.length === 0 ? (
          searching ? (
            <Empty icon="search" title="正在全库搜索…" hint="按标题、目标、ID、范围检索全部任务。" />
          ) : (
            <Empty icon="search" title="没有匹配的任务" hint="换个关键词或清除状态筛选。"
              action={<button onClick={() => { setQuery(""); setStatusFilter("all"); }}>清除筛选</button>} />
          )
        ) : (
          <table className="table">
            <thead>
              <tr><th>任务</th><th>状态</th><th>轮次</th><th>产出</th><th>范围</th><th>创建</th><th /></tr>
            </thead>
            <tbody>
              {shown.map((t) => (
                <tr key={t.id} className="clickable" onClick={() => { if (renamingId !== t.id) onOpen(t.id); }}>
                  <td>
                    {renamingId === t.id ? (
                      <div className="row" style={{ gap: 6 }} onClick={(e) => e.stopPropagation()}>
                        <input autoFocus value={renameText} maxLength={200}
                          onChange={(e) => setRenameText(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") { e.preventDefault(); commitRename(t); }
                            if (e.key === "Escape") { setRenamingId(""); setRenameText(""); }
                          }}
                          style={{ minWidth: 180 }} />
                        <button type="button" className="primary" disabled={renamingBusy}
                          onClick={() => commitRename(t)}>保存</button>
                        <button type="button" className="ghost"
                          onClick={() => { setRenamingId(""); setRenameText(""); }}>取消</button>
                      </div>
                    ) : (
                      <div className="cell-main" title={t.title || t.goal || t.id}>{(t.title || t.goal || t.id).slice(0, 42)}</div>
                    )}
                    <div className="cell-sub mono">{t.id}</div>
                  </td>
                  <td>
                    <StatusPill status={t.status} />
                    {(t as any).status_label ? (
                      <span className="muted" style={{ fontSize: 11, marginLeft: 6 }}>
                        {(t as any).status_label}
                      </span>
                    ) : null}
                    {(t as any).achieved ? <span className="chip chip-ok" style={{ marginLeft: 6 }}>达成</span> : null}
                  </td>
                  <td className="num" title="总轮次 = 规划轮 + 补位轮（docs/262）">
                    {t.rounds}
                    <div className="muted" style={{ fontSize: 11, fontWeight: 400 }}>
                      规划 {Number((t as any).plan_rounds || 0)} / 补位 {Number((t as any).refill_rounds || 0)}
                    </div>
                  </td>
                  <td>
                    <div className="row" style={{ gap: 6 }}>
                      <span className="chip">{t.counts?.facts ?? 0} 事实</span>
                      <span className="chip">{t.counts?.assets ?? 0} 资产</span>
                      {(t.counts?.findings ?? 0) > 0 && <span className="chip bad">{t.counts?.findings} 漏洞</span>}
                    </div>
                  </td>
                  <td className="mono muted" style={{ maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{(t.scope || []).join(", ") || "—"}</td>
                  <td className="muted">{relTime(t.created_at)}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <button className="ghost" title="重命名任务"
                      onClick={() => { setRenamingId(t.id); setRenameText(t.title || ""); }}>
                      重命名
                    </button>
                    <button
                      className="ghost"
                      title="删除任务（含其事实/漏洞/工作区）"
                      onClick={async () => {
                        if (!confirm(`删除任务「${t.title || t.id}」？事实、漏洞、工作区都会删掉。`)) return;
                        try {
                          await api.deleteTask(t.id);
                          push("ok", "已删除");
                          load();
                        } catch (e) {
                          push("err", String(e));
                        }
                      }}
                    >
                      <Icon name="x" size={14} /> 删除
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      {open && (
        <>
          <div className="drawer-mask" onClick={() => setOpen(false)} />
          <aside className="drawer" role="dialog" aria-modal="true">
            <div className="drawer-head">
              <div>
                <div className="drawer-title">新建任务</div>
                <div className="drawer-sub">目标写清楚，范围写具体</div>
              </div>
              <button type="button" className="ghost icon" onClick={() => setOpen(false)} title="关闭">
                <Icon name="x" size={16} />
              </button>
            </div>

            <div className="drawer-body">
              <div className="stack">
                {templates.length > 0 ? (
                  <div className="form-section">从模板开始（可选）</div>
                ) : null}
                {templates.length > 0 ? (
                  <div className="chip-grid" style={{ marginBottom: 4 }}>
                    {templates.map((tp) => (
                      <button key={tp.id} type="button"
                              className={`btn ${selectedTemplate === String(tp.id) ? "primary" : "ghost"}`}
                              onClick={() => applyTemplate(tp)} title={tp.hint || ""}>
                        {tp.name}
                      </button>
                    ))}
                  </div>
                ) : null}

                <div className="form-section">任务信息</div>
                <label className="field">
                  <span className="field-label">标题（可选）</span>
                  <span className="field-control">
                    <input value={title} placeholder="留空自动生成；或填写自定义名称" maxLength={200}
                           onChange={(e) => { setTitle(e.target.value); setTitleTouched(true); }} />
                  </span>
                  <span className="field-hint">模板会填入建议标题；手动改过后再切换模板不会覆盖。留空或重名时后端会自动生成唯一标题。</span>
                </label>
                <label className="field">
                  <span className="field-label">最终目标</span>
                  <span className="field-control">
                    <textarea value={goal}
                              placeholder="对 staging.example.com 做基础评估：确认真实暴露面、验证高危入口，并给出可复现证据"
                              onChange={(e) => setGoal(e.target.value)} />
                  </span>
                  <span className="field-hint">写「可验证的结论」，不要写“扫一遍”。</span>
                </label>
                <label className="field">
                  <span className="field-label">任务模式</span>
                  <span className="field-control">
                    <select value={mode} onChange={(e) => setMode(e.target.value)}>
                      <option value="assessment">漏洞评估（全量发现 + 报告，推荐）</option>
                      <option value="general">通用（漏洞/证据/报告）</option>
                    </select>
                  </span>
                  <span className="field-hint">当前模板均为真实 Web/API 评估；不再提供 CTF/flag 评测模板。</span>
                </label>
                <label className="field">
                  <span className="field-label">完成标准（可选）</span>
                  <span className="field-control">
                    <textarea value={successCriteria}
                              placeholder="例如：输出高/中危 finding 报告、证据索引与缺口；或说明未发现高/中危"
                              onChange={(e) => setSuccessCriteria(e.target.value)} />
                  </span>
                  <span className="field-hint">写清什么才算完成，避免模型把 finding 当终态。</span>
                </label>
                <label className="field">
                  <span className="field-label">授权范围</span>
                  <span className="field-control">
                    <textarea value={scope}
                              placeholder={"example.com\n10.0.0.0/24\nhttps://app.example.com"}
                              onChange={(e) => setScope(e.target.value)} />
                  </span>
                  <span className="field-hint">一行一个；范围之外一律拦截。</span>
                </label>

                {err && <div className="banner err"><Icon name="x" size={15} /> {err}</div>}
              </div>
            </div>

            <div className="drawer-foot">
              <button type="button" className="btn ghost" onClick={() => setOpen(false)}>取消</button>
              <button type="button" className="primary" disabled={busy} onClick={create}>
                <Icon name={busy ? "clock" : "play"} size={15} /> {busy ? "创建中…" : "创建并开始"}
              </button>
            </div>
          </aside>
        </>
      )}
    </div>
  );
}
