"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Agent, Knowledge } from "@/lib/api";
import { Card, Empty, Icon, useToast } from "@/components/ui";

type Tab = "models" | "security" | "runtime" | "update" | "system";
const TABS: { key: Tab; label: string }[] = [
  { key: "models", label: "模型配置" },
  { key: "security", label: "安全与沙箱" },
  { key: "runtime", label: "运行参数" },
  { key: "update", label: "系统更新" },
  { key: "system", label: "系统与审计" },
];

export default function Settings() {
  const [tab, setTab] = useState<Tab>("models");
  const [agents, setAgents] = useState<Agent[]>([]);
  const [settings, setSettings] = useState<Record<string, unknown>>({});
  const [readonly, setReadonly] = useState<Record<string, string>>({});
  const [profiles, setProfiles] = useState<Record<string, unknown>[]>([]);
  const [knowledge, setKnowledge] = useState<Knowledge[]>([]);
  const [audit, setAudit] = useState<{ id: number; ts: string; action: string }[]>([]);
  const { push } = useToast();

  const load = () => {
    api.agents().then((r) => setAgents(r.items)).catch(() => {});
    api.settings().then((s) => {
      const { _readonly, ...rest } = s as Record<string, unknown> & { _readonly?: Record<string, string> };
      setSettings(rest);
      setReadonly(_readonly ?? {});
    }).catch(() => {});
    api.profiles().then((r) => setProfiles(r.items)).catch(() => {});
    api.knowledge().then((r) => setKnowledge(r.items)).catch(() => {});
    api.audit().then((r) => setAudit(r.items.slice(0, 20))).catch(() => {});
  };
  useEffect(load, []);

  const saveSettings = async (patch: Record<string, unknown>) => {
    const next = { ...settings, ...patch };
    setSettings(next);
    try {
      const r = await api.saveSettings(next) as any;
      const hot = (r?.hot ?? []).length, need = (r?.restart_required ?? []).length;
      const saved = Object.keys(r?.applied ?? {}).length;
      push("ok", `已热加载 ${hot}/${saved} 项` + (need ? `（${r.restart_required.join("、")} 需重启）` : "")
        + (r?.persisted?.length ? " · 已写入 .env" : ""));
    } catch (e) { push("err", String(e)); }
  };

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>设置</h1>
          <div className="sub">模型、安全边界、运行参数、系统更新；改完立即热加载（角色与知识库已独立成页）。</div>
        </div>
      </div>

      <div className="settings-layout">
        <div className="settings-nav">
          {TABS.map((t) => (
            <div key={t.key} className={`item ${tab === t.key ? "active" : ""}`} onClick={() => setTab(t.key)}>{t.label}</div>
          ))}
        </div>

        <div className="stack">
          {tab === "models" && <ModelsPanel profiles={profiles} onSaved={load} />}
          {tab === "security" && (
            <SecurityPanel settings={settings} readonly={readonly} onSave={saveSettings} />
          )}

          {tab === "runtime" && <RuntimePanel settings={settings} onSave={saveSettings} />}
          {tab === "update" && <UpdatePanel />}
          {tab === "system" && (
            <Card title="系统">
              <div className="kv">
                {Object.entries(readonly).map(([k, v]) => (
                  <><dt key={`${k}-k`}>{k}</dt><dd key={`${k}-v`} className="mono">{v}</dd></>
                ))}
              </div>
              <div className="divider" />
              <div className="row" style={{ justifyContent: "space-between" }}>
                <span className="muted" style={{ fontSize: 12 }}>最近审计</span>
                <a className="btn ghost" href="/api/audit" target="_blank" rel="noreferrer">导出 JSON</a>
              </div>
              <div style={{ marginTop: 8 }}>
                {audit.map((a) => (
                  <div key={a.id} className="row" style={{ justifyContent: "space-between", padding: "5px 0", borderBottom: "1px solid var(--line)" }}>
                    <span className="mono muted">{a.ts?.replace("T", " ").slice(0, 19)}</span>
                    <span className="mono">{a.action}</span>
                  </div>
                ))}
                {audit.length === 0 && <div className="muted">暂无记录</div>}
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}

function AgentsPanel({ agents, profiles, onSaved }: { agents: Agent[]; profiles: Record<string, unknown>[]; onSaved: () => void }) {
  const [sel, setSel] = useState("planner");
  const cur = agents.find((a) => a.key === sel);
  const [draft, setDraft] = useState<Agent | null>(null);
  const { push } = useToast();

  useEffect(() => { setDraft(cur ? { ...cur } : null); }, [sel, agents.length]);

  const save = async () => {
    if (!draft) return;
    try {
      await api.updateAgent(draft.key, {
        prompt: draft.prompt, tools: draft.tools, llm_profile: draft.llm_profile,
        max_steps: draft.max_steps, temperature: draft.temperature, enabled: draft.enabled,
      });
      push("ok", `${draft.key} 已保存`);
      onSaved();
    } catch (e) { push("err", String(e)); }
  };

  const reset = async () => {
    if (!draft) return;
    await api.resetAgent(draft.key);
    push("ok", "已恢复默认");
    onSaved();
  };

  return (
    <div className="grid-2" style={{ alignItems: "start" }}>
      <Card title="角色">
        <div className="stack">
          {agents.map((a) => (
            <div key={a.key} className={`chat-session ${sel === a.key ? "active" : ""}`} onClick={() => setSel(a.key)}>
              <div className="row" style={{ justifyContent: "space-between" }}>
                <span style={{ fontWeight: 600 }}>{a.name}</span>
                <span className="chip">{a.key}</span>
              </div>
              <div className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                {a.tools.length} 个工具 · 最多 {a.max_steps} 步 · {a.enabled ? "启用" : "停用"}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {draft ? (
        <Card title={`编辑：${draft.name}`} extra={<div className="row" style={{ gap: 8 }}>
          <button className="ghost" onClick={reset}>恢复默认</button>
          <button className="primary" onClick={save}><Icon name="check" size={14} /> 保存</button>
        </div>}>
          <div className="stack">
            <label className="field">
              <span className="label">系统提示词（留空则用内置模板）</span>
              <textarea value={draft.prompt} style={{ minHeight: 170 }} onChange={(e) => setDraft({ ...draft, prompt: e.target.value })} />
            </label>
            {draft.builtin_prompt && (
              <details className="card" style={{ padding: 10 }}>
                <summary style={{ cursor: "pointer", fontSize: 12.5 }}>查看内置提示词（当前留空时生效）</summary>
                <pre className="mono" style={{ whiteSpace: "pre-wrap", maxHeight: 240, overflow: "auto", marginTop: 8, fontSize: 11.5, color: "var(--text-dim)" }}>{draft.builtin_prompt}</pre>
              </details>
            )}
            <div className="field">
              <span className="label">可用工具（点选）</span>
              <div className="row wrap" style={{ gap: 6 }}>
                {TOOL_NAMES.map((t) => {
                  const on = draft.tools.includes(t);
                  return (
                    <span key={t} className={`tool-chip ${on ? "on" : ""}`}
                      onClick={() => setDraft({ ...draft, tools: on ? draft.tools.filter((x) => x !== t) : [...draft.tools, t] })}>
                      {t}
                    </span>
                  );
                })}
              </div>
            </div>
            <div className="grid-2">
              <label className="field">
                <span className="label">模型 Profile</span>
                <select value={draft.llm_profile} onChange={(e) => setDraft({ ...draft, llm_profile: e.target.value })}>
                  <option value="">跟随全局</option>
                  {profiles.map((p) => <option key={String(p.id)} value={String(p.name)}>{String(p.name)} · {String(p.model)}</option>)}
                </select>
              </label>
              <label className="field">
                <span className="label">最大步数</span>
                <input type="number" value={draft.max_steps} onChange={(e) => setDraft({ ...draft, max_steps: Number(e.target.value) })} />
              </label>
            </div>
            <div className="row" style={{ justifyContent: "space-between" }}>
              <span className="muted" style={{ fontSize: 12 }}>温度 {draft.temperature}</span>
              <input type="range" min={0} max={1} step={0.1} value={draft.temperature}
                onChange={(e) => setDraft({ ...draft, temperature: Number(e.target.value) })} style={{ width: 180 }} />
            </div>
          </div>
        </Card>
      ) : <Card><Empty icon="settings" title="选择左侧角色" /></Card>}
    </div>
  );
}

const TOOL_NAMES = ["graph_overview", "list_facts", "list_assets", "add_intent", "prove_goal",
  "http_request", "bash", "record_fact", "insert_assets", "report_finding", "search_all_worker_traces",
  "search_experience", "record_experience", "request_tool_approval", "read_file", "write_file",
  "create_task", "list_tasks", "get_task", "control_task", "add_hint"];


function UpdatePanel() {
  const [info, setInfo] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const { push } = useToast();

  const check = async () => {
    setBusy(true);
    try { setInfo(await api.updateCheck()); } catch (e) { setMsg(String(e)); }
    finally { setBusy(false); }
  };
  useEffect(() => { check(); }, []);

  return (
    <>
      <Card title="系统更新" extra={<button type="button" className="btn ghost" onClick={check} disabled={busy}>
        {busy ? "检查中…" : "检查更新"}</button>}>
        {info ? (
          <div className="kv">
            <span>当前版本</span><b>{info.current || info.version || "-"}</b>
            <span>最新版本</span><b>{info.latest || "-"}</b>
            <span>状态</span><b>{info.update_available ? "有可用更新" : "已是最新"}</b>
            {info.channel ? <><span>通道</span><b>{info.channel}</b></> : null}
          </div>
        ) : <div className="muted" style={{ fontSize: 13 }}>{msg || "检查中…"}</div>}
        {info?.notes ? (
          <pre className="scroll-y" style={{ maxHeight: 260, whiteSpace: "pre-wrap", fontSize: 12, marginTop: 10 }}>
{String(info.notes).slice(0, 4000)}
          </pre>
        ) : null}
      </Card>

      <Card title="更新设置">
        <div className="muted" style={{ fontSize: 13, lineHeight: 1.8 }}>
          更新会拉取最新代码并重启服务，正在跑的任务会被中断；建议在评测空档执行。
        </div>
        <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
          <button type="button" className="btn ghost" onClick={async () => {
            try { const r = await api.updateSettings(); push("ok", "已读取更新配置"); setInfo(r); }
            catch (e) { push("err", String(e)); }
          }}>读取更新配置</button>
        </div>
      </Card>
    </>
  );
}

function ModelsPanel({ profiles, onSaved }: { profiles: Record<string, unknown>[]; onSaved: () => void }) {
  const [info, setInfo] = useState<any>(null);
  const [form, setForm] = useState({ name: "", provider: "openai-compatible", model: "", base_url: "", api_key: "" });
  const [eff, setEff] = useState<{ source: string; provider: string; model: string } | null>(null);
  const [test, setTest] = useState<{ ok: boolean; latency_ms: number; reply?: string; error?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const { push } = useToast();

  const loadInfo = () => {
    api.llmModels().then(setInfo).catch(() => {});
    api.llmEffective().then(setEff).catch(() => {});
  };
  useEffect(() => { loadInfo(); }, []);

  const save = async () => {
    if (!form.name.trim() || !form.model.trim()) { push("err", "名称和模型 ID 必填"); return; }
    setBusy(true);
    try {
      await api.upsertProfile(form as any);
      push("ok", "已保存（立即生效）");
      setForm({ name: "", provider: "openai-compatible", model: "", base_url: "", api_key: "" });
      loadInfo(); onSaved();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  const setDefault = async (p: Record<string, unknown>) => {
    setBusy(true);
    try {
      await api.upsertProfile({ ...(p as any), role: "main", enabled: true, api_key: "" });
      push("ok", `已把「${p.name}」设为默认`);
      loadInfo(); onSaved();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  const runTest = async () => {
    setBusy(true);
    try { setTest(await api.llmTest() as any); } catch (e) { setTest({ ok: false, latency_ms: 0, error: String(e) }); }
    finally { setBusy(false); }
  };

  return (
    <>
      <Card title="当前生效"
            extra={<button type="button" className="btn ghost" onClick={runTest} disabled={busy}>
              {busy ? "测试中…" : "测试连通"}</button>}>
        {info?.current ? (
          <div className="kv">
            <span>Provider</span><b>{info.current.provider}</b>
            <span>模型</span><b>{info.current.model}</b>
            <span>Planner / Worker</span>
              <b>{info.current.planner} / {info.current.worker}</b>
            <span>Base URL</span><b className="mono">{info.current.base_url || "（默认）"}</b>
            <span>API Key</span><b>{info.current.has_key ? "已配置" : "未配置"}</b>
            <span>来源</span><b>{eff?.source || "-"}</b>
          </div>
        ) : <div className="muted" style={{ fontSize: 13 }}>读取中…</div>}
        {test ? (
          <div className={`banner ${test.ok ? "" : "err"}`} style={{ marginTop: 10 }}>
            {test.ok ? `连通正常 · ${test.latency_ms}ms · 回复：${(test.reply || "").slice(0, 60)}`
                     : `失败：${test.error || "未知错误"}`}
          </div>
        ) : null}
      </Card>

      <Card title={`已配置模型（${(info?.profiles || profiles || []).length}）`}>
        {(info?.profiles || profiles || []).length === 0 ? (
          <div className="muted" style={{ fontSize: 13 }}>还没有档案，只有环境变量里的默认模型。在下面添加。</div>
        ) : (
          <table className="table">
            <thead><tr><th>名称</th><th>Provider</th><th>模型</th><th>角色</th><th>启用</th><th /></tr></thead>
            <tbody>
              {(info?.profiles || profiles || []).map((p: any) => (
                <tr key={String(p.id ?? p.name)}>
                  <td className="cell-main">{p.name}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{p.provider}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{p.model}</td>
                  <td><span className="chip">{p.role || "main"}</span></td>
                  <td><span className={`chip ${p.enabled ? "chip-ok" : "chip-muted"}`}>{p.enabled ? "是" : "否"}</span></td>
                  <td>
                    <button type="button" className="btn ghost" disabled={busy}
                            onClick={() => setDefault(p)}>设为默认</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="添加模型">
        <div className="grid2">
          <label className="field"><span className="label">名称</span>
            <input value={form.name} placeholder="deepseek-flash" onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
          <label className="field"><span className="label">Provider</span>
            <select className="input" value={form.provider}
                    onChange={(e) => setForm({ ...form, provider: e.target.value })}>
              {["openai-compatible", "openai", "anthropic", "deepseek", "ollama", "azure"].map((x) => (
                <option key={x} value={x}>{x}</option>
              ))}
            </select></label>
          <label className="field"><span className="label">模型 ID</span>
            <input list="model-suggest" value={form.model} placeholder="deepseek-v4.1-flash"
                   onChange={(e) => setForm({ ...form, model: e.target.value })} />
            <datalist id="model-suggest">
              {(info?.suggested || []).map((m: string) => <option key={m} value={m} />)}
            </datalist></label>
          <label className="field"><span className="label">Base URL</span>
            <input value={form.base_url} placeholder="https://gateway/v1"
                   onChange={(e) => setForm({ ...form, base_url: e.target.value })} /></label>
          <label className="field"><span className="label">API Key</span>
            <input type="password" value={form.api_key} placeholder="留空则沿用已有"
                   onChange={(e) => setForm({ ...form, api_key: e.target.value })} /></label>
        </div>
        <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
          <button type="button" className="primary" onClick={save} disabled={busy}>
            <Icon name="plus" size={14} /> 添加
          </button>
        </div>
      </Card>
    </>
  );
}

function SecurityPanel({ settings, readonly, onSave }: { settings: Record<string, unknown>; readonly: Record<string, string>; onSave: (p: Record<string, unknown>) => void }) {
  const b = (k: string) => Boolean(settings[k]);
  const n = (k: string) => Number(settings[k] ?? 0);
  const [oast, setOast] = useState(String(settings.oast_base_url ?? ""));
  useEffect(() => setOast(String(settings.oast_base_url ?? "")), [settings.oast_base_url]);
  return (
    <div className="stack">
      <Card title="访问边界">
        <div className="row-line">
          <div><div style={{ fontSize: 13, fontWeight: 550 }}>允许访问内网</div>
            <div className="muted" style={{ fontSize: 11.5 }}>默认关闭；开启后仍只允许 scope 内地址</div></div>
          <button className={b("allow_private_targets") ? "danger" : "primary"}
            onClick={() => onSave({ allow_private_targets: !b("allow_private_targets") })}>
            {b("allow_private_targets") ? "已开启（慎用）" : "已关闭"}
          </button>
        </div>
        <div className="row-line">
          <div><div style={{ fontSize: 13, fontWeight: 550 }}>高危命令需审批</div>
            <div className="muted" style={{ fontSize: 11.5 }}>ask 档命令会挂起等人工放行</div></div>
          <button className={b("bash_requires_approval") ? "primary" : ""}
            onClick={() => onSave({ bash_requires_approval: !b("bash_requires_approval") })}>
            {b("bash_requires_approval") ? "开启" : "关闭"}
          </button>
        </div>
        <div className="row-line">
          <div><div style={{ fontSize: 13, fontWeight: 550 }}>允许 bash</div>
            <div className="muted" style={{ fontSize: 11.5 }}>关闭后只能走 HTTP 工具</div></div>
          <button className={b("bash_enabled") ? "primary" : ""}
            onClick={() => onSave({ bash_enabled: !b("bash_enabled") })}>{b("bash_enabled") ? "开启" : "关闭"}</button>
        </div>
        <div className="row-line">
          <div><div style={{ fontSize: 13, fontWeight: 550 }}>允许操作员接管</div>
            <div className="muted" style={{ fontSize: 11.5 }}>关闭后 captcha/SMS/2FA/browser 接管 API 均拒绝；egress 审批不受影响</div></div>
          <button className={b("operator_takeover_enabled") ? "primary" : ""}
            onClick={() => onSave({ operator_takeover_enabled: !b("operator_takeover_enabled") })}>
            {b("operator_takeover_enabled") ? "开启" : "关闭"}
          </button>
        </div>
        <div className="row-line">
          <div><div style={{ fontSize: 13, fontWeight: 550 }}>元数据地址</div>
            <div className="muted" style={{ fontSize: 11.5 }}>169.254.169.254 等永久拒绝（代码级）</div></div>
          <span className="chip ok">已启用</span>
        </div>
      </Card>
      <Card title="OAST 带外回连">
        <div className="field">
          <span className="label">回调基地址（目标必须能访问到本服务）</span>
          <div className="row" style={{ gap: 8, alignItems: "stretch" }}>
            <input value={oast} placeholder="http://<目标可达的 IP 或域名>:8787"
                   onChange={(e) => setOast(e.target.value)} />
            <button type="button" className="primary" onClick={() => onSave({ oast_base_url: oast.trim() })}>
              保存 OAST 配置
            </button>
          </div>
          <div className="hint" style={{ marginTop: 8 }}>
            保存后立即热更新，写入后台配置；SSRF / XXE / 盲打使用的 <code>oast_new</code> 回连地址会切换到此地址。
            公网目标需要公网 IP / 域名或端口转发；保存后可打开 <code>/oast/preflight</code> 验证本机可达性。
          </div>
        </div>
      </Card>
      <Card title="沙箱">
        <div className="grid-2">
          <label className="field"><span className="label">后端</span>
            <select value={String(settings.sandbox_backend ?? "auto")} onChange={(e) => onSave({ sandbox_backend: e.target.value })}>
              {["auto", "local", "docker"].map((x) => <option key={x}>{x}</option>)}
            </select></label>
          <label className="field"><span className="label">网络模式</span>
            <select value={String(settings.sandbox_network ?? "bridge")} onChange={(e) => onSave({ sandbox_network: e.target.value })}>
              {["bridge", "none"].map((x) => <option key={x}>{x}</option>)}
            </select></label>
          <label className="field"><span className="label">镜像</span>
            <input value={String(settings.sandbox_image ?? "")} onChange={(e) => onSave({ sandbox_image: e.target.value })} /></label>
          <label className="field"><span className="label">内存 (MB)</span>
            <input type="number" value={n("sandbox_memory_mb")} onChange={(e) => onSave({ sandbox_memory_mb: Number(e.target.value) })} /></label>
        </div>
        <div className="hint" style={{ marginTop: 8 }}>当前数据目录：{readonly.data_dir}（只读）</div>
      </Card>
    </div>
  );
}

function KnowledgePanel({ items, onChanged }: { items: Knowledge[]; onChanged: () => void }) {
  const [q, setQ] = useState("");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [hits, setHits] = useState<Knowledge[] | null>(null);
  const { push } = useToast();

  const add = async () => {
    if (title.trim().length < 2 || body.trim().length < 2) return;
    await api.addKnowledge({ title, body, tags: [] });
    setTitle(""); setBody("");
    push("ok", "已入库");
    onChanged();
  };
  const search = async () => {
    if (!q.trim()) { setHits(null); return; }
    const r = await api.searchKnowledge(q);
    setHits(r.items);
  };

  return (
    <div className="stack">
      <Card title="检索测试">
        <div className="row">
          <input value={q} placeholder="例如：SQL 注入 先测什么" onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && search()} />
          <button onClick={search}><Icon name="search" size={14} /> 检索</button>
        </div>
        {hits && (
          <div className="stack" style={{ marginTop: 10 }}>
            {hits.length === 0 ? <div className="muted">无命中</div> : hits.map((h) => (
              <div key={h.id} className="insight info">
                <strong style={{ fontSize: 13 }}>{h.title}</strong>
                <div className="muted" style={{ fontSize: 12, marginTop: 4, whiteSpace: "pre-wrap" }}>{(h.body || "").slice(0, 300)}</div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title="手动入库">
        <div className="stack">
          <input value={title} placeholder="标题：一句话结论" onChange={(e) => setTitle(e.target.value)} />
          <textarea value={body} placeholder="什么有效 / 什么无效 / 下次怎么做" onChange={(e) => setBody(e.target.value)} />
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button className="primary" onClick={add}><Icon name="plus" size={14} /> 入库</button>
          </div>
        </div>
      </Card>

      <Card title={`知识库（${items.length}）`}>
        {items.length === 0 ? <Empty icon="search" title="还是空的" hint="任务结束会自动沉淀经验；也可以手动加。" /> : (
          <div className="stack">
            {items.map((k) => (
              <div key={k.id} className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", gap: 12, padding: "8px 0", borderBottom: "1px solid var(--line)" }}>
                <div style={{ minWidth: 0 }}>
                  <div className="row" style={{ gap: 8 }}>
                    <span className="chip">{k.kind}</span>
                    <strong style={{ fontSize: 13 }}>{k.title}</strong>
                  </div>
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>{(k.body || "").slice(0, 160)}</div>
                </div>
                <button className="ghost icon" onClick={async () => { await api.deleteKnowledge(k.id); onChanged(); }} title="删除">
                  <Icon name="x" size={14} />
                </button>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function RuntimePanel({ settings, onSave }: { settings: Record<string, unknown>; onSave: (p: Record<string, unknown>) => void }) {
  const rows: [string, string, string][] = [
    ["worker_count", "每任务并发意图", "Send 扇出规模"],
    ["max_rounds", "最大规划轮次", "到达后收尾"],
    ["max_steps", "单意图最大步数", "worker ReAct 预算"],
    ["planner_max_intents", "每轮最大意图数", "控制审批并发"],
    ["task_timeout_s", "任务超时 (s)", "长任务 deadline"],
    ["task_token_budget", "任务 token 预算", "预留熔断"],
    ["tool_timeout_s", "工具超时 (s)", "单次 bash/http"],
    ["rag_top_k", "RAG 召回条数", "注入 prompt 的经验数"],
    ["chat_max_turns", "对话最大工具轮次", "防止对话里无限调工具"],
  ];
  return (
    <Card title="运行参数">
      {rows.map(([k, label, hint]) => (
        <div className="row-line" key={k}>
          <div><div style={{ fontSize: 13, fontWeight: 550 }}>{label}</div>
            <div className="muted" style={{ fontSize: 11.5 }}>{hint} · <span className="mono">{k}</span></div></div>
          <input type="number" value={Number(settings[k] ?? 0)} style={{ width: 120 }}
            onChange={(e) => onSave({ [k]: Number(e.target.value) })} />
        </div>
      ))}
      <div className="row-line">
        <div><div style={{ fontSize: 13, fontWeight: 550 }}>RAG 启用</div>
          <div className="muted" style={{ fontSize: 11.5 }}>关闭后不检索、不注入经验</div></div>
        <button className={settings.rag_enabled ? "primary" : ""} onClick={() => onSave({ rag_enabled: !settings.rag_enabled })}>
          {settings.rag_enabled ? "开启" : "关闭"}
        </button>
      </div>
    </Card>
  );
}
