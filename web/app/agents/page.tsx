"use client";
import { useEffect, useState } from "react";
import DataPage from "@/components/pages/DataPage";
import { Field, KV, Toggle, useConfirm, useToast } from "@/components/ui";
import { api } from "@/lib/api";

/** 通知 DataPage 重新调用 loader，替代整页 reload。 */
function refreshAgents() {
  window.dispatchEvent(new Event("qsight:refresh"));
}

/** 关闭 DataPage 详情抽屉（它监听 Esc）并刷新列表，用于删除/重置后。 */
function closeDrawerAndRefresh() {
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  refreshAgents();
}

/** Agent 角色：列表 → 抽屉看/改全部可配置项（提示词、工具、模型档、步数、温度、启用）。 */
export default function Page() {
  return (
    <DataPage<any>
      title="Agent 角色"
      subtitle="每个角色的提示词、工具集、模型档、步数、温度都可改，保存即生效"
      loader={async () => (await api.agents()).items || []}
      rowKey={(r) => r.key}
      searchKeys={(r) => `${r.key} ${r.name} ${r.role}`}
      createLabel="新建角色"
      renderCreate={(close) => <AgentForm onDone={close} />}
      columns={[
        { key: "key", label: "key", width: 120 },
        { key: "name", label: "名称", width: 130 },
        { key: "role", label: "职责", width: 300,
          render: (r: any) => <span title={r.role}>{String(r.role || "").slice(0, 36)}</span> },
        { key: "tools", label: "工具", width: 64, render: (r: any) => String((r.tools || []).length) },
        { key: "llm_profile", label: "模型档", width: 96,
          render: (r: any) => <span className="mono">{r.llm_profile || "默认"}</span> },
        { key: "max_steps", label: "步数", width: 56 },
        { key: "temperature", label: "温度", width: 56 },
        { key: "enabled", label: "启用", width: 64,
          render: (r: any) => <span className={`chip ${r.enabled ? "chip-ok" : "chip-muted"}`}>{r.enabled ? "是" : "否"}</span> },
      ]}
      detail={(r) => (r ? <AgentDetail row={r} /> : null)}
    />
  );
}

/** 新建：只暴露必填与常用项，其余走默认 */
/** 新建：基本信息 + 运行参数 + 工具 + 提示词（都可选，留空走默认） */
function AgentForm({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({
    key: "", name: "", role: "", prompt: "", llm_profile: "",
    max_steps: 12, temperature: 0.2, enabled: true,
  });
  const [tools, setTools] = useState<string[]>([]);
  const [allTools, setAllTools] = useState<string[]>([]);
  const [profiles, setProfiles] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const { push } = useToast();

  useEffect(() => {
    api.agents().then((r) => {
      const set = new Set<string>();
      (r.items || []).forEach((a: any) => (a.tools || []).forEach((t: string) => set.add(t)));
      setAllTools([...set].sort());
    }).catch(() => {});
    api.llmProfiles().then((r) => setProfiles((r.items || []).map((p: any) => p.name))).catch(() => {});
  }, []);

  const submit = async () => {
    if (!form.key.trim()) { push("err", "key 必填（英文标识）"); return; }
    setBusy(true);
    try {
      const r = await api.createAgent({ ...form, tools });
      if (r?.ok === false) { push("err", r.error || "创建失败"); return; }
      push("ok", `已创建角色 ${form.key}`);
      onDone();
      refreshAgents();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  const toggleTool = (t: string) =>
    setTools((cur) => (cur.includes(t) ? cur.filter((x) => x !== t) : [...cur, t]));

  return (
    <div className="stack">
      <div className="form-section">基本信息</div>
      <Field label="key" hint="英文标识，建好后作为角色的稳定 ID">
        <input value={form.key} placeholder="reporter2"
               onChange={(e) => setForm({ ...form, key: e.target.value })} />
      </Field>
      <Field label="显示名">
        <input value={form.name} placeholder="报告撰写者"
               onChange={(e) => setForm({ ...form, name: e.target.value })} />
      </Field>
      <Field label="职责描述">
        <input value={form.role} placeholder="把发现整理成可交付报告"
               onChange={(e) => setForm({ ...form, role: e.target.value })} />
      </Field>

      <div className="form-section">运行参数</div>
      <Field label="模型 Profile" hint="留空则跟随全局默认">
        <input value={form.llm_profile} list="new-agent-profiles" placeholder="（跟随全局）"
               onChange={(e) => setForm({ ...form, llm_profile: e.target.value })} />
        <datalist id="new-agent-profiles">
          {profiles.map((p) => <option key={p} value={p} />)}
        </datalist>
      </Field>
      <Field label="最大步数">
        <input type="number" min={1} max={200} value={form.max_steps}
               onChange={(e) => setForm({ ...form, max_steps: Number(e.target.value) })} />
      </Field>
      <Field label="温度" hint="0 最保守，1 最发散">
        <input type="number" step="0.1" min={0} max={2} value={form.temperature}
               onChange={(e) => setForm({ ...form, temperature: Number(e.target.value) })} />
      </Field>
      <Field label="启用">
        <Toggle on={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })}
                label={form.enabled ? "已启用" : "已停用"} />
      </Field>

      <div className="form-section">可用工具（已选 {tools.length}）</div>
      <div className="chip-grid">
        {allTools.map((t) => (
          <button key={t} type="button" className={`button ghost ${tools.includes(t) ? "active" : ""}`}
                  onClick={() => toggleTool(t)}>{t}</button>
        ))}
      </div>

      <div className="form-section">提示词（可选）</div>
      <Field label="系统提示词" wide
             hint="留空则使用内置模板；填写后该角色优先用它">
        <textarea
          className="text-sm u-min-height-260px u-font-family-monospace"

          value={form.prompt}
          placeholder={"# 角色 / 你是…… / ## 职责 / ## 输出（留空用内置模板）"}
          onChange={(e) => setForm({ ...form, prompt: e.target.value })} />
      </Field>

      <div className="form-actions">
        <button type="button" className="primary" onClick={submit} disabled={busy}>
          {busy ? "创建中…" : "创建"}
        </button>
      </div>
    </div>
  );
}

function AgentDetail({ row }: { row: any }) {
  const [full, setFull] = useState<any>(null);
  const [text, setText] = useState("");
  const [tools, setTools] = useState<string[]>([]);
  const [cfg, setCfg] = useState({ llm_profile: "", max_steps: 12, temperature: 0.2, enabled: true });
  const [profile, setProfile] = useState("");
  const [allTools, setAllTools] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const { push } = useToast();
  const { ask: askConfirm, dialog: confirmDialog } = useConfirm();

  useEffect(() => {
    api.agentDetail(row.key).then((d) => {
      setFull(d);
      setText(d.prompt || d.builtin_prompt || "");
      setTools(d.tools || []);
      setCfg({
        llm_profile: d.llm_profile || "",
        max_steps: d.max_steps ?? 12,
        temperature: d.temperature ?? 0.2,
        enabled: d.enabled !== false,
      });
    }).catch((e) => push("err", String(e)));
    api.llmProfiles().then((r) => setProfile((r.items || []).map((p: any) => p.name).join(","))).catch(() => {});
    // 工具全集：从其它角色汇总（够用且不需要额外接口）
    api.agents().then((r) => {
      const set = new Set<string>();
      (r.items || []).forEach((a: any) => (a.tools || []).forEach((t: string) => set.add(t)));
      setAllTools([...set].sort());
    }).catch(() => {});
  }, [row.key]);

  const saveCfg = async () => {
    setBusy(true);
    try {
      await api.updateAgent(row.key, { ...cfg, tools });
      push("ok", "配置已保存（下一轮生效）");
      refreshAgents();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  const savePrompt = async () => {
    setBusy(true);
    try {
      await api.saveAgentPrompt(row.key, text);
      push("ok", "提示词已保存");
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  const toggleTool = (t: string) =>
    setTools((cur) => (cur.includes(t) ? cur.filter((x) => x !== t) : [...cur, t]));

  return (
    <div className="stack">
      <KV items={[
        { k: "key", v: <span className="mono">{row.key}</span> },
        { k: "显示名", v: row.name },
        { k: "职责", v: row.role },
        { k: "自定义提示词", v: row.prompt ? "已配置" : "未配置（用内置模板）" },
        { k: "工具数", v: String(tools.length) },
      ]} />

      <div className="form-section">运行参数</div>
      <Field label="模型 Profile" hint="留空则跟随全局默认">
        <input value={cfg.llm_profile} list="profiles" placeholder="（跟随全局）"
               onChange={(e) => setCfg({ ...cfg, llm_profile: e.target.value })} />
        <datalist id="profiles">
          {(profile ? profile.split(",") : []).map((p) => <option key={p} value={p} />)}
        </datalist>
      </Field>
      <Field label="最大步数">
        <input type="number" value={cfg.max_steps}
               onChange={(e) => setCfg({ ...cfg, max_steps: Number(e.target.value) })} />
      </Field>
      <Field label="温度">
        <input type="number" step="0.1" min={0} max={2} value={cfg.temperature}
               onChange={(e) => setCfg({ ...cfg, temperature: Number(e.target.value) })} />
      </Field>
      <Field label="启用">
        <Toggle on={cfg.enabled} onChange={(v) => setCfg({ ...cfg, enabled: v })}
                label={cfg.enabled ? "已启用" : "已停用"} />
      </Field>

      <div className="form-section">可用工具（{tools.length}）</div>
      <div className="chip-grid">
        {allTools.map((t) => (
          <button key={t} type="button"
                  className={`button ghost ${tools.includes(t) ? "active" : ""}`}
                  onClick={() => toggleTool(t)}>{t}</button>
        ))}
      </div>

      <div className="flex gap-8 mt-4 flex-wrap">
        <button type="button" className="primary" onClick={saveCfg} disabled={busy}>保存配置</button>
        <button type="button" className="ghost" onClick={() => askConfirm({
          title: `重置 ${row.key} 为默认？`,
          body: "自定义提示词、工具集与运行参数会恢复为内置默认值。",
          confirmLabel: "重置",
          onConfirm: async () => {
            try {
              await api.resetAgent(row.key);
              push("ok", "已重置为默认配置");
              closeDrawerAndRefresh();
            } catch (e) { push("err", String(e)); }
          },
        })}>重置为默认</button>
        <button type="button" className="ghost" onClick={() => askConfirm({
          title: `删除角色 ${row.key}？`,
          body: "删除后该角色不再参与任务执行，此操作不可恢复。",
          confirmLabel: "删除",
          onConfirm: async () => {
            try {
              await api.deleteAgent(row.key);
              push("ok", "已删除角色");
              closeDrawerAndRefresh();
            } catch (e) { push("err", String(e)); }
          },
        })}>删除</button>
      </div>

      <div className="form-section">提示词（原始数据，可改）</div>
      <textarea className="text-sm u-width-100 u-min-height-340px u-font-family-monospace"
                value={text} onChange={(e) => setText(e.target.value)} />
      <div className="flex gap-8">
        <button type="button" className="primary" onClick={savePrompt} disabled={busy}>保存提示词</button>
        <button type="button" className="ghost" onClick={() => setText(full?.builtin_prompt || "")}>
          还原为内置模板
        </button>
      </div>
      {confirmDialog}
    </div>
  );
}
