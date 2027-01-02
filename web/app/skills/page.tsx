"use client";
import { useEffect, useState } from "react";
import DataPage from "@/components/pages/DataPage";
import { Field, KV, useConfirm, useToast } from "@/components/ui";
import { api } from "@/lib/api";

/** 通知 DataPage 重新调用 loader，替代整页 reload。 */
function refreshSkills() {
  window.dispatchEvent(new Event("qsight:refresh"));
}

/** 关闭 DataPage 详情抽屉（它监听 Esc）并刷新列表，用于删除后。 */
function closeDrawerAndRefresh() {
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  refreshSkills();
}

/** 技能包：列表 → 抽屉显示 SKILL.md 全文（原始数据）→ 可直接编辑保存。 */
export default function Page() {
  return (
    <DataPage<any>
      title="技能包"
      subtitle="agent 可按需加载的领域知识；详情里是 SKILL.md 原文，可直接改"
      loader={async () => (await api.skills()).items || []}
      rowKey={(r) => r.name}
      searchKeys={(r) => `${r.name} ${r.description}`}
      pageSize={20}
      createLabel="新建技能"
      renderCreate={(close) => <SkillCreate onDone={close} />}
      columns={[
        { key: "name", label: "名称", width: 200 },
        { key: "description", label: "描述", width: 460,
          render: (r: any) => <span title={r.description}>{String(r.description || "").slice(0, 60)}</span> },
        { key: "files", label: "文件", width: 64, render: (r: any) => String(r.files) },
        { key: "size", label: "大小", width: 90,
          render: (r: any) => `${Math.round((r.size || 0) / 1024)} KB` },
        { key: "used", label: "加载次数", width: 96,
          render: (r: any) => (
            <span className={`chip ${r.used ? "chip-ok" : "chip-muted"}`}
                  title="agent 在任务里主动加载这个技能包的累计次数">
              {r.used ? `加载 ${r.used} 次` : "从未加载"}
            </span>
          ) },
      ]}
      detail={(r) => (r ? <SkillDetail row={r} /> : null)}
    />
  );
}

function SkillCreate({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ name: "", description: "", body: "" });
  const [busy, setBusy] = useState(false);
  const { push } = useToast();

  const submit = async () => {
    if (!form.name.trim()) { push("err", "技能名必填"); return; }
    setBusy(true);
    try {
      const r = await api.createSkill(form);
      if (r?.ok === false) { push("err", r.error || "创建失败"); return; }
      push("ok", `已创建 skills/${r.name}`);
      onDone();
      setForm({ name: "", description: "", body: "" });
      refreshSkills();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  return (
    <div className="stack">
      <div className="form-section">基本信息</div>
      <Field label="名称（英文/短横线）" hint="会变成 skills/<name>/ 目录名">
        <input value={form.name} placeholder="my-skill"
               onChange={(e) => setForm({ ...form, name: e.target.value })} />
      </Field>
      <Field label="一句话描述" hint="agent 在索引里看到的就是这句">
        <input value={form.description} placeholder="什么时候该用这个技能"
               onChange={(e) => setForm({ ...form, description: e.target.value })} />
      </Field>

      <div className="form-section">内容</div>
      <Field label="正文（可选，默认给骨架）">
        <textarea className="text-sm u-min-height-280px u-font-family-monospace"
                  value={form.body} placeholder="# 适用场景&#10;&#10;## 步骤"
                  onChange={(e) => setForm({ ...form, body: e.target.value })} />
      </Field>

      <div className="form-actions">
        <button type="button" className="primary" onClick={submit} disabled={busy}>
          {busy ? "创建中…" : "创建"}
        </button>
      </div>
    </div>
  );
}


function SkillDetail({ row }: { row: any }) {
  const [text, setText] = useState("");
  const [meta, setMeta] = useState<any>(null);
  const [files, setFiles] = useState<any[]>([]);
  const [curFile, setCurFile] = useState("SKILL.md");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState("");
  const { push } = useToast();
  const { ask: askConfirm, dialog: confirmDialog } = useConfirm();

  useEffect(() => {
    api.skillFiles(row.name).then((r) => setFiles(r.items || [])).catch(() => {});
    api.skillContent(row.name).then((d) => {
      setMeta(d);
      setText(d?.text || "");
      if (!d?.ok) push("err", d?.error || "读取失败");
    }).catch((e) => push("err", String(e)));
  }, [row.name]);

  const openFile = async (path: string) => {
    setCurFile(path);
    try {
      const d = await api.readSkillFile(row.name, path);
      const body = d?.content ?? d?.text ?? "";
      setText(body);
      setSaved("");
      if (!body && d?.exists === false) push("err", d?.error || "文件不存在");
    } catch (e) { push("err", String(e)); }
  };

  const del = () => {
    askConfirm({
      title: `删除技能 ${row.name}？`,
      body: "该技能目录会被整体移除，不可恢复。",
      confirmLabel: "删除",
      onConfirm: async () => {
        try {
          await api.deleteSkill(row.name);
          push("ok", "已删除");
          closeDrawerAndRefresh();
        } catch (e) { push("err", String(e)); }
      },
    });
  };

  const save = async () => {
    setBusy(true);
    try {
      await api.saveSkillFile(row.name, curFile, text);
      setSaved(new Date().toLocaleTimeString());
      push("ok", `${curFile} 已保存`);
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  return (
    <>
      <div className="card">
        <div className="card-title">{row.name}</div>
        <KV items={[
          { k: "名称", v: row.name },
          { k: "路径", v: <span className="mono">{row.path}</span> },
          { k: "文件数", v: String(row.files) },
          { k: "总大小", v: `${Math.round((row.size || 0) / 1024)} KB` },
          { k: "加载次数", v: row.used ? `${row.used} 次` : "从未加载" },
          { k: "主文件", v: meta?.path || "SKILL.md" },
        ]} />
      </div>

      <div className="card">
        <div className="card-title">文件（{files.length}）</div>
        <div className="chip-grid">
          {files.map((f) => (
            <button key={f.path} type="button"
                    className={`button ghost ${curFile === f.path ? "active" : ""}`}
                    onClick={() => openFile(f.path)}
                    title={`${f.size} 字节`}>
              {f.path}
            </button>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          {curFile} 原文
          <span className="muted text-xs u-margin-left-8px" >
            {meta?.size ? `${meta.size} 字节` : ""}{saved ? ` · 上次保存 ${saved}` : ""}
          </span>
        </div>
        <textarea
          className="text-sm u-width-100 u-min-height-460px u-font-family-monospace"

          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <div className="flex gap-8 mt-10">
          <button type="button" className="primary" onClick={save} disabled={busy}>
            {busy ? "保存中…" : `保存 ${curFile}`}
          </button>
          <button type="button" className="ghost" onClick={async () => {
            try {
              await api.saveSkillMeta(row.name, { always: true });
              push("ok", "已标记为常驻（每个意图都会注入）");
            } catch (e) { push("err", String(e)); }
          }}>标记为常驻</button>
          <button type="button" className="ghost" onClick={del}>删除整个技能</button>
        </div>
      </div>
      {confirmDialog}
    </>
  );
}
