"use client";
import { useState } from "react";
import DataPage from "@/components/pages/DataPage";
import { Field, KV, Notice, TableWrap, useConfirm, useToast } from "@/components/ui";
import { api } from "@/lib/api";

/** 通知 DataPage 重新调用 loader，替代整页 reload。 */
function refreshMcp() {
  window.dispatchEvent(new Event("qsight:refresh"));
}

/** 关闭 DataPage 详情抽屉（它监听 Esc）并刷新列表，用于删除后。 */
function closeDrawerAndRefresh() {
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  refreshMcp();
}

/** MCP：列表 + 新建/编辑/删除 + 测试连接（拉 tools/list）+ 工具清单。 */
export default function Page() {
  return (
    <DataPage<any>
      title="MCP"
      subtitle="Model Context Protocol 服务器：把外部工具挂给 agent"
      loader={async () => (await api.mcpList()).items || []}
      rowKey={(r) => r.id ?? r.name}
      searchKeys={(r) => `${r.name} ${r.url}`}
      emptyText="还没有 MCP 服务器，点右上角新建"
      createLabel="新建 MCP"
      renderCreate={(close) => <McpCreate onDone={close} />}
      columns={[
        { key: "name", label: "名称", width: 160 },
        { key: "url", label: "地址", width: 300,
          render: (r: any) => <span className="mono" title={r.url}>{String(r.url || "").slice(0, 46)}</span> },
        { key: "transport", label: "传输", width: 90,
          render: (r: any) => <span className="chip">{r.transport || "http"}</span> },
        { key: "token_set", label: "鉴权", width: 70,
          render: (r: any) => <span className={`chip ${r.token_set ? "chip-ok" : "chip-muted"}`}>{r.token_set ? "有" : "无"}</span> },
        { key: "id", label: "ID", width: 56 },
      ]}
      detail={(r) => (r ? <McpDetail row={r} /> : null)}
    />
  );
}

function McpCreate({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ name: "", url: "", transport: "http", token: "" });
  const [busy, setBusy] = useState(false);
  const { push } = useToast();

  const submit = async () => {
    if (!form.name.trim() || !form.url.trim()) { push("err", "名称和地址必填"); return; }
    setBusy(true);
    try {
      await api.mcpAdd(form);
      push("ok", "已添加");
      onDone();
      refreshMcp();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  return (
    <div className="stack">
      <div className="form-section">连接信息</div>
      <Field label="名称">
        <input value={form.name} placeholder="github"
               onChange={(e) => setForm({ ...form, name: e.target.value })} />
      </Field>
      <Field label="地址 / 命令" hint="远端填 https://…/mcp；本机进程填启动命令">
        <input value={form.url} placeholder="https://api.example.com/mcp 或 npx -y @scope/server"
               onChange={(e) => setForm({ ...form, url: e.target.value })} />
      </Field>

      <div className="form-section">认证与传输</div>
      <Field label="传输方式">
        <select value={form.transport}
                onChange={(e) => setForm({ ...form, transport: e.target.value })}>
          <option value="http">http（远端）</option>
          <option value="stdio">stdio（本机进程）</option>
        </select>
      </Field>
      <Field label="Token（可选）" hint="留空表示不加 Authorization 头">
        <input type="password" value={form.token} placeholder="Bearer token"
               onChange={(e) => setForm({ ...form, token: e.target.value })} />
      </Field>

      <div className="form-actions">
        <button type="button" className="primary" onClick={submit} disabled={busy}>
          {busy ? "添加中…" : "添加"}
        </button>
      </div>
    </div>
  );
}


function McpDetail({ row }: { row: any }) {
  const [tools, setTools] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [edit, setEdit] = useState(false);
  const [form, setForm] = useState({ name: row.name, url: row.url, transport: row.transport || "http", token: "" });
  const { push } = useToast();
  const { ask: askConfirm, dialog: confirmDialog } = useConfirm();

  const test = async () => {
    setBusy(true); setMsg("");
    try {
      const r = await api.mcpRefresh(row.id);
      setTools(r.items || []);
      setMsg(r.ok === false ? `连接失败：${r.error || "未知错误"}`
        : `连接成功，发现 ${(r.items || []).length} 个工具`);
    } catch (e) { setMsg(`连接失败：${String(e)}`); }
    finally { setBusy(false); }
  };

  const save = async () => {
    setBusy(true);
    try {
      await api.mcpUpdate(row.id, form);
      push("ok", "已保存");
      setEdit(false);
      refreshMcp();
    } catch (e) { push("err", String(e)); }
    finally { setBusy(false); }
  };

  const del = () => {
    askConfirm({
      title: `删除 MCP「${row.name}」？`,
      body: "删除后该服务器提供的工具将不再暴露给 agent。",
      confirmLabel: "删除",
      onConfirm: async () => {
        try {
          await api.mcpDelete(row.id);
          push("ok", "已删除");
          closeDrawerAndRefresh();
        } catch (e) { push("err", String(e)); }
      },
    });
  };

  return (
    <>
      <div className="card">
        <div className="card-title">{row.name}（#{row.id}）</div>
        <KV items={[
          { k: "名称", v: row.name },
          { k: "ID", v: `#${row.id}` },
          { k: "地址 / 命令", v: <span className="mono">{row.url}</span> },
          { k: "传输方式", v: row.transport || "http" },
          { k: "鉴权", v: row.token_set ? "已配置 token" : "无" },
          { k: "启用", v: row.enabled === false ? "否" : "是" },
        ]} />
        <div className="flex gap-8 mt-12 flex-wrap">
          <button type="button" className="primary" onClick={test} disabled={busy}>
            {busy ? "连接中…" : "测试连接 / 拉工具"}
          </button>
          <button type="button" className="ghost" onClick={() => setEdit(!edit)}>
            {edit ? "取消编辑" : "编辑"}
          </button>
          <button type="button" className="ghost" onClick={del}>删除</button>
        </div>
        {msg ? (
          <div className="u-margin-top-10px" >
            <Notice tone={msg.startsWith("连接成功") ? "success" : "error"}>{msg}</Notice>
          </div>
        ) : null}
      </div>

      {edit ? (
        <div className="card">
          <div className="card-title">编辑</div>
          <div className="stack">
            <label className="field"><span className="label">名称</span>
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <label className="field"><span className="label">地址 / 命令</span>
              <input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} /></label>
            <label className="field"><span className="label">传输</span>
              <select value={form.transport}
                      onChange={(e) => setForm({ ...form, transport: e.target.value })}>
                <option value="http">http</option>
                <option value="stdio">stdio</option>
              </select></label>
            <label className="field"><span className="label">Token（留空则不修改）</span>
              <input type="password" value={form.token}
                     onChange={(e) => setForm({ ...form, token: e.target.value })} /></label>
            <button type="button" className="primary" onClick={save} disabled={busy}>保存</button>
          </div>
        </div>
      ) : null}

      {tools.length > 0 ? (
        <div className="card">
          <div className="card-title">工具（{tools.length}）</div>
          <TableWrap label="MCP 工具清单">
            <table className="table">
              <thead><tr><th>名称</th><th>描述</th></tr></thead>
              <tbody>
                {tools.map((t: any) => (
                  <tr key={t.name}>
                    <td className="mono text-sm u-width-220px" >{t.name}</td>
                    <td className="text-sm">{t.description || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </div>
      ) : null}
      {confirmDialog}
    </>
  );
}
