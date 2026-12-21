"use client";
import { useState } from "react";
import { Card } from "@/components/ui";
import { api } from "@/lib/api";

export default function Page() {
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("");
  const [body, setBody] = useState("");
  const [resp, setResp] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const send = async () => {
    setBusy(true);
    try { setResp(await api.repeaterSend({ method, url, headers: {}, body })); }
    catch (e) { setResp({ error: String(e) }); }
    finally { setBusy(false); }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1 className="page-title">重放器</h1>
          <div className="page-sub">手工构造并重放单个请求（调试 payload、对比响应都在这）</div>
        </div>
      </div>
      <Card title="请求">
        <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
          <select className="input" style={{ width: 110 }} value={method}
                  onChange={(e) => setMethod(e.target.value)}>
            {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
          <input className="input" style={{ flex: 1 }} placeholder="http://target/path?x=1"
                 value={url} onChange={(e) => setUrl(e.target.value)} />
          <button className="btn" onClick={send} disabled={busy || !url}>
            {busy ? "发送中…" : "发送"}
          </button>
        </div>
        <textarea className="input" style={{ width: "100%", height: 160, fontFamily: "monospace" }}
                  placeholder="请求体（POST/PUT 时填）" value={body}
                  onChange={(e) => setBody(e.target.value)} />
      </Card>
      {resp ? (
        <div style={{ marginTop: 14 }}>
          <Card title="响应">
            <pre className="scroll-y" style={{ maxHeight: 520, whiteSpace: "pre-wrap", fontSize: 12 }}>
{resp.error ? resp.error : `HTTP ${resp.status}\n\n${JSON.stringify(resp.headers || {}, null, 2)}\n\n${(resp.body || "").slice(0, 8000)}`}
            </pre>
          </Card>
        </div>
      ) : null}
    </div>
  );
}
