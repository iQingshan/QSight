"use client";
import { useState } from "react";
import { Card, PageHeader } from "@/components/ui";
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
      <PageHeader
        title="重放器"
        subtitle="手工构造并重放单个请求（调试 payload、对比响应都在这）"
      />
      <Card title="请求">
        <div className="flex gap-8 mb-8">
          <select className="u-width-110px"  value={method} aria-label="请求方法"
                  onChange={(e) => setMethod(e.target.value)}>
            {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
          <input className="flex-1"  placeholder="http://target/path?x=1" aria-label="请求地址"
                 value={url} onChange={(e) => setUrl(e.target.value)} />
          <button type="button" onClick={send} disabled={busy || !url}>
            {busy ? "发送中…" : "发送"}
          </button>
        </div>
        <textarea className="u-width-100 u-height-160px u-font-family-monospace"  aria-label="请求体"
                  placeholder="请求体（POST/PUT 时填）" value={body}
                  onChange={(e) => setBody(e.target.value)} />
      </Card>
      {resp ? (
        <div className="u-margin-top-14px" >
          <Card title="响应">
            <pre className="scroll-y text-sm pre-wrap u-max-height-520px" >
{resp.error ? resp.error : `HTTP ${resp.status}\n\n${JSON.stringify(resp.headers || {}, null, 2)}\n\n${(resp.body || "").slice(0, 8000)}`}
            </pre>
          </Card>
        </div>
      ) : null}
    </div>
  );
}
