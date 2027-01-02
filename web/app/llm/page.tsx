"use client";
import { useState } from "react";
import { LlmPanel } from "@/components/pages/Ops";
import { Notice, PageHeader } from "@/components/ui";

/** 模型调用：记录 + 汇总 + 按角色/模型/任务聚合（原运维面板里最完整的那个）。 */
export default function Page() {
  const [err, setErr] = useState("");
  return (
    <div className="page">
      <PageHeader
        title="模型调用"
        subtitle="每次 LLM 调用的角色/模型/耗时/token/成败，含按角色与模型的聚合"
      />
      {err ? <Notice>{err}</Notice> : null}
      <LlmPanel onError={setErr} />
    </div>
  );
}
