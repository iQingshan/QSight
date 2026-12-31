"use client";
import { useEffect } from "react";
import { useRouter } from "next/navigation";

/** 运维面板已拆分到各独立页面；/ops 旧链接重定向到模型调用。 */
export default function Page() {
  const router = useRouter();
  useEffect(() => { router.replace("/llm"); }, [router]);
  return <div className="muted" style={{ padding: 24 }}>正在跳转到「模型调用」…</div>;
}
