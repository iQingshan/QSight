"use client";

import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import TaskDetail from "@/components/pages/TaskDetail";

function Inner() {
  const params = useSearchParams();
  const id = params.get("id") || "";
  if (!id) return <div className="empty"><div className="empty-title">缺少任务 id</div></div>;
  return <TaskDetail key={id} id={id} />;
}

export default function TaskPage() {
  return (
    <Suspense fallback={<div className="skeleton" style={{ height: 160 }} />}>
      <Inner />
    </Suspense>
  );
}
