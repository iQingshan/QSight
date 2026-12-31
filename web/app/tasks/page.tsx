"use client";

import { useRouter } from "next/navigation";
import Tasks from "@/components/pages/Tasks";

export default function TasksPage() {
  const router = useRouter();
  return <Tasks onOpen={(id) => router.push(`/task?id=${id}`)} />;
}
