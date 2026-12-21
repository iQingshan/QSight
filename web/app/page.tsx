"use client";

import { useRouter } from "next/navigation";
import Dashboard from "@/components/pages/Dashboard";

export default function HomePage() {
  const router = useRouter();
  return <Dashboard onOpen={(id) => router.push(`/task?id=${id}`)} onGo={(to) => router.push(to)} />;
}
