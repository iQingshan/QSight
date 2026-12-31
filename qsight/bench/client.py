"""协议无关的比赛客户端：路径可配，字段做归一化。"""

from __future__ import annotations

from typing import Any

import httpx


def normalize_tasks(raw: Any) -> list[dict]:
    """把平台返回的题目归一化为 {title, goal, scope, deadline_minutes}。

    兼容三种常见形态：{"tasks": [...]}、{"items": [...]}、裸数组。
    """
    items = raw.get("tasks") or raw.get("items") if isinstance(raw, dict) else raw
    out = []
    for t in items or []:
        if not isinstance(t, dict):
            continue
        scope = t.get("scope") or t.get("targets") or t.get("target") or []
        if isinstance(scope, str):
            scope = [scope]
        goal = t.get("goal") or t.get("description") or t.get("title") or ""
        if not goal or not scope:
            continue
        out.append({
            "id": str(t.get("id") or t.get("task_id") or len(out) + 1),
            "title": str(t.get("title") or goal[:40]),
            "goal": str(goal),
            "scope": [str(s) for s in scope][:20],
            "deadline_minutes": int(t.get("deadline_minutes") or t.get("timeout_min") or 60),
        })
    return out


class BenchClient:
    def __init__(self, base_url: str, token: str = "", *, tasks_path: str = "tasks",
                 submit_path: str = "submit", timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.tasks_path = tasks_path.lstrip("/")
        self.submit_path = submit_path.lstrip("/")
        self.timeout = timeout

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    async def pull_tasks(self) -> list[dict]:
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.get(f"{self.base_url}/{self.tasks_path}", headers=self.headers)
            r.raise_for_status()
            return normalize_tasks(r.json())

    async def submit(self, task_id: str, payload: dict) -> int:
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.post(f"{self.base_url}/{self.submit_path}",
                             json={"task_id": task_id, "result": payload}, headers=self.headers)
            return r.status_code
