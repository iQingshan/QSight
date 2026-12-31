"""对话 Agent 的工具集：既是聊天，也是平台操作入口。"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from langchain_core.tools import BaseTool, StructuredTool
from pydantic import BaseModel, Field

from qsight import workspace as ws
from qsight.core.terminal import QSightError


@dataclass(slots=True)
class ChatContext:
    store: Any
    manager: Any
    workspace_root: Any
    task_id: str = ""
    data_dir: Any = None
    session_id: str = ""
    run_id: str = ""
    #: Chat v2：设置后，create_task/control_task/add_hint 只生成待确认提案，不直接执行。
    #: 回调签名 async (kind, payload, evidence_ids=()) -> proposal dict。
    propose_action: Any = None


class CreateTaskArgs(BaseModel):
    goal: str = Field(description="任务最终目标（可验证的结论，不是“扫一遍”）")
    scope: list[str] = Field(description="授权范围：域名 / IP / CIDR / URL")
    title: str = ""


class ListTasksArgs(BaseModel):
    limit: int = Field(default=10, ge=1, le=50)


class TaskIdArgs(BaseModel):
    task_id: str


class ControlArgs(BaseModel):
    task_id: str
    action: str = Field(description="pause / resume / stop")


class HintArgs(BaseModel):
    task_id: str
    message: str


class SearchArgs(BaseModel):
    query: str
    limit: int = Field(default=5, ge=1, le=10)


class RecordArgs(BaseModel):
    title: str
    body: str
    tags: list[str] = Field(default_factory=list)


class WorkspaceArgs(BaseModel):
    task_id: str
    path: str = ""


class SkillListArgs(BaseModel):
    pass


class SkillArgs(BaseModel):
    name: str
    file: str = "SKILL.md"


def _tool(name: str, desc: str, schema: type[BaseModel], fn: Any) -> BaseTool:
    t = StructuredTool.from_function(coroutine=fn, name=name, description=desc, args_schema=schema)
    t.metadata = {**(t.metadata or {}), "read_only": False}
    return t


def build_chat_tools(ctx: ChatContext) -> list[BaseTool]:
    async def _pending(kind: str, payload: dict[str, Any]) -> str:
        if ctx.propose_action is None:
            return ""
        proposal = await ctx.propose_action(kind, payload, evidence_ids=[])
        pid = (proposal or {}).get("id", "?")
        return (f"PENDING_CONFIRMATION proposal=#{pid}：已生成待确认操作，"
                "用户确认前不会执行。不要声称操作已完成。")

    async def create_task(goal: str = "", scope: list[str] | None = None, title: str = "") -> str:
        pending = await _pending("create_task", {"goal": goal, "scope": list(scope or []), "title": title})
        if pending:
            return pending
        try:
            task = await ctx.manager.create_task(title=title or goal[:40], goal=goal, scope=scope or [])
        except QSightError as e:
            return f"ERROR: {e.message}"
        return f"已创建任务 {task['id']}（{task['status']}），范围 {', '.join(task['scope'])}"

    async def list_tasks(limit: int = 10) -> str:
        rows = await ctx.store.list_tasks(limit=limit)
        if not rows:
            return "（暂无任务）"
        return "\n".join(f"- {t['id']} [{t['status']}] {t['title'] or t['goal'][:40]}" for t in rows)

    async def get_task(task_id: str) -> str:
        try:
            t = await ctx.store.get_task(task_id)
            ov = await ctx.store.overview(task_id)
        except QSightError as e:
            return f"ERROR: {e.message}"
        return json.dumps({
            "id": t["id"], "status": t["status"], "rounds": t["rounds"],
            "terminal_reason": t["terminal_reason"],
            "counts": ov.node_stats, "coverage": ov.coverage,
            "recent_facts": [f.summary for f in ov.recent_facts[-5:]],
            "findings": [f.title for f in ov.recent_findings[-5:]],
        }, ensure_ascii=False)

    async def control_task(task_id: str, action: str) -> str:
        if action not in {"pause", "resume", "stop"}:
            return f"ERROR: 不支持的动作 {action}"
        pending = await _pending("control_task", {"task_id": task_id, "action": action})
        if pending:
            return pending
        try:
            if action == "pause":
                await ctx.manager.pause(task_id)
            elif action == "resume":
                await ctx.manager.resume(task_id)
            elif action == "stop":
                await ctx.manager.stop(task_id)
            else:
                return f"ERROR: 不支持的动作 {action}"
        except QSightError as e:
            return f"ERROR: {e.message}"
        return f"已对 {task_id} 执行 {action}"

    async def add_hint(task_id: str, message: str) -> str:
        pending = await _pending("add_hint", {"task_id": task_id, "message": message})
        if pending:
            return pending
        from qsight.core.runtime_hints import add_hint as _add_hint

        _add_hint(task_id, message)
        await ctx.store.add_activity(task_id, 0, 0, "chat", "人工补充提示", message, kind="system")
        return f"已把提示加入 {task_id} 的下一轮规划"

    async def search_experience(query: str = "", limit: int = 5) -> str:
        from qsight.rag import search as rag_search
        hits = await rag_search(ctx.store, query, k=limit)
        if not hits:
            return "（经验库无命中）"
        return "\n\n".join(f"[{h['kind']}] {h['title']}\n{h['body'][:700]}" for h in hits)

    async def record_experience(title: str = "", body: str = "", tags: list[str] | None = None) -> str:
        from qsight.rag import ingest
        kid = await ingest(ctx.store, title=title, body=body, tags=tags or [], kind="experience")
        return f"已入库经验 #{kid}"

    async def list_workspace(task_id: str, path: str = "") -> str:
        try:
            files = ws.list_files(ctx.workspace_root, task_id, path)
        except QSightError as e:
            return f"ERROR: {e.message}"
        return "\n".join(f"{'[D]' if f['is_dir'] else f['size']} {f['path']}" for f in files) or "（空目录）"

    async def read_workspace(task_id: str, path: str = "") -> str:
        try:
            data = ws.read_file(ctx.workspace_root, task_id, path)
        except QSightError as e:
            return f"ERROR: {e.message}"
        return data.get("text") or f"[binary] {data['size']} bytes"

    async def list_skills() -> str:
        from qsight import skills as sk
        items = sk.list_skills(Path(str(ctx.data_dir))) if ctx.data_dir else []
        if not items:
            return "（暂无技能包）"
        return "\n".join(f"- {i['name']}: {i['description'] or '（无说明）'} ({i['files']} 文件)"
                         for i in items)

    async def load_skill(name: str, file: str = "SKILL.md") -> str:
        from qsight import skills as sk
        if not ctx.data_dir:
            return "ERROR: 技能目录未配置"
        try:
            text = sk.read_skill(Path(str(ctx.data_dir)), name, file)
        except ValueError as e:
            return f"ERROR: {e}"
        await sk.record_usage(ctx.store, name, task_id=ctx.task_id,
                              session_id=ctx.session_id, actor="chat")
        return text[:20000]

    return [
        _tool("create_task", "创建并启动一个安全测试任务（必须给出授权范围）。Chat v2 中只生成待用户确认的提案，不会立即执行。", CreateTaskArgs, create_task),
        _tool("list_tasks", "列出最近任务及状态。", ListTasksArgs, list_tasks),
        _tool("get_task", "查任务详情：状态、轮次、事实/资产/漏洞、最近事实。", TaskIdArgs, get_task),
        _tool("control_task", "暂停/恢复/停止任务。Chat v2 中只生成待用户确认的提案。", ControlArgs, control_task),
        _tool("add_hint", "给任务补一条方向性提示（下一轮规划生效）。Chat v2 中只生成待用户确认的提案。", HintArgs, add_hint),
        _tool("search_experience", "检索历史经验（RAG）。", SearchArgs, search_experience),
        _tool("record_experience", "把经验写入知识库。", RecordArgs, record_experience),
        _tool("list_workspace", "列出任务工作区文件。", WorkspaceArgs, list_workspace),
        _tool("read_workspace", "读取任务工作区里的文本文件。", WorkspaceArgs, read_workspace),
        _tool("list_skills", "列出已安装的技能包。", SkillListArgs, list_skills),
        _tool("load_skill", "按名字加载技能说明（SKILL.md 或附件），加载会被计数。",
              SkillArgs, load_skill),
    ]
