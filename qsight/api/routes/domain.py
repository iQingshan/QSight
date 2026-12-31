"""公司 / 任务范围 / 约束 / 情报 / 目标 端点（对齐 ARTEX）。"""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["domain"])


class CompanyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ScopeIn(BaseModel):
    value: str
    kind: str = "domain"


class ConstraintIn(BaseModel):
    kind: str = "deny"
    pattern: str
    note: str = ""


class IntelIn(BaseModel):
    kind: str = "lead"
    title: str
    body: str = ""
    intent_id: int = 0


@router.get("/companies")
async def list_companies(request: Request) -> dict:
    return {"items": await request.app.state.store.list_companies()}


@router.post("/companies")
async def create_company(body: CompanyIn, request: Request) -> dict:
    return await request.app.state.store.upsert_company(body.name)


@router.get("/companies/{company_id}/scope")
async def company_scope(company_id: int, request: Request) -> dict:
    return {"items": await request.app.state.store.company_scope(company_id)}


@router.post("/companies/{company_id}/scope")
async def add_company_scope(company_id: int, body: ScopeIn, request: Request) -> dict:
    await request.app.state.store.add_company_scope(company_id, body.value, body.kind)
    return {"ok": True}


@router.get("/tasks/{task_id}/scope")
async def task_scope(task_id: str, request: Request) -> dict:
    return {"items": await request.app.state.store.list_task_scope(task_id)}


@router.post("/tasks/{task_id}/scope")
async def add_task_scope(task_id: str, body: ScopeIn, request: Request) -> dict:
    await request.app.state.store.add_task_scope(task_id, body.value, body.kind)
    await request.app.state.store.audit("task.scope.add", {"task_id": task_id, "value": body.value})
    return {"ok": True}


@router.get("/tasks/{task_id}/constraints")
async def constraints(task_id: str, request: Request) -> dict:
    return {"items": await request.app.state.store.list_constraints(task_id)}


@router.post("/tasks/{task_id}/constraints")
async def add_constraint(task_id: str, body: ConstraintIn, request: Request) -> dict:
    cid = await request.app.state.store.add_constraint(task_id, body.kind, body.pattern, body.note)
    return {"id": cid}


@router.get("/tasks/{task_id}/intelligence")
async def intelligence(task_id: str, request: Request) -> dict:
    return {"items": await request.app.state.store.list_intelligence(task_id)}


@router.post("/tasks/{task_id}/intelligence")
async def add_intelligence(task_id: str, body: IntelIn, request: Request) -> dict:
    iid = await request.app.state.store.add_intelligence(
        task_id, kind=body.kind, title=body.title, body=body.body, intent_id=body.intent_id)
    return {"id": iid}


@router.get("/companies/{company_id}")
async def company_detail(company_id: int, request: Request) -> dict:
    rows = await request.app.state.store.list_companies()
    return next((c for c in rows if c["id"] == company_id), {})


@router.delete("/companies/{company_id}")
async def company_delete(company_id: int, request: Request) -> dict:
    store = request.app.state.store
    await store._exec("DELETE FROM company_scope WHERE company_id=?", (company_id,))
    await store._exec("DELETE FROM companies WHERE id=?", (company_id,))
    await store.audit("company.delete", {"id": company_id})
    return {"ok": True}


@router.patch("/companies/{company_id}")
async def company_patch(company_id: int, body: dict, request: Request) -> dict:
    store = request.app.state.store
    if body.get("name"):
        await store._exec("UPDATE companies SET name=? WHERE id=?", (str(body["name"])[:120], company_id))
    return {"ok": True}


@router.post("/companies/reattribute")
async def company_reattribute() -> dict:
    return {"ok": False, "note": "归属重算在 v0.6 提供（需资产 DSL 全量扫描）"}


# --------------------------------------------------------------------------- #
# 通用能力域覆盖模型（qsight/core/pentest_domains.py）
# 只读：目录是静态数据，覆盖报告在未提供证据台账时全部为 unverified / not_implemented。
# --------------------------------------------------------------------------- #


@router.get("/pentest-domains")
async def pentest_domains() -> dict:
    """能力域目录、前提、工具类、证据类型、覆盖清单与适配器诚实状态。"""
    from qsight.core import pentest_domains as _pd

    return _pd.catalog()


@router.get("/tasks/{task_id}/domain-coverage")
async def task_domain_coverage(task_id: str, request: Request, platform: str = "",
                               limit: int = 3) -> dict:
    """按任务标题/目标推断相关能力域并返回覆盖报告（无证据台账 → 不宣称已覆盖）。"""
    from qsight.core import pentest_domains as _pd

    task = await request.app.state.store.get_task(task_id)
    text = f"{task.get('title') or ''} {task.get('goal') or ''}"
    inferred = _pd.infer_domains(text)
    plat = (platform or "").strip().lower() or None
    report = _pd.coverage_report(domains=inferred, platform=plat)
    report["inferred_domains"] = inferred
    report["context"] = _pd.render_domain_context(
        domains=inferred, platform=plat, limit=max(1, min(int(limit or 3), 8)))
    return report
