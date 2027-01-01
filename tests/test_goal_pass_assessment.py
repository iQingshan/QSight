"""Assessment tasks must not be blocked on optional invite surfaces."""

from __future__ import annotations

import pytest

from qsight.core.goal_pass import auth_surfaces_ready


class _Store:
    def __init__(self, mode: str):
        self.mode = mode

    async def get_task(self, task_id):
        return {"id": task_id, "mode": self.mode}

    async def _fetchall(self, sql, params=()):
        if "kind='goal'" in sql:
            return [{"summary": "完成攻击面建模：登录/注册/邀请/初始凭据/匿名面"}]
        if "FROM world_state" in sql:
            return [{"attribute": "login_outcome", "status": "active",
                     "value_json": '{"text":"login_failed"}'}]
        if "kind='fact'" in sql:
            return [{"summary": "注册入口不存在", "detail": "/register 404"},
                    {"summary": "登录已测试失败", "detail": "用户名或密码错误"}]
        return []


@pytest.mark.asyncio
async def test_assessment_does_not_require_invite_surface():
    ok, why = await auth_surfaces_ready(_Store("assessment"), "t")
    assert ok is True, why


@pytest.mark.asyncio
async def test_non_assessment_still_requires_invite_surface():
    ok, why = await auth_surfaces_ready(_Store("bench"), "t")
    assert ok is False
    assert "invite_surface" in why
