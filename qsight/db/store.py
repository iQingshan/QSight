"""SQLite 存储层（组合根）。

实现 `core.contracts.GraphStore` 全部方法 + 任务/资产/漏洞/审批/设置 CRUD。
写入串行化（单写锁）——SQLite 单写者模型下这是最简单且无死锁的做法。

**按域拆成 mixin（docs/124 §2.3）**：连接与写锁在 `db/base.py`，
各域方法在 `db/repos/*.py`，这里只做组合与向后兼容的 re-export
（`from qsight.db.store import now` 这类老调用点遍布全仓，不能动）。
"""

from __future__ import annotations

from qsight.db.base import (  # noqa: F401  re-export：老调用点依赖这些名字
    READ_POOL, SCHEMA_PATH, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE,
    _PUNCT, _TEMPLATE_TAIL, _WriteLock, _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)
from qsight.db.repos.tasks import TasksRepo  # noqa: F401
from qsight.db.repos.graph import GraphRepo  # noqa: F401
from qsight.db.repos.assets import AssetsRepo  # noqa: F401
from qsight.db.repos.findings import FindingsRepo  # noqa: F401
from qsight.db.repos.traffic import TrafficRepo  # noqa: F401
from qsight.db.repos.tools import ToolsRepo  # noqa: F401
from qsight.db.repos.knowledge import KnowledgeRepo  # noqa: F401
from qsight.db.repos.archive import ArchiveRepo  # noqa: F401
from qsight.db.repos.misc import MiscRepo  # noqa: F401


class Store(TasksRepo, GraphRepo, AssetsRepo, FindingsRepo, TrafficRepo, ToolsRepo, KnowledgeRepo, ArchiveRepo, MiscRepo):
    """组合根：所有域方法都来自 mixin，这里不加方法（加方法就该新建 repo）。"""
