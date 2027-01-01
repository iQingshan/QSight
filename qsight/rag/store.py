"""RAG 服务层（导入路径保持 ``qsight.rag.store`` 与 ``qsight.rag`` 等价）。

同时 re-export 记忆治理入口，旧调用方可以继续只 import ``qsight.rag.store``：

* 写入闸门/来源记录：``authorize_write`` / ``record_knowledge_provenance``
* 读取过滤：``filter_knowledge_rows``
* 审计/撤回：``audit_knowledge`` / ``provenance_stats`` /
  ``withdraw_task_knowledge`` / ``withdraw_invalid_knowledge``
"""

from qsight.core.memory_governance import (
    audit_knowledge,
    authorize_write,
    ensure_schema as ensure_governance_schema,
    filter_knowledge_rows,
    provenance_stats,
    record_knowledge_provenance,
    withdraw_invalid_knowledge,
    withdraw_task_knowledge,
)
from qsight.rag import cosine, embed, ingest, ingest_task_summary, search

__all__ = [
    "embed", "cosine", "search", "ingest", "ingest_task_summary",
    "audit_knowledge", "authorize_write", "ensure_governance_schema",
    "filter_knowledge_rows", "provenance_stats", "record_knowledge_provenance",
    "withdraw_invalid_knowledge", "withdraw_task_knowledge",
]
