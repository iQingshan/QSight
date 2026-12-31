"""QSight — LangGraph 驱动的自主安全测试平台。

模块地图::

    qsight/core          双图领域模型、状态、工具层、Agent 角色配置、对话工具
    qsight/graphs        任务图（intake/plan/Send/collect/finalize）、worker 子图、chat 图
    qsight/engine        跑图与生命周期（Manager/TaskRunner）、断点续跑
    qsight/sandbox       命令执行沙箱（local / docker）
    qsight/rag           经验库：FTS5 + 哈希向量召回
    qsight/observability 日志 → 指标 → 能力建议
    qsight/db            SQLite（v0.4）/ PostgreSQL（后续）
    qsight/api           FastAPI 路由与 SSE
    qsight/security      范围策略、egress 代理、命令守卫、脱敏与围栏
    qsight/llm           provider 适配与 profile 路由
    qsight/prompts       Jinja2 模板 + 代码尾块
"""

__version__ = "0.4.0-beta.1"
