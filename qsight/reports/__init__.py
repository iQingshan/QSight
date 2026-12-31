"""报告生成包：任务级/单条 finding 报告 + 评估终稿兜底。"""

from qsight.reports.final_report import (
    FALLBACK_REPORT_MARKER,
    FINAL_REPORT_MARKER,
    FINAL_REPORT_FALLBACK_TAG,
    FINAL_REPORT_TAG,
    REPORT_STATE_KEY,
    finalize_assessment_report,
    get_report_state,
    retry_task_report,
)

__all__ = [
    "FALLBACK_REPORT_MARKER",
    "FINAL_REPORT_MARKER",
    "FINAL_REPORT_FALLBACK_TAG",
    "FINAL_REPORT_TAG",
    "REPORT_STATE_KEY",
    "finalize_assessment_report",
    "get_report_state",
    "retry_task_report",
]
