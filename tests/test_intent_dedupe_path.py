"""中文紧邻路径的意图去重字段提取。"""

from __future__ import annotations

from qsight.core.intent_dedupe import dedupe_fields


def test_path_after_chinese_is_extracted_for_dedupe():
    out = dedupe_fields("对/ops/events.php做业务动作探测：POST 创建事件")
    assert out["endpoint"] == "/ops/events.php"


def test_existing_markdown_path_extraction_still_works():
    out = dedupe_fields("对 `/internal/settings/advanced.php` 做设置修改探测")
    assert out["endpoint"] == "/internal/settings/advanced.php"
