"""生效配置的单一视图（docs/81 B3）。

**问题**：配置有四个来源——`Settings`（代码默认 + `.env` / 进程环境）、DB
`settings` 表（兼容只读）、以及运行时 `setattr` 热改。

**做法**：``effective(settings, db_values)`` 返回每个键的生效值与来源：

* ``runtime``：本进程通过 PUT 热改过的值（优先级最高）；
* ``db``：DB ``overrides``/逐键值（保持只读兼容，不在本轮写入）；
* ``env``：``os.environ`` 中的 ``QS_*``/``ARTEX_*``，或仓库根目录 ``.env``
  里的 ``QS_*`` 键；
* ``default``：代码默认值。

``EDITABLE`` 由 :mod:`qsight.config_schema` 派生，不在此处另维护一份清单。
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from qsight.config_schema import EDITABLE as _SCHEMA_EDITABLE
from qsight.config_schema import SETTINGS_BY_KEY

#: 仓库根目录的 .env；PUT 写回和 effective 来源判断共用同一约定。
ENV_FILE = Path(__file__).resolve().parents[1] / ".env"

#: 唯一可改配置清单从 schema 派生；保留旧名字供路由/测试引用。
EDITABLE = _SCHEMA_EDITABLE
EDITABLE_HINT = EDITABLE

_SECRET_HINTS = ("key", "token", "password", "secret")
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?QS_([A-Za-z0-9_]+)\s*=", re.M)


def _is_secret(key: str) -> bool:
    """是否为凭据。schema 中的声明优先（例如 oast_token_ttl_s 不是 secret）。"""
    spec = SETTINGS_BY_KEY.get(key)
    if spec is not None:
        return spec.secret
    low = str(key).lower()
    # token 预算 / token 数量是数值型配置；未进入 schema 的历史字段沿用启发式。
    if low.endswith(("_budget", "_tokens")):
        return False
    return any(h in low for h in _SECRET_HINTS)


def env_file_keys(env_file: str | Path | None = None) -> set[str]:
    """返回 ``.env`` 中声明的设置字段名（小写）。读不到文件时返回空集合。"""
    path = Path(env_file) if env_file is not None else ENV_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return set()
    return {m.group(1).lower() for m in _ENV_LINE_RE.finditer(text)}


def _env_sources(env_file: str | Path | None = None) -> set[str]:
    """判断哪些字段由进程环境或 ``.env`` 提供（只用于 source 标注）。"""
    keys = env_file_keys(env_file)
    for name in os.environ:
        upper = name.upper()
        if upper.startswith("QS_"):
            keys.add(upper[3:].lower())
        elif upper.startswith("ARTEX_"):
            keys.add(upper[6:].lower())
    return keys


def effective(settings: Any, db_values: dict[str, Any] | None = None,
              *, runtime: dict[str, Any] | None = None,
              env_file: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """返回每个键的生效值与来源。

    优先级：runtime（本次进程内 setattr 过的）> db > env > default。
    DB 里存在但 Settings 没有的键会被忽略（避免历史脏键污染）。
    """
    db_values = db_values or {}
    runtime = runtime or {}
    env_keys = _env_sources(env_file)
    out: dict[str, dict[str, Any]] = {}
    fields = getattr(settings, "model_fields", None) or getattr(settings, "__fields__", {})
    for key in fields:
        value = getattr(settings, key, None)
        source = "env" if key in env_keys else "default"
        if key in db_values and db_values[key] is not None and db_values[key] != "":
            value, source = db_values[key], "db"
        if key in runtime:
            value, source = runtime[key], "runtime"
        secret = _is_secret(key)
        item: dict[str, Any] = {
            "value": "<hidden>" if secret else value,
            "source": source,
            "editable": key in EDITABLE,
        }
        if key in db_values:
            item["db_value"] = "<hidden>" if secret else db_values[key]
        out[key] = item
    # DB 里有、Settings 里没有的键：明确报出来（通常是拼错或已废弃）
    orphans = sorted(k for k in db_values if k not in fields)
    if orphans:
        out["_orphans"] = {"value": orphans, "source": "db", "editable": False}
    return out


def diff_note(rows: dict[str, dict[str, Any]]) -> list[str]:
    """把"DB/运行时值与默认不同"的键列出来——排查"改了没生效"的第一现场。"""
    out = []
    for key, item in rows.items():
        if key.startswith("_"):
            continue
        if item["source"] in ("db", "runtime"):
            out.append(f"{key} = {item['value']!r}（来自 {item['source']}）")
    return out


__all__ = [
    "EDITABLE", "EDITABLE_HINT", "ENV_FILE", "diff_note", "effective",
    "env_file_keys",
]
