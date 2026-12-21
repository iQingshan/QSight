"""TscanPlus ``knowledge.db`` 只读外部知识源适配器（docs/330 Phase 1）。

设计约束：

* **只读、不导入**：用 SQLite URI ``mode=ro`` 打开外部库，不写 QSight 库，
  也不写 TscanPlus 库；每次检索后立即关闭连接。
* **只查通用知识**：默认且强制只开放 ``methodology / playbook / markdown / note``，
  即使调用方传入 ``poc / script / exp`` 也不会被检索。
* **外部参考不是事实**：返回结果带 ``source=external:tscanplus``、
  ``trust=external_reference``、``requires_validation=true``；永远不能当成本任务的
  verified / fact / proof。
* **fail-safe**：路径不存在、环境变量显式置空、数据库损坏 / 缺表 / 被锁等
  一律返回空列表，不向外抛异常。
* **有界输出 + 脱敏**：内容截断为摘要，返回前对 key/token/cookie/私钥脱敏。

环境变量 ``QS_TSCAN_KNOWLEDGE_PATH`` 可覆盖外部库路径；未设置时默认使用本机
TscanPlus 的 ``~/.config/TscanPlus/config/knowledge/packs/knowledge.db``。
显式设置为空串表示关闭该外部知识源（不再回退默认路径）。
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

SOURCE = "external:tscanplus"
TRUST = "external_reference"

DEFAULT_KNOWLEDGE_PATH = (
    Path.home() / ".config" / "TscanPlus" / "config" / "knowledge" / "packs" / "knowledge.db"
)
DEFAULT_KINDS = ("methodology", "playbook", "markdown", "note")
_ALLOWED_KINDS = frozenset(DEFAULT_KINDS)

#: 单条摘要上限（字符）。正文可能数千字符，绝不能整段塞进上下文。
MAX_CONTENT_CHARS = 600
MAX_EXCERPT_CHARS = MAX_CONTENT_CHARS  # 兼容别名
MAX_VERIFIED_NOTE_CHARS = 240
MAX_TITLE_CHARS = 200
MAX_SOURCE_URL_CHARS = 300

#: LIKE 候选扫描上限；默认开放的四类合计仅数百条，扫描代价可控。
_MAX_SCAN_ROWS = 300
_MAX_TERMS = 24

_LIKE_FIELDS = (
    "title", "code", "category", "component", "cve", "tags", "description", "usage", "content",
)
_FIELD_WEIGHTS = (
    ("title", 4.0), ("code", 2.5), ("category", 2.2), ("component", 2.2),
    ("cve", 2.2), ("tags", 1.6), ("description", 1.2), ("usage", 0.7), ("content", 0.4),
)

_ASCII_WORD_RE = re.compile(r"[a-z0-9]{2,}")
_CJK_RUN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")

# --------------------------------------------------------------------------- #
# Secret redaction
# --------------------------------------------------------------------------- #
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r".*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
# JWT（header.payload.signature；三段的 header 通常以 eyJ 开头）
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_KNOWN_KEY_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-)?[A-Za-z0-9_-]{12,}"
    r"|sk_live_[A-Za-z0-9]{12,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r")\b"
)
_SECRET_KEY_NAMES = (
    r"api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?|secret[_-]?key|secret[_-]?access[_-]?key"
    r"|access[_-]?key[_-]?secret|amap[_-]?key|map[_-]?key"
    r"|client[_-]?secret|app[_-]?secret|private[_-]?key|secret|password|passwd|pwd"
    r"|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|token"
    r"|session[_-]?id|sessionid|session[_-]?token|session[_-]?key|authorization"
    r"|proxy[_-]?authorization|cookie|set-cookie|credentials?"
)
# HTTP 头（行首，大小写不敏感）：Authorization / Cookie 整行值替换掉
_AUTH_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:proxy-)?authorization\s*[:=]\s*)([^\r\n]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:set-)?cookie\s*[:=]\s*)([^\r\n]+)"
)
# key = "quoted value" / key: 'quoted value'（JSON / Python dict / shell 均可覆盖）
_ASSIGN_QUOTED_RE = re.compile(
    r"(?i)(?P<key>\b(?:" + _SECRET_KEY_NAMES + r")\b)"
    r"(?P<sep>\s*[\"']?\s*[:=]\s*)(?P<q>[\"'])(?P<val>.*?)(?P=q)",
    re.S,
)
# key=bare_value / key: bare_value
_ASSIGN_BARE_RE = re.compile(
    r"(?i)(?P<key>\b(?:" + _SECRET_KEY_NAMES + r")\b)"
    r"(?P<sep>\s*[\"']?\s*[:=]\s*)(?P<val>[^\s\"'`,;}{\[\]]{3,})"
)


def _replace_assignment(match: re.Match[str]) -> str:
    return f"{match.group('key')}{match.group('sep')}[REDACTED]"


def _replace_quoted_assignment(match: re.Match[str]) -> str:
    q = match.group("q")
    return f"{match.group('key')}{match.group('sep')}{q}[REDACTED]{q}"


def redact_secrets(text: Any) -> str:
    """对返回摘要做 best-effort 脱敏：私钥块、JWT、Bearer、常见 key/token/cookie 赋值。"""
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    s = str(text)
    s = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", s)
    s = _JWT_RE.sub("[REDACTED_JWT]", s)
    s = _BEARER_RE.sub(r"\1 [REDACTED]", s)
    s = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", s)
    s = _COOKIE_HEADER_RE.sub(r"\1[REDACTED]", s)
    s = _ASSIGN_QUOTED_RE.sub(_replace_quoted_assignment, s)
    s = _ASSIGN_BARE_RE.sub(_replace_assignment, s)
    s = _KNOWN_KEY_RE.sub("[REDACTED]", s)
    return s


# --------------------------------------------------------------------------- #
# 路径 / 连接 / 检索
# --------------------------------------------------------------------------- #
def resolve_knowledge_path() -> Path | None:
    """返回当前生效的外部库路径；环境变量显式置空时返回 ``None``（禁用）。"""
    raw = os.environ.get("QS_TSCAN_KNOWLEDGE_PATH")
    if raw is None:
        return Path(DEFAULT_KNOWLEDGE_PATH).expanduser()
    raw = raw.strip().strip('"')
    if not raw:
        return None
    return Path(raw).expanduser()


def _extract_terms(query: str) -> tuple[list[str], list[str]]:
    """提取 ASCII 词与中文二元组；返回 (全部词, ASCII 词)。"""
    q = str(query or "").lower()
    ascii_terms: list[str] = []
    for m in _ASCII_WORD_RE.finditer(q):
        t = m.group(0)
        if t not in ascii_terms:
            ascii_terms.append(t)
    cjk_terms: list[str] = []
    for run in _CJK_RUN_RE.findall(q):
        if len(run) == 1:
            pieces = [run]
        else:
            pieces = [run[i:i + 2] for i in range(len(run) - 1)]
        for t in pieces:
            if t not in cjk_terms:
                cjk_terms.append(t)
    all_terms: list[str] = []
    for t in [*ascii_terms, *cjk_terms]:
        if t not in all_terms:
            all_terms.append(t)
        if len(all_terms) >= _MAX_TERMS:
            break
    return all_terms, ascii_terms


def _likes(pattern: str) -> str:
    return "%" + pattern.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _score(row: dict[str, Any], terms: list[str]) -> float:
    score = 0.0
    matched = 0
    lowered = {
        field: str(row.get(field) or "").lower()
        for field, _ in _FIELD_WEIGHTS
    }
    for term in terms:
        term_score = 0.0
        for field, weight in _FIELD_WEIGHTS:
            if term in lowered.get(field, ""):
                term_score += weight
        if term_score > 0:
            matched += 1
            score += term_score
    if matched == 0:
        return 0.0
    # 覆盖率只做轻量微调，避免一条超长文档靠单字反复命中压过精准标题。
    coverage = matched / max(1, len(terms))
    return score * (0.6 + 0.4 * coverage)


def _excerpt(text: Any, limit: int) -> str:
    s = redact_secrets(text)
    s = " ".join(s.split())
    if len(s) <= limit:
        return s
    if limit <= 1:
        return s[:limit]
    return s[:limit - 1].rstrip() + "…"


def _normalize(row: dict[str, Any]) -> dict[str, Any]:
    verified = bool(row.get("verified"))
    return {
        "source": SOURCE,
        "code": str(row.get("code") or ""),
        "title": _excerpt(row.get("title"), MAX_TITLE_CHARS),
        "kind": str(row.get("kind") or "").lower(),
        "category": str(row.get("category") or ""),
        "cve": str(row.get("cve") or ""),
        "component": str(row.get("component") or ""),
        "external_verified": verified,
        "trust": TRUST,
        "requires_validation": True,
        "content_excerpt": _excerpt(row.get("content") or row.get("description") or "", MAX_CONTENT_CHARS),
        "verified_note": _excerpt(row.get("verified_note"), MAX_VERIFIED_NOTE_CHARS),
        "source_url": redact_secrets(row.get("source_url") or "")[:MAX_SOURCE_URL_CHARS],
    }


def _connect(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=1.0)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA query_only = ON")
    except sqlite3.Error:
        pass
    return con


def _search_sync(query: str, k: int, kinds: Iterable[str] | None) -> list[dict[str, Any]]:
    path = resolve_knowledge_path()
    if path is None:
        return []
    try:
        if not path.is_file():
            return []
    except OSError:
        return []

    try:
        k = int(k)
    except (TypeError, ValueError):
        return []
    if k <= 0:
        return []

    if kinds is None:
        wanted = set(DEFAULT_KINDS)
    elif isinstance(kinds, str):
        wanted = {kinds.lower()}
    else:
        try:
            wanted = {str(x).strip().lower() for x in kinds if str(x).strip()}
        except Exception:
            return []
    # Phase 1：只允许通用知识，调用方无法把 poc/script/exp 放进来。
    wanted &= _ALLOWED_KINDS
    if not wanted:
        return []
    kind_list = sorted(wanted)

    terms, ascii_terms = _extract_terms(query)
    if not terms:
        return []

    con: sqlite3.Connection | None = None
    try:
        con = _connect(path)
        candidates: dict[int, tuple[dict[str, Any], bool]] = {}
        marks = ",".join("?" for _ in kind_list)

        # 1) FTS5：用安全引用后的 ASCII 词做 OR 召回；FTS 不可用 / 语法异常不致命。
        if ascii_terms:
            fts_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in ascii_terms)
            try:
                fts_limit = min(max(k * 6, 24), 120)
                sql = (
                    "SELECT poc.* FROM poc_fts JOIN poc ON poc.id = poc_fts.poc_id "
                    f"WHERE poc_fts MATCH ? AND LOWER(COALESCE(poc.kind, '')) IN ({marks}) "
                    "LIMIT ?"
                )
                for r in con.execute(sql, (fts_expr, *kind_list, fts_limit)).fetchall():
                    d = dict(r)
                    rid = int(d.get("id") or 0)
                    if rid:
                        candidates[rid] = (d, True)
            except (sqlite3.Error, ValueError, TypeError):
                pass

        # 2) LIKE + 关键词打分兜底：覆盖中文整句（FTS5 unicode61 不分中文词）
        #    以及 FTS 漏召回；并按可用列自适应，避免缺列导致整个检索失败。
        try:
            cols = {str(r[1]) for r in con.execute("PRAGMA table_info(poc)").fetchall()}
            like_cols = [c for c in _LIKE_FIELDS if c in cols]
            if "kind" in cols and like_cols:
                conds: list[str] = []
                params: list[Any] = []
                for term in terms:
                    pat = _likes(term)
                    for col in like_cols:
                        conds.append(f"LOWER(COALESCE(\"{col}\", '')) LIKE ? ESCAPE '\\'")
                        params.append(pat)
                scan_limit = min(max(k * 12, 60), _MAX_SCAN_ROWS)
                sql = (
                    "SELECT * FROM poc "
                    f"WHERE LOWER(COALESCE(kind, '')) IN ({marks}) "
                    f"AND ({' OR '.join(conds)}) LIMIT ?"
                )
                for r in con.execute(sql, (*kind_list, *params, scan_limit)).fetchall():
                    d = dict(r)
                    rid = int(d.get("id") or 0)
                    if rid and rid not in candidates:
                        candidates[rid] = (d, False)
        except (sqlite3.Error, ValueError, TypeError):
            pass

        if not candidates:
            return []

        scored: list[tuple[float, int, str, int, dict[str, Any]]] = []
        for rid, (row, fts_hit) in candidates.items():
            if str(row.get("kind") or "").lower() not in wanted:
                continue
            score = _score(row, terms)
            if score <= 0 and not fts_hit:
                continue
            if fts_hit:
                score += 0.25
            scored.append((
                score,
                1 if row.get("verified") else 0,
                str(row.get("updated_at") or ""),
                rid,
                row,
            ))
        scored.sort(key=lambda x: (x[0], x[1], x[2], x[3]), reverse=True)
        return [_normalize(item[4]) for item in scored[:k]]
    except Exception:  # noqa: BLE001 - 外部库损坏/缺失/被锁一律 fail-safe
        logger.debug("TscanPlus external knowledge search unavailable", exc_info=True)
        return []
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:  # noqa: BLE001
                pass


def search_sync(
    query: str,
    k: int = 5,
    kinds: Iterable[str] | None = DEFAULT_KINDS,
) -> list[dict[str, Any]]:
    """同步版检索（供脚本 / 单测使用）；主流程用异步 ``search``。"""
    try:
        return _search_sync(query, k, kinds)
    except Exception:  # noqa: BLE001
        return []


async def search(
    query: str,
    k: int = 5,
    kinds: Iterable[str] | None = DEFAULT_KINDS,
) -> list[dict[str, Any]]:
    """只读检索 TscanPlus 通用知识；任何失败返回 ``[]``，不抛异常。"""
    try:
        return await asyncio.to_thread(_search_sync, query, k, kinds)
    except Exception:  # noqa: BLE001 - 包括 to_thread 启动失败等
        logger.debug("TscanPlus external knowledge search unavailable", exc_info=True)
        return []


__all__ = [
    "SOURCE", "TRUST", "DEFAULT_KNOWLEDGE_PATH", "DEFAULT_KINDS",
    "MAX_CONTENT_CHARS", "MAX_EXCERPT_CHARS", "MAX_VERIFIED_NOTE_CHARS",
    "redact_secrets", "resolve_knowledge_path", "search", "search_sync",
]
