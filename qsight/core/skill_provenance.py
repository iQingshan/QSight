"""Skill provenance: seal, verify, audit and quarantine ``skills/<name>`` packs.

Each skill directory may carry a ``.qsight-skill.json`` sidecar recording
``name`` / ``version`` / ``source`` / ``installed_at`` plus a canonical hash of
the whole file tree (``sha256``, ``file_count``, ``files`` and an optional
``signature``).  Three runtime modes are supported:

* ``off``      - no verification at all (legacy behaviour);
* ``advisory`` - verify and annotate / log, but never block a skill load;
* ``enforce``  - reject missing or tampered sidecars when a skill is read.

The runtime mode is resolved from ``QS_SKILL_PROVENANCE_MODE`` (or
``ARTEX_``), then ``settings.skill_provenance_mode`` and finally defaults to
``advisory`` so existing skills without sidecars keep loading.

The sidecar itself is excluded from the tree hash (as are ``__pycache__``,
``.git``, ``*.pyc``, symlinks and ``.DS_Store``), so sealing is stable across
machines and repeated runs.  A quarantine *moves* the original directory into
``<data_dir>/skill_quarantine/<name>-<stamp>/skill`` together with a manifest;
nothing is deleted.

CLI::

    python -m qsight.core.skill_provenance bootstrap [--data-dir data]
    python -m qsight.core.skill_provenance audit [--data-dir data] [--mode advisory]
    python -m qsight.core.skill_provenance verify NAME
    python -m qsight.core.skill_provenance seal NAME [--source ...]
    python -m qsight.core.skill_provenance quarantine NAME [--reason ...]
    python -m qsight.core.skill_provenance list-quarantine
    python -m qsight.core.skill_provenance restore QUARANTINE_ID
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import logging
import os
import shutil
import sys
import tempfile
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

SIDECAR_NAME = ".qsight-skill.json"
QUARANTINE_DIRNAME = "skill_quarantine"
QUARANTINE_MANIFEST = "manifest.json"
QUARANTINE_SCHEMA = "qsight.skill-quarantine/1"
SCHEMA = "qsight.skill-provenance/1"
SCHEMA_VERSION = 1
MODES = ("off", "advisory", "enforce")
DEFAULT_MODE = "advisory"
EXCLUDE_DIRS = frozenset({"__pycache__", ".git"})
EXCLUDE_FILES = frozenset({SIDECAR_NAME, ".DS_Store"})
_MODE_ENV = ("QS_SKILL_PROVENANCE_MODE", "ARTEX_SKILL_PROVENANCE_MODE")
_SIGNING_KEY_ENV = (
    "QS_SKILL_SIGNATURE_KEY", "QS_SKILL_PROVENANCE_KEY", "ARTEX_SKILL_SIGNATURE_KEY",
)
_AUDIT_LOG_ENV = "QS_SKILL_PROVENANCE_AUDIT_LOG"
_RECENT_LIMIT = 200
_RECENT_CHECKS: deque[dict[str, Any]] = deque(maxlen=_RECENT_LIMIT)

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def utc_now() -> str:
    """Current UTC timestamp in ISO-8601 (seconds), the sidecar timestamp format."""
    return _utc_now()


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def normalize_mode(value: Any, *, default: str = DEFAULT_MODE) -> str:
    """Coerce ``off`` / ``advisory`` / ``enforce`` (case-insensitive)."""
    if value is None:
        return default
    text = str(value).strip().lower()
    if not text:
        return default
    if text not in MODES:
        raise ValueError(
            f"invalid skill provenance mode: {value!r} (expected one of {', '.join(MODES)})"
        )
    return text


def resolve_mode(settings: Any = None, mode: Any = None) -> str:
    """Resolve the runtime provenance mode: explicit > env > settings > default."""
    if mode is not None:
        return normalize_mode(mode)
    for env_name in _MODE_ENV:
        raw = os.environ.get(env_name)
        if raw and raw.strip():
            try:
                return normalize_mode(raw)
            except ValueError:
                logger.warning("skill provenance: ignoring invalid %s=%r", env_name, raw)
                return DEFAULT_MODE
    if settings is None:
        with contextlib.suppress(Exception):
            from qsight.config import get_settings

            settings = get_settings()
    raw = getattr(settings, "skill_provenance_mode", None) if settings is not None else None
    try:
        return normalize_mode(raw)
    except ValueError:
        logger.warning("skill provenance: ignoring invalid settings mode %r", raw)
        return DEFAULT_MODE


def skills_root(data_dir: Path | str) -> Path:
    """Skill root directory (delegates to :func:`qsight.skills.root`)."""
    from qsight import skills as _skills

    return _skills.root(Path(data_dir))


def _skill_dir(data_dir: Path | str, name: str) -> Path:
    from qsight import skills as _skills

    return skills_root(data_dir) / _skills.normalize_name(name)


def _iter_skill_files(skill_dir: Path) -> list[tuple[str, Path]]:
    """Return ``(posix_relpath, path)`` for every tracked file, sorted."""
    entries: list[tuple[str, Path]] = []
    if not skill_dir.is_dir():
        return entries
    for path in skill_dir.rglob("*"):
        try:
            if not path.is_file() or path.is_symlink():
                continue
        except OSError:
            continue
        rel = path.relative_to(skill_dir).as_posix()
        parts = rel.split("/")
        if any(part in EXCLUDE_DIRS for part in parts[:-1]):
            continue
        if parts[-1] in EXCLUDE_FILES or parts[-1].endswith(".pyc"):
            continue
        entries.append((rel, path))
    entries.sort(key=lambda item: item[0])
    return entries


def compute_tree_digest(skill_dir: Path | str) -> tuple[str, list[dict[str, Any]]]:
    """Canonical tree hash: ``sha256(canonical_json(files))``.

    The sidecar, caches and metadata noise are excluded so the digest is stable
    for the same content on any machine.  Returns ``(digest, files)`` where
    each entry is ``{"path", "sha256", "size"}``.
    """
    base = Path(skill_dir)
    files: list[dict[str, Any]] = []
    for rel, path in _iter_skill_files(base):
        data = path.read_bytes()
        files.append({
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        })
    digest = hashlib.sha256(_canonical_json(files).encode("utf-8")).hexdigest()
    return digest, files


def _manifest_version(skill_dir: Path) -> str:
    manifest = skill_dir / "SKILL.md"
    if not manifest.is_file():
        return ""
    try:
        from qsight import skills as _skills

        meta = _skills.front_matter(manifest.read_text(encoding="utf-8", errors="replace"))
        return str(meta.get("version") or "").strip()
    except Exception:
        return ""


def _load_sidecar(skill_dir: Path) -> tuple[dict[str, Any] | None, str]:
    path = skill_dir / SIDECAR_NAME
    if not path.is_file():
        return None, "missing_sidecar"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "invalid_sidecar"
    if not isinstance(raw, dict):
        return None, "invalid_sidecar"
    return raw, ""


def _signing_key() -> str:
    for env_name in _SIGNING_KEY_ENV:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value
    return ""


def _signature_body(payload: Mapping[str, Any]) -> str:
    return _canonical_json({k: v for k, v in payload.items() if k != "signature"})


def _sign(payload: Mapping[str, Any]) -> str:
    key = _signing_key()
    if not key:
        return ""
    mac = hmac.new(key.encode("utf-8"), _signature_body(payload).encode("utf-8"),
                   hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def _check_signature(sidecar: Mapping[str, Any]) -> tuple[bool, str]:
    signature = str(sidecar.get("signature") or "").strip()
    if not signature:
        return True, "unsigned"
    key = _signing_key()
    if not key:
        return True, "signature_unverified"
    expected = _sign(sidecar)
    if expected and hmac.compare_digest(expected, signature):
        return True, "valid"
    return False, "signature_mismatch"


# --------------------------------------------------------------------------- #
# sealing
# --------------------------------------------------------------------------- #
def seal_skill_dir(skill_dir: Path | str, *, name: str = "", source: str = "",
                   version: str = "", installed_at: str = "", sealed_at: str = "") -> dict:
    """Write (or rewrite) the provenance sidecar for an existing skill dir.

    ``installed_at`` and ``version`` are preserved from an existing sidecar
    unless explicitly overridden; ``source`` defaults to the previous source.
    """
    base = Path(skill_dir)
    if not base.is_dir():
        raise ValueError(f"技能目录不存在：{base}")
    skill_name = (name or base.name).strip()
    if not skill_name:
        raise ValueError("技能名不能为空")
    existing, _err = _load_sidecar(base)
    existing = existing or {}
    digest, files = compute_tree_digest(base)
    ts = sealed_at or _utc_now()
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "name": skill_name,
        "version": str(version or _manifest_version(base) or existing.get("version") or "0.0.0"),
        "source": str(source or existing.get("source") or "manual"),
        "installed_at": str(installed_at or existing.get("installed_at") or ts),
        "sealed_at": ts,
        "sha256": digest,
        "file_count": len(files),
        "files": files,
    }
    signature = _sign(payload)
    if signature:
        payload["signature"] = signature
    sidecar_path = base / SIDECAR_NAME
    fd, tmp_name = tempfile.mkstemp(prefix=SIDECAR_NAME + ".", suffix=".tmp", dir=str(base))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        os.replace(tmp_name, sidecar_path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return {
        "ok": True,
        "status": "sealed",
        "name": skill_name,
        "skill": skill_name,
        "version": payload["version"],
        "source": payload["source"],
        "installed_at": payload["installed_at"],
        "sealed_at": payload["sealed_at"],
        "sha256": digest,
        "file_count": len(files),
        "signed": bool(signature),
        "signature": signature,
        "path": str(sidecar_path),
        "sidecar": payload,
    }


def seal_skill(data_dir: Path | str, name: str, *, source: str = "", version: str = "",
               installed_at: str = "", sealed_at: str = "") -> dict:
    """Seal ``skills/<name>`` under ``data_dir``."""
    base = _skill_dir(data_dir, name)
    if not base.is_dir():
        raise ValueError(f"技能不存在：{name}")
    result = seal_skill_dir(base, name=name, source=source, version=version,
                            installed_at=installed_at, sealed_at=sealed_at)
    _remember(result, action="seal")
    return result


# --------------------------------------------------------------------------- #
# verification
# --------------------------------------------------------------------------- #
def _detail_message(status: str, missing: Sequence[str], changed: Sequence[str],
                    extra: Sequence[str], expected_sha: str, actual_sha: str,
                    file_count: int) -> str:
    if status == "ok":
        return f"ok（{file_count} 个文件，sha256 {actual_sha[:12]}…）"
    if status == "missing_sidecar":
        return "技能缺少 provenance sidecar（.qsight-skill.json）；请 bootstrap、重装或 seal"
    if status == "invalid_sidecar":
        return "provenance sidecar 无法解析或字段非法"
    if status == "name_mismatch":
        return "provenance sidecar 记录的 name 与技能目录不一致"
    if status == "missing_file":
        return f"技能文件缺失：{', '.join(missing[:5])}" + (
            f" 等 {len(missing)} 个" if len(missing) > 5 else "")
    if status == "signature_invalid":
        return "provenance sidecar 签名校验失败"
    parts: list[str] = []
    if changed:
        parts.append(f"内容变化：{', '.join(changed[:5])}" + (
            f" 等 {len(changed)} 个" if len(changed) > 5 else ""))
    if extra:
        parts.append(f"新增文件：{', '.join(extra[:5])}" + (
            f" 等 {len(extra)} 个" if len(extra) > 5 else ""))
    if expected_sha and actual_sha and expected_sha != actual_sha and not parts:
        parts.append("文件树哈希不匹配")
    return "技能内容被篡改：" + ("；".join(parts) if parts else "哈希不匹配")


def verify_skill_dir(skill_dir: Path | str, *, name: str = "",
                     mode: Any = DEFAULT_MODE) -> dict:
    """Verify a skill directory against its sidecar (pure, never mutates)."""
    base = Path(skill_dir)
    mode = normalize_mode(mode)
    skill_name = name or base.name
    result: dict[str, Any] = {
        "ok": False,
        "status": "",
        "mode": mode,
        "name": skill_name,
        "skill": skill_name,
        "enforced": mode == "enforce",
        "rejected": False,
        "severity": "warning",
        "message": "",
        "expected_sha256": "",
        "actual_sha256": "",
        "expected_file_count": 0,
        "file_count": 0,
        "missing_files": [],
        "changed_files": [],
        "extra_files": [],
        "signature_status": "unsigned",
        "signature_ok": True,
        "sidecar": None,
        "sidecar_path": str(base / SIDECAR_NAME),
    }
    if mode == "off":
        result.update({"ok": True, "status": "skipped", "severity": "ok",
                       "message": "provenance mode off：跳过校验"})
        return result
    if not base.is_dir():
        result.update({"status": "missing_skill", "rejected": mode == "enforce",
                       "severity": "error", "message": f"技能目录不存在：{base}"})
        return result
    sidecar, error = _load_sidecar(base)
    if error:
        result.update({
            "status": error,
            "rejected": mode == "enforce",
            "severity": "warning" if error == "missing_sidecar" else "error",
            "message": _detail_message(error, [], [], [], "", "", 0),
        })
        return result
    assert sidecar is not None
    result["sidecar"] = sidecar
    digest, actual_files = compute_tree_digest(base)
    result["actual_sha256"] = digest
    result["file_count"] = len(actual_files)
    expected_sha = str(sidecar.get("sha256") or "").strip()
    result["expected_sha256"] = expected_sha
    raw_files = sidecar.get("files")
    valid_entries = isinstance(raw_files, list) and all(
        isinstance(entry, dict) and str(entry.get("path") or "").strip()
        and str(entry.get("sha256") or "").strip()
        for entry in raw_files)
    if not valid_entries:
        result.update({
            "status": "invalid_sidecar",
            "rejected": mode == "enforce",
            "severity": "error",
            "message": _detail_message("invalid_sidecar", [], [], [], expected_sha, digest,
                                       len(actual_files)),
        })
        return result
    expected_by = {
        str(entry["path"]).replace("\\", "/"): entry for entry in raw_files
    }
    actual_by = {entry["path"]: entry for entry in actual_files}
    missing = sorted(set(expected_by) - set(actual_by))
    extra = sorted(set(actual_by) - set(expected_by))
    def _entry_changed(rel: str) -> bool:
        expected = expected_by[rel]
        actual = actual_by[rel]
        if str(expected.get("sha256") or "") != actual["sha256"]:
            return True
        raw_size = expected.get("size")
        if raw_size is None:
            return False
        with contextlib.suppress(TypeError, ValueError):
            return int(raw_size) != int(actual["size"])
        return True

    changed = sorted(rel for rel in set(expected_by) & set(actual_by) if _entry_changed(rel))
    result.update({
        "expected_file_count": len(expected_by),
        "missing_files": missing,
        "extra_files": extra,
        "changed_files": changed,
    })
    if str(sidecar.get("name") or "") and str(sidecar.get("name")) != skill_name:
        status = "name_mismatch"
    elif missing:
        status = "missing_file"
    elif changed or extra or expected_sha != digest:
        status = "tampered"
    else:
        status = "ok"
    sig_ok, sig_status = _check_signature(sidecar)
    result["signature_ok"] = bool(sig_ok)
    result["signature_status"] = sig_status
    if not sig_ok and status == "ok":
        status = "signature_invalid"
    result["status"] = status
    result["ok"] = status == "ok"
    result["rejected"] = bool(mode == "enforce" and not result["ok"])
    result["severity"] = "ok" if result["ok"] else (
        "warning" if status in ("missing_sidecar", "signature_unverified") else "error")
    result["message"] = _detail_message(
        status, missing, changed, extra, expected_sha, digest, len(actual_files))
    if sig_status == "signature_unverified":
        result["message"] += "（sidecar 含签名但未配置验签密钥）"
    return result


def verify_skill(data_dir: Path | str, name: str, *, mode: Any = None,
                 settings: Any = None) -> dict:
    """Verify ``skills/<name>``; never raises for a missing skill dir."""
    resolved = resolve_mode(settings=settings, mode=mode)
    from qsight import skills as _skills

    try:
        normalized = _skills.normalize_name(name)
    except ValueError as exc:
        return {
            "ok": False, "status": "invalid_name", "mode": resolved, "name": str(name),
            "skill": str(name), "enforced": resolved == "enforce",
            "rejected": resolved == "enforce", "severity": "error",
            "message": str(exc),
        }
    base = skills_root(data_dir) / normalized
    if not base.is_dir():
        result = verify_skill_dir(base, name=normalized, mode=resolved)
        return result
    return verify_skill_dir(base, name=normalized, mode=resolved)


def _public_result(result: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "ok", "status", "mode", "name", "skill", "enforced", "rejected", "severity",
        "message", "expected_sha256", "actual_sha256", "expected_file_count",
        "file_count", "missing_files", "changed_files", "extra_files",
        "signature_status", "signature_ok", "sidecar_path",
    )
    return {key: result.get(key) for key in keys}


# --------------------------------------------------------------------------- #
# advisory recording
# --------------------------------------------------------------------------- #
def record_check(result: Mapping[str, Any], *, action: str = "check",
                 data_dir: Path | str | None = None) -> dict[str, Any]:
    """Record a verification result in the process ring buffer and logger.

    If ``QS_SKILL_PROVENANCE_AUDIT_LOG`` points at a file, one JSON line is also
    appended there.  Recording never raises and never blocks a skill load.
    """
    entry = {
        "ts": _utc_now(),
        "action": action,
        "data_dir": str(data_dir) if data_dir is not None else "",
        "name": str(result.get("name") or result.get("skill") or ""),
        "mode": str(result.get("mode") or ""),
        "status": str(result.get("status") or ""),
        "ok": bool(result.get("ok")),
        "rejected": bool(result.get("rejected")),
        "sha256": str(result.get("actual_sha256") or result.get("sha256") or ""),
        "message": str(result.get("message") or ""),
    }
    _RECENT_CHECKS.append(entry)
    name = entry["name"]
    status = entry["status"]
    if entry["ok"]:
        logger.debug("skill provenance %s: %s (%s)", name, status, entry["mode"])
    elif status == "missing_sidecar":
        logger.info("skill provenance %s: 未封印（advisory 放行）", name)
    else:
        logger.warning("skill provenance %s: %s（%s）", name, status, entry["message"])
    log_path = os.environ.get(_AUDIT_LOG_ENV, "").strip()
    if log_path:
        with contextlib.suppress(OSError):
            with open(log_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(_canonical_json(entry) + "\n")
    return entry


# Backwards/forwards friendly private alias used by ``qsight.skills``.
def _remember(result: Mapping[str, Any], *, action: str) -> dict[str, Any]:
    return record_check(result, action=action)


def recent_checks() -> list[dict[str, Any]]:
    """Recent verification records (newest last), bounded to 200 entries."""
    return list(_RECENT_CHECKS)


def reset_recent_checks() -> None:
    """Testing helper: clear the in-process verification ring."""
    _RECENT_CHECKS.clear()


# --------------------------------------------------------------------------- #
# bootstrap / audit
# --------------------------------------------------------------------------- #
def _iter_skill_dirs(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return [p for p in sorted(root.iterdir()) if p.is_dir() and not p.name.startswith(".")]


def bootstrap_skills(data_dir: Path | str, *, source: str = "bootstrap",
                     only_missing: bool = True, mode: Any = "advisory") -> dict:
    """Seal every skill that has no sidecar (or all skills with ``only_missing=False``)."""
    resolved = normalize_mode(mode)
    root = skills_root(data_dir)
    sealed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for skill_dir in _iter_skill_dirs(root):
        sidecar_exists = (skill_dir / SIDECAR_NAME).is_file()
        try:
            if only_missing and sidecar_exists:
                verdict = verify_skill_dir(skill_dir, name=skill_dir.name, mode="advisory")
                skipped.append({"name": skill_dir.name, "status": verdict["status"],
                                "ok": verdict["ok"]})
                continue
            # Re-sealing keeps the original source when one was recorded.
            seal_source = source if (not sidecar_exists or only_missing) else ""
            out = seal_skill_dir(skill_dir, name=skill_dir.name, source=seal_source)
            _remember(out, action="bootstrap")
            sealed.append({"name": out["name"], "version": out["version"],
                           "source": out["source"], "sha256": out["sha256"],
                           "file_count": out["file_count"]})
        except Exception as exc:  # keep going: one bad skill must not stop the batch
            failed.append({"name": skill_dir.name, "error": f"{type(exc).__name__}: {exc}"})
    return {
        "ok": not failed,
        "mode": resolved,
        "skills_root": str(root),
        "source": source,
        "only_missing": only_missing,
        "total": len(sealed) + len(skipped) + len(failed),
        "sealed": sealed,
        "skipped": skipped,
        "failed": failed,
    }


def audit_skills(data_dir: Path | str, *, mode: Any = "advisory",
                 settings: Any = None) -> dict:
    """Verify every skill under the root and return a compact audit report."""
    resolved = normalize_mode(mode)
    root = skills_root(data_dir)
    items: list[dict[str, Any]] = []
    for skill_dir in _iter_skill_dirs(root):
        try:
            verdict = verify_skill_dir(skill_dir, name=skill_dir.name, mode=resolved)
        except Exception as exc:
            verdict = {
                "ok": False, "status": "error", "mode": resolved, "name": skill_dir.name,
                "skill": skill_dir.name, "enforced": resolved == "enforce",
                "rejected": resolved == "enforce", "severity": "error",
                "message": f"{type(exc).__name__}: {exc}",
            }
        items.append(_public_result(verdict))
    by_status = dict(sorted(Counter(str(item.get("status")) for item in items).items()))
    failed = [item for item in items if not item.get("ok")]
    return {
        "ok": not failed,
        "mode": resolved,
        "skills_root": str(root),
        "total": len(items),
        "summary": {
            "total": len(items),
            "ok": len(items) - len(failed),
            "failed": len(failed),
            "by_status": by_status,
            "missing_sidecar": sum(1 for i in items if i.get("status") == "missing_sidecar"),
            "tampered": sum(1 for i in items if i.get("status") == "tampered"),
            "missing_file": sum(1 for i in items if i.get("status") == "missing_file"),
            "signature_invalid": sum(1 for i in items if i.get("status") == "signature_invalid"),
            "failed_names": [i.get("name") for i in failed],
        },
        "items": items,
    }


# --------------------------------------------------------------------------- #
# quarantine / restore
# --------------------------------------------------------------------------- #
def quarantine_dir(data_dir: Path | str) -> Path:
    return Path(data_dir) / QUARANTINE_DIRNAME


def quarantine_skill(data_dir: Path | str, name: str, *, reason: str = "") -> dict:
    """Move a skill into ``<data_dir>/skill_quarantine``; never deletes files."""
    base = _skill_dir(data_dir, name)
    if not base.is_dir():
        raise ValueError(f"技能不存在：{name}")
    try:
        verification = verify_skill_dir(base, name=name, mode="advisory")
    except Exception as exc:  # quarantine must still work on a damaged skill
        verification = {
            "ok": False, "status": "error", "mode": "advisory", "name": name,
            "message": f"{type(exc).__name__}: {exc}",
        }
    digest, files = compute_tree_digest(base)
    root = quarantine_dir(data_dir)
    base_id = f"{name}-{_stamp()}"
    quarantine_id = base_id
    suffix = 1
    while (root / quarantine_id).exists():
        suffix += 1
        quarantine_id = f"{base_id}-{suffix}"
    qdir = root / quarantine_id
    qdir.mkdir(parents=True, exist_ok=False)
    target = qdir / "skill"
    shutil.move(str(base), str(target))
    manifest = {
        "schema": QUARANTINE_SCHEMA,
        "quarantine_id": quarantine_id,
        "name": name,
        "reason": reason or "operator quarantine",
        "quarantined_at": _utc_now(),
        "original_path": str(base),
        "quarantine_path": str(target),
        "sha256": digest,
        "file_count": len(files),
        "files": files,
        "verification": _public_result(verification),
    }
    manifest_path = qdir / QUARANTINE_MANIFEST
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    result = {
        "ok": True,
        "name": name,
        "quarantined": True,
        "quarantine_id": quarantine_id,
        "path": str(target),
        "manifest": str(manifest_path),
        "original_path": str(base),
        "sha256": digest,
        "file_count": len(files),
        "verification": verification.get("status", ""),
        "reason": manifest["reason"],
        "quarantined_at": manifest["quarantined_at"],
    }
    _remember({"name": name, "status": "quarantined", "ok": True, "mode": "advisory",
               "sha256": digest, "message": manifest["reason"]}, action="quarantine")
    return result


def list_quarantined(data_dir: Path | str) -> list[dict[str, Any]]:
    """Return quarantine manifests (oldest first)."""
    root = quarantine_dir(data_dir)
    if not root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        manifest_path = entry / QUARANTINE_MANIFEST
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {"quarantine_id": entry.name, "manifest_error": True}
        out.append(data)
    return out


def restore_quarantined(data_dir: Path | str, quarantine_id: str) -> dict:
    """Restore a quarantined skill back under ``skills/<name>``."""
    from qsight import skills as _skills

    qid = str(quarantine_id or "").strip()
    if not qid or Path(qid).name != qid:
        raise ValueError(f"非法隔离记录 id：{quarantine_id!r}")
    qdir = quarantine_dir(data_dir) / qid
    if not qdir.is_dir():
        raise ValueError(f"隔离记录不存在：{qid}")
    manifest_path = qdir / QUARANTINE_MANIFEST
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {"name": qid.rsplit("-", 1)[0]}
    name = _skills.normalize_name(str(manifest.get("name") or ""))
    source = qdir / "skill"
    if not source.is_dir():
        raise ValueError(f"隔离记录缺少 skill 目录：{qid}")
    target = skills_root(data_dir) / name
    if target.exists():
        raise ValueError(f"目标技能目录已存在，无法恢复：{name}")
    skills_root(data_dir).mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(target))
    manifest["restored_at"] = _utc_now()
    manifest["restored_to"] = str(target)
    with contextlib.suppress(OSError):
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8", newline="\n")
    return {
        "ok": True,
        "name": name,
        "restored": True,
        "quarantine_id": qid,
        "path": str(target),
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _print_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.skill_provenance",
        description="Skill provenance sidecars: bootstrap, audit, seal, verify, quarantine.",
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default=None,
                        help="data dir (skills root defaults to <data-dir>/../skills)")
    common.add_argument("--skills-dir", default=None,
                        help="override skills root for this invocation (QS_SKILLS_DIR)")
    sub = parser.add_subparsers(dest="command", required=True)

    bootstrap = sub.add_parser("bootstrap", parents=[common], help="seal skills without sidecars")
    bootstrap.add_argument("--source", default="bootstrap", help="recorded provenance source")
    bootstrap.add_argument("--all", action="store_true", help="re-seal existing sidecars too")

    audit = sub.add_parser("audit", parents=[common], help="audit every skill against its sidecar")
    audit.add_argument("--mode", choices=MODES, default="advisory")

    verify = sub.add_parser("verify", parents=[common], help="verify one skill")
    verify.add_argument("name")
    verify.add_argument("--mode", choices=MODES, default="advisory")

    seal = sub.add_parser("seal", parents=[common], help="(re)seal one skill")
    seal.add_argument("name")
    seal.add_argument("--source", default="", help="recorded provenance source")

    quarantine = sub.add_parser("quarantine", parents=[common], help="move a skill to quarantine")
    quarantine.add_argument("name")
    quarantine.add_argument("--reason", default="")

    sub.add_parser("list-quarantine", parents=[common], help="list quarantine manifests")
    restore = sub.add_parser("restore", parents=[common], help="restore a quarantined skill")
    restore.add_argument("quarantine_id")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.  Returns 0 on success, 1 on failed audit/quarantine, 2 on error."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    data_dir = Path(args.data_dir) if args.data_dir else Path(
        os.environ.get("QS_DATA_DIR", "").strip() or "data")
    previous_override = os.environ.get("QS_SKILLS_DIR")
    if args.skills_dir:
        os.environ["QS_SKILLS_DIR"] = args.skills_dir
    try:
        if args.command == "bootstrap":
            result = bootstrap_skills(data_dir, source=args.source,
                                      only_missing=not args.all)
            _print_json(result)
            return 0 if result["ok"] else 1
        if args.command == "audit":
            result = audit_skills(data_dir, mode=args.mode or "advisory")
            _print_json(result)
            return 0 if result["ok"] else 1
        if args.command == "verify":
            result = verify_skill(data_dir, args.name, mode=args.mode or "advisory")
            _print_json(result)
            if result.get("status") == "invalid_name":
                return 2  # malformed skill name is a CLI input error, not an audit failure
            return 0 if result["ok"] else 1
        if args.command == "seal":
            result = seal_skill(data_dir, args.name, source=args.source or "")
            _print_json(result)
            return 0
        if args.command == "quarantine":
            result = quarantine_skill(data_dir, args.name, reason=args.reason or "")
            _print_json(result)
            return 0
        if args.command == "list-quarantine":
            _print_json(list_quarantined(data_dir))
            return 0
        if args.command == "restore":
            result = restore_quarantined(data_dir, args.quarantine_id)
            _print_json(result)
            return 0
        return 2
    except (ValueError, OSError) as exc:
        print(f"skill_provenance: error: {exc}", file=sys.stderr)
        return 2
    finally:
        if args.skills_dir:
            if previous_override is None:
                os.environ.pop("QS_SKILLS_DIR", None)
            else:
                os.environ["QS_SKILLS_DIR"] = previous_override


__all__ = [
    "DEFAULT_MODE", "EXCLUDE_DIRS", "EXCLUDE_FILES", "MODES", "QUARANTINE_DIRNAME",
    "SCHEMA", "SCHEMA_VERSION", "SIDECAR_NAME", "audit_skills", "bootstrap_skills",
    "compute_tree_digest", "list_quarantined", "main", "normalize_mode",
    "quarantine_dir", "quarantine_skill", "recent_checks", "record_check",
    "reset_recent_checks", "resolve_mode", "restore_quarantined", "seal_skill",
    "seal_skill_dir", "skills_root", "verify_skill", "verify_skill_dir",
    "utc_now",
]


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess/CLI tests
    raise SystemExit(main())
