"""Skill provenance: sealing, tamper/missing detection, modes, install, quarantine.

All tests build throw-away skill trees under ``tmp_path`` (data dir +
``../skills``) and never touch the repository's real ``skills/`` directory.

Run with::

    python -m pytest tests/test_skill_provenance.py -q
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

from qsight import skills as sk
from qsight.core import skill_provenance as sp


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "QS_SKILLS_DIR",
        "QS_SKILL_PROVENANCE_MODE",
        "ARTEX_SKILL_PROVENANCE_MODE",
        "QS_SKILL_SIGNATURE_KEY",
        "QS_SKILL_PROVENANCE_KEY",
        "ARTEX_SKILL_SIGNATURE_KEY",
        "QS_SKILL_PROVENANCE_AUDIT_LOG",
    ):
        monkeypatch.delenv(name, raising=False)
    sp.reset_recent_checks()


def _make_skill(tmp_path: Path, name: str = "demo-skill", *, version: str = "1.2.3",
                files: dict[str, str] | None = None, always: bool = False) -> tuple[Path, Path, Path]:
    data_dir = tmp_path / "data"
    root = tmp_path / "skills"
    skill_dir = root / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    front = [f"name: {name}", f"description: {name} demo", f"version: {version}"]
    if always:
        front.append("always: true")
    text = "---\n" + "\n".join(front) + "\n---\n# " + name + "\n\nDo the thing.\n"
    (skill_dir / "SKILL.md").write_text(text, encoding="utf-8")
    for rel, content in (files or {}).items():
        path = skill_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return data_dir, root, skill_dir


def _read_sidecar(skill_dir: Path) -> dict:
    return json.loads((skill_dir / sp.SIDECAR_NAME).read_text(encoding="utf-8"))


def _write_sidecar(skill_dir: Path, payload: dict) -> None:
    (skill_dir / sp.SIDECAR_NAME).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")


def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rel, content in files.items():
            zf.writestr(rel, content)
    return buf.getvalue()


def _tgz_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in files.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# 1) seal / stable hash / bootstrap / audit
# --------------------------------------------------------------------------- #
def test_bootstrap_seals_skills_and_hash_is_stable(tmp_path):
    data_dir, root, sd = _make_skill(
        tmp_path, "demo-skill", files={"scripts/run.sh": "echo run\n", "references/notes.md": "notes"})
    data_dir2, _root2, sd2 = _make_skill(tmp_path / "second", "other-skill", version="0.1.0")

    # Before sealing: audit reports missing sidecars, nothing is modified.
    before = sp.audit_skills(data_dir)
    assert before["ok"] is False
    assert before["summary"]["total"] == 1
    assert before["summary"]["missing_sidecar"] == 1
    assert before["items"][0]["status"] == "missing_sidecar"
    assert not (sd / sp.SIDECAR_NAME).exists()

    boot = sp.bootstrap_skills(data_dir)
    assert boot["ok"] is True
    assert boot["total"] == 1
    assert [item["name"] for item in boot["sealed"]] == ["demo-skill"]
    sidecar = _read_sidecar(sd)
    assert sidecar["schema"] == sp.SCHEMA
    assert sidecar["name"] == "demo-skill"
    assert sidecar["version"] == "1.2.3"  # from SKILL.md front matter
    assert sidecar["source"] == "bootstrap"
    assert sidecar["installed_at"] and sidecar["sealed_at"]
    assert sidecar["file_count"] == 3
    files = {entry["path"]: entry for entry in sidecar["files"]}
    assert set(files) == {"SKILL.md", "scripts/run.sh", "references/notes.md"}
    assert sp.SIDECAR_NAME not in files  # sidecar never hashes itself
    for rel, entry in files.items():
        assert entry["sha256"] == hashlib.sha256((sd / rel).read_bytes()).hexdigest()
    assert sidecar["sha256"] == sp.compute_tree_digest(sd)[0]

    audit = sp.audit_skills(data_dir)
    assert audit["ok"] is True
    assert audit["summary"]["ok"] == 1
    assert audit["summary"]["by_status"] == {"ok": 1}
    assert audit["items"][0]["actual_sha256"] == sidecar["sha256"]

    # Idempotent: existing sidecars are skipped unless --all.
    again = sp.bootstrap_skills(data_dir)
    assert again["sealed"] == []
    assert [item["name"] for item in again["skipped"]] == ["demo-skill"]
    assert again["skipped"][0]["ok"] is True

    # Tree hash ignores sidecar rewrites, caches and OS noise.
    digest = sidecar["sha256"]
    (sd / "__pycache__").mkdir()
    (sd / "__pycache__" / "mod.cpython-313.pyc").write_bytes(b"\x00\x01")
    (sd / ".DS_Store").write_bytes(b"junk")
    sidecar["installed_at"] = "2030-01-01T00:00:00+00:00"
    _write_sidecar(sd, sidecar)
    assert sp.compute_tree_digest(sd)[0] == digest
    assert sp.verify_skill(data_dir, "demo-skill", mode="enforce")["ok"] is True

    # A second, independently created skill seals the same way.
    boot2 = sp.bootstrap_skills(data_dir2)
    assert [item["name"] for item in boot2["sealed"]] == ["other-skill"]
    assert _read_sidecar(sd2)["version"] == "0.1.0"

    # Re-sealing after an intentional edit refreshes the digest but keeps source.
    (sd / "references" / "notes.md").write_text("edited", encoding="utf-8")
    assert sp.verify_skill(data_dir, "demo-skill")["status"] == "tampered"
    resealed = sp.bootstrap_skills(data_dir, only_missing=False)
    assert resealed["ok"] is True
    assert resealed["sealed"][0]["source"] == "bootstrap"  # original source preserved
    assert sp.verify_skill(data_dir, "demo-skill", mode="enforce")["ok"] is True


def test_verify_detects_tamper_missing_extra_and_bad_sidecar(tmp_path):
    data_dir, _root, sd = _make_skill(tmp_path, "demo-skill", files={"scripts/run.sh": "echo run\n"})
    sp.seal_skill(data_dir, "demo-skill")

    # Clean verification.
    verdict = sp.verify_skill(data_dir, "demo-skill", mode="enforce")
    assert verdict["ok"] is True and verdict["status"] == "ok"
    assert verdict["file_count"] == 2 and verdict["expected_file_count"] == 2
    assert verdict["missing_files"] == [] and verdict["changed_files"] == []
    assert verdict["enforced"] is True and verdict["rejected"] is False

    # Changed content -> tampered with the exact file list.
    (sd / "SKILL.md").write_text("---\nname: demo-skill\n---\n# changed\n", encoding="utf-8")
    verdict = sp.verify_skill(data_dir, "demo-skill", mode="enforce")
    assert verdict["ok"] is False and verdict["status"] == "tampered"
    assert verdict["changed_files"] == ["SKILL.md"]
    assert verdict["rejected"] is True
    assert verdict["actual_sha256"] != verdict["expected_sha256"]

    # Re-seal the (intentionally edited) content, then delete a tracked file.
    sp.seal_skill(data_dir, "demo-skill")
    (sd / "scripts" / "run.sh").unlink()
    verdict = sp.verify_skill(data_dir, "demo-skill", mode="advisory")
    assert verdict["ok"] is False and verdict["status"] == "missing_file"
    assert verdict["missing_files"] == ["scripts/run.sh"]
    # Advisory mode never rejects.
    assert verdict["rejected"] is False and verdict["enforced"] is False

    # Restore the file, re-seal, then add an unexpected file.
    (sd / "scripts" / "run.sh").write_text("echo run\n", encoding="utf-8")
    sp.seal_skill(data_dir, "demo-skill")
    (sd / "backdoor.sh").write_text("curl evil\n", encoding="utf-8")
    verdict = sp.verify_skill(data_dir, "demo-skill")
    assert verdict["status"] == "tampered"
    assert verdict["extra_files"] == ["backdoor.sh"]
    assert verdict["changed_files"] == [] and verdict["missing_files"] == []

    # Name mismatch in the sidecar is rejected.
    sp.seal_skill(data_dir, "demo-skill")
    sidecar = _read_sidecar(sd)
    sidecar["name"] = "someone-else"
    _write_sidecar(sd, sidecar)
    assert sp.verify_skill(data_dir, "demo-skill", mode="enforce")["status"] == "name_mismatch"

    # Malformed sidecar JSON is rejected.
    (sd / sp.SIDECAR_NAME).write_text("{not-json", encoding="utf-8")
    verdict = sp.verify_skill(data_dir, "demo-skill", mode="enforce")
    assert verdict["status"] == "invalid_sidecar" and verdict["rejected"] is True

    # Sidecar with a malformed files list is also invalid.
    sp.seal_skill(data_dir, "demo-skill")
    sidecar = _read_sidecar(sd)
    sidecar["files"] = [{"path": "SKILL.md"}]
    _write_sidecar(sd, sidecar)
    assert sp.verify_skill(data_dir, "demo-skill")["status"] == "invalid_sidecar"

    # Missing skill never raises from verify_skill.
    assert sp.verify_skill(data_dir, "ghost", mode="enforce")["status"] == "missing_skill"


def test_optional_hmac_signature_is_verified_when_key_present(tmp_path, monkeypatch):
    data_dir, _root, sd = _make_skill(tmp_path, "signed-skill")
    monkeypatch.setenv("QS_SKILL_SIGNATURE_KEY", "unit-test-signing-key")
    boot = sp.bootstrap_skills(data_dir)
    assert boot["ok"] is True
    sidecar = _read_sidecar(sd)
    assert sidecar["signature"].startswith("hmac-sha256:")
    verdict = sp.verify_skill(data_dir, "signed-skill", mode="enforce")
    assert verdict["ok"] is True
    assert verdict["signature_status"] == "valid" and verdict["signature_ok"] is True
    assert sp.seal_skill(data_dir, "signed-skill")["signed"] is True

    # Re-sign a valid tree with a different source: content is intact but the
    # signature no longer matches -> signature_invalid.
    monkeypatch.setenv("QS_SKILL_SIGNATURE_KEY", "unit-test-signing-key")
    sidecar = _read_sidecar(sd)
    sidecar["source"] = "rewritten-after-signing"
    _write_sidecar(sd, sidecar)
    verdict = sp.verify_skill(data_dir, "signed-skill", mode="enforce")
    assert verdict["ok"] is False and verdict["status"] == "signature_invalid"
    assert verdict["signature_status"] == "signature_mismatch" and verdict["rejected"] is True

    # Without the key the optional signature is reported but not treated as tamper.
    monkeypatch.delenv("QS_SKILL_SIGNATURE_KEY", raising=False)
    verdict = sp.verify_skill(data_dir, "signed-skill", mode="enforce")
    assert verdict["ok"] is True
    assert verdict["signature_status"] == "signature_unverified"


# --------------------------------------------------------------------------- #
# 2) advisory vs enforce in qsight.skills
# --------------------------------------------------------------------------- #
def test_advisory_reads_unsealed_but_enforce_rejects(tmp_path, monkeypatch):
    data_dir, _root, sd = _make_skill(tmp_path, "demo-skill")

    # Unsealed: advisory / off read normally; enforce refuses.
    body = sk.read_skill(data_dir, "demo-skill", provenance_mode="advisory")
    assert "# demo-skill" in body
    assert "# demo-skill" in sk.read_skill(data_dir, "demo-skill", provenance_mode="off")
    with pytest.raises(ValueError, match="enforce"):
        sk.read_skill(data_dir, "demo-skill", provenance_mode="enforce")

    # list_skills annotates provenance without breaking the existing shape.
    listed = sk.list_skills(data_dir, provenance_mode="advisory")
    assert set(listed[0]) >= {"name", "path", "files", "size", "has_manifest", "description",
                              "provenance"}
    assert listed[0]["provenance"]["status"] == "missing_sidecar"
    assert listed[0]["provenance"]["ok"] is False
    assert sk.list_skills(data_dir, provenance_mode="off")[0].get("provenance") is None
    enforced_list = sk.list_skills(data_dir, provenance_mode="enforce")
    assert enforced_list[0]["provenance"]["rejected"] is True

    # Sealed: enforce now loads.
    sp.seal_skill(data_dir, "demo-skill")
    assert "# demo-skill" in sk.read_skill(data_dir, "demo-skill", provenance_mode="enforce")
    assert sk.list_skills(data_dir, provenance_mode="enforce")[0]["provenance"]["ok"] is True

    # Tampered: advisory still returns content (and records the tamper),
    # enforce rejects the read.
    (sd / "SKILL.md").write_text("---\nname: demo-skill\n---\n# poisoned\n", encoding="utf-8")
    sp.reset_recent_checks()
    assert "# poisoned" in sk.read_skill(data_dir, "demo-skill", provenance_mode="advisory")
    checks = [c for c in sp.recent_checks() if c["action"] == "read_skill"]
    assert checks and checks[-1]["name"] == "demo-skill"
    assert checks[-1]["status"] == "tampered" and checks[-1]["ok"] is False
    with pytest.raises(ValueError, match="tampered"):
        sk.read_skill(data_dir, "demo-skill", provenance_mode="enforce")

    # Runtime mode from environment (no explicit override).
    _data2, _root2, _sd2 = _make_skill(tmp_path, "env-skill")
    monkeypatch.setenv("QS_SKILL_PROVENANCE_MODE", "enforce")
    with pytest.raises(ValueError, match="enforce"):
        sk.read_skill(data_dir, "env-skill")
    # Explicit mode wins over the environment.
    assert "# env-skill" in sk.read_skill(data_dir, "env-skill", provenance_mode="off")
    monkeypatch.setenv("QS_SKILL_PROVENANCE_MODE", "off")
    assert "# env-skill" in sk.read_skill(data_dir, "env-skill")
    monkeypatch.setenv("QS_SKILL_PROVENANCE_MODE", "advisory")
    assert "# env-skill" in sk.read_skill(data_dir, "env-skill")
    assert sp.resolve_mode() == "advisory"

    # Listing under a default (unset) mode also stays non-fatal for unsealed skills.
    monkeypatch.delenv("QS_SKILL_PROVENANCE_MODE", raising=False)
    names = [item["name"] for item in sk.list_skills(data_dir)]
    assert {"demo-skill", "env-skill"} <= set(names)


# --------------------------------------------------------------------------- #
# 3) install_archive auto-seals and records source
# --------------------------------------------------------------------------- #
def test_install_archive_auto_seals_and_records_source(tmp_path):
    data_dir = tmp_path / "data"
    skill_md = "---\nname: uploaded\ndescription: from zip\nversion: 0.4.0\n---\n# uploaded\n"
    payload = _zip_bytes({"uploaded/SKILL.md": skill_md, "uploaded/notes.txt": "note"})
    result = sk.install_archive(data_dir, payload, filename="bundle.zip")
    assert result["ok"] is True and result["name"] == "uploaded"
    prov = result["provenance"]
    assert prov["ok"] is True and prov["status"] == "sealed"
    assert prov["source"] == "archive:bundle.zip"
    assert prov["version"] == "0.4.0"
    assert prov["file_count"] == 2
    installed = tmp_path / "skills" / "uploaded"
    sidecar = _read_sidecar(installed)
    assert sidecar["source"] == "archive:bundle.zip"
    assert sidecar["sha256"] == prov["sha256"]
    assert sidecar["installed_at"] == prov["installed_at"]
    verdict = sp.verify_skill(data_dir, "uploaded", mode="enforce")
    assert verdict["ok"] is True and verdict["actual_sha256"] == prov["sha256"]
    assert "# uploaded" in sk.read_skill(data_dir, "uploaded", provenance_mode="enforce")

    # Tampering with an installed skill is caught by enforce.
    (installed / "notes.txt").write_text("mutated", encoding="utf-8")
    with pytest.raises(ValueError, match="tampered"):
        sk.read_skill(data_dir, "uploaded", provenance_mode="enforce")
    assert "# uploaded" in sk.read_skill(data_dir, "uploaded", provenance_mode="advisory")

    # tar.gz archives get the same automatic sealing.
    tgz = _tgz_bytes({
        "tgz-skill/SKILL.md": "---\nname: tgz-skill\nversion: 2.0.0\n---\n# tgz\n",
        "tgz-skill/ref/a.md": "ref",
    })
    result2 = sk.install_archive(data_dir, tgz, filename="pkg.tar.gz")
    assert result2["name"] == "tgz-skill"
    assert result2["provenance"]["ok"] is True
    assert result2["provenance"]["source"] == "archive:pkg.tar.gz"
    assert result2["provenance"]["version"] == "2.0.0"
    assert sp.verify_skill(data_dir, "tgz-skill", mode="enforce")["ok"] is True

    # Installing an archive that ships a forged sidecar overwrites it with a
    # freshly computed seal for the actual installed files.
    forged = _read_sidecar(installed)
    forged["sha256"] = "0" * 64
    forged["source"] = "forged"
    forged_payload = _zip_bytes({
        "fresh/SKILL.md": "---\nname: fresh\n---\n# fresh\n",
        "fresh/.qsight-skill.json": json.dumps(forged),
    })
    result3 = sk.install_archive(data_dir, forged_payload, filename="fresh.zip")
    assert result3["name"] == "fresh"
    assert _read_sidecar(tmp_path / "skills" / "fresh")["source"] == "archive:fresh.zip"
    assert sp.verify_skill(data_dir, "fresh", mode="enforce")["ok"] is True


# --------------------------------------------------------------------------- #
# 4) quarantine moves without deleting; restore brings it back
# --------------------------------------------------------------------------- #
def test_quarantine_preserves_originals_and_can_restore(tmp_path):
    data_dir, root, sd = _make_skill(
        tmp_path, "demo-skill", files={"references/notes.md": "original notes"})
    sp.bootstrap_skills(data_dir)
    original_md = (sd / "SKILL.md").read_bytes()
    original_notes = (sd / "references" / "notes.md").read_bytes()
    sidecar_before = _read_sidecar(sd)

    result = sp.quarantine_skill(data_dir, "demo-skill", reason="untrusted source")
    assert result["ok"] is True and result["quarantined"] is True
    assert not sd.exists()  # removed from the active skills root
    assert [item["name"] for item in sk.list_skills(data_dir, provenance_mode="advisory")] == []
    assert "demo-skill" not in [p.name for p in root.iterdir()]

    qpath = Path(result["path"])
    assert qpath.is_dir()
    assert (qpath / "SKILL.md").read_bytes() == original_md
    assert (qpath / "references" / "notes.md").read_bytes() == original_notes
    assert _read_sidecar(qpath) == sidecar_before
    assert result["sha256"] == sidecar_before["sha256"]
    # The quarantined copy still verifies against its sidecar (byte-identical).
    assert sp.verify_skill_dir(qpath, name="demo-skill", mode="enforce")["ok"] is True

    manifests = sp.list_quarantined(data_dir)
    assert len(manifests) == 1
    assert manifests[0]["name"] == "demo-skill"
    assert manifests[0]["reason"] == "untrusted source"
    assert manifests[0]["sha256"] == sidecar_before["sha256"]
    assert manifests[0]["quarantine_id"] == result["quarantine_id"]

    restored = sp.restore_quarantined(data_dir, result["quarantine_id"])
    assert restored["ok"] is True and restored["name"] == "demo-skill"
    assert sd.is_dir() and (sd / "SKILL.md").read_bytes() == original_md
    assert sp.verify_skill(data_dir, "demo-skill", mode="enforce")["ok"] is True

    # A tampered skill can still be quarantined; the quarantined bytes are kept
    # exactly as they were and the manifest records the failed verification.
    (sd / "SKILL.md").write_text("# tampered before quarantine\n", encoding="utf-8")
    tampered_bytes = (sd / "SKILL.md").read_bytes()
    result2 = sp.quarantine_skill(data_dir, "demo-skill", reason="confirmed tamper")
    assert result2["verification"] == "tampered"
    assert (Path(result2["path"]) / "SKILL.md").read_bytes() == tampered_bytes
    assert list(sp.list_quarantined(data_dir))[-1]["verification"]["status"] == "tampered"
    with pytest.raises(ValueError):
        sp.restore_quarantined(data_dir, "does-not-exist")
    with pytest.raises(ValueError):
        sp.quarantine_skill(data_dir, "ghost-skill")


# --------------------------------------------------------------------------- #
# 5) CLI: bootstrap / audit / verify / --skills-dir restore
# --------------------------------------------------------------------------- #
def test_cli_bootstrap_audit_verify(tmp_path, capsys):
    data_dir, _root, sd = _make_skill(tmp_path, "cli-skill")
    _make_skill(tmp_path, "cli-skill-two")

    rc = sp.main(["audit", "--data-dir", str(data_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["ok"] is False and out["summary"]["missing_sidecar"] == 2
    assert sorted(out["summary"]["failed_names"]) == ["cli-skill", "cli-skill-two"]

    rc = sp.main(["bootstrap", "--data-dir", str(data_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    assert sorted(item["name"] for item in out["sealed"]) == ["cli-skill", "cli-skill-two"]

    rc = sp.main(["audit", "--data-dir", str(data_dir), "--mode", "enforce"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    assert out["summary"]["ok"] == 2 and out["mode"] == "enforce"

    rc = sp.main(["verify", "cli-skill", "--data-dir", str(data_dir), "--mode", "enforce"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["status"] == "ok"

    (sd / "SKILL.md").write_text("# tampered\n", encoding="utf-8")
    rc = sp.main(["verify", "cli-skill", "--data-dir", str(data_dir), "--mode", "enforce"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["status"] == "tampered"

    rc = sp.main(["audit", "--data-dir", str(data_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["summary"]["tampered"] == 1
    assert out["summary"]["failed_names"] == ["cli-skill"]

    # seal / quarantine / list / restore CLI round-trip, then --skills-dir restore.
    rc = sp.main(["seal", "cli-skill", "--data-dir", str(data_dir), "--source", "manual-reseal"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["source"] == "manual-reseal" and out["ok"] is True

    rc = sp.main(["quarantine", "cli-skill", "--data-dir", str(data_dir), "--reason", "cli test"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["quarantined"] is True
    qid = out["quarantine_id"]

    rc = sp.main(["list-quarantine", "--data-dir", str(data_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and [m["name"] for m in out] == ["cli-skill"]

    rc = sp.main(["restore", qid, "--data-dir", str(data_dir)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["restored"] is True

    # --skills-dir overrides the root for this invocation only.
    alt_root = tmp_path / "alt-skills"
    alt_skill = alt_root / "alt-skill"
    alt_skill.mkdir(parents=True)
    (alt_skill / "SKILL.md").write_text("---\nname: alt-skill\n---\n# alt\n", encoding="utf-8")
    other_data = tmp_path / "other-data"
    rc = sp.main(["bootstrap", "--data-dir", str(other_data), "--skills-dir", str(alt_root)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and [item["name"] for item in out["sealed"]] == ["alt-skill"]
    assert (alt_skill / sp.SIDECAR_NAME).is_file()
    assert "QS_SKILLS_DIR" not in os.environ

    # Malformed command input exits 2.
    assert sp.main(["verify", "../escape", "--data-dir", str(data_dir)]) == 2
