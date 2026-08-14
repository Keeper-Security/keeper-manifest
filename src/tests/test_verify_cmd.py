"""Tests for ``keeper-manifest verify`` legacy migration run-dir checks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from keeper_manifest.cli.main import main


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_audit_log(path: Path, events: list[dict[str, Any]]) -> None:
    prev_hash = ""
    lines: list[str] = []
    for event in events:
        payload = {**event, "prev_hash": prev_hash}
        payload["signature"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()
        ).hexdigest()
        line = json.dumps(payload)
        lines.append(line)
        prev_hash = hashlib.sha256(line.encode()).hexdigest()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_sha256sums(path: Path, files: list[str]) -> None:
    (path / "SHA256SUMS.txt").write_text(
        "".join(f"{_sha256(path / name)}  {name}\n" for name in files),
        encoding="utf-8",
    )


def _write_run_dir(path: Path) -> Path:
    path.mkdir()
    (path / "inventory.json").write_text(
        json.dumps({"_contract_version": "1.1", "schema_version": "1.1", "entities": {}}),
        encoding="utf-8",
    )
    (path / "manifest.csv").write_text(
        "source_uid,target_uid,title,status,type\nSRC1,TGT1,One,paired,login\n",
        encoding="utf-8",
    )
    (path / "records_import.json").write_text('{"records":[]}\n', encoding="utf-8")
    _write_audit_log(path / "audit.log", [{"event": "MIGRATION_START"}])
    (path / "manifest.csv.sha256").write_text(
        f"{_sha256(path / 'manifest.csv')}  manifest.csv\n",
        encoding="utf-8",
    )
    files = [
        "inventory.json",
        "manifest.csv",
        "records_import.json",
        "manifest.csv.sha256",
        "audit.log",
    ]
    _write_sha256sums(path, files)
    return path


def _run(*args: str) -> Any:
    return CliRunner().invoke(main, ["verify", *args], catch_exceptions=False)


def test_verify_strict_happy_path(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")

    result = _run(str(run_dir), "--strict")

    assert result.exit_code == 0, result.output
    assert "verify ok" in result.output
    assert "manifest rows" in result.output


def test_verify_strict_accepts_records_export_audit_log(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    records_export = run_dir / "records_export"
    records_export.mkdir()
    (records_export / "audit.log").write_text(
        (run_dir / "audit.log").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (run_dir / "audit.log").unlink()
    _write_sha256sums(
        run_dir,
        [
            "inventory.json",
            "manifest.csv",
            "records_import.json",
            "manifest.csv.sha256",
            "records_export/audit.log",
        ],
    )

    result = _run(str(run_dir), "--strict")

    assert result.exit_code == 0, result.output
    assert "audit.log" in result.output
    assert "verify ok" in result.output


def test_verify_non_strict_allows_missing_optional_integrity_artifacts(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    (run_dir / "audit.log").unlink()
    (run_dir / "SHA256SUMS.txt").unlink()
    (run_dir / "manifest.csv.sha256").unlink()

    result = _run(str(run_dir))

    assert result.exit_code == 0, result.output
    assert "skipped" in result.output


def test_verify_strict_rejects_missing_sidecar(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    (run_dir / "manifest.csv.sha256").unlink()

    result = _run(str(run_dir), "--strict")

    assert result.exit_code == 5
    assert "strict verification missing" in result.output
    assert "manifest.csv.sha256" in result.output


def test_verify_rejects_missing_core_artifact(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    (run_dir / "inventory.json").unlink()

    result = _run(str(run_dir))

    assert result.exit_code == 1
    assert "missing required artifact" in result.output
    assert "inventory.json" in result.output


def test_verify_rejects_audit_chain_corruption(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    (run_dir / "audit.log").write_text(
        (run_dir / "audit.log").read_text(encoding="utf-8")
        + '{"event":"tamper","prev_hash":"bad","signature":"bad"}\n',
        encoding="utf-8",
    )

    result = _run(str(run_dir), "--strict")

    assert result.exit_code == 5
    assert "audit chain corrupt" in result.output


def test_verify_rejects_manifest_sidecar_mismatch(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    (run_dir / "manifest.csv").write_text(
        (run_dir / "manifest.csv").read_text(encoding="utf-8") + "SRC2,TGT2,Two,paired,login\n",
        encoding="utf-8",
    )

    result = _run(str(run_dir), "--strict")

    assert result.exit_code == 5
    assert "manifest.csv.sha256 mismatch" in result.output


def test_verify_rejects_sha256sums_mismatch(tmp_path: Path) -> None:
    run_dir = _write_run_dir(tmp_path / "run")
    (run_dir / "records_import.json").write_text(
        '{"records":[{"uid":"tampered"}]}\n', encoding="utf-8"
    )

    result = _run(str(run_dir))

    assert result.exit_code == 5
    assert "sha256 fail" in result.output
