"""Synthetic end-to-end coverage for ``keeper-manifest adopt``.

These tests intentionally use the committed demo run-dir as the base fixture,
then create isolated variants under ``tmp_path`` for tamper and guard checks.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from click.testing import CliRunner
from rich.console import Console

from keeper_manifest.cli.cmd_adopt import (
    _RECORD_TYPE_CACHE,
    _parse_manifest_csv,
    _records_export_dir,
    _sha256_python_fallback,
    _verify_audit_log,
    _verify_manifest_csv_sidecar,
)
from keeper_manifest.cli.main import main
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, decode_marker
from keeper_manifest.core.vault_models import load_vault_manifest

DEMO_RUN_DIR = Path(os.environ.get("KEEPER_MANIFEST_DEMO_RUN_DIR", ""))


pytestmark = pytest.mark.integration


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_integrity_files(run_dir: Path) -> None:
    manifest_digest = _sha256(run_dir / "manifest.csv")
    (run_dir / "manifest.csv.sha256").write_text(
        f"{manifest_digest}  manifest.csv\n",
        encoding="utf-8",
    )

    files = [
        run_dir / "records_import.json",
        run_dir / "inventory.json",
        run_dir / "manifest.csv",
        run_dir / "manifest.csv.sha256",
        run_dir / "audit.log",
    ]
    export_dir = run_dir / "records_export"
    if export_dir.exists():
        files.extend(sorted(export_dir.glob("*.json")))

    lines = [f"{_sha256(path)}  {path.relative_to(run_dir).as_posix()}\n" for path in files]
    (run_dir / "SHA256SUMS.txt").write_text("".join(lines), encoding="utf-8")


def _copy_demo_run_dir(tmp_path: Path) -> Path:
    assert DEMO_RUN_DIR.is_dir(), f"demo run-dir missing: {DEMO_RUN_DIR}"
    run_dir = tmp_path / "run-dir"
    shutil.copytree(DEMO_RUN_DIR, run_dir)
    _materialize_records_export(run_dir)
    _write_integrity_files(run_dir)
    return run_dir


def _materialize_records_export(run_dir: Path) -> None:
    export_dir = run_dir / "records_export"
    export_dir.mkdir(exist_ok=True)
    rows = list(csv.DictReader(_manifest_lines(run_dir)))
    records_import = json.loads((run_dir / "records_import.json").read_text(encoding="utf-8"))
    records_by_target = {str(record["uid"]): record for record in records_import["records"]}
    for row in rows:
        source_uid = row["source_uid"]
        target_record = records_by_target[row["target_uid"]]
        export_payload = {
            "uid": source_uid,
            "target_uid": row["target_uid"],
            "title": target_record["title"],
            "$type": target_record["$type"],
            "custom": [],
            "suspect": False,
        }
        (export_dir / f"{source_uid}.json").write_text(
            json.dumps(export_payload, sort_keys=True),
            encoding="utf-8",
        )


def _manifest_lines(run_dir: Path) -> list[str]:
    return [
        line
        for line in (run_dir / "manifest.csv").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _rewrite_manifest_types(run_dir: Path, types_by_source_uid: dict[str, str]) -> None:
    rows = _parse_manifest_csv(run_dir / "manifest.csv")
    fieldnames = list(rows[0].keys())
    for row in rows:
        if row["source_uid"] in types_by_source_uid:
            row["type"] = types_by_source_uid[row["source_uid"]]
    with (run_dir / "manifest.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _run_import(
    run_dir: Path,
    output: Path,
    env: dict[str, str] | None = None,
    extra_args: list[str] | None = None,
) -> Any:
    runner = CliRunner()
    return runner.invoke(
        main,
        [
            "adopt",
            str(run_dir),
            "--output",
            str(output),
            "--dry-run",
            "--suspect-threshold",
            "0",
            *(extra_args or []),
        ],
        catch_exceptions=False,
        env=env,
    )


def _run_verify(run_dir: Path, *args: str) -> Any:
    return CliRunner().invoke(main, ["verify", str(run_dir), *args], catch_exceptions=False)


def _verify_records_export(run_dir: Path) -> None:
    export_dir = _records_export_dir(run_dir)
    assert export_dir.is_dir()
    rows = _parse_manifest_csv(run_dir / "manifest.csv")
    assert rows
    for row in rows:
        record_path = export_dir / f"{row['source_uid']}.json"
        payload = json.loads(record_path.read_text(encoding="utf-8"))
        assert payload["uid"] == row["source_uid"]
        assert payload["target_uid"] == row["target_uid"]


def _load_output_manifest(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _install_owned_adoption_targets(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, on_update: Any
) -> None:
    """Keep native ownership and TypedRecord checks active; mock only transport."""
    from keepercommander import api, record_management, vault

    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    payload = json.loads((run_dir / "records_import.json").read_text(encoding="utf-8"))
    records = {}
    for item in payload["records"]:
        record = vault.TypedRecord()
        record.record_uid = item["uid"]
        record.title = item["title"]
        record.type_name = item["$type"]
        records[record.record_uid] = record
    params = SimpleNamespace(
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in records}
    )

    def update_record(active: Any, record: Any) -> None:
        assert active is params
        assert records[record.record_uid] is record
        marker_fields = [field for field in record.custom if field.label == MARKER_FIELD_LABEL]
        assert len(marker_fields) == 1
        marker = decode_marker(marker_fields[0].value[0])
        assert marker is not None
        on_update(record.record_uid, marker)

    def load_record(active: Any, uid: str) -> Any:
        assert active is params
        return records[uid]

    def sync_down(active: Any) -> None:
        assert active is params

    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: params)
    monkeypatch.setattr(
        CommanderCliProvider, "_with_keeper_session_refresh", lambda self, operation: operation()
    )
    monkeypatch.setattr(api, "sync_down", sync_down)
    monkeypatch.setattr(vault.KeeperRecord, "load", load_record)
    monkeypatch.setattr(record_management, "update_record", update_record)


def test_full_pipeline_demo_run_dir_imports_and_verifies(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    output = tmp_path / "adoption.yaml"

    result = _run_import(run_dir, output)

    assert result.exit_code == 0, result.output
    _verify_records_export(run_dir)
    assert _verify_manifest_csv_sidecar(run_dir, Console(record=True), verbose=True) is True
    assert _sha256_python_fallback(run_dir, run_dir / "SHA256SUMS.txt", Console(record=True))
    _verify_audit_log(run_dir / "audit.log")
    manifest = load_vault_manifest(_load_output_manifest(output))
    assert len(manifest.records) == 3
    assert {record.keeper_uid for record in manifest.records} == {
        "AAA111bbb222ccc333d",
        "BBB222ccc333ddd444e",
        "CCC333ddd444eee555f",
    }


def test_full_import_happy_path_with_synthetic_commander_mock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    written: list[tuple[str, dict[str, Any]]] = []

    def fake_write_marker(keeper_uid: str, marker: dict[str, Any]) -> None:
        written.append((keeper_uid, marker))

    _install_owned_adoption_targets(monkeypatch, run_dir, fake_write_marker)

    result = CliRunner().invoke(
        main,
        ["adopt", str(run_dir), "--auto-approve", "--allow-unsigned-artifacts"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "3 adopted, 0 error" in result.output
    assert [keeper_uid for keeper_uid, _marker in written] == [
        "AAA111bbb222ccc333d",
        "BBB222ccc333ddd444e",
        "CCC333ddd444eee555f",
    ]
    assert {marker["manager"] for _keeper_uid, marker in written} == {"keeper-manifest"}


def test_tampered_audit_log_fails_with_clear_error(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    (run_dir / "audit.log").write_text(
        (run_dir / "audit.log").read_text(encoding="utf-8")
        + '\n{"event":"tamper","prev_hash":"bad","signature":"bad"}\n',
        encoding="utf-8",
    )

    result = _run_import(run_dir, tmp_path / "out.yaml")

    assert result.exit_code == 5
    assert "audit chain corrupt" in result.output.lower()


def test_missing_sha256sums_required_row_fails_with_clear_error(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    lines = [
        line
        for line in (run_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        if not line.endswith("  manifest.csv")
    ]
    (run_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _run_import(run_dir, tmp_path / "out.yaml")

    assert result.exit_code == 5
    assert "missing required row" in result.output.lower()
    assert "manifest.csv" in result.output


def test_invalid_json_in_records_export_fails_closed(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    first_source_uid = _parse_manifest_csv(run_dir / "manifest.csv")[0]["source_uid"]
    (run_dir / "records_export" / f"{first_source_uid}.json").write_text(
        '{"suspect": false',
        encoding="utf-8",
    )
    _write_integrity_files(run_dir)

    result = _run_import(run_dir, tmp_path / "out.yaml")

    assert result.exit_code == 1
    assert "unreadable" in result.output.lower()
    assert "forbids any suspect records" in result.output


def test_oversized_artifact_fails_with_size_guard_error(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)

    result = _run_import(
        run_dir,
        tmp_path / "out.yaml",
        env={"KEEPER_MANIFEST_MAX_ARTIFACT_BYTES": "32"},
    )

    assert result.exit_code in {1, 5}
    assert "exceeding KEEPER_MANIFEST_MAX_ARTIFACT_BYTES" in result.output


def test_symlink_in_input_is_rejected(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    original = run_dir / "inventory-real.json"
    (run_dir / "inventory.json").rename(original)
    (run_dir / "inventory.json").symlink_to(original)

    result = _run_import(run_dir, tmp_path / "out.yaml")

    assert result.exit_code != 0
    assert "symlink" in result.output.lower()


def test_verify_strict_accepts_demo_run_dir(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)

    result = _run_verify(run_dir, "--strict")

    assert result.exit_code == 0, result.output
    assert "verify ok" in result.output
    assert "manifest rows" in result.output


def test_suspect_marker_detection_mid_import_fails_closed(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    row = _parse_manifest_csv(run_dir / "manifest.csv")[0]
    export_path = run_dir / "records_export" / f"{row['source_uid']}.json"
    payload = json.loads(export_path.read_text(encoding="utf-8"))
    payload["custom"] = [{"label": MARKER_FIELD_LABEL, "value": ["already-owned"]}]
    export_path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    _write_integrity_files(run_dir)

    result = _run_import(run_dir, tmp_path / "out.yaml")

    assert result.exit_code == 5
    assert "suspect row" in result.output.lower()


def test_resume_after_partial_marker_failure_can_rerun(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    attempts: list[str] = []

    def flaky_write(keeper_uid: str, _marker: dict[str, Any]) -> None:
        attempts.append(keeper_uid)
        if len(attempts) == 1:
            raise RuntimeError("simulated partial failure")

    _install_owned_adoption_targets(monkeypatch, run_dir, flaky_write)

    first = CliRunner().invoke(
        main,
        ["adopt", str(run_dir), "--auto-approve", "--allow-unsigned-artifacts"],
        catch_exceptions=False,
    )

    assert first.exit_code == 1
    assert "simulated partial failure" not in first.output
    assert "error" in first.output.lower()

    def ok_write(keeper_uid: str, _marker: dict[str, Any]) -> None:
        attempts.append(keeper_uid)

    _install_owned_adoption_targets(monkeypatch, run_dir, ok_write)
    second = CliRunner().invoke(
        main,
        ["adopt", str(run_dir), "--auto-approve", "--allow-unsigned-artifacts"],
        catch_exceptions=False,
    )

    assert second.exit_code == 0, second.output
    assert "3 adopted, 0 error" in second.output


def test_verify_after_deliberate_manifest_tampering_fails(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    (run_dir / "manifest.csv").write_text(
        (run_dir / "manifest.csv")
        .read_text(encoding="utf-8")
        .replace(
            "Demo-Login-1",
            "Tampered-Login-1",
        ),
        encoding="utf-8",
    )

    result = _run_verify(run_dir, "--strict")

    assert result.exit_code == 5
    assert "manifest.csv.sha256 mismatch" in result.output


def test_verify_after_deliberate_audit_log_corruption_fails(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    (run_dir / "audit.log").write_text(
        (run_dir / "audit.log").read_text(encoding="utf-8")
        + '{"event":"tamper","prev_hash":"bad","signature":"bad"}\n',
        encoding="utf-8",
    )

    result = _run_verify(run_dir, "--strict")

    assert result.exit_code == 5
    assert "audit chain corrupt" in result.output


def test_audit_explain_end_to_end_on_demo_run_dir(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)

    result = CliRunner().invoke(
        main,
        ["audit", "explain", str(run_dir / "audit.log"), "--summary"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "hash chain consistent" in result.output
    assert "operations" in result.output


def test_multi_record_type_imports_normalise_keeper_aliases(tmp_path: Path) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    rows = _parse_manifest_csv(run_dir / "manifest.csv")
    types = ["secureNote", "softwareLicense", "sshKeys"]
    _rewrite_manifest_types(
        run_dir,
        {row["source_uid"]: record_type for row, record_type in zip(rows, types, strict=True)},
    )
    _write_integrity_files(run_dir)
    output = tmp_path / "multi.yaml"

    result = _run_import(run_dir, output)

    assert result.exit_code == 0, result.output
    manifest = load_vault_manifest(_load_output_manifest(output))
    assert [record.type for record in manifest.records] == [
        "generalNote",
        "softwareLicense",
        "sshKeys",
    ]


def test_custom_record_type_discovery_cache_hit_and_miss(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_dir = _copy_demo_run_dir(tmp_path)
    rows = _parse_manifest_csv(run_dir / "manifest.csv")
    _rewrite_manifest_types(
        run_dir,
        {
            rows[0]["source_uid"]: "AcmeCustom",
            rows[1]["source_uid"]: "AcmeCustom",
            rows[2]["source_uid"]: "MissingCustom",
        },
    )
    _write_integrity_files(run_dir)
    config = tmp_path / "config.json"
    config.write_text('{"server":"keepersecurity.com"}', encoding="utf-8")
    calls: list[str] = []

    class Field:
        field_type = "text"
        label = "Account Code"

    class TypeInfo:
        fields = [Field()]

    class Params:
        record_type_cache = {"AcmeCustom": TypeInfo()}

    def fake_open_session(_config_path: str) -> Params:
        calls.append(_config_path)
        return Params()

    _RECORD_TYPE_CACHE.clear()
    monkeypatch.setattr("keeper_manifest.cli.cmd_adopt._open_commander_session", fake_open_session)
    output = tmp_path / "custom.yaml"

    result = _run_import(run_dir, output, extra_args=["--commander-config", str(config)])

    assert result.exit_code == 0, result.output
    assert calls == [str(config), str(config)]
    manifest_doc = _load_output_manifest(output)
    first, second, third = manifest_doc["records"]
    assert first["fields"] == [{"type": "text", "label": "Account Code"}]
    assert second["fields"] == [{"type": "text", "label": "Account Code"}]
    assert third["fields"] == []
