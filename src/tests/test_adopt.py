"""Tests for ``keeper-manifest adopt``."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from click.testing import CliRunner
from rich.console import Console

from keeper_manifest.cli.cmd_adopt import (
    AuditChainCorrupt,
    _check_contract_version,
    _collect_rows,
    _has_ownership_marker,
    _load_signature_pubkey,
    _read_text_artifact,
    _verify_audit_log,
)
from keeper_manifest.cli.main import main

# ---------------------------------------------------------------------------
# helpers


@pytest.fixture
def marker_write_context(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Exercise adoption writes with real SDK record types and mocked transport."""
    from keepercommander import api, record_management, vault

    from keeper_manifest.providers import commander_cli
    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    target_uid = "BBBBBBBBBBBBBBBBBBBBBB"
    record = vault.TypedRecord()
    record.record_uid = target_uid
    params = SimpleNamespace(
        record_owner_cache={},
        account_uid_bytes=b"authenticated-account",
        meta_data_cache={target_uid: {"owner": True, "can_edit": True}},
    )
    provider = SimpleNamespace(
        _get_keeper_params=lambda: params,
        _with_keeper_session_refresh=lambda operation: operation(),
    )
    provider._write_marker = _VaultMixin._write_marker.__get__(provider)
    monkeypatch.setattr(commander_cli, "CommanderCliProvider", lambda: provider)
    sync = Mock()
    update = Mock()
    load = Mock(return_value=record)
    monkeypatch.setattr(api, "sync_down", sync)
    monkeypatch.setattr(record_management, "update_record", update)
    monkeypatch.setattr(vault.KeeperRecord, "load", load)
    return SimpleNamespace(
        target_uid=target_uid,
        record=record,
        params=params,
        provider=provider,
        sync=sync,
        update=update,
        load=load,
    )


@pytest.mark.parametrize(
    "owners",
    [
        None,
        {},
        {"BBBBBBBBBBBBBBBBBBBBBB": SimpleNamespace(owner=False, account_uid="same-account")},
        {"BBBBBBBBBBBBBBBBBBBBBB": SimpleNamespace(owner=1)},
        {"BBBBBBBBBBBBBBBBBBBBBB": {"owner": True}},
        {"other-target": SimpleNamespace(owner=True)},
    ],
)
def test_write_markers_refuses_without_native_target_ownership(
    marker_write_context: SimpleNamespace, owners: Any
) -> None:
    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers

    ctx = marker_write_context
    ctx.params.record_owner_cache = owners
    row = _AdoptionRow("source", ctx.target_uid, "Signed migration target", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=io.StringIO()), False)

    assert outcomes[0]["status"] == "error"
    assert outcomes[0]["reason"] == "CapabilityError"
    ctx.update.assert_not_called()
    assert ctx.record.custom == []


def test_write_markers_checks_refreshed_native_ownership(
    marker_write_context: SimpleNamespace,
) -> None:
    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers

    ctx = marker_write_context
    ctx.params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=True)}
    ctx.sync.side_effect = lambda params: params.record_owner_cache.clear()
    row = _AdoptionRow("source", ctx.target_uid, "Transferred target", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=io.StringIO()), False)

    assert outcomes[0]["status"] == "error"
    ctx.update.assert_not_called()


@pytest.mark.parametrize("existing_marker", [False, True])
def test_write_markers_writes_owned_target_after_native_sync(
    marker_write_context: SimpleNamespace, existing_marker: bool
) -> None:
    from keepercommander import vault

    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL

    ctx = marker_write_context
    if existing_marker:
        ctx.record.custom.append(
            vault.TypedField.new_field(
                "text",
                json.dumps(
                    {
                        "manager": "keeper-manifest",
                        "manifest": "migration",
                        "uid_ref": "adopt.login.old",
                    }
                ),
                MARKER_FIELD_LABEL,
            )
        )

    def sync(params: Any) -> None:
        params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=True)}

    ctx.sync.side_effect = sync
    row = _AdoptionRow("source", ctx.target_uid, "Owned target", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=io.StringIO()), False)

    assert outcomes[0]["status"] == "adopted"
    ctx.update.assert_called_once_with(ctx.params, ctx.record)
    assert len(ctx.record.custom) == 1
    marker = json.loads(ctx.record.custom[0].value[0])
    assert marker["uid_ref"] == "adopt.login.source"
    assert marker["manifest"] == "migration"


def test_write_markers_rechecks_native_ownership_after_session_retry(
    marker_write_context: SimpleNamespace,
) -> None:
    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers

    ctx = marker_write_context
    ctx.params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=True)}
    ctx.update.side_effect = [RuntimeError("session expired"), None]

    def retry(operation: Any) -> Any:
        try:
            return operation()
        except Exception:
            ctx.params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=False)}
            return operation()

    ctx.provider._with_keeper_session_refresh = retry
    row = _AdoptionRow("source", ctx.target_uid, "Transferred target", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=io.StringIO()), False)

    assert outcomes[0]["status"] == "error"
    ctx.update.assert_called_once()


def test_write_markers_refuses_loaded_record_uid_mismatch(
    marker_write_context: SimpleNamespace,
) -> None:
    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers

    ctx = marker_write_context
    ctx.params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=True)}
    ctx.record.record_uid = "different-target"
    row = _AdoptionRow("source", ctx.target_uid, "Owned target", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=io.StringIO()), False)

    assert outcomes[0]["status"] == "error"
    ctx.update.assert_not_called()


@pytest.mark.parametrize(
    "existing_payload",
    [
        "not-json-foreign-marker",
        json.dumps({"manager": "terraform", "manifest": "migration", "uid_ref": "x"}),
        json.dumps({"manager": "keeper-manifest", "manifest": "other-manifest", "uid_ref": "x"}),
    ],
)
def test_write_markers_refuses_foreign_or_unparseable_existing_marker_and_escapes_rich_error(
    marker_write_context: SimpleNamespace, existing_payload: str
) -> None:
    from keepercommander import vault

    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL

    ctx = marker_write_context
    ctx.params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=True)}
    ctx.record.custom.append(
        vault.TypedField.new_field("text", existing_payload, MARKER_FIELD_LABEL)
    )
    buf = io.StringIO()
    row = _AdoptionRow("source", ctx.target_uid, "[bold red]Evil Title[/]", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=buf, force_terminal=False), False)

    assert outcomes[0]["status"] == "error"
    assert outcomes[0]["reason"] == "CapabilityError"
    ctx.update.assert_not_called()
    assert "\\[bold red]" in buf.getvalue() or "[bold red]" in buf.getvalue()
    assert ctx.record.custom[0].value[0] == existing_payload


@pytest.mark.parametrize(
    "multi_values",
    [
        [
            "",
            json.dumps({"manager": "terraform", "manifest": "tf-prod", "uid_ref": "x"}),
        ],
        [
            json.dumps({"manager": "keeper-manifest", "manifest": "migration", "uid_ref": "a"}),
            json.dumps({"manager": "terraform", "manifest": "tf-prod", "uid_ref": "b"}),
        ],
        [
            json.dumps({"manager": "keeper-manifest", "manifest": "migration", "uid_ref": "a"}),
            json.dumps({"manager": "keeper-manifest", "manifest": "migration", "uid_ref": "b"}),
        ],
    ],
)
def test_write_markers_refuses_multi_element_marker_value_lists(
    marker_write_context: SimpleNamespace,
    multi_values: list[str],
) -> None:
    from keepercommander import vault

    from keeper_manifest.core.adoption.engine import _AdoptionRow, _write_markers
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL

    ctx = marker_write_context
    ctx.params.record_owner_cache = {ctx.target_uid: SimpleNamespace(owner=True)}
    field = vault.TypedField.new_field("text", multi_values[0], MARKER_FIELD_LABEL)
    field.value = list(multi_values)
    ctx.record.custom.append(field)
    row = _AdoptionRow("source", ctx.target_uid, "Multi marker", "login", False)

    outcomes = _write_markers([row], "migration", Console(file=io.StringIO()), False)

    assert outcomes[0]["status"] == "error"
    assert outcomes[0]["reason"] == "CapabilityError"
    ctx.update.assert_not_called()
    assert ctx.record.custom[0].value == multi_values


def _make_run_dir(
    tmp_path: Path,
    *,
    rows: list[dict[str, str]] | None = None,
    audit_lines: list[dict[str, Any]] | None = None,
    record_exports: dict[str, dict[str, Any]] | None = None,
    inventory: dict[str, Any] | None = None,
    records_export_dir_name: str = "records-export",
) -> Path:
    run_dir = tmp_path / "adopt-run"
    run_dir.mkdir()
    records_export_dir = run_dir / records_export_dir_name
    records_export_dir.mkdir()

    default_rows = [
        {
            "source_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "target_uid": "BBBBBBBBBBBBBBBBBBBBBB",
            "title": "My Login",
            "type": "login",
            "status": "paired",
            "timestamp": "2026-05-08T18:30:00Z",
        }
    ]
    csv_rows = rows if rows is not None else default_rows
    csv_path = run_dir / "manifest.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        if csv_rows:
            writer = csv.DictWriter(fh, fieldnames=list(csv_rows[0].keys()))
            writer.writeheader()
            writer.writerows(csv_rows)
        else:
            fh.write("source_uid,target_uid,title,type,status,timestamp\n")

    if audit_lines is not None:
        _write_audit_log(run_dir / "audit.log", audit_lines)
    else:
        _write_audit_log(run_dir / "audit.log", [{"event": "run_start", "run_id": "test"}])

    if record_exports:
        for uid, data in record_exports.items():
            (records_export_dir / f"{uid}.json").write_text(json.dumps(data), encoding="utf-8")
    elif csv_rows:
        for row in csv_rows:
            if row.get("status") == "paired" and row.get("source_uid"):
                (records_export_dir / f"{row['source_uid']}.json").write_text(
                    "{}", encoding="utf-8"
                )

    inv = inventory or {
        "schema_version": "1.0",
        "entities": {"records": []},
    }
    (run_dir / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")

    return run_dir


def _write_audit_log(log_path: Path, events: list[dict[str, Any]]) -> None:
    prev_hash = ""
    lines: list[str] = []
    for event in events:
        payload = {**event, "prev_hash": prev_hash}
        check = json.dumps(payload, sort_keys=True)
        sig = hashlib.sha256(check.encode()).hexdigest()
        payload["signature"] = sig
        line = json.dumps(payload)
        lines.append(line)
        prev_hash = hashlib.sha256(line.encode()).hexdigest()
    log_path.write_text("\n".join(lines), encoding="utf-8")


def _run(*args: str) -> Any:
    runner = CliRunner()
    return runner.invoke(
        main,
        ["adopt", *args],
        catch_exceptions=False,
    )


def _km19_checked_run_dir(tmp_path: Path, *, suspect: bool = False) -> Path:
    run_dir = _make_run_dir(
        tmp_path,
        records_export_dir_name="records_export",
        record_exports={"AAAAAAAAAAAAAAAAAAAAAA": {"suspect": suspect}},
    )
    (run_dir / "records_import.json").write_text('{"records":[]}', encoding="utf-8")
    (run_dir / "manifest.csv.sha256").write_text(
        hashlib.sha256((run_dir / "manifest.csv").read_bytes()).hexdigest() + "  manifest.csv\n",
        encoding="utf-8",
    )
    _km19_refresh_checksums(run_dir)
    return run_dir


def _km19_refresh_checksums(run_dir: Path) -> None:
    artifacts = [
        "inventory.json",
        "manifest.csv",
        "records_import.json",
        "audit.log",
        "manifest.csv.sha256",
        "records_export/AAAAAAAAAAAAAAAAAAAAAA.json",
    ]
    (run_dir / "SHA256SUMS.txt").write_text(
        "".join(
            f"{hashlib.sha256((run_dir / name).read_bytes()).hexdigest()}  {name}\n"
            for name in artifacts
            if (run_dir / name).exists()
        ),
        encoding="utf-8",
    )


def _km19_sign_checksums(run_dir: Path, tmp_path: Path) -> Path:
    from tests.security.test_minisign_verify import _signed_material

    _, pubkey, signature = _signed_material((run_dir / "SHA256SUMS.txt").read_bytes())
    key_path = tmp_path / "verification.pub"
    key_path.write_text(pubkey, encoding="utf-8")
    (run_dir / "SHA256SUMS.txt.minisig").write_text(signature, encoding="utf-8")
    return key_path


def _fix3_record_identity_fixture(tmp_path: Path, *, suspect: bool = True) -> Path:
    rows = [
        {
            "source_uid": source,
            "target_uid": target,
            "title": source,
            "type": "login",
            "status": "paired",
        }
        for source, target in (("SUSPECT", "T_SUSPECT"), ("CLEAN", "T_CLEAN"))
    ]
    run_dir = _make_run_dir(
        tmp_path,
        rows=rows,
        records_export_dir_name="records_export",
        record_exports={"SUSPECT": {"suspect": suspect}, "CLEAN": {"suspect": False}},
    )
    (run_dir / "records_import.json").write_text('{"records":[]}', encoding="utf-8")
    alternate = run_dir / "alternate_exports"
    alternate.mkdir()
    for name in ("SUSPECT", "CLEAN"):
        (alternate / f"{name}.json").write_text('{"suspect":false}', encoding="utf-8")
    (run_dir / "manifest.csv.sha256").write_text(
        hashlib.sha256((run_dir / "manifest.csv").read_bytes()).hexdigest() + "  manifest.csv\n",
        encoding="utf-8",
    )
    artifacts = sorted(path for path in run_dir.rglob("*") if path.is_file())
    (run_dir / "SHA256SUMS.txt").write_text(
        "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(run_dir).as_posix()}\n"
            for path in artifacts
        ),
        encoding="utf-8",
    )
    return run_dir


def _fix3_change_record_identity(run_dir: Path, change: str) -> None:
    exports = run_dir / "records_export"
    if change == "file":
        (exports / "SUSPECT.json").unlink()
        (exports / "SUSPECT.json").symlink_to(exports / "CLEAN.json")
    elif change == "parent":
        exports.rename(run_dir / "original_exports")
        exports.symlink_to(run_dir / "alternate_exports", target_is_directory=True)


@pytest.mark.parametrize(
    "change,suspect", [("none", False), ("none", True), ("file", True), ("parent", True)]
)
def test_fix3_ag01_adopt_preserves_checked_record_identity(
    tmp_path, monkeypatch, change, suspect
) -> None:
    import yaml

    import keeper_manifest.cli.cmd_adopt as mod

    run_dir = _fix3_record_identity_fixture(tmp_path, suspect=suspect)
    output = tmp_path / "result.yaml"
    verify = mod._verify_sha256sums
    checked = []

    def checked_then_change(*args, **kwargs):
        result = verify(*args, **kwargs)
        assert result, "synthetic fixture must pass actual checksum verification"
        checked.append(True)
        _fix3_change_record_identity(run_dir, change)
        return result

    def forbid_live(*args, **kwargs):
        pytest.fail("dry-run record identity regression reached provider/marker access")

    monkeypatch.setattr(mod, "_verify_sha256sums", checked_then_change)
    monkeypatch.setattr(mod, "_write_markers", forbid_live)
    monkeypatch.setattr(mod, "_open_commander_session", forbid_live)
    result = _run(str(run_dir), "--dry-run", "--output", str(output))

    assert checked == [True]
    if suspect:
        assert result.exit_code in (1, 5), (
            "changed input identity cleared the captured ownership refusal"
        )
        assert not output.exists()
    else:
        assert result.exit_code == 0, result.output
        assert [
            row["keeper_uid"]
            for row in yaml.safe_load(output.read_text(encoding="utf-8"))["records"]
        ] == ["T_SUSPECT", "T_CLEAN"]


@pytest.mark.parametrize("change", ["file", "parent"])
def test_fix3_ag01_artifact_reader_keeps_original_logical_bytes(tmp_path, change) -> None:
    from keeper_manifest.core.adoption import integrity

    run_dir = _fix3_record_identity_fixture(tmp_path)
    logical = run_dir / "records_export/SUSPECT.json"
    with integrity._artifact_operation(
        run_dir, require_coverage=False, use_checksums=True, verify_audit=True
    ):
        assert integrity._verify_sha256sums(run_dir, Console(), False)
        _fix3_change_record_identity(run_dir, change)
        try:
            consumed = integrity._read_json_artifact(logical)
        except ImportError:
            return
        assert consumed["suspect"] is True, (
            "reader rebound a checked logical path to another captured record"
        )


def test_fix3_ag01_artifact_existence_does_not_accept_uncaptured_alias(tmp_path) -> None:
    from keeper_manifest.core.adoption import integrity

    run_dir = _fix3_record_identity_fixture(tmp_path)
    alias = run_dir / "records_export/NOT_CAPTURED.json"
    with integrity._artifact_operation(
        run_dir, require_coverage=False, use_checksums=True, verify_audit=True
    ):
        assert integrity._verify_sha256sums(run_dir, Console(), False)
        alias.symlink_to(run_dir / "records_export/CLEAN.json")
        try:
            exists = integrity.artifact_exists(alias)
        except ImportError:
            return
        assert exists is False, "new alias was mistaken for an original captured logical input"


def _fix4_directory_fixture(tmp_path, layout):
    run_dir = tmp_path / "directory-choice"
    run_dir.mkdir()
    canonical = layout in {"canonical", "both", "empty-canonical", "empty-canonical-only"}
    deprecated = layout in {"legacy", "both", "empty-canonical"}
    for dirname, present in (("records_export", canonical), ("records-export", deprecated)):
        if present:
            directory = run_dir / dirname
            directory.mkdir()
            if dirname != "records_export" or not layout.startswith("empty-"):
                (directory / "sample.json").write_text(
                    json.dumps({"directory": dirname}), encoding="utf-8"
                )
    initial = "records_export" if canonical else "records-export" if deprecated else None
    changed = (
        "records-export" if canonical and deprecated else None if canonical else "records_export"
    )
    return run_dir, initial, changed


def _fix4_change_directory_availability(run_dir):
    canonical = run_dir / "records_export"
    if canonical.is_dir():
        canonical.rename(run_dir / "saved-canonical")
    else:
        canonical.mkdir()


@pytest.mark.parametrize(
    "layout", ["canonical", "both", "legacy", "none", "empty-canonical", "empty-canonical-only"]
)
@pytest.mark.parametrize("change", [False, True], ids=["healthy", "availability-changes"])
def test_fix4_captured_export_directory_selection_is_stable(
    tmp_path, caplog, layout, change
) -> None:
    from keeper_manifest.core.adoption import integrity
    from keeper_manifest.core.adoption.engine import _records_export_dir, _records_export_dirname

    run_dir, initial, changed = _fix4_directory_fixture(tmp_path, layout)
    with integrity._artifact_operation(
        run_dir, require_coverage=False, use_checksums=False, verify_audit=False
    ):
        assert _records_export_dirname(run_dir) == initial
        if layout in {"both", "empty-canonical"}:
            assert "both records_export/ and records-export/" in caplog.text
        elif layout == "legacy":
            assert "deprecated" in caplog.text
        if change:
            _fix4_change_directory_availability(run_dir)
        try:
            selected = _records_export_dirname(run_dir)
        except ImportError:
            assert change, "healthy directory selection must remain supported"
            return
        assert selected == initial, (
            "captured operation silently selected a different export directory"
        )
        selected_path = _records_export_dir(run_dir)
        assert selected_path == run_dir / (initial or "records_export")
        sample = selected_path / "sample.json"
        populated = initial is not None and not layout.startswith("empty-")
        assert integrity.artifact_exists(sample) is populated
        if populated:
            assert integrity._read_json_artifact(sample) == {"directory": initial}
    assert _records_export_dirname(run_dir) == (changed if change else initial)
    with integrity._artifact_operation(
        run_dir, require_coverage=False, use_checksums=False, verify_audit=False
    ):
        assert _records_export_dirname(run_dir) == (changed if change else initial)


@pytest.mark.parametrize(
    "layout", ["canonical", "both", "legacy", "none", "empty-canonical", "empty-canonical-only"]
)
def test_fix4_standalone_export_directory_selection_keeps_live_compatibility(
    tmp_path, layout
) -> None:
    from keeper_manifest.core.adoption.engine import _records_export_dir, _records_export_dirname

    run_dir, initial, changed = _fix4_directory_fixture(tmp_path, layout)
    assert _records_export_dirname(run_dir) == initial
    assert _records_export_dir(run_dir) == run_dir / (initial or "records_export")
    _fix4_change_directory_availability(run_dir)
    assert _records_export_dirname(run_dir) == changed
    assert _records_export_dir(run_dir) == run_dir / (changed or "records_export")


@pytest.mark.parametrize("mutation", ["none", "replace", "remove"])
def test_km19_adopt_consumes_verified_csv_or_refuses(tmp_path, monkeypatch, mutation) -> None:
    import keeper_manifest.cli.cmd_adopt as mod

    run_dir = _km19_checked_run_dir(tmp_path)
    out = tmp_path / "adopted.yaml"
    verify = mod._verify_sha256sums
    checked = []

    def verify_then_change(*args, **kwargs):
        ok = verify(*args, **kwargs)
        assert ok, "the unmodified fixture must pass real checksum verification"
        checked.append(True)
        path = run_dir / "manifest.csv"
        if mutation == "replace":
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "BBBBBBBBBBBBBBBBBBBBBB", "CCCCCCCCCCCCCCCCCCCCCC"
                ),
                encoding="utf-8",
            )
        elif mutation == "remove":
            path.unlink()
        return ok

    def forbid_provider(*args, **kwargs):
        pytest.fail("artifact verification reached live marker/provider access")

    monkeypatch.setattr(mod, "_verify_sha256sums", verify_then_change)
    monkeypatch.setattr(mod, "_write_markers", forbid_provider)
    monkeypatch.setattr(mod, "_open_commander_session", forbid_provider)
    result = _run(str(run_dir), "--dry-run", "--output", str(out))

    assert checked == [True]
    if mutation == "none":
        assert result.exit_code == 0, result.output
    if result.exit_code == 0:
        import yaml

        document = yaml.safe_load(out.read_text(encoding="utf-8"))
        assert [row["keeper_uid"] for row in document["records"]] == ["BBBBBBBBBBBBBBBBBBBBBB"]
    else:
        assert result.exit_code in (1, 2, 5), result.output
        assert not out.exists()


def test_km19_adopt_binds_inventory_contract_to_verified_bytes(tmp_path, monkeypatch) -> None:
    import keeper_manifest.cli.cmd_adopt as mod

    run_dir = _km19_checked_run_dir(tmp_path)
    verify = mod._verify_sha256sums
    checked = []

    def verify_then_replace(*args, **kwargs):
        ok = verify(*args, **kwargs)
        assert ok
        checked.append(True)
        (run_dir / "inventory.json").write_text(
            json.dumps({"_contract_version": "1.1", "schema_version": "1.1", "entities": {}}),
            encoding="utf-8",
        )
        return ok

    monkeypatch.setattr(mod, "_verify_sha256sums", verify_then_replace)
    result = _run(str(run_dir), "--dry-run")

    assert checked == [True]
    assert result.exit_code in (0, 1, 2, 5), result.output
    if result.exit_code == 0:
        assert "OUTPUT_CONTRACT 1.1" not in result.output


def test_km19_adopt_cannot_clear_verified_suspect_marker(tmp_path, monkeypatch) -> None:
    import keeper_manifest.cli.cmd_adopt as mod

    run_dir = _km19_checked_run_dir(tmp_path, suspect=True)
    verify = mod._verify_sha256sums
    checked = []

    def verify_then_replace(*args, **kwargs):
        ok = verify(*args, **kwargs)
        assert ok
        checked.append(True)
        (run_dir / "records_export/AAAAAAAAAAAAAAAAAAAAAA.json").write_text("{}", encoding="utf-8")
        return ok

    monkeypatch.setattr(mod, "_verify_sha256sums", verify_then_replace)
    result = _run(str(run_dir), "--dry-run")

    assert checked == [True]
    assert result.exit_code in (1, 2, 5), result.output


def test_km19_adopt_missing_verified_export_cannot_be_silently_unpaired(
    tmp_path, monkeypatch
) -> None:
    import keeper_manifest.cli.cmd_adopt as mod

    run_dir = _km19_checked_run_dir(tmp_path)
    output = tmp_path / "adopted.yaml"
    verify = mod._verify_sha256sums
    checked = []

    def verify_then_remove(*args, **kwargs):
        ok = verify(*args, **kwargs)
        assert ok
        checked.append(True)
        (run_dir / "records_export/AAAAAAAAAAAAAAAAAAAAAA.json").unlink()
        return ok

    monkeypatch.setattr(mod, "_verify_sha256sums", verify_then_remove)
    result = _run(str(run_dir), "--dry-run", "--output", str(output))

    assert checked == [True]
    if result.exit_code == 0:
        assert "BBBBBBBBBBBBBBBBBBBBBB" in output.read_text(encoding="utf-8")
    else:
        assert result.exit_code in (1, 2, 5), result.output
        assert not output.exists()


# ---------------------------------------------------------------------------
def test_km19_explicit_unsigned_skip_does_not_parse_unused_checksums(tmp_path) -> None:
    run_dir = _make_run_dir(tmp_path)
    (run_dir / "SHA256SUMS.txt").write_text("unused malformed checksums\n", encoding="utf-8")

    result = _run(str(run_dir), "--dry-run", "--skip-sha256")

    assert result.exit_code == 0, result.output
    assert "would be adopted" in result.output


# unit: _verify_audit_log


def test_verify_audit_log_clean(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    _write_audit_log(log_path, [{"event": "start"}, {"event": "finish"}])
    _verify_audit_log(log_path)


def test_verify_audit_log_empty_lines_ignored(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    events = [{"event": "only"}]
    _write_audit_log(log_path, events)
    content = log_path.read_text()
    log_path.write_text("\n" + content + "\n\n")
    _verify_audit_log(log_path)


def test_verify_audit_log_zero_verifiable_entries_fails_closed(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    log_path.write_bytes(b"\x1c")

    with pytest.raises(AuditChainCorrupt, match="no verifiable entries"):
        _verify_audit_log(log_path)


def test_verify_audit_log_corrupt_signature(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    _write_audit_log(log_path, [{"event": "ok"}])
    raw = json.loads(log_path.read_text().strip())
    raw["signature"] = "deadbeef" * 8
    log_path.write_text(json.dumps(raw))
    with pytest.raises(AuditChainCorrupt, match="signature mismatch"):
        _verify_audit_log(log_path)


def test_verify_audit_log_missing_signature(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    payload = {"event": "test", "prev_hash": ""}
    log_path.write_text(json.dumps(payload))
    with pytest.raises(AuditChainCorrupt, match="missing signature field"):
        _verify_audit_log(log_path)


def test_verify_audit_log_prev_hash_mismatch(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    _write_audit_log(log_path, [{"event": "a"}, {"event": "b"}])
    lines = log_path.read_text().splitlines()
    # Mutate first line's content (add extra field) and re-sign so line 1 is valid
    # but its hash changes, breaking line 2's prev_hash reference.
    first = json.loads(lines[0])
    first["extra"] = "injected"
    payload = {k: v for k, v in first.items() if k != "signature"}
    first["signature"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    modified_line = json.dumps(first)
    log_path.write_text(modified_line + "\n" + lines[1])
    with pytest.raises(AuditChainCorrupt, match="prev_hash mismatch"):
        _verify_audit_log(log_path)


def test_verify_audit_log_malformed_json(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    log_path.write_text("not json\n")
    with pytest.raises(AuditChainCorrupt, match="malformed JSON"):
        _verify_audit_log(log_path)


def test_read_text_artifact_accepts_at_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("abcd", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_ARTIFACT_BYTES", "4")

    assert _read_text_artifact(artifact) == "abcd"


def test_read_text_artifact_rejects_just_over_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("abcde", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_ARTIFACT_BYTES", "4")

    with pytest.raises(ImportError, match="KEEPER_MANIFEST_MAX_ARTIFACT_BYTES=4"):
        _read_text_artifact(artifact)


def test_read_text_artifact_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_text("ok", encoding="utf-8")
    link = tmp_path / "artifact.txt"
    link.symlink_to(target)

    with pytest.raises(ImportError, match="symlink"):
        _read_text_artifact(link)


def test_inventory_json_accepts_at_depth_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run_dir(tmp_path)
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH", "3")

    _check_contract_version(run_dir, Console())


def test_inventory_json_rejects_just_over_depth_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run_dir(
        tmp_path,
        inventory={"schema_version": "1.0", "entities": {"records": [{"nested": {"too": "deep"}}]}},
    )
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH", "4")

    with pytest.raises(ImportError, match="KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH=4"):
        _check_contract_version(run_dir, Console())


def test_signature_pubkey_file_accepts_at_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pubkey = tmp_path / "minisign.pub"
    pubkey.write_text("abcd", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES", "4")

    assert _load_signature_pubkey(pubkey, None) == "abcd"


def test_signature_pubkey_file_rejects_just_over_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pubkey = tmp_path / "minisign.pub"
    pubkey.write_text("abcde", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES", "4")

    with pytest.raises(ImportError, match="KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES=4"):
        _load_signature_pubkey(pubkey, None)


# ---------------------------------------------------------------------------
# unit: _has_ownership_marker


def test_has_ownership_marker_present() -> None:
    record = {"custom": [{"label": "keeper_declarative_manager", "value": ["{}"], "type": "text"}]}
    assert _has_ownership_marker(record) is True


def test_has_ownership_marker_present_with_keeper_type_label_form() -> None:
    record = {
        "custom": [{"label": "$text:keeper_declarative_manager", "value": ["{}"], "type": "text"}]
    }
    assert _has_ownership_marker(record) is True


def test_has_ownership_marker_absent() -> None:
    record = {"custom": [{"label": "other_field", "value": ["x"], "type": "text"}]}
    assert _has_ownership_marker(record) is False


def test_has_ownership_marker_no_custom() -> None:
    assert _has_ownership_marker({}) is False


# ---------------------------------------------------------------------------
# unit: _collect_rows


def test_collect_rows_paired_only(tmp_path: Path) -> None:
    from rich.console import Console

    records_export = tmp_path / "records-export"
    records_export.mkdir()
    (records_export / "SRC1.json").write_text("{}", encoding="utf-8")
    rows = [
        {
            "source_uid": "SRC1",
            "target_uid": "TGT1",
            "title": "A",
            "type": "login",
            "status": "paired",
            "timestamp": "",
        },
        {
            "source_uid": "SRC2",
            "target_uid": "",
            "title": "B",
            "type": "login",
            "status": "unpaired",
            "timestamp": "",
        },
        {
            "source_uid": "SRC3",
            "target_uid": "TGT3",
            "title": "C",
            "type": "login",
            "status": "ambiguous",
            "timestamp": "",
        },
        {
            "source_uid": "SRC4",
            "target_uid": "",
            "title": "D",
            "type": "login",
            "status": "skipped",
            "timestamp": "",
        },
    ]
    console = Console()
    paired, unpaired_count, skipped_count = _collect_rows(rows, records_export, False, console)
    assert len(paired) == 1
    assert paired[0].source_uid == "SRC1"
    assert paired[0].target_uid == "TGT1"
    assert unpaired_count == 2
    assert skipped_count == 1


def test_collect_rows_suspect_detection(tmp_path: Path) -> None:
    from rich.console import Console

    records_export = tmp_path / "records-export"
    records_export.mkdir()
    export_data = {
        "custom": [
            {
                "label": "keeper_declarative_manager",
                "value": ['{"manager":"keeper-pam-declarative"}'],
                "type": "text",
            }
        ]
    }
    (records_export / "SRCMARKED.json").write_text(json.dumps(export_data), encoding="utf-8")
    (records_export / "SRCCLEAN.json").write_text("{}", encoding="utf-8")
    rows = [
        {
            "source_uid": "SRCMARKED",
            "target_uid": "TGT1",
            "title": "Marked",
            "type": "login",
            "status": "paired",
            "timestamp": "",
        },
        {
            "source_uid": "SRCCLEAN",
            "target_uid": "TGT2",
            "title": "Clean",
            "type": "login",
            "status": "paired",
            "timestamp": "",
        },
    ]
    console = Console()
    paired, _, _ = _collect_rows(rows, records_export, False, console)
    assert len(paired) == 2
    suspect_rows = [r for r in paired if r.suspect]
    assert len(suspect_rows) == 1
    assert suspect_rows[0].source_uid == "SRCMARKED"
    assert not any(r.suspect for r in paired if r.source_uid == "SRCCLEAN")


# ---------------------------------------------------------------------------
# CLI integration


def test_missing_manifest_csv(tmp_path: Path) -> None:
    run_dir = tmp_path / "empty-run"
    run_dir.mkdir()
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 1
    assert "manifest.csv" in result.output


def test_corrupt_audit_log_aborts(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path, audit_lines=None)
    run_dir_path = run_dir
    (run_dir_path / "audit.log").write_text(
        '{"event": "bad", "prev_hash": "", "signature": "wrong"}'
    )
    result = _run(str(run_dir_path), "--skip-sha256", "--allow-unsigned-artifacts")
    assert result.exit_code == 5
    assert "corrupt" in result.output.lower() or "signature" in result.output.lower()


def test_skip_audit_verify_ignores_bad_log(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path)
    (run_dir / "audit.log").write_text("not json\n")
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0


def test_dry_run_shows_summary_no_errors(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0
    assert "1" in result.output


def test_dry_run_accepts_audit_log_under_records_export(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path, records_export_dir_name="records_export")
    nested_audit = run_dir / "records_export" / "audit.log"
    nested_audit.write_text(
        (run_dir / "audit.log").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (run_dir / "audit.log").unlink()

    result = _run(str(run_dir), "--skip-sha256", "--dry-run")

    assert result.exit_code == 0, result.output
    assert "1" in result.output


def test_dry_run_accepts_records_export_underscore(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path, records_export_dir_name="records_export")
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0
    assert "1" in result.output


def test_dry_run_unpaired_rows_skipped(tmp_path: Path) -> None:
    rows = [
        {
            "source_uid": "AAA",
            "target_uid": "BBB",
            "title": "Paired",
            "type": "login",
            "status": "paired",
            "timestamp": "",
        },
        {
            "source_uid": "CCC",
            "target_uid": "",
            "title": "Unpaired",
            "type": "login",
            "status": "unpaired",
            "timestamp": "",
        },
        {
            "source_uid": "DDD",
            "target_uid": "EEE",
            "title": "Ambiguous",
            "type": "login",
            "status": "ambiguous",
            "timestamp": "",
        },
    ]
    run_dir = _make_run_dir(tmp_path, rows=rows)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0
    assert "1" in result.output


def test_suspect_marker_detection_threshold_exceeded(tmp_path: Path) -> None:
    export_data = {
        "custom": [{"label": "keeper_declarative_manager", "value": ["{}"], "type": "text"}]
    }
    run_dir = _make_run_dir(
        tmp_path,
        record_exports={"AAAAAAAAAAAAAAAAAAAAAA": export_data},
    )
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--dry-run",
        "--suspect-threshold",
        "0",
    )
    assert result.exit_code == 5
    assert "suspect" in result.output.lower()


def test_suspect_marker_above_threshold_allowed(tmp_path: Path) -> None:
    export_data = {
        "custom": [{"label": "keeper_declarative_manager", "value": ["{}"], "type": "text"}]
    }
    run_dir = _make_run_dir(
        tmp_path,
        record_exports={"AAAAAAAAAAAAAAAAAAAAAA": export_data},
    )
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--dry-run",
        "--suspect-threshold",
        "5",
    )
    assert result.exit_code == 0


def test_dry_run_output_yaml(tmp_path: Path) -> None:
    import yaml

    run_dir = _make_run_dir(tmp_path)
    out_file = tmp_path / "adoption.yaml"
    result = _run(
        str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run", "--output", str(out_file)
    )
    assert result.exit_code == 0
    assert out_file.exists()
    doc = yaml.safe_load(out_file.read_text())
    assert doc["schema"] == "keeper-vault.v1"
    assert len(doc["records"]) == 1
    rec = doc["records"][0]
    assert rec["keeper_uid"] == "BBBBBBBBBBBBBBBBBBBBBB"
    assert rec["title"] == "My Login"


def test_dry_run_output_directory_exits_cleanly(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path)
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--dry-run",
        "--output",
        str(tmp_path),
    )
    assert result.exit_code == 1
    assert "cannot write manifest YAML" in result.output


def test_no_paired_rows_exits_cleanly(tmp_path: Path) -> None:
    rows = [
        {
            "source_uid": "AAA",
            "target_uid": "",
            "title": "Unpaired",
            "type": "login",
            "status": "unpaired",
            "timestamp": "",
        },
    ]
    run_dir = _make_run_dir(tmp_path, rows=rows)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0
    assert "no records adopted" in result.output.lower()


def test_no_paired_rows_with_output_writes_empty_manifest(tmp_path: Path) -> None:
    import yaml

    rows = [
        {
            "source_uid": "AAA",
            "target_uid": "",
            "title": "Unpaired",
            "type": "login",
            "status": "unpaired",
            "timestamp": "",
        },
    ]
    run_dir = _make_run_dir(tmp_path, rows=rows)
    out_file = tmp_path / "empty.yaml"
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--dry-run",
        "--output",
        str(out_file),
    )

    assert result.exit_code == 0
    assert out_file.exists()
    assert yaml.safe_load(out_file.read_text(encoding="utf-8")) == {
        "schema": "keeper-vault.v1",
        "records": [],
    }


def test_command_registered_in_main() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["adopt", "--help"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "adopt" in result.output or "legacy" in result.output.lower()


def test_dry_run_writes_markers_not_called(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import keeper_manifest.cli.cmd_adopt as mod

    calls: list[Any] = []

    def fake_write_markers(paired, manifest_name, console, verbose):
        calls.append(paired)
        return []

    monkeypatch.setattr(mod, "_write_markers", fake_write_markers)
    run_dir = _make_run_dir(tmp_path)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0
    assert calls == []


# ---------------------------------------------------------------------------
# _contract_version defensive consumer check


def test_contract_version_absent_defaults_to_v1(tmp_path: Path) -> None:
    """inventory.json with no _contract_version should succeed (defaults to v1.0)."""
    inv = {"schema_version": "1.0", "entities": {"records": []}}
    run_dir = _make_run_dir(tmp_path, inventory=inv)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0


def test_contract_version_v1_1_accepted(tmp_path: Path) -> None:
    """inventory.json with _contract_version: "1.1" should succeed and print info."""
    inv = {"schema_version": "1.0", "_contract_version": "1.1", "entities": {"records": []}}
    run_dir = _make_run_dir(tmp_path, inventory=inv)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code == 0
    assert "1.1" in result.output


def test_contract_version_v2_unsupported_aborts(tmp_path: Path) -> None:
    """inventory.json with _contract_version: "2.0" should exit non-zero with clear message."""
    inv = {"schema_version": "1.0", "_contract_version": "2.0", "entities": {"records": []}}
    run_dir = _make_run_dir(tmp_path, inventory=inv)
    result = _run(str(run_dir), "--skip-audit-verify", "--skip-sha256", "--dry-run")
    assert result.exit_code != 0
    assert "not supported" in result.output


def test_auto_approve_calls_write_markers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import keeper_manifest.cli.cmd_adopt as mod

    adopted: list[str] = []

    def fake_write_markers(paired, manifest_name, console, verbose):
        adopted.extend(r.target_uid for r in paired)
        return [
            {
                "source_uid": r.source_uid,
                "target_uid": r.target_uid,
                "title": r.title,
                "status": "adopted",
            }
            for r in paired
        ]

    monkeypatch.setattr(mod, "_write_markers", fake_write_markers)
    run_dir = _make_run_dir(tmp_path)
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--allow-unsigned-artifacts",
        "--auto-approve",
    )
    assert result.exit_code == 0
    assert "BBBBBBBBBBBBBBBBBBBBBB" in adopted


# ---------------------------------------------------------------------------
# custom record type auto-manifest generation
# ---------------------------------------------------------------------------


def test_custom_type_generates_manifest_entry(tmp_path: Path) -> None:
    """A custom/admin-defined record type must generate a manifest entry, not an error."""
    import yaml

    rows = [
        {
            "source_uid": "CUSTOMSRCAAAAAAAAAAAAAA",
            "target_uid": "CUSTOMTGTBBBBBBBBBBBBB",
            "title": "My Custom Vault Record",
            "type": "myCustomVaultType",
            "status": "paired",
            "timestamp": "2026-05-09T10:00:00Z",
        }
    ]
    run_dir = _make_run_dir(tmp_path, rows=rows)
    out_file = tmp_path / "custom_adoption.yaml"
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--dry-run",
        "--output",
        str(out_file),
    )

    # Custom type is expected behaviour - must not be an error
    assert result.exit_code == 0, f"unexpected exit: {result.output}"

    # Must emit info, not warn
    assert "info:" in result.output.lower(), f"expected 'info:' in output, got: {result.output!r}"
    assert "warn:" not in result.output.lower(), f"unexpected 'warn:' in output: {result.output!r}"

    # Manifest file must be generated
    assert out_file.exists(), "manifest YAML was not written"
    doc = yaml.safe_load(out_file.read_text())
    assert doc["schema"] == "keeper-vault.v1"
    records = doc["records"]
    assert len(records) == 1
    rec = records[0]
    assert rec["type"] == "myCustomVaultType"
    assert rec["keeper_uid"] == "CUSTOMTGTBBBBBBBBBBBBB"
    assert rec["title"] == "My Custom Vault Record"
    # fields must be present and empty so keeper-manifest plan can track the record
    assert "fields" in rec
    assert rec["fields"] == []


def test_custom_type_passes_schema_validation(tmp_path: Path) -> None:
    """A manifest with a custom record type must pass validate_manifest / load_vault_manifest."""
    import yaml

    from keeper_manifest.core.vault_models import load_vault_manifest

    manifest = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "custom.myCustomType.SRC1",
                "type": "myCustomType",
                "title": "Custom Record",
                "fields": [],
            }
        ],
    }
    manifest_path = tmp_path / "custom.yaml"
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    loaded = yaml.safe_load(manifest_path.read_text())
    # Must not raise
    result = load_vault_manifest(loaded)
    assert len(result.records) == 1
    assert result.records[0].type == "myCustomType"


# ---------------------------------------------------------------------------
# --commander-config live custom type field resolution
# ---------------------------------------------------------------------------


def test_fetch_custom_type_fields_returns_empty_without_commander(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When keepercommander is not installed, returns [] without raising."""
    import builtins

    import keeper_manifest.core.adoption.engine as _import_mod

    # Clear module-level caches so this test is not poisoned by earlier tests
    # that may have populated _RECORD_TYPE_CACHE or _COMMANDER_SESSION.
    monkeypatch.setattr(_import_mod, "_RECORD_TYPE_CACHE", {})
    monkeypatch.setattr(_import_mod, "_COMMANDER_SESSION", None)

    import importlib

    real_import = builtins.__import__
    real_import_module = importlib.import_module

    def mock_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "keepercommander" or name.startswith("keepercommander."):
            raise ImportError("No module named 'keepercommander'")
        return real_import(name, *args, **kwargs)

    def mock_import_module(name: str, package: str | None = None) -> object:
        if name == "keepercommander" or name.startswith("keepercommander."):
            raise ImportError("No module named 'keepercommander'")
        return real_import_module(name, package)

    monkeypatch.setattr(builtins, "__import__", mock_import)
    monkeypatch.setattr(importlib, "import_module", mock_import_module)

    from keeper_manifest.cli.cmd_adopt import _fetch_custom_type_fields

    result = _fetch_custom_type_fields(Path("/dev/null"), "myCustomType")
    assert result == []


def test_fetch_custom_type_fields_populates_from_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """When Commander is available and the type is cached, returns field dicts."""
    from unittest.mock import MagicMock, patch

    import keeper_manifest.core.adoption.engine as engine

    monkeypatch.setattr(engine, "_RECORD_TYPE_CACHE", {})
    monkeypatch.setattr(engine, "_COMMANDER_SESSION", None)

    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")

    mock_field = MagicMock()
    mock_field.field_type = "login"
    mock_field.label = "Username"

    mock_type_info = MagicMock()
    mock_type_info.fields = [mock_field]

    mock_params_instance = MagicMock()
    mock_params_instance.record_type_cache = {"myCustomType": mock_type_info}

    mock_params_module = MagicMock()
    mock_params_module.KeeperParams.return_value = mock_params_instance

    mock_api = MagicMock()
    mock_api.login.return_value = None
    mock_api.sync_down.return_value = None

    mock_keepercommander = MagicMock()

    modules = {
        "keepercommander": mock_keepercommander,
        "keepercommander.api": mock_api,
        "keepercommander.params": mock_params_module,
    }
    with patch.dict("sys.modules", modules):
        # Reload the function so the lazy import sees our mocks
        import importlib

        import keeper_manifest.cli.cmd_adopt as mod

        importlib.reload(mod)
        result = mod._fetch_custom_type_fields(config_path, "myCustomType")

    assert isinstance(result, list)
    assert len(result) >= 1
    assert result[0]["type"] == "login"
    assert result[0].get("label") == "Username"


def test_import_with_commander_config_populates_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--commander-config causes custom type fields to be populated in the output YAML."""
    from unittest.mock import MagicMock, patch

    import yaml

    config_file = tmp_path / "keeper_config.json"
    config_file.write_text("{}", encoding="utf-8")

    mock_field = MagicMock()
    mock_field.field_type = "login"
    mock_field.label = "Username"

    mock_type_info = MagicMock()
    mock_type_info.fields = [mock_field]

    mock_params_instance = MagicMock()
    mock_params_instance.record_type_cache = {"myCustomVaultType": mock_type_info}

    mock_params_module = MagicMock()
    mock_params_module.KeeperParams.return_value = mock_params_instance

    mock_api = MagicMock()
    mock_api.login.return_value = None
    mock_api.sync_down.return_value = None

    mock_keepercommander = MagicMock()

    rows = [
        {
            "source_uid": "CUSTOMSRCAAAAAAAAAAAAAA",
            "target_uid": "CUSTOMTGTBBBBBBBBBBBBB",
            "title": "My Custom Vault Record",
            "type": "myCustomVaultType",
            "status": "paired",
            "timestamp": "2026-05-09T10:00:00Z",
        }
    ]
    run_dir = _make_run_dir(tmp_path, rows=rows)
    out_file = tmp_path / "out.yaml"

    modules = {
        "keepercommander": mock_keepercommander,
        "keepercommander.api": mock_api,
        "keepercommander.params": mock_params_module,
    }
    with patch.dict("sys.modules", modules):
        import importlib

        import keeper_manifest.cli.cmd_adopt as mod

        importlib.reload(mod)

        runner = __import__("click.testing", fromlist=["CliRunner"]).CliRunner()
        from keeper_manifest.cli.main import main as keeper_manifest_main

        result = runner.invoke(
            keeper_manifest_main,
            [
                "adopt",
                str(run_dir),
                "--skip-audit-verify",
                "--skip-sha256",
                "--dry-run",
                "--output",
                str(out_file),
                "--commander-config",
                str(config_file),
            ],
            catch_exceptions=False,
        )

    assert result.exit_code == 0, f"unexpected exit: {result.output}"
    assert out_file.exists()
    doc = yaml.safe_load(out_file.read_text())
    records = doc["records"]
    assert len(records) == 1
    assert records[0].get("fields") not in (None, [])


def test_import_without_commander_config_leaves_fields_empty(tmp_path: Path) -> None:
    """Without --commander-config, custom type manifests have fields: []."""
    import yaml

    rows = [
        {
            "source_uid": "CUSTOMSRCAAAAAAAAAAAAAA",
            "target_uid": "CUSTOMTGTBBBBBBBBBBBBB",
            "title": "My Custom Vault Record",
            "type": "myCustomVaultType",
            "status": "paired",
            "timestamp": "2026-05-09T10:00:00Z",
        }
    ]
    run_dir = _make_run_dir(tmp_path, rows=rows)
    out_file = tmp_path / "out.yaml"
    result = _run(
        str(run_dir),
        "--skip-audit-verify",
        "--skip-sha256",
        "--dry-run",
        "--output",
        str(out_file),
    )
    assert result.exit_code == 0, f"unexpected exit: {result.output}"
    assert out_file.exists()
    doc = yaml.safe_load(out_file.read_text())
    records = doc["records"]
    assert len(records) == 1
    assert records[0].get("fields") == []


# ---------------------------------------------------------------------------
# custom record type passthrough edge cases
# ---------------------------------------------------------------------------


class TestPhase4ECustomTypeEdgeCases:
    """Edge cases for ``_normalise_record_type`` and custom manifest YAML ()."""

    def test_custom_type_with_unicode_name_passes_through(self) -> None:
        """Unicode in admin-defined type names must not raise."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("café_record_型")
        assert t == "café_record_型"
        assert is_custom is True

    def test_custom_type_with_empty_string_treated_as_login(self) -> None:
        """Empty *raw* falls back to ``login`` (falsy guard), not custom."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("")
        assert t == "login"
        assert is_custom is False

    def test_custom_type_with_whitespace_normalised(self) -> None:
        """Leading and trailing whitespace is stripped before alias/custom resolution."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("  myType  ")
        assert t == "myType"
        assert is_custom is True

    def test_custom_type_with_special_chars_passes_through(self) -> None:
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("type-with_underscore.dot")
        assert t == "type-with_underscore.dot"
        assert is_custom is True

    def test_pam_type_case_insensitive_block(self) -> None:
        """Mixed-case PAM labels map to canonical Keeper camelCase and are not custom."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("PamMachine")
        assert t == "pamMachine"
        assert is_custom is False

    def test_pam_type_with_extra_whitespace_blocked(self) -> None:
        """Whitespace around a PAM type name is stripped; canonical form is returned."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("  pamMachine  ")
        assert t == "pamMachine"
        assert is_custom is False

    def test_custom_type_yaml_comment_includes_admin_defined_marker(self) -> None:
        """Custom entries prepend a YAML comment mentioning *custom* (open schema)."""
        from keeper_manifest.cli.cmd_adopt import _AdoptionRow, _build_manifest_yaml

        paired = [
            _AdoptionRow(
                source_uid="SRCUIDAAAAAAAAAAAAAA",
                target_uid="TGTUIDBBBBBBBBBBBBBB",
                title="t",
                record_type="adminSpecial",
                suspect=False,
            )
        ]
        yaml_text = _build_manifest_yaml(paired, "adoption", commander_config=None)
        assert "custom" in yaml_text or "admin" in yaml_text

    def test_native_l2_type_not_marked_custom(self) -> None:
        """Every L2-typed native record name is supported (not custom)."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type
        from keeper_manifest.core.vault_models import VAULT_L2_TYPED_RECORD_TYPES

        for name in VAULT_L2_TYPED_RECORD_TYPES:
            _t, is_custom = _normalise_record_type(name)
            assert is_custom is False, f"expected native L2 type {name!r} to be supported"

    def test_alias_resolves_before_custom_check(self) -> None:
        """Alias `secureNote` resolves to native ``generalNote``."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type

        t, is_custom = _normalise_record_type("secureNote")
        assert t == "generalNote"
        assert is_custom is False

    def test_known_login_alias_not_marked_custom(self) -> None:
        """All Commander alias keys map to supported types."""
        from keeper_manifest.cli.cmd_adopt import _normalise_record_type
        from keeper_manifest.core.vault_models import _VAULT_RECORD_TYPE_ALIASES

        for key in _VAULT_RECORD_TYPE_ALIASES:
            _t, is_custom = _normalise_record_type(key)
            assert is_custom is False, f"alias key {key!r} should resolve to a supported type"
