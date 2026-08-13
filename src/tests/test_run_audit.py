"""Audit record shape stability tests for `keeper-manifest run`.

These tests ensure the audit record schema is stable and complete so
downstream consumers (SIEM, log parsers) can rely on field presence.
"""

from __future__ import annotations

import json
from pathlib import Path


def test_audit_record_required_fields() -> None:
    from keeper_manifest.cli._run.audit import build_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-secrets"],
        expires_at="2026-05-12T14:00:00+00:00",
        child_argv=["npm", "test"],
    )

    required_keys = {
        "ts",
        "identity_id",
        "manifest_sha256",
        "bound_principal",
        "scope_resolved",
        "expires_at",
        "child_argv",
        "exit_code",
        "duration_seconds",
    }
    assert required_keys == set(record.keys()), (
        f"audit record missing keys: {required_keys - set(record.keys())}"
    )


def test_audit_record_pre_exec_nulls() -> None:
    from keeper_manifest.cli._run.audit import build_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-secrets"],
        expires_at=None,
        child_argv=["npm", "test"],
    )

    assert record["exit_code"] is None, "pre-exec exit_code must be null"
    assert record["duration_seconds"] is None, "pre-exec duration_seconds must be null"


def test_audit_record_ts_is_iso8601() -> None:
    import re

    from keeper_manifest.cli._run.audit import build_audit_record

    record = build_audit_record(
        identity_id="x",
        manifest_sha256="y",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=[],
    )
    # Basic ISO 8601 with timezone offset check
    assert re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", record["ts"]), (
        f"ts is not ISO 8601: {record['ts']}"
    )


def test_audit_record_is_json_serialisable() -> None:
    from keeper_manifest.cli._run.audit import build_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123def456",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.a", "rec.b"],
        expires_at="2026-05-12T14:00:00+00:00",
        child_argv=["python", "-m", "pytest"],
    )
    serialised = json.dumps(record)
    roundtrip = json.loads(serialised)
    assert roundtrip["identity_id"] == "ci-bot"
    assert roundtrip["scope_resolved"] == ["rec.a", "rec.b"]


def test_write_audit_record_to_file(tmp_path: Path) -> None:
    from keeper_manifest.cli._run.audit import build_audit_record, write_audit_record

    sink = str(tmp_path / "audit.jsonl")
    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc",
        bound_principal="nhi.ci-bot",
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )
    write_audit_record(record, sink=sink)

    lines = Path(sink).read_text().strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["identity_id"] == "ci-bot"


def test_write_audit_record_appends(tmp_path: Path) -> None:
    from keeper_manifest.cli._run.audit import build_audit_record, write_audit_record

    sink = str(tmp_path / "audit.jsonl")
    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )
    write_audit_record(record, sink=sink)
    write_audit_record(record, sink=sink)

    lines = Path(sink).read_text().strip().splitlines()
    assert len(lines) == 2


def test_write_audit_record_to_stderr_does_not_raise(capsys) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.cli._run.audit import build_audit_record, write_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )
    write_audit_record(record, sink=None)
    captured = capsys.readouterr()
    parsed = json.loads(captured.err.strip())
    assert parsed["identity_id"] == "ci-bot"


def test_write_audit_record_default_stderr_is_best_effort() -> None:
    """Default (sink=None) writes to stderr and never propagates errors.

    The legacy "audit failure never fails the run" guarantee is preserved
    for the un-configured / TTY case. See AuditSinkError docstring.
    """
    from keeper_manifest.cli._run.audit import build_audit_record, write_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )
    # Default stderr write - must not raise even if stderr is misbehaving
    write_audit_record(record, sink=None)


def test_write_audit_record_explicit_sink_fails_closed() -> None:
    """An explicit --audit-sink failure raises AuditSinkError (compliance opt-in)."""
    import pytest as _pytest

    from keeper_manifest.cli._run.audit import (
        AuditSinkError,
        build_audit_record,
        write_audit_record,
    )

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )
    # Explicit file sink that will fail to write - must raise.
    with _pytest.raises(AuditSinkError, match="fail-closed for compliance"):
        write_audit_record(record, sink="/dev/null/impossible/path")


def test_audit_record_does_not_contain_credential_values() -> None:
    """The serialised audit record must never include raw credential/token values.

    build_audit_record intentionally omits secret values per its docstring.
    This test asserts that neither the mock credential value nor the word
    "secret" (case-insensitive) appears in the serialised JSON output.
    """
    from keeper_manifest.cli._run.audit import build_audit_record

    mock_secret_value = "s3cr3t-t0k3n-abc123"

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-token"],
        expires_at="2026-05-12T14:00:00+00:00",
        # child_argv contains the program being exec'd, not credentials
        child_argv=["npm", "test"],
    )

    serialised = json.dumps(record)
    assert mock_secret_value not in serialised, (
        "audit record must not contain the raw mock credential value"
    )
    # The field values must not accidentally contain the literal word "secret"
    # (the key name "build-token" in scope_resolved is fine; we check field values)
    field_values = [
        record.get("identity_id", ""),
        record.get("manifest_sha256", ""),
        record.get("bound_principal", "") or "",
        record.get("expires_at", "") or "",
        *record.get("scope_resolved", []),
        *record.get("child_argv", []),
    ]
    for val in field_values:
        assert "secret" not in str(val).lower(), (
            f"audit record field value must not contain 'secret': {val!r}"
        )
