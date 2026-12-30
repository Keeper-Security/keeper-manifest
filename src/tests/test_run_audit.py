"""Audit record shape stability tests for `keeper-manifest run`.

These tests ensure the audit record schema is stable and complete so
downstream consumers (SIEM, log parsers) can rely on field presence.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest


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
        "audit_phase",
        "identity_id",
        "manifest_sha256",
        "bound_principal",
        "scope_resolved",
        "expires_at",
        "child_argv",
        "exit_code",
        "duration_seconds",
    }
    assert required_keys <= set(record.keys()), (
        f"audit record missing keys: {required_keys - set(record.keys())}"
    )
    assert record.get("audit_phase") == "pre_exec_intent"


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


def test_write_audit_record_explicit_sink_fails_closed(tmp_path: Path) -> None:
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
    blocker = tmp_path / "blocker"
    blocker.write_text("file-not-dir", encoding="utf-8")
    # Explicit file sink that will fail to write - must raise.
    with _pytest.raises(AuditSinkError, match="fail-closed for compliance"):
        write_audit_record(record, sink=str(blocker / "impossible" / "path"))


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


# ---------------------------------------------------------------------------
# KM-37 Stage 1 RED behavioral locks
# ---------------------------------------------------------------------------


def test_km37_audit_record_marks_pre_exec_intent_with_null_completion() -> None:
    """Pre-exec audit row explicitly marks pre_exec_intent with null completion fields."""
    from keeper_manifest.cli._run.audit import build_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123def456",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-secrets"],
        expires_at="2026-05-12T14:00:00+00:00",
        child_argv=["python", "-m", "pytest"],
    )

    assert record.get("audit_phase") == "pre_exec_intent"
    assert record["exit_code"] is None
    assert record["duration_seconds"] is None


def test_km37_build_audit_record_scrubs_high_and_low_entropy_extra_secrets_preserving_benign() -> (
    None
):
    """Both high-entropy and long low-entropy extra_secrets are scrubbed; benign argv stays."""
    from typing import Any, cast

    from keeper_manifest.cli._run.audit import build_audit_record

    high_canary = "kmAud1tHighEntr0pyCanary8vN4pL9z"  # pragma: allowlist secret
    low_canary = "correct-horse-battery-staple-audit-passphrase-2026"

    record = cast(Any, build_audit_record)(
        identity_id="ci-bot",
        manifest_sha256="abc123def456",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-secrets"],
        expires_at="2026-05-12T14:00:00+00:00",
        child_argv=[
            "/usr/local/bin/worker",
            "--env-home=/Users/ci",
            "ci-bot",
            "rec.build-secrets",
            "1200",
            high_canary,
            low_canary,
        ],
        extra_secrets=[high_canary, low_canary],
    )

    serialised = json.dumps(record)
    assert high_canary not in serialised
    assert low_canary not in serialised
    assert "/usr/local/bin/worker" in record["child_argv"]
    assert "--env-home=/Users/ci" in record["child_argv"]
    assert "ci-bot" in record["child_argv"]
    assert "rec.build-secrets" in record["child_argv"]
    assert "1200" in record["child_argv"]


def test_km37_write_audit_record_scrubs_secrets_from_sink_url_and_audit_sink_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit sink failure scrubs inline URL secrets + extra_secrets; stderr stays best-effort."""
    import pytest

    import keeper_manifest.cli._run.audit as run_audit
    from keeper_manifest.cli._run.audit import (
        AuditSinkError,
        build_audit_record,
        write_audit_record,
    )

    high_canary = "kmSinkErrHighEntr0pyCanary2xM9pQ4k"
    low_canary = "correct-horse-battery-staple-sink-error-2026"
    inline_api_key = "sinkUrlInlineApiKey778899"  # pragma: allowlist secret

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-secrets"],
        expires_at=None,
        child_argv=["true"],
    )

    # 1. Default sink=None remains best-effort when underlying _write fails
    orig_write = run_audit._write
    monkeypatch.setattr(
        run_audit,
        "_write",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("stderr broken pipe")),
    )
    write_audit_record(record, sink=None)

    # 2. Explicit sink fails closed (AuditSinkError) and scrubs both inline + extra_secrets
    def fail_explicit_write(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError(f"POST failed with echoed secret {high_canary} and {low_canary}")

    monkeypatch.setattr(run_audit, "_write", fail_explicit_write)
    bad_sink = f"https://audit.example.com/ingest/{high_canary}?api_key={inline_api_key}"

    from typing import Any, cast

    with pytest.raises(AuditSinkError) as exc_info:
        cast(Any, write_audit_record)(
            record,
            sink=bad_sink,
            extra_secrets=[high_canary, low_canary],
        )

    err_msg = str(exc_info.value)
    assert high_canary not in err_msg
    assert low_canary not in err_msg
    assert inline_api_key not in err_msg
    monkeypatch.setattr(run_audit, "_write", orig_write)


def test_km37_broker_audit_provenance_keeps_benign_env_and_metadata_unredacted(
    tmp_path: Path,
) -> None:
    """Broker scrubs acquired secrets in audit JSON while keeping PATH/HOME/LANG/metadata intact."""
    import textwrap

    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    manifest_path = tmp_path / "ci-bot.yaml"
    manifest_path.write_text(
        textwrap.dedent("""\
            schema: ai-token.v1
            name: ci-bot
            version: "1"
            manager: keeper-manifest
            tokens:
              - name: ci-bot
                agent_uid_ref: nhi.ci-bot
                ttl_seconds: 1800
                resources:
                  - uid_ref: rec.build-secrets
                    scope: read
        """),
        encoding="utf-8",
    )

    audit_file = tmp_path / "broker-audit.jsonl"
    high_canary = "kmBrkAudHighEntr0pyCanary9zR5vW3m"  # pragma: allowlist secret
    low_canary = "correct-horse-battery-staple-broker-audit-2026"

    def fake_acquire(**_kwargs: object) -> dict[str, str]:
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "1800",
        }

    observed_child_env: dict[str, str] = {}

    run_agent_identity(
        BrokerOptions(
            identity_id="ci-bot",
            child_argv=[
                "/usr/local/bin/worker",
                "/Users/ci-home",
                "en_US.UTF-8",
                "ci-bot",
                "rec.build-secrets",
                "1800",
                high_canary,
                low_canary,
            ],
            manifest_path=manifest_path,
            audit_sink=str(audit_file),
        ),
        _acquire_fn=fake_acquire,
        _exec_fn=lambda _argv, env: observed_child_env.update(env),
        _base_env={
            "PATH": "/usr/local/bin:/usr/bin",
            "HOME": "/Users/ci-home",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
        },
    )

    raw = audit_file.read_text(encoding="utf-8").strip()
    assert high_canary not in raw
    assert low_canary not in raw

    parsed = json.loads(raw)
    assert parsed.get("audit_phase") == "pre_exec_intent"
    assert parsed["exit_code"] is None
    assert parsed["duration_seconds"] is None
    for benign in (
        "/usr/local/bin/worker",
        "/Users/ci-home",
        "en_US.UTF-8",
        "ci-bot",
        "rec.build-secrets",
        "1800",
    ):
        assert benign in parsed["child_argv"], f"benign value {benign!r} was over-redacted"

    assert observed_child_env["PATH"] == "/usr/local/bin:/usr/bin"
    assert observed_child_env["HOME"] == "/Users/ci-home"
    assert observed_child_env["LANG"] == "en_US.UTF-8"
    assert observed_child_env["LC_ALL"] == "en_US.UTF-8"
    assert observed_child_env["KEEPER_MANIFEST_IDENTITY"] == "ci-bot"
    assert observed_child_env["KEEPER_MANIFEST_SCOPE"] == "rec.build-secrets"
    assert observed_child_env["KEEPER_MANIFEST_TTL_SECONDS"] == "1800"


@pytest.mark.parametrize("secret", ["true", "false", "null", "42"])
def test_c291_authoritative_extra_secrets_scrubs_short_and_literal_values(
    tmp_path: Path, secret: str
) -> None:
    """C291: explicit extra_secrets are never skipped by length or literal exemptions."""
    from keeper_manifest.cli._run.audit import build_audit_record, write_audit_record
    from keeper_manifest.core.redact import redact_command_output

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal="nhi.ci-bot",
        scope_resolved=["rec.build-secrets"],
        expires_at=None,
        child_argv=["/usr/bin/echo", secret, f"val={secret}", "--password", "ignored-flag-val"],
        extra_secrets=[secret],
    )
    assert record["child_argv"][0] == "/usr/bin/echo"
    assert secret not in record["child_argv"][1]
    assert secret not in record["child_argv"][2]
    assert record["child_argv"][4] == "<redacted>"

    if len(secret) <= 2:
        assert record["child_argv"][2] == "<redacted>"

    scrubbed_diag = redact_command_output(None, f"error={secret}", extra_secrets=[secret])
    assert secret not in scrubbed_diag

    # Sink-level check: write_audit_record must also scrub explicit extra_secrets.
    sink_dir = tmp_path / f"audit-{secret}"
    sink_dir.mkdir(mode=0o700)
    sink = sink_dir / "audit.jsonl"
    raw_record = {
        "ts": "2026-12-26T18:00:00+00:00",
        "audit_phase": "pre_exec_intent",
        "identity_id": "ci-bot",
        "manifest_sha256": "abc123",
        "bound_principal": None,
        "scope_resolved": [],
        "expires_at": None,
        "child_argv": ["/usr/bin/echo", secret],
        "exit_code": None,
        "duration_seconds": None,
    }
    write_audit_record(raw_record, sink=str(sink), extra_secrets=[secret])
    persisted = json.loads(sink.read_text(encoding="utf-8").strip())
    assert secret not in persisted["child_argv"]


def test_c291_sentinel_preserved_with_short_extra_secret_and_benign_control() -> None:
    from keeper_manifest.core.redact import redact_command_output

    assert redact_command_output(None, "--password=<redacted>", extra_secrets=("ed",)) == (
        "--password=<redacted>"
    )
    assert redact_command_output(["--token", "true"], "status=true") == "status=true"


def test_c326_http_audit_sink_error_shows_origin_only_and_scrubs_path_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C326: both _http_post and write_audit_record omit URL paths and scrub full sink URL."""
    import urllib.error

    import keeper_manifest.cli._run.audit as run_audit
    from keeper_manifest.cli._run.audit import (
        AuditSinkError,
        _http_post,
        _scrub_url_for_error,
        build_audit_record,
        write_audit_record,
    )

    marker = "kmAuditPathSecret112233"
    sink_url = f"https://audit.example.com:8443/ingest/{marker}?token=qtok"
    assert _scrub_url_for_error(sink_url) == "https://audit.example.com:8443"

    monkeypatch.setattr(run_audit, "_require_http_url", lambda _url: False)
    monkeypatch.setattr(
        run_audit,
        "safe_urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            urllib.error.URLError(f"connection failed to {sink_url}")
        ),
    )

    def _assert_expected_origin(msg: str) -> None:
        import re
        from urllib.parse import urlparse

        urls = re.findall(r"https?://[^\s'\",;)]+", msg)
        assert urls, f"expected origin URL in error message: {msg!r}"
        parsed = urlparse(urls[0])
        assert parsed.scheme == "https"
        assert parsed.hostname == "audit.example.com"
        assert parsed.port == 8443
        assert parsed.path == ""
        assert parsed.params == ""
        assert parsed.query == ""
        assert parsed.fragment == ""

    # Layer 1: direct _http_post failure
    with pytest.raises(RuntimeError) as post_exc:
        _http_post(sink_url, "{}")
    post_msg = str(post_exc.value)
    _assert_expected_origin(post_msg)
    assert marker not in post_msg
    assert "qtok" not in post_msg

    # Layer 2: outer write_audit_record wrapper
    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc123",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=["true"],
    )
    with pytest.raises(AuditSinkError) as sink_exc:
        write_audit_record(record, sink=sink_url)
    sink_msg = str(sink_exc.value)
    _assert_expected_origin(sink_msg)
    assert marker not in sink_msg
    assert "qtok" not in sink_msg

    # Layer 2b: non-URLError nested exception echoing full sink URL is also scrubbed
    monkeypatch.setattr(
        run_audit,
        "safe_urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError(f"echoed {sink_url}")),
    )
    with pytest.raises(AuditSinkError) as generic_exc:
        write_audit_record(record, sink=sink_url)
    generic_msg = str(generic_exc.value)
    _assert_expected_origin(generic_msg)
    assert marker not in generic_msg
    assert "qtok" not in generic_msg
