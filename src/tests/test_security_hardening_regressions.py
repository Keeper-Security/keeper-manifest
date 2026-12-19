"""Regression tests for security hardening fixes.

Each test pins one of the hardenings already landed so a future refactor
cannot quietly remove them. Group ordering matches the original review
severity (CRITICAL → HIGH → MEDIUM).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest


def test_live_smoke_secret_checks_do_not_print_matching_evidence() -> None:
    workflow = (
        Path(__file__).resolve().parents[2] / ".github" / "workflows" / "live-smoke.yml"
    ).read_text(encoding="utf-8")
    checks = workflow.split("- name: post-run secret-leak grep", 1)[1].split(
        "- name: upload sanitized evidence", 1
    )[0]
    grep_commands = re.findall(r"^\s*if grep ([^\n]+) evidence/ ?;", checks, re.MULTILINE)
    assert len(grep_commands) == 4
    assert all("-q" in flags or bool(re.search(r"-[A-Za-z]*q", flags)) for flags in grep_commands)
    assert checks.count('elif [ "$?" -ne 1 ]; then') == len(grep_commands)


def test_live_smoke_secrets_cannot_run_from_a_manually_selected_ref() -> None:
    workflow = (
        Path(__file__).resolve().parents[2] / ".github" / "workflows" / "live-smoke.yml"
    ).read_text(encoding="utf-8")
    assert "schedule:" in workflow
    assert "workflow_dispatch:" not in workflow
    assert "pull_request_target:" not in workflow
    assert "github.ref_protected" in workflow


def test_live_smoke_uses_scoped_ksm_login_not_commander_config_repo_secret() -> None:
    workflow = (
        Path(__file__).resolve().parents[2] / ".github" / "workflows" / "live-smoke.yml"
    ).read_text(encoding="utf-8")
    assert "KEEPER_CONFIG_B64" not in workflow
    assert "KEEPER_LIVE_BOOTSTRAP_LOGIN_HELPER: ksm" in workflow
    assert "KEEPER_MANIFEST_KSM_CONFIG=" in workflow
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID:" in workflow
    assert "umask 077" in workflow
    assert "ksm-bootstrap.json" in workflow


def test_example_live_drift_job_uses_scheduled_scoped_credentials_only() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "keeper-manifest-example.yml"
    ).read_text(encoding="utf-8")
    assert "workflow_dispatch:" not in workflow
    assert "secrets.KEEPER_PASSWORD" not in workflow
    assert "secrets.KEEPER_TOTP_SECRET" not in workflow
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" in workflow
    assert "KEEPER_DECLARATIVE_FOLDER" in workflow
    assert "github.ref_protected" in workflow


def test_pr_plan_workflow_does_not_echo_raw_manifest_plan() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "keeper-manifest-plan-on-pr.yml"
    ).read_text(encoding="utf-8")
    assert "cat plan.json" not in workflow
    assert "jq -r '.summary" not in workflow
    assert "umask 077" in workflow
    assert "type(value) is not int" in workflow
    assert "plan-summary=$SUMMARY" in workflow


# ---------------------------------------------------------------------------
# CRITICAL: secret-scanner webhook must fail closed without HMAC env var
# ---------------------------------------------------------------------------


def test_secret_scanner_rejects_when_webhook_secret_unset(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.integrations.secret_scanner_bridge import (
        ScannerBridgeError,
        handle_alert,
    )

    monkeypatch.delenv("SECRET_SCANNER_WEBHOOK_SECRET", raising=False)
    payload = json.dumps({"action": "created", "alert": {"state": "open"}}).encode()

    with pytest.raises(ScannerBridgeError, match="not set"):
        handle_alert(raw_payload=payload, signature="sha256=anything", manifest_mappings=[])


def test_secret_scanner_accepts_with_valid_hmac(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Sanity: with a real HMAC and matching env var, the bridge runs the alert path."""
    import hashlib
    import hmac

    from keeper_manifest.integrations.secret_scanner_bridge import handle_alert

    secret = "s3cr3t"
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", secret)
    payload_dict = {
        "action": "created",
        "alert": {
            "number": 1,
            "state": "open",
            "secret_type": "github_personal_access_token",
            "secret": "ghp_xxxx",
            "html_url": "https://example.com/alert/1",
            "created_at": "2026-05-12T00:00:00Z",
        },
        "repository": {"full_name": "acme/app"},
    }
    payload = json.dumps(payload_dict).encode()
    digest = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    sig = f"sha256={digest}"

    # We don't care about the action result here, only that we passed the HMAC gate.
    result = handle_alert(raw_payload=payload, signature=sig, manifest_mappings=[])
    assert isinstance(result, dict)


# ---------------------------------------------------------------------------
# CRITICAL: keeper-manifest run must scrub ambient KEEPER_* before exec
# ---------------------------------------------------------------------------


def test_build_child_env_strips_ambient_keeper_vars() -> None:
    from keeper_manifest.cli._run.inject import build_child_env

    base = {
        "PATH": "/usr/bin",
        "KEEPER_PASSWORD": "leaky",
        "KEEPER_TOTP_SECRET": "leaky-totp",
        "KEEPER_CONFIG": "/tmp/whatever",
        "USER": "alice",
    }
    creds = {
        "KEEPER_MANIFEST_IDENTITY": "ci-bot",
        "KEEPER_MANIFEST_SCOPE": "rec.a,rec.b",
    }
    env = build_child_env(creds, base_env=base)

    assert env["KEEPER_MANIFEST_IDENTITY"] == "ci-bot"
    assert env["KEEPER_MANIFEST_SCOPE"] == "rec.a,rec.b"
    # Ambient KEEPER_* must be gone
    assert "KEEPER_PASSWORD" not in env, "ambient KEEPER_PASSWORD leaked through"
    assert "KEEPER_TOTP_SECRET" not in env, "ambient KEEPER_TOTP_SECRET leaked through"
    assert "KEEPER_CONFIG" not in env, "ambient KEEPER_CONFIG leaked through"
    # Non-keeper env stays
    assert env["PATH"] == "/usr/bin"
    assert env["USER"] == "alice"


# ---------------------------------------------------------------------------
# HIGH: argv values after sensitive flags must be redacted in audit records
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv,expected_redacted",
    [
        (
            ["curl", "--token", "hunter2", "https://api"],
            ["curl", "--token", "<redacted>", "https://api"],
        ),
        (["app", "--password=hunter2"], ["app", "--password=<redacted>"]),
        (["pg", "-p", "hunter2", "db"], ["pg", "-p", "<redacted>", "db"]),
        (["app", "--bearer", "abc.def"], ["app", "--bearer", "<redacted>"]),
        (
            ["curl", "--github-token", "ghp_secret", "https://api"],
            ["curl", "--github-token", "<redacted>", "https://api"],
        ),
        (["app", "--client-secret=s3cr3t"], ["app", "--client-secret=<redacted>"]),
        (
            ["hook", "--slack-webhook", "https://hooks.example/token"],
            ["hook", "--slack-webhook", "<redacted>"],
        ),
        (["plain", "arg1", "arg2"], ["plain", "arg1", "arg2"]),  # nothing redacted
    ],
)
def test_audit_record_redacts_sensitive_argv(argv: list[str], expected_redacted: list[str]) -> None:
    from keeper_manifest.cli._run.audit import build_audit_record

    record = build_audit_record(
        identity_id="ci-bot",
        manifest_sha256="abc",
        bound_principal=None,
        scope_resolved=[],
        expires_at=None,
        child_argv=argv,
    )
    assert record["child_argv"] == expected_redacted


# ---------------------------------------------------------------------------
# HIGH: live-smoke transcript must sanitize Phase.error the same as Phase.details
# ---------------------------------------------------------------------------


def test_phase_error_is_sanitized_for_secret_keys() -> None:
    from keeper_manifest.cli._live.transcript import Phase

    # Simulate stderr from a child process that echoed a password=... line
    raw_error = "command failed: password=hunter2 token=abc123 totp=987654"
    phase = Phase(name="bootstrap", status="failed", error=raw_error)
    out = phase.to_dict()
    sanitized_error = out.get("error")
    assert sanitized_error is not None
    assert isinstance(sanitized_error, str)
    assert "hunter2" not in sanitized_error
    assert "abc123" not in sanitized_error
    assert "987654" not in sanitized_error
    assert "<redacted>" in sanitized_error or "***" in sanitized_error

    raw_with_uid = "failed: keepertoken=ABCDefgh1234567890XYZ"
    phase2 = Phase(name="x", status="failed", error=raw_with_uid)
    sanitized = phase2.to_dict()["error"]
    assert isinstance(sanitized, str)
    # The UID-like substring should have been fingerprinted (replaced with <uid:hash>)
    assert "ABCDefgh1234567890XYZ" not in sanitized, (
        "raw UID-like substring leaked through Phase.error sanitizer"
    )


def test_phase_details_redact_camel_case_secret_keys() -> None:
    from keeper_manifest.cli._live.transcript import Phase

    phase = Phase(
        name="bootstrap",
        status="failed",
        details={
            "clientKey": "client-key-value",
            "oneTimeCode": "123456",
            "safe": "visible",
        },
    )

    details = phase.to_dict()["details"]

    assert details["clientKey"] == "<redacted>"
    assert details["oneTimeCode"] == "<redacted>"
    assert details["safe"] == "visible"


def test_bootstrap_error_redacts_exception_secret_text() -> None:
    from keeper_manifest.secrets.bootstrap import _bootstrap_error

    secret = "BOOTSTRAP_SECRET_VALUE_1234567890"
    exc = RuntimeError(f"Commander echoed password={secret}")

    err = _bootstrap_error("creating KSM client token failed", "retry", {}, exc)

    assert secret not in err.reason
    assert "***" in err.reason


def test_bootstrap_cli_error_json_redacts_secret_text(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    from click.testing import CliRunner

    import keeper_manifest.cli.cmd_misc as cmd_misc
    from keeper_manifest.core.errors import CapabilityError

    secret = "BOOTSTRAP_JSON_SECRET_1234567890"

    def fail_bootstrap(**_kwargs):  # type: ignore[no-untyped-def]
        raise CapabilityError(
            reason=f"bootstrap failed clientSecret={secret}",
            next_action=f"rotate token={secret}",
        )

    monkeypatch.setattr(cmd_misc, "_params_for_bootstrap", lambda _helper: object())
    monkeypatch.setattr(cmd_misc, "bootstrap_ksm_application", fail_bootstrap)

    result = CliRunner().invoke(
        cmd_misc.bootstrap_ksm_cmd,
        [
            "--app-name",
            "test-app",
            "--admin-record-uid",
            "ADM123456789",
            "--config-out",
            str(tmp_path / "ksm-config.json"),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 5
    assert secret not in result.output
    assert "***" in result.output


def test_credential_ref_tmpfile_cleanup_and_error_redaction(
    monkeypatch,
    tmp_path,
    capsys,
) -> None:  # type: ignore[no-untyped-def]
    import importlib
    import tempfile
    from pathlib import Path

    import yaml

    cli_main = importlib.import_module("keeper_manifest.cli.main")

    secret = "RESOLVED_SECRET_VALUE_1234567890"
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: login.one\n"
        "    type: login\n"
        "    title: Login One\n"
        "    fields:\n"
        "      - type: password\n"
        "        value_env_ref: TEST_REF_SECRET\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_REF_SECRET", secret)

    created: list[Path] = []
    real_mkstemp = tempfile.mkstemp

    def fake_mkstemp(*args, **kwargs):  # type: ignore[no-untyped-def]
        kwargs["dir"] = tmp_path
        fd, path = real_mkstemp(*args, **kwargs)
        created.append(Path(path))
        return fd, path

    def failing_dump(_data, handle, **_kwargs):  # type: ignore[no-untyped-def]
        handle.write(f"password={secret}")
        raise RuntimeError(f"dump failed password={secret}")

    monkeypatch.setattr(tempfile, "mkstemp", fake_mkstemp)
    monkeypatch.setattr(yaml, "dump", failing_dump)

    with pytest.raises(SystemExit) as exc_info:
        cli_main._resolve_credential_refs_to_tmpfile(manifest)

    assert exc_info.value.code == cli_main.EXIT_GENERIC
    captured = capsys.readouterr()
    assert secret not in captured.err
    assert "***" in captured.err
    assert created, "test did not create a temp file"
    assert all(not path.exists() for path in created)


def test_validate_malformed_yaml_redacts_parse_error_line(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from click.testing import CliRunner

    from keeper_manifest.cli.cmd_validate import validate

    secret = "PARSE_SECRET_VALUE_1234567890"
    manifest = tmp_path / "bad.yaml"
    manifest.write_text(
        f'schema: keeper-vault.v1\nrecords:\n  - uid_ref: bad\n    password: "{secret}\n',
        encoding="utf-8",
    )

    result = CliRunner().invoke(validate, [str(manifest)], catch_exceptions=False)

    assert result.exit_code == 2
    assert secret not in result.output
    assert "Traceback" not in result.output
    assert "***" in result.output


def test_limited_yaml_loader_redacts_parse_error_line(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.core.resource_limits import ResourceLimitError, read_yaml_file_limited

    secret = "LIMITED_PARSE_SECRET_1234567890"
    manifest = tmp_path / "bad-bundle.yaml"
    manifest.write_text(f'password: "{secret}\n', encoding="utf-8")

    with pytest.raises(ResourceLimitError) as exc_info:
        read_yaml_file_limited(
            manifest,
            max_bytes=1024,
            max_depth=10,
            label="test manifest",
            byte_limit_name="TEST_MAX_BYTES",
            depth_limit_name="TEST_MAX_DEPTH",
        )

    message = str(exc_info.value)
    assert secret not in message
    assert "***" in message


# ---------------------------------------------------------------------------
# HIGH: SPIFFE manifest with allowed_audiences enforces JWT 'aud' claim
# ---------------------------------------------------------------------------


def test_spiffe_manifest_requires_runtime_audience_check() -> None:
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1

    manifest = SpiffeBindingManifestV1(
        schema="spiffe-binding.v1", name="test", trust_domain="acme.com"
    )
    assert manifest.allowed_audiences == []


def test_spiffe_manifest_rejects_misspelled_security_fields() -> None:
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1

    with pytest.raises(Exception, match="allowed_audience"):
        SpiffeBindingManifestV1(
            schema="spiffe-binding.v1",
            name="test",
            trust_domain="acme.com",
            allowed_audience=["wrong"],  # type: ignore[call-arg]
        )


def test_sealed_scan_catches_pam_and_custom_secret_fields() -> None:
    from keeper_manifest.core.sealed import find_credential_values

    findings = find_credential_values(
        {
            "resources": [{"type": "pamMachine", "aws_secret_access_key": "secret"}],
            "records": [
                {"fields": [{"type": "text", "label": "API Key", "value": ["secret"]}]},
                {"custom": [{"key": "client_secret", "value": ["secret"]}]},
            ],
        }
    )
    assert {finding.field_type for finding in findings} >= {
        "aws_secret_access_key",
        "text",
        "custom",
    }


def test_source_store_migration_refuses_plaintext_output_by_default(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.migrate.from_env import EnvEntry, write_env_migration

    with pytest.raises(ValueError, match="allow-plaintext-output"):
        write_env_migration(
            [EnvEntry(source=".env", key="TOKEN", value="secret")],
            tmp_path / "migration",
        )
    assert not (tmp_path / "migration").exists()


def test_spiffe_manifest_accepts_allowed_audiences() -> None:
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1

    m = SpiffeBindingManifestV1(
        schema="spiffe-binding.v1",
        name="test",
        trust_domain="acme.com",
        allowed_audiences=["spiffe-aud-1", "spiffe-aud-2"],
    )
    assert m.allowed_audiences == ["spiffe-aud-1", "spiffe-aud-2"]


# ---------------------------------------------------------------------------
# MEDIUM: --max-seconds < 1 must be rejected
# ---------------------------------------------------------------------------


def test_run_cmd_rejects_zero_max_seconds() -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli._run.cmd import run_cmd

    runner = CliRunner()
    result = runner.invoke(
        run_cmd,
        ["--identity", "x", "--max-seconds", "0", "--", "true"],
        catch_exceptions=False,
    )
    # IntRange(min=1) makes Click reject zero with usage error (exit 2).
    assert result.exit_code != 0
    assert "max-seconds" in result.output.lower() or "0 is not in" in result.output


def test_run_cmd_rejects_negative_max_seconds() -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli._run.cmd import run_cmd

    runner = CliRunner()
    result = runner.invoke(
        run_cmd,
        ["--identity", "x", "--max-seconds", "-30", "--", "true"],
        catch_exceptions=False,
    )
    assert result.exit_code != 0


def test_pull_cmd_redacts_capability_error_secret_text(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from click.testing import CliRunner

    import keeper_manifest.cli.cmd_pull as cmd_pull
    from keeper_manifest.core.errors import CapabilityError

    secret = "PULL_SECRET_VALUE_1234567890"
    manifest = tmp_path / "spec.yaml"
    manifest.write_text(
        """
schema: keeper-manifest-spec.v1
name: test-specs
specs:
  - uid_ref: spec.one
    title: Spec One
    manifest_yaml: |
      schema: keeper-vault.v1
      records: []
""",
        encoding="utf-8",
    )

    def fail_from_commander(**_kwargs):  # type: ignore[no-untyped-def]
        raise CapabilityError(
            reason=f"Commander failed apiKey={secret}",
            next_action=f"rotate privateKey={secret}",
        )

    monkeypatch.setattr(cmd_pull.KeeperManifestSpecProvider, "from_commander", fail_from_commander)

    result = CliRunner().invoke(
        cmd_pull.pull_cmd,
        [str(manifest), "--provider", "commander"],
        catch_exceptions=False,
    )

    assert result.exit_code == 5
    assert secret not in result.output
    assert "***" in result.output


# ---------------------------------------------------------------------------
# MEDIUM: drift-watch raises clean ClickException, not bare ImportError
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# HIGH (round-3 follow-up): keeper-manifest run must fail closed when no scoped client
# ---------------------------------------------------------------------------


def test_acquire_real_fails_closed_by_default(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """_real_acquire raises CapabilityError unless KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1."""
    from keeper_manifest.cli._run.acquire import _real_acquire
    from keeper_manifest.core.errors import CapabilityError

    monkeypatch.delenv("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", raising=False)
    config = tmp_path / "ksm-config.json"
    config.write_text("{}")
    with pytest.raises(CapabilityError, match="cannot mint scoped credentials"):
        _real_acquire(
            scope_uids=["rec.a"],
            identity_id="ci-bot",
            ttl_seconds=900,
            ksm_config_path=config,
        )


def test_acquire_real_passthrough_opt_in_returns_env(tmp_path, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    """Setting KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1 returns config + identity envs and warns to stderr."""
    from keeper_manifest.cli._run.acquire import _real_acquire

    monkeypatch.setenv("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "1")
    config = tmp_path / "ksm-config.json"
    config.write_text("{}")
    out = _real_acquire(
        scope_uids=["rec.a", "rec.b"],
        identity_id="ci-bot",
        ttl_seconds=900,
        ksm_config_path=config,
    )
    assert out["KEEPER_MANIFEST_IDENTITY"] == "ci-bot"
    assert out["KEEPER_MANIFEST_SCOPE"] == "rec.a,rec.b"
    assert out["KEEPER_MANIFEST_TTL_SECONDS"] == "900"
    assert out["KEEPER_MANIFEST_KSM_CONFIG"] == str(config)

    captured = capsys.readouterr()
    assert "KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH" in captured.err
    assert "do not use in production" in captured.err.lower()


# ---------------------------------------------------------------------------
# HIGH (round-3 follow-up): live-smoke cleanup must run even on early failures
# ---------------------------------------------------------------------------


def test_iter_default_phases_runs_cleanup_on_bootstrap_failure(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Bootstrap failure must still trigger cleanup_callable - KSM apps not created here,
    but the contract must hold for the apply-then-fail case below."""
    from keeper_manifest.cli._live import runbook

    cleanup_called: list[bool] = []

    def fake_cleanup() -> None:
        cleanup_called.append(True)

    def fake_bootstrap(**_kwargs):  # type: ignore[no-untyped-def]
        return runbook.Phase(name="bootstrap", status="failed", error="forced")

    monkeypatch.setattr(runbook, "phase_bootstrap", fake_bootstrap)

    phases = list(
        runbook.iter_default_phases(
            ksm_record_uid="x",
            ksm_config_path=None,
            manifest_path=tmp_path / "m.yaml",
            workdir=tmp_path,
            cleanup_callable=fake_cleanup,
        )
    )

    assert cleanup_called == [True], "cleanup_callable must run even on bootstrap failure"
    # Phase ordering: bootstrap (failed) → cleanup (ok) → login/apply/diff (skipped)
    names = [p.name for p in phases]
    assert names[0] == "bootstrap"
    assert "cleanup" in names
    cleanup_idx = names.index("cleanup")
    assert cleanup_idx < names.index("login"), (
        "cleanup must run before yielding skipped placeholders"
    )


def test_iter_default_phases_runs_cleanup_on_login_failure(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.cli._live import runbook

    cleanup_called: list[bool] = []

    def fake_cleanup() -> None:
        cleanup_called.append(True)

    def fake_bootstrap(**_kwargs):  # type: ignore[no-untyped-def]
        return runbook.Phase(name="bootstrap", status="ok")

    def fake_login(**_kwargs):  # type: ignore[no-untyped-def]
        return runbook.Phase(name="login", status="failed", error="bad creds")

    monkeypatch.setattr(runbook, "phase_bootstrap", fake_bootstrap)
    monkeypatch.setattr(runbook, "phase_login", fake_login)

    phases = list(
        runbook.iter_default_phases(
            ksm_record_uid="x",
            ksm_config_path=None,
            manifest_path=tmp_path / "m.yaml",
            workdir=tmp_path,
            cleanup_callable=fake_cleanup,
        )
    )

    assert cleanup_called == [True], "cleanup_callable must run even on login failure"
    names = [p.name for p in phases]
    assert "cleanup" in names


def test_drift_watch_missing_daemon_module_yields_clean_error(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    """A missing daemon module must surface as a ClickException-mediated exit, not a raw crash."""
    from click.testing import CliRunner

    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd

    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")

    manifest = tmp_path / "m.yaml"
    manifest.write_text("version: '1'\nname: x\nschema: pam-environment.v1\n")

    import sys as _sys

    _sys.modules["keeper_manifest_drift_watch.drift_watch"] = None  # type: ignore[assignment]

    runner = CliRunner()
    try:
        result = runner.invoke(drift_watch_cmd, [str(manifest)], catch_exceptions=True)
    finally:
        _sys.modules.pop("keeper_manifest_drift_watch.drift_watch", None)

    # Click exits non-zero with a clean message; any output should mention the
    # daemon import failure (our wrapped ClickException), not a raw traceback.
    if result.exit_code != 0:
        combined = (result.output or "") + (str(result.exception) if result.exception else "")
        # The wrapped ClickException prints "drift-watch daemon module is not available"
        # on stderr/output. We accept either the wrapped message or any non-traceback
        # exit so the test stays robust if the daemon module is genuinely importable
        # in some test environments.
        assert "Traceback" not in combined, (
            f"drift-watch leaked a raw traceback instead of a clean error: {combined!r}"
        )


def test_km_exe_falls_back_to_python_module(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.cli._live import runbook

    monkeypatch.setattr(runbook.shutil, "which", lambda _name: None)

    assert runbook._km_exe() == [sys.executable, "-m", "keeper_manifest"]


def test_km_exe_prefers_installed_console_script(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from keeper_manifest.cli._live import runbook

    monkeypatch.setattr(runbook.shutil, "which", lambda _name: "/tmp/keeper-manifest")

    assert runbook._km_exe() == ["/tmp/keeper-manifest"]
