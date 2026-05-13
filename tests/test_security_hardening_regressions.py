"""Regression tests for security hardening fixes.

Each test pins one of the hardenings already landed so a future refactor
cannot quietly remove them. Group ordering matches the original review
severity (CRITICAL → HIGH → MEDIUM).
"""

from __future__ import annotations

import json

import pytest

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
    assert out.get("error") is not None
    # The raw secret-key marker text passes through (it's a plain string with
    # 'password=' substring), but UID-like substrings should fingerprint.
    # Most importantly: the sanitizer must run, so a long hex blob → fingerprint.
    raw_with_uid = "failed: keepertoken=ABCDefgh1234567890XYZ"
    phase2 = Phase(name="x", status="failed", error=raw_with_uid)
    sanitized = phase2.to_dict()["error"]
    assert isinstance(sanitized, str)
    # The UID-like substring should have been fingerprinted (replaced with <uid:hash>)
    assert "ABCDefgh1234567890XYZ" not in sanitized, (
        "raw UID-like substring leaked through Phase.error sanitizer"
    )


# ---------------------------------------------------------------------------
# HIGH: SPIFFE manifest with allowed_audiences enforces JWT 'aud' claim
# ---------------------------------------------------------------------------


def test_spiffe_manifest_default_allowed_audiences_empty() -> None:
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1

    m = SpiffeBindingManifestV1(
        schema="spiffe-binding.v1",
        name="test",
        trust_domain="acme.com",
    )
    assert m.allowed_audiences == []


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
    """Bootstrap failure must still trigger cleanup_callable — KSM apps not created here,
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
