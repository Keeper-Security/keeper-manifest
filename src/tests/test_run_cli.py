"""CLI integration tests for `keeper-manifest run`.

Uses Click's test runner and the ``--dry-run`` flag so ``os.execvpe`` is
never invoked during testing.  Env injection is verified by checking the
dry-run JSON output.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main

_MINIMAL_MANIFEST = textwrap.dedent("""\
    schema: ai-token.v1
    name: ci-bot
    version: "1"
    manager: keeper-manifest
    tokens:
      - name: ci-bot
        agent_uid_ref: nhi.ci-bot
        ttl_seconds: 300
        resources:
          - uid_ref: rec.build-secrets
            scope: read
""")


@pytest.fixture()
def manifest_file(tmp_path: Path) -> Path:
    p = tmp_path / "ci-bot.yaml"
    p.write_text(_MINIMAL_MANIFEST, encoding="utf-8")
    return p


def test_run_dry_run_exits_zero(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--dry-run",
            "--",
            "npm",
            "test",
        ],
    )
    assert result.exit_code == 0, result.output
    block = json.loads(result.output)
    assert block["dry_run"] is True
    assert block["identity_id"] == "ci-bot"
    assert block["child_argv"] == ["npm", "test"]


def test_run_dry_run_scope_resolved(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--dry-run",
            "--",
            "make",
            "build",
        ],
    )
    assert result.exit_code == 0, result.output
    block = json.loads(result.output)
    assert "rec.build-secrets" in block["scope_resolved"]


def test_run_dry_run_max_seconds(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--max-seconds",
            "120",
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code == 0, result.output
    block = json.loads(result.output)
    assert block["effective_ttl_seconds"] == 120


def test_run_dry_run_max_seconds_exceeds_ttl(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--max-seconds",
            "9999",
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code != 0
    assert "exceeds" in result.output.lower() or "error" in result.output.lower()


def test_run_missing_identity_flag(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--manifest",
            str(manifest_file),
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code != 0


def test_run_wrong_schema_manifest(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema: keeper-vault.v1\nname: bad\n")
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "bad",
            "--manifest",
            str(bad),
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code != 0
    assert "ai-token.v1" in result.output


def test_run_command_is_registered() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["run", "--help"])
    assert result.exit_code == 0
    assert "--identity" in result.output
    assert "--dry-run" in result.output


# ---------------------------------------------------------------------------
# KM-37 + S3C-CT-02 Stage 1 RED behavioral locks
# ---------------------------------------------------------------------------


def test_s3c_ct02_ambient_keeper_and_ksm_stripped_preserving_benign_and_immutability(
    manifest_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ambient KEEPER_*/KSM_* vars are stripped while benign vars and caller env stay intact."""
    import os

    from keeper_manifest.cli._run.inject import build_child_env
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    monkeypatch.setenv("KEEPER_PASSWORD", "ambient-operator-password-leak")
    monkeypatch.setenv("KSM_CONFIG", "ambient-operator-ksm-config-leak")
    env_snapshot_before = dict(os.environ)

    caller_base_env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/Users/operator",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "LC_CTYPE": "UTF-8",
        "KEEPER_PASSWORD": "ambient-keeper-password",  # pragma: allowlist secret
        "KEEPER_SESSION_TOKEN": "ambient-session-token",
        "KEEPER_CREDENTIAL": "ambient-keeper-credential",
        "KSM_CONFIG": "ambient-ksm-config",
        "KSM_CONFIG_BASE64": "YW1iaWVudC1rc20tYjY0",
        "KSM_TOKEN": "ambient-ksm-token",
        "KSM_CONFIG_FILE": "/tmp/ambient-ksm.json",
        "TF_VAR_ksm_config": "ambient-tf-ksm-config",
        "CUSTOM_APP_FLAG": "keep-me",
    }
    base_snapshot_before = dict(caller_base_env)

    granted = {
        "KEEPER_MANIFEST_IDENTITY": "ci-bot",
        "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
        "KEEPER_MANIFEST_TTL_SECONDS": "300",
        "KEEPER_SCOPED_SECRET": "minted-scoped-secret-value",  # pragma: allowlist secret
    }

    child_env = build_child_env(granted, base_env=caller_base_env)

    for forbidden_key in (
        "KEEPER_PASSWORD",
        "KEEPER_SESSION_TOKEN",
        "KEEPER_CREDENTIAL",
        "KSM_CONFIG",
        "KSM_CONFIG_BASE64",
        "KSM_TOKEN",
        "KSM_CONFIG_FILE",
        "TF_VAR_ksm_config",
    ):
        assert forbidden_key not in child_env, f"ambient {forbidden_key} leaked into child_env"

    assert child_env["PATH"] == "/usr/local/bin:/usr/bin:/bin"
    assert child_env["HOME"] == "/Users/operator"
    assert child_env["LANG"] == "en_US.UTF-8"
    assert child_env["LC_ALL"] == "en_US.UTF-8"
    assert child_env["LC_CTYPE"] == "UTF-8"
    assert child_env["CUSTOM_APP_FLAG"] == "keep-me"
    assert child_env["KEEPER_SCOPED_SECRET"] == (
        "minted-scoped-secret-value"  # pragma: allowlist secret
    )
    assert caller_base_env == base_snapshot_before
    assert dict(os.environ) == env_snapshot_before

    observed_broker_env: dict[str, str] = {}
    run_agent_identity(
        BrokerOptions(
            identity_id="ci-bot",
            child_argv=["true"],
            manifest_path=manifest_file,
        ),
        _acquire_fn=lambda **_kw: dict(granted),
        _exec_fn=lambda _argv, env: observed_broker_env.update(env),
        _base_env=caller_base_env,
    )
    assert "KEEPER_PASSWORD" not in observed_broker_env
    assert "KSM_CONFIG" not in observed_broker_env
    assert "TF_VAR_ksm_config" not in observed_broker_env
    assert observed_broker_env["PATH"] == "/usr/local/bin:/usr/bin:/bin"
    assert observed_broker_env["HOME"] == "/Users/operator"
    assert caller_base_env == base_snapshot_before
    assert dict(os.environ) == env_snapshot_before


def test_km37_cli_run_audit_sink_error_exits_5_zero_exec_and_scrubs_stderr(
    manifest_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Explicit sink failure exits 5, runs 0 children, and scrubs acquired secrets from stderr."""
    import keeper_manifest.cli._run.acquire as run_acquire
    import keeper_manifest.cli._run.exec_child as run_exec_child

    high_canary = "kmCliSinkHighEntr0pyCanary7pL3xQ9w"
    low_canary = "correct-horse-battery-staple-cli-sink-passphrase-2026"
    inline_url_key = "inlineSinkApiKeySecret998877"

    exec_calls: list[list[str]] = []

    def fake_real_acquire(**_kwargs: object) -> dict[str, str]:
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
        }

    def track_exec_child(argv: list[str], _env: dict[str, str], **_kw: object) -> None:
        exec_calls.append(argv)

    monkeypatch.setattr(run_acquire, "_real_acquire", fake_real_acquire)
    monkeypatch.setattr(run_exec_child, "exec_child", track_exec_child)

    bad_sink = (
        f"/dev/null/impossible/{high_canary}/{low_canary}/audit.jsonl?api_key={inline_url_key}"
    )
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--audit-sink",
            bad_sink,
            "--",
            "echo",
            "never-runs",
        ],
    )

    assert result.exit_code == 5
    assert exec_calls == []
    combined = result.output + getattr(result, "stderr", "")
    assert high_canary not in combined
    assert low_canary not in combined
    assert inline_url_key not in combined


def test_km37_cli_run_capability_error_scrubs_acquired_secret_canaries_from_stderr(
    manifest_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-acquire CapabilityError exits 2, runs 0 children, and scrubs acquired canaries."""
    import os

    import keeper_manifest.cli._run.acquire as run_acquire

    high_canary = "kmCliCapHighEntr0pyCanary4nM8vK2z"
    low_canary = "correct-horse-battery-staple-cli-cap-passphrase-2026"
    audit_file = tmp_path / "audit.jsonl"
    execvpe_calls = 0

    def fake_real_acquire(**_kwargs: object) -> dict[str, str]:
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
        }

    def forbidden_execvpe(*_args: object, **_kwargs: object) -> None:
        nonlocal execvpe_calls
        execvpe_calls += 1
        raise AssertionError("missing executable must not reach os.execvpe")

    monkeypatch.setattr(run_acquire, "_real_acquire", fake_real_acquire)
    monkeypatch.setattr(os, "execvpe", forbidden_execvpe)

    missing_cmd = f"/definitely-missing/{high_canary}/{low_canary}/worker"
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--audit-sink",
            str(audit_file),
            "--",
            missing_cmd,
        ],
    )

    assert result.exit_code == 2
    assert execvpe_calls == 0
    combined = result.output + getattr(result, "stderr", "")
    assert high_canary not in combined
    assert low_canary not in combined


def test_km37_cli_run_generic_exception_scrubs_acquired_and_inline_secrets_from_stderr(
    manifest_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unexpected Exception in `keeper-manifest run` exits 2 and scrubs secrets from stderr."""
    import keeper_manifest.cli._run.acquire as run_acquire
    import keeper_manifest.cli._run.exec_child as run_exec_child

    high_canary = "kmCliExcHighEntr0pyCanary6tR1yB9p"
    low_canary = "correct-horse-battery-staple-cli-exc-passphrase-2026"
    inline_pw = "inlineOperatorPwSecret445566"
    audit_file = tmp_path / "audit.jsonl"

    def fake_real_acquire(**_kwargs: object) -> dict[str, str]:
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
        }

    def boom_exec_child(_argv: list[str], _env: dict[str, str], **_kw: object) -> None:
        raise RuntimeError(
            f"unexpected crash KEEPER_PASSWORD={inline_pw} {high_canary} {low_canary}"
        )

    monkeypatch.setattr(run_acquire, "_real_acquire", fake_real_acquire)
    monkeypatch.setattr(run_exec_child, "exec_child", boom_exec_child)

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--audit-sink",
            str(audit_file),
            "--",
            "true",
        ],
    )

    assert result.exit_code == 2
    combined = result.output + getattr(result, "stderr", "")
    assert inline_pw not in combined
    assert high_canary not in combined
    assert low_canary not in combined
