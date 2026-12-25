"""Regression tests for drift-watch Batch 2B hardening (F7/F8)."""

from __future__ import annotations

import subprocess
from unittest.mock import patch

from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    _format_pr_body,
    _minimal_git_gh_env,
    _open_github_pr,
    _safe_git_argv,
)


def test_format_pr_body_keeps_cli_path_readable_and_fence_safe() -> None:
    drift = DriftResult(
        manifest_path="envs/prod|eu`tick`.yaml",
        has_drift=True,
        plan_summary={"create": 1},
    )
    body = _format_pr_body(drift)
    bash_block = body.split("```bash\n", 1)[1].split("\n```", 1)[0]
    assert "&#96;" not in bash_block
    assert "\\|" not in bash_block
    assert "`" not in bash_block
    assert "prod|eutick.yaml" in bash_block


def test_minimal_git_gh_env_strips_keeper_and_servicenow_secrets(monkeypatch) -> None:
    monkeypatch.setenv("KEEPER_PASSWORD", "supersecret-pw")  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "supersecret-totp")  # pragma: allowlist secret
    monkeypatch.setenv("SERVICENOW_API_KEY", "supersecret-sn")  # pragma: allowlist secret
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_canary")

    no_tok = _minimal_git_gh_env(allow_tokens=False)
    for secret_key in ("KEEPER_PASSWORD", "KEEPER_TOTP_SECRET", "SERVICENOW_API_KEY"):
        assert secret_key not in no_tok
    assert "GITHUB_TOKEN" not in no_tok

    with_tok = _minimal_git_gh_env(allow_tokens=True)
    for secret_key in ("KEEPER_PASSWORD", "KEEPER_TOTP_SECRET", "SERVICENOW_API_KEY"):
        assert secret_key not in with_tok
    assert with_tok["GITHUB_TOKEN"] == "ghp_canary"


def test_safe_git_argv_disables_ext_protocol_and_credential_helper() -> None:
    argv = _safe_git_argv(["status"], empty_hooks_dir="/tmp/empty-hooks")
    assert "protocol.ext.allow=never" in argv
    assert "credential.helper=" in argv


def test_open_github_pr_rejects_leading_dash_repo() -> None:
    drift = DriftResult(manifest_path="env.yaml", has_drift=True, plan_summary={"create": 1})
    cfg = WatchConfig(
        manifest_paths=["env.yaml"],
        github_repo="--upload-pack=evil",
        github_token="ghp_test",
    )
    with patch("keeper_manifest_drift_watch.drift_watch.subprocess.run") as mock_run:
        assert _open_github_pr(drift, cfg, "drift/test") is None
        mock_run.assert_not_called()


def test_open_github_pr_env_excludes_keeper_secrets(monkeypatch) -> None:
    monkeypatch.setenv("KEEPER_PASSWORD", "leak-me-not")  # pragma: allowlist secret
    captured_envs: list[dict[str, str]] = []

    def fake_run(cmd, **kwargs):
        captured_envs.append(dict(kwargs.get("env") or {}))
        return subprocess.CompletedProcess(
            cmd, 0, stdout="https://github.com/org/repo/pull/9\n", stderr=""
        )

    drift = DriftResult(manifest_path="env.yaml", has_drift=True, plan_summary={"create": 1})
    cfg = WatchConfig(
        manifest_paths=["env.yaml"],
        github_repo="org/repo",
        github_token="ghp_tok",
        pr_base_branch="main",
    )
    with (
        patch("keeper_manifest_drift_watch.drift_watch._create_and_push_branch", return_value=True),
        patch("keeper_manifest_drift_watch.drift_watch.subprocess.run", side_effect=fake_run),
    ):
        assert _open_github_pr(drift, cfg, "drift/x") == "https://github.com/org/repo/pull/9"

    assert len(captured_envs) == 1
    assert "KEEPER_PASSWORD" not in captured_envs[0]
    assert captured_envs[0]["GITHUB_TOKEN"] == "ghp_tok"
