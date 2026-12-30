"""Regression tests for drift-watch Batch 2B hardening (F7/F8)."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    _format_pr_body,
    _minimal_git_gh_env,
    _open_github_pr,
    _safe_git_argv,
)


def _extract_bash_command(body: str) -> str:
    match = re.search(r"(?m)^(`{3,})bash\n(.*?)\n\1$", body, re.DOTALL)
    assert match is not None, f"expected balanced bash fence in PR body:\n{body}"
    return match.group(2)


def _run_pr_apply_command(
    tmp_path: Path, cmd: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    if os.name == "nt":
        py_script = tmp_path / "stub_keeper_manifest.py"
        py_script.write_text(
            "import json, sys\nprint('STUB_ARGV=' + json.dumps(sys.argv[1:]))\n",
            encoding="utf-8",
        )
        outputs: list[str] = []
        last_rc = 0
        for raw_line in cmd.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            tokens = shlex.split(stripped, posix=True)
            assert tokens and tokens[0] == "keeper-manifest", tokens
            proc = subprocess.run(
                [sys.executable, str(py_script), *tokens[1:]],
                capture_output=True,
                text=True,
                check=False,
                cwd=tmp_path,
            )
            last_rc = proc.returncode
            outputs.append(proc.stdout)
        combined = "".join(outputs)
        lines = combined.strip().splitlines()
        assert len(lines) == 2 and all(line.startswith("STUB_ARGV=") for line in lines), combined
        return subprocess.CompletedProcess([cmd], last_rc, combined, ""), [
            json.loads(line.removeprefix("STUB_ARGV=")) for line in lines
        ]

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "keeper-manifest"
    stub.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "print('STUB_ARGV=' + json.dumps(sys.argv[1:]))\n",
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    proc = subprocess.run(
        ["/bin/sh", "-c", cmd],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
        env=env,
    )
    lines = proc.stdout.strip().splitlines()
    assert len(lines) == 2 and all(line.startswith("STUB_ARGV=") for line in lines), (
        proc.stdout,
        proc.stderr,
    )
    return proc, [json.loads(line.removeprefix("STUB_ARGV=")) for line in lines]


@pytest.mark.parametrize(
    ("manifest_path", "expected_arg"),
    [
        ("envs/prod.yaml", "envs/prod.yaml"),
        ("target[decoy].yaml", "target[decoy].yaml"),
        ("envs/prod|eu`tick`.yaml", "envs/prod|eu`tick`.yaml"),
        ("envs/<prod>.yaml", "envs/<prod>.yaml"),
        ("envs/a```b.yaml", "envs/a```b.yaml"),
        ("envs/with space $(id).yaml", "envs/with space $(id).yaml"),
        ("-leading-dash.yaml", "./-leading-dash.yaml"),
    ],
)
def test_format_pr_body_preserves_exact_manifest_target_in_sh(
    tmp_path: Path, manifest_path: str, expected_arg: str
) -> None:
    if manifest_path == "target[decoy].yaml":
        (tmp_path / "target[decoy].yaml").write_text("schema: keeper-vault.v1\n", encoding="utf-8")
        (tmp_path / "targetdecoy.yaml").write_text("schema: keeper-vault.v1\n", encoding="utf-8")

    drift = DriftResult(
        manifest_path=manifest_path,
        has_drift=True,
        plan_summary={"update": 1},
    )
    body = _format_pr_body(drift)
    bash_cmd = _extract_bash_command(body)
    assert "&#96;" not in bash_cmd
    assert "\\|" not in bash_cmd
    proc, argvs = _run_pr_apply_command(tmp_path, bash_cmd)
    assert proc.returncode == 0
    assert argvs == [
        ["plan", expected_arg, "--out", "plan.json", "--json"],
        [
            "apply",
            expected_arg,
            "--plan",
            "plan.json",
            "--expected-plan-sha256",
            "<plan_sha256>",
            "--auto-approve",
        ],
    ]


@pytest.mark.parametrize(
    "bad_path",
    [
        "envs/bad\nprintf INJECTED;.yaml",
        "envs/esc\x1b[31m.yaml",
        "envs/bidi\u202e.yaml",
    ],
)
def test_format_pr_body_omits_apply_command_for_control_chars(bad_path: str) -> None:
    drift = DriftResult(
        manifest_path=bad_path,
        has_drift=True,
        plan_summary={"update": 1},
    )
    body = _format_pr_body(drift)
    assert "```bash" not in body
    assert "command omitted because the path contains characters" in body
    assert "keeper-manifest apply '" not in body
    assert "keeper-manifest apply envs/" not in body
    assert "\nbad" not in body
    assert "\nprintf INJECTED" not in body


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


def test_open_github_pr_env_excludes_keeper_secrets(
    monkeypatch: pytest.MonkeyPatch, fake_gh_resolver: Path
) -> None:
    del fake_gh_resolver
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
