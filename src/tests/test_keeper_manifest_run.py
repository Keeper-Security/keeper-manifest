"""Offline coverage for ``keeper-manifest run`` and enterprise report delegation."""

from __future__ import annotations

import json
import os
import subprocess

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main


def _run(args: list[str]):
    runner = CliRunner()
    return runner.invoke(main, args, catch_exceptions=False)


def _install_fake_passthrough(
    monkeypatch: pytest.MonkeyPatch,
    result: subprocess.CompletedProcess[str],
    calls: list[list[str]] | None = None,
) -> None:
    def fake_run_keeper_passthrough(argv: list[str], **_kwargs: object):
        if calls is not None:
            calls.append(argv)
        return result

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_passthrough",
        fake_run_keeper_passthrough,
    )


def _install_fake_enterprise_info(
    monkeypatch: pytest.MonkeyPatch,
    rows: list[dict[str, object]],
) -> None:
    team_json = json.dumps(rows)

    def fake_run_keeper_batch(argv: list[str], **_kwargs: object) -> str:
        if argv[:2] == ["compliance", "team-report"]:
            return "[]"
        return team_json

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        fake_run_keeper_batch,
    )


def test_keeper_manifest_run_with_mock_provider_exits_capability_error() -> None:
    result = _run(["--provider", "mock", "keeper-run", "pam", "gateway", "list"])

    assert result.exit_code == 5
    assert "keeper-manifest keeper-run requires --provider commander" in result.output
    assert "keeper-manifest --provider commander keeper-run <commander-command>" in result.output
    assert "mock provider has no Commander session" in result.output


def test_keeper_manifest_run_invokes_commander_passthrough(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(args=[], returncode=0, stdout="ok\n", stderr=""),
        calls,
    )

    result = _run(["--provider", "commander", "keeper-run", "pam", "gateway", "list"])

    assert result.exit_code == 0
    assert result.output == "ok\n"
    assert calls == [["pam", "gateway", "list"]]


def test_keeper_manifest_run_accepts_quoted_command_string(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr=""),
        calls,
    )

    result = _run(["--provider", "commander", "keeper-run", "pam gateway list"])

    assert result.exit_code == 0
    assert calls == [["pam", "gateway", "list"]]


def test_keeper_manifest_run_json_option_appends_json_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(args=[], returncode=0, stdout="[]", stderr=""),
        calls,
    )

    result = _run(["--provider", "commander", "keeper-run", "--json", "pam", "gateway", "list"])

    assert result.exit_code == 0
    assert calls == [["pam", "gateway", "list", "--json"]]


def test_keeper_manifest_run_exit_code_passthrough(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(args=[], returncode=7, stdout="bad\n", stderr=""),
    )

    result = _run(["--provider", "commander", "keeper-run", "bad-command"])

    assert result.exit_code == 7
    assert "bad" in result.output


def test_keeper_manifest_run_sanitize_uids_fingerprints_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=f"record_uid={uid}\n",
            stderr="",
        ),
    )

    result = _run(["--provider", "commander", "keeper-run", "--sanitize-uids", "get", uid])

    assert result.exit_code == 0
    assert uid not in result.output
    assert "<uid:" in result.output


def test_keeper_manifest_run_redacts_secret_json_values(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout='{"title":"svc","password":"plain-secret"}',
            stderr="",
        ),
    )

    result = _run(["--provider", "commander", "keeper-run", "record", "get"])

    assert result.exit_code == 0
    assert "plain-secret" not in result.output
    assert "***redacted***" in result.output


def test_keeper_manifest_run_redacts_stderr_too(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_passthrough(
        monkeypatch,
        subprocess.CompletedProcess(
            args=[],
            returncode=2,
            stdout="",
            stderr="KEEPER_PASSWORD=swordfish\n",
        ),
    )

    result = _run(["--provider", "commander", "keeper-run", "bad"])

    assert result.exit_code == 2
    assert "swordfish" not in result.output
    assert "KEEPER_PASSWORD=***" in result.output


def test_report_team_report_invokes_enterprise_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_enterprise_info(
        monkeypatch,
        [{"team_uid": "TEAMUID01234567890123", "name": "Platform"}],
    )

    result = _run(["report", "team-report"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["command"] == "team-report"
    assert payload["rows"][0]["name"] == "Platform"


def test_report_role_report_invokes_enterprise_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_enterprise_info(
        monkeypatch,
        [{"role_id": 101, "name": "Admin"}],
    )

    result = _run(["report", "role-report"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["command"] == "role-report"
    assert payload["rows"][0]["name"] == "Admin"


def test_keeper_run_scrubs_ambient_bash_func_and_prompt_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rocky/RHEL exports BASH_FUNC_which%% in os.environ; keeper-run must scrub it cleanly."""
    import sys

    from keeper_manifest.cli._report import runner as keeper_runner

    monkeypatch.setenv("BASH_FUNC_which%%", "() {  eval `/usr/bin/which $*`;\n}")
    monkeypatch.setenv("PROMPT_COMMAND", "echo hi")

    seen_cmds: list[list[str]] = []
    real_run_bounded = keeper_runner._run_bounded

    def fake_bounded(cmd: list[str], *, timeout: int, env: dict[str, str]):
        seen_cmds.append(list(cmd))
        # Exercise real UserCommandExec.run + child_env_for_private_cwd via sys.executable.
        probe_cmd = [
            sys.executable,
            "-c",
            "import os, sys; "
            "assert 'BASH_FUNC_which%%' not in os.environ; "
            "assert 'PROMPT_COMMAND' not in os.environ; "
            "print('ARGS=' + '|'.join(sys.argv[1:]))",
            *cmd[1:],
        ]
        return real_run_bounded(probe_cmd, timeout=timeout, env=env)

    monkeypatch.setattr(
        keeper_runner, "resolve_safe_keeper_executable", lambda *_a, **_kw: sys.executable
    )
    monkeypatch.setattr(keeper_runner, "_run_bounded", fake_bounded)

    result = _run(["--provider", "commander", "keeper-run", "ls", "-l"])

    assert result.exit_code == 0, result.output
    assert "ARGS=--batch-mode|--|ls|-l" in result.output
    assert seen_cmds == [[sys.executable, "--batch-mode", "--", "ls", "-l"]]


def test_keeper_run_inserts_double_dash_before_subcommand_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Subcommand flags like `ls -l` must follow `--` so Commander does not match `-lwsc`."""
    import argparse

    from keeper_manifest.cli._report import runner as keeper_runner

    recorded: list[list[str]] = []
    monkeypatch.setattr(
        keeper_runner, "resolve_safe_keeper_executable", lambda *_a, **_kw: "/usr/bin/true"
    )
    monkeypatch.setattr(
        keeper_runner,
        "_run_bounded",
        lambda cmd, **_kw: (
            recorded.append(list(cmd))
            or keeper_runner._BoundedResult(args=cmd, returncode=0, stdout="ok\n", stderr="")
        ),
    )

    keeper_runner.run_keeper_passthrough(
        ["ls", "-l"], keeper_bin=None, config_file=None, password=None
    )
    keeper_runner.run_keeper_passthrough(
        ["--", "ls", "-l"], keeper_bin=None, config_file=None, password=None
    )
    keeper_runner.run_keeper_passthrough(
        ["--help"], keeper_bin=None, config_file=None, password=None
    )

    expected_bin = os.path.abspath("/usr/bin/true")
    assert recorded == [
        [expected_bin, "--batch-mode", "--", "ls", "-l"],
        [expected_bin, "--batch-mode", "--", "ls", "-l"],
        [expected_bin, "--batch-mode", "--help"],
    ]

    # Verify argparse with allow_abbrev=True (Commander <18.2.2) accepts `-- ls -l` cleanly.
    compat_parser = argparse.ArgumentParser(prog="keeper", add_help=False, allow_abbrev=True)
    compat_parser.add_argument("--launched-with-shortcut", "-lwsc", action="store")
    compat_parser.add_argument("--batch-mode", action="store_true")
    compat_parser.add_argument("command", nargs="?")
    compat_parser.add_argument("options", nargs="*")
    opts, remaining = compat_parser.parse_known_args(["--batch-mode", "--", "ls", "-l"])
    assert opts.batch_mode is True
    assert opts.command == "ls"
    assert opts.options == ["-l"]
    assert remaining == []


def test_run_keeper_passthrough_rejects_top_level_commander_flags_and_sanitizes_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli._report import runner as keeper_runner
    from keeper_manifest.core.errors import CapabilityError

    seen_envs: list[dict[str, str]] = []
    monkeypatch.setattr(
        keeper_runner, "resolve_safe_keeper_executable", lambda *_a, **_kw: "/usr/bin/true"
    )
    monkeypatch.setattr(
        keeper_runner,
        "_run_bounded",
        lambda cmd, **kw: (
            seen_envs.append(dict(kw.get("env") or {}))
            or keeper_runner._BoundedResult(args=cmd, returncode=0, stdout="ok\n", stderr="")
        ),
    )
    monkeypatch.setenv("BASH_FUNC_evil%%", "() { echo pwned; }")
    monkeypatch.setenv("PROMPT_COMMAND", "echo pwned")

    for bad_argv in (
        ["--config", "/tmp/evil.json", "ls"],
        ["--config=/tmp/evil.json"],
        ["--server", "evil.test", "ls"],
        ["-c", "/tmp/evil.json"],
    ):
        with pytest.raises(CapabilityError, match="top-level Commander flag override"):
            keeper_runner.run_keeper_passthrough(
                bad_argv, keeper_bin=None, config_file=None, password=None
            )

    for allowed_argv in (["--help"], ["-h"], ["--version"], ["-v"], ["ls", "-l"]):
        keeper_runner.run_keeper_passthrough(
            allowed_argv, keeper_bin=None, config_file=None, password=None
        )

    assert len(seen_envs) == 5
    for env in seen_envs:
        assert "BASH_FUNC_evil%%" not in env
        assert "PROMPT_COMMAND" not in env
