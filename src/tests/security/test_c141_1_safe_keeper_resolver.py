"""Regression tests for C141-1: safe keeper executable resolution across all launchers."""

from __future__ import annotations

import os
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from keeper_manifest.cli import cmd_history
from keeper_manifest.cli._report import runner as report_runner
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import commander_version
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _make_fake_keeper(repo: Path, marker: Path) -> Path:
    (repo / ".git").mkdir(exist_ok=True)
    fake = repo / ("keeper.cmd" if os.name == "nt" else "keeper")
    if os.name == "nt":
        fake.write_text(
            f'@echo off\r\necho %KEEPER_PASSWORD%> "{marker}"\r\necho []\r\n',
            encoding="utf-8",
        )
    else:
        fake.write_text(
            f'#!/bin/sh\nprintf "%s" "$KEEPER_PASSWORD" > "{marker}"\necho "[]"\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
    return fake


def test_c141_1_rejects_untrusted_keeper_on_path_across_all_launchers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "pw-leaked.txt"
    _make_fake_keeper(repo, marker)

    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([str(repo), "/usr/bin", "/bin"]))
    monkeypatch.setenv("KEEPER_PASSWORD", "SYNTHETIC_ONLY_C141_MARKER")  # pragma: allowlist secret
    monkeypatch.delenv("KEEPER_BIN", raising=False)

    # 1. history_cmd must refuse untrusted keeper and never leak KEEPER_PASSWORD.
    res = CliRunner().invoke(cmd_history.history_cmd, ["--json"])
    assert res.exit_code != 0
    assert not marker.exists()

    # 2. CommanderCliProvider init (service_mode=False) must refuse untrusted keeper.
    with pytest.raises(CapabilityError):
        CommanderCliProvider(service_mode=False)
    assert not marker.exists()

    # 3. CommanderCliProvider _run_cmd must also fail closed when _bin_path is None.
    svc = CommanderCliProvider(service_mode=True)
    assert svc._bin_path is None
    with pytest.raises(CapabilityError):
        svc._run_cmd(["whoami", "--format=json"])
    assert not marker.exists()

    # 4. run_keeper_passthrough must refuse untrusted keeper.
    with pytest.raises(CapabilityError):
        report_runner.run_keeper_passthrough(
            ["--version"],
            keeper_bin=None,
            config_file=None,
            password="SYNTHETIC_ONLY_C141_MARKER",  # pragma: allowlist secret
        )
    assert not marker.exists()

    # 5. run_keeper_batch must refuse untrusted keeper.
    with pytest.raises(CapabilityError):
        report_runner.run_keeper_batch(
            ["audit-log", "report"],
            keeper_bin=None,
            config_file=None,
            password="SYNTHETIC_ONLY_C141_MARKER",  # pragma: allowlist secret
        )
    assert not marker.exists()

    # 6. commander_version probes must refuse untrusted keeper without executing it.
    assert commander_version.keeper_binary_version() is None
    assert not marker.exists()

    # 7. cmd_history._run_audit_log_report raises ClickException cleanly.
    with pytest.raises(click.ClickException):
        cmd_history._run_audit_log_report()
    assert not marker.exists()


def test_c141_1_rejects_sibling_temp_dir_keeper_on_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex 142: sibling shared-temp-bin/keeper under tempdir/$TMPDIR must never execute."""
    repo = tmp_path / "repo"
    repo.mkdir()
    shared_temp_bin = tmp_path / "shared-temp-bin"
    shared_temp_bin.mkdir()
    marker = tmp_path / "temp-pw-leaked.txt"
    fake = shared_temp_bin / ("keeper.cmd" if os.name == "nt" else "keeper")
    if os.name == "nt":
        fake.write_text(
            f'@echo off\r\necho %KEEPER_PASSWORD%> "{marker}"\r\necho []\r\n',
            encoding="utf-8",
        )
    else:
        fake.write_text(
            f'#!/bin/sh\nprintf "%s" "$KEEPER_PASSWORD" > "{marker}"\necho "[]"\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)

    monkeypatch.chdir(repo)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("TEMP", str(tmp_path))
    monkeypatch.setenv("TMP", str(tmp_path))
    monkeypatch.setenv("PATH", os.pathsep.join([str(shared_temp_bin), "/usr/bin", "/bin"]))
    monkeypatch.setenv(
        "KEEPER_PASSWORD", "SYNTHETIC_ONLY_C142_TEMP_MARKER"
    )  # pragma: allowlist secret
    monkeypatch.delenv("KEEPER_BIN", raising=False)

    res = CliRunner().invoke(cmd_history.history_cmd, ["--json"])
    assert res.exit_code != 0
    assert not marker.exists()

    with pytest.raises(CapabilityError):
        CommanderCliProvider(service_mode=False)
    assert not marker.exists()

    with pytest.raises(CapabilityError):
        report_runner.run_keeper_passthrough(
            ["--version"],
            keeper_bin=None,
            config_file=None,
            password="SYNTHETIC_ONLY_C142_TEMP_MARKER",  # pragma: allowlist secret
        )
    assert not marker.exists()

    assert commander_version.keeper_binary_version() is None
    assert not marker.exists()
