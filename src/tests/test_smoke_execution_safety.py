"""Security regressions for subprocesses in repository smoke tooling."""

from __future__ import annotations

import subprocess
from pathlib import Path

from scripts.smoke import scenarios


def test_manifest_smoke_children_use_python_safe_path(
    monkeypatch,
    tmp_path: Path,
) -> None:
    commands: list[list[str]] = []

    for spec in scenarios._CLI_MANIFEST_EXAMPLES:
        manifest = tmp_path / spec.manifest_repo_relative
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    def fake_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    for name in ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(scenarios.subprocess, "run", fake_run)

    assert (
        scenarios.run_cli_manifest_example_matrix(
            repo_root=tmp_path,
            skip_commander_plan_without_env=True,
        )
        == []
    )
    assert commands
    for command in commands:
        module_index = command.index("-m")
        assert command[module_index + 1] == "keeper_manifest.cli"
        assert command.index("-P") < module_index
