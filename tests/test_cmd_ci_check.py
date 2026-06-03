"""Tests for ``keeper-manifest ci-check``."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

import keeper_manifest.cli.cmd_ci_check as cmd_ci_check
from keeper_manifest.cli import main
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan


def _manifest(tmp_path: Path) -> Path:
    path = tmp_path / "manifest.yaml"
    path.write_text("schema: pam-environment.v1\nname: test\n", encoding="utf-8")
    return path


def test_ci_check_exits_0_on_empty_plan(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cmd_ci_check, "_build_plan", lambda *_args, **_kwargs: Plan("clean"))

    result = CliRunner().invoke(main, ["ci-check", str(_manifest(tmp_path))])

    assert result.exit_code == 0, result.output


def test_ci_check_exits_2_on_changes(monkeypatch, tmp_path: Path) -> None:
    plan = Plan(
        "drift",
        [
            Change(
                ChangeKind.CREATE,
                "vault.login",
                "keeper-vault.v1",
                "Login",
                reason="New login record",
            )
        ],
        ["vault.login"],
    )
    monkeypatch.setattr(cmd_ci_check, "_build_plan", lambda *_args, **_kwargs: plan)

    result = CliRunner().invoke(main, ["ci-check", str(_manifest(tmp_path)), "--message"])

    assert result.exit_code == 2, result.output
    assert "drift" in result.output.lower()
    assert "1 create" in result.output.lower()


def test_ci_check_json_output_structure(monkeypatch, tmp_path: Path) -> None:
    plan = Plan(
        "drift",
        [Change(ChangeKind.UPDATE, "user.alice", "keeper-enterprise.v1", "alice")],
        ["user.alice"],
    )
    monkeypatch.setattr(cmd_ci_check, "_build_plan", lambda *_args, **_kwargs: plan)

    result = CliRunner().invoke(main, ["ci-check", str(_manifest(tmp_path)), "--json"])

    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "drift"
    assert isinstance(payload["changes"], list)
    assert payload["changes"][0]["kind"] == "update"
