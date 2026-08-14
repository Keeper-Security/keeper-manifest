from __future__ import annotations

import json

from click.testing import CliRunner

import keeper_manifest.cli.cmd_rotation_coverage as cmd_rotation_coverage
from keeper_manifest.cli.main import main


def test_rotation_coverage_parses_pam_rotation_info(monkeypatch) -> None:
    monkeypatch.setattr(
        cmd_rotation_coverage,
        "run_commander_json",
        lambda _argv: [
            {
                "resource_uid": "UID_ROT",
                "resource": "Rotated DB",
                "gateway": "gw-1",
                "rotation_enabled": True,
                "last_rotation": "2026-05-01T00:00:00Z",
                "schedule": "daily",
                "resource_type": "database",
            }
        ],
    )

    result = CliRunner().invoke(main, ["rotation-coverage", "--format", "json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["covered"] == 1
    assert payload["summary"]["coverage_percent"] == 100
    assert payload["rows"][0]["resource"] == "Rotated DB"


def test_rotation_coverage_threshold_exits_nonzero_when_below(monkeypatch) -> None:
    monkeypatch.setattr(
        cmd_rotation_coverage,
        "run_commander_json",
        lambda _argv: [
            {"resource_uid": "UID_ON", "resource": "On", "rotation_enabled": True},
            {"resource_uid": "UID_OFF", "resource": "Off", "rotation_enabled": False},
        ],
    )

    result = CliRunner().invoke(main, ["rotation-coverage", "--threshold", "80"])

    assert result.exit_code == 1, result.output
    assert "1/2 PAM resources have rotation enabled (50%)" in result.output


def test_rotation_coverage_html_output_is_valid_html(monkeypatch) -> None:
    monkeypatch.setattr(
        cmd_rotation_coverage,
        "run_commander_json",
        lambda _argv: [{"resource_uid": "UID_OFF", "resource": "Off", "rotation_enabled": False}],
    )

    result = CliRunner().invoke(main, ["rotation-coverage", "--format", "html"])

    assert result.exit_code == 0, result.output
    assert result.output.lstrip().startswith("<!doctype html>")
    assert "<html" in result.output
    assert "UID_OFF" in result.output
