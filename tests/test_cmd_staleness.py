from __future__ import annotations

import json
from datetime import UTC, datetime

from click.testing import CliRunner

import keeper_manifest.cli.cmd_staleness as cmd_staleness
from keeper_manifest.cli.main import main


def _fixed_now() -> datetime:
    return datetime(2026, 5, 17, tzinfo=UTC)


def test_staleness_report_parses_audit_log(monkeypatch) -> None:
    monkeypatch.setattr(cmd_staleness, "_now_utc", _fixed_now)
    monkeypatch.setattr(
        cmd_staleness,
        "run_commander_json",
        lambda _argv: [
            {
                "event_type": "rotation",
                "resource_uid": "UID_RECENT",
                "resource_name": "Recent DB",
                "resource_type": "pam_database",
                "timestamp": "2026-05-01T00:00:00Z",
            }
        ],
    )
    monkeypatch.setattr(
        cmd_staleness,
        "discover_live_resources",
        lambda: [
            {
                "resource_uid": "UID_RECENT",
                "resource_name": "Recent DB Live",
                "resource_type": "pam_database",
            }
        ],
    )

    result = CliRunner().invoke(main, ["staleness-report", "--format", "json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["rows"][0]["resource_uid"] == "UID_RECENT"
    assert payload["rows"][0]["resource_name"] == "Recent DB Live"
    assert payload["rows"][0]["age_days"] == 16


def test_staleness_report_marks_overdue_correctly(monkeypatch) -> None:
    monkeypatch.setattr(cmd_staleness, "_now_utc", _fixed_now)
    monkeypatch.setattr(
        cmd_staleness,
        "run_commander_json",
        lambda _argv: [
            {
                "resource_uid": "UID_OLD",
                "resource_name": "Old DB",
                "resource_type": "pam_database",
                "created": "2026-02-01T00:00:00Z",
            }
        ],
    )
    monkeypatch.setattr(cmd_staleness, "discover_live_resources", lambda: [])

    result = CliRunner().invoke(main, ["staleness-report", "--days", "60", "--format", "json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["rows"][0]["status"] == "OVERDUE"
    assert payload["rows"][0]["age_days"] == 105


def test_staleness_report_csv_output(monkeypatch) -> None:
    monkeypatch.setattr(cmd_staleness, "_now_utc", _fixed_now)
    monkeypatch.setattr(
        cmd_staleness,
        "run_commander_json",
        lambda _argv: [
            {
                "resource_uid": "UID_CSV",
                "resource_name": "CSV DB",
                "resource_type": "pam_database",
                "timestamp": "2026-04-01T00:00:00Z",
            }
        ],
    )
    monkeypatch.setattr(cmd_staleness, "discover_live_resources", lambda: [])

    result = CliRunner().invoke(main, ["staleness-report", "--format", "csv"])

    assert result.exit_code == 0, result.output
    lines = result.output.strip().splitlines()
    assert lines[0] == "resource_uid,resource_name,resource_type,last_rotated,age_days,status"
    assert lines[1].startswith("UID_CSV,CSV DB,pam_database,2026-04-01T00:00:00+00:00,46,WARN")
