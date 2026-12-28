"""Tests for keeper-manifest history audit-log timeline."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from keeper_manifest.cli import cmd_history, main

NOW = datetime(2026, 5, 17, 14, 0, tzinfo=UTC)


def test_history_commander_uses_private_child_cwd(monkeypatch, tmp_path: Path) -> None:
    fake_keeper = tmp_path / "keeper"
    fake_keeper.write_text("#!/bin/sh\necho '[]'\n", encoding="utf-8")
    fake_keeper.chmod(0o755)
    monkeypatch.setattr(
        cmd_history, "resolve_safe_keeper_executable", lambda _name: str(fake_keeper)
    )
    observed: dict[str, str] = {}

    def fake_run(args, **kwargs):  # type: ignore[no-untyped-def]
        observed["cwd"] = kwargs["cwd"]
        assert Path(kwargs["cwd"]).is_dir()
        return subprocess.CompletedProcess(args, 0, stdout="[]", stderr="")

    with patch.object(cmd_history.subprocess, "run", side_effect=fake_run):
        assert cmd_history._run_audit_log_report() == []

    assert observed["cwd"] != str(Path.cwd())
    assert not Path(observed["cwd"]).exists()


def _event(
    timestamp: str,
    *,
    operation: str = "APPLY",
    manifest: str = "manifests/prod.yaml",
    user: str = "alice@acme.com",
    summary: dict[str, int] | None = None,
) -> dict[str, object]:
    summary = {"create": 3, "update": 1} if summary is None else summary
    return {
        "created": timestamp,
        "username": user,
        "source": "keeper-manifest",
        "description": f"keeper-manifest {operation.lower()} {manifest}",
        "details": {
            "operation": operation,
            "manifest": manifest,
            "summary": summary,
        },
    }


def test_history_parses_audit_log_events() -> None:
    events = [
        _event("2026-05-17T13:45:00Z"),
        {
            "created": "2026-05-17T12:00:00Z",
            "source": "keeper-web",
            "description": "unrelated login",
        },
    ]

    timeline = cmd_history.build_history_timeline(events, days=30, now=NOW)

    assert len(timeline) == 1
    row = timeline[0]
    assert row["operation"] == "APPLY"
    assert row["manifest"] == "manifests/prod.yaml"
    assert row["user"] == "alice@acme.com"
    assert row["changes_summary"] == "+3 CREATE, 1 UPDATE"
    assert "2026-05-17 13:45 UTC" in cmd_history.render_text(timeline)


def test_history_filters_by_days() -> None:
    events = [
        _event("2026-05-17T09:12:00Z", operation="PLAN", summary={}),
        _event("2026-05-14T09:12:00Z", manifest="manifests/old.yaml"),
    ]

    timeline = cmd_history.build_history_timeline(events, days=1, now=NOW)

    assert [row["manifest"] for row in timeline] == ["manifests/prod.yaml"]
    assert timeline[0]["changes_summary"] == "0 changes"


def test_history_json_output_structure(monkeypatch) -> None:
    current_event = _event(datetime.now(UTC).isoformat().replace("+00:00", "Z"))
    monkeypatch.setattr(
        cmd_history,
        "_run_audit_log_report",
        lambda: [current_event],
    )

    result = CliRunner().invoke(
        main,
        ["history", "--format", "json", "--days", "30"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["schema"] == "keeper-manifest.history.v1"
    assert payload["lookback_days"] == 30
    assert payload["events"][0]["manifest"] == "manifests/prod.yaml"
    assert payload["grouped_by_manifest"]["manifests/prod.yaml"][0]["operation"] == "APPLY"
