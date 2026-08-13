from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli.main import main

REPO_ROOT = Path(__file__).resolve().parents[2]
MINISIGN_RUNDIR = REPO_ROOT / "src" / "tests" / "fixtures" / "minisign-rehearsal"


def test_rehearse_report_registered_and_runs_offline_pipeline() -> None:
    result = CliRunner().invoke(
        main,
        ["rehearse-report", str(MINISIGN_RUNDIR)],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["run_dir"] == str(MINISIGN_RUNDIR.resolve())
    assert report["import_exit_code"] == 0
    assert report["records_total"] == 6
    assert report["records_adopted"] == 6
    assert report["records_suspect"] == 0
    assert report["records_error"] == 0
    assert report["plan_summary"] == {"creates": 6, "updates": 0, "deletes": 0}
    assert report["errors"] == []
