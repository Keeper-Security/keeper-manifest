"""Regression tests for Wave D2 CLI error handling and macOS /tmp path equivalence."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import EXIT_CAPABILITY, EXIT_SCHEMA, cli


def test_plan_and_diff_reject_non_manifest_uid_map_with_clear_schema_error(
    tmp_path: Path,
) -> None:
    uid_map = tmp_path / "uid-map.yaml"
    uid_map.write_text("vault.migrated.api-key: PASTE_UID_HERE\n", encoding="utf-8")
    runner = CliRunner()

    for cmd in ("plan", "diff"):
        result = runner.invoke(cli, ["--provider", "mock", cmd, str(uid_map)])
        assert result.exit_code == EXIT_SCHEMA
        assert "validation failed" in result.output.lower()
        assert "schema:" in result.output.lower()

    json_result = runner.invoke(cli, ["--provider", "mock", "plan", "--json", str(uid_map)])
    assert json_result.exit_code == EXIT_SCHEMA
    payload = json.loads(json_result.output)
    assert payload["ok"] is False
    assert payload["valid"] is False
    assert payload["error_kind"] == "schema_error"


def test_plan_handles_keeper_bin_trust_refusal_cleanly_without_traceback(
    tmp_path: Path,
) -> None:
    fake_keeper = tmp_path / "keeper"
    fake_keeper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_keeper.chmod(0o755)
    manifest = tmp_path / "m.yaml"
    manifest.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["--provider", "commander", "plan", str(manifest)],
        env={"KEEPER_BIN": str(fake_keeper)},
    )
    assert result.exit_code == EXIT_CAPABILITY
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "provider error:" in result.output
    assert "Traceback" not in result.output


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS /tmp <-> /private/tmp alias check")
def test_generate_workflow_and_snapshot_allow_macos_tmp_alias_but_refuse_symlink_escape() -> None:
    runner = CliRunner()
    old_cwd = os.getcwd()
    with (
        tempfile.TemporaryDirectory(dir="/tmp") as td,
        tempfile.TemporaryDirectory(dir="/tmp") as out,
    ):
        try:
            tmp_dir = Path("/tmp") / Path(td).name
            os.chdir(str(tmp_dir))
            manifest = tmp_dir / "m.yaml"
            manifest.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

            wf_out = tmp_dir / "ci.yml"
            r_wf = runner.invoke(
                cli,
                [
                    "generate-workflow",
                    "--platform",
                    "github",
                    "--manifest",
                    "m.yaml",
                    "--output",
                    str(wf_out),
                ],
            )
            assert r_wf.exit_code == 0, r_wf.output
            assert wf_out.is_file()

            snap_out = tmp_dir / "snap.json"
            r_snap = runner.invoke(
                cli,
                ["--provider", "mock", "snapshot", "--output", str(snap_out)],
            )
            assert r_snap.exit_code == 0, r_snap.output
            assert snap_out.is_file()

            # A real user symlink inside the workspace pointing outside must still be refused.
            escape_link = tmp_dir / "escape_dir"
            escape_link.symlink_to(out)
            r_esc = runner.invoke(
                cli,
                [
                    "generate-workflow",
                    "--platform",
                    "github",
                    "--manifest",
                    "m.yaml",
                    "--output",
                    str(escape_link / "evil.yml"),
                ],
            )
            assert r_esc.exit_code != 0
            assert "symlink" in r_esc.output.lower()
            assert not (Path(out) / "evil.yml").exists()
        finally:
            os.chdir(old_cwd)
