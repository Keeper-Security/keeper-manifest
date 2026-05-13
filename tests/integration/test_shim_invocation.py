"""Hybrid shim invocation tests for subprocess and library paths."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from keeper_manifest.shim import adopt, shim_info, verify

REPO_ROOT = Path(__file__).resolve().parents[2]
MINISIGN_RUNDIR = REPO_ROOT / "tests" / "fixtures" / "minisign-rehearsal"
LEGACY_RUNDIR = REPO_ROOT / "tests" / "fixtures" / "keepercmd_rehearsal"


def _run_keeper_manifest(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "keeper_manifest.cli", *args],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )


def test_subprocess_shim_info_returns_valid_json() -> None:
    result = _run_keeper_manifest("shim-info")

    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["shim_contract_version"] == "1.0"
    assert payload["verbs"]["verify"]["requires_keeper_session"] is False


def test_subprocess_import_from_keepercmd_fixture_outputs_manifest(tmp_path: Path) -> None:
    output = tmp_path / "subprocess.yaml"

    result = _run_keeper_manifest(
        "import-from-keepercmd", str(MINISIGN_RUNDIR), "--dry-run", "-o", str(output)
    )

    assert result.returncode == 0
    text = output.read_text(encoding="utf-8")
    assert "schema: keeper-vault.v1" in text
    assert "Synthetic SSH Key" in text


def test_library_import_from_keepercmd_fixture_outputs_manifest(tmp_path: Path) -> None:
    output = tmp_path / "library.yaml"

    result = adopt(MINISIGN_RUNDIR, output=output)

    assert result.exit_code == 0
    assert result.manifest_yaml == output.read_text(encoding="utf-8")
    assert "Synthetic Database Credential" in result.manifest_yaml


def test_subprocess_and_library_import_outputs_match(tmp_path: Path) -> None:
    subprocess_output = tmp_path / "subprocess.yaml"
    library_output = tmp_path / "library.yaml"

    subprocess_result = _run_keeper_manifest(
        "import-from-keepercmd",
        str(MINISIGN_RUNDIR),
        "--dry-run",
        "-o",
        str(subprocess_output),
    )
    library_result = adopt(MINISIGN_RUNDIR, output=library_output)

    assert subprocess_result.returncode == 0
    assert library_result.exit_code == 0
    assert subprocess_output.read_text(encoding="utf-8") == library_output.read_text(
        encoding="utf-8"
    )


def test_version_negotiation_accepts_old_output_contract() -> None:
    assert shim_info("1.0")["negotiated_output_contract_version"] == "1.0"

    result = adopt(LEGACY_RUNDIR)

    assert result.exit_code == 0
    assert "no records adopted, nothing to write" in result.stdout


def test_library_verify_matches_subprocess_exit_code() -> None:
    subprocess_result = _run_keeper_manifest("verify", str(MINISIGN_RUNDIR))
    library_result = verify(MINISIGN_RUNDIR)

    assert subprocess_result.returncode == library_result.exit_code == 0
    assert "verify ok" in library_result.stdout
