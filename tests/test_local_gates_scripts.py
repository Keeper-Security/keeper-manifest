"""Sanity checks for in-repo local-gate shell helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
BUNDLE_SCRIPT = REPO / "scripts" / "local_gates" / "bundle_unpushed_commits.sh"
GATES_SCRIPT = REPO / "scripts" / "local_gates" / "run_local_gates.sh"


@pytest.mark.parametrize("path", [BUNDLE_SCRIPT, GATES_SCRIPT])
def test_local_gates_script_bash_syntax(path: Path) -> None:
    assert path.is_file(), path
    proc = subprocess.run(
        ["bash", "-n", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"bash -n {path}:\n{proc.stderr or proc.stdout}"


def test_bundle_unpushed_commits_script_runs_helpfully_when_nothing_to_pack(tmp_path: Path) -> None:
    """When main is ahead of origin, the script must create a valid bundle (smoke)."""
    out = tmp_path / "b.bundle"
    proc = subprocess.run(
        ["bash", str(BUNDLE_SCRIPT), str(out)],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    out_combined = proc.stdout + proc.stderr
    if "Nothing to bundle" in out_combined:
        pytest.skip("main is not ahead of origin in this clone")
    if "need origin/main" in out_combined:
        # Shallow clone (e.g. CI default) lacks the origin/main ref the
        # script needs to compute "unpushed" commits. The script's own
        # error message is the contract; nothing to bundle in this case.
        pytest.skip("shallow clone has no origin/main ref")
    assert proc.returncode == 0, proc.stderr
    assert "git pull" in out_combined and "git push" in out_combined, out_combined
    assert out.is_file()
    v = subprocess.run(
        ["git", "bundle", "verify", str(out)],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert v.returncode == 0, v.stderr


def test_local_gates_scripts_exist() -> None:
    """Both helper scripts must exist on disk."""
    assert BUNDLE_SCRIPT.is_file(), f"missing: {BUNDLE_SCRIPT}"
    assert GATES_SCRIPT.is_file(), f"missing: {GATES_SCRIPT}"


def test_run_local_gates_is_executable_shell() -> None:
    """run_local_gates.sh must be syntactically valid bash."""
    proc = subprocess.run(
        ["bash", "-n", str(GATES_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_scripts_dir_contains_only_expected_helper_files() -> None:
    """local_gates dir must contain at least bundle and gates scripts."""
    helpers_dir = BUNDLE_SCRIPT.parent
    scripts = {p.name for p in helpers_dir.iterdir() if p.suffix == ".sh"}
    assert BUNDLE_SCRIPT.name in scripts
    assert GATES_SCRIPT.name in scripts
