"""Smoke tests for the unified fail-closed B1 Python security gate wiring."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
SECURITY_DIR = REPO_ROOT / "scripts" / "security"
CORE_GATE_ARGS = (
    "--root",
    ".",
    "--manifest",
    "scripts/security/migrated_modules.json",
    "--legacy-policy",
    "scripts/security/legacy_non_core_policy.json",
    "--print-summary",
)


def _run_script(cwd: Path, script_rel: str, *args: str) -> subprocess.CompletedProcess[str]:
    return _run_with_python(sys.executable, cwd, script_rel, *args)


def _run_with_python(
    python_exe: str, cwd: Path, script_rel: str, *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [python_exe, script_rel, *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def _python_version(python_exe: str) -> str:
    res = subprocess.run(
        [python_exe, "-c", "import sys; print('.'.join(map(str, sys.version_info[:3])))"],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _cross_version_python() -> str:
    host_py = shutil.which("python3")
    if not host_py:
        pytest.skip("host python3 not found on PATH")
    current_ver = ".".join(map(str, sys.version_info[:3]))
    host_ver = _python_version(host_py)
    if host_ver == current_ver:
        pytest.skip(f"host python3 matches current interpreter ({current_ver})")
    return host_py


def _setup_fixture_repo(tmp_path: Path) -> Path:
    sec_dir = tmp_path / "scripts" / "security"
    sec_dir.mkdir(parents=True)
    for name in ("execution_surface.py", "boundary_guard.py", "core_boundary_gate.py"):
        shutil.copy2(SECURITY_DIR / name, sec_dir / name)
    for rel_root in (
        "src/keeper_manifest",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server",
        "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch",
    ):
        root = tmp_path / rel_root
        root.mkdir(parents=True)
        (root / "__init__.py").write_text('"""Clean fixture package."""\n', encoding="utf-8")

    # Initialize clean baselines for execution_surface.py and boundary_guard.py.
    assert (
        _run_script(tmp_path, "scripts/security/execution_surface.py", "--update").returncode == 0
    )
    assert (
        _run_script(tmp_path, "scripts/security/boundary_guard.py", "--update-baseline").returncode
        == 0
    )

    # Minimal core boundary manifest and legacy policy matching the 3 fixture roots.
    migrated = {
        "modules": [
            "src/keeper_manifest/__init__.py",
            "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py",
            "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch/__init__.py",
        ],
    }
    legacy = {"policy": "legacy_not_migrated", "roots": [], "entries": []}
    (sec_dir / "migrated_modules.json").write_text(
        json.dumps(migrated, indent=2) + "\n", encoding="utf-8"
    )
    (sec_dir / "legacy_non_core_policy.json").write_text(
        json.dumps(legacy, indent=2) + "\n", encoding="utf-8"
    )
    return tmp_path


def test_planted_sink_fails_all_security_gates_then_clears(tmp_path: Path) -> None:
    fixture = _setup_fixture_repo(tmp_path)

    # Clean baseline passes all three gates.
    assert _run_script(fixture, "scripts/security/execution_surface.py", "--check").returncode == 0
    assert _run_script(fixture, "scripts/security/boundary_guard.py", "--check").returncode == 0
    assert (
        _run_script(fixture, "scripts/security/core_boundary_gate.py", *CORE_GATE_ARGS).returncode
        == 0
    )

    # Plant an unbaselined subprocess.run sink in a production module.
    planted = fixture / "src" / "keeper_manifest" / "planted_sink.py"
    planted.write_text(
        "import subprocess\n\n\ndef trigger() -> None:\n    subprocess.run(['id'])\n",
        encoding="utf-8",
    )

    exec_res = _run_script(fixture, "scripts/security/execution_surface.py", "--check")
    assert exec_res.returncode != 0
    assert "planted_sink.py" in exec_res.stderr
    assert "subprocess.run" in exec_res.stderr

    boundary_res = _run_script(fixture, "scripts/security/boundary_guard.py", "--check")
    assert boundary_res.returncode != 0
    assert "planted_sink.py" in boundary_res.stderr
    assert "subprocess.run" in boundary_res.stderr

    core_res = _run_script(fixture, "scripts/security/core_boundary_gate.py", *CORE_GATE_ARGS)
    assert core_res.returncode != 0
    assert "planted_sink.py" in (core_res.stdout + core_res.stderr)

    # Deleting the planted file restores exit 0 on every gate.
    planted.unlink()
    assert _run_script(fixture, "scripts/security/execution_surface.py", "--check").returncode == 0
    assert _run_script(fixture, "scripts/security/boundary_guard.py", "--check").returncode == 0
    assert (
        _run_script(fixture, "scripts/security/core_boundary_gate.py", *CORE_GATE_ARGS).returncode
        == 0
    )


def test_missing_boundary_baseline_fails_closed(tmp_path: Path) -> None:
    sec_dir = tmp_path / "scripts" / "security"
    sec_dir.mkdir(parents=True)
    shutil.copy2(SECURITY_DIR / "boundary_guard.py", sec_dir / "boundary_guard.py")
    (tmp_path / "src" / "keeper_manifest").mkdir(parents=True)
    (tmp_path / "src" / "keeper_manifest" / "__init__.py").write_text("", encoding="utf-8")

    res = _run_script(tmp_path, "scripts/security/boundary_guard.py", "--check")
    assert res.returncode != 0
    assert "boundary-baseline.json" in res.stderr


def test_ci_and_local_gates_wire_identical_security_checks() -> None:
    local_gate = (REPO_ROOT / "scripts" / "local_gates" / "run_local_gates.sh").read_text(
        encoding="utf-8"
    )
    ci_data = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    sast_runs = [step.get("run", "") for step in ci_data["jobs"]["sast"]["steps"]]
    core_cmd = "python3 scripts/security/core_boundary_gate.py " + " ".join(CORE_GATE_ARGS)

    for cmd in (
        "python3 scripts/security/execution_surface.py --check",
        "python3 scripts/security/boundary_guard.py --check",
        core_cmd,
    ):
        assert cmd in local_gate, f"missing from run_local_gates.sh: {cmd}"
        assert any(cmd in run for run in sast_runs), f"missing from ci.yml sast job: {cmd}"


def test_boundary_guard_cross_version_clean_tree_positive() -> None:
    host_py = _cross_version_python()
    for python_exe in (sys.executable, host_py):
        res = _run_with_python(
            python_exe,
            REPO_ROOT,
            "scripts/security/boundary_guard.py",
            "--check",
            "--json",
        )
        assert res.returncode == 0, f"{python_exe} failed:\n{res.stderr}\n{res.stdout}"
        payload = json.loads(res.stdout)
        assert payload["status"] == "ok", python_exe
        assert payload["summary"]["found_sites"] == 0, python_exe
        assert payload["summary"]["baseline_sites"] == 0, python_exe
        assert payload["summary"]["added_sites"] == 0, python_exe
        assert payload["summary"]["removed_sites"] == 0, python_exe


def test_boundary_guard_cross_version_planted_sink_negative(tmp_path: Path) -> None:
    host_py = _cross_version_python()
    fixture = _setup_fixture_repo(tmp_path)

    planted = fixture / "src" / "keeper_manifest" / "planted_sink.py"
    planted.write_text(
        "import subprocess\n\n\ndef trigger() -> None:\n    subprocess.run(['id'])\n",
        encoding="utf-8",
    )

    for python_exe in (sys.executable, host_py):
        res = _run_with_python(python_exe, fixture, "scripts/security/boundary_guard.py", "--check")
        assert res.returncode != 0, f"{python_exe} unexpectedly passed on planted sink"
        assert "planted_sink.py" in res.stderr, python_exe
        assert "subprocess.run" in res.stderr, python_exe
