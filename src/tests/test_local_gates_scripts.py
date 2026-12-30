"""Sanity checks for in-repo local-gate shell helpers."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BUNDLE_SCRIPT = REPO / "scripts" / "local_gates" / "bundle_unpushed_commits.sh"
GATES_SCRIPT = REPO / "scripts" / "local_gates" / "run_local_gates.sh"


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: executes bash -n syntax check")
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


@pytest.mark.skipif(
    os.name == "nt", reason="POSIX-only: executes bundle_unpushed_commits.sh via bash"
)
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: executes bash -n syntax check")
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


# ---------------------------------------------------------------------------
# Slice 3D (KM-33 / KM-34): Unified 81% coverage floor, exact tag-SHA QA,
# 3-wheel clean-venv smoke, SHA256SUMS.txt, and release/gate docs parity.
# ---------------------------------------------------------------------------


def _normalize_needs(raw_needs: object) -> list[str]:
    if isinstance(raw_needs, str):
        return [raw_needs]
    if isinstance(raw_needs, list):
        return [str(item) for item in raw_needs]
    return []


def _transitive_upstream_jobs(jobs: dict[str, dict], job_name: str) -> set[str]:
    visited: set[str] = set()
    stack = list(_normalize_needs(jobs.get(job_name, {}).get("needs")))
    while stack:
        curr = stack.pop()
        if curr not in visited and curr in jobs:
            visited.add(curr)
            stack.extend(_normalize_needs(jobs[curr].get("needs")))
    return visited


def test_km34_coverage_floor_is_unified_across_pyproject_local_gates_and_ci() -> None:
    import re
    import tomllib

    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    fail_under = pyproject["tool"]["coverage"]["report"]["fail_under"]
    assert fail_under == 81

    gates_text = GATES_SCRIPT.read_text(encoding="utf-8")
    cov_matches = [int(m) for m in re.findall(r"--cov-fail-under=(\d+)", gates_text)]
    assert cov_matches == [fail_under], (
        f"run_local_gates.sh --cov-fail-under values {cov_matches} != [{fail_under}]"
    )
    assert "--cov-fail-under=80" not in gates_text

    ci_text = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "Coverage floor: 80%" not in ci_text, (
        "ci.yml still carries stale 'Coverage floor: 80%' comment"
    )
    assert f"Coverage floor: {fail_under}%" in ci_text


def test_km34_run_local_gates_preserves_three_process_suite_isolation_and_coverage_floor() -> None:
    script = GATES_SCRIPT.read_text(encoding="utf-8")
    pytest_lines = [line.strip() for line in script.splitlines() if " pytest " in line]
    for suite in (
        "src/tests",
        "src/keeper-manifest-mcp-server/tests",
        "src/keeper-manifest-drift-watch/tests",
    ):
        assert any(line.endswith("pytest -q " + suite) for line in pytest_lines), (
            f"missing isolated suite command ending with 'pytest -q {suite}'"
        )
    assert any(
        "--cov=keeper_manifest" in line and "--cov-fail-under=81" in line for line in pytest_lines
    ), (
        "coverage branch in run_local_gates.sh must enforce --cov=keeper_manifest --cov-fail-under=81"
    )


def test_km33_publish_workflow_runs_frozen_tag_source_qa_with_commander_pin_before_build_and_publish() -> (
    None
):
    import json

    import yaml

    publish_doc = yaml.safe_load(
        (REPO / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    )
    jobs = publish_doc["jobs"]
    assert "attach-to-release" in jobs and "publish-pypi" in jobs

    upstream_attach = _transitive_upstream_jobs(jobs, "attach-to-release")
    upstream_pypi = _transitive_upstream_jobs(jobs, "publish-pypi")
    common_upstream = upstream_attach & upstream_pypi
    assert "build" in common_upstream, (
        "both attach-to-release and publish-pypi must gate on build (and upstream QA)"
    )

    upstream_blob = "\n".join(json.dumps(jobs[j]) for j in sorted(common_upstream))
    assert "rev-parse" in upstream_blob, (
        "publish.yml must resolve and record the exact selected tag commit SHA"
    )
    assert ".commander-pin" in upstream_blob, (
        "publish.yml must read .commander-pin on the frozen tag commit"
    )
    assert "provenance.json" in upstream_blob, (
        "publish.yml must materialize Commander exact-pin provenance.json before running source QA"
    )
    assert "run_local_gates.sh" in upstream_blob, (
        "publish.yml must run full canonical source QA (run_local_gates.sh) on the selected tag commit"
    )

    # Verify source QA executes strictly BEFORE `uv build --all-packages` (either in an upstream
    # job needed by `build` or as an earlier step inside `build`).
    build_upstream = _transitive_upstream_jobs(jobs, "build")
    qa_in_prior_job = any("run_local_gates.sh" in json.dumps(jobs[j]) for j in build_upstream)
    if not qa_in_prior_job:
        build_steps = jobs["build"]["steps"]
        qa_idx = next(
            (i for i, s in enumerate(build_steps) if "run_local_gates.sh" in str(s.get("run", ""))),
            None,
        )
        uv_build_idx = next(
            (
                i
                for i, s in enumerate(build_steps)
                if "uv build --all-packages" in str(s.get("run", ""))
            ),
            None,
        )
        assert qa_idx is not None and uv_build_idx is not None and qa_idx < uv_build_idx, (
            "run_local_gates.sh must run before uv build --all-packages in publish.yml"
        )
    else:
        # When QA runs in a prior job, `build` checkout must bind the exact resolved commit SHA.
        build_checkout = next(
            s
            for s in jobs["build"]["steps"]
            if str(s.get("uses", "")).startswith("actions/checkout@")
        )
        checkout_ref = str((build_checkout.get("with") or {}).get("ref", ""))
        assert "needs." in checkout_ref and "sha" in checkout_ref.lower(), (
            f"multi-job publish.yml build checkout must pin exact resolved tag SHA, got {checkout_ref!r}"
        )


def test_km33_publish_workflow_enforces_version_lockstep_bundle_audit_clean_venv_smoke_and_sha256sums() -> (
    None
):
    import json

    import yaml

    publish_doc = yaml.safe_load(
        (REPO / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    )
    jobs = publish_doc["jobs"]
    common_upstream = _transitive_upstream_jobs(
        jobs, "attach-to-release"
    ) & _transitive_upstream_jobs(jobs, "publish-pypi")
    assert common_upstream

    upstream_runs = "\n".join(
        str(step.get("run", ""))
        for j in sorted(common_upstream)
        for step in jobs[j].get("steps", [])
    )
    upstream_blob = "\n".join(json.dumps(jobs[j]) for j in sorted(common_upstream))

    # 1. Tag-vs-3-pyproject.toml version lockstep check.
    for pyproject_rel in (
        "pyproject.toml",
        "src/keeper-manifest-mcp-server/pyproject.toml",
        "src/keeper-manifest-drift-watch/pyproject.toml",
    ):
        assert pyproject_rel in upstream_runs, (
            f"publish.yml must verify tag version lockstep against {pyproject_rel}"
        )

    # 2. Single workspace build + complete release-bundle audit with expected version.
    assert "uv build --all-packages" in upstream_runs
    assert "release_artifact_audit.py" in upstream_runs
    assert "--verify-completeness" in upstream_runs
    assert "--expected-version" in upstream_runs

    # 3. Clean-venv 3-wheel smoke outside repo tree.
    has_wheel_smoke = (
        "run_clean_venv_wheel_smoke" in upstream_runs
        or "--smoke" in upstream_runs
        or (
            "venv" in upstream_runs
            and "keeper_manifest_mcp_server" in upstream_runs
            and "keeper_manifest_drift_watch" in upstream_runs
        )
    )
    assert has_wheel_smoke, (
        "publish.yml must run clean-venv 3-wheel installed smoke outside the repo checkout"
    )

    # 4. SHA256SUMS.txt generated before release attachment / PyPI publish.
    assert "SHA256SUMS.txt" in upstream_blob, (
        "publish.yml must generate SHA256SUMS.txt before attach-to-release / publish-pypi"
    )


def test_km33_km34_ci_workflow_runs_bundle_completeness_and_three_wheel_clean_venv_smoke() -> None:
    import yaml

    ci_doc = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    jobs = ci_doc["jobs"]

    non_test_runs = "\n".join(
        str(step.get("run", ""))
        for job_id, job_body in jobs.items()
        if job_id != "test" and isinstance(job_body, dict)
        for step in job_body.get("steps", [])
    )
    assert "release_artifact_audit.py" in non_test_runs
    assert "--verify-completeness" in non_test_runs, (
        "ci.yml must run release_artifact_audit.py --verify-completeness across the built trio"
    )

    has_three_wheel_smoke = (
        "run_clean_venv_wheel_smoke" in non_test_runs
        or "--smoke" in non_test_runs
        or (
            "venv" in non_test_runs
            and "keeper_manifest_mcp_server" in non_test_runs
            and "keeper_manifest_drift_watch" in non_test_runs
        )
    )
    assert has_three_wheel_smoke, (
        "ci.yml must execute clean-venv 3-wheel installed smoke + sibling compatibility check"
    )


def test_km33_km34_releasing_and_gate_docs_reflect_three_distributions_and_81_percent_floor() -> (
    None
):
    releasing_text = (REPO / "docs" / "operations" / "RELEASING.md").read_text(encoding="utf-8")
    lower_releasing = releasing_text.lower()
    assert "four distributions" not in lower_releasing, (
        "RELEASING.md still contains stale 'four distributions' prose"
    )
    assert "four `pyproject.toml`" not in lower_releasing, (
        "RELEASING.md still contains stale 'four pyproject.toml' prose"
    )
    assert "all three distributions" in lower_releasing
    assert "run_local_gates.sh" in releasing_text
    assert "--verify-completeness" in releasing_text
    assert "SHA256SUMS.txt" in releasing_text

    local_gates_readme = (REPO / "scripts" / "local_gates" / "README.md").read_text(
        encoding="utf-8"
    )
    assert "keeper_manifest_mcp_server" in local_gates_readme
    assert "keeper_manifest_drift_watch" in local_gates_readme
    assert "81%" in local_gates_readme or "81" in local_gates_readme

    coverage_readme = (REPO / "scripts" / "coverage" / "README.md").read_text(encoding="utf-8")
    assert "release_artifact_audit.py" in coverage_readme
    assert "--verify-completeness" in coverage_readme


def test_r_gate_01_run_local_gates_wires_core_gate_and_legacy_policy() -> None:
    script = GATES_SCRIPT.read_text(encoding="utf-8")
    assert "scripts/security/core_boundary_gate.py" in script
    assert "--manifest scripts/security/migrated_modules.json" in script
    assert "--legacy-policy scripts/security/legacy_non_core_policy.json" in script
