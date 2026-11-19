"""Guard the actual workspace gate and published dependency contract."""

import tomllib
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[2]


def test_canonical_gate_selects_workspace_suites_in_separate_processes() -> None:
    script = (ROOT / "scripts/local_gates/run_local_gates.sh").read_text()
    commands = [line for line in script.splitlines() if " pytest " in line]
    for suite in (
        "src/tests",
        "src/keeper-manifest-mcp-server/tests",
        "src/keeper-manifest-drift-watch/tests",
    ):
        assert any(line.endswith("pytest -q " + suite) for line in commands)


def test_published_mcp_extra_accepts_workspace_release() -> None:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text())
    sibling = tomllib.loads((ROOT / "src/keeper-manifest-mcp-server/pyproject.toml").read_text())
    requirement = next(
        Requirement(r)
        for r in root["project"]["optional-dependencies"]["mcp"]
        if Requirement(r).name == "keeper-manifest-mcp-server"
    )
    assert sibling["project"]["version"] in requirement.specifier


def test_standalone_mcp_declares_its_imported_core_package() -> None:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text())
    sibling = tomllib.loads((ROOT / "src/keeper-manifest-mcp-server/pyproject.toml").read_text())
    requirements = [Requirement(r) for r in sibling["project"]["dependencies"]]
    core = next((r for r in requirements if r.name == "keeper-manifest"), None)
    assert core is not None
    assert root["project"]["version"] in core.specifier


def test_ci_checks_quality_and_installs_sibling_dependencies() -> None:
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    commands = [s.get("run", "") for s in workflow["jobs"]["test"]["steps"]]
    assert "bash scripts/local_gates/run_local_gates.sh" in commands
    gate_step = next(
        s
        for s in workflow["jobs"]["test"]["steps"]
        if s.get("run") == "bash scripts/local_gates/run_local_gates.sh"
    )
    assert gate_step["env"]["KEEPER_MANIFEST_COVERAGE"] == "1"
    for step in workflow["jobs"]["test"]["steps"]:
        if "uv sync" in step.get("run", ""):
            assert "--all-packages" in step["run"]


def test_source_version_fallbacks_match_distribution_metadata(monkeypatch) -> None:
    from importlib import metadata

    import keeper_manifest_mcp_server

    import keeper_manifest

    def absent(_name):
        raise metadata.PackageNotFoundError

    monkeypatch.setattr(metadata, "version", absent)
    for module, path in [
        (keeper_manifest, ROOT / "pyproject.toml"),
        (keeper_manifest_mcp_server, ROOT / "src/keeper-manifest-mcp-server/pyproject.toml"),
    ]:
        assert module._package_version() == tomllib.loads(path.read_text())["project"]["version"]


def test_canonical_gate_typechecks_both_siblings() -> None:
    script = (ROOT / "scripts/local_gates/run_local_gates.sh").read_text()
    assert "mypy -p keeper_manifest_mcp_server" in script
    assert "mypy -p keeper_manifest_drift_watch" in script


def test_release_workflows_build_all_packages_and_selected_revision() -> None:
    import yaml

    publish = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())
    commands = "\n".join(s.get("run", "") for s in publish["jobs"]["build"]["steps"])
    assert "uv build --all-packages" in commands
    assert "release_artifact_audit.py" in commands
    assert "--out-dir" in commands
    sbom = yaml.safe_load((ROOT / ".github/workflows/sbom.yml").read_text())
    checkout = sbom["jobs"]["cyclonedx"]["steps"][0]
    assert "inputs.tag" in checkout["with"]["ref"]
    assert (
        sbom["jobs"]["upload-release-asset"]["steps"][-1]["env"]["GH_REPO"]
        == "${{ github.repository }}"
    )


def test_fork_build_and_plan_permissions_fail_closed() -> None:
    import yaml

    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    condition = ci["jobs"]["build"]["if"]
    assert "always()" in condition and "needs.test.result == 'success'" in condition
    assert "needs.drift-check.result == 'skipped'" in condition
    plan = yaml.safe_load((ROOT / ".github/workflows/keeper-manifest-plan-on-pr.yml").read_text())
    assert plan["jobs"]["keeper-manifest-plan"]["permissions"].get("pull-requests") != "write"
