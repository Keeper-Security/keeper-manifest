"""Guard the actual workspace gate and published dependency contract."""

import os
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[2]


def test_bot_release_flow_dispatches_ci_and_publication_from_trusted_main() -> None:
    import yaml

    path = ROOT / ".github/workflows/release-please.yml"
    raw = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(raw)
    assert "RELEASE_PLEASE_TOKEN" not in raw
    assert "workflow_dispatch" in workflow[True]
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["release-please"]
    assert job["permissions"]["actions"] == "write"
    assert "github.ref == 'refs/heads/main'" in job["if"]
    steps = job["steps"]
    assert steps[0]["with"]["token"] == "${{ github.token }}"
    merge = workflow["jobs"]["merge-release-pr"]
    assert merge["permissions"]["actions"] == "write"
    assert merge["needs"] == "sync-release-pr"
    trusted_checkout = merge["steps"][0]
    assert trusted_checkout["with"]["ref"] == "${{ github.sha }}"
    assert trusted_checkout["with"]["persist-credentials"] is False
    runner = merge["steps"][-1]
    assert runner["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "--sync-payload" in runner["run"]
    sync = workflow["jobs"]["sync-release-pr"]
    assert sync["permissions"] == {"contents": "read"}
    assert sync["needs"] == "release-please"
    assert not any("GH_TOKEN" in s.get("env", {}) for s in sync["steps"])
    assert not any("createCommitOnBranch" in s.get("run", "") for s in sync["steps"])
    sync_uv = next(s for s in sync["steps"] if s.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert sync_uv["with"]["enable-cache"] is False
    publication = steps[-1]
    assert publication["if"] == "steps.rp.outputs.releases_created == 'true'"
    assert "gh workflow run publish.yml" in publication["run"]
    assert (
        'gh workflow run publish.yml --repo "$GH_REPO" --ref "$RELEASE_TAG"' in publication["run"]
    )
    assert "gh workflow run keeper-manifest-sbom-pipeline.yml" in publication["run"]
    assert "-f testpypi=false" in publication["run"]
    assert "--ref main" in publication["run"]


def test_publication_authorizes_main_tags_and_does_not_cancel_releases() -> None:
    import yaml

    publish = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    steps = publish["jobs"]["build"]["steps"]
    guard, checkout = steps[:2]
    assert guard["id"] == "authorized_tag"
    assert "releases/tags/$SELECTED_TAG" in guard["run"]
    assert ".draft == false and .prerelease == false" in guard["run"]
    assert "git/ref/tags/$SELECTED_TAG" in guard["run"]
    assert "compare/$sha...$main_sha" in guard["run"]
    assert '[[ "$WORKFLOW_REF" == "refs/tags/$SELECTED_TAG" ]]' in guard["run"]
    assert '[[ "$sha" == "$WORKFLOW_SHA" ]]' in guard["run"]
    assert checkout["with"]["ref"] == "${{ github.sha }}"
    assert checkout["with"]["persist-credentials"] is False
    metadata = next(s for s in steps if s.get("id") == "tag_meta")
    assert '[[ "$tag_sha" == "$EXPECTED_TAG_SHA" ]]' in metadata["run"]
    for filename in ("publish.yml", "keeper-manifest-sbom-pipeline.yml"):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows" / filename).read_text(encoding="utf-8")
        )
        assert "github.event.release.tag_name || inputs.tag" in workflow["concurrency"]["group"]
        assert workflow["concurrency"]["cancel-in-progress"] is False


def test_tag_publication_does_not_use_shared_caches() -> None:
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["build"]["steps"]
    assert not any(s.get("uses", "").startswith("actions/cache") for s in steps)
    setup_uv = next(s for s in steps if s.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert setup_uv["with"]["enable-cache"] is False
    commander = next(s for s in steps if s.get("name") == "Clone Commander at pinned SHA")
    assert "if" not in commander
    assert '"$EXPECTED_PIN"' in commander["run"]


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes GitHub Actions bash guard script",
)
@pytest.mark.parametrize(
    "workflow_ref,accepted",
    [
        ("refs/tags/keeper-manifest-v1.0.0", True),
        ("refs/heads/main", False),
        ("refs/tags/keeper-manifest-v0.9.0", False),
    ],
)
def test_publication_rejects_wrong_workflow_ref_before_api_calls(workflow_ref, accepted) -> None:
    import os
    import subprocess

    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    guard = workflow["jobs"]["build"]["steps"][0]["run"].split('if [[ "$TESTPYPI" == true ]]', 1)[0]
    result = subprocess.run(
        ["bash", "-c", guard],
        env={
            **os.environ,
            "SELECTED_TAG": "keeper-manifest-v1.0.0",
            "WORKFLOW_REF": workflow_ref,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) is accepted
    if not accepted:
        assert "Dispatch publication on the selected tag" in result.stdout


def test_canonical_gate_selects_workspace_suites_in_separate_processes() -> None:
    script = (ROOT / "scripts/local_gates/run_local_gates.sh").read_text(encoding="utf-8")
    commands = [line for line in script.splitlines() if " pytest " in line]
    for suite in (
        "src/tests",
        "src/keeper-manifest-mcp-server/tests",
        "src/keeper-manifest-drift-watch/tests",
    ):
        assert any(line.endswith("pytest -q " + suite) for line in commands)


def test_published_mcp_extra_accepts_workspace_release() -> None:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    sibling = tomllib.loads(
        (ROOT / "src/keeper-manifest-mcp-server/pyproject.toml").read_text(encoding="utf-8")
    )
    requirement = next(
        Requirement(r)
        for r in root["project"]["optional-dependencies"]["mcp"]
        if Requirement(r).name == "keeper-manifest-mcp-server"
    )
    assert sibling["project"]["version"] in requirement.specifier


def test_standalone_mcp_declares_its_imported_core_package() -> None:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    sibling = tomllib.loads(
        (ROOT / "src/keeper-manifest-mcp-server/pyproject.toml").read_text(encoding="utf-8")
    )
    requirements = [Requirement(r) for r in sibling["project"]["dependencies"]]
    core = next((r for r in requirements if r.name == "keeper-manifest"), None)
    assert core is not None
    assert root["project"]["version"] in core.specifier


def test_ci_checks_quality_and_installs_sibling_dependencies() -> None:
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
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

    import keeper_manifest
    import keeper_manifest_mcp_server

    def absent(_name):
        raise metadata.PackageNotFoundError

    monkeypatch.setattr(metadata, "version", absent)
    for module, path in [
        (keeper_manifest, ROOT / "pyproject.toml"),
        (keeper_manifest_mcp_server, ROOT / "src/keeper-manifest-mcp-server/pyproject.toml"),
    ]:
        assert (
            module._package_version()
            == tomllib.loads(path.read_text(encoding="utf-8"))["project"]["version"]
        )


def test_canonical_gate_typechecks_both_siblings() -> None:
    script = (ROOT / "scripts/local_gates/run_local_gates.sh").read_text(encoding="utf-8")
    assert "mypy -p keeper_manifest_mcp_server" in script
    assert "mypy -p keeper_manifest_drift_watch" in script


def test_release_workflows_build_all_packages_and_selected_revision() -> None:
    import yaml

    publish = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    commands = "\n".join(s.get("run", "") for s in publish["jobs"]["build"]["steps"])
    assert "uv build --all-packages" in commands
    assert "release_artifact_audit.py" in commands
    assert "--out-dir" in commands
    sbom = yaml.safe_load(
        (ROOT / ".github/workflows/keeper-manifest-sbom-pipeline.yml").read_text(encoding="utf-8")
    )
    gen_steps = sbom["jobs"]["generate-keeper-manifest"]["steps"]
    checkout = next(s for s in gen_steps if s.get("name") == "Check out repository")
    assert "inputs.tag" in checkout["with"]["ref"]
    assert checkout["with"]["persist-credentials"] is False
    assert checkout["with"]["path"] == "source"
    generator = next(s for s in gen_steps if s.get("name") == "Generate SBOM")
    assert generator["with"]["path"] == "source"
    assert not (ROOT / ".github/workflows/sbom.yml").exists()


def test_fork_build_and_plan_permissions_fail_closed() -> None:
    import yaml

    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    condition = ci["jobs"]["build"]["if"]
    assert "always()" in condition and "needs.test.result == 'success'" in condition
    assert "needs.drift-check.result == 'skipped'" in condition
    plan = yaml.safe_load(
        (ROOT / ".github/workflows/keeper-manifest-plan-on-pr.yml").read_text(encoding="utf-8")
    )
    assert plan["jobs"]["keeper-manifest-plan"]["permissions"].get("pull-requests") != "write"


def test_release_dry_run_and_sbom_boundaries() -> None:
    import yaml

    publish = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    jobs = publish["jobs"]
    assert jobs["build"]["if"] == (
        "github.event_name != 'release' || github.event.release.prerelease == false"
    )
    for name in ("publish-pypi", "attach-to-release"):
        assert "!inputs.testpypi" in jobs[name]["if"]
    testpypi = jobs["publish-testpypi"]
    assert "inputs.testpypi == true" in testpypi["if"]
    # PyPI allows one pending Trusted Publisher per (repo, workflow, environment),
    # so every distribution publishes from its own environment.
    expected_envs = {
        "publish-pypi": {
            "keeper-manifest": "pypi",
            "keeper-manifest-mcp-server": "pypi-mcp-server",
            "keeper-manifest-drift-watch": "pypi-drift-watch",
        },
        "publish-testpypi": {
            "keeper-manifest": "testpypi",
            "keeper-manifest-mcp-server": "testpypi-mcp-server",
            "keeper-manifest-drift-watch": "testpypi-drift-watch",
        },
    }
    for name, envs in expected_envs.items():
        job = jobs[name]
        assert job["environment"]["name"] == "${{ matrix.environment }}"
        include = job["strategy"]["matrix"]["include"]
        assert {row["project"]: row["environment"] for row in include} == envs
        for row in include:
            assert row["dist"] == row["project"].replace("-", "_")
    for name in ("publish-pypi", "publish-testpypi"):
        publisher = next(s for s in jobs[name]["steps"] if "pypa/gh-action" in s.get("uses", ""))
        assert publisher["with"]["attestations"] is True
    smoke = next(
        s
        for s in jobs["build"]["steps"]
        if s.get("name") == "Clean-venv three-wheel installed smoke"
    )
    assert '"$SMOKE_VENV/bin/keeper-manifest" doctor' in smoke["run"]
    assert smoke["env"]["PYTHONPATH"] == "${{ runner.temp }}/Commander"
    sbom = yaml.safe_load(
        (ROOT / ".github/workflows/keeper-manifest-sbom-pipeline.yml").read_text(encoding="utf-8")
    )
    # PyYAML's YAML 1.1 loader reads the Actions `on` key as True.
    triggers = sbom[True]
    assert set(triggers) == {"release", "workflow_dispatch"}
    job = sbom["jobs"]["version"]
    assert job["if"] == "github.repository == 'Keeper-Security/keeper-manifest'"
    generation = sbom["jobs"]["generate-keeper-manifest"]
    assert generation["permissions"] == {"contents": "read"}
    assert "secrets." not in str(generation)
    assert "secrets." not in str(job)
    expected_vendored_actions = {
        "./ci-actions/.github/actions/generate-sbom",
        "./ci-actions/.github/actions/publish-sbom",
        "./ci-actions/.github/actions/resolve-products",
        "./ci-actions/.github/actions/link-sbom",
    }
    # PR #51 vendored SBOM actions in-repo after the repo became public.
    # Privileged jobs may only sparse-check out .github/actions at workflow_sha.
    for name in ("publish", "resolve-products", "link"):
        checkouts = [
            s
            for s in sbom["jobs"][name]["steps"]
            if s.get("uses", "").startswith("actions/checkout@")
        ]
        assert len(checkouts) == 1
        assert checkouts[0]["with"] == {
            "persist-credentials": False,
            "ref": "${{ github.workflow_sha }}",
            "sparse-checkout": ".github/actions",
            "path": "ci-actions",
        }
    assert "generate-keeper-manifest" in sbom["jobs"]["publish"]["needs"]
    assert set(sbom["jobs"]["link"]["needs"]) == {"publish", "resolve-products"}
    resolver = next(s for s in sbom["jobs"]["resolve-products"]["steps"] if s.get("id") == "plan")
    assert "KeeperManifest/PROD" in resolver["with"]["products"]
    assert "KeeperManifest/NEXT" in resolver["with"]["products"]
    downloader = sbom["jobs"]["publish"]["steps"][0]
    assert downloader["with"]["name"] == (
        "sbom-${{ github.event.repository.name }}-keeper-manifest"
    )
    for job in sbom["jobs"].values():
        for step in job["steps"]:
            uses = step.get("uses")
            if not uses:
                continue
            if uses.startswith("./"):
                assert uses in expected_vendored_actions
                continue
            ref = uses.rsplit("@", 1)[-1]
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref)


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes GitHub composite action bash install script",
)
def test_composite_action_installs_only_from_hash_locked_requirements(tmp_path) -> None:
    import os
    import subprocess

    import yaml

    action = yaml.safe_load(
        (ROOT / ".github/actions/keeper-manifest/action.yml").read_text(encoding="utf-8")
    )
    assert action["inputs"]["requirements-lock-path"]["default"] == (
        "keeper-manifest-requirements.lock"
    )
    install = next(
        s["run"]
        for s in action["runs"]["steps"]
        if s.get("name") == "Install reviewed Keeper Manifest release"
    )
    log = tmp_path / "install.log"
    path = tmp_path / "pip"
    path.write_text(f'#!/bin/bash\nprintf "%s\\n" "$@" > "{log}"\n', encoding="utf-8")
    path.chmod(0o755)
    lock = tmp_path / "keeper-manifest-requirements.lock"
    env = {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "HOME": str(tmp_path),
        "REQUIREMENTS_LOCK_PATH": str(lock),
    }
    missing = subprocess.run(["bash", "-e", "-c", install], env=env, capture_output=True, text=True)
    assert missing.returncode != 0
    assert not log.exists()
    lock.write_text("keeper-manifest==1.0.0 --hash=sha256:placeholder\n", encoding="utf-8")
    installed = subprocess.run(
        ["bash", "-e", "-c", install], env=env, capture_output=True, text=True
    )
    assert installed.returncode == 0, installed.stdout + installed.stderr
    assert log.read_text(encoding="utf-8").splitlines() == [
        "install",
        "--require-hashes",
        "-r",
        str(lock),
    ]


@pytest.mark.parametrize("version", ["0.3.0", "1.0.0", "1.0.1"])
def test_release_pr_sync_sets_minor_window_from_bumped_version(tmp_path, version) -> None:
    import subprocess
    import sys

    import yaml
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/release-please.yml").read_text(encoding="utf-8")
    )
    assert workflow["jobs"]["release-please"]["steps"][0]["id"] == "rp"
    sync_job = workflow["jobs"]["sync-release-pr"]
    assert "needs.release-please.outputs.prs_created == 'true'" in sync_job["if"]
    assert sync_job["permissions"] == {"contents": "read"}
    steps = sync_job["steps"]
    sync = next(
        s for s in steps if s.get("name") == "Sync workspace sibling constraints and lockfile"
    )
    assert "uv lock" in sync["run"]
    assert "createCommitOnBranch" not in sync["run"]
    assert "expected_head_oid" in sync["run"]
    assert "git commit" not in sync["run"]
    assert "git push" not in sync["run"]
    manifests = (
        "pyproject.toml",
        "src/keeper-manifest-mcp-server/pyproject.toml",
        "src/keeper-manifest-drift-watch/pyproject.toml",
    )
    for filename in manifests:
        path = tmp_path / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        source = (ROOT / filename).read_text(encoding="utf-8")
        current = tomllib.loads(source)["project"]["version"]
        path.write_text(
            source.replace(f'version = "{current}"', f'version = "{version}"', 1),
            encoding="utf-8",
        )
    script = sync["run"].split("python3 -I -P - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    subprocess.run([sys.executable, "-c", script], cwd=tmp_path, check=True)
    v = Version(version)
    expected = SpecifierSet(f">={v.major}.{v.minor}.0,<{v.major}.{v.minor + 1}.0")
    for filename in manifests:
        project = tomllib.loads((tmp_path / filename).read_text(encoding="utf-8"))["project"]
        deps = (
            project["optional-dependencies"]["mcp"]
            if filename == "pyproject.toml"
            else project["dependencies"]
        )
        sibling = next(
            Requirement(dep) for dep in deps if Requirement(dep).name.startswith("keeper-manifest")
        )
        assert sibling.specifier == expected
        assert f"{v.major}.{v.minor}.0" in sibling.specifier
        assert version in sibling.specifier
        assert f"{v.major}.{v.minor + 1}.0" not in sibling.specifier


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes cut_release.sh bash functions",
)
@pytest.mark.parametrize("version", ["1.0.0rc1", "1.0.0"])
def test_cut_release_refreshes_lockfile_and_stages_it(tmp_path, version) -> None:
    import os
    import subprocess

    script = (ROOT / "scripts/release/cut_release.sh").read_text(encoding="utf-8")
    functions = script.split("MANIFEST_VERSION_FILES=(", 1)[1].split(
        "\ncurrent_release_branch()", 1
    )[0]
    source = "MANIFEST_VERSION_FILES=(" + functions
    manifests = (
        "pyproject.toml",
        "src/keeper-manifest-mcp-server/pyproject.toml",
        "src/keeper-manifest-drift-watch/pyproject.toml",
        "src/keeper_manifest/__init__.py",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py",
    )
    for filename in manifests:
        path = tmp_path / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((ROOT / filename).read_text(encoding="utf-8"), encoding="utf-8")
    tools = tmp_path / "bin"
    tools.mkdir()
    uv = tools / "uv"
    uv.write_text(
        '#!/bin/bash\n[[ "$*" == lock ]] || exit 1\nprintf "refreshed" > uv.lock\n',
        encoding="utf-8",
    )
    uv.chmod(0o755)
    env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
    subprocess.run(
        [
            "bash",
            "-euc",
            source + '\nset_version "$1"\nprintf "%s\\n" "${VERSION_FILES[@]}"',
            "release-test",
            version,
        ],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert (tmp_path / "uv.lock").read_text(encoding="utf-8") == "refreshed"
    assert '"uv.lock"' in source.split("VERSION_FILES=(", 2)[-1]
    for filename in manifests[:3]:
        project = tomllib.loads((tmp_path / filename).read_text(encoding="utf-8"))["project"]
        assert project["version"] == version
